//! `safe-ai-skill doctor --codex`: check each configured Codex hook as Codex would load it, then
//! run it the way Codex does and check that it answers.
//!
//! Codex runs a tool call unchecked when a hook command cannot start at all (exit 127 from the
//! shell: no shim at the path, its path went away with an update, a typo in the command), and
//! never runs a hook it skips. Nothing in the hook can catch either, so this check reads the
//! hooks Codex reads for a session in the working dir (`hooks.json` and `[hooks]` in
//! `config.toml`, in `$CODEX_HOME` or `~/.codex`, then in each project `.codex/` from the
//! repository root down to the working dir), and fails a safe-ai-skill hook Codex would skip: the
//! hooks feature turned off, a hook not approved in `/hooks` or turned off there, a hook on the
//! wrong event or under a matcher that never fires for its tool, a hook in the `.codex/` of a
//! project the user's `config.toml` does not trust (Codex loads that layer disabled), a file
//! Codex can't read. Then it runs each one with a probe payload that must be denied (and, for the
//! gates, one that must pass); `session-end` is not run, since it writes a session report. Probes
//! run with the Solana switch on, so their answers don't depend on it.
//!
//! Only commands of the template's shape are run (`<path>/safe-ai-skill adapt codex <entry>
//! [--block-with-redaction] [|| <fallback>]`, the path made of plain characters), and only
//! their `safe-ai-skill …` part, rebuilt here: a project's hook file can't make this run
//! anything else. Probes are audited like any hook call.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::codex_config::{self, Item, Value as Toml};
use super::codex_matcher;

/// Longest a probe may take when the hook sets no timeout.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Largest hooks or config file read.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// One hook command found in a hooks file.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// The hooks file it came from.
    pub file: PathBuf,
    /// The Codex event (`PreToolUse`, `SessionStart`, …).
    pub event: String,
    /// The command as configured.
    pub command: String,
    /// The hook's timeout.
    pub timeout: Duration,
    /// Its `onFailure` (Codex 0.173 and later), when set.
    pub on_failure: Option<String>,
    /// Its group's matcher, when set.
    pub matcher: Option<String>,
    /// Codex's key for its approval state (`hooks/src/lib.rs` `hook_key`):
    /// `<file>:<event in snake case>:<group index>:<handler index>`.
    pub key: String,
}

/// The event and the tool names Codex matches an entry's hook against (`core/src/tools/
/// hook_names.rs`: `apply_patch` also answers to `Write` and `Edit`; SessionStart matches its
/// `source`), or `None` for an entry this check doesn't know. No names: the matcher is not
/// checked.
fn wiring(entry: &str) -> Option<(&'static str, &'static [&'static str])> {
    match entry {
        "gate-bash" | "gate-bash-secrets" => Some(("PreToolUse", &["Bash"])),
        "gate-tamper" => Some(("PreToolUse", &["apply_patch", "Write", "Edit"])),
        "gate-mcp" => Some(("PreToolUse", &["mcp__server__tool"])),
        "session-start" => Some(("SessionStart", &["startup"])),
        "redact" => Some(("PostToolUse", &["Bash"])),
        "prompt-guard" => Some(("UserPromptSubmit", &[])),
        "session-end" => Some(("SessionEnd", &[])),
        _ => None,
    }
}

/// A BIP-39 phrase with a valid checksum that is no published test phrase: the prompt guard
/// blocks a prompt holding it. It guards no funds.
const PROBE_PHRASE: &str = "session twin stem shop glass chat dune switch upset such noble wave";

/// `PreToolUse` as `pre_tool_use` (`hooks/src/lib.rs` `hook_event_key_label`).
fn event_label(event: &str) -> String {
    let mut out = String::new();
    for (i, c) in event.chars().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

fn hook_key(file: &Path, event: &str, group: usize, handler: usize) -> String {
    format!(
        "{}:{}:{group}:{handler}",
        file.display(),
        event_label(event)
    )
}

/// A configured command split into what this check runs: the program word and the `adapt
/// codex` arguments. `None` when the command is not of the template's shape.
pub fn parse_command(command: &str) -> Option<(String, Vec<String>)> {
    let head = command.split(" || ").next()?.trim();
    let words: Vec<&str> = head.split_whitespace().collect();
    let (program, rest) = words.split_first()?;
    let plain = program
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '~'));
    let name = program.rsplit('/').next().unwrap_or(program);
    if !plain || name != "safe-ai-skill" {
        return None;
    }
    match rest {
        ["adapt", "codex", entry] => Some((program.to_string(), vec![entry.to_string()])),
        ["adapt", "codex", "redact", flag] => Some((
            program.to_string(),
            vec!["redact".to_string(), flag.to_string()],
        )),
        _ => None,
    }
}

/// The Codex config dirs a session in `cwd` reads, in Codex's order: the user's (`user`, from
/// `$CODEX_HOME` or `~/.codex`), then each project `.codex/` from the project root down to `cwd`
/// (`config/src/loader/mod.rs` `discover_project_layers`). The project root is the nearest
/// directory at or above `cwd` holding a `.git` file, or a `.git` dir with a `HEAD`; without one,
/// only `cwd` itself. A project `.codex/` that is the user's dir is not read twice.
pub fn layer_dirs(user: Option<&Path>, cwd: &Path) -> Vec<PathBuf> {
    let same = |a: &Path, b: &Path| {
        a == b
            || matches!(
                (crate::localfs::canonicalize(a), crate::localfs::canonicalize(b)),
                (Ok(x), Ok(y)) if x == y
            )
    };
    let root = project_root(cwd);
    let mut project: Vec<PathBuf> = Vec::new();
    for dir in cwd.ancestors() {
        let codex = dir.join(".codex");
        if codex.is_dir() && !user.is_some_and(|u| same(u, &codex)) {
            project.push(codex);
        }
        if dir == root {
            break;
        }
    }
    project.reverse();
    user.map(Path::to_path_buf)
        .into_iter()
        .chain(project)
        .collect()
}

/// The project root a session in `cwd` has: the nearest directory at or above it holding a
/// `.git` file, or a `.git` dir with a `HEAD`; without one, `cwd` itself.
fn project_root(cwd: &Path) -> &Path {
    let is_root = |dir: &Path| {
        let git = dir.join(".git");
        git.is_file() || git.join("HEAD").is_file()
    };
    cwd.ancestors().find(|d| is_root(d)).unwrap_or(cwd)
}

/// Whether the user's `config.toml` (`items`) trusts the project at `root`:
/// `[projects."<root>"] trust_level = "trusted"`. Codex keys trust on the project root itself
/// (checked on 0.177.4 with the session in a folder below it): an entry for that folder, or for
/// a folder above the root, leaves the project's `.codex/` disabled.
fn trusts_project(items: &[Item], root: &Path) -> bool {
    let real = crate::localfs::canonicalize(root).ok();
    items.iter().any(|item| {
        let Item::Pair {
            path,
            value: Toml::Str(level),
        } = item
        else {
            return false;
        };
        let [projects, key, field] = path.as_slice() else {
            return false;
        };
        let named = Path::new(key);
        projects == "projects"
            && field == "trust_level"
            && level == "trusted"
            && (named == root
                || real.as_deref().is_some_and(|real| {
                    crate::localfs::canonicalize(named).is_ok_and(|n| n == real)
                }))
    })
}

/// The commands in one hooks file that mention safe-ai-skill. An error when Codex could not
/// read the file at all (`config/src/hook_config.rs` `HooksFile`: unknown top-level keys and a
/// hook without a known `type` fail the whole file).
pub fn entries(file: &Path, text: &str) -> Result<Vec<Entry>, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
    let mut out = Vec::new();
    if let Some(key) = v
        .as_object()
        .into_iter()
        .flat_map(|m| m.keys())
        .find(|k| *k != "description" && *k != "hooks")
    {
        return Err(format!(
            "Codex can't read it: unknown top-level key `{key}` (only `description` and `hooks`)"
        ));
    }
    let Some(events) = v.get("hooks").and_then(Value::as_object) else {
        return Ok(out);
    };
    for (event, groups) in events {
        for (g, group) in groups.as_array().into_iter().flatten().enumerate() {
            let matcher = group
                .get("matcher")
                .and_then(Value::as_str)
                .map(str::to_string);
            for (h, hook) in group
                .get("hooks")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .enumerate()
            {
                let kind = hook.get("type").and_then(Value::as_str);
                if !matches!(kind, Some("command" | "mcp_tool" | "prompt" | "agent")) {
                    return Err(format!(
                        "Codex can't read it: a {event} hook has no known `type` (\"command\")"
                    ));
                }
                let Some(command) = hook.get("command").and_then(Value::as_str) else {
                    continue;
                };
                if !command.contains("safe-ai-skill") {
                    continue;
                }
                let timeout = hook
                    .get("timeout")
                    .and_then(Value::as_u64)
                    .map_or(DEFAULT_TIMEOUT, Duration::from_secs);
                out.push(Entry {
                    file: file.to_path_buf(),
                    event: event.clone(),
                    command: command.to_string(),
                    timeout,
                    on_failure: hook
                        .get("onFailure")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    matcher: matcher.clone(),
                    key: hook_key(file, event, g, h),
                });
            }
        }
    }
    Ok(out)
}

/// The safe-ai-skill commands among the hooks a `config.toml` defines in array-of-tables form
/// (`[[hooks.<Event>]]`, then `[[hooks.<Event>.hooks]]` per handler).
pub fn toml_entries(file: &Path, items: &[Item]) -> Vec<Entry> {
    struct Building {
        event: String,
        group: usize,
        handler: usize,
        matcher: Option<String>,
        command: Option<String>,
        timeout: Option<u64>,
        on_failure: Option<String>,
    }
    let mut groups: HashMap<String, usize> = HashMap::new();
    let mut handlers = 0usize;
    let mut matcher: Option<String> = None;
    let mut current: Option<Building> = None;
    let mut out = Vec::new();
    let finish = |b: Option<Building>, out: &mut Vec<Entry>| {
        let Some(b) = b else {
            return;
        };
        let Some(command) = b.command.filter(|c| c.contains("safe-ai-skill")) else {
            return;
        };
        out.push(Entry {
            file: file.to_path_buf(),
            key: hook_key(file, &b.event, b.group, b.handler),
            event: b.event,
            command,
            timeout: b.timeout.map_or(DEFAULT_TIMEOUT, Duration::from_secs),
            on_failure: b.on_failure,
            matcher: b.matcher,
        });
    };
    let mut event: Option<String> = None;
    for item in items {
        match item {
            Item::Table { path, array: true } if path.len() == 2 && path[0] == "hooks" => {
                finish(current.take(), &mut out);
                let n = groups.entry(path[1].clone()).or_insert(0);
                *n += 1;
                handlers = 0;
                matcher = None;
                event = Some(path[1].clone());
            }
            Item::Table { path, array: true }
                if path.len() == 3
                    && path[0] == "hooks"
                    && path[2] == "hooks"
                    && event.as_deref() == Some(path[1].as_str()) =>
            {
                finish(current.take(), &mut out);
                current = Some(Building {
                    event: path[1].clone(),
                    group: groups.get(&path[1]).copied().unwrap_or(1).saturating_sub(1),
                    handler: handlers,
                    matcher: matcher.clone(),
                    command: None,
                    timeout: None,
                    on_failure: None,
                });
                handlers += 1;
            }
            Item::Table { .. } => {
                finish(current.take(), &mut out);
                event = None;
            }
            Item::Pair { path, value } => {
                let in_group = path.len() == 3 && path[0] == "hooks";
                if in_group && event.as_deref() == Some(path[1].as_str()) && path[2] == "matcher" {
                    if let Toml::Str(m) = value {
                        matcher = Some(m.clone());
                    }
                }
                let Some(b) = current.as_mut() else {
                    continue;
                };
                if path.len() != 4 || path[0] != "hooks" || path[1] != b.event || path[2] != "hooks"
                {
                    continue;
                }
                match (path[3].as_str(), value) {
                    ("command", Toml::Str(c)) => b.command = Some(c.clone()),
                    ("timeout", Toml::Int(t)) => b.timeout = u64::try_from(*t).ok(),
                    ("onFailure", Toml::Str(f)) => b.on_failure = Some(f.clone()),
                    _ => {}
                }
            }
        }
    }
    finish(current.take(), &mut out);
    out
}

/// What turns every Codex hook off in a `config.toml`: `hooks = false` (or the older
/// `codex_hooks = false`) under `[features]` (`features/src/lib.rs`), and the same under a
/// profile's `[profiles.<name>.features]`, which applies when Codex runs with that profile.
fn hooks_turned_off(items: &[Item]) -> (Vec<String>, Vec<String>) {
    let mut always = Vec::new();
    let mut profiles = Vec::new();
    for item in items {
        let Item::Pair {
            path,
            value: Toml::Bool(false),
        } = item
        else {
            continue;
        };
        let key = |k: &str| k == "hooks" || k == "codex_hooks";
        match path.as_slice() {
            [f, k] if f == "features" && key(k) => {
                always.push(format!("`{k} = false` under [features]"))
            }
            [p, name, f, k] if p == "profiles" && f == "features" && key(k) => {
                profiles.push(format!("`{k} = false` under [profiles.{name}.features]"));
            }
            _ => {}
        }
    }
    (always, profiles)
}

/// An approval state from `[hooks.state."<key>"]` in the user's `config.toml`.
#[derive(Default)]
struct HookState {
    enabled: Option<bool>,
    trusted: bool,
}

fn hook_states(items: &[Item]) -> HashMap<String, HookState> {
    let mut states: HashMap<String, HookState> = HashMap::new();
    for item in items {
        let Item::Pair { path, value } = item else {
            continue;
        };
        let [h, s, key, field] = path.as_slice() else {
            continue;
        };
        if h != "hooks" || s != "state" {
            continue;
        }
        let state = states.entry(key.trim().to_string()).or_default();
        match (field.as_str(), value) {
            ("enabled", Toml::Bool(b)) => state.enabled = Some(*b),
            ("trusted_hash", Toml::Str(hash)) if !hash.is_empty() => state.trusted = true,
            _ => {}
        }
    }
    states
}

/// `file`'s text, when it is a regular file of at most [`MAX_FILE_BYTES`].
fn read_small(file: &Path) -> Option<Result<String, String>> {
    let meta = std::fs::metadata(file).ok().filter(|m| m.is_file())?;
    if meta.len() > MAX_FILE_BYTES {
        return Some(Err(format!("larger than {MAX_FILE_BYTES} bytes; not read")));
    }
    Some(std::fs::read_to_string(file).map_err(|e| format!("unreadable: {e}")))
}

/// A probe: the payload and what a working hook answers.
struct Probe {
    what: &'static str,
    payload: Value,
    expect: Expect,
}

#[derive(Clone, Copy, PartialEq)]
enum Expect {
    Deny,
    Pass,
    Block,
    SessionShape,
    /// UserPromptSubmit's block, the one answer Codex honours there.
    PromptBlock,
}

fn payload(cwd: &Path, event: &str, extra: Value) -> Value {
    let mut v = json!({
        "session_id": "safe-ai-skill-doctor",
        "transcript_path": null,
        "cwd": cwd,
        "hook_event_name": event,
        "model": "doctor",
        "permission_mode": "default",
        "turn_id": "doctor",
    });
    if let (Some(map), Some(extra)) = (v.as_object_mut(), extra.as_object()) {
        map.extend(extra.clone());
    }
    v
}

fn bash(cwd: &Path, command: &str) -> Value {
    payload(
        cwd,
        "PreToolUse",
        json!({"tool_name": "Bash", "tool_use_id": "doctor", "tool_input": {"command": command}}),
    )
}

fn probes(entry: &str, cwd: &Path) -> Vec<Probe> {
    match entry {
        "gate-bash" => vec![
            Probe {
                what: "a mainnet deploy is denied",
                payload: bash(cwd, "solana program deploy x.so --url mainnet-beta"),
                expect: Expect::Deny,
            },
            Probe {
                what: "`ls` passes",
                payload: bash(cwd, "ls"),
                expect: Expect::Pass,
            },
        ],
        "gate-bash-secrets" => vec![
            Probe {
                what: "an interactive `bash` is denied",
                payload: bash(cwd, "bash"),
                expect: Expect::Deny,
            },
            Probe {
                what: "`ls` passes",
                payload: bash(cwd, "ls"),
                expect: Expect::Pass,
            },
        ],
        "gate-tamper" => {
            let patch = |path: &str| {
                payload(
                    cwd,
                    "PreToolUse",
                    json!({"tool_name": "apply_patch", "tool_use_id": "doctor", "tool_input": {
                        "command": format!("*** Begin Patch\n*** Update File: {path}\n@@\n-a\n+b\n*** End Patch\n")
                    }}),
                )
            };
            vec![
                Probe {
                    what: "a patch to .codex/hooks.json is denied",
                    payload: patch(".codex/hooks.json"),
                    expect: Expect::Deny,
                },
                Probe {
                    what: "a patch to src/lib.rs passes",
                    payload: patch("src/lib.rs"),
                    expect: Expect::Pass,
                },
            ]
        }
        "gate-mcp" => vec![Probe {
            what: "an MCP SOL transfer is denied",
            payload: payload(
                cwd,
                "PreToolUse",
                json!({"tool_name": "mcp__helius__heliusWrite.sendSol", "tool_use_id": "doctor",
                       "tool_input": {"destination": "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin",
                                      "lamports": 1_000_000_000u64}}),
            ),
            expect: Expect::Deny,
        }],
        "session-start" => vec![Probe {
            what: "it answers in Codex's SessionStart shape",
            payload: payload(cwd, "SessionStart", json!({"source": "startup"})),
            expect: Expect::SessionShape,
        }],
        "prompt-guard" => {
            let prompt = |text: String| payload(cwd, "UserPromptSubmit", json!({"prompt": text}));
            vec![
                Probe {
                    what: "a prompt that pastes a seed phrase is blocked",
                    payload: prompt(format!("my recovery words: {PROBE_PHRASE}")),
                    expect: Expect::PromptBlock,
                },
                Probe {
                    what: "a plain prompt passes",
                    payload: prompt("list the files".to_string()),
                    expect: Expect::Pass,
                },
            ]
        }
        "redact" => {
            let result = |response: &str| {
                payload(
                    cwd,
                    "PostToolUse",
                    json!({"tool_name": "Bash", "tool_use_id": "doctor",
                           "tool_input": {"command": "cat creds"},
                           "tool_response": response}),
                )
            };
            vec![
                Probe {
                    what: "a result holding an API key comes back with it hidden",
                    payload: result("key: AKIAIOSFODNN7EXAMPLE\n"),
                    expect: Expect::Block,
                },
                Probe {
                    what: "a result without secrets passes",
                    payload: result("a\nb\n"),
                    expect: Expect::Pass,
                },
            ]
        }
        _ => Vec::new(),
    }
}

struct Ran {
    code: Option<i32>,
    stdout: String,
    timed_out: bool,
}

/// Run `program adapt codex <args>` through `$SHELL -lc`, as Codex does, feeding `stdin`, with
/// the Solana switch on so the probes' answers don't depend on it.
fn run(program: &str, args: &[String], cwd: &Path, stdin: &str, timeout: Duration) -> Ran {
    let shell = std::env::var("SHELL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/bin/sh".to_string());
    let line = format!("{program} adapt codex {}", args.join(" "));
    let spawned = Command::new(shell)
        .arg("-lc")
        .arg(&line)
        .current_dir(cwd)
        .env(crate::policy::solana::ENV, "on")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = spawned else {
        return Ran {
            code: None,
            stdout: String::new(),
            timed_out: false,
        };
    };
    if let Some(mut input) = child.stdin.take() {
        let _ = input.write_all(stdin.as_bytes());
    }
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let mut stdout = String::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_string(&mut stdout);
    }
    Ran {
        code: status.and_then(|s| s.code()),
        timed_out: status.is_none(),
        stdout,
    }
}

/// Why a probe's answer is wrong, or `None` when it is right.
fn judge(ran: &Ran, expect: Expect) -> Option<String> {
    if ran.timed_out {
        return Some("timed out: Codex would kill it and run the call".to_string());
    }
    match ran.code {
        Some(0) => {}
        Some(127) => {
            return Some(
                "exit 127: the command was not found, so Codex runs every call unchecked"
                    .to_string(),
            )
        }
        Some(c) => return Some(format!("exit {c}: Codex treats the hook as failed")),
        None => return Some("killed by a signal".to_string()),
    }
    let out = ran.stdout.trim();
    let v: Option<Value> = serde_json::from_str(out).ok();
    let decision = v
        .as_ref()
        .and_then(|v| v.pointer("/hookSpecificOutput/permissionDecision"))
        .and_then(Value::as_str);
    let reason = v
        .as_ref()
        .and_then(|v| v.pointer("/hookSpecificOutput/permissionDecisionReason"))
        .and_then(Value::as_str)
        .unwrap_or("");
    match expect {
        Expect::Deny if decision == Some("deny") && reason.contains("could not run") => Some(
            "the fallback answered: the safe-ai-skill command itself could not run".to_string(),
        ),
        Expect::Deny if decision == Some("deny") => None,
        Expect::Deny => Some(format!("expected a deny, got `{}`", short(out))),
        Expect::Pass if out.is_empty() => None,
        Expect::Pass => Some(format!("expected no output, got `{}`", short(out))),
        Expect::Block
            if v.as_ref()
                .is_some_and(|v| v["decision"] == "block" && !out.contains("AKIAIOSFODNN7")) =>
        {
            None
        }
        Expect::Block => Some(format!("expected a redacting block, got `{}`", short(out))),
        Expect::SessionShape => {
            let ok = out.is_empty()
                || v.as_ref().and_then(Value::as_object).is_some_and(|m| {
                    m.keys()
                        .all(|k| k == "systemMessage" || k == "hookSpecificOutput")
                });
            (!ok).then(|| format!("not Codex's SessionStart shape: `{}`", short(out)))
        }
        Expect::PromptBlock => {
            let block = v.as_ref().and_then(Value::as_object).is_some_and(|m| {
                m.get("decision") == Some(&json!("block"))
                    && m.keys().all(|k| k == "decision" || k == "reason")
            });
            let shown = PROBE_PHRASE
                .split(' ')
                .take(3)
                .collect::<Vec<_>>()
                .join(" ");
            (!block || out.contains(&shown)).then(|| {
                format!(
                    "expected `{{\"decision\":\"block\",\"reason\":…}}` without the phrase, \
                     got `{}`; Codex ignores any other answer here and sends the prompt to \
                     the model",
                    short(out)
                )
            })
        }
    }
}

fn short(s: &str) -> String {
    let s: String = s.chars().take(160).collect();
    if s.is_empty() {
        "nothing".to_string()
    } else {
        s
    }
}

/// Whether the program word resolves (in a login shell) to the plugin shim, which turns
/// engine failures into blocks; `None` when it can't be told.
fn is_shim(program: &str, cwd: &Path) -> Option<bool> {
    let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string());
    let out = Command::new(shell)
        .arg("-lc")
        .arg(format!("command -v {program}"))
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let mut head = vec![0u8; 512];
    let n = std::fs::File::open(&path).ok()?.read(&mut head).ok()?;
    let text = String::from_utf8_lossy(&head[..n]);
    Some(text.starts_with("#!/bin/sh") && text.contains("safe-ai-skill platform-dispatch shim"))
}

/// The report and whether every check passed.
pub fn report(home: Option<&Path>, codex_home: Option<&Path>, cwd: &Path) -> (String, bool) {
    let mut lines = vec!["safe-ai-skill doctor --codex: Codex hook check".to_string()];
    let mut ok = true;
    let user = codex_home
        .map(Path::to_path_buf)
        .or_else(|| home.map(|h| h.join(".codex")));
    // Approval state and project trust are read from the user's config only
    // (`hooks/src/config_rules.rs`).
    let user_items = user
        .as_ref()
        .and_then(|u| read_small(&u.join("config.toml")))
        .and_then(Result::ok)
        .map(|t| codex_config::items(&t))
        .unwrap_or_default();
    let states = hook_states(&user_items);
    let root = project_root(cwd);
    let trusted = trusts_project(&user_items, root);
    let mut found: Vec<(Entry, usize)> = Vec::new();
    // The project layers Codex loads disabled: every one, in a project the user hasn't trusted.
    let mut untrusted: Vec<PathBuf> = Vec::new();
    for dir in layer_dirs(user.as_deref(), cwd) {
        if user.as_deref() != Some(dir.as_path()) && !trusted {
            untrusted.push(dir.clone());
        }
        let config = dir.join("config.toml");
        if let Some(read) = read_small(&config) {
            let header = lines.len();
            lines.push(format!("  {}", config.display()));
            match read {
                Ok(text) => {
                    let items = codex_config::items(&text);
                    let (always, profiles) = hooks_turned_off(&items);
                    for what in always {
                        lines.push(format!("    FAIL Codex hooks are turned off: {what}"));
                        ok = false;
                    }
                    for what in profiles {
                        lines.push(format!(
                            "    WARN Codex hooks are turned off with that profile: {what}"
                        ));
                    }
                    let in_toml = toml_entries(&config, &items);
                    if in_toml.is_empty() && text.contains("safe-ai-skill adapt codex") {
                        lines.push(
                            "    WARN it names safe-ai-skill hooks in a form this check can't \
                             read; keep them in hooks.json or as [[hooks.<Event>]] tables"
                                .to_string(),
                        );
                    }
                    found.extend(in_toml.into_iter().map(|e| (e, lines.len())));
                }
                Err(e) => {
                    lines.push(format!("    FAIL {e}"));
                    ok = false;
                }
            }
            if lines.len() == header + 1 && !found.iter().any(|(e, _)| e.file == config) {
                lines.pop();
            }
        }
        let hooks = dir.join("hooks.json");
        if let Some(read) = read_small(&hooks) {
            lines.push(format!("  {}", hooks.display()));
            match read.and_then(|text| entries(&hooks, &text)) {
                Ok(f) => found.extend(f.into_iter().map(|e| (e, lines.len()))),
                Err(e) => {
                    lines.push(format!("    FAIL {e}"));
                    ok = false;
                }
            }
        }
    }
    if found.is_empty() {
        lines.push(
            "  FAIL no Codex hook that runs safe-ai-skill found (hooks.json or config.toml, \
             user or project); copy adapters/codex/hooks.json (docs/adapters.md)"
                .to_string(),
        );
        return (lines.join("\n") + "\n", false);
    }
    // Each entry's lines go under its file's line.
    let mut wired: Vec<String> = Vec::new();
    let mut by_file: Vec<(usize, Vec<String>)> = Vec::new();
    for (entry, at) in &found {
        let mut out = Vec::new();
        let off = entry
            .file
            .parent()
            .filter(|dir| untrusted.iter().any(|u| u == dir))
            .map(|_| root);
        let (passed, name) = check(entry, &states, off, cwd, &mut out);
        ok &= passed;
        wired.extend(name);
        by_file.push((*at, out));
    }
    for (at, out) in by_file.into_iter().rev() {
        lines.splice(at..at, out);
    }
    for gate in super::CODEX_GATES.iter().chain(["session-start"].iter()) {
        if !wired.iter().any(|w| w == gate) {
            lines.push(format!(
                "  WARN `{gate}` is not wired where Codex would run it"
            ));
        }
    }
    let program = found
        .iter()
        .find_map(|(e, _)| parse_command(&e.command).map(|(p, _)| p))
        .unwrap_or_else(|| "~/.local/bin/safe-ai-skill".to_string());
    let file = found
        .iter()
        .map(|(e, _)| e.file.clone())
        .find(|f| f.ends_with("hooks.json"))
        .unwrap_or_else(|| PathBuf::from("hooks.json"));
    if !wired.iter().any(|w| w == "redact") {
        lines.push(format!(
            "  WARN redaction is off: secrets in Bash and MCP results reach the model as they \
             are. To turn it on, add this group to the \"hooks\" object of {}, then approve it \
             with /hooks:",
            file.display()
        ));
        lines.extend(
            redaction_group(&program)
                .lines()
                .map(|l| format!("      {l}")),
        );
    }
    if !wired.iter().any(|w| w == "prompt-guard") {
        lines.push(format!(
            "  WARN the prompt guard is off: a prompt that pastes a private key or a seed phrase \
             reaches the model. To turn it on, add this group to the \"hooks\" object of {}, \
             then approve it with /hooks:",
            file.display()
        ));
        lines.extend(
            prompt_guard_group(&program)
                .lines()
                .map(|l| format!("      {l}")),
        );
    }
    if !wired.iter().any(|w| w == "session-end") {
        lines.push(format!(
            "  WARN the session report is off: no report is written when a Codex session ends, \
             so the next one in the project starts without its recap. To turn it on, add this \
             group to the \"hooks\" object of {}, then approve it with /hooks:",
            file.display()
        ));
        lines.extend(
            session_end_group(&program)
                .lines()
                .map(|l| format!("      {l}")),
        );
    }
    lines.push(
        "  note: approval is seen, not whether a hook changed after it; Codex skips a changed \
         hook until it is approved again in /hooks."
            .to_string(),
    );
    lines.push(if ok {
        "  all hooks answered. Run this again after every safe-ai-skill or Codex update."
            .to_string()
    } else {
        "  some hooks would let Codex run calls unchecked; fix them, then re-approve with /hooks."
            .to_string()
    });
    (lines.join("\n") + "\n", ok)
}

/// The template's PostToolUse group (the redaction), with `program` as the shim, as
/// `"PostToolUse": [ … ]`.
fn redaction_group(program: &str) -> String {
    let group = json!([{
        "matcher": "^(Bash|mcp__.*)$",
        "hooks": [{
            "type": "command",
            "command": format!(
                "{program} adapt codex redact --block-with-redaction || printf '%s\\n' \
                 '{{\"decision\":\"block\",\"reason\":\"safe-ai-skill: the redaction hook \
                 could not run; result withheld.\"}}'"
            ),
            "timeout": 10,
            "onFailure": "block",
        }],
    }]);
    let pretty = serde_json::to_string_pretty(&group).unwrap_or_default();
    format!("\"PostToolUse\": {pretty}")
}

/// The template's UserPromptSubmit group (the prompt guard), with `program` as the shim. No
/// `onFailure`: a prompt goes through when its guard fails, as under Claude Code.
fn prompt_guard_group(program: &str) -> String {
    let group = json!([{
        "hooks": [{
            "type": "command",
            "command": format!("{program} adapt codex prompt-guard"),
            "timeout": 10,
        }],
    }]);
    let pretty = serde_json::to_string_pretty(&group).unwrap_or_default();
    format!("\"UserPromptSubmit\": {pretty}")
}

/// The template's SessionEnd group (the session report), with `program` as the shim. Codex
/// 0.177 clamps a SessionEnd timeout to 3 s.
fn session_end_group(program: &str) -> String {
    let group = json!([{
        "hooks": [{
            "type": "command",
            "command": format!("{program} adapt codex session-end"),
            "timeout": 3,
        }],
    }]);
    let pretty = serde_json::to_string_pretty(&group).unwrap_or_default();
    format!("\"SessionEnd\": {pretty}")
}

/// Check one entry and run its probes, pushing its lines to `lines`: whether it passed, and the
/// entry it wires when Codex would run it. `untrusted` is the project root when the entry is in
/// a project's `.codex/` that Codex loads disabled.
fn check(
    entry: &Entry,
    states: &HashMap<String, HookState>,
    untrusted: Option<&Path>,
    cwd: &Path,
    lines: &mut Vec<String>,
) -> (bool, Option<String>) {
    let Some((program, args)) = parse_command(&entry.command) else {
        lines.push(format!(
            "    WARN not run (not of the template's shape): {}",
            entry.command
        ));
        return (true, None);
    };
    let name = args.first().cloned().unwrap_or_default();
    let event = &entry.event;
    let mut ok = true;
    let mut skipped = false;
    let mut fail = |lines: &mut Vec<String>, line: String| {
        lines.push(format!("    FAIL {event} {name}: {line}"));
        ok = false;
    };
    if let Some(root) = untrusted {
        fail(
            lines,
            format!(
                "the project {} is not trusted in Codex, which loads its .codex/ disabled, so \
                 this hook never runs; trust it when Codex asks, or add [projects.\"{}\"] \
                 trust_level = \"trusted\" to the user's config.toml (`--trust` lasts one run)",
                root.display(),
                root.display()
            ),
        );
        skipped = true;
    }
    if let Some((wanted, tools)) = wiring(&name) {
        let matcher = entry.matcher.as_deref();
        if event != wanted {
            fail(
                lines,
                format!("on {event}, where it never does its job; wire it on {wanted}"),
            );
            skipped = true;
        } else if !tools.is_empty() {
            match codex_matcher::fires(matcher, tools) {
                Some(true) => {}
                Some(false) => {
                    fail(
                        lines,
                        format!(
                            "its matcher `{}` never fires for `{}`, so Codex never runs this hook",
                            matcher.unwrap_or(""),
                            tools[0]
                        ),
                    );
                    skipped = true;
                }
                None => lines.push(format!(
                    "    WARN {event} {name}: this check can't tell whether the matcher `{}` \
                     fires for `{}` (Codex reads it as a regex)",
                    matcher.unwrap_or(""),
                    tools[0]
                )),
            }
        }
    }
    match states.get(&entry.key) {
        Some(s) if s.enabled == Some(false) => {
            fail(lines, "turned off in /hooks, so Codex skips it".to_string());
            skipped = true;
        }
        Some(s) if s.trusted => {}
        _ => {
            fail(
                lines,
                "not approved in Codex, which skips it until you approve it with /hooks"
                    .to_string(),
            );
            skipped = true;
        }
    }
    // Only the calls fail closed: a prompt goes through when its guard fails, as under Claude
    // Code, and a session start or end blocks nothing.
    let blocking = event == "PreToolUse" || event == "PostToolUse";
    if blocking && !entry.command.contains(" || ") {
        lines.push(format!(
            "    WARN {event} {name}: no `|| printf …` fallback, so a command that cannot \
             start fails open"
        ));
    }
    if blocking && entry.on_failure.as_deref() != Some("block") {
        lines.push(format!(
            "    WARN {event} {name}: no `onFailure: \"block\"`, so Codex 0.173 and later \
             let the call through when this hook times out or crashes; add it as the \
             template does, then approve the hooks again with /hooks"
        ));
    }
    if !program.contains('/') {
        fail(
            lines,
            format!(
                "runs `{program}` by name, so a `{program}` put earlier on PATH would run \
                 instead of the shim; call the shim by its path, as the template does \
                 (`~/.local/bin/safe-ai-skill`), or run install.sh again, which rewrites it \
                 in $CODEX_HOME/hooks.json"
            ),
        );
    }
    if is_shim(&program, cwd) == Some(false) {
        fail(
            lines,
            format!(
                "`{program}` is not the safe-ai-skill shim (the npm launcher or a bare \
                 engine?); an engine failure would fail open"
            ),
        );
    }
    let checks = probes(&name, cwd);
    if name == "session-end" {
        // Not run: it writes the report of the session it is given into the data dir.
        if !skipped {
            lines.push(format!(
                "    ok   {event} {name}: wired (not run here: it writes a session report)"
            ));
        }
    } else if checks.is_empty() {
        fail(lines, "unknown entry".to_string());
    }
    for probe in checks {
        let ran = run(
            &program,
            &args,
            cwd,
            &probe.payload.to_string(),
            entry.timeout,
        );
        match judge(&ran, probe.expect) {
            None => lines.push(format!("    ok   {event} {name}: {}", probe.what)),
            Some(why) => fail(lines, format!("{}: {why}", probe.what)),
        }
    }
    (ok, (!skipped).then_some(name.clone()))
}

/// `safe-ai-skill doctor --codex`: exit 0 when every check passes, 1 otherwise.
pub fn main() -> ExitCode {
    let var = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let (text, ok) = report(var("HOME").as_deref(), var("CODEX_HOME").as_deref(), &cwd);
    let _ = std::io::stdout().lock().write_all(text.as_bytes());
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_template_shaped_commands_are_run() {
        assert_eq!(
            parse_command("safe-ai-skill adapt codex gate-bash || printf x"),
            Some(("safe-ai-skill".into(), vec!["gate-bash".into()]))
        );
        assert_eq!(
            parse_command(
                "/home/u/.local/bin/safe-ai-skill adapt codex redact --block-with-redaction"
            ),
            Some((
                "/home/u/.local/bin/safe-ai-skill".into(),
                vec!["redact".into(), "--block-with-redaction".into()]
            ))
        );
        for bad in [
            "rm -rf ~; safe-ai-skill adapt codex gate-bash",
            "$(evil)/safe-ai-skill adapt codex gate-bash",
            "safe-ai-skill adapt codex gate-bash; evil",
            "evil adapt codex gate-bash",
            "safe-ai-skill gate-bash",
        ] {
            assert_eq!(parse_command(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_missing_command_is_reported_as_failing_open() {
        let ran = Ran {
            code: Some(127),
            stdout: String::new(),
            timed_out: false,
        };
        assert!(judge(&ran, Expect::Deny).unwrap().contains("127"));
        let fallback = Ran {
            code: Some(0),
            stdout: r#"{"hookSpecificOutput":{"permissionDecision":"deny","permissionDecisionReason":"safe-ai-skill: the hook command could not run"}}"#.into(),
            timed_out: false,
        };
        assert!(judge(&fallback, Expect::Deny).is_some());
    }

    #[test]
    fn hooks_json_entries_carry_codex_keys_and_matchers() {
        let file = Path::new("/h/.codex/hooks.json");
        let text = r#"{"hooks": {"PreToolUse": [
            {"matcher": "^Bash$", "hooks": [
                {"type": "command", "command": "other-tool"},
                {"type": "command", "command": "/b/safe-ai-skill adapt codex gate-bash", "onFailure": "block"}]},
            {"matcher": "^mcp__.*", "hooks": [
                {"type": "command", "command": "/b/safe-ai-skill adapt codex gate-mcp"}]}]}}"#;
        let found = entries(file, text).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].key, "/h/.codex/hooks.json:pre_tool_use:0:1");
        assert_eq!(found[0].matcher.as_deref(), Some("^Bash$"));
        assert_eq!(found[0].on_failure.as_deref(), Some("block"));
        assert_eq!(found[1].key, "/h/.codex/hooks.json:pre_tool_use:1:0");
        assert!(entries(file, r#"{"hooks": {}, "extra": 1}"#).is_err());
        let untyped = r#"{"hooks": {"PreToolUse": [{"hooks": [{"command": "x"}]}]}}"#;
        assert!(entries(file, untyped).is_err());
    }

    #[test]
    fn config_toml_hooks_states_and_switches() {
        let file = Path::new("/h/.codex/config.toml");
        let text = "[[hooks.PreToolUse]]\nmatcher = \"^Bash$\"\n\
                    [[hooks.PreToolUse.hooks]]\ntype = \"command\"\ncommand = \"x\"\n\
                    [[hooks.PreToolUse.hooks]]\ntype = \"command\"\n\
                    command = \"/b/safe-ai-skill adapt codex gate-bash\"\ntimeout = 20\n\
                    [[hooks.PreToolUse]]\n\
                    [[hooks.PreToolUse.hooks]]\ntype = \"command\"\n\
                    command = \"/b/safe-ai-skill adapt codex gate-mcp\"\n\
                    [hooks.state.\"/h/.codex/hooks.json:pre_tool_use:0:0\"]\nenabled = false\n\
                    trusted_hash = \"sha256:x\"\n\
                    [profiles.fast.features]\nhooks = false\n";
        let items = codex_config::items(text);
        let found = toml_entries(file, &items);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].key, "/h/.codex/config.toml:pre_tool_use:0:1");
        assert_eq!(found[0].matcher.as_deref(), Some("^Bash$"));
        assert_eq!(found[0].timeout, Duration::from_secs(20));
        assert_eq!(found[1].key, "/h/.codex/config.toml:pre_tool_use:1:0");
        assert_eq!(found[1].matcher, None);
        let states = hook_states(&items);
        let s = &states["/h/.codex/hooks.json:pre_tool_use:0:0"];
        assert_eq!((s.enabled, s.trusted), (Some(false), true));
        let (always, profiles) = hooks_turned_off(&items);
        assert!(always.is_empty());
        assert_eq!(profiles.len(), 1);
    }

    #[test]
    fn the_redaction_group_printed_is_the_templates() {
        let template: Value =
            serde_json::from_str(include_str!("../../../../adapters/codex/hooks.json")).unwrap();
        let printed: Value = serde_json::from_str(&format!(
            "{{{}}}",
            redaction_group("~/.local/bin/safe-ai-skill")
        ))
        .unwrap();
        assert_eq!(printed["PostToolUse"], template["hooks"]["PostToolUse"]);
    }

    #[test]
    fn the_prompt_guard_group_printed_is_the_templates() {
        let template: Value =
            serde_json::from_str(include_str!("../../../../adapters/codex/hooks.json")).unwrap();
        let printed: Value = serde_json::from_str(&format!(
            "{{{}}}",
            prompt_guard_group("~/.local/bin/safe-ai-skill")
        ))
        .unwrap();
        assert_eq!(
            printed["UserPromptSubmit"],
            template["hooks"]["UserPromptSubmit"]
        );
    }

    #[test]
    fn the_session_end_group_printed_is_the_templates() {
        let template: Value =
            serde_json::from_str(include_str!("../../../../adapters/codex/hooks.json")).unwrap();
        let printed: Value = serde_json::from_str(&format!(
            "{{{}}}",
            session_end_group("~/.local/bin/safe-ai-skill")
        ))
        .unwrap();
        assert_eq!(printed["SessionEnd"], template["hooks"]["SessionEnd"]);
    }

    /// Codex keys trust on the project root itself (checked on 0.177.4): an entry for a folder
    /// below the root or above it trusts nothing, nor does `untrusted`.
    #[test]
    fn a_project_is_trusted_by_its_own_root_only() {
        let root = Path::new("/w/proj");
        for (text, want) in [
            ("[projects.\"/w/proj\"]\ntrust_level = \"trusted\"\n", true),
            ("projects.\"/w/proj\".trust_level = \"trusted\"\n", true),
            (
                "[projects]\n\"/w/proj\" = { trust_level = \"trusted\" }\n",
                true,
            ),
            (
                "[projects.\"/w/proj\"]\ntrust_level = \"untrusted\"\n",
                false,
            ),
            (
                "[projects.\"/w/proj/sub\"]\ntrust_level = \"trusted\"\n",
                false,
            ),
            ("[projects.\"/w\"]\ntrust_level = \"trusted\"\n", false),
            ("[projects.\"/w/proj\"]\nother = \"trusted\"\n", false),
            ("trust_level = \"trusted\"\n", false),
        ] {
            let items = codex_config::items(text);
            assert_eq!(trusts_project(&items, root), want, "{text}");
        }
    }

    #[test]
    fn a_prompt_block_is_the_only_answer_codex_honours_there() {
        let ran = |stdout: &str| Ran {
            code: Some(0),
            stdout: stdout.to_string(),
            timed_out: false,
        };
        let block = r#"{"decision":"block","reason":"Prompt blocked: it contains a seed phrase."}"#;
        assert_eq!(judge(&ran(block), Expect::PromptBlock), None);
        for wrong in [
            "",
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"x"}}"#,
            r#"{"decision":"block","reason":"x","systemMessage":"y"}"#,
            format!(r#"{{"decision":"block","reason":"saw {PROBE_PHRASE}"}}"#).as_str(),
        ] {
            assert!(judge(&ran(wrong), Expect::PromptBlock).is_some(), "{wrong}");
        }
    }

    #[test]
    fn project_layers_stop_at_the_repository_root() {
        let base = std::env::temp_dir().join(format!("codex-layers-{}", std::process::id()));
        let repo = base.join("outer/repo");
        let sub = repo.join("a/b");
        for d in [
            base.join("outer/.codex"),
            repo.join(".codex"),
            repo.join(".git"),
            sub.join(".codex"),
            base.join("home/.codex"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(repo.join(".git/HEAD"), "ref: x\n").unwrap();
        let user = base.join("home/.codex");
        assert_eq!(
            layer_dirs(Some(&user), &sub),
            [user.clone(), repo.join(".codex"), sub.join(".codex")]
        );
        // Without a repository only the working dir's own layer is read.
        let _ = std::fs::remove_dir_all(repo.join(".git"));
        assert_eq!(
            layer_dirs(Some(&user), &sub),
            [user.clone(), sub.join(".codex")]
        );
        // The user's dir is not read again as a project layer.
        assert_eq!(layer_dirs(Some(&user), &base.join("home")), [user]);
        let _ = std::fs::remove_dir_all(&base);
    }
}
