//! Grok Build (xAI's `grok` CLI) hook payloads.
//!
//! Grok runs the hooks of a Claude Code plugin enabled in `~/.claude/settings.json`, and of one
//! installed with `grok plugin install`, so safe-ai-skill's own `hooks.json` serves it unchanged.
//! Its stdin is not Claude Code's: the keys are camelCase (`hookEventName`, `sessionId`,
//! `toolName`, `toolInput`, `toolResult`, …; 1.0.62 and later also send snake_case copies of some),
//! the tools have Grok's names (`run_terminal_command`, `read_file` with `target_file`,
//! `search_replace`, `write`, `list_dir`, `web_fetch`; `Shell`, `StrReplace` and `Write` with `path`
//! and `contents` in the Cursor preset), and an MCP tool is `server__tool`. [`translate`] turns
//! such a payload into the Claude Code shape every gate reads; any other payload is left as it is.
//!
//! A Grok payload is told by its camelCase `hookEventName` or `toolName`, which Claude Code and
//! Codex never send. [`running_under`] also reads `GROK_HOOK_EVENT`, which Grok sets on every
//! hook process, for the code that runs before a payload is read.

use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Map, Value};

use crate::gate::Verdict;
use crate::policy::tier::Tier;

/// The variable Grok sets on every hook process (`pre_tool_use`, `session_start`, …).
pub const HOOK_EVENT_ENV: &str = "GROK_HOOK_EVENT";

/// Set once this process has read a Grok payload.
static SEEN: AtomicBool = AtomicBool::new(false);

/// Set once this process has read a payload of Grok's Agents Window ([`is_agents_window`]).
static AGENTS_WINDOW: AtomicBool = AtomicBool::new(false);

/// Set once this process has read an Agents Window `MCP:<tool>` call that names no server, judged as
/// the server of the strictest rule for its tool ([`agents_window_tool`]).
static SERVER_UNNAMED: AtomicBool = AtomicBool::new(false);

/// Whether the MCP call this hook process judges named no server: a reason then says so, and names
/// none ([`crate::gates::mcp::decide_name_unnamed`]).
pub fn server_unnamed() -> bool {
    SERVER_UNNAMED.load(Ordering::Relaxed)
}

/// Whether this hook process answers Grok: it read a Grok payload, or Grok started it
/// ([`HOOK_EVENT_ENV`]).
pub fn running_under() -> bool {
    SEEN.load(Ordering::Relaxed) || std::env::var_os(HOOK_EVENT_ENV).is_some_and(|v| !v.is_empty())
}

/// Whether this hook process answers Grok's Agents Window. Its hooks docs say a `preToolUse`
/// hook's `ask` "is accepted by the schema but not enforced", so there an ask is turned into a
/// deny, as under Codex ([`crate::adapt::render`]).
pub fn agents_window() -> bool {
    AGENTS_WINDOW.load(Ordering::Relaxed)
}

/// Whether `value` is a payload of Grok's Agents Window, whose hooks get Cursor's shape:
/// snake_case keys with the surface's own markers (`cursor_version`, or `conversation_id` with
/// `generation_id`), which Claude Code, Codex and Grok's terminal UI never send.
pub fn is_agents_window(value: &Value) -> bool {
    value.as_object().is_some_and(is_agents_window_map)
}

fn is_agents_window_map(m: &Map<String, Value>) -> bool {
    !m.contains_key("hookEventName")
        && !m.contains_key("toolName")
        && (m.contains_key("cursor_version")
            || (m.contains_key("conversation_id") && m.contains_key("generation_id")))
}

/// The Agents Window's event names, with Claude Code's (its hooks docs; the third-party table
/// gives `beforeSubmitPrompt` for `UserPromptSubmit`).
const AGENTS_WINDOW_EVENTS: &[(&str, &str)] = &[
    ("preToolUse", "PreToolUse"),
    ("beforeShellExecution", "PreToolUse"),
    ("beforeMCPExecution", "PreToolUse"),
    ("beforeReadFile", "PreToolUse"),
    ("postToolUse", "PostToolUse"),
    ("afterShellExecution", "PostToolUse"),
    ("afterMCPExecution", "PostToolUse"),
    ("afterFileEdit", "PostToolUse"),
    ("postToolUseFailure", "PostToolUseFailure"),
    ("beforeSubmitPrompt", "UserPromptSubmit"),
    ("sessionStart", "SessionStart"),
    ("sessionEnd", "SessionEnd"),
    ("subagentStart", "SubagentStart"),
    ("subagentStop", "SubagentStop"),
    ("preCompact", "PreCompact"),
    ("stop", "Stop"),
];

/// An Agents Window payload ([`is_agents_window`]) in Claude Code's shape: the camelCase event
/// name as Claude Code's (`preToolUse` → `PreToolUse`), `Shell` as `Bash` with its `command` and
/// `working_directory` (the folder relative paths resolve in), `MCP:<tool>` as
/// `mcp__<server>__<tool>`, `tool_output` as `tool_response`, `error_message` as `error`, the
/// conversation as the session and the first workspace root as `cwd` where the payload gives no
/// other.
fn translate_agents_window(mut map: Map<String, Value>) -> Translated {
    if let Some(name) = map.get("hook_event_name").and_then(Value::as_str) {
        let claude = match AGENTS_WINDOW_EVENTS.iter().find(|(own, _)| *own == name) {
            Some((_, claude)) => (*claude).to_string(),
            None => {
                let mut chars = name.chars();
                chars.next().map_or_else(String::new, |c| {
                    c.to_uppercase().chain(chars).collect::<String>()
                })
            }
        };
        map.insert("hook_event_name".into(), Value::String(claude));
    }
    if !map.get("session_id").is_some_and(Value::is_string) {
        if let Some(id) = map.get("conversation_id").cloned() {
            map.insert("session_id".into(), id);
        }
    }
    if !map.get("cwd").is_some_and(Value::is_string) {
        let root = map
            .get("workspace_roots")
            .and_then(Value::as_array)
            .and_then(|roots| roots.first())
            .cloned();
        if let Some(root) = root {
            map.insert("cwd".into(), root);
        }
    }
    for (own, claude) in [("tool_output", "tool_response"), ("error_message", "error")] {
        if let Some(v) = map.remove(own) {
            map.entry(claude).or_insert(v);
        }
    }
    let name = map.remove("tool_name");
    let removing = name.as_ref().and_then(Value::as_str) == Some(DELETE);
    let tool = name.and_then(|t| t.as_str().map(|name| agents_window_tool(name, &map)));
    let mut ambiguous = None;
    if let Some(tool) = &tool {
        map.insert("tool_name".into(), Value::String(tool.clone()));
    }
    let cwd = map.get("cwd").and_then(Value::as_str).map(str::to_string);
    let input = match (map.remove("tool_input"), tool.as_deref()) {
        (Some(Value::Object(args)), _) if removing => {
            let (args, unclear) = removal(args, cwd.as_deref());
            ambiguous = unclear;
            Some(Value::Object(args))
        }
        (Some(Value::Object(args)), Some(tool)) => {
            let (args, unclear) = claude_input(tool, args);
            ambiguous = unclear;
            Some(Value::Object(args))
        }
        (other, _) => other,
    };
    if let Some(input) = input {
        map.insert("tool_input".into(), input);
    }
    Translated {
        value: Value::Object(map),
        grok: true,
        ambiguous,
    }
}

/// The Agents Window's tool that removes a file ([`removal`]).
const DELETE: &str = "Delete";

/// The keys a `Delete` call may name its path under (Grok's docs do not show this input): Claude
/// Code's, the Cursor preset's, and Grok's camelCase spellings of them.
const REMOVAL_KEYS: [&str; 5] = ["file_path", "filePath", "path", "target_file", "targetFile"];

/// A `Delete` call's input as the Bash call that removes what it names, `rm -rf -- '<path>'`, so
/// the Bash gates judge it as they judge that removal (`-r`: a folder is removed with what it
/// holds). The path is the string the call gives under [`REMOVAL_KEYS`]; two keys that name
/// different paths once resolved against `cwd` are ambiguous (`src/a` and `<cwd>/src/a` are one).
///
/// A call whose path cannot be read, because no such key holds a string or one holds something
/// else (an object, a list, a number), has every string it holds checked as a file it may remove,
/// `rm -f -- 'a' 'b' …`: the Bash gates refuse it when one is a file they protect from removal (a
/// wallet or keypair, an SSH key, a credential store, safe-ai-skill's own files) and say nothing of
/// the rest, a folder such as the project included, since nothing says that one is the target. One
/// holding no string gets an empty command, which names nothing.
fn removal(
    mut args: Map<String, Value>,
    cwd: Option<&str>,
) -> (Map<String, Value>, Option<&'static str>) {
    let given: Vec<Value> = REMOVAL_KEYS
        .iter()
        .filter_map(|key| args.remove(*key))
        .filter(|value| !value.is_null() && value.as_str() != Some(""))
        .collect();
    let paths: Vec<&str> = given.iter().filter_map(Value::as_str).collect();
    let unreadable = paths.len() < given.len();
    let quote = |p: &str| format!("'{}'", p.replace('\'', r"'\''"));
    let (command, ambiguous) = match paths.first() {
        Some(first) if !unreadable => {
            let first_resolved = resolved(first, cwd);
            let ambiguous = paths.iter().any(|p| resolved(p, cwd) != first_resolved);
            (format!("rm -rf -- {}", quote(first)), ambiguous)
        }
        _ => {
            let mut held = Vec::new();
            given.iter().for_each(|value| strings(value, &mut held));
            strings(&Value::Object(args.clone()), &mut held);
            held.retain(|p| !p.is_empty());
            let quoted: Vec<String> = held.iter().map(|p| quote(p)).collect();
            let command = match quoted.is_empty() {
                true => String::new(),
                false => format!("rm -f -- {}", quoted.join(" ")),
            };
            (command, false)
        }
    };
    args.insert("command".into(), Value::String(command));
    (args, ambiguous.then_some("path"))
}

/// `path` joined to `cwd` when relative, with its `.` and `..` parts and repeated or trailing
/// separators taken out, the way two spellings of one path compare equal. Without a `cwd`, a
/// relative path stays relative.
fn resolved(path: &str, cwd: Option<&str>) -> PathBuf {
    let joined = match cwd {
        Some(cwd) => Path::new(cwd).join(path),
        None => PathBuf::from(path),
    };
    let mut out = PathBuf::new();
    for part in joined.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Every string `value` holds, in its objects and lists too.
fn strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => items.iter().for_each(|v| strings(v, out)),
        Value::Object(map) => map.values().for_each(|v| strings(v, out)),
        _ => {}
    }
}

/// Claude Code's name for an Agents Window tool: `Shell` is `Bash`, and so is `Delete`, read as
/// the removal it makes ([`removal`]); `MCP:<tool>` is `mcp__<server>__<tool>`, the server from
/// `mcp_server_name` when the payload names it, else the one whose rule refuses that tool soonest
/// ([`crate::gates::mcp::strictest_server`]: `MCP:browser_run_code_unsafe` is Playwright's), else
/// `mcp`; the others keep their names (`Read`, `Write`, which also carries Claude Code's edits,
/// `Grep`, `Task`).
fn agents_window_tool(name: &str, map: &Map<String, Value>) -> String {
    if let Some(tool) = name.strip_prefix("MCP:") {
        let named = map
            .get("mcp_server_name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let guessed = named
            .is_none()
            .then(|| crate::gates::mcp::strictest_server(tool))
            .flatten();
        if guessed.is_some() {
            SERVER_UNNAMED.store(true, Ordering::Relaxed);
        }
        let server = named.or(guessed).unwrap_or("mcp");
        return format!("mcp__{server}__{tool}");
    }
    claude_tool(name)
}

/// A hook payload after [`translate`].
#[derive(Debug, Clone, PartialEq)]
pub struct Translated {
    /// The payload in Claude Code's shape (a payload not from Grok, unchanged).
    pub value: Value,
    /// Whether the payload came from Grok.
    pub grok: bool,
    /// A tool input key whose spellings name different values (`target_file` and `file_path`
    /// both given, say), so the gate cannot tell which one the tool uses.
    pub ambiguous: Option<&'static str>,
}

/// Whether `value` is a Grok hook payload: an object with Grok's camelCase `hookEventName` or
/// `toolName`.
pub fn is_payload(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|m| m.contains_key("hookEventName") || m.contains_key("toolName"))
}

/// Top-level keys Grok spells in camelCase, with Claude Code's spelling. The camelCase value wins
/// over a snake_case copy.
const TOP_LEVEL: &[(&str, &str)] = &[
    ("sessionId", "session_id"),
    ("transcriptPath", "transcript_path"),
    ("permissionMode", "permission_mode"),
    ("toolUseId", "tool_use_id"),
    ("toolResult", "tool_response"),
    ("toolInputTruncated", "tool_input_truncated"),
];

/// `value` in Claude Code's shape when it is a Grok payload ([`is_payload`]) or one of Grok's
/// Agents Window ([`is_agents_window`]), else unchanged.
pub fn translate(value: Value) -> Translated {
    let value = match value {
        Value::Object(map) if is_agents_window_map(&map) => {
            SEEN.store(true, Ordering::Relaxed);
            AGENTS_WINDOW.store(true, Ordering::Relaxed);
            return translate_agents_window(map);
        }
        value => value,
    };
    if !is_payload(&value) {
        return Translated {
            value,
            grok: false,
            ambiguous: None,
        };
    }
    SEEN.store(true, Ordering::Relaxed);
    let Value::Object(mut map) = value else {
        unreachable!("is_payload holds only for an object")
    };
    for (camel, snake) in TOP_LEVEL {
        if let Some(v) = map.remove(*camel) {
            map.insert((*snake).to_string(), v);
        }
    }
    let event = match map.get("hook_event_name").and_then(Value::as_str) {
        Some(event) => event.to_string(),
        None => map
            .get("hookEventName")
            .and_then(Value::as_str)
            .map(event_name)
            .unwrap_or_default(),
    };
    if !event.is_empty() {
        map.insert("hook_event_name".into(), Value::String(event.clone()));
    }
    if !map.get("cwd").is_some_and(Value::is_string) {
        if let Some(root) = map.get("workspaceRoot").cloned() {
            map.insert("cwd".into(), root);
        }
    }
    // The events of a subagent's own session carry `subagentType` (Grok's hooks guide), where
    // Claude Code's carry `agent_type` and `agent_id`; the child's session id stands for the
    // agent's.
    if let Some(kind) = map.remove("subagentType").filter(|k| !k.is_null()) {
        if !map.contains_key("agent_id") {
            let id = map
                .get("session_id")
                .cloned()
                .unwrap_or_else(|| kind.clone());
            map.insert("agent_id".into(), id);
        }
        map.insert("agent_type".into(), kind);
    }
    if event == "SessionStart" {
        let source = map
            .get("source")
            .and_then(Value::as_str)
            .map(session_source);
        if let Some(source) = source {
            map.insert("source".into(), Value::String(source.to_string()));
        }
    }
    let name = map.remove("toolName").or_else(|| map.remove("tool_name"));
    let removing = name.as_ref().and_then(Value::as_str) == Some(DELETE);
    let tool = name.and_then(|t| t.as_str().map(claude_tool));
    let tool_input = map.remove("toolInput").or_else(|| map.remove("tool_input"));
    let mut ambiguous = None;
    if let Some(tool) = &tool {
        map.insert("tool_name".into(), Value::String(tool.clone()));
    }
    let cwd = map.get("cwd").and_then(Value::as_str).map(str::to_string);
    if let Some(input) = tool_input {
        let input = match (input, tool.as_deref()) {
            (Value::Object(args), _) if removing => {
                let (args, unclear) = removal(args, cwd.as_deref());
                ambiguous = unclear;
                Value::Object(args)
            }
            (Value::Object(args), Some(tool)) => {
                let (args, unclear) = claude_input(tool, args);
                ambiguous = unclear;
                Value::Object(args)
            }
            (other, _) => other,
        };
        map.insert("tool_input".into(), input);
    }
    Translated {
        value: Value::Object(map),
        grok: true,
        ambiguous,
    }
}

/// Claude Code's PascalCase event name for Grok's snake_case one (`pre_tool_use` →
/// `PreToolUse`).
fn event_name(grok: &str) -> String {
    grok.split('_')
        .filter(|w| !w.is_empty())
        .map(|w| {
            let mut chars = w.chars();
            chars.next().map_or_else(String::new, |c| {
                c.to_uppercase()
                    .chain(chars.flat_map(char::to_lowercase))
                    .collect()
            })
        })
        .collect()
}

/// Claude Code's SessionStart source for Grok's: `new` (a fresh session, `/new` and `/clear`
/// included) is `startup`, `load` (a saved one reopened) is `resume`.
fn session_source(grok: &str) -> &str {
    match grok {
        "new" => "startup",
        "load" => "resume",
        other => other,
    }
}

/// The Claude Code name of a Grok tool: Grok's own names and the Cursor preset's (`Delete` is the
/// Bash removal it makes, [`removal`]), MCP tools (`server__tool`) as `mcp__server__tool`. A
/// Claude Code name, and a name safe-ai-skill does not know, stay as they are.
pub fn claude_tool(grok: &str) -> String {
    let name = match grok {
        "run_terminal_command" | "Shell" | DELETE => "Bash",
        "read_file" | "hashline_read" => "Read",
        "search_replace" | "StrReplace" | "hashline_edit" => "Edit",
        "write" => "Write",
        "EditNotebook" => "NotebookEdit",
        "grep" | "hashline_grep" => "Grep",
        "list_dir" | "List" => "Glob",
        "web_fetch" | "Fetch" => "WebFetch",
        "web_search" => "WebSearch",
        "spawn_subagent" => "Task",
        mcp if mcp.contains("__") && !mcp.starts_with("mcp__") => {
            return format!("mcp__{mcp}");
        }
        other => other,
    };
    name.to_string()
}

/// The keys a Grok tool may spell a Claude Code input key with, by Claude Code tool: the Claude
/// key first.
const INPUT_KEYS: &[(&str, &str, &[&str])] = &[
    ("Read", "file_path", &["target_file", "path"]),
    ("Edit", "file_path", &["path", "target_file"]),
    ("Write", "file_path", &["path", "target_file"]),
    ("Write", "content", &["contents"]),
    ("NotebookEdit", "notebook_path", &["target_notebook"]),
    ("Glob", "pattern", &["glob_pattern"]),
    ("Glob", "path", &["target_directory", "dir_path"]),
    ("Bash", "workdir", &["working_directory", "cwd"]),
    ("apply_patch", "command", &["input", "patch"]),
];

/// `args` with each Grok spelling of a key the gates read moved to Claude Code's key
/// ([`INPUT_KEYS`]), and the first key whose spellings give different values.
fn claude_input(
    tool: &str,
    mut args: Map<String, Value>,
) -> (Map<String, Value>, Option<&'static str>) {
    let mut ambiguous = None;
    for (_, key, others) in INPUT_KEYS.iter().filter(|(t, ..)| *t == tool) {
        let mut found: Vec<Value> = args.get(*key).cloned().into_iter().collect();
        for other in *others {
            if let Some(v) = args.remove(*other) {
                found.push(v);
            }
        }
        let Some(first) = found.first().cloned() else {
            continue;
        };
        if found.iter().any(|v| *v != first) && ambiguous.is_none() {
            ambiguous = Some(*key);
        }
        args.insert((*key).to_string(), first);
    }
    (args, ambiguous)
}

/// What a session start under Grok tells the user (Grok shows a SessionStart `systemMessage`
/// only): the Claude Code hooks and sandbox that Grok does not have.
pub const SESSION_SCOPE: &str = "safe-ai-skill (Grok Build): the tool gates and redaction run \
     as under Claude Code. Grok has no PermissionRequest, ConfigChange, FileChanged or \
     UserPromptExpansion hook, so the permission re-check, the settings-change guard, the sandbox \
     sync on a settings change and the slash-command block do not run; Grok's sandbox is its own \
     (Claude Code's `sandbox` settings, which safe-ai-skill keeps, do not apply).";

/// What Grok does not cover, one item each (`doctor`, `status`).
pub const NOT_COVERED: &[&str] = &[
    "no PermissionRequest hook: the permission re-check (gate-permission) does not run",
    "no ConfigChange hook: the settings-change guard (gate-config) does not run",
    "no FileChanged hook: the sandbox sync on a settings change (firewall-sync) does not run",
    "no UserPromptExpansion hook: a typed slash command is checked at UserPromptSubmit only",
    "Grok's sandbox is its own: Claude Code's `sandbox` settings, which safe-ai-skill keeps, do \
     not apply",
    "a SessionStart notice reaches you, not the model, and an allowing UserPromptSubmit hook's \
     note is dropped",
];

/// How safe-ai-skill reaches Grok on this machine, read from the files Grok reads (no file is
/// written): `None` when there is no Grok folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setup {
    /// The Grok folder found (`$GROK_HOME`, else `~/.grok`).
    pub home: std::path::PathBuf,
    /// safe-ai-skill is enabled in `~/.claude/settings.json`, which Grok imports until
    /// `/import-claude` is confirmed or dismissed.
    pub claude_enabled: bool,
    /// A line of `config.toml`'s `[plugins]` table names safe-ai-skill under `enabled`.
    pub grok_enabled: bool,
    /// A line of `config.toml`'s `[plugins]` table names safe-ai-skill under `disabled`.
    pub grok_disabled: bool,
    /// The Grok version that last ran here ([`installed_version`]), when it can be read.
    pub version: Option<String>,
}

/// The first Grok on the public line whose hooks can fail closed (`failClosed`, and Claude Code's
/// `"onFailure": "block"`); the unified 2.0 line builds on it (2.0.15 is public 1.0.106).
const FAIL_CLOSED_SINCE: (u32, u32, u32) = (1, 0, 106);

/// The Grok version in the Grok folder `dir`, without running Grok: `.metadata_version` (Grok
/// writes its version there), else the version in the name of the file `bin/grok` links to
/// (`grok-1.0.25-macos-aarch64`, `agent-host-2.0.15-…`).
pub fn installed_version(dir: &Path) -> Option<String> {
    let written = read_small(&dir.join(".metadata_version"))
        .map(|text| text.trim().to_string())
        .filter(|v| parse_version(v).is_some());
    written.or_else(|| {
        let target = std::fs::read_link(dir.join("bin/grok")).ok()?;
        let name = target.file_name()?.to_string_lossy().into_owned();
        name.split('-')
            .find(|part| parse_version(part).is_some())
            .map(str::to_string)
    })
}

/// `1.0.25` as `(1, 0, 25)`: three dot-separated numbers.
fn parse_version(text: &str) -> Option<(u32, u32, u32)> {
    let mut parts = text.split('.').map(|p| p.parse::<u32>().ok());
    let version = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(version)
}

impl Setup {
    /// Read the setup for `home` (the user's home) and `grok_home` (`$GROK_HOME`).
    pub fn read(home: &Path, grok_home: Option<&Path>) -> Option<Setup> {
        let dir = grok_home
            .map(Path::to_path_buf)
            .unwrap_or_else(|| home.join(".grok"));
        if !crate::localfs::is_dir(&dir) {
            return None;
        }
        let settings = read_small(&home.join(".claude/settings.json"));
        let claude_enabled = settings
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| v.get("enabledPlugins").cloned())
            .and_then(|p| p.as_object().cloned())
            .is_some_and(|m| {
                let ours = || m.iter().filter(|(k, _)| k.starts_with("safe-ai-skill@"));
                // A `false` under any of the plugin's keys wins in Grok.
                ours().any(|(_, v)| v == &Value::Bool(true))
                    && !ours().any(|(_, v)| v == &Value::Bool(false))
            });
        let config = read_small(&dir.join("config.toml")).unwrap_or_default();
        let (mut grok_enabled, mut grok_disabled) = (false, false);
        let mut table = String::new();
        for line in config.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.starts_with('[') {
                table = line.trim_matches(['[', ']', ' ']).to_lowercase();
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let (key, value) = (key.trim().to_lowercase(), value.trim());
            let names_us = value.contains("safe-ai-skill");
            match (table.as_str(), key.as_str()) {
                ("plugins", "enabled") => grok_enabled |= names_us,
                ("plugins", "disabled") => grok_disabled |= names_us,
                _ => {}
            }
        }
        let version = installed_version(&dir);
        Some(Setup {
            home: dir,
            claude_enabled,
            grok_enabled,
            grok_disabled,
            version,
        })
    }

    /// Whether this Grok runs a failing hook's call (it has no `failClosed`): a version before
    /// 1.0.106. `None` when the version is not known.
    pub fn fails_open(&self) -> Option<bool> {
        let version = parse_version(self.version.as_deref()?)?;
        Some(version < FAIL_CLOSED_SINCE)
    }

    /// Whether Grok loads safe-ai-skill's hooks, as far as these files tell.
    pub fn loads(&self) -> bool {
        !self.grok_disabled && (self.grok_enabled || self.claude_enabled)
    }

    /// What `doctor` prints about Grok.
    pub fn report(&self) -> String {
        let mut out = format!("Grok Build ({}):\n", self.home.display());
        let how = match (self.grok_disabled, self.grok_enabled, self.claude_enabled) {
            (true, ..) => "  safe-ai-skill is listed in `[plugins] disabled` of config.toml: Grok \
                 runs none of its hooks.\n"
                .to_string(),
            (false, true, _) => "  safe-ai-skill is enabled in `[plugins] enabled` of \
                 config.toml: Grok runs its hooks.\n"
                .to_string(),
            (false, false, true) => "  safe-ai-skill is enabled in ~/.claude/settings.json, \
                 which Grok imports until `/import-claude` is confirmed or dismissed; after \
                 that, add it to `[plugins] enabled` in config.toml.\n"
                .to_string(),
            (false, false, false) => "  safe-ai-skill is not enabled for Grok: neither \
                 ~/.claude/settings.json (user scope) nor `[plugins] enabled` in config.toml \
                 names it, so Grok runs none of its hooks. A project-scope install does not \
                 reach Grok.\n"
                .to_string(),
        };
        out.push_str(&how);
        match (self.version.as_deref(), self.fails_open()) {
            (Some(v), Some(true)) => out.push_str(&format!(
                "  Grok {v} is older than 1.0.106: a hook that cannot start, times out or crashes \
                 may let its call run (`failClosed`, which safe-ai-skill's \
                 `\"onFailure\": \"block\"` maps to, is in 1.0.106 and later, not in 1.0.62 or \
                 1.0.25), and the session report may not show at session start (1.0.25's guide \
                 says a SessionStart hook's output is ignored). Update Grok (`grok update`).\n"
            )),
            (Some(v), _) => out.push_str(&format!("  Grok {v}.\n")),
            (None, _) => out.push_str(
                "  Grok's version could not be read (`.metadata_version` or what `bin/grok` \
                 links to); 1.0.106 or later is needed for a failing hook to block its call.\n",
            ),
        }
        out.push_str("  Not covered under Grok:\n");
        for item in NOT_COVERED {
            out.push_str(&format!("  - {item}\n"));
        }
        out
    }
}

/// `path`'s text when it is a file of at most 1 MiB.
fn read_small(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 1 << 20 {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

/// The verdict at `tier` on a file write whose path is whole but whose text Grok cut to fit its
/// hook limit: where what the file says decides a verdict (settings, hooks, git hooks and config,
/// safe-ai-skill's project policy, env files, shell startup files, Grok's own files) an ask, a
/// deny at High; elsewhere no opinion, an ask at High. The path rules judge the write as usual.
pub fn cut_text_verdict(path: &str, cwd: &Path, tier: Tier) -> Option<Verdict> {
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    let absolute = match (path.strip_prefix("~/"), home) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => cwd.join(path),
    };
    let env = crate::gates::secretpath::classify(&absolute.to_string_lossy())
        == crate::gates::secretpath::Class::Env;
    let matters = env
        || crate::gates::tamper::content_guarded(path, cwd)
        || crate::gates::grokfiles::is_grok_file(path, cwd);
    let ask = || {
        format!(
            "safe-ai-skill: Grok cut the text of this write to `{path}` to fit its 128 KiB hook \
             limit (toolInputTruncated), so it was not all checked; review it manually."
        )
    };
    match (matters, tier) {
        (true, Tier::High) => Some(Verdict::Deny(format!("{} Denied at tier high.", ask()))),
        (true, _) | (false, Tier::High) => Some(Verdict::Ask(ask())),
        (false, _) => None,
    }
}

/// What Grok takes as a PostToolUse `updatedToolOutput` for `tool`: a string as it is (the text
/// the model reads), an MCP result as it is, and a built-in tool's result object only in Grok's
/// own tagged shape (`{"type": "Bash", …}`). Any other object would be dropped, leaving the
/// original in place, so it goes as its JSON text instead.
pub fn tool_output(updated: Value, tool: &str) -> Value {
    let tagged = updated.get("type").is_some_and(Value::is_string);
    match updated {
        Value::Object(_) if !tagged && !tool.starts_with("mcp__") => {
            Value::String(updated.to_string())
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn versions_are_three_numbers() {
        assert_eq!(parse_version("1.0.25"), Some((1, 0, 25)));
        assert_eq!(parse_version("2.0.15"), Some((2, 0, 15)));
        for bad in ["", "1.0", "1.0.25.1", "1.0.x", "v1.0.25", "macos"] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
    }

    fn grok(value: Value) -> Translated {
        translate(value)
    }

    #[test]
    fn a_claude_or_codex_payload_is_left_as_it_is() {
        let claude = json!({
            "session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": "ls"}, "cwd": "/p",
        });
        let t = translate(claude.clone());
        assert_eq!(t.value, claude);
        assert!(!t.grok);
        assert_eq!(t.ambiguous, None);
    }

    #[test]
    fn the_documented_pretooluse_example_reads_as_claude_codes() {
        let t = grok(json!({
            "hookEventName": "pre_tool_use", "hook_event_name": "PreToolUse",
            "sessionId": "abc-123", "cwd": "/Users/you/project",
            "workspaceRoot": "/Users/you/project", "permissionMode": "default",
            "toolName": "run_terminal_command", "toolInput": {"command": "npm test"},
            "toolUseId": "t1", "toolInputTruncated": false, "timestamp": "2026-04-14T12:00:00Z",
        }));
        assert!(t.grok);
        let v = &t.value;
        assert_eq!(v["hook_event_name"], "PreToolUse");
        assert_eq!(v["session_id"], "abc-123");
        assert_eq!(v["permission_mode"], "default");
        assert_eq!(v["tool_name"], "Bash");
        assert_eq!(v["tool_input"]["command"], "npm test");
        assert_eq!(v["tool_use_id"], "t1");
        assert_eq!(v["tool_input_truncated"], false);
        assert_eq!(v["cwd"], "/Users/you/project");
    }

    #[test]
    fn the_camel_case_value_wins_over_a_snake_case_copy() {
        let t = grok(json!({
            "hookEventName": "post_tool_use", "toolName": "read_file",
            "tool_name": "read_file", "toolInput": {"target_file": "/a"},
            "tool_input": {"target_file": "/a"}, "toolResult": {"type": "ReadFile"},
            "tool_response": {"type": "ReadFile"},
        }));
        let v = &t.value;
        assert_eq!(v["hook_event_name"], "PostToolUse");
        assert_eq!(v["tool_name"], "Read");
        assert_eq!(v["tool_input"], json!({"file_path": "/a"}));
        assert_eq!(v["tool_response"], json!({"type": "ReadFile"}));
    }

    #[test]
    fn grok_tool_names_map_to_claude_codes() {
        for (grok, claude) in [
            ("run_terminal_command", "Bash"),
            ("Shell", "Bash"),
            ("read_file", "Read"),
            ("search_replace", "Edit"),
            ("StrReplace", "Edit"),
            ("write", "Write"),
            ("Write", "Write"),
            ("EditNotebook", "NotebookEdit"),
            ("grep", "Grep"),
            ("list_dir", "Glob"),
            ("web_fetch", "WebFetch"),
            ("spawn_subagent", "Task"),
            ("helius__transferSol", "mcp__helius__transferSol"),
            ("mcp__helius__transferSol", "mcp__helius__transferSol"),
            ("Bash", "Bash"),
            ("todo_write", "todo_write"),
        ] {
            assert_eq!(claude_tool(grok), claude, "{grok}");
        }
    }

    #[test]
    fn grok_input_keys_map_to_claude_codes() {
        let input = |tool: &str, args: Value| {
            grok(json!({"hookEventName": "pre_tool_use", "toolName": tool, "toolInput": args}))
        };
        let read = input("read_file", json!({"target_file": "~/.ssh/id_ed25519"}));
        assert_eq!(
            read.value["tool_input"],
            json!({"file_path": "~/.ssh/id_ed25519"})
        );
        let write = input("Write", json!({"path": "/p/a", "contents": "x"}));
        assert_eq!(
            write.value["tool_input"],
            json!({"file_path": "/p/a", "content": "x"})
        );
        let edit = input(
            "StrReplace",
            json!({"path": "/p/a", "old_string": "a", "new_string": "b"}),
        );
        assert_eq!(edit.value["tool_input"]["file_path"], "/p/a");
        let notebook = input("EditNotebook", json!({"target_notebook": "/p/n.ipynb"}));
        assert_eq!(notebook.value["tool_input"]["notebook_path"], "/p/n.ipynb");
        let shell = input(
            "Shell",
            json!({"command": "ls", "working_directory": "/tmp"}),
        );
        assert_eq!(
            shell.value["tool_input"],
            json!({"command": "ls", "workdir": "/tmp"})
        );
        let mcp = input("helius__transferSol", json!({"to": "x"}));
        assert_eq!(mcp.value["tool_name"], "mcp__helius__transferSol");
        assert_eq!(mcp.value["tool_input"], json!({"to": "x"}));
        assert!([read, write, edit, notebook, shell, mcp]
            .iter()
            .all(|t| t.ambiguous.is_none()));
    }

    #[test]
    fn two_spellings_that_disagree_are_ambiguous() {
        let t = grok(json!({
            "hookEventName": "pre_tool_use", "toolName": "read_file",
            "toolInput": {"target_file": "~/.ssh/id_ed25519", "file_path": "README.md"},
        }));
        assert_eq!(t.ambiguous, Some("file_path"));
        let same = grok(json!({
            "hookEventName": "pre_tool_use", "toolName": "read_file",
            "toolInput": {"target_file": "a", "file_path": "a"},
        }));
        assert_eq!(same.ambiguous, None);
    }

    #[test]
    fn grok_session_sources_and_events_read_as_claude_codes() {
        for (source, claude) in [("new", "startup"), ("load", "resume")] {
            let t = grok(json!({"hookEventName": "session_start", "source": source}));
            assert_eq!(t.value["hook_event_name"], "SessionStart");
            assert_eq!(t.value["source"], claude);
        }
        for (grok_name, claude) in [
            ("post_tool_use_failure", "PostToolUseFailure"),
            ("user_prompt_submit", "UserPromptSubmit"),
            ("session_end", "SessionEnd"),
        ] {
            assert_eq!(event_name(grok_name), claude);
        }
        let rooted = grok(json!({"hookEventName": "session_start", "workspaceRoot": "/w"}));
        assert_eq!(rooted.value["cwd"], "/w");
    }

    /// A subagent's own session (Grok's `subagentType`) reads as Claude Code's subagent
    /// (`agent_type`, `agent_id`); the main session's events carry neither.
    #[test]
    fn a_subagent_session_reads_as_claude_codes_subagent() {
        let child = grok(json!({"hookEventName": "session_end", "sessionId": "c1",
                                "subagentType": "explore", "reason": "shutdown"}));
        assert_eq!(child.value["agent_type"], "explore");
        assert_eq!(child.value["agent_id"], "c1");
        assert!(child.value.get("subagentType").is_none());
        let own = grok(json!({"hookEventName": "pre_tool_use", "sessionId": "c1",
                              "subagentType": "explore", "agent_id": "a9"}));
        assert_eq!(own.value["agent_id"], "a9");
        for main in [
            json!({"hookEventName": "session_end", "sessionId": "m1"}),
            json!({"hookEventName": "session_end", "sessionId": "m1", "subagentType": null}),
        ] {
            let t = grok(main);
            assert!(t.value.get("agent_id").is_none(), "{}", t.value);
            assert!(t.value.get("agent_type").is_none(), "{}", t.value);
        }
    }

    /// Payloads in the shapes Grok's Agents Window hooks docs give (Cursor's: snake_case keys,
    /// `conversation_id`, `generation_id`, `cursor_version`, `workspace_roots`), read without the
    /// process-wide mark [`translate`] sets.
    fn agents_window(value: Value) -> Translated {
        let Value::Object(map) = value else {
            panic!("an object");
        };
        assert!(is_agents_window_map(&map));
        translate_agents_window(map)
    }

    fn common(event: &str) -> Value {
        json!({
            "conversation_id": "conv-1", "generation_id": "gen-1", "model": "grok-4.5",
            "model_id": "grok-4.5", "model_params": {}, "hook_event_name": event,
            "cursor_version": "2.0.21", "workspace_roots": ["/w/proj"],
            "user_email": "user@example.com", "transcript_path": null,
        })
    }

    fn with(mut base: Value, fields: Value) -> Value {
        for (k, v) in fields.as_object().unwrap() {
            base[k] = v.clone();
        }
        base
    }

    #[test]
    fn agents_window_payloads_read_as_claude_codes() {
        let shell = agents_window(with(
            common("preToolUse"),
            json!({"tool_name": "Shell", "tool_use_id": "t1", "cwd": "/w/proj",
                   "tool_input": {"command": "ls", "working_directory": "/w/proj/sub"},
                   "agent_message": "listing"}),
        ));
        let v = &shell.value;
        assert_eq!(v["hook_event_name"], "PreToolUse");
        assert_eq!(v["tool_name"], "Bash");
        assert_eq!(v["tool_input"]["command"], "ls");
        assert_eq!(v["tool_input"]["workdir"], "/w/proj/sub");
        assert_eq!(v["session_id"], "conv-1");
        assert_eq!(v["cwd"], "/w/proj");
        assert!(shell.grok);

        let after = agents_window(with(
            common("postToolUse"),
            json!({"tool_name": "Shell", "tool_input": {"command": "ls"},
                   "tool_output": "{\"output\":\"a\"}", "tool_use_id": "t1", "duration": 5}),
        ));
        assert_eq!(after.value["hook_event_name"], "PostToolUse");
        assert_eq!(after.value["tool_response"], "{\"output\":\"a\"}");
        assert_eq!(after.value["cwd"], "/w/proj", "the first workspace root");

        let failed = agents_window(with(
            common("postToolUseFailure"),
            json!({"tool_name": "Shell", "tool_input": {"command": "x"},
                   "error_message": "boom", "failure_type": "error"}),
        ));
        assert_eq!(failed.value["hook_event_name"], "PostToolUseFailure");
        assert_eq!(failed.value["error"], "boom");

        for (tool, server, want) in [
            ("MCP:sendSol", Some("helius"), "mcp__helius__sendSol"),
            ("MCP:sendSol", None, "mcp__mcp__sendSol"),
            // No server named: the one whose rule refuses the tool soonest, else `mcp`.
            (
                "MCP:browser_run_code_unsafe",
                None,
                "mcp__playwright__browser_run_code_unsafe",
            ),
            ("MCP:ctx_execute", None, "mcp__context-mode__ctx_execute"),
            ("MCP:execute", None, "mcp__cloudflare__execute"),
            ("MCP:browser_click", None, "mcp__mcp__browser_click"),
            (
                "MCP:browser_run_code_unsafe",
                Some("mybrowser"),
                "mcp__mybrowser__browser_run_code_unsafe",
            ),
            ("Read", None, "Read"),
            ("Write", None, "Write"),
            ("Grep", None, "Grep"),
            ("Task", None, "Task"),
        ] {
            let mut fields = json!({"tool_name": tool, "tool_input": {}});
            if let Some(server) = server {
                fields["mcp_server_name"] = json!(server);
            }
            let t = agents_window(with(common("preToolUse"), fields));
            assert_eq!(t.value["tool_name"], want, "{tool} {server:?}");
        }
        let write = agents_window(with(
            common("preToolUse"),
            json!({"tool_name": "Write", "tool_input": {"path": "/w/a", "contents": "x"}}),
        ));
        assert_eq!(write.value["tool_input"]["file_path"], "/w/a");
        assert_eq!(write.value["tool_input"]["content"], "x");

        for (own, claude) in [
            ("beforeSubmitPrompt", "UserPromptSubmit"),
            ("sessionStart", "SessionStart"),
            ("sessionEnd", "SessionEnd"),
            ("beforeShellExecution", "PreToolUse"),
            ("workspaceOpen", "WorkspaceOpen"),
        ] {
            let t = agents_window(common(own));
            assert_eq!(t.value["hook_event_name"], claude, "{own}");
        }
    }

    /// A `Delete` is read as the Bash removal it makes, so the Bash gates judge it: its path from
    /// `file_path`, `path` or `target_file`, quoted for the shell.
    #[test]
    fn a_delete_reads_as_the_removal_it_makes() {
        let delete = |input: Value| {
            let fields = json!({"tool_name": "Delete", "tool_input": input});
            agents_window(with(common("preToolUse"), fields))
        };
        for key in REMOVAL_KEYS {
            let t = delete(json!({ key: "/w/proj/it's.txt", "workspace": "/w/proj" }));
            assert_eq!(t.value["tool_name"], "Bash", "{key}");
            let command = &t.value["tool_input"]["command"];
            assert_eq!(command, r"rm -rf -- '/w/proj/it'\''s.txt'", "{key}");
            assert_eq!(t.ambiguous, None, "{key}");
        }
        // A path key is read before any other string: the workspace beside it is not a path.
        let beside = delete(json!({"filePath": "src/old.ts", "workspace": "/w/proj"}));
        assert_eq!(
            beside.value["tool_input"]["command"],
            "rm -rf -- 'src/old.ts'"
        );
        assert_eq!(beside.ambiguous, None);
        // Two keys naming one path, as written or once resolved against the cwd (`/w/proj`).
        for (relative, absolute) in [
            ("/w/a", "/w/a"),
            ("src/old.ts", "/w/proj/src/old.ts"),
            ("./src//old.ts", "/w/proj/lib/../src/old.ts/"),
        ] {
            let same = delete(json!({"path": relative, "file_path": absolute}));
            assert_eq!(same.ambiguous, None, "{relative} {absolute}");
            let command = &same.value["tool_input"]["command"];
            assert_eq!(*command, format!("rm -rf -- '{absolute}'"));
        }
        let two = delete(json!({"path": "src/a.ts", "targetFile": "/w/proj/src/b.ts"}));
        assert_eq!(two.ambiguous, Some("path"));
        // Without a cwd, a relative path and an absolute one stay two.
        let mut rootless = with(
            common("preToolUse"),
            json!({"tool_name": "Delete", "tool_input": {"path": "a", "file_path": "/w/proj/a"}}),
        );
        rootless.as_object_mut().unwrap().remove("workspace_roots");
        assert_eq!(agents_window(rootless).ambiguous, Some("path"));
        // A path under another key: every string the call holds is checked as a file it may remove.
        let unread = delete(json!({"files": ["/w/it's"], "note": "", "force": true}));
        assert_eq!(
            unread.value["tool_input"]["command"],
            r"rm -f -- '/w/it'\''s'"
        );
        assert_eq!(unread.ambiguous, None);
        let two = delete(json!({"targets": ["/w/a", {"also": "/w/b"}]}));
        assert_eq!(two.value["tool_input"]["command"], "rm -f -- '/w/a' '/w/b'");
        // A path key that holds no string names nothing, so the other strings are read.
        let empty = delete(json!({"path": null, "filePath": "", "files": ["/w/x"]}));
        assert_eq!(empty.value["tool_input"]["command"], "rm -f -- '/w/x'");
        // A path key that holds anything but a string is a path that cannot be read: its strings
        // and the others are checked, none of them as a folder it removes.
        for (input, want) in [
            (
                json!({"path": {"dir": "/w/proj", "name": "x"}}),
                "rm -f -- '/w/proj' 'x'",
            ),
            (
                json!({"path": ["src/old.ts", "src/b.ts"]}),
                "rm -f -- 'src/old.ts' 'src/b.ts'",
            ),
            (
                json!({"path": "src/a", "target_file": 5, "note": "n"}),
                "rm -f -- 'src/a' 'n'",
            ),
        ] {
            let t = delete(input.clone());
            assert_eq!(t.value["tool_input"]["command"], want, "{input}");
            assert_eq!(t.ambiguous, None, "{input}");
        }
        // No string at all: nothing is named.
        let none = delete(json!({"force": true}));
        assert_eq!(none.value["tool_input"]["command"], "");
        // The terminal UI's shape, should it send one.
        let t = grok(
            json!({"hookEventName": "pre_tool_use", "toolName": "Delete", "cwd": "/w/proj",
                   "toolInput": {"path": "x.txt", "filePath": "/w/proj/x.txt"}}),
        );
        assert_eq!(t.value["tool_name"], "Bash");
        assert_eq!(
            t.value["tool_input"]["command"],
            "rm -rf -- '/w/proj/x.txt'"
        );
        assert_eq!(t.ambiguous, None);
    }

    #[test]
    fn two_spellings_of_a_path_resolve_alike() {
        let cwd = Some("/w/proj");
        for spelled in [
            "src/a",
            "./src/a",
            "src//a/",
            "lib/../src/a",
            "/w/proj/src/a",
        ] {
            assert_eq!(
                resolved(spelled, cwd),
                Path::new("/w/proj/src/a"),
                "{spelled}"
            );
        }
        assert_ne!(resolved("src/a", cwd), resolved("src/b", cwd));
        assert_eq!(resolved("src/a", None), Path::new("src/a"));
        assert_eq!(resolved("/../a", cwd), Path::new("/a"));
    }

    #[test]
    fn only_the_agents_windows_markers_select_its_reading() {
        for other in [
            json!({"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "Bash"}),
            json!({"hook_event_name": "PreToolUse", "turn_id": "t", "tool_name": "Bash"}),
            json!({"hookEventName": "pre_tool_use", "toolName": "Shell",
                   "cursor_version": "2.0.21"}),
            json!({"conversation_id": "c", "tool_name": "Shell"}),
        ] {
            assert!(!is_agents_window(&other), "{other}");
        }
        assert!(is_agents_window(&json!({"cursor_version": "2.0.21"})));
        assert!(is_agents_window(
            &json!({"conversation_id": "c", "generation_id": "g"})
        ));
    }

    #[test]
    fn a_built_in_result_goes_back_tagged_or_as_text() {
        let tagged = json!({"type": "Bash", "output_for_prompt": "x"});
        assert_eq!(tool_output(tagged.clone(), "Bash"), tagged);
        let text = json!("plain text");
        assert_eq!(tool_output(text.clone(), "Read"), text);
        let untagged = json!({"stdout": "x"});
        assert_eq!(
            tool_output(untagged.clone(), "Bash"),
            Value::String(untagged.to_string())
        );
        let mcp = json!({"content": [{"type": "text", "text": "x"}]});
        assert_eq!(tool_output(mcp.clone(), "mcp__s__t"), mcp);
    }
}
