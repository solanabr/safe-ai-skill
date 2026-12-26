//! Writes to env files by tier (solana-ai-kit's model, #16).
//!
//! | Write                                              | Off | Relaxed | Medium | High |
//! |----------------------------------------------------|-----|---------|--------|------|
//! | project `.env` / `.env.*` ([`envread::is_project_env`]) | n/o | n/o | deny | n/o  |
//! | other env files (`.envrc`, `*.env`, `.dev.vars`, outside the project) | n/o | n/o | deny | deny |
//! | a redaction marker written into any env file       | deny | deny   | deny   | deny |
//! | a redaction marker in place of a value, in any other file but docs ([`decide_marker_write`]) | deny | deny | deny | deny |
//!
//! A write is Write/Edit/MultiEdit/NotebookEdit to the file ([`decide_file`]), an agent's
//! `safe-ai-skill env set|unset` ([`decide_cli`]), and a Bash command that moves, removes,
//! overwrites or edits it in place ([`bash_write`], from `creddump`: `rm`, `mv`, `cp` onto it,
//! `>`/`>>`, `tee`, `truncate`, `dd of=`, `sed -i`, `perl -i`, interpreter code naming it with a
//! write call, [`code_writes`]). Medium denies rather than asks: an ask is walked around by
//! `python3 -c`, `perl -pi` or `sed -i`. High leaves writes open, as the kit does: the model can
//! no longer read the file back. Bash coverage is a tripwire; the sandbox's `denyWrite` is the
//! control. `env keys` and `env init-schema` are never gated. `decide_cli` recognises
//! `safe-ai-skill env set|unset` in command position: after `;`/`&&`/`|`/`$(`, assignments and
//! the usual wrappers (`sudo`, `env -u X`, `timeout 5`, `xargs`, `npx`, …), and inside
//! `sh -c '…'` / `eval`.
//!
//! Call lines (shared files): `main::cmd_gate_tamper` ([`decide_file`]),
//! `main::cmd_gate_bash_secrets` ([`decide_cli`]) and `creddump::inspect` ([`bash_write`]).

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::context::tokenize;
use crate::gate::Verdict;
use crate::gates::envread;
use crate::gates::secretpath::{self, Class};
use crate::policy::tier::Tier;
use crate::policy::Policy;
use crate::redact;

/// How deep `sh -c` / `eval` nesting is followed.
const MAX_NESTING: usize = 4;

/// Lowercase write calls in interpreter code (Python, Node, Deno, Ruby, PHP), tied to a call
/// rather than a bare token: `stdout.write` and `print('w', …)` are not writes.
const CODE_WRITE_CALLS: &[&str] = &[
    ".write_text(",
    ".write_bytes(",
    "writefile",
    "appendfile",
    "createwritestream",
    "set_key(",
    "unset_key(",
    "os.replace(",
    "os.rename(",
    "os.remove(",
    "os.unlink(",
    "os.truncate(",
    "shutil.copy",
    "shutil.move",
    "fs.rm",
    "fs.unlink",
    "fs.rename",
    "fs.copyfile",
    "fs.truncate",
    "file.write(",
    "io.write(",
    "file_put_contents(",
    "deno.writetextfile",
    "deno.writefile",
    "deno.remove(",
    "deno.rename(",
    "o_wronly",
    "o_rdwr",
    "o_append",
    "o_trunc",
];

/// Whether interpreter `code` shows a file write: a write call ([`CODE_WRITE_CALLS`]) or an
/// `open(…)` (also `File.open`, `fopen`, Perl `open F, …`) whose mode string writes (`w`,
/// `a`, `x`, `+`, or Perl's `>`, `>>`, `+<`). Code that names an env file and writes is an env
/// write (it may also read it). Callers pass the code strings only.
pub fn code_writes(code: &str) -> bool {
    let lower = code.to_ascii_lowercase();
    if CODE_WRITE_CALLS.iter().any(|m| lower.contains(m)) {
        return true;
    }
    lower.match_indices("open").any(|(i, m)| {
        let after = &lower[i.saturating_add(m.len())..];
        let args = after.trim_start_matches([' ', '(']);
        let segment = args.split([')', ';', '\n']).next().unwrap_or("");
        quoted_strings(segment).any(|q| {
            let q = q.trim();
            q.starts_with('>')
                || q.starts_with("+<")
                || (!q.is_empty()
                    && q.len() <= 4
                    && q.chars().all(|c| "rwaxbtu+".contains(c))
                    && q.chars().any(|c| "wax+".contains(c)))
        })
    })
}

/// The contents of the single- and double-quoted strings in `text`.
fn quoted_strings(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        let start = rest.find(['\'', '"'])?;
        let quote = rest[start..].chars().next()?;
        let body = &rest[start.saturating_add(1)..];
        let Some(end) = body.find(quote) else {
            rest = "";
            return None;
        };
        let found = &body[..end];
        rest = &body[end.saturating_add(1)..];
        Some(found)
    })
}

/// Whether the env-write rule denies a write to an env file at `tier`: Medium for a project
/// env file, Medium and High for any other env file.
fn denies(project: bool, tier: Tier) -> bool {
    tier == Tier::Medium || (!project && tier == Tier::High)
}

/// The verdict for a Write|Edit|MultiEdit|NotebookEdit `tool_input`; `None` is no opinion.
pub fn decide_file(
    tool_input: Option<&Value>,
    cwd: &Path,
    policy: &Policy,
    tier: Tier,
) -> Option<Verdict> {
    let _ = policy;
    let input = tool_input?.as_object()?;
    let file = ["file_path", "notebook_path"]
        .iter()
        .find_map(|k| input.get(*k).and_then(Value::as_str))?;
    if is_dotenv_keys_target(file, cwd) {
        return Some(Verdict::Deny(
            "safe-ai-skill: this is a dotenvx private-key file (`.env.keys`): key material, so agent writes, edits and removal are denied at every tier. Edit it yourself.".to_string(),
        ));
    }
    if !is_env_target(file, cwd) {
        return decide_marker_write(input, file, cwd);
    }
    if let Some(reason) = envread::key_material_reason(file, cwd) {
        return Some(Verdict::Deny(reason));
    }
    let label = Path::new(file)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".env".to_string());
    // At every tier: a redaction marker written into an env file replaces a real secret with
    // the marker (the model saw a pattern-redacted Read and copied it back).
    if writes_redaction_marker(input) {
        return Some(Verdict::Deny(format!(
            "safe-ai-skill: this write would put a redaction marker (`***REDACTED:…***` / `«redacted:…»`) into {label}, overwriting a real secret. Edit only the lines you need, or ask the user to set the value: `printf %s '<value>' | safe-ai-skill env set {label} KEY`."
        )));
    }
    let project = envread::is_project_env(file, cwd);
    if !denies(project, tier) {
        return None;
    }
    Some(Verdict::Deny(format!(
        "safe-ai-skill: tier {} denies agent writes to {} ({label}). Ask the user to edit it, or to set a value in their own terminal: `printf %s '<value>' | safe-ai-skill env set {label} KEY`. `safe-ai-skill env keys {label}` lists the keys.",
        tier.label(),
        what(project)
    )))
}

/// `project env files` or `env files outside the project's .env/.env.*` for a reason.
fn what(project: bool) -> &'static str {
    if project {
        "project env files"
    } else {
        "env files other than the project's .env/.env.*"
    }
}

/// The verdict for a Bash `command` that may run `safe-ai-skill env set|unset`; `None` is no
/// opinion.
pub fn decide_cli(command: &str, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict> {
    let _ = policy;
    if tier < Tier::Medium {
        return None;
    }
    let (action, file) = env_write_action(command, 0)?;
    let project = file
        .as_deref()
        .is_none_or(|f| envread::is_project_env(f, cwd));
    if !denies(project, tier) {
        return None;
    }
    Some(Verdict::Deny(format!(
        "safe-ai-skill: tier {} denies agent writes to {} (`safe-ai-skill env {action}`). Ask the user to run it in their own terminal (`printf %s '<value>' | safe-ai-skill env set FILE KEY`), or to edit the file. `safe-ai-skill env keys FILE` still works.",
        tier.label(),
        what(project)
    )))
}

/// The verdict for a Bash command that moves, removes, overwrites or edits in place the env file
/// `label` ([`envread::is_project_env`] says `project`): a write, by the tier.
pub fn bash_write(label: &str, project: bool, tier: Tier) -> Option<Verdict> {
    if !denies(project, tier) {
        return None;
    }
    Some(Verdict::Deny(format!(
        "safe-ai-skill: tier {} denies agent writes to {} ({label} would be moved, removed, overwritten or edited in place). Ask the user to do it in their own terminal. `safe-ai-skill env keys {label}` lists the keys.",
        tier.label(),
        what(project)
    )))
}

/// Longest file [`decide_marker_write`] compares; larger code and config is generated.
const MARKER_SCAN_BYTES: u64 = 1024 * 1024;

/// Line pairs [`marker_over_value`] compares at most; past it the write has no opinion.
const MARKER_PAIRS: usize = 1_000_000;

/// The first words of a `.txt` file that is documentation (`README.txt`, `LICENSE-MIT.txt`).
const DOC_NAMES: &[&str] = &[
    "authors",
    "changelog",
    "changes",
    "contributing",
    "contributors",
    "copying",
    "credits",
    "licence",
    "license",
    "news",
    "notes",
    "notice",
    "readme",
    "release",
];

/// The verdict on a write to a file that is not an env file: a deny, at every tier, when it puts
/// a redaction marker where the file has a value ([`marker_over_value`]). The agent saw the value
/// redacted in a tool result and copied the marker back (`wallet = "«redacted:ANCHOR_WALLET»"`,
/// `declare_id!("«redacted:PROGRAM_ID»")`), which would destroy it. A new file, a newly added
/// line, a line that already held a marker, a marker over a placeholder that holds no letter or
/// digit (`…`), and docs ([`is_doc`]) have no opinion, so tests and tools that work with markers
/// can be written.
fn decide_marker_write(
    input: &serde_json::Map<String, Value>,
    file: &str,
    cwd: &Path,
) -> Option<Verdict> {
    if is_doc(file) || !writes_redaction_marker(input) {
        return None;
    }
    let path = expand(file, cwd);
    if !std::fs::metadata(&path).is_ok_and(|m| m.is_file()) {
        return None;
    }
    let before = crate::policy::tier::read_bounded(&path, MARKER_SCAN_BYTES)?;
    let marker = marker_over_value(&before, &written(input, &before)?, cwd)?;
    let label = Path::new(file)
        .file_name()
        .map_or_else(|| file.to_string(), |n| n.to_string_lossy().into_owned());
    Some(Verdict::Deny(format!(
        "safe-ai-skill: this write would replace a value in {label} with the redaction marker `{marker}`. A marker is what redaction showed you, not the value, so writing it back would destroy the value. Re-read the file and use the real value, or leave that line out of your edit if it is still redacted; write a placeholder only to drop the value on purpose."
    )))
}

/// Whether `file` is prose that may quote a marker: `.md`, `.rst`, `.adoc`, or a `.txt` with a
/// documentation name ([`DOC_NAMES`]). Any other `.txt` is data or config (`requirements.txt`,
/// `CMakeLists.txt`, `seed.txt`).
fn is_doc(file: &str) -> bool {
    let name = file
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(file)
        .to_ascii_lowercase();
    match name.rsplit_once('.') {
        Some((_, "md" | "rst" | "adoc")) => true,
        Some((stem, "txt")) => stem
            .split(['-', '_', '.', ' '])
            .next()
            .is_some_and(|word| DOC_NAMES.contains(&word)),
        _ => false,
    }
}

/// What a Write, Edit or MultiEdit leaves of a file that now reads `before`; `None` when an edit
/// does not apply, so nothing is written.
fn written(input: &serde_json::Map<String, Value>, before: &str) -> Option<String> {
    if let Some(content) = input.get("content").and_then(Value::as_str) {
        return Some(content.to_string());
    }
    let edits: Vec<_> = match input.get("edits").and_then(Value::as_array) {
        Some(edits) => edits.iter().filter_map(Value::as_object).collect(),
        None => vec![input],
    };
    let mut text = before.to_string();
    for edit in edits {
        let old = edit.get("old_string")?.as_str()?;
        let new = edit.get("new_string")?.as_str()?;
        if old.is_empty() || !text.contains(old) {
            return None;
        }
        text = if edit.get("replace_all").and_then(Value::as_bool) == Some(true) {
            text.replace(old, new)
        } else {
            text.replacen(old, new, 1)
        };
    }
    Some(text)
}

/// The redaction marker that takes the place of a value when a file that reads `before` comes to
/// read `after`. A line that holds a marker is new, and either:
/// - the same line with a value in the marker's place ([`reads_as`]), and no marker, is gone; or
/// - it is how redaction shows `before` ([`redact::scrub_response`], the Read tool's view), and
///   `after` shows it no more often, so the value behind it is gone. This covers a value that
///   fills its line or spans several (a recovery phrase, a key array, a PEM block).
///
/// Lines are compared as [`tidy_lines`] reads them.
fn marker_over_value(before: &str, after: &str, cwd: &Path) -> Option<String> {
    let (old, new) = (tidy_lines(before), tidy_lines(after));
    let marked = |line: &str| !redact::markers(line).is_empty();
    let mut added = surplus(&new, &old);
    added.retain(|line| marked(line));
    let mut gone = surplus(&old, &new);
    gone.retain(|line| !marked(line));
    if added.is_empty() || gone.is_empty() {
        return None;
    }
    let replaced = added
        .iter()
        .take(MARKER_PAIRS / gone.len() + 1)
        .find(|line| gone.iter().any(|value| reads_as(line, value)));
    let line = replaced.copied().or_else(|| {
        let values = crate::env::values::load(cwd);
        let shown = |text: &str| {
            let text = Value::String(text.to_string());
            let view = redact::scrub_response(&text, &values).unwrap_or(text);
            tidy_lines(view.as_str().unwrap_or_default())
        };
        let (shown_before, shown_after) = (shown(before), shown(after));
        let (times_before, times_after) = (counts(&shown_before), counts(&shown_after));
        added.iter().copied().find(|line| {
            times_before
                .get(line)
                .is_some_and(|n| times_after.get(line).is_none_or(|m| m <= n))
        })
    })?;
    redact::markers(line)
        .into_iter()
        .next()
        .map(|r| line[r].to_string())
}

/// The lines of `text` that hold more than blanks, without indentation, repeated blanks or a
/// trailing comma or semicolon.
fn tidy_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(|line| {
            let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
            line.trim_end_matches([',', ';']).to_string()
        })
        .filter(|line| !line.is_empty())
        .collect()
}

/// How often each line occurs.
fn counts(lines: &[String]) -> std::collections::HashMap<&str, usize> {
    let mut counts = std::collections::HashMap::new();
    for line in lines {
        *counts.entry(line.as_str()).or_default() += 1;
    }
    counts
}

/// The lines of `lines` beyond those `other` holds too, counting repeats.
fn surplus<'a>(lines: &'a [String], other: &[String]) -> Vec<&'a str> {
    let mut left = counts(other);
    lines
        .iter()
        .map(String::as_str)
        .filter(|line| match left.get_mut(line) {
            Some(n) if *n > 0 => {
                *n -= 1;
                false
            }
            _ => true,
        })
        .collect()
}

/// Whether `value` is `line` with some text in the place of each of its markers, and that text
/// could be a value: at least one piece holds a letter or a digit. A line that is only markers says
/// nothing about what stood there, and a placeholder such as `…` stands for no value.
fn reads_as(line: &str, value: &str) -> bool {
    let mut texts = Vec::new();
    let mut from = 0usize;
    for marker in redact::markers(line) {
        texts.push(&line[from..marker.start]);
        from = marker.end;
    }
    let last = &line[from..];
    if last.trim().is_empty() && texts.iter().all(|t| t.trim().is_empty()) {
        return false;
    }
    let Some((first, middle)) = texts.split_first() else {
        return false;
    };
    let Some(mut rest) = value
        .strip_prefix(first)
        .and_then(|rest| rest.strip_suffix(last))
    else {
        return false;
    };
    let mut replaced = Vec::with_capacity(texts.len());
    for text in middle {
        let Some((skip, _)) = rest.char_indices().nth(1) else {
            return false;
        };
        let Some(at) = rest[skip..].find(text) else {
            return false;
        };
        replaced.push(&rest[..skip + at]);
        rest = &rest[skip + at + text.len()..];
    }
    replaced.push(rest);
    !rest.is_empty()
        && replaced
            .iter()
            .any(|piece| piece.chars().any(char::is_alphanumeric))
}

/// Whether the new text of a Write (`content`), Edit (`new_string`), MultiEdit
/// (`edits[].new_string`) or NotebookEdit (`new_source`) holds a redaction marker.
fn writes_redaction_marker(input: &serde_json::Map<String, Value>) -> bool {
    let marked = |v: Option<&Value>| {
        v.and_then(Value::as_str)
            .is_some_and(redact::contains_marker)
    };
    marked(input.get("content"))
        || marked(input.get("new_string"))
        || marked(input.get("new_source"))
        || input
            .get("edits")
            .and_then(Value::as_array)
            .is_some_and(|edits| edits.iter().any(|e| marked(e.get("new_string"))))
}

/// Whether `file` (absolute, or relative to `cwd`), by its name or the file it resolves to, is
/// a dotenvx private-key file ([`envread::is_dotenv_keys_name`]).
fn is_dotenv_keys_target(file: &str, cwd: &Path) -> bool {
    let raw = expand(file, cwd);
    let mut candidates = vec![raw.clone()];
    if let Some(real) = resolve(&raw) {
        candidates.push(real);
    }
    candidates.iter().any(|p| {
        p.file_name()
            .is_some_and(|n| envread::is_dotenv_keys_name(&n.to_string_lossy()))
    })
}

/// Whether `file` (absolute, or relative to `cwd`) is an env-class file, by its name or, for an
/// existing path or symlink, by the file it resolves to. The Solana CLI config (env class for
/// reads) is not a write target here.
fn is_env_target(file: &str, cwd: &Path) -> bool {
    let raw = expand(file, cwd);
    let mut candidates = vec![raw.clone()];
    if let Some(real) = resolve(&raw) {
        candidates.push(real);
    }
    candidates.iter().any(|path| {
        let text = path.to_string_lossy();
        secretpath::classify(&text) == Class::Env
            && !text
                .replace('\\', "/")
                .to_ascii_lowercase()
                .ends_with("/.config/solana/cli/config.yml")
    })
}

fn expand(file: &str, cwd: &Path) -> PathBuf {
    let file = file.trim();
    if let (Some(rest), Some(home)) = (file.strip_prefix("~/"), std::env::var_os("HOME")) {
        return PathBuf::from(home).join(rest);
    }
    let path = PathBuf::from(file);
    if path.is_absolute() {
        path
    } else {
        cwd.join(path)
    }
}

/// The canonical path of `path`, or of its parent joined with its name when it does not exist.
fn resolve(path: &Path) -> Option<PathBuf> {
    if let Ok(real) = crate::localfs::canonicalize(path) {
        return Some(real);
    }
    let parent = crate::localfs::canonicalize(path.parent()?).ok()?;
    Some(parent.join(path.file_name()?))
}

/// `set` or `unset` (with the FILE operand, when given) when `command` runs
/// `safe-ai-skill env set|unset` in command position.
type Action = (&'static str, Option<String>);

/// See [`Action`].
fn env_write_action(command: &str, depth: usize) -> Option<Action> {
    if depth > MAX_NESTING {
        return None;
    }
    segments(command)
        .iter()
        .find_map(|seg| segment_action(&tokenize(seg), depth))
}

/// Split `command` at unquoted `;`, `&`, `|`, newlines, parentheses and backticks (so `$(…)`
/// and `` `…` `` bodies become segments of their own). Quotes are kept for [`tokenize`].
fn segments(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in command.chars() {
        if escaped {
            current.push(c);
            escaped = false;
            continue;
        }
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\' && q == '"' {
                    escaped = true;
                }
                current.push(c);
            }
            None => match c {
                '\\' => {
                    escaped = true;
                    current.push(c);
                }
                '\'' | '"' => {
                    quote = Some(c);
                    current.push(c);
                }
                ';' | '&' | '|' | '\n' | '(' | ')' | '`' => {
                    out.push(std::mem::take(&mut current));
                }
                _ => current.push(c),
            },
        }
    }
    out.push(current);
    out.retain(|s| !s.trim().is_empty());
    out
}

/// The action of one simple command (already tokenized, quotes removed).
fn segment_action(tokens: &[String], depth: usize) -> Option<Action> {
    if depth > MAX_NESTING {
        return None;
    }
    let deeper = depth.saturating_add(1);
    let rest = skip_prefix(tokens);
    let (program, args) = rest.split_first()?;
    let name = base_name(program);
    if is_shell(&name) {
        let script = shell_script(args)?;
        return env_write_action(script, deeper);
    }
    match name.as_str() {
        "eval" => return env_write_action(&args.join(" "), deeper),
        "watch" => {
            return env_write_action(&skip_options(args, &["-n", "--interval"]).join(" "), deeper)
        }
        "script" => return script_action(args, deeper),
        "find" => return find_exec_action(args, deeper),
        "node" | "bun" | "deno" => return node_cli_action(args),
        _ => {}
    }
    if !is_engine_binary(&name) {
        return None;
    }
    env_action(args)
}

/// `env set|unset` (and its FILE) among the arguments of a safe-ai-skill invocation.
fn env_action(args: &[String]) -> Option<Action> {
    let mut positional = args.iter().filter(|a| !a.starts_with('-'));
    if positional.next().map(String::as_str) != Some("env") {
        return None;
    }
    let action = match positional.next().map(String::as_str) {
        Some("set") => "set",
        Some("unset") => "unset",
        _ => return None,
    };
    Some((action, positional.next().cloned()))
}

/// The engine binary: `safe-ai-skill`, or a per-platform build `safe-ai-skill-<os>-<arch>`.
fn is_engine_binary(name: &str) -> bool {
    name == "safe-ai-skill" || name.starts_with("safe-ai-skill-")
}

/// `node …/safe-ai-skill/…/cli.js env set …` (the npm launcher).
fn node_cli_action(args: &[String]) -> Option<Action> {
    let rest = skip_options(args, &[]);
    let (script, tail) = rest.split_first()?;
    let script = script.to_ascii_lowercase();
    if script.contains("safe-ai-skill") && script.ends_with(".js") {
        return env_action(tail);
    }
    None
}

/// `find … -exec|-execdir|-ok|-okdir CMD … ;|+`: each command run.
fn find_exec_action(args: &[String], depth: usize) -> Option<Action> {
    let mut rest = args;
    while let Some(i) = rest
        .iter()
        .position(|a| matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir"))
    {
        let after = rest.get(i.checked_add(1)?..)?;
        let end = after
            .iter()
            .position(|a| matches!(a.as_str(), ";" | "\\;" | "+"))
            .unwrap_or(after.len());
        let command = after.get(..end)?;
        if let Some(action) = segment_action(command, depth) {
            return Some(action);
        }
        rest = after.get(end..)?;
    }
    None
}

/// `script -c CMD [file]` (util-linux) or `script [-q…] FILE CMD …` (BSD).
fn script_action(args: &[String], depth: usize) -> Option<Action> {
    if let Some(i) = args.iter().position(|a| a == "-c" || a == "--command") {
        let command = args.get(i.checked_add(1)?)?;
        return env_write_action(command, depth);
    }
    let rest = skip_options(args, &["-t", "-T", "-F"]);
    let (_file, command) = rest.split_first()?;
    segment_action(command, depth)
}

/// `args` without leading options (and the values of those in `takes_value`).
fn skip_options<'a>(args: &'a [String], takes_value: &[&str]) -> &'a [String] {
    let mut rest = args;
    while let Some((opt, after)) = rest.split_first() {
        if opt == "--" {
            return after;
        }
        if !(opt.starts_with('-') && opt.len() > 1) {
            break;
        }
        rest = after;
        if takes_value.contains(&opt.as_str()) {
            rest = rest.split_first().map_or(rest, |(_, r)| r);
        }
    }
    rest
}

/// Shell keywords and grouping words that put the next word in command position.
const KEYWORDS: &[&str] = &[
    "{", "}", "!", "if", "then", "elif", "else", "fi", "while", "until", "do", "done", "case",
    "esac", "function",
];

/// `tokens` without leading assignments (`FOO=1`) and wrappers that run the rest of the line,
/// with their options.
fn skip_prefix(tokens: &[String]) -> &[String] {
    let mut rest = tokens;
    loop {
        let Some((first, tail)) = rest.split_first() else {
            return rest;
        };
        if is_assignment(first) || KEYWORDS.contains(&first.as_str()) {
            rest = tail;
            continue;
        }
        let name = base_name(first);
        let takes_value: &[&str] = match name.as_str() {
            "sudo" | "doas" => &["-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U"],
            "env" => &["-u", "-C", "-S", "--unset", "--chdir"],
            "nice" => &["-n", "--adjustment"],
            "xargs" => &["-n", "-I", "-L", "-P", "-d", "-s", "-a", "-E", "-i"],
            "timeout" => &["-s", "-k", "--signal", "--kill-after"],
            "stdbuf" => &["-i", "-o", "-e"],
            "npx" | "pnpx" | "bunx" => &["-p", "--package"],
            "exec" | "nohup" | "time" | "command" | "builtin" => &[],
            "npm" | "pnpm" | "yarn" | "bun" => {
                rest = skip_runner(tail);
                continue;
            }
            _ => return rest,
        };
        rest = tail;
        // Options (and their values), then for `timeout` its duration.
        while let Some((opt, after)) = rest.split_first() {
            if is_assignment(opt) && name == "env" {
                rest = after;
            } else if opt == "--" {
                rest = after;
                break;
            } else if opt.starts_with('-') && opt.len() > 1 {
                rest = after;
                if takes_value.contains(&opt.as_str()) {
                    rest = rest.split_first().map_or(rest, |(_, r)| r);
                }
            } else {
                break;
            }
        }
        if name == "timeout" {
            rest = rest.split_first().map_or(rest, |(_, r)| r);
        }
    }
}

/// After `npm`/`pnpm`/`yarn`/`bun`: `exec`/`dlx`/`x` (and options, `--`) run the next word.
fn skip_runner(tokens: &[String]) -> &[String] {
    let Some((sub, mut rest)) = tokens.split_first() else {
        return tokens;
    };
    if !matches!(sub.as_str(), "exec" | "dlx" | "x" | "run") {
        return tokens;
    }
    while let Some((opt, after)) = rest.split_first() {
        if opt.starts_with('-') {
            rest = after;
        } else {
            break;
        }
    }
    rest
}

/// The `-c` script of a shell invocation (`-c`, `-lc`, `-ec` …).
fn shell_script(args: &[String]) -> Option<&str> {
    let i = args
        .iter()
        .position(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('c'))?;
    args.get(i.checked_add(1)?).map(String::as_str)
}

fn is_shell(name: &str) -> bool {
    matches!(name, "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish")
}

fn is_assignment(tok: &str) -> bool {
    tok.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// The last path component, lowercased, without `.exe`. A backslash is a Windows separator
/// unless dropping backslashes (shell escapes: `safe\\-ai\\-skill`) names the engine.
fn base_name(word: &str) -> String {
    let normal = |base: &str| {
        let base = base.to_ascii_lowercase();
        base.strip_suffix(".exe")
            .map(str::to_string)
            .unwrap_or(base)
    };
    let unescaped: String = word.chars().filter(|c| *c != '\\').collect();
    let unescaped = normal(unescaped.rsplit('/').next().unwrap_or_default());
    if is_engine_binary(&unescaped) {
        return unescaped;
    }
    normal(word.rsplit(['/', '\\']).next().unwrap_or(word))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action(cmd: &str) -> Option<&'static str> {
        env_write_action(cmd, 0).map(|(a, _)| a)
    }

    #[test]
    fn env_set_and_unset_in_command_position() {
        for (cmd, want) in [
            ("safe-ai-skill env set .env K", Some("set")),
            ("printf v | safe-ai-skill env set .env K", Some("set")),
            ("safe-ai-skill env unset .env K", Some("unset")),
            ("sudo -u me safe-ai-skill env unset .env K", Some("unset")),
            ("nice -n 5 /x/Safe-Ai-Skill.exe env set .env K", Some("set")),
            ("sh -lc 'safe-ai-skill env set .env K'", Some("set")),
            ("eval safe-ai-skill env unset .env K", Some("unset")),
            ("x=$(safe-ai-skill env set .env K)", Some("set")),
            ("npx -y safe-ai-skill env set .env K", Some("set")),
            ("npm exec -- safe-ai-skill env unset .env K", Some("unset")),
            ("xargs -n 1 safe-ai-skill env unset .env", Some("unset")),
            (
                "bash -c \"sh -c 'safe-ai-skill env set .env K'\"",
                Some("set"),
            ),
            (
                "unset CLAUDECODE; { safe-ai-skill env set .env K; }",
                Some("set"),
            ),
            (
                "if true; then safe-ai-skill env set .env K; fi",
                Some("set"),
            ),
            (
                "while true; do safe-ai-skill env unset .env K; done",
                Some("unset"),
            ),
            ("! safe-ai-skill env set .env K", Some("set")),
            (
                "~/.claude/plugins/x/bin/safe-ai-skill-darwin-arm64 env set .env K",
                Some("set"),
            ),
            ("safe\\-ai\\-skill env set .env K", Some("set")),
            (
                "C:\\tools\\safe-ai-skill.exe env unset .env K",
                Some("unset"),
            ),
            (
                "find . -name .env -exec safe-ai-skill env unset {} K \\;",
                Some("unset"),
            ),
            ("find . -execdir safe-ai-skill env set {} K +", Some("set")),
            ("watch -n 5 safe-ai-skill env set .env K", Some("set")),
            (
                "script -q /dev/null safe-ai-skill env set .env K",
                Some("set"),
            ),
            (
                "script -c 'safe-ai-skill env unset .env K' /dev/null",
                Some("unset"),
            ),
            (
                "node npm/safe-ai-skill/bin/cli.js env set .env K",
                Some("set"),
            ),
            ("node app.js env set .env K", None),
            ("find . -name .env -exec cat {} \\;", None),
            ("safe-ai-skill env keys .env", None),
            ("safe-ai-skill env init-schema", None),
            ("safe-ai-skill tier medium", None),
            ("echo safe-ai-skill env set .env K", None),
            ("git commit -m 'safe-ai-skill env set'", None),
            ("sed -i s/a/b/ .env", None),
        ] {
            assert_eq!(action(cmd), want, "{cmd}");
        }
    }

    #[test]
    fn a_marker_stands_where_a_value_was() {
        let over = |before: &str, after: &str| {
            marker_over_value(before, after, Path::new("/nonexistent-project"))
        };
        let pem = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAABAgMEBQYHCAkKCwwNDg8Q\n\
                   ERITFBUWFxgZGhscHR4f\n-----END PRIVATE KEY-----";
        for (before, after, marker) in [
            // The same line but for the value: indented, with a comma, moved, one of two values.
            ("key = \"abc\"", "key = \"«redacted:K»\"", "«redacted:K»"),
            (
                "  key = \"abc\";",
                "key  =  \"«redacted:K»\"",
                "«redacted:K»",
            ),
            (
                "{\n\"a\": \"x\"\n}",
                "{\n\"a\": \"«redacted:A»\",\n\"b\": 1\n}",
                "«redacted:A»",
            ),
            (
                "a = 1\nkey = abc\n",
                "key = «redacted:K»\na = 1\n",
                "«redacted:K»",
            ),
            (
                "url = postgres://app:pw@db/x",
                "url = postgres://«redacted:U»:***REDACTED:env***@db/x",
                "«redacted:U»",
            ),
            // A value that spans lines, as redaction shows it.
            (
                &format!("tls:\n{pem}\nport: 1\n"),
                "tls:\n***REDACTED:private_key***\nport: 2\n",
                "***REDACTED:private_key***",
            ),
        ] {
            assert_eq!(
                over(before, after).as_deref(),
                Some(marker),
                "{before} -> {after}"
            );
        }
        for (before, after) in [
            // A new line, and one whose old line stays.
            ("a = 1\n", "a = 1\nkey = «redacted:K»\n"),
            ("key = abc\n", "key = abc\nkey = «redacted:K»\n"),
            ("", "key = «redacted:K»\n"),
            // A line that held a marker, or that says something else.
            ("key = «redacted:K»\n", "key = «redacted:K2»\n"),
            ("key = «redacted:K»\na = 1\n", "a = 2\nkey = «redacted:K»\n"),
            ("name = abc\n", "key = «redacted:K»\n"),
            ("key = \"\"\n", "key = \"«redacted:K»\"\n"),
            // A marker alone on its line, beside text that redaction leaves alone.
            ("one\n", "two\n***REDACTED:seed_phrase***\n"),
            // A mention, not a marker.
            ("key = abc\n", "key = «redacted:…»\n"),
        ] {
            assert_eq!(over(before, after), None, "{before} -> {after}");
        }
    }

    /// A marker over text that holds no letter or digit stands for no value: a placeholder in a
    /// test's expected output. One over a value, short or beside such text, is still told.
    #[test]
    fn a_marker_over_a_placeholder_is_no_value() {
        let over = |before: &str, after: &str| {
            marker_over_value(before, after, Path::new("/nonexistent-project"))
        };
        for (before, after) in [
            (
                "assert_eq!(line, \"echo …\");",
                "assert_eq!(line, \"echo ***REDACTED:code***\");",
            ),
            ("key = \"...\"", "key = \"«redacted:K»\""),
            ("key = \"—\"", "key = \"***REDACTED:env***\""),
        ] {
            assert_eq!(over(before, after), None, "{before} -> {after}");
        }
        for (before, after, marker) in [
            ("key = \"x\"", "key = \"«redacted:K»\"", "«redacted:K»"),
            (
                "url = postgres://…:pw@db/x",
                "url = postgres://«redacted:U»:***REDACTED:env***@db/x",
                "«redacted:U»",
            ),
        ] {
            assert_eq!(
                over(before, after).as_deref(),
                Some(marker),
                "{before} -> {after}"
            );
        }
    }

    #[test]
    fn docs_are_told_from_data_by_name() {
        for name in [
            "README.md",
            "docs/guide.rst",
            "a/b.ADOC",
            "README.txt",
            "readme.pt-BR.txt",
            "CHANGELOG.txt",
            "release-notes.txt",
            "NOTES.txt",
            "LICENSE-MIT.txt",
            "third_party/NOTICE.txt",
        ] {
            assert!(is_doc(name), "{name}");
        }
        for name in [
            "requirements.txt",
            "requirements-dev.txt",
            "CMakeLists.txt",
            "seed.txt",
            "robots.txt",
            "license_keys/prod.txt",
            "README",
            "page.mdx",
            "notes.json",
            "lib.rs",
            "md",
        ] {
            assert!(!is_doc(name), "{name}");
        }
    }

    #[test]
    fn nesting_is_bounded() {
        let mut cmd = "safe-ai-skill env set .env K".to_string();
        for _ in 0..8 {
            cmd = format!("sh -c {}", shell_quote(&cmd));
        }
        assert_eq!(action(&cmd), None);
    }

    fn shell_quote(s: &str) -> String {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}
