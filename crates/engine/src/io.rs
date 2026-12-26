//! Hook stdin parsing and decision emitters.
//!
//! `main.rs` owns all stdin reading and stdout emission so feature modules stay pure
//! and unit-testable. This module defines the [`HookInput`] payload and its bounded reader,
//! the [`Decision`] enum, and the emitter functions. Each public `emit_*` is backed by a
//! pure `render_*` that builds the [`serde_json::Value`] so the exact JSON can be asserted
//! in tests without capturing stdout.

use std::io::{Read, Write};

use serde::Deserialize;
use serde_json::{json, Value};

/// Largest hook stdin payload the engine parses (1 MiB). Anything bigger is
/// [`Unreadable::Oversized`] and is never parsed.
pub const MAX_STDIN_BYTES: usize = 1024 * 1024;

/// Why a hook payload could not be read.
///
/// The model shapes `tool_input`, so it can force `Oversized` and `Malformed`: every
/// PreToolUse gate asks on both. Only `Empty`, which Claude Code never sends, is benign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    /// Nothing but whitespace: no hook payload at all.
    Empty,
    /// Larger than [`MAX_STDIN_BYTES`]; never parsed, so padding cannot hide a call.
    Oversized,
    /// Not a JSON hook object: bad JSON or UTF-8, a lone surrogate escape, nesting past
    /// serde's recursion limit, or a fragment cut short by a read error.
    Malformed,
}

/// Deserialized Claude Code hook stdin payload.
///
/// Covers PreToolUse, PostToolUse, SessionStart and UserPromptSubmit. Every field is
/// optional: a missing field deserializes to `None` and parsing never panics. A Grok payload is
/// read in Claude Code's shape ([`HookInput::from_value`]).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct HookInput {
    /// Session identifier.
    pub session_id: Option<String>,
    /// The session's transcript.
    pub transcript_path: Option<String>,
    /// Current working directory of the session.
    pub cwd: Option<String>,
    /// Permission mode (e.g. `bypassPermissions`).
    pub permission_mode: Option<String>,
    /// Hook event name (`PreToolUse`, `PostToolUse`, ...).
    pub hook_event_name: Option<String>,
    /// Tool name (`Bash`, `Read`, `mcp__helius__transferSol`, ...).
    pub tool_name: Option<String>,
    /// Tool input arguments.
    pub tool_input: Option<Value>,
    /// Tool output (PostToolUse), shaped per tool. Claude Code never sends `tool_output`.
    pub tool_response: Option<Value>,
    /// User prompt text (UserPromptSubmit).
    pub prompt: Option<String>,
    /// Event source (`startup`, `resume`, ...).
    pub source: Option<String>,
    /// What went wrong (PostToolUseFailure); for Bash, `Exit code N` and the output.
    pub error: Option<String>,
    /// Why the session ended (SessionEnd): `clear`, `resume`, `logout`, ...
    pub reason: Option<String>,
    /// The subagent whose hook this is, `None` in the main conversation.
    pub agent_id: Option<String>,
    /// The tool call (PreToolUse, PostToolUse): the hooks of one call share it.
    pub tool_use_id: Option<String>,
    /// Grok's `toolInputTruncated`: a string of `tool_input` was cut to fit.
    pub tool_input_truncated: Option<bool>,
    /// Whether the payload came from Grok ([`crate::grok`]).
    #[serde(skip)]
    pub grok: bool,
    /// A Grok tool input key whose spellings name different values ([`crate::grok::Translated`]).
    #[serde(skip)]
    pub ambiguous: Option<&'static str>,
}

impl HookInput {
    /// Parse from a string slice; malformed / empty input → [`HookInput::default`].
    pub fn parse(raw: &str) -> Self {
        serde_json::from_str(raw)
            .map_err(|_| Unreadable::Malformed)
            .and_then(Self::from_value)
            .unwrap_or_default()
    }

    /// The payload `value` in Claude Code's shape: a Grok payload is translated
    /// ([`crate::grok::translate`]), any other one read as it is.
    pub fn from_value(value: Value) -> Result<Self, Unreadable> {
        let translated = crate::grok::translate(value);
        let mut input = Self::deserialize(translated.value).map_err(|_| Unreadable::Malformed)?;
        input.grok = translated.grok;
        input.ambiguous = translated.ambiguous;
        Ok(input)
    }

    /// The Bash command (`tool_input["command"]`), if present.
    pub fn bash_command(&self) -> Option<&str> {
        self.tool_input.as_ref()?.get("command")?.as_str()
    }

    /// The read target: `tool_input["file_path"]`, then `["path"]`. Never Grep's `pattern`,
    /// which is a regex, not a path.
    pub fn read_path(&self) -> Option<&str> {
        let input = self.tool_input.as_ref()?;
        input
            .get("file_path")
            .and_then(Value::as_str)
            .or_else(|| input.get("path").and_then(Value::as_str))
    }

    /// The raw MCP payload (`tool_input`), if present.
    pub fn mcp_payload(&self) -> Option<&Value> {
        self.tool_input.as_ref()
    }

    /// Why a gate that judges `tools` cannot inspect this call, `None` when it can.
    ///
    /// `tools` pairs each tool name the gate judges (`mcp__*` for a prefix) with the input keys it
    /// reads, of which the call must give one as a string (none: any input object will do). A call
    /// without a tool name is taken for the first tool's. A well-formed call of another tool is
    /// none of the gate's business, except under Grok, which matched it to the gate's own tools.
    pub fn uninspectable(&self, tools: &[(&str, &[&str])]) -> Option<Uninspectable> {
        let wanted = match self.tool_name.as_deref() {
            // A gate that judges tools by a prefix (MCP) cannot judge a call without a name.
            None if tools.first().is_some_and(|(name, _)| name.ends_with('*')) => {
                return Some(Uninspectable::Shape);
            }
            None => tools.first(),
            Some(tool) => tools.iter().find(|(name, _)| match name.strip_suffix('*') {
                Some(prefix) => tool.starts_with(prefix) && tool.len() > prefix.len(),
                None => tool == *name,
            }),
        };
        let Some((_, keys)) = wanted else {
            let tool = self.tool_name.clone().unwrap_or_default();
            return self.grok.then_some(Uninspectable::UnknownTool(tool));
        };
        let Some(Value::Object(args)) = &self.tool_input else {
            return Some(Uninspectable::Shape);
        };
        if !keys.is_empty()
            && !keys
                .iter()
                .any(|k| args.get(*k).is_some_and(Value::is_string))
        {
            return Some(Uninspectable::Shape);
        }
        if let Some(key) = self.ambiguous {
            return Some(Uninspectable::Ambiguous(key));
        }
        // Grok cut a string: the gate cannot inspect the call when it reads that string, or when
        // it reads the whole input (an MCP call, a search).
        let cut = |k: &&str| args.get(*k).and_then(Value::as_str).is_some_and(is_cut);
        let reads_cut = keys.is_empty() || keys.iter().any(cut);
        (self.is_cut() && reads_cut).then_some(Uninspectable::Truncated)
    }

    /// Whether Grok cut a string of this call's input to fit its hook limit
    /// (`toolInputTruncated`).
    pub fn is_cut(&self) -> bool {
        self.tool_input_truncated == Some(true)
    }
}

/// How a string Grok cut to fit its hook limit ends: a short tag of its whole value, then this.
pub const CUT_MARK: &str = "[truncated]";

/// Whether `text` ends as a string Grok cut does ([`CUT_MARK`]).
pub fn is_cut(text: &str) -> bool {
    text.trim_end().ends_with(CUT_MARK)
}

/// Why a gate cannot inspect a call that parsed ([`HookInput::uninspectable`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Uninspectable {
    /// No tool input object, or not the key the gate reads.
    Shape,
    /// Two spellings of a Grok input key name different values.
    Ambiguous(&'static str),
    /// Grok cut a string the gate reads to fit its hook limit (`toolInputTruncated`), or the gate
    /// reads the whole input. A cut elsewhere (a Write's text, a command's description) is not
    /// this: the gate judges the call, and `gate-tamper` judges a cut text by its path.
    Truncated,
    /// Under Grok, a tool matched to the gate that safe-ai-skill does not know.
    UnknownTool(String),
}

/// Read one hook payload from `reader`, bounded at [`MAX_STDIN_BYTES`].
///
/// Returns the bytes received (kept for the audit hash) and their parse. Size is checked
/// before content, and reading stops one byte past the bound, so an oversized or endless
/// stream is never buffered whole.
pub fn read_payload(reader: impl Read) -> (Vec<u8>, Result<HookInput, Unreadable>) {
    read_payload_bounded(reader, MAX_STDIN_BYTES)
}

/// [`read_payload`] with a caller-chosen bound (the redact hook scans larger tool output).
pub fn read_payload_bounded(
    reader: impl Read,
    max: usize,
) -> (Vec<u8>, Result<HookInput, Unreadable>) {
    let mut bytes = Vec::new();
    // A read error keeps the bytes that arrived; the checks below classify them.
    let _ = reader
        .take(u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut bytes);
    let parsed = if bytes.len() > max {
        Err(Unreadable::Oversized)
    } else if bytes.trim_ascii().is_empty() {
        Err(Unreadable::Empty)
    } else {
        serde_json::from_slice(&bytes)
            .map_err(|_| Unreadable::Malformed)
            .and_then(HookInput::from_value)
    };
    (bytes, parsed)
}

/// A gate / scan decision.
///
/// `Defer` means "this gate has no opinion": it is emitted as nothing at all (empty stdout,
/// exit 0), which leaves Claude Code's normal permission flow in charge. It is never sent as
/// a `defer` permission decision, which Claude Code treats as "stop this tool call". The
/// relaxation layer may upgrade an `Ask` to `Allow` when a matching grant exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Permit the action.
    Allow,
    /// Prompt the user to approve, with a reason.
    Ask {
        /// Human-readable reason shown to the user.
        reason: String,
    },
    /// Block the action, with a reason. Survives `bypassPermissions`.
    Deny {
        /// Human-readable reason shown to the user.
        reason: String,
    },
    /// No opinion; emits nothing, so the normal permission flow decides.
    Defer,
}

impl Decision {
    /// Stable label used in audit logs and the PreToolUse `permissionDecision` field
    /// (`defer` is audit-only: a `Defer` emits nothing).
    pub fn label(&self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Ask { .. } => "ask",
            Decision::Deny { .. } => "deny",
            Decision::Defer => "defer",
        }
    }

    /// The reason string for `Ask`/`Deny`, otherwise empty.
    pub fn reason(&self) -> &str {
        match self {
            Decision::Ask { reason } | Decision::Deny { reason } => reason,
            _ => "",
        }
    }
}

/// Build the PreToolUse decision JSON value (no I/O).
///
/// Shape: `{"hookSpecificOutput":{"hookEventName":"PreToolUse",
/// "permissionDecision":"allow|ask|deny","permissionDecisionReason":"…"}}`.
/// The reason key is omitted for `allow`. [`Decision::Defer`] renders to `None`: no
/// opinion is no output. The process's [`crate::adapt`] client applies (Codex gets no `ask`).
pub fn render_pretooluse(d: &Decision) -> Option<Value> {
    render_pretooluse_for(d, crate::adapt::current())
}

/// [`render_pretooluse`] under `client`'s output contract ([`crate::adapt::render`]).
pub fn render_pretooluse_for(d: &Decision, client: crate::adapt::Client) -> Option<Value> {
    let d = &crate::adapt::render(d, client);
    if matches!(d, Decision::Defer) {
        return None;
    }
    let mut inner = json!({
        "hookEventName": "PreToolUse",
        "permissionDecision": d.label(),
    });
    if matches!(d, Decision::Ask { .. } | Decision::Deny { .. }) {
        if let Value::Object(map) = &mut inner {
            map.insert(
                "permissionDecisionReason".to_string(),
                Value::String(d.reason().to_string()),
            );
        }
    }
    Some(json!({ "hookSpecificOutput": inner }))
}

/// Emit a PreToolUse permission decision to stdout and flush; a `Defer` writes nothing.
pub fn emit_pretooluse(d: &Decision) -> std::io::Result<()> {
    write_opinion(render_pretooluse(d))
}

/// [`render_pretooluse`] with `note` for the model (`additionalContext`) about a call that runs: one with no
/// opinion, an allow or an ask.
pub fn render_pretooluse_noted(d: &Decision, note: Option<String>) -> Option<Value> {
    let decided = render_pretooluse(d);
    let Some(note) = note.filter(|_| !matches!(d, Decision::Deny { .. })) else {
        return decided;
    };
    let alone = || json!({ "hookSpecificOutput": { "hookEventName": "PreToolUse" } });
    let mut out = decided.unwrap_or_else(alone);
    out["hookSpecificOutput"]["additionalContext"] = Value::String(note);
    Some(out)
}

/// [`emit_pretooluse`] with a note ([`render_pretooluse_noted`]).
pub fn emit_pretooluse_noted(d: &Decision, note: Option<String>) -> std::io::Result<()> {
    write_opinion(render_pretooluse_noted(d, note))
}

/// [`render_pretooluse_for`] with `told` for the person (`systemMessage`) beside a deny. Claude
/// Code shows that message in the main conversation; Codex rejects an output with a field it
/// does not know, so no other client gets one.
pub fn render_pretooluse_told(
    d: &Decision,
    client: crate::adapt::Client,
    told: Option<String>,
) -> Option<Value> {
    let mut out = render_pretooluse_for(d, client)?;
    let deny = out["hookSpecificOutput"]["permissionDecision"] == "deny";
    if let Some(told) = told.filter(|_| deny && client == crate::adapt::Client::ClaudeCode) {
        out["systemMessage"] = Value::String(told);
    }
    Some(out)
}

/// Emit a PreToolUse decision with a message for the person ([`render_pretooluse_told`]).
pub fn emit_pretooluse_told(d: &Decision, told: Option<String>) -> std::io::Result<()> {
    write_opinion(render_pretooluse_told(d, crate::adapt::current(), told))
}

/// Build a PreToolUse input rewrite (no I/O):
/// `{"hookSpecificOutput":{"hookEventName":"PreToolUse","updatedInput":…}}`, with
/// `"permissionDecision":"allow"` under Claude Code when `unasked`: a call Claude Code runs
/// without asking anyone. Claude Code applies `updatedInput` without a decision too, and the
/// normal permission flow then decides, but in auto mode it can deny a call whose input a hook
/// changed after the review ("With no `permissionDecision`, auto mode can deny the changed
/// call", hooks reference). Every other client gets the rewrite alone.
pub fn render_updated_input(updated: Value, unasked: bool) -> Value {
    render_updated_input_for(updated, unasked, crate::adapt::current())
}

/// [`render_updated_input`] under `client`'s output contract.
pub fn render_updated_input_for(
    updated: Value,
    unasked: bool,
    client: crate::adapt::Client,
) -> Value {
    let mut inner = json!({
        "hookEventName": "PreToolUse",
        "updatedInput": updated,
    });
    if unasked && client == crate::adapt::Client::ClaudeCode {
        inner["permissionDecision"] = Value::String(Decision::Allow.label().to_string());
    }
    json!({ "hookSpecificOutput": inner })
}

/// Emit a PreToolUse input rewrite (see [`render_updated_input`]) and flush.
pub fn emit_updated_input(updated: Value, unasked: bool) -> std::io::Result<()> {
    write_json(&render_updated_input(updated, unasked)).map(|_| ())
}

/// Build the PostToolUse redaction JSON value (no I/O).
///
/// `None` (no change) renders to `None`: no output. `Some(response)` →
/// `{"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":response}}`,
/// where `response` has the tool's own `tool_response` shape (every tool, MCP included).
pub fn render_posttooluse_redact(updated: Option<Value>) -> Option<Value> {
    let response = updated?;
    Some(json!({
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "updatedToolOutput": response,
        }
    }))
}

/// Emit a PostToolUse redaction result to stdout and flush; no change writes nothing.
pub fn emit_posttooluse_redact(updated: Option<Value>) -> std::io::Result<()> {
    write_opinion(render_posttooluse_redact(updated))
}

/// Build the UserPromptSubmit JSON value (no I/O).
///
/// `Some(reason)` → `{"decision":"block","reason":…}`; `None` → `None` (no output).
///
/// `hookSpecificOutput.suppressOriginalPrompt` (keeps the prompt text out of the block
/// message) is deliberately not set: neither the hooks docs nor the Claude Code changelog give
/// the version that introduced it, nor say unknown fields are ignored, and a field an older
/// supported version rejected would fail schema validation and let the prompt through.
pub fn render_userpromptsubmit(block: Option<&str>) -> Option<Value> {
    block.map(|reason| json!({ "decision": "block", "reason": reason }))
}

/// Emit a UserPromptSubmit decision to stdout and flush; a pass writes nothing.
pub fn emit_userpromptsubmit(block: Option<&str>) -> std::io::Result<()> {
    write_opinion(render_userpromptsubmit(block))
}

/// Emit an already-built hook output (the Codex PostToolUse redaction block,
/// [`crate::adapt::codex::redact_block`]); `None` writes nothing.
pub fn emit_value(value: Option<Value>) -> std::io::Result<()> {
    write_opinion(value)
}

/// Write `value` like [`write_json`]; `None` (no opinion) writes nothing.
fn write_opinion(value: Option<Value>) -> std::io::Result<()> {
    emit_reported(value).map(|_| ())
}

/// Emit an already-built hook output, and say whether this call wrote it: `Ok(false)` for
/// `None` or when an answer is already out ([`write_json`]). A gate's deadline logs only an
/// answer it gave.
pub fn emit_reported(value: Option<Value>) -> std::io::Result<bool> {
    value.map_or(Ok(false), |value| write_json(&value))
}

/// Set once a decision has been written: a process writes at most one.
static WRITTEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Serialize `value` as a single line to stdout and flush, and say whether it was written. Only
/// the first call in a process writes (a gate and its deadline may race to answer); later calls
/// write nothing and return `Ok(false)`.
fn write_json(value: &Value) -> std::io::Result<bool> {
    let mut out = std::io::stdout().lock();
    if WRITTEN.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return Ok(false);
    }
    let s = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string());
    out.write_all(s.as_bytes())?;
    out.flush()?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRETOOLUSE_BASH: &str = r#"{
        "session_id": "abc123",
        "cwd": "/tmp/project",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "solana transfer DEST 0.5" }
    }"#;

    const READ_PAYLOAD: &str = r#"{
        "tool_name": "Read",
        "tool_input": { "file_path": "/home/u/.config/solana/id.json" }
    }"#;

    #[test]
    fn parses_pretooluse_bash() {
        let h = HookInput::parse(PRETOOLUSE_BASH);
        assert_eq!(h.session_id.as_deref(), Some("abc123"));
        assert_eq!(h.cwd.as_deref(), Some("/tmp/project"));
        assert_eq!(h.tool_name.as_deref(), Some("Bash"));
        assert_eq!(h.bash_command(), Some("solana transfer DEST 0.5"));
    }

    #[test]
    fn read_path_prefers_file_path_then_path_never_pattern() {
        assert_eq!(
            HookInput::parse(READ_PAYLOAD).read_path(),
            Some("/home/u/.config/solana/id.json")
        );
        let by_path = HookInput::parse(r#"{"tool_input":{"path":"/a/b"}}"#);
        assert_eq!(by_path.read_path(), Some("/a/b"));
        let by_pattern = HookInput::parse(r#"{"tool_input":{"pattern":"**/*.env"}}"#);
        assert_eq!(by_pattern.read_path(), None);
    }

    #[test]
    fn malformed_input_yields_default() {
        let h = HookInput::parse("not json at all");
        assert!(h.session_id.is_none());
        assert!(h.bash_command().is_none());
        assert!(h.read_path().is_none());
    }

    #[test]
    fn missing_fields_are_none() {
        let h = HookInput::parse("{}");
        assert!(h.tool_name.is_none());
        assert!(h.mcp_payload().is_none());
    }

    #[test]
    fn read_payload_parses_a_hook_object() {
        let (raw, parsed) = read_payload(PRETOOLUSE_BASH.as_bytes());
        assert_eq!(raw, PRETOOLUSE_BASH.as_bytes());
        let input = parsed.expect("readable payload");
        assert_eq!(input.bash_command(), Some("solana transfer DEST 0.5"));
    }

    #[test]
    fn read_payload_treats_blank_input_as_empty() {
        for body in [&b""[..], b" \n\t"] {
            assert_eq!(read_payload(body).1.err(), Some(Unreadable::Empty));
        }
    }

    #[test]
    fn read_payload_rejects_malformed_payloads() {
        let nest = |depth: usize| {
            format!(
                r#"{{"tool_input":{{"x":{}{}}}}}"#,
                "[".repeat(depth),
                "]".repeat(depth)
            )
        };
        let lone = r#"{"tool_input":{"x":"\ud800"}}"#.to_string();
        let bad: Vec<Vec<u8>> = vec![
            b"not json at all".to_vec(),
            vec![0xff, 0xfe, b'{', b'}'],
            nest(127).into_bytes(),
            nest(200).into_bytes(),
            lone.into_bytes(),
        ];
        for body in bad {
            assert_eq!(read_payload(&body[..]).1.err(), Some(Unreadable::Malformed));
        }
        assert!(read_payload(nest(100).as_bytes()).1.is_ok());
    }

    #[test]
    fn read_payload_is_bounded_at_one_mib() {
        // A payload of exactly the bound is read; one byte more is oversized, and only the
        // bound plus one byte is ever buffered.
        let fill = MAX_STDIN_BYTES - r#"{"prompt":""}"#.len();
        let at_bound = format!(r#"{{"prompt":"{}"}}"#, "a".repeat(fill));
        assert_eq!(at_bound.len(), MAX_STDIN_BYTES);
        assert!(read_payload(at_bound.as_bytes()).1.is_ok());
        let over = format!(r#"{{"prompt":"{}"}}"#, "a".repeat(fill + 10));
        let (raw, parsed) = read_payload(over.as_bytes());
        assert_eq!(parsed.err(), Some(Unreadable::Oversized));
        assert_eq!(raw.len(), MAX_STDIN_BYTES + 1);
    }

    #[test]
    fn read_payload_checks_size_before_content() {
        // Past the bound a payload is oversized even when it is not UTF-8, JSON or text.
        let junk = vec![0xff_u8; MAX_STDIN_BYTES + 1];
        assert_eq!(read_payload(&junk[..]).1.err(), Some(Unreadable::Oversized));
        let blank = vec![b' '; MAX_STDIN_BYTES + 1];
        assert_eq!(
            read_payload(&blank[..]).1.err(),
            Some(Unreadable::Oversized)
        );
    }

    #[test]
    fn render_allow_omits_reason() {
        let v = render_pretooluse(&Decision::Allow).expect("allow renders");
        let inner = &v["hookSpecificOutput"];
        assert_eq!(inner["permissionDecision"], "allow");
        assert_eq!(inner["hookEventName"], "PreToolUse");
        assert!(inner.get("permissionDecisionReason").is_none());
    }

    #[test]
    fn render_defer_is_nothing() {
        // No opinion is no output at all: a `defer` decision would stop the tool call.
        assert!(render_pretooluse(&Decision::Defer).is_none());
    }

    #[test]
    fn render_ask_includes_reason() {
        let v = render_pretooluse(&Decision::Ask {
            reason: "MAINNET DEPLOY".into(),
        })
        .expect("ask renders");
        let inner = &v["hookSpecificOutput"];
        assert_eq!(inner["permissionDecision"], "ask");
        assert_eq!(inner["permissionDecisionReason"], "MAINNET DEPLOY");
    }

    #[test]
    fn render_deny_includes_reason() {
        let v = render_pretooluse(&Decision::Deny {
            reason: "secret read".into(),
        })
        .expect("deny renders");
        let inner = &v["hookSpecificOutput"];
        assert_eq!(inner["permissionDecision"], "deny");
        assert_eq!(inner["permissionDecisionReason"], "secret read");
    }

    #[test]
    fn the_person_is_told_of_a_deny_under_claude_code_only() {
        use crate::adapt::Client;
        let deny = Decision::Deny {
            reason: "secret read".into(),
        };
        let told = || Some("safe-ai-skill refused x.".to_string());
        let v = render_pretooluse_told(&deny, Client::ClaudeCode, told()).expect("deny renders");
        assert_eq!(v["systemMessage"], "safe-ai-skill refused x.");
        assert_eq!(
            v["hookSpecificOutput"]["permissionDecisionReason"],
            "secret read"
        );
        // Codex rejects an output with a field it does not know; opencode reads the reason.
        for client in [Client::Codex, Client::OpenCode] {
            let v = render_pretooluse_told(&deny, client, told()).expect("deny renders");
            assert!(v.get("systemMessage").is_none(), "{client:?}: {v}");
        }
        // Nothing is said beside a call that runs or asks.
        let ask = Decision::Ask { reason: "r".into() };
        let v = render_pretooluse_told(&ask, Client::ClaudeCode, told()).expect("ask renders");
        assert!(v.get("systemMessage").is_none(), "{v}");
        assert_eq!(
            render_pretooluse_told(&Decision::Defer, Client::ClaudeCode, told()),
            None
        );
        assert_eq!(
            render_pretooluse_told(&deny, Client::ClaudeCode, None),
            render_pretooluse(&deny)
        );
    }

    #[test]
    fn render_redact_variants() {
        // No change is no output, not `{}`.
        assert_eq!(render_posttooluse_redact(None), None);
        let response = json!({ "stdout": "clean", "stderr": "" });
        assert_eq!(
            render_posttooluse_redact(Some(response.clone())),
            Some(json!({
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "updatedToolOutput": response
                }
            }))
        );
    }

    #[test]
    fn render_updated_input_has_no_decision() {
        use crate::adapt::Client;
        let input = || json!({ "pattern": "x", "glob": "!{a}" });
        for client in [Client::ClaudeCode, Client::Codex, Client::OpenCode] {
            let v = render_updated_input_for(input(), false, client);
            let inner = &v["hookSpecificOutput"];
            assert_eq!(inner["hookEventName"], "PreToolUse");
            assert_eq!(inner["updatedInput"]["glob"], "!{a}");
            assert!(inner.get("permissionDecision").is_none(), "{client:?}");
        }
    }

    #[test]
    fn a_rewrite_claude_code_runs_unasked_carries_allow_there_only() {
        use crate::adapt::Client;
        let input = || json!({ "pattern": "x", "glob": "!{a}" });
        let v = render_updated_input_for(input(), true, Client::ClaudeCode);
        assert_eq!(
            v,
            json!({ "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow",
                "updatedInput": { "pattern": "x", "glob": "!{a}" },
            }})
        );
        // opencode copies the args and has no `allow`; Codex has no Grep.
        for client in [Client::Codex, Client::OpenCode] {
            let v = render_updated_input_for(input(), true, client);
            assert!(v["hookSpecificOutput"].get("permissionDecision").is_none());
        }
    }

    #[test]
    fn a_note_goes_with_a_call_that_runs() {
        let note = || Some("n".to_string());
        let told = |d: &Decision| {
            render_pretooluse_noted(d, note()).map(|mut v| v["hookSpecificOutput"].take())
        };
        assert_eq!(
            told(&Decision::Defer),
            Some(json!({ "hookEventName": "PreToolUse", "additionalContext": "n" }))
        );
        assert_eq!(
            told(&Decision::Ask { reason: "r".into() }),
            Some(json!({
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": "r",
                "additionalContext": "n",
            }))
        );
        let deny = Decision::Deny { reason: "r".into() };
        assert_eq!(
            render_pretooluse_noted(&deny, note()),
            render_pretooluse(&deny)
        );
        assert_eq!(render_pretooluse_noted(&Decision::Defer, None), None);
    }

    #[test]
    fn read_payload_bounded_uses_its_bound() {
        let body = format!(r#"{{"prompt":"{}"}}"#, "a".repeat(100));
        assert!(read_payload_bounded(body.as_bytes(), 200).1.is_ok());
        assert_eq!(
            read_payload_bounded(body.as_bytes(), 50).1.err(),
            Some(Unreadable::Oversized)
        );
    }

    #[test]
    fn render_prompt_block_and_pass() {
        // A pass is no output, not `{}`.
        assert_eq!(render_userpromptsubmit(None), None);
        assert_eq!(
            render_userpromptsubmit(Some("contains seed phrase")),
            Some(json!({ "decision": "block", "reason": "contains seed phrase" }))
        );
    }

    #[test]
    fn decision_labels() {
        assert_eq!(Decision::Allow.label(), "allow");
        assert_eq!(Decision::Defer.label(), "defer");
        assert_eq!(Decision::Ask { reason: "x".into() }.label(), "ask");
    }

    const READS: &[(&str, &[&str])] = &[("Read", &["file_path", "path"]), ("Grep", &[])];
    const MCP: &[(&str, &[&str])] = &[("mcp__*", &[])];

    #[test]
    fn a_call_is_uninspectable_without_what_the_gate_reads() {
        let check = |raw: &str, tools| HookInput::parse(raw).uninspectable(tools);
        assert_eq!(
            check(r#"{"tool_name":"Read"}"#, READS),
            Some(Uninspectable::Shape)
        );
        let no_key = r#"{"tool_name":"Read","tool_input":{"offset":1}}"#;
        assert_eq!(check(no_key, READS), Some(Uninspectable::Shape));
        let not_text = r#"{"tool_name":"Read","tool_input":{"file_path":7}}"#;
        assert_eq!(check(not_text, READS), Some(Uninspectable::Shape));
        let nameless = r#"{"tool_input":{"offset":1}}"#;
        assert_eq!(check(nameless, READS), Some(Uninspectable::Shape));
        assert_eq!(
            check(r#"{"tool_input":{}}"#, MCP),
            Some(Uninspectable::Shape)
        );
        assert_eq!(check(r#"{"tool_name":"mcp__","tool_input":{}}"#, MCP), None);
    }

    #[test]
    fn a_call_the_gate_can_read_or_does_not_judge_is_inspectable() {
        let check = |raw: &str, tools| HookInput::parse(raw).uninspectable(tools);
        assert_eq!(check(READ_PAYLOAD, READS), None);
        let by_path = r#"{"tool_name":"Read","tool_input":{"path":"/a"}}"#;
        assert_eq!(check(by_path, READS), None);
        let grep = r#"{"tool_name":"Grep","tool_input":{"pattern":"x"}}"#;
        assert_eq!(check(grep, READS), None);
        assert_eq!(check(PRETOOLUSE_BASH, READS), None);
        let mcp = r#"{"tool_name":"mcp__helius__getBalance","tool_input":{}}"#;
        assert_eq!(check(mcp, MCP), None);
        let nameless = r#"{"tool_input":{"file_path":"/a"}}"#;
        assert_eq!(check(nameless, READS), None);
    }

    #[test]
    fn a_grok_call_cut_short_named_twice_or_unknown_is_uninspectable() {
        let check = |raw: &str| HookInput::parse(raw).uninspectable(READS);
        let cut = r#"{"hookEventName":"pre_tool_use","toolName":"read_file",
                      "toolInput":{"target_file":"/a~x [truncated]"},"toolInputTruncated":true}"#;
        assert_eq!(check(cut), Some(Uninspectable::Truncated));
        let elsewhere = r#"{"hookEventName":"pre_tool_use","toolName":"read_file",
                      "toolInput":{"target_file":"/a"},"toolInputTruncated":true}"#;
        assert_eq!(check(elsewhere), None);
        assert!(HookInput::parse(elsewhere).is_cut());
        let grep = r#"{"hookEventName":"pre_tool_use","toolName":"grep",
                      "toolInput":{"pattern":"x"},"toolInputTruncated":true}"#;
        assert_eq!(check(grep), Some(Uninspectable::Truncated));
        let whole = r#"{"hookEventName":"pre_tool_use","toolName":"read_file",
                        "toolInput":{"target_file":"/a"},"toolInputTruncated":false}"#;
        assert_eq!(check(whole), None);
        let twice = r#"{"hookEventName":"pre_tool_use","toolName":"read_file",
                        "toolInput":{"target_file":"/a","file_path":"/b"}}"#;
        assert_eq!(check(twice), Some(Uninspectable::Ambiguous("file_path")));
        let unknown = r#"{"hookEventName":"pre_tool_use","toolName":"codebase_search",
                          "toolInput":{"query":"x"}}"#;
        assert_eq!(
            check(unknown),
            Some(Uninspectable::UnknownTool("codebase_search".into()))
        );
    }
}
