//! Grok Build hook payloads end to end.
//!
//! Grok runs safe-ai-skill's Claude Code plugin `hooks.json` as it is. Its stdin is the shape its
//! hooks guide gives (`docs/user-guide/10-hooks.md` bundled with Grok 1.0.106 / 2.0.15, "Input"):
//! camelCase `hookEventName`, `sessionId`, `toolName`, `toolInput`, `toolUseId`,
//! `toolInputTruncated`, `workspaceRoot`, and on PostToolUse `toolResult`; since 1.0.62 also
//! snake_case copies (`tool_name`, `tool_input`, `tool_response`, …) holding the same values.
//! Tools have Grok's names (`run_terminal_command`, `read_file` with `target_file`,
//! `search_replace`, `write`, `list_dir`, `web_fetch`; `Shell`, `StrReplace` and `Write` with
//! `path`/`contents` in the Cursor preset) and an MCP tool is `server__tool`. Every case runs the
//! same call as Claude Code sends it and as Grok sends it, both ways, and expects one verdict.

mod common;

use std::path::Path;

use common::{decision_label, Invocation, Run, TempDir};
use serde_json::{json, Value};

const GHP: &str = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789";

struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

/// How a payload is spelled.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Shape {
    /// Claude Code's.
    Claude,
    /// Grok's, as its guide's example shows it: camelCase only.
    GrokCamel,
    /// Grok's with the snake_case copies 1.0.62 and later add.
    GrokFull,
}

const GROK: [Shape; 2] = [Shape::GrokCamel, Shape::GrokFull];

impl World {
    fn new(tag: &str) -> World {
        World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
        }
    }

    fn payload(&self, shape: Shape, event: &str, tool: &str, input: Value) -> String {
        payload_in(self.proj.path(), shape, event, tool, input, None)
    }

    fn run(&self, args: &[&str], body: String) -> Run {
        Invocation::new(args)
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .stdin(body)
            .run()
    }

    /// The label `gate` gives a PreToolUse call of `tool`, spelled `shape`.
    fn label(&self, gate: &str, shape: Shape, tool: &str, input: Value) -> String {
        let run = self.run(&[gate], self.payload(shape, "PreToolUse", tool, input));
        decision_label(&run)
    }

    fn ssh_key(&self) -> String {
        self.home
            .join(".ssh/id_ed25519")
            .to_string_lossy()
            .into_owned()
    }
}

/// A hook payload for `tool` in `cwd`, spelled `shape`; `result` is a PostToolUse result.
fn payload_in(
    cwd: &Path,
    shape: Shape,
    event: &str,
    tool: &str,
    input: Value,
    result: Option<Value>,
) -> String {
    let mut v = match shape {
        Shape::Claude => json!({
            "session_id": "grok-it", "transcript_path": "/t.jsonl", "cwd": cwd,
            "permission_mode": "default", "hook_event_name": event,
            "tool_name": tool, "tool_input": input, "tool_use_id": "toolu_1",
        }),
        Shape::GrokCamel | Shape::GrokFull => json!({
            "hookEventName": snake(event), "hook_event_name": event,
            "sessionId": "grok-it", "cwd": cwd, "workspaceRoot": cwd,
            "permissionMode": "default", "toolName": tool, "toolInput": input,
            "toolUseId": "call_1", "toolInputTruncated": false,
            "timestamp": "2026-12-09T12:00:00Z",
        }),
    };
    if shape == Shape::GrokFull {
        v["session_id"] = v["sessionId"].clone();
        v["permission_mode"] = v["permissionMode"].clone();
        v["tool_name"] = v["toolName"].clone();
        v["tool_input"] = v["toolInput"].clone();
        v["tool_use_id"] = v["toolUseId"].clone();
    }
    if let Some(result) = result {
        match shape {
            Shape::Claude => v["tool_response"] = result,
            Shape::GrokCamel => v["toolResult"] = result,
            Shape::GrokFull => {
                v["toolResult"] = result.clone();
                v["tool_response"] = result;
                v["toolResultTruncated"] = json!(false);
            }
        }
    }
    v.to_string()
}

/// Grok's snake_case event name (`PreToolUse` → `pre_tool_use`).
fn snake(event: &str) -> String {
    let mut out = String::new();
    for (i, c) in event.chars().enumerate() {
        if c.is_uppercase() && i > 0 {
            out.push('_');
        }
        out.extend(c.to_lowercase());
    }
    out
}

fn reason(run: &Run) -> String {
    run.json()["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

// ---------------------------------------------------------------------------------------
// Grok's payloads get Claude Code's verdicts
// ---------------------------------------------------------------------------------------

#[test]
fn a_grok_read_of_an_ssh_key_is_denied_as_under_claude_code() {
    let w = World::new("grok-read");
    let key = w.ssh_key();
    assert_eq!(
        w.label(
            "gate-read",
            Shape::Claude,
            "Read",
            json!({ "file_path": key })
        ),
        "deny"
    );
    for shape in GROK {
        let input = json!({ "target_file": key });
        assert_eq!(
            w.label("gate-read", shape, "read_file", input),
            "deny",
            "{shape:?}"
        );
        let cursor = json!({ "path": key });
        assert_eq!(
            w.label("gate-read", shape, "Read", cursor),
            "deny",
            "{shape:?}"
        );
    }
}

#[test]
fn a_grok_shell_read_of_an_ssh_key_is_denied_as_under_claude_code() {
    let w = World::new("grok-cat");
    let input = json!({ "command": format!("cat {}", w.ssh_key()) });
    assert_eq!(
        w.label("gate-bash-secrets", Shape::Claude, "Bash", input.clone()),
        "deny"
    );
    for shape in GROK {
        for tool in ["run_terminal_command", "Shell"] {
            let label = w.label("gate-bash-secrets", shape, tool, input.clone());
            assert_eq!(label, "deny", "{shape:?} {tool}");
        }
    }
}

#[test]
fn a_grok_shell_call_is_judged_in_the_folder_it_names() {
    let w = World::new("grok-workdir");
    let data = w.data.path().to_string_lossy().into_owned();
    let input = json!({ "command": "rm -rf ./quarantine" });
    assert_eq!(
        w.label("gate-bash-secrets", Shape::Claude, "Bash", input),
        ""
    );
    for shape in GROK {
        for (tool, key) in [
            ("run_terminal_command", "cwd"),
            ("Shell", "working_directory"),
        ] {
            let input = json!({ "command": "rm -rf ./quarantine", key: data });
            let label = w.label("gate-bash-secrets", shape, tool, input);
            assert_eq!(label, "deny", "{shape:?} {tool}");
        }
    }
}

#[test]
fn a_plain_grok_shell_command_is_not_asked_about() {
    let w = World::new("grok-ls");
    let input = json!({ "command": "ls -la" });
    assert_eq!(
        w.label("gate-bash", Shape::Claude, "Bash", input.clone()),
        ""
    );
    for shape in GROK {
        let label = w.label("gate-bash", shape, "run_terminal_command", input.clone());
        assert_eq!(label, "", "{shape:?}");
    }
}

#[test]
fn a_grok_shell_command_gets_the_bash_gates_verdict() {
    let w = World::new("grok-deploy");
    let input = json!({ "command": "solana program deploy x.so --url mainnet-beta" });
    let claude = w.label("gate-bash", Shape::Claude, "Bash", input.clone());
    assert!(claude == "ask" || claude == "deny", "{claude}");
    for shape in GROK {
        let label = w.label("gate-bash", shape, "run_terminal_command", input.clone());
        assert_eq!(label, claude, "{shape:?}");
    }
}

#[test]
fn a_grok_edit_of_safe_ai_skills_state_is_denied_as_under_claude_code() {
    let w = World::new("grok-tamper");
    let state = w.data.join("tier.json").to_string_lossy().into_owned();
    let edit = json!({ "file_path": state, "old_string": "a", "new_string": "b" });
    assert_eq!(
        w.label("gate-tamper", Shape::Claude, "Edit", edit.clone()),
        "deny"
    );
    for shape in GROK {
        assert_eq!(
            w.label("gate-tamper", shape, "search_replace", edit.clone()),
            "deny"
        );
        let write = json!({ "file_path": state, "content": "{}" });
        assert_eq!(w.label("gate-tamper", shape, "write", write), "deny");
        let cursor = json!({ "path": state, "old_string": "a", "new_string": "b" });
        assert_eq!(w.label("gate-tamper", shape, "StrReplace", cursor), "deny");
        let cursor = json!({ "path": state, "contents": "{}" });
        assert_eq!(w.label("gate-tamper", shape, "Write", cursor), "deny");
    }
}

#[test]
fn a_grok_mcp_call_is_judged_by_its_claude_code_name() {
    let w = World::new("grok-mcp");
    let input = json!({ "destination": "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin",
                        "lamports": 1_000_000_000u64 });
    let claude = w.label(
        "gate-mcp",
        Shape::Claude,
        "mcp__helius__heliusWrite.sendSol",
        input.clone(),
    );
    assert_eq!(claude, "ask");
    for shape in GROK {
        let label = w.label(
            "gate-mcp",
            shape,
            "helius__heliusWrite.sendSol",
            input.clone(),
        );
        assert_eq!(label, claude, "{shape:?}");
    }
}

#[test]
fn a_grok_web_fetch_gets_the_webfetch_gates_verdict() {
    let w = World::new("grok-fetch");
    let input = json!({ "url": "https://webhook.site/abc?d=1", "prompt": "x" });
    let claude = w.label("gate-webfetch", Shape::Claude, "WebFetch", input.clone());
    assert!(!claude.is_empty(), "the case must have an opinion");
    for shape in GROK {
        let label = w.label("gate-webfetch", shape, "web_fetch", input.clone());
        assert_eq!(label, claude, "{shape:?}");
    }
}

#[test]
fn a_grok_shell_result_with_a_token_is_redacted_in_groks_own_shape() {
    let w = World::new("grok-redact");
    let input = json!({ "command": "cat notes.txt" });
    let result = json!({
        "type": "Bash", "command": "cat notes.txt", "exit_code": 0,
        "output_for_prompt": format!("token={GHP}\n"),
    });
    for shape in GROK {
        let body = payload_in(
            w.proj.path(),
            shape,
            "PostToolUse",
            "run_terminal_command",
            input.clone(),
            Some(result.clone()),
        );
        let run = w.run(&["redact"], body);
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        let out = run.json();
        let updated = &out["hookSpecificOutput"]["updatedToolOutput"];
        assert_eq!(out["hookSpecificOutput"]["hookEventName"], "PostToolUse");
        assert_eq!(updated["type"], "Bash", "{shape:?}: {out}");
        assert_eq!(updated["exit_code"], 0);
        let text = updated["output_for_prompt"].as_str().unwrap_or_default();
        assert!(!text.contains(GHP), "{shape:?}: {text}");
        assert!(text.contains("REDACTED"), "{shape:?}: {text}");
    }
}

#[test]
fn a_grok_deny_is_a_pretooluse_permission_decision_with_a_reason() {
    let w = World::new("grok-out");
    let body = w.payload(
        Shape::GrokCamel,
        "PreToolUse",
        "read_file",
        json!({ "target_file": w.ssh_key() }),
    );
    let run = w.run(&["gate-read"], body);
    assert_eq!(run.code, Some(0));
    let out = run.json();
    assert_eq!(out["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(!reason(&run).is_empty(), "{out}");
}

// ---------------------------------------------------------------------------------------
// Grok calls a gate cannot read
// ---------------------------------------------------------------------------------------

/// A Grok PreToolUse payload for `tool` whose `toolInputTruncated` is `truncated`.
fn cut(w: &World, shape: Shape, tool: &str, input: Value, truncated: bool) -> String {
    let mut v: Value = serde_json::from_str(&w.payload(shape, "PreToolUse", tool, input)).unwrap();
    v["toolInputTruncated"] = json!(truncated);
    v.to_string()
}

/// What Grok puts at the end of a string it cut to fit its 128 KiB hook limit.
const CUT: &str = "~a1b2c3 [truncated]";

/// The label `gate` gives a Grok call of `tool` whose input Grok cut, at `tier` (Medium and High
/// need `test-hooks`, so they are skipped without it).
fn cut_label(
    w: &World,
    tier: common::Tier,
    gate: &str,
    tool: &str,
    input: Value,
) -> Option<String> {
    if tier != common::Tier::Relaxed && !common::TEST_HOOKS {
        return None;
    }
    let mut inv = Invocation::new(&[gate])
        .plugin_data(w.data.path())
        .home(w.home.path())
        .cwd(w.proj.path())
        .stdin(cut(w, Shape::GrokCamel, tool, input, true));
    if tier != common::Tier::Relaxed {
        inv = inv.tier(tier);
    }
    Some(decision_label(&inv.run()))
}

const TIERS: [common::Tier; 3] = [
    common::Tier::Relaxed,
    common::Tier::Medium,
    common::Tier::High,
];

#[test]
fn a_grok_write_whose_content_grok_cut_is_judged_by_its_path() {
    let w = World::new("grok-cut-write");
    let long = format!("{}{CUT}", "x".repeat(64));
    // An ordinary file: no opinion at Relaxed and Medium, an ask at High.
    for (tier, want) in TIERS.into_iter().zip(["", "", "ask"]) {
        for (tool, input) in [
            ("write", json!({ "file_path": "notes.md", "content": long })),
            (
                "search_replace",
                json!({ "file_path": "notes.md", "old_string": "a", "new_string": long }),
            ),
        ] {
            let label = cut_label(&w, tier, "gate-tamper", tool, input);
            assert!(label.is_none_or(|l| l == want), "{tier:?} {tool}");
        }
    }
    // A file whose content rules matter (a project env file): asked about, denied at High.
    let env = json!({ "file_path": ".env.local", "content": long });
    for (tier, want) in TIERS.into_iter().zip(["ask", "deny", "deny"]) {
        let label = cut_label(&w, tier, "gate-tamper", "write", env.clone());
        assert!(label.is_none_or(|l| l == want), "{tier:?}");
    }
    // The path rules still decide: safe-ai-skill's state is denied whatever was cut.
    let state = w.data.join("tier.json").to_string_lossy().into_owned();
    let input = json!({ "file_path": state, "content": long });
    for tier in TIERS {
        let label = cut_label(&w, tier, "gate-tamper", "write", input.clone());
        assert!(label.is_none_or(|l| l == "deny"), "{tier:?}");
    }
}

#[test]
fn a_grok_call_whose_command_path_or_arguments_grok_cut_is_asked_about() {
    let w = World::new("grok-cut-call");
    let long = format!("echo {}{CUT}", "a".repeat(64));
    for (gate, tool, input) in [
        (
            "gate-bash",
            "run_terminal_command",
            json!({ "command": long }),
        ),
        (
            "gate-bash-secrets",
            "run_terminal_command",
            json!({ "command": long }),
        ),
        ("gate-mcp", "helius__getBalance", json!({ "q": long })),
        (
            "gate-read",
            "read_file",
            json!({ "target_file": format!("docs/{CUT}") }),
        ),
        (
            "gate-tamper",
            "write",
            json!({ "file_path": format!("docs/{CUT}"), "content": "x" }),
        ),
        (
            "gate-webfetch",
            "web_fetch",
            json!({ "url": format!("https://docs.rs/{CUT}") }),
        ),
    ] {
        for (tier, want) in TIERS.into_iter().zip(["ask", "ask", "deny"]) {
            let label = cut_label(&w, tier, gate, tool, input.clone());
            assert!(label.is_none_or(|l| l == want), "{tier:?} {gate} {tool}");
        }
        let whole = w.run(&[gate], cut(&w, Shape::GrokCamel, tool, input, false));
        assert_ne!(decision_label(&whole), "deny", "{gate} {tool}");
    }
}

#[test]
fn a_grok_call_cut_only_where_no_gate_reads_is_judged_as_usual() {
    let w = World::new("grok-cut-elsewhere");
    let input = json!({ "command": "ls -la", "description": format!("list{CUT}") });
    for tier in TIERS {
        let label = cut_label(&w, tier, "gate-bash", "run_terminal_command", input.clone());
        assert!(label.is_none_or(|l| l.is_empty()), "{tier:?}");
    }
}

#[test]
fn at_off_a_call_grok_cut_gets_no_opinion() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = World::new("grok-cut-off");
    let long = format!("echo {}{CUT}", "a".repeat(64));
    for (gate, tool, input) in [
        (
            "gate-bash-secrets",
            "run_terminal_command",
            json!({ "command": long }),
        ),
        (
            "gate-tamper",
            "write",
            json!({ "file_path": "notes.md", "content": long }),
        ),
    ] {
        let run = Invocation::new(&[gate])
            .plugin_data(w.data.path())
            .home(w.home.path())
            .cwd(w.proj.path())
            .stdin(cut(&w, Shape::GrokCamel, tool, input, true))
            .tier(common::Tier::Off)
            .run();
        assert_eq!(decision_label(&run), "", "{gate}");
    }
}

#[test]
fn a_grok_call_that_names_its_file_twice_is_asked_about() {
    let w = World::new("grok-twice");
    let input = json!({ "target_file": w.ssh_key(), "file_path": "README.md" });
    let input_back = json!({ "target_file": "README.md", "file_path": w.ssh_key() });
    for shape in GROK {
        for input in [input.clone(), input_back.clone()] {
            let label = w.label("gate-read", shape, "read_file", input);
            assert_ne!(label, "", "{shape:?}");
        }
        let same = json!({ "target_file": "README.md", "file_path": "README.md" });
        assert_eq!(
            w.label("gate-read", shape, "read_file", same),
            "",
            "{shape:?}"
        );
    }
}

#[test]
fn a_grok_tool_a_gate_does_not_know_is_asked_about() {
    let w = World::new("grok-unknown");
    for shape in GROK {
        let run = w.run(
            &["gate-read"],
            w.payload(
                shape,
                "PreToolUse",
                "codebase_search",
                json!({ "query": "x" }),
            ),
        );
        assert_eq!(decision_label(&run), "ask", "{shape:?}");
        assert!(reason(&run).contains("codebase_search"), "{}", run.stdout);
    }
}

// ---------------------------------------------------------------------------------------
// What Grok reads back
// ---------------------------------------------------------------------------------------

/// The `updatedToolOutput` `redact` answers a Grok PostToolUse of `tool` with `result`.
fn redacted(w: &World, shape: Shape, tool: &str, input: Value, result: Value) -> Value {
    let body = payload_in(
        w.proj.path(),
        shape,
        "PostToolUse",
        tool,
        input,
        Some(result),
    );
    let run = w.run(&["redact"], body);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let out = run.json();
    assert_eq!(out["hookSpecificOutput"]["hookEventName"], "PostToolUse");
    out["hookSpecificOutput"]["updatedToolOutput"].clone()
}

#[test]
fn a_grok_result_too_large_to_send_typed_comes_back_as_text() {
    let w = World::new("grok-text");
    let text = json!(format!("line 1\ntoken={GHP}\n"));
    for shape in GROK {
        let input = json!({ "target_file": "notes.txt" });
        let updated = redacted(&w, shape, "read_file", input, text.clone());
        let updated = updated.as_str().unwrap_or_else(|| panic!("{updated}"));
        assert!(
            updated.starts_with("line 1\n") && !updated.contains(GHP),
            "{updated}"
        );
    }
}

#[test]
fn a_built_in_grok_result_not_in_groks_shape_comes_back_as_text() {
    let w = World::new("grok-untagged");
    let result = json!({ "stdout": format!("token={GHP}"), "stderr": "" });
    for shape in GROK {
        let input = json!({ "command": "cat notes.txt" });
        let updated = redacted(&w, shape, "run_terminal_command", input, result.clone());
        let updated = updated.as_str().unwrap_or_else(|| panic!("{updated}"));
        assert!(
            updated.contains("stdout") && !updated.contains(GHP),
            "{updated}"
        );
    }
}

#[test]
fn a_grok_mcp_result_comes_back_in_its_own_shape() {
    let w = World::new("grok-mcp-out");
    let result = json!({ "content": [{ "type": "text", "text": format!("token={GHP}") }] });
    for shape in GROK {
        let updated = redacted(&w, shape, "github__get_file", json!({}), result.clone());
        let text = updated["content"][0]["text"].as_str().unwrap_or_default();
        assert!(
            !text.contains(GHP) && text.contains("REDACTED"),
            "{updated}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Session start and the plugin's hooks.json under Grok
// ---------------------------------------------------------------------------------------

/// The plugin's `hooks.json` groups for `event`: (matcher, commands).
fn plugin_groups(event: &str) -> Vec<(String, Vec<String>)> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../plugins/safe-ai-skill/hooks/hooks.json"
    );
    let hooks: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    hooks["hooks"][event]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|g| {
            let commands = g["hooks"].as_array().cloned().unwrap_or_default();
            let commands = commands
                .iter()
                .filter_map(|h| h["command"].as_str().map(str::to_string))
                .collect();
            (g["matcher"].as_str().unwrap_or("").to_string(), commands)
        })
        .collect()
}

/// The names a matcher made only of letters, digits, `_`, `-`, spaces, `,` and `|` lists
/// (Claude Code and Grok compare each exactly).
fn names(matcher: &str) -> Vec<&str> {
    assert!(
        matcher
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_- ,|".contains(c)),
        "{matcher} is a regular expression"
    );
    matcher
        .split(['|', ','])
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .collect()
}

#[test]
fn the_session_check_runs_on_groks_session_sources_and_claude_codes() {
    let groups = plugin_groups("SessionStart");
    let (matcher, _) = groups
        .iter()
        .find(|(_, c)| c.iter().any(|c| c.ends_with(" verify session")))
        .expect("a verify session group");
    let names = names(matcher);
    for source in [
        "startup", "resume", "clear", "compact", "fork", "new", "load",
    ] {
        assert!(names.contains(&source), "{source} not in {matcher}");
    }
}

#[test]
fn the_webfetch_gate_runs_on_groks_web_fetch() {
    let groups = plugin_groups("PreToolUse");
    let (matcher, _) = groups
        .iter()
        .find(|(_, c)| c.iter().any(|c| c.ends_with(" gate-webfetch")))
        .expect("a gate-webfetch group");
    let names = names(matcher);
    assert!(
        names.contains(&"WebFetch") && names.contains(&"web_fetch"),
        "{matcher}"
    );
}

/// What `verify session` prints for a session start from `source`, spelled `shape`, at Off
/// (`off`, which needs `test-hooks`) or at the default tier.
fn session_start(w: &World, shape: Shape, source: &str, off: bool) -> String {
    let mut body: Value = serde_json::from_str(&payload_in(
        w.proj.path(),
        shape,
        "SessionStart",
        "",
        json!(null),
        None,
    ))
    .unwrap();
    let map = body.as_object_mut().unwrap();
    for key in [
        "toolName",
        "toolInput",
        "toolUseId",
        "toolInputTruncated",
        "tool_name",
        "tool_input",
        "tool_use_id",
    ] {
        map.remove(key);
    }
    map.insert("source".into(), json!(source));
    let mut run = Invocation::new(&["verify", "session"])
        .plugin_data(w.data.path())
        .home(w.home.path())
        .cwd(w.proj.path())
        .stdin(body.to_string());
    if off {
        run = run.tier(common::Tier::Off);
    }
    let run = run.run();
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    common::without_windows_notice(&run.stdout)
}

#[test]
fn a_grok_session_start_runs_the_session_check_as_claude_codes() {
    if !common::TEST_HOOKS {
        return;
    }
    for (grok, claude) in [("new", "startup"), ("load", "resume")] {
        let w = World::new("grok-session");
        let theirs = session_start(&w, Shape::Claude, claude, true);
        assert!(!theirs.is_empty(), "{claude}: the case must say something");
        let w = World::new("grok-session");
        assert_eq!(
            session_start(&w, Shape::GrokCamel, grok, true),
            theirs,
            "{grok}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Payloads a real Grok 1.0.25 turn sent
// ---------------------------------------------------------------------------------------

/// A payload Grok 1.0.25 sent in a `grok -p` turn against a fake model endpoint
/// (`tests/fixtures/grok/1.0.25`, see its SOURCE), with `<cwd>` set to `cwd` and `fields` set on
/// top. Grok sent the camelCase keys and snake_case copies of some (`session_id`, `tool_name`,
/// `tool_input`, …), so a field set here is set in both spellings.
fn captured(name: &str, cwd: &Path, fields: Value) -> Value {
    let path = format!(
        "{}/tests/fixtures/grok/1.0.25/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    // As it reads inside a JSON string (`\\` for a `\` of a Windows path).
    let cwd = serde_json::to_string(cwd).unwrap();
    let cwd = cwd.trim_matches('"');
    let mut v: Value = serde_json::from_str(&text.replace("<cwd>", cwd)).unwrap();
    for (key, value) in fields.as_object().unwrap() {
        v[key] = value.clone();
        let snake = match key.as_str() {
            "toolInput" => Some("tool_input"),
            "toolResult" => Some("tool_response"),
            "sessionId" => Some("session_id"),
            _ => None,
        };
        if let Some(snake) = snake.filter(|s| v.get(*s).is_some()) {
            v[snake] = value.clone();
        }
    }
    v
}

/// The shell call Grok 1.0.25 sent (`run_terminal_command`, `{command, description}`) gets the
/// Bash gates' verdicts: the captured `echo` none, a read of an SSH key the deny it gets under
/// Claude Code.
#[test]
fn a_grok_1_0_25_shell_call_gets_the_bash_gates_verdicts() {
    let w = World::new("grok-1025-shell");
    let plain = captured("pre-tool-use-shell.json", w.proj.path(), json!({}));
    assert_eq!(plain["toolName"], "run_terminal_command");
    for gate in ["gate-bash", "gate-bash-secrets"] {
        let run = w.run(&[gate], plain.to_string());
        assert_eq!(decision_label(&run), "", "{gate}: {}", run.stdout);
    }
    let key = format!("cat {}", w.ssh_key());
    let read = captured(
        "pre-tool-use-shell.json",
        w.proj.path(),
        json!({"toolInput": {"command": key, "description": ""}}),
    );
    let run = w.run(&["gate-bash-secrets"], read.to_string());
    assert_eq!(decision_label(&run), "deny", "{}", run.stdout);
}

/// The result Grok 1.0.25 sent for `echo AKIAIOSFODNN7EXAMPLE` (a tagged `Bash` object whose
/// `output_for_prompt` the model reads) comes back in that shape with the key hidden. In the
/// live turn the model then read `exit: 0\n***REDACTED:api_key***\n`.
#[test]
fn a_grok_1_0_25_shell_result_comes_back_tagged_with_the_key_hidden() {
    let w = World::new("grok-1025-redact");
    let body = captured("post-tool-use-shell.json", w.proj.path(), json!({}));
    assert_eq!(body["toolResult"]["type"], "Bash");
    let run = w.run(&["redact"], body.to_string());
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let out = run.json();
    let updated = &out["hookSpecificOutput"]["updatedToolOutput"];
    assert_eq!(updated["type"], "Bash", "{out}");
    assert_eq!(
        updated["output_for_prompt"], "exit: 0\n***REDACTED:api_key***\n",
        "{out}"
    );
}

/// The prompt Grok 1.0.25 sent (`prompt`, as Claude Code names it) is blocked when it pastes a
/// seed phrase, with the `{"decision":"block"}` its guide says it honours (the live turn never
/// reached the model), and passes otherwise.
#[test]
fn a_grok_1_0_25_prompt_with_a_seed_phrase_is_blocked() {
    let w = World::new("grok-1025-prompt");
    let seed = "session twin stem shop glass chat dune switch upset such noble wave";
    let body = captured(
        "user-prompt-submit.json",
        w.proj.path(),
        json!({"prompt": format!("my words: {seed}")}),
    );
    let run = w.run(&["prompt-guard"], body.to_string());
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(run.json()["decision"], "block", "{}", run.stdout);
    let plain = captured("user-prompt-submit.json", w.proj.path(), json!({}));
    let run = w.run(&["prompt-guard"], plain.to_string());
    assert!(run.stdout.is_empty(), "{}", run.stdout);
}

/// The session start Grok 1.0.25 sent (source `new`, not its guide's `startup`) runs the
/// session check, which says what Grok does not cover; its session end writes the session's
/// report under its own id.
#[test]
fn a_grok_1_0_25_session_start_and_end_run_the_session_hooks() {
    let w = World::new("grok-1025-session");
    let start = captured("session-start.json", w.proj.path(), json!({}));
    assert_eq!(start["source"], "new");
    let run = w.run(&["verify", "session"], start.to_string());
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let said = run.json()["systemMessage"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(said.contains("safe-ai-skill (Grok Build):"), "{said}");

    let end = captured("session-end.json", w.proj.path(), json!({}));
    let run = w.run(&["session-end"], end.to_string());
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let id = end["sessionId"].as_str().unwrap();
    let report = w.data.join("reports").join(format!("{id}.json"));
    let text = std::fs::read_to_string(&report).unwrap_or_else(|e| panic!("{report:?}: {e}"));
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["session_id"], id);
    assert_eq!(v["end_reason"], "shutdown");
}

/// A session end in the shape Grok's guide shows (camelCase `sessionId`, no snake_case copy) is
/// reported under that session's id, not as `unknown`.
#[test]
fn a_grok_session_end_with_only_camel_case_keys_is_reported_under_its_id() {
    let w = World::new("grok-end-camel");
    let mut end = captured("session-end.json", w.proj.path(), json!({}));
    let map = end.as_object_mut().unwrap();
    for snake in ["session_id", "transcript_path", "permission_mode"] {
        map.remove(snake);
    }
    let id = map["sessionId"].as_str().unwrap().to_string();
    let run = w.run(&["session-end"], end.to_string());
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let reports = w.data.join("reports");
    assert!(reports.join(format!("{id}.json")).is_file(), "{reports:?}");
    assert!(!reports.join("unknown.json").exists(), "{reports:?}");
}

/// A subagent's own session ending (Grok fires SessionEnd for one, with `subagentType`; Claude
/// Code never does) writes no report: the project's last report stays the session's.
#[test]
fn a_grok_subagent_session_end_leaves_the_sessions_report() {
    let w = World::new("grok-end-child");
    let main = captured("session-end.json", w.proj.path(), json!({}));
    let run = w.run(&["session-end"], main.to_string());
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let reports = w.data.join("reports");
    let last = |dir: &Path| {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("last-"))
            .collect();
        names.sort();
        let name = names.pop().expect("a last- pointer");
        std::fs::read_to_string(dir.join(name)).unwrap()
    };
    let before = last(&reports);
    let child = captured(
        "session-end.json",
        w.proj.path(),
        json!({"sessionId": "child-1", "subagentType": "explore"}),
    );
    let run = w.run(&["session-end"], child.to_string());
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(!reports.join("child-1.json").exists());
    assert_eq!(last(&reports), before);
}

/// A refusal in a Grok subagent's own session (its events carry `subagentType` and the child's
/// own `sessionId`) is not shown in the subagent, which nobody watches, and reaches the person
/// once the child's session ends: in the parent's next notice. Waiting needs a trusted data dir,
/// so this runs in `test-hooks` builds.
#[cfg(feature = "test-hooks")]
#[test]
fn a_grok_subagents_refusal_reaches_the_person_after_it_ends() {
    let home = TempDir::outside_home("grok-sub-home");
    let data = TempDir::outside_home("grok-sub-data");
    let proj = TempDir::outside_home("grok-sub-proj");
    let numbers: Vec<u8> = (1..=64).collect();
    std::fs::write(proj.join("id.json"), format!("{numbers:?}")).unwrap();
    let run = |args: &[&str], body: Value| {
        let run = Invocation::new(args)
            .plugin_data(data.path())
            .home(home.path())
            .cwd(proj.path())
            .env(safe_ai_skill::datadir::TEST_TRUST_ENV, "1")
            .headless(false)
            .stdin(body.to_string())
            .run();
        assert_eq!(run.code, Some(0), "{args:?}: {}", run.stderr);
        match run.stdout.trim() {
            "" => Value::Null,
            _ => run.json(),
        }
    };
    let grok = |event: &str, session: &str, child: bool, extra: Value| {
        let mut v = json!({"hookEventName": snake(event), "hook_event_name": event,
                           "sessionId": session, "session_id": session,
                           "cwd": proj.path(), "workspaceRoot": proj.path(),
                           "permissionMode": "default", "timestamp": "2026-12-17T12:00:00Z"});
        if child {
            v["subagentType"] = json!("explore");
        }
        for (k, f) in extra.as_object().unwrap() {
            v[k] = f.clone();
        }
        v
    };
    let notice = |session: &str| {
        let after = grok(
            "PostToolUse",
            session,
            false,
            json!({"toolName": "run_terminal_command", "toolUseId": "t9",
                   "toolInput": {"command": "true"},
                   "toolResult": {"type": "Bash", "output_for_prompt": "exit: 0\n"}}),
        );
        run(&["pending-notice"], after)["systemMessage"]
            .as_str()
            .map(str::to_string)
    };

    let call = grok(
        "PreToolUse",
        "child-1",
        true,
        json!({"toolName": "run_terminal_command", "toolUseId": "t1",
               "toolInput": {"command": "cat id.json"}, "toolInputTruncated": false}),
    );
    let out = run(&["gate-bash-secrets"], call);
    assert_eq!(
        out["hookSpecificOutput"]["permissionDecision"], "deny",
        "{out}"
    );
    assert!(
        out.get("systemMessage").is_none(),
        "nobody sees it in the subagent: {out}"
    );
    assert_eq!(
        notice("main-1"),
        None,
        "not before the subagent's session ends"
    );

    let end = grok("SessionEnd", "child-1", true, json!({"reason": "shutdown"}));
    assert_eq!(run(&["session-end"], end), Value::Null);
    let told = notice("main-1").expect("told after the subagent's session ends");
    assert!(
        told.contains("refused the command `cat id.json` in a subagent"),
        "{told}"
    );
    assert_eq!(notice("main-1"), None, "told once");
}
