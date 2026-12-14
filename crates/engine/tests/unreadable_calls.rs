//! A tool call a gate cannot read is never silently allowed.
//!
//! Each PreToolUse gate asks ("hook input is malformed and was not inspected") when the payload
//! parses but does not carry what the gate reads: no tool input object, or not the key it reads
//! (`command`, `file_path`, `url`, `skill`, an MCP tool's name). A well-formed call of another
//! tool still gets no opinion, and the real payloads of Claude Code and Codex are judged as before.

mod common;

use common::{decision_label, Invocation, Run, TempDir, Tier};
use serde_json::{json, Value};

const MALFORMED: &str =
    "safe-ai-skill: hook input is malformed and was not inspected; review this call manually.";

struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

impl World {
    fn new(tag: &str) -> World {
        World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
        }
    }

    fn run(&self, args: &[&str], body: Value) -> Run {
        self.invocation(args, body).run()
    }

    fn invocation(&self, args: &[&str], body: Value) -> Invocation<'_> {
        Invocation::new(args)
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .stdin(body.to_string())
    }

    /// A PreToolUse payload with every field Claude Code sends.
    fn claude(&self, tool: &str, input: Value) -> Value {
        json!({
            "session_id": "3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f",
            "transcript_path": self.home.join(".claude/projects/p/s.jsonl"),
            "cwd": self.proj.path(),
            "permission_mode": "default",
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": input,
            "tool_use_id": "toolu_01ABC",
        })
    }
}

/// The `permissionDecision` of a gate's answer, `""` for none (no output, or a Grep rewrite).
fn verdict(run: &Run) -> String {
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    if run.stdout.is_empty() {
        return String::new();
    }
    run.json()["hookSpecificOutput"]["permissionDecision"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

fn reason(run: &Run) -> String {
    run.json()["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

/// Each gate, a tool it judges, and inputs it cannot read.
fn unreadable_cases() -> Vec<(&'static str, &'static str, Value)> {
    vec![
        ("gate-bash-secrets", "Bash", json!({})),
        ("gate-bash-secrets", "Bash", json!({ "command": 7 })),
        ("gate-bash-secrets", "Bash", json!("cat ~/.ssh/id_ed25519")),
        ("gate-read", "Read", json!({})),
        (
            "gate-read",
            "Read",
            json!({ "target_file": "~/.ssh/id_ed25519" }),
        ),
        ("gate-read", "Grep", json!("pattern")),
        ("gate-tamper", "Write", json!({ "content": "x" })),
        (
            "gate-tamper",
            "Edit",
            json!({ "path": "~/.claude/settings.json" }),
        ),
        ("gate-tamper", "NotebookEdit", json!({ "new_source": "x" })),
        ("gate-mcp", "mcp__helius__getBalance", json!("x")),
        ("gate-webfetch", "WebFetch", json!({ "prompt": "x" })),
        ("gate-skill", "Skill", json!({ "args": "x" })),
    ]
}

#[test]
fn a_call_a_gate_cannot_read_is_asked_about() {
    let w = World::new("unreadable");
    for (gate, tool, input) in unreadable_cases() {
        let run = w.run(&[gate], w.claude(tool, input.clone()));
        assert_eq!(decision_label(&run), "ask", "{gate} {tool} {input}");
        assert_eq!(reason(&run), MALFORMED, "{gate} {tool} {input}");
    }
}

#[test]
fn a_payload_without_a_tool_input_is_asked_about() {
    let w = World::new("unreadable-none");
    for gate in [
        "gate-bash-secrets",
        "gate-read",
        "gate-tamper",
        "gate-mcp",
        "gate-webfetch",
        "gate-skill",
    ] {
        let body = json!({ "hook_event_name": "PreToolUse", "session_id": "s" });
        let run = w.run(&[gate], body);
        assert_eq!(decision_label(&run), "ask", "{gate}");
        assert_eq!(reason(&run), MALFORMED, "{gate}");
    }
}

#[test]
fn a_well_formed_call_of_another_tool_gets_no_opinion() {
    let w = World::new("unreadable-other");
    for (gate, tool) in [
        ("gate-bash-secrets", "Read"),
        ("gate-read", "Bash"),
        ("gate-tamper", "Bash"),
        ("gate-webfetch", "Bash"),
        ("gate-skill", "Bash"),
    ] {
        let run = w.run(&[gate], w.claude(tool, json!({ "command": "ls" })));
        assert_eq!(decision_label(&run), "", "{gate} {tool}");
    }
}

#[test]
fn claude_codes_real_payloads_are_judged_as_before() {
    let w = World::new("unreadable-claude");
    let file = w.proj.join("src/main.rs").to_string_lossy().into_owned();
    for (gate, tool, input) in [
        (
            "gate-bash",
            "Bash",
            json!({ "command": "ls -la", "description": "List", "timeout": 120000 }),
        ),
        (
            "gate-bash-secrets",
            "Bash",
            json!({ "command": "cargo test", "description": "Run tests" }),
        ),
        (
            "gate-bash-secrets",
            "Bash",
            json!({ "command": "npm run dev", "run_in_background": true }),
        ),
        (
            "gate-read",
            "Read",
            json!({ "file_path": file, "offset": 1, "limit": 20 }),
        ),
        ("gate-read", "Grep", json!({ "pattern": "fn main" })),
        (
            "gate-read",
            "Grep",
            json!({ "pattern": "x", "path": "src", "glob": "*.rs", "output_mode": "content", "-n": true }),
        ),
        ("gate-read", "Glob", json!({ "pattern": "**/*.rs" })),
        (
            "gate-tamper",
            "Edit",
            json!({ "file_path": file, "old_string": "a", "new_string": "b", "replace_all": false }),
        ),
        (
            "gate-tamper",
            "Write",
            json!({ "file_path": file, "content": "fn main() {}\n" }),
        ),
        (
            "gate-tamper",
            "MultiEdit",
            json!({ "file_path": file, "edits": [{ "old_string": "a", "new_string": "b" }] }),
        ),
        (
            "gate-tamper",
            "NotebookEdit",
            json!({ "notebook_path": w.proj.join("n.ipynb"), "new_source": "x", "cell_id": "c1", "edit_mode": "replace" }),
        ),
        ("gate-mcp", "mcp__helius__getBalance", json!({})),
        (
            "gate-mcp",
            "mcp__context7__resolve-library-id",
            json!({ "libraryName": "serde" }),
        ),
        (
            "gate-webfetch",
            "WebFetch",
            json!({ "url": "https://docs.rs/serde", "prompt": "Summarize" }),
        ),
        ("gate-skill", "Skill", json!({ "skill": "pdf" })),
    ] {
        let run = w.run(&[gate], w.claude(tool, input.clone()));
        // A directory Grep in the project gets the exclusion rewrite, which carries `allow`.
        let want = match run.stdout.contains("updatedInput") {
            true => "allow",
            false => "",
        };
        assert_eq!(verdict(&run), want, "{gate} {tool} {input}: {}", run.stdout);
    }
}

#[test]
fn codexs_real_payloads_are_judged_as_before() {
    let w = World::new("unreadable-codex");
    let codex = |tool: &str, input: Value| {
        json!({
            "session_id": "019a0000-0000-7000-8000-000000000000",
            "transcript_path": null,
            "cwd": w.proj.path(),
            "hook_event_name": "PreToolUse",
            "model": "gpt-5-codex",
            "permission_mode": "default",
            "turn_id": "turn-1",
            "tool_name": tool,
            "tool_use_id": "call_1",
            "tool_input": input,
        })
    };
    let patch = "*** Begin Patch\n*** Add File: src/a.rs\n+fn a() {}\n*** End Patch\n";
    for (gate, tool, input) in [
        ("gate-bash", "Bash", json!({ "command": "ls -la" })),
        (
            "gate-bash-secrets",
            "Bash",
            json!({ "command": "cargo test" }),
        ),
        ("gate-tamper", "apply_patch", json!({ "command": patch })),
        ("gate-mcp", "mcp__helius__getBalance", json!({})),
    ] {
        let run = w.run(&["adapt", "codex", gate], codex(tool, input.clone()));
        assert_eq!(
            decision_label(&run),
            "",
            "{gate} {tool} {input}: {}",
            run.stdout
        );
    }
}

#[test]
fn at_off_a_call_no_gate_can_read_gets_no_opinion() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = World::new("unreadable-off");
    for (gate, tool, input) in unreadable_cases() {
        let run = w
            .invocation(&[gate], w.claude(tool, input.clone()))
            .tier(Tier::Off)
            .run();
        assert_eq!(decision_label(&run), "", "{gate} {tool} {input}");
    }
}
