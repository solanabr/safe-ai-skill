//! Grok's Agents Window: a second hook surface of Grok Build, whose hooks get Cursor's payload
//! shape (snake_case keys, `conversation_id`, `generation_id`, `cursor_version`,
//! `workspace_roots`; `preToolUse` with `tool_name: "Shell"` and `tool_input.command` and
//! `working_directory`; MCP tools as `MCP:<tool>`), and whose `preToolUse` does not enforce an
//! `ask` (https://docs.grok.com/build/agents-window/hooks.md, read 2026-12-17). safe-ai-skill reads
//! those payloads as Claude Code's and answers an ask with a deny there, as under Codex. At Off it
//! says nothing.

mod common;

use std::path::Path;

use common::{decision_label, Invocation, Run, TempDir};
use serde_json::{json, Value};

const MAINNET_DEPLOY: &str = "solana program deploy x.so --url mainnet-beta";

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

    fn run(&self, args: &[&str], body: &Value) -> Run {
        Invocation::new(args)
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .stdin(body.to_string())
            .run()
    }
}

/// A `preToolUse` payload of the Agents Window for `tool` in `cwd`, every documented key set.
fn pre_tool_use(cwd: &Path, tool: &str, input: Value) -> Value {
    json!({
        "conversation_id": "conv-aw-1", "generation_id": "gen-1", "model": "grok-4.5",
        "model_id": "grok-4.5", "model_params": {}, "hook_event_name": "preToolUse",
        "cursor_version": "2.0.21", "workspace_roots": [cwd], "user_email": "user@example.com",
        "transcript_path": null, "tool_name": tool, "tool_input": input, "tool_use_id": "t1",
        "cwd": cwd, "agent_message": "",
    })
}

fn shell(cwd: &Path, command: &str) -> Value {
    pre_tool_use(
        cwd,
        "Shell",
        json!({"command": command, "working_directory": cwd}),
    )
}

/// The same call as Claude Code sends it.
fn claude(cwd: &Path, tool: &str, input: Value) -> Value {
    json!({"hook_event_name": "PreToolUse", "session_id": "s", "cwd": cwd,
           "tool_name": tool, "tool_input": input, "tool_use_id": "t1"})
}

fn reason(run: &Run) -> String {
    run.json()["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

/// A mainnet deploy, which Claude Code is asked about at Relaxed, is denied under the Agents
/// Window, whose `preToolUse` would run the call on an ask; the reason says why.
#[test]
fn an_agents_window_shell_call_gets_the_bash_gates_and_an_ask_is_a_deny() {
    let w = World::new("aw-deploy");
    let theirs = w.run(
        &["gate-bash"],
        &claude(w.proj.path(), "Bash", json!({"command": MAINNET_DEPLOY})),
    );
    assert_eq!(decision_label(&theirs), "ask", "{}", theirs.stdout);
    let run = w.run(&["gate-bash"], &shell(w.proj.path(), MAINNET_DEPLOY));
    assert_eq!(decision_label(&run), "deny", "{}", run.stdout);
    let why = reason(&run);
    assert!(
        why.contains("Agents Window does not enforce a hook's ask"),
        "{why}"
    );
    // Claude Code's reason, without its "— approve to proceed" tail, then why it is a deny.
    let theirs = reason(&theirs);
    let head = theirs
        .split(" — ")
        .next()
        .unwrap_or_default()
        .trim_end_matches('.');
    assert!(!head.is_empty() && why.starts_with(head), "{why}\n{theirs}");

    for command in ["ls -la", "cargo test", "git status"] {
        for gate in ["gate-bash", "gate-bash-secrets"] {
            let run = w.run(&[gate], &shell(w.proj.path(), command));
            assert_eq!(decision_label(&run), "", "{gate} {command}: {}", run.stdout);
        }
    }
}

/// `working_directory` is where a relative path resolves, as Codex's `workdir`: a wallet read
/// spelled relative to the Solana config folder is denied.
#[test]
fn an_agents_window_shell_call_is_judged_in_its_working_directory() {
    let w = World::new("aw-workdir");
    let solana = w.home.join(".config/solana");
    std::fs::create_dir_all(&solana).unwrap();
    let keypair = format!("{:?}\n", (1..=64).collect::<Vec<u8>>());
    std::fs::write(solana.join("id.json"), keypair).unwrap();
    let call = pre_tool_use(
        w.proj.path(),
        "Shell",
        json!({"command": "cat id.json", "working_directory": solana}),
    );
    let run = w.run(&["gate-bash-secrets"], &call);
    assert_eq!(decision_label(&run), "deny", "{}", run.stdout);
}

/// A write to Claude Code's settings (the Agents Window sends Claude Code's edits as `Write`, with
/// `path` and `contents`) gets the tamper gate's verdict, an ask turned into a deny.
#[test]
fn an_agents_window_write_to_claude_settings_is_denied() {
    let w = World::new("aw-write");
    let settings = w.proj.join(".claude/settings.json");
    std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
    std::fs::write(&settings, "{}\n").unwrap();
    let text = r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"x"}]}]}}"#;
    let theirs = w.run(
        &["gate-tamper"],
        &claude(
            w.proj.path(),
            "Write",
            json!({"file_path": settings, "content": text}),
        ),
    );
    assert_ne!(decision_label(&theirs), "", "{}", theirs.stdout);
    let call = pre_tool_use(
        w.proj.path(),
        "Write",
        json!({"path": settings, "contents": text}),
    );
    let run = w.run(&["gate-tamper"], &call);
    assert_eq!(decision_label(&run), "deny", "{}", run.stdout);
}

/// An MCP call (`MCP:<tool>`, the server named by `mcp_server_name`) gets the MCP gate's
/// verdict on its Claude Code name.
#[test]
fn an_agents_window_mcp_call_gets_the_mcp_gates_verdict() {
    let w = World::new("aw-mcp");
    let args = json!({"destination": "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin",
                      "lamports": 1_000_000_000u64});
    let mut call = pre_tool_use(w.proj.path(), "MCP:heliusWrite.sendSol", args.clone());
    call["mcp_server_name"] = json!("helius");
    let theirs = w.run(
        &["gate-mcp"],
        &claude(w.proj.path(), "mcp__helius__heliusWrite.sendSol", args),
    );
    let theirs = decision_label(&theirs);
    assert!(theirs == "ask" || theirs == "deny", "{theirs}");
    let run = w.run(&["gate-mcp"], &call);
    assert_eq!(decision_label(&run), "deny", "{}", run.stdout);
}

/// A read of an SSH key through the shell keeps its deny.
#[test]
fn an_agents_window_shell_read_of_an_ssh_key_is_denied() {
    let w = World::new("aw-ssh");
    let key = w.home.join(".ssh/id_ed25519");
    std::fs::create_dir_all(key.parent().unwrap()).unwrap();
    std::fs::write(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n").unwrap();
    let command = format!("cat {}", key.display());
    let run = w.run(&["gate-bash-secrets"], &shell(w.proj.path(), &command));
    assert_eq!(decision_label(&run), "deny", "{}", run.stdout);
}

/// At Off safe-ai-skill says nothing under the Agents Window either: no ask turned into a deny,
/// no gate's verdict.
#[cfg(feature = "test-hooks")]
#[test]
fn at_off_the_agents_window_gets_no_opinion() {
    let w = World::new("aw-off");
    let key = w.home.join(".ssh/id_ed25519");
    std::fs::create_dir_all(key.parent().unwrap()).unwrap();
    std::fs::write(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n").unwrap();
    for (gate, command) in [
        ("gate-bash", MAINNET_DEPLOY.to_string()),
        ("gate-bash-secrets", format!("cat {}", key.display())),
    ] {
        let run = Invocation::new(&[gate])
            .plugin_data(w.data.path())
            .home(w.home.path())
            .cwd(w.proj.path())
            .tier(common::Tier::Off)
            .stdin(shell(w.proj.path(), &command).to_string())
            .run();
        assert_eq!(decision_label(&run), "", "{gate}: {}", run.stdout);
    }
}
