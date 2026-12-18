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

/// A `Delete` gets the Bash gates' verdict on the removal it makes: a default wallet, an SSH key
/// or safe-ai-skill's own state is denied, and so is the project folder, as `rm -rf` of them is;
/// an ordinary file or folder of the project gets nothing.
#[test]
fn an_agents_window_delete_gets_the_bash_gates_verdict_on_its_removal() {
    let w = World::new("aw-delete");
    let wallet = w.home.join(".config/solana/id.json");
    let key = w.home.join(".ssh/id_ed25519");
    let state = w.data.join("tier.json");
    for (file, text) in [
        (&wallet, format!("{:?}\n", (1..=64).collect::<Vec<u8>>())),
        (&key, "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n".to_string()),
        (&state, "{}\n".to_string()),
        (&w.proj.join("build/out.txt"), "x\n".to_string()),
    ] {
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, text).unwrap();
    }
    let delete = |path: &Path| pre_tool_use(w.proj.path(), "Delete", json!({ "path": path }));
    let judged = |call: &Value| {
        let bash = w.run(&["gate-bash"], call);
        let secrets = w.run(&["gate-bash-secrets"], call);
        [decision_label(&bash), decision_label(&secrets)]
    };
    for path in [&wallet, &key, &state, &w.proj.path().to_path_buf()] {
        let verdicts = judged(&delete(path));
        assert!(
            verdicts.contains(&"deny".to_string()),
            "{path:?}: {verdicts:?}"
        );
    }
    for path in [w.proj.join("build/out.txt"), w.proj.join("build")] {
        assert_eq!(judged(&delete(&path)), ["", ""], "{path:?}");
    }
    let relative = pre_tool_use(
        w.proj.path(),
        "Delete",
        json!({"target_file": "build/out.txt"}),
    );
    assert_eq!(judged(&relative), ["", ""]);
    // A path under a key the translation does not read: every string the call holds is judged as
    // a path it may remove, so a protected file named anywhere in it is refused, and an ordinary
    // one, or a sentence, gets nothing.
    for named in [&wallet, &key, &state] {
        let call = json!({"files": [named], "reason": "clean up"});
        let verdicts = judged(&pre_tool_use(w.proj.path(), "Delete", call));
        assert!(
            verdicts.contains(&"deny".to_string()),
            "{named:?}: {verdicts:?}"
        );
    }
    let ordinary = json!({"files": ["build/out.txt"], "reason": "clean up"});
    let verdicts = judged(&pre_tool_use(w.proj.path(), "Delete", ordinary));
    assert_eq!(verdicts, ["", ""]);
}

/// Whether Claude Code's `matcher` picks `tool`: letters, digits, `_`, `-`, spaces, `,` and `|`
/// only are exact names; anything else is an unanchored regular expression, of which only the
/// alternatives `hooks.json` uses are modelled (a word, or a word then `.*`: found anywhere).
fn picks(matcher: &str, tool: &str) -> bool {
    let exact = matcher
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "_- ,|".contains(c));
    if exact {
        return matcher.split(['|', ',']).any(|n| n.trim() == tool);
    }
    matcher.split('|').any(|alt| {
        let word = alt.strip_suffix(".*").unwrap_or(alt);
        let special = ['.', '*', '+', '?', '[', '(', '{', '^', '$', '\\'];
        assert!(
            !word.contains(special),
            "{matcher}: {alt} is not modelled here"
        );
        tool.contains(word)
    })
}

/// The subcommands `hooks` runs on `event` for `tool`, sorted.
fn hooks_for(hooks: &Value, event: &str, tool: &str) -> Vec<String> {
    let groups = hooks["hooks"][event]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut out: Vec<String> = groups
        .iter()
        .filter(|g| picks(g["matcher"].as_str().unwrap_or(""), tool))
        .flat_map(|g| g["hooks"].as_array().cloned().unwrap_or_default())
        .filter_map(|h| Some(h["command"].as_str()?.rsplit(' ').next()?.to_string()))
        .collect();
    out.sort();
    out
}

/// The plugin's `hooks.json` sends the Agents Window's `Delete` to the Bash gates and its
/// `MCP:<tool>` calls wherever Claude Code's MCP calls go; for Claude Code's own tools and MCP
/// tools, it runs the same hooks as without the `Delete` and `MCP:.*` matchers.
#[test]
fn the_plugin_matchers_reach_delete_and_mcp_calls_and_nothing_new_of_claude_codes() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../plugins/safe-ai-skill/hooks/hooks.json"
    );
    let hooks: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(
        hooks_for(&hooks, "PreToolUse", "Delete"),
        ["gate-bash", "gate-bash-secrets"]
    );
    assert_eq!(hooks_for(&hooks, "PreToolUse", "MCP:sendSol"), ["gate-mcp"]);
    for event in ["PostToolUse", "PostToolUseFailure"] {
        let window = hooks_for(&hooks, event, "MCP:x");
        assert_eq!(window, hooks_for(&hooks, event, "mcp__s__x"), "{event}");
    }
    let mut before = hooks.clone();
    for groups in before["hooks"].as_object_mut().unwrap().values_mut() {
        for g in groups.as_array_mut().unwrap() {
            if let Some(m) = g["matcher"].as_str() {
                g["matcher"] = json!(m.replace("|Delete", "").replace("|MCP:.*", ""));
            }
        }
    }
    // Claude Code's tools (its tools reference) and MCP names.
    let tools = [
        "Agent",
        "AskUserQuestion",
        "Bash",
        "BashOutput",
        "Edit",
        "ExitPlanMode",
        "Glob",
        "Grep",
        "KillShell",
        "LSP",
        "Monitor",
        "MultiEdit",
        "NotebookEdit",
        "NotebookRead",
        "Read",
        "Skill",
        "SlashCommand",
        "Task",
        "TodoWrite",
        "WebFetch",
        "WebSearch",
        "Write",
        "mcp__helius__sendSol",
        "mcp__plugin_kit_db__query",
        "mcp__x__MCP_y",
    ];
    for event in [
        "PreToolUse",
        "PostToolUse",
        "PostToolUseFailure",
        "PermissionRequest",
    ] {
        for tool in tools {
            let now = hooks_for(&hooks, event, tool);
            assert_eq!(now, hooks_for(&before, event, tool), "{event} {tool}");
        }
    }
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
    let wallet = w.home.join(".config/solana/id.json");
    std::fs::create_dir_all(wallet.parent().unwrap()).unwrap();
    std::fs::write(&wallet, format!("{:?}\n", (1..=64).collect::<Vec<u8>>())).unwrap();
    let delete = |input: Value| pre_tool_use(w.proj.path(), "Delete", input);
    for (gate, call) in [
        ("gate-bash", shell(w.proj.path(), MAINNET_DEPLOY)),
        (
            "gate-bash-secrets",
            shell(w.proj.path(), &format!("cat {}", key.display())),
        ),
        ("gate-bash", delete(json!({ "path": wallet }))),
        ("gate-bash", delete(json!({ "files": [wallet] }))),
        ("gate-bash-secrets", delete(json!({ "files": [key] }))),
    ] {
        let run = Invocation::new(&[gate])
            .plugin_data(w.data.path())
            .home(w.home.path())
            .cwd(w.proj.path())
            .tier(common::Tier::Off)
            .stdin(call.to_string())
            .run();
        assert_eq!(decision_label(&run), "", "{gate}: {}", run.stdout);
    }
}
