//! Every refusal reaches the person once (`refusals.rs`): a deny in the main conversation says
//! so in its own `systemMessage`; one that Claude Code shows nobody (a subagent's, a permission
//! request's, a blocked settings change, a headless run's) waits for the next hook whose message
//! the person sees. Waiting needs a trusted data dir, so those tests run in `test-hooks` builds.

mod common;

use common::{Invocation, Run, TempDir};
use serde_json::{json, Value};

const KEYPAIR_REASON: &str = "Reading secret file `id.json` via `cat` is blocked (possible \
                              Solana keypair: `id.json`)";

struct World {
    home: TempDir,
    data: TempDir,
    proj: TempDir,
}

impl World {
    fn new(tag: &str) -> Self {
        let world = World {
            home: TempDir::outside_home(&format!("{tag}-home")),
            data: TempDir::outside_home(&format!("{tag}-data")),
            proj: TempDir::outside_home(&format!("{tag}-proj")),
        };
        let numbers: Vec<u8> = (1..=64).collect();
        std::fs::write(world.proj.join("id.json"), format!("{numbers:?}")).unwrap();
        std::fs::create_dir_all(world.proj.join(".claude")).unwrap();
        world
    }

    fn run(&self, args: &[&str], stdin: Value, headless: bool) -> Run {
        let run = Invocation::new(args)
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .env(safe_ai_skill::datadir::TEST_TRUST_ENV, "1")
            .headless(headless)
            .stdin(stdin.to_string())
            .run();
        assert_eq!(run.code, Some(0), "{args:?}: {}", run.stderr);
        run
    }

    /// A PreToolUse Bash call through `gate`, in `session` (and `agent`, a subagent).
    fn bash(
        &self,
        gate: &str,
        session: &str,
        agent: Option<&str>,
        call: &str,
        command: &str,
    ) -> Value {
        let mut payload = json!({
            "session_id": session,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_use_id": call,
            "cwd": self.proj.path(),
            "tool_input": { "command": command },
        });
        if let Some(agent) = agent {
            payload["agent_id"] = json!(agent);
        }
        output(&self.run(&[gate], payload, false))
    }

    /// The PostToolUse `pending-notice` after a `tool` call in `session`'s main conversation.
    fn after(&self, session: &str, tool: &str) -> Option<String> {
        let run = self.run(
            &["pending-notice"],
            json!({
                "session_id": session,
                "hook_event_name": "PostToolUse",
                "tool_name": tool,
                "cwd": self.proj.path(),
                "tool_input": {},
                "tool_response": {},
            }),
            false,
        );
        told(&output(&run))
    }

    /// `prompt-guard` at a prompt in `session`.
    fn prompt(&self, session: &str) -> Option<String> {
        let run = self.run(
            &["prompt-guard"],
            json!({
                "session_id": session,
                "hook_event_name": "UserPromptSubmit",
                "cwd": self.proj.path(),
                "prompt": "carry on",
            }),
            false,
        );
        told(&output(&run))
    }

    /// `verify session` as `session` starts (`source`).
    #[cfg(feature = "test-hooks")]
    fn start(&self, session: &str, source: &str) -> Option<String> {
        let run = self.run(
            &["verify", "session"],
            json!({
                "session_id": session,
                "hook_event_name": "SessionStart",
                "source": source,
                "cwd": self.proj.path(),
            }),
            false,
        );
        told(&output(&run))
    }
}

fn output(run: &Run) -> Value {
    match run.stdout.trim() {
        "" => Value::Null,
        _ => run.json(),
    }
}

fn told(out: &Value) -> Option<String> {
    out["systemMessage"].as_str().map(str::to_string)
}

fn decision(out: &Value) -> &str {
    out["hookSpecificOutput"]["permissionDecision"]
        .as_str()
        .unwrap_or("")
}

#[test]
fn a_deny_in_the_main_conversation_says_what_was_refused() {
    let world = World::new("rf-main");
    let out = world.bash("gate-bash-secrets", "s1", None, "toolu_1", "cat id.json");
    assert_eq!(decision(&out), "deny", "{out}");
    assert_eq!(
        told(&out).as_deref(),
        Some(
            format!("safe-ai-skill refused the command `cat id.json`: {KEYPAIR_REASON}.").as_str()
        ),
        "{out}"
    );
    // The reason still goes to Claude as it was.
    assert_eq!(
        out["hookSpecificOutput"]["permissionDecisionReason"],
        KEYPAIR_REASON
    );
    // A file tool's deny names the file.
    let read = world.run(
        &["gate-read"],
        json!({
            "session_id": "s1",
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_use_id": "toolu_2",
            "cwd": world.proj.path(),
            "tool_input": { "file_path": world.proj.join("id.json") },
        }),
        false,
    );
    let msg = told(&output(&read)).unwrap_or_default();
    assert!(msg.starts_with("safe-ai-skill refused reading `"), "{msg}");
    assert!(
        msg.contains("id.json`: Protected secret file blocked"),
        "{msg}"
    );
}

/// The deletes, volume cleanup and `~/.ssh/config` programs refused at every tier.
const EVERY_TIER: [(&str, &str); 4] = [
    (
        "rm -rf ~/Documents",
        "delete guard: this deletes `~/Documents`",
    ),
    ("rm -rf *", "delete guard: this deletes `*`"),
    ("docker volume prune -af", "volume guard: "),
    (
        "printf 'Host a\\n ProxyCommand nc a 22\\n' >> ~/.ssh/config",
        "ssh guard: `ProxyCommand nc a 22`",
    ),
];

impl World {
    /// [`World::new`] with a home folder, a repository and a `~/.ssh` to refuse deleting or
    /// changing.
    fn with_home(tag: &str) -> Self {
        let world = World::new(tag);
        std::fs::create_dir_all(world.home.join("Documents")).unwrap();
        std::fs::create_dir_all(world.home.join(".ssh")).unwrap();
        std::fs::create_dir_all(world.proj.join(".git")).unwrap();
        world
    }

    /// A PreToolUse Write of `~/.ssh/config` through `gate-tamper`, in `session` (and `agent`).
    fn write_ssh_config(&self, session: &str, agent: Option<&str>, content: &str) -> Value {
        let mut payload = json!({
            "session_id": session,
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_use_id": "toolu_w",
            "cwd": self.proj.path(),
            "tool_input": { "file_path": self.home.join(".ssh").join("config"), "content": content },
        });
        if let Some(agent) = agent {
            payload["agent_id"] = json!(agent);
        }
        output(&self.run(&["gate-tamper"], payload, false))
    }
}

#[test]
fn deletes_volumes_and_ssh_programs_are_told_in_the_main_conversation() {
    for (i, (command, why)) in EVERY_TIER.iter().enumerate() {
        let world = World::with_home(&format!("rf-gates-{i}"));
        let out = world.bash("gate-bash-secrets", "s1", None, "toolu_1", command);
        assert_eq!(decision(&out), "deny", "{command}: {out}");
        let msg = told(&out).unwrap_or_default();
        let head = format!("safe-ai-skill refused the command `{command}`: {why}");
        assert!(msg.starts_with(&head), "{command}: {msg}");
    }
    let world = World::with_home("rf-gates-write");
    let out = world.write_ssh_config("s1", None, "Host a\n  ProxyCommand nc a 22\n");
    assert_eq!(decision(&out), "deny", "{out}");
    let msg = told(&out).unwrap_or_default();
    assert!(msg.starts_with("safe-ai-skill refused writing `"), "{msg}");
    assert!(msg.contains("ssh guard: `ProxyCommand nc a 22`"), "{msg}");
}

#[cfg(feature = "test-hooks")]
#[test]
fn deletes_volumes_and_ssh_programs_in_a_subagent_are_told_when_it_returns() {
    let world = World::with_home("rf-gates-sub");
    for (i, (command, _)) in EVERY_TIER.iter().enumerate() {
        let out = world.bash(
            "gate-bash-secrets",
            "s1",
            Some("agent-1"),
            &format!("toolu_{i}"),
            command,
        );
        assert_eq!(decision(&out), "deny", "{command}: {out}");
        assert!(told(&out).is_none(), "{command}: {out}");
    }
    let out = world.write_ssh_config("s1", Some("agent-1"), "Host a\n  LocalCommand /tmp/x\n");
    assert_eq!(decision(&out), "deny", "{out}");
    assert!(told(&out).is_none(), "{out}");
    let msg = world
        .after("s1", "Agent")
        .expect("told when the subagent returns");
    assert!(
        msg.starts_with("safe-ai-skill: 5 refusals (details: "),
        "{msg}"
    );
    for (command, why) in EVERY_TIER {
        let line = format!("\n- refused the command `{command}` in a subagent: {why}");
        assert!(msg.contains(&line), "{command}: {msg}");
    }
    assert!(
        msg.contains("in a subagent: ssh guard: `LocalCommand /tmp/x`"),
        "{msg}"
    );
    assert_eq!(world.after("s1", "Agent"), None, "told once");
}

/// The git config programs and kills refused at every tier, and a publish refused at Medium.
const NEW_GATES: [(&str, &str); 4] = [
    (
        "git config core.hooksPath .h",
        "git guard: this writes git config core.hookspath",
    ),
    ("kill -9 -1", "kill guard: this runs kill on PID -1"),
    ("pkill -f claude", "kill guard: this runs pkill on claude"),
    ("npm publish", "publish gate: this runs `npm publish`"),
];

impl World {
    /// [`World::bash`] through `gate-bash-secrets` at tier Medium.
    fn bash_at_medium(&self, agent: Option<&str>, call: &str, command: &str) -> Value {
        let mut payload = json!({
            "session_id": "s1",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_use_id": call,
            "cwd": self.proj.path(),
            "tool_input": { "command": command },
        });
        if let Some(agent) = agent {
            payload["agent_id"] = json!(agent);
        }
        let run = Invocation::new(&["gate-bash-secrets"])
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .env(safe_ai_skill::datadir::TEST_TRUST_ENV, "1")
            .tier(safe_ai_skill::policy::tier::Tier::Medium)
            .stdin(payload.to_string())
            .run();
        assert_eq!(run.code, Some(0), "{command}: {}", run.stderr);
        output(&run)
    }
}

#[test]
fn git_programs_kills_and_publishes_are_told_in_the_main_conversation() {
    for (i, (command, why)) in NEW_GATES.iter().enumerate() {
        let world = World::new(&format!("rf-new-{i}"));
        let out = world.bash_at_medium(None, "toolu_1", command);
        assert_eq!(decision(&out), "deny", "{command}: {out}");
        let msg = told(&out).unwrap_or_default();
        let head = format!("safe-ai-skill refused the command `{command}`: {why}");
        assert!(msg.starts_with(&head), "{command}: {msg}");
    }
    // A headless run denies the publish it would ask about, and says so in its own output.
    let world = World::new("rf-new-headless");
    let run = world.run(
        &["gate-bash-secrets"],
        json!({
            "session_id": "h1",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_use_id": "toolu_1",
            "cwd": world.proj.path(),
            "tool_input": { "command": "npm publish" },
        }),
        true,
    );
    let out = output(&run);
    assert_eq!(decision(&out), "deny", "{out}");
    let msg = told(&out).unwrap_or_default();
    assert!(
        msg.contains("publish gate: this runs `npm publish`"),
        "{msg}"
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn git_programs_kills_and_publishes_in_a_subagent_are_told_when_it_returns() {
    let world = World::new("rf-new-sub");
    for (i, (command, _)) in NEW_GATES.iter().enumerate() {
        let out = world.bash_at_medium(Some("agent-1"), &format!("toolu_{i}"), command);
        assert_eq!(decision(&out), "deny", "{command}: {out}");
        assert!(told(&out).is_none(), "{command}: {out}");
    }
    let msg = world
        .after("s1", "Agent")
        .expect("told when the subagent returns");
    assert!(
        msg.starts_with("safe-ai-skill: 4 refusals (details: "),
        "{msg}"
    );
    for (command, why) in NEW_GATES {
        let line = format!("\n- refused the command `{command}` in a subagent: {why}");
        assert!(msg.contains(&line), "{command}: {msg}");
    }
    assert_eq!(world.after("s1", "Agent"), None, "told once");
}

#[test]
fn nothing_is_said_when_nothing_is_refused() {
    let world = World::new("rf-quiet");
    let ls = world.bash("gate-bash-secrets", "s1", None, "toolu_1", "ls -la");
    assert!(told(&ls).is_none(), "{ls}");
    let ask = world.bash(
        "gate-bash",
        "s1",
        None,
        "toolu_2",
        "solana program deploy x.so --url mainnet-beta",
    );
    assert_eq!(decision(&ask), "ask", "{ask}");
    assert!(told(&ask).is_none(), "{ask}");
    assert_eq!(world.after("s1", "Bash"), None);
    assert_eq!(world.after("s1", "Agent"), None);
    assert_eq!(world.prompt("s1"), None);
}

#[test]
fn codex_and_opencode_get_no_message() {
    let world = World::new("rf-codex");
    let codex = json!({
        "session_id": "s1",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "cwd": world.proj.path(),
        "tool_input": { "command": "cat id.json" },
    });
    // What the opencode plugin sends from `tool.execute.before`.
    let opencode = json!({
        "tool": "bash",
        "sessionID": "ses_01JABCDEF",
        "callID": "toolu_01",
        "args": { "command": "cat id.json" },
        "directory": world.proj.path(),
        "worktree": world.proj.path(),
        "mcpServers": [],
    });
    for (client, payload) in [("codex", codex), ("opencode", opencode)] {
        let run = world.run(&["adapt", client, "gate-bash-secrets"], payload, false);
        let out = output(&run);
        assert_eq!(decision(&out), "deny", "{client}: {out}");
        assert_eq!(
            out["hookSpecificOutput"]["permissionDecisionReason"], KEYPAIR_REASON,
            "{client}: {out}"
        );
        assert!(out.get("systemMessage").is_none(), "{client}: {out}");
    }
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_subagent_refusal_is_told_when_it_returns() {
    let world = World::new("rf-sub");
    let out = world.bash(
        "gate-bash-secrets",
        "s1",
        Some("agent-1"),
        "toolu_1",
        "cat id.json",
    );
    assert_eq!(decision(&out), "deny", "{out}");
    assert!(
        told(&out).is_none(),
        "nobody sees a subagent's hook message: {out}"
    );
    // Another session hears nothing of it.
    assert_eq!(world.after("s2", "Agent"), None);
    let msg = world
        .after("s1", "Agent")
        .expect("told when the subagent returns");
    let log = world.data.join("audit.jsonl");
    assert_eq!(
        msg,
        format!(
            "safe-ai-skill refused the command `cat id.json` in a subagent: {KEYPAIR_REASON}. \
             Details: {}",
            log.display()
        )
    );
    assert_eq!(world.after("s1", "Agent"), None, "told once");
    assert_eq!(world.prompt("s1"), None, "told once");
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_background_agent_refusal_is_told_at_the_next_command_or_prompt() {
    let world = World::new("rf-bg");
    world.bash(
        "gate-bash-secrets",
        "s1",
        Some("bg-1"),
        "toolu_1",
        "cat id.json",
    );
    world.bash(
        "gate-bash-secrets",
        "s1",
        Some("bg-1"),
        "toolu_2",
        "cat .ssh/id_ed25519",
    );
    let msg = world
        .after("s1", "Bash")
        .expect("told after the next Bash call");
    assert!(
        msg.starts_with("safe-ai-skill: 2 refusals (details: "),
        "{msg}"
    );
    assert!(
        msg.contains("\n- refused the command `cat id.json` in a subagent: "),
        "{msg}"
    );
    assert!(
        msg.contains("\n- refused the command `cat .ssh/id_ed25519` in a subagent: "),
        "{msg}"
    );
    world.bash(
        "gate-bash-secrets",
        "s1",
        Some("bg-2"),
        "toolu_3",
        "cat ~/.ssh/id_rsa",
    );
    let msg = world.prompt("s1").expect("told at the next prompt");
    assert!(msg.contains("`cat ~/.ssh/id_rsa` in a subagent"), "{msg}");
}

#[cfg(feature = "test-hooks")]
#[test]
fn one_call_refused_by_two_gates_or_again_is_told_once() {
    let world = World::new("rf-once");
    let first = world.bash("gate-bash-secrets", "s1", None, "toolu_1", "cat id.json");
    assert!(told(&first).is_some(), "{first}");
    let second = world.bash("gate-bash-secrets", "s1", None, "toolu_1", "cat id.json");
    assert_eq!(decision(&second), "deny", "{second}");
    assert!(told(&second).is_none(), "{second}");
    let again = world.bash("gate-bash-secrets", "s1", None, "toolu_2", "cat id.json");
    assert_eq!(decision(&again), "deny", "{again}");
    assert!(told(&again).is_none(), "{again}");
    // Another session is told of its own.
    let other = world.bash("gate-bash-secrets", "s2", None, "toolu_3", "cat id.json");
    assert!(told(&other).is_some(), "{other}");
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_main_deny_brings_what_waits_with_it() {
    let world = World::new("rf-with");
    world.bash(
        "gate-bash-secrets",
        "s1",
        Some("agent-1"),
        "toolu_1",
        "cat .ssh/id_ed25519",
    );
    let out = world.bash("gate-bash-secrets", "s1", None, "toolu_2", "cat id.json");
    let msg = told(&out).unwrap_or_default();
    assert!(msg.starts_with("safe-ai-skill: 2 refusals"), "{msg}");
    assert!(msg.contains("`cat .ssh/id_ed25519` in a subagent"), "{msg}");
    assert!(
        msg.contains("\n- refused the command `cat id.json`: "),
        "{msg}"
    );
    assert_eq!(world.after("s1", "Agent"), None);
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_permission_request_deny_is_told_after_the_next_command() {
    let world = World::new("rf-perm");
    let run = world.run(
        &["gate-permission"],
        json!({
            "session_id": "s1",
            "hook_event_name": "PermissionRequest",
            "tool_name": "Bash",
            "cwd": world.proj.path(),
            "permission_mode": "bypassPermissions",
            "tool_input": { "command": "cat id.json" },
        }),
        false,
    );
    let out = output(&run);
    assert_eq!(
        out["hookSpecificOutput"]["decision"]["behavior"], "deny",
        "{out}"
    );
    assert!(out.get("systemMessage").is_none(), "{out}");
    let msg = world
        .after("s1", "Bash")
        .expect("told after the next command");
    assert!(
        msg.starts_with(&format!(
            "safe-ai-skill refused the command `cat id.json`: {KEYPAIR_REASON}"
        )),
        "{msg}"
    );
    assert!(msg.contains(" Details: "), "{msg}");
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_blocked_settings_change_is_told_at_the_next_prompt() {
    let world = World::new("rf-config");
    let file = world.proj.join(".claude/settings.local.json");
    std::fs::write(&file, r#"{"disableAllHooks": true}"#).unwrap();
    let run = world.run(
        &["gate-config"],
        json!({
            "session_id": "s1",
            "hook_event_name": "ConfigChange",
            "source": "local_settings",
            "file_path": file,
            "cwd": world.proj.path(),
        }),
        false,
    );
    assert_eq!(output(&run)["decision"], "block", "{}", run.stdout);
    let msg = world.prompt("s1").expect("told at the next prompt");
    assert!(
        msg.starts_with("safe-ai-skill kept a settings change out of this session: `"),
        "{msg}"
    );
    assert!(msg.contains("sets `disableAllHooks`"), "{msg}");
    assert_eq!(world.prompt("s1"), None);
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_headless_run_is_told_in_its_output_and_in_the_next_session() {
    let world = World::new("rf-headless");
    let run = world.run(
        &["gate-bash-secrets"],
        json!({
            "session_id": "h1",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_use_id": "toolu_1",
            "cwd": world.proj.path(),
            "tool_input": { "command": "cat id.json" },
        }),
        true,
    );
    let out = output(&run);
    assert_eq!(decision(&out), "deny", "{out}");
    assert!(told(&out).is_some(), "the run's own output: {out}");
    let msg = world
        .start("s2", "startup")
        .expect("told as the next session starts");
    assert!(
        msg.contains("safe-ai-skill refused the command `cat id.json` in a headless run: "),
        "{msg}"
    );
    assert_eq!(world.prompt("s2"), None, "told once");
    assert_eq!(world.start("s3", "startup"), None, "told once");
}

#[cfg(feature = "test-hooks")]
#[test]
fn after_resume_the_next_prompt_tells() {
    let world = World::new("rf-resume");
    world.bash(
        "gate-bash-secrets",
        "s1",
        Some("agent-1"),
        "toolu_1",
        "cat id.json",
    );
    // Claude Code shows no SessionStart message after `/resume` that comes with context.
    let resumed = world.start("s1", "resume");
    assert!(
        !resumed.unwrap_or_default().contains("refused"),
        "not where it is not shown"
    );
    let msg = world.prompt("s1").expect("told at the next prompt");
    assert!(msg.contains("in a subagent"), "{msg}");
}

#[cfg(feature = "test-hooks")]
#[test]
fn what_a_session_ended_without_saying_is_for_the_next_one() {
    let world = World::new("rf-ended");
    world.bash(
        "gate-bash-secrets",
        "s1",
        Some("agent-1"),
        "toolu_1",
        "cat id.json",
    );
    world.run(
        &["session-end"],
        json!({
            "session_id": "s1",
            "hook_event_name": "SessionEnd",
            "reason": "prompt_input_exit",
            "cwd": world.proj.path(),
        }),
        false,
    );
    let msg = world.prompt("s2").expect("the next session is told");
    assert!(
        msg.contains("`cat id.json` in a subagent of an earlier session: "),
        "{msg}"
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_blocked_settings_change_nobody_saw_is_told_in_the_next_session() {
    // The project's local settings, and the user's own with bypass mode on.
    let changes = [
        (
            "local_settings",
            r#"{"disableAllHooks": true}"#,
            "disableAllHooks",
        ),
        (
            "user_settings",
            r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#,
            "permissions.defaultMode",
        ),
    ];
    let cases = changes
        .into_iter()
        .flat_map(|change| [false, true].map(|headless| (change, headless)));
    for ((source, content, key), headless) in cases {
        let world = World::new(if headless {
            "rf-config-h"
        } else {
            "rf-config-end"
        });
        let file = match source {
            "user_settings" => world.home.join(".claude/settings.json"),
            _ => world.proj.join(".claude/settings.local.json"),
        };
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, content).unwrap();
        let change = json!({
            "session_id": "s1",
            "hook_event_name": "ConfigChange",
            "source": source,
            "file_path": file,
            "cwd": world.proj.path(),
        });
        let run = world.run(&["gate-config"], change, headless);
        assert_eq!(output(&run)["decision"], "block", "{}", run.stdout);
        let end = json!({
            "session_id": "s1",
            "hook_event_name": "SessionEnd",
            "reason": "prompt_input_exit",
            "cwd": world.proj.path(),
        });
        world.run(&["session-end"], end, headless);
        // The next session someone reads, in the same project.
        let start = json!({
            "session_id": "s2",
            "hook_event_name": "SessionStart",
            "source": "startup",
            "cwd": world.proj.path(),
        });
        let run = Invocation::new(&["verify", "session"])
            .plugin_data(world.data.path())
            .home(world.home.path())
            .cwd(world.proj.path())
            .env(safe_ai_skill::datadir::TEST_TRUST_ENV, "1")
            .env("SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF", "1")
            .headless(false)
            .stdin(start.to_string())
            .run();
        let msg = told(&output(&run)).expect("told as the next session starts");
        let place = if headless {
            "a headless run"
        } else {
            "an earlier session"
        };
        let said = format!("safe-ai-skill kept a settings change out of {place}: `");
        assert!(msg.contains(&said), "{source}: {msg}");
        assert!(msg.contains(&format!("sets `{key}`")), "{source}: {msg}");
        assert!(
            msg.contains("starts with it there has it on"),
            "{source}: {msg}"
        );
        assert_eq!(world.prompt("s2"), None, "{source}: told once");
    }
}

#[cfg(feature = "test-hooks")]
#[test]
fn two_subagent_mcp_inputs_are_told_separately() {
    let w = World::new("rf-distinct");
    std::fs::copy(w.proj.join("id.json"), w.proj.join("other.json")).unwrap();
    let tool = "mcp__filesystem__read_file";
    for (n, path) in ["id.json", "other.json", "id.json"].into_iter().enumerate() {
        let out = output(&w.run(
            &["gate-mcp"],
            json!({
                "session_id":"distinct","agent_id":"worker","tool_use_id":format!("call-{n}"),
                "cwd":w.proj.path(),"hook_event_name":"PreToolUse","tool_name":tool,
                "tool_input":{"path":path}
            }),
            false,
        ));
        assert_eq!(decision(&out), "deny", "{out}");
        assert!(told(&out).is_none());
    }
    let notice = w.after("distinct", "Agent").unwrap();
    assert_eq!(notice.matches(tool).count(), 2, "{notice}");
    assert!(notice.contains("2 times"), "{notice}");
    assert_eq!(w.after("distinct", "Agent"), None);
}

#[cfg(feature = "test-hooks")]
#[test]
fn permission_requests_differ_beyond_the_short_command() {
    let w = World::new("rf-long");
    for ending in ["first", "second"] {
        let command = format!("cat id.json # {}{ending}", "a".repeat(120));
        let out = output(&w.run(
            &["gate-permission"],
            json!({
                "session_id":"long", "hook_event_name":"PermissionRequest",
                "tool_name":"Bash","cwd":w.proj.path(),"permission_mode":"bypassPermissions",
                "tool_input":{"command":command}
            }),
            false,
        ));
        assert_eq!(
            out["hookSpecificOutput"]["decision"]["behavior"], "deny",
            "{out}"
        );
        let notice = w
            .after("long", "Bash")
            .expect("each distinct permission refusal must be told");
        assert!(notice.contains("cat id.json"), "{notice}");
    }
}
