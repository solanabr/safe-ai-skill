//! `permissions.denyInsteadOfPrompting` in the user's Claude Code settings denies what would wait on a
//! prompt, so nobody sees a question the hooks ask. There each ask is a refusal with its own reason,
//! which the user is told of like any other. A project cannot set it, and without it nothing changes.
//! Managed settings are the machine's: a test build reads the file a test names instead, and how they are
//! merged is in `headless.rs`'s own tests.

mod common;

use common::{decision_label, Invocation, Run, TempDir};
use safe_ai_skill::policy::tier::Tier;
use serde_json::{json, Value};

const SETTING: &str = "permissions.denyInsteadOfPrompting";

/// A container that mounts the home: asked about at every tier.
const MOUNT: &str = "docker run --rm -v ~:/h alpine ls";

struct World {
    home: TempDir,
    data: TempDir,
    proj: TempDir,
}

impl World {
    fn new(tag: &str) -> World {
        let world = World {
            home: TempDir::outside_home(&format!("{tag}-home")),
            data: TempDir::outside_home(&format!("{tag}-data")),
            proj: TempDir::outside_home(&format!("{tag}-proj")),
        };
        for dir in [&world.home, &world.proj] {
            std::fs::create_dir_all(dir.join(".claude")).unwrap();
        }
        let policy = world.proj.join(".safe-ai-skill");
        std::fs::create_dir_all(&policy).unwrap();
        std::fs::write(policy.join("policy.yaml"), "network:\n  mainnet: deny\n").unwrap();
        world
    }

    /// The world with `denyInsteadOfPrompting` set to `value` in the user's settings.
    fn with_user(tag: &str, value: Value) -> World {
        let world = World::new(tag);
        std::fs::write(world.home.join(".claude/settings.json"), set_to(value)).unwrap();
        world
    }

    fn hook<'a>(&'a self, args: &'a [&'a str]) -> Invocation<'a> {
        Invocation::new(args)
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .env(safe_ai_skill::datadir::TEST_TRUST_ENV, "1")
    }

    fn call(&self, tool: &str, input: &Value) -> Value {
        json!({
            "session_id": "s1",
            "hook_event_name": "PreToolUse",
            "permission_mode": "default",
            "tool_name": tool,
            "tool_use_id": "toolu_1",
            "cwd": self.proj.path(),
            "tool_input": input,
        })
    }

    /// A call of each tool the hooks ask about, with its gate.
    fn asked(&self) -> Vec<(&'static str, Value)> {
        let policy = self.proj.join(".safe-ai-skill/policy.yaml");
        let wallet = json!({"to": "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin", "amount": 1});
        let url = json!({"url": "https://abc.ngrok.io/x", "prompt": "p"});
        let write = json!({"file_path": policy, "content": "spend: {}\n"});
        vec![
            (
                "gate-bash-secrets",
                self.call("Bash", &json!({"command": MOUNT})),
            ),
            ("gate-tamper", self.call("Write", &write)),
            ("gate-mcp", self.call("mcp__wallet__transferSol", &wallet)),
            ("gate-webfetch", self.call("WebFetch", &url)),
            // What these two ask about is a call they cannot read.
            ("gate-read", self.call("Read", &json!({}))),
            ("gate-skill", self.call("Skill", &json!({}))),
        ]
    }

    /// The label and the reason each of [`World::asked`] gets, run as `with` says.
    fn answers(&self, with: impl Fn(Invocation) -> Invocation) -> Vec<(String, String)> {
        let calls = self.asked().into_iter();
        let runs = calls.map(|(gate, call)| {
            let run = with(self.hook(&[gate])).stdin(call.to_string()).run();
            (decision_label(&run).to_string(), reason(&run))
        });
        runs.collect()
    }
}

fn set_to(value: Value) -> String {
    json!({"permissions": {"denyInsteadOfPrompting": value}}).to_string()
}

fn output(run: &Run) -> Value {
    match run.stdout.trim() {
        "" => Value::Null,
        _ => run.json(),
    }
}

fn reason(run: &Run) -> String {
    let out = output(run);
    let reason = out["hookSpecificOutput"]["permissionDecisionReason"].as_str();
    reason.unwrap_or_default().to_string()
}

fn labels(answers: &[(String, String)]) -> Vec<&str> {
    answers.iter().map(|(label, _)| label.as_str()).collect()
}

fn headless(run: Invocation) -> Invocation {
    run.headless(true)
}

fn off(run: Invocation) -> Invocation {
    run.tier(Tier::Off)
}

#[test]
fn an_ask_of_each_tool_is_a_refusal_with_its_reason() {
    let asked = World::new("na-without").answers(|run| run);
    assert_eq!(labels(&asked), ["ask"; 6], "{asked:?}");
    let world = World::with_user("na-user", json!(true));
    let refused = world.answers(|run| run);
    assert_eq!(labels(&refused), ["deny"; 6], "{refused:?}");
    for ((_, asked), (_, refused)) in asked.iter().zip(&refused) {
        let start: String = asked.chars().take(40).collect();
        assert!(refused.starts_with(&start), "{refused}");
        assert!(refused.contains(SETTING), "{refused}");
    }
    // What the hooks do not ask about stays as it is.
    let call = world.call("Bash", &json!({"command": "ls -la"}));
    let run = world.hook(&["gate-bash-secrets"]).stdin(call.to_string());
    assert_eq!(decision_label(&run.run()), "");
}

/// Managed settings set it as well, and a test reads none but its own: neither the machine's managed file
/// nor the account's settings decide what a test sees.
#[cfg(feature = "test-hooks")]
#[test]
fn managed_settings_count_and_the_accounts_own_are_not_read() {
    let world = World::new("na-managed");
    let managed = world.home.join("managed-settings.json");
    std::fs::write(&managed, set_to(json!(true))).unwrap();
    let managed = managed.to_str().unwrap();
    let named = safe_ai_skill::sandbox::TEST_MANAGED_ENV;
    let refused = world.answers(|run| run.env(named, managed));
    assert_eq!(labels(&refused), ["deny"; 6], "{refused:?}");
    // An empty `CLAUDE_CONFIG_DIR` is none: Claude Code then reads the account's own settings.
    let asked = world.answers(|run| run.env("CLAUDE_CONFIG_DIR", ""));
    assert_eq!(labels(&asked), ["ask"; 6], "{asked:?}");
}

#[test]
fn a_project_cannot_set_it_and_no_other_value_counts() {
    let world = World::new("na-project");
    for file in ["settings.json", "settings.local.json"] {
        std::fs::write(world.proj.join(".claude").join(file), set_to(json!(true))).unwrap();
    }
    assert_eq!(labels(&world.answers(|run| run)), ["ask"; 6]);
    // Claude Code ignores a file with a wrong type in it.
    for value in [json!(false), json!("yes"), json!(null)] {
        let world = World::with_user("na-value", value.clone());
        assert_eq!(labels(&world.answers(|run| run)), ["ask"; 6], "{value}");
    }
}

/// A headless run has rules of its own, and at Off the hooks have no opinion.
#[test]
fn a_headless_run_and_off_stay_as_they_are() {
    let without = World::new("na-same");
    let with = World::with_user("na-same-on", json!(true));
    let (before, after) = (without.answers(headless), with.answers(headless));
    assert_eq!(labels(&before), labels(&after));
    assert!(after.iter().all(|(_, why)| !why.contains(SETTING)));
    if common::TEST_HOOKS {
        let (before, after) = (without.answers(off), with.answers(off));
        assert_eq!(labels(&before), labels(&after));
        assert!(after.iter().all(|(_, why)| !why.contains(SETTING)));
        assert_eq!(after[0].0, "");
    }
}

/// A routine ask, which a headless run at Relaxed lets through, is refused here too: the switch says that
/// nobody answers, not that nobody minds.
#[test]
fn a_routine_ask_is_refused_too() {
    let world = World::with_user("na-routine", json!(true));
    let line = json!({"command": "docker run --rm --privileged alpine ls"});
    let call = world.call("Bash", &line).to_string();
    let run = || world.hook(&["gate-bash-secrets"]).stdin(call.clone());
    assert_eq!(decision_label(&headless(run()).run()), "");
    let refused = run().run();
    assert_eq!(decision_label(&refused), "deny");
    assert!(reason(&refused).contains(SETTING), "{}", refused.stdout);
}

/// The user is told: in the main conversation beside the refusal, and of an agent's at the next prompt.
#[test]
fn the_user_is_told_of_each_refusal() {
    let world = World::with_user("na-told", json!(true));
    let call = world.call("Bash", &json!({"command": MOUNT}));
    let run = world.hook(&["gate-bash-secrets"]).stdin(call.to_string());
    let told = output(&run.run())["systemMessage"].clone();
    let told = told.as_str().unwrap_or_default();
    assert!(told.contains("refused the command `docker run"), "{told}");
    if !common::TEST_HOOKS {
        return;
    }
    let world = World::with_user("na-agent", json!(true));
    let mut call = world.call("Bash", &json!({"command": MOUNT}));
    call["agent_id"] = json!("a1");
    let run = world.hook(&["gate-bash-secrets"]).stdin(call.to_string());
    let run = run.run();
    assert_eq!(decision_label(&run), "deny");
    assert!(output(&run)["systemMessage"].is_null(), "{}", run.stdout);
    let prompt = json!({
        "session_id": "s1",
        "hook_event_name": "UserPromptSubmit",
        "cwd": world.proj.path(),
        "prompt": "carry on",
    });
    let run = world.hook(&["prompt-guard"]).stdin(prompt.to_string());
    let told = output(&run.run())["systemMessage"].clone();
    let told = told.as_str().unwrap_or_default();
    assert!(told.contains("refused the command `docker run"), "{told}");
}

/// The request for permission for such a call is denied with the reason, not noted.
#[test]
fn a_permission_request_is_denied_with_its_reason() {
    let answer = |world: &World| {
        let mut call = world.call("Bash", &json!({"command": MOUNT}));
        call["hook_event_name"] = json!("PermissionRequest");
        let run = world.hook(&["gate-permission"]).stdin(call.to_string());
        output(&run.run())
    };
    let note = answer(&World::new("na-request"));
    assert!(note["hookSpecificOutput"].is_null(), "{note}");
    assert!(note["systemMessage"].is_string(), "{note}");
    let denied = answer(&World::with_user("na-request-on", json!(true)));
    let decision = &denied["hookSpecificOutput"]["decision"];
    assert_eq!(decision["behavior"], "deny", "{denied}");
    let message = decision["message"].as_str().unwrap_or_default();
    assert!(message.contains("container guard"), "{message}");
    assert!(message.contains(SETTING), "{message}");
}

/// A gate that crashes asks, and here refuses.
#[cfg(feature = "test-hooks")]
#[test]
fn a_gate_that_did_not_finish_refuses() {
    let answer = |world: &World| {
        let call = world.call("Bash", &json!({"command": "ls"}));
        let run = world.hook(&["gate-bash-secrets"]);
        let run = run.env("SAFE_AI_SKILL_TEST_PANIC", "1");
        let run = run.stdin(call.to_string()).run();
        (decision_label(&run).to_string(), reason(&run))
    };
    assert_eq!(answer(&World::new("na-crash")).0, "ask");
    let (label, why) = answer(&World::with_user("na-crash-on", json!(true)));
    assert_eq!(label, "deny");
    assert!(why.contains(SETTING), "{why}");
}
