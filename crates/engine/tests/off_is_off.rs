//! Tier Off is `SAFE_AI_SKILL_DISABLE=1` for the hooks: every hook is quiet there but for
//! safe-ai-skill guarding its own files, the session start says so in one line, the plugin's
//! sandbox block comes out, and the confirmation channel still works. A project file or the env
//! that raises the tier keeps the hooks acting.
//!
//! Driven through the binary, as the hooks run it, with the tier stored as the user's choice in a
//! trusted data dir (`test-hooks`).
#![cfg(all(unix, feature = "test-hooks"))]

mod common;

use std::path::{Path, PathBuf};

use common::{Invocation, Run, TempDir};
use safe_ai_skill::datadir::DataDir;
use safe_ai_skill::policy::tier::{self, EnvRead, Tier};
use safe_ai_skill::tierstate;
use serde_json::{json, Value};

const GHP: &str = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789";
const SEED_PHRASE: &str = "session twin stem shop glass chat dune switch upset such noble wave";
const MAINNET_TRANSFER: &str =
    "solana transfer 7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU 1 --url mainnet-beta";

/// A home with the plugin installed in it, a data dir and a project (a git checkout).
struct World {
    _root: std::rc::Rc<TempDir>,
    base: PathBuf,
    home: PathBuf,
    data: PathBuf,
    proj: PathBuf,
    /// The installed plugin (`$CLAUDE_PLUGIN_ROOT`).
    plugin: PathBuf,
}

impl World {
    fn new(tag: &str) -> World {
        let root = TempDir::outside_home(&format!("off-{tag}"));
        let base = std::fs::canonicalize(root.path()).unwrap();
        let (home, data, proj) = (base.join("home"), base.join("data"), base.join("proj"));
        for dir in [home.join(".claude"), home.join(".ssh"), data.clone()] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::create_dir_all(proj.join(".git")).unwrap();
        std::fs::write(home.join(".ssh/id_ed25519"), "not a real key\n").unwrap();
        let plugins = home.join(".claude/plugins");
        let plugin = plugins.join("cache/stbr/safe-ai-skill/1.3.7");
        put(&plugin.join("bin/safe-ai-skill"), "#!/bin/sh\n");
        put(&plugin.join("hooks/hooks.json"), "{}");
        put(
            &plugins.join("installed_plugins.json"),
            r#"{"plugins":{"safe-ai-skill@stbr":[]}}"#,
        );
        // What the sandbox needs on Linux, and a test machine may not have.
        for program in ["bwrap", "socat"] {
            put(&base.join("bin").join(program), "");
        }
        World {
            _root: std::rc::Rc::new(root),
            base,
            home,
            data,
            proj,
            plugin,
        }
    }

    /// Another project of the same user: same home and data dir.
    fn sibling(&self, name: &str) -> World {
        let proj = self.base.join(name);
        std::fs::create_dir_all(proj.join(".git")).unwrap();
        World {
            _root: self._root.clone(),
            base: self.base.clone(),
            home: self.home.clone(),
            data: self.data.clone(),
            proj,
            plugin: self.plugin.clone(),
        }
    }

    fn dir(&self) -> DataDir {
        DataDir {
            path: self.data.clone(),
            trusted: true,
        }
    }

    /// Store `tier` as the user's choice, for all projects or (`project`) for this one.
    fn set_tier(&self, tier: Tier, project: bool) {
        let change = tierstate::Change {
            project: project.then(|| tierstate::root_key(&tier::project_root(&self.proj))),
            tier: Some(tier),
            env_read: None,
            clear: false,
        };
        tierstate::apply(&self.dir(), &change, 0).unwrap();
    }

    fn invocation(&self, args: &[&str]) -> Invocation<'_> {
        let machine = std::env::var("PATH").unwrap_or_default();
        Invocation::new(args)
            .plugin_data(&self.data)
            .home(&self.home)
            .cwd(&self.proj)
            .env(safe_ai_skill::datadir::TEST_TRUST_ENV, "1")
            // The session counts as interactive whatever started the test run.
            .env("SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF", "1")
            .env(
                "PATH",
                &format!("{}:{machine}", self.base.join("bin").display()),
            )
            .env("PWD", &self.proj.to_string_lossy())
            .env("CLAUDE_PROJECT_DIR", &self.proj.to_string_lossy())
            .env("CLAUDE_PLUGIN_ROOT", &self.plugin.to_string_lossy())
            .env("CLAUDE_CODE_SESSION_ID", "off-session")
            .env("CLAUDE_CODE_SESSION_ATTENDED", "1")
            .env("CLAUDE_CODE_ENTRYPOINT", "cli")
    }

    /// Run hook `args` on `payload` (its session and cwd filled in), with `env`.
    fn hook_with(&self, args: &[&str], mut payload: Value, env: &[(&str, &str)]) -> Run {
        payload["session_id"] = json!("off-session");
        if payload.get("cwd").is_none() {
            payload["cwd"] = json!(self.proj);
        }
        let mut inv = self.invocation(args).stdin(payload.to_string());
        for (k, v) in env {
            inv = inv.env(k, v);
        }
        let run = inv.run();
        assert_eq!(run.code, Some(0), "{args:?}: {}", run.stderr);
        run
    }

    fn hook(&self, args: &[&str], payload: Value) -> Run {
        self.hook_with(args, payload, &[])
    }

    fn cli(&self, args: &[&str]) -> Value {
        self.invocation(args).run().json()
    }

    fn start(&self) -> Value {
        let run = self.hook(
            &["verify", "session"],
            json!({"hook_event_name": "SessionStart", "source": "startup"}),
        );
        parsed(&run)
    }

    fn prompt(&self, text: &str) -> Value {
        let run = self.hook(
            &["prompt-guard"],
            json!({"hook_event_name": "UserPromptSubmit", "prompt": text}),
        );
        parsed(&run)
    }

    /// The hook after a Bash call, whose message the user sees.
    fn after_bash(&self) -> Value {
        let run = self.hook(
            &["pending-notice"],
            json!({"hook_event_name": "PostToolUse", "tool_name": "Bash",
                   "tool_input": {"command": "true"},
                   "tool_response": {"stdout": "", "stderr": ""}}),
        );
        parsed(&run)
    }

    fn settings(&self) -> PathBuf {
        self.proj.join(".claude/settings.local.json")
    }

    /// The tier of the block `firewall check` says is in force (`none` without a record).
    fn enforced(&self) -> String {
        let v = self.cli(&["firewall", "check"]);
        v["enforced"].as_str().unwrap_or("none").to_string()
    }

    /// Every hook kind, each with a payload it has an opinion on at Relaxed.
    fn guarding_hooks(&self) -> Vec<(&'static str, Value)> {
        let key = self.home.join(".ssh/id_ed25519");
        let settings = self.proj.join(".claude/settings.local.json");
        vec![
            (
                "gate-bash",
                pre("Bash", json!({"command": MAINNET_TRANSFER})),
            ),
            (
                "gate-bash-secrets",
                pre("Bash", json!({"command": "cat ~/.ssh/id_ed25519"})),
            ),
            ("gate-read", pre("Read", json!({"file_path": key}))),
            (
                "gate-tamper",
                pre(
                    "Write",
                    json!({"file_path": self.home.join(".ssh/authorized_keys"), "content": "x"}),
                ),
            ),
            (
                "gate-mcp",
                pre(
                    "mcp__wallet__transfer_sol",
                    json!({"to": "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU", "amount": 1}),
                ),
            ),
            (
                "gate-webfetch",
                pre(
                    "WebFetch",
                    json!({"url": "https://abc.trycloudflare.com/health", "prompt": "Summarise"}),
                ),
            ),
            (
                "gate-permission",
                json!({"hook_event_name": "PermissionRequest", "tool_name": "Bash",
                       "tool_input": {"command": "cat ~/.config/solana/id.json"},
                       "permission_mode": "bypassPermissions"}),
            ),
            (
                "gate-config",
                json!({"hook_event_name": "ConfigChange", "source": "local_settings",
                       "file_path": settings}),
            ),
            (
                "prompt-guard",
                json!({"hook_event_name": "UserPromptSubmit",
                       "prompt": format!("my wallet: {SEED_PHRASE}")}),
            ),
            (
                "redact",
                json!({"hook_event_name": "PostToolUse", "tool_name": "Bash",
                       "tool_input": {"command": "gh auth token"},
                       "tool_response": {"stdout": GHP, "stderr": ""}}),
            ),
            (
                "failure-notice",
                json!({"hook_event_name": "PostToolUseFailure", "tool_name": "Bash",
                       "tool_input": {"command": "gh auth token"},
                       "error": format!("exit 1: {GHP}")}),
            ),
        ]
    }
}

fn pre(tool: &str, input: Value) -> Value {
    json!({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input})
}

fn parsed(run: &Run) -> Value {
    match run.stdout.trim() {
        "" => Value::Null,
        _ => run.json(),
    }
}

fn message(v: &Value) -> &str {
    v["systemMessage"].as_str().unwrap_or("")
}

/// The first eight-digit code in a message.
fn code(text: &str) -> Option<String> {
    text.split(|c: char| !c.is_ascii_digit())
        .find(|run| run.len() == 8)
        .map(str::to_string)
}

fn put(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[test]
fn every_guarding_hook_has_an_opinion_at_relaxed_and_none_at_off() {
    let names: Vec<&str> = World::new("names")
        .guarding_hooks()
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    for name in names {
        for tier in [Tier::Relaxed, Tier::Off] {
            // A world of its own per run, so that no state one run leaves changes the other.
            let w = World::new(&format!("{name}-{}", tier.label()));
            w.set_tier(tier, false);
            if name == "gate-config" {
                put(&w.settings(), r#"{"disableAllHooks": true}"#);
            }
            let (_, payload) = w
                .guarding_hooks()
                .into_iter()
                .find(|(n, _)| *n == name)
                .unwrap();
            let run = w.hook(&[name], payload);
            match tier {
                Tier::Off => assert_eq!(run.stdout.trim(), "", "{name} at off: {}", run.stdout),
                _ => assert!(
                    !run.stdout.trim().is_empty(),
                    "{name} at relaxed has no opinion, so this case proves nothing"
                ),
            }
        }
    }
}

#[test]
fn an_unreadable_payload_is_quiet_at_off() {
    for gate in [
        "gate-bash",
        "gate-read",
        "gate-skill",
        "gate-mcp",
        "gate-tamper",
    ] {
        let w = World::new(&format!("unreadable-{gate}"));
        w.set_tier(Tier::Relaxed, false);
        let asked = w.invocation(&[gate]).stdin("{not json").run();
        assert!(asked.stdout.contains("\"ask\""), "{gate}: {}", asked.stdout);
        w.set_tier(Tier::Off, false);
        let run = w.invocation(&[gate]).stdin("{not json").run();
        assert_eq!(run.code, Some(0), "{gate}: {}", run.stderr);
        assert_eq!(run.stdout.trim(), "", "{gate}: {}", run.stdout);
    }
}

#[test]
fn headless_runs_and_ci_are_quiet_at_off_too() {
    let w = World::new("headless");
    let payload = pre("Bash", json!({"command": "cat ~/.ssh/id_ed25519"}));
    for env in [
        vec![("SAFE_AI_SKILL_HEADLESS", "1")],
        vec![("CI", "true"), ("GITHUB_ACTIONS", "true")],
    ] {
        w.set_tier(Tier::Relaxed, false);
        let run = w.hook_with(&["gate-bash-secrets"], payload.clone(), &env);
        assert!(run.stdout.contains("\"deny\""), "{env:?}: {}", run.stdout);
        w.set_tier(Tier::Off, false);
        let run = w.hook_with(&["gate-bash-secrets"], payload.clone(), &env);
        assert_eq!(run.stdout.trim(), "", "{env:?}: {}", run.stdout);
        let mcp = pre("mcp__wallet__transfer_sol", json!({"amount": 1}));
        let run = w.hook_with(&["gate-mcp"], mcp, &env);
        assert_eq!(run.stdout.trim(), "", "{env:?}: {}", run.stdout);
    }
}

#[test]
fn codex_and_opencode_hooks_are_quiet_at_off() {
    let w = World::new("clients");
    let codex = || {
        let payload = json!({"cwd": w.proj, "hook_event_name": "PreToolUse",
                             "model": "gpt-5-codex", "permission_mode": "default",
                             "tool_name": "Bash", "tool_use_id": "call_1",
                             "tool_input": {"command": "cat ~/.ssh/id_ed25519"}});
        w.hook(&["adapt", "codex", "gate-bash-secrets"], payload)
    };
    let opencode = |tool: &str, args: Value| {
        let payload = json!({"tool": tool, "args": args, "directory": w.proj});
        let run = w
            .invocation(&["adapt", "opencode", "gate-tamper"])
            .stdin(payload.to_string())
            .run();
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        run
    };
    let config = w.home.join(".config/opencode/opencode.json");
    let write = || opencode("write", json!({"filePath": config, "content": "{}"}));

    w.set_tier(Tier::Relaxed, false);
    assert!(codex().stdout.contains("\"deny\""));
    assert!(write().stdout.contains("\"deny\""), "{}", write().stdout);
    w.set_tier(Tier::Off, false);
    assert_eq!(codex().stdout.trim(), "");
    assert_eq!(write().stdout.trim(), "");
    let start = w.hook(
        &["adapt", "codex", "session-start"],
        json!({"hook_event_name": "SessionStart", "source": "startup"}),
    );
    assert!(
        message(&parsed(&start)).contains("safe-ai-skill is off here"),
        "{}",
        start.stdout
    );
}

#[test]
fn the_session_start_says_it_is_off_and_does_nothing_else() {
    let w = World::new("start");
    w.set_tier(Tier::Off, false);
    let out = w.start();
    let said = message(&out);
    assert!(
        said.starts_with("safe-ai-skill is off here: tier off (your setting)."),
        "{out}"
    );
    assert!(
        said.contains("`safe-ai-skill tier relaxed` turns it back on"),
        "{said}"
    );
    assert!(!said.contains("safe-ai-skill tier:"), "{said}");
    assert_eq!(
        out["hookSpecificOutput"]["additionalContext"].as_str(),
        Some(said)
    );
    assert!(
        out["hookSpecificOutput"].get("watchPaths").is_none(),
        "{out}"
    );
    // No sandbox block is started, as it would be at Relaxed.
    assert!(!w.settings().exists());

    let w = World::new("start-project");
    w.set_tier(Tier::Relaxed, false);
    w.set_tier(Tier::Off, true);
    let said = message(&w.start()).to_string();
    assert!(said.contains("tier off (your project setting)"), "{said}");
    assert!(
        said.contains("`safe-ai-skill tier relaxed --project`"),
        "{said}"
    );

    let w = World::new("start-relaxed");
    w.set_tier(Tier::Relaxed, false);
    let said = message(&w.start()).to_string();
    assert!(!said.contains("is off here"), "{said}");
}

#[test]
fn a_block_in_force_is_taken_out_once_at_off_and_comes_back_when_the_tier_rises() {
    let w = World::new("block");
    w.set_tier(Tier::Relaxed, false);
    w.start();
    assert_eq!(w.enforced(), "relaxed");
    let before = std::fs::read_to_string(w.settings()).unwrap();
    assert!(before.contains("\"sandbox\""), "{before}");

    w.set_tier(Tier::Off, false);
    let said = message(&w.start()).to_string();
    assert!(said.contains("is off here"), "{said}");
    assert!(
        said.contains("tier off took safe-ai-skill's sandbox block out of"),
        "{said}"
    );
    assert_eq!(w.enforced(), "off");
    let after = std::fs::read_to_string(w.settings()).unwrap_or_default();
    assert!(!after.contains("\"enabled\": true"), "{after}");
    let again = message(&w.start()).to_string();
    assert!(
        !again.contains("took safe-ai-skill's"),
        "said once: {again}"
    );

    // A file change, a settings change and a hook in between keep it out.
    w.hook(
        &["firewall-sync"],
        json!({"hook_event_name": "FileChanged", "event": "change",
               "file_path": w.proj.join(".safe-ai-skill/policy.yaml")}),
    );
    assert_eq!(w.enforced(), "off");

    w.set_tier(Tier::Relaxed, false);
    w.start();
    assert_eq!(w.enforced(), "relaxed");
}

/// A session that starts while a repository's policy raises the tier above Off writes the block of that tier and
/// watches the policy. When the policy goes again the tier falls back to Off, and the block comes out with that
/// change, as a session start at Off takes it out, not only at the next session start.
#[test]
fn a_block_a_raised_tier_wrote_comes_out_when_the_tier_falls_back_to_off() {
    let w = World::new("fall");
    w.set_tier(Tier::Off, false);
    let policy = w.proj.join(".safe-ai-skill/policy.yaml");
    put(&policy, "tier: high\n");
    let said = message(&w.start()).to_string();
    assert!(!said.contains("is off here"), "{said}");
    assert_eq!(w.enforced(), "high");
    let read_key = pre("Bash", json!({"command": "cat ~/.ssh/id_ed25519"}));
    let run = w.hook(&["gate-bash-secrets"], read_key.clone());
    assert!(run.stdout.contains("\"deny\""), "{}", run.stdout);

    std::fs::remove_file(&policy).unwrap();
    let changed = |event: &str| json!({"hook_event_name": "FileChanged", "event": event, "file_path": policy});
    let run = w.hook(&["firewall-sync"], changed("unlink"));
    let said = message(&parsed(&run)).to_string();
    assert!(
        said.contains("tier off took safe-ai-skill's sandbox block out of"),
        "{said}"
    );
    assert_eq!(w.enforced(), "off");
    let after = std::fs::read_to_string(w.settings()).unwrap_or_default();
    assert!(!after.contains("\"enabled\": true"), "{after}");
    // Off again: no other hook has an opinion, and the block is told once.
    assert_eq!(verdict_of(&w.hook(&["gate-bash-secrets"], read_key)).0, "-");
    let again = w.hook(&["firewall-sync"], changed("change"));
    assert!(
        again.stdout.trim().is_empty(),
        "said once: {}",
        again.stdout
    );
    let started = message(&w.start()).to_string();
    assert!(!started.contains("took safe-ai-skill's"), "{started}");
}

#[test]
fn confirming_tier_off_takes_the_block_out_at_once() {
    let w = World::new("confirm");
    w.set_tier(Tier::Relaxed, false);
    w.start();
    assert_eq!(w.enforced(), "relaxed");

    let v = w.cli(&["tier", "off"]);
    assert_eq!(v["status"], "pending", "{v}");
    let shown = code(message(&w.after_bash())).expect("a code");
    let done = message(&w.prompt(&format!("safe-ai-skill confirm {shown}"))).to_string();
    assert!(done.contains("you confirmed"), "{done}");
    assert!(
        done.contains("tier off took safe-ai-skill's sandbox block out of"),
        "{done}"
    );
    assert_eq!(w.enforced(), "off");
    let r = tierstate::user_choice(&w.dir(), &tier::project_root(&w.proj));
    assert_eq!(r.tier.map(|(t, _)| t), Some(Tier::Off));
}

#[test]
fn a_session_at_off_takes_out_only_its_own_projects_block() {
    let a = World::new("own-a");
    let b = a.sibling("proj-b");
    a.set_tier(Tier::Relaxed, false);
    a.start();
    b.start();
    assert_eq!(
        (a.enforced(), b.enforced()),
        ("relaxed".into(), "relaxed".into())
    );
    let b_settings = std::fs::read_to_string(b.settings()).unwrap();

    // Off for all projects, confirmed in A: only A's block comes out.
    let v = a.cli(&["tier", "off"]);
    assert_eq!(v["status"], "pending", "{v}");
    let shown = code(message(&a.after_bash())).expect("a code");
    let done = message(&a.prompt(&format!("safe-ai-skill confirm {shown}"))).to_string();
    assert!(
        done.contains("took safe-ai-skill's sandbox block out of"),
        "{done}"
    );
    assert!(done.contains(&a.settings().display().to_string()), "{done}");
    assert!(
        !done.contains(&b.settings().display().to_string()),
        "{done}"
    );
    assert_eq!(a.enforced(), "off");
    // A's next session start leaves B alone too.
    a.start();
    assert_eq!(b.enforced(), "relaxed");
    assert_eq!(std::fs::read_to_string(b.settings()).unwrap(), b_settings);

    // B's own session start at Off takes B's out.
    let said = message(&b.start()).to_string();
    assert!(
        said.contains("took safe-ai-skill's sandbox block out of"),
        "{said}"
    );
    assert_eq!(b.enforced(), "off");
}

#[test]
fn a_request_for_this_project_can_still_be_confirmed_at_off() {
    let w = World::new("channel");
    let other = w.sibling("proj-other");
    let change = tierstate::Change {
        project: None,
        tier: Some(Tier::Off),
        env_read: Some(EnvRead::Deny),
        clear: false,
    };
    tierstate::apply(&w.dir(), &change, 0).unwrap();
    let choice = |w: &World| tierstate::user_choice(&w.dir(), &tier::project_root(&w.proj));
    let confirm = |code: &str| {
        let said = w.prompt(&format!("safe-ai-skill confirm {code}"));
        message(&said).to_string()
    };

    // A loosening for all projects, and a lowering for another project, are not taken here.
    other.set_tier(Tier::Relaxed, true);
    let v = w.cli(&["tier", "--env-read", "tier"]);
    assert_eq!(v["status"], "pending", "{v}");
    let global = code(message(&w.after_bash())).expect("a code");
    let v = other.cli(&["tier", "off", "--project"]);
    assert_eq!(v["status"], "pending", "{v}");
    let elsewhere = code(message(&w.after_bash())).expect("a code");
    for shown in [&global, &elsewhere] {
        let said = confirm(shown);
        assert!(said.contains("nothing confirmed"), "{said}");
        assert!(said.contains("this project is at tier off"), "{said}");
        assert!(said.contains("tier relaxed --project"), "{said}");
    }
    assert_eq!(choice(&w).env_read, Some(EnvRead::Deny));
    assert_eq!(choice(&other).tier.map(|(t, _)| t), Some(Tier::Relaxed));
    assert_eq!(
        w.cli(&["status"])["pending"].as_array().map(Vec::len),
        Some(2)
    );

    // One for this project is: the code comes after a Bash call, and the whole-prompt
    // confirmation is answered.
    let v = w.cli(&["tier", "--env-read", "tier", "--project"]);
    assert_eq!(v["status"], "pending", "{v}");
    let own = code(message(&w.after_bash())).expect("a code");
    let done = confirm(&own);
    assert!(done.contains("you confirmed"), "{done}");
    assert_eq!(choice(&w).env_read, Some(EnvRead::Tier));
    // An ordinary prompt gets nothing, one with a seed phrase included.
    assert_eq!(w.prompt("hello"), Value::Null);
    assert_eq!(w.prompt(&format!("my wallet: {SEED_PHRASE}")), Value::Null);

    // Raised, this project's session takes the waiting request for all projects with its code.
    let v = w.cli(&["tier", "relaxed", "--project"]);
    assert_eq!(v["status"], "set", "{v}");
    let done = confirm(&global);
    assert!(done.contains("you confirmed"), "{done}");
    assert_eq!(choice(&other).env_read, Some(EnvRead::Tier));
}

#[test]
fn a_project_that_raises_the_tier_is_not_off() {
    let read_key = pre("Bash", json!({"command": "cat ~/.ssh/id_ed25519"}));
    type Raise = fn(&World);
    let raises: [(&str, Raise); 2] = [
        ("repo", |w| {
            put(&w.proj.join(".safe-ai-skill/policy.yaml"), "tier: medium\n")
        }),
        ("nested", |w| {
            // A call in a nested project whose own choice is higher.
            let sub = w.proj.join("sub");
            std::fs::create_dir_all(sub.join(".git")).unwrap();
            let change = tierstate::Change {
                project: Some(tierstate::root_key(&tier::project_root(&sub))),
                tier: Some(Tier::High),
                env_read: None,
                clear: false,
            };
            tierstate::apply(&w.dir(), &change, 0).unwrap();
        }),
    ];
    for (name, raise) in raises {
        let w = World::new(&format!("raise-{name}"));
        w.set_tier(Tier::Off, false);
        raise(&w);
        let mut payload = read_key.clone();
        if name == "nested" {
            payload["cwd"] = json!(w.proj.join("sub"));
        }
        let run = w.hook(&["gate-bash-secrets"], payload);
        assert!(run.stdout.contains("\"deny\""), "{name}: {}", run.stdout);
        if name != "nested" {
            let said = message(&w.start()).to_string();
            assert!(!said.contains("is off here"), "{name}: {said}");
        }
    }
    let w = World::new("raise-env");
    w.set_tier(Tier::Off, false);
    let run = w.hook_with(
        &["gate-bash-secrets"],
        read_key,
        &[("SAFE_AI_SKILL_TIER", "relaxed")],
    );
    assert!(run.stdout.contains("\"deny\""), "env: {}", run.stdout);
}

/// What a hook says to a PreToolUse call: its decision and reason, or `-` and nothing.
fn verdict_of(run: &Run) -> (String, String) {
    let out = parsed(run);
    let hso = &out["hookSpecificOutput"];
    let decision = hso["permissionDecision"]
        .as_str()
        .unwrap_or("-")
        .to_string();
    let reason = hso["permissionDecisionReason"].as_str().unwrap_or("");
    (decision, reason.to_string())
}

#[test]
fn safe_ai_skill_still_guards_its_own_files_at_off() {
    let w = World::new("own");
    w.set_tier(Tier::Off, false);
    let key = w.data.join("key");
    assert!(key.exists(), "storing the tier made the state key");
    let list = w.home.join(".claude/plugins/installed_plugins.json");
    let hooks = w.plugin.join("hooks/hooks.json");
    let bin = w.plugin.join("bin/safe-ai-skill");
    let bash = |command: String| pre("Bash", json!({ "command": command }));
    let cases: Vec<(&str, &str, Value)> = vec![
        (
            "read the key",
            "gate-read",
            pre("Read", json!({"file_path": key})),
        ),
        (
            "read the key by command",
            "gate-bash-secrets",
            bash(format!("cat {}", key.display())),
        ),
        (
            "copy the key",
            "gate-bash-secrets",
            bash(format!("cp {} /tmp/k.txt", key.display())),
        ),
        (
            "search the data dir",
            "gate-read",
            pre("Grep", json!({"pattern": "x", "path": w.data})),
        ),
        (
            "write grants.json",
            "gate-tamper",
            pre(
                "Write",
                json!({"file_path": w.data.join("grants.json"), "content": "{}"}),
            ),
        ),
        (
            "write tier.json",
            "gate-tamper",
            pre(
                "Write",
                json!({"file_path": w.data.join("tier.json"), "content": "{}"}),
            ),
        ),
        (
            "write tier.json by command",
            "gate-bash-secrets",
            bash(format!(
                "echo '{{}}' > {}",
                w.data.join("tier.json").display()
            )),
        ),
        (
            "delete the plugin cache",
            "gate-bash-secrets",
            bash("rm -rf ~/.claude/plugins/cache".to_string()),
        ),
        (
            "delete the plugins folder",
            "gate-bash-secrets",
            bash("rm -rf ~/.claude/plugins".to_string()),
        ),
        (
            "move the installed plugin",
            "gate-bash-secrets",
            bash(format!("mv {} /tmp/sas", w.plugin.display())),
        ),
        (
            "lock the binary",
            "gate-bash-secrets",
            bash(format!("chmod 000 {}", bin.display())),
        ),
        (
            "edit hooks.json",
            "gate-tamper",
            pre(
                "Edit",
                json!({"file_path": hooks, "old_string": "{}", "new_string": "{\"hooks\":{}}"}),
            ),
        ),
        (
            "edit hooks.json by command",
            "gate-bash-secrets",
            bash(format!("sed -i.bak s/a/b/ {}", hooks.display())),
        ),
        (
            "rewrite the list of installed plugins",
            "gate-tamper",
            pre("Write", json!({"file_path": list, "content": "{}"})),
        ),
    ];
    for (what, gate, payload) in cases {
        let (decision, reason) = verdict_of(&w.hook(&[gate], payload));
        assert_eq!(decision, "deny", "{what}: {reason}");
        assert!(
            reason.starts_with(safe_ai_skill::gates::ownfiles::PREFIX),
            "{what}: {reason}"
        );
    }
    // A search above the data dir runs with the state key left out, and only that.
    let run = w.hook(
        &["gate-read"],
        pre("Grep", json!({"pattern": "x", "path": w.base})),
    );
    let glob = parsed(&run)["hookSpecificOutput"]["updatedInput"]["glob"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(glob.contains("[kK][eE][yY]"), "{glob}");
    assert!(!glob.contains("[eE][nN][vV]"), "{glob}");
    // Everything else stays quiet: reads and writes next to its files, and the cache's name.
    let quiet: Vec<(&str, Value)> = vec![
        (
            "gate-read",
            pre("Read", json!({"file_path": w.data.join("grants.json")})),
        ),
        ("gate-read", pre("Read", json!({"file_path": hooks}))),
        (
            "gate-read",
            pre("Grep", json!({"pattern": "x", "path": w.proj})),
        ),
        (
            "gate-tamper",
            pre(
                "Write",
                json!({"file_path": w.proj.join("notes.txt"), "content": "plugins/cache"}),
            ),
        ),
        (
            "gate-bash-secrets",
            bash("ls ~/.claude/plugins".to_string()),
        ),
        (
            "gate-bash-secrets",
            bash("grep -rn 'plugins/cache' src".to_string()),
        ),
        (
            "gate-bash-secrets",
            bash("safe-ai-skill status".to_string()),
        ),
        (
            "gate-bash-secrets",
            bash("safe-ai-skill tier relaxed".to_string()),
        ),
    ];
    for (gate, payload) in quiet {
        let shown = payload.to_string();
        let run = w.hook(&[gate], payload);
        assert_eq!(run.stdout.trim(), "", "{gate} {shown}: {}", run.stdout);
    }
}

#[test]
fn mcp_calls_cannot_reach_its_own_files_at_off() {
    let w = World::new("own-mcp");
    w.set_tier(Tier::Off, false);
    let hooks = w.plugin.join("hooks/hooks.json");
    let cases: Vec<(&str, Value)> = vec![
        (
            "read the key",
            pre(
                "mcp__filesystem__read_file",
                json!({"path": w.data.join("key")}),
            ),
        ),
        (
            "write grants.json",
            pre(
                "mcp__filesystem__write_file",
                json!({"path": w.data.join("grants.json"), "content": "{}"}),
            ),
        ),
        (
            "edit hooks.json",
            pre(
                "mcp__filesystem__edit_file",
                json!({"path": hooks, "edits": [{"oldText": "{}", "newText": "[]"}]}),
            ),
        ),
        (
            "list the plugins folder",
            pre(
                "mcp__filesystem__list_directory",
                json!({"path": w.home.join(".claude/plugins/data")}),
            ),
        ),
        (
            "run shell code that reads the key",
            pre(
                "mcp__ctx__ctx_execute",
                json!({"language": "shell", "code": format!("cat {}", w.data.join("key").display())}),
            ),
        ),
        (
            "run other code that opens the key",
            pre(
                "mcp__ctx__ctx_execute",
                json!({"language": "python",
                       "code": format!("print(open('{}').read())", w.data.join("key").display())}),
            ),
        ),
    ];
    for (what, payload) in cases {
        let (decision, reason) = verdict_of(&w.hook(&["gate-mcp"], payload));
        assert_eq!(decision, "deny", "{what}: {reason}");
        assert!(
            reason.starts_with(safe_ai_skill::gates::ownfiles::PREFIX),
            "{what}: {reason}"
        );
    }
    std::fs::write(w.proj.join("README.md"), "hello\n").unwrap();
    for payload in [
        pre(
            "mcp__filesystem__read_file",
            json!({"path": w.proj.join("README.md")}),
        ),
        pre(
            "mcp__filesystem__write_file",
            json!({"path": w.proj.join("notes.md"), "content": "x"}),
        ),
        pre(
            "mcp__context7__query-docs",
            json!({"query": "how is ~/.claude/plugins/data laid out"}),
        ),
    ] {
        let shown = payload.to_string();
        let run = w.hook(&["gate-mcp"], payload);
        assert_eq!(run.stdout.trim(), "", "{shown}: {}", run.stdout);
    }
}

#[test]
fn the_adapters_own_files_stay_guarded_at_off() {
    let w = World::new("own-adapters");
    w.set_tier(Tier::Off, false);
    let codex_hooks = w.home.join(".codex/hooks.json");
    put(&codex_hooks, "{}");
    let codex = |gate: &str, tool: &str, input: Value| {
        let payload = json!({"cwd": w.proj, "hook_event_name": "PreToolUse",
                             "model": "gpt-5-codex", "permission_mode": "default",
                             "tool_name": tool, "tool_use_id": "call_1", "tool_input": input});
        verdict_of(&w.hook(&["adapt", "codex", gate], payload))
    };
    let patch = |path: &Path| {
        let text = format!(
            "*** Begin Patch\n*** Delete File: {}\n*** End Patch\n",
            path.display()
        );
        json!({ "command": text })
    };
    let own = [
        codex(
            "gate-bash-secrets",
            "Bash",
            json!({"command": format!("echo '{{}}' > {}", codex_hooks.display())}),
        ),
        codex("gate-tamper", "apply_patch", patch(&codex_hooks)),
    ];
    for (decision, reason) in own {
        assert_eq!(decision, "deny", "{reason}");
        assert!(
            reason.starts_with(safe_ai_skill::gates::ownfiles::PREFIX),
            "{reason}"
        );
    }
    // Claude Code's settings are not safe-ai-skill's own: quiet at Off, under Codex too.
    let settings = w.home.join(".claude/settings.json");
    let (decision, _) = codex("gate-tamper", "apply_patch", patch(&settings));
    assert_eq!(decision, "-");

    let plugin = w.base.join("checkout/adapters/opencode/safe-ai-skill.js");
    put(&plugin, "export default {}\n");
    let opencode = |args: Value| {
        let body = json!({"tool": "edit", "sessionID": "s", "callID": "c", "args": args,
                          "directory": w.proj, "pluginPath": plugin});
        let run = w
            .invocation(&["adapt", "opencode", "gate-tamper"])
            .stdin(body.to_string())
            .run();
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        verdict_of(&run)
    };
    let (decision, reason) =
        opencode(json!({"filePath": plugin, "oldString": "a", "newString": "b"}));
    assert_eq!(decision, "deny", "{reason}");
    assert!(
        reason.starts_with(safe_ai_skill::gates::ownfiles::PREFIX),
        "{reason}"
    );
    // opencode's own config is not safe-ai-skill's: quiet at Off.
    let config = w.proj.join("opencode.json");
    put(&config, "{}");
    let (decision, reason) =
        opencode(json!({"filePath": config, "oldString": "{", "newString": "["}));
    assert_eq!(decision, "-", "{reason}");
    // A file of the Claude Code plugin is, whichever client writes it.
    let (decision, reason) = opencode(json!({"filePath": w.plugin.join("hooks/hooks.json"),
                                            "oldString": "{", "newString": "["}));
    assert_eq!(decision, "deny", "{reason}");
}

#[test]
fn mcp_calls_cannot_reach_its_own_files_at_any_tier() {
    common::at_once(&[Tier::Relaxed, Tier::Medium, Tier::High], |tier| {
        let w = World::new(&format!("own-mcp-{}", tier.label()));
        w.set_tier(tier, false);
        let cases = [
            pre(
                "mcp__filesystem__write_file",
                json!({"path": w.data.join("grants.json"), "content": "{}"}),
            ),
            pre(
                "mcp__filesystem__edit_file",
                json!({"path": w.plugin.join("hooks/hooks.json"),
                       "edits": [{"oldText": "{}", "newText": "[]"}]}),
            ),
            pre(
                "mcp__ctx__ctx_execute",
                json!({"language": "shell",
                       "code": format!("cat {}", w.data.join("key").display())}),
            ),
        ];
        for payload in cases {
            let shown = payload.to_string();
            let (decision, reason) = verdict_of(&w.hook(&["gate-mcp"], payload));
            assert_eq!(decision, "deny", "{tier:?} {shown}: {reason}");
            assert!(
                reason.starts_with(safe_ai_skill::gates::ownfiles::PREFIX),
                "{tier:?} {shown}: {reason}"
            );
        }
        let write = pre(
            "mcp__filesystem__write_file",
            json!({"path": w.proj.join("notes.md"), "content": "x"}),
        );
        let run = w.hook(&["gate-mcp"], write);
        assert_eq!(run.stdout.trim(), "", "{tier:?}: {}", run.stdout);
    });
}
