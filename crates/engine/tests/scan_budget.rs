//! A SessionStart scan its time budget cuts, through the binary (`test-hooks` builds shorten the
//! sweep's budget with `SAFE_AI_SKILL_TEST_SWEEP_BUDGET_MS`): at Relaxed the pack is reported
//! not fully scanned and no gate denies it; from Medium the notice says blocked and the gates
//! deny it. Either way a Skill call scans it on the spot, and the next session start finishes it.
#![cfg(feature = "test-hooks")]

mod common;

use common::{permission_decision, Invocation, Run, TempDir};
use safe_ai_skill::policy::tier::Tier;

struct Fixture {
    project: TempDir,
    home: TempDir,
    data: TempDir,
}

impl Fixture {
    /// A project with the clean skill pack `.claude/skills/calm`.
    fn new(tag: &str) -> Fixture {
        let f = Fixture {
            project: TempDir::new(&format!("{tag}-proj")),
            home: TempDir::new(&format!("{tag}-home")),
            data: TempDir::new(&format!("{tag}-data")),
        };
        let calm = f.project.path().join(".claude").join("skills").join("calm");
        std::fs::create_dir_all(&calm).unwrap();
        std::fs::write(calm.join("SKILL.md"), "---\nname: calm\n---\n# calm\n").unwrap();
        std::fs::write(calm.join("run.sh"), "echo calm\n").unwrap();
        f
    }

    fn cwd(&self) -> &str {
        self.project.path().to_str().unwrap()
    }

    fn run(&self, tier: Tier, args: &[&str], stdin: serde_json::Value, budget: &str) -> Run {
        let run = Invocation::new(args)
            .plugin_data(self.data.path())
            .home(self.home.path())
            .tier(tier)
            .env("SAFE_AI_SKILL_TEST_SWEEP_BUDGET_MS", budget)
            .stdin(stdin.to_string())
            .run();
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        run
    }

    /// The SessionStart `systemMessage` and `additionalContext` (empty when nothing is reported)
    /// of a sweep given `budget` milliseconds.
    fn session(&self, tier: Tier, budget: &str) -> (String, String) {
        let run = self.run(
            tier,
            &["verify", "session"],
            serde_json::json!({"hook_event_name": "SessionStart", "source": "startup", "cwd": self.cwd()}),
            budget,
        );
        if run.stdout.trim().is_empty() {
            return (String::new(), String::new());
        }
        let v = run.json();
        (
            v["systemMessage"].as_str().unwrap_or_default().to_string(),
            v["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        )
    }

    /// The PreToolUse decision (`""` for no opinion) of `sub` on `tool` with `input`.
    fn decision(&self, tier: Tier, sub: &str, tool: &str, input: serde_json::Value) -> String {
        let run = self.run(
            tier,
            &[sub],
            serde_json::json!({
                "hook_event_name": "PreToolUse", "session_id": "s", "cwd": self.cwd(),
                "tool_name": tool, "tool_input": input,
            }),
            "20000",
        );
        if run.stdout.trim().is_empty() {
            return String::new();
        }
        let v = run.json();
        // A Grep's exclusion rewrite (with `allow` in the session's project) is no opinion on
        // the pack.
        if v["hookSpecificOutput"].get("updatedInput").is_some() {
            assert!(
                matches!(permission_decision(&v).as_deref(), None | Some("allow")),
                "{}",
                run.stdout
            );
            return String::new();
        }
        permission_decision(&v).unwrap_or_default()
    }

    /// The Read, Grep and Bash gates' decisions on the pack.
    fn paths(&self, tier: Tier) -> Vec<String> {
        vec![
            self.decision(
                tier,
                "gate-read",
                "Read",
                serde_json::json!({"file_path": ".claude/skills/calm/SKILL.md"}),
            ),
            self.decision(
                tier,
                "gate-read",
                "Grep",
                serde_json::json!({"pattern": "calm", "path": ".claude/skills"}),
            ),
            self.decision(
                tier,
                "gate-bash-secrets",
                "Bash",
                serde_json::json!({"command": "cat .claude/skills/calm/SKILL.md"}),
            ),
        ]
    }
}

#[test]
fn at_relaxed_a_cut_session_scan_is_reported_and_denies_nothing() {
    let f = Fixture::new("sb-relaxed");
    let (user, model) = f.session(Tier::Relaxed, "0");
    assert!(
        user.contains(".claude/skills/calm")
            && user.contains("not fully scanned")
            && user.contains("(0 blocked"),
        "{user}"
    );
    assert!(
        !user.contains("BLOCK") && !model.contains("BLOCK skill"),
        "{user}\n{model}"
    );
    assert_eq!(f.paths(Tier::Relaxed), vec![""; 3]);
    // The next session start, with its budget, finishes the scan: the pack is not listed again.
    let (user, model) = f.session(Tier::Relaxed, "20000");
    assert!(
        !user.contains("skills/calm") && !model.contains("skills/calm"),
        "{user}\n{model}"
    );
    assert_eq!(f.paths(Tier::Relaxed), vec![""; 3]);
}

#[test]
fn from_medium_a_cut_session_scan_is_reported_blocked_and_denied_until_scanned() {
    let f = Fixture::new("sb-medium");
    let (user, model) = f.session(Tier::Medium, "0");
    assert!(
        user.contains("BLOCK skill .claude/skills/calm") && user.contains("(1 blocked"),
        "{user}"
    );
    assert!(model.contains("BLOCK skill `calm`"), "{model}");
    assert_eq!(f.paths(Tier::Medium), vec!["deny"; 3]);
    // A Skill call scans the pack on the spot; once scanned it is denied nowhere.
    assert_eq!(
        f.decision(
            Tier::Medium,
            "gate-skill",
            "Skill",
            serde_json::json!({"skill": "calm"})
        ),
        ""
    );
    assert_eq!(f.paths(Tier::Medium), vec![""; 3]);
}
