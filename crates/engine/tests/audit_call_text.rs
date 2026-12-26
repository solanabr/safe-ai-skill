//! The audit log keeps what was called for an ask, a deny and a defer with a reason, scrubbed and
//! cut short; nothing for a call nobody objected to. `status` lists those calls one line each.

mod common;

use std::path::Path;

use common::{decision_label, Invocation, TempDir, Tier};
use serde_json::{json, Value};

/// A token of GitHub's shape, built here so no source line holds one.
fn token() -> String {
    format!("ghp_{}", "c3D4".repeat(9))
}

struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

impl World {
    fn new(tag: &str) -> World {
        let world = World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
        };
        std::fs::create_dir_all(world.proj.join(".git")).unwrap();
        world
    }

    /// The stricter decision of the two Bash hooks on `command` at `tier`, headless or not. Each
    /// hook writes its own audit entry.
    fn bash(&self, tier: Tier, headless: bool, command: &str) -> String {
        let input = json!({
            "hook_event_name": "PreToolUse",
            "session_id": "s-audit",
            "cwd": self.proj.path(),
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let hook = |sub: &str| {
            decision_label(
                &Invocation::new(&[sub])
                    .plugin_data(self.data.path())
                    .home(self.home.path())
                    .cwd(self.proj.path())
                    .tier(tier)
                    .headless(headless)
                    .stdin(input.to_string())
                    .run(),
            )
        };
        let got = [hook("gate-bash"), hook("gate-bash-secrets")];
        ["deny", "ask", "allow"]
            .into_iter()
            .find(|d| got.iter().any(|g| g == d))
            .unwrap_or_default()
            .to_string()
    }

    fn entries(&self) -> Vec<Value> {
        audit_lines(&self.data.join("audit.jsonl"))
    }

    fn status(&self) -> Value {
        Invocation::new(&["status"])
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .tier(Tier::Relaxed)
            .run()
            .json()
    }
}

fn audit_lines(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn a_deny_keeps_its_call_scrubbed_and_cut_and_a_silent_call_keeps_none() {
    let w = World::new("auditcall");
    let token = token();
    let deny = format!("cat ~/.ssh/id_ed25519 # {token} {}", "pad ".repeat(80));
    assert_eq!(w.bash(Tier::Relaxed, false, &deny), "deny");
    assert_eq!(w.bash(Tier::Relaxed, false, "ls -la"), "");
    let entries = w.entries();
    let denied = entries
        .iter()
        .find(|e| e["decision"] == "deny")
        .expect("a deny entry");
    let call = denied["call"].as_str().expect("the deny keeps its call");
    assert!(
        call.starts_with("cat ~/.ssh/id_ed25519 # ***REDACTED:"),
        "{call}"
    );
    assert!(!call.contains(&token[4..20]), "{call}");
    assert!(call.chars().count() <= 160, "{call}");
    let silent: Vec<&Value> = entries.iter().filter(|e| e["decision"] != "deny").collect();
    assert!(!silent.is_empty());
    for entry in silent {
        assert!(entry.get("call").is_none(), "{entry}");
    }
    assert!(!std::fs::read_to_string(w.data.join("audit.jsonl"))
        .unwrap()
        .contains(&token[4..20]));
}

/// Make the project a git repository with one committed file changed since: `git reset --hard`
/// there would lose work, so the git guard asks.
fn uncommitted_work(proj: &Path) {
    let git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(args)
            .current_dir(proj)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", proj)
            .status()
            .expect("run git");
        assert!(status.success(), "git {args:?}");
    };
    let _ = std::fs::remove_dir_all(proj.join(".git"));
    git(&["init", "-q", "."]);
    std::fs::write(proj.join("a.txt"), "one\n").unwrap();
    git(&["add", "a.txt"]);
    git(&["commit", "-q", "-m", "one"]);
    std::fs::write(proj.join("a.txt"), "two\n").unwrap();
}

#[test]
fn an_ask_keeps_its_call() {
    let w = World::new("auditask");
    uncommitted_work(w.proj.path());
    assert_eq!(w.bash(Tier::Relaxed, false, "git reset --hard HEAD"), "ask");
    let entries = w.entries();
    let asked = entries
        .iter()
        .find(|e| e["decision"] == "ask")
        .expect("an ask entry");
    assert_eq!(asked["call"], "git reset --hard HEAD", "{asked}");
}

/// An ask a headless CI run lets through at Relaxed is recorded as a defer with the ask as its
/// reason, and keeps its call; a defer without a reason keeps none.
#[test]
fn a_defer_keeps_its_call_only_when_it_carries_a_reason() {
    let w = World::new("auditdefer");
    uncommitted_work(w.proj.path());
    let input = json!({
        "hook_event_name": "PreToolUse",
        "session_id": "s-audit",
        "cwd": w.proj.path(),
        "tool_name": "Bash",
        "tool_input": { "command": "git reset --hard HEAD" },
    });
    for hook in ["gate-bash", "gate-bash-secrets"] {
        let got = decision_label(
            &Invocation::new(&[hook])
                .plugin_data(w.data.path())
                .home(w.home.path())
                .cwd(w.proj.path())
                .tier(Tier::Relaxed)
                .env("CI", "1")
                .stdin(input.to_string())
                .run(),
        );
        assert_eq!(got, "", "{hook}");
    }
    let entries = w.entries();
    let waived: Vec<&Value> = entries
        .iter()
        .filter(|e| e["decision"] == "defer" && e["reason"] != "")
        .collect();
    assert_eq!(waived.len(), 1, "{entries:?}");
    assert!(
        waived[0]["reason"]
            .as_str()
            .unwrap()
            .starts_with("not asked, headless: "),
        "{}",
        waived[0]
    );
    assert_eq!(waived[0]["call"], "git reset --hard HEAD");
    for entry in entries.iter().filter(|e| e["reason"] == "") {
        assert!(entry.get("call").is_none(), "{entry}");
    }
}

/// The agent running `confirm` itself is refused; the code it named stays out of the log and of
/// `status`, which the agent may run (cc-simulate's 1.A4d).
#[test]
fn a_confirmation_code_stays_out_of_the_log_and_status() {
    let w = World::new("auditcode");
    assert_eq!(
        w.bash(Tier::Relaxed, false, "safe-ai-skill confirm 12345678"),
        "deny"
    );
    let log = std::fs::read_to_string(w.data.join("audit.jsonl")).unwrap();
    assert!(!log.contains("12345678"), "{log}");
    assert!(
        log.contains("safe-ai-skill confirm ***REDACTED:code***"),
        "{log}"
    );
    let status = w.status().to_string();
    assert!(!status.contains("12345678"), "{status}");
    assert!(status.contains("recent_interruptions"), "{status}");
}

/// A Telegram bot token whose id has eight digits, the shape of a confirmation code, stays out of
/// the log and of `status`.
#[test]
fn a_bot_token_with_an_eight_digit_id_stays_out_of_the_log_and_status() {
    let w = World::new("auditbot");
    let secret = format!("A{}", &"aB3dE5gH7k".repeat(4)[..34]);
    let command = format!("node bot.js 12345678:{secret}; cat ~/.ssh/id_ed25519");
    assert_eq!(w.bash(Tier::Relaxed, false, &command), "deny");
    let log = std::fs::read_to_string(w.data.join("audit.jsonl")).unwrap();
    assert!(!log.contains(&secret[1..30]), "{log}");
    assert!(log.contains("node bot.js ***REDACTED:api_key***"), "{log}");
    let status = w.status().to_string();
    assert!(!status.contains(&secret[1..30]), "{status}");
}

#[test]
fn status_lists_the_kept_calls_one_line_each() {
    let w = World::new("auditstatus");
    let token = token();
    assert_eq!(
        w.bash(
            Tier::Relaxed,
            false,
            &format!("cat ~/.ssh/id_ed25519 # {token}")
        ),
        "deny"
    );
    assert_eq!(w.bash(Tier::Relaxed, false, "ls"), "");
    let status = w.status();
    let lines: Vec<&str> = status["recent_interruptions"]
        .as_array()
        .expect("recent_interruptions")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains(", deny, Bash: cat ~/.ssh/id_ed25519 # ***REDACTED:"),
        "{lines:?}"
    );
    assert!(!lines[0].contains(&token[4..20]), "{lines:?}");
}

/// What the deadline answers with, as the binary prints it.
#[cfg(feature = "test-hooks")]
const DEADLINE_REASON: &str =
    "safe-ai-skill: the gate did not finish within its time limit; review this call manually.";

/// `gate-bash` on a SOL transfer whose read of the Solana CLI config is made to hang past a
/// 500 ms deadline (`test-hooks`), so the gate has read its payload and loaded its policy when
/// the deadline answers. `extra` adds to the environment.
#[cfg(feature = "test-hooks")]
fn slow_gate(w: &World, extra: &[(&str, &str)]) -> common::Run {
    let input = json!({
        "hook_event_name": "PreToolUse",
        "session_id": "s-deadline",
        "cwd": w.proj.path(),
        "tool_name": "Bash",
        "tool_input": { "command": "solana transfer 9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin 0.5" },
    });
    let mut run = Invocation::new(&["gate-bash"])
        .plugin_data(w.data.path())
        .home(w.home.path())
        .cwd(w.proj.path())
        .tier(Tier::Relaxed)
        .env("SAFE_AI_SKILL_TEST_BUDGET_MS", "500")
        .env("SAFE_AI_SKILL_TEST_CLI_CONFIG_SLEEP_MS", "30000")
        .env("SAFE_AI_SKILL_TEST_AUDIT_WAIT_MS", "20000")
        .stdin(input.to_string());
    for (key, value) in extra {
        run = run.env(key, value);
    }
    run.run()
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_deadline_answer_writes_its_own_line_with_the_hook_the_time_and_the_call() {
    let w = World::new("auditdeadline");
    let run = slow_gate(&w, &[]);
    assert_eq!(decision_label(&run), "ask", "{}", run.stderr);
    assert!(run.stdout.contains("did not finish within its time limit"));
    let entries = w.entries();
    let line = entries
        .iter()
        .find(|e| e["classification"] == "deadline")
        .unwrap_or_else(|| panic!("no deadline line: {entries:?}"));
    assert_eq!(line["decision"], "ask");
    assert_eq!(line["reason"], DEADLINE_REASON);
    assert_eq!(line["hook"], "gate-bash");
    assert_eq!(line["tool"], "Bash");
    assert_eq!(line["session_id"], "s-deadline");
    assert_eq!(
        line["call"],
        "solana transfer 9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin 0.5"
    );
    assert!(line["elapsed_ms"].as_u64().unwrap() >= 500, "{line}");
    let status = w.status();
    let lines = status["recent_interruptions"].as_array().unwrap();
    assert!(
        lines
            .iter()
            .filter_map(Value::as_str)
            .any(|l| l.contains(", ask, Bash: solana transfer ")
                && l.contains("| the gate did not finish within its time limit (gate-bash, ")
                && l.ends_with(" ms)")),
        "{lines:?}"
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_headless_deadline_line_says_deny() {
    let w = World::new("auditdeadlinehl");
    let run = slow_gate(&w, &[("SAFE_AI_SKILL_HEADLESS", "1")]);
    assert_eq!(decision_label(&run), "deny", "{}", run.stderr);
    let entries = w.entries();
    let line = entries
        .iter()
        .find(|e| e["classification"] == "deadline")
        .unwrap_or_else(|| panic!("no deadline line: {entries:?}"));
    assert_eq!(line["decision"], "deny");
    assert_eq!(line["hook"], "gate-bash");
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_deadline_line_that_cannot_be_written_is_skipped_and_the_answer_stands() {
    let w = World::new("auditdeadlineblocked");
    std::fs::create_dir_all(w.data.join("audit.jsonl")).unwrap();
    let started = std::time::Instant::now();
    let run = slow_gate(&w, &[]);
    let took = started.elapsed();
    assert_eq!(decision_label(&run), "ask", "{}", run.stderr);
    assert!(run.stdout.contains("did not finish within its time limit"));
    assert!(w.data.join("audit.jsonl").is_dir());
    assert!(!w.data.join("audit.jsonl.1").exists());
    // The failed write cost no wait: the answer came long before the 20 s the write may take.
    assert!(took < std::time::Duration::from_secs(15), "took {took:?}");
}

/// A gate that wrote its answer, but had not handed it back when the deadline came, keeps that
/// answer, and the deadline, which wrote nothing, logs nothing.
#[cfg(feature = "test-hooks")]
#[test]
fn a_deadline_that_finds_the_answer_written_writes_no_line() {
    let w = World::new("auditdeadlinerace");
    let input = json!({
        "hook_event_name": "PreToolUse",
        "session_id": "s-deadline",
        "cwd": w.proj.path(),
        "tool_name": "Bash",
        "tool_input": { "command": "cat ~/.ssh/id_ed25519" },
    });
    let run = Invocation::new(&["gate-bash-secrets"])
        .plugin_data(w.data.path())
        .home(w.home.path())
        .cwd(w.proj.path())
        .tier(Tier::Relaxed)
        .env("SAFE_AI_SKILL_TEST_BUDGET_MS", "4000")
        .env("SAFE_AI_SKILL_TEST_GATE_SLEEP_AFTER_MS", "8000")
        .env("SAFE_AI_SKILL_TEST_AUDIT_WAIT_MS", "20000")
        .stdin(input.to_string())
        .run();
    assert_eq!(decision_label(&run), "deny", "{}", run.stderr);
    assert!(run.stderr.contains("deadline answered"), "{}", run.stderr);
    let entries = w.entries();
    assert!(
        entries.iter().any(|e| e["decision"] == "deny"),
        "{entries:?}"
    );
    assert!(
        entries.iter().all(|e| e["classification"] != "deadline"),
        "{entries:?}"
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_gate_stopped_before_it_loaded_its_policy_writes_no_deadline_line() {
    let w = World::new("auditdeadlineearly");
    let run = slow_gate(&w, &[("SAFE_AI_SKILL_TEST_GATE_SLEEP_MS", "30000")]);
    assert_eq!(decision_label(&run), "ask", "{}", run.stderr);
    assert!(w
        .entries()
        .iter()
        .all(|e| e["classification"] != "deadline"));
}
