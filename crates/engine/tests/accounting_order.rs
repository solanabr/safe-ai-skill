//! A gate can approve only after counting the session move. Audit the charge
//! once, and tell the user when the best-effort daily entry could not be saved.
mod common;

use common::{decision_label, Invocation, Run, TempDir};
use safe_ai_skill::spend::SpendLedger;
use serde_json::{json, Value};
use std::fs;

const SESSION: &str = "accounting-test";
const DEST: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
#[cfg(feature = "test-hooks")]
const LOST: &str = "spend ledger could not be saved";
const UNLOCKED: &str = "spend ledger saved without its lock";

struct World {
    data: TempDir,
    home: TempDir,
    project: TempDir,
}

impl World {
    fn new() -> Self {
        let w = Self {
            data: TempDir::new("debit-data"),
            home: TempDir::new("debit-home"),
            project: TempDir::new("debit-project"),
        };
        fs::create_dir(w.project.join(".git")).unwrap();
        fs::create_dir(w.home.join("no-tools")).unwrap();
        let _ = SpendLedger::load(w.data.path());
        w
    }
    fn invoke(&self, gate: &str, payload: Value) -> Invocation<'_> {
        Invocation::new(&[gate])
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.project.path())
            .env(safe_ai_skill::datadir::TEST_TRUST_ENV, "1")
            .env("XDG_DATA_HOME", self.home.join("xdg").to_str().unwrap())
            .env("PATH", self.home.join("no-tools").to_str().unwrap())
            .stdin(payload.to_string())
    }
    fn gate(&self, gate: &str, tool: &str, input: Value) -> Invocation<'_> {
        self.invoke(gate,json!({"hook_event_name":"PreToolUse","session_id":SESSION,"cwd":self.project.path(),"tool_name":tool,"tool_input":input}))
    }
    fn bash(&self, command: String) -> Invocation<'_> {
        self.gate("gate-bash", "Bash", json!({"command":command}))
    }
    fn block(&self, name: &str) {
        let path = self.data.join(name);
        if path.is_file() {
            fs::remove_file(&path).unwrap();
        }
        fs::create_dir(path).unwrap();
    }
    fn audit(&self) -> Vec<Value> {
        fs::read_to_string(self.data.join("audit.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
    fn notice(&self) -> String {
        let run=self.invoke("pending-notice",json!({"session_id":SESSION,"cwd":self.project.path(),"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{},"tool_response":{}})).run();
        assert_eq!(run.code, Some(0));
        run.stdout
    }
    fn check_spend_warning(&self, run: &Run, warning: &str) {
        assert_eq!(decision_label(run), "allow", "{}", run.stdout);
        assert!(!run.stdout.contains(warning));
        let entries = self.audit();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(
            entries[0]["reason"].as_str().unwrap().contains(warning),
            "{entries:?}"
        );
        if common::TEST_HOOKS {
            let first = self.notice();
            assert_eq!(first.matches(warning).count(), 1, "{first}");
            assert!(!self.notice().contains(warning));
        }
    }
}

#[test]
fn a_busy_spend_lock_keeps_the_devnet_allow_and_still_counts_it() {
    let w = World::new();
    w.block("spend.lock");
    let run = w.bash(format!("solana transfer {DEST} 0.1 -ud")).run();
    w.check_spend_warning(&run, UNLOCKED);
    // Saved without the lock, so the daily cap keeps counting.
    assert_eq!(SpendLedger::load(w.data.path()).total_sol, 0.1);
}

#[cfg(feature = "test-hooks")]
mod trusted {
    use super::*;
    use safe_ai_skill::{
        datadir::DataDir,
        gate::Scope,
        grants::{self, Grant, Grants},
        report, session,
        statefile::{self, Loaded},
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }
    impl World {
        fn dir(&self) -> DataDir {
            DataDir {
                path: self.data.path().to_path_buf(),
                trusted: true,
            }
        }
        fn fund(&self) -> String {
            session::init(1.0, &self.dir()).unwrap();
            self.record()["pubkey"].as_str().unwrap().to_owned()
        }
        fn record(&self) -> Value {
            let Loaded::Valid(body) = statefile::load::<Value>(&self.dir(), "sessions.json") else {
                panic!("missing session")
            };
            body["sessions"][0].clone()
        }
        fn grant(&self) {
            let g = Grant {
                id: "g1".into(),
                scope: Scope::Transfer,
                programs: vec![],
                to: vec![],
                max_tx_sol: 1.,
                budget_sol: 5.,
                spent_sol: 0.,
                expires_at: u64::MAX,
                danger: false,
            };
            grants::save(&self.dir(), &Grants { grants: vec![g] }).unwrap();
        }
        fn spent(&self) -> f64 {
            grants::live(&self.dir()).grants[0].spent_sol
        }
        fn transfer(&self, key: &str, amount: f64) -> Invocation<'_> {
            self.gate(
                "gate-mcp",
                "mcp__wallet__transfer_sol",
                json!({"destination":key,"amount":amount}),
            )
        }
    }

    #[test]
    fn a_denied_session_count_leaves_the_grant_untouched() {
        let w = World::new();
        let key = w.fund();
        w.grant();
        w.block("sessions.lock");
        let run = w.transfer(&key, 0.3).run();
        assert_eq!(decision_label(&run), "deny", "{}", run.stdout);
        assert!(
            run.stdout.contains("session record could not be locked"),
            "{}",
            run.stdout
        );
        assert_eq!(w.spent(), 0.);
        assert_eq!(SpendLedger::load(w.data.path()).total_sol, 0.);
        assert!(!w.audit()[0]["reason"].as_str().unwrap().contains("drew"));
    }

    #[test]
    fn a_denied_session_count_leaves_the_escape_ledger_untouched() {
        let w = World::new();
        let key = w.fund();
        let command=format!("spl-token transfer So11111111111111111111111111111111111111112 0.1 {DEST} -um && solana transfer {key} 0.2 -ud");
        let send = || {
            w.bash(command.clone())
                .headless(true)
                .env("CONFIRM_MAINNET", "1")
                .env("SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF", "1")
                .run()
        };
        let ledger = w.data.join("spend.json");
        let before = fs::read(&ledger).unwrap();
        w.block("sessions.lock");
        let run = send();
        assert_eq!(decision_label(&run), "deny", "{}", run.stdout);
        assert!(
            run.stdout.contains("session record could not be locked"),
            "{}",
            run.stdout
        );
        assert_eq!(fs::read(&ledger).unwrap(), before);
        fs::remove_dir(w.data.join("sessions.lock")).unwrap();
        let allowed = send();
        assert_eq!(decision_label(&allowed), "", "{}", allowed.stdout);
        assert!(SpendLedger::load(w.data.path()).total_sol > 0.);
        assert_eq!(w.record()["funded_lamports"], 200_000_000);
    }

    #[test]
    fn parallel_fundings_only_charge_the_winner() {
        let w = World::new();
        let key = w.fund();
        w.grant();
        let start = std::sync::Barrier::new(2);
        let send = || {
            start.wait();
            decision_label(&w.transfer(&key, 0.6).run())
        };
        let mut decisions = std::thread::scope(|s| {
            let child = s.spawn(send);
            [send(), child.join().unwrap()]
        });
        decisions.sort();
        assert_eq!(decisions, ["allow", "deny"]);
        assert_eq!(w.spent(), 0.6);
        assert_eq!(w.record()["funded_lamports"], 600_000_000);
        assert_eq!(
            w.audit()
                .iter()
                .filter(|row| row["reason"] == "grant g1 drew 0.6 SOL")
                .count(),
            1
        );
    }

    #[test]
    fn a_grant_debit_error_restores_the_ask_and_runs_headless_handling_again() {
        for (headless, want) in [(false, "ask"), (true, "deny")] {
            let w = World::new();
            let key = w.fund();
            w.grant();
            w.block("grants.lock");
            let run = w.transfer(&key, 0.3).headless(headless).run();
            assert_eq!(decision_label(&run), want, "{}", run.stdout);
            assert_eq!(w.spent(), 0.);
            assert_eq!(SpendLedger::load(w.data.path()).total_sol, 0.);
            assert!(!run.stdout.contains("grant g1 drew"));
            assert_eq!(w.record()["funded_lamports"], 300_000_000);
        }
    }

    #[test]
    fn a_lagging_spend_index_keeps_the_allow_and_reports_the_loss() {
        let w = World::new();
        let run = w
            .bash(format!("solana transfer {DEST} 0.1 -ud"))
            .env("SAFE_AI_SKILL_TEST_FAIL_INDEX_WRITE", "spend.json")
            .run();
        w.check_spend_warning(&run, LOST);
    }

    #[test]
    fn the_single_audited_draw_survives_a_revocation_and_a_daily_save_without_its_lock() {
        let w = World::new();
        let key = w.fund();
        w.grant();
        let _ = report::session_start(&w.dir(), SESSION, w.project.path(), now());
        w.block("spend.lock");
        let run = w.transfer(&key, 0.5).run();
        assert_eq!(w.spent(), 0.5);
        w.check_spend_warning(&run, UNLOCKED);
        assert_eq!(SpendLedger::load(w.data.path()).total_sol, 0.5);
        assert!(!run.stdout.contains("drew"));
        let entry = &w.audit()[0];
        assert_eq!(entry["session_id"], SESSION);
        assert_eq!(entry["classification"], "transfer");
        assert!(
            entry["reason"]
                .as_str()
                .unwrap()
                .starts_with("grant g1 drew 0.5 SOL | spend ledger saved without its lock"),
            "{entry}"
        );
        grants::save(&w.dir(), &Grants::default()).unwrap();
        let payload = json!({"session_id":SESSION,"cwd":w.project.path()}).to_string();
        let summary = report::session_end(&w.dir(), payload.as_bytes(), now()).unwrap();
        assert_eq!(summary.grants_used.len(), 1, "{summary:?}");
        assert_eq!(summary.grants_used[0].id, "g1");
        assert_eq!(summary.grants_used[0].sol, 0.5);
    }
}
