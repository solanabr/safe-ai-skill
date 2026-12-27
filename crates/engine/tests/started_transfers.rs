//! A transfer that a script starts is judged by the spend ledger of the session, the one that counts
//! the transfers typed on a line.

mod common;

use common::{decision_label, Invocation, TempDir, Tier};
use safe_ai_skill::spend;

const TO: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
/// What the default policy lets a day spend (`daily_sol_max`).
const DAILY_SOL: f64 = 5.0;

struct World {
    home: TempDir,
    project: TempDir,
}

impl World {
    /// The stricter decision of the two Bash hooks on `command` at `tier`, with the state in `data`, and
    /// what they said.
    fn verdict(&self, data: &TempDir, tier: Tier, command: &str) -> (String, String) {
        let input = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "session_id": "started-transfers",
            "cwd": self.project.path(),
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let mut said = String::new();
        let mut labels = Vec::new();
        for hook in ["gate-bash", "gate-bash-secrets"] {
            let run = Invocation::new(&[hook])
                .plugin_data(data.path())
                .home(self.home.path())
                .cwd(self.project.path())
                .tier(tier)
                .stdin(input.to_string())
                .run();
            labels.push(decision_label(&run));
            said.push_str(&run.stdout);
        }
        let strictest = ["deny", "ask", "allow", ""]
            .into_iter()
            .find(|label| labels.iter().any(|got| got == label));
        (strictest.unwrap_or_default().to_string(), said)
    }
}

#[test]
fn a_transfer_a_script_starts_is_judged_by_the_ledger_of_the_typed_one() {
    let line = format!("solana transfer {TO} 0.5 --url devnet");
    let w = World {
        home: TempDir::new("started-home"),
        project: TempDir::new("started-project"),
    };
    std::fs::create_dir(w.project.join(".git")).unwrap();
    for (name, text) in [
        ("send.sh", format!("#!/bin/sh\n{line}\n")),
        ("send.py", format!("import os\nos.system('{line}')\n")),
        (
            "send.js",
            format!("require('child_process').execSync('{line}');\n"),
        ),
    ] {
        std::fs::write(w.project.join(name), text).unwrap();
    }
    let code = [
        "python3 send.py".to_string(),
        "node send.js".to_string(),
        format!("python3 -c \"import os; os.system('{line}')\""),
    ];
    // What a shell script sends is a finding from Medium.
    let script = ["sh send.sh".to_string()];

    let mut wrong = Vec::new();
    for tier in [Tier::Relaxed, Tier::Medium] {
        // Two sessions' data dirs: nothing spent today, and all but 0.1 SOL of the day's.
        let fresh = TempDir::new("started-fresh");
        let spent = TempDir::new("started-spent");
        spend::commit(spent.path(), DAILY_SOL - 0.1);
        let mut expect = |data: &TempDir, command: &str, want: &str, reason: &str| {
            let (got, said) = w.verdict(data, tier, command);
            if got != want || !said.contains(reason) {
                wrong.push(format!(
                    "{}: want {want:?} ({reason}), got {got:?}: {command}\n    {said}",
                    tier.label()
                ));
            }
        };
        let started = code.iter().chain(match tier {
            Tier::Relaxed => &script[..0],
            _ => &script[..],
        });
        for command in started {
            expect(&spent, command, "ask", "daily cap");
            expect(&fresh, command, "", "");
        }
        expect(&spent, &line, "ask", "daily cap");
        // Last, since an allowed one counts.
        expect(&fresh, &line, "allow", "");
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}
