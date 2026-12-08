//! `dotenvx` commands that print the values of the project's env file are raw reads of it: no
//! opinion at Off and Relaxed, denied at Medium and High, as `cat .env` is. The file holds
//! ciphertext, so the redact hook's value scrub cannot blank what they print.

mod common;

use common::{decision_label, Invocation, TempDir, Tier, TEST_HOOKS};
use serde_json::json;

fn tiers() -> Vec<Tier> {
    let mut all = vec![Tier::Relaxed, Tier::Medium, Tier::High];
    if TEST_HOOKS {
        all.insert(0, Tier::Off);
    }
    all
}

fn bash(dir: &TempDir, tier: Tier, command: &str) -> String {
    let (home, data, proj) = (dir.join("home"), dir.join("data"), dir.join("proj"));
    let payload = json!({"hook_event_name": "PreToolUse", "session_id": "dotenvx",
                         "cwd": proj, "tool_name": "Bash", "tool_input": {"command": command}});
    decision_label(
        &Invocation::new(&["gate-bash-secrets"])
            .plugin_data(&data)
            .home(&home)
            .cwd(&proj)
            .env("CLAUDE_PROJECT_DIR", proj.to_str().unwrap())
            .tier(tier)
            .stdin(payload.to_string())
            .run(),
    )
}

#[test]
fn dotenvx_printers_are_raw_reads_of_the_env_file() {
    let dir = TempDir::new("dotenvx");
    for d in ["home", "data", "proj/.git"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    std::fs::write(
        dir.join("proj/.env"),
        "DOTENV_PUBLIC_KEY=\"03a1b2\"\nAPI_KEY=\"encrypted:BDx1Yz9kQ2xv\"\n",
    )
    .unwrap();
    let mut wrong = Vec::new();
    for command in [
        "dotenvx get API_KEY",
        "dotenvx get",
        "dotenvx get API_KEY -f .env.local",
        "dotenvx get --format shell",
        "dotenvx decrypt --stdout",
        "dotenvx decrypt -f .env --stdout",
        "npx @dotenvx/dotenvx get API_KEY",
        "npx dotenvx decrypt --stdout",
        "dotenvx run -- printenv",
        "dotenvx run -f .env -- env",
    ] {
        for tier in tiers() {
            let want = if tier >= Tier::Medium { "deny" } else { "" };
            let got = bash(&dir, tier, command);
            if got != want {
                wrong.push(format!("{tier:?} want {want:?} got {got:?}: {command}"));
            }
        }
    }
    for command in ["dotenvx get --help", "dotenvx --version", "dotenvx encrypt"] {
        for tier in tiers() {
            let got = bash(&dir, tier, command);
            if got == "deny" {
                wrong.push(format!("{tier:?} denied: {command}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
