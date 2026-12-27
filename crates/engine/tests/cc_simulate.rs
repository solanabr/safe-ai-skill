//! The 1.1.0 live checks, run through `scripts/cc-simulate` (an offline model of Claude Code's
//! hook runtime, built from the Claude Code docs): the plugin's real hooks.json, the real shim
//! and the binary under test, in a throwaway HOME, `CLAUDE_CONFIG_DIR` and project.
//!
//! In a `test-hooks` build the throwaway data dir is trusted, so confirmed relaxations take
//! effect and the trust-dependent items run; otherwise they report UNPROVABLE. Set
//! `CCSIM_KIT_DIR` to a solana-ai-kit checkout to add the side-by-side kit rows.
//! A code is shown and taken only in a hook Claude Code runs. In a `test-hooks` build the hooks
//! are given the process table of one (the interactive case), and check S forces the "ancestry
//! unknown" case through the test-hooks switch. In a plain build the engine sees the simulator,
//! not Claude Code, run its hooks, or, in a sandbox that denies `ps`, cannot read the process
//! table: either way no code is shown or accepted.
//! Unix only (the shim is POSIX sh); needs python3 and git, skips without them.
#![cfg(unix)]

mod common;

use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn available(tool: &str) -> bool {
    Command::new(tool)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn run_script(script: &str, extra: &[String]) -> (bool, String) {
    let out = Command::new("python3")
        .arg("-I")
        .arg("-B")
        .arg(repo_root().join("scripts/cc-simulate").join(script))
        .args(extra)
        .output()
        .expect("run python3");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

#[test]
fn simulator_models_the_documented_hook_contract() {
    if !available("python3") || !available("git") {
        eprintln!("skip: python3 or git missing");
        return;
    }
    let (ok, text) = run_script("selftest.py", &[]);
    assert!(ok, "ccsim selftest failed:\n{text}");
}

#[test]
fn live_checks_pass_in_the_simulated_session() {
    if !available("python3") || !available("git") {
        eprintln!("skip: python3 or git missing");
        return;
    }
    // Claude Code's hook timeouts, ten times over: what is checked is what the hooks answer,
    // and a busy machine slows every hook alike (ccsim.TIMEOUT_SCALE; a test-hooks engine also
    // gets its own time limits lifted). The simulator's own test keeps them as they are.
    let mut args = vec![
        "--engine".to_string(),
        common::bin().to_string(),
        "--timeout-scale".to_string(),
        "10".to_string(),
    ];
    if common::TEST_HOOKS {
        args.push("--trusted".to_string());
    }
    if let Ok(kit) = std::env::var("CCSIM_KIT_DIR") {
        args.push("--kit".to_string());
        args.push(kit);
    }
    // Each check has sessions of its own, so all of the script's list run at the same time.
    let script = repo_root().join("scripts/cc-simulate/live_checks.py");
    let script = std::fs::read_to_string(script).expect("read live_checks.py");
    let checks = script.split_once("args.only or \"").expect("its list").1;
    let checks: Vec<&str> = checks
        .split('"')
        .next()
        .unwrap_or_default()
        .split(',')
        .collect();
    assert!(checks.len() > 10, "{checks:?}");
    let said = common::pooled(&checks, |check| {
        let mut args = args.clone();
        args.extend(["--only".to_string(), check.to_string()]);
        run_script("live_checks.py", &args)
    });
    for (check, (ok, text)) in checks.iter().zip(said) {
        assert!(ok, "check {check} failed in the simulator:\n{text}");
        let summary = text.lines().last().unwrap_or_default();
        println!("check {check}: {summary}");
        // The search check needs a ripgrep (Claude Code's own, or one on the `PATH`).
        if text.contains("no ripgrep") {
            eprintln!("skip: check {check}: ripgrep missing");
            continue;
        }
        assert!(
            summary.contains("PASS"),
            "check {check}: none passed: {summary}"
        );
    }
}
