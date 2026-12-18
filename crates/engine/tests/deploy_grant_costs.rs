//! What a deploy grant counts of a deploy (issue #89): the most the deploy can take from the wallet, the
//! rent it leaves locked at the highest rate (6,960 lamports a byte) and its fees, against the grant's
//! per-call cap and budget. A size the gate cannot read counts as the largest account the runtime allows
//! (10 MiB, about 73 SOL); a deploy with no bound (`anchor migrate`, an `anchor deploy` after a build) is
//! a hard guard. Test clusters keep no opinion below High.
//!
//! Library rows drive `gates::bash::decide` then `relax::apply`, on mainnet, at Relaxed and Medium.

mod common;

use std::path::{Path, PathBuf};

use common::{TempDir, Tier};
use safe_ai_skill::context::{Context, Network};
use safe_ai_skill::datadir::DataDir;
use safe_ai_skill::gate::Scope;
use safe_ai_skill::gates::bash;
use safe_ai_skill::grants::{self, Grant, Grants};
use safe_ai_skill::io::Decision;
use safe_ai_skill::policy::Policy;
use safe_ai_skill::relax;

const P: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

fn trusted(path: &Path) -> DataDir {
    DataDir {
        path: path.to_path_buf(),
        trusted: true,
    }
}

fn deploy_grant(data: &Path, max_tx: f64, budget: f64) {
    let grants = vec![Grant {
        id: "deploy-0".to_string(),
        scope: Scope::Deploy,
        programs: Vec::new(),
        to: Vec::new(),
        max_tx_sol: max_tx,
        budget_sol: budget,
        spent_sol: 0.0,
        expires_at: u64::MAX,
        danger: false,
    }];
    grants::save(&trusted(data), &Grants { grants }).unwrap();
}

fn write(path: &Path, len: usize) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, vec![0u8; len]).unwrap();
}

/// A project with built programs: `p.so` (100 KiB) and `big.so` (200 KiB) at its root, and an Anchor
/// workspace whose `target/deploy` holds `a.so` (50 KiB, with a 10 KiB IDL).
fn project(root: &Path) -> PathBuf {
    let proj = root.join("proj");
    write(&proj.join("p.so"), 100 * 1024);
    write(&proj.join("big.so"), 200 * 1024);
    std::fs::write(
        proj.join("Anchor.toml"),
        "[provider]\ncluster = \"mainnet\"\nwallet = \"~/.config/solana/id.json\"\n",
    )
    .unwrap();
    write(&proj.join("target/deploy/a.so"), 50 * 1024);
    write(&proj.join("target/idl/a.json"), 10 * 1024);
    // A verifiable build of the same program, larger.
    write(&proj.join("target/verifiable/a.so"), 200 * 1024);
    proj
}

/// The final label for `command` with a deploy grant of `max_tx` per call and `budget` in all, at `tier`.
fn label(proj: &Path, data: &Path, command: &str, tier: Tier) -> &'static str {
    let ctx = Context {
        network: Network::Mainnet,
        anchor_network: Network::Mainnet,
        plugin_data: data.to_path_buf(),
        project_dir: proj.to_path_buf(),
    };
    let mut policy = Policy::default();
    policy.runtime.tier = tier;
    let (natural, meta) = bash::decide(command, &ctx, &policy);
    match relax::apply(natural, &meta, &policy, &trusted(data)) {
        Decision::Defer => "",
        other => other.label(),
    }
}

/// `[Relaxed, Medium]` under a fresh grant of `max_tx` per call and `budget` in all.
fn under_grant(proj: &Path, command: &str, max_tx: f64, budget: f64) -> [&'static str; 2] {
    [Tier::Relaxed, Tier::Medium].map(|tier| {
        let data = TempDir::new("deploy-cost-data");
        deploy_grant(data.path(), max_tx, budget);
        label(proj, data.path(), command, tier)
    })
}

/// The SOL the gate counts for `command`, and whether no grant covers it.
fn counted(proj: &Path, command: &str) -> (Option<f64>, bool) {
    let data = TempDir::new("deploy-cost-meta");
    let ctx = Context {
        network: Network::Mainnet,
        anchor_network: Network::Mainnet,
        plugin_data: data.path().to_path_buf(),
        project_dir: proj.to_path_buf(),
    };
    let mut policy = Policy::default();
    policy.runtime.tier = Tier::Relaxed;
    let (_, meta) = bash::decide(command, &ctx, &policy);
    assert_eq!(meta.scope, Scope::Deploy, "{command}");
    (meta.amount_sol, meta.hard_guard)
}

#[test]
fn a_deploy_within_the_grant_is_covered_and_one_over_it_asks() {
    let root = TempDir::new("deploy-cost-caps");
    let proj = project(root.path());
    let covered = [
        "solana program deploy p.so -um".to_string(),
        "solana program deploy ./p.so --url mainnet-beta --with-compute-unit-price 1000"
            .to_string(),
        "solana program write-buffer p.so -um".to_string(),
        format!("solana program extend {P} 10240 -um"),
        format!("solana program upgrade {P} {P} -um"),
        "solana program-v4 deploy p.so -um".to_string(),
        "anchor deploy --provider.cluster mainnet".to_string(),
        "anchor program deploy -p a --provider.cluster mainnet".to_string(),
        format!("anchor upgrade target/deploy/a.so --program-id {P} --provider.cluster mainnet"),
        format!("anchor idl init -f target/idl/a.json {P} --provider.cluster mainnet"),
        format!("anchor idl set-buffer {P} --buffer {P} --provider.cluster mainnet"),
    ];
    for command in &covered {
        assert_eq!(
            under_grant(&proj, command, 1.0, 5.0),
            ["allow", "allow"],
            "{command}"
        );
    }
    let over = [
        // 200 KiB: about 1.4 SOL of rent.
        "solana program deploy big.so -um".to_string(),
        // Room for a million bytes is rent for a million bytes.
        "solana program deploy p.so -um --max-len 1000000".to_string(),
        format!("solana program extend {P} 1000000 -um"),
        // The verifiable build is the one it deploys: 200 KiB.
        "anchor program deploy --verifiable -p a --provider.cluster mainnet".to_string(),
        // Four attempts, each of which may leave a buffer.
        format!(
            "anchor upgrade target/deploy/a.so --program-id {P} --provider.cluster mainnet \
             --max-retries 3"
        ),
        // A file the gate cannot read counts as the largest program, and so does one the line
        // may rebuild first.
        "solana program deploy nope.so -um".to_string(),
        "cargo build-sbf && solana program deploy p.so -um".to_string(),
        "cp big.so p.so; solana program deploy p.so -um".to_string(),
        "cd sub && solana program deploy p.so -um".to_string(),
    ];
    for command in &over {
        assert_eq!(
            under_grant(&proj, command, 1.0, 5.0),
            ["ask", "ask"],
            "{command}"
        );
    }
    // The largest program is about 73 SOL: a grant that large covers what the gate cannot read.
    assert_eq!(
        under_grant(&proj, "solana program deploy nope.so -um", 74.0, 100.0),
        ["allow", "allow"]
    );
}

#[test]
fn what_has_no_bound_is_never_covered() {
    let root = TempDir::new("deploy-cost-unbounded");
    let proj = project(root.path());
    for command in [
        "anchor migrate --provider.cluster mainnet",
        "anchor build && anchor deploy --provider.cluster mainnet",
    ] {
        assert_eq!(
            under_grant(&proj, command, 1_000.0, 1_000_000.0),
            ["ask", "ask"],
            "{command}"
        );
        assert_eq!(counted(&proj, command), (None, true), "{command}");
    }
}

#[test]
fn the_budget_is_spent_by_what_each_deploy_counts() {
    let root = TempDir::new("deploy-cost-budget");
    let proj = project(root.path());
    let data = TempDir::new("deploy-cost-budget-data");
    // 1 SOL in all: one deploy of about 0.72 SOL fits, a second no longer does.
    deploy_grant(data.path(), 1.0, 1.0);
    let command = "solana program deploy p.so -um";
    assert_eq!(label(&proj, data.path(), command, Tier::Relaxed), "allow");
    assert_eq!(label(&proj, data.path(), command, Tier::Relaxed), "ask");
    // A grant confirmed with no SOL covers no deploy.
    assert_eq!(under_grant(&proj, command, 0.0, 0.0), ["ask", "ask"]);
}

#[test]
fn the_count_adds_up_and_the_ask_says_it() {
    let root = TempDir::new("deploy-cost-count");
    let proj = project(root.path());
    // 100 KiB at 6,960 lamports a byte with the account headers, two accounts' 128 bytes, and 116
    // transactions of 10,000 lamports.
    let len = 100 * 1024_u64;
    let lamports = (128 + 45 + len + 128 + 36) * 6_960 + (len.div_ceil(900) + 2) * 10_000;
    let (sol, hard) = counted(&proj, "solana program deploy p.so -um");
    assert!(!hard);
    let sol = sol.unwrap();
    assert!((sol - lamports as f64 / 1e9).abs() < 1e-9, "{sol}");
    let data = TempDir::new("deploy-cost-reason");
    let ctx = Context {
        network: Network::Mainnet,
        anchor_network: Network::Mainnet,
        plugin_data: data.path().to_path_buf(),
        project_dir: proj.clone(),
    };
    let mut policy = Policy::default();
    policy.runtime.tier = Tier::Relaxed;
    let (d, _) = bash::decide("solana program deploy p.so -um", &ctx, &policy);
    let reason = d.reason();
    assert!(
        reason.starts_with("MAINNET DEPLOY; a deploy grant counts it as 0.7")
            && reason.ends_with(" — approve to proceed"),
        "{reason}"
    );
}

#[test]
fn test_cluster_deploys_and_high_keep_their_verdicts() {
    let root = TempDir::new("deploy-cost-tiers");
    let proj = project(root.path());
    // Everyday deploys to a test cluster: no opinion at Relaxed and Medium, whatever their size or file.
    let quiet = [
        "solana program deploy p.so -ud",
        "solana program deploy big.so --url devnet --max-len 1000000",
        "solana program deploy nope.so -ul",
        "anchor deploy --provider.cluster devnet",
        "anchor build && anchor deploy --provider.cluster localnet",
        "anchor migrate --provider.cluster devnet",
    ];
    for command in quiet {
        assert_eq!(under_grant(&proj, command, 0.0, 0.0), ["", ""], "{command}");
    }
    // High allows nothing, a grant or not.
    let data = TempDir::new("deploy-cost-high");
    deploy_grant(data.path(), 1_000.0, 1_000.0);
    assert_eq!(
        label(
            &proj,
            data.path(),
            "solana program deploy p.so -um",
            Tier::High
        ),
        "deny"
    );
}

/// Through the binary (`test-hooks`, whose test process table the escape reads): a headless run's
/// `CONFIRM_MAINNET` lets a mainnet deploy through uncapped, as before. What a deploy grant counts of
/// it is no SOL the escape debits against the spend caps (1 SOL a transaction by default), so a deploy
/// counted above them still passes, and the spend ledger stays at 0.
#[cfg(all(unix, feature = "test-hooks"))]
#[test]
fn the_mainnet_escape_lets_a_counted_deploy_through_uncapped() {
    use common::{decision_label, Invocation};
    let root = TempDir::new("deploy-cost-escape");
    let proj = project(root.path());
    std::fs::create_dir_all(proj.join(".git")).unwrap();
    let home = TempDir::new("deploy-cost-escape-home");
    let tools = TempDir::new("deploy-cost-escape-path");
    // About 1.43 SOL counted, above the caps, and about 0.72 SOL, within them.
    for command in [
        "solana program deploy big.so -um",
        "solana program deploy p.so -um",
    ] {
        let payload = serde_json::json!({"hook_event_name": "PreToolUse",
                                         "session_id": "deploy-cost", "cwd": proj,
                                         "tool_name": "Bash",
                                         "tool_input": {"command": command}});
        for (tier, escape, want) in [
            (Tier::Relaxed, true, ""),
            (Tier::Medium, true, ""),
            (Tier::Medium, false, "deny"),
            (Tier::High, true, "deny"),
        ] {
            let data = TempDir::new("deploy-cost-escape-data");
            let mut run = Invocation::new(&["gate-bash"])
                .plugin_data(data.path())
                .home(home.path())
                .cwd(&proj)
                .env("PATH", tools.path().to_str().unwrap())
                .env("SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF", "1")
                .tier(tier)
                .headless(true);
            if escape {
                run = run.env("CONFIRM_MAINNET", "1");
            }
            let run = run.stdin(payload.to_string()).run();
            let case = format!("{command} at {tier:?}, escape {escape}");
            assert_eq!(decision_label(&run), want, "{case}: {}", run.stdout);
            let spent = safe_ai_skill::spend::SpendLedger::load(data.path()).total_sol;
            assert_eq!(spent, 0.0, "{case}: the escape debited the deploy's count");
        }
    }
}
