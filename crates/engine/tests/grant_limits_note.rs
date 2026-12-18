//! A grant requested without `--max-tx` and `--budget` covers nothing, and a deploy grant made so
//! covers no deploy. `allow` still records the request, and says so with an example sized for a
//! deploy; the summary the user confirms says so too.

mod common;

use std::path::Path;

use common::{Invocation, Run, TempDir, Tier};
use safe_ai_skill::context::{Context, Network};
use safe_ai_skill::datadir::DataDir;
use safe_ai_skill::gate::Scope;
use safe_ai_skill::gates::bash;
use safe_ai_skill::grants::{self, Grant, GrantRequest, Grants};
use safe_ai_skill::io::Decision;
use safe_ai_skill::policy::Policy;
use safe_ai_skill::relax;

const NO_DEPLOY: &str =
    "it covers no deploy: a deploy grant needs --max-tx and --budget sized for the deploy";

fn allow(data: &Path, home: &Path, args: &[&str]) -> Run {
    let args: Vec<&str> = ["allow"].iter().chain(args).copied().collect();
    Invocation::new(&args)
        .plugin_data(data)
        .home(home)
        .cwd(home)
        .run()
}

#[test]
fn a_grant_without_limits_is_requested_with_a_note_and_an_example() {
    let data = TempDir::new("limits-note-data");
    let home = TempDir::new("limits-note-home");
    let example =
        "For example: safe-ai-skill allow --scope deploy --for 30m --max-tx 5 --budget 10";
    for args in [
        &["--scope", "deploy", "--for", "30m"][..],
        &["--scope", "deploy", "--for", "30m", "--max-tx", "5"],
        &["--scope", "deploy", "--for", "30m", "--budget", "10"],
    ] {
        let run = allow(data.path(), home.path(), args);
        assert_eq!(run.code, Some(0), "{args:?}: {}", run.stderr);
        let v = run.json();
        assert_eq!(v["status"], "pending", "{args:?}: {v}");
        let summary = v["summary"].as_str().unwrap();
        assert!(summary.ends_with(&format!("; {NO_DEPLOY}")), "{summary}");
        let note = v["note"].as_str().unwrap();
        assert!(note.starts_with("This grant covers no deploy: "), "{note}");
        assert!(
            note.contains("a 500 KB program counts about 3.5 SOL"),
            "{note}"
        );
        assert!(note.ends_with(example), "{note}");
        assert!(
            run.stderr.contains(&format!("Note: {note}\n")),
            "{}",
            run.stderr
        );
    }
    let transfer = allow(
        data.path(),
        home.path(),
        &["--scope", "transfer", "--for", "2h"],
    );
    let v = transfer.json();
    assert_eq!(v["status"], "pending", "{v}");
    let note = v["note"].as_str().unwrap();
    assert!(
        note.starts_with("This grant covers no transfer: ")
            && note.ends_with(
                "For example: safe-ai-skill allow --scope transfer --for 2h --max-tx 1 --budget 5"
            ),
        "{note}"
    );
    // Sized: no note.
    for args in [
        &[
            "--scope", "deploy", "--for", "30m", "--max-tx", "5", "--budget", "10",
        ][..],
        &[
            "--scope", "transfer", "--for", "30m", "--max-tx", "1", "--budget", "5",
        ],
    ] {
        let run = allow(data.path(), home.path(), args);
        let v = run.json();
        assert_eq!(v["status"], "pending", "{args:?}: {v}");
        assert!(v.get("note").is_none(), "{args:?}: {v}");
        assert!(!v["summary"].as_str().unwrap().contains("covers no"), "{v}");
        assert!(!run.stderr.contains("Note:"), "{}", run.stderr);
    }
}

/// The final label for `command` and the ask's reason, with a deploy grant of `limits` (per deploy,
/// in all), or none.
fn verdict(proj: &Path, command: &str, tier: Tier, limits: Option<(f64, f64)>) -> (String, String) {
    let data = TempDir::new("limits-note-grant");
    let dir = DataDir {
        path: data.path().to_path_buf(),
        trusted: true,
    };
    if let Some((max_tx_sol, budget_sol)) = limits {
        let grant = Grant {
            id: "deploy-0".to_string(),
            scope: Scope::Deploy,
            programs: Vec::new(),
            to: Vec::new(),
            max_tx_sol,
            budget_sol,
            spent_sol: 0.0,
            expires_at: u64::MAX,
            danger: false,
        };
        let grants = vec![grant];
        grants::save(&dir, &Grants { grants }).unwrap();
    }
    let ctx = Context {
        network: Network::Mainnet,
        anchor_network: Network::Mainnet,
        plugin_data: data.path().to_path_buf(),
        project_dir: proj.to_path_buf(),
    };
    let mut policy = Policy::default();
    policy.runtime.tier = tier;
    let (natural, meta) = bash::decide(command, &ctx, &policy);
    match relax::apply(natural, &meta, &policy, &dir) {
        Decision::Defer => (String::new(), String::new()),
        Decision::Ask { reason } => ("ask".to_string(), reason),
        other => (other.label().to_string(), String::new()),
    }
}

/// The number after `before` in `text`.
fn number_after(text: &str, before: &str) -> f64 {
    let rest = text
        .split(before)
        .nth(1)
        .unwrap_or_else(|| panic!("{text}"));
    let word = rest.split(' ').next().unwrap();
    word.parse()
        .unwrap_or_else(|_| panic!("{word:?} in {text}"))
}

#[test]
fn the_notes_example_covers_the_deploy_it_names() {
    let bare = GrantRequest::from_args("deploy", "30m", 0.0, 0.0, "", "", false).unwrap();
    let note = bare.limits_note().unwrap();
    let example = note.split("For example: ").nth(1).unwrap();
    let (max_tx, budget) = (
        number_after(example, "--max-tx "),
        number_after(example, "--budget "),
    );
    let about = number_after(&note, "a 500 KB program counts about ");

    let root = TempDir::new("limits-note-proj");
    let proj = root.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("x.so"), vec![0u8; 500_000]).unwrap();
    let command = "solana program deploy x.so -um";
    for tier in [Tier::Relaxed, Tier::Medium] {
        let (label, reason) = verdict(&proj, command, tier, None);
        assert_eq!(label, "ask", "{tier:?}");
        let counted = number_after(&reason, "a deploy grant counts it as ");
        assert_eq!((counted * 10.0).round() / 10.0, about, "{reason}");
        // Without limits the grant covers no deploy; with the example's it covers two.
        assert_eq!(verdict(&proj, command, tier, Some((0.0, 0.0))).0, "ask");
        assert!(counted <= max_tx && 2.0 * counted <= budget, "{note}");
        let (label, _) = verdict(&proj, command, tier, Some((max_tx, budget)));
        assert_eq!(label, "allow", "{tier:?}");
    }
}
