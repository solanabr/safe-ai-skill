//! Fixture tests for the writes to `~/.ssh` (`gates::sshdir`), shell and REPL history reads
//! (`gates::history`, and the read gate for Read and Grep), the publish gate
//! (`gates::publish`), catastrophic deletes (`gates::wipe`) and container volume cleanup
//! (`gates::volumes`).
//!
//! Each row of `fixtures/fc/w9-*.jsonl` gives the verdict at Off, Relaxed, Medium and High
//! (`want`, in that order: `D` deny, `A` ask, `-` no opinion), and every tier is checked again
//! headless, where an ask must become a deny. A Bash row is judged by the five gates together,
//! a file-tool row by `sshdir::decide_file`, a Read or Grep row by the read gate. `{HOME}` is the
//! test's `$HOME` and `{ROOT}` a fresh project (a git repository with a `package.json`); a row
//! runs in `{ROOT}`, or in the subdirectory its `cwd` names.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use safe_ai_skill::gate::Verdict;
use safe_ai_skill::gates::shellcmd::{self, strictest};
use safe_ai_skill::gates::{history, publish, read, sshdir, volumes, wipe};
use safe_ai_skill::headless;
use safe_ai_skill::io::Decision;
use safe_ai_skill::policy::tier::Tier;
use safe_ai_skill::policy::Policy;
use serde_json::Value;

const FIXTURES: &[(&str, &str)] = &[
    ("w9-ssh", include_str!("fixtures/fc/w9-ssh.jsonl")),
    ("w9-history", include_str!("fixtures/fc/w9-history.jsonl")),
    ("w9-publish", include_str!("fixtures/fc/w9-publish.jsonl")),
    ("w9-wipe", include_str!("fixtures/fc/w9-wipe.jsonl")),
    ("w9-volumes", include_str!("fixtures/fc/w9-volumes.jsonl")),
];

/// Other writers' fixtures: no Bash case they want silent may fire one of these gates.
const OTHERS: &[&str] = &[
    include_str!("fixtures/gap/w1-tamper.jsonl"),
    include_str!("fixtures/gap/w2-exfil.jsonl"),
    include_str!("fixtures/gap/w3-envdump.jsonl"),
    include_str!("fixtures/gap/w4-fetchexec.jsonl"),
    include_str!("fixtures/gap/w5-onchain.jsonl"),
    include_str!("fixtures/gap/w6-mcp-encoded.jsonl"),
    include_str!("fixtures/fc/w8-git.jsonl"),
    include_str!("fixtures/fc/w4b-fetchexec.jsonl"),
    include_str!("fixtures/fc/w5b-onchain.jsonl"),
    include_str!("fixtures/fc/w10-tamper2.jsonl"),
];

const TIERS: [Tier; 4] = [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High];

/// The project a row runs in, removed when dropped.
struct Project {
    root: PathBuf,
}

impl Project {
    fn new() -> Project {
        static N: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "w9-gates-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let root = {
            std::fs::create_dir_all(&root).unwrap();
            std::fs::canonicalize(&root).unwrap()
        };
        for dir in [".git", "sub", "build", "vendor/lib/.git", "packages/core"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        let package = serde_json::json!({
            "name": "w9",
            "version": "1.0.0",
            "scripts": {
                "build": "tsc -p .",
                "test": "vitest run",
                "release": "npm run build && npm publish",
                "ship": "npm run release",
                "deploy": "vercel --prod",
                "postversion": "git push --follow-tags && npm publish"
            }
        });
        std::fs::write(root.join("package.json"), package.to_string()).unwrap();
        Project { root }
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn home() -> String {
    std::env::var("HOME").unwrap_or_default()
}

fn substitute(value: &Value, root: &Path) -> Value {
    match value {
        Value::String(s) => Value::String(
            s.replace("{HOME}", &home())
                .replace("{ROOT}", &root.to_string_lossy()),
        ),
        Value::Array(a) => Value::Array(a.iter().map(|v| substitute(v, root)).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, v)| (k.clone(), substitute(v, root)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn rows(text: &str) -> Vec<Value> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect()
}

fn policy_at(tier: Tier) -> Policy {
    let mut policy = Policy::default();
    policy.runtime.tier = tier;
    policy
}

fn to_decision(verdict: Option<Verdict>) -> Decision {
    match verdict {
        Some(Verdict::Deny(reason)) => Decision::Deny { reason },
        Some(Verdict::Ask(reason)) => Decision::Ask { reason },
        _ => Decision::Defer,
    }
}

fn label(decision: &Decision) -> &'static str {
    match decision {
        Decision::Deny { .. } => "D",
        Decision::Ask { .. } => "A",
        _ => "-",
    }
}

/// The five gates on one Bash command and on the shell code it hands a shell
/// (`shellcmd::recovered_scripts`, as the `shellcmd` list judges it), strictest wins.
fn bash(command: &str, cwd: &Path, root: &Path, tier: Tier) -> Option<Verdict> {
    let policy = policy_at(tier);
    let mut texts = vec![command.to_string()];
    texts.extend(shellcmd::recovered_scripts(command).unwrap_or_default());
    strictest(texts.iter().flat_map(|text| {
        [
            sshdir::decide_bash(text, cwd, &policy, tier),
            history::decide_bash(text, cwd, &policy, tier),
            publish::decide(text, cwd, &policy, tier),
            wipe::decide_in(text, cwd, Some(root), tier),
            volumes::decide(text, cwd, &policy, tier),
        ]
    }))
}

/// The decision on one row at `tier`.
fn decide(row: &Value, project: &Project, tier: Tier) -> Decision {
    let tool = row["tool"].as_str().unwrap();
    let input = substitute(&row["tool_input"], &project.root);
    let cwd = match row["cwd"].as_str() {
        Some(sub) => project.root.join(sub),
        None => project.root.clone(),
    };
    let policy = policy_at(tier);
    match tool {
        "Bash" => {
            let command = input["command"].as_str().unwrap();
            to_decision(bash(command, &cwd, &project.root, tier))
        }
        "Read" | "Grep" => match read::decide_tool(tool, Some(&input), &cwd, &policy) {
            read::ReadVerdict::Decide(d) => d,
            read::ReadVerdict::Rewrite(_) => Decision::Defer,
        },
        _ => to_decision(sshdir::decide_file(Some(&input), &cwd, &policy, tier)),
    }
}

#[test]
fn every_row_holds_at_every_tier_and_headless() {
    let project = Project::new();
    let mut failures = Vec::new();
    let mut checked = 0usize;
    for (name, text) in FIXTURES {
        for row in rows(text) {
            let id = row["id"].as_str().unwrap();
            let want: Vec<&str> = row["want"]
                .as_array()
                .unwrap()
                .iter()
                .map(|w| w.as_str().unwrap())
                .collect();
            for (tier, want) in TIERS.iter().zip(&want) {
                let got = decide(&row, &project, *tier);
                if label(&got) != *want {
                    failures.push(format!(
                        "{name} {id} {}: want {want}, got {got:?}",
                        tier.label()
                    ));
                }
                let headless_want = if *want == "-" { "-" } else { "D" };
                let headless_got = headless::apply(got, true);
                if label(&headless_got) != headless_want {
                    failures.push(format!(
                        "{name} {id} {} headless: want {headless_want}, got {headless_got:?}",
                        tier.label()
                    ));
                }
                checked += 1;
            }
        }
    }
    assert!(checked > 1000, "only {checked} verdicts checked");
    assert!(
        failures.is_empty(),
        "{} of {checked} verdicts wrong:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn reasons_are_one_sentence_ending_in_a_remedy() {
    let project = Project::new();
    for (_, text) in FIXTURES {
        for row in rows(text) {
            for tier in TIERS {
                if let Decision::Ask { reason } | Decision::Deny { reason } =
                    decide(&row, &project, tier)
                {
                    if row["tool"] == "Read" || row["tool"] == "Grep" {
                        continue;
                    }
                    assert!(reason.ends_with('.'), "{}: {reason}", row["id"]);
                    assert_eq!(reason.matches(". ").count(), 0, "{}: {reason}", row["id"]);
                    assert!(reason.starts_with("safe-ai-skill"), "{reason}");
                }
            }
        }
    }
}

#[test]
fn other_fixtures_wanting_none_stay_silent() {
    let project = Project::new();
    let mut fired = Vec::new();
    for text in OTHERS {
        for row in rows(text) {
            if row["tool"] != "Bash" || row["want"] != "-" {
                continue;
            }
            let command = row["tool_input"]["command"].as_str().unwrap_or("");
            let tier = row["tier"]
                .as_str()
                .and_then(Tier::parse)
                .unwrap_or(Tier::Relaxed);
            if let Some(v @ (Verdict::Ask(_) | Verdict::Deny(_))) =
                bash(command, &project.root, &project.root, tier)
            {
                fired.push(format!("{}: {v:?}", row["id"]));
            }
        }
    }
    assert!(fired.is_empty(), "{}", fired.join("\n"));
}
