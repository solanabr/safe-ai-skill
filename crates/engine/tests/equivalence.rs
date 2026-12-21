//! Regression contracts for equivalent spellings in the two Bash hooks.
//! Commands and script bodies are only test data. Nothing here runs a script,
//! invokes a shell or contacts a cluster.

mod common;

use common::{Invocation, Run, TempDir, Tier, TEST_HOOKS};
use serde_json::json;
use std::{fs, path::Path};

/// A typed command, the equivalent inline starts and those same starts saved
/// in new project files. The empty PATH ensures no CLI can run.
fn forms(project: &Path, label: &str, line: &str) -> Vec<String> {
    let args = line
        .split_whitespace()
        .map(|a| format!("'{a}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let python = format!("import subprocess; subprocess.run([{args}])");
    let node = format!("require('child_process').execSync('{line}');");
    fs::write(project.join(format!("{label}.py")), &python).unwrap();
    fs::write(project.join(format!("{label}.js")), &node).unwrap();
    vec![
        line.to_owned(),
        format!("python3 -c \"{python}\""),
        format!("node -e \"{node}\""),
        format!("python3 {label}.py"),
        format!("node {label}.js"),
    ]
}

/// An error answer, exit signal or malformed JSON must never count as agreement.
fn decision(run: &Run, context: &str) -> &'static str {
    assert_eq!(run.code, Some(0), "{context}: {}", run.stderr);
    assert!(
        !run.stderr.contains("panicked"),
        "{context}: {}",
        run.stderr
    );
    if run.stdout.is_empty() {
        return "";
    }
    let value = run.json();
    let hook = &value["hookSpecificOutput"];
    assert_eq!(hook["hookEventName"], "PreToolUse", "{context}: {value}");
    let reason = hook["permissionDecisionReason"]
        .as_str()
        .unwrap_or_default();
    assert!(
        !reason.contains("the gate failed while inspecting")
            && !reason.contains("the gate did not finish"),
        "{context}: {value}"
    );
    match hook["permissionDecision"].as_str() {
        Some("allow") => "allow",
        Some("ask") if !reason.is_empty() => "ask",
        Some("deny") if !reason.is_empty() => "deny",
        _ => panic!("{context}: {value}"),
    }
}

fn verdict(project: &Path, tier: Tier, enabled: bool, line: &str) -> &'static str {
    let labels = ["gate-bash", "gate-bash-secrets"].map(|hook| {
        let dir = TempDir::new("equivalence-data");
        let (home, data, xdg, path) = (
            dir.join("home"),
            dir.join("data"),
            dir.join("xdg"),
            dir.join("empty-path"),
        );
        for d in [&home, &data, &xdg, &path] {
            fs::create_dir(d).unwrap();
        }
        // With no existing wallet a keygen would create a file, not replace one.
        fs::create_dir_all(home.join(".config/solana")).unwrap();
        fs::copy(
            project.join("keys/wallet.json"),
            home.join(".config/solana/id.json"),
        )
        .unwrap();
        let inv = Invocation::new(&[hook])
            .tier(tier)
            .cwd(project)
            .home(&home)
            .plugin_data(&data)
            .env("XDG_DATA_HOME", xdg.to_str().unwrap())
            .env("PATH", path.to_str().unwrap())
            .stdin(
                json!({
                    "hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": project,
                    "tool_input": {"command": line}
                })
                .to_string(),
            );
        let out = if enabled || !common::product_default() {
            inv.solana(enabled)
        } else {
            inv
        }
        .run();
        decision(
            &out,
            &format!("{hook}, {tier:?}, Solana on={enabled}, {line}"),
        )
    });
    ["deny", "ask", "allow"]
        .into_iter()
        .find(|v| labels.contains(v))
        .unwrap_or("")
}

#[test]
fn equivalent_actions_keep_their_verdict() {
    let project = TempDir::new("equivalence");
    fs::create_dir(project.join(".git")).unwrap();
    fs::create_dir(project.join("keys")).unwrap();
    // Fixed test bytes, with the matching public half required by the content reader.
    let seed = [7; 32];
    let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    let pair = serde_json::to_vec(&[seed, public.to_bytes()].concat()).unwrap();
    for relative in ["keys/wallet-keypair.json", "keys/wallet.json"] {
        fs::write(project.join(relative), &pair).unwrap();
    }
    fs::write(project.join("README.md"), "test project\n").unwrap();
    fs::write(
        project.join("bytes.json"),
        serde_json::to_vec(&(0..64).collect::<Vec<_>>()).unwrap(),
    )
    .unwrap();
    let path = project.path();
    let overwrite = forms(
        path,
        "replace",
        "solana-keygen new --force --no-bip39-passphrase",
    );
    let public = forms(path, "public", "solana-keygen pubkey");
    let balance = forms(path, "balance", "solana balance --url devnet");
    let mut ordinary = forms(path, "read", "cat README.md");
    ordinary.push("cat bytes.json".into());
    let pair = vec![
        "cat keys/wallet-keypair.json".into(),
        "cat keys/wallet.json".into(),
    ];
    // A deploy that asks when typed is deliberately denied when started by a
    // script. Compare its two direct spellings, without conflating those policies.
    let deploy = vec![
        "solana program deploy x.so --url mainnet-beta".into(),
        "solana program deploy --url mainnet-beta x.so".into(),
    ];
    let mut failures = Vec::new();
    for tier in [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High] {
        if tier == Tier::Off && !TEST_HOOKS {
            continue;
        }
        let protect = if tier == Tier::Off { "" } else { "deny" };
        for enabled in [false, true] {
            let mainnet = match (enabled, tier) {
                (false, _) | (_, Tier::Off) => "",
                (_, Tier::High) => "deny",
                _ => "ask",
            };
            let mut count = 0;
            for (action, lines, want) in [
                ("keypair by name or content", &pair, protect),
                ("ordinary read", &ordinary, ""),
                ("replace default wallet", &overwrite, protect),
                ("public key", &public, ""),
                ("read balance", &balance, ""),
                ("mainnet deploy", &deploy, mainnet),
            ] {
                let mut first = None;
                for line in lines {
                    let got = verdict(path, tier, enabled, line);
                    let reference = *first.get_or_insert(got);
                    if got != want || got != reference {
                        failures.push(format!(
                            "{action}, {tier:?}, Solana on={enabled}, {line}: got {got:?}, first {reference:?}, expected {want:?}"
                        ));
                    }
                    count += 1;
                }
            }
            eprintln!("equivalence: {tier:?}, Solana on={enabled}, {count} forms, two hooks each");
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}
