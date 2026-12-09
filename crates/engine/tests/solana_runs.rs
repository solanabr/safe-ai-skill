//! Solana work that does more than its own words show: a surfpool runbook signs on the cluster its
//! manifest names. Verdicts are given for Relaxed, Medium and High: `-` no opinion, `?` ask, `D`
//! deny.
//!
//! Commands are only ever fed to the hook as strings; no cluster is contacted.

mod common;

use common::{decision_label, BashWorld, Invocation, Tier, TEST_HOOKS};

const TIERS: [Tier; 3] = [Tier::Relaxed, Tier::Medium, Tier::High];

/// The verdicts of the two Bash hooks at Relaxed, Medium and High.
fn codes(w: &BashWorld, command: &str) -> String {
    TIERS
        .iter()
        .map(|&tier| match w.verdict(tier, command).as_str() {
            "" => '-',
            "ask" => '?',
            "deny" => 'D',
            "allow" => 'A',
            _ => 'X',
        })
        .collect()
}

/// Fails with every command whose verdicts are not `want`.
fn expect_codes(w: &BashWorld, want: &str, commands: &[&str]) {
    let wrong: Vec<String> = commands
        .iter()
        .filter_map(|command| {
            let got = codes(w, command);
            (got != want).then(|| format!("want {want}, got {got}: {command}"))
        })
        .collect();
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// The stricter verdict of the two Bash hooks with the Solana switch off, at Relaxed.
fn switch_off(w: &BashWorld, command: &str) -> String {
    let input = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "cwd": w.proj.path(),
        "tool_name": "Bash",
        "tool_input": { "command": command },
    });
    let data = w.home.join("data-off");
    std::fs::create_dir_all(&data).unwrap();
    let labels: Vec<String> = ["gate-bash", "gate-bash-secrets"]
        .iter()
        .map(|sub| {
            decision_label(
                &Invocation::new(&[sub])
                    .plugin_data(&data)
                    .home(w.home.path())
                    .tier(Tier::Relaxed)
                    .solana(false)
                    .stdin(input.to_string())
                    .run(),
            )
        })
        .collect();
    ["deny", "ask", "allow"]
        .into_iter()
        .find(|d| labels.iter().any(|got| got == d))
        .unwrap_or_default()
        .to_string()
}

fn write(w: &BashWorld, path: &str, text: &str) {
    let path = w.proj.join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

const MANIFEST: &str = "---\nname: demo\nid: demo\nrunbooks:\n  - name: deployment\n    \
    location: runbooks/deployment\nenvironments:\n  localnet:\n    network_id: localnet\n    \
    rpc_api_url: http://127.0.0.1:8899\n    payer_keypair_json: ~/.config/solana/id.json\n  \
    devnet:\n    network_id: devnet\n    rpc_api_url: https://api.devnet.solana.com\n  \
    mainnet:\n    network_id: mainnet\n    rpc_api_url: https://api.mainnet-beta.solana.com\n  \
    hidden:\n    network_id: devnet\n    rpc_api_url: https://rpc.example.com\n  \
    named:\n    network_id: mainnet-beta\n  bare:\n    payer_keypair_json: k.json\n";

/// A project with a runbook manifest, one elsewhere whose `devnet` is mainnet, and one below it on
/// devnet alone.
fn surfpool_world(tag: &str) -> BashWorld {
    let w = BashWorld::new(tag);
    write(&w, "txtx.yml", MANIFEST);
    write(
        &w,
        "runbooks/deployment/main.tx",
        "action \"x\" \"svm::deploy_program\" {}\n",
    );
    write(
        &w,
        "ops/txtx.yml",
        "environments:\n  devnet:\n    network_id: devnet\n    \
         rpc_api_url: https://api.mainnet.solana.com\n",
    );
    write(
        &w,
        "sub/txtx.yml",
        "environments:\n  devnet:\n    network_id: devnet\n    \
         rpc_api_url: https://api.devnet.solana.com\n",
    );
    write(&w, "broken.yml", "environments: [\n");
    w
}

#[test]
fn a_runbook_on_a_test_cluster_and_surfnet_itself_have_no_opinion() {
    let w = surfpool_world("surfpool-test");
    expect_codes(
        &w,
        "---",
        &[
            "surfpool run deployment --env devnet",
            "surfpool run deployment --env localnet -u",
            "surfpool run deployment --env=devnet --unsupervised",
            "surfpool run -u deployment --env devnet --output-json",
            "surfpool run deployment -m ./txtx.yml --env devnet",
            "surfpool run deployment --manifest-file-path=txtx.yml --env devnet",
            "cd sub && surfpool run deployment --env devnet",
            "surfpool run --help",
            "surfpool start",
            "surfpool start --network devnet --no-tui",
            "surfpool start --rpc-url https://api.mainnet.solana.com",
            "surfpool ls",
            "surfpool --version",
        ],
    );
}

#[test]
fn a_runbook_on_mainnet_or_a_cluster_nobody_can_name_asks_and_high_denies() {
    let w = surfpool_world("surfpool-main");
    expect_codes(
        &w,
        "??D",
        &[
            "surfpool run deployment --env mainnet --unsupervised",
            "surfpool run deployment --env named -u",
            // No environment, one the manifest lacks, or one that names no cluster.
            "surfpool run deployment -u",
            "surfpool run deployment --env staging -u",
            "surfpool run deployment --env hidden -u",
            "surfpool run deployment --env bare -u",
            // Another manifest, one that is not there, and one that is no YAML.
            "surfpool run deployment -m ops/txtx.yml --env devnet",
            "surfpool run deployment -mops/txtx.yml --env devnet",
            "surfpool run deployment --manifest-file-path ops/txtx.yml --env devnet",
            "surfpool run deployment -m missing.yml --env devnet",
            "surfpool run deployment -m broken.yml --env devnet",
            "cd ops && surfpool run deployment --env devnet",
            "cd \"$D\" && surfpool run deployment --env devnet",
            // What the line does not spell out.
            "surfpool run deployment --env $ENV",
            "surfpool run deployment -m \"$M\" --env devnet",
            "surfpool run deployment --env devnet $ARGS",
            "surfpool $VERB deployment --env devnet",
            "surfpool run deployment --env devnet --input inputs.json",
            "bash -c 'surfpool run deployment --env mainnet -u'",
            "true && surfpool run deployment --env mainnet -u",
        ],
    );
}

#[test]
fn a_runbook_is_judged_only_with_the_solana_rules_on() {
    let w = surfpool_world("surfpool-off");
    let command = "surfpool run deployment --env mainnet -u";
    assert_eq!(switch_off(&w, command), "", "switch off: {command}");
    if TEST_HOOKS {
        assert_eq!(w.verdict(Tier::Off, command), "", "Off: {command}");
    }
}
