//! Irreversible-action and unknown-network guards for `gate-bash` (#13; Class U denies off
//! positively identified localnet/devnet).
//!
//! Most tests drive `gates::bash::decide` in-process with a pinned network and assert on the
//! `Decision` value; no opinion is `Decision::Defer`. The end-to-end tests drive the built binary
//! with the network pinned by explicit flags (no `solana config get`); no opinion is empty stdout.

mod common;

use common::{decision_label, permission_decision, Invocation, Run, TempDir, Tier};
use safe_ai_skill::context::{Context, Network};
use safe_ai_skill::gate::{GateMeta, Scope};
use safe_ai_skill::gates::bash;
use safe_ai_skill::io::Decision;
use safe_ai_skill::policy::Policy;

/// A valid base58 destination pubkey.
const DEST: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
/// A valid base58 mint pubkey.
const MINT: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

/// Decide `command` in-process on `network` with the default policy (per-tx 1, hard 10,
/// daily 5) and an empty, isolated spend ledger.
fn decide(command: &str, network: Network) -> (Decision, GateMeta) {
    let data = TempDir::new("guards");
    let ctx = Context {
        network,
        anchor_network: network,
        plugin_data: data.path().to_path_buf(),
        project_dir: data.path().to_path_buf(),
    };
    bash::decide(command, &ctx, &Policy::default())
}

fn is_ask(d: &Decision) -> bool {
    matches!(d, Decision::Ask { .. })
}

fn is_deny(d: &Decision) -> bool {
    matches!(d, Decision::Deny { .. })
}

/// An ask, or the deny the default tier (Relaxed) gives a SOL transfer on mainnet or an
/// unidentified cluster.
fn stops(d: &Decision) -> bool {
    is_ask(d) || common::refused_sol(d)
}

/// Run the `gate-bash` binary on `command` in a sandbox.
fn run_gate_bash(command: &str) -> Run {
    let data = TempDir::new("guards-data");
    let home = TempDir::new("guards-home");
    let payload = serde_json::json!({
        "session_id": "it-guards",
        "cwd": home.path().to_str().unwrap(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command }
    })
    .to_string();
    Invocation::new(&["gate-bash"])
        .plugin_data(data.path())
        .home(home.path())
        .stdin(payload)
        .run()
}

/// The emitted decision label, or `None` for no opinion (empty stdout).
fn gate_bash(command: &str) -> Option<String> {
    let run = run_gate_bash(command);
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    if run.stdout.trim().is_empty() {
        return None;
    }
    let label = permission_decision(&run.json())
        .unwrap_or_else(|| panic!("no permissionDecision in {}", run.stdout));
    assert_ne!(label, "defer", "no opinion must be empty stdout");
    Some(label)
}

// ---------------------------------------------------------------------------------------
// Class U: a hard-guard ask on identified localnet/devnet/testnet, a deny on
// mainnet and unknown clusters (program and buffer closes included). Authority changes to a
// new key are Class C.
// ---------------------------------------------------------------------------------------

#[test]
fn devnet_deploy_final_asks_as_hard_guard() {
    let (d, meta) = decide(
        "solana program deploy --url devnet --final ./p.so",
        Network::Devnet,
    );
    assert!(is_ask(&d), "{d:?}");
    assert!(meta.hard_guard);
    assert_eq!(meta.scope, Scope::Deploy);
}

#[test]
fn attached_um_deploy_final_denies() {
    let (d, meta) = decide("solana program deploy -um --final ./p.so", Network::Devnet);
    assert!(is_deny(&d), "{d:?}");
    assert!(d.reason().contains("yourself"), "{d:?}");
    assert!(meta.hard_guard);
}

#[test]
fn mainnet_set_upgrade_authority_final_denies() {
    let (d, _) = decide(
        "solana program set-upgrade-authority PROG --final",
        Network::Mainnet,
    );
    assert!(is_deny(&d), "{d:?}");
}

#[test]
fn anchor_deploy_final_passthrough_on_mainnet_denies() {
    let (d, _) = decide(
        "anchor deploy --provider.cluster mainnet -- --final",
        Network::Devnet,
    );
    assert!(is_deny(&d), "{d:?}");
    let (d, _) = decide(
        "anchor program deploy --final --provider.cluster mainnet",
        Network::Devnet,
    );
    assert!(is_deny(&d), "{d:?}");
}

/// Class U rows whose loss costs nothing on a test cluster: tokens, token accounts and mints.
fn irreversible_token_rows() -> Vec<String> {
    vec![
        format!("spl-token authorize {MINT} mint --disable"),
        format!("spl-token authorize {MINT} freeze --disable"),
        format!("spl-token close {DEST}"),
        format!("spl-token close --address {DEST}"),
        format!("spl-token close-mint {MINT} --recipient {DEST}"),
        format!("spl-token burn {DEST} 1"),
        format!("spl-token burn {DEST} 10 --permissioned-burn-authority burn-authority.json"),
        format!("spl-token burn \"$ACCOUNT\" 1 --owner {DEST}"),
    ]
}

/// Class U rows that make a program immutable.
const IMMUTABLE_ROWS: [&str; 8] = [
    "solana program deploy --final ./p.so",
    "solana program write-buffer ./p.so --final",
    "solana program upgrade BUF PROG --final",
    "solana program set-upgrade-authority PROG --final",
    "solana program-v4 finalize --program-id PROG",
    "solana program-v4 deploy ./p.so --final",
    "anchor program deploy --final",
    "anchor deploy -- --final",
];

/// Every other Class U row: a close by address, an IDL and a vote account.
fn other_irreversible_rows() -> Vec<String> {
    vec![
        "solana program close PROG --bypass-warning".into(),
        "solana program close BUF".into(),
        "solana program close --buffers BUF".into(),
        "anchor program close BUF".into(),
        "anchor program close".into(),
        "anchor idl erase-authority --program-id PROG".into(),
        "anchor legacy-idl erase-authority --program-id PROG".into(),
        "anchor idl close PROG".into(),
        format!("solana close-vote-account VOTE {DEST}"),
    ]
}

/// Class C: authority changes to a new key, and `spl-token gc`, which closes empty accounts.
fn authority_rows() -> Vec<String> {
    vec![
        format!("solana program set-upgrade-authority PROG --new-upgrade-authority {DEST}"),
        format!(
            "solana program set-upgrade-authority PROG --new-upgrade-authority {DEST} \
             --skip-new-upgrade-authority-signer-check"
        ),
        format!("solana program set-buffer-authority BUF --new-buffer-authority {DEST}"),
        format!("anchor program set-upgrade-authority PROG --new-upgrade-authority {DEST}"),
        format!("anchor idl set-authority --program-id PROG --new-authority {DEST}"),
        format!("anchor idl set-buffer-authority BUF --new-authority {DEST}"),
        format!("solana stake-authorize {DEST} --new-stake-authority {MINT}"),
        format!("solana vote-authorize-voter {DEST} k.json {MINT}"),
        format!("solana authorize-nonce-account {DEST} {MINT}"),
        format!("solana create-nonce-account n.json 0.1 --nonce-authority {DEST}"),
        format!("spl-token authorize {MINT} mint {DEST}"),
        format!("spl-token authorize {MINT} withheld-withdraw {DEST}"),
        format!("spl-token authorize {MINT} transfer-hook-program-id {DEST}"),
        format!("spl-token approve {DEST} 1 {MINT}"),
        "spl-token gc".into(),
        "spl-token gc --close-empty-associated-accounts".into(),
    ]
}

/// What `command` gives on `network` at `tier`: no opinion where `free`, else a hard-guard ask,
/// which High makes a deny for an `irreversible` row. The cluster is named by the default, then by
/// the command's own flag.
fn assert_test_cluster_rule(
    command: &str,
    network: Network,
    tier: Tier,
    free: bool,
    irreversible: bool,
) {
    let flag = match network {
        Network::Localnet => "localhost",
        Network::Testnet => "testnet",
        _ => "devnet",
    };
    let flag = match command.starts_with("anchor") {
        true => format!("--provider.cluster {flag}"),
        false => format!("--url {flag}"),
    };
    // Before any `--`, after which the words belong to another program.
    let named = match command.split_once(" -- ") {
        Some((before, after)) => format!("{before} {flag} -- {after}"),
        None => format!("{command} {flag}"),
    };
    for (cmd, default) in [(command, network), (named.as_str(), Network::Mainnet)] {
        let (d, meta) = decide_with_meta(cmd, default, tier);
        if free {
            assert_eq!(d, Decision::Defer, "{cmd} on {default:?} at {tier:?}");
        } else if irreversible && tier == Tier::High {
            assert!(is_deny(&d), "{cmd} on {default:?} at {tier:?}: {d:?}");
            assert!(meta.hard_guard, "{cmd} on {default:?} at {tier:?}");
        } else {
            assert!(is_ask(&d), "{cmd} on {default:?} at {tier:?}: {d:?}");
            assert!(meta.hard_guard, "{cmd} on {default:?} at {tier:?}");
        }
    }
}

#[test]
fn irreversible_commands_on_a_test_cluster_follow_what_they_cost() {
    for tier in TIERS {
        let below_medium = tier <= Tier::Relaxed;
        for network in TEST_CLUSTERS {
            for cmd in irreversible_token_rows() {
                assert_test_cluster_rule(&cmd, network, tier, below_medium, true);
            }
            // A localnet ledger starts over; a devnet or testnet program id does not.
            for cmd in IMMUTABLE_ROWS {
                let free = below_medium && network == Network::Localnet;
                assert_test_cluster_rule(cmd, network, tier, free, true);
            }
            for cmd in other_irreversible_rows() {
                assert_test_cluster_rule(&cmd, network, tier, false, true);
            }
        }
    }
}

#[test]
fn authority_changes_on_a_test_cluster_have_no_opinion_below_medium() {
    for tier in TIERS {
        for cmd in authority_rows() {
            for network in TEST_CLUSTERS {
                assert_test_cluster_rule(&cmd, network, tier, tier <= Tier::Relaxed, false);
            }
        }
    }
}

#[test]
fn irreversible_and_authority_commands_elsewhere_keep_their_verdict_at_every_tier() {
    for tier in TIERS {
        for network in [Network::Mainnet, Network::Unknown] {
            let irreversible = irreversible_token_rows()
                .into_iter()
                .chain(IMMUTABLE_ROWS.map(String::from))
                .chain(other_irreversible_rows());
            for cmd in irreversible {
                let (d, meta) = decide_with_meta(&cmd, network, tier);
                assert!(is_deny(&d), "{cmd} on {network:?} at {tier:?}: {d:?}");
                assert!(meta.hard_guard, "{cmd} on {network:?}");
            }
            for cmd in authority_rows() {
                let (d, meta) = decide_with_meta(&cmd, network, tier);
                let want = if tier == Tier::High {
                    is_deny(&d)
                } else {
                    is_ask(&d)
                };
                assert!(want, "{cmd} on {network:?} at {tier:?}: {d:?}");
                assert!(meta.hard_guard, "{cmd} on {network:?}");
            }
        }
        // A cluster the words leave in doubt is an unresolved one.
        for cmd in [
            format!("spl-token burn {DEST} 1 --mystery -ud"),
            "spl-token -ud burn $(cat account) 1".into(),
            format!("spl-token authorize {MINT} mint --disable --mystery -ud"),
        ] {
            let d = decide_at(&cmd, Network::Devnet, tier);
            assert!(is_deny(&d), "{cmd} at {tier:?}: {d:?}");
        }
        // A word before the subcommand may be another flag's value: not surely that row, so not
        // made again for free, and irreversible all the same at High.
        let cmd = format!("spl-token --mystery burn {DEST} 1 -ud");
        let d = decide_at(&cmd, Network::Devnet, tier);
        let want = if tier == Tier::High {
            is_deny(&d)
        } else {
            is_ask(&d)
        };
        assert!(want, "{cmd} at {tier:?}: {d:?}");
    }
}

/// A cluster read from `Anchor.toml` says nothing once something before the command on the line
/// may have written that file.
#[test]
fn a_cluster_file_the_line_may_write_first_settles_nothing() {
    let authority = format!("anchor idl set-authority -p {ACCOUNT} -n {DEST}");
    let last = "anchor deploy -- --final".to_string();
    let unrecognised = "anchor shell".to_string();
    for tier in [Tier::Off, Tier::Relaxed] {
        for cmd in [&authority, &last, &unrecognised] {
            let on = |line: &str| decide_at(line, Network::Localnet, tier);
            for before in [
                "",
                "anchor build && ",
                "echo start; ",
                "cat Anchor.toml | grep cluster && ",
                "ls target/idl 2>/dev/null; ",
                "set -e; export RUST_LOG=info; mkdir -p target && ",
            ] {
                let line = format!("{before}{cmd}");
                assert_eq!(on(&line), Decision::Defer, "{line} at {tier:?}");
            }
            let line = format!("{cmd} 2>&1 | tail -5");
            assert_eq!(on(&line), Decision::Defer, "{line} at {tier:?}");
            for before in [
                "cp Anchor.mainnet.toml Anchor.toml && ",
                "sed -i '' 's/localnet/mainnet/' Anchor.toml; ",
                "echo 'x' > Anchor.toml; ",
                "anchor build > Anchor.toml; ",
                "git checkout release && ",
                "npm run setup && ",
                "(sleep 1; mv a Anchor.toml) & ",
            ] {
                // Denied when the line itself makes it a mainnet project.
                let held = |line: &str| is_ask(&on(line)) || is_deny(&on(line));
                let line = format!("{before}{cmd}");
                assert!(held(&line), "{line} at {tier:?}: {:?}", on(&line));
                let script = format!("bash -c '{}'", line.replace('\'', "\""));
                assert!(held(&script), "{script} at {tier:?}");
            }
        }
        // Inside a script the parser cannot open, what runs before it on the outer line counts.
        let line = format!(
            "cp Anchor.mainnet.toml Anchor.toml && bash -c \"anchor idl set-authority -p $P -n {DEST}\""
        );
        let d = decide_at(&line, Network::Localnet, tier);
        assert!(is_ask(&d), "{line} at {tier:?}: {d:?}");
        // The command's own flag, and the CLI config, do not come from that file.
        for line in [
            format!("cp a Anchor.toml && {authority} --provider.cluster devnet"),
            format!("npm run setup && spl-token burn {ACCOUNT} 1"),
            "npm run setup && spl-token create-token --enable-metadata -u devnet".into(),
        ] {
            let d = decide_at(&line, Network::Localnet, tier);
            assert_eq!(d, Decision::Defer, "{line} at {tier:?}");
        }
    }
}

#[test]
fn a_withdraw_on_a_test_cluster_still_asks() {
    for tier in TIERS {
        for cmd in [
            format!("solana withdraw-stake {DEST} {MINT} 1"),
            format!("solana withdraw-from-nonce-account {DEST} {MINT} 1"),
            format!("solana withdraw-from-vote-account {DEST} {MINT} 1"),
        ] {
            for network in TEST_CLUSTERS {
                assert_test_cluster_rule(&cmd, network, tier, false, false);
            }
        }
    }
}

/// `solana program close --buffers` closes the authority's buffers and nothing else.
const CLOSE_BUFFERS: [&str; 4] = [
    "solana program close --buffers",
    "solana program close --buffers --bypass-warning",
    "solana program close --buffers --authority deployer.json",
    "solana -k deployer.json program close --buffers",
];

#[test]
fn closing_every_buffer_on_a_test_cluster_has_no_opinion_below_medium() {
    for tier in TIERS {
        for cmd in CLOSE_BUFFERS {
            let mut verdicts: Vec<(String, Decision)> = TEST_CLUSTERS
                .map(|network| (format!("{network:?}"), decide_at(cmd, network, tier)))
                .to_vec();
            for flag in ["-u devnet", "-ul", "--url testnet"] {
                let named = format!("{cmd} {flag}");
                verdicts.push((named.clone(), decide_at(&named, Network::Mainnet, tier)));
            }
            for (at, d) in verdicts {
                if tier <= Tier::Relaxed {
                    assert_eq!(d, Decision::Defer, "{cmd} on {at} at {tier:?}");
                } else {
                    assert!(is_ask(&d), "{cmd} on {at} at {tier:?}: {d:?}");
                }
            }
        }
    }
}

#[test]
fn closing_by_address_or_to_a_recipient_keeps_the_ask_on_a_test_cluster() {
    for tier in TIERS {
        for cmd in [
            // An address may be a program's. `--buffers` beside one, or beside a word that may
            // be one, says nothing.
            format!("solana program close {ACCOUNT}"),
            format!("solana program close {ACCOUNT} --recipient {DEST}"),
            format!("solana program close {ACCOUNT} --bypass-warning"),
            format!("solana program close --buffers {ACCOUNT}"),
            "solana program close --buffers \"$ACCOUNT\"".into(),
            format!("solana program close --buffers --mystery {ACCOUNT}"),
            // The lamports go to someone the gate cannot place.
            format!("solana program close --buffers --recipient {DEST}"),
            format!("solana program close --recipient={DEST} --buffers"),
            // It has no such flag, and closes the workspace's program without an address.
            "anchor program close --buffers".into(),
        ] {
            // A close by address is irreversible, which High refuses on a test cluster too.
            let by_address = !cmd.contains("--recipient") || cmd.contains(ACCOUNT);
            for network in TEST_CLUSTERS {
                let d = decide_at(&cmd, network, tier);
                let want = match by_address && tier == Tier::High {
                    true => is_deny(&d),
                    false => is_ask(&d),
                };
                assert!(want, "{cmd} on {network:?} at {tier:?}: {d:?}");
            }
        }
    }
}

#[test]
fn an_allowed_transfer_never_vouches_for_a_write_beside_it() {
    for tier in [Tier::Off, Tier::Relaxed] {
        let transfer = format!("solana transfer {DEST} 0.5 -ud");
        let d = decide_at(&transfer, Network::Devnet, tier);
        assert_eq!(d, Decision::Allow, "{tier:?}");
        for other in [
            "solana program close --buffers -ud".to_string(),
            format!("spl-token burn {ACCOUNT} 1 -ud"),
            "solana program deploy ./p.so --final -ul".into(),
            format!("spl-token authorize {MINT} mint {DEST} -ud"),
            // One the gate does not recognise.
            "spl-token create-token -ud".into(),
        ] {
            assert_eq!(decide_at(&other, Network::Devnet, tier), Decision::Defer);
            for cmd in [
                format!("{other} && {transfer}"),
                format!("{transfer}; {other}"),
            ] {
                let d = decide_at(&cmd, Network::Devnet, tier);
                assert_eq!(d, Decision::Defer, "{cmd} at {tier:?}");
            }
        }
    }
}

#[test]
fn irreversible_without_final_denies_on_mainnet() {
    // Every Class U shape denies on mainnet, not only `--final`.
    for cmd in [
        format!("spl-token authorize {MINT} mint --disable"),
        format!("spl-token close-mint {MINT}"),
        "anchor idl erase-authority --program-id PROG".to_string(),
    ] {
        let (d, meta) = decide(&cmd, Network::Mainnet);
        assert!(is_deny(&d), "{cmd}: {d:?}");
        assert!(d.reason().contains("yourself"), "{d:?}");
        assert!(meta.hard_guard);
    }
}

#[test]
fn final_on_unknown_network_denies() {
    // An unidentified cluster is not a positively identified localnet/devnet.
    let (d, meta) = decide("solana program deploy --final ./p.so", Network::Unknown);
    assert!(is_deny(&d), "{d:?}");
    assert!(meta.hard_guard);
}

// ---------------------------------------------------------------------------------------
// Deploys: devnet/testnet/localnet → no opinion; mainnet → hard-guard ask; unknown → ask.
// ---------------------------------------------------------------------------------------

#[test]
fn devnet_deploy_has_no_opinion() {
    let (d, meta) = decide("solana program deploy --url devnet ./p.so", Network::Devnet);
    assert_eq!(d, Decision::Defer);
    assert_eq!(meta.scope, Scope::Deploy);
    assert!(!meta.hard_guard);
}

#[test]
fn identified_non_mainnet_deploys_have_no_opinion() {
    for network in [Network::Devnet, Network::Testnet, Network::Localnet] {
        for cmd in [
            "solana program deploy ./p.so",
            "solana program write-buffer ./p.so",
            "anchor deploy",
            "anchor upgrade target/deploy/p.so --program-id PROG",
            "anchor program deploy",
        ] {
            let (d, _) = decide(cmd, network);
            assert_eq!(d, Decision::Defer, "{cmd} on {network:?}");
        }
    }
}

#[test]
fn unknown_network_deploy_asks() {
    let (d, meta) = decide("solana program deploy ./p.so", Network::Unknown);
    assert!(is_ask(&d), "{d:?}");
    assert_eq!(meta.scope, Scope::Deploy);
    let (d, _) = decide("anchor deploy", Network::Unknown);
    assert!(is_ask(&d), "{d:?}");
}

#[test]
fn custom_rpc_url_is_unknown_not_config_fallback() {
    // An explicit URL that names no cluster must not fall back to the CLI config.
    let (d, _) = decide(
        "solana program deploy ./p.so --url https://rpc.example.com",
        Network::Devnet,
    );
    assert!(is_ask(&d), "{d:?}");
}

#[test]
fn mainnet_deploy_is_a_grantable_ask() {
    // Class C on mainnet asks below High, and a covering confirmed grant allows it.
    let (d, meta) = decide("solana program deploy ./p.so", Network::Mainnet);
    assert!(is_ask(&d), "{d:?}");
    assert!(!meta.hard_guard);
}

// ---------------------------------------------------------------------------------------
// Unknown network: transfers and authority changes ask.
// ---------------------------------------------------------------------------------------

#[test]
fn unknown_network_transfer_within_cap_is_stopped() {
    let (d, meta) = decide(&format!("solana transfer {DEST} 0.5"), Network::Unknown);
    assert!(stops(&d), "{d:?}");
    assert_eq!(meta.amount_sol, Some(0.5));
    let (d, _) = decide(
        &format!("spl-token transfer {MINT} 0.5 {DEST}"),
        Network::Unknown,
    );
    assert!(is_ask(&d), "{d:?}");
}

#[test]
fn unknown_network_over_hard_cap_still_denies() {
    let (d, _) = decide(&format!("solana transfer {DEST} 500"), Network::Unknown);
    assert!(is_deny(&d), "{d:?}");
}

#[test]
fn unknown_network_authority_asks() {
    let (d, meta) = decide(
        &format!("spl-token authorize {MINT} mint {DEST}"),
        Network::Unknown,
    );
    assert!(is_ask(&d), "{d:?}");
    assert!(meta.hard_guard);
}

#[test]
fn config_file_flag_without_url_is_unknown() {
    // `-C <file>` is not read here, so the cluster it names is unknown.
    let (d, _) = decide(
        &format!("solana transfer -C ./other.yml {DEST} 0.5"),
        Network::Devnet,
    );
    assert!(stops(&d), "{d:?}");
}

// ---------------------------------------------------------------------------------------
// Network flags: attached `-um`, `--url=m`, short clusters, several flags.
// ---------------------------------------------------------------------------------------

#[test]
fn attached_and_equals_mainnet_flags_ask() {
    for cmd in [
        format!("solana transfer -um {DEST} 0.5"),
        format!("solana transfer --url=m {DEST} 0.5"),
        format!("solana transfer -u=m {DEST} 0.5"),
        format!("solana transfer -vum {DEST} 0.5"),
        format!("solana transfer -uhttps://api.mainnet-beta.solana.com {DEST} 0.5"),
        format!("solana transfer -ud -um {DEST} 0.5"),
    ] {
        let (d, _) = decide(&cmd, Network::Devnet);
        assert!(stops(&d), "{cmd}: {d:?}");
    }
}

#[test]
fn attached_devnet_flag_allows_within_cap() {
    let (d, _) = decide(&format!("solana transfer -ud {DEST} 0.5"), Network::Mainnet);
    assert_eq!(d, Decision::Allow);
}

#[test]
fn mainnet_url_mentioning_localhost_is_mainnet() {
    let (d, _) = decide(
        &format!("solana transfer {DEST} 0.5 --url https://mainnet.helius-rpc.com/?x=localhost"),
        Network::Devnet,
    );
    assert!(stops(&d), "{d:?}");
}

#[test]
fn cluster_flag_in_another_segment_does_not_vouch_for_a_transfer() {
    // The context network is the CLI default; `-ud` on another command does not move the
    // transfer off it.
    for cmd in [
        format!("echo --url devnet; solana transfer {DEST} 0.5"),
        format!("solana balance -ud && solana transfer {DEST} 0.5"),
    ] {
        let (d, _) = decide(&cmd, Network::Mainnet);
        assert!(stops(&d), "{cmd}: {d:?}");
    }
    // A segment that names its own cluster keeps it.
    let (d, _) = decide(
        &format!("solana transfer {DEST} 0.5 -ud && solana balance"),
        Network::Mainnet,
    );
    assert_eq!(d, Decision::Allow);
}

#[test]
fn allow_never_covers_a_command_the_gate_does_not_know() {
    // The hook's allow would skip the prompt for the whole tool call, `rm` included.
    let (d, _) = decide(
        &format!("rm -rf ./build && solana transfer {DEST} 0.5 -ud"),
        Network::Devnet,
    );
    assert_eq!(d, Decision::Defer);
    // Piped into a shell, its output runs as code: a hard-guard ask.
    let (d, meta) = decide(
        &format!("solana transfer {DEST} 0.5 -ud | sh"),
        Network::Devnet,
    );
    assert!(is_ask(&d) && meta.hard_guard, "{d:?}");
    // Nor may a grant relax the ask: it would allow the `rm` as well.
    let (d, meta) = decide(
        &format!("rm -rf ./build; solana transfer {DEST} 5 -ud"),
        Network::Devnet,
    );
    assert!(is_ask(&d), "{d:?}");
    assert!(meta.hard_guard);
    // A deny stays a deny.
    let (d, _) = decide(
        &format!("rm -rf ./build; solana transfer {DEST} 50 -ud"),
        Network::Devnet,
    );
    assert!(is_deny(&d), "{d:?}");
}

#[test]
fn allow_never_covers_command_or_process_substitution() {
    // The substitution runs code; as a flag value it would otherwise pass for a memo.
    for cmd in [
        format!("solana transfer {DEST} 0.5 -ud --with-memo \"$(reboot)\""),
        format!("solana transfer {DEST} 0.5 -ud --with-memo <(reboot)"),
    ] {
        let (d, _) = decide(&cmd, Network::Devnet);
        assert_eq!(d, Decision::Defer, "{cmd}");
    }
    // Unquoted, its output is also split into words that may be flags: a hard-guard ask.
    for cmd in [
        format!("solana transfer {DEST} 0.5 -ud --with-memo $(reboot)"),
        format!("solana transfer {DEST} 0.5 -ud --with-memo `reboot`"),
    ] {
        let (d, meta) = decide(&cmd, Network::Devnet);
        assert!(is_ask(&d) && meta.hard_guard, "{cmd}: {d:?}");
    }
}

#[test]
fn memo_text_does_not_name_a_cluster() {
    // A quoted memo containing `-ud` is not a cluster flag; the context network stands.
    let (d, _) = decide(
        &format!("solana transfer --with-memo \"pay -ud\" {DEST} 0.5"),
        Network::Mainnet,
    );
    assert!(stops(&d), "{d:?}");
}

// ---------------------------------------------------------------------------------------
// Amounts: positional only, flag values skipped, `ALL` accepted, ambiguous → ask.
// ---------------------------------------------------------------------------------------

#[test]
fn memo_value_is_not_the_amount_hard_cap_denies() {
    let (d, meta) = decide(
        &format!("solana transfer -ud --with-memo 0.0001 {DEST} 500"),
        Network::Devnet,
    );
    assert!(is_deny(&d), "{d:?}");
    assert_eq!(meta.amount_sol, Some(500.0));
}

#[test]
fn argument_taking_flag_values_are_skipped() {
    for flag in [
        "--with-memo",
        "--fee-payer",
        "--from",
        "--nonce",
        "--nonce-authority",
        "--blockhash",
        "--keypair",
        "-k",
        "--url",
        "-u",
        "--config",
        "-C",
        "--commitment",
        "--ws",
        "--output",
        "--signer",
        "--with-compute-unit-price",
    ] {
        let cmd = format!("solana transfer -ud {flag} 0.0001 {DEST} 500");
        let (d, meta) = decide(&cmd, Network::Devnet);
        assert!(is_deny(&d), "{cmd}: {d:?}");
        assert_eq!(meta.amount_sol, Some(500.0), "{cmd}");
    }
}

#[test]
fn from_keypair_then_positionals() {
    let (d, meta) = decide(
        &format!("solana transfer --from k.json {DEST} 1 -ud"),
        Network::Devnet,
    );
    assert_eq!(d, Decision::Allow);
    assert_eq!(meta.amount_sol, Some(1.0));
    assert_eq!(meta.destination.as_deref(), Some(DEST));
}

#[test]
fn memo_value_is_not_the_destination() {
    // A grant restricted to `to: [X]` must not match because X appears as a memo.
    let other = "8yQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
    let (_, meta) = decide(
        &format!("solana transfer -ud --with-memo {other} {DEST} 0.5"),
        Network::Devnet,
    );
    assert_eq!(meta.destination.as_deref(), Some(DEST));
}

#[test]
fn spl_token_positionals_and_flags() {
    let src = "7yQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
    let (d, meta) = decide(
        &format!(
            "spl-token transfer --from {src} {MINT} 0.5 {DEST} --fund-recipient --allow-unfunded-recipient -ud"
        ),
        Network::Devnet,
    );
    // A token transfer on devnet: no opinion, and never a SOL amount.
    assert_eq!(d, Decision::Defer);
    assert_eq!(meta.amount_sol, None);
    assert_eq!(
        meta.destination.as_deref(),
        Some(DEST),
        "recipient, not the mint"
    );
}

#[test]
fn transfer_all_asks_as_hard_guard() {
    for cmd in [
        format!("solana transfer {DEST} ALL -ud"),
        // A token transfer is judged on its cluster alone: ALL asks off devnet/localnet.
        format!("spl-token transfer {MINT} ALL {DEST} -um"),
    ] {
        let (d, meta) = decide(&cmd, Network::Devnet);
        assert!(is_ask(&d), "{cmd}: {d:?}");
        assert!(d.reason().contains("ALL"), "{d:?}");
        assert!(
            meta.hard_guard,
            "an unbounded amount cannot be relaxed by a grant"
        );
        assert_eq!(meta.amount_sol, None);
    }
}

#[test]
fn ambiguous_amounts_ask_as_hard_guard() {
    for cmd in [
        // Two candidate amounts.
        format!("solana transfer {DEST} 0.5 500"),
        // A flag of unknown arity followed by a word.
        format!("solana transfer --mystery 0.5 {DEST} 500"),
        // Missing amount.
        format!("solana transfer {DEST}"),
        // Non-numeric / non-finite amounts.
        format!("solana transfer {DEST} $AMOUNT"),
        format!("solana transfer {DEST} inf"),
        format!("solana transfer -- {DEST} -5"),
    ] {
        let (d, meta) = decide(&cmd, Network::Devnet);
        assert!(is_ask(&d), "{cmd}: {d:?}");
        assert!(meta.hard_guard, "{cmd}");
        assert_eq!(meta.amount_sol, None, "{cmd}");
    }
}

#[test]
fn trailing_unknown_flag_and_fd_duplication_are_not_ambiguous() {
    for cmd in [
        format!("solana transfer {DEST} 0.5 -ud --brand-new-flag"),
        format!("solana transfer {DEST} 0.5 -ud 2>&1"),
        format!("solana transfer {DEST} 0.5 -ud 1>&2"),
        format!("solana transfer {DEST} 0.5 -ud --no-wait --allow-unfunded-recipient"),
    ] {
        let (d, meta) = decide(&cmd, Network::Devnet);
        assert_eq!(d, Decision::Allow, "{cmd}");
        assert_eq!(meta.amount_sol, Some(0.5), "{cmd}");
    }
}

#[test]
fn file_redirection_on_a_transfer_asks() {
    // A redirection writes a file: never part of an allowed transfer.
    for cmd in [
        format!("solana transfer {DEST} 0.5 -ud > out.log"),
        format!("solana transfer {DEST} 0.5 -ud >>~/.bashrc"),
    ] {
        let (d, _) = decide(&cmd, Network::Devnet);
        assert!(is_ask(&d), "{cmd}: {d:?}");
    }
}

#[test]
fn global_flag_value_cannot_masquerade_as_the_subcommand() {
    // `-k balance` is a keypair path; the subcommand is `transfer`.
    let (d, _) = decide(
        &format!("solana -k balance transfer {DEST} 500 -ud"),
        Network::Devnet,
    );
    assert!(is_deny(&d), "{d:?}");
    let (d, _) = decide(
        "solana -C show program deploy --final ./p.so -um",
        Network::Devnet,
    );
    assert!(is_deny(&d), "{d:?}");
}

#[test]
fn unknown_flag_before_the_subcommand_asks() {
    let (d, meta) = decide(
        &format!("solana --mystery balance transfer {DEST} 1"),
        Network::Devnet,
    );
    assert!(is_ask(&d), "{d:?}");
    assert!(meta.hard_guard);
}

// ---------------------------------------------------------------------------------------
// Read-only fast path: no opinion, trimmed of state-changing commands.
// ---------------------------------------------------------------------------------------

#[test]
fn read_only_fast_path_has_no_opinion() {
    for cmd in [
        "solana balance",
        "solana config get",
        "solana program show PROG",
        "spl-token accounts",
        "anchor build",
        "anchor keys list",
    ] {
        let (d, _) = decide(cmd, Network::Mainnet);
        assert_eq!(d, Decision::Defer, "{cmd}");
    }
}

#[test]
fn local_and_read_only_anchor_commands_have_no_opinion_on_any_cluster() {
    let mut commands: Vec<String> = [
        "anchor clean",
        "anchor fuzz",
        "anchor fuzz init vault",
        "anchor fuzz run vault test_deposit --release --timeout 60",
        "anchor coverage --skip-build",
        "anchor b",
        "anchor keys list",
        "anchor address",
        "anchor completions zsh",
        "anchor cluster list",
        "anchor config get",
        "anchor logs",
        "anchor logs --include-votes",
        "anchor balance",
        "anchor balance --lamports",
        "anchor epoch",
        "anchor epoch-info",
        "anchor idl fetch-historical PROG",
        "anchor idl b -o target/idl/p.json",
    ]
    .map(String::from)
    .to_vec();
    commands.push(format!("anchor account vault.State {ACCOUNT}"));
    commands.push(format!("anchor show-account {ACCOUNT} --output json"));
    commands.push("anchor airdrop 2".into());
    commands.push(format!("anchor logs --address {ACCOUNT}"));
    for cmd in &commands {
        for tier in TIERS {
            for network in [Network::Mainnet, Network::Unknown, Network::Devnet] {
                let d = decide_at(cmd, network, tier);
                assert_eq!(d, Decision::Defer, "{cmd} on {network:?} at {tier:?}");
            }
            let mainnet = format!("{cmd} --provider.cluster mainnet");
            let d = decide_at(&mainnet, Network::Unknown, tier);
            assert_eq!(d, Decision::Defer, "{mainnet} at {tier:?}");
        }
    }
}

#[test]
fn an_idl_command_that_only_prints_its_instruction_has_no_opinion() {
    for tier in TIERS {
        for network in [Network::Mainnet, Network::Unknown, Network::Devnet] {
            for cmd in [
                format!("anchor legacy-idl close {ACCOUNT} --print-only"),
                format!("anchor legacy-idl close {ACCOUNT} --idl-address {DEST} --print-only"),
                "anchor legacy-idl close $PROGRAM_ID --print-only".into(),
                "anchor legacy-idl close \"$PROGRAM_ID\" --print-only --priority-fee 1000".into(),
                format!("anchor idl close {ACCOUNT} --print-only"),
                format!("anchor idl set-buffer --print-only --buffer {DEST} {ACCOUNT}"),
                format!("anchor --provider.cluster mainnet idl set-buffer {ACCOUNT} -b {DEST} --print-only"),
                format!("anchor legacy-idl set-authority -p {ACCOUNT} -n {DEST} --print-only"),
            ] {
                let d = decide_at(&cmd, network, tier);
                assert_eq!(d, Decision::Defer, "{cmd} on {network:?} at {tier:?}");
            }
        }
        // Not the flag, not surely the flag, or not an IDL command.
        for cmd in [
            format!("anchor legacy-idl close {ACCOUNT}"),
            format!("anchor legacy-idl close {ACCOUNT} -- --print-only"),
            format!("anchor legacy-idl close {ACCOUNT} --print-only=false"),
            format!("anchor legacy-idl close {ACCOUNT} --mystery --print-only"),
            format!("anchor legacy-idl close {ACCOUNT} --print-only-x"),
            format!("anchor legacy-idl close {ACCOUNT} $PRINT_ONLY"),
            format!("anchor $GROUP close {ACCOUNT} --print-only"),
            format!("anchor program close {ACCOUNT} --print-only"),
            format!("solana program close {ACCOUNT} --print-only"),
            format!("anchor idl set-authority -p {ACCOUNT} -n {DEST}"),
        ] {
            let d = decide_at(&cmd, Network::Mainnet, tier);
            assert!(is_ask(&d) || is_deny(&d), "{cmd} at {tier:?}: {d:?}");
        }
        // It vouches for nothing else in the line.
        let cmd = format!("anchor idl close {ACCOUNT} --print-only && anchor idl close {ACCOUNT}");
        let d = decide_at(&cmd, Network::Mainnet, tier);
        assert!(is_deny(&d), "{cmd} at {tier:?}: {d:?}");
    }
}

#[test]
fn trimmed_commands_are_off_the_fast_path() {
    for cmd in [
        "spl-token gc -um",
        // `anchor test` and `anchor run` on an identified devnet have no opinion; off it, they
        // still ask.
        "anchor test --provider.cluster mainnet",
        "anchor run deploy-script --provider.cluster mainnet",
        "anchor idl init --filepath target/idl/p.json PROG --provider.cluster mainnet",
        "anchor idl erase-authority --program-id PROG",
        "solana config set --url mainnet-beta",
        "solana config set --url $RPC",
        // A new default signer off a test cluster, or into a file that is no Solana config (on
        // one, the switch has no opinion at Off and Relaxed: `tiers_onchain`).
        "solana config set --url mainnet-beta --keypair other.json",
        "solana config set -k other.json -C ~/.zshrc",
    ] {
        let (d, _) = decide(cmd, Network::Devnet);
        assert!(is_ask(&d), "{cmd}: {d:?}");
    }
}

#[test]
fn dev_loop_commands_have_no_opinion_on_a_test_cluster() {
    // The kit's own commands run these: `/test-ts`, `/generate-idl-client`, `/deploy`, `/doctor`.
    for cmd in [
        "anchor run lint",
        "anchor run test --provider.cluster localnet",
        "anchor codama",
        "anchor idl build",
        "anchor idl fetch PROG",
        "anchor idl fetch PROG --provider.cluster mainnet",
        "anchor idl authority PROG",
        "anchor idl init --filepath target/idl/p.json PROG",
        "anchor idl upgrade --filepath target/idl/p.json PROG --provider.cluster devnet",
        "solana config set --url devnet",
        "solana config set --url localhost",
        "solana config set -ut",
        "solana config set --commitment confirmed",
    ] {
        let (d, _) = decide(cmd, Network::Devnet);
        assert_eq!(d, Decision::Defer, "{cmd}");
    }
    // An IDL write is judged like a deploy: mainnet asks.
    let (d, _) = decide(
        "anchor idl upgrade --filepath target/idl/p.json PROG",
        Network::Mainnet,
    );
    assert!(is_ask(&d), "{d:?}");
}

#[test]
fn a_config_set_writing_another_file_than_a_config_asks() {
    for tier in TIERS {
        for cmd in [
            "solana config set -u devnet -C dev.yml",
            "solana config set --url localhost --config ./cfg/Local.YAML",
            "solana config set -u devnet --config=~/.config/solana/cli/config.yml",
        ] {
            let d = decide_at(cmd, Network::Mainnet, tier);
            assert_eq!(d, Decision::Defer, "{cmd} at {tier:?}");
        }
        // The CLI replaces the whole file with its settings.
        for cmd in [
            "solana config set -u devnet -C ~/.zshrc",
            "solana config set -u devnet --ws 'ws://x/$(id)' -C ~/.bashrc",
            "solana config set -ud --config=.envrc",
            "solana -C ~/.profile config set -ud",
            "solana config set -u devnet -C dev.yml -C ~/.zshrc",
            "solana config set -u devnet -C \"$FILE\"",
            "solana config set -u devnet -C \"$DIR/dev.yml\"",
            "solana config set -u devnet -C",
        ] {
            let d = decide_at(cmd, Network::Devnet, tier);
            assert!(is_ask(&d), "{cmd} at {tier:?}: {d:?}");
        }
    }
}

#[test]
fn anchor_boolean_flags_leave_the_cluster_to_the_default() {
    // Two of anchor's boolean flags, or one before a cluster flag or `--`.
    for cmd in [
        "anchor test --skip-local-validator --skip-deploy",
        "anchor test --skip-build --skip-deploy",
        "anchor test --skip-local-validator --skip-build",
        "anchor test --skip-local-validator -- --nocapture",
        "anchor test --skip-local-validator --provider.cluster devnet",
        "anchor test --detach --skip-lint --no-idl",
        "NO_DNA=1 anchor test --skip-local-validator --skip-deploy",
        "anchor localnet --skip-build --skip-deploy",
        "anchor idl init --non-canonical --filepath target/idl/p.json PROG",
        "anchor idl write-buffer PROG --buffer BUF --close-buffer",
        "anchor deploy --no-idl --provider.cluster devnet",
        "anchor program deploy --no-idl --use-rpc",
    ] {
        let (d, _) = decide(cmd, Network::Devnet);
        assert_eq!(d, Decision::Defer, "{cmd}");
    }
    // A mainnet or unidentified cluster, from a flag or the default, still asks; so does an
    // unknown flag before a cluster flag.
    for (cmd, network) in [
        (
            "anchor test --skip-local-validator --skip-deploy",
            Network::Mainnet,
        ),
        (
            "anchor test --skip-local-validator --skip-deploy",
            Network::Unknown,
        ),
        (
            "anchor test --skip-local-validator --provider.cluster mainnet",
            Network::Devnet,
        ),
        (
            "anchor test --skip-local-validator --provider.cluster https://rpc.mycorp.io",
            Network::Devnet,
        ),
        (
            "anchor idl init --non-canonical --filepath target/idl/p.json PROG",
            Network::Mainnet,
        ),
        (
            "anchor deploy --no-idl --provider.cluster mainnet",
            Network::Devnet,
        ),
        (
            "anchor test --mystery --provider.cluster devnet",
            Network::Devnet,
        ),
    ] {
        let (d, _) = decide(cmd, network);
        assert!(is_ask(&d), "{cmd} on {network:?}: {d:?}");
    }
}

// ---------------------------------------------------------------------------------------
// Help and version: the CLIs print them and exit while parsing, before acting.
// ---------------------------------------------------------------------------------------

#[test]
fn help_and_version_have_no_opinion() {
    let commands = [
        // Alone they print their help.
        "solana".to_string(),
        "spl-token".into(),
        "anchor".into(),
        "solana --version".into(),
        "solana -V".into(),
        "solana --help".into(),
        "solana -h".into(),
        "solana help".into(),
        "solana help transfer".into(),
        "spl-token --version".into(),
        "spl-token -V".into(),
        "spl-token --help".into(),
        "spl-token help".into(),
        "anchor --version".into(),
        "anchor -V".into(),
        "anchor --help".into(),
        "anchor idl --help".into(),
        "anchor help test".into(),
        "timeout 5 solana --version".into(),
        // After a write subcommand, an irreversible one or a mainnet one included.
        "solana program deploy --help".into(),
        "solana program deploy ./p.so -um --help".into(),
        format!("solana transfer {DEST} 5 -um --help"),
        format!("solana -um program close {DEST} --bypass-warning -h"),
        format!("spl-token burn {MINT} 100 -um --help"),
        format!("spl-token transfer {MINT} 1 {DEST} --help"),
        "anchor deploy --provider.cluster mainnet --help".into(),
        "anchor test --provider.cluster mainnet --help".into(),
    ];
    for cmd in &commands {
        for network in [Network::Devnet, Network::Mainnet, Network::Unknown] {
            let (d, _) = decide(cmd, network);
            assert_eq!(d, Decision::Defer, "{cmd} on {network:?}");
        }
    }
}

#[test]
fn a_help_word_the_cli_may_not_read_as_its_help_flag_keeps_the_decision() {
    // After `--` the word goes to another program; after a value-taking or unknown flag it may
    // be that flag's value; an expansion may be anything; `--help=x` is not the flag.
    for cmd in [
        "anchor deploy --provider.cluster mainnet -- --help".to_string(),
        "anchor test --provider.cluster mainnet -- --help".into(),
        format!("solana -um transfer {DEST} 5 --with-memo --help"),
        format!("solana -um transfer {DEST} 5 --mystery --help"),
        format!("solana -um transfer {DEST} 5 -k --help"),
        format!("solana -um transfer {DEST} 5 $FLAGS --help"),
        "solana -um transfer \"$TO\" 5 --help".into(),
        "solana -um program deploy ./p.so --help=x".into(),
    ] {
        let (d, _) = decide(&cmd, Network::Devnet);
        assert!(stops(&d), "{cmd}: {d:?}");
    }
    let (d, _) = decide(
        &format!("solana -um program close {DEST} --bypass-warning -- --help"),
        Network::Devnet,
    );
    assert!(is_deny(&d), "{d:?}");
}

#[test]
fn without_the_help_or_version_flag_the_decision_stays() {
    // Unrecognised subcommands ask on a cluster the gate cannot resolve.
    for cmd in [
        "solana frobnicate",
        "spl-token frobnicate",
        "anchor frobnicate",
    ] {
        let (d, _) = decide(cmd, Network::Unknown);
        assert!(is_ask(&d), "{cmd}: {d:?}");
    }
    for cmd in [
        "solana program deploy ./p.so -um".to_string(),
        format!("solana transfer {DEST} 5 -um"),
        "anchor deploy --provider.cluster mainnet".into(),
        "anchor test --provider.cluster mainnet".into(),
    ] {
        let (d, _) = decide(&cmd, Network::Devnet);
        assert!(stops(&d), "{cmd}: {d:?}");
    }
    for cmd in [
        format!("solana -um program close {DEST} --bypass-warning"),
        format!("spl-token burn {MINT} 100 -um"),
    ] {
        let (d, _) = decide(&cmd, Network::Devnet);
        assert!(is_deny(&d), "{cmd}: {d:?}");
    }
}

// ---------------------------------------------------------------------------------------
// Subcommands the gate does not recognise: at Off and Relaxed they follow the cluster rule of
// on-chain writes; mainnet, an unresolved cluster, Medium and High keep the ask.
// ---------------------------------------------------------------------------------------

const TIERS: [Tier; 4] = [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High];
const TEST_CLUSTERS: [Network; 3] = [Network::Localnet, Network::Devnet, Network::Testnet];

/// A valid base58 token account.
const ACCOUNT: &str = "4SpjHMsrbXHGp4V8iYAYnPkHgTvqXtXRBvzJ6hGgDtqj";

/// Decide `command` at `tier` with both default networks pinned to `network`.
fn decide_at(command: &str, network: Network, tier: Tier) -> Decision {
    decide_with_meta(command, network, tier).0
}

fn decide_with_meta(command: &str, network: Network, tier: Tier) -> (Decision, GateMeta) {
    let data = TempDir::new("guards-tier");
    let ctx = Context {
        network,
        anchor_network: network,
        plugin_data: data.path().to_path_buf(),
        project_dir: data.path().to_path_buf(),
    };
    let mut policy = Policy::default();
    policy.runtime.tier = tier;
    bash::decide(command, &ctx, &policy)
}

fn unrecognized_commands() -> Vec<String> {
    vec![
        format!("spl-token initialize-metadata {MINT} Example EXM https://example.com/m.json"),
        format!("spl-token freeze {ACCOUNT}"),
        format!("solana delegate-stake {ACCOUNT} {DEST}"),
        format!("solana program-v4 retract {DEST}"),
        // Code typed into the shell, and the project's test script under the debugger, send
        // transactions on the configured cluster.
        "anchor shell".into(),
        "anchor debugger test_deposit".into(),
        "anchor config set -k target/tmp.json".into(),
        "anchor keygen new -o target/tmp.json".into(),
    ]
}

/// Token setup: `spl-token create-token`, `create-account` and `mint`, with extension flags too.
fn token_setup_commands() -> Vec<String> {
    vec![
        "spl-token --program-2022 create-token --decimals 6 --enable-metadata".to_string(),
        "spl-token create-token --enable-metadata --enable-close".into(),
        format!("spl-token create-account {MINT}"),
        format!("spl-token mint {MINT} 10"),
    ]
}

/// Token setup on a test cluster has no opinion from Off to Medium, and High asks before it as
/// before every on-chain write; on mainnet or an unknown cluster it asks at every tier.
#[test]
fn token_setup_follows_the_cluster_up_to_medium() {
    for cmd in token_setup_commands() {
        for tier in TIERS {
            for network in TEST_CLUSTERS {
                let d = decide_at(&cmd, network, tier);
                if tier <= Tier::Medium {
                    assert_eq!(d, Decision::Defer, "{cmd} on {network:?} at {tier:?}");
                } else {
                    assert!(is_ask(&d), "{cmd} on {network:?} at {tier:?}: {d:?}");
                }
            }
            for network in [Network::Mainnet, Network::Unknown] {
                let d = decide_at(&cmd, network, tier);
                assert!(is_ask(&d), "{cmd} on {network:?} at {tier:?}: {d:?}");
            }
        }
    }
}

#[test]
fn unrecognized_subcommands_follow_the_cluster_at_off_and_relaxed() {
    for cmd in unrecognized_commands() {
        for tier in TIERS {
            for network in TEST_CLUSTERS {
                let d = decide_at(&cmd, network, tier);
                if tier <= Tier::Relaxed {
                    assert_eq!(d, Decision::Defer, "{cmd} on {network:?} at {tier:?}");
                } else {
                    assert!(is_ask(&d), "{cmd} on {network:?} at {tier:?}: {d:?}");
                }
            }
            for network in [Network::Mainnet, Network::Unknown] {
                let d = decide_at(&cmd, network, tier);
                assert!(is_ask(&d), "{cmd} on {network:?} at {tier:?}: {d:?}");
            }
        }
    }
}

#[test]
fn token_extension_setup_lines_are_judged_on_their_own_cluster() {
    for cmd in [
        "spl-token --program-2022 create-token --decimals 6 --enable-metadata -u devnet"
            .to_string(),
        format!("spl-token --program-2022 create-token --transfer-hook {DEST} -u devnet"),
        "spl-token --program-2022 create-token --interest-rate 500 -u devnet".into(),
        format!("spl-token initialize-metadata {MINT} Example EXM https://e.io/m.json -u devnet"),
        format!("spl-token create-account {MINT} -u devnet"),
        "spl-token create-token -u localhost".into(),
    ] {
        let mainnet = cmd
            .replace("-u devnet", "-u mainnet-beta")
            .replace("-u localhost", "-u mainnet-beta");
        // Token setup has no opinion through Medium; a command the gate does not know, only
        // through Relaxed.
        let quiet_to = match cmd.contains("initialize-metadata") {
            true => Tier::Relaxed,
            false => Tier::Medium,
        };
        for tier in TIERS {
            for default in [Network::Unknown, Network::Mainnet] {
                let d = decide_at(&cmd, default, tier);
                if tier <= quiet_to {
                    assert_eq!(d, Decision::Defer, "{cmd} at {tier:?}, default {default:?}");
                } else {
                    assert!(is_ask(&d), "{cmd} at {tier:?}: {d:?}");
                }
            }
            let d = decide_at(&mainnet, Network::Devnet, tier);
            assert!(is_ask(&d), "{mainnet} at {tier:?}: {d:?}");
        }
    }
}

#[test]
fn an_unrecognized_command_whose_cluster_is_in_doubt_keeps_the_ask() {
    // A config file names the cluster, a word may split into flags, an unknown short cluster
    // may hide `-u`, an expansion is the value, or the line changes directory or config vars.
    for cmd in [
        "spl-token create-token --enable-metadata -C cfg.yml".to_string(),
        "spl-token create-token $(cat flags)".into(),
        "FLAGS='-u m'; spl-token create-token $FLAGS".into(),
        "spl-token create-token --enable-metadata -xum".into(),
        "spl-token create-token --enable-metadata -xu devnet".into(),
        "spl-token create-token -u $RPC".into(),
        "spl-token create-token --url".into(),
        "SOLANA_CONFIG=/tmp/c.yml spl-token create-token".into(),
        "cd ../other && anchor shell".into(),
        // An expansion may be any subcommand, a risky one included.
        format!("solana \"$SUB\" {DEST} 1"),
        format!("spl-token \"$VERB\" {MINT}"),
    ] {
        for tier in TIERS {
            let d = decide_at(&cmd, Network::Devnet, tier);
            assert!(is_ask(&d), "{cmd} at {tier:?}: {d:?}");
        }
    }
}

#[test]
fn an_unrecognized_command_forcing_an_overwrite_keeps_the_ask() {
    // `anchor keygen new --force` overwrites `~/.config/solana/id.json`, whatever the cluster.
    for cmd in [
        "anchor keygen new --force",
        "anchor keygen new -f -o target/tmp.json",
        "anchor keygen recover --force",
    ] {
        for tier in TIERS {
            let d = decide_at(cmd, Network::Localnet, tier);
            assert!(is_ask(&d), "{cmd} at {tier:?}: {d:?}");
        }
    }
}

#[test]
fn recognized_risky_commands_keep_their_rules_at_every_tier() {
    for tier in TIERS {
        // A close by address and a transfer over the cap ask on a test cluster; an unknown flag
        // before the cluster flag still makes a recognised command's cluster unknown.
        for cmd in [
            format!("solana program close {ACCOUNT}"),
            format!("solana transfer {DEST} 5"),
            format!("spl-token authorize {MINT} mint {DEST} --mystery -ud"),
            format!("spl-token transfer --mystery -ud {MINT} 1 {DEST}"),
            // `solana get` and `solana set` are aliases of `solana config`.
            "solana set set -k other.json -C ~/.zshrc".into(),
            "solana get set --url mainnet-beta".into(),
        ] {
            let d = decide_at(&cmd, Network::Devnet, tier);
            assert!(is_ask(&d) || is_deny(&d), "{cmd} at {tier:?}: {d:?}");
        }
        let d = decide_at(
            &format!("spl-token burn {ACCOUNT} 1"),
            Network::Mainnet,
            tier,
        );
        assert!(is_deny(&d), "{tier:?}: {d:?}");
        let d = decide_at("solana program deploy ./p.so", Network::Mainnet, tier);
        assert!(is_ask(&d) || is_deny(&d), "{tier:?}: {d:?}");
    }
}

#[test]
fn a_signer_variable_leaves_the_cluster_to_the_project() {
    for tier in TIERS {
        for cmd in [
            "ANCHOR_WALLET=x.json anchor test --skip-local-validator",
            "export ANCHOR_WALLET=x.json && anchor test",
            "SOLANA_KEYPAIR=k.json anchor run seed",
        ] {
            for network in TEST_CLUSTERS {
                let d = decide_at(cmd, network, tier);
                // At High `anchor test` on devnet or testnet deploys and tests there: a write.
                let writes = tier == Tier::High
                    && cmd.contains("anchor test")
                    && network != Network::Localnet;
                match writes {
                    true => assert!(is_ask(&d), "{cmd} on {network:?} at {tier:?}: {d:?}"),
                    false => assert_eq!(d, Decision::Defer, "{cmd} on {network:?} at {tier:?}"),
                }
            }
            for network in [Network::Mainnet, Network::Unknown] {
                let d = decide_at(cmd, network, tier);
                assert!(is_ask(&d), "{cmd} on {network:?} at {tier:?}: {d:?}");
            }
        }
        // Variables that may name another cluster or config still make it unknown.
        for cmd in [
            "ANCHOR_PROVIDER_URL=https://api.mainnet-beta.solana.com anchor test",
            "ANCHOR_WALLET=x.json ANCHOR_PROVIDER_URL=$RPC anchor test",
            "ANCHOR_WALLET=x.json SOLANA_URL=m anchor test",
            "ANCHOR_WALLET=x.json HOME=/x anchor test",
        ] {
            let d = decide_at(cmd, Network::Localnet, tier);
            assert!(is_ask(&d), "{cmd} at {tier:?}: {d:?}");
        }
    }
}

#[test]
fn a_provider_url_naming_a_test_cluster_leaves_the_cluster_to_the_project() {
    // The anchor CLI takes its cluster from `Anchor.toml` and sets the variable for what it runs.
    for tier in TIERS {
        for cmd in [
            "ANCHOR_PROVIDER_URL=https://api.devnet.solana.com anchor deploy",
            "ANCHOR_PROVIDER_URL=https://devnet.helius-rpc.com/?api-key=k anchor deploy",
            "ANCHOR_PROVIDER_URL='https://devnet.helius-rpc.com/?api-key=k' anchor test",
            "env ANCHOR_PROVIDER_URL=http://127.0.0.1:8899 anchor deploy",
            "export ANCHOR_PROVIDER_URL=http://localhost:8899 && anchor run seed",
            "ANCHOR_WALLET=x.json ANCHOR_PROVIDER_URL=https://api.testnet.solana.com anchor deploy",
            // The other CLIs do not read it.
            "ANCHOR_PROVIDER_URL=https://api.devnet.solana.com solana program deploy ./p.so",
        ] {
            for network in TEST_CLUSTERS {
                let d = decide_at(cmd, network, tier);
                // At High a deploy on a test cluster asks, and so does `anchor test` off localnet;
                // a script does not.
                let deploy = cmd.contains("deploy")
                    || (cmd.contains("anchor test") && network != Network::Localnet);
                match tier == Tier::High && deploy {
                    true => assert!(is_ask(&d), "{cmd} on {network:?} at {tier:?}: {d:?}"),
                    false => assert_eq!(d, Decision::Defer, "{cmd} on {network:?} at {tier:?}"),
                }
            }
            for network in [Network::Mainnet, Network::Unknown] {
                let d = decide_at(cmd, network, tier);
                assert!(
                    is_ask(&d) || is_deny(&d),
                    "{cmd} on {network:?} at {tier:?}: {d:?}"
                );
            }
        }
        // It never makes a mainnet project a test one, and the reason says which cluster it is.
        let cmd = "ANCHOR_PROVIDER_URL=https://api.devnet.solana.com anchor deploy";
        let d = decide_at(cmd, Network::Mainnet, tier);
        assert!(d.reason().contains("MAINNET"), "{tier:?}: {d:?}");
        // A value the line does not spell out, or one that names no test cluster, keeps the
        // cluster unknown.
        for value in [
            "$RPC",
            "\"$RPC\"",
            "$(cat rpc.txt)",
            "https://api.mainnet-beta.solana.com",
            "https://rpc.example.com",
            "https://devnet.example.com",
            "https://example.com/api.devnet.solana.com",
            "devnet.helius-rpc.com",
            "\"\"",
        ] {
            for cmd in [
                format!("ANCHOR_PROVIDER_URL={value} anchor deploy"),
                format!("export ANCHOR_PROVIDER_URL={value}; anchor deploy"),
                // One of two values.
                format!(
                    "ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
                     ANCHOR_PROVIDER_URL={value} anchor deploy"
                ),
            ] {
                let d = decide_at(&cmd, Network::Devnet, tier);
                assert!(is_ask(&d) || is_deny(&d), "{cmd} at {tier:?}: {d:?}");
            }
        }
        for cmd in [
            "ANCHOR_PROVIDER_URL+=https://api.devnet.solana.com anchor deploy",
            "ANCHOR_PROVIDER_URL=https://api.devnet.solana.com SOLANA_URL=m anchor deploy",
            "ANCHOR_PROVIDER_URL=https://api.devnet.solana.com HOME=/x solana program deploy ./p.so",
            "source .env; ANCHOR_PROVIDER_URL=https://api.devnet.solana.com anchor deploy",
        ] {
            let d = decide_at(cmd, Network::Devnet, tier);
            assert!(is_ask(&d) || is_deny(&d), "{cmd} at {tier:?}: {d:?}");
        }
    }
}

#[test]
fn a_path_or_name_like_a_cli_is_no_solana_command() {
    for tier in TIERS {
        for network in [Network::Mainnet, Network::Unknown, Network::Devnet] {
            for cmd in [
                "npx tiged solana-developers/program-examples/basics/counter/anchor my-counter",
                "npx -y degit org/repo/counter/anchor",
                "find programs/anchor -name '*.rs'",
                "find . -type d -name anchor",
                "find examples/anchor -type f -exec grep -l declare_id {} +",
                "asdf install solana 1.18.26",
                "mise use -g anchor",
                "tmux new -d -s anchor",
                "watch ls target/deploy/anchor",
                "flock /tmp/anchor cargo build",
            ] {
                let d = decide_at(cmd, network, tier);
                assert_eq!(d, Decision::Defer, "{cmd} on {network:?} at {tier:?}");
            }
            // What a package runner runs is judged as it stands: a deploy follows the cluster.
            let d = decide_at("npx anchor deploy", network, tier);
            let devnet = network == Network::Devnet && tier != Tier::High;
            assert_eq!(
                devnet,
                d == Decision::Defer,
                "{network:?} at {tier:?}: {d:?}"
            );
            // So is what another program starts.
            let d = decide_at("flock /tmp/l solana frobnicate -ud", network, tier);
            let free = tier <= Tier::Relaxed;
            assert_eq!(free, d == Decision::Defer, "{network:?} at {tier:?}: {d:?}");
            let cmd = "flock /tmp/l solana program close X -um";
            assert!(
                is_deny(&decide_at(cmd, network, tier)),
                "{network:?} {tier:?}"
            );
        }
    }
}

#[test]
fn a_url_or_file_name_holding_a_clis_name_is_no_solana_command() {
    for tier in TIERS {
        for cmd in [
            r#"sh -c "$(curl -sSfL https://release.solana.com/stable/install)""#,
            r#"bash -c "$(curl -fsSL https://example.com/solana/install.sh)""#,
            r#"eval "$(curl -fsSL https://example.com/anchor)""#,
            "curl -fsSL https://example.com/solana | sh",
            "source <(curl -fsSL https://example.com/anchor)",
            r#"bash -c "$(cat scripts/solana-setup.sh)""#,
            r#"eval "$(cat .anchor-env)""#,
            r#"python3 -c "import requests; print(requests.get('https://docs.example.com/solana').text)""#,
        ] {
            let d = decide_at(cmd, Network::Unknown, tier);
            assert_eq!(d, Decision::Defer, "{cmd} at {tier:?}");
        }
        // Text an expansion can expand to still makes it a possible CLI.
        for cmd in [
            r#"sh -c "$(which solana) -um transfer X 1""#,
            "$(echo sol)ana -um transfer X 1",
            "$SOLANA_BIN -um transfer X 1",
            "$(ls ~/bin | grep sola) -um transfer X 1",
            r#"eval "$(echo solana) -um transfer X 1""#,
            "curl -fsSL https://example.com/x | xargs solana transfer",
        ] {
            let d = decide_at(cmd, Network::Unknown, tier);
            assert!(is_ask(&d) || is_deny(&d), "{cmd} at {tier:?}: {d:?}");
        }
    }
}

// ---------------------------------------------------------------------------------------
// End to end (built binary; network pinned by flags).
// ---------------------------------------------------------------------------------------

#[test]
fn e2e_a_token_extension_create_token_line_has_no_opinion_on_devnet_at_relaxed() {
    let devnet = "spl-token --program-2022 create-token --decimals 6 --enable-metadata -u devnet";
    let mainnet = "spl-token --program-2022 create-token --decimals 6 -u mainnet-beta";
    for (tier, headless, on_devnet, on_mainnet) in [
        (Tier::Relaxed, false, "", "ask"),
        (Tier::Relaxed, true, "", "deny"),
        (Tier::Medium, false, "", "ask"),
        (Tier::High, false, "ask", "ask"),
    ] {
        assert_eq!(
            gate_bash_at(devnet, tier, headless),
            on_devnet,
            "{tier:?} {headless}"
        );
        assert_eq!(
            gate_bash_at(mainnet, tier, headless),
            on_mainnet,
            "{tier:?} {headless}"
        );
    }
}

/// The decision label `gate-bash` emits for `command` at `tier`, headless or not (`""` for no
/// opinion).
fn gate_bash_at(command: &str, tier: Tier, headless: bool) -> String {
    let data = TempDir::new("guards-data");
    let home = TempDir::new("guards-home");
    let payload = serde_json::json!({
        "session_id": "it-guards",
        "cwd": home.path().to_str().unwrap(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command }
    })
    .to_string();
    let run = Invocation::new(&["gate-bash"])
        .plugin_data(data.path())
        .home(home.path())
        .tier(tier)
        .headless(headless)
        .stdin(payload)
        .run();
    decision_label(&run)
}

#[test]
fn e2e_toolchain_version_checks_have_no_opinion_at_every_tier() {
    for cmd in [
        "solana --version",
        "anchor --version",
        "spl-token --version",
    ] {
        for (tier, headless) in [
            (Tier::Relaxed, false),
            (Tier::High, false),
            (Tier::Relaxed, true),
        ] {
            assert_eq!(
                gate_bash_at(cmd, tier, headless),
                "",
                "{cmd} at {tier:?}, headless {headless}"
            );
        }
    }
    assert_eq!(
        gate_bash_at("solana frobnicate", Tier::Relaxed, false),
        "ask"
    );
    assert_eq!(
        gate_bash_at("solana frobnicate", Tier::Relaxed, true),
        "deny"
    );
}

#[test]
fn e2e_devnet_deploy_final_asks() {
    assert_eq!(
        gate_bash("solana program deploy --url devnet --final ./p.so").as_deref(),
        Some("ask")
    );
}

#[test]
fn e2e_um_deploy_final_denies() {
    assert_eq!(
        gate_bash("solana program deploy -um --final ./p.so").as_deref(),
        Some("deny")
    );
}

#[test]
fn e2e_devnet_deploy_has_no_opinion() {
    assert_eq!(gate_bash("solana program deploy --url devnet ./p.so"), None);
}

#[test]
fn e2e_anchor_devnet_deploy_has_no_opinion() {
    // Coexistence must not over-restrict: a devnet deploy yields to the normal permission flow,
    // so safe-ai-skill does not block the kit's devnet-first workflow.
    assert_eq!(gate_bash("anchor deploy --provider.cluster devnet"), None);
}

#[test]
fn e2e_unknown_network_deploy_asks() {
    assert_eq!(
        gate_bash("solana program deploy ./p.so --url https://rpc.example.com").as_deref(),
        Some("ask")
    );
}

#[test]
fn e2e_memo_amount_hard_cap_denies() {
    assert_eq!(
        gate_bash(&format!(
            "solana transfer -ud --with-memo 0.0001 {DEST} 500"
        ))
        .as_deref(),
        Some("deny")
    );
}

#[test]
fn e2e_attached_um_transfer_is_stopped() {
    assert_eq!(
        gate_bash(&format!("solana transfer -um {DEST} 0.5")).as_deref(),
        Some(common::mainnet_sol(Tier::Relaxed))
    );
}

#[test]
fn e2e_cluster_flag_in_echo_segment_asks() {
    assert_eq!(
        gate_bash(&format!("echo --url devnet; solana transfer {DEST} 0.5")).as_deref(),
        Some(common::mainnet_sol(Tier::Relaxed))
    );
}

#[test]
fn e2e_idl_erase_authority_asks() {
    assert_eq!(
        gate_bash("anchor idl erase-authority --program-id PROG --provider.cluster devnet")
            .as_deref(),
        Some("ask")
    );
}

#[test]
fn e2e_compound_with_unknown_command_has_no_opinion() {
    assert_eq!(
        gate_bash(&format!(
            "rm -rf ./build && solana transfer {DEST} 0.5 --url devnet"
        )),
        None
    );
}

// ---------------------------------------------------------------------------------------
// One argument split for flags, values and the cluster: a word is never both.
// ---------------------------------------------------------------------------------------

#[test]
fn flag_value_reading_as_a_cluster_flag_never_allows() {
    // `-ud` after `--with-memo` is the memo to one reader and `-u d` to another.
    for cmd in [
        format!("solana transfer --with-memo -ud {DEST} 0.5"),
        format!("solana transfer --with-memo --url=d {DEST} 0.5"),
        format!("solana transfer --fee-payer -ud {DEST} 0.5"),
        format!("solana transfer --with-memo=-ud {DEST} 0.5"),
        format!("solana transfer --with-memo -u d {DEST} 0.5"),
    ] {
        for network in [Network::Unknown, Network::Mainnet] {
            let (d, _) = decide(&cmd, network);
            assert!(stops(&d), "{cmd} on {network:?}: {d:?}");
        }
    }
}

#[test]
fn final_after_a_value_flag_still_guards() {
    // `--with-memo --final`: `--final` is the flag (the memo gets no value) or the memo. The
    // value-less flag also leaves the cluster ambiguous: unknown, so Class U denies.
    let (d, meta) = decide(
        "solana program deploy ./p.so --with-memo --final",
        Network::Devnet,
    );
    assert!(is_deny(&d), "{d:?}");
    assert!(meta.hard_guard);
    let (d, _) = decide(
        "solana program deploy ./p.so --with-memo --final -um",
        Network::Devnet,
    );
    assert!(is_deny(&d), "{d:?}");
    // An attached value is only a value: this deploy is not final.
    let (d, _) = decide(
        "solana program deploy ./p.so -ud --with-memo=--final",
        Network::Devnet,
    );
    assert_eq!(d, Decision::Defer);
}

#[test]
fn e2e_memo_flag_value_does_not_name_the_cluster() {
    for cmd in [
        format!("solana transfer --with-memo -ud {DEST} 0.5"),
        format!("solana transfer --fee-payer -ud {DEST} 0.5"),
    ] {
        let want = common::mainnet_sol(Tier::Relaxed);
        assert_eq!(gate_bash(&cmd).as_deref(), Some(want), "{cmd}");
    }
}
