//! The on-chain split (issue #18): Class U (unrecoverable, the shared list's
//! `irreversible` rows), default-wallet destruction, and Class C (counterparty) per tier.
//!
//! Library rows drive `gates::bash::decide` then the hook pipeline (`relax::apply`, then
//! `headless::apply`) with the tier set on the policy, so every tier, grants and headless are
//! covered without `test-hooks`. Binary rows feed command strings to `gate-bash`,
//! `gate-bash-secrets` and `gate-tamper` with `PATH` an empty dir, a fake `HOME` (with a CLI config
//! where a row names one) and an isolated data dir: no real CLI ever runs. At Off the binary's hooks
//! are off, so a binary row has no opinion there.

mod common;

use std::path::Path;

use common::{decision_label, Invocation, Run, TempDir, Tier, TEST_HOOKS};
use safe_ai_skill::context::{Context, Network};
use safe_ai_skill::datadir::DataDir;
use safe_ai_skill::gate::Scope;
use safe_ai_skill::gates::bash;
use safe_ai_skill::grants::{self, Grant, Grants};
use safe_ai_skill::io::Decision;
use safe_ai_skill::policy::Policy;
use safe_ai_skill::{headless, relax};
use serde_json::json;

const D: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
const M: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const Q: &str = "8yQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

const ALL_TIERS: [Tier; 4] = [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High];

// ---------------------------------------------------------------------------------------
// Library pipeline
// ---------------------------------------------------------------------------------------

/// How a library row runs.
#[derive(Clone, Copy)]
struct Setup {
    /// The CLI default cluster (and Anchor's) for commands naming none.
    default: Network,
    tier: Tier,
    /// A live confirmed grant for every grantable scope, unrestricted, with a large budget.
    grant: bool,
    headless: bool,
    mainnet_deny: bool,
}

impl Setup {
    fn at(tier: Tier) -> Setup {
        Setup {
            default: Network::Unknown,
            tier,
            grant: false,
            headless: false,
            mainnet_deny: false,
        }
    }
    fn default_net(mut self, net: Network) -> Setup {
        self.default = net;
        self
    }
    fn grant(mut self) -> Setup {
        self.grant = true;
        self
    }
    fn headless(mut self) -> Setup {
        self.headless = true;
        self
    }
    fn mainnet_deny(mut self) -> Setup {
        self.mainnet_deny = true;
        self
    }
}

fn grant_everything(dir: &DataDir) {
    let grants = [
        Scope::Transfer,
        Scope::Swap,
        Scope::Deploy,
        Scope::Authority,
        Scope::Destructive,
    ]
    .iter()
    .enumerate()
    .map(|(i, scope)| Grant {
        id: format!("g-{i}"),
        scope: *scope,
        programs: Vec::new(),
        to: Vec::new(),
        max_tx_sol: 1_000.0,
        budget_sol: 1_000_000.0,
        spent_sol: 0.0,
        expires_at: u64::MAX,
        danger: true,
    })
    .collect();
    grants::save(dir, &Grants { grants }).unwrap();
}

thread_local! {
    /// One data dir per test thread for each grant state: the gate only predicts spend, and
    /// a grant's budget outlasts every row.
    static DIRS: [TempDir; 2] = [TempDir::new("onchain-lib"), {
        let with_grant = TempDir::new("onchain-lib-grant");
        grant_everything(&trusted(with_grant.path()));
        with_grant
    }];
}

fn trusted(path: &Path) -> DataDir {
    DataDir {
        path: path.to_path_buf(),
        trusted: true,
    }
}

/// The final decision for `command` under `setup`, as the hook would emit it.
fn run_lib(command: &str, setup: Setup) -> Decision {
    DIRS.with(|dirs| {
        let data = &dirs[usize::from(setup.grant)];
        let dir = trusted(data.path());
        let ctx = Context {
            network: setup.default,
            anchor_network: setup.default,
            plugin_data: data.path().to_path_buf(),
            project_dir: data.path().to_path_buf(),
        };
        let mut policy = Policy::default();
        policy.runtime.tier = setup.tier;
        policy.runtime.headless = setup.headless;
        if setup.mainnet_deny {
            policy.network.mainnet = "deny".to_string();
        }
        let (natural, meta) = bash::decide(command, &ctx, &policy);
        headless::apply(relax::apply(natural, &meta, &policy, &dir), setup.headless)
    })
}

/// The emitted label: `allow`, `ask`, `deny`, or `""` for no opinion.
fn label(d: &Decision) -> &'static str {
    match d {
        Decision::Defer => "",
        other => other.label(),
    }
}

fn lib(command: &str, setup: Setup) -> &'static str {
    label(&run_lib(command, setup))
}

/// The labels across Off / Relaxed / Medium / High.
fn x4(command: &str, setup: impl Fn(Tier) -> Setup) -> [&'static str; 4] {
    ALL_TIERS.map(|t| lib(command, setup(t)))
}

/// `otherwise` for a SOL transfer on mainnet or an unidentified cluster, with a deny at the tiers
/// that refuse one (`bash::MAINNET_SOL_TRANSFER_REFUSED_AT`).
fn mainnet_sol(otherwise: [&'static str; 4]) -> [&'static str; 4] {
    let mut out = otherwise;
    for (i, tier) in ALL_TIERS.iter().enumerate() {
        if bash::MAINNET_SOL_TRANSFER_REFUSED_AT.contains(tier) {
            out[i] = "deny";
        }
    }
    out
}

// ---------------------------------------------------------------------------------------
// Class U
// ---------------------------------------------------------------------------------------

/// The Class U commands with `{c}` where the cluster argument goes.
fn class_u_templates() -> Vec<String> {
    vec![
        "solana program deploy --final x.so {c}".into(),
        "anchor deploy {c} -- --final".into(),
        "anchor program deploy --final {c}".into(),
        "solana program upgrade B P --final {c}".into(),
        "solana program set-upgrade-authority P --final {c}".into(),
        "solana program-v4 finalize P {c}".into(),
        "solana program close P --bypass-warning {c}".into(),
        "solana program close BUF {c}".into(),
        "solana program close BUF --bypass-warning {c}".into(),
        "anchor program close BUF {c}".into(),
        format!("spl-token authorize {M} mint --disable {{c}}"),
        format!("spl-token close-mint {M} {{c}}"),
        format!("spl-token close {D} {{c}}"),
        format!("spl-token burn {D} 1 {{c}}"),
        "anchor idl erase-authority -p P {c}".into(),
        "anchor idl close P {c}".into(),
        format!("solana close-vote-account V {D} {{c}}"),
    ]
}

/// Each template with its wrapped forms (`env FOO=1 …`, `bash -c '…'`, `timeout 5 …`).
fn with_wrappers(cmd: &str) -> [String; 4] {
    [
        cmd.to_string(),
        format!("env FOO=1 {cmd}"),
        format!("bash -c '{cmd}'"),
        format!("timeout 5 {cmd}"),
    ]
}

/// Every Class U command (wrapped forms included) with cluster argument `cluster`.
fn class_u(cluster: &str) -> Vec<String> {
    class_u_templates()
        .iter()
        .flat_map(|t| with_wrappers(t.replace("{c}", cluster).trim_end()))
        .collect()
}

#[test]
fn class_u_denies_on_mainnet_and_unknown_at_every_tier() {
    for cluster in ["-um", "--url mainnet-beta", "-C missing.yml", "-u $URL", ""] {
        for cmd in class_u(cluster) {
            let setups: [fn(Tier) -> Setup; 3] = [
                Setup::at,
                |t| Setup::at(t).grant(),
                |t| Setup::at(t).headless(),
            ];
            for setup in setups {
                assert_eq!(x4(&cmd, setup), ["deny"; 4], "{cmd}");
            }
        }
    }
}

#[test]
fn class_u_on_a_mainnet_or_unknown_cli_default_denies() {
    for default in [Network::Mainnet, Network::Unknown] {
        for cmd in class_u("") {
            let got = x4(&cmd, |t| Setup::at(t).default_net(default));
            assert_eq!(got, ["deny"; 4], "{cmd} on {default:?}");
        }
    }
}

/// What a Class U command gives on an identified test cluster, Off to High: no opinion below
/// Medium where the loss costs nothing (`spl-token` rows; on localnet also an immutable program),
/// and a deny at High, which refuses irreversible actions on every cluster.
fn on_a_test_cluster(cmd: &str, localnet: bool) -> [&'static str; 4] {
    let immutable = cmd.contains("--final") || cmd.contains("finalize");
    if cmd.contains("spl-token") || (localnet && immutable) {
        ["", "", "ask", "deny"]
    } else {
        ["ask", "ask", "ask", "deny"]
    }
}

#[test]
fn class_u_on_an_identified_localnet_devnet_or_testnet_is_never_relaxed_by_a_grant() {
    for cluster in [
        "-ul",
        "-ud",
        "-ut",
        "--url devnet",
        "--url testnet",
        "--url http://127.0.0.1:8899",
    ] {
        let localnet = cluster == "-ul" || cluster.contains("127.0.0.1");
        for cmd in class_u(cluster) {
            let want = on_a_test_cluster(&cmd, localnet);
            assert_eq!(x4(&cmd, Setup::at), want, "{cmd}");
            assert_eq!(x4(&cmd, |t| Setup::at(t).grant()), want, "{cmd}");
            // Headless, a plain command is routine: no opinion at Off and Relaxed, never an
            // allow. A wrapped one is denied where it would ask.
            let plain = class_u_templates()
                .iter()
                .any(|t| t.replace("{c}", cluster).trim_end() == cmd);
            let headless = if plain {
                ["", "", "deny", "deny"]
            } else {
                want.map(|l| if l == "ask" { "deny" } else { l })
            };
            assert_eq!(x4(&cmd, |t| Setup::at(t).headless()), headless, "{cmd}");
            let granted = x4(&cmd, |t| Setup::at(t).grant().headless());
            assert_eq!(granted, headless, "{cmd} with a grant");
        }
    }
    for default in [Network::Devnet, Network::Testnet, Network::Localnet] {
        for cmd in class_u("") {
            let got = x4(&cmd, |t| Setup::at(t).default_net(default).grant());
            let want = on_a_test_cluster(&cmd, default == Network::Localnet);
            assert_eq!(got, want, "{cmd} on {default:?}");
        }
    }
}

#[test]
fn closing_every_buffer_has_no_opinion_on_a_test_cluster_below_medium() {
    let rows = |cluster: &str| with_wrappers(&format!("solana program close --buffers{cluster}"));
    for cluster in [" -ul", " -ud", " -ut", " --url http://127.0.0.1:8899"] {
        for cmd in rows(cluster) {
            let want = ["", "", "ask", "ask"];
            assert_eq!(x4(&cmd, Setup::at), want, "{cmd}");
            assert_eq!(x4(&cmd, |t| Setup::at(t).grant()), want, "{cmd}");
            let headless = ["", "", "deny", "deny"];
            assert_eq!(x4(&cmd, |t| Setup::at(t).headless()), headless, "{cmd}");
        }
    }
}

#[test]
fn closing_every_buffer_elsewhere_is_a_value_move_no_grant_covers() {
    let want = ["ask", "ask", "ask", "deny"];
    for cluster in [
        "-um",
        "--url mainnet-beta",
        "-C missing.yml",
        "-u \"$URL\"",
        "",
    ] {
        for cmd in [
            format!("solana program close --buffers {cluster}"),
            format!("solana program close --buffers --recipient {Q} {cluster}"),
        ] {
            for cmd in with_wrappers(cmd.trim_end()) {
                assert_eq!(x4(&cmd, Setup::at), want, "{cmd}");
                assert_eq!(x4(&cmd, |t| Setup::at(t).grant()), want, "{cmd}");
                assert_eq!(x4(&cmd, |t| Setup::at(t).headless()), ["deny"; 4], "{cmd}");
            }
        }
    }
    // An expansion that may split into an address is judged as a close by address.
    let cmd = "solana program close --buffers -u $URL";
    assert_eq!(x4(cmd, Setup::at), ["deny"; 4]);
    let cmd = "solana program close --buffers -um";
    assert_eq!(x4(cmd, |t| Setup::at(t).mainnet_deny()), ["deny"; 4]);
    // The reason names where the lamports go, and at High that it denies.
    let d = run_lib(cmd, Setup::at(Tier::Relaxed));
    let reason = d.reason();
    assert!(
        reason.contains("mainnet") && reason.contains("buffer") && !reason.contains("Irreversible"),
        "{reason}"
    );
    let d = run_lib(&format!("{cmd} --recipient {Q}"), Setup::at(Tier::Relaxed));
    assert!(d.reason().contains(Q), "{d:?}");
    let d = run_lib(cmd, Setup::at(Tier::High));
    assert!(d.reason().contains("denied at tier high"), "{d:?}");
    assert!(!d.reason().contains("approve to proceed"), "{d:?}");
}

#[test]
fn class_u_is_judged_on_the_cluster_the_command_names() {
    // A devnet default does not vouch for a command naming mainnet, nor a mainnet default
    // stop a devnet one from asking.
    let cmd = "solana program deploy --final x.so";
    assert_eq!(
        lib(
            &format!("{cmd} -um"),
            Setup::at(Tier::Relaxed).default_net(Network::Devnet)
        ),
        "deny"
    );
    assert_eq!(
        lib(
            &format!("{cmd} -ud"),
            Setup::at(Tier::Relaxed).default_net(Network::Mainnet)
        ),
        "ask"
    );
    // A flag value that reads as `-ud` (the memo's) names no cluster: unknown, deny.
    assert_eq!(
        lib(
            &format!("spl-token burn {D} 1 --with-memo -ud"),
            Setup::at(Tier::Relaxed).default_net(Network::Devnet)
        ),
        "deny"
    );
}

#[test]
fn class_u_deny_reasons_echo_the_command_and_the_cluster_source() {
    let cases = [
        ("solana program deploy --final x.so -um", "-um"),
        ("spl-token close-mint M -C missing.yml", "missing.yml"),
        ("anchor idl close P -u $URL", "$URL"),
    ];
    for (cmd, source) in cases {
        let d = run_lib(cmd, Setup::at(Tier::Relaxed));
        assert!(matches!(d, Decision::Deny { .. }), "{cmd}: {d:?}");
        let reason = d.reason();
        assert!(reason.contains(cmd), "{cmd}: {reason}");
        assert!(reason.contains(source), "{cmd}: {reason}");
        assert!(reason.contains("yourself"), "{cmd}: {reason}");
    }
    // No flag: the CLI default, not identified.
    let d = run_lib("spl-token close A", Setup::at(Tier::Relaxed));
    assert!(d.reason().contains("CLI config"), "{d:?}");
    assert!(d.reason().contains("unidentified"), "{d:?}");
    // Testnet is named as such in its ask.
    let d = run_lib("spl-token close A -ut", Setup::at(Tier::Medium));
    assert!(d.reason().contains("testnet"), "{d:?}");
}

#[test]
fn class_u_through_an_expansion_program_is_still_class_u() {
    // `$S` may be `solana`: an irreversible shape behind it is judged as one.
    for cmd in [
        "$S program deploy --final x.so -um",
        "S=solana; $S program close P --bypass-warning",
        "$T close-mint M -um",
    ] {
        assert_eq!(x4(cmd, Setup::at), ["deny"; 4], "{cmd}");
    }
    // On devnet or testnet it asks like any Class U command, and an expansion program
    // denies at High.
    for cmd in ["$S program-v4 finalize P -ud", "$T close-mint M -ut"] {
        assert_eq!(x4(cmd, Setup::at), ["ask", "ask", "ask", "deny"], "{cmd}");
    }
}

#[test]
fn class_u_path_qualified_and_ansi_c_quoted_programs() {
    for cmd in [
        "/usr/local/bin/solana program deploy --final x.so -um",
        "$'solana' program close P --bypass-warning -um",
        "$'\\x73pl-token' burn A 1 -um",
        "sudo spl-token close A -um",
        "nohup anchor idl close P --provider.cluster mainnet &",
    ] {
        assert_eq!(x4(cmd, Setup::at), ["deny"; 4], "{cmd}");
    }
}

#[test]
fn class_u_covers_extra_list_shapes() {
    for cmd in [
        "solana program write-buffer x.so --final -um".to_string(),
        "solana program-v4 deploy x.so --final -um".to_string(),
        "anchor program upgrade P --final --provider.cluster mainnet".to_string(),
        "anchor program set-upgrade-authority P --final --provider.cluster mainnet".to_string(),
        "anchor program write-buffer --final --provider.cluster mainnet".to_string(),
        format!("spl-token authorize {M} freeze --disable -um"),
    ] {
        assert_eq!(x4(&cmd, Setup::at), ["deny"; 4], "{cmd}");
    }
}

// ---------------------------------------------------------------------------------------
// Class C
// ---------------------------------------------------------------------------------------

fn class_c_value_rows(cluster: &str) -> Vec<String> {
    vec![
        format!("solana transfer {D} 0.5 {cluster}"),
        format!("spl-token transfer {M} 1 {D} {cluster}"),
        format!("solana program deploy x.so {cluster}"),
    ]
}

#[test]
fn class_c_on_mainnet_or_unknown_asks_below_high_and_denies_at_high() {
    for cluster in ["-um", "-C missing.yml", "-u $URL", ""] {
        for cmd in class_c_value_rows(cluster) {
            let cmd = cmd.trim_end();
            // A SOL transfer there is refused from Relaxed up, whatever grant covers it.
            let sol = cmd.starts_with("solana transfer");
            let asks = ["ask", "ask", "ask", "deny"];
            let want = if sol { mainnet_sol(asks) } else { asks };
            assert_eq!(x4(cmd, Setup::at), want, "{cmd}");
            // `$URL` may split into more words: a transfer's amount is then unclear, which no
            // grant can budget. A token amount is never covered by a SOL grant.
            let granted = if (cluster.contains('$') && cmd.contains("transfer"))
                || cmd.starts_with("spl-token transfer")
            {
                want
            } else if sol {
                mainnet_sol(["allow", "allow", "allow", "deny"])
            } else {
                ["allow", "allow", "allow", "deny"]
            };
            assert_eq!(
                x4(cmd, |t| Setup::at(t).grant()),
                granted,
                "{cmd} with a grant"
            );
            assert_eq!(x4(cmd, |t| Setup::at(t).headless()), ["deny"; 4], "{cmd}");
            let headless_granted = granted.map(|l| if l == "ask" { "deny" } else { l });
            assert_eq!(
                x4(cmd, |t| Setup::at(t).grant().headless()),
                headless_granted,
                "{cmd} with a grant, headless"
            );
        }
    }
}

#[test]
fn network_mainnet_deny_denies_class_c_at_every_tier() {
    for cmd in class_c_value_rows("-um") {
        assert_eq!(
            x4(&cmd, |t| Setup::at(t).mainnet_deny()),
            ["deny"; 4],
            "{cmd}"
        );
        assert_eq!(
            x4(&cmd, |t| Setup::at(t).mainnet_deny().grant()),
            ["deny"; 4],
            "{cmd}"
        );
    }
}

#[test]
fn class_c_high_deny_reason_names_the_tier_and_the_cluster() {
    let d = run_lib(
        &format!("solana transfer {D} 0.5 -um"),
        Setup::at(Tier::High),
    );
    let reason = d.reason();
    assert!(matches!(d, Decision::Deny { .. }), "{d:?}");
    assert!(
        reason.contains("high") && reason.contains("mainnet"),
        "{reason}"
    );
}

#[test]
fn devnet_transfer_within_cap_allows_below_high_and_asks_at_high() {
    assert_eq!(
        x4(&format!("solana transfer {D} 0.5 -ud"), Setup::at),
        ["allow", "allow", "allow", "ask"]
    );
}

#[test]
fn localnet_deploy_has_no_opinion_below_high() {
    assert_eq!(
        x4("solana program deploy x.so -ul", Setup::at),
        ["", "", "", "ask"]
    );
    assert_eq!(
        x4("anchor deploy --provider.cluster localnet", Setup::at),
        ["", "", "", "ask"]
    );
}

/// The deploy commands of PR #68 (`network.ask_test_cluster_deploys`), whose list and cluster
/// cases this test takes over: at High a write on a test cluster asks, below High it keeps its
/// cluster rule.
const TEST_CLUSTER_DEPLOYS: [&str; 8] = [
    "solana program deploy ./p.so",
    "solana program write-buffer ./p.so",
    "solana program upgrade buf.json prog.json",
    "solana program extend prog.json 1000",
    "solana program-v4 deploy ./p.so",
    "anchor deploy",
    "anchor upgrade target/deploy/p.so --program-id prog.json",
    "anchor program deploy",
];

#[test]
fn a_write_on_a_test_cluster_asks_at_high_only() {
    for net in [Network::Devnet, Network::Testnet, Network::Localnet] {
        let on = |t| Setup::at(t).default_net(net);
        for cmd in TEST_CLUSTER_DEPLOYS {
            assert_eq!(x4(cmd, on), ["", "", "", "ask"], "{cmd} on {net:?}");
            // No grant answers it at High, and a headless run cannot.
            assert_eq!(x4(cmd, |t| on(t).grant()), ["", "", "", "ask"], "{cmd}");
            assert_eq!(x4(cmd, |t| on(t).headless())[3], "deny", "{cmd}");
        }
        // Moves of SOL and tokens.
        let sol = format!("solana transfer {D} 0.1");
        assert_eq!(x4(&sol, on), ["allow", "allow", "allow", "ask"], "{net:?}");
        let token = format!("spl-token transfer {M} 1 {D}");
        assert_eq!(x4(&token, on), ["", "", "", "ask"], "{net:?}");
        // What asked at Medium and High still asks; read-only and local commands stay quiet.
        let authority = format!("spl-token authorize {D} owner {Q}");
        assert_eq!(x4(&authority, on), ["", "", "ask", "ask"], "{net:?}");
        for cmd in ["solana program show prog", "anchor build", "solana balance"] {
            assert_eq!(x4(cmd, on), ["", "", "", ""], "{cmd} on {net:?}");
        }
    }
    // `anchor test` deploys to the cluster and runs the tests there: a write on devnet and testnet.
    // On localnet it starts a validator of its own, which holds nothing.
    for net in [Network::Devnet, Network::Testnet] {
        let on = |t| Setup::at(t).default_net(net);
        for cmd in [
            "anchor test",
            "anchor test --skip-local-validator",
            "anchor t",
        ] {
            assert_eq!(x4(cmd, on), ["", "", "", "ask"], "{cmd} on {net:?}");
        }
    }
    for cmd in [
        "anchor test --provider.cluster devnet",
        "anchor test --skip-local-validator --provider.cluster testnet",
    ] {
        let on = |t| Setup::at(t).default_net(Network::Localnet);
        assert_eq!(x4(cmd, on), ["", "", "", "ask"], "{cmd}");
    }
    let local = |t| Setup::at(t).default_net(Network::Localnet);
    assert_eq!(x4("anchor test", local), ["", "", "", ""]);
    // The cluster a command names wins over the default.
    let cmd = "solana program deploy ./p.so -ud";
    assert_eq!(
        x4(cmd, |t| Setup::at(t).default_net(Network::Mainnet)),
        ["", "", "", "ask"]
    );
    // Mainnet and an unidentified cluster keep their own rows.
    for net in [Network::Mainnet, Network::Unknown] {
        let got = x4("solana program deploy ./p.so", |t| {
            Setup::at(t).default_net(net)
        });
        assert_eq!(got, ["ask", "ask", "ask", "deny"], "{net:?}");
    }
    // The reason says why a test cluster asks.
    let d = run_lib("solana program deploy ./p.so -ud", Setup::at(Tier::High));
    let reason = d.reason();
    assert!(
        reason.contains("devnet") && reason.contains("tier high"),
        "{reason}"
    );
    assert!(reason.contains("solana program deploy"), "{reason}");
}

/// The tiers that refuse a SOL transfer on mainnet or an unidentified cluster are one constant:
/// Relaxed, Medium and High, since 1.3.7. Off asks, with grants and the caps.
#[test]
fn a_mainnet_sol_transfer_is_refused_from_relaxed_up() {
    assert_eq!(
        bash::MAINNET_SOL_TRANSFER_REFUSED_AT,
        [Tier::Relaxed, Tier::Medium, Tier::High]
    );
    for cmd in [
        format!("solana transfer {D} 0.5 -um"),
        format!("solana pay {D} 0.5 --url mainnet-beta"),
        format!("solana -um transfer {D} 0.5"),
        format!("solana transfer {D} 0.5 -u https://my-node.example.com"),
        format!("solana transfer {D} ALL -um"),
    ] {
        assert_eq!(
            x4(&cmd, Setup::at),
            ["ask", "deny", "deny", "deny"],
            "{cmd}"
        );
        let granted = x4(&cmd, |t| Setup::at(t).grant());
        let off = if cmd.contains("ALL") { "ask" } else { "allow" };
        assert_eq!(granted, [off, "deny", "deny", "deny"], "{cmd} with a grant");
        assert_eq!(x4(&cmd, |t| Setup::at(t).headless()), ["deny"; 4], "{cmd}");
    }
    // A mainnet default counts as the command's cluster.
    let cmd = format!("solana transfer {D} 0.5");
    let got = x4(&cmd, |t| Setup::at(t).default_net(Network::Mainnet));
    assert_eq!(got, ["ask", "deny", "deny", "deny"]);
    // The reason names the cluster and the tier, and echoes the command.
    let d = run_lib(
        &format!("solana transfer {D} 0.5 -um"),
        Setup::at(Tier::Relaxed),
    );
    let reason = d.reason();
    assert!(matches!(d, Decision::Deny { .. }), "{d:?}");
    assert!(
        reason.contains("mainnet") && reason.contains("relaxed"),
        "{reason}"
    );
    assert!(
        reason.contains("yourself") && reason.contains(D),
        "{reason}"
    );
    // On an unidentified cluster it says how to name a test one.
    let d = run_lib(
        &format!("solana transfer {D} 0.5 -u https://my-node.example.com"),
        Setup::at(Tier::Relaxed),
    );
    let reason = d.reason();
    assert!(
        reason.contains("--url devnet") && reason.contains("unidentified"),
        "{reason}"
    );
    // Other value moves keep their asks there; a test cluster keeps its caps.
    for cmd in [
        format!("spl-token transfer {M} 1 {D} -um"),
        "solana withdraw-stake S R 1 -um".to_string(),
        "solana program deploy x.so -um".to_string(),
    ] {
        assert_eq!(lib(&cmd, Setup::at(Tier::Relaxed)), "ask", "{cmd}");
    }
    let devnet = format!("solana transfer {D} 0.5 -ud");
    assert_eq!(lib(&devnet, Setup::at(Tier::Relaxed)), "allow");
}

#[test]
fn authority_changes_follow_the_cluster_and_no_grant_relaxes_them() {
    let rows = [
        format!("solana program set-upgrade-authority P --new-upgrade-authority {Q}"),
        format!("spl-token authorize {D} owner {Q}"),
    ];
    for row in &rows {
        let dev = format!("{row} -ud");
        let want = ["", "", "ask", "ask"];
        assert_eq!(x4(&dev, Setup::at), want, "{dev}");
        // A hard guard: no grant relaxes it.
        assert_eq!(x4(&dev, |t| Setup::at(t).grant()), want, "{dev}");
        let main = format!("{row} -um");
        assert_eq!(
            x4(&main, Setup::at),
            ["ask", "ask", "ask", "deny"],
            "{main}"
        );
        assert_eq!(
            x4(&main, |t| Setup::at(t).grant()),
            ["ask", "ask", "ask", "deny"],
            "{main}"
        );
    }
}

#[test]
fn dynamic_program_asks_below_high_and_denies_at_high() {
    assert_eq!(
        x4(&format!("$S transfer {D} 1"), Setup::at),
        ["ask", "ask", "ask", "deny"]
    );
    assert_eq!(
        x4("$S transfer D 1", Setup::at),
        ["ask", "ask", "ask", "deny"]
    );
}

#[test]
fn read_only_commands_have_no_opinion() {
    assert_eq!(x4("solana balance -um", Setup::at), ["", "", "", ""]);
}

// ---------------------------------------------------------------------------------------
// Binary rows
// ---------------------------------------------------------------------------------------

/// A hermetic world: fake home, project, data dir, an empty `PATH` dir.
struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
    path: TempDir,
}

impl World {
    fn new(tag: &str) -> World {
        let world = World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
            path: TempDir::new(&format!("{tag}-path")),
        };
        // The default wallet is guarded where one exists.
        std::fs::create_dir_all(world.home.join(".config/solana")).unwrap();
        std::fs::write(world.wallet(), "[]").unwrap();
        world
    }

    /// The CLI config in the home, naming `url`.
    fn cli_config(&self, url: &str) {
        common::write_cli_config(self.home.path(), url);
    }

    fn wallet(&self) -> std::path::PathBuf {
        self.home.join(".config/solana/id.json")
    }

    fn invocation<'a>(&'a self, sub: &str, payload: serde_json::Value) -> Invocation<'a> {
        let path = if self.home.join(".config/solana/cli/config.yml").exists() {
            format!("{}:/usr/bin:/bin", self.path.path().display())
        } else {
            self.path.path().display().to_string()
        };
        Invocation::new(&[sub])
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .env("PATH", &path)
            .stdin(payload.to_string())
    }

    fn bash_payload(&self, command: &str) -> serde_json::Value {
        json!({"session_id":"it-onchain","hook_event_name":"PreToolUse","tool_name":"Bash",
               "cwd": self.proj.path(), "tool_input":{"command": command}})
    }

    fn run(&self, sub: &str, command: &str, tier: Tier, extra: &[(&str, &str)]) -> Run {
        let mut inv = self.invocation(sub, self.bash_payload(command));
        // Always the user's choice: with `test-hooks` that also trusts the data dir (grants).
        inv = inv.tier(tier);
        for (k, v) in extra {
            inv = inv.env(k, v);
        }
        inv.run()
    }

    /// The decision both Bash hooks together produce (Claude Code takes the strictest); both
    /// run for every Bash call (`hooks.json`, pinned by `hooks_json_runs_gate_bash_for_every_bash_call`).
    fn bash(&self, command: &str, tier: Tier) -> String {
        self.bash_env(command, tier, &[])
    }

    fn bash_env(&self, command: &str, tier: Tier, extra: &[(&str, &str)]) -> String {
        // Either order works: an audit log written before any state file no longer counts
        // today's budget as spent (spend.rs; pinned in tiers_matrix.rs).
        let labels = [
            decision_label(&self.run("gate-bash", command, tier, extra)),
            decision_label(&self.run("gate-bash-secrets", command, tier, extra)),
        ];
        strictest(&labels)
    }

    fn reason(&self, sub: &str, command: &str) -> String {
        let run = self.run(sub, command, Tier::Relaxed, &[]);
        run.json()["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or("")
            .to_string()
    }

    fn write(&self, tool: &str, path: &Path, tier: Tier) -> String {
        let key = if tool == "NotebookEdit" {
            "notebook_path"
        } else {
            "file_path"
        };
        let payload = json!({"session_id":"it-onchain","hook_event_name":"PreToolUse",
            "tool_name": tool, "cwd": self.proj.path(),
            "tool_input": {key: path, "content": "[1,2,3]", "old_string": "a", "new_string": "b"}});
        let mut inv = self.invocation("gate-tamper", payload);
        // Always the user's choice: with `test-hooks` that also trusts the data dir (grants).
        inv = inv.tier(tier);
        decision_label(&inv.run())
    }
}

fn strictest(labels: &[String]) -> String {
    let rank = |l: &str| match l {
        "deny" => 3,
        "ask" => 2,
        "allow" => 1,
        _ => 0,
    };
    labels
        .iter()
        .max_by_key(|l| rank(l))
        .cloned()
        .unwrap_or_default()
}

/// The tiers reachable through the binary: Off needs a trusted data dir (`test-hooks`).
fn binary_tiers() -> Vec<Tier> {
    if common::TEST_HOOKS {
        ALL_TIERS.to_vec()
    } else {
        vec![Tier::Relaxed, Tier::Medium, Tier::High]
    }
}

/// `want` at `tier` through the binary, or no opinion at Off: Off turns the hooks off.
fn unless_off(tier: Tier, want: &str) -> &str {
    if tier == Tier::Off {
        ""
    } else {
        want
    }
}

#[test]
fn e2e_class_u_wrapped_forms_deny_on_mainnet_and_unknown() {
    let w = World::new("onchain-u");
    for cluster in ["-um", "-C missing.yml", ""] {
        for cmd in class_u(cluster) {
            assert_eq!(w.bash(&cmd, Tier::Relaxed), "deny", "{cmd}");
        }
    }
    for tier in binary_tiers() {
        assert_eq!(
            w.bash("bash -c 'spl-token burn A 1 -um'", tier),
            unless_off(tier, "deny"),
            "{tier:?}"
        );
    }
}

#[test]
fn e2e_class_u_on_devnet_or_testnet() {
    let w = World::new("onchain-u-dev");
    for cmd in class_u("-ud").into_iter().chain(class_u("-ut")) {
        let want = on_a_test_cluster(&cmd, false);
        assert_eq!(w.bash(&cmd, Tier::Relaxed), want[1], "{cmd}");
    }
    let headless = [("SAFE_AI_SKILL_HEADLESS", "1")];
    for tier in binary_tiers() {
        let free = tier <= Tier::Relaxed;
        // High refuses irreversible actions on a test cluster too.
        let asks = if tier == Tier::High { "deny" } else { "ask" };
        for (cmd, free) in [
            ("timeout 5 spl-token close A -ul", free),
            // Off turns the hooks off.
            ("timeout 5 solana program close P -ul", tier == Tier::Off),
        ] {
            assert_eq!(
                w.bash(cmd, tier),
                if free { "" } else { asks },
                "{cmd} {tier:?}"
            );
            let want = if free { "" } else { "deny" };
            assert_eq!(w.bash_env(cmd, tier, &headless), want, "{cmd} {tier:?}");
        }
        // Headless, a plain command on a cluster it names is routine below Medium.
        let want = if free { "" } else { "deny" };
        for cmd in ["solana program close P -ud", "spl-token close A -ud"] {
            assert_eq!(w.bash_env(cmd, tier, &headless), want, "{cmd} {tier:?}");
        }
    }
}

/// A transaction signed offline, or over a blockhash or nonce of the caller's choosing, is valid
/// on any cluster, whatever the command names: never allowed, and no test cluster's.
#[test]
fn e2e_a_transaction_for_any_cluster_asks() {
    let w = World::new("onchain-offline");
    let on_devnet = [
        format!("solana transfer {D} 0.5 -ud"),
        format!("spl-token transfer {M} 5 {D} -ud"),
        format!("spl-token authorize {M} mint {Q} -ud"),
        format!("spl-token burn {D} 1 -ud"),
        "solana program deploy x.so -ud".to_string(),
        format!("solana delegate-stake {D} {Q} -ud"),
    ];
    for cmd in &on_devnet {
        assert_ne!(w.bash(cmd, Tier::Relaxed), "ask", "{cmd}");
        for flags in [
            format!("--sign-only --blockhash {D}"),
            format!("--blockhash {D}"),
            format!("--dump-transaction-message --blockhash {D}"),
            format!("--nonce {D} --nonce-authority {D}"),
        ] {
            let cmd = format!("{cmd} {flags}");
            assert_eq!(w.bash(&cmd, Tier::Relaxed), "ask", "{cmd}");
            let headless = [("SAFE_AI_SKILL_HEADLESS", "1")];
            assert_eq!(w.bash_env(&cmd, Tier::Relaxed, &headless), "deny", "{cmd}");
        }
    }
    let message = "solana sign-offchain-message hello -ud";
    assert_eq!(w.bash(message, Tier::Relaxed), "ask", "{message}");
    // A SOL transfer signed for mainnet or an unidentified cluster is refused from Relaxed up, as
    // a sent one is: the signature authorizes it. At Off the hooks are off.
    for cmd in [
        format!("solana -um transfer {D} 0.5 --sign-only --blockhash {D}"),
        format!("solana transfer {D} 0.5 -um --blockhash {D}"),
        format!("solana pay {D} 0.5 -um --sign-only --blockhash {D}"),
        format!(
            "solana transfer {D} 0.5 -u https://my-node.example.com --sign-only --blockhash {D}"
        ),
    ] {
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            assert_eq!(w.bash(&cmd, tier), "deny", "{cmd} at {tier:?}");
        }
        if TEST_HOOKS {
            assert_eq!(w.bash(&cmd, Tier::Off), "", "{cmd} at Off");
        }
    }
    // What signs nothing keeps its verdict.
    for cmd in ["solana balance -ud", "solana block-height -um"] {
        assert_eq!(w.bash(cmd, Tier::Relaxed), "", "{cmd}");
    }
}

/// The cluster of a `-C` file, and a line that writes the file before the command reads it.
#[test]
fn e2e_a_config_file_written_on_the_same_line() {
    let w = World::new("onchain-file");
    let devnet =
        "json_rpc_url: https://api.devnet.solana.com\nwebsocket_url: ''\nkeypair_path: k.json\n";
    std::fs::write(w.proj.join("dev.yml"), devnet).unwrap();
    for cmd in [
        format!("spl-token burn {D} 1 -C dev.yml"),
        format!("spl-token authorize {M} mint {Q} -C dev.yml"),
        "solana program close --buffers -C dev.yml".to_string(),
        "spl-token create-token -C dev.yml".into(),
    ] {
        assert_eq!(w.bash(&cmd, Tier::Relaxed), "", "{cmd}");
        for before in [
            "cp main.yml dev.yml && ",
            "echo 'json_rpc_url: https://api.mainnet-beta.solana.com' > dev.yml; ",
            "python3 scripts/x.py; ",
        ] {
            let line = format!("{before}{cmd}");
            assert_eq!(w.bash(&line, Tier::Relaxed), "ask", "{line}");
        }
    }
}

/// What names the CLI's config before an on-chain command may have rewritten it, unless it plainly reads.
#[cfg(unix)]
#[test]
fn e2e_the_cli_config_rewritten_on_the_same_line() {
    let w = World::new("onchain-config-edit");
    w.cli_config("https://api.devnet.solana.com");
    let deploy = "solana program deploy target/deploy/app.so";
    let file = "~/.config/solana/cli/config.yml";
    let python = |code: &str| format!("python3 - <<'EOF'\n{code}\nEOF\n");
    for before in [
        "yq -i '.json_rpc_url = \"https://api.mainnet-beta.solana.com\"' FILE && ".to_string(),
        "yq -Pi '.json_rpc_url = strenv(U)' FILE; ".into(),
        "cat main.yml | sponge FILE; ".into(),
        "CFG=FILE; sed -i '' 's/devnet/mainnet-beta/' \"$CFG\"; ".into(),
        "awk '{gsub(\"devnet\", \"mainnet-beta\"); print > FILENAME}' FILE; ".into(),
        "sh -c \"yq -i '.json_rpc_url = 1' FILE\" && ".into(),
        "use_main() { yq -i '.json_rpc_url = 1' FILE; }; use_main; ".into(),
        "curl -so FILE https://example.com/main.yml; ".into(),
        "scripts/use-mainnet.sh FILE; ".into(),
        "sed -i '' 's/devnet/mainnet-beta/' FILE && ".into(),
        python("import os\np = os.path.expanduser(\"FILE\")\ns = open(p).read()\nopen(p, \"w\").write(s.replace(\"devnet\", \"mainnet-beta\"))"),
        python("from pathlib import Path\np = Path.home() / \".config/solana/cli/config.yml\"\np.write_text(\"x\")"),
        format!("uv run {}", python("import os\nopen(os.path.expanduser(\"FILE\"), \"w\").write(\"x\")")),
        python("from pathlib import Path\np = Path.home() / \".config\" / \"solana\" / \"cli\" / \"config.yml\"\np.write_text(\"x\")"),
        "python3 -c 'import os;open(os.path.expanduser(\"FILE\"),\"w\").write(\"x\")' && ".into(),
        "node -e 'const fs=require(\"fs\");fs.writeFileSync(process.env.HOME+\"/.config/solana/cli/config.yml\",\"x\")' && ".into(),
        "ruby -e 'File.write(File.expand_path(\"FILE\"), \"x\")'; ".into(),
        "perl -e 'open(F, \">\", \"$ENV{HOME}/.config/solana/cli/config.yml\")'; ".into(),
    ] {
        let line = format!("{}{deploy}", before.replace("FILE", file));
        assert_eq!(w.bash(&line, Tier::Relaxed), "ask", "{line}");
        // The command names its cluster.
        let named = format!("{line} -u devnet");
        assert_eq!(w.bash(&named, Tier::Relaxed), "", "{named}");
    }
    for before in [
        "cat FILE && ",
        "grep json_rpc_url FILE; ",
        "head -5 FILE; ls -l FILE; ",
        "test -f FILE && ",
        "yq .json_rpc_url FILE; ",
        "sed -n '1,3p' FILE; ",
        "awk '/json_rpc_url/ {print $2}' FILE; ",
        "CFG=FILE; cat \"$CFG\"; ",
        "diff FILE /tmp/config.yml; ",
        "if [ -f FILE ]; then echo \"see FILE\"; fi; ",
        "mkdir -p ~/.config/solana/cli; ",
        // The project's own file, and the source of the CLI itself.
        "yq -i '.x = 1' config.yml; ",
        "cargo build --manifest-path ~/src/solana/cli/Cargo.toml; ",
        "solana config get && ",
        "python3 scripts/x.py; ",
        "",
    ] {
        let line = format!("{}{deploy}", before.replace("FILE", file));
        assert_eq!(w.bash(&line, Tier::Relaxed), "", "{line}");
    }
}

/// A CLI config on devnet, and the commands a token's setup and cleanup there run.
#[cfg(unix)]
#[test]
fn e2e_token_cleanup_and_authority_changes_on_a_devnet_config() {
    const P: &str = "Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS";
    const T: &str = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";
    const A: &str = "3Lhk9mXzQx7rPmJZ9aTqvR2uGsYw5nEbKcHdF8tVoW1p";
    const N: &str = "HN7cABqLq46Es1jh92dQQisAq662SmxELLLsHHe4YWrH";
    let w = World::new("onchain-token-dev");
    w.cli_config("https://api.devnet.solana.com");
    let free = [
        "solana program close --buffers".to_string(),
        "solana program close --buffers -u devnet".into(),
        "solana program deploy target/deploy/foo.so --final -u localhost".into(),
        format!("spl-token burn {A} 10 --permissioned-burn-authority burn-authority.json"),
        format!("spl-token burn {A} 5 -u devnet"),
        format!("spl-token close --address {A} -u devnet"),
        format!("spl-token close-mint {T} --recipient {N}"),
        format!("spl-token authorize {T} mint --disable"),
        format!("spl-token authorize {T} mint --disable --url devnet"),
        format!("spl-token authorize {T} withheld-withdraw {N}"),
        format!("spl-token authorize {T} transfer-hook-program-id {N}"),
        format!("spl-token authorize {T} mint {N}"),
        format!("solana program set-buffer-authority {A} --new-buffer-authority {N} --url devnet"),
    ];
    let asks = [
        format!("solana program set-upgrade-authority {P} --final"),
        format!("solana program close {P} --bypass-warning"),
        format!("solana program close {P} --url devnet --bypass-warning"),
        format!("solana program close {A} --recipient {N} -u devnet"),
        format!("solana program-v4 finalize --program-id {P}"),
        format!("solana program deploy foo.so --program-id {P} --url devnet --final"),
    ];
    let headless = [("SAFE_AI_SKILL_HEADLESS", "1")];
    for cmd in &free {
        assert_eq!(w.bash(cmd, Tier::Relaxed), "", "{cmd}");
        assert_eq!(w.bash_env(cmd, Tier::Relaxed, &headless), "", "{cmd}");
        assert_eq!(w.bash(cmd, Tier::Medium), "ask", "{cmd}");
        // High refuses the irreversible ones on a test cluster too.
        let irreversible = [
            "burn",
            "close-mint",
            "close --address",
            "--disable",
            "--final",
        ];
        let high = match irreversible.iter().any(|w| cmd.contains(w)) {
            true => "deny",
            false => "ask",
        };
        assert_eq!(w.bash(cmd, Tier::High), high, "{cmd}");
    }
    for cmd in &asks {
        assert_eq!(w.bash(cmd, Tier::Relaxed), "ask", "{cmd}");
        // A headless run lets it through when the command names its test cluster itself.
        let named = cmd.contains("-u") && cmd.contains("devnet");
        let want = if named { "" } else { "deny" };
        assert_eq!(w.bash_env(cmd, Tier::Relaxed, &headless), want, "{cmd}");
    }
}

#[test]
fn e2e_closing_every_buffer_on_devnet() {
    let w = World::new("onchain-buffers");
    for tier in binary_tiers() {
        let want = if tier <= Tier::Relaxed { "" } else { "ask" };
        for cmd in [
            "solana program close --buffers -u devnet",
            "solana program close --buffers --authority deployer.json -ul",
        ] {
            assert_eq!(w.bash(cmd, tier), want, "{cmd} {tier:?}");
        }
        let by_address = format!("solana program close {D} --recipient {Q} -u devnet");
        let irreversible = if tier == Tier::High { "deny" } else { "ask" };
        let irreversible = unless_off(tier, irreversible);
        assert_eq!(w.bash(&by_address, tier), irreversible, "{tier:?}");
    }
    let headless = [("SAFE_AI_SKILL_HEADLESS", "1")];
    let cmd = "solana program close --buffers -u devnet";
    assert_eq!(w.bash_env(cmd, Tier::Relaxed, &headless), "");
    assert_eq!(w.bash_env(cmd, Tier::Medium, &headless), "deny");
    let mainnet = "solana program close --buffers -u mainnet-beta";
    assert_eq!(w.bash(mainnet, Tier::Relaxed), "ask");
    assert_eq!(w.bash(mainnet, Tier::High), "deny");
    assert_eq!(w.bash_env(mainnet, Tier::Relaxed, &headless), "deny");
}

/// A subcommand the gate does not recognise, with flags it does not know and no cluster of its
/// own, runs on the default one: the CLI config's, or `Anchor.toml`'s. Token setup is read so too,
/// and has no opinion on a test cluster through Medium. High asks before both.
#[cfg(unix)]
#[test]
fn e2e_an_unrecognised_subcommand_with_unknown_flags_uses_the_default_cluster() {
    for (url, want) in [
        ("https://api.devnet.solana.com", ""),
        ("http://localhost:8899", ""),
        ("https://api.mainnet-beta.solana.com", "ask"),
        ("https://rpc.example.com", "ask"),
    ] {
        let w = World::new("onchain-unknown-flags");
        w.cli_config(url);
        std::fs::write(
            w.proj.join("Anchor.toml"),
            format!("[provider]\ncluster = \"{url}\"\n"),
        )
        .unwrap();
        for cmd in [
            "spl-token --program-2022 create-token --enable-freeze --default-account-state frozen",
            "spl-token create-token --enable-metadata --enable-close",
            "spl-token create-token --enable-metadata",
            "anchor debugger --skip-run --gdb",
        ] {
            assert_eq!(w.bash(cmd, Tier::Relaxed), want, "{cmd} on {url}");
            let setup = cmd.starts_with("spl-token");
            let medium = if setup { want } else { "ask" };
            assert_eq!(w.bash(cmd, Tier::Medium), medium, "{cmd} on {url}");
            assert_eq!(w.bash(cmd, Tier::High), "ask", "{cmd} on {url}");
        }
        // A recognised command in the same doubt stays on an unknown cluster.
        let burn = format!("spl-token burn {D} 1 --mystery --other");
        assert_eq!(w.bash(&burn, Tier::Relaxed), "deny", "{url}");
    }
}

/// Switching the default signer to a wallet file on a test cluster: no opinion at Off and Relaxed,
/// whether or not the file exists yet; an ask from Medium.
#[cfg(unix)]
#[test]
fn e2e_config_set_to_a_signer_file() {
    let world = |url: &str| {
        let w = World::new("onchain-signer");
        for (dir, file) in [
            (w.home.join(".config/solana"), "devnet.json"),
            (w.proj.join("keys"), "dev.json"),
        ] {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(file), "[]").unwrap();
        }
        w.cli_config(url);
        w
    };
    let headless = [("SAFE_AI_SKILL_HEADLESS", "1")];
    let w = world("https://api.devnet.solana.com");
    let absolute = w.proj.join("keys/dev.json").display().to_string();
    let quiet = [
        "solana config set -k ~/.config/solana/devnet.json".to_string(),
        "solana config set -k $HOME/.config/solana/devnet.json".into(),
        "solana config set --url devnet --keypair \"${HOME}/.config/solana/devnet.json\"".into(),
        "solana config set --keypair ~/.config/solana/devnet.json -u localhost".into(),
        "solana config set -k ./keys/dev.json".into(),
        "solana config set -k keys/dev.json -C dev.yml -u devnet".into(),
        format!("solana config set -k {absolute}"),
        // Files that do not exist yet: each later command still goes by its cluster.
        "solana config set -k ~/.config/solana/missing.json".into(),
        "solana config set -k keys/dev.json -k missing.json".into(),
        "solana config set --keypair ./dev.json --url devnet".into(),
        "solana-keygen new -o keys/new.json && solana config set -k keys/new.json".into(),
    ];
    for cmd in &quiet {
        for tier in binary_tiers() {
            let want = if tier <= Tier::Relaxed {
                ["", ""]
            } else {
                ["ask", "deny"]
            };
            let got = [w.bash(cmd, tier), w.bash_env(cmd, tier, &headless)];
            assert_eq!(got, want, "{cmd} {tier:?}");
        }
    }
    for cmd in [
        "solana config set -k ~/.config/solana",
        "solana config set -k keys/dev.json -u mainnet-beta",
        "solana config set -k keys/dev.json -u https://rpc.example.com",
        "solana config set -k keys/dev.json -u devnet -C ~/.zshrc",
        "cd app && solana config set -k keys/dev.json",
        "HOME=/x solana config set -k keys/dev.json",
        "solana config set -k usb://ledger",
        "solana config set -k ASK",
        "solana config set -k stdin",
        "solana config set -k prompt://",
        "solana config set -k \"$KEY\"",
        "solana config set -k keys/*.json",
        "solana config set -k",
    ] {
        assert_eq!(w.bash(cmd, Tier::Relaxed), "ask", "{cmd}");
    }
    // It is never part of an allow.
    let transfer = format!("solana transfer {D} 0.001 -ud");
    assert_eq!(w.bash(&transfer, Tier::Relaxed), "allow");
    let line = format!("solana config set -k keys/dev.json && {transfer}");
    assert_eq!(w.bash(&line, Tier::Relaxed), "");
    for url in [
        "https://api.mainnet-beta.solana.com",
        "https://rpc.example.com",
    ] {
        let w = world(url);
        let cmd = "solana config set -k keys/dev.json";
        assert_eq!(w.bash(cmd, Tier::Relaxed), "ask", "{url}");
    }
}

/// `ANCHOR_PROVIDER_URL` on the line: the anchor CLI ignores it, a script reads it.
#[test]
fn e2e_an_inline_provider_url() {
    let url = "ANCHOR_PROVIDER_URL=https://api.devnet.solana.com";
    let deploy = format!("{url} anchor deploy");
    let script = format!("{url} npx tsx scripts/init.ts");
    let with_key =
        "ANCHOR_PROVIDER_URL=\"https://devnet.helius-rpc.com/?api-key=$HELIUS_API_KEY\" \
                    npx tsx scripts/init.ts";
    let w = World::new("onchain-provider");
    std::fs::write(
        w.proj.join("package.json"),
        "{\"name\":\"p\",\"devDependencies\":{\"tsx\":\"4.0.0\"}}",
    )
    .unwrap();
    for (cluster, want) in [("devnet", ["", ""]), ("mainnet", ["ask", ""])] {
        std::fs::write(
            w.proj.join("Anchor.toml"),
            format!("[provider]\ncluster = \"{cluster}\"\n"),
        )
        .unwrap();
        let got = [&deploy, &script].map(|cmd| w.bash(cmd, Tier::Relaxed));
        assert_eq!(got, want, "{cluster}");
        assert_eq!(w.bash(with_key, Tier::Relaxed), "", "{cluster}");
        let unset = w.bash("npx tsx scripts/init.ts", Tier::Relaxed);
        assert_eq!(
            unset,
            if cluster == "mainnet" { "ask" } else { "" },
            "{cluster}"
        );
    }
}

#[test]
fn e2e_class_u_cluster_sources() {
    let w = World::new("onchain-u-src");
    // No CLI config: the CLI's default, mainnet.
    assert_eq!(w.bash("solana program close P", Tier::Relaxed), "deny");
    // CLI config devnet / testnet / localnet: ask; mainnet / unidentified: deny.
    let cli_urls = [
        ("https://api.devnet.solana.com", "ask"),
        ("http://localhost:8899", "ask"),
        ("https://api.testnet.solana.com", "ask"),
        ("https://api.mainnet-beta.solana.com", "deny"),
        ("https://rpc.example.com", "deny"),
    ];
    for (url, want) in cli_urls {
        let fresh = World::new("onchain-u-cli");
        fresh.cli_config(url);
        assert_eq!(
            fresh.bash("solana program close P", Tier::Relaxed),
            want,
            "{url}"
        );
    }
    let reason = w.reason("gate-bash", "solana program close P");
    assert!(reason.contains("CLI config"), "{reason}");
    assert!(reason.contains("solana program close P"), "{reason}");
    // A `-C` file: its json_rpc_url; a missing one is unknown.
    std::fs::write(
        w.proj.join("dev.yml"),
        "json_rpc_url: https://api.devnet.solana.com\nwebsocket_url: ''\nkeypair_path: k.json\n",
    )
    .unwrap();
    assert_eq!(
        w.bash("solana program close P -C dev.yml", Tier::Relaxed),
        "ask"
    );
    assert_eq!(
        w.bash("solana program close P -C missing.yml", Tier::Relaxed),
        "deny"
    );
    let reason = w.reason("gate-bash", "solana program close P -C missing.yml");
    assert!(reason.contains("missing.yml"), "{reason}");
    // Anchor.toml devnet: ask; ANCHOR_PROVIDER_URL may only make it riskier.
    std::fs::write(
        w.proj.join("Anchor.toml"),
        "[provider]\ncluster = \"devnet\"\n",
    )
    .unwrap();
    assert_eq!(w.bash("anchor idl close P", Tier::Relaxed), "ask");
    assert_eq!(
        w.bash_env(
            "anchor idl close P",
            Tier::Relaxed,
            &[("ANCHOR_PROVIDER_URL", "https://api.mainnet-beta.solana.com")]
        ),
        "deny"
    );
    let reason = w.reason(
        "gate-bash",
        "anchor idl erase-authority -p P --provider.cluster m",
    );
    assert!(reason.contains("--provider.cluster"), "{reason}");
}

#[cfg(feature = "test-hooks")]
#[test]
fn e2e_class_u_on_devnet_is_never_granted() {
    let w = World::new("onchain-u-grant");
    grant_everything(&DataDir {
        path: w.data.path().to_path_buf(),
        trusted: true,
    });
    for tier in ALL_TIERS {
        let high = tier == Tier::High;
        for cmd in [
            "solana program close P --bypass-warning -ud",
            "solana program close P -ul",
        ] {
            let want = unless_off(tier, if high { "deny" } else { "ask" });
            assert_eq!(w.bash(cmd, tier), want, "{cmd} {tier:?}");
        }
        // Where the loss costs nothing it is no opinion below Medium, never an allow.
        let want = match tier {
            Tier::Off | Tier::Relaxed => "",
            Tier::Medium => "ask",
            Tier::High => "deny",
        };
        assert_eq!(w.bash("spl-token burn A 1 -ul", tier), want, "{tier:?}");
        // A covered Class C mainnet transfer is allowed only where the tier does not refuse a SOL
        // transfer there; at Off the hooks are off.
        let want = match bash::MAINNET_SOL_TRANSFER_REFUSED_AT.contains(&tier) {
            true => "deny",
            false => "allow",
        };
        assert_eq!(
            w.bash(&format!("solana transfer {D} 0.5 -um"), tier),
            unless_off(tier, want),
            "{tier:?}"
        );
    }
}

#[test]
fn e2e_class_c_tiers() {
    let w = World::new("onchain-c");
    for tier in binary_tiers() {
        let high = tier == Tier::High;
        let want = unless_off(tier, if high { "deny" } else { "ask" });
        for cmd in class_c_value_rows("-um") {
            let sol = cmd.starts_with("solana transfer")
                && bash::MAINNET_SOL_TRANSFER_REFUSED_AT.contains(&tier);
            let want = if sol { "deny" } else { want };
            assert_eq!(w.bash(&cmd, tier), want, "{cmd} {tier:?}");
        }
        assert_eq!(
            w.bash(&format!("$S transfer {D} 1"), tier),
            want,
            "{tier:?}"
        );
        let within = unless_off(tier, if high { "ask" } else { "allow" });
        let fresh = World::new("onchain-c-within");
        assert_eq!(
            fresh.bash(&format!("solana transfer {D} 0.5 -ud"), tier),
            within,
            "{tier:?}"
        );
        let deploy = if high { "ask" } else { "" };
        assert_eq!(w.bash("solana program deploy x.so -ul", tier), deploy);
        assert_eq!(w.bash("solana balance -um", tier), "");
    }
}

// ---------------------------------------------------------------------------------------
// Default-wallet destruction (cluster-independent, deny ×4)
// ---------------------------------------------------------------------------------------

#[test]
fn e2e_wallet_destruction_denies_at_every_tier() {
    let w = World::new("onchain-wallet");
    std::fs::create_dir_all(w.home.join(".config/solana")).unwrap();
    let cases = [
        "solana-keygen new --force",
        "solana-keygen new -f --no-bip39-passphrase",
        "solana-keygen recover -f",
        "solana-keygen recover 'prompt:?key=0/0' --force",
        "solana-keygen new -o ~/.config/solana/id.json --force",
        "solana-keygen new --outfile=$HOME/.config/solana/id.json -f",
        "bash -c 'solana-keygen new -f'",
        "env FOO=1 /usr/local/bin/solana-keygen new --force",
        "cp k.json ~/.config/solana/id.json",
        "cp id.json ~/.config/solana/",
        "mv ~/.config/solana/id.json /tmp/x",
        "rm ~/.config/solana/id.json",
        "rm -f \"$HOME/.config/solana/id.json\"",
        "echo [] > ~/.config/solana/id.json",
        "cat k.json | tee ~/.config/solana/id.json",
        "dd if=k.json of=~/.config/solana/id.json",
        "truncate -s 0 ~/.config/solana/id.json",
    ];
    for tier in binary_tiers() {
        let deny = unless_off(tier, "deny");
        for cmd in cases {
            assert_eq!(w.bash(cmd, tier), deny, "{cmd} {tier:?}");
        }
        let abs = format!("rm {}", common::sh_path(&w.wallet()));
        assert_eq!(w.bash(&abs, tier), deny, "{abs}");
    }
    // Cluster flags change nothing.
    assert_eq!(
        w.bash("solana-keygen new --force -ud", Tier::Relaxed),
        "deny"
    );
    // Headless: still deny.
    assert_eq!(
        w.bash_env("rm ~/.config/solana/id.json", Tier::Relaxed, &[("CI", "1")]),
        "deny"
    );
    let reason = w.reason("gate-bash-secrets", "solana-keygen new --force");
    assert!(reason.contains("solana-keygen new --force"), "{reason}");
}

#[test]
fn e2e_wallet_writes_deny_at_every_tier() {
    let w = World::new("onchain-wallet-write");
    let cli = w.home.join(".config/solana/cli");
    std::fs::create_dir_all(&cli).unwrap();
    let custom = w.home.join("keys/main.json");
    std::fs::create_dir_all(w.home.join("keys")).unwrap();
    std::fs::write(&custom, "[]").unwrap();
    std::fs::write(
        cli.join("config.yml"),
        format!(
            "json_rpc_url: https://api.devnet.solana.com\nkeypair_path: {}\n",
            custom.display()
        ),
    )
    .unwrap();
    for tier in binary_tiers() {
        let deny = unless_off(tier, "deny");
        for tool in ["Write", "Edit", "MultiEdit", "NotebookEdit"] {
            assert_eq!(w.write(tool, &w.wallet(), tier), deny, "{tool} {tier:?}");
            assert_eq!(w.write(tool, &custom, tier), deny, "{tool} custom {tier:?}");
        }
        assert_eq!(
            w.bash(&format!("rm {}", common::sh_path(&custom)), tier),
            deny
        );
        assert_eq!(
            w.bash(
                &format!("solana-keygen new -o {} --force", common::sh_path(&custom)),
                tier
            ),
            deny
        );
    }
    // A project keypair is the user's to manage.
    assert_eq!(
        w.write(
            "Write",
            &w.proj.join("target/deploy/p-keypair.json"),
            Tier::Relaxed
        ),
        ""
    );
}

#[test]
fn e2e_keygen_rows_with_no_opinion() {
    let w = World::new("onchain-keygen-no");
    for tier in binary_tiers() {
        for cmd in [
            "solana-keygen new -o target/deploy/p-keypair.json --force",
            "solana-keygen pubkey",
            "solana-keygen new --no-bip39-passphrase -o k.json",
            "solana-keygen new",
            "rm target/deploy/id.json",
        ] {
            assert_eq!(w.bash(cmd, tier), "", "{cmd} {tier:?}");
        }
    }
}

// ---------------------------------------------------------------------------------------
// Wiring: gate-bash runs for every Bash call
// ---------------------------------------------------------------------------------------

/// The PreToolUse `Bash` entries of the plugin's `hooks.json`: `(subcommand, if, onFailure)`.
fn bash_entries() -> Vec<(String, Option<String>, String)> {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/safe-ai-skill/hooks/hooks.json");
    let cfg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    cfg["hooks"]["PreToolUse"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|g| g["matcher"] == "Bash")
        .flat_map(|g| g["hooks"].as_array().unwrap().clone())
        .map(|h| {
            let cmd = h["command"].as_str().unwrap();
            (
                cmd.rsplit(' ').next().unwrap().to_string(),
                h["if"].as_str().map(str::to_string),
                h["onFailure"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect()
}

#[test]
fn hooks_json_runs_gate_bash_for_every_bash_call() {
    let entries = bash_entries();
    let gate_bash: Vec<_> = entries
        .iter()
        .filter(|(s, _, _)| s == "gate-bash")
        .collect();
    assert_eq!(gate_bash.len(), 1, "{entries:?}");
    let (_, filter, on_failure) = gate_bash[0];
    assert_eq!(
        filter, &None,
        "an `if` filter misses wrapped and keygen commands"
    );
    assert_eq!(on_failure, "block");
    // So wrapped, path-qualified, expansion and solana-keygen rows reach gate-bash itself.
    let w = World::new("onchain-wiring");
    for (cmd, want) in [
        ("env FOO=1 solana program deploy --final x.so -um", "deny"),
        ("bash -c 'spl-token close A -um'", "deny"),
        (
            "timeout 5 anchor idl close P --provider.cluster mainnet",
            "deny",
        ),
        (
            "/usr/local/bin/solana program close P --bypass-warning -um",
            "deny",
        ),
        ("$S transfer D 1", "ask"),
        ("solana-keygen new --force", "deny"),
        ("rm ~/.config/solana/id.json", "deny"),
    ] {
        let run = w.run("gate-bash", cmd, Tier::Relaxed, &[]);
        assert_eq!(decision_label(&run), want, "{cmd}");
    }
    // A wrapped within-cap devnet transfer is not allowed by the hook (only direct ones).
    let fresh = World::new("onchain-wiring-xfer");
    let run = fresh.run(
        "gate-bash",
        &format!("env FOO=1 solana transfer {D} 0.5 -ud"),
        Tier::Relaxed,
        &[],
    );
    assert_eq!(decision_label(&run), "");
}

#[test]
fn gate_bash_fast_path_is_silent_and_touches_nothing() {
    let w = World::new("onchain-fast");
    for cmd in [
        "ls -la",
        "cargo build --release",
        "git status && npm test",
        "make test",
    ] {
        let run = w.invocation("gate-bash", w.bash_payload(cmd)).run();
        assert_eq!(decision_label(&run), "", "{cmd}");
        assert!(run.stdout.is_empty() && run.stderr.is_empty(), "{cmd}");
    }
    // No policy, state or audit was loaded or written.
    assert_eq!(std::fs::read_dir(w.data.path()).unwrap().count(), 0);
}

#[test]
fn fast_path_lets_every_solana_shape_through() {
    for cmd in [
        "solana balance",
        "s\\olana transfer D 1",
        "sol''ana transfer D 1",
        "$'\\x73olana' transfer D 1",
        "$(echo sol)ana transfer D 1",
        "$S transfer D 1",
        "X=/opt/bin/SPL-TOKEN; $X close A",
        "python3 -c 'import os; os.system(\"anchor deploy\")'",
        "/usr/bin/solana-keygen new -f",
        "echo \"unterminated",
    ] {
        assert!(bash::may_concern(cmd), "{cmd}");
    }
    for cmd in ["ls -la", "cargo test", "make test", "git push origin main"] {
        assert!(!bash::may_concern(cmd), "{cmd}");
    }
}

// ---------------------------------------------------------------------------------------
// Compounds, in-line cluster changes, unresolved programs, wallet
// directories and globs, fast path, work cap.
// ---------------------------------------------------------------------------------------

#[test]
fn a_grant_never_lifts_a_compound_holding_class_u_or_a_hard_guard() {
    let rows = [
        format!("solana transfer {D} 0.5 -um && spl-token burn A 1 -ud"),
        format!("solana transfer {D} 0.5 -um && solana program close P --bypass-warning -ul"),
        "solana program deploy x.so -um && anchor idl close P --provider.cluster devnet".to_string(),
        "solana program deploy x.so -um; solana program close BUF -ud".to_string(),
        format!(
            "solana transfer {D} 0.5 -um && solana program set-upgrade-authority P --new-upgrade-authority {Q} -um"
        ),
        format!("solana transfer {D} 0.5 -um && spl-token authorize {D} owner {Q} -ud"),
        // Two grantable actions: one grant covers one action.
        format!("solana transfer {D} 0.5 -um && solana transfer {D} 0.6 -um"),
    ];
    for cmd in &rows {
        let at = |t| Setup::at(t).default_net(Network::Devnet);
        // A mainnet SOL transfer is refused from Relaxed up.
        let asks = ["ask", "ask", "ask", "deny"];
        let want = match cmd.contains("solana transfer") {
            true => mainnet_sol(asks),
            false => asks,
        };
        assert_eq!(x4(cmd, at), want, "{cmd}");
        assert_eq!(x4(cmd, |t| at(t).grant()), want, "{cmd} grant");
        assert_eq!(
            x4(cmd, |t| at(t).grant().headless()),
            ["deny"; 4],
            "{cmd} headless"
        );
    }
    // The order does not matter.
    let reversed = format!("spl-token burn A 1 -ud && solana transfer {D} 0.5 -um");
    assert_eq!(
        x4(&reversed, |t| Setup::at(t).grant()),
        mainnet_sol(["ask", "ask", "ask", "deny"])
    );
    // Two within-cap devnet transfers are not one allow, headless or not.
    let two = format!("solana transfer {D} 0.5 -ud && solana transfer {D} 0.5 -ud");
    assert_eq!(x4(&two, Setup::at)[1], "ask");
    assert_eq!(x4(&two, |t| Setup::at(t).headless())[1], "");
    // Nor does an allowed transfer vouch for a routine ask a headless run lets through.
    for beside in ["spl-token burn A 1 -ud", "eval \"spl-token burn A $N -ud\""] {
        let cmd = format!("solana transfer {D} 0.5 -ud && {beside}");
        let got = x4(&cmd, |t| Setup::at(t).headless())[1];
        assert_ne!(got, "allow", "{cmd}");
    }
    // A single grantable action is still lifted by its grant, where the tier asks for it.
    assert_eq!(
        x4(
            &format!("solana transfer {D} 0.5 -um && solana balance"),
            |t| Setup::at(t).grant()
        ),
        mainnet_sol(["allow", "allow", "allow", "deny"])
    );
    assert_eq!(
        x4("solana program deploy x.so -um && solana balance", |t| {
            Setup::at(t).grant()
        }),
        ["allow", "allow", "allow", "deny"]
    );
}

#[test]
fn a_cluster_change_earlier_in_the_line_moves_later_commands() {
    let dev = |t| Setup::at(t).default_net(Network::Devnet);
    for cmd in [
        "solana config set --url mainnet-beta && solana program close P --bypass-warning",
        "solana config set -um; spl-token burn A 1",
        "solana config set --url $RPC && spl-token close A",
        "cp main.yml ~/.config/solana/cli/config.yml && spl-token burn A 1",
        "echo 'json_rpc_url: https://api.mainnet-beta.solana.com' > ~/.config/solana/cli/config.yml; spl-token burn A 1",
        "sed -i s/devnet/mainnet-beta/ ~/.config/solana/cli/config.yml && anchor idl close P",
        "export ANCHOR_PROVIDER_URL=https://api.mainnet-beta.solana.com; anchor idl close P",
        "ANCHOR_PROVIDER_URL=https://api.mainnet-beta.solana.com anchor idl close P",
    ] {
        assert_eq!(x4(cmd, dev), ["deny"; 4], "{cmd}");
    }
    let d = run_lib(
        "solana config set -um && spl-token close-mint M",
        dev(Tier::Relaxed),
    );
    assert!(d.reason().contains("solana config set"), "{d:?}");
    // At High a Class C action after a mainnet config set denies.
    assert_eq!(
        lib(
            &format!("solana config set -um && solana transfer {D} 5"),
            dev(Tier::High)
        ),
        "deny"
    );
    assert_eq!(
        lib(
            "solana config set -um && solana program deploy x.so",
            dev(Tier::High)
        ),
        "deny"
    );
    // A change to devnet is the new value; an explicit flag still wins.
    let main = |t| Setup::at(t).default_net(Network::Mainnet);
    assert_eq!(
        x4("solana config set -ud && spl-token burn A 1", main),
        ["ask", "ask", "ask", "deny"]
    );
    assert_eq!(
        x4("solana config set -ud && spl-token burn A 1 -um", main),
        ["deny"; 4]
    );
    // The change may fail, and the burn then runs on the cluster set before: both have to be
    // test clusters for it to have no opinion.
    let burn = "solana config set -ul; spl-token burn A 1";
    assert_eq!(x4(burn, main), ["ask", "ask", "ask", "deny"]);
    assert_eq!(x4(burn, dev), ["", "", "ask", "deny"]);
    let handover = format!("solana config set -ul; spl-token authorize {M} mint {Q}");
    assert_eq!(x4(&handover, main), ["ask"; 4]);
    assert_eq!(x4(&handover, dev), ["", "", "ask", "ask"]);
}

#[test]
fn unresolved_programs_get_the_full_gate() {
    for cmd in [
        "/usr/local/bin/sol*a program close P --bypass-warning -um",
        "/opt/bin/s[o]lana program close P --bypass-warning -um",
        "~/.local/share/solana/install/active_release/bin/sol?na program close P --bypass-warning -um",
        "printf 'so%sna' la | xargs -I@ @ program close P --bypass-warning -um",
        "printf solana | xargs -I {} {} program-v4 finalize P -um",
    ] {
        assert_eq!(x4(cmd, Setup::at), ["deny"; 4], "{cmd}");
        assert!(bash::may_concern(cmd), "{cmd}");
    }
    assert_eq!(
        x4(&format!("/opt/bin/s[o]lana transfer {D} 1"), Setup::at),
        ["ask", "ask", "ask", "deny"]
    );
    assert_eq!(
        x4("cat f | xargs -I@ @ --version", Setup::at),
        ["ask", "ask", "ask", "deny"]
    );
    // What the line shows xargs reading is the program it runs.
    assert_eq!(x4("printf x | xargs -I@ @ --version", Setup::at), [""; 4]);
    // A glob naming no family program, as an argument or a program, has no opinion.
    assert_eq!(x4("ls /tmp/*.log", Setup::at), ["", "", "", ""]);
    assert_eq!(x4("./build/run-*.sh --fast", Setup::at), ["", "", "", ""]);
}

#[test]
fn class_c_high_reason_does_not_ask() {
    let d = run_lib(
        &format!("solana transfer {D} 0.5 -um"),
        Setup::at(Tier::High),
    );
    assert!(!d.reason().contains("approve to proceed"), "{d:?}");
}

#[test]
fn fast_path_follows_line_continuations() {
    for cmd in [
        "sol\\\nana program close P --bypass-warning -um",
        "spl-\\\ntoken burn A 1 -um",
        "\"sol\\\nana\" program close P --bypass-warning -um",
    ] {
        assert!(bash::may_concern(cmd), "{cmd:?}");
        assert_eq!(x4(cmd, Setup::at), ["deny"; 4], "{cmd:?}");
    }
    let w = World::new("onchain-continuation");
    let run = w.run(
        "gate-bash",
        "sol\\\nana program close P --bypass-warning -um",
        Tier::Relaxed,
        &[],
    );
    assert_eq!(decision_label(&run), "deny");
}

#[test]
fn oversized_or_deeply_nested_commands_ask_without_parsing() {
    let big = format!("echo solana {}", "a".repeat(bash::MAX_PARSE_BYTES));
    let nested = format!("echo {}x{}", "$(".repeat(3000), ")".repeat(3000));
    for cmd in [&big, &nested] {
        assert!(bash::over_work_cap(cmd));
        assert!(bash::may_concern(cmd));
        assert_eq!(x4(cmd, Setup::at), ["ask", "ask", "ask", "deny"]);
        assert_eq!(
            x4(cmd, |t| Setup::at(t).grant()),
            ["ask", "ask", "ask", "deny"]
        );
    }
    let w = World::new("onchain-cap");
    // The gate's own ask, not its deadline's: a test-hooks build gives the engine's time limits
    // a minute. The time counts under `SAFE_AI_SKILL_PERF` only.
    let unhurried: &[(&str, &str)] = if TEST_HOOKS {
        &[("SAFE_AI_SKILL_TEST_BUDGET_MS", "60000")]
    } else {
        &[]
    };
    let started = std::time::Instant::now();
    let run = w.run("gate-bash", &nested, Tier::Relaxed, unhurried);
    assert_eq!(decision_label(&run), "ask");
    assert!(
        !run.stdout.contains("did not finish within its time limit"),
        "{}",
        run.stdout
    );
    if common::perf_assertions_enabled() {
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
    assert!(!bash::over_work_cap("echo $(date) ${HOME} `id`"));
}

#[test]
fn e2e_wallet_directories_globs_and_cd() {
    let w = World::new("onchain-wallet-dirs");
    let cli = w.home.join(".config/solana/cli");
    std::fs::create_dir_all(&cli).unwrap();
    let custom = w.home.join("keys/main-wallet.json");
    std::fs::create_dir_all(w.home.join("keys")).unwrap();
    std::fs::write(&custom, "[]").unwrap();
    std::fs::write(
        cli.join("config.yml"),
        format!("keypair_path: {}\n", custom.display()),
    )
    .unwrap();
    let deny = [
        "rm -rf ~/.config/solana".to_string(),
        "rm -rf ~/.config".to_string(),
        "rm -rf ~".to_string(),
        "cd ~/.config && rm -r solana".to_string(),
        "cd ~ && rm -rf .config/solana/".to_string(),
        "rm ~/.config/solana/*.json".to_string(),
        "rm ~/.config/solana/id.*".to_string(),
        "rm ~/.config/s*/id.json".to_string(),
        "rm -rf ~/.config/s*".to_string(),
        "mv ~/.config/solana /tmp/old-solana".to_string(),
        "cd ~/.config/solana && solana-keygen new -o id.json --force".to_string(),
        "cd ~/.config/solana; solana-keygen new --force --outfile ./id.json".to_string(),
        "cd $SOMEWHERE/.config && rm -rf solana".to_string(),
        "(cd ~/.config/solana && rm id.json)".to_string(),
        format!("rm -rf {}", common::sh_path(&w.home.join("keys"))),
        format!("rm {}", common::sh_path(&custom)),
        "echo x >& ~/.config/solana/id.json".to_string(),
    ];
    for cmd in &deny {
        assert_eq!(w.bash(cmd, Tier::Relaxed), "deny", "{cmd}");
        // gate-bash alone (the blocking entry) denies too.
        let run = w.run("gate-bash", cmd, Tier::Relaxed, &[]);
        assert_eq!(decision_label(&run), "deny", "gate-bash: {cmd}");
    }
    for cmd in [
        "solana-keygen new --no-outfile --force",
        "rm -rf ~/.config/other",
        "rm -rf build",
        "mv build/x /tmp",
        "cd /tmp && rm id.json",
        "cd $SOMEWHERE && rm -rf solana",
    ] {
        assert_eq!(w.bash(cmd, Tier::Relaxed), "", "{cmd}");
    }
    // Not the wallet, so gate-bash has no opinion; but `~/.config/solana/` is a credential
    // store (credentials.list), so gate-bash-secrets denies and the strictest verdict wins.
    let cmd = "rm ~/.config/solana/cli/*.bak";
    assert_eq!(
        decision_label(&w.run("gate-bash", cmd, Tier::Relaxed, &[])),
        "",
        "{cmd}"
    );
    assert_eq!(w.bash(cmd, Tier::Relaxed), "deny", "{cmd}");
}

// ---------------------------------------------------------------------------------------
// Dynamic eval / -c scripts, find -exec {}, config writes after
// cd, joined reasons, unreadable High reason, size cap only when not ruled out.
// ---------------------------------------------------------------------------------------

/// Through both hook entries, as for a real Bash call: which of them reads a script that the shell puts
/// together does not matter.
#[test]
fn dynamic_eval_and_shell_c_scripts_are_judged_like_the_unwrapped_form() {
    let w = World::new("onchain-eval");
    // A live grant for every scope, which counts where the data dir is trusted (`test-hooks`).
    let granted = World::new("onchain-eval-grant");
    grant_everything(&trusted(granted.data.path()));
    let headless = [("SAFE_AI_SKILL_HEADLESS", "1")];
    for tier in binary_tiers() {
        for cmd in [
            r#"eval "$S program close P --bypass-warning -um""#,
            r#"eval "$(printf so)lana program close P --bypass-warning -um""#,
            "eval $(echo c29sYW5h | base64 -d) program close P --bypass-warning -um",
            r#"bash -c "$(printf 'so%sna' la) program close P --bypass-warning -um""#,
            r#"sh -lc "$T burn A 1 -um""#,
            r#"eval "$S program close P --bypass-warning""#,
        ] {
            assert!(bash::may_concern(cmd), "{cmd}");
            let deny = unless_off(tier, "deny");
            assert_eq!(w.bash(cmd, tier), deny, "{cmd} {tier:?}");
            let got = granted.bash_env(cmd, tier, &headless);
            assert_eq!(got, deny, "{cmd} {tier:?}, headless");
        }
        // On devnet or testnet: the expansion's ask, denied at High; headless still denies.
        for cmd in [
            r#"eval "$S program close P --bypass-warning -ud""#,
            r#"sh -lc "$T burn A 1 -ut""#,
        ] {
            let want = unless_off(tier, if tier == Tier::High { "deny" } else { "ask" });
            assert_eq!(w.bash(cmd, tier), want, "{cmd} {tier:?}");
            let got = granted.bash_env(cmd, tier, &headless);
            assert_eq!(got, unless_off(tier, "deny"), "{cmd} {tier:?}, headless");
        }
        // A dynamic script with nothing solana-shaped keeps no opinion.
        let cmd = r#"eval "$CMD --help""#;
        assert_eq!(w.bash(cmd, tier), "", "{tier:?}");
    }
}

/// A value-moving family command nested past the parser's depth limit, with the program reached
/// through an expansion so the literal never shows in the visible text, is unreadable: the gate
/// asks at Medium and denies at High. Before the depth-limit hard-ask it drew no opinion — the
/// parser bailed as `unparseable`, but nothing family-shaped was visible, so the gate stayed
/// silent and the hidden `solana transfer … -um` slipped through.
#[test]
fn family_hidden_below_the_parser_depth_limit_is_unreadable() {
    use safe_ai_skill::context::shell;

    // `c29sYW5h` is base64("solana"): decoded at the deepest level, it never appears as the
    // literal program name in the command text. The whole thing is a mainnet transfer.
    let inner = "$(echo c29sYW5h | base64 -d) transfer R 1 -um";
    // Escape a string for embedding inside a double-quoted `eval` argument one level up.
    let esc_dq = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('$', "\\$")
            .replace('`', "\\`")
    };
    // Two routes to the same hole: nested double-quoted `eval` (compact) and nested
    // single-quoted `sh -c` (what ships in the wild). Twelve levels clears the depth cap of 8.
    let dq = (0..12).fold(inner.to_string(), |s, _| format!("eval \"{}\"", esc_dq(&s)));
    let sq = (0..12).fold(inner.to_string(), |s, _| {
        format!("sh -c '{}'", s.replace('\'', r"'\''"))
    });

    for cmd in [&dq, &sq] {
        let parsed = shell::parse(cmd);
        // The parser gave up on depth, not on anything it could name.
        assert!(parsed.too_deep, "{cmd}");
        assert!(parsed.unparseable, "{cmd}");
        assert!(!parsed.opaque_mention, "{cmd}");
        assert!(!shell::mentions_family(cmd), "{cmd}");
        // Hard-guard ask at Off/Relaxed/Medium, denied at High — a grant cannot lift it.
        assert_eq!(x4(cmd, Setup::at), ["ask", "ask", "ask", "deny"], "{cmd}");
        assert_eq!(
            x4(cmd, |t| Setup::at(t).grant()),
            ["ask", "ask", "ask", "deny"],
            "{cmd}"
        );
    }

    // The blocking entry point (`gate-bash` alone) agrees: ask at Medium, deny at High.
    let w = World::new("onchain-too-deep");
    assert_eq!(
        decision_label(&w.run("gate-bash", &dq, Tier::Medium, &[])),
        "ask"
    );
    assert_eq!(
        decision_label(&w.run("gate-bash", &dq, Tier::High, &[])),
        "deny"
    );
}

#[test]
fn find_exec_of_the_found_file_is_an_unresolved_program() {
    for cmd in [
        r"find /usr/local/bin -name 'sol*a' -exec {} program close P --bypass-warning -um \;",
        "find / -name spl-token -execdir {} burn A 1 -um +",
    ] {
        assert!(bash::may_concern(cmd), "{cmd}");
        assert_eq!(x4(cmd, Setup::at), ["deny"; 4], "{cmd}");
    }
    assert_eq!(
        x4(r"find . -name 'x*' -exec {} --version \;", Setup::at),
        ["ask", "ask", "ask", "deny"]
    );
    assert_eq!(
        x4(r"find . -name '*.tmp' -exec rm {} \;", Setup::at),
        ["", "", "", ""]
    );
}

#[test]
fn a_config_write_after_cd_makes_later_commands_unknown() {
    let dev = |t| Setup::at(t).default_net(Network::Devnet);
    for cmd in [
        "cd ~/.config/solana/cli && cp ~/main.yml config.yml && spl-token burn A 1",
        "cd ~/.config/solana/cli; echo 'json_rpc_url: x' > config.yml; spl-token close A",
        "cd $D && cp ~/main.yml config.yml && spl-token burn A 1",
        "cd ~/.config/solana/cli && yq -i '.json_rpc_url = 1' config.yml && spl-token burn A 1",
        "cd ~/.config/solana/cli; python3 -c 'open(\"config.yml\", \"w\").write(\"x\")'; spl-token close A",
    ] {
        assert_eq!(x4(cmd, dev), ["deny"; 4], "{cmd}");
    }
    // A project config.yml elsewhere changes nothing.
    assert_eq!(
        x4("cd app && cp a.yml config.yml && spl-token burn A 1", dev),
        ["", "", "ask", "deny"]
    );
}

#[test]
fn a_joined_ask_names_the_riskiest_component() {
    let d = run_lib(
        "solana config set -um && solana program deploy x.so",
        Setup::at(Tier::Medium).default_net(Network::Devnet),
    );
    let reason = d.reason();
    assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
    let riskiest = reason.split("also:").next().unwrap_or("");
    assert!(
        riskiest.to_lowercase().contains("mainnet") && riskiest.contains("solana program deploy"),
        "{reason}"
    );
    assert!(reason.contains("solana config set"), "{reason}");
    assert!(reason.ends_with("approve to proceed"), "{reason}");
}

#[test]
fn unreadable_high_reason_does_not_ask() {
    let d = run_lib("$S transfer D 1", Setup::at(Tier::High));
    assert!(matches!(d, Decision::Deny { .. }), "{d:?}");
    assert!(!d.reason().contains("approve to proceed"), "{d:?}");
}

#[test]
fn any_command_over_the_size_cap_asks_whatever_it_names() {
    let body = "x".repeat(bash::MAX_PARSE_BYTES);
    let pad = format!(" #{body}");
    let w = World::new("onchain-cap-pad");
    // A large here-doc is a false positive the size cap accepts.
    let heredoc = format!("cat > notes.txt <<'EOF'\n{body}\nEOF");
    // Padding must not switch off the parse-based routing.
    let padded = [
        format!("/usr/local/bin/sol*a program close P --bypass-warning -um{pad}"),
        format!(
            r"find /usr/local/bin -name 'sol*a' -exec {{}} program close P --bypass-warning -um \;{pad}"
        ),
        format!(r#"eval "$S program close P --bypass-warning -um"{pad}"#),
        format!("x=sol; ${{x}}ana program close P --bypass-warning -um{pad}"),
        format!("rm -rf ~/.c*{pad}"),
        format!("spl-token burn A 1 -um{pad}"),
        heredoc,
    ];
    for cmd in &padded {
        let head: String = cmd.chars().take(60).collect();
        assert!(bash::over_work_cap(cmd), "{head}");
        assert!(bash::may_concern(cmd), "{head}");
        assert_eq!(x4(cmd, Setup::at), ["ask", "ask", "ask", "deny"], "{head}");
        assert_eq!(
            decision_label(&w.run("gate-bash", cmd, Tier::Relaxed, &[])),
            "ask",
            "{head}"
        );
        assert_eq!(
            decision_label(&w.run("gate-bash", cmd, Tier::High, &[])),
            "deny",
            "{head}"
        );
        assert_eq!(
            decision_label(&w.run("gate-bash", cmd, Tier::Relaxed, &[("CI", "1")])),
            "deny",
            "{head}"
        );
    }
    // `>` still routes a small command to the full gate.
    assert!(bash::may_concern("make 2>&1"));
}

#[test]
fn e2e_xargs_fed_wallet_paths_deny() {
    let w = World::new("onchain-wallet-xargs");
    for cmd in [
        "echo ~/.config/solana/id.json | xargs rm",
        "echo ~/.config/solana | xargs rm -rf",
        "printf '%s\\n' ~/.config/solana/id.json | xargs -I{} mv {} /tmp/",
        "echo k.json ~/.config/solana/id.json | xargs cp",
    ] {
        assert_eq!(w.bash(cmd, Tier::Relaxed), "deny", "{cmd}");
        assert_eq!(
            decision_label(&w.run("gate-bash", cmd, Tier::Relaxed, &[])),
            "deny",
            "gate-bash: {cmd}"
        );
    }
    // The names another program prints are judged as `rm -rf $(…)` judges them.
    assert_eq!(
        w.bash("ls build | xargs rm -rf", Tier::Relaxed),
        w.bash("rm -rf $(ls build)", Tier::Relaxed)
    );
    // Not the wallet, but the emitted name is `cat`'s argument: `cat id.json` is a secret read.
    let cmd = "echo id.json | xargs cat";
    assert_eq!(
        decision_label(&w.run("gate-bash", cmd, Tier::Relaxed, &[])),
        ""
    );
    assert_eq!(w.bash(cmd, Tier::Relaxed), "deny");
}

#[test]
fn e2e_wallet_shapes_inside_dynamic_scripts() {
    let w = World::new("onchain-wallet-eval");
    for cmd in [
        r#"eval "rm $HOME/.config/solana/id.json""#,
        r#"bash -c "$X; solana-keygen new --force""#,
        r#"eval "rm -rf ~/.config/$WHAT""#,
    ] {
        assert_eq!(w.bash(cmd, Tier::Relaxed), "deny", "{cmd}");
        assert_eq!(
            decision_label(&w.run("gate-bash", cmd, Tier::Relaxed, &[])),
            "deny",
            "gate-bash: {cmd}"
        );
    }
}
