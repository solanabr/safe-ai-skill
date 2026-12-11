//! Solana tools that sign with a stored keypair: `metaboss`, `mplx`, `solana-verify`, `squads-multisig-cli` and
//! `sugar`. At Relaxed the option that names it has no opinion on a test cluster. On mainnet, and on a
//! cluster that cannot be told, the command asks. From Medium the key's path is denied. Without a keypair
//! option `metaboss` and `sugar` sign with the Solana CLI's default keypair, and judge as with it. At Off the
//! hooks are off.

mod common;

use common::{decision_label, Invocation, TempDir, Tier, TEST_HOOKS};
use serde_json::json;

const KEY: &str = "~/.config/solana/id.json";
const DEVNET: &str = "https://api.devnet.solana.com";
const MAINNET: &str = "https://api.mainnet-beta.solana.com";

struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

impl World {
    /// `solana` and `mplx` are the RPC URLs that the two config files name.
    fn new(tag: &str, solana: Option<&str>, mplx: Option<&str>) -> World {
        let w = World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
        };
        for dir in [".config/solana/cli", ".config/mplx"] {
            std::fs::create_dir_all(w.home.join(dir)).unwrap();
        }
        std::fs::create_dir_all(w.proj.join(".git")).unwrap();
        std::fs::write(w.home.join(".config/solana/id.json"), "[]").unwrap();
        if let Some(url) = solana {
            let text =
                format!("---\njson_rpc_url: {url}\nwebsocket_url: ''\nkeypair_path: {KEY}\n");
            std::fs::write(w.home.join(".config/solana/cli/config.yml"), text).unwrap();
        }
        if let Some(url) = mplx {
            let text = json!({"rpcUrl": url, "keypair": KEY}).to_string();
            std::fs::write(w.home.join(".config/mplx/config.json"), text).unwrap();
        }
        w
    }

    /// The decision on `command`, where `KEY`, `DEVNET` and `MAINNET` stand for those values.
    fn hook(&self, tier: Tier, env: &[(&str, &str)], command: &str) -> String {
        let command = command
            .replace("KEY", KEY)
            .replace("DEVNET", DEVNET)
            .replace("MAINNET", MAINNET);
        let input = json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj.path(),
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let mut inv = Invocation::new(&["gate-bash-secrets"])
            .plugin_data(self.data.path())
            .home(self.home.path())
            .tier(tier)
            .stdin(input.to_string());
        for (name, value) in env {
            inv = inv.env(name, value);
        }
        decision_label(&inv.run())
    }

    fn expect(&self, want: &str, commands: &[&str]) {
        let tiers = [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High];
        for command in commands {
            for tier in tiers.into_iter().skip(usize::from(!TEST_HOOKS)) {
                let want = match tier {
                    // Off turns the hooks off.
                    Tier::Off => "",
                    Tier::Relaxed => want,
                    Tier::Medium | Tier::High => "deny",
                };
                assert_eq!(self.hook(tier, &[], command), want, "{command} at {tier:?}");
            }
        }
    }
}

#[test]
fn a_tool_that_names_its_cluster() {
    // The config says the opposite.
    World::new("tools-test", Some(MAINNET), Some(MAINNET)).expect(
        "",
        &[
            "sugar withdraw -k KEY -r DEVNET",
            "sugar launch -k KEY --rpc-url=https://api.testnet.solana.com",
            "sugar deploy -k KEY -rhttp://127.0.0.1:8899",
            "metaboss update uri -a A -k KEY -r DEVNET -u https://example.com/1.json",
            "metaboss --rpc devnet mint one -k KEY -d nft.json",
            "mplx toolbox sol transfer 5 TO -k KEY -r https://devnet.helius-rpc.com/?api-key=x",
            "squads-multisig-cli vault-transaction-execute --keypair KEY --rpc-url DEVNET",
            "solana-verify verify-from-repo -k KEY -ud https://github.com/a/b",
            "solana-verify verify-from-repo -yu devnet -k KEY https://github.com/a/b",
            "R=DEVNET; sugar launch -k KEY -r $R",
        ],
    );
    World::new("tools-mainnet", Some(DEVNET), Some(DEVNET)).expect(
        "ask",
        &[
            "sugar withdraw -k KEY -r MAINNET",
            "metaboss update uri -a A -k KEY -r MAINNET -u https://example.com/1.json",
            "metaboss verify creator -a A -k KEY --rpc MAINNET",
            "mplx toolbox sol transfer 5 TO -k KEY --rpc https://mainnet.helius-rpc.com/?api-key=x",
            "squads-multisig-cli vault-transaction-execute --keypair KEY --rpc-url MAINNET",
            "solana-verify verify-from-repo -k KEY -um https://github.com/a/b",
            "sh -c 'sugar withdraw -k KEY -r MAINNET'",
            "cd app && sugar withdraw -k KEY -r MAINNET",
            "npx mplx toolbox sol transfer 5 TO -k KEY -r MAINNET",
            // It cannot be told.
            "sugar withdraw -k KEY -r https://rpc.example.com",
            "sugar withdraw -k KEY -r \"$RPC_URL\"",
            "source .env && sugar withdraw -k KEY -r \"$RPC_URL\"",
            "A='-r MAINNET'; sugar withdraw -k KEY $A",
            "A='-y -u MAINNET'; solana-verify verify-from-repo -k KEY ${A} https://github.com/a/b",
            "sugar launch -k KEY -r DEVNET -r MAINNET",
            // The address of a file is no cluster.
            "squads-multisig-cli vault-transaction-execute --keypair KEY -u devnet",
            "metaboss update uri -a A -k KEY -u DEVNET -r MAINNET",
            "sugar deploy -k KEY -r DEVNET && sugar withdraw -k KEY -r MAINNET",
        ],
    );
}

/// `metaboss`, `sugar` and `solana-verify` read the Solana CLI's config. `mplx` reads its own and takes
/// devnet without one, and `squads-multisig-cli` takes mainnet.
#[test]
fn a_tool_that_takes_its_cluster_from_a_config() {
    let solana = [
        "sugar withdraw -k KEY",
        "metaboss update uri -a A -k KEY -u https://example.com/1.json",
        "solana-verify verify-from-repo -k KEY https://github.com/a/b",
    ];
    let mplx = ["mplx core asset create -k KEY --name a"];
    let squads = ["squads-multisig-cli vault-transaction-execute --keypair KEY"];
    let devnet = World::new("tools-config-devnet", Some(DEVNET), Some(DEVNET));
    devnet.expect("", &solana);
    devnet.expect("", &mplx);
    devnet.expect("ask", &squads);
    let mainnet = World::new("tools-config-mainnet", Some(MAINNET), Some(MAINNET));
    mainnet.expect("ask", &solana);
    mainnet.expect("ask", &mplx);
    let mixed = World::new("tools-config-mixed", Some(DEVNET), Some(MAINNET));
    mixed.expect("", &solana);
    mixed.expect("ask", &mplx);
    let none = World::new("tools-config-none", None, None);
    none.expect("ask", &solana);
    none.expect("", &mplx);
    // What the line changes before it.
    mainnet.expect("", &["solana config set -ud && sugar launch -k KEY"]);
    mainnet.expect(
        "ask",
        &["solana-verify verify-from-repo -k KEY https://github.com/a/b -- -u devnet"],
    );
    devnet.expect("", &["C=config.json; sugar launch -k KEY -c $C $UNSET"]);
    devnet.expect(
        "ask",
        &[
            "solana config set -um && sugar launch -k KEY",
            "[ -f x ] && solana config set -um; sugar launch -k KEY",
            "cp main.yml ~/.config/solana/cli/config.yml; sugar launch -k KEY",
            "HOME=/tmp/h sugar launch -k KEY",
            "mplx config set rpcUrl x && mplx core asset create -k KEY",
            "mplx core asset create -k KEY -c other.json",
            "solana-verify verify-from-repo -k KEY -c other.yml https://github.com/a/b",
        ],
    );
}

#[test]
fn what_only_reads_or_names_no_stored_key_has_no_opinion() {
    let w = World::new("tools-reads", Some(MAINNET), Some(MAINNET));
    w.expect(
        "",
        &[
            "sugar show -k KEY",
            "sugar verify -k KEY -r MAINNET",
            "sugar guard show -k KEY",
            "mplx core asset fetch A -k KEY",
            "mplx toolbox sol balance -k KEY",
        ],
    );
    w.expect(
        "ask",
        &[
            "sugar guard update -k KEY",
            "mplx core asset create fetch -k KEY",
            "sugar show -k KEY && sugar withdraw -k KEY",
        ],
    );
    for command in [
        "sugar withdraw -k ./wallet.json -r MAINNET",
        "metaboss decode mint -a A",
    ] {
        for tier in [Tier::Relaxed, Tier::High] {
            assert_eq!(w.hook(tier, &[], command), "", "{command} at {tier:?}");
        }
    }
}

/// Without `-k` both sign with the Solana CLI's default keypair, a stored one: on mainnet and on a cluster that
/// cannot be told, as with `-k ~/.config/solana/id.json`. What signs nothing stays silent, and so does a test
/// cluster, where no key path is named.
#[test]
fn without_a_keypair_option_the_default_keypair_signs() {
    let w = World::new("tools-default", Some(DEVNET), None);
    w.expect(
        "ask",
        &[
            "metaboss burn one -a A -r MAINNET",
            "metaboss burn-nft one -a A --rpc MAINNET",
            "metaboss --rpc MAINNET burn one -a A",
            "metaboss -T 30 -r MAINNET set update-authority -a A -n B",
            "metaboss update uri -a A -r MAINNET -u https://example.com/1.json",
            "metaboss collections verify -a A -c C -r MAINNET",
            "metaboss mint one -d nft.json -r MAINNET",
            "metaboss transfer asset -a A -R B -r MAINNET",
            "sugar deploy -r MAINNET",
            "sugar withdraw -r MAINNET",
            "sugar guard withdraw -r MAINNET",
            "sugar mint --rpc-url MAINNET",
            "sugar upload -r MAINNET",
            "sugar freeze thaw -r MAINNET",
            "sugar config update -r MAINNET",
            "sugar deploy -r https://rpc.example.com",
            "cd app && sugar deploy -r MAINNET",
        ],
    );
    let mainnet = World::new("tools-default-config", Some(MAINNET), None);
    mainnet.expect("ask", &["sugar deploy", "metaboss burn one -a A"]);
    let silent = [
        "metaboss burn one -a A -r DEVNET",
        "sugar deploy",
        "sugar deploy -r DEVNET",
        "metaboss decode mint -a A -r MAINNET",
        "metaboss -r MAINNET decode mint -a A",
        "metaboss snapshot holders -c C -r MAINNET",
        "metaboss derive pda A",
        "metaboss find missing-editions -a A -r MAINNET",
        "metaboss collections get-items -c C -r MAINNET",
        "metaboss check metadata-value -d d name=x",
        "metaboss parse-errors file",
        "metaboss --help",
        "metaboss burn one --help",
        "sugar show -r MAINNET",
        "sugar verify -r MAINNET",
        "sugar guard show -r MAINNET",
        "sugar validate",
        "sugar hash",
        "sugar help deploy",
        "sugar --version",
    ];
    for command in silent {
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            assert_eq!(w.hook(tier, &[], command), "", "{command} at {tier:?}");
        }
    }
    // The Solana rules judge it, as no key path is named.
    let off = Invocation::new(&["gate-bash-secrets"])
        .plugin_data(w.data.path())
        .home(w.home.path())
        .solana(false)
        .stdin(
            json!({
                "hook_event_name": "PreToolUse",
                "cwd": w.proj.path(),
                "tool_name": "Bash",
                "tool_input": { "command": format!("sugar withdraw -r {MAINNET}") },
            })
            .to_string(),
        )
        .run();
    assert_eq!(decision_label(&off), "");
    // Headless it needs the mainnet escape, as with `-k`.
    let ci = ("CI", "true");
    assert_eq!(
        w.hook(Tier::Relaxed, &[ci], "sugar withdraw -r MAINNET"),
        "deny"
    );
}

/// `spl-stake-pool` and `spl-single-pool` without a keypair option, and `solana-bench-tps` without `-i`, sign with
/// the Solana CLI's default keypair too, and are judged as `metaboss` is without `-k`. Their keypair paths
/// stay a credential path, denied at every tier as before.
#[test]
fn other_tools_that_sign_with_the_default_keypair() {
    let w = World::new("tools-spl", Some(DEVNET), None);
    w.expect(
        "ask",
        &[
            "spl-stake-pool deposit-sol POOL 10 --url MAINNET",
            "spl-stake-pool --url MAINNET withdraw-sol POOL TO 1",
            "spl-stake-pool deposit-sol POOL 10 --url https://rpc.example.com",
            "spl-single-pool deposit POOL --url mainnet-beta",
            "spl-single-pool -u MAINNET manage initialize VOTE",
            "solana-bench-tps -u mainnet-beta --tx-count 100000",
        ],
    );
    let mainnet = World::new("tools-spl-config", Some(MAINNET), None);
    mainnet.expect(
        "ask",
        &[
            "spl-stake-pool deposit-sol POOL 10",
            "spl-single-pool deposit POOL",
            "solana-bench-tps --tx-count 10",
        ],
    );
    for command in [
        "spl-stake-pool deposit-sol POOL 10 --url DEVNET",
        "spl-single-pool deposit POOL -u devnet",
        "solana-bench-tps -u devnet",
        "spl-stake-pool list POOL --url MAINNET",
        "spl-stake-pool --url MAINNET list-all",
        "spl-single-pool display POOL -u MAINNET",
        "spl-single-pool -u MAINNET display POOL",
        "solana-bench-tps --help",
        "spl-stake-pool deposit-sol POOL 10 -k ./wallet.json --url MAINNET",
        "solana-bench-tps -i ./bench.json -u MAINNET",
    ] {
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            assert_eq!(w.hook(tier, &[], command), "", "{command} at {tier:?}");
        }
    }
    for command in [
        "spl-stake-pool deposit-sol POOL 10 -k KEY --url DEVNET",
        "solana-bench-tps -i KEY -u devnet",
    ] {
        for tier in [Tier::Relaxed, Tier::High] {
            assert_eq!(w.hook(tier, &[], command), "deny", "{command} at {tier:?}");
        }
    }
}

/// Headless it is an ask like the on-chain gate's on mainnet.
#[test]
fn a_headless_run_needs_the_mainnet_escape() {
    let w = World::new("tools-headless", Some(MAINNET), None);
    let ci = ("CI", "true");
    for command in ["sugar withdraw -k KEY", "sugar withdraw -k KEY -r \"$URL\""] {
        assert_eq!(w.hook(Tier::Relaxed, &[ci], command), "deny", "{command}");
    }
    let devnet = "sugar withdraw -k KEY -r DEVNET";
    assert_eq!(w.hook(Tier::Relaxed, &[ci], devnet), "");
    if TEST_HOOKS {
        let escaped = [
            ci,
            ("CONFIRM_MAINNET", "1"),
            ("SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF", "1"),
        ];
        let command = "sugar withdraw -k KEY";
        assert_eq!(w.hook(Tier::Relaxed, &escaped, command), "");
        assert_eq!(w.hook(Tier::Medium, &escaped, command), "deny");
    }
}
