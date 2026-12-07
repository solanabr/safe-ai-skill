//! On-chain commands with variables and other expansions among their words: the cluster they name
//! or default to decides, as long as nothing on the line can make it another one.

mod common;

use common::TempDir;
use safe_ai_skill::context::{Context, Network};
use safe_ai_skill::gates::bash;
use safe_ai_skill::io::Decision;
use safe_ai_skill::policy::tier::Tier;
use safe_ai_skill::policy::Policy;

const DEST: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

/// The verdict at Relaxed with `network` as the CLI config's cluster and the project's.
fn decide(command: &str, network: Network, headless: bool) -> Decision {
    let dir = TempDir::new("cluster-flags");
    let ctx = Context {
        network,
        anchor_network: network,
        plugin_data: dir.join("data"),
        project_dir: dir.path().to_path_buf(),
    };
    let mut policy = Policy::default();
    policy.runtime.tier = Tier::Relaxed;
    policy.runtime.headless = headless;
    bash::decide(command, &ctx, &policy).0
}

fn is_ask(d: &Decision) -> bool {
    matches!(d, Decision::Ask { .. })
}

/// An ask, or the deny Relaxed gives a SOL transfer on mainnet or an unidentified cluster.
fn stops(d: &Decision) -> bool {
    is_ask(d) || common::refused_sol(d)
}

/// The CLI config and `Anchor.toml` name no cluster, so only the command's own flag can.
#[test]
fn a_test_cluster_the_command_names_stands_beside_variables() {
    for command in [
        "solana program extend $PROGRAM_ID 10240 --url devnet",
        "solana program set-buffer-authority $BUFFER --new-buffer-authority $MULTISIG --url devnet",
        "solana program deploy target/deploy/*.so --url devnet",
        "solana program deploy $(ls target/deploy/*.so) --url devnet",
        "anchor idl init -f target/idl/p.json $PROGRAM_ID --provider.cluster devnet",
        "for p in vault pool; do anchor deploy -p $p --provider.cluster devnet; done",
        "spl-token create-account $MINT --url localhost",
        "spl-token create-account \"$MINT\" --url localhost",
        "spl-token mint $MINT 1000 --url localhost",
        "spl-token mint \"$MINT\" 1000 -ud",
        "spl-token transfer --fund-recipient $MINT 10 $RECIPIENT --url localhost",
        "MINT=$(spl-token create-token --url localhost --output json | jq -r .address)\n\
         spl-token create-account $MINT --url localhost\nspl-token mint $MINT 1000 --url localhost",
        "solana transfer $RECIPIENT 1 --allow-unfunded-recipient --url localhost",
        "solana transfer \"$RECIPIENT\" 1 --url localhost",
        "solana transfer $(solana address -k b.json) 0.1 -ud",
    ] {
        for headless in [false, true] {
            let d = decide(command, Network::Unknown, headless);
            assert!(
                matches!(d, Decision::Defer | Decision::Allow),
                "headless {headless}: {command}: {d:?}"
            );
        }
    }
    // Irreversible on devnet: an ask there, not a deny for want of a cluster.
    let close = "solana program close $BUFFER --url devnet";
    assert!(is_ask(&decide(close, Network::Unknown, false)));
    assert_eq!(decide(close, Network::Unknown, true), Decision::Defer);
}

#[test]
fn a_default_test_cluster_stands_beside_variables() {
    for command in [
        "spl-token create-account $MINT",
        "spl-token create-account \"$MINT\"",
        "spl-token mint $MINT 100",
        "solana program deploy $SO_PATH --keypair $HOME/deployer.json",
        "solana program deploy target/deploy/*.so",
        "anchor idl init -f target/idl/p.json $PROGRAM_ID",
        "solana transfer $RECIPIENT 1",
        "SO=target/deploy/p.so; solana program deploy $SO",
    ] {
        let d = decide(command, Network::Devnet, false);
        assert!(
            matches!(d, Decision::Defer | Decision::Allow),
            "{command}: {d:?}"
        );
        assert!(
            stops(&decide(command, Network::Mainnet, false)),
            "{command}"
        );
    }
}

/// What can name another cluster, or another command, still asks.
#[test]
fn flags_and_verbs_nobody_spells_out_still_ask() {
    for command in [
        "ARGS=\"--url mainnet-beta\"; solana program deploy p.so $ARGS".to_string(),
        "export ARGS='-um'; solana program deploy p.so $ARGS".to_string(),
        "for u in -ud -um; do solana program deploy p.so $u; done".to_string(),
        "solana program deploy p.so $(cat args)".to_string(),
        "solana program deploy p.so \"$@\"".to_string(),
        "solana -ud program deploy p.so $(cat args)".to_string(),
        "solana $X".to_string(),
        "solana program $X".to_string(),
        "spl-token \"$X\" 1".to_string(),
        // Valid on any cluster, over the caps, or by an amount nobody can read.
        "solana transfer $TO 1 -ud --sign-only --blockhash \"$HASH\"".to_string(),
        "solana transfer $TO 5 -ud".to_string(),
        format!("solana transfer {DEST} $AMOUNT"),
        "solana transfer $TO ALL".to_string(),
    ] {
        let d = decide(&command, Network::Devnet, false);
        assert!(is_ask(&d), "{command}: {d:?}");
    }
    for command in [
        "solana $X -ud",
        "solana -ud program $X",
        "spl-token \"$X\" 1 -ud",
    ] {
        let d = decide(command, Network::Unknown, true);
        assert!(is_ask(&d), "headless: {command}: {d:?}");
    }
    // Beside a flag that stands, the CLI refuses the one in the variable.
    let twice = "ARGS=\"--url mainnet-beta\"; solana program deploy p.so $ARGS --url devnet";
    assert_eq!(decide(twice, Network::Unknown, false), Decision::Defer);
}

/// What the CLIs only read or work out asks on no cluster (`solana --help`, `anchor --help`).
#[test]
fn reading_asks_on_no_cluster() {
    for command in [
        "solana genesis-hash",
        "solana block-production",
        "solana catchup --our-localhost",
        "solana cluster-date",
        "solana completion --shell bash",
        "solana create-address-with-seed x TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
        "solana find-program-derived-address $PROGRAM_ID string:vault",
        "solana first-available-block",
        "solana inflation",
        "solana inflation rewards $ADDR",
        "solana largest-accounts",
        "solana live-slots",
        "solana nonce $NONCE_ACCOUNT",
        "solana recent-prioritization-fees",
        "solana resolve-signer usb://ledger",
        "solana stake-history",
        "solana stake-minimum-delegation",
        "solana transaction-count",
        "solana validator-info get",
        "solana verify-offchain-signature hi SIG",
        "solana wait-for-max-stake 5",
        "solana address-lookup-table get $TABLE",
        "solana program-v4 show $PROGRAM_ID",
        "solana program-v4 download $PROGRAM_ID p.so",
        "anchor airdrop 5",
        "anchor keygen pubkey k.json",
        "anchor keygen verify $KEY k.json",
    ] {
        for network in [Network::Mainnet, Network::Unknown, Network::Devnet] {
            for headless in [false, true] {
                let d = decide(command, network, headless);
                assert_eq!(d, Decision::Defer, "{command} on {network:?}");
            }
        }
    }
    // The other halves of those groups write.
    for command in [
        "solana validator-info publish me",
        "solana address-lookup-table freeze $TABLE",
        "solana address-lookup-table close $TABLE",
        "solana program-v4 transfer-authority $PROGRAM_ID",
        "solana new-nonce $NONCE_ACCOUNT",
        "anchor keygen new -o k.json",
        "anchor idl create-buffer -f t.json",
    ] {
        let d = decide(command, Network::Mainnet, false);
        assert!(is_ask(&d), "{command}: {d:?}");
    }
}

/// The short names of `anchor test` and `anchor run`, and a buffer for an IDL.
#[test]
fn anchor_aliases_follow_the_cluster_like_the_long_names() {
    for (short, long) in [
        ("anchor t --skip-build", "anchor test --skip-build"),
        ("anchor r seed", "anchor run seed"),
        (
            "anchor idl create-buffer -f t.json",
            "anchor idl write-buffer -f t.json",
        ),
    ] {
        for network in [Network::Mainnet, Network::Unknown, Network::Localnet] {
            let same = |command: &str| {
                let d = decide(command, network, false);
                d.reason()
                    .replace("`anchor t`", "`anchor test`")
                    .replace("`anchor r`", "`anchor run`")
            };
            assert_eq!(same(short), same(long), "{network:?}");
        }
    }
}

/// Options before the subcommand, with a signer in a variable: the subcommand is still the first word
/// that belongs to no option.
#[test]
fn a_signer_in_a_variable_hides_no_subcommand() {
    for command in [
        "solana --keypair $KEYPAIR --url devnet program deploy x.so",
        "solana -k $HOME/deployer.json -u devnet program deploy x.so",
        "KP=$(mktemp); solana --keypair $KP --url devnet program deploy x.so",
        "spl-token --fee-payer $KP --url devnet create-token",
        "anchor --provider.wallet $WALLET --provider.cluster devnet deploy",
        "solana --keypair $KEYPAIR balance",
        "solana --keypair $KEYPAIR --url mainnet-beta program show $ID",
    ] {
        for headless in [false, true] {
            let d = decide(command, Network::Unknown, headless);
            assert_eq!(d, Decision::Defer, "headless {headless}: {command}");
        }
    }
    for command in [
        // What the words are after it stays uncertain for an amount of real SOL.
        format!("solana --keypair $KEYPAIR --url mainnet-beta transfer {DEST} 0.5"),
        "solana --keypair $KEYPAIR --url mainnet-beta program deploy x.so".to_string(),
        // The variable may be the subcommand, or hold one.
        "solana $X balance".to_string(),
        "solana $(cat args) balance".to_string(),
        "solana --keypair $(cat args) balance".to_string(),
        "K='k.json transfer X 5 -um'; solana --keypair $K balance".to_string(),
        // Unset, it leaves the option the next word, and the one after is the subcommand.
        format!("solana --keypair $KEYPAIR balance transfer {DEST} 5 -um"),
        "solana --keypair $KEYPAIR balance program deploy x.so -um".to_string(),
        "anchor --provider.wallet $WALLET build deploy --provider.cluster mainnet".to_string(),
        "solana --mystery $X balance".to_string(),
    ] {
        let d = decide(&command, Network::Devnet, false);
        assert!(stops(&d), "{command}: {d:?}");
    }
}

/// A cluster flag the line gives a variable may not be there when the command runs: the default
/// counts beside it.
#[test]
fn a_cluster_flag_in_a_variable_counts_beside_the_default() {
    for command in [
        "ARGS=\"--url devnet --keypair k.json\"; solana program deploy p.so $ARGS",
        "[ -n \"$STAGING\" ] && ARGS=\"--url devnet\"; solana program deploy p.so $ARGS",
        "if [ \"$CI\" ]; then ARGS=\"--url devnet\"; fi\nsolana program deploy p.so $ARGS",
        "ARGS=\"--url devnet\" solana program deploy p.so $ARGS",
    ] {
        assert_eq!(decide(command, Network::Devnet, false), Decision::Defer);
        for network in [Network::Mainnet, Network::Unknown] {
            let d = decide(command, network, false);
            assert!(is_ask(&d), "{network:?}: {command}: {d:?}");
        }
    }
    // Nor does one that names none take the default's place.
    let signer = "KP=k.json; ARGS=\"--url devnet\"; solana program deploy $KP $ARGS";
    assert!(is_ask(&decide(signer, Network::Mainnet, false)));
}

/// A cluster flag takes a variable: what the line gives it is as good as spelled out, as long as
/// every value it may have is a test cluster.
#[test]
fn a_cluster_in_a_variable_of_the_line_is_read() {
    for command in [
        "CLUSTER=devnet; solana program deploy p.so --url $CLUSTER",
        "CLUSTER=devnet\nanchor deploy --provider.cluster \"$CLUSTER\"",
        "RPC=https://api.devnet.solana.com && spl-token create-token --url \"${RPC}\"",
        "SOLANA_RPC_URL=https://api.devnet.solana.com; solana program deploy p.so -u $SOLANA_RPC_URL",
        "export SOLANA_CLUSTER=devnet; anchor deploy --provider.cluster \"$SOLANA_CLUSTER\"",
        "for c in devnet testnet; do solana program deploy p.so -u $c; done",
        "if [ \"$CI\" ]; then C=testnet; else C=devnet; fi; solana program deploy p.so -u $C",
    ] {
        for headless in [false, true] {
            let d = decide(command, Network::Mainnet, headless);
            assert_eq!(d, Decision::Defer, "headless {headless}: {command}");
        }
    }
    for command in [
        "CLUSTER=mainnet-beta; solana program deploy p.so --url $CLUSTER",
        "for c in devnet mainnet-beta; do solana program deploy p.so -u $c; done",
        "C=devnet; [ \"$PROD\" ] && C=mainnet-beta; solana program deploy p.so -u $C",
        "C=devnet; [ \"$PROD\" ] && C=$PROD; solana program deploy p.so -u $C",
        "[ \"$DEV\" ] && C=devnet; : ${C:=mainnet-beta}; solana program deploy p.so -u $C",
        "C=devnet; read -r C; solana program deploy p.so -u $C",
        "C=devnet; source .env; solana program deploy p.so -u $C",
        "C=devnet; . ./prod.sh && solana program deploy p.so -u $C",
        "C=devnet; export $(cat .env | xargs); solana program deploy p.so -u $C",
        "C=devnet; declare -x \"$SETTING\"; solana program deploy p.so -u $C",
        "C=devnet; eval \"$(cat prod.sh)\"; solana program deploy p.so -u $C",
        "C=devnet; solana program deploy p.so -u ${C:-mainnet-beta}",
        "C=https://rpc.example.com; solana program deploy p.so -u $C",
    ] {
        let d = decide(command, Network::Devnet, false);
        assert!(is_ask(&d), "{command}: {d:?}");
    }
}

/// A `solana config set` that may not run leaves the cluster the config had: the riskier counts.
#[test]
fn a_config_change_that_may_not_run_counts_beside_the_config() {
    for command in [
        "solana config set -ud; solana program deploy p.so",
        "solana config set --url devnet && solana program deploy p.so",
        "set -e\nsolana config set --url devnet\nsolana balance\nsolana program deploy p.so",
        "cd app && solana config set -ud && solana program deploy p.so",
        "set -e\ncd app && solana config set -ud\nsolana program deploy p.so",
        "npm ci && solana config set -ud && solana program deploy p.so",
        "solana config set --url devnet 2>&1 | tail -3; solana program deploy p.so",
        "(solana config set -ud); solana program deploy p.so",
        "bash -c 'solana config set -ud; solana program deploy p.so'",
        "if [ -f p.so ]; then solana config set -ud; solana program deploy p.so; fi",
        "deploy() { solana config set -ud; solana program deploy p.so; }; deploy",
        "[ -f k.json ] || cp d.json k.json; solana config set -ud; solana program deploy p.so",
        "for p in a b; do solana config set -ud; solana program deploy $p.so; done",
        // Whatever the branch does, it is a test cluster.
        "solana config set -ud; if [ -f x ]; then solana config set -ut; fi; solana program deploy p.so",
    ] {
        let d = decide(command, Network::Mainnet, false);
        assert_eq!(d, Decision::Defer, "{command}");
    }
    let branches = [
        "[ -f x ] && solana config set -ud; ",
        "[ \"$NET\" = devnet ] && solana config set -ud\n",
        "npm run build && solana config set -ud\n",
        "if [ \"$NET\" = devnet ]; then solana config set --url devnet; fi; ",
        "if [ \"$NET\" = devnet ]\nthen\n  solana config set --url devnet\nfi\n",
        "case \"$NET\" in devnet) solana config set -ud;; esac; ",
        "while read -r net; do solana config set -ud; done < nets; ",
        "use_devnet() { solana config set -ud; }; ",
        "solana config set -ud & ",
    ];
    for branch in branches {
        for deploy in [
            "solana program deploy p.so".to_string(),
            format!("solana transfer {DEST} 0.5"),
            "spl-token create-token".to_string(),
        ] {
            let command = format!("{branch}{deploy}");
            for network in [Network::Mainnet, Network::Unknown] {
                let d = decide(&command, network, false);
                assert!(stops(&d), "{network:?}: {command}: {d:?}");
            }
            let d = decide(&command, Network::Devnet, false);
            assert!(!is_ask(&d), "{command}: {d:?}");
        }
    }
    // `anchor` takes its cluster from the project.
    let dir = TempDir::new("cluster-flags");
    let ctx = Context {
        network: Network::Mainnet,
        anchor_network: Network::Localnet,
        plugin_data: dir.join("data"),
        project_dir: dir.path().to_path_buf(),
    };
    let mut policy = Policy::default();
    policy.runtime.tier = Tier::Relaxed;
    for branch in branches {
        let command = format!("{branch}anchor deploy");
        let d = bash::decide(&command, &ctx, &policy).0;
        assert_eq!(d, Decision::Defer, "{command}");
    }
}
