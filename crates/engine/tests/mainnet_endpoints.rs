//! Mainnet RPC endpoints whose names do not say `mainnet`: Helius's Sender and Gatekeeper hosts, the
//! Solana hosts of dRPC, Shyft, PublicNode, NOWNodes and OnFinality, and the Solana paths of the hosts
//! that Ankr, dRPC and ERPC share between chains. A command that names one is judged as on mainnet,
//! where the reader used to call it an unidentified cluster: a Solana command run in a container, and
//! a script given the URL in a variable.
//!
//! Commands are only ever fed to the hook as strings; no endpoint is contacted.

mod common;

use common::{BashWorld, Tier};

/// A valid base58 destination pubkey.
const DEST: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

/// One documented URL form per provider, with a made-up key.
const ENDPOINTS: &[&str] = &[
    "https://sender.helius-rpc.com/fast",
    "http://ams-sender.helius-rpc.com/fast",
    "https://beta.helius-rpc.com/?api-key=k",
    "https://solana.drpc.org",
    "https://lb.drpc.live/solana/k",
    "https://lb.drpc.org/ogrpc?network=solana&dkey=k",
    "https://rpc.shyft.to/?api_key=k",
    "https://solana-rpc.publicnode.com",
    "https://sol.nownodes.io",
    "https://solana.api.onfinality.io/public",
    "https://rpc.ankr.com/solana/k",
    "https://edge.erpc.global?api-key=k",
];

#[test]
fn a_solana_command_in_a_container_naming_one_is_judged() {
    let w = BashWorld::new("mainnet-endpoints-container");
    let lines: Vec<String> = ENDPOINTS
        .iter()
        .map(|url| format!("docker exec app solana transfer {DEST} 1 --url '{url}'"))
        .collect();
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        w.expect(tier, "deny", &lines);
    }
}

#[test]
fn a_script_given_one_asks_as_on_mainnet() {
    let w = BashWorld::new("mainnet-endpoints-script");
    let lines: Vec<String> = ENDPOINTS
        .iter()
        .flat_map(|url| {
            [
                format!("RPC_URL='{url}' node scripts/send.js"),
                format!("ANCHOR_PROVIDER_URL='{url}' node scripts/send.js"),
            ]
        })
        .collect();
    w.expect(Tier::Relaxed, "ask", &lines);
    w.expect(Tier::Medium, "ask", &lines);
    w.expect(Tier::High, "deny", &lines);
}

#[test]
fn the_block_closes_jitos_mainnet_block_engines_inside_at_every_tier() {
    let data = safe_ai_skill::firewall::domain::builtin();
    let off = safe_ai_skill::firewall::domain::protections();
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        for (switch, list) in [("on", data), ("off", off)] {
            let hosts = list.deny_domains_at(tier);
            for host in [
                "mainnet.block-engine.jito.wtf",
                "*.mainnet.block-engine.jito.wtf",
            ] {
                assert!(hosts.contains(&host), "{host} at {tier:?}, switch {switch}");
            }
            // Its testnet block engines are no mainnet.
            assert!(
                !hosts.iter().any(|h| h.contains("testnet.block-engine")),
                "{tier:?}"
            );
        }
    }
}

/// Hosts whose providers' docs give them for Solana mainnet alone: RPC, WebSocket streams and gRPC.
const MAINNET_ONLY_HOSTS: &[&str] = &[
    "rpc.shyft.to",
    "solana-rpc.publicnode.com",
    "solana-yellowstone-grpc.publicnode.com",
    "solana.api.onfinality.io",
    "solana-mainnet.infura.io",
    "solana-mainnet.gateway.tatum.io",
    "solana-mainnet-grpc.gateway.tatum.io",
    "mainnet.solana.validationcloud.io",
    "yellowstone-solana-mainnet.core.chainstack.com",
    "solana-mainnet.streaming.alchemy.com",
    "solana-mainnet-ewr.streaming.alchemy.com",
    "solana-mainnet-slc.streaming.alchemy.com",
    "solana-mainnet-fra.streaming.alchemy.com",
    "solana-mainnet-tyo.streaming.alchemy.com",
];

#[test]
fn the_block_closes_the_providers_mainnet_only_hosts_inside_at_every_tier() {
    let data = safe_ai_skill::firewall::domain::builtin();
    let off = safe_ai_skill::firewall::domain::protections();
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        for (switch, list) in [("on", data), ("off", off)] {
            let hosts = list.deny_domains_at(tier);
            for host in MAINNET_ONLY_HOSTS {
                assert!(hosts.contains(host), "{host} at {tier:?}, switch {switch}");
            }
        }
    }
    // The same providers' test-cluster hosts stay open at Relaxed, and a host that serves other chains
    // too, or whose docs do not say it serves mainnet alone, is not closed at any tier.
    let relaxed = data.deny_domains_at(Tier::Relaxed);
    for host in [
        "devnet-rpc.shyft.to",
        "solana-testnet-rpc.publicnode.com",
        "solana-devnet.api.onfinality.io",
        "solana-devnet.infura.io",
        "solana-devnet.gateway.tatum.io",
        "devnet.solana.validationcloud.io",
        "solana-devnet.streaming.alchemy.com",
    ] {
        assert!(!relaxed.contains(&host), "{host}");
    }
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        let hosts = data.deny_domains_at(tier);
        for host in [
            "rpc.ankr.com",
            "lb.drpc.live",
            "lb.drpc.org",
            "edge.erpc.global",
            "go.getblock.io",
            "svc.blockdaemon.com",
            "sol.nownodes.io",
            "*.streaming.alchemy.com",
            "*.gateway.tatum.io",
            "*.publicnode.com",
        ] {
            assert!(!hosts.contains(&host), "{host} at {tier:?}");
        }
    }
}

#[test]
fn the_same_providers_other_networks_and_chains_stay_as_they_were() {
    let w = BashWorld::new("mainnet-endpoints-others");
    let others = [
        "https://rpc.ankr.com/solana_devnet/k",
        "https://rpc.ankr.com/eth/k",
        "https://lb.drpc.live/ethereum/k",
        "https://edge.erpc.global/eth?api-key=k",
        "https://devnet-rpc.shyft.to/?api_key=k",
        "https://solana-devnet.drpc.org",
    ];
    let scripts: Vec<String> = others
        .iter()
        .map(|url| format!("RPC_URL='{url}' node scripts/send.js"))
        .collect();
    w.expect(Tier::Relaxed, "", &scripts);
    // A devnet transfer in a container is the container's business.
    let devnet =
        format!("docker exec app solana transfer {DEST} 1 --url https://solana-devnet.drpc.org");
    w.expect(Tier::Relaxed, "", &[devnet]);
}
