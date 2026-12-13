//! A local port that the line forwards to a mainnet host (`ssh -L 8899:<host>:443`, its option cluster
//! and `-o LocalForward` forms, the `LocalForward` of an `-F` file, `socat TCP-LISTEN:… OPENSSL:<host>:…`):
//! a Solana command on the same line that names a local cluster reaches mainnet, and is judged as on
//! mainnet, as when it names the host itself.
//!
//! Commands are only ever fed to the hooks as strings; nothing is forwarded or contacted.

mod common;

use common::{decision_label, write_cli_config, BashWorld, Invocation, Tier};

/// A valid base58 destination pubkey.
const DEST: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

const MAINNET: &str = "api.mainnet-beta.solana.com";

/// The forwards of a local port to a mainnet host, each as the line spells it.
fn forwards() -> Vec<String> {
    vec![
        format!("ssh -fN -L 8899:{MAINNET}:443 bastion"),
        format!("ssh -fNL 8899:{MAINNET}:443 bastion"),
        format!("ssh -fNL8899:{MAINNET}:443 bastion"),
        format!("ssh bastion -fN -L 127.0.0.1:8899:{MAINNET}:443"),
        format!("ssh -o 'LocalForward 8899 {MAINNET}:443' -fN bastion"),
        format!("ssh -o LocalForward='8899 {MAINNET}:443' -fN bastion"),
        "ssh -F tunnel.conf -fN bastion".to_string(),
        format!("socat TCP-LISTEN:8899,fork,reuseaddr OPENSSL:{MAINNET}:443"),
        "ssh -fNL 8899:rpc.shyft.to:443 bastion".to_string(),
    ]
}

/// A project with an ssh config file that forwards a local port to a mainnet host.
fn world(tag: &str) -> BashWorld {
    let w = BashWorld::new(tag);
    std::fs::write(
        w.proj.join("tunnel.conf"),
        format!("Host bastion\n  HostName 192.0.2.1\n  LocalForward 8899 {MAINNET}:443\n"),
    )
    .unwrap();
    w
}

#[test]
fn a_transfer_to_a_forwarded_local_port_is_refused_as_on_mainnet() {
    let w = world("forwarded-transfer");
    let lines: Vec<String> = forwards()
        .iter()
        .flat_map(|forward| {
            [
                format!("{forward} && solana transfer {DEST} 1 --url http://localhost:8899"),
                format!("{forward}; solana transfer {DEST} 1 -ul --allow-unfunded-recipient"),
                format!("{forward} && solana transfer {DEST} 1 --url http://127.0.0.1:8899/"),
            ]
        })
        .chain([format!(
            "socat TCP-LISTEN:8899,fork OPENSSL:{MAINNET}:443 & solana transfer {DEST} 1 --url http://localhost:8899"
        )])
        .collect();
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        w.expect(tier, "deny", &lines);
    }
    // The reason names where the cluster came from.
    let run = verdict_run(
        &w,
        Tier::Relaxed,
        &format!(
            "{} && solana transfer {DEST} 1 --url http://localhost:8899",
            forwards()[1]
        ),
        true,
    );
    assert!(
        run.contains("SOL transfer on mainnet") && run.contains(MAINNET),
        "{run}"
    );
}

#[test]
fn the_cli_configs_local_cluster_is_read_the_same_way() {
    let w = world("forwarded-config");
    write_cli_config(w.home.path(), "http://localhost:8899");
    let line = format!("{} && solana transfer {DEST} 1", forwards()[1]);
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        w.expect(tier, "deny", &[&line]);
    }
}

#[test]
fn a_deploy_to_a_forwarded_local_port_asks_as_on_mainnet() {
    let w = world("forwarded-deploy");
    let lines: Vec<String> = forwards()
        .iter()
        .map(|forward| {
            format!(
                "{forward} && solana program deploy target/deploy/p.so --url http://127.0.0.1:8899"
            )
        })
        .collect();
    w.expect(Tier::Relaxed, "ask", &lines);
    w.expect(Tier::Medium, "ask", &lines);
    w.expect(Tier::High, "deny", &lines);
}

#[test]
fn other_forwards_and_a_plain_local_cluster_stay_as_they_were() {
    let w = world("forwarded-others");
    let plain = format!("solana transfer {DEST} 1 --url http://localhost:8899");
    w.expect(Tier::Relaxed, "allow", &[&plain]);
    w.expect(Tier::Medium, "allow", &[&plain]);
    let others: Vec<String> = [
        "ssh -fNL 8899:api.devnet.solana.com:443 bastion",
        "ssh -fNL 8899:localhost:8899 devbox",
        "ssh -fNL 8899:rpc.ankr.com:443 bastion",
        "socat TCP-LISTEN:8899,fork TCP:10.0.0.5:8899",
    ]
    .iter()
    .map(|forward| format!("{forward} & {plain}"))
    .collect();
    w.expect(Tier::Relaxed, "", &others);
    w.expect(Tier::Medium, "", &others);
    // A test cluster the command names itself is that cluster.
    let devnet = format!(
        "{} && solana transfer {DEST} 1 --url https://api.devnet.solana.com",
        forwards()[1]
    );
    w.expect(Tier::Relaxed, "", &[&devnet]);
}

#[test]
fn with_the_solana_rules_off_nothing_changes() {
    let w = world("forwarded-off");
    for forward in forwards() {
        let line = format!("{forward} && solana transfer {DEST} 1 --url http://localhost:8899");
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            assert_eq!(verdict_run(&w, tier, &line, false), "", "{tier:?}: {line}");
        }
    }
}

/// `gate-bash`'s label for `command` at `tier` with the Solana rules `on` or off, and its reason.
fn verdict_run(w: &BashWorld, tier: Tier, command: &str, on: bool) -> String {
    let input = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "cwd": w.proj.path(),
        "tool_name": "Bash",
        "tool_input": { "command": command },
    });
    let data = common::TempDir::new("forwarded-data");
    let run = Invocation::new(&["gate-bash"])
        .plugin_data(data.path())
        .home(w.home.path())
        .tier(tier)
        .solana(on)
        .stdin(input.to_string())
        .run();
    match decision_label(&run).as_str() {
        "" => String::new(),
        label => format!("{label}: {}", run.stdout),
    }
}
