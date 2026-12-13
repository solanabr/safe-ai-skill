//! A local port that the line forwards to a mainnet host (`ssh -L 8899:<host>:443`, its option cluster
//! and `-o LocalForward` forms, the `LocalForward` of an `-F` file, `socat TCP-LISTEN:… OPENSSL:<host>:…`,
//! and autossh, Caddy, GOST, chisel, `cloudflared access tcp` and rinetd): a Solana command on the same
//! line that names a local cluster reaches mainnet, and is judged as on mainnet, as when it names the
//! host itself.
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

/// Forwards of a local port to a mainnet host by the other forwarders the reader knows.
fn other_forwards() -> Vec<String> {
    vec![
        format!("autossh -M 0 -fN -L 8899:{MAINNET}:443 bastion"),
        format!("autossh -M 20000 -fNo 'LocalForward 8899 {MAINNET}:443' bastion"),
        format!("caddy reverse-proxy --from :8899 --to https://{MAINNET}"),
        "caddy run --config rpc.Caddyfile".to_string(),
        "caddy start -c caddy.json".to_string(),
        format!("gost -L tcp://:8899/{MAINNET}:443"),
        "gost -C gost.yml".to_string(),
        format!("chisel client https://tunnel.example.com 8899:{MAINNET}:443"),
        format!("cloudflared access tcp --hostname {MAINNET} --url localhost:8899"),
        "rinetd -f -c rinetd.conf".to_string(),
    ]
}

/// Other uses of those forwarders: to a test cluster, to this machine, from the far side, and the
/// same program names for something else.
fn other_uses() -> Vec<String> {
    vec![
        "autossh -M 0 -fNL 8899:api.devnet.solana.com:443 bastion".to_string(),
        format!("autossh -M 0 -fN -R 8899:{MAINNET}:443 bastion"),
        "caddy reverse-proxy --from :8899 --to https://api.devnet.solana.com".to_string(),
        "caddy reverse-proxy --from :3000 --to localhost:8899".to_string(),
        "caddy run --config site.Caddyfile".to_string(),
        "caddy run".to_string(),
        "caddy file-server --listen :8080".to_string(),
        "gost -L tcp://:8899/api.devnet.solana.com:443".to_string(),
        format!("gost -L rtcp://:8899/{MAINNET}:443 -F socks5://10.0.0.5:1080"),
        "chisel client https://tunnel.example.com 8899:api.devnet.solana.com:443".to_string(),
        format!("chisel client https://tunnel.example.com R:8899:{MAINNET}:443"),
        "chisel list".to_string(),
        "cloudflared access tcp --hostname rpc.example.com --url localhost:8899".to_string(),
        "cloudflared tunnel --url http://localhost:8899".to_string(),
        "rinetd -c devnet-rinetd.conf".to_string(),
    ]
}

/// The tiers to check: Off too where the tests can set it.
fn tiers() -> Vec<Tier> {
    let mut tiers = vec![Tier::Relaxed, Tier::Medium, Tier::High];
    if cfg!(all(unix, feature = "test-hooks")) {
        tiers.insert(0, Tier::Off);
    }
    tiers
}

/// A project with config files that forward a local port to a mainnet host (ssh, Caddy, GOST,
/// rinetd), and some that do not.
fn world(tag: &str) -> BashWorld {
    let w = BashWorld::new(tag);
    let files = [
        (
            "tunnel.conf",
            format!("Host bastion\n  HostName 192.0.2.1\n  LocalForward 8899 {MAINNET}:443\n"),
        ),
        (
            "rpc.Caddyfile",
            format!(":8899 {{\n\treverse_proxy https://{MAINNET} {{\n\t\theader_up Host {{upstream_hostport}}\n\t}}\n}}\n"),
        ),
        (
            "caddy.json",
            format!(
                r#"{{"apps":{{"http":{{"servers":{{"rpc":{{"listen":[":8899"],"routes":[{{"handle":[{{"handler":"reverse_proxy","upstreams":[{{"dial":"{MAINNET}:443"}}]}}]}}]}}}}}}}}}}"#
            ),
        ),
        (
            "gost.yml",
            format!("services:\n- name: rpc\n  addr: \":8899\"\n  handler:\n    type: tcp\n  listener:\n    type: tcp\n  forwarder:\n    nodes:\n    - name: target-0\n      addr: {MAINNET}:443\n"),
        ),
        (
            "rinetd.conf",
            format!("# the RPC port\nlogfile /var/log/rinetd.log\n0.0.0.0 8899 {MAINNET} 443\n"),
        ),
        (
            "site.Caddyfile",
            format!(":3000 {{\n\theader Content-Security-Policy \"connect-src 'self' https://{MAINNET}\"\n\treverse_proxy localhost:5173\n}}\n"),
        ),
        (
            "devnet-rinetd.conf",
            "0.0.0.0 8899 api.devnet.solana.com 443\n".to_string(),
        ),
    ];
    for (name, text) in files {
        std::fs::write(w.proj.join(name), text).unwrap();
    }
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
fn the_other_forwarders_get_the_verdict_of_ssh_l_at_every_tier() {
    let w = world("forwarded-more");
    let ssh = format!("ssh -fNL 8899:{MAINNET}:443 bastion");
    let commands = [
        format!("solana transfer {DEST} 1 --url http://localhost:8899"),
        format!("solana transfer {DEST} 1 -ul --allow-unfunded-recipient"),
        "solana program deploy target/deploy/p.so --url http://127.0.0.1:8899".to_string(),
    ];
    for tier in tiers() {
        for command in &commands {
            let want = w.verdict(tier, &format!("{ssh} & {command}"));
            // Off decides nothing; every other tier judges the line as on mainnet.
            assert_eq!(want.is_empty(), tier == Tier::Off, "{tier:?}: {command}");
            let lines: Vec<String> = other_forwards()
                .iter()
                .map(|forward| format!("{forward} & {command}"))
                .collect();
            w.expect(tier, &want, &lines);
        }
    }
}

#[test]
fn caddy_run_reads_the_projects_caddyfile_when_no_config_is_named() {
    let w = world("forwarded-caddyfile");
    std::fs::write(
        w.proj.join("Caddyfile"),
        format!(":8899 {{\n\treverse_proxy {{\n\t\tto https://{MAINNET}\n\t}}\n}}\n"),
    )
    .unwrap();
    let line = format!("caddy run & solana transfer {DEST} 1 --url http://localhost:8899");
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        w.expect(tier, "deny", &[&line]);
    }
}

#[test]
fn other_uses_of_the_forwarders_and_the_tools_alone_stay_as_they_were() {
    let w = world("forwarded-more-others");
    let plain = format!("solana transfer {DEST} 1 --url http://localhost:8899");
    let lines: Vec<String> = other_uses()
        .iter()
        .map(|other| format!("{other} & {plain}"))
        .collect();
    w.expect(Tier::Relaxed, "", &lines);
    w.expect(Tier::Medium, "", &lines);
    w.expect(Tier::High, "ask", &lines);
    // Without a Solana command there is nothing to judge, a forward to mainnet included.
    let alone: Vec<String> = other_forwards().into_iter().chain(other_uses()).collect();
    for tier in tiers() {
        w.expect(tier, "", &alone);
    }
}

#[test]
fn with_the_solana_rules_off_nothing_changes() {
    let w = world("forwarded-off");
    for forward in forwards().into_iter().chain(other_forwards()) {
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
