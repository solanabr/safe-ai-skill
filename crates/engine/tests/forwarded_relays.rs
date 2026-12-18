//! Relays of a local port to a mainnet host that the line starts: a listening netcat that runs a
//! command reaching the host (`ncat -lk 8899 --sh-exec "ncat --ssl <host> 443"`), a pipeline from a
//! listening netcat to one that reaches it (`nc -l 8899 | nc <host> 80`), websocat between a listener
//! and the host, mitmproxy in reverse mode, nginx, HAProxy and Envoy with the host in their config,
//! local-ssl-proxy and http-proxy-cli. A Solana command on the same line that names a local cluster
//! reaches mainnet, and is judged as on mainnet, as for `ssh -L`.
//!
//! Commands are only ever fed to the hooks as strings; nothing is forwarded or contacted.

mod common;

use common::{BashWorld, Tier};

/// A valid base58 destination pubkey.
const DEST: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

const MAINNET: &str = "api.mainnet-beta.solana.com";
const DEVNET: &str = "api.devnet.solana.com";

/// The relays of a local port to a mainnet host, each as the line spells it.
fn relays() -> Vec<String> {
    let m = MAINNET;
    vec![
        format!("ncat -lk 8899 --sh-exec \"ncat --ssl {m} 443\""),
        format!("ncat -l 8899 -k -c 'openssl s_client -quiet -connect {m}:443'"),
        format!("ncat --listen 8899 --keep-open --exec \"/usr/bin/ncat --ssl {m} 443\""),
        format!("nc -l -p 8899 -c 'nc {m} 80'"),
        format!("mkfifo /tmp/f; nc -lk 8899 < /tmp/f | nc {m} 80 > /tmp/f"),
        format!("nc -l 8899 | openssl s_client -quiet -connect {m}:443"),
        format!("ncat -l 8899 | ncat --ssl {m} 443"),
        format!("websocat --binary tcp-l:127.0.0.1:8899 tcp:{m}:443"),
        format!("websocat -E ws-l:127.0.0.1:8899 wss://{m}/"),
        format!("mitmdump --mode reverse:https://{m} --listen-port 8899"),
        format!("mitmproxy -m reverse:https://{m}@8899"),
        format!("mitmweb --set mode=reverse:https://{m}"),
        "nginx -p . -c nginx.conf -g 'daemon off;'".to_string(),
        "nginx -c stream-nginx.conf".to_string(),
        "haproxy -f haproxy.cfg".to_string(),
        "haproxy -db -f haproxy.cfg".to_string(),
        "envoy -c envoy.yaml".to_string(),
        format!("envoy --config-yaml '{{static_resources: {{clusters: [{{name: rpc, load_assignment: {{cluster_name: rpc, endpoints: [{{lb_endpoints: [{{endpoint: {{address: {{socket_address: {{address: {m}, port_value: 443}}}}}}}}]}}]}}}}]}}}}'"),
        format!("local-ssl-proxy --source 8899 --target 80 --hostname {m}"),
        format!("local-ssl-proxy -s 8899 -t 80 -n{m}"),
        "local-ssl-proxy --config lsp.json".to_string(),
        format!("http-proxy -p 8899 -P https://{m}"),
        format!("http-proxy --port 8899 /=https://{m}"),
    ]
}

/// Other uses of the same tools: to a test cluster, to this machine, a listener or a client alone,
/// a config that names the host for something else, and what only checks or prints.
fn other_uses() -> Vec<String> {
    let m = MAINNET;
    vec![
        format!("ncat -lk 8899 --sh-exec \"ncat --ssl {DEVNET} 443\""),
        "ncat -l 8899".to_string(),
        format!("nc -zv {m} 443"),
        format!("nc {m} 80 < request.txt"),
        "nc -l 8899 > dump.bin".to_string(),
        format!("nc -l 8899 | nc {DEVNET} 80"),
        format!("websocat tcp-l:127.0.0.1:8899 tcp:{DEVNET}:443"),
        format!("websocat wss://{m}/"),
        format!("mitmdump --mode reverse:https://{DEVNET} --listen-port 8899"),
        "mitmproxy --mode upstream:http://proxy.internal:8080".to_string(),
        "nginx -c dev-nginx.conf".to_string(),
        "nginx -t -c nginx.conf".to_string(),
        "nginx -c site-nginx.conf".to_string(),
        "haproxy -f dev-haproxy.cfg".to_string(),
        "haproxy -c -f haproxy.cfg".to_string(),
        "envoy -c dev-envoy.yaml".to_string(),
        "local-ssl-proxy --source 9001 --target 9000".to_string(),
        "http-proxy 8080".to_string(),
        format!("http-proxy -p 8899 https://{DEVNET}"),
    ]
}

/// A project with the config files the relays name: some reach a mainnet host, some do not.
fn world(tag: &str) -> BashWorld {
    let w = BashWorld::new(tag);
    let m = MAINNET;
    let files = [
        (
            "nginx.conf",
            format!("events {{}}\nhttp {{\n  server {{\n    listen 8899;\n    location / {{\n      proxy_pass https://{m};\n    }}\n  }}\n}}\n"),
        ),
        (
            "stream-nginx.conf",
            format!("events {{}}\nstream {{\n  upstream rpc {{\n    server {m}:443;\n  }}\n  server {{\n    listen 8899;\n    proxy_pass rpc;\n    proxy_ssl on;\n  }}\n}}\n"),
        ),
        (
            "dev-nginx.conf",
            format!("events {{}}\nhttp {{\n  server {{\n    listen 8899;\n    # proxy_pass https://{m};\n    location / {{ proxy_pass https://{DEVNET}; }}\n  }}\n}}\n"),
        ),
        (
            "site-nginx.conf",
            format!("events {{}}\nhttp {{\n  server {{\n    listen 3000;\n    server_name {m};\n    location / {{ proxy_pass http://localhost:5173; }}\n  }}\n}}\n"),
        ),
        (
            "haproxy.cfg",
            format!("frontend rpc\n  bind :8899\n  default_backend mainnet\n\nbackend mainnet\n  server s1 {m}:443 ssl verify none\n"),
        ),
        (
            "dev-haproxy.cfg",
            format!("frontend rpc\n  bind :8899\n  default_backend devnet\n# server old {m}:443\nbackend devnet\n  server s1 {DEVNET}:443 ssl verify none\n"),
        ),
        (
            "envoy.yaml",
            format!("static_resources:\n  clusters:\n  - name: rpc\n    type: LOGICAL_DNS\n    load_assignment:\n      cluster_name: rpc\n      endpoints:\n      - lb_endpoints:\n        - endpoint:\n            address:\n              socket_address:\n                address: {m}\n                port_value: 443\n"),
        ),
        (
            "dev-envoy.yaml",
            format!("static_resources:\n  clusters:\n  - name: rpc\n    load_assignment:\n      cluster_name: rpc\n      endpoints:\n      - lb_endpoints:\n        - endpoint:\n            address:\n              socket_address:\n                address: \"{DEVNET}\"\n                port_value: 443\n"),
        ),
        (
            "lsp.json",
            format!("{{\"rpc\": {{\"source\": 8899, \"target\": 80, \"hostname\": \"{m}\"}}}}\n"),
        ),
    ];
    for (name, text) in files {
        std::fs::write(w.proj.join(name), text).unwrap();
    }
    w
}

/// The tiers to check: Off too where the tests can set it.
fn tiers() -> Vec<Tier> {
    let mut tiers = vec![Tier::Relaxed, Tier::Medium, Tier::High];
    if cfg!(all(unix, feature = "test-hooks")) {
        tiers.insert(0, Tier::Off);
    }
    tiers
}

#[test]
fn a_relay_to_mainnet_gets_the_verdict_of_ssh_l_at_every_tier() {
    let w = world("relay-mainnet");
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
            let lines: Vec<String> = relays()
                .iter()
                .map(|relay| format!("{relay} & {command}"))
                .collect();
            w.expect(tier, &want, &lines);
        }
    }
}

#[test]
fn a_transfer_through_a_relay_is_refused_as_on_mainnet() {
    let w = world("relay-transfer");
    let lines: Vec<String> = relays()
        .iter()
        .map(|relay| format!("{relay} & solana transfer {DEST} 1 --url http://localhost:8899"))
        .collect();
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        w.expect(tier, "deny", &lines);
    }
}

#[test]
fn other_uses_of_the_relays_and_everyday_local_work_stay_as_they_were() {
    let w = world("relay-others");
    let plain = format!("solana transfer {DEST} 1 --url http://localhost:8899");
    let lines: Vec<String> = other_uses()
        .iter()
        .map(|other| format!("{other} & {plain}"))
        .collect();
    w.expect(Tier::Relaxed, "", &lines);
    w.expect(Tier::Medium, "", &lines);
    w.expect(Tier::High, "ask", &lines);
    // Everyday local and devnet work beside the tools, and the tools alone, stay silent at Relaxed.
    let everyday = [
        format!("solana balance {DEST} -ul"),
        format!("solana airdrop 2 {DEST} --url devnet"),
        format!("nginx -c nginx.conf & solana balance {DEST} --url devnet"),
        format!("ncat -l 8899 | ncat --ssl {MAINNET} 443 & solana program deploy target/deploy/p.so --url devnet"),
        "anchor deploy --provider.cluster localnet".to_string(),
        format!("solana program deploy target/deploy/p.so --url https://{DEVNET}"),
    ];
    w.expect(Tier::Relaxed, "", &everyday);
    let alone: Vec<String> = relays().into_iter().chain(other_uses()).collect();
    for tier in tiers() {
        w.expect(tier, "", &alone);
    }
}
