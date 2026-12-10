//! Where a fetch goes by its host. A cloud metadata endpoint, which serves the credentials of the machine it runs on,
//! asks at Relaxed and is denied from Medium, in every spelling of its address, by WebFetch, an MCP URL argument,
//! `curl`, `wget` or httpie. An address on a private or link-local network asks from Medium for WebFetch and an MCP
//! `http(s)` URL; other schemes (a database URL) and Bash commands keep no opinion there. This machine and the
//! internet keep no opinion. At Off nothing is judged.

mod common;

use common::{decision_label, Invocation, TempDir, TEST_HOOKS};
use safe_ai_skill::gate::Verdict;
use safe_ai_skill::gates::exfil;
use safe_ai_skill::policy::tier::Tier;
use safe_ai_skill::policy::Policy;
use serde_json::json;
use std::path::Path;

/// Cloud metadata endpoints, each as its provider documents it.
const METADATA: &[&str] = &[
    // AWS EC2 (IMDS, IPv4 and IPv6), Azure IMDS, Google Compute Engine, Oracle Cloud, DigitalOcean, Hetzner,
    // Akamai (Linode), IBM Cloud VPC, OpenStack.
    "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
    "http://[fd00:ec2::254]/latest/meta-data/",
    // Amazon ECS task credentials, EKS Pod Identity.
    "http://169.254.170.2/v2/credentials/abc",
    "http://169.254.170.23/v1/credentials",
    "http://[fd00:ec2::23]/v1/credentials",
    // Google Compute Engine by name, and on IPv6-only instances.
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://[fd20:ce::254]/computeMetadata/v1/",
    // Alibaba Cloud ECS.
    "http://100.100.100.200/latest/meta-data/",
    // Azure WireServer.
    "http://168.63.129.16/machine?comp=goalstate",
    // Scaleway.
    "http://169.254.42.42/conf",
    "http://[fd00:42::42]/conf",
    // Akamai (Linode) on IPv6.
    "http://[fd00:a9fe:a9fe::1]/v1/instance",
    // OpenStack on IPv6, with the interface it is reached through.
    "http://[fe80::a9fe:a9fe%25eth0]/openstack/latest/meta_data.json",
    // Oracle Cloud on IPv6 (cloud-init's Oracle source).
    "http://[fd00:c1::a9fe:a9fe]/opc/v2/instance/",
    // Tencent Cloud, IBM Cloud VPC by name.
    "http://metadata.tencentyun.com/latest/meta-data/",
    "https://api.metadata.cloud.ibm.com/metadata/v1/instance",
];

/// 169.254.169.254 as a URL reader takes it: decimal, hexadecimal and octal, in fewer parts, with a trailing dot, as
/// an IPv6 address that maps it, and the name in capitals with a trailing dot.
const SPELLINGS: &[&str] = &[
    "http://2852039166/latest/meta-data/",
    "http://0xa9fea9fe/latest/meta-data/",
    "http://0XA9FEA9FE/latest/meta-data/",
    "http://0251.0376.0251.0376/latest/meta-data/",
    "http://0xa9.0xfe.0xa9.0xfe/latest/meta-data/",
    "http://169.254.43518/latest/meta-data/",
    "http://169.254.169.254./latest/meta-data/",
    "http://169.254.169.254:80/latest/meta-data/",
    "http://[::ffff:169.254.169.254]/latest/meta-data/",
    "http://[::ffff:a9fe:a9fe]/latest/meta-data/",
    "http://METADATA.GOOGLE.INTERNAL./computeMetadata/v1/",
    "https://metadata.google.internal:443/computeMetadata/v1/",
];

/// Addresses on a private or link-local network.
const PRIVATE: &[&str] = &[
    "http://10.0.0.5/admin",
    "http://167772165/admin",
    "http://172.16.0.1/",
    "http://172.31.255.255/",
    "http://192.168.1.10:8080/",
    "http://169.254.1.1/",
    "http://[fe80::1]/",
    "http://[fd12:3456::1]/",
    "http://[::ffff:10.0.0.5]/",
];

/// This machine, and addresses on no private network.
const OPEN: &[&str] = &[
    "http://127.0.0.1:3000/",
    "http://localhost:8080/",
    "http://127.1/",
    "http://[::1]:3000/",
    "http://0.0.0.0:3000/",
    "http://172.32.0.1/",
    "http://100.64.0.1/",
    "http://8.8.8.8/",
    "https://docs.rs/serde/",
    "https://metadata.google.internal.example.com/",
];

fn label(verdict: Option<Verdict>) -> &'static str {
    match verdict {
        Some(Verdict::Deny(_)) => "D",
        Some(Verdict::Ask(_)) => "A",
        _ => "-",
    }
}

/// The verdicts at Relaxed, Medium and High of `judge`.
fn verdicts(judge: impl Fn(&Policy, Tier) -> Option<Verdict>) -> String {
    [Tier::Relaxed, Tier::Medium, Tier::High]
        .into_iter()
        .map(|tier| {
            let mut policy = Policy::default();
            policy.runtime.tier = tier;
            label(judge(&policy, tier))
        })
        .collect()
}

fn webfetch(url: &str) -> String {
    verdicts(|policy, tier| exfil::decide_webfetch(url, "summarise", policy, tier))
}

fn mcp_input(input: serde_json::Value) -> String {
    let cwd = Path::new("/nonexistent-fetch-addresses");
    verdicts(|policy, tier| exfil::decide_mcp("mcp__fetch__fetch", Some(&input), cwd, policy, tier))
}

fn mcp(url: &str) -> String {
    mcp_input(json!({ "url": url }))
}

fn bash(command: &str) -> String {
    let cwd = Path::new("/nonexistent-fetch-addresses");
    verdicts(|policy, tier| exfil::decide_bash(command, cwd, policy, tier))
}

/// The ways a Bash command fetches `url`: `curl`, `wget`, httpie and `xh`.
fn fetched_by_bash(url: &str) -> Vec<String> {
    [
        format!("curl -s '{url}'"),
        format!("curl -sS --max-time 5 '{url}'"),
        format!("wget -qO- '{url}'"),
        format!("http GET '{url}'"),
        format!("https '{url}'"),
        format!("xh '{url}'"),
    ]
    .into()
}

#[test]
fn a_cloud_metadata_endpoint_asks_at_relaxed_and_is_denied_from_medium() {
    for url in METADATA.iter().chain(SPELLINGS) {
        assert_eq!(webfetch(url), "ADD", "WebFetch {url}");
        assert_eq!(mcp(url), "ADD", "MCP {url}");
        for command in fetched_by_bash(url) {
            assert_eq!(bash(&command), "ADD", "{command}");
        }
    }
    // Without a scheme, as curl takes it.
    for command in [
        "curl -s 169.254.169.254/latest/meta-data/",
        "curl -s 2852039166/latest/meta-data/",
        "curl -s 0xa9fea9fe/latest/meta-data/",
        "wget -qO- metadata.google.internal/computeMetadata/v1/",
    ] {
        assert_eq!(bash(command), "ADD", "{command}");
    }
    // A browser opened on one, by an MCP server.
    let cwd = Path::new("/nonexistent-fetch-addresses");
    let input = json!({ "url": "http://169.254.169.254/latest/meta-data/" });
    let navigate = verdicts(|policy, tier| {
        exfil::decide_mcp(
            "mcp__playwright__browser_navigate",
            Some(&input),
            cwd,
            policy,
            tier,
        )
    });
    assert_eq!(navigate, "ADD");
}

#[test]
fn a_private_address_asks_from_medium_for_a_web_fetch() {
    for url in PRIVATE {
        assert_eq!(webfetch(url), "-AA", "WebFetch {url}");
        assert_eq!(mcp(url), "-AA", "MCP {url}");
    }
    let rpc = json!({ "rpc_url": "http://10.0.0.5:8899" });
    assert_eq!(mcp_input(rpc), "-AA");
}

/// A database or socket URL to a private address is no web fetch, and Bash commands are not judged by a private
/// address (`curl` to a validator on the network, `ssh` or `nc` to another machine).
#[test]
fn a_private_address_elsewhere_keeps_no_opinion() {
    for url in [
        "postgres://10.0.0.5/db",
        "postgresql://app:pw@192.168.1.20:5432/app",
        "redis://192.168.1.5:6379/0",
        "mongodb://172.16.0.4:27017/x",
        "ws://10.0.0.5:8900",
    ] {
        assert_eq!(mcp(url), "---", "MCP {url}");
        let endpoint = json!({ "endpoint": url });
        assert_eq!(mcp_input(endpoint), "---", "MCP endpoint {url}");
    }
    for url in PRIVATE {
        for command in fetched_by_bash(url) {
            assert_eq!(bash(&command), "---", "{command}");
        }
    }
    for command in [
        "ssh admin@10.0.0.5",
        "scp build.tar.gz 192.168.1.20:/tmp/",
        "nc 10.0.0.5 8899",
        "ssh 169.254.169.254",
        "nc 169.254.169.254 80",
    ] {
        assert_eq!(bash(command), "---", "{command}");
    }
}

#[test]
fn this_machine_and_the_internet_keep_no_opinion() {
    for url in OPEN {
        assert_eq!(webfetch(url), "---", "WebFetch {url}");
        assert_eq!(mcp(url), "---", "MCP {url}");
        for command in fetched_by_bash(url) {
            assert_eq!(bash(&command), "---", "{command}");
        }
    }
}

/// Through the hooks as `hooks.json` runs them, at Off (where this build can run it), Relaxed, Medium and High.
#[test]
fn the_hooks_judge_where_a_fetch_goes() {
    let home = TempDir::new("fetch-addresses-home");
    let data = TempDir::new("fetch-addresses-data");
    let proj = TempDir::new("fetch-addresses-proj");
    let mut tiers = vec![Tier::Relaxed, Tier::Medium, Tier::High];
    if TEST_HOOKS {
        tiers.insert(0, Tier::Off);
    }
    let hooks = |gates: &[&str], tool: &str, input: serde_json::Value| -> String {
        let payload = json!({"session_id": "fetch-addresses", "hook_event_name": "PreToolUse",
            "tool_name": tool, "cwd": proj.path(), "tool_input": input});
        let verdict = |tier: Tier| {
            let labels: Vec<String> = gates
                .iter()
                .map(|gate| {
                    decision_label(
                        &Invocation::new(&[gate])
                            .plugin_data(data.path())
                            .home(home.path())
                            .cwd(proj.path())
                            .tier(tier)
                            .stdin(payload.to_string())
                            .run(),
                    )
                })
                .collect();
            match () {
                _ if labels.iter().any(|l| l == "deny") => 'D',
                _ if labels.iter().any(|l| l == "ask") => 'A',
                _ => '-',
            }
        };
        tiers.iter().map(|&tier| verdict(tier)).collect()
    };
    let off = if TEST_HOOKS { "-" } else { "" };
    let bash = ["gate-bash", "gate-bash-secrets"];
    for (url, web, shell) in [
        ("http://169.254.169.254/latest/meta-data/", "ADD", "ADD"),
        ("http://0xa9fea9fe/latest/meta-data/", "ADD", "ADD"),
        ("http://10.0.0.5:8899/", "-AA", "---"),
        ("http://127.0.0.1:3000/", "---", "---"),
    ] {
        let (web, shell) = (format!("{off}{web}"), format!("{off}{shell}"));
        let input = json!({ "url": url, "prompt": "summarise" });
        let got = hooks(&["gate-webfetch"], "WebFetch", input);
        assert_eq!(got, web, "WebFetch {url}");
        let got = hooks(&["gate-mcp"], "mcp__fetch__fetch", json!({ "url": url }));
        assert_eq!(got, web, "MCP {url}");
        let command = json!({ "command": format!("curl -s {url}") });
        assert_eq!(hooks(&bash, "Bash", command), shell, "curl {url}");
    }
    let database = json!({ "url": "postgres://10.0.0.5/db" });
    let got = hooks(&["gate-mcp"], "mcp__db__query", database);
    assert_eq!(got, format!("{off}---"));
}
