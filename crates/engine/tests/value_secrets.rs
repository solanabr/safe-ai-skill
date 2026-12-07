//! A variable whose value is a URL with a credential in it (an RPC endpoint with its key) is a
//! secret whatever its name: printing it is denied as printing a secret-named variable is. The
//! value is read from the hook's own environment and from the project's env files. A public
//! endpoint with no key passes.

mod common;

use common::{decision_label, Invocation, TempDir, Tier, TEST_HOOKS};
use serde_json::json;

const KEYED: &str = "https://mainnet.helius-rpc.com/?api-key=3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f";
const KEY: &str = "3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f";
const KEYLESS: [&str; 3] = [
    "https://api.devnet.solana.com",
    "http://127.0.0.1:8899",
    "https://api.mainnet-beta.solana.com",
];
/// Names that say nothing of a key: none is a secret by its name.
const NAMES: [&str; 3] = ["RPC_URL", "SOLANA_RPC_URL", "ANCHOR_PROVIDER_URL"];

fn tiers() -> Vec<Tier> {
    let mut all = vec![Tier::Relaxed, Tier::Medium, Tier::High];
    if TEST_HOOKS {
        all.insert(0, Tier::Off);
    }
    all
}

/// The ways a line prints `$name`.
fn printers(name: &str) -> Vec<String> {
    vec![
        format!("echo ${name}"),
        format!("echo \"${name}\""),
        format!("echo ${{{name}}}"),
        format!("echo \"rpc: ${{{name}}}\""),
        format!("printf '%s\\n' \"${name}\""),
        format!("printenv {name}"),
        format!("echo $(printenv {name})"),
        format!("cat <<< \"${name}\""),
    ]
}

struct World {
    dir: TempDir,
}

impl World {
    /// A project whose `.env` holds `dotenv`.
    fn new(dotenv: &str) -> World {
        let dir = TempDir::new("value-secrets");
        for d in ["home", "data", "proj/.git"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        if !dotenv.is_empty() {
            std::fs::write(dir.join("proj/.env"), dotenv).unwrap();
        }
        World { dir }
    }

    /// The verdict on `command` at `tier`, with `env` in the hook's environment; the names of
    /// [`NAMES`] are empty there unless `env` sets them.
    fn bash(&self, tier: Tier, command: &str, env: &[(&str, &str)]) -> String {
        let (home, data, proj) = (
            self.dir.join("home"),
            self.dir.join("data"),
            self.dir.join("proj"),
        );
        let payload = json!({"hook_event_name": "PreToolUse", "session_id": "value-secrets",
                             "cwd": proj, "tool_name": "Bash",
                             "tool_input": {"command": command}});
        let mut run = Invocation::new(&["gate-bash-secrets"])
            .plugin_data(&data)
            .home(&home)
            .cwd(&proj)
            .env("CLAUDE_PROJECT_DIR", proj.to_str().unwrap())
            .tier(tier)
            .stdin(payload.to_string());
        for name in NAMES {
            if !env.iter().any(|(k, _)| *k == name) {
                run = run.env(name, "");
            }
        }
        for (k, v) in env {
            run = run.env(k, v);
        }
        decision_label(&run.run())
    }
}

#[test]
fn a_keyed_url_in_the_environment_is_not_printed() {
    let w = World::new("");
    for tier in tiers() {
        // Off turns the hooks off.
        let deny = if tier == Tier::Off { "" } else { "deny" };
        for name in NAMES {
            for command in printers(name) {
                let label = w.bash(tier, &command, &[(name, KEYED)]);
                assert_eq!(label, deny, "{tier:?} {command}");
            }
        }
    }
}

#[test]
fn a_keyed_url_only_in_the_project_env_file_is_not_printed() {
    let w = World::new(&format!("CLUSTER=devnet\nRPC_URL={KEYED}\n"));
    for tier in tiers() {
        // Off turns the hooks off.
        let deny = if tier == Tier::Off { "" } else { "deny" };
        for command in printers("RPC_URL") {
            assert_eq!(w.bash(tier, &command, &[]), deny, "{tier:?} {command}");
        }
    }
    // Loaded by the line itself, where the tier lets the file be loaded.
    let loaded = "source .env && echo \"$RPC_URL\"";
    assert_eq!(w.bash(Tier::Relaxed, loaded, &[]), "deny");
    // Another name of the file says nothing of a key.
    assert_eq!(w.bash(Tier::Relaxed, "echo $CLUSTER", &[]), "");
}

#[test]
fn a_public_endpoint_with_no_key_is_printed() {
    for url in KEYLESS {
        let w = World::new(&format!("RPC_URL={url}\nSOLANA_RPC_URL={url}\n"));
        for name in NAMES {
            for command in printers(name) {
                let label = w.bash(Tier::Relaxed, &command, &[(name, url)]);
                assert_eq!(label, "", "{url} {command}");
            }
        }
    }
}

/// RPC endpoints that put the key in the path, one per common Solana provider shape.
const PATH_KEYED: [&str; 10] = [
    // QuickNode: a hex token, also one that reads as words.
    "https://x.solana-mainnet.quiknode.pro/abcdef0123456789abcdef0123456789/",
    "https://example.solana-mainnet.quiknode.pro/3f9c2a7e1b4d8c6f0a5e9d2b7c4f1a8e3d6b9c0f/",
    // Triton
    "https://acme-mainnet.rpcpool.com/9a8b7c6d-5e4f-3a2b-1c0d-ef9876543210",
    "https://acme.rpcpool.com/aBcD3fGh1jKlMn0pQrStUvWx",
    // Ankr
    "https://rpc.ankr.com/solana/0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0",
    // GetBlock
    "https://go.getblock.io/4e8f2a9c1b7d4e6f8a0c2b5d7e9f1a3c",
    // Chainstack
    "https://solana-mainnet.core.chainstack.com/7c1f9e3a5b8d2c4e6f0a1b3d5e7f9a2c",
    // Syndica
    "https://solana-mainnet.api.syndica.io/api-key/2xYk9QpLm4NvB7cRt3WsZ8hJ6fGd1KaE",
    // Alchemy
    "https://solana-mainnet.g.alchemy.com/v2/Xk3pQ9vLm2NbR7tWc4YzH8sJd6Fg1AeU",
    // A WebSocket endpoint with the token in its path.
    "wss://x.solana-mainnet.quiknode.pro/abcdef0123456789abcdef0123456789",
];

/// Endpoints and other URLs whose path holds no key.
const PATH_KEYLESS: [&str; 9] = [
    "https://rpc.ankr.com/solana",
    "https://api.mainnet-beta.solana.com/v1/rpc",
    "https://example.com/rpc",
    "https://example.com/v1/solana",
    "https://solana-mainnet.g.alchemy.com/v2/",
    "https://explorer.solana.com/tx/inspector",
    "https://github.com/solana-labs/solana/releases/download/v1.18.26/solana-release.tar.bz2",
    "https://registry.npmjs.org/@solana/web3.js/-/web3.js-1.95.3.tgz",
    "http://localhost:8899/",
];

#[test]
fn a_key_in_the_path_of_the_url_is_not_printed() {
    let w = World::new("");
    let mut wrong = Vec::new();
    let mut check = |got: String, want: &str, what: String| {
        if got != want {
            wrong.push(format!("want {want:?}, got {got:?}: {what}"));
        }
    };
    for url in PATH_KEYED {
        for command in ["echo $SOLANA_RPC_URL", "printenv SOLANA_RPC_URL"] {
            let got = w.bash(Tier::Relaxed, command, &[("SOLANA_RPC_URL", url)]);
            check(got, "deny", format!("{url} {command}"));
        }
        let w = World::new(&format!("RPC_URL={url}\n"));
        let got = w.bash(Tier::Relaxed, "echo \"$RPC_URL\"", &[]);
        check(got, "deny", format!("{url} in .env"));
    }
    for url in PATH_KEYLESS {
        let got = w.bash(
            Tier::Relaxed,
            "echo $SOLANA_RPC_URL",
            &[("SOLANA_RPC_URL", url)],
        );
        check(got, "", url.to_string());
        let w = World::new(&format!("RPC_URL={url}\n"));
        check(
            w.bash(Tier::Relaxed, "echo $RPC_URL", &[]),
            "",
            format!("{url} in .env"),
        );
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_name_still_counts_and_the_line_can_set_its_own_value() {
    let w = World::new("");
    // A provider's name is a secret by itself, whatever the value.
    let named = "echo $HELIUS_RPC_URL";
    assert_eq!(
        w.bash(Tier::Relaxed, named, &[("HELIUS_RPC_URL", "")]),
        "deny"
    );
    // The line sets the variable to a public endpoint before printing it.
    let own = "RPC_URL=https://api.devnet.solana.com; echo $RPC_URL";
    assert_eq!(w.bash(Tier::Relaxed, own, &[("RPC_URL", KEYED)]), "");
    // A length or a test prints no value.
    for command in ["echo ${#RPC_URL}", "[ -n \"$RPC_URL\" ] && echo set"] {
        let label = w.bash(Tier::Relaxed, command, &[("RPC_URL", KEYED)]);
        assert_eq!(label, "", "{command}");
    }
}

/// A bare dump filtered by `grep` has no opinion, as for a secret-named variable: the redact hook
/// blanks the key in what it prints, whether the value is in the project's env file (the whole
/// value) or only in the environment (the key in the URL).
#[test]
fn a_dump_filtered_by_grep_shows_no_key() {
    let quicknode = PATH_KEYED[0];
    let token = "abcdef0123456789abcdef0123456789";
    for (url, key) in [(KEYED, KEY), (quicknode, token)] {
        for dotenv in [format!("RPC_URL={url}\n"), String::new()] {
            let w = World::new(&dotenv);
            for command in ["env | grep RPC", "printenv | grep RPC_URL"] {
                assert_eq!(
                    w.bash(Tier::Relaxed, command, &[("RPC_URL", url)]),
                    "",
                    "{command}"
                );
                let payload = json!({"hook_event_name": "PostToolUse", "session_id": "value-secrets",
                                     "cwd": w.dir.join("proj"), "tool_name": "Bash",
                                     "tool_input": {"command": command},
                                     "tool_response": {"stdout": format!("RPC_URL={url}\n"),
                                                       "stderr": "", "interrupted": false,
                                                       "isImage": false}});
                let run = Invocation::new(&["redact"])
                    .plugin_data(&w.dir.join("data"))
                    .home(&w.dir.join("home"))
                    .cwd(&w.dir.join("proj"))
                    .stdin(payload.to_string())
                    .run();
                let out = &run.stdout;
                assert!(
                    out.contains("updatedToolOutput"),
                    "{url} {dotenv:?} {command}: {out}"
                );
                assert!(!out.contains(key), "{url} {dotenv:?} {command}: {out}");
            }
        }
    }
}
