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
        for name in NAMES {
            for command in printers(name) {
                let label = w.bash(tier, &command, &[(name, KEYED)]);
                assert_eq!(label, "deny", "{tier:?} {command}");
            }
        }
    }
}

#[test]
fn a_keyed_url_only_in_the_project_env_file_is_not_printed() {
    let w = World::new(&format!("CLUSTER=devnet\nRPC_URL={KEYED}\n"));
    for tier in tiers() {
        for command in printers("RPC_URL") {
            assert_eq!(w.bash(tier, &command, &[]), "deny", "{tier:?} {command}");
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
    for dotenv in [format!("RPC_URL={KEYED}\n"), String::new()] {
        let w = World::new(&dotenv);
        for command in ["env | grep RPC", "printenv | grep RPC_URL"] {
            assert_eq!(
                w.bash(Tier::Relaxed, command, &[("RPC_URL", KEYED)]),
                "",
                "{command}"
            );
            let payload = json!({"hook_event_name": "PostToolUse", "session_id": "value-secrets",
                                 "cwd": w.dir.join("proj"), "tool_name": "Bash",
                                 "tool_input": {"command": command},
                                 "tool_response": {"stdout": format!("RPC_URL={KEYED}\n"),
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
                "{dotenv:?} {command}: {out}"
            );
            assert!(!out.contains(KEY), "{dotenv:?} {command}: {out}");
        }
    }
}
