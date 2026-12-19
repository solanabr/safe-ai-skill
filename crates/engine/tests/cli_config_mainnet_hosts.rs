//! The Solana CLI config's endpoints in the sandbox block: at Relaxed, with the Solana rules on, the
//! mainnet names its `json_rpc_url` and `websocket_url` connect to under the domains Helius, Triton,
//! Syndica and extrnode share between clusters are closed by name, as a project's own are. Only the
//! host reaches the block, and a test cluster's name is never closed. The file is watched, so a
//! change to it brings the block in line in the running session.
//!
//! Fixture configs in throwaway homes; nothing is contacted.
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};

use common::TempDir;
use safe_ai_skill::firewall::{self, domain, sync};
use safe_ai_skill::policy::tier::Tier;

const CLI: &str = ".config/solana/cli/config.yml";

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// A config as `solana config set` writes it.
fn config(rpc: &str, ws: &str) -> String {
    format!(
        "---\njson_rpc_url: {rpc}\nwebsocket_url: '{ws}'\nkeypair_path: /home/u/.config/solana/id.json\n\
         address_labels:\n  '11111111111111111111111111111111': System Program\ncommitment: confirmed\n"
    )
}

/// The mainnet names a config gives, with everything else a URL may carry around its host.
const MAINNET_RPC: &str =
    "https://user:pass@acme-cli-fast-mainnet.helius-rpc.com:8443/rpc/v1?api-key=K3YSECRET";
const MAINNET_WS: &str = "wss://acme-cli-mainnet.rpc.extrnode.com/ws?token=T0KENSECRET";
const NAMED: [&str; 2] = [
    "acme-cli-fast-mainnet.helius-rpc.com",
    "acme-cli-mainnet.rpc.extrnode.com",
];

/// What a URL carries beside its host, which must never reach the block.
const NOT_HOSTS: [&str; 7] = [
    "K3YSECRET",
    "T0KENSECRET",
    "user",
    "pass",
    "8443",
    "rpc/v1",
    "/ws",
];

/// The test clusters' names a config may give: never closed at Relaxed.
const DEVNET: [(&str, &str); 3] = [
    (
        "https://acme-cli-fast-devnet.helius-rpc.com/?api-key=K",
        "wss://devnet.helius-rpc.com/?api-key=K",
    ),
    ("https://acme.devnet.rpcpool.com/T", ""),
    ("https://api.devnet.solana.com", ""),
];

/// The closed entries at `tier` for a bare project, with the CLI config at `cli` read.
fn closed(project: &Path, cli: &Path, tier: Tier) -> (Vec<String>, Vec<PathBuf>) {
    let mut loaded = domain::load(project, true);
    domain::add_cli_config(&mut loaded, cli);
    let hosts = loaded.data.deny_domains_at(tier);
    (
        hosts.into_iter().map(str::to_string).collect(),
        loaded.watch,
    )
}

fn bare(project: &Path, tier: Tier) -> Vec<String> {
    let data = domain::load(project, true).data;
    data.deny_domains_at(tier)
        .into_iter()
        .map(str::to_string)
        .collect()
}

/// Whether a closed entry covers `host`: the host itself, or a `*.` domain above it.
fn covered(closed: &[String], host: &str) -> bool {
    closed.iter().any(|entry| match entry.strip_prefix("*.") {
        Some(domain) => host.ends_with(&format!(".{domain}")),
        None => entry == host,
    })
}

#[test]
fn at_relaxed_the_cli_configs_mainnet_names_are_closed_by_their_host_alone() {
    let root = TempDir::outside_home("cli-hosts-relaxed");
    let project = root.join("proj");
    std::fs::create_dir_all(&project).unwrap();
    let cli = root.join("home").join(CLI);
    write(&cli, &config(MAINNET_RPC, MAINNET_WS));
    let (relaxed, watch) = closed(&project, &cli, Tier::Relaxed);
    for host in NAMED {
        assert!(relaxed.iter().any(|h| h == host), "{host}: {relaxed:?}");
    }
    for part in NOT_HOSTS {
        assert!(
            !relaxed.iter().any(|h| h.contains(part)),
            "{part}: {relaxed:?}"
        );
    }
    assert_eq!(relaxed.len(), bare(&project, Tier::Relaxed).len() + 2);
    assert!(watch.contains(&cli), "{watch:?}");
    // Medium and High close all of each domain already; Off closes nothing.
    for tier in [Tier::Off, Tier::Medium, Tier::High] {
        assert_eq!(
            closed(&project, &cli, tier).0,
            bare(&project, tier),
            "{tier:?}"
        );
    }
}

#[test]
fn a_test_cluster_or_another_name_in_the_cli_config_is_never_closed() {
    let root = TempDir::outside_home("cli-hosts-open");
    let project = root.join("proj");
    std::fs::create_dir_all(&project).unwrap();
    let cli = root.join("home").join(CLI);
    let unchanged = bare(&project, Tier::Relaxed);
    for (rpc, ws) in DEVNET {
        write(&cli, &config(rpc, ws));
        let (relaxed, _) = closed(&project, &cli, Tier::Relaxed);
        assert_eq!(relaxed, unchanged, "{rpc}");
        let hosts = [rpc, ws].map(|url| {
            let rest = url.split("://").nth(1).unwrap_or_default();
            rest.split(['/', '?']).next().unwrap().to_string()
        });
        for host in hosts.iter().filter(|h| !h.is_empty()) {
            assert!(!covered(&relaxed, host), "{host}: {relaxed:?}");
        }
    }
    // Not added: a Triton name that says no cluster, a mainnet host the list closes already, a host
    // outside the shared domains, the public API's moniker, and URLs the config holds under other keys.
    for (rpc, ws) in [
        ("https://acme.rpcpool.com/T", ""),
        ("https://mainnet.helius-rpc.com/?api-key=K", ""),
        ("https://rpc.example.com", "wss://rpc.example.com"),
        ("https://api.mainnet-beta.solana.com", ""),
    ] {
        write(&cli, &config(rpc, ws));
        assert_eq!(closed(&project, &cli, Tier::Relaxed).0, unchanged, "{rpc}");
    }
    let elsewhere = format!(
        "{}# was https://old-fast-mainnet.helius-rpc.com\nlabel_url: https://lbl-fast-mainnet.helius-rpc.com\n",
        config("https://api.devnet.solana.com", "")
    );
    write(&cli, &elsewhere);
    assert_eq!(closed(&project, &cli, Tier::Relaxed).0, unchanged);
    // A file that is not a YAML mapping, is not a regular file, or is not there names nothing, and
    // is still watched: creating it is a change.
    for text in [
        "json_rpc_url: [https://x-fast-mainnet.helius-rpc.com\n",
        "- a\n- b\n",
    ] {
        write(&cli, text);
        assert_eq!(closed(&project, &cli, Tier::Relaxed).0, unchanged, "{text}");
    }
    std::fs::remove_file(&cli).unwrap();
    let (relaxed, watch) = closed(&project, &cli, Tier::Relaxed);
    assert_eq!(relaxed, unchanged);
    assert!(watch.contains(&cli), "{watch:?}");
    std::fs::create_dir_all(&cli).unwrap();
    assert_eq!(
        closed(&project, &cli, Tier::Relaxed).0,
        unchanged,
        "a folder"
    );
}

#[test]
fn the_watch_takes_the_cli_config_by_either_spelling_and_nothing_beside_it() {
    let root = TempDir::outside_home("cli-hosts-watch");
    let real = firewall::target::simplified(std::fs::canonicalize(root.path()).unwrap());
    let (home, project) = (real.join("home"), real.join("proj"));
    std::fs::create_dir_all(&project).unwrap();
    let cli = home.join(CLI);
    write(&cli, &config(MAINNET_RPC, ""));
    // The binary sets it from `$HOME` as it starts; no other test in this process sets it.
    domain::read_cli_config(cli.clone());
    assert_eq!(domain::cli_config(), Some(cli.as_path()));
    assert!(sync::is_watched(&project, Some(&home), &cli));
    // Through a link to its folder, as a watcher given that spelling reports it.
    let link = real.join("link");
    std::os::unix::fs::symlink(cli.parent().unwrap(), &link).unwrap();
    assert!(sync::is_watched(
        &project,
        Some(&home),
        &link.join("config.yml")
    ));
    for other in [
        cli.with_file_name("other.yml"),
        home.join(".config/solana/id.json"),
        home.join("config.yml"),
        link.join("other.yml"),
    ] {
        let watched = sync::is_watched(&project, Some(&home), &other);
        assert!(!watched, "{}", other.display());
    }
}

/// The hooks, end to end: the session start reads the CLI config in the hook's home and watches
/// it; a change to it reaches the `FileChanged` hook.
#[cfg(feature = "test-hooks")]
mod hooks {
    use super::*;
    use common::{Invocation, Run};
    use serde_json::{json, Value};

    const DENIED: &str = "/sandbox/network/deniedDomains";

    struct World {
        home: TempDir,
        data: TempDir,
        proj: TempDir,
        solana: bool,
    }

    impl World {
        fn new(tag: &str, solana: bool) -> World {
            let world = World {
                home: TempDir::outside_home(&format!("cli-hosts-{tag}-home")),
                data: TempDir::outside_home(&format!("cli-hosts-{tag}-data")),
                proj: TempDir::outside_home(&format!("cli-hosts-{tag}-proj")),
                solana,
            };
            world.policy("tier: relaxed\n");
            world
        }

        fn policy(&self, text: &str) {
            write(&self.proj.join(".safe-ai-skill/policy.yaml"), text);
        }

        fn cli(&self) -> PathBuf {
            self.home.join(CLI)
        }

        fn run(&self, args: &[&str], payload: Value) -> Run {
            self.run_at(args, payload, None)
        }

        /// [`World::run`] with the user's own tier set to `tier` first (`tier.json`).
        fn run_at(&self, args: &[&str], payload: Value, tier: Option<Tier>) -> Run {
            // What the sandbox needs on Linux, and a test machine may not have.
            let bin = self.home.join("bin");
            for program in ["bwrap", "socat"] {
                write(&bin.join(program), "");
            }
            let machine = std::env::var("PATH").unwrap_or_default();
            let mut payload = payload;
            payload["session_id"] = json!("cli-hosts");
            payload["cwd"] = json!(self.proj.path());
            let inv = Invocation::new(args);
            let inv = match tier {
                Some(tier) => inv.tier(tier),
                None => inv,
            };
            let run = inv
                .plugin_data(self.data.path())
                .home(self.home.path())
                .cwd(self.proj.path())
                .env(safe_ai_skill::datadir::TEST_TRUST_ENV, "1")
                .env("SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF", "1")
                .env("CLAUDE_CODE_SESSION_ID", "cli-hosts")
                .env("CLAUDE_CODE_SESSION_ATTENDED", "1")
                .env("CLAUDE_CODE_ENTRYPOINT", "cli")
                .env("PATH", &format!("{}:{machine}", bin.display()))
                .solana(self.solana)
                .stdin(payload.to_string())
                .run();
            assert_eq!(run.code, Some(0), "{args:?}: {}", run.stderr);
            run
        }

        fn session(&self) -> Value {
            self.session_at(None)
        }

        fn session_at(&self, tier: Option<Tier>) -> Value {
            let start = json!({"hook_event_name": "SessionStart", "source": "startup"});
            parsed(&self.run_at(&["verify", "session"], start, tier))
        }

        fn changed(&self, file: &Path) -> Value {
            let payload = json!({
                "hook_event_name": "FileChanged",
                "event": "change",
                "file_path": file,
            });
            parsed(&self.run(&["firewall-sync"], payload))
        }

        fn denied(&self) -> Vec<String> {
            let path = self.proj.join(".claude/settings.local.json");
            let text = std::fs::read_to_string(path).unwrap_or_default();
            let doc: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            let list = doc.pointer(DENIED).and_then(Value::as_array).cloned();
            let list = list.unwrap_or_default();
            list.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        }
    }

    fn parsed(run: &Run) -> Value {
        match run.stdout.trim() {
            "" => Value::Null,
            _ => run.json(),
        }
    }

    fn watched(out: &Value) -> Vec<PathBuf> {
        let list = out["hookSpecificOutput"]["watchPaths"].as_array().cloned();
        let list = list.unwrap_or_default();
        list.iter()
            .filter_map(|p| p.as_str().map(PathBuf::from))
            .collect()
    }

    #[test]
    fn the_session_start_closes_the_cli_configs_mainnet_names_and_a_change_brings_them_in_line() {
        if !safe_ai_skill::sandbox::os_has_sandbox() {
            return;
        }
        let w = World::new("sync", true);
        write(&w.cli(), &config(MAINNET_RPC, MAINNET_WS));
        let out = w.session();
        let denied = w.denied();
        for host in NAMED {
            assert!(denied.iter().any(|h| h == host), "{host}: {denied:?}");
        }
        for part in NOT_HOSTS {
            assert!(
                !denied.iter().any(|h| h.contains(part)),
                "{part}: {denied:?}"
            );
        }
        let settings = std::fs::read_to_string(w.proj.join(".claude/settings.local.json")).unwrap();
        assert!(!settings.contains("SECRET"), "{settings}");
        assert!(watched(&out).contains(&w.cli()), "{out}");

        // The config moves to another mainnet name: the change brings the block in line.
        let other = "https://acme-new-fast-mainnet.helius-rpc.com/?api-key=K";
        write(&w.cli(), &config(other, ""));
        w.changed(&w.cli());
        let denied = w.denied();
        assert!(
            denied
                .iter()
                .any(|h| h == "acme-new-fast-mainnet.helius-rpc.com"),
            "{denied:?}"
        );
        for host in NAMED {
            assert!(!denied.iter().any(|h| h == host), "{host}: {denied:?}");
        }

        // Then to devnet: no name of it is closed, and none of the config's names stays.
        write(&w.cli(), &config(DEVNET[0].0, DEVNET[0].1));
        w.changed(&w.cli());
        let denied = w.denied();
        assert!(!denied.iter().any(|h| h.starts_with("acme-")), "{denied:?}");
        for host in [
            "acme-cli-fast-devnet.helius-rpc.com",
            "devnet.helius-rpc.com",
        ] {
            assert!(!covered(&denied, host), "{host}: {denied:?}");
        }
    }

    #[test]
    fn with_the_solana_rules_off_the_cli_config_is_not_read() {
        if !safe_ai_skill::sandbox::os_has_sandbox() {
            return;
        }
        let off = World::new("switch-off", false);
        write(&off.cli(), &config(MAINNET_RPC, MAINNET_WS));
        let out = off.session();
        let denied = off.denied();
        assert!(
            !denied.is_empty(),
            "a block is written with the switch off too"
        );
        for host in NAMED {
            assert!(!denied.iter().any(|h| h == host), "{host}: {denied:?}");
        }
        assert!(!watched(&out).contains(&off.cli()), "{out}");
    }

    /// At Off the hooks are off: the session start takes the plugin's block back, with the names
    /// the CLI config gave it at Relaxed, and neither reads nor watches the config.
    #[test]
    fn at_off_the_block_that_closed_the_cli_configs_names_is_taken_back() {
        if !safe_ai_skill::sandbox::os_has_sandbox() {
            return;
        }
        let w = World::new("tier-off", true);
        write(&w.cli(), &config(MAINNET_RPC, MAINNET_WS));
        w.session();
        let denied = w.denied();
        for host in NAMED {
            assert!(denied.iter().any(|h| h == host), "{host}: {denied:?}");
        }
        // The user's own tier is Off, and no project policy raises it.
        std::fs::remove_file(w.proj.join(".safe-ai-skill/policy.yaml")).unwrap();
        let out = w.session_at(Some(Tier::Off));
        let denied = w.denied();
        for host in NAMED {
            assert!(!denied.iter().any(|h| h == host), "{host}: {denied:?}");
        }
        assert!(denied.is_empty(), "{denied:?}");
        assert!(!watched(&out).contains(&w.cli()), "{out}");
    }
}
