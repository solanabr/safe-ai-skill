//! Mainnet hosts a project names that the sandbox block cannot close by domain: at Relaxed the
//! domains Helius, Triton, Syndica and extrnode share between mainnet and the test clusters are open
//! inside, and a `*.` entry cannot pick a project's own mainnet name out of them
//! (`<name>-fast-mainnet.helius-rpc.com`). The block closes the ones the project's env files and
//! `Anchor.toml` name, by name, at Relaxed with the Solana rules on; Medium and High close all of
//! each domain as before, and test-cluster names are never closed at Relaxed. The files are
//! watched, so a change brings the block in line.
//!
//! Library-level on temp projects (the sync is what the hooks run). Nothing is contacted.
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};

use common::TempDir;
use safe_ai_skill::datadir::DataDir;
use safe_ai_skill::firewall::sync::{self, Event, Input, SandboxOption};
use safe_ai_skill::firewall::{self, domain, json, Ctx};
use safe_ai_skill::policy::tier::Tier;
use safe_ai_skill::sandbox;

const DENIED: &str = "sandbox.network.deniedDomains";

/// The project's own mainnet names, under the domains open at Relaxed.
const NAMED: [&str; 4] = [
    "acme-fast-mainnet.helius-rpc.com",
    "web-fast-mainnet.helius-rpc.com",
    "anchor-fast-mainnet.helius-rpc.com",
    "acme-mainnet.rpc.extrnode.com",
];

/// Names that must not be added: test clusters, a Triton name that says no cluster, a host already
/// closed (by name or by a wildcard), one outside those domains, one in a dependency's files.
const NOT_ADDED: [&str; 8] = [
    "acme-fast-devnet.helius-rpc.com",
    "devnet.helius-rpc.com",
    "acme.rpcpool.com",
    "acme.mainnet.rpcpool.com",
    "api.mainnet-beta.solana.com",
    "rpc.shyft.to",
    "explorer-mainnet.example.com",
    "dep-fast-mainnet.helius-rpc.com",
];

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// A project whose files name RPC endpoints: `.env`, an app's `.env.local`, `Anchor.toml`, and a
/// dependency's `.env`, which is not the project's.
fn files(project: &Path) {
    write(
        &project.join(".env"),
        "RPC_URL=https://acme-fast-mainnet.helius-rpc.com\n\
         WS_URL=\"wss://acme-fast-mainnet.helius-rpc.com/?api-key=0000\"\n\
         DEVNET_RPC_URL=https://acme-fast-devnet.helius-rpc.com/?api-key=k\n\
         DEVNET_WS=wss://devnet.helius-rpc.com/?api-key=k\n\
         TRITON_URL=https://acme.rpcpool.com/tok\n\
         TRITON_MAINNET_URL=https://acme.mainnet.rpcpool.com/tok\n\
         PUBLIC_RPC=https://api.mainnet-beta.solana.com\n\
         SHYFT_RPC=https://rpc.shyft.to?api_key=k\n\
         EXPLORER=https://explorer-mainnet.example.com/api\n\
         EXTRNODE=https://acme-mainnet.rpc.extrnode.com\n",
    );
    write(
        &project.join("app/.env.local"),
        "NEXT_PUBLIC_RPC_URL=https://web-fast-mainnet.helius-rpc.com\n",
    );
    write(
        &project.join("Anchor.toml"),
        "[provider]\ncluster = \"https://anchor-fast-mainnet.helius-rpc.com\"\nwallet = \"~/.config/solana/id.json\"\n",
    );
    write(
        &project.join("node_modules/dep/.env"),
        "RPC=https://dep-fast-mainnet.helius-rpc.com\n",
    );
}

fn closed(project: &Path, solana: bool, tier: Tier) -> Vec<String> {
    let data = domain::load(project, solana).data;
    let hosts = data.deny_domains_at(tier);
    hosts.into_iter().map(str::to_string).collect()
}

#[test]
fn at_relaxed_the_block_closes_the_mainnet_names_a_project_gives_and_no_test_cluster() {
    let root = TempDir::outside_home("project-hosts-data");
    let project = root.join("proj");
    files(&project);
    let relaxed = closed(&project, true, Tier::Relaxed);
    for host in NAMED {
        assert!(relaxed.iter().any(|h| h == host), "{host}: {relaxed:?}");
    }
    let builtin = domain::builtin().deny_domains_at(Tier::Relaxed);
    for host in NOT_ADDED {
        let added = relaxed.iter().any(|h| h == host) && !builtin.contains(&host);
        assert!(!added, "{host} added: {relaxed:?}");
    }
    // Every entry is a name Claude Code's setting takes: no scheme, path, port or upper case.
    for host in &relaxed {
        let plain = host.trim_start_matches("*.");
        assert!(
            plain
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-'),
            "{host}"
        );
    }
}

#[test]
fn medium_high_off_and_the_switch_off_keep_the_block_they_had() {
    let root = TempDir::outside_home("project-hosts-tiers");
    let project = root.join("proj");
    files(&project);
    let bare = root.join("bare");
    std::fs::create_dir_all(&bare).unwrap();
    // Medium and High close all of each domain: the names add nothing there.
    for tier in [Tier::Medium, Tier::High] {
        assert_eq!(
            closed(&project, true, tier),
            closed(&bare, true, tier),
            "{tier:?}"
        );
        assert!(closed(&project, true, tier).contains(&"*.helius-rpc.com".to_string()));
    }
    // With the Solana rules off the domains are closed at every tier already, and Off closes nothing.
    for tier in [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High] {
        assert_eq!(
            closed(&project, false, tier),
            closed(&bare, false, tier),
            "{tier:?}"
        );
    }
    assert!(closed(&project, true, Tier::Off).is_empty());
    // A project that names none has the block it had.
    assert_eq!(
        closed(&bare, true, Tier::Relaxed),
        domain::builtin()
            .deny_domains_at(Tier::Relaxed)
            .iter()
            .map(|h| h.to_string())
            .collect::<Vec<_>>()
    );
}

/// A project, a home and a trusted data dir, synced as the hooks sync them.
struct World {
    _root: TempDir,
    home: PathBuf,
    project: PathBuf,
    data: DataDir,
}

impl World {
    fn new(tag: &str) -> World {
        let root = TempDir::outside_home(tag);
        let real = firewall::target::simplified(std::fs::canonicalize(root.path()).unwrap());
        let (home, project) = (real.join("home"), real.join("proj"));
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        let data = real.join("data");
        std::fs::create_dir_all(&data).unwrap();
        write(
            &project.join(".safe-ai-skill/policy.yaml"),
            "tier: relaxed\nsolana: on\n",
        );
        World {
            _root: root,
            home,
            project,
            data: DataDir {
                path: data,
                trusted: true,
            },
        }
    }

    fn sync(&self, event: Event) -> sync::Outcome {
        let asked = firewall::asked_at(&self.data, &self.project, Some(&self.home));
        let files = sandbox::settings_files_with(&self.project, None, Some(self.home.clone()));
        let input = Input {
            ctx: Ctx {
                dir: &self.data,
                cwd: &self.project,
                effective: asked.tier(),
                home: Some(&self.home),
                now: 1_000,
                solana: true,
            },
            asked,
            option: SandboxOption::Ask,
            event,
            session: None,
            sandbox_os: true,
            missing: None,
            declared: sandbox::declared_in(&files),
            interactive: &|| true,
            loss: None,
        };
        sync::run(&input)
    }

    fn denied(&self) -> Vec<String> {
        let path = self.project.join(".claude").join("settings.local.json");
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let doc = json::parse(&text).unwrap();
        let list = doc.at(DENIED).map(|v| v.strings()).unwrap_or_default();
        list.into_iter().map(str::to_string).collect()
    }
}

#[test]
fn the_session_start_writes_them_and_watches_the_files_that_name_them() {
    let w = World::new("project-hosts-sync");
    files(&w.project);
    let first = w.sync(Event::Startup);
    assert_eq!(first.applied, Some(Tier::Relaxed));
    let denied = w.denied();
    for host in NAMED {
        assert!(denied.iter().any(|h| h == host), "{host}: {denied:?}");
    }
    assert!(!denied
        .iter()
        .any(|h| h == "acme-fast-devnet.helius-rpc.com"));
    for file in [".env", "app/.env.local", "Anchor.toml"] {
        let path = w.project.join(file);
        assert!(first.watch.contains(&path), "{file}: {:?}", first.watch);
        assert!(sync::is_watched(&w.project, Some(&w.home), &path), "{file}");
    }
    for other in [
        w.project.join("src/main.rs"),
        w.project.join("node_modules/dep/.env"),
        w.home.join(".env"),
    ] {
        assert!(!first.watch.contains(&other), "{}", other.display());
    }
    assert!(!sync::is_watched(
        &w.project,
        Some(&w.home),
        &w.project.join("src/main.rs")
    ));
    // The project moves to another endpoint: the change brings the block in line.
    write(
        &w.project.join(".env"),
        "RPC_URL=https://other-fast-mainnet.helius-rpc.com\n",
    );
    let changed = w.sync(Event::FileChanged);
    assert_eq!(changed.applied, Some(Tier::Relaxed), "{:?}", changed.notes);
    let denied = w.denied();
    assert!(denied
        .iter()
        .any(|h| h == "other-fast-mainnet.helius-rpc.com"));
    assert!(!denied
        .iter()
        .any(|h| h == "acme-fast-mainnet.helius-rpc.com"));
    assert!(denied
        .iter()
        .any(|h| h == "web-fast-mainnet.helius-rpc.com"));
}

/// Whether Claude Code's sandbox closes `host` with the denied `entry`: a `*.` entry closes every name
/// below its domain, any other entry that one host (`sandbox.network.deniedDomains`).
fn closes(entry: &str, host: &str) -> bool {
    match entry.strip_prefix("*.") {
        Some(domain) => host
            .strip_suffix(domain)
            .is_some_and(|sub| sub.ends_with('.')),
        None => entry == host,
    }
}

/// Every file under `dir`, as text.
fn texts(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(texts(&path));
        } else if let Ok(bytes) = std::fs::read(&path) {
            out.push((path, String::from_utf8_lossy(&bytes).into_owned()));
        }
    }
    out
}

/// Only a URL's host reaches the block: no credentials, port, path or query of it, in the settings
/// file, in the engine's state or in what the sync says.
#[test]
fn only_the_hostname_of_a_url_reaches_the_block_its_state_and_its_notes() {
    let w = World::new("project-hosts-names-only");
    write(
        &w.project.join(".env"),
        "RPC_URL=https://deployer:hunter2pass@acme-fast-mainnet.helius-rpc.com:8443/rpc/v1?api-key=SECRETKEY123\n\
         WS_URL=wss://acme-fast-mainnet.helius-rpc.com/?api-key=SECRETKEY456\n",
    );
    let out = w.sync(Event::Startup);
    assert_eq!(out.applied, Some(Tier::Relaxed));
    let denied = w.denied();
    assert!(denied
        .iter()
        .any(|h| h == "acme-fast-mainnet.helius-rpc.com"));
    let settings = w.project.join(".claude").join("settings.local.json");
    let mut written = texts(&w.data.path);
    written.push((
        settings.clone(),
        std::fs::read_to_string(&settings).unwrap(),
    ));
    written.push((PathBuf::from("notes"), out.notes.join("\n")));
    for (path, text) in &written {
        for part in [
            "deployer",
            "hunter2pass",
            ":8443",
            "/rpc/v1",
            "api-key",
            "SECRETKEY123",
            "SECRETKEY456",
        ] {
            assert!(!text.contains(part), "{part} in {}", path.display());
        }
    }
}

/// A Relaxed session on the test clusters still reaches its hosts, whatever the project names: Helius's
/// devnet names, Triton's devnet and testnet endpoints and the public devnet and testnet APIs stay out
/// of every closed entry, a wildcard's included.
#[test]
fn a_relaxed_devnet_session_still_reaches_its_devnet_hosts() {
    let w = World::new("project-hosts-devnet");
    files(&w.project);
    write(
        &w.project.join(".env.development"),
        "HELIUS_RPC_URL=https://devnet.helius-rpc.com/?api-key=k\n\
         HELIUS_SECURE_URL=https://acme-fast-devnet.helius-rpc.com\n\
         LASERSTREAM=https://laserstream-devnet.helius-rpc.com\n\
         TRITON_RPC_URL=https://acme.devnet.rpcpool.com/tok\n\
         TRITON_TESTNET=https://acme.testnet.rpcpool.com/tok\n\
         PUBLIC_RPC=https://api.devnet.solana.com\n\
         PUBLIC_TESTNET=https://api.testnet.solana.com\n",
    );
    assert_eq!(w.sync(Event::Startup).applied, Some(Tier::Relaxed));
    let denied = w.denied();
    for host in [
        "devnet.helius-rpc.com",
        "acme-fast-devnet.helius-rpc.com",
        "laserstream-devnet.helius-rpc.com",
        "acme.devnet.rpcpool.com",
        "acme.testnet.rpcpool.com",
        "api.devnet.solana.com",
        "api.testnet.solana.com",
    ] {
        let closer = denied.iter().find(|entry| closes(entry, host));
        assert!(closer.is_none(), "{host} is closed by {closer:?}");
    }
    // The project's mainnet names are closed beside them.
    for host in NAMED {
        assert!(denied.iter().any(|entry| closes(entry, host)), "{host}");
    }
}
