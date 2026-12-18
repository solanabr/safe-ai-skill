//! The cluster a `solana` command that names none runs on: the CLI config file, read where the CLI
//! reads it, in a throwaway home. A `solana` on `PATH` that is slow to answer changes nothing.

mod common;

#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use common::{decision_label, Invocation, TempDir, Tier};

#[cfg(unix)]
const DEST: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

/// A home, a project and a `PATH` whose `solana` takes half a minute to say anything.
#[cfg(unix)]
struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
    bin: TempDir,
}

#[cfg(unix)]
impl World {
    fn new(tag: &str) -> World {
        let w = World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
            bin: TempDir::new(&format!("{tag}-bin")),
        };
        let stub = w.bin.join("solana");
        let ran = w.ran();
        let body = format!("#!/bin/sh\ntouch '{}'\nexec sleep 30\n", ran.display());
        std::fs::write(&stub, body).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        w
    }

    /// Where the `solana` on `PATH` records that it ran.
    fn ran(&self) -> std::path::PathBuf {
        self.bin.join("solana-ran")
    }

    /// The CLI config in the home, as `solana config set` writes it.
    fn config(&self, url: &str) -> &World {
        let dir = self.home.join(".config/solana/cli");
        std::fs::create_dir_all(&dir).unwrap();
        let keypair = self.home.join(".config/solana/id.json");
        let text = format!(
            "---\njson_rpc_url: \"{url}\"\nwebsocket_url: \"\"\nkeypair_path: {}\naddress_labels:\n  \"11111111111111111111111111111111\": System Program\ncommitment: confirmed\n",
            keypair.display()
        );
        std::fs::write(dir.join("config.yml"), text).unwrap();
        self
    }

    /// `gate-bash` on `command` at Relaxed, and how long it took.
    fn run(&self, command: &str) -> (String, String, Duration) {
        let input = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj.path(),
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let started = Instant::now();
        let mut inv = Invocation::new(&["gate-bash"])
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .tier(Tier::Relaxed)
            .env(
                "PATH",
                &format!("{}:/usr/bin:/bin", self.bin.path().display()),
            );
        // No test here is about a wall-clock limit: a test-hooks build gives the engine's a
        // minute, so a busy machine can't turn a verdict into the deadline's ask.
        if common::TEST_HOOKS {
            inv = inv.env("SAFE_AI_SKILL_TEST_BUDGET_MS", "60000");
        }
        let run = inv.stdin(input.to_string()).run();
        (decision_label(&run), run.stdout, started.elapsed())
    }
}

/// The config on disk names the cluster, however long `solana config get` would take.
#[cfg(unix)]
#[test]
fn a_slow_solana_on_the_path_leaves_the_config_on_disk_in_force() {
    let w = World::new("cfg-slow");
    w.config("https://api.devnet.solana.com");
    let (label, out, took) = w.run(&format!("solana transfer {DEST} 0.5"));
    assert!(!out.contains("unidentified"), "{out}");
    assert_ne!(label, "deny", "{out}");
    // The time counts under `SAFE_AI_SKILL_PERF` only; that the gate never waited on `solana`,
    // the stub's own record shows.
    if common::perf_assertions_enabled() {
        assert!(took < Duration::from_secs(10), "took {took:?}");
    }
    let (label, out, _) = w.run("solana program deploy x.so");
    assert_eq!(label, "", "{out}");

    w.config("https://api.mainnet-beta.solana.com");
    let (label, out, took) = w.run(&format!("solana transfer {DEST} 0.5"));
    assert_eq!(label, "deny", "{out}");
    assert!(out.contains("SOL transfer on mainnet"), "{out}");
    if common::perf_assertions_enabled() {
        assert!(took < Duration::from_secs(10), "took {took:?}");
    }
    assert!(!w.ran().exists(), "the gate ran the `solana` on PATH");
}

/// Where the config names no cluster, the CLI takes its default, mainnet: no file at all, or an empty URL.
#[cfg(unix)]
#[test]
fn without_a_cluster_in_the_config_the_cli_default_mainnet_counts() {
    let w = World::new("cfg-none");
    let (label, out, _) = w.run(&format!("solana transfer {DEST} 0.5"));
    assert_eq!(label, "deny", "{out}");
    assert!(out.contains("SOL transfer on mainnet"), "{out}");
    w.config("");
    let (label, out, _) = w.run(&format!("solana transfer {DEST} 0.5"));
    assert_eq!(label, "deny", "{out}");
    assert!(out.contains("SOL transfer on mainnet"), "{out}");
}
