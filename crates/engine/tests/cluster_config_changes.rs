//! What a line does to the CLI config before a command that reads it: a redirect elsewhere on the line writes
//! no config.

mod common;

use common::{decision_label, write_cli_config, Invocation, TempDir, Tier};
use serde_json::json;

/// A home whose CLI config names `url`, a project and a data folder.
struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

impl World {
    fn new(tag: &str, url: &str) -> World {
        let w = World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
        };
        std::fs::create_dir_all(w.proj.join(".git")).unwrap();
        write_cli_config(w.home.path(), url);
        w
    }

    /// `gate-bash` on `command` at Relaxed, Medium and High: a letter each (`-`, `?`, `D`), and the reasons.
    fn verdicts(&self, command: &str) -> (String, String) {
        let mut letters = String::new();
        let mut reasons = String::new();
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            let payload = json!({
                "hook_event_name": "PreToolUse",
                "cwd": self.proj.path(),
                "tool_name": "Bash",
                "tool_input": {"command": command},
            });
            let run = Invocation::new(&["gate-bash"])
                .plugin_data(self.data.path())
                .home(self.home.path())
                .cwd(self.proj.path())
                .tier(tier)
                .stdin(payload.to_string())
                .run();
            letters.push(match decision_label(&run).as_str() {
                "" | "allow" => '-',
                "ask" => '?',
                "deny" => 'D',
                other => panic!("{other}"),
            });
            reasons.push_str(&run.stdout);
        }
        (letters, reasons)
    }
}

const MAINNET: &str = "https://api.mainnet-beta.solana.com";
const DEVNET: &str = "https://api.devnet.solana.com";

/// §1 row 12: reading the config and redirecting a build's output to a log write no CLI config.
#[test]
fn a_redirect_to_another_file_writes_no_config() {
    for url in [DEVNET, MAINNET] {
        let w = World::new("cfg-redirect", url);
        let alone = w.verdicts("solana program deploy x.so");
        for command in [
            "grep url ~/.config/solana/cli/config.yml; cargo build-sbf > /tmp/b.log; solana program deploy x.so",
            "cat ~/.config/solana/cli/config.yml && cargo build-sbf 2>&1 > build.log && solana program deploy x.so",
        ] {
            let (letters, out) = w.verdicts(command);
            assert_eq!(letters, alone.0, "{url}: {command}: {out}");
            assert!(!out.contains("unidentified"), "{url}: {command}: {out}");
        }
    }
    // A redirect onto the config, in words or through a variable, still writes it.
    let w = World::new("cfg-redirect-onto", DEVNET);
    for command in [
        "echo 'json_rpc_url: x' > ~/.config/solana/cli/config.yml; solana program deploy x.so",
        "F=~/.config/solana/cli/config.yml; echo x > $F; solana program deploy x.so",
        "cd ~/.config/solana/cli && echo x >> config.yml; solana program deploy x.so",
    ] {
        let (letters, out) = w.verdicts(command);
        assert_eq!(letters, "??D", "{command}: {out}");
        assert!(out.contains("unidentified"), "{command}: {out}");
    }
}
