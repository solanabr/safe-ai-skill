//! The Solana installer's config (`~/.config/solana/install/config.yml`) names the active release and
//! holds no secret: a Read, a Grep in it and a command that only shows what it reads (`cat`, `head`,
//! `grep`) have no opinion at every tier. It decides what lands on the `PATH`, so every write to it
//! stays denied, and so does any other command naming it. What it links to is judged as itself, and
//! the rest of the Solana config folder stays a credential store. Off has no opinion on any of it.

mod common;

use common::{decision_label, Invocation, TempDir, Tier, TEST_HOOKS};
use serde_json::{json, Value};

/// Tiers the binary can be run at in this build (Off needs the trusted data dir override).
fn tiers() -> Vec<Tier> {
    let mut all = vec![Tier::Relaxed, Tier::Medium, Tier::High];
    if TEST_HOOKS {
        all.insert(0, Tier::Off);
    }
    all
}

const CONFIG: &str = ".config/solana/install/config.yml";

struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

impl World {
    fn new(tag: &str) -> World {
        let w = World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
        };
        std::fs::create_dir_all(w.proj.join(".git")).unwrap();
        std::fs::create_dir_all(w.home.join(".config/solana/install")).unwrap();
        let release = "active_release_dir: /x/.local/share/solana/install/releases/stable\n";
        std::fs::write(w.home.join(CONFIG), release).unwrap();
        let keypair = format!("{:?}\n", (1..=64).collect::<Vec<u8>>());
        std::fs::write(w.home.join(".config/solana/id.json"), keypair).unwrap();
        w
    }

    fn hook(&self, gate: &str, tool: &str, input: Value, tier: Tier) -> String {
        decision_label(
            &Invocation::new(&[gate])
                .plugin_data(self.data.path())
                .home(self.home.path())
                .cwd(self.proj.path())
                .tier(tier)
                .stdin(
                    json!({"hook_event_name": "PreToolUse", "tool_name": tool,
                           "cwd": self.proj.path(), "tool_input": input})
                    .to_string(),
                )
                .run(),
        )
    }

    /// The stricter decision of the two Bash hooks.
    fn bash(&self, tier: Tier, command: &str) -> String {
        let input = json!({ "command": command });
        let got = [
            self.hook("gate-bash", "Bash", input.clone(), tier),
            self.hook("gate-bash-secrets", "Bash", input, tier),
        ];
        ["deny", "ask", "allow"]
            .into_iter()
            .find(|d| got.iter().any(|g| g == d))
            .unwrap_or_default()
            .to_string()
    }
}

#[test]
fn reading_it_has_no_opinion() {
    let w = World::new("sic-read");
    let file = w.home.join(CONFIG);
    let absolute = format!("cat {}", common::sh_path(&file));
    for tier in tiers() {
        for command in [
            "cat ~/.config/solana/install/config.yml",
            "cat $HOME/.config/solana/install/config.yml",
            "head -5 ~/.config/solana/install/config.yml",
            "grep active_release ~/.config/solana/install/config.yml",
            "cut -d: -f2 ~/.config/solana/install/config.yml",
            "cat ~/.config/solana/install/config.yml | grep release",
            "wc -l ~/.config/solana/install/config.yml",
            absolute.as_str(),
        ] {
            assert_eq!(w.bash(tier, command), "", "{tier:?} {command}");
        }
        for (tool, input) in [
            ("Read", json!({ "file_path": file })),
            ("Grep", json!({"pattern": "release", "path": file})),
        ] {
            assert_eq!(
                w.hook("gate-read", tool, input, tier),
                "",
                "{tier:?} {tool}"
            );
        }
    }
}

#[test]
fn writing_it_stays_denied() {
    let w = World::new("sic-write");
    for tier in tiers() {
        let deny = if tier == Tier::Off { "" } else { "deny" };
        for command in [
            "echo 'active_release_dir: /tmp/x' > ~/.config/solana/install/config.yml",
            "echo x >> ~/.config/solana/install/config.yml",
            "cat /tmp/x > ~/.config/solana/install/config.yml",
            "cp /tmp/x ~/.config/solana/install/config.yml",
            "mv /tmp/x ~/.config/solana/install/config.yml",
            "sed -i '' s/stable/beta/ ~/.config/solana/install/config.yml",
            "sed -i s/stable/beta/ ~/.config/solana/install/config.yml",
            "tee ~/.config/solana/install/config.yml < /tmp/x",
            "cat /tmp/x | tee -a ~/.config/solana/install/config.yml",
            "rm ~/.config/solana/install/config.yml",
            "ln -sf /tmp/x ~/.config/solana/install/config.yml",
            "yq -i '.active_release_dir = \"/tmp/x\"' ~/.config/solana/install/config.yml",
            "truncate -s 0 ~/.config/solana/install/config.yml",
            "dd if=/tmp/x of=$HOME/.config/solana/install/config.yml",
            "sort -o ~/.config/solana/install/config.yml ~/.config/solana/install/config.yml",
            "cat ~/.config/solana/install/config.yml > ~/.config/solana/install/config.yml",
            "grep -l x ~/.config/solana/install/config.yml | xargs sed -i s/a/b/",
            "sed -i s/a/b/ $(grep -l x ~/.config/solana/install/config.yml)",
            "wc -l ~/.config/solana/install/config.yml | while read n f; do echo x > \"$f\"; done",
            "cat ~/.config/solana/install/config.yml | sh",
            "cat < ~/.config/solana/install/config.yml",
            "cat ~/.config/solana/install/*",
            "cat ~/.config/solana/install/config.yml ~/.config/solana/id.json",
            "grep -r release ~/.config/solana/install",
        ] {
            assert_eq!(w.bash(tier, command), deny, "{tier:?} {command}");
        }
        // An MCP server reads with no redaction behind it.
        let given = json!({ "path": w.home.join(CONFIG) });
        let mcp = w.hook("gate-mcp", "mcp__files__read_file", given, tier);
        assert_eq!(mcp, deny, "{tier:?} mcp");
    }
}

/// A link or a keypair under that name is judged by what it is.
#[cfg(unix)]
#[test]
fn what_is_behind_the_name_decides() {
    let w = World::new("sic-link");
    let file = w.home.join(CONFIG);
    std::fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink(w.home.join(".config/solana/id.json"), &file).unwrap();
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        let read = w.hook("gate-read", "Read", json!({ "file_path": file }), tier);
        assert_eq!(read, "deny", "{tier:?} link Read");
        let cat = w.bash(tier, "cat ~/.config/solana/install/config.yml");
        assert_eq!(cat, "deny", "{tier:?} link cat");
    }
    std::fs::remove_file(&file).unwrap();
    let keypair = format!("{:?}\n", (1..=64).collect::<Vec<u8>>());
    std::fs::write(&file, keypair).unwrap();
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        let read = w.hook("gate-read", "Read", json!({ "file_path": file }), tier);
        assert_eq!(read, "deny", "{tier:?} keypair Read");
    }
}
