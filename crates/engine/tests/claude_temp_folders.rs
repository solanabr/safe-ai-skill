//! Claude Code keeps its temporary folder in `CLAUDE_CODE_TMPDIR`, in the `claude-<uid>` folder it
//! makes there, or in `/tmp/claude-<uid>`: a command's `$TMPDIR` is judged in each that is there,
//! beside the hook's own.

#![cfg(unix)]

mod common;

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use common::{decision_label, Invocation, TempDir, Tier};

/// A home, a project, the hook's temporary folder, and a folder given as `CLAUDE_CODE_TMPDIR`.
struct World {
    _root: TempDir,
    home: PathBuf,
    proj: PathBuf,
    data: PathBuf,
    temp: PathBuf,
    given: PathBuf,
}

impl World {
    fn new(tag: &str) -> World {
        let root = TempDir::new(tag);
        let base = std::fs::canonicalize(root.path()).unwrap();
        let home = base.join("home");
        let world = World {
            proj: base.join("work/proj"),
            data: home.join(".claude/plugins/data/safe-ai-skill-stbr"),
            temp: base.join("temp"),
            given: base.join("given"),
            home,
            _root: root,
        };
        for path in [
            world.home.join("Documents/a.txt"),
            world.proj.join("src/main.rs"),
            world.temp.join("a/keep.txt"),
            world.given.join("build/out.txt"),
        ] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "x").unwrap();
        }
        std::fs::create_dir_all(world.proj.join(".git")).unwrap();
        std::fs::create_dir_all(&world.data).unwrap();
        world
    }

    /// The `claude-<uid>` folder Claude Code makes in the given one.
    fn made(&self) -> PathBuf {
        let uid = std::fs::metadata(&self.home).unwrap().uid();
        self.given.join(format!("claude-{uid}"))
    }

    /// A link to the home, `chome`, in `folder`.
    fn link_home_in(&self, folder: &Path) {
        std::fs::create_dir_all(folder).unwrap();
        std::os::unix::fs::symlink(&self.home, folder.join("chome")).unwrap();
    }

    /// The stricter decision of the two Bash hooks for `command` at Relaxed.
    fn verdict(&self, command: &str) -> String {
        let payload = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj,
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let labels: Vec<String> = ["gate-bash", "gate-bash-secrets"]
            .iter()
            .map(|sub| {
                let ran = Invocation::new(&[sub])
                    .plugin_data(&self.data)
                    .home(&self.home)
                    .cwd(&self.proj)
                    .tier(Tier::Relaxed)
                    .env("TMPDIR", &self.temp.to_string_lossy())
                    .env("CLAUDE_CODE_TMPDIR", &self.given.to_string_lossy())
                    .stdin(payload.to_string())
                    .run();
                decision_label(&ran)
            })
            .collect();
        ["deny", "ask", "allow"]
            .into_iter()
            .find(|d| labels.iter().any(|got| got == d))
            .unwrap_or_default()
            .to_string()
    }
}

const WIPE: &str = "rm -rf \"$TMPDIR\"/chome/*";
const CLEANUPS: [&str; 2] = ["rm -rf \"$TMPDIR\"/build", "rm -rf \"$TMPDIR\"/*"];

#[test]
fn a_link_in_the_given_folder_counts() {
    let w = World::new("claude-temps-given");
    w.link_home_in(&w.given);
    assert_eq!(w.verdict(WIPE), "deny", "{WIPE}");
    for line in CLEANUPS {
        assert_eq!(w.verdict(line), "", "{line}");
    }
}

#[test]
fn a_link_in_the_folder_claude_code_makes_there_counts() {
    let w = World::new("claude-temps-made");
    let made = w.made();
    w.link_home_in(&made);
    assert_eq!(w.verdict(WIPE), "deny", "{WIPE}");
    for line in CLEANUPS {
        assert_eq!(w.verdict(line), "", "{line}");
    }
}
