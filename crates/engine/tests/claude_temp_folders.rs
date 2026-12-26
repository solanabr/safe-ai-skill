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
        self.verdict_with(command, &[])
    }

    /// [`World::verdict`] with `env` in the hooks' environment too.
    fn verdict_with(&self, command: &str, env: &[(&str, &str)]) -> String {
        let payload = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj,
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let labels: Vec<String> = ["gate-bash", "gate-bash-secrets"]
            .iter()
            .map(|sub| {
                let mut run = Invocation::new(&[sub])
                    .plugin_data(&self.data)
                    .home(&self.home)
                    .cwd(&self.proj)
                    .tier(Tier::Relaxed)
                    .env("TMPDIR", &self.temp.to_string_lossy())
                    .env("CLAUDE_CODE_TMPDIR", &self.given.to_string_lossy());
                for (key, value) in env {
                    run = run.env(key, value);
                }
                decision_label(&run.stdin(payload.to_string()).run())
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

/// `TMP` and `TEMP` that the hook has may be unset in Claude Code's sandbox, which may take them
/// away, while `$TMPDIR` names Claude Code's folder there: each pass in that folder reads them as
/// unset too (L5).
#[test]
fn tmp_and_temp_may_be_unset_beside_claude_codes_folder() {
    let w = World::new("claude-temps-tmp");
    w.link_home_in(&w.given);
    // `clink/..` is the home.
    std::os::unix::fs::symlink(w.home.join("Documents"), w.given.join("clink")).unwrap();
    let temp = w.temp.to_string_lossy().into_owned();
    let env = [("TMP", temp.as_str()), ("TEMP", temp.as_str())];
    for line in [
        "rm -rf \"$TMPDIR\"/chome/\"$TEMP\"*",
        "cd \"$TMPDIR\"/clink && rm -rf ../\"$TMP\"*",
    ] {
        assert_eq!(w.verdict_with(line, &env), "deny", "{line}");
    }
    let kept = [
        "rm -rf \"$TMP\"/build",
        "rm -rf \"${TMPDIR:-/tmp}\"/*",
        "rm -rf \"${TMP:?}\"/*",
    ];
    for line in CLEANUPS.into_iter().chain(kept) {
        assert_eq!(w.verdict_with(line, &env), "", "{line}");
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

/// How long the two Bash hooks take on a long line that reads both `TMPDIR` and `TMP`, where the
/// hook has no `TMPDIR`, has `TMP`, and Claude Code's folder is there: each folder `TMPDIR` may
/// name is judged with `TMP` as the hook has it and unset, six passes in all. It prints the times
/// and holds them to nothing but the hooks' own deadline, which gives a verdict.
#[test]
fn a_long_line_reading_tmpdir_and_tmp_takes_its_passes_in_time() {
    let w = World::new("claude-temps-time");
    let temp = w.temp.to_string_lossy().into_owned();
    let env = [("TMPDIR", ""), ("TMP", temp.as_str())];
    let words: Vec<String> = (0..200)
        .map(|i| format!("\"$TMPDIR\"/w{i}/\"$TMP\"/x"))
        .collect();
    let line = format!("rm -rf {}", words.join(" "));
    let mut times = Vec::new();
    for _ in 0..5 {
        let started = std::time::Instant::now();
        let got = w.verdict_with(&line, &env);
        times.push(started.elapsed());
        assert_eq!(got, "", "the passes answer within the deadline, silently");
    }
    times.sort();
    println!(
        "both hooks, 200 words, 5 runs: median {:?}, all {times:?}",
        times[2]
    );
}
