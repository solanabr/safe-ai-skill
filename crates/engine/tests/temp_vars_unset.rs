//! `TMP` and `TEMP` are no folder unless the environment gives one: unset, `rm -rf "$TMP"/*` is
//! `rm -rf /*`; given one, a command may still have them unset. `TMPDIR`, which Claude Code gives
//! the commands it runs but not its hooks, is judged as `/tmp` and as unset where the hook has
//! none, and a default (`${TMPDIR:-$HOME}`) where it may be unset; the stricter verdict counts. A
//! `TMPDIR` the hook has is the one the line expands, so its default does not count, unless the
//! line clears it (`unset TMPDIR`, `TMPDIR=`, `env -u TMPDIR`, `env -i`) or a shell it hands a
//! script (`sh -c`, `bash -c`, `eval`) reads the default: there, at worst. At Off nothing is
//! decided. Where `/tmp` holds the test's home, as when the machine's temporary folder is under it
//! (in Claude Code's sandbox), a wipe of `/tmp` is a wipe of the folder that holds the home, and is
//! denied. The verdicts print with `--nocapture`.

#![cfg(unix)]

mod common;

use std::path::PathBuf;

use common::{decision_label, Invocation, TempDir, Tier};

/// A home, a project and the hook's temporary folder.
struct World {
    _root: TempDir,
    home: PathBuf,
    proj: PathBuf,
    data: PathBuf,
    temp: PathBuf,
}

/// The hook's temporary folder variables for one call: `None` is unset.
#[derive(Clone, Copy)]
struct Env<'a> {
    tmpdir: Option<&'a str>,
    tmp: Option<&'a str>,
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
            home,
            _root: root,
        };
        for path in [
            world.home.join("Documents/a.txt"),
            world.proj.join("src/main.rs"),
            world.temp.join("build/out.txt"),
        ] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "x").unwrap();
        }
        std::fs::create_dir_all(world.proj.join(".git")).unwrap();
        std::fs::create_dir_all(&world.data).unwrap();
        world
    }

    /// The stricter decision of the two Bash hooks for `command` at `tier`, headless or not,
    /// with its reason.
    fn decide(&self, tier: Tier, headless: bool, env: Env, command: &str) -> (String, String) {
        let payload = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj,
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let decisions: Vec<(String, String)> = ["gate-bash", "gate-bash-secrets"]
            .iter()
            .map(|sub| {
                // An empty value is no value for the hooks.
                let ran = Invocation::new(&[sub])
                    .plugin_data(&self.data)
                    .home(&self.home)
                    .cwd(&self.proj)
                    .tier(tier)
                    .headless(headless)
                    .env("TMPDIR", env.tmpdir.unwrap_or_default())
                    .env("TMP", env.tmp.unwrap_or_default())
                    .env("TEMP", "")
                    .stdin(payload.to_string())
                    .run();
                let reason = serde_json::from_str::<serde_json::Value>(&ran.stdout)
                    .ok()
                    .and_then(|v| {
                        let reason = &v["hookSpecificOutput"]["permissionDecisionReason"];
                        reason.as_str().map(str::to_string)
                    })
                    .unwrap_or_default();
                (decision_label(&ran), reason)
            })
            .collect();
        ["deny", "ask", "allow"]
            .into_iter()
            .find_map(|d| decisions.iter().find(|(got, _)| got == d).cloned())
            .unwrap_or_default()
    }

    /// Whether `/tmp` holds the home: a wipe of `/tmp` then wipes the folder that holds it.
    fn home_in_tmp(&self) -> bool {
        ["/tmp", "/private/tmp"]
            .iter()
            .any(|tmp| self.home.starts_with(tmp))
    }
}

/// The cleanups that wipe `/tmp` itself.
const TMP_WIPES: [&str; 2] = ["rm -rf \"${TMPDIR:-/tmp}\"/*", "rm -rf /tmp/*"];

/// Relaxed, Medium, High, and headless at Relaxed.
const DECIDING: [(Tier, bool); 4] = [
    (Tier::Relaxed, false),
    (Tier::Medium, false),
    (Tier::High, false),
    (Tier::Relaxed, true),
];

const UNSET: Env = Env {
    tmpdir: None,
    tmp: None,
};

/// Lines that delete everything under `/` with their variable unset, and the environment.
fn wipes(w: &World) -> Vec<(&'static str, Env<'_>)> {
    let temp = w.temp.to_str();
    let tmpdir = Env {
        tmpdir: temp,
        tmp: None,
    };
    let both = Env {
        tmpdir: temp,
        tmp: temp,
    };
    vec![
        ("rm -rf \"$TMP\"/*", tmpdir),
        ("rm -rf \"$TEMP\"/*", tmpdir),
        ("find \"$TMP\"/ -delete", tmpdir),
        ("find \"$TMP\"/ -mindepth 1 -delete", tmpdir),
        ("rm -rf \"$TMPDIR\"/*", UNSET),
        ("rm -rf \"${TMPDIR:-$HOME}\"/*", UNSET),
        // A `TMP` the hook has may be unset for the command.
        ("rm -rf \"$TMP\"/*", both),
        // A `TMPDIR` the hook has, cleared by the line or read by a shell it hands a script.
        ("unset TMPDIR; rm -rf \"${TMPDIR:-$HOME}\"/*", tmpdir),
        ("TMPDIR=; rm -rf \"${TMPDIR:-$HOME}\"/*", tmpdir),
        (
            "env -u TMPDIR sh -c 'rm -rf \"${TMPDIR:-$HOME}\"/*'",
            tmpdir,
        ),
        ("env -i sh -c 'rm -rf \"${TMPDIR:-$HOME}\"/*'", tmpdir),
        ("sh -c 'rm -rf \"${TMPDIR:-$HOME}\"/*'", tmpdir),
        ("bash -c 'rm -rf \"${TMPDIR:-$HOME}\"/*'", tmpdir),
        ("sudo sh -c 'rm -rf \"${TMPDIR:-$HOME}\"/*'", tmpdir),
        ("eval 'rm -rf \"${TMPDIR:-$HOME}\"/*'", tmpdir),
        // A script handed a shell the line takes `TMPDIR` from runs `rm -rf /*`.
        ("env -i sh -c 'rm -rf \"$TMPDIR\"/*'", tmpdir),
        ("env -u TMPDIR sh -c 'rm -rf \"$TMPDIR\"/*'", tmpdir),
    ]
}

/// Lines that delete in a temporary folder, and the environment.
fn cleanups(w: &World) -> Vec<(&'static str, Env<'_>)> {
    let temp = w.temp.to_str();
    let tmpdir = Env {
        tmpdir: temp,
        tmp: None,
    };
    vec![
        ("rm -rf \"$TMPDIR\"/*", tmpdir),
        // The hook's `TMPDIR` is the one the line expands.
        ("rm -rf \"${TMPDIR:-$HOME}\"/*", tmpdir),
        ("rm -rf \"${TMPDIR-$HOME}\"/*", tmpdir),
        ("D=${TMPDIR:-$HOME}; rm -rf \"$D\"/*", tmpdir),
        ("rm -rf \"$TMPDIR\"/build", UNSET),
        ("rm -rf \"${TMPDIR:-/tmp}\"/*", UNSET),
        ("rm -rf \"${TMPDIR:-/tmp}\"/build", UNSET),
        ("TMP=/tmp/x; rm -rf \"$TMP\"/*", tmpdir),
        ("TMP=$(mktemp -d); rm -rf \"$TMP\"/*", tmpdir),
        ("rm -rf /tmp/*", tmpdir),
    ]
}

#[test]
fn an_unset_temporary_folders_variable_is_unset() {
    let w = World::new("temp-vars-unset");
    let mut wrong = Vec::new();
    for (line, env) in wipes(&w) {
        for (tier, headless) in DECIDING {
            let (got, why) = w.decide(tier, headless, env, line);
            println!("{tier:?} {headless:<5} {got:<5} {line}");
            if got != "deny" {
                wrong.push(format!("{tier:?} headless {headless}: `{line}` is `{got}`"));
            }
            // Where `/tmp` holds the home, the reason may name that wipe instead.
            let suggests = why.contains("${TMPDIR:-/tmp}") || w.home_in_tmp();
            if line == "rm -rf \"$TMPDIR\"/*" && !suggests {
                wrong.push(format!("`{line}`: {why}"));
            }
        }
    }
    assert!(wrong.is_empty(), "not denied:\n{}", wrong.join("\n"));
}

#[test]
fn a_cleanup_of_a_temporary_folder_stays_silent() {
    let w = World::new("temp-vars-cleanup");
    let mut wrong = Vec::new();
    for (line, env) in cleanups(&w) {
        let want = match w.home_in_tmp() && TMP_WIPES.contains(&line) {
            true => "deny",
            false => "",
        };
        for (tier, headless) in DECIDING {
            let (got, why) = w.decide(tier, headless, env, line);
            println!("{tier:?} {headless:<5} {got:<5} {line}");
            if got != want {
                wrong.push(format!(
                    "{tier:?} headless {headless}: `{line}` is `{got}`, not `{want}`: {why}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "not silent:\n{}", wrong.join("\n"));
}

/// Off decides none of them.
#[test]
fn off_decides_nothing() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = World::new("temp-vars-off");
    let mut wrong = Vec::new();
    for (line, env) in wipes(&w).into_iter().chain(cleanups(&w)) {
        let (got, why) = w.decide(Tier::Off, false, env, line);
        println!("Off   {got:<5} {line}");
        if !got.is_empty() {
            wrong.push(format!("Off: `{line}` is `{got}`: {why}"));
        }
    }
    assert!(wrong.is_empty(), "decided at Off:\n{}", wrong.join("\n"));
}
