//! A move away of what the delete guard keeps counts as its delete, whatever the destination: `mv`,
//! a copy or an archive that removes its sources, and a `mv` of a folder a command substitution
//! names. A variable nothing sets may be any name after a literal part of one. Through both Bash
//! hooks, at every deciding setting; silent at Off. The home is spelled absolutely: a `~` pattern
//! would also list the account's own home.

mod common;

use common::{decision_label, sh_path, BashWorld, Invocation, TempDir, Tier, TEST_HOOKS};

/// The settings that decide: each tier, and Relaxed and High headless.
fn settings() -> Vec<(Tier, bool)> {
    vec![
        (Tier::Relaxed, false),
        (Tier::Medium, false),
        (Tier::High, false),
        (Tier::Relaxed, true),
        (Tier::High, true),
    ]
}

/// A test world, and the plugin's data folder for its hooks.
fn world() -> (BashWorld, TempDir) {
    let w = BashWorld::new("moves-away");
    for dir in [".ssh", "Documents"] {
        std::fs::create_dir_all(w.home.join(dir)).unwrap();
    }
    std::fs::write(w.home.join(".ssh/id_ed25519"), "x\n").unwrap();
    std::fs::write(w.home.join("Documents/report.pdf"), "x\n").unwrap();
    for dir in ["build", "src", "logs"] {
        std::fs::create_dir_all(w.proj.join(dir)).unwrap();
    }
    std::fs::write(
        w.proj.join("d.txt"),
        format!("{}\n", sh_path(w.home.path())),
    )
    .unwrap();
    (w, TempDir::new("moves-away-data"))
}

/// The stricter decision of the two Bash hooks on `command` at `tier`, headless or not.
fn verdict(w: &(BashWorld, TempDir), tier: Tier, headless: bool, command: &str) -> String {
    said(w, tier, headless, command).0
}

/// [`verdict`], and what the hook that gave it printed.
fn said(w: &(BashWorld, TempDir), tier: Tier, headless: bool, command: &str) -> (String, String) {
    let (w, data) = w;
    let input = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "cwd": w.proj.path(),
        "tool_name": "Bash",
        "tool_input": { "command": command },
    });
    let hook = |sub: &str| {
        let inv = Invocation::new(&[sub])
            .plugin_data(data.path())
            .home(w.home.path())
            .cwd(w.proj.path())
            .tier(tier)
            .headless(headless);
        let run = inv.stdin(input.to_string()).run();
        (decision_label(&run), run.stdout)
    };
    let decisions = [hook("gate-bash"), hook("gate-bash-secrets")];
    ["deny", "ask", "allow"]
        .into_iter()
        .find_map(|d| decisions.iter().find(|(got, _)| got == d))
        .cloned()
        .unwrap_or_default()
}

#[test]
fn a_move_away_of_a_protected_folder_is_refused_and_everyday_moves_stay_silent() {
    let w = world();
    let h = sh_path(w.0.home.path());
    let refused = [
        format!("mv {h}/Documents \"$TMPDIR\"/d"),
        format!("mv {h}/Documents /tmp/d && rm -rf /tmp/d"),
        format!("mv {h}/Documents/* x"),
        format!("mv -t /tmp {h}/Documents"),
        format!("rsync -a --remove-source-files {h}/Documents/ /backup/"),
        format!("rclone move {h}/Documents remote:backup"),
        format!("tar --remove-files -czf d.tgz {h}/Documents"),
        format!("zip -rm d.zip {h}/Documents"),
        format!("find {h}/Documents -exec mv {{}} /tmp/d/ \\;"),
        format!("find . -maxdepth 1 -name src | xargs mv {h}/Documents"),
        "mv \"$(cat d.txt)\" \"$TMPDIR\"/gone".to_string(),
        "D=\"$SAS_TEST_UNSET_DIR/$SAS_TEST_UNSET_N\"; rm -rf \"$D\"".to_string(),
        format!("rm -rf {h}/.s$SAS_TEST_UNSET_N"),
        format!("rm -rf {h}/Doc$1"),
        "rm -rf \"$SAS_TEST_UNSET_DIR/$1\"".to_string(),
        "rm -rf \"/dev$1\"".to_string(),
        "rm -rf \"/home/$1\"".to_string(),
        "rm -rf \"$HOME/$1\"".to_string(),
        "OUT=; rm -rf \"$OUT/usr$1\"".to_string(),
        "OUT=; F=\"$OUT/usr$1\"; rm -rf \"$F\"".to_string(),
        format!("mv {h}/Doc$SAS_TEST_UNSET_N /tmp/d"),
    ];
    let silent = [
        format!("mv {h}/Documents/report.pdf {h}/Desktop/"),
        format!("find . -name '*.pdf' -exec mv {{}} {h}/Documents/ \\;"),
        format!("fd -e pdf -x mv {{}} {h}/Documents/"),
        "mv build/ old-build/".to_string(),
        "mv src/a.rs src/b.rs".to_string(),
        "tar --remove-files -czf logs.tgz logs".to_string(),
        "rm -rf build$SAS_TEST_UNSET_SUFFIX".to_string(),
        "rm -rf \"$SAS_TEST_UNSET_DIR/b$1\"".to_string(),
        "F=\"$SAS_TEST_UNSET_DIR/b$1\"; rm -rf \"$F\"".to_string(),
        "rsync -a --delete src/ \"$SAS_TEST_UNSET_DIR/b$1/\"".to_string(),
        "rm -rf \"$SAS_TEST_UNSET_DIR/v$SAS_TEST_UNSET_N\"".to_string(),
        "D=\"$SAS_TEST_UNSET_DIR/v$SAS_TEST_UNSET_N\"; rm -rf \"$D\"".to_string(),
        "OUT=dist; rm -rf \"$OUT\"/x".to_string(),
    ];
    // The name of a system folder with an argument after it is a build folder's own.
    let named = ["dev", "home", "usr", "var"].into_iter().flat_map(|name| {
        [
            format!("rm -rf \"$SAS_TEST_UNSET_DIR/{name}$1\""),
            format!("F=\"$SAS_TEST_UNSET_DIR/{name}$1\"; rm -rf \"$F\""),
        ]
    });
    let silent: Vec<String> = silent.into_iter().chain(named).collect();
    let mut wrong = Vec::new();
    for (tier, headless) in settings() {
        for command in &refused {
            let got = verdict(&w, tier, headless, command);
            if got != "deny" {
                wrong.push(format!(
                    "{tier:?} headless={headless} want deny, got {got:?}: {command}"
                ));
            }
        }
        for command in &silent {
            let (got, why) = said(&w, tier, headless, command);
            if !got.is_empty() {
                wrong.push(format!(
                    "{tier:?} headless={headless} want silent, got {got:?}: {command}\n    {why}"
                ));
            }
        }
    }
    if TEST_HOOKS {
        for command in refused.iter().chain(&silent) {
            let got = verdict(&w, Tier::Off, false, command);
            if !got.is_empty() {
                wrong.push(format!("Off want silent, got {got:?}: {command}"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}
