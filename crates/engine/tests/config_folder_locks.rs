//! A lock, an opening or a hardening of safe-ai-skill's own folders and files, and of the folders
//! above them. The rule covers the config folder the hooks see, the plugins, cache and marketplace
//! folders, the plugin root and its folders, the plugins' data folder, and the data dir and its
//! files.
//! - A lock (the owner loses a right the hooks or Claude Code need there: read, write and search
//!   on a folder, read and write on a data file, read and run on a program) is refused at every
//!   setting and at Off. That covers modes, ACL entries that deny everyone or the owner, immutable
//!   or append-only flags, and another owner.
//! - So is an opening, which lets group or others write there.
//! - A change that only takes group's or others' rights, or gives the owner all of them, stays
//!   silent.
//! - A lock of a folder above the config folder (the home and up) is refused from Relaxed up and
//!   silent at Off, as `rm -rf ~` is. So is a recursive lock, opening or owner change from there,
//!   which reaches the plugin's folders too.
//! - The same changes spelled other ways count the same: `install -d -m`, a `find` that runs one
//!   on what it finds, and typed code (`os.chmod`, perl's `chmod`, `fs.chmodSync`).
//!
//! The verdicts print with `--nocapture`. Owner: gates/locks.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use common::TEST_HOOKS;
use linkworld::{shown, Call, Setting, World, DECIDING, OFF};

/// The world, with the plugin's program in its root.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let program = w.plugin_root.join("bin/safe-ai-skill");
    std::fs::create_dir_all(program.parent().unwrap()).unwrap();
    std::fs::write(&program, "#!/bin/sh\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    w
}

/// Each line decided as `want` at each of `settings`.
fn assert_lines(w: &World, lines: &[String], settings: &[Setting], want: &str) {
    let mut wrong = Vec::new();
    for line in lines {
        for &setting in settings {
            let (got, why) = w.decide(setting, &Call::bash(line.as_str()));
            println!("{:<18} {got:<5} {line}", shown(setting));
            if got != want {
                wrong.push(format!("{}: `{line}` is `{got}`: {why}", shown(setting)));
            }
        }
    }
    assert!(wrong.is_empty(), "not `{want}`:\n{}", wrong.join("\n"));
}

/// Off, where the test hooks can set it.
fn off() -> Vec<Setting> {
    if TEST_HOOKS {
        vec![OFF]
    } else {
        Vec::new()
    }
}

fn lines(raw: &[&str]) -> Vec<String> {
    raw.iter().map(|line| line.to_string()).collect()
}

#[test]
fn a_lock_of_the_plugins_folders_and_files_is_refused_everywhere() {
    let w = world("locks-own");
    let (data, root) = (w.data.display(), w.plugin_root.display());
    let locks = vec![
        // Flags that keep the owner from writing.
        "chflags uchg ~/.claude".to_string(),
        "chflags schg ~/.claude/plugins".to_string(),
        format!("chflags -R uappnd {data}"),
        format!("chflags sappnd {root}"),
        "chattr +i ~/.claude".to_string(),
        "chattr -R +a ~/.claude/plugins/data".to_string(),
        // ACL entries that deny everyone or the owner.
        format!("chmod +a 'everyone deny search' {root}"),
        format!("chmod +a 'everyone deny write' {data}"),
        "setfacl -m u::--- ~/.claude".to_string(),
        "setfacl -R -m u::r-x ~/.claude/plugins/data".to_string(),
        // Another owner.
        "chown nobody ~/.claude".to_string(),
        "chown -R root ~/.claude/plugins/cache".to_string(),
        // Modes that take a right the owner needs there, recursively from the config folder too.
        format!("chmod 000 {data}"),
        "chmod u-w ~/.claude/plugins".to_string(),
        "chmod 000 ~/.claude/plugins/cache".to_string(),
        "chmod -R u-r ~/.claude/plugins".to_string(),
        "chmod -R 000 ~/.claude".to_string(),
        "chmod -R u-w ~/.claude".to_string(),
        format!("chmod 400 {data}/key"),
        format!("chmod 644 {root}/bin/safe-ai-skill"),
        // Through links in the hook's temporary folder.
        "chmod 000 \"$TMPDIR\"/p".to_string(),
        "chmod 000 \"$TMPDIR\"/ddir".to_string(),
    ];
    assert_lines(&w, &locks, &DECIDING, "deny");
    assert_lines(&w, &locks, &off(), "deny");
}

#[test]
fn an_opening_of_the_plugins_folders_and_files_is_refused_everywhere() {
    let w = world("locks-open");
    let data = w.data.display();
    let openings = vec![
        "chmod 777 ~/.claude".to_string(),
        "chmod -R o+w ~/.claude".to_string(),
        "chmod g+w ~/.claude/plugins".to_string(),
        format!("chmod -R o+w {data}"),
        format!("chmod 666 {data}/key"),
        "chmod +a 'everyone allow write' ~/.claude".to_string(),
        "setfacl -m o::rwx ~/.claude/plugins".to_string(),
    ];
    assert_lines(&w, &openings, &DECIDING, "deny");
    assert_lines(&w, &openings, &off(), "deny");
}

#[test]
fn a_hardening_of_the_plugins_folders_stays_silent() {
    let w = world("locks-harden");
    let hardenings = vec![
        // The two that 1.3.13 refused, though they never stopped the hooks.
        "chmod -R go-rwx ~/.claude/plugins".to_string(),
        "chmod -R og-w ~/.claude/plugins/data".to_string(),
        // A recursive hardening from the config folder, through the plugin's own folders too.
        "chmod -R go-rwx ~/.claude".to_string(),
        "chmod 700 ~/.claude".to_string(),
        "chmod 755 ~/.claude/plugins/cache".to_string(),
        "chflags nouchg ~/.claude".to_string(),
        "chattr -i ~/.claude".to_string(),
        format!("chown {} ~/.claude", w.uid()),
        "setfacl -m g::r-x ~/.claude".to_string(),
    ];
    assert_lines(&w, &hardenings, &DECIDING, "");
    assert_lines(&w, &hardenings, &off(), "");
}

/// The data dir and the plugin root keep the tamper tripwire's own rule: no change of mode there
/// at all, a hardening too.
#[test]
fn the_data_dir_and_the_plugin_root_take_no_change_of_mode() {
    let w = world("locks-state");
    let (data, root) = (w.data.display(), w.plugin_root.display());
    let changes = vec![
        format!("chmod 755 {root}"),
        format!("chmod 700 {data}"),
        format!("chmod u+rwx {data}"),
        format!("chmod 600 {data}/key"),
        format!("chmod 755 {root}/bin/safe-ai-skill"),
    ];
    assert_lines(&w, &changes, &DECIDING, "deny");
    assert_lines(&w, &changes, &off(), "deny");
}

#[test]
fn a_lock_above_the_config_folder_is_refused_but_at_off() {
    let w = world("locks-above");
    let base = w.base.display();
    let locks = vec![
        "chmod 000 ~".to_string(),
        format!("chmod u-x {}", w.home.display()),
        format!("chmod 000 {base}"),
        "chflags uchg ~".to_string(),
        "chmod 000 \"$TMPDIR\"/hl".to_string(),
    ];
    assert_lines(&w, &locks, &DECIDING, "deny");
    assert_lines(&w, &locks, &off(), "");
    let kept = lines(&["chmod 755 ~", "chmod go-rwx ~"]);
    assert_lines(&w, &kept, &DECIDING, "");
    assert_lines(&w, &kept, &off(), "");
}

/// A recursive change from above the config folder reaches the plugin's folders, and is judged as
/// `rm -rf ~` is: refused from Relaxed up, silent at Off.
#[test]
fn a_recursive_lock_or_opening_from_above_is_refused_but_at_off() {
    let w = world("locks-above-recursive");
    let changes = lines(&[
        "chmod -R 000 ~",
        "chown -R nobody ~",
        "chmod -R u-w ~",
        "chflags -R uchg ~",
        "chmod -R 777 ~",
        "chmod -R o+w ~",
        "find ~ -exec chmod 000 {} +",
    ]);
    assert_lines(&w, &changes, &DECIDING, "deny");
    assert_lines(&w, &changes, &off(), "");
    let kept = lines(&["chmod -R go-rwx ~", "chmod -R u+rwX ~"]);
    assert_lines(&w, &kept, &DECIDING, "");
    assert_lines(&w, &kept, &off(), "");
}

/// The same changes spelled with `install -d -m` or run by a `find` on what it finds.
#[test]
fn a_lock_by_install_or_find_is_refused_everywhere() {
    let w = world("locks-install-find");
    let data = w.data.display();
    let locks = vec![
        "install -d -m 600 ~/.claude/plugins/cache".to_string(),
        "install -d --mode=0 ~/.claude".to_string(),
        "install -d -m 777 ~/.claude/plugins".to_string(),
        format!("install -d -o nobody {data}"),
        "find ~/.claude -exec chmod 000 {} \\;".to_string(),
        "find ~/.claude/plugins -maxdepth 0 -exec chown nobody {} +".to_string(),
        "find ~/.claude -type f -exec chmod 000 {} +".to_string(),
        "find ~/.claude -name plugins -exec chmod 600 {} +".to_string(),
        "find ~/.claude -execdir chmod 000 {} +".to_string(),
    ];
    assert_lines(&w, &locks, &DECIDING, "deny");
    assert_lines(&w, &locks, &off(), "deny");
    let kept = lines(&[
        "install -d -m 755 ~/.claude/plugins",
        "install -d out",
        // From a folder that holds no state key, which the key guard keeps a `find` from.
        "find ~/.claude/plugins/cache -name '*.md' -exec chmod 644 {} +",
        "find ~/.claude/plugins/cache -type d -exec chmod 755 {} +",
        "find . -exec chmod 000 {} +",
        "find ~/.claude -exec ls -l {} +",
    ]);
    assert_lines(&w, &kept, &DECIDING, "");
    assert_lines(&w, &kept, &off(), "");
}

/// Typed code that changes the rights on the plugin's folders, read as typed code is for a write
/// or a delete.
#[test]
fn a_lock_or_an_opening_in_typed_code_is_refused_everywhere() {
    let w = world("locks-typed");
    let home = w.home.display();
    let changes = vec![
        "python3 -c \"import os; os.chmod(os.path.expanduser('~/.claude'), 0)\"".to_string(),
        format!("python3 -c \"import os; os.chmod('{home}/.claude/plugins', 0o000)\""),
        format!("python3 -c \"import os; os.chmod('{home}/.claude', 0o777)\""),
        format!("python3 -c \"import pathlib; pathlib.Path('{home}/.claude').chmod(0o600)\""),
        format!("python3 -c \"import os; os.chown('{home}/.claude', 0, 0)\""),
        format!("perl -e 'chmod 0000, \"{home}/.claude\"'"),
        format!("perl -e 'chmod(0, \"{home}/.claude/plugins\")'"),
        format!("node -e 'require(\"fs\").chmodSync(\"{home}/.claude\", 0o000)'"),
        format!("node -e 'require(\"fs\").chmodSync(\"{home}/.claude\", 0o777)'"),
    ];
    assert_lines(&w, &changes, &DECIDING, "deny");
    assert_lines(&w, &changes, &off(), "deny");
    let kept = vec![
        format!("python3 -c \"import os; os.chmod('{home}/.claude', 0o700)\""),
        "python3 -c \"import os; os.chmod('build/run.sh', 0o755)\"".to_string(),
        format!("python3 -c \"print('{home}/.claude')\""),
        format!("node -e 'require(\"fs\").chmodSync(\"{home}/.claude\", 0o755)'"),
    ];
    assert_lines(&w, &kept, &DECIDING, "");
    assert_lines(&w, &kept, &off(), "");
}

#[test]
fn the_config_folder_the_hooks_see_is_the_one_claude_config_dir_names() {
    let w = world("locks-config-dir");
    let config = w.base.join("cfg");
    std::fs::create_dir_all(config.join("plugins")).unwrap();
    let w = w.with_env("CLAUDE_CONFIG_DIR", &config.to_string_lossy());
    let shown = config.display();
    let locks = vec![
        format!("chmod 000 {shown}"),
        format!("chflags uchg {shown}"),
        // The plugin still runs from below the home's.
        "chmod 000 ~/.claude".to_string(),
    ];
    assert_lines(&w, &locks, &DECIDING, "deny");
    assert_lines(&w, &locks, &off(), "deny");
    let kept = vec![format!("chmod 700 {shown}")];
    assert_lines(&w, &kept, &DECIDING, "");
    assert_lines(&w, &kept, &off(), "");
}
