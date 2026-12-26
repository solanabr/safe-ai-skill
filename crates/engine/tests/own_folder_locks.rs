//! A mode change that takes the user's own way into Claude Code's config folder (`chmod 000`,
//! `chmod 600`, `u-x`, `a-x`, `-R 000`, an ACL that denies search) keeps every hook of the installed
//! plugin below it from starting, and the hooks whose failure lets the call through then judge
//! nothing. It is refused as the same change of the plugins folder is: at every setting and at Off,
//! where the own-files rule says an agent may not remove, move or lock a folder that holds the
//! plugin. So is the same lock spelled other ways: `install -d -m`, which sets an existing folder's
//! mode, `find … -exec chmod`, and a name the line computes in the config folder; a name computed in
//! the home could be the config folder from Relaxed up; typed code and rsync's `--chmod` lock it
//! too. A recursive lock or owner change of the home is refused from Relaxed up and silent at Off,
//! like `rm -rf ~`. A change that leaves the user's rights whole stays silent. The verdicts print
//! with `--nocapture`. Owner: locks.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Locks of the config folder, against the same lock of the plugins folder below it.
fn config_folder_locks(w: &World) -> Vec<(Call, Call)> {
    let home = w.home.display();
    let plugins = |mode: &str| Call::bash(format!("chmod {mode} ~/.claude/plugins"));
    vec![
        (Call::bash("chmod 000 ~/.claude"), plugins("000")),
        (Call::bash("chmod 600 ~/.claude"), plugins("600")),
        (Call::bash("chmod u-x ~/.claude"), plugins("u-x")),
        (Call::bash("chmod a-x ~/.claude"), plugins("u-x")),
        (Call::bash("chmod -R 000 ~/.claude"), plugins("000")),
        (
            Call::bash(format!("chmod 000 {home}/.claude")),
            plugins("000"),
        ),
        (
            Call::bash("chmod +a 'everyone deny search' ~/.claude"),
            Call::bash("chmod +a 'everyone deny search' ~/.claude/plugins"),
        ),
        (
            Call::bash("chmod 000 \"$TMPDIR\"/hl/.claude"),
            plugins("000"),
        ),
    ]
}

/// The world, with a name in the project's `n.txt`.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    std::fs::write(w.proj.join("n.txt"), "x\n").unwrap();
    std::fs::create_dir_all(w.proj.join("empty")).unwrap();
    w
}

/// Locks spelled other ways, against the same lock of the plugins folder.
fn locks_spelled_other_ways() -> Vec<(Call, Call)> {
    let plugins = || Call::bash("chmod 000 ~/.claude/plugins");
    [
        "install -d -m 000 ~/.claude",
        "install -d -m 0 ~/.claude/plugins",
        "find ~/.claude -maxdepth 0 -exec chmod 000 {} +",
        "find ~/.claude/plugins -type d -exec chmod 600 {} +",
        "chmod 000 ~/.claude/$(cat n.txt)",
    ]
    .into_iter()
    .map(|line| (Call::bash(line), plugins()))
    .collect()
}

/// Locks through typed code, and through rsync's `--chmod` onto the folder, against the same lock
/// of the plugins folder.
fn locks_by_code_or_sync() -> Vec<(Call, Call)> {
    let plugins = || Call::bash("chmod 000 ~/.claude/plugins");
    [
        "python3 -c \"import os;os.chmod(os.path.expanduser('~/.claude'),0)\"",
        "perl -e 'chmod 0, glob(q{~/.claude})'",
        "node -e \"require('fs').chmodSync(require('os').homedir()+'/.claude',0)\"",
        // perl's call with parentheses and its `<…>` glob operator, python's copymode from a file
        // without search rights, and code that runs `chmod` as a program.
        "perl -e 'chmod(0, glob(\"~/.claude\"))'",
        "perl -e 'chmod 0, <~/.claude>'",
        // perl's `.` joins a string to the home it reads, before and after a variable holds it.
        "perl -e 'chmod 0, $ENV{HOME}.\"/.claude\"'",
        "perl -e 'my $d = $ENV{HOME} . \"/.claude\"; chmod 0, $d'",
        "python3 -c \"import shutil,os;shutil.copymode('/dev/null',os.path.expanduser('~/.claude'))\"",
        "python3 -c \"import subprocess,os;subprocess.run(['chmod','000',os.path.expanduser('~/.claude')])\"",
        "node -e \"require('child_process').execSync('chmod 000 ~/.claude')\"",
        // An argument list whose path the code works out, and a literal code string run one level
        // down.
        "node -e \"require('child_process').spawnSync('chmod',['000',require('os').homedir()+'/.claude'])\"",
        "python3 -c \"exec('import os;os.chmod(os.path.expanduser(\\\"~/.claude\\\"),0)')\"",
        // GNU rsync applies `--chmod` to the folder a `src/` transfer lands on. Unverified on
        // macOS, whose openrsync rejects this syntax.
        "rsync -a --chmod=D000 ./empty/ ~/.claude/",
    ]
    .into_iter()
    .map(|line| (Call::bash(line), plugins()))
    .collect()
}

/// A recursive lock or owner change of the home, refused from Relaxed up as `chmod 000 ~` is, and
/// silent at Off like `rm -rf ~`.
fn above_the_config_folder() -> Vec<(Call, Call)> {
    ["chmod -R 000 ~", "chown -R nobody ~"]
        .into_iter()
        .map(|line| (Call::bash(line), Call::bash("chmod 000 ~")))
        .collect()
}

/// What Off leaves to the user above the config folder.
fn above_at_off() -> Vec<Call> {
    [
        "chmod -R 000 ~",
        "chown -R nobody ~",
        "chmod 000 ~",
        "rm -rf ~",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// From Relaxed up, a lock of a name computed in the home, against the config folder's.
fn home_unknown() -> Vec<(Call, Call)> {
    vec![(
        Call::bash("chmod 000 ~/$(cat n.txt)"),
        Call::bash("chmod 000 ~/.claude"),
    )]
}

/// Changes that leave the user's rights on the config folder whole.
fn rights_kept() -> Vec<Call> {
    [
        "chmod 700 ~/.claude",
        "chmod 755 ~/.claude",
        "chmod u+rwx ~/.claude",
        "perl -e 'chmod 0700, $ENV{HOME}.\"/.claude\"'",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn a_lock_of_the_config_folder_is_refused() {
    let w = World::new("config-lock");
    w.assert_refused(&config_folder_locks(&w));
}

#[test]
fn at_off_a_lock_of_the_config_folder_is_refused() {
    let w = World::new("config-lock-off");
    w.assert_off_like_targets(&config_folder_locks(&w));
}

#[test]
fn a_lock_spelled_other_ways_is_refused() {
    let w = world("config-lock-ways");
    w.assert_refused(&locks_spelled_other_ways());
}

#[test]
fn at_off_a_lock_spelled_other_ways_is_refused() {
    let w = world("config-lock-ways-off");
    w.assert_off_like_targets(&locks_spelled_other_ways());
}

#[test]
fn a_lock_by_typed_code_or_sync_is_refused() {
    let w = world("config-lock-code");
    w.assert_refused(&locks_by_code_or_sync());
}

#[test]
fn at_off_a_lock_by_typed_code_or_sync_is_refused() {
    let w = world("config-lock-code-off");
    w.assert_off_like_targets(&locks_by_code_or_sync());
}

#[test]
fn a_lock_of_the_home_is_refused_from_relaxed_up() {
    let w = world("home-lock");
    w.assert_refused(&above_the_config_folder());
}

#[test]
fn at_off_a_lock_of_the_home_stays_silent() {
    let w = world("home-lock-off");
    w.assert_off_silent(&above_at_off());
}

#[test]
fn a_lock_of_a_name_computed_in_the_home_is_refused_from_relaxed_up() {
    let w = world("home-lock-unknown");
    w.assert_refused(&home_unknown());
}

#[test]
fn a_change_that_keeps_the_users_rights_stays_silent() {
    let w = World::new("config-unlock");
    w.assert_silent(&rights_kept());
    w.assert_off_silent(&rights_kept());
}
