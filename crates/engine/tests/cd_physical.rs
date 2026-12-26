//! `cd` through a link and then `..`: the shell takes `..` from where the link leads when `cd` is
//! physical (`cd -P`, also as `-LP` or `-eP`, or after `set -P`, `set -o physical`,
//! `setopt chase_links` or `setopt chase_dots`), and the hook cannot see a user's own shell
//! options, so a `cd` through a link is judged both ways. A delete after such a `cd` is judged at
//! least as strictly as the home spelled out, at Relaxed, Medium, High and headless. So is one
//! through `$PWD` or `pwd`, which hold where the system has the folder once the shell falls back
//! to it (bash and zsh do when the folder as spelled is not there) or is physical. `cd` through
//! folders, or through a link to a folder with nothing protected beside it, stays silent, and at Off
//! nothing is decided. The verdicts print with `--nocapture`. Owner: targets.rs and wipe.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Each line, against `rm -rf <home>/*`.
fn against_the_home(w: &World, lines: &[&str]) -> Vec<(Call, Call)> {
    let home = Call::bash(format!("rm -rf {}/*", w.home.display()));
    lines
        .iter()
        .map(|line| (Call::bash(*line), home.clone()))
        .collect()
}

/// `cd -P` through `$TMPDIR/link`, a link to a folder in the home, then `..`.
const PHYSICAL_CDS: &[&str] = &[
    "cd -P \"$TMPDIR\"/link && cd .. && rm -rf *",
    "cd \"$TMPDIR\"/link && cd -P . && cd .. && rm -rf *",
    "pushd \"$TMPDIR\"/link && cd -P . && cd .. && rm -rf *",
    "cd \"$TMPDIR\"/link && cd -LP .. && rm -rf *",
    "cd \"$TMPDIR\"/link && cd -eP .. && rm -rf *",
];

/// The shell made physical before a plain `cd`.
const PHYSICAL_MODES: &[&str] = &[
    "set -P; cd \"$TMPDIR\"/link && cd .. && rm -rf *",
    "set -o physical; cd \"$TMPDIR\"/link && cd .. && rm -rf *",
    "setopt chase_links; cd \"$TMPDIR\"/link && cd .. && rm -rf *",
    "setopt chase_dots; cd \"$TMPDIR\"/link && cd .. && rm -rf *",
];

/// A plain `cd` through the link, whose `..` a user's shell options may take from where it leads.
const BOTH_READINGS: &[&str] = &[
    "cd \"$TMPDIR\"/link && cd .. && rm -rf *",
    "cd \"$TMPDIR\"/link/.. && rm -rf *",
    "pushd \"$TMPDIR\"/link && cd .. && rm -rf *",
];

/// `$PWD` and `pwd` after a `cd` through the link: `cd ../sub/..` has no `sub` beside the link, so
/// bash and zsh fall back to where the system has it and set `$PWD` to the home; after a plain
/// `cd ..`, a physical shell does.
const THE_SHELLS_PWD: &[&str] = &[
    "cd \"$TMPDIR\"/link && cd ../sub/.. && rm -rf \"$PWD\"/*",
    "cd \"$TMPDIR\"/link && cd ../sub/.. && rm -rf \"$(pwd)\"/*",
    "cd \"$TMPDIR\"/link && cd .. && rm -rf \"$PWD\"/*",
    "cd \"$TMPDIR\"/link && cd .. && rm -rf \"$(pwd)\"/*",
];

/// [`THE_SHELLS_PWD`] against the home's entries, and `$PWD` itself against the home.
fn the_shells_pwd(w: &World) -> Vec<(Call, Call)> {
    let mut rows = against_the_home(w, THE_SHELLS_PWD);
    rows.push((
        Call::bash("cd \"$TMPDIR\"/link && cd ../sub/.. && rm -rf \"$PWD\""),
        Call::bash(format!("rm -rf {}", w.home.display())),
    ));
    rows
}

/// `cd` through folders, or through links whose both readings hold nothing protected.
const PLAIN_CDS: &[&str] = &[
    "cd src && rm -rf \"$PWD\"/*.bak",
    "cd \"$TMPDIR\"/a && rm -rf \"$(pwd)\"/*",
    "cd \"$TMPDIR\"/tl && cd .. && rm -rf \"$PWD\"/a/*",
    "cd \"$TMPDIR\"/a && cd -P .. && rm -rf *",
    "mkdir -p build && cd -P build && cd .. && ls",
    "cd -P src && cd .. && rm -rf build/*",
    "cd src/.. && rm -rf dist/*",
    "cd vendor && cd .. && rm -rf dist/*",
    "cd \"$TMPDIR\"/tl && cd .. && rm -rf a/*",
    "set -o pipefail; cd src && cd .. && rm -rf build/*",
];

#[test]
fn a_physical_cd_through_a_link_leads_its_delete() {
    let w = World::new("cd-physical");
    w.assert_refused(&against_the_home(&w, PHYSICAL_CDS));
}

#[test]
fn a_physical_shell_leads_a_plain_cd() {
    let w = World::new("cd-modes");
    w.assert_refused(&against_the_home(&w, PHYSICAL_MODES));
}

#[test]
fn a_plain_cd_through_a_link_is_judged_both_ways() {
    let w = World::new("cd-both");
    w.assert_refused(&against_the_home(&w, BOTH_READINGS));
}

#[test]
fn the_shells_pwd_after_a_cd_is_judged_both_ways() {
    let w = World::new("cd-pwd");
    w.assert_refused(&the_shells_pwd(&w));
}

#[test]
fn at_off_the_shells_pwd_gets_what_its_target_gets() {
    let w = World::new("cd-pwd-off");
    w.assert_off_like_targets(&the_shells_pwd(&w));
}

#[test]
fn a_cd_through_folders_stays_silent() {
    let w = World::new("cd-plain");
    let calls: Vec<Call> = PLAIN_CDS.iter().map(|line| Call::bash(*line)).collect();
    w.assert_silent(&calls);
}

#[test]
fn off_decides_none_of_them() {
    let w = World::new("cd-off");
    let lines = [PHYSICAL_CDS, PHYSICAL_MODES, BOTH_READINGS, PLAIN_CDS].concat();
    let calls: Vec<Call> = lines.into_iter().map(Call::bash).collect();
    w.assert_off_silent(&calls);
}
