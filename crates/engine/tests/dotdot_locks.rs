//! A lock of a folder reached through a `..` the hook cannot place (after a part that is not there, on a line that names
//! a way to make a link there, or once the run's lookups are spent) may be a lock of the folders that hold the plugin:
//! `ln -s "$X" new && chmod -R 000 new/..` is refused as `chmod -R 000` of the plugin's folder spelled out, at every
//! setting and at Off. So is a lock after a `cd` through such a `..`, or of `$PWD` there, and one whose rest after the
//! `..` names one of those folders (`new/../.claude`). A change that keeps what the owner needs and opens nothing, a rest
//! that names none of them, and a `..` on a line that names no way to make a link (`chmod 000 new/..`,
//! `./mk.sh && chmod 000 new/..`) stay silent. The verdicts print with `--nocapture`. Owner: locks.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Spends a run's lookups when [`spent_world`] sets them to 8: sixteen `..` steps through `tl`.
const SPEND: &str = "cat \"$TMPDIR\"/tl/../tl/../tl/../tl/../tl/../tl/../tl/../tl/../tl/../tl/../\
                     tl/../tl/../tl/../tl/../tl/../tl/../keep.txt >/dev/null; ";

/// The world, with a script that may make links.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let script = w.proj.join("mk.sh");
    std::fs::write(&script, "#!/bin/sh\n:\n").unwrap();
    std::fs::write(w.proj.join("x.txt"), "x\n").unwrap();
    w
}

/// The world, with a run's lookups set to 8 (only a `test-hooks` build reads it).
fn spent_world(tag: &str) -> World {
    world(tag).with_env("SAFE_AI_SKILL_TEST_RUN_LOOKUPS", "8")
}

/// What the rows start with in place of their script: a link whose place the line gives, not where it leads.
const MAKES: &str = "ln -s \"$(cat t.txt)\" new";

/// `rows` on a line that names a way to make the link that comes before their `..`.
fn linked(rows: Vec<(&str, Call)>) -> Vec<(Call, Call)> {
    let line = |line: &str| Call::bash(line.replacen("./mk.sh", MAKES, 1));
    let rows = rows.into_iter();
    rows.map(|(text, target)| (line(text), target)).collect()
}

/// `rows` as they stand: after a script, which makes ordinary folders far more often.
fn after_a_script(rows: Vec<(&str, Call)>) -> Vec<Call> {
    rows.into_iter().map(|(line, _)| Call::bash(line)).collect()
}

/// Locks through an unplaced `..`, against the same done to the plugin's folders spelled out.
fn through_an_unplaced_dotdot(w: &World) -> Vec<(&'static str, Call)> {
    let (home, root) = (w.home.display(), w.plugin_root.display());
    let lock = || Call::bash(format!("chmod -R 000 {root}"));
    vec![
        ("./mk.sh && chmod -R 000 new/..", lock()),
        ("./mk.sh && chmod 000 new/..", lock()),
        ("./mk.sh && chmod -R a-w new/..", lock()),
        ("./mk.sh && cd new/.. && chmod -R 000 .", lock()),
        ("./mk.sh && pushd new/.. && chmod 000 .", lock()),
        ("./mk.sh && cd new/.. && cd sub && chmod 000 ..", lock()),
        ("./mk.sh && cd new/.. && chmod -R 000 \"$PWD\"", lock()),
        // The rest after it names one of the folders.
        (
            "./mk.sh && chmod 000 new/../.claude",
            Call::bash(format!("chmod 000 {home}/.claude")),
        ),
        (
            "./mk.sh && chmod -R o+w new/../plugins",
            Call::bash(format!("chmod -R o+w {home}/.claude/plugins")),
        ),
        (
            "./mk.sh && chmod u-x new/../.cl*",
            Call::bash(format!("chmod u-x {home}/.claude")),
        ),
        (
            "./mk.sh && cd new/.. && chmod 000 .claude",
            Call::bash(format!("chmod 000 {home}/.claude")),
        ),
    ]
}

/// The same past the run's lookups, with no link maker on the line.
fn past_the_lookups(w: &World) -> Vec<(Call, Call)> {
    let (home, root) = (w.home.display(), w.plugin_root.display());
    let rows: Vec<(String, Call)> = vec![
        (
            format!("{SPEND}chmod -R 000 \"$TMPDIR\"/a/.."),
            Call::bash(format!("chmod -R 000 {root}")),
        ),
        (
            format!("{SPEND}chmod 000 \"$TMPDIR\"/a/../.claude"),
            Call::bash(format!("chmod 000 {home}/.claude")),
        ),
    ];
    rows.into_iter()
        .map(|(line, target)| (Call::bash(line), target))
        .collect()
}

/// A lock of a folder above the config folder through an unplaced `..`, by its name: refused as
/// that lock spelled out, from Relaxed up and not at Off.
fn above(w: &World) -> Vec<(&'static str, Call)> {
    let home = w.home.display();
    vec![(
        "./mk.sh && chmod 000 new/../home",
        Call::bash(format!("chmod 000 {home}")),
    )]
}

/// Changes that keep what the owner needs and open nothing, rests that name none of the folders,
/// and a `..` on a line where no program may make a link, read as text.
fn ordinary() -> Vec<Call> {
    [
        "./mk.sh && chmod 755 new/..",
        "./mk.sh && chmod -R go-rwx new/..",
        "./mk.sh && chmod -R u+rwX new/..",
        "./mk.sh && chmod +x new/../configure",
        "./mk.sh && chmod 000 new/../x.txt",
        "./mk.sh && chmod -R 000 new/../src",
        "./mk.sh && cd new/.. && chmod 644 README.md",
        "cd build/.. && chmod 600 x.txt",
        "chmod 000 new/..",
        "mkdir -p out && chmod -R 000 out/..",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// Past the run's lookups, what keeps the owner's rights or names none of the folders.
fn ordinary_past_the_lookups() -> Vec<Call> {
    [
        format!("{SPEND}chmod 755 \"$TMPDIR\"/a/.."),
        format!("{SPEND}chmod 644 \"$TMPDIR\"/a/../x.txt"),
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn a_lock_through_an_unplaced_dotdot_is_refused() {
    let w = world("lock-dotdot");
    w.assert_refused(&linked(through_an_unplaced_dotdot(&w)));
}

#[test]
fn at_off_a_lock_through_an_unplaced_dotdot_is_refused() {
    let w = world("lock-dotdot-off");
    w.assert_off_like_targets(&linked(through_an_unplaced_dotdot(&w)));
}

#[test]
fn a_lock_after_a_script_alone_is_one_of_the_folder_it_spells() {
    let w = world("lock-dotdot-script");
    let rows = through_an_unplaced_dotdot(&w).into_iter().chain(above(&w));
    // `.cl*` is the project's own `.claude` there, whose hooks have a rule of their own.
    let quiet = after_a_script(rows.filter(|(line, _)| !line.ends_with(".cl*")).collect());
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
    for setting in linkworld::DECIDING {
        let verdict = |line: &str| w.verdict(setting, &Call::bash(line));
        let (stepped, spelled) = (
            verdict("./mk.sh && chmod u-x new/../.cl*"),
            verdict("chmod u-x .cl*"),
        );
        assert_eq!(stepped, spelled, "{}", linkworld::shown(setting));
    }
}

#[test]
fn past_the_lookups_a_lock_is_refused() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = spent_world("lock-spent");
    w.assert_refused(&past_the_lookups(&w));
    w.assert_off_like_targets(&past_the_lookups(&w));
}

#[test]
fn a_lock_above_the_config_folder_through_an_unplaced_dotdot_is_refused_but_at_off() {
    let w = world("lock-dotdot-above");
    w.assert_refused(&linked(above(&w)));
    w.assert_off_like_targets(&linked(above(&w)));
}

#[test]
fn what_keeps_the_owners_rights_or_names_none_of_ours_stays_silent() {
    let w = world("lock-dotdot-ordinary");
    w.assert_silent(&ordinary());
    w.assert_off_silent(&ordinary());
}

#[test]
fn past_the_lookups_what_keeps_the_owners_rights_stays_silent() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = spent_world("lock-spent-ordinary");
    w.assert_silent(&ordinary_past_the_lookups());
    w.assert_off_silent(&ordinary_past_the_lookups());
}
