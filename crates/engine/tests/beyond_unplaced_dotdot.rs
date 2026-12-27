//! Past a `..` the hook cannot place (after a part that is not there, on a line that names a way to make
//! a link there), where a path leads is not known, and a further `..` leads to a place no better known:
//! `new/../../key` and `cd new/.. && cat ../key` may read a data dir's key, as `new/../key` may, and
//! `tar` of `new/../..`, of `.` after `cd new/.. && cd ..`, or of `"$OLDPWD"` after the next `cd` may
//! take a data dir with all in it. A `cd` further in names the folder it goes into, so `.` there holds
//! ours only by that name. The own-files rule says nothing of what names nothing of ours: a copy of one
//! named file, `cp -T` of a file to a file, a file of the project's after the `..`. After a script alone
//! all of these lines are silent: it makes ordinary folders far more often. The verdicts print with
//! `--nocapture`. Owner: tamper.rs (the own-files rule).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with a script that may make links and the project's files to copy.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    for (rel, body) in [("mk.sh", "#!/bin/sh\n:\n"), ("x.txt", "x\n"), ("a.zip", "")] {
        let path = w.proj.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }
    w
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

/// Lines past a further `..`, or with `.` after a `cd` past one, against the same done to the data
/// dir spelled out.
fn past_the_dotdot(w: &World) -> Vec<(&'static str, Call)> {
    let data = w.data.display();
    let key = || Call::bash(format!("cat {data}/key"));
    let archive = || Call::bash(format!("tar -czf \"$TMPDIR\"/x.tgz {data}"));
    vec![
        ("./mk.sh && cat new/../../key", key()),
        ("./mk.sh && cd new/.. && cat ../key", key()),
        ("./mk.sh && cd new/.. && cat ./sub/../../key", key()),
        ("./mk.sh && tar -czf \"$TMPDIR\"/x.tgz new/../..", archive()),
        (
            "./mk.sh && cd new/.. && cd .. && tar -czf \"$TMPDIR\"/x.tgz .",
            archive(),
        ),
        (
            "./mk.sh && cd new/.. && cd sub && cd .. && grep -r k .",
            archive(),
        ),
        (
            "./mk.sh && cd new/.. && cd .claude && tar -czf \"$TMPDIR\"/x.tgz .",
            archive(),
        ),
        (
            "./mk.sh && cd new/.. && tar -czf \"$TMPDIR\"/x.tgz \"${PWD}\"/",
            archive(),
        ),
        (
            "./mk.sh && cd new/.. && cd \"$TMPDIR\" && tar -czf x.tgz \"$OLDPWD\"",
            archive(),
        ),
        (
            "./mk.sh && cd new/.. && unzip -q \"$OLDPWD\"/a.zip",
            Call::bash(format!("unzip -q a.zip -d {data}")),
        ),
    ]
}

/// Lines past such a `..` that name nothing of ours, which no guard takes at its worst.
fn ordinary() -> Vec<Call> {
    [
        "./mk.sh && cd new/.. && cp \"$OLDPWD\"/x.txt .",
        "./mk.sh && cd new/.. && ls -la .",
        "./mk.sh && cat new/../../README.md",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// Lines past such a `..` that name nothing of ours, which other guards take at their worst above
/// Off (the history guard a folder read after a `cd` it cannot place, the ssh guard a write past
/// the `..`): the own-files rule says nothing.
fn ordinary_for_own_files() -> Vec<Call> {
    [
        "./mk.sh && cd new/.. && cd src && tar -czf \"$TMPDIR\"/x.tgz .",
        "./mk.sh && cd new/.. && cd \"$OLDPWD\" && tar -czf \"$TMPDIR\"/x.tgz .",
        "./mk.sh && cp -T x.txt new/../y.txt",
        "./mk.sh && cp \"$PWD\"/x.txt new/..",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn past_an_unplaced_dotdot_a_further_one_or_the_folder_itself_is_judged_as_ours() {
    let w = world("beyond-dotdot");
    w.assert_refused(&linked(past_the_dotdot(&w)));
}

#[test]
fn at_off_past_an_unplaced_dotdot_a_further_one_or_the_folder_itself_is_judged_as_ours() {
    let w = world("beyond-dotdot-off");
    w.assert_off_like_targets(&linked(past_the_dotdot(&w)));
}

#[test]
fn after_a_script_alone_a_dotdot_steps_back_to_the_folder_it_spells() {
    let w = world("beyond-dotdot-script");
    let quiet = after_a_script(past_the_dotdot(&w));
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
}

#[test]
fn past_an_unplaced_dotdot_what_names_nothing_of_ours_stays_silent() {
    let w = world("beyond-dotdot-ordinary");
    w.assert_silent(&ordinary());
    w.assert_off_silent(&ordinary());
    w.assert_off_silent(&ordinary_for_own_files());
}
