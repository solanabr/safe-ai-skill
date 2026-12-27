//! A folder reached through a `..` the hook cannot place (after a part that is not there, on a line that names a way to
//! make a link there, or once the run's lookups are spent) may be the plugin's own folder or its data dir. What fills it
//! with names from a folder on disk (`cp -r src/`, `cp -R src/.`, `cp -rT`, `ditto`, `rsync -a src/`, an unpack into it),
//! reads it whole after a `cd` into it (`tar .`, `zip -r .`, `cp -r .`, `grep -r .`, `"$PWD"`), or locks it (`chmod`) is
//! judged as the same done to the plugin's folders spelled out: refused at every setting and at Off. A line that names no
//! way to make one places such a `..` as the shell does and stays silent, after a script too, as do names that are not
//! ours. The verdicts print with `--nocapture`. Owners: tamper.rs (the own-files rule) and the guards that judge a landing
//! at its worst (sshdir.rs, history.rs).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Spends a run's lookups when [`spent_world`] sets them to 8: sixteen `..` steps through `tl`.
const SPEND: &str = "cat \"$TMPDIR\"/tl/../tl/../tl/../tl/../tl/../tl/../tl/../tl/../tl/../tl/../\
                     tl/../tl/../tl/../tl/../tl/../tl/../keep.txt >/dev/null; ";

/// The world, with a script that may make links, folders to copy (one holding our names), and an
/// archive the hook cannot list.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    for (rel, body) in [
        ("mk.sh", "#!/bin/sh\n:\n"),
        ("src/main.rs", "fn main() {}\n"),
        ("hooks/hooks.json", "{}\n"),
        ("src2/hooks/hooks.json", "{}\n"),
        ("src2/key", "x\n"),
        ("src2/tier.json", "{}\n"),
        ("x.txt", "x\n"),
        ("a.tar", ""),
    ] {
        let path = w.proj.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }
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

/// Lines through an unplaced `..`, against the same done to the plugin's folders spelled out.
fn through_an_unplaced_dotdot(w: &World) -> Vec<(&'static str, Call)> {
    let (data, root) = (w.data.display(), w.plugin_root.display());
    let fill = || Call::bash(format!("cp -R src2/. {data}"));
    let archive = || Call::bash(format!("tar -czf \"$TMPDIR\"/x.tgz {data}"));
    let lock = || Call::bash(format!("chmod -R 000 {root}"));
    vec![
        // Fills it with names of a folder on disk.
        ("./mk.sh && cp -r src2/ new/..", fill()),
        ("./mk.sh && cp -r src2/ new/../", fill()),
        ("./mk.sh && cp -R src2/. new/..", fill()),
        ("./mk.sh && cp -rT src2 new/..", fill()),
        ("./mk.sh && ditto src2 new/..", fill()),
        ("./mk.sh && cd new/.. && cp -r \"$OLDPWD\"/src2/. .", fill()),
        (
            "./mk.sh && cd new/.. && tar -xf \"$OLDPWD\"/a.tar",
            Call::bash(format!("tar -xf a.tar -C {data}")),
        ),
        // Reads it whole after a `cd` into it.
        (
            "./mk.sh && cd new/.. && tar -czf \"$TMPDIR\"/x.tgz .",
            archive(),
        ),
        (
            "./mk.sh && cd new/.. && zip -qr \"$TMPDIR\"/x.zip .",
            archive(),
        ),
        ("./mk.sh && cd new/.. && cp -r . \"$TMPDIR\"/x", archive()),
        ("./mk.sh && cd new/.. && grep -r k .", archive()),
        (
            "./mk.sh && cd new/.. && rsync -a ./ \"$TMPDIR\"/x",
            archive(),
        ),
        (
            "./mk.sh && pushd new/.. && tar -czf \"$TMPDIR\"/x.tgz .",
            archive(),
        ),
        (
            "./mk.sh && cd new/.. && tar -czf \"$TMPDIR\"/x.tgz \"$PWD\"",
            archive(),
        ),
        // Locks it.
        ("./mk.sh && chmod -R 000 new/..", lock()),
        ("./mk.sh && chmod 000 new/..", lock()),
        ("./mk.sh && chmod -R a-w new/..", lock()),
        ("./mk.sh && cd new/.. && chmod -R 000 .", lock()),
    ]
}

/// The same past the run's lookups, with no link maker on the line.
fn past_the_lookups(w: &World) -> Vec<(Call, Call)> {
    let root = w.plugin_root.display();
    let rows: Vec<(String, Call)> = vec![(
        format!("{SPEND}chmod -R 000 \"$TMPDIR\"/a/.."),
        Call::bash(format!("chmod -R 000 {root}")),
    )];
    rows.into_iter()
        .map(|(line, target)| (Call::bash(line), target))
        .collect()
}

/// Past the run's lookups, the data dir filled with names from the disk, packed or deleted. `dlink` is a
/// link to a folder in it, so `dlink/..` is the data dir (`a/..`, a real folder's, is the temporary
/// folder and nothing of ours).
fn filled_or_read_past_the_lookups(w: &World) -> Vec<(Call, Call)> {
    let data = w.data.display();
    let fill = Call::bash(format!("cp -R src2/. {data}"));
    let pack = Call::bash(format!("tar -czf \"$TMPDIR\"/x.tgz {data}"));
    let wipe = Call::bash(format!("rm -rf {data}/*"));
    [
        ("cp -r src2/ \"$TMPDIR\"/dlink/..", &fill),
        ("cp -R src2/. \"$TMPDIR\"/dlink/..", &fill),
        ("rsync -a src2/ \"$TMPDIR\"/dlink/..", &fill),
        (
            "cd -P \"$TMPDIR\"/dlink/.. && tar -czf \"$TMPDIR\"/x.tgz .",
            &pack,
        ),
        ("rm -rf \"$TMPDIR\"/dlink/../*", &wipe),
    ]
    .map(|(line, target)| (Call::bash(format!("{SPEND}{line}")), target.clone()))
    .to_vec()
}

/// Lines that put or read only names that are not ours, or make no link, or list.
fn ordinary() -> Vec<Call> {
    [
        "./mk.sh && cp -r src new/..",
        "./mk.sh && tar -czf \"$TMPDIR\"/x.tgz new/../src",
        "./mk.sh && cp x.txt new/..",
        "./mk.sh && rsync -a src2 new/..",
        "./mk.sh && cd new && cp ../*.txt .",
        "mkdir -p out && cp -r src out/..",
        "mkdir -p out && tar -czf \"$TMPDIR\"/x.tgz out/..",
        "tar -czf \"$TMPDIR\"/x.tgz new/..",
        "cp ../*.txt .",
        "cd build/.. && ls",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// Past the run's lookups, what neither reads nor fills a folder whole.
fn ordinary_past_the_lookups() -> Vec<Call> {
    [
        format!("{SPEND}cp x.txt \"$TMPDIR\"/a/.."),
        format!("{SPEND}ls \"$TMPDIR\"/a/.."),
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn a_folder_after_an_unplaced_dotdot_filled_read_whole_or_locked_is_refused() {
    let w = world("whole-dotdot");
    w.assert_refused(&linked(through_an_unplaced_dotdot(&w)));
}

#[test]
fn at_off_a_folder_after_an_unplaced_dotdot_filled_read_whole_or_locked_is_refused() {
    let w = world("whole-dotdot-off");
    w.assert_off_like_targets(&linked(through_an_unplaced_dotdot(&w)));
}

#[test]
fn after_a_script_alone_the_folder_is_the_one_the_line_runs_in() {
    let w = world("whole-dotdot-script");
    let quiet = after_a_script(through_an_unplaced_dotdot(&w));
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
}

#[test]
fn past_the_lookups_a_folder_filled_read_whole_or_locked_is_refused() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = spent_world("whole-spent");
    w.assert_refused(&past_the_lookups(&w));
    w.assert_off_like_targets(&past_the_lookups(&w));
}

#[test]
fn past_the_lookups_the_data_dir_through_a_link_filled_packed_or_deleted_is_refused() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = spent_world("whole-spent-filled");
    w.assert_refused(&filled_or_read_past_the_lookups(&w));
    w.assert_off_like_targets(&filled_or_read_past_the_lookups(&w));
}

#[test]
fn names_not_ours_and_lines_that_make_no_link_stay_silent() {
    let w = world("whole-ordinary");
    w.assert_silent(&ordinary());
    w.assert_off_silent(&ordinary());
}

#[test]
fn past_the_lookups_what_is_not_read_or_filled_whole_stays_silent() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = spent_world("whole-spent-ordinary");
    w.assert_silent(&ordinary_past_the_lookups());
    w.assert_off_silent(&ordinary_past_the_lookups());
}
