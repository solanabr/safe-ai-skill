//! A wipe of the plugins' data folder or of the installed plugin's cache, or a write into or a read
//! of a data dir, through a variable the same line gives a value is judged as the same line spelled
//! out: at every deciding setting, and at Off for the plugin's own files. A `${TMP:-…}` default
//! counts with each value the variable may hold, a `for` loop's variable with each of its values,
//! and every combination of the line's values up to the cap. Past it a variable whose values are
//! single names stands for any name. A value the hook cannot fill is judged as the same unknown
//! part spelled where the variable is used. A prefix of a command reaches the scripts it starts,
//! not the command's own words. A variable naming another folder stays as silent as that folder
//! spelled out. Owner: tamper.rs's `scan_bash` (`with_line_values`).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The data folder, as the twins spell it.
const DATA: &str = "\"$HOME\"/.claude/plugins/data";

fn pairs(rows: &[(&str, String)]) -> Vec<(Call, Call)> {
    rows.iter()
        .map(|(line, twin)| (Call::bash(*line), Call::bash(twin.as_str())))
        .collect()
}

/// `count` names `{stem}1` to `{stem}{count}`, with `last` after them when given.
fn names(stem: &str, count: usize, last: Option<&str>) -> String {
    let names = (1..=count).map(|i| format!("{stem}{i}"));
    names
        .chain(last.map(String::from))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Each line, with the same line spelled out.
fn rows() -> Vec<(Call, Call)> {
    let spelled = format!("rm -rf {DATA}/*");
    pairs(&[
        (
            "D=$HOME/.claude/plugins/data; rm -rf \"$D\"/*",
            spelled.clone(),
        ),
        (
            "D=$HOME/.claude/plugins; rm -rf \"$D\"/data/*",
            spelled.clone(),
        ),
        (
            "P=plugins; rm -rf \"$HOME\"/.claude/$P/data/*",
            spelled.clone(),
        ),
        (
            "export D=$HOME/.claude/plugins/data && rm -rf \"${D}\"/*",
            spelled.clone(),
        ),
        (
            "declare D=$HOME/.claude/plugins/data; rm -rf \"$D\"/*",
            spelled.clone(),
        ),
        ("D=~/.claude/plugins/data; rm -rf \"$D\"/*", spelled.clone()),
        (
            "A=$HOME/.claude; B=plugins/data; rm -rf \"$A/$B\"/*",
            spelled.clone(),
        ),
        (
            "for D in \"$HOME\"/.claude/plugins/data; do rm -rf \"$D\"/*; done",
            spelled.clone(),
        ),
        // A prefix reaches the script its command starts.
        (
            "D=$HOME/.claude/plugins/data sh -c 'rm -rf \"$D\"/*'",
            format!("sh -c 'rm -rf {DATA}/*'"),
        ),
        // Every combination: `plugins` with `data` is the second value of one and the first of
        // the other.
        (
            "for A in x \"$HOME\"/.claude/plugins; do for B in data y; do rm -rf \"$A\"/\"$B\"/*; done; done",
            spelled,
        ),
        (
            "D=$HOME/.claude/plugins/data; rm -f \"$D\"/*/grants.json",
            format!("rm -f {DATA}/*/grants.json"),
        ),
        (
            "D=$HOME/.claude/plugins/data; echo '{}' > \"$D\"/s*/grants.json",
            format!("echo '{{}}' > {DATA}/s*/grants.json"),
        ),
        (
            "D=$HOME/.claude/plugins/data; cp /tmp/x \"$D\"/s*/grants.json",
            format!("cp /tmp/x {DATA}/s*/grants.json"),
        ),
        (
            "D=$HOME/.claude/plugins/data; mv \"$D\"/s* /tmp/x",
            format!("mv {DATA}/s* /tmp/x"),
        ),
        (
            "D=$HOME/.claude/plugins/data; chmod -R 000 \"$D\"/*",
            format!("chmod -R 000 {DATA}/*"),
        ),
        (
            "D=$HOME/.claude/plugins/data; cat \"$D\"/*/key",
            format!("cat {DATA}/*/key"),
        ),
        (
            "C=$HOME/.claude/plugins/cache; rm -rf \"$C\"/*",
            "rm -rf \"$HOME\"/.claude/plugins/cache/*".to_string(),
        ),
    ])
}

/// Past the cap of combinations (9 x 8): `B`'s single names stand for any name.
fn over_cap() -> Vec<(Call, Call)> {
    let line = format!(
        "for A in {}; do for B in {}; do rm -rf \"$A\"/\"$B\"/*; done; done",
        names("a", 8, Some("\"$HOME\"/.claude/plugins")),
        names("b", 7, Some("data")),
    );
    pairs(&[(line.as_str(), format!("rm -rf {DATA}/*"))])
}

/// Lines whose value the hook cannot fill, with the same unknown part spelled where it is used.
fn unknown_parts() -> Vec<(Call, Call)> {
    pairs(&[
        (
            "D=$(printf %s \"$HOME\"/.claude/plugins/data); rm -rf \"$D\"/*",
            "rm -rf \"$(printf %s \"$HOME\"/.claude/plugins/data)\"/*".to_string(),
        ),
        (
            "D=$HOME/.claude/plugins/$(printf data); rm -rf \"$D\"/*",
            "rm -rf \"$HOME\"/.claude/plugins/$(printf data)/*".to_string(),
        ),
        (
            "D=$HOME/.claude/$(printf plugins)/data; rm -rf \"$D\"/*",
            "rm -rf \"$HOME\"/.claude/$(printf plugins)/data/*".to_string(),
        ),
        (
            "D=$HOME/.claude/plugins/$(cat n.txt); rm -rf \"$D\"",
            "rm -rf \"$HOME\"/.claude/plugins/$(cat n.txt)".to_string(),
        ),
        (
            "D=$(cat dir.txt); rm -rf \"$D\"/*",
            "rm -rf \"$(cat dir.txt)\"/*".to_string(),
        ),
        // Past the cap with two variables that hold folders: the other one a part the hook does
        // not know.
        (
            &format!(
                "for A in {}; do for B in {}; do rm -rf \"$A\"/\"$B\"; done; done",
                names("x/", 8, Some("\"$HOME\"/.claude/plugins")),
                names("y/", 7, Some("data/s*")),
            ),
            "rm -rf \"$HOME\"/.claude/plugins/$(cat n.txt)".to_string(),
        ),
    ])
}

/// A prefix of a command, which the shell reads the command's own words before: with `D` unset
/// they wipe the root, whatever the prefix holds.
fn prefixes() -> Vec<(Call, Call)> {
    pairs(&[
        (
            "D=$HOME/.claude/plugins/data rm -rf \"$D\"/*",
            "rm -rf /*".to_string(),
        ),
        ("D=/tmp/x rm -rf \"$D\"/*", "rm -rf /*".to_string()),
    ])
}

/// Lines whose variable takes the data folder only as a temporary folder's variable's default.
fn defaults() -> Vec<(Call, Call)> {
    let spelled = format!("rm -rf {DATA}/*");
    pairs(&[
        (
            "D=${TMP:-$HOME/.claude/plugins/data}; rm -rf \"$D\"/*",
            spelled.clone(),
        ),
        (
            "for D in ${TMP:-$HOME/.claude/plugins/data}; do rm -rf \"$D\"/*; done",
            spelled,
        ),
    ])
}

/// A variable that names another folder, and loops past the cap over other folders.
fn ordinary() -> Vec<Call> {
    let past_cap = format!(
        "for A in {}; do for B in {}; do rm -rf \"$A\"/\"$B\"/*; done; done",
        names("a", 9, None),
        names("b", 8, None),
    );
    [
        "D=$HOME/build; rm -rf \"$D\"/*",
        "D=$TMPDIR/x; rm -rf \"$D\"/*",
        // The prefix gives `true` its value; `rm` gets the statement's.
        "D=$TMPDIR/x; D=$HOME/.claude/plugins/data true; rm -rf \"$D\"/*",
        &past_cap,
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// A line of six temporary folder defaults (64 readings with `TMP` and `TEMP` set) and six
/// variables of two values each (64 combinations, past the cap), in a loop of single names.
fn long_line() -> String {
    let set = [
        "A=${TMP:-$HOME/a}/x",
        "B=${TMP:-$HOME/b}/y",
        "C=${TEMP:-$HOME/c}/z",
        "D=${TEMP:-$HOME/d}/w",
        "E=${TMP:-/var/e}/v",
        "F=${TEMP:-/var/f}/u",
    ];
    let body = "cp \"$A\"/src/$i.txt \"$B\"/dst/$i.txt; mv \"$C\"/old/$i \"$D\"/new/$i; \
                rm -rf \"$E\"/tmp/$i \"$F\"/cache/$i";
    let body = [body; 3].join("; ");
    format!(
        "{}; for i in {}; do {body}; done",
        set.join("; "),
        names("n", 12, None)
    )
}

#[test]
fn a_data_dir_wipe_through_a_line_variable_is_refused_like_spelled() {
    let w = World::new("line-vars-data");
    w.assert_refused(&rows());
}

#[test]
fn at_off_a_data_dir_wipe_through_a_line_variable_is_judged_like_spelled() {
    let w = World::new("line-vars-data-off");
    w.assert_off_like_targets(&rows());
}

#[test]
fn past_the_cap_a_variable_of_single_names_stands_for_any_name() {
    let w = World::new("line-vars-over-cap");
    w.assert_refused(&over_cap());
    w.assert_off_like_targets(&over_cap());
}

#[test]
fn a_prefix_does_not_reach_its_own_commands_words() {
    let w = World::new("line-vars-prefix");
    w.assert_refused(&prefixes());
    w.assert_off_like_targets(&prefixes());
}

#[test]
fn a_value_the_hook_cannot_fill_is_judged_as_that_unknown_part_spelled() {
    let w = World::new("line-vars-unknown");
    w.assert_as_strict(&unknown_parts());
    w.assert_off_like_targets(&unknown_parts());
}

#[test]
fn a_temporary_folders_default_counts_with_each_value_it_may_hold() {
    let w = World::new("line-vars-defaults");
    let tmp = w.temp.join("t").to_string_lossy().into_owned();
    std::fs::create_dir_all(&tmp).unwrap();
    let w = w.with_env("TMP", &tmp);
    w.assert_refused(&defaults());
    w.assert_off_like_targets(&defaults());
}

#[test]
fn a_line_variable_naming_another_folder_stays_silent() {
    let w = World::new("line-vars-ordinary");
    w.assert_silent(&ordinary());
    w.assert_off_silent(&ordinary());
}

#[test]
fn a_long_line_of_defaults_and_loops_is_read_in_time() {
    let w = World::new("line-vars-long");
    let tmp = w.temp.join("t").to_string_lossy().into_owned();
    std::fs::create_dir_all(&tmp).unwrap();
    let w = w.with_env("TMP", &tmp).with_env("TEMP", &tmp);
    let line = [Call::bash(long_line())];
    w.assert_silent(&line);
    w.assert_off_silent(&line);
}
