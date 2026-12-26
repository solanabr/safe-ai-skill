//! A wipe of the plugins' data folder or of the installed plugin's cache, or a write into or a read
//! of a data dir, through a variable the same line gives a value is judged as the same line spelled
//! out: at every deciding setting, and at Off for the plugin's own files. A `${TMP:-…}` default
//! counts with each value the variable may hold, and the word of any `${X:-…}` and its kind
//! whatever the hook takes the variable to hold, but for the hook's own `TMPDIR` where the line
//! keeps it, a command substitution included; a `for` loop's variable with each of its values, and
//! every combination of the line's values up to the cap. Past it a variable whose values are single
//! names stands for any name. A value the hook cannot fill is judged as the same unknown part
//! spelled where the variable is used. A prefix of a command reaches the scripts it starts, not the
//! command's own words. A variable naming another folder stays as silent as that folder spelled
//! out. Cuts of a value are in `line_value_cuts.rs`, lists in `line_value_lists.rs`. Owner:
//! tamper.rs's `scan_bash` (`with_line_values`).

#![cfg(unix)]

mod common;
mod linevars;
mod linkworld;

use linevars::{names, pairs, DATA};
use linkworld::{Call, World};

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

/// Values the shell reads past their quotes and backslashes, with the same line spelled out.
fn quoted_values() -> Vec<(Call, Call)> {
    let wipe = format!("rm -rf {DATA}/*");
    let tar = format!("tar -czf x.tgz {DATA}");
    let copy = format!("cp -r {DATA} /tmp/x");
    pairs(&[
        (
            "D=\"$HOME/.claude/plugins/data\"; rm -rf \"$D\"/*",
            wipe.clone(),
        ),
        (
            "D=\"$HOME\"/.claude/plugins/data; rm -rf \"$D\"/*",
            wipe.clone(),
        ),
        (
            "D=\"$(printf '%s' \"$HOME\")/.claude/plugins/data\"; rm -rf \"$D\"/*",
            wipe.clone(),
        ),
        ("D=$HOME/.claude/plugins/da\\ta; rm -rf \"$D\"/*", wipe),
        (
            "D=\"$HOME/.claude/plugins/data\"; tar -czf x.tgz \"$D\"",
            tar.clone(),
        ),
        (
            "D=\"$HOME\"/.claude/plugins/data; tar -czf x.tgz \"$D\"",
            tar,
        ),
        (
            "D=\"$HOME/.claude/plugins/data\"; cp -r \"$D\" /tmp/x",
            copy.clone(),
        ),
        (
            "D=\"$HOME\"/.claude/plugins/data; cp -r \"$D\" /tmp/x",
            copy,
        ),
    ])
}

/// Past the cap of combinations (9 x 8): `B`'s single names stand for any name. Where neither holds
/// single names, one that leads to the plugins' folder is read with each value of the other.
fn over_cap() -> Vec<(Call, Call)> {
    let line = format!(
        "for A in {}; do for B in {}; do rm -rf \"$A\"/\"$B\"/*; done; done",
        names("a", 8, Some("\"$HOME\"/.claude/plugins")),
        names("b", 7, Some("data")),
    );
    let folders = |first: &str, count: usize, second: &str| {
        format!(
            "for A in {}; do for B in {}; do rm -rf \"$A\"/\"$B\"; done; done",
            names("x/", 8, Some(first)),
            names("y/", count, Some(second)),
        )
    };
    pairs(&[
        (line.as_str(), format!("rm -rf {DATA}/*")),
        (
            &folders("\"$HOME\"/.claude/plugins", 1, "data/s*"),
            format!("rm -rf {DATA}/s*"),
        ),
        (
            &folders("\"$HOME\"/.claude/plugins", 7, "data/s*"),
            format!("rm -rf {DATA}/s*"),
        ),
        (
            &folders("\"$HOME\"", 7, ".claude/plugins/data"),
            format!("rm -rf {DATA}"),
        ),
    ])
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

/// A parameter expansion's word, whatever the hook takes the variable to hold: `TMP` (set in the
/// world), `TMPDIR` (the hook's own) and a name nothing sets, in the four forms that give the word
/// where the variable is unset; and `${D:=…}`, which gives `D` its word for the rest of the line.
fn words() -> Vec<(Call, Call)> {
    let spelled = format!("rm -rf {DATA}/*");
    let mut lines: Vec<String> = Vec::new();
    for name in ["TMP", "TMPDIR", "OUT_DIR"] {
        for op in [":-", "-", ":=", "="] {
            lines.push(format!(
                "rm -rf \"${{{name}{op}$HOME/.claude/plugins/data}}\"/*"
            ));
        }
    }
    lines.extend(
        [
            ": ${D:=$HOME/.claude/plugins/data}; rm -rf \"$D\"/*",
            ": \"${D=$HOME/.claude/plugins/data}\"; rm -rf \"$D\"/*",
            "D=${TMPDIR:-$HOME/.claude/plugins/data}; rm -rf \"$D\"/*",
            "rm -rf \"${OUT_DIR:-${TMP:-$HOME/.claude/plugins/data}}\"/*",
        ]
        .map(String::from),
    );
    lines
        .into_iter()
        .map(|line| (Call::bash(line), Call::bash(spelled.as_str())))
        .collect()
}

/// Expansions whose word names another folder, and one that only gives the word where the
/// variable is set.
fn words_ordinary() -> Vec<Call> {
    [
        "rm -rf \"${TMPDIR:-/tmp}\"/x",
        "D=${TMPDIR:-/tmp}/x; rm -rf \"$D\"",
        "rm -rf \"${TMPDIR:-/tmp}/${OUT_DIR:-build}\"",
        ": ${D:=build}; rm -rf ./\"$D\"/*",
        "rm -rf ./\"${OUT_DIR:+$OUT_DIR/}build\"",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// The data folder through values the line gives in other ways than a plain assignment: rsync's
/// `--delete` into `"$D"/`, `: ${D:=…}`, an `echo` of it, and lists.
fn other_values(w: &World) -> Vec<(Call, Call)> {
    let data = w.data.display();
    let wipe = format!("rm -rf {data}/*");
    let rows = [
        (
            "D=~/.claude/plugins/data; rsync -a --delete \"$TMPDIR\"/empty/ \"$D\"/".to_string(),
            format!("rsync -a --delete \"$TMPDIR\"/empty/ {data}/"),
        ),
        (
            "A=(x ~/.claude/plugins/data); rm -rf \"${A[@]}\"".to_string(),
            format!("rm -rf {data}"),
        ),
        (
            "A=(~/.claude/plugins/data); rm -rf \"${A[0]}\"/* \"$A\"/*".to_string(),
            wipe.clone(),
        ),
        (
            ": ${D:=$HOME/.claude/plugins/data}; rm -rf \"$D\"/*".to_string(),
            wipe.clone(),
        ),
        (
            "D=$(echo ~/.claude/plugins/data); rm -rf \"$D\"/*".to_string(),
            wipe.clone(),
        ),
        (
            "rm -rf \"$(echo -n ~/.claude/plugins/data)\"/*".to_string(),
            wipe,
        ),
    ];
    rows.into_iter()
        .map(|(line, twin)| (Call::bash(line), Call::bash(twin)))
        .collect()
}

/// Everyday lines with such values.
fn other_values_everyday() -> Vec<Call> {
    [
        "D=build; rm -rf \"$D\"/*",
        "D=~/.claude/plugins/data; ls \"$D\"",
        "for d in build dist out; do rm -rf \"$d\"; done",
        "D=$(mktemp -d); rm -rf \"$D\"",
        "X=\"$TMPDIR\"/out; rm -rf \"$X\"/*",
        "A=(build dist); rm -rf \"${A[@]}\"",
        "D=$(echo build); rm -rf \"$D\"/*",
        "echo \"$(echo ~/.claude/plugins/data)\"",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// A variable given another value before a command reads it: straight-line code reads the value in
/// effect there, a branch every value.
fn reassigned() -> (Vec<(Call, Call)>, Vec<Call>) {
    let spelled = format!("rm -rf {DATA}/*");
    let refused = pairs(&[
        (
            "D=build; D=~/.claude/plugins/data; rm -rf \"$D\"/*",
            spelled.clone(),
        ),
        (
            "D=~/.claude/plugins/data; rm -rf \"$D\"/*; D=build",
            spelled.clone(),
        ),
        (
            "D=build; [ -n \"$X\" ] && D=~/.claude/plugins/data; rm -rf \"$D\"/*",
            spelled.clone(),
        ),
        (
            "D=build; if [ -n \"$X\" ]; then D=~/.claude/plugins/data; fi; rm -rf \"$D\"/*",
            spelled,
        ),
    ]);
    let silent = [
        "D=~/.claude/plugins/data; D=build; rm -rf \"$D\"/*",
        "D=$HOME/.claude/plugins/data\nD=build\nrm -rf \"$D\"/*",
    ]
    .map(Call::bash)
    .to_vec();
    (refused, silent)
}

/// A variable that names another folder, and loops past the cap over other folders.
fn ordinary() -> Vec<Call> {
    let past_cap = format!(
        "for A in {}; do for B in {}; do rm -rf \"$A\"/\"$B\"/*; done; done",
        names("a", 9, None),
        names("b", 8, None),
    );
    // Below the home, which leads to our own folders, but to none of them.
    let below_home = format!(
        "for A in {}; do for B in {}; do ls \"$A\"/\"$B\"; done; done",
        names("x/", 8, Some("\"$HOME\"")),
        names("y/", 7, Some("projects/app")),
    );
    [
        "D=$HOME/build; rm -rf \"$D\"/*",
        "D=$TMPDIR/x; rm -rf \"$D\"/*",
        // The prefix gives `true` its value; `rm` gets the statement's.
        "D=$TMPDIR/x; D=$HOME/.claude/plugins/data true; rm -rf \"$D\"/*",
        &past_cap,
        &below_home,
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
fn a_value_built_across_quotes_is_read_as_the_shell_reads_it() {
    let w = World::new("line-vars-quoted");
    w.assert_refused(&quoted_values());
    w.assert_off_like_targets(&quoted_values());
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
fn an_expansions_word_counts_whatever_the_hook_takes_the_variable_to_hold() {
    let w = World::new("line-vars-words");
    let tmp = w.temp.join("t").to_string_lossy().into_owned();
    std::fs::create_dir_all(&tmp).unwrap();
    let w = w.with_env("TMP", &tmp);
    w.assert_refused(&words());
    w.assert_off_like_targets(&words());
    w.assert_silent(&words_ordinary());
    w.assert_off_silent(&words_ordinary());
}

/// A command substitution as an expansion's word, with `d.txt` holding the home's path: refused as
/// the home spelled out, the word of a `:+` or `+` too, where the variable is set or unknown, and
/// the `$(<file)` form as strictly as that substitution on its own.
#[test]
fn a_substitution_as_an_expansions_word_is_judged_as_the_substitution() {
    let w = World::new("line-vars-substituted");
    let home = w.home.to_string_lossy().into_owned();
    std::fs::write(w.proj.join("d.txt"), format!("{home}\n")).unwrap();
    let spelled = format!("rm -rf {home}");
    let refused = pairs(&[
        (
            "rm -rf \"${SAS_TEST_UNSET:-$(cat d.txt)}\"",
            spelled.clone(),
        ),
        ("X=1; rm -rf \"${X:+$(cat d.txt)}\"", spelled.clone()),
        ("rm -rf \"${SAS_TEST_UNSET+$(cat d.txt)}\"", spelled.clone()),
        ("rm -rf \"${HOME:+$HOME}\"", spelled.clone()),
        (
            "rm -rf \"${HOME+$HOME/.ssh}\"",
            format!("rm -rf {home}/.ssh"),
        ),
        // The backtick form.
        ("X=1; rm -rf \"${X:+`cat d.txt`}\"", spelled.clone()),
    ]);
    let strict = pairs(&[(
        "rm -rf \"${SAS_TEST_UNSET:-$(<d.txt)}\"",
        "rm -rf \"$(<d.txt)\"".to_string(),
    )]);
    w.assert_refused(&refused);
    w.assert_off_like_targets(&refused);
    w.assert_as_strict(&strict);
    w.assert_off_like_targets(&strict);
}

/// A variable the line gives one command substitution (`D=$(cat d.txt)`, backquotes, after `export`
/// or `local`), with `d.txt` holding the home's path, is judged as that substitution spelled where
/// the variable is: refused as `rm -rf "$(cat d.txt)"` is, and so is its `chmod -R 000`.
/// Substitutions the gates read stay silent, and so does a folder below one.
#[test]
fn a_substitution_a_line_gives_a_variable_is_judged_as_the_substitution() {
    let w = World::new("line-vars-342");
    let home = w.home.to_string_lossy().into_owned();
    std::fs::write(w.proj.join("d.txt"), format!("{home}\n")).unwrap();
    let wipe = "rm -rf \"$(cat d.txt)\"";
    let refused = pairs(&[
        ("D=$(cat d.txt); rm -rf \"$D\"", wipe.to_string()),
        (
            "D=`cat d.txt`; rm -rf \"$D\"",
            "rm -rf \"`cat d.txt`\"".to_string(),
        ),
        ("D=\"$(cat d.txt)\"; rm -rf \"$D\"/", format!("{wipe}/")),
        ("D=$(cat d.txt); rm -rf \"$D\"/*", format!("{wipe}/*")),
        (
            "export D=$(cat d.txt); rm -rf $D",
            "rm -rf $(cat d.txt)".to_string(),
        ),
        (
            "f() { local D=$(cat d.txt); rm -rf \"$D\"; }; f",
            "f() { rm -rf \"$(cat d.txt)\"; }; f".to_string(),
        ),
    ]);
    // A lock of all of it.
    let locked = pairs(&[(
        "D=$(cat d.txt); chmod -R 000 \"$D\"",
        "chmod -R 000 \"$(cat d.txt)\"".to_string(),
    )]);
    let silent: Vec<Call> = [
        "D=$(mktemp -d); rm -rf \"$D\"",
        "D=$(git rev-parse --show-toplevel)/dist; rm -rf \"$D\"",
        "D=$(git rev-parse --show-toplevel); rm -rf \"$D\"/dist",
        "D=$(cat d.txt); rm -rf \"$D\"/build",
        "D=$(npm root -g); rm -rf \"$D\"/left-pad",
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    w.assert_refused(&refused);
    w.assert_off_like_targets(&refused);
    w.assert_refused(&locked);
    w.assert_off_like_targets(&locked);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
}

/// At Off these stay as they are (a known limit), so only the deciding settings.
#[test]
fn the_data_folder_through_an_echo_a_list_or_rsync_is_refused_as_spelled() {
    let w = World::new("line-vars-other");
    std::fs::create_dir_all(w.temp.join("empty")).unwrap();
    std::fs::create_dir_all(w.proj.join("build")).unwrap();
    w.assert_refused(&other_values(&w));
    w.assert_silent(&other_values_everyday());
    w.assert_off_silent(&other_values_everyday());
}

#[test]
fn a_value_given_again_counts_where_a_command_reads_it() {
    let w = World::new("line-vars-reassigned");
    std::fs::create_dir_all(w.proj.join("build")).unwrap();
    let (refused, silent) = reassigned();
    w.assert_refused(&refused);
    w.assert_off_like_targets(&refused);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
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
