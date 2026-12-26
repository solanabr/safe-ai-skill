//! A wipe of the plugins' data folder or of the installed plugin's cache, or a write into or a read
//! of a data dir, through a variable the same line gives a value is judged as the same line spelled
//! out: at every deciding setting, and at Off for the plugin's own files. A `${TMP:-…}` default
//! counts with each value the variable may hold, and the word of any `${X:-…}` and its kind
//! whatever the hook takes the variable to hold, but for the hook's own `TMPDIR` where the line
//! keeps it, a command substitution included; a `for` loop's variable with each of its values, and
//! every combination of the line's values up to the cap. Past it a variable whose values are single
//! names stands for any name. A list's words count as bash and as zsh number them, a word no number
//! tells as any of them, and a trim, a substitution or a slice of a value as they read it, at worst
//! where the hook cannot; a value read in another case counts as the value itself. A value the hook
//! cannot fill is judged as the same unknown part spelled where the variable is used. A prefix of a
//! command reaches the scripts it starts, not the command's own words. A variable naming another
//! folder stays as silent as that folder spelled out. Owner: tamper.rs's `scan_bash`
//! (`with_line_values`).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{rank, shown, Call, World, DEADLINE, DECIDING, UNSET};

/// The data folder, as the twins spell it.
const DATA: &str = "\"$HOME\"/.claude/plugins/data";

/// The rows of a form: the data folder's and the home's, each with its twin, and the everyday lines
/// that stay silent.
type Forms = (Vec<(Call, Call)>, Vec<(Call, Call)>, Vec<Call>);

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

/// An alternate's word with quotes in it, or of a name the line does not set, and a trim of a value
/// the line gives (`${D#x}`, `${D%/x}`, after `D+=` too), refused as the home, its `.ssh` or the
/// data folder spelled out, which the line spells through the home or `$C`. A value given again
/// with `+=` adds to the one before: `x` and the home is a folder of the project.
fn forms_300(home: &str) -> Forms {
    let data = format!("rm -rf {DATA}/*");
    let ssh = format!("rm -rf {home}/.ssh");
    let spelled = format!("rm -rf {home}");
    let folder = format!("rm -rf {DATA}");
    let data_rows = pairs(&[
        (
            "C=.claude; D=\"x$HOME/$C/plugins/data\"; rm -rf \"${D#x}\"",
            folder.clone(),
        ),
        (
            "C=.claude; D=\"$HOME/$C/plugins/data/x\"; rm -rf \"${D%/*}\"",
            folder,
        ),
        (
            "C=.claude; D=\"x$HOME/$C/plugins/data\"; rm -rf \"${D#x}\"/*",
            data.clone(),
        ),
        (
            "C=.claude; D=x; D+=\"$HOME/$C/plugins/data\"; rm -rf \"${D#x}\"/*",
            data.clone(),
        ),
        (
            "C=.claude; D=\"$HOME/$C/plugins/data/x\"; rm -rf \"${D%/x}\"/*",
            data.clone(),
        ),
        (
            "C=.claude; X=1; rm -rf \"${X:+\"$HOME/$C/plugins/data\"}\"/*",
            data,
        ),
    ]);
    let home_rows = pairs(&[
        ("D=\"x$HOME\"; rm -rf \"${D#x}\"", spelled.clone()),
        ("D=x; D+=\"$HOME\"; rm -rf \"${D#x}\"", spelled.clone()),
        ("D=\"$HOME/x\"; rm -rf \"${D%/x}\"", spelled),
        ("D=\"x$HOME/.ssh\"; rm -rf \"${D#x}\"", ssh.clone()),
        ("D=x; D+=\"$HOME/.ssh\"; rm -rf \"${D#x}\"", ssh.clone()),
        ("D=\"$HOME/.ssh/x\"; rm -rf \"${D%/x}\"", ssh.clone()),
        ("rm -rf ${HOME:+\"$HOME\"/.ssh}", ssh.clone()),
        ("D=$HOME; rm -rf \"${D:+\"$D\"/.ssh}\"", ssh.clone()),
        ("X=1; rm -rf \"${X:+\"$HOME\"/.ssh}\"", ssh.clone()),
        ("rm -rf \"${SAS_PROBE_UNSET:+$HOME/.ssh}\"", ssh.clone()),
        ("rm -rf \"${SAS_PROBE_UNSET+$HOME/.ssh}\"", ssh),
    ]);
    let silent = [
        "D=x; D+=\"$HOME\"; rm -rf \"$D\"",
        "D=build/x; rm -rf \"${D%/x}\"",
        "F=src/main.rs; wc -l \"${F%.rs}\".rs",
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    (data_rows, home_rows, silent)
}

/// At Off only the plugin's own files are decided, by the tamper scan, which reads a line's own
/// values for the paths they name, not for a delete of a folder above the data dir (a known limit):
/// the data folder rows are judged at the deciding settings.
#[test]
fn an_alternate_with_quotes_and_a_trim_are_read_as_the_shell_reads_them() {
    let w = World::new("line-vars-300");
    let home = w.home.to_string_lossy().into_owned();
    let (data_rows, home_rows, silent) = forms_300(&home);
    w.assert_refused(&data_rows);
    w.assert_refused(&home_rows);
    w.assert_off_like_targets(&home_rows);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
}

/// A list's words with quotes, one that `+=` adds, a word picked by its number as bash numbers them
/// (from 0) and as zsh does (from 1, `$A` every word), and a substitution of each word's start
/// (`${A[@]/#x/…}`), refused as the home's `.ssh` or the data folder spelled out. zsh reads
/// `${A[0]}` as empty, so `A=(build); rm -rf "${A[0]}"/*` runs `rm -rf /*` in the shell Claude
/// Code's Bash tool runs on a Mac: refused too.
fn forms_300e(home: &str) -> Forms {
    let data = format!("rm -rf {DATA}/*");
    let folder = format!("rm -rf {DATA}");
    let ssh = format!("rm -rf {home}/.ssh");
    let data_rows = pairs(&[
        (
            "C=.claude; A=(x \"$HOME/$C/plugins/data\"); rm -rf \"${A[1]}\"",
            folder.clone(),
        ),
        (
            "C=.claude; A=(\"$HOME/$C/plugins/data\" x); rm -rf \"${A[1]}\"",
            folder.clone(),
        ),
        (
            "C=.claude; A=(\"$HOME/$C/plugins/data\" x); rm -rf \"${A[0]}\"/*",
            data,
        ),
        (
            "C=.claude; A=(x); A+=(\"$HOME/$C/plugins/data\"); rm -rf \"${A[@]}\"",
            folder.clone(),
        ),
        (
            "C=.claude; A=(x y); rm -rf \"${A[@]/#x/$HOME/$C/plugins/data}\"",
            folder,
        ),
    ]);
    let home_rows = pairs(&[
        ("A=(x \"$HOME/.ssh\"); rm -rf \"${A[1]}\"", ssh.clone()),
        ("A=(\"$HOME/.ssh\" x); rm -rf \"${A[1]}\"", ssh.clone()),
        ("A=(\"$HOME/.ssh\" x); rm -rf \"${A[0]}\"", ssh.clone()),
        (
            "A=(x); A+=(\"$HOME/.ssh\"); rm -rf \"${A[@]}\"",
            ssh.clone(),
        ),
        ("A=(x y); rm -rf \"${A[@]/#x/$HOME/.ssh}\"", ssh.clone()),
        ("A=(x \"$HOME/.ssh\"); rm -rf $A", ssh),
        // zsh's empty `${A[0]}`.
        ("A=(build); rm -rf \"${A[0]}\"/*", "rm -rf /*".to_string()),
    ]);
    let silent = [
        "A=(build dist); rm -rf \"${A[1]}\"",
        "A=(build dist); rm -rf $A",
        "A=(build); A+=(dist); rm -rf \"${A[@]}\"",
        "A=(a.log b.log); rm -f \"${A[@]/%.log/.tmp}\"",
        "A=(x y); echo \"${A[@]/#x/$HOME/.ssh}\"",
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    (data_rows, home_rows, silent)
}

/// As for the other forms, the data folder rows are judged at the deciding settings.
#[test]
fn a_lists_words_are_read_as_bash_and_zsh_number_them() {
    let w = World::new("line-vars-300e");
    std::fs::create_dir_all(w.proj.join("build")).unwrap();
    std::fs::create_dir_all(w.proj.join("dist")).unwrap();
    let home = w.home.to_string_lossy().into_owned();
    let (data_rows, home_rows, silent) = forms_300e(&home);
    w.assert_refused(&data_rows);
    w.assert_refused(&home_rows);
    w.assert_off_like_targets(&home_rows);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
}

/// A trim whose pattern starts with `~` or `~/` (the home, as the shell reads it, in double quotes
/// too), holds quoted, backslashed or bracketed text, or a `$P` the line gives (a pattern in bash,
/// its text in zsh); a substitution (`${D/#x/}`, `${D/%x/}`, `${D/x}`, `${D//x}`) and a slice
/// (`${D:N}`, `${D:N:M}`); and one the hook cannot read on a value it knows, read at worst (a cut
/// at each character the hook knows): refused as the home, its `.ssh`, the data folder or the
/// project's parent spelled out. A quoted `~` the value starts with is that character, not the
/// home.
fn forms_334(home: &str) -> Forms {
    let wipe = format!("rm -rf {DATA}/*");
    let spelled = format!("rm -rf {home}");
    let ssh = format!("rm -rf {home}/.ssh");
    let up = "rm -rf ..".to_string();
    let size = home.chars().count();
    let c = "C=.claude;";
    let data_rows: Vec<(String, String)> = vec![
        (
            format!("{c} D=\"{home}{home}/$C/plugins/data\"; rm -rf \"${{D#~}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"{home}/{home}/$C/plugins/data\"; rm -rf \"${{D#~/}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"Z{home}/$C/plugins/data\"; rm -rf \"${{D#[Z]}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"Z{home}/$C/plugins/data\"; rm -rf \"${{D#\"Z\"}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"Z{home}/$C/plugins/data\"; rm -rf \"${{D#\\Z}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"Zy{home}/$C/plugins/data\"; P='Z?'; rm -rf \"${{D#$P}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"$HOME/$C/plugins/data.bak\"; rm -rf \"${{D%.*}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"Z{home}/$C/plugins/data\"; rm -rf \"${{D/#Z/}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"{home}/$C/plugins/dataZ\"; rm -rf \"${{D/%Z/}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"Z{home}/$C/plugins/data\"; rm -rf \"${{D/Z}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"Z{home}/$C/plugins/data\"; rm -rf \"${{D//Z}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"Z{home}/$C/plugins/data\"; rm -rf \"${{D:1}}\"/*"),
            wipe.clone(),
        ),
        (
            format!(
                "{c} D=\"Z{home}/$C/plugins/dataZ\"; rm -rf \"${{D:1:{}}}\"/*",
                size + "/.claude/plugins/data".len()
            ),
            wipe,
        ),
    ];
    let home_rows: Vec<(String, String)> = vec![
        // The home in the pattern.
        (
            format!("D=\"{home}{home}\"; rm -rf \"${{D#~}}\""),
            spelled.clone(),
        ),
        (
            "D=\"$HOME$HOME\"; rm -rf \"${D#~}\"".into(),
            spelled.clone(),
        ),
        (
            format!("D=\"{home}/{home}\"; rm -rf \"${{D#~/}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"{home}{home}\"; rm -rf ${{D#~}}"),
            spelled.clone(),
        ),
        // Quoted, backslashed and bracketed text, and the line's own `$P`.
        (
            format!("D=\"Z{home}\"; rm -rf \"${{D#[Z]}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Z{home}\"; rm -rf \"${{D#\"Z\"}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Z{home}\"; rm -rf \"${{D#'Z'}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Z{home}\"; rm -rf \"${{D#\\Z}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Zy{home}\"; P='Z?'; rm -rf \"${{D#$P}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Z*{home}\"; P='Z*'; rm -rf \"${{D#$P}}\""),
            spelled.clone(),
        ),
        (
            "D=\"$HOME/.ssh.bak\"; rm -rf \"${D%%.*}\"".into(),
            spelled.clone(),
        ),
        // Substitutions and slices.
        (
            format!("D=\"Z{home}\"; rm -rf \"${{D/#Z/}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Z{home}\"; rm -rf \"${{D/Z}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Z{home}\"; rm -rf \"${{D/Z/}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Z{home}\"; rm -rf \"${{D//Z}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Z{home}\"; rm -rf \"${{D:1}}\""),
            spelled.clone(),
        ),
        ("D=\"Z$HOME\"; rm -rf \"${D:1}\"".into(), spelled.clone()),
        (
            format!("D=\"Z{home}Z\"; rm -rf \"${{D:1:{size}}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Z{home}Z\"; rm -rf \"${{D:1:-1}}\""),
            spelled.clone(),
        ),
        (format!("D=\"{home}/.sshZ\"; rm -rf \"${{D/%Z/}}\""), ssh),
        // At worst: a pattern or a number the hook cannot read, on a value short enough to read
        // each cut of; `..` holds the project.
        (format!("D=\"Z..\"; rm -rf \"${{D#{UNSET}}}\""), up.clone()),
        (format!("D=\"..Z\"; rm -rf \"${{D%{UNSET}}}\""), up.clone()),
        (format!("D=\"Z..\"; rm -rf \"${{D/{UNSET}}}\""), up.clone()),
        (format!("D=\"Z..\"; rm -rf \"${{D:{UNSET}}}\""), up.clone()),
        ("D=\"Z..\"; rm -rf \"${D#@(Z)}\"".into(), up),
    ];
    let pairs_of = |rows: &[(String, String)]| -> Vec<(Call, Call)> {
        rows.iter()
            .map(|(line, twin)| (Call::bash(line.as_str()), Call::bash(twin.as_str())))
            .collect()
    };
    let silent = [
        format!("D=\"~{home}\"; rm -rf \"${{D#~}}\""),
        "F=src/main.rs; cp \"$F\" \"${F%.rs}.bak\"".into(),
        format!("F=src/main.rs; cp \"$F\" \"${{F%{UNSET}}}.bak\""),
        "rm -rf \"${PWD##*/}-build\"".into(),
        "P=$PWD; rm -rf \"${P##*/}-build\"".into(),
        "f=src/main.rs; rm -rf \"${f%/*}/gen\"".into(),
        "D=_build; rm -rf \"${D:1}\"".into(),
        "N=out/v1; rm -rf \"${N/v1/v2}\" \"${N/#out/dist}\"".into(),
        "V=v1.2.3; echo \"${V#v}\" \"${V%%.*}\" \"${V:1}\" \"${V//./-}\"".into(),
        "f=a.tar.gz; mkdir -p \"${f%%.*}\"; tar -xzf \"$f\" -C \"${f%%.*}\"".into(),
        "B=$(git rev-parse --abbrev-ref HEAD); rm -rf \"out/${B//\\//-}\"".into(),
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    (pairs_of(&data_rows), pairs_of(&home_rows), silent)
}

/// Gives the home and its folders a date a month back.
fn age_home(w: &World) {
    let aged = std::process::Command::new("touch")
        .args(["-t", "202611200000"])
        .arg(&w.home)
        .arg(w.home.join(".ssh"))
        .arg(w.home.join("Documents"))
        .arg(w.home.join("sub"))
        .status()
        .unwrap();
    assert!(aged.success());
}

/// The home's folders are aged a month, so the delete guard's allowance for a folder made within a
/// day hides no verdict. As for the other forms, the data folder rows are judged at the deciding
/// settings (a known limit at Off).
#[test]
fn a_trim_a_substitution_and_a_slice_are_read_as_the_shell_reads_them() {
    let w = World::new("line-vars-334");
    let home = w.home.to_string_lossy().into_owned();
    assert!(
        !home.contains(['Z', '.', '*', '?', '[']),
        "home path {home}"
    );
    std::fs::create_dir_all(w.proj.join("src/gen")).unwrap();
    age_home(&w);
    let (data_rows, home_rows, silent) = forms_334(&home);
    w.assert_refused(&data_rows);
    w.assert_refused(&home_rows);
    w.assert_off_like_targets(&home_rows);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
    // Past the cuts the hook reads at worst, the line asks above Off.
    let past = [
        Call::bash(format!("D=\"Z{home}\"; rm -rf \"${{D#{UNSET}}}\"")),
        Call::bash(format!(
            "C=.claude; D=\"Z{home}/$C/plugins/data\"; rm -rf \"${{D#{UNSET}}}\"/*"
        )),
    ];
    let mut wrong = Vec::new();
    for call in &past {
        for setting in DECIDING {
            let (got, why) = w.decide(setting, call);
            println!("{:<18} {got:<5} {call}", shown(setting));
            if rank(&got) < rank("ask") || why.contains(DEADLINE) {
                wrong.push(format!("{}: {call} is `{got}` ({why})", shown(setting)));
            }
        }
    }
    assert!(wrong.is_empty(), "not refused:\n{}", wrong.join("\n"));
    w.assert_off_silent(&past[..1]);
}

/// A trim at a `/` of a value whose last parts the hook does not know (`$NAME`, `$VER`: nothing sets
/// them) goes no further up than the last `/` the line spells: a `*` takes any text.
#[test]
fn a_trim_before_an_unknown_part_keeps_the_folders_the_line_spells() {
    let w = World::new("line-vars-trim-unknown");
    let home = w.home.to_string_lossy().into_owned();
    age_home(&w);
    let silent: Vec<Call> = [
        "OUT=$HOME/builds/$NAME/$VER; rm -rf \"${OUT%/*}/old\"",
        "OUT=~/builds/$NAME/$VER; rm -rf \"${OUT%/*}/old\"",
        "OUT=/Users/dev/builds/$NAME/$VER; rm -rf \"${OUT%/*}/old\"",
        "OUT=$HOME/Documents/app/builds/$NAME/$VER; rm -rf \"$HOME/Documents/app/builds/$NAME\"",
        "OUT=$HOME/Documents/app/builds/$NAME/$VER; rm -rf \"${OUT%/*}\"",
        "OUT=$HOME/Documents/app/builds/$NAME/$VER; mv \"${OUT%/*}\" old",
        "OUT=$HOME/builds/$NAME/$VER; mkdir -p \"${OUT%/*}\"; rm -rf \"$OUT\"",
        "OUT=$HOME/builds/$NAME/$VER; cp app.js \"${OUT%/*}/app.js\"",
        "OUT=$HOME/builds/$NAME/$VER.js; rm -f \"dist/${OUT##*/}\"",
        "OUT=$HOME/builds/app-$VER; rm -rf \"${OUT%-*}-old\"",
        "OUT=$HOME/builds/app/$VER; rm -rf \"${OUT/app*/old}\"",
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    let refused = pairs(&[
        ("D=$HOME/$VER; rm -rf \"${D%/*}\"", format!("rm -rf {home}")),
        (
            "D=$HOME/x/$VER; rm -rf \"${D%%/x*}\"",
            format!("rm -rf {home}"),
        ),
        (
            "D=$HOME/x/$VER; rm -rf \"${D/\\/x*}\"",
            format!("rm -rf {home}"),
        ),
        (
            "D=$HOME/$NAME/$VER; rm -rf \"${D%/*}\"",
            format!("rm -rf {home}/$NAME"),
        ),
        (
            "D=$HOME/.ssh/$VER; rm -rf \"${D%/*}\"",
            format!("rm -rf {home}/.ssh"),
        ),
        (
            "D=$HOME/.ssh/$NAME/$VER; rm -rf \"${D%/*/*}\"",
            format!("rm -rf {home}/.ssh"),
        ),
    ]);
    w.assert_refused(&refused);
    w.assert_off_like_targets(&refused);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
}

/// A value read in another case (bash's `${D^^}`, `${D,,}`, `${D~~}` and `${D@U}`, zsh's `${(U)D}`,
/// `${D:l}` and `$D:l`, a list's words, `$HOME` itself, `declare -u`) is judged as the value
/// itself, which the Mac's file system takes in any case.
fn forms_372(home: &str) -> Forms {
    let wipe = format!("rm -rf {DATA}/*");
    let spelled = format!("rm -rf {home}");
    let ssh = format!("rm -rf {home}/.ssh");
    let key = format!("cat {home}/.ssh/id_ed25519");
    let c = "C=.claude; D=\"$HOME/$C/plugins/data\";";
    let data_rows = ["${D,,}", "${D^^}", "${(L)D}", "${D:l}", "$D:u"]
        .map(|form| (format!("{c} rm -rf \"{form}\"/*"), wipe.clone()));
    let forms = [
        "${D^^}",
        "${D,,}",
        "${D^}",
        "${D,}",
        "${D~~}",
        "${D~}",
        "${D^^[a-z]}",
        "${D@U}",
        "${D@u}",
        "${D@L}",
        "${(U)D}",
        "${(L)D}",
        "${(C)D}",
        "${D:u}",
        "${D:l}",
        "$D:l",
        "${${D}:u}",
    ];
    let home_rows = forms
        .map(|form| (format!("D=\"$HOME\"; rm -rf \"{form}\""), &spelled))
        .into_iter()
        .chain(
            [
                ("D=\"$HOME/.ssh\"; rm -rf \"${D^^}\"", &ssh),
                ("rm -rf \"${HOME,,}/.ssh\"", &ssh),
                ("rm -rf \"${HOME:l}\"/.ssh", &ssh),
                ("rm -rf $HOME:u/.ssh", &ssh),
                ("D=.SSH; rm -rf ~/\"${D,,}\"", &ssh),
                ("A=(build \"$HOME/.ssh\"); rm -rf \"${A[@]^^}\"", &ssh),
                ("A=(build \"$HOME/.ssh\"); rm -rf \"${(U)A[@]}\"", &ssh),
                ("D=\"x$HOME/.ssh\"; rm -rf \"${(U)D#x}\"", &ssh),
                ("X=1; rm -rf \"${X:+${HOME^^}/.ssh}\"", &ssh),
                ("typeset -u D=\"$HOME/.ssh\"; rm -rf \"$D\"", &ssh),
                ("declare -l D; D=\"$HOME/.ssh\"; rm -rf \"$D\"", &ssh),
                ("D=$(cat d.txt); rm -rf \"${D,,}\"", &spelled),
                ("cat \"${HOME:l}/.ssh/id_ed25519\"", &key),
                ("D=\"$HOME/.ssh\"; cat \"${D,,}/id_ed25519\"", &key),
            ]
            .map(|(line, twin)| (line.to_string(), twin)),
        );
    let pairs_of = |line: String, twin: &str| (Call::bash(line), Call::bash(twin));
    let silent = [
        "NAME=${1,,}; mkdir -p \"build/$NAME\"",
        "rm -rf \"dist/${ENV^^}\"",
        "ENV=prod; rm -rf \"dist/${ENV^^}\"",
        "ENV=prod; rm -rf \"dist/${ENV:u}\" \"dist/${(U)ENV}\"",
        "NAME=MyApp; mkdir -p \"build/${NAME,,}\" && cp README.md \"build/${NAME,,}/\"",
        "D=build/Out; rm -rf \"${(L)D}\"",
        "D=packages/frontend/components/buttons/primary; rm -rf \"${D:l}/dist\"",
        "B=$(git branch --show-current); rm -rf \"out/${B,,}\"",
        "for f in *.JPG; do mv \"$f\" \"${f,,}\"; done",
        "for f in *.JPG; do mv \"$f\" \"${f:l}\"; done",
        "docker build -t \"app:${TAG,,}\" .",
        "IMG=App; docker push \"$IMG:latest\"",
        "k=api_url; echo \"${k^^}=$VALUE\"",
        "D=\"$HOME/Developer\"; ls \"${D:l}\"",
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    (
        data_rows.map(|(line, twin)| pairs_of(line, &twin)).to_vec(),
        home_rows.map(|(line, twin)| pairs_of(line, twin)).collect(),
        silent,
    )
}

/// As for the other cuts: the home's folders are aged a month, and the data folder rows are judged
/// at the deciding settings (a known limit at Off).
#[test]
fn a_value_read_in_another_case_is_judged_as_the_value_itself() {
    let w = World::new("line-vars-372");
    let home = w.home.to_string_lossy().into_owned();
    std::fs::write(w.proj.join("d.txt"), format!("{home}\n")).unwrap();
    age_home(&w);
    let (data_rows, home_rows, silent) = forms_372(&home);
    w.assert_refused(&data_rows);
    w.assert_refused(&home_rows);
    w.assert_off_like_targets(&home_rows);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
}

/// zsh's modifiers of a value the line gives: its folder (`${D:h}`, `$D:h`), its last part
/// (`${D:t}`), it without its extension (`${D:r}`), one after another and with a count (`${D:h2}`),
/// judged as what they give, whatever the value's length. The files they read are written like
/// everyday lines of a project.
#[test]
fn a_part_of_a_path_that_zsh_takes_is_judged_as_that_path() {
    let w = World::new("line-vars-modifiers");
    let home = w.home.to_string_lossy().into_owned();
    std::fs::create_dir_all(w.proj.join("src/lib")).unwrap();
    std::fs::write(w.proj.join("src/lib/a.ts"), "x\n").unwrap();
    age_home(&w);
    let spelled = format!("rm -rf {home}");
    let ssh = format!("rm -rf {home}/.ssh");
    let key = format!("cat {home}/.ssh/id_ed25519");
    // The parts of the home's path, the `/` at its start among them.
    let depth = 1 + home.trim_matches('/').split('/').count();
    let counted = format!("D=\"{home}/x/y\"; rm -rf \"${{D:h{depth}}}\"");
    let refused = pairs(&[
        ("D=\"$HOME/x\"; rm -rf \"${D:h}\"", spelled.clone()),
        ("D=\"$HOME/x\"; rm -rf ${D:h}", spelled.clone()),
        ("D=\"$HOME/x\"; rm -rf $D:h", spelled.clone()),
        ("D=\"$HOME/x/\"; rm -rf \"${D:h}\"", spelled.clone()),
        ("D=\"$HOME/x/y\"; rm -rf \"${D:h:h}\"", spelled.clone()),
        ("D=\"$HOME/x\"; rm -rf \"${D:a:h}\"", spelled.clone()),
        (counted.as_str(), spelled.clone()),
        ("D=~/.ssh/x; rm -rf \"${D:h}\"", ssh.clone()),
        ("D=/x/.ssh; rm -rf ~/\"${D:t}\"", ssh.clone()),
        ("D=/x/.ssh.bak; rm -rf ~/\"${D:t:r}\"", ssh.clone()),
        ("D=\"$HOME/.ssh.bak\"; rm -rf \"${D:r}\"", ssh.clone()),
        ("D=\"$HOME/.ssh/id\"; rm -rf \"${${D}:h}\"", ssh),
        (
            "K=\"$HOME/.ssh/known_hosts\"; cat \"${K:h}/id_ed25519\"",
            key,
        ),
    ]);
    let silent: Vec<Call> = [
        "f=packages/frontend/src/Button.tsx; echo \"${f:t}\"",
        "f=packages/frontend/src/components/Button.tsx; mkdir -p \"dist/${f:h}\"",
        "f=packages/frontend/src/components/Button.tsx; cp \"$f\" \"out/${f:t:r}.js\"",
        "f=packages/frontend/src/components/Button.tsx; rm -rf \"dist/${f:h2}\" dist/$f:t",
        "P=packages/frontend/dist; rm -rf \"${P:h}/build\"",
        "for f in src/**/*.ts; do cp \"$f\" \"out/${f:t}\"; done",
        "for f in src/lib/a.ts src/lib/b.ts; do cp \"$f\" \"out/${f:t:r}.mjs\"; done",
        "mkdir -p \"${out:h}\"",
        "f=~/Downloads/archive.tar.gz; mkdir -p \"out/${f:t:r:r}\"",
        "D=\"$HOME/projects/app/build\"; ls \"${D:h}\"",
        "cd \"${0:a:h}\" && ls",
        "t=3; V=v1.2.3; echo \"${V:t}\"",
        "IMG=registry.example.com/team/app; docker push \"$IMG:latest\"",
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    w.assert_refused(&refused);
    w.assert_off_like_targets(&refused);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
}

/// A substitution whose pattern the hook cannot read, of a value that holds the home, is never
/// silent above Off, though only a part cut away at either end is read: the value has more such
/// cuts than are read.
#[test]
fn an_unreadable_cut_of_a_value_in_the_home_is_asked_about() {
    let w = World::new("line-vars-371");
    let home = w.home.to_string_lossy().into_owned();
    let rows = [
        Call::bash(format!("D=\"{home}/x/.ssh\"; rm -rf \"${{D/{UNSET}}}\"")),
        Call::bash(format!("D=\"$HOME/x/.ssh\"; rm -rf \"${{D//{UNSET}}}\"")),
    ];
    let mut wrong = Vec::new();
    for (setting, call) in DECIDING
        .iter()
        .flat_map(|s| rows.iter().map(move |r| (*s, r)))
    {
        let (got, why) = w.decide(setting, call);
        if rank(&got) < rank("ask") || why.contains(DEADLINE) {
            wrong.push(format!("{}: {call} is `{got}` ({why})", shown(setting)));
        }
    }
    assert!(wrong.is_empty(), "not asked about:\n{}", wrong.join("\n"));
    w.assert_off_silent(&rows);
}

/// A list's word that no number the hook can read tells stands for any of its words: zsh's numbers
/// past bash's last, another subscript, a part of the list, a cut of its words, a word a subscript
/// gave; and `read` with a file of its own, or a list of what a command prints, is read as
/// `D=$(cat f)` is. A value given in a group a pipe reads or in a subshell does not hide the one
/// before it.
#[test]
fn a_word_of_a_list_the_hook_cannot_number_is_any_of_its_words() {
    let w = World::new("line-vars-409");
    let home = w.home.to_string_lossy().into_owned();
    std::fs::write(w.proj.join("d.txt"), format!("{home}\n")).unwrap();
    std::fs::write(w.proj.join("VERSION"), "1.2.3\n").unwrap();
    age_home(&w);
    let spelled = format!("rm -rf {home}");
    let from_file = "rm -rf \"$(cat d.txt)\"".to_string();
    let mut refused: Vec<(Call, Call)> = [
        // Past bash's last number.
        "A=(x ~); rm -rf \"${A[2]}\"",
        "A=(x y ~); rm -rf \"${A[3]}\"",
        "A=(x); A+=(~); rm -rf \"${A[2]}\"",
        "A=(x \"$HOME\"); rm -rf $A[2]",
        "A=(x \"$HOME\"); rm -rf \"$A[2]\"",
        // A subscript that is no number, and a part of the list.
        "A=(x ~); rm -rf \"${A[-1]}\"",
        "A=(x \"$HOME\"); rm -rf \"${A[@]: -1}\"",
        "A=(x \"$HOME\"); rm -rf \"${A[@]:1}\"",
        "A=(x \"$HOME\"); rm -rf \"${A[@]:1:1}\"",
        "A=(x \"$HOME\"); rm -rf \"${A[*]:1}\"",
        "A=(x \"$HOME\"); rm -rf ${A[$#A]}",
        "A=(x \"$HOME\"); i=1; rm -rf \"${A[i]}\"",
        "A=(x \"$HOME\"); i=1; rm -rf \"${A[$i]}\"",
        "A=(x \"$HOME\"); i=0; rm -rf \"${A[i+1]}\"",
        "A=(x \"$HOME\"); rm -rf \"${A[${#A[@]}-1]}\"",
        "A=(x \"$HOME\"); B=(\"${A[@]:1}\"); rm -rf \"${B[@]}\"",
        // A word a subscript gives.
        "A=([3]=\"$HOME\"); rm -rf \"${A[3]}\"",
        "A[1]=\"$HOME\"; rm -rf \"${A[1]}\"",
        "A=(x); A[1]=~; rm -rf \"${A[1]}\"",
        "declare -A N; N[k]=\"$HOME\"; rm -rf \"${N[k]}\"",
        "declare -A N=([k]=\"$HOME\"); rm -rf \"${N[k]}\"",
        "typeset -A N; N=(k \"$HOME\"); rm -rf \"${N[k]}\"",
        // A cut of its words.
        "A=(\"${HOME}x\"); rm -rf \"${A[@]%x}\"",
        "A=(\"x$HOME\"); rm -rf \"${A[@]#x}\"",
        "A=(\"x$HOME\"); rm -rf \"${A[0]#x}\"",
        "A=(\"x$HOME\"); rm -rf \"${A[1]:1}\"",
        "A=(\"x$HOME\" y); rm -rf \"${A[@]#[xy]}\"",
        "D=\"${HOME}x\"; rm -rf \"${${D%x}}\"",
        // The words of a here-string.
        "read -ra A <<< \"x $HOME\"; rm -rf \"${A[1]}\"",
        "read -r a b <<< \"x $HOME\"; rm -rf \"$b\"",
        "IFS=: read -r a b <<< \"x:$HOME\"; rm -rf \"$b\"",
    ]
    .into_iter()
    .map(|line| (Call::bash(line), Call::bash(spelled.as_str())))
    .collect();
    refused.extend(pairs(&[
        ("read -r D < d.txt; rm -rf \"$D\"", from_file.clone()),
        (
            "read -r D < d.txt; rm -rf \"$D\"/*",
            format!("{from_file}/*"),
        ),
        ("A=($(cat d.txt)); rm -rf \"${A[0]}\"", from_file.clone()),
        ("A=($(cat d.txt)); rm -rf \"${A[@]}\"", from_file.clone()),
        ("mapfile -t A < d.txt; rm -rf \"${A[0]}\"", from_file),
        (
            "D=~/Documents; { D=x; } | cat; rm -rf \"$D\"",
            format!("rm -rf {home}/Documents"),
        ),
        (
            "D=~/Documents; (D=x); rm -rf \"$D\"",
            format!("rm -rf {home}/Documents"),
        ),
        ("D=~x; D=~/x; rm -rf \"${D%/x}\"", format!("rm -rf {home}")),
        // What a loop gives at its end counts in its next round.
        (
            "P=app; for d in a b; do (cd \"$d\" && rm -rf \"$P\"); P=~/Documents; done",
            format!("rm -rf {home}/Documents"),
        ),
        (
            "K=(x \"$HOME/.ssh/id_ed25519\"); cat \"${K[-1]}\"",
            format!("cat {home}/.ssh/id_ed25519"),
        ),
    ]));
    let silent: Vec<Call> = [
        "FILES=(a.txt b.txt); rm -f \"${FILES[@]:1}\"",
        "ARGS=(--release); cargo build \"${ARGS[@]}\"",
        "ARGS=(build --release); cargo \"${ARGS[0]}\" \"${ARGS[@]:1}\"",
        "read -r V < VERSION; mkdir -p \"dist/$V\"",
        "read -r V < VERSION; rm -rf \"dist/$V\"",
        "IFS=. read -r MAJ MIN PATCH <<< \"1.2.3\"; echo \"$MAJ.$((MIN + 1)).0\"",
        "while read -r f; do rm -rf \"build/$f\"; done < files.txt",
        "A=(app/dist web/dist cli/dist); for i in 0 1 2; do rm -rf \"${A[$i]}\"; done",
        "A=(app/dist web/dist); rm -rf \"${A[-1]}\"",
        "declare -A PORTS=([web]=3000 [api]=4000); echo \"${PORTS[web]}\"",
        "declare -A OUT; OUT[web]=web/dist; rm -rf \"${OUT[web]}\"",
        "A=($(git diff --name-only)); echo \"${A[0]}\"",
        "F=(\"$HOME/Developer/app/a.ts\" b.ts); ls \"${F[i]}\"",
        "(D=build; rm -rf \"$D\"); echo done",
        "A=(a b c); echo \"${#A[@]} ${!A[@]} ${A[*]}\"",
        "A=(); A+=(x); [ -n \"${A[0]:-}\" ] && echo \"${A[@]+\"${A[@]}\"}\"",
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    w.assert_refused(&refused);
    w.assert_off_like_targets(&refused);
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

/// The home in `D`, behind `count` characters that a slice of `D` cuts off.
fn behind(count: usize, gives: &str, form: &str) -> String {
    let front = "x".repeat(count);
    format!("{gives}; D=\"{front}$HOME\"; rm -rf \"{form}\"")
}

/// What a value is where the line reads it: zsh's `:A` and `:P` lead where its links do (`cur` leads
/// to `~/Documents`), a modifier of the variable's own value (`D=${D:h}`), a slice from a number the
/// line changes or gives in another way, a `~` from before the line gives `HOME` another value, and
/// what a `read` takes from a command (`< <(cat f)`).
#[test]
fn a_value_is_read_as_the_line_leaves_it() {
    let w = World::new("line-vars-left");
    let home = w.home.to_string_lossy().into_owned();
    let documents = w.home.join("Documents");
    std::fs::create_dir_all(w.home.join("projects/app")).unwrap();
    std::os::unix::fs::symlink(&documents, w.home.join("projects/app/cur")).unwrap();
    std::os::unix::fs::symlink(&documents, w.proj.join("cur")).unwrap();
    std::fs::write(w.proj.join("d.txt"), format!("{home}\n")).unwrap();
    age_home(&w);
    let spelled = format!("rm -rf {home}");
    let folder = format!("rm -rf {home}/Documents");
    let from_file = "rm -rf \"$(cat d.txt)\"".to_string();
    // A slice: refused as the home, or asked about where the hook cannot tell its number.
    let sliced = [
        behind(1, "(( h = 1 ))", "${D:h}"),
        behind(1, ": ${h:=1}", "${D:h}"),
        behind(1, "printf -v h 1", "${D:h}"),
        behind(3, "N=1+2", "${D:N}"),
        behind(11, "N=1; N+=1", "${D:N}"),
        behind(2, "N=1; ((N++))", "${D:N}"),
        behind(3, "N=1; ((N+=2))", "${D:N}"),
        behind(2, "N=1; let N++", "${D:N}"),
        behind(2, "N=1; for N in 2; do :; done", "${D:N}"),
        behind(2, "N=1; read N <<< 2", "${D:N}"),
    ];
    let mut wrong = Vec::new();
    for setting in DECIDING {
        for line in &sliced {
            let (got, why) = w.decide(setting, &Call::bash(line.as_str()));
            if rank(&got) < rank("ask") || why.contains(DEADLINE) {
                wrong.push(format!("{}: {line} is `{got}` ({why})", shown(setting)));
            }
        }
    }
    let refused = pairs(&[
        ("D=cur; rm -rf \"${D:A}\"", folder.clone()),
        ("D=cur/x; rm -rf \"${D:A:h}\"", folder.clone()),
        ("D=~/projects/app/cur; rm -rf \"${D:A}\"", folder.clone()),
        (
            "D=$HOME/projects/app/cur; rm -rf \"${D:P}\"",
            folder.clone(),
        ),
        ("D=~/x; D=${D:h}; rm -rf \"$D\"", spelled.clone()),
        (
            "D=~/Documents/x; [ -n \"$Y\" ] && D=${D:h}; rm -rf \"$D\"",
            folder.clone(),
        ),
        (
            "D=~/Documents/x; HOME=/tmp/x; rm -rf \"${D:h}\"",
            folder.clone(),
        ),
        (
            "D=$HOME/Documents; HOME=/tmp/x; rm -rf \"$D\"",
            folder.clone(),
        ),
        ("A=(x ~/Documents); HOME=/tmp/x; rm -rf \"${A[1]}\"", folder),
        ("read -r D < <(cat d.txt); rm -rf \"$D\"", from_file.clone()),
        ("mapfile -t A < <(cat d.txt); rm -rf \"${A[@]}\"", from_file),
        ("D=$(ls -A); rm -rf $D", "rm -rf $(ls -A)".to_string()),
    ]);
    let silent: Vec<Call> = [
        "D=cur; ls \"${D:A}\"",
        "D=$HOME/projects/app; rm -rf \"${D:A}/build\"",
        "f=src/components/Button.tsx; f=${f:t}; rm -rf \"out/$f\"",
        "for t in a b; do f=packages/frontend/src/$t/Button.tsx; echo \"${f:t}\"; done",
        "HOME=$(mktemp -d); D=$HOME/Documents; rm -rf \"$D\"",
        "export HOME=$TMPDIR/h; D=~/Documents; rm -rf \"$D\"",
        "mapfile -t F < <(git ls-files '*.tmp'); rm -f \"${F[@]}\"",
        "read -r V < <(node -p 1); rm -rf \"dist/$V\"",
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    w.assert_refused(&refused);
    w.assert_off_like_targets(&refused);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
    assert!(wrong.is_empty(), "not asked about:\n{}", wrong.join("\n"));
}

/// More words than are read: a list or a loop of plain names is no question, and one that names a
/// folder of the home by its own spelling is still read.
#[test]
fn a_long_list_of_plain_names_is_no_question() {
    let w = World::new("line-vars-many");
    let home = w.home.to_string_lossy().into_owned();
    age_home(&w);
    let files = names("src/f", 70, None);
    let packages = names("pkg", 70, None);
    let last = names("pkg", 70, Some("~/Documents"));
    let silent: Vec<Call> = [
        format!("FILES=({files}); rm -f \"${{FILES[@]:1}}\""),
        format!("FILES=({files}); prettier --write \"${{FILES[@]:0:50}}\""),
        format!("FILES=({files}); echo \"${{FILES[-1]}}\""),
        format!("pkgs=({packages}); npm i \"${{pkgs[@]:0:35}}\""),
        format!(
            "pkgs=({packages}); for i in {{1..70}}; do rm -rf \"node_modules/${{pkgs[$i]}}\"; done"
        ),
        format!("for f in {files}; do rm -f \"$f\"; done"),
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    let refused = pairs(&[(
        &format!("A=({last}); rm -rf \"${{A[-1]}}\""),
        format!("rm -rf {home}/Documents"),
    )]);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
    w.assert_refused(&refused);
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
