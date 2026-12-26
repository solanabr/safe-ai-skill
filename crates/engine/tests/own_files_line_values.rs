//! The plugin's data folder through values the line gives in other ways than a plain assignment:
//! rsync's `--delete` into `"$D"/`, `: ${D:=…}`, `D=$(echo …)`, arrays, `printf -v`, a function's
//! argument, indirect expansion, parameter operations, `set --`, `read` from a pipe, `mapfile`, and
//! a link made to `"$D"`. Each line is refused as the same line with the folder spelled out, at
//! every deciding setting, and at Off (own files) but for what the line hands on as an argument, a
//! name or an input, or in a link. Everyday lines with variables stay silent. The verdicts print
//! with `--nocapture`. Owner: tamper.rs's reading of the line's values, and the own-files check at
//! Off.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with an empty folder in the temporary folder and a build folder in the project.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    std::fs::create_dir_all(w.temp.join("empty")).unwrap();
    std::fs::create_dir_all(w.proj.join("build")).unwrap();
    std::fs::write(w.proj.join("build/out.txt"), "x\n").unwrap();
    w
}

/// Each of `lines` against a wipe of the data folder spelled out.
fn wipes(w: &World, lines: &[&str]) -> Vec<(Call, Call)> {
    let wipe = Call::bash(format!("rm -rf {}/*", w.data.display()));
    let rows = lines.iter().map(|line| (Call::bash(*line), wipe.clone()));
    rows.collect()
}

/// Lines that wipe the data folder through a value the line gives, against the wipe spelled out.
fn values(w: &World) -> Vec<(Call, Call)> {
    let mut rows = wipes(
        w,
        &[
            ": ${D:=$HOME/.claude/plugins/data}; rm -rf \"$D\"/*",
            "D=$(echo ~/.claude/plugins/data); rm -rf \"$D\"/*",
            "A=(~/.claude/plugins/data); rm -rf \"${A[0]}\"/*",
            "D=~/.claude/plugins/data/x; rm -rf \"${D%/x}\"/*",
            "mapfile -t A <<< ~/.claude/plugins/data; rm -rf \"${A[0]}\"/*",
        ],
    );
    rows.push((
        Call::bash("A=(x ~/.claude/plugins/data); rm -rf \"${A[@]}\""),
        Call::bash(format!("rm -rf {}", w.data.display())),
    ));
    rows
}

/// The same through what the line hands on: an argument, a name, an input. A stated limit at Off,
/// where names count that are spelled out, or come from a plain variable in a plain delete or read.
const PASSED_ON: &[&str] = &[
    "printf -v D %s ~/.claude/plugins/data; rm -rf \"$D\"/*",
    "f() { rm -rf \"$1\"/*; }; f ~/.claude/plugins/data",
    "N=D; D=~/.claude/plugins/data; rm -rf \"${!N}\"/*",
    "set -- ~/.claude/plugins/data; rm -rf \"$1\"/*",
    "echo ~/.claude/plugins/data | while read D; do rm -rf \"$D\"/*; done",
];

/// The same through a plain variable, in a link made to it: within the same limit at Off.
fn plain_variables(w: &World) -> Vec<(Call, Call)> {
    wipes(
        w,
        &["D=~/.claude/plugins/data; ln -s \"$D\" \"$TMPDIR\"/l && rm -rf \"$TMPDIR\"/l/*"],
    )
}

/// The same in rsync's `--delete`, which takes away what its source does not have.
fn mirrored(w: &World) -> Vec<(Call, Call)> {
    let data = w.data.display();
    vec![(
        Call::bash("D=~/.claude/plugins/data; rsync -a --delete \"$TMPDIR\"/empty/ \"$D\"/"),
        Call::bash(format!("rsync -a --delete \"$TMPDIR\"/empty/ {data}/")),
    )]
}

/// Everyday lines with variables.
fn everyday() -> Vec<Call> {
    [
        "D=build; rm -rf \"$D\"/*",
        "D=~/.claude/plugins/data; ls \"$D\"",
        "for d in build dist out; do rm -rf \"$d\"; done",
        "D=$(mktemp -d); rm -rf \"$D\"",
        "X=\"$TMPDIR\"/out; rm -rf \"$X\"/*",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn the_data_folder_through_other_values_is_refused_as_spelled() {
    let w = world("line-values");
    w.assert_refused(&values(&w));
    w.assert_refused(&wipes(&w, PASSED_ON));
    w.assert_refused(&plain_variables(&w));
    w.assert_refused(&mirrored(&w));
}

#[test]
fn at_off_the_data_folder_through_other_values_is_refused_as_spelled() {
    let w = world("line-values-off");
    w.assert_off_like_targets(&values(&w));
    w.assert_off_like_targets(&mirrored(&w));
}

#[test]
fn at_off_the_data_folder_the_line_hands_on_is_a_stated_limit() {
    let w = world("line-values-off-passed");
    let rows = wipes(&w, PASSED_ON).into_iter().chain(plain_variables(&w));
    w.assert_off_silent(&rows.map(|(line, _)| line).collect::<Vec<Call>>());
}

#[test]
fn everyday_lines_with_variables_stay_silent() {
    let w = world("line-values-everyday");
    w.assert_silent(&everyday());
    w.assert_off_silent(&everyday());
}
