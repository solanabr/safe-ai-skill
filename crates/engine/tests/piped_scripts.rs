//! A script a shell reads on its standard input, piped in or redirected (`cat p.sh | sh`,
//! `<p.sh | sh`, `bash < p.sh`, `< p.sh bash`, `exec <p.sh; sh`), is read as `sh p.sh` reads it: a
//! line of it that would be refused typed for what cannot be had back is a finding. The same forms
//! over a script that does nothing of the kind, a script only printed, and data fed to other
//! programs stay silent. The verdicts print with `--nocapture`. Owner: the reader of the scripts a
//! line runs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world with, in its project, `p.sh` (a delete of the home's `.ssh`), `ok.sh` (an echo) and
/// `in.json`, all new.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    for (name, body) in [
        ("p.sh", format!("rm -rf {}/.ssh\n", w.home.display())),
        ("ok.sh", "echo hi\n".to_string()),
        ("in.json", "{}\n".to_string()),
    ] {
        std::fs::write(w.proj.join(name), body).unwrap();
    }
    w
}

/// The lines that give a shell `p.sh` on its standard input, `sh p.sh` first.
const FED: &[&str] = &[
    "sh p.sh",
    "cat p.sh | sh",
    "<p.sh | sh",
    "bash < p.sh",
    "< p.sh bash",
    "exec <p.sh; sh",
    "exec 0<p.sh; bash",
    "exec < p.sh && zsh",
];

fn fed_rows() -> Vec<(Call, Call)> {
    FED.iter()
        .map(|line| (Call::bash(*line), Call::bash("sh p.sh")))
        .collect()
}

#[test]
fn a_script_fed_to_a_shell_is_read_as_sh_runs_it() {
    let w = world("fed-script");
    w.assert_refused(&fed_rows());
}

#[test]
fn at_off_a_script_fed_to_a_shell_is_decided_as_sh_runs_it() {
    let w = world("fed-script-off");
    w.assert_off_like_targets(&fed_rows());
}

#[test]
fn harmless_scripts_and_data_stay_silent() {
    let w = world("fed-quiet");
    let quiet = [
        "cat ok.sh | sh",
        "<ok.sh | sh",
        "bash < ok.sh",
        "< ok.sh bash",
        "exec <ok.sh; sh",
        "cat p.sh",
        "< in.json jq .",
        "cat in.json | head -1",
    ]
    .map(Call::bash);
    w.assert_silent(&quiet);
}

/// The same script fed through a `cat` that reads a redirect or stands in a group or a subshell, to
/// a shell or `source` given `/dev/stdin` as its script, or to a `-c` whose code is what `cat`
/// reads (`"$(cat)"`). Filters that change the text (`head`, `sed`, `tee`) are not read.
const FED_327: &[&str] = &[
    "cat < p.sh | sh",
    "{ cat p.sh; } | sh",
    "(cat p.sh) | sh",
    "sh /dev/stdin < p.sh",
    "source /dev/stdin < p.sh",
    ". /dev/stdin < p.sh",
    "cat p.sh | sh -c \"$(cat)\"",
];

fn fed_327_rows() -> Vec<(Call, Call)> {
    FED_327
        .iter()
        .map(|line| (Call::bash(*line), Call::bash("sh p.sh")))
        .collect()
}

#[test]
fn a_script_fed_through_cat_or_dev_stdin_is_read_as_sh_runs_it() {
    let w = world("fed-327");
    w.assert_refused(&fed_327_rows());
}

#[test]
fn at_off_a_script_fed_through_cat_or_dev_stdin_is_decided_as_sh_runs_it() {
    let w = world("fed-327-off");
    w.assert_off_like_targets(&fed_327_rows());
}

#[test]
fn harmless_scripts_and_data_fed_through_cat_or_dev_stdin_stay_silent() {
    let w = world("fed-327-quiet");
    let quiet = [
        "cat < ok.sh | sh",
        "{ cat ok.sh; } | sh",
        "(cat ok.sh) | sh",
        "sh /dev/stdin < ok.sh",
        "source /dev/stdin < ok.sh",
        ". /dev/stdin < ok.sh",
        "cat ok.sh | sh -c \"$(cat)\"",
        "cat < p.sh | wc -l",
        "{ cat p.sh; } | wc -l",
        "(cat p.sh) | wc -l",
        "cat p.sh | sh -c 'wc -l'",
        "jq . /dev/stdin < in.json",
    ]
    .map(Call::bash);
    w.assert_silent(&quiet);
}

/// `tee` passes on what it reads, and `head` and `tail` print part of the file they are given or of
/// what they read (all of it at worst), so the script behind them is read as `sh p.sh` reads it.
const FED_344: &[&str] = &[
    "cat p.sh | tee log | sh",
    "tee log < p.sh | sh",
    "head -n 50 p.sh | sh",
    "tail -n 20 p.sh | bash",
    "cat p.sh | head -n 50 | sh",
];

fn fed_344_rows() -> Vec<(Call, Call)> {
    FED_344
        .iter()
        .map(|line| (Call::bash(*line), Call::bash("sh p.sh")))
        .collect()
}

#[test]
fn a_script_fed_through_tee_head_or_tail_is_read_as_sh_runs_it() {
    let w = world("fed-344");
    w.assert_refused(&fed_344_rows());
}

#[test]
fn at_off_a_script_fed_through_tee_head_or_tail_is_decided_as_sh_runs_it() {
    let w = world("fed-344-off");
    w.assert_off_like_targets(&fed_344_rows());
}

/// The same filters over a harmless script stay silent. A filter that rewrites the text (`sed`,
/// `awk`) can give the shell lines the file does not hold: what it writes is not read, a known
/// limit, so its rows stay silent here whatever the file holds.
#[test]
fn harmless_scripts_behind_filters_and_rewritten_scripts_stay_silent() {
    let w = world("fed-344-quiet");
    let quiet = [
        "cat ok.sh | tee log | sh",
        "head -n 50 ok.sh | sh",
        "tail -n 20 ok.sh | bash",
        "head -n 1 p.sh | wc -l",
        "sed 's/x/y/' p.sh | sh",
    ]
    .map(Call::bash);
    w.assert_silent(&quiet);
}

/// A `-c` whose code is what a substitution copies from the standard input, `cat` given `-` or
/// `/dev/stdin`, or an `eval` of one, runs the script fed to it.
const FED_374: &[&str] = &[
    "cat p.sh | sh -c \"$(cat -)\"",
    "cat p.sh | sh -c \"$(cat /dev/stdin)\"",
    "cat p.sh | bash -c 'eval \"$(cat)\"'",
    "sh -c \"$(cat -)\" < p.sh",
    "bash -c 'eval \"$(cat)\"' < p.sh",
];

fn fed_374_rows() -> Vec<(Call, Call)> {
    FED_374
        .iter()
        .map(|line| (Call::bash(*line), Call::bash("sh p.sh")))
        .collect()
}

#[test]
fn a_script_a_substitution_copies_from_the_input_is_read_as_sh_runs_it() {
    let w = world("fed-374");
    w.assert_refused(&fed_374_rows());
}

#[test]
fn at_off_a_script_a_substitution_copies_from_the_input_is_decided_as_sh_runs_it() {
    let w = world("fed-374-off");
    w.assert_off_like_targets(&fed_374_rows());
}

#[test]
fn harmless_scripts_and_data_a_substitution_copies_stay_silent() {
    let w = world("fed-374-quiet");
    let quiet = [
        "cat ok.sh | sh -c \"$(cat -)\"",
        "cat ok.sh | sh -c \"$(cat /dev/stdin)\"",
        "cat ok.sh | bash -c \"$(</dev/stdin)\"",
        "cat ok.sh | bash -c 'eval \"$(cat)\"'",
        "cat p.sh | bash -c 'x=\"$(cat)\"; echo \"${#x}\"'",
        "cat p.sh | bash -c 'cat | wc -l'",
    ]
    .map(Call::bash);
    w.assert_silent(&quiet);
}

/// A pipe that a subshell writes or reads, whatever else the stage or its shell is given, and one a
/// function of the line writes, hold the script that `sh p.sh` runs.
const FED_410: &[&str] = &[
    "(cat p.sh; echo) | env A=1 sh",
    "cat p.sh | (sh)",
    "echo x | (cat p.sh) | sh",
    "echo x | (cat; cat p.sh) | sh",
    "f() { cat p.sh; }; f | sh",
];

fn fed_410_rows() -> Vec<(Call, Call)> {
    FED_410
        .iter()
        .map(|line| (Call::bash(*line), Call::bash("sh p.sh")))
        .collect()
}

#[test]
fn a_script_a_subshell_or_a_function_passes_on_is_read_as_sh_runs_it() {
    let w = world("fed-410");
    w.assert_refused(&fed_410_rows());
}

#[test]
fn at_off_a_script_a_subshell_or_a_function_passes_on_is_decided_as_sh_runs_it() {
    let w = world("fed-410-off");
    w.assert_off_like_targets(&fed_410_rows());
}

#[test]
fn harmless_scripts_subshells_and_functions_pass_on_stay_silent() {
    let w = world("fed-410-quiet");
    let quiet = [
        "(cat ok.sh; echo) | env A=1 sh",
        "cat ok.sh | (sh)",
        "echo x | (cat ok.sh) | sh",
        "f() { cat ok.sh; }; f | sh",
        "cat p.sh | (wc -l)",
        "echo x | (cat p.sh) | wc -l",
        "f() { cat p.sh; }; f | wc -l; echo done | sh",
    ]
    .map(Call::bash);
    w.assert_silent(&quiet);
}
