//! Functions are often named after what they run: `build() { (cd "$1" && npm run build); }`. The name of a function as
//! a word of another command is no call, so what the line's own calls give the function decides what `$1` may be
//! (`gates::unknowns`). Where something runs the function with words the line doesn't show, or a call gives it a
//! guarded folder, the line is refused as before. The verdicts print with `--nocapture`.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

const CLEAN: &str = "clean() { rm -rf \"$1\"/*; }";

#[test]
fn the_name_of_a_function_in_another_command_is_a_word() {
    let w = World::new("fn-words");
    let mut lines: Vec<String> = [
        "build() { (cd \"$1\" && npm run build); }; for p in packages/*; do build \"$p\"; done",
        "lint() { cd \"$1\" && npm run lint; }; lint ui; cat src/*",
        "deploy() { cd \"$1\" && npm run deploy; }; deploy ui; rm -rf dist/*",
        "clean() { cargo clean; rm -rf \"$1\"/*; }; clean target",
        "test() { npm test; rm -rf \"$1\"/*; }; test coverage",
        // A runner that takes another function and its words.
        "run() { echo \"+ $*\"; \"$@\"; }; build() { cd \"$1\" && npm run build; }; run build ui; cat src/*",
        "step() { echo \"$1\"; shift; \"$@\"; }; clean() { rm -rf \"$1\"/*; }; step clean clean dist; step test npm test",
    ]
    .map(String::from)
    .into();
    lines.extend(
        [
            "clean dist; make clean",
            "clean dist; git add -A; git commit -m clean",
            "clean dist; ls | grep clean",
            "echo clean; clean dist",
            "cleanup() { rm -rf \"$T\"; }; T=$(mktemp -d); trap cleanup EXIT; clean dist",
            "eval 'clean dist'",
            "export -f clean; clean dist",
            "export -f clean; printf 'dist\\nout\\n' | xargs -I{} bash -c 'clean {}'",
            "export -f clean; ls packages | xargs -I{} bash -c 'clean packages/{}/dist'",
        ]
        .map(|rest| format!("{CLEAN}; {rest}")),
    );
    let quiet: Vec<Call> = lines.into_iter().map(Call::bash).collect();
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
}

#[test]
fn what_gives_a_function_a_guarded_folder_or_words_out_of_sight_stays_refused() {
    let w = World::new("fn-words-given");
    let refused = [
        "clean ~",
        "npm run clean; clean ~/Documents",
        "run() { \"$@\"; }; run clean ~",
        // What stands behind `"$@"` goes to the function too.
        "run() { \"$@\" ~; }; run clean",
        "X=~/.claude; run() { \"$@\" \"$X\"; }; run clean",
        "F=clean; $F ~",
        "clean \"$(cat d.txt)\"",
        "cat dirs.txt | parallel clean",
        "mapfile -C clean -c 1 a < dirs.txt",
        "coproc clean ~/.claude",
        "trap 'clean ~/.claude' EXIT",
        "eval clean ~/.claude",
        "export -f clean; cat dirs.txt | xargs -I{} bash -c 'clean {}'",
        "export -f clean; cat dirs.txt | xargs -n1 bash -c 'clean \"$1\"' _",
    ]
    .map(|rest| format!("{CLEAN}; {rest}"));
    let folders = [
        "build() { (cd \"$1\" && rm -rf *); }; build ~",
        "lint() { cd \"$1\" && npm run lint; cat \"$2\"; }; lint ~ .ssh/id_ed25519",
        "lint() { cd \"$1\" && npm run lint; }; lint ~; cat .ssh/*",
    ]
    .map(String::from);
    let lines = refused.iter().chain(&folders);
    let rows: Vec<(Call, Call)> = lines
        .map(|line| (Call::bash(line), Call::bash("rm -rf ~/Documents")))
        .collect();
    w.assert_refused(&rows);
}
