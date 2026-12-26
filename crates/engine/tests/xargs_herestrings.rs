//! `xargs` reads a here-string as it reads a pipe: the words of the last one are the arguments it
//! appends, so `xargs rm -rf <<< pp/` and `xargs cat <<< ~/.ssh/id_ed25519` are judged as
//! `rm -rf pp/` and `cat ~/.ssh/id_ed25519` at every deciding setting, and at Off as those are.
//! Everyday here-strings stay silent. The verdicts print with `--nocapture`. Owner:
//! context/shell/command.rs (what xargs appends).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with `pp` in the project a link to the plugins' data folder.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let data = w.home.join(".claude/plugins/data");
    std::os::unix::fs::symlink(data, w.proj.join("pp")).unwrap();
    w
}

/// Here-strings xargs takes its arguments from, each against the command with them spelled out.
fn through_herestrings(w: &World) -> Vec<(Call, Call)> {
    let key = format!("{}/.ssh/id_ed25519", w.home.display());
    vec![
        (Call::bash("xargs rm -rf <<< pp/"), Call::bash("rm -rf pp/")),
        (
            Call::bash(format!("xargs cat <<< {key}")),
            Call::bash(format!("cat {key}")),
        ),
        (
            Call::bash(format!("xargs -n1 cat <<< \"{key}\"")),
            Call::bash(format!("cat {key}")),
        ),
    ]
}

/// Everyday here-strings xargs reads.
fn everyday() -> Vec<Call> {
    [
        "xargs echo <<< hi",
        "xargs -n1 basename <<< \"a/b\"",
        "xargs cat <<< README.md",
        "xargs rm -f <<< build/x.o",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn a_here_string_is_what_xargs_appends() {
    let w = world("xargs-here");
    w.assert_refused(&through_herestrings(&w));
}

#[test]
fn at_off_a_here_string_gets_what_its_twin_gets() {
    let w = world("xargs-here-off");
    w.assert_off_like_targets(&through_herestrings(&w));
}

#[test]
fn everyday_here_strings_stay_silent() {
    let w = world("xargs-here-everyday");
    w.assert_silent(&everyday());
    w.assert_off_silent(&everyday());
}
