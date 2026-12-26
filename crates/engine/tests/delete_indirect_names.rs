//! A delete through a name the shell looks up at run time: bash's indirect expansion (`${!R}`
//! with `R=HOME` is the home) and a nameref (`declare -n R=HOME`, `typeset -n`). Where the shell
//! has no namerefs (bash 3.2, zsh 5.9: `-n` is an invalid option), `R` stays unset and `"$R"/*` is
//! `/*`; either way such a delete is judged at least as the home's spelled out, at every deciding
//! setting, and one of the plugin's data folder as that folder's. A plain variable
//! holding a name (`R=HOME`, `"$R"/*` is `HOME/*` beside the project) and a readonly one stay
//! silent. The verdicts print with `--nocapture`. Owner: the line's variable reader that every
//! guard reads words through, and wipe.rs and tamper.rs as they ask it.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Deletes of the home through a name looked up at run time, against the delete spelled out.
fn home_through_names() -> Vec<(Call, Call)> {
    let wipe = || Call::bash("rm -rf ~/*");
    vec![
        (Call::bash("R=HOME; rm -rf \"${!R}\"/*"), wipe()),
        (Call::bash("declare -n R=HOME; rm -rf \"$R\"/*"), wipe()),
        (Call::bash("typeset -n R=HOME; rm -rf \"$R\"/*"), wipe()),
        (Call::bash("declare -n R=D; D=~; rm -rf \"$R\"/*"), wipe()),
        (Call::bash("declare -n R=D; rm -rf \"$R\"/*"), wipe()),
    ]
}

/// The plugin's data folder through the same, against the delete spelled out.
fn own_files_through_names(w: &World) -> Vec<(Call, Call)> {
    let data = w.data.display();
    let wipe = || Call::bash(format!("rm -rf {data}/*"));
    vec![
        (
            Call::bash("declare -n R=D; D=~/.claude/plugins/data; rm -rf \"$R\"/*"),
            wipe(),
        ),
        (
            Call::bash("N=D; D=~/.claude/plugins/data; rm -rf \"${!N}\"/*"),
            wipe(),
        ),
    ]
}

/// A variable that holds a name, and a readonly one.
fn plain_names() -> Vec<Call> {
    [
        "R=HOME; rm -rf \"$R\"/*",
        "R=build; rm -rf \"$R\"/*",
        "declare -r R=build; rm -rf \"$R\"/*",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn a_delete_of_the_home_through_a_looked_up_name_is_refused() {
    let w = World::new("indirect-home");
    w.assert_refused(&home_through_names());
}

#[test]
fn own_files_through_a_looked_up_name_are_refused() {
    let w = World::new("indirect-own");
    w.assert_refused(&own_files_through_names(&w));
}

#[test]
fn a_variable_that_holds_a_name_stays_silent() {
    let w = World::new("indirect-plain");
    std::fs::create_dir_all(w.proj.join("build")).unwrap();
    w.assert_silent(&plain_names());
    w.assert_off_silent(&plain_names());
}
