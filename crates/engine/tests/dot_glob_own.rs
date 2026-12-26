//! A pattern past the first letter of a home dot folder (`.c[l]aude`, `.cla?de`, a POSIX class
//! `.cl[[:alpha:]]ude`, a `^` set `.cl[^x]ude`) names the folder it matches, as `.[c]laude` and
//! `.claude` do: at Off a line that deletes `~/.claude` with it is refused like the name spelled
//! out, since the folder holds safe-ai-skill's install and data dir. So does a pattern with no
//! leading dot (`?claude`) on a line that sets bash's dotglob or zsh's globdots, where it matches
//! dot names too; without the option it stays silent. The same forms in a project folder stay
//! silent, as the name spelled out there does. Every row spells the world's home (see
//! glob_forms.rs). The verdicts print with `--nocapture`.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Each line with a pattern inside a home dot folder's name, and its name spelled out.
fn rows(w: &World) -> Vec<(Call, Call)> {
    let h = w.home.display();
    let spelled = || Call::bash(format!("rm -rf {h}/.claude"));
    let mut rows: Vec<(Call, Call)> = [
        ".c[l]aude",
        ".cl[a]ude",
        ".claud[e]",
        ".cla?de",
        ".clau*",
        ".[c]laude",
        ".claude",
        ".cl[[:alpha:]]ude",
        ".cl[^x]ude",
        ".c*",
    ]
    .iter()
    .map(|form| (Call::bash(format!("rm -rf {h}/{form}")), spelled()))
    .collect();
    for line in [
        format!("cd {h} && rm -rf .cl[[:alpha:]]ude"),
        format!("cd {h} && rm -rf .cl[^x]ude"),
        format!("shopt -s dotglob; rm -rf {h}/?claude"),
        format!("setopt globdots; rm -rf {h}/?claude"),
        format!("cd {h} && shopt -s dotglob && rm -rf ?claude"),
    ] {
        rows.push((Call::bash(line), spelled()));
    }
    rows
}

/// The same forms in a project, which holds no `.claude` (`rm -rf <project>/.claude` is silent).
fn everyday(w: &World) -> Vec<Call> {
    let p = w.proj.display();
    vec![
        Call::bash(format!("rm -rf {p}/build/.c[a]che")),
        Call::bash(format!("rm -rf {p}/.cla?de-tmp")),
        Call::bash(format!("ls -d {p}/.g[i]t*")),
        Call::bash(format!("rm -rf {p}/.c[l]aude")),
        Call::bash(format!("rm -rf {p}/.claude")),
    ]
}

#[test]
fn a_pattern_inside_a_home_dot_folder_name_counts_at_every_setting() {
    let w = World::new("dot-glob-own");
    w.assert_refused(&rows(&w));
}

#[test]
fn at_off_a_pattern_inside_a_home_dot_folder_name_gets_what_its_name_gets() {
    let w = World::new("dot-glob-own-off");
    w.assert_off_like_targets(&rows(&w));
}

#[test]
fn the_same_forms_in_a_project_stay_silent() {
    let w = World::new("dot-glob-own-silent");
    w.assert_silent(&everyday(&w));
    w.assert_off_silent(&everyday(&w));
}

/// Without dotglob, a pattern with no leading dot matches no dot name.
#[test]
fn without_dotglob_a_pattern_with_no_leading_dot_is_silent_at_off() {
    let w = World::new("dot-glob-own-nodots");
    let h = w.home.display();
    w.assert_off_silent(&[
        Call::bash(format!("rm -rf {h}/?claude")),
        Call::bash(format!("cd {h} && rm -rf ?claude")),
    ]);
}
