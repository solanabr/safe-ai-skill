//! A value the line gives and reads by another way than its name is judged as spelled out: a positional
//! parameter (`set -- a b; rm -rf "${@:2}"`, `shift`), the variable that another one names (`${!N}`,
//! zsh's `${(P)N}`), and the words of a list that hold a substitution, as far as a cut leaves text the
//! line spells. A parameter that comes from outside (a script's own `$1`) says nothing, as before.
//! Owner: the parser's `with_positional`, linevalues.rs's `through_names`.

#![cfg(unix)]

mod common;
mod linevars;
mod linkworld;

use linevars::{age_home, pairs};
use linkworld::{Call, World};

/// The home, or a folder of it, reached through a positional parameter.
fn positional(home: &str) -> Vec<(Call, Call)> {
    let spelled = format!("rm -rf {home}");
    let folder = format!("rm -rf {home}/Documents");
    let rows = [
        ("set -- ~; rm -rf \"$1\"", &spelled),
        ("set -- ~; rm -rf \"$@\"", &spelled),
        ("set -- x ~; rm -rf \"${@:2}\"", &spelled),
        ("set -- x ~ y; rm -rf \"${@:2:1}\"", &spelled),
        ("set -- x ~; rm -rf \"${*:2}\"", &spelled),
        ("set -- x ~; rm -rf \"${@: -1}\"", &spelled),
        ("set -- x ~; rm -rf \"${@:(-1)}\"", &spelled),
        ("set -- x ~; rm -rf \"${!#}\"", &spelled),
        ("set -- x ~; rm -rf \"${@:$#}\"", &spelled),
        ("set -- x ~; N=2; rm -rf \"${@:$N}\"", &spelled),
        ("set -- ~; rm -rf \"$1\"/Documents", &folder),
        ("set -- ~ Documents; rm -rf \"$1/$2\"", &folder),
        ("set -- ~; rm -rf \"${1}/Documents\"", &folder),
        ("set -- \"$HOME\"; rm -rf \"$1/Documents\"", &folder),
        ("set -- ~/x; rm -rf \"${1%/x}\"", &spelled),
        ("set -- a ~/Documents/x; rm -rf \"${2%/*}\"", &folder),
        ("set -- x ~; shift; rm -rf \"$1\"", &spelled),
        ("set -- x y ~; shift 2; rm -rf \"$1\"", &spelled),
        ("set -- x ~; shift && rm -rf \"$1\"", &spelled),
        (
            "set -- x ~; [ -n \"$X\" ] && shift; rm -rf \"$1\"",
            &spelled,
        ),
        ("set -- ~ x; (shift); rm -rf \"$1\"", &spelled),
        (
            "set -- a ~; while [ $# -gt 0 ]; do rm -rf \"$1\"; shift; done",
            &spelled,
        ),
        ("set -- a ~; for d; do rm -rf \"$d\"; done", &spelled),
        (
            "set -- a ~; for d in \"$@\"; do rm -rf \"$d\"; done",
            &spelled,
        ),
        ("set -- ~; D=\"$1\"; rm -rf \"$D\"", &spelled),
        ("sh -c 'rm -rf \"${@:2}\"' _ x ~", &spelled),
        ("sh -c 'shift; rm -rf \"$1\"' _ x ~", &spelled),
        ("bash -c 'rm -rf \"$1/Documents\"' _ ~", &folder),
    ];
    pairs(&rows.map(|(line, twin)| (line, twin.clone())))
}

/// Through a variable that another one names.
fn named(home: &str) -> Vec<(Call, Call)> {
    let spelled = format!("rm -rf {home}");
    let folder = format!("rm -rf {home}/Documents");
    let rows = [
        ("D=~; N=D; rm -rf \"${!N}\"", &spelled),
        ("N=HOME; rm -rf \"${!N}\"", &spelled),
        ("N=HOME; rm -rf \"${!N}/Documents\"", &folder),
        ("D=~/Documents/x; N=D; rm -rf \"${!N%/*}\"", &folder),
        ("D=~; N=D; rm -rf \"${(P)N}\"", &spelled),
        ("N=HOME; rm -rf ${(P)N}/Documents", &folder),
        ("for N in OLDPWD HOME; do rm -rf \"${!N}\"; done", &spelled),
        (
            "A=(\"$HOME/x/$(cat s.txt)\"); rm -rf \"${A[0]%%/x*}\"",
            &spelled,
        ),
        (
            "A=(\"$HOME/x/$(cat s.txt)\"); rm -rf \"${A[@]%%/x*}\"",
            &spelled,
        ),
    ];
    pairs(&rows.map(|(line, twin)| (line, twin.clone())))
}

/// Everyday lines, and parameters that come from outside.
fn ordinary() -> Vec<Call> {
    [
        "set -- dist build; rm -rf \"$@\"",
        "set -- dist build out; rm -rf \"${@:2}\"",
        "set -- app dist; shift; rm -rf \"$1\"",
        "set -- app; rm -rf \"$1/dist\"",
        "set -- app site; for d in \"$@\"; do (cd \"$d\" && npm test); done",
        "set -- a b; while [ $# -gt 0 ]; do echo \"$1\"; shift; done",
        "set -- app ~/projects; cp -r \"$1\" \"$2/\"",
        "set -euo pipefail; rm -rf dist",
        "rm -rf \"$1/dist\"",
        "shift; rm -rf \"$1/dist\"",
        "set -- $(git ls-files '*.md'); shift; wc -l \"$@\"",
        "awk '{print $1}' data.txt; set -- a; echo \"$1\"",
        "for v in PORT NODE_ENV; do [ -n \"${!v}\" ] || echo \"$v is missing\"; done",
        "OUT=dist; N=OUT; rm -rf \"${!N}\"",
        "echo \"use \\${!N} to read it\"",
        "FILES=(\"dist/app-$(cat VERSION).tgz\" dist/b.tgz); rm -f \"${FILES[@]}\"",
        "FILES=(\"dist/app-$(cat VERSION).tgz\"); cp a.tgz \"${FILES[0]%.tgz}.bak\"",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn a_positional_parameter_is_judged_as_the_word_it_holds() {
    let w = World::new("line-names-positional");
    age_home(&w);
    let rows = positional(&w.home.to_string_lossy());
    w.assert_refused(&rows);
    w.assert_off_like_targets(&rows);
}

#[test]
fn a_variable_that_another_one_names_is_judged_as_its_value() {
    let w = World::new("line-names-named");
    age_home(&w);
    let rows = named(&w.home.to_string_lossy());
    w.assert_refused(&rows);
    w.assert_off_like_targets(&rows);
}

#[test]
fn everyday_parameters_and_names_stay_silent() {
    let w = World::new("line-names-ordinary");
    w.assert_silent(&ordinary());
    w.assert_off_silent(&ordinary());
}
