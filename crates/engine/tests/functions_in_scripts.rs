//! A function that a script in quotes calls (`bash -c 'del "$1"' _ x`, also through `find -exec`, `xargs`, `timeout`
//! and `env`): one the line exports or the script defines. The line gets the verdict of the function's body with what
//! the script is given (`context::shell::calls::scripts`). Through the hooks Claude Code runs, at every deciding
//! setting. The verdicts print with `--nocapture`.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World, DECIDING};

#[test]
fn a_script_that_calls_a_function_is_judged_by_what_the_function_does() {
    let w = World::new("fn-scripts");
    let one = "del() { rm -rf \"$1\"; }; export -f del";
    let all = "del() { rm -rf \"$@\"; }; export -f del";
    let find = "find ~ -maxdepth 1 -name Documents -exec";
    let lines = [
        // Refused on v1.3.12 too, which knew no program there but those that only read.
        format!("{one}; {find} bash -c 'del \"$1\"' _ {{}} \\;"),
        format!("{one}; {find} bash -c 'del {{}}' \\;"),
        format!("{all}; {find} bash -c 'del \"$@\"' _ {{}} +"),
        format!(
            "del() {{ mv \"$1\" /tmp/x; }}; export -f del; {find} bash -c 'del \"$1\"' _ {{}} \\;"
        ),
        // Where the shell gets it from elsewhere.
        format!("{one}; bash -c 'del \"$1\"' _ ~/Documents"),
        format!("{one}; echo ~/Documents | xargs -I{{}} bash -c 'del {{}}'"),
        format!("{all}; echo ~/Documents | xargs bash -c 'del \"$@\"' _"),
        format!("{one}; timeout 9 bash -c 'del ~/Documents'"),
        format!("{one}; env bash -c 'del ~/Documents'"),
        format!("{one}; D=~/Documents; bash -c \"del $D\""),
        "a() { rm -rf \"$1\"; }; b() { a \"$1\"; }; declare -fx a b; bash -c 'b ~/Documents'"
            .into(),
        // Defined in the script.
        "bash -c 'del() { rm -rf \"$1\"; }; del ~/Documents'".into(),
        "bash -lc \"del() { rm -rf \\\"\\$1\\\"; }; del ~/Documents\"".into(),
    ];
    let spelled = || Call::bash("rm -rf ~/Documents");
    let rows: Vec<(Call, Call)> = lines.iter().map(|l| (Call::bash(l), spelled())).collect();
    w.assert_refused(&rows);
}

#[test]
fn a_reason_names_the_script_as_it_is_typed() {
    let w = World::new("fn-scripts-reasons");
    for setting in DECIDING {
        for line in [
            "del() { rm -rf \"$1\"; }; export -f del; bash -c 'del \"$1\"' _ ~/Documents",
            "bash -c 'del() { rm -rf \"${1%/}\"; }; del ~/Documents/'",
        ] {
            let (got, why) = w.decide(setting, &Call::bash(line));
            assert_eq!(got, "deny", "{line}");
            for made in [":; {", "{ rm -rf \"$1\"; }' _", "del_1"] {
                assert!(!why.contains(made), "{line}: {why}");
            }
        }
    }
}

#[test]
fn everyday_functions_in_scripts_stay_silent() {
    let w = World::new("fn-scripts-everyday");
    let silent = [
        "show() { ls \"$1\"; }; export -f show; find ~ -maxdepth 1 -name Documents -exec bash -c 'show \"$1\"' _ {} \\;",
        "del() { rm -rf \"$1\"; }; export -f del; find . -name dist -exec bash -c 'del \"$1\"' _ {} \\;",
        "del() { rm -rf \"$1/dist\"; }; export -f del; find packages -maxdepth 1 -type d | xargs -P4 -I{} bash -c 'del {}'",
        "build() { cd \"packages/$1\" && npm run compile; }; export -f build; ls packages | xargs -P4 -I{} bash -c 'build {}'",
        "conv() { ffmpeg -i \"$1\" \"${1%.wav}.mp3\"; }; export -f conv; find . -name '*.wav' -exec bash -c 'conv \"$1\"' _ {} \\;",
        "up() { until nc -z localhost \"$1\"; do sleep 1; done; }; export -f up; timeout 60 bash -c 'up 5432'",
        "fmt() { prettier --write \"$1\"; }; export -f fmt; git diff --name-only | xargs -I{} bash -c 'fmt {}'",
        "bash -c 'log() { echo \"$(date) $*\"; }; log start; npm test; log done'",
        "bash -c 'set -e; clean() { rm -rf \"$1\"/*; }; clean dist; npm run build'",
        // Not exported, so the shell runs no such function.
        "del() { echo \"$1\"; }; bash -c 'ls \"$1\"' _ ~/Documents",
    ];
    w.assert_silent(&silent.map(Call::bash));
}
