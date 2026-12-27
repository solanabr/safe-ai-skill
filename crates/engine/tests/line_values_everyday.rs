//! The reading of a line's own variable values must leave everyday loops alone. A `for` loop over
//! more than four paths reads none of them past the cap; where one of the paths has a dot folder or
//! a word the secret-read guards keep (`projects`, `plugins`, `history`, `token`), the line must not
//! be asked about for that alone: listing, counting or reading ordinary files of a project or the
//! home, a repository's `.github` workflows, `~/projects/*` checkouts, dotfiles by `ls -l`, and
//! caches by `du -sh` stay silent at every setting. A loop over the project's env files is decided
//! as the same files spelled out. The verdicts print with `--nocapture`. Owner: `gates::linevalues`
//! and shellcmd.rs's line-values verdict.

#![cfg(unix)]

mod common;
mod linevars;
mod linkworld;

use linevars::{age_home, pairs};
use linkworld::{Call, World};

/// The world, with a project's usual folders and files.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    for dir in [
        ".github/workflows",
        ".vscode",
        ".idea",
        ".husky",
        ".devcontainer",
        "docs",
        "packages/a",
        "packages/plugins",
        "src",
    ] {
        std::fs::create_dir_all(w.proj.join(dir)).unwrap();
    }
    for file in [".env", ".env.local", ".env.dev", ".env.test", ".env.prod"] {
        std::fs::write(w.proj.join(file), "A=1\n").unwrap();
    }
    w
}

/// Everyday loops over more than four paths, one of them with a dot folder or a guarded word.
fn everyday_loops() -> Vec<Call> {
    [
        "for p in ~/projects/a1 ~/projects/a2 ~/projects/a3 ~/projects/a4 ~/projects/a5; do git -C \"$p\" status; done",
        "for f in docs/a.md docs/b.md docs/c.md docs/d.md docs/history.md; do wc -l \"$f\"; done",
        "for f in .github/workflows/a.yml .github/workflows/b.yml .github/workflows/c.yml .github/workflows/d.yml .github/workflows/e.yml; do cat \"$f\"; done",
        "for d in ~/.config/a ~/.config/b ~/.config/c ~/.config/d ~/.config/e; do ls \"$d\"; done",
        "for p in packages/a packages/b packages/c packages/d packages/plugins; do ls \"$p\"; done",
        "for d in .vscode .idea .github .husky .devcontainer; do ls \"$d\"; done",
        "for f in a/token.ts b/token.ts c/token.ts d/token.ts e/token.ts; do wc -l \"$f\"; done",
        "for f in .eslintrc .prettierrc .editorconfig .gitignore .npmrc; do test -f \"$f\" && echo \"$f\"; done",
        "for d in ~/.cache ~/.npm ~/.cargo ~/.rustup ~/.local; do du -sh \"$d\"; done",
        "for f in ~/.zshrc ~/.bashrc ~/.profile ~/.gitconfig ~/.vimrc; do ls -l \"$f\"; done",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn everyday_loops_past_four_values_stay_silent() {
    let w = world("values-everyday");
    w.assert_silent(&everyday_loops());
    w.assert_off_silent(&everyday_loops());
}

#[test]
fn a_loop_over_the_env_files_is_decided_as_the_files_spelled_out() {
    let w = world("values-env");
    w.assert_like(&[(
        Call::bash("for f in .env .env.local .env.dev .env.test .env.prod; do cat \"$f\"; done"),
        Call::bash("cat .env .env.local .env.dev .env.test .env.prod"),
    )]);
}

/// A value that a subshell, a substitution or a script of its own gives a variable ends with it: outside, the
/// line's own value counts. In it, or where it stays, it is judged as spelled out.
#[test]
fn a_value_ends_with_the_shell_it_is_set_in() {
    let w = world("values-that-end");
    age_home(&w);
    let within = [
        "(d=~/Documents; du -sh \"$d\")",
        "x=$(d=~/Documents; du -sh \"$d\")",
        "x=`d=~/Documents; du -sh \"$d\"`",
        "bash -c 'd=~/Documents; du -sh \"$d\"'",
        "cat <(d=~/Documents; du -sh \"$d\")",
        "(export d=~/Documents; du -sh \"$d\")",
        "(for d in ~/Documents ~/Music; do du -sh \"$d\"; done)",
        "(cd src && d=~/Documents && du -sh \"$d\")",
    ];
    let silent: Vec<Call> = within
        .iter()
        .map(|shell| Call::bash(format!("d=dist; {shell}; rm -rf \"$d\"")))
        .chain([Call::bash(
            "(d=~/Documents; du -sh \"$d\"); rm -rf \"$d\"/*.log",
        )])
        .collect();
    let folder = format!("rm -rf {}/Documents", w.home.to_string_lossy());
    let refused: Vec<(&str, String)> = [
        "{ d=~/Documents; }; rm -rf \"$d\"",
        "(d=~/Documents; rm -rf \"$d\")",
        "d=~/Documents; (d=dist); rm -rf \"$d\"",
        "d=~/Documents; (cd src && d=dist; rm -rf \"$d\"); ls \"$d\"",
        "d=dist; (d=~/Documents; x=$(rm -rf \"$d\")); ls \"$d\"",
        "d=dist; if true; then d=~/Documents; fi; rm -rf \"$d\"",
        // A text that looks like a statement is none of the shell's, and what it prints may come out.
        "export $(echo d=~/Documents); rm -rf \"$d\"",
        "d=$(d=~/Documents; echo \"$d\"); rm -rf \"$d\"",
    ]
    .into_iter()
    .map(|line| (line, folder.clone()))
    .collect();
    w.assert_silent(&silent);
    w.assert_refused(&pairs(&refused));
}
