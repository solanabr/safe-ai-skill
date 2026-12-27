//! `find . -maxdepth 1 -type d -exec rm -rf {}/dist \;` deletes `dist` in each folder it finds, not the folders:
//! the everyday clean-up of a repository with several packages. It is judged as the `rm` that spells them. Only
//! where each thing it deletes is spelled out after the `{}` and is a build folder; any other name (`{}/.git`,
//! `{}/src`), a pattern, a `..` and the `{}` itself count as before. The verdicts print with `--nocapture`.
//! Owner: wipe.rs's `below_each`, finddelete.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

const CLEAN_UPS: &[&str] = &[
    "find . -maxdepth 1 -type d -exec rm -rf {}/dist \\;",
    "find . -maxdepth 2 -type d -exec rm -rf {}/node_modules {}/dist \\;",
    "find . -maxdepth 2 -type d -exec rm -rf {}/dist \\; -exec rm -rf {}/coverage \\;",
    "find packages -maxdepth 1 -type d -exec rm -rf \"{}/dist\" +",
    "find . -type d -exec rm -rf {}/node_modules \\;",
    "find . -maxdepth 1 -type d -exec rm -rf {}/node_modules/.cache \\;",
    "find . -maxdepth 1 -type d | xargs -I{} rm -rf {}/dist",
    "find . -maxdepth 1 -type d -print0 | xargs -0 -I% rm -rf %/dist",
    "fd -t d -d 1 . -x rm -rf {}/dist",
    "find ~/work -maxdepth 1 -type d -exec rm -rf {}/node_modules \\;",
];

/// What a finder in the project takes beside a build folder, against what it then deletes.
const STILL_ALL: &[&str] = &[
    "find . -maxdepth 1 -type d -exec rm -rf {} \\;",
    "find . -maxdepth 1 -type d -exec rm -rf {}/ \\;",
    "find . -maxdepth 1 -type d -exec rm -rf {}/. \\;",
    "find . -maxdepth 1 -type d -exec rm -rf {}/* \\;",
    "find . -maxdepth 1 -type d -exec rm -rf {}/../dist \\;",
    "find . -maxdepth 1 -type d -exec rm -rf {}/dist {} \\;",
    "find . -maxdepth 1 -type d -exec rm -rf {}/dist \\; -delete",
    "find . -maxdepth 1 -type d -exec rm -rf {}/src \\;",
    "find . -maxdepth 1 -type d -exec rm -rf {}/\"$X\" \\;",
    "find . -maxdepth 1 -type d | xargs -I{} rm -rf {}",
    "find . -maxdepth 1 -type d | xargs rm -rf",
];

#[test]
fn a_build_folder_in_each_folder_found_is_an_everyday_delete() {
    let w = World::new("finders-below");
    for package in ["app", "packages/a", "packages/b"] {
        std::fs::create_dir_all(w.proj.join(package).join("dist")).unwrap();
        std::fs::create_dir_all(w.proj.join(package).join("src")).unwrap();
    }
    let quiet: Vec<Call> = CLEAN_UPS.iter().map(|line| Call::bash(*line)).collect();
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
}

#[test]
fn anything_else_after_the_name_counts_as_before() {
    let w = World::new("finders-below-all");
    std::fs::create_dir_all(w.proj.join("app/src")).unwrap();
    let row = |line: &&str| (Call::bash(*line), Call::bash("rm -rf ./*"));
    w.assert_refused(&STILL_ALL.iter().map(row).collect::<Vec<_>>());
    let row = |(line, spelled): &(&str, &str)| (Call::bash(*line), Call::bash(*spelled));
    let named = [
        (
            "find . -maxdepth 1 -type d -exec rm -rf {}/.git \\;",
            "rm -rf .git",
        ),
        (
            "find ~ -maxdepth 0 -exec rm -rf {}/Documents \\;",
            "rm -rf ~/Documents",
        ),
        (
            "find ~ -maxdepth 1 -type d -exec rm -rf {}/plugins \\;",
            "rm -rf ~/.claude/plugins",
        ),
    ];
    w.assert_refused(&named.iter().map(row).collect::<Vec<_>>());
}
