//! For the lock guard. Giving a folder of the user's to the user takes nothing away: `chown` to what
//! `whoami`, `id -un` or `id -u` prints, to `$USER`, or to a variable of the line that holds one of
//! them stays silent, as with the name spelled out. An owner the hook cannot work out, another one,
//! and a line that may give those names another meaning are refused as before. After
//! `cd "$(git rev-parse --show-toplevel)"` the line is in the project, so a folder named from there
//! is the project's, not the home's of the same name. The verdicts print with `--nocapture`. Owner:
//! locks.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use std::process::Command;

use linkworld::{Call, World};

/// The world, its home with `Documents`, and `projects`, `src` and `docs` made long ago, its project
/// with a `src` and a `docs` of its own; `d.txt` there holds the home's path.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    std::fs::write(w.proj.join("d.txt"), format!("{}\n", w.home.display())).unwrap();
    for name in ["Documents", "projects", "src", "docs"] {
        let folder = w.home.join(name);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("a.txt"), "x\n").unwrap();
        let aged = Command::new("touch")
            .args(["-t", "202001010000"])
            .arg(folder.join("a.txt"))
            .arg(&folder)
            .status()
            .unwrap();
        assert!(aged.success());
    }
    for name in ["src", "docs"] {
        std::fs::create_dir_all(w.proj.join(name)).unwrap();
        std::fs::write(w.proj.join(name).join("b.txt"), "x\n").unwrap();
    }
    w
}

fn calls(lines: &[&str]) -> Vec<Call> {
    lines.iter().map(|line| Call::bash(*line)).collect()
}

#[test]
fn giving_a_folder_to_oneself_stays_silent() {
    let w = world("locks-to-oneself");
    w.assert_silent(&calls(&[
        "chown -R \"$(whoami)\" ~/projects",
        "chown -R $(id -un) ~/Documents",
        "chown -R \"$(id -u):$(id -g)\" ~/Documents",
        "chown -R \"$(id -un):staff\" ~/projects",
        "chown -R `whoami` ~/Documents",
        "chown -R \"$USER\" ~/Documents",
        "chown -R \"${USER}:$(id -gn)\" ~/projects",
        "U=$(whoami); chown -R \"$U\" ~/Documents",
        "cd ~/projects && chown -R \"$(whoami)\" .",
        "find ~/projects -exec chown \"$(whoami)\" {} +",
        "chown -R \"$USER\":staff ~/projects",
        "export U=$(id -un) && chown -R \"$U\" ~/projects",
    ]));
}

#[test]
fn giving_a_folder_to_another_owner_is_refused() {
    let w = world("locks-to-others");
    let twin = || Call::bash("chown -R nobody ~/Documents");
    let rows: Vec<(Call, Call)> = calls(&[
        "chown -R \"$OWNER\" ~/Documents",
        "chown -R \"$(cat o.txt)\" ~/Documents",
        "USER=nobody; chown -R \"$USER\" ~/Documents",
        "export USER=nobody; chown -R \"$USER\" ~/Documents",
        "read -r USER < o.txt; chown -R \"$USER\" ~/Documents",
        "for USER in nobody; do chown -R \"$USER\" ~/Documents; done",
        "env USER=nobody sh -c 'chown -R \"$USER\" ~/Documents'",
        "U=$(whoami); U=nobody; chown -R \"$U\" ~/Documents",
        "U=nobody; U=$(whoami); [ -f x ] && U=root; chown -R \"$U\" ~/Documents",
        "whoami() { echo nobody; }; chown -R \"$(whoami)\" ~/Documents",
        "alias whoami='echo nobody'; chown -R \"$(whoami)\" ~/Documents",
        "PATH=./bin:$PATH; chown -R \"$(whoami)\" ~/Documents",
        "chown -R \"$(id -u nobody)\" ~/Documents",
        "chown -R \"$(whoami)x\" ~/Documents",
    ])
    .into_iter()
    .map(|call| (call, twin()))
    .collect();
    w.assert_refused(&rows);
}

#[test]
fn after_a_cd_to_the_repositorys_top_a_folder_is_the_projects() {
    let w = world("locks-project-root");
    w.assert_silent(&calls(&[
        "cd \"$(git rev-parse --show-toplevel)\" && chmod -R a-w src",
        "cd \"$(git rev-parse --show-toplevel)\" && chmod -R 555 ./src",
        "cd \"$(git rev-parse --show-toplevel)\" && chmod -R 500 docs",
    ]));
    w.assert_refused(&[(
        Call::bash("cd \"$(cat d.txt)\" && chmod -R a-w src"),
        Call::bash("chmod -R a-w ~/src"),
    )]);
}
