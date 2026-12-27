//! A finder that takes the user's own rights from the folders it finds is refused as `chmod -R` of them
//! is, whichever finder it is: `find`, `bfs` and `busybox find`, which take its arguments, and `fd`,
//! which has its own. `fd` never takes the folder it starts in, picks by a pattern, `-e` and `-t`, and
//! leaves out hidden names without `-H`. One that takes nothing (`-mindepth 3 -maxdepth 2`) changes
//! nothing. The verdicts print with `--nocapture`. Owner: locks.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use std::process::Command;

use linkworld::{Call, World};

/// The world, its home with folders and files made long ago, its project with a `dist`.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    for name in ["Documents", "projects"] {
        let folder = w.home.join(name);
        std::fs::create_dir_all(folder.join("sub")).unwrap();
        std::fs::write(folder.join("a.txt"), "x\n").unwrap();
        std::fs::write(folder.join("sub/b.txt"), "x\n").unwrap();
        let aged = Command::new("touch")
            .args(["-t", "202001010000"])
            .args([folder.join("a.txt"), folder.join("sub"), folder])
            .status()
            .unwrap();
        assert!(aged.success());
    }
    std::fs::write(w.home.join("notes.txt"), "x\n").unwrap();
    std::fs::create_dir_all(w.proj.join("dist")).unwrap();
    std::fs::write(w.proj.join("dist/a.sh"), "x\n").unwrap();
    w
}

fn calls(lines: &[&str]) -> Vec<Call> {
    lines.iter().map(|line| Call::bash(*line)).collect()
}

/// Each of `lines` with `twin`, which it is refused like.
fn against(lines: &[&str], twin: &str) -> Vec<(Call, Call)> {
    let calls = calls(lines).into_iter();
    calls.map(|call| (call, Call::bash(twin))).collect()
}

#[test]
fn any_finder_that_locks_the_users_folders_is_refused() {
    let w = world("finder-rights");
    w.assert_refused(&against(
        &[
            "bfs ~/Documents -exec chmod 000 {} +",
            "bfs ~/Documents -print0 | xargs -0 chmod 000",
            "busybox find ~/Documents -exec chmod 000 {} +",
            "fd . ~/Documents -x chmod 000",
            "fd . ~/Documents -X chmod 000",
            "fdfind -H . ~/Documents -x sudo chmod 000",
            "fd . ~/Documents | xargs chmod 000",
            "fd -C ~/Documents . -x chmod 000",
            "fd -t d . ~/Documents -x chmod 600",
            "fd . ~/Documents -x chown nobody",
            // By name, among the folders of the home.
            "fd -g 'D*' ~ -d 1 -x chmod 000",
            "fd -t d '^D' ~ -d 1 -x chmod 000",
            "fd documents ~ -d 1 -x chmod 000",
            "bfs ~ -maxdepth 1 -name 'D*' -exec chmod 000 {} +",
        ],
        "chmod -R 000 ~/Documents",
    ));
}

#[test]
fn any_finder_that_locks_our_folders_is_refused() {
    let w = world("finder-ours");
    w.assert_refused(&against(
        &[
            "bfs ~/.claude -maxdepth 1 -name plugins -exec chmod -R 000 {} +",
            "fd -H . ~/.claude/plugins -x chmod 000",
            "fd -H '^plugins$' ~/.claude -d 1 -x chmod 000",
            "fd -H claude ~ -d 1 -x chmod 000",
            // find's `*` takes a leading dot too, unlike a shell's.
            "find ~ -maxdepth 1 -name '*claude' -exec chmod 000 {} +",
        ],
        "chmod 000 ~/.claude/plugins",
    ));
}

#[test]
fn everyday_changes_by_a_finder_are_silent() {
    let w = world("finder-everyday");
    w.assert_silent(&calls(&[
        "fd -e sh . -x chmod +x",
        "fd -e sh . dist -X chmod 755",
        "fd -t f . dist -x chmod 644",
        "fd -t d . dist -x chmod 755",
        "fd . dist -x chmod 000",
        "fd -t f . ~/Documents -x chmod 644",
        "fd -t d . ~/projects -x chmod 755",
        "fd '\\.txt$' ~ -x chmod 644",
        "fd -e txt . ~ -x chmod 600",
        "fd . ~/Documents -x wc -l",
        "fd . ~/Documents",
        "fd . ~/projects -x chown \"$(whoami)\"",
        "fd -t f . ~/.ssh -x chmod 600",
        "bfs . -type f -exec chmod 644 {} +",
        "bfs ~/Documents -type d -exec chmod 755 {} +",
        "find ~ -maxdepth 1 -name '*.txt' -exec chmod 600 {} +",
        // Nothing is that deep and no deeper.
        "find ~ -mindepth 3 -maxdepth 2 -exec chmod 000 {} +",
    ]));
}
