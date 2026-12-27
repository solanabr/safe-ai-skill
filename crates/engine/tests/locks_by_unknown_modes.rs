//! A mode, an owner or a flag that nothing in sight sets is no lock: `chmod -R "$MODE" ~/projects`,
//! `chmod "$1" ~/Documents` stay silent, as on 1.3.12. One that the line shows counts, as a variable, a
//! default or what a function is given (`MODE=000; chmod "$MODE" ~/Documents`). One that a file gives
//! (`"$(cat mode.txt)"`) may be anything, so it counts where the folder counts at any age, and not on one
//! that is the user's only by its age. A `find` by a name that is not shown takes files, where its mode
//! takes nothing that a file needs. The verdicts print with `--nocapture`. Owner: locks.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use std::process::Command;

use linkworld::{Call, World};

/// The world, its home with `Documents` and a `projects` made long ago (on macOS: Linux lets no program
/// move a folder's birth back, so there it stays new and counts for nothing).
fn world(tag: &str) -> World {
    let w = World::new(tag);
    for name in ["Documents", "projects"] {
        let folder = w.home.join(name);
        std::fs::create_dir_all(folder.join("sub")).unwrap();
        std::fs::write(folder.join("sub/a.txt"), "x\n").unwrap();
        let aged = Command::new("touch")
            .args(["-t", "202001010000"])
            .args([folder.join("sub"), folder])
            .status()
            .unwrap();
        assert!(aged.success());
    }
    std::fs::write(w.proj.join("mode.txt"), "755\n").unwrap();
    w
}

fn calls(lines: &[&str]) -> Vec<Call> {
    lines.iter().map(|line| Call::bash(*line)).collect()
}

fn refused(w: &World, lines: &[&str]) {
    let rows = calls(lines).into_iter();
    let twin = || Call::bash("chmod 000 ~/Documents");
    w.assert_refused(&rows.map(|call| (call, twin())).collect::<Vec<_>>());
}

#[test]
fn a_mode_or_an_owner_that_nothing_sets_is_no_lock() {
    let w = world("locks-unset-modes");
    w.assert_silent(&calls(&[
        "chmod -R \"$MODE\" ~/projects",
        "chmod \"$1\" ~/Documents",
        "chmod $MODE ~/Documents",
        "chmod \"u+$R\" ~/Documents",
        "MODE=${MODE:-755}; chmod -R \"$MODE\" ~/Documents",
        "MODE=$1; chmod \"$MODE\" ~/Documents",
        "for m in 755 700; do chmod \"$m\" ~/Documents; done",
        "fix() { chmod -R \"$1\" ~/Documents; }; fix 755",
        "find ~/projects -type d -exec chmod \"$MODE\" {} +",
        "find ~/Documents -type d -print0 | xargs -0 chmod \"$MODE\"",
        "fd -t d . ~/projects -x chmod \"$MODE\"",
        "install -d -m \"$MODE\" ~/Documents",
        "rsync -a --chmod=\"$MODE\" src/ ~/Documents/",
        "setfacl -R -m \"u::$P\" ~/Documents",
        "chflags \"$FLAGS\" ~/Documents",
        "chflags 0 ~/Documents",
        "chown -R \"$OWNER\" ~/Documents",
        "chown -R \"$OWNER:$GROUP\" ~/projects",
        "chown -R \":$GROUP\" ~/Documents",
        "chown -R :\"$(cat mode.txt)\" ~/Documents",
        "chown -R \"$(whoami)\":\"$(cat mode.txt)\" ~/Documents",
        "install -d -o \"$OWNER\" ~/Documents",
        // The names are not shown, the mode locks no file.
        "find ~/projects -name \"$1\" -exec chmod 644 {} +",
        "find ~/Documents -name \"$X*\" -exec chmod 644 {} +",
        "find ~/Documents -name \"$(cat mode.txt)\" -exec chmod 644 {} +",
        "fd \"$1\" ~/projects -x chmod 644",
        // Of a folder that is the user's by its age.
        "chmod -R \"$(cat mode.txt)\" ~/projects",
        "chown -R \"$(cat mode.txt)\" ~/projects",
        "python3 -c \"import os,sys; os.chmod(os.path.expanduser('~/projects'), int(sys.argv[1], 8))\" 755",
    ]));
}

/// Where a path starts at `/` only because nothing sets its first variable, a later one is empty too:
/// `v$VERSION` is not the `/var` that holds the home here (on macOS).
#[test]
fn a_path_that_nothing_roots_is_no_folder_of_the_systems() {
    let w = world("locks-unrooted");
    let lines = calls(&[
        "chmod -R 000 \"$PREFIX/v$VERSION\"",
        "chmod 000 \"${PREFIX}/v${VERSION}\"",
        "chown -R nobody \"$PREFIX/v$VERSION\"",
        "find \"$PREFIX/v$VERSION\" -exec chmod 000 {} +",
        "D=\"$PREFIX/v$VERSION\"; chmod -R 000 \"$D\"",
    ]);
    w.assert_silent(&lines);
    w.assert_off_silent(&lines);
    refused(
        &w,
        &[
            "chmod -R 000 \"$A/$B\"",
            "D=\"$A/$B\"; chmod -R 000 \"$D\"",
            "chmod -R 000 ~/D$X",
        ],
    );
}

#[test]
fn a_mode_or_an_owner_the_line_shows_or_a_file_gives_counts() {
    let w = world("locks-shown-modes");
    refused(
        &w,
        &[
            "MODE=000; chmod -R \"$MODE\" ~/Documents",
            "chmod -R \"${MODE:-000}\" ~/Documents",
            "MODE=000; [ -n \"$X\" ] && MODE=755; chmod \"$MODE\" ~/Documents",
            "if [ -d x ]; then MODE=755; else MODE=000; fi; chmod \"$MODE\" ~/Documents",
            "for m in 755 000; do chmod \"$m\" ~/Documents; done",
            "fix() { chmod -R \"$1\" ~/Documents; }; fix 000",
            "chmod -R \"u-w,$REST\" ~/Documents",
            "MODE=000; install -d -m \"$MODE\" ~/Documents",
            "chflags 2 ~/Documents",
            "OWNER=nobody; chown -R \"$OWNER\" ~/Documents",
            "chown -R \"nobody:$GROUP\" ~/Documents",
            "chown -R nobody:\"$(id -gn)\" ~/Documents",
            // What the hook's environment has for a name is not what a file on the line gives it.
            ". ./env.sh; chown -R \"$USER\" ~/Documents",
            "while read -r USER; do chown -R \"$USER\" ~/Documents; done < mode.txt",
            "chmod -R \"$(cat mode.txt)\" ~/Documents",
            "MODE=$(cat mode.txt); chmod \"$MODE\" ~/Documents",
            "MODE=755; [ -n \"$X\" ] && MODE=$(cat mode.txt); chmod \"$MODE\" ~/Documents",
            "M=000; [ -n \"$X\" ] && M=755; MODE=$M; chmod \"$MODE\" ~/Documents",
            "read -r MODE < mode.txt; chmod \"$MODE\" ~/Documents",
            "source mode.sh; chmod \"$MODE\" ~/Documents",
            "chown -R \"$(cat mode.txt)\" ~/Documents",
            "chmod \"$(cat mode.txt)\" ~/.claude",
            "chmod -R \"$(cat mode.txt)\" ~",
            "find ~/Documents -name \"$X*\" -exec chmod 000 {} +",
            "find ~/Documents -type d -exec chmod 644 {} +",
            "fd . ~/Documents -x chmod 000",
        ],
    );
}
