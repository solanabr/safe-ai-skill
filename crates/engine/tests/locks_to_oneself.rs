//! For the lock guard. Giving a folder of the user's to the user takes nothing away: `chown` to what
//! `whoami`, `id -un` or `id -u` prints, to `$USER`, or to a variable of the line that holds one of them
//! stays silent, as with the name spelled out. An owner that a file or a command may give, another one,
//! and a line that may give those names another meaning are refused as before; one that nothing sets is
//! no lock (`locks_by_unknown_modes.rs`). After `cd "$(git rev-parse --show-toplevel)"` the line is in
//! the project, so a folder named from there is the project's, not the home's of the same name. The
//! verdicts print with `--nocapture`. Owner: locks.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use std::process::Command;

use linkworld::{Call, World};

/// The world, its home with `Documents`, and `projects`, `src` and `docs` made long ago, its project
/// with a `Documents`, a `src` and a `docs` of its own; `d.txt` there holds the home's path. Only
/// macOS lets `touch` move a folder's birth back: on Linux the last three stay new, so the guard lets
/// them go, and the rows to refuse name `Documents`, which it keeps at any age.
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
    for name in ["Documents", "src", "docs"] {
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

/// Windows gives the user's name as `USERNAME`, with neither `USER` nor `LOGNAME`, and a name may
/// have a dot in it, which `chown` also takes for the start of a group.
#[test]
fn the_name_windows_gives_is_the_users_own() {
    let named = |tag: &str, user: &str, username: &str| {
        world(tag)
            .with_env("USER", user)
            .with_env("LOGNAME", user)
            .with_env("USERNAME", username)
    };
    let nobody = || Call::bash("chown -R nobody ~/Documents");
    let refused = |lines: &[&str]| -> Vec<(Call, Call)> {
        let rows = calls(lines).into_iter();
        rows.map(|call| (call, nobody())).collect()
    };
    let w = named("locks-username", "", "jo.doe");
    w.assert_silent(&calls(&[
        "chown -R jo.doe ~/Documents",
        "chown -R jo.doe:staff ~/projects",
        "chown -R \"$USERNAME\" ~/Documents",
        "chown -R \"$(whoami)\" ~/Documents",
        "install -d -o jo.doe ~/Documents",
    ]));
    w.assert_refused(&refused(&[
        "chown -R jo ~/Documents",
        "chown -R doe ~/Documents",
        "USERNAME=nobody; chown -R \"$USERNAME\" ~/Documents",
    ]));
    // Where the system gives `USER`, that is the name.
    let w = named("locks-username-beside", "jo.doe", "nobody");
    w.assert_silent(&calls(&["chown -R jo.doe ~/Documents"]));
    w.assert_refused(&refused(&[
        "chown -R nobody:staff ~/Documents",
        "chown -R \"$USERNAME\" ~/Documents",
    ]));
}

#[test]
fn giving_a_folder_to_another_owner_is_refused() {
    let w = world("locks-to-others");
    let twin = || Call::bash("chown -R nobody ~/Documents");
    let rows: Vec<(Call, Call)> = calls(&[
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
        "cd \"$(git rev-parse --show-toplevel)\" && chmod -R a-w Documents",
    ]));
    w.assert_refused(&[(
        Call::bash("cd \"$(cat d.txt)\" && chmod -R a-w Documents"),
        Call::bash("chmod -R a-w ~/Documents"),
    )]);
}

/// A `find` that hardens the keys or our data gets what the same change typed gets, and a file named
/// by parts that name nothing is not the root: `chmod 644 "$A/$B"`.
#[test]
fn everyday_changes_of_rights_stay_silent() {
    let w = world("locks-everyday-rights");
    let calls = calls(&[
        "find ~/.ssh -type f -exec chmod 600 {} +",
        "find ~/.ssh -type d -exec chmod 700 {} +",
        "find ~/.claude/plugins/data -type f -exec chmod 600 {} +",
        "chmod 600 ~/.ssh/id_ed25519",
        "chmod 644 \"$SG_A/$SG_B\"",
        "chmod 600 \"$SG_A/$SG_B\"",
        "chmod 755 \"$SG_A/$SG_B\" \"$SG_C/$SG_D\"",
        "find \"$SG_A/$SG_B\" -type f -exec chmod 644 {} +",
    ]);
    w.assert_silent(&calls);
    w.assert_off_silent(&calls);
}

/// What locks the user out stays refused, by a `find` too.
#[test]
fn a_find_that_takes_a_folders_rights_stays_refused() {
    let w = world("locks-find-takes");
    let rows = [
        ("find ~/.ssh -type f -exec chmod 000 {} +", "chmod -R 000"),
        ("find ~/.ssh -type d -exec chmod 600 {} +", "chmod -R 600"),
        ("find ~/.ssh -exec chmod 600 {} +", "chmod -R 600"),
        ("chmod -R 600 ~/.ssh", "chmod -R 600"),
        ("chmod -R 000 \"$SG_A/$SG_B\"", "chmod -R 000"),
        (
            "find ~/.claude/plugins/cache -type f -exec chmod 644 {} +",
            "chmod -R 000",
        ),
    ];
    let rows: Vec<(Call, Call)> = rows
        .iter()
        .map(|(line, change)| {
            let spelled = Call::bash(format!("{change} ~/Documents"));
            (Call::bash(*line), spelled)
        })
        .collect();
    w.assert_refused(&rows);
}
