//! A command that a launcher runs (`flock`, `strace`, `watch`, `script`, `fakeroot`, `tmux new`, `parallel`)
//! gets the verdict it gets typed: a delete, a move or a lock of a personal folder is refused, and everyday
//! commands stay silent. Through the hooks Claude Code runs, at every deciding setting.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

fn against(target: &str, lines: &[&str]) -> Vec<(Call, Call)> {
    let row = |line: &&str| (Call::bash(*line), Call::bash(target));
    lines.iter().map(row).collect()
}

#[test]
fn a_command_behind_a_launcher_is_refused_as_typed() {
    let w = World::new("launched");
    w.assert_refused(&against(
        "rm -rf ~/Documents",
        &[
            "flock l rm -rf ~/Documents",
            "flock -w 5 /tmp/l /bin/rm -rf ~/Documents",
            "flock --timeout 5 /tmp/l nice rm -rf ~/Documents",
            "flock -n /tmp/l rsync -a --delete empty/ ~/Documents/",
            "flock l $SUDO rm -rf ~/Documents",
            "for d in ~/Documents; do flock l rm -rf \"$d\"; done",
            "strace -f -o out.txt rm -rf ~/Documents",
            "watch -n 5 rm -rf ~/Documents",
            "script -q /dev/null rm -rf ~/Documents",
            "fakeroot -- rm -rf ~/Documents",
            "taskset -c 0,1 rm -rf ~/Documents",
            "systemd-run --user --unit x rm -rf ~/Documents",
            "tmux new -d -s x rm -rf ~/Documents",
            "screen -dmS x rm -rf ~/Documents",
        ],
    ));
    w.assert_refused(&against(
        "mv ~/Documents /tmp/x",
        &["flock l mv ~/Documents /tmp/x"],
    ));
    w.assert_refused(&against(
        "chmod -R 000 ~/Documents",
        &["strace chmod -R 000 ~/Documents"],
    ));
}

#[test]
fn what_parallel_runs_is_refused_as_typed() {
    let w = World::new("launched-parallel");
    w.assert_refused(&against(
        "rm -rf ~/Documents",
        &[
            "parallel rm -rf ::: ~/Documents",
            "parallel -j 4 rm -rf {} ::: dist ~/Documents",
            "parallel rm -rf {1} ::: ~/Documents",
            "parallel 'rm -rf {}' ::: ~/Documents",
            "parallel rm -rf ~/{} ::: Documents Desktop",
            "parallel mv {} /tmp/x ::: ~/Documents",
            "echo ~/Documents | parallel rm -rf",
            "printf '%s\\n' 'rm -rf ~/Documents' | parallel",
            "ls -d ~/D* | parallel rm -rf {}",
            "find ~ -maxdepth 1 -name 'D*' | parallel rm -rf",
        ],
    ));
}

#[test]
fn everyday_commands_behind_a_launcher_are_silent() {
    let w = World::new("launched-everyday");
    let silent = [
        "flock /tmp/l npm run build",
        "flock -n 9 || exit 1",
        "flock /tmp/l rm -rf dist",
        "watch -n 5 ls dist",
        "watch -d 'ls -l dist'",
        "strace -f ./app",
        "strace -o rm ls -l",
        "strace -e trace=file ls ~/Documents",
        "script -q log.txt npm test",
        "fakeroot make install DESTDIR=out",
        "tmux new -d -s web npm run dev",
        "tmux new -s rm",
        "screen -S web -X quit",
        "systemd-run --user --unit web npm start",
        "ls src/*.rs | entr -r cargo test",
        "cargo watch -x test",
        "parallel gzip ::: *.log",
        "parallel rm -rf {}/dist ::: app src",
        "parallel mv {} ~/Documents/ ::: *.pdf",
        "parallel echo rm -rf ::: ~/Documents",
        "ls *.pdf | parallel mv {} /tmp/",
        "find . -name '*.log' | parallel rm -f",
    ];
    w.assert_silent(&silent.map(Call::bash));
}
