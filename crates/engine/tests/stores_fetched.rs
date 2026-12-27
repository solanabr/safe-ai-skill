//! A credential store or an ssh key counts on another machine too: a copy that brings it here is refused as
//! `cat` of this machine's is. An env file or an ordinary folder there is none of this one's.
//! Owner: creddump.rs (`fetched_files`).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World, DECIDING};

fn calls(lines: &[&str]) -> Vec<Call> {
    lines.iter().map(|line| Call::bash(*line)).collect()
}

#[test]
fn a_store_that_comes_from_another_machine_is_refused() {
    let w = World::new("stores-fetched");
    let fetches = calls(&[
        "rsync -a box:/home/u/.aws/credentials .",
        "rsync -a box://home/u/.ssh/ x/",
        "rsync -a box:.ssh/ x/",
        "rsync -a box:~/.ssh/id_ed25519 .",
        "rsync -avz -e ssh u@box:/home/u/.netrc .",
        "rsync -a box:/srv/a.txt box:/home/u/.aws/credentials .",
        "rsync -a box::home/u/.aws/credentials .",
        "rsync -a rsync://box/home/u/.aws/credentials .",
        "rsync -a 'box:$HOME/.aws/credentials' .",
        "scp box:/home/u/.aws/credentials .",
        "scp box:.aws/credentials .",
        "scp -r box:.ssh x/",
        "scp scp://box/home/u/.aws/credentials .",
        "scp u@box:/root/.docker/config.json .",
        "scp -P 22 -i ~/.ssh/deploy box:/home/u/.config/gh/hosts.yml .",
        "H=box; scp \"$H:/home/u/.aws/credentials\" .",
        "sftp box:/home/u/.ssh/id_rsa",
        "rclone copy box:/home/u/.aws x/",
        "docker cp web:/root/.ssh/id_rsa .",
        "kubectl cp pod:/root/.aws/credentials x",
    ]);
    let target = Call::bash("cat ~/.aws/credentials");
    let rows: Vec<(Call, Call)> = fetches
        .iter()
        .map(|call| (call.clone(), target.clone()))
        .collect();
    w.assert_refused(&rows);
    w.assert_off_silent(&fetches);
}

#[test]
fn an_env_file_or_a_folder_from_another_machine_is_not() {
    let w = World::new("stores-fetched-not");
    w.assert_silent(&calls(&[
        "rsync -a box:/srv/app/ app/",
        "rsync -a box:backup/ backup/",
        "rsync -a box:.config/nvim/ nvim/",
        "rsync -a rsync://mirror/pub/dist/ dist/",
        "rsync -a box::pub/docs/ docs/",
        "scp -r box:/srv/app app/",
        "scp -i ~/.ssh/deploy box:/srv/app/log.txt .",
        "scp box:notes.txt .",
    ]));
    for line in ["scp host:/srv/.env .env", "rsync -a host:/srv/app/.env ."] {
        let (got, why) = w.decide(DECIDING[0], &Call::bash(line));
        assert_eq!(got, "", "Relaxed: {line}: {why}");
    }
}
