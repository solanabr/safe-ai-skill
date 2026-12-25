//! Making a FIFO or a node named as an env file (`mkfifo fifo.env`, `mknod fifo.env p`) reads
//! nothing, as `touch fifo.env` does not, so it is judged as `touch` is: silent at every setting,
//! no more than the env-write rule gives a write of it. A read of the same file stays refused. The
//! verdicts print with `--nocapture`. Owner: creddump.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Node makers on an env-named file in the project, with `touch` beside them.
fn makers(w: &World) -> Vec<Call> {
    let p = w.proj.display();
    [
        format!("cd {p} && touch fifo.env"),
        format!("cd {p} && mkfifo fifo.env"),
        format!("cd {p} && mkfifo -m 600 fifo.env"),
        format!("cd {p} && mknod fifo.env p"),
        format!("cd {p} && mkfifo .env.local && ls -l .env.local"),
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn making_a_node_named_as_an_env_file_is_judged_as_touch() {
    let w = World::new("env-node-makers");
    w.assert_silent(&makers(&w));
}

#[test]
fn at_off_making_a_node_named_as_an_env_file_stays_silent() {
    let w = World::new("env-node-makers-off");
    w.assert_off_silent(&makers(&w));
}

#[test]
fn reading_the_env_file_is_still_refused() {
    let w = World::new("env-node-makers-read");
    let p = w.proj.display();
    let read = Call::bash(format!("cd {p} && mkfifo fifo.env && cat fifo.env"));
    let twin = Call::bash(format!("cd {p} && cat fifo.env"));
    w.assert_refused(&[(read, twin)]);
}
