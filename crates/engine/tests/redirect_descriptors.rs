//! A redirect's target that is no file is not read as one (decision 368b): the descriptor `2>&1`
//! copies, one `2>&-` closes or `2>&3-` moves, and the word that ends a here-document. In a folder
//! the line makes, which may lead anywhere, `(cd plugins/safe-ai-skill/bin && make 2>&1)` was
//! refused for a file named `1`. A redirect to a real file there is refused as before, one named
//! `1` too. The verdicts print with `--nocapture`. Owners: context/shell.rs
//! ([`Redirection::is_descriptor`]), gates/tamper.rs (reached_through_links).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// `command` in a folder the project does not have yet, on a line that could make it.
fn made(command: &str) -> Call {
    Call::bash(format!(
        "git checkout -q main && (cd plugins/safe-ai-skill/bin && {command})"
    ))
}

/// Redirects that open no file of that name.
fn no_file() -> Vec<Call> {
    [
        "echo x",
        "echo x 2>&1",
        "shasum -a 256 -c SHA256SUMS 2>&1 | tail -6",
        "echo x >&2",
        "echo x 1>&2 2>&3",
        "echo x 2>&-",
        "echo x 2>&3-",
        "make test >/dev/null 2>&1",
        "cat <&3",
        "cat >/dev/null <<KEY\nhi\nKEY\n",
        "cat >/dev/null <<-'session'\nhi\nsession\n",
    ]
    .map(made)
    .to_vec()
}

/// Redirects to a file there, each beside the same in the project itself.
fn files() -> Vec<(Call, Call)> {
    [
        "echo x > 1",
        "echo x > note",
        "echo x >& note",
        "echo x &> note",
        "echo x >> key",
        "echo x > key 2>&1",
        "cat < key 2>&1",
    ]
    .map(|command| (made(command), Call::bash("echo x")))
    .to_vec()
}

#[test]
fn a_descriptor_or_a_delimiter_is_no_file() {
    let w = World::new("descriptors");
    w.assert_silent(&no_file());
    w.assert_off_silent(&no_file());
}

#[test]
fn a_file_in_a_folder_the_line_makes_is_refused_as_before() {
    let w = World::new("descriptors-files");
    w.assert_refused(&files());
}
