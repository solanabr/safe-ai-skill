//! A redirect's target that is no file is not read as one (decision 368b): the descriptor `2>&1`
//! copies, one `2>&-` closes or `2>&3-` moves, and the word that ends a here-document. In a folder
//! the line makes, which may lead anywhere, `(cd plugins/safe-ai-skill/bin && make 2>&1)` was
//! refused for a file named `1`. A redirect there to a file with a name of ours (`key`) is refused as
//! before, and in the installed plugin's own folder one to any file, `1` too. Another file of a
//! checkout that has our plugin's source folder is a contributor's (tests/work_on_our_own_repository.rs),
//! as on v1.3.12. The verdicts print with `--nocapture`. Owners: context/shell.rs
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
const NO_FILE: &[&str] = &[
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
];

/// Redirects to a file whose name any project may have.
const ANY_FILE: &[&str] = &[
    "echo x > 1",
    "echo x > note",
    "echo x >& note",
    "echo x &> note",
];

/// Redirects to a file with a name of ours.
const OUR_FILE: &[&str] = &["echo x >> key", "echo x > key 2>&1", "cat < key 2>&1"];

#[test]
fn a_descriptor_or_a_delimiter_is_no_file() {
    let w = World::new("descriptors");
    let quiet: Vec<Call> = NO_FILE.iter().chain(ANY_FILE).copied().map(made).collect();
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
}

#[test]
fn a_file_of_ours_is_refused_as_before() {
    let w = World::new("descriptors-files");
    let spelled = || Call::bash(format!("cat {}/key", w.data.display()));
    let in_a_made_folder = OUR_FILE.iter().map(|command| (made(command), spelled()));
    let bin = w.plugin_root.join("bin");
    let installed = ANY_FILE.iter().chain(OUR_FILE).map(|command| {
        let line = format!(
            "git checkout -q main && (cd {} && {command})",
            bin.display()
        );
        (Call::bash(line), spelled())
    });
    w.assert_refused(&in_a_made_folder.chain(installed).collect::<Vec<_>>());
}
