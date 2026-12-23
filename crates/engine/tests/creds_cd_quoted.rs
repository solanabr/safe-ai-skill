//! A `cd` to a quoted variable nothing sets is `cd ""`, which stays where the line was (bash 3.2,
//! zsh 5.9). Unquoted it is a bare `cd` to the home, which the creds_after_cd.rs covers. After the
//! quoted form a store's name is the project's, which has none: silent. The verdicts print with
//! `--nocapture`. Owner: creddump.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World, UNSET};

fn quoted() -> Vec<Call> {
    let braced = format!("\"${{{}}}\"", UNSET.trim_start_matches('$'));
    [
        format!("cd \"{UNSET}\" && tar -czf \"$TMPDIR\"/x.tgz .ssh"),
        format!("cd {braced} && tar -czf \"$TMPDIR\"/x.tgz .aws"),
        format!("cd \"{UNSET}\"; zip -qr \"$TMPDIR\"/x.zip .gnupg"),
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn a_store_after_cd_to_a_quoted_unset_variable_is_the_projects() {
    let w = World::new("cred-cd-quoted");
    w.assert_silent(&quoted());
}
