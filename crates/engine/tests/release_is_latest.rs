//! Which release GitHub calls the latest decides what safeai.sh/install.sh installs.
//! scripts/release-is-latest.sh, which the release workflow runs, says whether the new one is it: with a
//! `gh` that cannot answer it stops, since an error taken for "no release yet" would make a patch to an
//! older line the latest. Each case runs the real script with a `gh` that prints what the real one was
//! seen to print (gh 2.87.3): nothing is fetched.

#![cfg(unix)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use common::TempDir;

/// Exit status, standard output and standard error for `tag` with a `gh` that prints `out` and `err` and
/// ends with `code`.
fn run(tag: &str, out: &str, err: &str, code: i32) -> (Option<i32>, String, String) {
    let dir = TempDir::new("release-is-latest");
    let gh = dir.path().join("gh");
    let print = |text: &str, to: &str| match text {
        "" => String::new(),
        text => format!("printf '%s\\n' '{text}' >&{to}\n"),
    };
    let body = format!(
        "#!/bin/sh\n[ \"$*\" = 'release view --json tagName --jq .tagName' ] || exit 9\n{}{}exit {code}\n",
        print(out, "1"),
        print(err, "2")
    );
    std::fs::write(&gh, body).unwrap();
    std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::var("PATH").unwrap();
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/release-is-latest.sh"
    );
    let ran = Command::new("/bin/sh")
        .arg(script)
        .arg(tag)
        .env("PATH", format!("{}:{path}", dir.path().display()))
        .output()
        .unwrap();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_string();
    (ran.status.code(), text(&ran.stdout), text(&ran.stderr))
}

#[test]
fn the_newest_version_is_the_latest_and_an_older_lines_patch_is_not() {
    for (tag, latest, want) in [
        ("v1.3.13", "v1.3.12", "true"),
        ("v1.3.10", "v1.3.9", "true"),
        ("v1.4.0", "v1.3.13", "true"),
        ("v1.3.13", "v1.3.13", "true"),
        ("v1.3.14", "v1.4.0", "false"),
        ("v1.3.9", "v1.3.13", "false"),
    ] {
        let (code, out, err) = run(tag, latest, "", 0);
        assert_eq!((code, out.as_str()), (Some(0), want), "{tag}: {err}");
    }
    let (code, out, err) = run("v1.0.0", "", "release not found", 1);
    assert_eq!((code, out.as_str()), (Some(0), "true"), "{err}");
}

#[test]
fn a_gh_that_cannot_answer_stops_the_release() {
    for said in [
        "HTTP 401: Bad credentials (https://api.github.com/repos/o/r/releases/latest)",
        "HTTP 502: Bad Gateway (https://api.github.com/repos/o/r/releases/latest)",
        "error connecting to api.github.com",
        "HTTP 403: rate limited, release not found",
        "",
    ] {
        let (code, out, err) = run("v1.3.14", "", said, 1);
        assert_eq!((code, out.as_str()), (Some(1), ""), "{said}: {err}");
        assert!(err.contains(said), "{said}: {err}");
    }
    let (code, out, err) = run("v1.3.14", "", "", 0);
    assert_eq!((code, out.as_str()), (Some(1), ""), "{err}");
}
