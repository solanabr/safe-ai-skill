//! `git rm --cached` takes a file out of the index, leaves it where it is and prints its name: an env file
//! it names is not read. Without `--cached` it deletes the file, as `rm` does. Through the hooks Claude Code
//! runs, at every deciding setting.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World, DECIDING};

fn world(tag: &str) -> World {
    let w = World::new(tag);
    for name in [".env", ".env.local", "app/.env"] {
        let path = w.proj.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "API_KEY=x\n").unwrap();
    }
    w
}

#[test]
fn an_env_file_leaves_the_index_silently() {
    let w = world("git-rm-cached");
    let silent = [
        "git rm --cached .env",
        "git rm --cached --ignore-unmatch .env",
        "git rm -r --cached --quiet .env .env.local app/.env",
        "git rm --cached .env*",
        "git rm --cached '.env*'",
        "git rm --cached -- .env",
        "git -C app rm --cached .env",
        "cd app && git rm --cached .env",
        "git rm --cached .env && echo .env >> .gitignore && git commit -m 'untrack env file'",
        "git ls-files | head; git rm --cached .env",
        "sh -c 'git rm --cached .env'",
        "git submodule foreach 'git rm --cached .env || true'",
    ];
    w.assert_silent(&silent.map(Call::bash));
}

#[test]
fn without_cached_it_deletes_the_file_as_rm_does() {
    let w = world("git-rm");
    for (line, typed) in [
        ("git rm .env", "rm .env"),
        ("git rm -f .env", "rm -f .env"),
        ("git rm -rf .env app/.env", "rm -rf .env app/.env"),
        ("git -C app rm -f .env", "cd app && rm -f .env"),
    ] {
        for setting in DECIDING {
            let want = w.verdict(setting, &Call::bash(typed));
            let (said, why) = w.decide(setting, &Call::bash(line));
            assert_eq!(said, want, "{} {line}: {why}", linkworld::shown(setting));
        }
    }
}

/// A command that reads the file is no `git rm`, and neither is one that takes its paths out of it: git
/// prints a line of it that names no file.
#[test]
fn a_read_beside_it_stays_one() {
    let w = world("git-rm-read");
    let row = |line: &str| (Call::bash(line), Call::bash("cat .env"));
    w.assert_as_strict(&[
        row("git rm --cached .env; cat .env"),
        row("git rm --cached --pathspec-from-file=.env"),
        row("git rm --cached --pathspec-from-file .env"),
        row("git show HEAD:.env; git rm --cached .env"),
    ]);
}
