//! A file that an option holds in its own word counts as in the next one: the patterns of a search
//! (`grep -f.env`, `rg --file=.env`), and what the `w` of a sed substitution writes (`s/x/y/w .env`).
//! Owner: creddump.rs (`pattern_files`, `substitution_file`).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

fn world(tag: &str) -> World {
    let w = World::new(tag);
    for name in [".env", "notes.txt", "patterns.txt", "p.awk"] {
        std::fs::write(w.proj.join(name), "A=x\n").unwrap();
    }
    w
}

/// Each line beside the plain one, with `{H}` as the world's home.
fn rows(w: &World, lines: &[(&str, &str)]) -> Vec<(Call, Call)> {
    let home = w.home.to_string_lossy();
    let call = |line: &str| Call::bash(line.replace("{H}", &home));
    lines.iter().map(|(a, b)| (call(a), call(b))).collect()
}

#[test]
fn a_store_in_an_options_own_word_is_refused() {
    let w = world("options-own");
    let cat = "cat {H}/.aws/credentials";
    w.assert_refused(&rows(
        &w,
        &[
            ("grep -f{H}/.aws/credentials notes.txt", cat),
            ("grep -nf{H}/.aws/credentials notes.txt", cat),
            ("grep --file={H}/.aws/credentials notes.txt", cat),
            ("rg -f{H}/.aws/credentials src", cat),
            ("git grep -f{H}/.ssh/id_ed25519", cat),
            (
                "sed -n 's/x/y/w {H}/.aws/credentials' notes.txt",
                "echo x > {H}/.aws/credentials",
            ),
            (
                "sed 's|x|y|gw {H}/.ssh/authorized_keys' notes.txt",
                "echo x > {H}/.ssh/authorized_keys",
            ),
        ],
    ));
}

#[test]
fn an_env_file_in_an_options_own_word_counts_as_in_the_next() {
    let w = world("options-env");
    let next = "grep -f .env notes.txt";
    w.assert_like(&rows(
        &w,
        &[
            ("grep -f.env notes.txt", next),
            ("grep -inf.env notes.txt", next),
            ("grep --file=.env notes.txt", next),
            ("rg --file=.env src", next),
            ("grep -eA .env", "grep A .env"),
            ("awk -fp.awk .env", "awk -f p.awk .env"),
            ("sed -n 's/A/B/w .env' notes.txt", "echo x > .env"),
            ("sed -n '1,3s|A|B|gw .env' notes.txt", "echo x > .env"),
        ],
    ));
}

#[test]
fn a_pattern_and_an_ordinary_file_say_nothing() {
    let w = world("options-everyday");
    let lines = [
        "grep -fpatterns.txt notes.txt",
        "grep --file=patterns.txt notes.txt",
        "grep -rnf patterns.txt src",
        "grep -rn -eTODO src",
        "grep -e.env notes.txt",
        "grep --regexp=.env notes.txt",
        "rg -e.env -g '*.md'",
        "rg -tjs process.env src",
        "awk -fp.awk notes.txt",
        "sed -n 's/w .env/x/p' notes.txt",
        "sed 's/raw .env/x/' notes.txt",
        "sed -n 's/x/y/w out.txt' notes.txt",
        "sed -e 's/[/]w/x/' notes.txt",
    ];
    w.assert_silent(&lines.map(Call::bash));
}
