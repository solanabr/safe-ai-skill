//! A loop over env files that only lists their names reads none of them: `for f in .env*; do echo
//! $f; done` is as silent as `ls .env*`. A loop that hands a file to a program that shows it, or
//! sends the names on to one, keeps the verdict of that read. The verdicts print with
//! `--nocapture`. Owner: creddump.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

fn world(tag: &str) -> World {
    let w = World::new(tag);
    for name in [".env", ".env.local", ".gitignore"] {
        std::fs::write(w.proj.join(name), "TOKEN=x\n").unwrap();
    }
    w
}

fn listed(w: &World) -> Vec<Call> {
    let p = w.proj.display();
    [
        "for f in .env*; do echo $f; done".to_string(),
        r#"for f in .[a-z]*; do ls "$f"; done"#.to_string(),
        format!(r#"cd {p} && for f in .[a-z]*; do echo "$f"; done"#),
        r#"for f in .env .env.local; do [ -f "$f" ] && echo "has $f"; done"#.to_string(),
        r#"for f in .env*; do wc -l "$f"; done"#.to_string(),
        r#"for f in .env*; do test -e "$f" || printf '%s missing\n' "$f"; done"#.to_string(),
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

fn read() -> Vec<(Call, Call)> {
    [
        r#"for f in .env*; do cat "$f"; done"#,
        r#"for f in .env*; do echo "$(cat "$f")"; done"#,
        "for f in .env*; do echo $f; done | xargs cat",
        "for f in .env*; do echo $f; head -2 $f; done",
        r#"for f in .env*; do echo "$(<$f)"; done"#,
        "for f in .env*; do echo $f; done > names; cat $(cat names)",
    ]
    .into_iter()
    .map(|line| (Call::bash(line), Call::bash("cat .env")))
    .collect()
}

#[test]
fn a_loop_that_only_lists_env_files_stays_silent() {
    let w = world("env-loops");
    w.assert_silent(&listed(&w));
    w.assert_off_silent(&listed(&w));
}

#[test]
fn a_loop_that_reads_env_files_gets_the_verdict_of_the_read() {
    let w = world("env-loops-read");
    w.assert_refused(&read());
    w.assert_off_like_targets(&read());
}
