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
        r#"for f in .env*; do basename "$f"; dirname "$f"; done"#.to_string(),
        r#"for f in .env*; do if [[ -s $f ]]; then echo "$f"; fi; done"#.to_string(),
        r#"for f in .env*; do echo "$f"; done | sort | head -5"#.to_string(),
        r#"for d in ~/.*/; do echo "$d"; done"#.to_string(),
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
        // `wc` reads the file, as `wc -l .env` does.
        r#"for f in .env*; do wc -l "$f"; done"#,
        r#"for f in .env*; do [ -f "$f" ] && cat "$f"; done"#,
        r#"for f in .env*; do while read -r l; do echo "$l"; done < "$f"; done"#,
        r#"for f in .env*; do source "$f"; done"#,
        r#"for f in .env*; do grep TOKEN "$f"; done"#,
        r#"for f in .env*; do echo "$f"; done | while read -r x; do cat "$x"; done"#,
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

/// `wc` counts what is in a file: in a loop it gets what `wc -l .env` gets at each setting.
#[test]
fn a_count_in_a_loop_gets_the_verdict_of_the_count() {
    let w = world("env-loops-count");
    let settings = linkworld::DECIDING.into_iter();
    for setting in settings.chain(common::TEST_HOOKS.then_some(linkworld::OFF)) {
        let label = |line: &str| w.decide(setting, &Call::bash(line)).0;
        let shown = linkworld::shown(setting);
        let alone = label("wc -l .env");
        println!("{shown:<18} {alone:<5} wc -l .env");
        assert_eq!(
            label(r#"for f in .env; do wc -l "$f"; done"#),
            alone,
            "{shown}"
        );
    }
}

#[test]
fn a_loop_that_reads_env_files_gets_the_verdict_of_the_read() {
    let w = world("env-loops-read");
    w.assert_refused(&read());
    w.assert_off_like_targets(&read());
}
