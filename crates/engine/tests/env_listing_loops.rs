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

/// Env files whose names one command prints and another reads, by every way a name goes from one to the
/// other.
fn read_by_name() -> Vec<Call> {
    [
        r#"for f in $(ls .env*); do cat $f; done"#,
        r#"for f in $(find . -name '.env*'); do cat "$f"; done"#,
        r#"ls .env* | while read -r f; do cat "$f"; done"#,
        "ls .env* | xargs cat",
        "ls .env* | sort | head -1 | xargs -I{} cat {}",
        "ls .env* | xargs -I{} sh -c 'cat {}'",
        "ls .env* | parallel cat",
        "cat $(ls .env*)",
        "cat `ls .env*`",
        r#"F=$(ls .env* | head -1); cat "$F""#,
        r#"while read -r f; do cat "$f"; done < <(ls .env*)"#,
        r#"mapfile -t L < <(ls .env*); cat "${L[@]}""#,
        r#"for f in $(ls .env*); do while read -r l; do echo "$l"; done < "$f"; done"#,
        r#"for f in $(ls */.env); do head -3 "$f"; done"#,
        "find . -name .env | xargs grep TOKEN",
        "find . -name '.env*' -print0 | xargs -0 cat",
        r#"for f in $(fd -H '^\.env'); do cat "$f"; done"#,
        r"ls -a | grep '^\.env' | xargs cat",
        r"git ls-files | grep '\.env' | xargs cat",
        "git ls-files '.env*' | xargs cat",
        "rg --files --hidden -g '.env*' | xargs head -2",
        r#"cat "$(realpath .env)""#,
        "export $(cat $(ls .env) | xargs)",
    ]
    .map(Call::bash)
    .to_vec()
}

/// Lines that list, count or test env files, or that read files no env file is among.
fn named_only() -> Vec<Call> {
    [
        r#"for f in $(ls .env*); do echo "$f"; done"#,
        r#"for f in $(ls .env*); do [ -f "$f" ] && echo "has $f"; done"#,
        r#"for f in $(ls .env*); do git check-ignore "$f"; done"#,
        "ls .env* | wc -l",
        "ls .env* | xargs -n1 basename",
        r#"ls .env* | while read -r f; do echo "$f"; done"#,
        r#"N=$(ls .env* | wc -l); head -n "$N" README.md"#,
        "ls .env* | wc -l; git ls-files src | xargs cat",
        r#"ls .env*; while read -r f; do cat "$f"; done < names.txt"#,
        r#"for f in $(ls .env* | grep example); do cat "$f"; done"#,
        r#"for f in $(ls .env.example); do cat "$f"; done"#,
        "find . -name '*.ts' -not -name '.env*' | xargs cat",
        r"ls -a | grep -v '^\.env' | xargs cat",
        "find . -name '.env*' -exec ls -la {} +",
        r#"[ -n "$(ls .env* 2>/dev/null)" ] && echo yes"#,
        r#"git commit -m "$(echo update .env handling)""#,
        r#"D=$(dirname "$(realpath .env)"); cat "$D/README.md""#,
        r"fd -H '^\.env'",
        r"fd -H '^\.env' | wc -l",
        "git ls-files '.env*'",
        "git ls-files --error-unmatch .env",
        "git check-ignore -v .env",
        "rg --files -g '!.env*' | xargs cat",
    ]
    .map(Call::bash)
    .to_vec()
}

/// At each setting, `cat .env`'s own verdict: silent at Relaxed, refused at Medium and High.
#[test]
fn env_files_read_by_a_name_another_command_prints_get_the_verdict_of_the_read() {
    let w = world("env-names-read");
    let settings = linkworld::DECIDING.into_iter();
    let mut wrong = Vec::new();
    for setting in settings.chain(common::TEST_HOOKS.then_some(linkworld::OFF)) {
        let shown = linkworld::shown(setting);
        let want = w.verdict(setting, &Call::bash("cat .env"));
        println!("{shown:<18} {want:<5} cat .env");
        for call in read_by_name() {
            let (got, why) = w.decide(setting, &call);
            println!("{shown:<18} {got:<5} {call}");
            if got != want {
                wrong.push(format!("{shown}: {call} is `{got}`, not `{want}`: {why}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn env_files_that_are_only_named_stay_silent() {
    let w = world("env-names-only");
    w.assert_silent(&named_only());
    w.assert_off_silent(&named_only());
}

/// What a search looks for is text, however it spells it; the files it looks in count.
#[test]
fn a_search_term_that_looks_like_an_env_file_is_text() {
    let w = world("env-search-terms");
    let terms = [
        r"git grep -n 'process\.env'",
        "git grep -n 'process.env'",
        r"git grep -n '\.env' -- src",
        r"git grep -l '\.env' HEAD",
        r"git grep -n --and -e '\.env' -e foo",
        r"git grep -C 3 '\.env'",
        r"git grep --no-index -n '\.env' src",
        r"git -C src grep '\.env'",
        r"grep -rn -e '\.env' src",
        r"grep '\.env' src/lib.rs",
        r"rg -e '\.env' src",
        r"rg '\.env' src",
        r"git grep -l '\.env' | xargs sed -n 1p",
        r#"git grep -n '\.env' "$DIR""#,
        r#"D=src; git grep -n '\.env' $D"#,
        r#"git grep -n '\.env' "$(git rev-parse --show-toplevel)""#,
    ]
    .map(Call::bash);
    w.assert_silent(&terms);
    w.assert_off_silent(&terms);
    let mut wrong = Vec::new();
    for setting in linkworld::DECIDING {
        let shown = linkworld::shown(setting);
        let want = w.verdict(setting, &Call::bash("cat .env"));
        for line in [
            "git grep -n TOKEN .env",
            "git grep -n TOKEN -- .env",
            "git grep -e TOKEN .env",
            "git grep -n '' .env",
            r"git grep -n '\.env' -- .env",
            r"git grep --no-index -n '\.env' .env",
            "git grep -f .env",
            r"grep -e '\.env' .env",
            "grep -f .env README.md",
            r"rg -e '\.env' .env",
            // Another word may turn out to be the pattern's option.
            "A='-e .'; git grep .env $A",
            r#"A=-e.; git grep .env "$A""#,
            r#"git grep .env "$(cat opts.txt)""#,
        ] {
            let got = w.verdict(setting, &Call::bash(line));
            println!("{shown:<18} {got:<5} {line}");
            if got != want {
                wrong.push(format!("{shown}: {line} is `{got}`, not `{want}`"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A finder's own delete is one, as `rm` is.
#[test]
fn env_files_a_finder_deletes_get_the_verdict_of_the_delete() {
    let w = world("env-names-deleted");
    for setting in linkworld::DECIDING {
        let label = |line: &str| w.decide(setting, &Call::bash(line)).0;
        let shown = linkworld::shown(setting);
        let alone = label("rm .env");
        println!("{shown:<18} {alone:<5} rm .env");
        assert_eq!(label("find . -name .env -delete"), alone, "{shown}");
    }
}

#[test]
fn a_loop_that_reads_env_files_gets_the_verdict_of_the_read() {
    let w = world("env-loops-read");
    w.assert_refused(&read());
    w.assert_off_like_targets(&read());
}
