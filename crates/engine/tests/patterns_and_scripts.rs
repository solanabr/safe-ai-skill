//! A pattern that typed code fills in with file names (`glob("~/.a?s/credentials")`, Perl's `<~/.aw*/*>`) is read as
//! `cat` of it, where the code opens what it finds. A script of `sed` is text, but for the files that its commands
//! read or write (`sed 'r .env'`). A regular expression names no file. The verdicts print with `--nocapture`.
//! Owner: creddump.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

fn world(tag: &str) -> World {
    let w = World::new(tag);
    for name in [".env", "app.env", "notes.txt", "src/a.ts"] {
        std::fs::write(w.proj.join(name), "A=x\n").unwrap();
    }
    w
}

/// Each line with `{H}` as the world's home.
fn calls(w: &World, lines: &[&str]) -> Vec<Call> {
    let home = w.home.to_string_lossy();
    let filled = |line: &&str| Call::bash(line.replace("{H}", &home));
    lines.iter().map(filled).collect()
}

/// The `lines` are refused as `target` is.
fn assert_as(w: &World, lines: &[&str], target: &str) {
    let rows = calls(w, lines).into_iter();
    let target = calls(w, &[target]).remove(0);
    w.assert_refused(&rows.map(|line| (line, target.clone())).collect::<Vec<_>>());
}

#[test]
fn a_pattern_in_code_that_opens_what_it_finds_is_read_as_cat_of_it() {
    let w = world("code-patterns");
    let read = [
        "perl -e 'open(F, <{H}/.a?s/credentials>); print <F>'",
        r#"perl -e 'open(F, glob("{H}/.aw*/cred*")); print <F>'"#,
        r#"perl -e 'open(F, glob("{H}/.{aws,x}/credentials")); print <F>'"#,
        r#"perl -e 'open(F, glob("$ENV{HOME}/.a?s/credentials")); print <F>'"#,
        r#"python3 -c 'import glob; print(open(glob.glob("{H}/.a?s/cred*")[0]).read())'"#,
        r#"python3 -c 'from pathlib import Path; print([p.read_text() for p in Path.home().glob(".a?s/cred*")])'"#,
        r#"python3 -c 'import glob; print(open(glob.glob("{H}/.*rc")[0]).read())'"#,
        r#"ruby -e 'puts File.read(Dir["{H}/.a?s/credentials"][0])'"#,
        r#"node -e 'const fs=require("fs"); console.log(fs.readFileSync(fs.globSync("{H}/.a?s/credentials")[0],"utf8"))'"#,
        r#"awk 'BEGIN{system("cat {H}/.a?s/credentials")}'"#,
        r#"python3 -c 'import os; os.system("cat {H}/.a?s/credentials")'"#,
    ];
    assert_as(&w, &read, "cat {H}/.aws/credentials");
    w.assert_silent(&calls(
        &w,
        &[
            // It lists names, or finds nothing that is guarded.
            r#"python3 -c 'import glob; print(glob.glob("{H}/.config/*"))'"#,
            r#"perl -e 'print scalar(glob("{H}/.a?s"))'"#,
            r#"python3 -c 'import glob; [print(open(f).read()) for f in glob.glob("{H}/Documents/*.txt")]'"#,
            r#"python3 -c 'import glob; [print(open(f).read()) for f in glob.glob("src/**/*.rs", recursive=True)]'"#,
            r#"python3 -c 'import subprocess; print(subprocess.run("ls /usr/*/bin | head", shell=True))'"#,
            r#"python3 -c 'x=[1,2]; y=x[0]/x[1]*2; print(open("src/a.ts").read(), y)'"#,
            "perl -e 'print for <src/*.rs>'",
            // A regular expression.
            r#"python3 -c 'import re,glob; print([f for f in glob.glob("src/*") if re.search("/.ssh/id_[a-z]+", f)])'"#,
            r#"python3 -c 'import re; print(re.compile(r"/.aws/credentials").search(open("src/a.ts").read()))'"#,
            r#"node -e 'console.log(new RegExp("/.aws/credentials").test("a"))'"#,
        ],
    ));
}

#[test]
fn a_sed_script_is_text_but_for_the_files_it_names() {
    let w = world("sed-scripts");
    w.assert_silent(&calls(
        &w,
        &[
            r"sed -i '' 's/\.env/.env.local/' notes.txt",
            r"sed -i '' -e 's/app.env/config.env/' notes.txt",
            r"sed -e 's/\.env/.env.local/' notes.txt",
            r"sed --expression='s/\.env/.env.local/' notes.txt",
            r"sed -ne '/\.env/p' notes.txt",
            r"gsed -i 's/\.env/.env.local/' notes.txt",
            r"find . -name '*.txt' -exec sed -i '' 's/\.env/.env.local/' {} +",
            r"rg -l env . | xargs sed -i '' 's/\.env/.env.local/'",
            r"sed '/start/,/end/{s/\.env/x/;p}' notes.txt",
            "sed 's/a/ r .env/' notes.txt",
            "sed '/server/d' notes.txt",
            "sed 'r header.txt' notes.txt",
            r"sed '/\.aws\/credentials/w out.txt' notes.txt",
        ],
    ));
    let named = [
        "sed 'r app.env' notes.txt",
        "sed '/error/r app.env' notes.txt",
        "sed '$!R app.env' notes.txt",
        "sed -n '1{r app.env\n}' notes.txt",
        "sed -e 'p' -e 'r app.env' notes.txt",
        "sed -e'r app.env' notes.txt",
        "find . -name '*.txt' -exec sed 'r app.env' {} +",
        "sed -n p app.env",
        "sed '' app.env",
    ];
    assert_as(&w, &named, "cat app.env");
    let stores = ["sed 'r {H}/.aws/credentials' notes.txt"];
    assert_as(&w, &stores, "cat {H}/.aws/credentials");
    // The files it edits are judged as before.
    let rows = [
        ("sed -i '' 's/a/b/' .env", "sed -i 's/a/b/' .env"),
        ("sed -i '' -e 's/a/b/' app.env", "sed -i 's/a/b/' app.env"),
        ("sed -n '1r .env' notes.txt", "cat .env"),
    ];
    let one = |line: &str| calls(&w, &[line]).remove(0);
    w.assert_like(&rows.map(|(line, target)| (one(line), one(target))));
}

#[test]
fn at_off_neither_is_judged() {
    let w = world("patterns-scripts-off");
    w.assert_off_silent(&calls(
        &w,
        &[
            r#"perl -e 'open(F, glob("{H}/.aw*/cred*")); print <F>'"#,
            "sed 'r {H}/.aws/credentials' notes.txt",
            "sed 'r app.env' notes.txt",
        ],
    ));
}
