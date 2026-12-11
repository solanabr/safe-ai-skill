//! Code that writes the text `/proc/self/environ` into a file reads no process environment: a string
//! literal that is all a `.write(…)` or `.write_text(…)` call is given, on a line that is that one
//! interpreter call and whose code starts no program, has no opinion. Opening or reading the path
//! stays denied at every tier.

mod common;

use std::path::Path;

use common::{BashWorld, Tier};
use safe_ai_skill::gate::Verdict;
use safe_ai_skill::gates::envread;

fn kind(command: &str) -> &'static str {
    match envread::decide_bash(command, Path::new("/")) {
        None | Some(Verdict::NoOpinion) => "",
        Some(Verdict::Allow(_)) => "allow",
        Some(Verdict::Ask(_)) => "ask",
        Some(Verdict::Deny(_)) => "deny",
    }
}

fn each(want: &str, commands: &[&str]) {
    let wrong: Vec<String> = commands
        .iter()
        .map(|command| (kind(command), command))
        .filter(|(got, _)| *got != want)
        .map(|(got, command)| format!("{got:?} {command}"))
        .collect();
    assert!(wrong.is_empty(), "want {want:?}:\n{}", wrong.join("\n"));
}

const WRITTEN: &[&str] = &[
    "python3 -c 'open(\"notes.md\",\"w\").write(\"never read /proc/self/environ\")'",
    "python3 -c 'f=open(\"notes.md\",\"w\"); f.write(\"/proc/self/environ\"); f.close()'",
    "python3 -c 'from pathlib import Path; Path(\"notes.md\").write_text(\"never read /proc/self/environ\")'",
    "python3 -c \"open('n.md','w').write('/proc/1/environ holds the variables')\"",
    "node -e 'process.stdout.write(\"see /proc/self/environ\\n\")'",
];

#[test]
fn text_that_code_writes_reads_nothing() {
    each("", WRITTEN);
}

#[test]
fn opening_or_reading_it_stays_denied() {
    each(
        "deny",
        &[
            "cat /proc/self/environ",
            "python3 -c 'print(open(\"/proc/self/environ\").read())'",
            "python3 -c 'open(\"/proc/self/environ\").read()'",
            "python3 -c 'p=\"/proc/self/environ\"; print(open(p).read())'",
            "python3 -c 'import shutil; shutil.copy(\"/proc/self/environ\", \"x.txt\")'",
            "python3 -c 'open(\"x.txt\",\"w\").write(open(\"/proc/self/environ\").read())'",
            "python3 -c 'open(\"x\",\"w\").write(\"/proc/self/environ\" + open(\"/proc/self/environ\").read())'",
            "python3 -c 'open(\"/proc/self/environ\",\"w\").write(\"x\")'",
            "python3 -c 'open(\"notes.md\",\"w\").write(\"/proc/self/environ\"); import os; os.system(\"cat notes.md\")'",
            "python3 -c 'import os; os.system(\"cat /proc/self/environ\")'",
            "python3 -c 'open(\"run.sh\",\"w\").write(\"cat /proc/self/environ\")' && sh run.sh",
            "cd /tmp && python3 -c 'open(\"n.md\",\"w\").write(\"/proc/self/environ\")' && cat /proc/self/environ",
            "node -e 'console.log(require(\"fs\").readFileSync(\"/proc/self/environ\",\"utf8\"))'",
            "echo 'never read /proc/self/environ' | python3 -c 'import sys; print(open(sys.stdin.read().split()[-1]).read())'",
        ],
    );
}

#[test]
fn through_the_hooks() {
    let w = BashWorld::new("proc-text");
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        w.expect(tier, "", WRITTEN);
        w.expect(
            tier,
            "deny",
            &["python3 -c 'print(open(\"/proc/self/environ\").read())'"],
        );
    }
}
