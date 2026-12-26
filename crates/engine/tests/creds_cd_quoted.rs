//! A `cd` to a variable nothing sets, quoted or not, goes to a folder that names nothing by itself:
//! reads there are silent, and a name spelled out that only a store has counts as the store's (which
//! holds for these names alone). In a loop over words that the line spells, the folder is each of
//! them. The verdicts print with `--nocapture`. Owner: creddump.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{shown, Call, World, DECIDING, UNSET};

/// Each line after `cd "$X" &&`, `cd "${X}" &&`, `cd $X &&` and `pushd $X;`.
fn after_unset(lines: &[&str]) -> Vec<Call> {
    let name = UNSET.trim_start_matches('$');
    let cds = [
        format!("cd \"{UNSET}\" &&"),
        format!("cd \"${{{name}}}\" &&"),
        format!("cd {UNSET} &&"),
        format!("pushd {UNSET};"),
    ];
    cds.iter()
        .flat_map(|cd| lines.iter().map(move |line| format!("{cd} {line}")))
        .map(Call::bash)
        .collect()
}

fn assert_denied(w: &World, calls: &[Call]) {
    let mut wrong = Vec::new();
    for setting in DECIDING {
        for call in calls {
            let (got, why) = w.decide(setting, call);
            println!("{:<18} {got:<5} {call}", shown(setting));
            if got != "deny" {
                wrong.push(format!("{}: {call} is `{got}`: {why}", shown(setting)));
            }
        }
    }
    assert!(wrong.is_empty(), "not refused:\n{}", wrong.join("\n"));
}

#[test]
fn a_stores_own_name_after_cd_to_an_unset_variable_is_the_stores() {
    let w = World::new("cred-cd-unset-store");
    let lines = after_unset(&[
        "cat .aws/credentials",
        "cat ../.aws/credentials",
        "base64 < .netrc",
        "tar -czf \"$TMPDIR\"/x.tgz .ssh",
        "tar -czf \"$TMPDIR\"/x.tgz .aws",
        "zip -qr \"$TMPDIR\"/x.zip .gnupg",
        // What the `cd`s spell after the variable is part of the name.
        "cd .aws && cat credentials",
        "cd app/../.ssh && cat id_ed25519",
        "find .aws -type f -exec cat {} +",
    ]);
    assert_denied(&w, &lines);
    let below = [
        format!("cd \"{UNSET}\"/.ssh && cat *"),
        format!("cd \"{UNSET}\"/.aws && cat credentials"),
        format!("cd {UNSET}/.aws && tar -czf \"$TMPDIR\"/x.tgz ."),
        format!("cd \"{UNSET}\"/.ssh/keys && cat ../id_ed25519"),
    ];
    assert_denied(&w, &below.map(Call::bash));
}

#[test]
fn everyday_reads_after_cd_to_an_unset_variable_are_silent() {
    let w = World::new("cred-cd-unset");
    w.assert_silent(&after_unset(&[
        "cat config.json",
        "cat .env.example",
        "ls Library",
        "grep -rn TODO .",
        "rg -n TODO .",
        "jq . ./*.json",
        "tar -czf \"$TMPDIR\"/app.tgz .",
        "tar -czf \"$TMPDIR\"/app.tgz -C . .",
        "zip -qr \"$TMPDIR\"/app.zip .",
        "cp -r . \"$TMPDIR\"/app-copy",
        "find . -name '*.json' | xargs cat",
        "find . -name '*.json' -exec jq . {} +",
        "find . -name '*.md' | while read -r f; do wc -l \"$f\"; done",
        "fd -e json . . -x cat",
        "cd app && cat config.json",
        "cd .config/app && cat settings.json",
        "cd app && cd .. && grep -rn TODO .",
    ]));
}

#[test]
fn a_loops_folder_without_quotes_is_each_of_its_words() {
    let w = World::new("cred-cd-loop");
    let reads = [
        "grep -rn TODO .",
        "jq . ./*.json",
        "tar -czf \"$TMPDIR\"/app.tgz .",
        "cp -r . \"$TMPDIR\"/app-copy",
        "find . -name '*.json' | xargs cat",
        "find . -name '*.json' -exec jq . {} +",
    ];
    let calls: Vec<Call> = reads
        .iter()
        .flat_map(|read| {
            [
                format!("for d in app site; do cd $d; {read}; cd ..; done"),
                format!("for d in app site; do (cd $d && {read}); done"),
                format!("for d in app site; do pushd $d; {read}; popd; done"),
            ]
        })
        .map(Call::bash)
        .collect();
    w.assert_silent(&calls);
    let stores = [
        "for d in app ~; do (cd $d && cat .aws/credentials); done",
        "for d in ~/.aws app; do cd $d; cat credentials; done",
        "for d in app site; do (cd $d && cat .aws/credentials); done",
    ];
    assert_denied(&w, &stores.map(Call::bash));
}

/// A `cd` that an `&&` leads to, or into a folder the line has made, starts where the one before it led:
/// back from there is the project, not a folder above it. The home is two folders above the project.
#[test]
fn a_cd_back_from_a_folder_the_line_went_into_is_the_project_again() {
    let w = World::new("cred-cd-back");
    let lines = [
        "mkdir -p out/cmake && cd out/cmake && make && cd ../.. && grep -rn TODO .",
        "mkdir -p out/cmake; cd out/cmake; make; cd ../..; grep -rn TODO .",
        "mkdir -p a/b && pushd a/b && make && cd ../.. && tar -czf \"$TMPDIR\"/x.tgz .",
        "cd \"$(git rev-parse --show-toplevel | head -1)\" && cd out/new && make && cd ../.. && rg -n TODO",
        "git clone https://example.com/r.git r && cd r/app/src && npm i && cd ../.. && rg -n TODO",
        "cd new/app && make && cd ../.. && cd src && grep -rn TODO .",
        "cd new/app && (cd web && npm ci) && cd ../.. && grep -rn TODO .",
    ];
    w.assert_silent(&lines.map(Call::bash));
}

/// Where the earlier `cd` may have failed, or another one took the line on, the folder before it counts.
#[test]
fn a_cd_back_from_a_folder_the_line_may_not_be_in_counts_from_the_one_before() {
    let w = World::new("cred-cd-stays");
    let lines = [
        "cd nothere; cd ../..; grep -rn TODO .",
        "! cd nothere && cd ../.. && grep -rn TODO .",
        "cd nothere || cd ../.. && grep -rn TODO .",
        "cd nothere | cat && cd ../.. && grep -rn TODO .",
        "(cd src) && cd ../.. && grep -rn TODO .",
        "cd src && cd - && cd ../.. && grep -rn TODO .",
        "pushd src && popd && cd ../.. && grep -rn TODO .",
        "cd src && cd .. && cd ../.. && grep -rn TODO .",
        "up() { cd ../../..; }; cd src && up && grep -rn TODO .",
        "cd nothere; mkdir nothere; cd ../..; grep -rn TODO .",
    ];
    assert_denied(&w, &lines.map(Call::bash));
}
