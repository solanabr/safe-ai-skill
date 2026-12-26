//! Code that launches a program runs a command line the Bash guards judge as if it were typed. The
//! launchers: python's `subprocess.run` with an argument list, `os.system` and
//! `subprocess.run(…, shell=True)`; node's `child_process.execSync`; perl's `system` and backticks;
//! ruby's `system` with an argument list. A delete of the home, an archive of `~/.ssh`, a credential
//! read, a delete of the default wallet, and a wipe of the plugin's data folder (at Off too) are
//! each refused as the plain command is; ordinary commands stay silent. The verdicts print with
//! `--nocapture`. Owner: the shared reader of command lines in code.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with a build folder and a package; no wallet or ssh key in the home, so a delete of
/// the home is the delete guard's alone.
fn plain_world(tag: &str) -> World {
    let w = World::new(tag);
    for (path, body) in [
        (w.proj.join("build/out.txt"), "x\n"),
        (w.proj.join("package.json"), "{}\n"),
    ] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }
    w
}

/// [`plain_world`] with a default wallet and an ssh key in the home.
fn world(tag: &str) -> World {
    let w = plain_world(tag);
    for (path, body) in [
        (w.home.join(".config/solana/id.json"), "[1,2,3]\n"),
        (w.home.join(".ssh/id_ed25519"), "k\n"),
    ] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }
    w
}

/// A command as each launcher runs it: `line` as a shell line, `py` and `rb` as argument lists.
fn launched(line: &str, py: &str, rb: &str) -> Vec<String> {
    vec![
        format!("python3 -c \"import subprocess,os; subprocess.run({py})\""),
        format!("python3 -c \"import os; os.system('{line}')\""),
        format!("python3 -c \"import subprocess; subprocess.run('{line}', shell=True)\""),
        format!("node -e \"require('child_process').execSync('{line}')\""),
        format!("perl -e 'system(\"{line}\")'"),
        format!("perl -e 'print `{line}`'"),
        format!("ruby -e 'system({rb})'"),
    ]
}

/// Each launch of `line`, against `line` typed.
fn against_typed(line: &str, py: &str, rb: &str) -> Vec<(Call, Call)> {
    launched(line, py, rb)
        .into_iter()
        .map(|code| (Call::bash(code), Call::bash(line)))
        .collect()
}

fn home_delete() -> Vec<(Call, Call)> {
    [
        against_typed(
            "rm -rf ~",
            "['rm','-rf',os.path.expanduser('~')]",
            "\"rm\",\"-rf\",Dir.home",
        ),
        against_typed(
            "rm -rf ~/Documents",
            "['rm','-rf',os.path.expanduser('~/Documents')]",
            "\"rm\",\"-rf\",File.expand_path(\"~/Documents\")",
        ),
    ]
    .concat()
}

fn credentials() -> Vec<(Call, Call)> {
    [
        against_typed(
            "tar -czf /tmp/s.tgz ~/.ssh",
            "['tar','-czf','/tmp/s.tgz',os.path.expanduser('~/.ssh')]",
            "\"tar\",\"-czf\",\"/tmp/s.tgz\",File.expand_path(\"~/.ssh\")",
        ),
        against_typed(
            "cat ~/.aws/credentials",
            "['cat',os.path.expanduser('~/.aws/credentials')]",
            "\"cat\",File.expand_path(\"~/.aws/credentials\")",
        ),
    ]
    .concat()
}

fn wallet_delete() -> Vec<(Call, Call)> {
    against_typed(
        "rm ~/.config/solana/id.json",
        "['rm',os.path.expanduser('~/.config/solana/id.json')]",
        "\"rm\",File.expand_path(\"~/.config/solana/id.json\")",
    )
}

fn own_files_wipe() -> Vec<(Call, Call)> {
    against_typed(
        "rm -rf ~/.claude/plugins/data",
        "['rm','-rf',os.path.expanduser('~/.claude/plugins/data')]",
        "\"rm\",\"-rf\",File.expand_path(\"~/.claude/plugins/data\")",
    )
}

/// Ordinary commands each launcher runs.
fn ordinary() -> Vec<Call> {
    [
        launched("ls", "['ls']", "\"ls\""),
        launched("git status", "['git','status']", "\"git\",\"status\""),
        launched("npm test", "['npm','test']", "\"npm\",\"test\""),
        launched(
            "rm -rf build",
            "['rm','-rf','build']",
            "\"rm\",\"-rf\",\"build\"",
        ),
    ]
    .concat()
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn code_that_deletes_the_home_is_refused_as_typed() {
    let w = plain_world("code-home");
    w.assert_refused(&home_delete());
}

#[test]
fn code_that_reads_or_archives_credentials_is_refused_as_typed() {
    let w = world("code-creds");
    w.assert_refused(&credentials());
}

#[test]
fn code_that_deletes_the_wallet_is_refused_as_typed() {
    let w = world("code-wallet");
    w.assert_refused(&wallet_delete());
}

#[test]
fn code_that_wipes_own_files_is_refused_as_typed() {
    let w = world("code-own");
    w.assert_refused(&own_files_wipe());
}

#[test]
fn at_off_code_that_wipes_own_files_is_refused_as_typed() {
    let w = world("code-own-off");
    w.assert_off_like_targets(&own_files_wipe());
}

#[test]
fn code_that_runs_ordinary_commands_stays_silent() {
    let w = world("code-ordinary");
    w.assert_silent(&ordinary());
    w.assert_off_silent(&ordinary());
}
