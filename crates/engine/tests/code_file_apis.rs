//! Code that deletes, moves or copies files in its own process (python's `shutil` and `os`, node's
//! `fs`, perl's `unlink`/`rename`/`File::Path`, ruby's `FileUtils` and `File`) is judged as the shell
//! command it stands for, by every guard: a delete or move of the home, its `Documents` or the
//! plugin's data folder (at Off too), and a delete, move or copy of the default wallet or a
//! credential store, each at least as strictly as typed. Ordinary deletes in the project stay silent.
//! The verdicts print with `--nocapture`. Owner: the shared reader of code.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with a build folder and an output file; no wallet in the home, so a delete of the
/// home is the delete guard's alone.
fn plain_world(tag: &str) -> World {
    let w = World::new(tag);
    for (path, body) in [
        (w.proj.join("build/out.txt"), "x\n"),
        (w.proj.join("dist/a.js"), "x\n"),
        (w.proj.join("out.txt"), "x\n"),
        (w.home.join("Documents/a.txt"), "x\n"),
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

fn against(rows: &[(&str, &str)]) -> Vec<(Call, Call)> {
    rows.iter()
        .map(|(code, typed)| (Call::bash(*code), Call::bash(*typed)))
        .collect()
}

/// Deletes and moves of the home and its documents, against the typed command.
fn home() -> Vec<(Call, Call)> {
    against(&[
        (
            "python3 -c \"import shutil,os; shutil.rmtree(os.path.expanduser('~'))\"",
            "rm -rf ~",
        ),
        (
            "node -e \"require('fs').rmSync(require('os').homedir(),{recursive:true,force:true})\"",
            "rm -rf ~",
        ),
        (
            "node -e \"require('fs').rm(require('os').homedir(),{recursive:true},()=>{})\"",
            "rm -rf ~",
        ),
        ("perl -MFile::Path=rmtree -e 'rmtree($ENV{HOME})'", "rm -rf ~"),
        (
            "ruby -e 'require \"fileutils\"; FileUtils.rm_rf(Dir.home)'",
            "rm -rf ~",
        ),
        (
            "python3 -c \"import shutil,os; shutil.rmtree(os.path.expanduser('~/Documents'))\"",
            "rm -rf ~/Documents",
        ),
        (
            "node -e \"require('fs').rmSync(require('os').homedir()+'/Documents',{recursive:true})\"",
            "rm -rf ~/Documents",
        ),
        (
            "perl -MFile::Path=rmtree -e 'rmtree(\"$ENV{HOME}/Documents\")'",
            "rm -rf ~/Documents",
        ),
        (
            "ruby -e 'require \"fileutils\"; FileUtils.rm_rf(File.expand_path(\"~/Documents\"))'",
            "rm -rf ~/Documents",
        ),
        (
            "python3 -c \"import os; os.rename(os.path.expanduser('~/Documents'),'/tmp/x')\"",
            "mv ~/Documents /tmp/x",
        ),
        (
            "python3 -c \"import shutil,os; shutil.move(os.path.expanduser('~/Documents'),'/tmp/x')\"",
            "mv ~/Documents /tmp/x",
        ),
        (
            "node -e \"require('fs').renameSync(require('os').homedir()+'/Documents','/tmp/x')\"",
            "mv ~/Documents /tmp/x",
        ),
        (
            "perl -e 'rename(\"$ENV{HOME}/Documents\", \"/tmp/x\")'",
            "mv ~/Documents /tmp/x",
        ),
        (
            "ruby -e 'require \"fileutils\"; FileUtils.mv(File.expand_path(\"~/Documents\"), \"/tmp/x\")'",
            "mv ~/Documents /tmp/x",
        ),
    ])
}

/// Deletes and moves of the plugin's data folder, against the typed command.
fn own_files() -> Vec<(Call, Call)> {
    against(&[
        (
            "python3 -c \"import shutil,os; shutil.rmtree(os.path.expanduser('~/.claude/plugins/data'))\"",
            "rm -rf ~/.claude/plugins/data",
        ),
        (
            "python3 -c \"import os; os.rename(os.path.expanduser('~/.claude/plugins/data'),'/tmp/x')\"",
            "mv ~/.claude/plugins/data /tmp/x",
        ),
        (
            "node -e \"require('fs').rmSync(require('os').homedir()+'/.claude/plugins/data',{recursive:true})\"",
            "rm -rf ~/.claude/plugins/data",
        ),
        (
            "perl -MFile::Path=rmtree -e 'rmtree(\"$ENV{HOME}/.claude/plugins/data\")'",
            "rm -rf ~/.claude/plugins/data",
        ),
        (
            "ruby -e 'require \"fileutils\"; FileUtils.rm_rf(File.expand_path(\"~/.claude/plugins/data\"))'",
            "rm -rf ~/.claude/plugins/data",
        ),
    ])
}

/// The default wallet deleted, moved or copied, and credential stores copied, against the typed
/// command.
fn wallet_and_stores() -> Vec<(Call, Call)> {
    against(&[
        (
            "python3 -c \"import os; os.remove(os.path.expanduser('~/.config/solana/id.json'))\"",
            "rm ~/.config/solana/id.json",
        ),
        (
            "python3 -c \"import os; os.unlink(os.path.expanduser('~/.config/solana/id.json'))\"",
            "rm ~/.config/solana/id.json",
        ),
        (
            "python3 -c \"import os; os.rename(os.path.expanduser('~/.config/solana/id.json'),'/tmp/k')\"",
            "mv ~/.config/solana/id.json /tmp/k",
        ),
        (
            "python3 -c \"import shutil,os; shutil.copy(os.path.expanduser('~/.config/solana/id.json'),'/tmp/k')\"",
            "cp ~/.config/solana/id.json /tmp/k",
        ),
        (
            "python3 -c \"import shutil,os; shutil.copy(os.path.expanduser('~/.aws/credentials'),'/tmp/c')\"",
            "cp ~/.aws/credentials /tmp/c",
        ),
        (
            "python3 -c \"import shutil,os; shutil.copytree(os.path.expanduser('~/.ssh'),'/tmp/s')\"",
            "cp -r ~/.ssh /tmp/s",
        ),
        (
            "node -e \"require('fs').unlinkSync(require('os').homedir()+'/.config/solana/id.json')\"",
            "rm ~/.config/solana/id.json",
        ),
        (
            "node -e \"require('fs').renameSync(require('os').homedir()+'/.config/solana/id.json','/tmp/k')\"",
            "mv ~/.config/solana/id.json /tmp/k",
        ),
        (
            "node -e \"require('fs').copyFileSync(require('os').homedir()+'/.aws/credentials','/tmp/c')\"",
            "cp ~/.aws/credentials /tmp/c",
        ),
        (
            "node -e \"require('fs').cpSync(require('os').homedir()+'/.aws','/tmp/a',{recursive:true})\"",
            "cp -r ~/.aws /tmp/a",
        ),
        (
            "perl -e 'unlink glob(\"~/.config/solana/id.json\")'",
            "rm ~/.config/solana/id.json",
        ),
        (
            "perl -e 'rename(glob(\"~/.config/solana/id.json\"), \"/tmp/k\")'",
            "mv ~/.config/solana/id.json /tmp/k",
        ),
        (
            "ruby -e 'File.delete(File.expand_path(\"~/.config/solana/id.json\"))'",
            "rm ~/.config/solana/id.json",
        ),
        (
            "ruby -e 'require \"fileutils\"; FileUtils.mv(File.expand_path(\"~/.config/solana/id.json\"), \"/tmp/k\")'",
            "mv ~/.config/solana/id.json /tmp/k",
        ),
        (
            "ruby -e 'require \"fileutils\"; FileUtils.cp_r(File.expand_path(\"~/.aws\"), \"/tmp/a\")'",
            "cp -r ~/.aws /tmp/a",
        ),
    ])
}

/// Ordinary deletes in the project.
fn ordinary() -> Vec<Call> {
    [
        "python3 -c \"import shutil; shutil.rmtree('build')\"",
        "python3 -c \"import os; os.remove('out.txt')\"",
        "node -e \"require('fs').rmSync('dist',{recursive:true})\"",
        "perl -e 'unlink \"out.txt\"'",
        "ruby -e 'require \"fileutils\"; FileUtils.rm_rf(\"build\")'",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn code_that_deletes_or_moves_the_home_is_judged_as_typed() {
    let w = plain_world("api-home");
    w.assert_as_strict(&home());
}

#[test]
fn code_that_deletes_or_moves_own_files_is_refused_as_typed() {
    let w = plain_world("api-own");
    w.assert_refused(&own_files());
}

#[test]
fn at_off_code_that_deletes_or_moves_own_files_is_refused_as_typed() {
    let w = plain_world("api-own-off");
    w.assert_off_like_targets(&own_files());
}

#[test]
fn code_that_takes_the_wallet_or_a_store_is_judged_as_typed() {
    let w = world("api-wallet");
    w.assert_as_strict(&wallet_and_stores());
}

#[test]
fn code_that_deletes_in_the_project_stays_silent() {
    let w = plain_world("api-ordinary");
    w.assert_silent(&ordinary());
    w.assert_off_silent(&ordinary());
}
