//! A `cd` in a subshell, a substitution or a part of a pipe ends with it: what follows on the line runs where
//! the line was before, so `H=$(cd ~ && pwd); rg TODO` searches the project and not the home. So does `cd -`
//! after a `cd`, and `rg` with no path searches what a pipe hands it. A search in the home itself, which holds
//! keys, stays refused.

#![cfg(unix)]

mod common;
mod linkworld;

use common::Tier;
use linkworld::{Call, World, DECIDING};

/// A project with some code in a home with a key.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    for (rel, text) in [
        ("crates/a.rs", "// TODO\n"),
        ("app/b.ts", "// TODO\n"),
        ("x.log", "done\n"),
        ("notes.txt", "TODO\n"),
    ] {
        let path = w.proj.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    std::fs::create_dir_all(w.home.join(".ssh")).unwrap();
    std::fs::write(w.home.join(".ssh/id_ed25519"), "k\n").unwrap();
    w
}

/// Each of `lines` at every setting that decides, which must give `want`: the wrong ones.
fn wrong(w: &World, lines: &[&str], want: &str) -> Vec<String> {
    let mut wrong = Vec::new();
    for setting in DECIDING {
        for line in lines {
            let (said, why) = w.decide(setting, &Call::bash(*line));
            if said != want {
                let why: String = why.chars().take(120).collect();
                wrong.push(format!(
                    "{}: {line}: `{said}` {why}",
                    linkworld::shown(setting)
                ));
            }
        }
    }
    wrong
}

#[test]
fn what_follows_a_subshell_runs_where_the_line_was() {
    let w = world("cds-end");
    let silent = [
        "(cd ~ && ls); rg TODO",
        "(cd ~; ls) && rg TODO",
        "H=$(cd ~ && pwd); rg TODO",
        "H=$(cd ~ && pwd); grep -rn TODO .",
        "H=$(cd ~/.. && pwd); rg TODO",
        "H=`cd ~ && pwd`; rg -n TODO",
        "echo \"$(cd ~ && pwd)\" && rg TODO",
        "rg -l \"a `cd` that fails\"",
        "diff <(cd ~ && ls) notes.txt; rg TODO",
        "bash -c 'cd ~ && ls'; rg TODO",
        "cd ~ | cat; rg TODO",
        "((cd ~ && ls); ls) && rg TODO",
        "cd crates && (cd ~ && ls); rg TODO",
        "(cd ~ && ls); cd crates && rg TODO",
        "(cd ~ && ls); find . -name '*.ts' | xargs grep -l TODO",
        "cd ~ && ls; cd -; rg TODO",
        "cd ~; ls; cd - && rg TODO",
        "H=$(cd ~ && pwd); tail -5 x.log | rg -q done",
        "cd ~; ps aux | rg node",
        "cd ~ && ls | rg notes",
        "cd ~; ps aux | grep node",
        // A file by its name, from the folder its own command runs in.
        "(cd ~/.ssh && ls); cat README.md 2>/dev/null",
        "(cd ~/.aws; pwd); cat config.json",
        "bash -c 'cd ~/.ssh && ls'; head -5 x.log",
        "cd ~/.ssh && ls && cd - && cat README.md",
        "(cd ~/.ssh && ls); cat < notes.txt",
    ];
    let wrong = wrong(&w, &silent, "");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_search_in_the_home_stays_refused() {
    let w = world("cds-stay");
    let refused = [
        "cd ~ && rg TODO",
        "cd ~ && ls && rg TODO",
        "(cd ~ && rg TODO)",
        "(cd ~; rg TODO)",
        "H=$(cd ~ && rg TODO)",
        "cd ~; (cd crates && ls); rg TODO",
        "{ cd ~ && ls; }; rg TODO",
        "f() { cd ~; }; f; rg TODO",
        "eval 'cd ~'; rg TODO",
        "H=$(cd ~ && pwd); rg TODO \"$H\"",
        // The same `cd` once in a subshell and once not.
        "(cd ~ && ls); cd ~; rg TODO",
        "cd ~; (cd ~ && ls); rg TODO",
        // The same search where it runs in the home and where it doesn't.
        "(cd ~ && rg TODO); rg TODO",
        // Back, and back again.
        "cd ~; cd -; cd -; rg TODO",
        "cd ~; [ -n \"$X\" ] && cd -; rg TODO",
        "cd ~; for i in 1 2; do cd -; rg TODO; done",
        // The last part of a pipe runs in the line's own shell in zsh.
        "true | cd ~; rg TODO",
        // It lists the folder whatever the pipe holds.
        "cd ~; ps aux | rg --files",
        "cd ~; ps aux | grep -r node",
        // A redirect is opened where its command runs.
        "(cd ~/.ssh && cat < id_ed25519); ls",
        "(cd ~/.ssh; cat < id_ed25519) | wc -l; echo done",
        // A file of the folder, whatever its name says.
        "(cd ~/.ssh; cat notes.txt)",
        "{ cd ~/.ssh; }; cat notes.txt",
        "cd ~/.ssh; (ls); cat < notes.txt",
        "cat notes.txt; cd ~/.ssh; cat notes.txt",
        "for i in 1 2; do cat notes.txt; cd ~/.ssh; done",
        "f() { cat notes.txt; }; cd ~/.ssh; f",
    ];
    let wrong = wrong(&w, &refused, "deny");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// At Off none of it counts but what holds safe-ai-skill's own key.
#[test]
fn at_off_what_follows_a_subshell_is_silent() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = world("cds-off");
    let off = linkworld::Setting {
        tier: Tier::Off,
        ..DECIDING[1]
    };
    for line in ["(cd ~ && ls); rg TODO", "H=$(cd ~ && pwd); rg TODO"] {
        let (said, why) = w.decide(off, &Call::bash(line));
        assert_eq!(said, "", "{line}: {why}");
    }
}
