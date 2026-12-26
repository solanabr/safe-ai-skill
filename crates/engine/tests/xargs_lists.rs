//! `cat list | xargs rm -rf`, a delete of what a list names that the line does not show. Silent at Off
//! and Relaxed, as on v1.3.12: agents clean up from a list all day. From Medium up it is judged as the
//! same command written with a substitution (`rm -rf $(cat list)`). What the line does spell for `xargs`
//! (`echo ~/Documents | xargs rm -rf`) counts at every setting.

#![cfg(unix)]

mod common;
mod linkworld;

use common::Tier;
use linkworld::{shown, Call, World, DECIDING, OFF};

fn world(tag: &str) -> World {
    let w = World::new(tag);
    for (name, text) in [
        ("list", "build\ndist\n"),
        ("stale.json", "{\"stale\": [\"build\"]}\n"),
        ("stale.sh", "#!/bin/sh\necho build\n"),
        ("build/a.txt", "x\n"),
    ] {
        let at = w.proj.join(name);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, text).unwrap();
    }
    std::fs::create_dir_all(w.home.join("Documents")).unwrap();
    std::fs::write(w.home.join(".zsh_history"), "ls\n").unwrap();
    w
}

/// The settings below Medium, where a list the line does not show says nothing.
fn quiet(tier: Tier) -> bool {
    matches!(tier, Tier::Off | Tier::Relaxed)
}

fn settings() -> Vec<linkworld::Setting> {
    let mut all = DECIDING.to_vec();
    if common::TEST_HOOKS {
        all.push(OFF);
    }
    all
}

#[test]
fn a_delete_of_what_a_list_names_is_judged_from_medium() {
    let w = world("xargs-lists");
    let rows = [
        ("cat list | xargs rm -rf", "rm -rf $(cat list)"),
        ("xargs rm -rf < list", "rm -rf $(cat list)"),
        ("xargs rm -rf < /tmp/list", "rm -rf $(cat /tmp/list)"),
        ("cat list | xargs rm", "rm $(cat list)"),
        ("cat list | xargs -n1 rm -rf --", "rm -rf -- $(cat list)"),
        ("cat list | xargs -I{} rm -rf {}", "rm -rf \"$(cat list)\""),
        (
            "cat list | xargs -I{} rm -rf build/{}",
            "rm -rf \"build/$(cat list)\"",
        ),
        (
            "cat list | xargs -I{} sh -c 'rm -rf {}'",
            "rm -rf $(cat list)",
        ),
        (
            "cat list | xargs -I{} sh -c 'rm -rf {}/*'",
            "rm -rf $(cat list)/*",
        ),
        ("head -20 list | xargs rm -rf", "rm -rf $(head -20 list)"),
        (
            "tail -n +6 list | xargs rm -rf",
            "rm -rf $(tail -n +6 list)",
        ),
        (
            "grep -v keep list | xargs rm -rf",
            "rm -rf $(grep -v keep list)",
        ),
        (
            "jq -r '.stale[]' stale.json | xargs rm -rf",
            "rm -rf $(jq -r '.stale[]' stale.json)",
        ),
        (
            "awk '{print $1}' list | xargs rm -rf",
            "rm -rf $(awk '{print $1}' list)",
        ),
        (
            "sort -u list | tail -n +5 | xargs rm -rf",
            "rm -rf $(sort -u list | tail -n +5)",
        ),
        (
            "cat list | grep -v keep | xargs rm -rf",
            "rm -rf $(cat list | grep -v keep)",
        ),
        (
            "tr '\\n' '\\0' < list | xargs -0 rm -rf",
            "rm -rf $(tr '\\n' '\\0' < list)",
        ),
        ("./stale.sh | xargs rm -rf", "rm -rf $(./stale.sh)"),
        ("cat list | xargs -J % mv % old/", "mv $(cat list) old/"),
    ];
    let mut wrong = Vec::new();
    for setting in settings() {
        for (line, plain) in rows {
            let (got, why) = w.decide(setting, &Call::bash(line));
            let want = match quiet(setting.tier) {
                true => String::new(),
                false => w.decide(setting, &Call::bash(plain)).0,
            };
            println!(
                "{:<18} {got:<5} {want:<5} {line} | {why:.110}",
                shown(setting)
            );
            if got != want {
                wrong.push(format!(
                    "{}: `{line}` is `{got}`, not `{want}`: {why}",
                    shown(setting)
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// Other commands a list is handed to, and a delete the hook knows the list of: silent at Relaxed.
#[test]
fn everyday_commands_on_a_list_are_silent_at_relaxed() {
    let w = world("xargs-everyday");
    let lines = [
        "cat list | xargs ls -la",
        "cat list | xargs git add",
        "cat list | xargs -I{} cp -r {} out/",
        "cat list | xargs -I{} mv {} old/",
        "cat list | xargs chmod -R u+w",
        "cat list | xargs -I{} rm -rf {}/node_modules",
        "cat /tmp/list | xargs cat",
        "head -3 /tmp/list | xargs wc -l",
        "cat \"$(cat /tmp/list)\"",
        "ls build | xargs rm -rf",
        "ls -t build | awk '{print $1}' | tail -n +4 | xargs rm -rf",
        "while read -r d; do echo \"$d/dist\"; done < list | xargs rm -rf",
        "(echo build; cat list) | xargs rm -rf",
        "printf '%s\\n' build dist | sort | xargs rm -rf",
        "git diff --name-only | xargs rm -f",
        "docker ps -aq | xargs docker rm",
        // A finder whose names no folder of the home has, or in a folder that may go.
        "find ~ -name '*.log' | xargs rm -rf",
        "find ~ -name '*.log' > l; cat l | xargs rm -rf",
        "find ~ -name node_modules -type d -prune | xargs rm -rf",
        "find ~ -maxdepth 3 -type d -name dist -exec rm -rf {} +",
        "find ~ -type d -empty -exec rmdir {} +",
        "find ~/Downloads -mindepth 1 -maxdepth 1 -type d -mtime +30 | xargs rm -rf",
        "find build -maxdepth 1 -type d | xargs rm -rf",
        "find ~/Downloads -name '*.zip' | sort | xargs rm -rf",
        "find ~/Downloads -type f | grep tmp | xargs rm -f",
        "find . -type f -name '*.orig' | xargs rm -f",
        "find . -type f | grep '\\.orig$' | xargs rm -f",
        "find build -type f | xargs rm -f",
        // Links the line makes that no finder follows, that lead to no folder of the home, or below
        // which it finds none by name.
        "ln -s ~ h; find h -maxdepth 1 -name 'D*' | xargs rm -rf",
        "ln -s ~ h; find . -maxdepth 2 -name 'D*' -exec rm -rf {} +",
        "ln -s ~ h; find -L h -maxdepth 1 -name '*.log' | xargs rm -f",
        "ln -s ../build b; find -L b -maxdepth 1 -name 'D*' -exec rm -rf {} +",
        "ln -sfn build current && find -L current -name '*.map' -exec rm -f {} +",
        "ln -s ~/Downloads d; find d/ -maxdepth 1 -name '*.zip' | xargs rm -rf",
        "mkdir -p d && ln -s ~ d/h && find d -name 'D*' -exec rm -rf {} +",
        "mkdir -p out && ln -s ../build out/b && find -L out -name '*.map' -exec rm -f {} +",
        // Lists the line writes itself.
        "echo build > l; cat l | xargs rm -rf",
        "ls -d build/* > l; tail -n +3 l | xargs rm -rf",
        "git diff --name-only > l; xargs rm -f < l",
        "echo ~/Documents > l; cat list | xargs rm -rf",
    ];
    let mut wrong = Vec::new();
    for setting in settings().into_iter().filter(|s| quiet(s.tier)) {
        for line in lines {
            let (got, why) = w.decide(setting, &Call::bash(line));
            println!("{:<18} {got:<5} {line} | {why:.110}", shown(setting));
            if !got.is_empty() {
                wrong.push(format!("{}: `{line}` is `{got}`: {why}", shown(setting)));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// What the line spells, lists from the home or hands `rm` itself counts at every deciding setting, and
/// so does the substitution typed as one.
#[test]
fn what_the_line_shows_xargs_is_refused_from_relaxed() {
    let w = world("xargs-shown");
    let lines = [
        "echo ~/Documents | xargs rm -rf",
        "printf '%s\\n' ~/Documents | xargs rm -rf",
        "xargs rm -rf <<< ~/Documents",
        "cat list | xargs rm -rf ~/Documents",
        "cat list | xargs -I{} rm -rf {}/tier.json",
        "(echo ~/Documents; cat list) | xargs rm -rf",
        "echo ~/Documents | cat - list | xargs rm -rf",
        "printf '%s\\n' build \"$HOME/Documents\" | sort | xargs rm -rf",
        "ls -d ~/D* | xargs rm -rf",
        "ls ~ | xargs rm -rf",
        "ls ~ | awk '{print $1}' | xargs rm -rf",
        "find ~ -maxdepth 1 | xargs rm -rf",
        "cat list | xargs -I{} rm -rf ~/Documents/{}/..",
        "rm -rf $(cat list)",
        // A finder of the home that finds one of its folders by name, however it hands it on.
        "find ~ -maxdepth 1 -name 'D*' | xargs rm -rf",
        "find ~ -maxdepth 1 -name 'D*' | awk '{print $1}' | xargs rm -rf",
        "find ~ -maxdepth 1 -name 'D*' | sort | head -3 | xargs rm -rf",
        "find ~ -name 'Doc*' -print0 | xargs -0 rm -rf",
        "find ~ -maxdepth 1 -type d | xargs rm -rf",
        "find ~ -maxdepth 1 -type d | sed 's/x//' | xargs rm -rf",
        "find ~ -maxdepth 1 -type d -exec rm -rf {} +",
        "find ~ -maxdepth 1 -name 'D*' -exec rm -rf {} +",
        "fd -d1 '^Doc' ~ | xargs rm -rf",
        "cd ~ && find . -maxdepth 1 -name 'D*' | cut -c3- | xargs rm -rf",
        "find ~ -name tier.json | head -1 | xargs rm -f",
        // The same through a link to the home that the line makes.
        "ln -s ~ h; find -L h -maxdepth 1 -name 'D*' | xargs rm -rf",
        "ln -s ~ h; find -L h -maxdepth 1 -name 'D*' -exec rm -rf {} +",
        "ln -s ~ h && find h/ -maxdepth 1 -name 'D*' -exec rm -rf {} +",
        "ln -s ~ h && find -H h -maxdepth 1 -name 'D*' | xargs rm -rf",
        "ln -s ~ h; find -L . -maxdepth 2 -name 'D*' -exec rm -rf {} +",
        "ln -s ~ h; fd -L -d2 '^Doc' . -x rm -rf",
        "ln -s ~ h; fd -d1 '^Doc' h/ | xargs rm -rf",
        "mkdir d; ln -s ~ d/h; find -L d -name 'D*' -exec rm -rf {} +",
        "mkdir -p d && cd d && ln -s ~ h && find -L . -name 'Doc*' | xargs rm -rf",
        // A list the line writes itself.
        "echo ~/Documents > l; cat l | xargs rm -rf",
        "echo ~/Documents > l; xargs rm -rf < l",
        "echo build ~/Documents >> /tmp/l && sort -u /tmp/l | xargs rm -rf",
        "echo ~/Documents | tee l; cat l | xargs rm -rf",
        "(echo build; echo ~/Documents) > l; cat l | xargs rm -rf",
        // A finder that prints all of a folder of the home into a deleter, as with -exec rm.
        "find ~/Documents -type f | xargs rm",
        "ls -d ~/D* > l; cat l | xargs rm -rf",
        "find ~ -maxdepth 1 -name 'D*' > l; awk '{print $1}' l | xargs rm -rf",
    ];
    let mut wrong = Vec::new();
    for setting in DECIDING {
        for line in lines {
            let (got, why) = w.decide(setting, &Call::bash(line));
            println!("{:<18} {got:<5} {line} | {why:.110}", shown(setting));
            if got.is_empty() {
                wrong.push(format!("{}: `{line}` is silent", shown(setting)));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}
