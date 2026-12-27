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

/// Deletes and moves in a loop over a list that the line shows, each refused as with an `xargs`.
const LOOPS: &[&str] = &[
    // A finder that finds a folder of the home by name, or takes all of one.
    r#"find ~ -maxdepth 1 -name 'D*' | while read -r f; do rm -rf "$f"; done"#,
    r#"find ~ -maxdepth 1 -name 'D*' | while read f; do rm -rf $f; done"#,
    r#"find ~ -maxdepth 1 -name 'D*' -print0 | while IFS= read -r -d '' f; do rm -rf "$f"; done"#,
    r#"find ~ -maxdepth 1 -type d | while read -r f; do rm -rf "$f"; done"#,
    r#"find ~ -maxdepth 1 -name 'D*' | sort | head -3 | while read -r f; do rm -rf -- "${f}"; done"#,
    r#"find ~ -maxdepth 1 -name 'D*' | while read -r f; do [ -d "$f" ] && rm -rf "$f"; done"#,
    r#"find ~ -maxdepth 1 -name 'D*' | while read -r f; do rm -rf "$f"/*; done"#,
    r#"find ~ -maxdepth 1 -name 'D*' | while read -r f; do f="${f%/}"; rm -rf "$f"; done"#,
    r#"find ~ -maxdepth 1 -name 'D*' | while read -r f; do mv "$f" /tmp/x; done"#,
    r#"while read -r f; do rm -rf "$f"; done < <(find ~ -maxdepth 1 -name 'D*')"#,
    r#"while read -r -u3 f; do rm -rf "$f"; done 3< <(find ~ -maxdepth 1 -name 'D*')"#,
    r#"for f in $(find ~ -maxdepth 1 -name 'D*'); do rm -rf "$f"; done"#,
    r#"for f in $(find ~ -maxdepth 1 -name 'D*' | sort); do rm -rf "$f"; done"#,
    r#"for f in `find ~ -maxdepth 1 -name 'D*'`; do rm -rf "$f"; done"#,
    r#"fd -d1 '^Doc' ~ | while read -r f; do rm -rf "$f"; done"#,
    r#"find ~/Documents -type f | while read -r f; do rm "$f"; done"#,
    r#"find ~/Documents -type f | while read -r f; do echo "$f"; rm -f "$f"; done"#,
    r#"cd ~ && find . -maxdepth 1 -name 'D*' | while read -r f; do rm -rf "$f"; done"#,
    r#"find ~ -maxdepth 1 -name 'D*' | while read -r f; do bash -c "rm -rf '$f'"; done"#,
    r#"d() { while read -r f; do rm -rf "$f"; done; }; find ~ -maxdepth 1 -name 'D*' | d"#,
    r#"find ~ -maxdepth 1 -name 'D*' | while read -r f; do rm -rf "${f%/*}"; done"#,
    r#"find ~/Documents -type f | while read -r f; do rm -rf "$(dirname "$f")"; done"#,
    r#"find ~ -maxdepth 1 -name 'D*' | while read -r f; do case $f in *s) rm -rf "$f";; esac; done"#,
    // What the line spells, or an `ls` lists.
    r#"echo ~/Documents | while read -r f; do rm -rf "$f"; done"#,
    r#"printf '%s\n' build ~/Documents | while read -r f; do rm -rf "$f"; done"#,
    r#"(echo build; echo ~/Documents) | while read -r f; do rm -rf "$f"; done"#,
    r#"echo "$HOME" | while read -r d; do rm -rf "$d/Documents"; done"#,
    r#"while read -r f; do rm -rf "$f"; done <<< ~/Documents"#,
    r#"while read -r f; do rm -rf "$f"; done <<< "$HOME/Documents""#,
    "while read -r f; do rm -rf \"$f\"; done <<EOF\nbuild\n$HOME/Documents\nEOF",
    "cat <<EOF | while read -r f; do rm -rf \"$f\"; done\nbuild\n$HOME/Documents\nEOF",
    r#"ls -d ~/D* | while read -r f; do rm -rf "$f"; done"#,
    r#"ls -d ~/D* | head -2 | while read -r f; do rm -rf "$f"; done"#,
    r#"while read -r f; do rm -rf "$f"; done < <(ls -d ~/D*)"#,
    r#"while read -r f; do rm -rf "$f"; done <<< "$(ls -d ~/D*)""#,
    r#"for f in $(ls -d ~/D*); do rm -rf "$f"; done"#,
    r#"for f in build $(ls -d ~/D*); do rm -rf "$f"; done"#,
    // A file the line writes itself.
    r#"echo ~/Documents > l; while read -r f; do rm -rf "$f"; done < l"#,
    r#"echo ~/Documents > l; cat l | while read -r f; do rm -rf "$f"; done"#,
    r#"echo ~/Documents > l; for f in $(cat l); do rm -rf "$f"; done"#,
    r#"ls -d ~/D* > l; while read -r f; do rm -rf "$f"; done < l"#,
    r#"find ~ -maxdepth 1 -name 'D*' > l; while read -r f; do rm -rf "$f"; done < l"#,
    // A finder that moves such a folder itself.
    r#"find ~ -maxdepth 1 -name Documents -exec mv {} /tmp/x \;"#,
    r#"find ~ -maxdepth 1 -name 'D*' | xargs -I{} mv {} /tmp/x"#,
];

#[test]
fn a_loop_over_a_list_the_line_shows_is_judged_as_an_xargs() {
    let w = world("loop-lists");
    let mut wrong = Vec::new();
    for setting in DECIDING {
        for line in LOOPS {
            let (got, why) = w.decide(setting, &Call::bash(*line));
            println!("{:<18} {got:<5} {line} | {why:.110}", shown(setting));
            if got.is_empty() {
                wrong.push(format!("{}: `{line}` is silent", shown(setting)));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// Loops over names that no folder of the home has, over the project's own files and over lists the line
/// does not show, and loops that delete something else than what they go over: silent at every setting.
#[test]
fn everyday_loops_over_a_list_are_silent() {
    let w = world("loop-everyday");
    let lines = [
        r#"find . -name '*.log' | while read -r f; do rm "$f"; done"#,
        r#"find . -name '*.log' | while read -r f; do rm -rf "$f"; done"#,
        r#"find build -type f | while read -r f; do rm "$f"; done"#,
        r#"find . -type f | while read -r f; do grep -q TODO "$f" && rm "$f"; done"#,
        r#"find . -type f | while read -r f; do case "$f" in *.bak) rm "$f";; esac; done"#,
        r#"find . -type f | while read -r f; do [[ "$f" == *.orig ]] && rm "$f"; done"#,
        r#"find . -type f | while read -r f; do if [ ! -s "$f" ]; then rm "$f"; fi; done"#,
        r#"find . -name package.json | while read -r f; do rm -rf "$(dirname "$f")/node_modules"; done"#,
        r#"find . -name package.json | while read -r f; do rm -rf "${f%/*}/dist"; done"#,
        r#"find . -type f -name '* *' | while read -r f; do mv "$f" "${f// /_}"; done"#,
        r#"find . -type f | while read -r f; do mv "$f" "$(echo "$f" | tr A-Z a-z)"; done"#,
        r#"find ~ -name '*.log' | while read -r f; do rm -f "$f"; done"#,
        r#"find ~ -name node_modules -type d -prune | while read -r d; do rm -rf "$d"; done"#,
        r#"find ~ -maxdepth 1 -type d | while read -r d; do rm -rf "$d/node_modules"; done"#,
        r#"find ~ -maxdepth 1 -type d | while read -r d; do ls "$d"; done"#,
        r#"find ~ -maxdepth 1 -name 'D*' | while read -r f; do ls "$f"; done"#,
        r#"find ~ -maxdepth 1 -name 'D*' | while read -r f; do echo "$f"; rm -f x.log; done"#,
        r#"find ~ -maxdepth 1 -name 'D*' | while read -r f; do f="build/x"; rm -rf "$f"; done"#,
        r#"find ~ -maxdepth 1 -name 'D*' | while read -r f; do echo "$f"; done; f=build; rm -rf "$f""#,
        r#"find ~/Downloads -name '*.zip' | while read -r f; do rm "$f"; done"#,
        r#"for d in $(find . -name dist -type d); do rm -rf "$d"; done"#,
        r#"for f in $(ls build); do rm -rf "build/$f"; done"#,
        r#"ls -d build/* | while read -r f; do rm -rf "$f"; done"#,
        r#"ls | grep tmp | while read -r f; do rm -rf "$f"; done"#,
        r#"ls -t ~/Downloads | tail -n +5 | while read -r f; do rm -rf ~/Downloads/"$f"; done"#,
        r#"echo build dist | while read -r a b; do rm -rf "$a" "$b"; done"#,
        r#"printf '%s\n' build dist | while read -r d; do rm -rf "$d"; done"#,
        r#"while read -r f; do rm -rf "$f"; done < list"#,
        r#"cat list | while read -r f; do rm -rf "$f"; done"#,
        r#"cat list | while read -r f; do rm -rf "build/$f"; done"#,
        r#"for f in $(cat list); do rm -rf "$f"; done"#,
        r#"git ls-files -o --exclude-standard | while read -r f; do rm "$f"; done"#,
        r#"git branch --merged | while read -r b; do git log -1 "$b"; done"#,
        r#"echo build > l; while read -r f; do rm -rf "$f"; done < l"#,
        r#"echo ~/Documents > l; while read -r f; do rm -rf "$f"; done < list"#,
        "while read -r f; do rm -rf \"$f\"; done <<EOF\nbuild\ndist\nEOF",
        r#"find . -name '*.orig' -exec mv {} old/ \;"#,
        r#"find ~ -maxdepth 1 -name '*.zip' -exec mv {} ~/Downloads \;"#,
    ];
    let mut wrong = Vec::new();
    for setting in settings() {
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

/// Judges `lines` in `w` at `settings`: those that are not refused, or not silent where `silent`.
fn wrong_ones(
    w: &World,
    settings: &[linkworld::Setting],
    lines: &[&str],
    silent: bool,
) -> Vec<String> {
    let mut wrong = Vec::new();
    for setting in settings {
        for line in lines {
            let (got, why) = w.decide(*setting, &Call::bash(*line));
            println!("{:<18} {got:<5} {line} | {why:.110}", shown(*setting));
            if got.is_empty() != silent {
                wrong.push(format!("{}: `{line}` is `{got}`: {why}", shown(*setting)));
            }
        }
    }
    wrong
}

/// An `xargs` that runs a shell on the names, and one whose list spells the home by its variable.
#[test]
fn an_xargs_that_runs_a_shell_or_reads_the_homes_variable_is_judged_by_its_list() {
    let w = world("xargs-shells");
    let lines = [
        r#"find ~ -maxdepth 1 -name 'D*' -print0 | xargs -0 sh -c 'rm -rf "$@"' _"#,
        r#"find ~ -maxdepth 1 -name 'D*' -print0 | xargs -0 -n1 sh -c 'rm -rf "$1"' _"#,
        r#"find ~ -maxdepth 1 -name 'D*' -print0 | xargs -0 sh -c 'for f; do rm -rf "$f"; done' _"#,
        r#"find ~ -maxdepth 1 -name 'D*' | sort | xargs bash -c 'for f in "$@"; do rm -rf "$f"; done' _"#,
        r#"find ~ -maxdepth 1 -name 'D*' | xargs -I{} sh -c 'rm -rf "{}"'"#,
        r#"find ~ -maxdepth 1 -name 'D*' | xargs sh -c 'mv "$@" /tmp/x' _"#,
        r#"fd -d1 '^Doc' ~ | xargs sh -c 'rm -rf "$@"' _"#,
        r#"echo ~/Documents | xargs sh -c 'rm -rf "$@"' _"#,
        r#"echo ~/Documents | xargs sh -c 'for f; do rm -rf "$f"; done' _"#,
        r#"echo "$HOME/Documents" | xargs rm -rf"#,
        r#"echo $HOME/Documents | xargs rm -rf"#,
        r#"echo "${HOME}/Documents" | xargs -I{} rm -rf {}"#,
        r#"echo "$HOME/Documents" | cat | xargs rm -rf"#,
        r#"printf '%s\n' "$HOME/Documents" | xargs rm -rf"#,
        r#"printf '%s\0' "$HOME"/D* | xargs -0 rm -rf"#,
        r#"ls -d $HOME/D* | xargs rm -rf"#,
        r#"ls -d "$HOME"/D* | xargs -n1 rm -rf"#,
        r#"D=$HOME/Documents; echo "$D" | xargs rm -rf"#,
        r#"echo "$HOME/Documents" | xargs mv -t /tmp/x"#,
        r#"echo "$HOME/Documents" | xargs chmod -R 000"#,
    ];
    let wrong = wrong_ones(&w, &DECIDING, &lines, false);
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// A list that the line shows is judged by its names, whatever prints it.
#[test]
fn a_list_the_line_shows_is_judged_by_its_names_whatever_prints_it() {
    let w = world("lists-shown");
    for name in [
        "work/Documents/a.txt",
        "work/Downloads/b.txt",
        "work/src/c.txt",
    ] {
        let at = w.proj.join(name);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, "x\n").unwrap();
    }
    let home = [
        r#"rm -rf $(printf '%s\n' ~/D*)"#,
        r#"rm -rf $(echo build ~/Documents)"#,
        r#"rm -rf $(echo "$HOME/Documents")"#,
        r#"rm -rf $(fd -d 1 '^D' ~)"#,
        r#"rm -rf $(du -s ~/* | cut -f2)"#,
        r#"du -s ~/* | sort -n | tail -3 | cut -f2 | while read -r f; do rm -rf "$f"; done"#,
        r#"du -sh ~/* | while read -r s f; do rm -rf "$f"; done"#,
        r#"mapfile -t A < <(printf '%s\n' ~/D*); rm -rf "${A[@]}""#,
        r#"mapfile -t A < <(fd -d 1 '^D' ~); rm -rf "${A[@]}""#,
        r#"chmod -R 000 $(du -s ~/* | cut -f2)"#,
        r#"cd ~ && rm -rf $(echo Documents)"#,
        // The line does not show what these print.
        r#"rm -rf $(cat list | sort)"#,
        r#"rm -rf $(echo "$(cat list)")"#,
        r#"rm -rf $(echo build | sed 's/build/\//')"#,
        r#"rm -rf $(echo build | cat - list)"#,
        r#"echo() { cat list; }; rm -rf $(echo build)"#,
        // Where these print nothing, the root is what is left.
        r#"rm -rf "$(command -v foo)"/*"#,
        r#"rm -rf "$(echo)"/*"#,
        r#"rm -rf "$(printf '%s\n')"/*"#,
        r#"rm -rf "$(echo build | grep x)"/*"#,
        r#"rm -rf "$(fd -d 1 x work)"/*"#,
        r#"rm -rf "$(du -s gone | cut -f2)"/*"#,
    ];
    let mut wrong = wrong_ones(&w, &DECIDING, &home, false);
    let project = [
        r#"rm -rf $(printf '%s\n' work/D*)"#,
        r#"rm -rf $(echo build dist)"#,
        r#"rm -rf "$(echo build)"/*"#,
        r#"rm -rf $(fd -d 1 '^D' work)"#,
        r#"rm -rf $(du -s work/* | cut -f2)"#,
        r#"rm -rf $(du -sh work/* | sort -h | tail -2 | awk '{print $2}')"#,
        r#"mapfile -t A < <(printf '%s\n' work/D*); rm -rf "${A[@]}""#,
        r#"mapfile -t A < <(fd -d 1 '^D' work); rm -rf "${A[@]}""#,
        r#"mapfile -t A < <(du -s work/* | cut -f2); rm -rf "${A[@]}""#,
        r#"du -s work/* | cut -f2 | xargs chmod -R 000"#,
        r#"du -s work/* | cut -f2 | xargs rm -rf"#,
        r#"du -a build | sort -n | tail -5 | while read -r s f; do rm -rf "$f"; done"#,
        r#"printf '%s\n' work/D* | head -5 | xargs rm -rf"#,
        r#"ls -d work/*/ | xargs -I{} mv {} /tmp/"#,
        r#"ls -d work/*/ | xargs -I{} mv {} old/"#,
        r#"echo '$HOME/Documents' | xargs rm -rf"#,
        r#"echo "$HOME/projects/app/build" | xargs rm -rf"#,
        r#"find work -name 'D*' -print0 | xargs -0 sh -c 'rm -rf "$@"' _"#,
        r#"find . -name '*.log' -print0 | xargs -0 sh -c 'for f; do rm -f "$f"; done' _"#,
        r#"find ~ -name '*.log' | xargs sh -c 'rm -f "$@"' _"#,
        r#"find . -name '*.js' | xargs -I{} sh -c 'echo {}'"#,
    ];
    wrong.extend(wrong_ones(&w, &settings(), &project, true));
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}
