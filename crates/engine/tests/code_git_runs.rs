//! Code that git hands a shell is judged as `sh -c`'s is, where the line runs it and with what the line
//! sets: `git submodule foreach CMD`, `git rebase --exec CODE`, `git bisect run CMD`, the filters of
//! `git filter-branch` and `git difftool -x CODE`. Through the hooks Claude Code runs, at every deciding
//! setting.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

fn against(target: &str, lines: &[&str]) -> Vec<(Call, Call)> {
    let row = |line: &&str| (Call::bash(*line), Call::bash(target));
    lines.iter().map(row).collect()
}

#[test]
fn a_delete_git_runs_is_refused_as_typed() {
    let w = World::new("git-runs");
    w.assert_refused(&against(
        "rm -rf \"$SAS_X\"/*",
        &[
            "git submodule foreach 'rm -rf \"$SAS_X\"/*'",
            "git submodule foreach --recursive 'rm -rf \"$SAS_X\"/*'",
            "git submodule foreach \"rm -rf \\\"$SAS_X\\\"/*\"",
            "git submodule foreach rm -rf \"$SAS_X\"/*",
            "git -C src submodule --quiet foreach 'rm -rf \"$SAS_X\"/*'",
            "git rebase --exec 'rm -rf \"$SAS_X\"/*' main",
            "git rebase --exec='rm -rf \"$SAS_X\"/*' main",
            "git rebase -ix 'rm -rf \"$SAS_X\"/*' main",
            "git bisect run rm -rf \"$SAS_X\"/*",
            "git bisect run sh -c 'rm -rf \"$SAS_X\"/*'",
            "git filter-branch --tree-filter 'rm -rf \"$SAS_X\"/*' HEAD",
        ],
    ));
    w.assert_refused(&against(
        "rm -rf ~/Documents",
        &[
            "D=~/Documents; git submodule foreach \"rm -rf $D\"",
            "export D=~/Documents; git submodule foreach 'rm -rf \"$D\"'",
            "cd ~ && git submodule foreach 'rm -rf Documents'",
            "git submodule foreach 'git submodule foreach \"rm -rf ~/Documents\"'",
            "git bisect run rm -rf ~/Documents",
            "git filter-branch -f --index-filter 'rm -rf ~/Documents' -- --all",
            "git filter-branch --tree-filter 'rm -f x.txt; rm -rf \"$HOME\"/Documents' HEAD",
            "git difftool -x 'rm -rf ~/Documents' HEAD",
            "git difftool --extcmd='rm -rf ~/Documents' HEAD",
        ],
    ));
}

/// `$toplevel` is the project.
#[test]
fn the_folder_git_names_for_a_submodule_is_the_projects() {
    let w = World::new("git-toplevel");
    w.assert_refused(&against(
        "rm -rf \"$(git rev-parse --show-toplevel)\"",
        &[
            "git submodule foreach 'rm -rf \"$toplevel\"'",
            "git submodule foreach 'rm -rf \"$toplevel\"/*'",
            "git submodule foreach 'cd \"$toplevel\" && rm -rf *'",
        ],
    ));
}

#[test]
fn what_git_runs_in_everyday_work_stays_silent() {
    let w = World::new("git-everyday");
    let silent = [
        "git submodule foreach 'git status --short'",
        "git submodule foreach 'git checkout $(git config -f $toplevel/.gitmodules submodule.$name.branch || echo main)'",
        "git submodule foreach 'git fetch origin && git checkout \"$sha1\"'",
        "git submodule foreach --quiet 'echo $name $sm_path $displaypath'",
        "git submodule foreach 'rm -rf node_modules dist'",
        "git submodule foreach 'rm -rf \"$toplevel/dist/$name\"'",
        "git submodule foreach 'rm -rf \"$toplevel/$sm_path\"/dist/*'",
        "git submodule foreach 'cp -R . \"$toplevel/vendor/$name\"'",
        "git submodule foreach 'grep -rn \"$name\" \"$toplevel\" || true'",
        "git submodule foreach 'find \"$toplevel\" -name \"*.json\" -exec jq . {} +'",
        "git submodule foreach 'tar -czf \"$toplevel/$name.tgz\" .'",
        "git submodule foreach 'cd \"$toplevel/$sm_path\" && npm ci'",
        "git submodule foreach npm ci",
        "git bisect run cargo test",
        "git bisect run ./scripts/test.sh",
        "git bisect run sh -c 'rm -rf build && make && ./run \"$T\"'",
        "git difftool -x 'code --wait --diff' HEAD",
    ];
    w.assert_silent(&silent.map(Call::bash));
}

/// The filters run in a folder git makes for them, not in the project or the home.
#[test]
fn a_filter_runs_in_a_folder_of_its_own() {
    let w = World::new("git-filters");
    for line in [
        "git filter-branch --tree-filter 'rm -rf Documents' HEAD",
        "cd ~ && git filter-branch --tree-filter 'rm -rf Documents' HEAD",
        "git filter-branch --tree-filter 'rm -rf *' HEAD",
        "git filter-branch --index-filter 'git rm -r --cached --ignore-unmatch id.json' HEAD",
        // The usual way to take a file with secrets out of the history.
        "git filter-branch --force --index-filter 'git rm --cached --ignore-unmatch .env' --prune-empty --tag-name-filter cat -- --all",
        "git filter-branch --index-filter 'git rm --cached --ignore-unmatch config/app.env' HEAD",
        "git filter-branch --tree-filter 'rm -f .env' HEAD",
        "git filter-branch --tree-filter 'find . -name \"*.log\" -delete' HEAD",
        "git filter-branch --msg-filter 'sed \"s/foo/bar/g\"' HEAD",
        "git filter-branch --commit-filter 'if [ \"$GIT_AUTHOR_NAME\" = \"bot\" ]; then skip_commit \"$@\"; else git commit-tree \"$@\"; fi' HEAD",
    ] {
        // The history it rewrites is asked about at High, whatever its filter does.
        for setting in linkworld::DECIDING {
            let plain = w.verdict(setting, &Call::bash("git filter-branch --msg-filter cat HEAD"));
            let (said, why) = w.decide(setting, &Call::bash(line));
            assert_eq!(said, plain, "{} {line}: {why}", linkworld::shown(setting));
        }
    }
}
