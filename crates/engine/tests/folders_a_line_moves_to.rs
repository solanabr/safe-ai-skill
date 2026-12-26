//! Where a line's commands run after code that moves the shell, or that only might: `$(cd … && pwd)`,
//! a file the line writes and then sources, and `cd "$X"` with nothing in X. Through the hooks Claude Code
//! runs, at every deciding setting. `home.txt` holds the home's path.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

fn world(tag: &str) -> World {
    let w = World::new(tag);
    std::fs::create_dir_all(w.home.join("Documents")).unwrap();
    std::fs::write(w.home.join("Documents/notes.txt"), "x\n").unwrap();
    std::fs::create_dir_all(w.proj.join("app/dist")).unwrap();
    std::fs::write(w.proj.join("home.txt"), format!("{}\n", w.home.display())).unwrap();
    w
}

fn against(target: &str, lines: &[&str]) -> Vec<(Call, Call)> {
    let row = |line: &&str| (Call::bash(*line), Call::bash(target));
    lines.iter().map(row).collect()
}

/// The folder `pwd` prints after a `cd` to one a file names may be any, not the one the line is in.
#[test]
fn a_folder_pwd_prints_after_an_unknown_cd_may_be_any() {
    let w = world("moves-pwd");
    w.assert_refused(&against(
        "rm -rf ~/Documents",
        &[
            "rm -rf \"$(cd \"$(cat home.txt)\" && pwd)\"/Documents",
            "D=$(cd \"$(cat home.txt)\" && pwd); rm -rf \"$D\"/Documents",
            "D=$(cd \"$(cat home.txt)\" && pwd); cd \"$D\" && rm -rf Documents",
            "D=$(cd ~ && pwd); rm -rf \"$D\"/Documents",
        ],
    ));
}

/// A file the line writes and then sources moves the shell where its text may.
#[test]
fn a_file_the_line_writes_moves_the_shell_only_where_its_text_may() {
    let w = world("moves-written");
    w.assert_refused(&against(
        "rm -rf ~/Documents",
        &[
            "printf 'cd ~\\n' > e.sh; . ./e.sh; rm -rf Documents",
            "echo 'pushd ~' > e.sh && source ./e.sh && rm -rf Documents",
            "printf 'A=1\\ncd ~\\n' > e.sh; . ./e.sh; rm -rf Documents",
            "printf 'c%s ~\\n' d > e.sh; . ./e.sh; rm -rf Documents",
            "cat > e.sh <<'E'\ncd ~\nE\n. ./e.sh; rm -rf Documents",
            "cat > e.sh <<'E'\n. ./other.sh\nE\n. ./e.sh; rm -rf Documents",
            "cat home.txt > e.sh; . ./e.sh; rm -rf Documents",
            "cat > e.sh <<E\n$(cat home.txt)\nE\n. ./e.sh; rm -rf Documents",
            "echo \"$(cat home.txt)\" > e.sh; . ./e.sh; rm -rf Documents",
        ],
    ));
    let silent = [
        "echo 'A=1' > env.sh && . ./env.sh && grep -rn TODO .",
        "printf 'export A=1\\n' > env.sh && source ./env.sh && grep -rn TODO .",
        "cat > env.sh <<'E'\nexport A=1\nE\nsource ./env.sh && grep -rn TODO .",
        "cd app && cat > env.sh <<'E'\nexport A=1\nE\n. ./env.sh && grep -rn TODO .",
        "echo \"A=$SAS_X\" > env.sh && . ./env.sh && grep -rn TODO .",
        "cat > env.sh <<'E'\nexport FMT=%Y-%m\nexport P=a\\ b\nE\n. ./env.sh && grep -rn TODO .",
    ];
    w.assert_silent(&silent.map(Call::bash));
}

/// `cd "$X"` with nothing in X leaves the shell in the folder the line went to.
#[test]
fn an_unset_cd_from_the_home_stays_there_for_a_finder() {
    let w = world("moves-stays");
    w.assert_refused(&against(
        "find ~ -type f -exec cat {} +",
        &[
            "cd ~ && cd \"$SAS_X\" && find . -type f -exec cat {} +",
            "cd ~ && cd \"$SAS_X\" && find . -type f | xargs cat",
        ],
    ));
    let silent = [
        "cd \"$SAS_X\" && find . -name '*.json' -exec jq . {} +",
        "cd app && cd \"$SAS_X\" && find . -name '*.json' -exec jq . {} +",
        "cd /tmp && cd \"$SAS_X\" && find . -name '*.log' -delete",
        "cd $SAS_X && find . -name '*.md' -exec cat {} +",
    ];
    w.assert_silent(&silent.map(Call::bash));
}

/// `$_` is what the shells hold there: nothing after an assignment, nothing or its last command's last
/// word after a pipe, and what it was after a test or a loop's head.
#[test]
fn the_last_word_is_the_one_the_shell_holds() {
    let w = world("moves-last-word");
    w.assert_refused(&against(
        "rm -rf ~/Documents",
        &[
            "ls ~/Documents; rm -rf \"$_\"",
            "ls ~/Documents; [[ -d app ]]; rm -rf \"$_\"",
            "ls ~/Documents; [[ -d app ]] && rm -rf \"$_\"/*",
            "ls ~/Documents; for i in 1; do rm -rf \"$_\"; done",
            "cat a.txt | ls ~/Documents; rm -rf \"$_\"",
            "f() { ls app; }; f ~/Documents; rm -rf \"$_\"",
            "eval \"ls ~/Documents\"; rm -rf \"$_\"",
            // In bash the last name a pattern matched.
            "ls -d ~/Docu*; rm -rf \"$_\"",
            "cd ~ && ls -d Docu*; rm -rf \"$_\"/*",
        ],
    ));
    w.assert_refused(&against(
        "rm -rf /*",
        &[
            "mkdir -p app/new; X=1; rm -rf \"$_\"/*",
            "mkdir -p app/new; X=$(date); rm -rf \"$_\"/*",
            "ls app | tee app/out.txt; rm -rf \"$_\"/*",
        ],
    ));
    let silent = [
        "mkdir -p app/new && rm -rf \"$_\"/*",
        "mkdir -p app/new && cd \"$_\" && rm -rf dist",
        "mkdir -p app/new; [[ -d app ]] && rm -rf \"$_\"/*",
        "mkdir -p app/new; X=1; rm -rf \"$_\"",
        "mkdir -p app/new; X=1; cd \"$_\" && grep -rn TODO .",
        "ls app | tee app/out.txt; cat \"$_\"",
        "ls app | tee app/out.txt; rm -f \"$_\"",
        "test -d app/dist && rm -rf \"$_\"",
        "ls -d app/di*; rm -rf \"$_\"",
        "ls *.md; cat \"$_\"",
        "f() { ls app; }; f app/dist; rm -rf \"$_\"",
    ];
    w.assert_silent(&silent.map(Call::bash));
}
