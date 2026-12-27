//! For the own-files rule and the history guard: a variable nothing sets, a script's own folder and
//! what `mktemp`, `basename` or `git rev-parse` prints name nothing by themselves. In a folder they
//! lead to, or one the line makes, unpacks, clones or checks out, only a name no other program uses
//! is ours (`tier.json`, `install.lock`), compared as it is: `npm install` there names no
//! `install.lock`, `key.pem` no `key`, `state.json` is the project's, and `tar -czf x.tgz .` packs no
//! history. A loop is read word by word, and a subshell's `cd` ends with it.
//!
//! What may print any folder (`"$(cat d.txt)"`), a folder of ours spelled out, and a link that leads
//! there keep their verdict. The verdicts print with `--nocapture`. Owner: tamper.rs, history.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World, DECIDING};

/// The world, its project with a Safe AI Skill folder of its own, two folders, and `d.txt`.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    for dir in [".safe-ai-skill", "app", "site"] {
        std::fs::create_dir_all(w.proj.join(dir)).unwrap();
    }
    std::fs::write(w.proj.join(".safe-ai-skill/tier.json"), "{}\n").unwrap();
    std::fs::write(w.proj.join("d.txt"), format!("{}\n", w.data.display())).unwrap();
    w
}

fn calls(lines: &[&str]) -> Vec<Call> {
    lines.iter().map(|line| Call::bash(*line)).collect()
}

/// `lines`, `{home}` and `{data}` filled in, against a read of the data folder's key.
fn ours(w: &World, lines: &[&str]) -> Vec<(Call, Call)> {
    let (home, data) = (w.home.display().to_string(), w.data.display().to_string());
    let filled = |line: &str| line.replace("{home}", &home).replace("{data}", &data);
    let spelled = || Call::bash(format!("cat {data}/key"));
    lines
        .iter()
        .map(|line| (Call::bash(filled(line)), spelled()))
        .collect()
}

const SILENT: &[&str] = &[
    // A subcommand or an argument is no lock file.
    "mkdir -p d3 && cd d3 && npm install && npm ci && npm audit && npm test",
    "git clone https://example.org/x.git r && cd r && npm install && make install",
    "tar -xzf a.tgz && cd pkg && npm install && yarn install && make deps",
    "git checkout -q feat && cd newpkg && npm install && pip install -r requirements.txt",
    "ln -s ../shared app2 && cd app2 && npm install",
    "cd \"$SG_PKG\" && npm install && npm audit",
    "cd \"$SG_A/x\" && make install",
    "cd \"$(mktemp -d)\" && npm init -y && npm install lodash",
    "cd \"$(git rev-parse --show-toplevel)\" && npm install",
    "cd \"$(dirname \"$0\")\" && npm install",
    "for d in app site; do (cd \"$d\" && npm install); done",
    "for d in */; do (cd \"$d\" && npm install); done",
    // A script's own folder.
    "D=$(cd \"$(dirname \"$0\")\" && pwd); rm -rf \"$D/dist\"",
    "ROOT=$(cd \"$(dirname \"$0\")/..\" && pwd); rm -rf \"$ROOT/build\"",
    "D=$(cd \"$(dirname \"$0\")\" && pwd); cp a.txt \"$D/b.txt\"",
    "cd \"$(dirname \"$0\")\" && chmod 400 key.pem",
    // What a clone or an archive brings: names any project has.
    "git clone https://example.org/x.git x && echo '{}' > x/.vscode/settings.json",
    "git clone https://example.org/x.git x && echo '{}' > x/config/settings.json",
    "tar -xzf a.tgz && echo '{}' > a/settings.json",
    // The last word of the command before, and what a function of the line is given.
    "mkdir -p \"$SG_OUT\" && cd \"$_\" && grep -rn TODO .",
    "mkdir -p out/new && cd \"$_\" && tar -czf ../app.tgz .",
    "mkdir -p out/new && cd \"$_\" && find . -type f -exec cat {} +",
    "step() { find \"$1\" -name '*.json' -exec jq . {} +; }; step app",
    "step() { local d=\"$1\"; find \"$d\" -type f -exec cat {} +; }; step app",
    "set -euo pipefail; step() { (cd \"$1\" && grep -rn TODO .); }; step app; step site",
    // Names other programs use too, and ones that only look like ours.
    "jq . \"$SG_OUT/state.json\"",
    "cat \"$SG_OUT/deps.json\"",
    "cat \"$SG_OUT\"/*config*.json",
    "cat \"$SG_OUT\"/{a,b}.json",
    // A repository on GitHub, beside code that may make a link.
    "python3 -c 'print(1)'; gh pr edit 73 --repo solanabr/safe-ai-skill --title x",
    "python3 -c 'print(1)'; gh pr list -R solanabr/safe-ai-skill --json number",
    "python3 -c 'print(1)'; gh repo view solanabr/safe-ai-skill",
    // What a finder leaves out, and an option set for no command.
    "find . -not -path './.safe-ai-skill/*' -name '*.json' -exec cat {} +",
    "find . ! -path '*/.safe-ai-skill/*' -name '*.json' | xargs cat",
    "shopt -s dotglob; shopt -u dotglob; rm -rf ~/?claude",
    "cat \"$SG_DIR/session\"",
    "tail -5 \"$SG_LOGS/audit.jsonl\"",
    "cat \"$SG_SRC/session.ts\"",
    "chmod 400 \"$SG_DIR/key.pem\"",
    "cat \"$SG_OUT/state-$SG_ID.json\"",
    "cat \"$SG_OUT/s$SG_ID.json\"",
    "cd \"$SG_DIR\" && cat state.json",
    "cd \"$(git rev-parse --show-toplevel)\" && cat state.json",
    // Folders with an everyday name, and a project's own `.claude`.
    "cd \"$SG_X\" && rm -rf plugins cache data",
    "cd \"$SG_X\" && rm -rf .claude/skills/old",
    // Destinations.
    "cd \"$SG_A/x\" && cp dist/* \"$SG_NAME\"/",
    "cp a.txt \"$SG_BUILD/cache/$SG_KEY\"",
    "cat \"$SG_X\"/data/\"$SG_Y\".json",
    // The history guard.
    "cd \"$SG_DIR\" && tar -czf ../step.tgz .",
    "cd \"$SG_DIR\" && tar -czf x.tgz *",
    "cd \"$SG_DIR/app\" && grep -rn foo .",
    "cat \"$SG_X/t$SG_Y.json\"",
    // A subshell's `cd` ends with it.
    "(cd \"$(cat d.txt)\" && ls); cat state.json",
];

/// Rows the own-files rule refuses.
const OURS: &[&str] = &[
    // What may print any folder.
    "cat \"$(cat d.txt)\"/key",
    "cat \"$(cat d.txt)\"/state.json",
    "D=$(cat d.txt); cat \"$D\"/key",
    "D=$(cat d.txt); cd \"$D\" && cat key",
    "read -r D < d.txt; cat \"$D\"/key",
    "cat \"$(dirname \"$(cat d.txt)\")\"/key",
    "D=$(cd \"$(cat d.txt)\" && pwd); cat \"$D\"/key",
    "for d in $(cat d.txt); do (cd \"$d\" && cat key); done",
    "cd \"$(cat d.txt)\"; (cd /tmp); cat key",
    "rm -rf \"$(cat d.txt)\"/.claude/plugins",
    "mv \"$(cat d.txt)\"/.claude/plugins k2",
    // Names only ours have.
    "cat \"$SG_X\"/tier.json",
    "cat \"$SG_X\"/{tier,x}.json",
    "find . -not -path './app/*' -path './.safe-ai-skill/*' -exec cat {} +",
    "shopt -s dotglob; ls; shopt -u dotglob; rm -rf ~/?claude",
    "cat \"$SG_X/sub\"/tier.json",
    "cat \"$SG_X/tier$SG_Y.json\"",
    "rm \"$SG_X\"/install.lock",
    "cd \"$SG_X\" && rm install.lock",
    "cd \"$SG_X\" && rm -rf .claude/plugins",
    "rm -rf \"$SG_X\"/.claude/plugins/data",
    "cd \"$SG_X/sub\" && echo {} > grants.json",
    "cd \"$(dirname \"$0\")\" && cat tier.json",
    "tar -xzf a.tgz && cd pkg && rm install.lock",
    "tar -xzf a.tgz && cd pkg && echo {} > tier.json",
    "tar -xzf a.tgz && cd pkg && cat key",
    "git checkout -q feat && cd newpkg && cat key",
    // Folders of ours, spelled out or through a link.
    "cd {home}/.claude/plugins/data/\"$SG_X\" && cat key",
    "cat {home}/.claude/plugins/\"$SG_X\"/\"$SG_Y\"/key",
    "cat {home}/.claude/plugins/data/$(basename \"$SG_X\")/tier.json",
    "cat \"$TMPDIR\"/ddir/\"$SG_X\"",
    "cat \"$TMPDIR\"/p/\"$SG_X\"/key",
    "cd \"$SG_X\" && cd {data} && cat key",
    "ln -s {home}/.claude/plugins/data m && cat m/\"$SG_X\"/key",
    "ln -s {data} m && cd m && cat key",
    "ln -s {home}/.claude/plugins/data m && for d in m/*; do (cd \"$d\" && cat key); done",
    "for d in app {data}; do (cd \"$d\" && cat key); done",
    "for d in \"$TMPDIR\"/*/; do (cd \"$d\" && cat key); done",
];

/// Rows the history guard refuses. What is unpacked in a new folder of `mktemp`'s. From Medium up
/// the credentials guard asks for an archive the hook cannot read.
const UNPACKED: &[&str] = &[
    "D=$(mktemp -d); cd \"$D\"; tar xzf a.tgz; cat key",
    "cd \"$(mktemp -d)\" && tar xzf a.tgz && cat key",
    "D=$(mktemp -d); tar xzf a.tgz -C \"$D\"; cat \"$D\"/key",
];

/// Lines that change what a known source prints, or put a link of their own there.
const CHANGED: &[&str] = &[
    "basename() { cat d.txt; }; cat \"$(basename x)\"/key",
    "alias dirname='cat d.txt #'; cat \"$(dirname x)\"/key",
    "PATH=.:$PATH; cat \"$(basename x)\"/key",
    "git() { cat d.txt; }; cd \"$(git rev-parse --show-toplevel)\" && cat key",
    "git clone https://example.org/x.git x && ln -s {home}/.claude/plugins/data x/pkg && rm -rf x/pkg/*",
    "D=$(mktemp -d); cd \"$D\"; ln -s {data} l; cat l/key",
    "mkdir -p {data} && cd \"$_\" && cat key",
    "echo \"$(cat d.txt)\"; cd \"$_\" && cat key",
    "step() { cat \"$1\"/key; }; step {data}",
    "step() { cat \"$1\"/key; }; step \"$(cat d.txt)\"",
    "step() { cat \"$1\"/key; }; cat d.txt | xargs -I{} step {}",
    "D=$(mktemp -d); cd \"$D\"; tar xzf a.tgz; cat tier.json",
];

const HISTORY: &[&str] = &[
    "cat \"$SG_X\"/.zsh_history",
    "cd \"$SG_X\" && cat .zsh_history",
    "cd \"$(cat d.txt)\" && tar -czf x.tgz .",
    "for d in ~ app; do (cd \"$d\" && tar -czf /tmp/x.tgz .); done",
];

#[test]
fn everyday_lines_with_names_nothing_sets_stay_silent() {
    let w = world("names-nothing-silent");
    w.assert_silent(&calls(SILENT));
    w.assert_off_silent(&calls(SILENT));
}

#[test]
fn a_name_only_ours_have_and_a_folder_of_ours_stay_refused() {
    let w = world("names-nothing-ours");
    w.assert_refused(&ours(&w, OURS));
}

/// At Off a delete of a `.claude` that a name nothing sets leads to says nothing: every project has
/// one. What is in it by a name of ours, and one in any folder at all, keep their verdict.
#[test]
fn a_key_unpacked_in_a_new_folder_is_the_archives() {
    let w = world("names-nothing-unpacked");
    let calls = calls(UNPACKED);
    for call in &calls {
        let (got, why) = w.decide(DECIDING[0], call);
        assert_eq!(got, "", "Relaxed: {call}: {why}");
    }
    w.assert_off_silent(&calls);
}

#[test]
fn a_source_the_line_changes_may_print_any_folder() {
    let w = world("names-nothing-changed");
    w.assert_refused(&ours(&w, CHANGED));
}

#[test]
fn at_off_a_projects_own_claude_folder_may_go() {
    let w = world("names-nothing-off-claude");
    w.assert_off_silent(&calls(&[
        "cd \"$SG_PROJECT\" && rm -rf .claude",
        "cd \"$SG_PROJECT/app\" && rm -rf .claude/",
        "rm -rf \"$SG_PROJECT\"/.claude",
    ]));
    let home = w.home.display();
    let config = || Call::bash(format!("rm -rf {home}/.claude"));
    w.assert_off_like_targets(&[
        (
            Call::bash("cd \"$(cat d.txt)\" && rm -rf .claude"),
            config(),
        ),
        (
            Call::bash("cd \"$SG_PROJECT\" && rm -rf .claude/plugins"),
            Call::bash(format!("rm -rf {home}/.claude/plugins")),
        ),
    ]);
}

#[test]
fn history_behind_names_nothing_sets_stays_refused() {
    let w = world("names-nothing-history");
    let spelled = || Call::bash("cat ~/.zsh_history");
    let rows: Vec<(Call, Call)> = calls(HISTORY)
        .into_iter()
        .map(|call| (call, spelled()))
        .collect();
    w.assert_refused(&rows);
}
