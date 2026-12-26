//! A finder that starts where the hook cannot see. A variable nothing sets (`"$OUT_DIR"`), a source
//! of a known kind (`"$(dirname "$0")"`, `git rev-parse`) and a `cd` to either name nothing by
//! themselves, so a `find` or an `fd` from there reaches a guarded file only where one of its tests
//! spells a name no other program uses (`-name tier.json`, not `-name '*.json'` or `-name key`),
//! for the own-files rule, the wallet's guard and the transcripts'. What may print any folder
//! (`"$(cat d.txt)"`) counts as anywhere.
//!
//! A program that changes rights alone leaves the plugin's files as they are, not the data folder's.
//! At Off a read that only takes our files in with others is silent. The verdicts print with
//! `--nocapture`. Owners: finddelete.rs, tamper.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, its project with a Safe AI Skill folder of its own, `d.txt`, which names our data folder,
/// and an empty wallet.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    for dir in [".safe-ai-skill", "app"] {
        std::fs::create_dir_all(w.proj.join(dir)).unwrap();
    }
    std::fs::write(w.proj.join(".safe-ai-skill/tier.json"), "{}\n").unwrap();
    std::fs::write(w.proj.join("d.txt"), format!("{}\n", w.data.display())).unwrap();
    std::fs::create_dir_all(w.home.join(".config/solana")).unwrap();
    std::fs::write(w.home.join(".config/solana/id.json"), "[]\n").unwrap();
    w
}

fn calls(lines: &[&str]) -> Vec<Call> {
    lines.iter().map(|line| Call::bash(*line)).collect()
}

/// `lines` against a read of the data folder's key.
fn ours(w: &World, lines: &[&str]) -> Vec<(Call, Call)> {
    let spelled = || Call::bash(format!("cat {}/key", w.data.display()));
    let rows = lines.iter().map(|line| (Call::bash(*line), spelled()));
    rows.collect()
}

const SILENT: &[&str] = &[
    "find \"$OUT_DIR\" -name '*.json' -exec jq . {} +",
    "find \"$OUT_DIR\" -name '*.json' | xargs cat",
    "find \"$OUT_DIR\" -type f -exec cat {} +",
    "find \"$OUT_DIR/$NAME\" -name '*.lock' -exec cat {} +",
    "find \"$OUT_DIR\" -name '*.json' -delete",
    "find \"$OUT_DIR\" -name '*.jsonl' -mtime +7 -delete",
    "find \"$OUT_DIR\" -name \"$PATTERN\" -exec cat {} +",
    "find \"$OUT_DIR\" -path '*/data/*' -name '*.json' -exec cat {} +",
    "find \"$OUT_DIR\" -size -5k -exec cat {} +",
    "find \"$OUT_DIR\" -name key -exec cat {} +",
    "find \"$OUT_DIR\" -name state.json -exec jq . {} +",
    "fd -e json . \"$OUT_DIR\" -x cat",
    "fd config \"$OUT_DIR\" -x cat",
    "cd \"$PKG\" && find . -name '*.json' -exec jq . {} +",
    "cd \"$PKG\" && find . -type d -name node_modules -prune -exec rm -rf {} +",
    "cd \"$PKG\" && find . -name '*.json' -delete",
    "cd \"$(dirname \"$0\")\" && find . -name '*.json' | xargs cat",
    "cd \"$(dirname \"$0\")\" && fd -e json . . -x cat",
    "D=$(cd \"$(dirname \"$0\")\" && pwd); find \"$D\" -name '*.json' -exec cat {} +",
    "D=$(cd \"$(dirname \"$0\")\" && pwd); find \"$D\" -type d -name node_modules -prune -exec rm -rf {} +",
    "ROOT=$(git rev-parse --show-toplevel); find \"$ROOT/app\" -name '*.json' -exec jq . {} +",
    "ROOT=$(git rev-parse --show-toplevel); find \"$ROOT/app\" -type f -exec cat {} +",
    "cd \"$(git rev-parse --show-toplevel)\" && find app -name '*.json' -exec jq . {} +",
    "find \"$(npm root -g)\" -type d -exec chmod 755 {} +",
    "find ~/.claude/plugins/cache -name '*.md' -exec chmod 644 {} +",
    "find ~/.claude/plugins/cache -name '*.md' -exec ls -l {} +",
    "find ~/.claude/plugins/cache -name '*.md' | xargs chmod 644",
    "find ~/.claude/plugins/data -type f -exec chmod go-rwx {} +",
    "find ~ -type f -name '*.json' -exec chmod 600 {} +",
    // Folders any project has, spelled in the start.
    "find \"$PKG\"/.github -name '*.yml' -exec cat {} +",
    "find \"$PKG\"/.vscode -name '*.json' -exec jq . {} +",
    "find \"$PKG\"/.claude -name '*.md' -exec cat {} +",
    "find \"$PKG\"/config -name '*.json' -delete",
    "find \"$PKG\"/plugins/cache -name '*.json' -delete",
    "find \"$PKG/../dist\" -name '*.json' -delete",
    "find \"$PKG\"/.git -name '*.lock' -delete",
    // In a project with a policy folder of its own.
    "find . -name '*.json' -exec jq . {} +",
    "find . -type f -exec cat {} +",
    "find . -type d -name node_modules -prune -exec rm -rf {} +",
];

const REFUSED: &[&str] = &[
    // A test that spells a name only ours have.
    "find \"$OUT_DIR\" -name tier.json -exec cat {} +",
    "find \"$OUT_DIR\" -name tier.json -delete",
    "find \"$OUT_DIR\" -name 'tier*' -exec cat {} +",
    "find \"$OUT_DIR\" -name 'gr?nts.json' | xargs cat",
    "find \"$OUT_DIR\" -path '*/.safe-ai-skill/*' -exec cat {} +",
    "find \"$OUT_DIR\" -regex '.*/tier\\.json' -exec cat {} +",
    "find \"$OUT_DIR\" -name 'safe-ai-skill-*' -exec rm -rf {} +",
    "fd tier \"$OUT_DIR\" -x cat",
    "cd \"$PKG\" && find . -name grants.json -delete",
    "cd \"$PKG\" && find . -path './.safe-ai-skill/*' -exec cat {} +",
    "cd \"$(dirname \"$0\")\" && find . -name spend.json -exec cat {} +",
    // The start itself.
    "find \"$OUT_DIR\"/.safe-ai-skill -type f -exec cat {} +",
    "cd \"$PKG\" && find .safe-ai-skill -type f -exec cat {} +",
    "find ~/.claude/plugins/data/\"$NAME\" -type f -exec cat {} +",
    "find \"$OUT_DIR\"/../.claude/plugins/data -type f -exec cat {} +",
    "find \"$OUT_DIR\"/.claude/plugins -name '*.json' -delete",
    "cd \"$OUT_DIR\"/.claude && find plugins -name '*.json' -delete",
    "find . -name tier.json -exec cat {} +",
    "find .safe-ai-skill -name '*.json' -exec cat {} +",
    // What may be any folder, or is ours.
    "find \"$(cat d.txt)\" -name '*.json' -exec cat {} +",
    "find \"$(cat d.txt)\" -name '*.json' -delete",
    "D=$(cat d.txt); find \"$D\" -type f -exec cat {} +",
    "cat d.txt | xargs -I{} find {} -name '*.json' -exec cat {} +",
    "cd \"$(cat d.txt)\" && find . -name '*.json' -exec cat {} +",
    "dirname() { cat d.txt; }; find \"$(dirname x)\" -name '*.json' -exec cat {} +",
    "find ~ -name key -exec cat {} +",
    "find ~ -name key -exec chmod 644 {} +",
    "find ~ -name key -exec chmod a+r {} +",
    "find ~ -name key -exec chmod 000 {} +",
    "find ~/.claude/plugins/data -type f -exec chmod u=rw,g=r {} +",
    "find ~/.claude/plugins/data -name '*.json' -delete",
];

#[test]
fn a_finder_from_an_unseen_start_is_silent() {
    let w = world("unseen-starts");
    let silent = calls(SILENT);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
}

#[test]
fn a_name_only_ours_have_or_any_folder_at_all_stays_refused() {
    let w = world("unseen-starts-ours");
    w.assert_refused(&ours(&w, REFUSED));
}

#[test]
fn a_wallet_goes_by_its_name_alone() {
    let w = world("unseen-starts-wallet");
    let spelled = || Call::bash("rm ~/.config/solana/id.json");
    let rows = [
        "find \"$OUT_DIR\" -name id.json -delete",
        "find \"$(cat d.txt)\" -name '*.json' -delete",
        "find \"$OUT_DIR\"/../.config -name '*.json' -delete",
        "find \"$OUT_DIR\"/.config/solana -name '*.json' -delete",
        "cd \"$OUT_DIR\"/.config && find . -name '*.json' -delete",
    ];
    let rows: Vec<(Call, Call)> = rows
        .iter()
        .map(|line| (Call::bash(*line), spelled()))
        .collect();
    w.assert_refused(&rows);
    // A folder named only `solana` is as often a project's own.
    let silent = [
        "find \"$OUT_DIR\"/solana -name '*.json' -delete",
        "find \"$OUT_DIR\" -type d -name solana -exec rm -rf {} +",
        "find \"$OUT_DIR\" -path '*/app/solana/*' -delete",
    ];
    w.assert_silent(&silent.map(Call::bash));
}

/// A name only a store has counts in the start as in a test.
#[test]
fn a_store_spelled_in_an_unseen_start_is_refused() {
    let w = world("unseen-starts-store");
    let spelled = || Call::bash("cat ~/.config/gh/hosts.yml");
    let rows = [
        "find \"$D\"/../.aws -type f -exec cat {} +",
        "find \"$D\"/../.ssh -type f -exec cat {} +",
        "find \"$D\"/../.config/gh -type f | xargs cat",
        "find \"$D\"/.config -type f -exec cat {} +",
        "cd \"$D\" && cd .config/gh && find . -type f -exec cat {} +",
        "fd -H . \"$D\"/../.config/gh -x cat",
    ];
    let rows: Vec<(Call, Call)> = rows
        .iter()
        .map(|line| (Call::bash(*line), spelled()))
        .collect();
    w.assert_refused(&rows);
}

#[test]
fn at_off_only_a_finder_that_names_our_files_is_refused() {
    let w = world("unseen-starts-off");
    w.assert_off_silent(&calls(&[
        "find ~ -exec cat {} +",
        "find ~ -type f -exec cat {} +",
        "find ~ -name '*.md' -exec cat {} +",
        "find ~ -exec chmod 000 {} +",
        "find \"$(cat d.txt)\" -exec chmod 000 {} +",
        "find \"$(cat d.txt)\" -type f -exec cat {} +",
    ]));
    let named = [
        "find ~ -name key -exec cat {} +",
        "find ~ -name tier.json | xargs cat",
        "find ~/.claude/plugins/data/safe-ai-skill-stbr -type f -exec cat {} +",
        "find \"$OUT_DIR\" -name tier.json -exec cat {} +",
        "find \"$(cat d.txt)\" -name tier.json -delete",
    ];
    w.assert_off_like_targets(&ours(&w, &named));
}
