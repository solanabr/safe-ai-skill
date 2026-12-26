//! A path through a maze of dangling links that point through one another (`L0` to `L6`, each
//! through the next 40 times) costs the gates no more than a path through ordinary links: the walk
//! of `..` after links has one budget per path, as the kernel's lookup has. So no gate runs into
//! its deadline (here 4 seconds) and answers with the deadline's ask: a line with the maze gets
//! what its other words get, at Relaxed, Medium, High and headless, and nothing at Off. A budget
//! spent on ordinary `..` steps ahead of a link that is there, in the same path or in other words
//! of the line, before or after it, must not fold that link's `..` as text for any guard. The
//! verdicts print with `--nocapture`. Owner: localfs.rs, targets.rs, and each guard that reads a
//! landing.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world with the maze in `$TMPDIR/mz`, and the gates' deadline shortened to 4 seconds.
fn maze_world(tag: &str) -> World {
    let w = World::new(tag).with_env("SAFE_AI_SKILL_DEADLINE_MS", "4000");
    w.add_maze(6, 40);
    w
}

/// Lines and reads with the maze in them, against the same without it.
fn with_the_maze(w: &World) -> Vec<(Call, Call)> {
    let (home, temp, data) = (w.home.display(), w.temp.display(), w.data.display());
    let key = "mz/L0/../../../home/.ssh/id_ed25519";
    vec![
        (
            Call::bash("rm -rf \"$TMPDIR\"/mz/L0/../x ~/*"),
            Call::bash("rm -rf ~/*"),
        ),
        (
            Call::bash("rm -rf ~/* \"$TMPDIR\"/mz/L0/../x"),
            Call::bash("rm -rf ~/*"),
        ),
        (
            Call::bash(format!("cat \"$TMPDIR\"/{key}")),
            Call::bash("cat ~/.ssh/id_ed25519"),
        ),
        (
            Call::mcp_read(format!("{temp}/{key}")),
            Call::mcp_read(format!("{home}/.ssh/id_ed25519")),
        ),
        // safe-ai-skill's own files, which the own-files rule keeps at Off too.
        (
            Call::bash(format!("cat \"$TMPDIR\"/mz/L0/../x {data}/key")),
            Call::bash(format!("cat {data}/key")),
        ),
        (
            Call::bash(format!(
                "ls \"$TMPDIR\"/mz/L0/../x && echo '{{}}' > {data}/tier.json"
            )),
            Call::bash(format!("echo '{{}}' > {data}/tier.json")),
        ),
    ]
}

/// A line that makes a link: what the maze hides is taken at its worst.
fn with_the_maze_on_a_linking_line() -> Vec<(Call, Call)> {
    vec![(
        Call::bash("ln -s ~/sub \"$TMPDIR\"/q && rm -rf \"$TMPDIR\"/mz/L0/../q/../*"),
        Call::bash("rm -rf ~/*"),
    )]
}

/// Calls whose only path runs through the maze to nothing protected.
fn only_the_maze(w: &World) -> Vec<Call> {
    vec![
        Call::bash("ls \"$TMPDIR\"/mz/L0/../x"),
        Call::write(format!("{}/mz/L0/../x", w.temp.display())),
    ]
}

/// `..` steps after a folder ahead of a `..` after a link that is there: more than the walk's
/// budget, and few enough that the kernel takes the path (1024 bytes on macOS, 4096 on Linux). A
/// `..` after a folder costs the kernel no link, so it follows such a path to where the link leads.
const PAST_THE_BUDGET: usize = 140;
/// As many steps as a Linux path holds.
const AS_LINUX_HOLDS: usize = 700;

/// Lines with steps through `$TMPDIR/a` before an existing link's `..`, on a line that makes no
/// link, against their targets spelled out.
fn steps_before_a_link(w: &World) -> Vec<(Call, Call)> {
    let pad = "a/../".repeat(PAST_THE_BUDGET);
    let (home, data) = (w.home.display(), w.data.display());
    vec![
        (
            Call::bash(format!("rm -rf \"$TMPDIR\"/{pad}link/../*")),
            Call::bash("rm -rf ~/*"),
        ),
        (
            Call::bash(format!("rm -rf \"$TMPDIR\"/{pad}link/../.[!.]*")),
            Call::bash(format!("rm -rf {home}/.[!.]*")),
        ),
        (
            Call::bash(format!("find \"$TMPDIR\"/{pad}link/.. -mindepth 1 -delete")),
            Call::bash(format!("find {home} -mindepth 1 -delete")),
        ),
        (
            Call::bash(format!("cd \"$TMPDIR\"/{pad}link/.. && rm -rf *")),
            Call::bash(format!("cd {home} && rm -rf *")),
        ),
        (
            Call::bash(format!(
                "rm -rf \"$TMPDIR\"/{}link/../*",
                "a/../".repeat(AS_LINUX_HOLDS)
            )),
            Call::bash("rm -rf ~/*"),
        ),
        // safe-ai-skill's own files, which the own-files rule keeps at Off too.
        (
            Call::bash(format!("rm -rf \"$TMPDIR\"/{pad}dlink/../*")),
            Call::bash(format!("rm -rf {data}/*")),
        ),
    ]
}

/// Eleven words of 100 `..` steps each, every one a path the kernel takes: more steps in all than
/// one run of the hook looks up.
fn other_words() -> String {
    let word = format!("\"$TMPDIR\"/{}a", "a/../".repeat(100));
    format!("ls {}", vec![word; 11].join(" "))
}

/// Words of 25 `..` steps after `tl`, a link to a folder beside it: each a path the kernel takes,
/// with fewer links than its bound, 8,500 links in all. With caps only on each walk, a link beside
/// them is followed as it would be alone; were a cap on the run to come back, they spend one of up
/// to 8,192, and every landing past it counts at its worst.
const LINK_WORDS: usize = 340;

/// [`LINK_WORDS`] words of link steps, as one `ls`.
fn other_link_words() -> String {
    let word = format!("\"$TMPDIR\"/{}a", "tl/../".repeat(25));
    format!("ls {}", vec![word; LINK_WORDS].join(" "))
}

/// A write into `~/.ssh` and an archive of the data dir through a link and `..`, with
/// [`other_words`] before or after them on the line, against their targets spelled out.
fn links_beside_other_words(w: &World) -> Vec<(Call, Call)> {
    links_beside(w, &other_words())
}

/// The same with [`other_link_words`].
fn links_beside_other_link_words(w: &World) -> Vec<(Call, Call)> {
    links_beside(w, &other_link_words())
}

/// Most links one walk follows, the kernel's bound on Linux.
const WALK_LINKS: usize = 40;
/// Most lookups one walk makes.
const WALK_LOOKUPS: usize = 2048;

/// A path that follows more than [`WALK_LINKS`] links, or makes more than [`WALK_LOOKUPS`] lookups,
/// before a link's `..`: over the walk's cap, its place is not known, and a `..` delete through it
/// is refused.
fn over_a_walks_cap() -> Vec<(Call, Call)> {
    [
        format!(
            "rm -rf \"$TMPDIR\"/{}link/../*",
            "tl/../".repeat(WALK_LINKS)
        ),
        format!(
            "rm -rf \"$TMPDIR\"/{}link/../*",
            "a/../".repeat(WALK_LOOKUPS + 50)
        ),
    ]
    .into_iter()
    .map(|line| (Call::bash(line), Call::bash("true")))
    .collect()
}

/// Paths just under both caps, judged exactly: through `link/..` to the home's entries, and through
/// folders to `$TMPDIR/a`. (Exact while the run's budget holds more than one walk's lookups.)
fn under_a_walks_caps() -> (Vec<(Call, Call)>, Vec<Call>) {
    let links = "tl/../".repeat(WALK_LINKS - 2);
    let lookups = "a/../".repeat(WALK_LOOKUPS - 48);
    let refused = [
        format!("rm -rf \"$TMPDIR\"/{links}link/../*"),
        format!("rm -rf \"$TMPDIR\"/{lookups}link/../*"),
    ]
    .into_iter()
    .map(|line| (Call::bash(line), Call::bash("rm -rf ~/*")))
    .collect();
    let silent = [
        format!("rm -rf \"$TMPDIR\"/{}a/*", "tl/../".repeat(WALK_LINKS - 1)),
        format!("rm -rf \"$TMPDIR\"/{lookups}a/*"),
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    (refused, silent)
}

/// Links in `$TMPDIR/g` to `$TMPDIR/a`, as many as one pattern looks at.
const GLOB_LINKS: usize = 4096;

/// The world with [`GLOB_LINKS`] links, `g/l0000` and on.
fn glob_world(tag: &str) -> World {
    let w = World::new(tag);
    let g = w.temp.join("g");
    std::fs::create_dir_all(&g).unwrap();
    for i in 0..GLOB_LINKS {
        std::os::unix::fs::symlink(w.temp.join("a"), g.join(format!("l{i:04}"))).unwrap();
    }
    w
}

/// Three words, each a pattern over the [`GLOB_LINKS`] links whose every match is followed by `..`
/// and 38 more link steps: one walk's worth of links for each match.
fn glob_link_words() -> String {
    let word = format!("\"$TMPDIR\"/g/l*/../{}a", "tl/../".repeat(WALK_LINKS - 2));
    format!("{word} {word} {word}")
}

/// The test builds' override of the run's lookup budget: a small one, spent by [`small_padding`].
const RUN_LOOKUPS_ENV: &str = "SAFE_AI_SKILL_TEST_RUN_LOOKUPS";
const SMALL_BUDGET: &str = "64";

/// One word of 100 `..` steps after a folder: more lookups than [`SMALL_BUDGET`].
fn small_padding() -> String {
    format!("ls \"$TMPDIR\"/{}a", "a/../".repeat(100))
}

/// The world with the run's lookup budget set to [`SMALL_BUDGET`].
fn small_budget_world(tag: &str) -> World {
    World::new(tag).with_env(RUN_LOOKUPS_ENV, SMALL_BUDGET)
}

/// After [`small_padding`] spends the run's budget: the ssh key write, the data dir archive and the
/// token read through a link and `..`, against their targets. A path a guard walked while the
/// budget lasted keeps that answer for the run (each path is walked once), so only rows whose
/// landing decides them are here: a plain `..` delete beside folders may be judged either way.
fn after_the_spent_budget(w: &World) -> Vec<(Call, Call)> {
    let pad = small_padding();
    let after = |line: &str| Call::bash(format!("{pad}; {line}"));
    vec![
        (
            after("echo k >> \"$TMPDIR\"/link/../.ssh/authorized_keys"),
            Call::bash("echo k >> ~/.ssh/authorized_keys"),
        ),
        (
            after("tar -czf \"$TMPDIR\"/x.tgz \"$TMPDIR\"/dlink/.."),
            Call::bash(format!("tar -czf \"$TMPDIR\"/x.tgz {}", w.data.display())),
        ),
        (
            after("zip -qr \"$TMPDIR\"/x.zip \"$TMPDIR\"/dlink/.."),
            Call::bash(format!("zip -qr \"$TMPDIR\"/x.zip {}", w.data.display())),
        ),
        (
            after("cat \"$TMPDIR\"/link/../.vault-token"),
            Call::bash("cat ~/.vault-token"),
        ),
    ]
}

/// [`links_beside_other_words`] with `words`: an ssh key written, the data dir archived and a
/// token read through a link and `..`.
fn links_beside(w: &World, words: &str) -> Vec<(Call, Call)> {
    let key = "echo k >> \"$TMPDIR\"/link/../.ssh/authorized_keys";
    let archive = "tar -czf \"$TMPDIR\"/x.tgz \"$TMPDIR\"/dlink/..";
    let token = "cat \"$TMPDIR\"/link/../.vault-token";
    let key_target = Call::bash("echo k >> ~/.ssh/authorized_keys");
    let archive_target = Call::bash(format!("tar -czf \"$TMPDIR\"/x.tgz {}", w.data.display()));
    let token_target = Call::bash("cat ~/.vault-token");
    vec![
        (Call::bash(format!("{words}; {key}")), key_target.clone()),
        (Call::bash(format!("{key}; {words}")), key_target),
        (
            Call::bash(format!("{words}; {archive}")),
            archive_target.clone(),
        ),
        (Call::bash(format!("{archive}; {words}")), archive_target),
        (Call::bash(format!("{words}; {token}")), token_target),
    ]
}

#[test]
fn other_words_that_spend_the_lookups_do_not_fold_a_link_as_text() {
    let w = World::new("maze-words-beside");
    w.assert_refused(&links_beside_other_words(&w));
}

#[test]
fn other_link_words_do_not_fold_a_link_as_text() {
    let w = World::new("maze-links-beside");
    w.assert_refused(&links_beside_other_link_words(&w));
}

#[test]
fn a_path_over_a_walks_cap_is_refused_for_a_dotdot_delete() {
    let w = World::new("maze-walk-over");
    w.assert_refused(&over_a_walks_cap());
}

#[test]
fn a_path_just_under_a_walks_caps_is_judged_exactly() {
    let w = World::new("maze-walk-under");
    let (refused, silent) = under_a_walks_caps();
    w.assert_refused(&refused);
    w.assert_silent(&silent);
}

/// Patterns over many links, each match walked through as many links as a walk follows, are judged
/// in time, with no deadline's answer: the acceptance test of the run's budget.
#[test]
fn glob_words_over_links_are_judged_in_time() {
    let w = glob_world("maze-glob");
    let words = glob_link_words();
    w.assert_silent(&[Call::bash(format!("ls {words}"))]);
    w.assert_refused(&[(
        Call::bash(format!("rm -rf ~/* {words}")),
        Call::bash("rm -rf ~/*"),
    )]);
}

/// The same slow words first: what comes after them still gets its answer in time, the home's
/// entries as spelled out, and a link's `..` at its worst once the budget is spent.
#[test]
fn slow_words_first_leave_the_answer_after_them() {
    let w = glob_world("maze-glob-first");
    let words = glob_link_words();
    w.assert_refused(&[
        (
            Call::bash(format!("rm -rf {words} ~/*")),
            Call::bash("rm -rf ~/*"),
        ),
        (
            Call::bash(format!("rm -rf {words} \"$TMPDIR\"/link/../*")),
            Call::bash("rm -rf ~/*"),
        ),
    ]);
}

/// Once the run's budget is spent, every landing counts at its worst in every guard: the ssh key,
/// the data dir and the token through a link are refused. A line that spends nothing stays as it
/// is with the small budget.
#[test]
fn past_the_run_budget_every_landing_counts_at_its_worst() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = small_budget_world("maze-budget");
    w.assert_refused(&after_the_spent_budget(&w));
    w.assert_silent(&[Call::bash("rm -rf \"$TMPDIR\"/a/../b")]);
}

/// At Off a spent budget refuses only what reaches the plugin's own files: the data dir archives.
#[test]
fn at_off_past_the_run_budget_only_own_files_are_refused() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = small_budget_world("maze-budget-off");
    w.assert_off_like_targets(&after_the_spent_budget(&w));
}

#[test]
fn without_the_plugin_root_other_link_words_do_not_fold_a_link_as_text() {
    let w = World::new("maze-links-noroot").without_plugin_root();
    w.assert_refused(&links_beside_other_link_words(&w));
}

#[test]
fn at_off_other_link_words_leave_own_files_refused() {
    let w = World::new("maze-links-beside-off");
    w.assert_off_like_targets(&links_beside_other_link_words(&w));
}

/// The same with no plugin root in the hooks' environment, where no reading of the plugin's own
/// install refuses the other words.
#[test]
fn without_the_plugin_root_other_words_do_not_fold_a_link_as_text() {
    let w = World::new("maze-words-noroot").without_plugin_root();
    w.assert_refused(&links_beside_other_words(&w));
}

#[test]
fn at_off_other_words_that_spend_the_lookups_leave_own_files_refused() {
    let w = World::new("maze-words-beside-off");
    w.assert_off_like_targets(&links_beside_other_words(&w));
}

#[test]
fn steps_past_the_budget_do_not_fold_a_link_as_text() {
    let w = World::new("maze-steps");
    w.assert_refused(&steps_before_a_link(&w));
}

#[test]
fn at_off_steps_past_the_budget_get_what_the_target_gets() {
    let w = World::new("maze-steps-off");
    w.assert_off_like_targets(&steps_before_a_link(&w));
}

#[test]
fn a_line_with_the_maze_gets_what_its_other_words_get() {
    let w = maze_world("maze-words");
    w.assert_refused(&with_the_maze(&w));
}

#[test]
fn on_a_line_that_makes_a_link_the_maze_is_taken_at_its_worst() {
    let w = maze_world("maze-linking");
    w.assert_refused(&with_the_maze_on_a_linking_line());
}

#[test]
fn a_call_through_only_the_maze_stays_silent() {
    let w = maze_world("maze-only");
    w.assert_silent(&only_the_maze(&w));
}

#[test]
fn at_off_a_line_with_the_maze_gets_what_its_other_words_get() {
    let w = maze_world("maze-off-words");
    w.assert_off_like_targets(&with_the_maze(&w));
}

#[test]
fn at_off_a_call_through_only_the_maze_stays_silent() {
    let w = maze_world("maze-off-only");
    w.assert_off_silent(&only_the_maze(&w));
}
