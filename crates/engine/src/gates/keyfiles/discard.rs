//! Whether a git discard over the whole tree loses anything, read from the repository files.
//!
//! The git guard asks before a discard of uncommitted work at Off and Relaxed. [`losing_nothing`]
//! names the discards of a command line that lose nothing, which have no opinion there instead:
//!
//! - the work tree matches the index: every file the index tracks has the size, modification
//!   second and executable bit the index records, and none is racily clean (modified in the
//!   second the index was written or later, where git would compare content); off unix, where
//!   those fields cannot tell, every file has the recorded size and holds its blob, as it is or
//!   after git's line-ending conversion ([`eol`]); and no folder above a tracked file is a link;
//! - for the forms that also reset the index (`reset --hard/--merge/--keep`, `checkout -f`,
//!   `switch -f`/`--discard-changes`, `restore --staged --worktree`, a source of `HEAD`), the
//!   index matches `HEAD`: its cache tree is valid over every entry and names `HEAD`'s tree;
//! - a `git clean` finds no untracked file in its scope that git does not ignore (any untracked
//!   one with `-x`), and no repository in the tree when `-f` is given twice.
//!
//! Git is never run: a repository's config can name programs git runs (an fsmonitor, a clean
//! filter). The index comes from [`gittracked::index_snapshot`], `HEAD`'s tree from [`gitobj`],
//! the ignore rules from this module's parent.
//!
//! Every doubt keeps the ask: a commit or branch other than `HEAD` (its files may land on
//! untracked ones), an option or a git-level option not read here (`--recurse-submodules`,
//! `-c`), a directory the line does not spell out (an expansion, `cd -`, a subshell, a wrapper,
//! `GIT_*` variables), a step before the discard that may change files (anything but `cd`,
//! `echo`-like commands, read-only git and discards that lose nothing), an entry this module does
//! not judge (unmerged, skip-worktree, intent-to-add, a sparse directory), a split or sparse
//! index, `core.worktree`, an include or SHA-256 objects in the repository config, replaced
//! objects, and every cap.
//!
//! [`checkouts_of_paths`] reads the same repository files for the git guard: which
//! `git checkout <word>` commands git reads as a checkout of paths rather than of a branch.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};

use super::clean::Clean;
use super::{
    common_dir, find_root, git_dir, is_ignored, last_match, load_rules, read_capped, Repo, Rule,
    Scope, SESSION_CAPS,
};
use crate::context::shell::{self, SimpleCommand, Step, Word};
use crate::gates::gitguard;
use crate::verify::gitobj;
use crate::verify::gittracked::{self, IndexSnapshot, IndexStat};

mod eol;

/// Most index entries read; a larger index keeps the ask.
const MAX_ENTRIES: usize = 200_000;
/// Deepest folder level walked below a `git clean` scope.
const MAX_DEPTH: usize = 32;
/// Environment variables that move git to another repository, work tree or index.
pub(crate) const GIT_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
];
/// Git subcommands that change no file (`--output` aside).
const READ_ONLY: &[&str] = &[
    "status",
    "diff",
    "log",
    "show",
    "fetch",
    "rev-parse",
    "ls-files",
    "describe",
];
/// Programs that change no file without a redirect.
const INERT: &[&str] = &["echo", "printf", "pwd", "true", "ls"];

/// What a command of the line is to the check.
enum Seen {
    /// It changes no file.
    Inert,
    /// A discard that loses nothing, and so changes no file either.
    Lossless,
    /// Anything else: what runs after it is not judged.
    Other,
}

/// The top-level git commands of the line `command`, typed in `cwd`, that discard nothing, by
/// index into [`shell::parse`]'s commands: each a discard that loses nothing (see the module
/// docs), with only `cd` and commands that change no file before it.
pub(crate) fn losing_nothing(command: &str, cwd: &Path) -> Vec<usize> {
    let mut spared = Vec::new();
    let moved = GIT_VARS.iter().any(|v| std::env::var_os(v).is_some());
    if moved || command.contains("GIT_") {
        return spared;
    }
    let parsed = shell::parse(command);
    if parsed.unparseable || !parsed.functions.is_empty() {
        return spared;
    }
    let deadline = Instant::now() + SESSION_CAPS.time;
    let mut dir = cwd.to_path_buf();
    // The `cd`s on the way: each must have surely run by the time a discard does, whatever came
    // before it (`ls x && cd b`, `printf '%d' y && cd b`).
    let mut moves: Vec<usize> = Vec::new();
    // In the order the shell runs them, inside the script the line itself is; a subshell, a
    // substitution, an assignment or a script of its own ends the walk.
    let mut entered = false;
    for step in &parsed.steps {
        let at = match *step {
            Step::Enter { .. } if !entered => {
                entered = true;
                continue;
            }
            Step::Run(at) if entered => at,
            _ => break,
        };
        let Some(cmd) = parsed.commands.get(at) else {
            break;
        };
        if cmd.indirect || cmd.writes_file {
            break;
        }
        let piped = parsed
            .streams_of(at)
            .is_some_and(|s| s.pipes_in || s.pipes_out);
        let seen = match cmd.words.first().map(|w| w.text.as_str()) {
            Some("cd" | "pushd") if !piped => match cd(&dir, cmd) {
                Some(to) => {
                    dir = to;
                    moves.push(at);
                    Seen::Inert
                }
                None => Seen::Other,
            },
            Some("git") => judge(&dir, &cmd.words, deadline),
            Some(program) if INERT.contains(&program) => Seen::Inert,
            _ => Seen::Other,
        };
        // `ls nothere && cd ../b; git checkout .` runs in the first directory.
        let moved = moves.iter().all(|&m| parsed.ran_before_strictly(m, at));
        match seen {
            Seen::Inert => {}
            Seen::Lossless if moved => spared.push(at),
            Seen::Lossless | Seen::Other => break,
        }
    }
    spared
}

/// The `git checkout <word>` commands of the line `command`, typed in `cwd`, whose one word git reads
/// as a path ([`names_path`]), by index into [`shell::parse`]'s commands. The directory each runs in
/// is followed through `cd`, `pushd` and `git -C`, and past the scripts inside the line (a subshell,
/// a compound command that writes a pipe), whose `cd` is gone after them; a line this module cannot
/// follow that far (a `cd` it cannot place, `popd`, an assignment, `GIT_*` variables) is judged up to
/// there, or up to the end of the script it is in.
pub(crate) fn checkouts_of_paths(command: &str, cwd: &Path) -> Vec<usize> {
    let mut found = Vec::new();
    let moved = GIT_VARS.iter().any(|v| std::env::var_os(v).is_some());
    if moved || command.contains("GIT_") {
        return found;
    }
    let parsed = shell::parse(command);
    if parsed.unparseable || !parsed.functions.is_empty() {
        return found;
    }
    let mut dir = cwd.to_path_buf();
    let mut moves: Vec<usize> = Vec::new();
    // The folder and the moves outside each script the walk is inside of.
    let mut outer: Vec<(PathBuf, usize)> = Vec::new();
    // How deep the script is whose folder the walk lost: its commands are passed over.
    let mut lost: Option<usize> = None;
    let mut entered = false;
    for step in &parsed.steps {
        let at = match *step {
            Step::Enter { .. } if !entered => {
                entered = true;
                continue;
            }
            Step::Enter { .. } => {
                outer.push((dir.clone(), moves.len()));
                continue;
            }
            Step::Leave => match outer.pop() {
                Some((back, made)) => {
                    dir = back;
                    moves.truncate(made);
                    lost = lost.filter(|&depth| outer.len() >= depth);
                    continue;
                }
                None => break,
            },
            Step::Run(_) if lost.is_some() => continue,
            Step::Run(at) if entered => at,
            _ => break,
        };
        let Some(cmd) = parsed.commands.get(at) else {
            break;
        };
        let piped = parsed
            .streams_of(at)
            .is_some_and(|s| s.pipes_in || s.pipes_out);
        match cmd.words.first().map(|w| w.text.as_str()) {
            Some("cd" | "pushd") => match (!cmd.indirect && !piped).then(|| cd(&dir, cmd)) {
                Some(Some(to)) => {
                    dir = to;
                    moves.push(at);
                }
                _ if !outer.is_empty() => lost = Some(outer.len()),
                _ => break,
            },
            Some("popd") if !outer.is_empty() => lost = Some(outer.len()),
            Some("popd") => break,
            Some("git") if moves.iter().all(|&m| parsed.ran_before_strictly(m, at)) => {
                let Some((dir, "checkout", rest)) = git_at(&dir, &cmd.words) else {
                    continue;
                };
                let words = gitguard::plain_checkout(rest).unwrap_or_default();
                if let [word] = words.as_slice() {
                    if names_path(&dir, word) {
                        found.push(at);
                    }
                }
            }
            _ => {}
        }
    }
    found
}

/// Whether git, run in `dir`, reads `word` as a path where it stands alone in `git checkout
/// <word>`: it names a file or folder there, and nothing git takes for a commit first ([`no_ref`]):
/// no ref of that repository, no revision syntax, no object id or `describe` name it may
/// abbreviate. Every doubt reads it as a commit, which git switches to.
fn names_path(dir: &Path, word: &Word) -> bool {
    let t = word.text.as_str();
    if word.dynamic || word.splits || t.is_empty() || t.starts_with('-') {
        return false;
    }
    let revision = t.contains([':', '^', '~']) || t.contains("@{") || t.contains("...");
    let hex = |h: &str| h.len() >= 4 && h.bytes().all(|b| b.is_ascii_hexdigit());
    let described = t.rsplit_once("-g").is_some_and(|(_, h)| hex(h));
    if revision || t == "@" || hex(t) || described {
        return false;
    }
    if std::fs::symlink_metadata(dir.join(t)).is_err() {
        return false;
    }
    let Ok(base) = crate::localfs::canonicalize(dir) else {
        return false;
    };
    if crate::localfs::is_foreign(&base) {
        return false;
    }
    let Some(root) = find_root(&base) else {
        return false;
    };
    let (Some(git), Some(common)) = (git_dir(&root), common_dir(&root)) else {
        return false;
    };
    is_repository(&git, &common) && no_ref(&git, &common, t)
}

/// Whether the repository with git dir `git` and common dir `common` has no ref that git's lookup
/// of `name` finds: `name` itself in the git dir (`FETCH_HEAD`, any file there that holds an object
/// id or `ref:`), `refs/name`, `refs/tags/name`, `refs/heads/name`, `refs/remotes/name`,
/// `refs/remotes/name/HEAD`, or a remote-tracking `refs/remotes/<remote>/name` that `git checkout`
/// may make a branch of; loose or in `packed-refs`. A reftable store, `packed-refs` that cannot
/// be read whole and a config that may move the repository count as holding one.
fn no_ref(git: &Path, common: &Path, name: &str) -> bool {
    let configs = [
        git.join("config"),
        git.join("config.worktree"),
        common.join("config"),
    ];
    let unread = |line: &str| {
        line.starts_with("[include")
            || line.starts_with("refstorage=")
            || line.starts_with("worktree=")
    };
    if crate::localfs::exists(common.join("reftable"))
        || configs.iter().any(|c| config_has(c, unread))
    {
        return false;
    }
    let names: Vec<String> = ["refs/", "refs/tags/", "refs/heads/", "refs/remotes/"]
        .iter()
        .map(|prefix| format!("{prefix}{name}"))
        .chain(std::iter::once(format!("refs/remotes/{name}/HEAD")))
        .collect();
    // A folder is no ref: `refs/heads/src/` only holds `src/…` branches.
    let a_ref = |path: &Path| std::fs::symlink_metadata(path).is_ok_and(|m| !m.is_dir());
    for dir in [git, common] {
        // A file at the top holds a ref when git can read one from it.
        let top = dir.join(name);
        if a_ref(&top) {
            let mut start = Vec::new();
            let opened = crate::policy::tier::open_regular(&top);
            let read = opened.is_ok_and(|f| f.take(64).read_to_end(&mut start).is_ok());
            let id = start.len() >= 40 && start[..40].iter().all(u8::is_ascii_hexdigit);
            if !read || id || start.starts_with(b"ref:") {
                return false;
            }
        }
        if names.iter().any(|n| a_ref(&dir.join(n))) {
            return false;
        }
        let remotes = match std::fs::read_dir(dir.join("refs/remotes")) {
            Ok(remotes) => remotes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return false,
        };
        if remotes.flatten().any(|r| a_ref(&r.path().join(name))) {
            return false;
        }
    }
    let packed = common.join("packed-refs");
    match std::fs::symlink_metadata(&packed) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
        Err(_) => return false,
        Ok(_) => {}
    }
    let Some(bytes) = read_capped(&packed, 16 * 1024 * 1024) else {
        return false;
    };
    let tracking = |r: &str| {
        r.strip_prefix("refs/remotes/")
            .and_then(|r| r.strip_suffix(name))
            .is_some_and(|remote| remote.len() > 1 && remote.ends_with('/'))
    };
    !String::from_utf8_lossy(&bytes).lines().any(|line| {
        let Some((_, refname)) = line.split_once(' ') else {
            return false;
        };
        let refname = refname.trim_end_matches('\r');
        !line.starts_with(['#', '^']) && (names.iter().any(|n| n == refname) || tracking(refname))
    })
}

/// Where `cd DIR` (or `pushd DIR`) in `dir` goes. `None` for any other form, a target that is
/// not a literal word, one `CDPATH` may send elsewhere, and one that is no directory (the `cd`
/// fails, and after a `;` the rest runs where it was).
fn cd(dir: &Path, cmd: &SimpleCommand) -> Option<PathBuf> {
    let [_, to] = cmd.words.as_slice() else {
        return None;
    };
    let t = to.text.as_str();
    if to.dynamic || to.splits || t.is_empty() || t.starts_with(['-', '~']) {
        return None;
    }
    if crate::gates::targets::searches_cdpath(t)
        && std::env::var_os("CDPATH").is_some_and(|v| !v.is_empty())
    {
        return None;
    }
    let to = dir.join(t);
    crate::localfs::is_dir(&to).then_some(to)
}

/// The directory the git command `words` runs in from `dir`, its subcommand and the words after
/// it. `None` behind a git-level option other than `-C` with a literal directory and those that
/// change neither the repository nor how it is read.
fn git_at<'a>(dir: &Path, words: &'a [Word]) -> Option<(PathBuf, &'a str, &'a [Word])> {
    let mut dir = dir.to_path_buf();
    let mut i = 1;
    loop {
        let w = words.get(i)?;
        let t = w.text.as_str();
        match t {
            "-C" => {
                let to = words.get(i + 1)?;
                let text = to.text.as_str();
                if to.dynamic || to.splits || text.is_empty() || text.starts_with('~') {
                    return None;
                }
                dir = dir.join(text);
                i += 2;
            }
            "--no-pager" | "-P" | "-p" | "--paginate" | "--no-optional-locks" => i += 1,
            _ if w.dynamic || w.splits || t.starts_with('-') => return None,
            _ => return Some((dir, t, &words[i + 1..])),
        }
    }
}

/// What the git command `words`, run in `dir`, is to the check.
fn judge(dir: &Path, words: &[Word], deadline: Instant) -> Seen {
    let Some((dir, sub, rest)) = git_at(dir, words) else {
        return Seen::Other;
    };
    if rest.iter().any(|w| w.dynamic || w.splits) {
        return Seen::Other;
    }
    // A fetch onto a local branch (`other:main`, `-u`) may move the one checked out. A repository
    // URL (`https://…`, `git@host:path`) is no refspec.
    let url =
        |t: &str| t.contains("://") || t.split_once(':').is_some_and(|(at, _)| at.contains('@'));
    let updates = |w: &Word| {
        let t = w.text.as_str();
        (t.contains(':') && !url(t))
            || matches!(t, "-u" | "--update-head-ok")
            || t.starts_with("--update-h")
    };
    if sub == "fetch" && rest.iter().any(updates) {
        return Seen::Other;
    }
    let lossless = match sub {
        _ if READ_ONLY.contains(&sub) => {
            return match rest.iter().any(|w| w.text.starts_with("--output")) {
                true => Seen::Other,
                false => Seen::Inert,
            };
        }
        "clean" => {
            let clean = Clean::parse(rest);
            if clean.dry {
                return Seen::Inert;
            }
            !clean.spares() && cleans_nothing(&clean, &dir, deadline)
        }
        "reset" => reset_source(rest).is_some_and(|s| restores_nothing(&dir, s, deadline)),
        "checkout" => checkout_source(rest)
            .or_else(|| plain_source(rest))
            .is_some_and(|s| restores_nothing(&dir, s, deadline)),
        "switch" => switch_source(rest).is_some_and(|s| restores_nothing(&dir, s, deadline)),
        "restore" => restore_source(rest).is_some_and(|s| restores_nothing(&dir, s, deadline)),
        _ => false,
    };
    match lossless {
        true => Seen::Lossless,
        false => Seen::Other,
    }
}

// ---- the forms ---------------------------------------------------------------------------

/// Where a discard takes the files it writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source<'a> {
    /// The index: unstaged edits go.
    Index,
    /// `HEAD`: staged changes go too.
    Head,
    /// The commit of this branch, which must be the one checked out.
    Branch(&'a str),
}

/// `t` is the long option `name` or an abbreviation git takes (at least `min` bytes).
fn long(t: &str, name: &str, min: usize) -> bool {
    t.len() >= min && name.starts_with(t)
}

fn is_head(t: &str) -> bool {
    matches!(t, "HEAD" | "@")
}

/// A cluster of the short options in `flags` (`-fq`).
fn cluster(t: &str, flags: &str) -> bool {
    let short = t
        .strip_prefix('-')
        .filter(|s| !s.is_empty() && !s.starts_with('-'));
    short.is_some_and(|s| s.chars().all(|c| flags.contains(c)))
}

/// `git reset --hard`, `--merge` or `--keep`, onto `HEAD` or no commit named.
fn reset_source(rest: &[Word]) -> Option<Source<'_>> {
    let (mut discards, mut named) = (false, false);
    for t in rest.iter().map(|w| w.text.as_str()) {
        if long(t, "--hard", 4) || long(t, "--merge", 4) || long(t, "--keep", 3) {
            discards = true;
        } else if is_head(t) && !named {
            named = true;
        } else if !matches!(
            t,
            "-q" | "--quiet" | "--no-recurse-submodules" | "--refresh" | "--no-refresh"
        ) {
            return None;
        }
    }
    discards.then_some(Source::Head)
}

/// `git checkout` of paths from the index or `HEAD` (`.`, `-- <paths>`, `HEAD -- <paths>`), or
/// `-f` back to `HEAD` or onto the branch it names.
fn checkout_source(rest: &[Word]) -> Option<Source<'_>> {
    let (mut force, mut paths) = (false, false);
    let mut named: Vec<&str> = Vec::new();
    let mut end = false;
    for t in rest.iter().map(|w| w.text.as_str()) {
        if end {
            continue;
        }
        match t {
            "--" => end = true,
            "-q"
            | "--quiet"
            | "--no-recurse-submodules"
            | "--overlay"
            | "--no-overlay"
            | "--progress"
            | "--no-progress"
            | "--pathspec-file-nul" => {}
            _ if t.starts_with("--pathspec-from-file=") => paths = true,
            _ if long(t, "--force", 5) || cluster(t, "fq") => force |= t.contains('f'),
            _ if t.starts_with('-') => return None,
            _ => named.push(t),
        }
    }
    if end || paths {
        return match named.as_slice() {
            [] => Some(Source::Index),
            [rev] if is_head(rev) => Some(Source::Head),
            _ => None,
        };
    }
    match named.as_slice() {
        [] if force => Some(Source::Head),
        // `.` is no commit: every word is a path.
        [".", ..] => Some(Source::Index),
        [rev] if is_head(rev) => force.then_some(Source::Head),
        [rev, ..] if is_head(rev) => Some(Source::Head),
        [branch] if force => Some(Source::Branch(branch)),
        _ => None,
    }
}

/// `git checkout <paths>` without `--`, whose first word is surely no revision
/// ([`gitguard::surely_no_rev`]), so that git reads every word as a path: from the index.
fn plain_source(rest: &[Word]) -> Option<Source<'static>> {
    let read = |t: &str| !t.starts_with('-') || matches!(t, "-q" | "--quiet");
    if !rest.iter().all(|w| read(&w.text)) {
        return None;
    }
    let words = gitguard::plain_checkout(rest)?;
    let first = words.first()?;
    gitguard::surely_no_rev(&first.text).then_some(Source::Index)
}

/// `git switch -f` / `--discard-changes` onto the branch checked out, or onto a new branch
/// (`-c`/`-C`) made at `HEAD`.
fn switch_source(rest: &[Word]) -> Option<Source<'_>> {
    let (mut force, mut create) = (false, false);
    let mut named: Vec<&str> = Vec::new();
    let mut words = rest.iter().map(|w| w.text.as_str());
    while let Some(t) = words.next() {
        match t {
            "-q"
            | "--quiet"
            | "--no-recurse-submodules"
            | "--progress"
            | "--no-progress"
            | "--no-guess" => {}
            "-c" | "-C" | "--create" | "--force-create" => {
                words.next()?;
                create = true;
            }
            _ if t.starts_with("--create=") || t.starts_with("--force-create=") => create = true,
            _ if long(t, "--force", 5) || long(t, "--discard-changes", 4) => force = true,
            _ if cluster(t, "fq") => force |= t.contains('f'),
            _ if t.starts_with('-') => return None,
            _ => named.push(t),
        }
    }
    match (force, create, named.as_slice()) {
        (true, true, []) => Some(Source::Head),
        (true, false, [branch]) => Some(Source::Branch(branch)),
        _ => None,
    }
}

/// `git restore` of the work tree, from the index or from `HEAD` (`--staged --worktree`,
/// `--source=HEAD`). Unstaging alone changes the index, so it is not covered.
fn restore_source(rest: &[Word]) -> Option<Source<'_>> {
    let (mut staged, mut worktree) = (false, false);
    let mut source: Option<&str> = None;
    let mut words = rest.iter().map(|w| w.text.as_str());
    let mut end = false;
    while let Some(t) = words.next() {
        if end || !t.starts_with('-') || t == "-" {
            continue;
        }
        match t {
            "--" => end = true,
            "--staged" => staged = true,
            "--worktree" => worktree = true,
            "-q"
            | "--quiet"
            | "--no-recurse-submodules"
            | "--overlay"
            | "--no-overlay"
            | "--progress"
            | "--no-progress"
            | "--pathspec-file-nul" => {}
            "--source" => source = Some(words.next()?),
            _ if t.starts_with("--source=") => source = Some(&t["--source=".len()..]),
            _ if t.starts_with("--pathspec-from-file=") => {}
            _ if t.starts_with("--") => return None,
            _ => {
                for (k, c) in t.char_indices().skip(1) {
                    match c {
                        'S' => staged = true,
                        'W' => worktree = true,
                        'q' => {}
                        's' => {
                            let glued = &t[k + 1..];
                            source = Some(if glued.is_empty() {
                                words.next()?
                            } else {
                                glued
                            });
                            break;
                        }
                        _ => return None,
                    }
                }
            }
        }
    }
    if staged && !worktree {
        return None;
    }
    match source {
        None if staged => Some(Source::Head),
        None => Some(Source::Index),
        Some(rev) if is_head(rev) => Some(Source::Head),
        Some(_) => None,
    }
}

// ---- the repository ----------------------------------------------------------------------

/// The work tree a git command in `dir` works on, `dir` resolved, and the index, when this
/// module can read them whole.
fn open(dir: &Path) -> Option<(PathBuf, PathBuf, IndexSnapshot)> {
    open_with(dir, true)
}

/// [`open`]. `lower`: the check also reads the ignore sources below the work tree's
/// `.gitignore` files (`info/exclude`, `core.excludesFile`), so a config that may name ones this
/// module does not read (an `excludesFile` of the repository's own, an include or an
/// `excludesFile` of a global or system one) keeps it from reading.
fn open_with(dir: &Path, lower: bool) -> Option<(PathBuf, PathBuf, IndexSnapshot)> {
    let base = crate::localfs::canonicalize(dir).ok()?;
    if crate::localfs::is_foreign(&base) {
        return None;
    }
    let root = find_root(&base)?;
    let (git, common) = (git_dir(&root)?, common_dir(&root)?);
    // A `.git` that is no repository is passed over by git, which works on another one.
    if !is_repository(&git, &common) {
        return None;
    }
    let configs = [
        git.join("config"),
        git.join("config.worktree"),
        common.join("config"),
    ];
    // Another work tree, files included (which may name one), SHA-256 objects (whose index this
    // module does not read), or ignore rules other than the ones the parent reads.
    let unread = |line: &str| {
        line.starts_with("worktree=")
            || line.starts_with("[include")
            || line == "objectformat=sha256"
            || (lower && line.starts_with("excludesfile="))
            || (super::FOLDS_CASE && line == "ignorecase=false")
    };
    if configs.iter().any(|c| config_has(c, unread)) || (lower && other_global_ignore()) {
        return None;
    }
    let index = gittracked::index_snapshot(&root, MAX_ENTRIES)?;
    let sparse = index.entries.iter().any(|e| e.mode & 0o170000 == 0o040000);
    (!index.required && !sparse).then_some((root, base, index))
}

/// Whether a line of the git config at `path`, lowercased and without blanks, is one `line`
/// accepts. One that is there but cannot be read counts.
fn config_has(path: &Path, line: impl Fn(&str) -> bool) -> bool {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
        Ok(_) => {}
    }
    let Some(bytes) = read_capped(path, 1024 * 1024) else {
        return true;
    };
    String::from_utf8_lossy(&bytes).lines().any(|text| {
        let text: String = text.split_whitespace().collect();
        line(&text.to_ascii_lowercase())
    })
}

/// Whether git may read other global ignore rules than the parent's: a global or system config
/// names its own `core.excludesFile` (while the default file, which the parent reads, is there,
/// for a global one), or includes another config, whose lines this module does not read.
fn other_global_ignore() -> bool {
    let doubt = |line: &str| line.starts_with("excludesfile=") || line.starts_with("[include");
    let system = [
        "/etc/gitconfig",
        "/usr/local/etc/gitconfig",
        "/opt/homebrew/etc/gitconfig",
        "/Library/Developer/CommandLineTools/usr/share/git-core/gitconfig",
        "/Applications/Xcode.app/Contents/Developer/usr/share/git-core/gitconfig",
    ];
    if system.iter().any(|c| config_has(Path::new(c), doubt)) {
        return true;
    }
    let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) else {
        return false;
    };
    let xdg = std::env::var_os("XDG_CONFIG_HOME").filter(|x| !x.is_empty());
    global_ignore_in(Path::new(&home), xdg.as_deref().map(Path::new))
}

/// [`other_global_ignore`] for the global configs below `home` (and `xdg`, `$XDG_CONFIG_HOME`).
fn global_ignore_in(home: &Path, xdg: Option<&Path>) -> bool {
    let config = xdg.map_or_else(|| home.join(".config"), Path::to_path_buf);
    let globals = [home.join(".gitconfig"), config.join("git/config")];
    let includes = |line: &str| line.starts_with("[include");
    let names = |line: &str| line.starts_with("excludesfile=");
    globals.iter().any(|c| config_has(c, includes))
        || (config.join("git/ignore").exists() && globals.iter().any(|c| config_has(c, names)))
}

/// Whether the git directory `git` (and its common one) is a repository git works on: it has
/// `HEAD`, objects and refs. An empty `.git` folder or one a `.git` file names wrongly is not.
fn is_repository(git: &Path, common: &Path) -> bool {
    let regular = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file());
    regular(&git.join("HEAD"))
        && crate::localfs::is_dir(common.join("objects"))
        && crate::localfs::is_dir(common.join("refs"))
}

/// Whether the `.gitignore` at `path` may be read otherwise by git than by the parent's reader: a
/// symbolic link (which git leaves unread inside the work tree), a backslash escape, a POSIX
/// character class (`[[:alpha:]]`, which that reader's sets don't take), or more than that
/// reader takes in (bytes, lines, or a pattern longer than it keeps).
fn ignore_in_doubt(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
        Ok(meta) if !meta.is_file() => true,
        Ok(_) => read_capped(path, super::MAX_IGNORE_FILE).is_none_or(|bytes| {
            let lines = || bytes.split(|b| *b == b'\n');
            bytes.contains(&b'\\')
                || bytes.windows(2).any(|w| w == b"[:")
                || lines().count() > super::MAX_RULES
                || lines().any(|line| line.len() > super::MAX_PATTERN)
        }),
    }
}

/// What a `git stash` that takes changes out of the work tree leaves in one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stashed {
    /// It stays as it is: no repository, or not in this one's stash.
    Stays,
    /// The text `HEAD` holds for it.
    Head(String),
    /// It goes: staged but not committed, or untracked with `-u`/`-a`.
    Goes,
    /// Anything the check cannot read.
    Unknown,
}

/// The untracked files a `git stash` takes along.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Along {
    /// None.
    Tracked,
    /// The ones git does not ignore (`-u`, `--include-untracked`).
    Untracked,
    /// Every one, ignored ones too (`-a`, `--all`).
    All,
}

/// What a `git stash` (`push`, `save`) run in `dir` leaves in the work-tree file `file`, read from
/// the object store, the index and the ignore rules without running git. `along`: the untracked
/// files it takes too; with `-u` an ignored file stays only where [`surely_ignored`] says so.
pub(crate) fn stashed(dir: &Path, file: &Path, along: Along) -> Stashed {
    let Ok(base) = dir.canonicalize() else {
        return Stashed::Unknown;
    };
    let Some(root) = find_root(&base) else {
        return Stashed::Stays;
    };
    let (Some(git), Some(common)) = (git_dir(&root), common_dir(&root)) else {
        return Stashed::Unknown;
    };
    let parent = file.parent().and_then(|p| p.canonicalize().ok());
    let (Some(parent), Some(name)) = (parent, file.file_name().and_then(|n| n.to_str())) else {
        return Stashed::Unknown;
    };
    if !is_repository(&git, &common) {
        return Stashed::Unknown;
    }
    // Outside this work tree, or in a repository of its own below it.
    if find_root(&parent).as_deref() != Some(root.as_path()) {
        return Stashed::Stays;
    }
    let Ok(rel) = parent.strip_prefix(&root) else {
        return Stashed::Stays;
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in rel.components() {
        let Some(part) = part.as_os_str().to_str() else {
            return Stashed::Unknown;
        };
        parts.push(part);
    }
    parts.push(name);
    match head_blob(&git, &common, &parts) {
        Ok(Some(text)) => Stashed::Head(text),
        Ok(None) => {
            let Some(index) = gittracked::index_snapshot(&root, MAX_ENTRIES) else {
                return Stashed::Unknown;
            };
            let path = parts.join("/");
            match index.entries.iter().any(|e| e.path == path.as_bytes()) {
                true => Stashed::Goes,
                false => match along {
                    Along::Tracked => Stashed::Stays,
                    Along::Untracked if surely_ignored(&root, &path) => Stashed::Stays,
                    Along::Untracked | Along::All => Stashed::Goes,
                },
            }
        }
        Err(()) => Stashed::Unknown,
    }
}

/// The text of the file at `parts` in `HEAD`'s tree: `Ok(None)` when the tree has no such path,
/// `Err` for anything not read whole (a name that differs only in case, a link, a submodule).
fn head_blob(git: &Path, common: &Path, parts: &[&str]) -> Result<Option<String>, ()> {
    let repo = gitobj::Repo {
        git_dir: git.to_path_buf(),
        common_dir: common.to_path_buf(),
        notes: Vec::new(),
    };
    let head = repo.head().ok_or(())?;
    let mut budget = gitobj::Budget::new(gitobj::Limits {
        max_bytes: 16 * 1024 * 1024,
        max_objects: 10_000,
        max_object: 1024 * 1024,
        deadline: Some(Instant::now() + SESSION_CAPS.time),
    });
    let mut store = gitobj::Store::open(&repo, &mut budget);
    let mut read = |id: &gitobj::ObjectId, kind: gitobj::Kind| {
        let object = store.read(id, &mut budget).map_err(|_| ())?;
        (object.kind == kind).then_some(object.data).ok_or(())
    };
    let commit = read(&head, gitobj::Kind::Commit)?;
    let mut tree = gitobj::parse_commit(&commit).map_err(|_| ())?.tree;
    for (at, part) in parts.iter().enumerate() {
        let data = read(&tree, gitobj::Kind::Tree)?;
        let entries = gitobj::parse_tree(&data).map_err(|_| ())?;
        let Some(entry) = entries.iter().find(|e| e.name == *part) else {
            if entries.iter().any(|e| e.name.eq_ignore_ascii_case(part)) {
                return Err(());
            }
            return Ok(None);
        };
        if at + 1 < parts.len() {
            if !entry.is_tree() {
                return Err(());
            }
            tree = entry.id;
        } else if entry.is_file() {
            let blob = read(&entry.id, gitobj::Kind::Blob)?;
            return String::from_utf8(blob.to_vec()).map(Some).map_err(|_| ());
        } else {
            return Err(());
        }
    }
    Err(())
}

// ---- restores -----------------------------------------------------------------------------

/// Where a restore takes a work-tree file's text from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestoreFrom<'a> {
    /// A commit, as git reads a revision: `HEAD`, a branch, tag or other ref, an object id or a
    /// unique abbreviation of one, each with `~N`, `^` or `^N` after it.
    Commit(&'a str),
    /// What `git stash apply` puts back: the newest stash (`None`), `stash@{N}`, `N`, or a commit.
    Stash(Option<&'a str>),
}

/// What a restore leaves in one work-tree file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Restored {
    /// It stays as it is: no repository, not in the source, or the same text.
    Stays,
    /// It gets this text.
    Text(String),
    /// It goes.
    Goes,
    /// Anything the check cannot read: a revision it does not resolve, a merge it does not
    /// follow, a cap.
    Unknown,
}

/// The largest work-tree file compared with what a restore puts back.
const MAX_RESTORED: u64 = 1024 * 1024;

/// What a restore run in `dir` from `from` leaves in the work-tree file `file`, read from the
/// refs, the object store and the index without running git. `removes`: a tracked file the source
/// lacks goes (`restore`, `reset --hard`, `checkout --no-overlay`) instead of staying.
///
/// A stash puts back its own change to the file: its text where the file still holds what the
/// stash was made on; the file stays where the stash did not change it. Anything else is a merge,
/// which is not followed.
pub(crate) fn restored(dir: &Path, file: &Path, from: RestoreFrom<'_>, removes: bool) -> Restored {
    let Ok(base) = dir.canonicalize() else {
        return Restored::Unknown;
    };
    let Some(root) = find_root(&base) else {
        return Restored::Stays;
    };
    let (Some(git), Some(common)) = (git_dir(&root), common_dir(&root)) else {
        return Restored::Unknown;
    };
    if !is_repository(&git, &common) {
        return Restored::Unknown;
    }
    let parts = match parts_below(&root, file) {
        Ok(Some(parts)) => parts,
        Ok(None) => return Restored::Stays,
        Err(()) => return Restored::Unknown,
    };
    let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
    let now = read_capped(file, MAX_RESTORED).and_then(|b| String::from_utf8(b).ok());
    let Some(now) = now else {
        return Restored::Unknown;
    };
    let mut objects = Objects::open(&git, &common);
    let result = match from {
        RestoreFrom::Commit(rev) => from_commit(&mut objects, rev, &parts).map(|put| match put {
            Some(text) if text == now => Restored::Stays,
            Some(text) => Restored::Text(text),
            None if removes => tracked(&root, &parts),
            None => Restored::Stays,
        }),
        RestoreFrom::Stash(which) => from_stash(&mut objects, which, &parts, &now),
    };
    result.unwrap_or(Restored::Unknown)
}

/// A file at `parts` that the source of a restore lacks: it goes when the index of the work tree
/// at `root` tracks it.
fn tracked(root: &Path, parts: &[&str]) -> Restored {
    let Some(index) = gittracked::index_snapshot(root, MAX_ENTRIES) else {
        return Restored::Unknown;
    };
    let path = parts.join("/");
    match index.entries.iter().any(|e| e.path == path.as_bytes()) {
        true => Restored::Goes,
        false => Restored::Stays,
    }
}

/// The text the commit `rev` holds for the file at `parts`; `None` where it has none.
fn from_commit(objects: &mut Objects, rev: &str, parts: &[&str]) -> Result<Option<String>, ()> {
    let id = objects.resolve(rev)?;
    let commit = objects.commit(&id)?;
    objects.blob(&commit, parts)
}

/// What applying the stash `which` leaves in the file at `parts`, which holds `now`. Where there
/// is no such stash git refuses, and the file stays ([`Objects::no_stash`]); a stash whose
/// untracked files (`-u`, `-a`) hold one at `parts` puts back a copy this check does not follow.
fn from_stash(
    objects: &mut Objects,
    which: Option<&str>,
    parts: &[&str],
    now: &str,
) -> Result<Restored, ()> {
    if objects.no_stash(which)? {
        return Ok(Restored::Stays);
    }
    let id = match which {
        None => objects.stash_entry(0)?,
        Some(n) if n.bytes().all(|b| b.is_ascii_digit()) => {
            objects.stash_entry(n.parse().map_err(|_| ())?)?
        }
        Some(rev) => objects.resolve(rev)?,
    };
    let stash = objects.commit(&id)?;
    if let Some(untracked) = stash.parents.get(2) {
        let untracked = objects.commit(untracked)?;
        if objects.blob(&untracked, parts)?.is_some() {
            return Ok(Restored::Unknown);
        }
    }
    let made_on = objects.commit(stash.parents.first().ok_or(())?)?;
    let (then, put) = (objects.blob(&made_on, parts)?, objects.blob(&stash, parts)?);
    Ok(match (then, put) {
        (then, put) if then == put => Restored::Stays,
        (Some(then), Some(put)) if then == now => Restored::Text(put),
        (Some(then), None) if then == now => Restored::Goes,
        (None, Some(put)) if put == now => Restored::Stays,
        _ => Restored::Unknown,
    })
}

/// The names of the path of `file` below the work tree at `root`: `Ok(None)` outside it or in a
/// repository of its own below it, `Err` for a folder that cannot be resolved or a name that is
/// not UTF-8.
fn parts_below(root: &Path, file: &Path) -> Result<Option<Vec<String>>, ()> {
    let parent = file
        .parent()
        .and_then(|p| p.canonicalize().ok())
        .ok_or(())?;
    let name = file.file_name().and_then(|n| n.to_str()).ok_or(())?;
    if find_root(&parent).as_deref() != Some(root) {
        return Ok(None);
    }
    let Ok(rel) = parent.strip_prefix(root) else {
        return Ok(None);
    };
    let mut parts = Vec::new();
    for part in rel.components() {
        parts.push(part.as_os_str().to_str().ok_or(())?.to_string());
    }
    parts.push(name.to_string());
    Ok(Some(parts))
}

/// A repository's refs and objects, read under one budget.
struct Objects {
    git: PathBuf,
    common: PathBuf,
    repo: gitobj::Repo,
    store: gitobj::Store,
    budget: gitobj::Budget,
    /// `packed-refs`, once read: each line's name and id.
    packed: Option<Vec<(String, gitobj::ObjectId)>>,
}

impl Objects {
    fn open(git: &Path, common: &Path) -> Objects {
        let repo = gitobj::Repo {
            git_dir: git.to_path_buf(),
            common_dir: common.to_path_buf(),
            notes: Vec::new(),
        };
        let mut budget = gitobj::Budget::new(gitobj::Limits {
            max_bytes: 128 * 1024 * 1024,
            max_objects: 1_000_000,
            max_object: 1024 * 1024,
            deadline: Some(Instant::now() + SESSION_CAPS.time),
        });
        let store = gitobj::Store::open(&repo, &mut budget);
        Objects {
            git: git.to_path_buf(),
            common: common.to_path_buf(),
            repo,
            store,
            budget,
            packed: None,
        }
    }

    /// The commit `id` names, through annotated tags.
    fn commit(&mut self, id: &gitobj::ObjectId) -> Result<gitobj::Commit, ()> {
        let mut id = *id;
        for _ in 0..8 {
            let object = self.store.read(&id, &mut self.budget).map_err(|_| ())?;
            match object.kind {
                gitobj::Kind::Commit => return gitobj::parse_commit(&object.data).map_err(|_| ()),
                gitobj::Kind::Tag => {
                    let hex = object.data.strip_prefix(b"object ").ok_or(())?;
                    id = gitobj::parse_hex(hex.get(..40).ok_or(())?).ok_or(())?;
                }
                _ => return Err(()),
            }
        }
        Err(())
    }

    /// The text of the file at `parts` in `commit`'s tree: `Ok(None)` when the tree has no such
    /// path, `Err` for anything not read whole (a name that differs only in case, a link, a
    /// submodule, text that is not UTF-8).
    fn blob(&mut self, commit: &gitobj::Commit, parts: &[&str]) -> Result<Option<String>, ()> {
        let mut tree = commit.tree;
        for (at, part) in parts.iter().enumerate() {
            let object = self.store.read(&tree, &mut self.budget).map_err(|_| ())?;
            if object.kind != gitobj::Kind::Tree {
                return Err(());
            }
            let entries = gitobj::parse_tree(&object.data).map_err(|_| ())?;
            let Some(entry) = entries.iter().find(|e| e.name == *part) else {
                if entries.iter().any(|e| e.name.eq_ignore_ascii_case(part)) {
                    return Err(());
                }
                return Ok(None);
            };
            if at + 1 < parts.len() {
                if !entry.is_tree() {
                    return Err(());
                }
                tree = entry.id;
            } else if entry.is_file() {
                let blob = self
                    .store
                    .read(&entry.id, &mut self.budget)
                    .map_err(|_| ())?;
                if blob.kind != gitobj::Kind::Blob {
                    return Err(());
                }
                return String::from_utf8(blob.data.to_vec())
                    .map(Some)
                    .map_err(|_| ());
            } else {
                return Err(());
            }
        }
        Err(())
    }

    /// The object revision `rev` names: a name ([`Objects::named`]) followed by `~N`, `^` or
    /// `^N`. Any other revision syntax is not read.
    fn resolve(&mut self, rev: &str) -> Result<gitobj::ObjectId, ()> {
        let at = rev.find(['~', '^']).unwrap_or(rev.len());
        let (name, mut ops) = rev.split_at(at);
        let mut id = self.named(name)?;
        while let Some(op) = ops.chars().next() {
            ops = &ops[1..];
            let digits = ops.find(|c: char| !c.is_ascii_digit()).unwrap_or(ops.len());
            let count: Option<usize> = match digits {
                0 => None,
                _ => Some(ops[..digits].parse().map_err(|_| ())?),
            };
            ops = &ops[digits..];
            match (op, count) {
                ('~', n) => {
                    for _ in 0..n.unwrap_or(1).min(100_000) {
                        id = *self.commit(&id)?.parents.first().ok_or(())?;
                    }
                }
                ('^', Some(0)) => {}
                ('^', n) => {
                    let parents = self.commit(&id)?.parents;
                    id = *parents.get(n.unwrap_or(1) - 1).ok_or(())?;
                }
                _ => return Err(()),
            }
        }
        Ok(id)
    }

    /// The object a name without `~` or `^` names, as git looks it up: `HEAD` or `@`, a full
    /// object id, `stash@{N}`, a ref (`<name>`, `refs/<name>`, `refs/tags/<name>`,
    /// `refs/heads/<name>`, `refs/remotes/<name>`, `refs/remotes/<name>/HEAD`, the first that
    /// exists), then a `describe` name or an abbreviated object id that only one object has.
    fn named(&mut self, name: &str) -> Result<gitobj::ObjectId, ()> {
        let hex = |h: &str| h.bytes().all(|b| b.is_ascii_hexdigit());
        if matches!(name, "HEAD" | "@") {
            return self.repo.head().ok_or(());
        }
        if name.len() == 40 && hex(name) {
            return gitobj::parse_hex(name.as_bytes()).ok_or(());
        }
        if let Some(n) = name
            .strip_prefix("stash@{")
            .and_then(|n| n.strip_suffix('}'))
        {
            return self.stash_entry(n.parse().map_err(|_| ())?);
        }
        let plain = |c: char| c.is_ascii_alphanumeric() || "-_./+".contains(c);
        if name.is_empty() || name.starts_with(['-', '.', '/']) || !name.chars().all(plain) {
            return Err(());
        }
        let names = match name.starts_with("refs/") {
            true => vec![name.to_string()],
            false => ["", "refs/", "refs/tags/", "refs/heads/", "refs/remotes/"]
                .iter()
                .map(|prefix| format!("{prefix}{name}"))
                .chain(std::iter::once(format!("refs/remotes/{name}/HEAD")))
                .collect(),
        };
        for full in &names {
            if let Some(id) = self.read_ref(full)? {
                return Ok(id);
            }
        }
        let described = name.rsplit_once("-g").map(|(_, h)| h);
        let short = described.filter(|h| h.len() >= 4 && hex(h)).unwrap_or(name);
        if (4..40).contains(&short.len()) && hex(short) {
            return self.abbreviated(short);
        }
        Err(())
    }

    /// The id the ref `name` holds, through symbolic refs: loose in the git dir or the common one,
    /// else in `packed-refs`. A file at the top of the git dir that holds no ref is none, as git
    /// reads it; a ref it cannot read is an error.
    fn read_ref(&mut self, name: &str) -> Result<Option<gitobj::ObjectId>, ()> {
        let mut name = name.to_string();
        for _ in 0..5 {
            if name
                .split('/')
                .any(|c| c.is_empty() || c == "." || c == "..")
            {
                return Err(());
            }
            let mut body = None;
            for base in [&self.git, &self.common] {
                let path = base.join(&name);
                match std::fs::symlink_metadata(&path) {
                    Ok(meta) if meta.is_file() => {
                        body = Some(read_capped(&path, 4096).ok_or(())?);
                        break;
                    }
                    Ok(meta) if meta.is_dir() => {}
                    Ok(_) => return Err(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err(()),
                }
            }
            let Some(body) = body else {
                return self.packed_ref(&name);
            };
            let text = String::from_utf8_lossy(&body);
            if let Some(target) = text.strip_prefix("ref:") {
                name = target.trim().to_string();
                continue;
            }
            return match text.get(..40).and_then(|h| gitobj::parse_hex(h.as_bytes())) {
                Some(id) => Ok(Some(id)),
                None if !name.contains('/') => Ok(None),
                None => Err(()),
            };
        }
        Err(())
    }

    fn packed_ref(&mut self, name: &str) -> Result<Option<gitobj::ObjectId>, ()> {
        if self.packed.is_none() {
            let path = self.common.join("packed-refs");
            let mut refs = Vec::new();
            match std::fs::symlink_metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(()),
                Ok(_) => {
                    let bytes = read_capped(&path, 16 * 1024 * 1024).ok_or(())?;
                    for line in String::from_utf8_lossy(&bytes).lines() {
                        let Some((hex, refname)) = line.split_once(' ') else {
                            continue;
                        };
                        if let Some(id) = gitobj::parse_hex(hex.as_bytes()) {
                            refs.push((refname.trim_end_matches('\r').to_string(), id));
                        }
                    }
                }
            }
            self.packed = Some(refs);
        }
        let refs = self.packed.as_deref().unwrap_or_default();
        Ok(refs.iter().find(|(n, _)| n == name).map(|(_, id)| *id))
    }

    /// Whether git finds no stash for `which` (the newest for `None`, `N`, `stash@{N}`), and so
    /// applies none: no ref it looks the stash up in is there at all ([`Objects::ref_absent`]),
    /// as git tries them for `refs/stash@{N}` and `stash@{N}`. A ref store this module does not
    /// read (reftable) is never taken for an empty one, nor is any other revision.
    fn no_stash(&mut self, which: Option<&str>) -> Result<bool, ()> {
        let reftable = |line: &str| line.starts_with("refstorage=") && line != "refstorage=files";
        if std::fs::symlink_metadata(self.common.join("reftable")).is_ok()
            || config_has(&self.common.join("config"), reftable)
        {
            return Ok(false);
        }
        let digits = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
        let entry = |rev: &str| rev.strip_prefix("stash@{")?.strip_suffix('}').map(digits);
        let looked_up = match which {
            None => return self.ref_absent("refs/stash"),
            Some(n) if digits(n) => "refs/stash",
            Some(rev) if entry(rev) == Some(true) => "stash",
            Some(_) => return Ok(false),
        };
        let rules = ["", "refs/", "refs/tags/", "refs/heads/", "refs/remotes/"];
        let names = rules
            .iter()
            .map(|prefix| format!("{prefix}{looked_up}"))
            .chain(std::iter::once(format!("refs/remotes/{looked_up}/HEAD")));
        for name in names {
            if !self.ref_absent(&name)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether nothing at all stands for the ref `name`: no file, folder or link of that name in
    /// the git dir or the common one (a link or a dangling symbolic ref included), and no line
    /// for it in `packed-refs`.
    fn ref_absent(&mut self, name: &str) -> Result<bool, ()> {
        for base in [&self.git, &self.common] {
            match std::fs::symlink_metadata(base.join(name)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Ok(false),
            }
        }
        Ok(self.packed_ref(name)?.is_none())
    }

    /// Stash `n`: the ref for 0, else the entry `n` back in its reflog.
    fn stash_entry(&mut self, n: usize) -> Result<gitobj::ObjectId, ()> {
        if n == 0 {
            return self.read_ref("refs/stash")?.ok_or(());
        }
        let log = read_capped(&self.common.join("logs/refs/stash"), 16 * 1024 * 1024).ok_or(())?;
        let text = String::from_utf8_lossy(&log);
        let lines: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
        let line = lines
            .len()
            .checked_sub(n + 1)
            .and_then(|i| lines.get(i))
            .ok_or(())?;
        let new = line.split(' ').nth(1).ok_or(())?;
        gitobj::parse_hex(new.as_bytes()).ok_or(())
    }

    /// The one object whose id starts with the hex digits `short`; an error for none, several,
    /// or a store not read whole.
    fn abbreviated(&mut self, short: &str) -> Result<gitobj::ObjectId, ()> {
        if self.budget.spent.is_some() || !self.store.skipped.is_empty() {
            return Err(());
        }
        let digits: Vec<u8> = short
            .bytes()
            .map(|b| (b as char).to_digit(16).map_or(0, |d| d as u8))
            .collect();
        let starts = |id: &gitobj::ObjectId| {
            digits.iter().enumerate().all(|(i, d)| {
                let byte = id[i / 2];
                let nibble = if i % 2 == 0 { byte >> 4 } else { byte & 0x0f };
                nibble == *d
            })
        };
        let mut found = self.store.ids().into_iter().filter(starts);
        match (found.next(), found.next()) {
            (Some(id), None) => Ok(id),
            _ => Err(()),
        }
    }
}

/// Whether a discard that writes the work tree from `source` loses nothing in the repository
/// at `dir`.
fn restores_nothing(dir: &Path, source: Source<'_>, deadline: Instant) -> bool {
    let Some((root, _, index)) = open(dir) else {
        return false;
    };
    if !tree_matches(&root, &index, deadline) {
        return false;
    }
    match source {
        Source::Index => true,
        Source::Head => index_is_head(&root, &index, deadline),
        Source::Branch(name) => on_branch(&root, name) && index_is_head(&root, &index, deadline),
    }
}

/// Whether every file the index tracks in the work tree at `root` is as the index records it:
/// by git's own stat check, or, where the stat fields cannot tell (off unix:
/// [`same_change`]), by content ([`same_content`]).
fn tree_matches(root: &Path, index: &IndexSnapshot, deadline: Instant) -> bool {
    match cfg!(unix) {
        true => tree_matches_by(root, index, deadline, By::Stat),
        false => {
            let outside = eol::Outside::of_process();
            tree_matches_by(root, index, deadline, By::Content(&outside))
        }
    }
}

/// How a work-tree file is matched to its index entry.
#[derive(Debug, Clone, Copy)]
enum By<'a> {
    /// The stat fields git records ([`matches_entry`]).
    Stat,
    /// The file's content against the blob the entry records ([`same_content`]), with the
    /// configs and attribute files outside the repository found there.
    Content(&'a eol::Outside),
}

/// Largest file compared by content; a larger one keeps the ask.
const MAX_COMPARED: u64 = 4 * 1024 * 1024;

/// [`tree_matches`] with the way files are matched given.
fn tree_matches_by(root: &Path, index: &IndexSnapshot, deadline: Instant, by: By<'_>) -> bool {
    let Some(written) = index.written else {
        return index.entries.is_empty();
    };
    if let By::Content(outside) = by {
        return contents_match(root, index, deadline, outside);
    }
    let in_time = |n: usize| !n.is_multiple_of(256) || Instant::now() < deadline;
    let mut folders = HashSet::new();
    let mut entries = index.entries.iter().enumerate();
    entries.all(|(n, e)| {
        in_time(n) && real_folders(root, &e.path, &mut folders) && matches_entry(root, e, written)
    })
}

/// Whether every folder above the index path `path` is a folder in the work tree at `root`, not a
/// link to one: git reads a tracked file below a link as deleted, and a discard puts a folder in
/// the link's place. `seen` keeps the folders found so far.
fn real_folders(root: &Path, path: &[u8], seen: &mut HashSet<Vec<u8>>) -> bool {
    let slashes = path.iter().enumerate().filter(|(_, b)| **b == b'/');
    for folder in slashes.map(|(i, _)| &path[..i]) {
        if seen.contains(folder) {
            continue;
        }
        let Some(rel) = rel_path(folder) else {
            return false;
        };
        match std::fs::symlink_metadata(root.join(rel)) {
            Ok(meta) if meta.is_dir() => {
                seen.insert(folder.to_vec());
            }
            _ => return false,
        }
    }
    true
}

/// Whether every tracked file holds the blob its index entry records, read from the object
/// store, as it is or after git's line-ending conversion. The ask stays for anything it cannot
/// read in full: a repository with replaced objects (git would read other content), a file or
/// blob over [`MAX_COMPARED`] bytes or the store's limits, a link, an unreadable file, the
/// deadline.
fn contents_match(
    root: &Path,
    index: &IndexSnapshot,
    deadline: Instant,
    outside: &eol::Outside,
) -> bool {
    if index.entries.is_empty() {
        return true;
    }
    let (Some(git), Some(common)) = (git_dir(root), common_dir(root)) else {
        return false;
    };
    let mut endings = eol::LineEndings::read(root, &git, &common, outside);
    let packed = common.join("packed-refs");
    let replaced = match std::fs::symlink_metadata(&packed) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        _ => read_capped(&packed, 16 * 1024 * 1024)
            .is_none_or(|bytes| bytes.windows(13).any(|w| w == b"refs/replace/")),
    };
    if replaced || common.join("refs/replace").exists() {
        return false;
    }
    let repo = gitobj::Repo {
        git_dir: git,
        common_dir: common,
        notes: Vec::new(),
    };
    let mut budget = gitobj::Budget::new(gitobj::Limits {
        max_bytes: 64 * 1024 * 1024,
        max_objects: 300_000,
        max_object: MAX_COMPARED as usize,
        deadline: Some(deadline),
    });
    let mut store = gitobj::Store::open(&repo, &mut budget);
    let mut folders = HashSet::new();
    index.entries.iter().all(|entry| {
        Instant::now() < deadline
            && real_folders(root, &entry.path, &mut folders)
            && same_content(root, entry, &mut store, &mut budget, &mut endings)
    })
}

/// Whether the work-tree file of `entry` holds the blob the entry records: a regular file of
/// the recorded size and executable bit, at most [`MAX_COMPARED`] bytes, whose bytes are the
/// blob's, or become them by the line-ending conversion git applies before it compares
/// ([`eol`]). Then git sees the file unchanged, and a discard writes the same text there.
/// Unmerged, skip-worktree and intent-to-add entries, submodules and links keep the ask.
fn same_content(
    root: &Path,
    entry: &IndexStat,
    store: &mut gitobj::Store,
    budget: &mut gitobj::Budget,
    endings: &mut eol::LineEndings,
) -> bool {
    if entry.flags & 0x3000 != 0 || entry.extended != 0 || entry.mode & 0o170000 != 0o100000 {
        return false;
    }
    let Some(rel) = rel_path(&entry.path) else {
        return false;
    };
    let path = root.join(rel);
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return false;
    };
    if !meta.is_file()
        || !same_exec(entry.mode, &meta)
        || meta.len() != u64::from(entry.size)
        || meta.len() > MAX_COMPARED
    {
        return false;
    }
    let Some(text) = gitobj::read_regular(&path, MAX_COMPARED) else {
        return false;
    };
    store.read(&entry.oid, budget).is_ok_and(|blob| {
        blob.kind == gitobj::Kind::Blob
            && (blob.data[..] == text[..] || endings.reads_as(&entry.path, &text, &blob.data))
    })
}

/// Whether the work-tree file of `entry` matches it: same type, executable bit, size and
/// modification second, and not racily clean (modified in the second the index was `written`,
/// or later). A submodule's own work tree is not touched by these discards.
fn matches_entry(root: &Path, entry: &IndexStat, written: u64) -> bool {
    // Unmerged, or skip-worktree / intent-to-add.
    if entry.flags & 0x3000 != 0 || entry.extended != 0 {
        return false;
    }
    let kind = entry.mode & 0o170000;
    // A submodule: git may recurse into its work tree (`submodule.recurse` in any config).
    if kind == 0o160000 {
        return false;
    }
    let Some(rel) = rel_path(&entry.path) else {
        return false;
    };
    let Ok(meta) = std::fs::symlink_metadata(root.join(rel)) else {
        return false;
    };
    let typed = match kind {
        0o100000 => meta.is_file() && same_exec(entry.mode, &meta),
        0o120000 => meta.file_type().is_symlink(),
        _ => false,
    };
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as u32);
    // The index keeps both as 32-bit fields (truncated), so compare truncated values.
    typed
        && meta.len() as u32 == entry.size
        && mtime == Some(entry.mtime)
        && entry.mtime < written as u32
        && same_change(entry, &meta)
}

/// The change time, the nanoseconds of the modification time and the inode git recorded match:
/// a write whose modification time is put back (`touch -t`, `cp -p`) still changes the first, a
/// file put in place the last.
#[cfg(unix)]
fn same_change(entry: &IndexStat, meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.ctime() as u32 == entry.ctime
        && meta.ctime_nsec() as u32 == entry.ctime_ns
        && meta.mtime_nsec() as u32 == entry.mtime_ns
        && meta.ino() as u32 == entry.ino
}

#[cfg(not(unix))]
fn same_change(_entry: &IndexStat, _meta: &std::fs::Metadata) -> bool {
    false
}

/// `path` to join onto the root. `None` for a component git refuses (empty, `.`, `..`, `.git`)
/// or bytes this platform cannot name.
fn rel_path(path: &[u8]) -> Option<PathBuf> {
    let refused =
        |c: &[u8]| c.is_empty() || c == b"." || c == b".." || c.eq_ignore_ascii_case(b".git");
    if path.split(|b| *b == b'/').any(refused) {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(path)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(path).ok().map(PathBuf::from)
    }
}

/// The executable bit git records (the owner's) matches.
#[cfg(unix)]
fn same_exec(mode: u32, meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    (meta.permissions().mode() & 0o100 != 0) == (mode & 0o100 != 0)
}

#[cfg(not(unix))]
fn same_exec(_mode: u32, _meta: &std::fs::Metadata) -> bool {
    true
}

/// Whether the index holds exactly `HEAD`'s tree: its cache tree is valid over every entry and
/// names the tree of `HEAD`'s commit, read from the object store. Replaced objects, which git
/// would read instead, are not followed.
fn index_is_head(root: &Path, index: &IndexSnapshot, deadline: Instant) -> bool {
    let Some((count, Some(tree))) = index.cache_tree else {
        return false;
    };
    if usize::try_from(count).ok() != Some(index.entries.len()) {
        return false;
    }
    let (Some(git), Some(common)) = (git_dir(root), common_dir(root)) else {
        return false;
    };
    let packed = common.join("packed-refs");
    let replaced = match std::fs::symlink_metadata(&packed) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        _ => read_capped(&packed, 16 * 1024 * 1024)
            .is_none_or(|bytes| bytes.windows(13).any(|w| w == b"refs/replace/")),
    };
    if replaced || common.join("refs/replace").exists() {
        return false;
    }
    let repo = gitobj::Repo {
        git_dir: git,
        common_dir: common,
        notes: Vec::new(),
    };
    let Some(head) = repo.head() else {
        return false;
    };
    let mut budget = gitobj::Budget::new(gitobj::Limits {
        max_bytes: 64 * 1024 * 1024,
        max_objects: 300_000,
        max_object: 1024 * 1024,
        deadline: Some(deadline),
    });
    let mut store = gitobj::Store::open(&repo, &mut budget);
    store.read(&head, &mut budget).is_ok_and(|commit| {
        commit.kind == gitobj::Kind::Commit
            && gitobj::parse_commit(&commit.data).is_ok_and(|c| c.tree == tree)
    })
}

/// Whether `HEAD` of the work tree at `root` is the branch `name`.
fn on_branch(root: &Path, name: &str) -> bool {
    let head = git_dir(root).and_then(|git| gitobj::read_regular(&git.join("HEAD"), 4096));
    head.is_some_and(|h| {
        String::from_utf8_lossy(&h)
            .trim()
            .strip_prefix("ref: refs/heads/")
            == Some(name)
    })
}

// ---- git clean ---------------------------------------------------------------------------

/// Whether `clean`, run in `dir`, finds no file to remove: no untracked file in its scope that
/// git does not ignore (any untracked one with `-x`), and no repository in the tree when `-f` is
/// given twice. Untracked folders are walked whole, `-d` or not, and `-e` patterns are not read,
/// so the check may find more than git removes, never less.
fn cleans_nothing(clean: &Clean, dir: &Path, deadline: Instant) -> bool {
    let Some((root, base, index)) = open(dir) else {
        return false;
    };
    let specs: Vec<&str> = match clean.paths.is_empty() {
        true => vec!["."],
        false => clean.paths.iter().map(|w| w.text.as_str()).collect(),
    };
    let Some(scopes) = specs
        .iter()
        .map(|spec| Scope::of(&root, &base, spec))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let gitlink = |e: &&IndexStat| e.mode & 0o170000 == 0o160000;
    let mut walk = Untracked {
        root: &root,
        tracked: index.entries.iter().map(|e| e.path.as_slice()).collect(),
        gitlinks: index
            .entries
            .iter()
            .filter(gitlink)
            .map(|e| e.path.as_slice())
            .collect(),
        all: clean.ignored_too,
        nested: clean.forced >= 2,
        deadline,
        entries: 0,
    };
    if ignore_in_doubt(&root.join(".gitignore")) {
        return false;
    }
    let rules = Repo::open(&root).base_rules;
    scopes.iter().all(|scope| walk.scope(&rules, &scope.rel))
}

/// Whether git surely ignores the untracked file `rel` (repository-relative) of the work tree
/// that `dir` is in: as the work tree's `.gitignore` files say ([`gitignore_decides`]), and where
/// none of them matches, as [`cleans_nothing`] reads the ignore rules (an ignored folder on its
/// way, or the last rule that matches it). False where it doesn't, or where those rules can't
/// be read whole.
fn surely_ignored(dir: &Path, rel: &str) -> bool {
    if let Some(ignored) = gitignore_decides(dir, rel) {
        return ignored;
    }
    let Some((root, _, index)) = open(dir) else {
        return false;
    };
    if ignore_in_doubt(&root.join(".gitignore")) {
        return false;
    }
    let gitlink = |e: &&IndexStat| e.mode & 0o170000 == 0o160000;
    let mut walk = Untracked {
        root: &root,
        tracked: index.entries.iter().map(|e| e.path.as_slice()).collect(),
        gitlinks: index
            .entries
            .iter()
            .filter(gitlink)
            .map(|e| e.path.as_slice())
            .collect(),
        all: false,
        nested: false,
        deadline: Instant::now() + SESSION_CAPS.time,
        entries: 0,
    };
    let rules = Repo::open(&root).base_rules;
    // The clean keeps what is tracked or ignored, and `rel` is not tracked.
    !walk.tracked.contains(rel.as_bytes()) && walk.scope(&rules, rel)
}

/// What the work tree's own `.gitignore` files say of the untracked file `rel`
/// (repository-relative) of the work tree that `dir` is in. Their patterns rank above
/// `info/exclude` and `core.excludesFile` (gitignore(5)), so where one matches `rel` or a folder
/// on its way, those can't change it, wherever a config names them (an include of a global one,
/// an `excludesFile` of the repository's own): `Some(true)` for ignored. `Some(false)` where one
/// takes `rel` back (`!policy.yaml`), which a folder a lower source ignores still overrides, and
/// where they can't be read whole; `None` where none matches, and the lower sources decide.
fn gitignore_decides(dir: &Path, rel: &str) -> Option<bool> {
    let Some((root, _, _)) = open_with(dir, false) else {
        return Some(false);
    };
    let mut rules = Vec::new();
    let parts: Vec<&str> = rel.split('/').collect();
    let mut at = String::new();
    for (i, part) in parts.iter().enumerate() {
        let folder = match at.is_empty() {
            true => root.clone(),
            false => root.join(&at),
        };
        let gitignore = folder.join(".gitignore");
        let nested = !at.is_empty() && std::fs::symlink_metadata(folder.join(".git")).is_ok();
        if nested || ignore_in_doubt(&gitignore) {
            return Some(false);
        }
        load_rules(&gitignore, &at, &mut rules);
        at = match at.is_empty() {
            true => part.to_string(),
            false => format!("{at}/{part}"),
        };
        let last = i + 1 == parts.len();
        match last_match(&rules, &at, !last) {
            Some(true) => return Some(true),
            Some(false) if last => return Some(false),
            _ => {}
        }
    }
    None
}

/// A bounded walk for a file `git clean` removes.
struct Untracked<'a> {
    root: &'a Path,
    tracked: HashSet<&'a [u8]>,
    gitlinks: HashSet<&'a [u8]>,
    /// `-x`: ignored files go too.
    all: bool,
    /// `-ff`: repositories in the tree go too.
    nested: bool,
    deadline: Instant,
    entries: usize,
}

impl Untracked<'_> {
    /// Whether the scope at `rel` (repository-relative, `""` for the root) holds no file the
    /// clean removes. A repository on the way to it is not followed.
    fn scope(&mut self, base: &[Rule], rel: &str) -> bool {
        let mut rules = base.to_vec();
        let parts: Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
        let mut at = String::new();
        for (i, part) in parts.iter().enumerate() {
            at = match at.is_empty() {
                true => part.to_string(),
                false => format!("{at}/{part}"),
            };
            let full = self.root.join(&at);
            let Ok(meta) = std::fs::symlink_metadata(&full) else {
                return true;
            };
            let last = i + 1 == parts.len();
            if !meta.is_dir() {
                return last && self.keeps(&at, &rules);
            }
            if self.gitlinks.contains(at.as_bytes()) || (!self.all && is_ignored(&rules, &at, true))
            {
                return true;
            }
            if std::fs::symlink_metadata(full.join(".git")).is_ok()
                || ignore_in_doubt(&full.join(".gitignore"))
            {
                return false;
            }
            if !last {
                load_rules(&full.join(".gitignore"), &at, &mut rules);
            }
        }
        self.dir(&at, 0, &mut rules)
    }

    /// Whether the clean leaves the file `rel`: tracked, or ignored without `-x`.
    fn keeps(&self, rel: &str, rules: &[Rule]) -> bool {
        self.tracked.contains(rel.as_bytes()) || (!self.all && is_ignored(rules, rel, false))
    }

    fn dir(&mut self, rel: &str, depth: usize, rules: &mut Vec<Rule>) -> bool {
        if depth > MAX_DEPTH {
            return false;
        }
        let full = match rel.is_empty() {
            true => self.root.to_path_buf(),
            false => self.root.join(rel),
        };
        let mark = rules.len();
        if !rel.is_empty() {
            if ignore_in_doubt(&full.join(".gitignore")) {
                return false;
            }
            load_rules(&full.join(".gitignore"), rel, rules);
        }
        let Ok(read) = std::fs::read_dir(&full) else {
            return false;
        };
        let mut subdirs = Vec::new();
        for entry in read {
            self.entries += 1;
            let late = self.entries.is_multiple_of(64) && Instant::now() > self.deadline;
            if self.entries > SESSION_CAPS.entries || late {
                return false;
            }
            let Ok(entry) = entry else { return false };
            let Ok(kind) = entry.file_type() else {
                return false;
            };
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return false;
            };
            if name == ".git" {
                continue;
            }
            let child = match rel.is_empty() {
                true => name.to_string(),
                false => format!("{rel}/{name}"),
            };
            if !kind.is_dir() {
                if !self.keeps(&child, rules) {
                    return false;
                }
                continue;
            }
            if self.gitlinks.contains(child.as_bytes())
                || (!self.all && is_ignored(rules, &child, true))
            {
                continue;
            }
            if std::fs::symlink_metadata(entry.path().join(".git")).is_ok() {
                // git passes over a repository in the tree (without `-ff`), not a `.git` that is
                // none: what is in that folder goes.
                let nested = entry.path();
                let real = super::git_dir(&nested)
                    .zip(super::common_dir(&nested))
                    .is_some_and(|(git, common)| is_repository(&git, &common));
                if self.nested || !real {
                    return false;
                }
                continue;
            }
            subdirs.push(child);
        }
        subdirs.sort();
        for sub in subdirs {
            if !self.dir(&sub, depth + 1, rules) {
                return false;
            }
        }
        rules.truncate(mark);
        true
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, SystemTime};

    use crate::gate::Verdict;
    use crate::gates::gitguard::{decide, decide_line};
    use crate::policy::tier::Tier;
    use crate::policy::Policy;

    // Off and Relaxed have no opinion on a lossless discard: unix reads file identity, other
    // systems compare each file with the blob its index entry records.
    const SILENT: [&str; 4] = ["-", "-", "D", "D"];
    const ASKS: [&str; 4] = ["A", "A", "D", "D"];

    /// A repository on `main` with two committed files whose times lie in the past, so that no
    /// entry is racily clean. Git runs with an empty home.
    struct Fixture {
        base: PathBuf,
        root: PathBuf,
    }

    impl Fixture {
        fn new(tag: &str) -> Fixture {
            let base = std::env::temp_dir().join(format!(
                "sas-discard-{tag}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(base.join("repo")).unwrap();
            fs::create_dir_all(base.join("home")).unwrap();
            // Git opens no path below a resolved Windows one (`\\?\C:\…\home/.gitconfig`).
            let base = crate::firewall::target::simplified(base.canonicalize().unwrap());
            let fixture = Fixture {
                root: base.join("repo"),
                base,
            };
            fixture.git(&["init", "-q", "-b", "main"]);
            fixture.write("src/lib.rs", "pub fn x() {}\n", 100);
            fixture.write("README.md", "# r\n", 100);
            fixture.git(&["add", "-A"]);
            fixture.git(&["commit", "-q", "-m", "x"]);
            fixture
        }

        fn command(&self, args: &[&str]) -> Command {
            let mut git = Command::new("git");
            git.args(["-c", "user.name=t", "-c", "user.email=t@t"])
                .args(["-c", "commit.gpgsign=false"])
                .args(args)
                .current_dir(&self.root)
                .env("HOME", self.base.join("home"))
                .env("XDG_CONFIG_HOME", self.base.join("home/.config"))
                .env("GIT_CONFIG_NOSYSTEM", "1");
            git
        }

        fn git(&self, args: &[&str]) {
            let out = self.command(args).output().unwrap();
            assert!(out.status.success(), "git {args:?}: {out:?}");
        }

        fn git_in(&self, args: &[&str], input: &str) {
            let mut child = self.command(args).stdin(Stdio::piped()).spawn().unwrap();
            use std::io::Write;
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.as_bytes())
                .unwrap();
            assert!(child.wait().unwrap().success(), "git {args:?}");
        }

        fn git_out(&self, args: &[&str]) -> String {
            let out = self.command(args).output().unwrap();
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        }

        /// Write `rel`, modified `ago` seconds back (0: now).
        fn write(&self, rel: &str, text: &str, ago: u64) {
            let path = self.root.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, text).unwrap();
            if ago > 0 {
                set_mtime(&path, SystemTime::now() - Duration::from_secs(ago));
            }
        }

        fn verdicts(&self, command: &str) -> [&'static str; 4] {
            verdicts_in(&self.root, command)
        }

        fn expect(&self, want: [&str; 4], commands: &[&str]) {
            for command in commands {
                assert_eq!(self.verdicts(command), want, "{command}");
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    fn set_mtime(path: &Path, when: SystemTime) {
        let file = fs::File::options().write(true).open(path).unwrap();
        file.set_modified(when).unwrap();
    }

    /// The content check, which stands in for the stat fields off unix (no inode there, and a
    /// write keeps the creation time), run through the same function on every system, with the
    /// configs and attribute files outside the repository that the fixture's git reads.
    fn by_content(repo: &Fixture) -> bool {
        by_content_with(repo, &outside(repo))
    }

    fn by_content_with(repo: &Fixture, outside: &super::eol::Outside) -> bool {
        let index = crate::verify::gittracked::index_snapshot(&repo.root, super::MAX_ENTRIES)
            .expect("an index");
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        super::tree_matches_by(&repo.root, &index, deadline, super::By::Content(outside))
    }

    /// Its home and `$XDG_CONFIG_HOME`, no system file.
    fn outside(repo: &Fixture) -> super::eol::Outside {
        super::eol::Outside {
            home: Some(repo.base.join("home")),
            xdg: Some(repo.base.join("home/.config/git")),
            ..Default::default()
        }
    }

    #[test]
    fn the_content_check_tells_a_file_that_holds_its_blob() {
        let repo = Fixture::new("content");
        assert!(by_content(&repo));
        let path = repo.root.join("README.md");
        // The same bytes written again: the stat fields changed, the content did not.
        fs::write(&path, "# r\n").unwrap();
        assert!(by_content(&repo));
        // Other bytes of the same size, the old modification time put back.
        let when = fs::metadata(&path).unwrap().modified().unwrap();
        fs::write(&path, "# s\n").unwrap();
        set_mtime(&path, when);
        assert!(!by_content(&repo));
        fs::write(&path, "# r\n").unwrap();
        assert!(by_content(&repo));
        // A tracked file gone, and one in its place that is a folder.
        fs::remove_file(repo.root.join("src/lib.rs")).unwrap();
        assert!(!by_content(&repo));
        fs::create_dir(repo.root.join("src/lib.rs")).unwrap();
        assert!(!by_content(&repo));
    }

    #[test]
    fn the_content_check_reads_packed_objects_and_not_replaced_ones() {
        let repo = Fixture::new("content-packed");
        repo.git(&["gc", "-q"]);
        assert!(by_content(&repo));
        // With a replaced object git would read other content: the ask stays.
        let blob = repo.git_out(&["rev-parse", "HEAD:README.md"]);
        repo.write("other.txt", "# other\n", 100);
        let other = repo.git_out(&["hash-object", "-w", "other.txt"]);
        fs::remove_file(repo.root.join("other.txt")).unwrap();
        repo.git(&["replace", &blob, &other]);
        assert!(!by_content(&repo));
    }

    #[test]
    fn the_content_check_keeps_the_ask_for_a_file_over_its_bound() {
        let repo = Fixture::new("content-big");
        let big = "x".repeat(super::MAX_COMPARED as usize + 1);
        repo.write("big.txt", &big, 100);
        repo.git(&["add", "big.txt"]);
        repo.git(&["commit", "-q", "-m", "big"]);
        assert!(!by_content(&repo));
        fs::remove_file(repo.root.join("big.txt")).unwrap();
        let small = "x".repeat(super::MAX_COMPARED as usize);
        repo.write("big.txt", &small, 100);
        repo.git(&["add", "big.txt"]);
        repo.git(&["commit", "-q", "-m", "small"]);
        assert!(by_content(&repo));
    }

    #[cfg(unix)]
    #[test]
    fn a_tracked_folder_put_behind_a_link_asks() {
        let repo = Fixture::new("folder-link");
        let by_stat = || {
            let index = crate::verify::gittracked::index_snapshot(&repo.root, super::MAX_ENTRIES)
                .expect("an index");
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            super::tree_matches_by(&repo.root, &index, deadline, super::By::Stat)
        };
        assert!(by_stat());
        assert!(by_content(&repo));
        // The same file, inode and times, reached through a link: git reads it as deleted, and a
        // discard puts a folder where the link was.
        fs::rename(repo.root.join("src"), repo.root.join("real")).unwrap();
        std::os::unix::fs::symlink("real", repo.root.join("src")).unwrap();
        assert!(!by_stat());
        assert!(!by_content(&repo));
        // The guard's own table, where Off acts as Relaxed; at Off the hooks never call it
        // (tests/discard_link.rs runs the hook at both tiers).
        repo.expect(ASKS, &["git checkout -- .", "git reset --hard"]);
        let status = repo.git_out(&["status", "--porcelain", "--untracked-files=no"]);
        assert_eq!(status, "D src/lib.rs");
    }

    const CRLF: &str = "one\r\ntwo\r\n";

    impl Fixture {
        /// Commit `rel` holding `text`, written in the past.
        fn commit_file(&self, rel: &str, text: &str) {
            self.write(rel, text, 100);
            self.git(&["add", "--", rel]);
            self.git(&["commit", "-q", "-m", rel]);
        }

        /// `git status` on `rel` once its modification time moved to a second no earlier call
        /// gave (the index may record a time of this same second), so that git compares its
        /// content: whether git reads it as unchanged.
        fn git_unchanged(&self, rel: &str) -> bool {
            static CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let when = SystemTime::UNIX_EPOCH + Duration::from_secs(1_500_000_000 + n * 10);
            set_mtime(&self.root.join(rel), when);
            let args = ["status", "--porcelain", "--untracked-files=no", "--", rel];
            self.git_out(&args).is_empty()
        }

        /// The content check and git's own answer for `eol.txt`.
        fn eol_verdicts(&self) -> (bool, bool) {
            (by_content(self), self.git_unchanged("eol.txt"))
        }
    }

    /// On Windows, the guard as the hooks run it, with the configs and attribute files of the
    /// Git for Windows on this machine, finds nothing lost in a file git checked out with CRLF
    /// endings.
    #[cfg(windows)]
    #[test]
    fn on_windows_a_crlf_checkout_loses_nothing_to_a_discard() {
        let repo = Fixture::new("crlf-windows");
        repo.git(&["config", "core.autocrlf", "true"]);
        repo.commit_file("eol.txt", "one\ntwo\n");
        fs::remove_file(repo.root.join("eol.txt")).unwrap();
        repo.git(&["checkout", "--", "eol.txt"]);
        let written = fs::read(repo.root.join("eol.txt")).unwrap();
        assert_eq!(written, b"one\r\ntwo\r\n");
        repo.expect(SILENT, &["git checkout -- .", "git reset --hard"]);
        repo.write("eol.txt", "one\r\ntwx\r\n", 100);
        repo.expect(ASKS, &["git checkout -- .", "git reset --hard"]);
    }

    #[test]
    fn a_file_git_checked_out_with_crlf_endings_holds_its_blob() {
        for value in ["true", "input"] {
            let repo = Fixture::new(&format!("autocrlf-{value}"));
            repo.git(&["config", "core.autocrlf", value]);
            repo.commit_file("eol.txt", CRLF);
            assert_eq!(
                repo.git_out(&["cat-file", "-p", "HEAD:eol.txt"]),
                "one\ntwo"
            );
            assert_eq!(repo.eol_verdicts(), (true, true), "{value}");
            // Another text of the same size.
            repo.write("eol.txt", "one\r\ntwx\r\n", 100);
            assert_eq!(repo.eol_verdicts(), (false, false), "{value}");
            // The endings alone changed, and with them the size the index records, so git lists
            // the file too (`git diff` shows nothing).
            repo.write("eol.txt", "one\ntwo\n", 100);
            assert_eq!(repo.eol_verdicts(), (false, false), "{value}");
        }
    }

    #[test]
    fn crlf_endings_where_git_converts_nothing_keep_the_ask() {
        let repo = Fixture::new("autocrlf-off");
        repo.git(&["config", "core.autocrlf", "true"]);
        repo.commit_file("eol.txt", CRLF);
        assert_eq!(repo.eol_verdicts(), (true, true));
        repo.git(&["config", "core.autocrlf", "false"]);
        assert_eq!(repo.eol_verdicts(), (false, false));
        // `-text` and `binary` turn the conversion off for the path.
        repo.git(&["config", "core.autocrlf", "true"]);
        for line in ["*.txt -text\n", "*.txt binary\n"] {
            repo.commit_file(".gitattributes", line);
            assert_eq!(repo.eol_verdicts(), (false, false), "{line}");
        }
    }

    #[test]
    fn the_text_and_eol_attributes_convert_as_git_does() {
        for line in [
            "*.txt text",
            "*.txt text=auto",
            "*.txt text=input",
            "*.txt eol=crlf",
            "*.txt eol=lf",
            "*.txt crlf",
        ] {
            let repo = Fixture::new("attr");
            repo.git(&["config", "core.autocrlf", "false"]);
            repo.commit_file(".gitattributes", &format!("{line}\n"));
            repo.commit_file("eol.txt", CRLF);
            assert_eq!(
                repo.git_out(&["cat-file", "-p", "HEAD:eol.txt"]),
                "one\ntwo"
            );
            assert_eq!(repo.eol_verdicts(), (true, true), "{line}");
        }
    }

    #[test]
    fn text_auto_compares_a_file_git_judges_binary_as_it_is() {
        for (tag, text) in [("nul", "one\0\r\ntwo\r\n"), ("cr", "one\rx\r\ntwo\r\n")] {
            let repo = Fixture::new(&format!("binary-{tag}"));
            repo.git(&["config", "core.autocrlf", "false"]);
            // `text` converts whatever the file holds, so the blob has LF endings.
            repo.commit_file(".gitattributes", "*.txt text\n");
            repo.commit_file("eol.txt", text);
            assert_eq!(repo.eol_verdicts(), (true, true), "{tag}");
            // `text=auto` leaves a file it judges binary as it is: the CRLF bytes are no longer
            // the blob's, for git too.
            repo.commit_file(".gitattributes", "*.txt text=auto\n");
            assert_eq!(repo.eol_verdicts(), (false, false), "{tag}");
            // The same with `core.autocrlf` and no attribute.
            repo.git(&["config", "core.autocrlf", "true"]);
            repo.commit_file(".gitattributes", "");
            assert_eq!(repo.eol_verdicts(), (false, false), "{tag}");
        }
    }

    #[test]
    fn a_path_another_conversion_applies_to_keeps_the_ask() {
        // Git reads each file below as unchanged too (no filter driver is configured, no `$Id$`
        // is in it, its Latin-1 bytes are ASCII); the check follows line endings alone.
        for line in [
            "*.txt filter=lfs",
            "*.txt ident",
            "*.txt working-tree-encoding=ISO-8859-1",
        ] {
            let repo = Fixture::new("other");
            repo.git(&["config", "core.autocrlf", "true"]);
            repo.commit_file("eol.txt", CRLF);
            assert!(by_content(&repo), "{line}");
            repo.commit_file(".gitattributes", &format!("{line}\n"));
            assert!(!by_content(&repo), "{line}");
        }
        // A Git LFS pointer stands for other content.
        let repo = Fixture::new("lfs");
        repo.git(&["config", "core.autocrlf", "true"]);
        let pointer = "version https://git-lfs.github.com/spec/v1\r\noid sha256:00\r\nsize 3\r\n";
        repo.commit_file("eol.txt", pointer);
        assert!(!by_content(&repo));
    }

    #[test]
    fn attributes_are_read_from_the_files_git_reads_in_its_order() {
        let repo = Fixture::new("attr-order");
        repo.git(&["config", "core.autocrlf", "false"]);
        repo.commit_file(".gitattributes", "*.txt -text\n");
        repo.commit_file("sub/.gitattributes", "*.txt text\n");
        repo.commit_file("sub/eol.txt", CRLF);
        let verdicts = || (by_content(&repo), repo.git_unchanged("sub/eol.txt"));
        // The deeper file wins.
        assert_eq!(verdicts(), (true, true));
        // `info/attributes` is above every other file.
        let info = repo.root.join(".git/info/attributes");
        fs::write(&info, "*.txt -text\n").unwrap();
        assert_eq!(verdicts(), (false, false));
        fs::remove_file(&info).unwrap();
        assert_eq!(verdicts(), (true, true));

        // The global file (`$XDG_CONFIG_HOME/git/attributes`) is below the work tree's.
        let repo = Fixture::new("attr-global");
        repo.git(&["config", "core.autocrlf", "false"]);
        let config = repo.base.join("home/.config/git");
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("attributes"), "*.txt text\n").unwrap();
        repo.commit_file("eol.txt", CRLF);
        assert_eq!(repo.eol_verdicts(), (true, true));
        repo.commit_file(".gitattributes", "*.txt -text\n");
        assert_eq!(repo.eol_verdicts(), (false, false));
    }

    #[test]
    fn core_autocrlf_is_read_from_every_config_level_in_its_order() {
        let repo = Fixture::new("autocrlf-levels");
        fs::write(
            repo.base.join("home/.gitconfig"),
            "[core]\n\tautocrlf = true\n",
        )
        .unwrap();
        repo.commit_file("eol.txt", CRLF);
        assert_eq!(repo.eol_verdicts(), (true, true));
        // The repository's config is above the global one.
        repo.git(&["config", "core.autocrlf", "false"]);
        assert_eq!(repo.eol_verdicts(), (false, false));
        repo.git(&["config", "--unset", "core.autocrlf"]);
        fs::remove_file(repo.base.join("home/.gitconfig")).unwrap();
        assert!(!by_content(&repo));
        // A system level, where which file git reads depends on the install that runs: those of
        // its files that are there must agree.
        let (yes, no) = (repo.base.join("yes"), repo.base.join("no"));
        fs::write(&yes, "[core]\n\tautocrlf = true\n").unwrap();
        fs::write(&no, "[core]\n\tautocrlf = false\n").unwrap();
        let system = |levels: Vec<Vec<&PathBuf>>| super::eol::Outside {
            system: levels
                .into_iter()
                .map(|files| files.into_iter().cloned().collect())
                .collect(),
            ..outside(&repo)
        };
        let missing = repo.base.join("missing");
        assert!(by_content_with(&repo, &system(vec![vec![&yes]])));
        assert!(by_content_with(&repo, &system(vec![vec![&yes, &missing]])));
        assert!(!by_content_with(&repo, &system(vec![vec![&yes, &no]])));
        assert!(!by_content_with(&repo, &system(vec![vec![&no]])));
        // A higher level over a lower one (the system config over `%PROGRAMDATA%\Git\config`).
        assert!(by_content_with(&repo, &system(vec![vec![&no], vec![&yes]])));
        assert!(!by_content_with(
            &repo,
            &system(vec![vec![&yes], vec![&no]])
        ));
    }

    #[test]
    fn configs_and_attributes_not_read_here_keep_the_ask() {
        // Git reads each of these as converting the file, so it sees it unchanged; the check
        // does not read them, so it compares bytes.
        for attributes in [
            "[attr]crlfy text\n*.txt crlfy\n",
            "\"eol.txt\" text\n",
            "eol\\.txt text\n",
        ] {
            let repo = Fixture::new("unread-attr");
            repo.git(&["config", "core.autocrlf", "false"]);
            repo.commit_file(".gitattributes", attributes);
            repo.commit_file("eol.txt", CRLF);
            assert_eq!(repo.eol_verdicts(), (false, true), "{attributes}");
        }
        let repo = Fixture::new("unread-include");
        let extra = repo.base.join("extra");
        fs::write(&extra, "[core]\n\tautocrlf = true\n").unwrap();
        repo.git(&["config", "include.path", &extra.to_string_lossy()]);
        repo.commit_file("eol.txt", CRLF);
        assert_eq!(repo.eol_verdicts(), (false, true));

        let repo = Fixture::new("unread-attributesfile");
        repo.git(&["config", "core.autocrlf", "false"]);
        let extra = repo.base.join("attributes");
        fs::write(&extra, "*.txt text\n").unwrap();
        repo.git(&["config", "core.attributesFile", &extra.to_string_lossy()]);
        repo.commit_file("eol.txt", CRLF);
        assert_eq!(repo.eol_verdicts(), (false, true));

        // A variable that moves the configs, and a case rule the glob here does not apply.
        let repo = Fixture::new("unread-env");
        repo.git(&["config", "core.autocrlf", "true"]);
        repo.commit_file("eol.txt", CRLF);
        assert!(by_content(&repo));
        let moved = super::eol::Outside {
            moved: true,
            ..outside(&repo)
        };
        assert!(!by_content_with(&repo, &moved));
        let fold = match super::super::FOLDS_CASE {
            true => "false",
            false => "true",
        };
        repo.git(&["config", "core.ignorecase", fold]);
        assert!(!by_content(&repo));
    }

    fn verdicts_in(dir: &Path, command: &str) -> [&'static str; 4] {
        Tier::ALL.map(
            |tier| match decide_line(command, dir, &Policy::default(), tier) {
                Some(Verdict::Deny(_)) => "D",
                Some(Verdict::Ask(_)) => "A",
                _ => "-",
            },
        )
    }

    #[test]
    fn a_clean_tree_loses_nothing_to_a_discard_at_off_and_relaxed() {
        let repo = Fixture::new("clean");
        repo.expect(
            SILENT,
            &[
                "git reset --hard",
                "git reset --hard HEAD",
                "git reset --ha -q",
                "git reset --merge",
                "git reset --keep @",
                "git checkout .",
                "git checkout -- .",
                "git checkout -f",
                "git checkout -fq",
                "git checkout HEAD -- .",
                "git checkout -f main",
                "git checkout -- src/ '*.md'",
                "git restore .",
                "git restore -SW .",
                "git restore --source=HEAD .",
                "git restore -s HEAD -- :/",
                "git switch -f main",
                "git switch --discard-changes main",
                "git switch --discard-changes -c topic",
                "git --no-pager reset --hard",
                "git -C src restore .",
                "cd src && git checkout .",
                "git status && git diff && git reset --hard",
                "git reset --hard && git checkout . && git status",
                "git reset --hard; echo done",
            ],
        );
    }

    #[test]
    fn a_discard_the_check_cannot_follow_keeps_its_ask() {
        let repo = Fixture::new("unsure");
        repo.git(&["branch", "other"]);
        repo.expect(
            ASKS,
            &[
                // Another commit or branch: untracked files in the way go too.
                "git reset --hard HEAD~1",
                "git reset --hard origin/main",
                "git reset --hard other",
                "git switch -f other",
                "git checkout -f other",
                "git checkout other -- .",
                "git restore --source=other .",
                "git switch --discard-changes -c topic other",
                // Options the check does not read.
                "git reset --hard --recurse-submodules",
                "git checkout --recurse-submodules -f",
                "git -c core.worktree=/tmp reset --hard",
                "git --git-dir=.git reset --hard",
                // A directory or environment the line does not spell out.
                "cd \"$D\" && git reset --hard",
                "cd - && git reset --hard",
                "git -C \"$D\" reset --hard",
                "GIT_DIR=.git git reset --hard",
                "GIT_WORK_TREE=/tmp git checkout .",
                "(cd src && git checkout .)",
                "sh -c 'git reset --hard'",
                "bash -c 'cd src && git checkout .'",
                "env -C src git checkout .",
                "sudo git reset --hard",
                "true\ngit reset --hard",
                "f() { git reset --hard; }; f",
                // Something before it may change the files.
                "git add -A && git reset --hard",
                "git stash pop && git checkout .",
                "echo x > src/new.rs && git reset --hard",
                "touch new && git reset --hard",
                "git restore --staged . && git checkout .",
                "x=$(touch new) && git reset --hard",
                // Git runs these strings, somewhere the line does not say.
                "git submodule foreach 'git reset --hard'",
                "git rebase -x 'git reset --hard' main",
            ],
        );
        // Nothing after a step the check does not know is covered.
        repo.expect(ASKS, &["touch new; git checkout . && git reset --hard"]);
    }

    #[test]
    fn what_the_check_cannot_be_sure_of_keeps_the_ask() {
        // A submodule: git may recurse into it (`submodule.recurse`, which any config may set).
        let repo = Fixture::new("gitlink");
        let sub = repo.base.join("sub");
        fs::create_dir_all(&sub).unwrap();
        let sha = repo.git_out(&["rev-parse", "HEAD"]);
        repo.git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sha},sub"),
        ]);
        repo.git(&["commit", "-q", "-m", "s"]);
        repo.expect(
            ASKS,
            &["git reset --hard", "git checkout -f", "git checkout ."],
        );

        // A `cd` that may not have run (`&&` after a command that can fail).
        let repo = Fixture::new("maybe-cd");
        fs::create_dir_all(repo.root.join("other")).unwrap();
        repo.expect(
            ASKS,
            &[
                "ls nothere && cd src; git checkout .",
                "printf '%d' x && cd src; git checkout -f",
                "ls nothere && pushd src; git restore .",
            ],
        );
        repo.expect(SILENT, &["cd src; git checkout ."]);

        // A same-size edit whose modification time is put back: its change time and inode say so.
        let repo = Fixture::new("mtime-back");
        let path = repo.root.join("src/lib.rs");
        let before = fs::metadata(&path).unwrap().modified().unwrap();
        fs::write(&path, "pub fn y() {}\n").unwrap();
        set_mtime(&path, before);
        repo.expect(ASKS, &["git reset --hard", "git checkout ."]);

        // A `.git` that is no repository is not where git works.
        let repo = Fixture::new("fake-git");
        fs::create_dir_all(repo.root.join("src/.git")).unwrap();
        repo.expect(ASKS, &["cd src && git checkout ."]);

        // Ignore rules this module may read otherwise than git: a symlinked `.gitignore`, an
        // escaped pattern, a global config that includes another.
        #[cfg(unix)]
        {
            let repo = Fixture::new("ignore-link");
            repo.write("ignored.txt", "x\n", 100);
            repo.write("rules", "ignored.txt\n", 100);
            std::os::unix::fs::symlink("rules", repo.root.join(".gitignore")).unwrap();
            repo.expect(ASKS, &["git clean -fd"]);
        }
        // `*.txt` is no file name on Windows.
        #[cfg(unix)]
        {
            let repo = Fixture::new("ignore-escape");
            repo.write("*.txt", "x\n", 100);
            repo.write(".gitignore", "\\*.txt\n", 100);
            repo.git(&["add", ".gitignore"]);
            repo.git(&["commit", "-q", "-m", "i"]);
            repo.expect(ASKS, &["git clean -fd"]);
        }
        let repo = Fixture::new("ignore-big");
        repo.write(".gitignore", "*.txt\n", 100);
        let long = format!("#{}\n", "x".repeat(30 * 1024));
        repo.write(
            "sub/.gitignore",
            &format!("{}!keep.txt\n", long.repeat(10)),
            100,
        );
        repo.write("sub/keep.txt", "x\n", 100);
        repo.git(&["add", ".gitignore", "sub/.gitignore"]);
        repo.git(&["commit", "-q", "-m", "i"]);
        repo.expect(ASKS, &["git clean -fd"]);

        // A fetch that may move the branch checked out.
        let repo = Fixture::new("fetch-u");
        repo.expect(
            ASKS,
            &[
                "git fetch -u . other:main; git reset --hard",
                "git fetch . other:main && git checkout -f",
            ],
        );
        repo.expect(
            SILENT,
            &[
                "git fetch origin && git reset --hard",
                "git fetch https://example.com/r.git && git reset --hard",
                "git fetch git@example.com:r.git; git checkout .",
                "git fetch --depth 1 origin main && git checkout .",
            ],
        );
    }

    #[test]
    fn a_global_config_that_includes_another_is_not_read_through() {
        let base = std::env::temp_dir().join(format!("sas-discard-gi-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join(".config/git")).unwrap();
        fs::write(base.join(".config/git/ignore"), "u.txt\n").unwrap();
        fs::write(base.join(".gitconfig"), "[user]\n\tname = t\n").unwrap();
        assert!(!super::global_ignore_in(&base, None));
        fs::write(base.join(".gitconfig"), "[include]\n\tpath = more\n").unwrap();
        assert!(super::global_ignore_in(&base, None));
        fs::write(base.join(".gitconfig"), "").unwrap();
        fs::write(
            base.join(".config/git/config"),
            "[includeIf \"gitdir:~/\"]\n",
        )
        .unwrap();
        assert!(super::global_ignore_in(&base, None));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_changed_tracked_file_asks() {
        let repo = Fixture::new("modified");
        repo.write("README.md", "# changed\n", 0);
        let discards = ["git reset --hard", "git checkout .", "git restore ."];
        repo.expect(ASKS, &discards);
        // The same text, written in another second: nothing is lost where content is compared.
        repo.write("README.md", "# r\n", 30);
        repo.expect(if cfg!(unix) { ASKS } else { SILENT }, &discards);
        fs::remove_file(repo.root.join("README.md")).unwrap();
        repo.expect(ASKS, &discards);
    }

    #[cfg(unix)]
    #[test]
    fn a_changed_executable_bit_asks() {
        use std::os::unix::fs::PermissionsExt;
        let repo = Fixture::new("mode");
        let path = repo.root.join("README.md");
        let when = fs::metadata(&path).unwrap().modified().unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        set_mtime(&path, when);
        repo.expect(ASKS, &["git checkout ."]);
    }

    #[test]
    fn a_staged_change_asks_only_where_the_index_is_reset() {
        let repo = Fixture::new("staged");
        repo.write("README.md", "# staged\n", 50);
        repo.git(&["add", "README.md"]);
        // The work tree matches the index: undoing unstaged edits loses nothing.
        repo.expect(
            SILENT,
            &["git checkout .", "git restore .", "git checkout -- ."],
        );
        // Back to HEAD: the staged change goes.
        repo.expect(
            ASKS,
            &[
                "git reset --hard",
                "git reset --merge",
                "git checkout -f",
                "git checkout HEAD -- .",
                "git restore -SW .",
                "git restore --source=HEAD .",
                "git switch -f main",
            ],
        );
    }

    /// Off unix the content is compared, so the time says nothing.
    #[cfg(unix)]
    #[test]
    fn a_racily_clean_entry_asks() {
        let repo = Fixture::new("racy");
        let entry = fs::metadata(repo.root.join("README.md"))
            .unwrap()
            .modified()
            .unwrap();
        // The index written in the same second as the file: git would compare content.
        set_mtime(&repo.root.join(".git/index"), entry);
        repo.expect(ASKS, &["git checkout .", "git reset --hard"]);
    }

    #[test]
    fn an_unmerged_or_flagged_entry_asks() {
        let repo = Fixture::new("unmerged");
        let blob = repo.git_out(&["hash-object", "-w", "README.md"]);
        let zero = "0".repeat(40);
        repo.git_in(
            &["update-index", "--index-info"],
            &format!(
                "0 {zero}\tREADME.md\n100644 {blob} 1\tREADME.md\n100644 {blob} 2\tREADME.md\n"
            ),
        );
        repo.expect(ASKS, &["git checkout .", "git restore ."]);

        let repo = Fixture::new("skip-worktree");
        repo.git(&["update-index", "--skip-worktree", "README.md"]);
        repo.expect(ASKS, &["git checkout ."]);
    }

    #[test]
    fn a_reset_in_a_repository_without_a_commit_asks() {
        let repo = Fixture::new("unborn");
        fs::remove_dir_all(repo.root.join(".git")).unwrap();
        repo.git(&["init", "-q", "-b", "main"]);
        repo.git(&["add", "-A"]);
        repo.expect(ASKS, &["git reset --hard", "git checkout -f"]);
        // Undoing unstaged edits takes from the index, which holds the work.
        repo.expect(SILENT, &["git checkout ."]);
    }

    #[cfg(unix)]
    #[test]
    fn a_worktree_is_read_through_its_git_file() {
        let repo = Fixture::new("worktree");
        let tree = repo.base.join("wt");
        repo.git(&[
            "worktree",
            "add",
            "-q",
            "-b",
            "side",
            tree.to_str().unwrap(),
        ]);
        for rel in ["src/lib.rs", "README.md"] {
            set_mtime(
                &tree.join(rel),
                SystemTime::now() - Duration::from_secs(100),
            );
        }
        // The checkout wrote the index after the files; refresh it with their new times.
        Command::new("git")
            .args(["update-index", "--refresh", "-q"])
            .current_dir(&tree)
            .env("HOME", repo.base.join("home"))
            .output()
            .unwrap();
        assert!(tree.join(".git").is_file());
        assert_eq!(verdicts_in(&tree, "git reset --hard"), SILENT);
        assert_eq!(verdicts_in(&tree, "git switch -f side"), SILENT);
        assert_eq!(verdicts_in(&tree, "git switch -f main"), ASKS);
        fs::write(tree.join("README.md"), "# changed\n").unwrap();
        assert_eq!(verdicts_in(&tree, "git reset --hard"), ASKS);
    }

    #[test]
    fn a_nested_text_and_ci_keep_what_they_said() {
        let repo = Fixture::new("nested");
        // A text found in another command runs in a directory the line does not say.
        let ask = decide(
            "git reset --hard",
            &repo.root,
            &Policy::default(),
            Tier::Relaxed,
        );
        assert!(matches!(ask, Some(Verdict::Ask(_))), "{ask:?}");
        repo.write("README.md", "# changed\n", 0);
        let mut ci = Policy::default();
        ci.runtime.ci = true;
        for tier in Tier::ALL {
            assert_eq!(
                decide_line("git reset --hard", &repo.root, &ci, tier),
                decide("git reset --hard", &repo.root, &ci, tier),
                "{tier:?}"
            );
        }
    }

    #[test]
    fn a_checkout_of_a_file_without_dash_dash_is_judged_as_with_it() {
        const PATHS: [&str; 4] = ["-", "-", "D", "D"];
        const NONE: [&str; 4] = ["-", "-", "-", "-"];
        let repo = Fixture::new("plainpath");
        repo.write("src/lib.rs", "pub fn y() {}\n", 0);
        repo.expect(
            PATHS,
            &[
                "git checkout src/lib.rs",
                "git checkout README.md",
                "git checkout src",
                "cd src && git checkout lib.rs",
                "cd src; git checkout lib.rs",
                "git -C src checkout lib.rs",
                "git status && git checkout src/lib.rs",
                "git checkout -q src/lib.rs",
                // Inside the scripts of the line, and past them.
                "{ git checkout src/lib.rs; } | cat",
                "{ echo a; } | cat; git checkout src/lib.rs",
                "if true; then echo a; fi | cat; git checkout src/lib.rs",
                "(echo a) | cat; git checkout src/lib.rs",
                "(cd src); git checkout src/lib.rs",
            ],
        );
        assert_eq!(
            verdicts_in(&repo.root.join("src"), "git checkout lib.rs"),
            PATHS
        );
        // A word that names no file here, or one the line does not place.
        repo.expect(
            NONE,
            &[
                "git checkout lib.rs",
                "git checkout nothere",
                "git checkout main",
                "cd \"$D\" && git checkout src/lib.rs",
                "ls x && cd src; git checkout lib.rs",
                "(cd src && git checkout lib.rs)",
                // A subshell's `cd`, and one in a compound command that writes a pipe, is gone
                // after it.
                "(cd src); git checkout lib.rs",
                "{ cd src; } | cat; git checkout lib.rs",
                "GIT_DIR=/tmp/x git checkout src/lib.rs",
            ],
        );
        // A word that is also a branch, a tag, a remote-tracking branch or a ref git reads at the
        // top of the git dir: git switches to it.
        repo.git(&["branch", "src"]);
        repo.git(&["tag", "README.md"]);
        repo.write("docs/a.md", "a\n", 100);
        repo.write("notes", "n\n", 100);
        repo.write("FOO_HEAD", "f\n", 100);
        repo.git(&["update-ref", "refs/remotes/origin/docs", "HEAD"]);
        let head = repo.git_out(&["rev-parse", "HEAD"]);
        fs::write(repo.root.join(".git/FOO_HEAD"), format!("{head}\n")).unwrap();
        repo.expect(
            NONE,
            &[
                "git checkout src",
                "git checkout README.md",
                "git checkout docs",
                "git checkout FOO_HEAD",
            ],
        );
        repo.expect(PATHS, &["git checkout notes"]);
        // Packed, they count the same.
        repo.git(&["pack-refs", "--all"]);
        assert!(!repo.root.join(".git/refs/heads/src").exists());
        repo.expect(
            NONE,
            &[
                "git checkout src",
                "git checkout README.md",
                "git checkout docs",
            ],
        );
        // A file at the top of the git dir that holds no ref is none.
        repo.write("config/app.toml", "x = 1\n", 100);
        repo.expect(PATHS, &["git checkout config"]);
        // A name git may read as an abbreviated object id or a `describe` name.
        repo.write("cafe", "c\n", 100);
        repo.write("v1-gabcd", "c\n", 100);
        repo.expect(NONE, &["git checkout cafe", "git checkout v1-gabcd"]);
    }

    #[test]
    fn a_plain_checkout_of_paths_that_loses_nothing_has_no_opinion() {
        let repo = Fixture::new("plainclean");
        repo.expect(SILENT, &["git checkout '*.md'", "git checkout ./"]);
        assert_eq!(
            verdicts_in(&repo.root.join("src"), "git checkout .."),
            SILENT
        );
        repo.write("README.md", "# changed\n", 0);
        repo.expect(ASKS, &["git checkout '*.md'", "git checkout ./"]);
    }

    #[test]
    fn the_check_never_runs_git() {
        let repo = Fixture::new("noexec");
        let marker = repo.base.join("RAN");
        let config = repo.root.join(".git/config");
        let mut body = fs::read_to_string(&config).unwrap();
        body.push_str(&format!(
            "[core]\n\tfsmonitor = touch {}\n",
            marker.display()
        ));
        fs::write(&config, body).unwrap();
        repo.expect(SILENT, &["git reset --hard"]);
        assert!(!marker.exists());
    }
}
