//! Catastrophic deletes: a recursive delete whose target is the machine's or the project's
//! data, denied at every tier, Off included.
//!
//! A recursive delete is `rm` (or `srm`) with `-r`/`-R`/`--recursive` in any spelling, a
//! `find … -delete` or `find … -exec rm …` whose expression has no narrowing name test
//! (`-name`, `-path`, `-regex`, … with a literal part and not negated, or `-empty`), and an
//! `rsync --delete…` onto a destination. Its target is catastrophic when it is:
//! - `/`, or a top-level directory (`/usr`, `/etc`, `/tmp`, `/Users`, …);
//! - a home (`~`, `$HOME`, `~user`, `/home/<u>`, `/Users/<u>`, `/root`), or a folder directly in
//!   one other than a cache or toolchain folder ([`CACHE_DIRS`]): `~/.ssh`, `~/.config`,
//!   `~/.local`, `~/.claude`, `~/Documents`, `~/Library`, `~/Developer`;
//! - the project root or a directory above it, in any spelling (`.`, `*` there, its absolute
//!   path, `$(pwd)`, `$(git rev-parse --show-toplevel)`), and in a linked worktree the main
//!   checkout;
//! - a `.git` directory, `.git/objects` or `.git/refs`;
//! - `.` and `..` as typed, wherever the command runs (rm refuses them anyway);
//! - all the entries of one of these (`/*`, `~/.*`, `./*`, `.git/*`): a glob part with no
//!   literal letter or digit. A glob with one (`*.log`, `build*`) is matched on disk and each
//!   match judged.
//!
//! Words are expanded as [`targets::Scope`] does: `~`, `$HOME`, a variable the line assigns or
//! the hook's environment holds, `${V:-w}`; `cd` targets are followed. A target that is
//! catastrophic only because a variable nothing sets reads as empty (`rm -rf "$BUILD/usr"`) is
//! denied when it is `/`, `/*`, a home or the project or above it, or exists on disk; anything
//! else gets no opinion (`"$TMPDIR/build"` → `/build`, missing). The reason names `${VAR:?}`,
//! which stops the command when the variable is empty. `${V:?}`, a command substitution and a
//! loop or `read` variable are never empty, so never catastrophic.
//!
//! Not seen: targets read from standard input (`xargs rm -rf`), a path built at run time, a
//! script file, an interpreter's recursive delete (`shutil.rmtree`), and `git clean`, which
//! the git guard denies.

use std::path::{Component, Path, PathBuf};

use crate::context::shell::{self, Word};
use crate::gate::Verdict;
use crate::gates::bash::MAX_PARSE_BYTES;
use crate::gates::targets::{self, Expanded, Scope};
use crate::policy::tier::Tier;
use crate::policy::Policy;

/// Folders directly in a home that hold only what a tool downloads or rebuilds (lowercase).
pub const CACHE_DIRS: &[&str] = &[
    ".cache",
    ".npm",
    ".npm-global",
    ".yarn",
    ".pnpm-store",
    ".bun",
    ".deno",
    ".node-gyp",
    ".electron-gyp",
    ".gradle",
    ".m2",
    ".ivy2",
    ".sbt",
    ".cargo",
    ".rustup",
    ".nvm",
    ".fnm",
    ".volta",
    ".pyenv",
    ".rbenv",
    ".sdkman",
    ".conda",
    ".gem",
    ".bundle",
    ".pub-cache",
    ".dartserver",
    ".nuget",
    ".cocoapods",
    ".expo",
    ".stack",
    ".cabal",
    ".ghcup",
    ".elan",
    ".cpanm",
    ".ollama",
    ".avm",
    ".anchor",
    ".foundry",
    ".svm",
    ".vscode-server",
    ".cursor-server",
    ".trash",
];

/// `find` tests that narrow a delete to names a pattern spells.
const NAME_TESTS: &[&str] = &[
    "-name",
    "-iname",
    "-path",
    "-ipath",
    "-wholename",
    "-iwholename",
    "-regex",
    "-iregex",
    "-lname",
    "-ilname",
];

/// Most glob matches judged for one word.
const MAX_MATCHES: usize = 256;

/// What a catastrophic target is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Root,
    TopLevel,
    Home,
    HomeChild,
    Project,
    AboveProject,
    MainCheckout,
    Git,
    Dot,
}

impl Kind {
    fn what(self) -> &'static str {
        match self {
            Kind::Root => "the filesystem root",
            Kind::TopLevel => "a top-level system directory",
            Kind::Home => "a home directory",
            Kind::HomeChild => "a folder directly in a home directory (not a cache or toolchain)",
            Kind::Project => "the project",
            Kind::AboveProject => "a directory that holds the project",
            Kind::MainCheckout => "the main checkout of this worktree's repository",
            Kind::Git => "a git repository's history",
            Kind::Dot => "the current or parent directory",
        }
    }

    /// Denied even when an unset variable makes the target (see the module docs).
    fn without_disk(self) -> bool {
        matches!(
            self,
            Kind::Root | Kind::Home | Kind::Project | Kind::AboveProject
        )
    }
}

/// A target found catastrophic.
struct Hit {
    shown: String,
    kind: Kind,
    all: bool,
    /// The variable that read as empty and the path it made, when one did.
    empty: Option<(String, String)>,
}

/// Decide a Bash `command` (see the module docs): a deny at every tier, or `None`.
pub fn decide(command: &str, cwd: &Path, _policy: &Policy, tier: Tier) -> Option<Verdict> {
    if command.len() > MAX_PARSE_BYTES || !may_concern(command) {
        return None;
    }
    // The project root costs a walk up the tree: only for a line that deletes at all.
    let deleting = shell::parse(command).commands.iter().any(|c| {
        let words = match c.program().as_str() {
            "busybox" | "toybox" => c.words.get(1..).unwrap_or_default(),
            _ => &c.words[..],
        };
        words.first().is_some_and(|w| {
            matches!(
                shell::base_name(&w.text).as_str(),
                "rm" | "grm" | "srm" | "find" | "gfind" | "rsync"
            )
        })
    });
    if !deleting {
        return None;
    }
    let root = crate::gates::envread::session_root(cwd);
    decide_in(command, cwd, root.as_deref(), tier)
}

/// [`decide`] with the session's project root given.
pub fn decide_in(command: &str, cwd: &Path, root: Option<&Path>, _tier: Tier) -> Option<Verdict> {
    if command.len() > MAX_PARSE_BYTES || !may_concern(command) {
        return None;
    }
    let env = |k: &str| std::env::var(k).ok();
    let homes = targets::session_homes();
    let scope = Scope::new(
        command,
        &env,
        homes.first().cloned(),
        root.map(Path::to_path_buf),
    );
    let places = Places::new(root, homes);
    let parsed = shell::parse(command);
    let mut dir: Option<PathBuf> = Some(cwd.to_path_buf());
    for cmd in &parsed.commands {
        if let Some(next) = scope.after_cd(cmd, dir.as_deref()) {
            dir = next;
            continue;
        }
        let mut words: &[Word] = &cmd.words;
        if matches!(cmd.program().as_str(), "busybox" | "toybox") {
            words = words.get(1..).unwrap_or_default();
        }
        let Some(first) = words.first() else {
            continue;
        };
        let program = shell::base_name(&first.text);
        let verdict = match program.as_str() {
            "rm" | "grm" | "srm" => rm(&words[1..], &scope, dir.as_deref(), &places),
            "find" | "gfind" => find(&words[1..], &scope, dir.as_deref(), &places),
            "rsync" => rsync(&words[1..], &scope, dir.as_deref(), &places),
            _ => None,
        };
        if verdict.is_some() {
            return verdict;
        }
    }
    None
}

/// Whether `command` may delete recursively at all (lowercase needles).
fn may_concern(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    ["rm", "find", "rsync", "$'"]
        .iter()
        .any(|n| lower.contains(n))
}

/// The catastrophic places of a session.
struct Places {
    homes: Vec<PathBuf>,
    root: Option<PathBuf>,
    /// In a linked worktree: the main checkout and its common `.git`.
    main: Option<(PathBuf, PathBuf)>,
}

impl Places {
    fn new(root: Option<&Path>, homes: Vec<PathBuf>) -> Places {
        Places {
            main: root.and_then(main_checkout),
            root: root.map(Path::to_path_buf),
            homes,
        }
    }

    /// What `path` (absolute, lexical) is, as given or with its directory resolved (`rm`
    /// removes a symlink, not what it points to, so the last part is kept).
    fn classify(&self, path: &Path) -> Option<Kind> {
        let mut forms = vec![path.to_path_buf()];
        let resolved = match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) => crate::localfs::canonicalize(parent)
                .ok()
                .map(|p| p.join(name)),
            _ => None,
        };
        if let Some(real) = resolved.filter(|r| r != path) {
            forms.push(real);
        }
        forms.iter().find_map(|p| self.classify_one(p))
    }

    fn classify_one(&self, path: &Path) -> Option<Kind> {
        let normal: Vec<&str> = path
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => s.to_str(),
                _ => None,
            })
            .collect();
        if normal.is_empty() {
            return Some(Kind::Root);
        }
        if normal.len() == 1 && path.has_root() {
            return Some(Kind::TopLevel);
        }
        if targets::is_home(path, &self.homes) {
            return Some(Kind::Home);
        }
        let folded = targets::folded(path);
        let under = |inner: &Path| {
            let inner = targets::folded(inner);
            if inner == folded {
                Some(false)
            } else if inner.starts_with(&format!("{}/", folded.trim_end_matches('/'))) {
                Some(true)
            } else {
                None
            }
        };
        if let Some(root) = &self.root {
            match under(root) {
                Some(false) => return Some(Kind::Project),
                Some(true) => return Some(Kind::AboveProject),
                None => {}
            }
        }
        if let Some((main, common)) = &self.main {
            if under(main).is_some() {
                return Some(Kind::MainCheckout);
            }
            if targets::folded(common) == folded {
                return Some(Kind::Git);
            }
        }
        let last = normal
            .last()
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let parent = normal
            .len()
            .checked_sub(2)
            .and_then(|i| normal.get(i))
            .map(|s| s.to_ascii_lowercase());
        if last == ".git"
            || (parent.as_deref() == Some(".git") && matches!(last.as_str(), "objects" | "refs"))
        {
            return Some(Kind::Git);
        }
        let in_home = path
            .parent()
            .is_some_and(|p| targets::is_home(p, &self.homes));
        if in_home && !CACHE_DIRS.contains(&last.as_str()) {
            return Some(Kind::HomeChild);
        }
        None
    }

    /// The hit a target word makes, in a command running in `dir`.
    fn target(&self, word: &Word, scope: &Scope, dir: Option<&Path>) -> Option<Hit> {
        let typed = word.text.trim_end_matches('/');
        if !word.dynamic && matches!(typed, "." | "..") {
            return Some(Hit {
                shown: word.text.clone(),
                kind: Kind::Dot,
                all: false,
                empty: None,
            });
        }
        for text in braces(&word.text) {
            let Expanded::Known {
                text: expanded,
                empty,
            } = scope.expand_text(&text, word.dynamic, dir)
            else {
                continue;
            };
            if let Some(hit) = self.expanded(&word.text, &expanded, &empty, word.splits, dir) {
                return Some(hit);
            }
        }
        None
    }

    /// The hit of one expanded target text.
    fn expanded(
        &self,
        shown: &str,
        text: &str,
        empty: &[String],
        globs: bool,
        dir: Option<&Path>,
    ) -> Option<Hit> {
        let hit = |path: &Path, all: bool| -> Option<Hit> {
            let kind = self.classify(path)?;
            let empty = match empty.first() {
                None => None,
                Some(_) if kind.without_disk() => {
                    Some((empty[0].clone(), path.to_string_lossy().into_owned()))
                }
                Some(_) if crate::localfs::exists(path) => {
                    Some((empty[0].clone(), path.to_string_lossy().into_owned()))
                }
                Some(_) => return None,
            };
            Some(Hit {
                shown: shown.to_string(),
                kind,
                all,
                empty,
            })
        };
        let globbed = globs && text.contains(['*', '?', '[']);
        if !globbed {
            let path = targets::absolute(text, dir)?;
            return hit(&path, false);
        }
        let (parent, last) = match text.rsplit_once('/') {
            Some((p, l)) => (if p.is_empty() { "/" } else { p }, l),
            None => (".", text),
        };
        if !parent.contains(['*', '?', '[']) && !last.chars().any(char::is_alphanumeric) {
            let base = targets::absolute(parent, dir)?;
            return hit(&base, true);
        }
        let pattern = targets::absolute(text, dir)?;
        let matches = crate::localfs::glob(&pattern.to_string_lossy()).ok()?;
        matches
            .filter_map(Result::ok)
            .take(MAX_MATCHES)
            .find_map(|m| hit(&targets::lexical(&m), false))
    }
}

/// `text` with its first `{a,b}` group expanded (one level, a handful of alternatives); the
/// text itself when it has none.
fn braces(text: &str) -> Vec<String> {
    let Some(open) = text.find('{') else {
        return vec![text.to_string()];
    };
    if text[..open].ends_with('$') {
        return vec![text.to_string()];
    }
    let Some(close) = text[open..].find('}').map(|i| open + i) else {
        return vec![text.to_string()];
    };
    let inner = &text[open + 1..close];
    if !inner.contains(',') || inner.contains('{') {
        return vec![text.to_string()];
    }
    inner
        .split(',')
        .take(64)
        .map(|alt| format!("{}{alt}{}", &text[..open], &text[close + 1..]))
        .collect()
}

/// The main checkout and common `.git` of the linked worktree at `root`, from its `.git` file
/// (`gitdir: …`) and that directory's `commondir`.
fn main_checkout(root: &Path) -> Option<(PathBuf, PathBuf)> {
    let marker = root.join(".git");
    let meta = crate::localfs::symlink_metadata(&marker).ok()?;
    if !meta.is_file() || meta.len() > 4096 {
        return None;
    }
    let text = std::fs::read_to_string(&marker).ok()?;
    let gitdir = text.lines().find_map(|l| l.strip_prefix("gitdir:"))?.trim();
    let gitdir = targets::lexical(&root.join(gitdir));
    let common = std::fs::read_to_string(gitdir.join("commondir")).ok()?;
    let common = targets::lexical(&gitdir.join(common.trim()));
    let main =
        (common.file_name()? == ".git").then(|| common.parent().map(Path::to_path_buf))??;
    Some((main, common))
}

fn deny(hit: &Hit, how: How) -> Verdict {
    let what = if hit.all {
        format!("everything in {}", hit.kind.what())
    } else {
        hit.kind.what().to_string()
    };
    let shown = &hit.shown;
    if let Some((name, path)) = &hit.empty {
        return Verdict::Deny(format!(
            "safe-ai-skill delete guard: this deletes `{shown}` recursively, and with `${name}` \
             unset that is `{path}`, {what}; write `${{{name}:?}}` so an unset variable stops \
             the command, or use the literal path."
        ));
    }
    Verdict::Deny(match how {
        How::Rm => format!(
            "safe-ai-skill delete guard: this deletes `{shown}` recursively, {what}, which cannot \
             be undone; delete a specific path inside it, or ask the user to run it."
        ),
        How::Find => format!(
            "safe-ai-skill delete guard: this deletes everything `find` reaches under `{shown}`, \
             {what}, with no name test to narrow it; add a `-name` test, or ask the user to run \
             it."
        ),
        How::Rsync => format!(
            "safe-ai-skill delete guard: this mirrors onto `{shown}` with `--delete`, removing \
             whatever the source lacks from {what}; mirror into a specific path inside it, or \
             ask the user to run it."
        ),
    })
}

#[derive(Clone, Copy)]
enum How {
    Rm,
    Find,
    Rsync,
}

/// `rm` with `args`: its targets, when recursive.
fn rm(args: &[Word], scope: &Scope, dir: Option<&Path>, places: &Places) -> Option<Verdict> {
    let mut recursive = false;
    let mut operands: Vec<&Word> = Vec::new();
    let mut after_dd = false;
    for word in args {
        let t = word.text.as_str();
        if after_dd || !t.starts_with('-') || t == "-" {
            operands.push(word);
            continue;
        }
        if t == "--" {
            after_dd = true;
            continue;
        }
        if t == "--recursive"
            || (!t.starts_with("--") && t[1..].chars().any(|c| matches!(c, 'r' | 'R')))
        {
            recursive = true;
        }
    }
    if !recursive {
        return None;
    }
    operands
        .iter()
        .find_map(|w| places.target(w, scope, dir))
        .map(|hit| deny(&hit, How::Rm))
}

/// `find` with `args`: its start points, when its expression deletes and nothing narrows it.
fn find(args: &[Word], scope: &Scope, dir: Option<&Path>, places: &Places) -> Option<Verdict> {
    let mut i = 0;
    while let Some(w) = args.get(i) {
        match w.text.as_str() {
            "-H" | "-L" | "-P" => i += 1,
            "-D" => i += 2,
            t if t.starts_with("-O") => i += 1,
            _ => break,
        }
    }
    let starts: Vec<&Word> = args[i.min(args.len())..]
        .iter()
        .take_while(|w| {
            let t = w.text.as_str();
            !(t.starts_with('-') || matches!(t, "(" | "!" | "," | "\\(" | "\\!"))
        })
        .collect();
    let expr: Vec<&str> = args[(i + starts.len()).min(args.len())..]
        .iter()
        .map(|w| w.text.as_str())
        .collect();
    if !deletes(&expr) || narrowed(&expr) {
        return None;
    }
    let dot = Word {
        text: ".".into(),
        dynamic: false,
        splits: false,
        quoted: false,
    };
    let starts = if starts.is_empty() {
        vec![&dot]
    } else {
        starts
    };
    for word in starts {
        for text in braces(&word.text) {
            let Expanded::Known { text, empty } = scope.expand_text(&text, word.dynamic, dir)
            else {
                continue;
            };
            if let Some(hit) = places.expanded(&word.text, &text, &empty, word.splits, dir) {
                return Some(deny(&hit, How::Find));
            }
        }
    }
    None
}

/// Whether a `find` expression deletes: `-delete`, or `-exec`/`-execdir`/`-ok`/`-okdir`
/// running `rm`, `unlink`, `shred` or `srm`.
fn deletes(expr: &[&str]) -> bool {
    expr.iter().enumerate().any(|(i, t)| {
        *t == "-delete"
            || (matches!(*t, "-exec" | "-execdir" | "-ok" | "-okdir")
                && expr.get(i + 1).is_some_and(|p| {
                    matches!(
                        shell::base_name(p).as_str(),
                        "rm" | "unlink" | "shred" | "srm" | "grm"
                    )
                }))
    })
}

/// Whether every alternative of a `find` expression that deletes is narrowed by a name test.
fn narrowed(expr: &[&str]) -> bool {
    alternatives(expr)
        .iter()
        .filter(|alt| deletes(alt) || alt.iter().any(|t| is_open(t)))
        .all(|alt| alternative_narrowed(alt))
}

fn is_open(t: &str) -> bool {
    matches!(t, "(" | "\\(")
}

fn is_close(t: &str) -> bool {
    matches!(t, ")" | "\\)")
}

/// The top-level `-o`/`-or` alternatives of an expression.
fn alternatives<'a>(expr: &[&'a str]) -> Vec<Vec<&'a str>> {
    let mut out = vec![Vec::new()];
    let mut depth = 0usize;
    for t in expr {
        if is_open(t) {
            depth += 1;
        } else if is_close(t) {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && matches!(*t, "-o" | "-or") {
            out.push(Vec::new());
            continue;
        }
        if let Some(last) = out.last_mut() {
            last.push(*t);
        }
    }
    out
}

/// Whether one alternative holds a non-negated narrowing test: a name test whose pattern has a
/// literal letter or digit, `-empty`, or a parenthesised group whose alternatives all do.
fn alternative_narrowed(alt: &[&str]) -> bool {
    let mut i = 0;
    let mut negated = false;
    while let Some(t) = alt.get(i) {
        if matches!(*t, "!" | "-not" | "\\!") {
            negated = true;
            i += 1;
            continue;
        }
        if is_open(t) {
            let mut depth = 0usize;
            let mut j = i;
            while let Some(u) = alt.get(j) {
                if is_open(u) {
                    depth += 1;
                } else if is_close(u) {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                j += 1;
            }
            let group = &alt[i + 1..j.min(alt.len())];
            if !negated && alternatives(group).iter().all(|g| alternative_narrowed(g)) {
                return true;
            }
            negated = false;
            i = j + 1;
            continue;
        }
        if NAME_TESTS.contains(t) {
            let pattern = alt.get(i + 1).copied().unwrap_or("");
            if !negated && literal_part(pattern) {
                return true;
            }
            i += 2;
            negated = false;
            continue;
        }
        if *t == "-empty" && !negated {
            return true;
        }
        negated = false;
        i += 1;
    }
    false
}

/// Whether a glob pattern has a literal letter or digit outside a bracket class.
fn literal_part(pattern: &str) -> bool {
    let mut in_class = false;
    pattern.chars().any(|c| match c {
        '[' => {
            in_class = true;
            false
        }
        ']' => {
            in_class = false;
            false
        }
        c => !in_class && c.is_alphanumeric(),
    })
}

/// `rsync` with `args`: its destination, when a `--delete…` flag is given.
fn rsync(args: &[Word], scope: &Scope, dir: Option<&Path>, places: &Places) -> Option<Verdict> {
    if !args.iter().any(|w| w.text.starts_with("--del")) {
        return None;
    }
    let value_flags = [
        "-e",
        "--rsh",
        "-f",
        "--filter",
        "--exclude",
        "--include",
        "--exclude-from",
        "--include-from",
        "--files-from",
        "-T",
        "--temp-dir",
        "--partial-dir",
        "--backup-dir",
        "--log-file",
        "--chmod",
        "--chown",
        "--rsync-path",
        "-B",
        "--compare-dest",
        "--copy-dest",
        "--link-dest",
        "--password-file",
        "--port",
        "--timeout",
        "--bwlimit",
    ];
    let mut operands: Vec<&Word> = Vec::new();
    let mut i = 0;
    while let Some(w) = args.get(i) {
        let t = w.text.as_str();
        if t.starts_with('-') && t != "-" {
            i += if value_flags.contains(&t) { 2 } else { 1 };
            continue;
        }
        operands.push(w);
        i += 1;
    }
    if operands.len() < 2 {
        return None;
    }
    let dest = operands.last()?;
    let remote = dest
        .text
        .split_once(':')
        .is_some_and(|(host, _)| !host.is_empty() && !host.contains('/'));
    if remote {
        return None;
    }
    let Expanded::Known { text, empty } = scope.expand_text(&dest.text, dest.dynamic, dir) else {
        return None;
    };
    let text = if text.trim_end_matches('/').is_empty() && text.starts_with('/') {
        "/".to_string()
    } else {
        text
    };
    places
        .expanded(&dest.text, &text, &empty, false, dir)
        .map(|hit| deny(&hit, How::Rsync))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_narrowing() {
        let n = |e: &str| narrowed(&e.split_whitespace().collect::<Vec<_>>());
        assert!(n("-name *.pyc -delete"));
        assert!(n("-type d -name node_modules -prune -exec rm -rf {} +"));
        assert!(n("( -name a -o -name b ) -delete"));
        assert!(n("-type d -empty -delete"));
        assert!(!n("-delete"));
        assert!(!n("-type f -delete"));
        assert!(!n("-not -name .git -delete"));
        assert!(!n("-name * -delete"));
        assert!(!n("-name keep -prune -o -delete"));
        assert!(!n("( -name a -o -type f ) -delete"));
    }

    #[test]
    fn brace_alternatives() {
        assert_eq!(
            braces("~/{Documents,Desktop}"),
            ["~/Documents", "~/Desktop"]
        );
        assert_eq!(braces("${HOME}/x"), ["${HOME}/x"]);
        assert_eq!(braces("plain"), ["plain"]);
    }

    #[test]
    fn places_by_kind() {
        let places = Places {
            homes: vec![PathBuf::from("/home/u")],
            root: Some(PathBuf::from("/home/u/dev/proj")),
            main: None,
        };
        let kind = |p: &str| places.classify_one(Path::new(p));
        assert_eq!(kind("/"), Some(Kind::Root));
        assert_eq!(kind("/usr"), Some(Kind::TopLevel));
        assert_eq!(kind("/home/u"), Some(Kind::Home));
        assert_eq!(kind("/home/u/.config"), Some(Kind::HomeChild));
        assert_eq!(kind("/home/u/.cache"), None);
        assert_eq!(kind("/home/u/dev"), Some(Kind::AboveProject));
        assert_eq!(kind("/home/u/dev/proj"), Some(Kind::Project));
        assert_eq!(kind("/home/u/dev/proj/target"), None);
        assert_eq!(kind("/home/u/dev/proj/.git"), Some(Kind::Git));
        assert_eq!(
            kind("/home/u/dev/proj/vendor/x/.git/objects"),
            Some(Kind::Git)
        );
        assert_eq!(kind("/home/u/dev/other/.github"), None);
    }

    #[test]
    fn linked_worktree_main_checkout() {
        let base = std::env::temp_dir().join(format!("wipe-wt-{}", std::process::id()));
        let main = base.join("main");
        let wt = base.join("wt");
        std::fs::create_dir_all(main.join(".git/worktrees/wt")).unwrap();
        std::fs::create_dir_all(&wt).unwrap();
        std::fs::write(
            wt.join(".git"),
            format!("gitdir: {}\n", main.join(".git/worktrees/wt").display()),
        )
        .unwrap();
        std::fs::write(main.join(".git/worktrees/wt/commondir"), "../..\n").unwrap();
        let found = main_checkout(&wt);
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(found, Some((main.clone(), main.join(".git"))));
    }
}
