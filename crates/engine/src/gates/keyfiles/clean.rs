//! `git clean`: its options, and the env files and keys that `-X` removes.
//!
//! Known misses, which patterns (`-e '!/keys/a.pem'`) do not have: a path that leaves out a file
//! (`:!keys/a.pem`) counts, although git removes the folder all the same when it ignores all that is in
//! it; next to such a path, git may take ignored folders outside the other paths too. The other way round,
//! a file in an untracked folder of ignored files counts without `-d`, although git leaves that folder.

use std::cell::OnceCell;
use std::path::Path;

use super::{
    find_root, first_git, inside, printable, rule, walk, Repo, Rule, Scope, NOTICE_NAMES,
    SESSION_CAPS,
};
use crate::context::shell::Word;
use crate::gates::gitguard::below_root;
use crate::verify::gittracked;

/// Build-output directories projects keep git-ignored, which `git clean` may empty.
pub(crate) const BUILD_DIRS: &[&str] = &[
    "target",
    "node_modules",
    "dist",
    "build",
    "out",
    ".next",
    ".anchor",
    ".turbo",
    "coverage",
    ".cache",
    "__pycache__",
    ".pytest_cache",
    ".parcel-cache",
    ".svelte-kit",
    "test-ledger",
];

/// A `git clean` with its options.
#[derive(Default)]
pub struct Clean<'a> {
    /// `-n`, `--dry-run` or an abbreviation.
    pub(super) dry: bool,
    /// `-X`: only what git ignores.
    ignored_only: bool,
    /// `-x`: what git ignores too.
    pub(super) ignored_too: bool,
    /// `-d`: folders too.
    folders: bool,
    /// How often `-f` is given. Twice also takes repositories in the tree.
    pub(super) forced: usize,
    /// The patterns of `-e`, which come before those of the ignore files.
    patterns: Vec<&'a str>,
    pub(super) paths: Vec<&'a Word>,
}

impl<'a> Clean<'a> {
    /// `rest` are the words after `clean`. The value of `-e`/`--exclude` is a pattern, never an option.
    pub fn parse(rest: &'a [Word]) -> Clean<'a> {
        let mut clean = Clean::default();
        let mut words = rest.iter();
        let mut end = false;
        while let Some(w) = words.next() {
            let t = w.text.as_str();
            if end || !t.starts_with('-') || t == "-" {
                clean.paths.push(w);
            } else if t == "--" {
                end = true;
            } else if let Some(long) = t.strip_prefix("--") {
                let (name, value) = match long.split_once('=') {
                    Some((name, value)) => (name, Some(value)),
                    None => (long, None),
                };
                let is = |option: &str| !name.is_empty() && option.starts_with(name);
                clean.dry |= is("dry-run");
                clean.forced += usize::from(is("force"));
                if is("exclude") {
                    let next = || words.next().map(|w| w.text.as_str());
                    clean.patterns.extend(value.or_else(next));
                }
            } else {
                for (k, c) in t.char_indices().skip(1) {
                    match c {
                        'n' => clean.dry = true,
                        'X' => clean.ignored_only = true,
                        'x' => clean.ignored_too = true,
                        'd' => clean.folders = true,
                        'f' => clean.forced += 1,
                        'e' => {
                            let value = Some(&t[k + 1..]).filter(|v| !v.is_empty());
                            let next = || words.next().map(|w| w.text.as_str());
                            clean.patterns.extend(value.or_else(next));
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
        clean
    }

    /// Whether it removes nobody's work: a dry run, `-X` ([`loses_keys`] judges what that takes), or
    /// one limited to [`BUILD_DIRS`].
    pub fn spares(&self) -> bool {
        let build = |w: &&Word| {
            let name = w.text.trim_end_matches('/').rsplit('/').next();
            below_root(w) && name.is_some_and(|name| BUILD_DIRS.contains(&name))
        };
        let limited = !self.paths.is_empty() && self.paths.iter().all(build);
        self.dry || self.ignored_only || limited
    }

    /// Whether a look for keys skips the folder at `rel`: tools make its content again, or git leaves it
    /// alone.
    pub(super) fn skips(&self, rel: &str, full: &Path) -> bool {
        let repository = || !rel.is_empty() && full.join(".git").exists();
        rel.split('/').any(|name| BUILD_DIRS.contains(&name)) || (self.forced < 2 && repository())
    }

    /// The env files and keys that `-X` removes when it runs in `dir`.
    fn keys(&self, dir: &Path) -> Option<Lost> {
        let base = crate::localfs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let root = find_root(&base)?;
        let repo = Repo::open(&root);
        let mut given: Vec<Rule> = self.patterns.iter().filter_map(|p| rule(p, "")).collect();
        let scope = |path: &str| Scope::of(&root, &base, path);
        let (mut taken, mut left) = (Vec::new(), Vec::new());
        for w in &self.paths {
            match left_out(&w.text) {
                Some(path) => left.extend(scope(path)),
                None if w.dynamic => taken.extend(scope(".")),
                None => taken.extend(scope(&w.text).or_else(|| scope("."))),
            }
        }
        if taken.is_empty() {
            taken.extend(scope("."));
        }
        // With a path git takes folders anyway.
        let folders = self.folders || !self.paths.is_empty();
        let index = OnceCell::new();
        let holds_tracked = |at: &str| {
            let files = index.get_or_init(|| gittracked::index_files(&root, |_| true));
            files.iter().flatten().any(|f| inside(&f.path, at))
        };
        let mut lost = Lost::default();
        for scope in &taken {
            // Naming something in an ignored folder takes the folder.
            let named = repo.ignored_at(&scope.rel, &given);
            let mut from = named.as_deref().unwrap_or(&scope.rel);
            if !root.join(from).is_dir() {
                from = from.rsplit_once('/').map_or("", |(dir, _)| dir);
            }
            let (found, _) = walk(&repo, from, SESSION_CAPS, true, Some(self));
            for key in found.into_iter().filter(|key| !key.tracked) {
                let Some(at) = repo.ignored_at(&key.rel, &given) else {
                    continue;
                };
                // An ignored folder goes whole, also when a path leaves out something in it, unless
                // it holds tracked files.
                let goes = match at == key.rel || holds_tracked(&at) {
                    true => scope.holds(&key.rel) && !left.iter().any(|l| l.holds(&key.rel)),
                    false => folders && scope.touches(&at),
                };
                if goes && !lost.files.iter().any(|(rel, _)| *rel == key.rel) {
                    lost.files.push((key.rel, key.what));
                }
            }
        }
        // Only names that mean themselves in a pattern and between quotes.
        let plain = |c: char| c.is_alphanumeric() || "._-/@+".contains(c);
        for (rel, _) in &lost.files {
            // A file may be ignored by its own name too, not only with the folder it is in.
            for _ in rel.split('/') {
                let at = repo.ignored_at(rel, &given);
                let Some(at) = at.filter(|at| at.chars().all(plain)) else {
                    break;
                };
                let pattern = format!("!/{at}");
                given.extend(rule(&pattern, ""));
                lost.keep.push(format!("-e '{pattern}'"));
            }
            if lost.keep.len() > NOTICE_NAMES {
                lost.keep.truncate(NOTICE_NAMES);
                lost.keep.push("…".to_string());
                break;
            }
        }
        (!lost.files.is_empty()).then_some(lost)
    }
}

/// What a `git clean` takes.
#[derive(Default)]
struct Lost {
    /// Repository-relative paths, and what each file is.
    files: Vec<(String, &'static str)>,
    /// The options that keep them.
    keep: Vec<String>,
}

/// The path in a pathspec that leaves something out: `:!path`, `:^path`, `:(exclude)path`.
fn left_out(spec: &str) -> Option<&str> {
    let magic = spec.strip_prefix(':')?;
    if let Some((words, path)) = magic.strip_prefix('(').and_then(|m| m.split_once(')')) {
        return words.split(',').any(|w| w == "exclude").then_some(path);
    }
    magic
        .strip_prefix('/')
        .unwrap_or(magic)
        .strip_prefix(['!', '^'])
}

/// Whether deleting all that the `git ls-files` in `code` lists, run in `cwd`, loses an env file or a key, as
/// [`loses_keys`] reads a `git clean -X`: where it lists what git ignores and nothing else (`-o -i
/// --exclude-standard`), which is what that takes. `None` where it lists other files, or the line says
/// itself what is ignored.
pub(crate) fn listed_keys(code: &str, cwd: &Path) -> Option<bool> {
    first_git(code, cwd, |dir, sub, rest, _| {
        let (mut others, mut ignored, mut standard) = (false, false, false);
        let mut clean = Clean {
            folders: true,
            // A delete takes a repository in the tree with it.
            forced: 2,
            ..Clean::default()
        };
        for word in rest {
            match word.text.as_str() {
                "--others" => others = true,
                "--ignored" => ignored = true,
                "--exclude-standard" => standard = true,
                "-z" | "--directory" | "--no-empty-directory" | "--" => {}
                text if text.starts_with('-') => {
                    if !text[1..].chars().all(|c| "oiz".contains(c)) {
                        return None;
                    }
                    others |= text.contains('o');
                    ignored |= text.contains('i');
                }
                _ => clean.paths.push(word),
            }
        }
        let all = sub == "ls-files" && others && ignored && standard;
        all.then(|| clean.keys(dir).is_some())
    })
}

/// What a `git clean -X` in `command` does, when it removes an env file or a key. Git ignores those, so it
/// has no copy of them.
pub fn loses_keys(command: &str, cwd: &Path) -> Option<String> {
    if !command.contains("clean") || !command.contains('X') {
        return None;
    }
    let lost = first_git(command, cwd, |dir, sub, rest, _| {
        let clean = Clean::parse(rest);
        match sub == "clean" && clean.ignored_only && !clean.dry {
            true => clean.keys(dir),
            false => None,
        }
    })?;
    let (first, what) = lost.files.first()?;
    let more = match lost.files.len() - 1 {
        0 => String::new(),
        n => format!(" and {n} more"),
    };
    let it = if more.is_empty() { "it" } else { "them" };
    let keep = match lost.keep.is_empty() {
        true => String::new(),
        false => format!(" (add {} to keep {it})", lost.keep.join(" ")),
    };
    let first = printable(first);
    Some(format!(
        "runs git clean -X, deleting {first} ({what}){more}, of which git has no copy{keep}"
    ))
}
