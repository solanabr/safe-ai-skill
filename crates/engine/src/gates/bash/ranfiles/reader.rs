use std::collections::HashMap;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use super::discovery::{braces, language_of, named, Language, Targets};
use super::{nested, typescript};
use crate::context;
use crate::context::shell::{base_name, Word};
use crate::gates::{keyfiles, targets};
use crate::policy::tier;
use crate::verify::gitobj;

/// Largest file read.
pub(super) const MAX_FILE_BYTES: u64 = 256 * 1024;
/// Most bytes read from files for one call, committed ones included.
const MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024;
/// Most files looked at for one call; past it the rest are not judged.
const MAX_FILES: usize = 1024;
/// Most directory entries a walk of test folders visits for one call.
const MAX_VISITED: usize = 8192;
/// Deepest folder level a walk of test folders goes to.
const MAX_DEPTH: usize = 12;
/// How long one call may read files.
const READ_TIME: Duration = Duration::from_millis(1500);
/// How long one call may read the git object stores, within [`READ_TIME`]: past it, every file
/// left counts as changed.
const GIT_TIME: Duration = Duration::from_millis(800);
/// Objects one repository's store may enumerate and read (as [`gitobj::Budget`] counts them).
const MAX_GIT_OBJECTS: u64 = 400_000;
/// Bytes inflated from one repository's store.
const MAX_GIT_BYTES: u64 = 64 * 1024 * 1024;

/// Folders that hold installed packages, not the project's own code.
const PACKAGE_FOLDERS: &[&str] = &["node_modules", "site-packages"];
/// Folders a walk of test folders does not enter.
const SKIPPED_FOLDERS: &[&str] = &["node_modules", ".git", "target", ".anchor"];

/// A file read: its canonical path, its path as the line names it, shown in a reason, and its text.
pub(super) struct File {
    pub(super) real: PathBuf,
    pub(super) shown: String,
    pub(super) text: String,
}

// ---- reading ------------------------------------------------------------------------------------

/// The `text` of the script `real` as its rules read it: a TypeScript file's without its types, and in one
/// that Node runs a path beside a variable of the environment alone ([`typescript`]).
fn script_text(real: &Path, text: String) -> String {
    let name = real.file_name().map(|name| name.to_string_lossy());
    let name = name.unwrap_or_default().to_ascii_lowercase();
    let typed = typescript::is_typescript(&name);
    let node = [".js", ".mjs", ".cjs", ".jsx"];
    match typed || node.iter().any(|ending| name.ends_with(ending)) {
        true if typed => typescript::defaults_alone(&typescript::untyped(&text)),
        true => typescript::defaults_alone(&text),
        false => text,
    }
}

/// Most files written by the texts of one call that are kept ([`Reader::wrote`]).
const MOST_WRITTEN: usize = 64;

/// The key of a file of this name in [`Reader::written`]: no path has a line end first.
fn written_name(base: &str) -> PathBuf {
    PathBuf::from(format!("\n{base}"))
}

/// Reads the files of one call, within its bounds.
pub(super) struct Reader {
    /// The session's project, canonical.
    project: Option<PathBuf>,
    /// The temporary folders `TMPDIR` names, canonical: the hook's, and Claude Code's, which a
    /// command in its sandbox reads ([`context::shell::claude_temps`]).
    temp: Vec<PathBuf>,
    /// The system's temporary folders count too ([`targets::is_temp`]).
    system_temp: bool,
    started: Instant,
    pub(super) looked_at: usize,
    visited: usize,
    bytes: u64,
    /// Each file looked at, read once per call: `None` when it is not to be judged.
    files: HashMap<PathBuf, Option<Rc<File>>>,
    /// The files that the texts of the call write from here-documents ([`Reader::wrote`]), by their names.
    written: HashMap<PathBuf, Rc<File>>,
    pub(super) heads: Heads,
}

impl Reader {
    /// The reader of a call in `cwd`: the session's project, and the temporary folders `TMPDIR`
    /// names.
    pub(super) fn new(cwd: &Path) -> Reader {
        let real = |path: &Path| crate::localfs::canonicalize(path).ok();
        let own = std::env::var_os("TMPDIR").and_then(|dir| real(Path::new(&dir)));
        let claude = context::shell::claude_temps();
        let claude = claude.iter().filter_map(|dir| real(Path::new(dir)));
        Reader {
            system_temp: true,
            temp: own.into_iter().chain(claude).collect(),
            ..Reader::at(real(&tier::session_root(cwd)), None)
        }
    }

    pub(super) fn at(project: Option<PathBuf>, temp: Option<PathBuf>) -> Reader {
        let started = Instant::now();
        Reader {
            project,
            temp: temp.into_iter().collect(),
            system_temp: false,
            started,
            looked_at: 0,
            visited: 0,
            bytes: 0,
            files: HashMap::new(),
            written: HashMap::new(),
            heads: Heads {
                repos: HashMap::new(),
                deadline: started + GIT_TIME,
            },
        }
    }

    fn in_time(&self) -> bool {
        self.started.elapsed() < READ_TIME
    }

    /// The file at `path` when it is to be judged: once per call, within the bounds, inside the
    /// project or a temporary folder and not under a package folder, a regular UTF-8 file of at most
    /// [`MAX_FILE_BYTES`] whose content `HEAD` does not hold at its path.
    pub(super) fn read(&mut self, path: &Path) -> Option<Rc<File>> {
        if let Some(written) = self.written.get(path) {
            return Some(Rc::clone(written));
        }
        let real = crate::localfs::canonicalize(path).ok()?;
        if let Some(known) = self.files.get(&real) {
            return known.clone();
        }
        if self.looked_at >= MAX_FILES || !self.in_time() {
            return None;
        }
        self.looked_at += 1;
        let file = self.load(path, real.clone()).map(Rc::new);
        self.files.insert(real, file.clone());
        file
    }

    /// Take note of the files that the shell `text`, run in `dir`, writes from here-documents.
    pub(super) fn wrote(&mut self, text: &str, dir: &Path) {
        for (name, body) in nested::here_documents(text) {
            if self.written.len() >= MOST_WRITTEN {
                return;
            }
            let word = Word {
                dynamic: name.contains(['$', '`']),
                text: name,
                ..Word::default()
            };
            let base = base_name(&word.text);
            let real = named(&word, dir).unwrap_or_else(|| dir.join(&base));
            let file = File {
                text: script_text(&real, body),
                shown: word.text,
                real,
            };
            self.written.insert(written_name(&base), Rc::new(file));
        }
    }

    /// What stands for the file that `word` names, where a text of the call writes one of its name.
    pub(super) fn written_as(&self, word: &Word) -> Option<PathBuf> {
        let name = written_name(&base_name(&word.text));
        self.written.contains_key(&name).then_some(name)
    }

    /// [`Reader::read`] of a file not looked at yet, canonical at `real`.
    fn load(&mut self, path: &Path, real: PathBuf) -> Option<File> {
        let inside = self.project.as_ref().is_some_and(|p| real.starts_with(p))
            || self.temp.iter().any(|t| real.starts_with(t))
            || (self.system_temp && targets::is_temp(&real));
        let packaged = real.components().any(
            |c| matches!(c, Component::Normal(name) if PACKAGE_FOLDERS.iter().any(|f| name == *f)),
        );
        if !inside || packaged {
            return None;
        }
        let bytes = read_regular(&real)?;
        self.bytes = self.bytes.saturating_add(bytes.len() as u64);
        if self.bytes > MAX_TOTAL_BYTES || self.heads.committed(&real, &bytes) {
            return None;
        }
        let text = script_text(&real, String::from_utf8(bytes).ok()?);
        let shown = match self
            .project
            .as_ref()
            .and_then(|p| real.strip_prefix(p).ok())
        {
            Some(rel) => targets::spelled(rel),
            None => targets::spelled(path),
        };
        Some(File { real, shown, text })
    }

    /// The code files `given` names from `dir`, in a stable order: those of the test folders when it
    /// names none there is.
    pub(super) fn tests(&mut self, given: &Targets, dir: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        if let Targets::Named(words) = given {
            for pattern in words.iter().flat_map(|w| braces(w)) {
                self.named_tests(&pattern, dir, &mut found);
            }
        }
        match given {
            Targets::Named(_) if !found.is_empty() => {}
            Targets::Named(_) => self.default_tests(false, dir, &mut found),
            Targets::Default { rust } => self.default_tests(*rust, dir, &mut found),
        }
        found
    }

    /// The code files of the test folders under `dir`: `tests/` and `test/`, and `programs/*/tests/`
    /// for `cargo test`, whose Rust files alone it runs (and no others).
    fn default_tests(&mut self, rust: bool, dir: &Path, found: &mut Vec<PathBuf>) {
        let mut roots = vec![dir.join("tests"), dir.join("test")];
        if rust {
            let programs = crate::localfs::read_dir(dir.join("programs"));
            let mut more: Vec<PathBuf> = programs
                .map(|entries| entries.flatten().map(|e| e.path().join("tests")).collect())
                .unwrap_or_default();
            more.sort();
            roots.extend(more);
        }
        for root in roots {
            self.walk(&root, None, Some(rust), found);
        }
    }

    /// The code files one pattern or path names from `dir`.
    fn named_tests(&mut self, pattern: &str, dir: &Path, found: &mut Vec<PathBuf>) {
        // Windows takes `/` for a separator, except after a `\\?\` prefix.
        #[cfg(windows)]
        let pattern = &pattern.replace('/', "\\");
        let Some(full) = context::named_file(pattern, Some(dir)).or_else(|| {
            let plain = !pattern.contains(['$', '`']) && !pattern.starts_with('~');
            plain.then(|| dir.join(pattern))
        }) else {
            return;
        };
        if !pattern.contains(['*', '?', '[']) {
            match crate::localfs::is_dir(&full) {
                true => self.walk(&full, None, None, found),
                false if language_of(&full).is_some() => found.push(full),
                false => {}
            }
            return;
        }
        // The folder before the first part of the pattern with a glob in it. Only the pattern's
        // parts are globs: a `[` or `?` in `dir`, or in Windows' `\\?\` prefix, names itself.
        let (mut base, tail) = match full.strip_prefix(dir) {
            Ok(tail) => (dir.to_path_buf(), tail.to_path_buf()),
            Err(_) => (PathBuf::new(), full.clone()),
        };
        let mut rest = Vec::new();
        for part in tail.components() {
            let text = part.as_os_str().to_string_lossy();
            let literal = matches!(part, Component::Prefix(_) | Component::RootDir)
                || !text.contains(['*', '?', '[']);
            if rest.is_empty() && literal {
                base.push(part);
            } else {
                rest.push(text.into_owned());
            }
        }
        let Ok(glob) = glob::Pattern::new(&rest.join("/")) else {
            return;
        };
        self.walk(&base, Some(&glob), None, found);
    }

    /// The code files under `root` that `glob` matches (every one without), Rust ones alone or none
    /// of them by `rust`, within the bounds.
    fn walk(
        &mut self,
        root: &Path,
        glob: Option<&glob::Pattern>,
        rust: Option<bool>,
        found: &mut Vec<PathBuf>,
    ) {
        if !crate::localfs::is_dir(root) {
            return;
        }
        let options = glob::MatchOptions {
            case_sensitive: true,
            require_literal_separator: true,
            require_literal_leading_dot: false,
        };
        let entries = walkdir::WalkDir::new(root)
            .max_depth(MAX_DEPTH)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|e| {
                e.depth() == 0
                    || !e.file_type().is_dir()
                    || !SKIPPED_FOLDERS.iter().any(|f| e.file_name() == *f)
            });
        for entry in entries.flatten() {
            self.visited += 1;
            if self.visited > MAX_VISITED || found.len() >= MAX_FILES || !self.in_time() {
                return;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let wanted = match (language_of(path), rust) {
                (None, _) => false,
                (Some(language), Some(rust)) => (language == Language::Rust) == rust,
                (Some(_), None) => true,
            };
            let matched = |g: &glob::Pattern| {
                path.strip_prefix(root)
                    .is_ok_and(|rel| g.matches_path_with(rel, options))
            };
            if wanted && glob.is_none_or(matched) {
                found.push(path.to_path_buf());
            }
        }
    }
}

/// `path`'s bytes when it is a regular file (a final symlink is followed by the canonical path
/// already) of at most [`MAX_FILE_BYTES`]; a FIFO or a device is not opened for reading.
fn read_regular(path: &Path) -> Option<Vec<u8>> {
    let file = crate::policy::tier::open_regular(path).ok()?;
    if file.metadata().ok()?.len() > MAX_FILE_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= MAX_FILE_BYTES).then_some(bytes)
}

// ---- HEAD -------------------------------------------------------------------------------------

/// `HEAD`'s trees of the repositories files are in, each store opened once per call.
pub(super) struct Heads {
    repos: HashMap<PathBuf, Option<Head>>,
    pub(super) deadline: Instant,
}

impl Heads {
    /// Whether `path` (canonical) holds `bytes` exactly as `HEAD` of the repository it is in has it
    /// at that path: a regular file, the same content. Every doubt is `false`: no repository, no
    /// `HEAD`, replaced objects, a store or a tree that can't be read in time.
    pub(super) fn committed(&mut self, path: &Path, bytes: &[u8]) -> bool {
        let Some(root) = path
            .ancestors()
            .skip(1)
            .find(|dir| std::fs::symlink_metadata(dir.join(".git")).is_ok())
        else {
            return false;
        };
        let Ok(rel) = path.strip_prefix(root) else {
            return false;
        };
        let deadline = self.deadline;
        let head = self
            .repos
            .entry(root.to_path_buf())
            .or_insert_with(|| Head::open(root, deadline));
        head.as_mut().is_some_and(|head| head.holds(rel, bytes))
    }
}

/// One repository's `HEAD` tree and the store to read it from.
struct Head {
    store: gitobj::Store,
    budget: gitobj::Budget,
    tree: gitobj::ObjectId,
    trees: HashMap<gitobj::ObjectId, Rc<[gitobj::TreeEntry]>>,
}

impl Head {
    fn open(root: &Path, deadline: Instant) -> Option<Head> {
        let (git, common) = (keyfiles::git_dir(root)?, keyfiles::common_dir(root)?);
        // Replaced objects: git would read others than the store holds under their ids.
        let packed = gitobj::read_regular(&common.join("packed-refs"), 16 * 1024 * 1024);
        if common.join("refs/replace").exists()
            || packed.is_some_and(|b| b.windows(13).any(|w| w == b"refs/replace/"))
        {
            return None;
        }
        let repo = gitobj::Repo {
            git_dir: git,
            common_dir: common,
            notes: Vec::new(),
        };
        let id = repo.head()?;
        let mut budget = gitobj::Budget::new(gitobj::Limits {
            max_bytes: MAX_GIT_BYTES,
            max_objects: MAX_GIT_OBJECTS,
            max_object: MAX_FILE_BYTES as usize,
            deadline: Some(deadline),
        });
        let mut store = gitobj::Store::open(&repo, &mut budget);
        let commit = store.read(&id, &mut budget).ok()?;
        if commit.kind != gitobj::Kind::Commit {
            return None;
        }
        let tree = gitobj::parse_commit(&commit.data).ok()?.tree;
        Some(Head {
            store,
            budget,
            tree,
            trees: HashMap::new(),
        })
    }

    fn entries(&mut self, id: &gitobj::ObjectId) -> Option<Rc<[gitobj::TreeEntry]>> {
        if let Some(entries) = self.trees.get(id) {
            return Some(entries.clone());
        }
        let object = self.store.read(id, &mut self.budget).ok()?;
        if object.kind != gitobj::Kind::Tree {
            return None;
        }
        let entries: Rc<[gitobj::TreeEntry]> = gitobj::parse_tree(&object.data).ok()?.into();
        self.trees.insert(*id, entries.clone());
        Some(entries)
    }

    /// Whether the tree holds `bytes` as a regular file at `rel`.
    fn holds(&mut self, rel: &Path, bytes: &[u8]) -> bool {
        let parts: Option<Vec<&str>> = rel
            .components()
            .map(|c| match c {
                Component::Normal(name) => name.to_str(),
                _ => None,
            })
            .collect();
        let Some((last, folders)) = parts.as_deref().and_then(<[_]>::split_last) else {
            return false;
        };
        let mut tree = self.tree;
        for folder in folders {
            let Some(entries) = self.entries(&tree) else {
                return false;
            };
            match entries.iter().find(|e| e.name == *folder) {
                Some(entry) if entry.is_tree() => tree = entry.id,
                _ => return false,
            }
        }
        let Some(entries) = self.entries(&tree) else {
            return false;
        };
        let Some(entry) = entries.iter().find(|e| e.name == *last && e.is_file()) else {
            return false;
        };
        let id = entry.id;
        self.store
            .read(&id, &mut self.budget)
            .is_ok_and(|blob| blob.kind == gitobj::Kind::Blob && *blob.data == *bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Claude Code's temporary folder, which a sandboxed command's `$TMPDIR` names, holds files
    /// a call reads, as the hook's own does.
    #[test]
    fn claude_codes_temporary_folder_is_one_a_call_reads_in() {
        let base = std::env::temp_dir().join(format!("sas-reader-claude-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let real = crate::localfs::canonicalize(&base).unwrap();
        let reads_in = || Reader::new(Path::new("/")).temp.contains(&real);
        assert!(!reads_in());
        context::shell::with_claude_temp(&base.to_string_lossy(), || assert!(reads_in()));
        std::fs::remove_dir_all(&base).unwrap();
    }
}
