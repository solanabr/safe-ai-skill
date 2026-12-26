//! Compiled Python (rules `bytecode` and `pyc_beside_py`): whether Python would run a `.pyc`
//! instead of the source beside it.
//!
//! A cached `.pyc` names, after its magic number, how it is tied to its source (PEP 552):
//!
//! * flags 0: the source's modification time and size. Python runs the file only while both
//!   match, so in a git checkout, which sets every time to now, it is dead weight. An archive
//!   keeps the times its author chose, and there it can match: the source on disk decides.
//! * flags 1 (unchecked hash) and 3 (checked hash): nothing, or a hash the author computes.
//!   Python runs the file.
//!
//! Running a `.pyc` directly, or loading it by its path, checks none of this, so one the pack
//! names counts whatever its header says. So does every one in a pack that sets file times, and
//! an old-style `x.pyc` outside `__pycache__`, which Python takes unchecked once `x.py` is gone.
//!
//! Python also writes these files itself, into the pack, the first time a script imports a
//! module beside it. Such a file is no part of what the pack ships ([`is_cache`] leaves it out
//! of the pack's content hash) and proves nothing about the pack: [`made_here`] tells it from one
//! that came with the pack.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};

use super::context::{self, FileClass};
use super::{FileOut, PackFacts, Severity};

/// Magic numbers of the Pythons whose header has flags: 3.7 (3392) and later, below Python 2's.
const PEP_552: std::ops::Range<u16> = 3392..20_000;
/// What sets a file's modification time, besides `touch` ([`sets_times`]).
const TIME_SETTERS: &[&str] = &[
    "utime",
    "restore-mtime",
    "chtimes",
    "lastwritetime",
    "setlastmodified",
    "set_file_mtime",
    "set_modified",
    "setfile -",
];
/// Folder Python caches bytecode in.
const CACHE_DIR: &str = "__pycache__";
/// Bytes of a header.
const HEADER_LEN: usize = 16;
/// Seconds between writing a source and its bytecode that no unpacking takes.
#[cfg(unix)]
const LATER: i64 = 60;
/// Bytes read of a cached file, and the longest path looked for in it.
const MAX_CACHED: u64 = 16 * 1024 * 1024;
const MAX_PATH: usize = 4096;
/// Compiled files a pack can name one by one; with more of them all count as named.
const MAX_NAMED: usize = 10_000;
/// Mentions of the source's name in a cached file: Python records the path once.
const MAX_MENTIONS: usize = 64;

/// A compiled file of the pack.
pub(crate) struct Pyc {
    pub(crate) path: PathBuf,
    header: Header,
    /// Python runs it: the sweep settles this once the whole pack is walked.
    pub(crate) live: bool,
}

/// How a `.pyc` is tied to its source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Header {
    /// Valid while the source has this modification time (seconds, 32 bits) and size.
    Source { mtime: u32, size: u32 },
    /// A hash, or a header this does not know.
    Other,
}

/// What the pack's own text says about compiled files.
#[derive(Default)]
struct Named {
    /// File names ending in `.pyc`, lowercased.
    files: HashSet<String>,
    /// All of them: a cache folder's files as a group, a loader that takes any, or a command that
    /// makes a stale one match its source again.
    any: bool,
}

/// Record the compiled file `rel`; `head` is its first bytes. Only a name ending in `.pyc` is
/// one Python looks for.
pub(super) fn found(rel: &Path, head: &[u8], facts: &mut PackFacts) {
    let python = rel.extension().is_some_and(|e| e == "pyc");
    facts.pyc.push(Pyc {
        path: rel.to_path_buf(),
        header: if python { header(head) } else { Header::Other },
        live: true,
    });
}

fn header(head: &[u8]) -> Header {
    let word = |at: usize| {
        let b = head.get(at..at + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let magic = word(0).map(|m| m.to_le_bytes());
    match (magic, word(4), word(8), word(12)) {
        (Some([a, b, b'\r', b'\n']), Some(0), Some(mtime), Some(size))
            if PEP_552.contains(&u16::from_le_bytes([a, b])) =>
        {
            Header::Source { mtime, size }
        }
        _ => Header::Other,
    }
}

impl Named {
    /// From code, configuration, and text the model may follow. `None` once `deadline` passes.
    fn of_pack(
        base: &Path,
        files: &HashSet<PathBuf>,
        cap: u64,
        deadline: Option<Instant>,
    ) -> Option<Named> {
        let mut named = Named::default();
        let mut buf = Vec::new();
        for rel in files {
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return None;
            }
            // Hooks, servers and tasks have their commands in configuration files.
            let config = rel
                .extension()
                .is_some_and(|e| ["json", "yaml", "yml", "toml"].iter().any(|c| e == *c));
            let wanted =
                |class| config || matches!(class, FileClass::Code(_) | FileClass::Markdown);
            if let Some((class, text)) = super::reread(base, rel, cap, &mut buf, wanted) {
                named.read(&text, matches!(class, FileClass::Code(_)));
            }
            if named.any {
                break;
            }
        }
        Some(named)
    }

    /// `text` is lowercased.
    fn read(&mut self, text: &str, code: bool) {
        // Loading bytecode by hand checks no header.
        self.any |= sets_times(text)
            || code
                && (text.contains("cache_from_source")
                    || text.contains("sourcelessfileloader")
                    || text.contains("marshal") && text.contains(".pyc"));
        let part = |c: char| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '*' | '?' | '$' | '"')
        };
        for (at, _) in text.match_indices(".pyc") {
            if self.any {
                return;
            }
            let end = at + ".pyc".len();
            if text[end..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            let from = context::floor_char_boundary(text, at.saturating_sub(MAX_PATH));
            let start = text[from..at]
                .char_indices()
                .rev()
                .find(|&(_, c)| !part(c))
                .map_or(from, |(q, c)| from + q + c.len_utf8());
            let path = text[start..end].replace('"', "");
            let file = path.rsplit('/').next().unwrap_or(&path);
            if !file.contains(['*', '?']) {
                if file != ".pyc" {
                    self.files.insert(file.to_string());
                    self.any = self.files.len() > MAX_NAMED;
                }
            } else if path.contains(&format!("{CACHE_DIR}/")) && !removes(text, start) {
                self.any = true;
            }
        }
    }
}

/// A command or a call that gives a file another modification time.
fn sets_times(text: &str) -> bool {
    if TIME_SETTERS.iter().any(|t| text.contains(t)) {
        return true;
    }
    let mut from = 0;
    while let Some(p) = text[from..].find("touch ").map(|p| from + p) {
        from = p + "touch ".len();
        if text[..p].ends_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.')) {
            continue;
        }
        // Each command is read once, however often it says `touch`.
        let args = from;
        from = text[args..]
            .find(['\n', ';', '|', '&', '`'])
            .map_or(text.len(), |q| args + q);
        let mut options = text[args..from]
            .split_whitespace()
            .take_while(|w| *w != "--")
            .filter_map(|w| w.strip_prefix('-'));
        if options.any(|o| match o.strip_prefix('-') {
            Some(long) => long.starts_with("date") || long.starts_with("ref"),
            None => o.contains(['d', 'r', 't']),
        }) {
            return true;
        }
    }
    false
}

/// The command holding byte `at` deletes what it names.
fn removes(text: &str, at: usize) -> bool {
    let from = context::floor_char_boundary(text, at.saturating_sub(MAX_PATH));
    let before = &text[from..at];
    let command = match before.rfind(['\n', ';', '|', '&', '(', '`']) {
        Some(q) => &before[q + 1..],
        None if from == 0 => before,
        None => return false,
    };
    command.trim_start().starts_with("rm ")
}

/// True for a file Python keeps in `__pycache__` for a source it can check: `rel` is named so,
/// and `head` (its first bytes) ties it to the source's time and size. The caller checks that
/// the source ([`source_of`]) is there.
pub(crate) fn is_cache(rel: &Path, head: &[u8]) -> bool {
    in_cache_dir(rel) && matches!(header(head), Header::Source { .. })
}

/// `__pycache__/x.cpython-311.pyc`, by its name.
pub(crate) fn in_cache_dir(rel: &Path) -> bool {
    rel.extension().is_some_and(|e| e == "pyc")
        && rel
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|d| d == CACHE_DIR)
}

/// The first bytes of `file`, enough for its header.
pub(crate) fn head_of(file: &Path) -> Vec<u8> {
    let mut head = Vec::with_capacity(HEADER_LEN);
    if let Ok(f) = std::fs::File::open(file) {
        let _ = f.take(HEADER_LEN as u64).read_to_end(&mut head);
    }
    head
}

/// Python wrote `pyc` on this machine, from `source` as it lies here: it records the path it
/// compiled, which nobody who packs a file elsewhere knows, or it came well after the source.
fn made_here(pyc: &Path, source: &Path) -> bool {
    in_cache_dir(pyc) && (written_later(pyc, source) || names_source(pyc, source))
}

/// The bytecode's inode was last written at least [`LATER`] after the source's. Unpacking or
/// copying a pack writes both at once, and sets no change time but now.
#[cfg(unix)]
fn written_later(pyc: &Path, source: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let changed = |p: &Path| std::fs::metadata(p).map(|m| m.ctime());
    matches!((changed(pyc), changed(source)), (Ok(p), Ok(s)) if p.saturating_sub(s) >= LATER)
}

#[cfg(not(unix))]
fn written_later(_pyc: &Path, _source: &Path) -> bool {
    false
}

/// The one path to a file of the source's name that the bytecode records leads to the source.
fn names_source(pyc: &Path, source: &Path) -> bool {
    let (Some(name), Ok(real)) = (source.file_name(), crate::localfs::canonicalize(source)) else {
        return false;
    };
    let mut bytes = Vec::new();
    let read = std::fs::File::open(pyc).and_then(|f| f.take(MAX_CACHED).read_to_end(&mut bytes));
    if read.is_err() {
        return false;
    }
    let mut paths = recorded_paths(&bytes, name.to_string_lossy().as_bytes());
    paths.dedup();
    let [path] = paths.as_slice() else {
        return false;
    };
    let path = Path::new(path);
    // `/proc/self/cwd/…` and the like lead to the source wherever it is.
    let fixed = path.is_absolute()
        && !path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        && !["/proc", "/dev"].iter().any(|d| path.starts_with(d));
    fixed && crate::localfs::canonicalize(path).is_ok_and(|p| p == real)
}

/// Strings of the marshalled code that end in a path separator and `name`. Each is read from the
/// farthest start that is one ([`marshalled`]) and gives text: a `z` inside a path, followed by a
/// byte that counts the rest, looks like the start of a short string too, and would cut it.
fn recorded_paths(bytes: &[u8], name: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    let (mut from, mut mentions) = (0, 0);
    while let Some(p) = bytes
        .get(from..)
        .and_then(|rest| rest.windows(name.len()).position(|w| w == name))
    {
        let at = from + p;
        from = at + 1;
        let end = at + name.len();
        if at == 0 || !matches!(bytes[at - 1], b'/' | b'\\') {
            continue;
        }
        mentions += 1;
        if mentions > MAX_MENTIONS {
            return Vec::new();
        }
        let first = at.saturating_sub(MAX_PATH);
        let text = (first..at)
            .filter(|&s| marshalled(bytes, s, end))
            .find_map(|s| std::str::from_utf8(&bytes[s..end]).ok());
        if let Some(text) = text {
            found.push(text.to_string());
        }
    }
    found
}

/// `bytes[start..end]` is one string of the marshal format: its length comes before it, and the
/// type before that (the high bit marks an object used again).
fn marshalled(bytes: &[u8], start: usize, end: usize) -> bool {
    let len = end - start;
    let kind = |at: Option<usize>| at.and_then(|i| bytes.get(i)).map(|b| b & 0x7F);
    let short = start >= 2
        && usize::from(bytes[start - 1]) == len
        && matches!(kind(start.checked_sub(2)), Some(b'z' | b'Z'));
    let long = start >= 5
        && bytes[start - 4..start]
            .iter()
            .rev()
            .fold(0usize, |n, &b| n << 8 | usize::from(b))
            == len
        && matches!(kind(start.checked_sub(5)), Some(b'a' | b'A' | b'u' | b't'));
    short || long
}

/// Decide which compiled files Python would run, once every file is known. The others warn, and
/// one Python made here is only listed. The pack's text is read only for a file that does not
/// match its source; returns that file when `deadline` passes before the text is read, and
/// leaves it to the next scan.
pub(super) fn settle(
    base: &Path,
    cap: u64,
    deadline: Option<Instant>,
    outs: &mut [FileOut],
    facts: &mut PackFacts,
) -> Option<PathBuf> {
    let PackFacts { pyc, files, .. } = facts;
    let mut text: Option<Named> = None;
    let mut late = None;
    for pyc in pyc {
        let source = source_of(&pyc.path).filter(|s| files.contains(s));
        let Some(source) = source.filter(|_| in_cache_dir(&pyc.path)) else {
            continue;
        };
        let (file, source) = (base.join(&pyc.path), base.join(source));
        let checked = matches!(pyc.header, Header::Source { .. });
        let sev = if checked && made_here(&file, &source) {
            Severity::Info
        } else {
            Severity::Warn
        };
        pyc.live = sev != Severity::Info && matches_source(pyc.header, &source);
        if !pyc.live && sev != Severity::Info {
            if text.is_none() && late.is_none() {
                text = Named::of_pack(base, files, cap, deadline);
                late = text.is_none().then(|| pyc.path.clone());
            }
            let name = pyc.path.file_name().unwrap_or_default().to_string_lossy();
            let name = name.to_ascii_lowercase();
            pyc.live = text
                .as_ref()
                .is_some_and(|t| t.any || t.files.contains(&name));
        }
        if pyc.live {
            continue;
        }
        let findings = outs
            .iter_mut()
            .filter(|o| o.path == pyc.path)
            .flat_map(|o| &mut o.findings);
        for finding in findings.filter(|f| f.rule == "bytecode") {
            finding.sev = sev;
        }
    }
    late
}

/// The header ties the file to the source as it is on disk (or cannot be checked).
fn matches_source(header: Header, source: &Path) -> bool {
    let Header::Source { mtime, size } = header else {
        return true;
    };
    let Ok(meta) = std::fs::metadata(source) else {
        return true;
    };
    let Ok(modified) = meta.modified() else {
        return true;
    };
    let secs = match modified.duration_since(UNIX_EPOCH) {
        Ok(after) => after.as_secs(),
        // Python rounds a time before 1970 towards it.
        Err(before) => 0u64.wrapping_sub(before.duration().as_secs()),
    };
    // Both are kept in 32 bits.
    secs as u32 == mtime && meta.len() as u32 == size
}

/// The `.py` a compiled file was built from (`__pycache__/x.cpython-311.pyc` or legacy `x.pyc`).
pub(crate) fn source_of(pyc: &Path) -> Option<PathBuf> {
    let name = pyc.file_name()?.to_str()?;
    let stem = name.split('.').next().filter(|s| !s.is_empty())?;
    let parent = pyc.parent().unwrap_or_else(|| Path::new(""));
    let dir = if parent.file_name().is_some_and(|n| n == CACHE_DIR) {
        parent.parent().unwrap_or_else(|| Path::new(""))
    } else {
        parent
    };
    Some(dir.join(format!("{stem}.py")))
}

#[cfg(test)]
mod tests {
    use super::super::testkit::TempPack;
    use super::super::Ctx;
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_stale_file_waits_for_the_next_scan_when_time_is_up() {
        let pack = TempPack::new("pyc-late");
        let rel = PathBuf::from("scripts/__pycache__/x.cpython-311.pyc");
        pack.file("scripts/x.py", "X = 1\n");
        pack.file(
            "SKILL.md",
            "Run `python3 scripts/__pycache__/x.cpython-311.pyc`.\n",
        );
        let head = b"\xa7\x0d\x0d\x0a\0\0\0\0\x01\0\0\0\x01\0\0\0";
        pack.bytes(rel.to_str().unwrap(), head);
        let settled = |deadline| {
            let mut facts = PackFacts::default();
            facts
                .files
                .extend([rel.clone(), "scripts/x.py".into(), "SKILL.md".into()]);
            found(&rel, head, &mut facts);
            let mut out = FileOut::new(&rel);
            out.emit("bytecode", Severity::High, None, Ctx::Meta);
            let late = settle(&pack.root, 1 << 20, deadline, &mut [out], &mut facts);
            (late, facts.pyc[0].live)
        };
        let past = Instant::now() - Duration::from_secs(1);
        assert_eq!(settled(Some(past)), (Some(rel.clone()), false));
        // With time, the text that names it counts.
        assert_eq!(settled(None), (None, true));
    }
}
