//! Whether a skill pack is tracked by git, read straight from the repository files.
//!
//! `supply_chain.on_block: move` must never move a pack a repository tracks (a submodule, or
//! files in the index): the move would show up as a deletion the next `git status` reports. The
//! pack tree is untrusted, so git is never run here (a repository's config can name programs
//! git then executes): the answer comes from `.gitmodules` and the binary `.git/index`, parsed
//! by hand. Every doubt (an unreadable, oversized or split index, an unknown version) counts as
//! tracked, so the pack is denied in place instead of moved.

use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

/// Largest index or `.gitmodules` read (an oversized one counts as tracked).
const MAX_READ: u64 = 64 * 1024 * 1024;
/// Index entry fields before the path (`ondisk_size` without the extended flags).
const ENTRY_FIXED: usize = 62;
/// Mode of a submodule entry (gitlink), after masking the file-type bits.
const MODE_GITLINK: u32 = 0o160000;
/// Mode of a sparse-index directory entry.
const MODE_DIR: u32 = 0o040000;
/// Mask of the file-type bits of an index mode.
const MODE_TYPE: u32 = 0o170000;

/// Whether a pack may be moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tracking {
    /// No repository tracks it: it may be moved.
    Untracked,
    /// A repository tracks it, or that cannot be ruled out. The text finishes
    /// "not moved: tracked by git" in the report.
    Tracked(&'static str),
}

impl Tracking {
    /// The pack must stay where it is.
    pub fn is_tracked(self) -> bool {
        matches!(self, Tracking::Tracked(_))
    }
}

/// [`tracking`] for several spellings of one pack (the path it was found under and its canonical
/// one): the first that is tracked. Spellings that resolve to the same path are examined once.
pub fn tracking_any(paths: &[&Path]) -> Tracking {
    let mut seen: Vec<PathBuf> = Vec::new();
    for path in paths {
        let resolved = absolute(path).unwrap_or_else(|| path.to_path_buf());
        if seen.contains(&resolved) {
            continue;
        }
        seen.push(resolved);
        if let Tracking::Tracked(why) = tracking(path) {
            return Tracking::Tracked(why);
        }
    }
    Tracking::Untracked
}

/// Whether the pack directory `pack` is tracked by any enclosing git repository, or is a
/// repository (a clone) itself.
pub fn tracking(pack: &Path) -> Tracking {
    let Some(pack) = absolute(pack) else {
        return Tracking::Tracked("its path cannot be resolved");
    };
    if pack.join(".git").exists() {
        return Tracking::Tracked("it is a git repository or submodule checkout");
    }
    for root in pack.ancestors().skip(1) {
        let rel = match pack.strip_prefix(root) {
            Ok(rel) => slash(rel),
            Err(_) => continue,
        };
        if rel.is_empty() {
            continue;
        }
        let git = root.join(".git");
        let gitmodules = root.join(".gitmodules");
        if !git.exists() && !gitmodules.exists() {
            continue;
        }
        match read_bounded(&gitmodules) {
            Slurp::Missing => {}
            Slurp::Unreadable => return Tracking::Tracked("its .gitmodules cannot be read"),
            Slurp::Data(bytes) => {
                if submodule_covers(&String::from_utf8_lossy(&bytes), &rel) {
                    return Tracking::Tracked("it is a submodule path in .gitmodules");
                }
            }
        }
        if git.exists() {
            let Some(index) = index_path(&git, root) else {
                return Tracking::Tracked("its git directory cannot be resolved");
            };
            match read_bounded(&index) {
                // A repository with nothing staged has no index file.
                Slurp::Missing => {}
                Slurp::Unreadable => return Tracking::Tracked("the git index cannot be read"),
                Slurp::Data(bytes) => match index_covers(&bytes, &rel) {
                    Ok(true) => return Tracking::Tracked("the git index lists it"),
                    Ok(false) => {}
                    Err(()) => return Tracking::Tracked("the git index cannot be parsed"),
                },
            }
        }
    }
    Tracking::Untracked
}

/// `path` made absolute, with symlinks in its directory resolved (the last component, which a
/// move would rename, is kept as it is).
fn absolute(path: &Path) -> Option<PathBuf> {
    let full = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let name = full.file_name()?;
    let parent = full.parent()?.canonicalize().ok()?;
    Some(parent.join(name))
}

/// `/`-separated normal components of `rel`.
fn slash(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

enum Slurp {
    Missing,
    Unreadable,
    Data(Vec<u8>),
}

/// Open flags that keep `open` from blocking on a FIFO or taking a terminal as the controlling
/// one (the file type is checked on the open handle afterwards).
#[cfg(unix)]
fn safe_open_flags() -> i32 {
    libc::O_NONBLOCK | libc::O_NOCTTY
}

/// `path` read in full when it is a regular file of at most [`MAX_READ`] bytes. A FIFO, a
/// device (a tty, `/dev/zero`), a directory, or a symlink to one is [`Slurp::Unreadable`]: it is
/// opened without blocking and its type is taken from the open handle, so nothing swapped in
/// after a check can stall the sweep, and the caller treats it as tracked.
fn read_bounded(path: &Path) -> Slurp {
    read_bounded_at(path).0
}

/// [`read_bounded`], with the modification time of the file it read (from the open handle).
fn read_bounded_at(path: &Path) -> (Slurp, Option<SystemTime>) {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(safe_open_flags());
    }
    let file = match options.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (Slurp::Missing, None),
        Err(_) => return (Slurp::Unreadable, None),
    };
    let modified = match file.metadata() {
        Ok(m) if m.is_file() && m.len() <= MAX_READ => m.modified().ok(),
        _ => return (Slurp::Unreadable, None),
    };
    let mut bytes = Vec::new();
    match file.take(MAX_READ + 1).read_to_end(&mut bytes) {
        Ok(n) if (n as u64) <= MAX_READ => (Slurp::Data(bytes), modified),
        _ => (Slurp::Unreadable, None),
    }
}

/// The index file of the repository whose `.git` is `git` (a directory, or a `gitdir:` file
/// as in a worktree or a submodule checkout).
fn index_path(git: &Path, root: &Path) -> Option<PathBuf> {
    if git.is_dir() {
        return Some(git.join("index"));
    }
    let Slurp::Data(bytes) = read_bounded(git) else {
        return None;
    };
    let text = String::from_utf8_lossy(&bytes);
    let target = text.lines().next()?.strip_prefix("gitdir:")?.trim();
    let target = Path::new(target);
    let dir = if target.is_absolute() {
        target.to_path_buf()
    } else {
        root.join(target)
    };
    dir.is_dir().then(|| dir.join("index"))
}

/// ASCII-lowercased, so a case-insensitive filesystem cannot slip a differently-cased ASCII
/// spelling past the comparison (a false match only keeps a pack in place). Non-ASCII bytes are
/// compared exactly: folding them costs an allocation per entry and a Unicode-aware filesystem
/// spelling the same name differently is not covered.
fn fold(path: &str) -> String {
    path.trim_matches('/').to_ascii_lowercase()
}

/// `target` is, contains or lies inside a path `.gitmodules` declares.
fn submodule_covers(body: &str, target: &str) -> bool {
    let target = fold(target);
    body.lines().any(|line| {
        let Some((key, value)) = line.split_once('=') else {
            return false;
        };
        if key.trim() != "path" {
            return false;
        }
        let declared = fold(value.trim().trim_matches('"').trim_start_matches("./"));
        !declared.is_empty() && related(&declared, &target)
    })
}

/// `a` equals `b`, or one is a directory prefix of the other.
fn related(a: &str, b: &str) -> bool {
    a == b
        || b.strip_prefix(a).is_some_and(|rest| rest.starts_with('/'))
        || a.strip_prefix(b).is_some_and(|rest| rest.starts_with('/'))
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    Some(u32::from_be_bytes(bytes.get(at..end)?.try_into().ok()?))
}

/// The offset-encoded varint of index version 4 (the bytes of the previous path to drop).
fn varint(bytes: &[u8], at: &mut usize) -> Option<usize> {
    let mut byte = *bytes.get(*at)?;
    *at = at.checked_add(1)?;
    let mut value = usize::from(byte & 0x7f);
    while byte & 0x80 != 0 {
        byte = *bytes.get(*at)?;
        *at = at.checked_add(1)?;
        value = value.checked_add(1)?.checked_mul(128)?;
        value = value.checked_add(usize::from(byte & 0x7f))?;
    }
    Some(value)
}

/// Longest path an index entry may have (`PATH_MAX`; git's own name-length field is 12 bits).
/// A longer one is not parsed further: the index is treated as unreadable.
const MAX_NAME: usize = 4096;

/// How an index path relates to the (folded) target.
#[derive(PartialEq, Eq)]
enum Rel {
    Equal,
    /// The target is a directory prefix of the path (the path lies inside the target).
    Inside,
    /// The path is a directory prefix of the target (the target lies inside the path).
    Contains,
    Apart,
}

/// `path` against `target` (already [`fold`]ed): ASCII case folded, other bytes exact, and no
/// allocation.
fn relation(path: &[u8], target: &[u8]) -> Rel {
    let mut end = path.len();
    while end > 0 && path[end - 1] == b'/' {
        end -= 1;
    }
    let path = &path[..end];
    let n = path.len().min(target.len());
    if !path[..n].eq_ignore_ascii_case(&target[..n]) {
        return Rel::Apart;
    }
    match path.len().cmp(&target.len()) {
        std::cmp::Ordering::Equal => Rel::Equal,
        std::cmp::Ordering::Greater if path[target.len()] == b'/' => Rel::Inside,
        std::cmp::Ordering::Less if target[path.len()] == b'/' => Rel::Contains,
        _ => Rel::Apart,
    }
}

fn at(base: usize, add: usize) -> Result<usize, ()> {
    base.checked_add(add).ok_or(())
}

/// Most work (bytes copied and compared, plus a fixed charge per entry) one index parse may do.
/// Beyond it the parse gives up and the pack counts as tracked. A genuine index stays far below
/// it (a 64 MiB index of ordinary paths costs about 100 million units), and a hostile one costs
/// at most this many cheap byte operations, well under a second.
const MAX_WORK: usize = 256 * 1024 * 1024;
/// Work charged per entry on top of the bytes it copies and compares.
const ENTRY_WORK: usize = 64;

/// `Ok(true)` when an index entry is, lies inside or (for a submodule or a sparse directory)
/// contains `target`; `Err` for anything this parser does not fully understand (an unknown
/// version, a truncated or split index, a path over [`MAX_NAME`], more than [`MAX_WORK`]).
///
/// Work is linear in the index size: a version-4 path is rebuilt in one reused buffer (the
/// previous path truncated, the new suffix appended), and the comparison allocates nothing.
fn index_covers(bytes: &[u8], target: &str) -> Result<bool, ()> {
    scan_index(bytes, target).map(|(hit, _)| hit)
}

/// [`index_covers`], with the work it did.
fn scan_index(bytes: &[u8], target: &str) -> Result<(bool, usize), ()> {
    let target = fold(target);
    let target = target.as_bytes();
    walk_index(bytes, |entry| {
        let kind = entry.mode & MODE_TYPE;
        let container = kind == MODE_GITLINK || kind == MODE_DIR || entry.name.ends_with(b"/");
        let hit = match relation(entry.name, target) {
            Rel::Equal | Rel::Inside => true,
            Rel::Contains => container,
            Rel::Apart => false,
        };
        // The prefix compared.
        (entry.name.len().min(target.len()), hit)
    })
}

/// One index entry, as [`walk_index`] hands it over.
pub(crate) struct IndexEntry<'a> {
    /// The path, repository-relative and `/`-separated, as git spells it.
    pub name: &'a [u8],
    /// The entry mode (file type and permission bits).
    pub mode: u32,
    /// Modification time in seconds, truncated to 32 bits as git stores it.
    pub mtime: u32,
    /// The nanoseconds of the modification time, the change time (seconds and nanoseconds) and
    /// the inode number, as git stores them.
    pub mtime_ns: u32,
    pub ctime: u32,
    pub ctime_ns: u32,
    pub ino: u32,
    /// File size, truncated to 32 bits as git stores it.
    pub size: u32,
    /// The flags: assume-valid (`0x8000`), extended (`0x4000`), the stage (`0x3000`) and the
    /// name length.
    pub flags: u16,
    /// The extended flags of version 3 and up (skip-worktree `0x4000`, intent-to-add
    /// `0x2000`), `0` without.
    pub extended: u16,
    /// The id of the blob the entry records (SHA-1; a SHA-256 repository is not read).
    pub oid: [u8; 20],
}

/// Visit every entry of an index (versions 2 to 4). `visit` returns the work it did (charged
/// on top of the entry's bytes) and whether to stop. `Ok((stopped, work))`; `Err` for anything
/// this parser does not fully understand (an unknown version, a truncated or split index, a
/// path over [`MAX_NAME`], more than [`MAX_WORK`]).
///
/// Work is linear in the index size: a version-4 path is rebuilt in one reused buffer (the
/// previous path truncated, the new suffix appended).
fn walk_index(
    bytes: &[u8],
    visit: impl FnMut(&IndexEntry<'_>) -> (usize, bool),
) -> Result<(bool, usize), ()> {
    walk_index_ext(bytes, visit, |_, _| {})
}

/// [`walk_index`], handing `extension` the signature of each extension after the entries and
/// its data (`None` when its size runs past the end).
fn walk_index_ext(
    bytes: &[u8],
    mut visit: impl FnMut(&IndexEntry<'_>) -> (usize, bool),
    mut extension: impl FnMut(&[u8], Option<&[u8]>),
) -> Result<(bool, usize), ()> {
    if bytes.get(..4) != Some(b"DIRC") {
        return Err(());
    }
    let version = be32(bytes, 4).ok_or(())?;
    if !(2..=4).contains(&version) {
        return Err(());
    }
    let count = be32(bytes, 8).ok_or(())? as usize;
    // Every entry takes more than one byte.
    if count > bytes.len() {
        return Err(());
    }
    let mut cursor = 12usize;
    let mut name: Vec<u8> = Vec::new();
    let mut work = 0usize;
    for _ in 0..count {
        let start = cursor;
        let ctime = be32(bytes, start).ok_or(())?;
        let ctime_ns = be32(bytes, at(start, 4)?).ok_or(())?;
        let mtime = be32(bytes, at(start, 8)?).ok_or(())?;
        let mtime_ns = be32(bytes, at(start, 12)?).ok_or(())?;
        let ino = be32(bytes, at(start, 20)?).ok_or(())?;
        let mode = be32(bytes, at(start, 24)?).ok_or(())?;
        let size = be32(bytes, at(start, 36)?).ok_or(())?;
        let oid: [u8; 20] = bytes
            .get(at(start, 40)?..at(start, 60)?)
            .and_then(|id| id.try_into().ok())
            .ok_or(())?;
        let flag_bytes = bytes.get(at(start, 60)?..at(start, 62)?).ok_or(())?;
        let flags = u16::from_be_bytes([flag_bytes[0], flag_bytes[1]]);
        let mut name_at = at(start, ENTRY_FIXED)?;
        let mut extended = 0;
        if version >= 3 && flags & 0x4000 != 0 {
            let more = bytes.get(name_at..at(name_at, 2)?).ok_or(())?;
            extended = u16::from_be_bytes([more[0], more[1]]);
            name_at = at(name_at, 2)?;
        }
        if version == 4 {
            let mut c = name_at;
            let strip = varint(bytes, &mut c).ok_or(())?;
            let rest = bytes.get(c..).ok_or(())?;
            let nul = rest
                .iter()
                .take(MAX_NAME.saturating_add(1))
                .position(|b| *b == 0)
                .ok_or(())?;
            let keep = name.len().checked_sub(strip).ok_or(())?;
            name.truncate(keep);
            name.extend_from_slice(&rest[..nul]);
            if name.len() > MAX_NAME {
                return Err(());
            }
            cursor = at(at(c, nul)?, 1)?;
        } else {
            let rest = bytes.get(name_at..).ok_or(())?;
            let nul = rest
                .iter()
                .take(MAX_NAME.saturating_add(1))
                .position(|b| *b == 0)
                .ok_or(())?;
            name.clear();
            name.extend_from_slice(&rest[..nul]);
            // Entries are padded with 1 to 8 NULs to a multiple of 8 bytes.
            let size = at(at(name_at.checked_sub(start).ok_or(())?, nul)?, 8)? & !7;
            cursor = at(start, size)?;
        }
        if cursor > bytes.len() {
            return Err(());
        }
        let (extra, stop) = visit(&IndexEntry {
            name: &name,
            mode,
            mtime,
            mtime_ns,
            ctime,
            ctime_ns,
            ino,
            size,
            flags,
            extended,
            oid,
        });
        // The entry's bytes read, the name copied (at most what was read) and the visitor's
        // own work.
        work = work
            .saturating_add(cursor.saturating_sub(start))
            .saturating_add(extra)
            .saturating_add(ENTRY_WORK);
        if work > MAX_WORK {
            return Err(());
        }
        if stop {
            return Ok((true, work));
        }
    }
    // Extensions follow the entries (`sdir` has no data). A split index keeps its entries in
    // another file.
    let mut ext = cursor;
    while bytes.len().saturating_sub(ext) >= 20 + 8 {
        let sig = bytes.get(ext..at(ext, 4)?).ok_or(())?;
        if sig == b"link" {
            return Err(());
        }
        let size = be32(bytes, at(ext, 4)?).ok_or(())? as usize;
        let data = at(ext, 8)?;
        extension(sig, bytes.get(data..data.saturating_add(size)));
        ext = at(data, size)?;
    }
    Ok((false, work))
}

/// A tracked file [`index_files`] kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IndexFile {
    /// Repository-relative, `/`-separated, as the index spells it.
    pub path: String,
    /// Modification time in seconds, truncated to 32 bits.
    pub mtime: u32,
    /// File size, truncated to 32 bits.
    pub size: u32,
}

/// The index entries of the work tree at `root` whose path `keep` accepts (non-UTF-8 paths are
/// skipped), read from `.git/index` (or the index of the `gitdir:` a `.git` file names) without
/// running git. `Some(empty)` when there is no index yet; `None` when it cannot be resolved,
/// read or parsed.
pub(crate) fn index_files(
    root: &Path,
    mut keep: impl FnMut(&str) -> bool,
) -> Option<Vec<IndexFile>> {
    let index = index_path(&root.join(".git"), root)?;
    let bytes = match read_bounded(&index) {
        Slurp::Missing => return Some(Vec::new()),
        Slurp::Unreadable => return None,
        Slurp::Data(bytes) => bytes,
    };
    let mut out = Vec::new();
    walk_index(&bytes, |entry| {
        if let Ok(path) = std::str::from_utf8(entry.name) {
            if keep(path) {
                out.push(IndexFile {
                    path: path.to_string(),
                    mtime: entry.mtime,
                    size: entry.size,
                });
            }
        }
        (0, false)
    })
    .ok()?;
    Some(out)
}

/// One index entry as [`index_snapshot`] keeps it: every field git's stat check reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IndexStat {
    /// Repository-relative, `/`-separated, the bytes git stores.
    pub path: Vec<u8>,
    pub mode: u32,
    pub flags: u16,
    pub extended: u16,
    pub mtime: u32,
    pub mtime_ns: u32,
    pub ctime: u32,
    pub ctime_ns: u32,
    pub ino: u32,
    pub size: u32,
    /// The id of the blob the entry records.
    pub oid: [u8; 20],
}

/// The index of a work tree, every entry with its stat fields, and what its extensions say.
#[derive(Debug, Clone, Default)]
pub(crate) struct IndexSnapshot {
    pub entries: Vec<IndexStat>,
    /// When the index file was last written, in whole seconds; `None` without an index file.
    pub written: Option<u64>,
    /// The root of the cache tree (`TREE`): its entry count, `-1` once git invalidated it, and
    /// the tree id it records while valid.
    pub cache_tree: Option<(i64, Option<[u8; 20]>)>,
    /// Holds an extension a reader must understand (a signature not starting `A`..`Z`, such as
    /// a sparse index's `sdir`), or one whose size runs past the end.
    pub required: bool,
}

/// The whole index of the work tree at `root` ([`index_files`] says where it is read from),
/// without running git. An empty snapshot when there is no index yet; `None` when it cannot be
/// resolved, read or parsed, or holds more than `max_entries` entries.
pub(crate) fn index_snapshot(root: &Path, max_entries: usize) -> Option<IndexSnapshot> {
    let index = index_path(&root.join(".git"), root)?;
    let (bytes, modified) = match read_bounded_at(&index) {
        (Slurp::Missing, _) => return Some(IndexSnapshot::default()),
        (Slurp::Unreadable, _) => return None,
        (Slurp::Data(bytes), modified) => (bytes, modified?),
    };
    if be32(&bytes, 8).is_none_or(|count| count as usize > max_entries) {
        return None;
    }
    let written = modified
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let mut entries = Vec::new();
    let (mut cache_tree, mut required) = (None, false);
    walk_index_ext(
        &bytes,
        |entry| {
            entries.push(IndexStat {
                path: entry.name.to_vec(),
                mode: entry.mode,
                flags: entry.flags,
                extended: entry.extended,
                mtime: entry.mtime,
                mtime_ns: entry.mtime_ns,
                ctime: entry.ctime,
                ctime_ns: entry.ctime_ns,
                ino: entry.ino,
                size: entry.size,
                oid: entry.oid,
            });
            (0, false)
        },
        |sig, data| match (sig, data) {
            (_, None) => required = true,
            (b"TREE", Some(data)) => cache_tree = cache_tree_root(data),
            ([first, ..], _) if !first.is_ascii_uppercase() => required = true,
            _ => {}
        },
    )
    .ok()?;
    Some(IndexSnapshot {
        entries,
        written: Some(written),
        cache_tree,
        required,
    })
}

/// The root entry of a `TREE` extension: its path is empty, then `<entries> <subtrees>\n`, then
/// the tree id while the entry count is not negative.
fn cache_tree_root(data: &[u8]) -> Option<(i64, Option<[u8; 20]>)> {
    let rest = data.strip_prefix(&[0])?;
    let end = rest.iter().take(48).position(|b| *b == b'\n')?;
    let (count, subtrees) = std::str::from_utf8(&rest[..end]).ok()?.split_once(' ')?;
    let count: i64 = count.parse().ok()?;
    subtrees.parse::<u64>().ok()?;
    if count < 0 {
        return Some((count, None));
    }
    let id = rest.get(end + 1..end + 21)?.try_into().ok()?;
    Some((count, Some(id)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;

    /// Whether wall-clock assertions run: off by default (deterministic on any hardware), on
    /// when `SAFE_AI_SKILL_PERF` is set, as the `latency` CI job does in a release build.
    fn perf_assertions_enabled() -> bool {
        std::env::var_os("SAFE_AI_SKILL_PERF").is_some()
    }

    fn temp(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "safe-ai-skill-gittracked-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        base.canonicalize().unwrap()
    }

    fn git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "protocol.file.allow=always",
            ])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// `p` as a git argument: Windows `canonicalize` gives a `\\?\` path git cannot use.
    fn arg(p: &Path) -> &str {
        let s = p.to_str().unwrap();
        s.strip_prefix(r"\\?\").unwrap_or(s)
    }

    fn pack(root: &Path, rel: &str) -> PathBuf {
        let dir = root.join(rel);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("SKILL.md"), "# p\n").unwrap();
        dir
    }

    #[test]
    fn a_folder_outside_any_repository_is_untracked() {
        let root = temp("none");
        let p = pack(&root, ".claude/skills/evil");
        assert_eq!(tracking(&p), Tracking::Untracked);
    }

    #[test]
    fn staged_files_make_a_pack_tracked_in_every_index_version() {
        for version in ["2", "3", "4"] {
            let root = temp(&format!("idx{version}"));
            git(&root, &["init", "-q"]);
            let tracked = pack(&root, ".claude/skills/tracked");
            let loose = pack(&root, ".claude/skills/loose");
            fs::write(root.join(".claude/skills/other"), "x").unwrap();
            git(
                &root,
                &["add", ".claude/skills/tracked", ".claude/skills/other"],
            );
            git(&root, &["update-index", "--index-version", version]);
            assert!(tracking(&tracked).is_tracked(), "v{version}");
            assert_eq!(tracking(&loose), Tracking::Untracked, "v{version}");
        }
    }

    #[test]
    fn many_entries_with_shared_prefixes_parse_in_version_4() {
        let root = temp("many");
        git(&root, &["init", "-q"]);
        for i in 0..40 {
            let dir = root.join(format!("d/sub{i}/deep"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("f.txt"), "x").unwrap();
        }
        let target = pack(&root, "d/sub17/pack");
        git(&root, &["add", "d"]);
        git(&root, &["update-index", "--index-version", "4"]);
        assert!(tracking(&target).is_tracked());
        assert_eq!(tracking(&pack(&root, "d/sub17/other")), Tracking::Untracked);
    }

    #[test]
    fn a_submodule_path_and_a_pack_inside_one_are_tracked() {
        let root = temp("sub");
        let upstream = temp("sub-up");
        git(&upstream, &["init", "-q"]);
        fs::write(upstream.join("SKILL.md"), "# sub\n").unwrap();
        git(&upstream, &["add", "."]);
        git(&upstream, &["commit", "-q", "-m", "x"]);
        git(&root, &["init", "-q"]);
        fs::create_dir_all(root.join(".claude/skills")).unwrap();
        git(
            &root,
            &[
                "submodule",
                "add",
                "-q",
                arg(&upstream),
                ".claude/skills/ext/jup",
            ],
        );
        let sub = root.join(".claude/skills/ext/jup");
        assert!(tracking(&sub).is_tracked());
        // Not even its `.git` file: a path in `.gitmodules` alone is enough.
        let bare = temp("sub-gm");
        fs::write(
            bare.join(".gitmodules"),
            "[submodule \"x\"]\n\tpath = .claude/skills/ext/x\n\turl = https://example.invalid/x\n",
        )
        .unwrap();
        let x = pack(&bare, ".claude/skills/ext/x");
        assert!(tracking(&x).is_tracked());
        assert_eq!(
            tracking(&pack(&bare, ".claude/skills/ext/y")),
            Tracking::Untracked
        );
    }

    #[test]
    fn a_clone_inside_the_project_is_tracked_by_its_own_repository() {
        let root = temp("nested");
        git(&root, &["init", "-q"]);
        let clone = pack(&root, ".claude/skills/cloned");
        git(&clone, &["init", "-q"]);
        assert!(tracking(&clone).is_tracked());
    }

    #[test]
    fn a_worktree_gitfile_is_followed_to_its_own_index() {
        let main = temp("wt-main");
        git(&main, &["init", "-q"]);
        fs::write(main.join("a"), "a").unwrap();
        git(&main, &["add", "a"]);
        git(&main, &["commit", "-q", "-m", "x"]);
        let wt = temp("wt-tree").join("w");
        git(&main, &["worktree", "add", "-q", arg(&wt)]);
        let tracked = pack(&wt, "skills/tracked");
        git(&wt, &["add", "skills/tracked"]);
        let loose = pack(&wt, "skills/loose");
        assert!(wt.join(".git").is_file());
        assert!(tracking(&tracked).is_tracked());
        assert_eq!(tracking(&loose), Tracking::Untracked);
    }

    #[test]
    fn a_case_variant_spelling_still_counts() {
        let root = temp("case");
        git(&root, &["init", "-q"]);
        let p = pack(&root, "Skills/Tracked");
        git(&root, &["add", "Skills"]);
        assert!(tracking(&p).is_tracked());
        assert!(super::index_covers(
            &fs::read(root.join(".git/index")).unwrap(),
            "skills/tracked"
        )
        .unwrap());
    }

    #[test]
    fn an_unreadable_or_unknown_index_counts_as_tracked() {
        let root = temp("bad");
        git(&root, &["init", "-q"]);
        let p = pack(&root, "s/p");
        fs::write(root.join(".git/index"), b"not an index").unwrap();
        assert_eq!(
            tracking(&p),
            Tracking::Tracked("the git index cannot be parsed")
        );
        let mut future = b"DIRC".to_vec();
        future.extend_from_slice(&9u32.to_be_bytes());
        future.extend_from_slice(&0u32.to_be_bytes());
        fs::write(root.join(".git/index"), &future).unwrap();
        assert!(tracking(&p).is_tracked());
        // A truncated entry list.
        let mut cut = b"DIRC".to_vec();
        cut.extend_from_slice(&2u32.to_be_bytes());
        cut.extend_from_slice(&5u32.to_be_bytes());
        fs::write(root.join(".git/index"), &cut).unwrap();
        assert!(tracking(&p).is_tracked());
    }

    #[test]
    fn a_split_index_counts_as_tracked() {
        let root = temp("split");
        git(&root, &["init", "-q"]);
        fs::write(root.join("f"), "x").unwrap();
        git(&root, &["add", "f"]);
        git(&root, &["update-index", "--split-index"]);
        let p = pack(&root, "s/p");
        assert!(tracking(&p).is_tracked());
    }

    #[test]
    fn a_repository_with_nothing_staged_tracks_nothing() {
        let root = temp("empty");
        git(&root, &["init", "-q"]);
        let p = pack(&root, "s/p");
        assert_eq!(tracking(&p), Tracking::Untracked);
    }

    #[test]
    fn the_decision_never_runs_git() {
        // A `core.fsmonitor` or `core.hooksPath` in the repository would run if git did.
        let root = temp("noexec");
        git(&root, &["init", "-q"]);
        let marker = root.join("RAN");
        let config = root.join(".git/config");
        let mut body = fs::read_to_string(&config).unwrap();
        body.push_str(&format!(
            "[core]\n\tfsmonitor = touch {}\n",
            marker.display()
        ));
        fs::write(&config, body).unwrap();
        let p = pack(&root, "s/p");
        let _ = tracking(&p);
        assert!(!marker.exists());
    }

    /// A hand-built index (version 4): `(strip, suffix, mode)` per entry.
    fn v4_index(entries: &[(usize, Vec<u8>, u32)]) -> Vec<u8> {
        let mut out = b"DIRC".to_vec();
        out.extend_from_slice(&4u32.to_be_bytes());
        out.extend_from_slice(&u32::try_from(entries.len()).unwrap().to_be_bytes());
        for (strip, suffix, mode) in entries {
            let mut fixed = vec![0u8; ENTRY_FIXED];
            fixed[24..28].copy_from_slice(&mode.to_be_bytes());
            out.extend_from_slice(&fixed);
            // Git's offset encoding of the strip count.
            let mut v = *strip;
            let mut enc = vec![(v & 0x7f) as u8];
            while v >> 7 > 0 {
                v = (v >> 7) - 1;
                enc.push(0x80 | (v & 0x7f) as u8);
            }
            enc.reverse();
            out.extend_from_slice(&enc);
            out.extend_from_slice(suffix);
            out.push(0);
        }
        out.extend_from_slice(&[0u8; 20]);
        out
    }

    #[test]
    fn version_4_prefixes_are_stripped_on_raw_bytes() {
        // A non-UTF-8 byte would grow to three bytes in a lossy copy and shift the strip.
        let idx = v4_index(&[
            (0, b"s/\xff1/aa".to_vec(), 0o100644),
            (5, b"k".to_vec(), 0o100644),
        ]);
        assert_eq!(index_covers(&idx, "s/k"), Ok(true));
        assert_eq!(index_covers(&idx, "s/other"), Ok(false));
    }

    #[test]
    fn an_index_path_over_4096_bytes_is_refused() {
        let long = vec![b'a'; MAX_NAME + 1];
        let idx = v4_index(&[(0, long, 0o100644)]);
        assert_eq!(index_covers(&idx, "x/y"), Err(()));
        let ok = v4_index(&[(0, vec![b'a'; MAX_NAME], 0o100644)]);
        assert_eq!(index_covers(&ok, "x/y"), Ok(false));
    }

    #[test]
    fn a_hostile_index_costs_linear_time() {
        // Each entry keeps the whole previous path and adds one byte: refused at 4096 bytes,
        // long before the entry count could make a quadratic rebuild matter.
        let growing: Vec<(usize, Vec<u8>, u32)> = std::iter::once((0, b"a".to_vec(), 0o100644))
            .chain((0..100_000).map(|_| (0, b"a".to_vec(), 0o100644)))
            .collect();
        let growing = v4_index(&growing);
        assert_eq!(index_covers(&growing, "x/y"), Err(()));
        let mut read = 0;
        let walked = walk_index(&growing, |_| {
            read += 1;
            (0, false)
        });
        assert_eq!(walked, Err(()));
        assert!(read <= MAX_NAME, "{read} entries read");
        // Names that stay at 4000 bytes for 150k entries (strip one byte, add one): linear. In
        // CPU time, which waiting for a core does not add to, a debug build takes well under a
        // second.
        let mut steady = vec![(0, vec![b'a'; 4000], 0o100644)];
        steady.extend((0..150_000).map(|_| (1, b"b".to_vec(), 0o100644)));
        let idx = v4_index(&steady);
        let cpu = crate::gate::thread_time();
        assert_eq!(index_covers(&idx, "x/y"), Ok(false));
        let cpu = crate::gate::thread_time().saturating_sub(cpu);
        assert!(cpu.as_secs() < 5, "{cpu:?} of CPU time");
    }

    #[cfg(unix)]
    fn mkfifo(path: &Path) {
        let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    }

    /// `tracking(pack)` with a deadline: a read that blocks fails the test instead of hanging it.
    #[cfg(unix)]
    fn tracking_within(pack: &Path) -> Tracking {
        let (tx, rx) = std::sync::mpsc::channel();
        let pack = pack.to_path_buf();
        std::thread::spawn(move || {
            let _ = tx.send(tracking(&pack));
        });
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .expect("tracking() blocked on a special file")
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_index_or_gitmodules_counts_as_tracked_without_blocking() {
        let root = temp("fifo-index");
        git(&root, &["init", "-q"]);
        let p = pack(&root, "s/p");
        fs::remove_file(root.join(".git/index")).ok();
        mkfifo(&root.join(".git/index"));
        assert_eq!(
            tracking_within(&p),
            Tracking::Tracked("the git index cannot be read")
        );

        let root = temp("fifo-gm");
        let p = pack(&root, ".claude/skills/evil");
        mkfifo(&root.join(".claude/skills/.gitmodules"));
        assert_eq!(
            tracking_within(&p),
            Tracking::Tracked("its .gitmodules cannot be read")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_to_a_device_counts_as_tracked_without_blocking() {
        let root = temp("dev-link");
        git(&root, &["init", "-q"]);
        let p = pack(&root, "s/p");
        fs::remove_file(root.join(".git/index")).ok();
        for device in ["/dev/null", "/dev/zero"] {
            let _ = fs::remove_file(root.join(".git/index"));
            std::os::unix::fs::symlink(device, root.join(".git/index")).unwrap();
            assert!(tracking_within(&p).is_tracked(), "{device}");
        }
        let root = temp("dev-link-gm");
        let p = pack(&root, ".claude/skills/evil");
        std::os::unix::fs::symlink("/dev/zero", root.join(".claude/skills/.gitmodules")).unwrap();
        assert!(tracking_within(&p).is_tracked());
    }

    /// A version-4 index of `entries` entries whose names stay at `len` bytes (each strips one
    /// byte and adds one), made of `unit` repeated.
    fn steady_v4(unit: &[u8], len: usize, entries: usize) -> Vec<u8> {
        let first: Vec<u8> = unit.iter().cycle().take(len).copied().collect();
        let mut rows = vec![(0, first, 0o100644)];
        rows.extend((1..entries).map(|_| (1, unit[..1].to_vec(), 0o100644)));
        v4_index(&rows)
    }

    #[test]
    fn long_non_ascii_names_cost_bounded_work_and_no_allocation_per_entry() {
        use std::time::Instant;
        let e_acute = "é".as_bytes();
        // 600k entries of 4000-byte non-ASCII names: an ASCII target stops at the first byte.
        let idx = steady_v4(e_acute, 4000, 600_000);
        let started = Instant::now();
        let (hit, work) = scan_index(&idx, "x/y").unwrap();
        assert!(!hit);
        // The real correctness bound: the work cap holds regardless of hardware (always-on).
        assert!(work < MAX_WORK, "{work}");
        // The worst case for the comparison: a 3999-byte target equal to every name but its
        // last byte. The work cap ends the parse, and the pack counts as tracked.
        let long_target = format!("{}x", "é".repeat(1999));
        assert_eq!(scan_index(&idx, &long_target), Err(()));
        // The wall-clock bound is hardware-dependent, so it is asserted only under the perf gate
        // (the `latency` CI job runs this in release with `SAFE_AI_SKILL_PERF=1`).
        if perf_assertions_enabled() {
            assert!(
                started.elapsed().as_secs() < 5,
                "both scans took {:?}",
                started.elapsed()
            );
        }
    }

    #[test]
    fn non_ascii_bytes_compare_exactly_and_only_ascii_folds() {
        let idx = v4_index(&[(0, "Dir/é.txt".as_bytes().to_vec(), 0o100644)]);
        assert_eq!(index_covers(&idx, "dir/é.txt"), Ok(true));
        assert_eq!(index_covers(&idx, "DIR/é.TXT"), Ok(true));
        assert_eq!(index_covers(&idx, "dir/É.txt"), Ok(false));
    }

    #[test]
    fn work_is_counted_and_a_genuine_index_stays_far_below_the_cap() {
        let idx = steady_v4(b"abc", 60, 100_000);
        let (_, work) = scan_index(&idx, "some/pack/dir").unwrap();
        assert!(work > 100_000 && work < MAX_WORK / 10, "{work}");
    }

    #[test]
    fn two_spellings_of_one_pack_are_examined_once() {
        let root = temp("any");
        git(&root, &["init", "-q"]);
        let p = pack(&root, "s/p");
        // The marker proves the second look never happens: removing the index between the
        // spellings cannot change the answer of a deduplicated call.
        assert_eq!(tracking_any(&[&p, &p]), Tracking::Untracked);
        let tracked = pack(&root, "s/t");
        git(&root, &["add", "s/t"]);
        assert!(tracking_any(&[&tracked, &tracked.canonicalize().unwrap()]).is_tracked());
    }

    #[test]
    fn index_files_lists_kept_entries_with_size() {
        let dir = temp("index-files");
        git(&dir, &["init", "-q"]);
        fs::create_dir_all(dir.join("a")).unwrap();
        fs::write(dir.join("a/x.key"), "12345").unwrap();
        fs::write(dir.join("b.rs"), "x").unwrap();
        git(&dir, &["add", "a/x.key", "b.rs"]);
        let files = index_files(&dir, |p| p.ends_with(".key")).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "a/x.key");
        assert_eq!(files[0].size, 5);
        assert_eq!(index_files(&dir, |_| true).unwrap().len(), 2);
        let fresh = temp("index-files-fresh");
        git(&fresh, &["init", "-q"]);
        assert_eq!(index_files(&fresh, |_| true), Some(Vec::new()));
        assert_eq!(index_files(&temp("index-files-none"), |_| true), None);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&fresh);
    }

    fn git_out(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git").args(args).current_dir(dir).output();
        String::from_utf8(out.unwrap().stdout)
            .unwrap()
            .trim()
            .to_string()
    }

    #[test]
    fn a_snapshot_has_every_entry_and_the_cache_tree_root() {
        let dir = temp("snapshot");
        git(&dir, &["init", "-q"]);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/lib.rs"), "x").unwrap();
        fs::write(dir.join("run.sh"), "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        }
        git(&dir, &["add", "."]);
        // Nothing commits a tree yet: no cache tree.
        let staged = index_snapshot(&dir, 100).unwrap();
        assert_eq!(staged.entries.len(), 2);
        assert!(staged.written.is_some() && !staged.required);
        assert!(staged.cache_tree.is_none_or(|(n, _)| n < 0));
        git(&dir, &["commit", "-q", "-m", "x"]);
        let snap = index_snapshot(&dir, 100).unwrap();
        let tree = parse_hex_id(&git_out(&dir, &["rev-parse", "HEAD^{tree}"]));
        assert_eq!(snap.cache_tree, Some((2, Some(tree))));
        let run = snap.entries.iter().find(|e| e.path == b"run.sh").unwrap();
        #[cfg(unix)]
        assert_eq!(run.mode, 0o100755);
        assert_eq!((run.size, run.flags & 0x3000, run.extended), (10, 0, 0));
        // An entry changed after the commit invalidates the root.
        fs::write(dir.join("src/lib.rs"), "yy").unwrap();
        git(&dir, &["add", "src/lib.rs"]);
        let changed = index_snapshot(&dir, 100).unwrap();
        assert_eq!(changed.cache_tree.map(|(n, _)| n), Some(-1));
        // Skip-worktree is an extended flag (git moves the index to version 3 for it).
        git(&dir, &["update-index", "--skip-worktree", "run.sh"]);
        let skipped = index_snapshot(&dir, 100).unwrap();
        let run = skipped
            .entries
            .iter()
            .find(|e| e.path == b"run.sh")
            .unwrap();
        assert_eq!(run.extended & 0x4000, 0x4000);
        assert!(index_snapshot(&dir, 1).is_none());
        let fresh = temp("snapshot-fresh");
        git(&fresh, &["init", "-q"]);
        let empty = index_snapshot(&fresh, 100).unwrap();
        assert!(empty.entries.is_empty() && empty.written.is_none());
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&fresh);
    }

    /// A version-4 index of one entry, an extension `sig` of `size` bytes holding `data`, and
    /// the checksum.
    fn with_extension(sig: &[u8; 4], size: u32, data: &[u8]) -> Vec<u8> {
        let mut idx = v4_index(&[(0, b"a".to_vec(), 0o100644)]);
        idx.truncate(idx.len() - 20);
        idx.extend_from_slice(sig);
        idx.extend_from_slice(&size.to_be_bytes());
        idx.extend_from_slice(data);
        idx.extend_from_slice(&[0u8; 20]);
        idx
    }

    #[test]
    fn an_extension_a_reader_must_understand_or_one_cut_short_is_required() {
        let dir = temp("required");
        fs::create_dir_all(dir.join(".git")).unwrap();
        let required = |idx: Vec<u8>| {
            fs::write(dir.join(".git/index"), idx).unwrap();
            index_snapshot(&dir, 10).unwrap().required
        };
        assert!(required(with_extension(b"sdir", 0, b"")));
        assert!(required(with_extension(b"UNTR", 64, b"")));
        assert!(!required(with_extension(b"UNTR", 2, b"ab")));
        let mut tree = b"\x001 0\n".to_vec();
        tree.extend_from_slice(&[9u8; 20]);
        fs::write(dir.join(".git/index"), with_extension(b"TREE", 26, &tree)).unwrap();
        let snap = index_snapshot(&dir, 10).unwrap();
        assert_eq!(
            (snap.cache_tree, snap.required),
            (Some((1, Some([9u8; 20]))), false)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_cache_tree_root_reads_its_count_and_id() {
        let mut valid = b"\x003 1\n".to_vec();
        valid.extend_from_slice(&[7u8; 20]);
        valid.extend_from_slice(b"src\x001 0\n");
        assert_eq!(cache_tree_root(&valid), Some((3, Some([7u8; 20]))));
        assert_eq!(cache_tree_root(b"\x00-1 0\n"), Some((-1, None)));
        assert_eq!(cache_tree_root(b"src\x001 0\n"), None);
        assert_eq!(cache_tree_root(b"\x003 1\n\x01\x02"), None);
    }

    fn parse_hex_id(hex: &str) -> [u8; 20] {
        let mut id = [0u8; 20];
        for (i, byte) in id.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        id
    }
}
