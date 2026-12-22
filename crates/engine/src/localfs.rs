//! Filesystem lookups for paths the gates take from tool input.
//!
//! On Windows a UNC path (`\\host\share\…`, also `//host/share/…`, `\\?\UNC\…`, `\\.\UNC\…`
//! and `\\?\GLOBALROOT\Device\Mup\…`, any case) is a network share: touching it makes Windows
//! contact `host` (SMB, then WebDAV), which can take longer than the gate's deadline and hands
//! the host the user's NTLM credentials. Model-chosen words spell such paths easily:
//! `git clone https://h/x` carries `//h/x`, and `npm config set //registry.npmjs.org/:_authToken`
//! one too. So a share is looked up only when it is this machine (`localhost`, `127.x.x.x`,
//! `::1`, `%COMPUTERNAME%`, `wsl$`, `wsl.localhost`) or one the session already lives on: the
//! hook payload's `cwd` ([`trust_share_of`]), `HOME`, `USERPROFILE`, `CLAUDE_PROJECT_DIR`,
//! `CLAUDE_PLUGIN_DATA`, `CLAUDE_CONFIG_DIR`, the process working dir, a configured wallet, or
//! a share a local spelling (a mapped drive letter, a symlink) already resolved onto.
//!
//! A refused lookup is **unknown, not missing**: it fails with [`io::ErrorKind::Other`] (never
//! `NotFound`), so callers that fail closed on an unreadable file still do, and [`is_foreign`]
//! lets a gate pick its unknown-path verdict. Off Windows these are the `std::fs` calls they wrap.

use std::borrow::Cow;
use std::cell::RefCell;
use std::fs::{Metadata, ReadDir};
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::SystemTime;

/// Trust the share `path` lies on (the hook payload's `cwd`, a configured wallet). No effect
/// off Windows or for a local path.
pub fn trust_share_of(path: &Path) {
    imp::trust(path);
}

/// Whether `path` is on a network share that is not looked up (never off Windows).
pub fn is_foreign(path: &Path) -> bool {
    imp::is_foreign(path)
}

/// Whether `err` is a refused lookup (see the module docs).
pub fn is_refused(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::Other && err.to_string().ends_with(REFUSED)
}

const REFUSED: &str = "network share not looked up";

fn refused(path: &Path) -> io::Error {
    io::Error::other(format!("{}: {REFUSED}", path.display()))
}

/// Whether nothing is at `path`, without a lookup. On macOS `/home` belongs to the automounter, which
/// every lookup of a name below it asks: tens of milliseconds for each path, more on a busy machine.
/// A home folder is there only for a user of a directory service, whose `HOME` says so.
fn is_absent(path: &Path) -> bool {
    let home = Path::new("/home");
    cfg!(target_os = "macos")
        && path != home
        && path.starts_with(home)
        && !std::env::var_os("HOME").is_some_and(|user| Path::new(&user).starts_with(home))
}

/// [`std::fs::canonicalize`], refusing a foreign share. A local spelling that resolves onto a
/// share (a mapped drive, a symlink) has already reached it, so that share is trusted from then
/// on and the resolved path can be read like the spelling.
pub fn canonicalize(path: impl AsRef<Path>) -> io::Result<PathBuf> {
    let path = path.as_ref();
    if is_foreign(path) {
        return Err(refused(path));
    }
    if is_absent(path) {
        return Err(io::ErrorKind::NotFound.into());
    }
    let real = std::fs::canonicalize(path)?;
    imp::trust(&real);
    Ok(real)
}

/// [`std::fs::metadata`], refusing a foreign share.
pub fn metadata(path: impl AsRef<Path>) -> io::Result<Metadata> {
    let path = path.as_ref();
    if is_foreign(path) {
        return Err(refused(path));
    }
    if is_absent(path) {
        return Err(io::ErrorKind::NotFound.into());
    }
    std::fs::metadata(path)
}

/// [`std::fs::symlink_metadata`], refusing a foreign share.
pub fn symlink_metadata(path: impl AsRef<Path>) -> io::Result<Metadata> {
    let path = path.as_ref();
    if is_foreign(path) {
        return Err(refused(path));
    }
    if is_absent(path) {
        return Err(io::ErrorKind::NotFound.into());
    }
    std::fs::symlink_metadata(path)
}

/// When the file at `path` was made, a link itself; `None` when the file system does not keep it.
pub fn made(path: impl AsRef<Path>) -> Option<SystemTime> {
    let path = path.as_ref();
    let made = symlink_metadata(path).ok()?.created().ok();
    #[cfg(target_os = "linux")]
    let made = made.or_else(|| kernel_made(path));
    made
}

/// [`made`], asked of the kernel: the standard library does not know it in a musl build, as the releases
/// for Linux are.
#[cfg(target_os = "linux")]
fn kernel_made(path: &Path) -> Option<SystemTime> {
    use std::os::unix::ffi::OsStrExt;

    /// The kernel's `struct statx`.
    #[repr(C)]
    struct Statx {
        mask: u32,
        _before: [u32; 19],
        secs: i64,
        nanos: u32,
        _after: [u32; 41],
    }
    const _: () = assert!(std::mem::size_of::<Statx>() == 256);
    const _: () = assert!(std::mem::offset_of!(Statx, secs) == 80);
    /// The time of birth, in the request and in what the kernel says it filled in.
    const BIRTH: u32 = 0x800;

    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut found = Statx {
        mask: 0,
        _before: [0; 19],
        secs: 0,
        nanos: 0,
        _after: [0; 41],
    };
    // SAFETY: the path ends in a NUL byte, and the kernel writes no more than a `struct statx`, for which
    // every bit pattern is valid.
    let failed = unsafe {
        libc::syscall(
            libc::SYS_statx,
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
            BIRTH,
            &raw mut found,
        )
    };
    if failed != 0 || found.mask & BIRTH == 0 {
        return None;
    }
    let since = std::time::Duration::new(u64::try_from(found.secs).ok()?, found.nanos);
    SystemTime::UNIX_EPOCH.checked_add(since)
}

#[cfg(test)]
thread_local! {
    /// Directories [`read_dir`] listed on this thread: tests count a walk's work instead of
    /// timing it.
    pub static DIRS_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Parts [`landing`] looked up on this thread.
    pub static PARTS_LOOKED_UP: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Most links followed to a place that is not there ([`landing`]), as the kernel's own bound on
/// links in one lookup (`ELOOP`).
const MAX_LINKS: usize = 32;

/// Most parts [`landing`] looks up for one path: past them where it lands is not known, so links
/// planted to point through each other cost no more than this.
const MAX_LOOKUPS: usize = 4 * MAX_LINKS;

/// What an absolute path names once each `..` in it is taken as the kernel takes it: from the folder
/// the part before it names, so after a link from where the link leads ([`landing`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Landing {
    /// Folding `.` and `..` as text names the place: the path has no `..`, or each `..` follows a
    /// folder, or a part the kernel fails on (a file).
    Plain,
    /// A `..` follows a link: the place, resolved where a link moved it, with the rest as spelled
    /// (a glob in it kept), so a check of the rest sees the folder the path is really in.
    Moved(PathBuf),
    /// A `..` follows a part that is not there or cannot be looked up: a name the line makes first
    /// (a link among them), a glob or an expansion left in the text, a share that is not looked
    /// up. Where the path lands is not known. `tail` is what follows that `..`, folded as text.
    Unknown { tail: PathBuf },
}

impl Landing {
    /// The place a [`Landing::Moved`] path is in; `None` for the others.
    pub fn moved(&self) -> Option<&Path> {
        match self {
            Landing::Moved(path) => Some(path),
            _ => None,
        }
    }

    /// [`Landing::moved`], owned.
    pub fn into_moved(self) -> Option<PathBuf> {
        match self {
            Landing::Moved(path) => Some(path),
            _ => None,
        }
    }

    /// Whether where the path lands is not known ([`Landing::Unknown`]).
    pub fn is_unknown(&self) -> bool {
        matches!(self, Landing::Unknown { .. })
    }
}

/// Where the absolute `path` lands when each `..` in it is taken as the kernel takes it
/// ([`Landing`]). A link before a `..` is resolved (a link to a place that is not there yet, from
/// where it points); a folder before it gives way to `..` as text. A path with no `..`, a relative
/// one, and any on Windows, whose own `..` is text, are [`Landing::Plain`] with no lookup. Past
/// [`MAX_LOOKUPS`] parts looked up, where it lands is not known.
pub fn landing(path: &Path) -> Landing {
    use std::path::Component;
    if cfg!(windows)
        || !path.has_root()
        || !path.components().any(|part| part == Component::ParentDir)
    {
        return Landing::Plain;
    }
    let mut lookups = MAX_LOOKUPS;
    walk(path, MAX_LINKS, &mut lookups)
}

/// [`landing`] of `path`, following at most `links` links to places that are not there and
/// looking up at most `lookups` more parts.
fn walk(path: &Path, links: usize, lookups: &mut usize) -> Landing {
    use std::path::Component;
    let mut out = PathBuf::new();
    let mut moved = false;
    let mut parts = path.components();
    while let Some(part) = parts.next() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                match step(&out, links, lookups) {
                    Step::Back => {}
                    Step::Link(end) => {
                        out = end;
                        moved = true;
                    }
                    Step::Unknown => {
                        return Landing::Unknown {
                            tail: folded(parts),
                        }
                    }
                }
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    match moved {
        true => Landing::Moved(out),
        false => Landing::Plain,
    }
}

/// How a `..` after `path` steps back.
enum Step {
    /// From `path` itself: a folder, or a part the kernel fails on.
    Back,
    /// From where the link `path` leads.
    Link(PathBuf),
    /// From a place that is not known.
    Unknown,
}

/// How a `..` steps back from `path`, the part before it ([`Step`]), with `lookups` left.
fn step(path: &Path, links: usize, lookups: &mut usize) -> Step {
    let Some(left) = lookups.checked_sub(1) else {
        return Step::Unknown;
    };
    *lookups = left;
    #[cfg(test)]
    PARTS_LOOKED_UP.with(|n| n.set(n.get() + 1));
    let meta = match symlink_metadata(path) {
        Ok(meta) => meta,
        // A file before it: the kernel fails, and the text is judged as before.
        Err(e) if e.kind() == io::ErrorKind::NotADirectory => return Step::Back,
        Err(_) => return Step::Unknown,
    };
    if !meta.file_type().is_symlink() {
        return Step::Back;
    }
    match canonicalize(path) {
        Ok(real) if is_dir(&real) => Step::Link(real),
        // A link to a file: no `..` follows it.
        Ok(_) => Step::Back,
        // A link to what is not there yet: from where it points, if the line makes it first.
        Err(_) => match pointed(path, links, lookups) {
            Some(end) => Step::Link(end),
            None => Step::Unknown,
        },
    }
}

/// Where the link `path`, whose end is not there, points: resolved from its deepest part that is.
fn pointed(path: &Path, links: usize, lookups: &mut usize) -> Option<PathBuf> {
    let links = links.checked_sub(1)?;
    let to = std::fs::read_link(path).ok()?;
    let to = match to.has_root() {
        true => to,
        false => path.parent()?.join(to),
    };
    let to = match walk(&to, links, lookups) {
        Landing::Plain => folded(to.components()),
        Landing::Moved(end) => end,
        Landing::Unknown { .. } => return None,
    };
    Some(resolved_prefix(&to))
}

/// `parts` with `.` dropped and `..` folded as text; a `..` that would climb above the first part
/// (or the root) is dropped.
fn folded(parts: std::path::Components<'_>) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for part in parts {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                if out.parent().is_some() {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// `path` resolved from its deepest part that is there (links followed), the rest joined as given,
/// a pattern in it kept. The system bounds the links one lookup follows.
pub fn resolved_prefix(path: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut at = path;
    loop {
        if let Ok(real) = canonicalize(at) {
            return rest.iter().rev().fold(real, |real, part| real.join(part));
        }
        match (at.parent(), at.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name);
                at = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// [`std::fs::read_dir`], refusing a foreign share.
pub fn read_dir(path: impl AsRef<Path>) -> io::Result<ReadDir> {
    let path = path.as_ref();
    if is_foreign(path) {
        return Err(refused(path));
    }
    if is_absent(path) {
        return Err(io::ErrorKind::NotFound.into());
    }
    #[cfg(test)]
    DIRS_READ.with(|n| n.set(n.get() + 1));
    std::fs::read_dir(path)
}

/// [`Path::exists`]: false on a foreign share (callers that must not treat that as missing
/// check [`is_foreign`]).
pub fn exists(path: impl AsRef<Path>) -> bool {
    metadata(path).is_ok()
}

/// [`Path::is_dir`]: false on a foreign share (see [`exists`]).
pub fn is_dir(path: impl AsRef<Path>) -> bool {
    metadata(path).is_ok_and(|m| m.is_dir())
}

/// [`Path::is_file`]: false on a foreign share (see [`exists`]).
pub fn is_file(path: impl AsRef<Path>) -> bool {
    metadata(path).is_ok_and(|m| m.is_file())
}

fn refused_pattern() -> glob::PatternError {
    glob::PatternError {
        pos: 0,
        msg: REFUSED,
    }
}

/// [`glob::glob`], with a pattern on a foreign share an error (callers judge its text).
pub fn glob(pattern: &str) -> Result<glob::Paths, glob::PatternError> {
    if is_foreign(Path::new(pattern)) {
        return Err(refused_pattern());
    }
    glob::glob(pattern)
}

/// [`glob::glob_with`], with a pattern on a foreign share an error (callers judge its text).
///
/// `require_literal_leading_dot` is applied to what the walk finds ([`Paths`]), not handed to
/// the walk: with it, glob 0.3 reads every name in a folder it lists as UTF-8 and panics on one
/// that is not (a Linux file name can be any bytes but `/` and NUL), and it drops every name
/// that starts with a dot, even where the pattern spells the dot. Here a name that starts with a
/// dot is matched only by a part of the pattern that starts with one, and `**` goes into no such
/// folder, as the shell expands without `dotglob`. A name that is not UTF-8 matches nothing, as
/// in the walk without the option.
pub fn glob_with(pattern: &str, options: glob::MatchOptions) -> Result<Paths, glob::PatternError> {
    if is_foreign(Path::new(pattern)) {
        return Err(refused_pattern());
    }
    let walk = glob::glob_with(
        pattern,
        glob::MatchOptions {
            require_literal_leading_dot: false,
            ..options
        },
    )?;
    let dots = match options.require_literal_leading_dot {
        true => Some(
            names(pattern)
                .into_iter()
                .map(Part::new)
                .collect::<Result<_, _>>()?,
        ),
        false => None,
    };
    Ok(Paths {
        walk,
        dots,
        options,
    })
}

/// Most entries of one folder a listing reads ([`listed`]), as the keypair reader's walk of a
/// pattern has it: past them a folder's other entries are not looked at.
pub const MAX_LISTED: usize = 65_536;

/// The longest prefix the Git checks can visit. Each walker still stops
/// at its own limit, which is smaller for staging than for a clean.
const GIT_TYPE_ENTRIES: usize = crate::gates::keyfiles::SESSION_CAPS.entries;

/// A folder's entries as [`listed`] reads them: at most [`MAX_LISTED`] names, in the order the file
/// system gives them, and whether those are all of them.
#[derive(Clone, Debug, Default)]
pub struct Listed {
    pub names: Vec<std::ffi::OsString>,
    pub complete: bool,
    /// Non-following file types for the prefix that a Git walk can visit.
    /// A failed type lookup keeps its slot so it still counts against the walk's cap.
    kinds: Vec<Option<std::fs::FileType>>,
    /// The interpreter falls back to individual lookups after a read error.
    pub(crate) entry_error: bool,
}

/// A bounded reader can stop early. A later reader starts with the same prefix
/// and continues the open directory only when it actually needs more names.
struct Reading {
    seen: Rc<Listed>,
    rest: Option<ReadDir>,
}

impl Reading {
    fn through(&mut self, count: usize) {
        let Some(entries) = &mut self.rest else {
            return;
        };
        if self.seen.names.len() >= count {
            return;
        }
        let seen = Rc::make_mut(&mut self.seen);
        while seen.names.len() < count {
            let Some(next) = entries.next() else {
                seen.complete = true;
                self.rest = None;
                return;
            };
            let Ok(entry) = next else {
                seen.entry_error = true;
                continue;
            };
            if seen.names.len() < GIT_TYPE_ENTRIES {
                seen.kinds.push(entry.file_type().ok());
            }
            seen.names.push(entry.file_name());
        }
        if count == MAX_LISTED {
            seen.complete = entries.next().is_none();
            self.rest = None;
        }
    }
}

type Folder = Rc<RefCell<Reading>>;

#[derive(Default)]
struct LineListings {
    folders: std::collections::HashMap<PathBuf, Folder>,
    unread: std::collections::HashSet<PathBuf>,
}

thread_local! {
    /// The folders listed while a [`Listings`] lives.
    static LISTINGS: RefCell<Option<LineListings>> = const { RefCell::new(None) };
}

/// A read of this exact pattern already reached a budget from the count alone.
pub(crate) fn mark_unread(pattern: PathBuf) {
    LISTINGS.with(|cache| {
        if let Some(line) = cache.borrow_mut().as_mut() {
            line.unread.insert(pattern);
        }
    });
}

/// Whether the line has already asked about an unread pattern.
pub(crate) fn unread(pattern: &Path) -> bool {
    LISTINGS.with(|cache| {
        cache
            .borrow()
            .as_ref()
            .is_some_and(|line| line.unread.contains(pattern))
    })
}

/// While it lives, [`listed`] keeps what it lists: the checks of one command line list a folder
/// once. Entered while another lives, it keeps that one.
pub struct Listings(bool);

impl Listings {
    pub fn enter() -> Listings {
        Listings(LISTINGS.with(|listings| {
            let mut listings = listings.borrow_mut();
            let first = listings.is_none();
            if first {
                *listings = Some(LineListings::default());
            }
            first
        }))
    }
}

impl Drop for Listings {
    fn drop(&mut self) {
        if self.0 {
            LISTINGS.with(|listings| *listings.borrow_mut() = None);
        }
    }
}

/// Open a directory once for the line. A glob or interpreter may spell it
/// through a link, while a Git walk starts at the resolved project root.
fn folder_for(dir: &Path, resolve: bool) -> io::Result<Folder> {
    let cached =
        |dir: &Path| LISTINGS.with(|cache| cache.borrow().as_ref()?.folders.get(dir).cloned());
    if let Some(found) = cached(dir) {
        return Ok(found);
    }
    let real = if resolve && LISTINGS.with(|cache| cache.borrow().is_some()) {
        canonicalize(dir).ok().filter(|real| real != dir)
    } else {
        None
    };
    let folder = match real.as_deref().and_then(cached) {
        Some(found) => found,
        None => Rc::new(RefCell::new(Reading {
            seen: Rc::default(),
            rest: Some(read_dir(dir)?),
        })),
    };
    LISTINGS.with(|cache| {
        if let Some(line) = cache.borrow_mut().as_mut() {
            if let Some(path) = real {
                line.folders.insert(path, folder.clone());
            }
            line.folders.insert(dir.to_path_buf(), folder.clone());
        }
    });
    Ok(folder)
}

/// The entries of the folder `dir` ([`Listed`]), read once while a [`Listings`] lives.
pub fn listed(dir: &Path) -> Option<Rc<Listed>> {
    listed_through(dir, MAX_LISTED)
}

/// At least `count` entries if there are that many, or the whole listing when shorter.
pub(crate) fn listed_through(dir: &Path, count: usize) -> Option<Rc<Listed>> {
    let folder = folder_for(dir, true).ok()?;
    let mut reading = folder.borrow_mut();
    reading.through(count.min(MAX_LISTED));
    Some(reading.seen.clone())
}

/// Entries for the Git gates, in filesystem order. Fetch a missing
/// entry only as the walker reaches it, so its time and entry caps still apply.
pub(crate) fn git_entries(
    dir: &Path,
    left: usize,
) -> Option<impl Iterator<Item = (std::ffi::OsString, Option<std::fs::FileType>)>> {
    if left > GIT_TYPE_ENTRIES || !LISTINGS.with(|cache| cache.borrow().is_some()) {
        return None;
    }
    let folder = folder_for(dir, false).ok()?;
    Some((0..left).map_while(move |i| {
        let mut read = folder.borrow_mut();
        read.through(i + 1);
        Some((read.seen.names.get(i)?.clone(), read.seen.kinds[i]))
    }))
}

#[cfg(all(test, unix))]
fn cached(dir: &Path) -> Option<Rc<Listed>> {
    LISTINGS.with(|cache| {
        Some(
            cache
                .borrow()
                .as_ref()?
                .folders
                .get(dir)?
                .borrow()
                .seen
                .clone(),
        )
    })
}

/// What the pattern `pattern` matches, as [`glob_with`] finds it and in its order (or [`glob`],
/// with the default options), and whether that is all of it. An absolute pattern with a wildcard
/// in its last part only is matched in the folder [`listed`] reads, which a folder with more than
/// [`MAX_LISTED`] entries leaves incomplete; any other is walked by [`glob_with`], all of it.
pub fn expand(
    pattern: &str,
    options: glob::MatchOptions,
) -> Result<(Vec<PathBuf>, bool), glob::PatternError> {
    expand_first(pattern, options, usize::MAX)
}

/// The first `limit` matches in [`expand`] order. The result is complete only if
/// the whole folder was listed and no matches were omitted.
pub fn expand_first(
    pattern: &str,
    options: glob::MatchOptions,
    limit: usize,
) -> Result<(Vec<PathBuf>, bool), glob::PatternError> {
    let Some((dir, last)) = last_part(pattern) else {
        let mut found = glob_with(pattern, options)?.filter_map(Result::ok);
        let first = found.by_ref().take(limit).collect();
        return Ok((first, found.next().is_none()));
    };
    if is_foreign(Path::new(pattern)) {
        return Err(refused_pattern());
    }
    let part = glob::Pattern::new(last)?;
    let dir = Path::new(dir);
    let Some(listed) = listed(dir) else {
        return Ok((Vec::new(), true));
    };
    let walk = glob::MatchOptions {
        require_literal_leading_dot: false,
        ..options
    };
    let mut found: Vec<&std::ffi::OsString> = listed
        .names
        .iter()
        .filter(|name| {
            name.to_str().is_some_and(|name| {
                !(options.require_literal_leading_dot && name.starts_with('.'))
                    && part.matches_with(name, walk)
            })
        })
        .collect();
    // Directory order is arbitrary. Keep the smallest names before sorting the
    // prefix, and build paths only for matches that the caller will inspect.
    let complete = listed.complete && found.len() <= limit;
    if found.len() > limit {
        found.select_nth_unstable(limit);
        found.truncate(limit);
    }
    found.sort_unstable();
    let found = found.into_iter().map(|name| dir.join(name)).collect();
    Ok((found, complete))
}

/// The folder and the last part of `pattern`, when it is absolute, only its last part has a
/// wildcard (not `**`, and no leading dot, which the walk matches with `.` and `..`), and its folder
/// is spelled plainly (no `.`, `..` or empty part); `None` for any other, and on Windows.
pub(crate) fn last_part(pattern: &str) -> Option<(&str, &str)> {
    if cfg!(windows) || !pattern.starts_with('/') {
        return None;
    }
    let (dir, last) = pattern.rsplit_once('/')?;
    let wild = |text: &str| text.contains(['*', '?', '[']);
    let plain = |part: &str| !part.is_empty() && part != "." && part != "..";
    let dir_plain = dir.is_empty() || dir.split('/').skip(1).all(plain);
    let last_ok = wild(last) && !last.contains("**") && !last.starts_with('.');
    (dir_plain && !wild(dir) && last_ok).then_some((if dir.is_empty() { "/" } else { dir }, last))
}

/// What [`glob_with`] finds.
pub struct Paths {
    walk: glob::Paths,
    /// The pattern's parts, when a leading dot must be spelled.
    dots: Option<Vec<Part>>,
    options: glob::MatchOptions,
}

impl Iterator for Paths {
    type Item = glob::GlobResult;

    fn next(&mut self) -> Option<glob::GlobResult> {
        loop {
            let found = self.walk.next()?;
            let kept = match (&found, &self.dots) {
                (Ok(path), Some(parts)) => {
                    dots_spelled(parts, &path.to_string_lossy(), self.options)
                }
                _ => true,
            };
            if kept {
                return Some(found);
            }
        }
    }
}

/// One part of a pattern, between separators.
enum Part {
    /// `**`: any number of folders.
    Below,
    /// One name; `dot` when the part starts with a dot, the only way to match a name that does
    /// (the crate's matcher also lets `*.env` match `.env`, its `*` matching nothing).
    Name { pattern: glob::Pattern, dot: bool },
}

impl Part {
    fn new(part: &str) -> Result<Part, glob::PatternError> {
        match part {
            "**" => Ok(Part::Below),
            _ => Ok(Part::Name {
                pattern: glob::Pattern::new(part)?,
                dot: part.starts_with('.'),
            }),
        }
    }

    fn matches(&self, name: &str, options: glob::MatchOptions) -> bool {
        match self {
            Part::Below => !name.starts_with('.'),
            Part::Name { pattern, dot } => {
                (*dot || !name.starts_with('.')) && pattern.matches_with(name, options)
            }
        }
    }
}

/// The names in `text`, as the walk builds its paths: no empty ones (`a//b`, a root) and no
/// leading `.` (`./a` is found as `a`).
fn names(text: &str) -> Vec<&str> {
    let mut names: Vec<&str> = text
        .split(std::path::is_separator)
        .filter(|name| !name.is_empty())
        .collect();
    if names.first() == Some(&".") {
        names.remove(0);
    }
    names
}

/// Whether `path`, which the walk found for `parts` with any leading dot matched, is matched by
/// them with every name that starts with a dot matched by a part that starts with one. A path
/// with no such name is matched either way.
fn dots_spelled(parts: &[Part], path: &str, options: glob::MatchOptions) -> bool {
    let names = names(path);
    if !names.iter().any(|name| name.starts_with('.')) {
        return true;
    }
    // `reach[j]`: the parts so far can match the first `j` names.
    let mut reach = vec![false; names.len() + 1];
    reach[0] = true;
    for part in parts {
        let mut next = vec![false; names.len() + 1];
        for start in (0..=names.len()).filter(|&j| reach[j]) {
            if matches!(part, Part::Below) {
                next[start] = true;
                for (j, name) in names.iter().enumerate().skip(start) {
                    if !part.matches(name, options) {
                        break;
                    }
                    next[j + 1] = true;
                }
            } else if names
                .get(start)
                .is_some_and(|name| part.matches(name, options))
            {
                next[start + 1] = true;
            }
        }
        reach = next;
    }
    reach[names.len()]
}

/// `text` without the verbatim prefix `canonicalize` puts on Windows paths (`\\?\C:\…` →
/// `C:\…`; `\\?\UNC\h\s\…` and `\\?\GLOBALROOT\Device\Mup\h\s\…` → `\\h\s\…`; either
/// separator, any case), so a resolved spelling compares equal to the one a user or a command
/// writes. Unchanged off Windows, where `//?/` is an ordinary (if odd) directory name.
pub fn without_verbatim(text: &str) -> Cow<'_, str> {
    without_verbatim_on(text, cfg!(windows))
}

/// [`without_verbatim`] as it reads on Windows (`windows`) or elsewhere, so a test on any system
/// reaches both.
pub fn without_verbatim_on(text: &str, windows: bool) -> Cow<'_, str> {
    match windows {
        true => strip_verbatim(text),
        false => Cow::Borrowed(text),
    }
}

fn is_sep(c: u8) -> bool {
    matches!(c, b'\\' | b'/')
}

fn strip_verbatim(text: &str) -> Cow<'_, str> {
    let b = text.as_bytes();
    let sep = |i: usize| b.get(i).copied().filter(|c| is_sep(*c));
    if !(sep(0).is_some() && sep(1).is_some() && b.get(2) == Some(&b'?') && sep(3).is_some()) {
        return Cow::Borrowed(text);
    }
    for network in ["unc", "globalroot\\device\\mup"] {
        let end = 4 + network.len();
        let named = text
            .get(4..end)
            .is_some_and(|u| u.replace('/', "\\").eq_ignore_ascii_case(network));
        if let Some(s) = sep(end).filter(|_| named) {
            // `\\?\UNC\h\s` → `\\h\s`.
            return Cow::Owned(format!("{0}{0}{1}", s as char, &text[end + 1..]));
        }
    }
    Cow::Borrowed(&text[4..])
}

/// Where a path lives, by Win32 rules on its text.
#[cfg_attr(not(windows), allow(dead_code))] // Unit-tested everywhere, used on Windows.
#[derive(Debug, PartialEq)]
enum Share {
    /// A drive, a volume, a local device, a relative path, or a share on this machine.
    Local,
    /// `host\share`, lowercased.
    Unc(String),
    /// A device path that may reach the network (`\\?\GLOBALROOT\…` other than `Device\Mup`).
    Device,
}

#[cfg_attr(not(windows), allow(dead_code))] // Unit-tested everywhere, used on Windows.
fn classify(text: &str, computer: Option<&str>) -> Share {
    let b = text.as_bytes();
    if !(b.len() >= 2 && is_sep(b[0]) && is_sep(b[1])) {
        return Share::Local;
    }
    let norm = text.replace('/', "\\");
    let mut parts = norm[2..].split('\\');
    let first = parts.next().unwrap_or("");
    let device = matches!(first, "?" | ".");
    if device {
        let mut kind = parts.next().unwrap_or("");
        // `\\?\GLOBAL\…` (`\??\Global`) is the same namespace.
        if kind.eq_ignore_ascii_case("global") {
            kind = parts.next().unwrap_or("");
        }
        if kind.eq_ignore_ascii_case("unc") {
            return unc(parts, computer);
        }
        if kind.eq_ignore_ascii_case("globalroot") {
            let dev = parts.next().unwrap_or("");
            let mup = parts.next().unwrap_or("");
            if dev.eq_ignore_ascii_case("device") && mup.eq_ignore_ascii_case("mup") {
                return unc(parts, computer);
            }
            return Share::Device;
        }
        // `C:`, `Volume{…}`, `pipe`, other local devices.
        return Share::Local;
    }
    unc(std::iter::once(first).chain(parts), computer)
}

#[cfg_attr(not(windows), allow(dead_code))] // Unit-tested everywhere, used on Windows.
fn unc<'a>(mut parts: impl Iterator<Item = &'a str>, computer: Option<&str>) -> Share {
    let host = parts.next().unwrap_or("").to_lowercase();
    let share = parts.next().unwrap_or("").to_lowercase();
    if is_this_machine(&host, computer) {
        return Share::Local;
    }
    Share::Unc(format!("{host}\\{share}"))
}

#[cfg_attr(not(windows), allow(dead_code))] // Unit-tested everywhere, used on Windows.
fn is_this_machine(host: &str, computer: Option<&str>) -> bool {
    matches!(
        host,
        "localhost" | "::1" | "[::1]" | "0--1.ipv6-literal.net" | "wsl$" | "wsl.localhost"
    ) || (host.starts_with("127.") && host.parse::<std::net::Ipv4Addr>().is_ok())
        || computer.is_some_and(|c| !c.is_empty() && c.eq_ignore_ascii_case(host))
}

#[cfg(not(windows))]
mod imp {
    use std::path::Path;

    pub fn trust(_: &Path) {}

    pub fn is_foreign(_: &Path) -> bool {
        false
    }
}

#[cfg(windows)]
mod imp {
    use super::{classify, Share};
    use std::path::Path;
    use std::sync::{Mutex, OnceLock};

    fn share(path: &Path) -> Share {
        static COMPUTER: OnceLock<Option<String>> = OnceLock::new();
        let computer = COMPUTER.get_or_init(|| std::env::var("COMPUTERNAME").ok());
        classify(&path.to_string_lossy(), computer.as_deref())
    }

    fn trusted() -> &'static Mutex<Vec<String>> {
        static TRUSTED: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
        TRUSTED.get_or_init(|| {
            let mut out = Vec::new();
            let env = [
                "HOME",
                "USERPROFILE",
                "CLAUDE_PROJECT_DIR",
                "CLAUDE_PLUGIN_DATA",
                "CLAUDE_CONFIG_DIR",
            ]
            .iter()
            .filter_map(std::env::var_os)
            .map(std::path::PathBuf::from);
            for path in env.chain(std::env::current_dir().ok()) {
                if let Share::Unc(s) = share(&path) {
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
            Mutex::new(out)
        })
    }

    pub fn trust(path: &Path) {
        if let Share::Unc(s) = share(path) {
            if let Ok(mut list) = trusted().lock() {
                if !list.contains(&s) {
                    list.push(s);
                }
            }
        }
    }

    pub fn is_foreign(path: &Path) -> bool {
        match share(path) {
            Share::Local => false,
            Share::Device => true,
            Share::Unc(s) => !trusted().lock().is_ok_and(|list| list.contains(&s)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder of its own for one test.
    fn folder(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("localfs-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Links planted to point through each other (`L0` to `L1/../` many times over, and so on,
    /// the last one at nothing) cost a bounded number of lookups for one path, not one per branch:
    /// past [`MAX_LOOKUPS`] where it lands is not known.
    #[cfg(unix)]
    #[test]
    fn a_maze_of_links_costs_a_bounded_number_of_lookups() {
        let dir = folder("maze");
        let mut seen = Vec::new();
        for (depth, width) in [
            (3usize, 1usize),
            (3, 2),
            (3, 4),
            (3, 8),
            (2, 8),
            (4, 8),
            (5, 8),
        ] {
            let at = dir.join(format!("d{depth}w{width}"));
            std::fs::create_dir_all(&at).unwrap();
            for i in 0..depth {
                let target = format!("L{}/../", i + 1).repeat(width) + "m";
                std::os::unix::fs::symlink(target, at.join(format!("L{i}"))).unwrap();
            }
            std::os::unix::fs::symlink("m", at.join(format!("L{depth}"))).unwrap();
            let before = PARTS_LOOKED_UP.with(std::cell::Cell::get);
            let landed = landing(&at.join("L0/../x"));
            let looked = PARTS_LOOKED_UP.with(std::cell::Cell::get) - before;
            seen.push(((depth, width), looked, landed.is_unknown()));
        }
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(seen.iter().all(|(_, n, _)| *n <= MAX_LOOKUPS), "{seen:?}");
        // The deep ones end where the lookups do: not known.
        assert!(seen.iter().any(|(_, _, unknown)| *unknown), "{seen:?}");
    }

    /// A pattern with a wildcard in its last part only is matched in the shared listing as the
    /// walk matches it: the same paths in the same order, names that start with a dot as the
    /// options say, and all of them.
    #[test]
    fn an_expanded_pattern_matches_what_the_walk_finds() {
        let dir = folder("expand");
        for name in [
            "b.json",
            "a.json",
            ".hidden.json",
            "c.txt",
            "Z.json",
            "é.json",
            "x[1].json",
        ] {
            std::fs::write(dir.join(name), "{}").unwrap();
        }
        std::fs::create_dir_all(dir.join("sub.json")).unwrap();
        let options = [
            glob::MatchOptions::new(),
            glob::MatchOptions {
                require_literal_leading_dot: true,
                ..glob::MatchOptions::new()
            },
            glob::MatchOptions {
                case_sensitive: false,
                require_literal_separator: true,
                require_literal_leading_dot: true,
            },
        ];
        for pattern in [
            "*.json",
            "*",
            "?.json",
            "[ab].json",
            "*.JSON",
            "c*",
            "x[[]1].json",
        ] {
            let full = format!("{}/{pattern}", dir.display());
            assert!(last_part(&full).is_some(), "{full}");
            for options in options {
                let walked: Vec<PathBuf> = glob_with(&full, options)
                    .unwrap()
                    .filter_map(Result::ok)
                    .collect();
                assert_eq!(
                    expand(&full, options).unwrap(),
                    (walked, true),
                    "{pattern} {options:?}"
                );
            }
        }
        for walked in ["**/*.json", "*/x", ".h*", "relative/*", "/a/./b/*"] {
            assert!(last_part(walked).is_none(), "{walked}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_bounded_expansion_keeps_the_first_matches_in_walk_order() {
        let dir = folder("bounded");
        let sub = dir.join("sub");
        std::fs::create_dir(&sub).unwrap();
        for name in ["z.txt", "a.txt", ".hidden.txt", "é.txt", "b.txt"] {
            std::fs::write(dir.join(name), "").unwrap();
            std::fs::write(sub.join(name), "").unwrap();
        }
        let _listings = Listings::enter();
        for tail in ["*.txt", "sub*/*.txt", "*.missing"] {
            let pattern = format!("{}/{tail}", dir.display());
            for literal_dot in [false, true] {
                let options = glob::MatchOptions {
                    require_literal_leading_dot: literal_dot,
                    ..glob::MatchOptions::new()
                };
                let expected: Vec<_> = glob_with(&pattern, options)
                    .unwrap()
                    .filter_map(Result::ok)
                    .collect();
                let count = expected.len();
                for limit in [0, 1, count.saturating_sub(1), count, count + 1, usize::MAX] {
                    let (paths, complete) = expand_first(&pattern, options, limit).unwrap();
                    assert_eq!(paths, expected[..limit.min(count)], "{tail}, limit {limit}");
                    assert_eq!(complete, count <= limit, "{tail}, limit {limit}");
                }
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(not(windows))]
    #[test]
    fn an_incomplete_listing_never_claims_a_complete_expansion() {
        let dir = folder("incomplete");
        let _listings = Listings::enter();
        let partial = Listed {
            names: vec!["z.txt".into(), "a.txt".into()],
            ..Listed::default()
        };
        LISTINGS.with(|cache| {
            cache.borrow_mut().as_mut().unwrap().folders.insert(
                dir.clone(),
                Rc::new(RefCell::new(Reading {
                    seen: Rc::new(partial),
                    rest: None,
                })),
            );
        });
        let pattern = format!("{}/*.txt", dir.display());
        for limit in [1, 2, 3, usize::MAX] {
            let (paths, complete) =
                expand_first(&pattern, glob::MatchOptions::new(), limit).unwrap();
            assert!(!complete);
            assert_eq!(
                paths,
                [dir.join("a.txt"), dir.join("z.txt")][..limit.min(2)]
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// While a [`Listings`] lives a folder is listed once, whatever looks into it; without one,
    /// each time.
    #[test]
    fn a_folder_is_listed_once_while_listings_live() {
        let dir = folder("listed");
        std::fs::write(dir.join("a.json"), "{}").unwrap();
        let pattern = format!("{}/*.json", dir.display());
        let reads = || DIRS_READ.with(std::cell::Cell::get);
        let before = reads();
        {
            let _listings = Listings::enter();
            let _inner = Listings::enter();
            assert_eq!(listed(&dir).map(|l| l.names.len()), Some(1));
            assert_eq!(
                expand(&pattern, glob::MatchOptions::new()).unwrap().0.len(),
                1
            );
        }
        assert_eq!(reads() - before, 1);
        listed(&dir);
        listed(&dir);
        assert_eq!(reads() - before, 3);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn git_walks_and_a_later_glob_share_a_partial_listing() {
        use crate::gates::keyfiles::{sweep, Caps, GATE_CAPS, SESSION_CAPS};

        let dir = folder("git-prefix");
        for name in ["a.txt", "b.txt", ".hidden.txt", "d.txt"] {
            std::fs::write(dir.join(name), "").unwrap();
        }
        let caps = Caps {
            entries: 2,
            time: std::time::Duration::from_secs(5),
            ..GATE_CAPS
        };
        let reads = || DIRS_READ.with(std::cell::Cell::get);
        let before = reads();
        {
            let _listings = Listings::enter();
            let _ = sweep(&dir, caps);
            assert_eq!(reads() - before, 1);
            let _ = sweep(&dir, caps);
            let list = listed(&dir).unwrap();
            assert!(list.complete);
            assert_eq!(list.names.len(), 4);
            assert!(list.names.iter().any(|s| s == ".hidden.txt"));
            assert_eq!(reads() - before, 1);
        }
        // A Git clean uses the larger session cap, even on a Bash line.
        {
            let before = reads();
            let _listings = Listings::enter();
            let _ = sweep(&dir, SESSION_CAPS);
            assert_eq!(reads() - before, 1);
            let _ = sweep(&dir, GATE_CAPS);
            assert_eq!(listed(&dir).unwrap().names.len(), 4);
            assert_eq!(reads() - before, 1);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn local_paths_are_looked_up() {
        let here = std::env::temp_dir();
        assert!(!is_foreign(&here));
        assert!(is_dir(&here));
        assert!(canonicalize(&here).is_ok());
        assert!(!is_foreign(Path::new("relative/x")));
    }

    /// A `..` after a link starts from where the link leads, a dangling one included, with the
    /// rest as spelled; after a folder or a file it is text. After a part that is not there, a
    /// glob or an expansion, where it lands is not known. A path with no `..` is not looked up.
    #[cfg(unix)]
    #[test]
    fn a_parent_step_is_taken_from_where_a_link_leads() {
        let dir = folder("landing");
        let (home, temp) = (dir.join("home"), dir.join("temp"));
        for sub in [home.join("x"), temp.join("real")] {
            std::fs::create_dir_all(sub).unwrap();
        }
        let real_home = std::fs::canonicalize(&home).unwrap();
        std::os::unix::fs::symlink(home.join("x"), temp.join("link")).unwrap();
        std::os::unix::fs::symlink(temp.join("link"), temp.join("link2")).unwrap();
        std::os::unix::fs::symlink("../home/x", temp.join("relative")).unwrap();
        std::os::unix::fs::symlink(home.join("new/deeper"), temp.join("dangling")).unwrap();
        std::fs::write(home.join("f.txt"), "f").unwrap();
        std::os::unix::fs::symlink(home.join("f.txt"), temp.join("file")).unwrap();
        let at = |rel: &str| landing(&temp.join(rel));
        let moved = |path: PathBuf| Landing::Moved(path);
        assert_eq!(at("link/../Documents"), moved(real_home.join("Documents")));
        assert_eq!(at("./link/./.."), moved(real_home.clone()));
        assert_eq!(at("link//../x"), moved(real_home.join("x")));
        assert_eq!(at("link2/../x"), moved(real_home.join("x")));
        assert_eq!(at("relative/../x"), moved(real_home.join("x")));
        assert_eq!(
            at("link/../x/../.zsh_history"),
            moved(real_home.join(".zsh_history"))
        );
        assert_eq!(at("dangling/../file"), moved(real_home.join("new/file")));
        // The rest after the step stays as spelled, a glob in it too.
        assert_eq!(at("link/../s*/key"), moved(real_home.join("s*/key")));
        for plain in ["real/../b", "file/../b", "real/../real/../c"] {
            assert_eq!(at(plain), Landing::Plain, "{plain}");
        }
        let unknown = |tail: &str| Landing::Unknown {
            tail: PathBuf::from(tail),
        };
        assert_eq!(at("missing/../b"), unknown("b"));
        assert_eq!(at("link/sub/../b"), unknown("b"));
        assert_eq!(at("*/../.zsh_history"), unknown(".zsh_history"));
        assert_eq!(at("$X/../s*/key"), unknown("s*/key"));
        assert_eq!(at("missing/../a/../../c/./d"), unknown("c/d"));
        assert_eq!(at("missing/.."), unknown(""));
        assert_eq!(landing(Path::new("link/../x")), Landing::Plain);
        let looked = || PARTS_LOOKED_UP.with(std::cell::Cell::get);
        let before = looked();
        for plain in ["link/b", "./link/./b", "missing/b", "link//b"] {
            assert_eq!(at(plain), Landing::Plain, "{plain}");
        }
        assert_eq!(looked(), before);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A shell glob can spell a linked cwd while the Git walk resolves its root.
    #[cfg(unix)]
    #[test]
    fn a_linked_cwd_and_its_resolved_folder_share_one_listing() {
        let dir = folder("linked-cwd");
        let real = dir.canonicalize().unwrap().join("tree");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("a.txt"), "").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let reads = || DIRS_READ.with(std::cell::Cell::get);
        for (first, second) in [(&link, &real), (&real, &link)] {
            let before = reads();
            let _listings = Listings::enter();
            assert!(cached(first).is_none());
            let from_shell = listed(first).unwrap();
            let from_git = listed(second).unwrap();
            assert_eq!(reads() - before, 1);
            assert!(std::rc::Rc::ptr_eq(&from_shell, &from_git));
            assert!(std::rc::Rc::ptr_eq(&cached(&real).unwrap(), &from_shell));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_new_folder_was_made_just_now() {
        let dir = std::env::temp_dir().join(format!("sas-made-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let known = made(&dir);
        let told = std::fs::symlink_metadata(&dir).and_then(|m| m.created());
        #[cfg(target_os = "linux")]
        let asked = kernel_made(&dir);
        std::fs::remove_dir(&dir).unwrap();
        assert_eq!(made(&dir), None);
        let told = match told {
            Ok(told) => told,
            // Some file systems for Linux do not keep it.
            Err(_) if cfg!(target_os = "linux") => return,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(known, Some(told));
        #[cfg(target_os = "linux")]
        assert_eq!(asked, Some(told));
        assert!(told.elapsed().is_ok_and(|age| age.as_secs() < 3600));
    }

    #[test]
    fn a_home_folder_of_another_system_is_not_looked_up_on_macos() {
        let (there, mac) = (Path::new("/home/node/app"), cfg!(target_os = "macos"));
        let own =
            std::env::var_os("HOME").is_some_and(|home| Path::new(&home).starts_with("/home"));
        assert_eq!(is_absent(there), mac && !own);
        assert!(!is_absent(Path::new("/home")));
        assert!(!is_absent(Path::new("/homes/x")));
        assert!(!is_absent(Path::new("home/x")));
        assert!(!exists(there) || !mac);
    }

    #[test]
    fn a_refusal_is_not_not_found() {
        let err = refused(Path::new(r"\\h\s\x"));
        assert_ne!(err.kind(), io::ErrorKind::NotFound);
        assert!(is_refused(&err));
        assert!(!is_refused(&io::Error::other("x")));
    }

    #[test]
    fn the_verbatim_prefix_is_stripped() {
        for (given, want) in [
            (r"\\?\C:\Users\x", r"C:\Users\x"),
            ("//?/c:/users/x", "c:/users/x"),
            (r"\\?\UNC\host\share\x", r"\\host\share\x"),
            (r"\\?\unc\host\share\x", r"\\host\share\x"),
            ("//?/unc/host/share", "//host/share"),
            (r"\\?\GLOBALROOT\Device\Mup\host\s\x", r"\\host\s\x"),
            (r"\\?\globalroot\device\mup\host\s", r"\\host\s"),
            (r"C:\Users\x", r"C:\Users\x"),
            (r"\\host\share", r"\\host\share"),
            (r"\\?\", ""),
            ("/?/x", "/?/x"),
        ] {
            assert_eq!(strip_verbatim(given), want, "{given}");
        }
        if !cfg!(windows) {
            assert_eq!(without_verbatim("//?/x"), "//?/x");
        }
    }

    #[test]
    fn shares_are_classified_by_win32_rules() {
        let unc = |s: &str| Share::Unc(s.to_string());
        for (text, want) in [
            (r"\\github.com\solanabr\x", unc(r"github.com\solanabr")),
            (
                "//registry.npmjs.org/:_authToken",
                unc(r"registry.npmjs.org\:_authtoken"),
            ),
            (r"\\?\UNC\Host\Share\x", unc(r"host\share")),
            (r"\\?\unc\host\share\x", unc(r"host\share")),
            (r"\\.\UNC\host\share\x", unc(r"host\share")),
            ("//?/UnC/host/share", unc(r"host\share")),
            (
                r"\\?\GLOBALROOT\Device\Mup\host\share\x",
                unc(r"host\share"),
            ),
            (r"\\.\globalroot\device\mup\host\share", unc(r"host\share")),
            (r"\\?\GLOBALROOT\Device\HarddiskVolume1\x", Share::Device),
            (r"\\?\GLOBAL\UNC\host\share\x", unc(r"host\share")),
            (r"\\.\Global\UNC\host\share", unc(r"host\share")),
            (
                r"\\?\global\GLOBALROOT\Device\Mup\host\share",
                unc(r"host\share"),
            ),
            (r"\\?\Global\C:\Users\x", Share::Local),
            (r"\\localhost\c$\Users\me", Share::Local),
            (r"\\127.0.0.1\c$\Users\me", Share::Local),
            (r"\\127.1.2.3\c$", Share::Local),
            (r"\\127.evil.com\s", unc(r"127.evil.com\s")),
            (r"\\[::1]\c$", Share::Local),
            (r"\\wsl$\Ubuntu\home\me", Share::Local),
            (r"\\wsl.localhost\Ubuntu\home\me", Share::Local),
            (r"\\?\UNC\localhost\c$\x", Share::Local),
            (r"\\BUILDBOX\c$\x", Share::Local),
            (r"C:\Users\x", Share::Local),
            (r"\\?\C:\Users\x", Share::Local),
            (r"\\?\Volume{1234}\x", Share::Local),
            (r"\\.\pipe\x", Share::Local),
            ("relative/x", Share::Local),
            ("/work/x", Share::Local),
        ] {
            assert_eq!(classify(text, Some("buildbox")), want, "{text}");
        }
    }

    /// What [`glob_with`] finds for `pattern` below `dir`, as `/`-separated paths below `dir`,
    /// with a leading dot matched as the shell does.
    fn found(dir: &Path, pattern: &str) -> Vec<String> {
        let options = glob::MatchOptions {
            case_sensitive: true,
            require_literal_separator: true,
            require_literal_leading_dot: true,
        };
        let pattern = format!(
            "{}/{pattern}",
            glob::Pattern::escape(&dir.to_string_lossy())
        );
        let mut out: Vec<String> = glob_with(&pattern, options)
            .unwrap()
            .filter_map(Result::ok)
            .map(|p| {
                let below = p.strip_prefix(dir).unwrap().to_string_lossy();
                below.replace('\\', "/")
            })
            .collect();
        out.sort();
        out
    }

    #[test]
    fn a_leading_dot_matches_only_a_dot_the_pattern_spells() {
        let dir = std::env::temp_dir().join(format!("sas-glob-dots-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for folder in ["sub", ".hidden"] {
            std::fs::create_dir_all(dir.join(folder)).unwrap();
        }
        for file in [
            ".env",
            ".env.local",
            "a.env",
            "b.txt",
            "sub/c.env",
            "sub/.env.prod",
            ".hidden/x.env",
        ] {
            std::fs::write(dir.join(file), "x").unwrap();
        }
        let cases: [(&str, &[&str]); 8] = [
            (".env*", &[".env", ".env.local"]),
            ("*.env", &["a.env"]),
            ("*", &["a.env", "b.txt", "sub"]),
            ("*/*.env", &["sub/c.env"]),
            ("*/.env*", &["sub/.env.prod"]),
            (".hidden/*.env", &[".hidden/x.env"]),
            ("**/*.env", &["a.env", "sub/c.env"]),
            ("**/.env*", &[".env", ".env.local", "sub/.env.prod"]),
        ];
        let wrong: Vec<String> = cases
            .iter()
            .filter_map(|(pattern, want)| {
                let got = found(&dir, pattern);
                (got != *want).then(|| format!("{pattern}: want {want:?}, got {got:?}"))
            })
            .collect();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    }

    /// A name that is not UTF-8 (any bytes but `/` and NUL on Linux) is passed over, as a name
    /// no pattern matches. macOS file systems refuse such names, so there the test has nothing
    /// to make and ends early.
    #[cfg(unix)]
    #[test]
    fn a_name_that_is_not_utf8_is_passed_over() {
        use std::os::unix::ffi::OsStrExt;

        let dir = std::env::temp_dir().join(format!("sas-glob-bytes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let odd = std::ffi::OsStr::from_bytes(b"caf\xe9.env");
        let made = std::fs::write(dir.join(odd), "x")
            .and_then(|()| std::fs::create_dir(dir.join("sub").join(odd)));
        if let Err(e) = made {
            std::fs::remove_dir_all(&dir).unwrap();
            if cfg!(target_os = "linux") {
                panic!("{e}");
            }
            return;
        }
        for file in ["ok.env", ".env", "sub/x.env"] {
            std::fs::write(dir.join(file), "x").unwrap();
        }
        let got: Vec<Vec<String>> = ["*", "*.env", ".env*", "*/*", "**/*.env"]
            .iter()
            .map(|pattern| found(&dir, pattern))
            .collect();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            got,
            [
                vec!["ok.env", "sub"],
                vec!["ok.env"],
                vec![".env"],
                vec!["sub/x.env"],
                vec!["ok.env", "sub/x.env"],
            ]
        );
    }

    #[cfg(windows)]
    #[test]
    fn unc_paths_are_looked_up_only_on_a_trusted_share() {
        for p in [
            r"\\github.com\solanabr\safe-ai-skill",
            "//registry.npmjs.org/:_authToken",
            r"\\?\UNC\host\share\x",
            r"\\?\unc\host\share\x",
            r"\\.\UNC\host\share\x",
            r"\\?\GLOBALROOT\Device\Mup\host\share\x",
        ] {
            assert!(is_foreign(Path::new(p)), "{p}");
            let err = canonicalize(p).unwrap_err();
            assert!(is_refused(&err), "{p}");
            assert!(glob(&format!("{p}\\*")).is_err(), "{p}");
        }
        trust_share_of(Path::new(r"\\fileserver\proj\repo"));
        assert!(!is_foreign(Path::new(r"\\FILESERVER\Proj\repo\src")));
        assert!(!is_foreign(Path::new(r"\\?\UNC\fileserver\proj\x")));
        assert!(is_foreign(Path::new(r"\\fileserver\other\x")));
        assert!(!is_foreign(Path::new(r"\\localhost\c$\x")));
        assert!(!is_foreign(Path::new(r"C:\Users\x")));
        assert!(!is_foreign(Path::new(r"\\?\C:\Users\x")));
    }
}
