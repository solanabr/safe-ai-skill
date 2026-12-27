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
//! lets a gate pick its unknown-path verdict. A name Windows has no file under (`host:/srv/.env`, the
//! colon in it) is **missing**, `NotFound` like any other name with nothing there ([`names_nothing`]).
//! Off Windows these are the `std::fs` calls they wrap.

use std::borrow::Cow;
use std::cell::RefCell;
use std::fs::{Metadata, ReadDir};
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::SystemTime;

mod forms;

pub(crate) use forms::takes_qualifiers;
pub use forms::{glob_forms, glob_readings};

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

/// Whether the system's error `code` says that no file can have the name asked for: Windows'
/// `ERROR_INVALID_NAME` and `ERROR_BAD_PATHNAME`, for a path on another machine or a URL read as one
/// here (`host:/srv/.env`, `s3://b/.env`). Elsewhere such a name is one like any other.
fn names_nothing(code: Option<i32>, windows: bool) -> bool {
    windows && matches!(code, Some(123 | 161))
}

/// `looked`, with a name no file can have as one that is not there ([`names_nothing`]).
fn or_missing<T>(looked: io::Result<T>) -> io::Result<T> {
    looked.map_err(
        |err| match names_nothing(err.raw_os_error(), cfg!(windows)) {
            true => io::ErrorKind::NotFound.into(),
            false => err,
        },
    )
}

/// [`std::fs::canonicalize`], refusing a foreign share. A local spelling that resolves onto a
/// share (a mapped drive, a symlink) has already reached it, so that share is trusted from then
/// on and the resolved path can be read like the spelling. An entry of a folder the line has listed,
/// and no link, is that folder's place with its name ([`entry_listed`]). Looked up once a line.
pub fn canonicalize(path: impl AsRef<Path>) -> io::Result<PathBuf> {
    let path = path.as_ref();
    if is_foreign(path) {
        return Err(refused(path));
    }
    if is_absent(path) {
        return Err(io::ErrorKind::NotFound.into());
    }
    if let Some((false, Some(real))) = entry_listed(path) {
        return Ok(real);
    }
    let known = LISTINGS.with(|cache| cache.borrow().as_ref()?.real.get(path.as_os_str()).cloned());
    if let Some(real) = known {
        return Ok(real);
    }
    if is_missing(path) {
        return Err(io::ErrorKind::NotFound.into());
    }
    let real = or_missing(std::fs::canonicalize(path)).inspect_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            MISSING.with(|known| {
                if let Some(known) = known.borrow_mut().as_mut() {
                    known.insert(path.into());
                }
            });
        }
    })?;
    imp::trust(&real);
    LISTINGS.with(|cache| {
        if let Some(line) = cache.borrow_mut().as_mut() {
            line.real.insert(path.into(), real.clone());
        }
    });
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
    or_missing(std::fs::metadata(path))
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
    or_missing(std::fs::symlink_metadata(path))
}

/// Whether a link is at `path`, as the line's listing of its folder has it ([`entry_listed`]), else by a
/// lookup.
pub(crate) fn is_link(path: &Path) -> bool {
    match entry_listed(path) {
        Some((link, _)) => link,
        None => symlink_metadata(path).is_ok_and(|meta| meta.is_symlink()),
    }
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
    /// Parts [`landing`] looked up on this thread, each once a call.
    pub static PARTS_LOOKED_UP: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The run's count of lookups for a unit test: each test thread has a run of its own.
    static TEST_RUN_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Most parts [`landing`] looks up for one path: more than a path the kernel takes holds (4096
/// bytes on Linux, three for each `/..`), so past them it fails the path too.
const MAX_PATH_LOOKUPS: usize = 2048;

/// Most links [`landing`] follows for one path, the kernel's own bound on the links of one lookup
/// (40 on Linux, 32 on macOS): past them it fails the path too (`ELOOP`).
const MAX_PATH_LINKS: usize = 40;

/// Most lookups all of one run's walks make together: every `..` a walk steps back from, a folder's
/// too, counted the same however the facts behind it were found. Past them every later path lands
/// where it is not known, at once and with no lookup, and every guard takes that at its worst
/// ([`Landed::over_cap`]): spending them can only add refusals, and the gate finishes long before
/// its deadline. Far above what an everyday line needs.
const MAX_RUN_LOOKUPS: usize = 32_768;

/// Test-only: in a `test-hooks` build, the lookups all of a run's walks may make together in
/// place of [`MAX_RUN_LOOKUPS`], so an end-to-end test spends them with a short line. Never read
/// in a release build.
pub const TEST_RUN_LOOKUPS_ENV: &str = "SAFE_AI_SKILL_TEST_RUN_LOOKUPS";

/// [`MAX_RUN_LOOKUPS`], or in a `test-hooks` build what [`TEST_RUN_LOOKUPS_ENV`] gives.
fn run_budget() -> usize {
    static BUDGET: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *BUDGET.get_or_init(|| {
        #[cfg(feature = "test-hooks")]
        if let Some(lookups) = std::env::var(TEST_RUN_LOOKUPS_ENV)
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
        {
            return lookups;
        }
        MAX_RUN_LOOKUPS
    })
}

/// Lookups this run's walks have made ([`MAX_RUN_LOOKUPS`]).
#[cfg(not(test))]
static RUN_LOOKUPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// This run's count of lookups, before `add` more.
fn run_lookups(add: usize) -> usize {
    #[cfg(not(test))]
    {
        RUN_LOOKUPS.fetch_add(add, std::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(test)]
    TEST_RUN_LOOKUPS.with(|n| n.replace(n.get().saturating_add(add)))
}

/// Takes one lookup from this run's budget; false once it is spent. Another walk of the run that
/// looks up paths (`find -L` reading a tree) spends from it too: a run has one budget.
pub(crate) fn take_lookup() -> bool {
    run_lookups(1) < run_budget()
}

/// Whether this run's walks have made all the lookups they may ([`MAX_RUN_LOOKUPS`]): every path
/// [`landing_of`] is asked for from now on lands where it is not known, over its cap.
pub fn lookups_spent() -> bool {
    run_lookups(0) >= run_budget()
}

/// Gives this test thread's run a spent budget of lookups, or a full one again.
#[cfg(test)]
pub(crate) fn spend_run_lookups(spent: bool) {
    TEST_RUN_LOOKUPS.with(|n| n.set(if spent { run_budget() } else { 0 }));
}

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
    /// (a link among them), a link to what is not there yet, a glob or an expansion left in the
    /// text, a share that is not looked up, or a path past what the kernel takes in one lookup
    /// ([`Landed::over_cap`]). Where the path lands is not known. `tail` is what follows that `..`,
    /// folded as text.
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

/// [`landing`] of a path, with what else its walk found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Landed {
    /// Where the path lands.
    pub landing: Landing,
    /// Where it lands taking a link to what is not there yet from where it points, as once the
    /// line makes that place, where such a link was all that stood in the way: the place as it
    /// is known then, `None` where it is not.
    pub pointed: Option<PathBuf>,
    /// The walk ran past what the kernel takes in one lookup ([`MAX_PATH_LOOKUPS`],
    /// [`MAX_PATH_LINKS`]), or past the run's budget of lookups ([`MAX_RUN_LOOKUPS`]): where the
    /// path lands is not known whatever the line makes, so it is never folded as text.
    pub over_cap: bool,
}

impl Landed {
    /// Where the path lands as far as it is known: the [`Landing::Moved`] place, or
    /// [`Landed::pointed`]; `None` where neither is.
    pub fn place(&self) -> Option<&Path> {
        self.landing.moved().or(self.pointed.as_deref())
    }

    /// [`Landed::place`], owned.
    pub fn into_place(self) -> Option<PathBuf> {
        match self.landing {
            Landing::Moved(path) => Some(path),
            _ => self.pointed,
        }
    }
}

/// Where the absolute `path` lands when each `..` in it is taken as the kernel takes it
/// ([`Landing`]). A link before a `..` is resolved; one to a place that is not there yet is a part
/// that is not there yet; a folder before it gives way to `..` as text. A path with no `..`, a
/// relative one, and any on Windows, whose own `..` is text, are [`Landing::Plain`] with no lookup.
/// Each path has bounds of its own, as the kernel's lookup does: [`landing_of`].
pub fn landing(path: &Path) -> Landing {
    landing_of(path).landing
}

/// [`landing`], with where a link to what is not there yet points and whether the walk ran past
/// its bounds ([`Landed`]): the path's own ([`MAX_PATH_LOOKUPS`], [`MAX_PATH_LINKS`]), or the
/// run's ([`MAX_RUN_LOOKUPS`]), past which every path is over its cap at once. Each path is walked
/// once a run, whichever guard asks, and each part looked up once.
pub fn landing_of(path: &Path) -> Landed {
    use std::path::Component;
    let plain = Landed {
        landing: Landing::Plain,
        pointed: None,
        over_cap: false,
    };
    if cfg!(windows)
        || !path.has_root()
        || !path.components().any(|part| part == Component::ParentDir)
    {
        return plain;
    }
    // Unit tests change the file system between calls; a run of the hook does not.
    #[cfg(test)]
    FACTS.with(|facts| *facts.borrow_mut() = Facts::default());
    // Each path walked once a run, whichever guard asks.
    if let Some(known) = FACTS.with(|facts| facts.borrow().landed.get(path).cloned()) {
        return known;
    }
    let landed = match lookups_spent() {
        true => past_the_budget(path),
        false => walked(path),
    };
    FACTS.with(|facts| {
        facts
            .borrow_mut()
            .landed
            .insert(path.to_path_buf(), landed.clone())
    });
    landed
}

/// [`landing_of`] of `path` once this run's lookups are spent: over its cap, with no lookup.
fn past_the_budget(path: &Path) -> Landed {
    use std::path::Component;
    let mut parts = path.components();
    let _ = parts
        .by_ref()
        .take_while(|part| *part != Component::ParentDir)
        .count();
    Landed {
        landing: Landing::Unknown {
            tail: folded(parts),
        },
        pointed: None,
        over_cap: true,
    }
}

/// [`landing_of`] of `path`, walked.
fn walked(path: &Path) -> Landed {
    let plain = Landed {
        landing: Landing::Plain,
        pointed: None,
        over_cap: false,
    };
    let mut seen = Seen::default();
    let mut strict = Walk::new(&mut seen, false);
    let walked = strict.go(path);
    let (over_cap, dangling) = (strict.over_cap, strict.dangling);
    let tail = match walked {
        Walked::At { out, moved: true } => {
            return Landed {
                landing: Landing::Moved(out),
                ..plain
            }
        }
        Walked::At { .. } => return plain,
        Walked::Unknown { tail } => tail,
    };
    // A link to what is not there yet: also from where it points, within bounds of its own.
    let pointed = match dangling && !over_cap {
        true => match Walk::new(&mut seen, true).go(path) {
            Walked::At { out, .. } => Some(out),
            Walked::Unknown { .. } => None,
        },
        false => None,
    };
    Landed {
        landing: Landing::Unknown { tail },
        pointed,
        over_cap,
    }
}

thread_local! {
    /// What [`landing_of`] found the file system to hold in this run of the hook, each looked up
    /// once for every path's walk: facts, not a budget, so no path's walk spends another's.
    static FACTS: std::cell::RefCell<Facts> = std::cell::RefCell::new(Facts::default());
}

/// See [`FACTS`].
#[derive(Default)]
struct Facts {
    /// What each part before a `..` is.
    parts: std::collections::HashMap<PathBuf, Before>,
    /// What each link holds ([`std::fs::read_link`]).
    targets: std::collections::HashMap<PathBuf, Option<PathBuf>>,
    /// Each path resolved from its deepest part that is there ([`resolved_prefix`]).
    resolved: std::collections::HashMap<PathBuf, PathBuf>,
    /// Where each path [`landing_of`] was asked for lands.
    landed: std::collections::HashMap<PathBuf, Landed>,
    /// Whether each path is a link ([`is_link_once`]).
    links: std::collections::HashMap<PathBuf, bool>,
}

/// What a call of [`landing_of`] worked out within the path's bounds.
#[derive(Default)]
struct Seen {
    /// Where each link to what is not there yet points (`None` while it is worked out).
    points: std::collections::HashMap<PathBuf, Option<PathBuf>>,
}

/// What the part before a `..` is.
#[derive(Clone)]
enum Before {
    /// A folder, or a part the kernel fails on (a file): the `..` gives way as text.
    Folder,
    /// A link to a folder, which the `..` steps back from.
    Link(PathBuf),
    /// A link to what is not there yet.
    Dangling,
    /// Not there, or not looked up.
    Missing,
}

/// One walk of a path for [`landing_of`], within the path's bounds.
struct Walk<'a> {
    seen: &'a mut Seen,
    /// A link to what is not there yet is taken from where it points.
    pointed: bool,
    lookups: usize,
    links: usize,
    over_cap: bool,
    dangling: bool,
}

/// What a [`Walk`] found.
enum Walked {
    /// The place, and whether a link moved it.
    At { out: PathBuf, moved: bool },
    /// A `..` steps back from where it is not known; `tail` follows it, folded as text.
    Unknown { tail: PathBuf },
}

/// How a `..` steps back.
enum Step {
    /// As text: after a folder, or a part the kernel fails on.
    Back,
    /// From where a link leads.
    Link(PathBuf),
    /// From a place that is not known.
    Unknown,
}

impl<'a> Walk<'a> {
    fn new(seen: &'a mut Seen, pointed: bool) -> Self {
        Walk {
            seen,
            pointed,
            lookups: 0,
            links: 0,
            over_cap: false,
            dangling: false,
        }
    }

    fn go(&mut self, path: &Path) -> Walked {
        use std::path::Component;
        let mut out = PathBuf::new();
        let mut moved = false;
        let mut parts = path.components();
        while let Some(part) = parts.next() {
            match part {
                Component::CurDir => {}
                Component::ParentDir => {
                    match self.step(&out) {
                        Step::Back => {}
                        Step::Link(end) => {
                            out = end;
                            moved = true;
                        }
                        Step::Unknown => {
                            return Walked::Unknown {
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
        Walked::At { out, moved }
    }

    /// How a `..` steps back from `path`, the part before it: each costs a lookup, and a link one
    /// of the links too, within the path's bounds, past which the kernel fails the path as well.
    fn step(&mut self, path: &Path) -> Step {
        self.lookups += 1;
        if self.lookups > MAX_PATH_LOOKUPS || !take_lookup() {
            self.over_cap = true;
            return Step::Unknown;
        }
        let known = FACTS.with(|facts| facts.borrow().parts.get(path).cloned());
        let part = match known {
            Some(part) => part,
            None => {
                let part = before_of(path);
                FACTS.with(|facts| {
                    facts
                        .borrow_mut()
                        .parts
                        .insert(path.to_path_buf(), part.clone())
                });
                part
            }
        };
        let real = match part {
            Before::Folder => return Step::Back,
            Before::Missing => return Step::Unknown,
            Before::Link(real) => Some(real),
            Before::Dangling => None,
        };
        self.links += 1;
        if self.links > MAX_PATH_LINKS {
            self.over_cap = true;
            return Step::Unknown;
        }
        match real {
            Some(real) => Step::Link(real),
            None => {
                self.dangling = true;
                match self.pointed.then(|| self.points(path)).flatten() {
                    Some(end) => Step::Link(end),
                    None => Step::Unknown,
                }
            }
        }
    }

    /// Where the link `path`, to what is not there yet, points: its target, taken as the kernel
    /// would once it is there, resolved from its deepest part that is.
    fn points(&mut self, path: &Path) -> Option<PathBuf> {
        if let Some(end) = self.seen.points.get(path) {
            return end.clone();
        }
        // A link that points through itself goes nowhere.
        self.seen.points.insert(path.to_path_buf(), None);
        let known = FACTS.with(|facts| facts.borrow().targets.get(path).cloned());
        let to = match known {
            Some(to) => to,
            None => {
                let to = std::fs::read_link(path).ok();
                FACTS.with(|facts| {
                    facts
                        .borrow_mut()
                        .targets
                        .insert(path.to_path_buf(), to.clone())
                });
                to
            }
        }?;
        let to = match to.has_root() {
            true => to,
            false => path.parent()?.join(to),
        };
        let end = match self.go(&to) {
            Walked::At { out, .. } => Some(resolved_once(&out)),
            Walked::Unknown { .. } => None,
        };
        self.seen.points.insert(path.to_path_buf(), end.clone());
        end
    }
}

/// [`resolved_prefix`] of `path`, once a run ([`FACTS`]).
fn resolved_once(path: &Path) -> PathBuf {
    let known = FACTS.with(|facts| facts.borrow().resolved.get(path).cloned());
    known.unwrap_or_else(|| {
        let resolved = resolved_prefix(path);
        FACTS.with(|facts| {
            facts
                .borrow_mut()
                .resolved
                .insert(path.to_path_buf(), resolved.clone())
        });
        resolved
    })
}

/// What the part `path` before a `..` is ([`Before`]).
fn before_of(path: &Path) -> Before {
    #[cfg(test)]
    PARTS_LOOKED_UP.with(|n| n.set(n.get() + 1));
    let meta = match symlink_metadata(path) {
        Ok(meta) => meta,
        // A file before it: the kernel fails, and the text is judged as before.
        Err(e) if e.kind() == io::ErrorKind::NotADirectory => return Before::Folder,
        Err(_) => return Before::Missing,
    };
    if !meta.file_type().is_symlink() {
        return Before::Folder;
    }
    match canonicalize(path) {
        Ok(real) if is_dir(&real) => Before::Link(real),
        // A link to a file: no `..` follows it.
        Ok(_) => Before::Folder,
        Err(_) => Before::Dangling,
    }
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
    let known = LISTINGS.with(|cache| {
        cache
            .borrow()
            .as_ref()?
            .prefixes
            .get(path.as_os_str())
            .cloned()
    });
    if let Some(real) = known {
        return real;
    }
    let real = prefix_looked_up(path);
    LISTINGS.with(|cache| {
        if let Some(line) = cache.borrow_mut().as_mut() {
            line.prefixes.insert(path.into(), real.clone());
        }
    });
    real
}

fn prefix_looked_up(path: &Path) -> PathBuf {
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
    or_missing(std::fs::read_dir(path))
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

/// Fewest items [`together`] starts threads for, the threads it uses, and the items one takes at a time.
const TOGETHER_FROM: usize = 64;
const TOGETHER_THREADS: usize = 3;
const TOGETHER_ITEMS: usize = 32;

/// What `look` gives for each of `items`, in their order. Many are looked at by several threads at once:
/// three read 32,768 small files about three times faster than one, and eight no faster than three for
/// twice their work. `look` runs on any thread, so it may not use what a thread keeps of its own
/// ([`listed`]). A thread the system does not start is one fewer, and this one always takes part.
pub(crate) fn together<T: Sync, R: Send>(items: &[T], look: impl Fn(&T) -> R + Sync) -> Vec<R> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    if items.len() < TOGETHER_FROM {
        return items.iter().map(look).collect();
    }
    let next = AtomicUsize::new(0);
    let work = || {
        let mut looked: Vec<(usize, Vec<R>)> = Vec::new();
        loop {
            let part = next.fetch_add(1, Ordering::Relaxed);
            let Some(taken) = items.chunks(TOGETHER_ITEMS).nth(part) else {
                return looked;
            };
            looked.push((part, taken.iter().map(&look).collect()));
        }
    };
    let mut looked = std::thread::scope(|scope| {
        let others: Vec<_> = (1..TOGETHER_THREADS)
            .filter_map(|_| std::thread::Builder::new().spawn_scoped(scope, work).ok())
            .collect();
        let mut looked = work();
        for other in others {
            match other.join() {
                Ok(more) => looked.extend(more),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        looked
    });
    looked.sort_unstable_by_key(|(part, _)| *part);
    looked.into_iter().flat_map(|(_, taken)| taken).collect()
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
///
/// Each match is followed by where its links lead when that is elsewhere ([`link_reading`]);
/// [`Paths::matches_only`] leaves them out. A `..` after a wildcard is walked part by part
/// ([`walk_pattern`]). A form the `glob` crate reads otherwise is walked as each pattern it stands
/// for, and a folder by its own name ([`readings_of`]).
pub fn glob_with(pattern: &str, options: glob::MatchOptions) -> Result<Paths, glob::PatternError> {
    let mut walks = readings_of(pattern)
        .into_iter()
        .map(|form| glob_with_one(&form, options));
    let mut paths = match walks.next() {
        Some(first) => first?,
        None => glob_with_one(pattern, options)?,
    };
    for walk in walks {
        paths.then.push_back(walk?);
    }
    Ok(paths)
}

/// The patterns that `pattern` stands for on disk ([`glob_readings`]), and each with the folders in it
/// that have a name with a set in it (`app/[slug]/*`) by that name: such a part may have been in quotes,
/// or come from the folder the command runs in.
fn readings_of(pattern: &str) -> Vec<String> {
    let mut out = glob_readings(pattern, false);
    for at in 0..out.len() {
        out.extend(with_named_sets(&out[at]));
    }
    out
}

/// `pattern` with each folder in it that is there by a name with a set in it (`[slug]`) spelled as that
/// name; `None` when there is none. Below a wildcard no folder is looked for.
fn with_named_sets(pattern: &str) -> Option<String> {
    let (folders, last) = pattern.rsplit_once('/').filter(|(f, _)| f.contains('['))?;
    let mut folder = PathBuf::from("/");
    let mut parts: Vec<Cow<str>> = Vec::new();
    let (mut there, mut any) = (true, false);
    for part in folders.split('/') {
        let named = there && part.contains('[') && symlink_metadata(folder.join(part)).is_ok();
        there &= named || !part.contains(['*', '?', '[']);
        any |= named;
        folder.push(part);
        parts.push(match named {
            true => glob::Pattern::escape(part).into(),
            false => part.into(),
        });
    }
    any.then(|| format!("{}/{last}", parts.join("/")))
}

/// [`glob_with`] of one pattern in the `glob` crate's own reading.
fn glob_with_one(pattern: &str, options: glob::MatchOptions) -> Result<Paths, glob::PatternError> {
    if is_foreign(Path::new(pattern)) {
        return Err(refused_pattern());
    }
    // A `..` after a wildcard: walked part by part, each folder its matches step back to once.
    if steps_back_after_a_wildcard(pattern) {
        glob::Pattern::new(pattern)?;
        let (found, _) = walk_pattern(pattern, options, usize::MAX);
        return Ok(Paths {
            walk: None,
            queue: found.into(),
            dots: None,
            options,
            literal: literal_prefix(pattern),
            readings: true,
            pending: None,
            seen: std::collections::HashSet::new(),
            then: std::collections::VecDeque::new(),
        });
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
        walk: Some(walk),
        queue: std::collections::VecDeque::new(),
        dots,
        options,
        literal: literal_prefix(pattern),
        readings: true,
        pending: None,
        seen: std::collections::HashSet::new(),
        then: std::collections::VecDeque::new(),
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
    /// Non-following file types of the entries, as the listing read them ([`Listed::kind`]).
    /// A failed type lookup keeps its slot so it still counts against the walk's cap.
    kinds: Vec<Option<std::fs::FileType>>,
    /// Whether an entry read so far may be a link: one is, by the type the listing gives, or its
    /// type is not known.
    may_hold_links: bool,
    /// The interpreter falls back to individual lookups after a read error.
    pub(crate) entry_error: bool,
}

impl Listed {
    /// The kind of the entry `names[at]`, not following a link (a link is a link); `None` where
    /// the listing could not tell.
    pub(crate) fn kind(&self, at: usize) -> Option<std::fs::FileType> {
        self.kinds.get(at).copied().flatten()
    }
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
                seen.may_hold_links = true;
                continue;
            };
            let kind = entry.file_type().ok();
            seen.may_hold_links |= kind.is_none_or(|kind| kind.is_symlink());
            seen.kinds.push(kind);
            seen.names.push(entry.file_name());
        }
        if count == MAX_LISTED {
            seen.complete = entries.next().is_none();
            self.rest = None;
        }
    }
}

type Folder = Rc<RefCell<Reading>>;

/// What the listing of a folder tells about each of its entries ([`entry_listed`]).
struct Entries {
    /// The folder's own path, its links resolved.
    real: Option<PathBuf>,
    /// Whether an entry is a link; one whose type the listing could not tell is not here.
    links: std::collections::HashMap<std::ffi::OsString, bool>,
}

#[derive(Default)]
struct LineListings {
    folders: std::collections::HashMap<PathBuf, Folder>,
    entries: std::collections::HashMap<PathBuf, Rc<Entries>>,
    /// Where [`canonicalize`] found each path that is there, and what [`resolved_prefix`] made of each, by
    /// its text: for a file `f` Linux finds nothing at `f/`, though the two compare as the same path.
    real: std::collections::HashMap<std::ffi::OsString, PathBuf>,
    prefixes: std::collections::HashMap<std::ffi::OsString, PathBuf>,
    /// What [`program_once`] was told of a program's name on a search path.
    programs: std::collections::HashMap<(String, std::ffi::OsString), bool>,
    /// What [`root_once`] was told of the folder a session runs in.
    roots: std::collections::HashMap<std::ffi::OsString, Option<PathBuf>>,
    /// What [`text_once`] read, by path and limit.
    texts: std::collections::HashMap<(PathBuf, u64), Option<Rc<str>>>,
    /// What [`below_once`] listed, by folder, with the most entries it was asked for.
    trees: std::collections::HashMap<PathBuf, (usize, Rc<Vec<Below>>)>,
    /// The links [`links_below`] found, by folder; `None` for one of too many entries for a first look
    /// ([`few_links_below`]).
    links: std::collections::HashMap<PathBuf, Option<Rc<Vec<LinkBelow>>>>,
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

/// The text of the regular file at `path`, links followed, of at most `most` bytes: read once a line,
/// however many guards ask. `None` for one that is not there, is larger or is no text.
pub(crate) fn text_once(path: &Path, most: u64) -> Option<Rc<str>> {
    let key = (path.to_path_buf(), most);
    let known = LISTINGS.with(|cache| cache.borrow().as_ref()?.texts.get(&key).cloned());
    if let Some(known) = known {
        return known;
    }
    let read = || {
        use std::io::Read;
        if is_foreign(path) || is_absent(path) {
            return None;
        }
        // Opened without waiting, so a pipe does not hold the hook, and measured once it is open.
        let file = crate::policy::tier::open_regular(path).ok()?;
        if file.metadata().ok()?.len() > most {
            return None;
        }
        let mut text = String::new();
        file.take(most).read_to_string(&mut text).ok()?;
        Some(Rc::from(text))
    };
    let text: Option<Rc<str>> = read();
    LISTINGS.with(|cache| {
        if let Some(line) = cache.borrow_mut().as_mut() {
            line.texts.insert(key, text.clone());
        }
    });
    text
}

/// An entry below a folder ([`below_once`]).
#[derive(Debug)]
pub(crate) struct Below {
    /// Its path from the folder.
    pub(crate) rel: PathBuf,
    /// What the listing says it is.
    pub(crate) file_type: Option<std::fs::FileType>,
}

/// The entries below `folder`, those nearest it first, at least `most` of them if there are that many:
/// listed once a line, however many guards ask and from wherever a finder comes to it.
pub(crate) fn below_once(folder: &Path, most: usize) -> Rc<Vec<Below>> {
    let known = LISTINGS.with(|cache| {
        let cache = cache.borrow();
        let (asked, entries) = cache.as_ref()?.trees.get(folder)?;
        (*asked >= most || entries.len() < *asked).then(|| entries.clone())
    });
    if let Some(known) = known {
        return known;
    }
    let mut out: Vec<Below> = Vec::new();
    let mut folders = std::collections::VecDeque::from([PathBuf::new()]);
    while let Some(at) = folders.pop_front().filter(|_| out.len() < most) {
        let Ok(list) = read_dir(folder.join(&at)) else {
            continue;
        };
        for entry in list.flatten().take(most - out.len()) {
            let rel = at.join(entry.file_name());
            let file_type = entry.file_type().ok();
            if file_type.is_some_and(|t| t.is_dir()) {
                folders.push_back(rel.clone());
            }
            out.push(Below { rel, file_type });
        }
    }
    let entries = Rc::new(out);
    LISTINGS.with(|cache| {
        if let Some(line) = cache.borrow_mut().as_mut() {
            let tree = (most, entries.clone());
            line.trees.insert(folder.to_path_buf(), tree);
        }
    });
    entries
}

/// A link below a folder ([`links_below`]).
#[derive(Debug)]
pub(crate) struct LinkBelow {
    /// Its path from the folder, through the links on the way.
    pub(crate) trail: PathBuf,
    /// Where it leads, resolved, and whether that is a folder.
    pub(crate) real: PathBuf,
    pub(crate) is_dir: bool,
}

/// The links below `folder` that lead somewhere, those in a folder that one leads to among them: walked
/// once a line. `None` when the run's lookups run out first: a lookup for each folder listed and each
/// entry seen.
pub(crate) fn links_below(folder: &Path) -> Option<Rc<Vec<LinkBelow>>> {
    if let Some(Some(known)) = links_known(folder) {
        return Some(known);
    }
    let links = Rc::new(walk_links(folder, take_lookup)?);
    know_links(folder, Some(links.clone()));
    Some(links)
}

/// [`links_below`] for a folder of at most `most` entries, all below it counted; `None` for a larger one,
/// which takes none of the run's lookups.
pub(crate) fn few_links_below(folder: &Path, most: usize) -> Option<Rc<Vec<LinkBelow>>> {
    if let Some(known) = links_known(folder) {
        return known;
    }
    let most = most.min(run_budget().saturating_sub(run_lookups(0)));
    let mut seen = 0;
    let links = walk_links(folder, || {
        seen += 1;
        seen <= most
    });
    let links = links.map(Rc::new);
    if links.is_some() {
        run_lookups(seen);
    }
    know_links(folder, links.clone());
    links
}

fn links_known(folder: &Path) -> Option<Option<Rc<Vec<LinkBelow>>>> {
    LISTINGS.with(|cache| cache.borrow().as_ref()?.links.get(folder).cloned())
}

fn know_links(folder: &Path, links: Option<Rc<Vec<LinkBelow>>>) {
    LISTINGS.with(|cache| {
        if let Some(line) = cache.borrow_mut().as_mut() {
            line.links.insert(folder.to_path_buf(), links);
        }
    });
}

/// The links below `folder` ([`links_below`]), `None` once `take` refuses the next folder or entry.
fn walk_links(folder: &Path, mut take: impl FnMut() -> bool) -> Option<Vec<LinkBelow>> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::from([folder.to_path_buf()]);
    let mut folders = vec![(folder.to_path_buf(), PathBuf::new())];
    while let Some((folder, trail)) = folders.pop() {
        if !take() {
            return None;
        }
        let Ok(list) = read_dir(&folder) else {
            continue;
        };
        for entry in list.flatten() {
            if !take() {
                return None;
            }
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            let trail = trail.join(entry.file_name());
            if file_type.is_dir() {
                folders.push((entry.path(), trail));
                continue;
            }
            if !file_type.is_symlink() {
                continue;
            }
            let Ok(real) = canonicalize(entry.path()) else {
                continue;
            };
            let is_dir = is_dir(&real);
            if is_dir && seen.insert(real.clone()) {
                folders.push((real.clone(), trail.clone()));
            }
            out.push(LinkBelow {
                trail,
                real,
                is_dir,
            });
        }
    }
    Some(out)
}

/// The root of the session in `cwd` that `look` finds, asked once a line: each guard asks it for each of the
/// line's statements, and the answer looks through every folder above it.
pub(crate) fn root_once(cwd: &Path, look: impl FnOnce() -> Option<PathBuf>) -> Option<PathBuf> {
    let known = LISTINGS.with(|cache| cache.borrow().as_ref()?.roots.get(cwd.as_os_str()).cloned());
    if let Some(known) = known {
        return known;
    }
    let root = look();
    LISTINGS.with(|cache| {
        if let Some(line) = cache.borrow_mut().as_mut() {
            line.roots.insert(cwd.into(), root.clone());
        }
    });
    root
}

/// What `look` says of the program `name` that the search path `path` leads to, asked once a line: each
/// guard asks it of each of the line's commands, and the answer reads every folder of the path.
pub(crate) fn program_once(
    name: &str,
    path: &std::ffi::OsStr,
    look: impl FnOnce() -> bool,
) -> bool {
    let key = (name.to_string(), path.to_os_string());
    let known = LISTINGS.with(|cache| cache.borrow().as_ref()?.programs.get(&key).copied());
    if let Some(known) = known {
        return known;
    }
    let told = look();
    LISTINGS.with(|cache| {
        if let Some(line) = cache.borrow_mut().as_mut() {
            line.programs.insert(key, told);
        }
    });
    told
}

thread_local! {
    /// The paths [`canonicalize`] found nothing at while a [`Judging`] lives.
    static MISSING: RefCell<Option<std::collections::HashSet<std::ffi::OsString>>> =
        const { RefCell::new(None) };
}

/// Whether nothing was at `path`, or at the folder it is in, when the guards looked before.
fn is_missing(path: &Path) -> bool {
    MISSING.with(|known| {
        let known = known.borrow();
        known.as_ref().is_some_and(|known| {
            let holds = |path: &Path| known.contains(path.as_os_str());
            !known.is_empty() && (holds(path) || path.parent().is_some_and(holds))
        })
    })
}

/// While it lives, the guards judge a line and write nothing: a path that is not there is looked for once.
/// Entered while another lives, it keeps that one.
pub(crate) struct Judging(bool);

impl Judging {
    pub(crate) fn enter() -> Judging {
        Judging(MISSING.with(|known| {
            let mut known = known.borrow_mut();
            let first = known.is_none();
            known.get_or_insert_with(Default::default);
            first
        }))
    }
}

impl Drop for Judging {
    fn drop(&mut self) {
        if self.0 {
            MISSING.with(|known| *known.borrow_mut() = None);
        }
    }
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

/// Whether the entry `path` names is a link, and its place with the links on the way resolved, from the
/// listing the line has made of its folder: a check of each of the thousands of files a pattern matches
/// then needs no lookup of its own. `None` where the line has not listed that folder to its end, or
/// `path` is not spelled as the entry is: another case, a slash or `/.` after it, which asks for a
/// folder.
fn entry_listed(path: &Path) -> Option<(bool, Option<PathBuf>)> {
    let (dir, name) = (path.parent()?, path.file_name()?);
    let spelled = path.as_os_str().as_encoded_bytes();
    if !spelled.ends_with(name.as_encoded_bytes()) {
        return None;
    }
    let entries = LISTINGS.with(|cache| {
        let cache = cache.borrow();
        let line = cache.as_ref()?;
        let known = line.entries.get(dir).cloned();
        known
            .map(Ok)
            .or_else(|| line.folders.get(dir).cloned().map(Err))
    })?;
    let entries = match entries {
        Ok(entries) => entries,
        Err(folder) => {
            let read = folder.borrow();
            if read.rest.is_some() {
                return None;
            }
            let kinds = read.seen.names.iter().zip(&read.seen.kinds);
            let entries = Rc::new(Entries {
                real: canonicalize(dir).ok(),
                links: kinds
                    .filter_map(|(name, kind)| Some((name.clone(), (*kind)?.is_symlink())))
                    .collect(),
            });
            LISTINGS.with(|cache| {
                if let Some(line) = cache.borrow_mut().as_mut() {
                    line.entries.insert(dir.to_path_buf(), entries.clone());
                }
            });
            entries
        }
    };
    let link = *entries.links.get(name)?;
    Some((link, entries.real.as_ref().map(|real| real.join(name))))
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
/// with the default options), each match followed by where its links lead when that is elsewhere
/// ([`with_link_readings`]), and whether that is all of it. An absolute pattern with a wildcard in
/// its last part only is matched in the folder [`listed`] reads, which a folder with more than
/// [`MAX_LISTED`] entries leaves incomplete; any other is walked by [`glob_with`], all of it.
pub fn expand(
    pattern: &str,
    options: glob::MatchOptions,
) -> Result<(Vec<PathBuf>, bool), glob::PatternError> {
    expand_first(pattern, options, usize::MAX)
}

/// The first `limit` matches in [`expand`] order, each followed by where its links lead. The result
/// is complete only if the whole folder was listed and no matches were omitted.
pub fn expand_first(
    pattern: &str,
    options: glob::MatchOptions,
    limit: usize,
) -> Result<(Vec<PathBuf>, bool), glob::PatternError> {
    each_form(pattern, limit, |form, left| {
        let (found, complete) = expand_matched_one(form, options, left)?;
        Ok((with_link_readings(found, form), complete))
    })
}

/// [`expand_first`] as matched only, with no link readings: for a caller that resolves each match
/// itself, or knows its command does not follow a link at the end (`rm`).
pub fn expand_matched(
    pattern: &str,
    options: glob::MatchOptions,
    limit: usize,
) -> Result<(Vec<PathBuf>, bool), glob::PatternError> {
    each_form(pattern, limit, |form, left| {
        expand_matched_one(form, options, left)
    })
}

/// What `expand` finds for each pattern `pattern` stands for ([`readings_of`]), at most `limit`
/// matches of them all, each once; whether that is all of it.
fn each_form(
    pattern: &str,
    limit: usize,
    expand: impl Fn(&str, usize) -> Result<(Vec<PathBuf>, bool), glob::PatternError>,
) -> Result<(Vec<PathBuf>, bool), glob::PatternError> {
    let forms = readings_of(pattern);
    if let [form] = forms.as_slice() {
        return expand(form, limit);
    }
    let mut found: Vec<PathBuf> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut complete = true;
    for form in &forms {
        let Some(left) = limit.checked_sub(found.len()).filter(|&left| left > 0) else {
            complete = false;
            break;
        };
        let (more, all) = expand(form, left)?;
        complete &= all;
        found.extend(more.into_iter().filter(|path| seen.insert(path.clone())));
    }
    Ok((found, complete))
}

/// [`expand_matched`] of one pattern in the `glob` crate's own reading.
fn expand_matched_one(
    pattern: &str,
    options: glob::MatchOptions,
    limit: usize,
) -> Result<(Vec<PathBuf>, bool), glob::PatternError> {
    let Some((dir, last)) = last_part(pattern) else {
        // A `..` after a wildcard: walked part by part, each folder its matches step back to once.
        if steps_back_after_a_wildcard(pattern) {
            if is_foreign(Path::new(pattern)) {
                return Err(refused_pattern());
            }
            glob::Pattern::new(pattern)?;
            let (mut found, complete) = walk_pattern(pattern, options, usize::MAX);
            let complete = complete && found.len() <= limit;
            found.sort_unstable();
            found.truncate(limit);
            return Ok((found, complete));
        }
        let mut walk = glob_with_one(pattern, options)?;
        let mut found = Vec::new();
        while found.len() < limit {
            let Some(next) = walk.next_match() else {
                break;
            };
            found.extend(next.ok());
        }
        let complete = walk.next_match().is_none();
        return Ok((found, complete));
    };
    if is_foreign(Path::new(pattern)) {
        return Err(refused_pattern());
    }
    let part = glob::Pattern::new(last)?;
    // One separator throughout, as the walk's own paths have it.
    let dir: PathBuf = Path::new(dir).components().collect();
    let Some(listed) = listed(&dir) else {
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

/// Where a path a pattern matched leads when a part of it the pattern matched, or one after it, is
/// a link, as a spelled path's own reading has it: where the kernel takes a `..` in it
/// ([`landing_of`]), else resolved from its deepest part that is there. `literal` is the part of
/// the pattern before its first wildcard, whose links are as spelled. `None` where the path leads
/// to itself.
pub fn link_reading(path: &Path, literal: &Path) -> Option<PathBuf> {
    use std::path::Component;
    if path.components().any(|part| part == Component::ParentDir) {
        return landing_of(path).into_place().filter(|real| real != path);
    }
    let mut matched = path
        .ancestors()
        .take_while(|part| part.starts_with(literal) && *part != literal);
    if !matched.any(is_link_once) {
        return None;
    }
    let real = resolved_once(path);
    (real != path).then_some(real)
}

/// Whether this line has listed the folder `dir` and none of the entries it read there is a link, by the
/// types the listing gives.
pub(crate) fn listed_without_links(dir: &Path) -> bool {
    LISTINGS.with(|cache| {
        let cache = cache.borrow();
        let folder = cache.as_ref().and_then(|cache| cache.folders.get(dir));
        folder.is_some_and(|folder| !folder.borrow().seen.may_hold_links)
    })
}

/// The paths `found` that `pattern` matched, each followed by its [`link_reading`] where that is
/// elsewhere, each once.
pub fn with_link_readings(found: Vec<PathBuf>, pattern: &str) -> Vec<PathBuf> {
    // A pattern with a wildcard in its last part only, over a folder this line has listed whose
    // entries hold no link by the types the listing gives: no match leads elsewhere, and none needs
    // a lookup of its own (tens of thousands of files in an archive's sources).
    if last_part(pattern).is_some_and(|(dir, _)| listed_without_links(Path::new(dir))) {
        return found;
    }
    let literal = literal_prefix(pattern);
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(found.len());
    for path in found {
        let real = link_reading(&path, &literal);
        for path in std::iter::once(path).chain(real) {
            if seen.insert(path.clone()) {
                out.push(path);
            }
        }
    }
    out
}

/// The parts of `pattern` before its first part with a wildcard.
pub fn literal_prefix(pattern: &str) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for part in Path::new(pattern).components() {
        if let Component::Normal(name) = part {
            if name.to_string_lossy().contains(['*', '?', '[']) {
                break;
            }
        }
        out.push(part.as_os_str());
    }
    out
}

/// Whether `path` is a link, looked up once a run ([`FACTS`]).
fn is_link_once(path: &Path) -> bool {
    let known = FACTS.with(|facts| facts.borrow().links.get(path).copied());
    known.unwrap_or_else(|| {
        let link = symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
        FACTS.with(|facts| facts.borrow_mut().links.insert(path.to_path_buf(), link));
        link
    })
}

/// Whether `pattern` has a `..` after a part with a wildcard, and no `**`: [`walk_pattern`] takes
/// it, each folder its matches step back to once, where the `glob` crate's walk would look up
/// each match's path again for every part after it.
fn steps_back_after_a_wildcard(pattern: &str) -> bool {
    let mut wild = false;
    for part in pattern.split('/') {
        match part {
            "**" => return false,
            ".." if wild => return true,
            _ => wild |= part.contains(['*', '?', '[']),
        }
    }
    false
}

/// What the absolute `pattern` matches, walked part by part as the shell expands it: a wildcard
/// part matched in each folder's listing ([`listed`]), and a `..` stepped back from each folder
/// found both as the text folds and where the kernel takes it ([`landing_of`]), each folder once.
/// Whether every folder was listed in full.
fn walk_pattern(pattern: &str, options: glob::MatchOptions, limit: usize) -> (Vec<PathBuf>, bool) {
    use std::path::Component;
    let path = Path::new(pattern);
    if !path.has_root() {
        return (Vec::new(), true);
    }
    let matching = glob::MatchOptions {
        require_literal_leading_dot: false,
        ..options
    };
    let mut found = vec![PathBuf::new()];
    let mut complete = true;
    // Whether the paths are entries just listed, which are there without a look.
    let mut listed_last = false;
    for part in path.components() {
        let name = match part {
            Component::Normal(name) => name.to_string_lossy().into_owned(),
            Component::CurDir => continue,
            Component::ParentDir => {
                let moved: Vec<PathBuf> = found
                    .iter()
                    .filter_map(|p| landing_of(&p.join("..")).into_place())
                    .collect();
                for p in &mut found {
                    p.pop();
                }
                found.extend(moved);
                let mut seen = std::collections::HashSet::new();
                found.retain(|p| seen.insert(p.clone()));
                listed_last = false;
                continue;
            }
            root => {
                found.iter_mut().for_each(|p| p.push(root.as_os_str()));
                continue;
            }
        };
        if !name.contains(['*', '?', '[']) {
            found.iter_mut().for_each(|p| p.push(&name));
            listed_last = false;
            continue;
        }
        let Ok(part) = glob::Pattern::new(&name) else {
            return (Vec::new(), true);
        };
        let mut next = Vec::new();
        for dir in &found {
            let Some(listed) = listed(dir) else {
                continue;
            };
            complete &= listed.complete;
            for entry in &listed.names {
                let entry = entry.to_string_lossy();
                let hidden = entry.starts_with('.') && !name.starts_with('.');
                if !(options.require_literal_leading_dot && hidden)
                    && part.matches_with(&entry, matching)
                {
                    next.push(dir.join(entry.as_ref()));
                }
            }
            if next.len() > limit {
                complete = false;
                break;
            }
        }
        found = next;
        listed_last = true;
    }
    if !listed_last {
        found.retain(|p| symlink_metadata(p).is_ok());
    }
    (found, complete)
}

/// The folder and the last part of `pattern`, when it is absolute, only its last part has a
/// wildcard (not `**`, and no leading dot, which the walk matches with `.` and `..`), and its folder
/// is spelled plainly (no `.`, `..` or empty part); `None` for any other.
pub(crate) fn last_part(pattern: &str) -> Option<(&str, &str)> {
    last_part_on(pattern, cfg!(windows))
}

/// [`last_part`] as it reads on Windows (`windows`) or elsewhere, so a test on any system reaches both.
/// On Windows an absolute pattern starts with a drive (`C:\x\*.txt`), and `/` and `\` both end a part.
fn last_part_on(pattern: &str, windows: bool) -> Option<(&str, &str)> {
    let ends = |c: char| c == '/' || (windows && c == '\\');
    let root = match (windows, pattern.as_bytes()) {
        (false, [b'/', ..]) => 1,
        (true, [drive, b':', b'/' | b'\\', ..]) if drive.is_ascii_alphabetic() => 3,
        _ => return None,
    };
    let at = pattern.rfind(ends)?;
    let (folder, last) = (pattern.get(..at.max(root))?, pattern.get(at + 1..)?);
    let wild = |text: &str| text.contains(['*', '?', '[']);
    let plain = |part: &str| !part.is_empty() && part != "." && part != "..";
    let inside = folder.get(root..).filter(|parts| !parts.is_empty());
    let folder_plain = inside.is_none_or(|parts| parts.split(ends).all(plain));
    let last_ok = wild(last) && !last.contains("**") && !last.starts_with('.');
    (folder_plain && !wild(folder) && last_ok).then_some((folder, last))
}

/// What [`glob_with`] finds.
pub struct Paths {
    /// The walk of a pattern the `glob` crate takes, or `None` where [`walk_pattern`] found it all.
    walk: Option<glob::Paths>,
    /// What [`walk_pattern`] found.
    queue: std::collections::VecDeque<PathBuf>,
    /// The pattern's parts, when a leading dot must be spelled.
    dots: Option<Vec<Part>>,
    options: glob::MatchOptions,
    /// The pattern's part before its first wildcard ([`literal_prefix`]).
    literal: PathBuf,
    /// Whether each match is followed by its [`link_reading`].
    readings: bool,
    /// The last match's [`link_reading`], given next.
    pending: Option<PathBuf>,
    /// What has been given, so each path comes once.
    seen: std::collections::HashSet<PathBuf>,
    /// The walks of the pattern's other forms ([`readings_of`]), each taken up when the one before
    /// ends.
    then: std::collections::VecDeque<Paths>,
}

impl Paths {
    /// The matches only, with no link readings: for a caller that filters them first and then
    /// adds the readings of those it keeps ([`with_link_readings`]).
    pub fn matches_only(mut self) -> Paths {
        self.readings = false;
        self
    }

    /// The next match of the walk, with a leading dot only where the pattern spells it; past its
    /// end, of the next form's walk.
    fn next_match(&mut self) -> Option<glob::GlobResult> {
        loop {
            if let Some(found) = self.walk_match() {
                return Some(found);
            }
            let next = self.then.pop_front()?;
            self.walk = next.walk;
            self.queue = next.queue;
            self.dots = next.dots;
            self.literal = next.literal;
        }
    }

    /// [`Paths::next_match`] of this form's walk.
    fn walk_match(&mut self) -> Option<glob::GlobResult> {
        if let Some(path) = self.queue.pop_front() {
            return Some(Ok(path));
        }
        let walk = self.walk.as_mut()?;
        loop {
            let found = walk.next()?;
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

impl Iterator for Paths {
    type Item = glob::GlobResult;

    /// Each match, then where its links lead when that is elsewhere.
    fn next(&mut self) -> Option<glob::GlobResult> {
        if let Some(real) = self.pending.take() {
            return Some(Ok(real));
        }
        loop {
            let found = self.next_match()?;
            let Ok(path) = found else {
                return Some(found);
            };
            if !self.seen.insert(path.clone()) {
                continue;
            }
            if self.readings {
                self.pending = link_reading(&path, &self.literal)
                    .filter(|real| self.seen.insert(real.clone()));
            }
            return Some(Ok(path));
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

/// The path a `file:` address names, `rest` what follows its scheme: `/home/u/x` of
/// `//localhost/home/u/x`. curl, wget, git and the calls of Python and Node open it on this machine, whatever host
/// stands there, or refuse the address; on Windows another machine's name is a share, which stays.
pub(crate) fn file_address_path(rest: &str) -> &str {
    let computer = cfg!(windows).then(|| std::env::var("COMPUTERNAME").ok());
    file_address_path_on(rest, cfg!(windows), computer.flatten().as_deref())
}

/// [`file_address_path`] as it reads on Windows (`windows`) or elsewhere, so a test on any system reaches both.
fn file_address_path_on<'a>(rest: &'a str, windows: bool, computer: Option<&str>) -> &'a str {
    let Some(from_host) = rest.strip_prefix("//") else {
        return rest;
    };
    // `~` is the home as the reader of code spells it, and an expansion may be the path.
    if from_host.starts_with('~') {
        return from_host;
    }
    let Some(end) = from_host.find(['/', '$', '`']).filter(|end| *end > 0) else {
        return rest;
    };
    let (host, path) = from_host.split_at(end);
    let host = host.to_lowercase();
    match windows && (host.starts_with("wsl") || !is_this_machine(&host, computer)) {
        true => rest,
        false => path,
    }
}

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

    /// A pattern with a wildcard in its last part only is matched in one listing of its folder, on Windows
    /// too, where a drive leads it and both separators end a part.
    #[test]
    fn a_patterns_folder_and_last_part_are_told_on_each_system() {
        for (pattern, unix, windows) in [
            ("/a/b/*.txt", Some(("/a/b", "*.txt")), None),
            ("/*.txt", Some(("/", "*.txt")), None),
            ("C:/a/*.txt", None, Some(("C:/a", "*.txt"))),
            (r"C:\a\b/*.txt", None, Some((r"C:\a\b", "*.txt"))),
            (r"C:\a\f?", None, Some((r"C:\a", "f?"))),
            (r"C:\*", None, Some((r"C:\", "*"))),
            (r"/a\b/*", Some((r"/a\b", "*")), None),
            ("C:*.txt", None, None),
            (r"\\?\C:\a\*.txt", None, None),
            (r"\\host\share\*.txt", None, None),
            (r"C:\a\..\*.txt", None, None),
            (r"C:\a\\*.txt", None, None),
            (r"C:\a*\*.txt", None, None),
            ("/a/../*.txt", None, None),
            ("/a//*.txt", None, None),
            ("/a/**", None, None),
            ("/a/.*", None, None),
            ("a/*.txt", None, None),
        ] {
            assert_eq!(last_part_on(pattern, false), unix, "{pattern}");
            assert_eq!(last_part_on(pattern, true), windows, "{pattern}");
        }
    }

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

    /// A file is read once while a listing lives, and each time where none does; one that is not there, too
    /// large, no text or no file has none.
    #[test]
    fn a_files_text_is_read_once_a_line() {
        let dir = folder("text-once");
        let file = dir.join("names.txt");
        std::fs::write(&file, "app\n").unwrap();
        std::fs::write(dir.join("binary"), [0xff, 0xfe]).unwrap();
        let text = |path: &Path, most| text_once(path, most).map(|text| text.to_string());
        for _ in 0..2 {
            let _listings = Listings::enter();
            assert_eq!(text(&file, 100).as_deref(), Some("app\n"));
            std::fs::write(&file, "site\n").unwrap();
            assert_eq!(text(&file, 100).as_deref(), Some("app\n"));
            assert_eq!(text(&file, 2), None);
            std::fs::write(&file, "app\n").unwrap();
        }
        std::fs::write(&file, "site\n").unwrap();
        assert_eq!(text(&file, 100).as_deref(), Some("site\n"));
        for name in ["none", "binary", "."] {
            assert_eq!(text(&dir.join(name), 100), None, "{name}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A path is resolved once while a listing lives, and each time where none does; one that is not there is
    /// looked for again, and one with a slash after a file's name gets its own answer.
    #[cfg(unix)]
    #[test]
    fn a_path_is_resolved_once_a_line() {
        let dir = canonicalize(folder("real-once")).unwrap();
        for name in ["one", "two"] {
            std::fs::create_dir(dir.join(name)).unwrap();
        }
        std::fs::write(dir.join("f"), "").unwrap();
        let link = dir.join("link");
        let point = |to: &str| {
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(to, &link).unwrap();
        };
        point("one");
        let slash = canonicalize(dir.join("f/")).ok();
        {
            let _listings = Listings::enter();
            assert_eq!(canonicalize(&link).unwrap(), dir.join("one"));
            assert_eq!(resolved_prefix(&link.join("x")), dir.join("one/x"));
            assert!(canonicalize(dir.join("f")).is_ok());
            assert_eq!(canonicalize(dir.join("f/")).ok(), slash);
            assert!(canonicalize(dir.join("new")).is_err());
            point("two");
            std::fs::write(dir.join("new"), "").unwrap();
            assert_eq!(canonicalize(&link).unwrap(), dir.join("one"));
            assert_eq!(resolved_prefix(&link.join("x")), dir.join("one/x"));
            assert!(canonicalize(dir.join("new")).is_ok());
        }
        assert_eq!(canonicalize(&link).unwrap(), dir.join("two"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What is not there is looked for once while the guards judge, and what is below it; again after.
    #[test]
    fn what_is_not_there_is_looked_for_once_while_a_line_is_judged() {
        let dir = canonicalize(folder("missing")).unwrap();
        let (new, below) = (dir.join("new"), dir.join("new/below"));
        {
            let _judging = Judging::enter();
            assert!(canonicalize(&new).is_err());
            std::fs::create_dir_all(&below).unwrap();
            {
                let _inner = Judging::enter();
                assert!(canonicalize(&new).is_err() && canonicalize(&below).is_err());
            }
            assert!(canonicalize(&new).is_err());
            assert_eq!(canonicalize(&dir).unwrap(), dir);
        }
        assert_eq!(canonicalize(&below).unwrap(), below);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A session's root is looked for once while a listing lives, also where there is none, and each time
    /// where none does.
    #[test]
    fn a_sessions_root_is_looked_for_once_a_line() {
        let looks = std::cell::Cell::new(0);
        let ask = |cwd: &str, root: Option<&str>| {
            root_once(Path::new(cwd), || {
                looks.set(looks.get() + 1);
                root.map(PathBuf::from)
            })
        };
        {
            let _listings = Listings::enter();
            for _ in 0..2 {
                assert_eq!(ask("/a/b", Some("/a")), Some(PathBuf::from("/a")));
                assert_eq!(ask("/c", None), None);
            }
            assert_eq!(looks.replace(0), 2);
        }
        assert_eq!(ask("/a/b", None), None);
        assert_eq!(looks.get(), 1);
    }

    /// A program is looked up once while a listing lives, again for another name or search path, and each
    /// time where none does.
    #[test]
    fn a_program_is_looked_up_once_a_line() {
        let looks = std::cell::Cell::new(0);
        let ask = |name: &str, path: &str, answer: bool| {
            program_once(name, std::ffi::OsStr::new(path), || {
                looks.set(looks.get() + 1);
                answer
            })
        };
        assert!(ask("rm", "/bin", true) && !ask("rm", "/bin", false));
        assert_eq!(looks.replace(0), 2);
        {
            let _listings = Listings::enter();
            assert!(ask("rm", "/bin", true) && ask("rm", "/bin", false));
            assert!(!ask("cp", "/bin", false) && !ask("rm", "/tmp:/bin", false));
            assert_eq!(looks.replace(0), 3);
        }
        assert!(!ask("rm", "/bin", false));
        assert_eq!(looks.get(), 1);
    }

    /// A tree is listed once a line, those nearest its folder first; and the links below a folder are
    /// walked once, a first look at a larger one taking none of the run's lookups.
    #[cfg(unix)]
    #[test]
    fn what_is_below_a_folder_is_listed_once_a_line() {
        let dir = std::env::temp_dir().join(format!("localfs-below-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("a/b")).unwrap();
        std::fs::create_dir_all(dir.join("else")).unwrap();
        for file in ["a/1", "a/b/2", "a/b/3", "else/4"] {
            std::fs::write(dir.join(file), "").unwrap();
        }
        std::os::unix::fs::symlink("../../else", dir.join("a/b/link")).unwrap();
        let tree = dir.join("a");
        let _listings = Listings::enter();
        let reads = |run: &dyn Fn()| {
            let before = DIRS_READ.with(std::cell::Cell::get);
            run();
            DIRS_READ.with(std::cell::Cell::get) - before
        };
        let names = |most: usize| {
            let below = below_once(&tree, most);
            let names = below.iter().take(most).map(|entry| entry.rel.clone());
            names.collect::<Vec<PathBuf>>()
        };
        assert_eq!(reads(&|| assert_eq!(names(2).len(), 2)), 1);
        assert_eq!(reads(&|| assert_eq!(names(100).len(), 5)), 2);
        assert_eq!(reads(&|| assert_eq!(names(3).len(), 3)), 0);
        let nearest = [Path::new("1"), Path::new("b")];
        assert!(names(2)
            .iter()
            .all(|name| nearest.contains(&name.as_path())));

        spend_run_lookups(false);
        let spent = || run_lookups(0);
        assert!(few_links_below(&tree, 3).is_none());
        assert_eq!((spent(), few_links_below(&tree, 100).is_none()), (0, true));
        let links = links_below(&tree).unwrap();
        assert_eq!(links[0].trail, Path::new("b/link"));
        assert!(links[0].is_dir && links[0].real.ends_with("else"));
        // Three folders, one through the link, and six entries.
        assert_eq!((links.len(), spent()), (1, 9));
        assert_eq!(reads(&|| assert!(few_links_below(&tree, 3).is_some())), 0);
        assert_eq!(few_links_below(&dir.join("else"), 2).unwrap().len(), 0);
        assert_eq!(spent(), 11);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What the line's listing tells of an entry is what a lookup of it does, with and without one: a
    /// file, a folder, links to both, a name in another case, one that is not there, a slash or `/.`
    /// after a name, and a folder named through a link.
    #[cfg(unix)]
    #[test]
    fn an_entry_of_a_listed_folder_is_told_as_a_lookup_tells_it() {
        let dir = folder("entry");
        std::fs::create_dir_all(dir.join("real/sub")).unwrap();
        std::fs::write(dir.join("real/file.txt"), "x").unwrap();
        for (to, link) in [
            ("file.txt", "to-file"),
            ("sub", "to-sub"),
            ("gone", "to-gone"),
        ] {
            std::os::unix::fs::symlink(to, dir.join("real").join(link)).unwrap();
        }
        std::os::unix::fs::symlink("real", dir.join("through")).unwrap();
        let names = [
            "file.txt",
            "FILE.txt",
            "sub",
            "to-file",
            "to-sub",
            "to-gone",
            "none",
            "file.txt/",
            "file.txt/.",
            "sub/",
            "sub/.",
            "to-sub/",
            "to-sub/.",
            "to-file/",
            ".",
            "..",
            "sub/..",
        ];
        let _listings = Listings::enter();
        for at in ["real", "through"] {
            let at = dir.join(at);
            assert_eq!(listed(&at).unwrap().names.len(), 5);
            assert!(!entry_listed(&at.join("file.txt")).unwrap().0);
            assert!(entry_listed(&at.join("to-file")).unwrap().0);
            for name in names {
                let path = PathBuf::from(format!("{}/{name}", at.display()));
                assert_eq!(
                    canonicalize(&path).ok(),
                    std::fs::canonicalize(&path).ok(),
                    "{}",
                    path.display()
                );
                let link = std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_symlink());
                assert_eq!(is_link(&path), link, "{}", path.display());
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Many items are looked at by several threads and few by none; both give a result for each, in
    /// their order.
    #[test]
    fn what_is_looked_at_together_comes_in_order() {
        for count in [0, 1, TOGETHER_FROM - 1, TOGETHER_FROM, 1000, 1025] {
            let items: Vec<usize> = (0..count).collect();
            let doubled: Vec<usize> = items.iter().map(|n| n * 2).collect();
            assert_eq!(together(&items, |n| n * 2), doubled, "{count}");
        }
    }

    /// Links planted to point through each other (`L0` to `L1/../` many times over, and so on, the
    /// last one at nothing) cost a lookup or two each for a path (as spelled, and resolved),
    /// however often the path goes through them: a link to what is not there is a part that is not
    /// there, and where it points is worked out once.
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
        assert!(
            seen.iter().all(|((depth, _), n, _)| *n <= 2 * depth + 1),
            "{seen:?}"
        );
        assert!(seen.iter().all(|(_, _, unknown)| *unknown), "{seen:?}");
    }

    /// Each path has bounds of its own: a `..` after a folder costs a lookup, two thousand of them
    /// before a link's `..` are within them, and past them where the path lands is not known, as
    /// the kernel fails it too. No path spends another's.
    #[cfg(unix)]
    #[test]
    fn each_path_has_bounds_of_its_own() {
        let dir = folder("path-bounds");
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
        let path = dir.join("link/../x");
        let within = dir.join("real/../".repeat(2000) + "link/../x");
        assert_eq!(landing(&within).moved(), landing(&path).moved());
        let past = landing_of(&dir.join("real/../".repeat(MAX_PATH_LOOKUPS) + "link/../x"));
        assert!(past.landing.is_unknown() && past.over_cap, "{past:?}");
        // Another path is walked within its own bounds.
        assert!(landing(&path).moved().is_some());
        assert!(!landing_of(&path).over_cap);
        // A path with no `..` needs no lookup.
        assert_eq!(landing(&dir.join("link/x")), Landing::Plain);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// One run's walks make at most [`MAX_RUN_LOOKUPS`] lookups together: once they are spent,
    /// every later path lands over its cap at once, a folder's `..` too, with no lookup.
    #[cfg(unix)]
    #[test]
    fn a_run_has_a_budget_of_lookups_in_all() {
        let dir = folder("run-budget");
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
        spend_run_lookups(false);
        assert!(landing(&dir.join("link/../x")).moved().is_some());
        assert!(!lookups_spent());
        spend_run_lookups(true);
        assert!(lookups_spent());
        let before = PARTS_LOOKED_UP.with(std::cell::Cell::get);
        let past = landing_of(&dir.join("real/../x"));
        assert_eq!(PARTS_LOOKED_UP.with(std::cell::Cell::get), before);
        assert!(past.over_cap && past.pointed.is_none(), "{past:?}");
        assert_eq!(
            past.landing,
            Landing::Unknown {
                tail: PathBuf::from("x")
            }
        );
        spend_run_lookups(false);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// One path follows at most [`MAX_PATH_LINKS`] links, as the kernel does: past them it fails
    /// the path too, so where it lands is not known.
    #[cfg(unix)]
    #[test]
    fn a_path_follows_as_many_links_as_the_kernel() {
        let dir = folder("path-links");
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
        let steps = |n: usize| dir.join("link/../".repeat(n) + "x");
        assert!(landing(&steps(MAX_PATH_LINKS)).moved().is_some());
        let past = landing_of(&steps(MAX_PATH_LINKS + 1));
        assert!(past.landing.is_unknown() && past.over_cap, "{past:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A pattern with a wildcard in its last part only is matched in the shared listing as the
    /// walk matches it: the same paths in the same order, names that start with a dot as the
    /// options say, and all of them. On Windows the walk matches every pattern ([`last_part`]).
    #[cfg(not(windows))]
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
    fn a_file_address_names_a_path_on_this_machine() {
        for host in ["localhost", "LocalHost", "127.0.0.1", "[::1]", "box"] {
            for (path, end) in [("/home/u/x", "/home/u/x"), ("$HOME/x", "$HOME/x")] {
                let rest = format!("//{host}{path}");
                assert_eq!(file_address_path_on(&rest, false, None), end, "{rest}");
                assert_eq!(
                    file_address_path_on(&rest, true, Some("BOX")),
                    end,
                    "{rest}"
                );
            }
        }
        assert_eq!(file_address_path_on("//~/x", false, None), "~/x");
        // No host, no path, and another machine's share on Windows.
        for rest in ["///home/u/x", "/home/u/x", "//localhost", "//$HOME/x", ""] {
            assert_eq!(file_address_path_on(rest, false, None), rest);
        }
        for rest in ["//server/share/x", "//wsl.localhost/Ubuntu/x"] {
            assert_eq!(file_address_path_on(rest, true, Some("box")), rest);
        }
    }

    /// A folder with brackets in its name is found by that name, below a wildcard-free start.
    #[test]
    fn a_folder_with_brackets_in_its_name_holds_what_a_pattern_matches() {
        let dir = folder("brackets");
        let options = glob::MatchOptions::new();
        for name in ["App (v2)", "[slug]", "[[...slug]]", "a (b)/[c]", "{d}"] {
            let inside = dir.join(name).join("x");
            std::fs::create_dir_all(&inside).unwrap();
            std::fs::write(inside.join("f.txt"), "x").unwrap();
            for end in ["x/*", "*/f.txt", "**/*.txt"] {
                let pattern = format!("{}/{end}", dir.join(name).display());
                let want = vec![inside.join("f.txt")];
                assert_eq!(
                    expand(&pattern, options).unwrap(),
                    (want.clone(), true),
                    "{pattern}"
                );
                let walked: Vec<PathBuf> = glob_with(&pattern, options)
                    .unwrap()
                    .filter_map(Result::ok)
                    .collect();
                assert_eq!(walked, want, "{pattern}");
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A world for [`a_match_through_a_link_also_reads_where_the_link_leads`]: `real` with `f` and
    /// `sub` in it, `t/lk` a link to it, and `x` beside `real` and in `t`.
    #[cfg(unix)]
    fn linked(tag: &str) -> (PathBuf, PathBuf) {
        let dir = folder(tag);
        let real = dir.join("real");
        std::fs::create_dir_all(real.join("sub")).unwrap();
        std::fs::create_dir_all(dir.join("t")).unwrap();
        for file in [real.join("f"), dir.join("x"), dir.join("t/x")] {
            std::fs::write(file, "").unwrap();
        }
        std::os::unix::fs::symlink(&real, dir.join("t/lk")).unwrap();
        let real = std::fs::canonicalize(&real).unwrap();
        (dir, real)
    }

    /// A match through a link the pattern matched, or one that is such a link, is followed by where
    /// the link leads; a link before the first wildcard is as spelled. A `..` after a wildcard
    /// steps back from each match as the text folds and where the kernel takes it.
    #[cfg(unix)]
    #[test]
    fn a_match_through_a_link_also_reads_where_the_link_leads() {
        let (dir, real) = linked("readings");
        let (d, lk) = (dir.display(), dir.join("t/lk"));
        let options = glob::MatchOptions::new();
        let _listings = Listings::enter();
        let expanded = |pattern: String| expand_first(&pattern, options, usize::MAX).unwrap().0;
        assert_eq!(
            expanded(format!("{d}/t/l?/f")),
            [lk.join("f"), real.join("f")]
        );
        assert_eq!(expanded(format!("{d}/t/l?")), [lk.clone(), real.clone()]);
        assert_eq!(expanded(format!("{d}/t/lk/f*")), [lk.join("f")]);
        let walked: Vec<PathBuf> = glob_with(&format!("{d}/t/l?/f"), options)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(walked, [lk.join("f"), real.join("f")]);
        let up = expanded(format!("{d}/t/l?/../x"));
        let beside = std::fs::canonicalize(dir.join("x")).unwrap();
        assert!(up.contains(&dir.join("t/x")), "{up:?}");
        assert!(
            up.iter()
                .any(|p| std::fs::canonicalize(p).is_ok_and(|p| p == beside)),
            "{up:?}"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The matches only, with no link readings, for a caller that resolves each one itself.
    #[cfg(unix)]
    #[test]
    fn the_matches_only_leave_the_link_readings_out() {
        let (dir, _) = linked("matched");
        let (d, lk) = (dir.display(), dir.join("t/lk"));
        let options = glob::MatchOptions::new();
        let _listings = Listings::enter();
        let pattern = format!("{d}/t/l?/f");
        let matched = expand_matched(&pattern, options, usize::MAX).unwrap().0;
        assert_eq!(matched, [lk.join("f")]);
        let walked: Vec<PathBuf> = glob_with(&pattern, options)
            .unwrap()
            .matches_only()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(walked, [lk.join("f")]);
        assert_eq!(with_link_readings(walked, &pattern).len(), 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A pattern over one folder whose listing holds no link gives its matches with no lookup of
    /// each; one link among the entries, and the matches are read through it as before.
    #[cfg(unix)]
    #[test]
    fn a_listing_with_no_link_needs_no_lookup_per_match() {
        let dir = folder("no-links");
        let target = folder("no-links-target");
        for n in 0..3 {
            std::fs::write(dir.join(format!("f{n}.txt")), "").unwrap();
        }
        std::fs::write(target.join("in.txt"), "").unwrap();
        let options = glob::MatchOptions::new();
        let pattern = format!("{}/*", dir.display());
        {
            let _listings = Listings::enter();
            let (found, _) = expand_first(&pattern, options, usize::MAX).unwrap();
            assert_eq!(found.len(), 3, "{found:?}");
            let looked = FACTS.with(|facts| {
                let facts = facts.borrow();
                found.iter().any(|path| facts.links.contains_key(path))
            });
            assert!(!looked, "a lookup per match");
        }
        std::os::unix::fs::symlink(&target, dir.join("lk")).unwrap();
        let _listings = Listings::enter();
        let (found, _) = expand_first(&pattern, options, usize::MAX).unwrap();
        let real = std::fs::canonicalize(&target).unwrap();
        assert!(found.contains(&dir.join("lk")), "{found:?}");
        assert!(found.contains(&real), "{found:?}");
        std::fs::remove_dir_all(dir).unwrap();
        std::fs::remove_dir_all(target).unwrap();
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

    /// A `..` after a link starts from where the link leads, with the rest as spelled; after a
    /// folder or a file it is text; after a link to what is not there yet, as after a part that is
    /// not there, where it lands is not known. After a part that is not there, a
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
        // A link to a place that is not there yet is a part that is not there yet.
        assert_eq!(
            at("dangling/../file"),
            Landing::Unknown {
                tail: PathBuf::from("file")
            }
        );
        // ... and from where it points, as once the line makes that place.
        let dangling = landing_of(&temp.join("dangling/../file"));
        assert_eq!(dangling.pointed, Some(real_home.join("new/file")));
        assert_eq!(dangling.place(), Some(real_home.join("new/file").as_path()));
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
    fn a_name_no_file_can_have_is_missing() {
        for (code, windows, missing) in [
            (Some(123), true, true),
            (Some(161), true, true),
            (Some(5), true, false),
            (None, true, false),
            (Some(123), false, false),
        ] {
            assert_eq!(names_nothing(code, windows), missing, "{code:?} {windows}");
        }
        for name in [
            "host:/srv/.env",
            "s3://b/app/.env",
            "HEAD:.env",
            "web:/app/x",
        ] {
            let path = std::env::temp_dir().join(name);
            let kinds = [
                metadata(&path).err(),
                symlink_metadata(&path).err(),
                canonicalize(&path).err(),
                read_dir(&path).err(),
            ];
            for err in kinds {
                let kind = err.map(|e| e.kind());
                assert_eq!(kind, Some(io::ErrorKind::NotFound), "{name}");
            }
        }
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
