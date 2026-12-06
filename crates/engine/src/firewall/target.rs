//! Which settings file the firewall owns a block in, and whether it may be written.
//!
//! Claude Code reads `.claude/settings.local.json` at the git repository root, and in a linked
//! worktree at the main checkout's root. Outside a git repository, when the repository root is the
//! home directory or not the user's own, or on Windows, it stays next to `.claude/settings.json` in
//! the starting directory (docs: settings.md, "Where Claude Code keeps the local file in a git
//! repository"); in a worktree of a bare repository that is not called `.git` it does too (checked
//! live on Claude Code 2.1.330). Relative sandbox paths in that file anchor at the session's primary
//! working directory, not at the directory holding the file (settings.md, same section), so `"."`
//! means wherever the session starts; the repository root (`dir`) and the git directory are written
//! as absolute paths beside it.

use std::io::Read;
use std::path::{Path, PathBuf};

use super::gitlink::{self, Link};

/// Largest settings file read.
pub const MAX_SETTINGS_BYTES: u64 = 1024 * 1024;

/// The settings file the block lives in, and the facts about its repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// `<dir>/.claude/settings.local.json`.
    pub settings: PathBuf,
    /// `<dir>/.claude`.
    pub config_dir: PathBuf,
    /// The repository (or starting) directory holding `.claude`.
    pub dir: PathBuf,
    /// The root of the checkout the session runs in, else the starting directory.
    pub checkout: PathBuf,
    /// Whether the session runs in a git work tree.
    pub in_git: bool,
    /// The git directory a commit in this checkout writes: `<dir>/.git`, the main checkout's for a
    /// linked worktree, a submodule's own. Only one that names the checkout ([`gitlink`]).
    pub git_dir: Option<PathBuf>,
    /// Whether the checkout is a linked worktree: `dir` is then the main one's, whose settings file
    /// every worktree shares.
    pub linked_worktree: bool,
    /// Whether that main checkout has no files of its own (a bare repository called `.git`).
    pub bare: bool,
}

impl Target {
    /// The key of this target in the firewall record.
    pub fn key(&self) -> String {
        self.settings.to_string_lossy().into_owned()
    }

    /// `dir` outside any repository.
    fn plain(dir: PathBuf) -> Target {
        let config_dir = dir.join(".claude");
        Target {
            settings: config_dir.join("settings.local.json"),
            config_dir,
            checkout: dir.clone(),
            dir,
            in_git: false,
            git_dir: None,
            linked_worktree: false,
            bare: false,
        }
    }
}

/// The target whose settings file `path` is, as its name says; `None` for any other name.
pub fn holding(path: &Path) -> Option<Target> {
    let config = path.parent()?;
    let dir = config.parent()?;
    let named = |p: &Path, want: &str| {
        p.file_name()
            .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(want))
    };
    (named(path, "settings.local.json") && named(config, ".claude"))
        .then(|| Target::plain(real(dir)))
}

/// The `info/exclude` line that keeps the settings file out of commits.
const EXCLUDE_LINE: &str = "/.claude/settings.local.json";

/// Keep a settings file safe-ai-skill created out of commits, with one line in the repository's
/// `info/exclude` (git reads it beside `.gitignore` and never shares it). Claude Code adds the
/// file to the user's global excludes only when it writes the file itself (docs: settings.md,
/// "Keep personal settings out of a repository"). Does nothing outside a git repository, and says so
/// where the repository's git directory isn't known (`git init --separate-git-dir`, a home folder).
pub fn keep_out_of_git(t: &Target) -> Result<(), String> {
    let Some(git) = &t.git_dir else {
        return match t.in_git {
            true => Err(format!(
                "safe-ai-skill can't tell where the git directory of {} is, so add {EXCLUDE_LINE} to \
                 what git ignores yourself, or the settings file shows up as one to commit",
                t.checkout.display()
            )),
            false => Ok(()),
        };
    };
    let info = git.join("info");
    let exclude = info.join("exclude");
    let cannot = |why: &str| {
        format!(
            "{} {why}, so add {EXCLUDE_LINE} to what git ignores yourself, or the settings file shows up \
             as one to commit",
            exclude.display()
        )
    };
    if std::fs::symlink_metadata(&info).is_ok_and(|m| !m.is_dir()) {
        return Err(cannot("is in no directory"));
    }
    let mut after = match std::fs::symlink_metadata(&exclude) {
        // Another repository may use the same list.
        Ok(m) if !m.is_file() => return Err(cannot("is a link")),
        Ok(m) if m.len() > MAX_SETTINGS_BYTES => return Err(cannot("is too large")),
        Ok(_) => std::fs::read(&exclude).map_err(|e| cannot(&format!("can't be read ({e})")))?,
        Err(_) => Vec::new(),
    };
    let mut lines = after.split(|b| *b == b'\n');
    if lines.any(|line| line.trim_ascii() == EXCLUDE_LINE.as_bytes()) {
        return Ok(());
    }
    if !after.is_empty() && !after.ends_with(b"\n") {
        after.push(b'\n');
    }
    after.extend_from_slice(EXCLUDE_LINE.as_bytes());
    after.push(b'\n');
    let written = match mode_of(&exclude) {
        Some(mode) => crate::env::write::atomic_replace(&exclude, &after, mode),
        None => std::fs::create_dir_all(&info)
            .and_then(|()| crate::env::write::create_new_atomic(&exclude, &after, 0o644)),
    };
    written.map_err(|e| cannot(&format!("can't be written ({e})")))
}

/// Locate the target for a session started in `cwd`. `home` is the user's home (passwd
/// entry), used for the repository-root-is-home rule. No git process is run.
pub fn locate(cwd: &Path, home: Option<&Path>) -> Target {
    let start = real(cwd);
    let top = start
        .ancestors()
        .find(|d| std::fs::symlink_metadata(d.join(".git")).is_ok())
        .map(Path::to_path_buf);
    let mut t = Target::plain(start);
    let Some(top) = top else {
        return t;
    };
    t.in_git = true;
    if cfg!(windows) {
        return t;
    }
    let home = home.map(real);
    let is_root = |dir: &Path| {
        home.as_deref() != Some(dir)
            && [dir.to_path_buf(), dir.join(".git"), dir.join(".claude")]
                .iter()
                .all(|p| owned_by_user(p))
    };
    let link = gitlink::of(&top);
    let (root, git_dir) = match &link {
        Link::Worktree(common) if common.file_name().is_some_and(|n| n == ".git") => {
            (common.parent().map(Path::to_path_buf), Some(common))
        }
        Link::Worktree(common) => (None, Some(common)),
        Link::Own(git) | Link::Submodule(git) => (Some(top.clone()), Some(git)),
        Link::None => (Some(top.clone()), None),
    };
    if home.as_deref() != Some(top.as_path()) {
        t.checkout = top;
        t.git_dir = git_dir.cloned();
    }
    let Some(root) = root.filter(|r| is_root(r)) else {
        return t;
    };
    if root != t.checkout {
        t.linked_worktree = true;
        // A repository with files of its own has an index.
        t.bare = git_dir.is_some_and(|g| std::fs::symlink_metadata(g.join("index")).is_err());
    }
    let at_root = Target::plain(root);
    Target {
        settings: at_root.settings,
        config_dir: at_root.config_dir,
        dir: at_root.dir,
        ..t
    }
}

/// Whether the user owns `path`, or nothing is there.
#[cfg(unix)]
fn owned_by_user(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    std::fs::symlink_metadata(path).map_or(true, |m| m.uid() == me)
}

#[cfg(not(unix))]
fn owned_by_user(_path: &Path) -> bool {
    true
}

/// `p`'s real path in its plain spelling, else `p` as given.
fn real(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).map_or_else(|_| p.to_path_buf(), simplified)
}

/// `p` without the Windows verbatim prefix that [`std::fs::canonicalize`] adds there
/// (`\\?\C:\x` → `C:\x`, `\\?\UNC\srv\share` → `\\srv\share`), so the paths written
/// into settings and used as keys are spelled as Claude Code and git spell them. Kept as is
/// when the plain form would name a different file ([`simplify_verbatim`]); a no-op off
/// Windows.
pub fn simplified(p: PathBuf) -> PathBuf {
    if cfg!(windows) {
        if let Some(plain) = p.to_str().and_then(simplify_verbatim) {
            return PathBuf::from(plain);
        }
    }
    p
}

/// The plain spelling of the verbatim Windows path `s`, or `None` when `s` is not a verbatim
/// disk or UNC path or its plain form would mean something else: longer than `MAX_PATH`, or
/// holding a `/`, an empty, `.` or `..` component, a component ending in `.` or space, a
/// character Win32 refuses, or a reserved device name.
pub fn simplify_verbatim(s: &str) -> Option<String> {
    let (plain, parts) = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        let mut it = rest.split('\\');
        let (server, share) = (it.next()?, it.next()?);
        if server.is_empty() || share.is_empty() {
            return None;
        }
        (format!(r"\\{rest}"), rest)
    } else {
        let rest = s.strip_prefix(r"\\?\")?;
        let b = rest.as_bytes();
        if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
            return None;
        }
        (rest.to_string(), rest.get(3..)?)
    };
    if plain.len() >= 260 || parts.contains('/') {
        return None;
    }
    let comps: Vec<&str> = parts.split('\\').collect();
    let last = comps.len().saturating_sub(1);
    for (i, c) in comps.iter().enumerate() {
        if c.is_empty() {
            if i == last {
                continue;
            }
            return None;
        }
        if *c == "." || *c == ".." || c.ends_with('.') || c.ends_with(' ') {
            return None;
        }
        if c.chars()
            .any(|ch| ch < ' ' || matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
        {
            return None;
        }
        if reserved(c) {
            return None;
        }
    }
    Some(plain)
}

/// Whether `component` names a Win32 device (`CON`, `NUL`, `COM1`, `LPT1.txt`, …).
fn reserved(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or(component)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    match stem.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        s => s
            .strip_prefix("COM")
            .or_else(|| s.strip_prefix("LPT"))
            .is_some_and(|n| {
                n.len() == 1 && n.as_bytes()[0].is_ascii_digit()
                    || matches!(n, "\u{b9}" | "\u{b2}" | "\u{b3}")
            }),
    }
}

/// Refuse a target that would write through a link: a symlinked `.claude` dir or settings
/// file means the bytes belong to something outside this project (kit `firewall.sh` l.84–93).
pub fn check_writable(t: &Target) -> Result<(), String> {
    for p in [&t.config_dir, &t.settings] {
        match std::fs::symlink_metadata(p) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(format!(
                    "{} is a symlink, so writing it would rewrite a file outside this project; \
                     replace the link with the real thing and run safe-ai-skill firewall apply",
                    p.display()
                ))
            }
            Ok(m) if p == &t.settings && !m.is_file() => {
                return Err(format!(
                    "{} is not a regular file; replace it with one and run safe-ai-skill firewall \
                     apply",
                    p.display()
                ))
            }
            Ok(m) if p == &t.settings && m.permissions().readonly() => {
                return Err(format!(
                    "{} is read-only, so it is left as it is; make it writable and run \
                     safe-ai-skill firewall apply",
                    p.display()
                ))
            }
            Ok(m) if p == &t.config_dir && !m.is_dir() => {
                return Err(format!(
                    "{} is not a directory; remove it and run safe-ai-skill firewall apply",
                    p.display()
                ))
            }
            _ => {}
        }
    }
    Ok(())
}

/// The settings file's text: `Ok(None)` when it does not exist. A link is never followed.
pub fn read_settings(path: &Path) -> Result<Option<String>, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match opts.open(path) {
        Ok(f) if f.metadata().is_ok_and(|m| m.is_file()) => f,
        Ok(_) => return Err(unused(path, "is not a regular file", "replace it with one")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    let mut bytes = Vec::new();
    file.take(MAX_SETTINGS_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_SETTINGS_BYTES {
        return Err(unused(path, "is larger than 1 MiB", "make it smaller"));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| unused(path, "is not UTF-8", "save it as UTF-8"))
}

/// Why the settings file at `path` gets no sandbox settings, and what to do.
fn unused(path: &Path, why: &str, fix: &str) -> String {
    format!(
        "{} {why}, so safe-ai-skill writes no sandbox settings into it; {fix} to have them",
        path.display()
    )
}

/// The file's unix permission bits, or `None` when it does not exist.
pub fn mode_of(path: &Path) -> Option<u32> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        Some(0o644)
    }
}

/// Whether git tracks the settings file, by the index of the checkout it is in (git is not run).
/// `None` when the index cannot tell.
pub fn tracked_by_git(t: &Target) -> Option<bool> {
    let top = t
        .dir
        .ancestors()
        .find(|d| std::fs::symlink_metadata(d.join(".git")).is_ok());
    let Some(top) = top else {
        return Some(false);
    };
    let name: Vec<_> = t
        .settings
        .strip_prefix(top)
        .ok()?
        .iter()
        .map(|part| part.to_string_lossy())
        .collect();
    let name = name.join("/");
    let found =
        crate::verify::gittracked::index_files(top, |path| path.eq_ignore_ascii_case(&name))?;
    Some(!found.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "sas-fw-target-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&p).unwrap();
        simplified(std::fs::canonicalize(&p).unwrap())
    }

    #[test]
    fn plain_dir_uses_cwd() {
        let d = tmp("plain");
        let t = locate(&d, None);
        assert_eq!(t.settings, d.join(".claude/settings.local.json"));
        assert!(!t.in_git);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn repo_subdir_uses_toplevel() {
        let d = tmp("repo");
        std::fs::create_dir_all(d.join(".git")).unwrap();
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        let t = locate(&d.join("a/b"), None);
        assert!(t.in_git);
        assert!(!t.linked_worktree);
        if cfg!(windows) {
            // On Windows Claude Code keeps the local file in the starting directory.
            assert_eq!(t.dir, d.join("a/b"));
            assert_eq!(t.git_dir, None);
        } else {
            assert_eq!(t.dir, d);
            assert_eq!(t.git_dir, Some(d.join(".git")));
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn linked_worktree_uses_main_checkout() {
        let d = tmp("wt");
        let main = d.join("main");
        let entry = main.join(".git/worktrees/w");
        let wt = d.join("w");
        std::fs::create_dir_all(&entry).unwrap();
        std::fs::create_dir_all(&wt).unwrap();
        std::fs::write(main.join(".git/index"), "").unwrap();
        std::fs::write(entry.join("commondir"), "../..\n").unwrap();
        std::fs::write(
            entry.join("gitdir"),
            format!("{}\n", wt.join(".git").display()),
        )
        .unwrap();
        std::fs::write(wt.join(".git"), format!("gitdir: {}\n", entry.display())).unwrap();
        let t = locate(&wt, None);
        assert_eq!((t.linked_worktree, t.bare), (!cfg!(windows), false));
        if cfg!(windows) {
            assert_eq!(t.dir, wt);
            assert_eq!(t.git_dir, None);
        } else {
            assert_eq!(t.dir, main);
            assert_eq!(t.checkout, wt);
            assert_eq!(t.git_dir, Some(main.join(".git")));
        }
        // The entry no longer names this checkout: it is one of its own, and nothing outside is.
        std::fs::write(entry.join("gitdir"), "/elsewhere/.git\n").unwrap();
        let t = locate(&wt, None);
        assert_eq!((t.dir, t.git_dir, t.linked_worktree), (wt, None, false));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn repo_at_home_stays_in_cwd() {
        let d = tmp("home");
        std::fs::create_dir_all(d.join(".git")).unwrap();
        std::fs::create_dir_all(d.join("p")).unwrap();
        let t = locate(&d.join("p"), Some(&d));
        assert_eq!(t.dir, d.join("p"));
        assert_eq!(t.checkout, d.join("p"));
        assert_eq!(t.git_dir, None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_target_is_found_by_its_settings_file() {
        let d = tmp("holding");
        let t = holding(&d.join(".claude/settings.local.json")).unwrap();
        assert_eq!(t.key(), locate(&d, None).key());
        for other in [".claude/settings.json", "x/settings.local.json", "a"] {
            assert_eq!(holding(&d.join(other)), None, "{other}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn verbatim_paths_simplify_only_when_the_plain_form_is_the_same_file() {
        let ok = |v: &str, plain: &str| assert_eq!(simplify_verbatim(v).as_deref(), Some(plain));
        ok(r"\\?\C:\Users\me\proj", r"C:\Users\me\proj");
        ok(r"\\?\d:\", r"d:\");
        ok(
            r"\\?\C:\a\.claude\settings.json",
            r"C:\a\.claude\settings.json",
        );
        ok(r"\\?\UNC\srv\share\dir", r"\\srv\share\dir");
        ok(r"\\?\UNC\srv\share", r"\\srv\share");
        ok(r"\\?\C:\RUNNER~1\console.log", r"C:\RUNNER~1\console.log");
        for keep in [
            r"C:\already\plain",
            r"\\srv\share",
            "/usr/local",
            r"\\?\C:",
            r"\\?\C:relative",
            r"\\?\Volume{0}\x",
            r"\\?\GLOBALROOT\Device\x",
            r"\\?\UNC\srv",
            r"\\?\UNC\\share",
            r"\\?\C:\a/b",
            r"\\?\C:\a\\b",
            r"\\?\C:\a\.\b",
            r"\\?\C:\a\..\b",
            r"\\?\C:\trailing.",
            r"\\?\C:\trailing \x",
            r"\\?\C:\a:b",
            r"\\?\C:\a?b",
            r"\\?\C:\dir\CON",
            r"\\?\C:\dir\nul.txt",
            r"\\?\C:\dir\com1",
            r"\\?\C:\dir\LPT9.log",
            "\\\\?\\C:\\dir\\COM\u{b9}",
        ] {
            assert_eq!(simplify_verbatim(keep), None, "{keep}");
        }
        let long = format!(r"\\?\C:\{}", "a".repeat(300));
        assert_eq!(simplify_verbatim(&long), None);
        ok(r"\\?\C:\dir\COM10", r"C:\dir\COM10");
        ok(r"\\?\C:\dir\console", r"C:\dir\console");
    }

    #[test]
    fn simplified_is_a_no_op_off_windows() {
        let p = PathBuf::from(r"\\?\C:\x");
        let want = if cfg!(windows) {
            PathBuf::from(r"C:\x")
        } else {
            p.clone()
        };
        assert_eq!(simplified(p), want);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_targets_refused() {
        let d = tmp("link");
        let other = tmp("other");
        std::os::unix::fs::symlink(&other, d.join(".claude")).unwrap();
        assert!(check_writable(&locate(&d, None)).is_err());
        std::fs::remove_file(d.join(".claude")).unwrap();
        std::fs::create_dir_all(d.join(".claude")).unwrap();
        std::os::unix::fs::symlink(other.join("x"), d.join(".claude/settings.local.json")).unwrap();
        assert!(check_writable(&locate(&d, None)).is_err());
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&other);
    }
}
