//! The links inside a folder, for a reader that follows them or a copier that carries them: a walk
//! that lists each folder once a line ([`crate::localfs::listed`], with the kinds the listing read),
//! judges each link where it is, and never goes into one. It stops at its own cap, [`MAX_FOLDERS`]
//! folders or about [`MAX_TIME`], whichever comes first, and at the run's lookups (each folder
//! listed and each link judged costs one); past the cap the links the work tree's git index lists
//! inside the folder are still judged ([`tracked_links`]). Each caller holds its own [`Cap`], one a
//! line.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Most folders one line's walks list.
pub(crate) const MAX_FOLDERS: usize = 4_096;

/// The most CPU time one line's walks use, so what they find does not depend on how busy the machine is,
/// and the longest they may take in all, well inside the hook's deadline; a `test-hooks` build may
/// replace both ([`crate::gate::allowance`]).
pub(crate) const MAX_TIME: Duration = Duration::from_millis(500);
const MAX_WAIT: Duration = Duration::from_secs(2);

/// Most entries of a git index read for the links it lists, as many as the keyfiles gate reads.
const MAX_INDEX_ENTRIES: usize = 200_000;

/// The file-type bits of a git index entry's mode, and those of a link.
const INDEX_TYPE: u32 = 0o170_000;
const INDEX_LINK: u32 = 0o120_000;

/// [`MAX_FOLDERS`], or in a `test-hooks` build what `SAFE_AI_SKILL_TEST_INNER_FOLDERS` gives, so an
/// end-to-end test passes the cap with a small tree. Never read in a release build.
fn most_folders() -> usize {
    #[cfg(feature = "test-hooks")]
    if let Some(folders) = std::env::var("SAFE_AI_SKILL_TEST_INNER_FOLDERS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        return folders;
    }
    MAX_FOLDERS
}

/// One line's walks so far: the folders they listed and when they began.
#[derive(Debug, Clone, Default)]
pub(crate) struct Cap {
    folders: usize,
    /// When, and the CPU time the thread had used by then.
    began: Option<(Instant, Duration)>,
    /// The folders that a follower's walk went all through and found nothing in, where the disk has
    /// them: a command is judged more than once, and from the folder a `cd` left too.
    clear: Vec<PathBuf>,
}

impl Cap {
    /// Whether the walks may list one more folder.
    fn room(&mut self) -> bool {
        let now = || (Instant::now(), crate::gate::thread_time());
        let (began, used) = *self.began.get_or_insert_with(now);
        self.folders < most_folders()
            && crate::gate::thread_time().saturating_sub(used) < crate::gate::allowance(MAX_TIME)
            && began.elapsed() < crate::gate::allowance(MAX_WAIT)
    }
}

impl Cap {
    /// Forgets which folders were clear, for a cap that outlives a line.
    pub(crate) fn forget(&mut self) {
        self.clear.clear();
    }
}

/// What a walk of the links inside a folder finds ([`walk`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Inside<T> {
    /// A link the judge picked out, and what it said of it.
    Reaches(PathBuf, T),
    /// The walk was done and the judge picked out no link.
    Nothing,
    /// The walk stopped before it was done, at its cap, at the run's lookups or at a folder too
    /// large to list, and none of the links the git index lists there was picked out.
    Unfinished,
}

/// The links inside the folder `dir`, each handed to `judge`: the first it picks out ends the walk.
/// A path that is no folder costs nothing against `cap`.
pub(crate) fn walk<T>(
    dir: &Path,
    cap: &mut Cap,
    judge: impl FnMut(&Path) -> Option<T>,
) -> Inside<T> {
    walk_links(dir, cap, false, judge)
}

/// [`walk`] for a reader that follows links: it goes on through a link to another folder, whose own
/// links such a reader follows too (`small/m` to a plain folder that holds a link to `~/.ssh`).
/// Each folder links lead to is walked once, and none that is inside `dir` or inside one already
/// walked, so a circle of links ends.
pub(crate) fn walk_through<T>(
    dir: &Path,
    cap: &mut Cap,
    judge: impl FnMut(&Path) -> Option<T>,
) -> Inside<T> {
    walk_links(dir, cap, true, judge)
}

fn walk_links<T>(
    dir: &Path,
    cap: &mut Cap,
    through: bool,
    mut judge: impl FnMut(&Path) -> Option<T>,
) -> Inside<T> {
    // Each folder, and whether the walk came to it through no link.
    let mut folders = vec![(dir.to_path_buf(), true)];
    // Where the walk has been, as the disk has it.
    let mut walked: Vec<PathBuf> = Vec::new();
    let root = match through {
        true => crate::localfs::canonicalize(dir).ok(),
        false => None,
    };
    let clear = |cap: &Cap, real: &Path| cap.clear.iter().any(|done| real.starts_with(done));
    if root.as_deref().is_some_and(|root| clear(cap, root)) {
        return Inside::Nothing;
    }
    walked.extend(root.clone());
    while let Some((folder, direct)) = folders.pop() {
        if !cap.room() {
            return past_cap(dir, &mut judge);
        }
        if !crate::localfs::take_lookup() {
            return Inside::Unfinished;
        }
        let Some(listed) = crate::localfs::listed(&folder) else {
            continue;
        };
        cap.folders = cap.folders.saturating_add(1);
        if !listed.complete {
            return past_cap(dir, &mut judge);
        }
        for (at, name) in listed.names.iter().enumerate() {
            let path = folder.join(name);
            let kind = match listed.kind(at) {
                Some(kind) => kind,
                None => match crate::localfs::symlink_metadata(&path) {
                    Ok(meta) => meta.file_type(),
                    Err(_) => continue,
                },
            };
            if kind.is_dir() {
                let real = root.as_deref().filter(|_| direct && !cap.clear.is_empty());
                let real = real.zip(path.strip_prefix(dir).ok());
                if !real.is_some_and(|(root, below)| clear(cap, &root.join(below))) {
                    folders.push((path, direct));
                }
            } else if kind.is_symlink() {
                if !crate::localfs::take_lookup() {
                    return Inside::Unfinished;
                }
                // What a link inside `dir` leads to there is walked itself.
                if through && direct && stays_inside(&path, dir) {
                    continue;
                }
                if let Some(found) = judge(&path) {
                    return Inside::Reaches(path, found);
                }
                if !through {
                    continue;
                }
                if !crate::localfs::take_lookup() {
                    return Inside::Unfinished;
                }
                let real = crate::localfs::canonicalize(&path).ok();
                let real = real.filter(|real| crate::localfs::is_dir(real));
                if let Some(real) = real.filter(|r| !walked.iter().any(|w| r.starts_with(w))) {
                    walked.push(real);
                    folders.push((path, false));
                }
            }
        }
    }
    cap.clear.extend(root);
    Inside::Nothing
}

/// Whether the link `link`, in a folder reached from `root` through no link, leads to a place in `root`,
/// by its text alone: `..` at its start and then names, as a package manager links a package of the same
/// workspace. A part of it that is a link is an entry of `root` too.
fn stays_inside(link: &Path, root: &Path) -> bool {
    use std::path::Component;
    let (Some(folder), Ok(to)) = (link.parent(), std::fs::read_link(link)) else {
        return false;
    };
    let mut place = match to.is_absolute() {
        true => PathBuf::new(),
        false => folder.to_path_buf(),
    };
    let mut named = false;
    for part in to.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir if named => return false,
            Component::ParentDir => {
                if !place.pop() {
                    return false;
                }
            }
            Component::Normal(name) => {
                named = true;
                place.push(name);
            }
            root => place.push(root.as_os_str()),
        }
    }
    named && place.starts_with(root) && place != root
}

/// [`walk`] stopped at its cap, or at a folder too large to list, in `dir`: the links the git index
/// lists inside it are judged all the same.
fn past_cap<T>(dir: &Path, judge: &mut impl FnMut(&Path) -> Option<T>) -> Inside<T> {
    match tracked_links(dir, judge) {
        Some((link, found)) => Inside::Reaches(link, found),
        None => Inside::Unfinished,
    }
}

/// The first link that the git index of the work tree holding `dir` lists inside it and that
/// `judge` picks out, read by [`crate::verify::gittracked::index_snapshot`] without running git;
/// each link judged costs a lookup of the run's budget. `None` without a work tree or an index that
/// reader takes, or once the run's lookups are spent.
pub(crate) fn tracked_links<T>(
    dir: &Path,
    judge: &mut impl FnMut(&Path) -> Option<T>,
) -> Option<(PathBuf, T)> {
    let root = crate::gates::keyfiles::find_root(dir)?;
    let index = crate::verify::gittracked::index_snapshot(&root, MAX_INDEX_ENTRIES)?;
    let links = index
        .entries
        .iter()
        .filter(|e| e.mode & INDEX_TYPE == INDEX_LINK);
    for entry in links {
        let Ok(name) = std::str::from_utf8(&entry.path) else {
            continue;
        };
        let path = root.join(name);
        if !path.starts_with(dir) {
            continue;
        }
        if !crate::localfs::take_lookup() {
            return None;
        }
        if let Some(found) = judge(&path) {
            return Some((path, found));
        }
    }
    None
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A follower's walk passes over a link that stays in the tree by its text, and judges one that
    /// leads out of it, one that steps back after a name, and one reached through a link.
    #[test]
    fn a_link_that_stays_in_the_tree_is_not_judged() {
        let dir = std::env::temp_dir().join(format!("sas-innerstay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for folder in ["t/a/b", "t/c", "out/inner"] {
            std::fs::create_dir_all(dir.join(folder)).unwrap();
        }
        let t = dir.join("t");
        for (to, link) in [
            (PathBuf::from("../c"), "a/in"),
            (t.join("c"), "a/abs"),
            (PathBuf::from("../../out"), "a/up"),
            (PathBuf::from("b/../../../out"), "a/back"),
            (PathBuf::from(".."), "a/all"),
        ] {
            std::os::unix::fs::symlink(to, t.join(link)).unwrap();
        }
        std::os::unix::fs::symlink("../inner", dir.join("out/inner/again")).unwrap();
        let _listings = crate::localfs::Listings::enter();
        let mut seen = Vec::new();
        let all = walk_through(&t, &mut Cap::default(), |link| {
            seen.push(link.strip_prefix(&t).unwrap().to_path_buf());
            None::<()>
        });
        assert_eq!(all, Inside::Nothing);
        let judged = |link: &str| seen.contains(&PathBuf::from(link));
        assert!(!judged("a/in") && !judged("a/abs"), "{seen:?}");
        assert!(
            judged("a/up") && judged("a/back") && judged("a/all"),
            "{seen:?}"
        );
        assert!(
            seen.iter().any(|link| link.ends_with("inner/again")),
            "{seen:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A folder a line's walk found clear is not walked again, by itself or in the one above it.
    #[test]
    fn a_folder_found_clear_is_walked_once_a_line() {
        let dir = std::env::temp_dir().join(format!("sas-innerclear-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("t/a/b")).unwrap();
        std::fs::create_dir_all(dir.join("t/c")).unwrap();
        let _listings = crate::localfs::Listings::enter();
        let mut cap = Cap::default();
        let mut walk = |at: &str| {
            let found = walk_through(&dir.join(at), &mut cap, |_| None::<()>);
            assert_eq!(found, Inside::Nothing);
            cap.folders
        };
        assert_eq!(walk("t/a"), 2);
        assert_eq!(walk("t/a/."), 2);
        assert_eq!(walk("t/a/b"), 2);
        assert_eq!(walk("t"), 4);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Each link inside a folder is handed to the judge once, a link to a folder is not gone into,
    /// and a path that is no folder costs nothing; past the cap the walk is unfinished.
    #[test]
    fn a_walk_judges_each_link_inside_and_stops_at_its_cap() {
        let dir = std::env::temp_dir().join(format!("sas-innerlinks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for folder in ["t/a/b", "t/c", "elsewhere/inner"] {
            std::fs::create_dir_all(dir.join(folder)).unwrap();
        }
        std::os::unix::fs::symlink(dir.join("elsewhere"), dir.join("t/a/b/k")).unwrap();
        std::os::unix::fs::symlink("/nowhere", dir.join("t/c/n")).unwrap();
        let _listings = crate::localfs::Listings::enter();
        let mut seen = Vec::new();
        let mut cap = Cap::default();
        let all = walk(&dir.join("t"), &mut cap, |link| {
            seen.push(link.strip_prefix(&dir).unwrap().to_path_buf());
            None::<()>
        });
        seen.sort();
        assert_eq!(all, Inside::Nothing);
        assert_eq!(seen, [PathBuf::from("t/a/b/k"), PathBuf::from("t/c/n")]);
        assert_eq!(cap.folders, 4);
        let mut cap = Cap::default();
        let picked = walk(&dir.join("t"), &mut cap, |link| {
            link.ends_with("n").then_some("n")
        });
        assert_eq!(picked, Inside::Reaches(dir.join("t/c/n"), "n"));
        let mut cap = Cap::default();
        assert_eq!(
            walk(&dir.join("missing"), &mut cap, |_| Some(())),
            Inside::Nothing
        );
        assert_eq!(cap.folders, 0);
        let mut cap = Cap {
            folders: MAX_FOLDERS,
            ..Cap::default()
        };
        assert_eq!(
            walk(&dir.join("t"), &mut cap, |_| Some(())),
            Inside::Unfinished
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A follower goes on through a link to the links of the folder it leads to, once each, and a
    /// circle of links ends.
    #[test]
    fn a_walk_through_links_goes_into_each_folder_once() {
        let dir = std::env::temp_dir().join(format!("sas-throughlinks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for folder in ["t/a/b", "t/c", "far/inner"] {
            std::fs::create_dir_all(dir.join(folder)).unwrap();
        }
        let far = dir.join("far");
        for (link, to) in [
            ("t/a/b/k", far.clone()),
            ("t/c/again", far.clone()),
            ("t/c/inside", far.join("inner")),
            ("t/c/up", PathBuf::from("..")),
            ("far/inner/deep", PathBuf::from("/nowhere")),
            ("far/back", dir.join("t")),
        ] {
            std::os::unix::fs::symlink(to, dir.join(link)).unwrap();
        }
        let _listings = crate::localfs::Listings::enter();
        let names = |walked: &mut dyn FnMut(&mut Vec<String>)| {
            let mut seen = Vec::new();
            walked(&mut seen);
            seen.sort();
            seen
        };
        let name = |link: &Path| link.file_name().unwrap().to_string_lossy().into_owned();
        let through = names(&mut |seen| {
            let found = walk_through(&dir.join("t"), &mut Cap::default(), |link| {
                seen.push(name(link));
                None::<()>
            });
            assert_eq!(found, Inside::Nothing);
        });
        let count = |what: &str| through.iter().filter(|n| *n == what).count();
        assert_eq!((count("k"), count("again"), count("up")), (1, 1, 1));
        assert_eq!((count("back"), count("inside")), (1, 1));
        assert!((1..=2).contains(&count("deep")), "{through:?}");
        let within = names(&mut |seen| {
            let found = walk(&dir.join("t"), &mut Cap::default(), |link| {
                seen.push(name(link));
                None::<()>
            });
            assert_eq!(found, Inside::Nothing);
        });
        assert_eq!(within, ["again", "inside", "k", "up"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
