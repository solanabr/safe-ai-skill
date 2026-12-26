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

/// Longest one line's walks run, well inside the hook's deadline; a `test-hooks` build may replace
/// it ([`crate::gate::allowance`]).
pub(crate) const MAX_TIME: Duration = Duration::from_millis(500);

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
    began: Option<Instant>,
}

impl Cap {
    /// Whether the walks may list one more folder.
    fn room(&mut self) -> bool {
        let began = *self.began.get_or_insert_with(Instant::now);
        self.folders < most_folders() && began.elapsed() < crate::gate::allowance(MAX_TIME)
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
    let mut folders = vec![dir.to_path_buf()];
    // Where the walk has been, as the disk has it.
    let mut walked: Vec<PathBuf> = Vec::new();
    if through {
        walked.extend(crate::localfs::canonicalize(dir));
    }
    while let Some(folder) = folders.pop() {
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
                folders.push(path);
            } else if kind.is_symlink() {
                if !crate::localfs::take_lookup() {
                    return Inside::Unfinished;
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
                    folders.push(path);
                }
            }
        }
    }
    Inside::Nothing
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
            began: None,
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
