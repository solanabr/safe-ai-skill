//! Native files that a pack's own build or install put into it (combination `native_binary`).
//!
//! `cargo build`, `npm install` and an installer script leave native files in the pack's folder.
//! Such a file is a finding like any native file, and blocks the pack only when it came with it.
//! It did not when all of this holds:
//!
//! * It lies in a folder such a step fills, beside the file the step works from ([`FILLED`]).
//! * No git repository around it tracks it. Only the index is read, git is never run.
//! * It was written apart from what came with the pack: [`LATER`] after that file, or with nothing
//!   of the pack's own content among the files written around it ([`Bursts`]). The times are those
//!   of the inode, which no archive and no copy can set.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::{bytecode, FileOut, PackFacts, Signal};
use crate::verify::gitobj;

/// Folders a build or an install fills, and the files beside them it works from.
const FILLED: &[(&str, &[&str])] = &[
    ("target", &["Cargo.toml"]),
    ("node_modules", &["package.json", "package-lock.json"]),
    ("bin", &["install.sh"]),
];
/// Files such a step writes beside those, so they say nothing about when the pack came.
const LOCKFILES: &[&str] = &[
    "Cargo.lock",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
];
/// Nanoseconds.
const SECOND: i64 = 1_000_000_000;
/// No unpacking takes this long between two files of a pack.
const LATER: i64 = 60 * SECOND;
/// Unpacking writes file after file, without a pause this long.
const PAUSE: i64 = 2 * SECOND;
/// Bytes of a git index.
const MAX_INDEX: u64 = 128 * 1024 * 1024;

/// Put the native files that were made here into `facts.built`. Returns one of them when
/// `deadline` passes first: those that may have been then wait for the next scan.
pub(super) fn settle(
    base: &Path,
    deadline: Option<Instant>,
    outs: &[FileOut],
    facts: &mut PackFacts,
) -> Option<PathBuf> {
    let late = || deadline.is_some_and(|d| Instant::now() >= d);
    let mut folders = Folders::new(|file| is_file(&base.join(file)));
    let native: Vec<(PathBuf, PathBuf)> = outs
        .iter()
        .filter(|o| o.signals.seen(Signal::NativeBinary).is_some())
        .filter_map(|o| Some((o.path.clone(), folders.filled(&o.path)?)))
        .collect();
    let (first, _) = native.first()?;
    let mut times = Vec::with_capacity(facts.files.len());
    for (n, file) in facts.files.iter().enumerate() {
        if n % 256 == 0 && late() {
            let first = first.clone();
            facts.built = native.into_iter().map(|(file, _)| file).collect();
            return Some(first);
        }
        if let Some(time) = changed(&base.join(file)) {
            times.push((time, !is_by_product(file) && folders.filled(file).is_none()));
        }
    }
    let bursts = Bursts::new(times);
    let mut made: Vec<PathBuf> = native
        .into_iter()
        .filter(|(file, beside)| {
            let times = changed(&base.join(file)).zip(changed(&base.join(beside)));
            times.is_some_and(|(file, beside)| {
                file.saturating_sub(beside) >= LATER || bursts.alone(file)
            })
        })
        .map(|(file, _)| file)
        .collect();
    retain_untracked(base, &mut made);
    facts.built = made.into_iter().collect();
    None
}

/// The outermost folder of `path` with a name of [`FILLED`].
pub(super) fn folder_by_name(path: &str) -> Option<&str> {
    let mut end = 0;
    for part in path.split_inclusive('/') {
        end += part.len();
        let name = part.strip_suffix('/')?;
        if FILLED.iter().any(|(folder, _)| name == *folder) {
            return Some(&path[..end - 1]);
        }
    }
    None
}

fn is_file(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|m| m.is_file())
}

/// When the inode of `path` was last changed.
#[cfg(unix)]
fn changed(path: &Path) -> Option<i64> {
    use std::os::unix::fs::MetadataExt;
    let meta = path.symlink_metadata().ok()?;
    let time = meta.ctime().saturating_mul(SECOND);
    Some(time.saturating_add(meta.ctime_nsec()))
}

/// Elsewhere nothing says when a file came, so it came with the pack.
#[cfg(not(unix))]
fn changed(_path: &Path) -> Option<i64> {
    None
}

/// What a build, an install or a file manager writes beside the pack's own files.
fn is_by_product(file: &Path) -> bool {
    let name = file.file_name().unwrap_or_default();
    name == ".DS_Store" || LOCKFILES.iter().any(|l| name == *l) || bytecode::in_cache_dir(file)
}

/// The folders of [`FILLED`] met so far, and the file each has beside it.
struct Folders<F> {
    is_file: F,
    known: HashMap<PathBuf, Option<PathBuf>>,
}

impl<F: Fn(&Path) -> bool> Folders<F> {
    fn new(is_file: F) -> Self {
        Folders {
            is_file,
            known: HashMap::new(),
        }
    }

    /// The file beside the outermost folder of [`FILLED`] that holds `path`.
    fn filled(&mut self, path: &Path) -> Option<PathBuf> {
        let mut folder = PathBuf::new();
        for part in path.parent()?.iter() {
            folder.push(part);
            let Some((_, files)) = FILLED.iter().find(|(name, _)| part == *name) else {
                continue;
            };
            if !self.known.contains_key(&folder) {
                let beside = folder.parent().unwrap_or(Path::new(""));
                let mut files = files.iter().map(|f| beside.join(f));
                let file = files.find(|f| (self.is_file)(f));
                self.known.insert(folder.clone(), file);
            }
            if let Some(Some(file)) = self.known.get(&folder) {
                return Some(file.clone());
            }
        }
        None
    }
}

/// Files written one after another, without a [`PAUSE`] between them.
struct Bursts {
    /// First and last time, and whether the pack's own content is among the files. In order.
    runs: Vec<(i64, i64, bool)>,
}

impl Bursts {
    /// From the time of each file, and whether it is content of the pack.
    fn new(mut times: Vec<(i64, bool)>) -> Bursts {
        times.sort_unstable();
        let mut runs: Vec<(i64, i64, bool)> = Vec::new();
        for (time, content) in times {
            match runs.last_mut() {
                Some((_, last, has)) if time.saturating_sub(*last) <= PAUSE => {
                    *last = time;
                    *has |= content;
                }
                _ => runs.push((time, time, content)),
            }
        }
        Bursts { runs }
    }

    /// Nothing of the pack's content was written around `time`.
    fn alone(&self, time: i64) -> bool {
        let next = self.runs.partition_point(|&(first, _, _)| first <= time);
        next.checked_sub(1)
            .is_some_and(|n| self.runs[n].1 >= time && !self.runs[n].2)
    }
}

/// Drop the `files` (below `base`) that git tracks, or may track: those in a repository whose index
/// cannot be read.
fn retain_untracked(base: &Path, files: &mut Vec<PathBuf>) {
    let Ok(base) = crate::localfs::canonicalize(base) else {
        files.clear();
        return;
    };
    let mut repos: HashMap<PathBuf, Repository> = HashMap::new();
    let mut inside: HashMap<PathBuf, Vec<PathBuf>> = HashMap::new();
    files.retain(|file| match repository(&base.join(file)) {
        None => true,
        Some((_, Repository::Unreadable)) => false,
        Some((root, repo)) => {
            repos.entry(root.clone()).or_insert(repo);
            inside.entry(root).or_default().push(file.clone());
            true
        }
    });
    for (root, repo) in repos {
        let Repository::Index(index) = repo else {
            continue;
        };
        let lower = |path: &Path| {
            let path = path.to_string_lossy().replace('\\', "/");
            path.to_ascii_lowercase().into_bytes()
        };
        let here: HashMap<Vec<u8>, &PathBuf> = inside[&root]
            .iter()
            .map(|file| {
                (
                    lower(base.join(file).strip_prefix(&root).unwrap_or(file)),
                    file,
                )
            })
            .collect();
        let mut tracked: HashSet<&PathBuf> = HashSet::new();
        let read = gitobj::read_regular(&index, MAX_INDEX).and_then(|data| {
            index_names(&data, &mut |name| {
                let name = name.to_ascii_lowercase();
                if name.ends_with(b"/") {
                    // A folder of a sparse index.
                    let below = here.iter().filter(|(file, _)| file.starts_with(&name));
                    tracked.extend(below.map(|(_, file)| *file));
                } else if let Some(file) = here.get(&name) {
                    tracked.insert(file);
                }
            })
        });
        if read.is_none() {
            tracked.extend(here.values());
        }
        files.retain(|file| !tracked.contains(file));
    }
}

/// The repository a file lies in.
enum Repository {
    /// Its index.
    Index(PathBuf),
    /// Without an index, nothing is tracked.
    Empty,
    Unreadable,
}

/// The innermost repository around `file`, and its folder.
fn repository(file: &Path) -> Option<(PathBuf, Repository)> {
    file.ancestors().skip(1).find_map(|dir| {
        let dot = dir.join(".git");
        let meta = dot.symlink_metadata().ok()?;
        let git_dir = if meta.is_dir() {
            dot
        } else {
            // A submodule's or a worktree's, kept in the `.git` of another checkout.
            let body = meta
                .is_file()
                .then(|| gitobj::read_regular(&dot, 64 * 1024));
            let Some(Some(body)) = body else {
                return Some((dir.to_path_buf(), Repository::Unreadable));
            };
            let body = String::from_utf8_lossy(&body);
            let named = body.lines().next().and_then(|l| l.strip_prefix("gitdir:"));
            let named = Path::new(named?.trim());
            if !named.iter().any(|part| part == ".git") {
                return Some((dir.to_path_buf(), Repository::Unreadable));
            }
            dir.join(named)
        };
        // A copied pack keeps a `.git` file that leads nowhere.
        if !git_dir.join("HEAD").is_file() {
            return None;
        }
        let index = git_dir.join("index");
        let repo = match index.symlink_metadata() {
            Ok(_) => Repository::Index(index),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Repository::Empty,
            Err(_) => Repository::Unreadable,
        };
        Some((dir.to_path_buf(), repo))
    })
}

/// Call `name` with each path a git index lists (versions 2 to 4). `None` when the index cannot be
/// read in full, or keeps some of its entries in another file.
fn index_names(data: &[u8], name: &mut dyn FnMut(&[u8])) -> Option<()> {
    // The length of an object id: SHA-1 or SHA-256.
    [20, 32]
        .into_iter()
        .find_map(|id| index_names_with(data, id, name))
}

fn index_names_with(data: &[u8], id: usize, name: &mut dyn FnMut(&[u8])) -> Option<()> {
    let word = |at: usize| {
        let b = data.get(at..at.checked_add(4)?)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    };
    let (version, count) = (word(4)?, word(8)?);
    if !data.starts_with(b"DIRC") || !(2..=4).contains(&version) {
        return None;
    }
    let mut at = 12usize;
    let mut path: Vec<u8> = Vec::new();
    for _ in 0..count {
        let start = at;
        // Times, device, inode, mode, owner and size, then the id and the flags.
        let flags = start + 40 + id;
        let extended = data.get(flags)? & 0x40 != 0;
        at = flags + if extended { 4 } else { 2 };
        if version == 4 {
            // The bytes to drop from the end of the path before, in the encoding of pack offsets.
            let mut byte = *data.get(at)?;
            let mut cut = usize::from(byte & 0x7F);
            while byte & 0x80 != 0 {
                at += 1;
                byte = *data.get(at)?;
                cut = cut.checked_add(1)?.checked_mul(128)? + usize::from(byte & 0x7F);
            }
            at += 1;
            path.truncate(path.len().checked_sub(cut)?);
        } else {
            path.clear();
        }
        let len = data.get(at..)?.iter().position(|&b| b == 0)?;
        path.extend_from_slice(&data[at..at + len]);
        at += len;
        // One zero, or as many as fill the entry up to a multiple of eight.
        at = match version {
            4 => at + 1,
            _ => start + ((at - start) / 8 + 1) * 8,
        };
        if path.is_empty() || path.starts_with(b"/") {
            return None;
        }
        name(&path);
    }
    // Extensions up to the checksum.
    while data.len().checked_sub(at)? != id {
        if data.get(at..at.checked_add(4)?)? == b"link" {
            return None;
        }
        at = at.checked_add(8)?.checked_add(word(at + 4)? as usize)?;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::super::testkit::*;
    #[cfg(unix)]
    use super::super::{grade, Grade};
    use super::*;

    #[cfg(unix)]
    const ELF: &[u8] = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\0\x3e\0";

    #[test]
    fn the_folder_a_step_fills_needs_the_file_it_works_from() {
        let files: HashSet<PathBuf> = [
            "Cargo.toml",
            "tools/x/Cargo.toml",
            "app/package.json",
            "locked/package-lock.json",
            "cli/install.sh",
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        for (path, beside_it) in [
            ("target/release/x", Some("Cargo.toml")),
            (
                "tools/x/target/release/deps/libx.so",
                Some("tools/x/Cargo.toml"),
            ),
            (
                "app/node_modules/a/node_modules/b/b.node",
                Some("app/package.json"),
            ),
            (
                "locked/node_modules/a.node",
                Some("locked/package-lock.json"),
            ),
            ("cli/bin/tool", Some("cli/install.sh")),
            // No such file beside the folder, or another folder.
            ("node_modules/a.node", None),
            ("bin/tool", None),
            ("app/target/release/x", None),
            ("release/x", None),
            ("target", None),
        ] {
            let mut folders = Folders::new(|f| files.contains(f));
            let beside = folders.filled(Path::new(path));
            assert_eq!(beside.as_deref(), beside_it.map(Path::new), "{path}");
        }
    }

    #[test]
    fn a_burst_ends_at_a_pause() {
        let s = |n: f64| (n * SECOND as f64) as i64;
        // The pack comes within two seconds, the build follows twenty seconds later.
        let content = [0.0, 0.4, 1.9].map(|t| (s(t), true));
        let built = [21.9, 22.5, 24.0, 25.9].map(|t| (s(t), false));
        let bursts = Bursts::new([&content[..], &built[..]].concat());
        for t in [21.9, 24.0, 25.9] {
            assert!(bursts.alone(s(t)), "{t}");
        }
        assert!(!bursts.alone(s(0.4)));
        // A folder that came with the pack, however long unpacking it took.
        let many: Vec<(i64, bool)> = (0..200).map(|n| (s(0.1 * n as f64), false)).collect();
        let shipped = Bursts::new([&[(s(0.0), true), (s(21.0), true)][..], &many].concat());
        for t in [0.1, 10.0, 19.9] {
            assert!(!shipped.alone(s(t)), "{t}");
        }
        // The pack's content changed long after the build: an update that kept the folder.
        let updated = Bursts::new([&built[..], &[(s(900.0), true)]].concat());
        assert!(updated.alone(s(22.5)));
        // A change of the content while the files were written.
        let mixed = Bursts::new([&built[..], &[(s(23.0), true)]].concat());
        assert!(!mixed.alone(s(22.5)));
        // A time no file has.
        assert!(!bursts.alone(s(500.0)));
    }

    /// A git index with these paths; `version` 4 cuts the start a path shares with the one before.
    pub(super) fn index(version: u32, names: &[&str], tail: &[u8]) -> Vec<u8> {
        let mut out = b"DIRC".to_vec();
        out.extend(version.to_be_bytes());
        out.extend((names.len() as u32).to_be_bytes());
        let mut last: &str = "";
        for name in names {
            let start = out.len();
            out.extend([0u8; 40]);
            out.extend([7u8; 20]);
            let extended = version >= 3;
            let flags = name.len().min(0xFFF) as u16 | if extended { 0x4000 } else { 0 };
            out.extend(flags.to_be_bytes());
            if extended {
                out.extend([0x20, 0]);
            }
            if version == 4 {
                let same = last.bytes().zip(name.bytes()).take_while(|(a, b)| a == b);
                let same = same.count();
                let cut = last.len() - same;
                // Git's offset encoding: each byte but the last has the high bit and adds one.
                if cut >= 128 {
                    out.push(0x80 | ((cut - 128) >> 7) as u8);
                }
                out.push((cut & 0x7F) as u8);
                out.extend(&name.as_bytes()[same..]);
                out.push(0);
            } else {
                out.extend(name.as_bytes());
                let len = out.len() - start;
                out.resize(start + (len / 8 + 1) * 8, 0);
            }
            last = name;
        }
        out.extend(tail);
        out.extend([9u8; 20]);
        out
    }

    #[test]
    fn a_git_index_is_read_in_each_version() {
        let long = format!("a/{}", "x".repeat(300));
        let names = [
            "SKILL.md",
            long.as_str(),
            "a/y",
            "node_modules/x/x.node",
            "node_modules/x/y",
        ];
        for version in [2, 3, 4] {
            for tail in [&b""[..], b"TREE\0\0\0\x03abc"] {
                let mut read = Vec::new();
                let data = index(version, &names, tail);
                let all = index_names(&data, &mut |n| {
                    read.push(String::from_utf8_lossy(n).into_owned());
                });
                assert_eq!(all, Some(()), "version {version}");
                assert_eq!(read, names, "version {version}");
                // Cut short anywhere, it is not read in full.
                for end in [0, 11, 40, data.len() / 2, data.len() - 21] {
                    assert_eq!(
                        index_names(&data[..end], &mut |_| {}),
                        None,
                        "{version} {end}"
                    );
                }
            }
        }
        // Entries in another file.
        let split = index(2, &names, b"link\0\0\0\x02ab");
        assert_eq!(index_names(&split, &mut |_| {}), None);
        assert_eq!(index_names(b"DIRC\0\0\0\x09\0\0\0\0", &mut |_| {}), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_native_file_the_packs_own_setup_made_is_high_only() {
        let pack = TempPack::new("built");
        pack.file("SKILL.md", "---\nname: x\ndescription: y\n---\n");
        pack.file("tools/Cargo.toml", "[package]\n");
        pack.file("app/package.json", "{}\n");
        pack.file("cli/install.sh", "echo hi\n");
        std::thread::sleep(std::time::Duration::from_millis(2_300));
        let made = [
            "tools/target/release/scan",
            "app/node_modules/fsevents/fsevents.node",
            "cli/bin/tool",
        ];
        for rel in made {
            pack.bytes(rel, ELF);
        }
        pack.file("tools/Cargo.lock", "version = 4\n");
        let r = pack.scan();
        assert!(r.combos.is_empty(), "{r:?}");
        assert_eq!(hits(&r, "native_binary").len(), made.len(), "{r:?}");
        assert_eq!(grade(&r), Grade::High);

        // The same, but a repository tracks one of them.
        let git = pack.root.join(".git");
        std::fs::create_dir_all(&git).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let listed = |names: &[&str]| {
            std::fs::write(git.join("index"), index(2, names, b"")).unwrap();
            pack.scan()
        };
        assert!(listed(&["SKILL.md", "tools/Cargo.toml"]).combos.is_empty());
        for tracked in [
            "app/node_modules/fsevents/fsevents.node",
            // A sparse index lists the folder.
            "app/node_modules/",
        ] {
            let r = listed(&["SKILL.md", tracked]);
            let c = combo(&r, "native_binary").expect(tracked);
            assert_eq!(c.path, PathBuf::from(made[1]), "{tracked}");
        }
        // An index that cannot be read says nothing.
        std::fs::write(git.join("index"), b"DIRC").unwrap();
        assert!(combo(&pack.scan(), "native_binary").is_some());
    }

    #[cfg(unix)]
    #[test]
    fn a_native_file_elsewhere_blocks_whenever_it_came() {
        let pack = TempPack::new("built-elsewhere");
        pack.file("SKILL.md", "---\nname: x\ndescription: y\n---\n");
        pack.file("package.json", "{}\n");
        std::thread::sleep(std::time::Duration::from_millis(2_300));
        for rel in [
            "lib/x.node",
            "bin/tool",
            "target/release/x",
            "node_modules.old/x.node",
        ] {
            pack.bytes(rel, ELF);
            assert!(combo(&pack.scan(), "native_binary").is_some(), "{rel}");
            std::fs::remove_file(pack.root.join(rel)).unwrap();
        }
        // Beside one that was made here, too.
        pack.bytes("node_modules/a/a.node", ELF);
        assert!(pack.scan().combos.is_empty());
        pack.bytes("lib/x.node", ELF);
        let r = pack.scan();
        let c = combo(&r, "native_binary").expect("the one in lib");
        assert_eq!(c.path, PathBuf::from("lib/x.node"));
    }

    #[cfg(unix)]
    #[test]
    fn a_native_file_that_came_with_the_pack_blocks() {
        use std::os::unix::fs::MetadataExt;
        // Written at once, as an archive, a copy or a checkout does. On a busy machine a pause can
        // fall between two files, so the times are looked at first.
        for _ in 0..20 {
            let pack = TempPack::new("shipped");
            for (rel, native) in [
                ("SKILL.md", false),
                ("node_modules/a/index.js", false),
                ("node_modules/a/a.node", true),
                ("package.json", false),
                ("tools/Cargo.toml", false),
                ("tools/target/release/x", true),
                ("cli/install.sh", false),
                ("cli/bin/tool", true),
                ("cli/README.md", false),
            ] {
                pack.bytes(rel, if native { ELF } else { b"x\n" });
            }
            let time = |rel: &str| std::fs::metadata(pack.root.join(rel)).unwrap().ctime();
            if time("cli/README.md") - time("SKILL.md") > 1 {
                continue;
            }
            let r = pack.scan();
            let blocks = r.combos.iter().filter(|c| c.rule == "native_binary");
            assert_eq!(blocks.count(), 3, "{r:?}");
            return;
        }
        panic!("too busy to write a pack within a second");
    }
}
