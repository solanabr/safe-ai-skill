//! Where a checkout's `.git` entry leads, as far as that place confirms it.
//!
//! The sandbox block makes the repository's git directory writable, and in a linked worktree it goes
//! into the main checkout's settings file. Both follow the `.git` entry, which anything confined to
//! the project can write. So a directory outside the checkout is only taken for its git directory
//! when that directory names this checkout itself, as git has it do:
//! - a linked worktree's `.git` file leads to `<repository>/worktrees/<id>`, whose `commondir` is
//!   that repository and whose `gitdir` is this `.git` file;
//! - a submodule's leads to a directory whose `core.worktree` is this checkout.
//!
//! A `.git` file made by `git init --separate-git-dir` leads to a directory that says nothing, so
//! it counts for nothing here, like any other.

use std::io::Read;
use std::path::{Path, PathBuf};

use super::target::simplified;

/// Largest `.git`, `commondir` or `gitdir` file read.
const MAX_LINK_BYTES: u64 = 4096;

/// Largest repository `config` read.
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

/// What a checkout's `.git` entry is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Link {
    /// The git directory itself.
    Own(PathBuf),
    /// A linked worktree of the repository whose git directory this is.
    Worktree(PathBuf),
    /// A submodule, with its git directory.
    Submodule(PathBuf),
    /// Nothing that confirms it.
    None,
}

/// Follow `<top>/.git`. `top` is a real path.
pub fn of(top: &Path) -> Link {
    let dotgit = top.join(".git");
    let Ok(meta) = std::fs::symlink_metadata(&dotgit) else {
        return Link::None;
    };
    if meta.is_dir() {
        return Link::Own(dotgit);
    }
    (|| {
        let text = read(&dotgit, MAX_LINK_BYTES)?;
        let git = real(&top.join(text.lines().find_map(|l| l.strip_prefix("gitdir:"))?.trim()))?;
        match read(&git.join("commondir"), MAX_LINK_BYTES) {
            Some(common) => {
                let common = real(&git.join(common.trim()))?;
                let back = git.join(read(&git.join("gitdir"), MAX_LINK_BYTES)?.trim());
                let knows = git.parent() == Some(&common.join("worktrees"))
                    && back.file_name()? == ".git"
                    && real(back.parent()?)? == top;
                knows.then_some(Link::Worktree(common))
            }
            None => {
                let config = read(&git.join("config"), MAX_CONFIG_BYTES)?;
                let tree = real(&git.join(core_worktree(&config)?))?;
                (tree == top).then_some(Link::Submodule(git))
            }
        }
    })()
    .unwrap_or(Link::None)
}

/// `core.worktree` in a git `config`.
fn core_worktree(config: &str) -> Option<String> {
    let mut core = false;
    let mut found = None;
    for line in config.lines().map(str::trim) {
        if let Some(section) = line.strip_prefix('[') {
            core = section
                .split(']')
                .next()
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("core"));
        } else if let Some((key, value)) = line.split_once('=').filter(|_| core) {
            if key.trim().eq_ignore_ascii_case("worktree") {
                found = Some(value.trim().trim_matches('"').to_string());
            }
        }
    }
    found
}

/// `path` resolved, where it is not on a network share that is not looked up
/// ([`crate::localfs`]): the hooks follow a `.git` file on every call.
fn real(path: &Path) -> Option<PathBuf> {
    crate::localfs::canonicalize(path).ok().map(simplified)
}

fn read(path: &Path, cap: u64) -> Option<String> {
    let mut text = String::new();
    crate::policy::tier::open_regular(path)
        .ok()?
        .take(cap)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_work_tree_of_a_config() {
        let config =
            "[core]\n\tbare = false\n\tworktree = ../../../sub\n[remote \"o\"]\n\tworktree = x\n";
        assert_eq!(core_worktree(config).as_deref(), Some("../../../sub"));
        assert_eq!(
            core_worktree("[CORE]\nWorkTree=\"/a b\"\n").as_deref(),
            Some("/a b")
        );
        for none in [
            "",
            "[core]\n\tbare = true\n",
            "[remote \"core\"]\nworktree = /x\n",
        ] {
            assert_eq!(core_worktree(none), None, "{none}");
        }
    }
}
