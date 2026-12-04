//! The folders in the home that a tool can't make itself inside the sandbox.
//!
//! The block opens what package managers keep in the home ([`super::rules::SB_TOOLCHAIN_WRITE`]). Where a tool was
//! never used, in a new container say, its folder isn't there yet, and a command in the sandbox can't make it:
//! - On Linux and WSL2 Claude Code opens only what exists when the command starts ("an entry for a path that doesn't
//!   exist yet has no effect, so create the path first", docs: sandboxing.md).
//! - On a Mac it depends on what is around the folder. `~/go` isn't open, only the `pkg` in it. `~/.cargo` is, but
//!   the closed files in it keep it from being made.
//!
//! So whoever writes or keeps up the block makes them, for the tools that are installed.

use std::path::Path;

/// A folder of the block, and the programs that use it.
type Folder = (&'static str, &'static [&'static str]);

/// What is made on Linux and WSL2. `~/.cache` has a folder for nearly every tool. `npx` runs `create-next-app`,
/// which gives up when it can't write down what it was answered.
const ON_LINUX: &[Folder] = &[
    (
        "~/.cache",
        &[
            "npm", "pnpm", "yarn", "deno", "uv", "python3", "cargo", "go",
        ],
    ),
    ("~/.npm", &["npm"]),
    ("~/.config/create-next-app-nodejs", &["npx"]),
    ("~/.local/share/pnpm/store", &["pnpm"]),
    ("~/.yarn/berry", &["yarn"]),
    ("~/.bun/install/cache", &["bun"]),
    ("~/.cargo/registry", &["cargo"]),
    ("~/.cargo/git", &["cargo"]),
    ("~/.rustup", &["rustup"]),
    ("~/go/pkg", &["go"]),
];

/// What is made on a Mac. The other folders of the block can be made inside.
const ON_A_MAC: &[Folder] = &[
    ("~/Library/pnpm", &["pnpm"]),
    ("~/.yarn/berry", &["yarn"]),
    ("~/.bun/install/cache", &["bun"]),
    ("~/.cargo", &["cargo"]),
    ("~/go/pkg", &["go"]),
];

/// Make the folders in `home` that aren't there yet, for the programs `is_installed` knows. They are empty and have
/// the user's usual rights. Whatever else has the name is left alone, and what can't be made is no error: the tool
/// says so when it needs the folder. Nor is one made whose tool keeps it elsewhere: where the variable that moves it
/// is set (`is_set`), a user who tidied the home folder would see it come back.
pub fn make(
    home: &Path,
    macos: bool,
    is_installed: &dyn Fn(&str) -> bool,
    is_set: &dyn Fn(&str) -> bool,
) {
    if !is_for_this_user(home) {
        return;
    }
    let folders = if macos { ON_A_MAC } else { ON_LINUX };
    for (folder, programs) in folders {
        let dir = home.join(folder.trim_start_matches("~/"));
        // A link to nothing is there as well.
        let is_missing = std::fs::symlink_metadata(&dir).is_err();
        let is_moved = moved_by(folder).is_some_and(is_set);
        if is_missing && !is_moved && programs.iter().any(|name| is_installed(name)) {
            let _ = std::fs::create_dir_all(&dir);
        }
    }
}

/// The variable that puts the tool's `folder` elsewhere.
fn moved_by(folder: &str) -> Option<&'static str> {
    Some(match folder {
        "~/.cache" => "XDG_CACHE_HOME",
        "~/.npm" => "npm_config_cache",
        "~/.config/create-next-app-nodejs" => "XDG_CONFIG_HOME",
        "~/.local/share/pnpm/store" => "XDG_DATA_HOME",
        "~/Library/pnpm" => "PNPM_HOME",
        "~/.yarn/berry" => "YARN_GLOBAL_FOLDER",
        "~/.bun/install/cache" => "BUN_INSTALL",
        "~/.rustup" => "RUSTUP_HOME",
        "~/go/pkg" => "GOPATH",
        cargo if cargo.starts_with("~/.cargo") => "CARGO_HOME",
        _ => return None,
    })
}

/// Whether `home` is a folder, and of no other user when this runs as root (`sudo` can keep `HOME`): they couldn't
/// write into what root makes.
fn is_for_this_user(home: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(home) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions and cannot fail.
        meta.is_dir() && !is_anothers(meta.uid(), unsafe { libc::geteuid() })
    }
    #[cfg(not(unix))]
    meta.is_dir()
}

/// Whether what `user` makes in a folder of `owner` is of no use to `owner`.
#[cfg(unix)]
fn is_anothers(owner: u32, user: u32) -> bool {
    user == 0 && owner != 0
}

#[cfg(test)]
mod tests {
    use super::super::domain;
    use super::super::rules::{self, MachineInputs};
    use super::*;
    use crate::policy::tier::Tier;
    use std::path::PathBuf;

    const SYSTEMS: [(bool, &[Folder]); 2] = [(true, ON_A_MAC), (false, ON_LINUX)];

    /// An empty folder, gone at the end.
    struct Home(PathBuf);

    impl std::ops::Deref for Home {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn home(tag: &str) -> Home {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = format!("sas-fw-home-{tag}-{}-{nanos}", std::process::id());
        let home = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&home).unwrap();
        Home(std::fs::canonicalize(&home).unwrap())
    }

    /// Where `folder` is in `home`.
    fn at(home: &Path, folder: &str) -> PathBuf {
        home.join(folder.strip_prefix("~/").unwrap())
    }

    fn is_empty(dir: &Path) -> bool {
        std::fs::read_dir(dir).unwrap().next().is_none()
    }

    #[test]
    fn a_new_home_gets_the_folders_of_the_installed_tools() {
        for (macos, folders) in SYSTEMS {
            for installed in [
                "go", "cargo", "npm", "pnpm", "yarn", "bun", "python3", "psql",
            ] {
                let home = home(installed);
                make(&home, macos, &|name| name == installed, &|_| false);
                for (folder, programs) in folders {
                    let dir = at(&home, folder);
                    assert_eq!(dir.is_dir(), programs.contains(&installed), "{folder}");
                    assert!(!dir.is_dir() || is_empty(&dir), "{folder}");
                }
            }
            let home = home("none");
            make(&home, macos, &|_| false, &|_| false);
            assert!(is_empty(&home));
        }
    }

    /// `CARGO_HOME`, `GOPATH` and the like keep a tool's folder elsewhere.
    #[test]
    fn a_folder_a_variable_moves_is_not_made() {
        for (macos, folders) in SYSTEMS {
            let all = home("moved");
            make(&all, macos, &|_| true, &|_| true);
            assert!(is_empty(&all), "{macos}");
            for (folder, _) in folders {
                assert!(moved_by(folder).is_some(), "{folder}");
            }
            let one = home("cargo-moved");
            make(&one, macos, &|_| true, &|name| name == "CARGO_HOME");
            assert!(!one.join(".cargo").exists(), "{macos}");
            assert!(one.join("go").is_dir(), "{macos}");
        }
    }

    #[test]
    fn what_is_there_is_left_alone() {
        for (macos, folders) in SYSTEMS {
            let home = home("used");
            for (folder, _) in folders {
                std::fs::create_dir_all(at(&home, folder)).unwrap();
                std::fs::write(at(&home, folder).join("kept"), "mine").unwrap();
            }
            make(&home, macos, &|_| true, &|_| false);
            for (folder, _) in folders {
                let kept = std::fs::read_to_string(at(&home, folder).join("kept"));
                assert_eq!(kept.unwrap(), "mine", "{folder}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_file_or_a_link_in_the_way_stays() {
        use std::os::unix::fs::symlink;
        for (macos, folders) in SYSTEMS {
            for (folder, programs) in folders {
                let (home, elsewhere) = (home("way"), home("elsewhere"));
                let dir = at(&home, folder);
                let its_own = |name: &str| programs.contains(&name);
                std::fs::create_dir_all(dir.parent().unwrap()).unwrap();

                std::fs::write(&dir, "mine").unwrap();
                make(&home, macos, &its_own, &|_| false);
                assert_eq!(std::fs::read_to_string(&dir).unwrap(), "mine", "{folder}");

                for target in [elsewhere.to_path_buf(), elsewhere.join("nothing")] {
                    std::fs::remove_file(&dir).unwrap();
                    symlink(&target, &dir).unwrap();
                    make(&home, macos, &its_own, &|_| false);
                    assert_eq!(std::fs::read_link(&dir).unwrap(), target, "{folder}");
                }
                assert!(is_empty(&elsewhere), "{folder}");
            }
            // A file where a folder above it should be.
            let home = home("above");
            for name in ["go", ".yarn", ".bun", "Library", ".local", ".config"] {
                std::fs::write(home.join(name), "mine").unwrap();
            }
            make(&home, macos, &|_| true, &|_| false);
            assert_eq!(std::fs::read_to_string(home.join("go")).unwrap(), "mine");
            let (cargo, _) = folders.iter().find(|(_, p)| *p == ["cargo"]).unwrap();
            assert!(
                at(&home, cargo).is_dir(),
                "the others are made all the same"
            );
        }
    }

    /// As `mkdir` makes one.
    #[cfg(unix)]
    #[test]
    fn they_have_the_usual_rights() {
        use std::os::unix::fs::PermissionsExt;
        let home = home("rights");
        std::fs::create_dir(home.join("by-hand")).unwrap();
        make(&home, false, &|_| true, &|_| false);
        let rights = |dir: PathBuf| std::fs::metadata(dir).unwrap().permissions().mode();
        let usual = rights(home.join("by-hand"));
        for folder in ["~/.npm", "~/.local", "~/.local/share/pnpm/store"] {
            assert_eq!(rights(at(&home, folder)), usual, "{folder}");
        }
    }

    #[test]
    fn a_home_that_is_not_there_is_not_made() {
        let home = home("gone").join("nobody");
        make(&home, false, &|_| true, &|_| false);
        assert!(!home.exists());
    }

    #[cfg(unix)]
    #[test]
    fn root_makes_nothing_in_the_home_of_somebody_else() {
        assert!(is_anothers(501, 0));
        assert!(!is_anothers(0, 0), "a container's root");
        assert!(!is_anothers(501, 501));
        // A container can give the home to another user and let this one write there.
        assert!(!is_anothers(0, 1000));
    }

    /// Only folders the block opens, at every tier that has one. None of them is, holds or lies in a place that is
    /// closed, with the one exception of cargo's on a Mac.
    #[test]
    fn they_are_the_blocks_own_and_hold_no_login() {
        for (macos, folders) in SYSTEMS {
            let m = MachineInputs {
                domain: domain::builtin().clone(),
                macos,
                ..MachineInputs::default()
            };
            for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
                let block = rules::plan(tier, &[], &m);
                let open = block.list("sandbox.filesystem.allowWrite");
                let closed: Vec<&Path> = rules::protected_paths()
                    .chain(rules::protected_reads())
                    .chain(["~/.config/solana"])
                    .map(Path::new)
                    .collect();
                for (folder, programs) in folders {
                    assert!(open.iter().any(|e| e == folder), "{folder} at {tier:?}");
                    assert!(!programs.is_empty(), "{folder}");
                    for closed in &closed {
                        let inside = closed.starts_with(folder) && *folder != "~/.cargo";
                        assert!(
                            !inside && !Path::new(folder).starts_with(closed),
                            "{folder}"
                        );
                    }
                }
            }
        }
    }
}
