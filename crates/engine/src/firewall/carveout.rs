//! What a path in the sandbox settings stands for, to tell whether it opens a credential store or the
//! whole home directory.
//!
//! Read as Claude Code's sandbox does (its runtime 0.0.83, `normalizePathForSandbox`): `~` is the home
//! directory, a relative path goes from the project, `.`, `..` and `//` are folded, links are followed,
//! and `*`, `**`, `?` and `[…]` are patterns. Letter case does not count, as on most disks of a Mac.

use std::path::{Path, PathBuf};

use crate::localfs;

/// The components of an absolute path, in lower case.
type Parts = Vec<String>;

/// A path that is opened to sandboxed commands, under every name it may have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarveOut {
    home: Option<PathBuf>,
    names: Vec<Parts>,
}

impl CarveOut {
    /// The `entry` of a settings file whose relative paths go from `base`.
    pub fn read(entry: &str, base: &Path) -> CarveOut {
        CarveOut::with_home(entry, base, crate::datadir::passwd_home())
    }

    fn with_home(entry: &str, base: &Path, home: Option<PathBuf>) -> CarveOut {
        let names = match entry.trim() {
            "" => Vec::new(),
            entry => names(entry, Some(base), home.as_deref()),
        };
        CarveOut { home, names }
    }

    /// Whether it takes in the whole home directory, or more.
    pub fn opens_home(&self) -> bool {
        let home = names("~", None, self.home.as_deref());
        let wild = |part: &String| part.bytes().all(|b| matches!(b, b'*' | b'?' | b'.'));
        self.reaches(&home, |_, within| within.iter().all(wild))
    }

    /// Whether it takes in one of the credential `stores` ([`super::rules::closed_reads`]), or something in
    /// one that is not public anyway.
    pub fn opens_credentials(&self, stores: &[&str]) -> bool {
        let is_public = |name: &String| {
            matches!(name.as_str(), "config" | "known_hosts" | "known_hosts.old")
                || name.ends_with(".pub")
        };
        stores.iter().any(|store| {
            let store = names(store, None, self.home.as_deref());
            self.reaches(&store, |store, within| {
                let ssh = store.last().is_some_and(|dir| dir == ".ssh");
                !(ssh && within.len() == 1 && within.iter().all(is_public))
            })
        })
    }

    /// Whether it takes in the path with the names `target`, or, when `inside` says so of the two, what
    /// is left of it within that path.
    fn reaches(&self, target: &[Parts], inside: impl Fn(&Parts, &[String]) -> bool) -> bool {
        let pairs = self
            .names
            .iter()
            .flat_map(|n| target.iter().map(move |t| (n, t)));
        pairs.into_iter().any(|(name, target)| {
            let within = |rest: &[String]| rest.is_empty() || inside(target, rest);
            meets(name, target, &within)
        })
    }
}

/// Follow the pattern `name` down `path`: true when it ends on the way, and what `within` says of the
/// rest when `path` ends first.
fn meets(name: &[String], path: &[String], within: &dyn Fn(&[String]) -> bool) -> bool {
    let (Some((first, rest)), Some((dir, below))) = (name.split_first(), path.split_first()) else {
        return within(name);
    };
    match first.as_str() {
        "**" => meets(rest, path, within) || meets(name, below, within),
        first => fits(first, dir) && meets(rest, below, within),
    }
}

/// Whether the pattern `part` fits the name `dir`. What is in brackets fits any character.
fn fits(part: &str, dir: &str) -> bool {
    let mut part_chars = part.chars();
    let Some(first) = part_chars.next() else {
        return dir.is_empty();
    };
    let mut dir_chars = dir.chars();
    match first {
        '*' => {
            fits(part_chars.as_str(), dir)
                || dir_chars.next().is_some() && fits(part, dir_chars.as_str())
        }
        '[' if part_chars.as_str().contains(']') => {
            let after = part_chars
                .as_str()
                .split_once(']')
                .map_or("", |(_, after)| after);
            dir_chars.next().is_some() && fits(after, dir_chars.as_str())
        }
        '?' => dir_chars.next().is_some() && fits(part_chars.as_str(), dir_chars.as_str()),
        c => dir_chars.next() == Some(c) && fits(part_chars.as_str(), dir_chars.as_str()),
    }
}

/// The names of the path `entry`: as it is written, and where its links lead.
fn names(entry: &str, base: Option<&Path>, home: Option<&Path>) -> Vec<Parts> {
    let in_home = match entry.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => home.map(|h| (h, rest)),
        _ => None,
    };
    let written = match (in_home, base) {
        (Some((home, rest)), _) => format!("{}{rest}", home.display()),
        (None, _) if is_absolute_on(entry, cfg!(windows)) => entry.to_string(),
        (None, Some(base)) => format!("{}/{entry}", base.display()),
        (None, None) => return Vec::new(),
    };
    let written = fold(&written);
    let mut out = vec![written.clone(), resolve(&written)];
    // Out of the project: by a command that runs in one of its folders, from somewhere else.
    if !entry.starts_with(['~', '/']) {
        let mut parts = entry.split('/').filter(|p| !matches!(*p, "" | "."));
        let up = parts.by_ref().take_while(|p| *p == "..").count();
        let rest = entry.rsplit("../").next().unwrap_or_default();
        if let Some(home) = home.filter(|_| up > 0 && !matches!(rest, "" | "..")) {
            out.push(fold(&format!("{}/{rest}", home.display())));
        }
    }
    // The second name of the same volume.
    let data = ["System", "Volumes", "Data"];
    if out[0].len() > 3 && out[0].iter().zip(data).all(|(part, name)| part == name) {
        out.push(out[0][3..].to_vec());
    }
    for parts in &mut out {
        for part in parts {
            *part = part.to_lowercase();
        }
    }
    out.dedup();
    out
}

/// The components of the absolute `path`, with `.`, `..` and empty ones folded.
fn fold(path: &str) -> Parts {
    fold_on(path, cfg!(windows))
}

/// [`fold`] as it reads on Windows (`windows`), where `\` parts components as `/` does and
/// `canonicalize` puts a verbatim prefix on what it resolves (`\\?\C:\…` is `C:`, …), or
/// elsewhere.
fn fold_on(path: &str, windows: bool) -> Parts {
    let path = localfs::without_verbatim_on(path, windows);
    let mut out: Parts = Vec::new();
    for part in path.split(|c| c == '/' || (windows && c == '\\')) {
        match part {
            "" | "." => {}
            ".." => drop(out.pop()),
            part => out.push(part.to_string()),
        }
    }
    out
}

/// Whether the settings `entry` is an absolute path: from `/`, or on Windows (`windows`) from a
/// drive (`C:/…`, `C:\…`).
fn is_absolute_on(entry: &str, windows: bool) -> bool {
    let b = entry.as_bytes();
    let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':';
    entry.starts_with('/') || (windows && drive && matches!(b[2], b'/' | b'\\'))
}

/// The path the components `parts` name: from `/`, or on Windows (`windows`) from the drive the
/// first one names (`C:`).
fn joined_on(parts: &[String], windows: bool) -> String {
    let drive = parts.first().filter(|_| windows).is_some_and(|first| {
        let b = first.as_bytes();
        b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
    });
    match drive {
        true => format!("{}/{}", parts[0], parts[1..].join("/")),
        false => format!("/{}", parts.join("/")),
    }
}

/// `parts` with the links in it followed, as far as it exists and has no pattern in it.
fn resolve(parts: &Parts) -> Parts {
    let literal = parts
        .iter()
        .take_while(|p| !p.contains(['*', '?', '[']))
        .count();
    for end in (1..=literal).rev() {
        let path = joined_on(&parts[..end], cfg!(windows));
        if let Ok(real) = localfs::canonicalize(&path) {
            let mut out = fold(&real.to_string_lossy());
            out.extend_from_slice(&parts[end..]);
            return out;
        }
    }
    parts.clone()
}

#[cfg(test)]
mod spelling_tests {
    use super::*;

    fn parts(p: &[&str]) -> Parts {
        p.iter().map(|s| s.to_string()).collect()
    }

    /// On Windows a resolved path carries the verbatim prefix and `\`, a written one `/` or the
    /// home folder's `\`: they fold to the same parts, so a carve-out matches the name it opens.
    #[test]
    fn windows_spellings_fold_to_the_same_parts() {
        let want = parts(&["C:", "Users", "me", ".ssh"]);
        for path in [
            r"\\?\C:\Users\me\.ssh",
            r"C:\Users\me/.ssh",
            "C:/Users/me/./x/../.ssh",
            "//?/C:/Users/me/.ssh",
        ] {
            assert_eq!(fold_on(path, true), want, "{path}");
        }
        assert_eq!(
            fold_on(r"\\?\C:\Users\me\.ssh", false),
            parts(&[r"\\?\C:\Users\me\.ssh"])
        );
        assert_eq!(
            fold_on("/home/me/x/../.ssh", false),
            parts(&["home", "me", ".ssh"])
        );
        assert!(is_absolute_on("C:/Users/me/.ssh", true));
        assert!(is_absolute_on(r"C:\Users", true));
        assert!(!is_absolute_on("C:/Users", false));
        assert!(!is_absolute_on("C:", true));
        assert!(!is_absolute_on("keys/id", true));
        assert!(is_absolute_on("/etc", false));
        assert_eq!(
            joined_on(&parts(&["C:", "Users", "me"]), true),
            "C:/Users/me"
        );
        assert_eq!(joined_on(&parts(&["C:"]), true), "C:/");
        assert_eq!(joined_on(&parts(&["home", "me"]), true), "/home/me");
        assert_eq!(joined_on(&parts(&["C:", "x"]), false), "/C:/x");
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::firewall::rules;
    use crate::policy::tier::Tier;

    /// A home directory with credential stores, and a project in it.
    fn world() -> (PathBuf, PathBuf) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = format!("sas-carveout-{}-{nanos}", std::process::id());
        let home = std::env::temp_dir().join(name).join("Home");
        let project = home.join("dev/app");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        (home, project)
    }

    #[test]
    fn what_opens_a_credential_store_or_the_home_directory() {
        let (home, project) = world();
        std::os::unix::fs::symlink(home.join(".ssh"), project.join("keys")).unwrap();
        std::fs::create_dir_all(home.join("dotfiles/aws")).unwrap();
        std::os::unix::fs::symlink(home.join("dotfiles/aws"), home.join(".aws")).unwrap();
        let h = home.to_string_lossy();
        let read = |entry: &str| CarveOut::with_home(entry, &project, Some(home.clone()));
        let all = rules::closed_reads(Tier::High);
        for entry in [
            "~/.ssh",
            "~/.ssh/",
            "~/.ssh/**",
            "~/.ssh/id_ed25519",
            "~/.ssh/id_*",
            "~/./.ssh",
            "~//.ssh",
            "~/x/../.ssh",
            "~/.SSH",
            "~/.s*",
            "~/.ss?",
            "~/.[s]sh",
            "~/.s*/**",
            "~/**/.ssh",
            "~/.config",
            "~/.config/gcloud",
            "~/.kube/config",
            "~/.aws/config",
            // It holds the token for crates.io.
            "~/.cargo",
            "../../.ssh",
            "./../../.ssh",
            // From a folder of the project.
            "../../../.ssh",
            "keys",
            "./keys/",
            "keys/id_ed25519",
            "~/dotfiles/aws",
            "~/dotfiles",
            &format!("{h}/.ssh"),
            &format!("{h}/.SSH"),
            &format!("{h}/../Home/.ssh"),
        ] {
            assert!(read(entry).opens_credentials(&all), "{entry}");
            assert!(!read(entry).opens_home(), "{entry}");
        }
        for entry in [
            "~",
            "~/",
            "~/.",
            "~/x/..",
            "~/*",
            "~/**",
            "~/.*",
            "/",
            "/**",
            "../..",
            &h,
            &format!("{h}/"),
            &format!("{h}/.."),
            &format!("{}/*", home.parent().unwrap().display()),
        ] {
            assert!(read(entry).opens_credentials(&all), "{entry}");
            assert!(read(entry).opens_home(), "{entry}");
        }
        for entry in [
            "",
            ".",
            "./docs",
            "..",
            "../lib",
            "../../shared/*.json",
            "**",
            "**/.ssh",
            "~/.ssh/config",
            "~/.ssh/known_hosts",
            "~/.ssh/id_ed25519.pub",
            "~/.sshx",
            "~/.cargo/registry/**",
            "~/.config/mytool",
            "~/.config/mytool*/**",
            "~/dev/**",
            // Not a temporary folder: the test's home may be below it.
            "/srv",
            "/opt/*",
            "~someone/.ssh",
            &format!("{h}/dev"),
        ] {
            assert!(!read(entry).opens_credentials(&all), "{entry}");
            assert!(!read(entry).opens_home(), "{entry}");
        }
        // Relaxed closes the logins of git, npm, cargo and the cloud CLIs as well.
        let relaxed = rules::closed_reads(Tier::Relaxed);
        for entry in [
            "~/.cargo",
            "~/.kube",
            "~/.kube/config",
            "~/.config/gcloud",
            "~/.npmrc",
            "~/.config",
            "~/.ssh",
            "~/.aws/config",
            "~/.zsh_history",
            "~",
        ] {
            assert!(read(entry).opens_credentials(&relaxed), "{entry}");
        }
        let _ = std::fs::remove_dir_all(home.parent().unwrap());
    }
}
