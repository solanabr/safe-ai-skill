//! What a copy brings with it: `cp -r dotfiles/. ~/` writes `~/.zshrc` when `dotfiles` has one, and so does
//! `cp dotfiles/.z* ~/`.

use super::{copy_operands, could_be};
use crate::context::shell::{Parsed, SimpleCommand};
use std::path::{Path, PathBuf};

/// The contents of a folder, or the files in it that a pattern names, and the place they go to.
pub(crate) struct Copied {
    from: PathBuf,
    names: Option<String>,
    to: PathBuf,
    /// Whether folders are copied too.
    deep: bool,
}

impl Copied {
    /// The file or folder that is written to `path`, if `there` is one.
    pub(crate) fn brings(&self, path: &Path, there: &dyn Fn(&Path) -> bool) -> Option<PathBuf> {
        let below = path.strip_prefix(&self.to).ok()?;
        let mut parts = below.components();
        let first = parts.next()?.as_os_str().to_string_lossy();
        let file = self.from.join(below);
        let found = (self.deep || parts.next().is_none()) && there(&file);
        let named = |names: &String| could_be(names, &first);
        (found && self.names.as_ref().is_none_or(named)).then_some(file)
    }

    /// Whether it writes into the folder `path`.
    pub(crate) fn fills(&self, path: &Path) -> bool {
        let there = |file: &Path| crate::localfs::symlink_metadata(file).is_ok();
        self.to.starts_with(path) || self.brings(path, &there).is_some()
    }
}

/// Whether a guarded file is one to look for in a copied folder. A project's own files (`package.json`, its
/// repository) come with every template.
pub(super) fn counts(path: &Path) -> bool {
    path.components().any(|part| part.as_os_str() == ".claude") || path.ends_with(".mcp.json")
}

/// Whether a command of the line copies or moves a folder, or files that a pattern names.
pub(super) fn on_line(parsed: &Parsed) -> bool {
    parsed.commands.iter().any(|cmd| {
        let wild = || cmd.words.iter().skip(1).any(|w| is_wild(&w.text));
        deep(cmd).is_some_and(|deep| deep || wild())
    })
}

fn is_wild(text: &str) -> bool {
    text.contains(['*', '?', '['])
}

/// Whether a command that copies, moves or links takes folders too.
fn deep(cmd: &SimpleCommand) -> Option<bool> {
    let has = |letters: &[char], names: &[&str]| {
        let words = cmd.words.iter().skip(1);
        words.into_iter().any(|w| match w.text.strip_prefix('-') {
            Some(long) if long.starts_with('-') => names.contains(&&long[1..]),
            Some(cluster) => cluster.contains(letters),
            None => false,
        })
    };
    match cmd.program().as_str() {
        "cp" => Some(has(&['R', 'a', 'r'], &["archive", "recursive"])),
        "rsync" => Some(has(&['a', 'r'], &["archive", "recursive"])),
        "ditto" | "mv" => Some(true),
        "install" | "ln" => Some(false),
        _ => None,
    }
}

/// What `cmd` copies or moves beside the files it names, to a place that `counts`. `resolve` gives the places a
/// word can stand for.
pub(crate) fn copied(
    cmd: &SimpleCommand,
    resolve: &dyn Fn(&str) -> Vec<PathBuf>,
    counts: &dyn Fn(&Path) -> bool,
) -> Vec<Copied> {
    let program = cmd.program();
    let args = cmd.words.get(1..).unwrap_or_default();
    let Some((deep, (dest, sources))) = deep(cmd).zip(copy_operands(&program, args)) else {
        return Vec::new();
    };
    let mut targets = resolve(&dest.text);
    targets.retain(|to| counts(to));
    let mut out = Vec::new();
    for source in sources {
        if targets.is_empty() {
            break;
        }
        let text = source.text.as_str();
        let wild = source.splits && is_wild(text);
        if !wild && !deep {
            continue;
        }
        for from in resolve(text) {
            let name = from
                .file_name()
                .map(|name| name.to_string_lossy().into_owned());
            let name = name.unwrap_or_default();
            for to in &targets {
                let mut copy = |from: &Path, names: Option<String>, to: PathBuf| {
                    let from = from.to_path_buf();
                    out.push(Copied {
                        from,
                        names,
                        to,
                        deep,
                    });
                };
                if wild {
                    let folder = from.parent().unwrap_or(&from);
                    copy(folder, Some(name.clone()), to.clone());
                    continue;
                }
                // Whether what is in it goes to `to`, and whether the folder itself does.
                let (inside, itself) = match program.as_str() {
                    "ditto" => (true, false),
                    _ if text.ends_with("/.") || text == "." => (true, false),
                    "rsync" => (text.ends_with('/'), !text.ends_with('/')),
                    // `cp -R folder/`: the contents on macOS, the folder on Linux.
                    "cp" if text.ends_with('/') => (true, true),
                    _ => (!crate::localfs::is_dir(to), true),
                };
                if inside {
                    copy(&from, None, to.clone());
                }
                if itself {
                    copy(&from, None, to.join(&name));
                }
            }
        }
    }
    out
}
