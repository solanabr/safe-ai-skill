//! What a command brings to a place without naming it: `cp -r dotfiles/. ~/` writes `~/.zshrc` when `dotfiles`
//! has one, and so does `cp dotfiles/.z* ~/`. And what comes out of an archive by its name.

use super::{copy_operands, read_options, GLOB_OPTIONS, RSYNC_VALUED};
use crate::context::shell::{Parsed, SimpleCommand, Word};
use crate::gates::creddump::{tar_does, Tar};
use std::path::{Path, PathBuf};

/// The contents of a folder, or the files in it that a pattern names, and the place they go to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Copied {
    from: PathBuf,
    names: Option<Names>,
    to: PathBuf,
    /// Whether folders are copied too.
    deep: bool,
    /// The patterns of what `rsync` leaves out.
    pub(crate) left_out: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Names {
    pattern: String,
    /// Whether a `*` stands for dotfiles too.
    dots: bool,
}

impl Names {
    fn hold(&self, name: &str) -> bool {
        let options = glob::MatchOptions {
            require_literal_leading_dot: !self.dots,
            ..GLOB_OPTIONS
        };
        glob::Pattern::new(&self.pattern).map_or(true, |p| p.matches_with(name, options))
    }
}

impl Copied {
    /// All of `from`, but for what the patterns leave out, at `to`: what an archive holds, say.
    pub(crate) fn of(from: PathBuf, to: PathBuf, left_out: Vec<String>) -> Copied {
        Copied {
            from,
            names: None,
            to,
            deep: true,
            left_out,
        }
    }

    /// Where it takes what it copies from.
    pub(super) fn from(&self) -> &Path {
        &self.from
    }

    /// The folder that it puts that in.
    pub(super) fn to(&self) -> &Path {
        &self.to
    }

    /// The file or folder that is written to `path`, if `there` is one.
    pub(crate) fn brings(&self, path: &Path, there: &dyn Fn(&Path) -> bool) -> Option<PathBuf> {
        let below = path.strip_prefix(&self.to).ok()?;
        let mut parts = below.components();
        let first = parts.next()?.as_os_str().to_string_lossy();
        let file = self.from.join(below);
        let found = (self.deep || parts.next().is_none()) && there(&file);
        let named = |names: &Names| names.hold(&first);
        let stays = |pattern: &String| leaves_out(pattern, below);
        (found && self.names.as_ref().is_none_or(named) && !self.left_out.iter().any(stays))
            .then_some(file)
    }

    /// What it puts at `place` or below it, `place` a file, a folder or a pattern for what is in one:
    /// where that comes from, and its path below `place` (empty where it is `place`, or a part of it).
    pub(crate) fn puts_at(&self, place: &Path) -> Option<(PathBuf, PathBuf)> {
        let from = || match &self.names {
            Some(names) => self.from.join(&names.pattern),
            None => self.from.clone(),
        };
        if let Ok(rest) = place.strip_prefix(&self.to) {
            let Some(first) = rest.components().next() else {
                return Some((from(), PathBuf::new()));
            };
            let first = first.as_os_str().to_string_lossy();
            let named = self.names.as_ref().is_none_or(|names| names.hold(&first));
            return (named || is_wild(&first)).then(|| (self.from.join(rest), PathBuf::new()));
        }
        let (folder, last) = (place.parent()?, place.file_name()?.to_string_lossy());
        let below = match is_wild(&last) {
            true => {
                let below = self.to.strip_prefix(folder).ok()?;
                let first = below.components().next()?.as_os_str().to_string_lossy();
                let pattern = last.into_owned();
                let names = Names {
                    pattern,
                    dots: false,
                };
                names.hold(&first).then_some(below)?
            }
            false => self.to.strip_prefix(place).ok()?,
        };
        Some((from(), below.to_path_buf()))
    }

    /// Whether what it writes is at `place` or below it.
    pub(crate) fn is_under(&self, place: &Path) -> bool {
        self.to.starts_with(place)
    }

    /// Whether it writes into the folder `path`.
    pub(crate) fn fills(&self, path: &Path) -> bool {
        let there = |file: &Path| crate::localfs::symlink_metadata(file).is_ok();
        self.to.starts_with(path) || self.brings(path, &there).is_some()
    }
}

/// Whether `rsync --exclude <pattern>` leaves out the file `below` the source: the pattern fits the end of its
/// path or of a folder on the way to it, the whole of it when it starts with `/`.
pub(crate) fn leaves_out(pattern: &str, below: &Path) -> bool {
    let plain = pattern.trim_matches('/');
    let Ok(glob) = glob::Pattern::new(plain) else {
        return false;
    };
    let options = glob::MatchOptions {
        require_literal_leading_dot: false,
        ..GLOB_OPTIONS
    };
    // `name/` is a folder's.
    let ways = below.ancestors().skip(usize::from(pattern.ends_with('/')));
    ways.into_iter().any(|way| {
        let parts: Vec<_> = way.iter().map(|part| part.to_string_lossy()).collect();
        let depth = match pattern.starts_with('/') {
            true => parts.len(),
            false => plain.split('/').count(),
        };
        let end = parts
            .len()
            .checked_sub(depth)
            .map(|at| parts[at..].join("/"));
        end.is_some_and(|end| !end.is_empty() && glob.matches_with(&end, options))
    })
}

/// Whether a guarded file is one to look for in a copied folder. A project's own files (`package.json`, its
/// repository) come with every template.
pub(super) fn counts(path: &Path) -> bool {
    path.components().any(|part| part.as_os_str() == ".claude") || path.ends_with(".mcp.json")
}

/// Whether a command of the line copies or moves a folder, or files that a pattern names.
pub(super) fn on_line(parsed: &Parsed) -> bool {
    parsed.commands.iter().any(|cmd| {
        let open = |w: &Word| is_wild(&w.text) || w.text.contains('$');
        let wild = || cmd.words.iter().skip(1).any(open);
        deep(cmd).is_some_and(|deep| deep || wild())
    })
}

/// Whether a command of the line lets a leading `*`, `?` or `[…]` stand for dotfiles too
/// ([`dotglob_change`]), for a reader that judges the line at once: where another command runs while
/// it is set, or it is set at the end, as a loop's next round starts with it (`shopt -s dotglob; shopt
/// -u dotglob; rm -rf ?x` sets it for none). A reader that follows the line's commands in order takes
/// each change as it comes: the last one before a glob wins.
pub(crate) fn dotglob(commands: &[SimpleCommand]) -> bool {
    let mut set = false;
    for cmd in commands {
        match dotglob_change(cmd) {
            Some(change) => set = change,
            None if set => return true,
            None => {}
        }
    }
    set
}

/// What `cmd` does to the option that lets a leading `*`, `?` or `[…]` stand for dotfiles too:
/// `Some(true)` where it sets it (bash's `shopt -s dotglob`, zsh's `setopt globdots` or
/// `GLOB_DOTS`, `set -o globdots`, `unsetopt noglobdots`), `Some(false)` where it unsets it
/// (`shopt -u`, `unsetopt`, `set +o`, `setopt noglobdots`), `None` where it does neither
/// (`shopt dotglob` only shows it). zsh reads an option's name in any case and with any `_` in it.
pub(crate) fn dotglob_change(cmd: &SimpleCommand) -> Option<bool> {
    let program = cmd.program();
    let args = cmd.words.get(1..).unwrap_or_default();
    let named = |word: &Word| -> Option<bool> {
        match word.text.to_ascii_lowercase().replace('_', "").as_str() {
            "dotglob" | "globdots" => Some(true),
            "noglobdots" | "nodotglob" => Some(false),
            _ => None,
        }
    };
    let mut change = None;
    match program.as_str() {
        "shopt" => {
            let unsets = args
                .iter()
                .any(|w| w.text.starts_with('-') && w.text.contains('u'));
            let sets = args
                .iter()
                .any(|w| w.text.starts_with('-') && w.text.contains('s'));
            if args.iter().any(|w| named(w) == Some(true)) && (sets || unsets) {
                change = Some(!unsets);
            }
        }
        "setopt" | "unsetopt" => {
            for word in args {
                if let Some(on) = named(word) {
                    change = Some(on == (program == "setopt"));
                }
            }
        }
        "set" => {
            let mut sign = None;
            for word in args {
                match word.text.as_str() {
                    "-o" => sign = Some(true),
                    "+o" => sign = Some(false),
                    _ => {
                        if let (Some(on), Some(by)) = (sign, named(word)) {
                            change = Some(on == by);
                        }
                        sign = None;
                    }
                }
            }
        }
        _ => {}
    }
    change
}

fn is_wild(text: &str) -> bool {
    text.contains(['*', '?', '['])
}

/// Whether `cmd` has one of these options.
fn has(cmd: &SimpleCommand, letters: &[char], names: &[&str]) -> bool {
    let words = cmd.words.iter().skip(1);
    words.into_iter().any(|w| match w.text.strip_prefix('-') {
        Some(long) if long.starts_with('-') => names.contains(&&long[1..]),
        Some(cluster) => cluster.contains(letters),
        None => false,
    })
}

/// Whether a command that copies, moves or links takes folders too.
pub(super) fn deep(cmd: &SimpleCommand) -> Option<bool> {
    match cmd.program().as_str() {
        "cp" => Some(has(cmd, &['R', 'a', 'r'], &["archive", "recursive"])),
        "rsync" => Some(has(cmd, &['a', 'r'], &["archive", "recursive"])),
        "ditto" | "mv" => Some(true),
        "install" | "ln" => Some(false),
        _ => None,
    }
}

/// The patterns after `--exclude`. None count when another option may take something back in.
fn left_out(args: &[Word]) -> Vec<String> {
    let (options, _) = read_options(args, "BMTef@", RSYNC_VALUED);
    let more = ["F", "f", "files-from", "filter", "include", "include-from"];
    if options.iter().any(|o| more.contains(&o.name.as_str())) {
        return Vec::new();
    }
    let excludes = options.into_iter().filter(|o| o.name == "exclude");
    excludes.filter_map(|o| o.value).map(|w| w.text).collect()
}

/// What `cmd` copies or moves beside the files it names, to a place that `counts`. `resolve` gives the places a
/// word can stand for, and with `dots` a `*` names dotfiles too.
pub(crate) fn copied(
    cmd: &SimpleCommand,
    dots: bool,
    resolve: &dyn Fn(&str) -> Vec<PathBuf>,
    counts: &dyn Fn(&Path) -> bool,
) -> Vec<Copied> {
    copies(cmd, dots, resolve, counts, false)
}

/// [`copied`], with the files it names one by one, wherever they go.
pub(crate) fn every_copy(
    cmd: &SimpleCommand,
    dots: bool,
    resolve: &dyn Fn(&str) -> Vec<PathBuf>,
) -> Vec<Copied> {
    copies(cmd, dots, resolve, &|_| true, true)
}

fn copies(
    cmd: &SimpleCommand,
    dots: bool,
    resolve: &dyn Fn(&str) -> Vec<PathBuf>,
    counts: &dyn Fn(&Path) -> bool,
    single: bool,
) -> Vec<Copied> {
    let program = cmd.program();
    let args = cmd.words.get(1..).unwrap_or_default();
    let Some((deep, (dest, sources))) = deep(cmd).zip(copy_operands(&program, args)) else {
        return Vec::new();
    };
    let mut targets = resolve(&dest.text);
    targets.retain(|to| counts(to));
    let mut out = Vec::new();
    if targets.is_empty() {
        return out;
    }
    let left_out = match program.as_str() {
        "rsync" => left_out(args),
        _ => Vec::new(),
    };
    let takes_its_name =
        matches!(program.as_str(), "cp" | "mv") && has(cmd, &['T'], &["no-target-directory"]);
    for source in sources {
        let text = source.text.as_str();
        let whole = text.ends_with("/.") || text == ".";
        for from in resolve(text) {
            let name = from
                .file_name()
                .map(|name| name.to_string_lossy().into_owned());
            let name = name.unwrap_or_default();
            // A pattern in the word, or in the variable of a loop that goes through it.
            let looped = text.contains('$') && !whole && !text.ends_with('/') && is_wild(&name);
            let wild = looped || source.splits && is_wild(text);
            if !wild && !deep && !(single && !crate::localfs::is_dir(&from)) {
                continue;
            }
            for to in &targets {
                let mut copy = |from: &Path, names: Option<Names>, to: PathBuf| {
                    out.push(Copied {
                        from: from.to_path_buf(),
                        names,
                        to,
                        deep,
                        left_out: left_out.clone(),
                    });
                };
                if wild {
                    let folder = from.parent().unwrap_or(&from);
                    let pattern = name.clone();
                    copy(folder, Some(Names { pattern, dots }), to.clone());
                    continue;
                }
                // Whether what is in it goes to `to`, and whether the folder itself does.
                let (inside, itself) = match program.as_str() {
                    "ditto" => (true, false),
                    _ if whole || takes_its_name => (true, false),
                    "rsync" => (text.ends_with('/'), !text.ends_with('/')),
                    // `cp -R folder/`: the contents on macOS, the folder on Linux.
                    "cp" if text.ends_with('/') => (true, true),
                    // `cp .env dist/`: a file goes into the folder, there or not.
                    _ if single && dest.text.ends_with('/') && crate::localfs::is_file(&from) => {
                        (false, true)
                    }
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

/// The files that `cmd` takes out of an archive by their names, each with the folder it puts them in.
pub(crate) fn unpacked(cmd: &SimpleCommand) -> Vec<String> {
    let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
    let in_folder = |(dir, name): (String, String)| match dir.is_empty() {
        true => name,
        false => format!("{}/{name}", dir.trim_end_matches('/')),
    };
    let found = match cmd.program().as_str() {
        "tar" | "gtar" | "bsdtar" if tar_does(&words[1..]) == Tar::Unpacks => {
            crate::gates::secrets::tar_operands(&words)
        }
        "unzip" => unzipped(&words[1..]),
        _ => Vec::new(),
    };
    found.into_iter().map(in_folder).collect()
}

/// [`unpacked`] for `unzip [options] archive [names] [-x names] [-d folder]`.
fn unzipped(words: &[&str]) -> Vec<(String, String)> {
    let mut dir = String::new();
    let mut names: Vec<&str> = Vec::new();
    let mut left = false;
    let mut words = words.iter().copied();
    while let Some(word) = words.next() {
        let Some(cluster) = word.strip_prefix('-').filter(|c| !c.is_empty()) else {
            names.extend((!left).then_some(word));
            continue;
        };
        left = cluster == "x";
        match cluster {
            "d" => dir = words.next().unwrap_or_default().to_string(),
            "P" => {
                words.next();
            }
            _ if cluster.starts_with('d') => dir = cluster[1..].to_string(),
            // It prints.
            _ if cluster.contains(['Z', 'c', 'l', 'p', 't', 'v', 'z']) => return Vec::new(),
            _ => {}
        }
    }
    let names = names.into_iter().skip(1);
    names.map(|name| (dir.clone(), name.to_string())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each command's change to dotglob, as bash and zsh read it.
    #[test]
    fn dotglob_is_set_and_unset_as_the_shells_read_it() {
        let changes = |line: &str| -> Vec<Option<bool>> {
            let parsed = crate::context::shell::parse(line);
            parsed.commands.iter().map(dotglob_change).collect()
        };
        for (line, want) in [
            ("shopt -s dotglob", Some(true)),
            ("shopt -s nullglob dotglob", Some(true)),
            ("shopt -u dotglob", Some(false)),
            ("shopt dotglob", None),
            ("shopt -q dotglob", None),
            ("setopt globdots", Some(true)),
            ("setopt GLOB_DOTS", Some(true)),
            ("setopt Glob_Dots", Some(true)),
            ("setopt noglobdots", Some(false)),
            ("unsetopt globdots", Some(false)),
            ("unsetopt NO_GLOB_DOTS", Some(true)),
            ("set -o globdots", Some(true)),
            ("set +o globdots", Some(false)),
            ("set -o noglobdots", Some(false)),
            ("set -e", None),
            ("echo dotglob", None),
        ] {
            assert_eq!(changes(line), [want], "{line}");
        }
        for (line, want) in [
            ("shopt -s dotglob; rm ?x; shopt -u dotglob", true),
            ("rm ?x; shopt -s dotglob", true),
            ("shopt -s dotglob; shopt -u dotglob; rm ?x", false),
            ("shopt -u dotglob; unsetopt globdots", false),
        ] {
            let parsed = crate::context::shell::parse(line);
            assert_eq!(dotglob(&parsed.commands), want, "{line}");
        }
    }
}
