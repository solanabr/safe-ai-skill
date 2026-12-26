//! What a command prints, where a line uses it as a part of a path:
//! `V=$(cat VERSION); cd out/$V && tar czf ../a.tgz .`. Below a folder that the line spells out, such a
//! part is one name, as a name is that a loop reads. Where the command passes on lines of a file that the
//! hook can read (`cat VERSION`, `head -1 f`, `$(<f)`), these lines say so: with a `..`, a `/` or a `~`
//! at the start of one it may be anything, as before. So it may at the start of a word
//! (`cd "$(cat d.txt)"`), and in a folder that holds a guarded place (`~/$V`), or that the line makes a
//! link.
//!
//! [`crate::gates::unknowns::LineNames`] asks here, and through it every guard but that of locks, whose
//! rule for all of a folder is its own.

use std::cell::OnceCell;
use std::path::{Component, Path};

use crate::context::shell::{self, Parsed, SimpleCommand, Word};
use crate::gates::readfrom::{passes, text_at, Seen};
use crate::gates::targets::{self, Retooled};
use crate::gates::unknowns::UNSET;
use crate::gates::{envread, secretpath};

/// Which lines of a file a command prints.
#[derive(Debug, Clone, PartialEq)]
enum Lines {
    All,
    First(usize),
    /// Those that start with a text, or hold it.
    With {
        text: String,
        starts: bool,
    },
}

/// A file whose lines a command prints.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Printed {
    file: Word,
    lines: Lines,
}

/// The files whose lines the command substitution `code` prints, to look at. `None` where what it prints
/// may be anything: the line does not show the code, changes one of its programs, or has it print a path.
pub(crate) fn printed(code: &str, tools: &Retooled) -> Option<Vec<Printed>> {
    // `$(<f)`
    let given = code.trim_start().strip_prefix('<');
    let given = given.filter(|file| !file.starts_with(['<', '(', '&']));
    let code = given.map_or_else(|| code.to_string(), |file| format!("cat {file}"));
    let parsed = shell::parse(&code);
    if parsed.unparseable || !parsed.opaque_shell_scripts.is_empty() || parsed.commands.is_empty() {
        return None;
    }
    of_commands(&parsed, 0..parsed.commands.len(), tools)
}

/// [`printed`] for the commands `range` of `parsed`, a pipe into a `read`.
pub(crate) fn of_commands(
    parsed: &Parsed,
    range: std::ops::Range<usize>,
    tools: &Retooled,
) -> Option<Vec<Printed>> {
    let mut found = Vec::new();
    for at in range {
        let cmd = parsed.commands.get(at)?;
        let program = cmd.program();
        if tools.renames(&program) {
            return None;
        }
        let args = cmd.words.get(1..).unwrap_or_default();
        if matches!(program.as_str(), "echo" | "printf" | "print") {
            if args.iter().any(|word| leads(&word.text)) {
                return None;
            }
            continue;
        }
        // Any other program prints a name.
        let Some(files) = passes(cmd) else {
            continue;
        };
        let streams = parsed.streams_of(at);
        let given = streams.iter().flat_map(|s| s.read());
        let files: Vec<&Word> = files.into_iter().chain(given).collect();
        if files.is_empty() && !streams.is_some_and(|s| s.pipes_in) {
            return None;
        }
        let lines = lines_of(cmd);
        found.extend(files.into_iter().map(|file| Printed {
            file: file.clone(),
            lines: lines.clone(),
        }));
    }
    Some(found)
}

/// Which lines `cmd`, one of those that pass lines on, prints of a file.
fn lines_of(cmd: &SimpleCommand) -> Lines {
    let args: Vec<&str> = cmd.words.iter().skip(1).map(|w| w.text.as_str()).collect();
    match cmd.program().as_str() {
        "head" => {
            let count = args.iter().enumerate().find_map(|(at, arg)| {
                let number = arg.strip_prefix("-n").or_else(|| arg.strip_prefix('-'))?;
                match number {
                    "" => args.get(at + 1)?.parse().ok(),
                    number => number.parse().ok(),
                }
            });
            Lines::First(count.unwrap_or(10))
        }
        "grep" | "egrep" | "fgrep" => {
            let options: String = args
                .iter()
                .filter_map(|arg| arg.strip_prefix('-'))
                .collect();
            let pattern = args.iter().find(|arg| !arg.starts_with('-'));
            let Some(pattern) = pattern.filter(|_| !options.contains(['v', 'i', 'e', 'y'])) else {
                return Lines::All;
            };
            let text = pattern.trim_start_matches('^');
            match text.is_empty() || text.contains(|c: char| "\\[](){}*+?|.$^`".contains(c)) {
                true => Lines::All,
                false => Lines::With {
                    text: text.to_string(),
                    starts: text.len() < pattern.len(),
                },
            }
        }
        _ => Lines::All,
    }
}

/// Whether a word of `text` leads out of the folder it stands below: it starts at the root or a home, or
/// steps back.
fn leads(text: &str) -> bool {
    text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`'))
        .any(|word| word.starts_with(['/', '~']) || word.split('/').any(|part| part == ".."))
}

/// A line, for the files its commands print and the folders it uses the names in.
#[derive(Debug)]
pub(crate) struct Asked {
    parsed: Parsed,
    seen: OnceCell<Option<Seen>>,
}

impl Asked {
    pub(crate) fn of(parsed: &Parsed) -> Asked {
        Asked {
            parsed: parsed.clone(),
            seen: OnceCell::new(),
        }
    }

    /// What the line does with files; worked out once, for a line that needs it.
    fn seen(&self) -> Option<&Seen> {
        let seen = self.seen.get_or_init(|| {
            let tools = Retooled::of(&self.parsed);
            let cwd = envread::line_folder()?;
            let commands = self.parsed.commands.iter();
            let mut files: Vec<Word> = commands
                .filter_map(passes)
                .flatten()
                .cloned()
                .chain(self.parsed.input_files.iter().map(|f| Word::spelled(f)))
                .collect();
            files.dedup();
            Some(Seen::placing(&self.parsed, &tools, &cwd, &files))
        });
        seen.as_ref()
    }

    /// Whether each of `files`, whose lines a part of a word prints, holds only names there.
    pub(crate) fn holds_names(&self, files: &[Printed]) -> bool {
        files.iter().all(|printed| {
            let texts = self.seen().and_then(|seen| seen.texts(&printed.file));
            texts.is_some_and(|texts| {
                texts.iter().all(|text| {
                    let mut lines: Box<dyn Iterator<Item = &str>> = Box::new(text.lines());
                    lines = match &printed.lines {
                        Lines::All => lines,
                        Lines::First(count) => Box::new(lines.take(*count)),
                        Lines::With { text, starts } => Box::new(lines.filter(move |line| {
                            line.starts_with(text) || (!starts && line.contains(text))
                        })),
                    };
                    !lines.any(leads)
                })
            })
        })
    }

    /// Whether `before`, what a word spells before a part of it, ends in a folder that the line spells out
    /// and that no guarded place is in as one name.
    pub(crate) fn below_a_folder(&self, before: &str) -> bool {
        let before = before.replace(['"', '\''], "");
        let Some((folder, _)) = before.rsplit_once('/') else {
            return false;
        };
        let home = || Some(self.seen()?.homes.first()?.to_string_lossy().into_owned());
        let folder = match folder.strip_prefix('~') {
            Some(below) if below.is_empty() || below.starts_with('/') => {
                home().map(|home| format!("{home}{below}"))
            }
            _ => Some(folder.to_string()),
        };
        let Some(folder) = folder.as_deref() else {
            return false;
        };
        let parts = || folder.split('/').filter(|part| !matches!(*part, "" | "."));
        let odd = |part: &str| part.contains(['$', '`', '~', '*', '?', '[', '{', '\\']);
        if parts().next().is_none() || parts().any(odd) {
            return false;
        }
        // Below a folder that a variable names which nothing sets, by what is spelled out after it.
        if folder.starts_with(UNSET) {
            return parts().all(is_plain);
        }
        !folder.contains(UNSET) && self.seen().is_some_and(|seen| seen.is_open(folder))
    }
}

/// Whether `part` is the name of no store of a home: not a dot name, and not a system's folder in it.
fn is_plain(part: &str) -> bool {
    let lower = part.to_lowercase();
    !part.starts_with('.') && !matches!(lower.as_str(), "library" | "appdata")
}

impl Seen {
    /// What the files that `file` may name on the line hold now; none where none is there. `None` for one
    /// that the hook cannot read or place, or that the line itself may write.
    fn texts(&self, file: &Word) -> Option<Vec<String>> {
        let paths = self.named.iter().find(|(text, _)| *text == file.text);
        let paths = &paths?.1[..];
        if paths.is_empty() || self.writes_to(file, paths) {
            return None;
        }
        let mut texts = Vec::new();
        for path in paths {
            texts.extend(text_at(path)?);
        }
        Some(texts)
    }

    /// Whether `folder`, from each folder the line is in, holds no guarded place as one name in it, nor is
    /// one, and no part of it is a link the line makes.
    fn is_open(&self, folder: &str) -> bool {
        let mut parts = folder.split('/');
        if self.links || parts.any(|part| self.link_names.iter().any(|link| link == part)) {
            return false;
        }
        !self.dirs.is_empty()
            && self.dirs.iter().all(|dir| {
                let path = targets::lexical(&dir.join(folder));
                self.holds_no_place(&crate::localfs::resolved_prefix(&path))
            })
    }

    fn holds_no_place(&self, path: &Path) -> bool {
        let homes = &self.homes;
        let names: Vec<String> = homes
            .iter()
            .map(|home| home.to_string_lossy().into_owned())
            .collect();
        if path.parent().is_none()
            || homes.iter().any(|home| home.starts_with(path))
            || self
                .kept
                .iter()
                .any(|place| place.starts_with(path) || path.starts_with(place))
            || secretpath::data_dir_reach(&path.to_string_lossy(), &names).is_some()
        {
            return false;
        }
        let bases = self.root.iter().chain(homes.iter());
        let below = bases
            .filter_map(|base| path.strip_prefix(base).ok())
            .next()
            .unwrap_or(Path::new(""));
        below.components().all(|part| match part {
            Component::Normal(name) => is_plain(&name.to_string_lossy()),
            _ => false,
        })
    }
}
