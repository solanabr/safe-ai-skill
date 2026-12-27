//! The operands of `cp`, `mv`, `install` and `ln` (and their GNU `g` names): what a command copies,
//! moves, installs or links, and where it goes, however GNU spells a target folder (decision
//! 185): `-t DIR`, `-tDIR`, a cluster that ends in `t` (`-vtDIR`, `-vt DIR`),
//! `--target-directory=DIR`, `--target-directory DIR` and the prefixes GNU takes for it
//! (`--target=DIR`); `-T` (`--no-target-directory`), after which the last operand is never a
//! folder to go into; else the last operand. GNU takes options after operands too, and `--` ends
//! them. A value an option takes (`-m 644`, `--suffix ~`) is no operand. And which operand of a
//! copy between machines is not on this one ([`remote_path`]).

use crate::context::shell::{SimpleCommand, Word};

/// Where a copy's sources go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Dest {
    /// A folder each source goes into under its own name: a target folder, however it is spelled.
    Into(Word),
    /// The last operand: a folder the sources go into when it is one, else the file the one source
    /// becomes.
    Last(Word),
    /// The last operand after `-T`: the file the one source becomes, never a folder to go into.
    File(Word),
}

/// The operands of a copy, move, install or link ([`copy_args`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CopyArgs {
    /// The program without a GNU `g`: `cp`, `mv`, `install` or `ln`.
    pub(crate) program: &'static str,
    /// What it copies, moves or installs; for `ln`, what the links point to.
    pub(crate) sources: Vec<Word>,
    /// Where they go; `None` where the line names nowhere (a lone `cp` operand).
    pub(crate) dest: Option<Dest>,
    /// `install -d`: each operand is a folder it makes, and nothing is copied.
    pub(crate) folders: bool,
}

/// What an option takes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Arg {
    Nothing,
    Value,
    /// A value only when attached (`--backup=numbered`).
    Attached,
}

/// The long options of `program` (GNU coreutils) and what each takes.
fn long_options(program: &str) -> &'static [(&'static str, Arg)] {
    use Arg::{Attached, Nothing, Value};
    match program {
        "cp" => &[
            ("archive", Nothing),
            ("attributes-only", Nothing),
            ("backup", Attached),
            ("context", Attached),
            ("copy-contents", Nothing),
            ("debug", Nothing),
            ("dereference", Nothing),
            ("force", Nothing),
            ("interactive", Nothing),
            ("keep-directory-symlink", Nothing),
            ("link", Nothing),
            ("no-clobber", Nothing),
            ("no-dereference", Nothing),
            ("no-preserve", Value),
            ("no-target-directory", Nothing),
            ("one-file-system", Nothing),
            ("parents", Nothing),
            ("preserve", Attached),
            ("recursive", Nothing),
            ("reflink", Attached),
            ("remove-destination", Nothing),
            ("sparse", Value),
            ("strip-trailing-slashes", Nothing),
            ("suffix", Value),
            ("symbolic-link", Nothing),
            ("target-directory", Value),
            ("update", Attached),
            ("verbose", Nothing),
        ],
        "mv" => &[
            ("backup", Attached),
            ("context", Nothing),
            ("debug", Nothing),
            ("exchange", Nothing),
            ("force", Nothing),
            ("interactive", Nothing),
            ("no-clobber", Nothing),
            ("no-copy", Nothing),
            ("no-target-directory", Nothing),
            ("strip-trailing-slashes", Nothing),
            ("suffix", Value),
            ("target-directory", Value),
            ("update", Attached),
            ("verbose", Nothing),
        ],
        "install" => &[
            ("backup", Attached),
            ("compare", Nothing),
            ("context", Attached),
            ("debug", Nothing),
            ("directory", Nothing),
            ("group", Value),
            ("mode", Value),
            ("no-target-directory", Nothing),
            ("owner", Value),
            ("preserve-context", Nothing),
            ("preserve-timestamps", Nothing),
            ("strip", Nothing),
            ("strip-program", Value),
            ("suffix", Value),
            ("target-directory", Value),
            ("verbose", Nothing),
        ],
        _ => &[
            ("backup", Attached),
            ("directory", Nothing),
            ("force", Nothing),
            ("interactive", Nothing),
            ("logical", Nothing),
            ("no-dereference", Nothing),
            ("no-target-directory", Nothing),
            ("physical", Nothing),
            ("relative", Nothing),
            ("suffix", Value),
            ("symbolic", Nothing),
            ("target-directory", Value),
            ("verbose", Nothing),
        ],
    }
}

/// The short options of `program` that take a value.
fn short_values(program: &str) -> &'static [char] {
    match program {
        "install" => &['g', 'm', 'o', 'S', 't'],
        _ => &['S', 't'],
    }
}

/// The long option `name` names in `options`: itself, or the one it is the start of, as GNU takes
/// an unambiguous prefix. `None` for an unknown or ambiguous name.
fn long_option(options: &[(&'static str, Arg)], name: &str) -> Option<(&'static str, Arg)> {
    if let Some(exact) = options.iter().find(|(full, _)| *full == name) {
        return Some(*exact);
    }
    let mut starts = options.iter().filter(|(full, _)| full.starts_with(name));
    match (starts.next(), starts.next()) {
        (Some(only), None) if !name.is_empty() => Some(*only),
        _ => None,
    }
}

/// `text`, a value attached to an option in `word`, as a word of its own.
fn attached(word: &Word, text: &str) -> Word {
    Word {
        text: text.to_string(),
        dynamic: word.dynamic && text.contains(['$', '`']),
        ..word.clone()
    }
}

/// The operands of `cmd` when it is `cp`, `mv`, `install` or `ln` (also `gcp`, `gmv`, `ginstall`,
/// `gln`); `None` for any other program.
pub(crate) fn copy_args(cmd: &SimpleCommand) -> Option<CopyArgs> {
    let program = match cmd.program().as_str() {
        "cp" | "gcp" => "cp",
        "mv" | "gmv" => "mv",
        "install" | "ginstall" => "install",
        "ln" | "gln" => "ln",
        _ => return None,
    };
    let (longs, values) = (long_options(program), short_values(program));
    let (mut target, mut no_target, mut folders) = (None, false, false);
    let mut operands: Vec<Word> = Vec::new();
    let mut options = true;
    let mut words = cmd.words.iter().skip(1);
    while let Some(word) = words.next() {
        let text = word.text.as_str();
        if !options || !text.starts_with('-') || text == "-" {
            operands.push(word.clone());
            continue;
        }
        if text == "--" {
            options = false;
            continue;
        }
        if let Some(long) = text.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            let Some((full, arg)) = long_option(longs, name) else {
                continue;
            };
            let value = match (arg, inline) {
                (_, Some(value)) => Some(attached(word, value)),
                (Arg::Value, None) => words.next().cloned(),
                _ => None,
            };
            match full {
                "target-directory" => target = value.or(target),
                "no-target-directory" => no_target = true,
                "directory" if program == "install" => folders = true,
                _ => {}
            }
            continue;
        }
        // A cluster: the first letter that takes a value takes the rest of the word, or the next
        // word when nothing follows it.
        for (at, letter) in text.char_indices().skip(1) {
            if values.contains(&letter) {
                let rest = &text[at + letter.len_utf8()..];
                let value = match rest.is_empty() {
                    true => words.next().cloned(),
                    false => Some(attached(word, rest)),
                };
                if letter == 't' {
                    target = value.or(target);
                }
                break;
            }
            match letter {
                'T' => no_target = true,
                'd' if program == "install" => folders = true,
                _ => {}
            }
        }
    }
    let (sources, dest) = match (target, no_target) {
        _ if folders => (operands, None),
        (Some(dir), _) => (operands, Some(Dest::Into(dir))),
        (None, true) => match operands.pop() {
            Some(last) => (operands, Some(Dest::File(last))),
            None => (operands, None),
        },
        // A lone `ln` operand makes a link of that name in the folder the command runs in.
        (None, false) if operands.len() == 1 && program == "ln" => {
            (operands, Some(Dest::Into(Word::spelled("."))))
        }
        (None, false) if operands.len() < 2 => (operands, None),
        (None, false) => {
            let last = operands.pop().map(Dest::Last);
            (operands, last)
        }
    };
    Some(CopyArgs {
        program,
        sources,
        dest,
        folders,
    })
}

/// The path part of an operand of `scp`, `rsync` or `rclone` that is not on this machine
/// (`[user@]host:path`, `rsync://host/path`, `remote:path`); `None` for a local one.
pub(crate) fn remote_path(operand: &str) -> Option<&str> {
    remote_path_on(operand, cfg!(windows))
}

/// [`remote_path`] as it reads on Windows (`windows`) or elsewhere, so a test on any system reaches
/// both. On Windows `C:/x` is a drive's: `scp` and `rclone` take it so there. `rsync` takes `C` for a
/// host and fails, so reading the drive costs nothing. Elsewhere `c:/x` is on the host `c`.
fn remote_path_on(operand: &str, windows: bool) -> Option<&str> {
    let (host, path) = operand.split_once(':')?;
    let drive = windows && host.len() == 1 && path.starts_with(['/', '\\']);
    (!host.is_empty() && !host.contains('/') && !drive).then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::shell;

    #[test]
    fn a_drive_is_on_this_machine_where_the_system_has_drives() {
        for (operand, path) in [
            ("host:backup/", Some("backup/")),
            ("me@host:/srv/x", Some("/srv/x")),
            ("rsync://host/x", Some("//host/x")),
            ("gdrive:Documents", Some("Documents")),
            ("c:backup", Some("backup")),
            ("./a:b", None),
            ("/srv/a:b", None),
            (":x", None),
            ("Documents", None),
        ] {
            for windows in [true, false] {
                assert_eq!(remote_path_on(operand, windows), path, "{operand}");
            }
        }
        for operand in ["C:/Users/me", "C:\\Users\\me"] {
            assert_eq!(remote_path_on(operand, true), None);
            assert_eq!(remote_path_on(operand, false), operand.strip_prefix("C:"));
        }
    }

    /// The sources and where they go, as texts: `into DIR`, `last DIR`, `file F` or `-`.
    fn read(line: &str) -> (Vec<String>, String) {
        let parsed = shell::parse(line);
        let cmd = parsed.commands.last().unwrap();
        let args = copy_args(cmd).unwrap();
        let sources = args.sources.iter().map(|w| w.text.clone()).collect();
        let dest = match args.dest {
            Some(Dest::Into(w)) => format!("into {}", w.text),
            Some(Dest::Last(w)) => format!("last {}", w.text),
            Some(Dest::File(w)) => format!("file {}", w.text),
            None => "-".to_string(),
        };
        (sources, dest)
    }

    #[test]
    fn a_target_folder_is_read_however_gnu_spells_it() {
        let into_ssh = |line: &str| {
            assert_eq!(
                read(line),
                (vec!["b/k".to_string()], "into ~/.ssh".to_string()),
                "{line}"
            )
        };
        for line in [
            "cp -t ~/.ssh b/k",
            "cp -t~/.ssh b/k",
            "cp -vt~/.ssh b/k",
            "cp -vt ~/.ssh b/k",
            "cp -xt~/.ssh b/k",
            "cp --target-directory=~/.ssh b/k",
            "cp --target-directory ~/.ssh b/k",
            "cp --target=~/.ssh b/k",
            "cp --t ~/.ssh b/k",
            "cp b/k -t ~/.ssh",
            "gcp -t~/.ssh b/k",
            "mv -t~/.ssh b/k",
            "install -t~/.ssh b/k",
            "install -Dt~/.ssh b/k",
            "install -m 600 -Dt ~/.ssh b/k",
            "ln -st~/.ssh b/k",
            "ln -sft~/.ssh b/k",
        ] {
            into_ssh(line);
        }
        assert_eq!(
            read("cp -t\"$HOME\"/.ssh \"$TMPDIR\"/b/k"),
            (
                vec!["$TMPDIR/b/k".to_string()],
                "into $HOME/.ssh".to_string()
            )
        );
    }

    #[test]
    fn otherwise_the_last_operand_is_where_they_go() {
        assert_eq!(read("cp a b"), (vec!["a".into()], "last b".into()));
        assert_eq!(
            read("cp -r src/ dst/"),
            (vec!["src/".into()], "last dst/".into())
        );
        assert_eq!(
            read("install -m 644 f /usr/local/bin/"),
            (vec!["f".into()], "last /usr/local/bin/".into())
        );
        assert_eq!(
            read("install --mode 644 -o root f g /opt/"),
            (vec!["f".into(), "g".into()], "last /opt/".into())
        );
        assert_eq!(
            read("cp -S .bak --backup=numbered a b"),
            (vec!["a".into()], "last b".into())
        );
        assert_eq!(read("cp -- -t a"), (vec!["-t".into()], "last a".into()));
        assert_eq!(
            read("cp -T b/k ~/.ssh/k"),
            (vec!["b/k".into()], "file ~/.ssh/k".into())
        );
        assert_eq!(
            read("cp -rT b ~/.ssh"),
            (vec!["b".into()], "file ~/.ssh".into())
        );
        assert_eq!(
            read("ln -s ../target"),
            (vec!["../target".into()], "into .".into())
        );
        assert_eq!(read("cp lone"), (vec!["lone".into()], "-".into()));
        assert_eq!(
            read("install -d a b"),
            (vec!["a".into(), "b".into()], "-".into())
        );
    }
}
