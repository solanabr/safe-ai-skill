//! Where an interpreter or a shell takes its program from: a script, standard input, or one of its options.
//! Each reads its options its own way: `-I` has a value in Perl and none in Python, `-e` is code in Node and
//! "stop at an error" in a shell.

use super::{is_stdin_path, SHELLS};
use crate::context::shell::Word;

/// Where a command takes its program from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProgramSource {
    /// Standard input (no script, `-`, or a script path naming standard input).
    Stdin,
    /// A script file: the index of its word. Standard input is the script's data.
    Script(usize),
    /// Inline code or a module, at the index of its word: standard input is data. The same for an option
    /// after which nothing runs (`node --check`), and for a subcommand.
    Inline(usize),
}

/// The options that have a say in it. Short ones can stand in a cluster (`-Iu`, `-lc`).
#[derive(Default)]
struct Options {
    /// Letters before inline code, or after which nothing runs.
    code: &'static str,
    /// Letters before the script.
    file: &'static str,
    /// Letters with a value: the rest of the cluster, or the next word.
    value: &'static str,
    /// Letters that have the rest of the cluster as their value, and never a word.
    rest: &'static str,
    long_code: &'static [&'static str],
    long_value: &'static [&'static str],
}

fn options(name: &str) -> Options {
    match name {
        "python" | "python2" | "python3" | "pypy" | "pypy3" => Options {
            code: "cm",
            value: "WX",
            long_value: &["--check-hash-based-pycs"],
            ..Options::default()
        },
        "perl" => Options {
            code: "eE",
            value: "I",
            rest: "CDFMdimx",
            ..Options::default()
        },
        "ruby" => Options {
            code: "e",
            value: "CEIr",
            rest: "0FKTWix",
            long_value: &["--disable", "--enable", "--encoding"],
            ..Options::default()
        },
        "php" => Options {
            code: "BERlrsw",
            file: "Ff",
            value: "Scdtz",
            long_code: &["--run", "--syntax-check"],
            ..Options::default()
        },
        "node" | "nodejs" | "ts-node" | "tsx" | "esrun" => Options {
            code: "cep",
            value: match name {
                "ts-node" => "CDIOPr",
                _ => "Cr",
            },
            long_code: &["--check", "--eval", "--print"],
            long_value: &[
                "--compiler",
                "--compiler-options",
                "--conditions",
                "--env-file",
                "--env-file-if-exists",
                "--experimental-loader",
                "--import",
                "--input-type",
                "--loader",
                "--project",
                "--require",
                "--title",
                "--tsconfig",
                "--watch-path",
            ],
            ..Options::default()
        },
        "bun" => Options {
            code: "ep",
            value: "Fcdlr",
            long_code: &["--eval", "--print"],
            long_value: &[
                "--conditions",
                "--config",
                "--cwd",
                "--define",
                "--env-file",
                "--filter",
                "--import",
                "--loader",
                "--preload",
                "--require",
                "--tsconfig-override",
            ],
            ..Options::default()
        },
        "deno" => Options {
            value: "Lc",
            long_value: &[
                "--cert",
                "--config",
                "--ext",
                "--import-map",
                "--location",
                "--log-level",
                "--preload",
                "--seed",
            ],
            ..Options::default()
        },
        "fish" => Options {
            code: "c",
            value: "CDdfo",
            long_code: &["--command"],
            long_value: &["--debug", "--debug-output", "--features", "--init-command"],
            ..Options::default()
        },
        // The other shells.
        _ => Options {
            code: "c",
            value: "Oo",
            long_value: &["--init-file", "--rcfile"],
            ..Options::default()
        },
    }
}

/// Where the interpreter or shell `name` takes its program from, whose arguments are `words[from..]`.
pub(super) fn source_at(name: &str, words: &[Word], from: usize) -> ProgramSource {
    let text = |i: usize| words.get(i).map(|w| w.text.as_str());
    let script = |i: usize| match text(i) {
        Some(path) if !is_stdin_path(path) => ProgramSource::Script(i),
        _ => ProgramSource::Stdin,
    };
    let runtime = matches!(name, "bun" | "deno");
    let mut i = from;
    if matches!(name, "pwsh" | "powershell") {
        return powershell(words, from);
    }
    if runtime {
        // `bun x.ts`, `bun run x`, `deno -A x.ts`. Another subcommand runs no program that is given here.
        match text(i) {
            Some("run") => i += 1,
            Some(word) if word.starts_with('-') || word.contains('.') => {}
            _ => return ProgramSource::Inline(i),
        }
    }
    let shell = SHELLS.contains(&name);
    let options = options(name);
    while let Some(arg) = text(i) {
        if arg == "--" || shell && arg == "-" {
            return script(i + 1);
        }
        if arg == "-" {
            return ProgramSource::Stdin;
        }
        // `+o posix`
        let signs = if shell { &['-', '+'][..] } else { &['-'][..] };
        let Some(letters) = arg.strip_prefix(signs).filter(|rest| !rest.is_empty()) else {
            return script(i);
        };
        i += 1;
        if letters.starts_with('-') {
            let option = arg.split('=').next().unwrap_or(arg);
            if options.long_code.contains(&option) {
                return ProgramSource::Inline(if option == arg { i } else { i - 1 });
            }
            i += usize::from(options.long_value.contains(&arg));
            continue;
        }
        for (at, letter) in letters.char_indices() {
            let last = at + letter.len_utf8() == letters.len();
            let next = if last { i } else { i - 1 };
            if options.code.contains(letter) {
                return ProgramSource::Inline(next);
            }
            if options.file.contains(letter) {
                return script(next);
            }
            if shell && letter == 's' {
                return ProgramSource::Stdin;
            }
            if options.value.contains(letter) {
                i = next + 1;
                break;
            }
            if options.rest.contains(letter) {
                break;
            }
        }
    }
    match runtime {
        true => ProgramSource::Inline(i),
        false => ProgramSource::Stdin,
    }
}

/// [`source_at`] for PowerShell, whose options are words in any case, cut short as one likes (`-nop`, `-ex`).
fn powershell(words: &[Word], from: usize) -> ProgramSource {
    const VALUE: &[&str] = &[
        "configurationfile",
        "configurationname",
        "custompipename",
        "executionpolicy",
        "inputformat",
        "outputformat",
        "psconsolefile",
        "settingsfile",
        "version",
        "windowstyle",
        "workingdirectory",
    ];
    let text = |i: usize| words.get(i).map(|w| w.text.as_str());
    let mut i = from;
    while let Some(arg) = text(i) {
        let Some(option) = arg.strip_prefix('-') else {
            return ProgramSource::Script(i);
        };
        i += 1;
        let option = option.to_ascii_lowercase();
        let short_for = |name: &str| !option.is_empty() && name.starts_with(&option);
        let inline = matches!(option.as_str(), "ec" | "cwa" | "commandwithargs")
            || short_for("command")
            || short_for("encodedcommand");
        if option.is_empty() || (inline || short_for("file")) && text(i) == Some("-") {
            return ProgramSource::Stdin;
        }
        if inline {
            return ProgramSource::Inline(i);
        }
        if short_for("file") {
            return ProgramSource::Script(i);
        }
        let valued = matches!(option.as_str(), "ep" | "if" | "of" | "wd");
        i += usize::from(valued || VALUE.iter().any(|name| short_for(name)));
    }
    ProgramSource::Stdin
}
