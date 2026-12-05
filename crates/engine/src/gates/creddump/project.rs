//! Scripts and programs that the project holds, as what a wallet may be given to as its signer
//! ([`super::signer_uses`]): a file of its own run by itself, by a shell or by its interpreter, a package
//! with `go run`, a target of its makefile or justfile, its tests with `pytest` or `go test`. Not code in an
//! argument or on standard input, a module, a program from the `PATH`, or a file that is elsewhere or that
//! the line writes or fetches.

use std::path::{Path, PathBuf};

use super::{expand_vars, resolve_all, OwnCode, METADATA};
use crate::context::shell::{self, Parsed, SimpleCommand, Word};

const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh"];

/// Programs that build what the project then runs.
const BUILDERS: &[&str] = &[
    "anchor", "cargo", "cc", "clang", "gcc", "go", "just", "make", "tsc",
];

/// Programs that are given a script and change nothing in it.
const READERS: &[&str] = &[
    "cat",
    "diff",
    "grep",
    "head",
    "less",
    "rg",
    "ruff",
    "shellcheck",
    "shfmt",
    "tail",
    "wc",
];

/// Folders of a project with code of others.
const FETCHED: &[&str] = &[
    ".git",
    ".venv",
    "node_modules",
    "site-packages",
    "vendor",
    "venv",
];

/// Files that `make` and `just` take their targets from.
const BUILD_FILES: &[&str] = &[
    "Makefile",
    "makefile",
    "GNUmakefile",
    "justfile",
    "Justfile",
    ".justfile",
];

/// How `commands[c]` runs code that the project at `root` holds.
pub(super) fn code(parsed: &Parsed, c: usize, cwds: &[PathBuf], root: &Path) -> Option<OwnCode> {
    let words = &parsed.commands.get(c)?.words;
    let program = shell::base_name(&words.first().filter(|w| !w.dynamic)?.text);
    if matches!(program.as_str(), "make" | "gmake" | "just") {
        return builds(words, cwds).then_some(OwnCode {
            args: 1,
            plain: false,
            sets: true,
        });
    }
    let tests = |program: &str| match program {
        "pytest" => true,
        "go" => words.get(1).is_some_and(|word| word.text == "test"),
        _ => false,
    };
    if tests(&program) {
        let args = words.len();
        let inside = |dir: &PathBuf| {
            let dir = crate::localfs::canonicalize(dir);
            dir.is_ok_and(|dir| dir.starts_with(root))
        };
        return cwds.iter().any(inside).then_some(OwnCode {
            args,
            plain: false,
            sets: false,
        });
    }
    let at = file_at(words, &program)?;
    let file = words.get(at).filter(|w| !w.dynamic)?.text.as_str();
    let builds = parsed
        .commands
        .iter()
        .any(|cmd| BUILDERS.contains(&cmd.program().as_str()));
    let own = |real: PathBuf| {
        let below = real.strip_prefix(root).ok().map(Path::components);
        below.is_some_and(|mut parts| {
            !parts.any(|part| FETCHED.iter().any(|f| part.as_os_str() == *f))
        })
    };
    let held = |path: PathBuf| match crate::localfs::canonicalize(&path) {
        Ok(real) => own(real),
        // What a build on the line makes may not be there yet.
        Err(_) => {
            let folder = path
                .parent()
                .and_then(|dir| crate::localfs::canonicalize(dir).ok());
            builds && folder.is_some_and(own)
        }
    };
    let mut paths = expand_vars(file)
        .into_iter()
        .flat_map(|file| resolve_all(&file, cwds));
    (paths.any(held) && !is_written(parsed, file)).then_some(OwnCode {
        args: at + 1,
        plain: true,
        sets: false,
    })
}

/// Whether `make` or `just` runs a target of the build file in a folder that the line is in.
fn builds(words: &[Word], cwds: &[PathBuf]) -> bool {
    const ELSEWHERE: &[&str] = &[
        "-f",
        "-C",
        "-I",
        "-d",
        "--file",
        "--makefile",
        "--directory",
        "--eval",
        "--justfile",
        "--working-directory",
    ];
    let elsewhere = words.iter().skip(1).any(|word| {
        let option = word.text.split('=').next().unwrap_or_default();
        let short = option.starts_with('-') && !option.starts_with("--");
        ELSEWHERE.contains(&option) || (short && option.contains(['f', 'C', 'I', 'd']))
    });
    let held = |dir: &PathBuf| {
        BUILD_FILES
            .iter()
            .any(|f| crate::localfs::is_file(dir.join(f)))
    };
    !elsewhere && cwds.iter().any(held)
}

/// The word that names the script or the program that a command runs.
fn file_at(words: &[Word], program: &str) -> Option<usize> {
    let text = |at: usize| words.get(at).map(|word| word.text.as_str());
    // The first operand after the options, of which some take a value; none with code in one of them.
    let operand = |from: usize, values: &[&str], code: &[char]| {
        let mut at = from;
        loop {
            let word = text(at)?;
            if values.contains(&word) {
                at += 1;
            } else if !word.starts_with(['-', '+']) {
                return Some(at);
            } else if word == "-" || word.starts_with("--") || word.contains(code) {
                return None;
            }
            at += 1;
        }
    };
    if SHELLS.contains(&program) {
        return operand(1, &["-o", "-O", "+o", "+O"], &['c', 'i', 's']);
    }
    if program == "go" {
        let at = match text(1)? {
            "run" => operand(2, &["-tags", "-ldflags", "-gcflags"], &['@']).or_else(|| {
                // `-race`, `-v`
                (2..words.len()).find(|at| text(*at).is_some_and(|w| !w.starts_with('-')))
            })?,
            _ => return None,
        };
        let package = text(at)?;
        return (package.starts_with('.') || package.ends_with(".go")).then_some(at);
    }
    if let Some(at) = shell::interpreter_at(words) {
        let name = shell::base_name(text(at)?);
        return match name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.') {
            "python" => operand(at + 1, &["-W", "-X"], &['c', 'm', 'i']),
            "ruby" | "php" => {
                Some(at + 1).filter(|at| text(*at).is_some_and(|w| !w.starts_with('-')))
            }
            _ => None,
        };
    }
    text(0)?.contains('/').then_some(0)
}

/// Whether the line may write the script `file` or put another one in its place: a redirect goes to it,
/// or a command names it that does not run it, read it or only change its mode.
fn is_written(parsed: &Parsed, file: &str) -> bool {
    let name = |text: &str| text.rsplit('/').next().unwrap_or(text).to_string();
    let script = name(file);
    let names = |text: &str| name(text.rsplit('=').next().unwrap_or(text)) == script;
    let writes = |cmd: &SimpleCommand| {
        let program = cmd.program();
        let quiet = METADATA.contains(&program.as_str()) || READERS.contains(&program.as_str());
        let runs = cmd.words.iter().take(1).any(|word| names(&word.text))
            || shell::carried_at(&cmd.words).is_some()
            || file_at(&cmd.words, &program).is_some_and(|at| names(&cmd.words[at].text));
        !quiet && !runs && cmd.words.iter().skip(1).any(|word| names(&word.text))
    };
    parsed.output_files.iter().any(|to| names(to)) || parsed.commands.iter().any(writes)
}
