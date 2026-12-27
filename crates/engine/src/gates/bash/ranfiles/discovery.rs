use std::path::{Path, PathBuf};

use super::awk;
use super::programs::Tongue;
use super::reader::File;
use crate::context;
use crate::context::shell::{base_name, SimpleCommand, Word};
use crate::gates::fetchexec;

/// Programs that run the test files they are given, and find their own without any.
const TEST_RUNNERS: &[&str] = &["mocha", "_mocha", "ts-mocha", "jest", "vitest"];
/// Words before a test runner that start it (`yarn run ts-mocha`, `npx jest`, `pnpm exec vitest`).
pub(super) const STARTERS: &[&str] = &[
    "npx", "pnpx", "bunx", "yarn", "pnpm", "npm", "run", "exec", "dlx",
];

/// Shells that run the script file they are given.
const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh"];

/// How the code of a script runs, and so how it is given inline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Kind {
    /// `python3 -c`.
    Python,
    /// `node -e`.
    Node,
    /// `bash -c`: a script a shell runs or sources.
    Shell,
}

impl Kind {
    /// The line that runs `text` given inline.
    pub(super) fn inline(self, text: &str) -> String {
        match self {
            Kind::Python => format!("python3 -c {}", quoted(text)),
            Kind::Node => format!("node -e {}", quoted(text)),
            Kind::Shell => text.to_string(),
        }
    }
}

/// The language of a code file, by its extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Language {
    Node,
    Python,
    Rust,
}

pub(super) fn language_of(path: &Path) -> Option<Language> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" => Some(Language::Node),
        "py" => Some(Language::Python),
        "rs" => Some(Language::Rust),
        _ => None,
    }
}

/// Whether a line or a script may run a script file: it names an interpreter
/// [`fetchexec::script_file`] knows, a shell, `source` or `.`, a path, or what runs a script by its
/// name ([`super::recipes`]). A cheap check before the parse.
pub(super) fn may_run_a_script(text: &str) -> bool {
    const NAMES: &[&str] = &[
        "python", "node", "tsx", "ts-node", "esrun", "bun", "deno", "uv", "zx", "sh", "source",
        ". ", "/", "\\", "npm", "yarn", "make", "run-s", "run-p",
    ];
    let lower = text.to_ascii_lowercase();
    NAMES.iter().any(|name| lower.contains(name))
        || (super::SCRIPT_FINDINGS
            && ["perl", "ruby", "awk"]
                .iter()
                .any(|name| lower.contains(name)))
}

/// The script file `cmd` runs: what to call the run, the word that names the file, and how its
/// code runs when the line says so. An interpreter's ([`fetchexec::script_file`]), a shell's
/// (`bash -e x.sh`), one that `source` or `.` reads, or a file run as a program (`./x.sh`), whose
/// first line or extension tells ([`kind_of`]).
pub(super) fn ran_script(cmd: &SimpleCommand) -> Option<(String, &Word, Option<Kind>)> {
    if let Some((what, word, python)) = fetchexec::script_file(cmd) {
        // `node --check x.js` runs none of it.
        let options = cmd.words.iter().skip(1).map(|word| word.text.as_str());
        let mut options = options.take_while(|text| text.starts_with('-'));
        let node = matches!(cmd.program().as_str(), "node" | "nodejs");
        if node && options.any(|text| matches!(text, "--check" | "-c")) {
            return None;
        }
        let kind = if python { Kind::Python } else { Kind::Node };
        return Some((what, word, Some(kind)));
    }
    if let Some((what, word)) = zx_script(cmd) {
        return Some((what, word, Some(Kind::Node)));
    }
    let first = cmd.words.first()?;
    let program = cmd.program();
    let at = match program.as_str() {
        "source" | "." => 1,
        shell if SHELLS.contains(&shell) => shell_script_at(&cmd.words)?,
        _ if first.text.contains('/') || (cfg!(windows) && first.text.contains('\\')) => {
            return Some((first.text.clone(), first, None));
        }
        _ => return None,
    };
    let word = cmd.words.get(at)?;
    Some((format!("{program} {}", word.text), word, Some(Kind::Shell)))
}

/// The Perl or Ruby script file `cmd` runs (`perl -w x.pl`, `ruby -I lib x.rb`): what to call the
/// run, the word that names the file, and its language. None for code given inline (`-e`) or on its
/// input, a file the interpreter looks for itself (`-S`), or one in a folder it changes to
/// (`ruby -C dir`). An option word with an `e` in it is taken for inline code.
pub(super) fn tongue_script(cmd: &SimpleCommand) -> Option<(String, &Word, Tongue)> {
    let program = cmd.program();
    let tongue = tongue_named(&program)?;
    if tongue == Tongue::Awk {
        let Some(awk::Program::File(at)) = awk::program_of(cmd) else {
            return None;
        };
        let word = cmd.words.get(at)?;
        let named = !fetchexec::is_stdin_path(&word.text);
        return named.then(|| (format!("{program} -f {}", word.text), word, tongue));
    }
    // Options whose value is the next word when it is not joined to them.
    let valued: &[&str] = match tongue {
        Tongue::Ruby => &["-I", "-r", "-E"],
        _ => &["-I"],
    };
    let mut at = 1;
    loop {
        let word = cmd.words.get(at)?;
        let text = word.text.as_str();
        match text {
            "--" => {
                let word = cmd.words.get(at + 1)?;
                return Some((format!("{program} {}", word.text), word, tongue));
            }
            "-" => return None,
            _ if valued.contains(&text) => at += 2,
            _ if text.starts_with("--") => at += 1,
            _ if text.len() > 1 && text.starts_with('-') => {
                let letters = &text[1..];
                let other = match tongue {
                    Tongue::Ruby => 'C',
                    _ => 'E',
                };
                if letters.contains(['e', 'S', other]) {
                    return None;
                }
                at += 1;
            }
            _ => return Some((format!("{program} {text}"), word, tongue)),
        }
    }
}

/// The language of an interpreter by its name: `perl`, `perl5.36`, `ruby`, `ruby3.3`.
fn tongue_named(name: &str) -> Option<Tongue> {
    let versioned = |rest: &str| rest.chars().all(|c| c.is_ascii_digit() || c == '.');
    if name.strip_prefix("perl").is_some_and(versioned) {
        return Some(Tongue::Perl);
    }
    if awk::AWKS.contains(&name) {
        return Some(Tongue::Awk);
    }
    name.strip_prefix("ruby")
        .is_some_and(versioned)
        .then_some(Tongue::Ruby)
}

/// The language of a Perl or Ruby file run as a program (`./x.pl`): its first line's interpreter
/// (`#!/usr/bin/env perl -w`), else its extension (`.pl`, `.rb`).
pub(super) fn tongue_of(named: &str, file: &File) -> Option<Tongue> {
    if let Some(line) = file.text.lines().next().and_then(|l| l.strip_prefix("#!")) {
        let program = line
            .split_whitespace()
            .map(base_name)
            .find(|word| word != "env" && !word.starts_with('-'))?;
        return tongue_named(&program);
    }
    let ext = Path::new(named).extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "pl" => Some(Tongue::Perl),
        "rb" => Some(Tongue::Ruby),
        "awk" => Some(Tongue::Awk),
        _ => None,
    }
}

/// The script file zx runs as Node code with its `$` (`zx z.mjs`), also through a package runner
/// (`npx zx z.mjs`, `npx --yes zx`, `npx -p zx@8 zx`, `pnpm dlx zx`, `bunx zx@8`, `bun x zx`,
/// `npm exec -- zx`): what to call the run and the word that names the file.
pub(super) fn zx_script(cmd: &SimpleCommand) -> Option<(String, &Word)> {
    const RUNNERS: &[&str] = &["npx", "pnpm", "pnpx", "bunx", "bun", "npm", "yarn"];
    let is_zx = |word: &Word| {
        let name = base_name(&word.text);
        name == "zx" || name.starts_with("zx@")
    };
    let mut words = cmd.words.iter().enumerate();
    let (first_at, first) = words.next()?;
    let zx = match is_zx(first) {
        true => first_at,
        false if RUNNERS.contains(&base_name(&first.text).as_str()) => {
            let mut found = None;
            while let Some((at, word)) = words.next() {
                let text = word.text.as_str();
                if is_zx(word) {
                    found = Some(at);
                    break;
                }
                if matches!(text, "-p" | "--package") {
                    words.next();
                } else if !text.starts_with('-') && !matches!(text, "dlx" | "exec" | "x" | "run") {
                    return None;
                }
            }
            found?
        }
        false => return None,
    };
    let script = cmd.words[zx + 1..]
        .iter()
        .find(|word| !word.text.starts_with('-'))?;
    Some((format!("zx {}", script.text), script))
}

/// Where the script file stands among the words of a shell (`bash -eu -o pipefail x.sh`): the
/// first word after its options. `None` when the shell runs code from a word (`-c`) or reads it
/// from its input (`-s`, `-`, no file), or only checks it ([`only_checks`]).
fn shell_script_at(words: &[Word]) -> Option<usize> {
    if only_checks(words) {
        return None;
    }
    let mut at = 1;
    while let Some(word) = words.get(at) {
        let text = word.text.as_str();
        match text {
            "-" => return None,
            "--" => return words.get(at + 1).map(|_| at + 1),
            "--rcfile" | "--init-file" => at += 2,
            _ if text.starts_with("--") => at += 1,
            _ if text.len() > 1 && text.starts_with(['-', '+']) => {
                let letters = &text[1..];
                if letters.contains(['c', 's']) {
                    return None;
                }
                // `-o pipefail`, `-O extglob`: the option's name follows.
                at += if letters.ends_with(['o', 'O']) { 2 } else { 1 };
            }
            _ => return Some(at),
        }
    }
    None
}

/// Whether the options of a shell have it check its script's syntax and run none of it (`bash -n`,
/// `sh -xn`, `bash -o noexec`).
fn only_checks(words: &[Word]) -> bool {
    let options = words.iter().skip(1).map(|word| word.text.as_str());
    let mut options = options.take_while(|text| text.starts_with(['-', '+']) || *text == "noexec");
    let mut named = false;
    options.any(|text| {
        let short = text.starts_with('-') && !text.starts_with("--");
        let checks = (short && text.contains('n')) || (named && text == "noexec");
        named = short && text.ends_with('o');
        checks
    })
}

/// Whether `cmd` is a shell that reads its script on its standard input: no script file among its
/// words, and no code in a word (`-c`); `-s` and `-` read the input too. The options are read as
/// [`shell_script_at`] reads them. So do a shell and `source` given the input as their script
/// (`sh /dev/stdin`, `. /dev/stdin`), and code that is what `cat` reads there (`sh -c "$(cat)"`).
pub(super) fn reads_script_on_input(cmd: &SimpleCommand) -> bool {
    let program = cmd.program();
    if matches!(program.as_str(), "source" | ".") {
        return cmd
            .words
            .get(1)
            .is_some_and(|word| fetchexec::is_stdin_path(&word.text));
    }
    if !SHELLS.contains(&program.as_str()) || only_checks(&cmd.words) {
        return false;
    }
    let words = &cmd.words;
    let mut at = 1;
    while let Some(word) = words.get(at) {
        let text = word.text.as_str();
        match text {
            "-" => return true,
            "--" => return words.get(at + 1).is_none(),
            "--rcfile" | "--init-file" => at += 2,
            _ if text.starts_with("--") => at += 1,
            _ if text.len() > 1 && text.starts_with(['-', '+']) => {
                let letters = &text[1..];
                if letters.contains('c') {
                    let mut rest = words.iter().skip(at + 1);
                    let code = rest.find(|word| !word.text.starts_with(['-', '+']));
                    return code.is_some_and(|word| runs_its_input(&word.text));
                }
                if letters.contains('s') {
                    return true;
                }
                at += if letters.ends_with(['o', 'O']) { 2 } else { 1 };
            }
            _ => return fetchexec::is_stdin_path(text),
        }
    }
    true
}

/// Whether the `code` a `-c` is given is what a substitution copies from the standard input:
/// `$(cat)`, `$(cat -)`, `$(cat /dev/stdin)`, `$(</dev/stdin)`, the same in backquotes, or an
/// `eval` of one (`eval "$(cat)"`).
pub(super) fn runs_its_input(code: &str) -> bool {
    let code = code.trim();
    let code = code
        .strip_prefix("eval")
        .filter(|rest| rest.starts_with(char::is_whitespace))
        .map_or(code, str::trim);
    let quoted = code.strip_prefix('"').and_then(|c| c.strip_suffix('"'));
    let code = quoted.unwrap_or(code);
    let substituted = code.strip_prefix("$(").and_then(|c| c.strip_suffix(')'));
    let quoted = || code.strip_prefix('`').and_then(|c| c.strip_suffix('`'));
    let Some(copies) = substituted.or_else(quoted).map(str::trim) else {
        return false;
    };
    if let Some(file) = copies.strip_prefix('<') {
        return fetchexec::is_stdin_path(file.trim());
    }
    let mut words = copies.split_whitespace();
    // `-` is the input too, and an option (`-u`) names no file.
    words.next() == Some("cat")
        && words.all(|word| word.starts_with('-') || fetchexec::is_stdin_path(word))
}

/// How a file run as a program runs, as its first line says (`#!/usr/bin/env python3`, behind a
/// starter such as `npx`), else as its extension does; with neither, the shell runs it. `None` for
/// other languages.
pub(super) fn kind_of(named: &str, file: &File) -> Option<Kind> {
    let first = file.text.lines().next().and_then(|l| l.strip_prefix("#!"));
    let by_line = first.and_then(|line| {
        let mut words = line.split_whitespace().map(base_name);
        let skipped =
            |w: &String| w == "env" || w.starts_with('-') || STARTERS.contains(&w.as_str());
        let program = words.find(|w| !skipped(w))?;
        match program.as_str() {
            p if p.starts_with("python") || p == "uv" => Some(Kind::Python),
            "node" | "nodejs" | "deno" | "bun" | "tsx" | "ts-node" | "esrun" => Some(Kind::Node),
            p if SHELLS.contains(&p) => Some(Kind::Shell),
            _ => None,
        }
    });
    if by_line.is_some() {
        return by_line;
    }
    let path = Path::new(named);
    match language_of(path) {
        Some(Language::Python) => Some(Kind::Python),
        Some(Language::Node) => Some(Kind::Node),
        Some(Language::Rust) => None,
        // A file with a first line naming another language is not one.
        None if first.is_some() => None,
        None => {
            let ext = path
                .extension()
                .map(|e| e.to_string_lossy().to_ascii_lowercase());
            matches!(ext.as_deref(), None | Some("sh" | "bash" | "zsh")).then_some(Kind::Shell)
        }
    }
}

/// The path a word names from `dir`, when it spells one out.
pub(super) fn named(word: &Word, dir: &Path) -> Option<PathBuf> {
    if word.dynamic {
        return None;
    }
    context::named_file(&word.text, Some(dir))
}

/// `text` as one single-quoted shell word.
pub(super) fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

// ---- test runners -------------------------------------------------------------------------------

/// What a test runner is given to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Targets {
    /// The paths and patterns its arguments name.
    Named(Vec<String>),
    /// None: the files it finds itself, under the folder's test folders; Rust ones for `cargo test`.
    Default { rust: bool },
}

/// What the test runner `cmd` runs is given: `cargo test`, `bun test`, or a [`TEST_RUNNERS`] runner
/// behind its starters. `None` when `cmd` runs none. Each word after a JavaScript runner that is
/// not an option, or an option's `=value`, and that looks like code or a folder names what it runs
/// ([`looks_like_tests`]); a `cargo test` word is a filter, not a file.
pub(super) fn test_targets(cmd: &SimpleCommand) -> Option<Targets> {
    let words = &cmd.words;
    let text = |i: usize| words.get(i).map(|w| w.text.as_str());
    let program = cmd.program();
    if program == "cargo" {
        let at = if text(1).is_some_and(|w| w.starts_with('+')) {
            2
        } else {
            1
        };
        return (text(at) == Some("test")).then_some(Targets::Default { rust: true });
    }
    let runner = if program == "bun" && text(1) == Some("test") {
        1
    } else {
        let mut found = None;
        for (i, word) in words.iter().enumerate().take(5) {
            let name = base_name(&word.text);
            if TEST_RUNNERS.contains(&name.as_str()) {
                found = Some(i);
                break;
            }
            if !(STARTERS.contains(&name.as_str()) || word.text.starts_with('-')) {
                return None;
            }
        }
        found?
    };
    let named: Vec<String> = words
        .iter()
        .skip(runner + 1)
        .filter_map(|word| {
            let text = word.text.as_str();
            let value = match text.strip_prefix('-') {
                Some(option) => option.split_once('=')?.1,
                None => text,
            };
            (!value.is_empty() && !value.contains(['$', '`'])).then(|| value.to_string())
        })
        .filter(|value| looks_like_tests(value))
        .collect();
    Some(match named.is_empty() {
        true => Targets::Default { rust: false },
        false => Targets::Named(named),
    })
}

/// Whether a word given to a test runner may name test files: a glob, a code file, or a path with no
/// extension that is not a number (a folder, kept when one is there).
fn looks_like_tests(word: &str) -> bool {
    word.contains(['*', '?', '{', '['])
        || language_of(Path::new(word)).is_some()
        || (Path::new(word).extension().is_none() && !word.chars().all(|c| c.is_ascii_digit()))
}

/// `pattern` with its brace lists expanded (`tests/**/*.{ts,js}`), at most 16 patterns.
pub(super) fn braces(pattern: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut todo = vec![pattern.to_string()];
    while let Some(next) = todo.pop() {
        if out.len() + todo.len() >= 16 {
            out.push(next);
            continue;
        }
        let open = next.find('{');
        let close = open.and_then(|o| next[o..].find('}').map(|c| o + c));
        match (open, close) {
            (Some(o), Some(c)) if next[o + 1..c].contains(',') && !next[o + 1..c].contains('{') => {
                for part in next[o + 1..c].split(',') {
                    todo.push(format!("{}{part}{}", &next[..o], &next[c + 1..]));
                }
            }
            _ => out.push(next),
        }
    }
    out
}
