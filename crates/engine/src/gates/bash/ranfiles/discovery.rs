use std::path::{Path, PathBuf};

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
/// [`fetchexec::script_file`] knows, a shell, `source` or `.`, or a path. A cheap check before
/// the parse.
pub(super) fn may_run_a_script(text: &str) -> bool {
    const NAMES: &[&str] = &[
        "python", "node", "tsx", "ts-node", "esrun", "bun", "deno", "uv", "zx", "sh", "source",
        ". ", "/", "\\",
    ];
    let lower = text.to_ascii_lowercase();
    NAMES.iter().any(|name| lower.contains(name))
}

/// The script file `cmd` runs: what to call the run, the word that names the file, and how its
/// code runs when the line says so. An interpreter's ([`fetchexec::script_file`]), a shell's
/// (`bash -e x.sh`), one that `source` or `.` reads, or a file run as a program (`./x.sh`), whose
/// first line or extension tells ([`kind_of`]).
pub(super) fn ran_script(cmd: &SimpleCommand) -> Option<(String, &Word, Option<Kind>)> {
    if let Some((what, word, python)) = fetchexec::script_file(cmd) {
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
/// from its input (`-s`, `-`, no file).
fn shell_script_at(words: &[Word]) -> Option<usize> {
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
