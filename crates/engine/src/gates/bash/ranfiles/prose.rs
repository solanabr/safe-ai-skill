use std::ops::Range;

use super::discovery::Kind;
use super::programs::{started, Tongue};
use super::source::{restored, runs_strings, text_spans};
use crate::gates::secrets;

/// What Node code can start a program, run a string, take a string apart or read a file by, where
/// it is no file call whose path is known ([`without_prose`]), in lower case.
const REACHES: &[&str] = &[
    ".open(",
    "child_process",
    "copyfile",
    "createreadstream",
    "eval",
    "exec",
    "fork",
    "import(",
    "match(",
    "matchall(",
    "openasblob",
    "opensync",
    "process.binding",
    "readfile",
    "shell",
    "slice(",
    "spawn",
    "split(",
    "substr",
    "worker",
];

/// Node `code` as it is read for its starts ([`started`]), without its comments and the prose of
/// its strings: a path in a sentence that the code writes, prints or replaces (``'Keys live in
/// `~/.ssh`.'``) is text. None where that can't be told: code that starts a program, runs a string,
/// takes one apart or reads a file whose path is not known. A string that is a path, starts with
/// one or is given to a file call stays, and so does one with a value put into it.
pub(crate) fn without_prose(code: &str) -> Option<String> {
    let started = started(code, Tongue::Node);
    let read = started.read.as_str();
    let known = |start: &super::programs::Start| start.file && start.known.is_some();
    // What a write is given is the text it writes, no path beside its first.
    let starts: Vec<_> = started.starts.iter().filter(|start| !start.write).collect();
    if !starts.iter().all(|start| known(start)) || runs_strings(read, Kind::Node) {
        return None;
    }
    let calls: Vec<Range<usize>> = starts.iter().map(|start| start.span.clone()).collect();
    let (comments, texts) = text_spans(read, Kind::Node);
    let prose = |span: &&Range<usize>| {
        comments.contains(span)
            || (!secrets::in_spans(&calls, span.start)
                && is_literal_at(read, span)
                && is_prose(&restored(&read[(*span).clone()])))
    };
    let cut: Vec<&Range<usize>> = texts.iter().filter(prose).collect();
    let out = without(read, &cut);
    // What the code reaches by another way than its known file calls.
    let cut: Vec<&Range<usize>> = cut.into_iter().chain(&calls).collect();
    let rest = without(read, &cut).to_ascii_lowercase();
    (!REACHES.iter().any(|name| rest.contains(name))).then_some(out)
}

/// Whether the text at `span` of `code` is all of a string literal: the same quote on both sides.
fn is_literal_at(code: &str, span: &Range<usize>) -> bool {
    let quote = code[..span.start].chars().next_back();
    matches!(quote, Some('"' | '\'' | '`')) && code[span.end..].chars().next() == quote
}

/// Whether `text` is a sentence or several words: it has a word of letters after or before a blank,
/// and its first word is no path.
fn is_prose(text: &str) -> bool {
    let first = text.split_whitespace().next().unwrap_or_default();
    let word = |word: &str| {
        let word = word.trim_matches(|c: char| c.is_ascii_punctuation());
        word.chars().count() > 1 && word.chars().all(char::is_alphabetic)
    };
    !first.contains(['/', '~', '$'])
        && text.trim().contains(char::is_whitespace)
        && text.split_whitespace().any(word)
}

/// `code` without its parts `cut`, which may stand in one another.
fn without(code: &str, cut: &[&Range<usize>]) -> String {
    let mut cut: Vec<&Range<usize>> = cut.to_vec();
    cut.sort_unstable_by_key(|span| span.start);
    let mut out = String::with_capacity(code.len());
    let mut at = 0;
    for span in cut {
        if span.start >= at {
            out.push_str(&code[at..span.start]);
        }
        at = at.max(span.end);
    }
    out.push_str(&code[at..]);
    out
}
