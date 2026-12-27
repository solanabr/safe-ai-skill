//! A line with the body of each function it defines in place of the calls: `del() { rm -rf "$1"; }; del
//! ~/Documents` as `{ rm -rf ~/Documents; }`, so that every guard reads what the call runs, and none takes the
//! call for a command of its own (`look '\.env'` of `look() { grep -rn "$1" src; }`).
//!
//! The call's words stand where the body has them alone (`"$1"`, `"$@"`), and inside another word as text
//! (`"$1/dist"`) or, where they are not plain, through a variable the text gives first. What the call does not
//! give is empty, as in the shell; what the line does not show stays as the call spells it. `shift`, `$#`, `for
//! d; do`, `${1:-x}` and a loop that shifts are worked out.
//!
//! [`Read::exact`] says that every definition and every call is plain. It is not where a function is defined
//! twice, in a branch or in another one, calls itself, is handed on by its name (`trap f EXIT`, `export -f f`),
//! or takes its arguments in a way not read here: then the line itself has to be judged too.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

use crate::gates::secretpath::expansion_at;

pub mod scripts;

/// A line whose calls are read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    pub text: String,
    /// The text says all that the line does.
    pub exact: bool,
    /// For each line of the text, the one of the source it comes from, the first being 1.
    pub lines: Vec<usize>,
    /// The variables that only the text has: `del_1` for what `del` has as `$1`.
    variables: Vec<String>,
}

impl Read {
    /// `reason`, which a guard gives for the text, as it reads for the line `source` that was typed.
    pub fn as_written(&self, reason: &str, source: &str) -> String {
        let mut reason = reason.replace(self.text.trim(), source.trim());
        for name in &self.variables {
            let number = name.rsplit('_').next().unwrap_or_default();
            for (ours, theirs) in [
                ("${@}", "$@"),
                ("${@", "${@"),
                ("${#@", "${#@"),
                ("$@", "$@"),
            ] {
                let theirs = theirs.replace('@', number);
                reason = reason.replace(&ours.replace('@', name), &theirs);
            }
        }
        reason
    }
}

/// Most calls replaced on a line, how deep one may stand in the body of another, and how long the text may
/// get: past them a call stays as it is, and the reading is not exact.
const MAX_CALLS: usize = 64;
const MAX_DEPTH: usize = 4;
const MAX_TEXT: usize = 64 * 1024;

/// Most brackets that may stand open at one place: each is read again for the one around it.
const MAX_BRACKETS: usize = 100;

/// Most rounds of a loop that shifts.
const MAX_ROUNDS: usize = 16;

/// Commands that run, or hand on, a function they are given by its name or in a text.
const CARRIERS: &[&str] = &[
    "trap", "export", "declare", "typeset", "unset", "eval", "alias", "bash", "sh", "zsh", "dash",
    "ksh", "parallel",
];

/// `source` with the calls of its functions read; `None` where it defines none or calls none.
pub fn read(source: &str) -> Option<Read> {
    let defines = source.contains("()") || source.contains("function ");
    if !defines || source.len() > MAX_TEXT || nests_deep(source) {
        return None;
    }
    let tokens = tokens(source)?;
    let found = structure(source, &tokens)?;
    let mut reader = Reader::default();
    for function in &found.functions {
        let body = Body {
            inner: source[function.inner.clone()].to_string(),
            subshell: function.subshell,
            from: tokens[function.tokens.end - 1].at.end,
        };
        let again = reader.functions.insert(function.name.clone(), body);
        reader.unsure |= again.is_some() || !function.sure;
    }
    if reader.functions.is_empty() {
        return None;
    }
    // Once to see what is called and whether all of it is plain, once with that known.
    reader.line(source, &tokens, &found);
    if reader.called.is_empty() {
        return None;
    }
    let exact = !reader.unsure;
    if exact {
        reader.drop = std::mem::take(&mut reader.called);
    }
    reader.calls = 0;
    let out = reader.line(source, &tokens, &found);
    // The longer first: `f_1` stands in `f_12` too.
    let mut variables: Vec<String> = reader.variables.into_iter().collect();
    variables.sort_by_key(|name| std::cmp::Reverse(name.len()));
    Some(Read {
        text: out.text,
        exact,
        lines: out.lines,
        variables,
    })
}

/// Whether more than [`MAX_BRACKETS`] brackets stand open at one place of `text`.
fn nests_deep(text: &str) -> bool {
    let mut open = 0usize;
    text.bytes().any(|byte| {
        match byte {
            b'(' | b'{' => open += 1,
            b')' | b'}' => open = open.saturating_sub(1),
            _ => {}
        }
        open > MAX_BRACKETS
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Space,
    Comment,
    Word,
    /// What ends a command or groups some: `;`, `&&`, `|`, a line's end, `(`.
    Op,
    /// A redirection without its target, with a descriptor before it.
    Redirect,
    /// The body of a here-document whose text the shell expands, with its last line, and one it does not.
    Document,
    Literal,
}

#[derive(Debug, Clone)]
pub(super) struct Token {
    pub(super) kind: Kind,
    pub(super) at: Range<usize>,
}

/// The parts of `text`, all of it, in order; `None` where a quote or a bracket does not close.
pub(super) fn tokens(text: &str) -> Option<Vec<Token>> {
    let bytes = text.as_bytes();
    let mut out: Vec<Token> = Vec::new();
    // The here-documents whose bodies start at the next line: the last line, tabs before it dropped, literal.
    let mut documents: Vec<(String, bool, bool)> = Vec::new();
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        let start = i;
        let next = bytes.get(i + 1).copied();
        let rest = &text[i..];
        let op = |len: usize| (Kind::Op, start + len);
        let (kind, end) = match byte {
            b' ' | b'\t' | b'\r' => (Kind::Space, i + 1),
            b'\\' if next == Some(b'\n') => (Kind::Space, i + 2),
            b'#' => (Kind::Comment, i + rest.find('\n').unwrap_or(rest.len())),
            b'\n' => op(1),
            b';' if rest.starts_with(";;&") => op(3),
            b';' if matches!(next, Some(b';' | b'&')) => op(2),
            b';' => op(1),
            b'&' if rest.starts_with("&>>") => (Kind::Redirect, i + 3),
            b'&' if next == Some(b'>') => (Kind::Redirect, i + 2),
            b'&' if next == Some(b'&') => op(2),
            b'&' => op(1),
            b'|' if matches!(next, Some(b'|' | b'&')) => op(2),
            b'|' => op(1),
            b'(' if next == Some(b'(') => match closes(text, i) {
                Some(end) if text[..end].ends_with("))") => (Kind::Word, end),
                _ => op(1),
            },
            b'(' | b')' => op(1),
            b'<' | b'>' if next == Some(b'(') => (Kind::Word, closes(text, i + 1)?),
            b'<' | b'>' => (Kind::Redirect, i + redirection(rest)),
            _ => {
                let end = word_end(text, i)?;
                let digits = text[i..end].bytes().all(|b| b.is_ascii_digit());
                match bytes.get(end) {
                    Some(b'<' | b'>') if digits => {
                        (Kind::Redirect, end + redirection(&text[end..]))
                    }
                    _ => (Kind::Word, end),
                }
            }
        };
        let spelled = &text[start..end];
        if kind == Kind::Redirect && spelled.contains("<<") && !spelled.ends_with("<<<") {
            let from = end + text[end..].len() - text[end..].trim_start_matches([' ', '\t']).len();
            let word = &text[from..word_end(text, from)?];
            let name: String = word.chars().filter(|c| !"'\"\\".contains(*c)).collect();
            documents.push((
                name,
                spelled.ends_with('-'),
                word.contains(['\'', '"', '\\']),
            ));
        }
        out.push(Token {
            kind,
            at: start..end,
        });
        i = end;
        if byte == b'\n' {
            for (name, tabs, literal) in std::mem::take(&mut documents) {
                let mut end = i;
                loop {
                    let line = text[end..].lines().next()?;
                    end += line.len();
                    let bare = match tabs {
                        true => line.trim_start_matches('\t'),
                        false => line,
                    };
                    if bare == name {
                        break;
                    }
                    // The line's end; past the last line the document does not close.
                    end += text[end..].starts_with('\n').then_some(1)?;
                }
                let kind = if literal {
                    Kind::Literal
                } else {
                    Kind::Document
                };
                out.push(Token { kind, at: i..end });
                i = end + usize::from(text[end..].starts_with('\n'));
                if i > end {
                    out.push(Token {
                        kind: Kind::Op,
                        at: end..i,
                    });
                }
            }
        }
    }
    Some(out)
}

/// The length of the redirection operator that `text` starts with.
fn redirection(text: &str) -> usize {
    let ops = ["<<<", "<<-", "<<", "<&", "<>", "<", ">>", ">&", ">|", ">"];
    ops.iter()
        .find(|op| text.starts_with(**op))
        .map_or(1, |op| op.len())
}

/// The end of the word that starts at `at`.
pub(super) fn word_end(text: &str, at: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut i = at;
    while let Some(&byte) = bytes.get(i) {
        i = match byte {
            b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b'<' | b'>' | b')' => break,
            // A list (`a=(x y)`) and an extended pattern (`!(x)`).
            b'(' if i > at && b"=?*+@!".contains(&bytes[i - 1]) => closes(text, i)?,
            b'(' => break,
            _ => piece(text, i)?,
        };
    }
    Some(i)
}

/// The end of what stands at `i`: a quoted text, an expansion, an escaped character or one character.
fn piece(text: &str, i: usize) -> Option<usize> {
    let rest = &text[i..];
    let after = |skip: usize| rest[skip..].chars().next().map_or(0, char::len_utf8);
    Some(match rest.as_bytes()[0] {
        b'\\' => i + 1 + after(1),
        b'\'' => i + 2 + rest[1..].find('\'')?,
        b'"' => quote_end(text, i)?,
        b'$' if rest.starts_with("$'") => {
            let mut end = i + 2;
            loop {
                match text.as_bytes().get(end)? {
                    b'\\' => end += 2,
                    b'\'' => break end + 1,
                    _ => end += 1,
                }
            }
        }
        b'$' | b'`' => i + expansion(rest)?,
        _ => i + after(0),
    })
}

/// The length of the expansion that `text` starts with, `$` or a backtick.
fn expansion(text: &str) -> Option<usize> {
    match text.as_bytes().get(1) {
        Some(b'(' | b'{') => closes(text, 1),
        Some(b'"' | b'\'') => Some(1),
        _ => expansion_at(text).map(str::len),
    }
}

/// The end of the double-quoted text that starts at `at`.
fn quote_end(text: &str, at: usize) -> Option<usize> {
    let mut i = at + 1;
    loop {
        i = match text.as_bytes().get(i)? {
            b'"' => return Some(i + 1),
            b'\'' => i + 1,
            b'$' if text[i..].starts_with("$'") => i + 1,
            _ => piece(text, i)?,
        };
    }
}

/// Past the bracket that closes the `(` or `{` at `at`, what is quoted or escaped between them skipped.
pub(super) fn closes(text: &str, at: usize) -> Option<usize> {
    let open = text.as_bytes()[at];
    let close = if open == b'(' { b')' } else { b'}' };
    let (mut i, mut depth) = (at, 0usize);
    loop {
        let byte = *text.as_bytes().get(i)?;
        i = match byte {
            _ if byte == open => {
                depth += 1;
                i + 1
            }
            _ if byte == close => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
                i + 1
            }
            _ => piece(text, i)?,
        };
    }
}

/// A simple command, by the numbers of its tokens: the first, an assignment before it included, that of its
/// name, and the one after its last.
#[derive(Debug, Clone)]
struct Command {
    start: usize,
    name: usize,
    end: usize,
    /// It may not run although what stands before it did: in a branch, or after a test (`[ … ] && shift`).
    perhaps: bool,
}

#[derive(Debug, Clone)]
struct Function {
    name: String,
    tokens: Range<usize>,
    /// What stands between its brackets.
    inner: Range<usize>,
    /// Its body is in `(`…`)`.
    subshell: bool,
    /// The line defines it for sure, and nothing follows its bracket.
    sure: bool,
}

#[derive(Debug, Default)]
struct Structure {
    /// In order, none inside another.
    commands: Vec<Command>,
    functions: Vec<Function>,
    /// The loops, and whether a `case` stands in one.
    loops: Vec<(Range<usize>, bool)>,
    /// The variables of the loops over `"$@"` (`for d; do`).
    heads: Vec<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Frame {
    Group,
    Subshell,
    If,
    Loop(usize),
    Case,
    Body(usize),
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum At {
    /// Where a command may start.
    Command,
    /// In one, or after a compound one.
    Words,
    ForName,
    CaseWord,
    Pattern,
}

impl Structure {
    /// The command whose first token is the one numbered `at`.
    fn starts(&self, at: usize) -> Option<&Command> {
        let found = self.commands.binary_search_by_key(&at, |c| c.start).ok()?;
        self.commands.get(found)
    }
}

/// What `tokens` of `text` make up; `None` where they do not nest, or in a form not read here.
fn structure(text: &str, tokens: &[Token]) -> Option<Structure> {
    let mut found = Structure::default();
    let mut frames: Vec<Frame> = Vec::new();
    let mut at = At::Command;
    // The command being read, the first assignment before it, and the operator before that.
    let mut current: Option<Command> = None;
    let mut first: Option<usize> = None;
    let mut joined = "";
    let mut tested = false;
    let mut target = false;
    let spelled = |i: usize| &text[tokens[i].at.clone()];
    let goes_on = |i: usize, lines: bool| {
        let blank = |t: &Token| {
            matches!(t.kind, Kind::Space | Kind::Comment)
                || (lines && t.kind == Kind::Op && &text[t.at.clone()] == "\n")
        };
        (i..tokens.len()).find(|i| !blank(&tokens[*i]))
    };
    // Without the blanks before what ends it.
    let up_to = |command: Command, end: usize| {
        let blank = |i: &usize| matches!(tokens[*i].kind, Kind::Space | Kind::Comment);
        let last = (command.name..end).rev().find(|i| !blank(i));
        let end = last.map_or(end, |last| last + 1);
        Command { end, ..command }
    };
    let mut i = 0;
    while i < tokens.len() {
        let token = &tokens[i];
        let word = spelled(i);
        match token.kind {
            Kind::Space | Kind::Comment | Kind::Document | Kind::Literal => {}
            Kind::Redirect => target = true,
            Kind::Word if target => target = false,
            Kind::Op => {
                found.commands.extend(current.take().map(|c| up_to(c, i)));
                first = None;
                match word {
                    "(" if at == At::Pattern => {}
                    "(" if at == At::Command => frames.push(Frame::Subshell),
                    "(" => return None,
                    ")" if at == At::Pattern => at = At::Command,
                    ")" => {
                        match frames.pop()? {
                            Frame::Subshell => {}
                            Frame::Body(function) if found.functions[function].subshell => {
                                ends(
                                    &mut found.functions[function],
                                    token,
                                    i,
                                    goes_on(i + 1, false),
                                    tokens,
                                );
                            }
                            _ => return None,
                        }
                        at = At::Words;
                    }
                    ";;" | ";&" | ";;&" => {
                        (frames.last() == Some(&Frame::Case)).then_some(())?;
                        at = At::Pattern;
                    }
                    "\n" if at == At::Pattern => {}
                    _ => at = At::Command,
                }
                if at == At::Command {
                    joined = word;
                }
            }
            Kind::Word => match at {
                At::Words => {}
                At::Pattern => {
                    if word == "esac" {
                        (frames.pop()? == Frame::Case).then_some(())?;
                        at = At::Words;
                    }
                }
                At::CaseWord => {
                    if word == "in" {
                        at = At::Pattern;
                    }
                }
                At::ForName => {
                    let next = goes_on(i + 1, false).map(spelled);
                    if next != Some("in") {
                        found.heads.push(i);
                    }
                    at = match next {
                        Some("do") => At::Command,
                        _ => At::Words,
                    };
                }
                At::Command => {
                    let after = goes_on(i + 1, false);
                    let named = after.filter(|a| spelled(*a) == "(").and_then(|a| {
                        let close = goes_on(a + 1, false)?;
                        (spelled(close) == ")").then_some(close + 1)
                    });
                    if word == "function" || named.is_some() {
                        let (name, body) = match named {
                            Some(body) => (word, body),
                            None => {
                                let name = after?;
                                let mut body = name + 1;
                                if let Some(open) =
                                    goes_on(body, false).filter(|a| spelled(*a) == "(")
                                {
                                    let close = goes_on(open + 1, false)?;
                                    // `function f ( … )`: the bracket is the body's.
                                    if spelled(close) == ")" {
                                        body = close + 1;
                                    }
                                }
                                (spelled(name), body)
                            }
                        };
                        let open = goes_on(body, true)?;
                        let subshell = match spelled(open) {
                            "{" => false,
                            "(" => true,
                            _ => return None,
                        };
                        let sure = frames.is_empty() && !matches!(joined, "&&" | "||" | "|" | "|&");
                        frames.push(Frame::Body(found.functions.len()));
                        found.functions.push(Function {
                            name: name.to_string(),
                            tokens: i..i,
                            inner: tokens[open].at.end..tokens[open].at.end,
                            subshell,
                            sure,
                        });
                        joined = "";
                        i = open + 1;
                        continue;
                    }
                    match word {
                        "then" | "elif" | "else" | "do" | "!" | "time" => {}
                        "if" => frames.push(Frame::If),
                        "while" | "until" => frames.push(Frame::Loop(i)),
                        "for" | "select" => {
                            frames.push(Frame::Loop(i));
                            at = At::ForName;
                        }
                        "case" => {
                            frames.push(Frame::Case);
                            at = At::CaseWord;
                        }
                        "{" => frames.push(Frame::Group),
                        "fi" | "done" | "}" => {
                            match (word, frames.pop()?) {
                                ("fi", Frame::If) | ("}", Frame::Group) => {}
                                ("done", Frame::Loop(start)) => {
                                    let has_case = (start..i).any(|k| {
                                        tokens[k].kind == Kind::Word && spelled(k) == "case"
                                    });
                                    found.loops.push((start..i + 1, has_case));
                                }
                                ("}", Frame::Body(function))
                                    if !found.functions[function].subshell =>
                                {
                                    ends(
                                        &mut found.functions[function],
                                        token,
                                        i,
                                        goes_on(i + 1, false),
                                        tokens,
                                    );
                                }
                                _ => return None,
                            }
                            at = At::Words;
                        }
                        "[[" => {
                            i = (i..tokens.len()).find(|k| spelled(*k) == "]]")?;
                            tested = true;
                            at = At::Words;
                        }
                        _ if assigns(word).is_some() => {
                            first.get_or_insert(i);
                        }
                        _ => {
                            let branch = |f: &Frame| matches!(f, Frame::If | Frame::Case);
                            let inner = frames.iter().rposition(|f| matches!(f, Frame::Body(_)));
                            let around = &frames[inner.map_or(0, |at| at + 1)..];
                            let after_test = tested && matches!(joined, "&&" | "||");
                            current = Some(Command {
                                start: first.take().unwrap_or(i),
                                name: i,
                                end: i,
                                perhaps: after_test || around.iter().any(branch),
                            });
                            tested = matches!(word, "[" | "test");
                            at = At::Words;
                        }
                    }
                }
            },
        }
        i += 1;
    }
    let last = current.take().map(|c| up_to(c, tokens.len()));
    found.commands.extend(last);
    frames.is_empty().then_some(found)
}

/// Close `function` at its bracket `token`, the one numbered `at`; `next` is what stands after it.
fn ends(function: &mut Function, token: &Token, at: usize, next: Option<usize>, tokens: &[Token]) {
    function.inner.end = token.at.start;
    function.tokens.end = at + 1;
    // A redirection after the bracket is the calls' too.
    function.sure &= next.is_none_or(|next| tokens[next].kind == Kind::Op);
}

/// The value of the assignment `word` is (`d=$1`, `L+=(x)`): where it starts.
fn assigns(word: &str) -> Option<usize> {
    let at = word.find('=')?;
    let name = word[..at].strip_suffix('+').unwrap_or(&word[..at]);
    let letters = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let is_name = !name.is_empty() && !name.starts_with(|c: char| c.is_ascii_digit());
    (is_name && name.chars().all(letters)).then_some(at + 1)
}

/// `word` without the code of its command substitutions.
fn without_code(word: &str) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < word.len() {
        let rest = &word[i..];
        let code = rest.starts_with("$(") || rest.starts_with('`');
        let len = match expansion(rest).filter(|_| code) {
            Some(len) => len,
            None => {
                let one = rest.chars().next().map_or(1, char::len_utf8);
                out.push_str(&rest[..one]);
                one
            }
        };
        i += len;
    }
    out
}

/// `word` without the quotes around all of it.
fn bare(word: &str) -> &str {
    let quoted = |c: char| {
        let inner = word.strip_prefix(c)?.strip_suffix(c)?;
        (!inner.contains(c)).then_some(inner)
    };
    quoted('"').or_else(|| quoted('\'')).unwrap_or(word)
}

#[derive(Debug, Clone)]
struct Body {
    inner: String,
    subshell: bool,
    /// Where the line has defined it.
    from: usize,
}

#[derive(Default)]
struct Reader {
    functions: HashMap<String, Body>,
    called: HashSet<String>,
    /// Those whose definitions the text leaves out.
    drop: HashSet<String>,
    calls: usize,
    unsure: bool,
    /// The variables it has given arguments to ([`Read::variables`]).
    variables: HashSet<String>,
}

/// The text being made, and the source's lines behind it.
struct Out {
    text: String,
    lines: Vec<usize>,
    line: usize,
}

impl Out {
    fn source(&mut self, text: &str) {
        for _ in text.matches('\n') {
            self.line += 1;
            self.lines.push(self.line);
        }
        self.text.push_str(text);
    }

    /// `made` in the place of `text`.
    fn instead(&mut self, text: &str, made: &str) {
        self.lines.extend(made.matches('\n').map(|_| self.line));
        self.text.push_str(made);
        self.line += text.matches('\n').count();
    }
}

impl Reader {
    /// The line `text` itself.
    fn line(&mut self, text: &str, tokens: &[Token], found: &Structure) -> Out {
        let mut out = Out {
            text: String::with_capacity(text.len()),
            lines: vec![1],
            line: 1,
        };
        let mut handed: Vec<(usize, String)> = Vec::new();
        let mut i = 0;
        while i < tokens.len() {
            let spelled = |range: Range<usize>| {
                &text[tokens[range.start].at.start..tokens[range.end - 1].at.end]
            };
            if let Some(function) = found.functions.iter().find(|f| f.tokens.start == i) {
                let all = spelled(function.tokens.clone());
                match self.drop.contains(&function.name) {
                    true => out.instead(all, ":"),
                    false => out.source(all),
                }
                i = function.tokens.end;
                continue;
            }
            if let Some(command) = found.starts(i) {
                let range = command.start..command.end;
                let from = tokens[command.name].at.start;
                if let Some(made) = self.call(text, tokens, command, Some(from), &mut Vec::new()) {
                    out.instead(spelled(range.clone()), &made);
                    i = range.end;
                    continue;
                }
                let line = out.line;
                handed.extend(self.handed(text, tokens, command).map(|made| (line, made)));
            }
            let token = spelled(i..i + 1);
            match tokens[i].kind {
                Kind::Word => {
                    let made = self.inside(token, &mut Vec::new());
                    out.instead(token, &made);
                }
                _ => out.source(token),
            }
            i += 1;
        }
        // What a command hands on by name, on lines of its own.
        for (line, made) in handed {
            out.text.push('\n');
            out.text.push_str(&made);
            let more = made.matches('\n').count() + 1;
            out.lines.extend(std::iter::repeat_n(line, more));
        }
        out
    }

    /// `text`, a body with its arguments or a command substitution's code, with the calls in it read.
    /// `stack` holds the functions it stands in.
    fn part(&mut self, text: &str, stack: &mut Vec<String>) -> String {
        let read = tokens(text).and_then(|tokens| Some((structure(text, &tokens)?, tokens)));
        let Some((found, tokens)) = read else {
            self.unsure = true;
            return text.to_string();
        };
        // One it defines itself.
        self.unsure |= !found.functions.is_empty();
        let mut out = String::with_capacity(text.len());
        let mut i = 0;
        while i < tokens.len() {
            let command = found.starts(i);
            if let Some(command) = command {
                if let Some(made) = self.call(text, &tokens, command, None, stack) {
                    out.push_str(&made);
                    i = command.end;
                    continue;
                }
                let made = self.handed(text, &tokens, command);
                // It has nowhere to stand here: the line itself is judged too.
                self.unsure |= made.is_some();
            }
            let token = &text[tokens[i].at.clone()];
            match tokens[i].kind {
                Kind::Word => out.push_str(&self.inside(token, stack)),
                _ => out.push_str(token),
            }
            i += 1;
        }
        out
    }

    /// The word `word` with the calls in its substitutions read.
    fn inside(&mut self, word: &str, stack: &mut Vec<String>) -> String {
        if !word.contains("$(") && !word.contains(['`', '<', '>']) {
            return word.to_string();
        }
        let mut out = String::with_capacity(word.len());
        let (mut i, mut quoted) = (0, false);
        while i < word.len() {
            let rest = &word[i..];
            let code = match rest.as_bytes()[0] {
                b'"' => {
                    quoted = !quoted;
                    None
                }
                b'\'' if !quoted => piece(word, i).map(|end| (0, end - i)),
                b'\\' => piece(word, i).map(|end| (0, end - i)),
                b'$' if rest.starts_with("$(") && !rest.starts_with("$((") => {
                    closes(rest, 1).map(|end| (2, end))
                }
                b'<' | b'>' if !quoted && rest[1..].starts_with('(') => {
                    closes(rest, 1).map(|end| (2, end))
                }
                b'`' => expansion_at(rest).map(|all| (1, all.len())),
                _ => None,
            };
            let step = match code {
                Some((0, len)) => {
                    out.push_str(&rest[..len]);
                    len
                }
                Some((open, len)) => {
                    let made = self.part(&rest[open..len - 1], stack);
                    out.push_str(&rest[..open]);
                    // `$((` starts an arithmetic expansion.
                    if made.starts_with('(') {
                        out.push(' ');
                    }
                    out.push_str(&made);
                    out.push_str(&rest[len - 1..len]);
                    len
                }
                None => {
                    let len = rest.chars().next().map_or(1, char::len_utf8);
                    out.push_str(&rest[..len]);
                    len
                }
            };
            i += step;
        }
        out
    }

    /// What stands in the place of `command`, where that is a call of one of the functions, defined before
    /// `from` where that says: the body with its arguments.
    fn call(
        &mut self,
        text: &str,
        tokens: &[Token],
        command: &Command,
        from: Option<usize>,
        stack: &mut Vec<String>,
    ) -> Option<String> {
        let name = bare(&text[tokens[command.name].at.clone()]);
        let body = self.functions.get(name)?.clone();
        if from.is_some_and(|from| from < body.from)
            || stack.iter().any(|around| around == name)
            || stack.len() >= MAX_DEPTH
            || self.calls >= MAX_CALLS
        {
            self.unsure = true;
            return None;
        }
        self.calls += 1;
        let (mut args, mut redirects, mut target) = (Vec::new(), String::new(), false);
        for token in &tokens[command.name + 1..command.end] {
            let spelled = &text[token.at.clone()];
            match token.kind {
                Kind::Redirect => {
                    redirects.push(' ');
                    redirects.push_str(spelled);
                    target = true;
                }
                Kind::Word if target => {
                    redirects.push_str(spelled);
                    target = false;
                }
                Kind::Word => args.push(spelled.to_string()),
                _ => {}
            }
        }
        let given = tokens[command.start..command.name].iter();
        let given = given.filter(|t| t.kind == Kind::Word);
        let given: Vec<&str> = given.map(|t| &text[t.at.clone()]).collect();
        let mut place = Place {
            args: &args,
            base: 0,
            own: false,
            round: false,
            name: name
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect(),
            variables: BTreeMap::new(),
            unsure: false,
        };
        let placed = place.text(&body.inner);
        self.unsure |= place.unsure;
        let mut made = String::from(if body.subshell { "( " } else { "{ " });
        for assignment in given {
            made.push_str(assignment);
            made.push_str("; ");
        }
        for (at, value) in &place.variables {
            let name = format!("{}_{}", place.name, at + 1);
            made.push_str(&format!("{name}={value}; "));
            self.variables.insert(name);
        }
        made.push_str(placed.trim_start());
        made.push(if body.subshell { ')' } else { '}' });
        if made.len() > MAX_TEXT {
            self.unsure = true;
            return None;
        }
        self.called.insert(name.to_string());
        stack.push(name.to_string());
        let made = self.part(&made, stack);
        stack.pop();
        Some(made + &redirects)
    }

    /// What `command` runs of the functions that it is given by name or in a text ([`CARRIERS`]).
    fn handed(&mut self, text: &str, tokens: &[Token], command: &Command) -> Option<String> {
        let program = bare(&text[tokens[command.name].at.clone()]);
        let program = program.rsplit('/').next().unwrap_or(program);
        if !CARRIERS.contains(&program) {
            return None;
        }
        let letters = |c: char| c.is_ascii_alphanumeric() || "_-.:".contains(c);
        let names = |word: &str| {
            let mut words = word.split(|c| !letters(c));
            words.any(|word| self.functions.contains_key(word))
        };
        let words = tokens[command.name + 1..command.end].iter();
        let words = words.filter(|t| t.kind == Kind::Word);
        let words: Vec<&str> = words.map(|t| &text[t.at.clone()]).collect();
        // What a substitution calls is a call ([`Reader::inside`]).
        let named = words.into_iter().filter(|word| names(&without_code(word)));
        let named: Vec<&str> = named.collect();
        if named.is_empty() {
            return None;
        }
        self.unsure = true;
        if matches!(
            program,
            "export" | "declare" | "typeset" | "unset" | "alias"
        ) {
            return None;
        }
        let before = self.calls;
        let made: Vec<String> = named
            .iter()
            .map(|word| self.part(bare(word), &mut Vec::new()))
            .collect();
        (self.calls > before).then(|| made.join("\n"))
    }
}

/// A parameter of a function that an expansion stands for.
#[derive(Debug, Clone, PartialEq)]
enum Param {
    One(usize),
    /// `$@`, or with a star `$*`, from the argument numbered here on, so many at most.
    All(bool, usize, Option<usize>),
    Last,
    Count,
    /// `${1:-x}`, and what stands in for it: for an empty one too, or as `${1-x}` for none.
    Default(usize, String, bool),
    /// `${1:+x}`.
    Instead(usize, String),
    /// `${1:?x}`.
    Must(usize),
    /// `${1%/}`: what follows the number, and what stands before it (`#` of `${#1}`).
    Cut(usize, String, &'static str),
    /// In a form not read here.
    Other,
}

/// The parameter that `text` starts with, and the length of its spelling; `None` for any other expansion.
fn param(text: &str) -> Option<(Param, usize)> {
    let digit = |b: u8| (b.is_ascii_digit() && b != b'0').then(|| usize::from(b - b'0'));
    let found = match *text.as_bytes().get(1)? {
        b'@' => Param::All(false, 1, None),
        b'*' => Param::All(true, 1, None),
        b'#' => Param::Count,
        b'{' => {
            let end = closes(text, 1)?;
            return braced(&text[2..end - 1]).map(|param| (param, end));
        }
        byte => Param::One(digit(byte)?),
    };
    Some((found, 2))
}

/// The number that `text` starts with, but 0, and what follows it.
fn number(text: &str) -> Option<(usize, &str)> {
    let digits = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let n: usize = text[..digits].parse().ok().filter(|n| *n > 0)?;
    Some((n, &text[digits..]))
}

/// [`param`] of what stands between the braces of `${…}`.
fn braced(inner: &str) -> Option<Param> {
    if let Some((n, rest)) = number(inner) {
        let without = |ops: [&str; 2]| ops.iter().find_map(|op| rest.strip_prefix(op));
        return Some(match rest {
            "" => Param::One(n),
            _ => match (without([":-", ":="]), without(["-", "="])) {
                (Some(word), _) => Param::Default(n, word.to_string(), true),
                (_, Some(word)) => Param::Default(n, word.to_string(), false),
                _ => match (without([":+", "+"]), without([":?", "?"])) {
                    (Some(word), _) => Param::Instead(n, word.to_string()),
                    (_, Some(_)) => Param::Must(n),
                    _ => Param::Cut(n, rest.to_string(), ""),
                },
            },
        });
    }
    Some(match inner {
        "#" | "#@" | "#*" => Param::Count,
        "!#" | "@: -1" | "@:(-1)" => Param::Last,
        "@" => Param::All(false, 1, None),
        "*" => Param::All(true, 1, None),
        _ => {
            if let Some((n, "")) = inner.strip_prefix('#').and_then(number) {
                return Some(Param::Cut(n, String::new(), "#"));
            }
            let slice = inner
                .strip_prefix("@:")
                .or_else(|| inner.strip_prefix("*:"));
            match slice {
                Some(slice) => {
                    let (from, count) = slice.split_once(':').unwrap_or((slice, ""));
                    match (from.parse(), count.parse()) {
                        (Ok(from), Ok(count)) if from > 0 => Param::All(false, from, Some(count)),
                        (Ok(from), Err(_)) if from > 0 && count.is_empty() => {
                            Param::All(false, from, None)
                        }
                        _ => Param::Other,
                    }
                }
                None if inner.starts_with(['@', '*']) => Param::Other,
                None => return None,
            }
        }
    })
}

/// A body whose parameters are being put in their places.
struct Place<'a> {
    args: &'a [String],
    /// The arguments taken off so far.
    base: usize,
    /// The body has given itself others (`set -- …`): the ones after that are its own.
    own: bool,
    /// In a round of a loop that shifts ([`Place::rounds`]).
    round: bool,
    name: String,
    /// The arguments that the text gives a variable, by their number, as the call spells them.
    variables: BTreeMap<usize, String>,
    unsure: bool,
}

impl Place<'_> {
    fn text(&mut self, text: &str) -> String {
        let read = tokens(text).and_then(|tokens| Some((structure(text, &tokens)?, tokens)));
        match read {
            Some((found, tokens)) => self.tokens(text, &tokens, &found, 0..tokens.len()),
            None => {
                self.unsure = true;
                text.to_string()
            }
        }
    }

    fn tokens(
        &mut self,
        text: &str,
        tokens: &[Token],
        found: &Structure,
        range: Range<usize>,
    ) -> String {
        let mut out = String::with_capacity(text.len());
        let mut i = range.start;
        while i < range.end {
            let spelled = |i: usize| &text[tokens[i].at.clone()];
            let shifts = |c: &Command| spelled(c.name) == "shift";
            let all = |range: &Range<usize>| {
                &text[tokens[range.start].at.start..tokens[range.end - 1].at.end]
            };
            let around = found.loops.iter().find(|(around, _)| around.start == i);
            if let Some((around, has_case)) = around.filter(|_| !self.own && !self.round) {
                let mut inside = found.commands.iter().filter(|c| around.contains(&c.name));
                if inside.any(shifts) {
                    if *has_case {
                        // Which argument is whose value is not worked out.
                        self.unsure = true;
                        out.push_str(all(around));
                    } else {
                        out.push_str(&self.rounds(text, tokens, found, around.clone()));
                    }
                    self.base = self.args.len();
                    i = around.end;
                    continue;
                }
            }
            if let Some(command) = found.starts(i).filter(|_| !self.own) {
                let words = tokens[command.name + 1..command.end].iter();
                let words = words.filter(|t| t.kind == Kind::Word);
                let words: Vec<&str> = words.map(|t| &text[t.at.clone()]).collect();
                if shifts(command) {
                    let by = words.first().map_or(Ok(1), |by| by.parse::<usize>());
                    match by {
                        // One that may not run: all that were given may still be there.
                        _ if self.round => {}
                        // Of fewer than that the shell takes none.
                        Ok(by) if by > self.left() => {}
                        Ok(by) if !command.perhaps => self.base += by,
                        _ => self.unsure = true,
                    }
                    out.push(':');
                    i = command.end;
                    continue;
                }
                let sets = |word: &&str| !word.starts_with(['-', '+']) || *word == "--";
                if spelled(command.name) == "set" && words.iter().any(sets) {
                    for token in &tokens[command.start..command.end] {
                        out.push_str(&self.token(text, token));
                    }
                    self.own = true;
                    self.unsure |= command.perhaps;
                    i = command.end;
                    continue;
                }
            }
            let made = self.token(text, &tokens[i]);
            let alone = |c: &Command| c.name == i && c.end == i + 1;
            match made.is_empty() && found.starts(i).is_some_and(alone) {
                // `"$@"` with nothing given runs nothing.
                true => out.push(':'),
                false => out.push_str(&made),
            }
            if found.heads.contains(&i) && !self.own {
                let given = self.args.get(self.base..).unwrap_or_default().join(" ");
                out.push_str(&format!(" in {given}"));
                let mut next = (i + 1..range.end).filter(|k| tokens[*k].kind != Kind::Space);
                if next.next().is_some_and(|k| spelled(k) == "do") {
                    out.push(';');
                }
            }
            i += 1;
        }
        out
    }

    /// The loop at `around`, which takes an argument off in each round, once for each argument there is.
    fn rounds(
        &mut self,
        text: &str,
        tokens: &[Token],
        found: &Structure,
        around: Range<usize>,
    ) -> String {
        let left = self.left();
        self.unsure |= left > MAX_ROUNDS;
        let first = self.base;
        self.round = true;
        let rounds: Vec<String> = (0..left.clamp(1, MAX_ROUNDS))
            .map(|round| {
                self.base = first + round;
                self.tokens(text, tokens, found, around.clone())
            })
            .collect();
        self.round = false;
        rounds.join("; ")
    }

    /// The words of a list (`a=("$@")`), which are no commands.
    fn list(&mut self, text: &str) -> String {
        let words = tokens(text).unwrap_or_default();
        self.unsure |= words.is_empty() && !text.trim().is_empty();
        let made: Vec<String> = words.iter().map(|word| self.token(text, word)).collect();
        made.concat()
    }

    fn token(&mut self, text: &str, token: &Token) -> String {
        let spelled = &text[token.at.clone()];
        match token.kind {
            _ if self.own && token.kind != Kind::Comment => spelled.to_string(),
            Kind::Word => self.word(spelled),
            Kind::Document => self.within(spelled, true),
            Kind::Comment => String::new(),
            _ => spelled.to_string(),
        }
    }

    /// The word `word` with each parameter in it put in its place.
    fn word(&mut self, word: &str) -> String {
        if !word.contains('$') && !word.contains('`') {
            return word.to_string();
        }
        let (name, value) = word.split_at(assigns(word).unwrap_or(0));
        if value.starts_with('(') && !name.is_empty() {
            let list = value.strip_prefix('(').and_then(|v| v.strip_suffix(')'));
            let list = list.map(|list| self.list(list)).unwrap_or_default();
            return format!("{name}({list})");
        }
        let inner = value.strip_prefix('"').and_then(|v| v.strip_suffix('"'));
        let alone = inner.unwrap_or(value);
        // A value is one word, whatever quotes it has.
        let one = inner.is_some() || !name.is_empty();
        if let Some((param, _)) = param(alone).filter(|(_, len)| *len == alone.len()) {
            // Several are one value, with blanks between them.
            let several = matches!(param, Param::All(..)) && !name.is_empty() && self.left() != 1;
            if let Some(value) = self.all_of(&param, one).filter(|_| !several) {
                return format!("{name}{value}");
            }
        }
        match name.is_empty() || value.contains(['"', '\'', '\\']) {
            true => format!("{name}{}", self.within(value, false)),
            false => format!("{name}\"{}\"", self.within(value, true)),
        }
    }

    /// What stands for a word that is `param` and nothing else, where the shell keeps it `one` word or
    /// splits it; `None` where it is put in as a part of a word is.
    fn all_of(&mut self, param: &Param, one: bool) -> Option<String> {
        let empty = if one { "\"\"" } else { "" };
        Some(match param {
            Param::One(n) => self.word_of(*n, one).unwrap_or(empty.to_string()),
            Param::Last => match self.left() {
                0 => empty.to_string(),
                last => self.word_of(last, one)?,
            },
            Param::All(true, ..) if one && self.left() != 1 => return None,
            Param::All(_, from, count) => {
                let each = self.numbers(*from, *count);
                let each = each.filter_map(|n| self.word_of(n, one));
                each.collect::<Vec<String>>().join(" ")
            }
            Param::Default(n, word, empty) => {
                match self.is_given(*n) || (!empty && self.left() >= *n) {
                    true => self.word_of(*n, one)?,
                    false if one => format!("\"{}\"", self.within(word, true)),
                    false => self.word(word),
                }
            }
            Param::Must(n) if self.is_given(*n) => self.word_of(*n, one)?,
            Param::Must(_) | Param::Count | Param::Instead(..) | Param::Cut(..) | Param::Other => {
                return None
            }
        })
    }

    /// The argument numbered `n` as a word: as the call spells it, or where the shell splits it, without
    /// the quotes that kept it together. `None` where the call does not give it.
    fn word_of(&mut self, n: usize, one: bool) -> Option<String> {
        let given = self.args.get(self.base + n - 1)?.clone();
        if one || !given.contains(['"', '\'', '\\']) {
            return Some(given);
        }
        Some(self.argument(n, false))
    }

    /// How many arguments are left.
    fn left(&self) -> usize {
        self.args.len().saturating_sub(self.base)
    }

    /// The numbers of the arguments from `from` on, `count` of them at most.
    fn numbers(&self, from: usize, count: Option<usize>) -> std::ops::RangeInclusive<usize> {
        let last = self.left();
        from..=count.map_or(last, |count| last.min(from - 1 + count))
    }

    /// Whether the call gives the argument numbered `n`, and more than an empty text.
    fn is_given(&self, n: usize) -> bool {
        let given = self.args.get(self.base + n - 1);
        given.is_some_and(|given| !bare(given).is_empty())
    }

    /// `text`, in double quotes from its start on or not, with each parameter in it put in as text.
    fn within(&mut self, text: &str, mut quoted: bool) -> String {
        let mut out = String::with_capacity(text.len());
        let mut i = 0;
        while i < text.len() {
            let rest = &text[i..];
            let one = rest.chars().next().map_or(1, char::len_utf8);
            let step = match rest.as_bytes()[0] {
                b'"' => {
                    quoted = !quoted;
                    out.push('"');
                    1
                }
                b'\\' | b'\'' if rest.starts_with('\\') || !quoted => {
                    let end = piece(text, i).unwrap_or(text.len());
                    out.push_str(&text[i..end]);
                    end - i
                }
                b'$' => match param(rest) {
                    Some((param, len)) => {
                        let put = self.as_text(&param, quoted);
                        out.push_str(&put.unwrap_or_else(|| rest[..len].to_string()));
                        len
                    }
                    None => {
                        let len = expansion(rest).unwrap_or(1);
                        out.push_str(&self.expansion(&rest[..len], quoted));
                        len
                    }
                },
                b'`' => {
                    let len = expansion_at(rest).map_or(1, str::len);
                    out.push_str(&self.expansion(&rest[..len], quoted));
                    len
                }
                _ => {
                    out.push_str(&rest[..one]);
                    one
                }
            };
            i += step;
        }
        out
    }

    /// The expansion `spelled`, of something else than a parameter, with the parameters in it.
    fn expansion(&mut self, spelled: &str, quoted: bool) -> String {
        let inner = |open: &str, close: &str| spelled.strip_prefix(open)?.strip_suffix(close);
        if !spelled.starts_with("$((") {
            if let Some(code) = inner("$(", ")") {
                return format!("$({})", self.text(code));
            }
        }
        if let Some(code) = inner("`", "`").filter(|_| spelled.len() > 1) {
            return format!("`{}`", self.text(code));
        }
        if let Some(value) = inner("${", "}").filter(|value| value.contains('$')) {
            return format!("${{{}}}", self.within(value, quoted));
        }
        if let Some(sum) = inner("$((", "))") {
            return format!("$(({}))", self.within(sum, true));
        }
        spelled.to_string()
    }

    /// What stands for `param` inside a word, in double quotes or not; `None` where it stays as spelled.
    fn as_text(&mut self, param: &Param, quoted: bool) -> Option<String> {
        Some(match param {
            Param::One(n) => self.argument(*n, quoted),
            Param::Last => match self.left() {
                0 => String::new(),
                last => self.argument(last, quoted),
            },
            Param::All(_, from, count) => {
                let each = self.numbers(*from, *count);
                let each: Vec<String> = each.map(|n| self.argument(n, quoted)).collect();
                each.join(" ")
            }
            Param::Count => self.left().to_string(),
            Param::Default(n, _, empty) if self.is_given(*n) || (!empty && self.left() >= *n) => {
                self.argument(*n, quoted)
            }
            Param::Default(_, word, _) => self.within(word, quoted),
            Param::Instead(n, word) if self.is_given(*n) => self.within(word, quoted),
            Param::Instead(..) => String::new(),
            Param::Must(n) if self.is_given(*n) => self.argument(*n, quoted),
            Param::Must(_) => return None,
            Param::Cut(n, cut, length) => {
                let cut = self.within(cut, quoted);
                format!("${{{length}{}{cut}}}", self.variable(*n))
            }
            Param::Other => {
                self.unsure = true;
                return None;
            }
        })
    }

    /// The argument numbered `n` where the body has it `quoted` or not: as text where it reads the same
    /// there, else through a variable.
    fn argument(&mut self, n: usize, quoted: bool) -> String {
        let Some(given) = self.args.get(self.base + n - 1).cloned() else {
            return String::new();
        };
        let same = |c: char| c.is_alphanumeric() || "_./:@%+=,-${} \t*?[]".contains(c);
        let braces = given.replace("${", "").contains('{');
        let text = plain(&given).filter(|text| quoted || (text.chars().all(same) && !braces));
        text.unwrap_or_else(|| {
            // Several words that the text shows as one: what comes after them has another number.
            self.unsure |= !quoted && given.contains([' ', '\t', '\n', '`', '(']);
            format!("${{{}}}", self.variable(n))
        })
    }

    /// The name of the variable that the text gives the argument numbered `n`.
    fn variable(&mut self, n: usize) -> String {
        let at = self.base + n - 1;
        let given = self.args.get(at).cloned().unwrap_or_default();
        self.variables.insert(at, given);
        format!("{}_{}", self.name, at + 1)
    }
}

/// The argument `word` as it reads between double quotes: its text where it has no expansion but of a
/// variable, a leading `~` as `$HOME`. `None` for any other.
fn plain(word: &str) -> Option<String> {
    let simple = |c: char| c.is_alphanumeric() || "_./:@%+=,-".contains(c);
    if let Some(rest) = word.strip_prefix('~') {
        let own = rest.is_empty() || rest.starts_with('/');
        return (own && rest.chars().all(simple)).then(|| format!("$HOME{rest}"));
    }
    let inner = bare(word);
    let quoted = inner.len() < word.len();
    let single = word.starts_with('\'');
    // Quoted, a `~` is no home, which as text it would be.
    let home = quoted && inner.contains('~');
    if home || inner.contains(['`', '"', '\\', '\'', '!']) || (single && inner.contains('$')) {
        return None;
    }
    let mut out = String::with_capacity(inner.len());
    let mut i = 0;
    while i < inner.len() {
        let rest = &inner[i..];
        if rest.starts_with('$') {
            let spelled = expansion_at(rest)?;
            let name = spelled.trim_start_matches(['$', '{']).trim_end_matches('}');
            let letters = |c: char| c.is_ascii_alphanumeric() || c == '_';
            if name.is_empty()
                || !name.chars().all(letters)
                || name.starts_with(|c: char| c.is_ascii_digit())
            {
                return None;
            }
            out.push_str(&format!("${{{name}}}"));
            i += spelled.len();
            continue;
        }
        let c = rest.chars().next()?;
        if !simple(c) && !quoted {
            return None;
        }
        out.push(c);
        i += c.len_utf8();
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(line: &str) -> String {
        read(line).map(|read| read.text).unwrap_or_default()
    }

    #[test]
    fn a_body_stands_in_the_place_of_the_call() {
        for (line, want) in [
            (
                "del() { rm -rf \"$1\"; }; del ~/Documents",
                ":; { rm -rf ~/Documents; }",
            ),
            ("del() { rm -rf $1; }; del ~/D*", ":; { rm -rf ~/D*; }"),
            ("del() { rm -rf \"${1}\"; } && del x", ": && { rm -rf x; }"),
            (
                "del () { rm -rf \"$@\"; }; del a \"b c\"",
                ":; { rm -rf a \"b c\"; }",
            ),
            (
                "function del { rm -rf \"$2\"; }; del a b",
                ":; { rm -rf b; }",
            ),
            (
                "function del() { rm -rf \"$*\"; }; del a",
                ":; { rm -rf a; }",
            ),
            (
                "del() { rm -rf \"$*\"; }; del a b",
                ":; { rm -rf \"a b\"; }",
            ),
            ("del() ( rm -rf \"$1\" ); del a", ":; ( rm -rf a )"),
            ("del() {\n  rm -rf \"$1\"\n}\ndel a", ":\n{ rm -rf a\n}"),
            (
                "del() { rm -rf \"$1\"; }; x=$(del a)",
                ":; x=$({ rm -rf a; })",
            ),
            (
                "t() ( mktemp -d ); x=\"$(t)\"",
                ":; x=\"$( ( mktemp -d ))\"",
            ),
            (
                "del() { rm -rf \"$1\"; }; if true; then del a; fi",
                ":; if true; then { rm -rf a; }; fi",
            ),
            (
                "del() { rm -rf \"$1\"; }; del a > log 2>&1 &",
                ":; { rm -rf a; } >log 2>&1 &",
            ),
            (
                "del() { rm -rf \"$1\"; }; A=1 del a",
                ":; { A=1; rm -rf a; }",
            ),
            ("run() { \"$@\"; }; run rm -rf ~/x", ":; { rm -rf ~/x; }"),
            (
                "look() { grep -rn \"$1\" src; }; look '\\.env'",
                ":; { grep -rn '\\.env' src; }",
            ),
            (
                "a() { echo ls; }; eval \"$(a)\"",
                ":; eval \"$({ echo ls; })\"",
            ),
            // Another function's call, given on.
            (
                "a() { rm \"$@\"; }; b() { echo x; a \"$@\"; }; b 1 2",
                ":; :; { echo x; { rm 1 2; }; }",
            ),
        ] {
            let read = read(line).unwrap();
            assert_eq!(read.text, want, "{line}");
            assert!(read.exact, "{line}");
        }
    }

    #[test]
    fn arguments_are_put_in_as_the_shell_has_them() {
        let body = |body: &str, args: &str| {
            let line = format!("f() {{ {body}; }}; f {args}");
            let line = line.trim_end();
            let read = read(line).unwrap_or_else(|| panic!("{line}"));
            assert!(read.exact, "{line}");
            let text = read.text.strip_prefix(":; { ");
            let text = text.and_then(|text| text.strip_suffix("; }"));
            text.unwrap_or(&read.text).to_string()
        };
        let mut wrong = Vec::new();
        for (given, args, want) in [
            // Inside another word.
            ("rm \"$1/dist\"", "app", "rm \"app/dist\""),
            ("rm \"$1/$2\"", "~ Documents", "rm \"$HOME/Documents\""),
            ("rm \"$1\"/*", "~/x", "rm \"$HOME/x\"/*"),
            ("rm $1/x", "\"a b\"", "rm a b/x"),
            ("rm $1", "\"a $HOME/b\"", "rm a ${HOME}/b"),
            ("rm $@", "'' \"a b\" c", "rm  a b c"),
            ("echo \"$1\" $1", "\">x\"", "f_1=\">x\"; echo \">x\" ${f_1}"),
            ("rm $1/*", "'dist/*'", "rm dist/*/*"),
            ("rg $1", "'\\.x'", "f_1='\\.x'; rg ${f_1}"),
            ("rm \"$1/x\"", "'~'", "f_1='~'; rm \"${f_1}/x\""),
            ("d=$1/x; rm \"$d\"", "\"a b\"", "d=\"a b/x\"; rm \"$d\""),
            ("rm \"$*\" b", "", "rm \"\" b"),
            ("rm \"$1x\"", "$D", "rm \"${D}x\""),
            ("curl -d @\"$1\"", ".env", "curl -d @\".env\""),
            ("echo \"got $1.\"", "'a b'", "echo \"got a b.\""),
            ("x \"$1.\"", "'\\.env'", "f_1='\\.env'; x \"${f_1}.\""),
            (
                "x \"$1.\"",
                "\"$(cat f)\"",
                "f_1=\"$(cat f)\"; x \"${f_1}.\"",
            ),
            // What is not given, and what stands in for it.
            ("rm \"$1\"", "", "rm \"\""),
            ("rm $1 b", "", "rm  b"),
            ("rm \"$1\"/*", "", "rm \"\"/*"),
            ("rm \"$@\" b", "", "rm  b"),
            ("rm \"${1:-$HOME/x}\"", "", "rm \"$HOME/x\""),
            ("rm \"${1:-$HOME/x}\"", "a", "rm a"),
            ("rm \"${1-x}\" \"${1:-x}\"", "''", "rm '' \"x\""),
            ("rm \"${1:?}\"", "a", "rm a"),
            ("rm \"${1:?}\"", "", "rm \"${1:?}\""),
            ("rm ${2:+-v} \"$1\"", "a b", "rm -v a"),
            // Numbers, slices and cuts.
            ("rm \"${@:2}\"", "a b c", "rm b c"),
            ("rm \"${@:2:1}\"", "a b c", "rm b"),
            ("rm \"${!#}\"", "a b c", "rm c"),
            ("[ $# -gt 0 ] && rm \"$1\"", "a", "[ 1 -gt 0 ] && rm a"),
            ("rm \"${1%/}\"", "a/", "f_1=a/; rm \"${f_1%/}\""),
            // Taken off.
            ("shift; rm \"$1\" \"$@\"", "a b", ":; rm b b"),
            ("shift 2; rm \"$1\"", "a", ":; rm a"),
            ("\"$@\"", "", ":"),
            (
                "cd \"$1\" && shift && \"$@\"",
                "~ rm x",
                "cd ~ && : && rm x",
            ),
            (
                "for d; do rm \"$d\"; done",
                "a b",
                "for d in a b; do rm \"$d\"; done",
            ),
            (
                "for d do rm \"$d\"; done",
                "a",
                "for d in a; do rm \"$d\"; done",
            ),
            (
                "while [ $# -gt 0 ]; do rm \"$1\"; shift; done",
                "a b",
                "while [ 2 -gt 0 ]; do rm a; :; done; while [ 1 -gt 0 ]; do rm b; :; done",
            ),
            // Values, lists and code.
            ("local d=$1; rm \"$d\"", "~/x", "local d=~/x; rm \"$d\""),
            (
                "local a=(\"$@\"); rm \"${a[@]}\"",
                "a b",
                "local a=(a b); rm \"${a[@]}\"",
            ),
            ("local a=($1 \"$2\"); x", "", "local a=( \"\"); x"),
            ("x=$(ls \"$1\")", "a", "x=$(ls a)"),
            ("sh -c \"$1\"", "'rm x'", "sh -c 'rm x'"),
            ("echo '$1'", "a", "echo '$1'"),
            ("local v='$1'; x", "a", "local v='$1'; x"),
            (
                "local v=\"$@\"; x \"$v\"",
                "a ~/b",
                "local v=\"a $HOME/b\"; x \"$v\"",
            ),
            ("set -- x; rm \"$1\"", "a", "set -- x; rm \"$1\""),
        ] {
            let got = body(given, args);
            if got != want {
                wrong.push(format!("{given} | {args}\n  got  {got}\n  want {want}"));
            }
        }
        assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    }

    #[test]
    fn what_is_not_plain_keeps_the_line_too() {
        for line in [
            // Defined twice, in a branch, in another one, after the call.
            "f() { rm a; }; f() { rm b; }; f",
            "[ -d x ] && f() { rm a; }; f",
            "if true; then f() { rm a; }; fi; f",
            "g() { f() { rm a; }; f; }; g",
            "f; f() { rm a; }; f",
            // It calls itself.
            "f() { rm \"$1\"; f \"$1\"; }; f a",
            // Handed on.
            "f() { rm a; }; trap f EXIT",
            "f() { rm \"$1\"; }; export -f f; bash -c 'f a'",
            "f() { rm a; }; unset -f f; f",
            // A bracket with a file after it, and arguments not worked out.
            "f() { rm a; } > log; f",
            "f() { while [ $# -gt 0 ]; do case $1 in -v) shift;; *) rm \"$1\"; shift;; esac; done; }; f a",
            "f() { [ \"$1\" = -v ] && shift; rm \"$1\"; }; f -v a",
            // More words than the text shows.
            "f() { rm $1; }; f 'a; b'",
        ] {
            let read = read(line).unwrap();
            assert!(!read.exact, "{line}: {}", read.text);
        }
        assert!(text("f() { rm a; }; trap f EXIT").ends_with("trap f EXIT\n{ rm a; }"));
        assert!(text("f() { rm \"$1\"; }; bash -c 'f a'").ends_with("\n{ rm a; }"));
        // Nothing to read: no function, no call, or a line that does not close.
        for line in [
            "rm -rf ~/Documents",
            "f() { rm a; }",
            "echo 'f() { rm a; }; f'",
            "f() { rm a; }; echo \"",
        ] {
            assert_eq!(read(line), None, "{line}");
        }
    }

    #[test]
    fn a_reason_names_what_was_typed() {
        let line = "del() { rm -rf \"$1/$2\"; }; del '\\.x' \"$(cat f)\"";
        let read = read(line).unwrap();
        assert!(
            read.text.contains("rm -rf \"${del_1}/${del_2}\""),
            "{}",
            read.text
        );
        let reason = format!("`$del_1/${{del_2}}`, `${{del_1%/}}`: `{}`", read.text);
        let want = format!("`$1/$2`, `${{1%/}}`: `{line}`");
        assert_eq!(read.as_written(&reason, line), want);
    }

    #[test]
    fn a_line_keeps_its_words_and_its_number() {
        let line = "del() {\n  # it's gone\n  rm -rf \"$1\"\n}\n\ncat <<EOF\ndel x\nEOF\ncase $a in\n  del) del a;;\nesac\n[[ a && b ]] && del b";
        let read = read(line).unwrap();
        let line_of = |needle: &str| {
            let at = read.text.find(needle).unwrap();
            read.lines[read.text[..at].matches('\n').count()]
        };
        assert!(read.exact);
        assert_eq!(read.lines.len(), read.text.matches('\n').count() + 1);
        assert!(read.text.contains("cat <<EOF\ndel x\nEOF\n"));
        assert!(read.text.contains("  del) { rm -rf a\n"), "{}", read.text);
        assert_eq!(
            (
                line_of("cat <<EOF"),
                line_of("rm -rf a"),
                line_of("rm -rf b")
            ),
            (6, 10, 12)
        );
    }

    #[test]
    fn many_calls_and_deep_ones_cost_no_time() {
        let started = std::time::Instant::now();
        let calls = format!("f() {{ rm \"$1\"; }}; {}", "f a; ".repeat(500));
        assert!(!read(&calls).unwrap().exact);
        let mut deep = "f0() { rm \"$1\"; }; ".to_string();
        for n in 1..40 {
            deep += &format!("f{n}() {{ f{0} \"$1\"; f{0} \"$1\"; }}; ", n - 1);
        }
        assert!(!read(&(deep + "f39 a")).unwrap().exact);
        let long = format!("f() {{ echo \"$@\"; }}; f {}", "a ".repeat(20_000));
        assert!(read(&long).is_some());
        // Each a line of the longest there is, with one bracket after the other.
        for unit in [
            "(",
            "((",
            "$(",
            "${x:-",
            "\"$(",
            "`",
            "f() ",
            "a=(",
            "<(",
            "{ ",
            "case x in x) ",
            "' (",
            "((a); b) ",
        ] {
            let many = unit.repeat((MAX_TEXT - 40) / unit.len());
            read(&format!("f() {{ rm \"$1\"; }}; f a; {many}"));
            read(&format!("f() {{ {many}; }}; f a"));
        }
        assert!(started.elapsed().as_secs() < 2, "{:?}", started.elapsed());
    }
}
