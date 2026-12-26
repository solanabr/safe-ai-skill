//! `env set` / `env unset`: value intake, encoding, byte-minimal edits verified by re-parsing,
//! and the atomic file write.
//!
//! An edit replaces only the target assignment's value bytes (or appends one line, or drops the
//! assignment's lines); the result is re-parsed and must yield exactly the expected
//! assignments, so an edit can never change how another line reads (an unterminated quote
//! elsewhere would otherwise swallow the new line). Writes go to a temp file in the target's
//! directory (`O_EXCL`), take the target's mode, are fsynced, then renamed over the target.
//!
//! `env set` also checks each spelling it could write against every reader of the file
//! ([`readers`]): the shells that source it, Node's `--env-file` parser and python-dotenv. A
//! spelling is written only if every reader reads the line as that one assignment, every other
//! line as before, and nothing after it differently whatever follows (so a later edit cannot be
//! read into it); and if no shell may stop before the line, nor set the key again after it. Of
//! those, one every reader reads exactly is preferred; failing that, one the shells read
//! exactly, with a warning that says how each other reader reads it ([`SetPlan`]). With none,
//! the value is refused and nothing is written ([`SetRefusal`]).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::env::parse::{CrlfStyle, Entry, EnvFile, Eol, ItemKind, Quote};

pub mod readers;

use readers::{Read, Reader, Value, What};

/// Largest value `env set` accepts on stdin.
pub const MAX_VALUE_BYTES: usize = 1 << 20;

/// Bytes a value may contain and still be written unquoted. Not `&`: a `source`d file would run
/// the rest of the line as another command.
const BARE_SAFE: &[u8] = b"_./:@%+,=?~-";

/// Why a value read from stdin was rejected. Messages never include the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueError {
    TooLarge,
    Nul,
    Newline,
    CarriageReturn,
}

impl ValueError {
    pub fn message(self) -> &'static str {
        match self {
            ValueError::TooLarge => "the value on stdin is larger than 1 MiB",
            ValueError::Nul => "the value on stdin contains a NUL byte",
            ValueError::Newline => {
                "the value on stdin contains a line break; pass --multiline to store a multi-line value"
            }
            ValueError::CarriageReturn => "the value on stdin contains a carriage return",
        }
    }
}

/// Validate a value read from stdin: strip exactly one trailing `\n`/`\r\n` (so `echo` works),
/// reject NUL, and reject line breaks unless `multiline` (where `\r\n` reads as `\n`).
pub fn normalize_value(raw: &[u8], multiline: bool) -> Result<Vec<u8>, ValueError> {
    if raw.len() > MAX_VALUE_BYTES {
        return Err(ValueError::TooLarge);
    }
    if raw.contains(&0) {
        return Err(ValueError::Nul);
    }
    let raw = raw
        .strip_suffix(b"\r\n")
        .or_else(|| raw.strip_suffix(b"\n"))
        .unwrap_or(raw);
    let mut value = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if multiline && raw[i] == b'\r' && raw.get(i + 1) == Some(&b'\n') {
            i += 1;
            continue;
        }
        value.push(raw[i]);
        i += 1;
    }
    if !multiline && value.contains(&b'\n') {
        return Err(ValueError::Newline);
    }
    if value.contains(&b'\r') {
        return Err(ValueError::CarriageReturn);
    }
    Ok(value)
}

/// Whether `value` can be written without quotes (`[A-Za-z0-9_./:@%+,=?~-]*`). A leading `~` or
/// `=`, and a `:~` or `:=`, are quoted too: the shells tilde-expand a `~` there, and zsh reads
/// an `=word` there as the path of the command `word`.
pub fn is_bare_safe(value: &[u8]) -> bool {
    value
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || BARE_SAFE.contains(b))
        && !matches!(value.first(), Some(b'~' | b'='))
        && !value.windows(2).any(|w| w == b":~" || w == b":=")
}

/// The spellings `value` can be written in, by preference: bare when safe, single quotes unless
/// it holds a `'`, double quotes always.
fn spellings(value: &[u8]) -> Vec<Quote> {
    let mut out = Vec::new();
    if is_bare_safe(value) {
        out.push(Quote::Bare);
    }
    if !value.contains(&b'\'') {
        out.push(Quote::Single);
    }
    out.push(Quote::Double);
    out
}

// How a reader reads a value written as `env set` writes it, when not exactly: phrases for the
// warning, which names the reader first. None quotes the value.
const NODE_ENDS: &str = "ends it at its first double quote";
const NODE_KEEPS: &str = "keeps the backslash of each escape in it";
const NODE_NEWLINE: &str = "reads each backslash-n in it as a line break";
const NODE_NOT_UTF8: &str = "replaces the bytes in it that are not UTF-8";
const PY_SUBSTITUTES: &str =
    "replaces each ${…} in it with another variable's value (empty when that is unset)";
const PY_PAIRS: &str = "reads each pair of backslashes in it as one";
const PY_KEEPS: &str = "keeps the backslash before each $ and backtick in it";
const PY_UNREADABLE: &str = "cannot read this file at all, as it is not UTF-8";
const LOADER_OTHER_KEY: &str = "reads its line as setting another key";
const LOADER_UNPARSED: &str = "cannot parse its line";
const SHELLS_CRLF: &str =
    "read a carriage return at the end of each of its lines, as they end in CRLF";
const KSH_NOTHING: &str =
    "reads none of this file: it parses a sourced file whole, and this one has a syntax error";
const DASH_EXITS: &str =
    "exits at this file's syntax error, so nothing that sources the file goes on";
const DIFFERENTLY: &str = "reads it differently";
/// How many stops after the written lines `env set` reads past, as a shell that reads on would.
const MAX_RESUMES: usize = 16;
const ATTRIBUTES: &str = "would read it otherwise: a line before it makes it an array or gives \
     it attributes (declare, typeset or local)";
const BOM_FIRST_LINE: &str = "the file starts with a byte-order mark, which every reader takes \
     into the first line's key (the shells run that line as a command); remove the mark, its \
     first three bytes, to set a key on line 1";
const BOM_UNSET: &str = "the file starts with a byte-order mark, which every reader takes into \
     the first line's key: removing line 1 would put it on the key of the line after it; remove \
     the mark, its first three bytes, first";

/// Why a reader reads `value`, written in `quote`, differently: Node takes no escapes in double
/// quotes but `\n`, and ends them at the first `"`; python-dotenv takes `\\` as one backslash in
/// single quotes, keeps `\$` and `` \` `` in double quotes, and substitutes `${…}` in any.
fn how(reader: Reader, quote: Quote, value: &[u8]) -> Vec<&'static str> {
    let mut out = Vec::new();
    match reader {
        Reader::Node => {
            if std::str::from_utf8(value).is_err() {
                out.push(NODE_NOT_UTF8);
            }
            if quote == Quote::Double {
                let quote_at = value.iter().position(|&b| b == b'"');
                let head = &value[..quote_at.unwrap_or(value.len())];
                if quote_at.is_some() {
                    out.push(NODE_ENDS);
                }
                if head.iter().any(|b| matches!(b, b'\\' | b'$' | b'`')) {
                    out.push(NODE_KEEPS);
                }
                if head.windows(2).any(|w| w == b"\\n") {
                    out.push(NODE_NEWLINE);
                }
            }
        }
        Reader::PythonDotenv => {
            if readers::substitutes(&String::from_utf8_lossy(value)) {
                out.push(PY_SUBSTITUTES);
            }
            match quote {
                Quote::Single if value.windows(2).any(|w| w == b"\\\\") => out.push(PY_PAIRS),
                Quote::Double if value.iter().any(|b| matches!(b, b'$' | b'`')) => {
                    out.push(PY_KEEPS)
                }
                _ => {}
            }
        }
        Reader::Dash | Reader::Bash | Reader::Zsh | Reader::Ksh => {}
    }
    out
}

/// Encode `value` in `quote` style; line breaks inside quotes are written as `eol`. The caller
/// picks a style that can hold the value ([`spellings`]).
pub fn encode(value: &[u8], quote: Quote, eol: Eol) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 2);
    match quote {
        Quote::Bare => out.extend_from_slice(value),
        Quote::Single => {
            out.push(b'\'');
            for &b in value {
                match b {
                    b'\n' => out.extend_from_slice(eol.bytes()),
                    _ => out.push(b),
                }
            }
            out.push(b'\'');
        }
        Quote::Double => {
            out.push(b'"');
            for &b in value {
                match b {
                    b'\\' | b'"' | b'$' | b'`' => out.extend_from_slice(&[b'\\', b]),
                    b'\n' => out.extend_from_slice(eol.bytes()),
                    _ => out.push(b),
                }
            }
            out.push(b'"');
        }
    }
    out
}

/// What `env set` did to one assignment (lines refer to the new file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Added { line: usize },
    Updated { line: usize, old: Vec<u8> },
    Unchanged { line: usize },
}

/// The new file bytes for `env set`, and what changed.
#[derive(Debug)]
pub struct SetPlan {
    pub bytes: Vec<u8>,
    pub changes: Vec<Change>,
    /// Lines of every assignment of the key, when it is assigned more than once.
    pub duplicates: Vec<usize>,
    /// The readers that do not end up with the value as written, and why: a shell for a line
    /// already in the file (one that may stop it before the line, or set the key again after
    /// it), a CRLF file or a syntax error; Node's parser and python-dotenv, for how they read the
    /// spelling.
    pub misread: Vec<Misread>,
    /// Lines (in the new file) of assignments written as `KEY = value`, rewritten without the
    /// blank before `=`.
    pub rewritten: Vec<usize>,
}

/// A reader that does not end up with the written value ([`SetPlan::misread`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Misread {
    pub reader: Reader,
    /// Why: phrases that follow the reader's name.
    pub how: Vec<String>,
}

impl SetPlan {
    /// The warning for `key` when a line was rewritten, or a reader does not end up with its
    /// value: which reader and why, by key and never by value. The shells named together where
    /// they agree.
    pub fn misread_warning(&self, key: &str) -> Option<String> {
        if self.misread.is_empty() && self.rewritten.is_empty() {
            return None;
        }
        let mut parts = Vec::new();
        if !self.rewritten.is_empty() {
            let lines: Vec<String> = self.rewritten.iter().map(usize::to_string).collect();
            let (noun, list) = match lines.split_last() {
                Some((last, [])) => ("line", last.clone()),
                Some((last, rest)) => ("lines", format!("{} and {last}", rest.join(", "))),
                None => ("line", String::new()),
            };
            parts.push(format!(
                "{noun} {list} rewritten as {key}=…: a blank before = made it a command"
            ));
        }
        if self.misread.is_empty() {
            return Some(format!("{key}: {}", parts.join("; ")));
        }
        let noted = |r: &Reader| self.misread.iter().any(|m| m.reader == *r);
        let shells: Vec<Reader> = Reader::ALL.into_iter().filter(|r| r.is_shell()).collect();
        let exact: Vec<Reader> = shells.iter().copied().filter(|r| !noted(r)).collect();
        if !exact.is_empty() {
            parts.push(format!(
                "written so that {} read it exactly",
                readers::names(&exact)
            ));
        }
        // A shell's phrases, each with every shell it holds for.
        let mut by_how: Vec<(&str, Vec<Reader>)> = Vec::new();
        for m in self.misread.iter().filter(|m| m.reader.is_shell()) {
            for how in &m.how {
                match by_how.iter_mut().find(|(h, _)| h == how) {
                    Some((_, readers)) => readers.push(m.reader),
                    None => by_how.push((how, vec![m.reader])),
                }
            }
        }
        parts.extend(
            by_how
                .iter()
                .map(|(how, readers)| format!("{} {how}", readers::names(readers))),
        );
        parts.extend(
            self.misread
                .iter()
                .filter(|m| !m.reader.is_shell())
                .map(|m| format!("{} {}", m.reader.name(), m.how.join(" and "))),
        );
        Some(format!("{key}: {}", parts.join("; ")))
    }
}

/// Why `env set` or `env unset` writes nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetRefusal {
    /// The edit would change how other lines parse ([`Reparse`]).
    Reparse,
    /// A reader would read the written line, or another line, otherwise: which reader and why,
    /// never the value.
    Readers(String),
}

/// The new file bytes for `env unset`, and the lines removed (empty: key not assigned).
#[derive(Debug)]
pub struct UnsetPlan {
    pub bytes: Vec<u8>,
    pub removed: Vec<usize>,
}

/// The edit would change how other lines of the file parse (for example an unterminated quote
/// earlier in the file would swallow the new line), so it is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reparse;

/// Whether a new key gets an `export ` prefix: always in `.envrc` (direnv only exports exported
/// variables), otherwise like the file's last assignment.
pub fn export_for_new(file: &EnvFile, envrc: bool) -> bool {
    envrc || file.entries().last().is_some_and(|(_, e)| e.export)
}

/// Plan `env set`: update the last assignment of `key` (every one with `all`), keeping its
/// `export`, quote style when every reader reads the value alike in it, and a quoted value's
/// inline comment; or append `[export ]KEY=value` with a final newline. Each spelling the value
/// can take is checked against every reader ([`judge`]); the plan writes the best one that
/// passes, or refuses.
pub fn plan_set(
    file: &EnvFile,
    key: &str,
    value: &[u8],
    all: bool,
    export_new: bool,
) -> Result<SetPlan, SetRefusal> {
    let found: Vec<_> = file.entries().filter(|(_, e)| e.key == key).collect();
    let first_target = if all {
        0
    } else {
        found.len().saturating_sub(1)
    };
    let targets = &found[first_target..];
    let exports: Vec<bool> = match targets.is_empty() {
        true => vec![export_new],
        false => targets.iter().map(|(_, e)| e.export).collect(),
    };
    let possible = spellings(value);
    // The styles the assignments have now, when they can hold the value; then each style for
    // every one of them.
    let mut candidates: Vec<Vec<Quote>> = Vec::new();
    let kept: Vec<Quote> = targets.iter().map(|(_, e)| e.quote).collect();
    if !kept.is_empty() && kept.iter().all(|q| possible.contains(q)) {
        candidates.push(kept);
    }
    for &quote in &possible {
        let uniform = vec![quote; exports.len()];
        if !candidates.contains(&uniform) {
            candidates.push(uniform);
        }
    }

    let old_bytes = file.to_bytes();
    let old_lines = Lines::of(&old_bytes);
    let old_targets = key_lines(file, key, first_target, &old_lines);
    // A byte-order mark: every reader takes it into the first line's key. Say so, and how to fix
    // it.
    let first_line = old_targets.first().is_some_and(|t| t.0 == 0)
        || (targets.is_empty() && file.body.is_empty());
    if file.bom && first_line {
        return Err(SetRefusal::Readers(BOM_FIRST_LINE.to_string()));
    }
    let before: Vec<Option<Vec<Stmt>>> = Reader::ALL
        .iter()
        .map(|r| statements(*r, &old_bytes, &old_lines))
        .collect();
    let crlf = file.crlf() != CrlfStyle::No;
    let keys: Vec<Vec<u8>> = file
        .entries()
        .map(|(_, e)| e.key.clone().into_bytes())
        .collect();

    let mut best: Option<((usize, usize), SetPlan)> = None;
    let mut blocked: Vec<((usize, usize), Blocked)> = Vec::new();
    for (index, quotes) in candidates.iter().enumerate() {
        let Ok(built) = build(file, key, value, &found, first_target, quotes, export_new) else {
            continue;
        };
        let new_lines = Lines::of(&built.bytes);
        let from = match targets.is_empty() {
            true => built.lines.len().saturating_sub(1),
            false => first_target,
        };
        let new_targets = key_lines(&built.after, key, from, &new_lines);
        let judged = judge(
            &before,
            &old_targets,
            &built.bytes,
            &new_lines,
            &new_targets,
            Spelled {
                key,
                value,
                quotes,
                exports: &exports,
                crlf,
                keys: &keys,
            },
        );
        // Preferred: every reader reads it exactly, in the order tried; then the fewest readers
        // misreading it, double quotes before single.
        let tie = |quotes: &[Quote]| match quotes {
            q if q.iter().all(|&q| q == Quote::Double) => 0,
            q if q.iter().all(|&q| q == Quote::Single) => 1,
            _ => 2 + index,
        };
        match judged {
            Ok(misread) => {
                // What the shells note holds for every spelling alike: it does not count.
                let others = misread.iter().filter(|m| !m.reader.is_shell());
                let rank = match others.count() {
                    0 => (0, index),
                    n => (n, tie(quotes)),
                };
                if best.as_ref().is_none_or(|(r, _)| rank < *r) {
                    let plan = built.into_plan(&found, first_target, misread);
                    best = Some((rank, plan));
                }
                // Every reader reads it exactly: no later spelling is preferred.
                if rank.0 == 0 {
                    break;
                }
            }
            Err(readers) => blocked.push(((readers.len(), tie(quotes)), readers)),
        }
    }
    if let Some((_, plan)) = best {
        return Ok(plan);
    }
    blocked.sort_by_key(|(rank, _)| *rank);
    let Some((_, readers)) = blocked.into_iter().next() else {
        return Err(SetRefusal::Reparse);
    };
    Err(SetRefusal::Readers(refusal(readers)))
}

/// One way to write the edit, its bytes re-parsed.
struct Built {
    bytes: Vec<u8>,
    after: EnvFile,
    /// Lines of the key's assignments in the new file.
    lines: Vec<usize>,
    /// Per written assignment: its value bytes were already exactly these.
    unchanged: Vec<bool>,
    /// Per written assignment: a blank before its `=` went.
    rewritten: Vec<bool>,
}

impl Built {
    fn into_plan(
        self,
        found: &[(usize, &Entry)],
        first_target: usize,
        misread: Vec<Misread>,
    ) -> SetPlan {
        let changes = if found.is_empty() {
            self.lines
                .last()
                .map(|&line| vec![Change::Added { line }])
                .unwrap_or_default()
        } else {
            found[first_target..]
                .iter()
                .zip(self.lines.get(first_target..).unwrap_or(&[]))
                .zip(&self.unchanged)
                .map(|(((_, entry), &line), &same)| match same {
                    true => Change::Unchanged { line },
                    false => Change::Updated {
                        line,
                        old: entry.value.clone(),
                    },
                })
                .collect()
        };
        let duplicates = match found.len() > 1 {
            true => found.iter().map(|(line, _)| *line).collect(),
            false => Vec::new(),
        };
        let rewritten = self
            .lines
            .get(first_target..)
            .unwrap_or(&[])
            .iter()
            .zip(&self.rewritten)
            .filter(|(_, &blank)| blank)
            .map(|(&line, _)| line)
            .collect();
        SetPlan {
            bytes: self.bytes,
            changes,
            duplicates,
            misread,
            rewritten,
        }
    }
}

/// The file with `value` written in `quotes` (one per written assignment, or one appended),
/// re-parsed: it must yield exactly the expected assignments ([`Reparse`]).
fn build(
    file: &EnvFile,
    key: &str,
    value: &[u8],
    found: &[(usize, &Entry)],
    first_target: usize,
    quotes: &[Quote],
    export_new: bool,
) -> Result<Built, Reparse> {
    let eol = file.eol();
    let mut body = file.body.clone();
    let mut expected = signature(file);
    let mut unchanged = Vec::new();
    let mut rewritten = Vec::new();
    if found.is_empty() {
        if !body.is_empty() && !body.ends_with(b"\n") {
            body.extend_from_slice(eol.bytes());
        }
        if export_new {
            body.extend_from_slice(b"export ");
        }
        body.extend_from_slice(key.as_bytes());
        body.push(b'=');
        body.extend_from_slice(&encode(value, quotes[0], eol));
        body.extend_from_slice(eol.bytes());
        expected.push(Sig::Entry {
            key: key.to_string(),
            value: value.to_vec(),
            export: export_new,
        });
    } else {
        // Splice from the end so earlier spans stay valid. The `=` and any blank around it go
        // with the old value: `KEY = old`, which the shells run as a command, becomes
        // `KEY=new`.
        for ((_, entry), &quote) in found[first_target..].iter().zip(quotes).rev() {
            let (from, blank) = after_key(&file.body, entry);
            let mut written = vec![b'='];
            written.extend_from_slice(&encode(value, quote, eol));
            unchanged.push(file.body[from..entry.value_span.end] == written[..]);
            rewritten.push(blank);
            body.splice(from..entry.value_span.end, written);
        }
        unchanged.reverse();
        rewritten.reverse();
        let mut occurrence = 0;
        for sig in &mut expected {
            if let Sig::Entry {
                key: k, value: v, ..
            } = sig
            {
                if k == key {
                    if occurrence >= first_target {
                        *v = value.to_vec();
                    }
                    occurrence += 1;
                }
            }
        }
    }

    let bytes = with_bom(file.bom, &body);
    let after = EnvFile::parse_as(&bytes, file.format);
    if after.bom != file.bom || signature(&after) != expected {
        return Err(Reparse);
    }
    let lines = after
        .entries()
        .filter(|(_, e)| e.key == key)
        .map(|(line, _)| line)
        .collect();
    Ok(Built {
        bytes,
        after,
        lines,
        unchanged,
        rewritten,
    })
}

/// Where the `=` of `entry`'s line starts in `body`, any blank before it included: the byte
/// after the key. And whether there is such a blank, which makes the shells run the line as a
/// command.
fn after_key(body: &[u8], entry: &Entry) -> (usize, bool) {
    let line_start = body[..entry.value_span.start]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |k| k + 1);
    let head = &body[line_start..entry.value_span.start];
    let eq = head.iter().position(|&b| b == b'=').unwrap_or(head.len());
    let key_end = head[..eq]
        .iter()
        .rposition(|&b| b != b' ' && b != b'\t')
        .map_or(0, |k| k + 1);
    (line_start + key_end, key_end < eq)
}

/// The start of every line of a file.
struct Lines(Vec<usize>);

impl Lines {
    fn of(bytes: &[u8]) -> Lines {
        let mut starts = vec![0];
        starts.extend(
            bytes
                .iter()
                .enumerate()
                .filter(|(_, &b)| b == b'\n')
                .map(|(i, _)| i + 1),
        );
        Lines(starts)
    }

    /// The first and last line (0-based) that `span` touches.
    fn range(&self, span: &Range<usize>) -> (usize, usize) {
        let line = |pos: usize| self.0.partition_point(|&s| s <= pos).saturating_sub(1);
        let first = line(span.start);
        (first, line(span.end.max(span.start + 1) - 1).max(first))
    }
}

/// The lines of the assignments of `key` in `file`, from the `from`th one on.
fn key_lines(file: &EnvFile, key: &str, from: usize, lines: &Lines) -> Vec<(usize, usize)> {
    let bom = if file.bom { 3 } else { 0 };
    file.items
        .iter()
        .filter(|item| matches!(&item.kind, ItemKind::Entry(e) if e.key == key))
        .skip(from)
        .map(|item| lines.range(&(item.span.start + bom..item.span.end + bom)))
        .collect()
}

/// A statement a reader reads, with its lines.
type Stmt = ((usize, usize), What);

fn statements(reader: Reader, bytes: &[u8], lines: &Lines) -> Option<Vec<Stmt>> {
    let reads = reader.read(bytes)?;
    Some(
        reads
            .into_iter()
            .map(|Read { span, what }| (lines.range(&span), what))
            .collect(),
    )
}

/// The value being written, how, and in what file.
#[derive(Clone, Copy)]
struct Spelled<'a> {
    key: &'a str,
    value: &'a [u8],
    /// One per written assignment.
    quotes: &'a [Quote],
    exports: &'a [bool],
    crlf: bool,
    /// The file's own keys: the only names a message may give, since a reader that misreads a
    /// line can take part of a value for a key.
    keys: &'a [Vec<u8>],
}

/// Lines a reader must read exactly after a written value, whatever it is: each holds a quote
/// character, so a value a reader reads past its closing quote shows up here.
const SENTINEL: &[u8] =
    b"__SAS_SENTINEL_1__='\"'\n__SAS_SENTINEL_2__=\"'\"\n__SAS_SENTINEL_3__='`'\n__SAS_SENTINEL_4__=end\n";
const SENTINEL_READS: &[(&[u8], &[u8])] = &[
    (b"__SAS_SENTINEL_1__", b"\""),
    (b"__SAS_SENTINEL_2__", b"'"),
    (b"__SAS_SENTINEL_3__", b"`"),
    (b"__SAS_SENTINEL_4__", b"end"),
];

/// The readers that block a way to write the edit, and why.
type Blocked = Vec<(Reader, String)>;

/// How every reader reads one way to write the edit (`bytes`, the written assignments on
/// `new_targets`). `Ok`: each reader reads every written line as one assignment of the key,
/// every other line as in the file before (`before`, the old assignments on `old_targets`), and
/// any line after it as it would on its own; then the readers that do not end up with the value,
/// and why. `Err`: the readers for which that fails, and why. The shells must read the value
/// exactly, but for the carriage returns of a CRLF file; none may stop before it, nor set it
/// again after it.
fn judge(
    before: &[Option<Vec<Stmt>>],
    old_targets: &[(usize, usize)],
    bytes: &[u8],
    lines: &Lines,
    new_targets: &[(usize, usize)],
    spelled: Spelled<'_>,
) -> Result<Vec<Misread>, Blocked> {
    let mut misread = Vec::new();
    let mut blocked = Vec::new();
    for (reader, before) in Reader::ALL.into_iter().zip(before) {
        match judge_one(
            reader,
            before.as_deref(),
            old_targets,
            bytes,
            lines,
            new_targets,
            spelled,
        ) {
            Ok(how) if how.is_empty() => {}
            Ok(how) => misread.push(Misread { reader, how }),
            Err(why) => blocked.push((reader, why)),
        }
    }
    match blocked.is_empty() {
        true => Ok(misread),
        false => Err(blocked),
    }
}

/// [`judge`] for one reader: `Ok` with nothing when it ends up with the value as written, else
/// with why not.
fn judge_one(
    reader: Reader,
    before: Option<&[Stmt]>,
    old_targets: &[(usize, usize)],
    bytes: &[u8],
    lines: &Lines,
    new_targets: &[(usize, usize)],
    spelled: Spelled<'_>,
) -> Result<Vec<String>, String> {
    let Spelled {
        key,
        value,
        quotes,
        exports,
        crlf,
        keys,
    } = spelled;
    // On its own, followed by any line: read as one assignment, and nothing after it changes.
    let mut seen = Vec::new();
    for (&quote, &export) in quotes.iter().zip(exports) {
        if !seen.contains(&(quote, export)) {
            seen.push((quote, export));
            alone(reader, key, value, quote, export)?;
        }
    }
    let Some(after) = statements(reader, bytes, lines) else {
        return match before {
            Some(_) => Err("could no longer read the file, as it would not be UTF-8".to_string()),
            None => Ok(vec![PY_UNREADABLE.to_string()]),
        };
    };
    let within = |lines: (usize, usize), targets: &[(usize, usize)]| {
        targets.iter().any(|t| t.0 <= lines.0 && lines.1 <= t.1)
    };
    // In a file with CRLF line endings, the shells read a carriage return at the end of each
    // line; completing the old last line with one is no change in how they read the file.
    let cr = |what: &What| -> What {
        match crlf && reader.is_shell() {
            true => trim_cr(what),
            false => what.clone(),
        }
    };
    if let Some(before) = before {
        // The old key's own statements go, the lines they took in with them (a continuation, a
        // backquote left open): how those lines read now is what the rest of this compares.
        let old: Vec<&Stmt> = before
            .iter()
            .filter(|s| !old_targets.iter().any(|t| t.0 <= s.0 .0 && s.0 .0 <= t.1))
            .collect();
        let new: Vec<&Stmt> = after.iter().filter(|s| !within(s.0, new_targets)).collect();
        let differs = |k: usize| old.get(k).map(|s| cr(&s.1)) != new.get(k).map(|s| cr(&s.1));
        if let Some(k) = (0..old.len().max(new.len())).find(|&k| differs(k)) {
            let ahead = |line: usize| new_targets.iter().any(|t| line < t.0);
            match (new.get(k), old.get(k)) {
                // A line before the written ones that ran on to the end of the file, or that the
                // new reading has no statement of its own for: it runs on into them.
                (_, Some(((line, _), What::Stop(why))))
                    if readers::runs_on(why) && ahead(*line) =>
                {
                    return Err(format!(
                        "would read this line as part of line {}: {why}",
                        line + 1
                    ));
                }
                (new_one, Some(((line, end), what)))
                    if ahead(*line)
                        && (new_one.is_none_or(|s| !ahead(s.0 .0))
                            || old_targets.iter().any(|t| *line < t.0 && *end >= t.0)) =>
                {
                    let why = match what {
                        What::Stop(why) => format!(": {why}"),
                        _ => String::new(),
                    };
                    return Err(format!(
                        "would read this line as part of line {}{why}",
                        line + 1
                    ));
                }
                _ => {}
            }
            // The lines a reader reads and runs, other than the key's own, stay the same: none it
            // reads now goes unread or reads otherwise, and none the old value took in past its own
            // (a backquote, a line continuation it left open) runs on its own instead. ksh runs no
            // line of a file with a syntax error it meets as it parses it. Where only where a
            // reader stops changes, the warning names that below.
            let none = |all: &[Stmt]| {
                reader == Reader::Ksh && readers::parses_whole(all.iter().map(|s| &s.1))
            };
            let runs = |list: &[&Stmt]| -> Vec<Stmt> {
                list.iter()
                    .filter(|s| !matches!(s.1, What::Stop(_)))
                    .map(|s| (s.0, cr(&s.1)))
                    .collect()
            };
            // The line of the file as it is now that a line of the new one stands for.
            let to_old = |line: usize| -> usize {
                let mut shift = 0isize;
                for (o, n) in old_targets.iter().zip(new_targets) {
                    if line <= n.1 {
                        break;
                    }
                    shift += (o.1 as isize - o.0 as isize) - (n.1 as isize - n.0 as isize);
                }
                usize::try_from(line as isize + shift).unwrap_or(line)
            };
            let took_in = |old_line: usize| {
                before.iter().any(|s| {
                    old_targets.iter().any(|t| {
                        t.0 <= s.0 .0 && s.0 .0 <= t.1 && t.1 < old_line && old_line <= s.0 .1
                    })
                })
            };
            let (none_before, none_after) = (none(before), none(&after));
            // ksh read none of the file: a line it reads now is none it read before, unless the
            // old value took it in.
            if none_before {
                let freed = match none_after {
                    true => None,
                    false => runs(&new).into_iter().find(|s| took_in(to_old(s.0 .0))),
                };
                if let Some(((line, _), what)) = freed {
                    let at = to_old(line);
                    let read = match what {
                        What::Set { key: k, .. } => {
                            format!("read {} on", String::from_utf8_lossy(&k))
                        }
                        _ => "run".to_string(),
                    };
                    return Err(format!(
                        "would {read} line {} on its own, a line the old value took in: fix line \
                         {} first",
                        at + 1,
                        at + 1
                    ));
                }
            }
            let old_runs = match none_before {
                true => Vec::new(),
                false => runs(&old),
            };
            let new_runs = match none_after || none_before {
                true => Vec::new(),
                false => runs(&new),
            };
            let same = |j: usize| old_runs.get(j).map(|s| &s.1) == new_runs.get(j).map(|s| &s.1);
            if let Some(j) = (0..old_runs.len().max(new_runs.len())).find(|&j| !same(j)) {
                let stop = new.iter().find(|s| matches!(s.1, What::Stop(_)));
                // It stops now before lines it reads today.
                if let (None, Some(lost), Some(((line, _), What::Stop(why)))) =
                    (new_runs.get(j), old_runs.get(j), stop)
                {
                    // One that runs on from before the written lines runs into them.
                    if readers::runs_on(why) && new_targets.iter().any(|t| *line < t.0) {
                        return Err(format!(
                            "would read this line as part of line {}: {why}",
                            to_old(*line) + 1
                        ));
                    }
                    let last_lost = old_runs.last().map_or(lost.0 .1, |s| s.0 .1);
                    let lines = match (lost.0 .0, last_lost) {
                        (a, b) if a == b => format!("line {}", a + 1),
                        (a, b) => format!("lines {}–{}", a + 1, b + 1),
                    };
                    let at = to_old(*line);
                    let took = match took_in(at) {
                        true => ", a line the old value took in,",
                        false => "",
                    };
                    return Err(match none_after {
                        true => format!(
                            "would read none of this file, for a syntax error at line {}{took} \
                             ({why}), and no longer read {lines}: fix line {} first",
                            at + 1,
                            at + 1
                        ),
                        false => format!(
                            "would stop reading the file at line {}{took} ({why}) and no longer \
                             read {lines}: fix line {} first",
                            at + 1,
                            at + 1
                        ),
                    });
                }
                // It runs on its own a line the old value took in.
                if let Some(((line, _), what)) = new_runs.get(j) {
                    let at = to_old(*line);
                    if took_in(at) {
                        let read = match what {
                            What::Set { key: k, .. } => {
                                format!("read {} on", String::from_utf8_lossy(k))
                            }
                            _ => "run".to_string(),
                        };
                        return Err(format!(
                            "would {read} line {} on its own, a line the old value took in: fix \
                             line {} first",
                            at + 1,
                            at + 1
                        ));
                    }
                }
                let (old_one, new_one) = (old_runs.get(j), new_runs.get(j));
                return Err(differently(reader, new_one.or(old_one), new_targets, keys));
            }
        }
    }
    let mut read_as = Vec::new();
    let mut elsewhere = Vec::new();
    // What a line already in the file does to a shell: named in the warning, never a refusal.
    let mut notes: Vec<String> = Vec::new();
    let mut never_reached = false;
    for target in new_targets {
        let covering: Vec<&Stmt> = after
            .iter()
            .filter(|s| s.0 .0 <= target.1 && target.0 <= s.0 .1)
            .collect();
        match covering.as_slice() {
            [((first, last), What::Set { key: k, value, .. })]
                if (*first, *last) == *target && k == key.as_bytes() =>
            {
                read_as.push(value.clone())
            }
            // A loader that reads the line on its own, but not as this key: only this line.
            [((first, last), what)] if (*first, *last) == *target && !reader.is_shell() => {
                elsewhere.push(match what {
                    What::Set { .. } => LOADER_OTHER_KEY,
                    What::Other(_) | What::Risky { .. } | What::Stop(_) => LOADER_UNPARSED,
                });
            }
            // A shell that stops at a line before this one, which it does not run into; one that
            // may (a version of it, or only as it runs the line): "may". ksh, which reads none
            // of a file with a syntax error it parses, is named for that below. One that stops
            // at this line (a function's `name()` before it takes it for its body) is refused.
            [((line, _), What::Stop(why))]
                if reader.is_shell() && !readers::runs_on(why) && *line < target.0 =>
            {
                // bash 5 takes a `|&` that ends its line for a pipe into the next command: this
                // line, when only blank lines and comments come between.
                if *why == readers::BASH_PIPE_AMP_END {
                    if let Some(from) = piped_from(bytes, lines, *line, target.0) {
                        return Err(format!(
                            "would read this line as part of line {}: {why}",
                            from + 1
                        ));
                    }
                }
                never_reached = true;
                let line = line + 1;
                if readers::may_stop(why) {
                    notes.push(format!(
                        "may stop reading the file at line {line}, before this line: {why}"
                    ));
                } else if reader != Reader::Ksh {
                    notes.push(format!(
                        "would stop reading the file at line {line}, before this line: {why}"
                    ));
                }
            }
            // A shell that may not run the line, by what a line before makes of it.
            [((first, last), What::Risky { why, .. })]
                if reader.is_shell() && (*first, *last) == *target =>
            {
                notes.push(format!("may not set it at this line: {why}"));
            }
            [((first, last), What::Other(_))]
                if reader.is_shell() && (*first, *last) == *target =>
            {
                notes.push(
                    "would run this line as a command, not read it as an assignment".to_string(),
                );
            }
            _ => return Err(not_alone(reader, &covering, *target)),
        }
    }
    // The value the reader stores, carriage returns before line breaks and at the end aside.
    let without_cr = |v: &[u8]| -> Vec<u8> {
        let mut out = Vec::with_capacity(v.len());
        for (k, &b) in v.iter().enumerate() {
            if b != b'\r' || !matches!(v.get(k + 1), None | Some(b'\n')) {
                out.push(b);
            }
        }
        out
    };
    let exact = |v: &Value| matches!(v, Value::Exact(got) if got == value);
    if reader.is_shell() {
        let mut out = Vec::new();
        if !read_as.iter().all(exact) {
            let only_cr = read_as
                .iter()
                .all(|v| matches!(v, Value::Exact(got) if without_cr(got) == value));
            match only_cr {
                true => out.push(SHELLS_CRLF.to_string()),
                // Our spellings read exactly on their own: a line before changes the value.
                false => out.push(ATTRIBUTES.to_string()),
            }
        }
        out.append(&mut notes);
        // Before the written lines, a line that may end the file; after them, one that sets
        // the key again or may: each is named, with its line.
        let first = new_targets.iter().map(|t| t.0).min().unwrap_or(0);
        let last = new_targets.iter().map(|t| t.1).max().unwrap_or(0);
        for ((from, to), what) in &after {
            let line = from + 1;
            match what {
                What::Risky {
                    stops: true, why, ..
                } if *to < first => {
                    out.push(format!(
                        "may stop reading the file at line {line}, before this line: {why}"
                    ));
                }
                What::Set { key: k, .. } if *from > last && k == key.as_bytes() => {
                    out.push(format!("would set it again at line {line}"));
                }
                What::Risky {
                    names, loads, why, ..
                } if *from > last => {
                    if names.iter().any(|n| n == key.as_bytes()) {
                        out.push(format!("may change it again at line {line}: {why}"));
                    } else if *loads {
                        out.push(format!("may set it again at line {line}: {why}"));
                    }
                }
                _ => {}
            }
        }
        // Past a stop after the written lines this check reads nothing more: bash and zsh stop
        // there. bash goes on after an error in an array's words, at the next line; and where a
        // shell reads on past what this check takes for an error, it reads the lines after it.
        // Those are read the way it would: one that sets the key, or may, is named, with the
        // error's line where it is uncertain the shell gets past it.
        // ksh reads on, if at all, only past what it may read past.
        let resumable = |why: &str| match reader {
            Reader::Ksh => why == readers::KSH_UNSURE,
            _ => !readers::runs_on(why),
        };
        if matches!(reader, Reader::Bash | Reader::Zsh | Reader::Ksh) {
            let resumes = |s: &Stmt| matches!(&s.1, What::Stop(why) if resumable(why));
            let mut from = after
                .iter()
                .find(|s| s.0 .0 > last && resumes(s))
                .map(|s| (s.0 .0 + 1, s.1 == What::Stop(readers::ARRAY_ERROR)));
            for _ in 0..MAX_RESUMES {
                let Some((resume, sure)) = from.take() else {
                    break;
                };
                let Some(&offset) = lines.0.get(resume) else {
                    break;
                };
                let unsure = match sure {
                    true => String::new(),
                    false => format!(", if it reads on past the error at line {resume}"),
                };
                let rest = &bytes[offset..];
                let Some(reads) = statements(reader, rest, &Lines::of(rest)) else {
                    break;
                };
                for ((first, _), what) in &reads {
                    let line = resume + first + 1;
                    match what {
                        What::Stop(why) => {
                            if resumable(why) {
                                let array = *why == readers::ARRAY_ERROR;
                                from = Some((resume + first + 1, sure && array));
                            }
                            break;
                        }
                        What::Set { key: k, .. } if k == key.as_bytes() => out.push(match sure {
                            true => format!("would set it again at line {line}"),
                            false => format!("may set it again at line {line}{unsure}"),
                        }),
                        What::Risky {
                            names, loads, why, ..
                        } => {
                            if names.iter().any(|n| n == key.as_bytes()) {
                                out.push(format!(
                                    "may change it again at line {line}{unsure}: {why}"
                                ));
                            } else if *loads {
                                out.push(format!("may set it again at line {line}{unsure}: {why}"));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        // A syntax error: bash and zsh stop there (named above when it comes before the line);
        // dash exits there, so nothing that sources the file goes on; ksh runs none of the file.
        let stops = after.iter().any(|s| matches!(s.1, What::Stop(_)));
        if reader == Reader::Dash && stops && !never_reached {
            out.push(DASH_EXITS.to_string());
        }
        if reader == Reader::Ksh && readers::parses_whole(after.iter().map(|s| &s.1)) {
            out.push(KSH_NOTHING.to_string());
        }
        // After the line, what ksh may take for a syntax error as it parses the file, and then read
        // none of it; an error it meets only as it runs a line after this one comes after it reads
        // this one.
        if reader == Reader::Ksh && !never_reached {
            for ((line, _), what) in &after {
                if let What::Stop(why) = what {
                    if readers::ksh_unsure(why) && *line > last {
                        out.push(format!(
                            "may read none of this file: it parses a sourced file whole, and may \
                             take line {} for a syntax error ({why})",
                            line + 1
                        ));
                    }
                }
            }
        }
        return Ok(out);
    }
    if elsewhere.is_empty() && read_as.iter().all(exact) {
        return Ok(Vec::new());
    }
    let mut out = elsewhere;
    out.dedup();
    for &quote in quotes {
        for h in how(reader, quote, value) {
            if !out.contains(&h) {
                out.push(h);
            }
        }
    }
    if out.is_empty() {
        out.push(DIFFERENTLY);
    }
    Ok(out.into_iter().map(str::to_string).collect())
}

/// Whether `reader` reads `KEY=value` written in `quote`, followed by [`SENTINEL`], as that one
/// assignment and then the sentinel lines exactly: a value it reads past its end (python-dotenv
/// and a final backslash, Node and a `"` in a multi-line value) is refused, whatever follows it
/// in the file today.
fn alone(
    reader: Reader,
    key: &str,
    value: &[u8],
    quote: Quote,
    export: bool,
) -> Result<(), String> {
    let mut text = Vec::new();
    if export {
        text.extend_from_slice(b"export ");
    }
    text.extend_from_slice(key.as_bytes());
    text.push(b'=');
    text.extend_from_slice(&encode(value, quote, Eol::Lf));
    text.push(b'\n');
    let last = text.iter().filter(|&&b| b == b'\n').count() - 1;
    text.extend_from_slice(SENTINEL);
    let lines = Lines::of(&text);
    // A value that is not UTF-8 is judged on the whole file.
    let Some(reads) = statements(reader, &text, &lines) else {
        return Ok(());
    };
    let covering: Vec<&Stmt> = reads.iter().filter(|s| s.0 .0 <= last).collect();
    match covering.as_slice() {
        [((0, end), What::Set { key: k, .. })] if *end == last && k == key.as_bytes() => {}
        _ => return Err(not_alone(reader, &covering, (0, last))),
    }
    let tail: Vec<&What> = reads
        .iter()
        .filter(|s| s.0 .0 > last)
        .map(|s| &s.1)
        .collect();
    let sentinel = tail.len() == SENTINEL_READS.len()
        && tail.iter().zip(SENTINEL_READS).all(|(what, (k, v))| {
            matches!(what, What::Set { key, value: Value::Exact(got), .. } if key == k && got == v)
        });
    match sentinel {
        true => Ok(()),
        false => Err("would read past the end of it into the lines after it".to_string()),
    }
}

/// Why `reader` does not read the written lines `target` as one assignment: `covering` is what
/// it reads there.
/// The line a `|&` that ends it pipes into line `target` from, in bash 5: the last line before
/// `target`, from line `from` on, that is not blank or a comment, when it ends in one.
fn piped_from(bytes: &[u8], lines: &Lines, from: usize, target: usize) -> Option<usize> {
    let text = |j: usize| {
        let start = lines.0.get(j).copied().unwrap_or(bytes.len());
        let end = lines.0.get(j + 1).copied().unwrap_or(bytes.len());
        bytes.get(start..end).unwrap_or_default()
    };
    let quiet = |t: &[u8]| {
        let t = t.trim_ascii();
        t.is_empty() || t.starts_with(b"#")
    };
    let line = (from..target).rev().find(|&j| !quiet(text(j)))?;
    let t = text(line);
    let at = t.windows(2).rposition(|w| w == b"|&")?;
    quiet(&t[at + 2..]).then_some(line)
}

fn not_alone(reader: Reader, covering: &[&Stmt], target: (usize, usize)) -> String {
    let Some(first) = covering.first() else {
        return "would not read this line".to_string();
    };
    if let ((line, _), What::Stop(why)) = first {
        return match readers::runs_on(why) && *line < target.0 {
            true => format!("would read this line as part of line {}: {why}", line + 1),
            false => format!("would stop reading the file at line {}: {why}", line + 1),
        };
    }
    if first.0 .0 < target.0 {
        return format!("would read this line as part of line {}", first.0 .0 + 1);
    }
    if covering.iter().any(|s| s.0 .1 > target.1) {
        return "would read past the end of it into the lines after it".to_string();
    }
    if covering.len() > 1 || first.0 .1 < target.1 {
        return "would end it before its last line and read the rest of its lines on their own"
            .to_string();
    }
    match &first.1 {
        What::Other(_) if reader.is_shell() => {
            "would run this line as a command, not read it as an assignment".to_string()
        }
        What::Risky { why, .. } => {
            format!("would not read this line as a plain assignment: {why}")
        }
        What::Other(_) | What::Stop(_) => "could not parse this line".to_string(),
        What::Set { .. } => "would read this line as another key".to_string(),
    }
}

/// Why `reader` reads another line differently: `stmt` is the first that differs.
fn differently(
    reader: Reader,
    stmt: Option<&Stmt>,
    targets: &[(usize, usize)],
    keys: &[Vec<u8>],
) -> String {
    let Some(((first, last), what)) = stmt else {
        return "would read the rest of the file differently".to_string();
    };
    let runs_into = targets.iter().any(|t| *first < t.0 && t.0 <= *last);
    if let What::Stop(why) = what {
        return match readers::runs_on(why) && runs_into {
            true => format!("would read this line as part of line {}: {why}", first + 1),
            false => format!("would stop reading the file at line {}: {why}", first + 1),
        };
    }
    if runs_into {
        return format!("would read this line as part of line {}", first + 1);
    }
    match what {
        What::Set { key, .. } if keys.contains(key) => format!(
            "would read {} on line {} differently",
            String::from_utf8_lossy(key),
            first + 1
        ),
        What::Other(_) | What::Risky { .. } if reader.is_shell() => {
            format!("would run line {} differently", first + 1)
        }
        _ => format!("would read line {} differently", first + 1),
    }
}

/// The refusal for the readers that block every spelling: one clause per reason, naming every
/// reader it holds for. Never quotes the value.
fn refusal(blocked: Blocked) -> String {
    let mut clauses: Vec<(String, Vec<Reader>)> = Vec::new();
    for (reader, why) in blocked {
        match clauses.iter_mut().find(|(w, _)| *w == why) {
            Some((_, readers)) => readers.push(reader),
            None => clauses.push((why, vec![reader])),
        }
    }
    clauses
        .iter()
        .map(|(why, readers)| format!("{} {why}", readers::names(readers)))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Plan `env unset`: drop every assignment of `key` (commented keys stay). When the file has
/// no final newline and its last line goes, the line break before it goes too.
pub fn plan_unset(file: &EnvFile, key: &str) -> Result<UnsetPlan, SetRefusal> {
    let removed: Vec<usize> = file
        .entries()
        .filter(|(_, e)| e.key == key)
        .map(|(line, _)| line)
        .collect();
    if removed.is_empty() {
        return Ok(UnsetPlan {
            bytes: file.to_bytes(),
            removed,
        });
    }
    let mut body = Vec::with_capacity(file.body.len());
    for item in &file.items {
        if !matches!(&item.kind, ItemKind::Entry(e) if e.key == key) {
            body.extend_from_slice(&file.body[item.span.clone()]);
        }
    }
    if !file.body.ends_with(b"\n") {
        if body.ends_with(b"\r\n") {
            body.truncate(body.len() - 2);
        } else if body.ends_with(b"\n") {
            body.truncate(body.len() - 1);
        }
    }

    let bytes = with_bom(file.bom, &body);
    let after = EnvFile::parse_as(&bytes, file.format);
    let mut expected = signature(file);
    expected.retain(|sig| !matches!(sig, Sig::Entry { key: k, .. } if k == key));
    if after.bom != file.bom || signature(&after) != expected {
        return Err(SetRefusal::Reparse);
    }
    // Every reader reads every other line as before: no run-on that stopped at a removed line.
    let old_bytes = file.to_bytes();
    let (old_lines, new_lines) = (Lines::of(&old_bytes), Lines::of(&bytes));
    let removed_lines = key_lines(file, key, 0, &old_lines);
    let crlf = file.crlf() != CrlfStyle::No;
    let keys: Vec<Vec<u8>> = file
        .entries()
        .map(|(_, e)| e.key.clone().into_bytes())
        .collect();
    let mut blocked: Blocked = Vec::new();
    for reader in Reader::ALL {
        let before = statements(reader, &old_bytes, &old_lines);
        let after = statements(reader, &bytes, &new_lines);
        let (before, after) = match (before, after) {
            (Some(before), Some(after)) => (before, after),
            // A file python-dotenv could not read at all (bytes that are not UTF-8 in the line
            // removed) that it reads now: no line it read reads otherwise.
            (None, _) => continue,
            (Some(_), None) => {
                blocked.push((reader, "could no longer read the file".to_string()));
                continue;
            }
        };
        let within = |lines: (usize, usize)| {
            removed_lines
                .iter()
                .any(|t| t.0 <= lines.0 && lines.1 <= t.1)
        };
        let old: Vec<&Stmt> = before.iter().filter(|s| !within(s.0)).collect();
        let same = |a: &What, b: &What| match crlf && reader.is_shell() {
            true => trim_cr(a) == trim_cr(b),
            false => a == b,
        };
        let differs = |k: usize| match (old.get(k), after.get(k)) {
            (Some(a), Some(b)) => !same(&a.1, &b.1),
            (a, b) => a.is_some() || b.is_some(),
        };
        if let Some(k) = (0..old.len().max(after.len())).find(|&k| differs(k)) {
            let stmt = old.get(k).copied().or(after.get(k));
            blocked.push((reader, differently(reader, stmt, &[], &keys)));
        }
    }
    if !blocked.is_empty() {
        // Removing line 1 of a file that starts with a byte-order mark moves the mark onto the
        // next line's key: the remedy is the mark's.
        if file.bom && removed.contains(&1) {
            return Err(SetRefusal::Readers(BOM_UNSET.to_string()));
        }
        return Err(SetRefusal::Readers(refusal(blocked)));
    }
    Ok(UnsetPlan { bytes, removed })
}

/// `what` without the carriage return a shell reads at the end of a CRLF file's line: the old
/// last line can lose its line break.
fn trim_cr(what: &What) -> What {
    let trim = |b: &[u8]| b.strip_suffix(b"\r").unwrap_or(b).to_vec();
    match what {
        What::Set { key, value, raw } => What::Set {
            key: key.clone(),
            value: match value {
                Value::Exact(v) => Value::Exact(trim(v)),
                other => other.clone(),
            },
            raw: trim(raw),
        },
        What::Other(raw) => What::Other(trim(raw)),
        What::Risky {
            raw,
            why,
            stops,
            names,
            loads,
        } => What::Risky {
            raw: trim(raw),
            why,
            stops: *stops,
            names: names.clone(),
            loads: *loads,
        },
        other => other.clone(),
    }
}

/// What an edit must preserve: every assignment and commented key, in order.
#[derive(Debug, PartialEq, Eq)]
enum Sig {
    Entry {
        key: String,
        value: Vec<u8>,
        export: bool,
    },
    Commented(String),
}

fn signature(file: &EnvFile) -> Vec<Sig> {
    file.items
        .iter()
        .filter_map(|item| match &item.kind {
            ItemKind::Entry(e) => Some(Sig::Entry {
                key: e.key.clone(),
                value: e.value.clone(),
                export: e.export,
            }),
            ItemKind::Commented(key) => Some(Sig::Commented(key.clone())),
            ItemKind::Verbatim => None,
        })
        .collect()
}

fn with_bom(bom: bool, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 3);
    if bom {
        out.extend_from_slice(b"\xef\xbb\xbf");
    }
    out.extend_from_slice(body);
    out
}

/// Points where a test can make [`replace_with`] fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    Created,
    Written,
    Synced,
}

/// Atomically replace `target` with `bytes` and give it `mode` (unix permission bits): temp file
/// in the same directory, fsync, rename over the target, fsync the directory. The temp file is
/// removed on any failure, and the target is left as it was.
pub fn atomic_replace(target: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    replace_with(target, bytes, mode, &mut |_| Ok(()))
}

/// Write `bytes` to a new file `target` atomically, never replacing an existing one: the
/// content goes to a synced temp file that is then hard-linked into place (`link` fails when
/// `target` exists, symlinks included). Fails with `AlreadyExists` in that case. On a filesystem
/// without hard links (FAT, some network mounts; Linux says "not permitted" there) it is renamed into
/// place when nothing is there.
pub fn create_new_atomic(target: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let dir = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let (tmp, file) = create_temp(&dir)?;
    let result = fill(file, bytes, mode, &mut |_| Ok(())).and_then(|()| {
        fs::hard_link(&tmp, target).or_else(|e| match fs::symlink_metadata(target) {
            Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
            Err(_)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied
                ) =>
            {
                fs::rename(&tmp, target)
            }
            Err(_) => Err(e),
        })
    });
    let _ = fs::remove_file(&tmp);
    result?;
    sync_dir(&dir);
    Ok(())
}

pub(crate) fn replace_with(
    target: &Path,
    bytes: &[u8],
    mode: u32,
    fault: &mut dyn FnMut(Stage) -> io::Result<()>,
) -> io::Result<()> {
    let dir = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let (tmp, file) = create_temp(&dir)?;
    let result = (|| {
        fill(file, bytes, mode, fault)?;
        fault(Stage::Synced)?;
        fs::rename(&tmp, target)
    })();
    if let Err(err) = result {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    sync_dir(&dir);
    Ok(())
}

/// Write, chmod and fsync the temp file; it is closed on return (Windows can't rename an open
/// file).
fn fill(
    mut file: File,
    bytes: &[u8],
    mode: u32,
    fault: &mut dyn FnMut(Stage) -> io::Result<()>,
) -> io::Result<()> {
    fault(Stage::Created)?;
    file.write_all(bytes)?;
    fault(Stage::Written)?;
    set_mode(&file, mode)?;
    file.sync_all()
}

/// The name every temp file starts with.
const TEMP_PREFIX: &str = ".env.safe-ai-skill-";

/// Seconds after which a temp file is nobody's any more.
const TEMP_STALE_SECS: u64 = 60;

/// Remove what a killed process left in `dir`: a temp file holds the text of the file it was to
/// replace.
pub(crate) fn sweep_temp(dir: &Path) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with(TEMP_PREFIX) || !name.ends_with(".tmp") {
            continue;
        }
        let stale = entry.metadata().is_ok_and(|m| {
            m.is_file()
                && m.modified()
                    .ok()
                    .and_then(|at| at.elapsed().ok())
                    .is_some_and(|age| age.as_secs() > TEMP_STALE_SECS)
        });
        if stale {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Create a fresh temp file (`O_EXCL`, 0600) in `dir`. Its `.env.` name keeps it env-class, so
/// the read gate covers it for the instant it exists.
fn create_temp(dir: &Path) -> io::Result<(PathBuf, File)> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    for _ in 0..8 {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!(
            "{TEMP_PREFIX}{}-{nanos}-{n}.tmp",
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free temp file name",
    ))
}

#[cfg(unix)]
fn set_mode(file: &File, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_file: &File, _mode: u32) -> io::Result<()> {
    Ok(())
}

/// Best-effort fsync of the directory so the rename itself is durable.
#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Ok(handle) = File::open(dir) {
        let _ = handle.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}

#[cfg(test)]
mod tests {
    use super::readers::SHELLS;
    use super::*;
    use crate::env::parse::{CrlfStyle, ItemKind};
    use crate::env::testgen::{self, Lcg};
    use std::fs;
    use std::path::PathBuf;
    use Quote::{Bare, Double, Single};

    fn parse(bytes: &[u8]) -> EnvFile {
        EnvFile::parse(bytes)
    }

    fn effective(file: &EnvFile, key: &str) -> Option<Vec<u8>> {
        file.entries()
            .filter(|(_, e)| e.key == key)
            .last()
            .map(|(_, e)| e.value.clone())
    }

    /// Assignments and commented keys other than `key`, in order.
    fn others(file: &EnvFile, key: &str) -> Vec<(String, Vec<u8>, bool)> {
        file.items
            .iter()
            .filter_map(|item| match &item.kind {
                ItemKind::Entry(e) if e.key != key => {
                    Some((e.key.clone(), e.value.clone(), e.export))
                }
                ItemKind::Commented(k) => Some((format!("#{k}"), Vec::new(), false)),
                _ => None,
            })
            .collect()
    }

    fn scratch(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "safe-ai-skill-env-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn normalize_value_rules() {
        use ValueError::*;
        assert_eq!(normalize_value(b"abc\n", false), Ok(b"abc".to_vec()));
        assert_eq!(normalize_value(b"abc\r\n", false), Ok(b"abc".to_vec()));
        assert_eq!(normalize_value(b"abc\n\n", false), Err(Newline));
        assert_eq!(normalize_value(b"a\nb", false), Err(Newline));
        assert_eq!(normalize_value(b"a\nb\n", true), Ok(b"a\nb".to_vec()));
        assert_eq!(normalize_value(b"a\r\nb\r\n", true), Ok(b"a\nb".to_vec()));
        assert_eq!(normalize_value(b"a\rb", true), Err(CarriageReturn));
        assert_eq!(normalize_value(b"a\rb", false), Err(CarriageReturn));
        assert_eq!(normalize_value(b"a\0b", false), Err(Nul));
        assert_eq!(normalize_value(b"a\0b\n", true), Err(Nul));
        let big = vec![b'a'; MAX_VALUE_BYTES + 1];
        assert_eq!(normalize_value(&big, false), Err(TooLarge));
        let max = vec![b'a'; MAX_VALUE_BYTES];
        assert_eq!(
            normalize_value(&max, false).map(|v| v.len()),
            Ok(MAX_VALUE_BYTES)
        );
        assert_eq!(normalize_value(b"", false), Ok(Vec::new()));
        assert_eq!(normalize_value(b"\n", false), Ok(Vec::new()));
        assert_eq!(
            normalize_value(b"  spaced  ", false),
            Ok(b"  spaced  ".to_vec())
        );
    }

    /// How `plan_set` writes `value` as a new key after `A=1`, or `None` when it refuses.
    fn spelled(existing: &[u8], value: &[u8]) -> Option<String> {
        let file = parse(existing);
        let plan = plan_set(&file, "K", value, false, false).ok()?;
        let text = String::from_utf8(plan.bytes).unwrap();
        let line = text.lines().find(|l| l.starts_with("K="))?;
        Some(line["K=".len()..].to_string())
    }

    #[test]
    fn quote_choice() {
        let new = |value: &[u8]| spelled(b"A=1\n", value);
        let s = |text: &str| Some(text.to_string());
        // Bare: `[A-Za-z0-9_./:@%+,=?~-]*`; `&` ends a `source`d command, so it is quoted.
        assert_eq!(new(b"abc-1.2/x:y@z%+,=?~_"), s("abc-1.2/x:y@z%+,=?~_"));
        assert_eq!(new(b""), s(""));
        assert_eq!(new(b"a&b"), s("'a&b'"));
        // Quoted: single quotes, which the shells and every loader read literally...
        assert_eq!(new(b"a b"), s("'a b'"));
        assert_eq!(new(b"#x"), s("'#x'"));
        assert_eq!(new(b"$x"), s("'$x'"));
        assert_eq!(new(b"`x`"), s("'`x`'"));
        assert_eq!(new(b"q\"uo\\te"), s("'q\"uo\\te'"));
        // ...except with a `'` or a `\\` pair: double quotes.
        assert_eq!(new(b"it's"), s("\"it's\""));
        assert_eq!(new(b"it's $5"), s("\"it's \\$5\""));
        assert_eq!(new(b"a\\\\b"), s("\"a\\\\\\\\b\""));
        // Tilde expansion and zsh's `=command`: a leading `~` or `=`, a `:~` or `:=`.
        assert_eq!(new(b"~/keys/id.json"), s("'~/keys/id.json'"));
        assert_eq!(new(b"/a:~/b"), s("'/a:~/b'"));
        assert_eq!(new(b"=ls"), s("'=ls'"));
        assert_eq!(new(b"/a:=ls"), s("'/a:=ls'"));
        assert_eq!(new(b"a~b=~c"), s("a~b=~c"));
        // A final backslash: python-dotenv reads `\'` and `\"` as escaped quotes and runs on.
        assert_eq!(new(b"abc\\"), None);
        assert_eq!(new(b"\\"), None);
        // An existing style every reader reads alike stays; one a reader misreads goes.
        let kept = |existing: &[u8], value: &[u8]| spelled(existing, value);
        assert_eq!(kept(b"K='a'\n", b"abc"), s("'abc'"));
        assert_eq!(kept(b"K=\"a\"\n", b"a b"), s("\"a b\""));
        assert_eq!(kept(b"K=\"a\"\n", b"it's"), s("\"it's\""));
        assert_eq!(kept(b"K=a\n", b"abc"), s("abc"));
        assert_eq!(kept(b"K=\"a\"\n", b"$x"), s("'$x'"));
        assert_eq!(kept(b"K=\"a\"\n", b"a\\b"), s("'a\\b'"));
        assert_eq!(kept(b"K='a'\n", b"a\\\\b"), s("\"a\\\\\\\\b\""));
        assert_eq!(kept(b"K=a\n", b"a b"), s("'a b'"));
        assert_eq!(kept(b"K=a\n", b"~/x"), s("'~/x'"));
    }

    #[test]
    fn encodings() {
        assert_eq!(
            encode(b"a\\b\"c$d`e", Double, Eol::Lf),
            b"\"a\\\\b\\\"c\\$d\\`e\"".to_vec()
        );
        assert_eq!(
            encode(b"l1\nl2", Double, Eol::CrLf),
            b"\"l1\r\nl2\"".to_vec()
        );
        assert_eq!(encode(b"$x\ny", Single, Eol::Lf), b"'$x\ny'".to_vec());
        assert_eq!(
            encode(b"q\"uo\\te", Single, Eol::Lf),
            b"'q\"uo\\te'".to_vec()
        );
        assert_eq!(encode(b"plain", Bare, Eol::Lf), b"plain".to_vec());
        assert_eq!(encode(b"", Double, Eol::Lf), b"\"\"".to_vec());
    }

    /// The readers `plan_set` names for `value` as a new key, with how.
    fn misread(value: &[u8]) -> Vec<(Reader, Vec<String>)> {
        plan_set(&parse(b"A=1\n"), "K", value, false, false)
            .unwrap()
            .misread
            .into_iter()
            .map(|m| (m.reader, m.how))
            .collect()
    }

    fn named(reader: Reader, how: &[&str]) -> (Reader, Vec<String>) {
        (reader, how.iter().map(|h| h.to_string()).collect())
    }

    #[test]
    fn loaders_named_for_a_spelling_they_misread() {
        let node = Reader::Node;
        let py = Reader::PythonDotenv;
        for value in [
            &b"has space"[..],
            b"q\"uo\\te",
            b"it's",
            b"devnet",
            b"l1\nl2",
        ] {
            assert_eq!(misread(value), [], "{value:?}");
        }
        assert_eq!(
            misread(b"x'y$z"),
            [named(node, &[NODE_KEEPS]), named(py, &[PY_KEEPS])]
        );
        assert_eq!(misread(b"a\"b'c"), [named(node, &[NODE_ENDS])]);
        assert_eq!(misread(b"a\\\\b"), [named(node, &[NODE_KEEPS])]);
        assert_eq!(misread(b"${HOME}/x"), [named(py, &[PY_SUBSTITUTES])]);
        assert_eq!(
            misread(b"${X}\\\\b"),
            [named(py, &[PY_SUBSTITUTES, PY_PAIRS])]
        );
        assert_eq!(
            misread(b"it's \\n"),
            [named(node, &[NODE_KEEPS, NODE_NEWLINE])]
        );
        let p = plan_set(&parse(b"A=1\n"), "K", b"x'y$z", false, false).unwrap();
        let warning = p.misread_warning("K").unwrap();
        assert!(warning.starts_with(&format!("K: written so that {SHELLS} read it exactly; ")));
        assert!(!warning.contains("x'y"), "{warning}");
        // A CRLF file: the shells read a carriage return, and the warning says so.
        let p = plan_set(&parse(b"A=1\r\n"), "K", b"x y", false, false).unwrap();
        assert_eq!(
            p.misread_warning("K").unwrap(),
            format!("K: {SHELLS} {SHELLS_CRLF}")
        );
        // A syntax error after the line: bash and zsh read it and stop there, dash exits there,
        // ksh runs none of the file. The spelling is the one it would be without the error.
        let p = plan_set(&parse(b"K=1\nfi\n"), "K", b"x y", false, false).unwrap();
        assert_eq!(p.bytes, b"K='x y'\nfi\n".to_vec());
        assert_eq!(
            p.misread_warning("K").unwrap(),
            format!("K: written so that bash and zsh read it exactly; dash {DASH_EXITS}; ksh {KSH_NOTHING}")
        );
        // After a `;` with no command before it only bash and dash stop: ksh reads the file.
        let p = plan_set(&parse(b"K=1\n;\n"), "K", b"v", false, false).unwrap();
        assert_eq!(
            p.misread_warning("K").unwrap(),
            format!("K: written so that bash, zsh and ksh read it exactly; dash {DASH_EXITS}")
        );
    }

    #[test]
    fn a_value_some_reader_reads_past_is_refused() {
        let refused = |existing: &[u8], value: &[u8]| match plan_set(
            &parse(existing),
            "K",
            value,
            false,
            false,
        ) {
            Err(SetRefusal::Readers(why)) => why,
            other => panic!("{value:?} over {existing:?}: {other:?}"),
        };
        let why = refused(b"A=1\n", b"C:\\dir\\");
        assert!(
            why.starts_with("python-dotenv would read past the end"),
            "{why}"
        );
        let why = refused(b"A=1\n", b"it's \"x\"\nNEXT=1 #");
        assert_eq!(
            why,
            "Node's --env-file parser would end it before its last line and read the rest of \
             its lines on their own"
        );
        let why = refused(b"A=1\n", b"\xff");
        assert!(
            why.contains("python-dotenv could no longer read the file"),
            "{why}"
        );
        // The file around it: an older line python-dotenv reads on from, a value of blanks Node
        // reads the next line into, a quote the shells never closed.
        let why = refused(b"W=\"C:\\\\dir\\\\\"\n", b"say \"hi\"");
        assert_eq!(why, "python-dotenv would read this line as part of line 1");
        assert!(spelled(b"W=\"C:\\\\dir\\\\\"\n", b"k1").is_some());
        let why = refused(b"BLANK=   \n", b"1");
        assert_eq!(
            why,
            "Node's --env-file parser would read this line as part of line 1"
        );
        let why = refused(b"A=1\nX=\"abc\n", b"plain");
        assert_eq!(
            why,
            format!(
                "{SHELLS} would read this line as part of line 2: a quote or substitution the \
                 file never closes"
            )
        );
        // A line before it that runs into it: a pipe, a list, a continuation. (zsh runs a
        // list the file ends in after `&&`; with this line after it, it runs into it too.)
        for existing in [&b"A=1 |\n"[..], b"A=1 &&\n", b"A=1 \\\n"] {
            let why = refused(existing, b"v");
            assert!(
                why.contains("would read this line as part of line 1")
                    && ["sh", "bash", "dash", "zsh", "ksh"]
                        .iter()
                        .all(|name| why.contains(name)),
                "{existing:?}: {why}"
            );
        }
        // A byte-order mark: every reader takes it into the first line's key.
        let why = refused(b"\xef\xbb\xbfK=1\n", b"v");
        assert!(
            why.starts_with("the file starts with a byte-order mark"),
            "{why}"
        );
        assert!(why.ends_with("to set a key on line 1"), "{why}");
    }

    #[test]
    fn prop_encode_then_parse_round_trips() {
        let mut rng = Lcg::new(1);
        for _ in 0..3000 {
            let value = testgen::value(&mut rng, true);
            for quote in [Bare, Single, Double] {
                if (quote == Bare && !is_bare_safe(&value))
                    || (quote == Single && value.contains(&b'\''))
                {
                    continue;
                }
                for eol in [Eol::Lf, Eol::CrLf] {
                    let line = [
                        b"K=".as_slice(),
                        &encode(&value, quote, eol),
                        eol.bytes(),
                        b"NEXT=1\n",
                    ]
                    .concat();
                    let f = EnvFile::parse(&line);
                    let got: Vec<(String, Vec<u8>)> = f
                        .entries()
                        .map(|(_, e)| (e.key.clone(), e.value.clone()))
                        .collect();
                    assert_eq!(
                        got,
                        [
                            ("K".to_string(), value.clone()),
                            ("NEXT".into(), b"1".to_vec())
                        ],
                        "{quote:?} {:?}",
                        String::from_utf8_lossy(&line)
                    );
                }
            }
        }
    }

    #[test]
    fn set_appends_updates_and_reports() {
        let p = plan_set(&parse(b"A=1"), "B", b"2", false, false).unwrap();
        assert_eq!(p.bytes, b"A=1\nB=2\n".to_vec());
        assert_eq!(p.changes, [Change::Added { line: 2 }]);
        assert!(p.duplicates.is_empty());

        let p = plan_set(&parse(b"A=1\nB='x' # c\n"), "B", b"y z", false, false).unwrap();
        assert_eq!(p.bytes, b"A=1\nB='y z' # c\n".to_vec());
        assert_eq!(
            p.changes,
            [Change::Updated {
                line: 2,
                old: b"x".to_vec()
            }]
        );

        let p = plan_set(&parse(b"A=\"v\"\n"), "A", b"v", false, false).unwrap();
        assert_eq!(p.changes, [Change::Unchanged { line: 1 }]);
        assert_eq!(p.bytes, b"A=\"v\"\n".to_vec());

        let f = parse(b"A=1\nB=2\nA=3\n");
        let p = plan_set(&f, "A", b"x", false, false).unwrap();
        assert_eq!(p.bytes, b"A=1\nB=2\nA=x\n".to_vec());
        assert_eq!(p.duplicates, [1, 3]);
        let p = plan_set(&f, "A", b"l1\nl2", true, false).unwrap();
        assert_eq!(p.bytes, b"A='l1\nl2'\nB=2\nA='l1\nl2'\n".to_vec());
        assert_eq!(
            p.changes,
            [
                Change::Updated {
                    line: 1,
                    old: b"1".to_vec()
                },
                Change::Updated {
                    line: 4,
                    old: b"3".to_vec()
                }
            ]
        );

        let p = plan_set(&parse(b""), "A", b"1", false, true).unwrap();
        assert_eq!(p.bytes, b"export A=1\n".to_vec());
        let p = plan_set(&parse(b"\xef\xbb\xbfA=1\n"), "B", b"2", false, false).unwrap();
        assert_eq!(p.bytes, b"\xef\xbb\xbfA=1\nB=2\n".to_vec());
        // Every reader takes a byte-order mark as part of the first line's key; the shells run
        // that line as a command.
        assert!(plan_set(&parse(b"\xef\xbb\xbf"), "A", b"1", false, false).is_err());
        let p = plan_set(&parse(b"A=1\r\n"), "B", b"2", false, false).unwrap();
        assert_eq!(p.bytes, b"A=1\r\nB=2\r\n".to_vec());
    }

    #[test]
    fn set_requotes_a_spelling_a_reader_misreads() {
        let p = plan_set(
            &parse(b"K=\"it is \\$5\" # c\n"),
            "K",
            b"it is $5",
            false,
            false,
        )
        .unwrap();
        assert_eq!(p.bytes, b"K='it is $5' # c\n".to_vec());
        assert_eq!(
            p.changes,
            [Change::Updated {
                line: 1,
                old: b"it is $5".to_vec()
            }]
        );
        let p = plan_set(
            &parse(b"K=\"same value\" # c\n"),
            "K",
            b"same value",
            false,
            false,
        );
        assert_eq!(p.unwrap().changes, [Change::Unchanged { line: 1 }]);
        let url = b"https://h/v1?key=abc&cluster=devnet";
        let p = plan_set(&parse(b"A=1\n"), "U", url, false, false).unwrap();
        assert_eq!(
            p.bytes,
            b"A=1\nU='https://h/v1?key=abc&cluster=devnet'\n".to_vec()
        );
    }

    #[test]
    fn export_for_new_keys_follows_the_file() {
        assert!(export_for_new(&parse(b""), true));
        assert!(!export_for_new(&parse(b""), false));
        assert!(export_for_new(&parse(b"A=1\nexport B=2\n"), false));
        assert!(!export_for_new(&parse(b"export A=1\nB=2\n"), false));
    }

    #[test]
    fn set_refuses_an_edit_that_changes_how_other_lines_parse() {
        let f = parse(b"A=\"unterminated\n");
        assert!(plan_set(&f, "K", b"$a\" #x", false, false).is_err());
        let p = plan_set(&parse(b"A=1\n"), "K", b"$a\" #x", false, false).unwrap();
        assert_eq!(p.bytes, b"A=1\nK='$a\" #x'\n".to_vec());
    }

    #[test]
    fn unset_cases() {
        let p = plan_unset(&parse(b"A=1\nB=2\nA=3\n"), "A").unwrap();
        assert_eq!(p.bytes, b"B=2\n".to_vec());
        assert_eq!(p.removed, [1, 3]);
        let shape = |body: &[u8], key: &str| plan_unset(&parse(body), key).unwrap().bytes;
        assert_eq!(shape(b"A=1\nB=2", "B"), b"A=1".to_vec());
        assert_eq!(shape(b"A=1\nB=2", "A"), b"B=2".to_vec());
        assert_eq!(shape(b"A=1\nA=2", "A"), b"".to_vec());
        assert_eq!(shape(b"A=1\r\nB=2", "B"), b"A=1".to_vec());
        // Line 1 of a file with a byte-order mark: the mark would go onto B's key.
        assert_eq!(
            plan_unset(&parse(b"\xef\xbb\xbfA=1\nB=2\n"), "A").unwrap_err(),
            SetRefusal::Readers(BOM_UNSET.to_string())
        );
        assert_eq!(
            shape(b"\xef\xbb\xbfA=1\nB=2\n", "B"),
            b"\xef\xbb\xbfA=1\n".to_vec()
        );
        assert_eq!(
            shape(b"\xef\xbb\xbf# c\nA=1\n", "A"),
            b"\xef\xbb\xbf# c\n".to_vec()
        );
        assert_eq!(
            shape(b"A=1\nP=\"x\ny\" # c\nZ=2\n", "P"),
            b"A=1\nZ=2\n".to_vec()
        );
        let p = plan_unset(&parse(b"#A=1\nB=2\n"), "A").unwrap();
        assert!(p.removed.is_empty());
        assert_eq!(p.bytes, b"#A=1\nB=2\n".to_vec());
    }

    #[test]
    fn a_line_already_in_the_file_is_named_not_refused() {
        // The warning `env set` gives for K=v over `existing`.
        let warned = |existing: &[u8]| -> String {
            let p = plan_set(&parse(existing), "K", b"v", false, false)
                .unwrap_or_else(|e| panic!("{existing:?}: {e:?}"));
            assert!(
                p.bytes.windows(4).any(|w| w == b"K=v\n"),
                "{existing:?}: not written"
            );
            p.misread_warning("K")
                .unwrap_or_else(|| panic!("{existing:?}: no warning"))
        };
        // A later statement sets the key again, on a line filed under another key, or changes it.
        assert_eq!(
            warned(b"K=old\nA=1 K=evil\n"),
            format!("K: {SHELLS} would set it again at line 2")
        );
        // A stop after the line: a shell that reads on past it (bash past an error in an array's
        // words) may set the key again after it.
        // bash goes on after an error in an array's words, at the next line. zsh stops there, as
        // far as this check can tell: a line after it that sets the key is named for it too.
        assert_eq!(
            warned(b"K=old\nA=(a|b)\nA=1 K=evil\n"),
            format!(
                "K: dash {DASH_EXITS}; bash would set it again at line 3; zsh may set it again at \
                 line 3, if it reads on past the error at line 2; ksh {KSH_NOTHING}"
            )
        );
        assert_eq!(
            warned(b"K=old\nA=(a\nb|c\nA=1 K=evil\n)\n"),
            format!(
                "K: dash {DASH_EXITS}; bash would set it again at line 4; zsh may set it again at \
                 line 4, if it reads on past the error at line 2; ksh {KSH_NOTHING}"
            )
        );
        // After the line, a line already in the file a shell stops at once the old line no longer
        // takes it in: named, not refused.
        assert_eq!(
            warned(b"K=`\nfi\n"),
            format!(
                "K: written so that bash and zsh read it exactly; dash {DASH_EXITS}; ksh \
                 {KSH_NOTHING}"
            )
        );
        // Where a shell may not stop (one version stops, another reads on; ksh as it runs the line,
        // or as it parses the file), the warning says "may".
        assert_eq!(
            warned(b"A_1=1\n!\nK=old\n"),
            "K: written so that zsh and ksh read it exactly; dash would stop reading the file at \
             line 2, before this line: a syntax error; bash may stop reading the file at line 2, \
             before this line: a ! with no command, which bash 3.2 stops at"
        );
        assert_eq!(
            warned(b"A_1=1\nmy-f() { :; }\nK=old\n"),
            "K: written so that bash and zsh read it exactly; dash would stop reading the file at \
             line 2, before this line: a syntax error; ksh may stop reading the file at line 2, \
             before this line: a function name it does not take"
        );
        // After the line, an error ksh meets only as it runs that line comes after it reads
        // this one; what it may take for a syntax error as it parses the file, "may".
        assert_eq!(
            warned(b"K=old\nmy-f() { :; }\n"),
            format!("K: written so that bash, zsh and ksh read it exactly; dash {DASH_EXITS}")
        );
        // Rule A: a line the old value took in that a reader runs on its own now is refused, as
        // is one read before that it no longer reads (ksh: reads none of the file now).
        match plan_set(&parse(b"K=\\\nB=1\n"), "K", b"v", false, false) {
            Err(SetRefusal::Readers(why)) => assert!(
                why.contains(
                    "would read B on line 2 on its own, a line the old value took in: fix line 2 \
                     first"
                ),
                "{why}"
            ),
            other => panic!("{other:?}"),
        }
        match plan_set(&parse(b"K=\\\nfi\nA=1\n"), "K", b"v", false, false) {
            Err(SetRefusal::Readers(why)) => {
                assert!(
                    why.contains(
                        "would stop reading the file at line 2, a line the old value took in, \
                         (a syntax error) and no longer read line 3: fix line 2 first"
                    ),
                    "{why}"
                );
                assert!(
                    why.contains(
                        "ksh would read none of this file, for a syntax error at line 2, a line \
                         the old value took in, (a syntax error), and no longer read line 3"
                    ),
                    "{why}"
                );
            }
            other => panic!("{other:?}"),
        }
        // bash 5 takes a `|&` that ends its line for a pipe into the next command: refused when
        // that is the written line (bash 3.2 stops there); named when a line comes between.
        match plan_set(&parse(b"A=1 |&\n# c\n\nK=old\n"), "K", b"v", false, false) {
            Err(SetRefusal::Readers(why)) => assert!(
                why.contains(&format!(
                    "bash would read this line as part of line 1: {}",
                    readers::BASH_PIPE_AMP_END
                )),
                "{why}"
            ),
            other => panic!("{other:?}"),
        }
        assert!(warned(b"A=1 |&\nB=2\nK=old\n").contains(&format!(
            "bash may stop reading the file at line 1, before this line: {}",
            readers::BASH_PIPE_AMP_END
        )));
        assert_eq!(
            warned(b"K=old\n&x\n"),
            format!(
                "K: written so that bash and zsh read it exactly; dash {DASH_EXITS}; ksh may read \
                 none of this file: it parses a sourced file whole, and may take line 2 for a \
                 syntax error (an operator with no command before it, which ksh may read past)"
            )
        );
        // An array before: bash exports none, zsh stops at a declaration's plain value for one,
        // dash stops at the `(`; ksh exports the first element.
        assert_eq!(
            warned(b"K=(1 2)\nexport K=old\n"),
            format!(
                "K: written so that ksh read it exactly; dash would stop reading the file at line \
                 1, before this line: a syntax error; bash {ATTRIBUTES}; zsh may not set it at \
                 this line: it declares a plain value for a variable made an array before it, \
                 which zsh stops at"
            )
        );
        assert_eq!(
            warned(b"K=old\nunset K\n"),
            format!("K: {SHELLS} may change it again at line 2: it runs unset")
        );
        // zsh and ksh run the last part of a pipeline in the shell, and read on past a `;`
        // alone, where bash and dash stop.
        assert_eq!(
            warned(b"K=old\nX=1 | K=evil\n"),
            "K: written so that sh, bash and dash read it exactly; zsh and ksh would set it again \
             at line 2"
        );
        assert_eq!(
            warned(b"K=old\n;\nA=1 K=evil\n"),
            format!(
                "K: dash {DASH_EXITS}; bash may set it again at line 3, if it reads on past the \
                 error at line 2; zsh and ksh would set it again at line 3"
            )
        );
        // Before the line: a statement that may end the file, or a syntax error.
        assert_eq!(
            warned(b"exit\n"),
            format!(
                "K: {SHELLS} may stop reading the file at line 1, before this line: it runs \
                 exit, return or exec"
            )
        );
        assert_eq!(
            warned(b"export MY-KEY=1\n"),
            "K: written so that bash read it exactly; dash, zsh and ksh may stop reading the \
             file at line 1, before this line: it exports or declares a name that is no \
             variable name"
        );
        assert_eq!(
            warned(b"A=~nouser\n"),
            "K: written so that sh, bash, dash and ksh read it exactly; zsh may stop reading the \
             file at line 1, before this line: it starts a word with ~name or =command, which \
             ends the file when zsh cannot resolve it"
        );
        assert_eq!(
            warned(b"X=1 &\n"),
            "K: written so that sh, bash, dash and ksh read it exactly; zsh would stop reading \
             the file at line 1, before this line: a syntax error"
        );
        assert_eq!(
            warned(b"A=1\n)\n"),
            format!(
                "K: sh, bash, dash and zsh would stop reading the file at line 2, before this \
                 line: a syntax error; ksh {KSH_NOTHING}"
            )
        );
        assert_eq!(
            warned(b"A=1\n;\n"),
            "K: written so that zsh and ksh read it exactly; sh, bash and dash would stop \
             reading the file at line 2, before this line: a semicolon with no command before it"
        );
        // The line itself runs only on a condition, or assigns a read-only variable.
        assert_eq!(
            warned(b"if true; then\nK=old\nfi\n"),
            format!(
                "K: {SHELLS} may not set it at this line: it runs only on a condition (in an \
                 if, case, loop or && or || list)"
            )
        );
        assert_eq!(
            warned(b"readonly K\n"),
            format!(
                "K: {SHELLS} may not set it at this line: it assigns a variable made read-only \
                 before it"
            )
        );
        // A file loaded after the line may set it again; one loaded before it is taken to exist.
        assert_eq!(
            warned(b"K=old\nsource_up\n"),
            format!(
                "K: {SHELLS} may set it again at line 2: it runs a direnv function that loads \
                 variables"
            )
        );
        let p = plan_set(&parse(b". ./common\nA=1\n"), "K", b"v", false, false).unwrap();
        assert_eq!(p.misread_warning("K"), None);
        // `KEY = value`, which the shells run as a command, is rewritten without the blank.
        let p = plan_set(&parse(b"K = old\nA=1\n"), "K", b"v", false, false).unwrap();
        assert_eq!(p.bytes, b"K=v\nA=1\n".to_vec());
        assert_eq!(
            p.misread_warning("K").unwrap(),
            "K: line 1 rewritten as K=…: a blank before = made it a command"
        );
        // A line before it that runs into it, or a write that changes another line: refused.
        for existing in [&b"A=1 |\n"[..], b"A=1\nX=\"abc\n", b"if true; then\n"] {
            assert!(
                matches!(
                    plan_set(&parse(existing), "K", b"v", false, false),
                    Err(SetRefusal::Readers(_))
                ),
                "{existing:?}"
            );
        }
    }

    #[test]
    fn unset_refuses_a_removal_that_changes_another_line() {
        let refused = |existing: &[u8]| match plan_unset(&parse(existing), "K") {
            Err(SetRefusal::Readers(why)) => why,
            other => panic!("{existing:?}: {other:?}"),
        };
        assert_eq!(
            refused(b"W=\"C:\\\\dir\\\\\"\nK=\"x\"\n"),
            "python-dotenv would read line 1 differently"
        );
        assert_eq!(
            refused(b"BLANK=   \nK=1\n"),
            "Node's --env-file parser would read BLANK on line 1 differently"
        );
        let p = plan_unset(&parse(b"A=1\r\nK=2"), "K").unwrap();
        assert_eq!(p.bytes, b"A=1".to_vec());
    }

    #[test]
    fn prop_set_round_trips_on_generated_files() {
        let mut rng = Lcg::new(3);
        let (mut applied, mut refused) = (0, 0);
        for case in 0..2000 {
            let gen = testgen::file(&mut rng, false);
            let file = EnvFile::parse(&gen.bytes);
            let key = *rng.pick(testgen::KEYS);
            let value = testgen::value(&mut rng, true);
            let all = rng.one_in(2);
            // A clean file never fails to re-parse; a reader may still refuse the value or the
            // line (a final backslash, `KEY = value` that the shells run, a dotted key).
            let plan = match plan_set(&file, key, &value, all, rng.one_in(2)) {
                Ok(plan) => plan,
                Err(SetRefusal::Readers(_)) => {
                    refused += 1;
                    continue;
                }
                Err(SetRefusal::Reparse) => panic!("case {case}: clean file failed to re-parse"),
            };
            applied += 1;
            let after = EnvFile::parse(&plan.bytes);
            assert_eq!(effective(&after, key), Some(value.clone()), "case {case}");
            assert_eq!(others(&after, key), others(&file, key), "case {case}");
            assert_eq!(after.bom, file.bom);
            if file.crlf() != CrlfStyle::Mixed {
                assert_eq!(after.crlf(), file.crlf(), "case {case}");
            }
            if all {
                let count = |f: &EnvFile| f.entries().filter(|(_, e)| e.key == key).count();
                assert_eq!(count(&after), count(&file).max(1), "case {case}");
                assert!(after
                    .entries()
                    .filter(|(_, e)| e.key == key)
                    .all(|(_, e)| e.value == value));
            }
            let again = plan_set(&after, key, &value, all, false).unwrap();
            assert_eq!(
                again.bytes, plan.bytes,
                "case {case}: set is not idempotent"
            );
            assert!(again
                .changes
                .iter()
                .all(|c| matches!(c, Change::Unchanged { .. })));
        }
        // The generator's lines are clean for the parser, not for the readers: an open quote the
        // shells read the next line into, a final backslash, a byte-order mark on line 1. Many
        // are refused; a drop below this is a regression to look at.
        println!("generated files: {applied} set, {refused} refused by a reader");
        assert!(
            applied * 100 >= (applied + refused) * 40,
            "applied {applied}, refused {refused}"
        );
    }

    #[test]
    fn prop_unset_removes_only_the_key() {
        let mut rng = Lcg::new(4);
        let (mut applied, mut refused) = (0, 0);
        let mut why_seen: std::collections::BTreeMap<String, usize> = Default::default();
        for case in 0..2000 {
            let gen = testgen::file(&mut rng, false);
            let file = EnvFile::parse(&gen.bytes);
            let key = *rng.pick(testgen::KEYS);
            // A clean file always re-parses; a reader may refuse a removal that changes how it
            // reads another line (an `if` left empty, a run-on that stopped at the line).
            let plan = match plan_unset(&file, key) {
                Ok(plan) => plan,
                Err(SetRefusal::Readers(why)) => {
                    refused += 1;
                    *why_seen.entry(why).or_default() += 1;
                    continue;
                }
                Err(SetRefusal::Reparse) => panic!("case {case}: clean file failed to re-parse"),
            };
            applied += 1;
            let after = EnvFile::parse(&plan.bytes);
            assert_eq!(effective(&after, key), None, "case {case}");
            assert_eq!(others(&after, key), others(&file, key), "case {case}");
            assert_eq!(after.bom, file.bom);
            assert_eq!(
                plan.removed,
                file.entries()
                    .filter(|(_, e)| e.key == key)
                    .map(|(line, _)| line)
                    .collect::<Vec<_>>()
            );
        }
        let mut seen: Vec<_> = why_seen.into_iter().collect();
        seen.sort_by_key(|&(_, n)| std::cmp::Reverse(n));
        for (why, n) in seen.iter().take(12) {
            println!("{n:4} {why}");
        }
        println!("generated files: {applied} unset, {refused} refused by a reader");
        assert!(
            applied * 10 >= (applied + refused) * 8,
            "applied {applied}, refused {refused}"
        );
    }

    #[test]
    fn prop_dirty_files_are_set_correctly_or_refused() {
        let mut rng = Lcg::new(5);
        let (mut applied, mut refused) = (0, 0);
        for case in 0..2000 {
            let gen = testgen::file(&mut rng, true);
            let file = EnvFile::parse(&gen.bytes);
            let key = *rng.pick(testgen::KEYS);
            let value = testgen::value(&mut rng, true);
            match plan_set(&file, key, &value, rng.one_in(2), false) {
                Ok(plan) => {
                    applied += 1;
                    let after = EnvFile::parse(&plan.bytes);
                    assert_eq!(effective(&after, key), Some(value), "case {case}");
                    assert_eq!(others(&after, key), others(&file, key), "case {case}");
                }
                Err(_) => refused += 1,
            }
            if let Ok(plan) = plan_unset(&file, key) {
                let after = EnvFile::parse(&plan.bytes);
                assert_eq!(effective(&after, key), None, "case {case}");
                assert_eq!(others(&after, key), others(&file, key), "case {case}");
            }
        }
        println!("dirty files: {applied} set, {refused} refused");
        assert!(
            applied * 100 >= (applied + refused) * 35,
            "applied {applied}, refused {refused}"
        );
    }

    #[test]
    fn atomic_replace_writes_bytes_and_mode() {
        let dir = scratch("aw");
        let target = dir.join(".env.local");
        fs::write(&target, b"old").unwrap();
        atomic_replace(&target, b"new", 0o640).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o640);
        }
        atomic_replace(&dir.join("fresh.env"), b"x", 0o600).unwrap();
        assert_eq!(names(&dir), [".env.local", "fresh.env"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn what_a_killed_process_left_is_swept() {
        let dir = scratch("sweep");
        let old = dir.join(".env.safe-ai-skill-1-2-3.tmp");
        let new = dir.join(".env.safe-ai-skill-4-5-6.tmp");
        let mine = dir.join(".env.local");
        for file in [&old, &new, &mine] {
            fs::write(file, "A=1\n").unwrap();
        }
        let long_ago = SystemTime::now() - std::time::Duration::from_secs(3600);
        for file in [&old, &mine] {
            File::options()
                .write(true)
                .open(file)
                .unwrap()
                .set_modified(long_ago)
                .unwrap();
        }
        sweep_temp(&dir);
        assert!(!old.exists() && new.exists() && mine.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_replace_cleans_up_on_failure() {
        let dir = scratch("af");
        let target = dir.join(".env.local");
        for stage in [Stage::Created, Stage::Written, Stage::Synced] {
            fs::write(&target, b"old").unwrap();
            let err = replace_with(&target, b"new", 0o600, &mut |s| {
                if s == stage {
                    Err(io::Error::other("injected"))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
            assert_eq!(err.to_string(), "injected");
            assert_eq!(fs::read(&target).unwrap(), b"old", "{stage:?}");
            assert_eq!(names(&dir), [".env.local"], "{stage:?}");
        }
        // A real failure after the temp file exists: renaming it over a directory.
        fs::create_dir(dir.join("sub.env")).unwrap();
        assert!(atomic_replace(&dir.join("sub.env"), b"x", 0o600).is_err());
        assert_eq!(names(&dir), [".env.local", "sub.env"]);
        let _ = fs::remove_dir_all(&dir);
    }
}
