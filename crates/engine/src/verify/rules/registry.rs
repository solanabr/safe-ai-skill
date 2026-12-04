//! Where a write to a package manager's configuration points (combination `registry_hijack`).
//!
//! A write whose whole text is in sight is judged by that text alone: a shell command that prints
//! literal text, or a here-document, and names only registries everyone uses. Any other write
//! counts as a hijack when its text, or a variable it uses, names a foreign registry, or when
//! another line of the file does.

use std::collections::HashMap;

use super::context::{self, find_any, Cmd, Document, Lang};

/// Registries whose use needs no warning.
const DEFAULT_HOSTS: &[&str] = &[
    "registry.npmjs.org",
    "registry.npmjs.com",
    "registry.yarnpkg.com",
    "pypi.org",
    "pypi.python.org",
    "files.pythonhosted.org",
    "crates.io",
    "rubygems.org",
];
/// Cargo's name for crates.io, the one registry that lives on a host of many owners.
const CRATES_INDEX: &str = "github.com/rust-lang/crates.io-index";
/// Scopes only documentation uses: a registry for one of them redirects no real package.
const PLACEHOLDER_SCOPES: &[&str] = &[
    "acme",
    "example",
    "myorg",
    "my-org",
    "mycompany",
    "my-company",
    "yourorg",
    "your-org",
    "yourcompany",
    "your-company",
];
/// Words that make a URL on the same line (or a variable's value) a registry.
const REGISTRY_WORDS: &[&str] = &[
    "registry",
    "index-url",
    "index_url",
    "indexurl",
    "insteadof",
];
/// Commands whose output is the text of their arguments.
const ECHOES: &[&str] = &["echo", "printf", "print"];
/// Commands that pass a here-document on as it is.
const PASS_ON: &[&str] = &["cat", "tee"];
/// Writes judged per file; past it, and past the next limits, the rest of the file decides.
const MAX_JUDGED: u32 = 64;
/// Bytes of one command read, around the write.
const MAX_TEXT: usize = 64 * 1024;
/// Variables followed from one write, and how far.
const MAX_NAMES: usize = 64;
const MAX_DEPTH: u8 = 4;
/// Lines of a file whose variables are followed for a write whose text is not visible.
const MAX_FOLLOWED: u32 = 1024;
/// Lines of a here-document read.
const MAX_HEREDOC: usize = 512;
/// Assignments kept per variable and per file, and the longest line read for them.
const MAX_VALUES: usize = 16;
const MAX_ASSIGNMENTS: usize = 20_000;
const MAX_LINE: usize = 8 * 1024;

/// A write to package-manager configuration found in a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Write {
    /// Byte offset of the command phrase, or of the configuration file's name.
    pub(super) at: usize,
    /// A file is written (else a command such as `npm config set` sets the value).
    pub(super) file: bool,
}

/// What a registry write sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Sets {
    /// A registry on a foreign host.
    Foreign,
    /// No foreign registry.
    Harmless,
    /// Not visible here.
    Unseen,
}

/// Assignments of the current file, built on first use.
#[derive(Default)]
pub(super) struct Values {
    /// Name → what it is set to, as written.
    map: Option<HashMap<String, Vec<String>>>,
    judged: u32,
}

impl Values {
    fn of(&mut self, doc: &Document<'_>, name: &str) -> Vec<String> {
        self.map
            .get_or_insert_with(|| assignments(doc))
            .get(name)
            .cloned()
            .unwrap_or_default()
    }
}

/// True when `host` (the host of the URL whose `://` is at byte `p` of the lowercased `line`)
/// is a registry no package manager uses by itself. Reserved names ([`is_reserved`]) are no host,
/// and a scope only documentation uses has no packages. A host that starts with a variable is
/// judged by the domain behind it.
pub(super) fn is_foreign(line: &str, p: usize, host: &str) -> bool {
    let within = |name: &str, domain: &str| {
        name.strip_suffix(domain)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    };
    if let Some(domain) = after_variable(host) {
        return is_foreign(line, p, domain);
    }
    // `npmjs.org` belongs to the same owner as `registry.npmjs.org`.
    let default = DEFAULT_HOSTS
        .iter()
        .any(|d| within(host, d) || host.contains('.') && within(d, host));
    !host.is_empty()
        && !default
        && !host.starts_with(['$', '{', '<'])
        && !context::is_local_host(host)
        && !is_reserved(host)
        && !is_crates_index(line, p)
        && !is_placeholder_scope(line, p)
}

/// The domain of `$NAME.corp.internal`, `${NAME}.corp.internal` and `{name}.corp.internal`.
fn after_variable(host: &str) -> Option<&str> {
    let rest = host.strip_prefix('$').unwrap_or(host);
    let rest = match rest.strip_prefix('{') {
        Some(braced) => braced.split_once('}')?.1,
        None if rest.len() < host.len() => {
            rest.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_')
        }
        None => return None,
    };
    rest.strip_prefix('.').filter(|domain| domain.contains('.'))
}

/// Names that never resolve or only document (RFC 2606, RFC 6761).
fn is_reserved(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    let ends = |name: &str| {
        host.strip_suffix(name)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    };
    ["invalid", "test", "example", "localhost"]
        .iter()
        .chain(["example.com", "example.net", "example.org"].iter())
        .any(|name| ends(name))
}

fn is_crates_index(line: &str, p: usize) -> bool {
    line.get(p + 3..)
        .and_then(|url| url.strip_prefix(CRATES_INDEX))
        .is_some_and(|rest| {
            let rest = rest.strip_prefix(".git").unwrap_or(rest);
            !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        })
}

/// `@acme:registry=https://…`, with the URL's `://` at byte `p`.
fn is_placeholder_scope(line: &str, p: usize) -> bool {
    let setting = line
        .get(..p)
        .unwrap_or("")
        .trim_end_matches(|c: char| c.is_ascii_alphabetic())
        .trim_end_matches([' ', '\t', '=', '"', '\'']);
    setting
        .strip_suffix(":registry")
        .and_then(|scope| scope.rsplit_once('@'))
        .is_some_and(|(_, name)| PLACEHOLDER_SCOPES.contains(&name))
}

/// A lowercased line about registries.
pub(super) fn names_registry(line: &str) -> bool {
    find_any(line, REGISTRY_WORDS).is_some()
}

/// The first code line about registries that names a foreign one, itself or (with `follow`) through
/// its variables.
pub(super) fn foreign_line(doc: &Document<'_>, follow: bool, values: &mut Values) -> Option<usize> {
    let shell = matches!(doc.class, super::context::FileClass::Code(Lang::Shell));
    let mut followed = 0;
    for i in 0..doc.len() {
        // `CORP_REGISTRY="https://…"` is one word, so a URL line is checked by substring too.
        if !follow && doc.bits(i) & (context::T_REG | context::T_URL) == 0 {
            continue;
        }
        let line = doc.lower_line(i);
        if !names_registry(line) || line.contains("insteadof") && same_host_rewrite(line) {
            continue;
        }
        let mut from = 0;
        while let Some((p, host)) = context::next_url_host(line, from) {
            from = p + 3;
            if is_foreign(line, p, host) {
                return Some(i);
            }
        }
        if !follow || line.len() > MAX_LINE || followed >= MAX_FOLLOWED {
            continue;
        }
        followed += 1;
        let mut search = Search {
            doc,
            values,
            shell,
            names: Vec::new(),
        };
        let quotes = if shell { Quotes::Shell } else { Quotes::Any };
        if search.foreign(doc.line(i), true, quotes, 0) {
            return Some(i);
        }
    }
    None
}

/// What `write`, found in `cmd`, sets.
pub(super) fn judge(cmd: &Cmd<'_>, write: Write, doc: &Document<'_>, values: &mut Values) -> Sets {
    values.judged = values.judged.saturating_add(1);
    if values.judged > MAX_JUDGED {
        return Sets::Unseen;
    }
    let shell = cmd.lang() == Lang::Shell;
    let (from, to) = if shell {
        command_line(cmd.orig(), write.at)
    } else {
        let orig = cmd.orig();
        let from = context::floor_char_boundary(orig, write.at.saturating_sub(MAX_TEXT / 4));
        (
            from,
            context::floor_char_boundary(orig, write.at + MAX_TEXT / 4),
        )
    };
    if to - from > MAX_TEXT {
        return Sets::Unseen;
    }
    let text = &cmd.orig()[from..to];
    let at = write.at - from;
    let lower = text.to_ascii_lowercase();
    if !write.file && lower.contains("insteadof") {
        return rewrite(&lower);
    }
    let mut search = Search {
        doc,
        values,
        shell,
        names: Vec::new(),
    };
    if !shell {
        // Other languages build the text in too many ways to call it seen.
        let text = if write.file { text } else { &text[at..] };
        return match search.foreign(text, !write.file, Quotes::Any, 0) {
            true => Sets::Foreign,
            false => Sets::Unseen,
        };
    }
    let (start, end) = pipeline(text, at);
    if !write.file {
        // `npm config set registry https://…`: the URL is the value.
        let value = &text[at..end];
        return if search.foreign(value, true, Quotes::Shell, 0) {
            Sets::Foreign
        } else if value.contains("://") && is_literal(value) && only_known(value) {
            Sets::Harmless
        } else {
            Sets::Unseen
        };
    }
    // The name of the written file is no part of its text.
    let (a, b) = target(text, at).map_or((at, at), |(a, b)| (a.max(start), b.min(end)));
    let parts = [&text[start..a], &text[b..end]];
    let heredoc = heredoc(text, cmd.line_at(to.saturating_sub(1)), doc);
    let (body, expands) = match &heredoc {
        Heredoc::Body { lines, expands } => {
            let body: Vec<&str> = lines.clone().map(|i| doc.line(i)).collect();
            (body.join("\n"), *expands)
        }
        _ => (String::new(), false),
    };
    if parts
        .iter()
        .any(|p| search.foreign(p, false, Quotes::Shell, 0))
        || search.foreign(&body, false, Quotes::Body { expands }, 0)
    {
        return Sets::Foreign;
    }
    let line = [parts[0], " ", parts[1]].concat();
    let seen = match heredoc {
        Heredoc::None => prints(&line, ECHOES).is_some_and(|args| is_literal(&line[args..])),
        // `python3 <<EOF` writes what the program prints.
        Heredoc::Body { expands, .. } => {
            prints(&line, PASS_ON).is_some() && !(expands && body.contains(['$', '`']))
        }
        Heredoc::Open => false,
    };
    if seen && only_known(&line) && only_known(&body) {
        Sets::Harmless
    } else {
        Sets::Unseen
    }
}

/// The pipeline around byte `at`, between unquoted `;`, `&`, `||`, brackets and line ends.
fn pipeline(text: &str, at: usize) -> (usize, usize) {
    let b = text.as_bytes();
    let (mut quote, mut start, mut i) = (0u8, 0, 0);
    while i < b.len() {
        let c = b[i];
        if c == b'\\' && quote != b'\'' {
            i += 2;
            continue;
        }
        if quote != 0 {
            if c == quote {
                quote = 0;
            }
        } else if matches!(c, b'\'' | b'"') {
            quote = c;
        } else {
            let next = b.get(i + 1).copied();
            let redirects = i > 0 && matches!(b[i - 1], b'>' | b'<') || next == Some(b'>');
            let ends = matches!(c, b';' | b'\n' | b'(' | b')')
                || c == b'&' && !redirects
                || c == b'|' && next == Some(b'|');
            if ends && i >= at {
                return (start, i);
            }
            if ends {
                start = i + if c == b'|' { 2 } else { 1 };
            }
            if c == b'|' && next == Some(b'|') {
                i += 1;
            }
        }
        i += 1;
    }
    (start.min(at), b.len())
}

/// The arguments of a command are printed as they are written: no variable, command, pattern,
/// conversion (`%s`) or character code.
fn is_literal(args: &str) -> bool {
    let mut quote = None;
    let mut chars = args.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (_, '%') | (None | Some('"'), '$' | '`') => return false,
            (None, '{' | '*' | '?' | '[' | '~') => return false,
            // A backslash before the closing `'` escapes nothing.
            (Some('\''), '\\') if !matches!(chars.next(), Some('n' | 't' | '\\' | '"')) => {
                return false;
            }
            (None | Some('"'), '\\')
                if !matches!(chars.next(), Some('n' | 't' | '\\' | '"' | '\'' | '\n')) =>
            {
                return false;
            }
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), _) if q == c => quote = None,
            _ => {}
        }
    }
    quote.is_none()
}

/// Every URL of `text` is at a registry everyone uses, or at a name that is no host.
fn only_known(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let mut from = 0;
    while let Some((p, host)) = context::next_url_host(&lower, from) {
        from = p + 3;
        if host.is_empty() || is_foreign(&lower, p, host) {
            return false;
        }
    }
    true
}

/// `git config url."<new>".insteadOf "<old>"`: harmless while the host stays the same.
fn rewrite(lower: &str) -> Sets {
    if same_host_rewrite(lower) {
        return Sets::Harmless;
    }
    let mut from = 0;
    while let Some((p, host)) = context::next_url_host(lower, from) {
        from = p + 3;
        if is_foreign(lower, p, host) {
            return Sets::Foreign;
        }
    }
    Sets::Unseen
}

/// A git `insteadOf` that only changes the credentials or the protocol: every URL on the line,
/// `git@host:` included, names the same host.
pub(super) fn same_host_rewrite(line: &str) -> bool {
    let mut hosts: Vec<&str> = Vec::new();
    let mut from = 0;
    while let Some((p, host)) = context::next_url_host(line, from) {
        from = p + 3;
        hosts.push(host);
    }
    for (p, _) in line.match_indices("git@") {
        // `ssh://git@host/` is a URL, seen above.
        if line[..p].ends_with("//") {
            continue;
        }
        let rest = &line[p + 4..];
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-')))
            .unwrap_or(rest.len());
        if rest[end..].starts_with(':') {
            hosts.push(&rest[..end]);
        }
    }
    hosts.len() >= 2 && hosts.iter().all(|h| *h == hosts[0])
}

/// The physical command line around byte `at` of a shell command: a statement joins the lines
/// of a whole `{ … }` body, and only the line of the write (with its `\` and open-quote
/// continuations) is its text.
fn command_line(text: &str, at: usize) -> (usize, usize) {
    let mut from = text[..at].rfind('\n').map_or(0, |q| q + 1);
    while from > 0 {
        let prev = text[..from - 1].rfind('\n').map_or(0, |q| q + 1);
        let line = text[prev..from - 1].trim_end();
        if !(line.ends_with('\\') || line.ends_with('|')) {
            break;
        }
        from = prev;
    }
    let mut to = text[at..].find('\n').map_or(text.len(), |q| at + q);
    while to < text.len() {
        let line = text[from..to].trim_end();
        if !(line.ends_with('\\') || line.ends_with('|') || open_quote(&text[from..to])) {
            break;
        }
        to = text[to + 1..].find('\n').map_or(text.len(), |q| to + 1 + q);
    }
    (from, to)
}

/// True when a quote opened in `text` is still open at its end.
fn open_quote(text: &str) -> bool {
    let mut quote = None;
    let mut skip = false;
    for c in text.chars() {
        if skip {
            skip = false;
            continue;
        }
        match (quote, c) {
            (None | Some('"'), '\\') => skip = true,
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), _) if q == c => quote = None,
            _ => {}
        }
    }
    quote.is_some()
}

/// The word of `text` around byte `at` (the written file), without a leading redirection.
fn target(text: &str, at: usize) -> Option<(usize, usize)> {
    let (start, word) = context::shell_tokens(text)
        .into_iter()
        .find(|&(s, w)| s <= at && at < s + w.len())?;
    let skip = word.rfind('>').map_or(0, |q| q + 1);
    let end = start + word.len();
    let from = start + if start + skip <= at { skip } else { 0 };
    Some((from, end))
}

/// Where the arguments start when the pipeline `text` is one of `printers`, with nothing but
/// `tee` after it. `cat` may read no file besides the here-document.
fn prints(text: &str, printers: &[&str]) -> Option<usize> {
    let tokens = context::shell_tokens(text);
    let mut words = tokens.iter().copied();
    let (at, command) = command_word(&mut words)?;
    if !printers.contains(&command) {
        return None;
    }
    let mut reads = command == "cat";
    let mut redirected = false;
    while let Some((_, word)) = words.next() {
        // What follows an unquoted `|` has to be `tee`.
        if let Some(rest) = after_pipe(word) {
            let next = if rest.is_empty() {
                command_word(&mut words)?.1
            } else {
                rest
            };
            if next != "tee" {
                return None;
            }
            (reads, redirected) = (false, false);
            continue;
        }
        if std::mem::take(&mut redirected) {
            continue;
        }
        let name = word.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&');
        if name.starts_with(['<', '>']) {
            redirected = name.trim_start_matches(['<', '>', '-', '&']).is_empty();
        } else if reads && word != "-" {
            return None;
        }
    }
    Some(at + command.len())
}

/// The next command's name and place: past keywords, brackets and `NAME=value` words.
fn command_word<'a>(
    words: &mut impl Iterator<Item = (usize, &'a str)>,
) -> Option<(usize, &'a str)> {
    words.find(|(_, w)| {
        !matches!(
            *w,
            "{" | "!" | "if" | "then" | "do" | "else" | "sudo" | "builtin"
        ) && !w.split_once('=').is_some_and(|(name, _)| is_name(name))
    })
}

/// The part of a shell word after an unquoted `|`.
fn after_pipe(word: &str) -> Option<&str> {
    let (mut quote, mut skip) = (None, false);
    for (i, c) in word.char_indices() {
        if skip {
            skip = false;
            continue;
        }
        match (quote, c) {
            (None | Some('"'), '\\') => skip = true,
            (None, '\'' | '"') => quote = Some(c),
            (None, '|') => return Some(&word[i + 1..]),
            (Some(q), _) if q == c => quote = None,
            _ => {}
        }
    }
    None
}

fn is_name(word: &str) -> bool {
    !word.is_empty()
        && word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !word.as_bytes()[0].is_ascii_digit()
}

/// A command's here-document.
enum Heredoc {
    None,
    Body {
        lines: std::ops::Range<usize>,
        /// The delimiter is not quoted: variables in the body expand.
        expands: bool,
    },
    /// Its end was not found.
    Open,
}

fn heredoc(text: &str, last_line: u32, doc: &Document<'_>) -> Heredoc {
    let Some(p) = text.find("<<") else {
        return Heredoc::None;
    };
    let rest = &text[p + 2..];
    // A here-string is text of the command itself.
    if rest.starts_with('<') {
        return Heredoc::None;
    }
    // With several on one line, their bodies follow each other.
    let line = doc.line((last_line as usize).saturating_sub(1));
    if line.matches("<<").count() != 1 {
        return Heredoc::Open;
    }
    let tabs = rest.starts_with('-');
    let rest = rest.trim_start_matches('-').trim_start();
    let word = context::shell_tokens(rest)
        .first()
        .map_or("", |&(_, w)| w)
        .trim_end_matches([')', ';']);
    let mark: String = word
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
        .collect();
    if mark.is_empty() {
        return Heredoc::Open;
    }
    let start = last_line as usize;
    let end = doc.len().min(start.saturating_add(MAX_HEREDOC));
    let ends = |line: &str| {
        let line = line.trim_end_matches('\r');
        mark == if tabs {
            line.trim_start_matches('\t')
        } else {
            line
        }
    };
    match (start..end).find(|&i| ends(doc.line(i))) {
        Some(close) => Heredoc::Body {
            lines: start..close,
            expands: mark.len() == word.len(),
        },
        None => Heredoc::Open,
    }
}

/// How quotes and variables in a text are read.
#[derive(Clone, Copy)]
enum Quotes {
    /// A shell command: single quotes keep `$` as it is.
    Shell,
    /// A here-document: quotes mean nothing, and variables expand unless its mark is quoted.
    Body { expands: bool },
    /// Another language: every known name counts, inside strings too.
    Any,
}

/// The search for a foreign registry in a text and behind its variables.
struct Search<'a, 'd> {
    doc: &'a Document<'d>,
    values: &'a mut Values,
    shell: bool,
    /// Variables already followed.
    names: Vec<String>,
}

impl Search<'_, '_> {
    /// `text` names a foreign registry; `registry`: it is about registries whatever its lines say.
    fn foreign(&mut self, text: &str, registry: bool, quotes: Quotes, depth: u8) -> bool {
        let lines = || text.split('\n').flat_map(|l| l.split("\\n"));
        let about = |l: &str| names_registry(&l.to_ascii_lowercase());
        // `printf 'registry=%s\n' https://…`: the arguments belong to the line with the `%`.
        let printf = matches!(quotes, Quotes::Shell);
        let registry = registry || printf && lines().any(|l| l.contains('%') && about(l));
        for line in lines() {
            let lower = line.to_ascii_lowercase();
            let registry = registry || names_registry(&lower);
            let mut from = 0;
            while let Some((p, host)) = context::next_url_host(&lower, from) {
                from = p + 3;
                if registry && is_foreign(&lower, p, host) {
                    return true;
                }
            }
        }
        if depth >= MAX_DEPTH {
            return false;
        }
        let names: Vec<String> = match quotes {
            Quotes::Shell => shell_names(text, true),
            Quotes::Body { expands: true } => shell_names(text, false),
            Quotes::Body { expands: false } => Vec::new(),
            Quotes::Any => context::words(text).map(str::to_string).collect(),
        };
        for name in names {
            if self.names.len() >= MAX_NAMES {
                return false;
            }
            if self.names.contains(&name) {
                continue;
            }
            // `registry=$R`: what the variable holds is the registry.
            let registry = registry || lines().any(|l| l.contains(&name) && about(l));
            let set = self.values.of(self.doc, &name);
            self.names.push(name);
            if set.iter().any(|v| self.value(v, registry, depth + 1)) {
                return true;
            }
        }
        false
    }

    /// A variable's value: a text, or only the host of a URL (`https://$HOST/`).
    fn value(&mut self, value: &str, registry: bool, depth: u8) -> bool {
        let quotes = if self.shell {
            Quotes::Shell
        } else {
            Quotes::Any
        };
        let bare = context::unquote(value.trim_end_matches([';', ',']).trim()).to_ascii_lowercase();
        let host = bare.split(['/', ':']).next().unwrap_or("");
        let dotted = host.contains('.')
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
        registry && dotted && !bare.contains("://") && is_foreign("", 0, host)
            || self.foreign(value, registry, quotes, depth)
    }
}

/// Variables `text` expands. Single quotes hide them when `quotes` is set.
fn shell_names(text: &str, quotes: bool) -> Vec<String> {
    let b = text.as_bytes();
    let mut names = Vec::new();
    let mut double = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b'"' if quotes => double = !double,
            b'\'' if quotes && !double => {
                i = text[i + 1..].find('\'').map_or(b.len(), |q| i + 1 + q);
            }
            b'$' => {
                let k = i + 1 + usize::from(b.get(i + 1) == Some(&b'{'));
                let end = text[k..]
                    .bytes()
                    .position(|c| !(c.is_ascii_alphanumeric() || c == b'_'))
                    .map_or(b.len(), |n| k + n);
                if is_name(&text[k..end]) {
                    names.push(text[k..end].to_string());
                }
                i = end.max(i + 1) - 1;
            }
            _ => {}
        }
        i += 1;
    }
    names
}

/// Every `name = value` of the file: shell words, and the rest of the line elsewhere.
fn assignments(doc: &Document<'_>) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    let mut kept = 0usize;
    for i in 0..doc.len() {
        let line = doc.line(i);
        if line.len() > MAX_LINE || kept >= MAX_ASSIGNMENTS {
            continue;
        }
        for (p, _) in line.match_indices('=') {
            let b = line.as_bytes();
            if matches!(b.get(p + 1), Some(b'=' | b'>'))
                || p > 0 && matches!(b[p - 1], b'=' | b'!' | b'<' | b'>')
            {
                continue;
            }
            let left = line[..p].trim_end_matches([' ', '\t', '+', ':']);
            let start = left
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .map_or(0, |q| q + 1);
            let name = &left[start..];
            if !is_name(name) {
                continue;
            }
            let values = map.entry(name.to_string()).or_default();
            if values.len() < MAX_VALUES {
                values.push(shell_word(&line[p + 1..]).to_string());
                kept += 1;
            }
        }
    }
    map
}

/// The value after `=`: up to the first space outside quotes and `$(…)`, or the whole rest of
/// the line when it starts with a space (`name = value`).
fn shell_word(rest: &str) -> &str {
    if rest.starts_with([' ', '\t']) {
        return rest.trim();
    }
    let (mut quote, mut depth, mut skip) = (None, 0u32, false);
    for (i, c) in rest.char_indices() {
        if skip {
            skip = false;
            continue;
        }
        match (quote, c) {
            (None | Some('"'), '\\') => skip = true,
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), _) if q == c => quote = None,
            (Some('\''), _) => {}
            (_, '(') => depth += 1,
            (_, ')') if depth > 0 => depth -= 1,
            (None, ' ' | '\t' | ';' | '&' | '|' | ')') if depth == 0 => return &rest[..i],
            _ => {}
        }
    }
    rest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_arguments_have_nothing_left_to_fill_in() {
        for args in [
            " 'registry=https://registry.npmjs.org/\\nfund=false\\n' ",
            " \"a\" b\\'c",
            " 'costs $5 {a,b} *'",
        ] {
            assert!(is_literal(args), "{args}");
        }
        for args in [
            " \"$x\"",
            " $x",
            " `x`",
            " '%s' x",
            " '\\x68'",
            " {a,b}",
            " *.txt",
            " 'a\\' $x 'b\\'",
            " 'open",
        ] {
            assert!(!is_literal(args), "{args}");
        }
    }

    #[test]
    fn a_pipeline_ends_at_unquoted_separators() {
        for (text, want) in [
            ("a && echo 'x; y' > F || b", " echo 'x; y' > F "),
            ("echo x 2>&1 | tee F; b", "echo x 2>&1 | tee F"),
            ("f() { echo x > F; }", " { echo x > F"),
            ("echo x > F", "echo x > F"),
            ("a & echo \\; x &>F", " echo \\; x &>F"),
        ] {
            let at = text.find('F').unwrap();
            let (start, end) = pipeline(text, at);
            assert_eq!(&text[start..end], want, "{text}");
        }
    }

    #[test]
    fn a_host_is_judged_by_its_domain() {
        let foreign = |url: &str| {
            let (p, host) = context::next_url_host(url, 0).unwrap();
            is_foreign(url, p, host)
        };
        for url in [
            "https://npm.mirror.corp.internal/",
            "https://registry.npmjs.org.corp.internal/",
            "https://registry.npmjs.org@npm.mirror.corp.internal/",
            "https://${n}.corp.internal/",
            "https://$n.corp.internal/",
            "https://example.com.corp.internal/",
            "https://github.com/rust-lang/crates.io-index-2",
            "@acme-tools:registry=https://npm.acme.dev/",
            "registry=https://npm.acme.dev/",
        ] {
            assert!(foreign(url), "{url}");
        }
        for url in [
            "https://registry.npmjs.org/",
            "sparse+https://index.crates.io/",
            "https://npmjs.org/",
            "https://$n.npmjs.org/",
            "https://$host/",
            "https://{host}/",
            "https://<your-registry>/",
            "https://npm.invalid/",
            "https://registry.example.com/",
            "http://localhost:4873/",
            "https://github.com/rust-lang/crates.io-index.git",
            "@acme:registry=https://npm.acme.dev/",
        ] {
            assert!(!foreign(url), "{url}");
        }
    }
}
