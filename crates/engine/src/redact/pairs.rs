//! The values of names in the output of a command: `NAME=value`, `NAME: value`, `"name": "value"`, at the
//! start of a line or inside one.
//!
//! In an environment ([`Source::Environment`]) the value is all that follows the name. In other output
//! it is the string, the word or the default of an expansion that holds the secret, so that the code
//! around it stays.

use super::code::{is_closure, is_code_for_sure, is_expression, is_minified, strings};
use super::literal::{
    is_app_password, is_public_material, is_secret_string, is_secret_value, is_secret_word,
    is_token, looks_like_secret, Source,
};
use super::names::{names_asset_token, names_keyed_url, naming, Naming, Words};
use super::{contains_marker, is_base58_pubkey, markers, urls};

/// Longest name read before a `=` or a `:`.
const MAX_NAME: usize = 96;
/// How much of a line is read for a value inside it.
const MAX_VALUE: usize = 1024;
/// Longest quoted value followed over the lines of an environment.
const MAX_QUOTED: usize = 64 * 1024;

/// The first line break at or after `from`.
pub(super) fn line_end(text: &str, from: usize) -> usize {
    text[from..]
        .find(['\n', '\0'])
        .map_or(text.len(), |at| from + at)
}

/// The text of the string that the quote at `at` opens, on its line. `None` when the quote closes one:
/// what follows it ends a word (`"API_KEY=" .env`, `startswith("API_KEY=")`). A string without its other
/// quote ends with its first word.
pub(super) fn string_at(text: &str, at: usize) -> Option<(usize, usize)> {
    let next = *text.as_bytes().get(at + 1)?;
    if next.is_ascii_whitespace() || b"),;+.]}:|&><*?%".contains(&next) {
        return None;
    }
    Some(string_from(text, at).unwrap_or_else(|| {
        let word = text[at + 1..].find(|c: char| c.is_whitespace() || c == '\0');
        (at + 1, word.map_or(text.len(), |len| at + 1 + len))
    }))
}

/// The text between the quote at `at` and its other half on the same line.
fn string_from(text: &str, at: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let quote = *bytes.get(at)?;
    let mut i = at + 1;
    loop {
        match *bytes.get(i)? {
            b'\n' | 0 => return None,
            b'\\' => i += 2,
            b if b == quote => return Some((at + 1, i)),
            _ => i += 1,
        }
    }
}

/// The string at `at` whose quotes are escaped, as in JSON inside JSON: `\"…\"`.
pub(super) fn escaped_string(text: &str, at: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let slashes = bytes[at..].iter().take_while(|b| **b == b'\\').count();
    let start = at + slashes + 1;
    let quote = bytes
        .get(at..start)
        .filter(|quote| slashes > 0 && matches!(quote.last(), Some(b'"' | b'\'')))?;
    let end = (start..bytes.len()).find(|&i| bytes[i] == b'\n' || bytes[i..].starts_with(quote))?;
    (bytes[end] == b'\\').then_some((start, end))
}

/// Where a value inside a line ends: at one of `stops`, at the escaped line break of a string around it
/// (`"log": "NAME=value\nPORT=1"`) or, with `quote`, at its escaped quote.
fn value_end(text: &str, from: usize, stops: &[u8], quote: bool) -> usize {
    let bytes = text.as_bytes();
    let mut at = from;
    while at < bytes.len() {
        match bytes[at] {
            b'\n' | 0 => break,
            b'\\' if breaks_line(&text[at + 1..]) => break,
            b'\\' if matches!(bytes.get(at + 1), Some(b'"' | b'\'')) => match quote {
                true => break,
                false => at += 1,
            },
            b if stops.contains(&b) => break,
            _ => {}
        }
        at += 1;
    }
    at.min(bytes.len())
}

/// Whether an escape, of which `text` is what follows the `\`, is the end of a line: `\n`, `\r` or `\t`
/// with the end of the string, a sign or another line (`PORT=1`, `node .`) after it.
fn breaks_line(text: &str) -> bool {
    let Some(next) = text.strip_prefix(['n', 'r', 't']) else {
        return false;
    };
    let word = next
        .bytes()
        .take(MAX_NAME)
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        .count();
    match word {
        0 => !next.starts_with(|c: char| "!@%^&*?~".contains(c)),
        _ => next[word..].starts_with(['=', ':', ' ']),
    }
}

/// The literal default of a shell or compose expansion at `at` (`${NAME:-default}`, `${NAME-default}`,
/// `${NAME:=default}`), when it has one.
pub(super) fn default_at(text: &str, at: usize) -> Option<(usize, usize)> {
    let body = text[at..].strip_prefix("${")?;
    let name = body
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    let rest = &body[name..];
    let sign = rest
        .strip_prefix(':')
        .unwrap_or(rest)
        .strip_prefix(['-', '='])?;
    let start = text.len() - sign.len();
    let bytes = sign.as_bytes();
    let mut end = 0;
    // A default with an expansion in it is none.
    while end < bytes.len()
        && !matches!(bytes[end], b'}' | b'\n' | 0)
        && !bytes[end..].starts_with(b"${")
    {
        end += 1;
    }
    let literal = bytes.get(end) == Some(&b'}') && !sign.starts_with(['$', '`', '}']);
    (name > 0 && literal).then_some((start, start + end))
}

/// Where a value without quotes ends: at a blank, a quote or what separates it from the next one.
pub(super) fn bare_end(text: &str, at: usize) -> usize {
    let end = window(text, at);
    text[at..end]
        .find(|c: char| c.is_whitespace() || "\0\"'`;,)<>|&]}".contains(c))
        .map_or(end, |stop| at + stop)
}

/// The end of what is read for a value at `from`: [`MAX_VALUE`] on, past the token there.
fn window(text: &str, from: usize) -> usize {
    let Some(rest) = text.as_bytes().get(from + MAX_VALUE..) else {
        return text.len();
    };
    let token = |b: &&u8| b.is_ascii_alphanumeric() || b"_-+/.~%".contains(b) || !b.is_ascii();
    let len = rest.iter().take_while(token).count();
    let padding = rest[len..].iter().take_while(|b| **b == b'=').count();
    from + MAX_VALUE + len + padding
}

/// A name and where its value starts.
struct Pair<'a> {
    name: &'a str,
    /// Where the name starts.
    start: usize,
    /// Where the value starts, past blanks.
    value: usize,
    /// The name is more than one word ([`phrase`]).
    phrase: bool,
    /// The name is quoted.
    quoted: bool,
    /// `=` joins them, not `:` or `=>`.
    assigned: bool,
    /// No blank is between the sign and the value.
    tight: bool,
}

impl<'a> Pair<'a> {
    /// The pair that the `=` or `:` at `at` joins. Not a comparison, a path (`a::b`) or a URL.
    fn at(text: &'a str, at: usize) -> Option<Pair<'a>> {
        let bytes = text.as_bytes();
        let byte = |i: usize| bytes.get(i).copied().unwrap_or(0);
        let prev = at.checked_sub(1).map_or(0, byte);
        let (mut before, mut after, next) = (at, at + 1, byte(at + 1));
        let colon = bytes[at] == b':';
        match colon {
            true if prev == b':' || matches!(next, b':' | b'=') => return None,
            true if next == b'/' && byte(at + 2) == b'/' => return None,
            false if matches!(next, b'=' | b'~') || b"=!<>~^*/%|&".contains(&prev) => return None,
            false if next == b'>' => after += 1,
            _ => {}
        }
        // `name?: type`, `name := value`, `NAME ?= value`
        before -= usize::from(prev == b'?' || (!colon && matches!(prev, b':' | b'+')));
        let blanks = |b: &&u8| matches!(b, b' ' | b'\t');
        let skipped = bytes[..before]
            .iter()
            .rev()
            .take(MAX_NAME)
            .take_while(blanks);
        let end = before - skipped.count();
        let quote = end
            .checked_sub(1)
            .map(|i| bytes[i])
            .filter(|b| matches!(b, b'"' | b'\'' | b'`'));
        let end = end - usize::from(quote.is_some());
        // `\"name\": …`
        let end = match quote {
            Some(_) => text[..end].trim_end_matches('\\').len(),
            None => end,
        };
        let in_name = |b: &&u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.');
        let len = bytes[..end]
            .iter()
            .rev()
            .take(MAX_NAME)
            .take_while(in_name)
            .count();
        let name = text[end - len..end].trim_start_matches(['-', '.']);
        // `\nNAME=…` in a string
        let name = match bytes[..end - name.len()].ends_with(b"\\") && quote.is_none() {
            true => name.strip_prefix(['n', 'r', 't']).unwrap_or(name),
            false => name,
        };
        let start = end - name.len();
        let unpaired = quote.is_some_and(|q| start == 0 || bytes[start - 1] != q);
        // `${NAME:-default}` is an expansion.
        let expansion = bytes[..start].ends_with(b"${");
        // Nor is the part of a resource name: `arn:…:secret:app`, `checksum/secret: …`.
        let part = (colon && quote.is_none() && bytes[..start].ends_with(b":") && !blanks(&&next))
            || bytes[..start].ends_with(b"checksum/");
        if unpaired || expansion || part || name.is_empty() {
            return None;
        }
        // `Private key: …`, `Unseal Key 1: …`
        let phrase = match colon && quote.is_none() && text[..start].ends_with(' ') {
            true => phrase(text, start, end),
            false => None,
        };
        if phrase.is_none() && !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            return None;
        }
        let value = after + bytes[after..].iter().take_while(blanks).count();
        Some(Pair {
            name: phrase.unwrap_or(name),
            start,
            value,
            phrase: phrase.is_some(),
            quoted: quote.is_some(),
            assigned: !colon && next != b'>',
            tight: value == after,
        })
    }
}

/// Words before `key`, `token` or `password` in what a tool prints for people.
const LEADS: Words = Words(
    "access admin api app auth bearer bot client database decryption deploy encryption key license master \
     personal private recovery refresh role root secret service session signing token unseal user webhook",
);

/// The name at `text[start..end]` with one or two of [`LEADS`] before it, when they make it the name of a
/// secret: `Private key`, `Unseal Key 1`.
fn phrase(text: &str, start: usize, end: usize) -> Option<&str> {
    let name = &text[start..end];
    // `solana config get`
    if name == "URL" {
        let urls = ["RPC URL", "WebSocket URL"];
        let url = urls.iter().find(|url| text[..end].ends_with(**url))?;
        return Some(&text[end - url.len()..end]);
    }
    let number = name.len() <= 2 && name.bytes().all(|b| b.is_ascii_digit());
    if !number && !matches!(naming(name), Naming::Weak | Naming::Maybe) {
        return None;
    }
    let mut from = start;
    for _ in 0..2 {
        let before = text[..from].strip_suffix(' ')?;
        let letters = before.bytes().rev().take(16);
        let len = letters.take_while(u8::is_ascii_alphabetic).count();
        from = before.len() - len;
        if !LEADS.has(&before[from..].to_ascii_lowercase()) {
            return None;
        }
        if naming(&text[from..end]) >= Naming::Secret {
            return Some(&text[from..end]);
        }
    }
    None
}

/// The name of a variable or a parameter at `at`, in quotes or not: `DB_PASSWORD`, `/app/db_password`.
fn label_at(text: &str, at: usize) -> Option<(usize, usize)> {
    let quoted = matches!(text.as_bytes().get(at), Some(b'"' | b'\''));
    let (start, end) = match escaped_string(text, at) {
        Some(string) => string,
        None if quoted => string_from(text, at)?,
        None => (at, bare_end(text, at)),
    };
    let word = &text[start..end];
    let named = |b: u8| b.is_ascii_alphanumeric() || b"_-./:".contains(&b);
    ((2..=MAX_NAME).contains(&word.len()) && word.bytes().all(named)).then_some((start, end))
}

/// Where the name starts on the line at `line`: past blanks, the sign of a `git diff`, a `set -x` trace or
/// a list, the path `grep` adds, and a word that declares one.
fn name_start(text: &str, line: usize) -> usize {
    let bytes = text.as_bytes();
    let blanks = |from: usize| {
        let blank = |b: &&u8| matches!(b, b' ' | b'\t');
        from + bytes[from..].iter().take_while(blank).count()
    };
    let mut at = blanks(line);
    at += bytes[at..]
        .iter()
        .take(3)
        .take_while(|b| matches!(b, b'+' | b'-'))
        .count();
    at = blanks(at);
    // `path:NAME=…`, `path:12:NAME=…`
    let window = bytes[at..].iter().take(MAX_VALUE);
    let end = at + window.take_while(|b| !matches!(b, b'\n' | 0)).count();
    let mut from = at;
    while let Some(colon) = bytes[from..end].iter().position(|&b| b == b':') {
        let part = &bytes[from..from + colon];
        if part.is_empty() || part.iter().any(|b| matches!(b, b' ' | b'=' | b'"')) {
            break;
        }
        from += colon + 1;
        if bytes
            .get(from)
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        {
            at = from;
        }
    }
    const DECLARATIONS: &[&str] = &[
        "export ",
        "declare ",
        "typeset ",
        "local ",
        "readonly ",
        "ENV ",
        "ARG ",
        "set ",
        "SET ",
        "$env:",
    ];
    let declared = DECLARATIONS
        .iter()
        .find(|word| text[at..].starts_with(**word));
    if let Some(word) = declared {
        at = blanks(at + word.len());
        // `declare -x`
        while bytes.get(at) == Some(&b'-') {
            at += bytes[at..]
                .iter()
                .take_while(|b| !b" \n\0".contains(b))
                .count();
            at = blanks(at);
        }
    }
    at
}

/// Add the values in `text` that are secrets by their name and their looks ([`is_secret_value`]). Without a
/// `source` the text can be an environment or other output. An environment has its names in upper case, and no
/// code after them.
pub(super) fn collect(text: &str, source: Option<Source>, spans: &mut Vec<(usize, usize)>) {
    let mut scan = Scan {
        text,
        source: source.unwrap_or(Source::Environment),
        either: source.is_none(),
        spans,
        line: 0,
        first: None,
        end: None,
        label: None,
    };
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        let next = match bytes[at] {
            b'=' | b':' => scan.pair(at).max(at + 1).min(bytes.len()),
            _ => at + 1,
        };
        if let Some(last) = bytes[at..next].iter().rposition(|b| matches!(b, b'\n' | 0)) {
            (scan.line, scan.first, scan.end) = (at + last + 1, None, None);
        }
        at = next;
    }
}

struct Scan<'a> {
    text: &'a str,
    /// Where the pair stands that is read.
    source: Source,
    /// Whether each pair's name tells that.
    either: bool,
    spans: &'a mut Vec<(usize, usize)>,
    /// Where the line starts.
    line: usize,
    /// Where its first name starts ([`name_start`]) and where it ends, once known.
    first: Option<usize>,
    end: Option<usize>,
    /// The last value of a `name:` or a `key:`.
    label: Option<(usize, usize)>,
}

impl<'a> Scan<'a> {
    /// Judge the value of the pair that the sign at `at` joins; returns where to read on.
    fn pair(&mut self, at: usize) -> usize {
        let Some(mut pair) = Pair::at(self.text, at) else {
            return at;
        };
        pair.name = self.labelled(&pair).unwrap_or(pair.name);
        let name = pair.name;
        let (text, line) = (self.text, self.line);
        let first = *self.first.get_or_insert_with(|| name_start(text, line));
        let starts = pair.assigned && !pair.quoted && first == pair.start;
        let lower = name.bytes().any(|b| b.is_ascii_lowercase());
        let upper = name.bytes().any(|b| b.is_ascii_uppercase());
        // `key: …` in a log and `"Key": …` say less than `KEY=…` and `"key": …`.
        let plain = starts || !lower || (pair.quoted && !upper);
        let bar = if plain { Naming::Weak } else { Naming::Maybe };
        // A URL under a name that can hold a keyed one, or that holds a credential whatever its name.
        let url = || {
            urls::url_at(self.text, pair.value)
                .is_some_and(|url| names_keyed_url(name) || urls::holds_credential(url))
        };
        if pair.value >= self.text.len() || (naming(name) < bar && !url()) {
            return at;
        }
        // "Second pass: `cargo audit`", `PASS: the gate asks`
        let noun = !pair.assigned && !pair.quoted && name.eq_ignore_ascii_case("pass");
        if noun && (name == "PASS" || first != pair.start) && !self.names_word(&pair) {
            return at;
        }
        // "first-pass: `git status`": a name of a text, before a command.
        if !pair.assigned && !pair.quoted && ends_in_pass(name) && self.quotes_words(&pair) {
            return at;
        }
        if self.either {
            let line = &self.text[pair.value..line_end(self.text, pair.value)];
            let exact = pair.assigned && pair.tight;
            let code = !exact && is_code_for_sure(name, line, pair.assigned);
            self.source = match lower || code {
                true => Source::Output,
                false => Source::Environment,
            };
        }
        // A lower-case name inside a line is a word of a text or code.
        let variable = !lower || pair.quoted || (starts && pair.tight);
        let setting = || first == pair.start && self.is_setting(&pair);
        let whole = self.source != Source::Output && !pair.phrase && (variable || setting());
        match whole {
            true => self.environment(&pair, starts),
            false => self.output(&pair, first == pair.start),
        }
        .unwrap_or(at)
    }

    /// The name of the value in `pair` when that is a `value:` and a `name:` or `key:` stands before it in the
    /// same object or list item: `{"name": "DB_PASSWORD", "value": "…"}`.
    fn labelled(&mut self, pair: &Pair) -> Option<&'a str> {
        match pair.name {
            "name" | "Name" | "key" | "Key" | "ParameterKey" => {
                self.label = label_at(self.text, pair.value);
                None
            }
            "value" | "Value" | "ParameterValue" => {
                let (start, end) = self.label.take()?;
                let between = self
                    .text
                    .get(end..pair.start)
                    .filter(|text| text.len() <= MAX_NAME)?;
                let item = |line: &str| line.trim_start().starts_with("- ");
                let apart = between.contains(['}', '>']) || between.lines().skip(1).any(item);
                let name = &self.text[start..end];
                // `key: log1.key, value: log1.value`
                let owner = name.split_once('.').map_or("", |(owner, _)| owner);
                let copied = !owner.is_empty() && self.text[pair.value..].starts_with(owner);
                (!apart && !copied).then_some(name)
            }
            _ => None,
        }
    }

    /// Whether the value of `pair` is one word on its line, or one in quotes that no text has.
    fn names_word(&self, pair: &Pair) -> bool {
        let value = &self.text[pair.value..];
        if value.starts_with(['"', '\'', '`']) {
            let word = string_at(self.text, pair.value).map(|(start, end)| &self.text[start..end]);
            return word.is_some_and(|w| !w.contains(' ') && is_secret_word(pair.name, w));
        }
        // `echo "PASS: $1"`
        !value.starts_with('$') && self.is_setting(pair)
    }

    /// Whether the value of `pair` is more than one word in backticks.
    fn quotes_words(&self, pair: &Pair) -> bool {
        let string = string_at(self.text, pair.value);
        let string = string.map(|(start, end)| &self.text[start..end]);
        self.text[pair.value..].starts_with('`') && string.is_some_and(|s| s.contains(' '))
    }

    /// Whether the value of `pair` is one word, with nothing but a comment after it: `password: hunter2`.
    fn is_setting(&self, pair: &Pair) -> bool {
        let line = &self.text[pair.value..line_end(self.text, pair.value)];
        let (word, rest) = line.split_once([' ', '\t']).unwrap_or((line, ""));
        let rest = rest.trim();
        (rest.is_empty() || rest.starts_with('#')) && !is_expression(pair.name, word, true)
    }

    /// The value of `pair` in an environment, which goes whole.
    fn environment(&mut self, pair: &Pair, starts: bool) -> Option<usize> {
        let (text, from) = (self.text, pair.value);
        let bytes = text.as_bytes();
        let line = *self.end.get_or_insert_with(|| line_end(text, from));
        let before = pair.start.checked_sub(1).map(|i| bytes[i]);
        // `NAME=${X:-default}`, also in quotes
        let quote = usize::from(matches!(bytes[from], b'"' | b'\''));
        // What a command prints stands in a script, not in an environment.
        if text[from + quote..].starts_with("$(") {
            return None;
        }
        let default = default_at(text, from + quote);
        let string = escaped_string(text, from).filter(|_| !starts);
        let (start, end) = match bytes[from] {
            _ if default.is_some() => default?,
            _ if string.is_some() => string?,
            b'\n' | 0 => return None,
            b'{' | b'[' if !pair.assigned => return None,
            // "Set `NAME=` there": the end of the code in a text.
            b'`' if before == Some(b'`') => return None,
            b'\'' | b'"' | b'$' if starts => quoted_value(text, from).unwrap_or((from, line)),
            b'\'' | b'"' | b'`' => string_from(text, from).unwrap_or((from + 1, line)),
            _ if starts => (from, line),
            // `"NAME=value"` in a list, as `docker inspect` prints it.
            _ if pair.assigned && matches!(before, Some(b'"' | b'\'')) => {
                let escaped = text[..pair.start - 1].ends_with('\\');
                let quote = &bytes[pair.start - 1..pair.start];
                (from, value_end(text, from, quote, escaped))
            }
            _ if pair.assigned => {
                let word = &text[from..value_end(text, from, b" \t", true)];
                let brackets = ['"', '\'', ']', ',', '}'];
                (from, from + word.trim_end_matches(brackets).len())
            }
            _ => {
                let value = &text[from..value_end(text, from, b",}\"", true)];
                let value = value.split(" #").next().unwrap_or(value);
                (from, from + value.trim_end().len())
            }
        };
        // A line can end in `\r\n`.
        let value = text[start..end].trim_end_matches('\r');
        self.judge(pair.name, (start, start + value.len()), is_secret_value);
        Some(end)
    }

    /// The secrets in the value of `pair`, the `first` of its line or not, in other output.
    fn output(&mut self, pair: &Pair, first: bool) -> Option<usize> {
        let (text, name) = (self.text, pair.name);
        let bytes = text.as_bytes();
        // `PASS=$((PASS + 1))` holds a number: the strings after it on the line are none of it.
        if let Some(end) = arithmetic_end(text, pair.value) {
            return Some(end);
        }
        let mut from = pair.value;
        // A YAML anchor: `&name value`.
        if bytes[from] == b'&' {
            let word = text[from..].split([' ', '\n']).next()?;
            let named = word.len() > 1
                && word[1..]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-');
            let typed = matches!(word, "&mut" | "&str" | "&dyn");
            let after = from + word.len() + 1;
            if named && !typed && bytes.get(after - 1) == Some(&b' ') {
                from = after;
            }
        }
        let end = value_end(&text[..window(text, from)], from, b"", false);
        if let Some(string) = escaped_string(text, from) {
            self.judge(name, string, is_secret_value);
            return Some(string.1);
        }
        if let Some(default) = default_at(text, from) {
            self.judge(name, default, is_secret_value);
            return Some(default.1);
        }
        if matches!(bytes.get(from), Some(b'"' | b'\'' | b'`')) {
            let string = string_at(text, from)?;
            let string = default_at(text, string.0).unwrap_or(string);
            self.judge(name, string, is_secret_value);
            return Some(string.1);
        }
        if is_public_material(&text[from..end]) {
            return Some(end);
        }
        if is_closure(&text[from..end]) {
            return None;
        }
        let (found, stop) = strings(text, from, end);
        if !found.is_empty() {
            for string in found {
                // `USDC_TOKEN = new PublicKey("…")`
                if makes_public_key(text, string) && names_asset_token(name) {
                    continue;
                }
                let string = default_at(text, string.0).unwrap_or(string);
                self.judge(name, string, |name, text, _| is_secret_string(name, text));
            }
            return None;
        }
        // A shell script or a config file sets an upper-case name: its value is no word of code. `PASS=ok` is a
        // result.
        let literal = !name.bytes().any(|b| b.is_ascii_lowercase()) && name != "PASS";
        // An argument of a call: `connect(password=pw1)`.
        let argument = in_brackets(&bytes[self.line.min(pair.start)..pair.start]);
        // `…,n.token=e,r.x=1`, `{password:!0}`
        let before = text[..pair.start].bytes().next_back();
        let joined = !first && before.is_some_and(|b| b",;{([&|?:!=+.".contains(&b));
        if pair.assigned && pair.tight {
            let parameter = text[..pair.start].ends_with(['?', '&']);
            let stops: &[u8] = if parameter {
                b" \t\r;\"'`&"
            } else {
                b" \t\r;\"'`"
            };
            let word = value_end(text, from, stops, true);
            let word = next_pair(&text[from..word]).map_or(word, |len| from + len);
            let word = from
                + text[from..word]
                    .trim_end_matches([',', ')', ']', '}'])
                    .len();
            let value = &text[from..word];
            // `password=pw1,` and `password=pw1)` at the end of a line, `this.password=pw1;`
            let rest = text.get(word..end).unwrap_or_default().trim_end();
            let statement = rest.starts_with(';')
                && !rest[1..].starts_with(|c: char| c.is_ascii_alphanumeric())
                && !text[..pair.start].ends_with(';');
            let closed = rest.starts_with(')') || (rest.is_empty() && closes_call(&text[end..]));
            let argument = !literal && (argument || rest == "," || statement || closed);
            let number = joined && value.bytes().all(|b| b.is_ascii_digit());
            let minified = !literal && ((joined && name.contains('.')) || is_minified(value));
            let code = number || minified || is_expression(name, value, true);
            if !code && !(argument && identifier(value)) {
                self.word(name, (from, word), literal);
            }
            return Some(word.max(from));
        }
        let value = text[from..stop].trim_end();
        // `password: pw1,`, `let key = key1;`
        let ended = matches!(text[stop..end].trim_end(), "," | ";") && identifier(value);
        let minified = pair.tight && !first && is_minified(value);
        if ended || minified || is_expression(name, value, pair.assigned) {
            return None;
        }
        let before = self.spans.len();
        let literal = literal && !value.contains(' ');
        let words = || value.split(' ').take(8);
        let plain = |word: &&str| word.len() > 1 && word.bytes().all(|b| b.is_ascii_alphabetic());
        // In a sentence only a token is one.
        let sentence = words().filter(plain).count() >= 2;
        let mut at = from;
        for word in words() {
            if !sentence || is_token(word) {
                self.word(name, (at, at + word.len()), literal);
            }
            at += word.len() + 1;
        }
        let phrase = naming(name) == Naming::Password && is_app_password(value);
        if phrase && self.spans.len() == before {
            self.spans.push((from, from + value.len()));
        }
        None
    }

    /// One word without quotes, less the punctuation around it. With a variable in it, it is code. A
    /// `literal` one is judged as a string.
    fn word(&mut self, name: &str, (start, end): (usize, usize), literal: bool) {
        // `**word**`, but not a `*` that ends a password.
        let emphasis = self.text[start..end].starts_with(['*', '_']);
        let marks = |c: char| "()[]{}<>,;.'\"`".contains(c) || (emphasis && matches!(c, '*' | '_'));
        let (mut start, mut end) = (start, end);
        if !contains_marker(&self.text[start..end]) {
            end = start + before_tags(&self.text[start..end]);
            let word = self.text[start..end].trim_start_matches(marks);
            start = end - word.len();
            end = start + word.trim_end_matches(marks).len();
        }
        let word = &self.text[start..end];
        let variable = |rest: &str| {
            rest.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '{' | '(' | '_'))
        };
        if word.split('$').skip(1).any(variable) && !looks_like_secret(word) {
            return;
        }
        self.judge(
            name,
            (start, end),
            match literal {
                true => is_secret_value,
                false => |name, text, _| is_secret_word(name, text),
            },
        );
    }

    /// Add the value at `text[start..end]` when `is_secret` says so. A URL keeps all but a key in its path.
    /// Of a value with a marker in it, the parts around the marker are judged.
    fn judge(
        &mut self,
        name: &str,
        (start, end): (usize, usize),
        is_secret: fn(&str, &str, Source) -> bool,
    ) {
        let Some(value) = self.text.get(start..end).filter(|value| !value.is_empty()) else {
            return;
        };
        if urls::is_url(value) {
            // Under any name when the URL holds a credential, as the print gate judges it.
            if names_keyed_url(name) || urls::holds_credential(value) {
                urls::collect_path_keys(self.text, (start, end), self.spans);
            }
            return;
        }
        let blanked = match contains_marker(value) {
            true => markers(value),
            false => Vec::new(),
        };
        if blanked.is_empty() {
            if is_secret(name, value, self.source) {
                self.spans.push((start, end));
            }
            return;
        }
        let mut from = 0;
        for marker in blanked
            .into_iter()
            .chain(std::iter::once(value.len()..value.len()))
        {
            // Two markers can share their asterisks.
            let part = value.get(from..marker.start).unwrap_or_default();
            let separators = [' ', ',', ';', '"', '\'', ':'];
            let at = start + from + part.len() - part.trim_start_matches(separators).len();
            let part = part.trim_matches(separators);
            if is_secret_word(name, part) {
                self.spans.push((at, at + part.len()));
            }
            from = marker.end.max(from);
        }
    }
}

/// Whether `name` is written as in a text and ends in the noun: `first-pass`, not `db_pass`.
fn ends_in_pass(name: &str) -> bool {
    let last = name.rsplit_once('-').map(|(_, last)| last);
    last.is_some_and(|last| last.eq_ignore_ascii_case("pass"))
}

/// Whether a bracket is open at the end of `line`, of which the last part is read.
fn in_brackets(line: &[u8]) -> bool {
    let mut closed = 0usize;
    line.iter().rev().take(MAX_VALUE).any(|b| {
        match b {
            b')' | b']' | b'}' => closed += 1,
            b'(' | b'[' | b'{' if closed == 0 => return true,
            b'(' | b'[' | b'{' => closed -= 1,
            _ => {}
        }
        false
    })
}

/// Where the next pair starts in `value`, a list joined by commas: `hunter2,db=x`.
fn next_pair(value: &str) -> Option<usize> {
    let (comma, _) = value.match_indices(',').find(|(comma, _)| {
        let next = &value[comma + 1..];
        let name = next
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || b"_-.".contains(b));
        let len = name.count();
        len > 0
            && next[len..].starts_with('=')
            && next.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
    })?;
    Some(comma)
}

/// Whether the next line, at the start of `text`, closes a call: `)`.
fn closes_call(text: &str) -> bool {
    let line = text.strip_prefix('\n').unwrap_or(text);
    line.trim_start_matches([' ', '\t']).starts_with(')')
}

/// Where the value at `from` ends when it is an arithmetic expansion, which makes a number: `$((…))` with the
/// end of a word after it, or `$((` not closed within the value ([`window`]) or its line, as in a script
/// quoted in a test (`'PASS=$((PASS'`), with its word. In `$((0))'…'` the value goes on in the string.
fn arithmetic_end(text: &str, from: usize) -> Option<usize> {
    let start = from + text[from..].strip_prefix("$((").map(|_| 3)?;
    let bytes = text.as_bytes();
    let mut depth = 2usize;
    for at in start..window(text, start) {
        match bytes[at] {
            b'\n' | 0 => break,
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => continue,
        }
        if depth > 0 {
            continue;
        }
        let mut rest = text[at + 1..].chars();
        let ends = |c: char| c.is_whitespace() || ";&|)".contains(c);
        let ended = match rest.next() {
            None => true,
            // The quote around a script: `'PASS=$((PASS + 1))' …`
            Some('\'' | '"') => rest.next().is_none_or(ends),
            Some(c) => ends(c) || "}`".contains(c),
        };
        return ended.then_some(at + 1);
    }
    Some(bare_end(text, start))
}

/// Whether the string `text[start..end]` is a public key that code makes of it: 32 bytes of base58, the
/// one argument of web3.js `new PublicKey(…)` (`new anchor.web3.PublicKey(…)`), `@solana/kit`'s
/// `address(…)`, Rust's `pubkey!(…)`, `Pubkey::from_str(…)` or `Pubkey::from_str_const(…)`, or Python's
/// `Pubkey.from_string(…)`.
fn makes_public_key(text: &str, (start, end): (usize, usize)) -> bool {
    let blanks = [' ', '\t'];
    let open = start.checked_sub(1);
    let Some((open, quote)) = open.and_then(|open| Some((open, text.get(open..start)?))) else {
        return false;
    };
    let closed = text
        .get(end..)
        .and_then(|rest| rest.strip_prefix(quote))
        .is_some_and(|rest| rest.trim_start_matches(blanks).starts_with(')'));
    let callee = text[..open].trim_end_matches(blanks).strip_suffix('(');
    matches!(quote, "\"" | "'")
        && closed
        && callee.is_some_and(|callee| is_key_maker(callee.trim_end_matches(blanks)))
        && is_base58_pubkey(&text[start..end])
}

/// Whether the code before the `(` of a call, `callee`, names a call that makes a public key
/// ([`makes_public_key`]).
fn is_key_maker(callee: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    // The name, after a path (`solana_program::pubkey!`) or no word.
    let named = |name: &str| {
        callee
            .strip_suffix(name)
            .is_some_and(|before| !before.ends_with(word))
    };
    let makers = [
        "pubkey!",
        "Pubkey::from_str",
        "Pubkey::from_str_const",
        "Pubkey.from_string",
    ];
    // `address(…)` alone, not a method or a member of something else (`w.address`, `$w->address`).
    let function = callee
        .strip_suffix("address")
        .is_some_and(|before| !before.ends_with(|c: char| word(c) || ".>:$@\\".contains(c)));
    if makers.iter().any(|name| named(name)) || function {
        return true;
    }
    // `new PublicKey`, `new web3.PublicKey`, not `new EncryptedPublicKey`
    let Some(path) = callee
        .strip_suffix("PublicKey")
        .filter(|p| !p.ends_with(word))
    else {
        return false;
    };
    let path = path.trim_end_matches(|c: char| word(c) || c == '.');
    let new = path.trim_end_matches([' ', '\t']);
    new.len() < path.len()
        && new
            .strip_suffix("new")
            .is_some_and(|before| !before.ends_with(word))
}

/// The length of `word` up to the HTML around it: `x"><b>y</b>`, `x</code>`.
fn before_tags(word: &str) -> usize {
    let tag = word.match_indices('<').find(|(at, _)| {
        let tag = &word[at + 1..];
        tag.starts_with(|c: char| c == '/' || c.is_ascii_alphabetic()) && tag.contains('>')
    });
    let end = tag.map_or(word.len(), |(at, _)| at);
    word[..end].find("\">").unwrap_or(end)
}

/// Whether `value` is one word that can name something in code.
fn identifier(value: &str) -> bool {
    !value.starts_with(|c: char| c.is_ascii_digit())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !looks_like_secret(value)
}

/// The quoted value at `at` as `set`, `export -p` and env files print it: `'…'` with bash's `'\''` joins,
/// `"…"` and `$'…'` with escapes. It goes on over lines when its other quote ends one and no line between
/// them sets a name.
fn quoted_value(text: &str, at: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let dollar = usize::from(bytes[at] == b'$');
    let quote = *bytes
        .get(at + dollar)
        .filter(|b| matches!(b, b'\'' | b'"'))?;
    if dollar == 1 && quote != b'\'' {
        return None;
    }
    let escapes = quote == b'"' || dollar == 1;
    let start = at + dollar + 1;
    let limit = bytes.len().min(start + MAX_QUOTED);
    let mut i = start;
    while i < limit {
        match bytes[i] {
            b'\\' if escapes => i += 2,
            b'\'' if !escapes && bytes[i..].starts_with(b"'\\''") => i += 4,
            b if b == quote => break,
            _ => i += 1,
        }
    }
    let one_line = line_end(text, start);
    let closed = i < limit;
    if closed && i <= one_line {
        return Some((start, i));
    }
    let ends_line = bytes
        .get(i + 1)
        .is_none_or(|b| b.is_ascii_whitespace() || *b == 0);
    let sets_name = |line: &str| {
        let name = &line[name_start(line, 0)..];
        let len = name
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        len > 0 && name[len..].starts_with('=')
    };
    let inside = closed && ends_line && !text[one_line..i].lines().skip(1).any(sets_name);
    Some((start, if inside { i } else { one_line }))
}
