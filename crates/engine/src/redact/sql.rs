//! The password a SQL statement sets, in any case: `PASSWORD '…'` (`CREATE USER … WITH PASSWORD '…'`,
//! `ALTER ROLE … PASSWORD '…'`, MySQL's `PASSWORD('…')`), `IDENTIFIED [WITH plugin] BY '…'`, also with
//! a bare word as Oracle writes it, and `SET PASSWORD [FOR user] = '…'`. A string is judged as the value
//! of a password ([`is_secret_value`]), a bare word as after `password=` ([`is_secret_word`]), so `NULL`,
//! a variable (`:'pw'`, `$1`, `%s`), a template, a placeholder and prose stay.

use super::literal::{is_secret_value, is_secret_word, Source};

/// Longest string literal read.
const MAX_STRING: usize = 1024;
/// How far after `SET PASSWORD` its `=` is looked for.
const MAX_SET: usize = 256;

const NAME: &str = "password";

/// Add the passwords that SQL statements in `text` set.
pub(super) fn collect(text: &str, spans: &mut Vec<(usize, usize)>) {
    for at in keywords(text, b"password") {
        let after = at + "password".len();
        let value = skip_blanks(text, after);
        match text.as_bytes().get(value) {
            Some(b'\'' | b'"') => string(text, value, spans),
            Some(b'(') => {
                if matches!(text.as_bytes().get(value + 1), Some(b'\'' | b'"')) {
                    string(text, value + 1, spans);
                }
            }
            _ if word_before(text, at).eq_ignore_ascii_case("set") => set_value(text, after, spans),
            _ => {}
        }
    }
    for at in keywords(text, b"identified") {
        identified_value(text, at + "identified".len(), spans);
    }
}

/// The value of `SET PASSWORD [FOR user] = …` that starts after `PASSWORD`, at `from`.
fn set_value(text: &str, from: usize, spans: &mut Vec<(usize, usize)>) {
    let line = text.as_bytes()[from..]
        .iter()
        .take(MAX_SET)
        .take_while(|b| !matches!(b, b'\n' | b';'))
        .count();
    let Some(eq) = text.as_bytes()[from..from + line]
        .iter()
        .position(|b| *b == b'=')
    else {
        return;
    };
    let value = skip_blanks(text, from + eq + 1);
    if matches!(text.as_bytes().get(value), Some(b'\'' | b'"')) {
        string(text, value, spans);
    }
}

/// The value of `IDENTIFIED [WITH plugin] BY …` that starts after `IDENTIFIED`, at `from`.
fn identified_value(text: &str, from: usize, spans: &mut Vec<(usize, usize)>) {
    let mut at = skip_blanks(text, from);
    if word_at(text, at).eq_ignore_ascii_case("with") {
        at = skip_blanks(text, at + 4);
        let plugin = text.as_bytes()[at..]
            .iter()
            .take(64)
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'\'' | b'"' | b'`'))
            .count();
        at = skip_blanks(text, at + plugin);
    }
    if !word_at(text, at).eq_ignore_ascii_case("by") {
        return;
    }
    let value = skip_blanks(text, at + 2);
    if value == at + 2 {
        return;
    }
    if matches!(text.as_bytes().get(value), Some(b'\'' | b'"')) {
        string(text, value, spans);
        return;
    }
    // Oracle: `IDENTIFIED BY <password>`, not `IDENTIFIED BY PASSWORD '<hash>'` nor `BY VALUES`.
    let len = text.as_bytes()[value..]
        .iter()
        .take(MAX_STRING)
        .take_while(|b| b.is_ascii_graphic() && !b";,)'\"".contains(b))
        .count();
    let word = &text[value..value + len];
    let keyword = ["password", "values"]
        .iter()
        .any(|k| word.eq_ignore_ascii_case(k));
    if len > 0 && !keyword && is_secret_word(NAME, word) {
        spans.push((value, value + len));
    }
}

/// Add the SQL string whose quote is at `at` when it holds a password. `''` (and `\'`) inside it is a quote.
fn string(text: &str, at: usize, spans: &mut Vec<(usize, usize)>) {
    let bytes = text.as_bytes();
    let quote = bytes[at];
    let mut i = at + 1;
    let end = loop {
        match bytes.get(i) {
            None | Some(b'\n') => return,
            _ if i > at + MAX_STRING => return,
            Some(b'\\') => i += 2,
            Some(&b) if b == quote && bytes.get(i + 1) == Some(&quote) => i += 2,
            Some(&b) if b == quote => break i,
            Some(_) => i += 1,
        }
    };
    let value = &text[at + 1..end];
    if !value.is_empty() && is_secret_value(NAME, value, Source::Output) {
        spans.push((at + 1, end));
    }
}

/// Where each whole-word `keyword` (lower case) starts in `text`, in any case.
fn keywords<'a>(text: &'a str, keyword: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    let bytes = text.as_bytes();
    let word = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
    (0..bytes.len().saturating_sub(keyword.len() - 1)).filter(move |&at| {
        bytes[at].eq_ignore_ascii_case(&keyword[0])
            && bytes[at..at + keyword.len()].eq_ignore_ascii_case(keyword)
            && !word(at.checked_sub(1).and_then(|i| bytes.get(i)))
            && !word(bytes.get(at + keyword.len()))
    })
}

/// `at` past blanks on its line.
fn skip_blanks(text: &str, at: usize) -> usize {
    let blanks = text.as_bytes()[at.min(text.len())..]
        .iter()
        .take_while(|b| matches!(b, b' ' | b'\t'))
        .count();
    at + blanks
}

/// The word of letters at `at`.
fn word_at(text: &str, at: usize) -> &str {
    let len = text.as_bytes()[at.min(text.len())..]
        .iter()
        .take_while(|b| b.is_ascii_alphabetic())
        .count();
    &text[at..at + len]
}

/// The word of letters before `at`, past blanks.
fn word_before(text: &str, at: usize) -> &str {
    let before = text[..at].trim_end_matches([' ', '\t']);
    let len = before
        .bytes()
        .rev()
        .take_while(u8::is_ascii_alphabetic)
        .count();
    &before[before.len() - len..]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(text: &str) -> String {
        let mut spans = Vec::new();
        collect(text, &mut spans);
        spans.sort_unstable();
        let mut out = text.to_string();
        for (start, end) in spans.into_iter().rev() {
            out.replace_range(start..end, "#");
        }
        out
    }

    #[test]
    fn passwords_that_statements_set() {
        for (text, want) in [
            ("WITH PASSWORD 'Xk2)9vLq'", "WITH PASSWORD '#'"),
            ("with password\t\"Xk2 9vLq\"", "with password\t\"#\""),
            ("PASSWORD('Xk2)9vLq')", "PASSWORD('#')"),
            ("PASSWORD 'a''b9vLq!'", "PASSWORD '#'"),
            ("PASSWORD 'a\\'b9vLq!'", "PASSWORD '#'"),
            ("identified by 'Xk2)9vLq'", "identified by '#'"),
            (
                "IDENTIFIED WITH 'mysql_native_password' BY 'Xk2)9vLq'",
                "IDENTIFIED WITH 'mysql_native_password' BY '#'",
            ),
            ("IDENTIFIED BY Xk29vLqZ", "IDENTIFIED BY #"),
            (
                "SET PASSWORD FOR u = 'Xk2)9vLq'",
                "SET PASSWORD FOR u = '#'",
            ),
            ("set password='Xk2)9vLq'", "set password='#'"),
        ] {
            assert_eq!(shown(text), want, "{text}");
        }
        for text in [
            "PASSWORD 'Xk2)9vLq",
            "PASSWORD\n'Xk2)9vLq'",
            "XPASSWORD 'Xk2)9vLq'",
            "PASSWORDS 'Xk2)9vLq'",
            "IDENTIFIED BY PASSWORD",
            "IDENTIFIED BY VALUES",
            "IDENTIFIEDBY 'Xk2)9vLq'",
            "IDENTIFIED BYE 'Xk2)9vLq'",
            "IDENTIFIED BY",
            "SET PASSWORD FOR u;\n= 'Xk2)9vLq'",
            "PASSWORD ''",
            "PASSWORD",
            "password\u{e9} 'Xk2)9vLq'",
        ] {
            assert_eq!(shown(text), text, "{text}");
        }
    }

    #[test]
    fn work_is_bounded() {
        let cases = [
            ("", "PASSWORD '", 5_000),
            ("", "IDENTIFIED WITH x BY ", 3_000),
            ("", "SET PASSWORD ", 5_000),
            ("PASSWORD '", "a", 1 << 17),
            ("SET PASSWORD ", "=", 1 << 17),
        ];
        for (prefix, unit, copies) in cases {
            let text = format!("{prefix}{}", unit.repeat(copies));
            assert_eq!(shown(&text), text);
            crate::redact::assert_linear(prefix, unit, copies, |text| {
                let _ = shown(text);
            });
        }
    }
}
