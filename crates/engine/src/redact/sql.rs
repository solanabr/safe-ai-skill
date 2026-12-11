//! The password a SQL statement sets, in any case: `PASSWORD '…'` (`CREATE USER … WITH PASSWORD '…'`,
//! `ALTER ROLE … PASSWORD '…'`, MySQL's `PASSWORD('…')`), `IDENTIFIED [WITH plugin] BY '…'`, also with
//! a bare word as Oracle writes it, and `SET PASSWORD [FOR user] = '…'`, each in a statement that sets a
//! password ([`collect`]). A string is judged as the value of a password ([`is_secret_value`]), a bare word
//! as after `password=` ([`is_secret_word`]), so `NULL`, a variable (`:'pw'`, `$1`, `%s`), a template, a
//! placeholder, prose and the word `password` in code stay.

use super::literal::{is_secret_value, is_secret_word, Source};

/// Longest string literal read.
const MAX_STRING: usize = 1024;
/// How far after `SET PASSWORD` its `=` is looked for.
const MAX_SET: usize = 256;

const NAME: &str = "password";

/// How far back a statement is read for the words that make it one that sets a password.
const MAX_STATEMENT: usize = 512;

/// Add the passwords that SQL statements in `text` set. A keyword counts as a bare word, after a blank or
/// at the start, in a statement that sets a password ([`sets_password`]); `PASSWORD` takes its string after
/// a blank (`PASSWORD 'x'`) or in its call (`PASSWORD('x')`). So `'password': 'x'`, `("password",)` and
/// `cfg['password']` in code are no SQL.
pub(super) fn collect(text: &str, spans: &mut Vec<(usize, usize)>) {
    let bytes = text.as_bytes();
    for at in keywords(text, b"password").filter(|&at| is_bare(bytes, at)) {
        let after = at + "password".len();
        let value = skip_blanks(text, after);
        let quote = |i: usize| matches!(bytes.get(i), Some(b'\'' | b'"'));
        if quote(value) && value > after {
            if sets_password(text, at) {
                string(text, value, spans);
            }
        } else if value == after && bytes.get(value) == Some(&b'(') && quote(value + 1) {
            if sets_password(text, at) {
                string(text, value + 1, spans);
            }
        } else if word_before(text, at).eq_ignore_ascii_case("set") {
            set_value(text, after, spans);
        }
    }
    for at in keywords(text, b"identified").filter(|&at| is_bare(bytes, at)) {
        let next = word_at(text, skip_blanks(text, at + "identified".len()));
        let by = ["by", "with"].iter().any(|w| next.eq_ignore_ascii_case(w));
        if by && sets_password(text, at) {
            identified_value(text, at + "identified".len(), spans);
        }
    }
}

/// Whether the keyword at `at` stands alone: at the start or after a blank, not after a quote or a word.
fn is_bare(bytes: &[u8], at: usize) -> bool {
    at.checked_sub(1)
        .is_none_or(|before| bytes[before].is_ascii_whitespace())
}

/// Whether the statement before the keyword at `at` (back to a `;` or a blank line, at most
/// [`MAX_STATEMENT`] bytes) is one that sets a password: `CREATE` or `ALTER` with `USER`, `ROLE` or `LOGIN`,
/// a `GRANT` (MySQL's `GRANT … IDENTIFIED BY`), or `SET PASSWORD`.
fn sets_password(text: &str, at: usize) -> bool {
    let from = (at.saturating_sub(MAX_STATEMENT)..=at)
        .find(|&i| text.is_char_boundary(i))
        .unwrap_or(at);
    let before = &text[from..at];
    let statement = before.rsplit(';').next().unwrap_or(before);
    let statement = statement.rsplit("\n\n").next().unwrap_or(statement);
    let words: Vec<String> = statement
        .split(|c: char| !c.is_ascii_alphabetic())
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    let has = |list: &[&str]| words.iter().any(|w| list.contains(&w.as_str()));
    let set_password = words.last().is_some_and(|w| w == "set")
        || words
            .windows(2)
            .any(|w| w[0] == "set" && w[1] == "password");
    (has(&["create", "alter"]) && has(&["user", "role", "login"]))
        || has(&["grant"])
        || set_password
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
    // The string ends a word: what follows it ends the value (`'x';`, `'x' VALID UNTIL`, `'x'"` in `-c "…"`).
    let ends = bytes
        .get(end + 1)
        .is_none_or(|b| b.is_ascii_whitespace() || b";,)\\\"'".contains(b));
    let value = &text[at + 1..end];
    if ends && !value.is_empty() && is_secret_value(NAME, value, Source::Output) {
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
            (
                "ALTER USER u WITH PASSWORD 'Xk2)9vLq'",
                "ALTER USER u WITH PASSWORD '#'",
            ),
            (
                "create role r with login password\t\"Xk2 9vLq\"",
                "create role r with login password\t\"#\"",
            ),
            (
                "CREATE USER u\n  WITH PASSWORD 'Xk2)9vLq';",
                "CREATE USER u\n  WITH PASSWORD '#';",
            ),
            (
                "SET PASSWORD = PASSWORD('Xk2)9vLq')",
                "SET PASSWORD = PASSWORD('#')",
            ),
            (
                "ALTER USER u PASSWORD 'a''b9vLq!'",
                "ALTER USER u PASSWORD '#'",
            ),
            (
                "ALTER USER u PASSWORD 'a\\'b9vLq!'",
                "ALTER USER u PASSWORD '#'",
            ),
            (
                "alter user u identified by 'Xk2)9vLq'",
                "alter user u identified by '#'",
            ),
            (
                "CREATE USER u IDENTIFIED WITH 'mysql_native_password' BY 'Xk2)9vLq'",
                "CREATE USER u IDENTIFIED WITH 'mysql_native_password' BY '#'",
            ),
            (
                "GRANT ALL TO u IDENTIFIED BY 'Xk2)9vLq'",
                "GRANT ALL TO u IDENTIFIED BY '#'",
            ),
            (
                "CREATE USER u IDENTIFIED BY Xk29vLqZ",
                "CREATE USER u IDENTIFIED BY #",
            ),
            (
                "SET PASSWORD FOR u = 'Xk2)9vLq'",
                "SET PASSWORD FOR u = '#'",
            ),
            ("set password='Xk2)9vLq'", "set password='#'"),
        ] {
            assert_eq!(shown(text), want, "{text}");
        }
        for text in [
            // No statement that sets a password.
            "WITH PASSWORD 'Xk2)9vLq'",
            "your password 'Xk2)9vLq' is stored",
            "identified by 'Xk2)9vLq'",
            "CREATE USER u;\nWITH PASSWORD 'Xk2)9vLq'",
            "CREATE USER u\n\nWITH PASSWORD 'Xk2)9vLq'",
            // The keyword glued to a quote or a word, or a quote glued to the string's end.
            "ALTER USER u PASSWORD'Xk2)9vLq'",
            "ALTER USER u SET opts.password 'Xk2)9vLq'",
            "ALTER USER u SET (password 'Xk2)9vLq')",
            "ALTER USER u 'password' 'Xk2)9vLq'",
            "ALTER USER u PASSWORD 'Xk2)9vLq'x",
            "ALTER USER u PASSWORD 'Xk2)9vLq",
            "ALTER USER u PASSWORD\n'Xk2)9vLq'",
            "ALTER USER u XPASSWORD 'Xk2)9vLq'",
            "ALTER USER u PASSWORDS 'Xk2)9vLq'",
            "ALTER USER u PASSWORD ''",
            "ALTER USER u PASSWORD",
            "ALTER USER u password\u{e9} 'Xk2)9vLq'",
            "ALTER USER u IDENTIFIED BY PASSWORD",
            "ALTER USER u IDENTIFIED BY VALUES",
            "ALTER USER u IDENTIFIEDBY 'Xk2)9vLq'",
            "ALTER USER u IDENTIFIED BYE 'Xk2)9vLq'",
            "ALTER USER u IDENTIFIED BY",
            "SET PASSWORD FOR u;\n= 'Xk2)9vLq'",
            // Code.
            "d2 = {'password': os.environ['APP_URL'], 'a': 'b'}",
            "  password=cfg['password'],\n)\nrequests.post('https://api.example.com/x'",
            "gone(r, (\"password\",), cmd=\"kubectl get secret x -o yaml\")",
            "'password_field': 'password', || gone: 'password'",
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
