//! Passwords on a command line, as a log, a `set -x` trace, `ps` or a script prints it: the value of a
//! password option after a blank (`--password <value>`; [`super::pairs`] reads `--password=<value>`), and
//! MySQL's `-p<password>`, written together with its option. The value is judged as after a `=`: a string
//! by [`is_secret_value`], a word by [`is_secret_word`], so help text, references and plain words stay.

use super::literal::{is_secret_value, is_secret_word, Source};
use super::names::{naming, Naming};
use super::pairs::string_at;

/// Longest option name read after `--`.
const MAX_FLAG: usize = 64;
/// Longest value without quotes that is read.
const MAX_WORD: usize = 1024;

/// Programs of MySQL and MariaDB that take the password as `-p<password>`. Others read `-p` as a port
/// (`psql`, `ssh`) or another option.
const MYSQL_PROGRAMS: &[&str] = &[
    "mysql",
    "mysqldump",
    "mysqladmin",
    "mysqlimport",
    "mysqlcheck",
    "mysqlshow",
    "mysqlslap",
    "mysqlpump",
    "mariadb",
    "mariadb-dump",
    "mariadb-admin",
    "mariadb-import",
    "mariadb-check",
    "mariadb-show",
    "mariadb-slap",
];

/// Add the passwords given on a command line in `text`.
pub(super) fn collect(text: &str, spans: &mut Vec<(usize, usize)>) {
    for (at, _) in text.match_indices("--") {
        if let Some(value) = option_value(text, at) {
            judge(text, value, spans);
        }
    }
    let names = |needle: &[u8]| {
        text.as_bytes()
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
    };
    if names(b"mysql") || names(b"mariadb") {
        collect_mysql(text, spans);
    }
}

/// Where the value of the password option whose `--` is at `at` starts, when a blank follows its name.
fn option_value(text: &str, at: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let starts_word = at
        .checked_sub(1)
        .is_none_or(|i| bytes[i].is_ascii_whitespace() || b"\"'([".contains(&bytes[i]));
    if !starts_word {
        return None;
    }
    let name_at = at + 2;
    let len = bytes[name_at..]
        .iter()
        .take(MAX_FLAG + 1)
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        .count();
    let name = &text[name_at..name_at + len];
    if len == 0 || len > MAX_FLAG || !name.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        return None;
    }
    let after = name_at + len;
    let blanks = bytes[after..]
        .iter()
        .take_while(|b| matches!(b, b' ' | b'\t'))
        .count();
    let value = after + blanks;
    let next = *bytes.get(value)?;
    if blanks == 0 || next.is_ascii_whitespace() || next == b'-' {
        return None;
    }
    // The letters every password name holds, before the name is read.
    let stems = [b"pass".as_slice(), b"pw", b"senha"];
    let stem = stems.iter().any(|stem| {
        name.as_bytes()
            .windows(stem.len())
            .any(|w| w.eq_ignore_ascii_case(stem))
    });
    (stem && naming(name) == Naming::Password).then_some(value)
}

/// Add each `-p<password>` of a MySQL program ([`MYSQL_PROGRAMS`]): the program stands before it in the
/// same command, on its line, with no `|`, `;` or `&` between them.
fn collect_mysql(text: &str, spans: &mut Vec<(usize, usize)>) {
    let bytes = text.as_bytes();
    let mut mysql = false;
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at].is_ascii_whitespace() {
            mysql &= bytes[at] != b'\n';
            at += 1;
            continue;
        }
        let start = at;
        while at < bytes.len() && !bytes[at].is_ascii_whitespace() {
            at += 1;
        }
        // Words split at ASCII blanks, which no other character's bytes hold.
        let word = &text[start..at];
        let option = word
            .strip_prefix("-p")
            .filter(|v| !v.is_empty() && !v.starts_with('-'));
        if mysql && option.is_some() {
            judge(text, start + 2, spans);
        }
        if word.contains(['|', ';', '&']) {
            mysql = false;
        }
        let program = word.trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | '(' | ')'));
        let base = program.rsplit('/').next().unwrap_or(program);
        mysql |= MYSQL_PROGRAMS.contains(&base);
    }
}

/// Add the value at `at` when it is a password: a string by its text, a word as after `password=`.
fn judge(text: &str, at: usize, spans: &mut Vec<(usize, usize)>) {
    const NAME: &str = "password";
    let quoted = matches!(text.as_bytes().get(at), Some(b'"' | b'\''));
    let (start, end) = match quoted {
        true => match string_at(text, at) {
            Some(string) => string,
            None => return,
        },
        false => (at, word_end(text, at)),
    };
    let value = &text[start..end];
    let secret = match quoted {
        true => is_secret_value(NAME, value, Source::Output),
        false => is_secret_word(NAME, value),
    };
    if !value.is_empty() && secret {
        spans.push((start, end));
    }
}

/// Where a word without quotes at `at` ends: at a blank, a quote or a shell operator.
fn word_end(text: &str, at: usize) -> usize {
    let len = text.as_bytes()[at..]
        .iter()
        .take(MAX_WORD)
        .take_while(|b| !b.is_ascii_whitespace() && !b"\"'`;|&<>".contains(b))
        .count();
    // Cut on a character boundary.
    (at..=at + len)
        .rev()
        .find(|&i| text.is_char_boundary(i))
        .unwrap_or(at)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(text: &str) -> String {
        let mut spans = Vec::new();
        collect(text, &mut spans);
        let mut out = text.to_string();
        for (start, end) in spans.into_iter().rev() {
            out.replace_range(start..end, "#");
        }
        out
    }

    #[test]
    fn password_options_and_mysql_p() {
        for (text, want) in [
            ("a --password Xk2)9vLq b", "a --password # b"),
            ("a --password  \"Xk2 9vLq\" b", "a --password  \"#\" b"),
            ("--passphrase 'hunter2-Blue!'", "--passphrase '#'"),
            ("x --new-password hunter2;", "x --new-password #;"),
            ("mysql -uroot -phunter2 app", "mysql -uroot -p# app"),
            ("\"mysql\" -p'hunter2' app", "\"mysql\" -p'#' app"),
            ("mariadb-dump -phunter2", "mariadb-dump -p#"),
            (
                "MYSQL -phunter2 | mysql -phunter3",
                "MYSQL -phunter2 | mysql -p#",
            ),
        ] {
            assert_eq!(shown(text), want, "{text}");
        }
        for text in [
            "--password-stdin x9",
            "--password-file pw1",
            "--password[=name] pw1",
            "--password -h",
            "--password\nhunter2",
            "x--password hunter2",
            "--password $PW",
            "--password <password>",
            "--keypass hunter2x",
            "psql -phunter2",
            "mysql -u x | psql -phunter2",
            "mysql -u x\npsql -phunter2",
            "mysql -p hunter2",
            "mysql -P3306",
            "mysql -p-",
        ] {
            assert_eq!(shown(text), text, "{text}");
        }
        // A word past the longest read is cut on a character boundary.
        let wide = format!("--password {}", "\u{20ac}".repeat(400));
        assert_eq!(shown(&wide), wide);
    }

    #[test]
    fn work_is_bounded() {
        let cases = [
            ("", "-- --a --password x --pass ", 2_000),
            // One line: each `-p` looks back for its program within the line.
            ("mysql ", " -px", 20_000),
            ("--password ", "a", 1 << 17),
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
