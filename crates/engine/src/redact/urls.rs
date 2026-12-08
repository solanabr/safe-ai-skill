//! Credentials inside URLs and connection strings: the password of `user:password@host`, a token in its
//! place, the value of a parameter (`?api-key=…`, `;Password=…`) and a key in the path.

use super::literal::{is_dummy, is_identifier, is_placeholder_value, is_secret_value};
use super::literal::{looks_like_secret, Source};
use super::names::{naming, Naming};

/// Whether `value` is a URL (`https://…`).
pub(super) fn is_url(value: &str) -> bool {
    value.split_once("://").is_some_and(|(scheme, _)| {
        let letter = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-');
        scheme.starts_with(|c: char| c.is_ascii_alphabetic()) && scheme.bytes().all(letter)
    })
}

/// Whether a URL starts at `at`, or after the quote there.
pub(super) fn starts_url(text: &str, at: usize) -> bool {
    let scheme = text[at..].trim_start_matches(['"', '\'', '`']);
    let letters = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-');
    let len = scheme
        .as_bytes()
        .iter()
        .take(24)
        .take_while(|b| letters(b))
        .count();
    len > 0 && scheme[len..].starts_with("://")
}

/// The URL that starts at `at`, or after the quote there, as far as it goes.
pub(super) fn url_at(text: &str, at: usize) -> Option<&str> {
    let quote = text[at..].len() - text[at..].trim_start_matches(['"', '\'', '`']).len();
    let start = at + quote;
    starts_url(text, at).then(|| &text[start..url_stop(text, start, b"")])
}

/// How much of a URL is read for its user and password.
const MAX_URL: usize = 4096;

/// The first of `stops`, a blank or a quote at or after `from`, or the end of what is read.
fn url_stop(text: &str, from: usize, stops: &[u8]) -> usize {
    let rest = text.as_bytes()[from..].iter().take(MAX_URL);
    let inside = |b: &&u8| !(b.is_ascii_whitespace() || b"'\"<>`".contains(b) || stops.contains(b));
    let end = from + rest.take_while(inside).count();
    (end..text.len())
        .find(|at| text.is_char_boundary(*at))
        .unwrap_or(text.len())
}

/// The end of the part of the URL at `from` that names the user and the host: where its path, query or
/// parameters start. A password can hold a `/`: past one, an `@` still ends it when what comes before
/// is no host with a port.
fn authority_end(text: &str, from: usize) -> usize {
    let first = url_stop(text, from, b"/?#;");
    let host = &text[from..first];
    let port = |rest: &str| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    let opened = !host.contains('@')
        && !text[first..].starts_with("//")
        && host.split_once(':').is_some_and(|(_, rest)| !port(rest));
    if !opened {
        return first;
    }
    let url = &text[from..url_stop(text, from, b"")];
    match url.rfind('@') {
        Some(at) => url_stop(text, from + at, b"/?#;"),
        None => first,
    }
}

/// Whether the password of a URL is none: a placeholder, the word templates write (`user:password@`),
/// the user's name again on this machine or a container (`postgres:postgres@localhost`), or, with
/// `code`, what code fills in (`{key}`, `${key}`, `$(…)`) and the words of an example (`a:b@`,
/// `user:pass@`, `user:mypassword@`, `:key_1234@`).
fn is_stand_in(user: &str, password: &str, host: &str, code: bool) -> bool {
    let shown = || {
        let word = password.bytes().all(|b| b.is_ascii_alphabetic());
        let lower = password.to_ascii_lowercase();
        password.len() <= 3
            || is_dummy(password)
            || (word && ["pass", "pwd"].iter().any(|part| lower.contains(part)))
    };
    let filled = ["{", "${", "$("]
        .iter()
        .any(|open| password.starts_with(open));
    let name = host.split([':', '/']).next().unwrap_or(host);
    let near = !name.contains('.') || name.starts_with("127.");
    (code && (filled || shown()))
        || (!password.starts_with('$') && is_placeholder_value(password))
        || password.eq_ignore_ascii_case("password")
        || (near && is_dummy(password) && (user == password || name == "localhost"))
}

/// Add the password or the token of every URL in `text`.
pub(super) fn collect_userinfo(text: &str, code: bool, spans: &mut Vec<(usize, usize)>) {
    for (at, _) in text.match_indices("://") {
        let from = at + 3;
        let authority = &text[from..authority_end(text, from)];
        let Some((info, host)) = authority.rsplit_once('@') else {
            continue;
        };
        match info.split_once(':') {
            Some((user, password)) if !password.is_empty() => {
                if !is_stand_in(user, password, host, code) {
                    let start = from + user.len() + 1;
                    spans.push((start, start + password.len()));
                }
            }
            Some(_) => {}
            None if looks_like_secret(info) => spans.push((from, from + info.len())),
            None => {}
        }
    }
}

/// How far back from an `=` the name of a parameter is read.
const MAX_NAME: usize = 64;

/// What comes before a parameter of a URL or an ADO connection string.
pub(super) const URL: &[u8] = b"?&;";
/// What comes before one in a value of its own (`host=db password=…`, `cache:6379,password=…`).
const VALUE: &[u8] = b"?&;, \t\n#";

/// Add the values of the credential parameters in `text`: `name=value` after one of `separators`, up to
/// the next.
pub(super) fn collect_parameters(text: &str, separators: &[u8], spans: &mut Vec<(usize, usize)>) {
    let bytes = text.as_bytes();
    for (eq, _) in text.match_indices('=') {
        let in_name = |b: &&u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.');
        let len = bytes[..eq]
            .iter()
            .rev()
            .take(MAX_NAME)
            .take_while(in_name)
            .count();
        let start = eq - len;
        let opens = match start.checked_sub(1).map(|at| bytes[at]) {
            Some(before) => separators.contains(&before),
            None => separators == VALUE,
        };
        let name = &text[start..eq];
        // `x&&token=b`, `;this.token=b`
        let code =
            text[..start].ends_with("&&") || (text[..start].ends_with(';') && name.contains('.'));
        if len == 0 || !opens || code || naming(name) == Naming::Public {
            continue;
        }
        let value = &text[eq + 1..];
        let mut end = value
            .find(|c: char| c.is_whitespace() || "&;\"'<>`)".contains(c))
            .unwrap_or(value.len());
        // `password=abc,ssl=True`
        if let Some(comma) = value[..end].find(',') {
            let next = value[comma + 1..end].split('=').next().unwrap_or_default();
            if next.len() < end - comma - 1 && next.bytes().all(|b| b.is_ascii_alphanumeric()) {
                end = comma;
            }
        }
        if is_secret_parameter(name, &value[..end]) {
            spans.push((eq + 1, eq + 1 + end));
        }
    }
}

/// Whether the value of a URL's or connection string's parameter is a secret. The name of one is
/// enough, but for a test value and one of under three characters.
fn is_secret_parameter(name: &str, value: &str) -> bool {
    let filled = value.starts_with(['{', '$', '<', '%', '[']);
    let source = match naming(name) >= Naming::Secret {
        true => Source::EnvFile,
        false => Source::Output,
    };
    !filled && value.len() >= 3 && !is_dummy(value) && is_secret_value(name, value, source)
}

/// Whether a segment of a URL's path is a hex key: at least [`HEX_KEY_MIN`] hex digits, letters and
/// digits both. QuickNode, Ankr, GetBlock and Chainstack put one in the path, and one can read as
/// words by chance (`abcdef0123456789…`), which the random-token test then lets through.
fn is_hex_key(segment: &str) -> bool {
    segment.len() >= HEX_KEY_MIN
        && segment.bytes().all(|b| b.is_ascii_hexdigit())
        && segment.bytes().any(|b| b.is_ascii_digit())
        && segment.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Shortest hex key in a path ([`is_hex_key`]): the providers' are 32, 40 or 64 digits.
const HEX_KEY_MIN: usize = 32;

/// Hosts that serve public content by its address, and their subdomains: a hash, a transaction id
/// or a file id in the path is no key there (`raw.githubusercontent.com/<org>/<repo>/<sha>/…`,
/// `arweave.net/<txid>`, `<name>.mypinata.cloud/ipfs/<cid>`).
const PUBLIC_CONTENT_HOSTS: &[&str] = &[
    "github.com",
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
    "arweave.net",
    "ar-io.dev",
    "ipfs.io",
    "dweb.link",
    "cloudflare-ipfs.com",
    "gateway.pinata.cloud",
    "mypinata.cloud",
    "nftstorage.link",
    "w3s.link",
    "explorer.solana.com",
    "solscan.io",
    "solana.fm",
    "figma.com",
    "drive.google.com",
    "docs.google.com",
    "youtube.com",
    "youtu.be",
    "npmjs.com",
    "registry.npmjs.org",
    "unpkg.com",
    "cdn.jsdelivr.net",
    "crates.io",
    "docs.rs",
];

/// Path words after which a segment is a public id: a content address, a transaction, an account, a
/// commit (`/ipfs/<cid>`, `/tx/<signature>`, `/commit/<sha>`), on any host.
const PUBLIC_ID_WORDS: &[&str] = &[
    "ipfs", "ipns", "tx", "address", "account", "block", "commit", "blob", "tree",
];

/// Whether `authority` (`user:pass@host:port`) names one of the [`PUBLIC_CONTENT_HOSTS`].
fn is_public_content_host(authority: &str) -> bool {
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    PUBLIC_CONTENT_HOSTS
        .iter()
        .any(|public| host == *public || host.ends_with(&format!(".{public}")))
}

/// Whether a segment of a URL's path is a file name: it has an extension.
fn is_file_name(segment: &str) -> bool {
    segment.rsplit_once('.').is_some_and(|(_, extension)| {
        (1..=5).contains(&extension.len()) && extension.bytes().all(|b| b.is_ascii_lowercase())
    })
}

/// Whether a segment of a URL's path looks like a key: a hex key, secret material
/// ([`looks_like_secret`]), or 16 characters or more that are neither a name nor words.
fn is_path_key(segment: &str) -> bool {
    is_hex_key(segment)
        || looks_like_secret(segment)
        || (segment.len() >= 16
            && !is_identifier(segment)
            && !super::literal::is_word_like(segment))
}

/// Add the keys in the path of the URL that fills `text[vs..ve]`: its segments that look like one
/// ([`is_path_key`]: `/v2/<key>`, `/<token>/`, a hex key). A content address is none: on a
/// [public content host](PUBLIC_CONTENT_HOSTS), after a [public id word](PUBLIC_ID_WORDS), or as
/// a folder with a file below it (`/assets/<hash>/app.js`).
pub(super) fn collect_path_keys(
    text: &str,
    (vs, ve): (usize, usize),
    spans: &mut Vec<(usize, usize)>,
) {
    let Some((scheme, _)) = text[vs..ve].split_once("://") else {
        return;
    };
    let host = vs + scheme.len() + 3;
    let path = authority_end(text, host).min(ve);
    if is_public_content_host(&text[host..path]) {
        return;
    }
    let end = text[path..ve].find(['?', '#']).map_or(ve, |at| path + at);
    let mut segments = Vec::new();
    let mut at = path;
    for segment in text[path..end].split('/') {
        segments.push((at, segment));
        at += segment.len() + 1;
    }
    for (i, &(at, segment)) in segments.iter().enumerate() {
        let after_id_word = i.checked_sub(1).is_some_and(|before| {
            PUBLIC_ID_WORDS.contains(&segments[before].1.to_ascii_lowercase().as_str())
        });
        let folder_of_file = segments[i + 1..].iter().any(|(_, s)| is_file_name(s));
        if !is_file_name(segment) && !after_id_word && !folder_of_file && is_path_key(segment) {
            spans.push((at, at + segment.len()));
        }
    }
}

/// Whether `value`, a URL or a connection string, has a credential in it: a user's password, a
/// key in a parameter, or a key in the path ([`collect_path_keys`]).
pub(crate) fn holds_credential(value: &str) -> bool {
    let mut spans = Vec::new();
    collect_userinfo(value, false, &mut spans);
    collect_parameters(value, VALUE, &mut spans);
    if is_url(value) {
        collect_path_keys(value, (0, value.len()), &mut spans);
    }
    !spans.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(text: &str) -> String {
        let mut spans = Vec::new();
        collect_userinfo(text, false, &mut spans);
        collect_parameters(text, VALUE, &mut spans);
        spans.sort_unstable();
        spans.dedup();
        let mut out = text.to_string();
        for (start, end) in spans.into_iter().rev() {
            out.replace_range(start..end, "#");
        }
        out
    }

    #[test]
    fn credentials_in_urls_and_connection_strings() {
        let uuid = "3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f";
        let token = "q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee";
        for (text, want) in [
            (
                format!("https://mainnet.helius-rpc.com?api-key={uuid}"),
                "https://mainnet.helius-rpc.com?api-key=#",
            ),
            (
                format!("wss://mainnet.helius-rpc.com/?api-key={uuid}&x=1"),
                "wss://mainnet.helius-rpc.com/?api-key=#&x=1",
            ),
            (
                format!("https://rpc.example.com/v1?key={token}"),
                "https://rpc.example.com/v1?key=#",
            ),
            (
                format!("https://rpc.example.com/v1?auth={token}"),
                "https://rpc.example.com/v1?auth=#",
            ),
            (
                "postgres://app:hunter2-Blue!@db:5432/app".into(),
                "postgres://app:#@db:5432/app",
            ),
            (
                "postgres://app:pA/ss9w@db.example.net/app".into(),
                "postgres://app:#@db.example.net/app",
            ),
            (
                "redis://:hunter2@cache:6379/0".into(),
                "redis://:#@cache:6379/0",
            ),
            (
                "postgresql://db/app?user=app&password=hunter2-Blue!".into(),
                "postgresql://db/app?user=app&password=#",
            ),
            (
                "sqlserver://db:1433;database=app;user=sa;password=hunter2-Blue!;encrypt=true"
                    .into(),
                "sqlserver://db:1433;database=app;user=sa;password=#;encrypt=true",
            ),
            (
                "Server=db;Database=app;User ID=sa;Password=hunter2-Blue!;Encrypt=True".into(),
                "Server=db;Database=app;User ID=sa;Password=#;Encrypt=True",
            ),
            (
                "host=db user=app password=hunter2-Blue! dbname=app".into(),
                "host=db user=app password=# dbname=app",
            ),
            (
                "cache:6379,password=hunter2x,ssl=True".into(),
                "cache:6379,password=#,ssl=True",
            ),
            (
                format!("https://{token}@dev.azure.com/acme/_git/app"),
                "https://#@dev.azure.com/acme/_git/app",
            ),
            (
                "https://9f86d081884c7d659a2feaa0c55ad015@o123.ingest.sentry.io/45".into(),
                "https://#@o123.ingest.sentry.io/45",
            ),
        ] {
            assert_eq!(shown(&text), want, "{text}");
            assert!(holds_credential(&text), "{text}");
        }
        // A hex key in the path, also one that reads as words.
        for text in [
            "https://x.solana-mainnet.quiknode.pro/abcdef0123456789abcdef0123456789/",
            "https://go.getblock.io/4e8f2a9c1b7d4e6f8a0c2b5d7e9f1a3c",
            "https://rpc.ankr.com/solana/0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0",
        ] {
            assert!(holds_credential(text), "{text}");
        }
    }

    #[test]
    fn urls_without_credentials() {
        for text in [
            "https://api.devnet.solana.com",
            "https://example.com/?ref=abc&page=2#top",
            "postgres://user:password@localhost:5432/app",
            "postgres://postgres:postgres@localhost:5432/app",
            "postgres://app:secret@localhost/app",
            "https://mainnet.helius-rpc.com/?api-key=YOUR_API_KEY",
            "https://mainnet.helius-rpc.com/?api-key=<API_KEY>",
            "https://api.example.com/v1?api_key={key}&limit=10",
            "https://api.example.com/v1?token=So11111111111111111111111111111111111111112",
            "https://api.example.com/v1?key=orders&next_page_token=q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee",
            "https://github.com/acme/solana-vault-program",
            "ssh://git@github.com/acme/app.git",
            "https://api.example.com:8080/users/@me",
            "file:./dev.db",
            "https://rpc.ankr.com/solana",
            "https://example.com/v1/solana/rpc",
            "https://example.com/deadbeefcafe0123456789",
        ] {
            assert_eq!(shown(text), text);
            assert!(!holds_credential(text), "{text}");
        }
    }
}
