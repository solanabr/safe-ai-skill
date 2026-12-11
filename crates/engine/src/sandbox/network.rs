//! What a client prints where the network of Claude Code's sandbox stopped it, for the sentence after a failure
//! ([`super::failure`]).
//!
//! A sandboxed command reaches the network only through the sandbox's proxy, so a client that looks a host up by
//! itself, as database clients do, finds none ([`not_found`]). On Linux and WSL2 every sandboxed
//! command has a network of its own as well. Its `localhost` is neither the one of another command nor the
//! machine's, so a server that another command started, or one outside, refuses the connection
//! ([`refused_here`]). Their own words say so.

/// What a client prints where nothing took its connection, in lowercase: node's `ECONNREFUSED`, "Connection
/// refused" (curl 7, psql, redis-cli, wget, Go, Python), curl 8's "Couldn't connect to server", a browser's, the
/// Solana CLI's and reqwest's, Prisma's P1001, the MySQL and MariaDB clients' 2003, asyncpg's and `pg_isready`'s.
const REFUSED: &[&str] = &[
    "econnrefused",
    "connection refused",
    "couldn't connect to server",
    "err_connection_refused",
    "error sending request for url (",
    "can't reach database server at",
    "can't connect to mysql server on",
    "can't connect to server on",
    "connect call failed (",
    " - no response",
];

/// What node prints where `localhost`, which has two addresses, refused on both, without naming them.
const BOTH_REFUSED: &str = "aggregateerror [econnrefused]";

/// What node-fetch, which web3.js 1.x takes, prints after the URL: with no reason, for the refusal above.
const NODE_FETCH: &str = "failed, reason:";

/// A name that ends where a word does.
const WORD: &str = "";

/// What a client prints when it found no host, in lowercase, before the name it looked up, and what ends a
/// quoted name: node's (MongoDB's `querySrv` too, also where no name server answered), libpq's (psql, psycopg),
/// the MySQL and MariaDB clients' and Prisma's P1001. Go's has a form of its own ([`go_lookups`]).
const NOT_FOUND: &[(&str, &str)] = &[
    ("getaddrinfo enotfound ", WORD),
    ("getaddrinfo eai_again ", WORD),
    ("querysrv enotfound ", WORD),
    ("querysrv econnrefused ", WORD),
    ("querysrv etimeout ", WORD),
    ("could not translate host name \"", "\""),
    ("unknown mysql server host '", "'"),
    ("unknown server host '", "'"),
    ("can't reach database server at `", "`"),
];

/// Where names are found only inside a network of their own, and not outside the sandbox either: Docker's and
/// hosting platforms' (`host.docker.internal`, `*.railway.internal`), and Kubernetes'.
const PRIVATE: &[&str] = &[".internal", ".cluster.local"];

/// The names and addresses of this machine.
const LOOPBACK: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "127.0.0.1",
    "127.0.1.1",
    "::1",
    "0.0.0.0",
];

/// Whether `output` (in lowercase) shows a connection to this machine that nothing took: a line that says so and
/// names one of its addresses, or the line under it, indented, does (psql before 14).
pub(super) fn refused_here(output: &str) -> bool {
    let mut lines = output.lines().peekable();
    while let Some(line) = lines.next() {
        let refused =
            REFUSED.iter().any(|sign| line.contains(sign)) || line.trim_end().ends_with(NODE_FETCH);
        let under = lines.peek().filter(|next| next.starts_with([' ', '\t']));
        let here = names_loopback(line) || under.is_some_and(|next| names_loopback(next));
        // Go asked a name server at an address of this machine: `lookup x on 127.0.0.53:53: … connection refused`.
        let name_server = go_lookups(line).any(|(_, server)| server);
        if refused && here && !name_server {
            return true;
        }
    }
    output.contains(BOTH_REFUSED)
}

/// Whether `output` (in lowercase) shows a client that looked up a host by itself and found none. Only a name
/// with a dot counts: one without (`db`, `postgres`) is a service's in Docker Compose, found nowhere else.
pub(super) fn not_found(output: &str) -> bool {
    let quoted = NOT_FOUND.iter().flat_map(|(sign, end)| {
        output.match_indices(sign).filter_map(move |(at, _)| {
            let rest = &output[at + sign.len()..];
            match *end {
                WORD => rest.split(ends_a_name).next(),
                end => rest.split(end).next(),
            }
        })
    });
    let mut names = quoted.chain(go_lookups(output).map(|(name, _)| name));
    names.any(|name| {
        let name = name
            .split(':')
            .next()
            .unwrap_or_default()
            .trim_end_matches('.');
        let private = PRIVATE.iter().any(|suffix| name.ends_with(suffix));
        name.contains('.') && !private && !names_loopback(name)
    })
}

/// The names in Go's failures to look a host up, and whether each names the name server it asked:
/// `lookup db.example.com on 127.0.0.53:53: no such host`, `lookup db.example.com: no such host`.
fn go_lookups(text: &str) -> impl Iterator<Item = (&str, bool)> {
    text.match_indices("lookup ").filter_map(|(at, sign)| {
        let rest = &text[at + sign.len()..];
        let (name, after) = rest.split_at(rest.find([' ', ':'])?);
        let server = after.starts_with(" on ");
        (server || after.starts_with(": ")).then_some((name, server))
    })
}

/// Whether `c` ends a name that a client prints unquoted.
fn ends_a_name(c: char) -> bool {
    c.is_whitespace() || matches!(c, ',' | '\'' | '"' | ')')
}

/// Whether `text` names this machine: [`LOOPBACK`] as a word of its own, not part of a longer name or address
/// (`fe80::1`, `127.0.0.10`, `mylocalhost`, `localhost.example.com`), also after a color code.
fn names_loopback(text: &str) -> bool {
    LOOPBACK.iter().any(|name| {
        text.match_indices(name).any(|(at, _)| {
            let before = without_color(&text[..at]).chars().next_back();
            let mut after = text[at + name.len()..].chars();
            let word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
            // A name under `localhost` is this machine too: `app.localhost`.
            let address = name.starts_with(|c: char| c.is_ascii_digit());
            let joined_before = |c: char| word(c) || (address && c == '.');
            let alone_before = before.is_none_or(|c| !joined_before(c));
            let alone_after = match after.next() {
                Some('.') => !after.next().is_some_and(|c| c.is_ascii_alphanumeric()),
                Some(c) => !word(c),
                None => true,
            };
            alone_before && alone_after
        })
    })
}

/// `text` without the color code at its end (`\x1b[33m`).
fn without_color(text: &str) -> &str {
    let code = text.strip_suffix('m').and_then(|body| {
        let at = body.rfind("\x1b[")?;
        let numbers = body[at + 2..]
            .chars()
            .all(|c| c.is_ascii_digit() || c == ';');
        numbers.then_some(at)
    });
    code.map_or(text, |at| &text[..at])
}
