//! A secret that an interpreter one-liner or httpie (`http`, `xh`) sends, judged as the plain
//! `curl` request that sends it: the key of a wallet is denied in any part of a request, another
//! secret-named variable in a body asks, and one in a header, the URL or the credentials is how a
//! service is called. A variable the line copies a secret into counts as that secret
//! (`K=$API_KEY node -e …`). A request whose every destination is this machine has no opinion.

use super::{code_hosts, parse_bare, parse_url, positionals};
use crate::context::shell::{self, Parsed};
use crate::gate::Verdict;
use crate::gates::creddump::{self, Head};
use crate::gates::envread;
use crate::gates::secrets::{self, SentEnvironment};
use crate::redact;

/// The verdict for what the interpreters and httpie commands of `command` send.
pub(super) fn decide(command: &str) -> Option<Verdict> {
    let parsed = shell::parse(command);
    let renamed = renamed(command);
    let mut verdicts = Vec::new();
    for cmd in &parsed.commands {
        let program = cmd.program();
        let verdict = match program.as_str() {
            "http" | "https" | "xh" | "xhs" | "httpie" => {
                let words: Vec<&str> = cmd.words.iter().skip(1).map(|w| w.text.as_str()).collect();
                httpie(&words, &renamed)
            }
            _ => interpreter(cmd, &parsed, &renamed),
        };
        verdicts.push(verdict);
    }
    super::strictest(verdicts)
}

/// The variables the line copies a secret-named variable into (`t=$API_KEY;`, `export K=$X`,
/// `K=$X node …`, `env K=$X node …`), each with the name of the secret, also through another copy.
fn renamed(command: &str) -> Vec<(String, String)> {
    const DECLARES: &[&str] = &["export", "declare", "local", "readonly", "typeset"];
    let mut out: Vec<(String, String)> = Vec::new();
    for stage in creddump::split_statements(command).into_iter().flatten() {
        let words = creddump::raw_words(Head::of(&stage).command);
        let mut words = words.iter().map(String::as_str).peekable();
        words.next_if_eq(&"env");
        let mut set = Vec::new();
        while let Some(assigned) = words.peek().and_then(|word| creddump::assignment(word)) {
            set.push(assigned);
            words.next();
        }
        if words.next_if(|word| DECLARES.contains(word)).is_some() {
            set.extend(words.filter_map(creddump::assignment));
        }
        for (name, value) in set {
            let source = secrets::expanded_names(value).into_iter().find_map(|held| {
                let copied = out.iter().find(|(n, _)| n == held).map(|(_, s)| s.clone());
                copied.or_else(|| is_secret(held).then(|| held.to_string()))
            });
            out.retain(|(n, _)| n != name);
            out.extend(source.map(|source| (name.to_string(), source)));
        }
    }
    out
}

/// Whether `name` holds a secret: by its name or its value ([`envread::is_secret_variable`]), or as
/// the key of a wallet.
fn is_secret(name: &str) -> bool {
    envread::is_secret_variable(name) || is_wallet(name)
}

/// Whether `name` is that of the key of a wallet, which no service takes.
fn is_wallet(name: &str) -> bool {
    redact::names_wallet_key(name) && redact::names_no_account(name)
}

/// The secret a variable holds: its own name, or the one the line copies into it.
fn source<'a>(name: &'a str, renamed: &'a [(String, String)]) -> &'a str {
    let copied = renamed.iter().find(|(n, _)| n == name);
    copied.map_or(name, |(_, source)| source.as_str())
}

/// Where a request goes, for a reason: the first host that is not this machine, or "an
/// unrecognized endpoint" when it names none; `None` when every host it names is this machine.
fn target(hosts: Vec<String>) -> Option<String> {
    if hosts.is_empty() {
        return Some("an unrecognized endpoint".to_string());
    }
    let away = hosts.into_iter().find(|h| !envread::is_this_machine(h))?;
    Some(format!("`{away}`"))
}

/// What interpreter code sends of its environment ([`secrets::code_sends_environment`]).
fn interpreter(
    cmd: &shell::SimpleCommand,
    parsed: &Parsed,
    renamed: &[(String, String)],
) -> Option<Verdict> {
    let at = shell::interpreter_at(&cmd.words)?;
    let code: Vec<&str> = cmd
        .words
        .iter()
        .skip(at + 1)
        .map(|w| w.text.as_str())
        .collect();
    let code = code
        .into_iter()
        .chain(parsed.stdin_code.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join("\n");
    if !envread::code_reaches_network(&code) {
        return None;
    }
    let sent = secrets::code_sends_environment(cmd, &parsed.stdin_code, renamed)?;
    let target = target(code_hosts(&code).collect())?;
    let program = shell::base_name(&cmd.words.get(at)?.text);
    Some(match sent {
        SentEnvironment::Wallet(name) => envread::wallet_to_network(&name),
        SentEnvironment::Secret(name) => Verdict::Ask(format!(
            "Outbound request to {target} from `{program}` code sends `${name}` — approve only \
             if that should leave this machine"
        )),
        SentEnvironment::All => Verdict::Ask(format!(
            "Outbound request to {target} from `{program}` code sends all of the environment — \
             approve only if the whole environment should leave this machine"
        )),
    })
}

/// httpie's and xh's options that take a value.
const HTTPIE_VALUES: &[&str] = &[
    "-a",
    "--auth",
    "-A",
    "--auth-type",
    "-o",
    "--output",
    "-p",
    "--print",
    "-s",
    "--style",
    "--session",
    "--session-read-only",
    "--raw",
    "--cert",
    "--cert-key",
    "--verify",
    "--proxy",
    "--timeout",
    "--max-redirects",
    "--ssl",
    "--ciphers",
    "--boundary",
    "--default-scheme",
    "--format-options",
    "--pretty",
    "--http-version",
    "--resolve",
    "--interface",
];

/// What an httpie or xh request sends: a body (`key=value`, `key:=json`, `--raw`), and what a
/// service is called with (`Header:value`, `key==query`, the URL, `-a`). An item that names a file
/// (`key@file`, `key=@file`) is the read and upload checks'.
fn httpie(words: &[&str], renamed: &[(String, String)]) -> Option<Verdict> {
    let mut body: Vec<String> = Vec::new();
    let mut called: Vec<String> = Vec::new();
    let positional = positionals(words, HTTPIE_VALUES, |flag, value| {
        let value = value.unwrap_or_default().to_string();
        match flag {
            "--raw" => body.push(value),
            "-a" | "--auth" => called.push(value),
            _ => {}
        }
    });
    let mut items = positional.into_iter().skip_while(|w| {
        w.len() > 1 && w.chars().all(|c| c.is_ascii_uppercase()) && !w.contains(['=', ':'])
    });
    let url = items.next()?;
    called.push(url.to_string());
    for item in items {
        match separator(item) {
            Some((":", value)) | Some(("==", value)) => called.push(value.to_string()),
            Some(("=" | ":=", value)) => body.push(value.to_string()),
            _ => {}
        }
    }
    let host = parse_url(url)
        .or_else(|| parse_bare(url))
        .map(|dest| dest.host);
    let local = url.starts_with(':') || host.as_deref().is_some_and(envread::is_this_machine);
    if local {
        return None;
    }
    let target = host.map_or("an unrecognized endpoint".to_string(), |h| format!("`{h}`"));
    let names = |texts: &[String]| -> Vec<String> {
        let names = texts.iter().flat_map(|text| secrets::expanded_names(text));
        names
            .map(|name| source(name, renamed).to_string())
            .collect()
    };
    let (sent, used) = (names(&body), names(&called));
    if let Some(wallet) = sent.iter().chain(&used).find(|name| is_wallet(name)) {
        return Some(envread::wallet_to_network(wallet));
    }
    let secret = sent.iter().find(|name| is_secret(name))?;
    Some(Verdict::Ask(format!(
        "Outbound request to {target} sends `${secret}` in its body — approve only if that should \
         leave this machine"
    )))
}

/// The separator of an httpie request item and what follows it: the earliest of `:=@`, `=@`,
/// `==`, `:=`, `=`, `@` and `:`, the longest where two start at one place.
pub(super) fn separator(item: &str) -> Option<(&'static str, &str)> {
    const SEPARATORS: &[&str] = &[":=@", "=@", "==", ":=", "=", "@", ":"];
    let found = SEPARATORS
        .iter()
        .filter_map(|sep| item.find(sep).map(|at| (at, *sep)))
        .min_by_key(|(at, sep)| (*at, usize::MAX - sep.len()));
    found.map(|(at, sep)| (sep, &item[at + sep.len()..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn httpie_items_are_told_apart() {
        for (item, sep, value) in [
            ("k=v", "=", "v"),
            ("k:=1", ":=", "1"),
            ("k==q", "==", "q"),
            ("X-Key:abc", ":", "abc"),
            ("f@a.txt", "@", "a.txt"),
            ("k=@a.json", "=@", "a.json"),
            ("k:=@a.json", ":=@", "a.json"),
            ("Authorization:Bearer x=y", ":", "Bearer x=y"),
        ] {
            assert_eq!(separator(item), Some((sep, value)), "{item}");
        }
    }

    #[test]
    fn a_copy_of_a_secret_keeps_its_name() {
        let renamed = renamed(
            "t=$API_KEY; export u=\"$t\"; K=${PRIVATE_KEY} node -e x; v=$HOME; declare w=$v; \
             env E=$API_KEY python3 -c y",
        );
        let has = |name: &str, source: &str| renamed.iter().any(|(n, s)| n == name && s == source);
        assert!(has("t", "API_KEY") && has("u", "API_KEY") && has("K", "PRIVATE_KEY"));
        assert!(has("E", "API_KEY"), "{renamed:?}");
        assert!(
            !renamed.iter().any(|(n, _)| n == "v" || n == "w"),
            "{renamed:?}"
        );
    }
}
