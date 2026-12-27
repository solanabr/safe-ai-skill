use std::collections::BTreeMap;
use std::ops::Range;

use super::checks::{ends_in_call, literal_around, made_path, CHECKS, PATH_CHECKS};
use super::discovery::{Kind, STARTERS};
#[cfg(doc)]
use super::program_imports::Starts;
#[cfg(doc)]
use super::signers::SIGNING_LIBRARIES;
use super::signers::SIGNS;
use super::source::{
    assignment_in, code_words, inside, is_name, split_top, statement_of, statement_start, value_of,
};
#[cfg(doc)]
use super::wallet::follows_key;
use super::wallet::{keypair_end, KEYPAIR_MEMBERS};
use super::{names_a_network_program, ON_CHAIN};
use crate::context::shell::base_name;
use crate::gates::envread::calls;
use crate::gates::secrets;

/// Calls that only read, decode or wrap the value they are given, by their last name: a key goes
/// through them to the call it is given to.
pub(super) const PASSES: &[&str] = &[
    "readFileSync",
    "readFile",
    "open",
    "Path",
    "expanduser",
    "abspath",
    "realpath",
    "normpath",
    "resolve",
    "join",
    "fspath",
    "read_text",
    "read_bytes",
    "parse",
    "load",
    "loads",
    "from",
    "bytes",
    "bytearray",
    "str",
    "String",
    "toString",
    "decode",
    "encode",
    "b58decode",
    "b58encode",
    "stringify",
    "dumps",
    "Uint8Array",
    "Buffer",
];

/// Calls of a library of [`SIGNING_LIBRARIES`] that sign with the key they are given after the
/// message, by their last name: `nacl.sign.detached(msg, key)`, `nacl.sign(msg, key)`, noble's `sign`
/// and `signAsync`. What they give back holds none of the key; tweetnacl's `sign` gives back the
/// message too.
pub(super) const SIGNS_WITH: &[&str] = &["detached", "sign", "signAsync", "signMessage"];

/// The last name of a function: `run` of `subprocess.run`.
pub(super) fn last_name(function: &str) -> &str {
    function.rsplit('.').next().unwrap_or(function)
}

/// Whether a function makes a keypair or a signer of the key it is given ([`SIGNS`]).
pub(super) fn loads_a_keypair(function: &str) -> bool {
    let lower = function.to_ascii_lowercase();
    SIGNS.iter().any(|call| lower.contains(call))
}

/// Calls that send what they are given, or run a program that may, lowercase.
pub(super) const SENDS: &[&str] = &[
    "post",
    "put(",
    "data=",
    "body",
    "files=",
    "upload",
    ".send(",
    "sendall",
    "socket",
    "subprocess",
    "os.system",
    "popen",
    "child_process",
    "execsync",
    "spawn",
    "curl",
    "wget",
];

/// The members a keypair gives its secret by: web3.js's `secretKey` and `_keypair`, solana-py's
/// `secret_key`, solders' `secret()` and `to_bytes_array()`, the Rust SDK's `to_base58_string()`.
const SECRET_PARTS: &[&str] = &[
    ".secretKey",
    ".secret_key",
    "._keypair",
    ".secret()",
    ".to_bytes_array()",
    ".to_base58_string()",
];

/// Calls that make bytes or a text of the whole value they are given, by their last name: `bytes`,
/// `JSON.stringify`, `json.dumps`, `pickle.dumps`, `Buffer.from`, `Object.values`.
const SERIALIZES: &[&str] = &[
    "bytes",
    "str",
    "repr",
    "stringify",
    "String",
    "dumps",
    "from",
    "values",
    "entries",
];

/// Methods that make bytes or a text of the value they are called on.
const SERIALIZES_ITSELF: &[&str] = &[".to_bytes(", ".to_json(", ".__bytes__("];

/// Members of a keypair, or of what holds one, that show none of its key: its public key, a
/// signature made with it, a provider's connection and options, its calls that sign and send a
/// transaction with it (Anchor's and anchorpy's), and a Umi context's interfaces.
const KEEPS_THE_KEY: &[&str] = &[
    ".address",
    ".publicKey",
    ".pubkey()",
    ".public_key",
    ".sign_message(",
    ".signTransaction(",
    ".signAllTransactions(",
    ".signMessage(",
    ".connection",
    ".opts",
    ".sendAndConfirm(",
    ".sendAll(",
    ".send(",
    ".simulate(",
    ".rpc",
    ".eddsa",
    ".programs",
    ".transactions",
    ".uploader",
    ".downloader",
    ".http",
];

/// Calls that show what they are given, or write it, or make a text of it, by their last name:
/// `print`, `console.log`, `util.inspect`, `fs.writeFileSync`.
const SHOWS: &[&str] = &[
    "appendFile",
    "appendFileSync",
    "debug",
    "dir",
    "dump",
    "dumps",
    "echo",
    "error",
    "format",
    "info",
    "inspect",
    "log",
    "pformat",
    "pp",
    "pprint",
    "print",
    "printf",
    "println",
    "puts",
    "table",
    "trace",
    "warn",
    "write",
    "writeFile",
    "writeFileSync",
    "writelines",
];

/// Calls that hold the keypair they are given in what they make, which goes where the keypair
/// goes: Anchor's and anchorpy's wallet and provider, Umi's signer, identity and payer, and Umi's
/// keypair made of web3.js's and back.
const HOLDS_THE_KEY: &[&str] = &[
    "AnchorProvider",
    "NodeWallet",
    "Provider",
    "Wallet",
    "createSignerFromKeypair",
    "fromWeb3JsKeypair",
    "keypairIdentity",
    "keypairPayer",
    "signerIdentity",
    "signerPayer",
    "toWeb3JsKeypair",
];

/// What the keypair at `start..end` does where it is not all of a variable's value
/// ([`follows_key`]). A wallet, a provider or a Umi signer made of it ([`HOLDS_THE_KEY`]) holds
/// it in turn, and so does the Umi context that a plugin holding it is installed in
/// (`umi.use(keypairIdentity(kp))`), with what its `use` gives back: a call around that is judged
/// as one around the keypair, and the variables that get it are followed (`const w = new
/// Wallet(kp)`, `umi`). Otherwise, given to a call, it signs.
///
/// In code whose output the session reads (code typed on a line, `shows`): only its public key
/// taken, a message signed with it ([`KEEPS_THE_KEY`]), or a call it is given to that shows
/// nothing ([`SHOWS`]), is no function of the code's own (`functions`) and gives something else
/// back (a signature, a transaction) keeps the key; shown, written, given to a function of the
/// code's own, used with another member or with no call, it is sent.
pub(super) fn held_keypair<'a>(
    code: &'a str,
    start: usize,
    end: usize,
    functions: &BTreeMap<&str, &str>,
    shows: bool,
) -> calls::KeyUse<'a> {
    let after = &code[end..];
    let member = after.strip_prefix('?').unwrap_or(after);
    // `umi.use(plugin())` gives the context back: a variable all of it is followed, and the
    // context given on is judged as it.
    if member.trim_start().starts_with(".use(") {
        let used = uses_end(code, end);
        let line = statement_start(code, start);
        if assigned_whole(code, start, used) {
            return held_by_statement(code, start, line, shows, Vec::new());
        }
        let rest = code[used..].trim_start_matches([' ', '\t', '\r']);
        let alone = rest.starts_with([';', '\n']) && code[line..start].trim().is_empty();
        if alone || !shows {
            return calls::KeyUse::Kept;
        }
        return held_keypair(code, start, keypair_end(code, used), functions, shows);
    }
    if member.starts_with(['.', '[']) {
        let kept = !shows || KEEPS_THE_KEY.iter().any(|keeps| member.starts_with(keeps));
        return match kept {
            true => calls::KeyUse::Kept,
            false => calls::KeyUse::Sent,
        };
    }
    let brackets = calls::around(code, start);
    let mut holder = None;
    let mut contexts = Vec::new();
    for bracket in brackets.iter().filter(|b| !b.function.is_empty()) {
        let name = last_name(bracket.function);
        if shows && (SHOWS.contains(&name) || functions.contains_key(name)) {
            return calls::KeyUse::Sent;
        }
        // `umi.use(keypairIdentity(kp))`: the context holds what the plugin it installs holds.
        if name == "use" {
            let context = bracket.function.strip_suffix(".use").unwrap_or_default();
            if is_name(context) {
                contexts.push(context);
            }
        } else if !HOLDS_THE_KEY.contains(&name) {
            return held_in(contexts);
        }
        holder = Some(bracket);
    }
    // Held all the way out, or given to no call.
    let Some(outer) = holder else {
        return match shows {
            true => calls::KeyUse::Sent,
            false => calls::KeyUse::Kept,
        };
    };
    let line = statement_start(code, outer.start);
    let (made, end) = match last_name(outer.function) {
        // `const umi = createUmi(rpc).use(keypairIdentity(kp))`: the statement's value.
        "use" => {
            let given =
                assignment_in(&code[line..outer.start]).map_or(outer.start, |at| line + at + 1);
            (given, uses_end(code, outer.start + outer.text.len()))
        }
        _ => {
            let made = code[..outer.start].trim_end();
            let made = made.strip_suffix("new").map_or(outer.start, str::len);
            (made, outer.start + outer.text.len())
        }
    };
    if assigned_whole(code, made, end) {
        let line = code[..made]
            .rfind(['\n', ';'])
            .map_or(line, |i| (i + 1).max(line));
        return held_by_statement(code, made, line, shows, contexts);
    }
    held_in(contexts)
}

/// What a statement from `line` that gives a variable all of the value at `start` holds a keypair
/// in, beside the `contexts` that hold it: that variable, or the members a destructuring takes
/// ([`destructured_keypair`]).
fn held_by_statement<'a>(
    code: &'a str,
    start: usize,
    line: usize,
    shows: bool,
    mut contexts: Vec<&'a str>,
) -> calls::KeyUse<'a> {
    if let Some(name) = assigned_to(&code[line..start]) {
        contexts.push(name);
        return held_in(contexts);
    }
    match destructured_keypair(code, start, shows) {
        Some(calls::KeyUse::Parts(mut parts)) => {
            parts.extend(
                contexts
                    .into_iter()
                    .map(|name| (name, calls::Holds::Wallet)),
            );
            calls::KeyUse::Parts(parts)
        }
        Some(calls::KeyUse::Sent) => calls::KeyUse::Sent,
        _ => held_in(contexts),
    }
}

/// The variables that a destructuring gives the keypair, or what holds one, that is all of its
/// value at `at` (`const { identity, payer: p, ...rest } = umi`), each as member access would give
/// it ([`destructured_members`]); `Sent` where that sends it. None for no destructuring.
pub(super) fn destructured_keypair(
    code: &str,
    at: usize,
    shows: bool,
) -> Option<calls::KeyUse<'_>> {
    let line = statement_start(code, at);
    let before = code[line..at].trim_end();
    let before = before.strip_suffix("await").map_or(before, str::trim_end);
    let pattern = before.strip_suffix('=')?.trim();
    let pattern = ["const ", "let ", "var "]
        .iter()
        .find_map(|word| pattern.strip_prefix(word))
        .unwrap_or(pattern)
        .trim_start();
    let open = pattern.strip_prefix('{')?;
    // `const { identity }: Umi = …`
    let inner = &open[..open.len() - pattern_rest(open)?.len()];
    let mut parts = Vec::new();
    match destructured_members(inner, shows, &mut parts) {
        true => Some(calls::KeyUse::Parts(parts)),
        false => Some(calls::KeyUse::Sent),
    }
}

/// What follows the `}` that closes the pattern whose text after its `{` is `open`: a type, or
/// nothing.
fn pattern_rest(open: &str) -> Option<&str> {
    let mut depth = 0usize;
    for (at, c) in open.char_indices() {
        match c {
            '{' | '[' => depth += 1,
            '}' if depth == 0 => return Some(&open[at..]),
            '}' | ']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    None
}

/// The variables of the destructuring pattern `inner` (between its braces) that hold a keypair, or
/// what holds one, as member access holds it: a member that holds the keypair ([`KEYPAIR_MEMBERS`],
/// its own members taken apart in turn) and the rest (`...rest`) hold it, its secret
/// ([`SECRET_PARTS`]) is the key's text, a member that shows none of it ([`KEEPS_THE_KEY`]) is
/// kept. In code whose output the session reads (`shows`), any other member, or one whose name is
/// computed, sends it (false); elsewhere it is kept.
fn destructured_members<'a>(
    inner: &'a str,
    shows: bool,
    parts: &mut Vec<(&'a str, calls::Holds)>,
) -> bool {
    let named = |member: &str, list: &[&str]| {
        list.iter().any(|item| {
            item.trim_start_matches(['.', '_'])
                .trim_end_matches(['(', ')'])
                == member.trim_start_matches('_')
        })
    };
    let variable = |target: &'a str| {
        let name = target.split('=').next().unwrap_or_default().trim();
        is_name(name).then_some(name)
    };
    for (_, member) in split_top(inner, ',') {
        let member = member.trim();
        if member.is_empty() {
            continue;
        }
        if let Some(rest) = member.strip_prefix("...") {
            parts.extend(variable(rest).map(|name| (name, calls::Holds::Wallet)));
            continue;
        }
        let (key, target) = match split_top(member, ':').as_slice() {
            [(_, key), (at, _), ..] => (key.trim(), member[*at..].trim()),
            _ => {
                let key = member.split('=').next().unwrap_or_default().trim();
                (key, member)
            }
        };
        let nested = target.strip_prefix('{');
        if KEYPAIR_MEMBERS.contains(&key) {
            match nested {
                Some(open) => {
                    let Some(rest) = pattern_rest(open) else {
                        return !shows;
                    };
                    if !destructured_members(&open[..open.len() - rest.len()], shows, parts) {
                        return false;
                    }
                }
                None => parts.extend(variable(target).map(|name| (name, calls::Holds::Wallet))),
            }
            continue;
        }
        if named(key, SECRET_PARTS) {
            match variable(target) {
                Some(name) => parts.push((name, calls::Holds::Text)),
                None if shows => return false,
                None => {}
            }
            continue;
        }
        if shows && (!is_name(key) || !named(key, KEEPS_THE_KEY)) {
            return false;
        }
    }
    true
}

/// The variables that hold a keypair ([`held_keypair`]): followed, or the key is kept.
fn held_in(names: Vec<&str>) -> calls::KeyUse<'_> {
    match names.is_empty() {
        true => calls::KeyUse::Kept,
        false => calls::KeyUse::KeypairsIn(names),
    }
}

/// Where a chain of Umi's `use` calls that starts at `end` ends (`.use(a())\n  .use(b())`).
fn uses_end(code: &str, end: usize) -> usize {
    let mut end = end;
    loop {
        let rest = &code[end..];
        let skipped = rest.len() - rest.trim_start().len();
        if !rest.trim_start().starts_with(".use(") {
            return end;
        }
        let open = end + skipped + ".use(".len();
        let Some(given) = inside(code, open) else {
            return end;
        };
        end = open + given.len() + 1;
    }
}

/// Whether the keypair code holds at `start..end` gives its secret there: a member that holds it
/// ([`SECRET_PARTS`], [`SERIALIZES_ITSELF`]), or the keypair whole given to a call that makes bytes
/// or a text of it, maybe in a list or an object ([`SERIALIZES`]: `bytes(kp)`,
/// `JSON.stringify({key: kp})`), or put into a string (`f"{kp}"`, `` `${kp}` ``; strings are among
/// `texts`). Given to another call first (`bytes(Transaction([kp], …))`), it signs.
pub(super) fn secret_taken(code: &str, texts: &[Range<usize>], start: usize, end: usize) -> bool {
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let after = &code[end..];
    // `kp?.secretKey`
    let member = after.strip_prefix('?').unwrap_or(after);
    let member = SECRET_PARTS
        .iter()
        .chain(SERIALIZES_ITSELF)
        .filter_map(|part| member.strip_prefix(part).map(|rest| (part, rest)))
        .any(|(found, rest)| found.ends_with(['(', ')']) || !rest.starts_with(part));
    let whole = !after.starts_with(['.', '[', '(', '?']);
    let call = calls::around(code, start)
        .into_iter()
        .find(|b| !b.function.is_empty());
    let serialized = whole && call.is_some_and(|b| SERIALIZES.contains(&last_name(b.function)));
    let before = code[..start].trim_end();
    let brace = before.len().checked_sub(1);
    let filled = before.ends_with('{')
        && after.starts_with('}')
        && texts.iter().any(|text| Some(text.end) == brace);
    member || serialized || filled
}

/// The name of the code's own function whose returned value starts at `at`: `load` of
/// `function load() { return … }`, `def load(): return …` and `const load = () => …`, and in
/// Node of a method of a class or an object, static or not (`static load() { return … }`,
/// [`method_around`]).
pub(super) fn returned_by<'a>(
    code: &'a str,
    texts: &[Range<usize>],
    kind: Kind,
    at: usize,
) -> Option<&'a str> {
    let before = code[..at].trim_end();
    let word = before.rsplit(|c: char| !c.is_alphanumeric()).next();
    if before.ends_with("=>") || word != Some("return") || kind == Kind::Python {
        return returned_from(code, texts, kind, at);
    }
    if let Some(name) = method_around(code, texts, at) {
        return Some(name);
    }
    nearest_definition(code, at, &["function ", "def "])
}

/// [`returned_by`] where the function is surely the one around the value: in Node the function or
/// method whose body holds the `return` ([`method_around`]), or the arrow function it is all of
/// (`const read = (p) => …`); in Python the nearest `def` before it. Not a function with no name
/// (a callback).
pub(super) fn returned_from<'a>(
    code: &'a str,
    texts: &[Range<usize>],
    kind: Kind,
    at: usize,
) -> Option<&'a str> {
    let before = code[..at].trim_end();
    if let Some(head) = before.strip_suffix("=>") {
        return arrow_named(head);
    }
    let word = before.rsplit(|c: char| !c.is_alphanumeric()).next();
    if word != Some("return") {
        return None;
    }
    match kind {
        Kind::Python => nearest_definition(code, at, &["def "]),
        _ => method_around(code, texts, at),
    }
}

/// The name defined by the last of `words` (`function `, `def `) before `at`.
fn nearest_definition<'a>(code: &'a str, at: usize, words: &[&str]) -> Option<&'a str> {
    let defined = words
        .iter()
        .filter_map(|word| Some(code[..at].rfind(word)? + word.len()))
        .max()?;
    let name = &code[defined..];
    let name = &name[..name
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(name.len())];
    is_name(name).then_some(name)
}

/// The variable an arrow function whose head ends `head` (before its `=>`) is given:
/// `load` of `const load = (p) =>`.
fn arrow_named(head: &str) -> Option<&str> {
    let start = head.rfind(['\n', ';']).map_or(0, |i| i + 1);
    let (target, _) = head[start..].split_once('=')?;
    let target = target.trim();
    let target = target
        .strip_prefix("export ")
        .map_or(target, str::trim_start);
    let words = ["const ", "let ", "var "];
    let target = words
        .iter()
        .find_map(|w| target.strip_prefix(w))
        .unwrap_or(target);
    is_name(target).then_some(target)
}

/// Words before a bracket that open a block, not a function: `if (…) {`, `} else {`.
const BLOCKS: &[&str] = &[
    "if", "for", "while", "switch", "catch", "with", "else", "try", "do", "finally",
];

/// The name of the Node function or method whose body holds `at`, outside comments and strings
/// (`texts`), past the blocks around it ([`BLOCKS`]): `load` of `static load() {`, `load(p) {`,
/// `async load() {`, `function load() {` and `const load = () => {`.
fn method_around<'a>(code: &'a str, texts: &[Range<usize>], at: usize) -> Option<&'a str> {
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let mut end = at;
    loop {
        // The innermost `{` before `end` that is not closed before it.
        let mut depth = 0usize;
        let open = code[..end].char_indices().rev().find(|&(i, c)| {
            if secrets::in_spans(texts, i) {
                return false;
            }
            match c {
                '}' => depth += 1,
                '{' if depth == 0 => return true,
                '{' => depth -= 1,
                _ => {}
            }
            false
        });
        let (open, _) = open?;
        let head = without_return_type(code[..open].trim_end());
        if let Some(arrow) = head.strip_suffix("=>") {
            return arrow_named(arrow);
        }
        let name_of = |text: &'a str| {
            let name = &text[text.trim_end_matches(part).len()..];
            (!name.is_empty()).then_some(name)
        };
        let name = match head.strip_suffix(')') {
            // The parameters' `(`, and the name before it.
            Some(inner) => {
                let mut depth = 0usize;
                let (start, _) = inner.char_indices().rev().find(|&(i, c)| {
                    match c {
                        ')' if !secrets::in_spans(texts, i) => depth += 1,
                        '(' if !secrets::in_spans(texts, i) && depth == 0 => return true,
                        '(' if !secrets::in_spans(texts, i) => depth -= 1,
                        _ => {}
                    }
                    false
                })?;
                name_of(inner[..start].trim_end())?
            }
            None => name_of(head)?,
        };
        if !BLOCKS.contains(&name) {
            return (name != "function" && is_name(name)).then_some(name);
        }
        end = open;
    }
}

/// The head of a function or a method without its TypeScript return type: `static load()` of
/// `static load(): Keypair`, `load(p: string)` of `load(p: string): Promise<Keypair>`.
fn without_return_type(head: &str) -> &str {
    let Some(close) = head.rfind(')') else {
        return head;
    };
    let returns = head[close + 1..].trim_start().strip_prefix(':');
    let typed = returns.is_some_and(|kind| {
        !kind.trim().is_empty()
            && kind
                .chars()
                .all(|c| c.is_alphanumeric() || " <>[]|&,._$?".contains(c))
    });
    match typed {
        true => &head[..=close],
        false => head,
    }
}

/// The variables that calls of the code's own function `name` (a part of `code`, where it is
/// defined) give what it returns: `kp` of `const kp = load();`, `kp = await self.load(path)` and
/// `const kp = new Loader().load()`. A call on something else is another function's
/// (`yaml.load(…)`): that of a method is on its class or object ([`owner_of`]), one made of it or
/// `this`/`self`; that of a function is on nothing, or on a module of the code's own
/// (`modules`).
pub(super) fn given_by<'a>(
    code: &'a str,
    name: &str,
    texts: &[Range<usize>],
    kind: Kind,
    modules: &calls::Modules,
) -> Vec<&'a str> {
    let calls = calls_to(code, name, texts, kind, modules).into_iter();
    calls.filter_map(|(_, variable)| variable).collect()
}

/// The calls of the code's own function `name` ([`given_by`]): where the name stands in each, and the
/// variable that gets all of what it returns, if one does.
pub(super) fn calls_to<'a>(
    code: &'a str,
    name: &str,
    texts: &[Range<usize>],
    kind: Kind,
    modules: &calls::Modules,
) -> Vec<(usize, Option<&'a str>)> {
    let owner = owner_of(code, texts, kind, name);
    let call = format!("{name}(");
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '.');
    let given = code.match_indices(&call).filter_map(|(at, _)| {
        let start = code[..at].rfind(['\n', ';']).map_or(0, |i| i + 1);
        let mut before = code[start..at].trim_end_matches(part);
        // A call it is called on (`new Loader().load(`, `make(p).load(`) gives nothing itself.
        while let Some(inner) = before.strip_suffix(')') {
            let mut depth = 0usize;
            let (open, _) = inner.char_indices().rev().find(|&(_, c)| {
                match c {
                    ')' => depth += 1,
                    '(' if depth == 0 => return true,
                    '(' => depth -= 1,
                    _ => {}
                }
                false
            })?;
            before = inner[..open].trim_end_matches(part);
        }
        let receiver = code[start + before.len()..at].trim_end_matches('.');
        if !called_on(code, at, receiver, owner, modules) {
            return None;
        }
        let before = before.trim_end();
        // Where it is defined it is not called.
        if before.ends_with("def") || before.ends_with("function") {
            return None;
        }
        let before = match before.strip_suffix("new") {
            Some(rest) if !rest.ends_with(part) => rest.trim_end(),
            _ => before,
        };
        Some((at, assigned_to(before)))
    });
    given.collect()
}

/// Whether a call of a function whose method it is of `owner` (a class or an object, or none:
/// no method) is made on `receiver`, at `at` of `code`: the owner itself (`Wallets.load()`), one
/// made of it (`new Loader().load()`, `Loader().load()`, `loader.load()` after
/// `loader = new Loader()`), `this` or `self`; for no owner, nothing (`load()`) or a module of the
/// code's own (`h.load()`).
fn called_on(
    code: &str,
    at: usize,
    receiver: &str,
    owner: Option<&str>,
    modules: &calls::Modules,
) -> bool {
    let Some(owner) = owner else {
        return receiver.is_empty() || modules.objects.contains(&receiver);
    };
    let made = |text: &str| {
        let text = text.trim_start();
        let text = text.strip_prefix("await ").unwrap_or(text).trim_start();
        let text = text.strip_prefix("new ").unwrap_or(text).trim_start();
        text.strip_prefix(owner)
            .is_some_and(|rest| rest.starts_with(['(', '.']) || rest.is_empty())
    };
    match receiver {
        "this" | "self" | "cls" => true,
        receiver if receiver == owner || made(receiver) => true,
        receiver if is_name(receiver) => value_of(code, receiver, at).is_some_and(made),
        _ => false,
    }
}

/// The class or the object whose method `name` (a part of `code`, where it is defined) is: in
/// Node the `class C {` or `const c = {` it is directly in, in Python the `class C:` its `def` is
/// indented under. None for a function of its own.
fn owner_of<'a>(code: &'a str, texts: &[Range<usize>], kind: Kind, name: &str) -> Option<&'a str> {
    let at = (name.as_ptr() as usize)
        .checked_sub(code.as_ptr() as usize)
        .filter(|at| *at < code.len())?;
    let word = |text: &'a str| {
        let end = text
            .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '$')))
            .unwrap_or(text.len());
        Some(&text[..end]).filter(|name| is_name(name))
    };
    if kind == Kind::Python {
        let start = code[..at].rfind('\n').map_or(0, |i| i + 1);
        let line = &code[start..];
        let indent = line.len() - line.trim_start().len();
        let above = code[..start].lines().rev().find(|line| {
            let text = line.trim_start();
            !text.is_empty() && line.len() - text.len() < indent
        })?;
        return word(above.trim_start().strip_prefix("class ")?);
    }
    // The innermost `{` before the method that is not closed before it.
    let mut depth = 0usize;
    let (open, _) = code[..at].char_indices().rev().find(|&(i, c)| {
        if secrets::in_spans(texts, i) {
            return false;
        }
        match c {
            '}' => depth += 1,
            '{' if depth == 0 => return true,
            '{' => depth -= 1,
            _ => {}
        }
        false
    })?;
    let head = code[..open].trim_end();
    let line = &head[head.rfind(['\n', ';', '{', '}']).map_or(0, |i| i + 1)..];
    let mut words = line.split_whitespace().skip_while(|w| *w != "class");
    if words.next().is_some() {
        return words.next().and_then(word);
    }
    // An object's methods: `const store = { load() { … } }`.
    let target = line.trim_end().strip_suffix('=')?.trim_end();
    word(target.rsplit(' ').next()?)
}

/// The variable a statement whose start is `before` a value gives it: `kp` of `const kp = `,
/// `kp = await ` and `const kp: Keypair = `.
pub(super) fn assigned_to(before: &str) -> Option<&str> {
    let before = before.trim_end();
    let before = before.strip_suffix("await").map_or(before, str::trim_end);
    let target = before.strip_suffix('=')?;
    if target.ends_with(['=', '!', '<', '>']) {
        return None;
    }
    let target = target.trim();
    let target = target
        .strip_prefix("export ")
        .map_or(target, str::trim_start);
    let words = ["const ", "let ", "var "];
    let target = words
        .iter()
        .find_map(|w| target.strip_prefix(w))
        .unwrap_or(target);
    let target = target.split(':').next().unwrap_or_default().trim();
    is_name(target).then_some(target)
}

/// The variable that a value at `start` goes into where its statement stands on the line of an `if`, a loop
/// or a `try`: `if (a) kp = load(p);`, `else kp = load(p)`, `if a: kp = load(p)`, `try { kp = load(p); }`.
pub(super) fn assigned_past(code: &str, start: usize) -> Option<&str> {
    const HEADS: &[&str] = &[
        "do", "elif", "else", "except", "for", "if", "try", "while", "with",
    ];
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let line = statement_start(code, start);
    let before = code[line..start].trim_end();
    let before = before.strip_suffix("await").map_or(before, str::trim_end);
    let target = before.strip_suffix('=')?.trim_end();
    let head = target.trim_end_matches(part);
    let name = &target[head.len()..];
    let opens = head.trim_end().ends_with([')', ':', '{']) || head.trim_end().ends_with("else");
    let first = head.trim_start_matches(|c: char| c.is_whitespace() || c == '}');
    let first = &first[..first.find(|c| !part(c)).unwrap_or(first.len())];
    (opens && HEADS.contains(&first) && is_name(name)).then_some(name)
}

/// Whether the value at `start..end` is all that a statement gives a variable: `const k = kp;`,
/// `kp = Keypair.from_bytes(…)`, `const { secretKey } = kp`, `self.payer = await load(…)`.
pub(super) fn assigned_whole(code: &str, start: usize, end: usize) -> bool {
    let before = code[..start].trim_end();
    let before = before.strip_suffix("await").map_or(before, str::trim_end);
    let given = before
        .strip_suffix('=')
        .is_some_and(|rest| !rest.ends_with(['=', '!', '<', '>']));
    let rest = code[end..].trim_start_matches([' ', '\t', '\r']);
    let ends = rest.is_empty() || rest.starts_with([';', '\n', '#']) || rest.starts_with("//");
    given && ends
}

/// The check ([`CHECKS`], [`PATH_CHECKS`]) that the value at `at..end`, maybe made a path
/// ([`made_path`]), is what it is asked of: its name (`exists`, `existsSync`).
pub(super) fn check_at(code: &str, at: usize, end: usize) -> Option<&'static str> {
    let (start, end) = literal_around(code, at, end).unwrap_or((at, end));
    let (start, end) = made_path(code, start, end);
    let before = code[..start].trim_end();
    let after = &code[end..];
    let called = CHECKS
        .iter()
        .find(|check| ends_in_call(before, check))
        .filter(|_| after.trim_start().starts_with([')', ',']));
    let called = called.map(|check| last_name(check.trim_end_matches('(')));
    called.or_else(|| {
        PATH_CHECKS
            .iter()
            .any(|m| after.starts_with(m))
            .then_some("exists")
    })
}

/// Whether a call that starts a program ([`Starts`]) starts a Solana CLI ([`ON_CHAIN`]) and names
/// no upload ([`names_a_network_program`]): the first word of its arguments, past a starter (`npx`),
/// is one (`execSync('solana balance --keypair ' + wallet)`, `spawn('solana', [...])`,
/// `subprocess.run(['anchor', 'deploy', …])`), or that of the value a variable given first was
/// given (`cmd = ['solana', …]`). The key's own `path` names no program.
pub(super) fn starts_a_solana_cli(code: &str, call: &calls::Bracket, path: &str) -> bool {
    let arguments = call.text.get(call.function.len()..).unwrap_or_default();
    let program = first_word(arguments);
    let program = match is_name(program) {
        true => value_of(code, program, call.start).map_or(program, first_word),
        false => program,
    };
    solana_cli(program, &call.text.replace(path, ""))
}

/// Calls that make a path of the one they are given and read nothing of it, by their last name.
pub(super) const MAKES_A_PATH: &[&str] = &[
    "Path",
    "String",
    "abspath",
    "expanduser",
    "fspath",
    "join",
    "normpath",
    "realpath",
    "resolve",
    "str",
];

/// Where the path of a key file goes, that nothing on its way reads ([`path_goes`]).
pub(super) enum PathGoes {
    /// Into a message, a record or the place of a file that is written: nothing of the key.
    Told,
    /// To where its statement puts it.
    On,
}

/// What a call of a function of the code's own does with the argument it is given ([`path_goes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Own {
    /// Its body may read the file the argument names, or what it does is not known.
    Reads,
    /// Its body reads nothing by it: it prints it, or gives something back.
    Keeps,
}

/// Where the key file's path at `at..end` of `code` goes. None where something on its way may read the
/// file: a call whose name says so ([`calls::may_read`]), or one the code gives such a reader
/// ([`stands_for_a_reader`]); a function of the code's `own` that does; a method of it that reads
/// (`.read_text()`). A call that makes a path or a text of it ([`calls::KEEPS_A_PATH`]) passes it on,
/// and any other tells it.
pub(super) fn path_goes(
    code: &str,
    texts: &[Range<usize>],
    (at, end): (usize, usize),
    own: impl Fn(&calls::Bracket) -> Option<Own>,
) -> Option<PathGoes> {
    let (mut start, mut end) = (at, end);
    let brackets = calls::around(code, at);
    for (level, bracket) in brackets.iter().enumerate() {
        if calls::reads_the_path(&code[end..]) {
            return None;
        }
        // The environment a program is started with tells it the path.
        if given_as_env(code, bracket.start, start) {
            return Some(PathGoes::Told);
        }
        start = bracket.start;
        end = (bracket.start + bracket.text.len()).max(end);
        // A group, an object, a list, and what a template or an f-string is filled with.
        let opens = &code[bracket.start + bracket.function.len()..];
        const WORDS: &[&str] = &[
            "await",
            "for",
            "for await",
            "if",
            "return",
            "switch",
            "while",
        ];
        // What a call gives back is called: `require('debug')('app')(p)`, `promisify(fs.readFile)(p)`.
        let before = &code[..bracket.start];
        if bracket.function.is_empty() && opens.starts_with('(') && before.ends_with(')') {
            let line = &before[before.rfind(['\n', ';']).map_or(0, |i| i + 1)..];
            return (!names_a_reader(line)).then_some(PathGoes::Told);
        }
        let group = bracket.function.is_empty() || WORDS.contains(&bracket.function.trim());
        if group || opens.starts_with('{') {
            continue;
        }
        match own(bracket) {
            Some(Own::Reads) => return None,
            Some(Own::Keeps) => continue,
            None => {}
        }
        if tells(code, texts, bracket) {
            // What it gives back may be the path, read right there: `readFileSync(fix(p))`.
            let around = brackets.get(level + 1).map(|b| last_name(b.function));
            let read = around.is_some_and(|name| READS_A_FILE.contains(&name));
            return (!read).then_some(PathGoes::Told);
        }
        if !calls::passes_a_path(last_name(bracket.function)) {
            return None;
        }
    }
    if calls::reads_the_path(&code[end..]) {
        return None;
    }
    // `assert os.path.exists(p), f'no wallet at {p}'`, `os.environ['ANCHOR_WALLET'] = str(p)`
    let line = code[..at].rfind('\n').map_or(0, |start| start + 1);
    let line = code[line..at].trim_start();
    match line.starts_with("assert ") || sets_the_environment(code, line) {
        true => Some(PathGoes::Told),
        false => Some(PathGoes::On),
    }
}

/// Whether the value at `at` stands in the `env` that the call at `call` of `code` is given.
pub(super) fn in_the_environment(code: &str, at: usize, call: usize) -> bool {
    let mut start = at;
    for bracket in calls::around(code, at) {
        if bracket.start < call {
            return false;
        }
        if given_as_env(code, bracket.start, start) {
            return true;
        }
        start = bracket.start;
    }
    false
}

/// Whether the value at `at` stands in what the bracket at `open` is given as `env`: `env={**os.environ,
/// 'ANCHOR_WALLET': p}`, `{ env: { ...process.env, ANCHOR_WALLET: p } }`, `env=env`.
fn given_as_env(code: &str, open: usize, at: usize) -> bool {
    let before = code[open.min(at)..at].trim_end();
    let named = before.strip_suffix(['=', ':']).map(str::trim_end);
    named
        .and_then(|named| named.strip_suffix("env"))
        .is_some_and(|rest| {
            !rest.ends_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '.'))
        })
}

/// Whether `line`, what a statement of Python code has before a value, sets a variable of the
/// environment to it (`os.environ['ANCHOR_WALLET'] = `) that the code does not name again.
fn sets_the_environment(code: &str, line: &str) -> bool {
    let Some(named) = line.strip_prefix("os.environ[") else {
        return false;
    };
    let name = named
        .split(']')
        .next()
        .unwrap_or_default()
        .trim_matches(['\'', '"']);
    let set = named
        .split_once(']')
        .is_some_and(|(_, rest)| rest.trim_start().starts_with('='));
    set && !name.is_empty() && code.matches(name).count() == 1
}

/// Whether the `call` tells what it is given, a path: nothing in its name says that it reads the file
/// ([`calls::may_read`]), the code gives it no reader of its own, and what it is called on holds no
/// archive (`zipfile.ZipFile(…).write(p)`). So does one that writes the file the path names (`open(p,
/// 'w')`, `fs.createWriteStream(p)`).
fn tells(code: &str, texts: &[Range<usize>], call: &calls::Bracket) -> bool {
    let function = call.function.rsplit(' ').next().unwrap_or_default();
    let (object, name) = function.rsplit_once('.').unwrap_or(("", function));
    if stands_for_a_reader(code, texts, call.start, object, name) {
        return false;
    }
    match name {
        "open" if matches!(object, "" | "io") => opens_to_write(call.text),
        // `os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL)`
        "open" if object == "os" && call.text.contains("O_WRONLY") => true,
        "createWriteStream" => true,
        // It passes the path on ([`path_goes`]).
        name if calls::passes_a_path(name) => false,
        name => {
            let packs = |text: &str| {
                let words = calls::name_words(text);
                words.iter().any(|word| PACKERS.contains(&word.as_str()))
            };
            let made = value_of(code, object, call.start).unwrap_or_default();
            let made = statement_of(made.trim_start());
            let opened = opened_as(code, object, call.start).unwrap_or_default();
            // `zipfile.ZipFile('k.zip', 'w').write(p)`: the call it is a method of what makes.
            let line = code[..call.start].rfind(['\n', ';']).map_or(0, |i| i + 1);
            let maker = match function.starts_with('.') {
                true => &code[line..call.start],
                false => object,
            };
            !(calls::may_read(name) || packs(maker) || packs(made) || packs(opened))
        }
    }
}

/// Whether a `line` of code names, outside its strings, what may read a file ([`calls::may_read`]), or ends
/// a function given on other lines, which may too.
fn names_a_reader(line: &str) -> bool {
    let mut quote = None::<char>;
    let plain: String = line
        .chars()
        .map(|c| match quote {
            Some(q) => {
                quote = (c != q).then_some(q);
                ' '
            }
            None => {
                quote = matches!(c, '\'' | '"' | '`').then_some(c);
                c
            }
        })
        .collect();
    let mut names = plain.split(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '$')));
    names.any(|name| name != "require" && calls::may_read(name)) || plain.ends_with("})")
}

/// What a Python `with` before `at` opens as `name`: `zipfile.ZipFile('k.zip', 'w')` of `with
/// zipfile.ZipFile('k.zip', 'w') as z:`.
pub(super) fn opened_as<'a>(code: &'a str, name: &str, at: usize) -> Option<&'a str> {
    let named = format!(" as {name}");
    let before = code.get(..at)?;
    let part = |c: char| c.is_alphanumeric() || c == '_';
    let (found, _) = before
        .rmatch_indices(&named)
        .find(|(found, _)| !name.is_empty() && !before[found + named.len()..].starts_with(part))?;
    let line = before[..found].rfind('\n').map_or(0, |i| i + 1);
    before[line..found].trim_start().strip_prefix("with ")
}

/// Words in the name of an archive that code adds files to, and of Python's `fileinput`.
const PACKERS: &[&str] = &[
    "archive",
    "archiver",
    "fileinput",
    "jszip",
    "tar",
    "tarfile",
    "zip",
    "zipfile",
];

/// Whether the code gives `name`, or what it is called on (`object`), a reader of files: `print =
/// open`, `import { readFileSync as show }`, `const { readFileSync: show } = fs`, `console.log = (f)
/// => fs.readFileSync(f)`, `const logger = { info: fs.readFileSync }`, a class of its own that reads.
fn stands_for_a_reader(
    code: &str,
    texts: &[Range<usize>],
    before: usize,
    object: &str,
    name: &str,
) -> bool {
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    /// What `given`, the code after a name, sets it to, on its line.
    fn set(given: &str) -> Option<&str> {
        let value = given.trim_start().strip_prefix('=')?;
        let sets = !value.starts_with(['=', '>']);
        sets.then(|| value.split(['\n', ';']).next().unwrap_or_default())
    }
    // The names a value has outside its strings, past a call that only fetches a module.
    let reads = |value: &str| {
        READS_A_FILE.iter().any(|reader| {
            value.match_indices(reader).any(|(at, _)| {
                let after = &value[at + reader.len()..];
                let fetches = *reader == "require" && after.starts_with('(');
                !(fetches || value[..at].ends_with(part) || after.starts_with(part))
            })
        })
    };
    if !object.is_empty() {
        let called = format!("{object}.{name}");
        let mut found = code.match_indices(&called);
        if found.any(|(at, _)| set(&code[at + called.len()..]).is_some()) {
            return true;
        }
        let root = object.split('.').next().unwrap_or_default();
        let made = match root.is_empty() {
            true => "",
            false => value_of(code, root, before).unwrap_or_default(),
        };
        let made = statement_of(made.trim_start());
        let own_class = made.split(|c: char| !part(c)).any(|word| {
            let class = format!("class {word}");
            let found = code.find(&class).filter(|_| !word.is_empty());
            found.is_some_and(|at| reads(block_from(&code[at..])))
        });
        return reads(made) || own_class;
    }
    code_words(code, name, texts).any(|(at, end)| {
        let before = code[..at].trim_end();
        let last = before.rsplit(|c: char| !part(c)).next().unwrap_or_default();
        let given = !before.ends_with('.') && set(&code[end..]).is_some_and(reads);
        // `{ readFileSync: show }`, `readFileSync as show`
        let named = before
            .strip_suffix(':')
            .or(before.strip_suffix("as").filter(|_| last == "as"));
        let named = named
            .map(str::trim_end)
            .and_then(|from| from.rsplit(|c: char| !part(c)).next());
        given || named.is_some_and(|from| READS_A_FILE.contains(&from))
    })
}

/// The first line of `code` and the lines after it that belong to it: indented, empty, or closing a
/// bracket.
fn block_from(code: &str) -> &str {
    let mut end = code.find('\n').unwrap_or(code.len());
    for line in code[end..].split_inclusive('\n').skip(1) {
        if !(line.trim().is_empty() || line.starts_with([' ', '\t', '}', ')'])) {
            break;
        }
        end += line.len();
    }
    code.get(..end).unwrap_or(code)
}

/// Whether the `call` of `open` has a mode that only writes: `open(p, 'w')`, `open(p, mode="ab")`.
fn opens_to_write(call: &str) -> bool {
    let inner = call.split_once('(').map_or("", |(_, inner)| inner);
    let inner = inner.strip_suffix(')').unwrap_or(inner);
    let modes = split_top(inner, ',').into_iter().skip(1);
    let mut modes = modes.map(|(_, given)| {
        let given = given.trim();
        given.strip_prefix("mode").map_or(given, |mode| {
            mode.trim_start().trim_start_matches('=').trim_start()
        })
    });
    modes.next().is_some_and(|mode| {
        let quoted = mode.len() > 2 && mode.starts_with(['\'', '"']);
        quoted && mode.contains(['w', 'a', 'x']) && !mode.contains('+')
    })
}

/// Calls that read the text of a file, by their last name.
const READS_A_FILE: &[&str] = &[
    "load",
    "loads",
    "open",
    "parse",
    "read",
    "readFile",
    "readFileSync",
    "readSync",
    "read_bytes",
    "read_text",
    "require",
];

/// Whether the value at `at..end` reaches what starts a program at `from` (a call, or a template
/// of zx's or Bun's `$`) as the key's path, made a path at most ([`MAKES_A_PATH`]): a Solana CLI
/// given it reads the key itself. Not when it is read on its way (`open(p).read()`), or is a
/// variable the code gave the file's text (`key = open(p).read()`, [`READS_A_FILE`]): the program
/// is then given the key.
pub(super) fn gives_the_path(code: &str, at: usize, end: usize, from: usize) -> bool {
    let made = calls::around(code, at)
        .iter()
        .filter(|b| b.start > from && !b.function.is_empty())
        .all(|b| MAKES_A_PATH.contains(&last_name(b.function)));
    let name = &code[at..end];
    let read = is_name(name)
        && value_of(code, name, at).is_some_and(|value| {
            let value = &value[..value.find([';', '\n']).unwrap_or(value.len())];
            READS_A_FILE
                .iter()
                .any(|call| value.contains(&format!("{call}(")))
        });
    made && !read
}

/// Whether `program` is a Solana CLI ([`ON_CHAIN`]) and the `text` of the command that starts it
/// names no upload ([`names_a_network_program`]).
pub(super) fn solana_cli(program: &str, text: &str) -> bool {
    ON_CHAIN.contains(&base_name(program).as_str()) && !names_a_network_program(text)
}

/// The first word of a command, as code writes it (`(['npx', 'anchor', …`, `('npx', ['anchor', …`,
/// `` (`solana … ``, `f"solana …"`, Deno's `({ cmd: ["solana", …`), past a starter ([`STARTERS`]).
pub(super) fn first_word(text: &str) -> &str {
    let quote = |c: char| matches!(c, '\'' | '"' | '`');
    let opens = |c: char| c.is_whitespace() || matches!(c, '(' | '[' | '{');
    let text = text.trim_start_matches(opens);
    // Deno's `Deno.run({ cmd: [...] })`.
    let text = text
        .strip_prefix("cmd:")
        .map_or(text, |rest| rest.trim_start_matches(opens));
    let text = match text.strip_prefix(['f', 'r', 'b']) {
        Some(rest) if rest.starts_with(quote) => rest,
        _ => text,
    };
    // Past a starter into Deno's `{ args: [...] }` too: `("npx", { args: ["anchor", …] })`, an
    // object's key no word of the command.
    let ends = |c: char| {
        c.is_whitespace() || quote(c) || matches!(c, ',' | ')' | '[' | ']' | '{' | '}' | ':')
    };
    let mut at = 0;
    while let Some(start) = text[at..].find(|c: char| !ends(c)) {
        let start = at + start;
        let end = text[start..]
            .find(ends)
            .map_or(text.len(), |len| start + len);
        let word = &text[start..end];
        let key = text[end..].trim_start().starts_with(':');
        if !STARTERS.contains(&word) && !key {
            return word;
        }
        at = end;
    }
    ""
}
