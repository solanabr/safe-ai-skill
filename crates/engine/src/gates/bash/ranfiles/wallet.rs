use std::ops::Range;

use super::checks::{
    only_checked, other_spellings, redefines_a_check, spelled_otherwise, Replaced, ANSWERS_ONLY,
};
use super::discovery::Kind;
use super::key_use::{
    assigned_past, assigned_to, assigned_whole, calls_to, check_at, destructured_keypair,
    first_word, given_by, gives_the_path, held_keypair, in_the_environment, last_name,
    loads_a_keypair, path_goes, returned_by, returned_from, secret_taken, solana_cli,
    starts_a_solana_cli, Own, PathGoes, PASSES, SENDS, SIGNS_WITH,
};
#[cfg(doc)]
use super::keys_sent;
use super::program_imports::{imported_system, imports, statements, Starts};
use super::programs::{may_send, program_starts_from, rebuilt_line, rebuilt_template, Rebuilt};
#[cfg(doc)]
use super::signers::SIGNS;
use super::signers::{names_made_at_run_time, Signers, Trust};
use super::source::{code_words, text_spans};
use super::wrappers;
use super::{names_a_network_program, CliLines};
use crate::gates::envread::calls;
use crate::gates::envread::scopes::Scopes;
use crate::gates::{envread, secrets};

/// Calls that load the default Solana wallet themselves (or the one `ANCHOR_WALLET` names), by
/// their last two names: Anchor's provider and wallet (`AnchorProvider.env()`, `Wallet.local()`,
/// `NodeWallet.local()`) and anchorpy's (`Wallet.local()`, `Provider.local()`, `Provider.env()`).
const DEFAULT_WALLETS: &[&str] = &[
    "AnchorProvider.env",
    "AnchorProvider.local",
    "NodeWallet.local",
    "Wallet.local",
    "Provider.local",
    "Provider.env",
];

/// Loaders of a keypair file that load the default wallet when they are given no path:
/// `@solana-developers/helpers`' and gill's.
const DEFAULT_FILES: &[&str] = &["getKeypairFromFile", "loadKeypairSignerFromFile"];

/// The members a provider, a wallet or a Umi context holds its keypair in: Anchor's and anchorpy's
/// `provider.wallet`, `wallet.payer`, Umi's `umi.identity` and `umi.payer`.
pub(super) const KEYPAIR_MEMBERS: &[&str] = &["wallet", "payer", "identity"];

/// The loader of the default wallet that `code` calls ([`DEFAULT_WALLETS`], [`DEFAULT_FILES`]).
pub(super) fn default_loader(code: &str) -> &'static str {
    DEFAULT_WALLETS
        .iter()
        .chain(DEFAULT_FILES)
        .find(|call| code.contains(&format!("{call}(")))
        .unwrap_or(&"a wallet loader")
}

/// The deny reason for code that sends the key of the wallet one of [`DEFAULT_WALLETS`] or
/// [`DEFAULT_FILES`] loads.
pub(super) fn default_wallet_reason(code: &str) -> String {
    let call = default_loader(code);
    format!(
        "Credential store blocked (`{call}()`, which loads the default Solana wallet): the code \
         takes the wallet's secret key and can send it, and code that sends a wallet's key is \
         denied at every tier. Sign on this machine and send the result, or run it yourself in a \
         terminal if you need it."
    )
}

/// The keypairs code loads without naming the wallet's file: a call of [`DEFAULT_WALLETS`], or of
/// [`DEFAULT_FILES`] given nothing, on a name the code has from a module and may not have
/// replaced ([`Signers::binds`]), as a [`calls::Holds::Wallet`] value: from where the call starts
/// to its closing bracket. Its comments and strings (`texts`) are no code.
pub(super) fn default_loaded<'a>(
    code: &'a str,
    texts: &[Range<usize>],
    signers: &Signers<'a>,
) -> Vec<calls::Value> {
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let mut found = Vec::new();
    for (name, given) in DEFAULT_WALLETS
        .iter()
        .map(|name| (*name, true))
        .chain(DEFAULT_FILES.iter().map(|name| (*name, false)))
    {
        let call = format!("{name}(");
        for (at, _) in code.match_indices(&call) {
            let open = at + call.len() - 1;
            let nothing = code[open + 1..].trim_start().starts_with(')');
            if code[..at].ends_with(part) || secrets::in_spans(texts, at) || !(given || nothing) {
                continue;
            }
            let brackets = calls::around(code, open + 1);
            let Some(bracket) = brackets.first().filter(|b| b.function.ends_with(name)) else {
                continue;
            };
            if signers.binds(bracket, Trust::Loads) {
                found.push(calls::Value {
                    at: bracket.start,
                    end: bracket.start + bracket.text.len(),
                    holds: calls::Holds::Wallet,
                });
            }
        }
    }
    found
}

/// Where the keypair code holds at `..end` ends, past the members that hold it
/// ([`KEYPAIR_MEMBERS`]): `provider.wallet.payer`, `w?.payer`.
pub(super) fn keypair_end(code: &str, end: usize) -> usize {
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let mut end = end;
    loop {
        let rest = &code[end..];
        let member = rest.strip_prefix('?').unwrap_or(rest).strip_prefix('.');
        let held = member.and_then(|member| {
            KEYPAIR_MEMBERS
                .iter()
                .find(|name| {
                    member
                        .strip_prefix(**name)
                        .is_some_and(|after| !after.starts_with(part))
                })
                .map(|name| rest.len() - member.len() + name.len())
        });
        match held {
            Some(length) => end += length,
            None => return end,
        }
    }
}

/// Whether code can send the key of the Solana keypair file `path` that it names, as it spells it
/// or another way ([`other_spellings`]), use by use ([`calls::sends_key_text`]). Its text goes to a
/// request or to a program that sends it, as [`calls::sends_text_of`] follows it, past the calls
/// that only read, decode or wrap it ([`PASSES`]), but where a use:
/// - **loads a keypair** ([`SIGNS`]) with a library the code imports ([`Signers`]), into a
///   variable or out of a function of the code's own ([`returned_by`]): the keypair signs and keeps
///   the key; its secret ([`secret_taken`]: `kp.secretKey`, `bytes(kp)`) is the text again;
/// - **signs** with the secret, given as the key of a library's signing call ([`SIGNS_WITH`]:
///   `nacl.sign.detached(msg, kp.secretKey)`): nothing goes on; given as its message, it does;
/// - **checks** that the file is there ([`check_at`]) and no check is changed
///   ([`redefines_a_check`]): nothing goes on; a check the code replaces ([`Replaced`]) sends it;
/// - **starts a program** ([`Starts`], a command of zx's or Bun's `$` too): a Solana CLI
///   ([`starts_a_solana_cli`]) signs with it; one that uploads (a name of
///   [`names_a_network_program`]), or any in code that uploads or reaches the network, sends it.
///
/// A loader or a signing call the code makes itself, or takes from no library it imports, is any
/// other call. `raw` is the code as it is written ([`follows_key`]).
pub(super) fn key_sent<'a>(
    raw: &str,
    code: &'a str,
    path: &str,
    kind: Kind,
    modules: &calls::Modules<'a>,
    cli: &CliLines,
) -> bool {
    follows_key(raw, code, kind, Key::File(path), modules, false, cli) != calls::Followed::Nowhere
}

/// Where the key of a Solana keypair is followed from in code ([`follows_key`]).
pub(super) enum Key<'p> {
    /// The text of its file, as `path` and its other spellings name it ([`key_sent`]).
    File(&'p str),
    /// The keypairs the code loads without naming the file ([`default_loaded`]):
    /// `AnchorProvider.env()`, `Wallet.local()`, `getKeypairFromFile()`.
    Default,
}

/// Whether code of `kind` can send the key followed from `key`, use by use, as [`key_sent`]
/// judges each use, into the functions of its own `modules` too. A keypair is the key's until its
/// secret is taken ([`secret_taken`]), also through the members a provider or a wallet holds it in
/// ([`keypair_end`]): `provider.wallet.payer.secretKey`. Where the session reads what the code
/// `shows` (code typed on a line), what it shows of the key sends it too ([`held_keypair`]). Its
/// variables are told apart by `raw`, the code as it is written ([`Scopes`]).
pub(super) fn follows_key<'a>(
    raw: &str,
    code: &'a str,
    kind: Kind,
    key: Key,
    modules: &calls::Modules<'a>,
    shows: bool,
    cli: &CliLines,
) -> calls::Followed {
    use calls::{Holds, KeyUse};
    let path = match key {
        Key::File(path) => path,
        Key::Default => "",
    };
    let (comments, texts) = text_spans(code, kind);
    let redefined = redefines_a_check(code, &texts, kind);
    let trusted = !redefined && (path.is_empty() || !spelled_otherwise(code, path, &comments));
    let replaced = Replaced::of(code, &texts);
    let statements = statements(code);
    let imported = imports(code, &statements);
    let starts = Starts::of(&imported).with_templates(code, &texts, kind, &imported, &statements);
    let signers = Signers::of(code, &texts, kind, &imported, &statements);
    let away = names_a_network_program(code) || envread::code_reaches_network(code);
    let functions = calls::definitions(code);
    // Names made at run time: no loader or signing call can be told from what the code reads.
    let reflective = names_made_at_run_time(code, &texts, kind, &signers, &[]);
    let judge = |value: calls::Value| {
        let (at, end) = (value.at, value.end);
        // `with open(path) as f:` names `f`, which is no use of it.
        if code[..at].trim_end().ends_with(" as") {
            return KeyUse::Kept;
        }
        // A keypair goes on in a variable it is all of, or out of a function of the code's own
        // that returns it; given to a call, it signs.
        let held = keypair_end(code, end);
        if value.holds == Holds::Wallet && !secret_taken(code, &texts, at, held) {
            if assigned_whole(code, at, held) {
                return given_keypair(code, at, shows);
            }
            return match returned_by(code, &texts, kind, at) {
                Some(function) => {
                    KeyUse::KeypairsIn(given_by(code, function, &texts, kind, modules))
                }
                None => held_keypair(code, at, held, &functions, shows),
            };
        }
        // A Solana CLI given a known path can sign with it. An ask on a test cluster is an ask
        // about that action, not evidence that the code sends the key (`CliLines::refuses`).
        let started = |rebuilt: Option<Rebuilt>,
                       solana: bool,
                       sends: bool,
                       other: &dyn Fn() -> KeyUse<'a>| match rebuilt {
            Some(rebuilt) if cli.refuses(&rebuilt, solana) || !rebuilt.known_env => KeyUse::Sent,
            Some(_) if solana => KeyUse::Kept,
            None if solana => KeyUse::Sent,
            _ if sends => KeyUse::Sent,
            _ => other(),
        };
        if let Some(command) = starts.template_at(at) {
            let others = match path.is_empty() {
                true => command.to_string(),
                false => command.replace(path, ""),
            };
            let from = starts.template_start(at).unwrap_or(0);
            let rebuilt = gives_the_path(code, at, end, from)
                .then(|| rebuilt_template(code, command, at, end, path))
                .flatten();
            let solana = solana_cli(first_word(command), &others);
            let sends = names_a_network_program(command) || away;
            return started(rebuilt, solana, sends, &|| KeyUse::Any);
        }
        let brackets = calls::around(code, at);
        // The path of the file is no key: told in a message, it shows none of it, and a variable
        // that gets it holds the path still. What a function of the code's own returns is followed
        // as before, and so is code that may make a check read the file.
        if value.holds == Holds::Path && !redefined {
            let own = |bracket: &calls::Bracket| {
                // A program it starts may do anything with it, unless a Solana CLI, judged below.
                if replaced.runs(Some(bracket), None) || starts.runs(code, bracket, kind) {
                    return Some(Own::Reads);
                }
                // An error of the code's own (`new WalletError(…)`) tells as any other does.
                if calls::makes_an_error(bracket.function) {
                    return None;
                }
                modules.runs(&functions, bracket)?;
                let keeps = wrappers::keeps_its_argument(code, kind, &texts, bracket);
                Some(match keeps {
                    true => Own::Keeps,
                    false => Own::Reads,
                })
            };
            let top = brackets.last().map_or(at, |b| b.start);
            match path_goes(code, &texts, (at, end), own) {
                Some(PathGoes::Told) => return KeyUse::Kept,
                Some(PathGoes::On) => match returned_from(code, &texts, kind, top) {
                    None => return KeyUse::Path,
                    // Given back to the call that gave it, whose result is followed as the path.
                    Some(function)
                        if wrappers::takes(code, kind, &texts, function, &code[at..end]) =>
                    {
                        return KeyUse::Kept
                    }
                    Some(_) => {}
                },
                None => {}
            }
        }
        // A function of the code's own is no call of [`PASSES`] (its `load(p)`).
        let takes_it = |b: &&calls::Bracket| {
            let passes =
                PASSES.contains(&last_name(b.function)) && modules.runs(&functions, b).is_none();
            !b.function.is_empty() && !passes
        };
        let call = brackets.iter().find(takes_it);
        let is_loader = |call: &calls::Bracket<'a>| {
            loads_a_keypair(call.function) && signers.trusts(call, Trust::Loads)
        };
        // The keypair the loader `call` makes; None where its secret is taken from it.
        let loaded = |call: &calls::Bracket<'a>| {
            let end = call.start + call.text.len();
            if secret_taken(code, &texts, call.start, end) {
                return None;
            }
            if assigned_whole(code, call.start, end) {
                return Some(given_keypair(code, call.start, shows));
            }
            // Returned by a function of the code's own: its calls give the keypair.
            Some(match returned_by(code, &texts, kind, call.start) {
                Some(function) => {
                    KeyUse::KeypairsIn(given_by(code, function, &texts, kind, modules))
                }
                None => held_keypair(code, call.start, end, &functions, shows),
            })
        };
        // What a loader makes of the result of the call at `at` of a function of the code's own, with
        // where the loader stands: `Keypair.fromSecretKey(Uint8Array.from(readJson(p)))`.
        let made_of = |at: usize| {
            let around = calls::around(code, at);
            let loader = around.iter().find(takes_it)?;
            let trusted = !reflective && is_loader(loader);
            trusted
                .then(|| loaded(loader))
                .flatten()
                .map(|made| (made, loader.start))
        };
        // Where every call of the function `name` of the code's own puts the text it returns: a
        // variable, or a loader. None where one puts it anywhere else, or the code names the function
        // in another way.
        let returned_to = |name: &str| -> Option<Vec<(&'a str, Holds)>> {
            let calls = calls_to(code, name, &texts, kind, modules);
            if calls.is_empty() || code_words(code, name, &texts).count() != calls.len() + 1 {
                return None;
            }
            let mut parts = Vec::new();
            for (at, variable) in calls {
                if let Some(variable) = variable {
                    parts.push((variable, Holds::Text));
                    continue;
                }
                match made_of(at)? {
                    (KeyUse::Kept, _) => {}
                    (KeyUse::KeypairsIn(names), _) => {
                        parts.extend(names.into_iter().map(|name| (name, Holds::Wallet)))
                    }
                    (KeyUse::Keypair, start) => {
                        let line = code[..start].rfind(['\n', ';']).map_or(0, |i| i + 1);
                        parts.push((assigned_to(&code[line..start])?, Holds::Wallet));
                    }
                    _ => return None,
                }
            }
            Some(parts)
        };
        // The bodies that calls of a function of the code's own run, with the calls' arguments in place:
        // what the programs they start with the path do with it, the strictest. `const sh = (cmd) =>
        // execSync(cmd)` given `solana address -k ${p}` starts that line. None where none is started
        // with it.
        let helped = |bodies: Vec<(usize, String)>| {
            if bodies.is_empty() {
                return None;
            }
            let mut all = format!("{code}\n");
            let mut begins = Vec::new();
            for (call, body) in bodies {
                begins.push((all.len(), call));
                all.push_str(&body);
                all.push('\n');
            }
            let found = program_starts_from(&all, kind, code.len() + 1).into_iter();
            let found = found.filter(|start| !start.file).filter_map(|start| {
                let line = start.launched.unwrap_or_default();
                let given = line.contains(path) || line.contains(&path.replacen('~', "$HOME", 1));
                let begin = begins
                    .iter()
                    .rev()
                    .find(|(begin, _)| *begin <= start.span.start);
                let known = start.known.zip(begin).map(|(mut known, (_, call))| {
                    known.at = *call;
                    known
                });
                let solana = solana_cli(first_word(&line), &line.replace(path, ""));
                let sends = names_a_network_program(&line) || away;
                given.then(|| started(known, solana, sends, &|| KeyUse::Any))
            });
            found.max_by_key(|used| match used {
                KeyUse::Kept => 0,
                KeyUse::Sent => 2,
                _ => 1,
            })
        };
        let of_a_path = value.holds == Holds::Path && !path.is_empty();
        // Given to a function of the code's own all of whose result a variable gets, it goes where
        // that function takes it, and what the function returns goes to the variable: a value a
        // function of the code's own returns ([`returned_from`]) goes to the variables its calls
        // give, beside where its place says.
        let any = |call: Option<&calls::Bracket>| {
            if let Some(call) = call {
                let end = call.start + call.text.len();
                let start = code[..call.start].rfind(['\n', ';']).map_or(0, |i| i + 1);
                let given = modules.parameter_of(&functions, call).is_some();
                let assigned = assigned_whole(code, call.start, end)
                    && assigned_to(&code[start..call.start]).is_some();
                if given && assigned {
                    return KeyUse::Kept;
                }
                // A program that keeps it gives nothing of it back: `console.log(sh(`solana …`))`.
                let bodies = || wrappers::body_given(code, kind, &texts, call.start, call.function);
                if given && of_a_path && matches!(helped(bodies()), Some(KeyUse::Kept)) {
                    return KeyUse::Kept;
                }
                if let Some((made, _)) = given.then(|| made_of(call.start)).flatten() {
                    return made;
                }
            }
            let top = brackets.last().map_or(at, |b| b.start);
            match returned_from(code, &texts, kind, top) {
                Some(function) => match returned_to(function) {
                    Some(parts) => KeyUse::Parts(parts),
                    None => KeyUse::AlsoIn(given_by(code, function, &texts, kind, modules)),
                },
                None => KeyUse::Any,
            }
        };
        let checked = check_at(code, at, end);
        if replaced.runs(call, checked) {
            return KeyUse::Sent;
        }
        // A check that answers only whether the file is there shows none of the key, however else
        // the code spells the file.
        let answers = !redefined && checked.is_some_and(|name| ANSWERS_ONLY.contains(&name));
        if (trusted && checked.is_some()) || answers {
            return KeyUse::Kept;
        }
        let Some(call) = call else {
            return any(None);
        };
        let loads = is_loader(call);
        let signs = SIGNS_WITH.contains(&last_name(call.function))
            && call.argument > 0
            && signers.trusts(call, Trust::Signs);
        // In code that may make their names at run time, a loader or a signing call may be any
        // code the script made, given the key.
        if reflective && (loads || signs) {
            return KeyUse::Sent;
        }
        if loads {
            return loaded(call).unwrap_or_else(|| any(None));
        }
        if signs {
            return KeyUse::Kept;
        }
        match starts.runs(code, call, kind) {
            true => {
                let bodies = || wrappers::bodies_given(code, kind, &texts, at, &code[at..end]);
                if let Some(used) = of_a_path.then(|| helped(bodies())).flatten() {
                    return used;
                }
                let rebuilt = gives_the_path(code, at, end, call.start)
                    .then(|| rebuilt_line(code, call, at, end, path))
                    .flatten();
                let solana = starts_a_solana_cli(code, call, path);
                let sends = names_a_network_program(call.text) || away;
                started(rebuilt, solana, sends, &|| any(Some(call)))
            }
            false => any(Some(call)),
        }
    };
    let scopes = Scopes::of(raw, kind == Kind::Python);
    match key {
        Key::File(path) => {
            let mut files = vec![path];
            files.extend(other_spellings(code, path, &comments));
            calls::sends_key_text(code, &files, modules, Some(&scopes), shows, judge)
        }
        Key::Default => {
            let loaded = default_loaded(code, &texts, &signers);
            match loaded.is_empty() {
                true => calls::Followed::Nowhere,
                false => {
                    calls::sends_loaded_key(code, loaded, modules, Some(&scopes), shows, judge)
                }
            }
        }
    }
}

/// Where the keypair at `at` goes, which is all that its statement gives a variable: into the parts it is
/// taken apart into, or the variable, also past an `if` on its line ([`assigned_past`]).
fn given_keypair(code: &str, at: usize, shows: bool) -> calls::KeyUse<'_> {
    destructured_keypair(code, at, shows)
        .or_else(|| assigned_past(code, at).map(|name| calls::KeyUse::KeypairsIn(vec![name])))
        .unwrap_or(calls::KeyUse::Keypair)
}

/// Whether code `text`, `read` as the path scan reads it, can send the key of the Solana keypair
/// `path` it names ([`keys_sent`]): it may send ([`may_send`]), a line that names it sends
/// ([`sent_directly`]) or a use of its key can reach a request or a program ([`key_sent`]), into
/// the functions of its `modules` too, and it does more than check that it is there
/// ([`only_checked`]).
pub(super) fn keypair_sent<'a>(
    text: &str,
    read: &'a str,
    path: &str,
    kind: Kind,
    modules: &calls::Modules<'a>,
    cli: &CliLines,
) -> bool {
    may_send(text)
        && (sent_directly(read, path, kind, cli) || key_sent(text, read, path, kind, modules, cli))
        && !only_checked(read, path, kind)
}

/// Whether a line of code of `kind` that names `path` also sends ([`SENDS`]):
/// `requests.post(u, data=open(p).read())`, whatever else the code does with the file. Not a line that
/// names no upload ([`names_a_network_program`]) and gives `path`, each time it names it, to a program
/// it starts that is a Solana CLI (`subprocess.run(['solana', 'balance', '--keypair', p])`), as a path
/// ([`gives_the_path`]): one signs with it there, as when a variable holds it ([`key_sent`]). Nor one
/// that starts a program with the path in its environment alone, where that line typed is not refused
/// (`subprocess.run(['npm', 'test'], env={…, 'ANCHOR_WALLET': p})`).
pub(super) fn sent_directly(text: &str, path: &str, kind: Kind, cli: &CliLines) -> bool {
    let mut starts = None;
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        let start = at;
        at += line.len();
        let lower = line.to_ascii_lowercase();
        if !line.contains(path)
            || !(SENDS.iter().any(|send| lower.contains(send))
                || (kind == Kind::Python && imported_system(line)))
        {
            continue;
        }
        let starts = starts.get_or_insert_with(|| {
            let statements = statements(text);
            let imported = imports(text, &statements);
            let (_, texts) = text_spans(text, kind);
            Starts::of(&imported).with_templates(text, &texts, kind, &imported, &statements)
        });
        let solana_cli = line.match_indices(path).all(|(i, _)| {
            let (at, end) = (start + i, start + i + path.len());
            // A program started with the path: its line typed has its say ([`CliLines`]).
            let kept = |rebuilt: Option<Rebuilt>, solana: bool| match rebuilt {
                Some(rebuilt) => !cli.refuses(&rebuilt, solana) && solana && rebuilt.known_env,
                None => false,
            };
            if let Some(command) = starts.template_at(at) {
                let from = starts.template_start(at).unwrap_or(0);
                let rebuilt = gives_the_path(text, at, end, from)
                    .then(|| rebuilt_template(text, command, at, end, path))
                    .flatten();
                return kept(
                    rebuilt,
                    solana_cli(first_word(command), &command.replace(path, "")),
                );
            }
            let brackets = calls::around(text, at);
            let call = brackets
                .iter()
                .find(|b| !b.function.is_empty() && !PASSES.contains(&last_name(b.function)));
            call.is_some_and(|call| {
                let rebuilt = gives_the_path(text, at, end, call.start)
                    .then(|| rebuilt_line(text, call, at, end, path))
                    .flatten();
                let told = in_the_environment(text, at, call.start);
                starts.runs(text, call, kind)
                    && kept(rebuilt, told || starts_a_solana_cli(text, call, path))
            })
        });
        if !solana_cli || names_a_network_program(&line.replace(path, "")) {
            return true;
        }
    }
    false
}
