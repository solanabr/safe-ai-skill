use crate::context::{Argv, Network};
use crate::gates::bash::{is_solana_readonly, is_spl_readonly};

use super::output::EMITTERS;
use super::{
    base_name, inline, parse_into, spelled_commands, variables, Parsed, SimpleCommand, Word,
    MAX_DEPTH,
};

/// The solana-family programs the Bash gate classifies.
pub const FAMILY: &[&str] = &["solana", "spl-token", "anchor"];

/// Subcommands that send a transaction or sign, which neither [`GATED_SEGMENTS`] nor
/// [`FAMILY_VERBS`] names.
const OTHER_VERBS: &[&str] = &[
    "pay",
    "feature",
    "new-nonce",
    "address-lookup-table",
    "validator-info",
    "vote-update-commission",
    "vote-update-validator",
    "sign-offchain-message",
    "program-v4",
    "freeze",
    "thaw",
    "gc",
    "sync-native",
    "pause",
    "resume",
    "set-transfer-fee",
    "set-interest-rate",
    "set-transfer-hook",
    "update-metadata",
    "initialize-metadata",
    "legacy-idl",
];

/// Subcommands that do not, which the on-chain gate judges as well.
pub(super) const LOCAL_VERBS: &[&str] = &["config", "keygen", "test", "run"];

/// What the second word of a command group is when the command only reads (`program show`).
const READING_ACTIONS: &[&str] = &[
    "show",
    "dump",
    "get",
    "status",
    "fetch",
    "fetch-historical",
    "authority",
    "build",
    "parse",
    "type",
    "convert",
    "help",
];

/// Whether `word` is a subcommand that may move value or change who controls it.
pub(super) fn is_value_verb(word: &str) -> bool {
    is_gated_word(word) || FAMILY_VERBS.contains(&word) || OTHER_VERBS.contains(&word)
}

/// Value-moving or irreversible subcommand segments. A word is gated when one of its `.`- or
/// `-`-separated parts is one of these (`transfer`, `close-mint`, `set-upgrade-authority`,
/// `withdraw-from-vote-account`, `create-account`, `x.transfer`), or it holds `write-buffer`.
pub const GATED_SEGMENTS: &[&str] = &[
    "transfer",
    "deploy",
    "upgrade",
    "close",
    "authority",
    "authorize",
    "withdraw",
    "delegate",
    "stake",
    "mint",
    "burn",
    "approve",
    "revoke",
    "wrap",
    "unwrap",
    "erase",
    "create",
];

/// Whether `word` is a value-moving subcommand word (see [`GATED_SEGMENTS`]).
pub fn is_gated_word(word: &str) -> bool {
    let word = word.to_ascii_lowercase();
    word.contains("write-buffer")
        || word
            .split(['.', '-'])
            .any(|part| GATED_SEGMENTS.contains(&part))
}

/// Characters that continue a word for mention and gated-token matching.
fn is_mention_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

/// Value-moving subcommands of the solana CLIs. An expansion run as a program followed by one
/// of these (`$X transfer …`) may be a family command.
pub const FAMILY_VERBS: &[&str] = &[
    "transfer",
    "program",
    "deploy",
    "upgrade",
    "close",
    "close-mint",
    "close-vote-account",
    "withdraw-stake",
    "withdraw-from-vote-account",
    "withdraw-from-nonce-account",
    "withdraw-withheld-tokens",
    "delegate-stake",
    "deactivate-stake",
    "split-stake",
    "merge-stake",
    "redelegate-stake",
    "create-stake-account",
    "create-stake-account-checked",
    "create-vote-account",
    "create-nonce-account",
    "create-token",
    "create-account",
    "stake-authorize",
    "stake-authorize-checked",
    "stake-set-lockup",
    "vote-authorize-voter",
    "vote-authorize-withdrawer",
    "authorize",
    "authorize-nonce-account",
    "mint",
    "burn",
    "approve",
    "revoke",
    "wrap",
    "unwrap",
    "idl",
    "migrate",
];

/// Whether an expansion used as a program word could spell a solana-family program: it names
/// one (`$(printf %s ./solana)`, `$(which solana)`), or a fragment of the text it can expand to
/// is part of a family name (`$(echo sol)ana`, `${S}olana`, `$SOLANA_BIN`; [`name_fragments`]).
pub fn could_spell_family(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    mentions_family(&lower)
        || name_fragments(&lower)
            .iter()
            .filter(|f| f.len() >= 3)
            .any(|f| {
                ["solana", "anchor", "spltoken"]
                    .iter()
                    .any(|n| n.contains(f.as_str()))
            })
}

/// Programs in a command substitution that run the rest of their words (`$(command echo x)`).
pub(super) const TRANSPARENT: &[&str] = &["command", "builtin", "exec", "env"];

/// The fragments of an expansion's (lowercase) text that can end up in the name it expands to:
///
/// - each run of letters and digits in its literal text and variable names, in a substituted
///   command's program word, and in what an emitter prints (`$(echo x-sol)`);
/// - of another command's arguments, a whole word or last path segment (`$(ls bin | grep
///   sola)`): they name files and patterns (`$(cat solana-setup.sh)`), not its output.
///
/// A URL has none.
fn name_fragments(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    // For each open substitution, whether its command is an emitter; `None` before its program.
    let mut open: Vec<Option<bool>> = Vec::new();
    let mut backtick = false;
    for token in text.split_inclusive(|c: char| {
        c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')' | '{' | '}' | '<' | '>' | '`')
    }) {
        let end = token.chars().next_back().filter(|c| {
            c.is_whitespace()
                || matches!(c, ';' | '|' | '&' | '(' | ')' | '{' | '}' | '<' | '>' | '`')
        });
        let word = end.map_or(token, |c| &token[..token.len() - c.len_utf8()]);
        if !word.is_empty() && !word.contains("://") {
            let runs = match open.last_mut() {
                None => true,
                Some(emitter) => match *emitter {
                    Some(emitter) => emitter,
                    None => {
                        let program = base_name(word.trim_matches(['"', '\'']));
                        if !program.contains('=') && !TRANSPARENT.contains(&program.as_str()) {
                            *emitter = Some(EMITTERS.contains(&program.as_str()));
                        }
                        true
                    }
                },
            };
            if runs {
                out.extend(
                    word.split(|c: char| !c.is_ascii_alphanumeric())
                        .map(str::to_string),
                );
            } else {
                let last = word.rsplit('/').next().unwrap_or(word);
                out.push(last.trim_matches(['"', '\'', '*', '?']).replace('-', ""));
            }
        }
        match end {
            Some('(') => open.push(None),
            Some(')') => {
                open.pop();
            }
            Some('`') => {
                backtick = !backtick;
                if backtick {
                    open.push(None);
                } else {
                    open.pop();
                }
            }
            Some(';' | '|' | '&' | '\n') => {
                if let Some(emitter) = open.last_mut() {
                    *emitter = None;
                }
            }
            _ => {}
        }
    }
    out
}

/// Whether `cmd` runs an expansion as its program that could be a solana-family program:
/// the program word could spell one (`$(echo sol)ana`, `${S}olana`), the command line gives a
/// variable in it a family name (`X=solana; $X …`, `for p in solana; do $p …`), or its first
/// argument is a value-moving solana verb, after nothing but the CLIs' own cluster and signer
/// options (`$X transfer …`, `$X -um transfer …`; [`solana_verb_first`]).
/// `$EDITOR close-notes.md`, `$PKG run deploy` and `$(npm bin)/hardhat deploy` are not.
pub fn dynamic_family_program(cmd: &SimpleCommand, parsed: &Parsed) -> bool {
    let Some(program) = cmd.words.first().filter(|w| w.dynamic) else {
        return false;
    };
    // A literal one is not a family program.
    !literal_program(&program.text)
        && (could_spell_family(&program.text)
            || variables::may_name_cli(parsed, &program.text)
            || solana_verb_first(&cmd.words))
}

/// Whether the last part of an expansion's path is literal, which fixes the program (`$(npm
/// bin)/hardhat`).
pub(super) fn literal_program(text: &str) -> bool {
    text.rsplit_once('/')
        .is_some_and(|(_, last)| !last.is_empty() && !last.contains(['$', '`', ')', '}']))
}

/// Whether a command's first argument is a value-moving subcommand of the solana CLIs, past the
/// options that name their cluster, signer or token program. No other option is skipped: it may
/// be any program's (`$PKG --filter web deploy`).
fn solana_verb_first(words: &[Word]) -> bool {
    let mut at = 1usize;
    while let Some(word) = words.get(at).filter(|w| !w.dynamic) {
        let text = word.text.to_ascii_lowercase();
        if !text.starts_with('-') {
            return !text.contains(['.', '/']) && FAMILY_VERBS.contains(&text.as_str());
        }
        let (name, attached) = match text.split_once('=') {
            Some((name, _)) => (name, true),
            None => (text.as_str(), false),
        };
        let cluster = |w: &Word| {
            let t = w.text.to_ascii_lowercase();
            t.contains("://")
                || matches!(
                    t.as_str(),
                    "m" | "d" | "t" | "l" | "mainnet-beta" | "devnet" | "testnet" | "localhost"
                )
        };
        let value = match name {
            "-um" | "-ud" | "-ut" | "-ul" | "--program-2022" => false,
            "-u" if words.get(at.saturating_add(1)).is_some_and(cluster) => true,
            "-k" | "--url" | "--ws" | "--keypair" | "--fee-payer" | "--commitment"
            | "--provider.cluster" | "--provider.wallet" => !attached,
            _ => return false,
        };
        at = at.saturating_add(if value { 2 } else { 1 });
    }
    false
}

/// What a piece of shell text is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Text {
    /// Code the line hands a shell. The gates read it again.
    Handed,
    /// A script the line writes: an unknown subcommand counts too, and an expansion that may be a
    /// solana CLI.
    Script,
    /// A string in other code, often prose ([`reads_as_prose`]).
    String,
}

/// Whether `code` runs a value-moving solana-family command, or hides one in text that does not
/// parse. Prose naming a program (`anchor build failed`) does not.
pub(super) fn runs_family(code: &str, text: Text, depth: usize) -> bool {
    if code.trim().is_empty() {
        return false;
    }
    if depth >= MAX_DEPTH {
        return mentions_family(code);
    }
    let mut parsed = Parsed {
        prose: text == Text::String,
        ..Parsed::default()
    };
    parse_into(code, depth + 1, true, &mut parsed);
    let counts = |words: &[Word]| match text {
        Text::Handed => moves_value(words),
        Text::Script => moves_value(words) || unknown_subcommand(words),
        Text::String => (moves_value(words) || unknown_subcommand(words)) && !reads_as_prose(words),
    };
    let unread = || match quoted_segments(code) {
        // Code in another language, whose strings may be commands.
        segments if text != Text::Handed && !segments.is_empty() => segments
            .iter()
            .any(|s| runs_family(s, Text::String, depth + 1)),
        _ if text == Text::String => commands_spelled_in(code).any(|words| counts(&words)),
        _ => mentions_family(code),
    };
    parsed.opaque_mention
        || parsed.write_then_run
        || (parsed.unparseable && unread())
        || parsed
            .commands
            .iter()
            .any(|c| match spelled_commands(c, &parsed) {
                Some(commands) => commands.iter().any(|c| counts(&c.words)),
                None => {
                    counts(&c.words) || (text != Text::Handed && dynamic_family_program(c, &parsed))
                }
            })
}

/// The solana-family commands that text which does not parse (`Solana Foundation's docs`) spells, as
/// its words alone say.
fn commands_spelled_in(text: &str) -> impl Iterator<Item = Vec<Word>> + '_ {
    /// Most words read of one.
    const MAX_WORDS: usize = 24;
    let ends = |c: char| matches!(c, '\n' | ';' | '&' | '|' | '(' | ')' | '`' | '\'' | '"');
    text.split(ends).flat_map(|part| {
        let words: Vec<&str> = part.split_whitespace().collect();
        let starts = (0..words.len()).filter(|&at| FAMILY.contains(&base_name(words[at]).as_str()));
        let word = |text: &&str| Word {
            text: text.to_string(),
            ..Word::default()
        };
        let command = |at: usize| words.iter().skip(at).take(MAX_WORDS).map(word).collect();
        starts.map(command).collect::<Vec<_>>()
    })
}

/// Whether `words`, in a string of other code, may as well be prose: what they name is no action
/// (`solana program tests`), or a capitalized program's (`Solana Pay`), and nothing in them is what a
/// command acts on (an address, a key file, or for a program in lowercase a placeholder).
fn reads_as_prose(words: &[Word]) -> bool {
    let argv = Argv::from_shell(words);
    let acts = match argv.positionals.as_slice() {
        [first, ..] if is_gated_word(first) => true,
        [group, action, ..] if *group == "config" || is_value_verb(group) => {
            is_gated_word(action) || *action == "set"
        }
        _ => false,
    };
    let capital = words
        .first()
        .is_some_and(|w| inline::is_capitalized(&w.text));
    let operand = |w: &Word| {
        (!capital && w.text.contains(['$', '{', '%']))
            || w.text.ends_with(".json")
            || inline::is_address(&w.text)
    };
    (!acts || capital) && !words.iter().skip(1).any(operand)
}

/// Whether `words` are a solana-family command that may move value: its subcommand does, or is open.
/// One that names a test cluster itself moves none that counts.
pub(super) fn moves_value(words: &[Word]) -> bool {
    let program = words.first().map(|w| base_name(&w.text));
    let program = program.as_deref().unwrap_or_default();
    if !FAMILY.contains(&program) {
        return false;
    }
    let argv = Argv::from_shell(words);
    let word = |i: usize| argv.positionals.get(i).map(|w| w.to_ascii_lowercase());
    let Some(first) = word(0) else {
        return argv.uncertain_from == Some(0);
    };
    let open = argv.uncertain_from == Some(0) || first.contains(['$', '`']);
    let reads = match program {
        "solana" if is_solana_readonly(&first) => true,
        "spl-token" if is_spl_readonly(&first) => true,
        _ => word(1).is_some_and(|w| READING_ACTIONS.contains(&w.as_str())),
    };
    (open || ((first == "config" || is_value_verb(&first)) && !reads)) && !names_test_cluster(words)
}

/// Whether a solana-family command names a test cluster itself.
pub(super) fn names_test_cluster(words: &[Word]) -> bool {
    matches!(
        Argv::from_shell(words).network(),
        Some(Network::Devnet | Network::Testnet | Network::Localnet)
    )
}

/// Whether `words` are a `solana` or `spl-token` command whose subcommand is in no list: typed, it
/// asks, unless it names a test cluster. [`moves_value`] judges the others.
fn unknown_subcommand(words: &[Word]) -> bool {
    let mut args = words.iter().skip(1).map(|w| w.text.as_str());
    let Some(subcommand) = args.find(|t| !t.starts_with('-')) else {
        return false;
    };
    let subcommand = subcommand.to_ascii_lowercase();
    let program = words.first().map(|w| base_name(&w.text));
    let listed = match program.as_deref().unwrap_or_default() {
        "solana" => subcommand == "config" || is_solana_readonly(&subcommand),
        "spl-token" => is_spl_readonly(&subcommand),
        _ => true,
    };
    !listed && !is_value_verb(&subcommand) && !names_test_cluster(words)
}

/// The contents of the `'…'` and `"…"` strings in `text` (interpreter code).
fn quoted_segments(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(['\'', '"']) {
        let quote = rest[start..].chars().next().unwrap_or('"');
        let body = &rest[start + 1..];
        let Some(end) = body.find(quote) else {
            break;
        };
        out.push(&body[..end]);
        rest = &body[end + 1..];
    }
    out
}

/// Whether `text` names a solana-family program as code would: a word, or the last segment of
/// a path (`./solana`, `~/.local/…/bin/solana`, `/usr/bin/solana`), after removing quotes
/// (and, in a second reading, backslashes: `s\olana`), or holds ANSI-C quoting
/// (`$'\x73olana'`). `solana.exe` and `SOLANA` count; `solana-keygen`, `solana.so`, inner path
/// segments (`programs/anchor/x`) and URLs (`https://example.com/solana`) do not. Only text that
/// runs is scanned: data arguments of ordinary commands never are.
pub fn mentions_family(text: &str) -> bool {
    text.contains("$'") || readings(text).iter().any(|r| scan(r))
}

/// `text` lowercased with quotes removed: backslashes kept as separators (`C:\bin\solana`),
/// then also removed (`s\olana`).
fn readings(text: &str) -> [String; 2] {
    let unquoted: String = text
        .to_lowercase()
        .chars()
        .filter(|c| !matches!(c, '"' | '\''))
        .collect();
    let plain: String = unquoted.chars().filter(|&c| c != '\\').collect();
    [unquoted, plain]
}

/// Scan one reading for a program mention.
fn scan(text: &str) -> bool {
    // (word, counts as a program mention)
    let mut words: Vec<(&str, bool)> = Vec::new();
    let is_path_sep = |c: char| matches!(c, '/' | '\\');
    let tokens = text
        .split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    ';' | '|'
                        | '&'
                        | '('
                        | ')'
                        | '<'
                        | '>'
                        | ','
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | '`'
                        | '$'
                )
        })
        .filter(|token| !token.contains("://"))
        .flat_map(|token| token.split('='));
    for token in tokens {
        // In a path, only the last segment can be the program (`./solana`, `~/…/bin/solana`,
        // `$HOME/…/solana`, `C:\bin\solana.exe`); `programs/anchor/x` names none.
        // An npm scope (`@coral-xyz/anchor`) names a package, never a program.
        let segments: Vec<&str> = token.split(is_path_sep).collect();
        let package = segments.iter().any(|s| s.starts_with('@'));
        let last = segments.len().saturating_sub(1);
        for (i, segment) in segments.iter().enumerate() {
            let program_position = i == last && !package;
            for word in segment.split(|c: char| !is_mention_char(c)) {
                if !word.is_empty() {
                    words.push((word, program_position));
                }
            }
        }
    }
    let is_mention = |w: &str| {
        let w = w.trim_end_matches('.');
        let w = w.strip_suffix(".exe").unwrap_or(w);
        FAMILY.contains(&w)
    };
    words
        .iter()
        .any(|&(word, program)| program && is_mention(word))
}

/// Whether assigning `name` may change where the solana CLIs find their config or cluster. A
/// `SOLANA_*` or `ANCHOR_*` variable naming a signer, with a `WALLET`, `KEYPAIR` or `SIGNER`
/// part (`ANCHOR_WALLET`, `SOLANA_KEYPAIR_PATH`), names a key file, not a cluster.
fn is_config_var(name: &str) -> bool {
    let signer = || {
        name.split('_')
            .any(|part| matches!(part, "WALLET" | "KEYPAIR" | "SIGNER"))
    };
    matches!(name, "HOME" | "XDG_CONFIG_HOME")
        || ((name.starts_with("SOLANA_") || name.starts_with("ANCHOR_")) && !signer())
}

/// Record what `word`, an assignment to `name`, may do to the cluster the CLIs run on.
pub(super) fn note_config_var(out: &mut Parsed, name: &str, word: &Word) {
    match word.text.strip_prefix("ANCHOR_PROVIDER_URL=") {
        Some(url) if !word.dynamic => out.provider_urls.push(url.to_string()),
        _ => out.env_changed |= is_config_var(name),
    }
}

/// Whether `words` are `anchor test` or `anchor run` on a cluster they do not name.
pub(super) fn runs_project_script(words: &[Word]) -> bool {
    let argv = Argv::from_shell(words);
    words
        .first()
        .is_some_and(|w| base_name(&w.text) == "anchor")
        && matches!(argv.positionals.first(), Some(&("test" | "run")))
        && argv.network().is_none()
}
