//! Addresses that a command substitution prints: `solana transfer $(solana address -k bob.json) 1`. The
//! shell splits what an unquoted one prints, but an address is one word.

use crate::context::{is_one_word, Argv, GROUPS};

use super::{base_name, expand_names, functions, lists, names_test_cluster, parse, Parsed, Word};

/// Longest script that is read.
const MAX_SCRIPT: usize = 1024;

/// What may begin another command or redirect this one.
const OPERATORS: &[char] = &['\n', ';', '&', '|', '<', '>', '(', ')', '`'];

/// What the line gives its variables ([`lists`]).
type Given = [(String, Vec<String>)];

impl Parsed {
    /// Take each argument of a Solana CLI that is such an address for one word. Not where the command names
    /// a test cluster: with an open word it has no opinion there, while several plain transfers in one call
    /// ask.
    pub fn join_addresses(&mut self) {
        let script = |w: &Word| match w.dynamic && w.splits {
            true => script_in(&w.text).map(str::to_string),
            false => None,
        };
        let mut given = None;
        let mut joined = Vec::new();
        for (at, cmd) in self.commands.iter().enumerate() {
            let cli = cmd.is_family() || cmd.words.first().is_some_and(|w| w.dynamic);
            if !cli || !cmd.words.iter().any(|w| script(w).is_some()) {
                continue;
            }
            let given = given.get_or_insert_with(|| lists(self));
            let mut words = cmd.words.clone();
            let from = arguments_from(&cmd.words, given);
            for word in words.iter_mut().skip(from) {
                if script(word).is_some_and(|script| prints_address(&script, self, given)) {
                    word.splits = false;
                }
            }
            if !names_test_cluster(&words) {
                joined.push((at, words));
            }
        }
        for (at, words) in joined {
            self.commands[at].words = words;
        }
    }
}

/// The script of the command substitution that `word` ends in, when it has no other expansion.
fn script_in(word: &str) -> Option<&str> {
    let (before, script) = match word.split_once("$(") {
        Some((before, rest)) => (before, rest.strip_suffix(')')?),
        None => {
            let (before, rest) = word.split_once('`')?;
            (before, rest.strip_suffix('`')?)
        }
    };
    let plain = !before.contains(['$', '`', '*', '?', '[', '{']);
    (plain && script.len() <= MAX_SCRIPT).then_some(script)
}

/// Where the arguments of a Solana CLI's subcommand begin, past the last word when the line does not show
/// which it is. Before them, a substitution that prints nothing would leave its place to the next word.
fn arguments_from(words: &[Word], given: &Given) -> usize {
    let argv = Argv::from_shell(words);
    let after = |verb: &str| {
        let at = words
            .iter()
            .position(|w| std::ptr::eq(w.text.as_str(), verb));
        at.map_or(words.len(), |at| at + 1)
    };
    let mut positionals = argv.positionals.iter().copied();
    let first = positionals.next().unwrap_or_default();
    let values = expand_names(first, &|name| values_of(name, given)).unwrap_or_default();
    let is_verb = |value: &String| value.starts_with(|c: char| c.is_ascii_alphabetic());
    if values.is_empty() || !values.iter().all(is_verb) {
        return words.len();
    }
    if !values.iter().any(|value| GROUPS.contains(&value.trim())) {
        return after(first);
    }
    // `program extend`
    let second = positionals.next().filter(|word| !word.contains(['$', '`']));
    second.map_or(words.len(), after)
}

fn values_of(name: &str, given: &Given) -> Option<Vec<String>> {
    let values = given.iter().find(|(n, _)| n == name);
    values.map(|(_, values)| values.clone())
}

/// Whether `script` is one command that prints an address and nothing else: `solana address` or
/// `solana-keygen pubkey`, with the options that name a key.
fn prints_address(script: &str, line: &Parsed, given: &Given) -> bool {
    let script = script.trim();
    // `2>/dev/null`
    let silenced = script.strip_suffix("/dev/null").map(str::trim_end);
    let script = silenced
        .and_then(|s| s.strip_suffix(" 2>"))
        .unwrap_or(script);
    if script.contains(OPERATORS) {
        return false;
    }
    let parsed = parse(script);
    let [cmd] = parsed.commands.as_slice() else {
        return false;
    };
    let Some((program, args)) = cmd.words.split_first() else {
        return false;
    };
    // What the environment gives a variable is a word and no flag, as everywhere.
    let plain = |name: &str| Some(values_of(name, given).unwrap_or_else(|| vec!["x".to_string()]));
    let one_word = |w: &Word| match w.dynamic || w.splits {
        true => expand_names(&w.text, &plain).is_some_and(|v| v.iter().all(|v| is_one_word(v))),
        false => !w.text.is_empty(),
    };
    let args_text: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
    let prints = match base_name(&program.text).as_str() {
        "solana" => names_address(&args_text),
        "solana-keygen" => match args_text[..] {
            ["pubkey"] => true,
            ["pubkey", file] => !file.starts_with('-'),
            _ => false,
        },
        _ => false,
    };
    prints
        && !parsed.unparseable
        // No wrapper, keyword or assignment before it, and no function of that name.
        && script.starts_with(program.text.as_str())
        && functions::called(line, &program.text).is_none()
        && args.iter().all(one_word)
}

/// Whether the arguments of `solana` are `address` and options that each name a key, a config or a
/// cluster. Others, such as `--verbose`, print more.
fn names_address(args: &[&str]) -> bool {
    let mut args = args.iter();
    let mut named = false;
    while let Some(arg) = args.next() {
        match *arg {
            "address" if !named => named = true,
            "-k" | "--keypair" | "-C" | "--config" | "-u" | "--url" => {
                if !args.next().is_some_and(|value| !value.starts_with('-')) {
                    return false;
                }
            }
            arg if ["--keypair=", "--config=", "--url="]
                .iter()
                .any(|option| arg.starts_with(option)) => {}
            _ => return false,
        }
    }
    named
}
