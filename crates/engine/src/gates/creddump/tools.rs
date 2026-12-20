//! Solana tools that sign with the keypair one of their options names, as `solana` does with `-k`. At Off and
//! Relaxed that may be a stored one ([`super::signer_uses`]). On a test cluster it has no opinion; on mainnet, and
//! on a cluster that cannot be told, the command asks like a transfer there. What else they are given is a file they
//! may send elsewhere (`mplx toolbox storage upload`). Without such an option `metaboss` and `sugar` sign with the
//! Solana CLI's default keypair, a stored one ([`Tool::signs_by_default`]), and so do `spl-stake-pool`,
//! `spl-single-pool` and `solana-bench-tps`, whose keypair paths stay a credential path to the other checks.

use crate::context::shell::{Parsed, SimpleCommand, Word};
use crate::context::{self, Argv, Network};

/// One of these tools.
pub(super) struct Tool {
    name: &'static str,
    /// The options that name its cluster.
    cluster: &'static [&'static str],
    /// The config file that does without them.
    config: Option<&'static str>,
    /// Its cluster when that names none either.
    default: Network,
    /// Whether `-c` and `--config` name another such file.
    other_config: bool,
    /// The subcommands that take a keypair and only read.
    reads: &'static [&'static str],
    /// Without a keypair option it signs with the Solana CLI's default one, but for these subcommands, which
    /// sign nothing: `None` for a tool that takes its keypair from elsewhere.
    unsigned: Option<&'static [&'static str]>,
    /// The options that name the keypair it signs with instead of the default one; `None` for any keypair
    /// option ([`Tool::keypairs`]). A tool with a list here keeps its keypair paths a credential path to the
    /// other checks, as before it was in this table: no stored keypair is let through for it.
    replaces: Option<&'static [&'static str]>,
}

/// Options before the subcommand that take a value, beside a tool's cluster options.
const GLOBAL_VALUES: &[&str] = &[
    "-r",
    "--rpc",
    "--rpc-url",
    "-T",
    "--timeout",
    "-l",
    "--log-level",
    "-C",
    "--config",
    "-k",
    "--keypair",
    "--fee-payer",
];

const SOLANA_CONFIG: &str = "~/.config/solana/cli/config.yml";
const MPLX_CONFIG: &str = "~/.config/mplx/config.json";

const TOOLS: &[Tool] = &[
    Tool {
        name: "metaboss",
        cluster: &["-r", "--rpc"],
        config: Some(SOLANA_CONFIG),
        default: Network::Unknown,
        other_config: false,
        reads: &[],
        replaces: None,
        unsigned: Some(&[
            "check",
            "collections check-items",
            "collections get-items",
            "decode",
            "derive",
            "find",
            "help",
            "parse-errors",
            "snapshot",
        ]),
    },
    Tool {
        name: "mplx",
        cluster: &["-r", "--rpc"],
        config: Some(MPLX_CONFIG),
        default: Network::Devnet,
        other_config: true,
        reads: &[
            "agents fetch",
            "bg nft fetch",
            "cm fetch",
            "core asset fetch",
            "core collection fetch",
            "distro fetch",
            "genesis bucket fetch",
            "genesis fetch",
            "toolbox lut fetch",
            "toolbox sol balance",
            "toolbox storage balance",
        ],
        unsigned: None,
        replaces: None,
    },
    Tool {
        name: "solana-verify",
        cluster: &["-u", "--url"],
        config: Some(SOLANA_CONFIG),
        default: Network::Unknown,
        other_config: true,
        reads: &[],
        unsigned: None,
        replaces: None,
    },
    Tool {
        name: "squads-multisig-cli",
        cluster: &["--rpc-url"],
        config: None,
        default: Network::Mainnet,
        other_config: false,
        reads: &[],
        unsigned: None,
        replaces: None,
    },
    Tool {
        name: "sugar",
        cluster: &["-r", "--rpc-url"],
        config: Some(SOLANA_CONFIG),
        default: Network::Unknown,
        other_config: false,
        reads: &["guard show", "show", "verify"],
        unsigned: Some(&["hash", "help", "validate"]),
        replaces: None,
    },
    Tool {
        name: "spl-stake-pool",
        cluster: &["--url"],
        config: Some(SOLANA_CONFIG),
        default: Network::Unknown,
        other_config: true,
        reads: &[],
        unsigned: Some(&["help", "list", "list-all"]),
        replaces: Some(&["-k", "--keypair"]),
    },
    Tool {
        name: "spl-single-pool",
        cluster: &["-u", "--url"],
        config: Some(SOLANA_CONFIG),
        default: Network::Unknown,
        other_config: true,
        reads: &[],
        unsigned: Some(&["display", "help"]),
        replaces: Some(&[]),
    },
    Tool {
        name: "solana-bench-tps",
        cluster: &["-u", "--url"],
        config: Some(SOLANA_CONFIG),
        default: Network::Unknown,
        other_config: true,
        reads: &[],
        unsigned: Some(&[]),
        replaces: Some(&["-i", "--identity"]),
    },
];

impl Tool {
    /// Whether `name` is one of these tools'.
    pub(super) fn is_named(name: &str) -> bool {
        TOOLS.iter().any(|tool| tool.name == name)
    }

    /// The tool that `cmd` runs, by its bare name.
    pub(super) fn of(cmd: &SimpleCommand) -> Option<&'static Tool> {
        let name = cmd.words.first()?.text.as_str();
        TOOLS.iter().find(|tool| tool.name == name)
    }

    /// The words of `cmd` that name a keypair: `-k <path>`, `--keypair=<path>`, `--fee-payer-keypair <path>`,
    /// mplx's `-p` and `--payer <path>`.
    pub(super) fn keypairs(cmd: &SimpleCommand) -> Vec<usize> {
        let takes = |option: &str| {
            matches!(option, "-k" | "-p" | "--payer" | "--keypair-path")
                || (option.starts_with("--") && option.ends_with("keypair"))
        };
        let names = |i: &usize| match cmd.words[*i].text.split_once('=') {
            Some((option, _)) if option.starts_with('-') => takes(option),
            _ => takes(&cmd.words[*i - 1].text),
        };
        (1..cmd.words.len()).filter(names).collect()
    }

    /// Whether `cmd`, which runs this tool, signs with the Solana CLI's default keypair: it names no keypair of
    /// its own, and its subcommand may sign. Help and version output sign nothing.
    pub(super) fn signs_by_default(&self, cmd: &SimpleCommand) -> bool {
        let Some(unsigned) = self.unsigned else {
            return false;
        };
        let words = cmd.words.get(1..).unwrap_or_default();
        let help = ["-h", "--help", "-V", "--version"];
        if self.names_keypair(cmd) || words.iter().any(|w| help.contains(&w.text.as_str())) {
            return false;
        }
        // The subcommand, past the options before it.
        let mut plain: Vec<&str> = Vec::new();
        let mut words = words.iter().map(|w| w.text.as_str());
        while let Some(word) = words.next() {
            match word {
                _ if (GLOBAL_VALUES.contains(&word) || self.cluster.contains(&word))
                    && plain.is_empty() =>
                {
                    words.next();
                }
                _ if word.starts_with('-') && plain.is_empty() => {}
                _ if word.starts_with('-') => break,
                _ => plain.push(word),
            }
        }
        let names = |sub: &&str| plain.starts_with(&sub.split(' ').collect::<Vec<&str>>());
        !unsigned.iter().any(names)
    }

    /// Whether `cmd` names the keypair this tool signs with instead of the default one ([`Tool::replaces`]).
    fn names_keypair(&self, cmd: &SimpleCommand) -> bool {
        let Some(options) = self.replaces else {
            return !Tool::keypairs(cmd).is_empty();
        };
        let named = |word: &Word| {
            options
                .iter()
                .any(|option| match word.text.strip_prefix(option) {
                    Some(rest) => {
                        rest.is_empty() || rest.starts_with('=') || !option.starts_with("--")
                    }
                    None => false,
                })
        };
        cmd.words.iter().skip(1).any(named)
    }

    /// Whether the other checks let a stored keypair through in this tool's keypair options at Relaxed
    /// ([`super::signer_uses`]).
    pub(super) fn exempts(cmd: &SimpleCommand) -> bool {
        Tool::of(cmd).is_some_and(|tool| tool.replaces.is_none())
    }

    /// Why `parsed.commands[at]`, which runs this tool with a stored keypair, needs an approval, or, `refused`,
    /// is refused. `None` when it only reads or runs on a test cluster.
    pub(super) fn ask(
        &self,
        at: usize,
        line: &str,
        parsed: &Parsed,
        refused: bool,
    ) -> Option<String> {
        let cmd = &parsed.commands[at];
        let words = &cmd.words;
        let plain = words.iter().skip(1).map(|w| w.text.as_str());
        let plain: Vec<&str> = plain.take_while(|w| !w.starts_with('-')).collect();
        let reads = |sub: &&str| {
            let sub: Vec<&str> = sub.split(' ').collect();
            plain.starts_with(&sub)
        };
        if self.reads.iter().any(reads) {
            return None;
        }
        let place = match self.network(at, words, line, parsed) {
            Network::Mainnet => "mainnet",
            Network::Unknown => "a cluster that neither the command nor a config file names",
            _ => return None,
        };
        let what = plain
            .iter()
            .take(3)
            .fold(self.name.to_string(), |what, word| {
                let name = word.chars().all(|c| c.is_ascii_lowercase() || c == '-');
                if name {
                    format!("{what} {word}")
                } else {
                    what
                }
            });
        let option = self.cluster.last().unwrap_or(&"--url");
        let signer = match self.signs_by_default(cmd) {
            true => "the Solana CLI's default keypair",
            false => "a stored keypair",
        };
        let then = match refused {
            true => "from Medium no stored keypair signs for it; run it yourself if you intend it",
            false => "approve only if the user asked for it",
        };
        Some(format!(
            "safe-ai-skill: `{what}` signs with {signer} on {place}; {then}. On a test cluster it needs no \
             approval (`{option} https://api.devnet.solana.com`)."
        ))
    }

    fn network(&self, at: usize, words: &[Word], line: &str, parsed: &Parsed) -> Network {
        if let Some(network) = context::flag_network(words, self.cluster, line, parsed) {
            return network;
        }
        let Some(file) = self.config else {
            return self.default;
        };
        let option = |w: &Word| {
            w.text.starts_with("-c") || w.text.starts_with("-C") || w.text.starts_with("--config")
        };
        let other = self.other_config && words.iter().any(option);
        // The line may write the file, or move the folder it is in.
        let moved = line.contains("HOME=") || line.contains(&file[1..]);
        if other || moved {
            return Network::Unknown;
        }
        let mut network = context::config_network(file).unwrap_or(self.default);
        for (c, cmd) in parsed.commands[..at].iter().enumerate() {
            let sets = |word: &str| cmd.words.iter().skip(1).any(|w| w.text == word);
            let own = cmd.program() == self.name && file == MPLX_CONFIG;
            if !sets("config") || !(own || cmd.program() == "solana" && file == SOLANA_CONFIG) {
                continue;
            }
            let argv = Argv::from_shell(&cmd.words);
            let set = match argv.network() {
                _ if own => Network::Unknown,
                Some(network) if sets("set") => network,
                _ => continue,
            };
            network = match parsed.ran_before(c, at) {
                true => set,
                false => context::riskier(network, set),
            };
        }
        network
    }
}
