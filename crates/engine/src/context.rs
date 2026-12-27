//! Execution context: network resolution and well-known directories.
//!
//! A command's cluster comes from its own flags first ([`explicit_network`]: `-u/--url`,
//! attached `-um`, `--url=m`, monikers, `-C/--config <file>` read for its `json_rpc_url`).
//! Without one, `solana` and `spl-token` use the CLI config ([`cli_network`]: the file the CLI
//! reads, read here, not `solana config get` run), and `anchor` uses `Anchor.toml` `[provider]
//! cluster` ([`anchor_network`]), falling back to the CLI config. An `ANCHOR_PROVIDER_URL` in the
//! hook environment may only make an anchor command riskier. Nothing here panics: a file that
//! cannot be read yields [`Network::Unknown`], or the CLI's own default where the CLI takes it.

mod anchor_toml;
mod forward;
pub mod shell;
mod unfollowed;

use std::cell::OnceCell;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::datadir::{self, DataDir};

pub use anchor_toml::{
    anchor_commands, anchor_localnet, anchor_toml_file_network, anchor_workspace,
    network_from_anchor_toml, toolchain_solana_version,
};
pub(crate) use forward::mainnet_forward;
pub(crate) use unfollowed::{expanded_names, sets_out_of_sight, sets_unfollowed};

/// Where the CLI config is in the home folder, when no `-C` names another file.
const CLI_CONFIG: &str = ".config/solana/cli/config.yml";

/// Largest `-C` config file or `Anchor.toml` read.
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

/// Resolved Solana cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// mainnet-beta.
    Mainnet,
    /// devnet.
    Devnet,
    /// testnet.
    Testnet,
    /// localhost validator.
    Localnet,
    /// Could not be determined.
    Unknown,
}

impl Network {
    /// Stable lowercase label.
    pub fn label(&self) -> &'static str {
        match self {
            Network::Mainnet => "mainnet",
            Network::Devnet => "devnet",
            Network::Testnet => "testnet",
            Network::Localnet => "localnet",
            Network::Unknown => "unknown",
        }
    }
}

/// Per-invocation execution context.
#[derive(Debug, Clone)]
pub struct Context {
    /// The cluster a `solana`/`spl-token` command naming none runs on (the CLI config).
    pub network: Network,
    /// The cluster an `anchor` command naming none runs on (`Anchor.toml`, else the CLI
    /// config).
    pub anchor_network: Network,
    /// The plugin data dir ([`plugin_data_dir`]) — where state lives.
    pub plugin_data: PathBuf,
    /// Project root for the session (the hook `cwd`): relative `-C` paths resolve here.
    pub project_dir: PathBuf,
}

impl Context {
    /// Build a context for `command` in the session `cwd`.
    ///
    /// The defaults are resolved only when some solana-family command in `command` names no
    /// cluster of its own (by either reading of its flags), so a command that needs none never
    /// reads the CLI config or `Anchor.toml`.
    pub fn build(command: &str, cwd: &Path) -> Context {
        Self::build_with(command, cwd, None)
    }

    /// [`Context::build`] with its state (the spend ledger) in `dir`, a data dir the caller
    /// already resolved, instead of one resolved again from the environment.
    pub fn build_in(command: &str, cwd: &Path, dir: &DataDir) -> Context {
        Self::build_with(command, cwd, Some(dir))
    }

    /// [`Context::build_in`] (or [`Context::build`] without `dir`) when the Solana rules run
    /// (`solana`, [`crate::policy::Policy::solana`]); without them no default cluster is
    /// resolved, so neither the CLI config nor `Anchor.toml` is read.
    pub fn build_gated(command: &str, cwd: &Path, dir: Option<&DataDir>, solana: bool) -> Context {
        if solana {
            return Self::build_with(command, cwd, dir);
        }
        Context {
            network: Network::Unknown,
            anchor_network: Network::Unknown,
            plugin_data: dir.map_or_else(plugin_data_dir, |d| d.path.clone()),
            project_dir: project_dir(cwd),
        }
    }

    fn build_with(command: &str, cwd: &Path, dir: Option<&DataDir>) -> Context {
        let parsed = parse_line(command, command);
        let cli = OnceCell::new();
        let cli_net = || *cli.get_or_init(cli_network);
        // A CLI in a variable the line sets is that CLI.
        let spelled = |c: &shell::SimpleCommand| {
            shell::spelled_commands(c, &parsed).unwrap_or_else(|| vec![c.clone()])
        };
        let commands: Vec<shell::SimpleCommand> =
            parsed.commands.iter().flat_map(spelled).collect();
        let needs_default = |anchor: bool| {
            commands.iter().any(|c| {
                let argv = Argv::from_shell(&c.words);
                c.is_family()
                    && (c.program() == "anchor") == anchor
                    // Unknown flags can leave the strict reading in doubt where the lenient one
                    // names no cluster and so needs the default.
                    && (explicit_network(&argv, Some(cwd)).is_none()
                        || lenient_explicit_network(&argv, Some(cwd)).is_none())
            })
        };
        let network = if needs_default(false) {
            cli_net()
        } else {
            Network::Unknown
        };
        let anchor_network = if needs_default(true) {
            anchor_network(cwd, cli_net)
        } else {
            Network::Unknown
        };
        Context {
            network,
            anchor_network,
            plugin_data: dir.map_or_else(plugin_data_dir, |d| d.path.clone()),
            project_dir: project_dir(cwd),
        }
    }
}

/// [`shell::parse`] of `command`, a part of `line` or all of it, with what is known of the variables
/// its Solana commands take: the cluster is spelled out where a cluster flag takes one that names a
/// known cluster (`--url "$RPC_URL"`), and a word the environment makes a single one splits no more. Nor
/// does an address that a substitution prints ([`shell::Parsed::join_addresses`]).
pub fn parse_line(command: &str, line: &str) -> shell::Parsed {
    let mut parsed = shell::parse(command);
    let splits_on_blanks = !line.contains("IFS");
    if splits_on_blanks {
        parsed.join_addresses();
    }
    let family = parsed.commands.iter().any(shell::SimpleCommand::is_family);
    if !family || parsed.opaque || parsed.commands.iter().any(sets_unseen) {
        return parsed;
    }
    let given = shell::lists(&parsed);
    let environment = |name: &str| {
        let shown = !UNSHOWN.contains(&name);
        Some(vec![environment_value(name, line).filter(|_| shown)?])
    };
    let family = parsed.commands.iter().filter(|cmd| cmd.is_family());
    let names = family.flat_map(|cmd| cmd.words.iter().flat_map(|w| expanded_names(&w.text)));
    let unfollowed: Vec<String> = names
        .filter(|name| unfollowed::sets_unfollowed(name, &parsed))
        .map(String::from)
        .collect();
    let unfollowed = |name: &str| unfollowed.iter().any(|n| n == name);
    for cmd in parsed.commands.iter_mut().filter(|cmd| cmd.is_family()) {
        let mut takes_url = false;
        for word in cmd.words.iter_mut().skip(1) {
            if word.splits && word.dynamic && splits_on_blanks {
                let values = shell::expand_names(&word.text, &environment);
                word.splits = !values.is_some_and(|values| values.iter().all(|v| is_one_word(v)));
            }
            let value = match kind(&word.text) {
                _ if std::mem::take(&mut takes_url) => word.text.as_str(),
                Kind::Attached(name, value) if URL_FLAGS.contains(&name) => value,
                Kind::TakesValue(name) => {
                    takes_url = URL_FLAGS.contains(&name);
                    continue;
                }
                _ => continue,
            };
            if let Some(network) = variable_network(value, line, &given, &unfollowed) {
                let flag = &word.text[..word.text.len() - value.len()];
                *word = shell::Word {
                    text: format!("{flag}{}", network.label()),
                    ..shell::Word::default()
                };
            }
        }
    }
    parsed
}

/// Whether a command may set variables whose names the line does not show: it sources a file, or takes
/// its assignments from an expansion (`export $(cat .env)`).
fn sets_unseen(cmd: &shell::SimpleCommand) -> bool {
    match cmd.program().as_str() {
        "source" | "." => true,
        "export" | "declare" | "typeset" => {
            let named = |w: &shell::Word| {
                w.text
                    .starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            };
            cmd.words.iter().any(|w| w.dynamic && !named(w))
        }
        _ => false,
    }
}

/// Whether an unquoted variable with this value stays one word, and no flag.
fn is_one_word(value: &str) -> bool {
    let plain = |c: char| c.is_ascii_alphanumeric() || "._-/:@%+,=~".contains(c);
    !value.is_empty() && !value.starts_with('-') && value.chars().all(plain)
}

/// The value the commands of `line` get for the variable `name` from this process's environment. `None`
/// when it has none, when the line mentions the name other than to expand it and so may set it, and
/// when another shell expands it (`doppler run -- sh -c '… $NAME'`), which may have another one.
fn environment_value(name: &str, line: &str) -> Option<String> {
    let value = std::env::var(name).ok()?;
    if sets_by_expansion(name, line) {
        return None;
    }
    let in_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    // The quote that is open where the name stands.
    let (mut open, mut read) = (None, 0);
    for (at, _) in line.match_indices(name) {
        open = line[read..at].chars().fold(open, |open, c| match open {
            None if matches!(c, '\'' | '"') => Some(c),
            Some(quote) if quote == c => None,
            open => open,
        });
        read = at;
        let (before, after) = (&line[..at], &line[at + name.len()..]);
        let dollar = before.strip_suffix('{').unwrap_or(before).strip_suffix('$');
        let expanded = dollar.is_some_and(|before| !before.ends_with('\\') && open != Some('\''));
        if !expanded && !before.ends_with(in_name) && !after.starts_with(in_name) {
            return None;
        }
    }
    Some(value)
}

/// Whether an expansion on the line sets `name` when nothing has (`${NAME:=x}`).
fn sets_by_expansion(name: &str, line: &str) -> bool {
    ["=", ":="]
        .map(|set| format!("${{{name}{set}"))
        .iter()
        .any(|e| line.contains(e))
}

/// The cluster that `value`, `$NAME` or `${NAME}`, names by moniker or RPC URL: the environment's, or,
/// where the line spells out what it sets (`given`), the riskiest of those and the environment's.
/// `None` when one is no known cluster, or the line may also set it in a way it does not spell out
/// (`unfollowed`, [`unfollowed::sets_unfollowed`]) and none of them is mainnet.
fn variable_network(
    value: &str,
    line: &str,
    given: &[(String, Vec<String>)],
    unfollowed: &dyn Fn(&str) -> bool,
) -> Option<Network> {
    let name = value.strip_prefix('$')?;
    let braced = name.strip_prefix('{').and_then(|n| n.strip_suffix('}'));
    let name = braced.unwrap_or(name);
    let values = match given.iter().find(|(n, _)| n == name) {
        Some(_) if sets_by_expansion(name, line) => return None,
        Some((_, set)) => set.iter().cloned().chain(std::env::var(name)).collect(),
        None => vec![environment_value(name, line)?],
    };
    let network = values.iter().map(|v| classify_url(v)).reduce(riskier)?;
    let network = match unfollowed(name) {
        true => riskier(network, Network::Unknown),
        false => network,
    };
    (network != Network::Unknown).then_some(network)
}

/// The cluster that another Solana tool names by one of `flags`, an RPC URL or a moniker, also from a
/// variable as for the CLIs ([`parse_line`]): the riskiest of several. `None` without such a flag.
pub(crate) fn flag_network(
    words: &[shell::Word],
    flags: &[&str],
    line: &str,
    parsed: &shell::Parsed,
) -> Option<Network> {
    let shown = !parsed.opaque && !parsed.commands.iter().any(sets_unseen);
    let given = shell::lists(parsed);
    let unfollowed = |name: &str| unfollowed::sets_unfollowed(name, parsed);
    let network = |value: &str| {
        let variable = variable_network(value, line, &given, &unfollowed).filter(|_| shown);
        variable.unwrap_or_else(|| classify_url(value))
    };
    // An unquoted variable can bring options of its own.
    let spelled = |word: &shell::Word| {
        let name = word.text.strip_prefix('$').filter(|_| word.splits);
        let name = name.unwrap_or_default().trim_matches(['{', '}']);
        let set = given.iter().filter(|(n, _)| n == name);
        let set = set.flat_map(|(_, values)| values.clone());
        let values = set.chain(environment_value(name, line).filter(|_| !name.is_empty()));
        let values: Vec<String> = values.collect();
        match values.iter().any(|v| v.trim_start().starts_with('-')) {
            true => {
                let words = values.iter().flat_map(|v| v.split_whitespace());
                words.map(String::from).collect()
            }
            false => vec![word.text.clone()],
        }
    };
    let words = words.iter().skip(1).take_while(|w| w.text != "--");
    let words: Vec<String> = words.flat_map(spelled).collect();
    let values = words.iter().enumerate().filter_map(|(i, word)| {
        let next = words.get(i + 1).map_or("", String::as_str);
        flags.iter().find_map(|flag| {
            let long = flag.starts_with("--");
            match word.strip_prefix(flag) {
                Some("") => Some(next),
                Some(rest) if long => rest.strip_prefix('='),
                Some(rest) => Some(rest.strip_prefix('=').unwrap_or(rest)),
                // `-yu devnet`
                None if long || !word.starts_with('-') || word.starts_with("--") => None,
                None => word.ends_with(&flag[1..]).then_some(next),
            }
        })
    });
    values.map(network).reduce(riskier)
}

/// The cluster that the config file of a Solana tool names: the `rpcUrl` of a JSON file, else what the
/// CLI reads from it. `None` when a JSON file is not there or names none.
pub(crate) fn config_network(file: &str) -> Option<Network> {
    if !file.ends_with(".json") {
        return Some(config_file_network(file, None));
    }
    let path = named_file(file, None).filter(|path| crate::localfs::exists(path))?;
    let text = read_small_file(&path).unwrap_or_default();
    match serde_json::from_str::<serde_json::Value>(&text) {
        Ok(config) => match &config["rpcUrl"] {
            serde_json::Value::Null => None,
            url => Some(url.as_str().map_or(Network::Unknown, classify_url)),
        },
        Err(_) => Some(Network::Unknown),
    }
}

/// Resolve the network of the first solana-family command in `command`, run in `cwd`: its
/// own flags ([`explicit_network`]), else [`anchor_network`] for `anchor` and
/// [`cli_network`] for the rest. [`Network::Unknown`] when nothing resolves.
pub fn resolve_network(command: &str, cwd: &Path) -> Network {
    let parsed = parse_line(command, command);
    let Some(cmd) = parsed.commands.iter().find(|c| c.is_family()) else {
        return Network::Unknown;
    };
    if let Some(net) = explicit_network(&Argv::from_shell(&cmd.words), Some(cwd)) {
        return net;
    }
    if cmd.program() == "anchor" {
        anchor_network(cwd, cli_network)
    } else {
        cli_network()
    }
}

/// The cluster an `anchor` command naming none targets: the nearest `Anchor.toml` (cwd, then
/// its ancestors, as anchor discovers it) `[provider] cluster`, else `cli`. A cluster value
/// that names no recognizable cluster is [`Network::Unknown`]. `ANCHOR_PROVIDER_URL`, when
/// set, can only make the result riskier: the hook environment may be repo-controlled.
pub fn anchor_network(cwd: &Path, cli: impl FnOnce() -> Network) -> Network {
    let base = network_from_anchor_toml(cwd).unwrap_or_else(cli);
    match std::env::var("ANCHOR_PROVIDER_URL") {
        Ok(url) if !url.trim().is_empty() => riskier(base, classify_url(&url)),
        _ => base,
    }
}

/// The CLI config's cluster: the `json_rpc_url` of the file `solana` reads when no `-C` names one,
/// `~/.config/solana/cli/config.yml` in `$HOME` or, where that is unset or empty, in the account's
/// home ([`cli_config_network`]). The file is read here rather than `solana config get` run, so how
/// busy the machine is cannot change the answer. Without a home the CLI takes its default, mainnet.
pub fn cli_network() -> Network {
    // Test builds (`test-hooks`) may make the read slow, to reach the hooks' deadline from inside a gate.
    #[cfg(feature = "test-hooks")]
    if let Some(ms) = std::env::var("SAFE_AI_SKILL_TEST_CLI_CONFIG_SLEEP_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
    match cli_config_path() {
        Some(path) => cli_config_network(&path),
        None => Network::Mainnet,
    }
}

/// The config file `solana` reads when no `-C` names one: [`CLI_CONFIG`] in `$HOME` or, where that
/// is unset or empty, in the account's home. `None` without a home.
pub fn cli_config_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").filter(|home| !home.is_empty());
    Some(
        home.map(PathBuf::from)
            .or_else(datadir::passwd_home)?
            .join(CLI_CONFIG),
    )
}

/// The `json_rpc_url` and `websocket_url` the CLI config file at `path` gives: the endpoints
/// `solana` connects to when no flag names a cluster. Read from the unindented `key: value` lines
/// `solana config set` writes, without a YAML parse, so no content of the file makes the read
/// slow: a quoted value up to its closing quote, a plain one up to a ` #` comment, and only one
/// that is an `http(s)://` or `ws(s)://` URL. Nothing when the file is no regular one or is over
/// [`MAX_CONFIG_BYTES`].
pub fn cli_config_urls(path: &Path) -> Vec<String> {
    let Some(text) = read_small_file(path) else {
        return Vec::new();
    };
    let value = |rest: &str| {
        let rest = rest.trim();
        let quoted = ['"', '\''].into_iter().find_map(|quote| {
            let inner = rest.strip_prefix(quote)?;
            Some(inner.split(quote).next().unwrap_or_default())
        });
        let plain = || rest.split(" #").next().unwrap_or_default().trim_end();
        quoted.unwrap_or_else(plain).to_string()
    };
    text.lines()
        .filter_map(|line| {
            let rest = line
                .strip_prefix("json_rpc_url:")
                .or_else(|| line.strip_prefix("websocket_url:"))?;
            Some(value(rest)).filter(|url| {
                let scheme = url.split("://").next().unwrap_or_default();
                let web = ["http", "https", "ws", "wss"];
                url.contains("://") && web.iter().any(|w| scheme.eq_ignore_ascii_case(w))
            })
        })
        .collect()
}

/// How deep a CLI config's flow collections (`[…]`, `{…}`) may nest for it to be read as YAML.
/// The CLI writes none; the YAML parser takes seconds on a file nesting them thousands deep, so a
/// deeper one is not parsed, and reads as a file the CLI cannot load.
const MAX_FLOW_DEPTH: usize = 32;

/// Whether `text` holds more than [`MAX_FLOW_DEPTH`] open brackets or braces at once, quoted or
/// not.
fn nests_too_deep(text: &str) -> bool {
    let mut depth = 0usize;
    for byte in text.bytes() {
        match byte {
            b'[' | b'{' => depth += 1,
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => continue,
        }
        if depth > MAX_FLOW_DEPTH {
            return true;
        }
    }
    false
}

/// The keypair the Solana CLI signs with by default for one command (`argv`): the `keypair_path` of
/// the config file `-C/--config` names (a relative path resolves against `base`), else of the
/// default one ([`CLI_CONFIG`] in `$HOME`, or in the account's home where that is unset or empty).
/// `None` when that file cannot be read, nests too deep to parse ([`nests_too_deep`]), does not
/// parse as one mapping, or names no keypair path spelled out.
pub fn cli_keypair(argv: &Argv, base: Option<&Path>) -> Option<PathBuf> {
    let file = match argv.config_file() {
        Some(file) => named_file(file, base)?,
        None if argv.config_flag_without_value() => return None,
        None => cli_config_path()?,
    };
    let text = read_small_file(&file).filter(|text| !nests_too_deep(text))?;
    let serde_yaml::Value::Mapping(map) = serde_yaml::from_str(&text).ok()? else {
        return None;
    };
    named_file(map.get("keypair_path")?.as_str()?, None)
}

/// The cluster the CLI takes from its config file at `path`, as [`config_text_network`] reads it.
/// Where the CLI cannot open or load the file (there is none, it is a folder, it is not readable,
/// not UTF-8), or its URL is empty, the CLI takes its default, mainnet. A file that is no regular
/// one (a FIFO) or is over [`MAX_CONFIG_BYTES`] is not read, and names [`Network::Unknown`].
fn cli_config_network(path: &Path) -> Network {
    let Ok(meta) = crate::localfs::metadata(path) else {
        return Network::Mainnet;
    };
    if meta.is_dir() {
        return Network::Mainnet;
    }
    if !meta.is_file() || meta.len() > MAX_CONFIG_BYTES {
        return Network::Unknown;
    }
    read_small_file(path).map_or(Network::Mainnet, |text| {
        config_text_cluster(&text, Network::Mainnet)
    })
}

/// Hosts of RPC endpoints that serve one test cluster and nothing else, as their providers document
/// them. One that starts with a dot has the name of the customer's endpoint before it, and one that
/// starts with a `-` the name of a project, one label ([`is_test_cluster_host`]).
const TEST_CLUSTER_HOSTS: &[(&str, Network)] = &[
    ("api.devnet.solana.com", Network::Devnet),
    ("api.testnet.solana.com", Network::Testnet),
    // Helius: RPC and WebSocket, a project's secure URL, LaserStream's gRPC, and the REST API as
    // its SDKs name it.
    ("devnet.helius-rpc.com", Network::Devnet),
    ("-fast-devnet.helius-rpc.com", Network::Devnet),
    ("laserstream-devnet.helius-rpc.com", Network::Devnet),
    ("laserstream-devnet-ewr.helius-rpc.com", Network::Devnet),
    ("api-devnet.helius-rpc.com", Network::Devnet),
    ("api-devnet.helius.xyz", Network::Devnet),
    ("solana-devnet.g.alchemy.com", Network::Devnet),
    (".solana-devnet.quiknode.pro", Network::Devnet),
    (".devnet.rpcpool.com", Network::Devnet),
    (".testnet.rpcpool.com", Network::Testnet),
    ("solana-devnet.core.chainstack.com", Network::Devnet),
    ("solana-devnet.drpc.org", Network::Devnet),
];

/// Hosts of RPC endpoints that serve Solana mainnet and nothing else, as their providers document them,
/// whose names do not say `mainnet` (those that do are mainnet by that word). One that starts with a `-`
/// has the name of a region before it.
const MAINNET_HOSTS: &[&str] = &[
    // Helius: Sender, its regional hosts, the staked and the Gatekeeper endpoints, and Parsed
    // Streams' `describeProgram` host.
    "sender.helius-rpc.com",
    "-sender.helius-rpc.com",
    "staked.helius-rpc.com",
    "beta.helius-rpc.com",
    "fs-beta.helius-rpc.com",
    // Triton: its city hosts, Riptide's and the Preconfirmations host. Its other names serve Sui
    // and Monad too, or name the cluster.
    "ams.rpcpool.com",
    "fra.rpcpool.com",
    "lon.rpcpool.com",
    "nyc.rpcpool.com",
    "pit.rpcpool.com",
    "sgp.rpcpool.com",
    "slc.rpcpool.com",
    "tyo.rpcpool.com",
    "riptide.rpcpool.com",
    "riptide-ams.rpcpool.com",
    "riptide-fra.rpcpool.com",
    "riptide-lon.rpcpool.com",
    "riptide-nyc.rpcpool.com",
    "riptide-pit.rpcpool.com",
    "riptide-sgp.rpcpool.com",
    "riptide-slc.rpcpool.com",
    "riptide-tyo.rpcpool.com",
    "preconfs.rpcpool.com",
    "solana.drpc.org",
    "rpc.shyft.to",
    "solana-rpc.publicnode.com",
    "sol.nownodes.io",
    "solana.api.onfinality.io",
];

/// Hosts that serve several chains, and the first segment of the path that names Solana mainnet on
/// them, as their providers document them: an empty one is the host's root.
const MAINNET_PATHS: &[(&str, &str)] = &[
    ("rpc.ankr.com", "solana"),
    ("lb.drpc.live", "solana"),
    ("lb.drpc.org", "solana"),
    ("edge.erpc.global", ""),
];

/// Hosts that serve several chains and name Solana mainnet by a value in the query, with that key and
/// value (dRPC's older form, `?network=solana&dkey=…`).
const MAINNET_QUERIES: &[(&str, &str, &str)] = &[("lb.drpc.org", "network", "solana")];

/// Whether `host` is `known`, an entry of [`TEST_CLUSTER_HOSTS`] or [`MAINNET_HOSTS`].
fn is_endpoint_host(host: &str, known: &str) -> bool {
    match host.strip_suffix(known) {
        Some(name) => known.starts_with(['.', '-']) != name.is_empty(),
        None => false,
    }
}

/// Whether `host` is `known`, an entry of [`TEST_CLUSTER_HOSTS`]: the name before one that starts
/// with a `-` is one label.
fn is_test_cluster_host(host: &str, known: &str) -> bool {
    is_endpoint_host(host, known)
        && !(known.starts_with('-') && host.strip_suffix(known).is_some_and(|n| n.contains('.')))
}

/// Whether the URL `url` (lowercase, of `host`) reaches Solana mainnet at a host that does not say so
/// ([`MAINNET_HOSTS`], [`MAINNET_PATHS`], [`MAINNET_QUERIES`]). The path and the query are read as the
/// CLIs' URL parser and the server read them: without dot segments, `\` as `/`, escapes decoded,
/// empty segments skipped.
fn is_mainnet_endpoint(host: &str, url: &str) -> bool {
    // A name may end with the root's dot.
    let host = host.strip_suffix('.').unwrap_or(host);
    if MAINNET_HOSTS
        .iter()
        .any(|known| is_endpoint_host(host, known))
    {
        return true;
    }
    let by_path = MAINNET_PATHS.iter().filter(|(known, _)| *known == host);
    let by_query = MAINNET_QUERIES.iter().filter(|(known, ..)| *known == host);
    let (mut by_path, mut by_query) = (by_path.peekable(), by_query.peekable());
    if by_path.peek().is_none() && by_query.peek().is_none() {
        return false;
    }
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    let segments = parsed.path_segments().into_iter().flatten();
    let first = segments.map(percent_decoded).find(|s| !s.is_empty());
    let first = first.unwrap_or_default();
    by_path.any(|(_, segment)| first == *segment)
        || by_query.any(|(_, key, value)| {
            let mut pairs = parsed.query_pairs();
            pairs.any(|(k, v)| k == *key && v == *value)
        })
}

/// `text` with each `%XX` decoded, as a server reads a segment of a URL's path.
fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        let hex = bytes
            .get(i + 1..i + 3)
            .filter(|h| h.iter().all(u8::is_ascii_hexdigit))
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (byte, hex) {
            (b'%', Some(decoded)) => {
                out.push(decoded);
                i += 3;
            }
            _ => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_lowercase()
}

/// Map an RPC URL or cluster moniker to a [`Network`].
///
/// Anything naming mainnet is mainnet (the riskier reading is always safe), and so are the mainnet
/// endpoints whose names do not say so ([`is_mainnet_endpoint`]). Otherwise only exact hosts
/// count: [`TEST_CLUSTER_HOSTS`], and `localhost`, `127.0.0.1`, `[::1]` or `0.0.0.0`
/// with nothing after the host but a port (localnet). `devnet.attacker.example` is unknown,
/// and so is a host without an `http(s)://` / `ws(s)://` scheme (`devnet.helius-rpc.com`):
/// the CLIs do not take it as that endpoint, so it identifies nothing.
pub(crate) fn classify_url(raw: &str) -> Network {
    let s = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .to_lowercase();
    // Cluster monikers.
    match s.as_str() {
        "m" | "mainnet" | "mainnet-beta" => return Network::Mainnet,
        "d" | "devnet" => return Network::Devnet,
        "t" | "testnet" => return Network::Testnet,
        "l" | "localnet" | "localhost" => return Network::Localnet,
        _ => {}
    }
    // Mainnet first: a URL naming mainnet anywhere is mainnet, whatever else it mentions
    // (`…mainnet…/?x=localhost`). Helius mainnet RPCs and mainnet-beta endpoints land here.
    if s.contains("mainnet") {
        return Network::Mainnet;
    }
    let rest = match s.split_once("://") {
        Some(("http" | "https" | "ws" | "wss", rest)) => rest,
        _ => return Network::Unknown,
    };
    // WHATWG (the `url` crate the CLIs connect through) ends the authority at `\` too for these
    // schemes: `https://evil.example\@api.devnet.solana.com` is the host `evil.example`.
    let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let (authority, after) = rest.split_at(end);
    // Anything a URL parser could strip, decode or read differently identifies nothing, nor does an
    // expansion. One in the path or the query (`/?api-key=$KEY`) leaves the host as it is.
    if !authority
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '@' | '[' | ']'))
    {
        return Network::Unknown;
    }
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port.find(']').map_or(host_port, |i| &host_port[..=i])
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    match host {
        "localhost" | "127.0.0.1" | "[::1]" | "0.0.0.0" if after.is_empty() || after == "/" => {
            Network::Localnet
        }
        _ if is_mainnet_endpoint(host, &s) => Network::Mainnet,
        _ => TEST_CLUSTER_HOSTS
            .iter()
            .find(|(known, _)| is_test_cluster_host(host, known))
            .map_or(Network::Unknown, |&(_, network)| network),
    }
}

/// Long flags of the `solana` / `spl-token` / `anchor` CLIs that take a value. Without an
/// attached `=value`, the next word is the flag's value, never a positional argument.
const VALUE_FLAGS: &[&str] = &[
    // Global options.
    "--url",
    "--config",
    "--keypair",
    "--commitment",
    "--ws",
    "--output",
    "--rpc-timeout",
    "--confirm-timeout",
    "--fee-payer",
    "--program-id",
    "--with-compute-unit-price",
    "--with-compute-unit-limit",
    "--cluster",
    "--provider.cluster",
    "--provider.wallet",
    // Transaction options.
    "--with-memo",
    "--from",
    "--nonce",
    "--nonce-authority",
    "--blockhash",
    "--signer",
    "--derived-address-seed",
    "--derived-address-program-id",
    // `spl-token transfer`.
    "--owner",
    "--mint-decimals",
    "--expected-fee",
    "--multisig-signer",
    "--transfer-hook-account",
    // Closes and authority changes.
    "--authority",
    "--buffer-authority",
    "--recipient",
    // `anchor deploy` / `anchor program deploy`.
    "--program-name",
    "--program-keypair",
    // What a deploy writes and how often it tries: `solana program deploy|write-buffer`, `anchor
    // upgrade`, `anchor idl init -f`.
    "--max-len",
    "--buffer",
    "--max-sign-attempts",
    "--max-retries",
    "--filepath",
    // `anchor idl …`: the compute-unit price, in micro-lamports.
    "--priority-fee",
];

/// Long boolean flags of the same CLIs.
const BOOL_FLAGS: &[&str] = &[
    // Global flags.
    "--help",
    "--version",
    "--verbose",
    "--no-address-labels",
    "--skip-preflight",
    "--skip-seed-phrase-validation",
    "--use-quic",
    "--use-tpu-client",
    "--use-udp",
    "--program-2022",
    "--use-unchecked-instruction",
    // Transfer flags.
    "--no-wait",
    "--allow-unfunded-recipient",
    "--allow-empty-recipient",
    "--fund-recipient",
    "--allow-non-system-account-recipient",
    "--no-recipient-is-ata-owner",
    "--recipient-is-ata-owner",
    "--confidential",
    "--sign-only",
    "--dump-transaction-message",
    // Irreversible-action flags.
    "--final",
    "--disable",
    // `solana program close` (Class U): a program's confirmation, and every buffer.
    "--bypass-warning",
    "--buffers",
    "--lamports",
    // Authority changes and account cleanup.
    "--skip-new-upgrade-authority-signer-check",
    "--close-empty-associated-accounts",
    // `anchor test|localnet|build|deploy|program|idl` (0.32 and 1.x); `--use-rpc` is
    // `solana program deploy`'s too.
    "--skip-deploy",
    "--skip-local-validator",
    "--skip-build",
    "--skip-lint",
    "--no-idl",
    "--no-docs",
    "--detach",
    "--profile",
    "--ignore-keys",
    "--verifiable",
    "--use-rpc",
    "--security-metadata",
    "--non-canonical",
    "--close-buffer",
];

/// Short flags that take a value, with the long flag each stands for (`-p` differs by CLI).
const VALUE_SHORTS: &[(char, &str)] = &[
    ('u', "--url"),
    ('k', "--keypair"),
    ('C', "--config"),
    ('p', "-p"),
];

/// Short boolean flags (`-v`, `-h`, `-V`). They may precede a value-taking short in one
/// cluster (`-vum`).
const BOOL_SHORTS: &[char] = &['v', 'h', 'V'];

/// Long flags whose value is an RPC URL or cluster moniker (`-u` is the short form).
const URL_FLAGS: &[&str] = &["--url", "--cluster", "--provider.cluster"];

/// Subcommands of the same CLIs whose next word is the verb.
pub const GROUPS: &[&str] = &[
    "program",
    "program-v4",
    "address-lookup-table",
    "feature",
    "config",
    "validator-info",
    "idl",
    "legacy-idl",
    "keys",
    "keygen",
    "codama",
];

/// The cluster `command` names explicitly, or `None` when it names none: the riskiest of what
/// each simple command's [`Argv::network`] says. Config files are not read.
pub fn network_from_flags(command: &str) -> Option<Network> {
    shell::parse(command)
        .commands
        .iter()
        .filter_map(|cmd| Argv::from_shell(&cmd.words).network())
        .reduce(riskier)
}

/// The cluster one command's arguments name, reading a `-C/--config` file for its
/// `json_rpc_url` (a relative path resolves against `base`; with no `base` it is unknown).
///
/// An explicit URL flag beats the config file, as in the CLI. A config file that cannot be
/// read, names no `json_rpc_url`, or is spelled with an expansion is [`Network::Unknown`]: an
/// explicit target never falls back to the default config. `None` when nothing is named.
pub fn explicit_network(argv: &Argv, base: Option<&Path>) -> Option<Network> {
    let named = argv.url_network();
    let net = match (named, argv.config_file()) {
        (Some(net), _) => Some(net),
        (None, Some(file)) => Some(config_file_network(file, base)),
        (None, None) if argv.config_flag_without_value() => Some(Network::Unknown),
        (None, None) => None,
    };
    if argv.in_doubt(argv.ambiguous_value) {
        return Some(net.map_or(Network::Unknown, |n| riskier(n, Network::Unknown)));
    }
    net
}

/// [`explicit_network`] reading past long flags the tables do not know: such a flag before a
/// `-`-word does not put the cluster in doubt, because none of the CLIs takes a `-`-word as an
/// option's value and none spells a cluster flag any other way. Everything else stays in
/// doubt: a word the shell may split, a value flag without its value, an unknown short cluster
/// that may hide `-u` or `-C`; and with `-C/--config` the strict reading is returned.
pub fn lenient_explicit_network(argv: &Argv, base: Option<&Path>) -> Option<Network> {
    if argv.config_file().is_some() || argv.config_flag_without_value() {
        return explicit_network(argv, base);
    }
    let named = argv.url_network();
    if argv.in_doubt(argv.cluster_doubt) {
        return Some(named.map_or(Network::Unknown, |n| riskier(n, Network::Unknown)));
    }
    named
}

/// The cluster of a solana CLI config file's `json_rpc_url`, or [`Network::Unknown`].
fn config_file_network(file: &str, base: Option<&Path>) -> Network {
    let text = named_file(file, base).and_then(|path| read_small_file(&path));
    text.map_or(Network::Unknown, |text| config_text_network(&text))
}

/// The path of a file a word spells out: `~/…` or `$HOME/…` in the hook's `HOME`, an absolute path,
/// or one relative to `base`. `None` for an empty word, one holding another expansion or a glob, and
/// a relative path without a `base`.
pub fn named_file(file: &str, base: Option<&Path>) -> Option<PathBuf> {
    let in_home = ["~/", "$HOME/", "${HOME}/"]
        .iter()
        .find_map(|home| file.strip_prefix(home));
    if in_home.unwrap_or(file).contains(['$', '`', '*', '?', '[']) || file.is_empty() {
        return None;
    }
    if let Some(rest) = in_home {
        return std::env::var_os("HOME").map(|home| PathBuf::from(home).join(rest));
    }
    if Path::new(file).is_absolute() {
        return Some(PathBuf::from(file));
    }
    base.map(|base| base.join(file))
}

/// The cluster a `-C` config file's text names: its one top-level `json_rpc_url`
/// ([`config_text_cluster`]), [`Network::Unknown`] when that is empty.
fn config_text_network(text: &str) -> Network {
    config_text_cluster(text, Network::Unknown)
}

/// The cluster a CLI config file's text names: its one top-level `json_rpc_url`, or `empty` when
/// that is an empty string.
///
/// The CLI loads the file into its config, whose fields are all required but `address_labels` (a
/// map) and `commitment`; a file it cannot load leaves it on its defaults, mainnet-beta
/// ([`Network::Mainnet`]): one that misses `websocket_url` or `keypair_path`, or gives a field
/// the wrong shape.
///
/// The CLI reads the file as YAML, so a line scan alone can be fooled (a `json_rpc_url:` line
/// inside a block scalar or a nested map). The file must parse as one YAML mapping whose
/// `json_rpc_url` is a string, and exactly one unindented line may spell that key, with the
/// same plain or quoted value. Anything else (duplicate, flow, anchor or alias syntax, a
/// second document, a parse error, flow collections nested too deep to parse:
/// [`nests_too_deep`]) is [`Network::Unknown`].
fn config_text_cluster(text: &str, empty: Network) -> Network {
    if nests_too_deep(text) {
        return Network::Unknown;
    }
    let Ok(parsed) = serde_yaml::from_str::<serde_yaml::Value>(text) else {
        return Network::Unknown;
    };
    let serde_yaml::Value::Mapping(map) = parsed else {
        return Network::Mainnet;
    };
    let scalar = |v: &serde_yaml::Value| {
        use serde_yaml::Value::{Bool, Null, Number, String};
        matches!(v, Null | Bool(_) | Number(_) | String(_))
    };
    let required = ["json_rpc_url", "websocket_url", "keypair_path"];
    let labels = map.get("address_labels").is_none_or(|labels| {
        labels
            .as_mapping()
            .is_some_and(|labels| labels.iter().all(|(k, v)| scalar(k) && scalar(v)))
    });
    let loads = required.iter().all(|key| map.get(key).is_some_and(scalar))
        && map.get("commitment").is_none_or(scalar)
        && labels;
    if !loads {
        return Network::Mainnet;
    }
    let mut top_level = text
        .lines()
        .filter_map(|line| line.strip_prefix("json_rpc_url:"));
    let (Some(spelled), None) = (top_level.next(), top_level.next()) else {
        return Network::Unknown;
    };
    let spelled = spelled.trim();
    let Some(serde_yaml::Value::String(parsed)) = map.get("json_rpc_url") else {
        return Network::Unknown;
    };
    let unquoted = spelled
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| {
            spelled
                .strip_prefix('\'')
                .and_then(|v| v.strip_suffix('\''))
        })
        .unwrap_or(spelled);
    if unquoted != parsed {
        return Network::Unknown;
    }
    match parsed.as_str() {
        "" => empty,
        url => classify_url(url),
    }
}

/// Read a regular file of at most [`MAX_CONFIG_BYTES`]; `None` otherwise (a FIFO or device
/// is never opened).
fn read_small_file(path: &Path) -> Option<String> {
    let meta = crate::localfs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_CONFIG_BYTES {
        return None;
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_CONFIG_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

/// One command's arguments (after the program word) split into flags and positional words.
/// This is the single flag model: network resolution and the Bash gate both read it, so a
/// word is never a flag value to one and a flag to the other.
pub struct Argv<'a> {
    /// Positional words, without flags, flag values and fd duplications (`2>&1`).
    pub positionals: Vec<&'a str>,
    /// Index into `positionals` from which positions are uncertain: a flag of unknown arity was
    /// followed by a word that may be its value, or a word the shell may split or glob came
    /// first.
    pub uncertain_from: Option<usize>,
    /// Flags as `(long name, value)`; shorts appear under their long name.
    flags: Vec<(&'a str, Option<&'a str>)>,
    /// A value-taking flag was followed by a `-`-word or by nothing, or an unknown long flag was
    /// followed by a `-`-word. The cluster named is uncertain.
    ambiguous_value: bool,
    /// [`Argv::ambiguous_value`] for any reason but a long flag of unknown arity followed by a
    /// `-`-word, or an unknown short cluster that may hide a cluster flag
    /// ([`may_hide_cluster_flag`]) wherever it stands: the doubt [`lenient_explicit_network`]
    /// keeps.
    cluster_doubt: bool,
    /// A word may split into flags ([`Splits::may_be_flags`]). It names no other cluster beside a
    /// flag that stands ([`Argv::cluster_flag_stands`]).
    may_hold_flags: bool,
    /// How many positional words stand before the last cluster flag with a value.
    cluster_flag_at: Option<usize>,
}

/// Names the parser gives the arguments a command gets that its line does not show (`xargs solana …`,
/// `parallel solana … ::: …`).
const UNSHOWN: &[&str] = &["XARGS", "LAUNCHER"];

/// Whether the shell may turn one word into a different number of words.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Splits {
    /// It stays one word.
    No,
    /// Only through an unquoted glob or brace character (`*`, `?`, `[`, `{`): no expansion.
    Glob,
    /// Through the value of a variable (`$X`, `$HOME/k.json`), which is words and no flags unless
    /// the line gives it some.
    Variable,
    /// Through another expansion (`$(…)`, `"$@"`): its text is unknown.
    Yes,
}

impl Splits {
    fn of(word: &shell::Word) -> Splits {
        let variable = |name: &str| (!UNSHOWN.contains(&name)).then(|| vec![String::new()]);
        match (word.splits, word.dynamic) {
            (false, _) => Splits::No,
            (true, false) => Splits::Glob,
            (true, true) if shell::expand_names(&word.text, &variable).is_some() => {
                Splits::Variable
            }
            (true, true) => Splits::Yes,
        }
    }

    /// Whether one of the words `word` becomes may be a flag. A path keeps its start.
    fn may_be_flags(self, word: &str) -> bool {
        let literal = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '/' | '~' | '_');
        match self {
            Splits::No | Splits::Variable => false,
            Splits::Glob => !word.starts_with(literal),
            Splits::Yes => true,
        }
    }

    /// Whether this word, the value of flag `name`, is a URL whose glob leaves its cluster as
    /// spelled ([`inert_url_glob`]).
    fn inert_as_url(self, name: &str, value: &str) -> bool {
        self == Splits::Glob && URL_FLAGS.contains(&name) && inert_url_glob(value)
    }
}

/// Whether an RPC URL spelled with an unquoted glob (`https://api.mainnet-beta.solana.com/?x`)
/// names the same cluster whatever the shell does with the glob. True only when the scheme and
/// host (`http(s)://` or `ws(s)://`, up to the first `/`) hold no glob, brace or expansion
/// character and there is no brace or expansion anywhere: then every glob character sits in a
/// later path component, so the shell leaves the word as written (no match), fails the
/// command (zsh `nomatch`, bash `failglob`), or yields words that all start with that same
/// `scheme://host/`. The CLI reads the first as its URL and rejects the rest as extra
/// positionals: none can be an amount, a subcommand or a pubkey.
fn inert_url_glob(value: &str) -> bool {
    const SPECIAL: [char; 6] = ['*', '?', '[', '{', '$', '`'];
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    if !matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "ws" | "wss"
    ) {
        return false;
    }
    let Some(slash) = rest.find('/') else {
        return false;
    };
    let (authority, _) = rest.split_at(slash);
    !authority.contains(SPECIAL) && !value.contains(['{', '$', '`'])
}

/// How one word relates to the words around it.
enum Kind<'a> {
    /// A positional word.
    Positional,
    /// A flag with its value attached (`--url=m`, `-um`, `-u=`).
    Attached(&'a str, &'a str),
    /// A boolean flag, or a cluster of boolean shorts.
    Bool(&'a str),
    /// A flag whose value is the next word.
    TakesValue(&'a str),
    /// A flag of unknown arity.
    Unknown(&'a str),
}

impl<'a> Argv<'a> {
    /// Split a tokenized command (`tokens[0]` is the program word).
    pub fn parse(tokens: &'a [String]) -> Argv<'a> {
        let words: Vec<(&'a str, Splits)> = tokens
            .iter()
            .skip(1)
            .map(|t| (t.as_str(), Splits::No))
            .filter(|(word, _)| !is_fd_duplication(word))
            .collect();
        Argv::parse_words(&words)
    }

    /// Split a parsed shell command (`words[0]` is the program word). A word the shell may
    /// split or glob ([`shell::Word::splits`]) makes every position from it on uncertain,
    /// except a URL flag's value whose glob cannot change its cluster ([`inert_url_glob`]).
    pub fn from_shell(words: &'a [shell::Word]) -> Argv<'a> {
        let words: Vec<(&'a str, Splits)> = words
            .iter()
            .skip(1)
            .map(|w| (w.text.as_str(), Splits::of(w)))
            .collect();
        Argv::parse_words(&words)
    }

    fn parse_words(words: &[(&'a str, Splits)]) -> Argv<'a> {
        let mut argv = Argv {
            positionals: Vec::new(),
            uncertain_from: None,
            flags: Vec::new(),
            ambiguous_value: false,
            cluster_doubt: false,
            may_hold_flags: false,
            cluster_flag_at: None,
        };
        let mut i = 0;
        // An option before the subcommand takes a variable.
        let mut behind_variable = false;
        while let Some(&(word, splits)) = words.get(i) {
            i += 1;
            let (attached, inert) = match kind(word) {
                Kind::Attached(name, value) => (true, splits.inert_as_url(name, value)),
                _ => (false, false),
            };
            if attached && splits == Splits::Variable && argv.positionals.is_empty() {
                behind_variable = true;
            } else if splits != Splits::No && !inert {
                // Its words are unknowable: so is every position after it.
                argv.may_hold_flags |= splits.may_be_flags(word);
                argv.mark_uncertain();
            }
            if word == "--" {
                // Positional from here. Anchor hands these words to `solana program deploy`, so
                // their flags (`-- --final`) count as well.
                let rest = words.get(i..).unwrap_or_default();
                argv.positionals.extend(rest.iter().map(|&(w, _)| w));
                let passed_on = Argv::parse_words(rest);
                argv.flags.extend(passed_on.flags);
                argv.ambiguous_value |= passed_on.ambiguous_value;
                argv.cluster_doubt |= passed_on.cluster_doubt;
                argv.may_hold_flags |= passed_on.may_hold_flags;
                break;
            }
            let next = words.get(i).map(|&(w, _)| w);
            match kind(word) {
                Kind::Positional => argv.positionals.push(word),
                Kind::Attached(name, value) => argv.add_flag(name, value),
                Kind::Bool(name) => argv.flags.push((name, None)),
                Kind::TakesValue(name) => match next {
                    Some(value) if !is_flag_like(value) => {
                        argv.add_flag(name, value);
                        i += 1;
                        let value_splits = words.get(i - 1).map_or(Splits::No, |&(_, s)| s);
                        if value_splits == Splits::Variable && argv.positionals.is_empty() {
                            behind_variable = true;
                        } else if value_splits != Splits::No
                            && !value_splits.inert_as_url(name, value)
                        {
                            argv.may_hold_flags |= value_splits.may_be_flags(value);
                            argv.mark_uncertain();
                        }
                    }
                    // The following word stays a flag in its own right.
                    _ => {
                        argv.flags.push((name, None));
                        argv.ambiguous_value = true;
                        argv.cluster_doubt = true;
                    }
                },
                Kind::Unknown(name) => {
                    argv.flags.push((name, None));
                    // An unknown short cluster may itself hide `-u` or `-C` (`-xum`).
                    argv.cluster_doubt |= may_hide_cluster_flag(name);
                    match next {
                        Some(w) if !is_flag_like(w) => argv.mark_uncertain(),
                        // `--mystery -ud`: `-ud` may be the mystery flag's value.
                        Some(_) => argv.ambiguous_value = true,
                        None => {}
                    }
                }
            }
        }
        if behind_variable {
            // It is the one word an option takes, as far as the subcommand goes; what that gets is
            // uncertain.
            let verbs = argv.verbs();
            argv.uncertain_from = Some(argv.uncertain_from.map_or(verbs, |from| from.min(verbs)));
        }
        argv
    }

    fn add_flag(&mut self, name: &'a str, value: &'a str) {
        self.flags.push((name, Some(value)));
        if URL_FLAGS.contains(&name) {
            self.cluster_flag_at = Some(self.positionals.len());
        }
    }

    /// Whether a cluster flag stands after the subcommand. The CLIs refuse a second one there, so
    /// what the words beside it expand to names no other cluster.
    pub fn cluster_flag_stands(&self) -> bool {
        let verbs = self.verbs();
        self.uncertain_from.is_none_or(|from| from >= verbs)
            && self.cluster_flag_at.is_some_and(|at| at >= verbs)
    }

    /// How many words the subcommand has (`balance`, `program deploy`).
    fn verbs(&self) -> usize {
        match self.positionals.first() {
            Some(first) if GROUPS.contains(first) => 2,
            _ => 1,
        }
    }

    /// Whether the cluster the arguments name is in doubt, given a `doubt` about the flags they
    /// spell.
    fn in_doubt(&self, doubt: bool) -> bool {
        doubt || (self.may_hold_flags && !self.cluster_flag_stands())
    }

    /// Positions from the current one on are uncertain.
    fn mark_uncertain(&mut self) {
        if self.uncertain_from.is_none() {
            self.uncertain_from = Some(self.positionals.len());
        }
    }

    /// Whether flag `name` (a long name such as `--final`) is present, with or without a value.
    pub fn has_flag(&self, name: &str) -> bool {
        self.flags.iter().any(|&(flag, _)| flag == name)
    }

    /// The values of flag `name`, as in [`Argv::has_flag`], in order; `None` for one given without
    /// a value.
    pub fn flag_values(&self, name: &str) -> Vec<Option<&'a str>> {
        let named = self.flags.iter().filter(|&&(flag, _)| flag == name);
        named.map(|&(_, value)| value).collect()
    }

    /// The last value of flag `name`.
    pub fn flag_value(&self, name: &str) -> Option<&'a str> {
        self.flag_values(name).into_iter().rev().flatten().next()
    }

    /// Whether some `-`-word may be a flag's value rather than a flag, or a word may split into
    /// flags (see the `ambiguous_value` field).
    pub fn is_ambiguous(&self) -> bool {
        self.ambiguous_value || self.may_hold_flags
    }

    /// Whether a word may split into flags the line does not show (`"$@"`, `$(…)`).
    pub fn may_hold_flags(&self) -> bool {
        self.may_hold_flags
    }

    /// The cluster these arguments name, or `None` when they name none.
    ///
    /// A URL flag (`--url`, `-u`, `--cluster`, Anchor's `--provider.cluster`) whose value names
    /// no recognizable cluster is [`Network::Unknown`]: an explicit target never falls back to
    /// the config. So is `-C/--config <file>` without a URL flag (the file is not read here;
    /// [`explicit_network`] reads it), and so is an ambiguous flag value. Several flags fold to
    /// the riskiest (mainnet, then unknown).
    pub fn network(&self) -> Option<Network> {
        let net = self
            .url_network()
            .or_else(|| self.has_flag("--config").then_some(Network::Unknown));
        if self.in_doubt(self.ambiguous_value) {
            return Some(net.map_or(Network::Unknown, |n| riskier(n, Network::Unknown)));
        }
        net
    }

    /// The riskiest cluster the URL flags name, or `None` without one.
    fn url_network(&self) -> Option<Network> {
        self.flags
            .iter()
            .filter(|(name, _)| URL_FLAGS.contains(name))
            .map(|&(_, value)| value.map_or(Network::Unknown, classify_url))
            .reduce(riskier)
    }

    /// The last `-C/--config` value.
    fn config_file(&self) -> Option<&'a str> {
        self.flags
            .iter()
            .rev()
            .find(|(name, _)| *name == "--config")
            .and_then(|&(_, value)| value)
    }

    /// Whether `-C/--config` appears with no value.
    fn config_flag_without_value(&self) -> bool {
        self.flags
            .iter()
            .any(|&(name, value)| name == "--config" && value.is_none())
    }
}

/// Classify one word against the flag tables.
fn kind(word: &str) -> Kind<'_> {
    if !is_flag_like(word) {
        return Kind::Positional;
    }
    if word.starts_with("--") {
        return if let Some((name, value)) = word.split_once('=') {
            Kind::Attached(name, value)
        } else if VALUE_FLAGS.contains(&word) {
            Kind::TakesValue(word)
        } else if BOOL_FLAGS.contains(&word) {
            Kind::Bool(word)
        } else {
            Kind::Unknown(word)
        };
    }
    // A short cluster: boolean shorts, then at most one value-taking short whose value is the
    // rest of the word (`-um`, `-u=m`, `-u=`) or the next word (`-u`, `-vu`).
    let cluster = word.trim_start_matches('-');
    let rest = cluster.trim_start_matches(|c| BOOL_SHORTS.contains(&c));
    let Some(first) = rest.chars().next() else {
        return Kind::Bool(word);
    };
    match VALUE_SHORTS.iter().find(|&&(short, _)| short == first) {
        Some(&(_, long)) => {
            let value = rest.get(first.len_utf8()..).unwrap_or_default();
            match value.strip_prefix('=') {
                // `-u=` is an empty attached value, never "take the next word".
                Some(attached) => Kind::Attached(long, attached),
                None if value.is_empty() => Kind::TakesValue(long),
                None => Kind::Attached(long, value),
            }
        }
        None => Kind::Unknown(word),
    }
}

/// Whether a flag word the tables do not know could hide a cluster flag: a short cluster
/// holding `u` or `C` (`-xum` is `-x -u m` to a CLI that knows `-x`). A long flag cannot.
fn may_hide_cluster_flag(word: &str) -> bool {
    !word.starts_with("--") && word.contains(['u', 'C'])
}

/// Whether `word` reads as a flag (`-x`, `--x`); a lone `-` is a value (stdin).
fn is_flag_like(word: &str) -> bool {
    word.starts_with('-') && word != "-"
}

/// Whether `word` is a file-descriptor duplication such as `2>&1`, `>&2` or `1>&-`: the shell
/// strips it before the CLI sees its argv.
fn is_fd_duplication(word: &str) -> bool {
    let op = word.trim_start_matches(|c: char| c.is_ascii_digit());
    op.strip_prefix(">&")
        .or_else(|| op.strip_prefix("<&"))
        .is_some_and(|fd| !fd.is_empty() && fd.chars().all(|c| c.is_ascii_digit() || c == '-'))
}

/// The riskier of two networks for gating: mainnet, then unknown, then any identified other.
pub fn riskier(a: Network, b: Network) -> Network {
    let rank = |n: Network| match n {
        Network::Mainnet => 2,
        Network::Unknown => 1,
        Network::Devnet | Network::Testnet | Network::Localnet => 0,
    };
    if rank(b) > rank(a) {
        b
    } else {
        a
    }
}

/// Split `text` into words like [`shell::parse`] does for one simple command, without
/// stripping anything: quotes removed, empty quoted words (`""`) kept.
pub fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut quote: Option<char> = None;

    for c in text.chars() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else {
                    current.push(c);
                }
            }
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    started = true;
                }
                c if c.is_whitespace() => {
                    if started {
                        tokens.push(std::mem::take(&mut current));
                        started = false;
                    }
                }
                _ => {
                    current.push(c);
                    started = true;
                }
            },
        }
    }
    if started {
        tokens.push(current);
    }
    tokens
}

/// The plugin data dir path, resolved by [`crate::datadir::data_dir`] exactly as the hooks
/// resolve it (never a `./.safe-ai-skill` fallback).
///
/// Kept for the call sites that only need a path. When nothing resolves it returns the
/// [`crate::datadir::unresolved`] sentinel: reads under it find nothing and writes fail.
pub fn plugin_data_dir() -> PathBuf {
    crate::datadir::data_dir()
        .unwrap_or_else(|_| crate::datadir::unresolved())
        .path
}

/// The plugin data dir for a CLI command run from the user's terminal: resolved by
/// [`crate::datadir::data_dir`] like the hooks (`CLAUDE_PLUGIN_DATA`, else the install dir under
/// `$CLAUDE_CONFIG_DIR` / `~/.claude` `plugins/data`). Never the cwd or `~/.safe-ai-skill`; the
/// error says to set `CLAUDE_PLUGIN_DATA`.
pub fn resolve_plugin_data_dir() -> Result<PathBuf, String> {
    crate::datadir::data_dir()
        .map(|d| d.path)
        .map_err(|e| format!("safe-ai-skill: {e}"))
}

/// Project root for a session. Currently the cwd itself (reserved for a future git-root walk).
pub fn project_dir(cwd: &Path) -> PathBuf {
    cwd.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn classify_url_mappings() {
        assert_eq!(
            classify_url("https://api.mainnet-beta.solana.com"),
            Network::Mainnet
        );
        assert_eq!(
            classify_url("https://mainnet.helius-rpc.com/?api-key=x"),
            Network::Mainnet
        );
        assert_eq!(
            classify_url("https://api.devnet.solana.com"),
            Network::Devnet
        );
        assert_eq!(
            classify_url("https://api.testnet.solana.com"),
            Network::Testnet
        );
        assert_eq!(classify_url("http://127.0.0.1:8899"), Network::Localnet);
        assert_eq!(classify_url("http://localhost:8899"), Network::Localnet);
        assert_eq!(classify_url("garbage"), Network::Unknown);
    }

    /// A key in the path or the query is no part of the host; an expansion before them is.
    #[test]
    fn classify_urls_with_expansions() {
        for (url, want) in [
            (
                "https://devnet.helius-rpc.com/?api-key=$HELIUS_API_KEY",
                Network::Devnet,
            ),
            (
                "https://solana-devnet.g.alchemy.com/v2/${KEY}",
                Network::Devnet,
            ),
            ("https://api.devnet.solana.com?x=`cat k`", Network::Devnet),
            (
                "https://mainnet.helius-rpc.com/?api-key=$K",
                Network::Mainnet,
            ),
            ("https://devnet.helius-rpc.com$X", Network::Unknown),
            ("https://$HOST/?api-key=$K", Network::Unknown),
            ("https://$X@devnet.helius-rpc.com/", Network::Unknown),
            ("https://devnet.helius-rpc.com:$PORT/", Network::Unknown),
            ("$SCHEME://devnet.helius-rpc.com/", Network::Unknown),
            ("http://localhost:8899/$X", Network::Unknown),
            ("$RPC_URL", Network::Unknown),
        ] {
            assert_eq!(classify_url(url), want, "{url}");
        }
    }

    #[test]
    fn classify_monikers() {
        assert_eq!(classify_url("mainnet-beta"), Network::Mainnet);
        assert_eq!(classify_url("m"), Network::Mainnet);
        assert_eq!(classify_url("devnet"), Network::Devnet);
        assert_eq!(classify_url("d"), Network::Devnet);
        assert_eq!(classify_url("t"), Network::Testnet);
        assert_eq!(classify_url("l"), Network::Localnet);
    }

    #[test]
    fn flags_space_and_equals_forms() {
        assert_eq!(
            network_from_flags("solana program deploy --url https://api.mainnet-beta.solana.com"),
            Some(Network::Mainnet)
        );
        assert_eq!(
            network_from_flags("anchor deploy --cluster=devnet"),
            Some(Network::Devnet)
        );
        assert_eq!(
            network_from_flags("solana balance -u localhost"),
            Some(Network::Localnet)
        );
        assert_eq!(network_from_flags("solana balance"), None);
    }

    #[test]
    fn flags_provider_cluster_form() {
        // Anchor's native --provider.cluster space form must be gated, not bypassed.
        assert_eq!(
            network_from_flags("anchor deploy --provider.cluster mainnet"),
            Some(Network::Mainnet)
        );
        assert_eq!(
            network_from_flags("anchor deploy --provider.cluster=mainnet-beta"),
            Some(Network::Mainnet)
        );
        assert_eq!(
            network_from_flags("anchor deploy --provider.cluster devnet"),
            Some(Network::Devnet)
        );
        assert_eq!(
            network_from_flags(
                "anchor deploy --provider.cluster https://api.mainnet-beta.solana.com"
            ),
            Some(Network::Mainnet)
        );
        assert_eq!(
            network_from_flags("anchor deploy --provider.cluster=devnet"),
            Some(Network::Devnet)
        );
    }

    #[test]
    fn flags_attached_short_forms() {
        assert_eq!(
            network_from_flags("solana transfer -um D 1"),
            Some(Network::Mainnet)
        );
        assert_eq!(
            network_from_flags("solana transfer -ud D 1"),
            Some(Network::Devnet)
        );
        assert_eq!(
            network_from_flags("solana transfer -u=m D 1"),
            Some(Network::Mainnet)
        );
        assert_eq!(
            network_from_flags("solana transfer --url=m D 1"),
            Some(Network::Mainnet)
        );
        // Boolean shorts may precede `u` in a cluster.
        assert_eq!(
            network_from_flags("solana -vum transfer D 1"),
            Some(Network::Mainnet)
        );
        assert_eq!(
            network_from_flags("solana -uhttp://127.0.0.1:8899 balance"),
            Some(Network::Localnet)
        );
        // `-k` takes a value, so `-ku` is a keypair path, not a URL flag.
        assert_eq!(network_from_flags("solana -ku balance"), None);
    }

    /// The CLIs refuse a second cluster flag after the subcommand, so nothing a word there expands to
    /// can name another cluster. Before it, the one after it counts.
    #[test]
    fn a_cluster_flag_after_the_subcommand_stands_beside_expansions() {
        for (command, want) in [
            (
                "solana program extend $P 10240 --url devnet",
                Network::Devnet,
            ),
            ("solana program extend $(cat id) 10 -ud", Network::Devnet),
            ("solana program deploy *.so --url devnet", Network::Devnet),
            (
                "solana transfer `cat to` 1 --url http://localhost:8899",
                Network::Localnet,
            ),
            (
                "spl-token mint $(cat mint) 1000 --url localhost",
                Network::Localnet,
            ),
            (
                "anchor idl init -f t.json $(cat id) --provider.cluster devnet",
                Network::Devnet,
            ),
            (
                "anchor deploy --provider.cluster devnet -- $(cat args)",
                Network::Devnet,
            ),
            ("solana transfer $(cat to) 1 -ud -um", Network::Mainnet),
            // The flag stands before the subcommand, or may belong to a deeper one.
            ("solana -ud transfer $(cat args)", Network::Unknown),
            ("solana program -ud deploy $(cat args)", Network::Unknown),
            ("solana program $(cat args) -ud", Network::Unknown),
            ("solana $(cat args) -ud", Network::Unknown),
            ("solana \"$@\" transfer D 1 -ud", Network::Unknown),
            // What follows `--` is for another program.
            (
                "anchor deploy $(cat args) -- --url devnet",
                Network::Unknown,
            ),
            // Another doubt than what a word expands to.
            (
                "solana transfer $(cat to) 1 -ud --mystery -k",
                Network::Unknown,
            ),
            ("solana transfer $(cat to) 1 --url $URL", Network::Unknown),
            ("solana transfer $(cat to) 1 --url", Network::Unknown),
        ] {
            assert_eq!(network_from_flags(command), Some(want), "{command}");
        }
    }

    /// A variable's value and the files a path with a glob matches are words, not flags.
    #[test]
    fn a_variable_or_a_path_with_a_glob_names_no_cluster() {
        for (command, want) in [
            ("solana program deploy $SO", None),
            (
                "solana program deploy ${DIR}/p.so --keypair $HOME/k.json",
                None,
            ),
            ("solana program deploy target/deploy/*.so", None),
            ("spl-token create-account $MINT", None),
            (
                "solana config set --keypair $HOME/.config/solana/ci.json",
                None,
            ),
            ("solana -ud transfer $TO $AMOUNT", Some(Network::Devnet)),
            // These may be any words.
            ("solana program deploy $(cat args)", Some(Network::Unknown)),
            ("solana program deploy $@", Some(Network::Unknown)),
            ("solana program deploy \"$@\"", Some(Network::Unknown)),
            ("solana program deploy $*", Some(Network::Unknown)),
            ("solana program deploy $1", Some(Network::Unknown)),
            ("solana program deploy ${X:-a b}", Some(Network::Unknown)),
            ("solana program deploy *", Some(Network::Unknown)),
            // A brace list is the words it makes.
            ("solana program deploy {p.so,-um}", Some(Network::Mainnet)),
            (
                "cat args | xargs solana program deploy p.so",
                Some(Network::Unknown),
            ),
            (
                "parallel -a args solana program deploy p.so",
                Some(Network::Unknown),
            ),
        ] {
            assert_eq!(network_from_flags(command), want, "{command}");
        }
        // Which word is which stays uncertain.
        let words = shell::parse("solana transfer $TO 1 -um").commands[0]
            .words
            .clone();
        assert_eq!(Argv::from_shell(&words).uncertain_from, Some(1));
    }

    #[test]
    fn explicit_unrecognized_url_is_unknown() {
        assert_eq!(
            network_from_flags("solana transfer D 1 --url https://rpc.example.com"),
            Some(Network::Unknown)
        );
        assert_eq!(
            network_from_flags("solana transfer D 1 -u"),
            Some(Network::Unknown)
        );
    }

    #[test]
    fn config_file_without_url_is_unknown() {
        assert_eq!(
            network_from_flags("solana transfer -C ./c.yml D 1"),
            Some(Network::Unknown)
        );
        assert_eq!(
            network_from_flags("solana transfer --config=./c.yml D 1"),
            Some(Network::Unknown)
        );
        // An explicit URL overrides the config file's.
        assert_eq!(
            network_from_flags("solana transfer -C ./c.yml -ud D 1"),
            Some(Network::Devnet)
        );
    }

    #[test]
    fn several_flags_fold_to_the_riskiest() {
        assert_eq!(
            network_from_flags("solana transfer -ud -um D 1"),
            Some(Network::Mainnet)
        );
        assert_eq!(
            network_from_flags("solana transfer -ud --url https://rpc.example.com D 1"),
            Some(Network::Unknown)
        );
    }

    #[test]
    fn quoted_text_is_not_a_flag() {
        assert_eq!(
            network_from_flags("solana transfer --with-memo \"pay -ud\" D 1"),
            None
        );
    }

    #[test]
    fn flag_values_are_not_cluster_flags() {
        // A `-`-word after a value-taking flag may be that flag's value: unknown at best.
        assert_eq!(
            network_from_flags("solana transfer --with-memo -ud D 1"),
            Some(Network::Unknown)
        );
        assert_eq!(
            network_from_flags("solana transfer --with-memo --url=d D 1"),
            Some(Network::Unknown)
        );
        assert_eq!(
            network_from_flags("solana transfer --fee-payer -um D 1"),
            Some(Network::Mainnet)
        );
        // An attached value is only a value.
        assert_eq!(
            network_from_flags("solana transfer --with-memo=-ud D 1"),
            None
        );
        // Anchor passes the words after `--` to `solana program deploy`.
        assert_eq!(
            network_from_flags("anchor deploy -- --url m"),
            Some(Network::Mainnet)
        );
    }

    #[test]
    fn url_naming_mainnet_wins_over_other_hints() {
        assert_eq!(
            classify_url("https://mainnet.helius-rpc.com/?x=localhost"),
            Network::Mainnet
        );
        assert_eq!(
            classify_url("https://mainnet.example.com/devnet"),
            Network::Mainnet
        );
    }

    #[test]
    fn explicit_unknown_url_does_not_fall_back() {
        let dir =
            std::env::temp_dir().join(format!("safe_ai_skill_explicit_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("Anchor.toml"),
            "[provider]\ncluster = \"devnet\"\n",
        )
        .unwrap();
        let net = resolve_network("solana transfer D 1 --url https://rpc.example.com", &dir);
        assert_eq!(net, Network::Unknown);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn precedence_flag_beats_anchor_toml() {
        let dir = std::env::temp_dir().join(format!("safe_ai_skill_prec_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("Anchor.toml"),
            "[provider]\ncluster = \"devnet\"\n",
        )
        .unwrap();
        // explicit mainnet flag must win over Anchor.toml devnet
        let net = resolve_network(
            "anchor deploy --provider.cluster ignored --url https://api.mainnet-beta.solana.com",
            &dir,
        );
        assert_eq!(net, Network::Mainnet);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_on_garbage() {
        let dir = std::env::temp_dir().join(format!("safe_ai_skill_unk_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        // No flags, no Anchor.toml; solana config may or may not exist — accept either a
        // real network or Unknown, but the call must not panic.
        let _ = resolve_network("echo hi", &dir);
        let _ = fs::remove_dir_all(&dir);
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "safe_ai_skill_ctx_{tag}_{}_{nanos}",
            std::process::id(),
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The CLI config as the CLI reads it: the file's cluster, else the CLI's default, mainnet, where it
    /// cannot load one. What is not read stays unknown.
    #[test]
    fn the_cli_config_file_names_the_default_cluster() {
        let dir = temp_dir("cliconfig");
        let file = dir.join("config.yml");
        let config = |url: &str| {
            format!("json_rpc_url: \"{url}\"\nwebsocket_url: \"\"\nkeypair_path: /k.json\n")
        };
        assert_eq!(cli_config_network(&file), Network::Mainnet, "no file");
        for (url, want) in [
            ("https://api.devnet.solana.com", Network::Devnet),
            ("https://api.testnet.solana.com", Network::Testnet),
            ("http://127.0.0.1:8899", Network::Localnet),
            ("https://api.mainnet-beta.solana.com", Network::Mainnet),
            ("https://rpc.example.com", Network::Unknown),
            ("", Network::Mainnet),
        ] {
            fs::write(&file, config(url)).unwrap();
            assert_eq!(cli_config_network(&file), want, "{url:?}");
        }
        // One the CLI cannot load: its default. agave (a6fda88f) requires `json_rpc_url`,
        // `websocket_url` and `keypair_path` (cli-config/src/config.rs:26-62: only `address_labels`
        // and `commitment` are `#[serde(default)]`), and `solana` falls back to `Config::default()`
        // when the file does not load (cli/src/main.rs:149-150, `Config::load(config_file)
        // .unwrap_or_default()`), whose `json_rpc_url` is https://api.mainnet.solana.com
        // (config.rs:73). So a devnet URL without `keypair_path` is mainnet.
        fs::write(&file, "json_rpc_url: https://api.devnet.solana.com\n").unwrap();
        assert_eq!(cli_config_network(&file), Network::Mainnet);
        let partial = "json_rpc_url: \"https://api.devnet.solana.com\"\nwebsocket_url: \"\"\n";
        fs::write(&file, partial).unwrap();
        assert_eq!(
            cli_config_network(&file),
            Network::Mainnet,
            "no keypair_path"
        );
        fs::write(&file, [0xff, 0xfe, 0x00]).unwrap();
        assert_eq!(cli_config_network(&file), Network::Mainnet);
        fs::remove_file(&file).unwrap();
        fs::create_dir(&file).unwrap();
        assert_eq!(cli_config_network(&file), Network::Mainnet, "a folder");
        fs::remove_dir(&file).unwrap();
        // An empty URL in a `-C` file stays unknown, as before.
        fs::write(&file, config("")).unwrap();
        assert_eq!(
            config_file_network(file.to_str().unwrap(), None),
            Network::Unknown
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// The endpoints of the CLI config, read from its unindented lines: quoted or plain, never a
    /// comment, an indented line or a value that is no URL.
    #[test]
    fn the_cli_configs_endpoints_are_read_from_its_lines() {
        let dir = temp_dir("cliconfig-urls");
        let file = dir.join("config.yml");
        let read = |text: &str| {
            fs::write(&file, text).unwrap();
            cli_config_urls(&file)
        };
        assert_eq!(
            read("---\njson_rpc_url: https://a.example/x?k=1 # was https://b.example\nwebsocket_url: ''\n"),
            ["https://a.example/x?k=1"]
        );
        assert_eq!(
            read("json_rpc_url: \"https://a.example\"\nwebsocket_url: 'wss://b.example/#x'\n"),
            ["https://a.example", "wss://b.example/#x"]
        );
        for text in [
            "  json_rpc_url: https://a.example\n",
            "labels: |\n  json_rpc_url: https://a.example\n",
            "json_rpc_url: [https://a.example\n",
            "json_rpc_url: ftp://a.example\n",
            "json_rpc_url: a.example\n",
            "# json_rpc_url: https://a.example\n",
            "Json_rpc_url: https://a.example\n",
        ] {
            assert!(read(text).is_empty(), "{text:?}");
        }
        // However deep the rest of the file nests, the lines are read, at once.
        let deep = format!(
            "json_rpc_url: https://a.example\nwebsocket_url: ''\naddress_labels: {}{}\n",
            "[".repeat(100_000),
            "]".repeat(100_000)
        );
        assert_eq!(read(&deep), ["https://a.example"]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A config whose flow collections nest deeper than a real one's is not parsed: its cluster is
    /// unknown and its keypair unread, as for a file that does not parse.
    #[test]
    fn a_cli_config_nested_too_deep_is_not_parsed() {
        // An absolute path on the system the test runs on.
        let key = if cfg!(windows) {
            "C:/k.json"
        } else {
            "/k.json"
        };
        let nested = |depth: usize| {
            format!(
                "json_rpc_url: https://api.devnet.solana.com\nwebsocket_url: ''\n\
                 keypair_path: {key}\nextra: {{x: {}1{}}}\n",
                "[".repeat(depth - 1),
                "]".repeat(depth - 1)
            )
        };
        assert!(!nests_too_deep(&nested(MAX_FLOW_DEPTH)));
        assert!(nests_too_deep(&nested(MAX_FLOW_DEPTH + 1)));
        assert!(
            nests_too_deep(&format!("k: '{}'", "{".repeat(40))),
            "quoted too"
        );
        assert_eq!(
            config_text_cluster(&nested(4), Network::Mainnet),
            Network::Devnet
        );
        assert_eq!(
            config_text_cluster(&nested(MAX_FLOW_DEPTH + 1), Network::Mainnet),
            Network::Unknown
        );
        let dir = temp_dir("cliconfig-deep");
        let file = dir.join("config.yml");
        let words = [
            "solana".to_string(),
            "-C".to_string(),
            file.display().to_string(),
        ];
        let argv = Argv::parse(&words);
        fs::write(&file, nested(4)).unwrap();
        assert_eq!(cli_keypair(&argv, None), Some(PathBuf::from(key)));
        fs::write(&file, nested(MAX_FLOW_DEPTH + 1)).unwrap();
        assert_eq!(cli_keypair(&argv, None), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_cli_config_that_is_no_regular_file_is_not_read() {
        let dir = temp_dir("cliconfig-fifo");
        let fifo = dir.join("config.yml");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if made.is_ok_and(|status| status.success()) {
            assert_eq!(cli_config_network(&fifo), Network::Unknown);
        }
        let big = dir.join("big.yml");
        fs::write(&big, "#".repeat(MAX_CONFIG_BYTES as usize + 1)).unwrap();
        assert_eq!(cli_config_network(&big), Network::Unknown);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A variable the line sets where the parser does not look names no cluster; mainnet among what it is
    /// given stays mainnet.
    #[test]
    fn a_variable_set_out_of_sight_names_no_cluster() {
        let dir = temp_dir("unfollowed");
        for (command, want) in [
            ("C=devnet; solana transfer D 1 --url $C", Network::Devnet),
            (
                "C=devnet; C[0]=mainnet-beta; solana transfer D 1 --url $C",
                Network::Unknown,
            ),
            (
                "trap 'C=mainnet-beta' DEBUG; C=devnet; solana transfer D 1 --url $C",
                Network::Mainnet,
            ),
            (
                "trap 'C=$(cat f)' DEBUG; C=devnet; solana transfer D 1 --url $C",
                Network::Unknown,
            ),
            (
                "C=devnet; let C=1; solana transfer D 1 -u $C",
                Network::Unknown,
            ),
            (
                "C=devnet; declare -n R=C; R=mainnet-beta; solana balance --url=$C",
                Network::Unknown,
            ),
            (
                "C=mainnet-beta; C[0]=devnet; solana transfer D 1 --url $C",
                Network::Mainnet,
            ),
        ] {
            assert_eq!(resolve_network(command, &dir), want, "{command}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_attached_url_is_unknown_not_the_next_word() {
        assert_eq!(
            network_from_flags("solana transfer -u= d D 1"),
            Some(Network::Unknown)
        );
        assert_eq!(
            network_from_flags("solana transfer --url= d D 1"),
            Some(Network::Unknown)
        );
    }

    #[test]
    fn unknown_long_flag_before_a_dash_word_is_ambiguous() {
        assert_eq!(
            network_from_flags("solana transfer --mystery -ud D 1"),
            Some(Network::Unknown)
        );
        assert_eq!(
            network_from_flags("anchor test --mystery --provider.cluster devnet"),
            Some(Network::Unknown)
        );
    }

    #[test]
    fn anchor_boolean_flags_name_no_cluster() {
        for command in [
            "anchor test --skip-local-validator --skip-deploy",
            "anchor test --skip-build --skip-deploy --skip-lint --no-idl --detach",
            "anchor test --skip-local-validator -- --nocapture",
            "anchor idl init --non-canonical --filepath p.json P",
        ] {
            assert_eq!(network_from_flags(command), None, "{command}");
        }
        assert_eq!(
            network_from_flags("anchor test --skip-local-validator --provider.cluster devnet"),
            Some(Network::Devnet)
        );
        assert_eq!(
            network_from_flags("anchor test --skip-local-validator --provider.cluster mainnet"),
            Some(Network::Mainnet)
        );
    }

    #[test]
    fn tokenize_keeps_empty_quoted_words() {
        assert_eq!(tokenize(r#"a "" '' b"#), vec!["a", "", "", "b"]);
        assert_eq!(tokenize("a  b "), vec!["a", "b"]);
    }

    #[test]
    fn a_config_file_the_cli_cannot_load_is_its_default_mainnet() {
        // The CLI loads every field but two or none at all, and then runs on mainnet-beta.
        let full =
            "json_rpc_url: https://api.devnet.solana.com\nwebsocket_url: ''\nkeypair_path: /k\n";
        assert_eq!(config_text_network(full), Network::Devnet);
        for text in [
            "json_rpc_url: https://api.devnet.solana.com\n",
            "json_rpc_url: https://api.devnet.solana.com\nwebsocket_url: ''\n",
            "json_rpc_url: https://api.devnet.solana.com\nkeypair_path: /k\n",
            "websocket_url: ''\nkeypair_path: /k\n",
            "",
            "- a\n",
            &format!("{full}address_labels: 5\n"),
            &format!("{full}address_labels: ~\n"),
            &format!("{full}address_labels:\n  a: [1]\n"),
            &format!("{full}commitment: {{}}\n"),
            "json_rpc_url: https://api.devnet.solana.com\nwebsocket_url: [x]\nkeypair_path: /k\n",
            "Json_rpc_url: https://api.devnet.solana.com\nwebsocket_url: ''\nkeypair_path: /k\n",
        ] {
            assert_eq!(config_text_network(text), Network::Mainnet, "{text:?}");
        }
        // What it loads, it reads as it does.
        for text in [
            format!("{full}address_labels:\n  1: b\ncommitment: confirmed\nother: x\n"),
            "json_rpc_url: https://api.devnet.solana.com\nwebsocket_url: 5\nkeypair_path: ~\n"
                .to_string(),
        ] {
            assert_eq!(config_text_network(&text), Network::Devnet, "{text:?}");
        }
    }

    #[test]
    fn config_file_json_rpc_url_is_read() {
        let dir = temp_dir("cfgread");
        fs::write(
            dir.join("c.yml"),
            "json_rpc_url: 'https://api.mainnet-beta.solana.com'\n",
        )
        .unwrap();
        let words = shell::parse("solana transfer -C c.yml D 1").commands[0]
            .words
            .clone();
        let argv = Argv::from_shell(&words);
        assert_eq!(explicit_network(&argv, Some(&dir)), Some(Network::Mainnet));
        // Without a base, a relative path is unknown; a URL flag beats the file.
        assert_eq!(explicit_network(&argv, None), Some(Network::Unknown));
        let words = shell::parse("solana transfer -C c.yml -ud D 1").commands[0]
            .words
            .clone();
        assert_eq!(
            explicit_network(&Argv::from_shell(&words), Some(&dir)),
            Some(Network::Devnet)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_schemeless_host_identifies_nothing() {
        for raw in [
            "devnet.helius-rpc.com",
            "api.devnet.solana.com",
            "api.testnet.solana.com",
            "127.0.0.1:8899",
            "localhost:8899",
            "ftp://api.devnet.solana.com",
            "//api.devnet.solana.com",
        ] {
            assert_eq!(classify_url(raw), Network::Unknown, "{raw}");
        }
        // Naming mainnet is still mainnet, scheme or not (the riskier reading).
        assert_eq!(classify_url("mainnet.helius-rpc.com"), Network::Mainnet);
        assert_eq!(
            network_from_flags("solana transfer X 1 -u devnet.helius-rpc.com"),
            Some(Network::Unknown)
        );
        assert_eq!(
            network_from_flags("solana transfer X 1 -u https://devnet.helius-rpc.com"),
            Some(Network::Devnet)
        );
        assert_eq!(classify_url("wss://api.devnet.solana.com"), Network::Devnet);
        assert_eq!(classify_url("http://localhost:8899"), Network::Localnet);
    }

    #[test]
    fn classify_url_matches_hosts_exactly() {
        for url in [
            "https://devnet.attacker.example",
            "https://api.devnet.solana.com.attacker.example",
            "https://api.devnet.solana.com@evil.example",
            "http://localhost.attacker.example:8899",
            "http://127.0.0.1:8899/proxy",
            "https://rpc.example.com/devnet",
        ] {
            assert_eq!(classify_url(url), Network::Unknown, "{url}");
        }
        assert_eq!(classify_url("http://[::1]:8899"), Network::Localnet);
        assert_eq!(classify_url("http://0.0.0.0:8899/"), Network::Localnet);
        assert_eq!(
            classify_url("https://devnet.helius-rpc.com/?api-key=x"),
            Network::Devnet
        );
        assert_eq!(
            classify_url("https://user@api.testnet.solana.com"),
            Network::Testnet
        );
    }

    #[test]
    fn devnet_endpoints_of_rpc_providers_are_devnet() {
        for (url, want) in [
            ("https://solana-devnet.g.alchemy.com/v2/k", Network::Devnet),
            (
                "https://calm-name.solana-devnet.quiknode.pro/abc/",
                Network::Devnet,
            ),
            ("https://acme.devnet.rpcpool.com/abc", Network::Devnet),
            ("https://acme.testnet.rpcpool.com/abc", Network::Testnet),
            (
                "https://solana-devnet.core.chainstack.com/k",
                Network::Devnet,
            ),
            ("https://solana-devnet.drpc.org", Network::Devnet),
            // The provider's host for another network, or somebody else's.
            ("https://solana-devnet.quiknode.pro/abc/", Network::Unknown),
            ("https://.solana-devnet.quiknode.pro/abc/", Network::Unknown),
            ("https://devnet.rpcpool.com/abc", Network::Unknown),
            ("https://calm-name.quiknode.pro/abc/", Network::Unknown),
            (
                "https://solana-devnet.g.alchemy.com.evil.example/v2/k",
                Network::Unknown,
            ),
            (
                "https://evil.example/solana-devnet.g.alchemy.com",
                Network::Unknown,
            ),
            (
                "https://solana-mainnet.g.alchemy.com/v2/k",
                Network::Mainnet,
            ),
            (
                "https://x.solana-mainnet.quiknode.pro/abc/",
                Network::Mainnet,
            ),
        ] {
            assert_eq!(classify_url(url), want, "{url}");
        }
    }

    #[test]
    fn mainnet_endpoints_of_rpc_providers_are_mainnet() {
        for url in [
            "https://sender.helius-rpc.com/fast",
            "http://ams-sender.helius-rpc.com/fast",
            "https://beta.helius-rpc.com/?api-key=k",
            "wss://beta.helius-rpc.com/?api-key=k",
            "https://staked.helius-rpc.com?api-key=k",
            "https://solana.drpc.org",
            "wss://solana.drpc.org/",
            "https://rpc.shyft.to/?api_key=k",
            "https://rpc.shyft.to?api_key=k",
            "https://solana-rpc.publicnode.com",
            "https://sol.nownodes.io/",
            "https://solana.api.onfinality.io/public",
            "https://rpc.ankr.com/solana/k",
            "https://rpc.ankr.com/solana",
            "wss://rpc.ankr.com/solana/ws/k",
            "https://lb.drpc.live/solana/k",
            "https://lb.drpc.org/solana/k",
            "https://lb.drpc.org/ogrpc?network=solana&dkey=k",
            "wss://lb.drpc.org/ogws?dkey=k&network=solana",
            "https://edge.erpc.global?api-key=k",
            "https://edge.erpc.global/?api-key=k",
            // As a URL parser and the server read them: a port, a login, a trailing dot, case, `\` for
            // `/`, dot segments, empty segments and escapes in the path or the query.
            "https://rpc.shyft.to:443/?api_key=k",
            "https://u:p@rpc.shyft.to/",
            "https://rpc.shyft.to./?api_key=k",
            "HTTPS://RPC.ANKR.COM/SOLANA/k",
            "https://rpc.ankr.com\\solana\\k",
            "https://rpc.ankr.com/eth/../solana/k",
            "https://rpc.ankr.com/./solana/k",
            "https://rpc.ankr.com/eth/%2e%2e/solana/k",
            "https://rpc.ankr.com//solana/k",
            "https://rpc.ankr.com/%73olana/k",
            "https://lb.drpc.org/ogrpc?network=%73olana&dkey=k",
        ] {
            assert_eq!(classify_url(url), Network::Mainnet, "{url}");
        }
        for (url, want) in [
            // The same providers' other networks and chains, and other hosts.
            ("https://rpc.ankr.com/solana_devnet/k", Network::Unknown),
            ("https://rpc.ankr.com/eth/k", Network::Unknown),
            ("https://rpc.ankr.com/", Network::Unknown),
            ("https://rpc.ankr.com/solana/../eth/k", Network::Unknown),
            ("https://lb.drpc.live/ethereum/k", Network::Unknown),
            (
                "https://lb.drpc.org/ogrpc?network=ethereum&dkey=k",
                Network::Unknown,
            ),
            ("https://lb.drpc.org/ogrpc?dkey=k", Network::Unknown),
            (
                "https://lb.drpc.live/ogrpc?network=solana",
                Network::Unknown,
            ),
            ("https://edge.erpc.global/eth?api-key=k", Network::Unknown),
            ("https://solana-devnet.drpc.org", Network::Devnet),
            ("https://devnet-rpc.shyft.to/?api_key=k", Network::Unknown),
            ("https://devnet.helius-rpc.com/?api-key=k", Network::Devnet),
            (
                "https://sender.helius-rpc.com.evil.example/fast",
                Network::Unknown,
            ),
            ("https://evil.example/rpc.shyft.to", Network::Unknown),
            (
                "https://evil.example/?u=https://solana.drpc.org",
                Network::Unknown,
            ),
            ("https://xsolana.drpc.org", Network::Unknown),
            ("https://-sender.helius-rpc.com/fast", Network::Unknown),
            ("https://go.getblock.io/token", Network::Unknown),
            ("https://name.quiknode.pro/token/", Network::Unknown),
            ("https://name.rpcpool.com/token", Network::Unknown),
            // No scheme: the CLIs do not take it as that endpoint.
            ("rpc.shyft.to", Network::Unknown),
            ("rpc.ankr.com/solana/k", Network::Unknown),
        ] {
            assert_eq!(classify_url(url), want, "{url}");
        }
    }

    #[test]
    fn helius_devnet_hosts_are_devnet() {
        for url in [
            "https://devnet.helius-rpc.com/?api-key=k",
            // A project's secure URL.
            "https://123-xyz-fast-devnet.helius-rpc.com",
            "https://abc-fast-devnet.helius-rpc.com/",
            "wss://abc-fast-devnet.helius-rpc.com",
            // LaserStream's gRPC hosts.
            "https://laserstream-devnet-ewr.helius-rpc.com",
            "https://laserstream-devnet-ewr.helius-rpc.com:443",
            "https://laserstream-devnet.helius-rpc.com:443",
            // The REST API's, as Helius's SDKs name it.
            "https://api-devnet.helius-rpc.com/v0/transactions?api-key=k",
            "https://api-devnet.helius.xyz/v0/transactions?api-key=k",
        ] {
            assert_eq!(classify_url(url), Network::Devnet, "{url}");
        }
        for (url, want) in [
            // A secure URL's name is one label.
            ("https://-fast-devnet.helius-rpc.com", Network::Unknown),
            ("https://fast-devnet.helius-rpc.com", Network::Unknown),
            ("https://a.b-fast-devnet.helius-rpc.com", Network::Unknown),
            (
                "https://abc-fast-devnet.helius-rpc.com.evil.example",
                Network::Unknown,
            ),
            (
                "https://evil.example/abc-fast-devnet.helius-rpc.com",
                Network::Unknown,
            ),
            // Hosts Helius does not give for devnet.
            (
                "https://laserstream-devnet-fra.helius-rpc.com",
                Network::Unknown,
            ),
            (
                "https://x.laserstream-devnet.helius-rpc.com",
                Network::Unknown,
            ),
            ("https://x.api-devnet.helius.xyz", Network::Unknown),
            (
                "https://api-devnet.helius.xyz.evil.example",
                Network::Unknown,
            ),
            ("https://eclipse.helius-rpc.com", Network::Unknown),
            // Helius's mainnet hosts stay mainnet.
            (
                "https://abc-456-fast-mainnet.helius-rpc.com",
                Network::Mainnet,
            ),
            (
                "https://mainnet-fast-devnet.helius-rpc.com",
                Network::Mainnet,
            ),
            (
                "https://laserstream-mainnet-ewr.helius-rpc.com",
                Network::Mainnet,
            ),
            (
                "https://api-mainnet.helius-rpc.com/v0/webhooks",
                Network::Mainnet,
            ),
            ("https://mainnet.global.z2.helius-rpc.com", Network::Mainnet),
            (
                "https://beta.helius-rpc.com/fast?api-key=k",
                Network::Mainnet,
            ),
            ("wss://fs-beta.helius-rpc.com/?api-key=k", Network::Mainnet),
            ("https://staked.helius-rpc.com", Network::Mainnet),
        ] {
            assert_eq!(classify_url(url), want, "{url}");
        }
    }

    #[test]
    fn triton_hosts_by_chain_and_cluster() {
        for (url, want) in [
            // Solana: `<name>.<cluster>.rpcpool.com`.
            ("https://acme.mainnet.rpcpool.com/tok", Network::Mainnet),
            ("https://acme.devnet.rpcpool.com/tok", Network::Devnet),
            ("wss://acme.devnet.rpcpool.com/tok", Network::Devnet),
            ("https://acme.testnet.rpcpool.com/tok", Network::Testnet),
            // City hosts, Riptide's and the Preconfirmations host serve Solana mainnet alone.
            ("https://ams.rpcpool.com/tok", Network::Mainnet),
            ("https://fra.rpcpool.com/tok", Network::Mainnet),
            ("https://lon.rpcpool.com/tok", Network::Mainnet),
            ("https://nyc.rpcpool.com/tok", Network::Mainnet),
            ("https://pit.rpcpool.com/tok", Network::Mainnet),
            ("https://sgp.rpcpool.com/tok", Network::Mainnet),
            ("https://slc.rpcpool.com/tok", Network::Mainnet),
            ("https://tyo.rpcpool.com/tok", Network::Mainnet),
            ("https://riptide.rpcpool.com:443", Network::Mainnet),
            ("https://riptide-ams.rpcpool.com:443", Network::Mainnet),
            ("https://riptide-fra.rpcpool.com:443", Network::Mainnet),
            ("https://riptide-lon.rpcpool.com:443", Network::Mainnet),
            ("https://riptide-nyc.rpcpool.com:443", Network::Mainnet),
            ("https://riptide-pit.rpcpool.com:443", Network::Mainnet),
            ("https://riptide-sgp.rpcpool.com:443", Network::Mainnet),
            ("https://riptide-slc.rpcpool.com:443", Network::Mainnet),
            ("https://riptide-tyo.rpcpool.com:443", Network::Mainnet),
            ("https://preconfs.rpcpool.com", Network::Mainnet),
            // Sui's and Monad's networks are no Solana cluster; a name that says mainnet is
            // mainnet, as anywhere.
            ("https://acme.testnet.sui.rpcpool.com", Network::Unknown),
            ("https://acme.devnet.sui.rpcpool.com", Network::Unknown),
            ("https://seal.testnet.sui.rpcpool.com", Network::Unknown),
            (
                "https://acme.testnet.monad.rpcpool.com/tok",
                Network::Unknown,
            ),
            ("https://acme.sui.rpcpool.com", Network::Unknown),
            ("https://archive-acme.sui.rpcpool.com", Network::Unknown),
            ("https://acme.mainnet.sui.rpcpool.com", Network::Mainnet),
            // A name without a cluster may serve any chain.
            ("https://acme.rpcpool.com/tok", Network::Unknown),
            ("https://acme.shared.rpcpool.com/tok", Network::Unknown),
            ("https://devnet.rpcpool.com/tok", Network::Unknown),
            ("https://x.nyc.rpcpool.com/tok", Network::Unknown),
            ("https://nyc.rpcpool.com.evil.example/tok", Network::Unknown),
            ("https://riptide-xyz.rpcpool.com", Network::Unknown),
        ] {
            assert_eq!(classify_url(url), want, "{url}");
        }
    }

    #[test]
    fn plugin_data_dir_honors_env() {
        // Save/restore to avoid cross-test interference.
        let prev = std::env::var("CLAUDE_PLUGIN_DATA").ok();
        std::env::set_var("CLAUDE_PLUGIN_DATA", "/tmp/safe-ai-skill-data");
        assert_eq!(plugin_data_dir(), PathBuf::from("/tmp/safe-ai-skill-data"));
        match prev {
            Some(v) => std::env::set_var("CLAUDE_PLUGIN_DATA", v),
            None => std::env::remove_var("CLAUDE_PLUGIN_DATA"),
        }
    }

    #[test]
    fn bypass_warning_is_boolean_and_leaves_the_cluster_flag_alone() {
        let tokens = tokenize("solana program close P --bypass-warning -ud");
        let argv = Argv::parse(&tokens);
        assert!(argv.has_flag("--bypass-warning"));
        assert_eq!(argv.network(), Some(Network::Devnet));
        assert_eq!(argv.positionals, vec!["program", "close", "P"]);
        assert_eq!(argv.uncertain_from, None);
    }
}
