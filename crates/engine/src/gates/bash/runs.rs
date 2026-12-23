//! What Solana tools run that the command line doesn't show, read from the files that say it:
//!
//! - `surfpool run` executes a txtx runbook on the network of the `txtx.yml` environment `--env`
//!   picks ([Surfpool CLI](https://solana.com/docs/tools/surfpool/toolchain/cli)), signing with
//!   the keypair the runbook names.
//! - `anchor test`, `run`, `build`, `deploy` and `upgrade` run shell commands of `Anchor.toml`:
//!   the `[scripts]` entry `test` or `run` names, and the `[hooks]` of the stages they go through
//!   ([`anchor_commands`]). The Bash gates judge each as a line of its own.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::context::shell::{Parsed, SimpleCommand, Word};
use crate::context::{self, Argv, Context, Network};
use crate::gate::{GateMeta, Scope};
use crate::io::Decision;
use crate::policy::tier::Tier;
use crate::policy::Policy;

/// The manifest `surfpool run` reads when `-m` names none.
const MANIFEST: &str = "./txtx.yml";

/// Largest manifest read.
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;

/// What `surfpool run` is given: the manifest and the environment, `None` where an expansion
/// spells it or the line may add words it doesn't show.
struct Run {
    manifest: Option<String>,
    env: Option<String>,
}

/// The words of a `surfpool run`; `None` for any other command, a help or version print included.
/// A verb in an expansion may be `run`.
fn surfpool_run(cmd: &SimpleCommand) -> Option<Run> {
    if cmd.program() != "surfpool" {
        return None;
    }
    let words = cmd.words.get(1..).unwrap_or_default();
    let prints = |w: &Word| matches!(w.text.as_str(), "-h" | "--help" | "-V" | "--version");
    if words.iter().any(prints) {
        return None;
    }
    let at = words.iter().position(|w| !w.text.starts_with('-'))?;
    let verb = &words[at];
    if !verb.dynamic && verb.text != "run" {
        return None;
    }
    let unknown = Run {
        manifest: None,
        env: None,
    };
    if verb.dynamic {
        return Some(unknown);
    }
    let mut run = Run {
        manifest: Some(MANIFEST.to_string()),
        env: None,
    };
    let mut rest = words[at + 1..].iter();
    let value = |w: Option<&Word>| w.filter(|w| !w.dynamic).map(|w| w.text.clone());
    while let Some(word) = rest.next() {
        // An unquoted expansion may hold `--env`, `-m` or `--input`.
        if word.dynamic && word.splits {
            return Some(unknown);
        }
        let text = word.text.as_str();
        let (name, attached) = match text.split_once('=') {
            Some((name, v)) if name.starts_with("--") => (name, Some(v)),
            _ if text.starts_with("--") => (text, None),
            _ => match short_manifest(text) {
                Some(Some(v)) => ("-m", Some(v)),
                Some(None) => ("-m", None),
                None => continue,
            },
        };
        let given = match attached {
            Some(v) => (!word.dynamic).then(|| v.to_string()),
            None if matches!(name, "-m" | "--manifest-file-path" | "--env" | "--input") => {
                value(rest.next())
            }
            None => continue,
        };
        match name {
            "-m" | "--manifest-file-path" => run.manifest = given,
            "--env" => run.env = given,
            // Inputs given on the line may set the runbook's RPC URL.
            "--input" => return Some(unknown),
            _ => {}
        }
    }
    Some(run)
}

/// The manifest a short cluster gives: `Some(Some(path))` for `-m<path>` or `-m=<path>` (after
/// switches: `-um x`), `Some(None)` when it takes the next word, `None` when it names none. A
/// short that takes a value (`-p`, `-i`, `-l`) takes the rest of the word.
fn short_manifest(text: &str) -> Option<Option<&str>> {
    let cluster = text.strip_prefix('-')?;
    for (at, c) in cluster.char_indices() {
        match c {
            'm' => {
                let rest = cluster[at + 1..].trim_start_matches('=');
                return Some((!rest.is_empty()).then_some(rest));
            }
            'p' | 'i' | 'l' => return None,
            _ => {}
        }
    }
    None
}

/// The cluster the `environment` entry of the manifest at `path` names: the riskier of its
/// `rpc_api_url` and `network_id`, [`Network::Unknown`] when it names neither or the file is not
/// there, too large or no YAML.
fn manifest_network(path: &Path, environment: &str) -> Network {
    let Some(text) = read_small(path) else {
        return Network::Unknown;
    };
    let Ok(serde_yaml::Value::Mapping(top)) = serde_yaml::from_str::<serde_yaml::Value>(&text)
    else {
        return Network::Unknown;
    };
    let entry = top
        .get("environments")
        .and_then(|all| all.get(environment))
        .and_then(serde_yaml::Value::as_mapping);
    let Some(entry) = entry else {
        return Network::Unknown;
    };
    ["rpc_api_url", "network_id"]
        .iter()
        .filter_map(|key| entry.get(*key))
        .map(|v| v.as_str().map_or(Network::Unknown, context::classify_url))
        .reduce(context::riskier)
        .unwrap_or(Network::Unknown)
}

fn read_small(path: &Path) -> Option<String> {
    let meta = crate::localfs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_MANIFEST_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

/// The verdict on `surfpool run`, `None` for any other command: no opinion on a positively
/// identified localnet, devnet or testnet, an ask on mainnet or a cluster nobody can name (no
/// `--env`, an entry that names none, a manifest that can't be read, a directory the line doesn't
/// spell out), a deny there at High. No grant covers a runbook: it may do anything it likes.
pub(super) fn surfpool(
    command: &str,
    cmd: &SimpleCommand,
    parsed: &Parsed,
    ctx: &Context,
    policy: &Policy,
) -> Option<(Decision, GateMeta)> {
    let run = surfpool_run(cmd)?;
    let dirs: Vec<PathBuf> = super::directories(cmd, parsed, &ctx.project_dir)
        .map_or_else(Vec::new, |dirs| dirs.current);
    let network = match (&run.manifest, &run.env) {
        (Some(manifest), Some(env)) if !dirs.is_empty() => dirs
            .iter()
            .map(|dir| match context::named_file(manifest, Some(dir)) {
                Some(path) => manifest_network(&path, env),
                None => Network::Unknown,
            })
            .reduce(context::riskier)
            .unwrap_or(Network::Unknown),
        _ => Network::Unknown,
    };
    let mut meta = GateMeta::new(Scope::Deploy, true);
    meta.program = Some("surfpool".to_string());
    if super::is_test_cluster(network) {
        return Some((Decision::Defer, meta));
    }
    let source = match &run.env {
        Some(env) => format!(
            "the `{env}` environment of {}",
            run.manifest
                .as_deref()
                .unwrap_or("a manifest the line does not spell out")
        ),
        None => "nothing: the line names no `--env` the gate can read".to_string(),
    };
    let net = super::cluster_label(network);
    let decision = if policy.tier() == Tier::High {
        Decision::Deny {
            reason: format!(
                "`surfpool run` executes a runbook that signs on {net} (cluster from {source}): \
                 denied at tier high. Run it yourself outside the agent if you intend it: `{}`",
                super::echo(command)
            ),
        }
    } else {
        Decision::Ask {
            reason: format!(
                "`surfpool run` executes a runbook that signs on {net} (cluster from {source}) — \
                 approve to proceed (no grant covers it)"
            ),
        }
    };
    Some((super::mainnet_policy(decision, network, policy), meta))
}

/// Most `Anchor.toml` commands followed for one line; more is too much to check.
const MAX_ANCHOR_COMMANDS: usize = 64;

/// The `[hooks]` stages each anchor command goes through. `anchor test` builds and deploys first;
/// `upgrade` is a deploy.
const BUILD: &[&str] = &["pre-build", "post-build"];
const DEPLOY: &[&str] = &["pre-deploy", "post-deploy"];
const ALL_STAGES: &[&str] = &[
    "pre-build",
    "post-build",
    "pre-deploy",
    "post-deploy",
    "pre-test",
    "post-test",
];

/// A shell command `Anchor.toml` has anchor run for a command of the line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AnchorCommand {
    /// The folder of the `Anchor.toml`, where it runs.
    pub(crate) dir: PathBuf,
    /// The command.
    pub(crate) text: String,
    /// What runs it: `` `anchor test` runs `scripts.test` of …/Anchor.toml ``.
    pub(crate) source: String,
}

/// The `Anchor.toml` commands the `anchor` commands of `line`, run in `cwd`, have anchor run, and in
/// turn those of the `anchor` commands among them. `None` past [`MAX_ANCHOR_COMMANDS`]. A directory
/// the line moves to without spelling it out is not followed: there, the cluster an `anchor`
/// command names none of is Unknown, and the gate asks about a test, run or deploy.
pub(crate) fn anchor_commands(line: &str, cwd: &Path) -> Option<Vec<AnchorCommand>> {
    let mut found: Vec<AnchorCommand> = Vec::new();
    let mut seen: HashSet<(PathBuf, String, String)> = HashSet::new();
    let mut level = vec![(cwd.to_path_buf(), line.to_string())];
    while !level.is_empty() {
        let mut next = Vec::new();
        for (dir, text) in &level {
            for (toml_dir, key, command, runner) in run_by(text, dir) {
                if !seen.insert((toml_dir.clone(), key.clone(), command.clone())) {
                    continue;
                }
                if found.len() >= MAX_ANCHOR_COMMANDS {
                    return None;
                }
                found.push(AnchorCommand {
                    dir: toml_dir.clone(),
                    text: command.clone(),
                    source: format!(
                        "`{runner}` runs `{key}` of {}",
                        toml_dir.join("Anchor.toml").display()
                    ),
                });
                next.push((toml_dir, command));
            }
        }
        level = next;
    }
    Some(found)
}

/// The `Anchor.toml` commands each `anchor` command of `text` runs from `cwd`: the folder of the file,
/// the key, the command, and the anchor command as the line has it.
fn run_by(text: &str, cwd: &Path) -> Vec<(PathBuf, String, String, String)> {
    let parsed = context::parse_line(text, text);
    let mut out = Vec::new();
    for cmd in parsed.commands.iter().filter(|c| c.program() == "anchor") {
        let argv = Argv::from_shell(&cmd.words);
        let words = |from: usize| argv.uncertain_from.is_some_and(|at| at <= from);
        let verb = argv.positionals.first().copied().unwrap_or_default();
        let unknown = words(0) || verb.contains(['$', '`']);
        let (stages, script): (&[&str], Option<Option<&str>>) = match verb {
            _ if unknown => (ALL_STAGES, Some(None)),
            "build" | "b" => (BUILD, None),
            "deploy" | "upgrade" => (DEPLOY, None),
            "test" | "t" => (ALL_STAGES, Some(Some("test"))),
            "run" | "r" => {
                let name = argv.positionals.get(1).copied();
                let named = name.filter(|n| !words(1) && !n.contains(['$', '`']));
                (&[], Some(named))
            }
            _ => continue,
        };
        let runs = |key: &str| match key.split_once('.') {
            Some(("hooks", stage)) => stages.contains(&stage),
            Some(("scripts", name)) => script.is_some_and(|s| s.is_none_or(|s| s == name)),
            _ => false,
        };
        let Some(dirs) = super::directories(cmd, &parsed, cwd) else {
            continue;
        };
        let runner = format!("anchor {verb}");
        // A folder as spelled and without its links may find the same file.
        let mut read: Vec<PathBuf> = Vec::new();
        for dir in dirs.current {
            let Some((toml_dir, commands)) = context::anchor_commands(&dir) else {
                continue;
            };
            let real = crate::localfs::canonicalize(&toml_dir).unwrap_or_else(|_| toml_dir.clone());
            if read.contains(&real) {
                continue;
            }
            read.push(real);
            for (key, command) in commands.into_iter().filter(|(key, _)| runs(key)) {
                out.push((
                    toml_dir.clone(),
                    key,
                    command,
                    runner.trim_end().to_string(),
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::shell;

    fn run_of(line: &str) -> Option<(Option<String>, Option<String>)> {
        let parsed = shell::parse(line);
        surfpool_run(&parsed.commands[0]).map(|r| (r.manifest, r.env))
    }

    #[test]
    fn the_manifest_and_environment_a_run_is_given() {
        let some = |m: &str, e: &str| Some((Some(m.to_string()), Some(e.to_string())));
        assert_eq!(
            run_of("surfpool run d --env devnet"),
            some(MANIFEST, "devnet")
        );
        assert_eq!(
            run_of("surfpool run d --env=devnet -m x.yml"),
            some("x.yml", "devnet")
        );
        assert_eq!(run_of("surfpool run -mx.yml d --env t"), some("x.yml", "t"));
        assert_eq!(
            run_of("surfpool run -m=x.yml d --env t"),
            some("x.yml", "t")
        );
        assert_eq!(
            run_of("surfpool run -um x.yml d --env t"),
            some("x.yml", "t")
        );
        assert_eq!(run_of("surfpool run -lm d --env t"), some(MANIFEST, "t"));
        assert_eq!(
            run_of("surfpool run d --manifest-file-path=a/b.yml --env t"),
            some("a/b.yml", "t")
        );
        assert_eq!(
            run_of("surfpool run d -u"),
            Some((Some(MANIFEST.into()), None))
        );
        assert_eq!(
            run_of("surfpool run d --env $E"),
            Some((Some(MANIFEST.into()), None))
        );
        assert_eq!(run_of("surfpool run d --env t $A"), Some((None, None)));
        assert_eq!(
            run_of("surfpool run d --env t --input i.json"),
            Some((None, None))
        );
        assert_eq!(run_of("surfpool $V d --env t"), Some((None, None)));
        for other in [
            "surfpool start",
            "surfpool ls",
            "surfpool run --help",
            "surfpool -V",
        ] {
            assert!(run_of(other).is_none(), "{other}");
        }
    }

    #[test]
    fn an_environment_names_its_cluster() {
        let dir = std::env::temp_dir().join(format!("sas_txtx_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("txtx.yml");
        std::fs::write(
            &path,
            "environments:\n  d:\n    network_id: devnet\n  m:\n    network_id: devnet\n    \
             rpc_api_url: https://api.mainnet-beta.solana.com\n  l:\n    rpc_api_url: \
             http://127.0.0.1:8899\n  n:\n    payer: k.json\n  x:\n    network_id: 1\n",
        )
        .unwrap();
        for (env, want) in [
            ("d", Network::Devnet),
            ("m", Network::Mainnet),
            ("l", Network::Localnet),
            ("n", Network::Unknown),
            ("x", Network::Unknown),
            ("missing", Network::Unknown),
        ] {
            assert_eq!(manifest_network(&path, env), want, "{env}");
        }
        assert_eq!(
            manifest_network(&dir.join("none.yml"), "d"),
            Network::Unknown
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn each_anchor_command_runs_the_entries_of_its_stages() {
        let dir = std::env::temp_dir().join(format!("sas_anchor_runs_{}", std::process::id()));
        std::fs::create_dir_all(dir.join("programs")).unwrap();
        std::fs::write(
            dir.join("Anchor.toml"),
            "[scripts]\ntest = \"t\"\nsend = \"s\"\n[hooks]\npre-build = \"pb\"\n\
             post-deploy = \"pd\"\npre-test = \"pt\"\n",
        )
        .unwrap();
        let run = |line: &str| -> Vec<String> {
            let mut texts: Vec<String> = run_by(line, &dir).into_iter().map(|r| r.2).collect();
            texts.sort();
            texts
        };
        assert_eq!(run("anchor build"), ["pb"]);
        assert_eq!(run("anchor deploy --provider.cluster devnet"), ["pd"]);
        assert_eq!(run("anchor upgrade x.so --program-id p"), ["pd"]);
        assert_eq!(run("anchor test --skip-build"), ["pb", "pd", "pt", "t"]);
        assert_eq!(run("anchor run send"), ["s"]);
        assert_eq!(run("anchor run $N"), ["s", "t"]);
        assert_eq!(run("anchor $V"), ["pb", "pd", "pt", "s", "t"]);
        assert_eq!(run("cd programs && anchor build"), ["pb"]);
        assert!(run("anchor keys list").is_empty());
        assert!(run("anchor run other").is_empty());
        // A folder the hook cannot spell out is each worst one, the project among them.
        assert_eq!(run("cd \"$D\" && anchor build"), ["pb"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
