//! Solana programs outside the `solana`/`spl-token`/`anchor` family whose cluster a file names:
//! `surfpool run` executes a txtx runbook on the network of the `txtx.yml` environment `--env`
//! picks ([Surfpool CLI](https://solana.com/docs/tools/surfpool/toolchain/cli)), signing with
//! the keypair the runbook names.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::context::shell::{Parsed, SimpleCommand, Word};
use crate::context::{self, Context, Network};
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
}
