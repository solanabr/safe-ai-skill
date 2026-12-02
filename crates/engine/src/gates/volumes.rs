//! Container volume cleanup: deleting volumes deletes the data in them (local databases,
//! ledgers, caches), with no undo.
//!
//! | What | Off | Relaxed | Medium | High |
//! |---|---|---|---|---|
//! | Machine-wide: `system prune --volumes`, `volume prune` (any form), `volume rm` of names from a substitution or `xargs`, `podman volume rm --all`, `podman system reset` | ask | ask | deny | deny |
//! | One project's or named volumes: `compose down -v`/`--volumes`, `compose rm -v`, `volume rm <names>`, a `volume prune --filter` | n/o | n/o | ask | deny |
//! | No volumes: `system prune` without `--volumes`, `container`/`image`/`builder`/`network prune`, `rm`, `rmi` | n/o | n/o | n/o | n/o |
//!
//! A machine-wide prune removes stopped containers first, then every volume no container uses
//! (named ones too with `-a`): the data of every other project's stopped stack. Docker's own
//! prompt is skipped by `-f`, which an agent always passes. Headless turns an ask into a deny.
//!
//! Covers `docker`, `podman`, `nerdctl` and `finch`, their `compose` subcommand, and
//! `docker-compose` and `podman-compose`, behind global options and wrappers. Positions come
//! from the shell parser, so a commit message naming `--volumes` is data. Not seen: a
//! subcommand or flag held in a variable, a script file, and the Docker API used directly.

use std::path::Path;

use crate::context::shell::{self, SimpleCommand, Word};
use crate::gate::Verdict;
use crate::gates::bash::MAX_PARSE_BYTES;
use crate::policy::tier::Tier;
use crate::policy::Policy;

/// Container runtimes.
const RUNTIMES: &[&str] = &["docker", "podman", "nerdctl", "finch"];

/// Stand-alone compose programs.
const COMPOSE_PROGRAMS: &[&str] = &["docker-compose", "podman-compose"];

/// Runtime global options that take the next word as their value.
const GLOBAL_VALUE_FLAGS: &[&str] = &[
    "--context",
    "-c",
    "--config",
    "-H",
    "--host",
    "-l",
    "--log-level",
    "--tlscacert",
    "--tlscert",
    "--tlskey",
    "--connection",
    "--url",
    "--identity",
    "--root",
    "--runroot",
    "--storage-driver",
    "--storage-opt",
    "--cgroup-manager",
    "--namespace",
    "-n",
    "--address",
    "-a",
    "--snapshotter",
    "--cni-path",
    "--data-root",
];

/// Compose options that take the next word as their value.
const COMPOSE_VALUE_FLAGS: &[&str] = &[
    "-f",
    "--file",
    "-p",
    "--project-name",
    "--project-directory",
    "--profile",
    "--env-file",
    "--ansi",
    "--parallel",
    "--progress",
];

/// What a command removes.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Removal {
    /// Volumes across the machine.
    MachineWide(String),
    /// One project's or named volumes.
    Targeted(String),
}

/// Decide a Bash `command` (see the module docs); `None` when it removes no volume.
pub fn decide(command: &str, _cwd: &Path, _policy: &Policy, tier: Tier) -> Option<Verdict> {
    if command.len() > MAX_PARSE_BYTES || !may_concern(command) {
        return None;
    }
    let parsed = shell::parse(command);
    let mut found: Option<Removal> = None;
    for cmd in &parsed.commands {
        match removal(cmd) {
            Some(r @ Removal::MachineWide(_)) => {
                found = Some(r);
                break;
            }
            Some(r) if found.is_none() => found = Some(r),
            _ => {}
        }
    }
    verdict(&found?, tier)
}

fn verdict(removal: &Removal, tier: Tier) -> Option<Verdict> {
    match (removal, tier) {
        (Removal::MachineWide(what), Tier::Off | Tier::Relaxed) => Some(Verdict::Ask(format!(
            "safe-ai-skill volume guard: `{what}` removes container volumes across the whole \
             machine, the data of every other project's stopped containers, with no undo; \
             approve it only if that is intended, or remove one project's volumes instead."
        ))),
        (Removal::MachineWide(what), _) => Some(Verdict::Deny(format!(
            "safe-ai-skill volume guard: `{what}` removes container volumes across the whole \
             machine, which tier {} leaves to the user; remove one project's volumes, or ask \
             the user to run it.",
            tier.label()
        ))),
        (Removal::Targeted(_), Tier::Off | Tier::Relaxed) => None,
        (Removal::Targeted(what), Tier::Medium) => Some(Verdict::Ask(format!(
            "safe-ai-skill volume guard: `{what}` deletes container volumes and the data in \
             them, with no undo; approve it if that data can go."
        ))),
        (Removal::Targeted(what), Tier::High) => Some(Verdict::Deny(format!(
            "safe-ai-skill volume guard: `{what}` deletes container volumes and the data in \
             them, which tier high leaves to the user; if the user wants it, they run it \
             themselves."
        ))),
    }
}

/// Whether `command` may remove volumes at all (lowercase needles).
fn may_concern(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    ["prune", "volume", "down", "reset", " rm"]
        .iter()
        .any(|n| lower.contains(n))
}

/// The non-flag words of `words`, skipping the values of `value_flags`.
fn positionals<'a>(words: &'a [Word], value_flags: &[&str]) -> Vec<&'a Word> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(w) = words.get(i) {
        let t = w.text.as_str();
        if t.starts_with('-') && t != "-" {
            i += if value_flags.contains(&t) { 2 } else { 1 };
            continue;
        }
        out.push(w);
        i += 1;
    }
    out
}

/// Whether `words` hold flag `long` or `short` (as its own word or `--long=true`).
fn flag(words: &[Word], names: &[&str]) -> bool {
    words.iter().any(|w| {
        let t = w.text.as_str();
        names.iter().any(|n| {
            t == *n || (n.starts_with("--") && t.strip_prefix(n).is_some_and(|r| r == "=true"))
        })
    })
}

/// The volume removal `cmd` performs.
fn removal(cmd: &SimpleCommand) -> Option<Removal> {
    let program = cmd.program();
    let rest = cmd.words.get(1..)?;
    if COMPOSE_PROGRAMS.contains(&program.as_str()) {
        return compose(rest, &program);
    }
    if !RUNTIMES.contains(&program.as_str()) {
        return None;
    }
    let pos = positionals(rest, GLOBAL_VALUE_FLAGS);
    let sub = pos.first()?.text.as_str();
    let after = |w: &Word| {
        rest.iter()
            .position(|x| std::ptr::eq(x, w))
            .map_or(&rest[0..0], |i| &rest[i + 1..])
    };
    let label = |parts: &[&str]| format!("{program} {}", parts.join(" "));
    match sub {
        "compose" => compose(after(pos[0]), &format!("{program} compose")),
        "system" => {
            let args = after(pos[0]);
            match positionals(args, &[]).first().map(|w| w.text.as_str()) {
                Some("prune") if flag(args, &["--volumes"]) => {
                    if flag(args, &["--filter"])
                        || args.iter().any(|w| w.text.starts_with("--filter="))
                    {
                        Some(Removal::Targeted(label(&[
                            "system",
                            "prune",
                            "--volumes",
                            "--filter",
                        ])))
                    } else {
                        Some(Removal::MachineWide(label(&[
                            "system",
                            "prune",
                            "--volumes",
                        ])))
                    }
                }
                Some("reset") if program == "podman" => {
                    Some(Removal::MachineWide(label(&["system", "reset"])))
                }
                _ => None,
            }
        }
        "volume" => {
            let args = after(pos[0]);
            let inner = positionals(args, &["--filter", "-t", "--time"]);
            match inner.first().map(|w| w.text.as_str()) {
                Some("prune") => {
                    if flag(args, &["--filter"])
                        || args.iter().any(|w| w.text.starts_with("--filter="))
                    {
                        Some(Removal::Targeted(label(&["volume", "prune", "--filter"])))
                    } else {
                        Some(Removal::MachineWide(label(&["volume", "prune"])))
                    }
                }
                Some("rm" | "remove") => {
                    let names = &inner[1..];
                    // `xargs docker volume rm` gets its names on standard input (the parser's
                    // `$XARGS` word), `$(…)` from a listing: every volume, as far as can be told.
                    if names.is_empty() && !flag(args, &["--all", "-a"]) {
                        // `docker volume rm` with no names fails: nothing is removed.
                        return None;
                    }
                    let mass = flag(args, &["--all", "-a"])
                        || names.iter().any(|w| {
                            w.dynamic
                                && (w.text == "$XARGS"
                                    || w.text.contains("$(")
                                    || w.text.contains('`'))
                        });
                    if mass {
                        Some(Removal::MachineWide(label(&["volume", "rm"])))
                    } else {
                        let shown: Vec<&str> = names.iter().map(|w| w.text.as_str()).collect();
                        Some(Removal::Targeted(format!(
                            "{program} volume rm {}",
                            shown.join(" ")
                        )))
                    }
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// The volume removal of a compose command (`args` after `compose`, or after
/// `docker-compose`): `down -v`/`--volumes` and `rm -v`/`--volumes`.
fn compose(args: &[Word], head: &str) -> Option<Removal> {
    let pos = positionals(args, COMPOSE_VALUE_FLAGS);
    let sub = pos.first()?.text.as_str();
    if !matches!(sub, "down" | "rm") {
        return None;
    }
    let i = args.iter().position(|w| std::ptr::eq(w, pos[0]))?;
    let tail = &args[i + 1..];
    let volumes = flag(tail, &["-v", "--volumes"])
        || tail.iter().any(|w| {
            let t = w.text.as_str();
            t.starts_with('-') && !t.starts_with("--") && t.len() > 2 && t.contains('v')
        });
    volumes.then(|| Removal::Targeted(format!("{head} {sub} --volumes")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(command: &str) -> Option<Removal> {
        shell::parse(command).commands.iter().find_map(removal)
    }

    #[test]
    fn machine_wide_and_targeted() {
        assert!(matches!(
            kind("docker system prune -af --volumes"),
            Some(Removal::MachineWide(_))
        ));
        assert!(matches!(
            kind("docker volume prune"),
            Some(Removal::MachineWide(_))
        ));
        assert!(matches!(
            kind("docker volume rm $(docker volume ls -q)"),
            Some(Removal::MachineWide(_))
        ));
        assert!(matches!(
            kind("docker compose down -v"),
            Some(Removal::Targeted(_))
        ));
        assert!(matches!(
            kind("docker volume rm a b"),
            Some(Removal::Targeted(_))
        ));
        assert_eq!(kind("docker system prune -af"), None);
        assert_eq!(kind("docker compose down"), None);
        assert_eq!(kind("docker volume create a"), None);
    }

    #[test]
    fn verdicts_by_tier() {
        let wide = Removal::MachineWide("docker volume prune".into());
        let one = Removal::Targeted("docker compose down --volumes".into());
        let label = |v: Option<Verdict>| match v {
            Some(Verdict::Ask(_)) => "A",
            Some(Verdict::Deny(_)) => "D",
            _ => "-",
        };
        let tiers = [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High];
        let got: Vec<&str> = tiers.iter().map(|t| label(verdict(&wide, *t))).collect();
        assert_eq!(got, ["A", "A", "D", "D"]);
        let got: Vec<&str> = tiers.iter().map(|t| label(verdict(&one, *t))).collect();
        assert_eq!(got, ["-", "-", "A", "D"]);
    }
}
