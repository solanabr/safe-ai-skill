//! Container cleanup: deleting a volume deletes the data in it (a local database, a ledger), with
//! no undo, and removing a container or an image removes what was made in it.
//!
//! | What | Off | Relaxed | Medium | High |
//! |---|---|---|---|---|
//! | Named volumes of every project: `volume prune --all`, `volume rm` of every name `volume ls` prints, `podman system prune --volumes`, `podman volume prune`, `podman system reset` | deny | deny | deny | deny |
//! | One project's or named volumes: `compose down -v`/`--volumes`, `compose rm -v`, `volume rm <names>`, names a listing is filtered to; anonymous volumes: `volume prune`, `system prune --volumes` | n/o | n/o | deny | deny |
//! | Containers and images: `rm`, `rmi`, `container rm`/`prune`, `image rm`/`prune`, `system prune` without `--volumes` | n/o | n/o | deny | deny |
//! | `builder prune`, `network prune`, `compose down` without `-v` | n/o | n/o | n/o | n/o |
//!
//! `docker volume prune` and `docker system prune --volumes` remove anonymous volumes only, since
//! Docker 23 and in nerdctl; a container made them without a name, so no later one mounts them.
//! `--all` adds the named ones no container uses, the data of every other project's stopped
//! stack. Podman's `system prune --volumes` removes those too, and so does `volume prune` before
//! Podman 6. The runtime's own prompt is skipped by `-f`, which an agent always passes. Below
//! Medium a CI run may do it ([`headless::ci_waives`]): a job cleans its runner this way.
//!
//! Covers `docker`, `podman`, `nerdctl` and `finch`, their `compose` subcommand, and
//! `docker-compose` and `podman-compose`, behind global options and wrappers. Positions come
//! from the shell parser, so a commit message naming `--volumes` is data. Not seen: a
//! subcommand or flag held in a variable, a script file, and the Docker API used directly.

use std::path::Path;

use crate::context::shell::{self, Parsed, SimpleCommand, Step, Word};
use crate::gate::Verdict;
use crate::gates::bash::MAX_PARSE_BYTES;
use crate::headless;
use crate::policy::tier::{Tier, TierContext};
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
    /// The named volumes of every project.
    MachineWide(String),
    /// One project's or named volumes, or anonymous ones.
    Targeted(String),
    /// Containers or images, no volume.
    Containers(String),
}

/// Decide a Bash `command` (see the module docs); `None` when it removes no volume.
pub fn decide(command: &str, _cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict> {
    if command.len() > MAX_PARSE_BYTES || !shell::either_spelling(command, may_concern) {
        return None;
    }
    let parsed = shell::parse(command);
    let mut found: Option<Removal> = None;
    for at in 0..parsed.commands.len() {
        match removal(&parsed, at) {
            Some(r @ Removal::MachineWide(_)) => {
                found = Some(r);
                break;
            }
            Some(r) if found.is_none() => found = Some(r),
            _ => {}
        }
    }
    let runtime = TierContext {
        tier,
        ..policy.runtime
    };
    verdict(&found?, &runtime)
}

/// Whether `name`, an argument of the `volume rm` at `at`, is every volume there is: what `volume ls`
/// prints, in a substitution, through `xargs` or through a variable of the line.
fn is_every_volume(parsed: &Parsed, at: usize, name: &Word) -> bool {
    if !name.dynamic {
        return false;
    }
    if name.text == "$XARGS" {
        let piped = |i: &usize| parsed.streams_of(*i).is_some_and(|s| s.pipes_out);
        let before = (0..at).rev().take_while(piped);
        let commands: Vec<&SimpleCommand> = before.map(|i| &parsed.commands[i]).collect();
        return lists_every(&commands);
    }
    if prints_every(&name.text) {
        return true;
    }
    let variable = name
        .text
        .trim_start_matches(['$', '{'])
        .trim_end_matches('}');
    let assigned = parsed.steps.iter().any(|step| match step {
        Step::Assign(word) => {
            let value = word.text.strip_prefix(variable);
            value.is_some_and(|v| v.starts_with('=') && prints_every(v))
        }
        _ => false,
    });
    assigned
        || parsed.commands[..at].iter().any(|cmd| {
            cmd.program() == "for"
                && cmd.words.get(1).is_some_and(|w| w.text == variable)
                && cmd.words.iter().skip(2).any(|w| prints_every(&w.text))
        })
}

/// Whether a substitution in `text` prints the name of every volume.
fn prints_every(text: &str) -> bool {
    let code = match text.split_once("$(") {
        Some((_, code)) => code.trim_end().strip_suffix(')'),
        None => text.split('`').nth(1),
    };
    code.is_some_and(|code| {
        let parsed = shell::parse(code);
        lists_every(&parsed.commands.iter().collect::<Vec<_>>())
    })
}

/// Whether the pipeline `commands` prints every volume: a `volume ls`, with no filter of its own by
/// name or label and no search for some names.
fn lists_every(commands: &[&SimpleCommand]) -> bool {
    let words = |cmd: &SimpleCommand| -> Vec<String> {
        cmd.words.iter().skip(1).map(|w| w.text.clone()).collect()
    };
    let lists = |cmd: &&SimpleCommand| {
        let words = words(cmd);
        RUNTIMES.contains(&cmd.program().as_str())
            && words.iter().any(|w| w == "volume")
            && words.iter().any(|w| matches!(w.as_str(), "ls" | "list"))
    };
    let narrows = |cmd: &&SimpleCommand| {
        let words = words(cmd);
        let by_name = |value: &str| value.starts_with("name=") || value.starts_with("label=");
        match cmd.program().as_str() {
            p if RUNTIMES.contains(&p) => {
                // `--filter name=x`, `-f name=x`, `-qf name=x`, `--filter=name=x`.
                let is_filter =
                    |w: &str| w == "--filter" || (w.starts_with('-') && w.ends_with('f'));
                words.windows(2).any(|w| is_filter(&w[0]) && by_name(&w[1]))
                    || words
                        .iter()
                        .any(|w| w.strip_prefix("--filter=").is_some_and(by_name))
            }
            // `grep -v x` leaves the rest of the machine.
            "grep" | "egrep" | "fgrep" | "rg" => {
                let short = |w: &&String| w.starts_with('-') && !w.starts_with("--");
                !words.iter().filter(short).any(|w| w.contains('v'))
            }
            // `awk '{print $2}'` only takes the column.
            "awk" | "sed" => words.iter().any(|w| w.contains('/') || w.contains('~')),
            _ => false,
        }
    };
    commands.iter().any(lists) && !commands.iter().any(narrows)
}

fn verdict(removal: &Removal, runtime: &TierContext) -> Option<Verdict> {
    let tier = runtime.tier;
    match (removal, tier) {
        (Removal::MachineWide(what), _) => {
            let reason = format!(
                "safe-ai-skill volume guard: `{what}` removes the named container volumes of every \
                 project on this machine, and their data with no undo, so an agent may not run it; \
                 remove one project's volumes instead, or ask the user to run it."
            );
            // A CI job cleans its runner.
            if headless::ci_waives(runtime, reason.clone()) {
                return None;
            }
            Some(Verdict::Deny(reason))
        }
        (Removal::Targeted(_) | Removal::Containers(_), Tier::Off | Tier::Relaxed) => None,
        (Removal::Targeted(what), Tier::Medium | Tier::High) => Some(Verdict::Deny(format!(
            "safe-ai-skill volume guard: `{what}` deletes container volumes and the data in \
             them, which tier {} leaves to the user; if the user wants it, they run it \
             themselves.",
            tier.label()
        ))),
        (Removal::Containers(what), Tier::Medium | Tier::High) => Some(Verdict::Deny(format!(
            "safe-ai-skill volume guard: `{what}` removes containers or images, which tier {} \
             leaves to the user; if the user wants it, they run it themselves.",
            tier.label()
        ))),
    }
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

/// Whether `words` hold the short flag `short`, alone or in a cluster (`-af`), or `long`.
fn short_or_long(words: &[Word], short: char, long: &str) -> bool {
    flag(words, &[long])
        || words.iter().any(|w| {
            w.text
                .strip_prefix('-')
                .is_some_and(|c| !c.starts_with('-') && c.contains(short))
        })
}

/// The volume removal that the command at `at` performs.
fn removal(parsed: &Parsed, at: usize) -> Option<Removal> {
    let cmd = parsed.commands.get(at)?;
    let program = cmd.program();
    let rest = cmd.words.get(1..)?;
    if flag(rest, &["--help"]) {
        return None;
    }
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
        "rm" | "rmi" => Some(Removal::Containers(label(&[sub]))),
        "pod" if program == "podman" => {
            let args = after(pos[0]);
            match positionals(args, &["--filter"])
                .first()
                .map(|w| w.text.as_str())
            {
                Some(verb @ ("rm" | "prune")) => Some(Removal::Containers(label(&["pod", verb]))),
                _ => None,
            }
        }
        "container" | "image" => {
            let args = after(pos[0]);
            match positionals(args, &["--filter"])
                .first()
                .map(|w| w.text.as_str())
            {
                Some(verb @ ("rm" | "remove" | "prune")) => {
                    Some(Removal::Containers(label(&[sub, verb])))
                }
                _ => None,
            }
        }
        "system" => {
            let args = after(pos[0]);
            match positionals(args, &[]).first().map(|w| w.text.as_str()) {
                Some("prune") if flag(args, &["--volumes"]) => {
                    let shown = label(&["system", "prune", "--volumes"]);
                    // Podman's removes named volumes too.
                    Some(match program == "podman" && !has_filter(args) {
                        true => Removal::MachineWide(shown),
                        false => Removal::Targeted(shown),
                    })
                }
                Some("reset") if program == "podman" => {
                    Some(Removal::MachineWide(label(&["system", "reset"])))
                }
                Some("prune") => Some(Removal::Containers(label(&["system", "prune"]))),
                _ => None,
            }
        }
        "volume" => {
            let args = after(pos[0]);
            let inner = positionals(args, &["--filter", "-t", "--time"]);
            match inner.first().map(|w| w.text.as_str()) {
                Some("prune") => {
                    let all = short_or_long(args, 'a', "--all") || filters_all(args);
                    let named = all || program == "podman";
                    let narrowed = has_filter(args) && !filters_all(args);
                    Some(match named && !narrowed {
                        true if all => Removal::MachineWide(label(&["volume", "prune", "--all"])),
                        true => Removal::MachineWide(label(&["volume", "prune"])),
                        false => Removal::Targeted(label(&["volume", "prune"])),
                    })
                }
                Some("rm" | "remove") => {
                    let names = &inner[1..];
                    let all = short_or_long(args, 'a', "--all");
                    if names.is_empty() && !all {
                        // `docker volume rm` with no names fails: nothing is removed.
                        return None;
                    }
                    if all || names.iter().any(|w| is_every_volume(parsed, at, w)) {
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

/// Whether `command` may remove volumes at all (lowercase needles). Each rule reads a subcommand the
/// line spells out, which the parser does not resolve, so a judged command holds one of these.
fn may_concern(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    ["prune", "volume", "down", "reset", "rm", "remove"]
        .iter()
        .any(|n| lower.contains(n))
}

fn has_filter(args: &[Word]) -> bool {
    flag(args, &["--filter"]) || args.iter().any(|w| w.text.starts_with("--filter="))
}

/// `--filter all=1`, the older spelling of `--all`.
fn filters_all(args: &[Word]) -> bool {
    args.iter().any(|w| {
        let value = w.text.strip_prefix("--filter=").unwrap_or(&w.text);
        value
            .strip_prefix("all=")
            .is_some_and(|v| !matches!(v, "0" | "false"))
    })
}

/// The removal of a compose command (`args` after `compose`, or after `docker-compose`): volumes with
/// `down -v`/`--volumes` and `rm -v`/`--volumes`; containers with `rm`, images with `down --rmi`.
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
    if volumes {
        return Some(Removal::Targeted(format!("{head} {sub} --volumes")));
    }
    let images = flag(tail, &["--rmi"]) || tail.iter().any(|w| w.text.starts_with("--rmi="));
    match sub {
        "rm" => Some(Removal::Containers(format!("{head} rm"))),
        _ if images => Some(Removal::Containers(format!("{head} down --rmi"))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(command: &str) -> Option<Removal> {
        let parsed = shell::parse(command);
        let mut all = 0..parsed.commands.len();
        all.find_map(|at| removal(&parsed, at))
    }

    #[test]
    fn machine_wide_and_targeted() {
        for all in [
            "docker volume prune -af",
            "docker volume prune --all --force",
            "docker volume prune -f --filter all=1",
            "docker volume rm $(docker volume ls -q)",
            "docker volume ls -q | xargs docker volume rm",
            "docker volume ls -q | grep -v keep | xargs docker volume rm",
            "docker volume rm $(docker volume ls | awk 'NR>1 {print $2}')",
            "docker volume rm $(docker volume ls -q) 2>&1 | grep -i error",
            "docker volume rm `docker volume ls -q`",
            "for v in $(docker volume ls -q); do docker volume rm \"$v\"; done",
            "V=$(docker volume ls -q); docker volume rm $V",
            "podman volume rm -af",
            "podman volume rm --all",
            "podman volume prune -f",
            "podman system prune -af --volumes",
            "podman system reset --force",
        ] {
            assert!(matches!(kind(all), Some(Removal::MachineWide(_))), "{all}");
        }
        for some in [
            "docker volume prune -f",
            "docker system prune -af --volumes",
            "docker compose down -v",
            "docker volume rm a b",
            "docker volume rm $(docker volume ls -qf name=app)",
            "docker volume rm $(docker volume ls -q --filter label=com.docker.compose.project=app)",
            "docker volume ls -q | grep '^app_' | xargs docker volume rm",
            "docker volume rm $(docker volume ls | awk '/app/ {print $2}')",
            "for v in $(docker volume ls -qf name=app); do docker volume rm $v; done",
            "docker volume rm $(docker compose config --volumes)",
            "docker volume ls -q; docker volume rm \"$V\"",
            "podman volume prune --filter label=x",
        ] {
            assert!(matches!(kind(some), Some(Removal::Targeted(_))), "{some}");
        }
        for containers in [
            "docker system prune -af",
            "docker rm -f web",
            "docker rmi app",
            "docker container prune -f",
            "docker image rm app",
        ] {
            assert!(
                matches!(kind(containers), Some(Removal::Containers(_))),
                "{containers}"
            );
        }
        for none in [
            "docker builder prune -af",
            "docker compose down",
            "docker volume create a",
            "docker volume ls",
            "docker volume prune --help",
            "docker volume rm",
        ] {
            assert_eq!(kind(none), None, "{none}");
        }
    }

    #[test]
    fn verdicts_by_tier() {
        let wide = Removal::MachineWide("docker volume prune --all".into());
        let one = Removal::Targeted("docker compose down --volumes".into());
        let label = |v: Option<Verdict>| match v {
            Some(Verdict::Ask(_)) => "A",
            Some(Verdict::Deny(_)) => "D",
            _ => "-",
        };
        let tiers = [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High];
        let labels = |removal: &Removal, headless: bool, ci: bool| -> Vec<&str> {
            tiers
                .iter()
                .map(|tier| {
                    let runtime = TierContext {
                        tier: *tier,
                        headless,
                        ci,
                        ..TierContext::default()
                    };
                    label(verdict(removal, &runtime))
                })
                .collect()
        };
        assert_eq!(labels(&wide, false, false), ["D", "D", "D", "D"]);
        assert_eq!(labels(&one, false, false), ["-", "-", "D", "D"]);
        let removal = Removal::Containers("docker rm web".into());
        assert_eq!(labels(&removal, false, false), ["-", "-", "D", "D"]);
        // A CI job cleans its runner.
        assert_eq!(labels(&wide, true, false), ["D", "D", "D", "D"]);
        // Only where the process table shows no nested session (not on Windows, where it can't).
        let waived = if cfg!(unix) { "-" } else { "D" };
        assert_eq!(labels(&wide, true, true), [waived, waived, "D", "D"]);
    }
}
