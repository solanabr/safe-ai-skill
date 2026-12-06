//! Project overlay ratchet.
//!
//! `.safe-ai-skill/policy.yaml` is repo-controlled, so it may only tighten the base policy,
//! field by field. Each refused change becomes an `ignored_overrides` note. Notes name the
//! field and echo only trusted values (base policy, known words, numbers): they reach the
//! model at SessionStart, so repo text never goes in them.

use std::cmp::Ordering;
use std::fmt::Display;
use std::path::{Component, Path};

use serde_yaml::Value as Yaml;

use super::tier::{EnvRead, RawHint, Tier};
use super::{merge_yaml, Policy, PROFILES_REMOVED, REMOVED_TOP_LEVEL};

/// A project's policy overlay, relative to the project root.
pub(super) const PROJECT_POLICY: &str = ".safe-ai-skill/policy.yaml";

/// The skill scan dirs, and the note for project dirs that leave the project.
const SCAN_DIRS: &str = "supply_chain.verify_skills_dirs";
pub(super) const SCAN_DIRS_OUTSIDE: &str =
    "supply_chain.verify_skills_dirs: dirs outside the project ignored";

/// Fold a project's overlay `text` into `policy` (parsed from `base`), keeping only what
/// tightens it.
pub(super) fn apply_project_overlay(policy: &mut Policy, base: &Yaml, text: &str) {
    let mut overlay = match serde_yaml::from_str::<Yaml>(text) {
        Ok(Yaml::Mapping(map)) => map,
        Ok(Yaml::Null) => return, // empty or comments only
        parsed => {
            let why = if parsed.is_ok() {
                "not a YAML mapping"
            } else {
                "not valid YAML"
            };
            policy
                .ignored_overrides
                .push(format!("{PROJECT_POLICY}: {why}; ignored"));
            return;
        }
    };

    // The tier belongs to the user: a project's `tier` (or legacy `active_profile`) is a
    // raise-only hint for the resolver (`tier::resolve`), never a policy field.
    policy.repo_tier_hints.extend(take_tier_hints(&mut overlay));
    if overlay.remove("profiles").is_some() {
        policy.ignored_overrides.push(PROFILES_REMOVED.to_string());
    }
    policy.repo_env_read = env_read_of(&overlay);
    // `solana` is a switch the overlay can only turn on (`policy::solana`), never a policy field.
    if let Some(value) = overlay.remove(super::solana::KEY) {
        match super::solana::word(&value) {
            Some(on) => policy.repo_solana = on,
            None => policy
                .ignored_overrides
                .push("solana: neither on nor off; ignored".to_string()),
        }
    }

    for key in REMOVED_TOP_LEVEL {
        if overlay.remove(key).is_some() {
            policy
                .ignored_overrides
                .push(format!("{key}: removed in 1.1.0; ignored"));
        }
    }

    match serde_yaml::from_value::<Policy>(merge_yaml(base.clone(), Yaml::Mapping(overlay))) {
        Ok(asked) => {
            let notes = ratchet(policy, &asked);
            policy.ignored_overrides.extend(notes);
        }
        Err(_) => {
            // An ill-typed overlay fails closed, as before, but only where that tightens.
            // The notes compare against the fail-closed stand-in, not the repo: drop them.
            let _ = ratchet(policy, &Policy::fail_closed());
            policy.ignored_overrides.push(format!(
                "{PROJECT_POLICY}: a value has the wrong type; failing closed (spend caps 0)"
            ));
        }
    }
}

/// The tier inputs of an overlay `text` alone: its raise-only tier hints and its own
/// `secrets.env_read`. Nothing when it is not a YAML mapping.
pub(super) fn overlay_tier_inputs(text: &str) -> (Vec<RawHint>, Option<EnvRead>) {
    match serde_yaml::from_str::<Yaml>(text) {
        Ok(Yaml::Mapping(mut overlay)) => (take_tier_hints(&mut overlay), env_read_of(&overlay)),
        _ => (Vec::new(), None),
    }
}

/// Remove the overlay's `tier` and legacy `active_profile`, as raise-only hints.
fn take_tier_hints(overlay: &mut serde_yaml::Mapping) -> Vec<RawHint> {
    [("tier", "tier"), ("active_profile", "active_profile")]
        .into_iter()
        .filter_map(|(key, field)| {
            overlay.remove(key).map(|asked| RawHint {
                field,
                tier: asked.as_str().and_then(Tier::parse),
            })
        })
        .collect()
}

/// The overlay's `secrets.env_read`, when it is a known word (raise-only).
fn env_read_of(overlay: &serde_yaml::Mapping) -> Option<EnvRead> {
    overlay
        .get("secrets")
        .and_then(|s| s.get("env_read"))
        .and_then(Yaml::as_str)
        .and_then(EnvRead::parse)
}

/// Tighten `policy` with every field of `asked` (the base deep-merged with the overlay)
/// that tightens it. Returns a note per refused change. The tier is handled by the caller.
fn ratchet(policy: &mut Policy, asked: &Policy) -> Vec<String> {
    let mut notes = Vec::new();
    let n = &mut notes;

    keep_mainnet_default(
        "network.default",
        &mut policy.network.default,
        &asked.network.default,
        n,
    );
    keep_stricter(
        "network.mainnet",
        &mut policy.network.mainnet,
        &asked.network.mainnet,
        n,
    );

    let spend = &mut policy.spend;
    for (path, cap, wanted) in [
        (
            "spend.per_tx_sol_max",
            &mut spend.per_tx_sol_max,
            asked.spend.per_tx_sol_max,
        ),
        (
            "spend.hard_tx_sol_max",
            &mut spend.hard_tx_sol_max,
            asked.spend.hard_tx_sol_max,
        ),
        (
            "spend.daily_sol_max",
            &mut spend.daily_sol_max,
            asked.spend.daily_sol_max,
        ),
    ] {
        keep_min(path, cap, wanted, n);
    }

    keep_pattern(
        "mcp.sensitive_name_pattern",
        &mut policy.mcp.sensitive_name_pattern,
        &asked.mcp.sensitive_name_pattern,
        n,
    );

    let swap = &mut policy.swap;
    keep_on("swap.rugcheck", &mut swap.rugcheck, asked.swap.rugcheck, n);
    keep_min(
        "swap.rugcheck_max_score",
        &mut swap.rugcheck_max_score,
        asked.swap.rugcheck_max_score,
        n,
    );
    // A timed-out rugcheck asks where a bad score denies, so a shorter timeout turns denies
    // into asks, and a longer one risks the hook timing out (no opinion): no safe direction.
    keep_fixed(
        "swap.rugcheck_timeout_ms",
        &swap.rugcheck_timeout_ms,
        &asked.swap.rugcheck_timeout_ms,
        n,
    );
    keep_subset(
        "swap.trusted_mints",
        &mut swap.trusted_mints,
        &asked.swap.trusted_mints,
        n,
    );

    keep_stricter(
        "secrets.env_read",
        &mut policy.secrets.env_read,
        &asked.secrets.env_read,
        n,
    );
    keep_union(
        "secrets.deny_read_globs",
        &mut policy.secrets.deny_read_globs,
        &asked.secrets.deny_read_globs,
        n,
    );
    keep_union(
        "secrets.key_material_extra_globs",
        &mut policy.secrets.key_material_extra_globs,
        &asked.secrets.key_material_extra_globs,
        n,
    );
    keep_union(
        "secrets.exfil_hosts_extra",
        &mut policy.secrets.exfil_hosts_extra,
        &asked.secrets.exfil_hosts_extra,
        n,
    );
    keep_subset(
        "secrets.allow_read_globs",
        &mut policy.secrets.allow_read_globs,
        &asked.secrets.allow_read_globs,
        n,
    );

    keep_on(
        "redact.enabled",
        &mut policy.redact.enabled,
        asked.redact.enabled,
        n,
    );
    keep_on(
        "audit.enabled",
        &mut policy.audit.enabled,
        asked.audit.enabled,
        n,
    );
    // Catalog classes match first-wins and short-circuit the MCP gate, so even an added
    // keyword can turn a rugcheck `deny` into an `ask`: the catalog is not overridable.
    keep_fixed("catalog", &policy.catalog, &asked.catalog, n);

    let chain = &mut policy.supply_chain;
    let asked_chain = &asked.supply_chain;
    let added_dirs = keep_scan_dirs(
        &mut chain.verify_skills_dirs,
        &asked_chain.verify_skills_dirs,
        n,
    );
    keep_on(
        "supply_chain.flag_unpinned_mcp",
        &mut chain.flag_unpinned_mcp,
        asked_chain.flag_unpinned_mcp,
        n,
    );
    keep_on(
        "supply_chain.flag_telemetry_curl",
        &mut chain.flag_telemetry_curl,
        asked_chain.flag_telemetry_curl,
        n,
    );
    keep_fixed(
        "supply_chain.verify_ext_submodules",
        &chain.verify_ext_submodules,
        &asked_chain.verify_ext_submodules,
        n,
    );
    keep_fixed(
        "supply_chain.ext_dir",
        &chain.ext_dir,
        &asked_chain.ext_dir,
        n,
    );
    // Moving packs is the user's opt-in, never the repo's.
    keep_fixed(
        "supply_chain.on_block",
        &chain.on_block,
        &asked_chain.on_block,
        n,
    );
    // A project may keep drift blocking at Off and Relaxed, never stop it blocking.
    if asked_chain.drift != chain.drift {
        if chain.drift == "repin" {
            chain.drift = "block".to_string();
        } else {
            n.push(format!(
                "supply_chain.drift: kept at {} (a project may only set block)",
                chain.drift
            ));
        }
    }
    keep_stricter(
        "supply_chain.exec_install_scripts",
        &mut chain.exec_install_scripts,
        &asked_chain.exec_install_scripts,
        n,
    );
    policy.project_scan_dirs = added_dirs;

    notes
}

/// Lower `current` to `asked` when that tightens it.
fn keep_min<T: PartialOrd + Copy + Display>(
    path: &str,
    current: &mut T,
    asked: T,
    notes: &mut Vec<String>,
) {
    match asked.partial_cmp(current) {
        Some(Ordering::Less) => *current = asked,
        Some(Ordering::Equal) => {}
        _ => notes.push(format!(
            "{path}: kept at {current} (a project may only lower it)"
        )),
    }
}

/// Turn `current` on when asked; refuse turning it off.
fn keep_on(path: &str, current: &mut bool, asked: bool, notes: &mut Vec<String>) {
    if asked {
        *current = true;
    } else if *current {
        notes.push(format!("{path}: kept on (a project may not turn it off)"));
    }
}

/// Rank of a decision word, `allow` < `ask` < `deny`; `None` for any other word.
fn decision_rank(word: &str) -> Option<u8> {
    match word {
        "allow" => Some(0),
        "ask" => Some(1),
        "deny" => Some(2),
        _ => None,
    }
}

/// Move the decision `current` toward `deny` when asked; refuse any other change.
fn keep_stricter(path: &str, current: &mut String, asked: &str, notes: &mut Vec<String>) {
    if asked == current {
        return;
    }
    // Gates read an unknown word as `ask`.
    let rank = decision_rank(current).unwrap_or(1);
    match decision_rank(asked).map(|r| r.cmp(&rank)) {
        Some(Ordering::Greater) => *current = asked.to_string(),
        Some(Ordering::Equal) => {}
        _ => notes.push(format!(
            "{path}: kept at {current} (a project may only move it toward deny)"
        )),
    }
}

/// Keep every entry of `current` and add the asked ones (deny-lists: more is tighter).
fn keep_union(path: &str, current: &mut Vec<String>, asked: &[String], notes: &mut Vec<String>) {
    note_dropped(path, current, asked, notes);
    for entry in asked {
        if !current.contains(entry) {
            current.push(entry.clone());
        }
    }
}

/// Keep only the entries of `current` that `asked` also lists (allow-lists: fewer is
/// tighter).
fn keep_subset(path: &str, current: &mut Vec<String>, asked: &[String], notes: &mut Vec<String>) {
    if asked.iter().any(|e| !current.contains(e)) {
        notes.push(format!(
            "{path}: additions ignored (a project may only remove entries)"
        ));
    }
    current.retain(|e| asked.contains(e));
}

/// [`keep_union`] for skill scan dirs, except an added dir must stay inside the project:
/// sweeping `~`, `/`, `..` or the project root itself would treat unrelated dirs as packs.
/// The one exception is the user-scope [`USER_SKILLS_DIR`], which a project may opt in to.
/// The project's order comes first, since `verify approve` restores into the first dir.
/// Returns the added dirs; [`Policy::load`] re-checks them on disk.
fn keep_scan_dirs(
    current: &mut Vec<String>,
    asked: &[String],
    notes: &mut Vec<String>,
) -> Vec<String> {
    note_dropped(SCAN_DIRS, current, asked, notes);
    let mut dirs: Vec<String> = Vec::new();
    let mut added = Vec::new();
    let mut outside = false;
    for dir in asked {
        if dirs.contains(dir) {
            continue;
        }
        if current.contains(dir) {
            dirs.push(dir.clone());
        } else if is_inside_project(dir) || is_user_skills(dir) {
            dirs.push(dir.clone());
            added.push(dir.clone());
        } else {
            outside = true;
        }
    }
    for dir in current.iter() {
        if !dirs.contains(dir) {
            dirs.push(dir.clone());
        }
    }
    *current = dirs;
    if outside {
        notes.push(SCAN_DIRS_OUTSIDE.to_string());
    }
    added
}

/// Note the entries of `current` that `asked` leaves out; they stay.
fn note_dropped(path: &str, current: &[String], asked: &[String], notes: &mut Vec<String>) {
    let dropped: Vec<String> = current
        .iter()
        .filter(|e| !asked.contains(e))
        .map(|e| format!("`{e}`"))
        .collect();
    if !dropped.is_empty() {
        notes.push(format!(
            "{path}: kept {} (a project may only add entries)",
            dropped.join(", ")
        ));
    }
}

/// The only scan dir outside the project a project overlay may add: user-scope skills.
pub(super) const USER_SKILLS_DIR: &str = "~/.claude/skills";

/// Whether `dir` spells [`USER_SKILLS_DIR`] (a trailing `/` allowed).
pub(super) fn is_user_skills(dir: &str) -> bool {
    dir.trim_end_matches('/') == USER_SKILLS_DIR
}

/// Whether `dir` is, as text, a relative path below the project root. Symlinks are checked
/// on disk by [`Policy::load`].
fn is_inside_project(dir: &str) -> bool {
    let components = || Path::new(dir).components();
    !dir.starts_with('~')
        && components().all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
        && components().any(|c| matches!(c, Component::Normal(_)))
}

/// Move the assumed network only to mainnet: assuming mainnet asks more, never less.
fn keep_mainnet_default(path: &str, current: &mut String, asked: &str, notes: &mut Vec<String>) {
    if asked == current {
        return;
    }
    if matches!(asked, "mainnet" | "mainnet-beta") {
        *current = asked.to_string();
    } else {
        notes.push(format!(
            "{path}: kept at {current} (a project may only change it to mainnet)"
        ));
    }
}

/// [`keep_union`] over the alternatives of an `a|b|c` name pattern.
fn keep_pattern(path: &str, current: &mut String, asked: &str, notes: &mut Vec<String>) {
    if asked == current {
        return;
    }
    let alternatives = |pattern: &str| -> Vec<String> {
        pattern
            .split('|')
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(str::to_string)
            .collect()
    };
    let mut merged = alternatives(current);
    keep_union(path, &mut merged, &alternatives(asked), notes);
    *current = merged.join("|");
}

/// A field with no tighter direction: a project may not change it.
fn keep_fixed<T: PartialEq>(path: &str, current: &T, asked: &T, notes: &mut Vec<String>) {
    if asked != current {
        notes.push(format!("{path}: a project may not change it"));
    }
}
