//! The Claude Code sandbox and permission block safe-ai-skill owns.
//!
//! A plugin cannot ship `permissions` or `sandbox` settings, so these protections only exist
//! when something writes them. This module writes a safe-ai-skill-owned block into the project's
//! `.claude/settings.local.json` (it outranks the shared `.claude/settings.json` for scalars, and
//! every list merges across files; docs: settings.md "Settings precedence", "Lists merge instead
//! of overriding"): the generic rules per tier ([`rules`]) and the domain carve-outs ([`domain`]).
//!
//! Who writes it: the user, with `safe-ai-skill firewall apply`; and the hooks ([`sync`]), which
//! turn it on, follow the project's tier and put missing entries back. [`guard`] keeps agents from
//! weakening it in between. Claude Code watches its settings files, so a change reaches the running
//! session ([`EFFECT`]).
//!
//! Rules this writer keeps:
//! - It never writes `sandbox.enabled: false`, and only ever adds deny rules and sandbox
//!   restrictions (plus the carve-outs a sandbox needs to be usable).
//! - It owns only what it recorded writing ([`merge`]); every user-authored rule and key is
//!   left as it is, in its place.
//! - Raising applies at once; lowering below the tier last applied (or the user tier, when a
//!   tier is named) is parked for the user's confirmation code, like `safe-ai-skill tier`. So is
//!   adding the Solana exceptions to a block written without them, when no file turns the switch
//!   on ([`switch_on_file`]).
//! - The write is atomic, keeps the file's key order, indentation and line endings, never loses a
//!   change another process makes at the same time, and refuses a symlinked `.claude` dir or
//!   settings file.
//!
//! What was written (tier, rule-set version, entries, scalars) is recorded in the data dir
//! ([`record`]), never as a key in the settings file, so Claude Code never sees an unknown key and
//! the agent cannot forge ownership with a file tool.
//!
//! Drift: [`check`] and [`session_note`] compare the tier the project asks for ([`asked`]) with the
//! enforced one, and the recorded entries with the live file. Versioning:
//! [`rules::RULE_SET_VERSION`]; the next session start re-applies an older record.

pub mod asked;
mod carveout;
pub mod client;
pub mod domain;
pub mod gitlink;
pub mod guard;
pub mod homedirs;
pub mod json;
pub mod merge;
pub mod record;
pub mod rules;
pub mod sync;
pub mod target;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{json as j, Value};
use sha2::{Digest, Sha256};

use crate::confirm::{self, PendingKind};
use crate::datadir::DataDir;
use crate::gates::tamper::ConfigHomes;
use crate::policy::tier::{self as ptier, Tier};
use crate::sandbox::Missing;
use crate::statefile::FileLock;
use crate::tierstate;
use crate::told;

use self::asked::Asked;
use self::domain::SandboxData;
use self::json::Json;
use self::rules::{Block, MachineInputs, RULE_SET_VERSION};
use self::target::Target;

pub use self::record::{prior, record_file, Prior, Record, RecordFile, RECORD_FILE};

/// When a change to the block counts: Claude Code watches its settings files and re-reads the
/// sandbox keys in a running session (checked live on Claude Code 2.1.330: `enabled` and the
/// filesystem lists, on and off).
pub const EFFECT: &str = "Claude Code picks it up in the running session, within seconds";

/// The CLI usage line.
pub const USAGE: &str =
    "usage: firewall apply [<off|relaxed|medium|high>] [--project] [--dry-run] | firewall show \
     | firewall check";

/// A parsed `firewall` command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `apply [<tier>] [--project] [--dry-run]`.
    Apply {
        /// The tier named, else the effective tier.
        tier: Option<Tier>,
        /// Record a named tier for this project only (as `tier --project`).
        project: bool,
        /// Report, write nothing.
        dry_run: bool,
    },
    /// `show`.
    Show,
    /// `check`.
    Check,
}

/// Parse the arguments after `firewall`.
pub fn parse_args(rest: &[String]) -> Result<Command, String> {
    let mut it = rest.iter().map(String::as_str);
    match it.next() {
        Some("show") if it.next().is_none() => Ok(Command::Show),
        Some("check") if it.next().is_none() => Ok(Command::Check),
        Some("apply") => {
            let (mut tier, mut project, mut dry_run) = (None, false, false);
            for a in it {
                match a {
                    "--project" => project = true,
                    "--dry-run" | "-n" => dry_run = true,
                    w if !w.starts_with('-') && tier.is_none() => {
                        tier = Some(Tier::parse(w).ok_or_else(|| {
                            "unknown tier (expected off, relaxed, medium or high)".to_string()
                        })?)
                    }
                    _ => return Err(USAGE.to_string()),
                }
            }
            if project && tier.is_none() {
                return Err("--project needs a tier name".to_string());
            }
            Ok(Command::Apply {
                tier,
                project,
                dry_run,
            })
        }
        _ => Err(USAGE.to_string()),
    }
}

/// What a command needs from its caller.
#[derive(Debug, Clone)]
pub struct Ctx<'a> {
    /// The plugin data dir.
    pub dir: &'a DataDir,
    /// The process working directory; for a hook, the directory the session started in.
    pub cwd: &'a Path,
    /// The tier the project at `cwd` asks for ([`Asked::tier`]): the declared tier.
    pub effective: Tier,
    /// The user's home (passwd entry), for locating the settings file.
    pub home: Option<&'a Path>,
    /// Unix seconds.
    pub now: u64,
    /// Whether the Solana rules are on for the project ([`crate::policy::Policy::solana`]): the
    /// built-in Solana list is written whole only then, else only what it closes
    /// ([`domain::protections`]).
    pub solana: bool,
}

/// The result of a command.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// Done; print the JSON, exit 0.
    Ok(Value),
    /// `check` found drift, or an apply saved part of what it does and then failed
    /// (`status: "partial"`, saying what it saved); print the JSON, exit 1.
    Drift(Value),
    /// Lowering: park this for confirmation (`PendingKind::Firewall`), nothing was written.
    Park {
        /// The human summary.
        summary: String,
        /// For [`apply_confirmed`].
        payload: Value,
    },
    /// Refused or failed; print the JSON, exit 1.
    Error(String),
}

/// Run a parsed command.
pub fn run(cmd: &Command, ctx: &Ctx<'_>) -> Outcome {
    match cmd {
        Command::Show => Outcome::Ok(show(ctx)),
        Command::Check => {
            let report = check(ctx);
            if report.drift.is_empty() {
                Outcome::Ok(report.to_json())
            } else {
                Outcome::Drift(report.to_json())
            }
        }
        Command::Apply {
            tier,
            project,
            dry_run,
        } => apply_cmd(ctx, *tier, *project, *dry_run),
    }
}

/// What asks for a tier in the project at `cwd`.
pub fn asked_at(dir: &DataDir, cwd: &Path, home: Option<&Path>) -> Asked {
    Asked::read(dir, cwd, &target::locate(cwd, home))
}

/// The tier of the block for a session started in `cwd`, as its last write recorded it.
pub fn in_force(dir: &DataDir, cwd: &Path, home: Option<&Path>) -> Option<Tier> {
    match prior(dir, &target::locate(cwd, home)) {
        Prior::Applied(record) => Some(record.tier).filter(|tier| *tier != Tier::Off),
        _ => None,
    }
}

/// The domain carve-outs for `t`, from the packs of the checkout that holds the settings file:
/// worktrees sharing the file then get the same block. Without the Solana rules, the embedded pack's
/// protections alone ([`domain::load`]). With them, the mainnet names the Solana CLI config connects
/// to are closed at Relaxed as the project's are, and the file is watched ([`domain::add_cli_config`]).
fn domain_of(t: &Target, solana: bool) -> domain::Loaded {
    let mut loaded = domain::load(&t.dir, solana);
    if let Some(cli) = domain::cli_config().filter(|_| solana) {
        domain::add_cli_config(&mut loaded, cli);
    }
    loaded
}

/// The keys on a path this writer manages (or a parent of one) that `doc` repeats. Claude Code
/// reads the last occurrence of a repeated key, so a file with one is never edited.
pub fn duplicate_keys(doc: &Json) -> Vec<String> {
    let paths: Vec<&str> = rules::LISTS.iter().chain(rules::SCALARS).copied().collect();
    doc.duplicate_keys(&paths)
}

fn duplicate_message(t: &Target, keys: &[String]) -> String {
    format!(
        "{} repeats the key(s) {}; Claude Code reads only the last occurrence of each, so the \
         firewall will not edit this file; merge each repeated key into one and run the \
         command again",
        t.settings.display(),
        keys.join(", ")
    )
}

fn live_doc(t: &Target) -> Option<Json> {
    target::read_settings(&t.settings)
        .ok()
        .flatten()
        .and_then(|text| json::parse(&text).ok())
}

/// The change of the user's own tier that naming one in a `firewall apply` makes. With `project`,
/// for the checkout `ctx.cwd` is in, and for the one that holds the settings file; otherwise for all
/// projects, and for this one when a higher choice for it alone would bring the block back up. Off
/// changes none: it takes the sandbox back and leaves the plugin's own checks at their tier.
fn tier_changes(ctx: &Ctx<'_>, t: &Target, tier: Tier, project: bool) -> Vec<tierstate::Change> {
    if tier == Tier::Off {
        return Vec::new();
    }
    let mut roots = vec![ptier::project_root(ctx.cwd), ptier::project_root(&t.dir)];
    roots.dedup();
    let stands_above = |root: &PathBuf| {
        matches!(
            tierstate::user_choice(ctx.dir, root).tier,
            Some((own, ptier::TierSource::UserProject)) if own > tier
        )
    };
    let all = (!project).then_some(None);
    let here = roots
        .iter()
        .filter(|root| project || stands_above(root))
        .map(|root| Some(tierstate::root_key(root)));
    all.into_iter()
        .chain(here)
        .map(|project| tierstate::Change {
            project,
            tier: Some(tier),
            env_read: None,
            clear: false,
        })
        .collect()
}

fn apply_cmd(ctx: &Ctx<'_>, named: Option<Tier>, project: bool, dry_run: bool) -> Outcome {
    let t = target::locate(ctx.cwd, ctx.home);
    if let Err(e) = target::check_writable(&t) {
        return Outcome::Error(e);
    }
    // A dry run writes nothing, the lock file included.
    let held = match (!dry_run).then(|| record::lock(ctx.dir, &t)).transpose() {
        Ok(held) => held,
        Err(e) => return Outcome::Error(e),
    };
    let data = domain_of(&t, ctx.solana).data;
    let missing = crate::sandbox::missing_dependencies();
    let tier = named.unwrap_or(ctx.effective);
    let changes = named.map_or_else(Vec::new, |n| tier_changes(ctx, &t, n, project));
    let prior = prior(ctx.dir, &t);
    // Without a record the file itself says what is in force.
    let in_file = match &prior {
        Prior::Applied(_) => None,
        _ => live_doc(&t).and_then(|doc| record::recognised(&doc, &t, &data)),
    };
    let (floor, in_force) = match &prior {
        Prior::Applied(r) => (Some(r.tier), Some(r)),
        other => (
            other.floor().max(in_file.as_ref().map(|r| r.tier)),
            in_file.as_ref(),
        ),
    };
    // A switch that only the command's environment turns on opens a block written with it off only
    // with the code.
    let by_switch = match ctx.solana && !switch_on_file(ctx, &t) {
        true => match written_with_switch_off(&t, &data, in_force) {
            Ok(off) => off,
            Err(e) => return Outcome::Error(e),
        },
        false => false,
    };
    let lowering_block = floor.is_some_and(|f| tier < f) || by_switch;
    let lowering_tier = changes
        .iter()
        .any(|c| tierstate::plan(ctx.dir, c) == tierstate::Plan::NeedsConfirm);
    let needs_confirm = lowering_block || lowering_tier;
    let opened = match tier {
        Tier::Off => Vec::new(),
        _ => opened(ctx, &t, tier).iter().map(opening_line).collect(),
    };

    if dry_run || needs_confirm {
        let preview = match compute(&t, tier, &prior, &data, &[]) {
            Ok(mut p) => {
                p.warnings = warnings(&t, tier, missing.as_ref());
                p
            }
            Err(e) => return Outcome::Error(e),
        };
        if dry_run {
            let mut v = preview.to_json(&t, tier, "dry-run", opened);
            v["needs_confirmation"] = Value::Bool(needs_confirm);
            return Outcome::Ok(v);
        }
        if lowering_block && !ctx.dir.trusted {
            return Outcome::Error(
                "the plugin data dir is untrusted, so the firewall's record cannot prove what it \
                 last applied and lowering is refused; run safe-ai-skill doctor to fix the data \
                 dir, then run the command again"
                    .to_string(),
            );
        }
        let mut payload = request(ctx, &t, tier);
        payload["projects"] = j!(changes
            .iter()
            .map(|c| c.project.clone())
            .collect::<Vec<_>>());
        let scope = match changes.iter().any(|c| c.project.is_none()) {
            true => ", and as your tier for all projects",
            false => FOR_THIS_PROJECT,
        };
        let mut summary = summary(&t, tier, scope);
        if by_switch {
            summary.push_str(", with the sandbox's Solana exceptions");
        }
        return Outcome::Park { summary, payload };
    }

    // A raise is recorded first, so the block never stands above the tier asked for; what is
    // saved by the time a later step fails is reported ([`partial`]).
    let mut saved: Vec<&tierstate::Change> = Vec::new();
    let mut tier_warnings = Vec::new();
    for c in &changes {
        if tierstate::plan(ctx.dir, c) != tierstate::Plan::Immediate {
            continue;
        }
        match store_tier(ctx.dir, c, ctx.now) {
            Ok(warning) => {
                saved.push(c);
                tier_warnings.extend(warning);
            }
            Err(e) if saved.is_empty() => {
                return Outcome::Error(format!("could not record the tier: {e}"));
            }
            Err(e) => {
                let error = format!("could not record the tier for {}: {e}", scope_phrase(c));
                let trusted = ctx.dir.trusted;
                return partial(&t, tier, &saved, false, error, tier_warnings, trusted);
            }
        }
    }
    let Some(held) = held else {
        return Outcome::Error("the firewall record is not locked".to_string());
    };
    let asked = Asked::read(ctx.dir, ctx.cwd, &t);
    let apply = Apply {
        tier,
        // Going up, but not as far as what the user already accepted being below.
        accepted: match &prior {
            Prior::Applied(r) => r.accepted.filter(|a| *a > tier),
            _ => None,
        },
        project: asked.project,
        data: &data,
        missing: missing.as_ref(),
        lost: &[],
    };
    match write_tracked(&held, ctx.dir, &t, &apply, &prior, ctx.now) {
        Ok(p) => {
            let status = if p.changed() { "applied" } else { "unchanged" };
            let mut v = p.to_json(&t, tier, status, opened);
            if let Some(list) = v["warnings"].as_array_mut() {
                list.extend(tier_warnings.into_iter().map(Value::String));
            }
            Outcome::Ok(v)
        }
        Err(f) if saved.is_empty() && !f.block_written => Outcome::Error(f.message),
        Err(f) => {
            let (written, trusted) = (f.block_written, ctx.dir.trusted);
            partial(&t, tier, &saved, written, f.message, tier_warnings, trusted)
        }
    }
}

/// Store one change of the user's tier. `Ok(Some(warning))`: stored, with something the user
/// should hear about it.
fn store_tier(
    dir: &DataDir,
    change: &tierstate::Change,
    now: u64,
) -> Result<Option<String>, crate::error::EngineError> {
    tierstate::apply_with_status(dir, change, now).map(|stored| stored.warning())
}

/// What a change of the user's tier is for, as `tier_scopes` lists it.
fn scope_key(change: &tierstate::Change) -> String {
    match &change.project {
        None => "all projects".to_string(),
        Some(root) => tierstate::shown_root(root).into_owned(),
    }
}

/// What a change of the user's tier is for, in a sentence.
fn scope_phrase(change: &tierstate::Change) -> String {
    match &change.project {
        None => "all projects".to_string(),
        Some(root) => format!("the project at {}", tierstate::shown_root(root)),
    }
}

/// An apply to `t` at `tier` that saved part of what it does and then failed with `error`: the
/// user's tier for the `saved` scopes, and the block when `block_written`. Exit 1, saying what
/// is saved and that running the command again finishes the job. A tier stored in a data dir
/// that is not `trusted` does not take effect, and the message says so.
fn partial(
    t: &Target,
    tier: Tier,
    saved: &[&tierstate::Change],
    block_written: bool,
    error: String,
    warnings: Vec<String>,
    trusted: bool,
) -> Outcome {
    let file = t.settings.display();
    let mut done = Vec::new();
    if !saved.is_empty() {
        let scopes: Vec<String> = saved.iter().map(|c| scope_phrase(c)).collect();
        let scopes = scopes.join(" and ");
        done.push(match trusted {
            true => format!("your tier is now {} for {scopes}", tier.label()),
            false => format!("tier {} was stored for {scopes}", tier.label()),
        });
    }
    if block_written {
        done.push(format!(
            "the sandbox block at {} is in {file}",
            tier.label()
        ));
    }
    let undone = match block_written {
        true => "its record could not be saved".to_string(),
        false => format!("the sandbox block was not written to {file}"),
    };
    let mut message = format!(
        "{}, but {undone}: fix it and run safe-ai-skill firewall apply",
        done.join(" and ")
    );
    if !trusted && !saved.is_empty() {
        message.push_str(
            ". The plugin data dir is not in a trusted location, so the stored tier does not \
             take effect",
        );
    }
    Outcome::Drift(j!({
        "command": "firewall",
        "action": "apply",
        "status": "partial",
        "tier": tier.label(),
        "target": t.key(),
        "tier_recorded": (!saved.is_empty()).then(|| tier.label()),
        "tier_scopes": saved.iter().map(|c| scope_key(c)).collect::<Vec<_>>(),
        "block_written": block_written,
        "data_dir_trusted": trusted,
        "error": error,
        "warnings": warnings,
        "message": message,
    }))
}

/// Whether a file turns the Solana switch on for the block of `t`: `solana: on` in a project's policy
/// file, in the checkout `ctx.cwd` is in or in the one that holds the settings file, or in the config
/// under `ctx.home`, the account's own home. The command's
/// environment (`SAFE_AI_SKILL_SOLANA`, `HOME`, `CLAUDE_PROJECT_DIR`) is set by whoever runs it, for
/// that command alone, so it counts for nothing here.
fn switch_on_file(ctx: &Ctx<'_>, t: &Target) -> bool {
    let here = ptier::project_root(ctx.cwd);
    let overlays = [crate::policy::overlay_dir(ctx.cwd, &here), t.dir.clone()];
    let project = overlays
        .iter()
        .any(|dir| crate::policy::project_overlay_solana(dir));
    let home = ctx.home.map(|home| home.to_string_lossy().into_owned());
    let env = |key: &str| home.clone().filter(|_| key == "HOME");
    crate::policy::solana::resolve(project, &env).is_some()
}

/// The exceptions the Solana switch adds to the block at `tier` for `t`: the entries of the lists
/// that open (the others are [`rules::RESTRICTING_LISTS`]) that the block with the switch on (`data`)
/// holds and the one with it off does not.
fn switch_exceptions(
    t: &Target,
    tier: Tier,
    data: &SandboxData,
) -> Result<Vec<(&'static str, String)>, String> {
    let on = block_for(t, tier, data)?;
    let off = block_for(t, tier, &domain_of(t, false).data)?;
    let mut out = Vec::new();
    for path in rules::LISTS {
        if rules::RESTRICTING_LISTS.contains(path) {
            continue;
        }
        let added = on.list(path).iter().filter(|e| !off.list(path).contains(e));
        out.extend(added.map(|e| (*path, e.clone())));
    }
    Ok(out)
}

/// Whether the block in force was written with the Solana switch off: at its tier the switch adds
/// exceptions ([`switch_exceptions`]), and it holds none of them. Without a block nothing is in force
/// to compare with: a first block is no lowering, whatever exceptions it has.
fn written_with_switch_off(
    t: &Target,
    data: &SandboxData,
    in_force: Option<&Record>,
) -> Result<bool, String> {
    let Some(record) = in_force else {
        return Ok(false);
    };
    let added = switch_exceptions(t, record.tier, data)?;
    let holds = |(path, entry): &(&str, String)| {
        record
            .rule_ids
            .get(*path)
            .is_some_and(|ids| ids.contains(entry))
    };
    Ok(!added.is_empty() && !added.iter().any(holds))
}

/// The scope of a request about one project's block, for [`summary`].
const FOR_THIS_PROJECT: &str = " for this project";

/// How a request to lower the block to `tier` is named to the user.
fn summary(t: &Target, tier: Tier, scope: &str) -> String {
    format!(
        "firewall apply {}{scope} ({})",
        tier.label(),
        t.settings.display()
    )
}

/// A parked lowering of the block alone, for [`apply_confirmed`].
fn request(ctx: &Ctx<'_>, t: &Target, tier: Tier) -> Value {
    j!({
        "tier": tier.label(),
        "projects": [],
        "cwd": ctx.cwd.to_string_lossy(),
        "settings": t.key(),
        "solana": ctx.solana,
    })
}

/// Whether the Solana rules are on now where the parked request `payload` was made, by the process's
/// environment ([`crate::policy::load_runtime`]): for [`apply_confirmed`].
pub fn solana_at(dir: &DataDir, payload: &Value) -> bool {
    let Some(cwd) = payload.get("cwd").and_then(Value::as_str) else {
        return false;
    };
    let env = |k: &str| std::env::var(k).ok();
    let off = crate::sandbox::SandboxState::Off;
    crate::policy::load_runtime(Path::new(cwd), dir, &env, off, false)
        .0
        .solana()
}

/// Perform a confirmed `firewall apply` (the `PendingKind::Firewall` activation): record the
/// named tier (as `tier` would) and write the block, with the Solana list whole only while the
/// switch is on now (`solana_now`, [`solana_at`]) and was when the change was previewed. Returns the
/// summary for the user.
pub fn apply_confirmed(
    dir: &DataDir,
    payload: &Value,
    home: Option<&Path>,
    solana_now: bool,
    now: u64,
) -> Result<String, String> {
    let bad = || "the pending firewall change is invalid".to_string();
    let tier = payload
        .get("tier")
        .and_then(Value::as_str)
        .and_then(Tier::parse)
        .ok_or_else(bad)?;
    let cwd = PathBuf::from(payload.get("cwd").and_then(Value::as_str).ok_or_else(bad)?);
    let t = target::locate(&cwd, home);
    if payload.get("settings").and_then(Value::as_str) != Some(t.key().as_str()) {
        return Err("the project's settings file moved since the request; run it again".into());
    }
    target::check_writable(&t)?;
    let held = record::lock(dir, &t)?;
    let prior = prior(dir, &t);
    // The switch as it is now, and as it was previewed: a confirmation never writes carve-outs the
    // switch no longer allows. A request parked before the field existed takes it as it is.
    let previewed = payload.get("solana").and_then(Value::as_bool);
    let solana = solana_now && previewed.unwrap_or(true);
    let scopes = payload.get("projects").and_then(Value::as_array);
    let changes: Vec<tierstate::Change> = scopes
        .into_iter()
        .flatten()
        .map(|project| tierstate::Change {
            project: project.as_str().map(str::to_string),
            tier: Some(tier),
            env_read: None,
            clear: false,
        })
        .collect();
    let asked = Asked::read(dir, &cwd, &t);
    let apply = Apply {
        tier,
        // What the project's files ask for now, or had raised the block to. Off leaves the user's own
        // tier where it is, and that doesn't bring the block back either.
        accepted: asked
            .project
            .max(asked.files)
            .max(prior.floor())
            .max(asked.user.filter(|_| tier == Tier::Off))
            .filter(|a| *a > tier),
        project: asked.project,
        data: &domain_of(&t, solana).data,
        missing: None,
        lost: &[],
    };
    // The block first: the user's tier would otherwise be down with the block still up.
    let written = match write_tracked(&held, dir, &t, &apply, &prior, now) {
        Ok(written) => written,
        Err(f) if f.block_written => {
            return Err(format!(
                "firewall {} is in {}, but its record could not be saved ({}); your tier was not \
                 changed; run the firewall apply command again",
                tier.label(),
                t.settings.display(),
                f.message.trim_end_matches('.')
            ))
        }
        Err(f) => return Err(f.message),
    };
    let mut warnings = Vec::new();
    let mut stored: Vec<&tierstate::Change> = Vec::new();
    for change in &changes {
        match store_tier(dir, change, now) {
            Ok(warning) => {
                stored.push(change);
                warnings.extend(warning);
            }
            Err(e) => {
                return Err(tier_not_stored(
                    &t,
                    tier,
                    &written,
                    &stored,
                    change,
                    &e.to_string(),
                ))
            }
        }
    }
    // Another session may hold a request for this block too, now answered.
    confirm::discard(dir, &|kind, p| is_request_for(kind, p, &t.key()));
    told::turned_down(dir, &t.settings, now);
    let everywhere = if changes.iter().any(|c| c.project.is_none()) {
        ", and it is your tier for all projects"
    } else {
        ""
    };
    let effect = written.ignored(&t).unwrap_or_else(|| EFFECT.to_string());
    let mut said = format!(
        "firewall {} applied to {}{everywhere}; {effect}",
        tier.label(),
        t.settings.display()
    );
    said.push_str(reads_kept(&prior, &written));
    if previewed == Some(true) && !solana && tier != Tier::Off {
        said.push_str(
            ". The sandbox's Solana exceptions are left out: the Solana rules are off here",
        );
    }
    if tier == Tier::Off {
        said.push_str(". safe-ai-skill's own checks keep their tier");
        said.push_str(&sandbox_kept_on(&cwd));
    }
    for warning in warnings {
        said.push_str(". ");
        said.push_str(warning.trim_end_matches('.'));
    }
    Ok(said)
}

/// What a confirmed apply says when its block at `tier` is in the settings file of `t` and the
/// user's tier for `failed` could not be stored (`why`), after it was for `stored`.
fn tier_not_stored(
    t: &Target,
    tier: Tier,
    written: &Preview,
    stored: &[&tierstate::Change],
    failed: &tierstate::Change,
    why: &str,
) -> String {
    let file = t.settings.display();
    let block = match written.changed() {
        true => format!("firewall {} was written to {file}", tier.label()),
        false => format!(
            "the sandbox block at {} was already in {file}",
            tier.label()
        ),
    };
    let tier_part = match stored {
        [] => format!("your tier was not stored ({why})"),
        _ => {
            let done: Vec<String> = stored.iter().map(|c| scope_phrase(c)).collect();
            format!(
                "your tier was stored for {} but not for {} ({why})",
                done.join(" and "),
                scope_phrase(failed)
            )
        }
    };
    format!("{block}, but {tier_part}; run the firewall apply command again")
}

/// Take the plugin's block back for the session started in `cwd`, whose tier is now Off: write it
/// at Off, as a confirmed `firewall apply off` does, and say so. Only the settings file that
/// session reads ([`target::locate`]) is touched, never another project's. Nothing is recorded as accepted,
/// so a session start at a higher tier brings the block back ([`sync`]). `None` when no block of
/// the plugin's is in force there, or the data dir is untrusted (its record proves nothing).
pub fn take_back(dir: &DataDir, cwd: &Path, home: Option<&Path>, now: u64) -> Option<String> {
    if !dir.trusted || in_force(dir, cwd, home).is_none() {
        return None;
    }
    let t = target::locate(cwd, home);
    let taken = || -> Result<Option<(Prior, Preview)>, String> {
        target::check_writable(&t)?;
        let held = record::lock(dir, &t)?;
        // Read again under the lock: another hook may have taken it back first.
        let prior = prior(dir, &t);
        if !matches!(&prior, Prior::Applied(r) if r.tier != Tier::Off) {
            return Ok(None);
        }
        let apply = Apply {
            tier: Tier::Off,
            accepted: None,
            project: Asked::read(dir, cwd, &t).project,
            data: &domain_of(&t, false).data,
            missing: None,
            lost: &[],
        };
        let written = write(&held, dir, &t, &apply, &prior, now)?;
        Ok(Some((prior, written)))
    };
    let file = t.settings.display();
    match taken() {
        Ok(None) => None,
        Ok(Some((prior, written))) => {
            let effect = written.ignored(&t).unwrap_or_else(|| EFFECT.to_string());
            Some(format!(
                "safe-ai-skill firewall: tier off took safe-ai-skill's sandbox block out of {file}; \
                 {effect}{}{}.",
                reads_kept(&prior, &written),
                sandbox_kept_on(cwd)
            ))
        }
        Err(e) => Some(format!(
            "safe-ai-skill firewall: at tier off safe-ai-skill's sandbox block comes out of \
             {file}, but it could not be taken out: {}.",
            e.trim_end_matches('.')
        )),
    }
}

/// What a running session keeps of a block `written` lowered from `prior`: Claude Code reads
/// `permissions.blockReadsOutsideWorkingDirectories` once, at its start.
fn reads_kept(prior: &Prior, written: &Preview) -> &'static str {
    let reads = "permissions.blockReadsOutsideWorkingDirectories";
    let had = |scalars: &[String]| scalars.iter().any(|s| s == reads);
    if prior.record().is_some_and(|r| had(&r.scalars)) && !written.block.scalars.contains(&reads) {
        ", but the file tools keep refusing reads outside the project until you restart it"
    } else {
        ""
    }
}

/// The sandbox a settings file other than the block's own keeps on in the project at `cwd`, once
/// the block is at Off.
fn sandbox_kept_on(cwd: &Path) -> String {
    let files = crate::sandbox::settings_files(&ptier::project_root(cwd));
    match crate::sandbox::deciding(&files) {
        Some((file, true)) => format!(
            ". The sandbox stays on, since {} turns it on: to have it off here, pick No Sandbox in \
             /sandbox",
            file.display()
        ),
        _ => String::new(),
    }
}

/// Whether the user has the sandbox off where safe-ai-skill keeps it up: the settings file that decides is
/// the block's own and sets `sandbox.enabled` to false. That is what No Sandbox in `/sandbox` writes, and
/// no agent may write it there. Nothing more is said about it then.
pub fn off_by_user(dir: &DataDir, root: &Path, home: Option<&Path>) -> bool {
    let t = target::locate(root, home);
    let files = crate::sandbox::settings_files(root);
    matches!(prior(dir, &t), Prior::Applied(_))
        && crate::sandbox::deciding(&files) == Some((t.settings.clone(), false))
}

/// Whether a pending entry asks to lower the block in the settings file `key`.
fn is_request_for(kind: PendingKind, payload: &Value, key: &str) -> bool {
    kind == PendingKind::Firewall && payload.get("settings").and_then(Value::as_str) == Some(key)
}

/// What an apply writes.
struct Apply<'a> {
    tier: Tier,
    /// For [`Record::accepted`].
    accepted: Option<Tier>,
    /// For [`Record::project`], when the project's policy names a tier now.
    project: Option<Tier>,
    data: &'a SandboxData,
    /// What the machine lacks for the sandbox to work.
    missing: Option<&'a Missing>,
    /// The settings this session just lost, as dotted paths: what stands in their place is taken
    /// out. Elsewhere a value set by hand is the user's.
    lost: &'a [String],
}

/// A computed apply, before anything is written.
#[derive(Debug, Clone)]
struct Preview {
    original: Option<String>,
    text: Option<String>,
    merged: merge::Merged,
    block: Block,
    warnings: Vec<String>,
    /// Why the file could not be kept out of commits.
    no_exclude: Option<String>,
}

impl Preview {
    fn changed(&self) -> bool {
        self.text.is_some()
    }

    /// Why the block takes no effect, when Claude Code ignores the file it is in.
    fn ignored(&self, t: &Target) -> Option<String> {
        let has_block = self.merged.rule_ids.values().any(|ids| !ids.is_empty());
        let why = client::rejected(&self.merged.doc).filter(|_| has_block)?;
        Some(ignored(t, &why))
    }

    /// `opened`: what other settings open, beside the block's own warnings.
    fn to_json(&self, t: &Target, tier: Tier, status: &str, opened: Vec<String>) -> Value {
        let rules: usize = self.merged.rule_ids.values().map(Vec::len).sum();
        let mut warnings = [self.warnings.clone(), opened].concat();
        warnings.extend(self.no_exclude.clone());
        j!({
            "command": "firewall",
            "action": "apply",
            "status": status,
            "tier": tier.label(),
            "target": t.key(),
            "rule_set_version": RULE_SET_VERSION,
            "rules_owned": rules,
            "scalars_owned": self.merged.scalars,
            "changes": self.merged.changes,
            "left_as_is": self.merged.user_held,
            "warnings": warnings,
            "created": self.original.is_none() && self.changed(),
            "message": format!("{}.", self.ignored(t).as_deref().unwrap_or(EFFECT)),
        })
    }
}

/// What it means that Claude Code ignores the settings file of `t`, which `why` says the reason of.
fn ignored(t: &Target, why: &str) -> String {
    format!(
        "{} {why}, so Claude Code ignores all of it, the sandbox settings included; put that right in \
         the file",
        t.settings.display()
    )
}

fn domains(tier: Tier) -> Result<Vec<&'static str>, String> {
    crate::lists::exfil_hosts(tier).map_err(|e| e.to_string())
}

fn machine(t: &Target, domain: SandboxData) -> MachineInputs {
    MachineInputs {
        git_dir: t.git_dir.as_ref().map(|p| p.to_string_lossy().into_owned()),
        project_root: Some(t.dir.to_string_lossy().into_owned()),
        domain,
        sandbox_os: crate::sandbox::os_has_sandbox(),
        macos: cfg!(target_os = "macos"),
        claude_temp: claude_temp(),
    }
}

/// Claude Code's temp folder, as it hands it to its sandbox and to hooks (`CLAUDE_CODE_TMPDIR`), else where it is
/// when nobody moved it.
fn claude_temp() -> Option<String> {
    let given = std::env::var("CLAUDE_CODE_TMPDIR").ok();
    #[cfg(unix)]
    // SAFETY: geteuid has no preconditions and cannot fail.
    let usual = Some(format!("/tmp/claude-{}", unsafe { libc::geteuid() }));
    #[cfg(not(unix))]
    let usual = None;
    given.filter(|dir| dir.starts_with('/')).or(usual)
}

/// The block this engine generates for `t` at `tier`.
fn block_for(t: &Target, tier: Tier, data: &SandboxData) -> Result<Block, String> {
    Ok(rules::plan(
        tier,
        &domains(tier)?,
        &machine(t, data.clone()),
    ))
}

/// What some tier can write into the list `path` for `t`, with the data in force or with the
/// embedded baseline.
fn emittable(t: &Target, data: &SandboxData, path: &str) -> Vec<String> {
    let high = domains(Tier::High).unwrap_or_default();
    rules::emittable(path, &high, &machine(t, data.union(domain::builtin())))
}

fn compute(
    t: &Target,
    tier: Tier,
    prior: &Prior,
    data: &SandboxData,
    lost: &[String],
) -> Result<Preview, String> {
    let original = target::read_settings(&t.settings)?;
    let mut doc = match &original {
        Some(text) if !text.trim().is_empty() => json::parse(text).map_err(|e| {
            format!(
                "{} is not valid JSON ({e}); fix it and run safe-ai-skill firewall apply",
                t.settings.display()
            )
        })?,
        _ => Json::Obj(Vec::new()),
    };
    if !matches!(doc, Json::Obj(_)) {
        return Err(format!(
            "{} does not hold a JSON object; fix it and run safe-ai-skill firewall apply",
            t.settings.display()
        ));
    }
    let dups = duplicate_keys(&doc);
    if !dups.is_empty() {
        return Err(duplicate_message(t, &dups));
    }
    let before = doc.clone();
    for path in lost {
        merge::clear_way(&mut doc, path);
    }
    let block = block_for(t, tier, data)?;
    let written = rules::LISTS
        .iter()
        .filter(|path| !block.list(path).is_empty());
    for path in written.chain(&block.scalars) {
        merge::clear_null(&mut doc, path);
    }
    let taken_over = prior
        .record()
        .is_none()
        .then(|| record::recognised(&doc, t, data))
        .flatten();
    let rec = prior.record().or(taken_over.as_ref());
    // An authenticated record is the writer's own word, whatever data it wrote from, and so is what
    // was just recognised as a block; any other is bounded by what some tier can write.
    let bounded = matches!(prior, Prior::Untrusted(_));
    let emit = |path: &str| {
        let recorded = rec.and_then(|r| r.rule_ids.get(path)).into_iter().flatten();
        if bounded {
            emittable(t, data, path)
        } else {
            recorded.cloned().collect()
        }
    };
    let owned = merge::Owned {
        rule_ids: rec.map(|r| &r.rule_ids),
        scalars: rec.map_or(&[], |r| r.scalars.as_slice()),
    };
    let merged = merge::merge(&doc, &block, &owned, &emit);
    let text = (merged.doc != before).then(|| {
        let was = original.as_deref().unwrap_or_default();
        let unit = json::detect_indent(was);
        let mut out = json::to_text_with(&merged.doc, &unit);
        // The ending most of its lines have, where they differ.
        let crlf = was.matches("\r\n").count();
        if crlf * 2 > was.matches('\n').count() {
            out = out.replace('\n', "\r\n");
        }
        if was.starts_with('\u{feff}') {
            out.insert(0, '\u{feff}');
        }
        out
    });
    if text
        .as_ref()
        .is_some_and(|text| text.len() as u64 > target::MAX_SETTINGS_BYTES)
    {
        return Err(format!("{} would grow beyond 1 MiB", t.settings.display()));
    }
    Ok(Preview {
        original,
        text,
        merged,
        block,
        warnings: Vec::new(),
        no_exclude: None,
    })
}

/// What keeps the sandbox from working on this machine for want of a package, with the command
/// that installs it.
fn missing_packages(missing: &Missing, tier: Tier) -> String {
    let until = if tier == Tier::High {
        "at high Claude Code does not start here without a working sandbox, so install them, or \
         lower the tier with safe-ai-skill firewall apply medium --project (any Claude Code session \
         then shows you the code)"
    } else {
        "until then commands run outside it"
    };
    format!(
        "Claude Code's sandbox needs {} on this machine (install: {}); {until}.",
        missing.packages.join(" and "),
        missing.install
    )
}

/// Facts that limit what the written block can do, or that the user may not expect.
fn warnings(t: &Target, tier: Tier, missing: Option<&Missing>) -> Vec<String> {
    let mut out = Vec::new();
    if tier == Tier::Off {
        return out;
    }
    if !crate::sandbox::os_has_sandbox() {
        out.push(
            "Claude Code has no sandbox on this platform (it needs macOS, Linux or WSL2), so the \
             sandbox settings are declared only; the permission rules still apply."
                .to_string(),
        );
    }
    out.extend(missing.map(|m| missing_packages(m, tier)));
    if managed_sandbox_off() {
        out.push(
            "managed settings set sandbox.enabled to false, which outranks this file, so the \
             sandbox stays off; ask your administrator to enable it."
                .to_string(),
        );
    }
    let tracked = target::tracked_by_git(t);
    if tracked == Some(true) {
        out.push(
            "git tracks this file, so these settings, which name folders of yours, show up as a \
             change to commit, and git stash and git rebase stumble over them; untrack it with git rm \
             --cached."
                .to_string(),
        );
    }
    if tier == Tier::High && (!t.in_git || tracked != Some(false)) {
        out.push(
            "at high, Claude Code ignores allowRead and allowWrite from repository settings, and \
             it counts settings.local.json as repository settings outside a git repository or \
             when git tracks it, so the toolchain carve-outs will not apply and cargo or anchor \
             may fail to read their caches; add them to ~/.claude/settings.json if they do."
                .to_string(),
        );
    }
    out
}

fn managed_sandbox_off() -> bool {
    crate::sandbox::MANAGED_SETTINGS
        .iter()
        .filter_map(|p| target::read_settings(Path::new(p)).ok().flatten())
        .filter_map(|t| serde_json::from_str::<Value>(&t).ok())
        .any(|v| v["sandbox"]["enabled"] == Value::Bool(false))
}

fn fingerprint(tier: Tier, block: &Block) -> String {
    let lists: BTreeMap<&str, &Vec<String>> = block.lists.iter().map(|(p, v)| (*p, v)).collect();
    let body = j!({
        "ruleSetVersion": RULE_SET_VERSION,
        "tier": tier.label(),
        "lists": lists,
        "scalars": block.scalars,
    });
    let digest = Sha256::digest(body.to_string().as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// How often [`write`] starts over when the settings file changes under it.
const WRITE_TRIES: usize = 8;

/// Why [`write_tracked`] failed, and whether the settings file holds the new block by then.
struct WriteFailure {
    message: String,
    block_written: bool,
}

/// Compute, write and record `apply` for `t`, with the lock held since `prior` was read.
///
/// The record never claims less than what is in the file: before an older block is replaced it names
/// the old entries and the new ones, without a fingerprint, and after it exactly the new ones. A hook
/// killed in between leaves the first form, which the next one finishes; a write that fails puts
/// the old record back. (A first block needs none of that: killed in between, it is in the file and
/// told by its content.) A change another process makes meanwhile is merged with, not lost. A
/// settings file git does not track is kept out of commits.
fn write(
    held: &FileLock,
    dir: &DataDir,
    t: &Target,
    apply: &Apply<'_>,
    prior: &Prior,
    now: u64,
) -> Result<Preview, String> {
    write_tracked(held, dir, t, apply, prior, now).map_err(|f| f.message)
}

/// [`write`], saying on failure whether the block is in the settings file all the same: written
/// (or found there already) before its record failed to save.
fn write_tracked(
    _held: &FileLock,
    dir: &DataDir,
    t: &Target,
    apply: &Apply<'_>,
    prior: &Prior,
    now: u64,
) -> Result<Preview, WriteFailure> {
    let failure = |message: String| WriteFailure {
        message,
        block_written: false,
    };
    // A link or an odd file is named as such, before reading it says less.
    target::check_writable(t).map_err(failure)?;
    let before = match prior {
        Prior::Applied(r) => r.clone(),
        _ => Record::empty(t),
    };
    let mut marked = false;
    let mut in_file = false;
    let mut attempt = || {
        for _ in 0..WRITE_TRIES {
            let mut preview = compute(t, apply.tier, prior, apply.data, apply.lost)?;
            preview.warnings = warnings(t, apply.tier, apply.missing);
            let mut done = Record {
                tier: apply.tier,
                rule_set_version: RULE_SET_VERSION,
                rule_ids: preview.merged.rule_ids.clone(),
                scalars: preview.merged.scalars.clone(),
                sha256: fingerprint(apply.tier, &preview.block),
                applied_at: now,
                accepted: apply.accepted,
                project: apply.project.or(before.project),
                ..Record::empty(t)
            };
            // From the first moment the block is in it.
            let tracked = target::tracked_by_git(t) == Some(true);
            if preview.text.is_some() && !tracked || before.exclude_due {
                if let Err(e) = target::keep_out_of_git(t) {
                    done.exclude_due = true;
                    preview.no_exclude = Some(e);
                }
            }
            if let Some(text) = &preview.text {
                if before.applied_at > 0 {
                    record::store(dir, t, &under_way(&before, &done))?;
                    marked = true;
                }
                // Somebody else may have written it: then take their version from the top.
                if !put(t, preview.original.as_deref(), text)
                    .map_err(|e| format!("cannot write {}: {e}", t.settings.display()))?
                {
                    continue;
                }
                marked = false;
            }
            in_file = true;
            record::store(dir, t, &done)?;
            return Ok(preview);
        }
        Err(format!(
            "{} keeps changing; try again",
            t.settings.display()
        ))
    };
    let result = attempt();
    if marked {
        record::store(dir, t, &before).map_err(failure)?;
    }
    result.map_err(|message| WriteFailure {
        message,
        block_written: in_file,
    })
}

/// The record while the settings file goes from `before` to `done`: it owns the entries of both.
fn under_way(before: &Record, done: &Record) -> Record {
    let mut both = done.clone();
    for (path, entries) in &before.rule_ids {
        let list = both.rule_ids.entry(path.clone()).or_default();
        for entry in entries {
            if !list.contains(entry) {
                list.push(entry.clone());
            }
        }
    }
    let scalars = before.scalars.iter().filter(|s| !done.scalars.contains(s));
    both.scalars.extend(scalars.cloned());
    both.sha256 = String::new();
    both.applied_at = before.applied_at;
    both
}

/// Replace the settings file holding `original` (`None`: absent) with `text`. `false` when it holds
/// something else by then, and is left as it is.
fn put(t: &Target, original: Option<&str>, text: &str) -> Result<bool, String> {
    use crate::env::write::{create_new_atomic, replace_with, Stage};
    target::check_writable(t)?;
    let Some(mode) = target::mode_of(&t.settings).filter(|_| original.is_some()) else {
        if original.is_some() {
            return Ok(false);
        }
        if std::fs::symlink_metadata(&t.config_dir).is_err() {
            std::fs::create_dir(&t.config_dir)
                .map_err(|e| format!("cannot create {}: {e}", t.config_dir.display()))?;
        }
        target::check_writable(t)?;
        return match create_new_atomic(&t.settings, text.as_bytes(), 0o600) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e.to_string()),
        };
    };
    let mut same = true;
    let written = replace_with(&t.settings, text.as_bytes(), mode, &mut |stage| {
        // Only the rename is left to do.
        if stage == Stage::Synced {
            let now = target::read_settings(&t.settings).ok().flatten();
            same = now.as_deref() == original;
        }
        if same {
            Ok(())
        } else {
            Err(std::io::ErrorKind::Interrupted.into())
        }
    });
    match written {
        Ok(()) => Ok(true),
        Err(_) if !same => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

/// How the live settings file differs from the block applied to it.
#[derive(Debug, Default)]
struct Gap {
    /// Settings that are not there, as `path: value`.
    absent: Vec<String>,
    /// What stands where the block has something else, as `` `path` is value``.
    overridden: Vec<String>,
}

/// Whether `rec` is of the block this engine generates at its tier now. One of a newer rule set is
/// that engine's to judge.
fn up_to_date(rec: &Record, block: &Block) -> bool {
    !rec.sha256.is_empty()
        && (rec.rule_set_version > RULE_SET_VERSION
            || (rec.rule_set_version == RULE_SET_VERSION
                && rec.sha256 == fingerprint(rec.tier, block)))
}

/// The [`Gap`] between `live` and the block of `rec`. `block` is the one generated at its tier
/// now: all of it belongs in the file while `rec` is of this very block, what the user had there
/// before included, which a record never names. Otherwise `rec` speaks for itself.
fn gap(live: Option<&Json>, rec: &Record, block: Option<&Block>) -> Gap {
    let block = block.filter(|b| up_to_date(rec, b) && rec.rule_set_version == RULE_SET_VERSION);
    let mut out = Gap::default();
    let mut in_the_way = |found: String| {
        if !out.overridden.contains(&found) {
            out.overridden.push(found);
        }
    };
    let mut absent = Vec::new();
    for path in rules::LISTS {
        let recorded = rec.rule_ids.get(*path).map_or(&[][..], Vec::as_slice);
        let wanted = block.map_or(recorded, |b| b.list(path));
        if wanted.is_empty() {
            continue;
        }
        if let Some(found) = live.and_then(|d| merge::obstacle(d, path)) {
            in_the_way(found);
            continue;
        }
        let have: Vec<&str> = live
            .and_then(|d| d.at(path))
            .map(Json::strings)
            .unwrap_or_default();
        let gone = wanted.iter().filter(|e| !have.contains(&e.as_str()));
        absent.extend(gone.map(|e| format!("{path}: {e}")));
    }
    for path in rules::SCALARS {
        let recorded = rec.scalars.iter().any(|s| s == path);
        if !block.map_or(recorded, |b| b.scalars.contains(path)) {
            continue;
        }
        let off = Some(&Json::Bool(false));
        match live.and_then(|d| merge::obstacle(d, path)) {
            // Anything else there is the user's to choose, and so is the sandbox off (No Sandbox in `/sandbox`).
            Some(_) if rules::OPENING_SCALARS.contains(path) => {}
            Some(_) if *path == "sandbox.enabled" && live.and_then(|d| d.at(path)) == off => {}
            Some(found) => in_the_way(found),
            None if live.is_some_and(|d| d.at(path).is_some()) => {}
            None => absent.push(rules::shown_scalar(path)),
        }
    }
    out.absent = absent;
    out
}

/// One drift finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Drift {
    /// A stable id: `not-applied`, `tier`, `absent`, `overridden`, `rule-set`, `record`,
    /// `duplicate-key`, `ignored`, [`OPENED`].
    pub kind: &'static str,
    /// One sentence ending with the remedy.
    pub message: String,
}

/// A setting beside the block undoes part of it.
const OPENED: &str = "opened";

/// What the settings a session here reads open again of what the block closes: each file, with how
/// [`guard::switches`] puts it, against the block of `tier`. Claude Code merges the lists of all of them.
fn opened(ctx: &Ctx<'_>, t: &Target, tier: Tier) -> Vec<(PathBuf, String)> {
    let reads = rules::closed_reads(tier);
    let session = ConfigHomes::from_env().session(ctx.dir, None, Some(ctx.cwd));
    let shared = t.config_dir.join("settings.json");
    let project = session.project_files().into_iter().chain([shared]);
    let project = project.chain(session.moved_file());
    let mut files = vec![(t.settings.clone(), false)];
    for (file, user) in project
        .map(|f| (f, false))
        .chain(session.user.clone().map(|f| (f, true)))
    {
        if !files.iter().any(|(f, _)| guard::same_file(f, &file)) {
            files.push((file, user));
        }
    }
    let mut out = Vec::new();
    for (file, user) in files {
        let client::Text::Read(text) = client::read(&file) else {
            continue;
        };
        if client::settings(&text).is_ok() {
            let found = guard::switches(&file, &text, user, &reads).into_iter();
            // `sandbox.enabled` is the block's own file's to say.
            let found = found.filter(|s| s != guard::ENABLED_FALSE);
            out.extend(found.map(|what| (file.clone(), what)));
        }
    }
    out
}

/// One of [`opened`], for the user.
fn opening_line((file, what): &(PathBuf, String)) -> String {
    format!(
        "{} {what}; the sandbox block can't take that back, so change it there if you don't want it",
        file.display()
    )
}

/// The state of a target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The settings file.
    pub target: String,
    /// The declared (effective engine) tier.
    pub declared: Tier,
    /// The record, when there is one.
    pub enforced: Option<Record>,
    /// Entries of the block missing from the live file.
    pub absent: Vec<String>,
    /// Every finding.
    pub drift: Vec<Drift>,
}

impl Report {
    /// The report as JSON.
    pub fn to_json(&self) -> Value {
        j!({
            "command": "firewall",
            "action": "check",
            "status": if self.drift.is_empty() { "ok" } else { "drift" },
            "target": self.target,
            "declared": self.declared.label(),
            "enforced": self.enforced.as_ref().map(|r| r.tier.label()),
            "rule_set_version": self.enforced.as_ref().map(|r| r.rule_set_version),
            "shipped_rule_set_version": RULE_SET_VERSION,
            "absent": self.absent.len(),
            "drift": self.drift,
        })
    }
}

/// Compare declared and enforced for the project at `ctx.cwd`. Reads the settings files a session
/// there has and the record; writes nothing.
pub fn check(ctx: &Ctx<'_>) -> Report {
    let t = target::locate(ctx.cwd, ctx.home);
    let p = prior(ctx.dir, &t);
    let mut drift = Vec::new();
    let mut gap_found = Gap::default();
    // An untrusted dir that never held a record has nothing to report: it was never applied.
    if matches!(p, Prior::FailClosed | Prior::Untrusted(Some(_))) {
        drift.push(Drift {
            kind: "record",
            message: "the firewall record failed authentication, was deleted, or sits in an \
                      untrusted data dir; run safe-ai-skill firewall apply to rewrite it"
                .to_string(),
        });
    }
    let live = live_doc(&t);
    let dups = live.as_ref().map(duplicate_keys).unwrap_or_default();
    if !dups.is_empty() {
        drift.push(Drift {
            kind: "duplicate-key",
            message: duplicate_message(&t, &dups),
        });
    }
    let enforced = p.record().cloned();
    match &enforced {
        None => {
            if ctx.effective != Tier::Off {
                drift.push(Drift {
                    kind: "not-applied",
                    message: format!(
                        "tier {} is declared but no firewall block was applied to {}; run \
                         safe-ai-skill firewall apply",
                        ctx.effective.label(),
                        t.settings.display()
                    ),
                });
            }
        }
        Some(r) => {
            // A lower tier the user confirmed is no drift, nor is a worktree asking for less
            // than the block it shares with the main checkout, nor a higher block where nobody asks
            // for a tier (a branch whose policy names none): that changes nothing.
            let asked = Asked::read(ctx.dir, ctx.cwd, &t);
            let nobody = asked.user.is_none() && asked.project.is_none() && asked.files.is_none();
            let settled = r.keeps_below(ctx.effective)
                || ((t.linked_worktree || nobody) && r.tier > ctx.effective);
            if r.tier != ctx.effective && !settled {
                drift.push(Drift {
                    kind: "tier",
                    message: format!(
                        "tier {} is declared but the firewall block enforces {}; run \
                         safe-ai-skill firewall apply",
                        ctx.effective.label(),
                        r.tier.label()
                    ),
                });
            }
            let block = block_for(&t, r.tier, &domain_of(&t, ctx.solana).data).ok();
            if r.sha256.is_empty() {
                drift.push(Drift {
                    kind: "rule-set",
                    message: "the last change of the block was not finished; run safe-ai-skill \
                              firewall apply"
                        .to_string(),
                });
            } else if r.rule_set_version < RULE_SET_VERSION {
                drift.push(Drift {
                    kind: "rule-set",
                    message: format!(
                        "the block was written by rule set {} and this engine ships {}; run \
                         safe-ai-skill firewall apply",
                        r.rule_set_version, RULE_SET_VERSION
                    ),
                });
            } else if block.as_ref().is_some_and(|b| !up_to_date(r, b)) {
                drift.push(Drift {
                    kind: "rule-set",
                    message: "the rules or the project's packs changed since the block was \
                              written; run safe-ai-skill firewall apply"
                        .to_string(),
                });
            }
            let ignored = match client::read(&t.settings) {
                _ if r.tier == Tier::Off => None,
                client::Text::Read(text) => client::settings(&text).err(),
                client::Text::Unreadable => Some("cannot be read".to_string()),
                client::Text::Missing => None,
            };
            if let Some(why) = &ignored {
                drift.push(Drift {
                    kind: "ignored",
                    message: self::ignored(&t, why),
                });
            }
            if live.is_some() || !t.settings.exists() {
                gap_found = gap(live.as_ref(), r, block.as_ref());
            }
            if !gap_found.absent.is_empty() {
                drift.push(Drift {
                    kind: "absent",
                    message: format!(
                        "{} setting(s) of the block are missing from {}; run safe-ai-skill \
                         firewall apply to restore them",
                        gap_found.absent.len(),
                        t.settings.display()
                    ),
                });
            }
            // A value Claude Code rejects is named already.
            if !gap_found.overridden.is_empty() && ignored.is_none() {
                drift.push(Drift {
                    kind: "overridden",
                    message: format!(
                        "{} in {}, not what the block at tier {} has there; safe-ai-skill leaves a \
                         value set by hand alone, so delete it to get the block's back",
                        gap_found.overridden.join(" and "),
                        t.settings.display(),
                        r.tier.label()
                    ),
                });
            }
            // Nothing of the block holds in a file that is ignored.
            if r.tier != Tier::Off && ignored.is_none() {
                drift.extend(opened(ctx, &t, r.tier).iter().map(|opening| Drift {
                    kind: OPENED,
                    message: opening_line(opening),
                }));
            }
        }
    }
    Report {
        target: t.key(),
        declared: ctx.effective,
        enforced,
        absent: gap_found.absent,
        drift,
    }
}

/// `firewall show`: the report plus the block the declared tier would write.
pub fn show(ctx: &Ctx<'_>) -> Value {
    let report = check(ctx);
    let mut v = report.to_json();
    v["action"] = Value::String("show".to_string());
    v["absent_entries"] = j!(report.absent);
    let t = target::locate(ctx.cwd, ctx.home);
    let data = domain_of(&t, ctx.solana);
    v["pack_notes"] = j!(data.notes);
    if let Ok(block) = block_for(&t, ctx.effective, &data.data) {
        let counts: BTreeMap<&str, usize> =
            block.lists.iter().map(|(p, e)| (*p, e.len())).collect();
        v["declared_block"] = j!({ "lists": counts, "scalars": block.scalars });
    }
    v
}

/// The SessionStart drift line, or `None` when nothing was ever applied here or nothing
/// drifted. One short sentence per finding, joined; never file content. What a setting beside the
/// block opens is not in it: that may well be meant, and is said once ([`opened_line`]).
pub fn session_note(ctx: &Ctx<'_>) -> Option<String> {
    drift_line(&check(ctx), &[OPENED])
}

/// The findings that a setting beside the block opens something, as one line.
fn opened_line(report: &Report) -> String {
    let all = report.drift.iter().map(|d| d.kind);
    let others: Vec<&str> = all.filter(|kind| *kind != OPENED).collect();
    drift_line(report, &others).unwrap_or_default()
}

/// The findings of `report` as one line, without those of the kinds in `except`.
fn drift_line(report: &Report, except: &[&str]) -> Option<String> {
    if report.enforced.is_none() && !report.drift.iter().any(|d| d.kind == "record") {
        // Never applied here: the user has not opted in, so nothing to nag about.
        return None;
    }
    let lines: Vec<&str> = report
        .drift
        .iter()
        .filter(|d| !except.contains(&d.kind))
        .map(|d| d.message.as_str())
        .collect();
    (!lines.is_empty()).then(|| format!("safe-ai-skill firewall: {}.", lines.join("; ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(tag: &str) -> (PathBuf, Target) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("sas-fw-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(dir.join(".claude")).unwrap();
        let t = target::locate(&dir, None);
        (dir, t)
    }

    #[test]
    fn a_settings_file_is_replaced_only_as_it_was_read() {
        let (dir, t) = project("put");
        let text = || std::fs::read_to_string(&t.settings).unwrap();
        assert_eq!(put(&t, None, "first"), Ok(true));
        // Written by somebody else since: left as it is.
        assert_eq!(put(&t, None, "second"), Ok(false));
        assert_eq!(put(&t, Some("other"), "second"), Ok(false));
        assert_eq!(text(), "first");
        assert_eq!(put(&t, Some("first"), "second"), Ok(true));
        assert_eq!(text(), "second");
        std::fs::remove_file(&t.settings).unwrap();
        assert_eq!(put(&t, Some("second"), "third"), Ok(false));
        assert!(!t.settings.exists());
        // Nothing of a refused write is left beside it.
        assert_eq!(std::fs::read_dir(&t.config_dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_record_of_a_change_under_way_owns_both_blocks() {
        let (dir, t) = project("underway");
        let record = |tier, entries: &[&str], scalars: &[&str]| Record {
            tier,
            rule_ids: BTreeMap::from([(
                "sandbox.filesystem.denyRead".to_string(),
                entries.iter().map(|e| e.to_string()).collect(),
            )]),
            scalars: scalars.iter().map(|s| s.to_string()).collect(),
            sha256: "x".to_string(),
            applied_at: 7,
            ..Record::empty(&t)
        };
        let old = record(
            Tier::High,
            &["~/", "~/.ssh"],
            &["sandbox.failIfUnavailable"],
        );
        let new = record(Tier::Relaxed, &["~/.ssh"], &["sandbox.enabled"]);
        let both = under_way(&old, &new);
        assert_eq!(both.tier, Tier::Relaxed);
        assert_eq!(
            both.rule_ids["sandbox.filesystem.denyRead"],
            ["~/.ssh", "~/"]
        );
        assert_eq!(
            both.scalars,
            ["sandbox.enabled", "sandbox.failIfUnavailable"]
        );
        assert_eq!(both.sha256, "", "so it counts as due");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
