//! One-time conversion of 1.0 relaxation state.
//!
//! 1.0 wrote `grants.json`, `mode.json` and `spend.json` as plain JSON. 1.1.0 reads only
//! [`crate::statefile`] envelopes, so a plain file is "tampered". [`run`] converts 1.0 files
//! once, at the first 1.1.0 SessionStart, and **never into live relaxation**:
//!
//! - each unexpired 1.0 grant in a grantable scope with valid addresses becomes a *pending*
//!   grant request for its remaining time and budget. The user sees their confirmation codes
//!   in that SessionStart's `systemMessage` and keeps what they confirm. An authority or
//!   destructive grant is dropped, and the notice says those scopes are hard guards now;
//! - a 1.0 mode becomes a tier, never below `relaxed`: `strict` and
//!   `autopilot` are `relaxed` (the notice names what changed, and `allow --scope transfer`
//!   for autopilot users), `paranoid` is `tier.json` `high`;
//! - a 1.0 spend ledger becomes an exhausted ledger for today (fresh tomorrow);
//! - an unreadable file, and the removed `off` mode, are renamed to `<name>.v1-unmigrated`.
//!
//! [`mode_to_tier`] does the same, once, for an authenticated `mode.json` (1.1.0
//! development builds), renaming it to `mode.json.migrated`.
//!
//! Each converted file is saved as `<name>.v1-migrated`, each item is audited and listed in
//! the SessionStart notice. An authenticated marker [`MIGRATED_FILE`] records the original
//! inputs before conversion. A retry only consumes their exact bytes.
//!
//! "First run" means no state key, no marker, and no envelope in the data dir. Staging a
//! second run (delete the key, the marker and every envelope, plant plain files) therefore
//! yields only pending requests the user must confirm with a code they alone see, and an
//! exhausted ledger. The audit log is not part of the test: every 1.0 install has one, so
//! requiring its absence would never migrate anything.

use std::path::Path;

use crate::audit::{self, AuditEntry};
use crate::confirm::{self, PendingKind, PENDING_FILE};
use crate::datadir::DataDir;
use crate::error::{Error, Result};
use crate::gate::Scope;
use crate::grants::{self, GrantRequest, Grants, GRANTABLE_SCOPES, GRANTS_FILE};
use crate::mode::{self, ModeRecord, MODE_FILE};
use crate::policy::tier::Tier;
use crate::session::SESSIONS_FILE;
use crate::spend::{self, SPEND_FILE};
use crate::statefile::{self, FileLock, Loaded, KEY_FILE};
use crate::tierstate::{self, TIER_FILE};

/// Largest 1.0 state file read.
const MAX_V1_BYTES: u64 = 1024 * 1024;

/// The authenticated migration checkpoint.
pub const MIGRATED_FILE: &str = "migrated.json";

/// Longest a converted grant request may run (the grant limit).
const MAX_GRANT_SECS: u64 = 30 * 86_400;

/// The one-time line for users of the former default profile.
pub const STRICT_LINE: &str = "profile strict is now tier relaxed: mainnet --final, program close \
     and spl-token close/burn now deny";

/// State files 1.1.0 writes as envelopes: one of them existing means 1.1.0 has run.
const ENVELOPE_FILES: [&str; 9] = [
    GRANTS_FILE,
    MODE_FILE,
    TIER_FILE,
    SPEND_FILE,
    PENDING_FILE,
    SESSIONS_FILE,
    MIGRATED_FILE,
    "trust.json",
    "state.json",
];

/// Only this authenticated list authorizes a retry. A missing field in an old
/// marker means the conversion already finished.
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Marker {
    at: u64,
    #[serde(default, skip_serializing_if = "Retry::done")]
    retry: Retry,
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct Retry {
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    spend: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    grants: Option<String>,
    next: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    in_flight: Option<InFlight>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct InFlight {
    // The authenticated pending state before attempting this ordinal.
    before: Option<String>,
}

impl Retry {
    fn done(&self) -> bool {
        self.mode.is_none() && self.spend.is_none() && self.grants.is_none()
    }

    fn inputs(dir: &DataDir) -> Self {
        let digest =
            |name: &str| read_v1(&dir.path.join(name)).map(|bytes| audit::sha256_hex(&bytes));
        Self {
            mode: digest(MODE_FILE),
            spend: digest(SPEND_FILE),
            grants: digest(GRANTS_FILE),
            ..Self::default()
        }
    }
}

const MIGRATION_LOCK: &str = "migration.lock";

/// Keep this value alive through SessionStart. The repairing ledger loader and
/// development-mode conversion must not replace a still-pending legacy file.
#[derive(Default)]
pub struct Startup {
    /// Notices to include in the migration report.
    pub lines: Vec<String>,
    /// Skip the ordinary ledger repair while a legacy ledger is pending.
    pub defer_spend: bool,
    /// Skip the authenticated-mode conversion while a plain profile is pending.
    pub defer_mode: bool,
    reservation: Option<Reservation>,
}

struct Reservation {
    dir: DataDir,
    marker: Marker,
    _lock: FileLock,
}

impl Reservation {
    fn store(&self) -> Result<()> {
        // Check before the first store even on engines which create their key
        // before taking state.lock. Never hold it across a statefile call.
        drop(short_lock(&self.dir, statefile::STATE_LOCK)?);
        if !is_first_run(&self.dir.path)
            || !statefile::store_new(&self.dir, MIGRATED_FILE, &self.marker)?
        {
            return Err(Error::Other("state was initialized concurrently".into()));
        }
        Ok(())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        // The first lock can clear during the sweep. Reserve only the inputs
        // seen on entry, without initiating any new conversions at shutdown.
        if !self.marker.retry.done() && is_first_run(&self.dir.path) {
            let _ = self.store();
        }
    }
}

fn short_lock(dir: &DataDir, name: &str) -> Result<FileLock> {
    FileLock::acquire_within(&dir.path, name, std::time::Duration::from_millis(25))
}

fn failure(name: &str, error: &Error) -> String {
    format!("{name} not migrated: {error}; tried again at the next session start")
}

fn audit_lines(dir: &DataDir, lines: &[String]) {
    for line in lines {
        let entry = AuditEntry::new(
            "",
            "safe-ai-skill",
            "state_migrate",
            "migrate",
            line.clone(),
            audit::sha256_hex(line.as_bytes()),
        );
        let _ = audit::append(&entry, &dir.path);
    }
}

/// Convert the originally observed state, then release any first-write guard.
pub fn run(dir: &DataDir, now: u64) -> Vec<String> {
    begin(dir, now).lines
}

fn unfinished(dir: &DataDir, now: u64) -> Option<Marker> {
    match statefile::load::<Marker>(dir, MIGRATED_FILE) {
        Loaded::Valid(m) => (!m.retry.done()).then_some(m),
        Loaded::Missing if is_first_run(&dir.path) => Some(Marker {
            at: now,
            retry: Retry::inputs(dir),
        }),
        _ => None,
    }
}

/// Reserve the input fingerprints before issuing any request. A modern install
/// with a missing or invalid marker can never introduce a new plain input.
pub fn begin(dir: &DataDir, now: u64) -> Startup {
    let mut start = Startup::default();
    if dir.is_unresolved()
        || matches!(statefile::load::<Marker>(dir, MIGRATED_FILE), Loaded::Valid(marker) if marker.retry.done())
    {
        return start;
    }
    // A simultaneous startup can see the new key before its marker and index.
    // In that interval leave both plaintext files alone and skip ledger repair.
    let lock = match statefile::create_dir_private(&dir.path)
        .map_err(Error::from)
        .and_then(|_| short_lock(dir, MIGRATION_LOCK))
    {
        Ok(lock) => lock,
        Err(e) => {
            start.defer_mode = true;
            start.defer_spend = true;
            start.lines.push(failure(MIGRATED_FILE, &e));
            audit_lines(dir, &start.lines);
            return start;
        }
    };
    let Some(marker) = unfinished(dir, now) else {
        return start;
    };
    let first = is_first_run(&dir.path);
    let mut reservation = Reservation {
        dir: dir.clone(),
        marker,
        _lock: lock,
    };
    if first {
        for (file, digest) in [
            (MODE_FILE, &reservation.marker.retry.mode),
            (SPEND_FILE, &reservation.marker.retry.spend),
            (GRANTS_FILE, &reservation.marker.retry.grants),
        ] {
            if digest.is_none() && std::fs::symlink_metadata(dir.path.join(file)).is_ok() {
                start.lines.push(format!("1.0 {file} could not be read safely. It was left in place and cannot be retried automatically."));
                if file == SPEND_FILE {
                    start.defer_spend = true;
                }
                if file == MODE_FILE {
                    start.defer_mode = true;
                }
            }
        }
        if let Err(e) = reservation.store() {
            let todo = &reservation.marker.retry;
            for (file, pending) in [
                (SPEND_FILE, &todo.spend),
                (GRANTS_FILE, &todo.grants),
                (MODE_FILE, &todo.mode),
            ] {
                if pending.is_some() {
                    start.lines.push(failure(file, &e));
                }
            }
            start.defer_mode = true;
            start.defer_spend = true;
            start.reservation = Some(reservation);
            audit_lines(dir, &start.lines);
            return start;
        }
    }
    let marker = &mut reservation.marker;
    let had_mode = marker.retry.mode.is_some();
    let had_inputs = !marker.retry.done();
    let lines = &mut start.lines;
    if let Some(hash) = marker.retry.spend.as_deref() {
        match migrate_spend(dir, hash, lines) {
            Ok(()) => marker.retry.spend = None,
            Err(e) => lines.push(failure(SPEND_FILE, &e)),
        }
    }
    if let Some(hash) = marker.retry.grants.clone() {
        match migrate_grants(dir, now, marker, &hash, lines) {
            Ok(()) => {
                marker.retry.grants = None;
                marker.retry.in_flight = None;
                marker.retry.next = 0;
            }
            Err(e) => lines.push(failure(GRANTS_FILE, &e)),
        }
    }
    if let Some(hash) = marker.retry.mode.as_deref() {
        match migrate_mode(dir, now, hash, lines) {
            Ok(()) => marker.retry.mode = None,
            Err(e) => lines.push(failure(MODE_FILE, &e)),
        }
    }
    if first && !had_mode && !lines.is_empty() {
        lines.push(STRICT_LINE.to_string());
    }
    if had_inputs {
        if let Err(e) = statefile::store(dir, MIGRATED_FILE, marker) {
            lines.push(failure(MIGRATED_FILE, &e));
        }
    }
    start.defer_spend |= marker.retry.spend.is_some();
    start.defer_mode |= marker.retry.mode.is_some();
    audit_lines(dir, lines);
    start
}

/// No state key, no marker, no envelope: 1.1.0 has never written here.
fn is_first_run(path: &Path) -> bool {
    let exists = |name: &str| std::fs::symlink_metadata(path.join(name)).is_ok();
    if exists(KEY_FILE) || exists(MIGRATED_FILE) {
        return false;
    }
    !ENVELOPE_FILES.iter().any(|name| {
        read_v1(&path.join(name))
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .is_some_and(|v| v.get("mac").is_some())
    })
}

fn same(bytes: &[u8], hash: &str) -> bool {
    audit::sha256_hex(bytes) == hash
}

/// Save a private, durable copy without overwriting an unrelated earlier backup.
fn copy_once(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut out = match statefile::open_new_private(path) {
        Ok(out) => out,
        Err(e)
            if e.kind() == std::io::ErrorKind::AlreadyExists
                && read_v1(path).as_deref() == Some(bytes) =>
        {
            return Ok(())
        }
        Err(e) => return Err(e.into()),
    };
    if let Err(e) = out.write_all(bytes).and_then(|_| out.sync_all()) {
        drop(out);
        let _ = std::fs::remove_file(path);
        return Err(e.into());
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent().and_then(|d| std::fs::File::open(d).ok()) {
        let _ = parent.sync_all();
    }
    Ok(())
}

/// Keep the original through conversion. If a prior attempt reached the backup,
/// finish only the removal of the same source, never of a new live record.
fn archive(dir: &DataDir, name: &str, suffix: &str, bytes: &[u8]) -> Result<()> {
    let path = dir.path.join(name);
    copy_once(&dir.path.join(format!("{name}.{suffix}")), bytes)?;
    if read_v1(&path).as_deref() != Some(bytes) {
        return Err(Error::Other(format!("{name} changed during migration")));
    }
    std::fs::remove_file(path)?;
    Ok(())
}

fn changed(lines: &mut Vec<String>, file: &str) {
    lines.push(format!(
        "1.0 {file} changed or is missing. Its migration has stopped."
    ));
}

/// The spend ledger and a confirmed grant use the same pathname as the
/// original. Only a verified modern replacement may resume from a private copy.
fn input(dir: &DataDir, name: &str, hash: &str, replaced: bool) -> Result<Option<Vec<u8>>> {
    let file = if replaced {
        format!("{name}.v1-retry")
    } else {
        name.to_string()
    };
    let path = dir.path.join(&file);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() && meta.len() <= MAX_V1_BYTES => {
            let bytes =
                read_v1(&path).ok_or_else(|| Error::Other(format!("could not read {file}")))?;
            Ok(same(&bytes, hash).then_some(bytes))
        }
        Ok(_) => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn migrate_spend(dir: &DataDir, hash: &str, lines: &mut Vec<String>) -> Result<()> {
    let _lock = short_lock(dir, "spend.lock")?;
    let installed = matches!(
        statefile::load::<spend::SpendLedger>(dir, SPEND_FILE),
        Loaded::Valid(_)
    );
    let Some(bytes) = input(dir, SPEND_FILE, hash, installed)? else {
        changed(lines, SPEND_FILE);
        return Ok(());
    };
    let stage = dir.path.join("spend.json.v1-retry");
    if !installed {
        copy_once(&stage, &bytes)?;
        if let Err(e) = spend::store_exhausted(&dir.path) {
            let path = dir.path.join(SPEND_FILE);
            if std::fs::symlink_metadata(&path)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                copy_once(&path, &bytes)?;
            }
            return Err(e.into());
        }
        lines.push(
            "1.0 spend ledger: today's spend budget is treated as exhausted (fresh tomorrow)"
                .into(),
        );
    }
    copy_once(&dir.path.join("spend.json.v1-migrated"), &bytes)?;
    std::fs::remove_file(stage)?;
    Ok(())
}

/// Snapshot the envelope under the pending lock. Its generation changes even if
/// a request was consumed and the list returned to its exact previous contents.
fn pending(dir: &DataDir, legacy: &serde_json::Value) -> Result<(bool, Option<String>)> {
    let _lock = short_lock(dir, "pending.lock")?;
    match statefile::load::<serde_json::Value>(dir, PENDING_FILE) {
        Loaded::Valid(data) => {
            let entries = data["entries"]
                .as_array()
                .ok_or_else(|| Error::Other("invalid pending list".into()))?;
            let exists = entries.iter().any(|e| e["payload"]["legacy"] == *legacy);
            let bytes = read_bounded(
                &dir.path.join(PENDING_FILE),
                statefile::MAX_STATE_BYTES as u64,
            )
            .ok_or_else(|| Error::Other("could not read pending requests".into()))?;
            Ok((exists, Some(audit::sha256_hex(&bytes))))
        }
        Loaded::Missing if !statefile::was_stored(dir, PENDING_FILE) => Ok((false, None)),
        _ => Err(Error::Other(
            "pending requests could not be verified".into(),
        )),
    }
}

fn migrate_grants(
    dir: &DataDir,
    now: u64,
    marker: &mut Marker,
    hash: &str,
    lines: &mut Vec<String>,
) -> Result<()> {
    let _lock = short_lock(dir, "grants.lock")?;
    let replaced = matches!(grants::load(dir), Loaded::Valid(_));
    if replaced && marker.retry.next == 0 {
        // A blocked first attempt gives us no authority to replay a backup
        // after the user has replaced the original with modern grants.
        let first = serde_json::json!({"source": hash, "index": 0});
        if marker.retry.in_flight.is_none() || !pending(dir, &first)?.0 {
            changed(lines, GRANTS_FILE);
            return Ok(());
        }
    }
    let Some(bytes) = input(dir, GRANTS_FILE, hash, replaced)? else {
        changed(lines, GRANTS_FILE);
        return Ok(());
    };
    let Ok(old) = serde_json::from_slice::<Grants>(&bytes) else {
        archive(dir, GRANTS_FILE, "v1-unmigrated", &bytes)?;
        lines.push("grants.json from 1.0 could not be read; not migrated".into());
        return Ok(());
    };
    let stage = dir.path.join("grants.json.v1-retry");
    let mut staged = replaced || marker.retry.next > 0 || marker.retry.in_flight.is_some();
    if staged {
        copy_once(&stage, &bytes)?;
    }
    let mut dropped = 0usize;
    let mut hard_guarded = 0usize;
    for (index, g) in old.grants.iter().enumerate().skip(marker.retry.next) {
        if matches!(g.scope, Scope::Authority | Scope::Destructive) {
            hard_guarded += 1;
            continue;
        }
        let Some(request) = as_request(g, now) else {
            dropped += 1;
            marker.retry.in_flight = None;
            continue;
        };
        let legacy = serde_json::json!({"source":hash, "index":index});
        let (exists, before) = pending(dir, &legacy)?;
        if let Some(attempt) = marker.retry.in_flight.take() {
            if !exists && before != attempt.before {
                lines.push(format!("1.0 grant {}: could not verify the earlier request. Request it again if needed.",g.id));
                marker.retry.next = index + 1;
                continue;
            }
        }
        if exists {
            marker.retry.next = index + 1;
            continue;
        }
        // Only a request which could actually be issued needs a recovery copy.
        if !staged {
            copy_once(&stage, &bytes)?;
            staged = true;
        }
        let mut payload =
            serde_json::to_value(&request).map_err(|e| Error::Parse(e.to_string()))?;
        payload["legacy"] = legacy;
        let summary = format!("{} (kept from 1.0)", request.summary());
        marker.retry.next = index;
        marker.retry.in_flight = Some(InFlight { before });
        statefile::store(dir, MIGRATED_FILE, marker)?;
        let id = confirm::create_pending(dir, PendingKind::Grant, &summary, payload)?;
        marker.retry.in_flight = None;
        marker.retry.next = index + 1;
        lines.push(format!(
            "1.0 grant {} kept as pending request {id}; confirm it with the code shown to you",
            g.id
        ));
    }
    if hard_guarded > 0 {
        lines.push(format!(
            "grants.json from 1.0: {hard_guarded} authority or destructive grant(s) dropped: \
             authority changes, closes and burns are hard guards, so these scopes are no longer \
             grantable"
        ));
    }
    if dropped > 0 {
        lines.push(format!(
            "grants.json from 1.0: {dropped} expired or invalid grant(s) dropped"
        ));
    }
    if replaced {
        copy_once(&dir.path.join("grants.json.v1-migrated"), &bytes)?;
    } else {
        archive(dir, GRANTS_FILE, "v1-migrated", &bytes)?;
    }
    if staged && read_v1(&stage).as_ref() == Some(&bytes) {
        std::fs::remove_file(stage)?;
    }
    Ok(())
}

/// The pending request a 1.0 grant becomes: its remaining time and budget. `None` when it is
/// expired, outside the grantable scopes, or carries bad numbers or addresses.
fn as_request(g: &grants::Grant, now: u64) -> Option<GrantRequest> {
    let valid = !g.is_expired(now)
        && GRANTABLE_SCOPES.contains(&g.scope)
        && g.max_tx_sol.is_finite()
        && g.max_tx_sol >= 0.0
        && g.budget_sol.is_finite()
        && g.budget_sol >= 0.0
        && g.programs
            .iter()
            .chain(&g.to)
            .all(|a| grants::is_address(a));
    if !valid {
        return None;
    }
    Some(GrantRequest {
        scope: g.scope,
        for_secs: g.expires_at.saturating_sub(now).clamp(1, MAX_GRANT_SECS),
        max_tx_sol: g.max_tx_sol,
        budget_sol: g.remaining_sol(),
        programs: g.programs.clone(),
        to: g.to.clone(),
        danger: g.danger,
    })
}

fn migrate_mode(dir: &DataDir, now: u64, hash: &str, lines: &mut Vec<String>) -> Result<()> {
    let Some(bytes) = input(dir, MODE_FILE, hash, false)? else {
        changed(lines, MODE_FILE);
        return Ok(());
    };
    let record = serde_json::from_slice::<ModeRecord>(&bytes).ok();
    let profile = record.as_ref().map(|r| r.profile.as_str());
    if let Some((p, tier)) = profile.and_then(|p| mode::profile_tier(p).map(|tier| (p, tier))) {
        carry_profile(dir, p, tier, now, lines)?;
        archive(dir, MODE_FILE, "v1-migrated", &bytes)
    } else {
        archive(dir, MODE_FILE, "v1-unmigrated", &bytes)?;
        lines.push(if profile == Some("off") {
            OFF_LINE.to_string()
        } else {
            "mode.json from 1.0 could not be read; not migrated".to_string()
        });
        Ok(())
    }
}

/// The line for a removed 1.0 `off` mode.
const OFF_LINE: &str = "mode off from 1.0 was not migrated (relaxed applies): run `safe-ai-skill \
     tier off` and confirm it, or set SAFE_AI_SKILL_DISABLE=1 to turn the hooks off";

/// Carry a known profile over as its tier: never below `relaxed`, so nothing is
/// pending; `paranoid` raises `tier.json` to `high`.
fn carry_profile(
    dir: &DataDir,
    profile: &str,
    tier: Tier,
    now: u64,
    lines: &mut Vec<String>,
) -> Result<()> {
    match profile {
        "paranoid" => {
            let change = tierstate::Change {
                project: None,
                tier: Some(tier),
                env_read: None,
                clear: false,
            };
            tierstate::apply(dir, &change, now)?;
            lines.push("profile paranoid is now tier high (applied)".to_string());
        }
        "autopilot" => lines.push(
            "profile autopilot is now tier relaxed (no raised cap); to approve devnet transfers \
             without prompts, run `safe-ai-skill allow --scope transfer --for <duration> \
             --max-tx <SOL> --budget <SOL>` and confirm it"
                .to_string(),
        ),
        _ => lines.push(STRICT_LINE.to_string()),
    }
    Ok(())
}

/// Carry an authenticated 1.1.0 development `mode.json` over to `tier.json`, once: it is
/// renamed to `mode.json.migrated` (or `.unmigrated` when it fails authentication). Returns
/// one line per item. A trusted data dir only: an untrusted one's state was never applied.
pub fn mode_to_tier(dir: &DataDir, now: u64) -> Vec<String> {
    let path = dir.path.join(MODE_FILE);
    if dir.is_unresolved() || !dir.trusted || std::fs::symlink_metadata(&path).is_err() {
        return Vec::new();
    }
    // The legacy retry owns its plaintext even after other startup writes.
    let mut lines = Vec::new();
    let result = (|| -> Result<()> {
        let _lock = short_lock(dir, MIGRATION_LOCK)?;
        if unfinished(dir, now).is_some_and(|m| m.retry.mode.is_some()) {
            return Ok(());
        }
        let Some(bytes) = read_v1(&path) else {
            return Ok(());
        };
        let suffix = match mode::load(dir) {
            Loaded::Valid(record) => {
                if std::fs::symlink_metadata(dir.path.join(TIER_FILE)).is_err() {
                    match mode::profile_tier(&record.profile) {
                        Some(tier) => carry_profile(dir, &record.profile, tier, now, &mut lines)?,
                        None => lines.push(OFF_LINE.to_string()),
                    }
                }
                "migrated"
            }
            Loaded::Tampered => {
                lines
                    .push("mode.json failed authentication; not migrated (relaxed applies)".into());
                "unmigrated"
            }
            Loaded::Missing => return Ok(()),
        };
        archive(dir, MODE_FILE, suffix, &bytes)
    })();
    if let Err(e) = result {
        lines.push(failure(MODE_FILE, &e));
        audit_lines(dir, &lines);
    }
    lines
}

/// Introduction to the one-time notice for the retired 1.1.0 env-read choice.
pub const RETIRED_ENV_READ_LINE: &str =
    "The setting env_read ask was retired in 1.2.0 and now follows the tier.";

fn with_env_rules(intro: &str) -> String {
    format!("{intro} {} Use `safe-ai-skill tier --env-read deny` to deny raw reads at every active tier.",
        crate::policy::ENV_READ_RULES)
}

/// Rewrite a `tier.json` that holds the retired `env_read: ask` as `tier` (1.2.0), once: the
/// rewritten file no longer names it. Returns the notice line when it did.
pub fn retired_env_read(dir: &DataDir, now: u64) -> Vec<String> {
    let _ = now;
    match tierstate::rewrite_retired_env_read(dir) {
        Ok(true) => vec![with_env_rules(RETIRED_ENV_READ_LINE)],
        _ => Vec::new(),
    }
}

/// Introduction for an install from before 1.2.0 with no env-read choice.
pub const ENV_TIER_LINE: &str =
    "With the 1.2.0 tier default, the agent can now read the project's .env at Relaxed. \
    Since 1.3.7, Medium denies raw reads too.";

/// Marker recording that [`ENV_TIER_LINE`] was shown, or that this engine made the state key.
pub const ENV_TIER_MARKER: &str = statefile::KEY_ERA_MARKER;

/// The 1.2.0 `.env` notice, once per data dir: shown when the state key exists without the
/// marker (an earlier engine made it) and no `env_read` is stored for `root`; otherwise only
/// the marker is recorded.
pub fn env_tier_notice(dir: &DataDir, root: &Path) -> Vec<String> {
    if dir.is_unresolved() {
        return Vec::new();
    }
    let marker = dir.path.join(ENV_TIER_MARKER);
    if std::fs::symlink_metadata(&marker).is_ok() {
        return Vec::new();
    }
    let existed = std::fs::symlink_metadata(dir.path.join(KEY_FILE)).is_ok();
    let stored = tierstate::user_choice(dir, root).env_read.is_some();
    if statefile::create_dir_private(&dir.path).is_err() || std::fs::write(&marker, b"1\n").is_err()
    {
        return Vec::new();
    }
    if existed && !stored {
        vec![with_env_rules(ENV_TIER_LINE)]
    } else {
        Vec::new()
    }
}

/// The bytes of a regular (non-symlink, non-FIFO) file of at most [`MAX_V1_BYTES`].
fn read_v1(path: &Path) -> Option<Vec<u8>> {
    read_bounded(path, MAX_V1_BYTES)
}

fn read_bounded(path: &Path, max: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > max {
        return None;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    file.take(max + 1).read_to_end(&mut buf).ok()?;
    (buf.len() as u64 <= max).then_some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grants::tests::{tmp_data, transfer_grant, ADDR};
    use crate::spend::SpendLedger;

    const NOW: u64 = 1_000_000;

    fn real_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn write(dir: &DataDir, name: &str, body: &str) {
        std::fs::create_dir_all(&dir.path).unwrap();
        std::fs::write(dir.path.join(name), body).unwrap();
    }

    fn v1_grants() -> String {
        let mut to_dest = transfer_grant("live", NOW + 3_600);
        to_dest.to = vec![ADDR.into()];
        to_dest.spent_sol = 2.0;
        let mut other = transfer_grant("other", NOW + 3_600);
        other.scope = crate::gate::Scope::Other;
        serde_json::to_string(&Grants {
            grants: vec![to_dest, transfer_grant("expired", NOW - 1), other],
        })
        .unwrap()
    }

    #[test]
    fn v1_state_becomes_pending_requests_and_an_exhausted_ledger() {
        let dir = tmp_data("migrate_ok");
        write(&dir, GRANTS_FILE, &v1_grants());
        write(&dir, MODE_FILE, r#"{"profile":"autopilot","set_at":5}"#);
        write(&dir, SPEND_FILE, r#"{"day":11,"total_sol":0.0}"#);

        let lines = run(&dir, NOW);
        assert!(
            lines
                .iter()
                .any(|l| l.contains("1.0 grant live kept as pending")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("autopilot is now tier relaxed")
                    && l.contains("allow --scope transfer")),
            "{lines:?}"
        );
        assert!(lines.iter().any(|l| l.contains("exhausted")), "{lines:?}");
        assert!(
            lines.iter().any(|l| l.contains("2 expired or invalid")),
            "{lines:?}"
        );

        // Nothing is live: no grant, and no tier below relaxed.
        assert!(grants::live(&dir).grants.is_empty());
        assert_eq!(tierstate::user_choice(&dir, Path::new("/p")).tier, None);
        match statefile::load::<SpendLedger>(&dir, SPEND_FILE) {
            Loaded::Valid(l) => assert!(l.is_exhausted()),
            other => panic!("{other:?}"),
        }
        // The requests carry the remaining time and budget; the user confirms them.
        let shown = confirm::announce_pending(&dir, real_now());
        assert_eq!(shown.len(), 1);
        let grant = shown.iter().find(|a| a.kind == PendingKind::Grant).unwrap();
        assert!(grant.summary.contains("3 SOL budget") && grant.summary.contains("1h"));
        assert!(dir.path.join("grants.json.v1-migrated").exists());
        assert!(std::fs::read_to_string(dir.path.join("audit.jsonl"))
            .unwrap()
            .contains("state_migrate"));
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn v1_authority_and_destructive_grants_are_dropped_as_no_longer_grantable() {
        let dir = tmp_data("migrate_hard_guard");
        let mut authority = transfer_grant("auth", NOW + 3_600);
        authority.scope = Scope::Authority;
        let mut destructive = transfer_grant("burn", NOW + 3_600);
        destructive.scope = Scope::Destructive;
        let body = serde_json::to_string(&Grants {
            grants: vec![
                authority,
                destructive,
                transfer_grant("live", NOW + 3_600),
                transfer_grant("expired", NOW - 1),
            ],
        })
        .unwrap();
        write(&dir, GRANTS_FILE, &body);

        let lines = run(&dir, NOW);
        assert!(
            lines.iter().any(|l| l
                == "grants.json from 1.0: 2 authority or destructive grant(s) dropped: authority \
                    changes, closes and burns are hard guards, so these scopes are no longer \
                    grantable"),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains(": 1 expired or invalid")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("1.0 grant live kept as pending")),
            "{lines:?}"
        );
        assert!(
            !lines
                .iter()
                .any(|l| l.contains("grant auth ") || l.contains("grant burn ")),
            "{lines:?}"
        );
        let shown = confirm::announce_pending(&dir, real_now());
        assert_eq!(shown.len(), 1, "only the transfer grant becomes a request");
        assert!(grants::live(&dir).grants.is_empty());
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn staged_rerun_is_refused_while_the_marker_or_key_exists() {
        let dir = tmp_data("migrate_once");
        write(&dir, GRANTS_FILE, &v1_grants());
        assert!(!run(&dir, NOW).is_empty());
        // Delete the key and every envelope but the marker, plant again: refused.
        std::fs::remove_file(dir.path.join(KEY_FILE)).unwrap();
        for name in [PENDING_FILE, SPEND_FILE, statefile::GEN_INDEX] {
            let _ = std::fs::remove_file(dir.path.join(name));
        }
        write(&dir, GRANTS_FILE, &v1_grants());
        assert!(run(&dir, NOW).is_empty());
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn no_migration_when_the_key_or_an_envelope_exists() {
        let dir = tmp_data("migrate_keyed");
        statefile::store(&dir, MODE_FILE, &ModeRecord::default()).unwrap();
        write(&dir, GRANTS_FILE, &v1_grants());
        assert!(run(&dir, NOW).is_empty());
        std::fs::remove_file(dir.path.join(KEY_FILE)).unwrap();
        assert!(run(&dir, NOW).is_empty());
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn even_a_fully_staged_rerun_relaxes_nothing() {
        // Key, marker and every envelope deleted: the plant converts again, but only into
        // pending requests (codes go to the user) and an exhausted ledger.
        let dir = tmp_data("migrate_staged");
        write(&dir, MODE_FILE, r#"{"profile":"autopilot","set_at":5}"#);
        write(&dir, SPEND_FILE, r#"{"day":11,"total_sol":0.0}"#);
        assert!(!run(&dir, NOW).is_empty());
        assert_eq!(tierstate::user_choice(&dir, Path::new("/p")).tier, None);
        assert!(spend::SpendLedger::load(&dir.path).is_exhausted());
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn unmigratable_files_are_set_aside_and_noted() {
        let dir = tmp_data("migrate_bad");
        write(&dir, GRANTS_FILE, "not json");
        write(&dir, MODE_FILE, r#"{"profile":"off","set_at":0}"#);
        let lines = run(&dir, NOW);
        assert!(lines
            .iter()
            .any(|l| l.contains("grants.json from 1.0 could not be read")));
        assert!(lines
            .iter()
            .any(|l| l.contains("mode off") && l.contains("safe-ai-skill tier off")));
        assert!(dir.path.join("grants.json.v1-unmigrated").exists());
        assert!(dir.path.join("mode.json.v1-unmigrated").exists());
        assert_eq!(tierstate::user_choice(&dir, Path::new("/p")).tier, None);
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn paranoid_is_applied_directly() {
        let dir = tmp_data("migrate_paranoid");
        write(&dir, MODE_FILE, r#"{"profile":"paranoid","set_at":5}"#);
        let lines = run(&dir, NOW);
        assert!(lines.iter().any(|l| l.contains("tier high")), "{lines:?}");
        assert_eq!(
            tierstate::user_choice(&dir, Path::new("/p"))
                .tier
                .map(|t| t.0),
            Some(Tier::High)
        );
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn strict_gets_the_one_time_line() {
        let dir = tmp_data("migrate_strict");
        write(&dir, MODE_FILE, r#"{"profile":"strict","set_at":5}"#);
        let lines = run(&dir, NOW);
        assert_eq!(lines, vec![STRICT_LINE.to_string()]);
        assert!(run(&dir, NOW).is_empty());
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn an_authenticated_ws_b_mode_json_becomes_a_tier_once() {
        let dir = tmp_data("migrate_wsb");
        let record = ModeRecord {
            profile: "paranoid".into(),
            set_at: 1,
        };
        statefile::store(&dir, MODE_FILE, &record).unwrap();
        let lines = mode_to_tier(&dir, NOW);
        assert!(lines.iter().any(|l| l.contains("tier high")), "{lines:?}");
        assert!(dir.path.join("mode.json.migrated").exists());
        assert!(mode_to_tier(&dir, NOW).is_empty());
        assert_eq!(
            tierstate::user_choice(&dir, Path::new("/p"))
                .tier
                .map(|t| t.0),
            Some(Tier::High)
        );

        let auto = tmp_data("migrate_wsb_auto");
        let record = ModeRecord {
            profile: "autopilot".into(),
            set_at: 1,
        };
        statefile::store(&auto, MODE_FILE, &record).unwrap();
        let lines = mode_to_tier(&auto, NOW);
        assert!(
            lines.iter().any(|l| l.contains(
                "allow --scope transfer --for <duration> --max-tx <SOL> --budget <SOL>`"
            )),
            "{lines:?}"
        );
        assert_eq!(tierstate::user_choice(&auto, Path::new("/p")).tier, None);

        let forged = tmp_data("migrate_wsb_forged");
        write(&forged, MODE_FILE, r#"{"profile":"paranoid","set_at":5}"#);
        statefile::store(&forged, "x.json", &ModeRecord::default()).unwrap();
        let lines = mode_to_tier(&forged, NOW);
        assert!(
            lines.iter().any(|l| l.contains("failed authentication")),
            "{lines:?}"
        );
        for d in [dir, auto, forged] {
            let _ = std::fs::remove_dir_all(&d.path);
        }
    }

    #[test]
    fn env_notices_match_the_raw_read_verdict() {
        use crate::gate::Verdict;
        use crate::policy::tier::EnvRead;
        for tier in [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High] {
            let result = crate::gates::envread::verdict(tier, EnvRead::Tier, true, String::new());
            match tier {
                Tier::Off | Tier::Relaxed => assert!(result.is_none()),
                Tier::Medium | Tier::High => assert!(matches!(result, Some(Verdict::Deny(_)))),
            }
        }

        let dir = tmp_data("env_messages");
        let prefs = serde_json::json!({
            "global": {"tier": "medium", "env_read": "ask", "set_at": 1},
            "projects": {},
        });
        statefile::store(&dir, TIER_FILE, &prefs).unwrap();
        let retired = retired_env_read(&dir, NOW);
        assert_eq!(retired.len(), 1);
        let old = tmp_data("env_pre_1_2");
        statefile::store(&old, GRANTS_FILE, &Grants::default()).unwrap();
        std::fs::remove_file(old.path.join(ENV_TIER_MARKER)).unwrap();
        let first = env_tier_notice(&old, &old.path);
        assert_eq!(first.len(), 1);
        let doctor = crate::doctor::report(None, &dir.path);
        let rule = "By default, the agent can read ordinary project .env and .env.* files at Off and Relaxed. Medium and High deny raw reads. The sandbox lets builds load these files below High. Medium denies writes.";
        let lines = [&doctor, &retired[0], &first[0]];
        let wrong: Vec<_> = lines
            .iter()
            .enumerate()
            .filter_map(|(i, text)| {
                (!text.contains(rule) || text.contains("off, relaxed and medium")).then_some(i)
            })
            .collect();
        assert!(
            wrong.is_empty(),
            "stale env messages (doctor, retired, first): {wrong:?}"
        );
        assert!(first[0].contains("1.3.7"));
        std::fs::remove_dir_all(dir.path).unwrap();
        std::fs::remove_dir_all(old.path).unwrap();
    }

    #[test]
    fn the_env_tier_notice_is_shown_once_to_existing_installs_only() {
        let root = Path::new("/work/proj");
        let fresh = tmp_data("env_notice_fresh");
        assert!(env_tier_notice(&fresh, root).is_empty());
        assert!(fresh.path.join(ENV_TIER_MARKER).exists());
        let old = tmp_data("env_notice_old");
        crate::grants::save(&old, &crate::grants::Grants::default()).unwrap();
        // An earlier engine made the key: no marker beside it.
        std::fs::remove_file(old.path.join(ENV_TIER_MARKER)).unwrap();
        assert_eq!(
            env_tier_notice(&old, root),
            vec![with_env_rules(ENV_TIER_LINE)]
        );
        assert!(env_tier_notice(&old, root).is_empty(), "shown twice");
        let chose = tmp_data("env_notice_chose");
        let change = tierstate::Change {
            project: None,
            tier: Some(Tier::Relaxed),
            env_read: Some(crate::policy::tier::EnvRead::Deny),
            clear: false,
        };
        tierstate::apply(&chose, &change, 1).unwrap();
        assert!(env_tier_notice(&chose, root).is_empty());
        for d in [fresh, old, chose] {
            let _ = std::fs::remove_dir_all(&d.path);
        }
    }

    #[test]
    fn nothing_to_migrate_is_silent() {
        let dir = tmp_data("migrate_none");
        assert!(run(&dir, NOW).is_empty());
        let _ = std::fs::remove_dir_all(&dir.path);
    }
}
