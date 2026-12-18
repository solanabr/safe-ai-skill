//! Session keypairs: spend-capped signing keys.
//!
//! A session key is a freshly generated Ed25519 keypair written in the Solana CLI keypair
//! format (a JSON array of 64 bytes: 32-byte secret seed followed by the 32-byte public key)
//! with `0600` permissions under `${plugin_data}/session/<id>.json` (the CLI reads it there,
//! so it stays plain). Its metadata, which records a SOL cap, and the active-session pointer
//! live in the authenticated `${plugin_data}/sessions.json` ([`crate::statefile`]).
//!
//! ## The cap
//!
//! The gates hold the SOL sent to every recorded session key, and the SOL sent from it, each
//! within its cap. A `solana transfer` or `solana pay` funds the key when its recipient is the key
//! (its public key, or a link to its keypair file), and spends from it when the key signs as its
//! source (`--from`, else `--keypair`, else the CLI config's `keypair_path`); an MCP SOL transfer
//! funds it when its destination is the key's public key, and spends from it when another of its
//! values is. A transfer that would take what was funded, or what was spent, past the cap is
//! refused, and so is one of ALL or of an amount the gate cannot read, whose cap cannot be checked
//! ([`Keys::check`]). A key in the session folder that no readable record holds (the record fails
//! authentication, was deleted, or does not list it) has no cap the gates can check: a transfer to
//! or from it is refused, whether it names the key by its file or by its public key, which is read
//! from the file. What a transfer moves is counted in the record, never read from chain, once
//! its call is let through: an allow, no opinion or an ask, whose answer the hook cannot see
//! ([`count`]). The count is what was let through, not what landed.
//!
//! Other moves from the key (a token transfer, a swap, a deploy, a stake) keep their usual
//! verdicts and count nothing. The cap relaxes nothing: no ask is lifted for a session key. Off
//! and the Solana switch off check and count nothing.

use std::cell::OnceCell;
use std::ffi::OsStr;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::datadir::DataDir;
use crate::error::{Error, Result};
use crate::io::Decision;
use crate::statefile::{self, Loaded};

/// State file holding session metadata and the active-session pointer.
pub const SESSIONS_FILE: &str = "sessions.json";

/// The folder of the session keypairs, in the data dir.
pub const SESSION_DIR: &str = "session";

/// Lock file for the record's read-check-write ([`count`], [`init`]).
const SESSIONS_LOCK: &str = "sessions.lock";

/// The most entries of the session folder read for the public keys of unrecorded key files.
const MAX_KEY_FILES: usize = 1024;

/// The most bytes read of one key file (a Solana CLI keypair is under 300).
const MAX_KEY_FILE_BYTES: u64 = 4096;

/// Lamports in one SOL.
const LAMPORTS_PER_SOL: u64 = 1_000_000_000;

/// What every refusal for the cap says of what it counts.
const RULE: &str =
    "The cap counts SOL sent to and from the key; other moves keep their usual verdicts.";

/// The body of [`SESSIONS_FILE`].
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Sessions {
    /// Id of the active session, if any.
    pub active: Option<String>,
    /// Every session created.
    pub sessions: Vec<SessionMeta>,
}

/// Persisted session metadata (one entry of [`Sessions`]).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionMeta {
    /// Session id (also the keypair filename stem).
    pub id: String,
    /// Base58 public key.
    pub pubkey: String,
    /// The SOL cap: the most the gates let through to this key, and the most from it.
    pub cap_sol: f64,
    /// Creation time (epoch seconds).
    pub created_at: u64,
    /// Written `true` by [`init`]; only [`status`] shows it, and it relaxes nothing.
    pub autopilot: bool,
    /// Lamports the gates let through to this key ([`count`]).
    #[serde(default)]
    pub funded_lamports: u64,
    /// Lamports the gates let through from this key ([`count`]).
    #[serde(default)]
    pub spent_lamports: u64,
}

/// Which way SOL moves for a session key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// To the key: funding.
    In,
    /// From the key: a spend.
    Out,
}

/// SOL one call sends to or from a session key ([`crate::gate::GateMeta::session`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Move {
    /// The session's id.
    pub id: String,
    /// Which way.
    pub flow: Flow,
    /// What it moves, in lamports.
    pub lamports: u64,
}

/// What a keypair file is to the sessions ([`Keys::file`]).
#[derive(Debug, Clone, Copy)]
pub enum KeyFile<'a> {
    /// A recorded session's key.
    Session(&'a SessionMeta),
    /// A file in the session folder that no readable record holds: its cap cannot be checked.
    Unrecorded,
    /// Any other file.
    Other,
}

/// The sessions as the gates read them ([`Keys::load`]).
#[derive(Debug, Clone, Default)]
pub struct Keys {
    /// The recorded sessions; `None` when the record fails authentication, or is gone though it
    /// was stored.
    sessions: Option<Vec<SessionMeta>>,
    /// The data dir, as given and as found on disk.
    data: Vec<PathBuf>,
    /// The session folder, as found on disk.
    folder: Option<PathBuf>,
    /// The public key of each key file in the session folder that no readable record holds, with
    /// the file, read when first needed ([`Keys::unrecorded_pubkey`]).
    unrecorded: OnceCell<Vec<(String, PathBuf)>>,
}

impl Keys {
    /// Read the record in `plugin_data`; nothing is created.
    pub fn load(plugin_data: &Path) -> Keys {
        let dir = DataDir {
            path: plugin_data.to_path_buf(),
            trusted: false,
        };
        let sessions = match statefile::load::<Sessions>(&dir, SESSIONS_FILE) {
            Loaded::Valid(record) => Some(record.sessions),
            Loaded::Missing if !statefile::was_stored(&dir, SESSIONS_FILE) => Some(Vec::new()),
            Loaded::Missing | Loaded::Tampered => None,
        };
        let mut data = vec![plugin_data.to_path_buf()];
        data.extend(std::fs::canonicalize(plugin_data).ok());
        Keys {
            sessions,
            data,
            folder: std::fs::canonicalize(plugin_data.join(SESSION_DIR)).ok(),
            unrecorded: OnceCell::new(),
        }
    }

    /// Whether there is nothing to check: no session recorded, no keypair folder.
    pub fn is_empty(&self) -> bool {
        self.sessions.as_ref().is_some_and(Vec::is_empty) && self.folder.is_none()
    }

    /// The recorded session whose public key is `pubkey`.
    pub fn by_pubkey(&self, pubkey: &str) -> Option<&SessionMeta> {
        self.sessions.as_ref()?.iter().find(|s| s.pubkey == pubkey)
    }

    /// The key file in the session folder whose public key is `pubkey`, when no readable record
    /// holds it: a transfer to or from it is refused ([`Keys::unrecorded`]).
    pub fn unrecorded_pubkey(&self, pubkey: &str) -> Option<&Path> {
        self.unrecorded
            .get_or_init(|| self.unrecorded_keys())
            .iter()
            .find(|(key, _)| key == pubkey)
            .map(|(_, file)| file.as_path())
    }

    /// The public key of each key file in the session folder (links not followed) that no
    /// readable record holds.
    fn unrecorded_keys(&self) -> Vec<(String, PathBuf)> {
        let Some(entries) = self.folder.as_ref().and_then(|f| std::fs::read_dir(f).ok()) else {
            return Vec::new();
        };
        entries
            .take(MAX_KEY_FILES)
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_type().is_ok_and(|t| t.is_file()))
            .filter(|entry| self.recorded(&entry.file_name()).is_none())
            .filter_map(|entry| Some((public_key(&entry.path())?, entry.path())))
            .collect()
    }

    /// The readable record's session whose key file is named `name`.
    fn recorded(&self, name: &OsStr) -> Option<&SessionMeta> {
        self.sessions
            .as_ref()?
            .iter()
            .find(|s| name == OsStr::new(&format!("{}.json", s.id)))
    }

    /// The reason for a deny: `file`, a key in the session folder, has no record a readable
    /// session record holds, so its cap cannot be checked.
    pub fn unrecorded(&self, file: &Path) -> String {
        let name = file.file_name().map_or_else(
            || file.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        let why = match self.sessions {
            Some(_) => "which the session record (sessions.json) does not list",
            None => {
                "which no readable session record holds (sessions.json is missing or failed \
                 authentication)"
            }
        };
        format!("A transfer with session key file {name}, {why}: its cap cannot be checked.")
    }

    /// What the keypair file at `path` is, its links followed.
    pub fn file(&self, path: &Path) -> KeyFile<'_> {
        let (Some(folder), Ok(real)) = (&self.folder, std::fs::canonicalize(path)) else {
            return KeyFile::Other;
        };
        if real.parent() != Some(folder.as_path()) {
            return KeyFile::Other;
        }
        let recorded = real.file_name().and_then(|name| self.recorded(name));
        recorded.map_or(KeyFile::Unrecorded, KeyFile::Session)
    }

    /// Whether `path`, as spelled (`.` and `..` folded, links not followed), lies in the data dir. A
    /// command that names such a path is the tamper tripwire's to refuse (`gate-bash-secrets`).
    pub fn in_data_dir(&self, path: &Path) -> bool {
        let folded = fold(path);
        self.data.iter().any(|dir| folded.starts_with(dir))
    }

    /// Whether `moves`, added up per session and way, fit the caps with what is counted so far.
    /// `Err` is the reason for a deny: one would take its key past the cap, or names a session no
    /// readable record holds.
    pub fn check(&self, moves: &[Move]) -> std::result::Result<(), String> {
        let sessions = self.sessions.as_deref().ok_or_else(unreadable)?;
        let mut totals: Vec<(&str, Flow, u64)> = Vec::new();
        for m in moves {
            match totals
                .iter_mut()
                .find(|(id, flow, _)| *id == m.id && *flow == m.flow)
            {
                Some((_, _, sum)) => *sum = sum.saturating_add(m.lamports),
                None => totals.push((m.id.as_str(), m.flow, m.lamports)),
            }
        }
        for (id, flow, sum) in totals {
            let s = sessions
                .iter()
                .find(|s| s.id == id)
                .ok_or_else(unreadable)?;
            let counted = match flow {
                Flow::In => s.funded_lamports,
                Flow::Out => s.spent_lamports,
            };
            let fits = counted
                .checked_add(sum)
                .is_some_and(|total| total <= to_lamports(s.cap_sol));
            if !fits {
                return Err(past_cap(s, flow, sum, counted));
            }
        }
        Ok(())
    }
}

/// `sol` in lamports, rounded to the nearest; one that is not finite or not above zero is 0, and
/// one past `u64::MAX` lamports is `u64::MAX`.
pub fn to_lamports(sol: f64) -> u64 {
    if !sol.is_finite() || sol <= 0.0 {
        return 0;
    }
    // A float-to-integer `as` saturates.
    (sol * 1e9).round() as u64
}

/// `lamports` in SOL, as short as exact (`0.25`, `1`, `0.000000001`).
fn sol(lamports: u64) -> String {
    let units = lamports / LAMPORTS_PER_SOL;
    let rest = lamports % LAMPORTS_PER_SOL;
    if rest == 0 {
        return units.to_string();
    }
    let digits = format!("{rest:09}");
    format!("{units}.{}", digits.trim_end_matches('0'))
}

/// `path` with `.` and `..` folded, links not followed.
fn fold(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// Which way, for a reason.
fn way(flow: Flow) -> &'static str {
    match flow {
        Flow::In => "to",
        Flow::Out => "from",
    }
}

/// The reason for a deny: `lamports` sent `flow` session `s` would take it past its cap, with
/// `counted` counted that way so far.
fn past_cap(s: &SessionMeta, flow: Flow, lamports: u64, counted: u64) -> String {
    let (would, so_far) = match flow {
        Flow::In => ("fund it", "funded"),
        Flow::Out => ("spend", "spent"),
    };
    format!(
        "Sending {} SOL {} session key {} ({}) would {would} past its cap of {} SOL: {} SOL {so_far} \
         so far, as the gates counted it. {RULE}",
        sol(lamports),
        way(flow),
        s.id,
        s.pubkey,
        sol(to_lamports(s.cap_sol)),
        sol(counted),
    )
}

/// The reason for a deny: a transfer of `what` (ALL, or an amount the gate cannot read) sent `flow`
/// session `s`, whose cap cannot be checked against it.
pub fn unchecked(s: &SessionMeta, flow: Flow, what: &str) -> String {
    format!(
        "A transfer of {what} {} session key {} ({}): its cap of {} SOL cannot be checked \
         without an amount in SOL, so name one. {RULE}",
        way(flow),
        s.id,
        s.pubkey,
        sol(to_lamports(s.cap_sol)),
    )
}

/// The public key a Solana CLI keypair file at `path` holds (its second 32 bytes); `None` when the
/// file is larger than a keypair can be, or is not one.
fn public_key(path: &Path) -> Option<String> {
    let mut text = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut text)
        .ok()?;
    if text.len() as u64 > MAX_KEY_FILE_BYTES {
        return None;
    }
    let bytes: Vec<u8> = serde_json::from_slice(&text).ok()?;
    let public = bytes.get(32..64).filter(|_| bytes.len() == 64)?;
    Some(bs58::encode(public).into_string())
}

/// The reason for a deny when the record cannot vouch for any cap.
fn unreadable() -> String {
    "The session record (sessions.json) is missing or failed authentication, so no session cap \
     can be checked."
        .to_string()
}

/// Count `moves` against their sessions' caps, once the call's final `decision` lets it through:
/// an allow, no opinion or an ask, whose answer the hook cannot see, so the record holds what was
/// let through, not what landed. A deny counts nothing. The record is read, checked and saved under
/// one lock: a move that no longer fits (a parallel call counted first), or a record that cannot be
/// read, locked or saved, turns the call into a deny.
pub fn count(dir: &DataDir, decision: Decision, moves: &[Move]) -> Decision {
    if moves.is_empty() || matches!(decision, Decision::Deny { .. }) {
        return decision;
    }
    match commit(dir, moves) {
        Ok(()) => decision,
        Err(reason) => Decision::Deny { reason },
    }
}

/// [`count`]'s read-check-write.
fn commit(dir: &DataDir, moves: &[Move]) -> std::result::Result<(), String> {
    let _lock = statefile::FileLock::acquire(&dir.path, SESSIONS_LOCK).map_err(|e| {
        format!(
            "The session record could not be locked ({e}), so the session cap cannot be counted."
        )
    })?;
    let mut record = match statefile::load::<Sessions>(dir, SESSIONS_FILE) {
        Loaded::Valid(record) => record,
        Loaded::Missing | Loaded::Tampered => return Err(unreadable()),
    };
    let keys = Keys {
        sessions: Some(record.sessions.clone()),
        ..Keys::default()
    };
    keys.check(moves)?;
    for m in moves {
        let s = record
            .sessions
            .iter_mut()
            .find(|s| s.id == m.id)
            .ok_or_else(unreadable)?;
        let counter = match m.flow {
            Flow::In => &mut s.funded_lamports,
            Flow::Out => &mut s.spent_lamports,
        };
        *counter = counter.saturating_add(m.lamports);
    }
    statefile::store(dir, SESSIONS_FILE, &record).map_err(|e| {
        format!(
            "The session record could not be saved ({e}), so the session cap cannot be counted."
        )
    })
}

/// Initialize an ephemeral session keypair capped at `cap_sol`.
///
/// Generates an Ed25519 keypair, writes it `0600` in Solana CLI keypair format to
/// `${plugin_data}/session/<id>.json`, records [`SessionMeta`] in [`SESSIONS_FILE`] as the
/// active session, and returns a human-readable summary including the funding instruction. The
/// funding transfer (`solana transfer <pubkey> <cap_sol>`) is run by the caller and is held to the
/// cap by the gates (see the module docs).
///
/// A non-finite or negative `cap_sol` is rejected.
pub fn init(cap_sol: f64, dir: &DataDir) -> Result<String> {
    if !cap_sol.is_finite() || cap_sol < 0.0 {
        return Err(Error::Other(
            "session cap must be a finite, non-negative SOL value".to_string(),
        ));
    }

    let signing = generate_keypair()?;
    let pubkey = bs58::encode(signing.verifying_key().to_bytes()).into_string();
    let created_at = now_secs();
    // Two sessions made in one second get different ids, so neither key file replaces the other.
    let tag = os_random_32()?;
    let id = format!(
        "sess-{created_at:x}-{:02x}{:02x}{:02x}{:02x}",
        tag[0], tag[1], tag[2], tag[3]
    );

    let session_dir = dir.path.join(SESSION_DIR);
    std::fs::create_dir_all(&session_dir)?;

    // Solana CLI keypair: a 64-int JSON array of [secret_32 || public_32].
    let keypair_bytes = signing.to_keypair_bytes();
    let key_path = session_dir.join(format!("{id}.json"));
    write_secure(&key_path, &keypair_json(&keypair_bytes))?;

    let meta = SessionMeta {
        id: id.clone(),
        pubkey: pubkey.clone(),
        cap_sol,
        created_at,
        autopilot: true,
        funded_lamports: 0,
        spent_lamports: 0,
    };
    // The counts of the other sessions are kept: no count is read and stored around another's.
    let _lock = statefile::FileLock::acquire(&dir.path, SESSIONS_LOCK)?;
    // A tampered file is replaced: its metadata could not be believed anyway.
    let mut sessions = match statefile::load::<Sessions>(dir, SESSIONS_FILE) {
        Loaded::Valid(s) => s,
        Loaded::Missing | Loaded::Tampered => Sessions::default(),
    };
    sessions.sessions.push(meta);
    sessions.active = Some(id.clone());
    statefile::store(dir, SESSIONS_FILE, &sessions)?;

    Ok(format!(
        "session {id} ready (pubkey {pubkey}, cap {cap_sol} SOL). \
         Fund it: solana transfer {pubkey} {cap_sol}"
    ))
}

/// Human-readable status of the active session: its id, public key and cap, and what the gates
/// counted to and from it.
///
/// Reads the authenticated [`SESSIONS_FILE`]. Returns a fixed string when no session is
/// active, and says so when the file fails authentication. Nothing is read from chain.
pub fn status(dir: &DataDir) -> Result<String> {
    let sessions = match statefile::load::<Sessions>(dir, SESSIONS_FILE) {
        Loaded::Valid(s) => s,
        Loaded::Missing => return Ok("no active session".to_string()),
        Loaded::Tampered => {
            return Ok("session metadata failed authentication; ignored".to_string())
        }
    };
    let meta = sessions
        .active
        .as_deref()
        .and_then(|id| sessions.sessions.iter().find(|m| m.id == id));
    match meta {
        Some(meta) => Ok(format!(
            "session {} active: pubkey {} cap {} SOL (autopilot={}); the gates counted {} SOL \
             funded and {} SOL spent",
            meta.id,
            meta.pubkey,
            meta.cap_sol,
            meta.autopilot,
            sol(meta.funded_lamports),
            sol(meta.spent_lamports),
        )),
        None => Ok("no active session".to_string()),
    }
}

/// Load a session's metadata by id (authenticated).
pub fn load_meta(dir: &DataDir, id: &str) -> Option<SessionMeta> {
    match statefile::load::<Sessions>(dir, SESSIONS_FILE) {
        Loaded::Valid(s) => s.sessions.into_iter().find(|m| m.id == id),
        _ => None,
    }
}

/// Generate a fresh Ed25519 signing key, seeding from the OS CSPRNG.
fn generate_keypair() -> Result<SigningKey> {
    let seed = os_random_32()?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Read 32 cryptographically secure random bytes from the OS CSPRNG (`OsRng`). Any failure
/// is an error — the engine never falls back to a weak source for key material.
fn os_random_32() -> Result<[u8; 32]> {
    let mut buf = [0u8; 32];
    rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut buf)
        .map_err(|e| Error::Other(format!("OS random source: {e}")))?;
    Ok(buf)
}

/// Render a 64-byte keypair as a Solana CLI JSON array of integers.
fn keypair_json(bytes: &[u8; 64]) -> String {
    let nums: Vec<String> = bytes.iter().map(|b| b.to_string()).collect();
    format!("[{}]", nums.join(","))
}

/// Write `contents` to a new file at `path`, owner read/write only (`0600`) from its creation. An
/// existing file is never overwritten.
fn write_secure(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(contents.as_bytes())?;
    set_owner_only(path)?;
    Ok(())
}

/// Restrict `path` to owner read/write (`0600`). Unix-only; a no-op elsewhere.
#[cfg(unix)]
fn set_owner_only(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let perms = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

/// Non-Unix fallback: permissions are not adjustable the same way.
#[cfg(not(unix))]
fn set_owner_only(_path: &Path) -> Result<()> {
    Ok(())
}

/// Current time in epoch seconds (0 on clock error; never panics).
fn now_secs() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> DataDir {
        crate::grants::tests::tmp_data(&format!("session_{tag}"))
    }

    #[test]
    fn keypair_json_is_64_ints_in_range() {
        let bytes = [0xABu8; 64];
        let json = keypair_json(&bytes);
        let parsed: Vec<i64> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.len(), 64);
        for n in parsed {
            assert!((0..=255).contains(&n));
        }
    }

    #[test]
    fn init_writes_keypair_and_metadata() {
        let dir = tmp_dir("init");
        let summary = init(1.5, &dir).unwrap();
        assert!(summary.contains("solana transfer"));

        // The keypair file parses as 64 ints, each 0..=255.
        let session_dir = dir.path.join("session");
        let entries: Vec<_> = std::fs::read_dir(&session_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .collect();
        let key_file = entries
            .iter()
            .find(|p| {
                let name = p.file_name().unwrap().to_string_lossy().to_string();
                name.starts_with("sess-")
                    && name.ends_with(".json")
                    && !name.ends_with(".meta.json")
                    && name != "active.json"
            })
            .expect("keypair file present");
        let key_text = std::fs::read_to_string(key_file).unwrap();
        let key_bytes: Vec<i64> = serde_json::from_str(&key_text).unwrap();
        assert_eq!(key_bytes.len(), 64);
        for n in &key_bytes {
            assert!((0..=255).contains(n));
        }

        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[cfg(unix)]
    #[test]
    fn keypair_file_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp_dir("perms");
        init(0.5, &dir).unwrap();
        let session_dir = dir.path.join("session");
        for entry in std::fs::read_dir(&session_dir).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".json") && !name.contains("meta") && name != "active.json" {
                let mode = entry.metadata().unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600, "keypair file must be 0600");
            }
        }
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn metadata_roundtrip_via_status() {
        let dir = tmp_dir("status");
        init(2.0, &dir).unwrap();
        let status = status(&dir).unwrap();
        assert!(status.contains("active"));
        assert!(status.contains("cap 2 SOL"));
        assert!(status.contains("autopilot=true"));
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn status_no_session() {
        let dir = tmp_dir("nosession");
        assert_eq!(status(&dir).unwrap(), "no active session");
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn pubkey_matches_secret_half() {
        let dir = tmp_dir("pubkey");
        init(1.0, &dir).unwrap();
        // Find the meta and key, verify the public 32 bytes match the keypair tail.
        let session_dir = dir.path.join("session");
        let mut meta: Option<SessionMeta> = None;
        let mut key_bytes: Option<Vec<u8>> = None;
        for entry in std::fs::read_dir(&session_dir).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("sess-") && name.ends_with(".json") {
                let id = name.trim_end_matches(".json");
                meta = load_meta(&dir, id);
                let text = std::fs::read_to_string(entry.path()).unwrap();
                let nums: Vec<u8> = serde_json::from_str(&text).unwrap();
                key_bytes = Some(nums);
            }
        }
        let meta = meta.unwrap();
        let key_bytes = key_bytes.unwrap();
        let pub_from_file = bs58::encode(&key_bytes[32..64]).into_string();
        assert_eq!(meta.pubkey, pub_from_file);
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn edited_session_metadata_is_not_believed() {
        let dir = tmp_dir("tamper");
        init(2.0, &dir).unwrap();
        let path = dir.path.join(SESSIONS_FILE);
        let edited = std::fs::read_to_string(&path)
            .unwrap()
            .replace("\"cap_sol\":2.0", "\"cap_sol\":2000.0");
        std::fs::write(&path, edited).unwrap();
        assert!(status(&dir).unwrap().contains("failed authentication"));
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn negative_cap_rejected() {
        let dir = tmp_dir("negcap");
        assert!(init(-1.0, &dir).is_err());
        assert!(init(f64::NAN, &dir).is_err());
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    /// The only session recorded in `dir`.
    fn only(dir: &DataDir) -> SessionMeta {
        match statefile::load::<Sessions>(dir, SESSIONS_FILE) {
            Loaded::Valid(mut record) => record.sessions.remove(0),
            other => panic!("{other:?}"),
        }
    }

    fn moved(id: &str, flow: Flow, lamports: u64) -> Move {
        Move {
            id: id.to_string(),
            flow,
            lamports,
        }
    }

    #[test]
    fn amounts_are_lamports_and_print_as_short_as_exact() {
        assert_eq!(to_lamports(0.3), 300_000_000);
        assert_eq!(to_lamports(0.7) + to_lamports(0.3), LAMPORTS_PER_SOL);
        assert_eq!(to_lamports(1e-9), 1);
        assert_eq!(to_lamports(-1.0), 0);
        assert_eq!(to_lamports(f64::NAN), 0);
        assert_eq!(to_lamports(1e30), u64::MAX);
        assert_eq!(sol(250_000_000), "0.25");
        assert_eq!(sol(LAMPORTS_PER_SOL), "1");
        assert_eq!(sol(1), "0.000000001");
        assert_eq!(sol(0), "0");
    }

    #[test]
    fn moves_add_up_per_session_and_way_against_the_cap() {
        let dir = tmp_dir("check");
        init(1.0, &dir).unwrap();
        let s = only(&dir);
        let keys = Keys::load(&dir.path);
        let half = LAMPORTS_PER_SOL / 2;
        assert_eq!(
            keys.by_pubkey(&s.pubkey).map(|k| k.id.as_str()),
            Some(s.id.as_str())
        );
        // Each way has the cap to itself.
        let both = [moved(&s.id, Flow::In, half), moved(&s.id, Flow::Out, half)];
        assert!(keys.check(&both).is_ok());
        let twice = [
            moved(&s.id, Flow::In, half),
            moved(&s.id, Flow::In, half + 1),
        ];
        let why = keys.check(&twice).unwrap_err();
        assert!(
            why.contains("1.000000001 SOL to session key") && why.contains(RULE),
            "{why}"
        );
        assert!(keys.check(&[moved("sess-other", Flow::In, 1)]).is_err());
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn count_records_what_was_let_through_and_a_deny_records_nothing() {
        let dir = tmp_dir("count");
        init(1.0, &dir).unwrap();
        let s = only(&dir);
        let ask = Decision::Ask {
            reason: "r".to_string(),
        };
        let deny = Decision::Deny {
            reason: "r".to_string(),
        };
        let fund = [moved(&s.id, Flow::In, 600_000_000)];
        assert_eq!(count(&dir, ask.clone(), &fund), ask);
        assert_eq!(count(&dir, deny.clone(), &fund), deny);
        assert_eq!(only(&dir).funded_lamports, 600_000_000);
        // A move that no longer fits when it is counted (a parallel call counted first) is denied.
        assert!(matches!(
            count(&dir, Decision::Allow, &fund),
            Decision::Deny { .. }
        ));
        assert_eq!(only(&dir).funded_lamports, 600_000_000);
        assert_eq!(count(&dir, Decision::Defer, &[]), Decision::Defer);
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_new_session_keeps_the_counts_of_the_others() {
        let dir = tmp_dir("keep");
        init(1.0, &dir).unwrap();
        let first = only(&dir);
        count(
            &dir,
            Decision::Allow,
            &[moved(&first.id, Flow::Out, 400_000_000)],
        );
        init(5.0, &dir).unwrap();
        let record = match statefile::load::<Sessions>(&dir, SESSIONS_FILE) {
            Loaded::Valid(record) => record,
            other => panic!("{other:?}"),
        };
        assert_eq!(record.sessions.len(), 2);
        assert_eq!(record.sessions[0].spent_lamports, 400_000_000);
        assert!(status(&dir)
            .unwrap()
            .contains("0 SOL funded and 0 SOL spent"));
        // Made in one second, the two have their own ids and key files.
        let [a, b] = [&record.sessions[0], &record.sessions[1]];
        assert_ne!(a.id, b.id);
        for s in [a, b] {
            let file = dir.path.join(SESSION_DIR).join(format!("{}.json", s.id));
            let bytes: Vec<u8> =
                serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
            assert_eq!(bs58::encode(&bytes[32..64]).into_string(), s.pubkey);
        }
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[cfg(unix)]
    #[test]
    fn key_files_are_told_apart_by_their_folder_and_record() {
        let dir = tmp_dir("files");
        init(1.0, &dir).unwrap();
        let s = only(&dir);
        let folder = dir.path.join(SESSION_DIR);
        let link = dir.path.join("elsewhere.json");
        std::os::unix::fs::symlink(folder.join(format!("{}.json", s.id)), &link).unwrap();
        std::fs::write(folder.join("sess-stray.json"), "[]").unwrap();
        let keys = Keys::load(&dir.path);
        assert!(matches!(keys.file(&link), KeyFile::Session(k) if k.id == s.id));
        assert!(matches!(
            keys.file(&folder.join("sess-stray.json")),
            KeyFile::Unrecorded
        ));
        assert!(matches!(keys.file(Path::new("/etc/hosts")), KeyFile::Other));
        assert!(keys.in_data_dir(&folder.join("..").join(SESSION_DIR).join("x.json")));
        assert!(!keys.in_data_dir(&link.join("..").join("..").join("x.json")));
        // A record that fails authentication holds no session.
        std::fs::write(dir.path.join(SESSIONS_FILE), "{}").unwrap();
        let keys = Keys::load(&dir.path);
        assert!(matches!(keys.file(&link), KeyFile::Unrecorded));
        assert!(keys.check(&[moved(&s.id, Flow::In, 1)]).is_err());
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    /// A key no readable record holds is found by its public key, read from its file; a recorded
    /// key, a link in the folder and a file that is no keypair are not.
    #[cfg(unix)]
    #[test]
    fn keys_no_readable_record_holds_are_found_by_their_public_key() {
        let dir = tmp_dir("unrecorded");
        init(1.0, &dir).unwrap();
        let s = only(&dir);
        let folder = dir.path.join(SESSION_DIR);
        let file = folder.join(format!("{}.json", s.id));
        let outside = tmp_dir("unrecorded-outside");
        init(1.0, &outside).unwrap();
        let other = only(&outside);
        let other_file = outside
            .path
            .join(SESSION_DIR)
            .join(format!("{}.json", other.id));
        std::os::unix::fs::symlink(&other_file, folder.join("sess-link.json")).unwrap();
        std::fs::write(folder.join("sess-junk.json"), "not a keypair").unwrap();
        std::fs::write(folder.join("sess-big.json"), vec![b' '; 5000]).unwrap();

        let keys = Keys::load(&dir.path);
        assert!(keys.by_pubkey(&s.pubkey).is_some());
        assert_eq!(keys.unrecorded_pubkey(&s.pubkey), None);
        assert_eq!(keys.unrecorded_pubkey(&other.pubkey), None);

        std::fs::write(dir.path.join(SESSIONS_FILE), "{}").unwrap();
        let keys = Keys::load(&dir.path);
        assert!(keys.by_pubkey(&s.pubkey).is_none());
        let found = keys.unrecorded_pubkey(&s.pubkey).map(Path::to_path_buf);
        let real = std::fs::canonicalize(&file).unwrap();
        assert_eq!(
            found
                .as_deref()
                .map(std::fs::canonicalize)
                .transpose()
                .unwrap(),
            Some(real)
        );
        assert_eq!(keys.unrecorded_pubkey(&other.pubkey), None);
        let reason = keys.unrecorded(&file);
        assert!(reason.contains("failed authentication"), "{reason}");
        assert!(reason.contains(&format!("{}.json", s.id)), "{reason}");

        // A readable record that does not list the key says so.
        std::fs::remove_file(dir.path.join(SESSIONS_FILE)).unwrap();
        statefile::store(&dir, SESSIONS_FILE, &Sessions::default()).unwrap();
        let keys = Keys::load(&dir.path);
        assert!(keys.unrecorded_pubkey(&s.pubkey).is_some());
        let reason = keys.unrecorded(&file);
        assert!(reason.contains("does not list"), "{reason}");
        assert!(!reason.contains("failed authentication"), "{reason}");
        let _ = std::fs::remove_dir_all(&dir.path);
        let _ = std::fs::remove_dir_all(&outside.path);
    }
}
