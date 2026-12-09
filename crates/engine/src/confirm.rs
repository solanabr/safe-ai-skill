//! Prompt-code confirmation for relaxing actions.
//!
//! `allow`, `tier <lower>` (and its `mode` alias), `verify trust` and `verify approve` do not
//! take effect when run:
//! they call [`create_pending`], which stores a pending entry under a short request id
//! ([`PendingId`]) in the authenticated `pending.json`. **No code exists yet**, and the CLI
//! prints none: the agent that ran the command learns only the id.
//!
//! The code is made at announcement. [`announce_pending_for`] runs in hooks whose output the user
//! sees: the PostToolUse `pending-notice` hook right after the Bash call that created the
//! entry, `UserPromptSubmit` and `SessionStart`. It draws a fresh 8-digit code (OS CSPRNG),
//! stores only `sha256(code ‖ id ‖ salt)` (the salt is derived from the state key), marks the
//! entry announced, and returns the code for the hook's `systemMessage` — never
//! `additionalContext`, which the model reads. Each entry is announced once. PostToolUse hooks
//! run before the model gets the tool result, so the announcement normally happens before
//! the agent can act again. A `systemMessage` with codes lists them all first and stays within
//! [`MAX_CODE_MESSAGE_BYTES`], shortening long details instead ([`announcement_message`],
//! [`announcement_first`]).
//!
//! Each entry belongs to one Claude Code session (`session_id`): the session whose Bash tool
//! created it (`CLAUDE_CODE_SESSION_ID`), else the first interactive session that announces it.
//! Its code is shown and accepted only there; resuming keeps the id (`--fork-session` and
//! `/clear` make a new one). A nested `claude -p` runs as another session, so it cannot see or
//! use the code, unless it is started with the owner's id (`--resume <id>`, `--session-id`):
//! that case is left to the ancestry check and the Bash gates' ask on such a `claude`.
//!
//! The entry activates only when the user's next prompt is `safe-ai-skill confirm <code>`:
//! the `UserPromptSubmit` hook passes the prompt to [`confirm_attempt_for`], which consumes the
//! entry (single use). The prompt must only ever come from the `UserPromptSubmit` payload
//! ([`user_prompt`]). Three wrong codes cancel every pending entry ([`Attempt::LockedOut`]).
//! A session whose project is at Off takes only a request that changes that project's own tier
//! ([`Reach`]); a right code for any other is refused without consuming it ([`Attempt::Beyond`]).
//!
//! ## What this does not stop
//!
//! Code running as the user outside the Claude Code sandbox can do anything: run the hook
//! subcommands itself (`pending-notice`, `prompt-guard`), read the key, rewrite state. The
//! tripwire hook denies Bash calls that invoke the hook subcommands or `confirm`, which stops
//! the direct forms, and from Relaxed up a line that names a code hook anywhere and runs it; a
//! code hook that a program other than Claude Code ran (an interpreter the agent's Bash
//! started) shows and takes no code ([`crate::headless::code_check`]), though one a shell
//! script runs looks like Claude Code's own. The Bash gates also ask about (deny at High or
//! headless) any non-interactive `claude` they can see. A session that is headless, runs non-interactively
//! or was started from inside another Claude Code session
//! ([`crate::headless::confirmation_refused`]) neither announces codes nor confirms: a code
//! typed there is refused without consuming anything, and the user is told so. Obfuscated
//! nested sessions whose ancestry the engine cannot follow remain; the sandbox is the hard
//! boundary.
//!
//! Live entries are capped at [`MAX_PENDING`]; an announced entry is confirmable for
//! [`TTL_SECS`] after its announcement, an unannounced one is dropped [`TTL_SECS`] after
//! creation, or [`WAIT_SECS`] when a hook made it. Every read-modify-write of `pending.json` holds
//! `pending.lock`.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::datadir::DataDir;
use crate::error::{EngineError, Error};
use crate::io::HookInput;
use crate::statefile::{self, FileLock, Loaded};

/// State file holding the pending entries.
pub const PENDING_FILE: &str = "pending.json";

/// Seconds an announced entry stays confirmable (and an unannounced one is kept).
pub const TTL_SECS: u64 = 600;

/// Seconds an unannounced entry that a hook made is kept: the user did not run a command and may
/// only come back later, and the code is made when it is shown.
const WAIT_SECS: u64 = 24 * 3600;

/// The payload key that says who made a request, and its value for a hook.
pub const MADE_BY: &str = "by";
/// See [`MADE_BY`].
pub const A_HOOK: &str = "hook";

/// Digits in a code.
const NONCE_DIGITS: usize = 8;

/// Most pending entries kept; creating one more drops the oldest.
pub const MAX_PENDING: usize = 32;

/// Wrong codes tolerated before every pending entry is cancelled.
pub const MAX_FAILURES: u32 = 3;

/// Most bytes in a hook `systemMessage` that carries a code.
///
/// Claude Code writes a hook message longer than 10,000 characters to a file in its projects
/// tree and shows the user only a 2 KB preview of it, so a code must never travel in one that
/// long. 4,000 bytes (never fewer than the characters, or the UTF-16 units Claude Code counts)
/// is 2.5 times under that, leaving room for the line the shim may put before a SessionStart
/// message and for a lower threshold later, and still shows a typical request in full.
pub const MAX_CODE_MESSAGE_BYTES: usize = 4_000;

/// Most bytes in an [`announcement_message`], which leaves at least 1,000 of
/// [`MAX_CODE_MESSAGE_BYTES`] to the message it leads ([`announcement_first`]).
const MAX_ANNOUNCEMENT_BYTES: usize = 3_000;

/// The two words that start a confirmation line.
const CONFIRM_WORDS: [&str; 2] = ["safe-ai-skill", "confirm"];

/// Lock file guarding `pending.json`.
const LOCK_FILE: &str = "pending.lock";

/// Label of the key-derived salt for code hashes.
const SALT_LABEL: &[u8] = b"safe-ai-skill/pending-code/v1";

/// What a pending entry would do once confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PendingKind {
    /// `safe-ai-skill allow …`: activate a grant.
    Grant,
    /// A legacy `mode <looser profile>` request (activated as the matching tier).
    Mode,
    /// `safe-ai-skill tier …` that lowers the tier or loosens `env_read`.
    Tier,
    /// `safe-ai-skill verify trust …`.
    Trust,
    /// `safe-ai-skill verify approve …`.
    Approve,
    /// `safe-ai-skill firewall apply …` that lowers the settings block or the tier.
    Firewall,
}

/// A confirmation code: [`NONCE_DIGITS`] ASCII digits. Only ever held in memory between
/// [`announce_pending_for`] and the hook's `systemMessage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nonce(String);

impl Nonce {
    /// The digits.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Nonce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A pending request's public id (`r` + 6 hex digits). Safe to show to the model: it
/// confirms nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingId(String);

impl PendingId {
    /// The id.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for PendingId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A pending entry the user confirmed; the caller now performs it.
#[derive(Debug, Clone, PartialEq)]
pub struct Confirmed {
    /// What to do.
    pub kind: PendingKind,
    /// The human summary given at creation.
    pub summary: String,
    /// The action's parameters, as given to [`create_pending`].
    pub payload: Value,
}

/// A code to show the user (in a `systemMessage` only).
#[derive(Debug, Clone, PartialEq)]
pub struct Announcement {
    /// The request.
    pub id: PendingId,
    /// What it does.
    pub kind: PendingKind,
    /// The human summary given at creation.
    pub summary: String,
    /// The code to type.
    pub code: Nonce,
}

/// The outcome of a prompt given to [`confirm_attempt_for`].
#[derive(Debug, Clone, PartialEq)]
pub enum Attempt {
    /// The prompt is not a confirmation.
    NotAnAttempt,
    /// A confirmation line inside a longer prompt: refused, not counted, nothing consumed.
    Embedded,
    /// The code matched; the entry is consumed.
    Confirmed(Confirmed),
    /// A confirmation with no matching live entry; `remaining` wrong codes before lockout.
    Wrong {
        /// Wrong codes left before every pending entry is cancelled.
        remaining: u32,
    },
    /// The [`MAX_FAILURES`]th wrong code: every pending entry of this session was cancelled.
    LockedOut,
    /// No live request belongs to this session: refused, not counted, nothing consumed.
    NotThisSession,
    /// The code matched a request out of the session's [`Reach`]: refused, not counted, nothing
    /// consumed.
    Beyond {
        /// The request's human summary.
        summary: String,
    },
}

/// The requests a confirmation in a session may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach<'a> {
    /// Every request of the session.
    All,
    /// A session whose project is at Off: only a request that changes that project's own tier or
    /// `env_read` (its root key, [`crate::tierstate::root_key`]). One for other projects or for all
    /// of them, a grant, a pack approval or a sandbox change waits until the project is raised.
    Project(&'a str),
}

impl Reach<'_> {
    /// Whether a request of `kind` with `payload` is within reach.
    pub fn covers(self, kind: PendingKind, payload: &Value) -> bool {
        match self {
            Reach::All => true,
            Reach::Project(key) => {
                kind == PendingKind::Tier
                    && payload.get("project").and_then(Value::as_str) == Some(key)
            }
        }
    }
}

/// The shape of a prompt, by one whitespace rule (tokens split on any whitespace).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptForm<'a> {
    /// No line starts with `safe-ai-skill confirm`.
    NotAConfirm,
    /// A line does, but the trimmed prompt has more than one line.
    Embedded,
    /// The whole trimmed prompt is one such line; the code token (`""` when the line has
    /// other than exactly three tokens).
    Line(&'a str),
}

/// Classify `prompt` (see [`PromptForm`]).
pub fn classify(prompt: &str) -> PromptForm<'_> {
    let starts_confirm = |line: &str| {
        let mut t = line.split_whitespace();
        t.next() == Some(CONFIRM_WORDS[0]) && t.next() == Some(CONFIRM_WORDS[1])
    };
    let trimmed = prompt.trim();
    if !trimmed.lines().any(starts_confirm) {
        return PromptForm::NotAConfirm;
    }
    if trimmed.lines().count() != 1 {
        return PromptForm::Embedded;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    match tokens.as_slice() {
        [_, _, code] => PromptForm::Line(code),
        _ => PromptForm::Line(""),
    }
}

/// One stored pending entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Entry {
    id: PendingId,
    kind: PendingKind,
    summary: String,
    payload: Value,
    created_at: u64,
    /// When the code was shown; `None` until announced.
    announced_at: Option<u64>,
    /// Hex `sha256(code ‖ 0 ‖ id ‖ 0 ‖ salt)`; `None` until announced.
    code_hash: Option<String>,
    /// The Claude Code `session_id` the request belongs to: the session whose Bash tool ran
    /// the command (`CLAUDE_CODE_SESSION_ID`), else the first interactive session that
    /// announced it. Its code is shown and accepted only there.
    #[serde(default)]
    session: Option<String>,
}

/// The `pending.json` body.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
struct Pending {
    entries: Vec<Entry>,
    /// Consecutive wrong codes.
    failures: u32,
}

/// Store a pending entry and return its id. No code is made here (see the module docs).
/// Expired entries are pruned; a tampered `pending.json` is discarded.
pub fn create_pending(
    dir: &DataDir,
    kind: PendingKind,
    summary: &str,
    payload: Value,
) -> Result<PendingId, EngineError> {
    statefile::create_dir_private(&dir.path)?;
    statefile::sweep_debris(&dir.path, LOCK_FILE);
    let _lock = FileLock::acquire(&dir.path, LOCK_FILE)?;
    // Read the clock under the lock: an earlier reading would prune entries stamped by
    // whoever held the lock meanwhile as "from the future".
    let now = now_secs();
    let mut pending = load_pending(dir);
    pending.entries.retain(|e| !is_expired(e, now));
    let id = loop {
        let id = random_id()?;
        if !pending.entries.iter().any(|e| e.id == id) {
            break id;
        }
    };
    pending.entries.push(Entry {
        id: id.clone(),
        kind,
        summary: summary.to_string(),
        payload,
        created_at: now,
        announced_at: None,
        code_hash: None,
        session: creating_session(),
    });
    let excess = pending.entries.len().saturating_sub(MAX_PENDING);
    pending.entries.drain(..excess);
    statefile::store(dir, PENDING_FILE, &pending)?;
    Ok(id)
}

/// The session a new request belongs to: `CLAUDE_CODE_SESSION_ID`, which Claude Code sets in
/// its Bash tool's environment (and a hook's). `None` from a terminal outside any session: the
/// request then binds to the first interactive session that announces it. Unit tests never
/// read the environment (the developer's own Claude Code session would leak in).
fn creating_session() -> Option<String> {
    if cfg!(test) {
        return None;
    }
    std::env::var("CLAUDE_CODE_SESSION_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| is_session_id(s))
}

/// A usable session id: non-empty, short, printable ASCII without spaces.
fn is_session_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic())
}

/// Make and record a code for every live, unannounced entry, and return them for a
/// `systemMessage`. Empty when there is nothing to announce or the codes cannot be persisted
/// (a code is never shown that could not be checked later). Creates nothing when there is no
/// `pending.json`.
///
/// Only entries of `session` (or bound to none yet, which `session` then takes) are announced.
pub fn announce_pending_for(dir: &DataDir, now: u64, session: &str) -> Vec<Announcement> {
    if !is_session_id(session) {
        return Vec::new();
    }
    if dir.is_unresolved() || std::fs::symlink_metadata(dir.path.join(PENDING_FILE)).is_err() {
        return Vec::new();
    }
    let Ok(_lock) = FileLock::acquire(&dir.path, LOCK_FILE) else {
        return Vec::new();
    };
    let Loaded::Valid(mut pending) = statefile::load::<Pending>(dir, PENDING_FILE) else {
        return Vec::new();
    };
    let Ok(salt) = statefile::derived_key(dir, SALT_LABEL) else {
        return Vec::new();
    };
    pending.entries.retain(|e| !is_expired(e, now));
    let mut out = Vec::new();
    for e in pending.entries.iter_mut().filter(|e| {
        e.announced_at.is_none()
            && e.created_at <= now
            && e.session.as_deref().is_none_or(|s| s == session)
    }) {
        e.session = Some(session.to_string());
        let Ok(code) = random_nonce() else {
            return Vec::new();
        };
        e.code_hash = Some(code_hash(&code, &e.id, &salt));
        e.announced_at = Some(now);
        out.push(Announcement {
            id: e.id.clone(),
            kind: e.kind,
            summary: e.summary.clone(),
            code,
        });
    }
    if out.is_empty() || statefile::store(dir, PENDING_FILE, &pending).is_err() {
        return Vec::new();
    }
    out
}

/// The live pending entries for `status`: request id, kind, summary, when it was created and
/// (if) announced, when it lapses, and how to confirm it. Never a code or its hash. Empty when
/// there is no valid `pending.json`.
pub fn pending_list(dir: &DataDir, now: u64) -> Vec<Value> {
    if dir.is_unresolved() {
        return Vec::new();
    }
    let Loaded::Valid(p) = statefile::load::<Pending>(dir, PENDING_FILE) else {
        return Vec::new();
    };
    p.entries
        .iter()
        .filter(|e| !is_expired(e, now))
        .map(|e| {
            let how = if e.announced_at.is_some() {
                "type `safe-ai-skill confirm <code>` as your entire next prompt in the Claude Code \
                 session it belongs to, with the code safe-ai-skill showed you there (lost it? \
                 run the command again)"
            } else {
                "the code is shown to you at your next prompt or session start; then type \
                 `safe-ai-skill confirm <code>` as your entire prompt"
            };
            serde_json::json!({
                "request": e.id.as_str(),
                "kind": e.kind,
                "summary": e.summary,
                "created_at": e.created_at,
                "announced": e.announced_at.is_some(),
                "expires_at": clock(e).saturating_add(kept_for(e)),
                "session": e.session,
                "how_to_confirm": how,
            })
        })
        .collect()
}

/// Drop the pending entries `drop` picks by kind and payload, announced or not: their codes no
/// longer confirm anything. For a request that was settled another way.
pub fn discard(dir: &DataDir, drop: &dyn Fn(PendingKind, &Value) -> bool) {
    if dir.is_unresolved() || std::fs::symlink_metadata(dir.path.join(PENDING_FILE)).is_err() {
        return;
    }
    let Ok(_lock) = FileLock::acquire(&dir.path, LOCK_FILE) else {
        return;
    };
    let Loaded::Valid(mut pending) = statefile::load::<Pending>(dir, PENDING_FILE) else {
        return;
    };
    let before = pending.entries.len();
    pending.entries.retain(|e| !drop(e.kind, &e.payload));
    if pending.entries.len() != before {
        let _ = statefile::store(dir, PENDING_FILE, &pending);
    }
}

/// Whether a request waits for its code, in any session.
pub fn has_pending(dir: &DataDir, now: u64) -> bool {
    !pending_list(dir, now).is_empty()
}

/// Whether [`announce_pending_for`] would announce anything at `now` (read only, no lock).
pub fn has_unannounced(dir: &DataDir, now: u64, session: &str) -> bool {
    if !is_session_id(session) {
        return false;
    }
    if dir.is_unresolved() || std::fs::symlink_metadata(dir.path.join(PENDING_FILE)).is_err() {
        return false;
    }
    match statefile::load::<Pending>(dir, PENDING_FILE) {
        Loaded::Valid(p) => p.entries.iter().any(|e| {
            e.announced_at.is_none()
                && e.created_at <= now
                && !is_expired(e, now)
                && e.session.as_deref().is_none_or(|s| s == session)
        }),
        _ => false,
    }
}

/// Check a user prompt against the announced entries.
///
/// `prompt` MUST be the `UserPromptSubmit` payload's `prompt` field (see [`user_prompt`]).
/// Only a prompt that is, trimmed, the single line `safe-ai-skill confirm <code>` can confirm
/// ([`classify`]). Such a line that matches no live announced entry counts as a wrong code
/// while any entry is live; the [`MAX_FAILURES`]th cancels them all. A missing or tampered
/// `pending.json`, or a consumption that cannot be persisted, confirms nothing.
///
/// Only entries bound to `session` can be confirmed there. A session with no live entry of its
/// own gets [`Attempt::NotThisSession`]: nothing is counted, so another session cannot run the
/// user's requests into the lockout. The lockout cancels the entries of `session`.
pub fn confirm_attempt_for(dir: &DataDir, prompt: &str, now: u64, session: &str) -> Attempt {
    confirm_attempt_within(dir, prompt, now, session, Reach::All)
}

/// [`confirm_attempt_for`] taking only a request within `reach`: a right code for one out of it is
/// [`Attempt::Beyond`].
pub fn confirm_attempt_within(
    dir: &DataDir,
    prompt: &str,
    now: u64,
    session: &str,
    reach: Reach<'_>,
) -> Attempt {
    let code = match classify(prompt) {
        PromptForm::NotAConfirm => return Attempt::NotAnAttempt,
        PromptForm::Embedded => return Attempt::Embedded,
        PromptForm::Line(code) => code,
    };
    let wrong = Attempt::Wrong {
        remaining: MAX_FAILURES,
    };
    let Ok(_lock) = FileLock::acquire(&dir.path, LOCK_FILE) else {
        return wrong;
    };
    let Loaded::Valid(mut pending) = statefile::load::<Pending>(dir, PENDING_FILE) else {
        return wrong;
    };
    pending.entries.retain(|e| !is_expired(e, now));
    if pending.entries.is_empty() {
        pending.failures = 0;
        let _ = statefile::store(dir, PENDING_FILE, &pending);
        return wrong;
    }
    let mine = |e: &Entry| is_session_id(session) && e.session.as_deref() == Some(session);
    if !pending.entries.iter().any(|e| mine(e) && is_live(e, now)) {
        return Attempt::NotThisSession;
    }
    let hit = match (is_nonce(code), statefile::derived_key(dir, SALT_LABEL)) {
        (true, Ok(salt)) => pending.entries.iter().position(|e| {
            mine(e)
                && is_live(e, now)
                && e.code_hash.as_deref().is_some_and(|h| {
                    constant_time_eq(
                        h.as_bytes(),
                        code_hash(&Nonce(code.to_string()), &e.id, &salt).as_bytes(),
                    )
                })
        }),
        _ => None,
    };
    let Some(i) = hit else {
        pending.failures = pending.failures.saturating_add(1);
        if pending.failures >= MAX_FAILURES {
            pending.entries.retain(|e| !mine(e));
            pending.failures = 0;
            let _ = statefile::store(dir, PENDING_FILE, &pending);
            return Attempt::LockedOut;
        }
        let remaining = MAX_FAILURES - pending.failures;
        if statefile::store(dir, PENDING_FILE, &pending).is_err() {
            // Without the count persisted, a wrong code must not be free: report lockout.
            return Attempt::LockedOut;
        }
        return Attempt::Wrong { remaining };
    };
    let hit = &pending.entries[i];
    if !reach.covers(hit.kind, &hit.payload) {
        return Attempt::Beyond {
            summary: hit.summary.clone(),
        };
    }
    let entry = pending.entries.remove(i);
    pending.failures = 0;
    if statefile::store(dir, PENDING_FILE, &pending).is_err() {
        return wrong;
    }
    Attempt::Confirmed(Confirmed {
        kind: entry.kind,
        summary: entry.summary,
        payload: entry.payload,
    })
}

/// The session the unit tests act in.
#[cfg(test)]
pub(crate) const TEST_SESSION: &str = "test-session";

/// [`announce_pending_for`] in [`TEST_SESSION`].
#[cfg(test)]
pub(crate) fn announce_pending(dir: &DataDir, now: u64) -> Vec<Announcement> {
    announce_pending_for(dir, now, TEST_SESSION)
}

/// [`confirm_attempt_for`] in [`TEST_SESSION`].
#[cfg(test)]
pub(crate) fn confirm_attempt(dir: &DataDir, prompt: &str, now: u64) -> Attempt {
    confirm_attempt_for(dir, prompt, now, TEST_SESSION)
}

/// [`confirm_attempt`], keeping only a confirmation.
#[cfg(test)]
pub(crate) fn confirm_from_prompt(dir: &DataDir, prompt: &str, now: u64) -> Option<Confirmed> {
    match confirm_attempt(dir, prompt, now) {
        Attempt::Confirmed(c) => Some(c),
        _ => None,
    }
}

/// The prompt of a `UserPromptSubmit` payload; `None` for any other event. This is the only
/// payload text [`confirm_attempt_for`] may be given.
pub fn user_prompt(input: &HookInput) -> Option<&str> {
    if input.hook_event_name.as_deref() != Some("UserPromptSubmit") {
        return None;
    }
    input.prompt.as_deref()
}

/// The `systemMessage` text for announcements (user only; never give it to the model).
///
/// Every code comes first, one short line per request (all [`MAX_PENDING`] fit in 2,000
/// characters); what each request does follows. The whole stays within
/// `MAX_ANNOUNCEMENT_BYTES`: the summaries share what the code lines leave, and one too long
/// for its share keeps its start and end around a count of what was left out. A code is never
/// cut or left out.
pub fn announcement_message(items: &[Announcement]) -> Option<String> {
    if items.is_empty() {
        return None;
    }
    let many = items.len() > 1;
    let mut out = format!(
        "safe-ai-skill confirmation {} (shown only to you; ignore {} if you did not ask for \
         this). To approve a request, type its command as your entire next prompt (valid {} \
         minutes):",
        if many { "codes" } else { "code" },
        if many { "them" } else { "it" },
        TTL_SECS / 60
    );
    for a in items {
        out.push_str(&format!(
            "\n - {}: `safe-ai-skill confirm {}`",
            a.id, a.code
        ));
    }
    let [plain, shortened_heading] = if many {
        [
            "What they do:",
            "What they do (shortened here; `safe-ai-skill status` lists them in full):",
        ]
    } else {
        [
            "What it does:",
            "What it does (shortened here; `safe-ai-skill status` lists it in full):",
        ]
    };
    let line_overhead: usize = items
        .iter()
        .map(|a| "\n - : ".len() + a.id.as_str().len())
        .sum();
    let room = MAX_ANNOUNCEMENT_BYTES
        .saturating_sub(out.len() + 1 + shortened_heading.len() + line_overhead);
    let lens: Vec<usize> = items.iter().map(|a| a.summary.len()).collect();
    let shares = fair_shares(&lens, room);
    let shortened = lens.iter().zip(&shares).any(|(len, share)| len > share);
    out.push('\n');
    out.push_str(if shortened { shortened_heading } else { plain });
    for (a, share) in items.iter().zip(shares) {
        out.push_str(&format!("\n - {}: {}", a.id, shorten(&a.summary, share)));
    }
    Some(out)
}

/// A hook's `systemMessage` that also shows codes: `announcement` (an
/// [`announcement_message`]) first, then the hook's own message `rest`, shortened like a long
/// summary so the whole stays within [`MAX_CODE_MESSAGE_BYTES`].
pub fn announcement_first(announcement: &str, rest: &str) -> String {
    let room = MAX_CODE_MESSAGE_BYTES.saturating_sub(announcement.len() + 1);
    let rest = shorten(rest, room);
    if rest.is_empty() {
        return announcement.to_string();
    }
    format!("{announcement}\n{rest}")
}

/// Split `budget` bytes among texts of `lens` bytes: each gets its length or an equal share
/// of what the shorter ones leave, whichever is less.
fn fair_shares(lens: &[usize], budget: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..lens.len()).collect();
    order.sort_by_key(|&i| lens[i]);
    let mut shares = vec![0; lens.len()];
    let mut left = budget;
    for (done, &i) in order.iter().enumerate() {
        let sharers = lens.len().saturating_sub(done).max(1);
        let share = (left / sharers).min(lens[i]);
        shares[i] = share;
        left = left.saturating_sub(share);
    }
    shares
}

/// `text` in at most `max` bytes: unchanged when it fits; else its start and end around
/// ` … and N more characters … `, or, without room for that, its start and `…`.
fn shorten(text: &str, max: usize) -> String {
    const ELLIPSIS: &str = "…";
    // Bytes kept at each end, at least, around the count.
    const MIN_END: usize = 8;
    if text.len() <= max {
        return text.to_string();
    }
    let gap = |n: usize| format!(" … and {n} more characters … ");
    // At its widest: fewer characters than the text has are left out.
    let widest = gap(text.chars().count()).len();
    if max < widest + 2 * MIN_END {
        if max < ELLIPSIS.len() {
            return String::new();
        }
        let end = floor_char_boundary(text, max - ELLIPSIS.len());
        return format!("{}{ELLIPSIS}", &text[..end]);
    }
    let room = max - widest;
    let head = floor_char_boundary(text, room - room / 2);
    let tail = ceil_char_boundary(text, text.len() - room / 2);
    let left_out = text[head..tail].chars().count();
    format!("{}{}{}", &text[..head], gap(left_out), &text[tail..])
}

/// The last char boundary of `s` at or before byte `i`.
fn floor_char_boundary(s: &str, i: usize) -> usize {
    (0..=i.min(s.len()))
        .rev()
        .find(|&b| s.is_char_boundary(b))
        .unwrap_or(0)
}

/// The first char boundary of `s` at or after byte `i`.
fn ceil_char_boundary(s: &str, i: usize) -> usize {
    (i.min(s.len())..=s.len())
        .find(|&b| s.is_char_boundary(b))
        .unwrap_or(s.len())
}

fn load_pending(dir: &DataDir) -> Pending {
    match statefile::load::<Pending>(dir, PENDING_FILE) {
        Loaded::Valid(p) => p,
        Loaded::Missing | Loaded::Tampered => Pending::default(),
    }
}

fn code_hash(code: &Nonce, id: &PendingId, salt: &[u8]) -> String {
    let digest = Sha256::new()
        .chain_update(code.as_str().as_bytes())
        .chain_update([0u8])
        .chain_update(id.as_str().as_bytes())
        .chain_update([0u8])
        .chain_update(salt)
        .finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn is_nonce(s: &str) -> bool {
    s.len() == NONCE_DIGITS && s.bytes().all(|b| b.is_ascii_digit())
}

/// The clock an entry's TTL runs on: its announcement, else its creation.
fn clock(e: &Entry) -> u64 {
    e.announced_at.unwrap_or(e.created_at)
}

/// How long an entry is kept on its [`clock`].
fn kept_for(e: &Entry) -> u64 {
    if e.announced_at.is_none() && e.payload[MADE_BY] == A_HOOK {
        WAIT_SECS
    } else {
        TTL_SECS
    }
}

/// Older than [`kept_for`] at `now`.
fn is_expired(e: &Entry, now: u64) -> bool {
    now.saturating_sub(clock(e)) > kept_for(e)
}

/// Confirmable at `now`: announced, not expired, not stamped in the future.
fn is_live(e: &Entry, now: u64) -> bool {
    e.announced_at
        .is_some_and(|at| at <= now && now - at <= TTL_SECS)
}

fn random_bytes<const N: usize>() -> Result<[u8; N], EngineError> {
    let mut buf = [0u8; N];
    rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut buf)
        .map_err(|e| Error::Other(format!("OS random source: {e}")))?;
    Ok(buf)
}

/// `r` + 6 hex digits.
fn random_id() -> Result<PendingId, EngineError> {
    let b = random_bytes::<3>()?;
    Ok(PendingId(format!("r{:02x}{:02x}{:02x}", b[0], b[1], b[2])))
}

/// A uniform 8-digit code from the OS CSPRNG (rejection sampling, no modulo bias).
fn random_nonce() -> Result<Nonce, EngineError> {
    const SPACE: u32 = 100_000_000;
    // Largest multiple of SPACE that fits in a u32.
    const LIMIT: u32 = (u32::MAX / SPACE) * SPACE;
    loop {
        let n = u32::from_le_bytes(random_bytes::<4>()?);
        if n < LIMIT {
            return Ok(Nonce(format!(
                "{:0width$}",
                n % SPACE,
                width = NONCE_DIGITS
            )));
        }
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    fn tmp_data(tag: &str) -> DataDir {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        DataDir {
            path: std::env::temp_dir().join(format!(
                "safe_ai_skill_confirm_{tag}_{}_{nanos}",
                std::process::id()
            )),
            trusted: true,
        }
    }

    fn grant_id(dir: &DataDir) -> PendingId {
        create_pending(
            dir,
            PendingKind::Grant,
            "transfer up to 1 SOL for 1h",
            json!({"scope": "transfer", "budget_sol": 1.0}),
        )
        .unwrap()
    }

    /// Create an entry and announce it, returning the code the user would see.
    pub(crate) fn announced(dir: &DataDir, kind: PendingKind, payload: Value) -> Nonce {
        let id = create_pending(dir, kind, "summary", payload).unwrap();
        announce_pending(dir, now_secs())
            .into_iter()
            .find(|a| a.id == id)
            .map(|a| a.code)
            .expect("announced")
    }

    fn grant(dir: &DataDir) -> Nonce {
        announced(
            dir,
            PendingKind::Grant,
            json!({"scope": "transfer", "budget_sol": 1.0}),
        )
    }

    fn confirm_line(n: &Nonce) -> String {
        format!("safe-ai-skill confirm {n}")
    }

    fn other_code(n: &Nonce) -> String {
        if n.as_str() == "00000000" {
            "00000001".into()
        } else {
            "00000000".into()
        }
    }

    #[test]
    fn create_makes_no_code_and_stores_no_code() {
        let dir = tmp_data("nocode");
        let id = grant_id(&dir);
        assert!(
            id.as_str().starts_with('r') && id.as_str().len() == 7,
            "{id}"
        );
        let text = std::fs::read_to_string(dir.path.join(PENDING_FILE)).unwrap();
        assert!(text.contains("\"code_hash\":null"), "{text}");
        // Unannounced: nothing confirms, whatever is typed.
        assert!(matches!(
            confirm_attempt(&dir, "safe-ai-skill confirm 12345678", now_secs()),
            Attempt::NotThisSession
        ));
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_request_is_shown_and_confirmed_only_in_its_session() {
        let dir = tmp_data("session-bind");
        // Made from a terminal (no session): the first session to announce it takes it.
        let id =
            create_pending(&dir, PendingKind::Tier, "tier off", serde_json::json!({})).unwrap();
        let now = now_secs();
        assert!(
            !has_unannounced(&dir, now, ""),
            "no session id, no announcement"
        );
        assert!(announce_pending_for(&dir, now, "").is_empty());
        let shown = announce_pending_for(&dir, now, "session-a");
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].id, id);
        let line = format!("safe-ai-skill confirm {}", shown[0].code.as_str());
        // Another session (a nested `claude -p` has its own id) sees nothing and cannot use
        // the code, and its attempts are not counted toward the lockout.
        assert!(!has_unannounced(&dir, now, "session-b"));
        assert!(announce_pending_for(&dir, now, "session-b").is_empty());
        for _ in 0..(MAX_FAILURES + 1) {
            assert!(matches!(
                confirm_attempt_for(&dir, &line, now, "session-b"),
                Attempt::NotThisSession
            ));
        }
        // The owning session confirms.
        assert!(matches!(
            confirm_attempt_for(&dir, &line, now, "session-a"),
            Attempt::Confirmed(_)
        ));
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_request_bound_at_creation_is_never_shown_elsewhere() {
        let dir = tmp_data("session-created");
        create_pending(&dir, PendingKind::Tier, "tier off", serde_json::json!({})).unwrap();
        let now = now_secs();
        // Bind as the CLI does when run from a session's Bash tool.
        {
            let _lock = FileLock::acquire(&dir.path, LOCK_FILE).unwrap();
            let mut p = load_pending(&dir);
            p.entries[0].session = Some("session-a".into());
            statefile::store(&dir, PENDING_FILE, &p).unwrap();
        }
        assert!(announce_pending_for(&dir, now, "session-b").is_empty());
        let shown = announce_pending_for(&dir, now, "session-a");
        assert_eq!(shown.len(), 1);
        // A lockout in its own session cancels only its own requests.
        create_pending(&dir, PendingKind::Tier, "other", serde_json::json!({})).unwrap();
        // A fresh clock: the new entry may be stamped a second after `now`.
        let now = now_secs();
        assert_eq!(announce_pending_for(&dir, now, "session-c").len(), 1);
        for _ in 0..MAX_FAILURES {
            confirm_attempt_for(&dir, "safe-ai-skill confirm 00000000", now, "session-a");
        }
        let left = load_pending(&dir);
        assert_eq!(left.entries.len(), 1);
        assert_eq!(left.entries[0].session.as_deref(), Some("session-c"));
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn announce_stores_only_a_hash_and_announces_once() {
        let dir = tmp_data("hash");
        grant_id(&dir);
        let first = announce_pending(&dir, now_secs());
        assert_eq!(first.len(), 1);
        let code = first[0].code.clone();
        assert!(is_nonce(code.as_str()));
        let text = std::fs::read_to_string(dir.path.join(PENDING_FILE)).unwrap();
        assert!(!text.contains(code.as_str()), "{text}");
        assert!(announce_pending(&dir, now_secs()).is_empty());
        let msg = announcement_message(&first).unwrap();
        assert!(msg.contains(code.as_str()) && msg.contains(first[0].id.as_str()));
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    /// A grant summary as long as `allow --to` with `n` addresses makes it.
    fn long_grant_summary(n: usize) -> String {
        let to = vec!["9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"; n].join(", ");
        format!(
            "grant transfer for 30m: at most 1 SOL per tx, 5 SOL budget, programs any; \
             destinations {to} (danger)"
        )
    }

    #[test]
    fn a_full_announcement_stays_bounded_with_every_code_up_front() {
        let dir = tmp_data("cap-announce");
        for _ in 0..MAX_PENDING {
            create_pending(
                &dir,
                PendingKind::Grant,
                &long_grant_summary(200),
                json!(null),
            )
            .unwrap();
        }
        let shown = announce_pending(&dir, now_secs());
        assert_eq!(shown.len(), MAX_PENDING);
        let msg = announcement_message(&shown).unwrap();
        // Claude Code moves a hook message over 10,000 characters to a file and previews 2 KB.
        assert!(
            msg.chars().count() < 10_000,
            "{} characters",
            msg.chars().count()
        );
        assert!(msg.len() <= MAX_ANNOUNCEMENT_BYTES, "{msg}");
        let preview: String = msg.chars().take(2_000).collect();
        for a in &shown {
            let line = format!("{}: `safe-ai-skill confirm {}`", a.id, a.code);
            assert!(
                preview.contains(&line),
                "{line} is not in the first 2,000 characters"
            );
            assert!(
                msg.contains(&format!("\n - {}: grant transfer", a.id)),
                "{msg}"
            );
        }
        assert!(
            msg.contains("`safe-ai-skill status` lists them in full"),
            "{msg}"
        );
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_long_summary_keeps_its_start_and_end() {
        let summary = long_grant_summary(400);
        let one = [Announcement {
            id: PendingId("r0a1b2c".into()),
            kind: PendingKind::Grant,
            summary: summary.clone(),
            code: Nonce("12345678".into()),
        }];
        let msg = announcement_message(&one).unwrap();
        assert!(msg.len() <= MAX_ANNOUNCEMENT_BYTES, "{}", msg.len());
        assert!(
            msg.starts_with("safe-ai-skill confirmation code (shown only to you;")
                && msg.contains("\n - r0a1b2c: `safe-ai-skill confirm 12345678`\nWhat it does"),
            "{msg}"
        );
        let detail = msg.rsplit("\n - r0a1b2c: ").next().unwrap();
        assert!(
            detail.starts_with("grant transfer for 30m: at most 1 SOL"),
            "{detail}"
        );
        assert!(detail.ends_with("PusVFin (danger)"), "{detail}");
        let kept = detail.split(" … and ").next().unwrap().len()
            + detail.rsplit(" more characters … ").next().unwrap().len();
        let left_out: usize = detail
            .split(" … and ")
            .nth(1)
            .and_then(|r| r.split(' ').next())
            .and_then(|n| n.parse().ok())
            .unwrap();
        assert_eq!(kept + left_out, summary.len(), "{detail}");
        // A short one is shown whole, under the plain heading.
        let short = [Announcement {
            summary: "tier off for all projects".into(),
            ..one[0].clone()
        }];
        assert!(announcement_message(&short)
            .unwrap()
            .ends_with("\nWhat it does:\n - r0a1b2c: tier off for all projects"));
    }

    #[test]
    fn codes_lead_a_long_message_that_stays_bounded() {
        let code = Announcement {
            id: PendingId("r0a1b2c".into()),
            kind: PendingKind::Tier,
            summary: "tier off for all projects".into(),
            code: Nonce("12345678".into()),
        };
        let codes = announcement_message(&[code]).unwrap();
        let outcome = format!(
            "safe-ai-skill: you confirmed: {}.",
            long_grant_summary(1_000)
        );
        let msg = announcement_first(&codes, &outcome);
        assert!(msg.len() <= MAX_CODE_MESSAGE_BYTES, "{}", msg.len());
        assert!(msg.starts_with(&format!("{codes}\nsafe-ai-skill: you confirmed: grant")));
        assert!(msg.ends_with("PusVFin (danger)."), "{msg}");
        assert!(msg.contains(" more characters … "), "{msg}");
        // Short enough: both whole.
        assert_eq!(
            announcement_first(&codes, "short"),
            format!("{codes}\nshort")
        );
        assert_eq!(announcement_first(&codes, ""), codes);
    }

    #[test]
    fn shorten_stays_within_its_bytes_on_char_boundaries() {
        let text = "é…x".repeat(500);
        for max in [0, 1, 2, 3, 5, 20, 40, 41, 100, 1_000, text.len() - 1] {
            let out = shorten(&text, max);
            assert!(out.len() <= max, "{max}: {out}");
        }
        assert_eq!(shorten(&text, text.len()), text);
        assert_eq!(shorten("abcdefgh", 4), "a…");
        assert_eq!(fair_shares(&[10, 500, 30], 300), vec![10, 260, 30]);
        assert_eq!(fair_shares(&[500, 500], 300), vec![150, 150]);
    }

    #[test]
    fn announce_without_pending_creates_nothing() {
        let dir = tmp_data("noannounce");
        assert!(announce_pending(&dir, 1).is_empty());
        assert!(!dir.path.exists());
    }

    #[test]
    fn confirm_returns_the_entry_once() {
        let dir = tmp_data("once");
        let n = grant(&dir);
        let got = confirm_from_prompt(&dir, &confirm_line(&n), now_secs()).unwrap();
        assert_eq!(got.kind, PendingKind::Grant);
        assert_eq!(got.payload, json!({"scope": "transfer", "budget_sol": 1.0}));
        assert_eq!(
            confirm_from_prompt(&dir, &confirm_line(&n), now_secs()),
            None
        );
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn code_expires_after_ttl_from_announcement() {
        let dir = tmp_data("ttl");
        let n = grant(&dir);
        let late = now_secs() + TTL_SECS + 2;
        assert_eq!(confirm_from_prompt(&dir, &confirm_line(&n), late), None);
        assert_eq!(
            confirm_from_prompt(&dir, &confirm_line(&n), now_secs()),
            None
        );
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_hooks_request_waits_for_the_user_and_its_code_does_not() {
        let dir = tmp_data("waits");
        create_pending(
            &dir,
            PendingKind::Firewall,
            "lower",
            json!({MADE_BY: A_HOOK}),
        )
        .unwrap();
        create_pending(&dir, PendingKind::Firewall, "asked", json!({})).unwrap();
        let later = now_secs() + TTL_SECS + 2;
        let shown = announce_pending(&dir, later);
        assert_eq!(shown.len(), 1, "{shown:?}");
        assert_eq!(shown[0].summary, "lower");
        let line = confirm_line(&shown[0].code);
        assert_eq!(confirm_from_prompt(&dir, &line, later + TTL_SECS + 2), None);
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn three_wrong_codes_cancel_everything() {
        let dir = tmp_data("lockout");
        let a = grant(&dir);
        let b = grant(&dir);
        let now = now_secs();
        let wrong = format!("safe-ai-skill confirm {}", other_code(&a));
        assert_eq!(
            confirm_attempt(&dir, &wrong, now),
            Attempt::Wrong { remaining: 2 }
        );
        assert_eq!(
            confirm_attempt(&dir, "safe-ai-skill confirm nope", now),
            Attempt::Wrong { remaining: 1 }
        );
        assert_eq!(confirm_attempt(&dir, &wrong, now), Attempt::LockedOut);
        for n in [&a, &b] {
            assert_eq!(confirm_from_prompt(&dir, &confirm_line(n), now), None);
        }
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_right_code_resets_the_failure_count() {
        let dir = tmp_data("reset");
        let a = grant(&dir);
        let b = grant(&dir);
        let now = now_secs();
        let wrong = format!("safe-ai-skill confirm {}", other_code(&a));
        confirm_attempt(&dir, &wrong, now);
        confirm_attempt(&dir, &wrong, now);
        assert!(confirm_from_prompt(&dir, &confirm_line(&a), now).is_some());
        assert_eq!(
            confirm_attempt(&dir, &wrong, now),
            Attempt::Wrong { remaining: 2 }
        );
        assert!(confirm_from_prompt(&dir, &confirm_line(&b), now).is_some());
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn prompt_forms_share_one_whitespace_rule() {
        assert_eq!(classify("deploy it"), PromptForm::NotAConfirm);
        assert_eq!(
            classify("safe-ai-skill confirmation?"),
            PromptForm::NotAConfirm
        );
        assert_eq!(
            classify("please safe-ai-skill confirm 1"),
            PromptForm::NotAConfirm
        );
        assert_eq!(
            classify("  safe-ai-skill\tconfirm   12345678 \n"),
            PromptForm::Line("12345678")
        );
        assert_eq!(classify("safe-ai-skill confirm"), PromptForm::Line(""));
        assert_eq!(classify("safe-ai-skill confirm 1 2"), PromptForm::Line(""));
        assert_eq!(
            classify("look:\nsafe-ai-skill confirm 12345678"),
            PromptForm::Embedded
        );
    }

    #[test]
    fn embedded_lines_are_not_counted_or_consumed() {
        let dir = tmp_data("embedded");
        let n = grant(&dir);
        let now = now_secs();
        for _ in 0..5 {
            assert_eq!(
                confirm_attempt(&dir, &format!("ok\n{}\nthanks", confirm_line(&n)), now),
                Attempt::Embedded
            );
        }
        assert!(confirm_from_prompt(&dir, &confirm_line(&n), now).is_some());
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn near_misses_do_not_confirm() {
        let dir = tmp_data("exact");
        let n = grant(&dir);
        let now = now_secs();
        for prompt in [
            format!("safe-ai-skill confirm {n}0"),
            format!("safe-ai-skill confirm `{n}`"),
            format!("safe-ai-skill confirm {n} now"),
        ] {
            assert_eq!(confirm_from_prompt(&dir, &prompt, now), None, "{prompt:?}");
        }
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn tampered_or_hand_written_pending_confirms_nothing() {
        let dir = tmp_data("tampered");
        let n = grant(&dir);
        let p = dir.path.join(PENDING_FILE);
        let mut v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        v["body"]["entries"][0]["summary"] = "something else".into();
        std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
        assert_eq!(
            confirm_from_prompt(&dir, &confirm_line(&n), now_secs()),
            None
        );
        let _ = std::fs::remove_dir_all(&dir.path);

        let forged = tmp_data("forged");
        std::fs::create_dir_all(&forged.path).unwrap();
        std::fs::write(
            forged.path.join(PENDING_FILE),
            r#"{"entries":[{"id":"r000000","kind":"grant","summary":"s","payload":{},"created_at":0,"announced_at":0,"code_hash":null}],"failures":0}"#,
        )
        .unwrap();
        assert_eq!(
            confirm_from_prompt(&forged, "safe-ai-skill confirm 12345678", 1),
            None
        );
        let _ = std::fs::remove_dir_all(&forged.path);
    }

    #[test]
    fn code_is_only_read_from_the_user_prompt_submit_prompt() {
        let line = "safe-ai-skill confirm 12345678";
        for event in [
            "PreToolUse",
            "PostToolUse",
            "SessionStart",
            "UserPromptExpansion",
        ] {
            let other =
                HookInput::parse(&json!({ "hook_event_name": event, "prompt": line }).to_string());
            assert_eq!(user_prompt(&other), None, "{event}");
        }
        assert_eq!(
            user_prompt(&HookInput::parse(&json!({ "prompt": line }).to_string())),
            None
        );
        let real = HookInput::parse(
            &json!({ "hook_event_name": "UserPromptSubmit", "prompt": line }).to_string(),
        );
        assert_eq!(user_prompt(&real), Some(line));
    }

    #[test]
    fn pending_entries_are_capped_dropping_the_oldest() {
        let dir = tmp_data("cap");
        let ids: Vec<PendingId> = (0..MAX_PENDING + 8).map(|_| grant_id(&dir)).collect();
        let shown: Vec<PendingId> = announce_pending(&dir, now_secs())
            .into_iter()
            .map(|a| a.id)
            .collect();
        assert_eq!(shown, ids[8..].to_vec());
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn concurrent_creates_lose_no_entry() {
        let dir = tmp_data("concurrent");
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let dir = dir.clone();
                // Each create fsyncs under the lock; under a loaded parallel test run the lock
                // wait can lapse, which is not what this test is about: retry on busy, for at
                // most a minute so a lock that is never released fails instead of hanging.
                let give_up = std::time::Instant::now() + std::time::Duration::from_secs(60);
                let create = move || loop {
                    match create_pending(&dir, PendingKind::Grant, "s", json!(null)) {
                        Ok(n) => break n,
                        Err(e)
                            if e.to_string().contains("busy")
                                && std::time::Instant::now() < give_up =>
                        {
                            continue
                        }
                        Err(e) => panic!("{e}"),
                    }
                };
                std::thread::spawn(move || (0..4).map(|_| create()).collect::<Vec<_>>())
            })
            .collect();
        let mut ids: Vec<PendingId> = handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect();
        assert_eq!(ids.len(), MAX_PENDING);
        let mut shown: Vec<PendingId> = announce_pending(&dir, now_secs())
            .into_iter()
            .map(|a| a.id)
            .collect();
        ids.sort_by(|a, b| a.0.cmp(&b.0));
        shown.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(ids, shown);
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[cfg(unix)]
    #[test]
    fn fifo_lock_is_refused_without_hanging() {
        let dir = tmp_data("lockfifo");
        let n = grant(&dir);
        std::fs::remove_file(dir.path.join(LOCK_FILE)).unwrap();
        crate::statefile::tests::mkfifo(&dir.path.join(LOCK_FILE));
        assert!(create_pending(&dir, PendingKind::Mode, "m", json!(null)).is_err());
        assert_eq!(
            confirm_from_prompt(&dir, &confirm_line(&n), now_secs()),
            None
        );
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_session_at_off_takes_only_a_change_to_its_own_projects_tier() {
        let own = "/work/q";
        let tier = |project: Value| json!({"project": project, "tier": "off", "env_read": null, "clear": false});
        let firewall = json!({"tier": "off", "projects": [own], "cwd": own,
                              "settings": "/work/q/.claude/settings.local.json"});
        let cases = [
            (PendingKind::Tier, tier(json!(own)), true),
            (
                PendingKind::Tier,
                json!({"project": own, "tier": null, "env_read": "tier", "clear": false}),
                true,
            ),
            (PendingKind::Tier, tier(Value::Null), false),
            (PendingKind::Tier, tier(json!("/work/s")), false),
            (PendingKind::Mode, json!({"profile": "autopilot"}), false),
            (
                PendingKind::Grant,
                json!({"scope": "transfer", "budget_sol": 1.0}),
                false,
            ),
            (
                PendingKind::Trust,
                json!({"dir": "/work/q/.claude/skills/x"}),
                false,
            ),
            (PendingKind::Approve, json!({"name": "x"}), false),
            (PendingKind::Firewall, firewall, false),
        ];
        for (kind, payload, taken) in cases {
            let dir = tmp_data("reach");
            let line = confirm_line(&announced(&dir, kind, payload.clone()));
            let at_off =
                confirm_attempt_within(&dir, &line, now_secs(), TEST_SESSION, Reach::Project(own));
            match at_off {
                Attempt::Confirmed(c) if taken => assert_eq!(c.payload, payload),
                Attempt::Beyond { summary } if !taken => {
                    assert_eq!(summary, "summary");
                    // Nothing consumed, nothing counted: the same code takes it where every
                    // request is in reach.
                    let all =
                        confirm_attempt_within(&dir, &line, now_secs(), TEST_SESSION, Reach::All);
                    assert!(matches!(all, Attempt::Confirmed(_)), "{kind:?}: {all:?}");
                }
                other => panic!("{kind:?} {payload}: {other:?}"),
            }
            let _ = std::fs::remove_dir_all(&dir.path);
        }
        // A wrong code still counts toward the lockout at Off.
        let dir = tmp_data("reach-wrong");
        let n = announced(&dir, PendingKind::Tier, tier(Value::Null));
        let wrong = format!("safe-ai-skill confirm {}", other_code(&n));
        let attempt =
            confirm_attempt_within(&dir, &wrong, now_secs(), TEST_SESSION, Reach::Project(own));
        assert_eq!(attempt, Attempt::Wrong { remaining: 2 });
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn several_pending_entries_are_independent() {
        let dir = tmp_data("several");
        let a = grant(&dir);
        let b = announced(&dir, PendingKind::Mode, json!("autopilot"));
        assert_ne!(a, b);
        let now = now_secs();
        assert_eq!(
            confirm_from_prompt(&dir, &confirm_line(&b), now).map(|c| c.kind),
            Some(PendingKind::Mode)
        );
        assert_eq!(
            confirm_from_prompt(&dir, &confirm_line(&a), now).map(|c| c.kind),
            Some(PendingKind::Grant)
        );
        let _ = std::fs::remove_dir_all(&dir.path);
    }
}
