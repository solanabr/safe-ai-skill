//! What the firewall refused, told to the person once.
//!
//! A deny's reason goes to Claude. What the person sees of it depends on where the refusal
//! happened (hooks reference, and headless runs of Claude Code 2.1.330):
//! - a PreToolUse deny in the main conversation: the call's error line, and a hook
//!   `systemMessage` ("PreToolUse:Bash says: …");
//! - a deny inside a subagent or a background agent: nothing. Claude Code shows no
//!   `systemMessage` of a hook that runs there;
//! - a `PermissionRequest` deny: the call's error line only, its `systemMessage` is not shown;
//! - a `ConfigChange` block: nothing at all ("a blocked change surfaces no message");
//! - a headless run (`claude -p`): only what Claude writes. `stream-json` output also carries
//!   the main conversation's `systemMessage`s.
//!
//! So every refusal is recorded here ([`record`]), and the next hook whose message the person
//! sees says it ([`take`]): the deny itself in the main conversation, `pending-notice` after a
//! Bash call or when a subagent returns, `prompt-guard` at the next prompt (a background agent
//! reporting back is one), `verify session` when a session starts. Several are said in one
//! message, each once. A call refused again within [`REPEAT_SECS`], or by a second gate, is not
//! said again.
//!
//! A headless run's refusals are said in its own output and again in the next interactive
//! session that uses this data dir: nobody may have read the run's output. So are those of a
//! session that ended before they were said ([`session_over`]).
//!
//! Nothing is stored in an untrusted data dir, whose files prove nothing: a deny in the main
//! conversation is then said on its own, and one elsewhere is not said. What a refusal names
//! is cut short and passed through the output scrubber before it is stored.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::datadir::DataDir;
use crate::statefile::{self, FileLock, Loaded};

const FILE: &str = "refusals.json";
const LOCK_FILE: &str = "refusals.lock";

/// Seconds within which the same call refused again in a session is not said again.
pub const REPEAT_SECS: u64 = 600;

/// Seconds a refusal waits for someone to see it.
const KEEP_SECS: u64 = 7 * 86_400;

/// Most refusals kept; the oldest go first.
const MAX_ENTRIES: usize = 200;

/// Refusals listed in one message; the rest are counted.
const MAX_LINES: usize = 5;

/// Characters kept of what was refused.
const WHAT_CHARS: usize = 100;

/// Characters kept of why.
const WHY_CHARS: usize = 160;

/// Characters kept of a path, from its end.
const PATH_CHARS: usize = 60;

/// What kind of thing was refused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Origin {
    /// A tool call (PreToolUse deny).
    #[default]
    Call,
    /// A tool call at its permission request (`PermissionRequest` deny).
    Permission,
    /// A settings change (`ConfigChange` block).
    Settings,
}

/// A short fingerprint of the complete request, independent of the wording shown to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestKey(String);

impl RequestKey {
    /// This build's serde_json maps have sorted keys at every depth. Preserve array
    /// order and distinguish an absent input from explicit JSON null.
    pub fn for_call(origin: Origin, tool: &str, input: Option<&Value>) -> Self {
        Self::digest(&(origin, tool, input.is_some(), input))
    }

    /// For an event described by text alone, use the full text before shortening it.
    pub fn for_text(origin: Origin, text: &str) -> Self {
        Self::digest(&(origin, text))
    }

    fn digest(parts: &impl Serialize) -> Self {
        let key = serde_json::to_vec(parts)
            .map(|bytes| crate::audit::sha256_hex(&bytes)[..32].to_string())
            .unwrap_or_default();
        Self(key)
    }
}

/// One refusal, as a hook saw it.
#[derive(Debug, Clone)]
pub struct Refusal<'a> {
    /// The Claude Code session.
    pub session: &'a str,
    /// The tool call (`tool_use_id`), when known: two gates refusing one call are one refusal.
    pub call: Option<&'a str>,
    /// Whether a subagent (or a background agent) made the call.
    pub subagent: bool,
    /// What was refused.
    pub origin: Origin,
    /// Whether the session is headless.
    pub headless: bool,
    /// The session's working directory.
    pub project: &'a Path,
    /// What was refused, phrased ([`phrase_call`]).
    pub what: String,
    /// Why, shortened ([`short_reason`]).
    pub why: String,
}

/// Who is about to be told.
#[derive(Debug, Clone)]
pub struct Viewer<'a> {
    /// The session whose hook speaks.
    pub session: &'a str,
    /// Whether a person is there: a headless run's own output is no proof anyone reads it.
    pub interactive: bool,
    /// The session's working directory.
    pub here: &'a Path,
    /// The audit log, named when the message tells of a refusal the person did not watch.
    pub log: Option<&'a Path>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Entry {
    /// Unix seconds of the last time it was refused.
    at: u64,
    session: String,
    #[serde(default)]
    call: String,
    #[serde(default)]
    subagent: bool,
    #[serde(default)]
    origin: Origin,
    #[serde(default)]
    headless: bool,
    #[serde(default)]
    project: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    key: String,
    what: String,
    why: String,
    #[serde(default = "one")]
    count: u32,
    /// Said in its own session.
    #[serde(default)]
    told: bool,
    /// Waits for the next interactive session.
    #[serde(default)]
    later: bool,
}

fn one() -> u32 {
    1
}

impl Entry {
    /// Whether `viewer` should be told of it now.
    fn is_for(&self, viewer: &Viewer<'_>) -> bool {
        let own = self.session == viewer.session;
        (own && !self.told) || (viewer.interactive && self.later)
    }

    /// Whether the person may not have watched it happen: not a deny in the conversation
    /// they are looking at.
    fn unwatched(&self, viewer: &Viewer<'_>) -> bool {
        self.session != viewer.session || self.subagent || self.origin != Origin::Call
    }

    /// One line: what, where, how often, why.
    fn line(&self, viewer: &Viewer<'_>, now: u64) -> String {
        let own = self.session == viewer.session;
        let place = match (self.subagent, own, self.headless) {
            (true, true, _) => Some("in a subagent"),
            (true, false, true) => Some("in a subagent of a headless run"),
            (true, false, false) => Some("in a subagent of an earlier session"),
            (false, false, true) => Some("in a headless run"),
            (false, false, false) => Some("in an earlier session"),
            (false, true, _) => None,
        };
        let mut out = match self.origin {
            Origin::Settings => self.why.clone(),
            _ => format!("refused {}", self.what),
        };
        if let Some(place) = place {
            out.push(' ');
            out.push_str(place);
            if !own {
                if self.project != viewer.here.to_string_lossy() && !self.project.is_empty() {
                    out.push_str(&format!(" in {}", self.project));
                }
                let secs = now.saturating_sub(self.at);
                if secs >= 120 {
                    out.push_str(&format!(", {} ago", ago(secs)));
                }
            }
        }
        if self.count > 1 {
            out.push_str(&format!(", {} times", self.count));
        }
        if self.origin != Origin::Settings {
            out.push_str(": ");
            out.push_str(&self.why);
        }
        out
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Waiting {
    #[serde(default)]
    refusals: Vec<Entry>,
}

/// Record `refusal`. `false` when it could not be stored (an untrusted or unresolved data dir,
/// no session, a lock or write that failed): the caller then says it right away or not at all.
pub fn record(dir: &DataDir, refusal: &Refusal<'_>, now: u64) -> bool {
    record_keyed(dir, refusal, RequestKey(String::new()), now)
}

/// Record a denial keyed by its full input. Older entries have just a description.
pub fn record_keyed(dir: &DataDir, refusal: &Refusal<'_>, key: RequestKey, now: u64) -> bool {
    if refusal.session.is_empty() || !dir.trusted || dir.is_unresolved() {
        return false;
    }
    let call = refusal.call.unwrap_or("");
    let mut stored = false;
    let changed = change(dir, now, |entries| {
        let same = entries.iter_mut().find(|e| {
            e.session == refusal.session
                && e.origin == refusal.origin
                && now.saturating_sub(e.at) <= REPEAT_SECS
                && if e.key.is_empty() || key.0.is_empty() {
                    e.what == refusal.what
                } else {
                    e.key == key.0
                }
        });
        if let Some(e) = same {
            // Bind a legacy description to its first known input. It must not
            // also suppress a different request with the same description.
            if e.key.is_empty() {
                e.key = key.0;
            }
            // A second gate on one call is still a single refusal.
            if call.is_empty() || e.call != call {
                e.at = now;
                if !e.told {
                    e.call = call.to_string();
                    e.count = e.count.saturating_add(1);
                }
            }
        } else {
            entries.push(Entry {
                at: now,
                session: refusal.session.to_string(),
                call: call.to_string(),
                subagent: refusal.subagent,
                origin: refusal.origin,
                headless: refusal.headless,
                project: refusal.project.to_string_lossy().into_owned(),
                key: key.0,
                what: refusal.what.clone(),
                why: refusal.why.clone(),
                count: 1,
                told: false,
                later: refusal.headless,
            });
        }
        stored = true;
    });
    changed && stored
}

/// The message for `viewer`, of everything that waits for it, oldest first; each is told once.
/// `None` when nothing waits.
pub fn take(dir: &DataDir, viewer: &Viewer<'_>, now: u64) -> Option<String> {
    if !waits(dir, |e| e.is_for(viewer)) {
        return None;
    }
    let mut shown: Vec<Entry> = Vec::new();
    change(dir, now, |entries| {
        for e in entries.iter_mut().filter(|e| e.is_for(viewer)) {
            shown.push(e.clone());
            e.told = true;
            if viewer.interactive {
                e.later = false;
            }
        }
    });
    message(&shown, viewer, now)
}

/// Whether anything at all waits: asked before the rest is looked up, by hooks that run after
/// every Bash call.
pub fn any_waiting(dir: &DataDir) -> bool {
    waits(dir, |e| !e.told || e.later)
}

/// `session` is over: what it did not say waits for the next interactive session.
pub fn session_over(dir: &DataDir, session: &str, now: u64) {
    let untold = |e: &Entry| e.session == session && !e.told;
    if session.is_empty() || !waits(dir, untold) {
        return;
    }
    change(dir, now, |entries| {
        for e in entries.iter_mut().filter(|e| untold(e)) {
            e.later = true;
        }
    });
}

/// What the person is told of a refusal that could not be recorded.
pub fn said_now(refusal: &Refusal<'_>) -> String {
    format!(
        "safe-ai-skill refused {}: {}.",
        refusal.what,
        refusal.why.trim_end_matches('.')
    )
}

/// The message for `shown`: one sentence for one refusal, else a count and one line each.
fn message(shown: &[Entry], viewer: &Viewer<'_>, now: u64) -> Option<String> {
    let first = shown.first()?;
    let details = viewer
        .log
        .filter(|_| shown.iter().any(|e| e.unwatched(viewer)))
        .map(|log| log.display().to_string());
    if shown.len() == 1 {
        let line = first.line(viewer, now);
        let mut out = format!("safe-ai-skill {}.", line.trim_end_matches('.'));
        if let Some(log) = details {
            out.push_str(&format!(" Details: {log}"));
        }
        return Some(out);
    }
    let mut out = format!("safe-ai-skill: {} refusals", shown.len());
    if let Some(log) = details {
        out.push_str(&format!(" (details: {log})"));
    }
    out.push(':');
    for e in shown.iter().take(MAX_LINES) {
        out.push_str("\n- ");
        out.push_str(&e.line(viewer, now));
    }
    if shown.len() > MAX_LINES {
        out.push_str(&format!("\n- and {} more", shown.len() - MAX_LINES));
    }
    Some(out)
}

/// What a tool call does, in a few words: `the command `…``, `reading `…``, `the MCP tool `…``.
pub fn phrase_call(tool: &str, input: Option<&Value>) -> String {
    let field = |k: &str| {
        input
            .and_then(|i| i.get(k))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(quoted)
    };
    let named = |verb: &str, value: Option<String>| match value {
        Some(v) => format!("{verb} {v}"),
        None => format!("a {tool} call"),
    };
    let path = |k: &str| {
        input
            .and_then(|i| i.get(k))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(|p| format!("`{}`", short_path(p)))
    };
    match tool {
        "Bash" => named("the command", field("command")),
        "Read" => named("reading", path("file_path").or_else(|| path("path"))),
        "Write" | "Edit" | "MultiEdit" => named("writing", path("file_path")),
        "NotebookEdit" => named("editing", path("notebook_path")),
        "Grep" | "Glob" => named("a search for", field("pattern")),
        "WebFetch" => named("fetching", field("url")),
        "Skill" => named("the skill", field("skill").or_else(|| field("name"))),
        t if t.starts_with("mcp__") => format!("the MCP tool {}", quoted(t)),
        "" => "a tool call".to_string(),
        t => format!("a {} call", quoted(t)),
    }
}

/// A deny reason cut to its first clause: no `safe-ai-skill` prefix, no remedy after `;` or
/// `. `, and for an ask a headless run turned into a deny, the ask and why nobody approved it.
pub fn short_reason(reason: &str) -> String {
    let reason = reason.trim();
    let (base, headless) = match reason.find(crate::headless::HEADLESS_SUFFIX) {
        Some(at) => (reason.get(..at).unwrap_or(reason), true),
        None => (reason, false),
    };
    let base = base
        .trim()
        .trim_start_matches("safe-ai-skill: ")
        .trim_start_matches("safe-ai-skill ");
    let mut clause = base;
    for stop in [". ", "; "] {
        if let Some(at) = clause.find(stop) {
            clause = clause.get(..at).unwrap_or(clause);
        }
    }
    let clause = clause
        .trim()
        .trim_end_matches('.')
        .trim_end_matches(" — approve to proceed")
        .trim();
    let mut out = clean(clause, WHY_CHARS);
    if headless {
        out.push_str(" (headless: nobody could approve it)");
    }
    out
}

/// `text` in backticks, one line, scrubbed and cut short.
fn quoted(text: &str) -> String {
    format!("`{}`", clean(text, WHAT_CHARS).replace('`', "'"))
}

/// A path on one line, scrubbed, and cut short from the front: its end names the file.
pub fn short_path(path: &str) -> String {
    let flat = clean(path, usize::MAX).replace('`', "'");
    let len = flat.chars().count();
    if len <= PATH_CHARS {
        return flat;
    }
    let tail: String = flat.chars().skip(len + 1 - PATH_CHARS).collect();
    format!("…{tail}")
}

/// `text` on one line, scrubbed of secret material and cut to `max` characters.
fn clean(text: &str, max: usize) -> String {
    let scrubbed = crate::redact::scrub(text).unwrap_or_else(|| text.to_string());
    one_line(&scrubbed, max)
}

/// `text` on one line, cut to `max` characters.
pub(crate) fn one_line(text: &str, max: usize) -> String {
    let flat: String = text
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if flat.chars().count() <= max {
        return flat;
    }
    let mut out: String = flat.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// A coarse age: `5 min`, `3 h`, `2 d`.
pub(crate) fn ago(secs: u64) -> String {
    match secs {
        s if s < 3_600 => format!("{} min", s / 60),
        s if s < 86_400 => format!("{} h", s / 3_600),
        s => format!("{} d", s / 86_400),
    }
}

/// Whether a refusal that `is_it` picks waits: asked before the lock is taken.
fn waits(dir: &DataDir, is_it: impl Fn(&Entry) -> bool) -> bool {
    dir.trusted
        && !dir.is_unresolved()
        && std::fs::symlink_metadata(dir.path.join(FILE)).is_ok()
        && load(dir).refusals.iter().any(is_it)
}

fn load(dir: &DataDir) -> Waiting {
    match statefile::load::<Waiting>(dir, FILE) {
        Loaded::Valid(waiting) => waiting,
        Loaded::Missing | Loaded::Tampered => Waiting::default(),
    }
}

/// Change the refusals that still count under the lock, and store them when that changed
/// something. `false` when the lock or the store failed.
fn change(dir: &DataDir, now: u64, with: impl FnOnce(&mut Vec<Entry>)) -> bool {
    if statefile::create_dir_private(&dir.path).is_err() {
        return false;
    }
    let Ok(_lock) = FileLock::acquire(&dir.path, LOCK_FILE) else {
        return false;
    };
    let before = load(dir);
    let mut waiting = before.clone();
    let entries = &mut waiting.refusals;
    entries.retain(|e| {
        let age = now.saturating_sub(e.at);
        age <= KEEP_SECS && (!e.told || e.later || age <= REPEAT_SECS)
    });
    with(entries);
    let extra = entries.len().saturating_sub(MAX_ENTRIES);
    entries.drain(..extra);
    waiting == before || statefile::store(dir, FILE, &waiting).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn world(name: &str) -> DataDir {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = format!("sas-refusals-{name}-{}-{nanos}", std::process::id());
        DataDir {
            path: std::env::temp_dir().join(name),
            trusted: true,
        }
    }

    const PROJ: &str = "/work/proj";

    fn refusal<'a>(session: &'a str, call: &'a str, what: &str) -> Refusal<'a> {
        Refusal {
            session,
            call: Some(call),
            subagent: false,
            origin: Origin::Call,
            headless: false,
            project: Path::new(PROJ),
            what: format!("the command `{what}`"),
            why: "Reading secret file is blocked".to_string(),
        }
    }

    fn viewer(session: &str) -> Viewer<'_> {
        Viewer {
            session,
            interactive: true,
            here: Path::new(PROJ),
            log: Some(Path::new("/data/audit.jsonl")),
        }
    }

    fn record_mcp(dir: &DataDir, call: &str, input: Value, now: u64) {
        let tool = "mcp__wallet__transfer";
        let refusal = Refusal {
            what: phrase_call(tool, Some(&input)),
            subagent: true,
            ..refusal("s", call, "")
        };
        let key = RequestKey::for_call(refusal.origin, tool, Some(&input));
        assert!(record_keyed(dir, &refusal, key, now));
    }

    #[test]
    fn equal_descriptions_keep_distinct_pending_requests() {
        let dir = world("distinct");
        let a = serde_json::json!({"args": {"amount":1, "to":"private-a"}});
        let b = serde_json::json!({"args": {"amount":2, "to":"private-b"}});
        record_mcp(&dir, "c1", a.clone(), 10);
        record_mcp(&dir, "c1", a, 10);
        record_mcp(
            &dir,
            "c2",
            serde_json::json!({"args":{"to":"private-a", "amount":1}}),
            11,
        );
        record_mcp(&dir, "c3", b, 12);
        let line = take(&dir, &viewer("s"), 13).unwrap();
        assert_eq!(line.matches("mcp__wallet__transfer").count(), 2, "{line}");
        assert_eq!(line.matches("2 times").count(), 1, "{line}");
        assert!(!line.contains("private-"));
        let stored = std::fs::read_to_string(dir.path.join(FILE)).unwrap();
        assert!(!stored.contains("private-"));
        std::fs::remove_dir_all(dir.path).unwrap();
    }

    #[test]
    fn a_different_request_is_told_during_the_repeat_window() {
        let dir = world("delivered");
        let a = serde_json::json!({"values":[1,2]});
        let b = serde_json::json!({"values":[2,1]});
        record_mcp(&dir, "c1", a.clone(), 10);
        assert!(take(&dir, &viewer("s"), 10).is_some());
        record_mcp(&dir, "c2", a, 20);
        assert_eq!(take(&dir, &viewer("s"), 20), None);
        record_mcp(&dir, "c3", b, 30);
        assert!(take(&dir, &viewer("s"), 30).is_some());

        // An older, description-only entry can match the first input, but
        // cannot then hide a second one differing after the visible prefix.
        let prefix = "x".repeat(WHAT_CHARS);
        let prior = refusal("s", "old", &prefix);
        assert!(record(&dir, &prior, 40));
        assert!(take(&dir, &viewer("s"), 40).is_some());
        for (suffix, expected) in [("a", false), ("b", true)] {
            let full = format!("{prefix}{suffix}");
            let key = RequestKey::for_text(Origin::Call, &full);
            assert_ne!(key, RequestKey::for_text(Origin::Settings, &full));
            assert!(record_keyed(&dir, &refusal("s", suffix, &prefix), key, 41));
            assert_eq!(take(&dir, &viewer("s"), 41).is_some(), expected);
        }
        std::fs::remove_dir_all(dir.path).unwrap();
    }

    #[test]
    fn a_refusal_in_the_main_conversation_is_told_once() {
        let dir = world("main");
        assert_eq!(take(&dir, &viewer("s"), 10), None);
        assert!(record(&dir, &refusal("s", "c1", "cat id.json"), 10));
        assert_eq!(
            take(&dir, &viewer("s"), 10).as_deref(),
            Some(
                "safe-ai-skill refused the command `cat id.json`: Reading secret file is blocked."
            )
        );
        assert_eq!(take(&dir, &viewer("s"), 11), None);
        assert!(!any_waiting(&dir));
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_subagent_refusal_waits_for_its_session() {
        let dir = world("sub");
        let sub = Refusal {
            subagent: true,
            ..refusal("s", "c1", "cat id.json")
        };
        assert!(record(&dir, &sub, 10));
        assert!(any_waiting(&dir));
        assert_eq!(take(&dir, &viewer("other"), 11), None);
        assert_eq!(
            take(&dir, &viewer("s"), 11).as_deref(),
            Some(
                "safe-ai-skill refused the command `cat id.json` in a subagent: Reading secret \
                 file is blocked. Details: /data/audit.jsonl"
            )
        );
        assert_eq!(take(&dir, &viewer("s"), 12), None);
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn several_refusals_are_one_message() {
        let dir = world("several");
        let sub = Refusal {
            subagent: true,
            ..refusal("s", "c1", "cat a.json")
        };
        record(&dir, &sub, 10);
        let settings = Refusal {
            origin: Origin::Settings,
            what: "/p/.claude/settings.local.json".to_string(),
            why: "blocked a settings change to `/p/.claude/settings.local.json` that sets \
                  disableAllHooks, which turns off protection"
                .to_string(),
            ..refusal("s", "", "")
        };
        record(&dir, &settings, 11);
        record(&dir, &refusal("s", "c3", "cat b.json"), 12);
        assert_eq!(
            take(&dir, &viewer("s"), 12).as_deref(),
            Some(
                "safe-ai-skill: 3 refusals (details: /data/audit.jsonl):\n\
                 - refused the command `cat a.json` in a subagent: Reading secret file is blocked\n\
                 - blocked a settings change to `/p/.claude/settings.local.json` that sets \
                 disableAllHooks, which turns off protection\n\
                 - refused the command `cat b.json`: Reading secret file is blocked"
            )
        );
        // Past the listed lines, the rest are counted.
        for n in 0..8 {
            record(
                &dir,
                &refusal("s", &n.to_string(), &format!("cat {n}.json")),
                20,
            );
        }
        let told = take(&dir, &viewer("s"), 20).unwrap();
        assert!(told.starts_with("safe-ai-skill: 8 refusals:\n"), "{told}");
        assert_eq!(told.lines().count(), 1 + MAX_LINES + 1, "{told}");
        assert!(told.ends_with("\n- and 3 more"), "{told}");
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn the_same_call_is_one_refusal() {
        let dir = world("repeat");
        // Two gates refuse one call: said once, not counted twice.
        record(&dir, &refusal("s", "c1", "cat id.json"), 10);
        record(&dir, &refusal("s", "c1", "cat id.json"), 10);
        let once = take(&dir, &viewer("s"), 10).unwrap();
        assert!(!once.contains("times"), "{once}");
        // Refused again soon after: not said again.
        record(&dir, &refusal("s", "c2", "cat id.json"), 100);
        assert_eq!(take(&dir, &viewer("s"), 100), None);
        // A subagent trying it again and again before anyone is told: counted.
        let sub = |call| Refusal {
            subagent: true,
            ..refusal("t", call, "cat id.json")
        };
        record(&dir, &sub("d1"), 10);
        record(&dir, &sub("d2"), 11);
        record(&dir, &sub("d3"), 12);
        let counted = take(&dir, &viewer("t"), 12).unwrap();
        assert!(counted.contains("in a subagent, 3 times: "), "{counted}");
        // Long after, it is news again.
        let later = 100 + REPEAT_SECS + 1;
        record(&dir, &refusal("s", "c3", "cat id.json"), later);
        assert!(take(&dir, &viewer("s"), later).is_some());
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_headless_run_is_told_in_its_output_and_in_the_next_session() {
        let dir = world("headless");
        let run = Refusal {
            headless: true,
            project: Path::new("/work/other"),
            ..refusal("h", "c1", "cat id.json")
        };
        record(&dir, &run, 1_000);
        let in_run = Viewer {
            interactive: false,
            ..viewer("h")
        };
        assert!(take(&dir, &in_run, 1_000).is_some());
        assert_eq!(take(&dir, &in_run, 1_001), None);
        // Another headless run is no one.
        let other_run = Viewer {
            interactive: false,
            ..viewer("h2")
        };
        assert_eq!(take(&dir, &other_run, 1_002), None);
        assert_eq!(
            take(&dir, &viewer("s"), 1_000 + 7_200).as_deref(),
            Some(
                "safe-ai-skill refused the command `cat id.json` in a headless run in \
                 /work/other, 2 h ago: Reading secret file is blocked. Details: \
                 /data/audit.jsonl"
            )
        );
        assert_eq!(take(&dir, &viewer("s2"), 1_000 + 7_201), None);
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn what_a_session_did_not_say_is_for_the_next_one() {
        let dir = world("over");
        let sub = |call, what| Refusal {
            subagent: true,
            ..refusal("s", call, what)
        };
        record(&dir, &sub("c1", "cat id.json"), 10);
        record(&dir, &refusal("s", "c2", "cat b.json"), 10);
        assert!(take(&dir, &viewer("s"), 10).is_some());
        record(&dir, &sub("c3", "cat c.json"), 11);
        session_over(&dir, "s", 12);
        assert_eq!(
            take(&dir, &viewer("n"), 12).as_deref(),
            Some(
                "safe-ai-skill refused the command `cat c.json` in a subagent of an earlier \
                 session: Reading secret file is blocked. Details: /data/audit.jsonl"
            )
        );
        assert_eq!(take(&dir, &viewer("n2"), 13), None);
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn nothing_is_kept_where_it_proves_nothing_or_too_long() {
        let dir = world("keep");
        let untrusted = DataDir {
            trusted: false,
            ..dir.clone()
        };
        assert!(!record(&untrusted, &refusal("s", "c1", "cat id.json"), 10));
        assert!(!record(&dir, &refusal("", "c1", "cat id.json"), 10));
        let unresolved = crate::datadir::unresolved();
        assert!(!record(&unresolved, &refusal("s", "c1", "x"), 10));
        assert_eq!(take(&untrusted, &viewer("s"), 10), None);
        // A refusal nobody sees does not wait for ever, nor do they pile up.
        let sub = Refusal {
            subagent: true,
            ..refusal("s", "c1", "x")
        };
        record(&dir, &sub, 10);
        assert_eq!(take(&dir, &viewer("s"), 11 + KEEP_SECS), None);
        record(&dir, &refusal("s", "first", "first"), 50);
        let mut full = load(&dir);
        let first = full.refusals[0].clone();
        full.refusals = (0..MAX_ENTRIES)
            .map(|n| Entry {
                what: n.to_string(),
                ..first.clone()
            })
            .collect();
        statefile::store(&dir, FILE, &full).unwrap();
        record(&dir, &refusal("s", "last", "last"), 51);
        let kept = load(&dir).refusals;
        assert_eq!(kept.len(), MAX_ENTRIES);
        assert_eq!(kept[0].what, "1", "the oldest went");
        assert_eq!(kept[MAX_ENTRIES - 1].what, "the command `last`");
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_call_is_phrased_in_a_few_words() {
        let bash =
            |command: &str| phrase_call("Bash", Some(&serde_json::json!({ "command": command })));
        assert_eq!(
            bash("cat id.json\n  | head"),
            "the command `cat id.json | head`"
        );
        assert_eq!(
            phrase_call("Read", Some(&serde_json::json!({"file_path": "/p/.env"}))),
            "reading `/p/.env`"
        );
        assert_eq!(
            phrase_call("Edit", Some(&serde_json::json!({"file_path": "/p/a.rs"}))),
            "writing `/p/a.rs`"
        );
        assert_eq!(
            phrase_call(
                "mcp__wallet__transfer",
                Some(&serde_json::json!({"to": "x"}))
            ),
            "the MCP tool `mcp__wallet__transfer`"
        );
        assert_eq!(phrase_call("Bash", None), "a Bash call");
        assert_eq!(phrase_call("", None), "a tool call");
        let phrased = bash(&format!("echo {}", "a".repeat(300)));
        assert_eq!(phrased.chars().count(), "the command ``".len() + WHAT_CHARS);
        assert!(phrased.ends_with("…`"), "{phrased}");
        assert_eq!(bash("echo `date`"), "the command `echo 'date'`");
        // A long path keeps its end, which names the file.
        let deep = format!("/{}/proj/.ssh/id_ed25519", "d".repeat(200));
        let phrased = phrase_call("Read", Some(&serde_json::json!({ "file_path": deep })));
        assert!(phrased.starts_with("reading `…"), "{phrased}");
        assert!(phrased.ends_with("/proj/.ssh/id_ed25519`"), "{phrased}");
        assert_eq!(short_path(&deep).chars().count(), PATH_CHARS);
        // A made-up token in the command is not kept.
        let token = "ghp_madeUpMadeUpMadeUpMadeUpMadeUp012345";
        let phrased = bash(&format!(
            "curl -H 'Authorization: token {token}' https://x.example"
        ));
        assert!(!phrased.contains(token), "{phrased}");
    }

    #[test]
    fn a_reason_is_cut_to_its_first_clause() {
        let keypair = "Reading secret file `id.json` via `cat` is blocked (possible Solana \
                       keypair: `id.json`)";
        assert_eq!(short_reason(keypair), keypair);
        assert_eq!(
            short_reason(
                "safe-ai-skill: blocked a settings change to `/p/s.json` that sets X, which \
                 turns off protection; turn safe-ai-skill down with the CLI instead."
            ),
            "blocked a settings change to `/p/s.json` that sets X, which turns off protection"
        );
        assert_eq!(
            short_reason(&format!(
                "Mainnet transfer — approve to proceed {}",
                crate::headless::HEADLESS_SUFFIX
            )),
            "Mainnet transfer (headless: nobody could approve it)"
        );
        assert_eq!(
            short_reason(
                "safe-ai-skill tamper tripwire: `/d/tier.json` is the data dir. If the change is \
                 really needed, ask the user."
            ),
            "tamper tripwire: `/d/tier.json` is the data dir"
        );
        assert_eq!(short_reason(&"x".repeat(400)).chars().count(), WHY_CHARS);
    }

    #[test]
    fn ages_are_coarse() {
        assert_eq!(ago(150), "2 min");
        assert_eq!(ago(7_200), "2 h");
        assert_eq!(ago(200_000), "2 d");
    }
}
