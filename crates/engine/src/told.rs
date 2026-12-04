//! What a hook has to tell the user when Claude Code shows nobody what it says. A `ConfigChange`
//! hook's messages are discarded (docs: hooks.md, "ConfigChange decision control"), so its text
//! waits here for the sessions it concerns, and the next hook that is shown brings it: `pending-notice`
//! after a Bash command, `prompt-guard` at a prompt, `verify session` when a session goes on.

use serde::{Deserialize, Serialize};

use crate::datadir::DataDir;
use crate::statefile::{self, FileLock, Loaded};

const FILE: &str = "told.json";
const LOCK_FILE: &str = "told.lock";

/// Most messages waiting; the oldest go first.
const MAX_MESSAGES: usize = 16;

/// Seconds one waits: a session that ended never takes it.
const KEEP_SECS: u64 = 24 * 3600;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Message {
    /// Unix seconds.
    at: u64,
    text: String,
    /// The sessions that have not seen it.
    sessions: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Waiting {
    #[serde(default)]
    messages: Vec<Message>,
}

/// Leave `text` for `sessions`. Nothing is left in an untrusted data dir, whose files prove nothing.
pub fn leave(dir: &DataDir, sessions: &[String], text: &str, now: u64) {
    let nothing = sessions.is_empty() || text.is_empty();
    if nothing || !dir.trusted || statefile::create_dir_private(&dir.path).is_err() {
        return;
    }
    change(dir, now, |messages| {
        match messages.iter_mut().find(|m| m.text == text) {
            // One change may reach a hook several times.
            Some(same) => {
                same.at = now;
                for session in sessions {
                    if !same.sessions.contains(session) {
                        same.sessions.push(session.clone());
                    }
                }
            }
            None => messages.push(Message {
                at: now,
                text: text.to_string(),
                sessions: sessions.to_vec(),
            }),
        }
        let extra = messages.len().saturating_sub(MAX_MESSAGES);
        messages.drain(..extra);
    });
}

/// What waits for `session`, oldest first; it is told once.
pub fn take(dir: &DataDir, session: &str, now: u64) -> Option<String> {
    let is_for = |message: &Message| message.sessions.iter().any(|s| s == session);
    // Asked after every Bash command, and nearly always for nothing.
    if !dir.trusted || !load(dir).messages.iter().any(is_for) {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    change(dir, now, |messages| {
        for message in messages.iter_mut().filter(|m| is_for(m)) {
            message.sessions.retain(|s| s != session);
            out.push(message.text.clone());
        }
        messages.retain(|m| !m.sessions.is_empty());
    });
    (!out.is_empty()).then(|| out.join("\n"))
}

/// Leave what waits for `from` to `to`: a session that goes on under another id.
pub fn hand_over(dir: &DataDir, from: &str, to: &str, now: u64) {
    if let Some(text) = take(dir, from, now) {
        leave(dir, &[to.to_string()], &text, now);
    }
}

fn load(dir: &DataDir) -> Waiting {
    match statefile::load::<Waiting>(dir, FILE) {
        Loaded::Valid(waiting) => waiting,
        Loaded::Missing | Loaded::Tampered => Waiting::default(),
    }
}

/// Change the waiting messages that still count, and store them when that changed something.
fn change(dir: &DataDir, now: u64, with: impl FnOnce(&mut Vec<Message>)) {
    let Ok(_lock) = FileLock::acquire(&dir.path, LOCK_FILE) else {
        return;
    };
    let before = load(dir);
    let mut waiting = before.clone();
    waiting
        .messages
        .retain(|m| now.saturating_sub(m.at) <= KEEP_SECS);
    with(&mut waiting.messages);
    if waiting != before {
        let _ = statefile::store(dir, FILE, &waiting);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_told_once_to_each_session_it_concerns() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = DataDir {
            path: std::env::temp_dir().join(format!("sas-told-{}-{nanos}", std::process::id())),
            trusted: true,
        };
        assert_eq!(take(&dir, "a", 10), None);
        let both = ["a".to_string(), "b".to_string()];
        leave(&dir, &both, "one", 10);
        leave(&dir, &both[..1], "one", 11);
        leave(&dir, &both[..1], "two", 12);
        assert_eq!(take(&dir, "c", 13), None);
        assert_eq!(take(&dir, "a", 13).as_deref(), Some("one\ntwo"));
        assert_eq!(take(&dir, "a", 13), None);
        assert_eq!(take(&dir, "b", 13).as_deref(), Some("one"));
        assert_eq!(take(&dir, "b", 13), None);
        // A session that ended takes nothing, and its messages do not pile up.
        for n in 0..40 {
            leave(&dir, &both[..1], &n.to_string(), 20);
        }
        let kept = take(&dir, "a", 21).unwrap();
        assert_eq!(kept.lines().count(), MAX_MESSAGES);
        assert!(kept.ends_with("39"));
        leave(&dir, &both, "old", 30);
        assert_eq!(take(&dir, "b", 31 + KEEP_SECS), None);
        let untrusted = DataDir {
            trusted: false,
            ..dir.clone()
        };
        leave(&untrusted, &both, "x", 40);
        assert_eq!(take(&dir, "a", 41), None);
        let _ = std::fs::remove_dir_all(&dir.path);
    }
}
