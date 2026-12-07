//! What a hook has to tell the user when Claude Code shows nobody what it says. A `ConfigChange`
//! hook's messages are discarded (docs: hooks.md, "ConfigChange decision control"), so its text
//! waits here for the sessions it concerns, and the next hook that is shown brings it: `pending-notice`
//! after a Bash command, `prompt-guard` at a prompt, `verify session` when a session goes on or begins.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::datadir::DataDir;
use crate::statefile::{self, FileLock, Loaded};

const FILE: &str = "told.json";
const LOCK_FILE: &str = "told.lock";

/// Most messages waiting; the oldest go first.
const MAX_MESSAGES: usize = 16;

/// Seconds one waits.
const KEEP_SECS: u64 = 24 * 3600;

/// What a message says, so that it can be taken back when that is no longer so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum About {
    /// A change of the settings file was undone.
    Undone,
    /// A change of it is kept out of the session.
    KeptOut,
    /// Something else the hooks did, whatever the file.
    News,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Message {
    /// Unix seconds.
    at: u64,
    about: About,
    /// The settings file.
    file: String,
    text: String,
    /// The sessions that have not seen it.
    sessions: Vec<String>,
    /// The directory in which the next session to begin is told, when no other was.
    #[serde(default)]
    later: Option<String>,
    /// Whether some session was told.
    #[serde(default)]
    seen: bool,
    /// For what was kept out: what the next session to begin is told when none of these saw it
    /// ([`end`]). The change stays in its file, so that session starts with it.
    #[serde(default)]
    after: Option<String>,
}

impl Message {
    fn is_for(&self, session: &str) -> bool {
        self.sessions.iter().any(|s| s == session)
    }

    fn drop_session(&mut self, session: &str) {
        self.sessions.retain(|s| s != session);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Waiting {
    #[serde(default)]
    messages: Vec<Message>,
}

/// Leave `text` about the settings file `file` for `sessions`. Nothing is left in an untrusted data dir,
/// whose files prove nothing.
pub fn leave(
    dir: &DataDir,
    sessions: &[String],
    (about, file): (About, &Path),
    text: &str,
    now: u64,
) {
    put(dir, sessions, (about, file), (text, None), now);
}

/// Leave `text` on a change of the settings file `file` that is kept out of `sessions`, and `after`, what
/// the next session to begin where one of them began is told when none of them saw it.
pub fn leave_kept_out(
    dir: &DataDir,
    sessions: &[String],
    file: &Path,
    (text, after): (&str, &str),
    now: u64,
) {
    put(
        dir,
        sessions,
        (About::KeptOut, file),
        (text, Some(after)),
        now,
    );
}

fn put(
    dir: &DataDir,
    sessions: &[String],
    (about, file): (About, &Path),
    (text, after): (&str, Option<&str>),
    now: u64,
) {
    let after = after.map(str::to_string);
    let nothing = sessions.is_empty() || text.is_empty();
    if nothing || !dir.trusted || statefile::create_dir_private(&dir.path).is_err() {
        return;
    }
    change(dir, now, |messages| {
        if about == About::KeptOut {
            // Only the last word on what is kept out of a session counts.
            let_in_all(messages, sessions);
        }
        match messages
            .iter_mut()
            .find(|m| m.about == about && m.text == text)
        {
            // One change may reach a hook several times.
            Some(same) => {
                same.at = now;
                same.seen = false;
                same.after = after;
                for session in sessions {
                    if !same.is_for(session) {
                        same.sessions.push(session.clone());
                    }
                }
            }
            None => messages.push(Message {
                at: now,
                about,
                file: file.to_string_lossy().into_owned(),
                text: text.to_string(),
                sessions: sessions.to_vec(),
                later: None,
                seen: false,
                after,
            }),
        }
        let extra = messages.len().saturating_sub(MAX_MESSAGES);
        messages.drain(..extra);
    });
}

/// Leave `text` for the next session to begin in `start`: what a session that nobody reads (`claude -p`)
/// was told.
pub fn leave_later(
    dir: &DataDir,
    (about, file): (About, &Path),
    text: &str,
    start: &Path,
    now: u64,
) {
    if text.is_empty() || !dir.trusted || statefile::create_dir_private(&dir.path).is_err() {
        return;
    }
    let later = Some(start.to_string_lossy().into_owned());
    change(dir, now, |messages| {
        match messages
            .iter_mut()
            .find(|m| m.about == about && m.text == text)
        {
            Some(same) => {
                same.at = now;
                same.seen = false;
                same.later = later;
            }
            None => messages.push(Message {
                at: now,
                about,
                file: file.to_string_lossy().into_owned(),
                text: text.to_string(),
                sessions: Vec::new(),
                later,
                seen: false,
                after: None,
            }),
        }
        let extra = messages.len().saturating_sub(MAX_MESSAGES);
        messages.drain(..extra);
    });
}

/// Whether something waits for the next session to begin in `start`.
pub fn waits_later(dir: &DataDir, start: &Path) -> bool {
    let start = Some(start.to_string_lossy().into_owned());
    waits(dir, |m| m.later == start)
}

/// What waits for `session`, oldest first; it is told once.
pub fn take(dir: &DataDir, session: &str, now: u64) -> Option<String> {
    // Asked after every Bash command, and nearly always for nothing.
    if !waits(dir, |m| m.is_for(session)) {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    change(dir, now, |messages| {
        for message in messages.iter_mut().filter(|m| m.is_for(session)) {
            message.drop_session(session);
            message.later = None;
            message.seen = true;
            out.push(message.text.clone());
        }
    });
    (!out.is_empty()).then(|| out.join("\n"))
}

/// `session` began in `start`: what waits for the one `before` it in its process, and what an earlier
/// one there ended too early for ([`end`]) or was not read in ([`leave_later`]), waits for it. Without
/// `start`, a session nobody reads, only the former.
pub fn adopt(dir: &DataDir, session: &str, before: Option<&str>, start: Option<&Path>, now: u64) {
    let start = start.map(|s| s.to_string_lossy().into_owned());
    let is_for_it =
        |m: &Message| before.is_some_and(|b| m.is_for(b)) || (start.is_some() && m.later == start);
    if waits(dir, is_for_it) {
        change(dir, now, |messages| {
            for message in messages.iter_mut().filter(|m| is_for_it(m)) {
                message.drop_session(before.unwrap_or(session));
                message.drop_session(session);
                message.sessions.push(session.to_string());
                message.later = None;
            }
        });
    }
}

/// `session`, which was started in `start`, is over for good. What was undone is still of interest to
/// the next one there, unless the user has seen it in another session. So is a change kept out of it
/// that nobody saw: it stays in its file, and the next session starts with it ([`leave_kept_out`]).
pub fn end(dir: &DataDir, session: &str, start: &Path, now: u64) {
    if waits(dir, |m| m.is_for(session)) {
        let start = start.to_string_lossy().into_owned();
        change(dir, now, |messages| {
            for message in messages.iter_mut().filter(|m| m.is_for(session)) {
                message.drop_session(session);
                if message.seen {
                    continue;
                }
                match message.about {
                    About::Undone => message.later = Some(start.clone()),
                    // Told as news: what a later change lets in no longer takes it back.
                    About::KeptOut if message.sessions.is_empty() => {
                        if let Some(after) = message.after.take() {
                            message.about = About::News;
                            message.text = after;
                            message.later = Some(start.clone());
                        }
                    }
                    _ => {}
                }
            }
        });
    }
}

/// A change got into `sessions`, so nothing is kept out of them any more.
pub fn let_in(dir: &DataDir, sessions: &[String], now: u64) {
    let kept_out =
        |m: &Message| m.about == About::KeptOut && sessions.iter().any(|session| m.is_for(session));
    if waits(dir, kept_out) {
        change(dir, now, |messages| let_in_all(messages, sessions));
    }
}

fn let_in_all(messages: &mut [Message], sessions: &[String]) {
    for message in messages.iter_mut().filter(|m| m.about == About::KeptOut) {
        message.sessions.retain(|s| !sessions.contains(s));
    }
}

/// The user turned the sandbox down in the settings file `file`: that a change was undone there has had
/// its answer.
pub fn turned_down(dir: &DataDir, file: &Path, now: u64) {
    let file = file.to_string_lossy();
    let about_it = |m: &Message| m.about == About::Undone && m.file == file;
    if waits(dir, about_it) {
        change(dir, now, |messages| messages.retain(|m| !about_it(m)));
    }
}

/// Whether something waits that `is_it` picks: asked before the lock is taken.
fn waits(dir: &DataDir, is_it: impl Fn(&Message) -> bool) -> bool {
    dir.trusted && load(dir).messages.iter().any(is_it)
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
    let messages = &mut waiting.messages;
    messages.retain(|m| now.saturating_sub(m.at) <= KEEP_SECS);
    with(messages);
    messages.retain(|m| !m.sessions.is_empty() || m.later.is_some());
    if waiting != before {
        let _ = statefile::store(dir, FILE, &waiting);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn world(name: &str) -> DataDir {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = format!("sas-told-{name}-{}-{nanos}", std::process::id());
        DataDir {
            path: std::env::temp_dir().join(name),
            trusted: true,
        }
    }

    const FILE: &str = "/p/.claude/settings.local.json";

    fn undone() -> (About, &'static Path) {
        (About::Undone, Path::new(FILE))
    }

    fn kept_out() -> (About, &'static Path) {
        (About::KeptOut, Path::new(FILE))
    }

    #[test]
    fn a_message_is_told_once_to_each_session_it_concerns() {
        let dir = world("once");
        let take = |session: &str, now: u64| take(&dir, session, now);
        assert_eq!(take("a", 10), None);
        let both = ["a".to_string(), "b".to_string()];
        leave(&dir, &both, undone(), "one", 10);
        leave(&dir, &both[..1], undone(), "one", 11);
        leave(&dir, &both[..1], undone(), "two", 12);
        assert_eq!(take("c", 13), None);
        assert_eq!(take("a", 13).as_deref(), Some("one\ntwo"));
        assert_eq!(take("a", 13), None);
        assert_eq!(take("b", 13).as_deref(), Some("one"));
        assert_eq!(take("b", 13), None);
        // What nobody takes does not pile up, nor wait for ever.
        for n in 0..40 {
            leave(&dir, &both[..1], undone(), &n.to_string(), 20);
        }
        let kept = take("a", 21).unwrap();
        assert_eq!(kept.lines().count(), MAX_MESSAGES);
        assert!(kept.ends_with("39"));
        leave(&dir, &both, undone(), "old", 30);
        assert_eq!(take("b", 31 + KEEP_SECS), None);
        let untrusted = DataDir {
            trusted: false,
            ..dir.clone()
        };
        leave(&untrusted, &both, undone(), "x", 40);
        assert_eq!(take("a", 41), None);
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn what_is_no_longer_so_is_not_told() {
        let dir = world("stale");
        let a = ["a".to_string()];
        // Only the last word on what is kept out counts, and none once a change got in.
        leave(&dir, &a, kept_out(), "broken", 1);
        leave(&dir, &a, kept_out(), "a switch", 2);
        assert_eq!(take(&dir, "a", 3).as_deref(), Some("a switch"));
        leave(&dir, &a, kept_out(), "broken", 4);
        leave(&dir, &a, undone(), "undone", 4);
        let_in(&dir, &a, 5);
        assert_eq!(take(&dir, "a", 6).as_deref(), Some("undone"));
        // Nor that a change was undone, once the user turned the sandbox down there.
        leave(&dir, &a, undone(), "undone", 7);
        turned_down(&dir, Path::new("/other/.claude/settings.local.json"), 8);
        leave(&dir, &a, kept_out(), "a switch", 8);
        turned_down(&dir, Path::new(FILE), 9);
        assert_eq!(take(&dir, "a", 9).as_deref(), Some("a switch"));
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn what_a_session_did_not_see_is_for_the_one_after_it() {
        let dir = world("after");
        let (p, q) = (Path::new("/p"), Path::new("/q"));
        let both = ["a".to_string(), "b".to_string()];
        let begins = |session: &str, start: &Path| {
            adopt(&dir, session, None, Some(start), 100);
            take(&dir, session, 100)
        };
        // In the same process.
        leave(&dir, &both[..1], undone(), "undone", 1);
        leave(&dir, &both[..1], kept_out(), "kept out", 1);
        adopt(&dir, "new", Some("a"), Some(q), 2);
        assert_eq!(take(&dir, "a", 3), None);
        assert_eq!(take(&dir, "new", 3).as_deref(), Some("undone\nkept out"));
        assert_eq!(begins("newer", p), None);
        // Over for good: what was kept out is in with the next start, and what was undone is not; both
        // are told there, what was kept out in its words for later. The same again is something new to
        // see.
        for _ in 0..2 {
            leave(&dir, &both[..1], undone(), "undone", 4);
            leave_kept_out(
                &dir,
                &both[..1],
                FILE.as_ref(),
                ("kept out", "kept out then"),
                4,
            );
            end(&dir, "a", p, 5);
            assert_eq!(begins("new", q), None);
            assert_eq!(take(&dir, "new", 6), None, "it did not begin");
            let told = begins("new", p);
            assert_eq!(told.as_deref(), Some("undone\nkept out then"));
            assert_eq!(begins("newer", p), None);
        }
        // Without words for later, or seen, or still for another session that goes on, it is not.
        leave(&dir, &both[..1], kept_out(), "kept out", 7);
        end(&dir, "a", p, 7);
        assert_eq!(begins("new", p), None);
        leave_kept_out(&dir, &both, FILE.as_ref(), ("kept out", "kept out then"), 7);
        end(&dir, "a", p, 7);
        assert_eq!(begins("new", p), None, "b goes on with it");
        assert_eq!(take(&dir, "b", 7).as_deref(), Some("kept out"));
        end(&dir, "b", p, 7);
        assert_eq!(begins("new", p), None, "b saw it");
        // The user saw it in another session, before that end or after it.
        for first in ["b", "a"] {
            leave(&dir, &both, undone(), "undone", 8);
            if first == "b" {
                assert!(take(&dir, "b", 9).is_some());
            }
            end(&dir, "a", p, 10);
            if first == "a" {
                assert!(take(&dir, "b", 11).is_some());
            }
            assert_eq!(begins("new", p), None, "{first}");
        }
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn what_a_session_nobody_reads_was_told_waits_for_the_next_one_there() {
        let dir = world("unread");
        let (p, q) = (Path::new("/p"), Path::new("/q"));
        let news = (About::News, p);
        leave_later(&dir, news, "turned on", p, 1);
        leave_later(&dir, news, "turned on", p, 2);
        assert!(waits_later(&dir, p));
        assert!(!waits_later(&dir, q));
        // Another one nobody reads leaves it there, and one elsewhere doesn't get it.
        adopt(&dir, "unread", None, None, 3);
        assert_eq!(take(&dir, "unread", 3), None);
        adopt(&dir, "elsewhere", None, Some(q), 4);
        assert_eq!(take(&dir, "elsewhere", 4), None);
        adopt(&dir, "read", None, Some(p), 5);
        assert_eq!(take(&dir, "read", 5).as_deref(), Some("turned on"));
        assert!(!waits_later(&dir, p));
        adopt(&dir, "next", None, Some(p), 6);
        assert_eq!(take(&dir, "next", 6), None);
        let _ = std::fs::remove_dir_all(&dir.path);
    }
}
