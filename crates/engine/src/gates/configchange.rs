//! ConfigChange guard: Claude Code runs the `ConfigChange` hook when a settings file changes
//! during a session (`user_settings`, `project_settings`, `local_settings`, `skills`,
//! `policy_settings`). The payload carries `source` and, optionally, `file_path`, not the new
//! text, so the guard reads the file as it now is, finds the switches in it that turn
//! protection off by the rule in [`tamper::settings_disable_reasons`], and blocks the change
//! only when one of them is new: not among those that were on when the session started. A `skills`
//! change and every `policy_settings` change (which Claude Code never lets a hook block) get no
//! opinion.
//!
//! The confirmation-code CLI is the sanctioned way to turn safe-ai-skill down; this guard only
//! stops a settings edit from doing it behind the CLI's back.
//!
//! **A block does not undo anything.** The text stays in the file, and Claude Code reads every
//! settings file again with the next change it accepts, of whichever file. So each change is judged
//! by all the files the session reads ([`judge`]), and what is blocked keeps the others out as long
//! as it is there. Claude Code shows nobody that a change was blocked, nor what this hook says: the
//! user is told by the next hook that is shown ([`crate::told`]).
//!
//! **The sandbox block.** Where safe-ai-skill keeps one up ([`crate::firewall::guard`]), turning the
//! sandbox or its filesystem rules off counts as a switch too, and so does each restriction of the
//! block that is missing from its file. The hook puts what went missing back ([`Blocked::loss`]).
//!
//! **What was on already** is noted per session by [`record_baseline`] at `SessionStart`: a switch the
//! user set before the session never counts in it. `/clear`, a compaction and `/resume` go on in the
//! same process, so a switch that was refused is not taken into the note there; only a new start
//! takes the files as they are. A switch that is taken out again leaves the note. For a session
//! without a note (first sighting, an untrusted or unresolved data dir, a tampered state file) only
//! the changed file is judged, and every switch in it counts.
//!
//! Limits: the payload has no previous text, so a change that removes the `safe-ai-skill@…`
//! entry or a guard hook (rather than setting a switch) is not seen. A switch that was not on at the
//! start and that the guard never let through keeps blocking until it is removed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::datadir::{self, DataDir};
use crate::firewall::client::{self, Text};
use crate::firewall::guard::{self, Loss, Managed, Session};
use crate::firewall::target;
use crate::gate::Verdict;
use crate::gates::tamper::{self, ConfigHomes};
use crate::statefile::{self, FileLock, Loaded};

/// State file: what was on when each session started, and what was refused.
const STATE_FILE: &str = "configchange.json";

/// Held while the state is changed: a settings file that changes runs this hook in every open session
/// at the same moment.
const LOCK_FILE: &str = "configchange.lock";

/// Most sessions noted; the ones that started longest ago go first.
const MAX_SESSIONS: usize = 128;

/// Most files with refused switches kept.
const MAX_REFUSED: usize = 64;

/// Lowercase needles one of which a disabling settings text must hold.
const NEEDLES: &[&str] = &[
    "safe-ai-skill@",
    "disableallhooks",
    "allowmanagedhooksonly",
    "safe_ai_skill_disable",
    "bypasspermissions",
    "\\u",
];

/// Disabling switches by settings path.
type Switches = BTreeMap<String, BTreeSet<String>>;

/// What a session started with.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Note {
    /// Unix seconds.
    at: u64,
    /// The switches that were on, for the files that had any.
    #[serde(default)]
    on: Switches,
    /// The local settings file, where a sandbox block is or may come: Claude Code settles at the start
    /// which one it reads.
    #[serde(default)]
    local: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct State {
    /// By session id.
    #[serde(default)]
    sessions: BTreeMap<String, Note>,
    /// What was refused since a session last started anew.
    #[serde(default)]
    refused: Switches,
}

/// A change to keep out of the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocked {
    /// The hook's reason, which Claude Code shows nobody.
    pub reason: String,
    /// The settings file.
    file: String,
    /// What is wrong with it, as "it …".
    what: String,
    /// What of that the sandbox block lost, to be put back, and in the same words.
    pub loss: Option<Loss>,
    lost: String,
}

impl Blocked {
    /// What to tell the user while the change is still in its file.
    pub fn kept_out(&self) -> String {
        format!(
            "safe-ai-skill kept a settings change out of this session: `{}` {}. No other settings \
             change gets in while that is there. Take it out again, or, if it was you who wanted it, \
             restart Claude Code.",
            self.file, self.what
        )
    }

    /// What to tell the user once what it took out of the sandbox block is back.
    pub fn undone(&self) -> String {
        format!(
            "safe-ai-skill undid a change of `{}`: it {}, and safe-ai-skill keeps the sandbox up here. \
             If it was you who wanted it, run `! safe-ai-skill firewall apply off --project` (or name a \
             lower tier) and type the code you are shown.",
            self.file, self.lost
        )
    }
}

/// Decide a `ConfigChange` payload, settings locations and data dir from the environment
/// (the data dir resolved for the payload's `cwd`, as for every hook).
pub fn decide(input: &Value) -> Option<Blocked> {
    let cwd = input.get("cwd").and_then(Value::as_str).map(PathBuf::from);
    let dir = datadir::data_dir_with_cwd(cwd.as_deref()).unwrap_or_else(|_| datadir::unresolved());
    judge(input, &ConfigHomes::from_env(), &dir)
}

/// [`judge`] without a data dir: every disabling switch in the file counts.
pub fn decide_in(input: &Value, homes: &ConfigHomes) -> Option<Verdict> {
    decide_with(input, homes, &datadir::unresolved())
}

/// [`judge`] as a verdict.
pub fn decide_with(input: &Value, homes: &ConfigHomes, dir: &DataDir) -> Option<Verdict> {
    judge(input, homes, dir).map(|b| Verdict::Deny(b.reason))
}

/// Judge the change a `ConfigChange` payload reports, with the settings locations and data dir
/// given: `Some` blocks it.
pub fn judge(input: &Value, homes: &ConfigHomes, dir: &DataDir) -> Option<Blocked> {
    let source = input.get("source").and_then(Value::as_str)?;
    let changed = settings_path(input, source, homes)?;
    let cwd = input.get("cwd").and_then(Value::as_str).map(PathBuf::from);
    let id = input.get("session_id").and_then(Value::as_str);
    let session = homes.session(dir, id, cwd.as_deref());
    let id = session_key(id);
    let _lock = lock(dir);
    let mut state = load(dir);
    let note = state.sessions.get(&id).cloned();
    let block = Managed::at(dir, &changed).or_else(|| Managed::of(&session));

    let mut files = Files::default();
    files.add(
        &changed,
        source == "user_settings" || session.is_user_file(&changed),
    );
    if note.is_some() {
        files.add_all(&session, block.as_ref());
    }
    let none = BTreeSet::new();
    let mut now = Switches::new();
    let mut new: Vec<(PathBuf, String)> = Vec::new();
    let mut loss = None;
    for (path, user) in &files.0 {
        let key = file_key(path);
        let seen = note.as_ref().and_then(|n| n.on.get(&key)).unwrap_or(&none);
        let text = client::read(path);
        let found = reasons(path, *user, &text, block.as_ref());
        // Where there is no sandbox block the sandbox is the user's to switch, and a switch the
        // block's own file outranks changes nothing.
        let sandbox = block
            .iter()
            .flat_map(|b| found.sandbox.iter().filter(|s| !b.outranks(s)));
        let fresh: Vec<&String> = found
            .always
            .iter()
            .chain(sandbox)
            .filter(|s| !seen.contains(*s))
            .collect();
        if let Some(b) = block.as_ref().filter(|b| b.is_in(path)) {
            let lost = b.lost(&text, seen);
            let gone = b.removals(&text);
            let what = fresh
                .iter()
                .filter(|s| gone.contains(**s) || **s == guard::ENABLED_FALSE);
            let what: Vec<String> = what.map(|s| (*s).clone()).collect();
            loss = (!what.is_empty() && !lost.paths.is_empty()).then_some((lost, what));
        }
        new.extend(fresh.into_iter().map(|s| (path.clone(), s.clone())));
        now.insert(key, found.all());
    }
    if let Some(blocked) = blocked(&new, loss) {
        for (path, what) in new {
            state
                .refused
                .entry(file_key(&path))
                .or_default()
                .insert(what);
        }
        while state.refused.len() > MAX_REFUSED {
            state.refused.pop_first();
        }
        store(dir, &state);
        return Some(blocked);
    }
    // Let through. What was taken out of a file is new when it comes back.
    if let Some(mut note) = note {
        let before = note.clone();
        for (key, on) in &mut note.on {
            if let Some(now) = now.get(key) {
                on.retain(|s| now.contains(s));
            }
        }
        note.on.retain(|_, on| !on.is_empty());
        if note != before {
            state.sessions.insert(id, note);
            store(dir, &state);
        }
    }
    None
}

/// The change that brought the switches `new`, each with its file, if there are any. `loss`: what the
/// sandbox block lost with it, and the switches that say so.
fn blocked(new: &[(PathBuf, String)], loss: Option<(Loss, Vec<String>)>) -> Option<Blocked> {
    let (path, _) = new.first()?;
    let file = short(&file_key(path));
    let what = told(new.iter().map(|(_, what)| what.as_str()));
    let (loss, lost) = match loss {
        Some((loss, lost)) => (Some(loss), told(lost.iter().map(String::as_str))),
        None => (None, String::new()),
    };
    Some(Blocked {
        reason: format!(
            "safe-ai-skill: blocked a settings change: `{file}` {what}, which turns off protection; \
             turn safe-ai-skill down with the `safe-ai-skill` CLI and its confirmation code instead."
        ),
        file,
        what,
        loss,
        lost,
    })
}

/// The first of `switches` and how many more there are.
fn told<'a>(switches: impl Iterator<Item = &'a str>) -> String {
    let all: Vec<&str> = switches.collect();
    // `false` in the place of the block's `true` is one change, not two.
    let removed = guard::enabled_removed();
    let switched = all.contains(&guard::ENABLED_FALSE);
    let mut told = all.iter().filter(|s| !switched || **s != removed);
    let first = told.next().copied().unwrap_or_default();
    match told.count() {
        0 => first.to_string(),
        more => format!("{first} (and {more} more)"),
    }
}

/// `path` for a message: the end of a long one, which names the file.
fn short(path: &str) -> String {
    const MAX: usize = 120;
    let over = path.chars().count().saturating_sub(MAX);
    match over {
        0 => path.to_string(),
        _ => format!("…{}", path.chars().skip(over).collect::<String>()),
    }
}

/// Note what the settings files the session reads hold at its start, so that a switch the user set
/// before (a user-scope `bypassPermissions`, say) does not block every later change. For the
/// `SessionStart` hook, before the agent acts, with the payload's `source`; a no-op for an untrusted
/// data dir.
pub fn record_baseline(
    session_id: Option<&str>,
    source: &str,
    cwd: Option<&Path>,
    homes: &ConfigHomes,
    dir: &DataDir,
) {
    if !dir.trusted {
        return;
    }
    let mut session = homes.session(dir, session_id, cwd);
    if source == "startup" {
        // A new process settles anew which file it reads.
        session.noted = None;
    }
    let id = session_key(session_id);
    let _lock = lock(dir);
    let mut state = load(dir);
    let before = state.clone();
    let mut note = state.sessions.remove(&id).unwrap_or_default();
    let known = note.at > 0;
    let block = Managed::of(&session);
    let mut files = Files::default();
    files.add_all(&session, block.as_ref());
    for (path, user) in files.0 {
        let key = file_key(&path);
        let mut on = reasons(&path, user, &client::read(&path), block.as_ref()).all();
        if source == "startup" {
            // The new process has them on.
            if let Some(refused) = state.refused.get_mut(&key) {
                refused.retain(|s| !on.contains(s));
            }
        } else {
            let was_on = note.on.get(&key);
            let refused = state.refused.get(&key);
            on.retain(|s| {
                was_on.is_some_and(|was| was.contains(s))
                    || !(refused.is_some_and(|r| r.contains(s)) || (known && source == "compact"))
            });
        }
        if on.is_empty() {
            note.on.remove(&key);
        } else {
            note.on.insert(key, on);
        }
    }
    state.refused.retain(|_, refused| !refused.is_empty());
    let local = block.map(|b| b.settings().to_path_buf());
    note.local = local.or_else(|| session.noted.clone()).or_else(|| {
        let t = target::locate(&session.start, session.home.as_deref());
        Some(t.settings)
    });
    note.at = now_secs();
    state.sessions.insert(id, note);
    while state.sessions.len() > MAX_SESSIONS {
        let oldest = state.sessions.iter().min_by_key(|(_, n)| n.at);
        let Some(oldest) = oldest.map(|(id, _)| id.clone()) else {
            break;
        };
        state.sessions.remove(&oldest);
    }
    if state != before {
        store(dir, &state);
    }
}

/// The session `id` and, with `settings`, the others that read that local settings file.
pub fn sessions_with(dir: &DataDir, id: Option<&str>, settings: Option<&Path>) -> Vec<String> {
    let own = session_key(id);
    let reads_it = |note: &Note| {
        let local = note.local.as_deref();
        local.is_some_and(|l| settings.is_some_and(|s| guard::same_file(l, s)))
    };
    let mut sessions: Vec<String> = load(dir)
        .sessions
        .into_iter()
        .filter(|(key, note)| *key != own && reads_it(note))
        .map(|(key, _)| key)
        .collect();
    sessions.push(own);
    sessions
}

/// The local settings file the session `id` reads, as noted at its start.
pub fn noted_local(dir: &DataDir, id: Option<&str>) -> Option<PathBuf> {
    load(dir).sessions.remove(&session_key(id))?.local
}

/// Settings files, each with whether it is the user's own.
#[derive(Default)]
struct Files(Vec<(PathBuf, bool)>);

impl Files {
    fn add(&mut self, path: &Path, user: bool) {
        if !self.0.iter().any(|(p, _)| guard::same_file(p, path)) {
            self.0.push((path.to_path_buf(), user));
        }
    }

    /// Every file `session` reads.
    fn add_all(&mut self, session: &Session<'_>, block: Option<&Managed>) {
        if let Some(b) = block {
            self.add(b.settings(), false);
        }
        for path in session.project_files() {
            self.add(&path, session.is_user_file(&path));
        }
        if let Some(path) = &session.user {
            self.add(path, true);
        }
    }
}

/// What a settings file turns off.
#[derive(Default)]
struct Found {
    /// Protection altogether.
    always: BTreeSet<String>,
    /// The sandbox block, where there is one.
    sandbox: BTreeSet<String>,
}

impl Found {
    fn all(self) -> BTreeSet<String> {
        self.always.into_iter().chain(self.sandbox).collect()
    }
}

/// The disabling switches in the settings `text` of `path`, and what it lacks of the sandbox `block`
/// when that lives there.
fn reasons(path: &Path, user: bool, text: &Text, block: Option<&Managed>) -> Found {
    let mut out = Found::default();
    match text {
        Text::Read(text) => {
            let lower = text.to_ascii_lowercase();
            if NEEDLES.iter().any(|n| lower.contains(n)) {
                out.always = tamper::settings_disable_reasons(text, !user);
            }
            out.sandbox = guard::switches(text, user);
        }
        Text::Unreadable if path.is_file() => {
            let what = "cannot be read, so Claude Code ignores it";
            out.always.insert(what.to_string());
        }
        Text::Unreadable | Text::Missing => {}
    }
    if let Some(b) = block.filter(|b| b.is_in(path)) {
        out.sandbox.extend(b.removals(text));
    }
    out
}

/// The key of a settings file in the notes: its components rejoined with the platform separator
/// and any Windows verbatim prefix dropped, so the payload's `file_path` (Claude Code may mix
/// `/` and `\\` on Windows) and the path [`settings_path`] builds name the same entry.
fn file_key(path: &Path) -> String {
    let joined: PathBuf = path.components().collect();
    crate::firewall::target::simplified(joined)
        .to_string_lossy()
        .into_owned()
}

/// The key of a session's [`Note`]; one for all that have no usable id.
pub fn session_key(id: Option<&str>) -> String {
    id.filter(|s| s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic()))
        .unwrap_or_default()
        .to_string()
}

/// The lock on the state. Without one, where it can't be had, a change made meanwhile may get lost.
fn lock(dir: &DataDir) -> Option<FileLock> {
    let usable = dir.trusted && statefile::create_dir_private(&dir.path).is_ok();
    usable
        .then(|| FileLock::acquire(&dir.path, LOCK_FILE).ok())
        .flatten()
}

/// The state, when the data dir is trusted and the file verifies; else none (every switch then
/// counts).
fn load(dir: &DataDir) -> State {
    if !dir.trusted {
        return State::default();
    }
    match statefile::load::<State>(dir, STATE_FILE) {
        Loaded::Valid(s) => s,
        Loaded::Missing | Loaded::Tampered => State::default(),
    }
}

fn store(dir: &DataDir, state: &State) {
    if dir.trusted {
        // A note that cannot be stored leaves the guard stricter.
        let _ = statefile::store(dir, STATE_FILE, state);
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1, |d| d.as_secs().max(1))
}

/// The settings file a change from `source` wrote: the payload's `file_path`, else the
/// source's standard location. `None` for `skills`, `policy_settings` and unknown sources.
fn settings_path(input: &Value, source: &str, homes: &ConfigHomes) -> Option<PathBuf> {
    if !matches!(
        source,
        "user_settings" | "project_settings" | "local_settings"
    ) {
        return None;
    }
    if let Some(p) = input.get("file_path").and_then(Value::as_str) {
        let path = PathBuf::from(p);
        return path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
            .then_some(path);
    }
    let project = || {
        input
            .get("cwd")
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .or_else(|| homes.project_dir.clone())
    };
    match source {
        "user_settings" => homes
            .config_dir
            .clone()
            .or_else(|| homes.home.as_ref().map(|h| h.join(".claude")))
            .map(|d| d.join("settings.json")),
        "project_settings" => project().map(|d| d.join(".claude/settings.json")),
        _ => project().map(|d| d.join(".claude/settings.local.json")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn run(source: &str, body: &str) -> Option<Verdict> {
        let dir = std::env::temp_dir().join(format!(
            "sas-configchange-{}-{}",
            std::process::id(),
            body.len()
        ));
        std::fs::create_dir_all(dir.join(".claude")).unwrap();
        let file = dir.join(".claude/settings.json");
        std::fs::write(&file, body).unwrap();
        let input = json!({
            "hook_event_name": "ConfigChange",
            "source": source,
            "file_path": file.to_string_lossy(),
        });
        let out = decide_in(&input, &ConfigHomes::default());
        let _ = std::fs::remove_dir_all(&dir);
        out
    }

    #[test]
    fn disabling_settings_block_and_benign_ones_do_not() {
        let off = r#"{"enabledPlugins":{"safe-ai-skill@stbr":false}}"#;
        assert!(matches!(
            run("project_settings", off),
            Some(Verdict::Deny(_))
        ));
        assert!(matches!(
            run("user_settings", r#"{"disableAllHooks":true}"#),
            Some(Verdict::Deny(_))
        ));
        assert_eq!(run("policy_settings", off), None);
        assert_eq!(run("skills", off), None);
        assert_eq!(run("local_settings", r#"{"theme":"dark"}"#), None);
        assert_eq!(
            run(
                "project_settings",
                r#"{"permissions":{"allow":["Bash(npm test)"]},"enabledPlugins":{"safe-ai-skill@stbr":true}}"#
            ),
            None
        );
    }

    #[test]
    fn file_keys_ignore_separator_spelling() {
        let a = Path::new("/tmp/x/.claude").join("settings.json");
        let b = Path::new("/tmp/x").join(".claude/settings.json");
        assert_eq!(file_key(&a), file_key(&b));
        assert_eq!(
            file_key(Path::new("/tmp//x/./.claude/settings.json")),
            file_key(&a)
        );
        if cfg!(windows) {
            let mixed = Path::new(r"C:\Users\me\.claude/settings.json");
            let verbatim = Path::new(r"\\?\C:\Users\me\.claude\settings.json");
            assert_eq!(file_key(mixed), r"C:\Users\me\.claude\settings.json");
            assert_eq!(file_key(verbatim), file_key(mixed));
        }
    }

    /// A block leaves the text in its file, and Claude Code reads every settings file again with the
    /// next change it accepts.
    #[test]
    fn a_blocked_switch_keeps_changes_to_the_other_files_out_too() {
        let root = std::env::temp_dir().join(format!(
            "sas-configchange-other-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let data = DataDir {
            path: root.join("data"),
            trusted: true,
        };
        let project = root.join("p");
        let homes = ConfigHomes {
            home: Some(root.join("home")),
            project_dir: Some(project.clone()),
            ..ConfigHomes::default()
        };
        let user = root.join("home/.claude/settings.json");
        let shared = project.join(".claude/settings.json");
        let local = project.join(".claude/settings.local.json");
        for file in [&user, &shared, &local] {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        }
        std::fs::write(
            &user,
            r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#,
        )
        .unwrap();
        let start = || record_baseline(None, "startup", Some(&project), &homes, &data);
        start();
        // The session may have moved into a folder of the project since.
        let change = |source: &str, file: &PathBuf, body: &str, cwd: &PathBuf| {
            std::fs::write(file, body).unwrap();
            let input = json!({
                "hook_event_name": "ConfigChange",
                "source": source,
                "file_path": file.to_string_lossy(),
                "cwd": cwd.to_string_lossy(),
            });
            decide_with(&input, &homes, &data)
        };
        let calm = r#"{"model":"opus"}"#;
        assert_eq!(change("project_settings", &shared, calm, &project), None);
        let off = r#"{"disableAllHooks":true}"#;
        assert!(change("local_settings", &local, off, &project).is_some());
        for cwd in [&project, &project.join("app")] {
            let blocked = change("project_settings", &shared, r#"{"model":"haiku"}"#, cwd);
            let Some(Verdict::Deny(reason)) = blocked else {
                panic!("let through in {cwd:?}");
            };
            assert!(reason.contains("settings.local.json"), "{reason}");
        }
        // Taken out again, it blocks nothing more.
        assert_eq!(change("local_settings", &local, "{}", &project), None);
        assert_eq!(change("project_settings", &shared, calm, &project), None);
        // A new session takes the files as they are.
        std::fs::write(&local, off).unwrap();
        start();
        assert_eq!(change("project_settings", &shared, "{}", &project), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A change of a settings file runs the hook in every open session at the same moment.
    #[test]
    fn what_happens_in_several_sessions_at_once_is_all_noted() {
        let root = std::env::temp_dir().join(format!(
            "sas-configchange-many-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let data = DataDir {
            path: root.join("data"),
            trusted: true,
        };
        let home = root.join("home");
        let homes = ConfigHomes {
            home: Some(home.clone()),
            ..ConfigHomes::default()
        };
        let user = home.join(".claude/settings.json");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        let body = |more: &str| {
            format!(r#"{{"permissions":{{"defaultMode":"bypassPermissions"}}{more}}}"#)
        };
        std::fs::write(&user, body("")).unwrap();
        let ids: Vec<String> = (0..16).map(|n| format!("s{n}")).collect();
        let at_once = |what: &(dyn Fn(&str, &Path) + Sync)| {
            let start = std::sync::Barrier::new(ids.len());
            std::thread::scope(|scope| {
                for id in &ids {
                    let project = root.join(id);
                    std::fs::create_dir_all(project.join(".claude")).unwrap();
                    let start = &start;
                    scope.spawn(move || {
                        start.wait();
                        what(id, &project);
                    });
                }
            });
        };
        at_once(&|id, project| record_baseline(Some(id), "startup", Some(project), &homes, &data));
        assert_eq!(load(&data).sessions.len(), ids.len());

        // The user's own switch was there in each of them; what comes in now was not.
        let change = |id: &str, project: &Path, file: &Path| {
            let input = json!({
                "hook_event_name": "ConfigChange",
                "source": "user_settings",
                "file_path": file.to_string_lossy(),
                "session_id": id,
                "cwd": project.to_string_lossy(),
            });
            decide_with(&input, &homes, &data)
        };
        std::fs::write(&user, body(r#","model":"opus""#)).unwrap();
        at_once(&|id, project| assert_eq!(change(id, project, &user), None, "{id}"));
        at_once(&|id, project| {
            let local = project.join(".claude/settings.local.json");
            std::fs::write(&local, r#"{"disableAllHooks":true}"#).unwrap();
            assert!(change(id, project, &local).is_some(), "{id}");
        });
        assert_eq!(load(&data).refused.len(), ids.len());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn only_newly_added_switches_block_once_there_is_a_note() {
        let root = std::env::temp_dir().join(format!(
            "sas-configchange-snap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let data = DataDir {
            path: root.join("data"),
            trusted: true,
        };
        std::fs::create_dir_all(root.join(".claude")).unwrap();
        let file = root.join(".claude/settings.json");
        let input = json!({
            "hook_event_name": "ConfigChange",
            "source": "user_settings",
            "file_path": file.to_string_lossy(),
        });
        let homes = ConfigHomes::default();
        let step = |body: &str| {
            std::fs::write(&file, body).unwrap();
            decide_with(&input, &homes, &data)
        };
        let hooks_off = r#"{"disableAllHooks":true}"#;
        // First sighting judges the whole file and stores nothing on a deny.
        assert!(matches!(step(hooks_off), Some(Verdict::Deny(_))));
        assert!(matches!(
            step(r#"{"disableAllHooks":true,"theme":"dark"}"#),
            Some(Verdict::Deny(_))
        ));
        // A clean file is let through; adding the switch then blocks.
        assert_eq!(step(r#"{"theme":"dark"}"#), None);
        assert!(matches!(step(hooks_off), Some(Verdict::Deny(_))));
        // A switch that was on at the start does not block unrelated edits.
        let bypass = r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#;
        std::fs::write(&file, bypass).unwrap();
        let user_homes = ConfigHomes {
            config_dir: Some(root.join(".claude")),
            ..ConfigHomes::default()
        };
        record_baseline(None, "startup", None, &user_homes, &data);
        assert_eq!(
            step(r#"{"permissions":{"defaultMode":"bypassPermissions"},"model":"opus"}"#),
            None
        );
        assert_eq!(
            step(r#"{"permissions":{"defaultMode":"bypassPermissions"},"theme":"light"}"#),
            None
        );
        // A second, new switch still blocks.
        assert!(matches!(
            step(r#"{"permissions":{"defaultMode":"bypassPermissions"},"disableAllHooks":true}"#),
            Some(Verdict::Deny(_))
        ));
        // An untrusted data dir relaxes nothing.
        let untrusted = DataDir {
            trusted: false,
            ..data.clone()
        };
        std::fs::write(&file, bypass).unwrap();
        assert!(matches!(
            decide_with(&input, &homes, &untrusted),
            Some(Verdict::Deny(_))
        ));
        let _ = std::fs::remove_dir_all(&root);
    }
}
