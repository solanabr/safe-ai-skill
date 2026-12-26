//! ConfigChange guard: Claude Code runs the `ConfigChange` hook when a settings file changes
//! during a session (`user_settings`, `project_settings`, `local_settings`, `skills`,
//! `policy_settings`). The payload carries `source` and, optionally, `file_path`, not the new
//! text, so the guard reads the file as it now is, finds the switches in it that turn
//! protection off by the rule in [`tamper::settings_disable_reasons`], and blocks the change
//! only when one of them is new to the session. A `skills` change and every `policy_settings` change
//! (which Claude Code never lets a hook block) get no opinion.
//!
//! The confirmation-code CLI is the sanctioned way to turn safe-ai-skill down; this guard only
//! stops a settings edit from doing it behind the CLI's back.
//!
//! **A block does not undo anything.** The text stays in the file, and Claude Code reads every
//! settings file again with the next change it accepts, of whichever file. So what a session refused
//! keeps every change out as long as it is there. Claude Code shows nobody that a change was blocked,
//! nor what this hook says: the user is told by the next hook that is shown ([`crate::told`]).
//!
//! **Claude Code's own changes** (`/sandbox`, `/permissions`, `/plugin`) run no hook in the session they
//! are made in, and are on there at once. So a switch in another file than the one that changed is the
//! user's when this session refused nothing like it. Only when that file changed a moment ago may a
//! hook of its own be at work: its answer is waited for.
//!
//! **The sandbox block.** Where safe-ai-skill keeps one up ([`crate::firewall::guard`]), turning the
//! sandbox or its filesystem rules off counts as a switch too, and so does each restriction of the
//! block that is missing from its file. The hook puts what went missing back ([`Blocked::loss`]).
//!
//! **What a session has** is noted for each ([`Note`]): [`record_baseline`] takes the files as they are
//! when a process starts, so a switch the user set before never counts. `/clear`, `/resume` and
//! `/branch` go on in the same process as another session, which takes over the note ([`goes_on`]). For
//! a session without one (first sighting, an untrusted or unresolved data dir, a tampered state file)
//! only the changed file is judged, and every switch in it counts.
//!
//! **One copy of several.** Turning one `safe-ai-skill@…` copy off is no switch when the copy whose
//! hooks run this session stays enabled, at the same version or newer ([`copies_off`]): what the
//! duplicate-install notice advises ([`crate::platform`]). The running copy and both versions come
//! from Claude Code's plugin cache folders (`CLAUDE_PLUGIN_ROOT`, and the install folder of the copy
//! that goes), never from `installed_plugins.json` alone. The running copy is still kept out of the
//! session, which it would otherwise leave without hooks, and where another copy stays on, the reason
//! says that it takes effect when Claude Code restarts: the block leaves the change in its file,
//! which Claude Code reads when it starts. Turning off the newer copy, the only one, one whose folder
//! is not a version folder with hooks, or any copy where the running one is not known stays refused.
//!
//! Limits: the payload has no previous text, so a change that removes the `safe-ai-skill@…`
//! entry or a guard hook (rather than setting a switch) is not seen.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::datadir::{self, DataDir};
use crate::firewall::client::{self, Text};
use crate::firewall::guard::{self, Loss, Managed, Session};
use crate::firewall::{rules, target};
use crate::gate::Verdict;
use crate::gates::tamper::{self, ConfigHomes};
use crate::platform;
use crate::policy::tier::Tier;
use crate::statefile::{self, FileLock, Loaded};

/// State file: what each session has on, and what it refused.
const STATE_FILE: &str = "configchange.json";

/// Held while the state is changed: a settings file that changes runs this hook in every open session
/// at the same moment.
const LOCK_FILE: &str = "configchange.lock";

/// Directory of the files that say a session's change got no noted answer ([`unanswered`]).
const UNANSWERED_DIR: &str = "unanswered";

/// Directory of the files in which a session names itself to the next one of its process ([`goes_on`]).
const NEXT_DIR: &str = "next";

/// Most sessions noted; the ones that started longest ago go first.
const MAX_SESSIONS: usize = 128;

/// How long such a file counts.
const NEXT_WAITS: Duration = Duration::from_secs(60);

/// How long after a file changed a hook of its own may be at work.
const JUST_CHANGED: Duration = Duration::from_secs(10);

/// How long the answer of such a hook is waited for.
const ANSWER_WAIT: Duration = Duration::from_secs(4);

/// Lowercase needles one of which a disabling settings text must hold, besides the `env` switches
/// ([`tamper::ENV_SWITCHES`]).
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

/// How [`tamper::settings_disable_reasons`] starts the switch that turns a copy of safe-ai-skill
/// off (`turns off the `safe-ai-skill@stbr` plugin`).
const PLUGIN_OFF: &str = "turns off the `safe-ai-skill@";

/// Words of the switch that turns off the copy whose hooks run the session: kept out until Claude
/// Code starts again. [`blocked`] knows such a switch by [`copies_off`]'s own set, not by these
/// words.
const RUNNING_COPY: &str = "the copy of safe-ai-skill whose hooks run this session";

/// The switches that turn a copy of safe-ai-skill off that count as none, or as one Claude Code
/// takes at its next start, by the switch's text. The copy whose hooks run this session is the one
/// `CLAUDE_PLUGIN_ROOT` names, read from that path ([`PluginCache`]), not from
/// `installed_plugins.json`, which only says what is installed for the project
/// ([`platform::copies_here`]):
/// - another copy may go (`None`) when the running copy stays enabled, at the version of the copy
///   that goes or newer, as its own folder in the cache gives it;
/// - the running copy is still kept out of the session, which it would leave without hooks, and
///   said as such (`Some`, [`RUNNING_COPY`]) when another copy stays enabled at its version or
///   newer, as that copy's folder gives it.
///
/// Nothing counts where the running copy is not known: no `CLAUDE_PLUGIN_ROOT`, or one that is not
/// a version folder of safe-ai-skill with hooks in the cache. The list and the user's settings are
/// read from `$CLAUDE_CONFIG_DIR`, else from `.claude` in the home the user database gives, never
/// `$HOME`, which a repo's settings `env` can set.
fn copies_off(cwd: Option<&Path>, homes: &ConfigHomes) -> BTreeMap<String, Option<String>> {
    let root = std::env::var_os("CLAUDE_PLUGIN_ROOT").filter(|v| !v.is_empty());
    let (Some(cwd), Some(root)) = (cwd, root.map(PathBuf::from)) else {
        return BTreeMap::new();
    };
    let home = || datadir::passwd_home().map(|home| home.join(".claude"));
    let config = homes.config_dir.clone().or_else(home);
    let Some(cache) = PluginCache::of(config.as_deref()) else {
        return BTreeMap::new();
    };
    let Some((running, running_version)) = cache.copy_at(&root) else {
        return BTreeMap::new();
    };
    let inputs = platform::Inputs::of_copies(cwd, config.as_deref());
    let copies = platform::copies_here(&inputs).unwrap_or_default();
    // The versions of a copy as its folders in the cache give them.
    let folders = |c: &platform::Copy| {
        let of = |path: &PathBuf| cache.copy_at(path).filter(|(id, _)| *id == c.id);
        let versions: Option<Vec<platform::Version>> = c
            .install_paths
            .iter()
            .map(|p| of(p).map(|(_, v)| v))
            .collect();
        let versions = versions?;
        Some((*versions.iter().min()?, *versions.iter().max()?))
    };
    let running_on = copies.iter().any(|c| c.id == running && c.enabled);
    let mut out = BTreeMap::new();
    for off in &copies {
        let id = off.id.to_lowercase();
        let switch = format!("turns off the `{id}` plugin");
        if off.id != running {
            let older = folders(off).is_some_and(|(_, highest)| running_version >= highest);
            if running_on && older {
                out.insert(switch, None);
            }
            continue;
        }
        let not_older = |c: &&platform::Copy| {
            c.id != running
                && c.enabled
                && folders(c).is_some_and(|(low, _)| low >= running_version)
        };
        if let Some(stays) = copies.iter().find(not_older) {
            let said = format!(
                "turns off `{id}`, {RUNNING_COPY}, while `{}` stays on",
                stays.id
            );
            out.insert(switch, Some(said));
        }
    }
    out
}

/// Claude Code's plugin cache, `cache` in the plugins root (`$CLAUDE_CODE_PLUGIN_CACHE_DIR`, else
/// `plugins` in its config dir): each installed version of a marketplace plugin has a folder
/// `<marketplace>/<plugin>/<version>` there, and `CLAUDE_PLUGIN_ROOT` names the one that runs (its
/// plugin loading docs, "Find plugins on disk").
struct PluginCache(PathBuf);

impl PluginCache {
    fn of(config: Option<&Path>) -> Option<PluginCache> {
        let var = std::env::var_os("CLAUDE_CODE_PLUGIN_CACHE_DIR").filter(|v| !v.is_empty());
        let root = var
            .map(PathBuf::from)
            .or_else(|| config.map(|dir| dir.join("plugins")))?;
        Some(PluginCache(root.join("cache")))
    }

    /// The copy of safe-ai-skill (`safe-ai-skill@<marketplace>`) and the version whose folder in the
    /// cache `path` is, as spelled or where the system has both, when it holds `hooks/hooks.json`.
    fn copy_at(&self, path: &Path) -> Option<(String, platform::Version)> {
        let rest = match path.strip_prefix(&self.0) {
            Ok(rest) => rest.to_path_buf(),
            Err(_) => {
                let real = |p: &Path| crate::localfs::canonicalize(p).ok();
                real(path)?.strip_prefix(real(&self.0)?).ok()?.to_path_buf()
            }
        };
        let parts: Option<Vec<&str>> = rest
            .components()
            .map(|part| match part {
                std::path::Component::Normal(name) => name.to_str(),
                _ => None,
            })
            .collect();
        let parts = parts?;
        let [market, "safe-ai-skill", version] = parts.as_slice() else {
            return None;
        };
        let hooks = std::fs::symlink_metadata(path.join("hooks").join("hooks.json"));
        if !hooks.is_ok_and(|meta| meta.is_file()) {
            return None;
        }
        let version = platform::parse_version(version)?;
        Some((format!("safe-ai-skill@{market}"), version))
    }
}

/// What a session has.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Note {
    /// Unix seconds.
    at: u64,
    /// The switches that are on in it, for the files that have any.
    #[serde(default)]
    on: Switches,
    /// The switches it refused that are still in their files.
    #[serde(default)]
    refused: Switches,
    /// Whether a change got no answer that is noted here, so that any switch not in `on` may be one it
    /// refused.
    #[serde(default)]
    unanswered: bool,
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
}

/// A change to keep out of the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocked {
    /// The hook's reason, which Claude Code shows nobody.
    pub reason: String,
    /// Whether the session refuses something in it for the first time.
    pub is_news: bool,
    /// The settings file.
    pub file: PathBuf,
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
            shown(&self.file),
            self.what
        )
    }

    /// What to tell the user in a later session when nobody saw [`Blocked::kept_out`] in `place` (a
    /// session that ended first, a headless run): a block leaves the change in its file.
    pub fn kept_out_unseen(&self, place: &str) -> String {
        format!(
            "safe-ai-skill kept a settings change out of {place}: `{}` {}. A block does not take it out \
             of the file, so a session that starts with it there has it on. Take it out unless it was you \
             who wanted it.",
            shown(&self.file),
            self.what
        )
    }

    /// What to tell the user when the session went on in a worktree with it, which Claude Code reads
    /// there with the next settings change, its own included.
    pub fn moved_into(&self) -> String {
        format!(
            "safe-ai-skill: this session moved to a worktree whose `{}` {}. Claude Code takes that over \
             with the next settings change, also one of its own (\"don't ask again\"). Unless you want it, \
             take it out there or leave the worktree.",
            shown(&self.file),
            self.what
        )
    }

    /// What to tell the user once what it took out of the sandbox block is back.
    pub fn undone(&self) -> String {
        format!(
            "safe-ai-skill undid a change of `{}`: it {}, and safe-ai-skill keeps the sandbox up here. \
             If it was you who wanted the sandbox off, pick No Sandbox in /sandbox: that choice stays \
             yours. A lower tier is `! safe-ai-skill firewall apply <tier> --project` and the code you \
             are shown.",
            shown(&self.file),
            self.lost
        )
    }
}

/// The answer to a change, to be noted with [`Judgement::remember`] once it is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgement {
    /// The change is kept out.
    pub blocked: Option<Blocked>,
    /// [`session_key`].
    session: String,
    files: Vec<Judged>,
}

/// A settings file the session reads.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Judged {
    path: PathBuf,
    key: String,
    /// Whether the change is of this file, or the session came to it.
    changed: bool,
    /// Whether it changed a moment ago.
    fresh: bool,
    /// Every switch in it.
    now: BTreeSet<String>,
    /// Those that may not be on in the session.
    new: BTreeSet<String>,
    /// Those of `new` to keep out.
    refused: BTreeSet<String>,
}

/// The session whose change is being judged, until the answer is noted.
static JUDGING: Mutex<Option<(DataDir, String)>> = Mutex::new(None);

/// Judge the change a `ConfigChange` payload reports, with the settings locations and the data dir from
/// the environment (the data dir resolved for the payload's `cwd`, as for every hook). `None` when it is
/// no change of a settings file.
pub fn decide(input: &Value) -> Option<Judgement> {
    let cwd = input.get("cwd").and_then(Value::as_str).map(PathBuf::from);
    let dir = datadir::data_dir_with_cwd(cwd.as_deref()).unwrap_or_else(|_| datadir::unresolved());
    judge(input, &ConfigHomes::from_env(), &dir)
}

/// The verdict of [`judge`] without a data dir: every disabling switch in the file counts.
pub fn decide_in(input: &Value, homes: &ConfigHomes) -> Option<Verdict> {
    decide_with(input, homes, &datadir::unresolved())
}

/// The verdict of [`judge`], noted.
pub fn decide_with(input: &Value, homes: &ConfigHomes, dir: &DataDir) -> Option<Verdict> {
    let judgement = judge(input, homes, dir)?;
    judgement.remember(dir);
    judgement.blocked.map(|b| Verdict::Deny(b.reason))
}

/// [`decide`] with the settings locations and the data dir given.
pub fn judge(input: &Value, homes: &ConfigHomes, dir: &DataDir) -> Option<Judgement> {
    let source = input.get("source").and_then(Value::as_str)?;
    let changed = settings_path(input, source, homes)?;
    let cwd = input.get("cwd").and_then(Value::as_str).map(PathBuf::from);
    let id = input.get("session_id").and_then(Value::as_str);
    let session = homes.session(dir, id, cwd.as_deref());
    let id = session_key(id);
    if let Ok(mut judging) = JUDGING.lock() {
        *judging = dir.trusted.then(|| (dir.clone(), id.clone()));
    }
    let note = load(dir).sessions.remove(&id);
    let block = Managed::at(dir, &changed).or_else(|| Managed::of(&session));
    let unanswered = unanswered_file(dir, &id).exists();

    let mut paths = Files::default();
    let user = source == "user_settings" || session.is_user_file(&changed);
    paths.add(&changed, user);
    if note.is_some() || unanswered {
        paths.add_all(&session, block.as_ref());
    }
    let note = note.unwrap_or_default();
    let mut loss = None;
    let mut files: Vec<Judged> = Vec::new();
    let moved_file = session.moved_file();
    let going = std::cell::OnceCell::new();
    for (n, (path, user)) in paths.0.iter().enumerate() {
        let key = file_key(path);
        let is_moved = moved_file.as_ref() == Some(path);
        let on = &note.on_in(&key, is_moved.then_some(&session));
        let text = client::read(path);
        let mut found = reasons(path, *user, &text, block.as_ref());
        if found.always.iter().any(|s| s.starts_with(PLUGIN_OFF)) {
            let going = going.get_or_init(|| copies_off(cwd.as_deref(), homes));
            let always = std::mem::take(&mut found.always).into_iter();
            found.always = always
                .filter_map(|s| match going.get(&s) {
                    Some(said) => said.clone(),
                    None => Some(s),
                })
                .collect();
        }
        // Where there is no sandbox block the sandbox is the user's to switch, and a switch the
        // block's own file outranks changes nothing.
        let sandbox = block
            .iter()
            .flat_map(|b| found.sandbox.iter().filter(|s| !b.outranks(s)));
        let new = found.always.iter().chain(sandbox);
        let new: BTreeSet<String> = new.filter(|s| !on.contains(*s)).cloned().collect();
        if let Some(b) = block.as_ref().filter(|b| b.is_in(path)) {
            let gone = b.removals(&text);
            loss = Some((files.len(), b.lost(&text, on), gone));
        }
        files.push(Judged {
            path: path.clone(),
            key,
            changed: n == 0 || is_moved,
            fresh: changed_just_now(path),
            now: found.noted(),
            new,
            refused: BTreeSet::new(),
        });
    }
    let unanswered = note.unanswered || unanswered;
    refuse(&mut files, &note.refused, unanswered);
    // The hook for a file that changed at the same moment may not have given its answer yet.
    let may_come = |f: &Judged| !f.changed && !f.new.is_empty() && f.fresh;
    if files.iter().all(|f| f.refused.is_empty()) && files.iter().any(may_come) {
        let until = Instant::now() + ANSWER_WAIT;
        while Instant::now() < until && files.iter().all(|f| f.refused.is_empty()) {
            std::thread::sleep(Duration::from_millis(50));
            if let Some(note) = load(dir).sessions.get(&id) {
                refuse(&mut files, &note.refused, false);
            }
        }
    }
    let loss = loss.and_then(|(n, lost, gone)| {
        let what = files[n].refused.iter();
        let what: Vec<&str> = what
            .filter(|s| gone.contains(*s) || *s == guard::ENABLED_FALSE)
            .map(String::as_str)
            .collect();
        (!what.is_empty() && !lost.paths.is_empty()).then(|| (lost, told(what)))
    });
    // What `copies_off` said of the running copy, by its own set, not by what a text holds.
    let restart: BTreeSet<&String> = going
        .get()
        .into_iter()
        .flatten()
        .flat_map(|(_, s)| s)
        .collect();
    Some(Judgement {
        blocked: blocked(&files, &note.refused, loss, &restart),
        session: id,
        files,
    })
}

/// Mark what is to be kept out: what the changed file brings, and what else the session refused
/// already, or may have (`unanswered`).
fn refuse(files: &mut [Judged], refused: &Switches, unanswered: bool) {
    for file in files {
        let before = refused.get(&file.key);
        let counts = |s: &&String| {
            file.changed || unanswered || before.is_some_and(|before| before.contains(*s))
        };
        file.refused = file.new.iter().filter(counts).cloned().collect();
    }
}

#[cfg(test)]
std::thread_local! {
    /// Files a test takes as changed a while ago.
    static AGED: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Whether the file was written, or put in its place, within [`JUST_CHANGED`].
fn changed_just_now(path: &Path) -> bool {
    #[cfg(test)]
    if AGED.with(|aged| aged.borrow().iter().any(|aged| aged == path)) {
        return false;
    }
    let Ok(meta) = crate::localfs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    let at = {
        use std::os::unix::fs::MetadataExt;
        // Unlike the time of the content, nothing sets this one back.
        u64::try_from(meta.ctime())
            .ok()
            .map(|secs| SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
    };
    #[cfg(not(unix))]
    let at = meta.modified().ok();
    // A time to come is of now as well: the clock was set back.
    at.is_some_and(|at| !at.elapsed().is_ok_and(|age| age > JUST_CHANGED))
}

/// The change that brought what `files` are refused for, if they are for anything. `before`: what the
/// session refused already. `loss`: what the sandbox block lost with it, and how to say so.
/// `restart`: the switches [`copies_off`] said turn off the copy that runs this session while
/// another stays on.
fn blocked(
    files: &[Judged],
    before: &Switches,
    loss: Option<(Loss, String)>,
    restart: &BTreeSet<&String>,
) -> Option<Blocked> {
    let all = || {
        files
            .iter()
            .flat_map(|f| f.refused.iter().map(move |s| (f, s)))
    };
    let (file, _) = all().next()?;
    let what = told(all().map(|(_, what)| what.as_str()).collect());
    let (loss, lost) = loss.unzip();
    // Only the copy that runs this session's hooks goes, another staying on.
    let switches_copies = all().all(|(_, s)| restart.contains(s));
    let reason = match switches_copies {
        true => format!(
            "safe-ai-skill: kept a settings change out of this session: `{}` {what}. That takes \
             effect when Claude Code restarts.",
            shown(&file.path)
        ),
        false => format!(
            "safe-ai-skill: blocked a settings change: `{}` {what}, which turns off protection; turn \
             safe-ai-skill down with the `safe-ai-skill` CLI and its confirmation code instead.",
            shown(&file.path)
        ),
    };
    Some(Blocked {
        reason,
        is_news: all().any(|(f, s)| !before.get(&f.key).is_some_and(|b| b.contains(s))),
        file: file.path.clone(),
        what,
        loss,
        lost: lost.unwrap_or_default(),
    })
}

/// The first of `switches` and how many more there are.
fn told(switches: Vec<&str>) -> String {
    // `false` in the place of the block's `true` is one change, not two.
    let removed = guard::enabled_removed();
    let switched = switches.contains(&guard::ENABLED_FALSE);
    let mut told = switches.iter().filter(|s| !switched || **s != removed);
    let first = told.next().copied().unwrap_or_default();
    match told.count() {
        0 => first.to_string(),
        more => format!("{first} (and {more} more)"),
    }
}

/// `path` for a message: the end of a long one, which names the file.
fn shown(path: &Path) -> String {
    const MAX: usize = 120;
    let path = file_key(path);
    let over = path.chars().count().saturating_sub(MAX);
    match over {
        0 => path,
        _ => format!("…{}", path.chars().skip(over).collect::<String>()),
    }
}

impl Judgement {
    /// Note the answer: what is refused, and, when the change is let in, what else is on now. What is in
    /// no file any more is new when it comes back.
    pub fn remember(&self, dir: &DataDir) {
        if !dir.trusted {
            return;
        }
        let locked = lock(dir);
        let mut state = load(dir);
        let noted = match state.sessions.get(&self.session) {
            None if self.blocked.is_none() => true,
            before => {
                let mut note = before.cloned().unwrap_or_else(|| Note {
                    at: now_secs(),
                    ..Note::default()
                });
                self.take_into(&mut note);
                let changed = before != Some(&note);
                state.sessions.insert(self.session.clone(), note);
                locked.is_some() && (!changed || store(dir, &state))
            }
        };
        if noted {
            let _ = std::fs::remove_file(unanswered_file(dir, &self.session));
        } else if self.blocked.is_some() {
            leave_unanswered(dir, &self.session);
        }
        if let Ok(mut judging) = JUDGING.lock() {
            *judging = None;
        }
    }

    fn take_into(&self, note: &mut Note) {
        for file in &self.files {
            let still = |switches: &mut Switches| {
                if let Some(of_file) = switches.get_mut(&file.key) {
                    of_file.retain(|s| file.now.contains(s));
                }
            };
            still(&mut note.on);
            still(&mut note.refused);
            let (into, more) = match &self.blocked {
                Some(_) => (&mut note.refused, &file.refused),
                // It may have been read half written.
                None if file.fresh => continue,
                None => (&mut note.on, &file.new),
            };
            into.entry(file.key.clone())
                .or_default()
                .extend(more.iter().cloned());
        }
        note.on.retain(|_, on| !on.is_empty());
        note.refused.retain(|_, refused| !refused.is_empty());
        note.unanswered = false;
    }
}

impl Note {
    /// What is on in the session of the file with the key `key`. Of the shared file of a worktree that
    /// `moved` went on in, also what is on of the one where it started.
    fn on_in(&self, key: &str, moved: Option<&Session<'_>>) -> BTreeSet<String> {
        let shared = moved.map(|session| file_key(&session.project_files()[0]));
        let files = [Some(key.to_string()), shared];
        let on = files.iter().flatten().filter_map(|key| self.on.get(key));
        on.flatten().cloned().collect()
    }
}

/// At a prompt of the session: what is new in the settings files, and neither refused nor of a moment
/// ago, came from Claude Code's own menus, so it is on in this session and the user's. Noted here, it
/// also stays theirs when something else in the same file changes. What is new in a worktree that the
/// session moved to is not theirs: what to say about it is returned, once.
pub fn settle(
    session_id: Option<&str>,
    cwd: Option<&Path>,
    homes: &ConfigHomes,
    dir: &DataDir,
) -> Option<Blocked> {
    let id = session_key(session_id);
    let note = load(dir).sessions.remove(&id)?;
    if note.unanswered || unanswered_file(dir, &id).exists() {
        return None;
    }
    let session = homes.session(dir, session_id, cwd);
    let block = Managed::of(&session);
    let mut files = Files::default();
    files.add_all(&session, block.as_ref());
    let moved_file = session.moved_file();
    let mut new: Vec<Judged> = Vec::new();
    for (path, user) in &files.0 {
        let key = file_key(path);
        let is_moved = moved_file.as_ref() == Some(path);
        if !is_moved && changed_just_now(path) {
            continue;
        }
        let on = note.on_in(&key, is_moved.then_some(&session));
        let found = reasons(path, *user, &client::read(path), block.as_ref());
        let mut found = match (is_moved, &block) {
            (false, _) => found.all(),
            // Where there is no sandbox block the sandbox is the user's to switch.
            (true, None) => found.always,
            (true, Some(b)) => {
                let sandbox = found.sandbox.into_iter().filter(|s| !b.outranks(s));
                found.always.into_iter().chain(sandbox).collect()
            }
        };
        let refused = note.refused.get(&key);
        found.retain(|s| !on.contains(s) && !refused.is_some_and(|r| r.contains(s)));
        if !found.is_empty() {
            new.push(Judged {
                path: path.clone(),
                key,
                changed: is_moved,
                fresh: false,
                now: BTreeSet::new(),
                refused: if is_moved {
                    found.clone()
                } else {
                    BTreeSet::new()
                },
                new: found,
            });
        }
    }
    if new.is_empty() {
        return None;
    }
    let _lock = lock(dir);
    let mut state = load(dir);
    if let Some(note) = state.sessions.get_mut(&id) {
        for file in &new {
            let refused = note.refused.entry(file.key.clone()).or_default();
            refused.extend(file.refused.iter().cloned());
            let own = file.new.iter().filter(|s| !refused.contains(*s)).cloned();
            note.on.entry(file.key.clone()).or_default().extend(own);
        }
        note.on.retain(|_, on| !on.is_empty());
        note.refused.retain(|_, refused| !refused.is_empty());
        store(dir, &state);
    }
    blocked(&new, &note.refused, None, &BTreeSet::new())
}

/// The change this process judges gets no answer that is noted, because it takes too long or fails.
pub fn unanswered() {
    let judging = JUDGING.lock().ok().and_then(|mut judging| judging.take());
    if let Some((dir, session)) = judging {
        leave_unanswered(&dir, &session);
    }
}

/// Every switch the session is not known to have counts as refused, until one of its hooks gets its
/// answer noted. This takes no lock: something may hold them for that.
fn leave_unanswered(dir: &DataDir, session: &str) {
    let file = unanswered_file(dir, session);
    if let Some(parent) = file.parent() {
        let _ = statefile::create_dir_private(parent);
    }
    let mut new = std::fs::OpenOptions::new();
    let _ = new.write(true).create_new(true).open(file);
}

fn unanswered_file(dir: &DataDir, session: &str) -> PathBuf {
    dir.path.join(UNANSWERED_DIR).join(hashed(session))
}

fn hashed(name: &str) -> String {
    let digest = Sha256::digest(name.as_bytes());
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// Note what a session has at its start, for the `SessionStart` hook, before the agent acts, with the
/// payload's `source`. A process takes the settings files as they are, so a switch the user set before
/// (a user-scope `bypassPermissions`, say) does not block every later change. A compaction changes
/// nothing, and after `/clear`, `/resume` and `/branch` the session takes over the note of the one before
/// it, whose key is returned. A no-op for an untrusted data dir.
pub fn record_baseline(
    session_id: Option<&str>,
    source: &str,
    cwd: Option<&Path>,
    homes: &ConfigHomes,
    dir: &DataDir,
) -> Option<String> {
    if !dir.trusted {
        return None;
    }
    let id = session_key(session_id);
    let mut session = homes.session(dir, session_id, cwd);
    let before = match source {
        "startup" | "compact" => None,
        _ => one_before(dir, &session.start),
    };
    let known = match source {
        "compact" => Some(&id),
        _ => before.as_ref(),
    };
    let mut state = load(dir);
    let taken_over = known.and_then(|key| state.sessions.remove(key));
    let mut note = taken_over.unwrap_or_else(|| {
        // A new process settles anew which file it reads.
        session.noted = None;
        let mut note = first_note(&session);
        if source == "clear" {
            // That always goes on in a process: the end of the session before went unnoticed.
            state.leave_out_refused(&mut note);
        }
        note
    });
    note.at = now_secs();
    let unanswered = |key: &str| std::fs::remove_file(unanswered_file(dir, key)).is_ok();
    note.unanswered |= before.as_deref().is_some_and(unanswered);
    if source != "compact" {
        unanswered(&id);
    }
    let _lock = lock_within(dir, START_WAIT);
    let mut state = load(dir);
    if let Some(before) = &before {
        state.sessions.remove(before);
        // A change may have come before this hook ran.
        let early = state.sessions.remove(&id).filter(|_| *before != id);
        for (key, refused) in early.unwrap_or_default().refused {
            note.refused.entry(key).or_default().extend(refused);
        }
    }
    let has_refused = note.unanswered || !note.refused.is_empty();
    state.sessions.insert(id.clone(), note);
    while state.sessions.len() > MAX_SESSIONS {
        let oldest = state.sessions.iter().min_by_key(|(_, n)| n.at);
        let Some(oldest) = oldest.map(|(id, _)| id.clone()) else {
            break;
        };
        state.sessions.remove(&oldest);
    }
    if !store(dir, &state) && has_refused {
        leave_unanswered(dir, &id);
    }
    before
}

/// What `session` has when it is the first of its process: all that is in the files.
fn first_note(session: &Session<'_>) -> Note {
    let block = Managed::of(session);
    let mut files = Files::default();
    files.add_all(session, block.as_ref());
    let on = files.0.iter().map(|(path, user)| {
        let found = reasons(path, *user, &client::read(path), block.as_ref());
        (file_key(path), found.noted())
    });
    let local = block.as_ref().map(|b| b.settings().to_path_buf());
    Note {
        on: on.filter(|(_, on)| !on.is_empty()).collect(),
        local: local.or_else(|| {
            let t = target::locate(&session.start, session.home.as_deref());
            Some(t.settings)
        }),
        ..Note::default()
    }
}

impl State {
    /// `note` is for a session that goes on from one of these, but not known from which: nothing is on in
    /// it that one with the same local settings file refused.
    fn leave_out_refused(&self, note: &mut Note) {
        let same_file = |other: &&Note| match (&other.local, &note.local) {
            (Some(a), Some(b)) => guard::same_file(a, b),
            _ => false,
        };
        let beside: Vec<&Note> = self.sessions.values().filter(same_file).collect();
        for (key, refused) in beside.into_iter().flat_map(|other| &other.refused) {
            if let Some(on) = note.on.get_mut(key) {
                on.retain(|s| !refused.contains(s));
            }
            let of_file = note.refused.entry(key.clone()).or_default();
            of_file.extend(refused.iter().cloned());
        }
        note.on.retain(|_, on| !on.is_empty());
    }
}

/// The session `id`, started in `start`, ends, and its process goes on with another one there. That one
/// takes over what there is about this one. A plain file says so, for `SessionEnd` hooks get little more
/// than a second, and something may hold the locks.
pub fn goes_on(dir: &DataDir, id: Option<&str>, start: &Path) {
    if !dir.trusted {
        return;
    }
    let file = next_file(dir, start);
    if let Some(parent) = file.parent() {
        let _ = statefile::create_dir_private(parent);
    }
    let _ = std::fs::write(file, session_key(id));
}

/// The key of the session that went on as the one which begins in `start` now ([`goes_on`]).
fn one_before(dir: &DataDir, start: &Path) -> Option<String> {
    let file = next_file(dir, start);
    let written = std::fs::metadata(&file).ok()?.modified().ok()?;
    let key = std::fs::read_to_string(&file).ok()?;
    let _ = std::fs::remove_file(&file);
    let waits = written.elapsed().is_ok_and(|age| age <= NEXT_WAITS);
    waits.then_some(key)
}

fn next_file(dir: &DataDir, start: &Path) -> PathBuf {
    dir.path
        .join(NEXT_DIR)
        .join(hashed(&start.to_string_lossy()))
}

/// The session `id` is over, and its process with it.
pub fn end(dir: &DataDir, id: Option<&str>) {
    let id = session_key(id);
    if !dir.trusted || !load(dir).sessions.contains_key(&id) {
        return;
    }
    let _lock = lock(dir);
    let mut state = load(dir);
    if state.sessions.remove(&id).is_some() && store(dir, &state) {
        let _ = std::fs::remove_file(unanswered_file(dir, &id));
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
        if let Some(path) = session.moved_file() {
            self.add(&path, false);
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
    /// What would turn it off at a higher tier. It is noted as on all the same, so that raising the
    /// tier later makes none of it new.
    higher: BTreeSet<String>,
}

impl Found {
    fn all(self) -> BTreeSet<String> {
        self.always.into_iter().chain(self.sandbox).collect()
    }

    /// [`Found::all`], and what would count at a higher tier.
    fn noted(self) -> BTreeSet<String> {
        let Found {
            always,
            sandbox,
            higher,
        } = self;
        always.into_iter().chain(sandbox).chain(higher).collect()
    }
}

/// The disabling switches in the settings `text` of `path`, and what it lacks of the sandbox `block`
/// when that lives there.
fn reasons(path: &Path, user: bool, text: &Text, block: Option<&Managed>) -> Found {
    let mut out = Found::default();
    match text {
        Text::Read(text) => {
            let lower = text.to_ascii_lowercase();
            let env = |s: &&str| lower.contains(&s.to_ascii_lowercase());
            if NEEDLES.iter().any(|n| lower.contains(n)) || tamper::ENV_SWITCHES.iter().any(env) {
                out.always = tamper::settings_disable_reasons(text, !user);
            }
            let every = rules::closed_reads(Tier::High);
            let reads = block.map_or(every.as_slice(), Managed::reads);
            out.sandbox = guard::switches(path, text, user, reads);
            if reads.len() < every.len() {
                let higher = guard::switches(path, text, user, &every);
                out.higher = higher.difference(&out.sandbox).cloned().collect();
            }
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
    lock_within(dir, statefile::LOCK_WAIT)
}

/// [`lock`], waited for as long as `wait` ([`allowance`]).
fn lock_within(dir: &DataDir, wait: Duration) -> Option<FileLock> {
    let usable = dir.trusted && statefile::create_dir_private(&dir.path).is_ok();
    usable
        .then(|| FileLock::acquire_within(&dir.path, LOCK_FILE, allowance(wait)).ok())
        .flatten()
}

/// `wait`, or ten minutes on a unit-test thread that called [`unhurried`]. Outside unit tests it is
/// always `wait`.
fn allowance(wait: Duration) -> Duration {
    #[cfg(test)]
    if UNHURRIED.with(std::cell::Cell::get) {
        return Duration::from_secs(600);
    }
    wait
}

#[cfg(test)]
std::thread_local! {
    /// Set by [`unhurried`].
    static UNHURRIED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// For the rest of this test thread, a wait for the lock is [`allowance`]'s ten minutes, so that
/// sessions that change settings at once are all noted under the lock however busy the machine is.
#[cfg(test)]
fn unhurried() {
    UNHURRIED.with(|u| u.set(true));
}

/// How long a session start waits for the lock. Sessions that start together note theirs one after
/// the other, and each turn writes two files and syncs them, which on Windows can take a good part of a
/// second: past [`statefile::LOCK_WAIT`] the last of 16 would note theirs unlocked, over the others'. A
/// session start has a minute; a settings change's hook has seconds, so it keeps the shorter wait.
const START_WAIT: Duration = Duration::from_secs(30);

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

/// Whether the state could be stored.
fn store(dir: &DataDir, state: &State) -> bool {
    dir.trusted && statefile::store(dir, STATE_FILE, state).is_ok()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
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
        // Each session waits for the lock as long as it takes: what is checked is that all of
        // them are noted under it, not how fast the machine hands it round.
        let at_once = |what: &(dyn Fn(&str, &Path) + Sync)| {
            let start = std::sync::Barrier::new(ids.len());
            std::thread::scope(|scope| {
                for id in &ids {
                    let project = root.join(id);
                    std::fs::create_dir_all(project.join(".claude")).unwrap();
                    let start = &start;
                    scope.spawn(move || {
                        unhurried();
                        start.wait();
                        what(id, &project);
                    });
                }
            });
        };
        at_once(&|id, project| {
            record_baseline(Some(id), "startup", Some(project), &homes, &data);
        });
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
        let refused = |note: &Note| note.refused.len() == 1;
        assert!(load(&data).sessions.values().all(refused));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A project with its settings files, for one session after the other.
    struct World {
        root: PathBuf,
        data: DataDir,
        project: PathBuf,
        homes: ConfigHomes,
    }

    impl World {
        fn new(name: &str) -> World {
            let nanos = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let name = format!("sas-config-{name}-{}-{nanos}", std::process::id());
            let root = std::env::temp_dir().join(name);
            let project = root.join("p");
            std::fs::create_dir_all(project.join(".claude")).unwrap();
            std::fs::create_dir_all(root.join("home/.claude")).unwrap();
            let homes = ConfigHomes {
                home: Some(root.join("home")),
                project_dir: Some(project.clone()),
                ..ConfigHomes::default()
            };
            let data = DataDir {
                path: root.join("data"),
                trusted: true,
            };
            World {
                root,
                data,
                project,
                homes,
            }
        }

        fn file(&self, source: &str) -> PathBuf {
            match source {
                "user_settings" => self.root.join("home/.claude/settings.json"),
                "project_settings" => self.project.join(".claude/settings.json"),
                _ => self.project.join(".claude/settings.local.json"),
            }
        }

        fn put(&self, source: &str, body: &str) {
            std::fs::write(self.file(source), body).unwrap();
        }

        fn start(&self, id: &str, source: &str) {
            let project = Some(self.project.as_path());
            record_baseline(Some(id), source, project, &self.homes, &self.data);
        }

        fn judge(&self, id: &str, source: &str) -> Judgement {
            let input = json!({
                "hook_event_name": "ConfigChange",
                "source": source,
                "file_path": self.file(source).to_string_lossy(),
                "session_id": id,
                "cwd": self.project.to_string_lossy(),
            });
            judge(&input, &self.homes, &self.data).unwrap()
        }

        fn prompt(&self, id: &str) {
            let project = Some(self.project.as_path());
            settle(Some(id), project, &self.homes, &self.data);
        }

        /// The file was changed a while ago.
        fn age(&self, source: &str) {
            AGED.with(|aged| aged.borrow_mut().push(self.file(source)));
        }

        /// Whether the change is kept out, noted.
        fn blocks(&self, id: &str, source: &str) -> bool {
            let judgement = self.judge(id, source);
            judgement.remember(&self.data);
            judgement.blocked.is_some()
        }
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    const HOOKS_OFF: &str = r#"{"disableAllHooks":true}"#;

    /// `/hooks` and `/sandbox` write a settings file without a hook in their own session.
    #[test]
    fn what_the_user_chose_in_claude_code_keeps_no_other_change_out() {
        let w = World::new("menu");
        w.start("a", "startup");
        w.start("b", "startup");
        w.put("local_settings", HOOKS_OFF);
        // Another open session hears of it as of any change, and goes on without it.
        assert!(w.blocks("b", "local_settings"));
        w.put("user_settings", r#"{"model":"opus"}"#);
        assert!(w.blocks("b", "user_settings"));
        // It is off in this one already, and stays the user's: from the next prompt on also when
        // something else in that file changes.
        assert!(!w.blocks("a", "user_settings"));
        let on = |id: &str| load(&w.data).sessions[id].on.len();
        w.prompt("a");
        assert_eq!(on("a"), 0, "a hook for it may still be at work");
        w.age("local_settings");
        w.prompt("a");
        w.prompt("b");
        assert_eq!((on("a"), on("b")), (1, 0));
        w.put(
            "local_settings",
            r#"{"disableAllHooks":true,"model":"opus"}"#,
        );
        assert!(!w.blocks("a", "local_settings"));
        assert!(w.blocks("b", "local_settings"));
    }

    /// A file may be read while it is being written.
    #[test]
    fn what_is_in_a_file_for_a_moment_is_not_noted() {
        let w = World::new("moment");
        w.start("a", "startup");
        w.put("local_settings", HOOKS_OFF);
        w.put("user_settings", r#"{"model":"opus"}"#);
        assert!(!w.blocks("a", "user_settings"));
        w.put("local_settings", "{}");
        w.put("local_settings", HOOKS_OFF);
        assert!(w.blocks("a", "local_settings"));
    }

    /// Claude Code tells of a change while one session ends and the next begins.
    #[test]
    fn a_refusal_between_two_sessions_of_a_process_is_kept() {
        let w = World::new("between");
        w.start("a", "startup");
        goes_on(&w.data, Some("a"), &w.project);
        w.put("local_settings", HOOKS_OFF);
        assert!(w.blocks("b", "local_settings"));
        w.start("b", "clear");
        w.put("user_settings", r#"{"model":"opus"}"#);
        assert!(w.blocks("b", "user_settings"));
    }

    /// `SessionEnd` hooks are cut off after little more than a second.
    #[test]
    fn what_was_refused_outlives_an_end_nobody_noticed() {
        let w = World::new("unnoticed");
        let own = r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#;
        w.put("user_settings", own);
        w.start("a", "startup");
        w.put("local_settings", HOOKS_OFF);
        assert!(w.blocks("a", "local_settings"));
        w.start("b", "clear");
        w.put("project_settings", r#"{"model":"opus"}"#);
        assert!(w.blocks("b", "project_settings"));
        // What the user had on before is on.
        w.put("local_settings", "{}");
        assert!(!w.blocks("b", "local_settings"));
        w.put(
            "user_settings",
            &own.replacen('{', r#"{"model":"opus","#, 1),
        );
        assert!(!w.blocks("b", "user_settings"));
        // A session that begins in a process of its own has what is in the files.
        w.put("local_settings", HOOKS_OFF);
        assert!(w.blocks("b", "local_settings"));
        w.start("c", "resume");
        assert!(!w.blocks("c", "local_settings"));
    }

    /// Two files may change at once, each with a hook of its own.
    #[test]
    fn a_change_waits_for_the_answer_to_one_made_at_the_same_moment() {
        let w = World::new("burst");
        w.start("a", "startup");
        w.put("local_settings", HOOKS_OFF);
        w.put("user_settings", r#"{"model":"opus"}"#);
        std::thread::scope(|scope| {
            let harmless = scope.spawn(|| w.blocks("a", "user_settings"));
            std::thread::sleep(Duration::from_millis(400));
            assert!(w.blocks("a", "local_settings"));
            assert!(harmless.join().unwrap());
        });
    }

    #[test]
    fn a_refusal_lasts_as_long_as_the_process() {
        let w = World::new("lasts");
        for (how, goes_on) in [
            ("clear", true),
            ("resume", true),
            ("fork", true),
            ("compact", true),
            ("startup", false),
            ("resume", false),
            ("fork", false),
        ] {
            w.put("user_settings", "{}");
            w.start("a", "startup");
            w.put("user_settings", HOOKS_OFF);
            assert!(w.blocks("a", "user_settings"));
            let news = |id: &str| w.judge(id, "user_settings").blocked.map(|b| b.is_news);
            assert_eq!(news("a"), Some(false), "{how}: told once");
            // Another process has it on, which changes nothing for this one.
            w.start("other", "startup");
            assert_eq!(news("other"), None, "{how}");
            let next = if how == "compact" { "a" } else { "b" };
            match (next, goes_on) {
                ("b", true) => super::goes_on(&w.data, Some("a"), &w.project),
                ("b", false) => end(&w.data, Some("a")),
                _ => {}
            }
            w.start(next, how);
            let expected = goes_on.then_some(false);
            assert_eq!(news(next), expected, "{how}, goes on: {goes_on}");
            w.put("project_settings", r#"{"model":"opus"}"#);
            assert_eq!(w.blocks(next, "project_settings"), goes_on, "{how}");
            // What was on before is on after it.
            w.put("user_settings", "{}");
            assert!(!w.blocks(next, "user_settings"), "{how}");
        }
    }

    /// The hook ran out of time, or could not note its answer.
    #[test]
    fn an_answer_that_is_not_noted_leaves_the_session_strict() {
        let w = World::new("strict");
        w.start("a", "startup");
        w.put("local_settings", HOOKS_OFF);
        assert!(w.judge("a", "local_settings").blocked.is_some());
        leave_unanswered(&w.data, "a");
        for next in ["a", "b"] {
            if next == "b" {
                goes_on(&w.data, Some("a"), &w.project);
                w.start("b", "clear");
            }
            w.put("user_settings", r#"{"model":"opus"}"#);
            assert!(w.judge(next, "user_settings").blocked.is_some(), "{next}");
        }
        // Once it is noted there is nothing left to guess.
        assert!(w.blocks("b", "user_settings"));
        assert!(!load(&w.data).sessions["b"].unanswered);
        w.put("local_settings", "{}");
        assert!(!w.blocks("b", "local_settings"));
        w.put("user_settings", r#"{"model":"haiku"}"#);
        assert!(!w.blocks("b", "user_settings"));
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
