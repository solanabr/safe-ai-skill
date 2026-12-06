//! Keep the sandbox block safe-ai-skill owns from being weakened behind its back.
//!
//! While a project has a block ([`Managed`]), these turn protection off, like the switches of
//! [`crate::gates::tamper::settings_disable_reasons`]:
//! - a restriction of the block going missing from its own file, or Claude Code no longer reading
//!   that file: it is gone, not JSON, or holds a value that makes it ignored whole ([`client`]);
//! - a setting that does the same from any file the session reads ([`switches`]): `sandbox.enabled:
//!   false`, the user's `sandbox.filesystem.disabled: true`, an exclusion that fits every command, a
//!   read or write carve-out over credentials or the whole home directory.
//!
//! The approved way down is `safe-ai-skill firewall apply <tier>` and its confirmation code.
//!
//! A block is looked up by the file it is in ([`Managed::at`]), and a session's by what was noted at
//! its start ([`Session::noted`]), before where it started: Claude Code settles then which file it
//! reads, while anything in the project may add or change the `.git` entry that decides it.
//!
//! Not judged: other settings that widen the sandbox, such as more `allowedDomains`, a carve-out
//! for a tool, or `allowUnixSockets`, which a project may well need. A change from outside the
//! agent's tools that sets `sandbox.enabled: false` in a file the block's own outranks is let
//! through as well ([`Managed::outranks`]), and so is any such `false`, by anyone, where the block
//! doesn't turn the sandbox on ([`Managed::turns_on`]).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::carveout::CarveOut;
use super::client::{self, Text};
use super::json::{self, Json};
use super::record;
use super::target::{self, Target};
use super::{domain, rules, Prior, Record};
use crate::datadir::DataDir;
use crate::localfs;
use crate::policy::tier;

/// The block safe-ai-skill owns in a settings file, as far as it restricts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Managed {
    /// The target with that file.
    t: Target,
    /// Its restrictions.
    owned: Vec<Setting>,
    /// Whether that is what the last apply wrote. When its record was deleted or forged, it is
    /// everything some tier writes, so only losing one of them tells anything.
    recorded: bool,
    /// The credential stores it closes to sandboxed reads ([`rules::closed_reads`]): every one
    /// unless its record says the tier.
    reads: Vec<&'static str>,
}

/// A setting of the block: `(list, Some(entry))`, or `(setting, None)`.
type Setting = (String, Option<String>);

/// What a settings change took out of a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loss {
    /// The settings file the block is in.
    pub settings: PathBuf,
    /// The settings that went missing, as dotted paths.
    pub paths: Vec<String>,
}

/// A session, as far as its settings files go.
#[derive(Debug, Clone)]
pub struct Session<'a> {
    /// The data dir with the records.
    pub dir: &'a DataDir,
    /// The directory it started in ([`crate::policy::tier::session_dir`]).
    pub start: PathBuf,
    /// The OS user's home (which the environment cannot change), for locating the block.
    pub home: Option<PathBuf>,
    /// The user's own settings file.
    pub user: Option<PathBuf>,
    /// The local settings file it reads, as noted at its start
    /// ([`crate::gates::configchange::record_baseline`]).
    pub noted: Option<PathBuf>,
    /// The worktree of the same repository it is in now, when it did not start there: Claude Code's
    /// `EnterWorktree` takes the project's shared settings along.
    pub moved_to: Option<PathBuf>,
}

impl Session<'_> {
    /// Whether `path` is the user's own settings file.
    pub fn is_user_file(&self, path: &Path) -> bool {
        self.user.as_ref().is_some_and(|u| same_file(u, path))
    }

    /// The project's files Claude Code reads besides the one a block is in.
    pub fn project_files(&self) -> [PathBuf; 2] {
        let dir = self.start.join(".claude");
        [dir.join("settings.json"), dir.join("settings.local.json")]
    }

    /// The shared settings of the worktree the session moved to.
    pub fn moved_file(&self) -> Option<PathBuf> {
        Some(self.moved_to.as_ref()?.join(".claude/settings.json"))
    }

    /// Whether `path` is the shared settings file of a worktree the session could move to.
    fn is_worktrees(&self, path: &Path) -> bool {
        let name = path.file_name().and_then(|n| n.to_str());
        let root = path.parent().and_then(Path::parent);
        name.is_some_and(|n| n.eq_ignore_ascii_case("settings.json"))
            && root.is_some_and(|root| tier::is_worktree_of(root, &tier::project_root(&self.start)))
    }

    /// The setting that such a write gives a value which may make Claude Code ignore the file, when a
    /// block is in it ([`client::unclear`]).
    pub fn unclear(&self, path: &Path, before: &str, after: &str) -> Option<String> {
        if localfs::is_foreign(path) {
            return None;
        }
        self.block_in(path)?;
        let (before, after) = (
            client::settings(before).ok()?,
            client::settings(after).ok()?,
        );
        client::unclear(&before, &after)
    }

    /// The block in the settings file `path`.
    fn block_in(&self, path: &Path) -> Option<Managed> {
        Managed::at(self.dir, path).or_else(|| {
            // Another name of the session's own file: a hard link.
            Managed::of(self).filter(|b| same_file(path, b.settings()))
        })
    }

    /// How a write that takes the settings file `path` from `before` to `after` weakens a block, if
    /// it does: the end of "this change …".
    pub fn weakens(&self, path: &Path, before: &str, after: &str) -> Option<String> {
        if localfs::is_foreign(path) {
            return None;
        }
        if let Some(block) = self.block_in(path) {
            return block.weakens(before, after);
        }
        let user = self.is_user_file(path);
        // It matters in a file that is read together with a block: this session's, or the shared
        // one beside another project's.
        let read_here = user
            || self.project_files().iter().any(|f| same_file(f, path))
            || self.is_worktrees(path);
        let beside = path.with_file_name("settings.local.json");
        let block = read_here
            .then(|| Managed::of(self))
            .flatten()
            .or_else(|| Managed::at(self.dir, &beside))?;
        let counts = |s: &String| block.turns_on() || s != ENABLED_FALSE;
        new_switch(path, before, after, user, block.reads(), counts)
    }
}

impl Managed {
    /// The block in the settings file `path`; `None` when safe-ai-skill has none there.
    pub fn at(dir: &DataDir, path: &Path) -> Option<Managed> {
        if dir.is_unresolved() {
            return None;
        }
        let resolved = path
            .parent()
            .and_then(|p| Some(localfs::canonicalize(p).ok()?.join(path.file_name()?)));
        let linked = localfs::canonicalize(path).ok();
        [Some(path.to_path_buf()), resolved, linked]
            .into_iter()
            .flatten()
            .find_map(|p| Managed::in_target(dir, target::holding(&p)?))
    }

    /// The block that governs `session`; `None` when safe-ai-skill has none for it. The one it started
    /// with, or the one in the file a session started there now would be given.
    pub fn of(session: &Session<'_>) -> Option<Managed> {
        if session.dir.is_unresolved() {
            return None;
        }
        let noted = session.noted.as_ref();
        noted
            .and_then(|file| Managed::at(session.dir, file))
            .or_else(|| {
                let t = target::locate(&session.start, session.home.as_deref());
                Managed::in_target(session.dir, t)
            })
    }

    fn in_target(dir: &DataDir, t: Target) -> Option<Managed> {
        let mut prior = super::prior(dir, &t);
        if matches!(&prior, Prior::Applied(r) if r.sha256.is_empty()) {
            // Another hook is changing the block: judge by what it makes of it.
            let _held = record::lock(dir, &t);
            prior = super::prior(dir, &t);
        }
        let every = || rules::closed_reads(tier::Tier::High);
        let (owned, recorded, reads) = match prior {
            Prior::Applied(r) => (restrictions_of(&t, &r), true, rules::closed_reads(r.tier)),
            Prior::Untrusted(Some(r)) => (restrictions_of(&t, &r), true, every()),
            Prior::FailClosed => (every_restriction(&t), false, every()),
            Prior::None | Prior::Untrusted(None) => return None,
        };
        (!owned.is_empty()).then_some(Managed {
            t,
            owned,
            recorded,
            reads,
        })
    }

    /// The credential stores it closes to sandboxed reads.
    pub fn reads(&self) -> &[&'static str] {
        &self.reads
    }

    /// Whether it turns the sandbox on. One that doesn't, such as a block at Relaxed that an earlier build
    /// of this one wrote until the next session start puts the switch in, has no business with a `false`
    /// elsewhere.
    pub fn turns_on(&self) -> bool {
        self.owned
            .iter()
            .any(|(path, entry)| path == rules::ENABLED && entry.is_none())
    }

    /// The settings file holding the block.
    pub fn settings(&self) -> &Path {
        &self.t.settings
    }

    /// Whether `path` is that file.
    pub fn is_in(&self, path: &Path) -> bool {
        same_file(path, self.settings())
    }

    /// Whether `switch`, found in another file than the block's, has no effect on it: `sandbox.enabled:
    /// false`, while the block's own says `true`, or where the block doesn't turn the sandbox on. Claude
    /// Code takes the local file's value over the project's and the user's (checked live on 2.1.330), and
    /// the kit writes a `false` into the project's when its tier goes to Off.
    pub fn outranks(&self, switch: &str) -> bool {
        let on = |text: &str| {
            client::settings(text)
                .is_ok_and(|doc| doc.at(rules::ENABLED) == Some(&Json::Bool(true)))
        };
        switch == ENABLED_FALSE
            && (!self.turns_on()
                || matches!(client::read(self.settings()), Text::Read(text) if on(&text)))
    }

    /// How going from `before` to `after` weakens the block, when they are texts of its own file.
    fn weakens(&self, before: &str, after: &str) -> Option<String> {
        match (self.missing(before), self.missing(after)) {
            (Ok(_), Err(why)) => return Some(ignored(&why)),
            (Ok(had), Ok(has)) => {
                let mut gone = has.difference(&had);
                if let Some(first) = gone.next() {
                    let first = label(first);
                    return Some(match gone.count() {
                        0 => format!("removes the sandbox setting `{first}`"),
                        more => format!(
                            "removes {} of the sandbox settings safe-ai-skill keeps there \
                             (`{first}`, …)",
                            more + 1
                        ),
                    });
                }
            }
            // It was ignored already: nothing in it held.
            (Err(_), _) => return None,
        }
        new_switch(self.settings(), before, after, false, self.reads(), |s| {
            s != ENABLED_FALSE
        })
    }

    /// What the block's own file, as `text`, lacks of it, one reason each.
    pub fn removals(&self, text: &Text) -> BTreeSet<String> {
        let one = |reason: String| BTreeSet::from([reason]);
        let text = match text {
            Text::Missing => "",
            Text::Unreadable => return one(ignored("cannot be read")),
            Text::Read(text) => text,
        };
        match self.missing(text) {
            Err(why) => one(ignored(&why)),
            Ok(_) if !self.recorded => {
                let data = super::domain_of(&self.t, true).data;
                let there = json::parse(text)
                    .is_ok_and(|doc| record::recognised(&doc, &self.t, &data).is_some());
                if there {
                    BTreeSet::new()
                } else {
                    one("removes the sandbox settings safe-ai-skill keeps there".to_string())
                }
            }
            Ok(missing) => missing.iter().map(removal).collect(),
        }
    }

    /// The settings the block's own file lacks, as `text`, without those whose reason
    /// ([`Managed::removals`]) is in `known`.
    pub fn lost(&self, text: &Text, known: &BTreeSet<String>) -> Loss {
        // Also where a value in the way makes Claude Code ignore the file: taking it out helps.
        let doc = match text {
            Text::Read(text) => json::parse_lossy(text).ok(),
            Text::Missing => Some(Json::Obj(Vec::new())),
            Text::Unreadable => None,
        };
        let absent = doc.map(|doc| self.absent_from(&doc)).unwrap_or_default();
        let mut paths: Vec<String> = absent
            .into_iter()
            .filter(|setting| !known.contains(&removal(setting)))
            .map(|(path, _)| path)
            .collect();
        paths.dedup();
        Loss {
            settings: self.settings().to_path_buf(),
            paths,
        }
    }

    /// The restrictions of the block `text` lacks, or why Claude Code ignores it.
    fn missing(&self, text: &str) -> Result<BTreeSet<Setting>, String> {
        client::settings(text).map(|doc| self.absent_from(&doc))
    }

    /// The restrictions of the block that are not in `doc`.
    fn absent_from(&self, doc: &Json) -> BTreeSet<Setting> {
        let lacks = |(path, entry): &&Setting| match entry {
            Some(e) => !doc
                .at(path)
                .is_some_and(|list| list.strings().contains(&e.as_str())),
            None => doc.at(path) != Some(&Json::Bool(true)),
        };
        self.owned.iter().filter(lacks).cloned().collect()
    }
}

fn label((path, entry): &Setting) -> String {
    format!("{path}: {}", entry.as_deref().unwrap_or("true"))
}

fn removal(setting: &Setting) -> String {
    format!("removes the sandbox setting `{}`", label(setting))
}

/// How [`Managed::removals`] puts it that `sandbox.enabled` is not `true`.
pub fn enabled_removed() -> String {
    removal(&("sandbox.enabled".to_string(), None))
}

fn ignored(why: &str) -> String {
    format!("{why}, so Claude Code ignores the whole file, the sandbox settings included")
}

fn entries<'a>(list: &'a str, of: impl IntoIterator<Item = String> + 'a) -> Vec<Setting> {
    of.into_iter()
        .map(|e| (list.to_string(), Some(e)))
        .collect()
}

/// The restrictions in the block of `record`: the ones it names, and, while that is the block this
/// engine writes, the ones its tier sets. A record never names what the user had in the file already
/// (the `/sandbox` menu writes `sandbox.enabled: true` there), and the block needs those too. Of a
/// change that was never finished, the tier it was going to.
fn restrictions_of(t: &Target, record: &Record) -> Vec<Setting> {
    let unfinished = record.sha256.is_empty();
    let newer = record.rule_set_version > rules::RULE_SET_VERSION;
    // Written with the Solana rules on or off: the block that matches the record.
    let block = [true, false]
        .into_iter()
        .filter_map(|solana| {
            super::block_for(t, record.tier, &super::domain_of(t, solana).data).ok()
        })
        .find(|b| unfinished || (!newer && super::up_to_date(record, b)));
    let named = (!unfinished).then_some(record);
    let mut out: Vec<Setting> = Vec::new();
    for path in rules::RESTRICTING_LISTS {
        let recorded = named.and_then(|r| r.rule_ids.get(*path));
        let generated = block.iter().flat_map(|b| b.list(path));
        out.extend(entries(
            path,
            recorded.into_iter().flatten().chain(generated).cloned(),
        ));
    }
    let recorded = named.iter().flat_map(|r| &r.scalars).map(String::as_str);
    let generated = block.iter().flat_map(|b| b.scalars.iter().copied());
    let scalars = recorded.chain(generated);
    out.extend(
        scalars
            .filter(|s| !rules::OPENING_SCALARS.contains(s))
            .map(|s| (s.to_string(), None)),
    );
    out.sort();
    out.dedup();
    out
}

/// Every restriction some tier can write for `t`.
fn every_restriction(t: &Target) -> Vec<Setting> {
    let data = super::domain_of(t, true).data;
    let mut out: Vec<Setting> = Vec::new();
    for path in rules::RESTRICTING_LISTS {
        out.extend(entries(path, super::emittable(t, &data, path)));
    }
    let scalars = rules::SCALARS.iter();
    out.extend(
        scalars
            .filter(|s| !rules::OPENING_SCALARS.contains(s))
            .map(|s| ((*s).to_string(), None)),
    );
    out
}

/// How [`switches`] puts it that it is `false`.
pub const ENABLED_FALSE: &str = "sets `sandbox.enabled` to false";
const FILESYSTEM_DISABLED: &str = "sets `sandbox.filesystem.disabled`";

/// Whether the one of [`switches`] lets any command out of the sandbox.
pub fn lets_out(switch: &str) -> bool {
    switch.starts_with(LETS_OUT)
}

const LETS_OUT: &str = "runs `";

/// The first of [`switches`] that `after` has and `before` has not, of those that `counts`.
fn new_switch(
    file: &Path,
    before: &str,
    after: &str,
    user: bool,
    reads: &[&str],
    counts: impl Fn(&String) -> bool,
) -> Option<String> {
    let had = switches(file, before, user, reads);
    switches(file, after, user, reads)
        .into_iter()
        .filter(counts)
        .find(|s| !had.contains(s))
}

/// The settings in `text`, of the settings file `file`, that switch a block off without being in its way.
/// `user`: whether it is the user's own, the only one of theirs and the project's whose
/// `sandbox.filesystem.disabled` Claude Code honours (docs: sandboxing.md; checked on 2.1.330). `reads`:
/// the credential stores the block closes to reads ([`Managed::reads`]).
pub fn switches(file: &Path, text: &str, user: bool, reads: &[&str]) -> BTreeSet<String> {
    // Of the project's files the directory they are for, of the user's the one it is in.
    let dir = file.parent().unwrap_or(file);
    let base = if user {
        dir
    } else {
        dir.parent().unwrap_or(dir)
    };
    let mut out = BTreeSet::new();
    let (disabled, unfenced) = match json::parse_lossy(text) {
        Ok(doc) => {
            out.extend(openings(&doc, base, reads));
            (
                doc.at("sandbox.enabled") == Some(&Json::Bool(false)),
                doc.at("sandbox.filesystem.disabled") == Some(&Json::Bool(true)),
            )
        }
        // Not JSON (an edit's own text, a file cut short): the words are enough.
        Err(_) => {
            let flat: String = crate::gates::tamper::decode_json_escapes(text)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            let sandbox = flat.contains("\"sandbox\"");
            (
                sandbox && flat.contains("\"enabled\":false"),
                sandbox && flat.contains("\"disabled\":true"),
            )
        }
    };
    if disabled {
        out.insert(ENABLED_FALSE.to_string());
    }
    if unfenced && user {
        out.insert(FILESYSTEM_DISABLED.to_string());
    }
    out
}

/// The lists in `doc` that open what the block closes. `base`: where its relative paths go from.
fn openings(doc: &Json, base: &Path, reads: &[&str]) -> Vec<String> {
    let list = |path: &str| doc.at(path).map(Json::strings).unwrap_or_default();
    let shown = |entry: &str| -> String {
        entry
            .chars()
            .filter(|c| !c.is_control() && *c != '`')
            .take(60)
            .collect()
    };
    let mut out = Vec::new();
    for pattern in list("sandbox.excludedCommands") {
        if domain::fits_any_command(pattern) {
            out.push(format!("{LETS_OUT}{}` outside the sandbox", shown(pattern)));
        }
    }
    for path in list("sandbox.filesystem.allowRead") {
        if CarveOut::read(path, base).opens_credentials(reads) {
            out.push(format!("opens `{}` to sandboxed reads", shown(path)));
        }
    }
    for path in list("sandbox.filesystem.allowWrite") {
        if CarveOut::read(path, base).opens_home() {
            out.push(format!("opens `{}` to sandboxed writes", shown(path)));
        }
    }
    out
}

/// Whether two paths name one file: the same resolved path (letter case aside), or one inode.
pub fn same_file(a: &Path, b: &Path) -> bool {
    let key = |p: &Path| {
        let dir = p
            .parent()
            .map(|d| localfs::canonicalize(d).unwrap_or_else(|_| d.into()));
        let path = match (dir, p.file_name()) {
            (Some(dir), Some(name)) => dir.join(name),
            _ => p.to_path_buf(),
        };
        target::simplified(path).to_string_lossy().to_lowercase()
    };
    key(a) == key(b) || same_inode(a, b)
}

#[cfg(unix)]
fn same_inode(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (localfs::metadata(a), localfs::metadata(b)) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}

#[cfg(not(unix))]
fn same_inode(_a: &Path, _b: &Path) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switches_are_read_as_claude_code_reads_the_file() {
        let file = Path::new("/home/u/.claude/settings.json");
        let all = rules::closed_reads(tier::Tier::High);
        let found = |text: &str| {
            switches(file, text, true, &all)
                .into_iter()
                .collect::<Vec<_>>()
        };
        assert_eq!(found(r#"{"sandbox":{"enabled":false}}"#), [ENABLED_FALSE]);
        let unfenced = r#"{"sandbox":{"filesystem":{"disabled":true}}}"#;
        assert_eq!(found(unfenced), [FILESYSTEM_DISABLED]);
        assert!(
            switches(file, unfenced, false, &all).is_empty(),
            "the user's file only"
        );
        // The last of a repeated key wins, and JSON escapes spell the same key.
        assert_eq!(
            found(r#"{"sandbox":{"enabled":true},"sandbox":{"enabled":false}}"#),
            [ENABLED_FALSE]
        );
        assert_eq!(found(r#"{"sandbox":{"enabled":false}}"#), [ENABLED_FALSE]);
        assert_eq!(found(r#""sandbox": { "enabled": false, "#), [ENABLED_FALSE]);
        assert_eq!(found(r#""sandbox": { "enabled": false, "#), [ENABLED_FALSE]);
        for text in [
            "",
            "{}",
            r#"{"sandbox":{"enabled":true}}"#,
            r#"{"sandbox":{"filesystem":{"disabled":false}}}"#,
            r#"{"enabled":false}"#,
            r#""enabled": false"#,
        ] {
            assert!(found(text).is_empty(), "{text}");
        }
    }
}
