//! What safe-ai-skill wrote into a project's settings file, and how to tell when that is not known.
//!
//! Each settings file has a MAC'd state file of its own ([`record_file`]), so that nothing one
//! project does can make another's unreadable. Engines up to 1.3.5 kept one for all
//! ([`RECORD_FILE`]), still read for a project that has no own one yet.
//!
//! A record says which directory it is about ([`Record::place`]): a project made later at the same
//! path starts afresh. A block in the file that no record tells of (the plugin was reinstalled, the
//! project copied or renamed) is told by its content ([`recognised`]).

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::domain::{self, SandboxData};
use super::json::Json;
use super::rules::{self, Block, MachineInputs};
use super::target::Target;
use crate::datadir::DataDir;
use crate::policy::tier::Tier;
use crate::statefile::{self, FileLock, Loaded};

/// The state file earlier engines kept every record in.
pub const RECORD_FILE: &str = "firewall.json";

/// A stem for the files about the settings file `key`.
pub(super) fn stem(key: &str) -> String {
    let digest = Sha256::digest(key.as_bytes());
    let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("firewall-{hex}")
}

/// The state file with the record of the settings file `key` ([`Target::key`]).
pub fn record_file(key: &str) -> String {
    format!("{}.json", stem(key))
}

/// The records in a state file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordFile {
    /// Keyed by the settings file's absolute path.
    #[serde(default)]
    pub targets: BTreeMap<String, Record>,
}

/// What the last apply wrote into one settings file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The tier applied.
    pub tier: Tier,
    /// [`rules::RULE_SET_VERSION`] at the time.
    pub rule_set_version: u32,
    /// The entries written, per list.
    #[serde(default)]
    pub rule_ids: BTreeMap<String, Vec<String>>,
    /// The scalars written.
    #[serde(default)]
    pub scalars: Vec<String>,
    /// sha256 of the generated block: another one now means the rules or the data changed. Empty
    /// while a write is under way, so that an interrupted one is finished.
    pub sha256: String,
    /// Unix seconds of the last finished write; 0 when there was none.
    pub applied_at: u64,
    /// The highest tier the project's files asked for when the user confirmed this lower one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<Tier>,
    /// The tier the kit's tier file named last: naming a higher one is a new ask.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kit: Option<Tier>,
    /// Which directory this is about ([`place`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<String>,
    /// Whether the file was created here and is still to be kept out of commits.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exclude_due: bool,
    /// Whether the user turned the sandbox on themselves: `firewall apply`, or the plugin option at
    /// `on`. Only then does a block at Relaxed hold `sandbox.enabled` ([`Record::chosen`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen: Option<bool>,
}

impl Record {
    /// A record that owns nothing.
    pub(super) fn empty(t: &Target) -> Record {
        Record {
            tier: Tier::Off,
            rule_set_version: 0,
            rule_ids: BTreeMap::new(),
            scalars: Vec::new(),
            sha256: String::new(),
            applied_at: 0,
            accepted: None,
            kit: None,
            place: place(&t.dir),
            exclude_due: false,
            chosen: None,
        }
    }

    /// Whether the user turned the sandbox on themselves. A record that doesn't say is of 1.3.4 or older,
    /// whose blocks only `firewall apply` wrote, or of an earlier build of this one, whose hooks wrote
    /// them unasked.
    pub fn chosen(&self) -> bool {
        self.chosen
            .unwrap_or((1..3).contains(&self.rule_set_version))
    }

    /// Whether the user confirmed this tier in a project whose files ask for `wanted`.
    pub(super) fn keeps_below(&self, wanted: Tier) -> bool {
        self.tier < wanted && self.accepted.is_some_and(|a| wanted <= a)
    }

    /// Whether a write was finished, in the directory that is at `t` now.
    fn tells_of(&self, t: &Target) -> bool {
        let other = |then: &String| place(&t.dir).is_some_and(|now| now != *then);
        self.applied_at > 0 && !self.place.as_ref().is_some_and(other)
    }
}

/// What tells the directory at a path from one made there later: its inode on macOS, where none is
/// ever used again, elsewhere the time it was created. `None` where neither can be told.
pub(super) fn place(dir: &Path) -> Option<String> {
    let meta = std::fs::metadata(dir).ok()?;
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        Some(format!("inode {}", meta.ino()))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let born = meta.created().ok()?;
        let since = born.duration_since(std::time::UNIX_EPOCH).ok()?;
        Some(format!("created {}", since.as_nanos()))
    }
}

/// What the previous apply to a target says, for the lowering decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prior {
    /// Never applied here.
    None,
    /// The authenticated record (trusted data dir).
    Applied(Record),
    /// The record of an untrusted data dir, which the agent may have written: it can only raise
    /// the floor, and lowering is refused.
    Untrusted(Option<Record>),
    /// There was a trusted record, and it was deleted or fails authentication: lowering from it
    /// counts as lowering from High.
    FailClosed,
}

impl Prior {
    /// The record, trusted or not.
    pub fn record(&self) -> Option<&Record> {
        match self {
            Prior::Applied(r) | Prior::Untrusted(Some(r)) => Some(r),
            _ => None,
        }
    }

    /// The tier a lowering is measured from, by the record alone.
    pub fn floor(&self) -> Option<Tier> {
        match self {
            Prior::None | Prior::Untrusted(None) => None,
            Prior::Applied(r) | Prior::Untrusted(Some(r)) => Some(r.tier),
            Prior::FailClosed => Some(Tier::High),
        }
    }
}

/// The previous apply to `t`.
pub fn prior(dir: &DataDir, t: &Target) -> Prior {
    let key = t.key();
    let of = |loaded: &Loaded<RecordFile>| match loaded {
        Loaded::Valid(f) => f.targets.get(&key).filter(|r| r.tells_of(t)).cloned(),
        _ => None,
    };
    let name = record_file(&key);
    let own = statefile::load::<RecordFile>(dir, &name);
    let shared = statefile::load::<RecordFile>(dir, RECORD_FILE);
    if !dir.trusted {
        return Prior::Untrusted(of(&own).or_else(|| of(&shared)));
    }
    match own {
        Loaded::Valid(_) => return of(&own).map_or(Prior::None, Prior::Applied),
        Loaded::Tampered => return Prior::FailClosed,
        Loaded::Missing => {}
    }
    let lost = match statefile::listed(dir, &name) {
        Some(true) => return Prior::FailClosed,
        Some(false) => match shared {
            Loaded::Valid(_) => return of(&shared).map_or(Prior::None, Prior::Applied),
            Loaded::Missing => statefile::was_stored(dir, RECORD_FILE),
            Loaded::Tampered => true,
        },
        // Nothing is left that says which records there were.
        None => true,
    };
    // Then only a block still in the file says that this project had one.
    let data = super::domain_of(t).data;
    if lost && super::live_doc(t).is_some_and(|doc| recognised(&doc, t, &data).is_some()) {
        Prior::FailClosed
    } else {
        Prior::None
    }
}

/// Store the record of `t`.
pub(super) fn store(dir: &DataDir, t: &Target, record: &Record) -> Result<(), String> {
    let file = RecordFile {
        targets: BTreeMap::from([(t.key(), record.clone())]),
    };
    statefile::store(dir, &record_file(&t.key()), &file)
        .map_err(|e| format!("could not store the firewall record: {e}"))
}

/// Hold the record and the settings file of `t` for a read and a write, so that sessions starting
/// at the same time never work against each other. Other state locks may be taken under this one,
/// never the other way round.
pub(super) fn lock(dir: &DataDir, t: &Target) -> Result<FileLock, String> {
    let name = format!("{}.lock", stem(&t.key()));
    statefile::create_dir_private(&dir.path)
        .map_err(|e| e.to_string())
        .and_then(|()| FileLock::acquire(&dir.path, &name).map_err(|e| e.to_string()))
        .map_err(|e| {
            format!(
                "could not use the firewall record in {}: {e}",
                dir.path.display()
            )
        })
}

/// The block in `doc` that safe-ai-skill wrote and no record tells of, as the record of it.
///
/// Its tier is the highest of which most of what it adds is there, so that a rule or two added by
/// hand make no difference, and only what that tier writes is taken for safe-ai-skill's. What the next
/// tier leaves out again does not count, since a block of that one lacks it. The block
/// names the project it was written for, between `.` and the temp directories: in a copied project
/// that is the original, whose directories go with it.
pub(super) fn recognised(doc: &Json, t: &Target, data: &SandboxData) -> Option<Record> {
    let mut machine = super::machine(t, data.union(domain::builtin()));
    let writes = doc.at("sandbox.filesystem.allowWrite")?.strings();
    let root = writes
        .windows(3)
        .find(|w| w[0] == "." && w[2] == rules::SB_TEMP[0] && Path::new(w[1]).is_absolute())
        .map(|w| w[1].to_string());
    if let Some(root) = root.filter(|r| machine.project_root.as_ref() != Some(r)) {
        machine = MachineInputs {
            git_dir: Some(format!("{root}/.git")),
            project_root: Some(root),
            ..machine
        };
    }
    let has = |path: &str, entry: &str| doc.at(path).is_some_and(|v| v.strings().contains(&entry));
    let mut blocks = Vec::new();
    for tier in [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High] {
        blocks.push((
            tier,
            rules::plan(tier, &super::domains(tier).ok()?, &machine),
        ));
    }
    let mut found: Option<&(Tier, Block)> = None;
    for (i, (tier, block)) in blocks.iter().enumerate().skip(1) {
        let (below, above) = (&blocks[i - 1].1, blocks.get(i + 1));
        let (mut adds, mut there) = (0usize, 0usize);
        for (path, entries) in &block.lists {
            let stays = |e: &&String| above.is_none_or(|(_, b)| b.list(path).contains(e));
            let new = entries.iter().filter(|e| !below.list(path).contains(e));
            for entry in new.filter(stays) {
                adds += 1;
                there += usize::from(has(path, entry));
            }
        }
        if there * 4 >= adds * 3 {
            found = Some(&blocks[i]);
        } else if *tier == Tier::Relaxed {
            return None;
        }
    }
    let (tier, block) = found?;
    let mut record = Record {
        tier: *tier,
        ..Record::empty(t)
    };
    for (path, entries) in &block.lists {
        let retired = rules::retired(path).filter(|e| !entries.iter().any(|entry| entry == e));
        let ours: Vec<String> = entries
            .iter()
            .cloned()
            .chain(retired.map(str::to_string))
            .filter(|e| has(path, e))
            .collect();
        if !ours.is_empty() {
            record.rule_ids.insert((*path).to_string(), ours);
        }
    }
    record.scalars = block
        .scalars
        .iter()
        .filter(|s| rules::holds_scalar(doc, s))
        .map(|s| (*s).to_string())
        .collect();
    // At Relaxed a block holds the switch only by the user's word, unless an earlier build wrote it: one
    // that is there is taken for that word, and never taken away.
    let on = record.scalars.iter().any(|s| s == rules::ENABLED);
    record.chosen = Some(*tier == Tier::Relaxed && on);
    Some(record)
}

#[cfg(test)]
mod tests {
    use super::super::target;
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let p = std::env::temp_dir().join(format!(
            "sas-fw-record-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&p).unwrap();
        std::fs::canonicalize(&p).unwrap()
    }

    fn data_dir(root: &Path) -> DataDir {
        DataDir {
            path: root.join("data"),
            trusted: true,
        }
    }

    #[test]
    fn a_record_counts_once_its_write_is_finished() {
        let root = tmp("finished");
        let project = root.join("proj");
        std::fs::create_dir_all(&project).unwrap();
        let (dir, t) = (data_dir(&root), target::locate(&project, None));
        assert_eq!(prior(&dir, &t), Prior::None);
        let mut rec = Record {
            tier: Tier::High,
            ..Record::empty(&t)
        };
        store(&dir, &t, &rec).unwrap();
        assert_eq!(prior(&dir, &t), Prior::None, "nothing was written yet");
        rec.applied_at = 5;
        store(&dir, &t, &rec).unwrap();
        assert_eq!(prior(&dir, &t), Prior::Applied(rec.clone()));
        // Another directory at the same path knows nothing of it.
        rec.place = Some("somewhere else".into());
        store(&dir, &t, &rec).unwrap();
        assert_eq!(prior(&dir, &t), Prior::None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_shared_file_of_earlier_engines_is_read_until_there_is_an_own_one() {
        let root = tmp("shared");
        let project = root.join("proj");
        std::fs::create_dir_all(&project).unwrap();
        let (dir, t) = (data_dir(&root), target::locate(&project, None));
        let old = Record {
            tier: Tier::Medium,
            applied_at: 5,
            place: None,
            ..Record::empty(&t)
        };
        let file = RecordFile {
            targets: BTreeMap::from([(t.key(), old.clone())]),
        };
        statefile::store(&dir, RECORD_FILE, &file).unwrap();
        assert_eq!(prior(&dir, &t), Prior::Applied(old));
        let own = Record {
            tier: Tier::High,
            applied_at: 6,
            ..Record::empty(&t)
        };
        store(&dir, &t, &own).unwrap();
        assert_eq!(prior(&dir, &t), Prior::Applied(own));
        // Deleted, the own one counts as deleted, not as if the older one held again.
        std::fs::remove_file(dir.path.join(record_file(&t.key()))).unwrap();
        assert_eq!(prior(&dir, &t), Prior::FailClosed);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn each_project_has_its_own_files() {
        assert_ne!(record_file("/a"), record_file("/b"));
        assert_eq!(record_file("/a"), record_file("/a"));
        assert!(record_file("/a").starts_with("firewall-"));
    }
}
