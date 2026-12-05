//! Append-only audit log (`${CLAUDE_PLUGIN_DATA}/audit.jsonl`), rotated at [`MAX_AUDIT_BYTES`].
//!
//! Every gated decision appends one JSON line. `main.rs` builds the entry (it owns the
//! raw stdin used for `input_sha256`). Each line is one write on an `O_APPEND` handle, so lines
//! from concurrent hook processes never interleave. An append that finds the log at the cap
//! first renames it to [`PREVIOUS_AUDIT_FILE`], replacing the generation kept before; the size
//! check and the rename run under [`AUDIT_LOCK`], so appenders racing past the cap rotate once.

use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use sha2::{Digest, Sha256};

/// The log, in the data dir.
pub const AUDIT_FILE: &str = "audit.jsonl";
/// The previous generation, kept by the last rotation.
pub const PREVIOUS_AUDIT_FILE: &str = "audit.jsonl.1";
/// Size at which the log rotates.
pub const MAX_AUDIT_BYTES: u64 = 16 << 20;
/// Lock file serializing rotation.
const AUDIT_LOCK: &str = "audit.lock";

/// One audit record.
#[derive(Debug, Serialize)]
pub struct AuditEntry {
    /// Epoch seconds.
    pub ts: u64,
    /// Session id (empty when unknown).
    pub session_id: String,
    /// Tool name that triggered the gate.
    pub tool: String,
    /// Action classification (scope label, or `unreadable` for an unparsed payload).
    pub classification: String,
    /// Final decision label (`allow`/`ask`/`deny`/`defer`).
    pub decision: String,
    /// Decision reason (empty for allow; for defer, only an ask a headless run let through).
    pub reason: String,
    /// SHA-256 (hex) of the raw stdin payload.
    pub input_sha256: String,
}

impl AuditEntry {
    /// Construct an entry with `ts` set to the current epoch seconds.
    pub fn new(
        session_id: impl Into<String>,
        tool: impl Into<String>,
        classification: impl Into<String>,
        decision: impl Into<String>,
        reason: impl Into<String>,
        input_sha256: impl Into<String>,
    ) -> Self {
        AuditEntry {
            ts: now_secs(),
            session_id: session_id.into(),
            tool: tool.into(),
            classification: classification.into(),
            decision: decision.into(),
            reason: reason.into(),
            input_sha256: input_sha256.into(),
        }
    }
}

/// Hex SHA-256 of `bytes`. Used by `main.rs` to fingerprint the raw stdin payload.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Append `entry` as one JSON line to `${plugin_data}/audit.jsonl`, creating the directory
/// (mode 0700, as for state files: the standalone data dir may not exist yet) if needed, and
/// rotating a log that has reached [`MAX_AUDIT_BYTES`].
pub fn append(entry: &AuditEntry, plugin_data: &Path) -> std::io::Result<()> {
    crate::statefile::create_dir_private(plugin_data)?;
    let mut line = serde_json::to_vec(entry)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    line.push(b'\n');
    let path = plugin_data.join(AUDIT_FILE);
    let mut file = open_log(&path)?;
    if file.metadata().is_ok_and(|m| m.len() >= MAX_AUDIT_BYTES) && rotate(plugin_data, &path) {
        file = open_log(&path)?;
    }
    file.write_all(&line)
}

fn open_log(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
}

/// Under [`AUDIT_LOCK`] (held for one stat and one rename), move the log to
/// [`PREVIOUS_AUDIT_FILE`] if it is still at the cap: another appender may have rotated it
/// since this one looked. Returns whether the log is now a new file to reopen; when the lock or
/// the rename fails, the line goes to the full log and a later append rotates it.
fn rotate(dir: &Path, path: &Path) -> bool {
    let Ok(_lock) = crate::statefile::FileLock::acquire(dir, AUDIT_LOCK) else {
        return false;
    };
    match std::fs::metadata(path) {
        Ok(meta) if meta.len() >= MAX_AUDIT_BYTES => {
            std::fs::rename(path, dir.join(PREVIOUS_AUDIT_FILE)).is_ok()
        }
        _ => true,
    }
}

/// Current time in epoch seconds (0 on clock error; never panics).
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_is_stable_hex() {
        // Known vector for empty input.
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn append_writes_jsonl_line() {
        let dir = std::env::temp_dir().join(format!("safe_ai_skill_audit_{}", std::process::id()));
        let entry = AuditEntry::new("sess", "Bash", "transfer", "ask", "over cap", "deadbeef");
        append(&entry, &dir).unwrap();
        let body = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(body.contains("\"decision\":\"ask\""));
        assert!(body.ends_with('\n'));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn temp(tag: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("safe_ai_skill_audit_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn entry(reason: &str) -> AuditEntry {
        AuditEntry::new("s", "Bash", "other", "ask", reason, "00")
    }

    fn fill_to_cap(path: &Path) {
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(path)
            .unwrap()
            .set_len(MAX_AUDIT_BYTES)
            .unwrap();
    }

    #[test]
    fn a_full_log_rotates_keeping_one_generation() {
        let dir = temp("rotate");
        let log = dir.join(AUDIT_FILE);
        let previous = dir.join(PREVIOUS_AUDIT_FILE);
        fill_to_cap(&log);
        append(&entry("first"), &dir).unwrap();
        assert_eq!(std::fs::metadata(&previous).unwrap().len(), MAX_AUDIT_BYTES);
        let live = std::fs::read_to_string(&log).unwrap();
        assert_eq!(live.lines().count(), 1, "{live}");
        assert!(live.contains("\"reason\":\"first\""), "{live}");

        // Below the cap the log grows as before.
        append(&entry("second"), &dir).unwrap();
        assert_eq!(std::fs::read_to_string(&log).unwrap().lines().count(), 2);

        // Full again: it replaces the previous generation, and no third is kept.
        fill_to_cap(&log);
        append(&entry("third"), &dir).unwrap();
        let kept = std::fs::read(&previous).unwrap();
        assert!(
            kept.starts_with(b"{\"ts\":"),
            "the older generation was not replaced"
        );
        assert!(std::fs::read_to_string(&log)
            .unwrap()
            .contains("\"reason\":\"third\""));
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(AUDIT_FILE))
            .collect();
        names.sort();
        assert_eq!(names, [AUDIT_FILE, PREVIOUS_AUDIT_FILE]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_appends_stay_whole_lines_across_one_rotation() {
        let dir = temp("concurrent");
        // One line that leaves the log about 4 KiB short of the cap.
        let pad = "x".repeat(MAX_AUDIT_BYTES as usize - 4096);
        std::fs::write(dir.join(AUDIT_FILE), format!("{{\"pad\":\"{pad}\"}}\n")).unwrap();
        let writers: Vec<_> = (0..8)
            .map(|t| {
                let dir = dir.clone();
                std::thread::spawn(move || {
                    for i in 0..200 {
                        let reason = format!("{t}-{i}-{}", "r".repeat(300));
                        append(&entry(&reason), &dir).unwrap();
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap();
        }
        let (mut pads, mut entries) = (0, 0);
        for name in [PREVIOUS_AUDIT_FILE, AUDIT_FILE] {
            let body = std::fs::read_to_string(dir.join(name)).unwrap();
            for line in body.lines() {
                let v: serde_json::Value = serde_json::from_str(line)
                    .unwrap_or_else(|e| panic!("torn line in {name}: {e}"));
                if v.get("pad").is_some() {
                    pads += 1;
                } else {
                    entries += 1;
                }
            }
        }
        // Rotated once: the padding line heads the previous generation, and nothing was lost.
        assert_eq!(pads, 1);
        assert_eq!(entries, 8 * 200);
        let previous = std::fs::read(dir.join(PREVIOUS_AUDIT_FILE)).unwrap();
        assert!(previous.starts_with(b"{\"pad\":"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
