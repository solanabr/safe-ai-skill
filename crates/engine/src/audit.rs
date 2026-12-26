//! Append-only audit log (`${CLAUDE_PLUGIN_DATA}/audit.jsonl`), rotated at [`MAX_AUDIT_BYTES`].
//!
//! Every gated decision appends one JSON line. `main.rs` builds the entry (it owns the
//! raw stdin used for `input_sha256`). An ask, a deny and a defer with a reason also keep what
//! was called, scrubbed and cut short ([`call_text`]); nothing else keeps it. A hook the
//! deadline stopped gets a line of its own from the deadline path, with the hook and the time
//! taken ([`append_once`]). Each line is one write on an `O_APPEND` handle, so lines from
//! concurrent hook processes never interleave. An append that finds the log at the cap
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
    /// What was called, on one line, scrubbed and cut to [`CALL_CHARS`]: only for an ask, a
    /// deny, or a defer that carries a reason ([`keeps_call`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call: Option<String>,
    /// The hook a deadline stopped (`gate-bash`, …); only on the line the deadline path writes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hook: Option<String>,
    /// Milliseconds from the hook's start to the deadline's answer; only on that line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
}

/// Characters kept of a call ([`call_text`]).
pub const CALL_CHARS: usize = 160;

/// Bytes of a call's text scrubbed before it is cut to [`CALL_CHARS`], a run of blanks counting
/// as one ([`scrub_window`]): room for a secret that starts in the kept part to be seen whole,
/// PEM blocks included.
const CALL_WINDOW: usize = 16 << 10;

/// Whether an entry with `decision` and `reason` keeps what was called: an ask, a deny, or a
/// defer with a reason (an ask a headless run let through). No allow, and no defer without one.
pub fn keeps_call(decision: &str, reason: &str) -> bool {
    match decision {
        "ask" | "deny" => true,
        "defer" => !reason.trim().is_empty(),
        _ => false,
    }
}

/// What `tool` was called with, on one line: the command, the file, the search, the URL, or an
/// MCP tool's input. Secret shapes are replaced by `***REDACTED:<kind>***`
/// ([`crate::redact::scrub_env_pairs`], then [`crate::redact::scrub`]), then codes
/// ([`blank_codes`]), before the text is cut to [`CALL_CHARS`]. A call longer than the window
/// ([`scrub_window`]) ends with `…`. `None` for a call with nothing to show.
pub fn call_text(tool: &str, input: Option<&serde_json::Value>) -> Option<String> {
    let field = |key: &str| {
        input
            .and_then(|i| i.get(key))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
    };
    let whole = |input: &serde_json::Value| serde_json::to_string(input).unwrap_or_default();
    let text = match tool {
        "Bash" => field("command")?.to_string(),
        "Read" => field("file_path").or_else(|| field("path"))?.to_string(),
        "Write" | "Edit" | "MultiEdit" => field("file_path")?.to_string(),
        "NotebookEdit" => field("notebook_path")?.to_string(),
        "Grep" | "Glob" => match (field("pattern"), field("path")) {
            (Some(pattern), Some(path)) => format!("{pattern} in {path}"),
            (Some(pattern), None) => pattern.to_string(),
            (None, _) => return None,
        },
        "WebFetch" => field("url")?.to_string(),
        "Skill" => field("skill").or_else(|| field("name"))?.to_string(),
        // The entry names the tool.
        _ => input.map(whole)?,
    };
    let (window, cut) = scrub_window(&text);
    let paired = crate::redact::scrub_env_pairs(&window).unwrap_or(window);
    let scrubbed = crate::redact::scrub(&paired).unwrap_or(paired);
    let mut kept = blank_codes(&scrubbed);
    if let Some(word) = cut {
        if word <= SECRET_WORD {
            drop_short_words(&mut kept);
        }
        kept.push_str(" …");
    }
    let line = crate::refusals::one_line(&kept, CALL_CHARS);
    (!line.is_empty()).then_some(line)
}

/// Most characters of one word of a secret made of many: a word of a seed phrase or a number of a
/// keypair's array, with its quotes and comma.
const SECRET_WORD: usize = 12;

/// Most words of such a secret: a keypair's 64 numbers.
const SECRET_WORDS: usize = 64;

/// Take the short words off the end of `text`, at most [`SECRET_WORDS`] of them: they may be the
/// first part of a secret made of many words that the window's cut parted, which is no shape the
/// scrub knows. This comes after the scrub, which shortens the text, so that they can lie within the
/// characters kept; and a secret that ends before the cut is a marker by then, which is longer.
fn drop_short_words(text: &mut String) {
    for _ in 0..SECRET_WORDS {
        text.truncate(text.trim_end().len());
        let start = text.rfind([' ', '\n']).map_or(0, |blank| blank + 1);
        if text.is_empty() || text[start..].chars().count() > SECRET_WORD {
            return;
        }
        text.truncate(start);
    }
}

/// The start of `text` that [`call_text`] scrubs, and, when anything but blanks was left out, the
/// characters of the first word that is not in it (counted up to one past [`SECRET_WORD`]).
/// Each run of blanks (whitespace or control characters) becomes one newline when it holds one,
/// so a PEM block keeps its lines, else one space. A run counts once toward [`CALL_WINDOW`], as
/// the kept line shows it, so a secret that starts in the kept part reaches the scrub whole
/// however many blanks come before it. Where the window cuts a word, the word goes: its first
/// part is no shape the scrub knows.
fn scrub_window(text: &str) -> (String, Option<usize>) {
    let blank = |c: char| c.is_whitespace() || c.is_control();
    let mut out = String::with_capacity(text.len().min(CALL_WINDOW));
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if blank(c) {
            let mut newline = c == '\n';
            while chars.peek().is_some_and(|next| blank(*next)) {
                newline |= chars.next() == Some('\n');
            }
            if out.len() >= CALL_WINDOW {
                let word = chars.take_while(|c| !blank(*c));
                let word = word.take(SECRET_WORD + 1).count();
                return (out, (word > 0).then_some(word));
            }
            out.push(if newline { '\n' } else { ' ' });
        } else if out.len() + c.len_utf8() > CALL_WINDOW {
            let rest = chars.take_while(|c| !blank(*c)).take(SECRET_WORD + 1);
            let start = out.rfind([' ', '\n']).map_or(0, |blank| blank + 1);
            let word = out[start..].chars().count() + 1 + rest.count();
            out.truncate(start);
            return (out, Some(word));
        } else {
            out.push(c);
        }
    }
    (out, None)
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
            call: None,
            hook: None,
            elapsed_ms: None,
        }
    }

    /// This entry with what was called ([`call_text`]).
    pub fn with_call(mut self, call: Option<String>) -> Self {
        self.call = call;
        self
    }

    /// This entry as the deadline's: the `hook` it stopped and the milliseconds it took.
    pub fn with_deadline(mut self, hook: &str, elapsed_ms: u64) -> Self {
        self.hook = Some(hook.to_string());
        self.elapsed_ms = Some(elapsed_ms);
        self
    }
}

/// `text` with each standalone run of exactly [`crate::confirm::NONCE_DIGITS`] digits, the shape
/// of a confirmation code, replaced by `***REDACTED:code***`: the code is for the person alone,
/// and `status`, which the agent may run, shows the calls kept. It runs after the scrub, which
/// needs a secret's digits to know it (a Telegram bot token's eight-digit id).
fn blank_codes(text: &str) -> String {
    let bytes = text.as_bytes();
    let word = |at: Option<&u8>| at.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
    let mut out = String::with_capacity(text.len());
    let (mut cursor, mut i) = (0, 0);
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        let before = start.checked_sub(1).and_then(|p| bytes.get(p));
        if i - start == crate::confirm::NONCE_DIGITS && !word(before) && !word(bytes.get(i)) {
            // Digits are ASCII, so both ends are char boundaries.
            out.push_str(&text[cursor..start]);
            out.push_str("***REDACTED:code***");
            cursor = i;
        }
    }
    out.push_str(&text[cursor..]);
    out
}

/// One `status` line for an entry that kept its call or that a deadline wrote: how long ago (or
/// `just now`, under a minute), the decision, the tool, what was called and the reason's first
/// clause ([`crate::refusals::short_reason`]), then for a deadline the hook and the
/// milliseconds. `None` for any other entry.
pub fn interruption_line(entry: &serde_json::Value, now: u64) -> Option<String> {
    let text = |key: &str| entry.get(key).and_then(serde_json::Value::as_str);
    let call = match (text("call"), text("hook")) {
        (Some(call), _) => call,
        (None, Some(_)) => "(the call was not read yet)",
        (None, None) => return None,
    };
    let ts = entry
        .get("ts")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(now);
    let tool = text("tool").filter(|t| !t.is_empty()).unwrap_or("?");
    let when = match now.saturating_sub(ts) {
        secs if secs < 60 => "just now".to_string(),
        secs => format!("{} ago", crate::refusals::ago(secs)),
    };
    let mut line = format!(
        "{when}, {}, {tool}: {call}",
        text("decision").unwrap_or("?")
    );
    let why = crate::refusals::short_reason(text("reason").unwrap_or_default());
    if !why.is_empty() {
        line.push_str(" | ");
        line.push_str(&why);
    }
    let elapsed = entry.get("elapsed_ms").and_then(serde_json::Value::as_u64);
    if let (Some(hook), Some(ms)) = (text("hook"), elapsed) {
        line.push_str(&format!(" ({hook}, {ms} ms)"));
    }
    Some(line)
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

/// Append `entry` as one line with a single write on an `O_APPEND` handle, with no rotation and
/// no lock: for the deadline path, whose gate thread may still be appending its own line. A
/// later [`append`] rotates a log this one took past the cap. Any error, or a write that took
/// only part of the line, is returned for the caller to drop.
pub fn append_once(entry: &AuditEntry, plugin_data: &Path) -> std::io::Result<()> {
    crate::statefile::create_dir_private(plugin_data)?;
    let mut line = serde_json::to_vec(entry)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    line.push(b'\n');
    let written = open_log(&plugin_data.join(AUDIT_FILE))?.write(&line)?;
    if written == line.len() {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "part of the line was written",
        ))
    }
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

    /// A token of GitHub's shape, built here so no source line holds one.
    fn token() -> String {
        format!("ghp_{}", "a1B2".repeat(9))
    }

    #[test]
    fn only_asks_denies_and_reasoned_defers_keep_the_call() {
        assert!(keeps_call("ask", "git guard: …"));
        assert!(keeps_call("deny", "delete guard: …"));
        assert!(keeps_call("deny", ""));
        assert!(keeps_call("defer", "not asked, headless: git guard"));
        assert!(!keeps_call("defer", ""));
        assert!(!keeps_call("defer", "  "));
        assert!(!keeps_call("allow", ""));
        assert!(!keeps_call("allow", "granted"));
    }

    #[test]
    fn an_entry_without_a_call_writes_no_call_field() {
        let dir = temp("nocall");
        append(&entry("r"), &dir).unwrap();
        let line = std::fs::read_to_string(dir.join(AUDIT_FILE)).unwrap();
        assert!(!line.contains("\"call\""), "{line}");
        let with = entry("r").with_call(Some("rm -rf x".into()));
        append(&with, &dir).unwrap();
        let body = std::fs::read_to_string(dir.join(AUDIT_FILE)).unwrap();
        let last: serde_json::Value = serde_json::from_str(body.lines().last().unwrap()).unwrap();
        assert_eq!(last["call"], "rm -rf x");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn each_tool_keeps_what_it_was_called_with() {
        use serde_json::json;
        let call = |tool: &str, input: serde_json::Value| call_text(tool, Some(&input));
        assert_eq!(
            call("Bash", json!({"command": "rm -rf build"})).as_deref(),
            Some("rm -rf build")
        );
        assert_eq!(
            call("Read", json!({"file_path": "/p/a.txt"})).as_deref(),
            Some("/p/a.txt")
        );
        assert_eq!(
            call("Write", json!({"file_path": "/p/a.txt", "content": "body"})).as_deref(),
            Some("/p/a.txt")
        );
        assert_eq!(
            call(
                "Edit",
                json!({"file_path": "/p/a.rs", "old_string": "x", "new_string": "y"})
            )
            .as_deref(),
            Some("/p/a.rs")
        );
        assert_eq!(
            call("NotebookEdit", json!({"notebook_path": "/p/n.ipynb"})).as_deref(),
            Some("/p/n.ipynb")
        );
        assert_eq!(
            call("Grep", json!({"pattern": "TODO", "path": "src"})).as_deref(),
            Some("TODO in src")
        );
        assert_eq!(
            call("Glob", json!({"pattern": "**/*.rs"})).as_deref(),
            Some("**/*.rs")
        );
        assert_eq!(
            call("WebFetch", json!({"url": "https://example.com/a"})).as_deref(),
            Some("https://example.com/a")
        );
        assert_eq!(
            call("Skill", json!({"skill": "deploy"})).as_deref(),
            Some("deploy")
        );
        // The entry names the tool, so an MCP call keeps its input alone.
        assert_eq!(
            call("mcp__fs__read_file", json!({"path": "/p/a"})).as_deref(),
            Some("{\"path\":\"/p/a\"}")
        );
        assert_eq!(call("Bash", json!({"command": "  "})), None);
        assert_eq!(call_text("Bash", None), None);
    }

    #[test]
    fn a_call_is_one_line_cut_to_its_length() {
        let long = format!("echo start\n\t{}\nend", "word ".repeat(100));
        let line = call_text("Bash", Some(&serde_json::json!({ "command": long }))).unwrap();
        assert_eq!(line.chars().count(), CALL_CHARS, "{line}");
        assert!(line.starts_with("echo start word word"), "{line}");
        assert!(line.ends_with('…'), "{line}");
        assert!(!line.contains('\n') && !line.contains('\t'), "{line}");
        let short = call_text("Bash", Some(&serde_json::json!({ "command": "ls -la" }))).unwrap();
        assert_eq!(short, "ls -la");
        // A command of multi-byte characters past the scrubbed window is cut on a char boundary.
        let wide = "é ".repeat(CALL_WINDOW);
        let line = call_text("Bash", Some(&serde_json::json!({ "command": wide }))).unwrap();
        assert_eq!(line.chars().count(), CALL_CHARS);
    }

    /// A valid 12-word mnemonic, built here so no source line holds one.
    fn mnemonic() -> Vec<&'static str> {
        let words: Vec<&str> = crate::bip39::ENGLISH_TXT.lines().collect();
        let entropy: Vec<u8> = (0..16u8)
            .map(|i| i.wrapping_mul(29).wrapping_add(3))
            .collect();
        let check = Sha256::digest(&entropy)[0] >> 4;
        let mut bits: Vec<u8> = entropy
            .iter()
            .flat_map(|b| (0..8).rev().map(move |k| (b >> k) & 1))
            .collect();
        bits.extend((0..4).rev().map(|k| (check >> k) & 1));
        bits.chunks(11)
            .map(|c| words[c.iter().fold(0usize, |a, b| a * 2 + usize::from(*b))])
            .collect()
    }

    /// The window counts a run of blanks as one, as the kept line shows it, so a secret that starts
    /// in the kept part reaches the scrub whole however many blanks come before it. Where the
    /// window still cuts, it drops the word it cuts.
    #[test]
    fn a_run_of_blanks_counts_once_in_the_window() {
        let token = token();
        let call = |command: String| {
            call_text("Bash", Some(&serde_json::json!({ "command": command }))).unwrap()
        };
        for pad in [" ".repeat(CALL_WINDOW - 30), "\n".repeat(CALL_WINDOW - 24)] {
            let line = call(format!("echo{pad}{token}"));
            assert!(line.starts_with("echo ***REDACTED:"), "{line}");
            assert!(!line.contains(&token[4..14]), "{line}");
        }
        let line = call(format!("echo{}12345678", " ".repeat(CALL_WINDOW - 8)));
        assert!(line.starts_with("echo ***REDACTED:"), "{line}");
        assert!(!line.contains("1234"), "{line}");
        let body = "b3BlbnNzaC1rZXk".repeat(20);
        let line = call(format!(
            "printf{}'-----BEGIN {k} PRIVATE KEY-----\n{body}\n-----END {k} PRIVATE KEY-----'",
            " ".repeat(CALL_WINDOW - 120),
            k = "OPENSSH"
        ));
        assert!(!line.contains("b3BlbnNzaC1rZXk"), "{line}");
        // Blanks where a byte window cut a mnemonic two letters into its 4th, 7th or 12th word.
        let words = mnemonic();
        let phrase = words.join(" ");
        for kept in [3, 6, 11] {
            let before = words[..kept].join(" ").len() + 3;
            let line = call(format!(
                "echo{}{phrase}",
                " ".repeat(CALL_WINDOW - 4 - before)
            ));
            assert!(line.contains("***REDACTED:"), "{kept}: {line}");
            assert!(!line.contains(&words[..3].join(" ")), "{kept}: {line}");
        }
        // And where it cut a spaced keypair array 100 or 200 characters in.
        let pair = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).to_keypair_bytes();
        let numbers: Vec<String> = pair.iter().map(u8::to_string).collect();
        let array = format!("[{}]", numbers.join(", "));
        for at in [100, 200] {
            let line = call(format!(
                "echo{}'{array}' > k.json",
                " ".repeat(CALL_WINDOW - 5 - at)
            ));
            assert!(line.contains("***REDACTED:"), "{at}: {line}");
            assert!(!line.contains(&numbers[..4].join(", ")), "{at}: {line}");
        }
        // A window of one word keeps nothing of it.
        assert_eq!(call("é".repeat(CALL_WINDOW)), "…");
    }

    /// The scrub shortens the text, so the window's cut can fall within the characters kept. The
    /// first part of a seed phrase or a keypair array that the cut parts is no shape the scrub
    /// knows: it goes, and what the scrub knew before it stays.
    #[test]
    fn the_first_part_of_a_secret_the_window_parts_is_not_kept() {
        let call = |command: String| {
            call_text("Bash", Some(&serde_json::json!({ "command": command }))).unwrap()
        };
        // `blocks` key blocks that fill the window up to `room` bytes before its end, then `tail`.
        let after_keys = |blocks: usize, room: usize, tail: &str| {
            let frame = |body: String| {
                format!(
                    "-----BEGIN {k} PRIVATE KEY-----\n{body}\n-----END {k} PRIVATE KEY-----\n",
                    k = "RSA"
                )
            };
            let head = "cat <<E\n";
            let bodies = CALL_WINDOW - room - head.len() - blocks * frame(String::new()).len();
            let keys: String = (0..blocks)
                .map(|n| match n + 1 == blocks {
                    true => bodies - bodies / blocks * n,
                    false => bodies / blocks,
                })
                .map(|len| frame("Q".repeat(len)))
                .collect();
            format!("{head}{keys}{tail}\nE")
        };
        let words = mnemonic();
        let phrase = words.join(" ");
        let pair = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).to_keypair_bytes();
        let numbers: Vec<String> = pair.iter().map(u8::to_string).collect();
        let array = format!("[{}]", numbers.join(", "));
        for blocks in [1, 3] {
            for kept in [3, 6, 11] {
                let before = words[..kept].join(" ").len() + 3;
                let line = call(after_keys(blocks, before, &phrase));
                assert!(line.starts_with("cat <<E ***REDACTED:"), "{kept}: {line}");
                assert!(line.ends_with('…'), "{kept}: {line}");
                assert!(!line.contains(words[0]), "{kept}: {line}");
            }
            for at in [40, 150, 250] {
                let line = call(after_keys(blocks, at, &array));
                assert!(line.starts_with("cat <<E ***REDACTED:"), "{at}: {line}");
                assert!(!line.contains(&numbers[..2].join(", ")), "{at}: {line}");
            }
        }
        // A phrase that ends a few words before the cut is seen by the scrub, and stays redacted.
        let line = call(after_keys(
            1,
            phrase.len() + 12,
            &format!("{phrase}\nthen this and that and more"),
        ));
        assert!(!line.contains(words[0]), "{line}");
        // A long word at the cut is no part of such a secret: what comes before it stays.
        let line = call(format!(
            "echo {} | base64 -d > a.png",
            "iVBORw0KGgo".repeat(2_000)
        ));
        assert_eq!(line, "echo …");
    }

    /// A Telegram bot token whose id has eight digits, the shape of a code: the scrub sees it whole
    /// before codes are blanked.
    #[test]
    fn codes_are_blanked_after_the_scrub_has_seen_the_secrets() {
        let secret = format!("A{}", &"aB3dE5gH7k".repeat(4)[..34]);
        let command = format!("node bot.js 12345678:{secret}");
        assert_eq!(
            call_text("Bash", Some(&serde_json::json!({ "command": command }))).as_deref(),
            Some("node bot.js ***REDACTED:api_key***")
        );
    }

    #[test]
    fn secret_shapes_in_a_call_are_redacted_before_the_cut() {
        let token = token();
        let password = format!("DB_PASSWORD={}", "hunter2x".repeat(2));
        let pem = format!(
            "-----BEGIN {k} PRIVATE KEY-----\n{}\n-----END {k} PRIVATE KEY-----",
            "b3BlbnNzaC1rZXk".repeat(8),
            k = "OPENSSH"
        );
        for (command, kept) in [
            (
                format!("curl -H 'Authorization: token {token}' https://api.github.com/user"),
                "curl -H",
            ),
            (
                format!("{password} psql -h db"),
                "DB_PASSWORD=***REDACTED:env***",
            ),
            (format!("printf '%s' '{pem}' > k"), "printf"),
            // A secret that starts inside the kept part and runs past the cut.
            (format!("{} {token}", "x".repeat(CALL_CHARS - 10)), "xxxx"),
        ] {
            let line = call_text("Bash", Some(&serde_json::json!({ "command": command }))).unwrap();
            assert!(line.chars().count() <= CALL_CHARS, "{line}");
            assert!(line.contains(kept), "{line}");
            assert!(!line.contains(&token[4..20]), "{line}");
            assert!(!line.contains("hunter2xhunter2x"), "{line}");
            assert!(!line.contains("b3BlbnNzaC1rZXk"), "{line}");
        }
        let input = serde_json::json!({ "url": format!("https://x.example/?t={token}") });
        let line = call_text("mcp__web__fetch", Some(&input)).unwrap();
        assert!(
            line.contains("REDACTED") && !line.contains(&token[4..20]),
            "{line}"
        );
    }

    #[test]
    fn a_status_line_says_when_what_and_why() {
        let entry = serde_json::json!({
            "ts": 1_000, "decision": "deny", "tool": "Bash", "call": "rm -rf ~",
            "reason": "safe-ai-skill delete guard: this deletes `~` recursively; delete a path inside it",
        });
        assert_eq!(
            interruption_line(&entry, 1_000 + 300).as_deref(),
            Some("5 min ago, deny, Bash: rm -rf ~ | delete guard: this deletes `~` recursively")
        );
        assert_eq!(
            interruption_line(&entry, 1_000 + 59).as_deref(),
            Some("just now, deny, Bash: rm -rf ~ | delete guard: this deletes `~` recursively")
        );
        let silent =
            serde_json::json!({ "ts": 1_000, "decision": "defer", "tool": "Bash", "reason": "" });
        assert_eq!(interruption_line(&silent, 2_000), None);
        let mut deadline = serde_json::json!({
            "ts": 1_000, "decision": "ask", "tool": "Bash", "call": "solana balance",
            "reason": "safe-ai-skill: the gate did not finish within its time limit; review this call manually.",
            "hook": "gate-bash", "elapsed_ms": 8_012,
        });
        assert_eq!(
            interruption_line(&deadline, 1_060).as_deref(),
            Some(
                "1 min ago, ask, Bash: solana balance | the gate did not finish within its time \
                 limit (gate-bash, 8012 ms)"
            )
        );
        deadline.as_object_mut().unwrap().remove("call");
        deadline["tool"] = "".into();
        assert_eq!(
            interruption_line(&deadline, 1_060).as_deref(),
            Some(
                "1 min ago, ask, ?: (the call was not read yet) | the gate did not finish within \
                 its time limit (gate-bash, 8012 ms)"
            )
        );
    }

    #[test]
    fn a_confirmation_code_never_stays_in_a_call() {
        for (command, kept) in [
            (
                "safe-ai-skill confirm 12345678",
                "safe-ai-skill confirm ***REDACTED:code***",
            ),
            (
                "printf 87654321 | xargs safe-ai-skill confirm",
                "printf ***REDACTED:code*** | xargs safe-ai-skill confirm",
            ),
            ("echo é12345678-x", "echo é***REDACTED:code***-x"),
            // Other lengths, and digits inside a word, stay.
            (
                "echo 1234567 123456789 x12345678 12345678y _12345678",
                "echo 1234567 123456789 x12345678 12345678y _12345678",
            ),
        ] {
            let line = call_text("Bash", Some(&serde_json::json!({ "command": command })));
            assert_eq!(line.as_deref(), Some(kept), "{command}");
        }
    }

    #[test]
    fn the_deadline_line_is_one_append_with_no_rotation() {
        let dir = temp("once");
        let log = dir.join(AUDIT_FILE);
        fill_to_cap(&log);
        let line = entry("late").with_deadline("gate-bash", 8_001);
        append_once(&line, &dir).unwrap();
        // At the cap it neither rotates nor takes the rotation lock: the next append does.
        assert!(!dir.join(PREVIOUS_AUDIT_FILE).exists());
        assert!(!dir.join(AUDIT_LOCK).exists());
        let body = std::fs::read(&log).unwrap();
        let tail = std::str::from_utf8(&body[MAX_AUDIT_BYTES as usize..]).unwrap();
        let v: serde_json::Value = serde_json::from_str(tail.trim_end()).unwrap();
        assert_eq!(v["hook"], "gate-bash");
        assert_eq!(v["elapsed_ms"], 8_001);
        assert_eq!(v["reason"], "late");
        assert!(
            tail.ends_with('\n') && tail.matches('\n').count() == 1,
            "{tail}"
        );
        append(&entry("next"), &dir).unwrap();
        assert!(dir.join(PREVIOUS_AUDIT_FILE).exists());
        // An entry that is not the deadline's says nothing of a hook or a time.
        let plain = serde_json::to_string(&entry("r")).unwrap();
        assert!(
            !plain.contains("\"hook\"") && !plain.contains("elapsed_ms"),
            "{plain}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_deadline_line_that_cannot_be_written_is_an_error_and_nothing_else() {
        let dir = temp("blocked");
        std::fs::create_dir_all(dir.join(AUDIT_FILE)).unwrap();
        let line = entry("late").with_deadline("gate-bash", 8_001);
        assert!(append_once(&line, &dir).is_err());
        assert!(dir.join(AUDIT_FILE).is_dir());
        assert!(!dir.join(PREVIOUS_AUDIT_FILE).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
