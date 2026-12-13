//! Drift of a pinned pack: re-pinning a change, and one approval for every drifted pack.
//!
//! At tiers Off and Relaxed a pinned pack whose content changed is re-pinned on its own
//! ([`super::drift_repins`], [`state::decide`]), at the sweep and at the Skill gate's re-hash, and
//! the next SessionStart lists it for the user ([`RepinLine`]) with the commits a git checkout moved
//! between and the HIGH findings. At Medium and High drift blocks, and the sweep asks for one approval
//! covering every pack that grades clean or warn ([`request_batch`]; the CLI's
//! `verify approve --drifted` is [`request_drifted`]). The request's summary gives each pack's
//! commits and flags a checkout whose files differ from its `HEAD` commit, or whose `HEAD` does
//! not descend from the commit it was pinned at. Drift with a HIGH finding is never batched: it
//! keeps its own approval. A combination rule or a link leaving the pack is never re-pinned either.

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::rules::bytecode;
use super::state::{self, PackEntry, PackKind, PackStatus, Reason, State};
use super::{escape_for_report, gitobj, grading, lockfile, swept_packs, Pack, PendingRequest};
use crate::datadir::DataDir;
use crate::error::{EngineError, Error};

/// The `verify approve` target naming every drifted pack a single approval may cover.
pub(super) const DRIFTED_TARGET: &str = "--drifted";

/// Time the git checks of one batch may take, across its packs.
const FLAG_BUDGET: Duration = Duration::from_secs(3);

/// Most rules a [`RepinLine`] names.
const MAX_RULES: usize = 3;

/// Bytes of the summary spent listing packs; the rest are counted.
const MAX_SUMMARY_BYTES: usize = 1_500;

/// A re-pin the SessionStart report lists.
#[derive(Debug, Clone)]
pub(super) struct RepinLine {
    pub display: String,
    pub kind: PackKind,
    pub from: Option<String>,
    pub to: Option<String>,
    /// The rules of its HIGH findings.
    pub high: Vec<String>,
    /// How many of its dependency files changed.
    pub deps: usize,
}

impl RepinLine {
    /// The line for the user: the pack, the commits a git checkout moved between, the rules of its
    /// HIGH findings and the number of dependency files that changed.
    pub(super) fn text(&self) -> String {
        let mut text = format!("{} {}", self.kind.label(), escape_for_report(&self.display));
        if let Some(moved) = commits(self.from.as_deref(), self.to.as_deref()) {
            text.push_str(&format!(": {moved}"));
        }
        let mut details: Vec<String> = Vec::new();
        if !self.high.is_empty() {
            let named = self.high.iter().take(MAX_RULES).map(String::as_str);
            let more = match self.high.len().saturating_sub(MAX_RULES) {
                0 => String::new(),
                more => format!(" and {more} more"),
            };
            let named: Vec<&str> = named.collect();
            details.push(format!("high severity: {}{more}", named.join(", ")));
        }
        match self.deps {
            0 => {}
            1 => details.push("1 dependency file changed".to_string()),
            n => details.push(format!("{n} dependency files changed")),
        }
        if !details.is_empty() {
            text.push_str(&format!(" ({})", details.join("; ")));
        }
        text
    }
}

/// The rules of the HIGH findings in `e`, each once.
pub(super) fn high_rules(e: &PackEntry) -> Vec<String> {
    let mut rules: Vec<String> = Vec::new();
    for finding in e
        .findings
        .iter()
        .filter(|f| f.sev == state::StoredSev::High)
    {
        if !rules.contains(&finding.rule) {
            rules.push(finding.rule.clone());
        }
    }
    rules
}

/// `from → to` as short commits, `?` for an unknown end; `None` when neither is known.
fn commits(from: Option<&str>, to: Option<&str>) -> Option<String> {
    if from.is_none() && to.is_none() {
        return None;
    }
    let short = |c: Option<&str>| {
        c.map_or("?".to_string(), |c| {
            escape_for_report(c.get(..7).unwrap_or(c))
        })
    };
    Some(format!("{} → {}", short(from), short(to)))
}

/// A pack whose change waits for the user's approval.
#[derive(Debug, Clone)]
pub(super) struct Drifted {
    key: String,
    display: String,
    kind: PackKind,
    dir: PathBuf,
    hash: String,
    acked_rules: Vec<String>,
    from: Option<String>,
    to: Option<String>,
}

impl Drifted {
    /// `e` (the state of `pack`) when one approval for many may cover it: blocked by drift alone,
    /// in place (a pack `on_block: move` moved is restored by its own approval), with its
    /// current content scanned and grading clean or warn.
    pub(super) fn of(pack: &Pack, e: &PackEntry) -> Option<Drifted> {
        let batchable = e.state == PackStatus::Blocked
            && e.reason == Some(Reason::Drift)
            && e.quarantined_to.is_none()
            && !e.last_scanned_hash.is_empty()
            && matches!(e.grade, grading::Grade::Clean | grading::Grade::Warn)
            && !e.escapes();
        batchable.then(|| Drifted {
            key: state::key_of(&pack.canonical),
            display: pack.display.clone(),
            kind: pack.kind,
            dir: pack.canonical.clone(),
            hash: e.last_scanned_hash.clone(),
            acked_rules: e.flagged_rules.clone(),
            from: e.pinned_head.clone(),
            to: e.head.clone(),
        })
    }
}

/// Ask for one approval covering every pack of `drifted` (none: `None`). The summary names each
/// pack with its commits and flags (bounded by [`FLAG_BUDGET`] and [`MAX_SUMMARY_BYTES`]); the
/// payload approves each at the content its stored scan graded, as `verify approve` would.
pub(super) fn request_batch(dir: &DataDir, drifted: &[Drifted]) -> Option<PendingRequest> {
    if drifted.is_empty() {
        return None;
    }
    let deadline = Instant::now() + super::allowance(FLAG_BUDGET);
    let mut listed: Vec<String> = Vec::new();
    let mut used = 0usize;
    for d in drifted {
        let line = describe(d, deadline);
        if used + line.len() > MAX_SUMMARY_BYTES && !listed.is_empty() {
            break;
        }
        used += line.len() + 2;
        listed.push(line);
    }
    let more = drifted.len() - listed.len();
    let mut summary = format!(
        "approve {} drifted skill pack(s) in place, each re-scanned with no high-severity \
         finding: {}",
        drifted.len(),
        listed.join("; ")
    );
    if more > 0 {
        summary.push_str(&format!("; … and {more} more"));
    }
    let packs: Vec<serde_json::Value> = drifted
        .iter()
        .map(|d| {
            serde_json::json!({
                "path": d.key,
                "kind": d.kind.label(),
                "hash": d.hash,
                "acked_rules": d.acked_rules,
            })
        })
        .collect();
    let payload = serde_json::json!({ "action": "in_place", "packs": packs });
    super::pending_approve(dir, summary, payload).ok()
}

/// `verify approve --drifted`: one request for every swept pack the last sweep found drifted to
/// content grading clean or warn, still holding that content.
pub(super) fn request_drifted(
    dir: &DataDir,
    project: &Path,
    user_skills: &Path,
    policy: &crate::policy::Policy,
    st: &State,
    v1: &lockfile::Lockfile,
) -> Result<PendingRequest, EngineError> {
    let drifted: Vec<Drifted> = swept_packs(project, user_skills, policy, v1)
        .iter()
        .filter_map(|pack| {
            let e = st.packs.get(&state::key_of(&pack.canonical))?;
            Drifted::of(pack, e).filter(|d| state::tree_hash(&pack.canonical) == d.hash)
        })
        .collect();
    request_batch(dir, &drifted).ok_or_else(|| {
        Error::Other(
            "no drifted skill pack waits for one approval: drift with a high-severity finding \
             is approved pack by pack (`verify approve <pack>`), and a pack that changed since \
             the last session start is checked by the next one"
                .to_string(),
        )
    })
}

/// One pack of a batch summary: its display, its commits and what is off about them.
fn describe(d: &Drifted, deadline: Instant) -> String {
    let shown = escape_for_report(&d.display);
    let Some(moved) = commits(d.from.as_deref(), d.to.as_deref()) else {
        return format!("{shown} (content changed)");
    };
    let mut flags: Vec<&str> = Vec::new();
    let (clean, descends) = checkout_flags(&d.dir, &d.hash, d.from.as_deref(), deadline);
    match clean {
        Some(false) => flags.push("not a clean checkout of its HEAD"),
        None => flags.push("checkout not compared"),
        Some(true) => {}
    }
    match (d.from.as_deref(), descends) {
        (Some(_), Some(false)) => flags.push("not a descendant of the pinned commit"),
        (Some(_), None) => flags.push("ancestry not checked"),
        _ => {}
    }
    if flags.is_empty() {
        format!("{shown} {moved}")
    } else {
        format!("{shown} {moved} ({})", flags.join(", "))
    }
}

/// For the git checkout at `dir`: whether its content (`content_hash`) is exactly its `HEAD`
/// commit's tree, and whether `HEAD` descends from `from`. `None` where the object store cannot
/// tell within `deadline` (git is never run: objects are read through [`gitobj`]).
fn checkout_flags(
    dir: &Path,
    content_hash: &str,
    from: Option<&str>,
    deadline: Instant,
) -> (Option<bool>, Option<bool>) {
    let Ok(Some(repo)) = gitobj::Repo::open(dir) else {
        return (None, None);
    };
    let Some(head) = repo.head() else {
        return (None, None);
    };
    let mut budget = gitobj::Budget::new(gitobj::Limits {
        max_bytes: 256 * 1024 * 1024,
        max_objects: 200_000,
        max_object: 16 * 1024 * 1024,
        deadline: Some(deadline),
    });
    let mut store = gitobj::Store::open(&repo, &mut budget);
    let clean = tree_hash_of(&mut store, &head, &mut budget).map(|h| h == content_hash);
    let descends = from
        .and_then(|f| gitobj::parse_hex(f.as_bytes()))
        .and_then(|f| descends_from(&mut store, head, f, &mut budget));
    (clean, descends)
}

/// The [`state::tree_hash`] the checkout of `commit` would have; `None` for a tree holding a
/// submodule (its files are not in this store) or anything the store cannot read.
fn tree_hash_of(
    store: &mut gitobj::Store,
    commit: &gitobj::ObjectId,
    budget: &mut gitobj::Budget,
) -> Option<String> {
    let root = gitobj::parse_commit(&store.read(commit, budget).ok()?.data)
        .ok()?
        .tree;
    let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut caches: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut trees = vec![(root, Vec::<u8>::new())];
    while let Some((tree, prefix)) = trees.pop() {
        let object = store.read(&tree, budget).ok()?;
        for entry in gitobj::parse_tree(&object.data).ok()? {
            let mut path = prefix.clone();
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(entry.name.as_bytes());
            if entry.is_tree() {
                trees.push((entry.id, path));
                continue;
            }
            let record = match entry.mode & 0o170000 {
                0o100000 => {
                    let blob = store.read(&entry.id, budget).ok()?;
                    if let Some(source) = cached_source(&path, &blob.data) {
                        caches.push((path.clone(), source));
                    }
                    state::file_record(entry.is_executable(), &blob.data)
                }
                0o120000 => state::link_record(&store.read(&entry.id, budget).ok()?.data),
                _ => return None,
            };
            entries.push((path, record));
        }
    }
    // Python's cache files beside their source are no content (see [`state::tree_hash`]).
    let files: HashSet<Vec<u8>> = entries
        .iter()
        .filter(|(_, record)| record.first() == Some(&b'F'))
        .map(|(path, _)| path.clone())
        .collect();
    let caches: HashSet<Vec<u8>> = caches
        .into_iter()
        .filter(|(_, source)| files.contains(source))
        .map(|(path, _)| path)
        .collect();
    entries.retain(|(path, _)| !caches.contains(path));
    Some(state::hash_entries(entries))
}

/// The source a tracked Python cache file belongs to, when `data` is one.
fn cached_source(path: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let rel = Path::new(std::str::from_utf8(path).ok()?);
    if !bytecode::is_cache(rel, data) {
        return None;
    }
    let source = bytecode::source_of(rel)?;
    Some(source.to_str()?.replace('\\', "/").into_bytes())
}

/// Whether `from` is `head` or one of its ancestors; `None` when the history could not be read
/// that far (a shallow clone, a missing object, the budget).
fn descends_from(
    store: &mut gitobj::Store,
    head: gitobj::ObjectId,
    from: gitobj::ObjectId,
    budget: &mut gitobj::Budget,
) -> Option<bool> {
    let mut queue = VecDeque::from([head]);
    let mut seen = HashSet::from([head]);
    while let Some(id) = queue.pop_front() {
        if id == from {
            return Some(true);
        }
        let commit = gitobj::parse_commit(&store.read(&id, budget).ok()?.data).ok()?;
        for parent in commit.parents {
            if seen.insert(parent) {
                queue.push_back(parent);
            }
        }
    }
    Some(false)
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use crate::gate::Verdict;
    use std::fs;
    use std::process::Command;
    use std::time::Instant;

    const PLUGIN_SKILL: &str = "superpowers:brainstorming";

    fn tempdir(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "safe-ai-skill-drift-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        base.canonicalize().unwrap()
    }

    fn no_user_skills() -> PathBuf {
        std::env::temp_dir().join("safe-ai-skill-drift-no-user-skills")
    }

    fn policy(tier: Tier) -> crate::policy::Policy {
        let mut p = crate::policy::Policy::default();
        p.supply_chain.verify_skills_dirs = vec![".claude/skills".into()];
        p.runtime.tier = tier;
        p
    }

    /// An empty project and its trusted data dir. What these tests find must not depend on how
    /// busy the machine is: a slow CI runner once ran out of the sweep's 20 s with 30 packs.
    fn fresh(tag: &str) -> (DataDir, PathBuf) {
        unhurried();
        let project = tempdir(tag);
        let d = DataDir {
            path: tempdir(&format!("{tag}-data")),
            trusted: true,
        };
        fs::create_dir_all(project.join(".claude/skills/ext")).unwrap();
        (d, project)
    }

    /// `.claude/skills/<name>` holding a SKILL.md and `run.sh`.
    fn pack(project: &Path, name: &str) -> PathBuf {
        let dir = project.join(".claude/skills").join(name);
        fs::create_dir_all(&dir).unwrap();
        let skill = name.rsplit('/').next().unwrap_or(name);
        fs::write(
            dir.join("SKILL.md"),
            format!("---\nname: {skill}\n---\n# {skill}\n"),
        )
        .unwrap();
        fs::write(dir.join("run.sh"), "echo a\n").unwrap();
        dir
    }

    /// The real scanner, plus a HIGH finding, a WARN finding or a combo for a pack holding a
    /// `HIGH`, `WARN` or `COMBO` marker file.
    fn scan(path: &Path, deadline: Option<Instant>) -> grading::PackReport {
        let mut report = grading::scan_pack_until(path, deadline);
        let finding = |rule: &'static str, sev| grading::Finding {
            rule,
            sev,
            path: PathBuf::from("run.sh"),
            line: Some(1),
            ctx: grading::Ctx::Code,
        };
        if path.join("HIGH").exists() {
            report
                .findings
                .push(finding("curl_pipe_sh", grading::Severity::High));
        }
        if path.join("WARN").exists() {
            report
                .findings
                .push(finding("network_post", grading::Severity::Warn));
        }
        if path.join("COMBO").exists() {
            report.combos.push(grading::ComboHit {
                rule: "bang_network_secret",
                path: PathBuf::from("SKILL.md"),
                line: Some(1),
                parts: vec!["bang", "network"],
            });
        }
        report
    }

    fn sweep_at(d: &DataDir, project: &Path, tier: Tier) -> SessionResult {
        sweep(d, project, &no_user_skills(), &policy(tier), scan)
    }

    fn gate_at(d: &DataDir, project: &Path, name: &str, tier: Tier) -> Verdict {
        enforce::skill_verdict_in(
            d,
            project,
            &no_user_skills(),
            &policy(tier),
            name,
            scan,
            limits(),
        )
    }

    fn limits() -> enforce::Limits {
        let limits = enforce::Limits::default();
        enforce::Limits {
            budget: allowance(limits.budget),
            ..limits
        }
    }

    fn entry(d: &DataDir, dir: &Path) -> PackEntry {
        state::load(d).state.packs[&state::key_of(&dir.canonicalize().unwrap())].clone()
    }

    fn is_deny(v: &Verdict) -> bool {
        matches!(v, Verdict::Deny(_))
    }

    /// The live approve requests' summaries.
    fn approve_requests(d: &DataDir) -> Vec<String> {
        crate::confirm::pending_list(d, now_secs())
            .iter()
            .filter(|r| r["kind"] == "approve")
            .map(|r| r["summary"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    /// Confirm every announced request as the user would, returning what each did.
    fn confirm_all(d: &DataDir) -> Vec<String> {
        crate::confirm::announce_pending(d, now_secs())
            .into_iter()
            .map(|a| {
                let c = crate::confirm::confirm_from_prompt(
                    d,
                    &format!("safe-ai-skill confirm {}", a.code),
                    now_secs(),
                )
                .unwrap();
                apply_confirmed(d, &c).unwrap()
            })
            .collect()
    }

    /// Run git hermetically in `dir`; its trimmed stdout.
    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// Commit everything in `dir`; the new commit's short id.
    fn commit(dir: &Path, message: &str) -> String {
        git(dir, &["add", "-A"]);
        git(dir, &["commit", "-q", "-m", message]);
        git(dir, &["rev-parse", "--short=7", "HEAD"])
    }

    #[test]
    fn clean_drift_is_repinned_at_off_and_relaxed_and_reported_once() {
        for (tag, tier) in [("repin-off", Tier::Off), ("repin-relaxed", Tier::Relaxed)] {
            let (d, project) = fresh(tag);
            let calm = pack(&project, "calm");
            let warm = pack(&project, "warm");
            sweep_at(&d, &project, tier);
            fs::write(calm.join("run.sh"), "echo b\n").unwrap();
            fs::write(warm.join("WARN"), "").unwrap();
            let r = sweep_at(&d, &project, tier);
            assert!(r.blocked.is_empty(), "{tag}: {:?}", r.blocked);
            for dir in [&calm, &warm] {
                let e = entry(&d, dir);
                assert_ne!(e.state, PackStatus::Blocked, "{tag}: {e:?}");
                assert_eq!(e.tree_hash, state::tree_hash(dir), "{tag}: re-pinned");
                assert!(!e.approved, "{tag}: a re-pin is not an approval");
            }
            for shown in ["re-pinned", ".claude/skills/calm", ".claude/skills/warm"] {
                assert!(r.system_message.contains(shown), "{tag} {shown}: {r:?}");
            }
            let again = sweep_at(&d, &project, tier);
            assert!(
                !again.system_message.contains("re-pinned"),
                "{tag}: reported once: {}",
                again.system_message
            );
            assert!(again.blocked.is_empty());
            assert_eq!(gate_at(&d, &project, "calm", tier), Verdict::NoOpinion);
            assert_eq!(
                gate_at(&d, &project, PLUGIN_SKILL, tier),
                Verdict::NoOpinion
            );
        }
    }

    #[test]
    fn drift_with_a_high_finding_is_repinned_at_off_and_relaxed_with_the_finding() {
        for (tag, tier) in [("high-off", Tier::Off), ("high-relaxed", Tier::Relaxed)] {
            let (d, project) = fresh(tag);
            let hot = pack(&project, "hot");
            let was = pack(&project, "was");
            fs::write(was.join("HIGH"), "").unwrap();
            sweep_at(&d, &project, tier);
            fs::write(hot.join("HIGH"), "").unwrap();
            fs::write(was.join("run.sh"), "echo b\n").unwrap();
            let r = sweep_at(&d, &project, tier);
            assert!(r.blocked.is_empty(), "{tag}: {:?}", r.blocked);
            let line = |name: &str| {
                let lines = r.system_message.lines();
                let mut lines = lines.skip_while(|l| !l.contains("re-pinned"));
                lines
                    .find(|l| l.contains(name))
                    .unwrap_or_default()
                    .to_string()
            };
            for (dir, name) in [(&hot, "skills/hot"), (&was, "skills/was")] {
                let e = entry(&d, dir);
                assert_eq!(e.state, PackStatus::Unreviewed, "{tag} {name}");
                assert_eq!(
                    e.tree_hash,
                    state::tree_hash(dir),
                    "{tag} {name}: re-pinned"
                );
                assert!(line(name).contains("curl_pipe_sh"), "{tag} {name}: {r:?}");
            }
            // As for a pack seen for the first time: High alone denies the finding.
            let verdict = |name: &str, tier| {
                super::super::tier_action(gate_at(&d, &project, name, tier), tier)
            };
            for name in ["hot", "was"] {
                assert_eq!(verdict(name, tier), Verdict::NoOpinion, "{tag} {name}");
                assert!(is_deny(&verdict(name, Tier::High)), "{tag} {name}");
            }
        }
    }

    #[test]
    fn an_update_lists_each_pack_once_and_stays_short() {
        let (d, project) = fresh("once");
        let names: Vec<String> = (0..30).map(|n| format!("pack-{n:02}")).collect();
        for name in &names {
            let dir = pack(&project, name);
            fs::write(dir.join("HIGH"), "").unwrap();
            fs::write(dir.join("package.json"), "{}").unwrap();
        }
        sweep_at(&d, &project, Tier::Relaxed);
        for name in &names {
            let dir = project.join(".claude/skills").join(name);
            fs::write(dir.join("package.json"), "{\"name\": \"x\"}").unwrap();
            fs::write(dir.join("package-lock.json"), "{}").unwrap();
        }
        // One of them is also blocked, which is said where the others are not.
        fs::write(project.join(".claude/skills/pack-07/COMBO"), "").unwrap();
        let r = sweep_at(&d, &project, Tier::Relaxed);
        let user = &r.system_message;
        let times = |name: &str| user.matches(&format!("skills/{name}")).count();
        assert_eq!(times("pack-00"), 1, "{user}");
        assert!(
            user.contains(
                "skills/pack-00 (high severity: curl_pipe_sh; 2 dependency files changed)"
            ),
            "{user}"
        );
        assert!(
            user.contains("1 skill pack(s) need review (1 blocked")
                && user.contains("BLOCK skill .claude/skills/pack-07")
                && user.contains("re-pinned 29 changed skill pack(s)")
                && user.contains("… and 19 more")
                && !user.contains("WARN"),
            "{user}"
        );
        assert!(user.len() < 2_000, "{} bytes: {user}", user.len());
        // The model still reads what changed.
        assert!(
            r.additional_context.contains("added package-lock.json"),
            "{}",
            r.additional_context
        );
    }

    #[test]
    fn these_tests_give_a_scan_minutes_not_seconds() {
        static LEFT: std::sync::Mutex<Vec<std::time::Duration>> = std::sync::Mutex::new(Vec::new());
        fn timed(path: &Path, deadline: Option<Instant>) -> grading::PackReport {
            let left = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            LEFT.lock()
                .unwrap()
                .push(left.unwrap_or(std::time::Duration::MAX));
            scan(path, deadline)
        }
        let (d, project) = fresh("unhurried");
        pack(&project, "calm");
        sweep(
            &d,
            &project,
            &no_user_skills(),
            &policy(Tier::Relaxed),
            timed,
        );
        let left = LEFT.lock().unwrap().pop().unwrap();
        assert!(left > std::time::Duration::from_secs(60), "{left:?}");
    }

    #[test]
    fn drift_whose_scan_the_budget_cut_is_not_repinned() {
        let (d, project) = fresh("cut");
        let calm = pack(&project, "calm");
        sweep_at(&d, &project, Tier::Relaxed);
        let pinned = entry(&d, &calm).tree_hash;
        fs::write(calm.join("run.sh"), "echo b\n").unwrap();
        let cut = |dir: &Path, until: Option<Instant>| {
            let mut report = scan(dir, until);
            report.findings.push(grading::Finding {
                rule: state::SCAN_BUDGET_RULE,
                sev: grading::Severity::High,
                path: PathBuf::new(),
                line: None,
                ctx: grading::Ctx::Meta,
            });
            report
        };
        let r = sweep(&d, &project, &no_user_skills(), &policy(Tier::Relaxed), cut);
        assert!(!r.system_message.contains("re-pinned"), "{r:?}");
        assert_eq!(entry(&d, &calm).tree_hash, pinned);
        // The next sweep scans it and re-pins.
        let r = sweep_at(&d, &project, Tier::Relaxed);
        assert!(r.system_message.contains("re-pinned"), "{r:?}");
    }

    #[test]
    fn drift_with_a_combo_or_a_link_leaving_the_pack_blocks_and_from_medium_a_high_finding_too() {
        let outside = tempdir("drift-outside");
        fs::write(outside.join("notes"), "x").unwrap();
        for tier in [Tier::Relaxed, Tier::Medium] {
            let high_blocks = tier == Tier::Medium;
            let (d, project) = fresh(&format!("still-{tier:?}"));
            let hot = pack(&project, "hot");
            let combo = pack(&project, "combo");
            let linked = pack(&project, "linked");
            sweep_at(&d, &project, tier);
            fs::write(hot.join("HIGH"), "").unwrap();
            fs::write(combo.join("COMBO"), "").unwrap();
            #[cfg(unix)]
            std::os::unix::fs::symlink(outside.join("notes"), linked.join("notes")).unwrap();
            #[cfg(not(unix))]
            fs::write(linked.join("COMBO"), "").unwrap();
            let r = sweep_at(&d, &project, tier);
            let mut blocked = r.blocked.clone();
            blocked.sort();
            let names = [("combo", true), ("hot", high_blocks), ("linked", true)];
            let want = names.iter().filter(|(_, blocks)| *blocks);
            let want: Vec<String> = want.map(|(n, _)| format!(".claude/skills/{n}")).collect();
            assert_eq!(blocked, want, "{tier:?}");
            let drifted = entry(&d, &hot).reason == Some(state::Reason::Drift);
            assert_eq!(drifted, high_blocks, "{tier:?}");
            assert_eq!(
                r.system_message.contains("re-pinned"),
                !high_blocks,
                "{tier:?}"
            );
            for (name, blocks) in names {
                let denied = is_deny(&gate_at(&d, &project, name, tier));
                assert_eq!(denied, blocks, "{tier:?} {name}");
            }
            // None of them joins a one-code approval.
            assert!(
                approve_requests(&d)
                    .iter()
                    .all(|s| !s.contains("hot") && !s.contains("combo") && !s.contains("linked")),
                "{tier:?}: {:?}",
                approve_requests(&d)
            );
        }
    }

    #[test]
    fn the_gate_repins_a_clean_mid_session_change_at_relaxed_and_denies_it_at_medium() {
        let (d, project) = fresh("gate-relaxed");
        let calm = pack(&project, "calm");
        sweep_at(&d, &project, Tier::Relaxed);
        fs::write(calm.join("run.sh"), "echo b\n").unwrap();
        assert_eq!(
            gate_at(&d, &project, "calm", Tier::Relaxed),
            Verdict::NoOpinion
        );
        let e = entry(&d, &calm);
        assert_eq!(
            (e.state, e.tree_hash.clone()),
            (PackStatus::Clean, state::tree_hash(&calm))
        );
        // The next session start tells the user.
        let r = sweep_at(&d, &project, Tier::Relaxed);
        assert!(r.system_message.contains("re-pinned"), "{r:?}");
        // A combination rule mid-session blocks.
        fs::write(calm.join("COMBO"), "").unwrap();
        assert!(is_deny(&gate_at(&d, &project, "calm", Tier::Relaxed)));

        let (d, project) = fresh("gate-medium");
        let calm = pack(&project, "calm");
        sweep_at(&d, &project, Tier::Medium);
        fs::write(calm.join("run.sh"), "echo b\n").unwrap();
        assert!(is_deny(&gate_at(&d, &project, "calm", Tier::Medium)));
        assert_eq!(entry(&d, &calm).reason, Some(state::Reason::Drift));
    }

    #[test]
    fn at_medium_and_high_the_sweep_asks_one_approval_for_every_clean_drift() {
        for tier in [Tier::Medium, Tier::High] {
            let (d, project) = fresh(&format!("batch-{tier:?}"));
            let calm = pack(&project, "calm");
            let warm = pack(&project, "warm");
            let hot = pack(&project, "hot");
            sweep_at(&d, &project, tier);
            assert!(approve_requests(&d).is_empty(), "nothing drifted yet");
            fs::write(calm.join("run.sh"), "echo b\n").unwrap();
            fs::write(warm.join("WARN"), "").unwrap();
            fs::write(hot.join("HIGH"), "").unwrap();
            let r = sweep_at(&d, &project, tier);
            assert_eq!(r.blocked.len(), 3, "{tier:?}: {:?}", r.blocked);
            let requests = approve_requests(&d);
            assert_eq!(requests.len(), 1, "{tier:?}: {requests:?}");
            let summary = &requests[0];
            for shown in [".claude/skills/calm", ".claude/skills/warm"] {
                assert!(summary.contains(shown), "{tier:?} {shown}: {summary}");
            }
            assert!(!summary.contains("hot"), "{tier:?}: {summary}");
            assert!(r.system_message.contains("one approval"), "{tier:?}: {r:?}");
            let done = confirm_all(&d);
            assert!(done.iter().any(|m| m.contains("approved")), "{done:?}");
            for dir in [&calm, &warm] {
                assert_eq!(entry(&d, dir).state, PackStatus::Clean, "{tier:?}");
            }
            assert_eq!(entry(&d, &hot).state, PackStatus::Blocked, "{tier:?}");
            // No further request while nothing else drifted.
            sweep_at(&d, &project, tier);
            assert!(approve_requests(&d).iter().all(|s| !s.contains("calm")));
        }
    }

    #[test]
    fn verify_approve_drifted_requests_every_clean_drift_in_scope() {
        let (d, project) = fresh("approve-drifted");
        let calm = pack(&project, "calm");
        let hot = pack(&project, "hot");
        sweep_at(&d, &project, Tier::Medium);
        fs::write(calm.join("run.sh"), "echo b\n").unwrap();
        fs::write(hot.join("HIGH"), "").unwrap();
        sweep_at(&d, &project, Tier::Medium);
        let req = request_approve_in(
            &d,
            &project,
            &no_user_skills(),
            "--drifted",
            &policy(Tier::Medium),
        )
        .unwrap();
        assert!(
            req.summary.contains(".claude/skills/calm") && !req.summary.contains("hot"),
            "{}",
            req.summary
        );
        let done = confirm_all(&d);
        assert!(done.iter().any(|m| m.contains("approved")), "{done:?}");
        assert_eq!(entry(&d, &calm).state, PackStatus::Clean);
        assert_eq!(entry(&d, &hot).state, PackStatus::Blocked);
        let err = request_approve_in(
            &d,
            &project,
            &no_user_skills(),
            "--drifted",
            &policy(Tier::Medium),
        );
        assert!(err.is_err(), "nothing left to approve");
    }

    #[cfg(unix)]
    #[test]
    fn a_checkout_names_its_commits_and_the_batch_flags_what_is_off() {
        let (d, project) = fresh("commits");
        // `kit`: moves to a descendant and gets a local edit; `side`: moves to an unrelated
        // history; `tidy`: moves cleanly.
        let mut first = std::collections::BTreeMap::new();
        for name in ["kit", "side", "tidy"] {
            let dir = pack(&project, &format!("ext/{name}"));
            git(&dir, &["init", "-q"]);
            first.insert(name, commit(&dir, "one"));
        }
        let ext = project.join(".claude/skills/ext");
        sweep_at(&d, &project, Tier::Medium);
        fs::write(ext.join("kit/more.md"), "more\n").unwrap();
        let kit_next = commit(&ext.join("kit"), "two");
        fs::write(ext.join("kit/run.sh"), "echo local\n").unwrap();
        git(&ext.join("side"), &["checkout", "-q", "--orphan", "other"]);
        fs::write(ext.join("side/run.sh"), "echo other\n").unwrap();
        let side_next = commit(&ext.join("side"), "unrelated");
        fs::write(ext.join("tidy/more.md"), "more\n").unwrap();
        let tidy_next = commit(&ext.join("tidy"), "two");
        sweep_at(&d, &project, Tier::Medium);
        let requests = approve_requests(&d);
        assert_eq!(requests.len(), 1, "{requests:?}");
        let summary = &requests[0];
        let line = |name: &str| -> String {
            summary
                .split("; ")
                .find(|l| l.contains(&format!("ext/{name}")))
                .unwrap_or_else(|| panic!("{name}: {summary}"))
                .to_string()
        };
        let kit = line("kit");
        assert!(
            kit.contains(&format!("{} → {kit_next}", first["kit"])),
            "{kit}"
        );
        assert!(kit.contains("not a clean checkout"), "{kit}");
        assert!(!kit.contains("not a descendant"), "{kit}");
        let side = line("side");
        assert!(
            side.contains(&format!("{} → {side_next}", first["side"])),
            "{side}"
        );
        assert!(side.contains("not a descendant"), "{side}");
        let tidy = line("tidy");
        assert!(
            tidy.contains(&format!("{} → {tidy_next}", first["tidy"])),
            "{tidy}"
        );
        assert!(!tidy.contains("not a"), "{tidy}");

        // At Relaxed the same move re-pins, and the user is told the commits.
        let (d, project) = fresh("commits-relaxed");
        let dir = pack(&project, "ext/kit");
        git(&dir, &["init", "-q"]);
        let one = commit(&dir, "one");
        sweep_at(&d, &project, Tier::Relaxed);
        fs::write(dir.join("more.md"), "more\n").unwrap();
        let two = commit(&dir, "two");
        let r = sweep_at(&d, &project, Tier::Relaxed);
        assert!(r.blocked.is_empty(), "{:?}", r.blocked);
        assert!(
            r.system_message.contains("re-pinned")
                && r.system_message.contains(&format!("{one} → {two}")),
            "{}",
            r.system_message
        );
    }

    #[test]
    fn a_policy_set_to_block_keeps_clean_drift_blocking_at_relaxed() {
        let (d, project) = fresh("knob");
        let calm = pack(&project, "calm");
        let mut p = policy(Tier::Relaxed);
        p.supply_chain.drift = "block".into();
        let swept = |d: &DataDir| sweep(d, &project, &no_user_skills(), &p, scan);
        swept(&d);
        fs::write(calm.join("run.sh"), "echo b\n").unwrap();
        let r = swept(&d);
        assert_eq!(r.blocked, vec![".claude/skills/calm".to_string()]);
        assert!(r.system_message.contains("one approval"), "{r:?}");
        let gate =
            enforce::skill_verdict_in(&d, &project, &no_user_skills(), &p, "calm", scan, limits());
        assert!(is_deny(&gate), "{gate:?}");
    }

    #[test]
    fn the_model_hears_of_at_most_ten_packs_blocked_first() {
        let (d, project) = fresh("model-cap");
        for i in 0..14 {
            let dir = pack(&project, &format!("w{i:02}"));
            fs::write(dir.join("WARN"), "").unwrap();
        }
        let b1 = pack(&project, "zz-combo-1");
        let b2 = pack(&project, "zz-combo-2");
        fs::write(b1.join("COMBO"), "").unwrap();
        fs::write(b2.join("COMBO"), "").unwrap();
        let r = sweep_at(&d, &project, Tier::Relaxed);
        assert_eq!(r.reported.len(), 16);
        let model = &r.additional_context;
        let packs: Vec<&str> = model.lines().filter(|l| l.starts_with(" - ")).collect();
        assert!(packs.len() <= 10, "{model}");
        assert!(
            packs[0].contains("BLOCK") && packs[1].contains("BLOCK"),
            "blocked first: {model}"
        );
        assert!(model.contains("6 more pack(s)"), "{model}");
        assert!(model.len() <= 3 * 1024, "{}", model.len());
    }
}
