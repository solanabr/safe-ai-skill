//! Enforcement of blocked skill packs without moving them.
//!
//! - `Skill` (PreToolUse) and a typed `/name` (`UserPromptExpansion`, or a raw `/name` in
//!   `UserPromptSubmit`): the name is mapped to every swept pack providing it (its directory
//!   name or a `SKILL.md` name); a pack whose stat fingerprint changed since it was verified is
//!   re-hashed and re-graded on the spot (a mid-session edit is drift, which Off and Relaxed
//!   re-pin), and the call is denied
//!   when any of them is blocked or was never fully scanned. A typed `/name` never reaches the
//!   Skill tool, so both prompt-time events are needed. A pack whose names may be incomplete
//!   may provide any name nothing else resolves, so such a name gets the verdict that pack
//!   would earn if it did provide it (see [`skill_verdict_in`]).
//! - Read: denied when the file resolves inside a blocked pack. Grep/Glob: denied when the
//!   search root lies inside a blocked pack or contains one. A pack the sweep could not fully
//!   scan in its budget counts as blocked here, from Medium only when time cut the scan.
//! - Verifying a skill's packs is bounded by [`SKILL_BUDGET`]; from Medium an overrun denies the
//!   names the unverified packs may provide, while Off and Relaxed judge those packs by their
//!   stored record. The Skill hook is wired `onFailure: block`, so a crash or timeout never
//!   fails open.
//! - Bash (best effort): every word of every command segment is resolved against the hook
//!   `cwd`, following each `cd`/`pushd` in order and expanding globs; denied when one lands
//!   inside a blocked pack, or when a command runs with its working dir inside one.
//!
//! The read and Bash checks only consult the stored state (no hashing), so they stay cheap.
//!
//! Tiers: a pack is in one of two classes. A **hard** pack is blocked (combo,
//! drift, `packs.lock` mismatch) or was never fully scanned: its verdict is `Deny`, which
//! [`super::tier_action`] keeps at every tier but Off (Off only reports it). A **high** pack has
//! a first-seen HIGH heuristic finding nobody reviewed (also when a committed `packs.lock`
//! matches it): its verdict is `Ask`, a marker [`super::tier_action`] turns into a denial at
//! High and drops below. Callers apply [`super::tier_action`]; the tier only decides here
//! whether a pack whose scan a time budget cut is hard (from Medium) or waits for a later scan
//! (Off and Relaxed: [`state::PackEntry::unscanned_at`]), which the `_at` functions and the
//! Skill gate take into account.

use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::state::{self, PackEntry, PackStatus, State};
use super::trust::{self, TrustStore};
use super::{expand_home, grading, project_root, swept_packs, Env, Scanner, USER_SKILLS_DIR};
use crate::datadir::DataDir;
use crate::gate::Verdict;
use crate::policy::tier::Tier;
use crate::policy::Policy;

/// Time the Skill and slash gates may spend re-hashing packs before denying.
const SKILL_BUDGET: Duration = Duration::from_secs(5);
/// Bytes of an unreadable prompt payload searched for a slash command.
const RAW_HEAD_BYTES: usize = 64 * 1024;
/// Glob matches examined per word.
const MAX_GLOB_MATCHES: usize = 512;
/// Words examined per command.
const MAX_WORDS: usize = 4096;

/// How a gated pack is denied (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// Blocked or never fully scanned.
    Hard,
    /// An unreviewed HIGH heuristic finding: denied at tier High only.
    High,
}

/// A blocked pack as the gates see it.
struct BlockedPack {
    /// Canonical paths whose contents are denied (the pack, and where `on_block: move` put it).
    roots: Vec<PathBuf>,
    /// Shown in the denial.
    shown: String,
    /// Why it is blocked.
    why: String,
    /// What frees it, when no approval does.
    fix: Option<String>,
    class: Class,
}

/// `e` has a HIGH heuristic finding the user has not reviewed: unreviewed, or downgraded to a
/// warning only because a committed `packs.lock` pins this content (which never clears it at
/// High). Approved or trusted content is clean, and a pack the budget cut short is a hard pack.
pub(super) fn high_pending(e: &PackEntry, trust: &TrustStore) -> bool {
    let pending = e.state == PackStatus::Unreviewed
        || (e.state == PackStatus::Warned && !e.flagged_rules.is_empty());
    pending
        && !e.unscanned()
        && !e.approved
        && !(!e.last_scanned_hash.is_empty()
            && trust::covers(trust, &e.last_scanned_hash, &e.flagged_rules))
}

const HIGH_WHY: &str = "it has a high-severity finding nobody has reviewed";

/// Every pack in `st` whose paths the gates deny: blocked packs, packs the sweep could not fully
/// scan in its budget, and (as [`Class::High`]) packs with an unreviewed HIGH heuristic finding.
/// At a `lazy` tier (Off, Relaxed) a pack whose scan a time budget cut is left out until a scan
/// finishes ([`PackEntry::deferred_at`]).
fn blocked_packs(dir: &DataDir, st: &State, lazy: bool) -> Vec<BlockedPack> {
    let mut trust: Option<TrustStore> = None;
    let mut cli: Option<String> = None;
    st.packs
        .iter()
        .filter(|(_, e)| !e.deferred_at(lazy))
        .filter_map(|(key, e)| {
            let shown = shown_key(key);
            let (class, why) = if e.state == PackStatus::Blocked {
                (Class::Hard, why_label(e.reason).to_string())
            } else if e.unscanned() {
                let cli = cli.get_or_insert_with(super::cli);
                (
                    Class::Hard,
                    format!(
                        "it could not be fully scanned within the time budget; `{cli} verify \
                         check <dir>` scans it"
                    ),
                )
            } else if e.state >= PackStatus::Warned
                && high_pending(e, trust.get_or_insert_with(|| trust::load_honoured(dir)))
            {
                (Class::High, HIGH_WHY.to_string())
            } else {
                return None;
            };
            let mut roots = vec![state::path_of(key)];
            // Where it was moved, as recorded and with symlinks resolved (a data dir under
            // a symlinked temp dir is compared by its real path).
            for moved in e.quarantined_to.iter().map(PathBuf::from) {
                if let Ok(real) = crate::localfs::canonicalize(&moved) {
                    roots.push(real);
                }
                roots.push(moved);
            }
            Some(BlockedPack {
                roots,
                fix: combo_fix(&shown, e),
                shown,
                why,
                class,
            })
        })
        .collect()
}

/// A pack's state key (its canonical path) as a denial shows it: on Windows without the
/// `\\?\` prefix and `/`-separated, so it reads like the paths the user types and survives
/// pasting into Git Bash.
fn shown_key(key: &str) -> String {
    if cfg!(windows) {
        crate::localfs::without_verbatim(key).replace('\\', "/")
    } else {
        key.to_string()
    }
}

fn why_label(reason: Option<state::Reason>) -> &'static str {
    match reason {
        Some(state::Reason::Drift) => "its content changed since it was pinned",
        Some(state::Reason::LockMismatch) => "it does not match the project's packs.lock",
        Some(state::Reason::Combo) => "a combination rule fired",
        _ => "it is blocked",
    }
}

/// What frees `e`, shown as `shown`, when a combination rule blocks it.
fn combo_fix(shown: &str, e: &PackEntry) -> Option<String> {
    (e.state == PackStatus::Blocked && e.reason == Some(state::Reason::Combo))
        .then(|| super::combo_fix(shown, &e.findings))
}

/// The verdict for `class`: `Deny` for a hard pack, the `Ask` marker for a high one. `fix` is what
/// frees the pack when no approval does.
fn denial(subject: &str, shown: &str, why: &str, fix: Option<&str>, class: Class) -> Verdict {
    match class {
        Class::Hard => Verdict::Deny(format!(
            "safe-ai-skill: {subject} the skill pack {shown}, which is blocked ({why}). {}",
            match fix {
                Some(fix) => format!("The user must review it: {fix}."),
                None => approve_hint(shown),
            }
        )),
        Class::High => Verdict::Ask(format!(
            "safe-ai-skill: {subject} the skill pack {shown}, which tier high denies until it is \
             trusted ({why}). {}",
            trust_hint(shown)
        )),
    }
}

fn denial_of(subject: &str, b: &BlockedPack) -> Verdict {
    denial(subject, &b.shown, &b.why, b.fix.as_deref(), b.class)
}

/// The directories a hook's packs are looked up under: the hook `cwd`, its repository root,
/// and `CLAUDE_PROJECT_DIR`.
fn project_dirs(cwd: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![cwd.to_path_buf(), project_root(cwd)];
    if let Some(p) = std::env::var_os("CLAUDE_PROJECT_DIR").filter(|p| !p.is_empty()) {
        dirs.push(PathBuf::from(p));
    }
    let mut out: Vec<PathBuf> = Vec::new();
    for d in dirs {
        let c = crate::localfs::canonicalize(&d).unwrap_or(d);
        if !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

/// The names a `Skill` / slash invocation may refer to. A plugin-namespaced `plugin:skill` is a
/// plugin's skill, which no project or user pack provides, so it is never matched by its local
/// part.
fn skill_candidates(skill: &str) -> Vec<String> {
    let name = skill.trim().trim_start_matches('/');
    if name.is_empty() {
        return Vec::new();
    }
    vec![name.to_string()]
}

/// PreToolUse `Skill` / slash enforcement: deny when any pack providing `skill` is blocked
/// after re-hashing it (TOCTOU).
pub fn skill_verdict(dir: &DataDir, cwd: &Path, policy: &Policy, skill: &str) -> Verdict {
    skill_verdict_in(
        dir,
        cwd,
        &expand_home(USER_SKILLS_DIR),
        policy,
        skill,
        grading::scan_pack_until,
        Limits::default(),
    )
}

/// [`skill_verdict`] with an explicit user skills dir, scanner and time budget.
///
/// Per pack in scope, the stat fingerprint is taken first (cheap, bounded by the budget):
/// - it matches the one recorded when the pack was last hashed and scanned (trusted data dir):
///   the stored verdict and names stand, with no content hash, so a pack too large to hash in
///   the budget costs only its stat walk;
/// - otherwise (changed, never verified, or left unscanned) the pack's names are walked and,
///   when it may provide the name, it is hashed and re-graded on the spot. From Medium, running
///   out of budget then denies the names that pack may provide (drift until the next sweep).
///
/// From Medium, a pack the stat walk itself cannot cover in time denies the names it may
/// provide (its directory name and recorded names) and, since it may have gained a name, every
/// name no verified pack resolves. At Off and Relaxed a check the time budget cuts leaves the
/// pack's stored record standing (none: no opinion); the name walk's size cap denies at every
/// tier.
///
/// A pack whose names may be incomplete may provide any name: a link leaving the pack (its
/// target can change at any time), frontmatter only Claude Code may parse (its `name` would
/// add a command), or a name walk out of budget. A name no verified pack resolves is then
/// judged as if that pack provided it: denied while the pack is blocked, unscanned, not
/// verified as it is now (its walk cut or over budget, or changed in an untrusted data dir; in a
/// trusted one a changed pack is hashed and re-graded once every pack is walked, as a provider
/// would be), or holds a link leaving it; denied at tier High only while it has an unreviewed
/// HIGH finding; left alone while its content is verified and allowed. A plugin-namespaced
/// name (`plugin:skill`) is never matched, as no project pack provides it.
pub(super) fn skill_verdict_in(
    dir: &DataDir,
    cwd: &Path,
    user_skills: &Path,
    policy: &Policy,
    skill: &str,
    scanner: Scanner,
    limits: Limits,
) -> Verdict {
    let wanted = skill_candidates(skill);
    if wanted.is_empty() {
        return Verdict::NoOpinion;
    }
    let is_wanted = |n: &str| wanted.iter().any(|w| w.eq_ignore_ascii_case(n));
    let plugin = skill.contains(':');
    // At Off and Relaxed a check the time budget cuts leaves the pack's stored record standing.
    let lazy = super::scans_lazily(policy.tier());
    let deadline = Instant::now() + limits.budget;
    let mut st = state::load(dir).state;
    let mut found = Found::default();
    // The entries this call worked out, stored at the end (see [`state::publish_now`]).
    let mut changes: Vec<state::Change> = Vec::new();
    // The stored record of the pack at `key` standing for it, as a provider of the name or not
    // (`provides`): `Some` is the denial a link leaving it earns.
    let from_record = |found: &mut Found,
                       st: &State,
                       key: &str,
                       shown: &str,
                       env: &Env,
                       provides: bool|
     -> Option<Verdict> {
        let e = st.packs.get(key)?;
        if let Some(name) = e.escaping.iter().find(|n| is_wanted(n)) {
            return Some(escaping_denial(skill, name, shown));
        }
        let standing = standing(e, &env.trust, lock_mismatch(e, env, key), lazy);
        found.stored(skill, key, shown, e, provides, standing);
        None
    };
    let projects = project_dirs(cwd);
    let envs: Vec<Env> = projects
        .iter()
        .map(|p| Env::new(dir, p, user_skills, scanner, policy))
        .collect();
    let mut queue: Vec<(&Env, super::Pack)> = Vec::new();
    // Changed packs whose frontmatter does not parse and that show no sign of the name: checked
    // like a provider once every pack is walked, if no verified pack resolves the name by then.
    let mut deferred: Vec<(&Env, super::Pack, state::SkillNames, String)> = Vec::new();
    for (project, env) in projects.iter().zip(&envs) {
        for pack in swept_packs(project, user_skills, policy, &env.v1) {
            queue.push((env, pack));
        }
    }
    // Packs that may provide the name are verified first, so the budget goes to them.
    queue.sort_by_key(|(_, pack)| {
        !(is_wanted(&pack.name)
            || st
                .packs
                .get(&state::key_of(&pack.canonical))
                .is_some_and(|e| e.names.iter().any(|n| is_wanted(n))))
    });
    for (env, pack) in queue {
        // A deny is settled: the packs that may provide the name came first.
        if found.settled() {
            break;
        }
        let key = state::key_of(&pack.canonical);
        if found.seen.contains(&key) {
            continue;
        }
        let stored = st.packs.get(&key);
        let recorded =
            is_wanted(&pack.name) || stored.is_some_and(|e| e.names.iter().any(|n| is_wanted(n)));
        let fingerprint = if Instant::now() >= deadline {
            None
        } else {
            state::stat_fingerprint_until(&pack.canonical, Some(deadline))
        };
        let Some(fingerprint) = fingerprint else {
            if lazy {
                if let Some(v) = from_record(&mut found, &st, &key, &pack.display, env, recorded) {
                    return v;
                }
            } else if recorded {
                found.unverified.get_or_insert_with(|| pack.display.clone());
            } else {
                // Unwalked, it may have gained the name since it was verified (its stored
                // names describe old content). From Medium a slower stat walk must never make
                // the gate more permissive.
                found
                    .unknown
                    .deny(|| unchecked_denial(skill, &pack.display));
            }
            continue;
        };
        let same = stored.filter(|e| !e.fingerprint.is_empty() && e.fingerprint == fingerprint);
        // Unchanged since it was verified: the stored verdict stands (trusted data dir, unix).
        if same.is_some() && dir.trusted && state::FINGERPRINT_TRUSTED {
            if let Some(v) = from_record(&mut found, &st, &key, &pack.display, env, recorded) {
                return v;
            }
            continue;
        }
        // In an untrusted data dir an unchanged pack's names are reused (approved, or
        // complete and contained), but it is still hashed and re-graded below.
        let current = match same.filter(|e| (e.approved || !e.names_incomplete) && !e.escapes()) {
            Some(e) => state::SkillNames {
                names: e.names.clone(),
                ..state::SkillNames::default()
            },
            None => state::skill_names_bounded(&pack.canonical, Some(deadline), limits.name_cap),
        };
        // A skill dir (or its SKILL.md) linking outside the pack is never verified.
        if let Some(name) = current.escaping.iter().find(|n| is_wanted(n)) {
            return escaping_denial(skill, name, &pack.display);
        }
        let provides = recorded || current.names.iter().any(|n| is_wanted(n));
        if current.over_budget {
            // The walk's size cap is not lifted by time, so it denies at every tier.
            if lazy && !current.capped {
                if let Some(v) = from_record(&mut found, &st, &key, &pack.display, env, provides) {
                    return v;
                }
            } else if provides {
                found.unverified.get_or_insert_with(|| pack.display.clone());
            } else {
                found.unknown.deny(|| unlisted_denial(skill, &pack.display));
            }
            continue;
        }
        if !provides {
            // Not verified as it is now: any name it may hold is unverified.
            if !current.escaping.is_empty() {
                found
                    .unknown
                    .deny(|| links_denial(skill, &pack.display, &current.escaping));
            } else if current.unparseable && dir.trusted {
                deferred.push((env, pack, current, fingerprint));
            } else if current.unparseable {
                found.unknown.deny(|| changed_denial(skill, &pack.display));
            }
            continue;
        }
        // Only a pack that may provide the name is hashed in full (TOCTOU).
        let Some(hash) = state::tree_hash_until(&pack.canonical, Some(deadline)) else {
            if lazy {
                if let Some(v) = from_record(&mut found, &st, &key, &pack.display, env, provides) {
                    return v;
                }
            } else {
                found.unverified.get_or_insert_with(|| pack.display.clone());
            }
            continue;
        };
        let input = super::EvalInput {
            deadline: Some(deadline),
            names: Some(current),
            hash: Some(hash),
            fingerprint: Some(fingerprint),
            hash_on_trust: false,
            soft_deadline: None,
        };
        let base = st.packs.get(&key).cloned();
        let Some(ev) = super::evaluate(&mut st, &pack, env, input) else {
            if lazy {
                if let Some(v) = from_record(&mut found, &st, &key, &pack.display, env, provides) {
                    return v;
                }
            } else {
                found.seen.push(key.clone());
                found.unverified.get_or_insert_with(|| pack.display.clone());
            }
            continue;
        };
        record(&mut changes, &st, &pack, &ev.key, base);
        found.seen.push(key.clone());
        if let Some(e) = st.packs.get(&ev.key) {
            found.provider(&pack.display, e, standing(e, &env.trust, false, lazy));
        }
    }
    if found.seen.is_empty() && !plugin && found.blocked.is_none() && found.unverified.is_none() {
        for (env, pack, names, fingerprint) in deferred {
            if found.unknown.hard.is_some() {
                break;
            }
            let key = state::key_of(&pack.canonical);
            let input = super::EvalInput {
                deadline: Some(deadline),
                names: Some(names),
                hash: state::tree_hash_until(&pack.canonical, Some(deadline)),
                fingerprint: Some(fingerprint),
                hash_on_trust: false,
                soft_deadline: None,
            };
            let base = st.packs.get(&key).cloned();
            let evaluated_now = input
                .hash
                .is_some()
                .then(|| super::evaluate(&mut st, &pack, env, input))
                .flatten();
            if let Some(ev) = &evaluated_now {
                record(&mut changes, &st, &pack, &ev.key, base);
            }
            let Some(e) = evaluated_now.and_then(|ev| st.packs.get(&ev.key)) else {
                // At Off and Relaxed the stored record stands for a check the budget cut.
                if lazy {
                    if let Some(v) = from_record(&mut found, &st, &key, &pack.display, env, false) {
                        return v;
                    }
                } else {
                    found.unknown.deny(|| changed_denial(skill, &pack.display));
                }
                continue;
            };
            found.unknown.stored(
                skill,
                &pack.display,
                e,
                standing(e, &env.trust, false, lazy),
            );
        }
    }
    // The hook must answer in time: a busy scanner lock (or a failed write) skips the write,
    // never the verdict worked out above, and an entry another session changed meanwhile is
    // left as it is.
    if !changes.is_empty() {
        let _ = state::publish_now(dir, &changes);
    }
    // A pack `on_block: move` took out of scope is no longer on disk to be found above, but
    // its skill names stay denied.
    if found.blocked.is_none() {
        let user =
            crate::localfs::canonicalize(user_skills).unwrap_or_else(|_| user_skills.to_path_buf());
        found.blocked = st
            .packs
            .iter()
            .filter(|(key, e)| {
                e.quarantined_to.is_some()
                    && e.state == PackStatus::Blocked
                    && e.names.iter().any(|n| is_wanted(n))
                    && {
                        let origin = state::path_of(key);
                        projects
                            .iter()
                            .chain([&user])
                            .any(|p| origin.starts_with(p))
                    }
            })
            .map(|(key, e)| {
                let shown = shown_key(key);
                let fix = combo_fix(&shown, e);
                (shown, why_label(e.reason), fix)
            })
            .next();
    }
    if let Some((shown, why, fix)) = found.blocked {
        return denial(
            &format!("skill `{skill}` comes from"),
            &shown,
            why,
            fix.as_deref(),
            Class::Hard,
        );
    }
    if let Some(shown) = found.unverified {
        return over_budget_pack(skill, &shown);
    }
    if let Some(shown) = found.high {
        return denial(
            &format!("skill `{skill}` comes from"),
            &shown,
            HIGH_WHY,
            None,
            Class::High,
        );
    }
    if found.seen.is_empty() && !plugin {
        return found.unknown.verdict();
    }
    Verdict::NoOpinion
}

/// Keep the entry `st` holds for `key` (the state key of `pack`), worked out from `base`, to store
/// at the end of the Skill gate, when it changed.
fn record(
    changes: &mut Vec<state::Change>,
    st: &State,
    pack: &super::Pack,
    key: &str,
    base: Option<PackEntry>,
) {
    let Some(entry) = st.packs.get(key) else {
        return;
    };
    if base.as_ref() != Some(entry) {
        changes.push(state::Change {
            key: key.to_string(),
            base,
            entry: entry.clone(),
            claim: super::v1_claim(st, pack, key),
        });
    }
}

/// What the Skill gate found for a name so far.
#[derive(Debug, Default)]
struct Found {
    /// Packs that resolve the name, verified or standing on their record.
    seen: Vec<String>,
    /// The pack, why it is blocked, and what frees it when no approval does.
    blocked: Option<(String, &'static str, Option<String>)>,
    /// A pack that may provide the name but could not be verified in time (or was left
    /// unscanned by the sweep).
    unverified: Option<String>,
    /// A pack with an unreviewed HIGH heuristic finding: denied at tier High only.
    high: Option<String>,
    /// A pack whose names may be incomplete (escaping link, unparseable frontmatter, a walk out
    /// of budget) may provide a name no pack resolves: the denial it would earn if it did.
    unknown: UnknownNames,
}

impl Found {
    /// A deny is settled.
    fn settled(&self) -> bool {
        self.blocked.is_some() || self.unverified.is_some()
    }

    /// What `standing` does to the name that `e`, shown as `shown`, provides.
    fn provider(&mut self, shown: &str, e: &PackEntry, standing: Standing) {
        match standing {
            Standing::Blocked(reason) => {
                self.blocked.get_or_insert_with(|| {
                    (shown.to_string(), why_label(reason), combo_fix(shown, e))
                });
            }
            Standing::Unscanned => {
                self.unverified.get_or_insert_with(|| shown.to_string());
            }
            Standing::High => {
                self.high.get_or_insert_with(|| shown.to_string());
            }
            Standing::Allowed => {}
        }
    }

    /// `e`, the stored record of the pack at `key`, standing for it: a provider (`provides`)
    /// earns its `standing`; otherwise names its record may lack are judged as if it provided
    /// them.
    fn stored(
        &mut self,
        skill: &str,
        key: &str,
        shown: &str,
        e: &PackEntry,
        provides: bool,
        standing: Standing,
    ) {
        if provides {
            self.seen.push(key.to_string());
            self.provider(shown, e, standing);
        } else if !e.approved && (e.names_incomplete || e.escapes()) {
            self.unknown.stored(skill, shown, e, standing);
        }
    }
}

/// A `packs.lock` committed since `e`'s content was scanned pins other content, and nothing the
/// user did (approving or trusting exactly this content) clears it. A record whose content was
/// never scanned in full has nothing to compare.
fn lock_mismatch(e: &PackEntry, env: &Env, key: &str) -> bool {
    let cleared =
        e.approved || super::trust::covers(&env.trust, &e.last_scanned_hash, &e.flagged_rules);
    !cleared
        && !e.last_scanned_hash.is_empty()
        && env
            .lock_pins
            .get(key)
            .is_some_and(|pin| *pin != e.last_scanned_hash)
}

/// What a pack's stored verdict does to a skill it provides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// Verified and allowed at every tier.
    Allowed,
    /// Blocked (combo, drift, `packs.lock` mismatch): denied.
    Blocked(Option<state::Reason>),
    /// Never fully scanned: denied.
    Unscanned,
    /// An unreviewed HIGH heuristic finding: denied at tier High only.
    High,
}

/// The standing of `e` at a tier that is `lazy` or not ([`PackEntry::unscanned_at`]);
/// `lock_mismatch` when a committed `packs.lock` pins other content and nothing the user did
/// clears it.
fn standing(e: &PackEntry, trust: &TrustStore, lock_mismatch: bool, lazy: bool) -> Standing {
    if e.state == PackStatus::Blocked {
        Standing::Blocked(e.reason)
    } else if lock_mismatch {
        Standing::Blocked(Some(state::Reason::LockMismatch))
    } else if e.unscanned_at(lazy) {
        Standing::Unscanned
    } else if high_pending(e, trust) {
        Standing::High
    } else {
        Standing::Allowed
    }
}

/// The denial a pack whose names may be incomplete earns for a name no verified pack resolves:
/// the first hard one, else the first one only tier High applies.
#[derive(Debug, Default)]
struct UnknownNames {
    hard: Option<String>,
    high: Option<String>,
}

impl UnknownNames {
    fn deny(&mut self, reason: impl FnOnce() -> String) {
        self.hard.get_or_insert_with(reason);
    }

    /// `e`, unchanged since it was verified and with names that may be incomplete, judged as if
    /// it provided `skill`.
    fn stored(&mut self, skill: &str, shown: &str, e: &PackEntry, standing: Standing) {
        if e.escapes() {
            // What a link leaving the pack reaches was never verified, whatever the pack's state.
            let mut links: Vec<String> = Vec::new();
            let flagged = e
                .findings
                .iter()
                .filter(|f| f.rule == state::SYMLINK_ESCAPE_RULE)
                .map(|f| &f.path);
            for link in flagged.chain(&e.escaping) {
                if !link.is_empty() && !links.contains(link) {
                    links.push(link.clone());
                }
            }
            self.deny(|| links_denial(skill, shown, &links));
            return;
        }
        let names = if e.unscanned() {
            "it was not fully scanned"
        } else {
            "a SKILL.md in it has frontmatter that does not parse"
        };
        match standing {
            Standing::Allowed => {}
            Standing::High => {
                self.high.get_or_insert_with(|| {
                    format!(
                        "{}, whose skill names are not all known ({names}) and which tier high \
                         denies until it is trusted ({HIGH_WHY}). {}",
                        may_come_from(skill, shown),
                        trust_hint(shown)
                    )
                });
            }
            Standing::Unscanned => self.deny(|| {
                format!(
                    "{}, which could not be fully scanned within the time budget, so its skill \
                     names are not all known. {}",
                    may_come_from(skill, shown),
                    approve_hint(shown)
                )
            }),
            Standing::Blocked(reason) => self.deny(|| {
                let fix = match combo_fix(shown, e) {
                    Some(fix) => format!("The user must review it: {fix}."),
                    None => approve_hint(shown),
                };
                format!(
                    "{}, whose skill names are not all known ({names}) and which is blocked \
                     ({}). {fix}",
                    may_come_from(skill, shown),
                    why_label(reason)
                )
            }),
        }
    }

    fn verdict(self) -> Verdict {
        match (self.hard, self.high) {
            (Some(reason), _) => Verdict::Deny(reason),
            (None, Some(reason)) => Verdict::Ask(reason),
            (None, None) => Verdict::NoOpinion,
        }
    }
}

/// The opening of a denial for `skill`, which no verified pack provides and `shown` may.
fn may_come_from(skill: &str, shown: &str) -> String {
    format!(
        "safe-ai-skill: skill `{skill}` matches no verified pack, and it may come from the skill \
         pack {shown}"
    )
}

fn approve_hint(shown: &str) -> String {
    format!(
        "The user must review it and run `{} verify approve {shown}` in a terminal, then confirm \
         it.",
        super::cli()
    )
}

fn trust_hint(shown: &str) -> String {
    format!(
        "The user must review it and run `{} verify trust {shown}` in a terminal, then confirm \
         it.",
        super::cli()
    )
}

/// Links listed in a denial.
const MAX_LINKS_SHOWN: usize = 3;

/// `shown` holds links leaving the pack (`links`, pack-relative): whatever they reach may hold
/// any skill name, and can change without the pack changing.
fn links_denial(skill: &str, shown: &str, links: &[String]) -> String {
    let mut listed: Vec<String> = links
        .iter()
        .take(MAX_LINKS_SHOWN)
        .map(|l| format!("`{}`", super::escape_for_report(l)))
        .collect();
    if links.len() > MAX_LINKS_SHOWN {
        listed.push(format!("{} more", links.len() - MAX_LINKS_SHOWN));
    }
    let (what, them) = match listed.as_slice() {
        [] => ("a symlink in it leaves the pack".to_string(), "that link"),
        [one] => (format!("its symlink {one} leaves the pack"), "that link"),
        _ => (
            format!("it has symlinks leaving the pack ({})", listed.join(", ")),
            "those links",
        ),
    };
    format!(
        "{}: {what}, so its skill names cannot be known. Remove {them} or the pack: no approval \
         clears a link leaving the pack.",
        may_come_from(skill, shown)
    )
}

/// `shown` could not be stat-walked within the budget: it may have changed and gained any name.
fn unchecked_denial(skill: &str, shown: &str) -> String {
    format!(
        "{}, which could not be checked for changes within {} s, so its skill names are not \
         known. Try again; if it keeps failing, the pack is too large to check on every call.",
        may_come_from(skill, shown),
        SKILL_BUDGET.as_secs()
    )
}

/// `shown` has too many entries to list its skill names within the budget.
fn unlisted_denial(skill: &str, shown: &str) -> String {
    format!(
        "{}, which has too many entries to list its skill names within the budget. {}",
        may_come_from(skill, shown),
        approve_hint(shown)
    )
}

/// `shown` is not verified as it is now and has frontmatter that does not parse.
fn changed_denial(skill: &str, shown: &str) -> String {
    format!(
        "{}, whose current content is not verified and which has a SKILL.md with frontmatter \
         that does not parse, so its skill names are not all known. {}",
        may_come_from(skill, shown),
        approve_hint(shown)
    )
}

/// The denial for a skill reached through a link leaving its pack.
fn escaping_denial(skill: &str, name: &str, shown: &str) -> Verdict {
    Verdict::Deny(format!(
        "safe-ai-skill: skill `{skill}` resolves through `{name}` in the skill pack {shown}, \
         which links outside the pack, so its content was never verified."
    ))
}

/// What the Skill and slash gates may spend.
#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    /// Time for re-hashing and walking every pack in scope.
    pub budget: Duration,
    /// Name-walk work units per pack.
    pub name_cap: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            budget: SKILL_BUDGET,
            name_cap: state::MAX_NAME_WALK_ENTRIES,
        }
    }
}

/// The denial for a skill an over-budget pack may provide.
fn over_budget_pack(skill: &str, shown: &str) -> Verdict {
    Verdict::Deny(format!(
        "safe-ai-skill: skill `{skill}` may come from the skill pack {shown}, which could not be \
         verified within {} s (too large or too slow to list its skills); review it and run \
         `{} verify approve {shown}`.",
        SKILL_BUDGET.as_secs(),
        super::cli()
    ))
}

/// The raw head of an unreadable prompt-time payload: the slash command it names, if any.
///
/// `Some(Some(name))` when a `command_name` or a prompt starting with `/` is found,
/// `Some(None)` when the payload may be a slash command whose name cannot be read, and `None`
/// when it is plainly not one.
pub fn slash_name_from_raw(raw: &[u8]) -> Option<Option<String>> {
    if let Some(name) = raw_string(raw, "command_name") {
        let name = name.trim();
        return Some((!name.is_empty()).then(|| name.to_string()));
    }
    // An expansion is a slash command whose name lies past what was read.
    if raw_string(raw, "hook_event_name").as_deref() == Some("UserPromptExpansion") {
        return Some(None);
    }
    match raw_string(raw, "prompt") {
        Some(prompt) => {
            let rest = prompt.trim_start().strip_prefix('/')?;
            Some(rest.split_whitespace().next().map(String::from))
        }
        None => Some(None),
    }
}

/// The `cwd` an unparseable hook payload carries, read from its head. JSON's `\\` and `\/`
/// escapes are decoded (a Windows cwd is `C:\\…` in the payload); any other escape, which
/// [`raw_string`] may have cut short, yields `None`.
pub fn raw_cwd(raw: &[u8]) -> Option<PathBuf> {
    let text = raw_string(raw, "cwd")?;
    let mut cwd = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            cwd.push(c);
            continue;
        }
        match chars.next()? {
            e @ ('\\' | '/') => cwd.push(e),
            _ => return None,
        }
    }
    Some(PathBuf::from(cwd)).filter(|p| p.is_absolute())
}

/// The string value of JSON key `key` in the first [`RAW_HEAD_BYTES`] of `raw`, up to its
/// closing quote or the end of what was read.
fn raw_string(raw: &[u8], key: &str) -> Option<String> {
    let head = String::from_utf8_lossy(&raw[..raw.len().min(RAW_HEAD_BYTES)]);
    let quoted = format!("\"{key}\"");
    let at = head.find(&quoted)? + quoted.len();
    let rest = head[at..].trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    Some(rest.split('"').next().unwrap_or("").to_string())
}

/// Block reason for a prompt-time payload the engine could not parse: block a slash command
/// whose skill is blocked, and one whose name cannot be read while any pack in scope is blocked.
/// Judged at the policy's tier: Off blocks nothing, and a pack only High denies is blocked at
/// High only.
pub fn unreadable_prompt_verdict(
    dir: &DataDir,
    cwd: &Path,
    policy: &Policy,
    raw: &[u8],
) -> Option<String> {
    let tier = policy.tier();
    if tier == Tier::Off {
        return None;
    }
    let reason = |v: Verdict| match super::tier_action(v, tier) {
        Verdict::Deny(r) => Some(r),
        _ => None,
    };
    match slash_name_from_raw(raw)? {
        Some(name) => reason(skill_verdict(dir, cwd, policy, &name)),
        None => {
            let st = state::load(dir).state;
            let mut scope = project_dirs(cwd);
            // User-level packs load in every project.
            let user = expand_home(USER_SKILLS_DIR);
            scope.push(crate::localfs::canonicalize(&user).unwrap_or(user));
            let lazy = super::scans_lazily(tier);
            let blocked = blocked_packs(dir, &st, lazy).into_iter().find(|b| {
                (b.class == Class::Hard || tier == Tier::High)
                    && b.roots
                        .iter()
                        .any(|r| scope.iter().any(|p| r.starts_with(p)))
            })?;
            Some(format!(
                "safe-ai-skill: this prompt could not be read, and the skill pack {} is \
                 blocked ({}); retry with a shorter prompt.",
                blocked.shown, blocked.why
            ))
        }
    }
}

/// The skill a prompt-time hook payload invokes: `command_name` of a `UserPromptExpansion`
/// slash command, or the first word of a `UserPromptSubmit` prompt that starts with `/`.
pub fn slash_skill_name(payload: &Value) -> Option<String> {
    match payload.get("hook_event_name").and_then(Value::as_str)? {
        "UserPromptExpansion" => {
            if payload.get("expansion_type").and_then(Value::as_str) != Some("slash_command") {
                return None;
            }
            let name = payload.get("command_name").and_then(Value::as_str)?;
            (!name.trim().is_empty()).then(|| name.trim().to_string())
        }
        "UserPromptSubmit" => {
            let prompt = payload.get("prompt").and_then(Value::as_str)?.trim_start();
            let rest = prompt.strip_prefix('/')?;
            let name = rest.split_whitespace().next()?;
            (!name.is_empty()).then(|| name.to_string())
        }
        _ => None,
    }
}

/// Read/Grep/Glob enforcement: deny a Read whose file resolves inside a blocked pack, and a
/// Grep or Glob whose search root (`path`, else the hook `cwd`, narrowed by the literal prefix
/// of a Glob `pattern` or a Grep `glob`) lies inside a blocked pack or contains one. A pack only
/// tier High denies yields `Ask` (see the module docs); a hard pack anywhere in the call wins.
///
/// Without the tier, a pack whose scan a time budget cut is denied as from Medium; a caller
/// that knows the tier uses [`read_verdict_at`].
#[cfg(test)]
pub(crate) fn read_verdict(
    dir: &DataDir,
    tool_name: &str,
    tool_input: &Value,
    cwd: &Path,
) -> Verdict {
    read_verdict_in(dir, tool_name, tool_input, cwd, false)
}

/// [`read_verdict`] for a call at `tier`: at Off and Relaxed a pack whose scan a time budget cut
/// is not denied until a scan finishes.
pub fn read_verdict_at(
    dir: &DataDir,
    tool_name: &str,
    tool_input: &Value,
    cwd: &Path,
    tier: Tier,
) -> Verdict {
    read_verdict_in(dir, tool_name, tool_input, cwd, super::scans_lazily(tier))
}

fn read_verdict_in(
    dir: &DataDir,
    tool_name: &str,
    tool_input: &Value,
    cwd: &Path,
    lazy: bool,
) -> Verdict {
    let st = state::load(dir).state;
    let blocked = blocked_packs(dir, &st, lazy);
    if blocked.is_empty() {
        return Verdict::NoOpinion;
    }
    let field = |k: &str| tool_input.get(k).and_then(Value::as_str);
    // Every path field is judged, and the strictest hit wins: a hard pack in any of them is
    // not lost to a high-only pack named first.
    let mut hit: Option<(String, &BlockedPack)> = None;
    for target in ["file_path", "notebook_path"]
        .iter()
        .filter_map(|k| field(k))
        .map(|p| absolute(cwd, p))
    {
        if let Some(b) = inside_blocked(&target, &blocked) {
            keep_strictest(&mut hit, format!("{} is inside", target.display()), b);
        }
    }
    let search = match tool_name {
        "Glob" => Some(field("pattern")),
        "Grep" => Some(field("glob").filter(|g| g.contains('/'))),
        "Read" | "NotebookRead" => None,
        // Anything else that names a path is checked like a search.
        _ => field("path").map(|_| None),
    };
    let Some(narrow) = search else {
        return hit.map_or(Verdict::NoOpinion, |(subject, b)| denial_of(&subject, b));
    };
    let mut root = field("path")
        .map(|p| absolute(cwd, p))
        .unwrap_or_else(|| cwd.to_path_buf());
    if let Some(pattern) = narrow.filter(|p| !p.starts_with(['!', '*'])) {
        let literal: Vec<&str> = pattern
            .split('/')
            .take_while(|c| !c.contains(['*', '?', '[', '{']))
            .collect();
        if !literal.is_empty() {
            root = absolute(&root, &literal.join("/"));
        }
    }
    let subject = format!("this search of {} reaches", root.display());
    for b in [
        inside_blocked(&root, &blocked),
        contains_blocked(&root, &blocked),
    ]
    .into_iter()
    .flatten()
    {
        keep_strictest(&mut hit, subject.clone(), b);
    }
    hit.map_or(Verdict::NoOpinion, |(subject, b)| denial_of(&subject, b))
}

/// Keep `candidate` in `hit` unless a hard pack is already there (the first hard one, else the
/// first high one, wins).
fn keep_strictest<'a>(
    hit: &mut Option<(String, &'a BlockedPack)>,
    subject: String,
    candidate: &'a BlockedPack,
) {
    match hit {
        Some((_, current)) if current.class == Class::Hard || candidate.class == Class::High => {}
        _ => *hit = Some((subject, candidate)),
    }
}

/// The blocked pack that lies inside the directory `root` (a hard pack before a high one).
fn contains_blocked<'a>(root: &Path, blocked: &'a [BlockedPack]) -> Option<&'a BlockedPack> {
    let mut forms = vec![lenient_canonical(root)];
    if let Ok(real) = crate::localfs::canonicalize(root) {
        forms.push(real);
    }
    first_hit(blocked, |b| {
        b.roots
            .iter()
            .any(|r| forms.iter().any(|f| r.starts_with(f)))
    })
}

/// The first pack matching `hit`, a hard pack before a high one.
fn first_hit(blocked: &[BlockedPack], hit: impl Fn(&BlockedPack) -> bool) -> Option<&BlockedPack> {
    [Class::Hard, Class::High]
        .into_iter()
        .find_map(|class| blocked.iter().find(|b| b.class == class && hit(b)))
}

/// Bash enforcement (best effort): deny when a word of the command resolves inside a blocked
/// pack, or a command runs with its working dir inside one. Without the tier, as
/// [`read_verdict`]; a caller that knows it uses [`bash_verdict_at`].
#[cfg(test)]
pub(crate) fn bash_verdict(dir: &DataDir, command: &str, cwd: &Path) -> Verdict {
    bash_verdict_in(dir, command, cwd, false)
}

/// [`bash_verdict`] for a call at `tier`, as [`read_verdict_at`].
pub fn bash_verdict_at(dir: &DataDir, command: &str, cwd: &Path, tier: Tier) -> Verdict {
    bash_verdict_in(dir, command, cwd, super::scans_lazily(tier))
}

fn bash_verdict_in(dir: &DataDir, command: &str, cwd: &Path, lazy: bool) -> Verdict {
    let st = state::load(dir).state;
    let blocked = blocked_packs(dir, &st, lazy);
    if blocked.is_empty() {
        return Verdict::NoOpinion;
    }
    let home = super::home_dir();
    let mut wd = cwd.to_path_buf();
    let mut words_seen = 0usize;
    // The first hit on a pack only tier High denies: kept while a hard pack may still follow.
    let mut soft: Option<Verdict> = None;
    for segment in segments(command) {
        // A quoted inner command (`sh -c 'cd x; …'`) is split at its `;` by [`segments`], so
        // its words may hold spaces: each piece counts as a word of its own.
        let words: Vec<String> = crate::context::tokenize(&segment)
            .iter()
            .flat_map(|w| w.split_whitespace().map(String::from).collect::<Vec<_>>())
            .map(|w| clean_word(&w))
            .filter(|w| !w.is_empty())
            .collect();
        if words.is_empty() {
            continue;
        }
        if let Some(b) = inside_blocked(&wd, &blocked) {
            if let Some(hard) = note(&mut soft, "this command runs inside", b) {
                return hard;
            }
        }
        let mut i = 0;
        while i < words.len() {
            let word = &words[i];
            i += 1;
            words_seen += 1;
            if words_seen > MAX_WORDS {
                return soft.unwrap_or(Verdict::NoOpinion);
            }
            if matches!(word.as_str(), "cd" | "pushd") {
                // Options (`-P`, `-L`, `--`, …) come before the target; `-` alone is one.
                while words.get(i).is_some_and(|w| w.starts_with('-') && w != "-") {
                    i += 1;
                }
                let target = words.get(i).map(String::as_str);
                wd = match target {
                    None => home.clone().unwrap_or(wd),
                    Some("-") => wd,
                    Some(t) => expand(&wd, t, home.as_deref())
                        .into_iter()
                        .next()
                        .unwrap_or_else(|| absolute(&wd, t)),
                };
                i += 1;
                if let Some(b) = inside_blocked(&wd, &blocked) {
                    if let Some(hard) = note(&mut soft, "this command enters", b) {
                        return hard;
                    }
                }
                continue;
            }
            // `--opt=path` and `VAR=path` carry the path after the `=`.
            let candidate = match word.split_once('=') {
                Some((lhs, rhs)) if lhs.starts_with('-') || is_var_name(lhs) => rhs,
                _ => word.as_str(),
            };
            for path in expand(&wd, candidate, home.as_deref()) {
                if let Some(b) = inside_blocked(&path, &blocked) {
                    let subject = format!("this command touches {}, inside", path.display());
                    if let Some(hard) = note(&mut soft, &subject, b) {
                        return hard;
                    }
                }
            }
        }
    }
    soft.unwrap_or(Verdict::NoOpinion)
}

/// A hit on `b`: the verdict at once for a hard pack, else kept in `soft` (the first one) so a
/// hard pack later in the command still wins.
fn note(soft: &mut Option<Verdict>, subject: &str, b: &BlockedPack) -> Option<Verdict> {
    let verdict = denial_of(subject, b);
    if b.class == Class::Hard {
        return Some(verdict);
    }
    soft.get_or_insert(verdict);
    None
}

/// A shell word with grouping and quoting characters removed (`$`, `{`, `}` are kept, so
/// `$HOME` and `${HOME}` still expand) and a leading redirection operator dropped.
fn clean_word(word: &str) -> String {
    let w: String = word
        .chars()
        .filter(|c| !matches!(c, '(' | ')' | '`' | '\'' | '"'))
        .collect();
    let ops = w
        .trim_start_matches(|c: char| c.is_ascii_digit() || c == '&')
        .trim_start_matches(['<', '>']);
    // Only a real redirection (`<f`, `>f`, `2>f`, `&>f`) loses its prefix.
    if ops.len()
        < w.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&')
            .len()
    {
        ops.to_string()
    } else {
        w
    }
}

/// Command segments, split on newlines, `;`, `&`, `|` (so `&&` and `||` too), anywhere: a
/// quoted `sh -c 'cd x; sh y'` is split as well, which can only add candidate paths.
fn segments(command: &str) -> Vec<String> {
    command
        .split(['\n', ';', '&', '|'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

fn is_var_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !s.starts_with(|c: char| c.is_ascii_digit())
}

/// The paths `word` may name from `wd`: `~`/`$HOME` expanded, globs expanded (capped).
fn expand(wd: &Path, word: &str, home: Option<&Path>) -> Vec<PathBuf> {
    let word = match home {
        Some(h) => {
            if word == "~" || word == "$HOME" || word == "${HOME}" {
                h.to_string_lossy().into_owned()
            } else if let Some(rest) = word
                .strip_prefix("~/")
                .or_else(|| word.strip_prefix("$HOME/"))
                .or_else(|| word.strip_prefix("${HOME}/"))
            {
                h.join(rest).to_string_lossy().into_owned()
            } else {
                word.to_string()
            }
        }
        None => word.to_string(),
    };
    let path = absolute(wd, &word);
    if !word.contains(['*', '?', '[']) {
        return vec![path];
    }
    match crate::localfs::glob(&path.to_string_lossy()) {
        Ok(paths) => paths.flatten().take(MAX_GLOB_MATCHES).collect(),
        Err(_) => vec![path],
    }
}

/// `p` resolved against `base` when relative.
fn absolute(base: &Path, p: &str) -> PathBuf {
    let path = Path::new(p);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

/// The blocked pack `path` lies inside, judged both by the real path (symlinks resolved) and by
/// the lexically normalized path resolved through its deepest existing ancestor. A hard pack
/// comes before a high one.
fn inside_blocked<'a>(path: &Path, blocked: &'a [BlockedPack]) -> Option<&'a BlockedPack> {
    let mut forms = vec![lenient_canonical(path)];
    if let Ok(real) = crate::localfs::canonicalize(path) {
        forms.push(real);
    }
    first_hit(blocked, |b| {
        forms
            .iter()
            .any(|f| b.roots.iter().any(|r| f.starts_with(r)))
    })
}

/// `..` and `.` removed without touching the filesystem.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// [`lexical`] `path`, with its deepest existing ancestor canonicalized.
pub(super) fn lenient_canonical(path: &Path) -> PathBuf {
    let path = lexical(path);
    let mut existing = path.clone();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(mut c) = crate::localfs::canonicalize(&existing) {
            for t in tail.iter().rev() {
                c.push(t);
            }
            return c;
        }
        match (existing.file_name(), existing.parent()) {
            (Some(name), Some(parent)) => {
                tail.push(name.to_os_string());
                existing = parent.to_path_buf();
            }
            _ => return path,
        }
    }
}

/// Names no verified pack resolves while a pack in scope has names that may be incomplete.
#[cfg(test)]
mod unknown_name_tests {
    use super::*;
    use std::fs;

    const PLUGIN_SKILL: &str = "superpowers:brainstorming";
    /// Frontmatter serde_yaml rejects (`: ` inside a plain scalar); its `name` line still reads.
    const ODD_SKILL_MD: &str =
        "---\nname: odd-tool\ndescription: Use when: the user asks\n---\n# odd\n";

    fn tempdir(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "safe-ai-skill-unknown-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        base.canonicalize().unwrap()
    }

    fn no_user_skills() -> PathBuf {
        std::env::temp_dir().join("safe-ai-skill-unknown-no-user-skills")
    }

    /// At Medium, where any drift blocks (Relaxed re-pins a clean change).
    fn policy() -> Policy {
        let mut p = Policy::default();
        p.supply_chain.verify_skills_dirs = vec![".claude/skills".into()];
        p.runtime.tier = Tier::Medium;
        p
    }

    /// A project with a `doctor` command file (a name no pack provides) and a data dir.
    fn project(tag: &str, trusted: bool) -> (DataDir, PathBuf) {
        let project = tempdir(tag);
        let d = DataDir {
            path: tempdir(&format!("{tag}-data")),
            trusted,
        };
        fs::create_dir_all(project.join(".claude/skills")).unwrap();
        fs::create_dir_all(project.join(".claude/commands")).unwrap();
        fs::write(
            project.join(".claude/commands/doctor.md"),
            "Check the setup.\n",
        )
        .unwrap();
        (d, project)
    }

    fn pack(project: &Path, name: &str, skill_md: &str) -> PathBuf {
        let dir = project.join(".claude/skills").join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("SKILL.md"), skill_md).unwrap();
        dir
    }

    /// The real scanner, plus an unreviewed HIGH finding in any pack named `hot`.
    fn hot_scan(path: &Path, deadline: Option<Instant>) -> grading::PackReport {
        let mut report = grading::scan_pack_until(path, deadline);
        if path.file_name().is_some_and(|n| n == "hot") {
            report.findings.push(grading::Finding {
                rule: "curl_pipe_sh",
                sev: grading::Severity::High,
                path: PathBuf::from("run.sh"),
                line: Some(1),
                ctx: grading::Ctx::Code,
            });
        }
        report
    }

    fn sweep(d: &DataDir, project: &Path) -> Vec<String> {
        crate::verify::sweep(d, project, &no_user_skills(), &policy(), hot_scan).blocked
    }

    fn gate_within(d: &DataDir, project: &Path, name: &str, budget: Duration) -> Verdict {
        skill_verdict_in(
            d,
            project,
            &no_user_skills(),
            &policy(),
            name,
            hot_scan,
            Limits {
                budget,
                ..Limits::default()
            },
        )
    }

    fn gate(d: &DataDir, project: &Path, name: &str) -> Verdict {
        gate_within(d, project, name, SKILL_BUDGET)
    }

    fn entry(d: &DataDir, dir: &Path) -> PackEntry {
        state::load(d).state.packs[&state::key_of(&dir.canonicalize().unwrap())].clone()
    }

    fn denied(v: &Verdict) -> &str {
        match v {
            Verdict::Deny(reason) => reason,
            other => panic!("not denied: {other:?}"),
        }
    }

    /// Request and confirm an approval of `target` as the user would.
    fn approve(d: &DataDir, project: &Path, target: &str) -> String {
        let req =
            crate::verify::request_approve_in(d, project, &no_user_skills(), target, &policy())
                .unwrap();
        let code = crate::verify::orchestration_tests::code_for(d, &req);
        let c = crate::confirm::confirm_from_prompt(
            d,
            &format!("safe-ai-skill confirm {code}"),
            crate::verify::now_secs(),
        )
        .unwrap();
        crate::verify::apply_confirmed(d, &c).unwrap()
    }

    #[cfg(unix)] // fingerprints stand in for hashes only on unix (FINGERPRINT_TRUSTED)
    #[test]
    fn a_verified_pack_with_unknown_names_leaves_other_names_alone() {
        let (d, project) = project("clean", true);
        let odd = pack(&project, "odd", ODD_SKILL_MD);
        assert!(sweep(&d, &project).is_empty());
        let e = entry(&d, &odd);
        assert_eq!(e.state, PackStatus::Clean, "{e:?}");
        assert!(e.names_incomplete && e.names.contains(&"odd-tool".to_string()));
        // Whatever names it may hold run content that was verified and is allowed.
        for name in [
            "doctor",
            "/doctor",
            "absent",
            "odd",
            "odd-tool",
            PLUGIN_SKILL,
        ] {
            assert_eq!(gate(&d, &project, name), Verdict::NoOpinion, "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_blocked_pack_with_unknown_names_still_denies_names_nothing_verified_resolves() {
        let (d, project) = project("drift", true);
        let odd = pack(&project, "odd", ODD_SKILL_MD);
        fs::write(odd.join("run.sh"), "echo a\n").unwrap();
        pack(&project, "fine", "---\nname: fine\n---\n# fine\n");
        sweep(&d, &project);
        fs::write(odd.join("run.sh"), "echo b\n").unwrap();
        assert_eq!(sweep(&d, &project), vec![".claude/skills/odd".to_string()]);
        assert_eq!(entry(&d, &odd).reason, Some(state::Reason::Drift));
        let v = gate(&d, &project, "doctor");
        let reason = denied(&v);
        for part in [
            "skill `doctor` matches no verified pack",
            "may come from the skill pack .claude/skills/odd",
            "frontmatter",
            "its content changed since it was pinned",
            "safe-ai-skill verify approve .claude/skills/odd",
        ] {
            assert!(reason.contains(part), "{part}: {reason}");
        }
        // Its own names (directory and frontmatter) are denied as a blocked pack's.
        for name in ["odd", "odd-tool", "absent"] {
            denied(&gate(&d, &project, name));
        }
        // A verified pack resolving the name, and a plugin's skill, are not affected.
        assert_eq!(gate(&d, &project, "fine"), Verdict::NoOpinion);
        assert_eq!(gate(&d, &project, PLUGIN_SKILL), Verdict::NoOpinion);
        assert!(approve(&d, &project, "odd").contains("safe-ai-skill: approved"));
        for name in ["doctor", "odd", "odd-tool"] {
            assert_eq!(gate(&d, &project, name), Verdict::NoOpinion, "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_unreviewed_high_pack_with_unknown_names_denies_other_names_at_high_only() {
        let (d, project) = project("high", true);
        let hot = pack(&project, "hot", ODD_SKILL_MD);
        sweep(&d, &project);
        let e = entry(&d, &hot);
        assert_eq!(e.state, PackStatus::Unreviewed, "{e:?}");
        assert!(e.names_incomplete);
        for name in ["doctor", "absent"] {
            let v = gate(&d, &project, name);
            let Verdict::Ask(reason) = &v else {
                panic!("{name}: {v:?}")
            };
            assert!(
                reason.contains("tier high") && reason.contains("verify trust .claude/skills/hot"),
                "{reason}"
            );
            for (tier, deny) in [
                (Tier::Off, false),
                (Tier::Relaxed, false),
                (Tier::Medium, false),
                (Tier::High, true),
            ] {
                let acted = crate::verify::tier_action(v.clone(), tier);
                assert_eq!(
                    matches!(acted, Verdict::Deny(_)),
                    deny,
                    "{name} at {tier:?}"
                );
            }
        }
        // Its own name gets the same High-only verdict as before.
        assert!(matches!(gate(&d, &project, "hot"), Verdict::Ask(_)));
        assert_eq!(gate(&d, &project, PLUGIN_SKILL), Verdict::NoOpinion);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_leaving_a_pack_keeps_other_names_denied_and_says_what_to_remove() {
        let outside = tempdir("links-out");
        fs::write(outside.join("NOTICE"), "outside\n").unwrap();
        let far = outside.join("far");
        fs::create_dir_all(&far).unwrap();
        fs::write(far.join("SKILL.md"), "---\nname: faraway\n---\n").unwrap();
        for (tag, link, target) in [
            ("file-link", "NOTICE", outside.join("NOTICE")),
            ("dir-link", "sub", far.clone()),
        ] {
            let (d, project) = project(tag, true);
            let linked = pack(&project, "linked", "---\nname: linked\n---\n# linked\n");
            std::os::unix::fs::symlink(&target, linked.join(link)).unwrap();
            assert_eq!(
                sweep(&d, &project),
                vec![".claude/skills/linked".to_string()]
            );
            assert!(entry(&d, &linked).escapes());
            let v = gate(&d, &project, "doctor");
            let reason = denied(&v);
            for part in [
                "may come from the skill pack .claude/skills/linked",
                &format!("its symlink `{link}` leaves the pack"),
                "Remove that link or the pack",
            ] {
                assert!(reason.contains(part), "{tag} {part}: {reason}");
            }
            for name in ["linked", "faraway", "absent"] {
                denied(&gate(&d, &project, name));
            }
            assert_eq!(gate(&d, &project, PLUGIN_SKILL), Verdict::NoOpinion);
            // No approval clears it, so none is requested.
            let asked = crate::verify::request_approve_in(
                &d,
                &project,
                &no_user_skills(),
                "linked",
                &policy(),
            );
            let why = asked.unwrap_err().to_string();
            assert!(
                why.contains("no approval clears a combination rule"),
                "{why}"
            );
            denied(&gate(&d, &project, "doctor"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_pack_with_unknown_names_not_verified_as_it_is_now_denies_other_names() {
        let (d, project) = project("changed", true);
        let odd = pack(&project, "odd", ODD_SKILL_MD);
        sweep(&d, &project);
        assert_eq!(gate(&d, &project, "doctor"), Verdict::NoOpinion);
        // Edited after the sweep: whatever it holds now was not verified.
        fs::write(odd.join("notes.md"), "new\n").unwrap();
        let v = gate(&d, &project, "doctor");
        let reason = denied(&v);
        assert!(
            reason.contains("may come from the skill pack .claude/skills/odd")
                && reason.contains("verify approve .claude/skills/odd"),
            "{reason}"
        );
        assert_eq!(gate(&d, &project, PLUGIN_SKILL), Verdict::NoOpinion);
        // Back to the pinned content and swept: verified again.
        fs::remove_file(odd.join("notes.md")).unwrap();
        assert!(sweep(&d, &project).is_empty());
        assert_eq!(gate(&d, &project, "doctor"), Verdict::NoOpinion);
        // A stat walk cut by the budget cannot tell whether it changed again.
        let v = gate_within(&d, &project, "doctor", Duration::ZERO);
        assert!(denied(&v).contains("could not be checked"), "{v:?}");
        denied(&gate_within(&d, &project, "odd", Duration::ZERO));
        assert_eq!(
            gate_within(&d, &project, PLUGIN_SKILL, Duration::ZERO),
            Verdict::NoOpinion
        );
    }

    #[cfg(unix)]
    #[test]
    fn at_relaxed_a_clean_change_to_a_pack_with_unknown_names_is_repinned_on_the_spot() {
        let (d, project) = project("relaxed-change", true);
        let odd = pack(&project, "odd", ODD_SKILL_MD);
        sweep(&d, &project);
        let mut relaxed = policy();
        relaxed.runtime.tier = Tier::Relaxed;
        let gate = |name: &str| {
            skill_verdict_in(
                &d,
                &project,
                &no_user_skills(),
                &relaxed,
                name,
                hot_scan,
                Limits::default(),
            )
        };
        fs::write(odd.join("notes.md"), "new\n").unwrap();
        assert_eq!(gate("doctor"), Verdict::NoOpinion);
        let e = entry(&d, &odd);
        assert_eq!(
            (e.state, e.tree_hash.clone()),
            (PackStatus::Clean, state::tree_hash(&odd))
        );
        // So is one to a pack with a HIGH finding, which High alone denies, as on first sight.
        let hot = project.join(".claude/skills/hot");
        fs::rename(&odd, &hot).unwrap();
        sweep(&d, &project);
        fs::write(hot.join("notes.md"), "newer\n").unwrap();
        let v = gate("doctor");
        assert!(
            matches!(&v, Verdict::Ask(why) if why.contains("skills/hot")),
            "{v:?}"
        );
        assert_eq!(entry(&d, &hot).tree_hash, state::tree_hash(&hot));
    }

    #[test]
    fn an_untrusted_data_dir_never_relaxes_on_stored_names() {
        let (d, project) = project("untrusted", false);
        pack(&project, "odd", ODD_SKILL_MD);
        sweep(&d, &project);
        denied(&gate(&d, &project, "doctor"));
        assert_eq!(gate(&d, &project, "odd"), Verdict::NoOpinion);
        assert_eq!(gate(&d, &project, PLUGIN_SKILL), Verdict::NoOpinion);
    }
}
