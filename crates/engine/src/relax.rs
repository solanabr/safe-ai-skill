//! Relaxation layer: turn an `Ask` into an `Allow` when a grant permits it, and activate
//! confirmed relaxations.
//!
//! Centralizes all grant-driven relaxation so gates stay pure. `main.rs` calls [`apply`] on
//! every gate result before auditing and emitting. Hard guards
//! ([`crate::gate::GateMeta::hard_guard`]) are NEVER relaxed.
//!
//! ## Tier vs grant split
//!
//! 1. **High** — the engine never emits `allow` at High: [`apply_verdict`]
//!    turns an `Allow` into no opinion (Claude Code's own flow decides) and consults no grant.
//! 2. **Grant half** — below High, a time-boxed, budgeted [`crate::grants::Grant`] can upgrade
//!    a residual `Ask` to `Allow` and debit its budget. Only authenticated grants in a trusted
//!    data dir count ([`grants::live`]).
//!
//! ## Confirmation
//!
//! `safe-ai-skill allow` and `tier <lower>` (alias `mode`) only park a pending entry, with no code
//! ([`crate::confirm::create_pending`]). [`announce`] makes the code and returns it for a
//! hook `systemMessage` (user only). [`confirm_prompt`] runs in the `UserPromptSubmit` hook:
//! when the user's whole prompt is `safe-ai-skill confirm <code>`, it consumes the entry,
//! performs it, audits it, and returns the `systemMessage` that tells the user what they just
//! approved; wrong codes lead to the lockout.

use serde_json::{json, Value};

use crate::audit::{self, AuditEntry};
use crate::confirm::{self, Attempt, PendingKind};
use crate::datadir::DataDir;
use crate::gate::{AllowReason, GateMeta, GrantId, Verdict};
use crate::grants::{self, GrantRequest};
use crate::headless::SessionCheck;
use crate::io::Decision;
use crate::mode;
use crate::policy::tier::Tier;
use crate::policy::Policy;
use crate::tierstate;

/// A possible relaxation, held while the caller checks its other limits.
/// Dropping it leaves the budget untouched, so the allow [`plan`] returns with it stands only
/// once [`GrantMatch::debit`] succeeds.
#[derive(Debug)]
#[must_use = "an allow planned from a grant stands only once `debit()` succeeds"]
pub struct GrantMatch<'a> {
    dir: &'a DataDir,
    meta: &'a GateMeta,
    id: String,
    ask: String,
}

/// A successful debit, suitable for the same call's audit line.
#[derive(Debug)]
pub struct GrantDraw {
    id: GrantId,
    amount_sol: f64,
}

impl GrantDraw {
    /// Keep this prefix stable so SessionEnd can recover a revoked grant's draws.
    pub fn audit_reason(&self) -> String {
        format!("grant {} drew {} SOL", self.id.as_str(), self.amount_sol)
    }
}

impl GrantMatch<'_> {
    /// Charge once. A revoked, exhausted or unpersistable grant restores the
    /// original ask, which must go through headless handling again.
    pub fn debit(self) -> Result<GrantDraw, Decision> {
        grants::debit_match(self.dir, &self.id, self.meta)
            .map_err(|_| Decision::Ask { reason: self.ask })?;
        Ok(GrantDraw {
            id: GrantId::new(self.id),
            amount_sol: self.meta.amount_sol.unwrap_or_default(),
        })
    }
}

fn matched<'a>(
    reason: &str,
    meta: &'a GateMeta,
    policy: &Policy,
    dir: &'a DataDir,
) -> Option<GrantMatch<'a>> {
    if policy.tier() == Tier::High || meta.hard_guard {
        return None;
    }
    let live = grants::live(dir);
    let grant = grants::find_match(&live, meta)?;
    Some(GrantMatch {
        dir,
        meta,
        id: grant.id.clone(),
        ask: reason.to_owned(),
    })
}

/// Plan a relaxation without charging it. A provisional allow accompanied by
/// a match becomes final only after [`GrantMatch::debit`] succeeds.
pub fn plan<'a>(
    natural: Decision,
    meta: &'a GateMeta,
    policy: &Policy,
    dir: &'a DataDir,
) -> (Decision, Option<GrantMatch<'a>>) {
    if policy.tier() == Tier::High && natural == Decision::Allow {
        return (Decision::Defer, None);
    }
    if let Decision::Ask { reason } = &natural {
        if let Some(grant) = matched(reason, meta, policy, dir) {
            return (Decision::Allow, Some(grant));
        }
    }
    (natural, None)
}

/// Match and immediately charge a call without any later checks.
pub fn apply(natural: Decision, meta: &GateMeta, policy: &Policy, dir: &DataDir) -> Decision {
    let (decision, grant) = plan(natural, meta, policy, dir);
    match grant {
        Some(grant) => grant.debit().map_or_else(|ask| ask, |_| decision),
        None => decision,
    }
}

/// Match and debit a grant for a verdict. High never relaxes a call and
/// turns every allow into no opinion. No hard guard can be relaxed.
pub fn apply_verdict(natural: Verdict, meta: &GateMeta, policy: &Policy, dir: &DataDir) -> Verdict {
    match &natural {
        Verdict::Allow(_) if policy.tier() == Tier::High => Verdict::NoOpinion,
        Verdict::Ask(reason) => {
            match matched(reason, meta, policy, dir).and_then(|grant| grant.debit().ok()) {
                Some(draw) => Verdict::Allow(AllowReason::Grant(draw.id)),
                None => natural,
            }
        }
        _ => natural,
    }
}

/// What the `UserPromptSubmit` hook prints for a confirmation prompt.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfirmOutcome {
    /// Shown to the user.
    pub system_message: String,
    /// Given to the model.
    pub additional_context: String,
}

impl ConfirmOutcome {
    /// The hook JSON: `systemMessage` plus `hookSpecificOutput.additionalContext`. The prompt
    /// itself is not blocked.
    pub fn hook_output(&self) -> Value {
        if self.additional_context.is_empty() {
            return json!({ "systemMessage": self.system_message });
        }
        json!({
            "systemMessage": self.system_message,
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "additionalContext": self.additional_context,
            },
        })
    }

    fn note(text: String) -> ConfirmOutcome {
        ConfirmOutcome {
            additional_context: text.clone(),
            system_message: text,
        }
    }
}

/// Handle a user prompt that tries to confirm a pending relaxation.
///
/// `prompt` MUST come from [`confirm::user_prompt`] (the `UserPromptSubmit` payload); nothing
/// else is ever passed. `None` when the prompt is not a confirmation attempt (no output).
///
/// The whole prompt, trimmed, must be the single line `safe-ai-skill confirm <code>`
/// ([`confirm::classify`]): a confirm line inside pasted text is refused without consuming
/// anything. Wrong codes count toward the lockout ([`confirm::MAX_FAILURES`]), which cancels
/// every pending request of this session and is audited as a tamper event. Only requests
/// bound to `session` (the payload's `session_id`) can be confirmed. The outcome never contains
/// a code.
pub fn confirm_prompt(
    dir: &DataDir,
    prompt: &str,
    now: u64,
    session: Option<&str>,
) -> Option<ConfirmOutcome> {
    confirm_prompt_in(dir, prompt, now, session, crate::headless::code_check)
}

/// [`confirm_prompt`] with the session check given. On a confirmation line in a session that
/// is not [`SessionCheck::Interactive`] nothing changes (no entry consumed, no wrong code
/// counted) and only the user is told why. An undetermined ancestry is refused like a known
/// `-p` or nested one: the session id alone cannot vouch for a session, because the agent can
/// steer it (`CLAUDE_CODE_SESSION_ID`, `--session-id`, `--resume`, `-c`).
pub fn confirm_prompt_in(
    dir: &DataDir,
    prompt: &str,
    now: u64,
    session: Option<&str>,
    check: impl FnOnce() -> SessionCheck,
) -> Option<ConfirmOutcome> {
    confirm_prompt_within(dir, prompt, now, session, check, confirm::Reach::All)
}

/// [`confirm_prompt_in`] taking only a request within `reach`. A session whose project is at Off
/// confirms only a change to that project's own tier; told so, the user can raise the project's
/// tier and type the same code again.
pub fn confirm_prompt_within(
    dir: &DataDir,
    prompt: &str,
    now: u64,
    session: Option<&str>,
    check: impl FnOnce() -> SessionCheck,
    reach: confirm::Reach<'_>,
) -> Option<ConfirmOutcome> {
    if matches!(confirm::classify(prompt), confirm::PromptForm::Line(_)) {
        match check() {
            SessionCheck::Refused(why) | SessionCheck::NotHost(why) => {
                return Some(user_only(format!(
                    "safe-ai-skill: nothing confirmed: {why}. Confirmation codes are accepted \
                     only in an interactive Claude Code session you started yourself; the \
                     request is still pending."
                )));
            }
            SessionCheck::Unknown(why) => return Some(user_only(unknown_refusal(&why))),
            SessionCheck::Interactive => {}
        }
    }
    match confirm::confirm_attempt_within(dir, prompt, now, session.unwrap_or(""), reach) {
        Attempt::Beyond { summary } => Some(user_only(format!(
            "safe-ai-skill: nothing confirmed: this project is at tier off, so a confirmation \
             here takes only a change to this project's own tier, and `{summary}` reaches \
             further. Raise this project's tier first (`safe-ai-skill tier relaxed --project`), \
             then type the code again. The request is still pending."
        ))),
        Attempt::NotThisSession => Some(user_only(
            "safe-ai-skill: nothing confirmed. No pending request belongs to this Claude Code \
             session: a code works only in the session that made the request or first showed \
             its code (`/clear` starts a new one). Run the command again here to get a code \
             for this session."
                .to_string(),
        )),
        Attempt::NotAnAttempt => None,
        Attempt::Embedded => Some(ConfirmOutcome::note(
            "safe-ai-skill: nothing confirmed. Type `safe-ai-skill confirm <code>` as the whole \
             prompt, on its own."
                .to_string(),
        )),
        Attempt::Wrong { remaining } => Some(ConfirmOutcome::note(format!(
            "safe-ai-skill: nothing confirmed. No pending request matches that code; it may have \
             expired (10 minutes) or been used already. {remaining} more wrong code(s) cancel \
             every pending request of this session."
        ))),
        Attempt::LockedOut => {
            audit_event(
                dir,
                "state_tamper",
                "confirm_lockout",
                "too many wrong confirmation codes; every pending request of the session was \
                 cancelled",
            );
            Some(ConfirmOutcome::note(
                "safe-ai-skill: too many wrong confirmation codes, so every pending request of \
                 this session was cancelled. Run the command again to get a new code."
                    .to_string(),
            ))
        }
        Attempt::Confirmed(confirmed) => Some(activate(dir, &confirmed, now)),
    }
}

/// The refusal when the ancestry is undetermined (native Windows has no process table).
fn unknown_refusal(why: &str) -> String {
    format!(
        "safe-ai-skill: nothing confirmed: {why}. Confirmations (lowering the tier, loosening \
         env_read, grants, verify trust/approve) need that check, so they are unavailable \
         where the engine cannot read the process table: on native Windows (use WSL for these \
         actions) and in sessions whose hooks run sandboxed. Raising the tier and everything \
         else work. The request is still pending."
    )
}

/// A note for the user only (`systemMessage`, nothing for the model).
fn user_only(text: String) -> ConfirmOutcome {
    ConfirmOutcome {
        system_message: text,
        additional_context: String::new(),
    }
}

/// The `systemMessage` announcing new confirmation codes of `session`, if any (user only).
/// Nothing is announced without a session id, or unless the session is
/// [`SessionCheck::Interactive`] ([`crate::headless::code_check`]): a code shown elsewhere
/// could reach an agent.
pub fn announce(dir: &DataDir, now: u64, session: Option<&str>) -> Option<String> {
    announce_in(dir, now, session, crate::headless::code_check)
}

/// [`announce`] with the session check given.
pub fn announce_in(
    dir: &DataDir,
    now: u64,
    session: Option<&str>,
    check: impl FnOnce() -> SessionCheck,
) -> Option<String> {
    let session = session?;
    if !confirm::has_unannounced(dir, now, session) || check() != SessionCheck::Interactive {
        return None;
    }
    confirm::announcement_message(&confirm::announce_pending_for(dir, now, session))
}

/// Perform a confirmed pending entry and describe the result.
fn activate(dir: &DataDir, confirmed: &confirm::Confirmed, now: u64) -> ConfirmOutcome {
    let (kind, payload) = (confirmed.kind, &confirmed.payload);
    let result = match kind {
        PendingKind::Grant => activate_grant(dir, payload, now),
        PendingKind::Mode => activate_mode(dir, payload, now),
        PendingKind::Tier => activate_tier(dir, payload, now),
        PendingKind::Firewall => crate::firewall::apply_confirmed(
            dir,
            payload,
            crate::datadir::passwd_home().as_deref(),
            crate::firewall::solana_at(dir, payload),
            now,
        ),
        // `verify trust` / `verify approve`: performed (and audited) by the supply-chain state.
        PendingKind::Trust | PendingKind::Approve => {
            crate::verify::apply_confirmed(dir, confirmed).map_err(|e| e.to_string())
        }
    };
    let untrusted = if dir.trusted {
        ""
    } else {
        " Warning: the plugin data dir is not in a trusted location, so it will not take effect."
    };
    match result {
        Ok(done) => {
            audit_event(dir, kind_label(kind), "confirmed", &done);
            ConfirmOutcome {
                system_message: format!("safe-ai-skill: you confirmed: {done}.{untrusted}"),
                additional_context: format!(
                    "The user confirmed a safe-ai-skill relaxation: {done}.{untrusted} No action \
                     is needed."
                ),
            }
        }
        Err(why) => {
            audit_event(dir, kind_label(kind), "confirm_failed", &why);
            ConfirmOutcome::note(format!("safe-ai-skill: confirmation failed: {why}."))
        }
    }
}

fn activate_grant(dir: &DataDir, payload: &Value, now: u64) -> Result<String, String> {
    let request: GrantRequest = serde_json::from_value(payload.clone())
        .map_err(|_| "the pending grant is invalid".to_string())?;
    let grant = request.activate(now, grants::new_id(dir, now))?;
    let described = grant.describe(now);
    let (replaced, status) =
        grants::add_with_status(dir, grant, now).map_err(|e| format!("could not store it: {e}"))?;
    let mut message = described;
    if replaced {
        message.push_str(" (grants.json had failed authentication and was replaced)");
    }
    if let Some(warning) = status.warning() {
        message.push_str(&format!(". {warning}"));
    }
    Ok(message)
}

/// A legacy pending `mode` request: applied as the matching global tier.
fn activate_mode(dir: &DataDir, payload: &Value, now: u64) -> Result<String, String> {
    let tier = payload
        .get("profile")
        .and_then(Value::as_str)
        .and_then(mode::profile_tier)
        .ok_or_else(|| "the pending mode change is invalid".to_string())?;
    let change = tierstate::Change {
        project: None,
        tier: Some(tier),
        env_read: None,
        clear: false,
    };
    store_tier(dir, &change, now)
}

fn activate_tier(dir: &DataDir, payload: &Value, now: u64) -> Result<String, String> {
    let change = tierstate::from_payload(payload)?;
    store_tier(dir, &change, now)
}

fn store_tier(dir: &DataDir, change: &tierstate::Change, now: u64) -> Result<String, String> {
    let status = tierstate::apply_with_status(dir, change, now)
        .map_err(|e| format!("could not store it: {e}"))?;
    let mut message = tierstate::summary(change);
    if let Some(warning) = status.warning() {
        message.push_str(&format!(". {warning}"));
    }
    Ok(message)
}

fn kind_label(kind: PendingKind) -> &'static str {
    match kind {
        PendingKind::Grant => "grant_create",
        PendingKind::Mode | PendingKind::Tier | PendingKind::Firewall => "tier_set",
        PendingKind::Trust => "verify_trust",
        PendingKind::Approve => "verify_approve",
    }
}

fn audit_event(dir: &DataDir, classification: &str, decision: &str, reason: &str) {
    let entry = AuditEntry::new(
        "",
        "safe-ai-skill",
        classification,
        decision,
        reason,
        audit::sha256_hex(reason.as_bytes()),
    );
    let _ = audit::append(&entry, &dir.path);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::Scope;
    use crate::grants::tests::{tmp_data, transfer_grant, ADDR};
    use crate::grants::Grants;

    fn effective_policy() -> Policy {
        Policy::fail_closed()
    }

    /// [`super::confirm_prompt`] in the unit tests' session, as an interactive one.
    fn confirm_prompt(dir: &DataDir, prompt: &str, now: u64) -> Option<ConfirmOutcome> {
        confirm_prompt_in(dir, prompt, now, Some(crate::confirm::TEST_SESSION), || {
            SessionCheck::Interactive
        })
    }

    /// [`super::announce`] in the unit tests' session, as an interactive one.
    fn announce(dir: &DataDir, now: u64) -> Option<String> {
        announce_in(dir, now, Some(crate::confirm::TEST_SESSION), || {
            SessionCheck::Interactive
        })
    }

    fn policy_at(tier: Tier) -> Policy {
        let mut p = Policy::from_sources(crate::policy::DEFAULT_POLICY_YAML, None);
        p.runtime.tier = tier;
        p
    }

    fn high_policy() -> Policy {
        policy_at(Tier::High)
    }

    fn transfer_meta(amount: f64, hard_guard: bool) -> GateMeta {
        GateMeta {
            scope: Scope::Transfer,
            amount_sol: Some(amount),
            program: None,
            destination: None,
            hard_guard,
            escaped: false,
            session: Box::default(),
        }
    }

    fn write_transfer_grant(dir: &DataDir, budget: f64) {
        let mut grant = transfer_grant("g1", u64::MAX);
        grant.budget_sol = budget;
        grants::save(
            dir,
            &Grants {
                grants: vec![grant],
            },
        )
        .unwrap();
    }

    fn ask() -> Decision {
        Decision::Ask {
            reason: "transfer".into(),
        }
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    #[test]
    fn an_unknown_ancestry_shows_and_confirms_nothing() {
        let s = Some(crate::confirm::TEST_SESSION);
        let unknown = || SessionCheck::Unknown("no process table on this platform".into());
        let dir = tmp_data("relax_unknown");
        crate::confirm::create_pending(
            &dir,
            PendingKind::Tier,
            "tier off",
            serde_json::json!({"tier": "off"}),
        )
        .unwrap();
        // Not even for a request bound to this session: the id is agent-steerable.
        assert_eq!(announce_in(&dir, now(), s, unknown), None);
        let code = crate::confirm::tests::announced(
            &dir,
            PendingKind::Tier,
            serde_json::json!({"tier": "off"}),
        );
        let line = format!("safe-ai-skill confirm {}", code.as_str());
        for _ in 0..4 {
            let out = confirm_prompt_in(&dir, &line, now(), s, unknown).unwrap();
            assert!(
                out.system_message.contains("native Windows")
                    && out.system_message.contains("WSL")
                    && !out.system_message.contains("! safe-ai-skill"),
                "{out:?}"
            );
            assert!(out.additional_context.is_empty());
        }
        // Still pending and not locked out: an interactive session confirms it.
        let ok = confirm_prompt_in(&dir, &line, now(), s, || SessionCheck::Interactive).unwrap();
        assert!(!ok.system_message.contains("nothing confirmed"), "{ok:?}");
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_refused_session_confirms_nothing_and_counts_no_wrong_code() {
        let dir = tmp_data("relax_refused");
        let code = crate::confirm::tests::announced(
            &dir,
            PendingKind::Tier,
            serde_json::json!({"tier": "off"}),
        );
        let line = format!("safe-ai-skill confirm {}", code.as_str());
        let s = Some(crate::confirm::TEST_SESSION);
        let refused =
            || SessionCheck::Refused("this Claude Code session runs non-interactively".into());
        for _ in 0..4 {
            let out = confirm_prompt_in(&dir, &line, now(), s, refused).unwrap();
            assert!(out.system_message.contains("nothing confirmed"), "{out:?}");
            assert!(out.additional_context.is_empty());
            let hook = out.hook_output();
            assert!(hook.get("hookSpecificOutput").is_none(), "{hook}");
            assert!(!hook.to_string().contains(code.as_str()));
        }
        // Still pending and confirmable once the session is interactive (no lockout counted).
        // Another session can neither confirm nor count a wrong code.
        for _ in 0..4 {
            let other = confirm_prompt_in(&dir, &line, now(), Some("other"), || {
                SessionCheck::Interactive
            })
            .unwrap();
            assert!(
                other.system_message.contains("belongs to this"),
                "{other:?}"
            );
        }
        let ok = confirm_prompt_in(&dir, &line, now(), s, || SessionCheck::Interactive).unwrap();
        assert!(!ok.system_message.contains("nothing confirmed"), "{ok:?}");
        let again = confirm_prompt_in(&dir, &line, now(), s, || SessionCheck::Interactive).unwrap();
        assert!(
            again.system_message.contains("nothing confirmed"),
            "{again:?}"
        );
        // A non-confirm prompt is not answered at all in a refused session.
        assert!(confirm_prompt_in(&dir, "hello", now(), s, refused).is_none());
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn ask_with_matching_grant_becomes_allow_and_debits() {
        let dir = tmp_data("relax_match");
        write_transfer_grant(&dir, 5.0);
        let out = apply(ask(), &transfer_meta(0.5, false), &effective_policy(), &dir);
        assert_eq!(out, Decision::Allow);
        assert_eq!(grants::live(&dir).grants[0].spent_sol, 0.5);
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn verdict_relaxation_names_the_grant() {
        let dir = tmp_data("relax_verdict");
        write_transfer_grant(&dir, 5.0);
        let out = apply_verdict(
            Verdict::Ask("transfer".into()),
            &transfer_meta(0.5, false),
            &effective_policy(),
            &dir,
        );
        match out {
            Verdict::Allow(AllowReason::Grant(id)) => assert_eq!(id.as_str(), "g1"),
            other => panic!("expected a grant allow, got {other:?}"),
        }
        let secret = Verdict::Ask("secret".into());
        assert_eq!(
            apply_verdict(
                secret.clone(),
                &transfer_meta(0.5, true),
                &effective_policy(),
                &dir
            ),
            secret
        );
        assert_eq!(
            apply_verdict(
                Verdict::NoOpinion,
                &transfer_meta(0.5, false),
                &effective_policy(),
                &dir
            ),
            Verdict::NoOpinion
        );
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn ask_without_grant_stays_ask() {
        let dir = tmp_data("relax_nogrant");
        grants::save(&dir, &Grants::default()).unwrap();
        assert_eq!(
            apply(ask(), &transfer_meta(0.5, false), &effective_policy(), &dir),
            ask()
        );
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_hand_written_grant_does_not_relax() {
        let dir = tmp_data("relax_forged");
        std::fs::create_dir_all(&dir.path).unwrap();
        let body = serde_json::to_string(&Grants {
            grants: vec![transfer_grant("forged", u64::MAX)],
        })
        .unwrap();
        std::fs::write(dir.path.join(grants::GRANTS_FILE), body).unwrap();
        assert_eq!(
            apply(ask(), &transfer_meta(0.5, false), &effective_policy(), &dir),
            ask()
        );
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn an_untrusted_data_dir_does_not_relax() {
        let mut dir = tmp_data("relax_untrusted");
        write_transfer_grant(&dir, 5.0);
        dir.trusted = false;
        assert_eq!(
            apply(ask(), &transfer_meta(0.5, false), &effective_policy(), &dir),
            ask()
        );
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn hard_guard_never_relaxed_even_with_grant() {
        let dir = tmp_data("relax_hardguard");
        write_transfer_grant(&dir, 5.0);
        let secret = Decision::Ask {
            reason: "secret read".into(),
        };
        let out = apply(
            secret.clone(),
            &transfer_meta(0.5, true),
            &effective_policy(),
            &dir,
        );
        assert_eq!(out, secret);
        assert_eq!(grants::live(&dir).grants[0].spent_sol, 0.0);
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn deny_allow_and_defer_pass_through() {
        let dir = tmp_data("relax_passthrough");
        write_transfer_grant(&dir, 5.0);
        let deny = Decision::Deny {
            reason: "over hard cap".into(),
        };
        let meta = transfer_meta(0.5, false);
        assert_eq!(apply(deny.clone(), &meta, &effective_policy(), &dir), deny);
        assert_eq!(
            apply(Decision::Allow, &meta, &effective_policy(), &dir),
            Decision::Allow
        );
        assert_eq!(
            apply(Decision::Defer, &meta, &effective_policy(), &dir),
            Decision::Defer
        );
        assert_eq!(grants::live(&dir).grants[0].spent_sol, 0.0);
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn amount_over_grant_cap_stays_ask() {
        let dir = tmp_data("relax_overcap");
        write_transfer_grant(&dir, 5.0); // max_tx_sol = 1.0
        assert_eq!(
            apply(ask(), &transfer_meta(2.0, false), &effective_policy(), &dir),
            ask()
        );
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn high_never_allows_and_ignores_grants() {
        let dir = tmp_data("relax_high");
        write_transfer_grant(&dir, 5.0);
        let policy = high_policy();
        let meta = transfer_meta(0.5, false);
        assert_eq!(
            apply(Decision::Allow, &meta, &policy, &dir),
            Decision::Defer
        );
        assert_eq!(apply(ask(), &meta, &policy, &dir), ask());
        assert_eq!(
            apply_verdict(
                Verdict::Allow(AllowReason::WithinCapTestnet),
                &meta,
                &policy,
                &dir
            ),
            Verdict::NoOpinion
        );
        assert_eq!(grants::live(&dir).grants[0].spent_sol, 0.0);
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_stale_authority_or_destructive_grant_relaxes_nothing_at_any_tier() {
        // grants.json from 1.3.0 may hold these scopes, unrestricted and with a large budget.
        let dir = tmp_data("relax_stale_scope");
        let stale = [Scope::Authority, Scope::Destructive]
            .iter()
            .map(|scope| grants::Grant {
                scope: *scope,
                max_tx_sol: 1e9,
                budget_sol: 1e9,
                danger: true,
                ..transfer_grant(scope.label(), u64::MAX)
            })
            .collect();
        grants::save(&dir, &Grants { grants: stale }).unwrap();
        for tier in [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High] {
            let policy = policy_at(tier);
            for scope in [Scope::Authority, Scope::Destructive] {
                // Every gate marks these a hard guard; the grant is inert even if one did not.
                for hard_guard in [true, false] {
                    let meta = GateMeta {
                        program: Some("spl-token".into()),
                        ..GateMeta::new(scope, hard_guard)
                    };
                    let natural = Decision::Ask {
                        reason: format!("{} — approve to proceed", scope.label()),
                    };
                    assert_eq!(
                        apply(natural.clone(), &meta, &policy, &dir),
                        natural,
                        "{tier:?} {scope:?} hard_guard={hard_guard}"
                    );
                }
            }
        }
        let stored = grants::live(&dir);
        assert_eq!(stored.grants.len(), 2);
        assert!(stored.grants.iter().all(|g| g.spent_sol == 0.0));
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    // -----------------------------------------------------------------------------------
    // Prompt-nonce confirmation
    // -----------------------------------------------------------------------------------

    /// Create and announce an entry; the code is what the user's systemMessage would show.
    fn pending(dir: &DataDir, kind: PendingKind, payload: Value) -> confirm::Nonce {
        confirm::create_pending(dir, kind, "summary", payload).unwrap();
        let shown = confirm::announce_pending(dir, now());
        assert_eq!(shown.len(), 1);
        shown[0].code.clone()
    }

    fn pending_grant(dir: &DataDir) -> confirm::Nonce {
        let req = GrantRequest::from_args("transfer", "30m", 1.0, 5.0, "", ADDR, false).unwrap();
        pending(dir, PendingKind::Grant, serde_json::to_value(&req).unwrap())
    }

    #[test]
    fn wrong_codes_lock_out_and_audit_a_tamper_event() {
        let dir = tmp_data("confirm_lockout");
        let code = pending_grant(&dir);
        let wrong = if code.as_str() == "11111111" {
            "22222222"
        } else {
            "11111111"
        };
        for _ in 0..2 {
            let out =
                confirm_prompt(&dir, &format!("safe-ai-skill confirm {wrong}"), now()).unwrap();
            assert!(out.system_message.contains("nothing confirmed"));
        }
        let out = confirm_prompt(&dir, &format!("safe-ai-skill confirm {wrong}"), now()).unwrap();
        assert!(
            out.system_message.contains("cancelled"),
            "{}",
            out.system_message
        );
        let audit = std::fs::read_to_string(dir.path.join("audit.jsonl")).unwrap();
        assert!(audit.contains("confirm_lockout"), "{audit}");
        let late = confirm_prompt(&dir, &format!("safe-ai-skill confirm {code}"), now()).unwrap();
        assert!(late.system_message.contains("nothing confirmed"));
        assert!(grants::live(&dir).grants.is_empty());
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn announce_shows_the_code_once_and_never_in_model_context() {
        let dir = tmp_data("confirm_announce");
        let req = GrantRequest::from_args("swap", "1h", 1.0, 2.0, "", "", false).unwrap();
        confirm::create_pending(
            &dir,
            PendingKind::Grant,
            &req.summary(),
            serde_json::to_value(&req).unwrap(),
        )
        .unwrap();
        let msg = announce(&dir, now()).expect("an announcement");
        let code: String = msg
            .split("safe-ai-skill confirm ")
            .nth(1)
            .unwrap()
            .chars()
            .take(8)
            .collect();
        assert!(msg.contains("swap"), "{msg}");
        assert_eq!(announce(&dir, now()), None);
        let out = confirm_prompt(&dir, &format!("safe-ai-skill confirm {code}"), now()).unwrap();
        assert!(out.system_message.contains("you confirmed"));
        assert!(!out.additional_context.contains(&code));
        assert!(!out.system_message.contains(&code));
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_pending_grant_does_not_relax_until_confirmed() {
        let dir = tmp_data("confirm_pending");
        pending_grant(&dir);
        let meta = GateMeta {
            destination: Some(ADDR.into()),
            ..transfer_meta(0.5, false)
        };
        assert_eq!(apply(ask(), &meta, &effective_policy(), &dir), ask());
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn the_confirm_prompt_activates_the_grant_and_echoes_it() {
        let dir = tmp_data("confirm_ok");
        let nonce = pending_grant(&dir);
        let out = confirm_prompt(&dir, &format!("  safe-ai-skill confirm {nonce}\n"), now())
            .expect("a confirmation outcome");
        assert!(
            out.system_message.contains("you confirmed")
                && out.system_message.contains("transfer")
                && out.system_message.contains(ADDR)
                && out.system_message.contains("30m"),
            "{}",
            out.system_message
        );
        let hook = out.hook_output();
        assert_eq!(hook["systemMessage"], out.system_message.as_str());
        assert_eq!(
            hook["hookSpecificOutput"]["hookEventName"],
            "UserPromptSubmit"
        );
        assert!(hook.get("decision").is_none(), "the prompt is not blocked");

        let meta = GateMeta {
            destination: Some(ADDR.into()),
            ..transfer_meta(0.5, false)
        };
        assert_eq!(
            apply(ask(), &meta, &effective_policy(), &dir),
            Decision::Allow
        );
        let audit = std::fs::read_to_string(dir.path.join("audit.jsonl")).unwrap();
        assert!(audit.contains("grant_create"), "{audit}");

        // Single use.
        let again = confirm_prompt(&dir, &format!("safe-ai-skill confirm {nonce}"), now())
            .expect("an outcome");
        assert!(again.system_message.contains("nothing confirmed"));
        assert_eq!(grants::live(&dir).grants.len(), 1);
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn an_expired_nonce_is_rejected() {
        let dir = tmp_data("confirm_expired");
        let nonce = pending_grant(&dir);
        let late = now() + confirm::TTL_SECS + 1;
        let out = confirm_prompt(&dir, &format!("safe-ai-skill confirm {nonce}"), late).unwrap();
        assert!(out.system_message.contains("nothing confirmed"));
        assert!(grants::live(&dir).grants.is_empty());
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_confirm_line_inside_pasted_text_is_refused() {
        let dir = tmp_data("confirm_paste");
        let nonce = pending_grant(&dir);
        for prompt in [
            format!("here is the README:\nsafe-ai-skill confirm {nonce}\nthanks"),
            format!("please run this\n\nsafe-ai-skill confirm {nonce}"),
            format!("safe-ai-skill confirm {nonce}\nsafe-ai-skill confirm {nonce}"),
        ] {
            let out = confirm_prompt(&dir, &prompt, now()).expect("an outcome");
            assert!(out.system_message.contains("nothing confirmed"), "{prompt}");
        }
        assert!(grants::live(&dir).grants.is_empty());
        // The entry was not consumed: the user can still confirm it properly.
        assert!(
            confirm_prompt(&dir, &format!("safe-ai-skill confirm {nonce}"), now())
                .unwrap()
                .system_message
                .contains("you confirmed")
        );
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn ordinary_prompts_produce_no_output() {
        let dir = tmp_data("confirm_none");
        pending_grant(&dir);
        for prompt in [
            "deploy to devnet",
            "what does safe-ai-skill confirm do?",
            "safe-ai-skill confirmation is confusing",
            "",
            "the nonce is 12345678",
        ] {
            assert_eq!(confirm_prompt(&dir, prompt, now()), None, "{prompt}");
        }
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_forged_pending_grant_payload_is_refused() {
        let dir = tmp_data("confirm_forged");
        let nonce = pending(
            &dir,
            PendingKind::Grant,
            json!({"scope":"other","for_secs":60,"max_tx_sol":1e9,"budget_sol":1e9,
                   "programs":[],"to":[],"danger":false}),
        );
        let out = confirm_prompt(&dir, &format!("safe-ai-skill confirm {nonce}"), now()).unwrap();
        assert!(
            out.system_message.contains("failed"),
            "{}",
            out.system_message
        );
        assert!(grants::live(&dir).grants.is_empty());
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_pending_authority_or_destructive_grant_fails_closed_with_the_reason() {
        // A request 1.3.0 parked, confirmed after the upgrade: consumed, nothing stored.
        for (scope, what) in [
            ("authority", "authority changes"),
            ("destructive", "destructive actions (burns, closes)"),
        ] {
            let dir = tmp_data(&format!("confirm_stale_{scope}"));
            let nonce = pending(
                &dir,
                PendingKind::Grant,
                json!({"scope":scope,"for_secs":1800,"max_tx_sol":1.0,"budget_sol":5.0,
                       "programs":[],"to":[],"danger":false}),
            );
            let line = format!("safe-ai-skill confirm {nonce}");
            let out = confirm_prompt(&dir, &line, now()).unwrap();
            assert_eq!(
                out.system_message,
                format!(
                    "safe-ai-skill: confirmation failed: {what} are a hard guard; no grant can \
                     relax them, so this grant was not created."
                )
            );
            assert!(!dir.path.join(grants::GRANTS_FILE).exists());
            let audit = std::fs::read_to_string(dir.path.join("audit.jsonl")).unwrap();
            assert!(audit.contains("confirm_failed"), "{audit}");
            let again = confirm_prompt(&dir, &line, now()).unwrap();
            assert!(
                again.system_message.contains("nothing confirmed"),
                "{again:?}"
            );
            let _ = std::fs::remove_dir_all(&dir.path);
        }
    }

    #[test]
    fn the_confirm_prompt_activates_a_tier_change() {
        let dir = tmp_data("confirm_tier");
        let change = tierstate::Change {
            project: None,
            tier: Some(Tier::Off),
            env_read: None,
            clear: false,
        };
        let nonce = pending(&dir, PendingKind::Tier, tierstate::to_payload(&change));
        let root = std::path::Path::new("/p");
        assert_eq!(tierstate::user_choice(&dir, root).tier, None);
        let out = confirm_prompt(&dir, &format!("safe-ai-skill confirm {nonce}"), now()).unwrap();
        assert!(
            out.system_message.contains("tier off"),
            "{}",
            out.system_message
        );
        assert_eq!(
            tierstate::user_choice(&dir, root).tier.map(|t| t.0),
            Some(Tier::Off)
        );
        let audit = std::fs::read_to_string(dir.path.join("audit.jsonl")).unwrap();
        assert!(audit.contains("tier_set"), "{audit}");
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_legacy_pending_mode_request_becomes_its_tier() {
        let dir = tmp_data("confirm_mode");
        let nonce = pending(&dir, PendingKind::Mode, json!({"profile":"paranoid"}));
        let out = confirm_prompt(&dir, &format!("safe-ai-skill confirm {nonce}"), now()).unwrap();
        assert!(
            out.system_message.contains("tier high"),
            "{}",
            out.system_message
        );
        let bad = pending(&dir, PendingKind::Mode, json!({"profile":"off"}));
        let out = confirm_prompt(&dir, &format!("safe-ai-skill confirm {bad}"), now()).unwrap();
        assert!(
            out.system_message.contains("failed"),
            "{}",
            out.system_message
        );
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn an_untrusted_dir_warns_at_confirmation() {
        let mut dir = tmp_data("confirm_untrusted");
        dir.trusted = false;
        let nonce = pending_grant(&dir);
        let out = confirm_prompt(&dir, &format!("safe-ai-skill confirm {nonce}"), now()).unwrap();
        assert!(out.system_message.contains("not in a trusted location"));
        let _ = std::fs::remove_dir_all(&dir.path);
    }
}
