//! The deny a Bash hook's checks already reached, for the hook's deadline.
//!
//! A hook runs its checks one after another and decides the strictest of them, and nothing after
//! that weakens a deny. Relaxation ([`crate::relax::plan`]) turns an ask into an allow when a grant
//! matches it (never at High, never for a hard guard) and an allow into no opinion at High; it
//! leaves a deny as it is. So do the headless rule, which only turns an ask into a deny, and the
//! session count, which returns a deny untouched; a grant is drawn only for an allow and the escape
//! budget only for no opinion. So once a check has denied at the tier in force, the hook's
//! decision is a deny, whatever grants exist. When a later check is too slow and the deadline
//! answers for the hook, it gives that deny, not its ask, and draws on nothing.

use std::sync::Mutex;

use crate::gate::Verdict;
use crate::io::Decision;

/// The reason of the latest deny the running hook's checks reached: on a tie the later one shows,
/// as in [`crate::gates::shellcmd::strictest`].
static REACHED: Mutex<Option<String>> = Mutex::new(None);

/// Keep a deny one check of the running hook reached at the tier in force (`verdict`).
pub fn note(verdict: &Option<Verdict>) {
    if let Some(Verdict::Deny(reason)) = verdict {
        keep(reason);
    }
}

/// [`note`] for a check that decides a [`Decision`].
pub fn note_decision(decision: &Decision) {
    if let Decision::Deny { reason } = decision {
        keep(reason);
    }
}

fn keep(reason: &str) {
    if let Ok(mut slot) = REACHED.lock() {
        *slot = Some(reason.to_owned());
    }
}

/// The reason of the deny the running hook's checks reached, if one did.
pub fn reached() -> Option<String> {
    REACHED.lock().ok().and_then(|slot| slot.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The latest deny is kept, and an ask or no opinion does not replace it.
    #[test]
    fn the_latest_deny_a_check_reaches_is_kept() {
        assert_eq!(reached(), None);
        note(&Some(Verdict::Ask("ask".into())));
        note(&None);
        note_decision(&Decision::Ask {
            reason: "ask".into(),
        });
        assert_eq!(reached(), None);
        note(&Some(Verdict::Deny("first".into())));
        note_decision(&Decision::Deny {
            reason: "second".into(),
        });
        note(&Some(Verdict::Ask("ask".into())));
        assert_eq!(reached().as_deref(), Some("second"));
    }
}
