//! Which tier a project's sandbox block should have, and who asks for it.
//!
//! The block outlives the session and is shared by every checkout of the repository, so it follows
//! only what does too: the user's own choice, and the project's files. It does not follow the
//! `SAFE_AI_SKILL_TIER` of one session's environment, nor the tier high the hooks fall back to while
//! the user's choice cannot be read.

use std::path::Path;

use super::target::Target;
use crate::datadir::DataDir;
use crate::policy::tier::{self as ptier, Tier, TierSource};
use crate::policy::{overlay_dir, overlay_tier, Policy};
use crate::tierstate;

/// What asks for a tier in a project.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Asked {
    /// The user's own choice (`safe-ai-skill tier`), for the project or for all.
    pub user: Option<Tier>,
    /// The tier the project's policy names (`tier:` in its `.safe-ai-skill/policy.yaml`): the one
    /// in the directory that holds the settings file, else the checkout's. A tool that sets
    /// safe-ai-skill up for a project (solana-ai-kit, say) writes it there.
    pub project: Option<Tier>,
    /// What other files ask for: the `policy.yaml` the session's hooks use, and in a linked
    /// worktree its own, beside the main checkout's that `project` is then.
    pub files: Option<Tier>,
    /// What applies when nobody asks.
    pub default: Tier,
}

impl Asked {
    /// Read them for the session started in `start`, whose settings file is in `t`.
    pub fn read(dir: &DataDir, start: &Path, t: &Target) -> Asked {
        // The `policy.yaml` the session's hooks use.
        let policy = Policy::load(&overlay_dir(start, &ptier::project_root(start)));
        let user = tierstate::user_choice(dir, &ptier::project_root(&t.dir))
            .tier
            .filter(|(_, source)| {
                matches!(source, TierSource::UserGlobal | TierSource::UserProject)
            })
            .map(|(tier, _)| tier);
        // Where the main checkout has no files (a bare repository), a worktree speaks for the
        // project.
        let own = || {
            overlay_tier(&t.checkout).or_else(|| overlay_tier(&std::fs::canonicalize(start).ok()?))
        };
        let (project, mut files) = if t.linked_worktree {
            (overlay_tier(&t.dir), own())
        } else {
            (overlay_tier(&t.dir).or_else(own), None)
        };
        for hint in &policy.repo_tier_hints {
            files = files.max(hint.tier);
        }
        Asked {
            user,
            project,
            files,
            default: policy.base_tier,
        }
    }

    /// The tier the block should have: the highest asked for. The default is a floor under the
    /// project's files, except where all they say is off.
    pub fn tier(&self) -> Tier {
        match (self.user, self.user.max(self.project).max(self.files)) {
            (_, None) => self.default,
            (None, Some(tier)) if tier != Tier::Off => tier.max(self.default),
            (_, Some(tier)) => tier,
        }
    }

    /// Who asks for `tier`, for a message.
    pub(super) fn by(&self, tier: Tier) -> &'static str {
        if self.user == Some(tier) {
            "your own tier"
        } else if self.project == Some(tier) {
            "the tier the project's `.safe-ai-skill/policy.yaml` names"
        } else {
            "the tier this checkout's files ask for"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_highest_ask_counts_and_off_only_when_nobody_wants_more() {
        let ask = |user, project, files| {
            Asked {
                user,
                project,
                files,
                ..Asked::default()
            }
            .tier()
        };
        use Tier::{High, Medium, Off, Relaxed};
        assert_eq!(ask(None, None, None), Relaxed);
        assert_eq!(ask(None, Some(Off), None), Off);
        assert_eq!(ask(None, Some(Off), Some(Medium)), Medium);
        assert_eq!(ask(None, Some(Medium), None), Medium);
        assert_eq!(ask(Some(Off), None, None), Off);
        assert_eq!(ask(Some(Off), Some(Relaxed), None), Relaxed);
        assert_eq!(ask(Some(High), Some(Relaxed), Some(Medium)), High);
    }
}
