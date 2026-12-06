//! Keep the sandbox block in line with the project, from the hooks.
//!
//! [`run`] is what `SessionStart`, `FileChanged` on a watched file and a blocked `ConfigChange` do.
//! It only ever touches the project's own `.claude/settings.local.json`, and stores no tier: the
//! kit's tier file names the tier of its project and of no other.
//!
//! - **No block yet.** With the user's `sandbox` plugin option at `on` every project gets one, unless
//!   all that names a tier is a kit file that says Off; at `off` none does. At `ask`, the default, a
//!   project at Medium or High gets one, unless a settings file turns the sandbox off. At Relaxed the
//!   sandbox stays off until the user turns it on, and they are told once how ([`offer`]); only in a
//!   kit project (one with `.claude/security.json`) where a settings file has it on already, as the
//!   kit's own does, the block comes, with what keeps commands working in it and without
//!   `sandbox.enabled`, which a block at Relaxed holds only by the user's word ([`Record::chosen`]).
//!   Where git tracks the file
//!   the block goes into nothing is written. A block that is in the file but in no record is taken
//!   over on the same terms ([`record::recognised`]).
//! - **A block.** It is raised at once when a higher tier is asked for ([`aim`]), rewritten when the
//!   rules or the packs changed, and completed when entries went missing: restoring what was
//!   applied is never a lowering. Whatever the option says, an applied block is kept up, since the
//!   option reaches a hook as an environment variable and a repository can set those.
//! - **Lowering.** Never on its own. When the kit's tier goes below the block's, a request waits for
//!   the user's confirmation code ([`Outcome::lowering`]). A lower tier the user confirmed stays
//!   until something new asks for more.
//!
//! Nothing is done from an untrusted data dir (its record proves nothing) and nothing is started in
//! a home directory. A linked worktree shares the main checkout's settings file: it can raise the
//! block, never lower it, and the consent to start one is the main checkout's.

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::asked::Asked;
use super::guard::{self, Loss};
use super::json::Json;
use super::record::{self, Record};
use super::rules::{self, Block};
use super::target::{self, Target};
use super::{Apply, Ctx, Prior, EFFECT};
use crate::confirm::{self, PendingKind};
use crate::datadir::DataDir;
use crate::policy::tier::{self as ptier, Tier};
use crate::sandbox::{Declared, Missing};
use crate::statefile::{self, FileLock};

/// The environment variable Claude Code exports the plugin's `sandbox` option in.
pub const OPTION_ENV: &str = "CLAUDE_PLUGIN_OPTION_SANDBOX";

/// The plugin's `sandbox` option: whether safe-ai-skill starts managing Claude Code's sandbox.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SandboxOption {
    /// From Medium on; at Relaxed offer it (the default).
    #[default]
    Ask,
    /// In every project.
    On,
    /// Nowhere.
    Off,
}

impl SandboxOption {
    /// Parse the option's value; anything but `on` and `off` is the default.
    pub fn parse(value: Option<&str>) -> SandboxOption {
        match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("on") => SandboxOption::On,
            Some("off") => SandboxOption::Off,
            _ => SandboxOption::Ask,
        }
    }
}

/// Which hook runs the sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// `SessionStart` with source `startup`.
    Startup,
    /// Any other `SessionStart` source.
    Resumed,
    /// `FileChanged` on a watched file.
    FileChanged,
    /// A blocked `ConfigChange`: only puts back what went missing.
    SettingsChanged,
}

/// What a sync needs from its caller.
#[derive(Clone)]
pub struct Input<'a> {
    /// The directory the session started in ([`ptier::session_dir`]), the data dir, and the tier
    /// the project asks for ([`Asked::tier`]).
    pub ctx: Ctx<'a>,
    /// Who asks for which tier.
    pub asked: Asked,
    /// The plugin option.
    pub option: SandboxOption,
    /// The hook.
    pub event: Event,
    /// The session, for a request it is to confirm.
    pub session: Option<&'a str>,
    /// Whether Claude Code has a sandbox for this OS ([`crate::sandbox::os_has_sandbox`]).
    pub sandbox_os: bool,
    /// What this machine lacks for it ([`crate::sandbox::missing_dependencies`]).
    pub missing: Option<Missing>,
    /// What the settings files say about the sandbox already ([`crate::sandbox::declared`]).
    pub declared: Declared,
    /// Whether there is a user in this session, who can read and confirm something. Asked only when
    /// there is something for them: it looks at the processes the hook runs under.
    pub interactive: &'a dyn Fn() -> bool,
    /// For [`Event::SettingsChanged`], what the change took out of which block.
    pub loss: Option<&'a Loss>,
}

/// A lowering the kit's tier file asks for, parked for the user's confirmation code.
#[derive(Debug, Clone, PartialEq)]
pub struct Lowering {
    /// The human summary.
    pub summary: String,
    /// For [`super::apply_confirmed`].
    pub payload: Value,
}

/// What a sync did and what to say.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Outcome {
    /// For the user and the model, one line each.
    pub notes: Vec<String>,
    /// For the user only, once in a project: how to turn the sandbox on.
    pub offer: Option<String>,
    /// The files whose change calls for another sync, absolute.
    pub watch: Vec<PathBuf>,
    /// A lowering that waits for the user.
    pub lowering: Option<Lowering>,
    /// The tier written, when the settings file changed.
    pub applied: Option<Tier>,
}

/// Whether a change of `file` calls for a sync of the session started in `dir`: the kit's tier
/// file, or anything in the project's packs. `file` may go through a linked pack directory, so its
/// own spelling counts as well as what it resolves to.
pub fn is_watched(dir: &Path, home: Option<&Path>, file: &Path) -> bool {
    let Some(name) = file.file_name() else {
        return false;
    };
    let resolved = file.parent().map_or_else(PathBuf::new, real).join(name);
    roots(&target::locate(dir, home), dir).iter().any(|root| {
        [file, &resolved].iter().any(|f| {
            *f == root.join(ptier::KIT_SECURITY)
                || f.starts_with(root.join(super::domain::PACKS_DIR))
        })
    })
}

/// `path` with its deepest existing ancestor resolved, in its plain spelling.
fn real(path: &Path) -> PathBuf {
    path.ancestors()
        .find_map(|a| {
            let base = std::fs::canonicalize(a).ok()?;
            Some(base.join(path.strip_prefix(a).ok()?))
        })
        .map_or_else(|| path.to_path_buf(), target::simplified)
}

/// The directories whose tier file may count for the session ([`Asked::read`]): the checkout it
/// runs in, the one holding its settings file, and the directory it started in.
fn roots(t: &Target, dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for root in [t.checkout.clone(), t.dir.clone(), real(dir)] {
        if !out.contains(&root) {
            out.push(root);
        }
    }
    out
}

/// Bring the project's sandbox block in line with what the project asks for (see the module docs).
pub fn run(input: &Input<'_>) -> Outcome {
    let ctx = &input.ctx;
    let mut out = Outcome::default();
    if !ctx.dir.trusted {
        out.notes.extend(super::session_note(ctx));
        return out;
    }
    // The settings file the running session reads, whatever the project's `.git` says by now.
    let holder = input.loss.and_then(|l| target::holding(&l.settings));
    let t = match &holder {
        Some(h) => target::locate(&h.dir, ctx.home),
        None => target::locate(ctx.cwd, ctx.home),
    };
    let mut start = first_tier(input, &t);
    if super::prior(ctx.dir, &t) == Prior::None {
        // Git would show the user's own folders as a change to commit, and a stash or a rebase would
        // stumble over them.
        let tracked = start.is_some() && target::tracked_by_git(&t) == Some(true);
        start = start.filter(|_| !tracked);
        if start.is_none() {
            if may_start_in(&t.dir, ctx.home) {
                out.offer = offer(input, &t, tracked);
                out.watch = watch(&t, ctx.cwd, Vec::new());
            }
            return out;
        }
    }
    let held = match record::lock(ctx.dir, &t) {
        Ok(held) => held,
        Err(e) => {
            out.notes.push(said(&e));
            return out;
        }
    };
    crate::env::write::sweep_temp(&t.config_dir);
    let data = super::domain_of(&t);
    // Read under the lock. A block without a usable record is told by its content.
    let in_file = || super::live_doc(&t).and_then(|doc| record::recognised(&doc, &t, &data.data));
    let known = match super::prior(ctx.dir, &t) {
        Prior::Applied(rec) => Some(rec),
        Prior::FailClosed => in_file(),
        Prior::None if start.is_some() => in_file(),
        Prior::None | Prior::Untrusted(_) => None,
    };
    match (known, start) {
        (Some(rec), _) => maintain(input, &held, &t, &data, &rec, &mut out),
        (None, Some(tier)) => begin(input, &held, &t, &data, tier, &mut out),
        (None, None) => out.notes.extend(super::session_note(ctx)),
    }
    out.watch = watch(&t, ctx.cwd, data.watch);
    if input.event != Event::SettingsChanged {
        settle(input, &t, out.lowering.as_ref());
    }
    out
}

/// The tier of a first block here, when there is consent to write one: the tier's own from Medium
/// on, or the user's option. At Relaxed a kit project whose settings have the sandbox on already gets
/// the block that keeps its commands working.
fn first_tier(input: &Input<'_>, t: &Target) -> Option<Tier> {
    let tier = input.ctx.effective;
    let consent = match input.option {
        SandboxOption::Off => false,
        SandboxOption::On => true,
        SandboxOption::Ask => match input.declared {
            Declared::ExplicitlyOff => false,
            _ if by_itself(own_tier(input, t)) => true,
            Declared::On => kit_asks(&input.asked),
            Declared::Unset => false,
        },
    };
    Some(tier).filter(|tier| {
        consent
            && *tier != Tier::Off
            && input.sandbox_os
            && input.event != Event::SettingsChanged
            && may_start_in(&t.dir, input.ctx.home)
    })
}

/// Whether the hooks turn the sandbox on at `tier` without being asked: from Medium on.
fn by_itself(tier: Tier) -> bool {
    tier >= Tier::Medium
}

/// The tier the project of the settings file in `t` asks for: in a linked worktree not what its own
/// files ask for, since the file is the main checkout's, unless that is a bare repository with no files.
fn own_tier(input: &Input<'_>, t: &Target) -> Tier {
    match t.linked_worktree && !t.bare {
        true => Asked {
            files: None,
            ..input.asked
        }
        .tier(),
        false => input.ctx.effective,
    }
}

/// Whether the project uses the kit, at a tier with a sandbox.
fn kit_asks(asked: &Asked) -> bool {
    let named = asked.kit.or(asked.files);
    asked.in_kit && named.is_some_and(|tier| tier != Tier::Off)
}

/// Whether a hook may start managing `dir`: not a home directory (its `.claude` is the user's own
/// config) or one above it, and nothing inside that config.
fn may_start_in(dir: &Path, home: Option<&Path>) -> bool {
    let dir = real(dir);
    dir.parent().is_some()
        && home
            .map(real)
            .is_none_or(|home| !home.starts_with(&dir) && !dir.starts_with(home.join(".claude")))
}

/// What to tell the user of a new session about a sandbox the hooks leave alone: where one is asked for
/// but git tracks the settings file (`tracked`), where the tier asks for one and a settings file turns
/// it off, where the user wants one everywhere and the kit says Off, and at Relaxed where nobody decided
/// about it. Each once per project: a line that comes back at every session is noise.
fn offer(input: &Input<'_>, t: &Target, tracked: bool) -> Option<String> {
    let ask = input.option == SandboxOption::Ask;
    let off_by_kit = input.option == SandboxOption::On && input.ctx.effective == Tier::Off;
    if input.event != Event::Startup
        || !input.sandbox_os
        || input.ctx.effective == Tier::Off && !off_by_kit
    {
        return None;
    }
    let own = own_tier(input, t);
    let (what, text) = match input.declared {
        _ if tracked => (
            "tracked",
            format!(
                "safe-ai-skill: git tracks {}, so Claude Code's sandbox settings, which name folders \
                 of yours, are not written into it by themselves. Untrack it with `git rm --cached`, \
                 or run `! safe-ai-skill firewall apply` to turn the sandbox on anyway.",
                t.settings.display()
            ),
        ),
        _ if off_by_kit && input.asked.kit == Some(Tier::Off) => (
            "kit off",
            "safe-ai-skill: the kit's tier is off in this project, so Claude Code's sandbox is not \
             turned on here. To have it all the same, run `! safe-ai-skill firewall apply relaxed \
             --project`."
                .to_string(),
        ),
        Declared::ExplicitlyOff if ask && by_itself(own) => (
            "off",
            format!(
                "safe-ai-skill turns Claude Code's sandbox on at tier {}, but `sandbox.enabled` is \
                 false in your settings or the project's, so it stays off here. To have it, pick it \
                 in /sandbox; the next session then keeps it up.",
                own.label()
            ),
        ),
        Declared::Unset if ask && !by_itself(own) => (
            "offer",
            "safe-ai-skill: at tier relaxed Claude Code's sandbox stays off until you turn it on. \
             To turn it on in this project and keep it up, run `! safe-ai-skill firewall apply`. To \
             do that in every project, or never to be asked, set \"Manage Claude Code's sandbox\" \
             in /config to on or off."
                .to_string(),
        ),
        _ => return None,
    };
    let tip = tip(input.ctx.dir, t, what);
    let due = !tip.exists() && (input.interactive)();
    // Where it cannot be remembered, it would come back every time.
    (due && remember(input.ctx.dir, &tip)).then_some(text)
}

/// `text`, unless the user heard it about the project of `t` before: for what may well stay as it is,
/// such as a `.claude` that is a link, or a pack this engine doesn't take whole. A `FileChanged` hook's
/// message is a notification cut off after a line, so the next session start says it again.
fn once(input: &Input<'_>, t: &Target, text: String) -> Option<String> {
    let tip = tip(input.ctx.dir, t, &text);
    if text.is_empty() || tip.exists() {
        return None;
    }
    if input.event != Event::FileChanged && (input.interactive)() {
        remember(input.ctx.dir, &tip);
    }
    Some(text)
}

/// The file that says the user was told `what` about the project of `t`: the one that is there now, not
/// an earlier one at its path.
fn tip(dir: &DataDir, t: &Target, what: &str) -> PathBuf {
    let place = record::place(&t.dir).unwrap_or_default();
    let name = record::stem(&format!("{}\n{place}\n{what}", t.key()));
    dir.path.join("tips").join(name)
}

/// Make that file; `false` when it can't be, or was there.
fn remember(dir: &DataDir, tip: &Path) -> bool {
    statefile::create_dir_private(&dir.path).is_ok()
        && tip
            .parent()
            .is_some_and(|d| std::fs::create_dir_all(d).is_ok())
        && std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(tip)
            .is_ok()
}

/// The files to watch: the kit's tier files, and the packs' files.
fn watch(t: &Target, dir: &Path, packs: Vec<PathBuf>) -> Vec<PathBuf> {
    roots(t, dir)
        .into_iter()
        .map(|root| root.join(ptier::KIT_SECURITY))
        .chain(packs)
        .collect()
}

fn said(what: &str) -> String {
    format!("safe-ai-skill firewall: {}.", what.trim_end_matches('.'))
}

/// Write the first block here.
fn begin(
    input: &Input<'_>,
    held: &FileLock,
    t: &Target,
    data: &super::domain::Loaded,
    tier: Tier,
    out: &mut Outcome,
) {
    let apply = Apply {
        tier,
        accepted: None,
        kit: input.asked.kit,
        chosen: input.option == SandboxOption::On,
        data: &data.data,
        missing: input.missing.as_ref(),
        lost: &[],
    };
    match super::write(held, input.ctx.dir, t, &apply, &Prior::None, input.ctx.now) {
        Ok(p) if p.changed() => {
            out.applied = Some(tier);
            let let_out = super::opened(&input.ctx, t, tier)
                .iter()
                .any(|(_, what)| guard::lets_out(what));
            let file = t.settings.display();
            let hosts = match tier {
                Tier::Relaxed => {
                    "can't read your keys and logins, and reach any host but those that take \
                     anybody's data"
                }
                _ => "and a host it doesn't know asks first",
            };
            let tier = tier.label();
            let enabled = p.merged.doc.at("sandbox.enabled") == Some(&Json::Bool(true));
            // What is in the way otherwise was there before; a line below names it.
            let what = match p.ignored(t) {
                None if enabled && !let_out && input.declared != Declared::On => format!(
                    "turned on Claude Code's sandbox for this project at tier {tier}, in {file}. \
                     {EFFECT}"
                ),
                None => format!("wrote the sandbox settings of tier {tier} into {file}. {EFFECT}"),
                Some(_) => format!("wrote the sandbox settings of tier {tier} into {file}"),
            };
            out.notes.push(said(&format!(
                "{what}. Commands in the sandbox write only in the project and your tools' folders, \
                 {hosts}. To have it off here, pick No Sandbox in /sandbox"
            )));
            out.notes.extend(p.warnings.iter().map(|w| said(w)));
            out.notes
                .extend(p.no_exclude.and_then(|why| once(input, t, said(&why))));
        }
        Ok(_) => {}
        Err(e) => out.notes.extend(once(input, t, said(&e))),
    }
    out.notes.extend(once(input, t, data.notes.join("\n")));
    let report = super::check(&input.ctx);
    out.notes
        .extend(super::drift_line(&report, &[super::OPENED]));
    out.notes
        .extend(once(input, t, super::opened_line(&report)));
}

/// The tier a block that is at `rec` goes to. Up to what the user chose, which is never below what
/// they confirmed for the block. Up to what the project's files ask for, unless the user confirmed
/// being below that; the kit's tier file naming a higher tier than it did is a new ask. A file that
/// is gone or names nothing asks for nothing.
fn aim(asked: &Asked, rec: &Record) -> Tier {
    let declined = |ask: &Tier| rec.accepted.is_some_and(|top| *ask <= top);
    let rose = |ask: &Tier| rec.kit.is_some_and(|then| *ask > then);
    let kit = asked.kit.filter(|ask| rose(ask) || !declined(ask));
    let files = asked.files.filter(|ask| !declined(ask));
    // Taking the block back to Off leaves the user's own tier where it is: only a higher one counts.
    let user = asked
        .user
        .filter(|ask| rec.tier != Tier::Off || !declined(ask));
    [user, kit, files]
        .into_iter()
        .flatten()
        .fold(rec.tier, Tier::max)
}

/// The settings of `block` that are in `doc`, as messages show them.
fn present(doc: Option<&Json>, block: &Block) -> Vec<String> {
    let Some(doc) = doc else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (path, entries) in &block.lists {
        let have = doc.at(path).map(Json::strings).unwrap_or_default();
        let held = entries.iter().filter(|e| have.contains(&e.as_str()));
        out.extend(held.map(|e| format!("{path}: {e}")));
    }
    let scalars = block.scalars.iter().filter(|s| rules::holds_scalar(doc, s));
    out.extend(scalars.map(|s| rules::shown_scalar(s)));
    out
}

/// Keep the block of `rec` up, raise it, and make the request for a lowering.
fn maintain(
    input: &Input<'_>,
    held: &FileLock,
    t: &Target,
    data: &super::domain::Loaded,
    rec: &Record,
    out: &mut Outcome,
) {
    let (ctx, asked) = (&input.ctx, &input.asked);
    let healing = input.event == Event::SettingsChanged;
    // Healing is about the file alone: what is asked for is the next full sync's business.
    let (tier, kit) = if healing {
        (rec.tier, None)
    } else {
        (aim(asked, rec), asked.kit)
    };
    let apply = Apply {
        tier,
        accepted: rec.accepted.filter(|a| *a > tier),
        kit,
        chosen: rec.chosen() || input.option == SandboxOption::On,
        data: &data.data,
        missing: input.missing.as_ref(),
        lost: input.loss.map_or(&[], |l| l.paths.as_slice()),
    };
    let block = super::block_for(t, rec.tier, rec.chosen(), &data.data).ok();
    let outdated = block.as_ref().is_some_and(|b| !super::up_to_date(rec, b));
    let live = super::live_doc(t);
    let due = tier != rec.tier
        || apply.accepted != rec.accepted
        || apply.chosen != rec.chosen()
        || (kit.is_some() && kit != rec.kit)
        || rec.exclude_due
        || outdated
        || !apply.lost.is_empty()
        || !super::gap(live.as_ref(), rec, block.as_ref())
            .absent
            .is_empty();
    // A file that cannot be read is named below, not rewritten.
    if due && (live.is_some() || !t.settings.exists()) {
        let prior = Prior::Applied(rec.clone());
        match super::write(held, ctx.dir, t, &apply, &prior, ctx.now) {
            Ok(p) if p.changed() => {
                out.applied = Some(tier);
                let file = t.settings.display();
                let switch = |scalars: &[String]| scalars.iter().any(|s| s == rules::ENABLED);
                let (had, has) = (switch(&rec.scalars), switch(&p.merged.scalars));
                let what = if tier > rec.tier {
                    format!(
                        "raised the sandbox block in {file} from {} to {}, {}",
                        rec.tier.label(),
                        tier.label(),
                        asked.by(tier)
                    )
                } else if tier == Tier::Relaxed && has && !had {
                    format!(
                        "turned on Claude Code's sandbox in {file} at tier relaxed, as \"Manage \
                         Claude Code's sandbox\" in /config asks"
                    )
                } else if tier == Tier::Relaxed && had && !has {
                    format!(
                        "took `sandbox.enabled` out of the sandbox block in {file}: at tier relaxed \
                         the sandbox is on only when you turn it on"
                    )
                } else if outdated {
                    format!(
                        "updated the sandbox block in {file} (tier {}) to the current rules and \
                         packs",
                        tier.label()
                    )
                } else {
                    let before = present(live.as_ref(), &p.block);
                    let back: Vec<String> = present(Some(&p.merged.doc), &p.block)
                        .into_iter()
                        .filter(|e| !before.contains(e))
                        .collect();
                    let more = match back.len().saturating_sub(3) {
                        0 => String::new(),
                        n => format!(" and {n} more"),
                    };
                    format!(
                        "restored {} sandbox setting(s) in {file} (tier {}): {}{more}",
                        back.len(),
                        tier.label(),
                        back.iter()
                            .take(3)
                            .map(|e| format!("`{e}`"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                };
                // Claude Code ignoring the file is named below.
                let effect = p
                    .ignored(t)
                    .map_or(format!(". {EFFECT}"), |_| String::new());
                out.notes.push(said(&format!("{what}{effect}")));
                out.notes.extend(p.warnings.iter().map(|w| said(w)));
            }
            // All there was to do is the line that keeps the file out of commits, and it still fails.
            Ok(p) => out
                .notes
                .extend(p.no_exclude.and_then(|why| once(input, t, said(&why)))),
            Err(e) => out.notes.push(said(&e)),
        }
    }
    if healing || tier == Tier::Off {
        return;
    }
    if let (Event::Startup, None, Some(missing)) = (input.event, out.applied, &input.missing) {
        out.notes
            .push(said(&super::missing_packages(missing, tier)));
    }
    out.notes.extend(once(input, t, data.notes.join("\n")));
    let wanted = asked.tier();
    let mut settled: &[&str] = &[super::OPENED];
    if wanted < tier && asked.kit.is_some() && !t.linked_worktree {
        settled = &[super::OPENED, "tier"];
        let how = if (input.interactive)() {
            let mut payload = super::request(ctx, t, wanted);
            payload[confirm::MADE_BY] = confirm::A_HOOK.into();
            out.lowering = Some(Lowering {
                summary: super::summary(t, wanted, super::FOR_THIS_PROJECT),
                payload,
            });
            "until you confirm lowering it with the code safe-ai-skill shows you (`safe-ai-skill \
             firewall apply` makes a new one)"
        } else {
            "until you lower it, with `safe-ai-skill firewall apply` in an interactive session"
        };
        out.notes.push(said(&format!(
            "this project asks for tier {}, and its sandbox stays at {} {how}",
            wanted.label(),
            tier.label()
        )));
    }
    let report = super::check(ctx);
    out.notes.extend(super::drift_line(&report, settled));
    out.notes
        .extend(once(input, t, super::opened_line(&report)));
}

/// Bring the pending requests for this project in line with what [`maintain`] found: one in this
/// session for the lowering the project asks for, and none of an earlier one it no longer asks for.
/// Called with the project's lock held, so that hooks at the same time make one request.
fn settle(input: &Input<'_>, t: &Target, asked: Option<&Lowering>) {
    let dir = input.ctx.dir;
    let key = t.key();
    confirm::discard(dir, &|kind, payload| {
        super::is_request_for(kind, payload, &key)
            && payload[confirm::MADE_BY] == confirm::A_HOOK
            && asked.is_none_or(|a| payload["tier"] != a.payload["tier"])
    });
    let Some(asked) = asked else {
        return;
    };
    let waiting = confirm::pending_list(dir, input.ctx.now).iter().any(|e| {
        e["summary"] == asked.summary.as_str()
            && (e["session"].is_null() || e["session"].as_str() == input.session)
    });
    if !waiting {
        let payload = asked.payload.clone();
        // A request that cannot be stored is made again at the next sync.
        let _ = confirm::create_pending(dir, PendingKind::Firewall, &asked.summary, payload);
    }
}
