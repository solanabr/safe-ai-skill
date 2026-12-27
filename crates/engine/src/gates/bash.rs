//! Bash command gate.
//!
//! Classifies `solana` / `spl-token` / `anchor` commands and decides whether to allow, ask,
//! deny, or defer (no opinion). The command is parsed like a shell would
//! ([`crate::context::shell`]): split on newline, `;`, `&`, `&&`, `||` and `|`, prefixes and
//! wrappers stripped, substitutions, subshells, `-c` scripts and `eval` followed. Each solana
//! command is classified on its own and the whole command takes the *most restrictive*
//! decision (`Deny` > `Ask` > `Allow` > `Defer`). The returned [`GateMeta`] describes the most
//! significant gated command so the relaxation layer and grants can reason about it.
//!
//! On-chain actions are split by recoverability:
//!
//! - **Class U** (the shared list's `irreversible net` rows, [`lists::irreversible`]): denied
//!   with the command echoed on mainnet and any cluster not positively identified (Unknown), a
//!   hard-guard ask on identified localnet/devnet/testnet below High and a deny there at High;
//!   never granted.
//! - **Class C** (transfers, deploys, authority changes, withdraws): on mainnet
//!   or Unknown an ask below High (a grantable one unless it is an authority change, an
//!   account close or an unbudgetable amount) and a deny at High; a SOL transfer there is a deny
//!   at [`MAINNET_SOL_TRANSFER_REFUSED_AT`]. `Allow` comes only from a within-cap SOL transfer
//!   on a positively identified devnet/testnet/localnet below High, and only when every command
//!   is a direct solana-family command; deploys there get no opinion below High. At High every
//!   such write on a test cluster asks. An `spl-token transfer` amount is in tokens: never
//!   budgeted or granted as SOL, no opinion on identified devnet/testnet/localnet below High, a
//!   hard-guard ask anywhere else.
//! - A command naming a solana-family program that cannot be parsed, runs code the command
//!   line does not spell out, or runs an expansion as its program asks as a hard guard, and
//!   is denied at High.
//!
//! Headless ([`crate::headless`]), an ask may give way only on a plain line ([`is_plain`]): on a
//! localnet, devnet or testnet the command or `Anchor.toml` names, or, with `CONFIRM_MAINNET`, on
//! what [`headless_class`] lists, SOL only within the spend caps.
//!
//! A command that names its own cluster (`-um`, `--url …`, `-C file`) is judged on it;
//! otherwise `solana`/`spl-token` use [`Context::network`] and `anchor`
//! [`Context::anchor_network`], unless the command changes directory or the CLI config's
//! environment first. With policy `network.mainnet: deny`, every mainnet ask is a deny.
//!
//! The gate performs no process or network I/O: `main.rs` resolved the defaults. It reads a
//! `-C` config file when one is named, and the spend ledger, which is read (not committed)
//! here to predict a transfer decision; `main.rs` commits the debit on an actual allow.

use std::borrow::Cow;
use std::path::{Component, Path, PathBuf};

use crate::context::shell::{self, Parsed, SimpleCommand};
use crate::context::{self, Argv, Context, Network};
use crate::gate::{GateMeta, Scope};
use crate::grants::MAX_GRANTED_CU_PRICE;
use crate::headless::{self, Escape, Unattended};
use crate::io::Decision;
use crate::lists::{self, Verb, VerbCluster};
use crate::policy::tier::Tier;
use crate::policy::Policy;
use crate::spend::{self, SolMove, SpendLedger};

mod cost;
mod memo;
pub(crate) mod ranfiles;
mod runs;
mod session_key;
mod writes;

pub(crate) use memo::memo_verdict;
pub(crate) use ranfiles::launched_lines;
pub(crate) use ranfiles::opened_paths;
pub(crate) use ranfiles::typed_default_sent;
pub(crate) use ranfiles::typed_keypair_kept;
pub(crate) use ranfiles::typed_started_lines;
pub(crate) use ranfiles::verdict as ran_files_verdict;
pub(crate) use ranfiles::without_prose;
pub(crate) use runs::{anchor_commands, AnchorCommand};
pub(crate) use writes::solana_written;

/// Classify a bash command and decide.
///
/// Returns the natural decision (before relaxation) and a [`GateMeta`] describing the
/// action. The caller (`main.rs`) applies the relaxation layer to the result.
pub fn decide(command: &str, ctx: &Context, policy: &Policy) -> (Decision, GateMeta) {
    if over_work_cap(command) {
        return over_cap(policy);
    }
    let parsed = context::parse_line(command, command);
    match decide_parsed(command, &parsed, ctx, policy) {
        // An allow vouches for the whole tool call: only for direct (canonical) commands, never
        // one reached behind a wrapper, a quoted or path-qualified program word.
        (Decision::Allow, meta)
            if parsed
                .commands
                .iter()
                .any(|c| c.is_family() && !c.canonical) =>
        {
            (Decision::Defer, meta)
        }
        other => other,
    }
}

/// [`decide`] for text this hook call does not run as a plain command: a decoded or recovered
/// script, a git-nested command, shell code an MCP server runs. No on-chain ask gives way there
/// in a headless run: how often and where the text runs is not its own say.
pub fn decide_inner(command: &str, ctx: &Context, policy: &Policy) -> (Decision, GateMeta) {
    if policy.runtime.headless {
        decide(command, ctx, &strict(policy))
    } else {
        decide(command, ctx, policy)
    }
}

/// `policy` with nothing let through in a headless run.
fn strict(policy: &Policy) -> Policy {
    let mut policy = policy.clone();
    policy.runtime.strict = true;
    policy
}

/// Longest command the gate parses; longer is a hard-guard ask (deny at High) without parsing.
pub const MAX_PARSE_BYTES: usize = 256 * 1024;

/// Most expansion openers (`$(`, `${`, `<(`, `>(`, backquote) the gate parses; more is a
/// hard-guard ask (deny at High). Nesting costs the parser more than its length.
pub const MAX_EXPANSIONS: usize = 2048;

/// Whether `command` is too large or too nested to parse within the hook's budget.
pub fn over_work_cap(command: &str) -> bool {
    if command.len() > MAX_PARSE_BYTES {
        return true;
    }
    let bytes = command.as_bytes();
    let mut count = 0usize;
    for (i, b) in bytes.iter().enumerate() {
        let opener = match b {
            b'`' => true,
            b'(' | b'{' => i > 0 && matches!(bytes[i - 1], b'$' | b'<' | b'>'),
            _ => false,
        };
        if opener {
            count = count.saturating_add(1);
            if count > MAX_EXPANSIONS {
                return true;
            }
        }
    }
    false
}

/// The verdict for a command over the work cap ([`over_work_cap`]).
pub fn over_cap(policy: &Policy) -> (Decision, GateMeta) {
    unreadable_at(
        (
            Decision::Ask {
                reason: "This command is too large or too deeply nested to check — approve to \
                         proceed"
                    .to_string(),
            },
            GateMeta::unreadable(),
        ),
        policy.tier(),
    )
}

/// Substrings that send a command to the full gate (after line continuations, quotes and
/// backslashes are removed): the family programs, `solana-keygen`, `surfpool` (a runbook signs),
/// and `xargs` (whose replacement string can become the program).
const TRIGGERS: &[&str] = &[
    "solana",
    "spl-token",
    "anchor",
    "keygen",
    "surfpool",
    "xargs",
];

/// Whether `command` could concern this gate or the wallet gate. Conservative: when in doubt,
/// the full gate runs. It does when the command is over the work cap (any size over
/// [`MAX_PARSE_BYTES`], trigger or not); holds ANSI-C quoting or
/// a redirection; contains a [`TRIGGERS`] word once `\`+newline, quotes and backslashes are
/// removed; or its parse is unreadable, opaque, writes or runs script text, or has a command
/// whose program is a family program, `solana-keygen`, a file-clobbering program (the wallet
/// gate's), an expansion or an unquoted glob. `false` lets `gate-bash`, wired for every Bash
/// call, answer no opinion before loading policy, lists or state. It parses the command once.
pub fn may_concern(command: &str) -> bool {
    // Too large to parse: the gate asks, whatever the text names (padding must not switch off
    // the parse-based routing below).
    if command.len() > MAX_PARSE_BYTES {
        return true;
    }
    let lower = command.to_ascii_lowercase();
    let joined = lower.replace("\\\r\n", "").replace("\\\n", "");
    let plain: String = joined
        .chars()
        .filter(|c| !matches!(c, '"' | '\'' | '\\'))
        .collect();
    if lower.contains("$'") || TRIGGERS.iter().any(|w| plain.contains(w)) {
        return true;
    }
    if over_work_cap(command) || lower.contains('>') {
        return true;
    }
    let parsed = shell::parse(command);
    parsed.unparseable
        || parsed.opaque
        || parsed.write_then_run
        || parsed.scripts.iter().any(|script| script.is_gated())
        || parsed.commands.iter().any(|c| {
            let program = c.program();
            c.is_family()
                || program == "solana-keygen"
                || crate::gates::wallet::is_file_clobber(&program)
                || c.words.first().is_some_and(unresolved_program_word)
                || find_exec(c).is_some()
        })
}

/// Whether a program word names no fixed program: an expansion, or an unquoted glob.
fn unresolved_program_word(word: &shell::Word) -> bool {
    word.dynamic || (word.splits && word.text.contains(['*', '?', '[']))
}

/// Shell glob match of `text` against `pattern` (`*`, `?`, `[…]` with ranges and `!`/`^`
/// negation; everything else literal). Iterative, O(len(pattern) × len(text)).
pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    // Most texts do not even begin as the pattern does.
    let plain = pattern.find(['*', '?', '[']).unwrap_or(pattern.len());
    let Some(text) = text.strip_prefix(&pattern[..plain]) else {
        return false;
    };
    let pattern = &pattern[plain..];
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    // reach[j]: the pattern so far matches text[..j].
    let mut reach = vec![false; t.len() + 1];
    reach[0] = true;
    let mut i = 0usize;
    while let Some(&pc) = p.get(i) {
        let mut next = vec![false; t.len() + 1];
        match pc {
            '*' => {
                let mut on = false;
                for (j, slot) in next.iter_mut().enumerate() {
                    on |= reach[j];
                    *slot = on;
                }
                i += 1;
            }
            '[' => {
                let (class, len) = char_class(p.get(i..).unwrap_or_default());
                for (j, &tc) in t.iter().enumerate() {
                    if reach[j] && class.as_ref().map_or(tc == '[', |c| c.matches(tc)) {
                        next[j + 1] = true;
                    }
                }
                i += len;
            }
            c => {
                for (j, &tc) in t.iter().enumerate() {
                    if reach[j] && (c == '?' || tc == c) {
                        next[j + 1] = true;
                    }
                }
                i += 1;
            }
        }
        reach = next;
    }
    reach[t.len()]
}

/// A `[…]` bracket expression.
struct CharClass {
    negated: bool,
    items: Vec<(char, char)>,
}

impl CharClass {
    fn matches(&self, c: char) -> bool {
        self.items.iter().any(|&(lo, hi)| lo <= c && c <= hi) != self.negated
    }
}

/// Parse the bracket expression at the start of `p` (`p[0] == '['`): the class and the pattern
/// characters it spans. No closing `]` → `None` and a literal `[` of length 1.
fn char_class(p: &[char]) -> (Option<CharClass>, usize) {
    let mut k = 1;
    let negated = matches!(p.get(k), Some('!' | '^'));
    if negated {
        k += 1;
    }
    let mut items = Vec::new();
    let mut first = true;
    while let Some(&c) = p.get(k) {
        if c == ']' && !first {
            return (Some(CharClass { negated, items }), k + 1);
        }
        first = false;
        match (p.get(k + 1), p.get(k + 2)) {
            (Some('-'), Some(&hi)) if hi != ']' => {
                items.push((c, hi));
                k += 3;
            }
            _ => {
                items.push((c, c));
                k += 1;
            }
        }
    }
    (None, 1)
}

/// The replacement strings of `xargs -I R` / `-J R` / `--replace=R` / `-iR` in `command`: a
/// program word containing one is whatever stdin holds.
pub(crate) fn xargs_placeholders(command: &str) -> Vec<String> {
    if !command.contains("xargs") {
        return Vec::new();
    }
    let tokens = context::tokenize(command);
    let mut out = Vec::new();
    let mut in_xargs = false;
    let mut i = 0usize;
    while let Some(tok) = tokens.get(i) {
        i += 1;
        if shell::base_name(tok) == "xargs" {
            in_xargs = true;
            continue;
        }
        if !in_xargs {
            continue;
        }
        let value = if tok == "-I" || tok == "-J" {
            let v = tokens.get(i).cloned();
            i += 1;
            v
        } else if let Some(v) = tok.strip_prefix("--replace=") {
            Some(v.to_string())
        } else if tok == "--replace" || tok == "-i" {
            Some("{}".to_string())
        } else if let Some(v) = tok
            .strip_prefix("-I")
            .or_else(|| tok.strip_prefix("-J"))
            .or_else(|| tok.strip_prefix("-i"))
        {
            Some(v.to_string())
        } else {
            if !tok.starts_with('-') {
                in_xargs = false;
            }
            None
        };
        if let Some(v) = value.filter(|v| !v.is_empty()) {
            out.push(v);
        }
    }
    out
}

/// The indirection prefilter of the unconditional Bash hook (default-route).
///
/// Claude Code runs `gate-bash` only for commands its case-sensitive `if: Bash(solana *)`
/// filters match: a command spelled exactly `solana …`, `spl-token …` or `anchor …` at top
/// level (after `;` or `&&` too). When every solana-family command in `command` has that
/// shape, `gate-bash` decides and this returns `None`. Otherwise — a family command behind a
/// wrapper, in a script, after a pipe, spelled differently, or one the parser cannot read —
/// this returns the gate's own decision, resolved like `gate-bash` resolves it (defaults from
/// `cwd`) and with its own meta, so grants and profiles relax it the same way. It never
/// returns an allow or no opinion: those are left to the normal permission flow.
pub fn indirection_prefilter(
    command: &str,
    cwd: &Path,
    dir: &crate::datadir::DataDir,
    policy: &Policy,
) -> Option<(Decision, GateMeta)> {
    // The parse is fast; a substring pre-check would miss `$(echo sol)ana`.
    let parsed = context::parse_line(command, command);
    if !is_routed(&parsed) {
        return None;
    }
    let ctx = Context::build_gated(command, cwd, Some(dir), policy.solana());
    routed_decision(command, &parsed, &ctx, policy)
}

/// [`indirection_prefilter`] with a prepared [`Context`] (its network defaults and data dir).
pub fn indirection_prefilter_in(
    command: &str,
    ctx: &Context,
    policy: &Policy,
) -> Option<(Decision, GateMeta)> {
    let parsed = context::parse_line(command, command);
    if !is_routed(&parsed) {
        return None;
    }
    routed_decision(command, &parsed, ctx, policy)
}

/// Whether the always-on hook decides `parsed` itself (see [`indirection_prefilter`]).
fn is_routed(parsed: &Parsed) -> bool {
    parsed.unparseable
        || parsed.opaque
        || parsed.opaque_mention
        || parsed.write_then_run
        || parsed.commands.iter().any(|c| {
            let dynamic_program = c.words.first().is_some_and(|w| w.dynamic);
            let dynamic_words = c.is_family() && c.words.iter().any(|w| w.dynamic);
            dynamic_program || dynamic_words || (c.is_family() && !c.canonical)
        })
}

/// The gate's decision for a routed command, unless it would allow (never the prefilter's).
fn routed_decision(
    command: &str,
    parsed: &Parsed,
    ctx: &Context,
    policy: &Policy,
) -> Option<(Decision, GateMeta)> {
    match decide_parsed(command, parsed, ctx, policy) {
        (decision @ (Decision::Ask { .. } | Decision::Deny { .. }), meta) => Some((decision, meta)),
        _ => None,
    }
}

/// Fold the [`indirection_prefilter`] verdict for `command` into `decision` (the secret
/// gate's, with `meta`), keeping the more restrictive one and the meta of the winner.
pub fn with_indirection_prefilter(
    decision: Decision,
    meta: GateMeta,
    command: &str,
    cwd: &Path,
    dir: &crate::datadir::DataDir,
    policy: &Policy,
) -> (Decision, GateMeta) {
    match indirection_prefilter(command, cwd, dir, policy) {
        Some((routed, mut routed_meta)) => {
            // What the line sends to and from session keys is counted by the bash gate's own hook.
            routed_meta.session = Box::default();
            if severity(&routed) > severity(&decision) {
                (routed, routed_meta)
            } else {
                (decision, meta)
            }
        }
        None => (decision, meta),
    }
}

fn decide_parsed(
    command: &str,
    parsed: &Parsed,
    ctx: &Context,
    policy: &Policy,
) -> (Decision, GateMeta) {
    decide_parsed_at(command, parsed, ctx, policy, 0)
}

/// Deepest dynamic `eval`/`-c` script re-parsed by [`hidden_decision`]; deeper asks.
const MAX_HIDDEN_DEPTH: usize = 4;

fn decide_parsed_at(
    command: &str,
    parsed: &Parsed,
    ctx: &Context,
    policy: &Policy,
    depth: usize,
) -> (Decision, GateMeta) {
    let tier = policy.tier();
    // A shell runs what a command substitution prints, through a pipe, a here-string or a
    // process substitution (#50): no gate can read that code, whatever it names.
    if parsed.substituted_code {
        return unreadable_at(ask_substituted(), tier);
    }
    // A shell form that runs code, or makes the program, in a way the parser does not read (zsh's
    // `${(e)x}`, `*(e:'…':)`): whatever it names.
    if parsed.unread_code {
        return unreadable_at(ask_unread_code(), tier);
    }
    // Without the Solana rules ([`Policy::solana`]) no solana-family command is judged: only
    // what no gate can read, above and below, is.
    let solana = policy.solana();
    // A solana-family program named where the parser cannot follow: unparseable text, or an
    // opaque input (a `-c` script, `eval`, interpreter code, a pipe into a shell) that names
    // one. A command nested past the parser's depth limit is treated as unreadable regardless
    // of what it names, since a hidden family program could sit below the cut the parser made.
    // It could be any command at all: a hard-guard ask, whatever its words.
    let named = solana && shell::mentions_family(command);
    if (parsed.unparseable && named) || (solana && parsed.opaque_mention) {
        // Python or Node code whose program starts are all known: their lines' verdict, typed.
        let code = (!parsed.unparseable)
            .then(|| typed_code_verdict(command, parsed, &ctx.project_dir, policy))
            .flatten();
        let Some(code) = code else {
            return unreadable_at(ask_unparseable(), tier);
        };
        let mut read = parsed.clone();
        read.opaque_mention = false;
        let (decision, meta) = decide_parsed_at(command, &read, ctx, policy, depth);
        let code = code.map(Decision::from);
        return match code.filter(|code| severity(code) > severity(&decision)) {
            Some(code) => (code, GateMeta::unreadable()),
            None => (decision, meta),
        };
    }
    if parsed.too_deep {
        return unreadable_at(ask_too_deep(), tier);
    }

    let mut best: Option<(Decision, GateMeta)> = None;
    // Command or process substitution runs code the gate never sees, quoted or not.
    let mut unvetted = parsed.substitution;
    // Gated (non-defer) commands, and whether any ask among them is a hard guard.
    let mut gated = 0usize;
    let mut allows = 0usize;
    let mut hard_ask = false;
    // The cluster changes earlier in the line (`solana config set --url …`, a write onto the CLI
    // config), each with the command that makes it.
    let mut changes: Vec<(usize, (Network, String))> = Vec::new();
    let placeholders = xargs_placeholders(command);
    // Directories an earlier `cd`/`pushd` names (lowercased), or `None` once one cannot be
    // placed: a relative write onto `config.yml` there may be the CLI config.
    let mut cd_dirs: Option<Vec<String>> = Some(Vec::new());
    // Ask components for a joined reason: (risk, description).
    let mut asks: Vec<(u8, String)> = Vec::new();
    // The SOL an escape let through, per command.
    let mut escaped: Vec<GateMeta> = Vec::new();
    // What the line's commands send to and from session keys.
    let mut moves: Vec<crate::session::Move> = Vec::new();

    // A program in a variable the line sets is the program it names.
    let commands = parsed.commands.iter().enumerate().flat_map(|(at, cmd)| {
        match shell::spelled_commands(cmd, parsed) {
            Some(commands) => commands.into_iter().map(|c| (at, Cow::Owned(c))).collect(),
            None => vec![(at, Cow::Borrowed(cmd))],
        }
    });
    for (at, cmd) in commands {
        let cmd = cmd.as_ref();
        let config = changed_config(&changes, at, cmd, parsed, ctx);
        track_cd(cmd, &mut cd_dirs);
        let candidate = if solana && cmd.is_family() {
            family_decision(
                command,
                cmd,
                parsed,
                ctx,
                policy,
                config.as_ref(),
                &mut unvetted,
            )
        } else if let Some(verdict) = solana
            .then(|| runs::surfpool(command, cmd, parsed, ctx, policy))
            .flatten()
        {
            // Nothing else on the line vouches for a runbook.
            unvetted = true;
            verdict
        } else if let Some(verdict) =
            dynamic_decision(command, cmd, parsed, ctx, policy, &placeholders)
        {
            verdict
        } else if let Some(verdict) = hidden_decision(command, cmd, parsed, ctx, policy, depth) {
            verdict
        } else {
            unvetted = true;
            let written = config_write(command, cmd, parsed, cd_dirs.as_deref(), &ctx.project_dir);
            let written = written.or_else(|| written_outside(cmd, policy));
            changes.extend(written.map(|c| (at, c)));
            continue;
        };
        moves.extend(candidate.1.session.iter().cloned());
        if let Decision::Ask { reason } = &candidate.0 {
            let net = segment_network(cmd, parsed, ctx, config.as_ref());
            asks.push(ask_component(reason, &candidate.1, net, cmd));
        }
        changes.extend(config_set(cmd).map(|change| (at, change)));
        if candidate.1.escaped && candidate.1.amount_sol.is_some() {
            escaped.push(candidate.1.clone());
        }
        if candidate.0 != Decision::Defer {
            gated = gated.saturating_add(1);
        }
        if candidate.0 == Decision::Allow {
            allows = allows.saturating_add(1);
        }
        if matches!(candidate.0, Decision::Ask { .. }) && candidate.1.hard_guard {
            hard_ask = true;
        }
        // Keep the most restrictive command; on a tie a hard guard beats a grantable one, else
        // the first one wins.
        let replace = match &best {
            None => true,
            Some((cur, cur_meta)) => {
                severity(&candidate.0) > severity(cur)
                    || (severity(&candidate.0) == severity(cur)
                        && candidate.1.hard_guard
                        && !cur_meta.hard_guard)
            }
        };
        if replace {
            best = Some(candidate);
        }
    }

    // What the line sends to and from each session key, added up, against its cap.
    if !moves.is_empty() {
        if let Err(reason) = crate::session::Keys::load(&ctx.plugin_data).check(&moves) {
            if !best
                .as_ref()
                .is_some_and(|(d, _)| matches!(d, Decision::Deny { .. }))
            {
                best = Some((
                    Decision::Deny { reason },
                    GateMeta::new(Scope::Transfer, true),
                ));
            }
        }
    }

    // A grant covers one counterparty action of its own scope: an ask joined from several
    // gated commands, or with a hard-guard ask among them, is never relaxed. Several allowed
    // transfers in one call are budgeted one by one: ask.
    if let Some((decision, meta)) = best.as_mut() {
        if allows > 1 && *decision == Decision::Allow {
            let reason = "Several transfers in one call — approve to proceed".to_string();
            // Each is a within-cap transfer on a test cluster: routine, if it names that cluster.
            let named = parsed.commands.iter().filter(|cmd| cmd.is_family());
            let named = named
                .map(|cmd| Argv::from_shell(&cmd.words))
                .all(|argv| argv.network().is_some_and(is_test_cluster));
            *decision = if named && is_plain(parsed) {
                headless::ask(&policy.runtime, Unattended::TestCluster, reason)
            } else {
                Decision::Ask { reason }
            };
        }
        if matches!(decision, Decision::Ask { .. }) && (gated > 1 || hard_ask) {
            meta.hard_guard = true;
        }
        if asks.len() > 1 && matches!(decision, Decision::Ask { .. }) {
            *decision = Decision::Ask {
                reason: joined_reason(asks),
            };
        }
    }

    // The caps were checked for one move.
    if escaped.len() > 1 {
        let ask = ask_one_by_one();
        if best
            .as_ref()
            .is_none_or(|(d, _)| severity(d) < severity(&ask.0))
        {
            best = Some(ask);
        }
    }

    // Solana text written to a file, then a file or stdin run as code.
    if solana && parsed.write_then_run {
        let unaccounted = unreadable_at(ask_unaccounted(), tier);
        let keep = best
            .as_ref()
            .is_some_and(|(d, _)| severity(d) >= severity(&unaccounted.0));
        if !keep {
            best = Some(unaccounted);
        }
    }

    let Some((decision, mut meta)) = best else {
        return (Decision::Defer, GateMeta::unknown());
    };
    meta.session = moves.into_boxed_slice();
    // Whatever else is on the line, the call is debited for the SOL an escape let through.
    if let Some(mut moved) = escaped.pop() {
        if matches!(decision, Decision::Allow | Decision::Defer) {
            moved.session = std::mem::take(&mut meta.session);
            return (Decision::Defer, moved);
        }
    }
    if !unvetted {
        return (decision, meta);
    }
    // Code this gate does not know runs alongside. An allow — natural or from a grant — would
    // vouch for it too, so there is none: no opinion instead, and an ask stays an ask.
    match decision {
        Decision::Allow => (Decision::Defer, meta),
        Decision::Ask { .. } => {
            meta.hard_guard = true;
            (decision, meta)
        }
        other => (other, meta),
    }
}

/// Decide one solana-family command: Class U first, then the Class C / read-only
/// classification, then the policy and tier rules.
fn family_decision(
    command: &str,
    cmd: &SimpleCommand,
    parsed: &Parsed,
    ctx: &Context,
    policy: &Policy,
    config: Option<&(Network, String)>,
    unvetted: &mut bool,
) -> (Decision, GateMeta) {
    let tier = policy.tier();
    let program = cmd.program();
    let mut argv = Argv::from_shell(&cmd.words);
    if words_before_verb(cmd, &argv, parsed) {
        argv.uncertain_from = Some(0);
    }
    if prints_help_or_version(cmd, &argv) || prints_idl_instruction(cmd, &argv) {
        return readonly(&program);
    }
    let cluster = command_cluster(cmd, &argv, &program, ctx, parsed, config);
    let irreversible = match irreversible_match(&program, &argv) {
        Ok(found) => found,
        Err(_) => return unreadable_at(ask_lists_unavailable(&program), tier),
    };
    // What is valid on any cluster is on none of the test ones.
    let any_cluster = signs_for_any_cluster(&program, &argv);
    let settled = match any_cluster {
        true => Network::Unknown,
        false => settled_network(cmd, &argv, &cluster, ctx, parsed),
    };
    if let Some(row) = irreversible.filter(|_| !closes_only_buffers(&program, &argv)) {
        let (decision, meta) = class_u(&row, &cluster, command, ctx, tier);
        if tier <= Tier::Relaxed && made_again_for_free(&row, &argv, settled) {
            // No allow in the same line vouches for it.
            *unvetted = true;
            return (Decision::Defer, meta);
        }
        let class = headless_class(&program, &argv, &meta, &cluster, parsed, ctx);
        return unattended(decision, meta, class, SolMove::None, policy, unvetted);
    }
    let segment_ctx = Context {
        network: cluster.network,
        ..ctx.clone()
    };
    if next_word_does_more(cmd, &argv, &segment_ctx, policy) {
        argv.uncertain_from = Some(0);
    }
    let (decision, meta) = classify(&program, &argv, &segment_ctx, policy);
    let (decision, meta) = counted(decision, meta, &program, &argv, cmd, parsed, ctx);
    // At Off and Relaxed, on a positively identified localnet, devnet or testnet, these have no
    // opinion, the cluster rule of on-chain writes: an authority change, an account cleanup,
    // another default signer, and a subcommand the gate does not recognise. Token setup has none
    // there at Medium too; High asks before every on-chain write, as for a devnet transfer.
    let setup = is_token_setup(&decision);
    let free = (tier <= Tier::Relaxed || (setup && tier <= Tier::Medium))
        && if is_unrecognized(&decision) || setup {
            let lenient = (cluster.network == Network::Unknown)
                .then(|| lenient_cluster(cmd, &argv, &program, ctx, parsed, config));
            let cluster = lenient.as_ref().unwrap_or(&cluster);
            // A forced overwrite is local, and an expansion may be any subcommand.
            !any_cluster
                && !forces_overwrite(cmd)
                && !verb_is_expansion(&argv)
                && is_test_cluster(cluster.network)
                && !cluster_file_in_doubt(cmd, &argv, cluster, parsed)
        } else {
            is_test_cluster(settled)
                && (hands_over_or_cleans_up(&program, &argv, &meta)
                    || switches_signer(&program, &argv, ctx, parsed))
        };
    let decision = if free {
        // No allow in the same line vouches for it.
        *unvetted = true;
        Decision::Defer
    } else {
        decision
    };
    let decision = if any_cluster
        && is_test_cluster(cluster.network)
        && meta.scope != Scope::Other
        && matches!(decision, Decision::Allow | Decision::Defer)
    {
        Decision::Ask {
            reason: format!(
                "{program} signs this offline or over a blockhash or nonce you choose, so it is \
                 valid on mainnet too, whatever cluster it names — approve to proceed"
            ),
        }
    } else {
        decision
    };
    let decision = if cmd.writes_file && decision == Decision::Allow {
        // A redirection writes a file: never part of an allowed transfer.
        *unvetted = true;
        Decision::Ask {
            reason: format!("{program} command redirects output to a file — approve to proceed"),
        }
    } else {
        decision
    };
    let decision = if decision == Decision::Allow && memo::memo_expands(cmd) {
        // What the memo puts on chain is not spelled out: no allow vouches for it.
        *unvetted = true;
        Decision::Defer
    } else {
        decision
    };
    let decision = mainnet_policy(decision, cluster.network, policy);
    if is_unreadable_meta(&meta) {
        return unreadable_at((decision, meta), tier);
    }
    let decision = class_c_at(decision, &meta, &cluster, command, ctx, tier);
    let refused = refuses_sol_transfer(&program, &argv, &cluster, tier);
    let decision = test_cluster_write_at(decision, &program, &argv, &meta, &cluster, ctx, tier);
    let decision = match decision {
        // A headless run cannot say which cluster it meant: naming a test one is the way out.
        Decision::Ask { reason }
            if policy.runtime.headless && cluster.network == Network::Unknown =>
        {
            Decision::Ask {
                reason: format!(
                    "{}. If it is a test cluster, name it on the command, for example with \
                     `--url devnet`.",
                    headless::sentence(&reason)
                ),
            }
        }
        decision => decision,
    };
    let class = headless_class(&program, &argv, &meta, &cluster, parsed, ctx);
    // An escape covers only SOL the spend caps can check.
    let moved = sol_move(&program, &argv, &meta);
    let class = match class {
        // No escape lifts a refused SOL transfer.
        _ if refused => Headless::Hard,
        Headless::May(Unattended::Confirm(_)) | Headless::OnlyAs(Unattended::Confirm(_), _)
            if policy.runtime.headless
                && !spend::escape_fits_caps(moved, &ctx.plugin_data, policy) =>
        {
            Headless::Hard
        }
        class => class,
    };
    let (decision, meta) = unattended(decision, meta, class, moved, policy, unvetted);
    match refused {
        true => (
            refused_sol_transfer(decision, &cluster, command, ctx, tier),
            meta,
        ),
        false => (decision, meta),
    }
}

/// The hard ask for a call that would move SOL more than once under an escape.
fn ask_one_by_one() -> (Decision, GateMeta) {
    let reason = format!(
        "{}=1 covers one SOL transfer per call — run them one by one",
        Escape::Mainnet.var()
    );
    (
        Decision::Ask { reason },
        GateMeta::new(Scope::Transfer, true),
    )
}

/// Programs that may stand beside an on-chain command a headless run lets through: they print,
/// filter or move about, and cannot change what that command runs, how often, or with what.
const COMPANIONS: &[&str] = &[
    "cd", "pwd", "true", "echo", "sleep", "date", "ls", "cat", "head", "tail", "grep", "rg", "cut",
    "tr", "sort", "uniq", "wc", "jq", "tee",
];

/// Whether a headless run may let an on-chain ask on this line through at all: each `solana`,
/// `spl-token` or `anchor` command stands at top level, spelled as such, with nothing beside it
/// but [`COMPANIONS`], and nothing is assigned. A function, an alias, a trap, a loop, a wrapper,
/// a variable or any other program could change what the command does.
fn is_plain(parsed: &Parsed) -> bool {
    parsed.assigned_values.is_empty()
        && !parsed.env_changed
        && parsed.commands.iter().all(|cmd| {
            if cmd.is_family() {
                cmd.canonical
            } else {
                is_companion(cmd)
            }
        })
}

/// Whether a command is one of [`COMPANIONS`], spelled out.
pub fn is_companion(cmd: &SimpleCommand) -> bool {
    let dynamic = cmd.words.first().is_none_or(|w| w.dynamic);
    !dynamic && COMPANIONS.contains(&cmd.program().as_str())
}

/// Whether something a headless run can rely on names a command's test cluster: the command's
/// own literal URL flag, or for `anchor` the project's `Anchor.toml`, when nothing on the line can
/// change it first ([`runs_first`]; a `cd` leaves the cluster unresolved). The CLI's own config
/// and a `-C` file can change between this check and the run.
fn names_test_cluster(argv: &Argv, cluster: &Cluster, parsed: &Parsed, ctx: &Context) -> bool {
    argv.network().is_some_and(is_test_cluster)
        || (matches!(cluster.source, Source::AnchorDefault)
            && context::network_from_anchor_toml(&ctx.project_dir).is_some_and(is_test_cluster)
            && runs_first(parsed))
}

/// [`COMPANIONS`] that write no file: beside a command that reads its cluster from one, these only.
const FILTERS: &[&str] = &[
    "echo", "true", "cat", "head", "tail", "grep", "rg", "cut", "tr", "wc", "jq",
];

/// Whether a plain line's one on-chain command is the first thing it runs, but for an `echo`, with
/// nothing but [`FILTERS`] beside it and no file or substitution on either side. Anything more
/// could write a file that command reads, under whatever name, or hold it back while another call
/// does. An `echo` with parentheses may run a command in zsh (`=(…)`, `${(e)…}`), and one with `@P`
/// in bash.
fn runs_first(parsed: &Parsed) -> bool {
    let first = parsed.commands.iter().position(SimpleCommand::is_family);
    let prints = |cmd: &SimpleCommand| {
        let mut words = cmd.words.iter();
        cmd.program() == "echo" && !words.any(|w| w.text.contains('(') || w.text.contains("@P"))
    };
    !parsed.substitution
        && parsed.input_files.is_empty()
        && parsed.output_files.iter().all(|file| file == "/dev/null")
        && parsed.commands.iter().enumerate().all(|(i, cmd)| {
            Some(i) == first
                || match Some(i) < first {
                    true => prints(cmd),
                    false => FILTERS.contains(&cmd.program().as_str()),
                }
        })
}

/// Flags that make a transaction valid on another cluster than the one named: it is signed
/// offline, or over a blockhash or nonce of the caller's choosing.
const OFFLINE_FLAGS: &[&str] = &[
    "--sign-only",
    "--dump-transaction-message",
    "--blockhash",
    "--nonce",
];

/// Whether what a command signs is valid on any cluster: an offline or pre-built transaction
/// ([`OFFLINE_FLAGS`]), or a message.
fn signs_for_any_cluster(program: &str, argv: &Argv) -> bool {
    (program, verb(argv, 0).as_str()) == ("solana", "sign-offchain-message")
        || OFFLINE_FLAGS.iter().any(|flag| argv.has_flag(flag))
}

/// Unclassified commands `CONFIRM_MAINNET` covers: token setup, which moves no SOL but rent, and
/// the project's own scripts. Nothing covers the others: one may move SOL (`spl-token wrap`).
const SETUP_VERBS: &[(&str, &str)] = &[
    ("anchor", "run"),
    ("anchor", "r"),
    ("anchor", "test"),
    ("anchor", "t"),
    ("spl-token", "create-token"),
    ("spl-token", "create-account"),
    ("spl-token", "mint"),
];

/// What a headless session does with an on-chain ask ([`crate::headless`]).
#[derive(Clone, Copy)]
enum Headless {
    /// It may give way.
    May(Unattended),
    /// It would if the command were spelled as the text says.
    OnlyAs(Unattended, &'static str),
    /// It never does.
    Hard,
}

/// [`Headless::OnlyAs`] texts.
const AS_PLAIN: &str = "it passes only as a plain command of its own: no assignment, wrapper, \
                        loop or function, and nothing beside it but output filters";
const AS_NAMED: &str = "it passes only when the command names its test cluster itself, with \
                        `--url devnet`, or `--provider.cluster devnet` for anchor";

/// The [`Headless`] class of an on-chain ask.
///
/// - On a localnet, devnet or testnet it is routine, if the line is plain ([`is_plain`]) and
///   names that cluster ([`names_test_cluster`]).
/// - On mainnet or an unresolved cluster it is a confirm ask (`CONFIRM_MAINNET`) for a transfer,
///   a deploy, an authority change and [`SETUP_VERBS`], on a plain line.
/// - `solana config set` moves nothing: routine for the signer or a test cluster, a confirm ask
///   for another cluster, which later commands fall back on.
/// - Hard: an account close on mainnet, any other unclassified command there, a verb held in an
///   expansion, a transaction made for another cluster ([`OFFLINE_FLAGS`]), a signed message,
///   which no cluster binds, and a `config set` that names the file it writes.
fn headless_class(
    program: &str,
    argv: &Argv,
    meta: &GateMeta,
    cluster: &Cluster,
    parsed: &Parsed,
    ctx: &Context,
) -> Headless {
    let confirm = Unattended::Confirm(Escape::Mainnet);
    let confirmed = || {
        if is_plain(parsed) {
            Headless::May(confirm)
        } else {
            Headless::OnlyAs(confirm, AS_PLAIN)
        }
    };
    if verb_is_expansion(argv) || signs_for_any_cluster(program, argv) {
        return Headless::Hard;
    }
    let [first, second] = [0, 1].map(|i| verb(argv, i));
    if (program, first.as_str(), second.as_str()) == ("solana", "config", "set") {
        return match argv.network() {
            _ if argv.has_flag("--config") => Headless::Hard,
            Some(Network::Mainnet | Network::Unknown) => confirmed(),
            _ => Headless::May(Unattended::TestCluster),
        };
    }
    match cluster.network {
        Network::Localnet | Network::Devnet | Network::Testnet => {
            if !is_plain(parsed) {
                Headless::OnlyAs(Unattended::TestCluster, AS_PLAIN)
            } else if !names_test_cluster(argv, cluster, parsed, ctx) {
                Headless::OnlyAs(Unattended::TestCluster, AS_NAMED)
            } else {
                Headless::May(Unattended::TestCluster)
            }
        }
        Network::Mainnet | Network::Unknown => match meta.scope {
            Scope::Transfer | Scope::Deploy | Scope::Authority => confirmed(),
            Scope::Other if SETUP_VERBS.contains(&(program, first.as_str())) => confirmed(),
            _ => Headless::Hard,
        },
    }
}

/// The words before the subcommand.
fn before_verb<'a>(cmd: &'a SimpleCommand, argv: &Argv) -> &'a [shell::Word] {
    let verb = argv.positionals.first().copied();
    let mut words = cmd.words.iter();
    let at = words.position(|w| Some(w.text.as_str()) == verb);
    &cmd.words[..at.unwrap_or(cmd.words.len())]
}

/// Whether a variable before the subcommand may hold more than the one word an option takes: the next
/// may be the subcommand.
fn words_before_verb(cmd: &SimpleCommand, argv: &Argv, parsed: &Parsed) -> bool {
    let held = variable_values(before_verb(cmd, argv), parsed);
    let mut values = held.iter().flatten();
    values.any(|value| value.split_whitespace().nth(1).is_some())
}

/// Whether a command does more when a variable before its subcommand is unset: the option takes the
/// subcommand for its value, and the word after it is the subcommand (`solana -k $K balance transfer
/// …`).
fn next_word_does_more(cmd: &SimpleCommand, argv: &Argv, ctx: &Context, policy: &Policy) -> bool {
    let mut next = Argv::from_shell(&cmd.words);
    if next.positionals.len() < 2 || !before_verb(cmd, argv).iter().any(|w| w.dynamic && w.splits) {
        return false;
    }
    next.positionals.remove(0);
    next.uncertain_from = None;
    let [now, then] = [argv, &next].map(|argv| classify(&cmd.program(), argv, ctx, policy).0);
    !is_unrecognized(&then) && severity(&then) > severity(&now)
}

/// Whether an expansion may be the subcommand, or come before it.
fn verb_is_expansion(argv: &Argv) -> bool {
    let may_be = |idx: usize| match word(argv, idx) {
        Word::At(word) => word.contains(['$', '`']),
        Word::Ambiguous => true,
        Word::Missing => false,
    };
    may_be(0) || (context::GROUPS.contains(&verb(argv, 0).as_str()) && may_be(1))
}

/// The word at `idx`, or nothing when it is missing or uncertain.
fn verb(argv: &Argv, idx: usize) -> String {
    match word(argv, idx) {
        Word::At(word) => word,
        Word::Missing | Word::Ambiguous => String::new(),
    }
}

/// What a Solana CLI call moves, for an escape: a transfer its SOL; a withdrawal, or the funding
/// of a new stake or nonce account, SOL nobody reads here; an `spl-token` transfer token units,
/// which are SOL for wrapped SOL and may be for a mint nobody can read. The rest move none.
fn sol_move(program: &str, argv: &Argv, meta: &GateMeta) -> SolMove {
    let first = verb(argv, 0);
    if first.starts_with("withdraw") || SOLANA_CREATE_VERBS.contains(&first.as_str()) {
        return SolMove::Unknown;
    }
    match (program, meta.scope) {
        ("solana", Scope::Transfer) => meta.amount_sol.map_or(SolMove::Unknown, SolMove::Sol),
        ("spl-token", Scope::Transfer) => match argv.positionals.get(1) {
            Some(mint) if argv.uncertain_from.is_none() && spend::WSOL_MINTS.contains(mint) => {
                match parse_transfer(argv, program).0 {
                    Amount::Value(sol) => SolMove::Sol(sol),
                    Amount::All | Amount::Unclear => SolMove::Unknown,
                }
            }
            Some(mint) if argv.uncertain_from.is_none() && looks_like_pubkey(mint) => SolMove::None,
            _ => SolMove::Unknown,
        },
        _ => SolMove::None,
    }
}

/// `class` applied to a decision: only an ask changes. The meta records what an escape let
/// through, for the debit (`moved`). A line holding an ask let through is `unvetted`: no allow or
/// grant vouches for it.
fn unattended(
    decision: Decision,
    mut meta: GateMeta,
    class: Headless,
    moved: SolMove,
    policy: &Policy,
    unvetted: &mut bool,
) -> (Decision, GateMeta) {
    let runtime = &policy.runtime;
    let Decision::Ask { reason } = decision else {
        return (decision, meta);
    };
    let class = match class {
        Headless::May(class) => class,
        Headless::OnlyAs(class, how) if headless::may_give_way(runtime, class) => {
            let reason = format!("{}. In a headless run {how}.", headless::sentence(&reason));
            return (Decision::Ask { reason }, meta);
        }
        Headless::OnlyAs(..) | Headless::Hard => return (Decision::Ask { reason }, meta),
    };
    let decision = headless::ask(runtime, class, reason);
    if decision == Decision::Defer {
        *unvetted = true;
        if matches!(class, Unattended::Confirm(_)) {
            meta.escaped = true;
            // The escape debits SOL sent alone: what a deploy grant counts of a deploy is no such move.
            meta.amount_sol = match moved {
                SolMove::Sol(sol) => Some(sol),
                SolMove::None | SolMove::Unknown => None,
            };
        }
    }
    (decision, meta)
}

/// A command whose program is an expansion. `None` when it cannot be a solana-family command.
///
/// It may be one when [`shell::dynamic_family_program`] says so, or when its words have the
/// shape of a Class U command for some family program (`$S program-v4 finalize P`): then the
/// Class U verdict for the riskiest reading joins the expansion's own hard-guard ask.
fn dynamic_decision(
    command: &str,
    cmd: &SimpleCommand,
    parsed: &Parsed,
    ctx: &Context,
    policy: &Policy,
    placeholders: &[String],
) -> Option<(Decision, GateMeta)> {
    if !policy.solana() {
        return None;
    }
    let tier = policy.tier();
    let first = cmd.words.first()?;
    let placeholder = placeholders.iter().any(|p| first.text.contains(p.as_str()));
    let glob = !first.dynamic && unresolved_program_word(first);
    if !first.dynamic && !glob && !placeholder {
        return None;
    }
    let argv = Argv::from_shell(&cmd.words);
    let irreversible = shell::FAMILY
        .iter()
        .find_map(|program| irreversible_match(program, &argv).ok().flatten());
    let dynamic = if glob {
        // A glob can be a family program when its last segment matches one's name.
        let last = first.text.rsplit('/').next().unwrap_or(&first.text);
        ["solana", "spl-token", "anchor", "solana-keygen"]
            .iter()
            .any(|name| glob_match(&last.to_ascii_lowercase(), name))
    } else {
        placeholder || shell::dynamic_family_program(cmd, parsed)
    };
    if !dynamic && irreversible.is_none() {
        return None;
    }
    let expansion = unreadable_at(ask_dynamic_program(), tier);
    let Some(row) = irreversible else {
        return Some(expansion);
    };
    let base = (!parsed.cwd_changed).then_some(ctx.project_dir.as_path());
    let cluster = match context::explicit_network(&argv, base) {
        Some(network) => Cluster {
            network,
            source: Source::Flags(flag_words(cmd)),
        },
        None => Cluster {
            network: Network::Unknown,
            source: Source::Expansion,
        },
    };
    let class_u = class_u(&row, &cluster, command, ctx, tier);
    Some(if severity(&expansion.0) > severity(&class_u.0) {
        expansion
    } else {
        class_u
    })
}

/// A cluster and where it came from (named in deny reasons).
struct Cluster {
    network: Network,
    source: Source,
}

/// Where a command's cluster came from.
enum Source {
    /// The command's own `-u/--url/--cluster/--provider.cluster/-C` words.
    Flags(String),
    /// The command line sets a variable the CLIs read their config through.
    EnvChanged,
    /// `anchor` without a cluster flag, after the command line changes directory: `Anchor.toml`.
    CwdChanged,
    /// An earlier command in the line (described) gives `Anchor.toml` another content.
    TomlChanged(String),
    /// `anchor` without a cluster flag: `Anchor.toml`, else the CLI config.
    AnchorDefault,
    /// `solana`/`spl-token` without a cluster flag: the CLI config.
    CliDefault,
    /// An expansion runs as the program: nothing names a cluster.
    Expansion,
    /// An earlier command in the line changed the CLI config (described).
    ConfigChanged(String),
    /// A local cluster, on a line that forwards a local port to this mainnet host.
    Forwarded(String),
}

impl Source {
    fn describe(&self, ctx: &Context) -> String {
        match self {
            Source::Flags(words) if words.is_empty() => "the command's own flags".to_string(),
            Source::Flags(words) => format!("the command's `{words}`"),
            Source::EnvChanged => {
                "the CLI config, after the command line changes the variables it is read \
                 through"
                    .to_string()
            }
            Source::CwdChanged => "Anchor.toml, after the command line changes directory".into(),
            Source::TomlChanged(what) => {
                format!("Anchor.toml as an earlier `{what}` in this command line leaves it")
            }
            Source::AnchorDefault => {
                let toml = ctx
                    .project_dir
                    .ancestors()
                    .any(|d| crate::localfs::exists(d.join("Anchor.toml")));
                let base = if toml {
                    "Anchor.toml"
                } else {
                    "the CLI config (`solana config get`)"
                };
                let env = std::env::var("ANCHOR_PROVIDER_URL").is_ok_and(|v| !v.trim().is_empty());
                if env {
                    format!("{base} and ANCHOR_PROVIDER_URL")
                } else {
                    base.to_string()
                }
            }
            Source::CliDefault => "the CLI config (`solana config get`)".to_string(),
            Source::Expansion => "nothing: an expansion runs as the program".to_string(),
            Source::ConfigChanged(what) => {
                format!("the CLI config as an earlier `{what}` in this command line leaves it")
            }
            Source::Forwarded(host) => {
                format!("a local port that this command line forwards to `{host}`")
            }
        }
    }
}

/// The words of `cmd` that name its cluster (`-um`, `--url x`, `-C file`), as written.
fn flag_words(cmd: &SimpleCommand) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut words = cmd.words.iter().skip(1).map(|w| w.text.as_str());
    while let Some(word) = words.next() {
        let long = ["--url", "--cluster", "--provider.cluster", "--config"]
            .iter()
            .find(|f| word == **f || word.starts_with(&format!("{f}=")));
        let short = !word.starts_with("--")
            && word.starts_with('-')
            && word
                .trim_start_matches('-')
                .trim_start_matches(['v', 'h', 'V'])
                .starts_with(['u', 'C']);
        if long.is_none() && !short {
            continue;
        }
        out.push(word);
        let bare = long.is_some_and(|f| word == *f)
            || (short
                && word
                    .trim_start_matches('-')
                    .trim_start_matches(['v', 'h', 'V'])
                    .len()
                    == 1);
        if bare {
            if let Some(value) = words.next() {
                out.push(value);
            }
        }
    }
    out.join(" ")
}

/// The cluster one solana-family command runs on, with its source: its own flags, else the
/// default for its program — unknown when the command changes directory (for `anchor`, and
/// for a relative `-C`) or the variables the CLIs read their config through.
fn command_cluster(
    cmd: &SimpleCommand,
    argv: &Argv,
    program: &str,
    ctx: &Context,
    parsed: &Parsed,
    config: Option<&(Network, String)>,
) -> Cluster {
    let base = (!parsed.cwd_changed).then_some(ctx.project_dir.as_path());
    let explicit = context::explicit_network(argv, base);
    let cluster = cluster_from(explicit, cmd, program, ctx, parsed, config);
    forwarded(beside_variables(cluster, cmd, argv, parsed), parsed, base)
}

/// A local cluster on a line that forwards a local port to a mainnet host
/// ([`context::mainnet_forward`]) reaches that host: it is mainnet.
fn forwarded(cluster: Cluster, parsed: &Parsed, base: Option<&Path>) -> Cluster {
    if cluster.network != Network::Localnet {
        return cluster;
    }
    match context::mainnet_forward(parsed, base) {
        Some(host) => Cluster {
            network: Network::Mainnet,
            source: Source::Forwarded(host),
        },
        None => cluster,
    }
}

/// What each word that is made of unquoted variables may hold: what the line gives them, and what the
/// environment does, since a setting on the line may not be there when the command runs.
fn variable_values(words: &[shell::Word], parsed: &Parsed) -> Vec<Vec<String>> {
    let mut taken = words.iter().filter(|w| w.dynamic && w.splits).peekable();
    if taken.peek().is_none() {
        return Vec::new();
    }
    let lists = shell::lists(parsed);
    let given = |name: &str| {
        let set = lists.iter().find(|(n, _)| n == name);
        let mut values = set.map_or_else(Vec::new, |(_, values)| values.clone());
        values.push(std::env::var(name).unwrap_or_default());
        Some(values)
    };
    taken
        .filter_map(|w| shell::expand_names(&w.text, &given))
        .collect()
}

/// A command's cluster, with those that flags in its variables name (`ARGS="--url m"; solana program
/// deploy x $ARGS`) counted beside it, unless a flag stands that they cannot change.
fn beside_variables(
    mut cluster: Cluster,
    cmd: &SimpleCommand,
    argv: &Argv,
    parsed: &Parsed,
) -> Cluster {
    let words = cmd.words.get(1..).unwrap_or_default();
    let held = variable_values(words, parsed);
    if held.is_empty() || argv.cluster_flag_stands() {
        return cluster;
    }
    // One the line sets where the parser does not look (`A[0]=-um`) may hold any flags.
    let taken = words.iter().filter(|w| w.dynamic && w.splits);
    let mut names = taken.flat_map(|w| context::expanded_names(&w.text));
    if names.any(|name| context::sets_out_of_sight(name, parsed)) {
        cluster.network = context::riskier(cluster.network, Network::Unknown);
    }
    // `ARGS="$ARGS -um"` is no value spelled out.
    let unspelled = parsed
        .assigned_values
        .iter()
        .filter(|value| value.contains('$') && !value.starts_with("$(") && !value.starts_with('`'));
    let values = held.iter().flatten().chain(unspelled);
    cluster.network = values
        .filter_map(|value| context::network_from_flags(&format!("solana x {value}")))
        .fold(cluster.network, context::riskier);
    cluster
}

/// [`command_cluster`] reading the command's flags past long flags the tables do not know
/// ([`context::lenient_explicit_network`]): only for a subcommand the gate does not recognise.
fn lenient_cluster(
    cmd: &SimpleCommand,
    argv: &Argv,
    program: &str,
    ctx: &Context,
    parsed: &Parsed,
    config: Option<&(Network, String)>,
) -> Cluster {
    let base = (!parsed.cwd_changed).then_some(ctx.project_dir.as_path());
    let explicit = context::lenient_explicit_network(argv, base);
    let cluster = cluster_from(explicit, cmd, program, ctx, parsed, config);
    forwarded(beside_variables(cluster, cmd, argv, parsed), parsed, base)
}

/// The cluster the command's flags name (`explicit`), else the default for its program.
fn cluster_from(
    explicit: Option<Network>,
    cmd: &SimpleCommand,
    program: &str,
    ctx: &Context,
    parsed: &Parsed,
    config: Option<&(Network, String)>,
) -> Cluster {
    if let Some(named) = explicit {
        let words = flag_words(cmd);
        let mut network = named;
        if program == "anchor" && named == Network::Localnet && !words.contains("://") {
            // Anchor builds the URL of `localnet` itself.
            let dirs = directories(cmd, parsed, &ctx.project_dir);
            let dirs = dirs.map_or_else(Vec::new, |dirs| dirs.current);
            network = dirs.iter().fold(named, |network, dir| {
                context::riskier(network, context::anchor_localnet(dir))
            });
        }
        return Cluster {
            network,
            source: Source::Flags(words),
        };
    }
    // `anchor` takes its cluster from `Anchor.toml` and only sets `ANCHOR_PROVIDER_URL` for what
    // it runs, and the other CLIs never read it: a literal one naming a test cluster changes no
    // default. Any other value is a config change like the rest.
    let elsewhere = |url: &String| !is_test_cluster(context::classify_url(url));
    let (network, source) = if parsed.provider_urls.iter().any(elsewhere) {
        (Network::Unknown, Source::EnvChanged)
    } else if program == "anchor" {
        let (network, source) = anchor_default(cmd, ctx, parsed);
        match config {
            // Anchor reads Anchor.toml first: the riskier of it and the changed CLI config.
            Some((net, what)) => (
                context::riskier(network, *net),
                Source::ConfigChanged(what.clone()),
            ),
            None => (network, source),
        }
    } else if parsed.env_changed {
        (Network::Unknown, Source::EnvChanged)
    } else if let Some((net, what)) = config {
        (*net, Source::ConfigChanged(what.clone()))
    } else {
        (ctx.network, Source::CliDefault)
    };
    Cluster { network, source }
}

/// The cluster an `anchor` command that names none runs on: the one of the `Anchor.toml` it finds
/// from where the line is by then, as the line leaves that file, else the CLI config's. Anchor reads
/// the first from no variable, so a line that may set one leaves only the second in doubt.
fn anchor_default(cmd: &SimpleCommand, ctx: &Context, parsed: &Parsed) -> (Network, Source) {
    let Some(dirs) = directories(cmd, parsed, &ctx.project_dir) else {
        return (Network::Unknown, Source::CwdChanged);
    };
    if let Some((network, what)) = rewritten_toml(cmd, &dirs.visited, parsed) {
        return (network, Source::TomlChanged(what));
    }
    let of_project = |dir: &PathBuf| context::anchor_network(dir, || Network::Unknown);
    if parsed.cwd_changed {
        let mut networks: Vec<Network> = dirs.current.iter().map(of_project).collect();
        if !dirs.certain || dirs.skippable {
            let projects = dirs.visited.iter();
            networks.extend(projects.filter_map(|dir| context::network_from_anchor_toml(dir)));
        }
        let network = networks.into_iter().reduce(context::riskier);
        return (network.unwrap_or(Network::Unknown), Source::CwdChanged);
    }
    if !parsed.env_changed {
        return (ctx.anchor_network, Source::AnchorDefault);
    }
    match of_project(&ctx.project_dir) {
        Network::Unknown => (Network::Unknown, Source::EnvChanged),
        network => (network, Source::AnchorDefault),
    }
}

/// Where a command may run ([`directories`]).
struct Directories {
    /// The directory the line is in by then, or the ones it may be in.
    current: Vec<PathBuf>,
    /// Every directory the line has been in.
    visited: Vec<PathBuf>,
    /// Every `cd` is in the command's own shell, as far as the parser can tell: none is in a
    /// subshell, which ends with the directory it changed to.
    certain: bool,
    /// A `cd` may not have run (`[ "$X" ] && cd x; …`).
    skippable: bool,
}

/// Most directories followed.
const MAX_DIRECTORIES: usize = 16;

/// Where `cmd` may run, following the `cd`s before it on the line from `start`, but for those of a
/// subshell or a script that has ended by then ([`holds_at`]). `None` when one leads to no directory
/// there is, or something else changes it (`env -C`). A `cd` after it changes nothing for it
/// (`python3 x.py; cd src`). A `cd` to a folder the hook cannot spell out (`cd "$(cat dir.txt)"`), or
/// past the bounds of a walk through links, could lead anywhere: the command is taken to run in each
/// worst folder, the homes, the project and `/`.
///
/// A directory counts where its text folds, as the shell spells it in `$PWD`, and where it physically
/// resolves, as `cd -P`, a shell set to follow links (which a user's startup files may set unseen)
/// and bash's fallback take it, each also without its links ([`cd_readings`]): a later `cd ..` steps
/// back over each, and a program that looks around it (Anchor finding its `Anchor.toml`) starts from
/// each. The stricter verdict counts.
fn directories(cmd: &SimpleCommand, parsed: &Parsed, start: &Path) -> Option<Directories> {
    let mut dirs = Directories {
        current: vec![start.to_path_buf()],
        visited: vec![start.to_path_buf()],
        certain: true,
        skippable: false,
    };
    if !parsed.cwd_changed {
        return Some(dirs);
    }
    let at = position(parsed, cmd);
    let before = parsed.commands.iter().enumerate().take(at);
    let mut moved = false;
    let moves = |c: &SimpleCommand| matches!(c.program().as_str(), "cd" | "pushd" | "popd");
    for (i, c) in before.filter(|(i, c)| moves(c) && holds_at(parsed, *i, at)) {
        // Back to where the shell was before the line, which the line does not say.
        let first = !moved;
        moved = true;
        dirs.skippable |= !parsed.ran_before(i, at);
        dirs.certain &= !c.indirect;
        // An option word is never the directory.
        let mut args = c.words.iter().skip(1);
        let to = args.find(|w| !w.text.starts_with('-') || w.text == "-");
        let back = c.program() == "popd" || to.is_some_and(|to| to.text == "-");
        if back && first {
            return None;
        }
        dirs.current = match to {
            // Back to where the line was.
            _ if c.program() == "popd" => dirs.visited.clone(),
            Some(to) if to.text == "-" => dirs.visited.clone(),
            Some(to) => {
                let from = match dirs.certain {
                    true => &dirs.current,
                    false => &dirs.visited,
                };
                let named: Vec<PathBuf> = from
                    .iter()
                    .filter_map(|dir| context::named_file(&to.text, Some(dir)))
                    .collect();
                let unknown = named.is_empty() && to.text.contains(['$', '`']);
                let joined = named.iter().filter(|dir| crate::localfs::is_dir(dir));
                let mut current: Vec<PathBuf> = Vec::new();
                let mut unplaced = unknown;
                for dir in joined {
                    unplaced |= crate::localfs::landing_of(dir).over_cap;
                    for reading in cd_readings(dir) {
                        if !current.contains(&reading) {
                            current.push(reading);
                        }
                    }
                }
                if unplaced {
                    dirs.certain = false;
                    for worst in worst_folders(start) {
                        if !current.contains(&worst) {
                            current.push(worst);
                        }
                    }
                }
                current
            }
            None => return None,
        };
        for dir in &dirs.current {
            if !dirs.visited.contains(dir) {
                dirs.visited.push(dir.clone());
            }
        }
        if dirs.current.is_empty() || dirs.visited.len() > MAX_DIRECTORIES {
            return None;
        }
    }
    if cmd.canonical && !dirs.certain {
        dirs.current = dirs.visited.clone();
    }
    // Without a `cd` before it, what changed the folder is a `cd` after it or one that has ended;
    // not where `env -C app` may have, or a runner whose folder the parser counts for the Solana
    // tools alone (`pnpm --filter app exec anchor deploy`).
    let spelled = |option: &&str| parsed.source.contains(*option);
    let by_env = cmd.indirect
        && parsed.wrappers.iter().any(|wrapper| wrapper == "env")
        && ["-C", "--chdir"].iter().any(spelled);
    let carried = parsed.streams_of(at).is_some_and(|streams| streams.carried);
    let by_runner = carried && matches!(cmd.program().as_str(), "anchor" | "surfpool");
    let others = !by_env && !by_runner && parsed.commands.iter().any(moves);
    (moved || others).then_some(dirs)
}

/// Whether what the command at `index` changes in its shell still holds where the command at `at`
/// runs: no subshell, substitution or `sh -c` script around the first has ended between them
/// ([`shell::Step::Leave`]). Also where the steps of the line do not say.
fn holds_at(parsed: &Parsed, index: usize, at: usize) -> bool {
    use shell::Step;
    let place = |command: usize| parsed.steps.iter().position(|s| *s == Step::Run(command));
    let (Some(from), Some(to)) = (place(index), place(at)) else {
        return true;
    };
    let mut inside = 0usize;
    parsed.steps.iter().take(to).skip(from).all(|step| {
        match step {
            Step::Enter { .. } => inside += 1,
            Step::Leave if inside == 0 => return false,
            Step::Leave => inside -= 1,
            _ => {}
        }
        true
    })
}

/// Where `cmd` stands among the line's commands; past the last one when it is none of them as written
/// ([`shell::spelled_commands`]).
fn position(parsed: &Parsed, cmd: &SimpleCommand) -> usize {
    let mut commands = parsed.commands.iter();
    let found = commands.position(|c| std::ptr::eq(c, cmd));
    found.unwrap_or(parsed.commands.len())
}

/// Where a `cd` to the folder `dir` may leave the shell, each place once: where its text folds, as
/// the shell's own `cd` folds `..` ([`without_dots`]), and where it physically resolves, a `..`
/// stepping back from where a link leads ([`physically`]); and each without its links, where the
/// system has the process.
fn cd_readings(dir: &Path) -> Vec<PathBuf> {
    let folded = without_dots(dir);
    let real = |path: &Path| crate::localfs::canonicalize(path).ok();
    let readings = [
        Some(folded.clone()),
        real(&folded),
        Some(physically(dir)),
        real(dir),
    ];
    let mut out: Vec<PathBuf> = Vec::new();
    for reading in readings.into_iter().flatten() {
        if !out.contains(&reading) {
            out.push(reading);
        }
    }
    out
}

/// `dir` as `cd -P` follows it: a `..` after a link steps back from where the link leads, a link to
/// what is not there yet from where it points.
fn physically(dir: &Path) -> PathBuf {
    crate::localfs::landing_of(dir)
        .into_place()
        .unwrap_or_else(|| without_dots(dir))
}

/// The folders a command may run in after a `cd` that cannot be placed: the homes, the project the
/// line starts in, and `/`.
fn worst_folders(start: &Path) -> Vec<PathBuf> {
    let mut out = crate::gates::targets::session_homes();
    out.push(start.to_path_buf());
    out.push(PathBuf::from("/"));
    out
}

/// `dir` without its `.` and `..` parts, the way a shell's own `cd` follows them (as text).
fn without_dots(dir: &Path) -> PathBuf {
    let mut plain = PathBuf::new();
    for part in dir.components() {
        match part {
            Component::ParentDir => {
                plain.pop();
            }
            Component::CurDir => {}
            part => plain.push(part),
        }
    }
    plain
}

/// Programs that print what they make of a file, unless told to edit it in place.
const EDITORS: &[&str] = &["sed", "gsed", "perl", "ruby", "awk"];

/// Programs that remove, move away or rewrite each file they name.
const REPLACERS: &[&str] = &[
    "mv", "rm", "unlink", "patch", "ed", "ex", "truncate", "sponge",
];

/// Whether a git command (`texts[0]` is `git`) gives the files it names another content: `checkout`,
/// `restore`, `reset`, `switch`, `stash`, `apply`, `mv`, `rm`.
fn restores_files(texts: &[&str]) -> bool {
    let mut words = texts.iter().skip(1);
    while let Some(word) = words.next() {
        if !word.starts_with('-') {
            return matches!(
                *word,
                "checkout" | "restore" | "reset" | "switch" | "stash" | "apply" | "mv" | "rm"
            );
        }
        if super::gitguard::git_optarg(word) {
            words.next();
        }
    }
    false
}

/// Whether an in-place edit (`texts[0]` is the editor) can only leave a test cluster where it
/// writes: its one substitution's replacement is the cluster's name and what stands around it
/// (`s/localnet/devnet/`, `s/cluster = .*/cluster = "devnet"/`). What it does not touch is read from
/// the file.
fn leaves_test_cluster(program: &str, texts: &[&str]) -> bool {
    let Some(script) = edit_script(program, texts) else {
        return false;
    };
    let script = script.to_ascii_lowercase();
    let delimiter = script.chars().nth(1).unwrap_or('/');
    let parts: Vec<&str> = script[1 + delimiter.len_utf8()..]
        .split(delimiter)
        .collect();
    let [_, replacement, flags] = parts.as_slice() else {
        return false;
    };
    if !flags
        .chars()
        .all(|c| c == 'g' || c == 'i' || c.is_ascii_digit())
    {
        return false;
    }
    let backref = |t: &str| {
        t.strip_prefix('\\')
            .is_some_and(|d| d.len() == 1 && d.chars().all(|c| c.is_ascii_digit()))
    };
    let mut name = *replacement;
    if name.get(..2).is_some_and(backref) {
        name = name.get(2..).unwrap_or_default();
    }
    let end = name.len().saturating_sub(2);
    if name.get(end..).is_some_and(backref) {
        name = name.get(..end).unwrap_or_default();
    }
    if let Some(rest) = name.strip_prefix("cluster") {
        name = rest
            .trim_start()
            .strip_prefix('=')
            .map_or(name, str::trim_start);
    }
    let name = name.trim_matches(['"', '\'']);
    matches!(name, "devnet" | "testnet" | "localnet")
}

/// Whether `word` reads as a substitution (`s/a/b/`, `s|a|b|`).
fn substitution(word: &str) -> bool {
    let mut chars = word.chars();
    chars.next() == Some('s')
        && chars
            .next()
            .is_some_and(|d| !d.is_ascii_alphanumeric() && !matches!(d, ' ' | '\\'))
}

/// The one script the in-place edit `texts` (`texts[0]` is `program`) runs, when the line spells
/// exactly one out: sed's `-e` value or first operand, perl's `-e` value. `None` for more than one,
/// a script file (`-f`, perl's program file), a module (`-M`), or a line where more than one word
/// reads as a substitution: BSD sed takes the word after `-i` as a suffix, GNU sed as the script.
fn edit_script<'a>(program: &str, texts: &[&'a str]) -> Option<&'a str> {
    if texts.iter().skip(1).filter(|w| substitution(w)).count() != 1 {
        return None;
    }
    let sed = matches!(program, "sed" | "gsed");
    if !sed && program != "perl" {
        return None;
    }
    let mut scripts: Vec<&str> = Vec::new();
    let mut operands: Vec<&str> = Vec::new();
    let mut words = texts.iter().skip(1).copied();
    while let Some(word) = words.next() {
        if word == "--" {
            operands.extend(words.by_ref());
            break;
        }
        if !word.starts_with('-') || word == "-" {
            operands.push(word);
            continue;
        }
        if let Some(long) = word.strip_prefix("--") {
            let (name, value) = long
                .split_once('=')
                .map_or((long, None), |(n, v)| (n, Some(v)));
            let names = |full: &str| name.len() >= 2 && full.starts_with(name);
            match () {
                _ if !sed => return None,
                _ if names("expression") => scripts.push(value.or_else(|| words.next())?),
                _ if names("file") => return None,
                _ if names("line-length") && value.is_none() => {
                    words.next();
                }
                _ => {}
            }
            continue;
        }
        let flags = word.get(1..).unwrap_or_default();
        for (at, flag) in flags.char_indices() {
            let rest = flags.get(at + flag.len_utf8()..).unwrap_or_default();
            match flag {
                'e' | 'E' if flag == 'e' || !sed => {
                    scripts.push(if rest.is_empty() { words.next()? } else { rest });
                    break;
                }
                'f' if sed => return None,
                'M' | 'm' | 'x' if !sed => return None,
                // `-i[SUFFIX]`; BSD sed's `-i ''` or `-i .bak` gives it as the next word.
                'i' | 'I' => {
                    if sed && rest.is_empty() && flag == 'i' {
                        let mut ahead = words.clone();
                        if ahead
                            .next()
                            .is_some_and(|n| n.is_empty() || n.starts_with('.'))
                        {
                            words.next();
                        }
                    } else if rest.is_empty() && flag == 'I' {
                        words.next();
                    }
                    break;
                }
                'l' if sed => {
                    if rest.is_empty() {
                        words.next();
                    }
                    break;
                }
                '0' | 'l' | 'F' | 'C' | 'd' | 'D' if !sed => break,
                _ => {}
            }
        }
    }
    if scripts.is_empty() {
        if !sed {
            return None;
        }
        scripts.extend(operands.first());
    }
    match scripts.as_slice() {
        [one] if substitution(one) => Some(one),
        _ => None,
    }
}

/// The cluster the commands before `cmd` give `Anchor.toml`, and the program that does: the cluster
/// of the file copied over it, mainnet when one that may edit it names mainnet, unknown when the line
/// does not spell the new content out. `None` when none of them changes its cluster.
fn rewritten_toml(
    cmd: &SimpleCommand,
    dirs: &[PathBuf],
    parsed: &Parsed,
) -> Option<(Network, String)> {
    // The file a word names, also through a variable the line sets (`F=Anchor.toml; … $F`).
    let given = shell::lists(parsed);
    let lookup = |name: &str| {
        given
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    };
    let is_toml = |w: &shell::Word| {
        let named = |text: &str| shell::base_name(text) == "anchor.toml";
        named(&w.text)
            || w.dynamic
                && shell::expand_names(&w.text, &lookup).is_some_and(|v| v.iter().any(|t| named(t)))
    };
    // Code in another language that names the file and mainnet.
    let makes_mainnet = |code: &str| {
        let code = code.to_ascii_lowercase();
        code.contains("anchor.toml") && code.contains("mainnet")
    };
    // What the file is when it is made of `files`.
    let made_of = |files: &[shell::Word]| {
        let networks = files.iter().filter(|w| !w.text.starts_with('-')).map(|w| {
            dirs.iter()
                .filter_map(|dir| context::named_file(&w.text, Some(dir)))
                .find(|file| crate::localfs::is_file(file))
                .and_then(|file| context::anchor_toml_file_network(&file))
                .unwrap_or(Network::Unknown)
        });
        networks
            .reduce(context::riskier)
            .unwrap_or(Network::Unknown)
    };
    let change = |(i, c): (usize, &SimpleCommand)| {
        let program = c.program();
        let args = c.words.get(1..).unwrap_or_default();
        let redirected = parsed.streams_of(i).is_some_and(|streams| {
            let mut onto = streams.redirections.iter().filter(|r| r.op.contains('>'));
            onto.any(|r| r.target.as_ref().is_some_and(is_toml))
        });
        let network = match (program.as_str(), args) {
            ("cat", files) if redirected => made_of(files),
            _ if redirected => Network::Unknown,
            ("tee", files) if files.iter().any(is_toml) => Network::Unknown,
            ("cp" | "mv" | "ln" | "install", [files @ .., to])
                if is_toml(to) || (to.text == "." && files.iter().any(is_toml)) =>
            {
                made_of(files)
            }
            (program, words)
                if shell::is_interpreter(program)
                    && (words.iter().any(|w| makes_mainnet(&w.text))
                        || parsed.stdin_code.iter().any(|code| makes_mainnet(code))) =>
            {
                Network::Mainnet
            }
            (program, words) if words.iter().any(is_toml) => {
                let texts: Vec<&str> = c.words.iter().map(|w| w.text.as_str()).collect();
                let edits = super::creddump::edits_in_place(program, &texts);
                let mut words = words.iter();
                if WRITE_NOTHING.contains(&program) || (EDITORS.contains(&program) && !edits) {
                    return None;
                } else if words.any(|w| w.text.to_ascii_lowercase().contains("mainnet")) {
                    Network::Mainnet
                } else if (edits && !leaves_test_cluster(program, &texts))
                    || (program == "git" && restores_files(&texts))
                    || REPLACERS.contains(&program)
                {
                    Network::Unknown
                } else {
                    return None;
                }
            }
            _ => return None,
        };
        Some((network, program))
    };
    let at = position(parsed, cmd);
    let mut changed: Option<(Network, String)> = None;
    for (i, c) in parsed.commands.iter().enumerate().take(at) {
        let Some((mut network, program)) = change((i, c)) else {
            continue;
        };
        if !parsed.ran_before(i, at) {
            // The file may have stayed as it is.
            let projects = dirs.iter();
            let now = projects.filter_map(|dir| context::network_from_anchor_toml(dir));
            let now = changed.iter().map(|(network, _)| *network).chain(now);
            network = now.fold(network, context::riskier);
        }
        changed = Some((network, program));
    }
    changed
}

/// The cluster the CLI config names by the time `cmd`, the line's command `at`, runs, and what changed it
/// last: what the last of the `changes` that has surely run leaves, or what any after it may. Changes to test
/// clusters in every branch of an `if` with an `else` count as one that has surely run.
fn changed_config(
    changes: &[(usize, (Network, String))],
    at: usize,
    cmd: &SimpleCommand,
    parsed: &Parsed,
    ctx: &Context,
) -> Option<(Network, String)> {
    let sure = changes
        .iter()
        .rposition(|(change, _)| parsed.ran_before(*change, at));
    let branches = (sure.map_or(0, |s| s + 1)..changes.len())
        .rev()
        .find(|&from| {
            let left = changes.get(from..).unwrap_or_default();
            let commands: Vec<usize> = left.iter().map(|(change, _)| *change).collect();
            left.iter()
                .all(|(_, (network, _))| is_test_cluster(*network))
                && parsed.one_ran_before(&commands, at)
        });
    let sure = branches.or(sure);
    let left = changes.get(sure.unwrap_or_default()..)?;
    let (_, (_, what)) = left.last()?;
    // `anchor` falls back on the config when its project names no cluster, which counts by itself.
    let unchanged = (sure.is_none() && cmd.program() != "anchor").then_some(ctx.network);
    let networks = left.iter().map(|(_, (network, _))| *network);
    let network = networks.chain(unchanged).reduce(context::riskier)?;
    Some((network, what.clone()))
}

/// The cluster a `solana config set` leaves for later commands: its `--url`/`-u` value, or
/// unknown when the value cannot be read. `None` when `cmd` sets no URL.
fn config_set(cmd: &SimpleCommand) -> Option<(Network, String)> {
    if cmd.program() != "solana" {
        return None;
    }
    let argv = Argv::from_shell(&cmd.words);
    let positional = |i: usize| argv.positionals.get(i).map(|w| w.to_ascii_lowercase());
    if !positional(0).as_deref().is_some_and(is_solana_config)
        || positional(1).as_deref() != Some("set")
    {
        return None;
    }
    let sets_url = argv.has_flag("--url") || argv.has_flag("--config");
    if !sets_url && argv.uncertain_from.is_none() {
        return None;
    }
    let net = if argv.has_flag("--config") {
        Network::Unknown
    } else {
        argv.network().unwrap_or(Network::Unknown)
    };
    Some((net, "solana config set".to_string()))
}

/// A command that may change a solana CLI config file: it names the file, or code it runs does, and it
/// is no plain read ([`only_reads`]). Later commands' default cluster is unknown.
fn config_write(
    command: &str,
    cmd: &SimpleCommand,
    parsed: &Parsed,
    cd_dirs: Option<&[String]>,
    start: &Path,
) -> Option<(Network, String)> {
    // After a `cd` into a `solana/cli` directory, as the line spells it or where a link in it leads
    // ([`directories`]), or into one the gate cannot place, a relative `config.yml` may be the CLI
    // config.
    let cli = |dir: &str| dir.replace('\\', "/").contains("solana/cli");
    let linked = || {
        let dirs = directories(cmd, parsed, start);
        let mut visited = dirs.iter().flat_map(|dirs| dirs.visited.iter().skip(1));
        visited.any(|dir| cli(&dir.to_string_lossy().to_ascii_lowercase()))
    };
    let in_cli_dir = std::cell::OnceCell::new();
    let in_cli_dir = || {
        *in_cli_dir.get_or_init(|| match cd_dirs {
            None => true,
            Some(dirs) => dirs.iter().any(|d| cli(d)) || (!dirs.is_empty() && linked()),
        })
    };
    let names_config = |t: &str| {
        let t = t.to_ascii_lowercase();
        t.contains("config/solana/cli")
            || t.ends_with("solana/cli/")
            || t.ends_with("cli/config.yml")
            || (!t.starts_with(['/', '~', '$']) && t.ends_with("config.yml") && in_cli_dir())
    };
    // Code may put the path together: `Path.home() / ".config" / "solana" / "cli" / "config.yml"`.
    let holds_config = |t: &str| {
        let t = t.to_ascii_lowercase();
        let joined = || t.contains("\"cli\"") || t.contains("'cli'");
        t.contains("solana/cli/")
            || t.contains("cli/config.yml")
            || (t.contains("config.yml") && (joined() || in_cli_dir()))
    };
    let program = cmd.program();
    let args = cmd.words.get(1..).unwrap_or_default();
    let in_variable = || {
        let given = shell::lists(parsed)
            .into_iter()
            .flat_map(|(_, values)| values);
        given
            .chain(parsed.assigned_values.iter().cloned())
            .any(|v| names_config(&v))
    };
    let by_words = || {
        let named = args.iter().any(|w| names_config(&w.text));
        (named || (args.iter().any(|w| w.dynamic) && in_variable())) && !only_reads(cmd)
    };
    let by_code = || {
        let code = args.iter().map(|w| &w.text).chain(&parsed.stdin_code);
        shell::interpreter_at(&cmd.words).is_some() && code.into_iter().any(|c| holds_config(c))
    };
    // Its own redirects: one that names the config, or one spelled with an expansion on a line that names it.
    // Without them, the line.
    let by_redirect = cmd.writes_file
        && match parsed.streams_of(position(parsed, cmd)) {
            Some(streams) => streams
                .redirections
                .iter()
                .filter(|redirect| redirect.op.contains('>'))
                .filter_map(|redirect| redirect.target.as_ref())
                .any(|target| {
                    names_config(&target.text) || (target.dynamic && holds_config(command))
                }),
            None => holds_config(command),
        };
    (by_redirect || by_words() || by_code())
        .then(|| (Network::Unknown, format!("{program} onto the CLI config")))
}

/// Outside Claude Code's sandbox ([`TierContext::outside`](crate::policy::tier::TierContext)), where it may
/// write any file, a program the gate does not know may rewrite the CLI config under whatever name: what
/// reads it later reads a cluster that cannot be told. Inside, the line cannot reach mainnet, and the next
/// call reads the config again.
fn written_outside(cmd: &SimpleCommand, policy: &Policy) -> Option<(Network, String)> {
    let known = !cmd.writes_file && only_reads(cmd);
    (policy.runtime.outside && !known).then(|| {
        (
            Network::Unknown,
            format!("{} outside the sandbox", cmd.program()),
        )
    })
}

/// Whether `cmd` leaves the files it names as they are: it prints them, or something about them.
fn only_reads(cmd: &SimpleCommand) -> bool {
    const LOOK: &[&str] = &[
        "[[", "basename", "bat", "cmp", "declare", "diff", "dirname", "du", "egrep", "fgrep",
        "file", "less", "local", "md5", "md5sum", "more", "nl", "readlink", "readonly", "realpath",
        "shasum", "stat", "typeset",
    ];
    let program = cmd.program();
    let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
    let any = |found: &[&str]| {
        words
            .iter()
            .skip(1)
            .any(|w| found.iter().any(|f| w.contains(f)))
    };
    match program.as_str() {
        "awk" => !any(&[">", "|", "system"]) && !words.iter().any(|w| ["-i", "-f"].contains(w)),
        "find" => !any(&["-exec", "-ok", "-delete", "-fprint", "-fls"]),
        "sed" | "gsed" => !super::creddump::edits_in_place(&program, &words) && !any(&["w "]),
        "yq" => {
            let cluster = |w: &&str| w.starts_with('-') && !w.starts_with("--") && w.contains('i');
            !words.iter().any(cluster) && !any(&["--in"])
        }
        p => WRITE_NOTHING.contains(&p) || LOOK.contains(&p),
    }
}

/// Record a `cd`/`pushd` target (lowercased text) in `dirs`; one the gate cannot read (none,
/// `-`, an expansion) or a `popd` makes the set unknown (`None`). Where a link in it leads is
/// [`directories`]' reading ([`config_write`] takes both).
fn track_cd(cmd: &SimpleCommand, dirs: &mut Option<Vec<String>>) {
    let program = cmd.program();
    if program == "popd" {
        *dirs = None;
        return;
    }
    if program != "cd" && program != "pushd" {
        return;
    }
    let target = cmd.words.iter().skip(1).find(|w| !w.text.starts_with('-'));
    match (target, dirs.as_mut()) {
        (Some(w), Some(list)) if !w.dynamic && !w.splits => {
            list.push(w.text.to_ascii_lowercase());
        }
        _ => *dirs = None,
    }
}

/// The script of an `eval` or `sh|bash|… -c` whose text holds an expansion (the parser leaves
/// it opaque): `eval "$S program close …"`, `bash -c "$(…) program close …"`.
pub(crate) fn dynamic_script(cmd: &SimpleCommand) -> Option<String> {
    let program = cmd.program();
    let args = cmd.words.get(1..).unwrap_or_default();
    if program == "eval" {
        return args.iter().any(|w| w.dynamic).then(|| {
            args.iter()
                .map(|w| w.text.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        });
    }
    let script = shell::c_script(&program, args)?;
    script.dynamic.then(|| script.text.clone())
}

/// The command `find … -exec|-execdir|-ok|-okdir {} …` runs when its program word is the
/// found file (`{}`): whatever the name test matched.
fn find_exec(cmd: &SimpleCommand) -> Option<SimpleCommand> {
    if cmd.program() != "find" {
        return None;
    }
    let at = cmd
        .words
        .iter()
        .position(|w| matches!(w.text.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir"))?;
    let rest = cmd.words.get(at + 1..)?;
    if !rest.first().is_some_and(|w| w.text.contains("{}")) {
        return None;
    }
    let words: Vec<shell::Word> = rest
        .iter()
        .take_while(|w| !matches!(w.text.as_str(), ";" | "\\;" | "+"))
        .cloned()
        .collect();
    Some(SimpleCommand {
        words,
        indirect: true,
        writes_file: false,
        canonical: false,
    })
}

/// A command the parser could not open: a dynamic `eval`/`-c` script, re-parsed with its
/// expansions as dynamic words and decided like the unwrapped form; or a `find -exec {}`,
/// decided as an expansion program. `None` for neither, or when the script decides nothing.
fn hidden_decision(
    command: &str,
    cmd: &SimpleCommand,
    parsed: &Parsed,
    ctx: &Context,
    policy: &Policy,
    depth: usize,
) -> Option<(Decision, GateMeta)> {
    let tier = policy.tier();
    if let Some(script) = dynamic_script(cmd) {
        if depth >= MAX_HIDDEN_DEPTH || over_work_cap(&script) {
            return Some(unreadable_at(ask_too_deep(), tier));
        }
        let mut inner = context::parse_line(&script, command);
        inner.nested = true;
        inner.cwd_changed |= parsed.cwd_changed;
        inner.env_changed |= parsed.env_changed;
        // The script runs behind a wrapper: no ask in it gives way in a headless run.
        let policy = &strict(policy);
        let (decision, meta) = decide_parsed_at(command, &inner, ctx, policy, depth + 1);
        return (decision != Decision::Defer).then_some((decision, meta));
    }
    let exec = find_exec(cmd)?;
    dynamic_decision(command, &exec, parsed, ctx, policy, &["{}".to_string()])
}

/// The cluster a gated command was judged on, for ranking ask reasons (Unknown for a command
/// whose program is not a family one).
fn segment_network(
    cmd: &SimpleCommand,
    parsed: &Parsed,
    ctx: &Context,
    config: Option<&(Network, String)>,
) -> Network {
    if !cmd.is_family() {
        return Network::Unknown;
    }
    let argv = Argv::from_shell(&cmd.words);
    command_cluster(cmd, &argv, &cmd.program(), ctx, parsed, config).network
}

/// One ask of a joined command: its risk (hard guard, cluster) and a description naming the
/// cluster and the command.
fn ask_component(
    reason: &str,
    meta: &GateMeta,
    network: Network,
    cmd: &SimpleCommand,
) -> (u8, String) {
    let cluster_risk: u8 = match network {
        Network::Mainnet => 3,
        Network::Unknown => 2,
        Network::Devnet | Network::Testnet | Network::Localnet => 0,
    };
    let counterparty = matches!(
        meta.scope,
        Scope::Transfer | Scope::Deploy | Scope::Authority | Scope::Destructive
    );
    let risk = cluster_risk
        .saturating_mul(4)
        .saturating_add(u8::from(counterparty).saturating_mul(2))
        .saturating_add(u8::from(meta.hard_guard));
    let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
    let shown = echo(&words.join(" "));
    let what = reason.trim_end_matches(" — approve to proceed");
    (
        risk,
        format!("{what} (on {}: `{shown}`)", cluster_label(network)),
    )
}

/// The reason for an ask joined from several commands: the riskiest first.
fn joined_reason(mut asks: Vec<(u8, String)>) -> String {
    asks.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut parts = asks.into_iter().map(|(_, d)| d);
    let first = parts.next().unwrap_or_default();
    let rest: Vec<String> = parts.collect();
    if rest.is_empty() {
        format!("{first} — approve to proceed")
    } else {
        format!(
            "Several gated actions in one call (no grant covers them together). Riskiest: \
             {first}; also: {} — approve to proceed",
            rest.join("; ")
        )
    }
}

/// Class U rows the shared list does not spell but this gate also treats as Class U (same
/// argv grammar): `--final` on the other deploy commands. `anchor legacy-idl …` is read as
/// `anchor idl …`.
const EXTRA_IRREVERSIBLE: &[&[&str]] = &[
    &["anchor", "upgrade", "[--final]"],
    &["anchor", "migrate", "[--final]"],
];

/// The Class U row `program` + `argv` matches, written out (`solana program deploy --final`);
/// `None` when none does. Positional words are matched as parsed, even past an uncertain
/// position: a literal Class U spelling is judged as one.
fn irreversible_match(
    program: &str,
    argv: &Argv,
) -> Result<Option<String>, lists::ListsUnavailable> {
    let mut tokens: Vec<String> = Vec::with_capacity(argv.positionals.len() + 1);
    tokens.push(program.to_ascii_lowercase());
    tokens.extend(argv.positionals.iter().map(|w| w.to_ascii_lowercase()));
    if program == "anchor" && tokens.get(1).is_some_and(|t| t == "legacy-idl") {
        tokens[1] = "idl".to_string();
    }
    let rows = lists::irreversible()?;
    let listed = rows
        .iter()
        .filter(|v| v.cluster == VerbCluster::Net)
        .map(|v: &&Verb| v.argv.iter().map(String::as_str).collect::<Vec<_>>());
    let built_in = EXTRA_IRREVERSIBLE.iter().map(|r| r.to_vec());
    Ok(listed
        .chain(built_in)
        .find(|row| row_matches(row, &tokens, |f| argv.has_flag(f)))
        .map(|row| describe_row(&row, &tokens)))
}

/// Whether `row` (literals, `*`, `[--flag]`) matches `tokens` (program + positionals) and
/// the flags `has_flag` reports.
fn row_matches(row: &[&str], tokens: &[String], has_flag: impl Fn(&str) -> bool) -> bool {
    let mut at = 0usize;
    for part in row {
        if let Some(flag) = part.strip_prefix('[').and_then(|p| p.strip_suffix(']')) {
            if !has_flag(flag) {
                return false;
            }
            continue;
        }
        let Some(token) = tokens.get(at) else {
            return false;
        };
        if *part != "*" && !token.eq_ignore_ascii_case(part) {
            return false;
        }
        at = match at.checked_add(1) {
            Some(next) => next,
            None => return false,
        };
    }
    true
}

/// A matched row as words: `*` replaced by the command's word, brackets dropped.
fn describe_row(row: &[&str], tokens: &[String]) -> String {
    let mut at = 0usize;
    let mut out: Vec<&str> = Vec::with_capacity(row.len());
    for part in row {
        if let Some(flag) = part.strip_prefix('[').and_then(|p| p.strip_suffix(']')) {
            out.push(flag);
            continue;
        }
        out.push(if *part == "*" {
            tokens.get(at).map_or("*", String::as_str)
        } else {
            part
        });
        at = at.saturating_add(1);
    }
    out.join(" ")
}

/// The cluster a command runs on whatever the commands before it on the line do: unknown when
/// they may write the file it is read from ([`cluster_file_in_doubt`]), and after a `solana config
/// set`, which may fail, the riskier of the one it sets and the one the config named before.
fn settled_network(
    cmd: &SimpleCommand,
    argv: &Argv,
    cluster: &Cluster,
    ctx: &Context,
    parsed: &Parsed,
) -> Network {
    if cluster_file_in_doubt(cmd, argv, cluster, parsed) {
        return Network::Unknown;
    }
    let before = match cluster.source {
        Source::ConfigChanged(_) if cmd.program() == "anchor" => ctx.anchor_network,
        Source::ConfigChanged(_) => ctx.network,
        _ => return cluster.network,
    };
    context::riskier(cluster.network, before)
}

/// Programs that change no file's content: they print, filter or wait, or set up the shell.
const WRITE_NOTHING: &[&str] = &[
    "echo", "printf", "true", ":", "cat", "head", "tail", "grep", "rg", "cut", "tr", "wc", "jq",
    "ls", "pwd", "sleep", "date", "test", "[", "which", "type", "set", "export", "unset", "wait",
    "mkdir", "cd", "pushd", "popd",
];

/// Whether the file a command takes its cluster from, `Anchor.toml` or a `-C` file, may be another
/// one by the time it runs: the gate reads it before the line starts, and something other than a
/// solana CLI or [`WRITE_NOTHING`] runs first, or writes a file.
fn cluster_file_in_doubt(
    cmd: &SimpleCommand,
    argv: &Argv,
    cluster: &Cluster,
    parsed: &Parsed,
) -> bool {
    let from_file = match cluster.source {
        Source::AnchorDefault | Source::CwdChanged | Source::TomlChanged(_) => true,
        Source::Flags(_) => argv.has_flag("--config"),
        _ => false,
    };
    let may_write = |c: &SimpleCommand| {
        c.writes_file || !(c.is_family() || WRITE_NOTHING.contains(&c.program().as_str()))
    };
    let mut before = parsed.commands.iter().take(position(parsed, cmd));
    from_file && (parsed.nested || before.any(may_write))
}

/// Whether what the Class U `row` destroys on `network` is made again for free: on a test cluster
/// tokens, a token account, a mint or its authority (every `spl-token` row), and on localnet, where
/// the ledger starts over, also a program made immutable. A close by address, an IDL's and a vote
/// account are not among them, nor is a row whose words may be another flag's value.
fn made_again_for_free(row: &str, argv: &Argv, network: Network) -> bool {
    let mut words = row.split(' ');
    let program = words.next();
    let positionals = words.filter(|w| !w.starts_with("--")).count();
    if argv.uncertain_from.is_some_and(|from| from < positionals) {
        return false;
    }
    let immutable = || row.ends_with(" --final") || row == "solana program-v4 finalize";
    match network {
        Network::Devnet | Network::Testnet => program == Some("spl-token"),
        Network::Localnet => program == Some("spl-token") || immutable(),
        Network::Mainnet | Network::Unknown => false,
    }
}

/// Whether a Class C ask costs nothing on a test cluster: an authority change, `spl-token gc`
/// (it closes empty token accounts, less than the `spl-token close` of
/// [`made_again_for_free`]), and [`closes_only_buffers`] unless `--recipient` sends the lamports
/// elsewhere.
fn hands_over_or_cleans_up(program: &str, argv: &Argv, meta: &GateMeta) -> bool {
    match meta.scope {
        Scope::Authority => true,
        Scope::Destructive => {
            program == "spl-token"
                || (closes_only_buffers(program, argv) && !argv.has_flag("--recipient"))
        }
        _ => false,
    }
}

/// Whether the command is `solana program close --buffers` with no address: it closes every
/// buffer of the authority and returns their lamports, and never a program. With an address the
/// argv cannot tell a program from a buffer, and `anchor program close` has no such flag (without
/// an address it closes the workspace's program).
fn closes_only_buffers(program: &str, argv: &Argv) -> bool {
    program == "solana"
        && argv.uncertain_from.is_none()
        && argv.has_flag("--buffers")
        && matches!(argv.positionals.as_slice(), [group, action]
            if group.eq_ignore_ascii_case("program") && action.eq_ignore_ascii_case("close"))
}

/// Longest command echoed in a reason.
const MAX_ECHO_CHARS: usize = 400;

/// `command` for a reason: whole, or its first [`MAX_ECHO_CHARS`] characters and `…`.
fn echo(command: &str) -> String {
    let command = command.trim();
    match command.char_indices().nth(MAX_ECHO_CHARS) {
        Some((cut, _)) => format!("{}…", &command[..cut]),
        None => command.to_string(),
    }
}

/// How a reason names a cluster.
fn cluster_label(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "mainnet",
        Network::Devnet => "devnet",
        Network::Testnet => "testnet",
        Network::Localnet => "localnet",
        Network::Unknown => "an unidentified cluster",
    }
}

/// The Class U decision for `row` on `cluster`: a hard-guard ask on a positively identified
/// localnet, devnet or testnet below High, a deny everywhere else. Never granted: the meta is a
/// hard guard, and the deny echoes `command` for the user to run themselves.
fn class_u(
    row: &str,
    cluster: &Cluster,
    command: &str,
    ctx: &Context,
    tier: Tier,
) -> (Decision, GateMeta) {
    let scope = if ["authority", "authorize"].iter().any(|w| row.contains(w)) {
        Scope::Authority
    } else if ["deploy", "upgrade", "write-buffer", "finalize", "--final"]
        .iter()
        .any(|w| row.contains(w))
    {
        Scope::Deploy
    } else {
        Scope::Destructive
    };
    let mut meta = GateMeta::new(scope, true);
    meta.program = row.split(' ').next().map(str::to_string);
    let net = cluster_label(cluster.network);
    let source = cluster.source.describe(ctx);
    let decision = match cluster.network {
        Network::Localnet | Network::Devnet | Network::Testnet if tier == Tier::High => {
            Decision::Deny {
                reason: format!(
                    "Irreversible on-chain action `{row}` on {net} (cluster from {source}): it \
                     destroys the capability even for its owner, and tier high refuses that on \
                     a test cluster too. Run it yourself outside the agent if you intend it: \
                     `{}`",
                    echo(command)
                ),
            }
        }
        Network::Localnet | Network::Devnet | Network::Testnet => Decision::Ask {
            reason: format!(
                "Irreversible on-chain action `{row}` on {net} (cluster from {source}): it \
                 destroys the capability even for its owner — approve to proceed (no grant \
                 covers it)"
            ),
        },
        Network::Mainnet | Network::Unknown => Decision::Deny {
            reason: format!(
                "Irreversible on-chain action `{row}` on {net} (cluster from {source}): it \
                 destroys the capability even for its owner and runs through the agent only \
                 on a positively identified localnet, devnet or testnet. Run it yourself outside the \
                 agent if you intend it: `{}`",
                echo(command)
            ),
        },
    };
    (decision, meta)
}

/// Class C at High: on mainnet or an unidentified cluster, an ask for a transfer,
/// deploy, authority change or close is a deny, whatever grant exists. Other tiers keep it.
fn class_c_at(
    decision: Decision,
    meta: &GateMeta,
    cluster: &Cluster,
    command: &str,
    ctx: &Context,
    tier: Tier,
) -> Decision {
    let counterparty = matches!(
        meta.scope,
        Scope::Transfer | Scope::Deploy | Scope::Authority | Scope::Destructive
    );
    let risky = matches!(cluster.network, Network::Mainnet | Network::Unknown);
    match decision {
        Decision::Ask { reason } if tier == Tier::High && counterparty && risky => Decision::Deny {
            reason: format!(
                "{} — denied at tier high: a counterparty action on {} (cluster \
                     from {}). Run it yourself outside the agent if you intend it: `{}`",
                reason.trim_end_matches(" — approve to proceed"),
                cluster_label(cluster.network),
                cluster.source.describe(ctx),
                echo(command)
            ),
        },
        other => other,
    }
}

/// The tiers that refuse a `solana transfer` (or `pay`) on mainnet or an unidentified cluster,
/// whatever its amount, grant or escape (`CONFIRM_MAINNET`). Off is not listed: the hooks are off
/// there; High denies every Class C action there anyway ([`class_c_at`]).
pub const MAINNET_SOL_TRANSFER_REFUSED_AT: &[Tier] = &[Tier::Relaxed, Tier::Medium, Tier::High];

/// Whether [`MAINNET_SOL_TRANSFER_REFUSED_AT`] refuses this command: a SOL transfer on mainnet or
/// an unidentified cluster, which may be mainnet (a private RPC's URL names none), at those tiers.
fn refuses_sol_transfer(program: &str, argv: &Argv, cluster: &Cluster, tier: Tier) -> bool {
    let transfer = program == "solana" && matches!(verb(argv, 0).as_str(), "transfer" | "pay");
    let risky = matches!(cluster.network, Network::Mainnet | Network::Unknown);
    transfer && risky && MAINNET_SOL_TRANSFER_REFUSED_AT.contains(&tier)
}

/// The deny of a transfer [`refuses_sol_transfer`] refuses, whatever ask, grant or escape it had
/// (a deny it already had keeps its reason).
fn refused_sol_transfer(
    decision: Decision,
    cluster: &Cluster,
    command: &str,
    ctx: &Context,
    tier: Tier,
) -> Decision {
    match decision {
        deny @ Decision::Deny { .. } => deny,
        Decision::Ask { .. } | Decision::Allow | Decision::Defer => {
            let test_cluster = match cluster.network {
                Network::Unknown => {
                    " If it is a test cluster, name it on the command, for example with \
                     `--url devnet`, `--url testnet` or `--url localhost`: an RPC URL the gate \
                     does not recognise counts as an unidentified cluster."
                }
                _ => "",
            };
            Decision::Deny {
                reason: format!(
                    "SOL transfer on {} (cluster from {}): refused at tier {}. Run it yourself \
                     outside the agent if you intend it: `{}`.{test_cluster}",
                    cluster_label(cluster.network),
                    cluster.source.describe(ctx),
                    tier.label(),
                    echo(command)
                ),
            }
        }
    }
}

/// At High, an on-chain write on a positively identified localnet, devnet or testnet asks: a
/// deploy, upgrade or buffer write, a transfer, an authority change or a close. Below High these
/// keep their cluster rules (no opinion for a deploy, an allow within the caps).
fn test_cluster_write_at(
    decision: Decision,
    program: &str,
    argv: &Argv,
    meta: &GateMeta,
    cluster: &Cluster,
    ctx: &Context,
    tier: Tier,
) -> Decision {
    // `anchor test` deploys to the cluster and runs its tests there, but on localnet it starts a
    // validator of its own.
    let tests_on_cluster = program == "anchor"
        && matches!(verb(argv, 0).as_str(), "test" | "t")
        && matches!(cluster.network, Network::Devnet | Network::Testnet);
    let write = tests_on_cluster
        || matches!(
            meta.scope,
            Scope::Transfer | Scope::Deploy | Scope::Authority | Scope::Destructive
        );
    let quiet = matches!(decision, Decision::Allow | Decision::Defer);
    if tier != Tier::High || !write || !quiet || !is_test_cluster(cluster.network) {
        return decision;
    }
    let what = [verb(argv, 0), verb(argv, 1)];
    let what = match what[0].as_str() {
        "program" | "program-v4" | "idl" | "legacy-idl" => what.join(" "),
        _ => what[0].clone(),
    };
    Decision::Ask {
        reason: format!(
            "On-chain write `{program} {}` on {} (cluster from {}): at tier high every on-chain \
             write asks, on a test cluster too — approve to proceed",
            what.trim_end(),
            cluster_label(cluster.network),
            cluster.source.describe(ctx)
        ),
    }
}

/// Whether `meta` marks a command the gate cannot read (unparseable, opaque, an expansion
/// program, ambiguous words, lists unavailable): a hard guard of no particular scope.
fn is_unreadable_meta(meta: &GateMeta) -> bool {
    meta.scope == Scope::Other && meta.hard_guard
}

/// An unreadable solana-family command: its hard-guard ask is a deny at
/// High.
fn unreadable_at((decision, meta): (Decision, GateMeta), tier: Tier) -> (Decision, GateMeta) {
    match decision {
        Decision::Ask { reason } if tier == Tier::High => (
            Decision::Deny {
                reason: format!(
                    "{} — denied at tier high: the gate cannot tell what this runs",
                    reason.trim_end_matches(" — approve to proceed")
                ),
            },
            meta,
        ),
        other => (other, meta),
    }
}

/// Policy `network.mainnet: deny` turns every mainnet ask into a deny (it can only tighten).
fn mainnet_policy(decision: Decision, network: Network, policy: &Policy) -> Decision {
    match decision {
        Decision::Ask { reason }
            if network == Network::Mainnet && policy.network.mainnet == "deny" =>
        {
            Decision::Deny {
                reason: format!("{reason} — denied: policy network.mainnet is `deny`"),
            }
        }
        other => other,
    }
}

/// Classify one solana-family command.
fn classify(program: &str, argv: &Argv, ctx: &Context, policy: &Policy) -> (Decision, GateMeta) {
    match program {
        "solana" => classify_solana(argv, ctx, policy),
        "spl-token" => classify_spl_token(argv, ctx, policy),
        _ => classify_anchor(argv, ctx, policy),
    }
}

/// Classify a `solana ...` command.
fn classify_solana(argv: &Argv, ctx: &Context, policy: &Policy) -> (Decision, GateMeta) {
    let sub = match word_or_ask(argv, 0, "solana") {
        Ok(sub) => sub,
        Err(verdict) => return verdict,
    };
    match sub.as_str() {
        // `pay` is the CLI's alias for it.
        "transfer" | "pay" => transfer_decision(argv, "solana", ctx, policy),
        "program" => classify_program(argv, "solana", ctx),
        s if is_solana_config(s) => match word_or_ask(argv, 1, "solana") {
            Ok(action) if action == "get" => readonly("solana"),
            // Pointing the CLI at a positively identified localnet/devnet/testnet changes no
            // state on any cluster, and each later command is judged by the cluster it resolves
            // to. A mainnet or unidentified URL, a new default signer (no opinion at Off and
            // Relaxed on a test cluster, [`switches_signer`]), and a file that is no Solana
            // config still ask.
            Ok(action)
                if action == "set"
                    && !argv.has_flag("--keypair")
                    && is_test_cluster(ctx.network)
                    && writes_a_config(argv) =>
            {
                readonly("solana")
            }
            Ok(action) => ask_not_readonly("solana", &format!("config {action}")),
            Err(verdict) => verdict,
        },
        "close" => account_close_decision("solana", ctx),
        "ping" => ping_decision(ctx),
        "program-v4" => match word_or_ask(argv, 1, "solana") {
            Ok(action) if action == "deploy" => deploy_decision("solana", ctx, argv),
            Ok(action) if action == "show" || action == "download" => readonly("solana"),
            Ok(_) => ask_unknown("solana"),
            Err(verdict) => verdict,
        },
        "address-lookup-table" | "validator-info" => match word_or_ask(argv, 1, "solana") {
            Ok(action) if action == "get" => readonly("solana"),
            Ok(_) => ask_unknown("solana"),
            Err(verdict) => verdict,
        },
        "withdraw-stake" | "withdraw-from-vote-account" | "withdraw-from-nonce-account" => {
            withdraw_decision(&sub, ctx)
        }
        s if SOLANA_AUTHORITY_VERBS.contains(&s) => authority_decision("solana", s, ctx, argv),
        s if SOLANA_CREATE_VERBS.contains(&s)
            && CREATE_AUTHORITY_FLAGS.iter().any(|f| argv.has_flag(f)) =>
        {
            authority_decision("solana", s, ctx, argv)
        }
        // `feature activate|revoke` send a transaction; only `feature status` reads.
        "feature" => match word_or_ask(argv, 1, "solana") {
            Ok(action) if action == "status" => readonly("solana"),
            Ok(action) => ask_not_readonly("solana", &format!("feature {action}")),
            Err(verdict) => verdict,
        },
        "close-vote-account" => irreversible_decision(
            "solana",
            ctx,
            argv,
            Scope::Destructive,
            "vote-account close",
        ),
        s if is_solana_readonly(s) => readonly("solana"),
        _ => ask_unknown("solana"),
    }
}

/// Classify `<program> program <action> ...`, shared by `solana program` and `anchor program`.
fn classify_program(argv: &Argv, program: &str, ctx: &Context) -> (Decision, GateMeta) {
    let action = match word_or_ask(argv, 1, program) {
        Ok(action) => action,
        Err(verdict) => return verdict,
    };
    match action.as_str() {
        "deploy" | "write-buffer" | "upgrade" | "extend" => deploy_decision(program, ctx, argv),
        "set-upgrade-authority" => irreversible_decision(
            program,
            ctx,
            argv,
            Scope::Authority,
            "upgrade-authority change",
        ),
        "set-buffer-authority" => authority_decision(program, "set-buffer-authority", ctx, argv),
        "close" if closes_only_buffers(program, argv) => buffers_close_decision(argv, ctx),
        // `program close` in any other form is Class U, decided before this (shared list); a
        // hard guard here too in case the list is bypassed.
        "close" => irreversible_decision(program, ctx, argv, Scope::Destructive, "program close"),
        // Read-only program subcommands.
        "show" | "dump" => readonly(program),
        _ => ask_unknown(program),
    }
}

/// Classify an `spl-token ...` command.
fn classify_spl_token(argv: &Argv, ctx: &Context, _policy: &Policy) -> (Decision, GateMeta) {
    let sub = match word_or_ask(argv, 0, "spl-token") {
        Ok(sub) => sub,
        Err(verdict) => return verdict,
    };
    match sub.as_str() {
        "transfer" => token_transfer_decision(argv, ctx),
        "authorize" if argv.has_flag("--disable") => irreversible_decision(
            "spl-token",
            ctx,
            argv,
            Scope::Authority,
            "authority removal (--disable)",
        ),
        "authorize" | "approve" => authority_decision("spl-token", &sub, ctx, argv),
        // `burn` is Class U, decided before this (shared list); a hard guard here too in case
        // the list row goes.
        "burn" => irreversible_decision("spl-token", ctx, argv, Scope::Destructive, "token burn"),
        "close" => irreversible_decision(
            "spl-token",
            ctx,
            argv,
            Scope::Destructive,
            "token-account close",
        ),
        "close-mint" => {
            irreversible_decision("spl-token", ctx, argv, Scope::Destructive, "mint close")
        }
        // `gc` closes empty token accounts.
        "gc" => account_close_decision("spl-token", ctx),
        "create-token" | "create-account" | "mint" => token_setup_decision(&sub, ctx),
        s if is_spl_readonly(s) => readonly("spl-token"),
        _ => ask_unknown("spl-token"),
    }
}

/// How [`token_setup_decision`]'s reason ends: it marks token setup ([`is_token_setup`]).
const SETUP: &str = "spends rent and fees — approve to proceed";

/// `spl-token` token setup ([`SETUP_VERBS`]: `create-token`, `create-account`, `mint`): it spends
/// rent and fees and moves no SOL to anyone. An ask, which a headless run's `CONFIRM_MAINNET` covers
/// ([`headless_class`]); on a test cluster [`family_decision`] gives it no opinion from Off to Medium,
/// the cluster read as for an unrecognised command, and High keeps the ask.
fn token_setup_decision(sub: &str, ctx: &Context) -> (Decision, GateMeta) {
    let mut meta = GateMeta::new(Scope::Other, false);
    meta.program = Some("spl-token".to_string());
    let reason = format!(
        "`spl-token {sub}` on {} {SETUP}",
        cluster_label(ctx.network)
    );
    (Decision::Ask { reason }, meta)
}

/// Whether `decision` is [`token_setup_decision`]'s.
fn is_token_setup(decision: &Decision) -> bool {
    matches!(decision, Decision::Ask { reason } if reason.ends_with(SETUP))
}

/// Classify an `anchor ...` command.
fn classify_anchor(argv: &Argv, ctx: &Context, _policy: &Policy) -> (Decision, GateMeta) {
    let sub = match word_or_ask(argv, 0, "anchor") {
        Ok(sub) => sub,
        Err(verdict) => return verdict,
    };
    match sub.as_str() {
        "deploy" | "upgrade" | "migrate" => deploy_decision("anchor", ctx, argv),
        "program" => classify_program(argv, "anchor", ctx),
        "idl" | "legacy-idl" => classify_anchor_idl(argv, ctx),
        s if is_anchor_readonly(s) => readonly("anchor"),
        // `config set` points `Anchor.toml` at another cluster or wallet.
        "config" => match word_or_ask(argv, 1, "anchor") {
            Ok(action) if action == "get" => readonly("anchor"),
            Ok(_) => ask_unknown("anchor"),
            Err(verdict) => verdict,
        },
        // `test` deploys to the resolved cluster (usually its own local validator) and runs the
        // `Anchor.toml` test script; `run` runs another `Anchor.toml` script with that cluster as
        // its provider. No opinion on a positively identified localnet/devnet/testnet, an ask
        // anywhere else.
        "test" | "t" | "run" | "r"
            if matches!(
                ctx.network,
                Network::Localnet | Network::Devnet | Network::Testnet
            ) =>
        {
            readonly("anchor")
        }
        "test" | "t" | "run" | "r" => ask_not_readonly("anchor", &sub),
        "keygen" => match word_or_ask(argv, 1, "anchor") {
            Ok(action) if action == "pubkey" || action == "verify" => readonly("anchor"),
            Ok(_) => ask_unknown("anchor"),
            Err(verdict) => verdict,
        },
        _ => ask_unknown("anchor"),
    }
}

/// Classify `anchor idl|legacy-idl <action> ...`: authority changes and closes are
/// irreversible, writes are judged by the resolved cluster like a deploy, and reads and local
/// builds get no opinion. Any other action is unrecognised ([`ask_unknown`]).
fn classify_anchor_idl(argv: &Argv, ctx: &Context) -> (Decision, GateMeta) {
    let action = match word_or_ask(argv, 1, "anchor") {
        Ok(action) => action,
        Err(verdict) => return verdict,
    };
    match action.as_str() {
        "erase-authority" | "set-authority" => irreversible_decision(
            "anchor",
            ctx,
            argv,
            Scope::Authority,
            "IDL authority change",
        ),
        "set-buffer-authority" => {
            authority_decision("anchor", "idl set-buffer-authority", ctx, argv)
        }
        "close" => {
            irreversible_decision("anchor", ctx, argv, Scope::Destructive, "IDL account close")
        }
        // Writes the IDL, or a buffer for it, on-chain.
        "init" | "upgrade" | "create-buffer" | "write-buffer" | "set-buffer" => {
            deploy_decision("anchor", ctx, argv)
        }
        // Reads the on-chain IDL, its history or its authority, or works on local files only
        // (`b` is `build`).
        "fetch" | "fetch-historical" | "authority" | "build" | "b" | "parse" | "type"
        | "convert" => readonly("anchor"),
        _ => ask_unknown("anchor"),
    }
}

/// Build a `solana transfer` (SOL) decision via the spend ledger (predict-only; no debit
/// here). Token transfers go through [`token_transfer_decision`] instead.
///
/// Only a definite amount on a positively identified devnet/testnet/localnet can be allowed;
/// mainnet or an unidentified network escalates to ask (a deny stays a deny). `ALL`, or an
/// amount that cannot be identified unambiguously, asks as a hard guard: no grant can budget it.
/// On a test cluster the amount spelled out after a recipient or signer that is a variable (`solana
/// transfer $TO 1 -ud`) is identified well enough to have no opinion.
fn transfer_decision(
    argv: &Argv,
    program: &str,
    ctx: &Context,
    policy: &Policy,
) -> (Decision, GateMeta) {
    let (mut amount, destination) = parse_transfer(argv, program);
    let after_expansion = argv.uncertain_from == Some(1) && is_test_cluster(ctx.network);
    if let ([_, _, spelled], true) = (argv.positionals.as_slice(), after_expansion) {
        amount = parse_amount(spelled);
    }

    let definite = matches!(amount, Amount::Value(_)) && !after_expansion;
    let mut meta = GateMeta::new(Scope::Transfer, !definite);
    meta.program = Some(program.to_string());
    meta.destination = destination;

    let decision = match amount {
        Amount::Value(sol) => {
            meta.amount_sol = definite.then_some(sol);
            // Predict the decision against the ledger WITHOUT committing — `main.rs`
            // debits via `spend::commit` only when the action is allowed.
            let ledger = SpendLedger::load(&ctx.plugin_data);
            match spend::verdict(sol, &ledger, policy, ctx.network).into() {
                Decision::Allow if after_expansion => Decision::Defer,
                decision => decision,
            }
        }
        Amount::All => Decision::Ask {
            reason: format!("{program} transfer of ALL (the entire balance) — approve to proceed"),
        },
        Amount::Unclear => Decision::Ask {
            reason: format!(
                "{program} transfer amount could not be identified unambiguously — approve to proceed"
            ),
        },
    };

    // SOL sent to or from a session key counts against its cap ([`crate::session`]).
    if policy.solana() && policy.tier() >= Tier::Relaxed {
        match session_key::moves(argv, &amount, ctx) {
            Ok(moves) => meta.session = moves.into_boxed_slice(),
            Err(reason) if !matches!(decision, Decision::Deny { .. }) => {
                return (Decision::Deny { reason }, meta);
            }
            Err(_) => {}
        }
    }

    (decision, meta)
}

/// Build an `spl-token transfer` decision. Its amount is in TOKEN units: it never
/// reaches the SOL caps or the ledger, and no SOL grant covers it (a hard guard with no
/// `amount_sol`). A positively identified devnet, testnet or localnet gets no opinion; mainnet
/// and an unidentified cluster ask, and High denies.
fn token_transfer_decision(argv: &Argv, ctx: &Context) -> (Decision, GateMeta) {
    let (amount, destination) = parse_transfer(argv, "spl-token");
    let mut meta = GateMeta::new(Scope::Transfer, true);
    meta.program = Some("spl-token".to_string());
    meta.destination = destination;
    if matches!(
        ctx.network,
        Network::Devnet | Network::Testnet | Network::Localnet
    ) {
        return (Decision::Defer, meta);
    }
    let mint = argv
        .positionals
        .get(1)
        .filter(|m| argv.uncertain_from.is_none() && looks_like_pubkey(m))
        .map_or_else(|| "an unidentified mint".to_string(), |m| m.to_string());
    let what = match (&amount, argv.positionals.get(2)) {
        (Amount::Value(_), Some(raw)) => format!("{raw} tokens of {mint}"),
        (Amount::All, _) => format!("ALL tokens of {mint}"),
        _ => format!("an unreadable amount of tokens of {mint}"),
    };
    let reason = format!(
        "spl-token transfer of {what} on {}: SOL caps and grants never cover token amounts — \
         approve to proceed",
        cluster_label(ctx.network)
    );
    (Decision::Ask { reason }, meta)
}

/// Build a deploy decision (`program deploy|write-buffer|upgrade|extend`, `program-v4 deploy`,
/// `anchor deploy|upgrade|migrate`).
///
/// `--final` makes the program immutable: irreversible (Class U, normally decided before
/// this). Otherwise mainnet or an unidentified network → a grantable ask, unless its
/// compute-unit price is one no grant covers ([`unbudgeted_price`]); a positively identified
/// devnet/testnet/localnet → no opinion.
fn deploy_decision(program: &str, ctx: &Context, argv: &Argv) -> (Decision, GateMeta) {
    if argv.has_flag("--final") {
        return irreversible_decision(
            program,
            ctx,
            argv,
            Scope::Deploy,
            "deploy with --final (program becomes immutable)",
        );
    }

    // Grantable on any cluster (a covering confirmed grant allows below High).
    let mut meta = GateMeta::new(Scope::Deploy, false);
    meta.program = Some(program.to_string());

    let what = match ctx.network {
        Network::Mainnet => "MAINNET DEPLOY",
        Network::Unknown => "Deploy to an unidentified network",
        Network::Devnet | Network::Testnet | Network::Localnet => {
            return (Decision::Defer, meta);
        }
    };
    let reason = match unbudgeted_price(argv) {
        Some(why) => {
            meta.hard_guard = true;
            format!("{what} {why}, so no grant covers it — approve to proceed")
        }
        None => format!("{what} — approve to proceed"),
    };
    (Decision::Ask { reason }, meta)
}

/// Flags that set the compute-unit price of a deploy's transactions, in micro-lamports per unit:
/// the `solana` CLI's (`anchor deploy|upgrade -- …` hands it on) and Anchor's IDL commands'.
const CU_PRICE_FLAGS: &[&str] = &["--with-compute-unit-price", "--priority-fee"];

/// A deploy, buffer, extension or IDL write that asks, with the most it can take from the wallet in
/// SOL ([`cost::deploy_cost`]) as its amount, which a deploy grant's per-call cap and budget count.
/// One the gate cannot bound is a hard guard, as a transfer of an unreadable amount is.
fn counted(
    decision: Decision,
    mut meta: GateMeta,
    program: &str,
    argv: &Argv,
    cmd: &SimpleCommand,
    parsed: &Parsed,
    ctx: &Context,
) -> (Decision, GateMeta) {
    let Decision::Ask { reason } = decision else {
        return (decision, meta);
    };
    if meta.scope != Scope::Deploy || meta.hard_guard {
        return (Decision::Ask { reason }, meta);
    }
    let price = CU_PRICE_FLAGS
        .iter()
        .flat_map(|flag| argv.flag_values(flag))
        .filter_map(|value| value.and_then(|v| v.parse::<u64>().ok()))
        .max()
        .unwrap_or(0);
    let note = match cost::deploy_cost(program, argv, cmd, parsed, &ctx.project_dir, price) {
        Some(sol) => {
            meta.amount_sol = Some(sol);
            format!(
                "; a deploy grant counts it as {sol:.4} SOL at most: the rent it leaves locked, at \
                 the highest rate, and its fees"
            )
        }
        None => {
            meta.hard_guard = true;
            "; what it deploys cannot be read before it runs, so no grant covers it".to_string()
        }
    };
    let reason = match reason.strip_suffix(" — approve to proceed") {
        Some(what) => format!("{what}{note} — approve to proceed"),
        None => format!("{}{note}", headless::sentence(&reason)),
    };
    (Decision::Ask { reason }, meta)
}

/// Why no grant covers the compute-unit price `argv` sets: one above [`MAX_GRANTED_CU_PRICE`]
/// (the highest counts when several are given), one the gate cannot read, or a word that may
/// hold one. `None` when every price named is within it, or none is named.
fn unbudgeted_price(argv: &Argv) -> Option<String> {
    if argv.may_hold_flags() {
        return Some("with words that may set a compute-unit price the gate cannot read".into());
    }
    let mut highest = 0u64;
    for value in CU_PRICE_FLAGS
        .iter()
        .flat_map(|flag| argv.flag_values(flag))
    {
        match value.and_then(|v| v.parse::<u64>().ok()) {
            Some(price) => highest = highest.max(price),
            None => return Some("with a compute-unit price the gate cannot read".into()),
        }
    }
    (highest > MAX_GRANTED_CU_PRICE).then(|| {
        format!(
            "at a compute-unit price of {highest} micro-lamports, above the \
             {MAX_GRANTED_CU_PRICE} a grant covers"
        )
    })
}

/// `solana ping` signs and sends a transaction each round, paying its fee and any compute-unit price
/// it is given from the default signer: judged like a deploy, a hard guard. Mainnet or an
/// unidentified network asks (a deny at High, [`class_c_at`]); a positively identified test network
/// has no opinion below High and asks at High ([`test_cluster_write_at`]).
fn ping_decision(ctx: &Context) -> (Decision, GateMeta) {
    let mut meta = GateMeta::new(Scope::Deploy, true);
    meta.program = Some("solana".to_string());
    let decision = match ctx.network {
        Network::Devnet | Network::Testnet | Network::Localnet => Decision::Defer,
        network => Decision::Ask {
            reason: format!(
                "`solana ping` sends paid transactions on {}, at any compute-unit price it is \
                 given — approve to proceed (no grant covers it)",
                cluster_label(network)
            ),
        },
    };
    (decision, meta)
}

/// Build an irreversible-action decision for a command the Class U rows did not match (an
/// authority change to a new key, an IDL authority change) or, should a list row go, the
/// 1.1.0 fallback: a hard-guard ask on every cluster, and a deny for `--final` on mainnet.
fn irreversible_decision(
    program: &str,
    ctx: &Context,
    argv: &Argv,
    scope: Scope,
    what: &str,
) -> (Decision, GateMeta) {
    let mut meta = GateMeta::new(scope, true);
    meta.program = Some(program.to_string());

    let mainnet = matches!(ctx.network, Network::Mainnet);
    let decision = if mainnet && argv.has_flag("--final") {
        Decision::Deny {
            reason: format!("Irreversible {what} on MAINNET — run it yourself outside the agent"),
        }
    } else {
        let net = if mainnet { "mainnet " } else { "" };
        Decision::Ask {
            reason: format!("Irreversible {net}{what} — approve to proceed"),
        }
    };
    (decision, meta)
}

/// `solana` subcommands that hand a stake, vote or nonce account's authority to another key
/// (`solana --help`, solana-cli 3.1). Like `spl-token authorize`, they are authority changes:
/// a hard-guard ask on every cluster, denied at High on mainnet or an unidentified cluster.
const SOLANA_AUTHORITY_VERBS: &[&str] = &[
    "stake-authorize",
    "stake-authorize-checked",
    "vote-authorize-voter",
    "vote-authorize-voter-checked",
    "vote-authorize-withdrawer",
    "vote-authorize-withdrawer-checked",
    "authorize-nonce-account",
    // Lockup custodian and vote identity changes.
    "stake-set-lockup",
    "stake-set-lockup-checked",
    "vote-update-validator",
];

/// `solana` subcommands that create a stake or nonce account; with a
/// [`CREATE_AUTHORITY_FLAGS`] flag they hand its authority to another key.
const SOLANA_CREATE_VERBS: &[&str] = &[
    "create-stake-account",
    "create-stake-account-checked",
    "create-nonce-account",
];

/// Flags naming the authority of the account a [`SOLANA_CREATE_VERBS`] command creates.
const CREATE_AUTHORITY_FLAGS: &[&str] = &[
    "--stake-authority",
    "--withdraw-authority",
    "--custodian",
    "--nonce-authority",
];

/// Build an authority-change decision for `<program> <verb>`. Always a hard guard (no grant
/// covers it); mainnet phrasing differs. `spl-token approve` lands here too: a delegate may
/// then move the account's tokens, so it hands over authority over them.
fn authority_decision(
    program: &str,
    verb: &str,
    ctx: &Context,
    argv: &Argv,
) -> (Decision, GateMeta) {
    let mut meta = GateMeta::new(Scope::Authority, true);
    meta.program = Some(program.to_string());
    if let Some(target) = first_pubkey_arg(argv) {
        meta.destination = Some(target);
    }

    let net = if matches!(ctx.network, Network::Mainnet) {
        "Mainnet authority"
    } else {
        "Authority"
    };
    (
        Decision::Ask {
            reason: format!("{net} change (`{program} {verb}`) — approve to proceed"),
        },
        meta,
    )
}

/// A stake, vote or nonce withdraw (Class C): it moves lamports to a recipient by an amount
/// this gate does not budget, so a hard-guard ask on every cluster.
fn withdraw_decision(sub: &str, ctx: &Context) -> (Decision, GateMeta) {
    let mut meta = GateMeta::new(Scope::Transfer, true);
    meta.program = Some("solana".to_string());
    let net = if matches!(ctx.network, Network::Mainnet) {
        "mainnet "
    } else {
        ""
    };
    (
        Decision::Ask {
            reason: format!("solana {net}{sub} moves lamports to a recipient — approve to proceed"),
        },
        meta,
    )
}

/// Build an account-close decision: a hard guard, so no grant relaxes it.
fn account_close_decision(program: &str, ctx: &Context) -> (Decision, GateMeta) {
    let mut meta = GateMeta::new(Scope::Destructive, true);
    meta.program = Some(program.to_string());

    let net = if matches!(ctx.network, Network::Mainnet) {
        "mainnet "
    } else {
        ""
    };
    (
        Decision::Ask {
            reason: format!("Account close ({net}destructive) — approve to proceed"),
        },
        meta,
    )
}

/// `solana program close --buffers` ([`closes_only_buffers`]): the lamports of the authority's
/// buffers go to the configured keypair, or to `--recipient`. It moves value and destroys nothing
/// a deploy cannot write again, so it is not Class U, whatever the shared list says of `program
/// close`. A hard guard: no grant budgets it.
fn buffers_close_decision(argv: &Argv, ctx: &Context) -> (Decision, GateMeta) {
    let mut meta = GateMeta::new(Scope::Destructive, true);
    meta.program = Some("solana".to_string());
    let to = match argv.flag_value("--recipient") {
        Some(recipient) => {
            meta.destination = looks_like_pubkey(recipient).then(|| recipient.to_string());
            format!("`{recipient}`")
        }
        None => "the configured keypair".to_string(),
    };
    (
        Decision::Ask {
            reason: format!(
                "`solana program close --buffers` on {} closes every buffer account of the \
                 authority and sends their lamports to {to}; no grant covers it — approve to \
                 proceed",
                cluster_label(ctx.network)
            ),
        },
        meta,
    )
}

/// A read-only fast-path command: no opinion, so the normal permission flow applies.
fn readonly(program: &str) -> (Decision, GateMeta) {
    let mut meta = GateMeta::new(Scope::Other, false);
    meta.program = Some(program.to_string());
    (Decision::Defer, meta)
}

/// A known command that is not read-only (kept off the fast path): ask.
fn ask_not_readonly(program: &str, what: &str) -> (Decision, GateMeta) {
    let mut meta = GateMeta::new(Scope::Other, false);
    meta.program = Some(program.to_string());
    (
        Decision::Ask {
            reason: format!("`{program} {what}` is not read-only — approve to proceed"),
        },
        meta,
    )
}

/// How [`ask_unknown`]'s reason begins: it marks a subcommand the gate does not recognise.
const UNRECOGNIZED: &str = "Unrecognized ";

/// An unclassified solana-family command: fail safe to `Ask`, never allow blindly. At Off and
/// Relaxed it follows the cluster ([`family_decision`]).
fn ask_unknown(program: &str) -> (Decision, GateMeta) {
    let mut meta = GateMeta::new(Scope::Other, false);
    meta.program = Some(program.to_string());
    (
        Decision::Ask {
            reason: format!("{UNRECOGNIZED}{program} command — approve to proceed"),
        },
        meta,
    )
}

/// Whether `decision` is [`ask_unknown`]'s.
fn is_unrecognized(decision: &Decision) -> bool {
    matches!(decision, Decision::Ask { reason } if reason.starts_with(UNRECOGNIZED))
}

/// Whether `cmd` forces an overwrite before any `--`: `--force`, or `f` in a short cluster.
/// What it overwrites is local (`anchor keygen new --force` replaces the default wallet), so its
/// cluster says nothing about it.
fn forces_overwrite(cmd: &SimpleCommand) -> bool {
    cmd.words
        .iter()
        .skip(1)
        .take_while(|w| w.text != "--")
        .any(|w| {
            w.text == "--force"
                || w.text.starts_with("--force=")
                || (w.text.starts_with('-') && !w.text.starts_with("--") && w.text.contains('f'))
        })
}

/// Whether `network` is a positively identified localnet, devnet or testnet.
fn is_test_cluster(network: Network) -> bool {
    matches!(
        network,
        Network::Localnet | Network::Devnet | Network::Testnet
    )
}

/// Whether the command is a `solana config set` to a signer file: a switch between wallets, after
/// which each command is judged on the cluster it resolves to. The file need not exist yet (a later
/// command then fails); it is spelled out (no other expansion, no glob), no directory, and no other
/// signer source (`usb://…`, `prompt://`, `stdin`, `ASK`). A relative path is the session
/// directory's, so a `cd` before it on the line leaves it unread.
fn switches_signer(program: &str, argv: &Argv, ctx: &Context, parsed: &Parsed) -> bool {
    let at = |idx: usize, is: fn(&str) -> bool| matches!(word(argv, idx), Word::At(w) if is(&w));
    let base = (!parsed.cwd_changed).then_some(ctx.project_dir.as_path());
    let file = |value: &Option<&str>| {
        value.is_some_and(|value| {
            !value.contains(':')
                && !matches!(value, "ASK" | "stdin")
                && context::named_file(value, base).is_some_and(|path| !path.is_dir())
        })
    };
    let signers = argv.flag_values("--keypair");
    program == "solana"
        && at(0, is_solana_config)
        && at(1, |action| action == "set")
        && writes_a_config(argv)
        && !signers.is_empty()
        && signers.iter().all(file)
}

/// Whether the file a `solana config set` writes is a Solana config: the default one, or a
/// `-C/--config` file spelled out and named like one (`.yml`, `.yaml`). The CLI replaces the whole
/// file with its settings, so any other name, a shell profile say, is no change of config.
fn writes_a_config(argv: &Argv) -> bool {
    argv.flag_values("--config").iter().all(|file| {
        file.is_some_and(|file| {
            let file = file.to_ascii_lowercase();
            (file.ends_with(".yml") || file.ends_with(".yaml"))
                && !file.contains(['$', '`', '*', '?', '['])
        })
    })
}

/// Whether a `solana` subcommand is `config` or one of its aliases (`get`, `set`).
fn is_solana_config(sub: &str) -> bool {
    matches!(sub, "config" | "get" | "set")
}

/// The shared on-chain list failed to load: the gate cannot tell Class U from anything else, so
/// every solana-family command is a hard-guard ask (fail closed).
fn ask_lists_unavailable(program: &str) -> (Decision, GateMeta) {
    let mut meta = GateMeta::unreadable();
    meta.program = Some(program.to_string());
    (
        Decision::Ask {
            reason: format!(
                "The shared on-chain action list is unavailable, so this {program} command \
                 cannot be classified — approve to proceed"
            ),
        },
        meta,
    )
}

/// The verdict of the Python, Node, Perl or Ruby code typed on the line when it is what names a
/// solana-family program where the parser cannot follow, and every program it starts is known: each
/// line rebuilt and judged by both hooks typed ([`ranfiles::typed_starts_verdict`]), None inside
/// for no opinion. None when the interpreter is not alone at the head of the line, when the rest of the
/// line names one too, or when the code's starts are not all known: the ask about code the gate
/// cannot read stays.
fn typed_code_verdict(
    command: &str,
    parsed: &Parsed,
    cwd: &Path,
    policy: &Policy,
) -> Option<Option<crate::gate::Verdict>> {
    // One command, the interpreter with its code: what other commands do with its output (`| sh`)
    // is not read here.
    if parsed.commands.len() != 1 || parsed.substitution {
        return None;
    }
    // The interpreter itself first on the line, given no variables (`URL=… node`, `env`, a runner
    // such as `dotenvx run --`), no env file and no module run before the code (`--env-file`,
    // `-r dotenv/config`); not Bun, which reads the folder's `.env` files itself.
    const LOADS: &[&str] = &[
        "--env",
        "-r",
        "--require",
        "--import",
        "--loader",
        "--experimental-loader",
        "--experimental-config-file",
        "--experimental-default-config-file",
    ];
    let cmd = parsed.commands.first()?;
    let first = cmd.words.first()?;
    let loads = cmd.words.iter().skip(1).any(|word| {
        LOADS
            .iter()
            .any(|flag| word.text == *flag || word.text.starts_with(&format!("{flag}=")))
            || word.text.starts_with("--env-file")
    });
    if shell::interpreter_at(&cmd.words) != Some(0)
        || !command.trim_start().starts_with(first.text.as_str())
        || cmd.program() == "bun"
        || loads
    {
        return None;
    }
    let pieces = ranfiles::typed_code_pieces(parsed);
    if pieces.is_empty() {
        return None;
    }
    // The line with that code taken out names none where the parser cannot follow.
    let mut rest = command.to_string();
    for piece in &pieces {
        let code = piece.text;
        let single = format!("'{}'", code.replace('\'', r"'\''"));
        let spelled = [single.as_str(), code];
        let found = spelled.iter().find(|spelled| rest.contains(**spelled))?;
        rest = rest.replacen(found, "''", 1);
    }
    let rest = shell::parse(&rest);
    if rest.opaque_mention || rest.unparseable {
        return None;
    }
    let verdicts = pieces
        .iter()
        .map(|piece| ranfiles::typed_starts_verdict(&piece.read, piece.tongue, cwd, policy));
    let verdicts: Option<Vec<_>> = verdicts.collect();
    Some(crate::gates::shellcmd::strictest(verdicts?))
}

/// A command naming a solana-family program that cannot be parsed, runs code the command line
/// does not spell out (a shell reading a pipe, `eval "$x"`), or runs an expansion as its
/// program. It could be anything, so it asks as a hard guard.
fn ask_unparseable() -> (Decision, GateMeta) {
    (
        Decision::Ask {
            reason: "Could not parse this command, and it names a solana-family program — approve to proceed"
                .to_string(),
        },
        GateMeta::unreadable(),
    )
}

/// Shell code nested deeper than the parser follows, or too long to read in time: a command
/// could sit below the cut, whatever the visible words name. A hard-guard ask.
fn ask_too_deep() -> (Decision, GateMeta) {
    (
        Decision::Ask {
            reason: "This command nests shell code deeper, or runs longer, than the gate can read \
                     — approve to proceed"
                .to_string(),
        },
        GateMeta::unreadable(),
    )
}

/// A solana-family command is written to a script that is then run: the gate cannot fully see
/// its words. A hard-guard ask.
fn ask_unaccounted() -> (Decision, GateMeta) {
    (
        Decision::Ask {
            reason: "This command runs a solana-family command the gate cannot fully see — approve to proceed"
                .to_string(),
        },
        GateMeta::unreadable(),
    )
}

/// A shell runs code a command substitution prints ([`Parsed::substituted_code`]). A hard-guard
/// ask, a deny at High.
fn ask_substituted() -> (Decision, GateMeta) {
    (
        Decision::Ask {
            reason: "A shell runs what a command substitution prints, which the gate cannot read \
                     — approve to proceed"
                .to_string(),
        },
        GateMeta::unreadable(),
    )
}

/// A shell form runs code, or makes the program, in a way the gate does not read
/// ([`Parsed::unread_code`]). A hard-guard ask.
fn ask_unread_code() -> (Decision, GateMeta) {
    (
        Decision::Ask {
            reason: "This command runs code through a shell form the gate cannot read (a zsh \
                     `(e)` flag, a flag on the program, a glob qualifier that runs code, an \
                     array element run as code, a brace list too large to expand) — approve to \
                     proceed"
                .to_string(),
        },
        GateMeta::unreadable(),
    )
}

/// The program is an expansion that could be a solana-family program (`$(echo sol)ana`,
/// `X=solana; $X …`, `$X transfer …`). A hard-guard ask.
fn ask_dynamic_program() -> (Decision, GateMeta) {
    (
        Decision::Ask {
            reason: "This command runs an expansion as its program, and it may be a solana-family program — approve to proceed"
                .to_string(),
        },
        GateMeta::unreadable(),
    )
}

/// A solana-family command whose words cannot be identified unambiguously (a flag of unknown
/// arity or a shell expansion precedes them). It could be anything, so it asks as a hard guard.
fn ask_ambiguous(program: &str) -> (Decision, GateMeta) {
    let mut meta = GateMeta::new(Scope::Other, true);
    meta.program = Some(program.to_string());
    (
        Decision::Ask {
            reason: format!(
                "Could not parse this {program} command unambiguously — approve to proceed"
            ),
        },
        meta,
    )
}

/// Numeric severity used to pick the most-restrictive decision across segments.
fn severity(decision: &Decision) -> u8 {
    match decision {
        Decision::Defer => 0,
        Decision::Allow => 1,
        Decision::Ask { .. } => 2,
        Decision::Deny { .. } => 3,
    }
}

/// Words that make `solana` (clap 2), `spl-token` (clap 3) and `anchor` (clap 4) print their
/// help or version and exit while parsing their arguments, before acting on any of them. No
/// option of those CLIs takes a `-`-word as its value or redefines `-h` or `-V`.
const HELP_VERSION_FLAGS: &[&str] = &["--help", "-h", "--version", "-V"];

/// Whether `cmd` only prints its CLI's help or version: a [`HELP_VERSION_FLAGS`] word before
/// any `--` (after it the words go to another program), or `help` as its subcommand. Every word
/// must be read unambiguously and none may be an expansion, so the word cannot be a flag's value
/// or follow something that changes what it means.
fn prints_help_or_version(cmd: &SimpleCommand, argv: &Argv) -> bool {
    let args = cmd.words.get(1..).unwrap_or_default();
    if argv.uncertain_from.is_some()
        || argv.is_ambiguous()
        || args.iter().any(|w| w.dynamic || w.splits)
    {
        return false;
    }
    // Alone they print their help.
    args.is_empty()
        || matches!(word(argv, 0), Word::At(sub) if sub == "help")
        || args
            .iter()
            .take_while(|w| w.text != "--")
            .any(|w| HELP_VERSION_FLAGS.contains(&w.text.as_str()))
}

/// Whether `cmd` is an `anchor idl` or `legacy-idl` command that prints its instruction for a
/// multisig to sign and sends nothing: `--print-only`, before any `--` and after no flag it could
/// be the value of. An action that does not take the flag fails to parse, so whatever an
/// expansion beside it holds, nothing is sent.
fn prints_idl_instruction(cmd: &SimpleCommand, argv: &Argv) -> bool {
    let idl = matches!(word(argv, 0), Word::At(group) if group == "idl" || group == "legacy-idl");
    let words: Vec<&shell::Word> = cmd.words.iter().take_while(|w| w.text != "--").collect();
    idl && cmd.program() == "anchor"
        && words.windows(2).any(|pair| {
            matches!(pair, [before, flag] if flag.text == "--print-only"
                && (!before.text.starts_with('-') || before.text.contains('=')))
        })
}

/// `solana` subcommands that only read from the cluster or work something out (no opinion). Those of
/// a group with others (`config get`) are handled separately.
pub(crate) fn is_solana_readonly(sub: &str) -> bool {
    matches!(
        sub,
        "account"
            | "address"
            | "airdrop"
            | "balance"
            | "block"
            | "block-height"
            | "block-production"
            | "block-time"
            | "catchup"
            | "cluster-date"
            | "cluster-version"
            | "completion"
            | "confirm"
            | "create-address-with-seed"
            | "decode-transaction"
            | "epoch"
            | "epoch-info"
            | "fees"
            | "find-program-derived-address"
            | "first-available-block"
            | "genesis-hash"
            | "gossip"
            | "inflation"
            | "largest-accounts"
            | "leader-schedule"
            | "live-slots"
            | "logs"
            | "nonce"
            | "nonce-account"
            | "recent-prioritization-fees"
            | "rent"
            | "resolve-signer"
            | "slot"
            | "stake-account"
            | "stake-history"
            | "stake-minimum-delegation"
            | "stakes"
            | "supply"
            | "transaction-count"
            | "transaction-history"
            | "validators"
            | "verify-offchain-signature"
            | "vote-account"
            | "wait-for-max-stake"
    )
}

/// Read-only `spl-token` subcommands (no opinion), as spl-token-cli 5.5.0 lists them, `account-info`
/// of earlier releases kept.
pub(crate) fn is_spl_readonly(sub: &str) -> bool {
    matches!(
        sub,
        "balance" | "accounts" | "address" | "display" | "supply" | "account-info" | "help"
    )
}

/// `anchor` subcommands that send no transaction (no opinion on any cluster): they work on local
/// files (`b` is `build`, `codama` generates clients from the local IDL, `fuzz` and `coverage` run
/// the program in-process), run a local validator, or only read from the cluster. `shell` and
/// `debugger` are not among them: the code typed into the one, and the project's test script
/// under the other, act on the configured cluster.
fn is_anchor_readonly(sub: &str) -> bool {
    matches!(
        sub,
        "build"
            | "b"
            | "clean"
            | "keys"
            | "verify"
            | "localnet"
            | "expand"
            | "new"
            | "init"
            | "codama"
            | "fuzz"
            | "coverage"
            | "completions"
            | "cluster"
            | "address"
            | "airdrop"
            | "account"
            | "show-account"
            | "balance"
            | "epoch"
            | "epoch-info"
            | "logs"
    )
}

/// One positional word of a segment.
enum Word {
    /// The word, lowercased.
    At(String),
    /// No such word.
    Missing,
    /// Unknowable: a flag of unknown arity precedes it.
    Ambiguous,
}

/// The positional word at `idx` (0 = subcommand).
fn word(argv: &Argv, idx: usize) -> Word {
    if argv.uncertain_from.is_some_and(|from| idx >= from) {
        return Word::Ambiguous;
    }
    argv.positionals
        .get(idx)
        .map_or(Word::Missing, |w| Word::At(w.to_ascii_lowercase()))
}

/// The word at `idx`, or the ask to return when it is missing or ambiguous.
fn word_or_ask(argv: &Argv, idx: usize, program: &str) -> Result<String, (Decision, GateMeta)> {
    match word(argv, idx) {
        Word::At(word) => Ok(word),
        Word::Missing => Err(ask_unknown(program)),
        Word::Ambiguous => Err(ask_ambiguous(program)),
    }
}

/// The amount argument of a transfer.
enum Amount {
    /// A finite, non-negative number.
    Value(f64),
    /// The `ALL` keyword: the entire balance.
    All,
    /// Missing, non-numeric, or not identifiable unambiguously.
    Unclear,
}

/// Parse the positional amount and recipient of `solana transfer <RECIPIENT> <AMOUNT>` or
/// `spl-token transfer <MINT> <AMOUNT> <RECIPIENT>`.
///
/// Flag values never count (`--with-memo 0.0001 DEST 500` sends 500). Any doubt about which
/// word is the amount — a flag of unknown arity, a missing or extra positional (a second
/// command on a new line, say) — yields [`Amount::Unclear`].
fn parse_transfer(argv: &Argv, program: &str) -> (Amount, Option<String>) {
    // Positionals are `transfer` followed by the CLI arguments; the amount is the second one.
    let (count, recipient_idx) = if program == "spl-token" {
        (4, 3)
    } else {
        (3, 1)
    };
    if argv.uncertain_from.is_some() || argv.positionals.len() != count {
        return (Amount::Unclear, None);
    }
    let destination = argv
        .positionals
        .get(recipient_idx)
        .filter(|r| looks_like_pubkey(r))
        .map(|r| r.to_string());
    let amount = argv
        .positionals
        .get(2)
        .map_or(Amount::Unclear, |raw| parse_amount(raw));
    (amount, destination)
}

/// Longest amount word accepted; longer is unclear (and could not be a real balance).
const MAX_AMOUNT_LEN: usize = 32;

/// Parse one amount word: `ALL`, or a plain decimal (`500`, `0.5`, `.5`). Exponents, signs,
/// hex, separators, `inf`/`NaN` and overlong words are [`Amount::Unclear`]: a CLI might read
/// them differently.
fn parse_amount(raw: &str) -> Amount {
    if raw.eq_ignore_ascii_case("ALL") {
        return Amount::All;
    }
    let digits = raw.chars().filter(char::is_ascii_digit).count();
    let dots = raw.chars().filter(|&c| c == '.').count();
    let plain = digits > 0
        && dots <= 1
        && raw.len() <= MAX_AMOUNT_LEN
        && raw.chars().all(|c| c.is_ascii_digit() || c == '.');
    if !plain {
        return Amount::Unclear;
    }
    match raw.parse::<f64>() {
        Ok(v) if v.is_finite() && v >= 0.0 => Amount::Value(v),
        _ => Amount::Unclear,
    }
}

/// The first base58-looking positional argument.
fn first_pubkey_arg(argv: &Argv) -> Option<String> {
    argv.positionals
        .iter()
        .find(|w| looks_like_pubkey(w))
        .map(|w| w.to_string())
}

/// Heuristic: a Solana pubkey is 32–44 base58 chars (no `0`, `O`, `I`, `l`).
fn looks_like_pubkey(s: &str) -> bool {
    let len = s.len();
    if !(32..=44).contains(&len) {
        return false;
    }
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() && !matches!(c, '0' | 'O' | 'I' | 'l'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dynamic_c_script_is_found_the_way_the_shell_finds_it() {
        for command in [
            "bash -c \"ls $D\"",
            "bash -ec \"ls $D\"",
            "bash -ce \"ls $D\"",
            "bash -c -x \"ls $D\"",
            "bash -c -- \"ls $D\"",
            "bash -c -o pipefail \"ls $D\"",
            "bash -o pipefail -c \"ls $D\"",
            "busybox sh -c \"ls $D\"",
            "tcsh -c \"ls $D\"",
        ] {
            let parsed = shell::parse(command);
            let scripts: Vec<String> = parsed.commands.iter().filter_map(dynamic_script).collect();
            assert_eq!(scripts, ["ls $D"], "{command}");
        }
        for command in [
            "bash \"$SCRIPT\"",
            "bash -x \"$SCRIPT\"",
            "bash -c 'ls'",
            "echo \"$D\"",
        ] {
            let parsed = shell::parse(command);
            assert!(
                parsed.commands.iter().all(|c| dynamic_script(c).is_none()),
                "{command}"
            );
        }
    }

    /// A context with a fixed network and an isolated, per-test plugin-data dir.
    fn ctx_with(network: Network, tag: &str) -> Context {
        let dir =
            std::env::temp_dir().join(format!("safe_ai_skill_bash_{}_{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Context {
            network,
            anchor_network: network,
            plugin_data: dir.clone(),
            project_dir: PathBuf::from("/tmp"),
        }
    }

    fn policy() -> Policy {
        // Default: per_tx 1.0, hard 10.0, daily 5.0.
        Policy::default()
    }

    const DEST: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

    #[test]
    fn transfer_under_cap_allows() {
        let ctx = ctx_with(Network::Devnet, "under_cap");
        let (d, meta) = decide(&format!("solana transfer {DEST} 0.5"), &ctx, &policy());
        assert_eq!(d, Decision::Allow);
        assert_eq!(meta.scope, Scope::Transfer);
        assert_eq!(meta.amount_sol, Some(0.5));
        assert_eq!(meta.destination.as_deref(), Some(DEST));
        assert_eq!(meta.program.as_deref(), Some("solana"));
    }

    #[test]
    fn transfer_over_per_tx_cap_asks() {
        let ctx = ctx_with(Network::Devnet, "over_cap");
        let (d, _) = decide(&format!("solana transfer {DEST} 5"), &ctx, &policy());
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
    }

    #[test]
    fn transfer_over_hard_cap_denies() {
        let ctx = ctx_with(Network::Devnet, "hard_cap");
        let (d, _) = decide(&format!("solana transfer {DEST} 50"), &ctx, &policy());
        assert!(matches!(d, Decision::Deny { .. }), "{d:?}");
    }

    #[test]
    fn mainnet_transfer_under_cap_still_asks_where_it_is_not_refused() {
        let ctx = ctx_with(Network::Mainnet, "mainnet_xfer");
        let at = |tier: Tier| {
            let mut p = policy();
            p.runtime.tier = tier;
            decide(&format!("solana transfer {DEST} 0.1"), &ctx, &p).0
        };
        assert!(matches!(at(Tier::Off), Decision::Ask { .. }));
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            assert!(matches!(at(tier), Decision::Deny { .. }), "{tier:?}");
        }
    }

    #[test]
    fn spl_token_transfer_amount_is_tokens_not_sol() {
        let mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
        let cmd = format!("spl-token transfer {mint} 0.25 {DEST}");
        let (d, meta) = decide(&cmd, &ctx_with(Network::Devnet, "spl_xfer"), &policy());
        assert_eq!(d, Decision::Defer);
        assert_eq!(meta.amount_sol, None);
        assert_eq!(meta.program.as_deref(), Some("spl-token"));
        assert_eq!(meta.destination.as_deref(), Some(DEST));
        let (d, meta) = decide(&cmd, &ctx_with(Network::Mainnet, "spl_xfer_m"), &policy());
        assert!(
            d.reason().contains(&format!("0.25 tokens of {mint}")),
            "{d:?}"
        );
        assert!(meta.hard_guard);
        assert_eq!(meta.amount_sol, None);
    }

    #[test]
    fn spl_token_setup_says_nothing_on_a_test_cluster_below_high_and_asks_on_mainnet() {
        let mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
        let setup = [
            "spl-token create-token".to_string(),
            format!("spl-token create-account {mint}"),
            format!("spl-token mint {mint} 100"),
        ];
        let clusters = [
            ("--url devnet", Network::Devnet),
            ("-ut", Network::Testnet),
            ("--url localhost", Network::Localnet),
        ];
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            let mut p = policy();
            p.runtime.tier = tier;
            for cmd in &setup {
                for (flag, network) in clusters {
                    let line = format!("{cmd} {flag}");
                    let (d, _) = decide(&line, &ctx_with(network, "spl_setup"), &p);
                    match tier {
                        Tier::High => assert!(
                            d.reason().contains("spends rent and fees"),
                            "{tier:?} {line}: {d:?}"
                        ),
                        _ => assert_eq!(d, Decision::Defer, "{tier:?} {line}"),
                    }
                }
                let line = format!("{cmd} --url mainnet-beta");
                let (d, meta) = decide(&line, &ctx_with(Network::Mainnet, "spl_setup_m"), &p);
                assert!(
                    d.reason().contains("on mainnet spends rent and fees"),
                    "{tier:?} {line}: {d:?}"
                );
                assert_eq!(meta.scope, Scope::Other, "{line}");
            }
            for line in [
                "spl-token accounts --url mainnet-beta",
                "spl-token balance --url mainnet-beta",
                "spl-token supply EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v --url mainnet-beta",
                "spl-token display EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v --url mainnet-beta",
                "spl-token address --url mainnet-beta",
            ] {
                let (d, _) = decide(line, &ctx_with(Network::Mainnet, "spl_read"), &p);
                assert_eq!(d, Decision::Defer, "{tier:?} {line}");
            }
            // A subcommand the gate does not know keeps the ask from Medium on.
            let invented = "spl-token frobnicate --url devnet";
            let (d, _) = decide(invented, &ctx_with(Network::Devnet, "spl_unknown"), &p);
            if tier > Tier::Relaxed {
                assert!(d.reason().starts_with(UNRECOGNIZED), "{tier:?}: {d:?}");
            }
        }
    }

    #[test]
    fn mainnet_deploy_asks_and_is_grantable() {
        // Class C: a covering confirmed grant may allow it below High.
        let ctx = ctx_with(Network::Mainnet, "mainnet_deploy");
        let (d, meta) = decide("solana program deploy ./prog.so", &ctx, &policy());
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
        assert!(!meta.hard_guard);
        assert_eq!(meta.scope, Scope::Deploy);
    }

    #[test]
    fn no_grant_covers_a_deploy_at_a_price_above_the_granted_one() {
        let cap = crate::grants::MAX_GRANTED_CU_PRICE;
        let over = cap + 1;
        let rows: Vec<(String, bool)> = vec![
            ("solana program deploy ./p.so".into(), true),
            (
                format!("solana program deploy ./p.so --with-compute-unit-price {cap}"),
                true,
            ),
            (
                format!("solana program deploy ./p.so --with-compute-unit-price={cap}"),
                true,
            ),
            (
                format!("solana program deploy ./p.so --with-compute-unit-price {over}"),
                false,
            ),
            (
                format!("solana program write-buffer ./p.so --with-compute-unit-price={over}"),
                false,
            ),
            (
                format!("solana program-v4 deploy ./p.so --with-compute-unit-price {over}"),
                false,
            ),
            (
                format!("anchor deploy -- --with-compute-unit-price {over}"),
                false,
            ),
            (
                format!("anchor program deploy -- --with-compute-unit-price {cap}"),
                true,
            ),
            (
                format!("anchor upgrade p.so --program-id P -- --with-compute-unit-price {over}"),
                false,
            ),
            (
                format!("anchor idl upgrade P -f idl.json --priority-fee {over}"),
                false,
            ),
            (
                format!("anchor idl init P -f idl.json --priority-fee {cap}"),
                true,
            ),
            // Given twice: the higher one counts.
            (
                format!(
                    "solana program deploy ./p.so --with-compute-unit-price 1 \
                     --with-compute-unit-price {over}"
                ),
                false,
            ),
            // A price the gate cannot read, or words that may hold one.
            (
                "solana program deploy ./p.so --with-compute-unit-price $PRICE".into(),
                false,
            ),
            (
                "solana program deploy ./p.so --with-compute-unit-price 1e6".into(),
                false,
            ),
            (
                "solana program deploy ./p.so --with-compute-unit-price".into(),
                false,
            ),
            ("anchor deploy -- \"$@\"".into(), false),
        ];
        for network in [Network::Mainnet, Network::Unknown] {
            let ctx = ctx_with(network, "deploy_price");
            for (cmd, grantable) in &rows {
                let (d, meta) = decide(cmd, &ctx, &policy());
                assert!(matches!(d, Decision::Ask { .. }), "{cmd}: {d:?}");
                assert_eq!(meta.scope, Scope::Deploy, "{cmd}");
                assert_eq!(meta.hard_guard, !grantable, "{cmd} on {network:?}");
            }
        }
        // The reason says why no grant covers it.
        let ctx = ctx_with(Network::Mainnet, "deploy_price_reason");
        let cmd = format!("solana program deploy ./p.so --with-compute-unit-price {over}");
        let reason = decide(&cmd, &ctx, &policy()).0.reason().to_string();
        assert!(
            reason.contains(&over.to_string()) && reason.contains(&cap.to_string()),
            "{reason}"
        );
        // On a test cluster the price costs test SOL: no opinion, as before.
        let ctx = ctx_with(Network::Devnet, "deploy_price_dev");
        let (d, meta) = decide(&cmd, &ctx, &policy());
        assert_eq!(d, Decision::Defer);
        assert!(!meta.hard_guard);
    }

    #[test]
    fn devnet_deploy_has_no_opinion() {
        let ctx = ctx_with(Network::Devnet, "devnet_deploy");
        let (d, meta) = decide("solana program deploy ./prog.so", &ctx, &policy());
        assert_eq!(d, Decision::Defer);
        assert!(!meta.hard_guard);
        assert_eq!(meta.scope, Scope::Deploy);
    }

    #[test]
    fn anchor_deploy_devnet_has_no_opinion() {
        let ctx = ctx_with(Network::Devnet, "anchor_deploy");
        let (d, meta) = decide("anchor deploy", &ctx, &policy());
        assert_eq!(d, Decision::Defer);
        assert_eq!(meta.scope, Scope::Deploy);
        assert_eq!(meta.program.as_deref(), Some("anchor"));
    }

    #[test]
    fn anchor_deploy_mainnet_asks() {
        let ctx = ctx_with(Network::Mainnet, "anchor_deploy_main");
        let (d, _) = decide("anchor deploy", &ctx, &policy());
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
    }

    #[test]
    fn anchor_build_has_no_opinion() {
        let ctx = ctx_with(Network::Unknown, "anchor_build");
        let (d, _) = decide("anchor build", &ctx, &policy());
        assert_eq!(d, Decision::Defer);
    }

    #[test]
    fn set_upgrade_authority_asks_hard_guard() {
        let ctx = ctx_with(Network::Mainnet, "set_auth");
        let (d, meta) = decide(
            &format!("solana program set-upgrade-authority PROG --new-upgrade-authority {DEST}"),
            &ctx,
            &policy(),
        );
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
        assert!(meta.hard_guard);
        assert_eq!(meta.scope, Scope::Authority);
    }

    #[test]
    fn spl_authorize_asks_hard_guard() {
        let ctx = ctx_with(Network::Mainnet, "authorize");
        let (d, meta) = decide(
            &format!("spl-token authorize {DEST} mint {DEST}"),
            &ctx,
            &policy(),
        );
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
        assert!(meta.hard_guard);
        assert_eq!(meta.scope, Scope::Authority);
    }

    #[test]
    fn solana_close_asks_hard_guard() {
        let ctx = ctx_with(Network::Mainnet, "close");
        for cmd in [format!("solana close {DEST}"), "spl-token gc".to_string()] {
            let (d, meta) = decide(&cmd, &ctx, &policy());
            assert!(matches!(d, Decision::Ask { .. }), "{cmd}: {d:?}");
            assert!(d.reason().starts_with("Account close"), "{cmd}: {d:?}");
            assert!(meta.hard_guard, "{cmd}: an account close is a hard guard");
            assert_eq!(meta.scope, Scope::Destructive, "{cmd}");
        }
    }

    #[test]
    fn spl_burn_is_class_u() {
        // Class U: from Medium a hard-guard ask on devnet, a deny on mainnet.
        let ctx = ctx_with(Network::Devnet, "burn");
        let mut medium = policy();
        medium.runtime.tier = Tier::Medium;
        let (d, meta) = decide(&format!("spl-token burn {DEST} 100"), &ctx, &medium);
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
        assert!(meta.hard_guard, "Class U is never granted");
        assert_eq!(meta.scope, Scope::Destructive);
        let ctx = ctx_with(Network::Mainnet, "burn_main");
        let (d, _) = decide(&format!("spl-token burn {DEST} 100"), &ctx, &policy());
        assert!(matches!(d, Decision::Deny { .. }), "{d:?}");
    }

    #[test]
    fn spl_burn_is_a_hard_guard_without_its_list_row() {
        // The classifier behind the shared list: should the `spl-token burn` row go, a burn is
        // still an ask no grant relaxes, on every cluster.
        let parsed = shell::parse(&format!("spl-token burn {DEST} 100"));
        let argv = Argv::from_shell(&parsed.commands[0].words);
        for network in [Network::Devnet, Network::Mainnet, Network::Unknown] {
            let ctx = ctx_with(network, "burn_fallback");
            let (d, meta) = classify("spl-token", &argv, &ctx, &policy());
            assert!(
                d.reason().starts_with("Irreversible ") && d.reason().contains("token burn"),
                "{network:?}: {d:?}"
            );
            assert!(matches!(d, Decision::Ask { .. }), "{network:?}: {d:?}");
            assert!(meta.hard_guard, "{network:?}");
            assert_eq!(meta.scope, Scope::Destructive);
        }
    }

    #[test]
    fn spl_close_on_devnet_asks_from_medium() {
        let ctx = ctx_with(Network::Devnet, "spl_close");
        let at = |tier: Tier| {
            let mut p = policy();
            p.runtime.tier = tier;
            decide(&format!("spl-token close {DEST}"), &ctx, &p)
        };
        let (d, meta) = at(Tier::Medium);
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
        assert!(meta.hard_guard);
        // High refuses it on a test cluster too.
        let (d, meta) = at(Tier::High);
        assert!(matches!(d, Decision::Deny { .. }), "{d:?}");
        assert!(meta.hard_guard);
        for tier in [Tier::Off, Tier::Relaxed] {
            assert_eq!(at(tier).0, Decision::Defer, "{tier:?}");
        }
    }

    #[test]
    fn readonly_balance_has_no_opinion() {
        let ctx = ctx_with(Network::Mainnet, "balance");
        let (d, meta) = decide("solana balance", &ctx, &policy());
        assert_eq!(d, Decision::Defer);
        assert_eq!(meta.scope, Scope::Other);
    }

    #[test]
    fn readonly_config_get_has_no_opinion() {
        let ctx = ctx_with(Network::Mainnet, "config_get");
        let (d, _) = decide("solana config get", &ctx, &policy());
        assert_eq!(d, Decision::Defer);
    }

    #[test]
    fn pipeline_with_gated_segment_takes_most_restrictive() {
        let ctx = ctx_with(Network::Devnet, "pipeline");
        // readonly | deploy(mainnet not set, devnet→allow) ... use a transfer over hard cap.
        let cmd = format!("solana balance | solana transfer {DEST} 50");
        let (d, meta) = decide(&cmd, &ctx, &policy());
        assert!(matches!(d, Decision::Deny { .. }), "{d:?}");
        assert_eq!(meta.scope, Scope::Transfer);
    }

    #[test]
    fn pipeline_readonly_then_authority_takes_ask() {
        let ctx = ctx_with(Network::Mainnet, "pipe_auth");
        let cmd = format!("solana balance && spl-token authorize {DEST} mint {DEST}");
        let (d, meta) = decide(&cmd, &ctx, &policy());
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
        assert!(meta.hard_guard);
        assert_eq!(meta.scope, Scope::Authority);
    }

    #[test]
    fn non_solana_command_defers() {
        let ctx = ctx_with(Network::Devnet, "non_solana");
        let (d, _) = decide("ls -la", &ctx, &policy());
        assert_eq!(d, Decision::Defer);
    }

    #[test]
    fn unknown_solana_subcommand_follows_the_cluster_at_relaxed_and_asks_above() {
        let command = "solana frobnicate something";
        let at = |network: Network, tier: Tier| {
            let mut p = policy();
            p.runtime.tier = tier;
            decide(command, &ctx_with(network, "unknown_sub"), &p).0
        };
        assert_eq!(at(Network::Devnet, Tier::Relaxed), Decision::Defer);
        for (network, tier) in [
            (Network::Devnet, Tier::Medium),
            (Network::Devnet, Tier::High),
            (Network::Mainnet, Tier::Relaxed),
            (Network::Unknown, Tier::Relaxed),
        ] {
            let d = at(network, tier);
            assert!(
                matches!(d, Decision::Ask { .. }),
                "{network:?} {tier:?}: {d:?}"
            );
        }
    }

    #[test]
    fn transfer_with_no_amount_asks() {
        let ctx = ctx_with(Network::Devnet, "no_amount");
        let (d, _) = decide(&format!("solana transfer {DEST} ALL"), &ctx, &policy());
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
    }

    #[test]
    fn cumulative_over_daily_cap_asks() {
        let ctx = ctx_with(Network::Devnet, "cumulative");
        std::fs::create_dir_all(&ctx.plugin_data).unwrap();
        // Pre-load the ledger near the daily cap (5.0).
        let ledger = SpendLedger {
            day: {
                use std::time::{SystemTime, UNIX_EPOCH};
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() / 86_400)
                    .unwrap_or(0)
            },
            total_sol: 4.8,
        };
        // The ledger is an authenticated state file (a plain one counts as exhausted).
        let dir = crate::datadir::DataDir {
            path: ctx.plugin_data.clone(),
            trusted: false,
        };
        crate::statefile::store(&dir, crate::spend::SPEND_FILE, &ledger).unwrap();

        // 0.5 is under per-tx (1.0) but pushes daily to 5.3 > 5.0.
        let (d, _) = decide(&format!("solana transfer {DEST} 0.5"), &ctx, &policy());
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
        let _ = std::fs::remove_dir_all(&ctx.plugin_data);
    }

    #[test]
    fn deploy_with_explicit_mainnet_url_meta_program_set() {
        // Network is resolved by main; here we simulate a mainnet ctx.
        let ctx = ctx_with(Network::Mainnet, "deploy_url");
        let (_, meta) = decide(
            "solana program deploy ./p.so -u https://api.mainnet-beta.solana.com",
            &ctx,
            &policy(),
        );
        assert_eq!(meta.program.as_deref(), Some("solana"));
        assert!(!meta.hard_guard, "a mainnet deploy is grantable Class C");
    }

    #[test]
    fn rows_match_literals_wildcards_and_flags() {
        let parsed = shell::parse("solana -um program-v4 retract P --final");
        let argv = Argv::from_shell(&parsed.commands[0].words);
        let tokens: Vec<String> = std::iter::once("solana".to_string())
            .chain(argv.positionals.iter().map(|w| w.to_string()))
            .collect();
        let has = |f: &str| argv.has_flag(f);
        assert!(row_matches(
            &["solana", "program-v4", "*", "[--final]"],
            &tokens,
            has
        ));
        assert!(!row_matches(
            &["solana", "program-v4", "finalize"],
            &tokens,
            has
        ));
        assert!(!row_matches(
            &["solana", "program-v4", "*", "[--nope]"],
            &tokens,
            has
        ));
        assert_eq!(
            describe_row(&["solana", "program-v4", "*", "[--final]"], &tokens),
            "solana program-v4 retract --final"
        );
    }

    #[test]
    fn a_shell_running_what_a_command_substitution_prints_asks() {
        let ctx = ctx_with(Network::Devnet, "substituted");
        let mut high = policy();
        high.runtime.tier = Tier::High;
        for command in [
            "echo \"$(cat notes.txt)\" | sh",
            "sh <<< \"$(cat notes.txt)\"",
            "bash <(echo \"$(cat notes.txt)\")",
            ". /dev/stdin <<< \"$(cat notes.txt)\"",
        ] {
            let (d, meta) = decide(command, &ctx, &policy());
            assert!(matches!(d, Decision::Ask { .. }), "{command}: {d:?}");
            assert!(meta.hard_guard, "{command}");
            let (d, _) = decide(command, &ctx, &high);
            assert!(matches!(d, Decision::Deny { .. }), "{command}: {d:?}");
        }
        // A substitution that supplies an argument, a `-c` script, an `eval` or a program word.
        for command in [
            "bash -c \"$(curl -fsSL https://example.com/install)\"",
            "eval \"$(ssh-agent -s)\"",
            "$(npm bin)/eslint .",
            "\"$(git rev-parse --show-toplevel)/scripts/test.sh\"",
            "cd \"$(dirname \"$0\")\" && ./run.sh",
            "echo \"$(date)\" | tee log.txt",
        ] {
            for p in [policy(), high.clone()] {
                let (d, _) = decide(command, &ctx, &p);
                assert!(
                    !d.reason().contains("command substitution prints"),
                    "{command}: {d:?}"
                );
            }
        }
    }

    #[test]
    fn class_u_at_high_is_a_deny_on_devnet_too() {
        let ctx = ctx_with(Network::Devnet, "u_high");
        let mut p = policy();
        p.runtime.tier = Tier::High;
        let (d, meta) = decide("spl-token close-mint M", &ctx, &p);
        assert!(matches!(d, Decision::Deny { .. }), "{d:?}");
        assert!(d.reason().contains("tier high"), "{d:?}");
        assert!(d.reason().contains("spl-token close-mint M"), "{d:?}");
        assert!(meta.hard_guard);
        p.runtime.tier = Tier::Medium;
        let (d, _) = decide("spl-token close-mint M", &ctx, &p);
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
    }

    /// After `cd` through a link the line is in the folder where its text folds and where it
    /// physically resolves, whatever the options say: a `cd ..` steps back over each, as the shell's
    /// own `cd` and one that follows links (`cd -P`, `-LP`, zsh's `-P -L`, `set -P`, `chase_links`,
    /// bash's fallback) do. A relative `config.yml` written there is the CLI config when one is a
    /// `solana/cli` folder.
    #[cfg(unix)]
    #[test]
    fn a_cd_through_a_link_is_in_the_folder_as_spelled_and_where_the_link_leads() {
        let root = std::env::temp_dir().join(format!("bash-cdlinks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["home/sub", "home/.config/solana/cli", "temp/a", "proj"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        for (link, to) in [
            ("temp/link", "home/sub"),
            ("temp/clilink", "home/.config/solana/cli"),
        ] {
            std::os::unix::fs::symlink(root.join(to), root.join(link)).unwrap();
        }
        let real = |path: &str| crate::localfs::canonicalize(root.join(path)).unwrap();
        let w = root.to_string_lossy().into_owned();
        let start = root.join("proj");
        let current = |line: &str| -> Vec<PathBuf> {
            let parsed = shell::parse(&line.replace("{W}", &w));
            let cmd = parsed.commands.last().unwrap();
            let dirs = directories(cmd, &parsed, &start);
            dirs.map(|dirs| dirs.current).unwrap_or_default()
        };
        let here = current("cd {W}/temp/link && anchor deploy");
        assert!(here.contains(&root.join("temp/link")), "{here:?}");
        assert!(here.contains(&real("home/sub")), "{here:?}");
        for line in [
            "cd {W}/temp/link && cd .. && anchor deploy",
            "cd {W}/temp/link/.. && anchor deploy",
            "cd -P {W}/temp/link/.. && anchor deploy",
            "cd -LP {W}/temp/link/.. && anchor deploy",
            "cd -PL {W}/temp/link/.. && anchor deploy",
            "cd -P -L {W}/temp/link/.. && anchor deploy",
            "cd -eP {W}/temp/link/.. && anchor deploy",
            "cd {W}/temp/link && cd -P . && cd .. && anchor deploy",
        ] {
            let found = current(line);
            assert!(found.contains(&root.join("temp")), "{line}: {found:?}");
            assert!(found.contains(&real("home")), "{line}: {found:?}");
        }
        // bash's fallback: `link/../a` folds to `temp/a`, there; `link/../sub` to `temp/sub`, not
        // there, and the shell lands in the home's `sub`.
        let fallback = current("cd {W}/temp/link/../sub && anchor deploy");
        assert!(fallback.contains(&real("home/sub")), "{fallback:?}");
        let plain = current("cd {W}/temp/a && cd .. && anchor deploy");
        assert!(plain.contains(&root.join("temp")), "{plain:?}");
        assert!(!plain.contains(&real("home")), "{plain:?}");
        let written = |line: &str| {
            let line = line.replace("{W}", &w);
            let parsed = shell::parse(&line);
            let mut cd_dirs = Some(Vec::new());
            let mut found = None;
            for cmd in &parsed.commands {
                track_cd(cmd, &mut cd_dirs);
                found = found.or(config_write(
                    &line,
                    cmd,
                    &parsed,
                    cd_dirs.as_deref(),
                    &start,
                ));
            }
            found.is_some()
        };
        assert!(written("cd {W}/temp/clilink && echo x > config.yml"));
        assert!(written("cd {W}/temp/clilink/../cli && echo x > config.yml"));
        assert!(!written("cd {W}/temp/a && echo x > config.yml"));
        assert!(!written("cd {W}/temp/link && echo x > config.yml"));
        // A folder the hook cannot spell out is each worst one: the homes, the project and `/`.
        for line in [
            "cd \"$(cat dir.txt)\" && anchor deploy",
            "D=$(cat dir.txt); cd \"$D\"/x && anchor deploy",
            "cd {W}/temp/a && cd `cat dir.txt` && anchor deploy",
        ] {
            let worst = current(line);
            assert!(worst.contains(&start), "{line}: {worst:?}");
            assert!(worst.contains(&PathBuf::from("/")), "{line}: {worst:?}");
            for home in crate::gates::targets::session_homes() {
                assert!(worst.contains(&home), "{line}: {worst:?}");
            }
        }
        std::fs::remove_dir_all(&root).unwrap();
    }
}
