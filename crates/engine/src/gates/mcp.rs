//! MCP tool gate.

use std::path::Path;

use serde_json::Value;

use crate::context::Context;
use crate::gate::{GateMeta, Scope, Verdict};
use crate::grants::{MAX_GRANTED_CU_PRICE, MAX_GRANTED_FEE_LAMPORTS};
use crate::io::Decision;
use crate::policy::tier::Tier;
use crate::policy::Policy;
use crate::session::{self, Flow, Keys, Move, SessionMeta};

/// One of ai-kit's MCP tool-name denies (`firewall.sh` `DENY_MCP_*`): the tool on `server`
/// is refused by name from tier `from` up, whatever its arguments.
struct NameRule {
    server: &'static str,
    tool: &'static str,
    from: Tier,
    what: &'static str,
}

/// ai-kit's tool-name denies, tier for tier. Medium and High refuse context-mode's executor,
/// fetcher and directory indexer and Playwright's code runner and raw HTTP client; High also
/// refuses Playwright's in-page evaluator and Cloudflare's `execute`. Off and Relaxed keep
/// every tool and rely on the content checks.
const NAME_RULES: &[NameRule] = &[
    NameRule {
        server: "context-mode",
        tool: "ctx_execute",
        from: Tier::Medium,
        what: "runs arbitrary code outside the OS sandbox",
    },
    NameRule {
        server: "context-mode",
        tool: "ctx_execute_file",
        from: Tier::Medium,
        what: "runs arbitrary code outside the OS sandbox",
    },
    NameRule {
        server: "context-mode",
        tool: "ctx_batch_execute",
        from: Tier::Medium,
        what: "runs arbitrary commands outside the OS sandbox",
    },
    NameRule {
        server: "context-mode",
        tool: "ctx_fetch_and_index",
        from: Tier::Medium,
        what: "fetches any URL outside the OS sandbox",
    },
    NameRule {
        server: "context-mode",
        tool: "ctx_index",
        from: Tier::Medium,
        what: "indexes any directory outside the read fence",
    },
    NameRule {
        server: "playwright",
        tool: "browser_run_code_unsafe",
        from: Tier::Medium,
        what: "runs arbitrary code in the Playwright process",
    },
    NameRule {
        server: "playwright",
        tool: "browser_network_request",
        from: Tier::Medium,
        what: "sends arbitrary HTTP requests outside the OS sandbox",
    },
    NameRule {
        server: "playwright",
        tool: "browser_evaluate",
        from: Tier::High,
        what: "runs arbitrary JavaScript in the page",
    },
    NameRule {
        server: "cloudflare",
        tool: "execute",
        from: Tier::High,
        what: "runs arbitrary JavaScript against the Cloudflare API",
    },
];

/// ai-kit's tool-name rule for `tool_name` at `tier`: a deny when the tool is one the kit
/// refuses by name at that tier (see [`NAME_RULES`]), `None` otherwise.
///
/// The server segment matches its name as added (`mcp__context-mode__…`) or as a plugin
/// registers it (`mcp__plugin_<plugin>_context-mode__…`); the tool segment matches exactly.
/// No allocation; below Medium it returns at the first comparison.
pub fn decide_name(tool_name: &str, tier: Tier) -> Option<Verdict> {
    let (tool, rule) = name_rule(tool_name, tier)?;
    Some(Verdict::Deny(format!(
        "safe-ai-skill refuses `{tool}` by name at tier {}, because it {}; run the work through \
         Bash, where the sandbox and the Bash gates apply, or lower the tier with \
         `safe-ai-skill tier`.",
        tier.label(),
        rule.what
    )))
}

/// [`decide_name`] for a call that does not name its server, judged as the server of the strictest
/// rule for its tool ([`strictest_server`]): the verdict is that rule's, and the reason says the
/// server is not named instead of naming the one assumed.
pub fn decide_name_unnamed(tool_name: &str, tier: Tier) -> Option<Verdict> {
    let (tool, _) = name_rule(tool_name, tier)?;
    Some(Verdict::Deny(format!(
        "safe-ai-skill refuses `{tool}` by name at tier {}: the call does not name its MCP server, \
         so the strictest rule known for a tool called `{tool}` applies, and it refuses the tool \
         from this tier on; run the work through Bash, where the sandbox and the Bash gates apply, \
         or lower the tier with `safe-ai-skill tier`.",
        tier.label()
    )))
}

/// The tool segment of `tool_name` and the [`NAME_RULES`] entry that refuses it at `tier`.
fn name_rule(tool_name: &str, tier: Tier) -> Option<(&str, &'static NameRule)> {
    if tier < Tier::Medium {
        return None;
    }
    let rest = tool_name.strip_prefix("mcp__")?;
    let (server, tool) = rest.split_once("__")?;
    let rule = NAME_RULES
        .iter()
        .find(|r| r.tool == tool && tier >= r.from && server_is(server, r.server))?;
    Some((tool, rule))
}

/// The server of the strictest of [`NAME_RULES`] for `tool`, the one that refuses it from the lowest
/// tier: what a call that names the tool but not its server (Grok's Agents Window without
/// `mcp_server_name`) is judged as, so no server's rule is missed. `None` for a tool no rule names.
pub fn strictest_server(tool: &str) -> Option<&'static str> {
    let rules = NAME_RULES.iter().filter(|r| r.tool == tool);
    rules.min_by_key(|r| r.from).map(|r| r.server)
}

/// Whether the server segment `seg` is `name`, as added or under a plugin prefix
/// (`plugin_<plugin>_<name>`).
pub(crate) fn server_is(seg: &str, name: &str) -> bool {
    seg == name
        || (seg.starts_with("plugin_")
            && seg.len() > name.len()
            && seg.ends_with(name)
            && seg.as_bytes()[seg.len() - name.len() - 1] == b'_')
}

/// MCP tools whose schema gives `amount` in the smallest units of the token they move, as
/// `(server, tool)`. On a call that spends native SOL or wSOL on Solana, that amount is lamports
/// ([`takes_base_units`]). PayBox's tool descriptions (December 2026): `request_swap` keeps
/// "`amount` as the user's requested size in smallest units of the source token", and
/// `request_transfer` takes "`amount` in the token's smallest units (wei/lamports/base units)".
/// Any other tool keeps a bare `amount` in SOL, the larger unit: reading lamports where a tool
/// takes SOL would under-read by 10^9.
const BASE_UNIT_TOOLS: &[(&str, &str)] =
    &[("paybox", "request_swap"), ("paybox", "request_transfer")];

/// Keys of [`BASE_UNIT_TOOLS`] that state what a call is worth in another currency, not an amount
/// it spends (PayBox's `value_cents`).
const BASE_UNIT_NOT_SPENT: &[&str] = &["value_cents"];

/// Whether `tool_name` is one of [`BASE_UNIT_TOOLS`]: its server added under that name, a plugin's
/// (`plugin_<plugin>_<name>`) or a claude.ai connector's (`claude_ai_<Name>`), case folded, and the
/// tool exactly.
fn takes_base_units(tool_name: &str) -> bool {
    let Some((server, tool)) = tool_name
        .strip_prefix("mcp__")
        .and_then(|rest| rest.split_once("__"))
    else {
        return false;
    };
    let server = server.to_ascii_lowercase();
    BASE_UNIT_TOOLS.iter().any(|(name, t)| {
        *t == tool && (server_is(&server, name) || server.strip_prefix("claude_ai_") == Some(name))
    })
}

/// An integral number of base units (`500000000`, `"500000000"`), in those units: a tool of
/// [`BASE_UNIT_TOOLS`] takes no other amount.
fn whole_units(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_u64().map(|n| n as f64),
        Value::String(s) => {
            let s = s.trim();
            let digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
            digits.then(|| s.parse::<f64>().ok()).flatten()
        }
        _ => None,
    }
}

/// Gate a sensitive MCP tool call.
///
/// Returns the natural decision (before relaxation) and a [`GateMeta`]. The caller
/// (`main.rs`) applies the relaxation layer.
///
/// Fast path: a tool whose name does not match `policy.mcp.sensitive_name_pattern` AND
/// whose payload carries no value-moving signal returns `(Defer, GateMeta::unknown())`
/// immediately — this is the overwhelming majority of MCP calls (reads).
///
/// Sensitive path: when the name matches OR the payload carries an amount + destination
/// signal, the call is classified (Authority / Destructive / Transfer / Swap / Other), the SOL
/// amount is parsed where derivable (lamports are divided by 1e9), and the program /
/// destination / mint are recorded in [`GateMeta`]. Authority and destructive calls, token
/// transfers and staking are hard guards. The decision is [`Decision::Ask`]; value-moving MCP
/// calls are never hard-allowed here. A swap is `Scope::Swap`, with the mint its payload names (the
/// output mint when it names both sides) recorded as its program, and as its destination when the
/// payload names none, so a `swap` grant limited with `--programs` or `--to` matches it
/// ([`crate::grants`]).
pub fn decide(
    tool_name: &str,
    payload: Option<&Value>,
    ctx: &Context,
    policy: &Policy,
) -> (Decision, GateMeta) {
    // ai-kit's tool-name denies come first: from their tier up, the tool is refused whatever
    // its arguments, under a hard guard so no grant lifts it.
    if let Some(verdict) = decide_name(tool_name, policy.tier()) {
        return (verdict.into(), GateMeta::new(Scope::Other, true));
    }
    // High-risk MCP class gating runs next: a known-dangerous server/tool (wallet
    // signing, key custody, …) is gated even when its verb is absent from the
    // sensitive-name pattern (e.g. `signTransaction` — "sign" *is* in the pattern, but
    // `signMessage` and key-custody surfaces may not be). This is the kit's most
    // dangerous MCP surface, so it cannot fall through the fast path.
    if let Some((kind, decision_word)) = high_risk_class(tool_name, policy) {
        // Below Medium a wallet-signing server's reads (balances, addresses, prices, positions,
        // its session login) are judged like any other call; everything else keeps the ask.
        let read = kind == "wallet_signing"
            && decision_word != "deny"
            && policy.tier() < Tier::Medium
            && is_wallet_read(tool_name, payload);
        if !read {
            let reason = high_risk_reason(kind, short_name(tool_name));
            let decision = match decision_word {
                "deny" => Decision::Deny { reason },
                _ => Decision::Ask { reason },
            };
            return (decision, GateMeta::new(Scope::Other, false));
        }
    }
    // Routed tools (Helius `heliusWrite`, …) carry the verb in `tool_input.action`, not the
    // tool name, possibly nested under `params`/`args` (depth ≤ 3). Classify from the tool
    // name AND the action together, using token-boundary matching so `display`/`design`/
    // `minted` do not match `pay`/`sign`/`mint`.
    let actions = payload.map(extract_actions).unwrap_or_default();
    let action_tokens: Vec<String> = actions
        .iter()
        .flat_map(|a| without_read_prefix(name_tokens(a)))
        .collect();
    let mut class_tokens = name_tokens(tool_name);
    class_tokens.extend(action_tokens.iter().cloned());
    let tool_tokens = name_tokens(short_name(tool_name));
    // A wallet or payment surface of any chain gates for everyone; the authority names only a
    // Solana token or program has are a Solana rule ([`Policy::solana`]).
    let solana = policy.solana();
    let wallet_ctx = is_wallet_context(&class_tokens)
        || (solana
            && (names_token_authority(&without_read_prefix(tool_tokens.clone()))
                || names_token_authority(&action_tokens)));

    let pattern = &policy.mcp.sensitive_name_pattern;
    let name_sensitive = tokens_match_sensitive(&class_tokens, pattern, wallet_ctx) || {
        let mut unread = without_read_prefix(tool_tokens.clone());
        unread.extend(action_tokens.iter().cloned());
        wallet_ctx && names_defi_verb(&unread, pattern)
    };
    // A call that only reads (`getQuote`, a routed `getTokenAccounts`): its amounts are a query.
    let reads = if actions.is_empty() {
        without_read_prefix(tool_tokens.clone()).is_empty()
    } else {
        actions
            .iter()
            .all(|a| without_read_prefix(name_tokens(a)).is_empty())
    };
    let base_units = takes_base_units(tool_name);
    let signal = payload.and_then(|p| payload_signal(p, reads, false, base_units));
    // Staking verbs gate even when a user-trimmed pattern lacks them; `undelegate` (also a DNS
    // word) counts only on a call the pattern already gates.
    let staking = is_staking(&class_tokens)
        || (name_sensitive && class_tokens.iter().any(|t| t == "undelegate"));

    // An authority or destructive verb in the tool segment or the action is a hard guard
    // whatever transfer verb sits beside it (`transferMintAuthority`, `burnAndSend`). The
    // server segment names the server, not the action, so `mcp__burn-tracker__sendSol` is a
    // SOL send. On a wallet surface such a verb gates even when the sensitive pattern lacks it
    // (`freezeAccount`, `approve`), unless it follows a read verb (`getFreezeStatus`) or acts
    // on something that is no Solana object (`approveFinding`, `revokeCertificate`).
    let call_tokens: Vec<String> = tool_tokens.iter().chain(&action_tokens).cloned().collect();
    let guard = guarded_scope(&call_tokens, true);
    let guard_gates = wallet_ctx && guard.is_some() && {
        let mut unread = without_read_prefix(tool_tokens);
        unread.extend(action_tokens);
        guarded_scope(&unread, false).is_some() && on_solana_objects(&unread)
    };

    // Fast path: no sensitive verb, no staking or guarded verb, and no value-moving payload
    // signal.
    if !name_sensitive && !staking && !guard_gates && signal.is_none() {
        return (Decision::Defer, GateMeta::unknown());
    }

    // Staking / delegation has no destination but still moves value out of liquid control; its
    // scope stays `Other`, with a stake-specific reason.
    let kinds = payload.map(payload_kinds).unwrap_or_default();
    let scope = match guard {
        Some(guarded) => guarded,
        None if staking => Scope::Other,
        None => match classify_scope(&class_tokens) {
            // A transfer that hands over an authority or ownership (`newAuthority`, `newOwner`).
            Scope::Transfer if kinds.authority => Scope::Authority,
            other => other,
        },
    };
    let guarded = matches!(scope, Scope::Authority | Scope::Destructive | Scope::Deploy);
    // A swap's amount is SOL only when the swap spends SOL ([`swap_spend`]). Its side keys
    // (`inputMint`, `output_mint`, `src_token`) stand in for the mint a value-moving payload names.
    let server_tokens = name_tokens(server_segment(tool_name));
    let spend =
        (scope == Scope::Swap).then(|| swap_spend(payload, &kinds, &call_tokens, &server_tokens));
    let signal = match signal {
        None if spend.is_some() => payload.and_then(|p| payload_signal(p, reads, true, base_units)),
        signal => signal,
    };
    // A token transfer moves value in TOKEN units, never SOL: no SOL grant or cap covers it
    // so it is never relaxed and carries no SOL amount. A transfer is one whatever its
    // tool is called when its tool or action names a token or another asset (`transferSpl`,
    // `send_ETH`), when its server does and the call does not name SOL (`mcp__spl__transfer`),
    // or when its payload names a mint (the wSOL mint too: an SPL transfer of wrapped SOL is
    // still a token transfer), a token amount or account, or a token program.
    let token_units = is_token_transfer(&class_tokens)
        || (scope == Scope::Transfer
            && (has_token_word(&call_tokens)
                || ((has_token_word(&server_tokens)
                    || server_tokens
                        .iter()
                        .any(|t| OTHER_CHAINS.contains(&t.as_str())))
                    && !names_sol(&call_tokens))
                || kinds.token));

    let mut meta = GateMeta::new(scope, false);
    let dest = signal.as_ref().and_then(|s| s.destination.clone());
    let mint = signal.as_ref().and_then(|s| s.mint.clone());
    // A SOL transfer's amount is grantable; a token transfer's is not (token units), nor is an
    // authority or destructive call's, so it is dropped so no SOL grant can be matched to it. A
    // swap's is grantable when it spends SOL, or, naming no input, when the amount's key names
    // SOL or lamports.
    let read = signal.as_ref().and_then(|s| s.amount_sol);
    let amount = if token_units || guarded {
        None
    } else {
        match spend {
            None | Some(Spend::Sol) => read,
            Some(Spend::Unnamed) => {
                read.filter(|_| signal.as_ref().is_some_and(|s| s.amount_names_sol))
            }
            Some(Spend::Token | Spend::ExactOut | Spend::Hidden) => None,
        }
    };
    // A tool that takes base units gives lamports only where it spends SOL on Solana: a swap whose
    // input is SOL, or a send of the native token on a chain the call names as Solana.
    let amount = amount.filter(|_| {
        !base_units
            || spend == Some(Spend::Sol)
            || (spend.is_none() && kinds.solana_chain && !kinds.other_chain)
    });

    meta.amount_sol = amount;
    meta.destination = dest.clone();
    // Never relaxable: authority changes, approvals, freezes, closes and burns; staking and
    // delegation; token transfers; a pre-built transaction; any value-moving call
    // whose SOL amount cannot be read (an unknown field, `transfer_all`, a non-numeric value)
    // or is given twice with different values; and one that sets a fee or tip no grant covers.
    // Grants and the SOL budget they carry are a Solana rule: without it nothing relaxes the ask.
    let fee_unbudgeted = signal.as_ref().is_some_and(|s| s.fee_unbudgeted);
    if guarded
        || staking
        || token_units
        || kinds.opaque
        || kinds.send_all
        || signal.as_ref().is_some_and(|s| s.ambiguous)
        || fee_unbudgeted
        || (amount.is_none() && matches!(scope, Scope::Transfer | Scope::Swap))
        || !solana
    {
        meta.hard_guard = true;
    }
    // SOL a transfer sends to or from a session key counts against its cap ([`crate::session`]).
    let sends_sol = scope == Scope::Transfer && !token_units && !staking;
    let capped = sends_sol && solana && policy.tier() >= Tier::Relaxed;
    if let Some(payload) = payload.filter(|_| capped) {
        match session_moves(payload, amount, &Keys::load(&ctx.plugin_data)) {
            Ok(moves) => meta.session = moves.into_boxed_slice(),
            Err(reason) => return (Decision::Deny { reason }, meta),
        }
    }
    let fee_note = if fee_unbudgeted {
        "; it sets a fee or tip no grant covers"
    } else {
        ""
    };
    let swap_note = match spend {
        Some(Spend::Token) => "; it spends a token, not SOL, so no SOL grant covers it",
        Some(Spend::ExactOut) => {
            "; an exact-output swap names what it buys, not the SOL it spends, so no grant \
             covers it"
        }
        Some(Spend::Hidden) => {
            "; it names an amount where the gate reads none (in a nested object or a list), so no \
             grant covers it"
        }
        Some(Spend::Unnamed) if read.is_some() && amount.is_none() => {
            "; it names no input mint and its amount names no unit, so no grant covers it"
        }
        _ => "",
    };

    let short_tool = actions
        .first()
        .map(String::as_str)
        .unwrap_or_else(|| short_name(tool_name));

    let reason = match scope {
        Scope::Authority => format!(
            "MCP authority action: {short_tool} (an authority or ownership change, approval, \
             revocation or freeze; a hard guard, so no grant relaxes it) — approve to proceed"
        ),
        Scope::Destructive => format!(
            "MCP destructive action: {short_tool} (a close or burn; a hard guard, so no grant \
             relaxes it) — approve to proceed"
        ),
        Scope::Deploy => format!(
            "MCP deploy or upgrade: {short_tool} (an MCP call names no cluster; a hard guard, \
             so no grant relaxes it) — approve to proceed"
        ),
        Scope::Swap => {
            // A swap grant limited by `--programs` or `--to` matches this mint.
            if let Some(m) = mint.clone() {
                meta.program = Some(m.clone());
                meta.destination = meta.destination.or(Some(m));
            }
            format!(
                "MCP swap: {short_tool}{}{swap_note}{fee_note}",
                match &mint {
                    Some(m) => format!(" (mint {})", truncate(m)),
                    None => String::new(),
                }
            )
        }
        // Staking / delegation moves value out of liquid control even without a destination
        // address. `Scope` has no `Stake` variant, so it stays `Scope::Other` but carries a
        // stake-specific reason. Its SOL amount (if readable) is shown but never grants it.
        _ if staking => {
            let amt_str = stake_amount(payload)
                .map(|a| format!("{a} SOL"))
                .unwrap_or_else(|| "unspecified amount".to_string());
            format!("MCP staking/delegation: {short_tool} ({amt_str}) — approve to proceed")
        }
        _ if token_units => {
            let dest_str = dest
                .as_deref()
                .map(truncate)
                .unwrap_or_else(|| "unknown destination".to_string());
            format!(
                "MCP token transfer: {short_tool} → {dest_str} (token units, so no SOL grant \
                 covers it) — approve to proceed"
            )
        }
        // A message a wallet or payment tool sends, with no amount: not called a transfer.
        _ if signal.is_none() && is_message_send(&call_tokens) => format!(
            "MCP message send: {short_tool} (no amount, so no grant covers it) — approve to \
             proceed"
        ),
        _ => {
            let dest_str = dest
                .as_deref()
                .map(truncate)
                .unwrap_or_else(|| "unknown destination".to_string());
            let amt_str = amount
                .map(|a| format!("{a} SOL"))
                .unwrap_or_else(|| "amount not readable, so no grant covers it".to_string());
            format!("MCP value transfer: {short_tool} → {dest_str} ({amt_str}{fee_note})")
        }
    };

    (Decision::Ask { reason }, meta)
}

/// A value-moving payload signal extracted from an MCP tool payload.
struct PayloadSignal {
    amount_sol: Option<f64>,
    destination: Option<String>,
    mint: Option<String>,
    /// Which amount the server uses is unknown: two differ (under different keys, or at the
    /// top level and in `args`), one is not a number, or one has unknown units. No grant
    /// covers it.
    ambiguous: bool,
    /// The call sets a fee or tip no grant covers ([`unbudgeted_fee`]).
    fee_unbudgeted: bool,
    /// Every SOL or lamport amount key read names its unit (`solAmount`, `lamports`), rather
    /// than being a bare or UI amount (`amount`, `uiAmount`) of whatever token the call moves.
    amount_names_sol: bool,
}

/// Nesting keys routed MCP tools put their real parameters under.
const NEST_KEYS: &[&str] = &[
    "params",
    "args",
    "input",
    "arguments",
    "request",
    "payload",
    "body",
];
/// Maximum nesting depth searched under [`NEST_KEYS`].
const MAX_NEST: usize = 4;
/// Largest string-encoded JSON object (`"args": "{…}"`) parsed while searching.
const MAX_NESTED_JSON: usize = 64 * 1024;

/// What an amount key counts in.
#[derive(Clone, Copy, PartialEq)]
enum AmountUnit {
    Sol,
    /// Divided by 1e9.
    Lamports,
    /// Not known: never compared with a SOL amount, so beside one the amount is ambiguous.
    Unknown,
}

/// The keys the SOL amount a grant budgets is read from: SOL (`sol`, `amountSol`, `solAmount`,
/// a bare `amount`) and lamports. `tokenAmount`, `inputAmount` and `value` name an amount of
/// unknown units.
const READ_AMOUNT_KEYS: &[(&str, AmountUnit)] = &[
    ("sol", AmountUnit::Sol),
    ("amountSol", AmountUnit::Sol),
    ("solAmount", AmountUnit::Sol),
    ("amount", AmountUnit::Sol),
    ("lamports", AmountUnit::Lamports),
    ("amountLamports", AmountUnit::Lamports),
    ("lamportsAmount", AmountUnit::Lamports),
    ("amountInLamports", AmountUnit::Lamports),
    ("tokenAmount", AmountUnit::Unknown),
    ("inputAmount", AmountUnit::Unknown),
    ("value", AmountUnit::Unknown),
];

/// Words of a key that names an amount (`uiAmount`, `amount_in_sol`, `lamports_amount`,
/// `valueCents`, `qty`).
const AMOUNT_WORDS: &[&str] = &[
    "amount", "amounts", "lamports", "lamport", "value", "qty", "quantity",
];

/// Words beside an amount word that make the key say something about an amount rather than give
/// one (`amountUnit`, `amountDecimals`, `valueType`, `minAmountBps`).
const NOT_AN_AMOUNT_WORDS: &[&str] = &[
    "unit",
    "decimals",
    "decimal",
    "currency",
    "mint",
    "address",
    "account",
    "type",
    "mode",
    "kind",
    "format",
    "symbol",
    "price",
    "bps",
    "percent",
    "percentage",
    "pct",
    "slippage",
    "rate",
    "ratio",
    "id",
    "key",
    "name",
    "label",
];

/// The unit of a key outside [`READ_AMOUNT_KEYS`] that names an amount, case, separators and
/// camel case folded (`AMOUNT`, `uiAmount`, `amount_in_sol`, `AmountInSOL`, `inAmount`):
/// lamports when it names them, SOL when it names SOL or is a bare or UI amount
/// (`uiAmount`, `uiAmountString`), else unknown. A fee or tip ([`unbudgeted_fee`]) names none.
fn named_amount_unit(key: &str) -> Option<AmountUnit> {
    let words = name_tokens(key);
    let has = |set: &[&str]| words.iter().any(|w| set.contains(&w.as_str()));
    let fee = has(FEE_WORDS) || (has(&["price"]) && has(&["compute", "cu"]));
    if fee || has(NOT_AN_AMOUNT_WORDS) || !(has(AMOUNT_WORDS) || words == ["sol"]) {
        return None;
    }
    Some(if has(&["lamports", "lamport"]) {
        AmountUnit::Lamports
    } else if has(&["sol"])
        || words
            .iter()
            .all(|w| matches!(w.as_str(), "amount" | "ui" | "string"))
    {
        AmountUnit::Sol
    } else {
        AmountUnit::Unknown
    })
}

/// Inspect a payload for value-moving keys, looking into nested [`NEST_KEYS`] objects (depth
/// ≤ [`MAX_NEST`]). Returns `Some` only when BOTH an amount-like key AND a destination-like key
/// (or a mint) are present — the signature of a transfer-style call. On a call already judged a
/// swap (`swap`), a key naming the token either side spends or gets ([`side_token_key`]) counts
/// as the mint, and the output side's is recorded when no other mint is.
///
/// The SOL amount comes only from [`READ_AMOUNT_KEYS`]. On a call that does not only read
/// (`reads` false), every other key that names an amount ([`named_amount_unit`]) counts too:
/// a server may read it instead. The amount is ambiguous ([`PayloadSignal::ambiguous`]) when
/// two SOL or lamport amounts differ, one is not a number, or one of unknown units sits beside
/// a SOL amount. On a tool of [`BASE_UNIT_TOOLS`] (`base_units`), a bare `amount` is an integral
/// number of lamports, and [`BASE_UNIT_NOT_SPENT`] keys are no amount.
fn payload_signal(
    payload: &Value,
    reads: bool,
    swap: bool,
    base_units: bool,
) -> Option<PayloadSignal> {
    let mut has_amount = false;
    // A key of [`READ_AMOUNT_KEYS`] in SOL or lamports: the amount is one a grant may budget.
    let mut read_amount = false;
    // SOL and lamport keys, and the values of those that are numbers, in SOL.
    let mut sol_keys = 0usize;
    let mut values: Vec<f64> = Vec::new();
    let mut unknown_units = false;
    // A SOL or lamport key that does not name its unit (`amount`, `uiAmount`).
    let mut bare_unit = false;
    walk_keys(payload, 0, &mut |key, value| {
        if base_units && BASE_UNIT_NOT_SPENT.contains(&key) {
            return;
        }
        let in_base_units = base_units && key == "amount";
        let unit = match READ_AMOUNT_KEYS.iter().find(|(k, _)| *k == key) {
            Some(_) if in_base_units => {
                read_amount = true;
                AmountUnit::Lamports
            }
            Some(&(_, unit)) => {
                read_amount |= unit != AmountUnit::Unknown;
                unit
            }
            None if reads => return,
            None => match named_amount_unit(key) {
                Some(unit) => unit,
                None => return,
            },
        };
        has_amount = true;
        let scale = match unit {
            AmountUnit::Unknown => {
                unknown_units = true;
                return;
            }
            AmountUnit::Sol => 1.0,
            AmountUnit::Lamports => 1.0 / 1_000_000_000.0,
        };
        bare_unit |= !name_tokens(key)
            .iter()
            .any(|w| matches!(w.as_str(), "sol" | "lamports" | "lamport"));
        sol_keys += 1;
        let n = match in_base_units {
            true => whole_units(value),
            false => number(value),
        };
        if let Some(n) = n {
            values.push(n * scale);
        }
    });

    // Every SOL-denominated value, whichever key holds it: the server may read any of them, so
    // two that differ (`amount: 50` beside a decoy `lamports: 1`, `amount: 0.01` beside
    // `uiAmount: 50`) leave the amount unknown.
    let amount_sol = values
        .iter()
        .copied()
        .reduce(f64::max)
        .filter(|_| read_amount);
    // So does an amount key that is not a number (`"amount": "max"` beside a decoy `sol`), or
    // an amount of unknown units beside a SOL one.
    let unreadable = values.len() != sol_keys;
    let ambiguous = values.windows(2).any(|w| w[0] != w[1])
        || unreadable
        || (amount_sol.is_some() && unknown_units);

    let destination = find_all(payload, DESTINATION_KEYS)
        .iter()
        .find_map(|v| v.as_str().map(str::to_string));
    let mut mint = find_all(payload, &["mint", "mintAddress", "outputMint"])
        .iter()
        .find_map(|v| v.as_str().map(str::to_string));
    let mut side_named = false;
    if swap {
        walk_keys(payload, 0, &mut |key, value| {
            let Some((side, flag)) = side_token_key(&name_tokens(key)) else {
                return;
            };
            if side_value(flag, value) == SideValue::Nothing {
                return;
            }
            side_named = true;
            if side == Side::Output && !flag && mint.is_none() {
                mint = value.as_str().map(|s| s.trim().to_string());
            }
        });
    }

    if has_amount && (destination.is_some() || mint.is_some() || side_named) {
        Some(PayloadSignal {
            amount_sol,
            destination,
            mint,
            ambiguous,
            fee_unbudgeted: unbudgeted_fee(payload),
            amount_names_sol: !bare_unit,
        })
    } else {
        None
    }
}

/// Keys that name where a value-moving call sends what it moves.
const DESTINATION_KEYS: &[&str] = &[
    "destination",
    "to",
    "toAddress",
    "recipient",
    "recipientAddress",
    "receiver",
];

/// The session moves of an MCP SOL transfer (`payload`) of `amount` SOL, with the sessions `keys`:
/// to a session key whose public key is a destination value ([`DESTINATION_KEYS`]), from one whose
/// public key is any other value of the call (`from`, `sender`, `owner`, `payer`, …). `Err` is the
/// reason for a deny: an amount the gate cannot read to or from a session key, one that would
/// take it past its cap, or a value that is the public key of a key in the session folder that no
/// readable record holds.
fn session_moves(payload: &Value, amount: Option<f64>, keys: &Keys) -> Result<Vec<Move>, String> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let mut found: Vec<(&SessionMeta, Flow)> = Vec::new();
    let mut unrecorded: Option<&Path> = None;
    walk_keys(payload, 0, &mut |key, value| {
        let Some(value) = value.as_str().map(str::trim) else {
            return;
        };
        let Some(s) = keys.by_pubkey(value) else {
            unrecorded = unrecorded.or_else(|| keys.unrecorded_pubkey(value));
            return;
        };
        let flow = match DESTINATION_KEYS.contains(&key) {
            true => Flow::In,
            false => Flow::Out,
        };
        if !found.iter().any(|(f, w)| f.id == s.id && *w == flow) {
            found.push((s, flow));
        }
    });
    if let Some(file) = unrecorded {
        return Err(keys.unrecorded(file));
    }
    let Some(&(first, flow)) = found.first() else {
        return Ok(Vec::new());
    };
    let Some(sol) = amount else {
        return Err(session::unchecked(
            first,
            flow,
            "an amount the gate cannot read",
        ));
    };
    let lamports = session::to_lamports(sol);
    let moves: Vec<Move> = found
        .into_iter()
        .map(|(s, flow)| Move {
            id: s.id.clone(),
            flow,
            lamports,
        })
        .collect();
    keys.check(&moves)?;
    Ok(moves)
}

/// The wrapped SOL mint, which a swap spends as SOL.
const WSOL_MINT: &str = "So11111111111111111111111111111111111111112";

/// What a swap spends, as far as its call says ([`swap_spend`]).
#[derive(Clone, Copy, Debug, PartialEq)]
enum Spend {
    /// SOL or wSOL: its amount is read as for a SOL transfer.
    Sol,
    /// Another token, or an input the gate cannot read: the amount is in no unit a SOL grant
    /// budgets.
    Token,
    /// An exact-output swap, or one whose direction the gate cannot read: its amount is what it
    /// buys, and no real swap schema names a bound on the SOL it spends.
    ExactOut,
    /// It names an amount where the gate does not read amounts (`quoteResponse.inAmount`, a
    /// list), which the server may spend instead.
    Hidden,
    /// No input named: only an amount whose key names SOL or lamports is read.
    Unnamed,
}

/// The side of a swap whose token a key names.
#[derive(Clone, Copy, PartialEq)]
enum Side {
    Input,
    Output,
}

/// Words of a key naming the token a swap spends (`inputMint`, `input_mint`, `fromToken`,
/// `src_token`, `tokenIn`, `sellTokenMint`, `inputSymbol`) or gets (`outputMint`, `dst_token`,
/// `buyTokenMint`).
const INPUT_SIDE_WORDS: &[&str] = &["input", "in", "from", "src", "source", "sell"];
const OUTPUT_SIDE_WORDS: &[&str] = &["output", "out", "to", "dst", "destination", "buy"];
const SIDE_TOKEN_WORDS: &[&str] = &[
    "mint", "mints", "token", "tokens", "asset", "assets", "currency", "coin", "symbol", "ticker",
];
/// Other words such a key may have (`inputMintAddress`, `fromTokenId`, `sellTokenIsNative`).
const SIDE_OTHER_WORDS: &[&str] = &["address", "addr", "id", "is", "native"];

/// The side whose token a key names, and whether the key is a native-token flag
/// (`sellTokenIsNative`), from its words ([`name_tokens`]). A bare `src` is the input; a key with
/// any other word (`fromTokenAccount`, `inAmount`, `toAddress`) names none.
fn side_token_key(words: &[String]) -> Option<(Side, bool)> {
    if words.len() == 1 && words[0] == "src" {
        return Some((Side::Input, false));
    }
    let has = |set: &[&str]| words.iter().any(|w| set.contains(&w.as_str()));
    let known = words.iter().all(|w| {
        [
            INPUT_SIDE_WORDS,
            OUTPUT_SIDE_WORDS,
            SIDE_TOKEN_WORDS,
            SIDE_OTHER_WORDS,
        ]
        .iter()
        .any(|set| set.contains(&w.as_str()))
    });
    let flag = has(&["native"]);
    if !known || !(has(SIDE_TOKEN_WORDS) || flag) {
        return None;
    }
    match (has(INPUT_SIDE_WORDS), has(OUTPUT_SIDE_WORDS)) {
        (true, false) => Some((Side::Input, flag)),
        (false, true) => Some((Side::Output, flag)),
        _ => None,
    }
}

/// What a side key's value names.
#[derive(Clone, Copy, Debug, PartialEq)]
enum SideValue {
    /// Nothing: no value.
    Nothing,
    /// The wSOL mint.
    Sol,
    /// SOL by name (`"SOL"`, `"wSOL"`, `"solana"`): SOL unless the call names another chain.
    SolText,
    /// The chain's native token (`"native"`, a native flag set): SOL only where the call names
    /// Solana as its chain.
    Native,
    /// Another token, a native flag set to false, or a value the gate cannot read.
    Token,
}

fn side_value(flag: bool, value: &Value) -> SideValue {
    match value {
        Value::Null => SideValue::Nothing,
        Value::String(s) if s.trim().is_empty() => SideValue::Nothing,
        _ if flag => {
            if truthy(value) {
                SideValue::Native
            } else {
                SideValue::Token
            }
        }
        Value::String(s) => {
            let s = s.trim();
            if s == WSOL_MINT {
                return SideValue::Sol;
            }
            match s.to_ascii_lowercase().as_str() {
                "sol" | "wsol" | "solana" => SideValue::SolText,
                "native" => SideValue::Native,
                _ => SideValue::Token,
            }
        }
        _ => SideValue::Token,
    }
}

/// Words of a key giving a swap's direction (`swapMode`, `swap_direction`, `fixedSide`,
/// `swapType`, `amountMode`, `mode`), and the words such a key may have.
const DIRECTION_WORDS: &[&str] = &["mode", "direction", "side", "type"];
const DIRECTION_KEY_WORDS: &[&str] = &[
    "swap",
    "trade",
    "quote",
    "order",
    "fixed",
    "exact",
    "base",
    "amount",
    "mode",
    "direction",
    "side",
    "type",
];
/// Exact-output and exact-input words run together, as values (`ExactOut`, `exact-amount-out`,
/// Raydium's `BaseOut`) and as flags (`exactOut`, `EXACTOUT`, `isBaseInput`, `fixedOutput`).
const EXACT_OUT_FORMS: &[&str] = &[
    "exactout",
    "exactoutput",
    "exactamountout",
    "baseout",
    "baseoutput",
    "fixedout",
    "fixedoutput",
];
const EXACT_IN_FORMS: &[&str] = &[
    "exactin",
    "exactinput",
    "exactamountin",
    "basein",
    "baseinput",
    "fixedin",
    "fixedinput",
];

/// Whether a key and its value make a swap an exact-output one: an exact-output value under any
/// key (`"swapMode": "ExactOut"`, `"swap_direction": "exact-amount-out"`, `"swapType":
/// "BaseOut"`); an exact-output flag set (`exactOut: true`, `EXACTOUT`, `fixedOutput`) or an
/// exact-input one cleared (`isExactIn: false`, `isBaseInput: false`); or a direction key of
/// `out`, `output` or `to` (`amountMode`, `direction`). A key about a swap's or trade's direction
/// (`swapMode`, `fixedSide`, `tradeType`) whose value is neither direction leaves it unread, and
/// counts too; a bare `mode`, `side` or `type` (`"mode": "fast"`) does not.
fn says_exact_out(words: &[String], value: &Value) -> bool {
    let has = |set: &[&str]| words.iter().any(|w| set.contains(&w.as_str()));
    let within = |set: &[&str]| words.iter().all(|w| set.contains(&w.as_str()));
    if value.is_null() || words.is_empty() {
        return false;
    }
    let folded = value.as_str().map(|s| {
        s.chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase()
    });
    let starts = |forms: &[&str], d: &str| forms.iter().any(|f| d.starts_with(f));
    if folded
        .as_deref()
        .is_some_and(|d| starts(EXACT_OUT_FORMS, d))
    {
        return true;
    }
    let joined: String = words
        .iter()
        .map(String::as_str)
        .filter(|w| !matches!(*w, "is" | "swap"))
        .collect();
    if EXACT_OUT_FORMS.contains(&joined.as_str()) {
        return truthy(value);
    }
    if EXACT_IN_FORMS.contains(&joined.as_str()) {
        return !truthy(value);
    }
    if within(DIRECTION_KEY_WORDS) && has(DIRECTION_WORDS) {
        return match folded.as_deref() {
            Some("out" | "output" | "to") => true,
            Some("in" | "input" | "from") => false,
            Some(d) if starts(EXACT_IN_FORMS, d) => false,
            _ => has(&["swap", "trade", "fixed", "exact", "base"]),
        };
    }
    false
}

/// Whether a tool or action name makes the swap an exact-output one (`swapExactOut`,
/// `swap_base_out`, `swapBaseOutput`, `buyexactout`).
fn names_exact_out(tokens: &[String]) -> bool {
    tokens.windows(2).any(|w| {
        matches!(w[0].as_str(), "exact" | "base" | "fixed")
            && matches!(w[1].as_str(), "out" | "output")
    }) || tokens.iter().any(|t| {
        ["exactout", "baseout", "fixedout"]
            .iter()
            .any(|f| t.contains(f))
    })
}

/// Whether a key names an amount ([`READ_AMOUNT_KEYS`], [`named_amount_unit`]).
fn names_amount(key: &str) -> bool {
    READ_AMOUNT_KEYS.iter().any(|(k, _)| *k == key) || named_amount_unit(key).is_some()
}

/// Whether a payload names an amount where [`payload_signal`] does not read amounts: under a key
/// other than [`NEST_KEYS`] (`quoteResponse.inAmount`), in a list, or deeper than [`MAX_NEST`]. A
/// fee's own keys are [`unbudgeted_fee`]'s; a payload too large to read counts.
fn hidden_amount(payload: &Value) -> bool {
    let mut read = 0usize;
    walk_keys(payload, 0, &mut |key, _| {
        read += usize::from(names_amount(key))
    });
    let mut all = 0usize;
    let mut budget = MAX_SCAN_NODES;
    count_amounts(payload, 0, &mut budget, &mut all);
    budget == 0 || all > read
}

fn count_amounts(v: &Value, depth: usize, budget: &mut usize, n: &mut usize) {
    if depth > MAX_SCAN_DEPTH || *budget == 0 {
        *budget = 0;
        return;
    }
    *budget -= 1;
    match v {
        Value::Object(obj) => {
            for (key, val) in obj {
                *n += usize::from(names_amount(key));
                if !name_tokens(key)
                    .iter()
                    .any(|w| FEE_WORDS.contains(&w.as_str()))
                {
                    count_amounts(val, depth + 1, budget, n);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                count_amounts(item, depth + 1, budget, n);
            }
        }
        Value::String(s) => {
            let t = s.trim();
            if s.len() <= MAX_NESTED_JSON && (t.starts_with('{') || t.starts_with('[')) {
                if let Ok(parsed) = serde_json::from_str::<Value>(t) {
                    count_amounts(&parsed, depth + 1, budget, n);
                }
            }
        }
        _ => {}
    }
}

/// What a swap spends ([`Spend`]). The direction, a token input, SOL as the output and the chain
/// are read from every key of the payload ([`payload_kinds`]) and from the tool and action names
/// (`call`; a `sell` spends the token it names) and the server's (`server`, another chain's);
/// a SOL input only where its amount is read ([`walk_keys`]).
fn swap_spend(
    payload: Option<&Value>,
    kinds: &PayloadKinds,
    call: &[String],
    server: &[String],
) -> Spend {
    let other_chain =
        kinds.other_chain || server.iter().any(|t| OTHER_CHAINS.contains(&t.as_str()));
    let native_sol = kinds.solana_chain && !other_chain;
    if kinds.exact_out || names_exact_out(call) {
        return Spend::ExactOut;
    }
    if kinds.input_token
        || (kinds.input_native && !native_sol)
        || (kinds.input_sol_text && other_chain)
    {
        return Spend::Token;
    }
    if payload.is_some_and(hidden_amount) {
        return Spend::Hidden;
    }
    let mut sol_input = false;
    if let Some(p) = payload {
        walk_keys(p, 0, &mut |key, value| {
            if let Some((Side::Input, flag)) = side_token_key(&name_tokens(key)) {
                sol_input |= match side_value(flag, value) {
                    SideValue::Sol => true,
                    SideValue::SolText => !other_chain,
                    SideValue::Native => native_sol,
                    SideValue::Nothing | SideValue::Token => false,
                };
            }
        });
    }
    // Naming no SOL input, a `sell`, or a swap whose output is SOL, spends a token.
    if !sol_input && (call.iter().any(|t| t == "sell") || kinds.output_sol) {
        return Spend::Token;
    }
    // PumpPortal's `denominatedInSol`: `"false"` gives the amount in tokens, what a buy buys;
    // `"true"` in SOL.
    if kinds.denominated_token {
        Spend::ExactOut
    } else if sol_input || kinds.denominated_sol {
        Spend::Sol
    } else {
        Spend::Unnamed
    }
}

/// Key words of a fee or tip the call sets on top of its amount (`prioritizationFeeLamports`,
/// `jitoTipLamports`, `priorityFee`, `tipAmount`).
const FEE_WORDS: &[&str] = &["fee", "fees", "tip", "tips", "priority", "prioritization"];

/// Key words beside a fee word that make a plain value no fee the wallet pays on top: who pays or
/// gets it (`feePayer`, `feeAccount`), a share of the swap itself (`platformFeeBps`,
/// `referralFee`), or how it is chosen (`broadcastFeeType`).
const NOT_A_FEE_WORDS: &[&str] = &[
    "bps",
    "percent",
    "percentage",
    "pct",
    "rate",
    "ratio",
    "account",
    "payer",
    "recipient",
    "receiver",
    "address",
    "wallet",
    "mint",
    "owner",
    "destination",
    "type",
    "mode",
    "percentile",
    "currency",
    "referral",
    "platform",
    "affiliate",
    "integrator",
    "partner",
];

/// Fee values that leave the fee to the server's own default or level (`"auto"`, `"veryHigh"`),
/// as when the key is absent. Folded: lowercase, separators dropped.
const DEFAULT_FEE_VALUES: &[&str] = &[
    "auto", "disabled", "disable", "none", "off", "default", "dynamic", "min", "low", "medium",
    "high", "veryhigh",
];

/// What a fee key's number counts in.
#[derive(Clone, Copy)]
enum FeeUnit {
    /// A compute-unit price (`computeUnitPriceMicroLamports`), compared with
    /// [`MAX_GRANTED_CU_PRICE`].
    MicroLamportsPerUnit,
    Lamports,
    /// SOL, and any fee whose key names no unit: the largest, so a value small in it is small
    /// in every unit.
    Sol,
}

/// The fees a payload sets, read so far.
#[derive(Default)]
struct Fees {
    lamports: f64,
    highest_price: f64,
    unreadable: bool,
}

/// Whether the payload sets a fee or tip no grant covers: more than [`MAX_GRANTED_FEE_LAMPORTS`]
/// in all, a compute-unit price above [`MAX_GRANTED_CU_PRICE`], or one the gate cannot read (a
/// value other than a number or a default level such as `"auto"`, a multiplier, a list). Keys are
/// read where [`find_all`] reads them.
fn unbudgeted_fee(payload: &Value) -> bool {
    let mut fees = Fees::default();
    walk_keys(payload, 0, &mut |key, value| {
        let words = name_tokens(key);
        let has = |set: &[&str]| words.iter().any(|w| set.contains(&w.as_str()));
        let price = has(&["price"]) && has(&["compute", "cu"]);
        if !has(FEE_WORDS) && !price {
            return;
        }
        if value.is_object() || !has(NOT_A_FEE_WORDS) {
            add_fee(&mut fees, &words, value, None, 0);
        }
    });
    fees.unreadable
        || fees.lamports > MAX_GRANTED_FEE_LAMPORTS as f64
        || fees.highest_price > MAX_GRANTED_CU_PRICE as f64
}

/// The unit a fee key's words name, else the one of the fee it sits in, else SOL.
fn fee_unit(words: &[String], outer: Option<FeeUnit>) -> FeeUnit {
    let has = |set: &[&str]| words.iter().any(|w| set.contains(&w.as_str()));
    if has(&["micro", "microlamports"]) || (has(&["price"]) && has(&["compute", "cu", "unit"])) {
        FeeUnit::MicroLamportsPerUnit
    } else if has(&["lamports", "lamport"]) {
        FeeUnit::Lamports
    } else if has(&["sol"]) {
        FeeUnit::Sol
    } else {
        outer.unwrap_or(FeeUnit::Sol)
    }
}

/// Add what one fee value sets to `fees`. An object (`{"priorityLevelWithMaxLamports":
/// {"maxLamports": …}}`) is read key by key, in its key's unit where the inner key names none.
fn add_fee(fees: &mut Fees, words: &[String], value: &Value, outer: Option<FeeUnit>, depth: usize) {
    let unit = fee_unit(words, outer);
    let amount = match value {
        Value::Null | Value::Bool(_) => return,
        Value::Number(_) => number(value),
        Value::String(s) => {
            let folded: String = s
                .trim()
                .chars()
                .filter(|c| !matches!(c, '_' | '-' | ' '))
                .collect::<String>()
                .to_ascii_lowercase();
            if folded.is_empty() || DEFAULT_FEE_VALUES.contains(&folded.as_str()) {
                return;
            }
            number(value)
        }
        Value::Object(inner) if depth < MAX_NEST => {
            for (key, value) in inner {
                let words = name_tokens(key);
                let has = |set: &[&str]| words.iter().any(|w| set.contains(&w.as_str()));
                if has(&["multiplier"]) {
                    fees.unreadable = true;
                } else if value.is_object() || !has(NOT_A_FEE_WORDS) {
                    add_fee(fees, &words, value, Some(unit), depth + 1);
                }
            }
            return;
        }
        Value::Object(_) | Value::Array(_) => None,
    };
    match amount {
        Some(n) if n.is_finite() && n >= 0.0 => match unit {
            FeeUnit::MicroLamportsPerUnit => fees.highest_price = fees.highest_price.max(n),
            FeeUnit::Lamports => fees.lamports += n,
            FeeUnit::Sol => fees.lamports += n * 1_000_000_000.0,
        },
        _ => fees.unreadable = true,
    }
}

/// Call `f` on every key and value of `payload` and of the nested [`NEST_KEYS`] objects,
/// string-encoded JSON included, to depth [`MAX_NEST`]: where [`find_all`] searches.
fn walk_keys(payload: &Value, depth: usize, f: &mut dyn FnMut(&str, &Value)) {
    let Some(obj) = payload.as_object() else {
        return;
    };
    for (key, value) in obj {
        f(key, value);
    }
    if depth >= MAX_NEST {
        return;
    }
    for nest in NEST_KEYS {
        match obj.get(*nest) {
            Some(inner @ Value::Object(_)) => walk_keys(inner, depth + 1, f),
            Some(Value::String(s))
                if s.len() <= MAX_NESTED_JSON && s.trim_start().starts_with('{') =>
            {
                if let Ok(parsed) = serde_json::from_str::<Value>(s) {
                    walk_keys(&parsed, depth + 1, f);
                }
            }
            _ => {}
        }
    }
}

/// Whether a flag value is set: `true`, a non-zero number, or a string other than
/// `false`/`0`/`no`/empty.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|n| n != 0.0),
        Value::String(s) => !matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "" | "false" | "0" | "no"
        ),
        Value::Null => false,
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// The SOL amount of a staking call, read where present (for the reason text only).
fn stake_amount(payload: Option<&Value>) -> Option<f64> {
    let p = payload?;
    let first = |keys: &[&str]| find_all(p, keys).iter().find_map(number);
    first(&["sol", "amountSol", "solAmount"])
        .or_else(|| first(&["lamports"]).map(|n| n / 1_000_000_000.0))
        .or_else(|| first(&["amount"]))
}

/// Every value of any of `keys` in `payload` and in nested [`NEST_KEYS`] objects (shallowest
/// first), to depth [`MAX_NEST`]. A nest value that is a string holding a JSON object
/// (`"args": "{\"amount\":…}"`) is parsed and searched too.
fn find_all(payload: &Value, keys: &[&str]) -> Vec<Value> {
    let mut out = Vec::new();
    collect_keys(payload, keys, 0, &mut out);
    out
}

fn collect_keys(payload: &Value, keys: &[&str], depth: usize, out: &mut Vec<Value>) {
    let Some(obj) = payload.as_object() else {
        return;
    };
    for k in keys {
        if let Some(v) = obj.get(*k) {
            out.push(v.clone());
        }
    }
    if depth >= MAX_NEST {
        return;
    }
    for nest in NEST_KEYS {
        match obj.get(*nest) {
            Some(inner @ Value::Object(_)) => collect_keys(inner, keys, depth + 1, out),
            Some(Value::String(s))
                if s.len() <= MAX_NESTED_JSON && s.trim_start().starts_with('{') =>
            {
                if let Ok(parsed) = serde_json::from_str::<Value>(s) {
                    collect_keys(&parsed, keys, depth + 1, out);
                }
            }
            _ => {}
        }
    }
}

/// The routed `action` verbs of an MCP payload (`tool_input.action`, and any nested under
/// [`NEST_KEYS`]), shallowest first; an array (`["transferSol"]`) counts each string. Every one
/// is classified, since which the server runs is its choice.
fn extract_actions(payload: &Value) -> Vec<String> {
    find_all(payload, &["action"])
        .iter()
        .flat_map(|v| match v {
            Value::String(s) => vec![s.clone()],
            Value::Array(items) => items
                .iter()
                .filter_map(|i| i.as_str().map(str::to_string))
                .collect(),
            _ => Vec::new(),
        })
        .collect()
}

/// Parse a JSON value as an `f64`, accepting numbers and numeric strings.
fn number(v: &Value) -> Option<f64> {
    v.as_f64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

/// Fold a name for matching: drop zero-width, soft-hyphen and combining characters (U+034F, the
/// grapheme joiner, among them), map fullwidth ASCII
/// to ASCII, and map the common Cyrillic/Greek look-alikes of Latin letters (`trаnsfer` with
/// a Cyrillic `а`). Not full NFKC; enough that a look-alike verb still matches.
fn fold(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !matches!(
                c,
                '\u{00AD}'
                    | '\u{0300}'..='\u{036F}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{FEFF}'
            )
        })
        .map(|c| match c {
            '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0).unwrap_or(c),
            'а' | 'α' | 'ɑ' => 'a',
            'в' => 'b',
            'с' | 'ϲ' => 'c',
            'е' | 'ε' => 'e',
            'һ' | 'н' => 'h',
            'і' | 'ι' | 'ı' => 'i',
            'ј' => 'j',
            'к' | 'κ' => 'k',
            'м' => 'm',
            'п' | 'η' => 'n',
            'о' | 'ο' => 'o',
            'р' | 'ρ' => 'p',
            'ѕ' => 's',
            'т' | 'τ' => 't',
            'υ' => 'u',
            'ν' => 'v',
            'х' | 'χ' => 'x',
            'у' => 'y',
            'А' | 'Α' => 'A',
            'В' | 'Β' => 'B',
            'С' => 'C',
            'Е' | 'Ε' => 'E',
            'Н' | 'Η' => 'H',
            'І' | 'Ι' => 'I',
            'К' | 'Κ' => 'K',
            'М' | 'Μ' => 'M',
            'О' | 'Ο' => 'O',
            'Р' | 'Ρ' => 'P',
            'Ѕ' => 'S',
            'Т' | 'Τ' => 'T',
            'Х' | 'Χ' => 'X',
            other => other,
        })
        .collect()
}

/// Split an MCP tool name or action verb into lowercase tokens on the `__`/`.`/`_`/`-`/space
/// delimiters and camelCase boundaries (`heliusWrite` → `["helius", "write"]`,
/// `transferSol` → `["transfer", "sol"]`, `SPLToken` → `["spl", "token"]`), after [`fold`].
/// Token-boundary matching keeps
/// `display`/`design`/`minted` from matching `pay`/`sign`/`mint`.
pub(crate) fn name_tokens(s: &str) -> Vec<String> {
    let chars: Vec<char> = fold(s).chars().collect();
    let mut out = Vec::new();
    let mut cur = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if matches!(c, '_' | '.' | '-') || c.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let prev = i.checked_sub(1).map(|j| chars[j]);
        let next = |k: usize| chars.get(i + k).copied();
        let boundary = c.is_ascii_uppercase()
            && !cur.is_empty()
            && match prev {
                Some(p) if p.is_ascii_lowercase() || p.is_ascii_digit() => true,
                // An acronym's last capital starts the next word (`SPLToken` → `spl`, `token`),
                // unless all that follows is a plural `s` (`NFTs`, `IDs`).
                Some(p) if p.is_ascii_uppercase() => {
                    next(1).is_some_and(|n| n.is_ascii_lowercase())
                        && !(next(1) == Some('s')
                            && !next(2).is_some_and(|n| n.is_ascii_lowercase()))
                }
                _ => false,
            };
        if boundary {
            out.push(std::mem::take(&mut cur));
        }
        cur.push(c.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Verbs that are value-moving only on a wallet / Solana / DeFi server: elsewhere they are
/// everyday tool names (`browser_close`, `ctx_execute`, `executeQuery`, `vercel deploy`,
/// `close_issue`, `browser_submit`), so they count only with [`is_wallet_context`].
const CONTEXT_VERBS: &[&str] = &[
    "deposit",
    "execute",
    "submit",
    "authority",
    "launch",
    "deploy",
    "close",
];

/// Context verbs of DeFi and payments (`place_perp_order`, `add_liquidity`, `cast_vote`,
/// `request_payment`): like [`CONTEXT_VERBS`] they count only with [`is_wallet_context`], and only
/// as a whole token of the tool's own name or its action, not after a read verb there
/// (`get_position`, `list_payments`), nor in the server's name.
const DEFI_VERBS: &[&str] = &[
    "order",
    "position",
    "liquidity",
    "repay",
    "supply",
    "claim",
    "vote",
    "proposal",
    "payment",
    "payments",
];

/// Value verbs that are everyday words elsewhere (`send_message`, `sign_jwt`, `mint_token`,
/// `drain_node`, `upgrade_package`, `burn_after_reading`): like [`CONTEXT_VERBS`] they count
/// only with [`is_wallet_context`], but there they still match run together (`signandsend`).
const WALLET_ONLY_VERBS: &[&str] = &["send", "sign", "mint", "upgrade", "drain", "burn"];

/// Tokens that mark a payment surface (`send_payout`, `sign_x402_payment`, `send_usdc`).
const PAYMENT_CONTEXT: &[&str] = &[
    "payment", "payments", "payout", "payouts", "x402", "usdc", "usdt", "pyusd",
];

/// Tokens that mark a server, tool or action as wallet / Solana / DeFi / transaction surface.
const WALLET_CONTEXT: &[&str] = &[
    "wallet",
    "solana",
    "sol",
    "sak",
    "lamports",
    "spl",
    "defi",
    "dex",
    "jupiter",
    "jup",
    "raydium",
    "orca",
    "meteora",
    "pump",
    "pumpfun",
    "drift",
    "kamino",
    "marginfi",
    "phantom",
    "solflare",
    "backpack",
    "helius",
    "metaplex",
    "onchain",
    "blockchain",
    "crypto",
    "web3",
];

/// Whether the tokens carry a wallet / Solana / DeFi or payment signal.
fn is_wallet_context(tokens: &[String]) -> bool {
    tokens
        .iter()
        .any(|t| WALLET_CONTEXT.contains(&t.as_str()) || PAYMENT_CONTEXT.contains(&t.as_str()))
}

/// Whether the tokens name an authority only a Solana token or program has
/// (`setMintAuthority`, `revoke_freeze_authority`), on whatever server.
fn names_token_authority(tokens: &[String]) -> bool {
    let has = |set: &[&str]| tokens.iter().any(|t| set.contains(&t.as_str()));
    has(AUTHORITY_STEMS) && has(&["mint", "freeze", "upgrade"])
}

/// Whether a [`DEFI_VERBS`] alternative of the sensitive-name `pattern` is one of the tokens.
fn names_defi_verb(tokens: &[String], pattern: &str) -> bool {
    pattern
        .split('|')
        .map(|alt| alt.trim().to_ascii_lowercase())
        .filter(|alt| DEFI_VERBS.contains(&alt.as_str()))
        .any(|alt| tokens.contains(&alt))
}

/// Whether an alternative of the sensitive-name `pattern` matches the tokens. The [`DEFI_VERBS`]
/// are left to [`names_defi_verb`].
///
/// A whole token always matches. A [`CONTEXT_VERBS`] or [`WALLET_ONLY_VERBS`] alternative
/// matches only with `wallet_ctx`. With `wallet_ctx`, any other alternative of 4+ letters
/// also matches inside a token, so run-together spellings on a wallet server (`signandsend`,
/// `TRANSFERSOL`) still gate; on other servers matching stays token-exact.
fn tokens_match_sensitive(tokens: &[String], pattern: &str, wallet_ctx: bool) -> bool {
    pattern
        .split('|')
        .map(str::trim)
        .filter(|alt| !alt.is_empty())
        .any(|alt| {
            let a = alt.to_ascii_lowercase();
            if DEFI_VERBS.contains(&a.as_str()) {
                return false;
            }
            let contextual = CONTEXT_VERBS.contains(&a.as_str());
            if (contextual || WALLET_ONLY_VERBS.contains(&a.as_str())) && !wallet_ctx {
                return false;
            }
            tokens.contains(&a)
                || (wallet_ctx
                    && !contextual
                    && a.len() >= 4
                    && tokens.iter().any(|t| t.contains(a.as_str())))
        })
}

/// Classify the action scope from the tool-name / action tokens.
fn classify_scope(tokens: &[String]) -> Scope {
    let has = |v: &str| tokens.iter().any(|t| t == v);
    // A swap/trade is a value move with its own grant scope.
    if has("swap") || has("trade") || has("buy") || has("sell") {
        Scope::Swap
    } else if has("transfer") || has("send") || has("withdraw") || has("pay") || has("drain") {
        Scope::Transfer
    } else {
        Scope::Other
    }
}

/// Whether the tokens indicate a staking / delegation action (no destination, but still
/// value-moving): `stake`, `unstake`, `delegate`, `deactivate`.
fn is_staking(tokens: &[String]) -> bool {
    tokens
        .iter()
        .any(|t| matches!(t.as_str(), "stake" | "unstake" | "delegate" | "deactivate"))
}

/// Stems that mark an authority or ownership change wherever they appear in a token, so a
/// run-together spelling (`TRANSFER_SETAUTHORITY`, `transferownership`) still counts. Each is
/// specific: `authoritative` contains none of them.
const AUTHORITY_STEMS: &[&str] = &["authority", "authorities", "ownership"];

/// Verbs that use or hand out an authority: authorizing, approving or revoking a delegate,
/// freezing or thawing an account. `authorized` / `unauthorized` are states, not these verbs.
const AUTHORITY_VERBS: &[&str] = &[
    "authorize",
    "authorise",
    "approve",
    "revoke",
    "freeze",
    "unfreeze",
    "thaw",
];

/// Authority words too common elsewhere to gate a call by themselves (`auth`, `assign`), and
/// the holders a set/change/transfer verb hands over (`transferOwner`, `setAdmin`): on a call
/// already gated they make it a hard guard (`transferMintAuth`, `transferAndAssign`).
const WEAK_AUTHORITY_VERBS: &[&str] = &["auth", "assign"];
const HOLDERS: &[&str] = &[
    "owner", "owners", "admin", "admins", "manager", "control", "role", "roles",
];

/// A destructive word too common elsewhere to gate a call by itself: reclaiming rent closes
/// accounts (`reclaimRentAndWithdraw`).
const WEAK_DESTRUCTIVE_VERBS: &[&str] = &["reclaim"];
const HANDOVER_VERBS: &[&str] = &["set", "change", "update", "transfer", "assign"];

/// Verbs that destroy an account or tokens.
const DESTRUCTIVE_VERBS: &[&str] = &["close", "burn"];

/// Program deploys and upgrades: an MCP call names no cluster, so a deploy beside a transfer
/// verb (`upgradeAndWithdraw`) is no transfer a grant may cover.
const DEPLOY_VERBS: &[&str] = &["deploy", "redeploy", "upgrade"];

/// What a guarded verb may be run together with and still count (`closeaccount`, `burnall`,
/// `closeacct`). Any other tail is another word: `closeout`, `closed`, `approved`, `burner`,
/// `thawed`.
const GUARD_OBJECTS: &[&str] = &[
    "", "account", "accounts", "acct", "accts", "ata", "atas", "all", "empty", "mint", "token",
    "tokens",
];

/// The hard-guard scope of an MCP call whose tool-name / action tokens carry a destructive verb
/// ([`DESTRUCTIVE_VERBS`]), an authority one ([`AUTHORITY_STEMS`], [`AUTHORITY_VERBS`]) or,
/// with `weak`, a [`WEAK_AUTHORITY_VERBS`] / holder handover / [`DEPLOY_VERBS`] one; `None`
/// otherwise. A verb matches as a whole token or run together with a [`GUARD_OBJECTS`] word.
fn guarded_scope(tokens: &[String], weak: bool) -> Option<Scope> {
    let verb_in = |verbs: &[&str]| {
        tokens.iter().any(|t| {
            verbs.iter().any(|v| {
                t.strip_prefix(v)
                    .is_some_and(|rest| GUARD_OBJECTS.contains(&rest))
            })
        })
    };
    let handover = || {
        tokens
            .windows(2)
            .any(|w| HANDOVER_VERBS.contains(&w[0].as_str()) && HOLDERS.contains(&w[1].as_str()))
    };
    if verb_in(DESTRUCTIVE_VERBS) || (weak && verb_in(WEAK_DESTRUCTIVE_VERBS)) {
        Some(Scope::Destructive)
    } else if verb_in(AUTHORITY_VERBS)
        || tokens
            .iter()
            .any(|t| AUTHORITY_STEMS.iter().any(|s| t.contains(s)))
        || (weak && (verb_in(WEAK_AUTHORITY_VERBS) || handover()))
    {
        Some(Scope::Authority)
    } else if weak && verb_in(DEPLOY_VERBS) {
        Some(Scope::Deploy)
    } else {
        None
    }
}

/// Words that name a token or another chain's asset rather than SOL (`transferSpl`,
/// `transferChecked`, `sendUsdc`, `send_ETH`).
const TOKEN_WORDS: &[&str] = &[
    "token",
    "tokens",
    "spltoken",
    "spltokens",
    "spl",
    "nft",
    "nfts",
    "cnft",
    "cnfts",
    "asset",
    "assets",
    "mint",
    "checked",
    "withheld",
    "usdc",
    "usdt",
    "pyusd",
    "eth",
    "ether",
    "weth",
    "btc",
    "wbtc",
    "erc20",
    "jito",
    "jitosol",
    "msol",
    "bsol",
    "stsol",
    "bonk",
    "wif",
    "jup",
];

/// Other chains a server may be named after (`mcp__evm__transfer_native`, `mcp__base__send`):
/// its native coin is not SOL.
const OTHER_CHAINS: &[&str] = &[
    "evm",
    "ethereum",
    "eth",
    "base",
    "bitcoin",
    "btc",
    "polygon",
    "arbitrum",
    "optimism",
    "avalanche",
    "avax",
    "bsc",
    "bnb",
    "tron",
    "sui",
    "aptos",
];

/// Words a guarded verb on a wallet surface may act on and still gate by itself
/// (`freezeTokenAccount`, `revokeDelegate`, `setOwnership`).
const SOLANA_OBJECTS: &[&str] = &[
    "account",
    "accounts",
    "acct",
    "accts",
    "ata",
    "atas",
    "token",
    "tokens",
    "mint",
    "mints",
    "spl",
    "nft",
    "nfts",
    "delegate",
    "delegation",
    "owner",
    "authority",
    "authorities",
    "ownership",
    "all",
    "empty",
    "stake",
    "vote",
    "nonce",
    "program",
    "buffer",
    "set",
    "update",
    "change",
    "new",
    "and",
    "then",
    "or",
    "to",
    "from",
    "for",
];

/// Whether every token is a guarded verb, a [`SOLANA_OBJECTS`] word or a [`WALLET_CONTEXT`]
/// word: the call acts on Solana state, not on a finding, certificate or pass.
fn on_solana_objects(tokens: &[String]) -> bool {
    tokens.iter().all(|t| {
        SOLANA_OBJECTS.contains(&t.as_str())
            || WALLET_CONTEXT.contains(&t.as_str())
            || guarded_scope(std::slice::from_ref(t), false).is_some()
    })
}

/// Whether the tokens name a token rather than SOL: a [`TOKEN_WORDS`] word, or `token` run
/// into another (`transferSPLtoken` splits as `sp`, `ltoken`).
fn has_token_word(tokens: &[String]) -> bool {
    tokens
        .iter()
        .any(|t| TOKEN_WORDS.contains(&t.as_str()) || t.contains("token"))
}

/// Whether the tokens name SOL itself (`transferSol`, `sendLamports`).
fn names_sol(tokens: &[String]) -> bool {
    tokens
        .iter()
        .any(|t| matches!(t.as_str(), "sol" | "solana" | "lamports" | "lamport"))
}

/// What a `send` delivers when it sends a message rather than value (`send_message`,
/// `sendEmail`, `send_sms`).
const MESSAGE_WORDS: &[&str] = &[
    "message",
    "messages",
    "msg",
    "email",
    "emails",
    "mail",
    "sms",
    "text",
    "chat",
    "dm",
    "notification",
    "notifications",
    "reply",
    "invite",
    "invitation",
    "reminder",
];

/// Whether the call's tokens send a message: `send` beside a [`MESSAGE_WORDS`] word, with no
/// transaction ([`OPAQUE_WORDS`]), token or SOL word.
fn is_message_send(tokens: &[String]) -> bool {
    let has = |set: &[&str]| tokens.iter().any(|t| set.contains(&t.as_str()));
    has(&["send"])
        && has(MESSAGE_WORDS)
        && !has(OPAQUE_WORDS)
        && !has_token_word(tokens)
        && !names_sol(tokens)
}

/// Whether the tokens indicate a TOKEN (SPL) transfer: a `token` token alongside a
/// transfer/send verb (`transferToken`, `sendToken`), whatever else the call is (a swap too).
/// Token amounts are not SOL.
fn is_token_transfer(tokens: &[String]) -> bool {
    tokens.iter().any(|t| t == "token")
        && tokens
            .iter()
            .any(|t| matches!(t.as_str(), "transfer" | "send"))
}

/// Solana's token programs: a payload naming one moves tokens.
const TOKEN_PROGRAMS: &[&str] = &[
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
    "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBkDLXV",
];

/// Key words that name a token or another chain's asset (`mint`, `splToken`, `assetId`,
/// `currency`, `contractAddress`): a transfer whose payload has one moves no SOL. `token` /
/// `tokens` count too, unless the key is a credential ([`CREDENTIAL_WORDS`]).
const TOKEN_KEY_WORDS: &[&str] = &[
    "mint", "spl", "nft", "nfts", "cnft", "asset", "assets", "ata", "symbol", "currency", "ticker",
    "coin", "contract", "erc20",
];

/// Key words that name a chain: a value other than Solana's makes a transfer another chain's.
const CHAIN_KEY_WORDS: &[&str] = &["chain", "network", "blockchain"];

/// Chain ids of other chains (CAIP-2 namespaces), under any key (`"caip2": "eip155:8453"`): a
/// swap naming one spends no SOL as `native`.
const OTHER_CHAIN_IDS: &[&str] = &["eip155:", "bip122:", "cosmos:", "tron:", "sui:", "aptos:"];

/// Key words of a send-everything flag (`sendMax`, `send_max`, `useMax`, `entireBalance`).
const SEND_ALL_WORDS: &[&str] = &["all", "max", "entire", "whole", "everything"];

/// Key words that, beside a transaction word, describe a transaction rather than carry one
/// (`txSignature`, `maxSupportedTransactionVersion`, `transactionId`).
const TX_META_WORDS: &[&str] = &[
    "id",
    "ids",
    "signature",
    "signatures",
    "sig",
    "hash",
    "fee",
    "fees",
    "memo",
    "type",
    "count",
    "limit",
    "priority",
    "version",
    "max",
    "retries",
    "status",
    "url",
    "link",
    "history",
    "commitment",
];

/// Words beside `token` in a credential key (`accessToken`, `apiToken`), which names no token.
const CREDENTIAL_WORDS: &[&str] = &[
    "access", "auth", "api", "bearer", "session", "refresh", "csrf", "jwt", "oauth", "push",
    "device",
];

/// Key words of a pre-built transaction or instruction list (`transaction`,
/// `encodedTransaction`, `base64Tx`, `txn`, `instructions`, `serialized`): what it does is
/// opaque to this gate, so no grant covers it.
const OPAQUE_WORDS: &[&str] = &[
    "transaction",
    "transactions",
    "tx",
    "txs",
    "txn",
    "instruction",
    "instructions",
    "ixs",
    "serialized",
];

/// Deepest payload level, and most values, [`payload_kinds`] reads; past either the payload
/// counts as opaque.
const MAX_SCAN_DEPTH: usize = 16;
const MAX_SCAN_NODES: usize = 4096;

/// What a payload's keys and values say about a value-moving call.
#[derive(Debug, Default)]
struct PayloadKinds {
    /// A key names a token ([`TOKEN_KEY_WORDS`], not SOL), or a value is a token program id.
    token: bool,
    /// A key names an authority or a new owner, admin or delegate (`newAuthority`, `newOwner`).
    authority: bool,
    /// A pre-built transaction ([`OPAQUE_WORDS`]), or a payload too deep or large to read.
    opaque: bool,
    /// A send-everything flag is set ([`SEND_ALL_WORDS`]): the amount says nothing.
    send_all: bool,
    /// A chain key names a chain other than Solana (`"src_chain": "eip155:8453"`), or a value is
    /// another chain's id ([`OTHER_CHAIN_IDS`]).
    other_chain: bool,
    /// A chain key names Solana (`"src_chain": "solana:mainnet"`).
    solana_chain: bool,
    /// A swap's input key names a token other than SOL, or a value the gate cannot read
    /// ([`side_value`]).
    input_token: bool,
    /// A swap's input key names the native token (`"native"`, a native flag set).
    input_native: bool,
    /// A swap's input key names SOL by name (`"SOL"`, `"wSOL"`).
    input_sol_text: bool,
    /// A swap's output key names SOL, wSOL or the native token.
    output_sol: bool,
    /// A flag says the amount is in SOL (`denominatedInSol: "true"`), or in tokens (`"false"`).
    denominated_sol: bool,
    denominated_token: bool,
    /// A key makes the swap an exact-output one, or gives a direction the gate cannot read
    /// ([`says_exact_out`]).
    exact_out: bool,
}

/// Read every key and value of `payload`, nested objects and arrays and string-encoded JSON
/// included, within [`MAX_SCAN_DEPTH`] / [`MAX_SCAN_NODES`].
fn payload_kinds(payload: &Value) -> PayloadKinds {
    let mut kinds = PayloadKinds::default();
    let mut budget = MAX_SCAN_NODES;
    scan_value(payload, 0, &mut budget, &mut kinds);
    kinds
}

fn scan_value(v: &Value, depth: usize, budget: &mut usize, kinds: &mut PayloadKinds) {
    if depth > MAX_SCAN_DEPTH || *budget == 0 {
        kinds.opaque = true;
        return;
    }
    *budget -= 1;
    match v {
        Value::Object(obj) => {
            for (key, val) in obj {
                note_key(key, val, kinds);
                scan_value(val, depth + 1, budget, kinds);
            }
        }
        Value::Array(items) => {
            for item in items {
                scan_value(item, depth + 1, budget, kinds);
            }
        }
        Value::String(s) => {
            let t = s.trim();
            if TOKEN_PROGRAMS.contains(&t) {
                kinds.token = true;
            }
            if OTHER_CHAIN_IDS.iter().any(|p| t.starts_with(p)) {
                kinds.other_chain = true;
            }
            if s.len() <= MAX_NESTED_JSON && (t.starts_with('{') || t.starts_with('[')) {
                if let Ok(parsed) = serde_json::from_str::<Value>(t) {
                    scan_value(&parsed, depth + 1, budget, kinds);
                }
            }
        }
        _ => {}
    }
}

/// Note what one payload key says (see [`PayloadKinds`]). An empty value says nothing, and a
/// token key whose value is SOL itself (`"currency": "SOL"`) names no token.
fn note_key(key: &str, val: &Value, kinds: &mut PayloadKinds) {
    let has_value = match val {
        Value::Null => false,
        Value::String(s) => !s.trim().is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        Value::Bool(_) | Value::Number(_) => true,
    };
    if !has_value {
        return;
    }
    let words = name_tokens(key);
    let has = |set: &[&str]| words.iter().any(|w| set.contains(&w.as_str()));
    if has(OPAQUE_WORDS) && !has(TX_META_WORDS) {
        kinds.opaque = true;
    }
    let text = val.as_str().map(|s| s.trim().to_ascii_lowercase());
    let is_sol = text
        .as_deref()
        .is_some_and(|s| matches!(s, "sol" | "solana" | "native" | "lamports" | "lamport"));
    let token_word = has(TOKEN_KEY_WORDS) || (has(&["token", "tokens"]) && !has(CREDENTIAL_WORDS));
    if token_word && !is_sol {
        kinds.token = true;
    }
    // A chain other than Solana (`"network": "ethereum"`, an EVM `chainId: 8453`).
    let solana_net = text.as_deref().is_some_and(|s| {
        s.contains("solana")
            || matches!(
                s,
                "sol"
                    | "mainnet"
                    | "mainnet-beta"
                    | "devnet"
                    | "testnet"
                    | "localnet"
                    | "localhost"
            )
    });
    if has(CHAIN_KEY_WORDS) {
        if solana_net {
            kinds.solana_chain = true;
        } else {
            kinds.token = true;
            kinds.other_chain = true;
        }
    }
    if let Some((side, flag)) = side_token_key(&words) {
        match (side, side_value(flag, val)) {
            (Side::Input, SideValue::Token) => kinds.input_token = true,
            (Side::Input, SideValue::Native) => kinds.input_native = true,
            (Side::Input, SideValue::SolText) => kinds.input_sol_text = true,
            (Side::Output, SideValue::Sol | SideValue::SolText | SideValue::Native) => {
                kinds.output_sol = true;
            }
            _ => {}
        }
    }
    if says_exact_out(&words, val) {
        kinds.exact_out = true;
    }
    if has(&["denominated"]) && has(&["sol"]) {
        if truthy(val) {
            kinds.denominated_sol = true;
        } else {
            kinds.denominated_token = true;
        }
    }
    let send_all = has(SEND_ALL_WORDS)
        && (words.len() == 1
            || has(&[
                "send", "use", "transfer", "withdraw", "drain", "pay", "is", "balance",
            ]));
    if send_all && truthy(val) {
        kinds.send_all = true;
    }
    // A key that hands over an authority (`newAuthority`, `mintAuthority`, `newOwner`,
    // `delegate`); a bare `authority` is the signer.
    let new_holder = words.windows(2).any(|w| {
        w[0] == "new"
            && matches!(
                w[1].as_str(),
                "owner" | "admin" | "delegate" | "manager" | "auth"
            )
    });
    if new_holder
        || has(&["delegate", "ownership"])
        || (words.len() > 1
            && words
                .iter()
                .any(|w| AUTHORITY_STEMS.iter().any(|s| w.contains(s))))
    {
        kinds.authority = true;
    }
}

/// An action's tokens with a leading read clause removed: `getStakeAccounts` and
/// `listTransfers` are reads, so their `stake`/`transfer` tokens must not classify them as
/// mutations. A conjunction after the read verb starts a second clause, which is kept
/// (`getAndSendTransaction` → `["send", "transaction"]`).
fn without_read_prefix(tokens: Vec<String>) -> Vec<String> {
    if !tokens.first().is_some_and(|t| is_read_verb(t)) {
        return tokens;
    }
    match tokens
        .iter()
        .position(|t| matches!(t.as_str(), "and" | "then"))
    {
        Some(i) => tokens[i + 1..].to_vec(),
        None => Vec::new(),
    }
}

/// Whether a token is a read verb (see [`without_read_prefix`]).
fn is_read_verb(token: &str) -> bool {
    matches!(
        token,
        "get"
            | "list"
            | "fetch"
            | "parse"
            | "read"
            | "query"
            | "show"
            | "find"
            | "resolve"
            | "search"
            | "describe"
            | "lookup"
            | "status"
            | "simulate"
            | "estimate"
            | "view"
            | "check"
            | "inspect"
            | "analyze"
            | "analyse"
    )
}

/// Words of a wallet tool that only reports, or manages its session (`wallet_balances`,
/// `perps_positions`, `phantom_login`).
const READ_WORDS: &[&str] = &[
    "login",
    "logout",
    "status",
    "address",
    "addresses",
    "balance",
    "balances",
    "allowance",
    "allowances",
    "price",
    "prices",
    "quote",
    "quotes",
    "markets",
    "account",
    "accounts",
    "positions",
    "orders",
    "history",
    "portfolio",
    "tokens",
];

/// Whether a call only reads: its tool name and every routed action, after a leading read verb
/// ([`without_read_prefix`]), hold nothing but [`READ_WORDS`] and wallet or chain words.
fn is_wallet_read(tool_name: &str, payload: Option<&Value>) -> bool {
    let only_reads = |name: &str| {
        without_read_prefix(name_tokens(name)).iter().all(|t| {
            let t = t.as_str();
            READ_WORDS.contains(&t)
                || WALLET_CONTEXT.contains(&t)
                || OTHER_CHAINS.contains(&t)
                || t == "perps"
        })
    };
    only_reads(short_name(tool_name))
        && payload
            .map(extract_actions)
            .unwrap_or_default()
            .iter()
            .all(|a| only_reads(a))
}

/// Classify an MCP tool against `policy.catalog.high_risk_classes`.
///
/// Matches the MCP server segment (`mcp__<server>__…`) and the short tool name against
/// each class's `ids` (exact / stem match, e.g. server `phantom` ⇒ id `phantom-mcp`) and
/// `keywords` (case-insensitive substring over the server + tool text). The first class
/// that matches wins; returns its `kind` and forced `decision` (`"ask"` / `"deny"`).
///
/// Pure and allocation-light: this runs on every MCP call, so it scans lowercased copies
/// of the two name segments only — no I/O, no registry load.
fn high_risk_class<'p>(tool_name: &str, policy: &'p Policy) -> Option<(&'p str, &'p str)> {
    let server = server_segment(tool_name).to_ascii_lowercase();
    let short = short_name(tool_name).to_ascii_lowercase();

    for class in &policy.catalog.high_risk_classes {
        // The installer-script class targets bash `curl | bash` text, not MCP tools — it
        // is enforced by the secrets gate. Skip it here to avoid spurious `wget`/`| sh`
        // keyword hits on unrelated tool names.
        if class.kind == "installer_script" {
            continue;
        }

        let id_hit = class
            .ids
            .iter()
            .any(|id| id_matches_segment(id, &server, &short));
        let kw_hit = class.keywords.iter().any(|kw| {
            let k = kw.to_ascii_lowercase();
            !k.is_empty() && (server.contains(&k) || short.contains(&k))
        });

        if id_hit || kw_hit {
            return Some((class.kind.as_str(), class.decision.as_str()));
        }
    }
    None
}

/// Whether a catalog id (e.g. `phantom-mcp`) matches the server or short-name segment.
///
/// Compares against the id's stem (everything before the first `-`, so `phantom-mcp` ⇒
/// `phantom`) as well as the full id, in both directions of containment — the server
/// segment of `mcp__phantom__signTransaction` is `phantom`, which the registry id
/// `phantom-mcp` would otherwise never equal.
fn id_matches_segment(id: &str, server: &str, short: &str) -> bool {
    let id_l = id.to_ascii_lowercase();
    if id_l.is_empty() {
        return false;
    }
    let stem = id_l.split('-').next().unwrap_or(&id_l);
    server == id_l
        || short == id_l
        || (!stem.is_empty() && (server == stem || server.contains(stem) || short.contains(stem)))
}

/// A class-specific, non-echoing reason for a high-risk MCP gate.
fn high_risk_reason(kind: &str, short_tool: &str) -> String {
    match kind {
        "wallet_signing" => format!(
            "High-risk MCP: wallet signing tool `{short_tool}` can sign/submit arbitrary transactions — approve to proceed"
        ),
        "key_custody" => format!(
            "High-risk MCP: key-custody tool `{short_tool}` can access/derive private keys — approve to proceed"
        ),
        other => format!(
            "High-risk MCP ({other}): `{short_tool}` is a known dangerous surface — approve to proceed"
        ),
    }
}

/// The `<server>` segment of an MCP tool name (`mcp__phantom__signTransaction` →
/// `phantom`). Falls back to the whole name when the `mcp__<server>__` shape is absent.
fn server_segment(tool_name: &str) -> &str {
    let rest = tool_name.strip_prefix("mcp__").unwrap_or(tool_name);
    rest.split("__").next().unwrap_or(rest)
}

/// The final `__`-delimited segment of an MCP tool name (`mcp__helius__transferSol` →
/// `transferSol`); falls back to the whole name.
fn short_name(tool_name: &str) -> &str {
    tool_name.rsplit("__").next().unwrap_or(tool_name)
}

/// Shorten an address for display (`AAAA…ZZZZ`) without echoing the whole value.
fn truncate(addr: &str) -> String {
    if addr.len() <= 12 {
        return addr.to_string();
    }
    format!("{}…{}", &addr[..6], &addr[addr.len() - 4..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tool_without_its_server_takes_the_strictest_rule_that_names_it() {
        assert_eq!(
            strictest_server("browser_run_code_unsafe"),
            Some("playwright")
        );
        assert_eq!(strictest_server("ctx_execute"), Some("context-mode"));
        assert_eq!(strictest_server("execute"), Some("cloudflare"));
        assert_eq!(strictest_server("browser_click"), None);
        assert_eq!(strictest_server("request_swap"), None);
        // The verdict is the rule's; the reason names no server, as none was named.
        let Some(Verdict::Deny(reason)) =
            decide_name_unnamed("mcp__cloudflare__execute", Tier::High)
        else {
            panic!("a deny at High");
        };
        assert!(reason.contains("does not name its MCP server"), "{reason}");
        assert!(reason.contains("a tool called `execute`"), "{reason}");
        assert!(!reason.contains("Cloudflare"), "{reason}");
        assert_eq!(
            decide_name_unnamed("mcp__cloudflare__execute", Tier::Medium),
            None
        );
        let named = decide_name("mcp__cloudflare__execute", Tier::High);
        assert!(matches!(named, Some(Verdict::Deny(r)) if r.contains("Cloudflare")));
        // Every rule's tool resolves to a server with a rule for it from that tier or sooner.
        for rule in NAME_RULES {
            let server = strictest_server(rule.tool).unwrap();
            let name = format!("mcp__{server}__{}", rule.tool);
            assert!(decide_name(&name, rule.from).is_some(), "{name}");
        }
    }

    #[test]
    fn name_rule_server_segment() {
        assert!(server_is("context-mode", "context-mode"));
        assert!(server_is(
            "plugin_context-mode_context-mode",
            "context-mode"
        ));
        assert!(!server_is("my-context-mode", "context-mode"));
        assert!(!server_is("plugin_xcontext-mode", "context-mode"));
        assert!(!server_is("context-mode2", "context-mode"));
        assert!(decide_name("mcp__context-mode", Tier::High).is_none());
        assert!(decide_name("context-mode__ctx_execute", Tier::High).is_none());
        let Some(Verdict::Deny(reason)) = decide_name("mcp__cloudflare__execute", Tier::High)
        else {
            panic!("cloudflare execute is denied at high");
        };
        assert!(
            reason.contains("`execute`") && reason.contains("tier high"),
            "{reason}"
        );
        assert!(reason.ends_with("`safe-ai-skill tier`."), "{reason}");
    }
    use serde_json::json;
    use std::path::Path;

    fn ctx() -> Context {
        Context::build("", Path::new("."))
    }

    fn solana(on: bool) -> Policy {
        let mut policy = Policy::default();
        policy.runtime.solana = on;
        policy
    }

    #[test]
    fn value_moves_ask_with_the_solana_rules_off_and_no_grant_relaxes_them() {
        let dest = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
        let calls = [
            (
                "mcp__wallet__sendSol",
                json!({ "destination": dest, "amount": 0.5 }),
            ),
            (
                "mcp__acme_payments__send_payment",
                json!({ "to": dest, "amount": 0.5 }),
            ),
            (
                "mcp__payments__send_payout",
                json!({ "to": dest, "amount": 0.5 }),
            ),
            (
                "mcp__evm__transfer_native",
                json!({ "to": dest, "amount": 0.5 }),
            ),
            (
                "mcp__helius__heliusWrite",
                json!({ "action": "stake", "amount": 1 }),
            ),
        ];
        for (tool, payload) in &calls {
            let (on, on_meta) = decide(tool, Some(payload), &ctx(), &solana(true));
            let (off, off_meta) = decide(tool, Some(payload), &ctx(), &solana(false));
            assert!(matches!(on, Decision::Ask { .. }), "{tool}: {on:?}");
            assert_eq!(off, on, "{tool}");
            assert_eq!(off_meta.scope, on_meta.scope, "{tool}");
            assert!(
                off_meta.hard_guard,
                "{tool}: no grant relaxes it with the switch off"
            );
        }
        // A plain SOL send is grantable only with the switch on.
        let (_, meta) = decide(
            "mcp__wallet__sendSol",
            Some(&calls[0].1),
            &ctx(),
            &solana(true),
        );
        assert!(!meta.hard_guard);
        assert_eq!(meta.amount_sol, Some(0.5));
    }

    #[test]
    fn a_solana_token_authority_name_counts_only_with_the_solana_rules_on() {
        let tool = "mcp__tokenkit__setMintAuthority";
        let (on, meta) = decide(tool, None, &ctx(), &solana(true));
        assert!(matches!(on, Decision::Ask { .. }), "{on:?}");
        assert_eq!(meta.scope, Scope::Authority);
        assert_eq!(
            decide(tool, None, &ctx(), &solana(false)).0,
            Decision::Defer
        );
        // Everyday names stay quiet either way.
        for on in [true, false] {
            let (d, _) = decide(
                "mcp__claude_ai_Slack__slack_send_message",
                Some(&json!({ "to": "x", "text": "hi" })),
                &ctx(),
                &solana(on),
            );
            assert_eq!(d, Decision::Defer);
        }
    }

    #[test]
    fn fast_allow_get_balance() {
        let (d, m) = decide("mcp__helius__getBalance", None, &ctx(), &Policy::default());
        assert_eq!(d, Decision::Defer);
        assert_eq!(m.scope, Scope::Other);
        assert!(!m.hard_guard);
    }

    #[test]
    fn fast_allow_get_asset() {
        let payload = json!({ "id": "So11111111111111111111111111111111111111112" });
        let (d, _) = decide(
            "mcp__helius__getAsset",
            Some(&payload),
            &ctx(),
            &Policy::default(),
        );
        assert_eq!(d, Decision::Defer);
    }

    #[test]
    fn ask_transfer_sol_with_lamports_and_destination() {
        let payload = json!({
            "destination": "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin",
            "lamports": 2_000_000_000u64
        });
        let (d, m) = decide(
            "mcp__helius__transferSol",
            Some(&payload),
            &ctx(),
            &Policy::default(),
        );
        assert!(matches!(d, Decision::Ask { .. }));
        assert_eq!(m.scope, Scope::Transfer);
        assert_eq!(m.amount_sol, Some(2.0));
        assert!(m.destination.is_some());
    }

    #[test]
    fn an_unreadable_transfer_amount_is_a_hard_guard() {
        let to = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
        for (tool, payload) in [
            ("mcp__w__transfer", json!({ "to": to, "value": "999" })),
            ("mcp__w__transfer_all", json!({ "to": to })),
            ("mcp__w__transfer", json!({ "to": to, "amount": "lots" })),
            ("mcp__w__swap", json!({ "inputMint": to })),
        ] {
            let (d, m) = decide(tool, Some(&payload), &ctx(), &Policy::default());
            assert!(matches!(d, Decision::Ask { .. }), "{tool} {payload}: {d:?}");
            assert!(m.hard_guard, "{tool} {payload}: no grant may cover it");
            assert_eq!(m.amount_sol, None);
        }
        let (_, m) = decide(
            "mcp__w__transfer",
            Some(&json!({ "to": to, "amount": "0.25" })),
            &ctx(),
            &Policy::default(),
        );
        assert!(!m.hard_guard, "a readable amount stays grantable");
    }

    #[test]
    fn ask_transfer_by_name_without_payload() {
        let (d, m) = decide(
            "mcp__helius__transferToken",
            None,
            &ctx(),
            &Policy::default(),
        );
        assert!(matches!(d, Decision::Ask { .. }));
        assert_eq!(m.scope, Scope::Transfer);
    }

    #[test]
    fn swap_classification() {
        let payload = json!({
            "amount": 5,
            "mint": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
        });
        let (d, m) = decide(
            "mcp__jupiter__swap",
            Some(&payload),
            &ctx(),
            &Policy::default(),
        );
        assert!(matches!(d, Decision::Ask { .. }));
        assert_eq!(m.scope, Scope::Swap);
        // The output mint is recorded, for a swap grant limited by `--programs`.
        assert_eq!(
            m.program.as_deref(),
            Some("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v")
        );
    }

    #[test]
    fn keys_that_name_an_amount_and_their_units() {
        use AmountUnit::{Lamports, Sol, Unknown};
        for (key, want) in [
            ("uiAmount", Some(Sol)),
            ("uiAmountString", Some(Sol)),
            ("AMOUNT", Some(Sol)),
            ("Amount", Some(Sol)),
            ("amountInSol", Some(Sol)),
            ("amount_in_sol", Some(Sol)),
            ("amount-in-sol", Some(Sol)),
            ("AmountInSOL", Some(Sol)),
            ("sol_amount", Some(Sol)),
            ("SOL", Some(Sol)),
            ("lamports_amount", Some(Lamports)),
            ("amountInLamports", Some(Lamports)),
            ("inAmount", Some(Unknown)),
            ("out_amount", Some(Unknown)),
            ("minAmountOut", Some(Unknown)),
            ("baseUnitsAmount", Some(Unknown)),
            ("valueCents", Some(Unknown)),
            ("qty", Some(Unknown)),
            // Not an amount: a fee or tip, what an amount is in, or no amount at all.
            ("jitoTipLamports", None),
            ("prioritizationFeeLamports", None),
            ("tipAmount", None),
            ("computeUnitPriceMicroLamports", None),
            ("amountUnit", None),
            ("amountDecimals", None),
            ("valueType", None),
            ("slippageBps", None),
            ("solMint", None),
            ("isSol", None),
            ("recipient", None),
            ("decimals", None),
        ] {
            assert!(named_amount_unit(key) == want, "{key}");
        }
    }

    #[test]
    fn payload_signal_triggers_unknown_named_tool() {
        // A non-sensitive name but a value-moving payload still gates.
        let payload =
            json!({ "amount": 1.5, "to": "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin" });
        let (d, _) = decide(
            "mcp__custom__doThing",
            Some(&payload),
            &ctx(),
            &Policy::default(),
        );
        assert!(matches!(d, Decision::Ask { .. }));
    }

    #[test]
    fn helius_write_send_sol_asks_transfer() {
        let payload = json!({
            "destination": "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin",
            "lamports": 1_000_000_000u64
        });
        let (d, m) = decide(
            "mcp__helius__heliusWrite.sendSol",
            Some(&payload),
            &ctx(),
            &Policy::default(),
        );
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
        assert_eq!(m.scope, Scope::Transfer);
        assert_eq!(m.amount_sol, Some(1.0));
    }

    #[test]
    fn helius_write_send_token_asks_transfer() {
        let (d, m) = decide(
            "mcp__helius__heliusWrite.sendToken",
            None,
            &ctx(),
            &Policy::default(),
        );
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
        assert_eq!(m.scope, Scope::Transfer);
    }

    #[test]
    fn helius_write_stake_asks() {
        let (d, m) = decide(
            "mcp__helius__heliusWrite.stake",
            None,
            &ctx(),
            &Policy::default(),
        );
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
        assert_eq!(m.scope, Scope::Other);
        assert!(d.reason().contains("staking"), "reason: {}", d.reason());
    }

    #[test]
    fn helius_write_delegate_asks() {
        let (d, m) = decide(
            "mcp__helius__heliusWrite.delegate",
            None,
            &ctx(),
            &Policy::default(),
        );
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
        assert_eq!(m.scope, Scope::Other);
    }

    #[test]
    fn dot_suffixed_send_token_matches() {
        // The dot-suffixed short name tokenizes to include the `send` verb as a whole token.
        let tokens = name_tokens("mcp__helius__heliusWrite.sendSol");
        assert!(tokens.iter().any(|t| t == "send"), "{tokens:?}");
        assert!(tokens_match_sensitive(
            &tokens,
            &Policy::default().mcp.sensitive_name_pattern,
            is_wallet_context(&tokens),
        ));
    }

    #[test]
    fn token_boundary_rejects_substring_false_positives() {
        // `display`/`design`/`minted` must NOT match `pay`/`sign`/`mint`.
        let pat = &Policy::default().mcp.sensitive_name_pattern;
        for name in [
            "mcp__gallery__displayArt",
            "mcp__studio__designReview",
            "mcp__assets__listMinted",
        ] {
            assert!(
                !tokens_match_sensitive(&name_tokens(name), pat, false),
                "{name} should not match"
            );
        }
    }

    #[test]
    fn helius_write_stake_from_action_asks() {
        // The verb lives in the payload `action`, not the tool name.
        for payload in [
            json!({ "action": "stake", "amount": 10 }),
            json!({ "action": "stake" }),
            json!({ "action": "stake", "params": { "amount": 10, "validator": "x" } }),
            json!({ "params": { "action": "sendSol", "to": "x", "amount": 50 } }),
        ] {
            let (d, _m) = decide(
                "mcp__helius__heliusWrite",
                Some(&payload),
                &ctx(),
                &Policy::default(),
            );
            assert!(matches!(d, Decision::Ask { .. }), "{payload}: {d:?}");
        }
    }

    #[test]
    fn token_transfer_is_hard_guarded_and_sol_amount_dropped() {
        let payload = json!({ "action": "sendToken", "mint": "m", "to": "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin", "amount": 5 });
        let (d, m) = decide(
            "mcp__helius__heliusWrite",
            Some(&payload),
            &ctx(),
            &Policy::default(),
        );
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
        assert_eq!(m.scope, Scope::Transfer);
        assert!(m.hard_guard, "token transfer is never grant-covered (D3)");
        assert_eq!(m.amount_sol, None, "token units are not SOL");
    }

    const TO: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

    fn decide_with(tool: &str, payload: Value) -> (Decision, GateMeta) {
        decide(tool, Some(&payload), &ctx(), &Policy::default())
    }

    #[test]
    fn guarded_verbs_match_whole_words_and_their_object_compounds_only() {
        let scope = |name: &str| guarded_scope(&name_tokens(name), true);
        for name in [
            "setAuthority",
            "transferMintAuthority",
            "TRANSFER_SETAUTHORITY",
            "authorize",
            "transferOwnership",
            "approveAndTransfer",
            "revoke-and-send",
            "freezeAccount",
            "unfreeze",
            "thaw_then_send",
        ] {
            assert_eq!(scope(name), Some(Scope::Authority), "{name}");
        }
        for name in [
            "closeAccountAndWithdraw",
            "transfer_closeaccount",
            "CLOSE_EMPTY_TOKEN_ACCOUNTS",
            "burnAndSend",
            "burnall",
        ] {
            assert_eq!(scope(name), Some(Scope::Destructive), "{name}");
        }
        // Other words that start with or contain a guarded one.
        for name in [
            "sendCloseoutPayment",
            "closest",
            "listClosed",
            "enclosed",
            "transferApproved",
            "burnerWallet",
            "antifreeze",
            "thawed",
            "authoritative",
            "authorization",
            "transferSol",
        ] {
            assert_eq!(scope(name), None, "{name}");
        }
    }

    #[test]
    fn an_authority_or_destructive_verb_beside_a_transfer_verb_is_a_hard_guard() {
        for (tool, payload, scope) in [
            (
                "mcp__tokenkit__transferMintAuthority",
                json!({ "newAuthority": TO, "mint": TO, "amount": 0.01 }),
                Scope::Authority,
            ),
            (
                "mcp__tokenkit__closeAccountAndWithdraw",
                json!({ "destination": TO, "amount": 0.01 }),
                Scope::Destructive,
            ),
            (
                "mcp__tokenkit__burnAndSend",
                json!({ "to": TO, "amount": 0.01 }),
                Scope::Destructive,
            ),
            (
                "mcp__helius__heliusWrite",
                json!({ "action": "transferMintAuthority", "to": TO, "amount": 0.01 }),
                Scope::Authority,
            ),
        ] {
            let (d, m) = decide_with(tool, payload);
            assert!(matches!(d, Decision::Ask { .. }), "{tool}: {d:?}");
            assert_eq!(m.scope, scope, "{tool}");
            assert!(m.hard_guard, "{tool}: no grant may cover it");
            assert_eq!(m.amount_sol, None, "{tool}");
            assert!(d.reason().contains("hard guard"), "{}", d.reason());
        }
    }

    #[test]
    fn a_decoy_amount_key_or_a_send_max_flag_is_a_hard_guard() {
        for payload in [
            json!({ "action": "transferSol", "destination": TO, "amount": 50, "lamports": 1 }),
            json!({ "action": "transferSol", "destination": TO, "amount": 50, "sol": 0.5 }),
            json!({ "action": "transferSol", "destination": TO, "amount": 50,
                    "args": "{\"lamports\":1}" }),
            json!({ "action": "transferSol", "destination": TO, "amount": 0.01, "value": 50 }),
            json!({ "action": "transferSol", "destination": TO, "amount": 0.01, "sendMax": true }),
            json!({ "action": "transferSol", "destination": TO, "amount": 0.01, "all": "true" }),
        ] {
            let (d, m) = decide_with("mcp__helius__heliusWrite", payload.clone());
            assert!(matches!(d, Decision::Ask { .. }), "{payload}: {d:?}");
            assert!(
                m.hard_guard,
                "{payload}: which amount the server sends is unknown"
            );
        }
        // The same amount under two keys is one amount.
        for payload in [
            json!({ "action": "transferSol", "destination": TO, "amount": 0.01,
                    "lamports": 10_000_000u64 }),
            json!({ "action": "transferSol", "destination": TO, "amount": 0.01, "sendMax": false }),
        ] {
            let (_, m) = decide_with("mcp__helius__heliusWrite", payload.clone());
            assert!(!m.hard_guard, "{payload}");
            assert_eq!(m.amount_sol, Some(0.01), "{payload}");
        }
    }

    #[test]
    fn acronyms_split_before_the_next_word_but_keep_a_plural_s() {
        for (name, tokens) in [
            ("SPLTokenTransfer", vec!["spl", "token", "transfer"]),
            ("sendNFTToWallet", vec!["send", "nft", "to", "wallet"]),
            ("TRANSFERSol", vec!["transfer", "sol"]),
            ("getNFTs", vec!["get", "nfts"]),
            ("listIDs_v2", vec!["list", "ids", "v2"]),
            ("TRANSFER_SETAUTHORITY", vec!["transfer", "setauthority"]),
            (
                "heliusWrite.sendSol",
                vec!["helius", "write", "send", "sol"],
            ),
        ] {
            assert_eq!(name_tokens(name), tokens, "{name}");
        }
    }

    #[test]
    fn a_new_authority_key_or_a_prebuilt_transaction_is_a_hard_guard() {
        for payload in [
            json!({ "to": TO, "amount": 0.01, "newAuthority": TO }),
            json!({ "to": TO, "amount": 0.01, "newOwner": TO }),
            json!({ "to": TO, "amount": 0.01, "args": { "delegate": TO } }),
        ] {
            let (_, m) = decide_with("mcp__w__transfer", payload.clone());
            assert_eq!(m.scope, Scope::Authority, "{payload}");
            assert!(m.hard_guard, "{payload}");
        }
        for payload in [
            json!({ "transaction": "AQAB", "to": TO, "amount": 0.01 }),
            json!({ "params": { "instructions": [{ "data": "x" }] }, "to": TO, "amount": 0.01 }),
        ] {
            let (_, m) = decide_with("mcp__solana__sendRawTransaction", payload.clone());
            assert!(m.hard_guard, "{payload}");
        }
        // A payload too deep to read is opaque too.
        let mut deep = json!({ "to": TO, "amount": 0.01 });
        for _ in 0..(MAX_SCAN_DEPTH + 2) {
            deep = json!({ "params": deep, "x": 1 });
        }
        let kinds = payload_kinds(&deep);
        assert!(kinds.opaque, "{kinds:?}");
    }

    #[test]
    fn abbreviated_authority_handover_and_deploy_words_guard_a_gated_call() {
        for (tool, scope) in [
            ("mcp__w__transferMintAuth", Scope::Authority),
            ("mcp__w__transferUpdateAuth", Scope::Authority),
            ("mcp__w__transferAdmin", Scope::Authority),
            ("mcp__w__transferOwner", Scope::Authority),
            ("mcp__w__transferAndAssign", Scope::Authority),
            ("mcp__w__withdraw_closeacct", Scope::Destructive),
            ("mcp__w__withdrawAndCloseata", Scope::Destructive),
            ("mcp__w__upgradeAndWithdraw", Scope::Deploy),
        ] {
            let (d, m) = decide_with(tool, json!({ "to": TO, "amount": 0.01 }));
            assert!(matches!(d, Decision::Ask { .. }), "{tool}: {d:?}");
            assert_eq!(m.scope, scope, "{tool}");
            assert!(m.hard_guard, "{tool}");
        }
        // Every routed action is read, and look-alike spellings fold.
        for payload in [
            json!({ "action": ["transferSol", "setAuthority"], "to": TO, "amount": 0.01 }),
            json!({ "action": "transferSol", "params": { "action": "setAuthority" },
                    "to": TO, "amount": 0.01 }),
            json!({ "action": "transferMint\u{034F}Authority", "to": TO, "amount": 0.01 }),
            json!({ "action": "transfer\u{0251}uthority", "to": TO, "amount": 0.01 }),
        ] {
            let (_, m) = decide_with("mcp__helius__heliusWrite", payload.clone());
            assert_eq!(m.scope, Scope::Authority, "{payload}");
            assert!(m.hard_guard, "{payload}");
        }
        let (_, m) = decide_with(
            "mcp__w__withdrawWithheld",
            json!({ "to": TO, "amount": 0.01 }),
        );
        assert!(m.hard_guard, "Token-2022 withheld fees are token units");
        // `authorized` is a state, and a payment to the owner is a payment.
        for tool in ["mcp__solana__payAuthorized", "mcp__w__transferToOwner"] {
            let (_, m) = decide_with(tool, json!({ "to": TO, "amount": 0.01 }));
            assert_eq!(m.scope, Scope::Transfer, "{tool}");
            assert!(!m.hard_guard, "{tool}");
        }
    }

    #[test]
    fn weak_words_reads_and_undelegate_elsewhere_gate_nothing_new() {
        for tool in [
            "mcp__wallet__authLogin",
            "mcp__solana__viewFreezeStatus",
            "mcp__solana__checkTokenAuthorities",
            "mcp__dns__undelegateZone",
        ] {
            let (d, _) = decide(tool, None, &ctx(), &Policy::default());
            assert_eq!(d, Decision::Defer, "{tool}");
        }
    }

    #[test]
    fn other_chains_raw_transactions_tickers_and_send_all_are_hard_guards() {
        for (tool, payload) in [
            (
                "mcp__evm__transfer_native",
                json!({ "to": TO, "amount": "0.9", "network": "ethereum" }),
            ),
            ("mcp__base__transfer", json!({ "to": TO, "amount": 0.9 })),
            ("mcp__bitcoin__send", json!({ "to": TO, "amount": 0.9 })),
            (
                "mcp__wallet__transfer",
                json!({ "to": TO, "amount": 0.9, "chain": "ethereum" }),
            ),
            (
                "mcp__wallet__transfer",
                json!({ "to": TO, "amount": 0.9, "chainId": 8453 }),
            ),
            (
                "mcp__wallet__transfer",
                json!({ "to": TO, "amount": 0.9, "contractAddress": TO }),
            ),
            (
                "mcp__wallet__transfer",
                json!({ "to": TO, "amount": 0.9, "apiTokenMint": TO }),
            ),
            (
                "mcp__solana__sendTransaction",
                json!({ "transactionBase64": "AQ", "to": TO, "amount": 0.01 }),
            ),
            (
                "mcp__solana__sendTransaction",
                json!({ "encodedTransaction": "AQ", "to": TO, "amount": 0.01 }),
            ),
            (
                "mcp__solana__sendTransaction",
                json!({ "txn": "AQ", "to": TO, "amount": 0.01 }),
            ),
            (
                "mcp__solana__sendTransaction",
                json!({ "serialized": "AQ", "to": TO, "amount": 0.01 }),
            ),
            (
                "mcp__solana__sendRawTransaction",
                json!({ "base64Tx": "AQ", "to": TO, "amount": 0.01 }),
            ),
            (
                "mcp__w__transferJitoSOL",
                json!({ "to": TO, "amount": 0.9 }),
            ),
            ("mcp__w__sendMSOL", json!({ "to": TO, "amount": 0.9 })),
            ("mcp__w__sendBONK", json!({ "to": TO, "amount": 0.9 })),
            (
                "mcp__w__transferSPLtoken",
                json!({ "to": TO, "amount": 0.9 }),
            ),
            (
                "mcp__w__transferSol",
                json!({ "to": TO, "amount": "max", "sol": 0.01 }),
            ),
            (
                "mcp__w__transferSol",
                json!({ "to": TO, "amount": 50, "amountLamports": 1 }),
            ),
            (
                "mcp__w__transferSol",
                json!({ "to": TO, "amount": 0.01, "send_max": true }),
            ),
            (
                "mcp__w__transferSol",
                json!({ "to": TO, "amount": 0.01, "entireBalance": true }),
            ),
            (
                "mcp__w__transferSol",
                json!({ "to": TO, "amount": 0.01, "options": { "sendMax": 1 } }),
            ),
        ] {
            let (_, m) = decide_with(tool, payload.clone());
            assert!(m.hard_guard, "{tool} {payload}");
        }
        for (tool, scope) in [
            ("mcp__w__transferControl", Scope::Authority),
            ("mcp__w__transferRole", Scope::Authority),
            ("mcp__w__reclaimRentAndWithdraw", Scope::Destructive),
        ] {
            let (_, m) = decide_with(tool, json!({ "to": TO, "amount": 0.01 }));
            assert_eq!(m.scope, scope, "{tool}");
            assert!(m.hard_guard, "{tool}");
        }
        for payload in [
            json!({ "action": "transferSol", "to": TO, "amount": 0.01, "newAuth": TO }),
            json!({ "action": "transferAuthor\u{0131}ty", "to": TO, "amount": 0.01 }),
        ] {
            let (_, m) = decide_with("mcp__helius__heliusWrite", payload.clone());
            assert_eq!(m.scope, Scope::Authority, "{payload}");
        }
        // A signer named `authority`, transaction metadata, Solana networks and an unset flag
        // leave a SOL transfer a SOL transfer.
        for payload in [
            json!({ "to": TO, "amount": 0.5, "authority": TO }),
            json!({ "to": TO, "amount": 0.5, "transactionId": "abc", "txSignature": "s" }),
            json!({ "to": TO, "amount": 0.5, "maxSupportedTransactionVersion": 0, "maxRetries": 3 }),
            json!({ "to": TO, "amount": 0.5, "network": "devnet", "chain": "solana" }),
            json!({ "to": TO, "amount": 0.5, "sendMax": false }),
        ] {
            let (_, m) = decide_with("mcp__wallet__transferSol", payload.clone());
            assert_eq!(m.scope, Scope::Transfer, "{payload}");
            assert!(!m.hard_guard, "{payload}");
            assert_eq!(m.amount_sol, Some(0.5), "{payload}");
        }
    }

    #[test]
    fn a_guarded_verb_on_a_non_solana_object_gates_nothing_new() {
        for tool in [
            "mcp__crypto__revokeCertificate",
            "mcp__crypto__approveCsr",
            "mcp__crypto__thawKey",
            "mcp__google-wallet__revokePass",
            "mcp__wallet__approveExpense",
            "mcp__orca__approveFinding",
            "mcp__drift__approveConversation",
            "mcp__solana__analyzeTokenAuthorities",
        ] {
            let (d, _) = decide(tool, None, &ctx(), &Policy::default());
            assert_eq!(d, Decision::Defer, "{tool}");
        }
    }

    #[test]
    fn a_guarded_word_in_the_server_segment_does_not_guard_a_sol_send() {
        let (d, m) = decide_with(
            "mcp__burn-tracker__sendSol",
            json!({ "to": TO, "amount": 0.01 }),
        );
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
        assert_eq!(m.scope, Scope::Transfer);
        assert!(!m.hard_guard);
        assert_eq!(m.amount_sol, Some(0.01));
    }

    #[test]
    fn a_transfer_naming_a_mint_or_token_amount_is_a_token_transfer() {
        let usdc = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
        let wsol = "So11111111111111111111111111111111111111112";
        for (tool, payload) in [
            (
                "mcp__w__transfer",
                json!({ "to": TO, "amount": 0.9, "mint": usdc }),
            ),
            (
                "mcp__w__transfer",
                json!({ "to": TO, "amount": 0.9, "mint": wsol }),
            ),
            (
                "mcp__w__send",
                json!({ "args": { "to": TO, "amount": 0.5, "tokenMint": usdc } }),
            ),
            (
                "mcp__w__transfer",
                json!({ "to": TO, "amount": 0.5, "tokenAmount": 500 }),
            ),
            ("mcp__w__transferSpl", json!({ "to": TO, "amount": 0.5 })),
        ] {
            let (d, m) = decide_with(tool, payload.clone());
            assert!(matches!(d, Decision::Ask { .. }), "{tool} {payload}: {d:?}");
            assert_eq!(m.scope, Scope::Transfer);
            assert!(m.hard_guard, "{tool} {payload}");
            assert_eq!(
                m.amount_sol, None,
                "{tool} {payload}: token units are not SOL"
            );
        }
        // The token under a key outside the usual names, deeper, in an array, or as a token
        // program id; the token named by the tool, its acronym, or its server.
        let program = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
        for (tool, payload) in [
            (
                "mcp__w__transfer",
                json!({ "to": TO, "amount": 0.9, "token": usdc }),
            ),
            (
                "mcp__w__transfer",
                json!({ "to": TO, "amount": 0.9, "tokenSymbol": "USDC" }),
            ),
            (
                "mcp__w__transfer",
                json!({ "to": TO, "amount": 0.9, "Mint": usdc }),
            ),
            (
                "mcp__w__transfer",
                json!({ "to": TO, "amount": 0.9, "mintAccount": usdc }),
            ),
            (
                "mcp__w__transfer",
                json!({ "to": TO, "amount": "0.9", "assetId": "a" }),
            ),
            (
                "mcp__w__pay",
                json!({ "recipient": TO, "amount": 1, "currency": "USDC" }),
            ),
            (
                "mcp__w__transfer",
                json!({ "to": TO, "amount": 0.9, "options": { "mint": usdc } }),
            ),
            (
                "mcp__w__transfer",
                json!({ "to": TO, "amount": 0.9, "x": [{ "mint": usdc }] }),
            ),
            (
                "mcp__w__transfer",
                json!({ "to": TO, "amount": 0.9, "programId": program }),
            ),
            (
                "mcp__w__transfer",
                json!({ "to": TO, "amount": 0.9, "sourceTokenAccount": TO }),
            ),
            (
                "mcp__w__transferSPLToken",
                json!({ "to": TO, "amount": 0.9 }),
            ),
            ("mcp__w__sendNFTToWallet", json!({ "to": TO, "amount": 1 })),
            (
                "mcp__w__transferChecked",
                json!({ "to": TO, "amount": 0.9 }),
            ),
            ("mcp__w__transferUSDC", json!({ "to": TO, "amount": 0.9 })),
            ("mcp__goat__send_ETH", json!({ "to": TO, "amount": "0.9" })),
            ("mcp__spl__transfer", json!({ "to": TO, "amount": 0.9 })),
        ] {
            let (_, m) = decide_with(tool, payload.clone());
            assert!(m.hard_guard, "{tool} {payload}");
            assert_eq!(m.amount_sol, None, "{tool} {payload}");
        }
        // SOL named outright, or a token key with no value, stays a SOL transfer.
        for (tool, payload) in [
            (
                "mcp__w__transfer",
                json!({ "to": TO, "amount": 0.9, "mint": null }),
            ),
            (
                "mcp__w__transfer",
                json!({ "to": TO, "amount": 0.9, "mint": "" }),
            ),
            (
                "mcp__w__transfer",
                json!({ "to": TO, "amount": 0.9, "currency": "SOL" }),
            ),
            (
                "mcp__w__transfer",
                json!({ "to": TO, "amount": 0.9, "accessToken": "t" }),
            ),
            (
                "mcp__solana-tokens__transferSol",
                json!({ "to": TO, "amount": 0.9 }),
            ),
        ] {
            let (_, m) = decide_with(tool, payload.clone());
            assert!(!m.hard_guard, "{tool} {payload}");
            assert_eq!(m.amount_sol, Some(0.9), "{tool} {payload}");
        }
        // A swap still carries its mint into the swap path; one that spends SOL stays grantable.
        let (_, m) = decide_with(
            "mcp__jupiter__swap",
            json!({ "amount": 5, "inputMint": wsol, "mint": usdc }),
        );
        assert_eq!(m.scope, Scope::Swap);
        assert_eq!(m.program.as_deref(), Some(usdc));
        assert!(!m.hard_guard);
    }

    #[test]
    fn swap_side_keys_values_and_directions() {
        let side = |key: &str| side_token_key(&name_tokens(key));
        for key in [
            "inputMint",
            "input_mint",
            "INPUT_MINT",
            "fromMint",
            "fromToken",
            "src_token",
            "sourceMint",
            "tokenIn",
            "sellTokenMint",
            "inputMintAddress",
            "fromCurrency",
            "inputSymbol",
            "fromTicker",
            "inputMints",
            "src",
        ] {
            assert!(side(key) == Some((Side::Input, false)), "{key}");
        }
        assert!(side("sellTokenIsNative") == Some((Side::Input, true)));
        for key in [
            "outputMint",
            "output_mint",
            "dst_token",
            "toToken",
            "tokenOut",
            "buyTokenMint",
        ] {
            assert!(side(key) == Some((Side::Output, false)), "{key}");
        }
        for key in [
            "mint",
            "token",
            "inAmount",
            "fromTokenAccount",
            "toAddress",
            "from",
            "src_chain",
            "sellChainId",
            "isNative",
            "inputOutputMint",
            "wrapAndUnwrapSol",
        ] {
            assert!(side(key).is_none(), "{key}");
        }

        for (v, want) in [
            (
                json!("So11111111111111111111111111111111111111112"),
                SideValue::Sol,
            ),
            (json!(" SOL "), SideValue::SolText),
            (json!("wSOL"), SideValue::SolText),
            (json!("native"), SideValue::Native),
            (
                json!("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"),
                SideValue::Token,
            ),
            (json!("11111111111111111111111111111111"), SideValue::Token),
            (
                json!({ "address": "So11111111111111111111111111111111111111112" }),
                SideValue::Token,
            ),
            (json!(1), SideValue::Token),
            (json!(null), SideValue::Nothing),
            (json!(""), SideValue::Nothing),
        ] {
            assert!(side_value(false, &v) == want, "{v}");
        }
        assert!(side_value(true, &json!(true)) == SideValue::Native);
        assert!(side_value(true, &json!(false)) == SideValue::Token);

        let out = |key: &str, v: Value| says_exact_out(&name_tokens(key), &v);
        for (key, v) in [
            ("swapMode", json!("ExactOut")),
            ("swap_mode", json!("exact_out")),
            ("SwapMode", json!("EXACT_OUT")),
            ("swap_direction", json!("exact-amount-out")),
            ("swapDirection", json!("exactOutput")),
            ("fixedSide", json!("out")),
            ("mode", json!("ExactOut")),
            ("exactOut", json!(true)),
            ("exact_out", json!("true")),
            ("isExactIn", json!(false)),
            ("exactAmountOut", json!(5)),
            ("EXACTOUT", json!(true)),
            ("isBaseInput", json!(false)),
            ("baseIn", json!(false)),
            ("fixedOutput", json!(true)),
            ("amountMode", json!("out")),
            ("amountType", json!("output")),
            ("direction", json!("to")),
            // An exact-output value under any key.
            ("swap_type", json!("ExactOut")),
            ("swapType", json!("BaseOut")),
            ("routeMode", json!("exact-amount-out")),
            // A swap or trade direction the gate cannot read.
            ("swapMode", json!("Auto")),
            ("swapMode", json!(2)),
            ("tradeType", json!(1)),
            ("swap_direction", json!(["out"])),
        ] {
            assert!(out(key, v.clone()), "{key}: {v}");
        }
        for (key, v) in [
            ("swapMode", json!("ExactIn")),
            ("swap_direction", json!("exact-amount-in")),
            ("swapType", json!("BaseIn")),
            ("fixedSide", json!("in")),
            ("swapMode", json!(null)),
            ("exactOut", json!(false)),
            ("exactIn", json!(true)),
            ("isBaseInput", json!(true)),
            ("mode", json!("fast")),
            ("mode", json!("route")),
            ("side", json!("buy")),
            ("type", json!("swap")),
            ("orderType", json!("market")),
            ("routeMode", json!("out")),
            ("swap_type", json!("ExactIn")),
        ] {
            assert!(!out(key, v.clone()), "{key}: {v}");
        }

        let tokens = |s: &str| name_tokens(s);
        for name in [
            "swapExactOut",
            "swap_base_out",
            "swapBaseOutput",
            "buyexactout",
            "exactOutputSingle",
        ] {
            assert!(names_exact_out(&tokens(name)), "{name}");
        }
        for name in [
            "swap",
            "swapExactIn",
            "swap_base_in",
            "getOutput",
            "checkout",
        ] {
            assert!(!names_exact_out(&tokens(name)), "{name}");
        }

        let wsol = "So11111111111111111111111111111111111111112";
        for payload in [
            json!({ "amount": 0.001, "quoteResponse": { "inAmount": "50000000000" } }),
            json!({ "amount": 0.9, "orders": [{ "amount": 0.9 }] }),
            json!({ "amount": 0.9, "extra": "{\"uiAmount\": 50}" }),
            json!({ "a": { "b": { "c": { "d": { "e": { "amount": 1 } } } } } }),
        ] {
            assert!(hidden_amount(&payload), "{payload}");
        }
        for payload in [
            json!({ "inputMint": wsol, "amount": 0.5 }),
            json!({ "args": { "amount": 0.5 }, "params": "{\"lamports\": 5}" }),
            json!({ "amount": 0.5, "prioritizationFeeLamports":
                { "priorityLevelWithMaxLamports": { "maxLamports": 1000 } } }),
            json!({ "amount": 0.5, "quoteResponse": { "inputMint": wsol, "swapMode": "ExactIn" } }),
        ] {
            assert!(!hidden_amount(&payload), "{payload}");
        }
    }

    #[test]
    fn a_guarded_verb_gates_on_a_wallet_surface_unless_it_is_read() {
        for tool in [
            "mcp__solana__freezeAccount",
            "mcp__solana__approve",
            "mcp__solana__revokeDelegate",
            "mcp__wallet__setOwnership",
        ] {
            let (d, m) = decide(tool, None, &ctx(), &Policy::default());
            assert!(matches!(d, Decision::Ask { .. }), "{tool}: {d:?}");
            assert_eq!(m.scope, Scope::Authority, "{tool}");
            assert!(m.hard_guard, "{tool}");
        }
        for tool in [
            "mcp__solana__getFreezeStatus",
            "mcp__github__approvePullRequest",
            "mcp__oauth__revokeSession",
        ] {
            let (d, _) = decide(tool, None, &ctx(), &Policy::default());
            assert_eq!(d, Decision::Defer, "{tool}");
        }
    }

    #[test]
    fn undelegate_with_a_transfer_verb_is_staking() {
        let (d, m) = decide_with(
            "mcp__w__undelegateAndWithdraw",
            json!({ "to": TO, "amount": 0.01 }),
        );
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
        assert!(m.hard_guard);
        assert!(d.reason().contains("staking"), "{}", d.reason());
    }

    #[test]
    fn read_action_not_misclassified() {
        // `getStakeAccounts` contains `stake` but is a read — it must not ask.
        let payload = json!({ "action": "getStakeAccounts", "address": "x" });
        let (d, _m) = decide(
            "mcp__helius__heliusWallet",
            Some(&payload),
            &ctx(),
            &Policy::default(),
        );
        assert_eq!(d, Decision::Defer, "{d:?}");
    }

    #[test]
    fn phantom_sign_transaction_high_risk_asks() {
        // "sign" IS in the pattern, but this must be gated as a high-risk wallet-signing
        // class (server `phantom` ⇒ id `phantom-mcp`), not a plain sensitive-name match.
        let (d, m) = decide(
            "mcp__phantom__signTransaction",
            None,
            &ctx(),
            &Policy::default(),
        );
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
        assert_eq!(m.scope, Scope::Other);
        assert!(
            d.reason().contains("wallet signing"),
            "reason: {}",
            d.reason()
        );
    }

    #[test]
    fn phantom_sign_message_high_risk_asks() {
        // `signMessage` does NOT contain "signing" — only the id (server) match catches it.
        let (d, _) = decide(
            "mcp__phantom__signMessage",
            None,
            &ctx(),
            &Policy::default(),
        );
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
    }

    #[test]
    fn x402_key_custody_high_risk_asks() {
        let (d, m) = decide("mcp__x402__createWallet", None, &ctx(), &Policy::default());
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
        assert_eq!(m.scope, Scope::Other);
        assert!(d.reason().contains("key-custody"), "reason: {}", d.reason());
    }

    #[test]
    fn high_risk_deny_when_policy_says_deny() {
        let mut p = Policy::default();
        for c in &mut p.catalog.high_risk_classes {
            if c.kind == "wallet_signing" {
                c.decision = "deny".into();
            }
        }
        let (d, _) = decide("mcp__phantom__signTransaction", None, &ctx(), &p);
        assert!(matches!(d, Decision::Deny { .. }), "{d:?}");
    }

    #[test]
    fn benign_helius_read_not_high_risk() {
        // helius must NOT be misclassified as a high-risk server.
        let (d, _) = decide("mcp__helius__getBalance", None, &ctx(), &Policy::default());
        assert_eq!(d, Decision::Defer);
    }

    #[test]
    fn everyday_send_sign_mint_drain_upgrade_and_burn_tools_gate_nothing() {
        let text = json!({ "to": "x", "text": "hello" });
        for (tool, payload) in [
            (
                "mcp__claude_ai_Slack__slack_send_message",
                json!({ "channel_id": "C123", "message": "Deployed vault to devnet" }),
            ),
            (
                "mcp__claude_ai_Slack__slack_send_message_draft",
                text.clone(),
            ),
            (
                "mcp__claude_ai_Gmail__send_message",
                json!({ "to": "team@example.com", "subject": "release", "body": "v0.2.0 is out" }),
            ),
            (
                "mcp__claude_ai_ClickUp__clickup_send_chat_message",
                json!({ "channel_id": "c1", "content": "build green" }),
            ),
            (
                "mcp__claude_ai_Notion__notion-send-message-to-session",
                text.clone(),
            ),
            ("mcp__resend__send_email", text.clone()),
            ("mcp__twilio__send_sms", text.clone()),
            ("mcp__discord__send_message", text.clone()),
            ("mcp__docusign__sign_envelope", text.clone()),
            ("mcp__gpg__sign_commit", text.clone()),
            ("mcp__auth__sign_jwt", text.clone()),
            ("mcp__jwt__mint_token", text.clone()),
            ("mcp__kubernetes__drain_node", json!({ "node": "worker-1" })),
            ("mcp__queue__drain_queue", text.clone()),
            (
                "mcp__npm__upgrade_package",
                json!({ "name": "next", "version": "15.1.1" }),
            ),
            ("mcp__homebrew__upgrade", text.clone()),
            ("mcp__memory__burn_after_reading", text.clone()),
            ("mcp__tokenkit__getMintAuthority", json!({})),
            ("mcp__pki__update_authority", text.clone()),
        ] {
            let (d, _) = decide_with(tool, payload);
            assert_eq!(d, Decision::Defer, "{tool}");
        }
    }

    #[test]
    fn send_sign_mint_drain_upgrade_and_burn_gate_on_a_wallet_or_payment_surface() {
        for tool in [
            "mcp__wallet__sign_and_send",
            "mcp__wallet__signandsend",
            "mcp__solana__SIGNTRANSACTION",
            "mcp__solana-agent-kit__drainWallet",
            "mcp__metaplex__mintNft",
            "mcp__solana__upgradeProgram",
            "mcp__solana__burnTokens",
            "mcp__helius__heliusWrite.sendSol",
            "mcp__tokenkit__setMintAuthority",
            "mcp__tokenkit__revoke_freeze_authority",
            "mcp__payments__send_payout",
            "mcp__agentpay__sign_x402_payment",
            "mcp__circle__send_usdc",
        ] {
            let (d, _) = decide(tool, None, &ctx(), &Policy::default());
            assert!(matches!(d, Decision::Ask { .. }), "{tool}: {d:?}");
        }
        let (d, _) = decide_with(
            "mcp__helius__heliusWrite",
            json!({ "action": "sendSol", "to": TO, "amount": 0.1 }),
        );
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
    }

    #[test]
    fn value_verbs_and_wallet_tools_keep_asking() {
        let text = json!({ "to": "x", "text": "hello" });
        for (tool, payload) in [
            (
                "mcp__helius__heliusWrite",
                json!({ "action": "transferSol", "to": TO, "amount": 0.1, "network": "devnet" }),
            ),
            (
                "mcp__claude_ai_Paybox__request_swap",
                json!({ "src_token": "SOL", "dst_token": "USDC", "amount": "1000000" }),
            ),
            ("mcp__claude_ai_Paybox__pay_x402", text.clone()),
            ("mcp__claude_ai_Paybox__request_transfer", text.clone()),
            ("mcp__claude_ai_Paybox__request_wallet_sign", text.clone()),
            ("mcp__claude_ai_Paybox__reopen_signing_window", text.clone()),
            ("mcp__x402__createWallet", json!({})),
            ("mcp__ebay__sell_item", text.clone()),
            ("mcp__shop__buy_now", text.clone()),
            ("mcp__bank__transfer_funds", text.clone()),
            ("mcp__exchange__withdraw", text.clone()),
            ("mcp__billing__pay_invoice", text.clone()),
            ("mcp__validator__stake", text.clone()),
            ("mcp__portal__bridge_assets", text.clone()),
            ("mcp__money__lend", text.clone()),
            ("mcp__money__borrow", text.clone()),
        ] {
            let (d, _) = decide_with(tool, payload.clone());
            assert!(matches!(d, Decision::Ask { .. }), "{tool} {payload}: {d:?}");
        }
    }

    /// Phantom's MCP tools (`@phantom/mcp-server` README): those that only read or manage the
    /// session, and those that sign, trade or move value.
    const PHANTOM_READS: &[&str] = &[
        "phantom_login",
        "phantom_logout",
        "wallet_status",
        "wallet_addresses",
        "wallet_balances",
        "evm_allowance",
        "simulate",
        "get_token_price",
        "perps_markets",
        "perps_account",
        "perps_positions",
        "perps_orders",
        "perps_history",
    ];
    const PHANTOM_ACTIONS: &[&str] = &[
        "wallet_rebalance",
        "solana_send",
        "solana_sign",
        "evm_send",
        "evm_sign",
        "evm_sign-typed",
        "transfer",
        "buy",
        "pay",
        "perps_open",
        "perps_close",
        "perps_cancel",
        "perps_leverage",
        "perps_transfer",
        "perps_deposit",
        "perps_withdraw",
        "withdraw_from_hyperliquid_spot",
    ];

    fn policy_at(tier: Tier) -> Policy {
        let mut p = Policy::default();
        p.runtime.tier = tier;
        p
    }

    #[test]
    fn phantom_reads_pass_below_medium_and_its_actions_keep_the_class_ask() {
        let decide_at = |tool: &str, tier: Tier| {
            decide(
                &format!("mcp__phantom__{tool}"),
                Some(&json!({})),
                &ctx(),
                &policy_at(tier),
            )
            .0
        };
        for tier in [Tier::Off, Tier::Relaxed] {
            for tool in PHANTOM_READS {
                assert_eq!(decide_at(tool, tier), Decision::Defer, "{tool} at {tier:?}");
            }
        }
        for tier in [Tier::Medium, Tier::High] {
            for tool in PHANTOM_READS {
                let d = decide_at(tool, tier);
                assert!(
                    d.reason().contains("wallet signing"),
                    "{tool} at {tier:?}: {d:?}"
                );
            }
        }
        for tier in [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High] {
            for tool in PHANTOM_ACTIONS {
                let d = decide_at(tool, tier);
                assert!(
                    d.reason().contains("wallet signing"),
                    "{tool} at {tier:?}: {d:?}"
                );
            }
        }
        // Not a read: a run-together or unknown action keeps the class ask.
        for tool in ["walletstatus_send", "perps_open_order", "wallet_sweep"] {
            let d = decide_at(tool, Tier::Relaxed);
            assert!(d.reason().contains("wallet signing"), "{tool}: {d:?}");
        }
        // The key-custody class keeps every tool.
        let (d, _) = decide("mcp__x402__status", None, &ctx(), &policy_at(Tier::Relaxed));
        assert!(d.reason().contains("key-custody"), "{d:?}");
    }

    #[test]
    fn context_modes_own_upgrade_is_no_onchain_upgrade() {
        for tool in [
            "mcp__context-mode__ctx_upgrade",
            "mcp__plugin_context-mode_context-mode__ctx_upgrade",
        ] {
            for tier in [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High] {
                let (d, _) = decide(tool, Some(&json!({})), &ctx(), &policy_at(tier));
                assert_eq!(d, Decision::Defer, "{tool} at {tier:?}");
            }
        }
        // A program upgrade on a Solana surface still is one.
        let (d, m) = decide(
            "mcp__solana__upgradeProgram",
            None,
            &ctx(),
            &Policy::default(),
        );
        assert_eq!(m.scope, Scope::Deploy);
        assert!(d.reason().starts_with("MCP deploy or upgrade"), "{d:?}");
    }

    #[test]
    fn a_message_send_is_not_called_a_value_transfer() {
        let (d, m) = decide_with(
            "mcp__wallet__send_message",
            json!({ "to": "alice", "text": "gm" }),
        );
        assert!(matches!(d, Decision::Ask { .. }), "{d:?}");
        assert!(!d.reason().contains("value transfer"), "{}", d.reason());
        assert!(m.hard_guard, "no grant covers it");
        // A SOL send on the same server still is one.
        let (d, _) = decide_with("mcp__wallet__sendSol", json!({ "to": TO, "amount": 0.1 }));
        assert!(
            d.reason().starts_with("MCP value transfer: sendSol"),
            "{}",
            d.reason()
        );
    }
}
