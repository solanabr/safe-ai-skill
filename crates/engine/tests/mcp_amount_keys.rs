//! Amount keys an MCP call may carry beside the ones a grant budgets. The SOL amount a grant
//! budgets is read, as before, from `amount`, `sol`, `amountSol`, `solAmount` and the lamport
//! keys; any other key of a value-moving call that names an amount (`uiAmount`, `amountInSol`,
//! `amount_in_sol`, `AMOUNT`, `inAmount`, `qty`, …: case, separators and camel case folded)
//! must agree with it, in its unit, or no grant covers the call; one in no known unit, or one
//! that is not a number, leaves the amount unknown too. A fee or tip is no amount (see
//! `grant_fees.rs`). On a read (`getQuote`) only the keys read before count, and a call without
//! an amount keeps its verdict.
//!
//! Library rows drive `gates::mcp::decide` then `relax::apply` (both builds); binary rows run
//! the real `gate-mcp` with a confirmed grant in a throwaway data dir (`test-hooks`), Off to
//! High, with the Solana rules on and off.

mod common;

use std::path::Path;

use common::{TempDir, Tier};
use safe_ai_skill::context::{Context, Network};
use safe_ai_skill::datadir::DataDir;
use safe_ai_skill::gate::Scope;
use safe_ai_skill::gates::mcp;
use safe_ai_skill::grants::{self, Grant, Grants};
use safe_ai_skill::io::Decision;
use safe_ai_skill::policy::Policy;
use safe_ai_skill::relax;
use serde_json::{json, Value};

const DEST: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
const WSOL: &str = "So11111111111111111111111111111111111111112";
const BONK: &str = "DezXAZ8z7PnrnRJjz3wXBoRgixCaDV8Z7PnrnRJjz3w";

/// A transfer and a swap grant: at most 1 SOL per call, 5 SOL in all.
fn grant(path: &Path) {
    let grants = [Scope::Transfer, Scope::Swap]
        .iter()
        .enumerate()
        .map(|(i, scope)| Grant {
            id: format!("amounts-{i}"),
            scope: *scope,
            programs: Vec::new(),
            to: Vec::new(),
            max_tx_sol: 1.0,
            budget_sol: 5.0,
            spent_sol: 0.0,
            expires_at: u64::MAX,
            danger: false,
        })
        .collect();
    grants::save(&trusted(path), &Grants { grants }).unwrap();
}

fn trusted(path: &Path) -> DataDir {
    DataDir {
        path: path.to_path_buf(),
        trusted: true,
    }
}

/// The library verdict after the grant layer at `tier`: `[without a grant, with one]`.
fn lib(tool: &str, input: &Value, tier: Tier) -> [&'static str; 2] {
    [false, true].map(|granted| {
        let data = TempDir::new("mcp-amount-keys");
        if granted {
            grant(data.path());
        }
        let ctx = Context {
            network: Network::Unknown,
            anchor_network: Network::Unknown,
            plugin_data: data.path().to_path_buf(),
            project_dir: data.path().to_path_buf(),
        };
        let mut policy = Policy::default();
        policy.runtime.tier = tier;
        let (natural, meta) = mcp::decide(tool, Some(input), &ctx, &policy);
        match relax::apply(natural, &meta, &policy, &trusted(data.path())) {
            Decision::Defer => "",
            other => other.label(),
        }
    })
}

/// A SOL send through a wallet tool with `amount: 0.01` and the extra keys.
fn send(extra: Value) -> (&'static str, Value) {
    let mut input = json!({"to": DEST, "amount": 0.01});
    for (k, v) in extra.as_object().unwrap() {
        input[k] = v.clone();
    }
    ("mcp__wallet__transferSol", input)
}

/// A swap of `amount: 0.01` with the extra keys.
fn swap(extra: Value) -> (&'static str, Value) {
    let mut input = json!({"inputMint": WSOL, "outputMint": BONK, "amount": 0.01});
    for (k, v) in extra.as_object().unwrap() {
        input[k] = v.clone();
    }
    ("mcp__jup__swap", input)
}

/// Calls whose amount keys agree, or whose other keys name no amount: a grant covers them.
fn agreeing() -> Vec<(&'static str, Value)> {
    vec![
        send(json!({})),
        send(json!({"uiAmount": 0.01})),
        send(json!({"amountInSol": 0.01, "amount_in_sol": "0.01"})),
        send(json!({"AMOUNT": 0.01, "Amount": "0.01"})),
        send(json!({"lamports_amount": 10_000_000})),
        send(json!({"amountUnit": "ui", "decimals": 9, "memo": "rent"})),
        send(json!({"args": {"amount": 0.01}})),
        swap(json!({"slippageBps": 50, "swapMode": "ExactIn"})),
        swap(json!({"uiAmount": "0.01"})),
        (
            "mcp__helius__heliusWrite",
            json!({"action": "transferSol", "recipientAddress": DEST, "amount": "0.01"}),
        ),
    ]
}

/// Calls with another amount key that disagrees with the one a grant budgets, or that the
/// gate cannot read: no grant covers them.
fn disagreeing() -> Vec<(&'static str, Value)> {
    vec![
        send(json!({"uiAmount": 50})),
        send(json!({"amountInSol": 50})),
        send(json!({"amount_in_sol": 50})),
        send(json!({"amount-in-sol": 50})),
        send(json!({"AmountInSOL": 50})),
        send(json!({"AMOUNT": 50})),
        send(json!({"Amount": "50"})),
        send(json!({"sol_amount": 50})),
        send(json!({"lamports_amount": 50_000_000_000u64})),
        send(json!({"uiAmount": "all"})),
        send(json!({"uiAmount": null})),
        send(json!({"uiAmount": [50]})),
        send(json!({"valueCents": 100})),
        send(json!({"qty": 3})),
        send(json!({"args": {"uiAmount": 50}})),
        send(json!({"args": "{\"uiAmount\": 50}"})),
        send(json!({"params": {"input": {"uiAmount": 50}}})),
        swap(json!({"inAmount": "50000000000"})),
        swap(json!({"outAmount": 5})),
        swap(json!({"minAmountOut": 5})),
        (
            "mcp__helius__heliusWrite",
            json!({"action": "transferSol", "recipientAddress": DEST, "amount": 0.01,
                   "args": {"uiAmount": 50}}),
        ),
    ]
}

#[test]
fn agreeing_amount_keys_are_covered_by_a_grant_as_before() {
    for tier in [Tier::Relaxed, Tier::Medium] {
        for (tool, input) in agreeing() {
            assert_eq!(
                lib(tool, &input, tier),
                ["ask", "allow"],
                "{tool} {input} at {tier:?}"
            );
        }
    }
}

#[test]
fn another_amount_key_that_disagrees_is_never_covered_by_a_grant() {
    for tier in [Tier::Relaxed, Tier::Medium] {
        for (tool, input) in disagreeing() {
            assert_eq!(
                lib(tool, &input, tier),
                ["ask", "ask"],
                "{tool} {input} at {tier:?}"
            );
        }
    }
}

/// An amount only under a key a grant does not budget: no grant covers it, as before; on a
/// call whose name gates nothing it now asks.
#[test]
fn an_amount_under_another_key_alone_is_never_covered() {
    let rows = [
        (
            "mcp__wallet__transferSol",
            json!({"to": DEST, "uiAmount": 0.01}),
            "ask",
        ),
        (
            "mcp__wallet__transferSol",
            json!({"to": DEST, "amount_in_sol": 0.01}),
            "ask",
        ),
        (
            "mcp__wallet__transferSol",
            json!({"to": DEST, "AMOUNT": 0.01}),
            "ask",
        ),
        (
            "mcp__jup__swap",
            json!({"outputMint": BONK, "inAmount": "10000000"}),
            "ask",
        ),
        (
            "mcp__payroll__settle",
            json!({"recipient": DEST, "uiAmount": 5}),
            "ask",
        ),
        (
            "mcp__payroll__settle",
            json!({"recipient": DEST, "amount_in_sol": 5}),
            "ask",
        ),
    ];
    for tier in [Tier::Relaxed, Tier::Medium] {
        for (tool, input, want) in &rows {
            assert_eq!(
                lib(tool, input, tier),
                [*want, *want],
                "{tool} {input} at {tier:?}"
            );
        }
    }
}

/// Reads, and calls without an amount, keep the verdicts they had (recorded on 1.3.9).
#[test]
fn reads_and_calls_without_amounts_keep_their_verdicts() {
    let rows: Vec<(&str, Value, &str)> = vec![
        // Reads: only the keys read before count.
        (
            "mcp__jup__getQuote",
            json!({"inputMint": WSOL, "outputMint": BONK, "inAmount": 1000}),
            "",
        ),
        (
            "mcp__jup__get_quote",
            json!({"inputMint": WSOL, "outputMint": BONK, "uiAmount": 1}),
            "",
        ),
        (
            "mcp__jup__getQuote",
            json!({"inputMint": WSOL, "outputMint": BONK, "amount": 1000}),
            "ask",
        ),
        (
            "mcp__wallet__getTokenAccounts",
            json!({"owner": DEST, "mint": BONK, "minAmount": 5}),
            "",
        ),
        (
            "mcp__helius__heliusChain",
            json!({"action": "getTokenAccounts", "owner": DEST, "mint": BONK, "uiAmount": 5}),
            "",
        ),
        (
            "mcp__helius__heliusWallet",
            json!({"action": "getBalance", "address": DEST}),
            "",
        ),
        (
            "mcp__dex__searchPools",
            json!({"mint": BONK, "minValue": 10}),
            "",
        ),
        // No amount at all.
        (
            "mcp__github__create_issue",
            json!({"title": "t", "body": "b"}),
            "",
        ),
        (
            "mcp__mail__send_message",
            json!({"to": "a@b.c", "text": "hi"}),
            "",
        ),
        ("mcp__wallet__transferSol", json!({"to": DEST}), "ask"),
        (
            "mcp__wallet__transferSol",
            json!({"to": DEST, "amountUnit": "ui", "decimals": 9}),
            "ask",
        ),
        (
            "mcp__docs__search",
            json!({"query": "how to transfer", "value": 3}),
            "",
        ),
    ];
    for tier in [Tier::Relaxed, Tier::Medium] {
        for (tool, input, want) in &rows {
            assert_eq!(
                lib(tool, input, tier),
                [*want, *want],
                "{tool} {input} at {tier:?}"
            );
        }
    }
}

#[cfg(feature = "test-hooks")]
mod binary {
    use super::*;
    use common::{decision_label, Invocation};

    const TIERS: [Tier; 4] = [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High];

    fn gate(
        data: &Path,
        home: &Path,
        proj: &Path,
        solana: bool,
        tier: Tier,
        tool: &str,
        input: &Value,
    ) -> String {
        let run = Invocation::new(&["gate-mcp"])
            .solana(solana)
            .plugin_data(data)
            .home(home)
            .cwd(proj)
            .tier(tier)
            .stdin(
                json!({"session_id": "mcp-amount-keys", "cwd": proj,
                       "hook_event_name": "PreToolUse", "tool_name": tool,
                       "tool_input": input})
                .to_string(),
            )
            .run();
        decision_label(&run)
    }

    #[test]
    fn e2e_another_amount_key_under_a_grant() {
        let data = TempDir::new("mcp-amount-keys-e2e-data");
        let home = TempDir::new("mcp-amount-keys-e2e-home");
        let proj = TempDir::new("mcp-amount-keys-e2e-proj");
        grant(data.path());
        let x4 = |solana: bool, tool: &str, input: &Value| -> Vec<String> {
            TIERS
                .iter()
                .map(|t| {
                    gate(
                        data.path(),
                        home.path(),
                        proj.path(),
                        solana,
                        *t,
                        tool,
                        input,
                    )
                })
                .collect()
        };
        for (tool, input) in agreeing().into_iter().take(3) {
            assert_eq!(
                x4(true, tool, &input),
                ["", "allow", "allow", "deny"],
                "{tool} {input}"
            );
            assert_eq!(
                x4(false, tool, &input),
                ["", "ask", "ask", "deny"],
                "{tool} {input}"
            );
        }
        for (tool, input) in disagreeing().into_iter().take(3) {
            assert_eq!(
                x4(true, tool, &input),
                ["", "ask", "ask", "deny"],
                "{tool} {input}"
            );
            assert_eq!(
                x4(false, tool, &input),
                ["", "ask", "ask", "deny"],
                "{tool} {input}"
            );
        }
        let read = json!({"inputMint": WSOL, "outputMint": BONK, "inAmount": 1000});
        for solana in [true, false] {
            assert_eq!(x4(solana, "mcp__jup__getQuote", &read), ["", "", "", ""]);
        }
    }
}
