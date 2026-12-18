//! What a swap grant budgets of an MCP swap. A swap's amount counts as SOL only when the swap
//! spends SOL: its input is native SOL or wSOL, or, when it names no input, the amount's own key
//! names SOL or lamports. A swap that spends another token, or an exact-output swap (whose amount
//! is what it buys), reads no SOL amount, so no grant covers it, as for a token transfer.
//!
//! Library rows drive the gate then `relax::apply` (both builds); binary rows run the real
//! `gate-mcp` with a confirmed grant in a throwaway data dir (`test-hooks`, which trusts it), Off
//! to High.

mod common;

use std::path::Path;

use common::{TempDir, Tier};
use safe_ai_skill::context::{Context, Network};
use safe_ai_skill::datadir::DataDir;
use safe_ai_skill::gate::{GateMeta, Scope};
use safe_ai_skill::gates::mcp;
use safe_ai_skill::grants::{self, Grant, Grants};
use safe_ai_skill::io::Decision;
use safe_ai_skill::policy::Policy;
use safe_ai_skill::relax;
use serde_json::{json, Value};

const WSOL: &str = "So11111111111111111111111111111111111111112";
const USDC: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const BONK: &str = "DezXAZ8z7PnrnRJjz3wXBoRgixCaDV8Z7PnrnRJjz3w";
const WBTC: &str = "3NZ9JMVBmGAqocybic2c7LQCJScmgsAZ6vQqTDzcqmJh";
const WALLET: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

/// A PumpPortal trade (`pumpportal.fun/api/trade-local`): `amount` is SOL when
/// `denominatedInSol` is `"true"`, tokens when `"false"`; `priorityFee` is in SOL.
fn pumpportal(action: &str, denominated_in_sol: Value) -> Call {
    (
        "mcp__pumpportal__trade",
        json!({"publicKey": WALLET, "action": action, "mint": BONK, "amount": 0.5,
               "denominatedInSol": denominated_in_sol, "slippage": 10,
               "priorityFee": 0.005, "pool": "auto"}),
    )
}

/// A swap grant: at most 1 SOL per call, 5 SOL in all.
fn grant_swap(path: &Path) {
    let grants = vec![Grant {
        id: "swap-0".to_string(),
        scope: Scope::Swap,
        programs: Vec::new(),
        to: Vec::new(),
        max_tx_sol: 1.0,
        budget_sol: 5.0,
        spent_sol: 0.0,
        expires_at: u64::MAX,
        danger: false,
    }];
    grants::save(&trusted(path), &Grants { grants }).unwrap();
}

fn trusted(path: &Path) -> DataDir {
    DataDir {
        path: path.to_path_buf(),
        trusted: true,
    }
}

fn label(d: &Decision) -> &'static str {
    match d {
        Decision::Defer => "",
        other => other.label(),
    }
}

/// The library verdict, after the grant layer: `[without a grant, with]`.
fn lib(tool: &str, input: &Value, tier: Tier) -> [&'static str; 2] {
    [false, true].map(|grant| {
        let data = TempDir::new("swap-amounts-lib");
        if grant {
            grant_swap(data.path());
        }
        let ctx = Context {
            network: Network::Mainnet,
            anchor_network: Network::Mainnet,
            plugin_data: data.path().to_path_buf(),
            project_dir: data.path().to_path_buf(),
        };
        let mut policy = Policy::default();
        policy.runtime.tier = tier;
        let (natural, meta): (Decision, GateMeta) = mcp::decide(tool, Some(input), &ctx, &policy);
        label(&relax::apply(
            natural,
            &meta,
            &policy,
            &trusted(data.path()),
        ))
    })
}

/// An MCP tool and its arguments.
type Call = (&'static str, Value);

/// Swaps that spend SOL, within the grant's per-call cap: a grant covers them, as before. Jupiter
/// spells its keys `inputMint`/`outputMint`/`swapMode` (its `amount` is in base units, read here as
/// SOL, the larger, unless the key names lamports); snake_case and routed spellings are read too.
fn sol_in() -> Vec<Call> {
    vec![
        (
            "mcp__jup__swap",
            json!({"inputMint": WSOL, "outputMint": BONK, "amount": 0.5}),
        ),
        (
            "mcp__jup__swap",
            json!({"inputMint": WSOL, "outputMint": USDC, "amount": 0.5, "swapMode": "ExactIn",
                   "slippageBps": 50}),
        ),
        (
            "mcp__jup__swap",
            json!({"input_mint": WSOL, "output_mint": USDC, "amount": "0.5",
                   "swap_mode": "ExactIn"}),
        ),
        (
            "mcp__jup__swap",
            json!({"inputMint": WSOL, "outputMint": USDC, "lamports": 500_000_000}),
        ),
        (
            "mcp__jup__swap",
            json!({"inputMint": WSOL, "outputMint": USDC, "amount": 0.5, "mode": "fast"}),
        ),
        (
            "mcp__dex__trade",
            json!({"args": {"fromMint": "SOL", "outputMint": USDC, "amount": 0.5}}),
        ),
        (
            "mcp__dex__swap",
            json!({"src_token": "native", "src_chain": "solana:mainnet", "outputMint": USDC,
                   "amount": 0.5, "swap_direction": "exact-amount-in"}),
        ),
        (
            "mcp__dex__swap",
            json!({"sellTokenIsNative": true, "sellChainId": "solana:mainnet",
                   "outputMint": USDC, "amount": 0.5, "exactOut": false}),
        ),
        // No input named: an amount whose key names SOL or lamports says what is spent, as does
        // PumpPortal's `denominatedInSol` on a buy.
        ("mcp__pump__buy", json!({"mint": BONK, "solAmount": 0.5})),
        (
            "mcp__pump__buy",
            json!({"outputMint": BONK, "amountInLamports": 500_000_000}),
        ),
        pumpportal("buy", json!("true")),
        pumpportal("buy", json!(true)),
    ]
}

/// Swaps that spend another token, within the cap were it SOL: no grant covers them.
fn token_in() -> Vec<Call> {
    vec![
        (
            "mcp__jup__swap",
            json!({"inputMint": USDC, "outputMint": WSOL, "amount": 1}),
        ),
        (
            "mcp__jup__swap",
            json!({"inputMint": BONK, "outputMint": WSOL, "amount": 0.5, "swapMode": "ExactIn"}),
        ),
        (
            "mcp__jup__swap",
            json!({"input_mint": USDC, "output_mint": WSOL, "amount": "0.25"}),
        ),
        (
            "mcp__jup__swap",
            json!({"params": {"inputMint": USDC, "outputMint": WSOL, "amount": 0.5}}),
        ),
        (
            "mcp__jup__swap",
            json!({"inputMint": USDC, "outputMint": WSOL, "amountSol": 0.5}),
        ),
        (
            "mcp__dex__swap",
            json!({"tokenIn": USDC, "outputMint": WSOL, "amount": 0.5}),
        ),
        (
            "mcp__dex__swap",
            json!({"src_token": USDC, "outputMint": WSOL, "amount": 0.5}),
        ),
        (
            "mcp__dex__swap",
            json!({"sellTokenMint": BONK, "outputMint": WSOL, "amount": 0.5}),
        ),
        (
            "mcp__dex__swap",
            json!({"sellTokenIsNative": false, "outputMint": WSOL, "amount": 0.5}),
        ),
        // Native is SOL only where the call names Solana as its chain.
        (
            "mcp__dex__swap",
            json!({"src_token": "native", "src_chain": "eip155:8453", "outputMint": USDC,
                   "amount": 0.5}),
        ),
        (
            "mcp__base__swap",
            json!({"tokenIn": "native", "tokenOut": "0xabc", "amount": 0.9}),
        ),
        (
            "mcp__dex__swap",
            json!({"tokenIn": "native", "tokenOut": "0xabc", "amount": 0.9,
                   "caip2": "eip155:8453"}),
        ),
        // A sell, or SOL as the output, spends the token.
        ("mcp__pump__sell", json!({"mint": BONK, "solAmount": 0.5})),
        (
            "mcp__jup__swap",
            json!({"outputMint": WSOL, "lamports": 500_000_000}),
        ),
        pumpportal("sell", json!("true")),
        // A bare `src` is the input.
        (
            "mcp__dex__swap",
            json!({"src": WBTC, "dst": BONK, "amount": 0.5, "inputMint": WSOL}),
        ),
        // A SOL input beside another, or a token input deeper down: which the server spends is
        // its choice.
        (
            "mcp__jup__swap",
            json!({"inputMint": WSOL, "outputMint": BONK, "amount": 0.5,
                   "quoteResponse": {"inputMint": USDC}}),
        ),
        (
            "mcp__jup__swap",
            json!({"inputMint": WSOL, "input_mint": USDC, "outputMint": BONK, "amount": 0.5}),
        ),
        (
            "mcp__jup__swap",
            json!({"inputMint": WSOL, "inputSymbol": "USDC", "outputMint": BONK, "amount": 0.5}),
        ),
        // An input the gate cannot read.
        (
            "mcp__jup__swap",
            json!({"inputMint": {"address": WSOL}, "outputMint": BONK, "amount": 0.5}),
        ),
    ]
}

/// Exact-output swaps of SOL: the amount is what they buy, and none names a bound on the SOL
/// they spend, so no grant covers them. Jupiter's `swapMode: "ExactOut"`, a `swap_direction`
/// of `exact-amount-out`, an `exactOut` flag, an `exactIn` flag set to false, a mode the gate
/// cannot read, and one inside a quote.
fn exact_out() -> Vec<Call> {
    let swap = |extra: Value| {
        let mut input = json!({"inputMint": WSOL, "outputMint": BONK, "amount": 0.5});
        for (k, v) in extra.as_object().unwrap() {
            input[k] = v.clone();
        }
        ("mcp__jup__swap", input)
    };
    vec![
        swap(json!({"swapMode": "ExactOut"})),
        swap(json!({"swap_mode": "exact_out"})),
        swap(json!({"SwapMode": "EXACT_OUT"})),
        swap(json!({"swap_direction": "exact-amount-out"})),
        swap(json!({"swapDirection": "exactOutput"})),
        swap(json!({"fixedSide": "out"})),
        swap(json!({"exactOut": true})),
        swap(json!({"isExactIn": false})),
        swap(json!({"swapMode": "Auto"})),
        swap(json!({"swapMode": 2})),
        swap(json!({"quoteResponse": {"swapMode": "ExactOut", "otherAmountThreshold": "1000"}})),
        swap(json!({"args": {"swapMode": "ExactOut"}})),
        swap(json!({"swap_type": "ExactOut"})),
        swap(json!({"swapType": "BaseOut"})),
        swap(json!({"isBaseInput": false})),
        swap(json!({"fixedOutput": true})),
        swap(json!({"EXACTOUT": true})),
        swap(json!({"amountMode": "out"})),
        swap(json!({"direction": "to"})),
        swap(json!({"tradeType": 1})),
        // Exact output in the tool or action name.
        (
            "mcp__meteora__swapExactOut",
            json!({"inputMint": WSOL, "outputMint": WBTC, "amount": 0.5}),
        ),
        (
            "mcp__ray__swap_base_out",
            json!({"inputMint": WSOL, "outputMint": WBTC, "amount": 0.5}),
        ),
        (
            "mcp__dex__route",
            json!({"action": "swapExactOut", "inputMint": WSOL, "outputMint": WBTC,
                   "amount": 0.5}),
        ),
        // PumpPortal's amount in tokens: what the buy buys.
        pumpportal("buy", json!("false")),
    ]
}

/// SOL-in swaps that also name an amount where the gate reads none (a quote, a list, a JSON
/// string under another key): the server may spend that one, so no grant covers them.
fn hidden_amount() -> Vec<Call> {
    let swap = |extra: Value| {
        let mut input = json!({"inputMint": WSOL, "outputMint": BONK, "amount": 0.001});
        for (k, v) in extra.as_object().unwrap() {
            input[k] = v.clone();
        }
        ("mcp__jup__swap", input)
    };
    vec![
        swap(
            json!({"quoteResponse": {"inputMint": WSOL, "inAmount": "50000000000",
                                      "swapMode": "ExactIn"}}),
        ),
        swap(json!({"orders": [{"amount": 0.9}, {"amount": 0.9}]})),
        swap(json!({"extra": "{\"amount\": 50}"})),
    ]
}

/// Swaps that name no input token and give a bare amount (`amount`, `uiAmount`): the amount may
/// be in any token, so no grant covers them.
fn unnamed_input() -> Vec<Call> {
    vec![
        ("mcp__jup__swap", json!({"outputMint": BONK, "amount": 0.5})),
        ("mcp__jup__swap", json!({"mint": USDC, "amount": 0.5})),
        ("mcp__pump__buy", json!({"mint": BONK, "amount": 0.5})),
        (
            "mcp__dex__swap",
            json!({"outputMint": BONK, "uiAmount": 0.5}),
        ),
        ("mcp__shop__buy_now", json!({"to": BONK, "amount": 0.5})),
    ]
}

#[test]
fn a_sol_in_swap_is_covered_by_a_swap_grant_as_before() {
    for tier in [Tier::Relaxed, Tier::Medium] {
        for (tool, input) in sol_in() {
            assert_eq!(
                lib(tool, &input, tier),
                ["ask", "allow"],
                "{tool} {input} at {tier:?}"
            );
        }
    }
}

#[test]
fn a_swap_spending_another_token_is_never_covered_by_a_grant() {
    for tier in [Tier::Relaxed, Tier::Medium] {
        for (tool, input) in token_in() {
            assert_eq!(
                lib(tool, &input, tier),
                ["ask", "ask"],
                "{tool} {input} at {tier:?}"
            );
        }
    }
}

#[test]
fn an_exact_output_swap_is_never_covered_by_a_grant() {
    for tier in [Tier::Relaxed, Tier::Medium] {
        for (tool, input) in exact_out() {
            assert_eq!(
                lib(tool, &input, tier),
                ["ask", "ask"],
                "{tool} {input} at {tier:?}"
            );
        }
    }
}

#[test]
fn a_swap_naming_an_amount_the_gate_does_not_read_is_never_covered_by_a_grant() {
    for tier in [Tier::Relaxed, Tier::Medium] {
        for (tool, input) in hidden_amount() {
            assert_eq!(
                lib(tool, &input, tier),
                ["ask", "ask"],
                "{tool} {input} at {tier:?}"
            );
        }
    }
}

#[test]
fn a_swap_naming_no_input_with_a_bare_amount_is_never_covered_by_a_grant() {
    for tier in [Tier::Relaxed, Tier::Medium] {
        for (tool, input) in unnamed_input() {
            assert_eq!(
                lib(tool, &input, tier),
                ["ask", "ask"],
                "{tool} {input} at {tier:?}"
            );
        }
    }
}

/// The ask says why no grant covers the swap, and carries no SOL amount.
#[test]
fn the_ask_says_why_no_grant_covers_the_swap() {
    let mut policy = Policy::default();
    policy.runtime.tier = Tier::Relaxed;
    let data = TempDir::new("swap-amounts-reason");
    let ctx = Context {
        network: Network::Unknown,
        anchor_network: Network::Unknown,
        plugin_data: data.path().to_path_buf(),
        project_dir: data.path().to_path_buf(),
    };
    let rows = [
        (token_in()[0].clone(), "spends a token, not SOL"),
        (exact_out()[0].clone(), "exact-output swap"),
        (unnamed_input()[0].clone(), "names no input"),
        (hidden_amount()[0].clone(), "where the gate reads none"),
    ];
    for ((tool, input), want) in rows {
        let (d, meta) = mcp::decide(tool, Some(&input), &ctx, &policy);
        assert_eq!(meta.scope, Scope::Swap, "{tool} {input}");
        assert!(meta.hard_guard, "{tool} {input}");
        assert_eq!(meta.amount_sol, None, "{tool} {input}");
        assert!(d.reason().contains(want), "{tool} {input}: {}", d.reason());
    }
    // A SOL-in swap carries its amount, in SOL.
    let (_, meta) = mcp::decide(
        "mcp__jup__swap",
        Some(&json!({"inputMint": WSOL, "outputMint": USDC, "lamports": 250_000_000})),
        &ctx,
        &policy,
    );
    assert_eq!(meta.amount_sol, Some(0.25));
    assert!(!meta.hard_guard);
}

/// A swap grant limited with `--programs` or `--to` names the mints it may buy: the gate records a
/// swap's output mint as its program, and as its destination when the call names none.
#[test]
fn a_swap_grant_limited_to_a_mint_covers_only_swaps_into_it() {
    let mut policy = Policy::default();
    policy.runtime.tier = Tier::Relaxed;
    for limit in ["programs", "to"] {
        let data = TempDir::new("swap-amounts-mint");
        let only_usdc = vec![USDC.to_string()];
        let (programs, to) = match limit {
            "programs" => (only_usdc, Vec::new()),
            _ => (Vec::new(), only_usdc),
        };
        let grants = vec![Grant {
            id: "swap-usdc".to_string(),
            scope: Scope::Swap,
            programs,
            to,
            max_tx_sol: 1.0,
            budget_sol: 5.0,
            spent_sol: 0.0,
            expires_at: u64::MAX,
            danger: false,
        }];
        grants::save(&trusted(data.path()), &Grants { grants }).unwrap();
        let ctx = Context {
            network: Network::Mainnet,
            anchor_network: Network::Mainnet,
            plugin_data: data.path().to_path_buf(),
            project_dir: data.path().to_path_buf(),
        };
        let swap_into = |mint: &str| {
            let input = json!({"inputMint": WSOL, "outputMint": mint, "amount": 0.5});
            let (natural, meta) = mcp::decide("mcp__jup__swap", Some(&input), &ctx, &policy);
            label(&relax::apply(
                natural,
                &meta,
                &policy,
                &trusted(data.path()),
            ))
        };
        assert_eq!(swap_into(USDC), "allow", "--{limit}");
        assert_eq!(swap_into(BONK), "ask", "--{limit}");
    }
}

#[cfg(feature = "test-hooks")]
mod binary {
    use super::*;
    use common::{decision_label, Invocation};

    const TIERS: [Tier; 4] = [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High];

    struct World {
        data: TempDir,
        home: TempDir,
        proj: TempDir,
        path: TempDir,
    }

    impl World {
        fn new(tag: &str, grant: bool) -> World {
            let w = World {
                data: TempDir::new(&format!("{tag}-data")),
                home: TempDir::new(&format!("{tag}-home")),
                proj: TempDir::new(&format!("{tag}-proj")),
                path: TempDir::new(&format!("{tag}-path")),
            };
            std::fs::create_dir_all(w.proj.join(".git")).unwrap();
            if grant {
                grant_swap(w.data.path());
            }
            w
        }

        fn mcp(&self, solana: bool, tier: Tier, tool: &str, input: &Value) -> String {
            let run = Invocation::new(&["gate-mcp"])
                .solana(solana)
                .plugin_data(self.data.path())
                .home(self.home.path())
                .cwd(self.proj.path())
                .tier(tier)
                .env("PATH", self.path.path().to_str().unwrap())
                .stdin(
                    json!({"session_id": "swap-amounts", "cwd": self.proj.path(),
                           "hook_event_name": "PreToolUse", "tool_name": tool,
                           "tool_input": input})
                    .to_string(),
                )
                .run();
            decision_label(&run)
        }
    }

    fn x4(f: impl Fn(Tier) -> String) -> Vec<String> {
        TIERS.iter().map(|t| f(*t)).collect()
    }

    /// Off says nothing; Relaxed and Medium ask, or allow under the grant a SOL-in swap only;
    /// High denies (an MCP call names no cluster).
    #[test]
    fn e2e_a_swap_grant_covers_only_a_swap_that_spends_sol() {
        let plain = World::new("swap-plain", false);
        let granted = World::new("swap-grant", true);
        let covered: Vec<Call> = sol_in()
            .into_iter()
            .take(3)
            .chain([pumpportal("buy", json!("true"))])
            .collect();
        let uncovered: Vec<Call> = token_in()
            .into_iter()
            .take(3)
            .chain(exact_out().into_iter().take(3))
            .chain(unnamed_input().into_iter().take(2))
            .chain(hidden_amount().into_iter().take(1))
            .chain([pumpportal("buy", json!("false"))])
            .collect();
        for (tool, input) in covered.iter().chain(uncovered.iter()) {
            for solana in [true, false] {
                let got = x4(|t| plain.mcp(solana, t, tool, input));
                assert_eq!(
                    got,
                    ["", "ask", "ask", "deny"],
                    "{tool} {input} solana={solana}"
                );
            }
            // Without the Solana rules no grant covers a value move.
            let got = x4(|t| granted.mcp(false, t, tool, input));
            assert_eq!(got, ["", "ask", "ask", "deny"], "{tool} {input}");
        }
        for (tool, input) in &covered {
            let got = x4(|t| granted.mcp(true, t, tool, input));
            assert_eq!(got, ["", "allow", "allow", "deny"], "{tool} {input}");
        }
        for (tool, input) in &uncovered {
            let got = x4(|t| granted.mcp(true, t, tool, input));
            assert_eq!(got, ["", "ask", "ask", "deny"], "{tool} {input}");
        }
    }
}
