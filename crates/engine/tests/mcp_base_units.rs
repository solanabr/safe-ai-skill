//! MCP tools whose schema gives `amount` in the smallest units of what they move: PayBox's
//! `request_swap` and `request_transfer`. On a call that spends native SOL or wSOL on Solana, that
//! amount is lamports, so a grant budgets it as such. Any other tool keeps a bare `amount` in SOL,
//! the larger unit: reading lamports where a tool takes SOL would under-read by 10^9.
//!
//! Library rows drive the gate then `relax::apply`, with a confirmed swap grant and transfer
//! grant of at most 1 SOL per call, at Relaxed and Medium (High never allows).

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
const WALLET: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

/// The names PayBox's tools reach the hook under: the claude.ai connector, a server added as
/// `paybox`, and one a plugin registers.
const SWAP_TOOLS: [&str; 3] = [
    "mcp__claude_ai_Paybox__request_swap",
    "mcp__paybox__request_swap",
    "mcp__plugin_wallet_paybox__request_swap",
];
const TRANSFER_TOOLS: [&str; 3] = [
    "mcp__claude_ai_Paybox__request_transfer",
    "mcp__paybox__request_transfer",
    "mcp__plugin_wallet_paybox__request_transfer",
];

fn trusted(path: &Path) -> DataDir {
    DataDir {
        path: path.to_path_buf(),
        trusted: true,
    }
}

/// A swap grant and a transfer grant: at most 1 SOL per call each, and a budget no row exhausts,
/// so that one data dir serves every row of a thread.
fn grant(path: &Path) {
    let grants = [Scope::Swap, Scope::Transfer]
        .iter()
        .enumerate()
        .map(|(i, scope)| Grant {
            id: format!("g-{i}"),
            scope: *scope,
            programs: Vec::new(),
            to: Vec::new(),
            max_tx_sol: 1.0,
            budget_sol: 1_000_000.0,
            spent_sol: 0.0,
            expires_at: u64::MAX,
            danger: false,
        })
        .collect();
    grants::save(&trusted(path), &Grants { grants }).unwrap();
}

thread_local! {
    /// One data dir per test thread, without a grant and with them.
    static DIRS: [TempDir; 2] = [TempDir::new("base-units-lib"), {
        let with = TempDir::new("base-units-lib-grant");
        grant(with.path());
        with
    }];
}

fn label(d: &Decision) -> &'static str {
    match d {
        Decision::Defer => "",
        other => other.label(),
    }
}

fn ctx(data: &Path) -> Context {
    Context {
        network: Network::Mainnet,
        anchor_network: Network::Mainnet,
        plugin_data: data.to_path_buf(),
        project_dir: data.to_path_buf(),
    }
}

fn policy(tier: Tier) -> Policy {
    let mut policy = Policy::default();
    policy.runtime.tier = tier;
    policy
}

/// The verdict after the grant layer, `[without a grant, with one]`.
fn lib(tool: &str, input: &Value, tier: Tier) -> [&'static str; 2] {
    DIRS.with(|dirs| {
        [0, 1].map(|i| {
            let data = dirs[i].path();
            let policy = policy(tier);
            let (natural, meta): (Decision, GateMeta) =
                mcp::decide(tool, Some(input), &ctx(data), &policy);
            label(&relax::apply(natural, &meta, &policy, &trusted(data)))
        })
    })
}

/// The SOL amount the gate reads, and whether no grant may cover the call.
fn read(tool: &str, input: &Value) -> (Option<f64>, bool) {
    DIRS.with(|dirs| {
        let data = dirs[0].path();
        let (_, meta) = mcp::decide(tool, Some(input), &ctx(data), &policy(Tier::Relaxed));
        (meta.amount_sol, meta.hard_guard)
    })
}

/// `base` with `extra`'s keys set.
fn with(base: &Value, extra: Value) -> Value {
    let mut out = base.clone();
    for (k, v) in extra.as_object().unwrap() {
        out[k] = v.clone();
    }
    out
}

/// A PayBox swap of 0.5 SOL into USDC, as its schema spells it.
fn swap_half_sol() -> Value {
    json!({"credential_id": "cred-1", "src_chain": "solana:mainnet", "src_token": "native",
           "dst_token": USDC, "amount": "500000000"})
}

/// A PayBox send of 0.5 SOL.
fn transfer_half_sol() -> Value {
    json!({"credential_id": "cred-1", "chain": "solana:mainnet", "to": WALLET,
           "amount": "500000000"})
}

#[test]
fn a_paybox_sol_swap_within_the_grant_is_covered_and_read_in_lamports() {
    let base = swap_half_sol();
    let rows = [
        base.clone(),
        with(
            &base,
            json!({"swap_direction": "exact-amount-in", "slippage_bps": 50}),
        ),
        with(&base, json!({"value_cents": 7500})),
        with(&base, json!({"src_token": WSOL})),
        with(&base, json!({"amount": 500_000_000})),
        with(
            &base,
            json!({"src_chain": "solana", "dst_chain": "solana:mainnet"}),
        ),
    ];
    for tool in SWAP_TOOLS {
        for input in &rows {
            for tier in [Tier::Relaxed, Tier::Medium] {
                let got = lib(tool, input, tier);
                assert_eq!(got, ["ask", "allow"], "{tool} {input} at {tier:?}");
            }
            assert_eq!(read(tool, input), (Some(0.5), false), "{tool} {input}");
        }
    }
}

#[test]
fn a_paybox_sol_transfer_within_the_grant_is_covered_and_read_in_lamports() {
    let base = transfer_half_sol();
    let rows = [
        base.clone(),
        with(&base, json!({"value_cents": 7500})),
        with(&base, json!({"token": null, "nft": null})),
        with(&base, json!({"chain": "sol"})),
        with(&base, json!({"amount": 500_000_000})),
    ];
    for tool in TRANSFER_TOOLS {
        for input in &rows {
            for tier in [Tier::Relaxed, Tier::Medium] {
                let got = lib(tool, input, tier);
                assert_eq!(got, ["ask", "allow"], "{tool} {input} at {tier:?}");
            }
            assert_eq!(read(tool, input), (Some(0.5), false), "{tool} {input}");
        }
    }
}

/// Over the grant's cap in lamports, or not a SOL move PayBox's units can tell: the grant does
/// not cover it.
#[test]
fn a_paybox_call_over_the_cap_or_off_sol_keeps_its_ask() {
    let swap = swap_half_sol();
    let swaps = [
        // 2 SOL, over the 1 SOL per call.
        with(&swap, json!({"amount": "2000000000"})),
        // Not an integral number of lamports: no unit PayBox takes.
        with(&swap, json!({"amount": "0.5"})),
        with(&swap, json!({"amount": 0.5})),
        with(&swap, json!({"amount": "5e8"})),
        // What it buys, not what it spends.
        with(&swap, json!({"swap_direction": "exact-amount-out"})),
        // Another token, or the native token of another chain.
        with(&swap, json!({"src_token": USDC, "dst_token": "native"})),
        with(&swap, json!({"src_chain": "eip155:8453"})),
        with(&swap, json!({"dst_chain": "eip155:8453"})),
        // A second amount beside it.
        with(&swap, json!({"lamports": 1})),
    ];
    for tool in SWAP_TOOLS {
        for input in &swaps {
            for tier in [Tier::Relaxed, Tier::Medium] {
                let got = lib(tool, input, tier);
                assert_eq!(got, ["ask", "ask"], "{tool} {input} at {tier:?}");
            }
        }
    }
    let transfer = transfer_half_sol();
    let transfers = [
        with(&transfer, json!({"amount": "2000000000"})),
        with(&transfer, json!({"amount": "0.5"})),
        with(&transfer, json!({"token": USDC})),
        with(&transfer, json!({"token": WSOL})),
        with(&transfer, json!({"chain": "eip155:1"})),
        with(
            &transfer,
            json!({"token": USDC, "nft": {"standard": "spl"}, "amount": "1"}),
        ),
        // A chain that says nothing: no SOL unit the gate can tell.
        json!({"credential_id": "cred-1", "to": WALLET, "amount": "500000000"}),
    ];
    for tool in TRANSFER_TOOLS {
        for input in &transfers {
            for tier in [Tier::Relaxed, Tier::Medium] {
                let got = lib(tool, input, tier);
                assert_eq!(got, ["ask", "ask"], "{tool} {input} at {tier:?}");
            }
        }
    }
}

/// The same arguments under a tool that is not PayBox's: a bare `amount` stays SOL, the larger
/// unit, so 500000000 fits no grant, as before.
#[test]
fn other_tools_keep_a_bare_amount_in_sol() {
    let tools = [
        ("mcp__dex__request_swap", swap_half_sol()),
        ("mcp__paybox_clone__request_swap", swap_half_sol()),
        ("mcp__paybox__swap", swap_half_sol()),
        (
            "mcp__jupiter__swap_get_order",
            json!({"inputMint": WSOL, "outputMint": USDC, "amount": "500000000",
                   "taker": WALLET}),
        ),
        ("mcp__wallet__request_transfer", transfer_half_sol()),
        (
            "mcp__claude_ai_Paybox_Copy__request_transfer",
            transfer_half_sol(),
        ),
    ];
    for (tool, input) in tools {
        for tier in [Tier::Relaxed, Tier::Medium] {
            assert_eq!(
                lib(tool, &input, tier),
                ["ask", "ask"],
                "{tool} at {tier:?}"
            );
        }
        assert_eq!(read(tool, &input).0, Some(500_000_000.0), "{tool}");
    }
    // A SOL amount under such a tool is still read in SOL and covered.
    let half = json!({"inputMint": WSOL, "outputMint": USDC, "amount": 0.5});
    assert_eq!(
        lib("mcp__jupiter__swap", &half, Tier::Relaxed),
        ["ask", "allow"]
    );
}

/// PayBox's reads move nothing: no opinion at Relaxed, with or without a grant.
#[test]
fn paybox_reads_stay_silent() {
    let reads = [
        ("mcp__claude_ai_Paybox__list_credentials", json!({})),
        (
            "mcp__claude_ai_Paybox__get_portfolio",
            json!({"token": "native", "network_id": 1399811149}),
        ),
        (
            "mcp__claude_ai_Paybox__discover_tokens",
            json!({"mode": "search", "query": "USDC", "chain": "solana"}),
        ),
        (
            "mcp__claude_ai_Paybox__get_request",
            json!({"request_id": "req-1"}),
        ),
    ];
    for (tool, input) in reads {
        assert_eq!(lib(tool, &input, Tier::Relaxed), ["", ""], "{tool}");
    }
}
