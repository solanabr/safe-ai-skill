//! The DeFi and payment verbs of MCP tools: on a wallet, DeFi or payment server an order, a position,
//! liquidity, a repayment, a supply, a claim, a vote, a proposal and a payment ask, and High denies
//! them. Elsewhere, and in a read, the same words keep no opinion. Verdicts are given for Relaxed,
//! Medium and High: `-` no opinion, `?` ask, `D` deny.

mod common;

use common::{decision_label, Invocation, TempDir, Tier, TEST_HOOKS};
use serde_json::{json, Value};

/// The verdict of `gate-mcp` on `tool` called with `input` at `tier`.
fn verdict(tool: &str, input: &Value, tier: Tier) -> char {
    let home = TempDir::new("mcp-verbs-home");
    let proj = TempDir::new("mcp-verbs-proj");
    let data = TempDir::new("mcp-verbs-data");
    let payload = json!({
        "session_id": "mcp-verbs", "hook_event_name": "PreToolUse",
        "cwd": proj.path(), "tool_name": tool, "tool_input": input,
    });
    let run = Invocation::new(&["gate-mcp"])
        .plugin_data(data.path())
        .home(home.path())
        .cwd(proj.path())
        .tier(tier)
        .stdin(payload.to_string())
        .run();
    match decision_label(&run).as_str() {
        "" => '-',
        "ask" => '?',
        "deny" => 'D',
        "allow" => 'A',
        _ => 'X',
    }
}

fn codes(tool: &str, input: &Value) -> String {
    [Tier::Relaxed, Tier::Medium, Tier::High]
        .into_iter()
        .map(|tier| verdict(tool, input, tier))
        .collect()
}

fn expect(want: &str, calls: &[(&str, Value)]) {
    let wrong: Vec<String> = calls
        .iter()
        .filter_map(|(tool, input)| {
            let got = codes(tool, input);
            (got != want).then(|| format!("want {want}, got {got}: {tool} {input}"))
        })
        .collect();
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

#[test]
fn defi_and_payment_verbs_ask_on_a_wallet_defi_or_payment_server() {
    let to = "Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS";
    expect(
        "??D",
        &[
            (
                "mcp__drift__place_perp_order",
                json!({ "market": "SOL-PERP", "size": 10 }),
            ),
            ("mcp__drift__open_position", json!({ "market": "SOL-PERP" })),
            (
                "mcp__kamino__repay",
                json!({ "reserve": "USDC", "amount": 5 }),
            ),
            (
                "mcp__kamino__supply",
                json!({ "reserve": "USDC", "amount": 5 }),
            ),
            ("mcp__raydium__add_liquidity", json!({ "pool": to })),
            ("mcp__orca__remove_liquidity", json!({ "position": to })),
            ("mcp__meteora__claim_rewards", json!({ "position": to })),
            (
                "mcp__jupiter__create_limit_order",
                json!({ "inputMint": to }),
            ),
            ("mcp__jupiter__place_order", json!({ "inputMint": to })),
            ("mcp__solana-agent-kit__PLACE_LIMIT_ORDER", json!({})),
            (
                "mcp__solana-agent-kit__cast_vote",
                json!({ "proposal": to }),
            ),
            (
                "mcp__solana-agent-kit__create_proposal",
                json!({ "realm": to }),
            ),
            (
                "mcp__claude_ai_Paybox__request_payment",
                json!({ "amount": "5" }),
            ),
            ("mcp__wallet__payment_create", json!({ "to": "someone" })),
            ("mcp__wallet__send_payments", json!({ "to": "someone" })),
            ("mcp__sak__do", json!({ "action": "placeOrder" })),
        ],
    );
}

#[test]
fn the_same_words_elsewhere_and_in_reads_keep_no_opinion() {
    expect(
        "---",
        &[
            // No wallet, DeFi or payment surface.
            ("mcp__shop__place_order", json!({ "sku": "x" })),
            ("mcp__poll__cast_vote", json!({ "option": 1 })),
            ("mcp__github__claim_issue", json!({ "issue": 3 })),
            (
                "mcp__claude_ai_Linear__save_milestone",
                json!({ "name": "v1" }),
            ),
            ("mcp__claude_ai_Linear__list_issues", json!({ "team": "x" })),
            (
                "mcp__claude_ai_ClickUp__clickup_create_task",
                json!({ "name": "x" }),
            ),
            (
                "mcp__claude_ai_Notion__notion-create-pages",
                json!({ "pages": [] }),
            ),
            (
                "mcp__github__create_pull_request",
                json!({ "title": "Fix the order of positions" }),
            ),
            (
                "mcp__context7__query-docs",
                json!({ "query": "liquidity pools" }),
            ),
            (
                "mcp__playwright__browser_select_option",
                json!({ "values": ["supply"] }),
            ),
            (
                "mcp__solana-dev__Solana_Documentation_Search",
                json!({ "query": "place an order" }),
            ),
            // Reads on such a server.
            ("mcp__drift__get_position", json!({ "market": "SOL-PERP" })),
            ("mcp__jupiter__get_order", json!({ "id": "x" })),
            ("mcp__kamino__get_supply", json!({ "reserve": "USDC" })),
            ("mcp__stripe__list_payments", json!({ "limit": 10 })),
            ("mcp__claude_ai_Paybox__list_credentials", json!({})),
            ("mcp__claude_ai_Paybox__get_portfolio", json!({})),
            (
                "mcp__helius__heliusChain",
                json!({ "action": "getVoteAccounts" }),
            ),
            (
                "mcp__helius__heliusChain",
                json!({ "action": "getTokenSupply", "mint": "x" }),
            ),
        ],
    );
}

#[test]
fn off_is_silent() {
    if !TEST_HOOKS {
        return;
    }
    let input = json!({ "market": "SOL-PERP", "size": 10 });
    assert_eq!(
        verdict("mcp__drift__place_perp_order", &input, Tier::Off),
        '-'
    );
}
