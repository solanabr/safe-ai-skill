//! What a grant covers of the fees a call names. A deploy, buffer or IDL write at a compute-unit
//! price above `grants::MAX_GRANTED_CU_PRICE`, or at one the gate cannot read, asks whatever
//! grant exists; so does an MCP call naming more fee and tip than
//! `grants::MAX_GRANTED_FEE_LAMPORTS`, a higher compute-unit price, or a fee it cannot read.
//! Below those, and without a fee, a grant covers the call as before; calls without amounts and
//! reads keep their verdicts.
//!
//! Library rows drive the gate then `relax::apply` (both builds); binary rows run the real
//! `gate-bash` and `gate-mcp` with a confirmed grant in a throwaway data dir (`test-hooks`,
//! which trusts it), Off to High.

mod common;

use std::path::Path;

use common::{TempDir, Tier};
use safe_ai_skill::context::{Context, Network};
use safe_ai_skill::datadir::DataDir;
use safe_ai_skill::gate::{GateMeta, Scope};
use safe_ai_skill::gates::{bash, mcp};
use safe_ai_skill::grants::{self, Grant, Grants, MAX_GRANTED_CU_PRICE, MAX_GRANTED_FEE_LAMPORTS};
use safe_ai_skill::io::Decision;
use safe_ai_skill::policy::Policy;
use safe_ai_skill::relax;
use serde_json::{json, Value};

const DEST: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
const WSOL: &str = "So11111111111111111111111111111111111111112";
const BONK: &str = "DezXAZ8z7PnrnRJjz3wXBoRgixCaDV8Z7PnrnRJjz3w";

/// A deploy, a transfer and a swap grant: at most 1 SOL per call, 5 SOL in all.
fn grant_all(path: &Path) {
    let grants = [Scope::Deploy, Scope::Transfer, Scope::Swap]
        .iter()
        .enumerate()
        .map(|(i, scope)| Grant {
            id: format!("fees-{i}"),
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

/// The program and IDL the deploy rows write, small enough for the grant's 1 SOL: a deploy grant
/// counts the rent a deploy leaves locked and its fees (issue #89).
fn built(dir: &Path) {
    std::fs::write(dir.join("x.so"), vec![0u8; 10 * 1024]).unwrap();
    std::fs::write(dir.join("idl.json"), vec![b' '; 1024]).unwrap();
}

fn label(d: &Decision) -> &'static str {
    match d {
        Decision::Defer => "",
        other => other.label(),
    }
}

/// A gate's natural decision and meta for a call.
type Verdict = (Decision, GateMeta);

/// The library verdict, after the grant layer, at Relaxed and Medium: `[without a grant, with]`.
fn lib(tier: Tier, decide: impl Fn(&Context, &Policy) -> Verdict) -> [&'static str; 2] {
    [false, true].map(|grant| {
        let data = TempDir::new("grant-fees-lib");
        built(data.path());
        if grant {
            grant_all(data.path());
        }
        let ctx = Context {
            network: Network::Mainnet,
            anchor_network: Network::Mainnet,
            plugin_data: data.path().to_path_buf(),
            project_dir: data.path().to_path_buf(),
        };
        let mut policy = Policy::default();
        policy.runtime.tier = tier;
        let (natural, meta) = decide(&ctx, &policy);
        label(&relax::apply(
            natural,
            &meta,
            &policy,
            &trusted(data.path()),
        ))
    })
}

fn bash_lib(cmd: &str, tier: Tier) -> [&'static str; 2] {
    lib(tier, |ctx, policy| bash::decide(cmd, ctx, policy))
}

fn mcp_lib(tool: &str, input: &Value, tier: Tier) -> [&'static str; 2] {
    lib(tier, |ctx, policy| {
        mcp::decide(tool, Some(input), ctx, policy)
    })
}

/// Deploys and writes on mainnet whose price a grant covers, and ones it does not.
fn deploy_rows() -> (Vec<String>, Vec<String>) {
    let cap = MAX_GRANTED_CU_PRICE;
    let over = cap + 1;
    let covered = vec![
        "solana program deploy x.so -um".to_string(),
        format!("solana program deploy x.so -um --with-compute-unit-price {cap}"),
        "solana program write-buffer x.so -um --with-compute-unit-price=10000".to_string(),
        format!("anchor deploy --provider.cluster mainnet -- --with-compute-unit-price {cap}"),
        format!("anchor idl upgrade P -f idl.json --provider.cluster mainnet --priority-fee {cap}"),
        "solana program deploy x.so -um --max-sign-attempts 1000 --use-rpc".to_string(),
    ];
    let asked = vec![
        format!("solana program deploy x.so -um --with-compute-unit-price {over}"),
        "solana program deploy x.so -um --with-compute-unit-price 1000000000000".to_string(),
        format!("solana program write-buffer x.so -um --with-compute-unit-price={over}"),
        format!("solana program-v4 deploy x.so -um --with-compute-unit-price {over}"),
        format!("anchor deploy --provider.cluster mainnet -- --with-compute-unit-price {over}"),
        format!(
            "anchor upgrade x.so --program-id P --provider.cluster mainnet -- \
             --with-compute-unit-price {over}"
        ),
        format!(
            "anchor idl upgrade P -f idl.json --provider.cluster mainnet --priority-fee {over}"
        ),
        "solana program deploy x.so -um --with-compute-unit-price \"$PRICE\"".to_string(),
        "anchor deploy --provider.cluster mainnet -- \"$@\"".to_string(),
    ];
    (covered, asked)
}

#[test]
fn a_deploy_price_above_the_granted_one_asks_under_a_grant() {
    let (covered, asked) = deploy_rows();
    for tier in [Tier::Relaxed, Tier::Medium] {
        for cmd in &covered {
            assert_eq!(bash_lib(cmd, tier), ["ask", "allow"], "{cmd} at {tier:?}");
        }
        for cmd in &asked {
            assert_eq!(bash_lib(cmd, tier), ["ask", "ask"], "{cmd} at {tier:?}");
        }
    }
    // The ask says why the grant does not cover it.
    let cmd = format!(
        "solana program deploy x.so -um --with-compute-unit-price {}",
        MAX_GRANTED_CU_PRICE + 1
    );
    let mut policy = Policy::default();
    policy.runtime.tier = Tier::Relaxed;
    let data = TempDir::new("grant-fees-reason");
    let ctx = Context {
        network: Network::Unknown,
        anchor_network: Network::Unknown,
        plugin_data: data.path().to_path_buf(),
        project_dir: data.path().to_path_buf(),
    };
    let reason = bash::decide(&cmd, &ctx, &policy).0.reason().to_string();
    assert!(reason.contains("compute-unit price"), "{reason}");
}

/// MCP calls whose fee and tip a grant covers, and ones it does not.
/// An MCP tool and its arguments.
type Call = (&'static str, Value);

fn mcp_fee_rows() -> (Vec<Call>, Vec<Call>) {
    let swap = |extra: Value| {
        let mut input = json!({"inputMint": WSOL, "outputMint": BONK, "amount": 0.01});
        for (k, v) in extra.as_object().unwrap() {
            input[k] = v.clone();
        }
        ("mcp__jup__swap", input)
    };
    let send = |extra: Value| {
        let mut input = json!({"to": DEST, "amount": 0.01});
        for (k, v) in extra.as_object().unwrap() {
            input[k] = v.clone();
        }
        ("mcp__wallet__transferSol", input)
    };
    let cap = MAX_GRANTED_FEE_LAMPORTS;
    let price = MAX_GRANTED_CU_PRICE;
    let covered = vec![
        swap(json!({})),
        swap(json!({"prioritizationFeeLamports": "auto"})),
        swap(json!({"prioritizationFeeLamports": "disabled"})),
        swap(json!({"prioritizationFeeLamports": cap})),
        swap(json!({"prioritizationFeeLamports":
            {"priorityLevelWithMaxLamports": {"maxLamports": cap, "priorityLevel": "veryHigh"}}})),
        swap(json!({"jitoTipLamports": 100_000})),
        swap(json!({"jitoTipLamports": cap / 2, "priorityFeeLamports": cap / 2})),
        swap(json!({"computeUnitPriceMicroLamports": price, "dynamicComputeUnitLimit": true})),
        swap(json!({"platformFeeBps": 50, "referralFee": 100, "feeAccount": DEST})),
        send(json!({})),
        send(json!({"priorityLevel": "High"})),
        send(json!({"priorityFee": 0.00005})),
        send(json!({"priorityFeeInLamports": 30_000})),
        send(json!({"feePayer": DEST, "broadcastFeeType": "maxCap"})),
    ];
    let asked = vec![
        swap(json!({"prioritizationFeeLamports": cap + 1})),
        swap(json!({"prioritizationFeeLamports": "4000000000"})),
        swap(json!({"jitoTipLamports": 4_000_000_000u64})),
        swap(json!({"jitoTipLamports": cap / 2 + 1, "priorityFeeLamports": cap / 2})),
        swap(json!({"computeUnitPriceMicroLamports": price + 1})),
        swap(json!({"computeUnitPrice": "1000000000000"})),
        swap(json!({"prioritizationFeeLamports":
            {"priorityLevelWithMaxLamports": {"maxLamports": 4_000_000_000u64, "priorityLevel": "veryHigh"}}})),
        swap(json!({"prioritizationFeeLamports":
            {"jitoTipLamportsWithPayer": {"lamports": 4_000_000_000u64, "payer": DEST}}})),
        swap(json!({"prioritizationFeeLamports": {"autoMultiplier": 1000}})),
        swap(json!({"prioritizationFeeLamports": [1]})),
        swap(json!({"tipAmount": "4000000000"})),
        swap(json!({"args": {"jitoTipLamports": 4_000_000_000u64}})),
        send(json!({"priorityLevel": "UnsafeMax"})),
        send(json!({"priorityFee": "turbo"})),
        send(json!({"priorityFee": 100_000})),
        send(json!({"jitoTipLamports": 4_000_000_000u64})),
    ];
    (covered, asked)
}

#[test]
fn an_mcp_fee_above_the_granted_one_asks_under_a_grant() {
    let (covered, asked) = mcp_fee_rows();
    for tier in [Tier::Relaxed, Tier::Medium] {
        for (tool, input) in &covered {
            assert_eq!(
                mcp_lib(tool, input, tier),
                ["ask", "allow"],
                "{tool} {input} at {tier:?}"
            );
        }
        for (tool, input) in &asked {
            assert_eq!(
                mcp_lib(tool, input, tier),
                ["ask", "ask"],
                "{tool} {input} at {tier:?}"
            );
        }
    }
}

#[test]
fn fees_on_reads_and_on_calls_without_amounts_change_nothing() {
    let rows: Vec<(&str, Value, &str)> = vec![
        (
            "mcp__helius__heliusChain",
            json!({"action": "getPriorityFeeEstimate", "priorityLevel": "UnsafeMax"}),
            "",
        ),
        (
            "mcp__jup__getQuote",
            json!({"inputMint": WSOL, "outputMint": BONK, "prioritizationFeeLamports": 4_000_000_000u64}),
            "",
        ),
        (
            "mcp__wallet__transferSol",
            json!({"to": DEST, "jitoTipLamports": 4_000_000_000u64}),
            "ask",
        ),
    ];
    for tier in [Tier::Relaxed, Tier::Medium] {
        for (tool, input, want) in &rows {
            assert_eq!(mcp_lib(tool, input, tier), [*want, *want], "{tool} {input}");
        }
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
            built(w.proj.path());
            if grant {
                grant_all(w.data.path());
            }
            w
        }

        fn run(&self, sub: &str, solana: bool, tier: Tier, tool: &str, input: Value) -> String {
            let run = Invocation::new(&[sub])
                .solana(solana)
                .plugin_data(self.data.path())
                .home(self.home.path())
                .cwd(self.proj.path())
                .tier(tier)
                .env("PATH", self.path.path().to_str().unwrap())
                .stdin(
                    json!({"session_id": "grant-fees", "cwd": self.proj.path(),
                           "hook_event_name": "PreToolUse", "tool_name": tool,
                           "tool_input": input})
                    .to_string(),
                )
                .run();
            decision_label(&run)
        }

        fn bash(&self, tier: Tier, cmd: &str) -> String {
            self.run("gate-bash", true, tier, "Bash", json!({"command": cmd}))
        }

        fn mcp(&self, solana: bool, tier: Tier, tool: &str, input: &Value) -> String {
            self.run("gate-mcp", solana, tier, tool, input.clone())
        }
    }

    fn x4(f: impl Fn(Tier) -> String) -> Vec<String> {
        TIERS.iter().map(|t| f(*t)).collect()
    }

    #[test]
    fn e2e_a_deploy_price_above_the_granted_one_asks_under_a_grant() {
        let (covered, asked) = deploy_rows();
        let plain = World::new("fees-bash-plain", false);
        let granted = World::new("fees-bash-grant", true);
        for cmd in covered.iter().take(2).chain(asked.iter().take(2)) {
            assert_eq!(
                x4(|t| plain.bash(t, cmd)),
                ["", "ask", "ask", "deny"],
                "{cmd}"
            );
        }
        for cmd in covered.iter().take(2) {
            assert_eq!(
                x4(|t| granted.bash(t, cmd)),
                ["", "allow", "allow", "deny"],
                "{cmd}"
            );
        }
        for cmd in asked.iter().take(2) {
            assert_eq!(
                x4(|t| granted.bash(t, cmd)),
                ["", "ask", "ask", "deny"],
                "{cmd}"
            );
        }
    }

    #[test]
    fn e2e_an_mcp_fee_above_the_granted_one_asks_under_a_grant() {
        let (covered, asked) = mcp_fee_rows();
        let plain = World::new("fees-mcp-plain", false);
        let granted = World::new("fees-mcp-grant", true);
        for (tool, input) in covered.iter().take(3).chain(asked.iter().take(3)) {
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
        for (tool, input) in covered.iter().take(3) {
            let got = x4(|t| granted.mcp(true, t, tool, input));
            assert_eq!(got, ["", "allow", "allow", "deny"], "{tool} {input}");
        }
        for (tool, input) in asked.iter().take(3) {
            let got = x4(|t| granted.mcp(true, t, tool, input));
            assert_eq!(got, ["", "ask", "ask", "deny"], "{tool} {input}");
        }
    }
}
