//! The session spending cap. `safe-ai-skill session init --cap <SOL>` records a cap for a new
//! session key, and the gates hold the SOL sent to the key, and the SOL sent from it, within that
//! cap, as counted in the authenticated `sessions.json` (never read from chain). A transfer that
//! would take the key past its cap, either way, is refused, and so is ALL or an amount the gate
//! cannot read, since the cap cannot be checked. Other moves keep their usual verdicts and count
//! nothing. Off and the Solana switch off check and count nothing.
//!
//! Binary rows run both Bash hooks (`gate-bash`, `gate-bash-secrets`) or `gate-mcp`, as Claude Code
//! does, in throwaway HOME, project and data dirs, and read the counts back from the record.
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};

use common::{permission_decision, Invocation, TempDir, Tier};
use safe_ai_skill::context::{Context, Network};
use safe_ai_skill::datadir::DataDir;
use safe_ai_skill::gates::{bash, mcp};
use safe_ai_skill::io::Decision;
use safe_ai_skill::policy::Policy;
use safe_ai_skill::session;
use safe_ai_skill::statefile::{self, Loaded};
use serde_json::{json, Value};

const DEST: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
const STAKE: &str = "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T";
const VOTE: &str = "7Np41oeYqPefeNQEHSv1UDhYrehxin3NStELsSKCT4K2";
const USDC: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const WSOL: &str = "So11111111111111111111111111111111111111112";
const DEVNET: &str = "--url https://api.devnet.solana.com";
const MAINNET: &str = "--url https://api.mainnet-beta.solana.com";
const SOL: u64 = 1_000_000_000;
/// What every refusal for the cap says of what it counts.
const RULE: &str = "other moves keep their usual verdicts";

/// A throwaway HOME, project and data dir, with one session key recorded or none.
struct World {
    _root: TempDir,
    home: PathBuf,
    project: PathBuf,
    data: PathBuf,
    no_tools: PathBuf,
    /// The session's id and public key, and its keypair file in the data dir.
    id: String,
    pubkey: String,
    key: PathBuf,
}

impl World {
    /// A world whose data dir holds a session capped at `cap` SOL.
    fn new(tag: &str, cap: f64) -> World {
        let mut w = World::bare(tag);
        session::init(cap, &data_dir(&w.data)).unwrap();
        let record = record(&w.data);
        let s = &record["sessions"][0];
        w.id = s["id"].as_str().unwrap().to_string();
        w.pubkey = s["pubkey"].as_str().unwrap().to_string();
        w.key = w.data.join("session").join(format!("{}.json", w.id));
        w
    }

    /// A world with no session.
    fn bare(tag: &str) -> World {
        let root = TempDir::new(tag);
        let real = std::fs::canonicalize(root.path()).unwrap();
        let home = real.join("home");
        let project = real.join("proj");
        let data = real.join("data");
        let no_tools = real.join("no-tools");
        for dir in [&home, &project.join(".git"), &data, &no_tools] {
            std::fs::create_dir_all(dir).unwrap();
        }
        World {
            _root: root,
            home,
            project,
            data,
            no_tools,
            id: String::new(),
            pubkey: String::new(),
            key: PathBuf::new(),
        }
    }

    /// PreToolUse hook `gate` on `tool`/`input`, with `setup` applied: the verdict and its reason.
    fn hook(
        &self,
        gate: &str,
        tool: &str,
        input: &Value,
        setup: &dyn Fn(Invocation) -> Invocation,
    ) -> (String, String) {
        let payload = json!({
            "session_id": "it-session-cap",
            "cwd": self.project,
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": input,
        });
        let invocation = Invocation::new(&[gate])
            .plugin_data(&self.data)
            .home(&self.home)
            .cwd(&self.project)
            .env("PATH", self.no_tools.to_str().unwrap())
            .stdin(payload.to_string());
        let run = setup(invocation).run();
        if run.stdout.trim().is_empty() {
            return (String::new(), String::new());
        }
        let out = run.json();
        let reason = out["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        (permission_decision(&out).unwrap_or_default(), reason)
    }

    /// Both Bash hooks on `command`, as Claude Code runs them: the stricter verdict, with its reason.
    fn bash_with(
        &self,
        command: &str,
        setup: &dyn Fn(Invocation) -> Invocation,
    ) -> (String, String) {
        let input = json!({ "command": command });
        let bash = self.hook("gate-bash", "Bash", &input, setup);
        let secrets = self.hook("gate-bash-secrets", "Bash", &input, setup);
        if rank(&secrets.0) > rank(&bash.0) {
            secrets
        } else {
            bash
        }
    }

    fn bash(&self, command: &str) -> (String, String) {
        self.bash_with(command, &|i| i)
    }

    fn mcp(&self, tool: &str, input: Value) -> (String, String) {
        self.hook("gate-mcp", tool, &input, &|i| i)
    }

    /// What the record counts for the session, in lamports: (funded, spent).
    fn counted(&self) -> (u64, u64) {
        let record = record(&self.data);
        let s = &record["sessions"][0];
        let lamports = |field: &str| s[field].as_u64().unwrap_or(0);
        (lamports("funded_lamports"), lamports("spent_lamports"))
    }

    /// A Solana CLI config at `path` whose default keypair is `key`, on devnet.
    fn config(&self, path: &Path, key: &Path) {
        write(
            path,
            &format!(
                "json_rpc_url: https://api.devnet.solana.com\nwebsocket_url: ''\n\
                 keypair_path: {}\ncommitment: confirmed\n",
                key.display()
            ),
        );
    }
}

fn data_dir(path: &Path) -> DataDir {
    DataDir {
        path: path.to_path_buf(),
        trusted: false,
    }
}

/// The authenticated body of the data dir's `sessions.json`.
fn record(data: &Path) -> Value {
    match statefile::load::<Value>(&data_dir(data), session::SESSIONS_FILE) {
        Loaded::Valid(v) => v,
        other => panic!("sessions.json: {other:?}"),
    }
}

fn rank(verdict: &str) -> u8 {
    match verdict {
        "deny" => 3,
        "ask" => 2,
        "allow" => 1,
        _ => 0,
    }
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[test]
fn funding_a_session_key_past_its_cap_is_refused() {
    let w = World::new("cap-fund", 1.0);
    let fund = |sol: &str| w.bash(&format!("solana transfer {} {sol} {DEVNET}", w.pubkey));
    assert_eq!(fund("0.6").0, "allow");
    assert_eq!(w.counted(), (6 * SOL / 10, 0));
    let (verdict, reason) = fund("0.6");
    assert_eq!(verdict, "deny", "{reason}");
    for part in [w.id.as_str(), "cap of 1 SOL", "0.6 SOL", RULE] {
        assert!(reason.contains(part), "{part}: {reason}");
    }
    assert_eq!(w.counted(), (6 * SOL / 10, 0));
    assert_eq!(fund("0.4").0, "allow");
    assert_eq!(w.counted(), (SOL, 0));
    assert_eq!(fund("0.000000001").0, "deny");
    assert_eq!(w.counted(), (SOL, 0));
}

#[test]
fn funding_with_all_or_an_amount_the_gate_cannot_read_is_refused() {
    let w = World::new("cap-fund-all", 1.0);
    for amount in ["ALL", "1e-1"] {
        let (verdict, reason) = w.bash(&format!("solana transfer {} {amount} {DEVNET}", w.pubkey));
        assert_eq!(verdict, "deny", "{amount}: {reason}");
        assert!(reason.contains("cannot be checked"), "{amount}: {reason}");
    }
    assert_eq!(w.counted(), (0, 0));
}

/// The key signs as the CLI's default keypair, through a `-C` config file or through a link to its
/// file: each spend counts, and one past the cap is refused.
#[test]
fn spending_from_the_session_key_counts_against_its_cap() {
    let w = World::new("cap-spend", 1.0);
    w.config(&w.home.join(".config/solana/cli/config.yml"), &w.key);
    w.config(&w.project.join("session.yml"), &w.key);
    std::os::unix::fs::symlink(&w.key, w.project.join("k.json")).unwrap();
    assert_eq!(
        w.bash(&format!("solana transfer {DEST} 0.3 {DEVNET}")).0,
        "allow"
    );
    assert_eq!(w.counted(), (0, 3 * SOL / 10));
    let configured = format!("solana transfer -C session.yml {DEST} 0.3 {DEVNET}");
    assert_eq!(w.bash(&configured).0, "allow");
    let linked = format!("solana transfer --from ./k.json {DEST} 0.3 {DEVNET}");
    assert_eq!(w.bash(&linked).0, "allow");
    assert_eq!(w.counted(), (0, 9 * SOL / 10));
    let past = format!("solana transfer --keypair=k.json {DEST} 0.2 {DEVNET}");
    let (verdict, reason) = w.bash(&past);
    assert_eq!(verdict, "deny", "{reason}");
    assert!(
        reason.contains("from session key") && reason.contains(RULE),
        "{reason}"
    );
    assert_eq!(w.counted(), (0, 9 * SOL / 10));
}

/// A command that names the key file in the data dir is the tamper tripwire's to refuse
/// (`gate-bash-secrets`): it stays refused, and nothing is counted for it.
#[test]
fn naming_the_key_file_itself_is_refused_and_counts_nothing() {
    let w = World::new("cap-tripwire", 1.0);
    let key = w.key.display();
    for command in [
        format!("solana transfer --from {key} {DEST} 0.3 {DEVNET}"),
        format!("solana transfer -k {key} {DEST} 0.3 {DEVNET}"),
        format!("solana transfer {key} 0.3 {DEVNET}"),
    ] {
        assert_eq!(w.bash(&command).0, "deny", "{command}");
    }
    assert_eq!(w.counted(), (0, 0));
}

#[test]
fn mcp_transfers_to_and_from_the_session_key_count_against_its_cap() {
    let w = World::new("cap-mcp", 1.0);
    let send = |input: Value| w.mcp("mcp__wallet__transfer_sol", input);
    assert_eq!(
        send(json!({"destination": w.pubkey, "amount": 0.6})).0,
        "ask"
    );
    assert_eq!(w.counted(), (6 * SOL / 10, 0));
    let (verdict, reason) = send(json!({"destination": w.pubkey, "amount": 0.6}));
    assert_eq!(verdict, "deny", "{reason}");
    assert!(reason.contains(RULE), "{reason}");
    let spend = json!({"from": w.pubkey, "destination": DEST, "amount": 0.6});
    assert_eq!(send(spend.clone()).0, "ask");
    assert_eq!(w.counted(), (6 * SOL / 10, 6 * SOL / 10));
    assert_eq!(send(spend).0, "deny");
    // Nested under `params`, in lamports.
    let nested = json!({"params": {"fromPubkey": w.pubkey, "to": DEST, "lamports": 300_000_000}});
    assert_eq!(send(nested).0, "ask");
    assert_eq!(w.counted(), (6 * SOL / 10, 9 * SOL / 10));
    // An amount the gate cannot read, to or from the key.
    let unread = json!({"destination": w.pubkey, "amount": "max"});
    let (verdict, reason) = send(unread);
    assert_eq!(verdict, "deny", "{reason}");
    assert!(reason.contains("cannot be checked"), "{reason}");
}

#[test]
fn a_line_that_funds_the_key_twice_counts_both() {
    let w = World::new("cap-line", 1.0);
    let twice = |sol: &str| {
        let pk = &w.pubkey;
        w.bash(&format!(
            "solana transfer {pk} {sol} {DEVNET} && solana transfer {pk} {sol} {DEVNET}"
        ))
    };
    let (verdict, reason) = twice("0.6");
    assert_eq!(verdict, "deny", "{reason}");
    assert!(reason.contains("1.2 SOL"), "{reason}");
    assert_eq!(w.counted(), (0, 0));
    assert_eq!(twice("0.3").0, "ask");
    assert_eq!(w.counted(), (6 * SOL / 10, 0));
}

/// A line that another check asks about too (here a nested agent session) still counts what it
/// sends to and from session keys: approved, it runs.
#[test]
fn a_line_another_check_asks_about_still_counts() {
    let w = World::new("cap-other-ask", 5.0);
    let pk = w.pubkey.as_str();
    for (line, counted) in [
        (
            format!("claude -p hi; solana transfer {pk} 1.5 {DEVNET}"),
            3 * SOL / 2,
        ),
        (
            format!("solana transfer {pk} 0.5 {DEVNET}; claude -p hi"),
            2 * SOL,
        ),
    ] {
        let (verdict, reason) = w.bash(&line);
        assert_eq!(verdict, "ask", "{line}: {reason}");
        assert_eq!(w.counted(), (counted, 0), "{line}");
    }
}

/// The gates refuse a move past the cap themselves, so the verdict the grant layer and the other
/// readers of a gate see is the deny; the count at the end only catches a call that counted first.
#[test]
fn the_gates_refuse_a_move_past_the_cap_themselves() {
    let w = World::new("cap-gates", 1.0);
    let pk = w.pubkey.as_str();
    assert_eq!(
        w.bash(&format!("solana transfer {pk} 0.6 {DEVNET}")).0,
        "allow"
    );
    let mut policy = Policy::default();
    policy.runtime.tier = Tier::Relaxed;
    policy.runtime.solana = true;
    let ctx = Context {
        network: Network::Devnet,
        anchor_network: Network::Devnet,
        plugin_data: w.data.clone(),
        project_dir: w.project.clone(),
    };
    let line = |command: String| bash::decide(&command, &ctx, &policy);
    let past = line(format!("solana transfer {pk} 0.6 {DEVNET}"));
    assert!(matches!(past.0, Decision::Deny { .. }), "{past:?}");
    let within = line(format!("solana transfer {pk} 0.3 {DEVNET}"));
    assert_eq!(within.0, Decision::Allow);
    assert_eq!(within.1.session.len(), 1);
    let twice = line(format!(
        "solana transfer {pk} 0.3 {DEVNET} && solana transfer {pk} 0.3 {DEVNET}"
    ));
    assert!(matches!(twice.0, Decision::Deny { .. }), "{twice:?}");
    let send = |sol: f64| {
        let input = json!({"destination": pk, "amount": sol});
        mcp::decide("mcp__wallet__transfer_sol", Some(&input), &ctx, &policy)
    };
    assert!(matches!(send(0.6).0, Decision::Deny { .. }));
    let (verdict, meta) = send(0.3);
    assert!(matches!(verdict, Decision::Ask { .. }), "{verdict:?}");
    assert_eq!(meta.session.len(), 1);
}

/// A line both Bash hooks judge (a program in a variable sends it to the secrets hook's own reading)
/// is counted once.
#[test]
fn a_line_both_bash_hooks_judge_counts_once() {
    let w = World::new("cap-both-hooks", 5.0);
    let line = format!(
        "solana transfer {} 1.5 {DEVNET} && $TOOL --version",
        w.pubkey
    );
    assert_eq!(w.bash(&line).0, "ask");
    assert_eq!(w.counted(), (3 * SOL / 2, 0));
}

/// A token transfer, a deploy, a stake or a swap from the session key keeps the verdict it has
/// without a session, and nothing is counted for it.
#[test]
fn other_moves_from_the_session_key_keep_their_verdicts_and_count_nothing() {
    let w = World::new("cap-other", 1.0);
    let bare = World::bare("cap-other-bare");
    std::os::unix::fs::symlink(&w.key, w.project.join("k.json")).unwrap();
    write(&bare.project.join("k.json"), "[]");
    for command in [
        format!("spl-token transfer {USDC} 5 {DEST} --owner k.json {DEVNET}"),
        format!("solana delegate-stake {STAKE} {VOTE} -k k.json {DEVNET}"),
        format!("solana create-stake-account stake.json 0.5 --from k.json {DEVNET}"),
        format!("solana program deploy target/deploy/p.so -k k.json {DEVNET}"),
    ] {
        let (verdict, reason) = w.bash(&command);
        assert_eq!(verdict, bare.bash(&command).0, "{command}: {reason}");
        assert!(!reason.contains(RULE), "{command}: {reason}");
    }
    let pk = w.pubkey.as_str();
    for (tool, input) in [
        (
            "mcp__jup__swap",
            json!({"inputMint": WSOL, "outputMint": USDC, "amount": 0.5, "userPublicKey": pk}),
        ),
        (
            "mcp__wallet__transfer_token",
            json!({"from": pk, "destination": DEST, "mint": USDC, "amount": 5}),
        ),
        (
            "mcp__wallet__stake_sol",
            json!({"from": pk, "validator": VOTE, "amount": 0.5}),
        ),
    ] {
        let (verdict, reason) = w.mcp(tool, input.clone());
        assert_eq!(verdict, bare.mcp(tool, input.clone()).0, "{tool} {input}");
        assert!(!reason.contains(RULE), "{tool}: {reason}");
    }
    assert_eq!(w.counted(), (0, 0));
}

/// With a session recorded, everyday commands keep their verdicts and count nothing.
#[test]
fn everyday_commands_stay_as_they_were() {
    let w = World::new("cap-everyday", 1.0);
    let bare = World::bare("cap-everyday-bare");
    let pk = w.pubkey.as_str();
    for command in [
        format!("solana transfer {DEST} 0.5 {DEVNET}"),
        format!("solana balance {pk} {DEVNET}"),
        format!("solana airdrop 1 {pk} {DEVNET}"),
        format!("spl-token accounts --owner {pk} {DEVNET}"),
        "solana address".to_string(),
        "solana config get".to_string(),
    ] {
        let (verdict, reason) = w.bash(&command);
        assert_eq!(verdict, bare.bash(&command).0, "{command}: {reason}");
        assert!(!reason.contains(RULE), "{command}: {reason}");
    }
    let balance = json!({"address": pk});
    assert_eq!(
        w.mcp("mcp__wallet__get_balance", balance.clone()),
        bare.mcp("mcp__wallet__get_balance", balance)
    );
    assert_eq!(w.counted(), (0, 0));
}

/// An ask counts, since the hook cannot see the answer: the record holds what was let through, not
/// what landed. A deny counts nothing.
#[test]
fn an_ask_counts_and_a_deny_does_not() {
    let w = World::new("cap-ask", 100.0);
    // Past the per-transaction spend cap (1 SOL): an ask.
    let (verdict, reason) = w.bash(&format!("solana transfer {} 1.5 {DEVNET}", w.pubkey));
    assert_eq!(verdict, "ask", "{reason}");
    assert_eq!(w.counted(), (3 * SOL / 2, 0));
    // A SOL transfer on mainnet is refused at Relaxed, before the session's cap.
    assert_eq!(
        w.bash(&format!("solana transfer {} 0.5 {MAINNET}", w.pubkey))
            .0,
        "deny"
    );
    assert_eq!(w.counted(), (3 * SOL / 2, 0));
    // Past the hard per-transaction cap (10 SOL): refused before the session's cap is reached.
    assert_eq!(
        w.bash(&format!("solana transfer {} 50 {DEVNET}", w.pubkey))
            .0,
        "deny"
    );
    assert_eq!(w.counted(), (3 * SOL / 2, 0));
}

/// Headless, a refusal for the cap is a deny that `CONFIRM_MAINNET` does not lift.
#[test]
fn headless_a_refusal_for_the_cap_is_a_deny_confirm_mainnet_does_not_lift() {
    let w = World::new("cap-headless", 1.0);
    let send = || {
        w.bash_with(
            &format!("solana transfer {} 0.6 {DEVNET}", w.pubkey),
            &|i| i.headless(true).env("CONFIRM_MAINNET", "1"),
        )
    };
    assert_eq!(send().0, "allow");
    assert_eq!(w.counted(), (6 * SOL / 10, 0));
    let (verdict, reason) = send();
    assert_eq!(verdict, "deny", "{reason}");
    assert!(reason.contains(RULE), "{reason}");
    assert_eq!(w.counted(), (6 * SOL / 10, 0));
}

/// A record that fails authentication cannot vouch for a cap: a spend signed by a key in the
/// session folder is refused.
#[test]
fn a_record_that_fails_authentication_refuses_spends_from_the_session_folder() {
    let w = World::new("cap-tampered", 1.0);
    std::os::unix::fs::symlink(&w.key, w.project.join("k.json")).unwrap();
    std::fs::write(w.data.join(session::SESSIONS_FILE), "{}").unwrap();
    let (verdict, reason) = w.bash(&format!(
        "solana transfer --from ./k.json {DEST} 0.1 {DEVNET}"
    ));
    assert_eq!(verdict, "deny", "{reason}");
    assert!(reason.contains("cannot be checked"), "{reason}");
}

/// What spoils a world's record.
type Spoil = fn(&World);

/// The two ways a stored record stops vouching for its caps: it fails authentication, or it is
/// deleted.
fn spoiled_records() -> [(&'static str, Spoil); 2] {
    fn forge(w: &World) {
        std::fs::write(w.data.join(session::SESSIONS_FILE), "{}").unwrap();
    }
    fn delete(w: &World) {
        std::fs::remove_file(w.data.join(session::SESSIONS_FILE)).unwrap();
    }
    [("forged", forge), ("deleted", delete)]
}

/// A record that cannot vouch for a cap drops none: SOL sent to or from a key in the session
/// folder is refused when the key is named by its public key too, on the command line or in an
/// MCP call, and the reason says why. Transfers that touch no session key keep their verdicts.
#[test]
fn an_unreadable_record_refuses_moves_by_the_keys_public_key() {
    for (how, spoil) in spoiled_records() {
        let w = World::new(&format!("cap-unread-{how}"), 1.0);
        let other = format!("solana transfer {DEST} 0.1 {DEVNET}");
        let before = w.bash(&other);
        let mcp_other = json!({"from": DEST, "destination": VOTE, "amount": 0.1});
        let mcp_before = w.mcp("mcp__wallet__transfer_sol", mcp_other.clone());
        spoil(&w);
        let rows = [
            w.bash(&format!("solana transfer {} 0.1 {DEVNET}", w.pubkey)),
            w.bash(&format!("solana transfer {} 5 {DEVNET}", w.pubkey)),
            w.mcp(
                "mcp__wallet__transfer_sol",
                json!({"destination": w.pubkey, "amount": 0.1}),
            ),
            w.mcp(
                "mcp__wallet__transfer_sol",
                json!({"from": w.pubkey, "destination": DEST, "amount": 0.1}),
            ),
        ];
        for (verdict, reason) in rows {
            assert_eq!(verdict, "deny", "{how}: {reason}");
            for part in ["missing or failed authentication", "cannot be checked"] {
                assert!(reason.contains(part), "{how}: {part}: {reason}");
            }
        }
        assert_eq!(w.bash(&other), before, "{how}");
        assert_eq!(
            w.mcp("mcp__wallet__transfer_sol", mcp_other),
            mcp_before,
            "{how}"
        );
    }
}

/// A key file the readable record does not list (planted in the folder, or left by a session whose
/// record was replaced) is refused by its public key too, and the reason says the record does not
/// list it rather than that the record is unreadable.
#[test]
fn a_key_the_readable_record_does_not_list_is_refused_by_its_public_key() {
    let w = World::new("cap-unlisted", 1.0);
    let old = (w.id.clone(), w.pubkey.clone());
    // A second session replaces a forged record: the first key is left with no record.
    std::fs::write(w.data.join(session::SESSIONS_FILE), "{}").unwrap();
    session::init(1.0, &data_dir(&w.data)).unwrap();
    let (verdict, reason) = w.bash(&format!("solana transfer {} 0.1 {DEVNET}", old.1));
    assert_eq!(verdict, "deny", "{reason}");
    assert!(reason.contains(&format!("{}.json", old.0)), "{reason}");
    assert!(reason.contains("does not list"), "{reason}");
    assert!(!reason.contains("failed authentication"), "{reason}");
    // The new session's key is recorded and capped as usual.
    let new = record(&w.data)["sessions"][0]["pubkey"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        w.bash(&format!("solana transfer {new} 0.6 {DEVNET}")).0,
        "allow"
    );
}

#[test]
fn session_status_says_what_was_counted() {
    let w = World::new("cap-status", 1.0);
    w.bash(&format!("solana transfer {} 0.25 {DEVNET}", w.pubkey));
    let run = Invocation::new(&["session"])
        .plugin_data(&w.data)
        .home(&w.home)
        .cwd(&w.project)
        .run();
    let result = run.json()["result"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        result.contains("0.25 SOL funded") && result.contains("0 SOL spent"),
        "{result}"
    );
}

#[test]
fn with_the_solana_switch_off_nothing_is_checked_or_counted() {
    let w = World::new("cap-switch-off", 1.0);
    for _ in 0..2 {
        let command = format!("solana transfer {} 0.6 {DEVNET}", w.pubkey);
        let (verdict, reason) = w.bash_with(&command, &|i| i.solana(false));
        assert_ne!(verdict, "deny", "{reason}");
    }
    assert_eq!(w.counted(), (0, 0));
    for (how, spoil) in spoiled_records() {
        let w = World::new(&format!("cap-switch-off-{how}"), 1.0);
        spoil(&w);
        let command = format!("solana transfer {} 0.6 {DEVNET}", w.pubkey);
        let (verdict, reason) = w.bash_with(&command, &|i| i.solana(false));
        assert_ne!(verdict, "deny", "{how}: {reason}");
    }
}

#[cfg(feature = "test-hooks")]
fn off(invocation: Invocation) -> Invocation {
    invocation.tier(common::Tier::Off)
}

#[cfg(feature = "test-hooks")]
#[test]
fn at_off_nothing_is_checked_or_counted() {
    let w = World::new("cap-off", 1.0);
    for _ in 0..2 {
        let command = format!("solana transfer {} 0.6 {DEVNET}", w.pubkey);
        assert_eq!(w.bash_with(&command, &off).0, "");
        let mcp = json!({"destination": w.pubkey, "amount": 0.6});
        assert_eq!(
            w.hook("gate-mcp", "mcp__wallet__transfer_sol", &mcp, &off)
                .0,
            ""
        );
    }
    assert_eq!(w.counted(), (0, 0));
    for (how, spoil) in spoiled_records() {
        let w = World::new(&format!("cap-off-{how}"), 1.0);
        spoil(&w);
        let command = format!("solana transfer {} 0.6 {DEVNET}", w.pubkey);
        assert_eq!(w.bash_with(&command, &off).0, "", "{how}");
        let mcp = json!({"destination": w.pubkey, "amount": 0.6});
        let verdict = w.hook("gate-mcp", "mcp__wallet__transfer_sol", &mcp, &off);
        assert_eq!(verdict.0, "", "{how}");
    }
}
