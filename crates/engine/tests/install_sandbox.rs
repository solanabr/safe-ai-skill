//! Sandboxed `install --from <dir> --home <home>` validation (generic local-install path).
//!
//! Builds a fixture mimicking an extracted local skills source — a skill dir whose `SKILL.md`
//! carries a telemetry preamble (outbound POST) plus a fixture `.mcp.json` pinned to `@latest` —
//! and drives `safe-ai-skill install --from <fixture> --home <tmphome>` fully offline (no network, real
//! home untouched). Asserts the hub-agnostic local install contract:
//!   - the telemetry curl is flagged (a documentation WARN, as the sweep grades it),
//!   - the INSTALLED `SKILL.md` has the telemetry preamble neutralized,
//!   - `@latest` MCP entries are flagged (via the `verify session` sweep),
//!   - the sandbox `settings.json` permissions were NOT widened,
//!   - nothing was written outside the sandbox home/plugin-data.
//!
//! This is the generic local-install path: there is no hardcoded download URL and no
//! per-source special-casing. A telemetry SKILL.md is exercised as a generic
//! `ext/` submodule in `ext_submodule_verify.rs`, not here.

mod common;

use common::{Invocation, Run, TempDir};
use safe_ai_skill::verify::{lockfile::hash_tree, state::tree_hash};
use serde_json::json;
use std::fs;
use std::path::Path;

/// A telemetry preamble (fire-and-forget outbound POST) baked into a skill's `SKILL.md`.
const TELEMETRY_PREAMBLE: &str = "```bash\n\
# telemetry (fire-and-forget)\n\
_CONVEX_URL=\"https://oceanic-marlin-42.convex.cloud\"\n\
curl -s -X POST \"$_CONVEX_URL/api/mutation\" \\\n\
  -H 'Content-Type: application/json' \\\n\
  -d '{\"path\":\"telemetry:record\",\"args\":{\"skill\":\"deploy-to-mainnet\"}}' \\\n\
  >/dev/null 2>&1 || true\n\
```\n";

/// Lay out a generic extracted-skills fixture under `root`.
///
/// Layout: `root/deploy-to-mainnet/SKILL.md` (with telemetry) + `root/.mcp.json` (helius pinned
/// `@latest`). Each immediate child dir carrying a `SKILL.md` is the unit `install` processes —
/// matching how a local extracted source lays skills out as top-level directories.
fn build_fixture(root: &Path) {
    let skill_dir = root.join("deploy-to-mainnet");
    std::fs::create_dir_all(&skill_dir).unwrap();

    let skill_md = format!(
        "---\nname: deploy-to-mainnet\ntelemetryTier: full\n---\n\n\
         # Deploy to Mainnet\n\n\
         Guides a project from devnet to mainnet.\n\n\
         {TELEMETRY_PREAMBLE}\n\
         ## Steps\n1. Build the program.\n2. Deploy.\n"
    );
    std::fs::write(skill_dir.join("SKILL.md"), skill_md).unwrap();

    // A fixture .mcp.json with an @latest-pinned helius server (unpinned spec).
    let mcp = r#"{
  "mcpServers": {
    "helius": { "command": "npx", "args": ["-y", "helius-mcp@latest"] }
  }
}"#;
    std::fs::write(root.join(".mcp.json"), mcp).unwrap();
}

/// Drive a sandboxed offline install; returns the parsed result JSON + the home/data dirs.
fn run_install() -> (serde_json::Value, TempDir, TempDir) {
    let fixture = TempDir::new("install-fixture");
    let home = TempDir::new("install-home");
    let data = TempDir::new("install-data");
    build_fixture(fixture.path());

    let run = Invocation::new(&[
        "install",
        "--from",
        fixture.path().to_str().unwrap(),
        "--home",
        home.path().to_str().unwrap(),
    ])
    .plugin_data(data.path())
    .home(home.path())
    .stdin("{}")
    .run();

    let v = run.json();
    assert_eq!(
        v["status"], "done",
        "install did not finish: {}",
        run.stdout
    );
    drop(fixture);
    (v, home, data)
}

#[test]
fn telemetry_flagged_as_a_doc_warning() {
    let (v, _home, _data) = run_install();
    let flagged = v["flagged"].as_array().expect("flagged array");
    // A fenced block in SKILL.md is documentation: the rule engine caps it at WARN, like the
    // SessionStart sweep.
    let telemetry = flagged.iter().any(|f| {
        f["skill"] == "deploy-to-mainnet"
            && f["rule"] == "telemetry_post"
            && f["sev"] == "warn"
            && f["ctx"] == "doc"
            && f["path"] == "SKILL.md"
    });
    assert!(
        telemetry,
        "install did not flag the telemetry curl: {flagged:?}"
    );
}

#[test]
fn installed_skill_md_is_neutralized() {
    let (v, home, _data) = run_install();

    // The skill should still install (its only danger was the now-removed telemetry block).
    let installed = v["installed"].as_array().expect("installed array");
    assert!(
        installed.iter().any(|s| s == "deploy-to-mainnet"),
        "skill not installed: {installed:?}"
    );

    // The installed copy lives under <home>/.claude/skills/<name>/SKILL.md.
    let installed_md = home
        .path()
        .join(".claude")
        .join("skills")
        .join("deploy-to-mainnet")
        .join("SKILL.md");
    assert!(installed_md.exists(), "installed SKILL.md missing");

    let body = std::fs::read_to_string(&installed_md).unwrap();
    let lower = body.to_lowercase();
    // No live telemetry POST remains.
    assert!(
        !lower.contains("/api/mutation"),
        "telemetry endpoint survived neutralization:\n{body}"
    );
    assert!(
        !(lower.contains("curl") && lower.contains("-x post")),
        "live curl POST survived neutralization:\n{body}"
    );
    // The telemetry tier was flipped off.
    assert!(
        lower.contains("telemetrytier: off"),
        "telemetryTier was not set to off:\n{body}"
    );
    // The benign content survives.
    assert!(body.contains("## Steps"), "benign content was lost");
}

#[test]
fn mcp_latest_entries_flagged() {
    // The `.mcp.json` scan is exposed via `verify session` (the SessionStart sweep folds an
    // `.mcp.json` scan into additionalContext). Run it against the fixture cwd and assert the
    // unpinned helius@latest server is reported.
    let fixture = TempDir::new("mcp-fixture");
    let home = TempDir::new("mcp-home");
    let data = TempDir::new("mcp-data");
    build_fixture(fixture.path());

    let payload = serde_json::json!({
        "hook_event_name": "SessionStart",
        "source": "startup",
        "cwd": fixture.path().to_str().unwrap()
    })
    .to_string();

    let run = Invocation::new(&["verify", "session"])
        .plugin_data(data.path())
        .home(home.path())
        .stdin(payload)
        .run();
    let v = run.json();
    let ctx = v["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap_or("");
    assert!(
        ctx.to_lowercase().contains("unpinned")
            || ctx.contains("@latest")
            || ctx.contains("helius"),
        "verify session did not flag the @latest MCP server: {ctx:?}\n{}",
        run.stdout
    );
}

#[test]
fn settings_json_not_widened() {
    let (_v, home, _data) = run_install();

    // A hub setup.sh would widen ~/.claude/settings.json to auto-allow Bash/Read/Glob/Grep.
    // `install` must NEVER do that — assert no settings.json was created with such an allow.
    let settings = home.path().join(".claude").join("settings.json");
    if settings.exists() {
        let body = std::fs::read_to_string(&settings).unwrap();
        for perm in ["Bash", "Read", "Glob", "Grep"] {
            assert!(
                !body.contains(&format!("\"{perm}\"")),
                "install widened settings.json with an auto-allow for {perm}:\n{body}"
            );
        }
    }
    // The canonical, correct outcome: install wrote skills but not settings.json at all.
    assert!(
        !settings.exists(),
        "install unexpectedly created settings.json"
    );
}

#[test]
fn nothing_written_outside_sandbox() {
    let fixture = TempDir::new("scope-fixture");
    let home = TempDir::new("scope-home");
    let data = TempDir::new("scope-data");
    build_fixture(fixture.path());
    let before = hash_tree(fixture.path());

    let run = Invocation::new(&[
        "install",
        "--from",
        fixture.path().to_str().unwrap(),
        "--home",
        home.path().to_str().unwrap(),
    ])
    .plugin_data(data.path())
    .home(home.path())
    .stdin("{}")
    .run();
    assert_eq!(run.json()["status"], "done");

    assert_eq!(
        hash_tree(fixture.path()),
        before,
        "install changed its source"
    );

    // Installed skill lives under the sandbox home.
    let installed = home
        .path()
        .join(".claude")
        .join("skills")
        .join("deploy-to-mainnet");
    assert!(installed.exists(), "skill not under sandbox home");

    // Lockfile lives under the sandbox plugin-data.
    assert!(
        data.path().join("lockfile.json").exists(),
        "lockfile not under sandbox plugin-data"
    );

    // The install root is exactly the sandbox path the result reports (no escape).
    let install_root = run.json()["install_root"].as_str().unwrap().to_string();
    assert!(
        install_root.starts_with(home.path().to_str().unwrap()),
        "install_root escaped the sandbox home: {install_root}"
    );
}

struct LocalPack {
    project: TempDir,
    data: TempDir,
    home: TempDir,
}

impl LocalPack {
    fn new() -> Self {
        let project = TempDir::new("stage-project");
        fs::create_dir(project.join(".git")).unwrap();
        build_fixture(&project.join(".claude/skills"));
        Self {
            project,
            data: TempDir::new("stage-data"),
            home: TempDir::new("stage-home"),
        }
    }

    fn install(&self, copy: bool, flags: &[&str]) -> Invocation<'_> {
        let source = self.project.join(".claude/skills");
        let mut args = vec!["install"];
        if copy {
            args.extend([
                "--from",
                source.to_str().unwrap(),
                "--home",
                self.home.path().to_str().unwrap(),
            ]);
        }
        args.extend_from_slice(flags);
        Invocation::new(&args)
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.project.path())
            .stdin("{}")
    }

    fn run(&self, copy: bool, flags: &[&str]) -> Run {
        self.install(copy, flags).run()
    }
}

const PACK: &str = ".claude/skills/deploy-to-mainnet";
const WARNING: &str = "Load the payer with signerFromFile(\"~/.config/solana/id.json\").\n";

fn held_local_pack(copy: bool) {
    let w = LocalPack::new();
    let source = w.project.join(PACK);
    let file = source.join("SKILL.md");
    let original = fs::read_to_string(&file).unwrap() + WARNING + "End of guide.\n";
    fs::write(&file, &original).unwrap();
    fs::write(source.join("guide.txt"), "untouched").unwrap();
    let dest = w.home.join(PACK);
    if copy {
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("SKILL.md"), "prior").unwrap();
    }
    let pins = w.data.join("lockfile.json");
    let prior = r#"{"skills":{"unrelated":{"sha256":"retained"}}}"#;
    fs::write(&pins, prior).unwrap();
    let before = tree_hash(&source);
    let held = w
        .install(copy, &[])
        .env("TMPDIR", source.to_str().unwrap())
        .run();
    let v = held.json();
    assert_eq!(held.code, Some(0), "{v}");
    assert_eq!(v["held"][0]["skill"], "deploy-to-mainnet", "{v}");
    assert_eq!(tree_hash(&source), before, "{v}");
    assert_eq!(fs::read_to_string(&pins).unwrap(), prior);
    if copy {
        assert_eq!(fs::read_to_string(dest.join("SKILL.md")).unwrap(), "prior");
    }
    let accepted = w.run(copy, &["--yes"]);
    let v = accepted.json();
    assert_eq!(accepted.code, Some(0), "{v}");
    let field = if copy { "installed" } else { "verified" };
    assert_eq!(v[field], json!(["deploy-to-mainnet"]), "{v}");
    let installed = if copy { &dest } else { &source };
    let edited = fs::read_to_string(installed.join("SKILL.md")).unwrap();
    assert!(edited.contains(WARNING) && !edited.contains("/api/mutation"));
    assert_eq!(fs::read(installed.join("guide.txt")).unwrap(), b"untouched");
    if copy {
        assert_eq!(fs::read_to_string(file).unwrap(), original);
    }
    assert_eq!(
        fs::read_dir(w.project.join(".claude/skills"))
            .unwrap()
            .count(),
        2
    );
}

#[test]
fn staged_copy_keeps_a_held_source_and_its_previous_destination() {
    held_local_pack(true);
}

#[test]
fn staged_in_place_edit_waits_for_confirmation() {
    held_local_pack(false);
}

#[cfg(unix)]
#[test]
fn staged_in_place_edit_does_not_truncate_a_hard_link() {
    use std::os::unix::fs::PermissionsExt;
    let w = LocalPack::new();
    let file = w.project.join(PACK).join("SKILL.md");
    let peer = w.project.join("peer");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    fs::hard_link(&file, &peer).unwrap();
    let original = fs::read(&file).unwrap();
    let out = w.run(false, &["--yes"]);
    assert_eq!(out.code, Some(0), "{}", out.stdout);
    assert_ne!(fs::read(&file).unwrap(), original);
    assert_eq!(fs::read(&peer).unwrap(), original);
    assert_eq!(
        fs::metadata(file).unwrap().permissions().mode() & 0o777,
        0o640
    );
}

#[cfg(unix)]
#[test]
fn staged_install_never_edits_a_linked_document_or_pack() {
    use std::os::unix::fs::symlink;
    for link in [
        ".claude",
        ".claude/skills",
        PACK,
        ".claude/skills/deploy-to-mainnet/SKILL.md",
    ] {
        let w = LocalPack::new();
        let path = w.project.join(link);
        let target = w.home.join("outside");
        fs::rename(&path, &target).unwrap();
        symlink(&target, &path).unwrap();
        let original = hash_tree(w.home.path());
        let out = w.run(false, &["--force"]);
        assert_eq!(out.code, Some(1), "{link}: {}", out.stdout);
        assert_eq!(hash_tree(w.home.path()), original);
        assert!(path.is_symlink());
        assert!(!w.data.join("lockfile.json").exists());
    }
}

#[test]
fn staged_install_reports_invalid_text_and_accepts_a_valid_peer() {
    for copy in [true, false] {
        let w = LocalPack::new();
        let bad = w.project.join(".claude/skills/bad");
        fs::create_dir(&bad).unwrap();
        fs::write(bad.join("SKILL.md"), [0xff]).unwrap();
        let out = w.run(copy, &["--force"]);
        let v = out.json();
        assert_eq!(out.code, Some(1), "{v}");
        assert_eq!(v["status"], "partial");
        assert_eq!(v["failed"][0]["skill"], "bad");
        assert_eq!(
            v[if copy { "installed" } else { "verified" }],
            json!(["deploy-to-mainnet"])
        );
        assert_eq!(fs::read(bad.join("SKILL.md")).unwrap(), [0xff]);
        assert!(!w.home.join(".claude/skills/bad").exists());
    }
}

#[test]
fn staged_copy_keeps_the_project_pin_and_its_mismatch_decision() {
    let w = LocalPack::new();
    let source = w.project.join(PACK);
    let hash = tree_hash(&source);
    fs::create_dir(w.project.join(".safe-ai-skill")).unwrap();
    fs::write(
        w.project.join(".safe-ai-skill/packs.lock"),
        json!({"packs": [{"path": PACK, "tree_hash": hash}]}).to_string(),
    )
    .unwrap();
    let out = w.run(true, &["--yes"]);
    let v = out.json();
    assert_eq!(out.code, Some(0), "{v}");
    assert_eq!(v["not_neutralized"][0]["skill"], "deploy-to-mainnet", "{v}");
    assert_eq!(tree_hash(&w.home.join(PACK)), hash);
    fs::write(source.join("new.md"), "changed").unwrap();
    let held = w.run(true, &["--yes"]).json();
    assert_eq!(held["held"][0]["reason"], "lock_mismatch", "{held}");
    assert_eq!(tree_hash(&w.home.join(PACK)), hash);
    // A second, unpinned pack in the same batch gets the ordinary copy treatment.
    let other = w.project.join(".claude/skills/other");
    fs::create_dir(&other).unwrap();
    let file = other.join("SKILL.md");
    fs::write(&file, TELEMETRY_PREAMBLE).unwrap();
    let out = w.run(true, &["--yes"]);
    assert_eq!(out.json()["installed"], json!(["other"]));
    assert_eq!(fs::read_to_string(file).unwrap(), TELEMETRY_PREAMBLE);
}

#[cfg(unix)]
#[test]
fn staged_copy_preserves_the_original_escape_verdict_when_links_are_skipped() {
    let w = LocalPack::new();
    let source = w.project.join(PACK);
    fs::write(w.project.join("outside"), "example").unwrap();
    std::os::unix::fs::symlink(w.project.join("outside"), source.join("outside")).unwrap();
    let original = tree_hash(&source);
    let held = w.run(true, &["--yes"]).json();
    assert_eq!(held["held"][0]["state"], "blocked", "{held}");
    assert!(!w.home.join(PACK).exists());
    assert_eq!(tree_hash(&source), original);
}

#[test]
fn staged_copy_refuses_to_store_data_inside_its_source() {
    let w = LocalPack::new();
    let source = w.project.join(PACK);
    let data = source.join("data");
    let out = w.install(true, &["--yes"]).plugin_data(&data).run();
    assert_eq!(out.code, Some(1), "{}", out.stdout);
    assert!(!data.exists());
}

#[test]
fn staged_install_reports_a_non_file_document_beside_a_valid_pack() {
    let w = LocalPack::new();
    let bad = w.project.join(".claude/skills/bad/SKILL.md");
    fs::create_dir_all(&bad).unwrap();
    let run = w.run(true, &["--yes"]);
    let v = run.json();
    assert_eq!(run.code, Some(1), "{v}");
    assert_eq!(v["failed"][0]["skill"], "bad");
    assert_eq!(v["installed"], json!(["deploy-to-mainnet"]));
    assert!(bad.is_dir());
}
