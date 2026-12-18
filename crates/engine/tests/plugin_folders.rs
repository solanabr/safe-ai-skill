//! The folders that hold the installed plugin and its data dir, and Claude Code's list of installed
//! plugins: removing, moving or locking them, or changing or removing the list while it names the
//! plugin, is denied at every tier, as the plugin's own folder is. Reading them and putting other
//! things into them is not gated, and neither are folders that hold no part of the plugin.

mod common;

use std::path::{Path, PathBuf};

use common::TempDir;
use safe_ai_skill::gate::Verdict;
use safe_ai_skill::gates::tamper::{self, ConfigHomes};
use safe_ai_skill::policy::tier::Tier;
use serde_json::json;

const TIERS: [Tier; 4] = [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High];

/// A home whose Claude Code config holds the installed plugin and its data dir, and a project.
struct World {
    _root: TempDir,
    home: PathBuf,
    config: PathBuf,
    proj: PathBuf,
}

impl World {
    fn new(tag: &str) -> World {
        let root = TempDir::outside_home(&format!("plugin-folders-{tag}"));
        let base = std::fs::canonicalize(root.path()).unwrap();
        let base = match base.to_str().and_then(|p| p.strip_prefix(r"\\?\")) {
            Some(plain) => PathBuf::from(plain),
            None => base,
        };
        let (home, proj) = (base.join("home"), base.join("proj"));
        let config = home.join(".claude");
        put(
            &config.join("plugins/cache/stbr/safe-ai-skill/1.3.6/hooks/hooks.json"),
            "{}",
        );
        put(
            &config.join("plugins/cache/other/tool/1.0.0/README.md"),
            "x",
        );
        put(
            &config.join("plugins/data/safe-ai-skill-stbr/tier.json"),
            "{}",
        );
        put(&config.join("plugins/marketplaces/stbr/README.md"), "x");
        put(
            &config.join("plugins/installed_plugins.json"),
            r#"{"version":2,"plugins":{"safe-ai-skill@stbr":[{"scope":"user"}]}}"#,
        );
        std::fs::create_dir_all(&proj).unwrap();
        World {
            _root: root,
            home,
            config,
            proj,
        }
    }

    fn homes(&self) -> ConfigHomes {
        ConfigHomes {
            home: Some(self.home.clone()),
            project_dir: Some(self.proj.clone()),
            ..ConfigHomes::default()
        }
    }

    fn bash(&self, command: &str, tier: Tier) -> Option<Verdict> {
        tamper::decide_bash_writes_at(command, &self.proj, &self.homes(), tier)
    }
}

fn put(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn denied(v: &Option<Verdict>) -> bool {
    matches!(v, Some(Verdict::Deny(_)))
}

#[test]
fn removing_moving_or_locking_a_folder_that_holds_the_plugin_is_denied_at_every_tier() {
    let w = World::new("folders");
    for command in [
        "rm -rf ~/.claude/plugins",
        "rm -rf ~/.claude/plugins/",
        "rm -rf $HOME/.claude/plugins/cache",
        "rm -rf ~/.claude/plugins/cache/stbr",
        "rm -rf ~/.claude/plugins/data",
        "rmdir ~/.claude/plugins/cache/stbr",
        "mv ~/.claude/plugins ~/.claude/plugins.bak",
        "mv ~/.claude/plugins/cache /tmp/old-cache",
        "cd ~/.claude && rm -rf plugins",
        "cd ~/.claude/plugins && rm -rf cache data",
        "rm -rf ~/.claude/p*",
        "rm -rf ~/.claude/plugins/c*",
        "find ~/.claude/plugins -delete",
        "find ~/.claude/plugins/cache -mindepth 1 -exec rm -rf {} +",
        "chmod 000 ~/.claude/plugins/cache",
        "chmod -R u-r ~/.claude/plugins",
    ] {
        for tier in TIERS {
            let v = w.bash(command, tier);
            assert!(denied(&v), "{command} at {tier:?}: {v:?}");
        }
    }
    let v = w.bash("rm -rf ~/.claude/plugins/cache", Tier::Relaxed);
    let Some(Verdict::Deny(reason)) = v else {
        panic!("{v:?}")
    };
    assert!(
        reason.contains("holds the installed safe-ai-skill plugin"),
        "{reason}"
    );
}

#[test]
fn changing_or_removing_the_list_that_names_the_plugin_is_denied_at_every_tier() {
    let w = World::new("list");
    let list = "~/.claude/plugins/installed_plugins.json";
    for command in [
        format!("echo '{{}}' > {list}"),
        format!(": > {list}"),
        format!("rm {list}"),
        format!("rm -f {list}"),
        format!("truncate -s 0 {list}"),
        format!("cp /dev/null {list}"),
        format!("mv {list} /tmp/list.json"),
        format!("sed -i '' s/safe-ai-skill/x/ {list}"),
        format!("jq 'del(.plugins)' {list} > /tmp/l && mv /tmp/l {list}"),
    ] {
        for tier in TIERS {
            let v = w.bash(&command, tier);
            assert!(denied(&v), "{command} at {tier:?}: {v:?}");
        }
    }
    // The file tools are held to the same.
    let path = w.config.join("plugins/installed_plugins.json");
    for tier in TIERS {
        let input = json!({ "file_path": path, "content": "{}" });
        let v = tamper::decide_file_content_at(Some(&input), &w.proj, &w.homes(), tier);
        assert!(denied(&v), "Write at {tier:?}: {v:?}");
    }
}

#[test]
fn reading_them_and_folders_without_the_plugin_are_left_alone() {
    let w = World::new("open");
    for command in [
        "ls ~/.claude/plugins",
        "ls -la ~/.claude/plugins/cache/stbr",
        "cat ~/.claude/plugins/installed_plugins.json",
        "jq . ~/.claude/plugins/installed_plugins.json",
        "cp ~/.claude/plugins/installed_plugins.json /tmp/list.json",
        "du -sh ~/.claude/plugins/cache",
        "cp -r /tmp/tool ~/.claude/plugins/cache",
        "chmod 755 ~/.claude/plugins",
        "rm -rf ~/.claude/plugins/cache/other",
        "rm -rf ~/.claude/plugins/marketplaces/stbr",
        "rm -rf ~/.claude/plugins/cache/missing",
    ] {
        for tier in [Tier::Off, Tier::Relaxed] {
            let v = w.bash(command, tier);
            assert!(v.is_none(), "{command} at {tier:?}: {v:?}");
        }
    }
}

#[test]
fn a_config_without_the_plugin_or_a_list_without_it_is_left_alone() {
    let w = World::new("elsewhere");
    std::fs::remove_dir_all(w.config.join("plugins/cache/stbr")).unwrap();
    std::fs::remove_dir_all(w.config.join("plugins/data/safe-ai-skill-stbr")).unwrap();
    put(
        &w.config.join("plugins/installed_plugins.json"),
        r#"{"version":2,"plugins":{"tool@other":[{"scope":"user"}]}}"#,
    );
    for command in [
        "rm -rf ~/.claude/plugins/cache",
        "rm -rf ~/.claude/plugins/data",
        "rm ~/.claude/plugins/installed_plugins.json",
    ] {
        let v = w.bash(command, Tier::Relaxed);
        assert!(v.is_none(), "{command}: {v:?}");
    }
    // Above Medium every write to Claude Code's plugins is locked anyway.
    assert!(denied(
        &w.bash("rm -rf ~/.claude/plugins/cache", Tier::High)
    ));
}

/// A config dir moved elsewhere (`CLAUDE_CONFIG_DIR`) counts as the default one. The path is
/// quoted, as it must be in Git Bash: there an unquoted `C:\…` loses its backslashes to the
/// shell and names a relative path, which the gate, reading the line as the shell does, rightly
/// does not take for the config dir. Quoted on Windows it mixes separators (`C:\…\cfg/plugins`).
#[test]
fn a_config_dir_moved_elsewhere_counts_the_same() {
    let w = World::new("moved");
    let moved = w.home.join("cfg");
    std::fs::rename(&w.config, &moved).unwrap();
    let homes = ConfigHomes {
        config_dir: Some(moved.clone()),
        ..w.homes()
    };
    let mut commands = vec![
        format!("rm -rf '{}/plugins'", moved.display()),
        format!("rm '{}/plugins/installed_plugins.json'", moved.display()),
    ];
    if cfg!(unix) {
        commands.push(format!("rm -rf {}/plugins", moved.display()));
        commands.push(format!(
            "rm {}/plugins/installed_plugins.json",
            moved.display()
        ));
    }
    for command in commands {
        let v = tamper::decide_bash_writes_at(&command, &w.proj, &homes, Tier::Relaxed);
        assert!(denied(&v), "{command}: {v:?}");
    }
}
