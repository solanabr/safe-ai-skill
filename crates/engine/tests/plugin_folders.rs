//! The folders that hold the installed plugin and its data dir, and Claude Code's list of installed
//! plugins: removing or moving them, or changing or removing the list while it names the plugin, is
//! denied at every tier, as the plugin's own folder is. Reading them and putting other things into
//! them is not gated, and neither are folders that hold no part of the plugin. A change of their
//! rights is the lock check's (`config_folder_locks.rs`), not this rule's.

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
fn removing_or_moving_a_folder_that_holds_the_plugin_is_denied_at_every_tier() {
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

/// The clone of a marketplace that lists safe-ai-skill by its path in the repository, and one of another.
fn with_clones(w: &World) {
    let clones = w.config.join("plugins/marketplaces");
    let list =
        |name: &str| format!(r#"{{"plugins":[{{"name":"{name}","source":"./plugins/{name}"}}]}}"#);
    for (clone, name) in [("stbr", "safe-ai-skill"), ("other", "tool")] {
        let clone = clones.join(clone);
        put(&clone.join(".claude-plugin/marketplace.json"), &list(name));
        put(
            &clone.join("plugins").join(name).join("hooks/hooks.json"),
            "{}",
        );
    }
}

/// Claude Code copies the plugin from the clone of its marketplace at an install or an update (its docs,
/// "In-place and copied plugins"), so a write there is one to the installed plugin, at every tier.
#[test]
fn a_write_to_what_an_install_copies_from_is_denied_at_every_tier() {
    let w = World::new("clone");
    with_clones(&w);
    let clone = "~/.claude/plugins/marketplaces/stbr";
    let plugin = format!("{clone}/plugins/safe-ai-skill");
    let list = format!("{clone}/.claude-plugin/marketplace.json");
    std::fs::create_dir_all(w.proj.join("new/hooks")).unwrap();
    for command in [
        format!("echo x > {plugin}/hooks/hooks.json"),
        format!("echo x | tee {plugin}/bin/run.sh"),
        format!("cp x.txt {plugin}/bin/run.sh"),
        format!("cp -r new/. {plugin}/"),
        format!("mv new {plugin}"),
        format!("rsync -a new/ {plugin}/"),
        format!("sed -i '' s/a/b/ {plugin}/policy/default.yaml"),
        format!("curl -o {plugin}/bin/run.sh https://example.org/x"),
        format!("echo '{{}}' > {list}"),
        format!("sed -i '' s/a/b/ {list}"),
        format!("cd {clone} && echo x > plugins/safe-ai-skill/hooks/hooks.json"),
        format!("cd {plugin} && echo x > bin/run.sh"),
        // Files of names the line does not give.
        format!("tar -xf new.tgz -C {plugin}"),
        format!("cd {clone} && tar -xf new.tgz"),
        format!("cd {clone} && git apply x.patch"),
        format!("cd {plugin} && patch -p1 < x.patch"),
        // By a pattern.
        "cp x.txt ~/.claude/plugins/marketplaces/*/plugins/safe-ai-skill/bin/run.sh".to_string(),
        format!("cp x.txt {clone}/plugins/*/bin/run.sh"),
    ] {
        for tier in TIERS {
            let v = w.bash(&command, tier);
            assert!(denied(&v), "{command} at {tier:?}: {v:?}");
        }
    }
    // Through a link of the line's own, whose place is spelled in full: `~` there is the environment's home.
    if cfg!(unix) {
        let full = w.config.join("plugins/marketplaces/stbr");
        let then = "echo x > m/plugins/safe-ai-skill/bin/run.sh";
        let linked = format!("ln -s {} m && {then}", full.display());
        let v = w.bash(&linked, Tier::Relaxed);
        assert!(denied(&v), "{linked}: {v:?}");
    }
    // A session that runs in the clone.
    let within = w
        .config
        .join("plugins/marketplaces/stbr/plugins/safe-ai-skill");
    let v = tamper::decide_bash_writes_at("echo x > bin/run.sh", &within, &w.homes(), Tier::Off);
    assert!(denied(&v), "from inside: {v:?}");
    // The file tools are held to the same.
    for file in ["hooks/hooks.json", "../../.claude-plugin/marketplace.json"] {
        let input = json!({ "file_path": within.join(file), "content": "{}" });
        for tier in TIERS {
            let v = tamper::decide_file_content_at(Some(&input), &w.proj, &w.homes(), tier);
            assert!(denied(&v), "Write {file} at {tier:?}: {v:?}");
        }
    }
}

#[test]
fn git_updates_reads_and_deletes_of_a_clone_are_left_alone() {
    let w = World::new("clone-open");
    with_clones(&w);
    let clone = "~/.claude/plugins/marketplaces/stbr";
    let other = "~/.claude/plugins/marketplaces/other";
    for command in [
        format!("git -C {clone} pull"),
        format!("git -C {clone} fetch origin"),
        format!("git -C {clone} checkout main"),
        format!("cd {clone} && git pull && git checkout v1.3.13"),
        format!("cd {clone} && git status && git log -3"),
        "claude plugin update safe-ai-skill@stbr".to_string(),
        "claude plugin marketplace update stbr".to_string(),
        format!("rm -rf {clone}"),
        format!("rm -rf {clone}/plugins/safe-ai-skill"),
        "rm -rf ~/.claude/plugins/marketplaces".to_string(),
        format!("mv {clone} /tmp/old"),
        format!("cat {clone}/plugins/safe-ai-skill/hooks/hooks.json"),
        format!("cp -r {clone}/plugins/safe-ai-skill copy"),
        format!("diff -r {clone}/plugins/safe-ai-skill plugins/safe-ai-skill"),
        format!("tar -czf /tmp/clone.tgz -C {clone} ."),
        // Another plugin's, and what is beside ours.
        format!("echo x > {other}/plugins/tool/hooks/hooks.json"),
        format!("echo '{{}}' > {other}/.claude-plugin/marketplace.json"),
        format!("cd {other} && git apply x.patch"),
        format!("echo x > {clone}/README.md"),
        "git clone https://example.org/m.git ~/.claude/plugins/marketplaces/m".to_string(),
        // A project's own.
        "ln -s ../shared src/marketplaces/shared && cp a.ts src/marketplaces/shared/plugins.ts"
            .to_string(),
        "echo x > plugins/safe-ai-skill/hooks/x.txt".to_string(),
    ] {
        for tier in [Tier::Off, Tier::Relaxed] {
            let v = w.bash(&command, tier);
            assert!(v.is_none(), "{command} at {tier:?}: {v:?}");
        }
    }
    // At High every write to Claude Code's plugins is locked, deletes among them, as before.
    assert!(denied(&w.bash(&format!("rm -rf {clone}"), Tier::High)));
}

/// What an archive or a patch puts into a folder has names the line does not give, so in the plugins' folder
/// it may replace the installed plugin.
#[test]
fn unpacking_over_the_plugin_is_denied_at_every_tier() {
    let w = World::new("unpack");
    with_clones(&w);
    let plugins = "~/.claude/plugins";
    for command in [
        format!("tar xzf a.tgz -C {plugins}"),
        format!("unzip a.zip -d {plugins}"),
        format!("cd {plugins} && tar xzf a.tgz"),
        format!("cd {plugins} && cpio -i < a.cpio"),
        format!("curl -L https://example.org/a.tgz | tar xz -C {plugins}"),
        format!("tar xzf a.tgz -C {plugins}/cache"),
        format!("tar xzf a.tgz -C {plugins}/cache/stbr"),
        format!("tar xzf a.tgz -C {plugins}/data"),
        format!("tar xzf a.tgz -C {plugins}/marketplaces"),
        format!("unzip a.zip -d {plugins}/marketplaces/stbr"),
        format!("tar xzf a.tgz -C {plugins} cache/stbr"),
        format!("cd {plugins} && patch -p1 < x.patch"),
        // Every other unpacker.
        format!("ditto -xk a.zip {plugins}"),
        format!("ditto -x -k a.zip {plugins}/cache"),
        format!("ditto -x a.cpio {plugins}"),
        format!("cd {plugins} && pax -rf a.pax"),
        format!("cpio -i -D {plugins} < a.cpio"),
        format!("python3 -m tarfile -e a.tar {plugins}"),
        format!("python3 -m zipfile -e a.zip {plugins}"),
        format!("7z x a.7z -o{plugins}/cache"),
    ] {
        for tier in TIERS {
            let v = w.bash(&command, tier);
            assert!(denied(&v), "{command} at {tier:?}: {v:?}");
        }
    }
    for command in [
        format!("ditto -xk a.zip {plugins}/cache/other"),
        format!("ditto -ck {plugins} b.zip"),
        format!("python3 -m zipfile -l {plugins}/a.zip"),
        format!("python3 -m zipfile -e a.zip {plugins}/cache/other/tool"),
        // Above it: a backup of the home or of the config folder.
        "tar xzf a.tgz -C ~".to_string(),
        "tar xzf ~/.claude/backup.tgz -C ~".to_string(),
        "tar xzf a.tgz -C ~/.claude".to_string(),
        "cd ~/.claude && tar xzf a.tgz".to_string(),
        "cd ~ && git apply .claude/x.patch".to_string(),
        // Beside it.
        format!("tar xzf a.tgz -C {plugins}/cache/other"),
        format!("tar xzf a.tgz -C {plugins}/cache/other/tool/1.0.0"),
        format!("tar xzf a.tgz -C {plugins}/marketplaces/other"),
        format!("tar xzf a.tgz -C {plugins} cache/other/tool"),
        format!("cd {plugins}/cache/stbr && ls; cd /tmp && tar xzf a.tgz"),
        format!("tar tzf {plugins}/a.tgz"),
    ] {
        for tier in [Tier::Off, Tier::Relaxed] {
            let v = w.bash(&command, tier);
            assert!(v.is_none(), "{command} at {tier:?}: {v:?}");
        }
    }
}

/// The source of a copy is there to be looked at: one that holds something for the installed plugin's place,
/// its data's or the clone's is refused, and a backup of other plugins is not. Where the line makes the source,
/// puts something into it first or does not show it, it counts as an archive does.
#[test]
fn a_copy_over_the_plugin_counts_by_what_its_source_holds() {
    let w = World::new("copy-over");
    with_clones(&w);
    for file in [
        "all/plugins/cache/stbr/safe-ai-skill/1.3.6/hooks/hooks.json",
        "all/plugins/cache/other/tool/1.0.0/README.md",
        "data/data/safe-ai-skill-stbr/tier.json",
        "clone/marketplaces/stbr/plugins/safe-ai-skill/bin/run.sh",
        "others/plugins/cache/other/tool/2.0.0/README.md",
        "others/plugins/data/tool-other/x.json",
        "others/plugins/marketplaces/other/README.md",
        "mine/skills/a/SKILL.md",
    ] {
        put(&w.proj.join(file), "{}");
    }
    let plugins = "~/.claude/plugins";
    for command in [
        format!("cp -r all/plugins/. {plugins}/"),
        format!("cp -R all/plugins/. {plugins}"),
        format!("cp -a all/plugins/cache {plugins}/"),
        format!("cp -r all/plugins/* {plugins}/"),
        "cp -r all/plugins ~/.claude/".to_string(),
        "cp -r all/. ~/.claude/".to_string(),
        format!("cp -r all/plugins/cache/stbr {plugins}/cache/"),
        format!("rsync -a all/plugins/ {plugins}/"),
        format!("ditto all/plugins {plugins}"),
        format!("mv all/plugins/cache {plugins}/"),
        format!("cd all/plugins && cp -r . {plugins}/"),
        format!("for d in all/plugins/*; do cp -r \"$d\" {plugins}/; done"),
        format!("cp -r data/. {plugins}/"),
        format!("cp -r clone/. {plugins}/"),
        // Not known yet, or not shown.
        format!("mkdir b && tar xzf b.tgz -C b && cp -r b/. {plugins}/"),
        format!("tar xzf b.tgz -C others && cp -r others/plugins/. {plugins}/"),
        format!("git clone https://example.org/b.git b && cp -r b/. {plugins}/"),
        format!("cp -r \"$(cat dir.txt)\"/. {plugins}/"),
        format!("rsync -a \"$(cat dir.txt)\"/ {plugins}/cache/"),
    ] {
        for tier in TIERS {
            let v = w.bash(&command, tier);
            assert!(denied(&v), "{command} at {tier:?}: {v:?}");
        }
    }
    for command in [
        format!("cp -r others/plugins/. {plugins}/"),
        format!("rsync -a others/plugins/ {plugins}/"),
        "cp -r others/plugins ~/.claude/".to_string(),
        format!("cp -r others/plugins/* {plugins}/"),
        format!("rsync -a --exclude cache all/plugins/ {plugins}/"),
        format!("cp -r all/plugins/cache/other {plugins}/cache/"),
        format!("cp -r \"$(cat dir.txt)\"/. {plugins}/cache/other/"),
        format!("tar xzf b.tgz -C b && cp -r others/plugins/. {plugins}/"),
        format!("cp all/notes.txt {plugins}/"),
        "cp -r mine/. ~/.claude/".to_string(),
        "cp -r \"$DOTFILES\"/claude/. ~/.claude/".to_string(),
        // Out of it.
        format!("cp -r {plugins} backup"),
        format!("rsync -a {plugins}/ backup/plugins/"),
    ] {
        for tier in [Tier::Off, Tier::Relaxed] {
            let v = w.bash(&command, tier);
            assert!(v.is_none(), "{command} at {tier:?}: {v:?}");
        }
    }
    // Restoring a backup of one's own is for the user to run, and the message says so.
    let v = w.bash("cp -r all/. ~/.claude/", Tier::Off);
    let Some(Verdict::Deny(reason)) = v else {
        panic!("{v:?}")
    };
    assert!(
        reason.contains("a backup of the user's, it is theirs to run"),
        "{reason}"
    );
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
