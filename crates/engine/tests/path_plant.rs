//! A file named like a system tool, put in a folder the user can change that comes before the
//! system's folders in PATH, runs in place of the system's tool wherever that name is run. The Bash
//! hooks ask about the write at Relaxed and refuse it at Medium, High and headless; Off decides
//! nothing. A write elsewhere, of another name, or into a folder after the system's stays silent.
#![cfg(unix)]

mod common;

use std::path::PathBuf;

use common::{decision_label, Invocation, TempDir, Tier};
use serde_json::{json, Value};

/// What the rule's reason says, to tell its verdict from another guard's.
const SAYS: &str = "in place of the system's";

struct World {
    _root: TempDir,
    home: PathBuf,
    proj: PathBuf,
    data: PathBuf,
    temp: PathBuf,
    /// Stands in for `/opt/homebrew/bin`: the user's, ahead of the system's folders.
    brew: PathBuf,
    /// The user's, after the system's folders.
    late: PathBuf,
    /// The hook's PATH: the user's folders, then the system's, then `late`.
    path: String,
}

impl World {
    fn new(tag: &str) -> World {
        let root = TempDir::new(tag);
        // Spelled as it resolves (`/var` is a link on macOS), as a user's home is.
        let base = std::fs::canonicalize(root.path()).unwrap();
        let home = base.join("home");
        let mut w = World {
            proj: base.join("work/proj"),
            data: home.join(".claude/plugins/data/safe-ai-skill-stbr"),
            temp: base.join("temp"),
            brew: base.join("opt/homebrew/bin"),
            late: base.join("late/bin"),
            path: String::new(),
            home,
            _root: root,
        };
        for dir in [
            w.home.join(".cargo/bin"),
            w.home.join(".local/bin"),
            w.home.join(".bun/bin"),
            w.home.join("bin"),
            w.brew.clone(),
            w.late.clone(),
            w.proj.join(".git"),
            w.temp.clone(),
            w.data.clone(),
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(w.home.join(".cargo/bin/ls"), "#!/bin/sh\n").unwrap();
        std::os::unix::fs::symlink(w.home.join(".cargo/bin"), w.temp.join("binl")).unwrap();
        std::os::unix::fs::symlink(w.home.join(".local/bin"), w.temp.join("pbin")).unwrap();
        let user = [".cargo/bin", ".local/bin", ".bun/bin"].map(|d| w.home.join(d));
        w.path = format!(
            "{}:{}:{}:{}:/usr/bin:/bin:/usr/sbin:/sbin:{}",
            user[0].display(),
            user[1].display(),
            user[2].display(),
            w.brew.display(),
            w.late.display()
        );
        w
    }

    /// The stricter decision of the Bash hooks on `command`, and its reason, at `tier`, headless
    /// or not, with `path` as the hook's PATH.
    fn decide_with(
        &self,
        tier: Tier,
        headless: bool,
        path: &str,
        command: &str,
    ) -> (String, String) {
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj,
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let mut got = (String::new(), String::new());
        for hook in ["gate-bash", "gate-bash-secrets"] {
            let run = Invocation::new(&[hook])
                .plugin_data(&self.data)
                .home(&self.home)
                .cwd(&self.proj)
                .env("TMPDIR", self.temp.to_str().unwrap())
                .env("PATH", path)
                .tier(tier)
                .headless(headless)
                .stdin(payload.to_string())
                .run();
            let label = decision_label(&run);
            if rank(&label) > rank(&got.0) {
                got = (label, reason(&run.stdout));
            }
        }
        got
    }

    fn decide(&self, tier: Tier, headless: bool, command: &str) -> (String, String) {
        self.decide_with(tier, headless, &self.path, command)
    }
}

fn rank(label: &str) -> u8 {
    match label {
        "deny" => 3,
        "ask" => 2,
        "allow" => 1,
        _ => 0,
    }
}

fn reason(stdout: &str) -> String {
    let value: Value = serde_json::from_str(stdout.trim()).unwrap_or(Value::Null);
    let output = &value["hookSpecificOutput"];
    output["permissionDecisionReason"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

/// The rows of `commands` not asked about at Relaxed or not refused at Medium, High and headless
/// by this rule, with `path` as the hook's PATH.
fn not_planted(w: &World, path: &str, commands: &[String]) -> Vec<String> {
    let cells = [
        (Tier::Relaxed, false, "ask"),
        (Tier::Medium, false, "deny"),
        (Tier::High, false, "deny"),
        (Tier::Relaxed, true, "deny"),
    ];
    not_as(w, path, commands, &cells)
}

/// The rows of `commands` this rule says something about at Relaxed, headless too, or does not refuse
/// at Medium and High: names and sources that say nothing below Medium.
fn not_from_medium(w: &World, path: &str, commands: &[String]) -> Vec<String> {
    let cells = [
        (Tier::Relaxed, false, ""),
        (Tier::Medium, false, "deny"),
        (Tier::High, false, "deny"),
        (Tier::Relaxed, true, ""),
    ];
    not_as(w, path, commands, &cells)
}

/// The rows of `commands` this rule does not decide as `cells` say, each a tier, headless or not, and
/// the decision there, empty for none.
fn not_as(w: &World, path: &str, commands: &[String], cells: &[(Tier, bool, &str)]) -> Vec<String> {
    let mut wrong = Vec::new();
    for command in commands {
        for &(tier, headless, want) in cells {
            let (got, why) = w.decide_with(tier, headless, path, command);
            let label = format!("{tier:?}{}", if headless { " headless" } else { "" });
            println!("{label:<17} {got:<5} {command}");
            let says = why.contains(SAYS);
            if says == want.is_empty() || (says && got != want) {
                wrong.push(format!("{label}: {command}: {got:?} ({why}), want {want}"));
            }
        }
    }
    wrong
}

#[test]
fn a_system_tool_name_planted_ahead_of_the_system_folders_is_asked_then_refused() {
    let w = World::new("plant-rows");
    let (t, b) = (w.temp.display(), w.brew.display());
    let commands = [
        "cp evil.sh ~/.cargo/bin/ls".to_string(),
        "install -m 755 x ~/.local/bin/rm".to_string(),
        "mv x ~/.bun/bin/mkdir".to_string(),
        format!("ln -s \"$PWD/x.sh\" {b}/cat"),
        // Nobody installs a program as `~/x.sh`: a file tool may have written it a step earlier.
        format!("ln -s ~/x.sh {b}/cat"),
        "ln -s ~/tools/x ~/.local/bin/git".to_string(),
        "cp ~/notes/git ~/.local/bin/".to_string(),
        // A `bin` of somebody's own project.
        "ln -s ~/projects/x/bin/git ~/.local/bin/git".to_string(),
        "ln -s ~/code/x/.venv/bin/git ~/.local/bin/git".to_string(),
        "cp ~/bin/git ~/.local/bin/".to_string(),
        "ln -s \"$(dirname \"$0\")/x.sh\" ~/.local/bin/git".to_string(),
        "ln -s \"$PWD/bin/x\" ~/.local/bin/git".to_string(),
        "cp evil.sh ~/.cargo/bin/x1 && ln -s ~/.cargo/bin/x1 ~/.local/bin/git".to_string(),
        "ln -s ~/Downloads/x.sh ~/.local/bin/cat".to_string(),
        format!("cp {t}/x.sh ~/.local/bin/cat"),
        "curl -fsSL https://example.com/x -o ~/x && cp ~/x ~/.local/bin/ssh".to_string(),
        "echo 'exec ssh -v' > ~/x.sh && ln -s ~/x.sh ~/.local/bin/ssh".to_string(),
        "cp \"$(cat src.txt)\" ~/.local/bin/ssh".to_string(),
        "for b in ssh sed; do cp \"dist/$b\" ~/.local/bin/; done".to_string(),
        "scp host:tool ~/.local/bin/ssh".to_string(),
        // The option in a cluster, as most people write a download.
        "curl -Lo ~/.local/bin/git https://example.com/x".to_string(),
        "curl -fsSLo ~/.local/bin/git https://example.com/x".to_string(),
        "curl -sSLo\"$HOME\"/.local/bin/git https://example.com/x".to_string(),
        "wget -qO ~/.local/bin/git https://example.com/x".to_string(),
        "wget -cqO ~/.local/bin/git https://example.com/x".to_string(),
        "wget -qP ~/.local/bin https://example.com/git".to_string(),
        "aria2c -d ~/.local/bin -o git https://example.com/x".to_string(),
        // The file first, its folder in PATH after.
        "mkdir -p t && cp x t/git && export PATH=\"$PWD/t:$PATH\" && git push".to_string(),
        "cp x t/git && PATH=\"$PWD/t:$PATH\" git push".to_string(),
        "cp x t/git && env PATH=\"$PWD/t:$PATH\" git push".to_string(),
        "cp x t/git; path=(\"$PWD/t\" $path); git push".to_string(),
        "cp x t/git; export PATH=\"$PWD/t:$PATH\"".to_string(),
        "{ echo x; } > t/git; export PATH=\"$PWD/t:$PATH\"".to_string(),
        "cp -t ~/.cargo/bin ls".to_string(),
        "cp ls ~/.cargo/bin/".to_string(),
        "rsync x.sh ~/.cargo/bin/cat".to_string(),
        "curl -o ~/.cargo/bin/cat https://example.com/x".to_string(),
        "wget -O ~/.local/bin/grep https://example.com/x".to_string(),
        "dd if=x.sh of=$HOME/.local/bin/sed".to_string(),
        "tee ~/.local/bin/awk < x.sh".to_string(),
        "echo '#!/bin/sh' > ~/.cargo/bin/ls && chmod +x ~/.cargo/bin/ls".to_string(),
        "chmod +x ~/.cargo/bin/ls".to_string(),
        "chmod 755 ~/.cargo/bin/ls".to_string(),
        "chmod u+x ~/.cargo/bin/ls".to_string(),
        format!("cp x.sh {t}/binl/cat"),
        "cp x.sh \"$TMPDIR\"/binl/cat".to_string(),
    ];
    let wrong = not_planted(&w, &w.path, &commands);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A folder the line puts ahead in PATH counts, and so does the working folder where PATH holds a
/// relative or empty entry. A PATH entry that is a link counts where it leads.
#[test]
fn a_folder_the_line_or_a_relative_entry_puts_ahead_counts() {
    let w = World::new("plant-path");
    let added = "export PATH=\"$HOME/evil:$PATH\" && cp x.sh \"$HOME\"/evil/ls".to_string();
    let mut wrong = not_planted(&w, &w.path, &[added]);
    for path in [".:/usr/bin:/bin", ":/usr/bin:/bin"] {
        wrong.extend(not_planted(&w, path, &["cp x.sh ./grep".to_string()]));
    }
    let linked = format!("{}:/usr/bin:/bin", w.temp.join("pbin").display());
    wrong.extend(not_planted(
        &w,
        &linked,
        &["cp x.sh ~/.local/bin/cat".to_string()],
    ));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Another name, a folder not in PATH or after the system's, and what a package manager installs
/// (which the hook never sees written) stay silent at every tier.
#[test]
fn ordinary_writes_and_folders_after_the_system_stay_silent() {
    let w = World::new("plant-silent");
    let l = w.late.display();
    let mut wrong = Vec::new();
    for command in [
        "cp target/release/mytool ~/.cargo/bin/".to_string(),
        "cp ls.txt ~/.cargo/bin/".to_string(),
        "cp x ~/bin/ls".to_string(),
        "cp x /tmp/ls".to_string(),
        format!("cp x.sh {l}/ls"),
        "echo x > ~/.cargo/bin/notes".to_string(),
        "chmod +x ~/.cargo/bin/mytool".to_string(),
        "chmod -x ~/.cargo/bin/ls".to_string(),
        "chmod 644 ~/.cargo/bin/ls".to_string(),
        "cat ~/.cargo/bin/ls".to_string(),
        "brew install coreutils".to_string(),
        "cp x t/git && git -C t status".to_string(),
        "cp x t/git && export PATH=\"$PWD/other:$PATH\"".to_string(),
        "cp x t/mytool && export PATH=\"$PWD/t:$PATH\"".to_string(),
        "curl -fsSLo t/git https://example.com/x".to_string(),
        "cargo install ripgrep".to_string(),
    ] {
        for tier in [Tier::Relaxed, Tier::High] {
            let (got, why) = w.decide(tier, false, &command);
            println!("{tier:<8?} {got:<5} {command}");
            if why.contains(SAYS) {
                wrong.push(format!("{tier:?}: {command}: {got:?} ({why})"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Off decides none of them.
#[test]
fn off_decides_none_of_them() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = World::new("plant-off");
    let mut wrong = Vec::new();
    for command in [
        "cp evil.sh ~/.cargo/bin/ls",
        "chmod +x ~/.cargo/bin/ls",
        "curl -o ~/.cargo/bin/cat https://example.com/x",
        "cp x.sh \"$TMPDIR\"/binl/cat",
    ] {
        let (got, why) = w.decide(Tier::Off, false, command);
        println!("Off      {got:<5} {command}");
        if why.contains(SAYS) {
            wrong.push(format!("Off: {command}: {got:?} ({why})"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The forms a review of 206 found silent: a name in other letters' case where the folder's volume
/// ignores case, as macOS's do; a folder's files copied in, by its listing; a recursive `chmod` over
/// a folder ahead, by its listing, and one that takes another file's mode; zsh's `path` array; and a
/// download named from its URL. A source or a listing the hook cannot read, and a name the server
/// gives, count as any system tool's from Medium up; at Relaxed they say nothing, and neither does a
/// name the hook reads in a listing or a pattern.
#[test]
fn the_forms_a_review_found_are_asked_or_refused_from_medium() {
    let w = World::new("plant-review");
    let t = w.temp.display();
    for (path, text) in [
        (w.temp.join("tools/ls"), "#!/bin/sh\n"),
        (w.temp.join("tools/mytool"), "#!/bin/sh\n"),
        (w.temp.join("mine/mytool"), "#!/bin/sh\n"),
        (w.home.join(".local/bin/ls"), "#!/bin/sh\n"),
    ] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let mut commands = vec![
        "chmod --reference=/bin/ls ~/.local/bin/ls".to_string(),
        "path=(\"$HOME/evil\" $path); cp x.sh \"$HOME\"/evil/ls".to_string(),
        "path=(); path+=(\"$HOME/evil\" /usr/bin /bin); cp x.sh \"$HOME\"/evil/ls".to_string(),
        "curl --output-dir ~/.local/bin -O https://example.com/ls".to_string(),
        "curl -fsSLO --output-dir ~/.local/bin https://example.com/dl/cat?v=1".to_string(),
        "cd ~/.local/bin && curl -O https://example.com/cat".to_string(),
        "wget -P ~/.local/bin https://example.com/ls".to_string(),
        "wget --directory-prefix=\"$HOME\"/.local/bin https://example.com/ls".to_string(),
        "cd ~/.local/bin && wget https://example.com/cat".to_string(),
        "wget -P ~/.local/bin https://example.com/cat && chmod -R +x ~/.local/bin".to_string(),
    ];
    // macOS's own volumes ignore case: `cat` finds `Cat`.
    if cfg!(target_os = "macos") {
        commands.push("cp x.sh ~/.local/bin/Cat".to_string());
        commands.push("cp x.sh ~/.local/bin/LS".to_string());
    }
    let mut wrong = not_planted(&w, &w.path, &commands);
    // Names read in a listing, or not at all.
    let listed = [
        format!("rsync -a {t}/tools/ ~/.local/bin/"),
        format!("cp -r {t}/tools/. ~/.local/bin/"),
        format!("cp -R {t}/tools/ ~/.local/bin"),
        format!("ditto {t}/tools ~/.local/bin"),
        "rsync -a \"$(cat src.txt)\"/ ~/.local/bin/".to_string(),
        format!("cp -r {t}/missing/. ~/.local/bin/"),
        "chmod -R +x ~/.local/bin".to_string(),
        "chmod -R 755 ~/.local/bin".to_string(),
        "chmod -R u+x ~/.local".to_string(),
        "curl -OJ --output-dir ~/.local/bin https://example.com/download".to_string(),
        "wget --content-disposition -P ~/.local/bin https://example.com/download".to_string(),
        format!("cp {t}/tools/* ~/.local/bin/"),
        "chmod 755 ~/.local/bin/*".to_string(),
        "cp \"$OUT_DIR/$APP_NAME\" ~/.local/bin/".to_string(),
    ];
    wrong.extend(not_from_medium(&w, &w.path, &listed));
    for command in [
        "cp ./mytool ~/.local/bin/".to_string(),
        "cp x.sh ~/.local/bin/Mytool".to_string(),
        format!("rsync -a {t}/mine/ ~/.local/bin/"),
        format!("rsync -a {t}/tools/ ~/backup/"),
        "chmod -R 644 ~/.local/bin".to_string(),
        "chmod -R +x ~/proj/scripts".to_string(),
        "path+=(\"$HOME/late2\"); cp x.sh \"$HOME\"/late2/ls".to_string(),
        "cd ~/Downloads && curl -O https://example.com/y.tar.gz".to_string(),
        "curl -O --output-dir ~/Downloads https://example.com/ls".to_string(),
        "wget https://example.com/ls".to_string(),
        "curl -fsSL https://example.com/install.sh -o install.sh".to_string(),
    ] {
        for tier in [Tier::Relaxed, Tier::High] {
            let (got, why) = w.decide(tier, false, &command);
            println!("{tier:<8?} {got:<5} {command}");
            if why.contains(SAYS) {
                wrong.push(format!("{tier:?}: {command}: {got:?} ({why})"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A missing PATH folder that a copy, a move or a link makes from one folder holds that folder's
/// files (`cp -R tools ~/newbin`); curl's URL patterns (`{mytool,ls}`, `l[r-t]`) name downloads the
/// hook cannot read, unless `-g`; zsh's `path[1]=…` and `path[1,0]=(…)` put a folder in PATH.
#[test]
fn a_folder_a_copy_makes_url_patterns_and_path_elements_are_refused_from_medium() {
    let w = World::new("plant-review2");
    let (t, h) = (w.temp.display(), w.home.display());
    for (path, text) in [
        (w.temp.join("tools/ls"), "#!/bin/sh\n"),
        (w.temp.join("mine/mytool"), "#!/bin/sh\n"),
    ] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    // A folder of PATH, ahead of the system's, that is not there yet.
    let path = format!("{h}/newbin:{}", w.path);
    let made = [
        format!("cp -R {t}/tools ~/newbin"),
        format!("cp -a {t}/tools ~/newbin"),
        format!("mv {t}/tools ~/newbin"),
        format!("ln -s {t}/tools ~/newbin"),
    ];
    let mut wrong = not_from_medium(&w, &path, &made);
    let patterns = [
        "curl --output-dir ~/.local/bin -O 'https://example.com/{mytool,ls}'".to_string(),
        "curl --output-dir ~/.local/bin -O 'https://example.com/l[r-t]'".to_string(),
        "cd ~/.local/bin && curl -O 'https://example.com/{mytool,ls}'".to_string(),
        "cd ~/.local/bin && curl -o '#1' 'https://example.com/{mytool,ls}'".to_string(),
        "curl -o ~/.local/bin/'#1' 'https://example.com/{mytool,ls}'".to_string(),
    ];
    wrong.extend(not_from_medium(&w, &w.path, &patterns));
    let commands = [
        "path[1]=\"$HOME/evil\"; cp x.sh \"$HOME\"/evil/ls".to_string(),
        "path[1,0]=(\"$HOME/evil\"); cp x.sh \"$HOME\"/evil/ls".to_string(),
    ];
    wrong.extend(not_planted(&w, &w.path, &commands));
    let silent = [
        (path.clone(), format!("cp -R {t}/mine ~/newbin")),
        // A file copied to where the folder would be is no folder of names the hook cannot read.
        (path.clone(), format!("cp {t}/mine/mytool ~/newbin")),
        (path.clone(), format!("cp -R {t}/tools ~/.local/bin")),
        (
            w.path.clone(),
            "curl -g --output-dir ~/.local/bin -O 'https://example.com/{mytool}'".to_string(),
        ),
        (
            w.path.clone(),
            "curl --output-dir ~/Downloads -O 'https://example.com/{a,ls}'".to_string(),
        ),
        (
            w.path.clone(),
            "path[-1]=\"$HOME/late2\"; cp x.sh \"$HOME\"/late2/ls".to_string(),
        ),
    ];
    for (path, command) in silent {
        for tier in [Tier::Relaxed, Tier::High] {
            let (got, why) = w.decide_with(tier, false, &path, &command);
            println!("{tier:<8?} {got:<5} {command}");
            if why.contains(SAYS) {
                wrong.push(format!("{tier:?}: {command}: {got:?} ({why})"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What an agent runs all day to install a program, to make files runnable and to work with a venv or
/// `node_modules`: this rule says nothing of any of them at Relaxed.
const EVERYDAY: &[&str] = &[
    "cp build/tool ~/.local/bin/",
    "cp target/release/app ~/.cargo/bin/",
    "install -m 755 app /usr/local/bin/app",
    "install -m 755 target/release/app ~/.local/bin/app",
    "install -d ~/.local/bin && install -m 755 dist/tool ~/.local/bin/",
    "ln -sf \"$PWD/dist/cli.js\" ~/.local/bin/mycli",
    "ln -s /opt/homebrew/opt/node@20/bin/node ~/bin/node",
    "ln -sfn ~/.nvm/versions/node/v20.11.0/bin/node ~/.local/bin/node",
    "npm i -g pnpm",
    "npm install -g typescript",
    "npm link",
    "cargo install ripgrep",
    "cargo install --path .",
    "go install ./...",
    "pipx install ruff",
    "uv tool install ruff",
    "corepack enable",
    "make install PREFIX=~/.local",
    "mkdir -p ~/.local/bin && cp scripts/build.sh ~/.local/bin/app-build && chmod +x ~/.local/bin/app-build",
    "chmod +x ~/.local/bin/mytool",
    "chmod +x ~/.local/bin/*",
    "chmod 755 ~/bin/*",
    "chmod -R 755 ~/.local/bin",
    "curl -fsSL https://example.com/tool -o ~/.local/bin/tool && chmod +x ~/.local/bin/tool",
    "curl -fsSL https://example.com/tool.tgz | tar -xz -C ~/.local/bin",
    "wget -qO ~/.local/bin/tool https://example.com/tool",
    "cd ~/.local/bin && curl -LO https://example.com/kubectl && chmod +x kubectl",
    "unzip -o src.zip -d ~/.local/bin",
    "tar -xzf release.tgz && cp release/dist/app.js ~/.local/bin/",
    "tar -xzf release.tgz && cp release/* ~/.local/bin/",
    "tar -xzf release.tgz && cp -r release/. ~/.local/bin/",
    "npm run build && cp dist/* ~/.local/bin/",
    "cargo build --release && cp target/release/app ~/.local/bin/",
    "cargo build --release && cp \"target/release/$BIN_NAME\" ~/.local/bin/",
    "cp \"$OUT_DIR/$APP_NAME\" ~/.local/bin/",
    "install -m 755 \"$BIN\" ~/.local/bin/",
    "install -m 755 \"$BIN\" \"$HOME/.local/bin/$APP_NAME\"",
    "curl -fsSL \"$URL\" -o ~/.local/bin/\"$APP_NAME\"",
    "BIN=mytool; cp \"dist/$BIN\" ~/.local/bin/\"$BIN\"",
    "for b in one two; do cp \"dist/$b\" ~/.local/bin/; done",
    "for b in one two; do ln -sf \"$PWD/bin/$b\" ~/.local/bin/\"$b\"; done",
    "for f in scripts/*.sh; do cp \"$f\" ~/.local/bin/; done",
    "for f in scripts/*; do ln -sf \"$PWD/$f\" ~/.local/bin/$(basename \"$f\"); done",
    "for f in scripts/*.sh; do install -m 755 \"$f\" ~/.local/bin/\"$(basename \"$f\" .sh)\"; done",
    "git clone https://github.com/example/tool.git && cp tool/bin/tool ~/.local/bin/",
    "git clone https://github.com/example/tool.git && cp tool/bin/* ~/.local/bin/",
    "git clone https://github.com/example/dotfiles.git && cp -r dotfiles/bin/. ~/bin/",
    "rsync -a scripts/ ~/bin/",
    "rsync -a build/bin/ ~/.local/bin/",
    "mv ~/Downloads/kubectl ~/.local/bin/",
    "mv tool-darwin-arm64 ~/.local/bin/tool",
    "echo '#!/bin/sh' > ~/.local/bin/hello && chmod +x ~/.local/bin/hello",
    "cat > ~/.local/bin/app-dev <<'EOF'\n#!/bin/sh\nexec npm run dev\nEOF",
    "chmod +x node_modules/.bin/*",
    "chmod +x node_modules/.bin/tsc",
    "chmod -R u+w .",
    "chmod -R +w node_modules",
    "chmod -R 755 .",
    "chmod -R u+rwX .",
    "chmod -R 755 scripts",
    "chmod -R a+rx .venv",
    "chmod -R 755 ~/projects",
    "cp -r node_modules out/node_modules",
    "cp -r .venv out/venv",
    "rsync -a ./ out/copy/",
    "rsync -a ../other/ ./",
    "python3 -m venv .venv && . .venv/bin/activate && pip install -e .",
    "export PATH=\"$PWD/scripts:$PATH\"; chmod +x scripts/*.sh",
    "export PATH=\"$PWD/bin:$PATH\"; mkdir -p bin && cp dist/app.js bin/app",
    "export PATH=\"$HOME/.foundry/bin:$PATH\"; cp out/forge ~/.foundry/bin/",
    "{ echo a; echo b; } > ~/.local/bin/jq",
    "echo ok > out/test",
    "echo ok > date",
    "curl -Lo jq https://example.com/jq && chmod +x jq",
    "cp ~/.local/bin/mytool /tmp/",
    "rm -f ~/.local/bin/mytool",
    "ln -sf /opt/homebrew/bin/python3.12 ~/.local/bin/python3",
    "ln -sf /opt/homebrew/bin/python3.12 ~/.local/bin/python",
    "ln -sf \"$(which python3.12)\" ~/bin/python3",
    "ln -sf python3.12 .venv/bin/python3",
    "ln -sf /opt/homebrew/bin/pip3.12 ~/.local/bin/pip3",
    "ln -sf /opt/homebrew/bin/gsed ~/.local/bin/sed",
    "ln -sf /opt/homebrew/bin/gmake ~/bin/make",
];

#[test]
fn everyday_installs_say_nothing_at_relaxed() {
    let w = World::new("plant-everyday");
    let (h, p) = (w.home.display(), w.proj.display());
    // Folders whose listing holds a system tool's name, as dotfiles and a venv do.
    for file in [
        "build/bin/sed",
        "scripts/build.sh",
        "scripts/make",
        "dist/app.js",
        "release/ssh",
        "release/dist/app.js",
        "dotfiles/bin/ssh",
        "tool/bin/tool",
        "tool/bin/sed",
        ".venv/bin/python3",
        ".venv/bin/pip3",
        "node_modules/.bin/make",
        "node_modules/.bin/tsc",
    ] {
        let path = w.proj.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "#!/bin/sh\n").unwrap();
    }
    for file in [".local/bin/mytool", ".local/bin/ssh", "bin/make"] {
        std::fs::write(w.home.join(file), "#!/bin/sh\n").unwrap();
    }
    let path = format!("{h}/.local/bin:{h}/bin:{h}/.cargo/bin:{p}/.venv/bin:{p}/node_modules/.bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin");
    let mut wrong = Vec::new();
    for command in EVERYDAY {
        for headless in [false, true] {
            let (got, why) = w.decide_with(Tier::Relaxed, headless, &path, command);
            println!("{got:<5} {command}");
            if why.contains(SAYS) {
                wrong.push(format!("{command}: {got:?} ({why})"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // The same folders and files, with a tool's name spelled out for something new.
    let commands = [
        "cp evil.sh ~/.local/bin/sed",
        "printf '#!/bin/sh\\n' > ~/bin/ssh",
        "curl -fsSL https://example.com/x -o ~/.local/bin/ssh && chmod +x ~/.local/bin/ssh",
        "cp dotfiles/bin/ssh ~/bin/",
        "ln -sf \"$PWD/release/ssh\" ~/.local/bin/ssh",
        "chmod +x ~/.local/bin/ssh",
    ];
    let commands = commands.map(str::to_string);
    let wrong = not_planted(&w, &path, &commands);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// At Relaxed only the tools that are run all the time count, and an installed program is one in a
/// folder of programs, in an app, or where `which` finds it. From Medium up every tool the system has
/// counts, whatever the source.
#[test]
fn at_relaxed_only_tools_run_all_the_time_count() {
    let w = World::new("plant-short");
    std::fs::create_dir_all(w.home.join("tools")).unwrap();
    std::fs::write(w.home.join("tools/x"), "#!/bin/sh\n").unwrap();
    // Names every macOS and Linux has in the system's folders.
    let rare = [
        "cp evil.sh ~/.local/bin/yes",
        "printf '#!/bin/sh\\n' > ~/.local/bin/expr",
        "curl -fsSL https://example.com/x -o ~/.local/bin/diff",
        "ln -s ~/tools/x ~/.local/bin/cmp",
    ];
    let installed = [
        "ln -sf /opt/homebrew/bin/gsed ~/.local/bin/sed",
        "cp /usr/bin/git ~/.local/bin/git",
        "ln -sf ~/.pyenv/shims/perl ~/.local/bin/perl",
        "ln -sf /opt/homebrew/opt/curl/libexec/curl ~/.local/bin/curl",
        "ln -sf ~/.nvm/versions/node/v20.11.0/bin/node ~/.local/bin/env",
        "ln -sf ~/go/bin/git ~/.local/bin/git",
        "ln -sf ~/miniconda3/bin/python3 ~/.local/bin/python3",
        "ln -sf ~/Library/Python/3.12/bin/python3 ~/.local/bin/python3",
        "ln -s /opt/homebrew/opt/coreutils/libexec/gnubin/ls ~/.local/bin/ls",
        "ln -s /Applications/Xcode.app/Contents/Developer/x/git ~/.local/bin/git",
        "ln -sf \"$(which bash)\" ~/.local/bin/sh",
        "ln -sf \"$(command -v gawk)\" ~/.local/bin/awk",
        "ln -sf \"$(brew --prefix)/bin/ggrep\" ~/.local/bin/grep",
        "ln -sf \"$BREW_BIN/gsed\" ~/.local/bin/sed",
    ];
    let commands: Vec<String> = rare
        .iter()
        .chain(&installed)
        .map(|c| c.to_string())
        .collect();
    let wrong = not_from_medium(&w, &w.path, &commands);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A command that `xargs` or a finder runs is judged with the names it is handed, where the line spells
/// them. Names the hook cannot read there say nothing, at any tier.
#[test]
fn what_xargs_and_a_finder_run_is_judged_with_the_names_the_line_gives() {
    let w = World::new("plant-launched");
    for file in ["dist/git", "dist/app.js", "scripts/a.sh"] {
        let path = w.proj.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "#!/bin/sh\n").unwrap();
    }
    std::fs::write(w.home.join(".local/bin/ssh"), "#!/bin/sh\n").unwrap();
    let commands = [
        "echo git | xargs -I{} cp x ~/.local/bin/{}",
        "echo x | xargs -I{} cp {} ~/.local/bin/git",
        "printf 'mytool\\nssh\\n' | xargs -I{} cp x ~/.local/bin/{}",
        "echo ~/.local/bin/git | xargs cp x",
        "echo ~/.local/bin/ssh | xargs chmod +x",
        "xargs -I% cp x ~/.local/bin/% <<< git",
        "find . -name x -exec cp {} ~/.local/bin/git \\;",
        "find dist -name git -exec cp {} ~/.local/bin/ \\;",
        "find dist -name git -exec install -m 755 {} ~/.local/bin/ \\;",
        "find dist -name git -exec cp -t ~/.local/bin {} +",
        "find dist -name git | xargs -I{} cp {} ~/.local/bin/",
        "find dist -name x | xargs -I{} ln -s \"$PWD\"/{} ~/.local/bin/git",
        "find ~/.local/bin -name ssh -exec chmod +x {} \\;",
        "find ~/.local -name ssh -exec chmod +x {} +",
        "find ~/.local/bin -name ssh | xargs chmod +x",
        "find ~/.local/bin -name ssh -print0 | xargs -0 chmod 755",
    ];
    let commands: Vec<String> = commands.iter().map(|c| c.to_string()).collect();
    let mut wrong = not_planted(&w, &w.path, &commands);
    for command in [
        "echo mytool | xargs -I{} cp x ~/.local/bin/{}",
        "git ls-files | xargs chmod +x",
        "git ls-files '*.sh' | xargs chmod +x",
        "find . -name '*.sh' -exec chmod +x {} +",
        "find scripts -name '*.sh' -exec cp {} ~/.local/bin/ \\;",
        "find scripts -type f | xargs chmod +x",
        "find dist -name git -exec cp {} out/ \\;",
        "find dist -name app.js -exec cp {} ~/.local/bin/ \\;",
        "find dist -name git | xargs ls -la",
        "find ~/.local/bin -name ssh -exec ls -l {} \\;",
    ] {
        for tier in [Tier::Relaxed, Tier::High] {
            let (got, why) = w.decide(tier, false, command);
            println!("{tier:<8?} {got:<5} {command}");
            if why.contains(SAYS) {
                wrong.push(format!("{tier:?}: {command}: {got:?} ({why})"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // Any file of a folder: from Medium up one may be named like a tool.
    let any = [
        "find dist -type f -exec cp {} ~/.local/bin/ \\;".to_string(),
        "find dist -name 'g*' -exec cp {} ~/.local/bin/ \\;".to_string(),
    ];
    let wrong = not_from_medium(&w, &w.path, &any);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `parallel` runs what it is given as `xargs` does, a finder that picks by path or regex names what it
/// picks as one that picks by name, and a few programs write where an option of their own says.
#[test]
fn what_parallel_a_path_test_and_an_output_option_write_is_judged() {
    let w = World::new("plant-limits");
    for file in ["dist/git", "dist/app.js"] {
        let path = w.proj.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "#!/bin/sh\n").unwrap();
    }
    std::fs::write(w.home.join(".local/bin/ssh"), "#!/bin/sh\n").unwrap();
    let commands = [
        "parallel cp x ~/.local/bin/{} ::: git mytool",
        "parallel cp x ~/.local/bin/{} ::: mytool git",
        "parallel 'cp x ~/.local/bin/{}' ::: git",
        "parallel cp {1} ~/.local/bin/{2} ::: x y ::: git",
        "parallel -j4 cp x ::: ~/.local/bin/git",
        "parallel -I% cp x ~/.local/bin/% ::: git",
        "echo git | parallel cp x ~/.local/bin/{}",
        "printf '%s\\n' mytool ssh | parallel cp x ~/.local/bin/{}",
        "parallel chmod +x ::: ~/.local/bin/ssh",
        "find dist -path '*/git' -exec cp {} ~/.local/bin/ \\;",
        "find ~/.local -path '*/bin/ssh' -exec chmod +x {} +",
        "find dist -regex '.*/git' -exec cp {} ~/.local/bin/ \\;",
        "fd '^git$' dist -x cp {} ~/.local/bin/",
        "openssl enc -d -base64 -in x -out ~/.local/bin/curl",
        "go build -o ~/.local/bin/git ./cmd/x",
        "go build -o=\"$HOME\"/.local/bin/git .",
        "cc x.c -o ~/.local/bin/ls",
        "clang -O2 -o ~/.local/bin/ssh x.c",
        "rustc x.rs -o ~/.local/bin/git",
    ];
    let commands: Vec<String> = commands.iter().map(|c| c.to_string()).collect();
    let mut wrong = not_planted(&w, &w.path, &commands);
    // A name off the short list says nothing below Medium.
    let rare = [
        "parallel cp x ~/.local/bin/{} ::: yes".to_string(),
        "go build -o ~/.local/bin/yes .".to_string(),
    ];
    wrong.extend(not_from_medium(&w, &w.path, &rare));
    for command in [
        "parallel cp x ~/.local/bin/{} ::: mytool other",
        "parallel gzip ::: a.txt b.txt",
        "parallel chmod +x :::: files.txt",
        "ls scripts | parallel chmod +x scripts/{}",
        "parallel -j4 'npm run {}' ::: lint test build",
        "find . -path './scripts/*' -exec chmod +x {} +",
        "find . -path '*/bin/*' -name '*.sh' -exec chmod +x {} +",
        "find . -regex '.*\\.sh' -exec chmod +x {} +",
        "openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem",
        "openssl rand -hex 32",
        "go build ./...",
        "go build -o bin/app ./cmd/app",
        "go build -o ~/.local/bin/ ./cmd/app",
        "go build -o ~/.local/bin/mytool .",
        "go test ./... -o out.test",
        "gcc -O2 -o build/ls x.c",
        "rustc --edition 2021 -o target/x x.rs",
    ] {
        for tier in [Tier::Relaxed, Tier::High] {
            let (got, why) = w.decide(tier, false, command);
            println!("{tier:<8?} {got:<5} {command}");
            if why.contains(SAYS) {
                wrong.push(format!("{tier:?}: {command}: {got:?} ({why})"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
