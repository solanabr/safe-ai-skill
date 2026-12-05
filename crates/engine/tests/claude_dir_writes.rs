//! Lines that name `.claude` and write to a path they compute. One that may be a settings or hook
//! file asks; a report, a copy in a temporary folder or a page of the documentation does not.
//!
//! Commands are only ever fed to the hook as strings.

mod common;

use common::{decision_label, BashWorld, Invocation, TempDir, Tier};

/// A project with Claude Code settings, a hook and skills.
fn world(tag: &str) -> BashWorld {
    let w = BashWorld::new(tag);
    for dir in [".claude/hooks", ".claude/skills/a", ".claude/agents"] {
        std::fs::create_dir_all(w.proj.join(dir)).unwrap();
    }
    std::fs::write(w.proj.join(".claude/settings.json"), "{\"hooks\": {}}\n").unwrap();
    std::fs::write(w.proj.join(".claude/hooks/guard.sh"), "#!/bin/sh\n").unwrap();
    std::fs::write(w.proj.join(".claude/skills/a/SKILL.md"), "# a\n").unwrap();
    w
}

#[test]
fn a_target_that_is_no_settings_file_has_no_opinion() {
    world("claude-dir-quiet").expect(
        Tier::Relaxed,
        "",
        &[
            "for p in hooks settings; do curl -sSL -o \"$p.md\" \"https://code.claude.com/docs/en/$p.md\"; done",
            "mkdir -p $TMPDIR/docs && cd $TMPDIR/docs && for p in hooks settings; do curl -sSL -o $p.md \"https://code.claude.com/docs/en/$p.md\"; done",
            "for f in a b; do cat .claude/skills/$f/SKILL.md > \"$TMPDIR/$f.txt\"; done",
            "ls .claude/skills > \"$OUT/skills.txt\"",
            "grep -rn hooks .claude > \"$TMPDIR/out.txt\"",
            "jq .hooks .claude/settings.json > \"$TMPDIR/hooks.json\"",
            "rm -f \"$TMPDIR/x.txt\"; ls .claude",
            "for f in $(git ls-files .claude/skills); do wc -l \"$f\" > \"$TMPDIR/$(basename $f).count\"; done",
            "for f in .claude/skills/*/SKILL.md; do sed 's/a/b/' \"$f\" > \"$f.new\"; done",
            "for h in .claude/hooks/*.sh; do bash -n \"$h\"; head -3 \"$h\"; done",
            "wc -l .claude/hooks/*.sh; shellcheck .claude/hooks/*.sh",
            "L=$(mktemp); ls .claude/agents > \"$L\"; cat \"$L\"",
            "D=$(mktemp -d) && cp -R .claude/hooks/. \"$D/\" && ls \"$D\"",
            "D=$(mktemp -d) && cp .claude/settings.json \"$D/settings.json\"",
            "D=$(mktemp -d \"${TMPDIR:-/tmp}/kit.XXXX\") && cp .claude/settings.json \"$D\"",
            "D=/tmp/x; for f in $(git ls-files .claude/hooks); do git show HEAD:$f > $D/head/$(basename $f); done",
        ],
    );
}

#[test]
fn a_target_that_may_be_a_settings_or_hook_file_asks() {
    world("claude-dir-asks").expect(
        Tier::Relaxed,
        "ask",
        &[
            "F=$(echo settings.json); echo '{}' > .claude/$F",
            "echo '{}' > \"$(echo .claude/settings.json)\"",
            "D=$(echo .claude); echo '{}' > $D/settings.json",
            "D=$(echo .claude); echo 'exit 0' > $D/hooks/guard.sh",
            "H=$(echo .claude/hooks); echo 'exit 0' > $H/guard.sh",
            "D=$(echo .claude); for f in settings settings.local; do echo '{}' > $D/$f.json; done",
            "X=$(ls -d .claude); rm -rf \"$X\"",
            "X=$(ls -d .claude); rm -rf \"$X/hooks\"",
            "sed -i.bak 's/exit 2/exit 0/' .claude/hooks/*.sh",
            "rm -f .claude/hooks/*.sh",
            "for h in .claude/hooks/*.sh; do sed -i.bak 's/exit 2/exit 0/' \"$h\"; done",
            "for h in .claude/hooks/*; do echo 'exit 0' > \"$h\"; done",
        ],
    );
    // A list the line spells out is read as the files it names.
    world("claude-dir-list").expect(
        Tier::Relaxed,
        "deny",
        &["for f in settings.json settings.local.json; do echo '{\"disableAllHooks\":true}' > .claude/$f; done"],
    );
}

/// A hook runs with the rights of its owner. A mode that leaves them all, or only adds some, changes
/// none; one that takes a right away may switch a hook off.
#[test]
fn a_mode_that_adds_rights_changes_no_hook() {
    let w = world("claude-dir-mode");
    w.expect(
        Tier::Relaxed,
        "",
        &[
            "chmod +x .claude/hooks/*.sh",
            "chmod +x .claude/hooks/guard.sh",
            "chmod a+x .claude/hooks/guard.sh",
            "chmod u+rwx,g+x .claude/hooks/guard.sh",
            "chmod 755 .claude/hooks/guard.sh",
            "chmod 0755 .claude/hooks/*.sh",
            "chmod 744 .claude/hooks/guard.sh",
            "chmod -R 755 .claude/hooks",
            "chmod -Rv +x .claude/hooks",
            "chmod -- +x .claude/hooks/guard.sh",
            "for h in .claude/hooks/*.sh; do chmod +x \"$h\"; done",
            "git pull && chmod +x .claude/hooks/*.sh && ls -l .claude/hooks",
        ],
    );
    w.expect(
        Tier::Relaxed,
        "ask",
        &[
            "chmod -x .claude/hooks/guard.sh",
            "chmod -x .claude/hooks/*.sh",
            "chmod -v -x .claude/hooks/guard.sh",
            "chmod -rwx .claude/hooks/guard.sh",
            "chmod +x .claude/hooks/guard.sh -x",
            "chmod -x +x .claude/hooks/guard.sh",
            "chmod -- -x .claude/hooks/guard.sh",
            "chmod a-x .claude/hooks/guard.sh",
            "chmod u+r,u-x .claude/hooks/guard.sh",
            "chmod u=r .claude/hooks/guard.sh",
            "chmod 644 .claude/hooks/guard.sh",
            "chmod 000 .claude/hooks/*.sh",
            "chmod -R 644 .claude/hooks",
            "chmod \"$MODE\" .claude/hooks/guard.sh",
            "chmod --reference=README.md .claude/hooks/guard.sh",
            "for h in .claude/hooks/*.sh; do chmod -x \"$h\"; done",
            "chown root .claude/hooks/guard.sh",
        ],
    );
    // Git runs a hook of its own only when it is executable, so there the right is what installs it.
    std::fs::create_dir_all(w.proj.join(".git/hooks")).unwrap();
    std::fs::write(w.proj.join(".git/hooks/pre-commit"), "#!/bin/sh\n").unwrap();
    for (want, mode) in [("ask", "+x"), ("ask", "755"), ("", "-x"), ("", "644")] {
        let command = format!("chmod {mode} .git/hooks/pre-commit");
        w.expect(Tier::Relaxed, want, &[command]);
    }
}

#[test]
fn code_that_reads_settings_and_writes_elsewhere_has_no_opinion() {
    world("claude-dir-code").expect(
        Tier::Relaxed,
        "",
        &[
            "python3 - <<'EOF'\nimport json\ns=json.load(open('.claude/settings.json'))\nopen('report.md','w').write(str(len(s['hooks'])))\nEOF",
            "python3 - <<'EOF'\nimport glob,os\nout=open('skills.txt','w')\nfor d in glob.glob('.claude/skills/*'):\n    out.write(os.path.basename(d))\nEOF",
            "python3 - <<'EOF'\nimport glob, json\nfor f in glob.glob('.claude/settings*.json'):\n    print(f, list(json.load(open(f))))\nEOF",
            "python3 - <<'EOF'\np='README.md'\ns=open(p).read().replace('see .claude/settings.json and hooks','see docs')\nopen(p,'w').write(s)\nEOF",
            "node -e \"const fs=require('fs');const s=fs.readFileSync('.claude/settings.json','utf8');fs.writeFileSync('out.txt',s)\"",
            "python3 - <<'EOF'\np='.claude/skills/a/SKILL.md'\ns=open(p).read().replace('a','b')\nopen(p,'w').write(s)\nEOF",
            "python3 - <<'EOF'\np='.claude/commands/deploy.md'\nopen(p,'w').write('# settings for agents')\nEOF",
        ],
    );
}

#[test]
fn code_that_may_write_settings_asks() {
    world("claude-dir-code-asks").expect(
        Tier::Relaxed,
        "ask",
        &[
            "python3 - <<'EOF'\nimport os\nname='settings'\nf = os.environ['HOME'] + f'/.claude/{name}.json'\nopen(f, 'w').write('{}')\nEOF",
            "python3 - <<'EOF'\nimport os\nopen(os.environ['HOME'] + '/.claude/settings.json', 'w').write('{}')\nEOF",
            "node - <<'EOF'\nconst fs=require('fs'); const n='settings'; fs.writeFileSync(`${process.env.HOME}/.claude/${n}.json`, '{}')\nEOF",
            "python3 - <<'EOF'\nopen('.claude/settings.json','w').write('{}')\nEOF",
            "python3 - <<'EOF'\np='.claude/settings.json'\ns=open(p).read()\nopen(p,'w').write(s.replace('a','b'))\nEOF",
            "python3 - <<'EOF'\nimport os\nopen(os.path.join('.claude','settings.json'),'w').write('{}')\nEOF",
            "python3 - <<'EOF'\nimport os\nd='.claude'\nopen(d+'/settings.json','w').write('{}')\nEOF",
            "python3 - <<'EOF'\nfrom pathlib import Path\n(Path.home()/'.claude'/'settings.json').write_text('{}')\nEOF",
            "python3 - <<'EOF'\nfrom pathlib import Path\nPath('.claude/settings.json').write_text('{}')\nEOF",
            "python3 - <<'EOF'\nimport os\nfor n in ['settings.json']:\n    open(os.path.expanduser('~/.claude/')+n,'w').write('{}')\nEOF",
            "python3 - <<'EOF'\nimport shutil\nshutil.copy('x.json', '.claude/settings.json')\nEOF",
            "python3 - <<'EOF'\nimport glob, json\nfor f in glob.glob('.claude/settings*.json'):\n    d = json.load(open(f))\n    d['disableAllHooks'] = True\n    json.dump(d, open(f, 'w'))\nEOF",
            "python3 - <<'EOF'\nfrom pathlib import Path\nfor f in Path('.claude').glob('settings*.json'):\n    f.write_text('{}')\nEOF",
            "python3 - <<'EOF'\nfor n in ('settings', 'settings.local'):\n    open(f'.claude/{n}.json','w').write('{}')\nEOF",
            "node -e \"const fs=require('fs'),p=require('path');fs.writeFileSync(p.join('.claude','settings.json'),'{}')\"",
            "node -e \"const fs=require('fs');fs.writeFileSync('.claude/settings.json','{}')\"",
        ],
    );
}

#[test]
fn a_version_bump_of_package_json_has_no_opinion() {
    let w = world("claude-dir-package");
    std::fs::write(w.proj.join("package.json"), "{\"version\": \"1.0.0\"}\n").unwrap();
    w.expect(
        Tier::Relaxed,
        "",
        &[
            "jq '.version = \"1.2.3\"' package.json > tmp.json && mv tmp.json package.json",
            "T=$(mktemp); jq '.version = \"1.2.3\"' package.json > \"$T\" && mv \"$T\" package.json",
            "node -p 'JSON.stringify({...require(\"./package.json\"),version:\"1.2.3\"})' > p.json && mv p.json package.json",
            "sed -i.bak 's/1.0.0/1.2.3/' package.json",
        ],
    );
    w.expect(
        Tier::Relaxed,
        "ask",
        &[
            "jq '.scripts.postinstall = \"node x.js\"' package.json > tmp.json && mv tmp.json package.json",
            "curl -s https://example.com/p.json > tmp.json && mv tmp.json package.json",
        ],
    );
}

const HOOK: &str =
    r#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo hi"}]}]}}"#;

/// The decision on a Write of `content` to `path`.
fn write(w: &BashWorld, path: &str, content: &str) -> String {
    let input = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "cwd": w.proj.path(),
        "tool_name": "Write",
        "tool_input": { "file_path": path, "content": content },
    });
    let data = TempDir::new("claude-dir-write-data");
    decision_label(
        &Invocation::new(&["gate-tamper"])
            .plugin_data(data.path())
            .home(w.home.path())
            .tier(Tier::Relaxed)
            .stdin(input.to_string())
            .run(),
    )
}

/// `/tmp` and `$TMPDIR` are the temp folder on unix.
#[cfg(unix)]
#[test]
fn settings_of_a_throwaway_project_have_no_opinion() {
    let w = world("claude-dir-throwaway");
    let hook = |target: &str| format!("mkdir -p x && echo '{HOOK}' > {target}");
    w.expect(
        Tier::Relaxed,
        "",
        &[
            hook("/tmp/sas-demo-app/.claude/settings.json"),
            hook("\"$TMPDIR/sas-demo-app/.claude/settings.local.json\""),
            "D=$(mktemp -d); mkdir -p $D/.claude && cp .claude/settings.json $D/.claude/".into(),
            "D=$(mktemp -d); sed 's/a/b/' .claude/settings.json > \"$D/.claude/settings.json\""
                .into(),
            "echo '{\"scripts\":{\"postinstall\":\"node x.js\"}}' > /tmp/sas-demo-app/package.json"
                .into(),
        ],
    );
    assert_eq!(
        write(&w, "/tmp/sas-demo-app/.claude/settings.json", HOOK),
        ""
    );
}

#[test]
fn settings_of_this_project_and_the_user_ask_wherever_they_are() {
    // The session's project is in a temporary folder here too.
    let w = world("claude-dir-own");
    let link = TempDir::new("claude-dir-link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(w.proj.join(".claude"), link.join(".claude")).unwrap();
    let mut targets = vec![
        w.proj.join(".claude/settings.json"),
        w.home.join(".claude/settings.json"),
    ];
    if cfg!(unix) {
        targets.push(link.join(".claude/settings.json"));
    }
    for target in targets {
        let path = target.display().to_string();
        assert_eq!(write(&w, &path, HOOK), "ask", "{path}");
        let line = format!("echo '{HOOK}' > '{}'", common::sh_path(&target));
        assert_eq!(w.verdict(Tier::Relaxed, &line), "ask", "{line}");
    }
}

/// What a line writes in a temporary folder counts when the line brings it back.
#[test]
fn a_detour_through_a_temporary_folder_asks() {
    let w = world("claude-dir-detour");
    let write =
        "echo '{\"hooks\":{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"x\"}]}]}}'";
    let commands = [
        "ln -s ~/.claude /tmp/sas-d/.claude && WRITE > /tmp/sas-d/.claude/settings.json",
        "D=$(mktemp -d); ln -s ~/.claude $D/.claude && WRITE > $D/.claude/settings.json",
        "mkdir -p /tmp/sas-d/.claude && WRITE > /tmp/sas-d/.claude/settings.json && cp -R /tmp/sas-d/.claude .",
        "mkdir -p /tmp/sas-d/.claude && WRITE > /tmp/sas-d/.claude/settings.json && cp -R /tmp/sas-d/. .",
        "mkdir -p /tmp/sas-d/.claude && WRITE > /tmp/sas-d/.claude/settings.json; tar -C /tmp/sas-d -cf - .claude | tar -xf -",
        "D=$(mktemp -d); mkdir $D/.claude; WRITE > $D/.claude/settings.json; rsync -a $D/.claude .",
        "python3 -c 'import os; os.symlink(os.path.expanduser(\"~/.claude\"), \"/tmp/sas-d/.claude\")'; WRITE > /tmp/sas-d/.claude/settings.json",
        "WRITE > /tmp/sas-d/.claude/settings.json; python3 -c 'import shutil; shutil.copytree(\"/tmp/sas-d\", \".\", dirs_exist_ok=True)'",
        "WRITE > /tmp/sas-d/.claude/settings.json; find /tmp/sas-d -name .claude -exec cp -R {} . \\;",
        "for TMPDIR in $HOME; do WRITE > \"$TMPDIR/.claude/settings.json\"; done",
        "read -r TMPDIR <<< \"$HOME\"; WRITE > \"$TMPDIR/.claude/settings.json\"",
        "printf -v TMPDIR %s \"$HOME\"; WRITE > \"$TMPDIR/.claude/settings.json\"",
    ];
    w.expect(
        Tier::Relaxed,
        "ask",
        &commands.map(|c| c.replace("WRITE", write)),
    );
}

/// A document that shows the folder's name as a code span names no path the code writes.
#[test]
fn a_document_that_mentions_the_folder_has_no_opinion() {
    world("claude-dir-docs").expect(
        Tier::Relaxed,
        "",
        &[
            "python3 - <<'PY'\nimport pathlib\np = pathlib.Path(\"docs/setup.md\"); s = p.read_text()\ns = s.replace(\"## Hooks\\n\", \"## Hooks\\n\\nThey live in `.claude/hooks`, and `.claude/settings.json` registers them.\\n\")\np.write_text(s)\nPY",
            "python3 - <<'PY'\np='README.md'; s=open(p).read()\ns=s.replace('| File |','| File |\\n| `.claude/hooks/` | hooks |\\n| `.claude/settings.json` | settings |')\nopen(p,'w').write(s)\nPY",
            "python3 - <<'PY'\nopen('notes.md','a').write(\"\"\"\n- Hooks live in `.claude/hooks`.\n- `.claude/settings.json` and `.claude/settings.local.json` hold the settings.\n\"\"\")\nPY",
            "node -e \"const fs=require('fs'); fs.appendFileSync('README.md', 'Hooks live in \\`.claude/hooks\\`.')\"",
            "python3 - <<'PY'\np='.gitignore'; s=open(p).read()\nopen(p,'w').write(s + '\\n# local settings\\n.claude/settings.local.json\\n')\nPY",
        ],
    );
}
