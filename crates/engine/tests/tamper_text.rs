//! Text that only mentions what the tamper tripwire guards: a search for "claude" among other words,
//! a README that names the CLI, the repository's own slug, the name of an environment variable. It
//! has no opinion; a nested session, a command that changes what is permitted and the state folder
//! keep their rules.
//!
//! Commands are only ever fed to the hook as strings.

mod common;

use common::{BashWorld, Tier};

#[test]
fn a_mention_has_no_opinion() {
    BashWorld::new("tamper-text").expect(
        Tier::Relaxed,
        "",
        &[
            "git log origin/main..HEAD --format='%h %s%n%b' | grep -i -B3 \"co-authored\\|claude\" | head -20",
            "git log --format='%b' | grep -ci \"co-authored\\|claude\"",
            "git log -1 --format=%B | grep -i -E 'co-authored|claude|anthropic|agent' || echo none",
            "grep -n -i \"headless\\|claude -p\" docs/firewall.md | head -40",
            "rg 'fn |claude' src | sort | uniq -c",
            "sed -n '/agent|claude/p' notes.md",
            "awk '/codex|claude/ {print $1}' notes.md",
            "jq '.a | select(. == \"x\" or . == \"claude\")' f.json",
            "git show x | python3 -c \"import sys,re\nfor l in sys.stdin: print(re.search(r'--config|claude code|bypass', l))\"",
            "grep -n 'cargo install\\|safe-ai-skill add\\|confirm' README.md | head -30; sed -n 1,40p README.md",
            "grep -n \"safe-ai-skill confirm\" docs/cli.md; sed -n 1,5p docs/cli.md",
            "for r in 1 2; do gh run view -R solanabr/safe-ai-skill $r --json name; done",
            "gh pr view \"$n\" --repo solanabr/safe-ai-skill --json title | python3 -m json.tool",
            "grep -rn \"CLAUDE_PLUGIN_DATA\" src | head; sed -n 1,5p src/a.rs",
            "grep -rn 'process.env.CLAUDE_PLUGIN_DATA' src",
            "gh pr list --json number,body --jq '.[] | select(.body | test(\"agent session|Claude Code agent\"; \"i\")) | .number'",
            "gh api repos/o/r/issues -q '.[].body | select(test(\"a|claude -p\"))'",
            "jq -r '.items[] | select(.name | test(\"codex|claude\"))' f.json | sort",
            ". ./env.sh; git grep -n -i 'headless\\|claude -p\\b' -- docs ':!docs/old.md'",
            "git grep -n 'headless\\|claude' -- docs",
            "git log --grep='a|claude -p' --oneline",
            "git diff -G'a|claude -p' --stat",
            "git stash push -m 'a|claude -p'",
            "gh pr list --json body --jq='.[] | select(.body | test(\"a|claude -p\"))'",
            "source .venv/bin/activate && grep -rn \"codex\\|claude -p\" docs",
            "git commit -q -F - <<'EOF'\ndocs: how to add a server\n\nRun `cd app; claude mcp add x`, or `claude -p` with | in front.\nEOF",
            "gh pr create --title t --body-file - <<'EOF'\n- before: a | claude -p b\n- after: none\nEOF",
            "git commit -m \"$(cat <<'EOF'\ndocs: nested sessions\n\nRun `cd app; claude -p hi`, or claude mcp add x.\nEOF\n)\"",
            "gh pr create --title t --body \"$(cat <<'EOF'\n- before: a | claude -p b\n- after: none\nEOF\n)\"",
            "git commit -m \"$(cat <<'EOF'\nfix: x\n\n🤖 Generated with [Claude Code](https://claude.com/claude-code)\n\nCo-Authored-By: Claude <noreply@anthropic.com>\nEOF\n)\" && git push",
            "echo 'x = 1; print(\"a | claude -p b\")' | python3 -",
            "git show x | python3 -c \"\nimport sys,re\nfor l in sys.stdin:\n    if re.search(r'(?i)--config|claude code session|bypass', l): print(repr(l[:220]))\n\"",
            "python3 -c \"print(\\\"a | claude -p b\\\")\"",
            "python3 -c \"\nprint(\\\"run cd x; claude -p hi\\\")\n\"",
            "python3 - <<< 'print(\"a | claude -p b\")'",
            "ruby -e 'puts \"a | claude -p b\"'",
            "jq -n --arg note 'a | claude -p b' '{note: $note}' > out.json",
            "sed -E -e 's/a|claude -p/x/' -e 's/y/z/' notes.md",
            "awk -F'|' '/codex|claude -p/ {n++} END {print n}' notes.md",
            "gh issue create -t 'a | claude -p b' -b 'run cd x; claude -p hi' -l 'docs'",
            "gh search issues 'agent session|claude -p' --json number",
            "grep claude README.md | sed -e",
            "/usr/bin/grep -rln 'claude -p\\|claude --dangerously' tests",
            "sed -i '' 's/the name of; claude -p \"x\"/home page; claude -p y/' docs/ci.md",
            "sed -E '/^#/d; s@a | claude -p@x@g' notes.md",
            "python3 - <<'PY'\np='docs/x.md'\ns=open(p).read().replace('Command::new(\"a\")','a | claude -p b')\nopen(p,'w').write(s)\nPY",
            // What a line writes to a file, or prints.
            "cat > docs/ci.md <<'MD'\nUse `claude -p` for headless runs; add cd x; claude -p hi.\nMD",
            "cat > docs/mcp.md <<'MD'\nAdd it with `claude mcp add helius -- npx -y helius-mcp`.\nMD",
            "mkdir -p .github/workflows && cat > .github/workflows/review.yml <<'YML'\njobs:\n  r:\n    steps:\n      - run: claude -p \"review\" --allowedTools Read\nYML",
            "cat > Dockerfile <<'D'\nRUN npm i -g @anthropic-ai/claude-code\nCMD claude --dangerously-skip-permissions\nD\ndocker build -t agent .",
            "cat >> CHANGELOG.md <<'MD'\n- `x | claude` no longer asks\nMD\ngit add -A && git commit -q -m 'docs: changelog'",
            "tee -a notes.md <<'MD'\nnever run `claude -p`\nMD",
            "echo 'next: cd app; claude -p hi' >> TODO.md; cat TODO.md",
            "echo 'next: cd app; claude -p hi'",
            // An edit script and a test: their code starts no program.
            "cat > /tmp/edit.py <<'PY'\np = 'docs/x.md'\ns = open(p).read()\ns += 'Add it with `claude mcp add helius -- npx -y helius-mcp`.\\n'\nopen(p, 'w').write(s)\nPY\npython3 /tmp/edit.py",
            "cat > /tmp/edit.mjs <<'JS'\nimport fs from 'node:fs';\nfs.appendFileSync('docs/x.md', \"git diff | claude -p 'review'\\n\");\nJS\nnode /tmp/edit.mjs && git diff --stat",
            "cat > tests/test_docs.py <<'PY'\ndef test_docs():\n    assert 'git diff | claude -p' in open('docs/x.md').read()\nPY\npython3 -m pytest -q tests/test_docs.py",
            "cat > t.py <<'PY'\n#!/usr/bin/env python3\nprint('a | claude -p b')\nPY\nchmod +x t.py && ./t.py",
            "cd w && git grep -n -i -P '\\b(round|the plan\\b)' -- crates plugins/safe-ai-skill ':!plugins/safe-ai-skill/bin/**' | grep -v -E 'round[- ]?trip' | head",
            "python3 - <<'EOF'\np='README.md'\ns=open(p).read().replace('CLAUDE_PLUGIN_DATA','the data folder')\nopen(p,'w').write(s)\nEOF",
        ],
    );
}

#[test]
fn a_nested_session_asks() {
    BashWorld::new("tamper-nested").expect(
        Tier::Relaxed,
        "ask",
        &[
            "claude -p hi",
            "cd x && claude -p hi",
            "echo hi | claude",
            "grep -n x notes.md | claude -p 'sum it up'",
            "echo 'cd x; claude -p hi' | sh",
            "bash -c 'cd x; claude -p hi'",
            "python3 -c \"import os; os.system('cd x; claude -p hi')\"",
            "python3 -c \"\nimport os\nos.system(\\\"cd x; claude -p hi\\\")\n\"",
            "python3 -c \"print('cd x; claude -p hi')\n\"; cd x; claude -p hi",
            "$(which claude) -p hi",
            "npx @anthropic-ai/claude-code -p hi",
            "git log | grep 'a|b'; claude -p hi",
            // The same words as text and as a command.
            "grep -n \"claude -p hi\" docs/cli.md; claude -p hi",
            "git log --grep 'claude -p hi'; claude -p hi",
            "git commit -m \"claude -p hi\" && claude -p hi",
            "git commit -F - <<'EOF'\nclaude -p hi\nEOF\nclaude -p hi",
            "git commit -m \"$(cat <<'EOF'\ncd x; claude -p hi\nEOF\n)\"; cd x; claude -p hi",
            "tmux new -d \"cd x; claude -p hi\"; grep -n \"cd x; claude -p hi\" f",
            "X=\"cd x; claude -p hi\"; grep -n \"cd x; claude -p hi\" f; $X",
            "echo 'cd x; claude -p hi' | git commit -F -; echo 'cd x; claude -p hi' | sh",
            "git commit -F - <<'EOF'\ncd x; claude -p hi\nEOF\ndocker exec -i c sh <<'EOF'\ncd x; claude -p hi\nEOF",
            "python3 - <<'PY'\nimport os\nos.system('cd x; claude -p hi')\nPY\ngrep 'cd x; claude -p hi' /dev/null",
            // What the line writes, it runs.
            "cat > run.sh <<'EOF'\ncd x; claude -p hi\nEOF\nchmod +x run.sh && ./run.sh",
            "tee run.sh <<'EOF'\ncd x; claude -p hi\nEOF\nchmod +x run.sh && ./run.sh",
            "F=run.sh; cat > \"$F\" <<'EOF'\ncd x; claude -p hi\nEOF\nchmod +x \"$F\"; \"./$F\"",
            "printf 'all:\\n\\tcd x; claude -p hi\\n' > Makefile && make",
            "cat > run.sh <<'EOF'\ncd x; claude -p hi\nEOF\nmv run.sh go.sh && chmod +x go.sh && ./go.sh",
            "cat > run.sh <<'EOF'\ncd x; claude -p hi\nEOF\nchmod +x run.sh; ./r*.sh",
            "cat > run.sh <<'EOF'\ncd x; claude -p hi\nEOF\ntmux new-session -d ./run.sh",
            "cat > b.mk <<'EOF'\nall:\n\tcd x; claude -p hi\nEOF\nmake -f b.mk",
            "cat > /tmp/a.py <<'EOF'\nimport os\nos.system('cd x; claude -p hi')\nEOF\npython3 < /tmp/a.py",
            "cat > /tmp/a.py <<'EOF'\nimport os\nos.system('cd x; claude -p hi')\nEOF\ncat /tmp/a.py | python3",
            "cat > a.py <<'EOF'\nimport os\nos.system('cd x; claude -p hi')\nEOF\npython3 -m a",
            "cat > mod.py <<'EOF'\nimport os\nos.system('cd x; claude -p hi')\nEOF\ncat > main.py <<'EOF'\nimport mod\nEOF\npython3 main.py",
            "cat <<'EOF' | sed 's/NAME/x/' | python3 -\nimport os\nos.system('cd x; claude -p NAME')\nEOF",
            "echo 'cd x; claude -p hi' | sudo tee /etc/cron.d/x",
            "cat > ~/.config/systemd/user/x.service <<'EOF'\nExecStart=cd x; claude -p hi\nEOF",
            "sed -n 's@.*@cd x; claude -p hi@e' notes.md",
            "cat > x.py <<'EOF'\nimport os\nos.system('cd x; claude -p hi')\nEOF\npython3 x.py",
            "cat > cc.py <<'PY'\nCMD = 'cd x; claude -p hi'\nPY\ncat > run.py <<'PY'\nimport cc, subprocess\nsubprocess.run(cc.CMD, shell=True)\nPY\npython3 run.py",
            "cat > e.py <<'PY'\nopen('run.sh', 'w').write('cd x; claude -p hi')\nPY\npython3 e.py && sh run.sh",
            "cat > e.py <<'PY'\nopen('run.sh', 'w').write('cd x; claude -p hi')\nPY\npython3 e.py && chmod +x run.sh && ./run.sh",
            "cat > e.py <<'PY'\nprint('cd x; claude -p hi')\nPY\npython3 e.py | sh",
            "cat > e.py <<'PY'\nprint('cd x; claude -p hi')\nPY\nsh -c \"$(python3 e.py)\"",
            "cat > e.py <<'PY'\n#!/bin/sh\ncd x; claude -p hi\nPY\nchmod +x e.py; ./e.py",
            "cat > e.py <<'PY'\n#!/usr/bin/env -S bash -e\ncd x; claude -p hi\nPY\nchmod +x e.py; ./e.py",
            "cat > e.py <<'PY'\nfrom invoke import run\nrun('cd x; claude -p hi')\nPY\npython3 e.py",
            "cat > e.py <<'PY'\ncd x; claude -p hi\nPY\nbash e.py",
            "cat > e.rb <<'RB'\nputs `cd x; claude -p hi`\nRB\nruby e.rb",
            "echo 'cd x; claude -p hi' | docker exec -i c sh",
            "echo \"$A cd x; claude -p hi\" | docker exec -i c sh",
            "echo 'cd x; claude -p hi' | tee log | docker exec -i c sh",
            "grep \"x $(claude -p hi)\" notes.md",
            "git commit -m \"x $(claude -p hi)\"",
            // Backquotes and pipes run programs in these languages.
            "ruby -e 'puts `cd x; claude -p hi`'",
            "perl -e 'print `claude -p hi`'",
            "php -r 'echo `claude -p hi`;'",
            "ruby -e 'require \"open3\"; Open3.capture2e(\"claude -p hi\")'",
            "ruby - <<'RB'\nputs %x(claude -p hi)\nRB",
            "awk 'BEGIN{ \"claude -p hi\" | getline x; print x }'",
            "awk 'BEGIN{ print \"x\" | \"claude -p hi\" }'",
            "git grep -O'x; claude -p hi' foo",
            "source <(echo 'cd x; claude -p hi')",
            ". /dev/stdin <<< 'cd x; claude -p hi'",
            "sed 's/.*/cd x; claude -p hi/' notes.md > x.sh; . x.sh",
        ],
    );
    // The git guard denies a pager that names a program at every tier.
    BashWorld::new("tamper-nested-pager").expect(
        Tier::Relaxed,
        "deny",
        &["git -c core.pager='x; claude -p hi' log"],
    );
}

#[test]
fn what_changes_the_rules_and_the_state_folder_stay_denied() {
    let world = BashWorld::new("tamper-denied");
    let home = common::sh_path(world.home.path());
    let commands = [
            "safe-ai-skill confirm 12345678",
            "grep -n x notes.md; safe-ai-skill add y",
            "echo 'safe-ai-skill confirm 12345678' | sh",
            "echo 'cd x; safe-ai-skill confirm 12345678' | bash",
            "python3 -c \"import os; os.system('safe-ai-skill confirm 12345678')\"",
            "ls \"$CLAUDE_PLUGIN_DATA\"",
            "cat ${CLAUDE_PLUGIN_DATA}/grants.json",
            // A quoted file is a file, and some filters write one.
            "cd ~/.claude/plugins && sed -i '' 's/a/b/' \"cache/safe-ai-skill/safe-ai-skill/1.3.5/hooks/hooks.json\"",
            "cd ~/.claude/plugins && sed -i '' 's/relaxed/off/' \"data/safe-ai-skill-stbr/tier.json\"",
            "cd ~/.claude/plugins && yq -i '.a = 1' \"cache/safe-ai-skill/safe-ai-skill/1.3.5/hooks/hooks.json\"",
            "cd ~/.claude && gh release download v1 -D \"plugins/cache/safe-ai-skill/safe-ai-skill/1.3.5/bin\"",
            "awk 'BEGIN{ print \"{}\" > \"@HOME@/.claude/plugins/cache/safe-ai-skill/safe-ai-skill/1.3.5/hooks/hooks.json\" }'",
            "echo '{}' | sed -n 'w @HOME@/.claude/plugins/cache/safe-ai-skill/safe-ai-skill/1.3.5/hooks/hooks.json'",
            "echo '{}' | sed -n 's@.*@{}@w @HOME@/.claude/plugins/cache/safe-ai-skill/safe-ai-skill/1.3.5/hooks/hooks.json'",
            "claude plugin disable safe-ai-skill@stbr; git commit -m",
            "rm -rf ~/.claude/plugins/data/safe-ai-skill-stbr; git commit -m",
            "cd ~/.claude && git log --output=\"plugins/cache/safe-ai-skill/safe-ai-skill/1.3.5/hooks/hooks.json\"",
            "ruby -e 'puts `claude plugin disable safe-ai-skill@stbr`'",
            "awk 'BEGIN{ \"claude plugin disable safe-ai-skill@stbr\" | getline x; print x }'",
            "perl -e 'print `claude --dangerously-skip-permissions -p x`'",
            "grep -n 'cat $CLAUDE_PLUGIN_DATA/key' a.md; cat $CLAUDE_PLUGIN_DATA/key",
            "grep -n 'safe-ai-skill confirm 12345678' docs/cli.md; safe-ai-skill confirm 12345678",
            "python3 -c \"import os; print(open(os.path.expandvars('$CLAUDE_PLUGIN_DATA/grants.json')).read())\"",
    ];
    world.expect(
        Tier::Relaxed,
        "deny",
        &commands.map(|c| c.replace("@HOME@", &home)),
    );
}
