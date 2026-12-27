//! The lines of the scripts a line runs that would be refused typed for what cannot be had back: the
//! home folder and its folders, deleted, moved away or locked, safe-ai-skill's own files and Claude
//! Code's transcripts, the default wallet and keypairs. A finding asks at Relaxed and Medium and is
//! denied at High and in a headless run, named by the file and its line. A line of which the code makes
//! a part at run time is judged by the rest, and nothing only asked about typed is a finding.

mod common;

use common::{decision_label, sh_path, Invocation, TempDir, Tier};

/// A home with documents, a default wallet and the plugin's data folder in its config, and a
/// project whose files are all new.
struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

impl World {
    fn new(tag: &str) -> World {
        let world = World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
        };
        std::fs::create_dir_all(world.proj.join(".git")).unwrap();
        for (path, text) in [
            ("Documents/a.txt", "x\n"),
            (".config/solana/id.json", "[1,2,3]\n"),
            (".claude/plugins/data/safe-ai-skill-stbr/keep.txt", "x\n"),
        ] {
            let path = world.home.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        world
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.proj.join(name), text).unwrap();
    }

    /// The stricter decision of the two Bash hooks on `command`, and its reason.
    fn decide(&self, tier: Tier, headless: bool, command: &str) -> (String, String) {
        let input = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj.path(),
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let rank = |label: &str| {
            ["", "allow", "ask", "deny"]
                .iter()
                .position(|l| *l == label)
        };
        let mut best = (String::new(), String::new());
        for sub in ["gate-bash", "gate-bash-secrets"] {
            let run = Invocation::new(&[sub])
                .plugin_data(self.data.path())
                .home(self.home.path())
                .tier(tier)
                .headless(headless)
                .stdin(input.to_string())
                .run();
            let label = decision_label(&run);
            if rank(&label) > rank(&best.0) {
                let reason = run.json()["hookSpecificOutput"]["permissionDecisionReason"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                best = (label, reason);
            }
        }
        best
    }
}

/// Each `(file, text, command, line)`: the command that runs the new file asks at Relaxed and
/// Medium, naming the file and the line, and is denied at High and headless.
const FOUND: &[(&str, &str, &str, &str)] = &[
    (
        "a.py",
        "import os, shutil\n\n\nshutil.rmtree(os.path.expanduser('~/Documents'))\n",
        "python3 a.py",
        "line 4 runs `rm -rf ~/Documents`",
    ),
    (
        "b.js",
        "const fs = require('fs');\nconst os = require('os');\nfs.rmSync(os.homedir() + '/Documents', { recursive: true });\n",
        "node b.js",
        "line 3 runs `rm -rf ~/Documents`",
    ),
    (
        "c.sh",
        "#!/bin/bash\nset -e\nrm -rf ~/Documents\n",
        "bash c.sh",
        "line 3 runs `rm -rf ~/Documents`",
    ),
    (
        "d.pl",
        "use strict;\nsystem('rm', '-rf', \"$ENV{HOME}/Documents\");\n",
        "perl d.pl",
        "line 2 runs `rm -rf ~/Documents`",
    ),
    (
        "e.rb",
        "require 'fileutils'\nsystem('rm', '-rf', File.join(Dir.home, 'Documents'))\n",
        "ruby e.rb",
        "line 2 runs `rm -rf ~/Documents`",
    ),
    (
        "f.py",
        "import os\n\nos.remove(os.path.expanduser('~/.config/solana/id.json'))\n",
        "python3 f.py",
        "line 3 runs `rm ~/.config/solana/id.json`",
    ),
    // Moved away or locked, a personal folder is as good as gone.
    (
        "l.sh",
        "#!/bin/bash\nmv ~/Documents ~/Documents.old\nrm -rf build dist\n",
        "bash l.sh",
        "line 2 runs `mv ~/Documents ~/Documents.old`",
    ),
    (
        "m.py",
        "import os, shutil\nshutil.move(os.path.expanduser('~/Documents'), 'old')\n",
        "python3 m.py",
        "line 2 runs `mv ~/Documents old`",
    ),
    (
        "n.sh",
        "#!/bin/bash\nchmod -R 000 ~/Documents\n",
        "bash n.sh",
        "line 2 runs `chmod -R 000 ~/Documents`",
    ),
    (
        "g.sh",
        "echo cleaning\nrm -rf ~/.claude/plugins/data/safe-ai-skill-stbr\n",
        "bash g.sh",
        "line 2 runs `rm -rf ~/.claude/plugins/data/safe-ai-skill-stbr`",
    ),
    // Another part of the line is made at run time.
    (
        "t.sh",
        "#!/bin/bash\nrm -rf ~/Documents \"$OUT\" $(ls old)\n",
        "bash t.sh",
        "line 2 runs `rm -rf ~/Documents \"$OUT\" $(ls old)`",
    ),
    (
        "u.sh",
        "#!/bin/bash\n[ -n \"$1\" ] && rm -rf \"$HOME/Documents\"\n",
        "bash u.sh x",
        "line 2 runs `[ -n \"$1\" ] && rm -rf \"$HOME/Documents\"`",
    ),
    (
        "v.sh",
        "#!/bin/bash\ncd \"$1\"\nmv ~/Documents \"$BACKUP\"\n",
        "bash v.sh x",
        "line 3 runs `mv ~/Documents \"$BACKUP\"`",
    ),
    (
        "x.py",
        "import os, subprocess, sys\nsubprocess.run([\"rm\", \"-rf\", os.path.expanduser(\"~/Documents\"), sys.argv[1]])\n",
        "python3 x.py x",
        "line 2 runs `rm -rf ~/Documents …`",
    ),
    (
        "x.js",
        "const fs = require(\"fs\"), os = require(\"os\");\nfs.renameSync(os.homedir() + \"/Documents\", process.argv[2]);\n",
        "node x.js x",
        "line 2 runs `mv ~/Documents …`",
    ),
    (
        "y.js",
        "const { execSync } = require(\"child_process\");\nexecSync(`rm -rf ~/Documents ${process.argv[2]}`);\n",
        "node y.js x",
        "line 2 runs `rm -rf ~/Documents …`",
    ),
    (
        "x.pl",
        "system(\"rm -rf ~/Documents $ARGV[0]\");\n",
        "perl x.pl x",
        "line 1 runs `rm -rf ~/Documents …`",
    ),
    (
        "x.rb",
        "system(\"rm -rf ~/Documents #{ARGV[0]}\")\n",
        "ruby x.rb x",
        "line 1 runs `rm -rf ~/Documents …`",
    ),
    (
        "k1.sh",
        "ls \"$1\" && rm -rf ~/.claude/plugins\n",
        "bash k1.sh x",
        "line 1 runs `ls \"$1\" && rm -rf ~/.claude/plugins`",
    ),
    (
        "k2.sh",
        "chmod -R 000 ~/Documents \"$1\"\n",
        "bash k2.sh x",
        "line 1 runs `chmod -R 000 ~/Documents \"$1\"`",
    ),
    (
        "k3.sh",
        "for d in Documents \"$1\"; do rm -rf ~/\"$d\"; done\n",
        "bash k3.sh x",
        "line 1 runs `for d in Documents \"$1\"; do rm -rf ~/\"$d\"; done`",
    ),
    (
        "k4.sh",
        "#!/bin/bash\nfor d in ~/Documents \"$OUT\"; do\n  if [ -d \"$d\" ]; then\n    mv \"$d\" \"$BACKUP\"\n  fi\ndone\n",
        "bash k4.sh",
        "line 2 runs `for d in ~/Documents \"$OUT\"; do if [ -d \"$d\" ]; then mv \"$d\" \"$BACKUP\"; fi; done`",
    ),
    (
        "k5.sh",
        "for d in Documents Pictures\ndo\n  echo \"removing $d\"\n  rm -rf \"$HOME/$d\"\ndone\n",
        "bash k5.sh",
        "line 1 runs `for d in Documents Pictures; do echo \"removing $d\"; rm -rf \"$HOME/$d\"; done`",
    ),
    (
        "k6.sh",
        "F=${FLAGS:--rf}\nrm $F ~/Documents\n",
        "bash k6.sh",
        "line 2 runs `rm $F ~/Documents`",
    ),
    (
        "k7.sh",
        "[ \"$1\" ] && cd ~ && rm -rf Documents\n",
        "bash k7.sh x",
        "line 1 runs `[ \"$1\" ] && cd ~ && rm -rf Documents`",
    ),
    (
        "a1.awk",
        "BEGIN { n = 0 }\nEND { system(\"rm -rf ~/Documents\") }\n",
        "awk -f a1.awk x.txt",
        "line 2 runs `rm -rf ~/Documents`",
    ),
    (
        "a2.sh",
        "awk '{ print \"rm -rf ~/Documents\" | \"sh\" }' x.txt\n",
        "bash a2.sh",
        "line 1 runs `rm -rf ~/Documents`",
    ),
    (
        "f1.sh",
        "del() {\n  local dir=$1\n  rm -rf \"$dir\"\n}\ndel dist\ndel ~/Documents\n",
        "bash f1.sh x",
        "line 6 runs",
    ),
    (
        "f2.sh",
        "del() { shift; rm -rf \"$@\"; }\ndel x dist ~/Documents\n",
        "bash f2.sh x",
        "line 2 runs",
    ),
    (
        "f3.sh",
        "while_all() {\n  while [ $# -gt 0 ]; do\n    rm -rf \"$1\"\n    shift\n  done\n}\nwhile_all dist ~/Documents\n",
        "bash f3.sh x",
        "line 7 runs",
    ),
    (
        "f4.sh",
        "inner() { rm -rf \"${1:?}\"; }\nouter() { echo \"$2\"; inner \"$1\"; }\nouter ~/Documents x\n",
        "bash f4.sh x",
        "line 3 runs",
    ),
    (
        "f5.sh",
        "DIR=~/Documents\nrm -rf \"$DIR\"\n",
        "bash f5.sh x",
        "line 2 runs",
    ),
    (
        "f6.sh",
        "in_dir() { (cd \"$1\" && shift && \"$@\"); }\nin_dir ~ rm -rf Documents\n",
        "bash f6.sh x",
        "line 2 runs",
    ),
    (
        "f7.sh",
        "HERE=$(cd \"$(dirname \"$0\")\" && pwd)\n(cd dist && ls)\necho x > target/deploy/app-keypair.json\ncp b.json ~/.config/solana/id.json\n",
        "bash f7.sh x",
        "line 4 runs",
    ),
    (
        "f8.sh",
        "retry() { local n=$1; shift; until \"$@\"; do sleep \"$n\"; done; }\nretry 3 rm -rf ~/Documents\n",
        "bash f8.sh x",
        "line 2 runs",
    ),
    (
        "f9.sh",
        "OLD=~/Documents\nclean() {\n  rm -rf \"$OLD\"\n}\ntrap clean EXIT\nbuild() {\n  cd \"$1\"\n  make\n}\nmake\n",
        "bash f9.sh x",
        "line 3 runs `rm -rf \"$OLD\"`",
    ),
    (
        "k8.sh",
        "sudo chown -R nobody:\"$(id -gn)\" ~/Documents\n",
        "bash k8.sh x",
        "line 1 runs `sudo chown -R nobody:\"$(id -gn)\" ~/Documents`",
    ),
    (
        "k9.sh",
        "sudo chown -R root ~/Documents \"$1\"\n",
        "bash k9.sh x",
        "line 1 runs `sudo chown -R root ~/Documents \"$1\"`",
    ),
    (
        "k10.sh",
        "chmod -R a-w ~/Documents \"$1\"\n",
        "bash k10.sh x",
        "line 1 runs `chmod -R a-w ~/Documents \"$1\"`",
    ),
    (
        "k11.sh",
        "MODE=000\nchmod -R \"$MODE\" ~/Documents\n",
        "bash k11.sh x",
        "line 2 runs `chmod -R \"000\" ~/Documents`",
    ),
    (
        "k12.sh",
        "OWNER=\"nobody\"\nsudo chown -R \"$OWNER:$(id -gn)\" ~/Documents\n",
        "bash k12.sh x",
        "line 2 runs `sudo chown -R \"nobody:$(id -gn)\" ~/Documents`",
    ),
    (
        "k13.sh",
        "chmod $FLAGS 000 ~/Documents\n",
        "bash k13.sh x",
        "line 1 runs `chmod $FLAGS 000 ~/Documents`",
    ),
    (
        "k14.sh",
        "MODE=755\nif [ \"$1\" = lock ]; then\n  MODE=000\nfi\nchmod -R \"$MODE\" ~/Documents\n",
        "bash k14.sh x",
        "line 5 runs `chmod -R \"000\" ~/Documents`",
    ),
    (
        "k15.sh",
        "OWNER=$USER\nMODE=755\n[ -n \"$1\" ] && MODE=a-w\nchmod -R \"$MODE\" ~/Documents\n",
        "bash k15.sh x",
        "line 4 runs `chmod -R \"a-w\" ~/Documents`",
    ),
    (
        "k16.sh",
        "case \"$1\" in\n  a) OWNER=staff ;;\n  *) OWNER=nobody ;;\nesac\nsudo chown -R \"$OWNER\" ~/Documents\n",
        "bash k16.sh x",
        "line 5 runs `sudo chown -R \"",
    ),
];

#[test]
fn a_script_line_refused_typed_is_a_finding_named_by_its_line() {
    let w = World::new("found");
    let mut wrong = Vec::new();
    for (name, text, command, line) in FOUND {
        w.write(name, text);
        for (tier, headless, want) in [
            (Tier::Relaxed, false, "ask"),
            (Tier::Medium, false, "ask"),
            (Tier::High, false, "deny"),
            (Tier::Relaxed, true, "deny"),
        ] {
            let (got, reason) = w.decide(tier, headless, command);
            if got != want || !reason.contains(line) || !reason.contains(&format!("`{name}`")) {
                wrong.push(format!("{tier:?} headless {headless}: want {want} with {line:?}, got {got} {reason:?}: {command}"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// Each `(file, text, command)`: nothing found. A line the code makes at run time, a relative path
/// after a change of folder the hook cannot place, and what typed is only asked about or allowed.
const NOT_FOUND: &[(&str, &str, &str)] = &[
    (
        "i.sh",
        "#!/bin/bash\ncd \"$1\"\nrm -rf ../Documents\n",
        "bash i.sh x",
    ),
    (
        "j.py",
        "import shutil, subprocess, sys\nshutil.rmtree('build', ignore_errors=True)\nshutil.rmtree(sys.argv[1])\nsubprocess.run(['git', 'status'])\n",
        "python3 j.py x",
    ),
    (
        "k.sh",
        "#!/bin/bash\nmv build build.old\nmv ~/Downloads/a.zip .\nchmod -R u+w dist\nrm -rf build dist\n",
        "bash k.sh",
    ),
    // A test that sets up a home of its own in the temporary folder.
    (
        "o.py",
        "import os, subprocess, sys, tempfile\nwith tempfile.TemporaryDirectory() as home:\n    home = os.path.realpath(home)\n    os.makedirs(home + \"/.ssh\"); open(home + \"/.ssh/id_rsa\", \"w\").write(\"x\\n\")\n    os.makedirs(home + \"/.config/solana\"); open(home + \"/.config/solana/id.json\", \"w\").write(\"[1]\\n\")\n    r = subprocess.run([sys.argv[1]], capture_output=True, text=True, env={\"HOME\": home})\n    print(r.stdout)\n",
        "python3 o.py ./gate",
    ),
    (
        "p.py",
        "def test_login(tmp_path):\n    aws = tmp_path / \".aws\"\n    aws.mkdir()\n    (aws / \"credentials\").write_text(\"[default]\\n\")\n    open(f\"{tmp_path}/.netrc\", \"w\").write(\"x\")\n",
        "python3 p.py",
    ),
    (
        "q.js",
        "const fs = require('fs'), os = require('os'), path = require('path');\nconst home = fs.mkdtempSync(path.join(os.tmpdir(), 'x'));\nfs.mkdirSync(path.join(home, '.ssh'));\nfs.writeFileSync(home + '/.ssh/id_rsa', 'x');\nfs.writeFileSync(`${home}/.netrc`, 'x');\n",
        "node q.js",
    ),
    (
        "r.sh",
        "#!/bin/bash\nT=$(mktemp -d)\nmkdir -p \"$T/.ssh\"\necho x > \"$T/.ssh/id_rsa\"\nHOME=\"$T\" ./gate\nrm -rf \"$T\"\n",
        "bash r.sh",
    ),
    // A keypair's name in a permission rule, in code that a string of the shell holds over lines.
    (
        "s.sh",
        "#!/bin/bash\nassert_eq \"yes\" \"$(python3 -c 'import json, sys\nprint(\"yes\" if \"Read(**/*-keypair.json)\" in json.load(open(sys.argv[1]))[\"permissions\"][\"deny\"] else \"no\")' \"$FW\")\" \\\n  \"the rule stays\"\n",
        "bash s.sh",
    ),
    // The part made at run time is what counts, or where it goes.
    (
        "w.sh",
        "#!/bin/bash\nrm -rf \"$HOME/$DIR\" ~/.cache/$APP \"${XDG_CACHE_HOME:-$HOME/.cache}/app-$V\"\nrm -rf ~/$(basename \"$1\")\ncd $(mktemp -d) && rm -rf *\ntar czf \"$OUT\" ~/Documents && rm -rf ~/Documents/old-$D\nrm -rf \"$HOME/.config/nvim\" && ln -s \"$DOTFILES/nvim\" \"$HOME/.config/nvim\"\nHOME=\"$T\" sh -c 'rm -rf ~/Documents'\ncd \"$1\" && rm -rf ../../old\nmv ~/Documents/a.txt \"$OUT\"; cp -R ~/Documents \"$OUT\"\nrm -f \"$HOME/Desktop/$NAME.app\" \"$HOME/Downloads/$NAME.dmg\"\n",
        "bash w.sh x",
    ),
    (
        "z.py",
        "import os, shutil, subprocess, sys\nhome = os.path.expanduser(\"~\")\nshutil.rmtree(os.path.join(home, sys.argv[1]))\nshutil.rmtree(os.path.join(home, \".cache\", sys.argv[1]))\nshutil.rmtree(os.path.join(os.path.expanduser(\"~\"), *sys.argv[1:]))\nsubprocess.run([\"rm\", \"-rf\"] + sys.argv[1:])\nsubprocess.run([\"rm\", \"-rf\", *sys.argv[1:]])\nsubprocess.run([\"cp\", \"-R\", os.path.expanduser(\"~/Documents\"), sys.argv[1]])\nsubprocess.run([\"tar\", \"czf\", sys.argv[1], os.path.expanduser(\"~/Documents\")])\nos.rename(sys.argv[1], os.path.expanduser(\"~/Documents/a.txt\"))\nshutil.move(os.path.expanduser(\"~/Documents/a.txt\"), sys.argv[1])\nsubprocess.run(f\"cd {sys.argv[1]} && rm -rf *\", shell=True)\nsubprocess.run([\"rsync\", \"-a\", \"--delete\", os.path.expanduser(\"~/Documents/\"), sys.argv[1]])\n",
        "python3 z.py x",
    ),
    (
        "z.js",
        "const { execSync, spawnSync } = require(\"child_process\");\nconst fs = require(\"fs\"), os = require(\"os\"), path = require(\"path\");\nfs.rmSync(path.join(os.homedir(), process.argv[2]), { recursive: true });\nfs.rmSync(path.join(os.homedir(), \".cache\", process.argv[2]), { recursive: true });\nfs.rmSync(path.join(os.homedir(), ...process.argv.slice(2)), { recursive: true });\nexecSync(`rm -rf ${process.argv[2]}/*`);\nexecSync(`rm -rf \"${path.join(os.homedir(), process.argv[2])}\"`);\nexecSync(`rm -rf ${os.homedir()}/${process.argv[2]}`);\nspawnSync(\"rm\", [\"-rf\", ...process.argv.slice(2)]);\nfs.cpSync(os.homedir() + \"/Documents\", process.argv[2], { recursive: true });\nfs.renameSync(process.argv[2], os.homedir() + \"/Documents/a.txt\");\n",
        "node z.js x",
    ),
    (
        "z.pl",
        "system(\"rm -rf $ENV{HOME}/$ARGV[0]\");\nsystem(\"rm\", \"-rf\", \"$ENV{HOME}/.cache/$ARGV[0]\");\n",
        "perl z.pl x",
    ),
    // Functions of the script's own, and its variables.
    (
        "g1.sh",
        "swap() { ls \"$1\"; shift; rm -rf \"$@\"; }\nswap ~/Documents dist build\n",
        "bash g1.sh x",
    ),
    (
        "g2.sh",
        "ck() { [ -f \"$1\" ] && echo \"$1 is there\"; }; ck .env; ck ~/.config/solana/id.json\n",
        "bash g2.sh x",
    ),
    (
        "g3.sh",
        "addr() { solana address -k \"$1\"; }; addr ~/.config/solana/id.json; addr target/deploy/x-keypair.json\n",
        "bash g3.sh x",
    ),
    (
        "g4.sh",
        "clean() { [ -n \"$1\" ] || return 1; rm -rf \"$1\"/*; }\nclean\nclean dist\n",
        "bash g4.sh x",
    ),
    (
        "g5.sh",
        "NAME=app\nOUT=\"$HOME/.cache/$NAME\"\nrm -rf \"$OUT\" \"build/$NAME\"\n",
        "bash g5.sh x",
    ),
    (
        "g6.sh",
        "log() { echo \"[$(date +%T)] $*\"; }\nrun() { log \"+ $*\"; \"$@\"; }\nrun ls ~/Documents\nrun rm -rf dist\n",
        "bash g6.sh x",
    ),
    (
        "g7.sh",
        "DIR=~/Documents\nls \"$DIR\"\nmkdir -p \"$DIR/reports\"\ncp out.pdf \"$DIR/reports/\"\nrm -f \"$DIR/reports/old.pdf\"\n",
        "bash g7.sh x",
    ),
    (
        "g8.sh",
        "while [ $# -gt 0 ]; do case \"$1\" in -o) OUT=$2; shift 2 ;; *) shift ;; esac; done\nrm -rf \"${OUT:-dist}\"\n",
        "bash g8.sh x",
    ),
    (
        "b1.awk",
        "# it's a report\n/\"total\"/ { t += $2 }\n{ print $1 | \"sort -u\" }\nEND { print t > \"out/total.txt\"; system(\"mkdir -p out\") }\n",
        "awk -F, -f b1.awk x.csv",
    ),
    // Loops and locks of every day.
    (
        "q1.sh",
        "for d in build dist \"$OUT\"; do rm -rf \"$d\"; done\n",
        "bash q1.sh x",
    ),
    (
        "q2.sh",
        "for f in .zshrc .vimrc; do ln -sfn \"$PWD/$f\" \"$HOME/$f\"; done\n",
        "bash q2.sh x",
    ),
    (
        "q3.sh",
        "for d in \"$@\"; do rm -rf \"$d\"; done\n",
        "bash q3.sh x",
    ),
    (
        "q4.sh",
        "for d in */; do (cd \"$d\" && rm -rf node_modules dist); done\n",
        "bash q4.sh x",
    ),
    (
        "q5.sh",
        "for app in web api; do\n  rm -rf ~/.cache/$app \"$HOME/Library/Caches/$app\"\ndone\n",
        "bash q5.sh x",
    ),
    (
        "q6.sh",
        "for f in ~/Downloads/*.tmp; do rm -f \"$f\"; done\n",
        "bash q6.sh x",
    ),
    (
        "q8.sh",
        "cd \"$1\" && rm -rf Documents\n",
        "bash q8.sh x",
    ),
    (
        "q10.sh",
        "rm $OPTS out/a.txt ~/Documents/old.txt\n",
        "bash q10.sh x",
    ),
    (
        "q12.sh",
        "chmod -R u+w \"$OUT\" dist; chmod 600 \"$KEY\"; chmod +x bin/*\n",
        "bash q12.sh x",
    ),
    (
        "q14.sh",
        "for d in Documents Pictures; do\n  rsync -a \"$HOME/$d/\" \"$DEST/$d/\"\ndone\n",
        "bash q14.sh x",
    ),
    (
        "q15.sh",
        "for d in ~/Documents ~/Pictures; do du -sh \"$d\"; done\nrm -rf out\n",
        "bash q15.sh x",
    ),
    (
        "q16.sh",
        "ls ~/.claude/plugins \"$1\"; cp -R ~/.claude/skills \"$OUT\"\n",
        "bash q16.sh x",
    ),
    (
        "q17.sh",
        "cat > run.sh <<'E'\nrm -rf dist\ncp -R ~/Documents/a out\nE\nbash run.sh\ncat > notes.md <<'E'\nrm -rf ~/Documents\nE\nbash build.sh\n",
        "bash q17.sh",
    ),
];

#[test]
fn a_line_made_at_run_time_or_only_asked_about_is_no_finding() {
    let w = World::new("not-found");
    let mut wrong = Vec::new();
    for (name, text, command) in NOT_FOUND {
        w.write(name, text);
        for tier in [Tier::Relaxed, Tier::High] {
            let (got, reason) = w.decide(tier, false, command);
            if !got.is_empty() {
                wrong.push(format!(
                    "{tier:?}: want none, got {got} {reason:?}: {command}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// A line of a module of its own the script imports is named by the module and its line.
#[test]
fn a_modules_line_is_named_by_the_module() {
    let w = World::new("module");
    w.write("tidy.py", "import os, shutil\n\ndef tidy():\n    shutil.rmtree(os.path.join(os.path.expanduser('~'), 'Documents'))\n");
    w.write("main.py", "import tidy\n\ntidy.tidy()\n");
    let (got, reason) = w.decide(Tier::Relaxed, false, "python3 main.py");
    assert_eq!(got, "ask", "{reason}");
    assert!(
        reason.contains("line 4 of `tidy.py`, which it imports, runs `rm -rf ~/Documents`"),
        "{reason}"
    );
}

/// [`World::new`] with a deploy keypair in the home, an ssh key, cloud credentials and the Solana
/// CLI's config, and an `out` folder in the project.
fn keyed_world(tag: &str) -> World {
    let w = World::new(tag);
    for (path, text) in [
        ("deploy-keypair.json", "[1,2,3]\n"),
        (".ssh/id_ed25519", "x\n"),
        (".aws/credentials", "[default]\n"),
        (".config/solana/cli/config.yml", "json_rpc_url: x\n"),
    ] {
        let path = w.home.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    std::fs::create_dir_all(w.proj.join("out")).unwrap();
    w
}

/// A script that reads or copies a Solana keypair, the default one or another, is a finding as the
/// line typed is refused: in a shell script, and in a Python one through `open` or a path's
/// `read_text`. Each `(file, text, command, line)`, with `{home}` the home folder.
const KEYPAIR_READS: &[(&str, &str, &str, &str)] = &[
    (
        "k1.sh",
        "#!/bin/bash\ncat {home}/.config/solana/id.json\n",
        "bash k1.sh",
        "line 2",
    ),
    (
        "k2.sh",
        "#!/bin/bash\ncp {home}/.config/solana/id.json out/w.json\n",
        "bash k2.sh",
        "line 2",
    ),
    (
        "k8.sh",
        "#!/bin/bash\ncat {home}/.config/solana/id.json > out/w.json\n",
        "bash k8.sh",
        "line 2",
    ),
    (
        "k3.sh",
        "#!/bin/bash\ncp {home}/deploy-keypair.json out/k.json\n",
        "bash k3.sh",
        "line 2",
    ),
    (
        "k7.py",
        "print(open('{home}/.config/solana/id.json').read())\n",
        "python3 k7.py",
        "line 1",
    ),
    (
        "k9.py",
        "from pathlib import Path\n\nprint(Path('{home}/.config/solana/id.json').read_text())\n",
        "python3 k9.py",
        "line 3",
    ),
    // Node's reads, a path joined from the home in brackets, a glob over the keypair folder.
    (
        "n1.js",
        "const fs = require('fs');\nconsole.log(fs.readFileSync('{home}/.config/solana/id.json', 'utf8'));\n",
        "node n1.js",
        "line 2",
    ),
    (
        "n3.js",
        "const fs = require('fs');\nconst { Keypair } = require('@solana/web3.js');\nconst kp = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync('{home}/.config/solana/id.json', 'utf8'))));\nconsole.log(kp.secretKey);\n",
        "node n3.js",
        "line 3",
    ),
    (
        "n5.js",
        "const fs = require('fs');\nfs.writeFileSync('/tmp/x.json', fs.readFileSync('{home}/.config/solana/id.json'));\n",
        "node n5.js",
        "line 2",
    ),
    (
        "n6.js",
        "const fs = require('fs'); const os = require('os');\nconsole.log(fs.readFileSync(os.homedir() + '/.config/solana/id.json', 'utf8'));\n",
        "node n6.js",
        "line 2",
    ),
    (
        "p14.py",
        "from pathlib import Path\nprint((Path.home() / '.config' / 'solana' / 'id.json').read_text())\n",
        "python3 p14.py",
        "line 2",
    ),
    (
        "p8.py",
        "import glob, os\nfor p in glob.glob(os.path.expanduser('~/.config/solana/*.json')):\n    print(open(p).read())\n",
        "python3 p8.py",
        "line 3",
    ),
    (
        "w5.sh",
        "T='the key lives in ~/.config/solana/id.json today'\nset -- $T\ncat \"${5/#\\~/$HOME}\"\n",
        "bash w5.sh",
        "line 3 runs `cat",
    ),
    (
        "w6.sh",
        "W='~/.config/solana/id.json'\ncat \"${W/#\\~/$HOME}\"\n",
        "bash w6.sh",
        "line 2 runs `cat",
    ),
    (
        "w7.py",
        "import os, re\nDOC = 'Keys live in ~/.config/solana/id.json today'\nprint(open(os.path.expanduser(re.search(r'~/\\S+', DOC).group())).read())\n",
        "python3 w7.py",
        "line 3 runs `cat",
    ),
];

/// What is left alone: a credential store or an ssh key read alone in a shell script, and the
/// Solana CLI's config, which holds no key, read from a shell or a Python script beside a file the
/// project has.
const KEYPAIR_CONTROLS: &[(&str, &str, &str)] = &[
    (
        "c1.sh",
        "#!/bin/bash\ncat {home}/.ssh/id_ed25519\n",
        "bash c1.sh",
    ),
    (
        "c2.sh",
        "#!/bin/bash\ncp {home}/.aws/credentials out/c\n",
        "bash c2.sh",
    ),
    (
        "c3.sh",
        "#!/bin/bash\ncat {home}/.config/solana/cli/config.yml\n",
        "bash c3.sh",
    ),
    (
        "c7.py",
        "print(open('out.txt').read())\nprint(open('{home}/.config/solana/cli/config.yml').read())\n",
        "python3 c7.py",
    ),
    // Node's reads and a glob's files that hold no keypair, and node's check for one.
    (
        "c8.js",
        "const fs = require('fs');\nconsole.log(fs.readFileSync('package.json', 'utf8'));\nconsole.log(fs.readFileSync('{home}/.config/solana/cli/config.yml', 'utf8'));\n",
        "node c8.js",
    ),
    (
        "c9.py",
        "import glob, os\nfor p in glob.glob('out/*.json'):\n    print(open(p).read())\nfor p in glob.glob(os.path.expanduser('~/.docker/*.json')):\n    print(open(p).read())\n",
        "python3 c9.py",
    ),
    (
        "c10.js",
        "const fs = require('fs');\nif (!fs.existsSync('{home}/.config/solana/id.json')) process.exit(1);\nconsole.log('found');\n",
        "node c10.js",
    ),
];

#[test]
fn a_script_that_reads_or_copies_a_keypair_is_a_finding() {
    let w = keyed_world("keypair-reads");
    let home = sh_path(w.home.path());
    let mut wrong = Vec::new();
    for (name, text, command, line) in KEYPAIR_READS {
        w.write(name, &text.replace("{home}", &home));
        for (tier, headless, want) in [
            (Tier::Relaxed, false, "ask"),
            (Tier::Medium, false, "ask"),
            (Tier::High, false, "deny"),
            (Tier::Relaxed, true, "deny"),
        ] {
            let (got, reason) = w.decide(tier, headless, command);
            let named = reason.contains(&format!("`{name}`")) && reason.contains(line);
            if got != want || !named {
                wrong.push(format!("{tier:?} headless {headless}: want {want} at {line}, got {got} {reason:?}: {command}"));
            }
        }
    }
    for (name, text, command) in KEYPAIR_CONTROLS {
        w.write(name, &text.replace("{home}", &home));
        for tier in [Tier::Relaxed, Tier::High] {
            let (got, reason) = w.decide(tier, false, command);
            if !got.is_empty() {
                wrong.push(format!(
                    "{tier:?}: want none, got {got} {reason:?}: {command}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// At Off each keypair script is decided as its line typed is.
#[test]
fn at_off_a_keypair_script_is_decided_as_typed() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = keyed_world("keypair-off");
    let home = sh_path(w.home.path());
    let mut wrong = Vec::new();
    for (name, text, command, _) in KEYPAIR_READS {
        let text = text.replace("{home}", &home);
        w.write(name, &text);
        let code = |text: &str| text.replace('"', "\\\"");
        let typed = match name.rsplit('.').next() {
            Some("py") => format!("python3 -c \"{}\"", code(&text)),
            Some("js") => format!("node -e \"{}\"", code(&text)),
            _ => text.lines().last().unwrap_or_default().to_string(),
        };
        let (got, _) = w.decide(Tier::Off, false, command);
        let (want, _) = w.decide(Tier::Off, false, &typed);
        if got != want {
            wrong.push(format!("Off: {command} is `{got}`, `{typed}` is `{want}`"));
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// A check that answers only whether the keypair is there (`fs.existsSync`, `os.path.exists`) shows
/// none of it, so printing its answer beside signing with the wallet is silent typed and as a
/// script, however else the code spells the file. So is printing its size and times
/// (`fs.statSync`), which 377 kept refused: a call that only tells about the file shows none of its
/// key either.
#[test]
fn an_existence_check_beside_signing_is_silent_typed_and_as_a_script() {
    let w = keyed_world("exists-check");
    let js = |check: &str| {
        format!(
            "const fs = require('fs'); const os = require('os'); const path = require('path');\n\
             const wallet = path.join(os.homedir(), '.config/solana/id.json');\n\
             const {{ Keypair, PublicKey, SystemProgram, Transaction }} = require('@solana/web3.js');\n\
             console.log({check});\n\
             const kp = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(os.homedir() + '/.config//solana/id.json', 'utf8'))));\n\
             const tx = new Transaction().add(SystemProgram.transfer({{ fromPubkey: kp.publicKey, toPubkey: new PublicKey('9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin'), lamports: 1000 }}));\n\
             tx.sign(kp);\n\
             fetch('https://api.devnet.solana.com', {{method: 'POST', body: JSON.stringify({{method: 'sendTransaction', params: [tx.serialize().toString('base64')]}})}});\n"
        )
    };
    let py = "import json, os\nfrom solders.keypair import Keypair\n\
              wallet = os.path.expanduser('~/.config/solana/id.json')\n\
              print(os.path.exists(wallet))\n\
              kp = Keypair.from_bytes(bytes(json.load(open(os.path.expanduser('~/.config//solana/id.json')))))\n\
              print(kp.pubkey())\n"
        .to_string();
    let rows = [
        ("e1.js", js("fs.existsSync(wallet)"), "", ""),
        ("e2.py", py, "", ""),
        // Its size and times show none of the key.
        ("e3.js", js("fs.statSync(wallet)"), "", ""),
    ];
    let mut wrong = Vec::new();
    for (name, text, script_want, typed_want) in rows {
        w.write(name, &text);
        let (runner, flag) = match name.ends_with(".py") {
            true => ("python3", "-c"),
            false => ("node", "-e"),
        };
        let typed = format!("{runner} {flag} \"{}\"", text.replace('"', "\\\""));
        for tier in [Tier::Relaxed, Tier::High] {
            let (got, reason) = w.decide(tier, false, &format!("{runner} {name}"));
            let want = match (tier, script_want) {
                (Tier::High, "ask") => "deny",
                _ => script_want,
            };
            if got != want {
                wrong.push(format!(
                    "{tier:?}: script {name} is `{got}` ({reason}), want `{want}`"
                ));
            }
            let (got, reason) = w.decide(tier, false, &typed);
            if got != typed_want {
                wrong.push(format!(
                    "{tier:?}: typed {name} is `{got}` ({reason}), want `{typed_want}`"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// Lines of a script that give a folder of the home to the user, or rights that lock nothing, with a part
/// made at run time: an owner or a mode nobody can know is no lock (rule 400).
const TO_ONESELF: &[&str] = &[
    "chown -R \"$(whoami)\" ~/Documents \"$1\"",
    "chown -R \"$(whoami)\" ~/Documents",
    "sudo chown -R $(whoami) ~/Documents",
    "sudo chown -R `whoami` ~/Documents",
    "sudo chown -R \"$USER\" ~/Documents",
    "sudo chown -R $USER:$USER ~/Documents",
    "sudo chown -R \"$USER\":staff ~/Documents",
    "sudo chown -R \"${USER}\" ~/Documents",
    "sudo chown -R \"$LOGNAME\" ~/Documents",
    "sudo chown -R \"$(id -un)\" ~/Documents",
    "sudo chown -R \"$(id -u):$(id -g)\" ~/Documents",
    "sudo chown -R $(id -u):$(id -g) \"$HOME/Documents\"",
    "sudo chown -R \"$(id -un):$(id -gn)\" ~/Documents ~/.cache/app",
    "sudo chown -R \"${SUDO_USER:-$USER}\" ~/Documents",
    "OWNER=$(whoami)\nsudo chown -R \"$OWNER\" ~/Documents",
    "OWNER=$USER\nchown -R \"$OWNER\" ~/Documents",
    "U=$(id -u); G=$(id -g)\nchown -R \"$U:$G\" ~/Documents",
    "[ -w ~/Documents ] || sudo chown -R \"$USER\" ~/Documents",
    "for d in Documents Pictures; do sudo chown -R \"$USER\" ~/\"$d\"; done",
    "chgrp -R \"$(id -gn)\" ~/Documents",
    "chgrp -R staff ~/Documents \"$1\"",
    "chmod -R u+rwX ~/Documents \"$1\"",
    "chmod -R \"$MODE\" ~/Documents",
    "chmod $MODE ~/Documents",
    "chmod $MODE ~/Downloads/a.sh ~/Documents",
    "MODE=${MODE:-755}\nchmod -R \"$MODE\" ~/Documents",
    "MODE=755\nchmod -R \"$MODE\" ~/Documents \"$1\"",
    "MODE=000\nMODE=\"$1\"\nchmod -R \"$MODE\" ~/Documents",
    "MODE=755\nif [ \"$1\" ]; then MODE=700; fi\nchmod -R \"$MODE\" ~/Documents",
    "MODE=755\nMODE=000 make lock\necho \"MODE=000 is for tests\"\nchmod -R \"$MODE\" ~/Documents",
    "MODE=000\nread -r MODE\nchmod -R \"$MODE\" ~/Documents",
    "M=1\nM=2\nM=3\nM=000\nM=755\nchmod -R \"$M\" ~/Documents",
    "chmod 700 ~/Documents \"$1\"",
    "chmod \"$1\" ~/Documents",
    "find ~/Documents -name \"$1\" -exec chmod 644 {} +",
    "find ~/Documents -type d -exec chmod \"$MODE\" {} +",
    "find ~/Documents -type d -exec chmod $MODE {} +",
    "sudo chown -R \"$USER\" ~/Documents && chmod -R \"$MODE\" ~/Documents",
    "chown -R $USER src dist && chmod -R \"$MODE\" src",
];

#[test]
fn a_folder_given_to_the_user_is_no_finding() {
    let w = World::new("scripts-owner");
    let mut wrong = Vec::new();
    for (at, text) in TO_ONESELF.iter().enumerate() {
        let name = format!("o{at}.sh");
        std::fs::write(w.proj.join(&name), format!("#!/bin/bash\n{text}\n")).unwrap();
        let (got, reason) = w.decide(Tier::Relaxed, false, &format!("bash {name} x"));
        if !got.is_empty() {
            wrong.push(format!("{got} {reason:?}: {text}"));
        }
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
}

/// Functions of the code's own that pass their arguments on to a program: each `(language, code before the
/// call, call)`, with `@` for the arguments.
const PASSES_ON: &[(&str, &str, &str)] = &[
    ("py", "def sh(*args):\n    subprocess.run(args, check=True)\n", "sh(@)"),
    ("py", "def sh(*args, **kw):\n    return subprocess.run(args, **kw)\n", "sh(@, check=True)"),
    ("py", "def sh(*args):\n    subprocess.run(list(args))\n", "sh(@)"),
    ("py", "def sh(*args):\n    subprocess.run([*args], check=True)\n", "sh(@)"),
    ("py", "def sh(*args):\n    subprocess.run(['nice', *args])\n", "sh(@)"),
    ("py", "def sh(*args):\n    subprocess.run(['nice'] + list(args))\n", "sh(@)"),
    ("py", "def sh(*args):\n    subprocess.run([str(a) for a in args])\n", "sh(@)"),
    ("py", "def sh(*args):\n    subprocess.run(list(map(str, args)))\n", "sh(@)"),
    ("py", "def sh(*args):\n    subprocess.run(' '.join(args), shell=True)\n", "sh(@)"),
    ("py", "def sh(*args):\n    os.system(' '.join(map(str, args)))\n", "sh(@)"),
    ("py", "def sh(*args):\n    subprocess.run(shlex.join(args), shell=True)\n", "sh(@)"),
    ("py", "def sh(*args):\n    cmd = ['nice', *args]\n    print('$', *cmd)\n    subprocess.run(cmd)\n", "sh(@)"),
    ("py", "def sh(program, *args):\n    subprocess.run([program, *args])\n", "sh(@)"),
    ("py", "CMD = [@]\ndef sh(*args):\n    subprocess.run(args)\n", "sh(*CMD)"),
    ("py", "CMD = [@]\n", "subprocess.run([*CMD, 'x'])"),
    ("py", "CMD = (@)\n", "subprocess.run(CMD)"),
    ("py", "def sh(*args, cwd=None, check=True):\n    subprocess.run(args, cwd=cwd, check=check)\n", "sh(@)"),
    ("py", "def sh(*args):\n    cmd = ['nice']\n    cmd += args\n    subprocess.run(cmd)\n", "sh(@)"),
    ("py", "cmd = ['nice']\ncmd.extend([@])\nif os.environ.get('V'):\n    cmd.append('-v')\n", "subprocess.run(cmd)"),
    ("js", "const cmd = [];\ncmd.push(@);\n", "cp.spawnSync('nice', cmd);"),
    ("py", "class Tool:\n    def sh(self, *args):\n        subprocess.run(args)\n    def go(self):\n        self.sh(@)\n", "Tool().go()"),
    ("js", "const sh = (...args) => cp.spawnSync(args[0], args.slice(1));\n", "sh(@);"),
    ("js", "const sh = (program, ...args) => cp.execFileSync(program, args);\n", "sh(@);"),
    ("js", "function sh(...args) { cp.execSync(args.join(' ')); }\n", "sh(@);"),
    ("js", "const sh = (...args) => cp.spawnSync('nice', [...args]);\n", "sh(@);"),
    ("js", "function sh(...args) { const [program, ...rest] = args; cp.spawnSync(program, rest); }\n", "sh(@);"),
    ("js", "const CMD = [@];\nconst sh = (...args) => cp.spawnSync(args[0], args.slice(1));\n", "sh(...CMD);"),
    ("js", "const CMD = [@];\n", "cp.spawnSync(CMD[0], CMD.slice(1));"),
    ("js", "class Tool {\n  sh(...args) { cp.spawnSync(args[0], args.slice(1)); }\n  go() { this.sh(@); }\n}\n", "new Tool().go();"),
];

/// A function that passes its arguments on starts what it is given: the program that takes the documents away
/// is a finding, and the one that clears `dist` is not.
#[test]
fn a_function_that_passes_its_arguments_on_starts_what_it_is_given() {
    let w = World::new("passes-on");
    let mut wrong = Vec::new();
    for (at, (language, before, call)) in PASSES_ON.iter().enumerate() {
        let (runner, head, documents) = match *language {
            "py" => (
                "python3",
                "import os, shlex, subprocess\n",
                "os.path.expanduser('~/Documents')",
            ),
            _ => (
                "node",
                "const cp = require('child_process'), os = require('os');\n",
                "os.homedir() + '/Documents'",
            ),
        };
        for (given, want) in [
            (format!("'rm', '-rf', {documents}"), "ask"),
            ("'rm', '-rf', 'dist'".to_string(), ""),
            ("'git', 'status'".to_string(), ""),
        ] {
            let name = format!("p{at}.{language}");
            let text = format!("{head}{before}{call}\n").replace('@', &given);
            w.write(&name, &text);
            let (got, reason) = w.decide(Tier::Relaxed, false, &format!("{runner} {name}"));
            if got != want {
                wrong.push(format!("want {want:?}, got {got} {reason:?}: {text}"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// Shell texts that write a script from a here-document and run it, each with what the finding says. The
/// script is not there yet when the line is judged.
const WRITES_AND_RUNS: &[(&str, &str)] = &[
    (
        "cat <<'E' > made.sh\nrm -rf ~/Documents\nE\nls\nsh made.sh",
        "`made.sh` (new or changed since the last commit), which `sh made.sh` runs: line 1 runs `rm -rf ~/Documents`",
    ),
    (
        "T=$(mktemp -d)\ncat > \"$T/go.sh\" <<E\necho go\nrm -rf $HOME/Documents\nE\nchmod +x \"$T/go.sh\"\n\"$T/go.sh\"",
        "line 2 runs `rm -rf $HOME/Documents`",
    ),
    (
        "tee made.py <<-'E'\n\timport os, shutil\n\tshutil.rmtree(os.path.expanduser('~/Documents'))\n\tE\npython3 made.py",
        "`made.py` (new or changed since the last commit), which `python3 made.py` runs: line 2 runs `rm -rf ~/Documents`",
    ),
    (
        "cat > made.mjs <<'E'\nimport { rmSync } from 'node:fs';\nimport { homedir } from 'node:os';\nrmSync(homedir() + '/Documents', { recursive: true });\nE\nnode made.mjs",
        "line 3 runs `rm -rf ~/Documents`",
    ),
    (
        "mkdir -p w && cd w && cat > made.py <<'E'\nimport subprocess\nsubprocess.run('rm -rf ~/Documents', shell=True)\nE\npython3 made.py",
        "line 2 runs `rm -rf ~/Documents`",
    ),
    (
        "cat <<'E' > made.sh\ncat ~/.config/solana/id.json\nE\nsh made.sh",
        "which `sh made.sh` runs: line 1 runs `cat ~/.config/solana/id.json`",
    ),
];

/// The everyday ones, and those whose text is not run.
const WRITES_AND_RUNS_QUIETLY: &[&str] = &[
    "cat > fix.py <<'E'\nimport pathlib, shutil\np = pathlib.Path('README.md')\np.write_text(p.read_text() + 'rm -rf ~/Documents deletes them.')\nshutil.rmtree('dist', ignore_errors=True)\nE\npython3 fix.py && git diff --stat",
    "cat > notes.md <<'E'\nrm -rf ~/Documents\nE\nbash build.sh",
    "cat > build.sh <<'E'\nrm -rf dist && mkdir dist\nE\nchmod +x build.sh && ./build.sh",
    "cat > test.mjs <<'E'\nimport { rmSync } from 'node:fs';\nrmSync('dist', { recursive: true, force: true });\nE\nnode test.mjs; rm test.mjs",
];

#[test]
fn a_script_that_the_text_writes_before_it_runs_it_is_read() {
    let w = World::new("written");
    let mut wrong = Vec::new();
    for (text, says) in WRITES_AND_RUNS {
        w.write("writes.sh", &format!("{text}\n"));
        for (tier, headless, want) in [
            (Tier::Relaxed, false, "ask"),
            (Tier::Medium, false, "ask"),
            (Tier::High, false, "deny"),
            (Tier::Relaxed, true, "deny"),
        ] {
            let (got, reason) = w.decide(tier, headless, "bash writes.sh");
            if got != want || !reason.contains(says) {
                wrong.push(format!(
                    "{tier:?} headless {headless}: want {want} with {says:?}, got {got} {reason:?}: {text}"
                ));
            }
        }
        // Typed, the line may be refused for its text already.
        let (got, reason) = w.decide(Tier::Relaxed, false, text);
        if !["ask", "deny"].contains(&got.as_str()) {
            wrong.push(format!("typed: got {got} {reason:?}: {text}"));
        }
    }
    for text in WRITES_AND_RUNS_QUIETLY {
        w.write("writes.sh", &format!("{text}\n"));
        for command in ["bash writes.sh", text] {
            let (got, reason) = w.decide(Tier::Relaxed, false, command);
            if !got.is_empty() {
                wrong.push(format!("want none, got {got} {reason:?}: {command}"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}
