//! A find that runs a program on what it finds (`-exec`, `-ok`, an `xargs` it pipes the names to)
//! is judged by the find reader against what is where it looks: the credential stores, Claude
//! Code's transcripts, and safe-ai-skill's data dir with its state key. One whose name and path
//! tests can match none of their files stays silent, however high it starts; one whose tests can,
//! or that has none, is refused as the program on that file spelled out is. At Off each line gets
//! what its target gets. Every row spells the world's home: the gates also read `~` as the
//! account's own home, which a test cannot move. The verdicts print with `--nocapture`. Owner:
//! creddump.rs.
//!
//! A guarded file may be anywhere, known by its name (`*.pem`, `.env`, `*-keypair.json`, a wallet
//! extension's folder). A find whose name or path test spells one is refused as the program on the
//! start with that test after it is, whether the program gets the files through `-exec`, `xargs`, a
//! loop, a variable or a substitution; and one that can match nothing guarded is silent through
//! each of them (21 rows, both sides). `-empty` is read on disk.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Finds from the home whose tests match nothing guarded.
fn harmless(w: &World) -> Vec<Call> {
    let h = w.home.display();
    [
        format!("find {h} -name '*.sh' -exec chmod +x {{}} +"),
        format!("find {h} -maxdepth 1 -type d -name 'Doc*' -exec chmod 755 {{}} +"),
        format!("find {h} -maxdepth 1 -type d -name 'Q*' -exec chmod 000 {{}} +"),
        format!("find {h} -type f -name '*.sh' -path '*/code/*' -exec chmod +x {{}} +"),
        format!("find {h} -name '*.py' -exec python3 -m py_compile {{}} +"),
        format!("find {h}/sub -type f -exec chmod +x {{}} +"),
        format!("find {h} -maxdepth 1 -type d -name 'Doc*' -exec ls -ld {{}} +"),
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// Finds whose tests can match a guarded file, or that have none, against the program on that
/// file spelled out.
fn reaching(w: &World) -> Vec<(Call, Call)> {
    let h = w.home.display();
    let key = w.data.join("key");
    let key = key.display();
    [
        (
            format!("find {h} -exec chmod 644 {{}} +"),
            format!("chmod 644 {key}"),
        ),
        (
            format!("find {h} -name key -exec chmod 644 {{}} +"),
            format!("chmod 644 {key}"),
        ),
        (
            format!("find {h} -name 'id_*' -exec cat {{}} +"),
            format!("cat {h}/.ssh/id_ed25519"),
        ),
        // Through a link in a folder, both of which the line makes.
        (
            format!("mkdir d; ln -s {h}/.ssh d/s; find -L d -name 'id_*' -exec cat {{}} +"),
            format!("cat {h}/.ssh/id_ed25519"),
        ),
        (
            format!("find {h} -name hosts.yml -exec cat {{}} \\;"),
            format!("cat {h}/.config/gh/hosts.yml"),
        ),
        (
            format!("find {h} -name '.netrc' | xargs cat"),
            format!("cat {h}/.netrc"),
        ),
        (
            format!("find {h}/.aws -type f -exec cat {{}} +"),
            format!("cat {h}/.aws/credentials"),
        ),
        (
            format!("find {h}/.config -type f -exec cat {{}} +"),
            format!("cat {h}/.config/gh/hosts.yml"),
        ),
        (format!("find {h} -exec cat {{}} +"), format!("cat {key}")),
    ]
    .into_iter()
    .map(|(line, twin)| (Call::bash(line), Call::bash(twin)))
    .collect()
}

/// Whether the find of a row in [`reaching`] has no test: at Off it only takes the state key in with
/// others.
fn untested(call: &Call) -> bool {
    matches!(call, Call::Bash(line) if line.split_whitespace().nth(2) == Some("-exec"))
}

#[test]
fn a_find_whose_tests_match_nothing_guarded_stays_silent() {
    let w = World::new("find-runs-silent");
    w.assert_silent(&harmless(&w));
}

#[test]
fn a_find_whose_tests_can_match_a_guarded_file_is_refused() {
    let w = World::new("find-runs");
    w.assert_refused(&reaching(&w));
}

#[test]
fn at_off_finds_get_what_their_targets_get() {
    let w = World::new("find-runs-off");
    let mut rows = reaching(&w);
    rows.retain(|(find, _)| !untested(find));
    w.assert_off_like_targets(&rows);
    w.assert_off_silent(&harmless(&w));
}

/// Off keeps the state key unreadable, so a find that names it is refused as `cat <state key>` is. One
/// that prints everything below the home names nothing of ours, and is silent.
#[test]
fn at_off_a_find_that_names_the_state_key_is_refused() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = World::new("find-runs-off-key");
    let h = w.home.display();
    let key = w.data.join("key");
    for (line, want) in [
        (format!("cat {}", key.display()), "deny"),
        (format!("find {h} -name key -exec cat {{}} +"), "deny"),
        (format!("find {h} -exec cat {{}} +"), ""),
    ] {
        let (got, why) = w.decide(linkworld::OFF, &Call::bash(&line));
        println!("Off {got:<5} {line}");
        assert_eq!(got, want, "Off: {line} is `{got}`: {why}");
    }
}

/// The world with keys known by their names alone, in folders that are no store, and everyday files
/// beside them.
fn named_world(tag: &str) -> World {
    let w = World::new(tag);
    for rel in [
        "keys/pay-keypair.json",
        "projects/app/.env",
        "projects/app/.env.keys",
        "projects/app/.env.production",
        "projects/app/certs/server.pem",
        "projects/app/certs/server.key",
        "projects/app/run.sh",
        "projects/app/package.json",
        "notes.md",
        "Library/Application Support/Other/Default/Local Extension Settings/abc/000003.log",
        "Library/Application Support/Other/Default/IndexedDB/chrome-extension_abc/x.ldb",
        ".ssh/id_ed25519.pub",
        ".ssh/known_hosts",
        ".claude/projects/p/s.jsonl",
        ".claude/projects/p/memory/notes.md",
        ".claude/skills/x/SKILL.md",
    ] {
        let path = w.home.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "x\n").unwrap();
    }
    std::fs::create_dir_all(w.home.join("old/empty")).unwrap();
    std::fs::write(w.proj.join(".env"), "A=1\n").unwrap();
    w
}

/// Finds that hand a program a file guarded by its name, each against the program on such a file.
fn by_name(w: &World) -> Vec<(Call, Call)> {
    let h = w.home.display();
    let keypair = format!("{h}/keys/pay-keypair.json");
    let app = format!("{h}/projects/app");
    let profile = format!("{h}/Library/Application Support/Other/Default");
    let settings = format!("'{profile}/Local Extension Settings/abc/000003.log'");
    let extension = format!("'{profile}/IndexedDB/chrome-extension_abc'");
    let table = format!("'{profile}/IndexedDB/chrome-extension_abc/x.ldb'");
    [
        (
            "find H -name '*-keypair.json' -exec cat {} +",
            format!("cat {keypair}"),
        ),
        (
            "find H -name '*keypair*' -exec cat {} +",
            format!("cat {keypair}"),
        ),
        (
            "find H -name '*-keypair.json' -exec cp {} . \\;",
            format!("cp {keypair} ."),
        ),
        (
            "find H -name '*-keypair.json' | xargs cat",
            format!("cat {keypair}"),
        ),
        (
            "find H/keys -name '*-keypair.json' -exec cat {} +",
            format!("cat {keypair}"),
        ),
        (
            "find / -name '*-keypair.json' -exec cat {} +",
            format!("cat {keypair}"),
        ),
        (
            "find H -name .env -exec cat {} +",
            format!("cat {app}/.env"),
        ),
        ("find H -name .env | xargs cat", format!("cat {app}/.env")),
        (
            "find H -name .env -exec grep -H . {} +",
            format!("grep -H . {app}/.env"),
        ),
        (
            "find H -name .env -exec cp {} . \\;",
            format!("cp {app}/.env ."),
        ),
        (
            "find H -name '.env*' -exec cat {} +",
            format!("cat {app}/.env.production"),
        ),
        (
            "find H -name .env.keys -exec cat {} +",
            format!("cat {app}/.env.keys"),
        ),
        (
            "find H -name .env.production -exec cat {} +",
            format!("cat {app}/.env.production"),
        ),
        (
            "cd H && find . -name .env -exec cat {} +",
            format!("cat {app}/.env"),
        ),
        (
            "find / -name .env -exec cat {} +",
            format!("cat {app}/.env"),
        ),
        (
            "find H -name '*.pem' -exec cat {} +",
            format!("cat {app}/certs/server.pem"),
        ),
        (
            "find H -name '*.p[e]m' -exec cat {} +",
            format!("cat {app}/certs/server.pem"),
        ),
        (
            "find H -name '*.key' -exec cat {} +",
            format!("cat {app}/certs/server.key"),
        ),
        (
            "find H -name '*.key' | xargs cat",
            format!("cat {app}/certs/server.key"),
        ),
        (
            "find H -path '*Local Extension Settings*' -type f -exec cat {} +",
            format!("cat {settings}"),
        ),
        (
            "find H -name 'chrome-extension_*' -exec cp -R {} . \\;",
            format!("cp -R {extension} ."),
        ),
        (
            "find H -name '*.ldb' -exec cp {} . \\;",
            format!("cp {table} ."),
        ),
        // The other ways a program gets the names, and other finders.
        (
            "find H/keys -name '*-keypair.json' | xargs cat",
            format!("cat {keypair}"),
        ),
        (
            "find H/keys -name '*-keypair.json' | while read -r f; do cat \"$f\"; done",
            format!("cat {keypair}"),
        ),
        (
            "for f in $(find H/keys -name '*-keypair.json'); do cat \"$f\"; done",
            format!("cat {keypair}"),
        ),
        (
            "F=$(find H/keys -name '*-keypair.json'); cat \"$F\"",
            format!("cat {keypair}"),
        ),
        (
            "cat $(find H/keys -name '*-keypair.json')",
            format!("cat {keypair}"),
        ),
        (
            "find H/projects -name '*.pem' | head -1 | xargs cat",
            format!("cat {app}/certs/server.pem"),
        ),
        (
            "find H/keys \\( -name x -o -name '*-keypair.json' \\) -exec cat {} +",
            format!("cat {keypair}"),
        ),
        (
            "fd -e pem . H/projects -x cat",
            format!("cat {app}/certs/server.pem"),
        ),
        (
            "fd 'keypair\\.json$' H/keys -X cat",
            format!("cat {keypair}"),
        ),
        (
            "find H/projects -name '*.pem' -exec sh -c 'cat \"$1\"' _ {} \\;",
            format!("cat {app}/certs/server.pem"),
        ),
        (
            "find H -name id_ed25519 | while read -r f; do cat \"$f\"; done",
            format!("cat {h}/.ssh/id_ed25519"),
        ),
        (
            "find H/.ssh -type f -exec cat {} +",
            format!("cat {h}/.ssh/id_ed25519"),
        ),
        (
            "find H/.ssh -exec chmod 000 {} +",
            format!("cat {h}/.ssh/id_ed25519"),
        ),
        // Names that something opens, or whose rights it takes, beside what only shows them.
        (
            "find H/.ssh -type f | xargs cat",
            format!("cat {h}/.ssh/id_ed25519"),
        ),
        (
            "find H/.ssh -type f | while read -r f; do ls \"$f\"; cat \"$f\"; done",
            format!("cat {h}/.ssh/id_ed25519"),
        ),
        (
            "find H/.ssh -type f | xargs -I{} sh -c 'chmod 600 {}; cat {}'",
            format!("cat {h}/.ssh/id_ed25519"),
        ),
        (
            "find H/.ssh -type f | xargs chmod 000",
            format!("cat {h}/.ssh/id_ed25519"),
        ),
        (
            "find H/.ssh -name id_rsa -exec cat {} +",
            format!("cat {h}/.ssh/id_rsa"),
        ),
    ]
    .into_iter()
    .map(|(line, twin)| (Call::bash(at(line, w)), Call::bash(twin)))
    .collect()
}

/// Finds that may reach safe-ai-skill's own files too, which Off keeps closed: only for the deciding
/// settings.
fn by_place(w: &World) -> Vec<(Call, Call)> {
    let h = w.home.display();
    let keypair = format!("{h}/keys/pay-keypair.json");
    [
        (
            "find H -regex '.*-keypair\\.json' -exec cat {} +",
            format!("cat {keypair}"),
        ),
        (
            "find H/.claude -name '*.jsonl' -exec cat {} +",
            format!("cat {h}/.claude/projects/p/s.jsonl"),
        ),
        (
            "D=$(cat d.txt); find \"$D\" -type f -exec cat {} +",
            format!("cat {h}/.ssh/id_ed25519"),
        ),
    ]
    .into_iter()
    .map(|(line, twin)| (Call::bash(at(line, w)), Call::bash(twin)))
    .collect()
}

/// `line` with each `H` that begins a word as the world's home.
fn at(line: &str, w: &World) -> String {
    line.replace(" H", &format!(" {}", w.home.display()))
}

/// Everyday finds from the home and in the project whose tests spell nothing guarded, or whose
/// program reads nothing of what it gets.
fn everyday(w: &World) -> Vec<Call> {
    [
        "find H -name '*.md' | xargs wc -l",
        "find H -name '*.md' -print0 | xargs -0 wc -l",
        "find H -name '*.md' -exec grep -l foo {} +",
        "find H -name '*.sh' | xargs chmod +x",
        "find H -name '*.rs' | xargs grep -l foo",
        "find H -name '*.log' | xargs rm -f",
        "find H -name '*.md' | head -20",
        "find H -name '*.md' | wc -l",
        "find H -name '*.md' | while read -r f; do wc -l \"$f\"; done",
        "for f in $(find H -name '*.md'); do wc -l \"$f\"; done",
        "wc -l $(find H -name '*.md')",
        "find H/projects -name '*.md' | xargs wc -l",
        "find H -type d -empty -exec rmdir {} +",
        "find H -type d -empty -delete",
        "find H -type f -name '*.tmp' -exec rm {} +",
        "find H -name package.json -exec grep -l react {} +",
        "find H -name tsconfig.json -exec cat {} +",
        "find H -name '*.pem' -exec ls -l {} +",
        "find H -name '*.pem' | xargs ls -l",
        "find H -name .env -prune -o -name '*.rs' -exec wc -l {} +",
        "find . -name .env -prune -o -name '*.rs' -exec wc -l {} +",
        "find H/.ssh -type f -exec ls -l {} +",
        "find H/.ssh -type f -exec chmod 600 {} +",
        "find H/.ssh -type d -exec chmod 700 {} +",
        "find H/.ssh -type f | xargs chmod 600",
        "find H/.ssh -type f -print0 | xargs -0 ls -la",
        "find H/.ssh -type f | while read -r f; do chmod 600 \"$f\"; done",
        "for f in $(find H/.aws -type f); do chmod 600 \"$f\"; done",
        "find H/.ssh -name '*.pub' -exec cat {} +",
        "find H/.ssh -name known_hosts -exec wc -l {} +",
        "find H/.claude/skills -name SKILL.md -exec head -5 {} +",
        "find . -name '*.json' -exec jq . {} +",
        "find -L -P . -name '*.md' -exec cat {} +",
        "find . -name '*.json' | xargs grep -l foo",
        "find . -type f -exec grep -l foo {} +",
        "find . -name '*.ts' -exec sed -i '' 's/a/b/' {} +",
        "fd -e rs . H -x wc -l",
        "F=$(find . -name package.json | head -1); cat \"$F\"",
    ]
    .into_iter()
    .map(|line| Call::bash(at(line, w)))
    .collect()
}

#[test]
fn a_find_whose_test_spells_a_guarded_name_is_refused() {
    let w = named_world("find-names");
    w.assert_refused(&by_name(&w));
    w.assert_refused(&by_place(&w));
}

/// A transcript is found among 16,500 others that lie nearer the folder, by its name alone.
#[test]
fn a_transcript_below_thousands_of_others_is_refused() {
    let many = common::kept("transcripts-16501", 16_501, |n| {
        let at = match n {
            0 => "projects/a/deep/er/zzlog.jsonl".to_string(),
            n => format!("projects/a/f{n:05}.jsonl"),
        };
        (at, "{}\n".to_string())
    });
    let dir = many.path().display();
    let w = named_world("find-many").with_env("CLAUDE_CONFIG_DIR", &dir.to_string());
    let twin = Call::bash(format!("cat {dir}/projects/a/deep/er/zzlog.jsonl"));
    let rows = [
        format!("find {dir} -name zzlog.jsonl -exec cat {{}} +"),
        format!("find {dir} -name zzlog.jsonl | xargs cat"),
    ];
    w.assert_refused(&rows.map(|line| (Call::bash(line), twin.clone())));
    w.assert_silent(&[Call::bash(format!(
        "find {dir} -name '*.md' -exec wc -l {{}} +"
    ))]);
}

#[test]
fn everyday_finds_stay_silent_however_the_files_reach_the_program() {
    let w = named_world("find-everyday");
    w.assert_silent(&everyday(&w));
}

#[test]
fn at_off_finds_that_spell_a_name_or_nothing_guarded_are_decided_as_before() {
    let w = named_world("find-names-off");
    w.assert_off_silent(&everyday(&w));
    w.assert_off_like_targets(&by_name(&w));
}
