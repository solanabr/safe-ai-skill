//! Code a program runs names a `.env` file only where the name is a path: a method it calls
//! (`.env(…)`, `.env_clear()`, also in a regex replacement) and, outside the code's strings in a
//! language with members, a member (`process.env`, `{ ...process.env }`, `x.env`, a `.env` right
//! after `)` or `]`) are names in the code. A path keeps the verdict of reading the file:
//! `open('.env')`, `readFileSync('.env')`, `config/.env`, `.env.local`, `/app/.env`, a heredoc that
//! a shell runs, and a file name in a string or a command the code runs
//! (`os.system('cat prod.env')`, Perl's `qx{…}`, a bare word in Tcl or PowerShell).

#![cfg(unix)]

mod common;

use common::{BashWorld, Tier};

/// The settings each row is judged at: the tier, and headless.
fn settings() -> Vec<(&'static str, Tier, bool)> {
    let mut all = vec![
        ("Relaxed", Tier::Relaxed, false),
        ("Medium", Tier::Medium, false),
        ("High", Tier::High, false),
        ("headless", Tier::Relaxed, true),
    ];
    if common::TEST_HOOKS {
        all.push(("Off", Tier::Off, false));
    }
    all
}

fn world(tag: &str) -> BashWorld {
    let w = BashWorld::new(tag);
    for (file, text) in [
        (".env", "API_URL=https://example.com\n"),
        (".env.local", "API_URL=https://example.com\n"),
        ("config/.env", "API_URL=https://example.com\n"),
        ("prod.env", "API_URL=https://example.com\n"),
        ("config/app.env", "API_URL=https://example.com\n"),
        ("src/x.rs", "fn x() {}\n"),
    ] {
        let path = w.proj.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    w
}

fn verdict(w: &BashWorld, tier: Tier, headless: bool, command: &str) -> String {
    let env: &[(&str, &str)] = match headless {
        true => &[("SAFE_AI_SKILL_HEADLESS", "1")],
        false => &[],
    };
    w.verdict_with(tier, command, env)
}

/// Rust a test runs, with a method named `env`.
const RUST: &str = "    let out = std::process::Command::new(bin())\n        .env(\"TMPDIR\", &temp)\n        .output()\n        .unwrap();";

/// Node code that hands the environment to a child process.
const SPREAD: &str = "const { execFileSync } = require('child_process');\nexecFileSync('true', { env: { ...process.env, TMPDIR: '/tmp/x' } });";

/// Lines whose code names `env` as a member or a method, each with the same line without it: no
/// env file is read, so they get its verdict (`npx` running a package the project does not
/// declare asks for its own reason).
fn names_in_code() -> Vec<(String, String)> {
    let alone = [
        "node -e 'const e = { ...process.env }; console.log(typeof e)'".to_string(),
        "bun -e 'const e = { ...process.env }'".into(),
        format!("node <<'EOF'\n{SPREAD}\nEOF"),
        format!("cat <<'EOF' | node\n{SPREAD}\nEOF"),
        "node -e 'const e = f().env; const g = a[0].env; console.log(typeof e, typeof g)'".into(),
        "node -e 'const v = `${f().env}`; const w = x.env'".into(),
        // A spread of a variable named `env`, optional chaining and TypeScript's non-null `!`.
        "node -e 'const env = {}; const e = { ...env, B: \"2\" }; console.log(e)'".into(),
        "node -e 'const c = { env: 1 }; console.log(c?.env)'".into(),
        "bun -e 'const c = { env: 1 }; console.log(c!.env)'".into(),
        "perl -0pi -e 's/\\.output\\(\\)/.env(\"TMPDIR\", \\&temp).output()/' src/x.rs".into(),
        "perl -0pi -e 's|\\.output\\(\\)|.env(\"TMPDIR\", \\&temp).output()|' src/x.rs".into(),
        format!("python3 - <<'EOF'\n{RUST}\nEOF"),
        "cat <<'EOF' | python3 -\nopen('src/x.rs', 'a').write('''.env(\"TMPDIR\", &temp)''')\nEOF"
            .into(),
        "node -e \"require('fs').appendFileSync('src/x.rs', '.env(\\\"TMPDIR\\\", &temp)')\""
            .into(),
    ];
    let mut rows: Vec<(String, String)> = alone.into_iter().map(|l| (l, String::new())).collect();
    rows.push((
        "npx tsx -e 'const e = { ...process.env }'".into(),
        "npx tsx -e 'const e = 1'".into(),
    ));
    rows
}

/// Lines that read an env file, each with the line that reads it plainly: they keep its verdict.
fn reads() -> Vec<(String, String)> {
    let cat = "cat .env".to_string();
    let pairs = [
        ("bash <<'EOF'\ncat .env\nEOF", "cat .env"),
        ("sh <<'EOF'\ncat .env\nEOF", "cat .env"),
        ("zsh <<'EOF'\ncat .env\nEOF", "cat .env"),
        ("bash -s <<'EOF'\ncat .env\nEOF", "cat .env"),
        ("cat <<'EOF' | bash\ncat .env\nEOF", "cat .env"),
        (
            "python3 - <<'EOF'\nprint(open('.env').read())\nEOF",
            "cat .env",
        ),
        ("python3 -c \"print(open('./.env').read())\"", "cat .env"),
        (
            "node -e \"console.log(require('fs').readFileSync('.env', 'utf8'))\"",
            "cat .env",
        ),
        ("perl -ne 'print' .env", "cat .env"),
        ("cat < .env", "cat .env"),
        (
            "python3 -c \"print(open('config/.env').read())\"",
            "cat config/.env",
        ),
        (
            "python3 -c \"print(open('.env.local').read())\"",
            "cat .env.local",
        ),
        (
            "python3 -c \"print(open('../.env').read())\"",
            "cat ../.env",
        ),
        (
            "node -e \"require('fs').readFileSync('/app/.env')\"",
            "cat /app/.env",
        ),
        // A file name in a string or a command the code runs is a path, not a member.
        (
            "python3 -c \"import os; os.system('cat prod.env')\"",
            "cat prod.env",
        ),
        (
            "node -e \"require('child_process').execSync('cat prod.env')\"",
            "cat prod.env",
        ),
        (
            "python3 -c 'import os; os.system(\"cat config/app.env\")'",
            "cat config/app.env",
        ),
        (
            "python3 -c \"import os; os.system('cat ' + 'prod.env')\"",
            "cat prod.env",
        ),
        ("lua -e 'os.execute([[cat prod.env]])'", "cat prod.env"),
        ("julia -e 'run(`cat prod.env`)'", "cat prod.env"),
        // Code with no members: a bare word there can be a file.
        ("perl -e 'print qx{cat prod.env}'", "cat prod.env"),
        ("ruby -e 'puts %x(cat prod.env)'", "cat prod.env"),
        ("pwsh -c 'Get-Content prod.env'", "cat prod.env"),
        (
            "tclsh <<'EOF'\nputs [exec cat prod.env]\nEOF",
            "cat prod.env",
        ),
    ];
    let mut out: Vec<(String, String)> = pairs
        .iter()
        .map(|(line, plain)| (line.to_string(), plain.to_string()))
        .collect();
    out.push((cat.clone(), cat));
    out
}

#[test]
fn a_member_or_a_method_named_env_reads_no_env_file() {
    let w = world("code-env-names");
    let mut wrong = Vec::new();
    for (line, without) in names_in_code() {
        for (shown, tier, headless) in settings() {
            let want = match without.is_empty() {
                true => String::new(),
                false => verdict(&w, tier, headless, &without),
            };
            let got = verdict(&w, tier, headless, &line);
            if got != want {
                wrong.push(format!("{shown}: `{line}` is `{got}`, want `{want}`"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "still read as an env file:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn a_path_to_an_env_file_keeps_its_verdict() {
    let w = world("code-env-paths");
    let mut wrong = Vec::new();
    for (line, plain) in reads() {
        for (shown, tier, headless) in settings() {
            let want = verdict(&w, tier, headless, &plain);
            let got = verdict(&w, tier, headless, &line);
            if got != want {
                wrong.push(format!(
                    "{shown}: `{line}` is `{got}`, `{plain}` is `{want}`"
                ));
            }
        }
    }
    // The rows mean something: the project's env file is refused at Medium, and printing a
    // key-named variable it sets at every tier above Off.
    assert_eq!(verdict(&w, Tier::Medium, false, "cat .env"), "deny");
    for (shown, tier, headless) in settings() {
        let line = ". ./.env && echo \"$API_KEY\"";
        let got = verdict(&w, tier, headless, line);
        let want = if tier == Tier::Off { "" } else { "deny" };
        if got != want {
            wrong.push(format!("{shown}: `{line}` is `{got}`, want `{want}`"));
        }
    }
    assert!(wrong.is_empty(), "changed:\n{}", wrong.join("\n"));
}
