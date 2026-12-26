//! PostToolUse `redact` and `prompt-guard` on source code: Bash output that prints code keeps
//! its constants, seeds, assignments and public byte arrays, while env dumps, env-file reads
//! and the tool output Claude Code saves to disk keep the full env-line pass, and key arrays
//! stay redacted. `gate-tamper` keeps the markers redaction writes out of code and config.

mod common;

use std::path::Path;

use common::{decision_label, Invocation, Run, TempDir, Tier, TEST_HOOKS};
use serde_json::{json, Value};

/// A project, a home holding `.claude`, and a plugin data dir.
struct World {
    root: TempDir,
}

impl World {
    fn new() -> Self {
        let root = TempDir::new("redact-code");
        for d in ["proj", "home/.claude", "data"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        World { root }
    }

    fn proj(&self) -> std::path::PathBuf {
        self.root.join("proj")
    }

    fn home(&self) -> std::path::PathBuf {
        self.root.join("home")
    }

    /// The `updatedToolOutput` the hook answers for `payload`, or `None` when it leaves the
    /// result alone. `config` replaces `CLAUDE_CONFIG_DIR` (default: `<home>/.claude`).
    fn redact(&self, payload: Value, config: Option<&Path>) -> Option<Value> {
        let home = self.home();
        let data = self.root.join("data");
        let proj = self.proj();
        let mut run = Invocation::new(&["redact"])
            .home(&home)
            .plugin_data(&data)
            .cwd(&proj)
            .stdin(payload.to_string());
        if let Some(config) = config {
            run = run.env("CLAUDE_CONFIG_DIR", &config.to_string_lossy());
        }
        let out = run.run();
        assert_eq!(out.code, Some(0), "{}", out.stderr);
        if out.stdout.trim().is_empty() {
            return None;
        }
        Some(out.json()["hookSpecificOutput"]["updatedToolOutput"].clone())
    }

    fn payload(&self, tool: &str, input: Value, response: Value) -> Value {
        json!({
            "session_id": "abc123",
            "cwd": self.proj(),
            "hook_event_name": "PostToolUse",
            "tool_name": tool,
            "tool_input": input,
            "tool_response": response,
        })
    }

    /// The scrubbed stdout of a Bash call running `command` that printed `stdout`.
    fn bash(&self, command: Option<&str>, stdout: &str) -> Option<String> {
        let input = match command {
            Some(c) => json!({ "command": c }),
            None => json!({}),
        };
        let response =
            json!({ "stdout": stdout, "stderr": "", "interrupted": false, "isImage": false });
        self.redact(self.payload("Bash", input, response), None)
            .map(|v| v["stdout"].as_str().unwrap_or_default().to_string())
    }
}

const RANDOM: &str = "q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee";

/// Source code printed by `cat`, `sed`, `git diff` or `rg` comes back unchanged: Rust and
/// TypeScript constants, Anchor seeds, Python and awk assignments.
#[test]
fn code_in_command_output_keeps_its_values() {
    let w = World::new();
    for (command, stdout) in [
        (
            "sed -n 1,8p crates/engine/src/gates/read.rs",
            "const SECRET_PROBES: &[&str] = &[\n    \"id.json\",\n];\npub const CREDENTIALS_LIST: &str = include_str!(\"../policy/shared/credentials.list\");\n",
        ),
        (
            "git diff",
            "+pub const VAULT_SEED: &[u8] = b\"vault\";\n+pub const MAX_TOKENS: u64 = 100;\n+const AUTH_BUMP: u8 = 255;\n+pub const ADMIN_KEY: Pubkey = pubkey!(\"9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin\");\n",
        ),
        (
            "rg -n SEED programs",
            "programs/vault/src/lib.rs:12:pub const VAULT_SEED: &[u8] = b\"vault\";\nprograms/vault/src/lib.rs:40:        seeds = [VAULT_SEED, user.key().as_ref()],\nprograms/vault/src/lib.rs:41:        seeds = pda_seeds(user.key()),\n",
        ),
        (
            "sed -n 290,300p hooks/egress-guard.awk",
            "    key = substr(arg, 1, eq - 1)\n    SECRETRE = ENVIRON[\"KIT_SECRET_RE\"]\n",
        ),
        (
            "cat src/env.ts",
            "interface Env {\n  HELIUS_API_KEY: string;\n  AUTH_TOKEN: string | undefined;\n}\nconst API_KEY: string = process.env.API_KEY!;\n",
        ),
        (
            "cat app/settings.py",
            "API_KEY = os.environ[\"API_KEY\"]\nAPI_TOKEN: str = os.getenv(\"API_TOKEN\")\nsecret = base64.b64decode(blob)\nfound_key = True\n",
        ),
        (
            "cat scripts/setup.sh",
            "key=\"${BASH_REMATCH[1]}\"\nlocal_keys=$(grep -oE '^[A-Z_]+=' .env.example)\n",
        ),
        (
            "cat .github/workflows/ci.yml",
            "    env:\n      GH_TOKEN: ${{ github.token }}\n      ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}\n",
        ),
    ] {
        assert_eq!(w.bash(Some(command), stdout), None, "{command}");
    }
}

/// Closures, the report of a test script and "pass" as a word of a sentence come back unchanged. So does an
/// answer that a script prints which also reads the environment: names there are in lower case.
#[test]
fn closures_reports_and_sentences_stay() {
    let w = World::new();
    let script = "python3 -c 'import os, subprocess as s; s.run([\"./t.sh\"], env=os.environ)'";
    for line in [
        "    let secret = |p: &Path| p.exists();",
        "    let secret_value = |value: &String| !value.is_empty();",
        "    let password = move |name: &str, _: u8| names.get(name);",
        "        \"KEY\" if last == \"PRIVATE\" => !any(&PRIVATE_API_KEYS),",
        "PASS: firewall.sh off denies `rm -rf ~`",
        "  PASS: the headless denial names the escape",
        "commands    rc=1    PASS: parallel.md runs a call",
        "2. Automated pass: `cargo audit`",
        "Nothing was run in this pass: \"covered\" means read.",
        "One pass: a variable-indirected command (`G=git; $G clean -fd`)",
        "Any other operator keeps the full pass: `sudo`, `env`.",
        "First pass: \"what is there\", second pass: \"what is missing\"",
        "PASS=12 FAIL=0",
        "    PASS=$((PASS + 1))",
        "    echo \"  PASS: $1\"",
        "SIGNER_KEY=$PROJECT_DIR/keys/signer.json",
        "WALLET_KEY=\"${ROOT}/id.json\"",
        "keys=$(grep -oE '^[A-Z_]+=' \"$TARGET_DIR/.env.example\" || true)",
        "const SESSION: &str = \"0b6f2a3c-1d2e-4f5a-8b9c-0123456789ab\";",
        "{\"session\": \"0b6f2a3c-1d2e-4f5a-8b9c-0123456789ab\"}",
        "MINT_KEY=$(solana-keygen pubkey x.json)",
        "keys=\"$(python3 -c 'import json')\"",
        "{\"token\": \"SOL\", \"amount\": \"0.01\"}",
    ] {
        let document = "python3 - <<'E'\nenv = {\"A\": \"1\"}\nprint(run(env))\nE";
        for command in ["cat notes.md", script, document, "bash \"$RUNNER\""] {
            assert_eq!(w.bash(Some(command), line), None, "{command}: {line}");
        }
    }
    // A password can start like a variable.
    let out = w.bash(Some(script), "DB_PASSWORD=$Xk9mP2q/w8").unwrap();
    assert!(!out.contains("Xk9mP2q"), "{out}");
    for (line, secret) in [
        ("PASS=hunter2", "hunter2"),
        ("PASS: hunter2", "hunter2"),
        ("db pass: Xk9mP2qLw8sT", "Xk9mP2qLw8sT"),
        ("Login pass: `hunter2`", "hunter2"),
        ("pass: \"Xk9mP2qLw8sT\"", "Xk9mP2qLw8sT"),
        ("DB_PASSWORD=|Xk9mP2q|w8", "Xk9mP2q"),
        ("SESSION=q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee", "q8Zr4XyT2p"),
        ("API_KEY=0b6f2a3c-1d2e-4f5a-8b9c-0123456789ab", "0b6f2a3c"),
        ("password = !Xk9mP2q(w8", "Xk9mP2q"),
    ] {
        for command in ["cat notes.md", script] {
            let out = w.bash(Some(command), line).expect(line);
            assert!(!out.contains(secret), "{command}: {out}");
        }
    }
}

/// A command in backticks after a name that ends in the noun, as in a note to `first-pass`, is no password;
/// one word there may be, and so may what quotes hold.
#[test]
fn a_command_quoted_after_a_name_in_pass_stays() {
    let w = World::new();
    let script = "python3 -c 'import os, subprocess as s; s.run([\"./t.sh\"], env=os.environ)'";
    for (line, secret) in [
        ("db-pass: hunter2", "hunter2"),
        ("db-pass: `hunter2`", "hunter2"),
        ("db-pass: \"hunter 2\"", "hunter 2"),
        ("db_pass: \"hunter 2\"", "hunter 2"),
        ("db_pass: `hunter 2`", "hunter 2"),
        ("PASS='hunter 2'", "hunter 2"),
        ("db-pass=`hunter 2`", "hunter 2"),
        ("password: `hunter 2 horse`", "hunter 2"),
        ("first-pass: `run --password=hunter2 now`", "hunter2"),
    ] {
        for command in ["cat notes.md", script] {
            let out = w.bash(Some(command), line).expect(line);
            assert!(!out.contains(secret), "{command}: {out}");
        }
    }
    for line in [
        "first-pass: `git status`",
        "- Limits given to first-pass: `git submodule foreach` and `git rebase --exec` with an unset name",
        "Second-pass: `cargo audit --deny warnings`, then the docs",
    ] {
        for command in ["cat notes.md", script, "bash \"$RUNNER\""] {
            assert_eq!(w.bash(Some(command), line), None, "{command}: {line}");
        }
    }
}

/// An arithmetic expansion makes a number (#96): the strings quoted after `PASS=$((PASS` in a test script,
/// such as `'FAIL=$((FAIL'`, are not the password of `PASS`. A secret set on the same line, or written
/// right after the expansion as part of the same value, is still blanked.
#[test]
fn an_arithmetic_expansion_holds_no_secret() {
    let w = World::new();
    for line in [
        "for literal in 'TOTAL=$((TOTAL' 'PASS=$((PASS' 'FAIL=$((FAIL' 'echo \"  PASS' 'echo \"  FAIL'; do",
        "for literal in 'TOTAL=$((TOTAL + 1))' 'PASS=$((PASS + 1))' 'FAIL=$((FAIL + 1))'; do",
        "grep -c 'PASS=$((PASS + 1))' run.sh && grep -c 'FAIL=$((FAIL + 1))' run.sh",
        "PASS=$((PASS+1)) 'FAIL=$((FAIL'",
    ] {
        for command in [
            "cat tests/test_skip_accounting.sh",
            "sed -n 375,390p tests/test_skip_accounting.sh",
            "git diff",
        ] {
            let stdout = format!("{line}\n");
            assert_eq!(w.bash(Some(command), &stdout), None, "{command}: {line}");
        }
    }
    for (line, secret) in [
        (
            "PASS=$((PASS + 1)); DB_PASSWORD='Xk9mP2q#w8Lz'".to_string(),
            "Xk9mP2q#w8Lz",
        ),
        (format!("API_KEY=$((0))'{RANDOM}'"), RANDOM),
        (format!("PASS=$((PASS + 1)) API_TOKEN=\"{RANDOM}\""), RANDOM),
        (
            "[ \"$out\" = ok ] && PASS=$((PASS+1)) || echo \"FAIL: $name password=Xk9mP2q#w8Lz\""
                .to_string(),
            "Xk9mP2q#w8Lz",
        ),
    ] {
        let out = w.bash(Some("cat t.sh"), &line).expect(&line);
        assert!(!out.contains(secret), "{line}: {out}");
    }
}

/// A long line of arithmetic expansions is scanned in linear time: what an expansion is read for is
/// bounded like any value, open (`PASS=$((`) or closed (`PASS=$((1)) `).
#[test]
fn a_long_line_of_arithmetic_expansions_is_scanned_in_linear_time() {
    let w = World::new();
    for unit in ["PASS=$((", "PASS=$((1)) ", "password=$(("] {
        let line = unit.repeat(120_000 / unit.len());
        let started = std::time::Instant::now();
        assert_eq!(w.bash(Some("cat t.sh"), &line), None, "{unit}");
        let took = started.elapsed();
        if common::perf_assertions_enabled() {
            assert!(took < std::time::Duration::from_secs(2), "{unit}: {took:?}");
        }
    }
}

/// A public key that code makes of a string keeps the string under the name of a token, which can be an
/// asset (#96): web3.js `new PublicKey("…")`, `@solana/kit`'s `address("…")`, Rust's `pubkey!("…")`,
/// `Pubkey::from_str("…")` and `Pubkey::from_str_const("…")`, Python's `Pubkey.from_string("…")`. An
/// ed25519 seed looks just like a public key, so a 32-byte value is still blanked under the name of a key
/// or of anything private, and anywhere but as the one argument of such a call.
#[test]
fn a_public_key_made_in_code_stays() {
    let w = World::new();
    const USDC: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
    for line in [
        format!("export const USDC_TOKEN = new PublicKey(\"{USDC}\");"),
        format!("src/constants.ts:3:export const USDC_TOKEN = new PublicKey(\"{USDC}\");"),
        format!("+export const USDC_TOKEN = new PublicKey(\"{USDC}\");"),
        format!("const USDC_TOKEN = new anchor.web3.PublicKey( '{USDC}' );"),
        format!("  USDC_TOKEN: new PublicKey(\"{USDC}\"),"),
        format!("const AUTH_TOKEN = new PublicKey(\"{USDC}\");"),
        format!("const USDC_TOKEN = address(\"{USDC}\");"),
        format!("pub const USDC_TOKEN: Pubkey = pubkey!(\"{USDC}\");"),
        format!("pub const USDC_TOKEN: Pubkey = solana_program::pubkey!(\"{USDC}\");"),
        format!("let usdc_token = Pubkey::from_str(\"{USDC}\")?;"),
        format!("pub const USDC_TOKEN: Pubkey = Pubkey::from_str_const(\"{USDC}\");"),
        format!("USDC_TOKEN = Pubkey.from_string(\"{USDC}\")"),
    ] {
        for command in [
            "cat src/constants.ts",
            "grep -rn USDC_TOKEN src",
            "git diff",
        ] {
            let stdout = format!("{line}\n");
            assert_eq!(w.bash(Some(command), &stdout), None, "{command}: {line}");
        }
    }
    let seed = bs58::encode(
        (0..32u8)
            .map(|i| i.wrapping_mul(29).wrapping_add(5))
            .collect::<Vec<u8>>(),
    )
    .into_string();
    for line in [
        format!("const SECRET_KEY = new PublicKey(\"{seed}\");"),
        format!("const PRIVATE_KEY = address(\"{seed}\");"),
        format!("const privKey = new PublicKey(\"{seed}\");"),
        format!("const PRIVATE_TOKEN = new PublicKey(\"{seed}\");"),
        format!("export const SIGNING_KEY = new PublicKey(\"{seed}\");"),
        format!("const API_KEY = address(\"{seed}\");"),
        format!("let master_key = Pubkey::from_str(\"{seed}\")?;"),
        format!("const USDC_TOKEN = new EncryptedPublicKey(\"{seed}\");"),
        format!("$API_TOKEN = $w->address(\"{seed}\");"),
        format!("const USDC_TOKEN = wallet.address(\"{seed}\");"),
        format!("pub const WALLET_SEED: Pubkey = pubkey!(\"{seed}\");"),
        format!("export const USDC_TOKEN = \"{seed}\";"),
        format!("const USDC_TOKEN = new PublicKey(Buffer.from(\"{seed}\"));"),
        format!("const USDC_TOKEN = new PublicKey(\"{seed}\", 1);"),
        format!("const AUTH_TOKEN = bs58.decode(\"{seed}\");"),
        format!("const AUTH_TOKEN = get_address(\"{seed}\");"),
        format!("PRIVATE_KEY = \"{seed}\""),
        format!("SECRET_KEY={seed}"),
    ] {
        let out = w
            .bash(Some("cat src/keys.ts"), &format!("{line}\n"))
            .expect(&line);
        assert!(!out.contains(&seed), "{line}: {out}");
    }
}

/// Values that are not code stay blanked in any Bash output.
#[test]
fn secret_values_in_command_output_stay_blanked() {
    let w = World::new();
    let stdout = format!(
        "API_KEY: sk-abcdefghijklmnopqrstuvwxyz012345\nAUTH_TOKEN: {RANDOM}\nPRIVATE_KEY=abc123def456\nexport SECRET=hunter2hunter\nDB_PASSWORD='{RANDOM}'\n"
    );
    for command in [
        "./show.sh",
        "cat config/app.yml",
        "git diff",
        "sed -n 1,9p notes.txt",
    ] {
        let out = w.bash(Some(command), &stdout).expect(command);
        for secret in [
            "sk-abcdefghijklmnopqrstuvwxyz012345",
            RANDOM,
            "abc123def456",
            "hunter2hunter",
        ] {
            assert!(!out.contains(secret), "{command}: {out}");
        }
    }
}

/// One long line of pairs from a command that is not a dump is scanned in linear time: the
/// code check reads a bounded window after each value.
#[test]
fn a_long_line_of_pairs_is_scanned_in_linear_time() {
    let w = World::new();
    let line = "{\"token\":\"q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee\",".repeat(8_000);
    let started = std::time::Instant::now();
    let out = w.bash(Some("./show.sh"), &line).expect("scrubbed");
    let took = started.elapsed();
    assert!(!out.contains("q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee"));
    if common::perf_assertions_enabled() {
        assert!(took < std::time::Duration::from_secs(2), "{took:?}");
    }
}

/// A long line of unquoted pairs (`NAME:value NAME:value …`, no commas) is scanned in linear
/// time: each value's end is not searched for again from every pair.
#[test]
fn a_line_of_unquoted_pairs_is_scanned_in_linear_time() {
    let w = World::new();
    let line = "A_TOKEN:x ".repeat(15_000);
    for command in ["env", "./show.sh"] {
        let started = std::time::Instant::now();
        let out = w.bash(Some(command), &line);
        let took = started.elapsed();
        if command == "env" {
            assert_eq!(
                out.as_deref().map(str::trim_end),
                Some("A_TOKEN:***REDACTED:env***")
            );
        }
        if common::perf_assertions_enabled() {
            assert!(
                took < std::time::Duration::from_secs(2),
                "{command}: {took:?}"
            );
        }
    }
}

/// One-line files (a minified script, JSON, a list of URLs) are scanned in linear time too.
#[test]
fn one_line_files_are_scanned_in_linear_time() {
    let w = World::new();
    for unit in [
        "a=b;",
        "A=b ",
        "x:y,",
        "\"k\":\"v\",",
        "\\\"k\\\":\\\"v\\\",",
        "https://a.example.com/b,",
    ] {
        let line = unit.repeat(300_000 / unit.len());
        for command in ["env", "cat dist/app.min.js"] {
            let started = std::time::Instant::now();
            assert_eq!(w.bash(Some(command), &line), None, "{command}: {unit}");
            let took = started.elapsed();
            if common::perf_assertions_enabled() {
                let limit = std::time::Duration::from_secs(5);
                assert!(took < limit, "{command}: {unit}: {took:?}");
            }
        }
    }
}

/// An env dump, an env-file read, a command that prints the environment of a container or
/// a process, and a call with no readable command keep every secret-named value blanked, code
/// shaped or not.
#[test]
fn env_dumps_blank_values_that_look_like_code() {
    let w = World::new();
    let stdout = "PATH=/usr/bin\nDB_PASSWORD=(Xk2#p9!\nAUTH_TOKEN: u64 = 100\n";
    let want = "PATH=/usr/bin\nDB_PASSWORD=***REDACTED:env***\nAUTH_TOKEN: ***REDACTED:env***\n";
    for command in [
        Some("env"),
        Some("printenv | grep -i token"),
        Some("sudo env"),
        Some("/usr/bin/printenv"),
        Some("sudo /usr/bin/env"),
        Some("dokku config:show web"),
        Some("helm get values release"),
        Some("export -p"),
        Some("declare -px"),
        Some("set"),
        Some("cat .env"),
        Some("grep TOKEN apps/web/.env.local"),
        Some("cat < .env.production"),
        Some("docker exec web env"),
        Some("docker inspect web"),
        Some("bash -c 'printenv'"),
        None,
        Some(""),
    ] {
        assert_eq!(
            w.bash(command, stdout).as_deref(),
            Some(want),
            "{command:?}"
        );
    }
    // Output that can be a dump or anything else: code after a colon stays.
    for command in [
        "awk 'BEGIN{for(k in ENVIRON)print k\"=\"ENVIRON[k]}'",
        "jq -rn '$ENV|to_entries[]|\"\\(.key)=\\(.value)\"'",
        "node -e 'console.log(process.env)'",
        "python3 -c 'import os; print(os.environ)'",
        "grep -rn 'process.env' src",
        "cat \"unterminated",
    ] {
        let want = "PATH=/usr/bin\nDB_PASSWORD=***REDACTED:env***\nAUTH_TOKEN: u64 = 100\n";
        assert_eq!(
            w.bash(Some(command), stdout).as_deref(),
            Some(want),
            "{command}"
        );
        for dump in [
            "{ PATH: '/usr/bin', DB_PASSWORD: '(Xk2#p9!' }",
            "environ({'PATH': '/usr/bin', 'DB_PASSWORD': '(Xk2#p9!'})",
            "{\"PATH\":\"/usr/bin\",\"DB_PASSWORD\":\"(Xk2#p9!\"}",
            "PATH: /usr/bin\nDB_PASSWORD: (Xk2#p9!",
            "PATH = /usr/bin\nDB_PASSWORD = &Xk2#p9!",
        ] {
            let out = w.bash(Some(command), dump).expect(dump);
            assert!(!out.contains("Xk2#p9!"), "{command}: {out}");
        }
        let source = "src/rpc.ts:3:const API_KEY = process.env.HELIUS_API_KEY!;\nsrc/rpc.ts:9:  API_KEY: process.env.API_KEY ?? \"\",\nsrc/a.rs:1:pub const SECRET_NAMES: &[&str] = &[\nsrc/a.rs:7:const API_TOKEN: &str = env!(\"API_TOKEN\");\n";
        assert_eq!(w.bash(Some(command), source), None, "{command}");
    }
    // The same text from a command that prints neither keeps the code-shaped values.
    assert_eq!(w.bash(Some("./show.sh"), stdout), None);
}

/// In an env dump too, text and code that name a secret inside a sentence or a call stay; a name alone on
/// its line with one word after it is a setting.
#[test]
fn text_around_an_env_dump_stays() {
    let w = World::new();
    for line in [
        "Regular functions are easy to pass: just pass in a reference",
        "(mnemonic: empty label)",
        "Prompt for separate encryption passwords: most software assumes these are the same",
        "pkey = EVP_RSA_gen(4096);",
        "pkey = EVP_PKEY_Q_keygen(NULL, NULL, \"X25519\");",
        "To use gh in Actions, add GH_TOKEN: ${{ github.token }} to env.",
        "GH_TOKEN=${{ secrets.GH_TOKEN }}",
        "AUTH_TOKEN=${OTHER_TOKEN}",
        "const apiKey = await prompt(\"API key\");",
        "Enter a password: ",
    ] {
        let text = format!("{line}\nA=b\n");
        assert_eq!(
            w.bash(Some("cat README.md; printenv"), &text),
            None,
            "{line}"
        );
    }
    for (line, want) in [
        ("password: correcthorse", "password: #"),
        ("  api-key: YWJjZGVm", "  api-key: #"),
        ("- token: abc", "- token: #"),
        ("db_password = correcthorse", "db_password = #"),
        ("db_password=correct horse", "db_password=#"),
        ("password: hunter2-Blue! # prod", "password: # # prod"),
        ("AUTH_TOKEN: correct horse", "AUTH_TOKEN: #"),
        ("DB_PASSWORD=$uperSecret9", "DB_PASSWORD=#"),
        ("DB_PASSWORD=${X:-hunter2-Blue!}", "DB_PASSWORD=${X:-#}"),
        (
            "DB_PASSWORD=\"${X:-hunter2-Blue!}\"",
            "DB_PASSWORD=\"${X:-#}\"",
        ),
        ("DB_PASSWORD: ${X:-hunter2-Blue!}", "DB_PASSWORD: ${X:-#}"),
        ("DB_PASSWORD=${X:-postgres}", "DB_PASSWORD=${X:-postgres}"),
    ] {
        assert_eq!(
            shown(&w, "kubectl get secret app -o yaml", line),
            want,
            "{line}"
        );
    }
}

/// An env dump keeps a plain path under a key-named variable (a keypair file, not the key),
/// but blanks a base64 secret that starts with `/` and a path that carries a token.
#[test]
fn env_dumps_keep_paths_and_blank_secrets_that_start_with_a_slash() {
    let w = World::new();
    let stdout = format!(
        "WALLET_KEY=/Users/dev/.config/solana/deployer.json\nSSH_KEY=~/.ssh/id_ed25519\n\
         DEPLOYER_KEY=./keys/deployer-devnet.json\nSESSION_KEY=/Ab3+xY9/kLm2Pq8/Rt5Vw7+Zc1/De4Fg6Hj8Kl0Mn2=\n\
         SIGNING_KEY=/k9QwErTyUiOpAsDfGhJkLzXcVbNm1234567890abcdEF==\nCOOKIE_KEY=/Ab3+xY9/kLm2Pq8/Rt5Vw7+\n\
         API_TOKEN=/v1/{RANDOM}\n"
    );
    assert_eq!(
        w.bash(Some("printenv"), &stdout).as_deref(),
        Some(
            "WALLET_KEY=/Users/dev/.config/solana/deployer.json\nSSH_KEY=~/.ssh/id_ed25519\n\
             DEPLOYER_KEY=./keys/deployer-devnet.json\nSESSION_KEY=***REDACTED:env***\n\
             SIGNING_KEY=***REDACTED:env***\nCOOKIE_KEY=***REDACTED:env***\n\
             API_TOKEN=***REDACTED:env***\n"
        )
    );
}

/// `[b, b, …]` of `bytes`.
fn int_array(bytes: impl IntoIterator<Item = u8>) -> String {
    let items: Vec<String> = bytes.into_iter().map(|b| b.to_string()).collect();
    format!("[{}]", items.join(", "))
}

/// A keypair as `solana-keygen` writes it: the seed, then the public key it derives.
fn keypair_file(seed: [u8; 32]) -> String {
    let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    let bytes: Vec<String> = seed
        .iter()
        .chain(public.as_bytes())
        .map(|b| b.to_string())
        .collect();
    format!("[{}]", bytes.join(","))
}

/// A program id, an IDL const seed and a hash as byte arrays reach the model; a keypair file,
/// a named secret key and a named seed are redacted. The prompt guard draws the same line.
#[test]
fn public_byte_arrays_pass_and_key_arrays_are_redacted() {
    let w = World::new();
    let id = int_array((0..32u8).map(|i| i.wrapping_mul(7).wrapping_add(3)));
    let public = format!(
        "pub const ID: [u8; 32] = {id};\n{{\"kind\": \"const\", \"value\": {id}}}\nhash: {id}\n"
    );
    assert_eq!(w.bash(Some("cat programs/vault/src/id.rs"), &public), None);

    let keypair = keypair_file([7u8; 32]);
    let random64 = int_array((0..64u8).map(|i| i.wrapping_mul(7).wrapping_add(3)));
    let seed = int_array((0..32u8).map(|i| i.wrapping_mul(5).wrapping_add(1)));
    for (command, stdout) in [
        ("cat target/deploy/vault-keypair.json", keypair.clone()),
        ("./show.sh", format!("secretKey: {random64}\n")),
        ("./show.sh", format!("{{\"secret_key\": {seed}}}\n")),
        (
            "cat src/dev.ts",
            format!("Keypair.fromSeed(new Uint8Array({seed}))\n"),
        ),
    ] {
        let out = w.bash(Some(command), &stdout).expect(&stdout);
        assert!(out.contains("***REDACTED:keypair***"), "{out}");
    }

    let prompt = |text: String| {
        let home = w.home();
        let data = w.root.join("data");
        let proj = w.proj();
        let body = json!({ "hook_event_name": "UserPromptSubmit", "cwd": proj, "prompt": text });
        Invocation::new(&["prompt-guard"])
            .home(&home)
            .plugin_data(&data)
            .cwd(&proj)
            .stdin(body.to_string())
            .run()
            .stdout
    };
    assert_eq!(
        prompt(format!(
            "why does `pub const ID: [u8; 32] = {id};` not match?"
        ))
        .trim(),
        ""
    );
    for text in [
        format!("load {keypair}"),
        format!("{{\"secret_key\": {seed}}}"),
    ] {
        assert!(prompt(text).contains("\"block\""));
    }
}

/// A keypair written as a byte array in other spellings is redacted: hex (`0x0c`), with a `u8` suffix
/// (`12u8`, `0x0cu8`, `12_u8`) and Go's blank-separated `[12 34 …]`. Only a keypair counts in these
/// spellings: 64 random bytes and a 32-byte id written the same way stay.
#[test]
fn a_keypair_array_in_other_spellings_is_redacted() {
    let w = World::new();
    let seed: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(7));
    let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    let keypair: Vec<u8> = seed.iter().chain(public.as_bytes()).copied().collect();
    let random: Vec<u8> = (0..64u8)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect();
    type Spell = fn(&[u8]) -> String;
    let spellings: [(&str, Spell); 6] = [
        ("hex", |b| {
            let v: Vec<String> = b.iter().map(|x| format!("0x{x:02x}")).collect();
            format!("pub const ADMIN: [u8; 64] = [{}];\n", v.join(", "))
        }),
        ("hex, one per line", |b| {
            let v: Vec<String> = b.iter().map(|x| format!("    0x{x:02X},\n")).collect();
            format!("const ADMIN: [u8; 64] = [\n{}];\n", v.concat())
        }),
        ("u8 suffix", |b| {
            let v: Vec<String> = b.iter().map(|x| format!("{x}u8")).collect();
            format!("let key = [{}];\n", v.join(", "))
        }),
        ("hex with u8 suffix", |b| {
            let v: Vec<String> = b.iter().map(|x| format!("0x{x:02x}u8")).collect();
            format!("let key = [{}];\n", v.join(", "))
        }),
        ("_u8 suffix", |b| {
            let v: Vec<String> = b.iter().map(|x| format!("{x}_u8")).collect();
            format!("let key = [{}];\n", v.join(","))
        }),
        ("Go, blank-separated", |b| {
            let v: Vec<String> = b.iter().map(u8::to_string).collect();
            format!("[{}]\n", v.join(" "))
        }),
    ];
    let mut shown = Vec::new();
    for (form, spell) in &spellings {
        let text = spell(&keypair);
        match w.bash(Some("cat src/keys.rs"), &text) {
            Some(out) if out.contains("***REDACTED:keypair***") => {}
            _ => shown.push(*form),
        }
        if read(&w, "src/keys.rs", &text).is_none() {
            shown.push(*form);
        }
        // The same spelling of 64 random bytes, and of a 32-byte id, stays.
        for bytes in [&random[..], &keypair[..32]] {
            let text = spell(bytes);
            assert_eq!(
                w.bash(Some("cat src/keys.rs"), &text),
                None,
                "{form}: {text}"
            );
        }
    }
    assert!(shown.is_empty(), "keypair shown in: {shown:?}");
}

/// Node's `<Buffer …>` of a key is redacted by the rule of byte arrays: 64 bytes that are a keypair, 64
/// after a key name (also when Node shows the first 50 and `... 14 more bytes`), 32 after a seed or
/// secret-key name. Other buffers stay.
#[test]
fn a_node_buffer_of_a_key_is_redacted() {
    let w = World::new();
    let hex = |bytes: &[u8]| {
        let pairs: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
        pairs.join(" ")
    };
    let seed = [7u8; 32];
    let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    let keypair: Vec<u8> = seed.iter().chain(public.as_bytes()).copied().collect();
    let random: Vec<u8> = (0..64u8)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect();
    let shortened = |bytes: &[u8]| format!("<Buffer {} ... 14 more bytes>", hex(&bytes[..50]));
    for stdout in [
        format!("<Buffer {}>\n", hex(&keypair)),
        format!(
            "{{\n  secretKey: {},\n  publicKey: <Buffer {}>\n}}\n",
            shortened(&random),
            hex(public.as_bytes())
        ),
        format!("seed: <Buffer {}>\n", hex(&random[..32])),
        format!("secret <Buffer {}>\n", hex(&random)),
    ] {
        let out = w.bash(Some("node show.js"), &stdout).expect(&stdout);
        assert!(out.contains("***REDACTED:keypair***"), "{out}");
        assert!(
            !out.contains(&hex(&random[..8])) && !out.contains(&hex(&keypair[..8])),
            "{out}"
        );
    }
    let counting: Vec<u8> = (0..64u8).collect();
    for stdout in [
        format!("<Buffer {}>\n", hex(&random)),
        format!("{}\n", shortened(&random)),
        format!("hash: <Buffer {}>\n", hex(&random[..32])),
        format!("publicKey: <Buffer {}>\n", hex(&random[..32])),
        format!("signature: <Buffer {}>\n", hex(&random)),
        format!("secretKey: <Buffer {}>\n", hex(&counting)),
        "<Buffer 68 65 6c 6c 6f>\n<Buffer >\n".to_string(),
    ] {
        assert_eq!(w.bash(Some("node show.js"), &stdout), None, "{stdout}");
    }
}

/// A Read or Grep of a tool result Claude Code saved to disk gets the Bash-output scrub,
/// env-line pass included: the file holds some command's raw output.
#[test]
fn saved_tool_output_gets_the_env_dump_pass() {
    let w = World::new();
    let saved =
        "HOME=/h\nDB_PASSWORD=hunter2hunter\nAUTH_TOKEN: q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee\n";
    let blanked = "HOME=/h\nDB_PASSWORD=***REDACTED:env***\nAUTH_TOKEN: ***REDACTED:env***\n";
    let read = |file: &Path, config: Option<&Path>| {
        let file = file.to_string_lossy().into_owned();
        let response = json!({
            "type": "text",
            "file": { "filePath": file, "content": saved, "numLines": 3, "startLine": 1, "totalLines": 3 }
        });
        w.redact(
            w.payload("Read", json!({ "file_path": file }), response),
            config,
        )
        .map(|v| {
            v["file"]["content"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        })
    };
    let session = "projects/-Users-u-proj/00893aaf-19fa-41d2-8238-13269b9b3ca0";
    let in_home = w
        .home()
        .join(".claude")
        .join(session)
        .join("tool-results/toolu_01.txt");
    assert_eq!(read(&in_home, None).as_deref(), Some(blanked));

    // `$CLAUDE_CONFIG_DIR` elsewhere: its own projects tree counts.
    let config = w.root.join("cfg");
    let in_config = config.join(session).join("tool-results/toolu_02.txt");
    assert_eq!(read(&in_config, Some(&config)).as_deref(), Some(blanked));

    // A Grep rooted at the saved-output directory, a directory inside it or one of its files,
    // whatever the case of the path.
    let grep = |root: &Path| {
        let response = json!({
            "mode": "content", "numFiles": 1, "filenames": [],
            "content": "toolu_02.txt:2:DB_PASSWORD=hunter2hunter",
            "numLines": 1
        });
        w.redact(
            w.payload(
                "Grep",
                json!({ "pattern": "PASSWORD", "path": root }),
                response,
            ),
            Some(&config),
        )
        .map(|v| v["content"].as_str().unwrap_or_default().to_string())
    };
    let dir = config.join(session).join("tool-results");
    let upper = config.join(session).join("TOOL-RESULTS");
    for root in [
        dir.clone(),
        dir.join("nested"),
        dir.join("toolu_02.txt"),
        upper.clone(),
    ] {
        let out = grep(&root).expect("grep of saved output");
        assert!(!out.contains("hunter2hunter"), "{}: {out}", root.display());
    }
    assert_eq!(
        read(&upper.join("toolu_03.txt"), Some(&config)).as_deref(),
        Some(blanked)
    );

    // An MCP call naming a saved output by path or `file://` URI, and a Bash reader of one.
    let mcp = |args: Value| {
        let response = json!([{ "type": "text", "text": saved }]);
        let mut payload = w.payload("mcp__fs__read_text_file", args, response);
        payload["mcp_server"] = json!({ "name": "fs", "source": "user" });
        w.redact(payload, Some(&config))
            .map(|v| v[0]["text"].as_str().unwrap_or_default().to_string())
    };
    let file = dir.join("toolu_02.txt");
    for args in [
        json!({ "path": file }),
        json!({ "paths": [file] }),
        json!({ "uri": format!("file://{}", file.display()) }),
    ] {
        assert_eq!(mcp(args.clone()).as_deref(), Some(blanked), "{args}");
    }
    assert_eq!(mcp(json!({ "path": w.proj().join("README.md") })), None);
    // A code-shaped value, which other Bash output keeps, is blanked in saved output.
    let cat = format!("cat {}", common::sh_path(&upper.join("toolu_03.txt")));
    assert_eq!(
        w.bash(Some(&cat), "DB_PASSWORD=(Xk2#p9!\n").as_deref(),
        Some("DB_PASSWORD=***REDACTED:env***\n")
    );

    // What isn't an environment is judged by its value, as in other output: an API answer, a config, a
    // page. A name in upper case is an environment's.
    let text_of = |content: &str| {
        let file = file.to_string_lossy().into_owned();
        let response = json!({
            "type": "text",
            "file": { "filePath": file, "content": content, "numLines": 1, "startLine": 1, "totalLines": 1 }
        });
        let payload = w.payload("Read", json!({ "file_path": file }), response);
        w.redact(payload, Some(&config)).map(|v| {
            v["file"]["content"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        })
    };
    let kept = [
        "{\"token\": \"SOL\", \"amount\": \"0.01\"}",
        "{\\\"token\\\": \\\"USDC\\\"}",
        "[{\"token\": \"jitoSOL\", \"secret\": \"none\"}]",
        "token: BONK",
        "token = \"Bonk\"",
        "Set `API_KEY=` and `API_SECRET=` in the dashboard.",
        "The binding stands above `HELIUS_API_KEY=` as `# @proxy(domain=[\"*.helius.xyz\"])`.",
    ];
    for content in kept {
        assert_eq!(text_of(content), None, "{content}");
        assert_eq!(w.bash(Some(&cat), content), None, "{content}");
    }
    for (content, secret) in [
        ("POSTGRES_PASSWORD: hunter2", "hunter2"),
        ("  \"POSTGRES_PASSWORD=hunter2\",", "hunter2"),
        ("export API_TOKEN=plainword", "plainword"),
        ("{\"DB_PASSWORD\": \"hunter2\"}", "hunter2"),
        ("{\"password\": \"hunter2x\"}", "hunter2x"),
        (
            "{\"token\": \"q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee\"}",
            "q8Zr4XyT2p",
        ),
        ("`API_KEY=q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee`", "q8Zr4XyT2p"),
    ] {
        let out = text_of(content).expect(content);
        assert!(!out.contains(secret), "{out}");
    }

    // An ordinary file, or another file of the projects tree, gets no env-line pass.
    assert_eq!(read(&w.proj().join("notes/app.ini"), None), None);
    let memory = w
        .home()
        .join(".claude/projects/-Users-u-proj/memory/MEMORY.md");
    assert_eq!(read(&memory, None), None);
}

/// A program id kept in the project's `.env` (as `/deploy` records it) reaches the model in
/// `declare_id!` and deploy output; secret-named values of the same file stay scrubbed.
#[test]
fn env_file_public_keys_are_not_scrubbed() {
    let w = World::new();
    let b58 = |bytes: Vec<u8>| bs58::encode(bytes).into_string();
    let program_id = b58((0..32u8)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect());
    let seed = b58((0..32u8)
        .map(|i| i.wrapping_mul(29).wrapping_add(5))
        .collect());
    let keypair = b58((0..64u8)
        .map(|i| i.wrapping_mul(41).wrapping_add(3))
        .collect());
    let uuid = "3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f";
    let public_uuid = "0b1c2d3e-4f5a-6b7c-8d9e-0f1a2b3c4d5e";
    std::fs::write(
        w.proj().join(".env"),
        format!(
            "PROGRAM_ID={program_id}\nNEXT_PUBLIC_PROGRAM_ID={program_id}\nSIGNER_SEED={seed}\n\
             PRIVATE_KEY={keypair}\nHELIUS_API_KEY={uuid}\nNEXT_PUBLIC_HELIUS_API_KEY={public_uuid}\n"
        ),
    )
    .unwrap();

    let file = w.proj().join("programs/vault/src/lib.rs");
    let source = format!("declare_id!(\"{program_id}\");\n");
    let response = json!({
        "type": "text",
        "file": { "filePath": file, "content": source, "numLines": 1, "startLine": 1, "totalLines": 1 }
    });
    assert_eq!(
        w.redact(
            w.payload("Read", json!({ "file_path": file }), response),
            None
        ),
        None
    );
    let show =
        format!("Program Id: {program_id}\nOwner: BPFLoaderUpgradeab1e11111111111111111111111\n");
    assert_eq!(
        w.bash(Some(&format!("solana program show {program_id}")), &show),
        None
    );

    let printed = format!("seed {seed}\nkey {keypair}\nrpc {uuid}\nweb {public_uuid}\n");
    let out = w.bash(Some("./show.sh"), &printed).expect("scrubbed");
    for secret in [seed.as_str(), keypair.as_str(), uuid, public_uuid] {
        assert!(!out.contains(secret), "{out}");
    }
    assert!(out.contains("«redacted:SIGNER_SEED»"), "{out}");
}

/// A keypair file's path from an env file is not value-scrubbed: `Anchor.toml` and command
/// output keep it. A value that only starts like a path still is.
#[test]
fn env_file_paths_are_not_scrubbed() {
    let w = World::new();
    std::fs::write(
        w.proj().join(".env"),
        "ANCHOR_WALLET=~/.config/solana/id.json\nWALLET_KEY=/Users/dev/.config/solana/deployer.json\n\
         DEPLOYER_KEY=./keys/deployer-devnet.json\nSECRET_FILE=/run/secrets/db_password\n\
         SESSION_KEY=/Ab3+xY9/kLm2Pq8/Rt5Vw7+Zc1/De4Fg6Hj8Kl0Mn2=\n",
    )
    .unwrap();
    let file = w.proj().join("Anchor.toml");
    let anchor = "[provider]\ncluster = \"devnet\"\nwallet = \"~/.config/solana/id.json\"\n";
    let response = json!({
        "type": "text",
        "file": { "filePath": file, "content": anchor, "numLines": 3, "startLine": 1, "totalLines": 3 }
    });
    assert_eq!(
        w.redact(
            w.payload("Read", json!({ "file_path": file }), response),
            None
        ),
        None
    );
    let printed =
        "deployer: /Users/dev/.config/solana/deployer.json\nlocal: ./keys/deployer-devnet.json\n";
    assert_eq!(w.bash(Some("node scripts/show.js"), printed), None);
    assert_eq!(
        w.bash(
            Some("node scripts/show.js"),
            "s=/run/secrets/db_password b=/Ab3+xY9/kLm2Pq8/Rt5Vw7+Zc1/De4Fg6Hj8Kl0Mn2=\n"
        )
        .as_deref(),
        Some("s=/run/secrets/db_password b=«redacted:SESSION_KEY»\n")
    );
}

/// A base64 key that starts with `/` and holds a word-like run (`/X1PSRU5/…==`) is not a path: it
/// is scrubbed by value and blanked in an env dump. A keypair file named after a hash is one.
#[test]
fn a_key_that_starts_with_a_slash_is_not_a_path() {
    let w = World::new();
    let key = "/X1PSRU5/IPiAXsvHhrT9A==";
    assert_eq!(
        w.bash(Some("printenv"), &format!("SIGNING_KEY={key}\n"))
            .as_deref(),
        Some("SIGNING_KEY=***REDACTED:env***\n")
    );
    let keypair =
        "DEPLOYER_KEYPAIR=/Users/dev/.config/solana/9f86d081884c7d659a2feaa0c55ad015.json\n";
    assert_eq!(w.bash(Some("printenv"), keypair), None);
    // Paths that containers, macOS and nix set under key-like names.
    let paths =
        "DEPLOYER_KEY=/keys/deployer.json\nJWT_KEY=/certs/jwt.pem\nKEYSTORE=/keystore/deployer\n\
                 APPLE_KEY=/private_keys/AuthKey_2X9R4HXF34.p8\n\
                 TOKEN_CACHE=/var/folders/yn/slyqvpld2y9_9l97wxbbgyb40000gn/T/token-cache\n\
                 KEY_STORE=/nix/store/3n58xw4373jp0ljirf06d8077j15pc4j-keys/share\n";
    assert_eq!(w.bash(Some("printenv"), paths), None);
    assert_eq!(
        w.bash(
            Some("grep -rn KEYPAIR config"),
            &format!("config/dev.sh:3:{keypair}")
        ),
        None
    );
    std::fs::write(w.proj().join(".env"), format!("COOKIE_KEY={key}\n")).unwrap();
    let file = w.proj().join("session.json");
    let content = format!("{{\"cookie\": \"{key}\"}}\n");
    let response = json!({
        "type": "text",
        "file": { "filePath": file, "content": content, "numLines": 1, "startLine": 1, "totalLines": 1 }
    });
    let out = w
        .redact(
            w.payload("Read", json!({ "file_path": file }), response),
            None,
        )
        .expect("scrubbed");
    assert_eq!(
        out["file"]["content"].as_str(),
        Some("{\"cookie\": \"«redacted:COOKIE_KEY»\"}\n")
    );
}

/// Bash output that prints JSON or YAML (an API response, a config file) keeps numbers, words
/// and identifiers under names that hold a secret word; a value that looks like secret material,
/// or any value under a strongly secret name, is still blanked.
#[test]
fn ordinary_values_under_secret_words_stay_in_command_output() {
    let w = World::new();
    let pubkey = bs58::encode([7u8; 32]).into_string();
    let ordinary = format!(
        "{{\"key\": \"orders\", \"max_tokens\": 1024, \"token_standard\": \"Fungible\", \"seed\": 42, \
         \"auth_type\": \"bearer\", \"token\": \"USDC\", \"token_mint\": \"{pubkey}\", \"token\": \"{pubkey}\"}}\n\
         MAX_TOKENS: 4096\nAUTH_MODE: oauth\n"
    );
    for command in [
        "curl -s https://api.example.com/v1/orders",
        "cat config/app.yml",
    ] {
        assert_eq!(w.bash(Some(command), &ordinary), None, "{command}");
    }
    let secret = "{\"auth_token\": \"q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee\", \
                  \"api_key\": \"3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f\", \
                  \"token\": \"Bearer q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee\", \
                  \"password\": \"hunter2\", \"client_secret\": \"abc987\"}\n";
    let out = w
        .bash(Some("curl -s https://api.example.com/v1/session"), secret)
        .expect("scrubbed");
    for value in [
        "q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee",
        "3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f",
        "hunter2",
        "abc987",
    ] {
        assert!(!out.contains(value), "{value}: {out}");
    }
}

/// An RPC or database URL under a secret-named variable keeps its scheme, host and path; only
/// its credentials are blanked: the password of `user:password@`, an `api-key` or `token`
/// query value, and a path segment that is a key (`/v2/<key>`).
#[test]
fn rpc_urls_keep_their_host_and_path() {
    let w = World::new();
    for (command, line) in [
        (
            "env | grep RPC",
            "SOLANA_RPC_URL=https://api.devnet.solana.com\n",
        ),
        (
            "cat .env.example",
            "RPC_URL=https://api.mainnet-beta.solana.com\n",
        ),
        (
            "docker compose config",
            "      RPC_URL: https://api.devnet.solana.com\n",
        ),
    ] {
        assert_eq!(w.bash(Some(command), line), None, "{command}");
    }
    let hex40 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b";
    let dump = format!(
        "HELIUS_RPC_URL=https://mainnet.helius-rpc.com/?api-key=3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f\n\
         ALCHEMY_RPC_URL=https://solana-mainnet.g.alchemy.com/v2/q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee\n\
         QUICKNODE_RPC_URL=https://x.solana-mainnet.quiknode.pro/{hex40}/\n\
         DATABASE_URL=postgres://app:Pw9xK2mQ7vL3@db.internal:5432/app\n"
    );
    assert_eq!(
        w.bash(Some("env"), &dump).as_deref(),
        Some(
            "HELIUS_RPC_URL=https://mainnet.helius-rpc.com/?api-key=***REDACTED:env***\n\
             ALCHEMY_RPC_URL=https://solana-mainnet.g.alchemy.com/v2/***REDACTED:api_key***\n\
             QUICKNODE_RPC_URL=https://x.solana-mainnet.quiknode.pro/***REDACTED:api_key***/\n\
             DATABASE_URL=postgres://app:***REDACTED:env***@db.internal:5432/app\n"
        )
    );
    // The key of a provider is known by its host, in a source file too.
    let source = "const url = \"https://solana-mainnet.g.alchemy.com/v2/{K}\";\n";
    assert_eq!(
        read(&w, "src/rpc.ts", &source.replace("{K}", RANDOM)).as_deref(),
        Some(source.replace("{K}", "***REDACTED:api_key***").as_str())
    );
    assert_eq!(read(&w, "src/rpc.ts", &source.replace("{K}", "demo")), None);
}

/// A project `.env` value that reads as a name (an app or bucket name) is not scrubbed from
/// output; one that looks like a credential is, whatever the variable is called.
#[test]
fn env_file_names_stay_and_credentials_are_scrubbed() {
    let w = World::new();
    std::fs::write(
        w.proj().join(".env"),
        "APP_NAME=MySolanaApp2024\nS3_BUCKET=vault-assets-2024x\nRELAY=3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f\n",
    )
    .unwrap();
    assert_eq!(
        w.bash(
            Some("npm run build"),
            "Building MySolanaApp2024 into vault-assets-2024x\n"
        ),
        None
    );
    assert_eq!(
        w.bash(
            Some("npm run build"),
            "relay 3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f\n"
        )
        .as_deref(),
        Some("relay «redacted:RELAY»\n")
    );
}

/// `*_API_KEY=` placeholders and templates stay readable (a `.env.example`, a CI workflow), and
/// a key inside a JSON string is blanked without eating the string's closing quote.
#[test]
fn api_key_placeholders_stay_and_json_strings_stay_whole() {
    let w = World::new();
    let read = |name: &str, content: &str| {
        let file = w.proj().join(name).to_string_lossy().into_owned();
        let response = json!({
            "type": "text",
            "file": { "filePath": file, "content": content, "numLines": 1, "startLine": 1, "totalLines": 1 }
        });
        w.redact(
            w.payload("Read", json!({ "file_path": file }), response),
            None,
        )
        .map(|v| {
            v["file"]["content"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        })
    };
    assert_eq!(
        read(
            ".env.example",
            "HELIUS_API_KEY=your_helius_key_here\nOPENAI_API_KEY=\n"
        ),
        None
    );
    assert_eq!(
        read(
            "ci.yml",
            "      - run: HELIUS_API_KEY=${{ secrets.HELIUS_API_KEY }} npm test\n"
        ),
        None
    );
    assert_eq!(
        w.bash(
            Some("docker inspect web"),
            "\"Env\": [\"HELIUS_API_KEY=abc123def\", \"PATH=/usr/bin\"]\n"
        )
        .as_deref(),
        Some("\"Env\": [\"HELIUS_API_KEY=***REDACTED:api_key***\", \"PATH=/usr/bin\"]\n")
    );
    assert_eq!(
        read(
            "deploy.sh",
            "export HELIUS_API_KEY=3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f\n"
        )
        .as_deref(),
        Some("export HELIUS_API_KEY=***REDACTED:api_key***\n")
    );
}

/// Placeholders stay readable in the env-line pass too: `cat .env.example` keeps
/// `your_…_here`, `<…>` and `changeme`, while a process env dump still blanks a value that
/// only starts with `$`.
#[test]
fn env_line_placeholders_stay_readable() {
    let w = World::new();
    let example = "HELIUS_API_KEY=your_helius_key_here\nDB_PASSWORD=<your password>\n\
                   AUTH_TOKEN=changeme\nGH_TOKEN=xxxxxxxxxxxx\n";
    assert_eq!(w.bash(Some("cat .env.example"), example), None);
    assert_eq!(
        w.bash(
            Some("printenv"),
            "DB_PASSWORD=$uperSecret9\nSIGNER_SEED=q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee\n"
        )
        .as_deref(),
        Some("DB_PASSWORD=***REDACTED:env***\nSIGNER_SEED=***REDACTED:env***\n")
    );
}

/// Env templates (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`) skip the
/// env-line pass when a command only prints them; placeholders (`example`, `…-here`,
/// `user:password`, a vendor prefix on a placeholder) stay readable in any output, and so does a
/// URL with no credential. Real credentials are still blanked.
#[test]
fn env_templates_and_public_urls_stay_readable() {
    let w = World::new();
    let template = "HELIUS_API_KEY=your-helius-api-key\n\
                    DATABASE_URL=postgres://user:password@localhost:5432/app\n\
                    RPC_URL=https://api.devnet.solana.com\nJWT_SECRET=example\n\
                    SESSION_SECRET=change-this-secret-here\nSIGNING_KEY=dev-signing-key\n\
                    STRIPE_KEY=sk_test_your_key_here\n\
                    GH_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n";
    std::fs::create_dir_all(w.proj().join("apps/web")).unwrap();
    for name in [
        ".env.example",
        ".env.sample",
        ".env.template",
        "apps/web/.env.dist",
    ] {
        std::fs::write(w.proj().join(name), template).unwrap();
        for command in [
            format!("cat {name}"),
            format!("grep -n KEY {name}"),
            format!("head -n 20 {name}"),
            format!("cat {name} | grep -v '^#'"),
            format!("cat {name} 2>/dev/null"),
        ] {
            assert_eq!(w.bash(Some(&command), template), None, "{command}");
        }
    }
    let file = w.proj().join(".env.example");
    let response = json!({
        "type": "text",
        "file": { "filePath": file, "content": template, "numLines": 8, "startLine": 1, "totalLines": 8 }
    });
    assert_eq!(
        w.redact(
            w.payload("Read", json!({ "file_path": file }), response),
            None
        ),
        None
    );
    let compose = "      DATABASE_URL: postgres://user:password@db:5432/app\n      \
                   JWT_SECRET: example\n      SESSION_SECRET: change-this-secret-here\n";
    assert_eq!(w.bash(Some("cat docker-compose.yml"), compose), None);
    let public = "NEXT_PUBLIC_RPC_URL=https://api.devnet.solana.com\n\
                  SOLANA_RPC_URL=http://127.0.0.1:8899\n\
                  DATABASE_URL=postgres://user:password@localhost:5432/app\n";
    for command in ["cat .env.local", "printenv"] {
        assert_eq!(w.bash(Some(command), public), None, "{command}");
    }

    let real = format!(
        "HELIUS_RPC_URL=https://mainnet.helius-rpc.com/?api-key={RANDOM}\n\
         DATABASE_URL=postgres://admin:S3cr3tP4ssw0rd@db.internal:5432/app\n\
         JWT_SECRET=example-{RANDOM}\nSTRIPE_KEY=sk_test_{RANDOM}\nSIGNER_SEED=your-{RANDOM}\n"
    );
    let blanked = "HELIUS_RPC_URL=https://mainnet.helius-rpc.com/?api-key=***REDACTED:env***\n\
                   DATABASE_URL=postgres://admin:***REDACTED:env***@db.internal:5432/app\n\
                   JWT_SECRET=***REDACTED:env***\nSTRIPE_KEY=***REDACTED:api_key***\n\
                   SIGNER_SEED=***REDACTED:env***\n";
    for command in [
        "cat .env.local",
        "cat .env.example .env",
        "cat .env.example; env",
    ] {
        assert_eq!(
            w.bash(Some(command), &real).as_deref(),
            Some(blanked),
            "{command}"
        );
    }
    assert_eq!(
        w.bash(
            Some("cat .env.example"),
            &format!("STRIPE_KEY=sk_test_{RANDOM}\n")
        )
        .as_deref(),
        Some("STRIPE_KEY=***REDACTED:api_key***\n")
    );
}

/// A command that reads more than templates keeps the env-line pass: an attached `-e` or another
/// pattern option leaves the next word a file, a recursive grep searches the directory, `xargs`
/// adds files, and a template can be a link to a real env file.
#[test]
fn a_command_that_also_reads_an_env_file_is_blanked() {
    let w = World::new();
    std::fs::create_dir_all(w.root.join("other-api")).unwrap();
    let token = "AUTH_TOKEN=k9Qw2Lr8Zp4Xv7Nm3Tb6Yh1Jf5Gd0Sa\n";
    std::fs::write(w.root.join("other-api/.env"), token).unwrap();
    std::fs::write(w.proj().join(".env.example"), "AUTH_TOKEN=\n").unwrap();
    for command in [
        "grep -h -e. ../other-api/.env .env.example",
        "grep -h --regex=. ../other-api/.env .env.example",
        "grep -h -fpatterns.txt ../other-api/.env .env.example",
        "rg -e. ../other-api/.env .env.example",
        "echo ../other-api/.env | xargs cat .env.example",
    ] {
        assert_eq!(
            w.bash(Some(command), token).as_deref(),
            Some("AUTH_TOKEN=***REDACTED:env***\n"),
            "{command}"
        );
    }
    assert_eq!(
        w.bash(
            Some("grep -rh -e PASS -e SECRET < .env.example"),
            "SMTP_PASSWORD=mailpass1\n"
        )
        .as_deref(),
        Some("SMTP_PASSWORD=***REDACTED:env***\n")
    );
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../other-api/.env", w.proj().join(".env.sample")).unwrap();
        assert_eq!(
            w.bash(Some("cat .env.sample"), token).as_deref(),
            Some("AUTH_TOKEN=***REDACTED:env***\n")
        );
    }
}

/// A real password that opens like a placeholder word (`ChangeMe2024!`, `Pasteur1885`), reads as
/// a call (`Pa55w0rd(1)`) or starts with `$` and holds a random token is blanked in an env dump,
/// an env file and a URL. Placeholders that spell themselves out stay.
#[test]
fn real_passwords_are_not_read_as_placeholders() {
    let w = World::new();
    let dump = "DB_PASSWORD=ChangeMe2024!\nSMTP_PASSWORD=Pasteur1885\nADMIN_PASSWORD=Pa55w0rd(1)\n\
                API_SECRET=Todo2024x\nJWT_SECRET=Replace9me\nAUTH_SECRET=Example.Prod-77\n";
    let blanked = "DB_PASSWORD=***REDACTED:env***\nSMTP_PASSWORD=***REDACTED:env***\n\
                   ADMIN_PASSWORD=***REDACTED:env***\nAPI_SECRET=***REDACTED:env***\n\
                   JWT_SECRET=***REDACTED:env***\nAUTH_SECRET=***REDACTED:env***\n";
    for command in ["printenv", "cat .env"] {
        assert_eq!(
            w.bash(Some(command), dump).as_deref(),
            Some(blanked),
            "{command}"
        );
    }
    // Code output keeps a value written as a call (`key = substr(arg, 1)`), so not that one.
    let in_code = |text: &str| text.replace("ADMIN_PASSWORD=Pa55w0rd(1)\n", "");
    assert_eq!(
        w.bash(Some("cat deploy.sh"), &in_code(dump)).as_deref(),
        Some(
            blanked
                .replace("ADMIN_PASSWORD=***REDACTED:env***\n", "")
                .as_str()
        )
    );
    for password in [
        "ChangeMe2024!",
        "Pasteur1885",
        "Example.Prod-77",
        "Pa55w0rd(1)",
        "secret",
    ] {
        assert_eq!(
            w.bash(
                Some("printenv"),
                &format!("SERVICE_URI=postgres://app:{password}@prod-db:5432/app\n")
            )
            .as_deref(),
            Some("SERVICE_URI=postgres://app:***REDACTED:env***@prod-db:5432/app\n"),
            "{password}"
        );
    }
    assert_eq!(
        w.bash(
            Some("cat docker-compose.yml"),
            "postgres://app:$k9Qw2Lr8Zp4Xv7Nm3Tb6Yh1Jf5Gd0Sa@prod-db:5432/app\n"
        )
        .as_deref(),
        Some("postgres://app:***REDACTED:env***@prod-db:5432/app\n")
    );
    assert_eq!(
        w.bash(
            Some("./show.sh"),
            "HELIUS_API_KEY=$k9Qw2Lr8Zp4Xv7Nm3Tb6Yh1Jf5Gd0Sa\n"
        )
        .as_deref(),
        Some("HELIUS_API_KEY=***REDACTED:api_key***\n")
    );
    let placeholders =
        "DB_PASSWORD=<your password>\nAUTH_SECRET=change-me\nJWT_SECRET=REPLACE_ME\n\
                        API_SECRET=paste-your-secret-here\nSMTP_PASSWORD=TODO\nGH_TOKEN=example\n\
                        KMS_SECRET=exec(op read op://vault/app/kms)\n";
    assert_eq!(w.bash(Some("cat .env"), placeholders), None);
}

/// A vendor prefix with an ellipsis (`sk-...`) and an all-zero key are what docs and templates
/// write for a key, so they stay readable. A value that only ends in dots is not one.
#[test]
fn an_elided_or_all_zero_key_is_a_placeholder() {
    let w = World::new();
    let zeros = "0".repeat(63);
    let text = format!(
        "OPENAI_API_KEY=sk-...\nANTHROPIC_API_KEY=sk-ant-…\nPRIVATE_KEY=0x{zeros}0\n\
         STRIPE_SECRET=sk_test_...\n"
    );
    for command in ["cat .env.example", "cat README.md", "cat .env"] {
        assert_eq!(w.bash(Some(command), &text), None, "{command}");
    }
    assert_eq!(
        w.bash(
            Some("cat .env"),
            &format!("DB_PASSWORD=wait...\nHELIUS_API_KEY=abc123...\nPRIVATE_KEY=0x{zeros}1\n")
        )
        .as_deref(),
        Some(
            "DB_PASSWORD=***REDACTED:env***\nHELIUS_API_KEY=***REDACTED:env***\n\
             PRIVATE_KEY=***REDACTED:env***\n"
        )
    );
}

/// The result of a Read of `name` holding `content`, or `None` when it comes back unchanged.
fn read(w: &World, name: &str, content: &str) -> Option<String> {
    let file = w.proj().join(name).to_string_lossy().into_owned();
    let lines = content.lines().count();
    let response = json!({
        "type": "text",
        "file": { "filePath": file, "content": content, "numLines": lines, "startLine": 1, "totalLines": lines }
    });
    w.redact(
        w.payload("Read", json!({ "file_path": file }), response),
        None,
    )
    .map(|v| {
        v["file"]["content"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    })
}

/// Source that names an API key reads unchanged: arguments, lookups, format strings, test values, and
/// strings that end in `API_KEY=`, whose closing quote opens no value.
#[test]
fn source_that_names_a_key_reads_unchanged() {
    let w = World::new();
    for (file, content) in [
        ("app/llm.py", "client = OpenAI(api_key=api_key)\n"),
        ("app/llm.py", "client = OpenAI(api_key=self.api_key, timeout=30)\n"),
        ("app/llm.py", "llm = Chat(model=m, api_key=settings.OPENAI_API_KEY)\n"),
        ("app/llm.py", "client = OpenAI(api_key=os.environ[\"OPENAI_API_KEY\"])\n"),
        ("app/llm.py", "client = OpenAI(api_key=os.getenv(\"OPENAI_API_KEY\"))\n"),
        ("app/llm.py", "def __init__(self, api_key=None, base_url=None):\n    pass\n"),
        ("app/llm.py", "Account(private_key=private_key, key2=keys[1])\n"),
        ("app/llm.py", "Account(private_key=config.key1)\n"),
        ("app/llm.py", "url = f\"https://rpc.example.com/?api_key={api_key}\"\n"),
        ("app/llm.py", "url = \"https://rpc.example.com/?api_key=%s\" % key\n"),
        ("app/llm.py", "client = Client(api_key=\"test-key\")\n"),
        ("src/rpc.rs", "let url = format!(\"https://api.example.com/?api_key={}\", key);\nlet n = 1;\n"),
        ("src/rpc.rs", "let url = format!(\"{base}/?api_key={api_key}\");\n"),
        ("src/q.ts", "const re = /api_key=([^&]+)/;\ns.replace(/(api_key=)[^&]*/, \"$1***\");\n"),
        (
            "src/q.ts",
            "const url = \"https://api.example.com/v1?api_key=\" + apiKey;\nconst res = get(url);\n\nexport const name = \"other\";\n",
        ),
        (
            "scripts/setup.sh",
            "if ! grep -q \"^HELIUS_API_KEY=\" .env; then\n  cp .env.example .env\n  anchor build\nfi\necho \"ready\"\n",
        ),
        (
            "scripts/setup.sh",
            "grep -q \"API_KEY=\" .env && echo \"found\"\nsed -i \"s/^API_KEY=.*/API_KEY=$KEY/\" .env\n",
        ),
        (
            "app/env.py",
            "if line.startswith(\"API_KEY=\"):\n    return line.split('=', 1)[1]\nNAME = \"x\"\n",
        ),
        ("app/env.py", "if line.startswith('API_KEY='):\n    pass\nNAME = 'x1y2z3'\n"),
        ("README.md", "export OPENAI_API_KEY=\"sk-your-key\"\nexport HELIUS_API_KEY=[your-key]\n"),
        ("README.md", "HELIUS_API_KEY=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx\nAPI_KEY={{API_KEY}}\n"),
        ("README.md", "API_KEY=00000000-0000-0000-0000-000000000000\nOPENAI_API_KEY=sk-ant-xxxxx\n"),
        (".github/workflows/ci.yml", "      - run: HELIUS_API_KEY=test npm test\n"),
        ("ci.sh", "OPENAI_API_KEY=dummy pytest -q\nHELIUS_API_KEY=not-a-real-key npm test\n"),
        (
            "src/pem.ts",
            "const header = \"-----BEGIN PRIVATE KEY-----\";\nconst footer = \"-----END PRIVATE KEY-----\";\nreturn pem.replace(header, \"\").replace(footer, \"\");\n",
        ),
        ("docs/pem.md", "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n"),
        ("src/keys.ts", "{ \"privateKey\":\n  encode(\"a\") }\nconst b = \"x\";\n"),
    ] {
        assert_eq!(read(&w, file, content), None, "{content}");
        assert_eq!(
            w.bash(Some(&format!("cat {file}")), content),
            None,
            "{content}"
        );
    }
}

/// A key in an assignment is blanked by itself, quoted or not, and never past its line.
#[test]
fn a_key_is_blanked_by_itself_on_its_line() {
    let w = World::new();
    let uuid = "3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f";
    for (line, want) in [
        ("export HELIUS_API_KEY={}", "export HELIUS_API_KEY=#"),
        (
            "HELIUS_API_KEY=\"{}\" npm start",
            "HELIUS_API_KEY=\"#\" npm start",
        ),
        ("echo \"API_KEY={}\" >> .env", "echo \"API_KEY=#\" >> .env"),
        (
            "client = Client(api_key=\"{}\", retries=3)",
            "client = Client(api_key=\"#\", retries=3)",
        ),
        (
            "client = Client(api_key='{}')",
            "client = Client(api_key='#')",
        ),
        (
            "url = \"https://x.example.com/?api_key={}&limit=10\"",
            "url = \"https://x.example.com/?api_key=#&limit=10\"",
        ),
        ("API_KEY=\"{}", "API_KEY=\"#"),
        ("PRIVATE_KEY={}; npm start", "PRIVATE_KEY=#; npm start"),
        ("API_KEY=${API_KEY:-{}}", "API_KEY=${API_KEY:-#}"),
    ] {
        let content = format!("a = \"1\"\n{}\nb = \"2\"\n", line.replace("{}", uuid));
        let want = format!(
            "a = \"1\"\n{}\nb = \"2\"\n",
            want.replace('#', "***REDACTED:api_key***")
        );
        assert_eq!(read(&w, "run.sh", &content).as_deref(), Some(want.as_str()));
    }
}

/// Command output with its `***REDACTED:env***` markers written `#`.
fn shown(w: &World, command: &str, stdout: &str) -> String {
    w.bash(Some(command), stdout)
        .unwrap_or_else(|| stdout.to_string())
        .replace("***REDACTED:env***", "#")
}

/// In code, a config file, a log or an API answer, the secret itself is blanked and what is around it
/// stays: the string in a declaration or a call, the default of an expansion, the token after `Bearer`.
#[test]
fn a_secret_is_blanked_where_it_stands() {
    let w = World::new();
    let uuid = "3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f";
    for (command, text, want) in [
        // Declarations, calls and collections.
        ("cat src/rpc.rs", "pub const HELIUS_API_KEY: &str = \"{U}\";", "pub const HELIUS_API_KEY: &str = \"#\";"),
        ("git diff", "+SECRET_KEY: str = \"{T}\"", "+SECRET_KEY: str = \"#\""),
        ("cat app.py", "DB_PASSWORD = os.getenv(\"DB_PASSWORD\", \"{P}\")", "DB_PASSWORD = os.getenv(\"DB_PASSWORD\", \"#\")"),
        ("cat app.py", "DB_PASSWORD: SecretStr = SecretStr(\"{P}\")", "DB_PASSWORD: SecretStr = SecretStr(\"#\")"),
        ("cat app.py", "AUTH = (\"admin\", \"{P}\")", "AUTH = (\"admin\", \"#\")"),
        ("cat app.py", "TOKENS = {\"prod\": \"{T}\", \"dev\": \"\"}", "TOKENS = {\"prod\": \"#\", \"dev\": \"\"}"),
        ("cat app.toml", "api_keys = [\"{U}\", \"{T}\"]", "api_keys = [\"#\", \"#\"]"),
        ("cat src/a.ts", "const JWT_SECRET = process.env.JWT_SECRET || \"{T}\";", "const JWT_SECRET = process.env.JWT_SECRET || \"#\";"),
        ("cat src/a.ts", "export const JWT_SECRET: string = \"{T}\";", "export const JWT_SECRET: string = \"#\";"),
        ("cat src/a.ts", "const client = connect({ apiKey: \"{U}\", region: \"eu\" });", "const client = connect({ apiKey: \"#\", region: \"eu\" });"),
        ("cat A.java", "private static final String API_KEY = \"{U}\";", "private static final String API_KEY = \"#\";"),
        ("cat main.go", "\tPassword: \"{P}\",", "\tPassword: \"#\","),
        ("cat main.go", "apiKey := \"{U}\"", "apiKey := \"#\""),
        ("cat src/a.rs", "static API_SECRET: Lazy<String> = Lazy::new(|| \"{T}\".into());", "static API_SECRET: Lazy<String> = Lazy::new(|| \"#\".into());"),
        // Config files.
        ("cat settings.yaml", "database:\n  password: {P}\n  user: app", "database:\n  password: #\n  user: app"),
        ("cat settings.yaml", "  api_key: {U} # helius", "  api_key: # # helius"),
        ("cat settings.yaml", "  DB_PASSWORD: &pw {P}", "  DB_PASSWORD: &pw #"),
        ("cat app.properties", "spring.datasource.password={P}", "spring.datasource.password=#"),
        ("cat Dockerfile", "ARG NPM_TOKEN={T}\nENV JWT_SECRET={T}", "ARG NPM_TOKEN=#\nENV JWT_SECRET=#"),
        ("cat docker-compose.yml", "      - JWT_SECRET={T}\n      - NODE_ENV=production", "      - JWT_SECRET=#\n      - NODE_ENV=production"),
        ("cat config.json", "{\"dbPassword\": \"{P}\", \"maxTokens\": 1024}", "{\"dbPassword\": \"#\", \"maxTokens\": 1024}"),
        // The default of an expansion.
        ("cat docker-compose.yml", "  POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-{P}}", "  POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-#}"),
        ("cat run.sh", "DB_PASSWORD=\"${DB_PASSWORD:-{P}}\"", "DB_PASSWORD=\"${DB_PASSWORD:-#}\""),
        ("cat run.sh", "API_TOKEN=${API_TOKEN-{T}}", "API_TOKEN=${API_TOKEN-#}"),
        // Git, logs and HTTP.
        ("git diff .env", "-DB_PASSWORD={P}\n+JWT_SECRET={T}\n PORT=3000", "-DB_PASSWORD=#\n+JWT_SECRET=#\n PORT=3000"),
        ("git log -p -1", "-export DB_PASSWORD='{P}'\n+export DB_PASSWORD='${DB_PASSWORD}'", "-export DB_PASSWORD='#'\n+export DB_PASSWORD='${DB_PASSWORD}'"),
        ("gh run view 1 --log", "test\t2026-12-03T00:01:02Z + JWT_SECRET={T} npm test", "test\t2026-12-03T00:01:02Z + JWT_SECRET=# npm test"),
        ("curl -v https://api.example.com", "> Authorization: Bearer {T}\n> x-api-key: {U}", "> Authorization: Bearer #\n> x-api-key: #"),
        ("npm start", "using Server=db;User ID=sa;Password={P};Encrypt=True", "using Server=db;User ID=sa;Password=#;Encrypt=True"),
        ("npm start", "dsn: host=db user=app password={P} dbname=app", "dsn: host=db user=app password=# dbname=app"),
        // Platforms.
        ("docker inspect api", "\"Env\": [\"NODE_ENV=production\", \"POSTGRES_PASSWORD={P}\", \"JWT_SECRET={T}\"],", "\"Env\": [\"NODE_ENV=production\", \"POSTGRES_PASSWORD=#\", \"JWT_SECRET=#\"],"),
        ("docker inspect -f '{{.Config.Env}}' api", "[NODE_ENV=production POSTGRES_PASSWORD={P} JWT_SECRET={T} PATH=/usr/bin]", "[NODE_ENV=production POSTGRES_PASSWORD=# JWT_SECRET=# PATH=/usr/bin]"),
        ("systemctl show api -p Environment", "Environment=NODE_ENV=production DB_PASSWORD={P} PORT=1", "Environment=NODE_ENV=production DB_PASSWORD=# PORT=1"),
        ("kubectl get secret app -o yaml", "data:\n  password: aHVudGVyMi1CbHVlIQ==\n  api-key: M2YyYTljMWU=\nkind: Secret", "data:\n  password: #\n  api-key: #\nkind: Secret"),
        ("aws iam create-access-key --user-name ci", "\"SecretAccessKey\": \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYzzzzzzzz\",\n\"Status\": \"Active\"", "\"SecretAccessKey\": \"#\",\n\"Status\": \"Active\""),
        ("docker logs api", "listening with JWT_SECRET={T}", "listening with JWT_SECRET=#"),
        // Inside a JSON or a code string, where a line break and a quote are escaped.
        ("gh api repos/a/b/issues/1", "{\"body\":\"{\\\"api_key\\\":\\\"{U}\\\",\\\"limit\\\":10}\"}", "{\"body\":\"{\\\"api_key\\\":\\\"#\\\",\\\"limit\\\":10}\"}"),
        ("cat run.json", "{\"log\": \"DB_PASSWORD={P}\\nPORT=3000\\nJWT_SECRET={T}\\n\"}", "{\"log\": \"DB_PASSWORD=#\\nPORT=3000\\nJWT_SECRET=#\\n\"}"),
        ("cat src/t.rs", "let env = \"DB_PASSWORD={P}\\nKEY_PATH=/Users/dev/id.json\\n\";", "let env = \"DB_PASSWORD=#\\nKEY_PATH=/Users/dev/id.json\\n\";"),
        ("docker inspect api", "\"Cmd\": [\"sh\", \"-c\", \"export DB_PASSWORD={P}\\nnode .\"],", "\"Cmd\": [\"sh\", \"-c\", \"export DB_PASSWORD=#\\nnode .\"],"),
        // A value whose name stands before it.
        ("kubectl get deploy api -o yaml", "        - name: DB_PASSWORD\n          value: {P}\n        - name: PORT\n          value: \"3000\"\n        - name: JWT_SECRET\n          value: \"{T}\"", "        - name: DB_PASSWORD\n          value: #\n        - name: PORT\n          value: \"3000\"\n        - name: JWT_SECRET\n          value: \"#\""),
        ("aws ecs describe-task-definition --task-definition api", "{\"environment\":[{\"name\":\"DB_PASSWORD\",\"value\":\"{P}\"},{\"name\":\"NODE_ENV\",\"value\":\"production\"}]}", "{\"environment\":[{\"name\":\"DB_PASSWORD\",\"value\":\"#\"},{\"name\":\"NODE_ENV\",\"value\":\"production\"}]}"),
        ("cat task.json", "            {\n              \"name\": \"API_TOKEN\",\n              \"value\": \"{T}\"\n            },", "            {\n              \"name\": \"API_TOKEN\",\n              \"value\": \"#\"\n            },"),
        ("cat main.tf", "  { name = \"JWT_SECRET\", value = \"{T}\" },", "  { name = \"JWT_SECRET\", value = \"#\" },"),
        ("cat stack.json", "{\"ParameterKey\": \"DbPassword\", \"ParameterValue\": \"{P}\"}", "{\"ParameterKey\": \"DbPassword\", \"ParameterValue\": \"#\"}"),
        ("aws ssm get-parameters --names x", "{\"Name\": \"/app/db_password\", \"Type\": \"SecureString\", \"Value\": \"{P}\"}", "{\"Name\": \"/app/db_password\", \"Type\": \"SecureString\", \"Value\": \"#\"}"),
        ("curl -s https://api.example.com/env", "{\"key\":\"API_TOKEN\",\"value\":\"{T}\",\"target\":[\"production\"]}", "{\"key\":\"API_TOKEN\",\"value\":\"#\",\"target\":[\"production\"]}"),
        ("cat app.har", "{\"name\":\"Authorization\",\"value\":\"Bearer {T}\"}", "{\"name\":\"Authorization\",\"value\":\"#\"}"),
        // The RPC URL of the CLI, at a provider that no list knows.
        ("solana config get", "RPC URL: https://acme.rpcpool.example/{U} \nWebSocket URL: wss://acme.rpcpool.example/{U}/ (computed)", "RPC URL: https://acme.rpcpool.example/# \nWebSocket URL: wss://acme.rpcpool.example/#/ (computed)"),
        // Pairs joined by commas, and a comment after a value.
        ("docker logs api", "connect user=app,password=hunter2,db=x", "connect user=app,password=#,db=x"),
        ("docker logs api", "env: [A=b DB_PASSWORD=hunter2 C=d]", "env: [A=b DB_PASSWORD=# C=d]"),
        ("docker logs api", "connect (retry 2) user=app, password=hunter2, db=x", "connect (retry 2) user=app, password=#, db=x"),
        ("cat a.properties", "spring.datasource.password=Xk2)9vLq", "spring.datasource.password=#"),
        ("cat a.yml", "  password: hunter2 (from the vault)", "  password: # (from the vault)"),
        // Lines that end in a carriage return, and connection strings that end their line.
        ("printenv", "API_TOKEN={T}\r\nA=b\r\n", "API_TOKEN=#\r\nA=b\r\n"),
        ("cat .env", "DB_PASSWORD=\"{P}\"\r\nJWT_SECRET={T}\r\n", "DB_PASSWORD=\"#\"\r\nJWT_SECRET=#\r\n"),
        ("cat app.config", "Server=db;User ID=sa;Password=hunter2;", "Server=db;User ID=sa;Password=#;"),
        ("cat app.properties", "db.password=hunter2", "db.password=#"),
        // A password of words, where an upper-case name says that it is one.
        ("cat run.sh", "export DB_PASSWORD=stone-winter-correct", "export DB_PASSWORD=#"),
        ("cat docker-compose.yml", "      POSTGRES_PASSWORD: correcthorse", "      POSTGRES_PASSWORD: #"),
        ("cat settings.yaml", "  password: P@ssword", "  password: #"),
        ("docker logs api", "starting with REDIS_AUTH=Winter4762* on 3000", "starting with REDIS_AUTH=# on 3000"),
        ("printenv", "REDIS_AUTH=riverstone\nBASIC_AUTH=app:riverstone", "REDIS_AUTH=#\nBASIC_AUTH=#"),
        ("cat run.sh", "SERVICE_ROLE_KEY=uGsISjUEDewJ", "SERVICE_ROLE_KEY=#"),
        ("cat settings.yaml", "  api_key: IhzKmqxfXbGi.kcl", "  api_key: #"),
        // A password that could be a member, a type or a pattern.
        ("cat run.sh", "DB_PASSWORD=pa\\ntic9", "DB_PASSWORD=#"),
        ("cat run.sh", "DB_PASSWORD=Blue.Moon42", "DB_PASSWORD=#"),
        ("cat settings.yaml", "  password: Xk(9vLq2w", "  password: #"),
        ("cat settings.yaml", "  password: Xk<9v\"Lq2w", "  password: #"),
        ("cat page.html", "<li>password: hunter2-Blue!</li>", "<li>password: #</li>"),
        ("cat settings.yaml", "  smtp_pass: abcd efgh ijkl mnop", "  smtp_pass: #"),
        ("cat settings.yaml", "  password: a[0]b!9Kq", "  password: #"),
        ("cat docker-compose.yml", "  DATABASE_URL: postgres://app:{P}@db:5432/app", "  DATABASE_URL: postgres://app:#@db:5432/app"),
        // Names of two words, as tools print them.
        ("cast wallet new", "Address:     0x7099797Cd8f0dF0eF1B2c3D4e5F60718293a4b5C\nPrivate key: 0x{H}", "Address:     0x7099797Cd8f0dF0eF1B2c3D4e5F60718293a4b5C\nPrivate key: #"),
        ("npx tool keys create", "API key: {U}\nAccess Token: {T}\n  Signing secret:  {T}", "API key: #\nAccess Token: #\n  Signing secret:  #"),
        ("vault operator init", "Unseal Key 1: {T}\nInitial Root Token: {T}", "Unseal Key 1: #\nInitial Root Token: #"),
        ("./setup.sh", "Your database password: {P}", "Your database password: #"),
        // More than one in a value.
        ("printenv", "OPENAI_KEYS=sk-proj-abcdefghijklmnopqrstuvwxyz0123,{T}", "OPENAI_KEYS=***REDACTED:api_key***,#"),
    ] {
        let fill = |s: &str| {
            s.replace("{U}", uuid)
                .replace("{T}", RANDOM)
                .replace("{P}", "hunter2-Blue!")
                .replace("{H}", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")
        };
        assert_eq!(shown(&w, command, &fill(text)), want, "{command}");
    }
}

/// A password option's value is blanked when a space or `=` joins it, as is MySQL's `-p<password>`. Help
/// text, references, files, other options and a `-p` that is a port stay.
#[test]
fn a_password_option_is_blanked_with_a_space_too() {
    let w = World::new();
    let p = "hunter2-Blue!";
    for (command, text, want) in [
        (
            "cat run.log",
            format!("mysql -u root --password {p} -h db"),
            "mysql -u root --password # -h db",
        ),
        (
            "cat run.log",
            format!("mysql -u root --password={p} -h db"),
            "mysql -u root --password=# -h db",
        ),
        (
            "cat run.log",
            format!("docker login -u me --password \"{RANDOM}\" ghcr.io"),
            "docker login -u me --password \"#\" ghcr.io",
        ),
        (
            "cat run.log",
            format!("  --db-password '{p}' \\"),
            "  --db-password '#' \\",
        ),
        (
            "cat run.log",
            format!("./deploy --admin-pass\t{p}"),
            "./deploy --admin-pass\t#",
        ),
        (
            "ps aux",
            format!("app  4242  0.0  node seed.js --password {p}"),
            "app  4242  0.0  node seed.js --password #",
        ),
        (
            "cat run.log",
            format!("mysql -uroot -p{p} -h db app"),
            "mysql -uroot -p# -h db app",
        ),
        (
            "cat run.log",
            format!("mysqldump -h db -u app -p'{p}' app > dump.sql"),
            "mysqldump -h db -u app -p'#' app > dump.sql",
        ),
        (
            "cat run.log",
            format!("+ /usr/bin/mariadb-dump -uapp -p{RANDOM} app"),
            "+ /usr/bin/mariadb-dump -uapp -p# app",
        ),
        (
            "cat run.log",
            format!("docker exec db mysqladmin -u root -p\"{p}\" status"),
            "docker exec db mysqladmin -u root -p\"#\" status",
        ),
    ] {
        assert_eq!(shown(&w, command, &text), want, "{text}");
    }
    for (command, stdout) in [
        ("mysql --help", "  -p, --password[=name] Password to use when connecting to server.\n  -P, --port=#        Port number to use for connection.\n"),
        ("docker login --help", "  -p, --password string   Password\n      --password-stdin    Take the password from stdin\n"),
        ("cat README.md", "    --password <password>   The password to use\n    --password PASSWORD\n    --password TEXT  Password for the user\n"),
        ("cat run.sh", "mysql --password \"$DB_PASSWORD\" -h db\nmysql --password $DB_PASSWORD\ndocker login --password ${{ secrets.GHCR_TOKEN }}\n"),
        ("cat run.sh", "pg_dump --password-file /run/secrets/pw\nmysql --password -h db\nmysql --password\nmysql -u root -p\nmysql -u root -p app\n"),
        ("cat run.sh", "mysql -uroot -proot app\nmysql -p$MYSQL_PWD app\nmysql -P3306 -h db\nmysql --password correcthorse\n"),
        ("cat run.sh", "psql -h db -p5432 -U app\npsql -p 5432 app\nssh -p2222 box\npg_dump -p5432 app | mysql -uroot app\n"),
        ("cat run.sh", "docker run -p3306:3306 mysql:8\ndocker run -p8080:80 -p127.0.0.1:5432:5432 app\n"),
        ("cat debug.md", "mysqld runs as pid 123456:\nstrace -f -p123456\nps -o rss= -p123456\n"),
        ("cat notes.md", "the --password flag takes the password\n"),
    ] {
        assert_eq!(w.bash(Some(command), stdout), None, "{command}: {stdout}");
    }
}

/// The word `password` in code, a quoted key, a tuple or a log is no SQL keyword: what follows it up to the
/// next quote stays. The statements that set a password are still blanked.
#[test]
fn password_in_code_and_quotes_is_no_sql() {
    let w = World::new();
    for (command, stdout) in [
        ("cat app.py", "d2 = {'password': os.environ['APP_URL'], 'a': 'b'}\n"),
        ("cat app.py", "client = Client(\n  password=cfg['password'],\n)\nrequests.post('https://api.example.com/x', json=d2)\n"),
        ("cargo test", "curl -X POST $B/login -d \"p=$PASSWORD\": Ask { reason: \"Outbound POST to an unknown host\" }\n"),
        ("cat tests.py", "gone(r, (\"password\",), cmd=\"kubectl get secret x -o yaml\")\n"),
        ("cat cases.py", "    'password_field': 'password', || gone: 'password'\n    'password_field': 'password',\n    gone: 'password'\n"),
        ("cat cli.py", "subprocess.run([\"mysql\", \"--password\", password_var, \"-h\", host])\n"),
        ("cat ci.yml", "      - run: login --password \"$PW\" && login --password ${{ secrets.X }}\n"),
        ("tool --help", "      --password string   the password\n"),
        ("cat a.md", "the user's password 'Zq8vL2pR9xK4mW7n' is in the vault\nWITH PASSWORD 'Zq8vL2pR9xK4mW7n' in a sentence\n"),
    ] {
        assert_eq!(w.bash(Some(command), stdout), None, "{stdout}");
    }
    let marker = "***REDACTED:env***";
    for (text, want) in [
        (
            "CREATE USER app WITH PASSWORD 'Zq8vL2pR9xK4mW7n';",
            format!("CREATE USER app WITH PASSWORD '{marker}';"),
        ),
        (
            "ALTER USER app PASSWORD 'Zq8!vR2mWx7#pL'",
            format!("ALTER USER app PASSWORD '{marker}'"),
        ),
        (
            "psql -c \"ALTER USER app PASSWORD 'Zq8!vR2mWx7#pL'\"",
            format!("psql -c \"ALTER USER app PASSWORD '{marker}'\""),
        ),
        (
            "CREATE USER x IDENTIFIED BY 'Zq8vL2pR9'",
            format!("CREATE USER x IDENTIFIED BY '{marker}'"),
        ),
        (
            "SET PASSWORD FOR x = 'Zq8vL2pR9'",
            format!("SET PASSWORD FOR x = '{marker}'"),
        ),
    ] {
        assert_eq!(
            w.bash(Some("cat init.sql"), text).as_deref(),
            Some(want.as_str()),
            "{text}"
        );
    }
}

/// The password a SQL statement sets is blanked: `PASSWORD '…'`, `IDENTIFIED BY '…'` and `SET PASSWORD
/// … = '…'`, in any case. A variable, a parameter, a template, a placeholder and the words around it stay.
#[test]
fn a_password_in_sql_is_blanked() {
    let w = World::new();
    let p = "hunter2-Blue!";
    for (text, want) in [
        (
            format!("CREATE USER app WITH PASSWORD '{p}';"),
            "CREATE USER app WITH PASSWORD '#';",
        ),
        (
            format!("ALTER ROLE app WITH LOGIN PASSWORD '{RANDOM}';"),
            "ALTER ROLE app WITH LOGIN PASSWORD '#';",
        ),
        (
            format!("CREATE ROLE app LOGIN ENCRYPTED PASSWORD '{p}' VALID UNTIL 'infinity';"),
            "CREATE ROLE app LOGIN ENCRYPTED PASSWORD '#' VALID UNTIL 'infinity';",
        ),
        (
            format!("create user app with password \"{p}\";"),
            "create user app with password \"#\";",
        ),
        (
            format!("ALTER USER 'app'@'%' IDENTIFIED BY '{p}';"),
            "ALTER USER 'app'@'%' IDENTIFIED BY '#';",
        ),
        (
            format!(
                "CREATE USER 'app'@'localhost' IDENTIFIED WITH caching_sha2_password BY '{p}';"
            ),
            "CREATE USER 'app'@'localhost' IDENTIFIED WITH caching_sha2_password BY '#';",
        ),
        (
            format!("GRANT ALL ON app.* TO 'app'@'%' IDENTIFIED BY '{p}';"),
            "GRANT ALL ON app.* TO 'app'@'%' IDENTIFIED BY '#';",
        ),
        (
            format!("CREATE USER app IDENTIFIED BY {RANDOM};"),
            "CREATE USER app IDENTIFIED BY #;",
        ),
        (
            format!("SET PASSWORD FOR 'app'@'%' = '{p}';"),
            "SET PASSWORD FOR 'app'@'%' = '#';",
        ),
        (
            format!("SET PASSWORD = PASSWORD('{p}');"),
            "SET PASSWORD = PASSWORD('#');",
        ),
        (
            "ALTER USER app WITH PASSWORD 'it''s-Blue!9';".to_string(),
            "ALTER USER app WITH PASSWORD '#';",
        ),
        (
            format!("  -c \"ALTER USER app PASSWORD '{p}'\" \\"),
            "  -c \"ALTER USER app PASSWORD '#'\" \\",
        ),
    ] {
        assert_eq!(shown(&w, "cat init.sql", &text), want, "{text}");
    }
    let kept = "ALTER USER app PASSWORD NULL;\n\
                CREATE USER app WITH PASSWORD :'pw';\n\
                ALTER ROLE app PASSWORD $1;\n\
                cur.execute(\"CREATE USER %s WITH PASSWORD %s\", (user, pw))\n\
                CREATE USER app WITH PASSWORD '{{ db_password }}';\n\
                CREATE USER app WITH PASSWORD '${DB_PASSWORD}';\n\
                CREATE USER app WITH PASSWORD 'password';\n\
                CREATE USER app IDENTIFIED BY 'changeme';\n\
                CREATE USER app IDENTIFIED EXTERNALLY;\n\
                CREATE USER app IDENTIFIED BY tiger;\n\
                ALTER USER app PASSWORD EXPIRE;\n\
                -- Set a PASSWORD for each role, then GRANT.\n\
                password_encryption = 'scram-sha-256'\n";
    assert_eq!(w.bash(Some("cat init.sql"), kept), None, "{kept}");
}

/// A checksum-valid seed phrase is blanked written with dashes, in a Markdown table and in columns, numbered
/// or not, as it is with spaces. A published test phrase, prose and list words whose checksum fails stay.
#[test]
fn a_seed_phrase_in_other_layouts_is_redacted() {
    let w = World::new();
    let phrase = "session twin stem shop glass chat dune switch upset such noble wave";
    let words: Vec<&str> = phrase.split(' ').collect();
    let numbered = |i: usize| format!("{}. {}", i + 1, words[i]);
    // Two columns read down: 1 and 7 on the first line.
    let two: String = (0..6)
        .map(|r| format!(" {:<14}{}\n", numbered(r), numbered(r + 6)))
        .collect();
    let two_bare: String = (0..6)
        .map(|r| format!("{:<10}{}\n", words[r], words[r + 6]))
        .collect();
    let three: String = (0..4)
        .map(|r| {
            format!(
                "{:<12}{:<12}{}\n",
                numbered(r),
                numbered(r + 4),
                numbered(r + 8)
            )
        })
        .collect();
    let table: String = (0..12)
        .map(|i| format!("| {} | {} |\n", i + 1, words[i]))
        .collect();
    let table_two: String = (0..6)
        .map(|r| {
            format!(
                "| {} | {} | {} | {} |\n",
                r + 1,
                words[r],
                r + 7,
                words[r + 6]
            )
        })
        .collect();
    for text in [
        format!("{}\n", words.join("-")),
        format!("backup: {}\n", words.join("-")),
        format!("| # | Word |\n|---|------|\n{table}"),
        format!("| # | Word | # | Word |\n|---|---|---|---|\n{table_two}"),
        two,
        two_bare,
        three,
    ] {
        for out in [
            w.bash(Some("cat notes.md"), &text),
            read(&w, "notes.md", &text),
        ] {
            let out = out.unwrap_or_else(|| panic!("not redacted:\n{text}"));
            assert!(out.contains("***REDACTED:seed_phrase***"), "{out}");
            for word in ["session", "dune", "wave"] {
                assert!(!out.contains(word), "{word} in {out}");
            }
        }
    }

    let vector = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let vector: Vec<&str> = vector.split(' ').collect();
    let vector_two: String = (0..6)
        .map(|r| format!("{}. {}   {}. {}\n", r + 1, vector[r], r + 7, vector[r + 6]))
        .collect();
    let failing: Vec<&str> = phrase.replace("wave", "zoo").leak().split(' ').collect();
    let failing_two: String = (0..6)
        .map(|r| {
            format!(
                "{}. {}   {}. {}\n",
                r + 1,
                failing[r],
                r + 7,
                failing[r + 6]
            )
        })
        .collect();
    for text in [
        format!("{}\n", vector.join("-")),
        vector_two,
        format!("{}\n", failing.join("-")),
        failing_two,
        "| Read of `.env` | ask | ask | deny |\n| Write of `.env` | deny | deny | deny |\n"
            .to_string(),
        "a long-term roll-out of the opt-in wallet-adapter clean-up\n".to_string(),
    ] {
        assert_eq!(w.bash(Some("cat notes.md"), &text), None, "{text}");
        assert_eq!(read(&w, "notes.md", &text), None, "{text}");
    }
}

/// What `terraform output` prints of one output is blanked when its name is that of a secret or the
/// project marks it `sensitive = true`; `terraform output -json` blanks the values it marks sensitive.
/// Other outputs, a path, and output piped elsewhere stay.
#[test]
fn a_secret_terraform_output_is_blanked() {
    let w = World::new();
    let outputs = "output \"conn\" {\n  value     = \"${aws_db_instance.db.address}:5432\" # {\n  sensitive = true\n}\n\
                   output \"public_ip\" {\n  value = aws_instance.web.public_ip\n  # sensitive = true\n}\n\
                   output \"note\" {\n  value     = <<-EOT\n    sensitive = true\n  EOT\n  sensitive = false\n}\n";
    std::fs::write(w.proj().join("main.tf"), outputs).unwrap();
    std::fs::create_dir_all(w.proj().join("infra")).unwrap();
    std::fs::write(
        w.proj().join("infra/outputs.tf"),
        "output \"signing\" {\n  description = \"the {signing} key\"\n  value       = tls_private_key.s.id\n  sensitive   = true\n}\n",
    )
    .unwrap();
    let marker = "***REDACTED:env***";
    for (command, stdout, want) in [
        (
            "terraform output -raw db_password",
            RANDOM.to_string(),
            marker.to_string(),
        ),
        (
            "terraform output db_password",
            "\"hunter2-Blue!\"\n".to_string(),
            format!("{marker}\n"),
        ),
        (
            "terraform output -json api_token",
            format!("\"{RANDOM}\"\n"),
            format!("{marker}\n"),
        ),
        (
            "terraform output -raw conn",
            RANDOM.to_string(),
            marker.to_string(),
        ),
        (
            "cd infra && terraform output -raw signing",
            RANDOM.to_string(),
            marker.to_string(),
        ),
        (
            "terraform -chdir=infra output -no-color -raw signing",
            RANDOM.to_string(),
            marker.to_string(),
        ),
    ] {
        assert_eq!(
            w.bash(Some(command), &stdout).as_deref(),
            Some(want.as_str()),
            "{command}"
        );
    }
    let json = format!(
        "{{\n  \"conn\": {{\n    \"sensitive\": true,\n    \"type\": \"string\",\n    \"value\": \"{RANDOM}\"\n  }},\n  \"public_ip\": {{\n    \"sensitive\": false,\n    \"type\": \"string\",\n    \"value\": \"203.0.113.7\"\n  }}\n}}\n"
    );
    let out = w.bash(Some("terraform output -json"), &json).expect(&json);
    assert!(!out.contains(RANDOM) && out.contains(marker), "{out}");
    assert!(out.contains("\"value\": \"203.0.113.7\""), "{out}");
    for (command, stdout) in [
        ("terraform output -raw public_ip", "203.0.113.7"),
        ("terraform output -raw note", RANDOM),
        (
            "terraform output -raw lb_address",
            "lb-123.eu-west-1.elb.amazonaws.com",
        ),
        ("terraform output -raw db_password_length", "24"),
        (
            "terraform output -raw ssh_private_key_path",
            "/home/ci/.ssh/id_ed25519",
        ),
        ("terraform output -raw db_password | wc -c", "17\n"),
        ("terraform output -raw signing", RANDOM),
        ("terraform plan", RANDOM),
    ] {
        assert_eq!(w.bash(Some(command), stdout), None, "{command}");
    }
}

/// A long token goes whole, however it is written.
#[test]
fn a_long_token_is_blanked_to_its_end() {
    let w = World::new();
    let token = RANDOM.repeat(200);
    for (command, text, want) in [
        (
            "cat run.sh",
            "export DEPLOY_TOKEN={T} node .",
            "export DEPLOY_TOKEN=# node .",
        ),
        (
            "cat a.yml",
            "  deploy_token: {T} # ci",
            "  deploy_token: # # ci",
        ),
        (
            "cat a.yml",
            "  deploy_token: \"{T}\"",
            "  deploy_token: \"#\"",
        ),
        (
            "cat a.json",
            "{\"b\":\"{\\\"token\\\":\\\"{T}\\\",\\\"n\\\":1}\"}",
            "{\"b\":\"{\\\"token\\\":\\\"#\\\",\\\"n\\\":1}\"}",
        ),
        (
            "cat a.ts",
            "const DEPLOY_TOKEN = process.env.X || \"{T}\";",
            "const DEPLOY_TOKEN = process.env.X || \"#\";",
        ),
        (
            "cat a.ts",
            "API_KEY=${API_KEY:-{T}}",
            "API_KEY=${API_KEY:-#}",
        ),
        (
            "npm start",
            "GET https://x.example.com/v1?token={T}&limit=10",
            "GET https://x.example.com/v1?token=#&limit=10",
        ),
        ("printenv", "DEPLOY_TOKEN={T}\nA=b", "DEPLOY_TOKEN=#\nA=b"),
        (
            "docker inspect -f '{{.Config.Env}}' api",
            "[A=b DEPLOY_TOKEN={T} C=d]",
            "[A=b DEPLOY_TOKEN=# C=d]",
        ),
    ] {
        let shown = shown(&w, command, &text.replace("{T}", &token));
        let shown = shown.replace("***REDACTED:api_key***", "#");
        assert_eq!(shown, want, "{command}");
    }
}

/// Code, API answers, logs and plans that only name a secret come back unchanged, whatever program
/// prints them.
#[test]
fn output_that_only_names_a_secret_stays() {
    let w = World::new();
    for (command, stdout) in [
        ("cat src/env.ts", "  JWT_SECRET: process.env.JWT_SECRET,\n  DB_PASSWORD: process.env.DB_PASSWORD!,\n  CLIENT_SECRET: process.env.CLIENT_SECRET ?? \"\",\n"),
        ("cat src/env.ts", "  SESSION_SECRET: env.SESSION_SECRET,\n  AUTH_SECRET: z.string().min(32),\n  STRIPE_SECRET_KEY: z.string().startsWith(\"sk_\"),\n"),
        ("cat src/i18n/en.json", "  \"password\": \"Password\",\n  \"forgot_password\": \"Forgot your password?\",\n  \"secret_phrase\": \"Secret recovery phrase\",\n"),
        ("cat src/errors.ts", "  INVALID_PASSWORD = \"INVALID_PASSWORD\",\n  PASSWORD_TOO_SHORT: \"Password must be at least 12 characters\",\n"),
        ("cat main.tf", "  password = var.db_password\n  password = random_password.db.result\n  client_secret = data.aws_secretsmanager_secret_version.x.secret_string\n"),
        ("cat app/auth.py", "data = {\"email\": email, \"password\": password}\nconn = connect(password=self.password, key_password=key_password)\npassword = password.encode(\"utf-8\")\n"),
        ("cat app/auth.py", "password = getpass(\"Password: \")\nsecret = not screen_type and live in (0, 8)\nUSER_PASSWORD = 1 << 13\nkey = PBKDF2(passphrase,\n"),
        ("cat app/auth.py", "PRIVATE_KEY_PATH = BASE_DIR / \"keys\" / \"id.json\"\nSECRET_KEY = settings.SECRET_KEY\nDB_PASSWORD = cfg['db']['password']\n"),
        ("cat src/lib.rs", "\"password\" => Field::Password,\nlet password = Password::new(input)?;\njson!({\"api_key\": key, \"token\": token, \"password\": password})\n"),
        ("cat run.sh", "PASS=0; FAIL=0\npass=0 fail=0\nPASS=$((PASS+1))\nSECRET=`openssl rand -hex 32`\nPASSWORD=$2\nPOSTGRES_PASSWORD=\"$DB_PASSWORD\"\n"),
        ("cat docker-compose.yml", "  POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-postgres}\n  A_PASSWORD: ${A_PASSWORD:-password}\n  B_SECRET: ${B_SECRET:-changeme}\n  C_SECRET: ${C_SECRET:-secret}\n"),
        ("cat docker-compose.yml", "  A_PASSWORD: ${A_PASSWORD:-example}\n  B_PASSWORD: ${B_PASSWORD:-test}\n  C_PASSWORD: ${C_PASSWORD:-dev}\n  D_PASSWORD: ${D_PASSWORD:-}\n  E_PASSWORD: ${E_PASSWORD:?required}\n"),
        ("cat docker-compose.yml", "  DB_PASSWORD: postgres\n  DB_PASSWORD_FILE: /run/secrets/db_password\n  DB_PASSWORD: \"{{ vault_db_password }}\"\n  DB_PASSWORD: vault:secret/data/app#password\n"),
        ("cat nginx.ini", "private_key = /etc/ssl/private/server.key\nprivate_key = \"~/.ssh/id_ed25519\"\npassword =\n"),
        ("docker logs api", "AUTH: ok\nTOKENS: 4096\nKEY: orders\nSESSION: started\nPASSWORD_RESET: queued 3 mails\nSECRETS: 4 loaded from vault\n"),
        ("docker run --rm app npm test", "TOKENS: 12 passed\nPASS: 12\nFAIL: 0\nSEED: 1234567\n  key = orders\n"),
        ("terraform plan", "      + kms_key_id = (known after apply)\n      + password   = (sensitive value)\n      + key_name   = \"deployer-key\"\n      + token_ttl  = 3600\n      + http_tokens = \"required\"\n"),
        ("ssh box 'cat /srv/app/version.json'", "{\"token_list\":\"mainnet\",\"KEY_COUNT\":12,\"key\":\"orders\"}\n"),
        ("kubectl logs api-7f", "session: started\nprivate: yes\nauth: disabled\n"),
        ("curl -s https://api.example.com/items", "{\"next_page_token\":\"q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee\",\"nextPageToken\":\"q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee\",\"continuation_token\":\"q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee\"}\n"),
        ("gh run view 1 --log", "Cache restored from key: Linux-cargo-9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\n"),
        ("npm ls", "js-tokens: 4.0.0\n\"js-tokens\": \"^4.0.0\"\npassword-hash = \"0.5\"\nsolana-keypair = \"3.0.1-rc.1\"\n"),
        ("printenv", "MAX_TOKENS=4096\nTOKEN_SYMBOL=USDC\nKEY_PREFIX=orders\nAUTH_ENABLED=true\nSESSION_TIMEOUT=3600\nDATABASE_URL=file:./dev.db\n"),
        ("printenv", "GOOGLE_APPLICATION_CREDENTIALS=/home/ci/gcp.json\nAWS_PROFILE=prod\nKUBECONFIG=/home/ci/.kube/config\n"),
        ("solana-keygen grind --starts-with a:1", "Searching with 8 threads\nPublic key: 7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU\nSecret key: stored in a.json\nAPI key: required\nAccess token: expired 3 days ago\n"),
        ("cat docs/keys.md", "- Private key: the 64 bytes in id.json\n- API key: see the dashboard (v2)\n- Session token: 24 h\n- Root password: set with `passwd`\n"),
        ("cat src/cache.ts", "  private key = 'app-cache-v1';\n  private token: string | null = null;\nexport const TOKEN_2022 = \"TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb\";\nconst TOKEN: &str = \"$serde_json::private::Number\";\n"),
        // What everyday tools print.
        ("git config -l", "user.name=dev\nuser.signingkey=3AA5C34371567BD2\ncredential.helper=osxkeychain\nbranch.auth-token.merge=refs/heads/auth-token\n"),
        ("git config -l", "user.signingkey=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJf1x5pzr0RkQd5n3b2o7q8Zr4XyT2pLmN7vB3cKd9Wf dev@box\nuser.signingkey=~/.ssh/id_ed25519.pub\n"),
        ("gh api user/keys", "[{\"id\":1,\"key\":\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJf1x5pzr0RkQd5n3b2o7q8Zr4XyT2pLmN7vB3cKd9Wf\",\"title\":\"laptop\"}]\n"),
        ("cat main.tf", "  ssh_key = \"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDf1x5pzr0RkQd5n3b2o7q8Zr4XyT2pLmN7vB3cKd9Wf dev@box\"\n"),
        ("cat jwks.json", "{\"signing_key\": \"-----BEGIN PUBLIC KEY-----\\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEf1x5pzr0RkQd5n3b2o7q8Zr4XyT2\\n-----END PUBLIC KEY-----\"}\n"),
        ("kubectl describe deploy api", "    checksum/secret: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\n    checksum/config: 9f86d081884c7d659a2feaa0c55ad015\n  secretName: app-tls-7f9c\n  secretKeyRef:\n    key: DB_PASSWORD\n"),
        ("cat package.json", "  \"@acme/password\": \"workspace:*\",\n  \"password\": \"workspace:^\",\n  \"secure-password\": \"npm:other@4.0.1\",\n  \"jsonwebtoken\": \"^9.0.2\",\n  \"generate-password\": \"github:acme/generate-password#v2\"\n"),
        ("cat fr.json", "  \"password\": \"mot de passe\",\n  \"currentPassword\": \"Mot de passe actuel\",\n  \"apiKey\": \"Clé API\",\n  \"password\": \"kennwort\"\n"),
        ("curl -s https://app.example.com/login", "<input type=\"hidden\" name=\"authenticity_token\" value=\"q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee\">\n{\"authenticity_token\":\"q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee\"}\n"),
        ("gh auth status", "  - Token: gho_************************************\n  - Token scopes: 'gist', 'read:org', 'repo'\n"),
        ("cat tokenizer_config.json", "{\"pad_token\":\"<pad>\",\"cls_token\":\"[CLS]\",\"eot_token\":\"<|endoftext|>\",\"additional_special_tokens\":[\"<|im_start|>\",\"<|im_end|>\"]}\n"),
        ("pytest", "E   KeyError: 'API_KEY'\nE   InvalidToken: signature verification failed\nE   InvalidSecret: expected 32 bytes, got 31\nsrc/secret.rs:12:5: error\n"),
        ("cat src/form.tsx", "const errors = { password: \"Password must be at least 8 characters\", token: \"Enter the 6-digit code\" };\nerrors.password = \"Use 12 or more characters with a mix of letters, numbers & symbols\";\n"),
        ("git log --oneline", "18884c7 feat: api key = scoped, password: argon2id, jwt: HS256\n"),
        ("cat dist/app.js", "e=1;this.apiKey=t1;n.token=e;r.password=o,s.secret=a;x&&token=b;\n"),
        ("cat src/User.java", "    this.password=hash1;\n    user.token=token2; return user;\n"),
        ("cat app/client.py", "client = Client(\n    base_url=url,\n    api_key=key1)\nlogin(user, password=hash1)\nconnect(\n    password=hash1\n    )\n"),
        ("cat src/keys.ts", "RESET_PASSWORD = \"reset_password_v2\",\n  forgotPassword: \"forgot-password\",\n  REFRESH_TOKEN: 'refresh_token_v1',\n"),
        ("curl -v https://x", "> GET /login?token=abc&secret=1 HTTP/2\n"),
        ("gh pr view 12 --json title,body", "{\"body\":\"Rotate it\\n\\n- api key: moved to the vault (see #11)\\n- password: min length 12\",\"headRefOid\":\"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b\",\"title\":\"auth: rotate token\"}\n"),
        // Names before a value that is none.
        ("kubectl get deploy api -o yaml", "        - name: DB_PASSWORD\n          valueFrom:\n            secretKeyRef:\n              key: password\n              name: app-secrets-v2\n        - name: MAX_TOKENS\n          value: \"4096\"\n        - name: TOKEN_ISSUER\n          value: https://accounts.example.com\n        - name: POSTGRES_PASSWORD\n          value: postgres\n        - name: API_TOKEN\n          value: $(TOKEN_FROM_SECRET)\n"),
        ("cat env.yml", "- name: DB_PASSWORD\n- value: abc123x\n  name: OTHER\n- name: JWT_SECRET\n\nother:\n  - name: PORT\n    value: abc123x\n"),
        ("cat form.tsx", "<Input name=\"apiKey\" value={apiKey} />\n<input name=\"csrf_token\" value=\"q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee\">\nconst fields = [{ name: \"password\", value: form.password }, { name: \"token\", value: \"USDC\" }];\n"),
        ("cat src/log.ts", "  return { key: l2ToL1Log.key, value: l2ToL1Log.value };\n"),
        ("cat nft.json", "{\"name\":\"password\",\"display\":\"x\"},{\"trait_type\":\"key\",\"value\":\"Golden7\"},{\"name\":\"Secret Garden\",\"value\":\"tier1-gold\"}\n"),
        ("solana config get", "RPC URL: https://api.devnet.solana.com \nWebSocket URL: wss://api.devnet.solana.com/ (computed)\nKeypair Path: /Users/dev/id.json \n"),
        // Minified and generated code.
        ("cat dist/app.min.js", "return F.modifiers=Pe(n),F.dotDotDotToken=i,F.name=et(s),F.questionToken=s&&Wd(s)?s:void 0,F.type=d\nt&&(this.meta.captchaToken=t),!this.meta.email)throw new E;set password(v){this[U].url.password=value1}get x(){}\ncase\"password\":return!1;return _.dotToken=r1,_.x=i\n"),
        ("cat dist/app.min.js", "{password:!0,binary:!1,week:!0};\"password\":e?A(e):null};endToken:a&&a.join?a[a.length-1]:a;lw=70271,pw=194559,mw=110579,x[x.UserPass=2]=1\n"),
        ("cat dist/app.min.js", "e.key=o),i}if((r=a())!==o&&S===t.length)return;cookieValue=null==(c=k.get(N))?void 0:c;token=f(a,\";\",b,\",\")\ncase\"nmtoken\":return\"string\"==typeof r&&a.values.includes(r.toLowerCase())\n"),
        ("cat esprima.js", "  token.type === 2 ? messages_1.Messages.UnexpectedToken : messages_1.Messages.MissingFromClause;\n"),
        ("cat src/gl.ts", "  this.renderPass = \"offscreen\";\n  const shadowPass = 'depth24plus';\n  mintPass: \"VIP pass 2026\",\n"),
        ("cat axe.js", "  messages: { pass: 'Required ARIA parent role present', fail: 'Missing' }\n"),
        ("cat curve.js", "throw new Error(`invalid private key: expected ui8a of size ${n}, got ${typeof e}`);\nthrow new Error('invalid private key: out of range [1..N-1]');\n"),
        ("cat vault.js", "throw new Error('must be a valid uri like dotenv://:key_1234@dotenvx.com/vault/.env.vault?environment=dev');\n"),
        ("cat keymap.json", "{\"key-notation\":{\"match\":\"\\\\b(DEL|ESC|LFD|NUL|RET|SPC|TAB)\\\\b\"}}\n"),
        ("cat README.md", "api-key: https://github.com/acme/app/blob/main/docs/simple-scripts.md\n"),
        // Types, macros, calls and members.
        ("cat src/expr.rs", "lt_token: Token![<](span),\nlet semi_token = input.parse::<Token![;]>()?;\n*dot_token = Token![.](dot_span);\ncolon2_token: Colon2,\n"),
        ("cat src/msgs.rs", "secret: Zeroizing<PayloadU8>,\nserver_secret: OnceLock<Vec<u8>>,\nsecrets: HashMap<String, SecretV2>,\npub pw_passwd: *mut c_char,\npub pw: __uint64,\n"),
        ("cat src/win.rs", "pub sealTimeStampToken: super::Cryptography::CRYPT_INTEGER_BLOB,\npub session_key: [u8; 32],\nauth_key: bytes32,\n"),
        ("cat conftest.py", "tmppath_result_key = StashKey[dict[str, bool]]()\nif token := self.cache.load(self._NETRC_MACHINE, cache_key):\n    private=default_charstring.private,\n"),
        ("cat hpke.py", "MLKEM768X25519PrivateKey = rust_openssl.hpke.MLKEM768X25519PrivateKey\n    password=pw1,\n"),
        ("cat kdf.py", "    passphrase : byte string\n    password += b\"\\x00\"\n"),
        ("cat schema.graphql", "  resetPassword(token: String!, password: String!): Boolean!\n  password: String!\n  password: [String!]!\n"),
        ("cat User.kt", "  var password: String? = null\n  val apiKey: String?,\n"),
        ("cat buffers.ts", "  authenticationCleartextPassword: function () {\n  password: async () => {\n"),
        ("cat README.md", "### `var token = matchToToken(match)` ###\n"),
        ("cat tests/t.rs", "let text = \"PRIVATE_KEY=/Users/dev/.config/solana/id.json\\nAPI_TOKEN=changeme\\n\";\nlet secret_key = b58((0..64u8)\n    .map(|i| i));\n"),
        ("cat man.html", "<dt id=\"hexkey:string\"><b>hexkey</b>:<i>string</i></dt>\n<a href=\"x\" accesskey=\"I\">index</a>\n<li>password:<b>required</b>, 12 characters</li>\n"),
        ("cat src/env.ts", "  DB_PASSWORD: dbPassword,\n  DB_PASSWORD: string;\n  DB_PASSWORD: str\n  SMTP_PASSWORD: config.smtp.password,\n  DB_PASSWORD=$PASSWORD\n  DB_PASSWORD=changeme\n"),
        ("cat README.md", "- **password**: *required*\n- API_TOKEN: **string**\n- PASSWORD: your password\n- contact: token@example.com\n  auth_token: user@example.com\n"),
        ("npm test", "PASS=green\nPASS: login\nPASS src/password.test.ts\n"),
        ("docker logs api", "DB_PASSWORD: unset\nDB_PASSWORD: configured\nSMTP_PASSWORD=missing\npassword: not set, using peer auth\n"),
        // Patterns, alphabets and templates.
        ("cat lex.js", "var TOKEN_REGEXP = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/\nconst IDENT_TOKEN_START = /[-\\w\\P{ASCII}*]/u;\n"),
        ("cat url.py", "IPV4_PAT = r\"(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\"\nHEX_PAT = \"[0-9A-Fa-f]{1,4}\"\ntoken = self._search_regex(r'ec_token\\s*:\\s*([^&]+)', webpage, 'video token')\n"),
        ("cat cipher.py", "key = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ/._-1234567890'\ntoolskey = \"VS%0.f0COMNTOOLS\" % version\n"),
        ("cat vectors.py", "key = \"000102030405060708090a0b0c0d0e0f\"\nSECRET_KEY = hex!(\"0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20\")\n"),
        ("cat ids.py", "'key': 'FFmpegSplitChapters',\n'rtp-play-auth': 'RTPPLAY_MOBILE_IOS',\npassword: \"asdf\", confirm: \"qwer\"\n"),
        // URLs that only show where a password goes.
        ("cat url.test.ts", "const a = new URL('https://abc:xyz@example.com');\nconst b = \"moz://foo:bar@servo/baz\";\nhelp=\"scheme://[user:passwd@]proxy.server:port\"\nparse('postgres://someuser:somepassword@somehost:381/db')\n"),
        ("websocat -v wss://x", "> Sec-WebSocket-Key: k9kFAUWNAMmf5OEMfTlOEA==\n"),
    ] {
        assert_eq!(w.bash(Some(command), stdout), None, "{command}: {stdout}");
    }
}

/// A `secretKey` or `privateKey` JSON field is blanked when it holds key material, not when it
/// is empty, a path or a placeholder.
#[test]
fn secret_key_fields_need_key_material() {
    let w = World::new();
    let read = |content: &str| {
        let file = w.proj().join("wallet.json").to_string_lossy().into_owned();
        let response = json!({
            "type": "text",
            "file": { "filePath": file, "content": content, "numLines": 1, "startLine": 1, "totalLines": 1 }
        });
        w.redact(
            w.payload("Read", json!({ "file_path": file }), response),
            None,
        )
        .map(|v| {
            v["file"]["content"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        })
    };
    let config = "{\"secretKey\": \"\", \"privateKey\": \"~/.config/solana/id.json\", \
                  \"private_key\": \"<your key>\"}\n";
    assert_eq!(read(config), None);
    let key = bs58::encode(
        (0..32u8)
            .map(|i| i.wrapping_mul(29).wrapping_add(5))
            .collect::<Vec<u8>>(),
    )
    .into_string();
    let out = read(&format!("{{\"secret_key\": \"{key}\"}}\n")).expect("scrubbed");
    assert!(!out.contains(&key), "{out}");
}

/// A test file holding a published BIP-39 test vector reads unchanged; a real phrase is still
/// redacted.
#[test]
fn published_test_vectors_stay_in_test_files() {
    let w = World::new();
    let read = |content: &str| {
        let file = w
            .proj()
            .join("tests/wallet.ts")
            .to_string_lossy()
            .into_owned();
        let response = json!({
            "type": "text",
            "file": { "filePath": file, "content": content, "numLines": 1, "startLine": 1, "totalLines": 1 }
        });
        w.redact(
            w.payload("Read", json!({ "file_path": file }), response),
            None,
        )
        .map(|v| {
            v["file"]["content"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        })
    };
    let vector = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                  abandon about";
    assert_eq!(read(&format!("const MNEMONIC = \"{vector}\";\n")), None);
    let real = "session twin stem shop glass chat dune switch upset such noble wave";
    assert_eq!(
        read(&format!("const MNEMONIC = \"{real}\";\n")).as_deref(),
        Some("const MNEMONIC = \"***REDACTED:seed_phrase***\";\n")
    );
}

/// The default mnemonics of local dev chains (Hardhat and Anvil, Truffle) are published test
/// data: prompt-guard lets them through and a config file holding one reads unchanged. A real
/// phrase still blocks and is still redacted.
#[test]
fn published_dev_mnemonics_pass_the_prompt_guard_and_redaction() {
    let w = World::new();
    let prompt = |text: &str| {
        let home = w.home();
        let data = w.root.join("data");
        let proj = w.proj();
        let body = json!({ "hook_event_name": "UserPromptSubmit", "cwd": proj, "prompt": text });
        Invocation::new(&["prompt-guard"])
            .home(&home)
            .plugin_data(&data)
            .cwd(&proj)
            .stdin(body.to_string())
            .run()
            .stdout
    };
    let read = |content: &str| {
        let file = w
            .proj()
            .join("hardhat.config.js")
            .to_string_lossy()
            .into_owned();
        let response = json!({
            "type": "text",
            "file": { "filePath": file, "content": content, "numLines": 1, "startLine": 1, "totalLines": 1 }
        });
        w.redact(
            w.payload("Read", json!({ "file_path": file }), response),
            None,
        )
        .map(|v| {
            v["file"]["content"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        })
    };
    for phrase in [
        "test test test test test test test test test test test junk",
        "candy maple cake sugar pudding cream honey rich smooth crumble sweet treat",
    ] {
        let text = format!("use the standard dev mnemonic '{phrase}'");
        assert_eq!(prompt(&text).trim(), "", "{text}");
        let config = format!("module.exports = {{ accounts: {{ mnemonic: \"{phrase}\" }} }};\n");
        assert_eq!(read(&config), None, "{config}");
        assert_eq!(w.bash(Some("cat hardhat.config.js"), &config), None);
    }
    let real = "session twin stem shop glass chat dune switch upset such noble wave";
    assert!(prompt(&format!("use the mnemonic '{real}'")).contains("\"block\""));
    assert_eq!(
        read(&format!("const mnemonic = \"{real}\";\n")).as_deref(),
        Some("const mnemonic = \"***REDACTED:seed_phrase***\";\n")
    );
}

/// prompt-guard: a transaction signature after "my wallet" (or any key word) passes; a real
/// keypair blocks.
#[test]
fn prompt_guard_blocks_only_real_keypairs() {
    use ed25519_dalek::Signer;
    let w = World::new();
    let prompt = |text: String| {
        let home = w.home();
        let data = w.root.join("data");
        let proj = w.proj();
        let body = json!({ "hook_event_name": "UserPromptSubmit", "cwd": proj, "prompt": text });
        Invocation::new(&["prompt-guard"])
            .home(&home)
            .plugin_data(&data)
            .cwd(&proj)
            .stdin(body.to_string())
            .run()
            .stdout
    };
    let key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
    let signature = bs58::encode(key.sign(b"a transaction message").to_bytes()).into_string();
    for text in [
        format!("why did my wallet {signature} fail?"),
        format!("secretKey: {signature}"),
    ] {
        assert_eq!(prompt(text.clone()).trim(), "", "{text}");
    }
    let keypair = bs58::encode([[11u8; 32].as_slice(), key.verifying_key().as_bytes()].concat())
        .into_string();
    assert!(prompt(format!("my wallet {keypair}")).contains("\"block\""));
}

/// failure-notice warns only on output redaction would still blank: a failed command that
/// printed code, ordinary JSON values, placeholders, a public byte array or a published test
/// vector raises no warning; one that printed a credential or a keypair does.
#[test]
fn failure_notice_warns_only_on_what_is_still_redacted() {
    let w = World::new();
    let notice = |command: &str, error: &str| {
        let home = w.home();
        let data = w.root.join("data");
        let proj = w.proj();
        let body = json!({
            "hook_event_name": "PostToolUseFailure",
            "cwd": proj,
            "tool_name": "Bash",
            "tool_input": { "command": command },
            "error": error,
        });
        Invocation::new(&["failure-notice"])
            .home(&home)
            .plugin_data(&data)
            .cwd(&proj)
            .stdin(body.to_string())
            .run()
            .stdout
    };
    let id: Vec<String> = (0..32).map(|i| ((i * 7 + 3) % 256).to_string()).collect();
    for (command, error) in [
        ("cargo test", "Exit code 101\npub const VAULT_SEED: &[u8] = b\"vault\";\n".to_string()),
        ("curl -sf https://api.example.com/v1/x", "Exit code 22\n{\"max_tokens\": 1024, \"key\": \"orders\"}".to_string()),
        ("cat .env.example | false", "Exit code 1\nHELIUS_API_KEY=your_helius_key_here\n".to_string()),
        ("cargo test", format!("Exit code 101\npub const ID: [u8; 32] = [{}];\n", id.join(", "))),
        ("npm test", "Exit code 1\nconst MNEMONIC = \"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\";\n".to_string()),
    ] {
        assert_eq!(notice(command, &error).trim(), "", "{command}: {error}");
    }
    for (command, error) in [
        (
            "./show.sh",
            "Exit code 1\nAUTH_TOKEN: q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee\n".to_string(),
        ),
        (
            "cat target/deploy/x-keypair.json",
            format!("Exit code 1\n{}\n", keypair_file([7u8; 32])),
        ),
    ] {
        assert!(
            notice(command, &error).contains("systemMessage"),
            "{command}"
        );
    }
}

/// The `gate-tamper` run on a `tool` call with `input` in the world's project, at `tier`.
fn tamper(w: &World, tier: Tier, tool: &str, input: Value) -> Run {
    let payload = json!({
        "hook_event_name": "PreToolUse",
        "cwd": w.proj(),
        "tool_name": tool,
        "tool_input": input,
    });
    Invocation::new(&["gate-tamper"])
        .home(&w.home())
        .plugin_data(&w.root.join("data"))
        .cwd(&w.proj())
        .tier(tier)
        .stdin(payload.to_string())
        .run()
}

/// The decision and reason of `gate-tamper` on each call, at every tier this build can select,
/// after the tier.
fn at_every_tier(w: &World, tool: &str, input: &Value) -> Vec<(Tier, String, String)> {
    [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High]
        .into_iter()
        .filter(|t| TEST_HOOKS || *t != Tier::Off)
        .map(|tier| {
            let run = tamper(w, tier, tool, input.clone());
            let label = decision_label(&run);
            let why = if label.is_empty() {
                String::new()
            } else {
                run.json()["hookSpecificOutput"]["permissionDecisionReason"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string()
            };
            (tier, label, why)
        })
        .collect()
}

const PHRASE: &str = "session twin stem shop glass chat dune switch upset such noble wave";

/// The files the marker tests write over, as they are on disk.
fn marker_world() -> World {
    let w = World::new();
    let key: Vec<String> = keypair_file([9u8; 32])
        .trim_matches(['[', ']'])
        .split(',')
        .map(|n| format!("    {}", n.trim()))
        .collect();
    for (rel, text) in [
        (
            "Anchor.toml",
            "[provider]\ncluster = \"devnet\"\nwallet = \"~/.config/solana/id.json\"\n".to_string(),
        ),
        (
            "programs/vault/src/lib.rs",
            "use anchor_lang::prelude::*;\n\ndeclare_id!(\"9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin\");\n".to_string(),
        ),
        (
            ".claude/settings.json",
            "{\n  \"model\": \"opus\",\n  \"url\": \"https://rpc.example.com/k1\"\n}\n".to_string(),
        ),
        ("seed.txt", format!("wallet backup\n{PHRASE}\n")),
        (
            "requirements.txt",
            "--extra-index-url https://ci:s3cr3t-pw@pypi.example.com/simple\nanchorpy==0.20.1\n".to_string(),
        ),
        (
            "payer.json",
            format!("{{\n  \"secretKey\": [\n{}\n  ]\n}}\n", key.join(",\n")),
        ),
        (
            "tests/redact_test.rs",
            "fn shows_a_marker() {\n    assert!(out.contains(\"«redacted:API_KEY»\"));\n}\n".to_string(),
        ),
        (
            "tests/placeholder_test.rs",
            "fn shows_a_code() {\n    assert_eq!(line, \"echo …\");\n}\n".to_string(),
        ),
        ("README.md", "Key: abc123\n".to_string()),
        ("guide.rst", "Key: abc123\n".to_string()),
        ("guide.adoc", "Key: abc123\n".to_string()),
        ("LICENSE-MIT.txt", "Key: abc123\n".to_string()),
    ] {
        let path = w.proj().join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    w
}

/// A write that puts a redaction marker where the file had a value is denied at every tier: the
/// agent copied redacted output back, and the value would be lost. The line is otherwise the
/// same, whatever its indentation or trailing comma, or the marker is what redaction shows for a
/// value that fills the line or spans several. `seed.txt` and `requirements.txt` are not docs.
#[test]
fn a_marker_in_place_of_a_value_is_denied() {
    let w = marker_world();
    let file = |rel: &str| w.proj().join(rel).to_string_lossy().into_owned();
    let write = |rel: &str, content: &str| {
        (
            "Write",
            json!({ "file_path": file(rel), "content": content }),
        )
    };
    for (tool, input) in [
        write(
            "Anchor.toml",
            "[provider]\ncluster = \"localnet\"\nwallet = \"«redacted:ANCHOR_WALLET»\"\n",
        ),
        write(
            "programs/vault/src/lib.rs",
            "use anchor_lang::prelude::*;\n\ndeclare_id!(\"«redacted:NEXT_PUBLIC_PROGRAM_ID»\");\n\npub mod state;\n",
        ),
        // Finding: a recovery phrase is replaced, also when the line around it is rewritten.
        write("seed.txt", "wallet backup\n***REDACTED:seed_phrase***\n"),
        write("seed.txt", "# Wallet backup\n***REDACTED:seed_phrase***\n"),
        write(
            "requirements.txt",
            "--extra-index-url https://ci:***REDACTED:env***@pypi.example.com/simple\nanchorpy==0.20.2\n",
        ),
        // A key array over many lines.
        write(
            "payer.json",
            "{\n  \"secretKey\": ***REDACTED:keypair***\n}\n",
        ),
        // The line moved and was indented.
        write(
            "Anchor.toml",
            "[provider]\n    wallet = \"«redacted:ANCHOR_WALLET»\"\ncluster = \"devnet\"\n",
        ),
        (
            "Edit",
            json!({ "file_path": file("Anchor.toml"), "old_string": "~/.config/solana/id.json", "new_string": "«redacted:ANCHOR_WALLET»" }),
        ),
        (
            "MultiEdit",
            json!({ "file_path": file(".claude/settings.json"), "edits": [
                { "old_string": "\"opus\"", "new_string": "\"sonnet\"" },
                { "old_string": "\"https://rpc.example.com/k1\"", "new_string": "\"«redacted:RPC_URL»\",\n  \"env\": {}" }
            ] }),
        ),
    ] {
        for (tier, label, why) in at_every_tier(&w, tool, &input) {
            // Off turns the hooks off.
            if tier == Tier::Off {
                assert_eq!(label, "", "{tool} {input}");
                continue;
            }
            assert_eq!(label, "deny", "{tool} {input}");
            assert!(
                why.contains("redaction marker") && why.contains("Re-read the file"),
                "{why}"
            );
        }
    }
}

/// A file that holds nothing but a value of the project's `.env`: a Read shows only
/// `«redacted:API_TOKEN»`. Writing that back is denied; adding a marker line while the value stays
/// has no opinion.
#[test]
fn a_value_marker_alone_on_its_line_is_told_from_an_addition() {
    let w = World::new();
    std::fs::write(w.proj().join(".env"), format!("API_TOKEN={RANDOM}\n")).unwrap();
    let file = w.proj().join("token.cfg");
    let text = format!("# token\n{RANDOM}\n");
    std::fs::write(&file, &text).unwrap();
    let response = json!({
        "type": "text",
        "file": { "filePath": file, "content": text, "numLines": 2, "startLine": 1, "totalLines": 2 }
    });
    let shown = w
        .redact(
            w.payload("Read", json!({ "file_path": file }), response),
            None,
        )
        .expect("scrubbed");
    let shown = shown["file"]["content"].as_str().unwrap_or_default();
    assert_eq!(shown, "# token\n«redacted:API_TOKEN»\n");
    for (content, want) in [
        (shown.replace("# token", "# the API token"), "deny"),
        (format!("{text}«redacted:API_TOKEN»\n"), ""),
    ] {
        let input = json!({ "file_path": file, "content": content });
        for (tier, label, why) in at_every_tier(&w, "Write", &input) {
            // Off turns the hooks off.
            let want = if tier == Tier::Off { "" } else { want };
            assert_eq!(label, want, "{content}: {why}");
        }
    }
}

/// Everything else that holds a marker has no opinion: a new file, a newly added line, a line
/// that already held one, a marker over a placeholder that holds no value, a mention that is not
/// a marker, and docs (`.md`, `.rst`, `.adoc` and a `.txt` named like one).
#[test]
fn other_writes_of_a_marker_have_no_opinion() {
    let w = marker_world();
    let file = |rel: &str| w.proj().join(rel).to_string_lossy().into_owned();
    let write = |rel: &str, content: &str| {
        (
            "Write",
            json!({ "file_path": file(rel), "content": content }),
        )
    };
    for (tool, input) in [
        write(
            "tests/new_case.rs",
            "assert_eq!(out, \"K=***REDACTED:env***\");\n",
        ),
        write("NOTES", "K=***REDACTED:env***\n"),
        write("report.html", "<pre>K=***REDACTED:env***</pre>\n"),
        write("fixtures/out.json", "{\"key\": \"«redacted:API_KEY»\"}\n"),
        (
            "Edit",
            json!({ "file_path": file("programs/vault/src/lib.rs"), "old_string": "use anchor_lang::prelude::*;", "new_string": "use anchor_lang::prelude::*;\n// shown as «redacted:PROGRAM_ID»" }),
        ),
        (
            "Edit",
            json!({ "file_path": file("tests/redact_test.rs"), "old_string": "}\n", "new_string": "}\n\nfn blanks() {\n    assert!(out.contains(\"***REDACTED:env***\"));\n}\n" }),
        ),
        (
            "Edit",
            json!({ "file_path": file("tests/redact_test.rs"), "old_string": "«redacted:API_KEY»", "new_string": "«redacted:HELIUS_API_KEY»" }),
        ),
        // The phrase stays: the marker line is an addition.
        write(
            "seed.txt",
            &format!("wallet backup\n{PHRASE}\n***REDACTED:seed_phrase***\n"),
        ),
        write(
            "Anchor.toml",
            "[provider]\ncluster = \"devnet\"\nwallet = \"«redacted:…»\"\n",
        ),
        // A marker over a placeholder that holds no value.
        (
            "Edit",
            json!({ "file_path": file("tests/placeholder_test.rs"), "old_string": "\"echo …\"", "new_string": "\"echo ***REDACTED:code***\"" }),
        ),
        write("README.md", "Key: «redacted:API_KEY»\n"),
        write("guide.rst", "Key: «redacted:API_KEY»\n"),
        write("guide.adoc", "Key: «redacted:API_KEY»\n"),
        write("LICENSE-MIT.txt", "Key: «redacted:API_KEY»\n"),
        write(
            "Anchor.toml",
            "[provider]\ncluster = \"devnet\"\nwallet = \"~/.config/solana/deployer.json\"\n",
        ),
    ] {
        for (_, label, why) in at_every_tier(&w, tool, &input) {
            assert_eq!(label, "", "{tool} {input}: {why}");
        }
    }
}
