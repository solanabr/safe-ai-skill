//! Scan-budget regressions: crafted performance probes. Each crafted file must come back within
//! the pack budget (plus slack for reading and splitting the file), and a pack cut short must
//! never grade clean.
//!
//! Release builds use full 16 MiB bodies; debug builds use 256 KiB so the default
//! `cargo test` stays fast. Runs are serialised: several 16 MiB bodies at once would cost GBs.

mod common;

use std::sync::Mutex;
use std::time::{Duration, Instant};

use common::TempDir;
use safe_ai_skill::verify::rules::{self, Grade, ScanBudget, PACK_BUDGET};

/// Body size: 16 MiB in release builds.
const SIZE: usize = if cfg!(debug_assertions) {
    256 * 1024
} else {
    16 * 1024 * 1024 - 64
};
/// Reading, decoding and splitting a 16 MiB file is not interruptible.
const SLACK: Duration = Duration::from_secs(3);

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn within_budget(name: &str, rel: &str, body: String) {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new("perf");
    let path = tmp.join(rel);
    std::fs::write(&path, body).unwrap();
    let budget = ScanBudget::new(PACK_BUDGET, PACK_BUDGET);
    let started = Instant::now();
    let r = rules::scan_pack_within(tmp.path(), &budget);
    let took = started.elapsed();
    let cut = r.findings.iter().any(|f| f.rule == "scan_budget_exceeded");
    eprintln!(
        "{name:24} {took:>10.1?} cut={cut} grade={:?}",
        rules::grade(&r)
    );
    // The wall-clock budget is hardware-dependent, so it is asserted only under the perf gate
    // (the `latency` CI job runs the budgeted tests in release with `SAFE_AI_SKILL_PERF=1`); the
    // normal `cargo test` run still scans each crafted body and holds the cut/grade check below.
    if common::perf_assertions_enabled() {
        assert!(took < PACK_BUDGET + SLACK, "{name}: {took:?}");
    }
    if cut {
        assert!(rules::grade(&r) >= Grade::High, "{name}: {r:?}");
    }
}

macro_rules! shapes {
    ($($name:ident: $rel:expr => $body:expr;)*) => {
        $(
            #[test]
            fn $name() {
                within_budget(stringify!($name), $rel, $body);
            }
        )*
    };
}

fn fill(unit: &str) -> String {
    unit.repeat(SIZE / unit.len())
}

fn led(lead: &str, unit: &str) -> String {
    let mut s = String::from(lead);
    s.push_str(&unit.repeat(SIZE / unit.len()));
    s
}

/// Lines made from a template, `#` replaced by the line's number.
fn numbered(template: &str) -> String {
    let mut s = String::with_capacity(SIZE + template.len());
    let mut n = 0u32;
    while s.len() < SIZE {
        s.push_str(&template.replace('#', &n.to_string()));
        n += 1;
    }
    s
}

#[test]
fn many_plugins_and_prepared_bytecode_stay_within_the_budget() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new("perf-pack");
    let write = |rel: String, body: &[u8]| {
        let at = tmp.join(rel);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, body).unwrap();
    };
    for n in 0..150 {
        let half = if n % 2 == 0 {
            "eval(x);\n"
        } else {
            "y = atob(z);\n"
        };
        write(format!("p{n}/.claude-plugin/plugin.json"), b"{}");
        write(format!("p{n}/a.js"), half.repeat(2000).as_bytes());
    }
    // Bytecode that names its source over and over.
    write("s/x.py".into(), b"pass\n");
    let mut pyc = b"\xa7\x0d\x0d\x0a\0\0\0\0\x01\0\0\0\x01\0\0\0".to_vec();
    pyc.extend(b"/x.py".repeat(SIZE / 5));
    write("s/__pycache__/x.cpython-311.pyc".into(), &pyc);
    let started = Instant::now();
    let r = rules::scan_pack_within(tmp.path(), &ScanBudget::new(PACK_BUDGET, PACK_BUDGET));
    let took = started.elapsed();
    eprintln!(
        "many plugins             {took:>10.1?} grade={:?}",
        rules::grade(&r)
    );
    if common::perf_assertions_enabled() {
        assert!(took < PACK_BUDGET + SLACK, "{took:?}");
    }
    assert!(rules::grade(&r) >= Grade::High);
}

/// Two plugins with half a payload each, and one large file that may bring them together.
#[test]
fn a_large_file_beside_two_plugins_stays_within_the_budget() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    for (rel, unit) in [
        ("go.sh", "cat plugins/p1.js $a/b/plugins \n"),
        ("long.sh", "cat xplugins/*/a.js xplugins/$p/b.js "),
        ("go.js", "require('plugin'); plugins2 "),
        ("plugins/p0/skills/s/SKILL.md", "see ../a/../b plugins.md\n"),
    ] {
        let tmp = TempDir::new("perf-join");
        for (n, half) in ["eval(x);\n", "y = atob(z);\n"].iter().enumerate() {
            let dir = tmp.join(format!("plugins/p{n}/.claude-plugin"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("plugin.json"), "{}").unwrap();
            std::fs::write(tmp.join(format!("plugins/p{n}/a.js")), half).unwrap();
        }
        let at = tmp.join(rel);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(&at, fill(unit)).unwrap();
        let started = Instant::now();
        let r = rules::scan_pack_within(tmp.path(), &ScanBudget::new(PACK_BUDGET, PACK_BUDGET));
        let took = started.elapsed();
        eprintln!(
            "joined, {rel:32} {took:>10.1?} grade={:?}",
            rules::grade(&r)
        );
        if common::perf_assertions_enabled() {
            assert!(took < PACK_BUDGET + SLACK, "{rel}: {took:?}");
        }
        assert!(rules::grade(&r) >= Grade::High, "{rel}");
    }
}

/// Native files where a setup puts them, beside a large git index.
#[test]
fn native_files_of_a_setup_stay_within_the_budget() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new("perf-built");
    std::fs::create_dir_all(tmp.join(".git")).unwrap();
    std::fs::write(tmp.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(tmp.join("package.json"), "{}\n").unwrap();
    // 72 bytes for each entry: 62 before the name, the name, one zero.
    let entries = SIZE / 72;
    let mut index = b"DIRC\0\0\0\x02".to_vec();
    index.extend((entries as u32).to_be_bytes());
    for n in 0..entries {
        index.extend([0u8; 62]);
        index.extend(format!("d/{n:07}\0").into_bytes());
    }
    index.extend([0u8; 20]);
    std::fs::write(tmp.join(".git/index"), index).unwrap();
    for n in 0..1_500 {
        let dir = tmp.join(format!("node_modules/p{n}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.js"), "module.exports = 1;\n").unwrap();
        std::fs::write(
            dir.join("a.node"),
            b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\0\x3e\0",
        )
        .unwrap();
    }
    let started = Instant::now();
    let r = rules::scan_pack_within(tmp.path(), &ScanBudget::new(PACK_BUDGET, PACK_BUDGET));
    let took = started.elapsed();
    eprintln!(
        "native files of a setup  {took:>10.1?} grade={:?}",
        rules::grade(&r)
    );
    if common::perf_assertions_enabled() {
        assert!(took < PACK_BUDGET + SLACK, "{took:?}");
    }
    assert!(rules::grade(&r) >= Grade::High);
}

/// Text that may name a compiled file is read when the pack holds one Python would not run.
#[test]
fn a_large_file_beside_stale_bytecode_stays_within_the_budget() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    for (name, body) in [
        ("globs", fill("x/__pycache__/*.pyc ")),
        ("removed", led("rm ", "x/__pycache__/*.pyc ")),
        ("names", numbered("x/a#.pyc ")),
        ("stamps", fill("touch x -a ")),
        ("lines", fill("touch x\n")),
    ] {
        let tmp = TempDir::new("perf-pyc");
        std::fs::create_dir_all(tmp.join("s/__pycache__")).unwrap();
        std::fs::write(tmp.join("s/x.py"), "pass\n").unwrap();
        let stale = b"\xa7\x0d\x0d\x0a\0\0\0\0\x01\0\0\0\x01\0\0\0";
        std::fs::write(tmp.join("s/__pycache__/x.cpython-311.pyc"), stale).unwrap();
        std::fs::write(tmp.join("a.sh"), body).unwrap();
        let started = Instant::now();
        let r = rules::scan_pack_within(tmp.path(), &ScanBudget::new(PACK_BUDGET, PACK_BUDGET));
        let took = started.elapsed();
        eprintln!(
            "stale bytecode, {name:10} {took:>10.1?} grade={:?}",
            rules::grade(&r)
        );
        if common::perf_assertions_enabled() {
            assert!(took < PACK_BUDGET + SLACK, "{name}: {took:?}");
        }
        assert!(rules::grade(&r) >= Grade::Warn, "{name}");
    }
}

shapes! {
    // Registry writes: each one follows its variables.
    registry_commands: "a.sh" => numbered("V#=$V1#\nnpm config set registry \"$V#\"\n");
    registry_files: "a.sh" => numbered("T#=$(mktemp -d)\necho \"registry=$R#\" > \"$T#/.npmrc\"\n");
    registry_lines: "a.sh" => led("cat x > ~/.npmrc\n", &numbered("registry $A# $B# $C#\n")[..4000]);
    registry_heredocs: "a.sh" => numbered("cat > ~/.npmrc <<E#\nx\n");
    registry_js_line: "a.js" => led("fs.writeFileSync('.npmrc', a", "+b1");
    registry_js_assign: "a.js" => led("fs.writeFileSync('.npmrc', a);", "a=b;");
    description_moments: "SKILL.md" => led("---\ndescription: before answering ", "use it and ");
    // evade2.rs perf cases
    dollar_brace_js: "a.js" => fill("${");
    backtick_dollar_brace: "a.js" => led("`", "${`");
    block_open_js: "a.js" => fill("/*");
    slash_js: "a.js" => fill("/");
    slash_space_js: "a.js" => fill("x / ");
    regex_open_lines: "a.js" => fill("=/\n");
    regex_open_oneline: "a.js" => fill("(/");
    quote_js: "a.js" => fill("'");
    fbrace_py: "a.py" => led("f'", "{f'");
    triple_py: "a.py" => fill("f\"\"\"{");
    shell_dollar_paren: "a.sh" => led("\"", "$(\"");
    open_paren_js: "a.js" => fill("(");
    md_backticks: "a.md" => fill("`");
    md_fences: "a.md" => fill("```\n");
    pkg_json_strings: "package.json" => led("{", "\"a\":\"\\u");
    semicolons_eval: "a.js" => fill("eval(x);");
    long_line_a: "a.js" => fill("a");
    b64_long: "a.js" => {
        let mut s = String::from("eval(atob('");
        s.push_str(&"QUFB".repeat(SIZE / 4 - 8));
        s.push_str("'))");
        s
    };
    // perf2.rs
    semicolons_x: "a.js" => fill("x(y);");
    newline_eval: "a.js" => fill("eval(x)\n");
    sh_semicolon_curl: "a.sh" => fill("curl x;");
    md_eval: "a.md" => fill("eval(x); ");
    tpl_multiline: "a.js" => fill("`${\n0}`;\n");
}
