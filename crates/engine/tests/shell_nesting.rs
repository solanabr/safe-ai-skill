//! Commands inside parentheses, substitutions, arithmetic and array literals are read, whatever
//! comments, here-documents, quotes, expansions and `case` arms stand before them. Text that
//! only looks like code is not read as commands.
//!
//! In-process tests drive `context::shell::parse` on scripts bash or zsh runs, where `mark1`
//! and `mark2` are commands. End-to-end tests drive the built binary's two Bash gates.

mod common;

use std::time::{Duration, Instant};

use common::{decision_label, perf_assertions_enabled, Invocation, TempDir};
use safe_ai_skill::context::shell::{parse, Parsed};
use serde_json::json;

const DEST: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

/// Harmless statements whose text can mislead a search for the closing parenthesis.
const BEFORE: &[&str] = &[
    "true\n",
    // Comments.
    "true # it's\n",
    "true # say \"hi\n",
    "true # a ` tick\n",
    "true # open (\n",
    "true # close )\n",
    "true # $(x\n",
    "true # ${x\n",
    "true # end \\\n",
    "true # <<E\n",
    "# it's\n",
    "true;# it's\n",
    // Here-documents.
    "cat <<'E'\nit's\nE\n",
    "cat <<'E'\nsay \"hi\nE\n",
    "cat <<'E'\nopen (\nE\n",
    "cat <<'E'\nclose )\nE\n",
    "cat <<'E'\na ` tick\nE\n",
    "cat <<'E'\n# it's\nE\n",
    "cat <<'E'\nE it's\n E\nE\n",
    "cat <<E\nit's\nE\n",
    "cat <<E\nclose )\nE\n",
    "cat <<-E\n\tit's\n\tE\n",
    "cat <<\"E\"\nit's\nE\n",
    "cat <<\\E\nit's\nE\n",
    "cat << 'E'\nit's\nE\n",
    "cat <<'A' 3<<'B'\nit's\nA\n(\nB\n",
    "cat <<'E' | cat\nit's (\nE\n",
    "cat <<< \"it's\"\n",
    // Arithmetic: `<<` is a shift, `#` a base.
    "((1+2))\n",
    "((1 << 2))\n",
    "((16#ff))\n",
    "(( (1) ))\n",
    ": $((1 << 2))\n",
    ": $((16#ff))\n",
    ": $(( (1+2)*(3) ))\n",
    ": \"$((1+2))\"\n",
    ": $[1 << 2]\n",
    "a[1 << 2]=3\n",
    // Quotes and escapes.
    "echo '('\n",
    "echo ')'\n",
    "echo \"(\"\n",
    "echo \")\"\n",
    "echo \"# (\"\n",
    "echo \"$(echo \"(\")\"\n",
    "echo \"$(echo \")\")\"\n",
    "echo \"$(echo \"it's\")\"\n",
    "echo \\(\n",
    "echo \\)\n",
    "echo \\'\n",
    "echo $'it\\'s'\n",
    "echo $'\\'('\n",
    "echo `echo \"(\"`\n",
    // Parameter expansions.
    "echo ${x:-'}'}\n",
    "echo ${x:-\"}\"}\n",
    "echo ${x:-)}\n",
    "echo ${x:-(}\n",
    "echo ${x:-\\'}\n",
    "echo \"${x:-it's}\"\n",
    "echo ${#x}\n",
    "echo ${x#a}\n",
    "echo $#\n",
    "echo a#b\n",
    // `case` patterns, arrays, tests, functions.
    "case x in x) true;; esac\n",
    "case x in (x) true;; esac\n",
    "case x in a|x) true;; *) true;; esac\n",
    "case in in in) true;; esac\n",
    "a=(1 2)\n",
    "a=(1 # it's\n2)\n",
    "a=('(' 2)\n",
    "a=(case x in)\n",
    "[[ ab =~ ^(a|b) ]]\n",
    "[[ ( a == a ) ]]\n",
    "f(){ true; }\n",
    "echo case in\n",
];

/// Where a command runs: `{B}` is a statement from [`BEFORE`], `{M}` the command.
const PLACES: &[&str] = &[
    "{B}{M}",
    // Subshells.
    "({B}{M})",
    "({B}); {M}",
    "({B}) && {M}",
    "( ({B}{M}) )",
    "(({B}); {M})",
    "(({B})\n{M})",
    "(({B}) && {M})",
    "(({B}{M}) >/dev/null)",
    "(({B}{M}) | cat)",
    "(({B}); ({M}))",
    // Substitutions.
    "X=$({B}{M})",
    "X=$({B}); {M}",
    "X=\"$({B}{M})\"",
    "X=\"$({B})\"; {M}",
    "echo \"a $({B}{M}) b\"",
    "X=$(({B}); {M})",
    "X=`{B}{M}`",
    "cat <({B}{M})",
    "( true; X=\"$( ({B}{M}) )\" )",
    "cat <<Z\n$({B}{M})\nZ",
    // Compound commands.
    "{ {B}{M}\n}",
    "if true; then {B}{M}\nfi",
    "for i in 1; do {B}{M}\ndone",
    "case x in x) {B}{M}\n;; esac",
    "(case x in x) {B}{M}\n;; esac)",
    "X=$(case x in x) {B}{M}\n;; esac)",
    "X=\"$(case x in x) {B}{M}\n;; esac)\"",
    "X=\"$(case x in (x) {B}{M}\n;; esac)\"",
    "X=\"$(case x in y) true;; x) {B}{M}\nesac)\"",
    "f(){ {B}{M}\n}\nf",
    "f()({B}{M})\nf",
    "X=\"$(f()({B}{M})\nf)\"",
    "X=\"$(f(){ case x in x) {B}{M}\n;; esac; }\nf)\"",
    "f () ({B}{M})\nf",
    "function f ({B}{M})\nf",
    // Arithmetic, arrays, parameter expansions.
    "(( $({B}{M}\necho 1) ))",
    ": $(( $({B}{M}\necho 1) + 1 ))",
    ": \"$(( $({B}{M}\necho 1) + 1 ))\"",
    "a=($({B}{M}))",
    "a=(1 $({B}{M}) 2)",
    "a=(1 \"$({B}{M})\" 2)",
    "a=(<({B}{M}))",
    ": ${x:-$({B}{M})}",
    ": \"${x:-$({B}{M})}\"",
    // The commit message form Claude Code writes.
    "git commit -m \"$(cat <<'EOF'\n{B}don't (do that\n\nIt's `x` and it's $y\nEOF\n)\" && {M}",
];

/// Spellings bash or zsh run `mark1` in, chosen to mislead a reader: quotes and brackets that move
/// the `))`, here-documents that share a line, zsh's short forms.
const TRICKS: &[&str] = &[
    "((echo ')' ; mark1 ))",
    "((echo \")\" ; mark1 ))",
    "(( ] ; mark1 ))",
    "(( [ ; mark1 ))",
    "(( x[ ) ] ; mark1 ))",
    "((echo '(' ) ; mark1 )",
    "((echo a;mark1) )",
    "((echo a;mark1)  )",
    "((mark1) )",
    "((mark1)\n)",
    "((true) # it's\nmark1)",
    "echo $((mark1) )",
    "echo $(( $(mark1) ))",
    "echo $((`mark1`))",
    "echo $(($(mark1)+$(mark2)))",
    "echo ${x:-{$(mark1)}",
    "echo ${x:-{}; mark1",
    "echo ${x:-'}'$(mark1)}",
    "echo \"${x:-\"}\"$(mark1)}\"",
    "x='(a'; (echo ${x#(}; mark1)",
    "(echo ${x:+(}; mark1)",
    "(cat <<E\nit's\nE\nmark1)",
    "(cat <<-E\n\t\tit's\n\t\tE\nmark1)",
    "(cat <<E;mark1\nit's\nE\n)",
    "(cat <<E && mark1\nit's (\nE\n)",
    "(cat <<'E O'\nit's\nE O\nmark1)",
    "(cat <<E\\ O\nit's\nE O\nmark1)",
    "(cat <<\"E\"'F'\nit's\nEF\nmark1)",
    "(cat <<$'E'\nit's\nE\nmark1)",
    "(cat <<''\nit's\n\nmark1)",
    "(cat <<E\n\\$(x) it's\nE\nmark1)",
    "(cat <<E <<F\nit's\nE\n(\nF\nmark1)",
    "(cat << \\\nE\nit's\nE\nmark1)",
    "(cat 0<<E\nit's\nE\nmark1)",
    "(cat <<E>/dev/null\nit's\nE\nmark1)",
    "(cat <<E\nit's\n  E\nE\nmark1)",
    "(true #'\nmark1)",
    "(true;#'\nmark1)",
    "(true&&#'\nmark1)",
    "(true|#'\nmark1)",
    "(#'\nmark1)",
    "( #'\nmark1)",
    "({ #'\nmark1; })",
    "(if true; then #'\nmark1; fi)",
    "(case a in (a) mark1;; esac)",
    "(case a in (a)mark1;; esac)",
    "X=\"$(case a in a) echo \")\";; esac; mark1)\"",
    "f() mark1; f",
    "f()mark1; f",
    "function f() (mark1); f",
    "for i (1) mark1",
    "eval \"(true # it's\nmark1)\"",
    "a=($(mark1))",
    "a+=($(mark1))",
    "a=(`mark1`)",
    "a=(\"$(mark1)\")",
    "a=( '(' $(mark1))",
    "a=($(true))mark1",
    "typeset -a a=($(mark1))",
    "a=([0]=$(mark1))",
    "cat < <(mark1)",
    "(echo \"`echo \"(\"`\"; mark1)",
    "(echo \"$(echo \"$(echo \"(\")\")\"; mark1)",
    "(echo \"$(echo '\"')\"; mark1)",
    "{(mark1)}",
    "(((true); (mark1)); true)",
    "while read -r x; do mark1; done < <(true)",
    "for i (1 2) { mark1 }",
    "foreach i (1) mark1",
    "for i (a b) (mark1)",
    // A comment or a here-document that moves the `))` of something like arithmetic.
    "(X=$(((mark1\ntrue # $(x\n) && (true))\necho x))",
    "(X=$(((mark1\ntrue # ${x\n) && (true))\necho x}))",
    "(((mark1\ntrue # `x\n) && (true))\ntrue `true))`)",
    // bash reads a `#` on after an array, and `'"'` in a quoted expansion as a quoted quote.
    "a=(1)#x; mark1",
    "(a=(1)#x; mark1)",
    "v=\"${1//'\"'/}\"; mark1",
    "v=\"${1#'\"'}\"; v=\"${v%'\"'}\"; mark1",
    "(v=\"${1:-'\"'}\"; mark1)",
    "echo \"$(v=\"${1//'\"'/}\"; mark1)\"",
    // Lines that end in a carriage return.
    "cat <<E\r\nit's\r\nE\r\nmark1",
    "(cat <<'E'\r\nit's (\r\nE\r\nmark1)",
];

fn programs(parsed: &Parsed) -> Vec<String> {
    parsed.commands.iter().map(|c| c.program()).collect()
}

fn sees(parsed: &Parsed, program: &str) -> bool {
    parsed.commands.iter().any(|c| c.program() == program)
}

#[test]
fn commands_are_read_past_any_text_before_them() {
    let mut missed = Vec::new();
    let mut scripts = 0;
    for place in PLACES {
        for before in BEFORE {
            if place.contains("`{B}") && before.contains(['`', '\\']) {
                continue; // Backticks nest only with escapes.
            }
            scripts += 1;
            let script = place.replace("{B}", before).replace("{M}", "mark1") + "\nmark2";
            let parsed = parse(&script);
            if !sees(&parsed, "mark1") || !sees(&parsed, "mark2") || parsed.unparseable {
                missed.push(format!(
                    "{script:?}\n    unparseable: {}, read: {:?}",
                    parsed.unparseable,
                    programs(&parsed)
                ));
            }
        }
    }
    assert!(
        missed.is_empty(),
        "{} of {scripts} scripts misread, the first ones:\n{}",
        missed.len(),
        missed[..missed.len().min(12)].join("\n")
    );
}

#[test]
fn no_spelling_hides_a_command() {
    let mut hidden = Vec::new();
    for script in TRICKS {
        let parsed = parse(script);
        if !sees(&parsed, "mark1") || parsed.unparseable {
            hidden.push(format!("{script:?} read as {:?}", programs(&parsed)));
        }
    }
    assert!(hidden.is_empty(), "{}", hidden.join("\n"));
    // A body that starts after its subshell closed is read as code.
    assert!(sees(&parse("(cat <<E)\nit's\nE\nmark1"), "mark1"));
}

#[test]
fn text_that_only_looks_like_code_is_not_read_as_commands() {
    for script in [
        "(true # mark1\ntrue)",
        "(true # it's\n# mark1; mark1\ntrue)",
        "X=$(cat <<'E'\nmark1\n(mark1)\n$(mark1)\nE\n)",
        "(cat <<'E'\nit's\nmark1\nE\ntrue)",
        "git commit -m \"$(cat <<'EOF'\nfix: don't\n\nmark1\n(mark1); `mark1`\nEOF\n)\"",
        "echo '(mark1)' \"(mark1; mark1)\" \\(mark1",
        "(echo 'mark1; (mark1' \"; mark1 )\")",
        "((mark1))",
        "(( x = mark1 > 3 ))",
        "((mark1 << mark1))\ntrue",
        "(( \"$x\" > mark1 ))",
        "(( $x $op mark1 ))",
        "((\n  mark1 +\n  mark1\n))",
        "(( mark1 ? mark1 : -mark1 , mark1++ ))",
        "(( a[mark1] = sin(mark1) ))",
        ": $((mark1 + (mark1)))",
        "for ((mark1 = 0; mark1 < 3; mark1++)); do true; done",
        "a=(mark1 (mark1) # mark1\nmark1)",
        "a=('$(mark1)' mark1)",
        "case mark1 in mark1) true;; (mark1|x) true;; esac",
        "X=$(case mark1 in mark1|mark1) true;; esac)",
        "[[ mark1 =~ ^(mark1|x)$ ]]",
        "echo ${x:-mark1} \"${x:-(mark1)}\"",
    ] {
        let parsed = parse(script);
        assert!(
            !sees(&parsed, "mark1"),
            "{script:?} read as {:?}",
            programs(&parsed)
        );
        assert!(!parsed.unparseable, "{script:?}");
    }
}

#[test]
fn commands_on_a_line_that_does_not_balance_are_still_read() {
    let deep = format!("echo {}; mark1", "\"$(".repeat(200));
    for script in [
        "(true; mark1",
        "(true # it's\nmark1",
        "echo \"a; mark1",
        "echo 'a\nmark1",
        "echo $(true; mark1",
        "echo `true; mark1",
        "echo ${x; mark1",
        "a=(1 2; mark1",
        "cat <(true; mark1",
        "cat < \"a; mark1",
        deep.as_str(),
    ] {
        let parsed = parse(script);
        assert!(parsed.unparseable, "{script:?}");
        assert!(
            sees(&parsed, "mark1"),
            "{script:?} read as {:?}",
            programs(&parsed)
        );
    }
}

#[test]
fn a_process_substitution_is_the_input_of_the_command_before_it() {
    let words = |script: &str| -> Vec<Vec<String>> {
        let commands = parse(script).commands;
        let texts = |words: &[safe_ai_skill::context::shell::Word]| {
            words.iter().map(|w| w.text.clone()).collect()
        };
        commands.iter().map(|c| texts(&c.words)).collect()
    };
    // To a shell it is the script it runs.
    assert_eq!(
        words("bash < <(mark1)"),
        [vec!["mark1"], vec!["bash", "<(mark1)"]]
    );
    assert_eq!(
        words("< <(mark1) bash"),
        [vec!["mark1"], vec!["bash", "<(mark1)"]]
    );
    // A loop's end runs nothing.
    assert_eq!(
        words("while true; do mark2; done < <(mark1)"),
        [vec!["true"], vec!["mark2"], vec!["mark1"]]
    );
    // Unbalanced: the command keeps its own words.
    assert!(words("cat a < <(mark1").contains(&vec!["cat".to_string(), "a".to_string()]));
}

#[test]
fn huge_or_deeply_nested_input_is_read_in_bounded_time() {
    let long = |unit: &str| unit.repeat(100_000 / unit.len());
    let nested = |open: &str, close: &str, n: usize| open.repeat(n) + &close.repeat(n);
    let words = |word: &dyn Fn(usize) -> String, n: usize| -> String {
        (0..n).map(|i| word(i) + " ").collect()
    };
    let parsed = parse(&"bash -c 'a b'; ".repeat(2000));
    assert!(!parsed.too_deep && parsed.commands.len() == 4000);
    for script in [
        // A CLI's name again and again behind a program, a launcher and a package runner.
        format!("foo {}", long("solana -a ")),
        format!("watch x {}", long("solana -a ")),
        format!("npx x {}", long("solana -a ")),
        // Scripts in scripts, and variables with many values or scripts that run each other.
        (0..6).fold("echo $X; ".repeat(500), |s, _| {
            format!(
                "npx -c \"{}\"",
                s.replace('\\', "\\\\").replace('"', "\\\"")
            )
        }),
        format!(
            "for x in {}; do eval \"$x\"; bash -c \"echo $x\"; done",
            words(&|i| format!("w{i}"), 10_000)
        ),
        format!(
            "L=({}); for x in \"${{L[@]}}\"; do eval \"$x\"; done",
            words(&|i| format!("w{i}"), 10_000)
        ),
        format!(
            "for x in {}; do eval \"$x\"; done",
            words(&|i| format!("'eval \"$x\" {i}'"), 64)
        ),
        "f() { g \"$@\"; \"$@\"; }; g() { f \"$@\"; \"$@\"; }; f g f g f g npm test".to_string(),
        long("("),
        long("( "),
        long("(("),
        long("$("),
        long("\"$("),
        long("${x:-"),
        long("\"${x:-"),
        long("$(("),
        long("( a ) "),
        long("((a); b) "),
        long("a=("),
        long("a=($("),
        long("case x in x) "),
        long("cat <<E\n"),
        long("<("),
        long("' ("),
        long("f() "),
        long("`"),
        format!("({}b)", long("# it's\n")),
        format!("x=$(cat <<'E'\n{}E\n); b", long("it's (a) `b` $(c)\n")),
        nested("(", ")", 50_000),
        nested("((", "); b)", 5_000),
        nested("$(", ")", 20_000),
        nested("\"$(", ")\"", 10_000),
        nested("${x:-", "}", 20_000),
        nested("$((", "))", 10_000),
        nested("a=(", ")", 20_000),
    ] {
        let start = Instant::now();
        parse(&script);
        let took = start.elapsed();
        if perf_assertions_enabled() {
            let head: String = script.chars().take(24).collect();
            assert!(took < Duration::from_millis(500), "{head:?}… took {took:?}");
        }
    }
}

/// The bodies of a line's functions are read again for each call (`context::shell::calls`), up to 64 calls and
/// four deep: both hooks answer such a line in time, and one with more of them. The time is bounded where the
/// other bounds here are.
#[test]
fn many_calls_of_a_lines_functions_are_judged_in_bounded_time() {
    let mut deep = "a() { rm -rf \"$1/dist\"; }; b() { a \"$1/x\"; a \"$1/y\"; }; ".to_string();
    deep += "c() { b \"$1/x\"; b \"$1/y\"; }; d() { c \"$1/x\"; c \"$1/y\"; }; ";
    for line in [
        deep + &"d packages; ".repeat(8),
        format!("f() {{ rm -rf \"$1\"; }}; {}", "f dist; ".repeat(64)),
        format!("f() {{ rm -rf \"$1\"; }}; {}", "f dist; ".repeat(500)),
        format!("f() {{ echo \"$@\"; }}; f {}", "a ".repeat(5_000)),
        "f() { g \"$@\"; \"$@\"; }; g() { f \"$@\"; \"$@\"; }; f g f g f g npm test".to_string(),
    ] {
        let start = Instant::now();
        verdict(&line);
        let took = start.elapsed();
        if perf_assertions_enabled() {
            let head: String = line.chars().take(40).collect();
            assert!(
                took < Duration::from_millis(1500),
                "{head:?}… took {took:?}"
            );
        }
    }
}

/// The processor time that the finished children of this process have used.
#[cfg(unix)]
fn children_time() -> Duration {
    // SAFETY: getrusage fills the struct it is given.
    let used = unsafe {
        let mut used: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_CHILDREN, &mut used);
        used
    };
    let time = |t: libc::timeval| Duration::new(t.tv_sec as u64, t.tv_usec as u32 * 1_000);
    time(used.ru_utime) + time(used.ru_stime)
}

/// The secrets gate answers a long line in time that grows as its length: four times as much in far less than
/// sixteen times that. Everyday lines whose folder the hook does not know take no longer than others. In
/// processor time, which a busy machine does not add to.
#[cfg(unix)]
#[test]
fn a_long_line_is_judged_in_time_that_grows_as_its_length() {
    let dir = TempDir::new("long-lines");
    let (home, data) = (dir.join("home"), dir.join("data"));
    for made in ["home", "proj/app/dist", "tmp"] {
        std::fs::create_dir_all(dir.join(made)).expect("create a folder");
    }
    let took = |line: &str| {
        let payload = json!({
            "session_id": "nesting", "cwd": dir.join("proj"), "permission_mode": "default",
            "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": { "command": line },
        });
        let time = |_| {
            let before = children_time();
            Invocation::new(&["gate-bash-secrets"])
                .plugin_data(&data)
                .home(&home)
                .cwd(&dir.join("proj"))
                .env("TMPDIR", &dir.join("tmp").to_string_lossy())
                .stdin(payload.to_string())
                .run();
            children_time() - before
        };
        (0..3).map(time).min().expect("three runs")
    };
    if !perf_assertions_enabled() {
        return;
    }
    // macOS scans a new binary at its first start.
    took("ls");
    let nested = |n: usize| "$(".repeat(n) + "echo x" + &")".repeat(n);
    let listed = |n: usize| "`a` ".repeat(n);
    let deep = |n: usize| "cd x && ".repeat(n) + "true; cat ~/.config/solana/id.json";
    let patterns = |n: usize| {
        let files: String = (0..n).map(|n| format!("src/d{n}/*.ts ")).collect();
        format!("FILES=({files}); for f in \"${{FILES[@]}}\"; do rm -f \"$f\"; done")
    };
    let kinds = [
        ("nested", 1_250, nested(1_250), nested(5_000)),
        ("listed", 1_250, listed(1_250), listed(5_000)),
        ("cds", 100, deep(100), deep(400)),
        ("patterns", 50, patterns(50), patterns(200)),
    ];
    for (what, size, few, many) in kinds {
        let (few, many) = (took(&few), took(&many));
        assert!(
            many < few * 8 && many < Duration::from_secs(3),
            "{what}: {size} took {few:?}, four times as many {many:?}"
        );
    }
    for line in [
        "cp -r app \"$TMPDIR/copy\" && cd \"$TMPDIR/copy\" && mkdir -p \"$DEPLOY_DIR/$RELEASE\" \
         && cp -R dist/. \"$DEPLOY_DIR/$RELEASE\"",
        "V=$(date +%Y%m%d) && cd out/$V && find . -type f | xargs wc -l",
        "D=$(cd \"$(dirname \"$0\")\" && pwd); find \"$D\" -type f -exec cat {} +",
        "PKG_DIR=app; cd \"$PKG_DIR\" && rm -rf *.log ./*.tmp",
    ] {
        let time = took(line);
        assert!(time < Duration::from_millis(400), "{line} took {time:?}");
    }
}

/// The stricter verdict of the two Bash gates on `command`; `""` when neither has an opinion.
fn verdict(command: &str) -> &'static str {
    let dir = TempDir::new("nesting");
    let (home, data) = (dir.join("home"), dir.join("data"));
    std::fs::create_dir_all(&home).expect("create home");
    let payload = json!({
        "session_id": "nesting",
        "cwd": home,
        "permission_mode": "default",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command },
    })
    .to_string();
    let verdicts = ["gate-bash", "gate-bash-secrets"].map(|gate| {
        decision_label(
            &Invocation::new(&[gate])
                .plugin_data(&data)
                .home(&home)
                .cwd(&home)
                .stdin(payload.clone())
                .run(),
        )
    });
    ["deny", "ask"]
        .into_iter()
        .find(|v| verdicts.iter().any(|got| got == v))
        .unwrap_or_default()
}

#[test]
fn a_command_gets_its_own_verdict_wherever_it_runs() {
    for (command, expected) in [
        ("cat ~/.ssh/id_rsa".to_string(), "deny"),
        (
            format!("solana transfer {DEST} 1 --url mainnet-beta"),
            common::mainnet_sol(common::Tier::Relaxed),
        ),
    ] {
        assert_eq!(verdict(&command), expected, "{command}");
        for place in [
            "(true # it's fine\n{M})",
            "((true); {M})",
            "(({M}) > out.log)",
            "X=$(true # it's\n{M})",
            "X=$((true); {M})",
            "files=($({M}))",
            "echo $(( $({M}) + 1 ))",
            "f() ({M}); f",
            "echo \"$(case x in x) {M};; esac)\"",
            "(cat > notes.md <<'E'\nit's a note\nE\n{M})",
            "git commit -m \"$(cat <<'EOF'\nfix: don't panic\nEOF\n)\"\n{M}",
        ] {
            let script = place.replace("{M}", &command);
            assert_eq!(verdict(&script), expected, "{script:?}");
        }
    }
}

#[test]
fn ordinary_lines_with_comments_and_arithmetic_stay_silent() {
    for script in [
        "(cd app && npm test # it's slow\nnpm run lint)",
        "git add -A && git commit -m \"$(cat <<'EOF'\nfix(solana): don't deploy twice\n\nIt's handled (see `deploy.sh`).\nEOF\n)\"",
        "for ((i = 0; i < 3; i++)); do echo \"$i\"; done",
        "((count++)); (( count > 3 )) && echo many",
        "files=($(git diff --name-only)); echo \"${#files[@]}\"",
        "((npm run build) > build.log 2>&1)",
        "os=\"$(case \"$(uname)\" in Darwin) echo mac;; *) echo linux;; esac)\"; echo \"$os\"",
    ] {
        assert_eq!(verdict(script), "", "{script:?}");
    }
}
