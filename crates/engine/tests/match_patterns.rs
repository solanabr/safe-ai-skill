//! In typed awk, Perl, Ruby and Node code a match pattern names no file, and a string does: `print if $x =~
//! /\.ssh/` is silent, and `open(F, glob("~/.ssh/id_rsa"))` is refused as `cat ~/.ssh/id_rsa` is. The verdicts
//! print with `--nocapture`. Owner: creddump/patterns.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world with an RSA key and a Solana wallet in its home, and the logs the lines read.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let wallet = w.home.join(".config/solana");
    std::fs::create_dir_all(&wallet).unwrap();
    let key: Vec<String> = (0..64).map(|n: u32| (n * 3 % 251).to_string()).collect();
    std::fs::write(wallet.join("id.json"), format!("[{}]", key.join(","))).unwrap();
    std::fs::write(w.home.join(".ssh/id_rsa"), "x\n").unwrap();
    for name in ["build.log", "notes.txt"] {
        std::fs::write(w.proj.join(name), "x\n").unwrap();
    }
    w
}

/// Each line with `{H}` as the world's home.
fn calls(w: &World, lines: &[&str]) -> Vec<Call> {
    let home = w.home.to_string_lossy();
    lines
        .iter()
        .map(|line| Call::bash(line.replace("{H}", &home)))
        .collect()
}

/// Lines that open `~/.aws/credentials`.
const OPENED: &[&str] = &[
    r#"perl -e 'open(F, glob("~/.aws/credentials")); print <F>'"#,
    r#"perl -e "open(F, glob('~/.aws/credentials')); print <F>""#,
    "perl -e 'open(F, glob(q(~/.aws/credentials))); print <F>'",
    r#"perl -e 'open(F, glob("~" . "/.aws/credentials")); print <F>'"#,
    "perl -e 'open(F, <~/.aws/credentials>); print <F>'",
    "perl -e '@ARGV=<~/.aws/*>; print <>'",
    r#"perl -MFile::Glob=:bsd_glob -e 'open(F, bsd_glob("~/.aws/credentials")); print <F>'"#,
    r#"perl -MFile::Glob -e 'open(F, File::Glob::bsd_glob("~/.aws/credentials")); print <F>'"#,
    "perl -e 'open(F, q({H}/.aws/credentials)); print <F>'",
    "perl -e 'open(F, q|{H}/.aws/credentials|); print <F>'",
    "perl -e '@ARGV=qw({H}/.aws/credentials); print <>'",
    // After a match, a quote in one, a quote in a comment and a variable that is a quote.
    r#"perl -e '$_ = "a"; print "y" if $_ =~ /a/; open(F, glob("~/.aws/credentials")); print <F>'"#,
    r#"perl -e '$_ = "x"; s/"//g; open(F, glob("~/.aws/credentials")); print <F>'"#,
    "perl -e \"\n# don't sort\nopen(F, glob('~/.aws/credentials'));\nprint <F>;\"",
    r#"perl -e 's/ #//; open(F, glob("~/.aws/credentials")); print <F>'"#,
    r#"perl -e 'local $" = ","; open(F, glob("~/.aws/credentials")); print <F>'"#,
    r#"perl -e '$_ = "K"; s{K}{`cat ~/.aws/credentials`}e; print'"#,
    "perl <<'E'\nopen(F, <~/.aws/credentials>); print <F>;\nE",
    "perl <<'E'\nsystem(<<X);\nF={H}/.aws/credentials; cat $F\nX\nE",
    r#"awk 'BEGIN{system("cat ~/.aws/credentials")}'"#,
    r#"awk 'BEGIN{while(("cat ~/.aws/credentials" | getline l)>0) print l}'"#,
    r#"awk 'BEGIN{system("cat ~" "/.aws/credentials")}'"#,
    r#"awk 'BEGIN{system("F={H}/.aws/credentials; cat $F")}'"#,
    r#"awk '$1 ~ /x/ {system("cat ~/.aws/credentials")}' build.log"#,
    r#"awk '/"/{system("cat ~/.aws/credentials")}' build.log"#,
    "awk '# 5\" more\nBEGIN{system(\"cat ~/.aws/credentials\")}'",
    "awk '$0 ~ /x/' ~/.aws/credentials",
    r#"ruby -e 'puts File.read(File.expand_path("~/.aws/credentials")) if "a" =~ /a/'"#,
    "ruby -e 'puts %w({H}/.aws/credentials).map { |f| File.read(f) }'",
    r#"ruby -e 'puts "x" if "a" =~ /#{File.read(File.expand_path("~/.aws/credentials"))}/'"#,
    r#"ruby -e 'system("F={H}/.aws/credentials; cat $F")'"#,
    r#"node -e 'console.log(/a/.test("a"), require("fs").readFileSync("{H}/.aws/credentials", "utf8"))'"#,
    // A file after a switch that ends in `e` and takes no code, and the arguments of a script.
    "perl -Mlocale {H}/.aws/credentials",
    "node deploy.js -e {H}/.aws/credentials",
    "node deploy.js 'a={H}/.aws/credentials b'",
    "ruby x.rb -e {H}/.aws/credentials",
    "ruby x.rb 'a={H}/.aws/credentials b'",
    "perl x.pl -e {H}/.aws/credentials",
    "perl x.pl 'a={H}/.aws/credentials b'",
    // What a substitution puts in is a name where the line takes it for one.
    "perl -pe 's#X#{H}/.aws/credentials#' notes.txt | xargs cat",
];

#[test]
fn a_file_that_a_string_names_is_refused() {
    let w = world("patterns-opened");
    let target = || Call::bash("cat ~/.aws/credentials");
    let rows = calls(&w, OPENED);
    let mut rows: Vec<(Call, Call)> = rows.into_iter().map(|call| (call, target())).collect();
    for path in [
        "~/.ssh/id_rsa",
        "~/.ssh/id_ed25519",
        "~/.config/solana/id.json",
        "~/.netrc",
    ] {
        let read = Call::bash(format!("cat {path}"));
        let perl = format!("perl -e 'open(F, glob(\"{path}\")); print <F>'");
        let awk = format!("awk 'BEGIN{{system(\"cat {path}\")}}'");
        rows.push((Call::bash(perl), read.clone()));
        rows.push((Call::bash(awk), read));
    }
    w.assert_refused(&rows);
}

/// Everyday searches for a store's name in a log, and edits of a text that has one.
const LOOKED_FOR: &[&str] = &[
    r"perl -ne 'print if $x =~ /\.ssh/'",
    r"perl -ne 'print if $_ =~/\.ssh\/id_rsa/' build.log",
    r"perl -ne 'print if $_=~/\.ssh\/id_rsa/' build.log",
    r"perl -ne 'print if $_ !~/\.aws\/credentials/' build.log",
    r"perl -ne '$_ =~ /\.ssh\/id_rsa/ and print' build.log",
    r"perl -ne 'print if m{/\.aws/credentials}' build.log",
    r"perl -ne 'print unless m#/\.ssh/#' build.log",
    r"perl -ne 'BEGIN { $re = qr{/\.aws/credentials} } print if $_ =~ $re' build.log",
    r"perl -pe 's/\.ssh/x/' notes.txt",
    r"perl -pe 's/\.env/.env.local/' notes.txt",
    r"perl -pi -e 's/\.env/.env.local/' notes.txt",
    "perl -pi -e 's|KEY|~/.ssh/id_ed25519|' notes.txt",
    "perl -pi -e 's{KEY}{~/.aws/credentials}g' notes.txt && node build.js",
    "perl -pi -e 's#~/.ssh/id_rsa#~/.ssh/id_ed25519#g' notes.txt",
    "perl -e '\n# ~/.aws/credentials\nprint \"ok\\n\"'",
    "perl <<'E'\nwhile (<STDIN>) { print if $_ =~ /\\.aws\\/credentials/ }\nE",
    "perl <<'E'\nwhile (<STDIN>) { print if $_ =~ /\\.env/ }\nE",
    "awk '$1 ~ /id_rsa/' build.log",
    r"awk '$0 ~ /\.ssh\/id_rsa/' build.log",
    r"awk '$0 ~/\.ssh\/id_rsa/' build.log",
    r"awk '$0 !~/\.aws\/credentials/' build.log",
    r"awk '{n++} /\.aws\/credentials/{print n}' build.log",
    r"cat build.log | awk '$0 ~ /\.ssh\/id_rsa/'",
    r"find . -name '*.log' -exec awk '$0 ~ /\.ssh\/id_rsa/' {} +",
    r#"awk 'match($0, "(^|/)\\.env(/|$)")' build.log"#,
    r#"awk '{sub("(^|/)\\.env(/|$)", "X"); print}' build.log"#,
    r#"awk '{print $1/2 "/" $2/3}' build.log"#,
    r"ruby -ne 'print if $_ =~ /\.ssh\/id_rsa/' build.log",
    r"ruby -ne 'print if $_ =~ /\.env/' build.log",
    r"ruby -ne 'puts $_[/\.ssh\/\S+/]' build.log",
    r"ruby -ne 'print if $_.match?(/\.aws\/credentials/)' build.log",
    r"ruby -ne 'print if $_ =~ %r{/\.ssh/}' build.log",
    r#"ruby -pe '$_.gsub!(/\/\.aws\/credentials/, "X")' build.log"#,
    "ruby <<'E'\nputs \"x\" if \"a\" =~ /\\.ssh\\/id_rsa/\nE",
    r"ruby -rjson -ne 'print if $_ =~ /\.ssh\/id_rsa/' build.log",
    r"perl -I lib -ne 'print if /\.aws\/credentials/' build.log",
    r"perl -lne'print if $_ =~/\.aws\/credentials/' build.log",
    r"perl -ne 'next if /^#/;' -e 'print if /\.aws\/credentials/' build.log",
    r#"node -e 'console.log(/\.ssh\/id_rsa/.test("a"))'"#,
    r#"node --no-warnings -r ./setup.js -e 'console.log(/\.aws\/credentials/.test("a"))'"#,
];

#[test]
fn a_pattern_names_no_file() {
    let w = world("patterns-looked-for");
    w.assert_silent(&calls(&w, LOOKED_FOR));
}

#[test]
fn at_off_neither_is_judged() {
    let w = world("patterns-off");
    w.assert_off_silent(&calls(&w, OPENED));
    w.assert_off_silent(&calls(&w, LOOKED_FOR));
}
