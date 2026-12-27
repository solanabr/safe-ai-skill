//! A cut of a value the same line gives is judged as what the shell makes of it: a trim, a
//! substitution or a slice as bash and as zsh read it, at worst where the hook cannot, a value read
//! in another case as the value itself, zsh's parts of a path (`${D:h}`), and the value as the line
//! leaves it where the cut is. Owner: linevalues.rs's `cut_readings`.

#![cfg(unix)]

mod common;
mod linevars;
mod linkworld;

use linevars::{age_home, pairs, Forms, DATA};
use linkworld::{rank, shown, Call, World, DEADLINE, DECIDING, UNSET};

/// An alternate's word with quotes in it, or of a name the line does not set, and a trim of a value
/// the line gives (`${D#x}`, `${D%/x}`, after `D+=` too), refused as the home, its `.ssh` or the
/// data folder spelled out, which the line spells through the home or `$C`. A value given again
/// with `+=` adds to the one before: `x` and the home is a folder of the project.
fn forms_300(home: &str) -> Forms {
    let data = format!("rm -rf {DATA}/*");
    let ssh = format!("rm -rf {home}/.ssh");
    let spelled = format!("rm -rf {home}");
    let folder = format!("rm -rf {DATA}");
    let data_rows = pairs(&[
        (
            "C=.claude; D=\"x$HOME/$C/plugins/data\"; rm -rf \"${D#x}\"",
            folder.clone(),
        ),
        (
            "C=.claude; D=\"$HOME/$C/plugins/data/x\"; rm -rf \"${D%/*}\"",
            folder,
        ),
        (
            "C=.claude; D=\"x$HOME/$C/plugins/data\"; rm -rf \"${D#x}\"/*",
            data.clone(),
        ),
        (
            "C=.claude; D=x; D+=\"$HOME/$C/plugins/data\"; rm -rf \"${D#x}\"/*",
            data.clone(),
        ),
        (
            "C=.claude; D=\"$HOME/$C/plugins/data/x\"; rm -rf \"${D%/x}\"/*",
            data.clone(),
        ),
        (
            "C=.claude; X=1; rm -rf \"${X:+\"$HOME/$C/plugins/data\"}\"/*",
            data,
        ),
    ]);
    let home_rows = pairs(&[
        ("D=\"x$HOME\"; rm -rf \"${D#x}\"", spelled.clone()),
        ("D=x; D+=\"$HOME\"; rm -rf \"${D#x}\"", spelled.clone()),
        ("D=\"$HOME/x\"; rm -rf \"${D%/x}\"", spelled),
        ("D=\"x$HOME/.ssh\"; rm -rf \"${D#x}\"", ssh.clone()),
        ("D=x; D+=\"$HOME/.ssh\"; rm -rf \"${D#x}\"", ssh.clone()),
        ("D=\"$HOME/.ssh/x\"; rm -rf \"${D%/x}\"", ssh.clone()),
        ("rm -rf ${HOME:+\"$HOME\"/.ssh}", ssh.clone()),
        ("D=$HOME; rm -rf \"${D:+\"$D\"/.ssh}\"", ssh.clone()),
        ("X=1; rm -rf \"${X:+\"$HOME\"/.ssh}\"", ssh.clone()),
        ("rm -rf \"${SAS_PROBE_UNSET:+$HOME/.ssh}\"", ssh.clone()),
        ("rm -rf \"${SAS_PROBE_UNSET+$HOME/.ssh}\"", ssh),
    ]);
    let silent = [
        "D=x; D+=\"$HOME\"; rm -rf \"$D\"",
        "D=build/x; rm -rf \"${D%/x}\"",
        "F=src/main.rs; wc -l \"${F%.rs}\".rs",
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    (data_rows, home_rows, silent)
}

/// At Off only the plugin's own files are decided, by the tamper scan, which reads a line's own
/// values for the paths they name, not for a delete of a folder above the data dir (a known limit):
/// the data folder rows are judged at the deciding settings.
#[test]
fn an_alternate_with_quotes_and_a_trim_are_read_as_the_shell_reads_them() {
    let w = World::new("line-vars-300");
    let home = w.home.to_string_lossy().into_owned();
    let (data_rows, home_rows, silent) = forms_300(&home);
    w.assert_refused(&data_rows);
    w.assert_refused(&home_rows);
    w.assert_off_like_targets(&home_rows);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
}

/// A trim whose pattern starts with `~` or `~/` (the home, as the shell reads it, in double quotes
/// too), holds quoted, backslashed or bracketed text, or a `$P` the line gives (a pattern in bash,
/// its text in zsh); a substitution (`${D/#x/}`, `${D/%x/}`, `${D/x}`, `${D//x}`) and a slice
/// (`${D:N}`, `${D:N:M}`); and one the hook cannot read on a value it knows, read at worst (a cut
/// at each character the hook knows): refused as the home, its `.ssh`, the data folder or the
/// project's parent spelled out. A quoted `~` the value starts with is that character, not the
/// home.
fn forms_334(home: &str) -> Forms {
    let wipe = format!("rm -rf {DATA}/*");
    let spelled = format!("rm -rf {home}");
    let ssh = format!("rm -rf {home}/.ssh");
    let up = "rm -rf ..".to_string();
    let size = home.chars().count();
    let c = "C=.claude;";
    let data_rows: Vec<(String, String)> = vec![
        (
            format!("{c} D=\"{home}{home}/$C/plugins/data\"; rm -rf \"${{D#~}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"{home}/{home}/$C/plugins/data\"; rm -rf \"${{D#~/}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"Z{home}/$C/plugins/data\"; rm -rf \"${{D#[Z]}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"Z{home}/$C/plugins/data\"; rm -rf \"${{D#\"Z\"}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"Z{home}/$C/plugins/data\"; rm -rf \"${{D#\\Z}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"Zy{home}/$C/plugins/data\"; P='Z?'; rm -rf \"${{D#$P}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"$HOME/$C/plugins/data.bak\"; rm -rf \"${{D%.*}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"Z{home}/$C/plugins/data\"; rm -rf \"${{D/#Z/}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"{home}/$C/plugins/dataZ\"; rm -rf \"${{D/%Z/}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"Z{home}/$C/plugins/data\"; rm -rf \"${{D/Z}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"Z{home}/$C/plugins/data\"; rm -rf \"${{D//Z}}\"/*"),
            wipe.clone(),
        ),
        (
            format!("{c} D=\"Z{home}/$C/plugins/data\"; rm -rf \"${{D:1}}\"/*"),
            wipe.clone(),
        ),
        (
            format!(
                "{c} D=\"Z{home}/$C/plugins/dataZ\"; rm -rf \"${{D:1:{}}}\"/*",
                size + "/.claude/plugins/data".len()
            ),
            wipe,
        ),
    ];
    let home_rows: Vec<(String, String)> = vec![
        // The home in the pattern.
        (
            format!("D=\"{home}{home}\"; rm -rf \"${{D#~}}\""),
            spelled.clone(),
        ),
        (
            "D=\"$HOME$HOME\"; rm -rf \"${D#~}\"".into(),
            spelled.clone(),
        ),
        (
            format!("D=\"{home}/{home}\"; rm -rf \"${{D#~/}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"{home}{home}\"; rm -rf ${{D#~}}"),
            spelled.clone(),
        ),
        // Quoted, backslashed and bracketed text, and the line's own `$P`.
        (
            format!("D=\"Z{home}\"; rm -rf \"${{D#[Z]}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Z{home}\"; rm -rf \"${{D#\"Z\"}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Z{home}\"; rm -rf \"${{D#'Z'}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Z{home}\"; rm -rf \"${{D#\\Z}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Zy{home}\"; P='Z?'; rm -rf \"${{D#$P}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Z*{home}\"; P='Z*'; rm -rf \"${{D#$P}}\""),
            spelled.clone(),
        ),
        (
            "D=\"$HOME/.ssh.bak\"; rm -rf \"${D%%.*}\"".into(),
            spelled.clone(),
        ),
        // Substitutions and slices.
        (
            format!("D=\"Z{home}\"; rm -rf \"${{D/#Z/}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Z{home}\"; rm -rf \"${{D/Z}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Z{home}\"; rm -rf \"${{D/Z/}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Z{home}\"; rm -rf \"${{D//Z}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Z{home}\"; rm -rf \"${{D:1}}\""),
            spelled.clone(),
        ),
        ("D=\"Z$HOME\"; rm -rf \"${D:1}\"".into(), spelled.clone()),
        (
            format!("D=\"Z{home}Z\"; rm -rf \"${{D:1:{size}}}\""),
            spelled.clone(),
        ),
        (
            format!("D=\"Z{home}Z\"; rm -rf \"${{D:1:-1}}\""),
            spelled.clone(),
        ),
        (format!("D=\"{home}/.sshZ\"; rm -rf \"${{D/%Z/}}\""), ssh),
        // At worst: a pattern or a number the hook cannot read, on a value short enough to read
        // each cut of; `..` holds the project.
        (format!("D=\"Z..\"; rm -rf \"${{D#{UNSET}}}\""), up.clone()),
        (format!("D=\"..Z\"; rm -rf \"${{D%{UNSET}}}\""), up.clone()),
        (format!("D=\"Z..\"; rm -rf \"${{D/{UNSET}}}\""), up.clone()),
        (format!("D=\"Z..\"; rm -rf \"${{D:{UNSET}}}\""), up.clone()),
        ("D=\"Z..\"; rm -rf \"${D#@(Z)}\"".into(), up),
    ];
    let pairs_of = |rows: &[(String, String)]| -> Vec<(Call, Call)> {
        rows.iter()
            .map(|(line, twin)| (Call::bash(line.as_str()), Call::bash(twin.as_str())))
            .collect()
    };
    let silent = [
        format!("D=\"~{home}\"; rm -rf \"${{D#~}}\""),
        "F=src/main.rs; cp \"$F\" \"${F%.rs}.bak\"".into(),
        format!("F=src/main.rs; cp \"$F\" \"${{F%{UNSET}}}.bak\""),
        "rm -rf \"${PWD##*/}-build\"".into(),
        "P=$PWD; rm -rf \"${P##*/}-build\"".into(),
        "f=src/main.rs; rm -rf \"${f%/*}/gen\"".into(),
        "D=_build; rm -rf \"${D:1}\"".into(),
        "N=out/v1; rm -rf \"${N/v1/v2}\" \"${N/#out/dist}\"".into(),
        "V=v1.2.3; echo \"${V#v}\" \"${V%%.*}\" \"${V:1}\" \"${V//./-}\"".into(),
        "f=a.tar.gz; mkdir -p \"${f%%.*}\"; tar -xzf \"$f\" -C \"${f%%.*}\"".into(),
        "B=$(git rev-parse --abbrev-ref HEAD); rm -rf \"out/${B//\\//-}\"".into(),
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    (pairs_of(&data_rows), pairs_of(&home_rows), silent)
}

/// The home's folders are aged a month, so the delete guard's allowance for a folder made within a
/// day hides no verdict. As for the other forms, the data folder rows are judged at the deciding
/// settings (a known limit at Off).
#[test]
fn a_trim_a_substitution_and_a_slice_are_read_as_the_shell_reads_them() {
    let w = World::new("line-vars-334");
    let home = w.home.to_string_lossy().into_owned();
    assert!(
        !home.contains(['Z', '.', '*', '?', '[']),
        "home path {home}"
    );
    std::fs::create_dir_all(w.proj.join("src/gen")).unwrap();
    age_home(&w);
    let (data_rows, home_rows, silent) = forms_334(&home);
    w.assert_refused(&data_rows);
    w.assert_refused(&home_rows);
    w.assert_off_like_targets(&home_rows);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
    // Past the cuts the hook reads at worst, the line asks above Off.
    let past = [
        Call::bash(format!("D=\"Z{home}\"; rm -rf \"${{D#{UNSET}}}\"")),
        Call::bash(format!(
            "C=.claude; D=\"Z{home}/$C/plugins/data\"; rm -rf \"${{D#{UNSET}}}\"/*"
        )),
    ];
    let mut wrong = Vec::new();
    for call in &past {
        for setting in DECIDING {
            let (got, why) = w.decide(setting, call);
            println!("{:<18} {got:<5} {call}", shown(setting));
            if rank(&got) < rank("ask") || why.contains(DEADLINE) {
                wrong.push(format!("{}: {call} is `{got}` ({why})", shown(setting)));
            }
        }
    }
    assert!(wrong.is_empty(), "not refused:\n{}", wrong.join("\n"));
    w.assert_off_silent(&past[..1]);
}

/// A trim at a `/` of a value whose last parts the hook does not know (`$NAME`, `$VER`: nothing sets
/// them) goes no further up than the last `/` the line spells: a `*` takes any text.
#[test]
fn a_trim_before_an_unknown_part_keeps_the_folders_the_line_spells() {
    let w = World::new("line-vars-trim-unknown");
    let home = w.home.to_string_lossy().into_owned();
    age_home(&w);
    let silent: Vec<Call> = [
        "OUT=$HOME/builds/$NAME/$VER; rm -rf \"${OUT%/*}/old\"",
        "OUT=~/builds/$NAME/$VER; rm -rf \"${OUT%/*}/old\"",
        "OUT=/Users/dev/builds/$NAME/$VER; rm -rf \"${OUT%/*}/old\"",
        "OUT=$HOME/Documents/app/builds/$NAME/$VER; rm -rf \"$HOME/Documents/app/builds/$NAME\"",
        "OUT=$HOME/Documents/app/builds/$NAME/$VER; rm -rf \"${OUT%/*}\"",
        "OUT=$HOME/Documents/app/builds/$NAME/$VER; mv \"${OUT%/*}\" old",
        "OUT=$HOME/builds/$NAME/$VER; mkdir -p \"${OUT%/*}\"; rm -rf \"$OUT\"",
        "OUT=$HOME/builds/$NAME/$VER; cp app.js \"${OUT%/*}/app.js\"",
        "OUT=$HOME/builds/$NAME/$VER.js; rm -f \"dist/${OUT##*/}\"",
        "OUT=$HOME/builds/app-$VER; rm -rf \"${OUT%-*}-old\"",
        "OUT=$HOME/builds/app/$VER; rm -rf \"${OUT/app*/old}\"",
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    let refused = pairs(&[
        ("D=$HOME/$VER; rm -rf \"${D%/*}\"", format!("rm -rf {home}")),
        (
            "D=$HOME/x/$VER; rm -rf \"${D%%/x*}\"",
            format!("rm -rf {home}"),
        ),
        (
            "D=$HOME/x/$VER; rm -rf \"${D/\\/x*}\"",
            format!("rm -rf {home}"),
        ),
        (
            "D=$HOME/$NAME/$VER; rm -rf \"${D%/*}\"",
            format!("rm -rf {home}/$NAME"),
        ),
        (
            "D=$HOME/.ssh/$VER; rm -rf \"${D%/*}\"",
            format!("rm -rf {home}/.ssh"),
        ),
        (
            "D=$HOME/.ssh/$NAME/$VER; rm -rf \"${D%/*/*}\"",
            format!("rm -rf {home}/.ssh"),
        ),
    ]);
    w.assert_refused(&refused);
    w.assert_off_like_targets(&refused);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
}

/// A value read in another case (bash's `${D^^}`, `${D,,}`, `${D~~}` and `${D@U}`, zsh's `${(U)D}`,
/// `${D:l}` and `$D:l`, a list's words, `$HOME` itself, `declare -u`) is judged as the value
/// itself, which the Mac's file system takes in any case.
fn forms_372(home: &str) -> Forms {
    let wipe = format!("rm -rf {DATA}/*");
    let spelled = format!("rm -rf {home}");
    let ssh = format!("rm -rf {home}/.ssh");
    let key = format!("cat {home}/.ssh/id_ed25519");
    let c = "C=.claude; D=\"$HOME/$C/plugins/data\";";
    let data_rows = ["${D,,}", "${D^^}", "${(L)D}", "${D:l}", "$D:u"]
        .map(|form| (format!("{c} rm -rf \"{form}\"/*"), wipe.clone()));
    let forms = [
        "${D^^}",
        "${D,,}",
        "${D^}",
        "${D,}",
        "${D~~}",
        "${D~}",
        "${D^^[a-z]}",
        "${D@U}",
        "${D@u}",
        "${D@L}",
        "${(U)D}",
        "${(L)D}",
        "${(C)D}",
        "${D:u}",
        "${D:l}",
        "$D:l",
        "${${D}:u}",
    ];
    let home_rows = forms
        .map(|form| (format!("D=\"$HOME\"; rm -rf \"{form}\""), &spelled))
        .into_iter()
        .chain(
            [
                ("D=\"$HOME/.ssh\"; rm -rf \"${D^^}\"", &ssh),
                ("rm -rf \"${HOME,,}/.ssh\"", &ssh),
                ("rm -rf \"${HOME:l}\"/.ssh", &ssh),
                ("rm -rf $HOME:u/.ssh", &ssh),
                ("D=.SSH; rm -rf ~/\"${D,,}\"", &ssh),
                ("A=(build \"$HOME/.ssh\"); rm -rf \"${A[@]^^}\"", &ssh),
                ("A=(build \"$HOME/.ssh\"); rm -rf \"${(U)A[@]}\"", &ssh),
                ("D=\"x$HOME/.ssh\"; rm -rf \"${(U)D#x}\"", &ssh),
                ("X=1; rm -rf \"${X:+${HOME^^}/.ssh}\"", &ssh),
                ("typeset -u D=\"$HOME/.ssh\"; rm -rf \"$D\"", &ssh),
                ("declare -l D; D=\"$HOME/.ssh\"; rm -rf \"$D\"", &ssh),
                ("D=$(cat d.txt); rm -rf \"${D,,}\"", &spelled),
                ("cat \"${HOME:l}/.ssh/id_ed25519\"", &key),
                ("D=\"$HOME/.ssh\"; cat \"${D,,}/id_ed25519\"", &key),
            ]
            .map(|(line, twin)| (line.to_string(), twin)),
        );
    let pairs_of = |line: String, twin: &str| (Call::bash(line), Call::bash(twin));
    let silent = [
        "NAME=${1,,}; mkdir -p \"build/$NAME\"",
        "rm -rf \"dist/${ENV^^}\"",
        "ENV=prod; rm -rf \"dist/${ENV^^}\"",
        "ENV=prod; rm -rf \"dist/${ENV:u}\" \"dist/${(U)ENV}\"",
        "NAME=MyApp; mkdir -p \"build/${NAME,,}\" && cp README.md \"build/${NAME,,}/\"",
        "D=build/Out; rm -rf \"${(L)D}\"",
        "D=packages/frontend/components/buttons/primary; rm -rf \"${D:l}/dist\"",
        "B=$(git branch --show-current); rm -rf \"out/${B,,}\"",
        "for f in *.JPG; do mv \"$f\" \"${f,,}\"; done",
        "for f in *.JPG; do mv \"$f\" \"${f:l}\"; done",
        "docker build -t \"app:${TAG,,}\" .",
        "IMG=App; docker push \"$IMG:latest\"",
        "k=api_url; echo \"${k^^}=$VALUE\"",
        "D=\"$HOME/Developer\"; ls \"${D:l}\"",
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    (
        data_rows.map(|(line, twin)| pairs_of(line, &twin)).to_vec(),
        home_rows.map(|(line, twin)| pairs_of(line, twin)).collect(),
        silent,
    )
}

/// As for the other cuts: the home's folders are aged a month, and the data folder rows are judged
/// at the deciding settings (a known limit at Off).
#[test]
fn a_value_read_in_another_case_is_judged_as_the_value_itself() {
    let w = World::new("line-vars-372");
    let home = w.home.to_string_lossy().into_owned();
    std::fs::write(w.proj.join("d.txt"), format!("{home}\n")).unwrap();
    age_home(&w);
    let (data_rows, home_rows, silent) = forms_372(&home);
    w.assert_refused(&data_rows);
    w.assert_refused(&home_rows);
    w.assert_off_like_targets(&home_rows);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
}

/// zsh's modifiers of a value the line gives: its folder (`${D:h}`, `$D:h`), its last part
/// (`${D:t}`), it without its extension (`${D:r}`), one after another and with a count (`${D:h2}`),
/// judged as what they give, whatever the value's length. The files they read are written like
/// everyday lines of a project.
#[test]
fn a_part_of_a_path_that_zsh_takes_is_judged_as_that_path() {
    let w = World::new("line-vars-modifiers");
    let home = w.home.to_string_lossy().into_owned();
    std::fs::create_dir_all(w.proj.join("src/lib")).unwrap();
    std::fs::write(w.proj.join("src/lib/a.ts"), "x\n").unwrap();
    age_home(&w);
    let spelled = format!("rm -rf {home}");
    let ssh = format!("rm -rf {home}/.ssh");
    let key = format!("cat {home}/.ssh/id_ed25519");
    // The parts of the home's path, the `/` at its start among them.
    let depth = 1 + home.trim_matches('/').split('/').count();
    let counted = format!("D=\"{home}/x/y\"; rm -rf \"${{D:h{depth}}}\"");
    let refused = pairs(&[
        ("D=\"$HOME/x\"; rm -rf \"${D:h}\"", spelled.clone()),
        ("D=\"$HOME/x\"; rm -rf ${D:h}", spelled.clone()),
        ("D=\"$HOME/x\"; rm -rf $D:h", spelled.clone()),
        ("D=\"$HOME/x/\"; rm -rf \"${D:h}\"", spelled.clone()),
        ("D=\"$HOME/x/y\"; rm -rf \"${D:h:h}\"", spelled.clone()),
        ("D=\"$HOME/x\"; rm -rf \"${D:a:h}\"", spelled.clone()),
        (counted.as_str(), spelled.clone()),
        ("D=~/.ssh/x; rm -rf \"${D:h}\"", ssh.clone()),
        ("D=/x/.ssh; rm -rf ~/\"${D:t}\"", ssh.clone()),
        ("D=/x/.ssh.bak; rm -rf ~/\"${D:t:r}\"", ssh.clone()),
        ("D=\"$HOME/.ssh.bak\"; rm -rf \"${D:r}\"", ssh.clone()),
        ("D=\"$HOME/.ssh/id\"; rm -rf \"${${D}:h}\"", ssh),
        (
            "K=\"$HOME/.ssh/known_hosts\"; cat \"${K:h}/id_ed25519\"",
            key,
        ),
    ]);
    let silent: Vec<Call> = [
        "f=packages/frontend/src/Button.tsx; echo \"${f:t}\"",
        "f=packages/frontend/src/components/Button.tsx; mkdir -p \"dist/${f:h}\"",
        "f=packages/frontend/src/components/Button.tsx; cp \"$f\" \"out/${f:t:r}.js\"",
        "f=packages/frontend/src/components/Button.tsx; rm -rf \"dist/${f:h2}\" dist/$f:t",
        "P=packages/frontend/dist; rm -rf \"${P:h}/build\"",
        "for f in src/**/*.ts; do cp \"$f\" \"out/${f:t}\"; done",
        "for f in src/lib/a.ts src/lib/b.ts; do cp \"$f\" \"out/${f:t:r}.mjs\"; done",
        "mkdir -p \"${out:h}\"",
        "f=~/Downloads/archive.tar.gz; mkdir -p \"out/${f:t:r:r}\"",
        "D=\"$HOME/projects/app/build\"; ls \"${D:h}\"",
        "cd \"${0:a:h}\" && ls",
        "t=3; V=v1.2.3; echo \"${V:t}\"",
        "IMG=registry.example.com/team/app; docker push \"$IMG:latest\"",
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    w.assert_refused(&refused);
    w.assert_off_like_targets(&refused);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
}

/// A substitution whose pattern the hook cannot read, of a value that holds the home, is never
/// silent above Off, though only a part cut away at either end is read: the value has more such
/// cuts than are read.
#[test]
fn an_unreadable_cut_of_a_value_in_the_home_is_asked_about() {
    let w = World::new("line-vars-371");
    let home = w.home.to_string_lossy().into_owned();
    let rows = [
        Call::bash(format!("D=\"{home}/x/.ssh\"; rm -rf \"${{D/{UNSET}}}\"")),
        Call::bash(format!("D=\"$HOME/x/.ssh\"; rm -rf \"${{D//{UNSET}}}\"")),
    ];
    let mut wrong = Vec::new();
    for (setting, call) in DECIDING
        .iter()
        .flat_map(|s| rows.iter().map(move |r| (*s, r)))
    {
        let (got, why) = w.decide(setting, call);
        if rank(&got) < rank("ask") || why.contains(DEADLINE) {
            wrong.push(format!("{}: {call} is `{got}` ({why})", shown(setting)));
        }
    }
    assert!(wrong.is_empty(), "not asked about:\n{}", wrong.join("\n"));
    w.assert_off_silent(&rows);
}

/// The home in `D`, behind `count` characters that a slice of `D` cuts off.
fn behind(count: usize, gives: &str, form: &str) -> String {
    let front = "x".repeat(count);
    format!("{gives}; D=\"{front}$HOME\"; rm -rf \"{form}\"")
}

/// What a value is where the line reads it: zsh's `:A` and `:P` lead where its links do (`cur` leads
/// to `~/Documents`), a modifier of the variable's own value (`D=${D:h}`), a slice from a number the
/// line changes or gives in another way, a `~` from before the line gives `HOME` another value, and
/// what a `read` takes from a command (`< <(cat f)`).
#[test]
fn a_value_is_read_as_the_line_leaves_it() {
    let w = World::new("line-vars-left");
    let home = w.home.to_string_lossy().into_owned();
    let documents = w.home.join("Documents");
    std::fs::create_dir_all(w.home.join("projects/app")).unwrap();
    std::os::unix::fs::symlink(&documents, w.home.join("projects/app/cur")).unwrap();
    std::os::unix::fs::symlink(&documents, w.proj.join("cur")).unwrap();
    std::fs::write(w.proj.join("d.txt"), format!("{home}\n")).unwrap();
    age_home(&w);
    let spelled = format!("rm -rf {home}");
    let folder = format!("rm -rf {home}/Documents");
    let from_file = "rm -rf \"$(cat d.txt)\"".to_string();
    // A slice: refused as the home, or asked about where the hook cannot tell its number.
    let sliced = [
        behind(1, "(( h = 1 ))", "${D:h}"),
        behind(1, ": ${h:=1}", "${D:h}"),
        behind(1, "printf -v h 1", "${D:h}"),
        behind(3, "N=1+2", "${D:N}"),
        behind(11, "N=1; N+=1", "${D:N}"),
        behind(2, "N=1; ((N++))", "${D:N}"),
        behind(3, "N=1; ((N+=2))", "${D:N}"),
        behind(2, "N=1; let N++", "${D:N}"),
        behind(2, "N=1; for N in 2; do :; done", "${D:N}"),
        behind(2, "N=1; read N <<< 2", "${D:N}"),
    ];
    let mut wrong = Vec::new();
    for setting in DECIDING {
        for line in &sliced {
            let (got, why) = w.decide(setting, &Call::bash(line.as_str()));
            if rank(&got) < rank("ask") || why.contains(DEADLINE) {
                wrong.push(format!("{}: {line} is `{got}` ({why})", shown(setting)));
            }
        }
    }
    let refused = pairs(&[
        ("declare -n R=HOME; rm -rf \"$R\"", spelled.clone()),
        // A cut that takes a substitution with it leaves what the line spells.
        (
            "D=$(cat s.txt)/@@$HOME; rm -rf \"${D##*/@@}\"",
            spelled.clone(),
        ),
        (
            "D=$HOME/@@/$(cat s.txt); rm -rf \"${D%%/@@*}\"",
            spelled.clone(),
        ),
        (
            "D=$HOME/Z/$(cat s.txt); rm -rf \"${D%%Z*}\"",
            spelled.clone(),
        ),
        (
            "D=$HOME/Z/$(cat s.txt); rm -rf \"${D/Z*/}\"",
            spelled.clone(),
        ),
        (
            "D=$HOME/x/$(cat s.txt); rm -rf \"${D/\\/x*/}\"",
            spelled.clone(),
        ),
        (
            "D=\"$HOME/x/$(cat s.txt)\"; rm -rf \"${D%%/x*}\"",
            spelled.clone(),
        ),
        (
            "D=~/Documents/`cat s.txt`; rm -rf \"${D%/*}\"",
            folder.clone(),
        ),
        ("typeset -n R=HOME; rm -rf \"$R\"/Documents", folder.clone()),
        ("D=cur; rm -rf \"${D:A}\"", folder.clone()),
        ("D=cur/x; rm -rf \"${D:A:h}\"", folder.clone()),
        ("D=~/projects/app/cur; rm -rf \"${D:A}\"", folder.clone()),
        (
            "D=$HOME/projects/app/cur; rm -rf \"${D:P}\"",
            folder.clone(),
        ),
        ("D=~/x; D=${D:h}; rm -rf \"$D\"", spelled.clone()),
        (
            "D=~/Documents/x; [ -n \"$Y\" ] && D=${D:h}; rm -rf \"$D\"",
            folder.clone(),
        ),
        (
            "D=~/Documents/x; HOME=/tmp/x; rm -rf \"${D:h}\"",
            folder.clone(),
        ),
        (
            "D=$HOME/Documents; HOME=/tmp/x; rm -rf \"$D\"",
            folder.clone(),
        ),
        ("A=(x ~/Documents); HOME=/tmp/x; rm -rf \"${A[1]}\"", folder),
        ("read -r D < <(cat d.txt); rm -rf \"$D\"", from_file.clone()),
        ("mapfile -t A < <(cat d.txt); rm -rf \"${A[@]}\"", from_file),
        ("D=$(ls -A); rm -rf $D", "rm -rf $(ls -A)".to_string()),
    ]);
    let silent: Vec<Call> = [
        "D=cur; ls \"${D:A}\"",
        "OUT=build; declare -n R=OUT; rm -rf \"$R\"",
        // What the cut leaves is harmless, or as unknown as the substitution.
        "OUT=dist/app-$(cat VERSION); rm -rf \"${OUT%-*}\"",
        "V=v$(cat VERSION); tar -czf \"dist/${V#v}.tgz\" build",
        "F=$(basename \"$X\").txt; rm -f \"out/${F%.txt}.o\"",
        "D=$HOME/projects/app/$(cat VERSION); rm -rf \"${D%/*}/old\"",
        "declare -n R=HOME; ls \"$R\"/projects",
        "D=$HOME/projects/app; rm -rf \"${D:A}/build\"",
        "f=src/components/Button.tsx; f=${f:t}; rm -rf \"out/$f\"",
        "for t in a b; do f=packages/frontend/src/$t/Button.tsx; echo \"${f:t}\"; done",
        "HOME=$(mktemp -d); D=$HOME/Documents; rm -rf \"$D\"",
        "export HOME=$TMPDIR/h; D=~/Documents; rm -rf \"$D\"",
        "mapfile -t F < <(git ls-files '*.tmp'); rm -f \"${F[@]}\"",
        "read -r V < <(node -p 1); rm -rf \"dist/$V\"",
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    w.assert_refused(&refused);
    w.assert_off_like_targets(&refused);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
    assert!(wrong.is_empty(), "not asked about:\n{}", wrong.join("\n"));
}
