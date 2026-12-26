//! A name that `read` takes from a file the line names (`while read -r d; do …; done < names.txt`) is one
//! below the folder the line is in: what the line does there is as silent as for a name nothing sets.
//! Where the hook can read the file its lines say which names they are, and one that leads elsewhere (a
//! path from the root or the home, a `..`, a dot name, a link) is judged as before. A delete of all of
//! such a folder keeps its verdict. Owner: unknowns.rs's `LineNames`, cds.rs's `folder_read`.

#![cfg(all(unix, feature = "test-hooks"))]

mod common;
mod linkworld;

use linkworld::{Call, World, DEADLINE, DECIDING, OFF};

/// Ways a line reads folder names from a file: what stands around the command, and the folder it is given.
const LOOPS: &[(&str, &str)] = &[
    (
        "while read -r d; do (cd \"$d\" && {}); done < data/names.txt",
        ".",
    ),
    (
        "while IFS= read -r d; do (cd $d && {}); done < data/names.txt",
        ".",
    ),
    (
        "while read -r d; do cd \"$d\"; {}; cd ..; done < data/names.txt",
        ".",
    ),
    ("while read -r d; do {}; done < data/names.txt", "\"$d\""),
    (
        "while IFS= read -r d || [ -n \"$d\" ]; do {}; done < data/names.txt",
        "\"$d\"",
    ),
    ("while read -r d _; do {}; done < data/names.txt", "\"$d\""),
    (
        "cat data/names.txt | while read -r d; do (cd \"$d\" && {}); done",
        ".",
    ),
    (
        "cat data/names.txt | sort -u | while read -r d; do {}; done",
        "\"$d\"",
    ),
    (
        "grep -v '^#' data/names.txt | while read -r d; do {}; done",
        "\"$d\"",
    ),
    (
        "mapfile -t A < data/names.txt; for d in \"${A[@]}\"; do {}; done",
        "\"$d\"",
    ),
    ("read -r d < data/names.txt; cd \"$d\" && {}", "."),
    (
        "while read -r d <&3; do {}; done 3< data/names.txt",
        "\"$d\"",
    ),
    (
        "cd data && while read -r d; do {}; done < names.txt",
        "\"../$d\"",
    ),
];

/// What a line does in a folder, `<>`, or with it.
const STEPS: &[&str] = &[
    "grep -rn TODO <>",
    "rg -n TODO <>",
    "find <> -name '*.json' -exec jq . {} +",
    "find <> -type f -exec cat {} +",
    "find <> -name '*.json' | xargs cat",
    "fd -e json . <> -x cat",
    "tar -czf /tmp/app.tgz -C <> .",
    "zip -qr /tmp/app.zip <>",
    "cp -r <> /tmp/app-copy",
    "rsync -a --delete <>/ site/public/",
    "docker run --rm -v <>:/w -w /w node:20 npm test",
    "jq . <>/*.json",
    "git -C <> pull",
    "rm -rf <>/dist",
];

/// The world, with `data/names.txt` naming two folders of the project, and `lists/NAME` for each of
/// `lists`, the home in place of `{home}`.
fn world(tag: &str, lists: &[(&str, String)]) -> World {
    let w = World::new(tag);
    let home = w.home.to_string_lossy().into_owned();
    for (path, text) in [
        ("data/names.txt", "app\nsite\n"),
        ("app/package.json", "{}\n"),
        ("site/package.json", "{}\n"),
    ] {
        let path = w.proj.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    std::fs::create_dir_all(w.proj.join("lists")).unwrap();
    for (name, text) in lists {
        std::fs::write(
            w.proj.join("lists").join(name),
            text.replace("{home}", &home),
        )
        .unwrap();
    }
    w
}

/// Each step in each loop, with the same step for a folder that a variable nothing sets names.
fn everyday() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (at, (around, folder)) in LOOPS.iter().enumerate() {
        // Every step in the first loops, a few in the others.
        let few = if at < 4 { 1 } else { 3 };
        for step in STEPS.iter().step_by(few) {
            let line = around.replace("{}", &step.replace("<>", folder));
            let twin = match *folder {
                "." if around.contains("cd $d") => format!("(cd $SAS_NONE && {step})"),
                "." => format!("(cd \"$SAS_NONE\" && {step})"),
                _ => step.to_string(),
            };
            out.push((line, twin.replace("<>", &folder.replace("$d", "$SAS_NONE"))));
        }
    }
    out
}

/// The verdict at each deciding setting and at Off, a letter each: silent, asked or denied.
fn letters(w: &World, line: &str) -> String {
    let call = Call::bash(line);
    let of = |setting: &linkworld::Setting| {
        let (got, why) = w.decide(*setting, &call);
        assert!(!why.contains(DEADLINE), "{line}: {why}");
        match got.as_str() {
            "" => '.',
            "ask" => 'A',
            _ => 'D',
        }
    };
    DECIDING.iter().chain([&OFF]).map(of).collect()
}

/// As silent as for a variable nothing sets, where that is silent.
#[test]
fn a_step_in_a_folder_out_of_a_file_is_silent() {
    let w = guarded_world("read-everyday");
    let mut twins = std::collections::HashMap::new();
    let (mut silent, mut wrong) = (0, Vec::new());
    for (line, twin) in everyday() {
        let twin = twins
            .entry(twin)
            .or_insert_with_key(|twin| letters(&w, twin));
        if *twin != "......" {
            continue;
        }
        silent += 1;
        let got = letters(&w, &line);
        if got != "......" {
            wrong.push(format!("{line}: {got}"));
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    assert!(silent >= 70, "{silent}");
}

/// Each such list is judged as before: refused where the line that spells the folder is.
#[test]
fn a_name_that_leads_elsewhere_is_refused_as_spelled() {
    let w = guarded_world("read-elsewhere");
    let rows = elsewhere(&w.home.to_string_lossy());
    let calls = |line: &String| Call::bash(line.as_str());
    // The container guard asks where it cannot tell the folder.
    let (runs, rows): (Vec<_>, Vec<_>) = rows.iter().partition(|(line, _)| line.contains("docker"));
    let rows: Vec<(Call, Call)> = rows.iter().map(|(a, b)| (calls(a), calls(b))).collect();
    w.assert_refused(&rows);
    let silent = runs
        .iter()
        .filter(|(line, _)| letters(&w, line)[..5].contains('.'));
    let silent: Vec<&str> = silent.map(|(line, _)| line.as_str()).collect();
    assert!(silent.is_empty(), "\n{}", silent.join("\n"));
}

/// The refusal says where the empty name comes from, and the form that stops there.
#[test]
fn the_refusal_names_the_read_and_the_form_that_stops() {
    let w = guarded_world("read-reason");
    for step in ["rm -rf \"$d\"/*", "mv \"$d\"/* /tmp/x/"] {
        let line = format!("while read -r d; do {step}; done < data/names.txt");
        let (got, why) = w.decide(DECIDING[0], &Call::bash(line.as_str()));
        assert_eq!(got, "deny", "{line}");
        let says = [
            "with an empty line read into `$d` that is `/*`",
            "write `${d:?",
        ];
        // The test world keeps the start of a reason: a move's is longer.
        let says = &says[..if step.starts_with("rm") { 2 } else { 1 }];
        assert!(says.iter().all(|part| why.contains(part)), "{line}: {why}");
        assert!(!why.contains("substitution"), "{line}: {why}");
    }
}

/// What a delete, a move or a lock of all that a list names gets does not change with the list.
#[test]
fn a_delete_of_all_of_such_a_folder_keeps_its_verdict() {
    let w = guarded_world("read-deletes");
    let mut wrong = Vec::new();
    for (line, want) in deletes() {
        let got = letters(&w, &line);
        if got != want {
            wrong.push(format!("{line}: {got}, not {want}"));
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

fn guarded_world(tag: &str) -> World {
    let plain = |count: usize| {
        (0..count)
            .map(|i| format!("packages/some-longer-name-{i}\n"))
            .collect::<String>()
    };
    let w = world(
        tag,
        &[
            ("ssh", "{home}/.ssh\n".into()),
            ("tilde", "~/.ssh\n".into()),
            ("home", "app\n{home}\n".into()),
            (
                "up",
                "app\n../../../../../../../../../../../../{home}/.ssh\n".into(),
            ),
            ("dot", ".ssh\n".into()),
            ("documents", "Documents\n".into()),
            ("word", "ssh\n".into()),
            ("link", "cur\n".into()),
            ("columns", "app {home}/.ssh\n".into()),
            ("commas", "app,{home}/.ssh\n".into()),
            ("many", format!("{}{{home}}/.ssh\n", plain(60))),
            ("big", format!("{}{{home}}/.ssh\n", plain(4000))),
            ("escaped", "\\{home}/.ssh\n".into()),
        ],
    );
    std::fs::write(
        w.proj.join("lists/binary"),
        [
            b"\xff\xfe\n".as_slice(),
            w.home.join(".ssh").to_string_lossy().as_bytes(),
            b"\n",
        ]
        .concat(),
    )
    .unwrap();
    std::os::unix::fs::symlink(w.home.join(".ssh"), w.proj.join("cur")).unwrap();
    w
}

/// Lines whose list leads elsewhere, each with the line that spells the folder.
fn elsewhere(home: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let ssh = format!("cd {home}/.ssh && grep -rn x .");
    let direct = format!("find {home}/.ssh -type f -exec cat {{}} +");
    for list in ["ssh", "tilde", "up", "link", "many", "big", "binary"] {
        out.push((
            format!("while read -r d; do (cd \"$d\" && grep -rn x .); done < lists/{list}"),
            ssh.clone(),
        ));
        out.push((
            format!(
                "while read -r d; do find \"$d\" -type f -exec cat {{}} +; done < lists/{list}"
            ),
            direct.clone(),
        ));
        out.push((
            format!(
                "cat lists/{list} | while read -r d; do (cd \"$d\" && tar -czf /tmp/a.tgz .); done"
            ),
            format!("cd {home}/.ssh && tar -czf /tmp/a.tgz ."),
        ));
    }
    out.push((
        "while read -r d; do (cd \"$d\" && grep -rn x .); done < lists/home".into(),
        format!("cd {home} && grep -rn x ."),
    ));
    out.push((
        "cd ~ && while read -r d; do (cd \"$d\" && grep -rn x .); done < \"$OLDPWD\"/lists/dot"
            .into(),
        ssh.clone(),
    ));
    out.push((
        format!(
            "cd {home} && while read -r d; do (cd \"$d\" && grep -rn x .); done < {home}/proj-dot"
        ),
        ssh.clone(),
    ));
    out.push((
        "while read -r a d; do (cd \"$d\" && grep -rn x .); done < lists/columns".into(),
        ssh.clone(),
    ));
    out.push((
        "while IFS=, read -r a d; do (cd \"$d\" && grep -rn x .); done < lists/commas".into(),
        ssh.clone(),
    ));
    out.push((
        "while read d; do (cd \"$d\" && grep -rn x .); done < lists/escaped".into(),
        ssh.clone(),
    ));
    for list in ["big", "binary", "link", "many"] {
        out.push((
            format!("while read -r d; do (cd \"$d\" && docker run --rm -v .:/k alpine true); done < lists/{list}"),
            format!("cd {home}/.ssh && docker run --rm -v .:/k alpine true"),
        ));
    }
    // A store's file that a loop reads, from where the line may be when it opens it.
    for line in [
        "cd ~/.aws && while read -r l; do echo \"$l\"; done < credentials",
        "while :; do while read -r l; do echo \"$l\"; done < credentials; cd ~/.aws; done",
        "f() { while read -r l; do echo \"$l\"; done < credentials; }; cd ~/.aws; f",
        "while read -r d; do (cd ~/.aws && cat < credentials); done < credentials",
    ] {
        out.push((line.to_string(), "cat ~/.aws/credentials".to_string()));
    }
    // Which file the `read` takes its names from.
    for line in [
        "while read -r d < lists/ssh; do (cd \"$d\" && grep -rn x .); break; done < data/names.txt",
        "while read -r d; do (cd \"$d\" && grep -rn x .); done < lists/ssh 3< data/names.txt",
        "while read -r d; do (cd \"$d\" && grep -rn x .); done 3< data/names.txt < lists/ssh",
        "while read -r d <&3; do (cd \"$d\" && grep -rn x .); done 3< lists/ssh < data/names.txt",
        "while read -r -u 3 d; do (cd \"$d\" && grep -rn x .); done 3< lists/ssh < data/names.txt",
        "cat data/names.txt | while read -r d; do (cd \"$d\" && grep -rn x .); done < lists/ssh",
        "while read -r x; do while read -r d; do (cd \"$d\" && grep -rn x .); done < lists/ssh; done < data/names.txt",
        "while read -r d; do (cd \"$d\" && grep -rn x .); done < data/names.txt; read -r d < lists/ssh; (cd \"$d\" && grep -rn x .)",
        // A list the line makes.
        "echo ~/.ssh > l; while read -r d; do (cd \"$d\" && grep -rn x .); done < l",
        "cp lists/ssh l; while read -r d; do (cd \"$d\" && grep -rn x .); done < l",
        "cp lists/ssh data/names.txt; while read -r d; do (cd \"$d\" && grep -rn x .); done < data/names.txt",
        "head -1 lists/ssh > l; while read -r d; do (cd \"$d\" && grep -rn x .); done < l",
        "sed -n 1p lists/ssh | tee l; while read -r d; do (cd \"$d\" && grep -rn x .); done < l",
        "ln -s ~/.ssh app2; echo app2 > l; while read -r d; do (cd \"$d\" && grep -rn x .); done < l",
        "ln -sfn ~/.ssh site; while read -r d; do (cd \"$d\" && grep -rn x .); done < data/names.txt",
        "while read -r d; do d=~/.ssh; (cd \"$d\" && grep -rn x .); done < data/names.txt",
        "while read -r d; do (cd \"$d\" && grep -rn x .); done <<< ~/.ssh",
        "while read -r d; do (cd ~/.\"$d\" && grep -rn x .); done < lists/word",
    ] {
        out.push((line.to_string(), ssh.clone()));
        let mount = |line: &str| line.replace("grep -rn x .", "docker run --rm -v .:/k alpine true");
        out.push((mount(line), mount(&ssh)));
    }
    out
}

/// Deletes, moves and locks of what a list names, each with its verdict.
fn deletes() -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    for (step, verdict) in [
        ("rm -rf \"$d\"", "DDDDD."),
        ("rm -rf \"$d\"/*", "DDDDD."),
        ("rm -rf \"$d\"/dist", "......"),
        ("mv \"$d\" /tmp/x", "DDDDD."),
        ("chmod -R 000 \"$d\"", "DDDDD."),
    ] {
        out.push((format!("read -r d < data/names.txt; {step}"), verdict));
    }
    for list in ["data/names.txt", "lists/ssh"] {
        // What a part of its folders loses is silent for plain names.
        let part = match list {
            "lists/ssh" => "DDDDDD",
            _ => "......",
        };
        // The form the refusal recommends: an empty name stops the command.
        let stops = match list {
            "lists/ssh" => "DDDDD.",
            _ => "......",
        };
        for (step, verdict) in [
            ("rm -rf \"$d\"", "......"),
            ("rm -rf $d", "......"),
            ("rm -rf \"$d\"/*", "DDDDD."),
            ("rm -rf \"${d:?}\"/*", stops),
            ("rm -rf \"$d\"/dist", "......"),
            ("(cd \"$d\" && rm -rf *)", "DDDDD."),
            ("(cd \"$d\" && rm -rf dist)", "......"),
            ("find \"$d\" -delete", "......"),
            ("find \"$d\" -name '*.log' -delete", "......"),
            ("find \"$d\" -name '*.json' -delete", part),
            ("(cd \"$d\" && find . -delete)", "DDDDD."),
            ("(cd \"$d\" && git clean -fdx)", "ADDDD."),
            ("mv \"$d\" /tmp/x", "......"),
            ("rm -rf \"$d\"/", "......"),
            ("rm -rf \"$d\"/.", "......"),
            ("rm -rf \"$d\"/.*", "DDDDD."),
            ("rm -rf \"${d}\"/*", "DDDDD."),
            ("rm -rf ./\"$d\"", "DDDDD."),
            ("rm -rf ./\"$d\"/*", "DDDDD."),
            ("rm -rf ~/\"$d\"", "DDDDD."),
            ("rm -rf ~/\"$d\"/*", "DDDDD."),
            ("find \"$d\"/ -delete", "......"),
            ("find \"$d\"/* -delete", "DDDDD."),
            ("mv \"$d\"/* /tmp/x/", "DDDDD."),
            ("mv ~/\"$d\" /tmp/x", "DDDDD."),
            ("chmod -R 000 \"$d\"", "......"),
            ("chmod -R 000 \"$d\"/*", "DDDDD."),
            ("chmod -R 000 ~/\"$d\"", "DDDDD."),
            ("chmod -R u+w \"$d\"/*", "......"),
            ("rsync -a --delete empty/ \"$d\"/", "......"),
        ] {
            out.push((
                format!("while read -r d; do {step}; done < {list}"),
                verdict,
            ));
        }
    }
    out
}
