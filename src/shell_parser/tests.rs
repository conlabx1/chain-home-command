use super::*;
use crate::{config::RegisteredProject, test_support::TempDir};

fn inspect(script: &str, base: &Path) -> ShellCommandInspection {
    let mut cfg = ChainHomeConfig {
        exempt_paths: vec![],
        ..Default::default()
    };
    cfg.registered_projects.insert(
        "sample".into(),
        RegisteredProject {
            paths: vec![base.to_string_lossy().into_owned()],
            ..Default::default()
        },
    );
    inspect_shell_command(script, base, &cfg)
}

#[test]
fn quoting_assignments_redirects_and_workdirs() {
    let tmp = TempDir::new();
    let r = inspect(
        r#"OUT="one two"; cd sub && printf x >> "${OUT}" 2>/dev/null; echo ok >|a; echo x 1>b &>c; tee 'd e' f\ g; echo x >'$OUT' 2>&1"#,
        &tmp.0,
    );
    let expected = ["one two", "a", "b", "c", "d e", "f g", "$OUT"]
        .map(|p| resolve_path(&format!("sub/{p}"), Some(&tmp.0)));
    assert_eq!(r.shell_write_targets, expected);
}

#[test]
fn substitutions_temp_templates_heredocs_and_nested_shells() {
    let tmp = TempDir::new();
    let cmd="OUT=$(mktemp -p \"$TMPDIR\" work.XXXXXX); echo x > \"$OUT\"\npython3 - <<-'PY'\n\tif a > b: pass\n\tPY\npython <<EOF\nopen('file','wb')\nEOF\nsh -c 'eval \"cargo test\"'\necho `tee other`\ncat <<< 'x > y'";
    let r = inspect(cmd, &tmp.0);
    assert_eq!(
        r.shell_write_targets,
        [
            resolve_path("work.XXXXXX", Some(&std::env::temp_dir())),
            resolve_path("file", Some(&tmp.0)),
            resolve_path("other", Some(&tmp.0))
        ]
    );
    assert!(r.has_test_command);
}

#[test]
fn wrappers_raw_queries_and_call_hints() {
    let tmp = TempDir::new();
    for prefix in [
        "env KEY=value nohup",
        "exec command",
        "time sudo -u user",
        "caffeinate -i nice -n 3",
        "gtimeout -k 2 10",
        "timeout 5",
        "xargs -n 1",
    ] {
        assert!(
            inspect(&format!("{prefix} codex exec task"), &tmp.0).raw_worker_blocked,
            "{prefix}"
        );
    }
    for args in [
        "--version",
        "-v",
        "-V",
        "--help",
        "-h",
        "login status",
        "auth status",
        "plugin list",
        "plugins list",
        "mcp list",
    ] {
        assert!(
            !inspect(&format!("claude {args}"), &tmp.0).raw_worker_blocked,
            "{args}"
        );
    }
    let r=inspect("chain-home run --help; run-worker.sh --selftest; chain-home-guard run --mode write --workdir sub; orca orchestration worker-start --workdir other; orch-guard static-audit; git -C sub status",&tmp.0);
    assert_eq!(r.detected_worker_calls.len(), 2);
    assert_eq!(
        r.detected_worker_calls[0].workdir,
        resolve_path("sub", Some(&tmp.0))
    );
    assert_eq!(r.detected_worker_calls[0].mode, "write");
    assert!(
        r.has_orca_worker_start
            && r.has_run_worker_wrapper
            && r.has_static_audit_command
            && r.has_git_diff_or_status
    );
    assert!(!inspect("chain-home run --self-test", &tmp.0).has_run_worker_wrapper);
}

#[test]
fn bundled_env_unset_cannot_hide_a_protected_deletion() {
    let tmp = TempDir::new();
    let target = tmp.0.join("protected");
    let cfg = ChainHomeConfig {
        exempt_paths: vec![],
        protected_paths: vec![crate::config::ProtectedPathConfig {
            path: target.to_string_lossy().into_owned(),
            allow_exceptions: vec![],
        }],
        ..Default::default()
    };
    let command = "env -iu HOME rm -rf protected";
    let result = inspect_shell_command(command, &tmp.0, &cfg);
    assert!(result
        .shell_recursive_delete_targets
        .contains(&resolve_path("protected", Some(&tmp.0))));
    let response = crate::hooks::handle_hook(
        crate::hooks::HookEvent::PreToolUse,
        crate::hooks::Host::Claude,
        &serde_json::json!({
            "cwd": tmp.0,
            "session_id": "bundled-env",
            "tool_name": "Bash",
            "tool_input": {"command": command}
        }),
        &cfg,
        &tmp.0,
    )
    .unwrap();
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny");
}

#[test]
fn wrapper_flags_preserve_deletion_targets() {
    let tmp = TempDir::new();
    let target = resolve_path("x", Some(&tmp.0));
    for script in [
        "env -iu HOME rm -rf x",
        "env -iS 'rm -rf x'",
        "env -iS'rm -rf' x",
        "env -iuSHELL --unset=HOME --split-string='rm -rf' x",
        "timeout -vk 5 10 rm -rf x",
        "gtimeout -vs TERM 10 rm -rf x",
        "sudo --user root rm -rf x",
        "sudo -nu root -ng staff -nh host -np prompt -nC 4 -nR / -nT 2 rm -rf x",
        "sudo --user=root --group=staff --host=host --prompt=p --chroot=/ --command-timeout=2 rm -rf x",
        "sudo --group staff --host host --prompt p --chroot / --command-timeout 2 rm -rf x",
        "doas -nC config -nu root rm -rf x",
        "nice -n5 rm -rf x",
        "nice -vn 5 rm -rf x",
        "caffeinate -it 5 -sw 42 rm -rf x",
        "time -vf fmt -ao out rm -rf x",
        "watch -tn 3 -tq 2 'rm -rf x'",
        "sshpass -vp dummy rm -rf x",
        "sshpass -vf file rm -rf x",
        "sshpass -vd 3 -vP prompt rm -rf x",
        "su -- root -c 'rm -rf x'",
        "su -- root --command 'rm -rf x'",
        "su -- root --command='rm -rf x'",
        "su -- root --session-command 'rm -rf x'",
        "su -- root --session-command='rm -rf x'",
        "env -P /usr/bin -a argv0 rm -rf x",
        "env -iP /usr/bin -ia argv0 rm -rf x",
        "sudo -r sysadm_r -t sysadm_t -U bob rm -rf x",
        "sudo -nr sysadm_r -nt sysadm_t -nU bob rm -rf x",
        "sudo --role sysadm_r --type sysadm_t --close-from 4 --other-user bob rm -rf x",
        "sudo --role=sysadm_r --type=sysadm_t --close-from=4 --other-user=bob rm -rf x",
        "doas -a bsdauth rm -rf x",
        "doas -na bsdauth rm -rf x",
        "rlwrap -c rm -rf x",
        "rlwrap -i -n -o -v rm -rf x",
        "rlwrap -cinov rm -rf x",
    ] {
        let result = inspect(script, &tmp.0);
        assert!(
            result.deletion_signals.iter().any(|s| s.targets.contains(&target)),
            "{script}"
        );
    }

    for (script, expected_out) in [
        ("time -o timing.log echo hi", Some("timing.log")),
        ("time -otiming.log echo hi", Some("timing.log")),
        ("time -ao timing.log echo hi", Some("timing.log")),
        ("time --output timing.log echo hi", Some("timing.log")),
        ("time --output=timing.log echo hi", Some("timing.log")),
        ("time -o /dev/null echo hi", None),
    ] {
        let result = inspect(script, &tmp.0);
        let expected: Vec<_> = expected_out
            .into_iter()
            .map(|p| resolve_path(p, Some(&tmp.0)))
            .collect();
        assert_eq!(result.shell_write_targets, expected, "{script}");
    }
}

#[test]
fn wrapper_chdir_resolves_relative_deletion_targets() {
    let tmp = TempDir::new();
    for (prefix, dir) in [
        ("env -iC /tmp", "/tmp"),
        ("env -iC/tmp", "/tmp"),
        ("env --chdir=/tmp", "/tmp"),
        ("sudo -D /dir", "/dir"),
        ("sudo -nD /dir", "/dir"),
        ("sudo --chdir /dir", "/dir"),
        ("sudo --chdir=/dir", "/dir"),
    ] {
        let result = inspect(&format!("{prefix} rm -rf x"), &tmp.0);
        let target = resolve_path(&format!("{dir}/x"), Some(&tmp.0));
        assert!(result.shell_write_targets.contains(&target), "{prefix}");
    }
}

#[test]
fn write_commands_and_read_only_alternatives() {
    let tmp = TempDir::new();
    let r=inspect("sed -i '' 's/a/b/' a b; perl -pi -e 's/a/b/' c; git -C sub apply change.patch; python -c \"from pathlib import Path; Path('d').write_text('v')\"",&tmp.0);
    assert_eq!(
        r.shell_write_targets,
        ["a", "b", "c", "sub", "d"].map(|p| resolve_path(p, Some(&tmp.0)))
    );
    for s in [
        "git apply --check p",
        "git apply --summary p",
        "git apply --stat p",
        "git apply --numstat p",
        "sed -e 's/a/b/' a",
        "python -c 'print(3 > 2)'",
    ] {
        assert!(inspect(s, &tmp.0).shell_write_targets.is_empty(), "{s}");
    }
}

#[test]
fn successful_shell_exit_only_attests_to_required_checks() {
    let tmp = TempDir::new();
    for script in [
        "cargo test || echo failed",
        "echo ok || cargo test",
        "cargo test | tee log",
        "echo $(cargo test)",
        "cargo test &",
    ] {
        let r = inspect(script, &tmp.0);
        assert!(r.has_test_command, "{script}");
        assert!(r.checks.is_empty(), "{script}");
    }
    assert_eq!(
        inspect("cargo test && git diff && chain-home static-audit;", &tmp.0)
            .checks
            .len(),
        3
    );
}

#[test]
fn powershell_write_cmdlets_report_their_targets() {
    let tmp = TempDir::new();
    for (script, expected) in [
        ("Set-Content out.txt hello", vec!["out.txt"]),
        (
            "Set-Content -Encoding utf8 out.txt \"hello\"",
            vec!["out.txt"],
        ),
        ("set-content -Path:a.txt -Value x", vec!["a.txt"]),
        ("sc b.txt hello", vec!["b.txt"]),
        ("Add-Content -LiteralPath c.txt -Value x", vec!["c.txt"]),
        ("ac d.txt x", vec!["d.txt"]),
        (
            "Get-Content in.txt | Out-File -FilePath=e.txt",
            vec!["e.txt"],
        ),
        ("Out-File", vec!["."]),
        ("Copy-Item src.txt dst.txt", vec!["dst.txt"]),
        ("cpi -Path src.txt dst.txt", vec!["dst.txt"]),
        ("cp src.txt -Destination dst.txt", vec!["dst.txt"]),
        ("cp -Destination:dst.txt -Path src.txt", vec!["dst.txt"]),
        ("mv -Path:a.txt -Destination:b.txt", vec!["a.txt", "b.txt"]),
        ("rm -LiteralPath:a.txt -Force", vec!["a.txt"]),
        ("Copy-Item -Path src.txt", vec!["."]),
        ("Copy-Item src.txt", vec!["."]),
        ("Move-Item old.txt new.txt", vec!["old.txt", "new.txt"]),
        (
            "mi -LiteralPath old.txt -Destination new.txt",
            vec!["old.txt", "new.txt"],
        ),
        ("Move-Item", vec!["."]),
        (
            "Remove-Item -Recurse -Force a.txt b.txt",
            vec!["a.txt", "b.txt"],
        ),
        ("ri -Path a.txt", vec!["a.txt"]),
        ("del a.txt", vec!["a.txt"]),
        ("Remove-Item", vec!["."]),
        ("New-Item -ItemType File -Path f.txt", vec!["f.txt"]),
        ("New-Item -Name g.txt -ItemType File", vec!["g.txt"]),
        ("ni h.txt", vec!["h.txt"]),
        ("New-Item -ItemType Directory", vec!["."]),
    ] {
        let expected: Vec<_> = expected
            .into_iter()
            .map(|p| resolve_path(p, Some(&tmp.0)))
            .collect();
        assert_eq!(
            inspect(script, &tmp.0).shell_write_targets,
            expected,
            "{script}"
        );
    }
    for script in ["Get-Content file.txt", "Write-Output \"hello\""] {
        assert!(
            inspect(script, &tmp.0).shell_write_targets.is_empty(),
            "{script}"
        );
    }
}

#[test]
fn powershell_commands_and_call_operators_are_unwrapped() {
    let tmp = TempDir::new();
    let out = [resolve_path("out.txt", Some(&tmp.0))];
    for script in [
        "pwsh -Command \"Set-Content out.txt hello\"",
        "PowerShell.EXE -NoProfile -c Set-Content out.txt hello",
        "& Set-Content out.txt hello",
        "cd . && & Set-Content out.txt hello",
    ] {
        assert_eq!(inspect(script, &tmp.0).shell_write_targets, out, "{script}");
    }
    for script in [
        "& claude -p task",
        "& codex exec task",
        "& 'C:\\Tools\\Claude.EXE' -p task",
        "CODEX exec task",
        "pwsh -Command \"& codex exec task\"",
    ] {
        let r = inspect(script, &tmp.0);
        assert!(r.raw_worker_blocked, "{script}");
        assert!(
            matches!(r.raw_worker_engine.as_deref(), Some("claude" | "codex")),
            "{script}"
        );
    }
    for script in [
        "& dotnet test",
        "pwsh -Command \"dotnet test\"",
        "powershell -NoProfile -c dotnet test",
    ] {
        let r = inspect(script, &tmp.0);
        assert!(r.has_test_command, "{script}");
        assert_eq!(r.checks.len(), 1, "{script}");
    }
    for script in [
        "cargo test &",
        "cargo test & echo ok",
        "dotnet test; echo ok",
    ] {
        let r = inspect(script, &tmp.0);
        assert!(r.has_test_command, "{script}");
        assert!(r.checks.is_empty(), "{script}");
    }
}

#[test]
fn raw_cli_detection_covers_all_engines_and_compound_prefixes() {
    let tmp = TempDir::new();
    for engine in CLIS {
        for query in [
            "--help",
            "-h",
            "--version",
            "-V",
            "models",
            "auth status",
            "whoami",
        ] {
            let r = inspect(&format!("{engine} {query}"), &tmp.0);
            assert_eq!(r.raw_worker_engine.as_deref(), Some(engine));
            assert!(!r.raw_worker_blocked, "{engine} {query}");
        }
        for script in [
            format!("{{ {engine} exec x; }}"),
            format!("if true; then {engine} exec x; fi"),
            format!("if false; then true; elif {engine} -p x; then true; fi"),
            format!("if false; then true; else ! time {engine} --prompt task; fi"),
            format!("while true; do {engine} task; done"),
            format!("for f in a b; do {engine} -p task; done"),
            format!("case x in x) {engine} -p task ;; esac"),
            format!("(cd sub && {engine} -p task)"),
            format!(
                "pwsh -Command \"& {}.EXE -p task\"",
                engine.to_ascii_uppercase()
            ),
            format!("{engine} --help task"),
        ] {
            assert!(inspect(&script, &tmp.0).raw_worker_blocked, "{script}");
        }
    }
    for script in [
        "agy plugin validate",
        "agy plugin validate .",
        "agy plugin list",
        "agy plugin info name",
        "agy usage",
        "agy usage --json",
        "pwsh -Command \"& AGY.EXE plugin validate .\"",
    ] {
        assert!(!inspect(script, &tmp.0).raw_worker_blocked, "{script}");
    }
    for script in [
        "agy --print prompt",
        "agy plugin install name",
        "agy plugin validate --prompt task",
        "agy usage --json -p task",
        "agy usage --mode=plan",
        "agy usage --prompt task",
        "agy usage --print=task",
        "gemini -p x",
    ] {
        assert!(inspect(script, &tmp.0).raw_worker_blocked, "{script}");
    }
    let mut cfg = ChainHomeConfig {
        exempt_paths: vec![],
        ..Default::default()
    };
    cfg.protected_paths
        .push(crate::config::ProtectedPathConfig {
            path: "private".into(),
            allow_exceptions: vec!["public".into()],
        });
    tmp.git(&["init", "-q"]);
    for engine in CLIS {
        let run = |dir| inspect_shell_command(&format!("cd {dir} && {engine} -p x"), &tmp.0, &cfg);
        assert!(run("private").raw_worker_blocked);
        assert!(!run("private/public").raw_worker_blocked);
    }
}

#[test]
fn compound_writes_and_directory_history_respect_subshell_scope() {
    let tmp = TempDir::new();
    let r = inspect(
        r#"{ echo x > f; }; for f in *; do sed -i "" s/a/b/ "$f"; done"#,
        &tmp.0,
    );
    assert_eq!(
        r.shell_write_targets,
        ["f", "*"].map(|p| resolve_path(p, Some(&tmp.0)))
    );
    let script = r#"echo 1 > "$OLDPWD/before"; (cd /tmp && echo x > "$OLDPWD/src/a"); { cd sub && touch "$OLDPWD/b"; }; cd next && touch "$OLDPWD/c"; cd - && touch d"#;
    assert_eq!(
        inspect(script, &tmp.0).shell_write_targets,
        ["before", "src/a", "b", "sub/c", "sub/d"].map(|p| resolve_path(p, Some(&tmp.0)))
    );
    let group = r#"{ ROOT="$PWD"; cd /tmp && touch "$ROOT/file"; }"#;
    assert_eq!(
        inspect(group, &tmp.0).shell_write_targets,
        [resolve_path("file", Some(&tmp.0))]
    );
}

#[test]
fn file_commands_only_mark_written_operands() {
    let tmp = TempDir::new();
    let cases: &[(&str, &[&str])] = &[
        (
            "touch .no-chain-home .no-legacy-orchestrate src/a",
            &[".no-chain-home", ".no-legacy-orchestrate", "src/a"],
        ),
        (
            "touch --reference from -r file -t 01230000 -d yesterday -- -file",
            &["-file"],
        ),
        ("touch -arref --date=now --reference=other out", &["out"]),
        ("cp -a from dest", &["dest"]),
        ("cp -rt target src/a src/b", &["target"]),
        ("cp --target-directory=target a b", &["target"]),
        ("mv --target-directory dest a b", &["a", "b", "dest"]),
        ("mv -tother a b", &["a", "b", "other"]),
        ("mv -f old new", &["old", "new"]),
        ("rm -rf a b -- -c; unlink d", &["a", "b", "-c", "d"]),
        ("dd if=input of='output file' bs=4", &["output file"]),
        ("dd if=input of=/dev/null", &[]),
        ("patch -p 1 -i update.patch", &["."]),
        ("patch -i changes.diff -d sub -o result", &["sub/result"]),
        ("patch --directory=sub --input=update.patch", &["sub"]),
        ("patch src/file changes.patch", &["src/file"]),
        ("patch --dry-run -i diff", &[]),
        (
            "sed --in-place=.old --expression 's/x/y/' -- -a b",
            &["-a", "b"],
        ),
        ("perl --in-place -pe 's/a/b/' file", &["file"]),
        (
            "sed --in-place 's/a/b/' f; perl --in-place=.bak -pe 's/c/d/' g",
            &["f", "g"],
        ),
    ];
    for &(script, paths) in cases {
        assert_eq!(
            inspect(script, &tmp.0).shell_write_targets,
            paths
                .iter()
                .map(|p| resolve_path(p, Some(&tmp.0)))
                .collect::<Vec<_>>(),
            "{script}"
        );
    }
}

#[test]
fn git_mutations_follow_the_worktree_and_explicit_paths() {
    let tmp = TempDir::new();
    for (cmd, dest) in [
        ("checkout HEAD -- src/a", "src/a"),
        ("checkout -- src/a", "src/a"),
        ("checkout src/a", "src/a"),
        ("checkout -f", "."),
        ("switch topic", "."),
        ("switch --discard-changes branch", "."),
        ("restore -s HEAD -- src/a", "src/a"),
        ("restore -sSOURCE src/a", "src/a"),
        ("restore --staged --worktree src/a", "src/a"),
        ("restore -SW src/a", "src/a"),
        ("reset --hard HEAD", "."),
        ("clean -fdx", "."),
        ("clean -f -eignored dir", "dir"),
        ("clean --force -- src", "src"),
        ("rm -r -- dir", "dir"),
    ] {
        assert_eq!(
            inspect(&format!("git -C sub {cmd}"), &tmp.0).shell_write_targets,
            [resolve_path(&format!("sub/{dest}"), Some(&tmp.0))],
            "{cmd}"
        );
    }
    assert_eq!(
        inspect("git --work-tree=sub mv old new", &tmp.0).shell_write_targets,
        ["sub/old", "sub/new"].map(|p| resolve_path(p, Some(&tmp.0)))
    );
    for cmd in [
        "checkout -b newbranch",
        "checkout -bfeature",
        "checkout -b newbranch main",
        "branch",
        "restore --staged -- f",
        "restore -S f",
        "reset --soft HEAD",
        "clean -nfd",
        "clean -n",
        "rm --dry-run src/a",
    ] {
        assert!(
            inspect(&format!("git {cmd}"), &tmp.0)
                .shell_write_targets
                .is_empty(),
            "{cmd}"
        );
    }
}

#[test]
fn only_checks_after_the_last_mutation_count() {
    let tmp = TempDir::new();
    let checks = "git status && cargo test && chain-home static-audit";
    for cmd in [
        "chain-home run --mode write . p",
        "chain-home run codex write . prompt",
        "orca orchestration worker-start --mode write",
        "run-worker.sh --mode write",
        "echo ok > f",
        "touch f",
        "git reset --hard",
        "echo $(touch f && cargo test)",
        "pwsh -Command \"& Set-Content -Path f -Value x\"",
        "PowerShell.EXE -c cp -Path src -Destination dst",
    ] {
        let script = format!("{checks} && {cmd}");
        assert!(inspect(&script, &tmp.0).checks.is_empty(), "{script}");
    }
    assert!(inspect(&format!("touch f && {checks} && touch f"), &tmp.0)
        .checks
        .is_empty());
    let r = inspect(&format!("{checks} && touch f && ./check"), &tmp.0);
    assert!(matches!(r.checks.as_slice(), [(CheckKind::Test, _)]));
    let r = inspect(
        r#"dotnet test && pwsh -c "Set-Content f x && & .\check.ps1""#,
        &tmp.0,
    );
    assert!(matches!(r.checks.as_slice(), [(CheckKind::Test, _)]));
    assert_eq!(r.shell_write_targets, [resolve_path("f", Some(&tmp.0))]);
    for cmd in [
        "chain-home run --mode readonly",
        "chain-home run --mode write --help",
    ] {
        assert_eq!(
            inspect(&format!("{checks} && {cmd}"), &tmp.0).checks.len(),
            3
        );
    }
}

#[test]
fn help_and_partial_checks_cannot_attest_to_a_full_verification() {
    let tmp = TempDir::new();
    for cmd in [
        "true --self-test",
        "true --selftest",
        "chain-home --self-test",
        "chain-home --selftest",
        "! cargo test",
    ] {
        assert!(inspect(cmd, &tmp.0).checks.is_empty(), "{cmd}");
    }
    for cmd in [
        "cargo test",
        "pytest",
        "npm test",
        "swift test",
        "python3 -m pytest",
        "./check",
        "check",
        "verify.sh",
        "agy plugin validate",
        "dotnet build",
        "dotnet test",
        r"& .\verify.ps1",
    ] {
        assert!(
            matches!(
                inspect(cmd, &tmp.0).checks.as_slice(),
                [(CheckKind::Test, _)]
            ),
            "{cmd}"
        );
        for flag in ["--help", "-h", "--version", "-V", "--list", "--no-run"] {
            let script = format!("{cmd} {flag}");
            let r = inspect(&script, &tmp.0);
            assert!(!r.has_test_command && r.checks.is_empty(), "{script}");
        }
    }
    assert!(inspect("cargo test -- --list", &tmp.0).has_test_command);
    for cmd in [
        "cargo test -- --list",
        "dotnet test --list-tests",
        "pwsh -c \"dotnet test --list-tests\"",
    ] {
        assert!(inspect(cmd, &tmp.0).checks.is_empty(), "{cmd}");
    }
    for flag in [
        "--allow-new-md",
        "--allow-style",
        "--allow-forbidden-style",
        "--allow-workaround",
        "--allow-workaround-comment",
        "--allow-test-weakening",
        "--allow-branding",
        "--allow-branding-injection",
        "--cached",
        "--help",
        "-h",
    ] {
        let script = format!("chain-home static-audit . {flag}");
        let r = inspect(&script, &tmp.0);
        assert!(
            !r.has_static_audit_command && r.checks.is_empty(),
            "{script}"
        );
    }
}

#[test]
fn python_mode_like_strings_only_count_in_write_calls() {
    let tmp = TempDir::new();
    for code in [
        "print('bar')",
        "print('raw')",
        "print('w')",
        "open('bar')",
        "io.open('bar')",
        "open('raw', 'rb')",
    ] {
        let script = format!("python3 -c \"{code}\"");
        assert!(
            inspect(&script, &tmp.0).shell_write_targets.is_empty(),
            "{script}"
        );
    }
    let script = r#"python3 -c "open('a', mode='r+'); os.unlink('b'); Path('c').open('wb'); shutil.copymode('c','d')""#;
    assert_eq!(
        inspect(script, &tmp.0).shell_write_targets,
        ["a", "b", "c", "d"].map(|p| resolve_path(p, Some(&tmp.0)))
    );
    for code in ["open(name, 'w')", "p.open('a')", "open(name, mode='rb+')"] {
        assert_eq!(
            inspect(&format!("python3 -c \"{code}\""), &tmp.0).shell_write_targets,
            [resolve_path(".", Some(&tmp.0))]
        );
    }
}

#[test]
fn python_targets_distinguish_reads_writes_and_arguments() {
    let tmp = TempDir::new();
    let script = r#"python -c "open('input','r'); open('output','w+b'); os.rename('old','new'); shutil.copy('input','copy')"; python - arg <<'PY'
open(sys.argv[1], 'w')
PY
python <<< "Path('here').write_bytes(data)""#;
    let r = inspect(script, &tmp.0);
    assert_eq!(
        r.shell_write_targets,
        ["output", "old", "new", "copy", "arg", "here"].map(|p| resolve_path(p, Some(&tmp.0)))
    );
}

#[test]
fn build_and_test_commands_require_a_command_position() {
    let tmp = TempDir::new();
    for s in [
        "swift build",
        "cargo clippy",
        "pytest",
        "vitest run",
        "jest",
        "tsc",
        "npm run typecheck",
        "pnpm lint",
        "yarn test",
        "bun run build",
        "npx -y jest",
        "bunx tsc",
        "pnpx vitest",
        "python -m unittest",
        "uv run python -m ruff",
        "make verify",
        "node --test",
        "./gradlew check",
        "mvn verify",
        "bazel build //target",
        "go test ./...",
        "agy plugin validate",
        "./check",
        "./verify.sh",
        "dotnet test",
        "dotnet.exe build",
        "DotNet Test",
        ".\\check.ps1",
        ".\\verify.ps1",
        "./check.ps1",
        "run-worker.sh --self-test",
    ] {
        assert!(inspect(s, &tmp.0).has_test_command, "{s}");
    }
    for s in [
        "echo cargo test",
        "printf 'pytest'",
        "git status",
        "npm publish",
        "dotnet restore",
        "echo --selftest",
    ] {
        assert!(!inspect(s, &tmp.0).has_test_command, "{s}");
    }
}

#[test]
fn truncate_rsync_curl_find_and_recursive_rm_targets() {
    let tmp = TempDir::new();
    let res = |paths: &[&str]| {
        paths
            .iter()
            .map(|p| resolve_path(p, Some(&tmp.0)))
            .collect::<Vec<_>>()
    };

    for (script, expected) in [
        ("truncate -s 0 vault/secret.txt", &["vault/secret.txt"][..]),
        (
            "truncate --size=0 --reference other.txt -- -weird.txt a.txt",
            &["-weird.txt", "a.txt"],
        ),
        ("truncate -cs0 target.log", &["target.log"]),
        ("rsync -av src/ dst/", &["dst/"]),
        ("rsync -a --exclude '*.tmp' --exclude=bar src dst", &["dst"]),
        ("rsync -a -e 'ssh -p 22' src local_dst", &["local_dst"]),
        (
            "curl -sS -o vault/out.txt https://example.com/file",
            &["vault/out.txt"],
        ),
        (
            "curl -ovault/a.txt --output=vault/b.txt https://example.com/x",
            &["vault/a.txt", "vault/b.txt"],
        ),
        (
            "curl -O --output-dir vault https://example.com/dl/item.bin?v=1",
            &["vault/item.bin"],
        ),
        (
            "curl --remote-name --output-dir=vault https://example.com",
            &["vault"],
        ),
        ("curl -o - https://example.com/file", &[]),
        ("rsync -anv src/ dst/", &[]),
        ("rsync --dry-run -av src/ dst/", &[]),
        ("rsync -av src/ user@host:/remote/dst", &[]),
        ("rsync -av src/ host:dst", &[]),
        ("find . -name '*.tmp'", &[]),
    ] {
        assert_eq!(
            inspect(script, &tmp.0).shell_write_targets,
            res(expected),
            "{script}"
        );
    }

    let r_rm = inspect("rm -rf . sub -- -dir", &tmp.0);
    assert_eq!(r_rm.shell_write_targets, res(&[".", "sub", "-dir"]));
    assert_eq!(
        r_rm.shell_recursive_delete_targets,
        res(&[".", "sub", "-dir"])
    );
    let r_rm_nonrec = inspect("rm -f file.txt", &tmp.0);
    assert_eq!(r_rm_nonrec.shell_write_targets, res(&["file.txt"]));
    assert!(r_rm_nonrec.shell_recursive_delete_targets.is_empty());

    let r_find = inspect("find . sub -name '*.tmp' -delete", &tmp.0);
    assert_eq!(r_find.shell_write_targets, res(&[".", "sub"]));
    assert_eq!(r_find.shell_recursive_delete_targets, res(&[".", "sub"]));
    assert!(inspect("find . -name '*.tmp'", &tmp.0)
        .shell_recursive_delete_targets
        .is_empty());

    let r_rsync_del = inspect("rsync -a --delete src/ dst/", &tmp.0);
    assert_eq!(r_rsync_del.shell_write_targets, res(&["dst/"]));
    assert_eq!(r_rsync_del.shell_recursive_delete_targets, res(&["dst/"]));
}

#[test]
fn find_expression_walker_rsync_del_rm_abbrev_and_curl_output_dir() {
    let tmp = TempDir::new();
    let res = |paths: &[&str]| {
        paths
            .iter()
            .map(|p| resolve_path(p, Some(&tmp.0)))
            .collect::<Vec<_>>()
    };

    for safe in [
        "find build -name -delete",
        "find . -exec echo -delete \\;",
        "find . -fprintf out.txt -delete",
    ] {
        let r = inspect(safe, &tmp.0);
        assert!(r.shell_recursive_delete_targets.is_empty(), "{safe}");
        assert!(r.shell_write_targets.is_empty(), "{safe}");
    }

    for (script, expected) in [
        ("find . -exec rm -rf {} +", &["."][..]),
        ("find . -execdir rm -rf {} \\;", &["."]),
        ("find -O3 build -delete", &["build"]),
        ("find -D stat build -delete", &["build"]),
        ("find -- build -delete", &["build"]),
        ("rsync -a --del src/ .", &["."]),
        ("rm --rec foo", &["foo"]),
        ("rm --recurs bar", &["bar"]),
        ("find . -exec find . -exec rm -rf {} + \\;", &["."]),
    ] {
        let r = inspect(script, &tmp.0);
        assert_eq!(r.shell_recursive_delete_targets, res(expected), "{script}");
        assert_eq!(r.shell_write_targets, res(expected), "{script}");
    }

    let r_curl = inspect(
        "curl -O --output-dir protected https://example.com/a --output-dir",
        &tmp.0,
    );
    assert_eq!(r_curl.shell_write_targets, res(&["protected/a"]));

    // Deeply nested find -exec must remain bounded and never overflow the stack.
    let deep = "find . -exec find . -exec find . -exec find . -exec find . -exec find . -exec rm -rf {} + \\; \\; \\; \\; \\;";
    let _ = inspect(deep, &tmp.0);
}

#[test]
fn powershell_preserves_windows_backslashes_and_normalizes_backticks() {
    let tmp = TempDir::new();
    let cfg = ChainHomeConfig::default();
    let target = r"C:\Users\example\outer\vault";
    let direct = inspect_powershell_command(
        &format!("Remove-Item -Recurse -Force {target}"),
        &tmp.0,
        &cfg,
    );
    assert!(
        direct
            .shell_write_targets
            .iter()
            .any(|p| p.to_string_lossy().contains(r"Users\example\outer\vault")),
        "expected backslashes preserved in write targets: {:?}",
        direct.shell_write_targets
    );
    assert!(
        direct.deletion_signals.iter().any(|s| s
            .targets
            .iter()
            .any(|t| t.to_string_lossy().contains(r"Users\example\outer\vault"))),
        "expected backslashes preserved in deletion signals: {:?}",
        direct.deletion_signals
    );

    let unwrapped = inspect(
        &format!(r#"pwsh -Command "Remove-Item -Recurse -Force {target}""#),
        &tmp.0,
    );
    assert!(
        unwrapped
            .shell_write_targets
            .iter()
            .any(|p| p.to_string_lossy().contains(r"Users\example\outer\vault")),
        "expected backslashes preserved after pwsh unwrap: {:?}",
        unwrapped.shell_write_targets
    );

    let obf = inspect_powershell_command(&format!("Re`move-Item {target}"), &tmp.0, &cfg);
    assert!(
        obf.shell_write_targets
            .iter()
            .any(|p| p.to_string_lossy().contains(r"Users\example\outer\vault")),
        "expected backtick-obfuscated Remove-Item detected: {:?}",
        obf.shell_write_targets
    );
    assert!(
        !obf.deletion_signals.is_empty(),
        "expected deletion signal for backtick-obfuscated Remove-Item"
    );
}

mod functions;
mod v35;
