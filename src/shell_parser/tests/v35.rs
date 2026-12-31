use super::*;
use crate::{
    config::{ChainHomeConfig, ProtectedPathConfig},
    paths::{home_dir, resolve_path},
    shell_parser::DeletionCategory,
    test_support::TempDir,
};

#[test]
fn v35_expanded_file_writers_and_git_actions() {
    let tmp = TempDir::new();
    let res = |paths: &[&str]| {
        paths
            .iter()
            .map(|p| resolve_path(p, Some(&tmp.0)))
            .collect::<Vec<_>>()
    };

    for (script, expected) in [
        ("install -D -m 0755 src/bin dst/bin", &["dst/bin"][..]),
        ("install -t outdir a b", &["outdir"]),
        ("install -d newdir/sub", &["newdir/sub"]),
        ("ln -sf target.txt link.txt", &["link.txt"]),
        ("ln -s -t links a b", &["links"]),
        ("wget -O out.bin https://example.com/a", &["out.bin"]),
        ("wget -P dl https://example.com/pkg.tgz", &["dl/pkg.tgz"]),
        ("wget https://example.com/file.txt", &["file.txt"]),
        ("wget -O - https://example.com/file.txt", &[]),
        ("chmod 0644 a.txt b.txt", &["a.txt", "b.txt"]),
        ("chmod -x script.sh", &["script.sh"]),
        ("chown -R root:wheel app.bin", &["app.bin"]),
        ("chgrp staff data.db", &["data.db"]),
        ("tar -xzf archive.tar.gz -C out", &["out"]),
        ("tar xf archive.tar", &["."]),
        ("tar -tf archive.tar", &[]),
        ("unzip bundle.zip -d unpacked", &["unpacked"]),
        ("unzip bundle.zip", &["."]),
        ("unzip -l bundle.zip", &[]),
        ("git switch main", &["."]),
        ("git pull origin main", &["."]),
        ("git merge feature", &["."]),
        ("git rebase main", &["."]),
        ("git cherry-pick abc123", &["."]),
        ("git am patch.mbox", &["."]),
        ("git revert HEAD", &["."]),
        ("git stash pop", &["."]),
        ("git stash apply", &["."]),
        ("git stash drop", &["."]),
        ("git stash clear", &["."]),
        ("git stash branch rescue", &["."]),
        ("git stash list", &[]),
        ("git worktree add ../wt main", &[".", "../wt", "main"]),
        ("git worktree remove ../wt", &[".", "../wt"]),
        ("git worktree move ../a ../b", &[".", "../a", "../b"]),
        ("git switch --help", &[]),
    ] {
        assert_eq!(
            inspect(script, &tmp.0).shell_write_targets,
            res(expected),
            "{script}"
        );
    }
}

#[test]
fn v35_inline_interpreters_and_self_approval_blocking() {
    let tmp = TempDir::new();
    let res = |paths: &[&str]| {
        paths
            .iter()
            .map(|p| resolve_path(p, Some(&tmp.0)))
            .collect::<Vec<_>>()
    };

    for (script, expected) in [
        (
            r#"node -e "require('fs').writeFileSync('out.txt', 'hi')""#,
            &["out.txt"][..],
        ),
        (
            r#"node -e "require('fs').writeFileSync(target, 'hi')""#,
            &["."],
        ),
        (
            r#"deno eval "Deno.writeTextFileSync('d.txt', 'x')""#,
            &["d.txt"],
        ),
        (r#"bun -e "Bun.write('b.txt', 'x')""#, &["b.txt"]),
        (r#"ruby -e "File.write('r.txt', 'x')""#, &["r.txt"]),
        (r#"ruby -e "system('rm -rf foo')""#, &["."]),
        (r#"php -r "file_put_contents('p.txt', 'x');""#, &["p.txt"]),
        (
            r#"lua -e "local f = io.open('l.txt', 'w'); f:write('x')""#,
            &["l.txt"],
        ),
        (r#"awk '{print > "out.txt"}' in.txt"#, &["out.txt"]),
        (r#"gawk -i inplace '{print}' data.txt"#, &["data.txt"]),
        (r#"awk 'BEGIN { system("touch x") }'"#, &["."]),
        (r#"node -e "console.log(1 + 1)""#, &[]),
        (r#"awk '{if ($1 > 5) print $1}' in.txt"#, &[]),
    ] {
        assert_eq!(
            inspect(script, &tmp.0).shell_write_targets,
            res(expected),
            "{script}"
        );
    }

    for blocked in [
        "chain-home pipeline approve --gate auth",
        "chain-home-guard pipeline approve --gate delete --reason ok",
        "orch-guard checklist --attest 5 --by me --evidence ok",
        "chain-home checklist --attest=12 --by me",
    ] {
        let r = inspect(blocked, &tmp.0);
        assert!(r.raw_worker_blocked, "must block self-approval: {blocked}");
    }
    for allowed in [
        "chain-home pipeline approve --help",
        "chain-home checklist --mode dev",
        "chain-home checklist --help",
    ] {
        let r = inspect(allowed, &tmp.0);
        assert!(!r.raw_worker_blocked, "must allow query: {allowed}");
    }
}

#[test]
fn v35_param_expansion_dynamic_commands_globs_and_braces() {
    let tmp = TempDir::new();
    let home = home_dir();

    // ${VAR:-default}, ${VAR-default}, ${VAR:=default}, ${VAR=default}
    let r_def = inspect("touch ${UNSET:-out.txt} ${OTHER:=alt.txt}", &tmp.0);
    assert_eq!(
        r_def.shell_write_targets,
        vec![
            resolve_path("out.txt", Some(&tmp.0)),
            resolve_path("alt.txt", Some(&tmp.0)),
        ]
    );
    let r_set = inspect("X=real.txt; touch ${X:-fallback.txt}", &tmp.0);
    assert_eq!(
        r_set.shell_write_targets,
        vec![resolve_path("real.txt", Some(&tmp.0))]
    );
    let r_empty = inspect("X=; touch ${X:-fallback.txt}", &tmp.0);
    assert_eq!(
        r_empty.shell_write_targets,
        vec![resolve_path("fallback.txt", Some(&tmp.0))]
    );
    let r_complex = inspect("rm ${VAR/a/b}", &tmp.0);
    assert!(r_complex
        .deletion_signals
        .iter()
        .any(|s| !s.allow_if_all_temp));

    // Dynamic command names: $(echo rm), $CMD, /bin/r?
    for dyn_cmd in [
        "$(echo rm) target.txt",
        "$CMD target.txt",
        "/bin/r? target.txt",
    ] {
        let r = inspect(dyn_cmd, &tmp.0);
        assert!(
            r.shell_write_targets
                .contains(&resolve_path("target.txt", Some(&tmp.0))),
            "{dyn_cmd}"
        );
        assert!(
            r.deletion_signals
                .iter()
                .any(|s| s.tool == "<dynamic>" && !s.allow_if_all_temp),
            "{dyn_cmd}"
        );
    }

    // Brace expansion: ~/.{gemini,ssh}
    let r_brace = inspect("rm -rf ~/.{gemini,ssh}", &tmp.0);
    assert!(r_brace
        .shell_write_targets
        .contains(&resolve_path(".gemini", Some(&home))));
    assert!(r_brace
        .shell_write_targets
        .contains(&resolve_path(".ssh", Some(&home))));

    // Brace overflow falls back to static parent (~)
    let r_overflow = inspect("rm ~/.{a,b,c,d,e}/{1,2,3,4,5}", &tmp.0);
    assert!(r_overflow
        .shell_recursive_delete_targets
        .contains(&resolve_path(".", Some(&home))));

    // Glob static parent check: ~/.gem* adds ~ to shell_recursive_delete_targets
    let r_glob = inspect("rm ~/.gem*", &tmp.0);
    assert!(r_glob
        .shell_recursive_delete_targets
        .contains(&resolve_path(".", Some(&home))));

    // Read-only glob must NOT trigger write/delete false positives
    let r_ro = inspect("cat ~/.gem*", &tmp.0);
    assert!(r_ro.shell_write_targets.is_empty());
    assert!(r_ro.shell_recursive_delete_targets.is_empty());

    // Hook integration: ~/.gem* denied against protected ~/.gemini
    let cfg = ChainHomeConfig {
        protected_paths: vec![ProtectedPathConfig {
            path: "~/.gemini".into(),
            allow_exceptions: vec![],
        }],
        ..Default::default()
    };
    let res = crate::hooks::handle_hook(
        crate::hooks::HookEvent::PreToolUse,
        crate::hooks::Host::Claude,
        &serde_json::json!({
            "cwd": tmp.0,
            "session_id": "v35-glob",
            "tool_name": "Bash",
            "tool_input": {"command": "rm ~/.gem*"}
        }),
        &cfg,
        &tmp.0,
    )
    .unwrap();
    assert_eq!(res["hookSpecificOutput"]["permissionDecision"], "deny");
}

#[test]
fn v35_wrappers_env_s_find_exec_xargs_and_depth_fail_closed() {
    let tmp = TempDir::new();
    let target = resolve_path("victim.txt", Some(&tmp.0));

    for wrapped in [
        "busybox rm victim.txt",
        "stdbuf -oL rm victim.txt",
        "setsid -f rm victim.txt",
        "chrt -f 50 rm victim.txt",
        "ionice -c 3 rm victim.txt",
        "taskset -c 0 rm victim.txt",
        "taskset 0x1 rm victim.txt",
        "doas -u root rm victim.txt",
        "su -c 'rm victim.txt' root",
        "flock /tmp/l.lock rm victim.txt",
        "flock /tmp/l.lock -c 'rm victim.txt'",
        "strace -f -e trace=file rm victim.txt",
        "ltrace -o trace.log rm victim.txt",
        "unbuffer rm victim.txt",
        "rlwrap rm victim.txt",
        "watch -n 1 rm victim.txt",
        "watch -n 1 'rm victim.txt'",
        "sshpass -p pw rm victim.txt",
        "env -S 'rm -f victim.txt'",
        "env --split-string='rm -f victim.txt'",
        "find . -exec sh -c 'rm victim.txt' \\;",
    ] {
        let r = inspect(wrapped, &tmp.0);
        assert!(
            r.shell_write_targets.contains(&target),
            "wrapper/nested command must catch victim.txt: {wrapped}"
        );
    }

    // xargs fail-closed on mutating command without static targets
    let r_xargs = inspect("find . | xargs rm", &tmp.0);
    assert!(r_xargs
        .shell_write_targets
        .contains(&resolve_path(".", Some(&tmp.0))));
    assert!(r_xargs
        .deletion_signals
        .iter()
        .any(|s| !s.allow_if_all_temp));

    // 9-deep nested bash -c must fail closed at MAX_SHELL_DEPTH = 8
    let mut nested = "echo ok".to_owned();
    for _ in 0..9 {
        let escaped = nested.replace('\\', "\\\\").replace('"', "\\\"");
        nested = format!("bash -c \"{escaped}\"");
    }
    let r_deep = inspect(&nested, &tmp.0);
    assert!(r_deep
        .shell_write_targets
        .contains(&resolve_path(".", Some(&tmp.0))));
    assert!(r_deep.deletion_signals.iter().any(|s| {
        s.category == DeletionCategory::ScriptDelete
            && s.target_label == "<max-depth>"
            && !s.allow_if_all_temp
    }));
    assert!(r_deep.analysis_incomplete);
}

#[test]
fn wave4b_writers_wrappers_interpreters_ranges_and_builtins() {
    let tmp = TempDir::new();
    let home = home_dir();
    let res = |paths: &[&str]| {
        paths
            .iter()
            .map(|p| resolve_path(p, Some(&tmp.0)))
            .collect::<Vec<_>>()
    };

    // Writers: unzip -qd, unzip -x ... -d, ln single-arg, wget -o/-a/--output-file/--append-output, tar -cf, git stash
    for (script, expected) in [
        ("unzip -qd outdir bundle.zip", &["outdir"][..]),
        ("unzip -qdoutdir bundle.zip", &["outdir"]),
        ("unzip bundle.zip -x '*.md' -d outdir", &["outdir"]),
        ("ln -s /etc/passwd", &["."]),
        ("wget -o dl.log -O - https://example.com/a", &["dl.log"]),
        (
            "wget -a app.log --spider https://example.com/a",
            &["app.log"],
        ),
        (
            "wget --output-file=out.log --append-output app2.log -O - https://example.com/a",
            &["out.log", "app2.log"],
        ),
        ("tar -cf archive.tar src/", &["archive.tar"]),
        ("tar czf archive.tgz src/", &["archive.tgz"]),
        ("tar --create --file=bundle.tar src/", &["bundle.tar"]),
        ("tar -cf - src/", &[]),
        ("git stash", &["."]),
        ("git stash -u", &["."]),
        ("git stash push -m wip", &["."]),
    ] {
        assert_eq!(
            inspect(script, &tmp.0).shell_write_targets,
            res(expected),
            "{script}"
        );
    }

    // Wrappers: flock -c'...', su -lc, xargs -J/-R/-S, multi-arg watch
    let victim = resolve_path("victim.txt", Some(&tmp.0));
    for wrapped in [
        "flock /tmp/l.lock -c'rm victim.txt'",
        "flock -c'rm victim.txt' /tmp/l.lock",
        "su -lc 'rm victim.txt' root",
        "su -lc'rm victim.txt' root",
        "echo a | xargs -J % rm victim.txt %",
        "echo a | xargs -R 2 rm victim.txt",
        "echo a | xargs -S 255 rm victim.txt",
        "watch -n 1 echo hi ';' rm victim.txt",
    ] {
        let r = inspect(wrapped, &tmp.0);
        assert!(
            r.shell_write_targets.contains(&victim),
            "must capture victim.txt: {wrapped}"
        );
    }

    // xargs + empty words with nested_scripts (xargs env -S, xargs flock -c) must fail closed
    for xargs_nested in [
        "echo victim.txt | xargs env -S 'rm -f'",
        "echo victim.txt | xargs flock /tmp/l.lock -c 'rm -f'",
    ] {
        let r = inspect(xargs_nested, &tmp.0);
        assert!(
            r.shell_write_targets
                .contains(&resolve_path(".", Some(&tmp.0))),
            "must write '.' fail-closed: {xargs_nested}"
        );
        assert!(
            r.analysis_incomplete,
            "must mark analysis_incomplete: {xargs_nested}"
        );
    }

    // xargs read-only git status/diff/log/show must NOT be flagged
    for ro_xargs in [
        "echo a.rs | xargs git status",
        "echo a.rs | xargs git diff --",
        "echo a.rs | xargs git log -n 1",
        "echo HEAD | xargs git show",
    ] {
        let r = inspect(ro_xargs, &tmp.0);
        assert!(
            r.shell_write_targets.is_empty() && !r.analysis_incomplete,
            "read-only xargs git must not be flagged: {ro_xargs}"
        );
    }

    // Mixed static + dynamic interpreter calls must still record "."
    for mixed in [
        r#"node -e "fs.writeFileSync('ok.txt','1'); fs.rmSync(target)""#,
        r#"awk '{print > "ok.txt"; print > dyn}' in.txt"#,
    ] {
        let r = inspect(mixed, &tmp.0);
        assert!(
            r.shell_write_targets
                .contains(&resolve_path("ok.txt", Some(&tmp.0))),
            "must keep static target: {mixed}"
        );
        assert!(
            r.shell_write_targets
                .contains(&resolve_path(".", Some(&tmp.0))),
            "must ALSO record '.' for dynamic sibling call: {mixed}"
        );
    }

    // Expanded interpreter coverage: destructured rm, cpSync, symlink, link, Bun.spawn, Bun.$, Lua io.output, Awk | getline, PHP backticks/pcntl_exec
    for (script, expected) in [
        (
            r#"node -e "const { rm } = require('fs'); rm('a.txt', () => {})""#,
            &["a.txt"][..],
        ),
        (
            r#"node -e "const { cpSync } = require('fs'); cpSync('src.txt', 'dst.txt')""#,
            &["src.txt", "dst.txt"],
        ),
        (
            r#"node -e "require('fs').symlinkSync('a', 'b')""#,
            &["a", "b"],
        ),
        (
            r#"node -e "require('fs').link('a', 'b', ()=>{})""#,
            &["a", "b"],
        ),
        (r#"bun -e "Bun.spawn(['rm', 'a'])""#, &["."]),
        ("bun -e 'Bun.$`rm a`'", &["."]),
        (
            r#"lua -e "io.output('out.txt'); io.write('x')""#,
            &["out.txt"],
        ),
        (r#"lua -e "io.output(target); io.write('x')""#, &["."]),
        (r#"awk 'BEGIN { "rm a.txt" | getline x }'"#, &["."]),
        ("php -r '`rm a.txt`;'", &["."]),
        (r#"php -r "pcntl_exec('/bin/rm', ['a']);""#, &["."]),
    ] {
        assert_eq!(
            inspect(script, &tmp.0).shell_write_targets,
            res(expected),
            "{script}"
        );
    }

    // Read-only ruby flags (-rdigest, -e'puts 1; #hi') & read-only open modes in Node/Ruby/Lua
    for readonly in [
        "ruby -rdigest -e 'puts Digest::SHA256.hexdigest(\"a\")'",
        "ruby -e'puts 1; #hi'",
        r#"node -e "require('fs').openSync('a.txt', 'r')""#,
        r#"node -e "require('fs').openSync('a.txt')""#,
        r#"ruby -e "File.open('a.txt', 'r') { |f| puts f.read }""#,
        r#"ruby -e "File.open('a.txt', 'rb') { |f| puts f.read }""#,
        r#"lua -e "local f = io.open('a.txt', 'r'); print(f:read('*a'))""#,
        r#"lua -e "local f = io.open('a.txt', 'rb')""#,
        r#"lua -e "local cur = io.output()""#,
    ] {
        assert!(
            inspect(readonly, &tmp.0).shell_write_targets.is_empty(),
            "read-only interpreter command must not trigger writes: {readonly}"
        );
    }
    // Write open modes still caught
    for write_open in [
        r#"node -e "require('fs').openSync('a.txt', 'w')""#,
        r#"node -e "require('fs').openSync('a.txt', 'r+')""#,
        r#"ruby -e "File.open('a.txt', 'w') { |f| f.write('x') }""#,
        r#"lua -e "io.open('a.txt', 'w+')""#,
    ] {
        assert_eq!(
            inspect(write_open, &tmp.0).shell_write_targets,
            res(&["a.txt"]),
            "write open mode must be caught: {write_open}"
        );
    }

    // Brace ranges: {d..d} expands, {a..z} overflows to static parent
    let r_single_range = inspect("rm ~/.gemin{i..i} dir/{d..d}", &tmp.0);
    assert!(r_single_range
        .shell_write_targets
        .contains(&resolve_path(".gemini", Some(&home))));
    assert!(r_single_range
        .shell_write_targets
        .contains(&resolve_path("dir/d", Some(&tmp.0))));
    let r_wide_range = inspect("rm ~/.{a..z}", &tmp.0);
    assert!(r_wide_range
        .shell_recursive_delete_targets
        .contains(&resolve_path(".", Some(&home))));

    // checklist --record-pass blocked
    for blocked in [
        "chain-home checklist --record-pass 12",
        "chain-home-guard checklist --record-pass=12",
    ] {
        assert!(
            inspect(blocked, &tmp.0).raw_worker_blocked,
            "must block checklist --record-pass: {blocked}"
        );
    }

    // Deeply nested ${A:-${B:-...}} bounded without stack overflow and marks analysis_incomplete
    let mut deep_var = "victim.txt".to_owned();
    for i in 0..40 {
        deep_var = format!("${{V{i}:-{deep_var}}}");
    }
    let r_nested_var = inspect(&format!("rm {deep_var}"), &tmp.0);
    assert!(r_nested_var.analysis_incomplete);

    // ${VAR:=default} assignment tracking persists across statements
    let r_assign = inspect("echo ${TARGET:=assigned.txt}; rm $TARGET", &tmp.0);
    assert!(r_assign
        .shell_write_targets
        .contains(&resolve_path("assigned.txt", Some(&tmp.0))));

    // [ and test builtins must NOT be classified as write/dynamic commands
    for builtin in [
        "[ -f x ]",
        "[[ -f x ]]",
        "test -f x",
        "if [ -f x ]; then echo ok; fi",
    ] {
        let r = inspect(builtin, &tmp.0);
        assert!(
            r.shell_write_targets.is_empty()
                && r.deletion_signals.is_empty()
                && !r.analysis_incomplete,
            "test builtin must not be flagged as write/dynamic: {builtin}"
        );
    }

    // Function depth overflow sets analysis_incomplete
    let r_fn = inspect("f() { f; }; f", &tmp.0);
    assert!(r_fn.analysis_incomplete);

    // Non-ASCII UTF-8 paths and escaped multibyte characters never panic in interpreter scanners
    let r_utf8_awk = inspect(r#"awk '{print "한글" > "결과.txt"}' in.txt"#, &tmp.0);
    assert_eq!(r_utf8_awk.shell_write_targets, res(&["결과.txt"]));
    let r_utf8_node = inspect(
        r#"node -e "require('fs').openSync('한글.txt', 'r')""#,
        &tmp.0,
    );
    assert!(r_utf8_node.shell_write_targets.is_empty());
}

#[test]
fn wave5b_record_worker_wrappers_links_recursive_writes_interpreters_and_xargs_git() {
    let tmp = TempDir::new();
    let home = home_dir();
    let res = |paths: &[&str]| {
        paths
            .iter()
            .map(|p| resolve_path(p, Some(&tmp.0)))
            .collect::<Vec<_>>()
    };

    // 1. record-worker blocked (query --help allowed)
    for blocked in [
        "chain-home record-worker --run-id ORCH-1",
        "chain-home-guard record-worker --run-id ORCH-1",
        "arch -arm64 chain-home pipeline approve --gate auth",
        "arch -arch x86_64 chain-home record-worker --run-id ORCH-1",
        "script -q /dev/null chain-home pipeline approve --gate auth",
        "script -qc 'chain-home pipeline approve --gate auth' /dev/null",
        "builtin eval 'chain-home pipeline approve --gate auth'",
    ] {
        assert!(
            inspect(blocked, &tmp.0).raw_worker_blocked,
            "must block: {blocked}"
        );
    }
    assert!(!inspect("chain-home record-worker --help", &tmp.0).raw_worker_blocked);

    // 2. sh/bash/source/. external script files fail closed unless safe unwritten verify.sh/check.sh or syntax-only -n
    for ext in [
        "sh evil.sh",
        "bash -e /tmp/pwn.sh",
        "source ./setup.sh",
        ". ./setup.sh",
        "echo 'rm -rf ~/.gemini' > verify.sh && sh verify.sh",
    ] {
        let r = inspect(ext, &tmp.0);
        assert!(
            r.analysis_incomplete,
            "external shell script must mark analysis_incomplete: {ext}"
        );
        assert!(
            r.shell_write_targets
                .contains(&resolve_path(".", Some(&tmp.0))),
            "external shell script must record '.' write: {ext}"
        );
    }
    for safe_sh in [
        "bash -n script.sh",
        "sh --version",
        "sh verify.sh",
        "bash ./check.sh",
    ] {
        assert!(
            !inspect(safe_sh, &tmp.0).analysis_incomplete,
            "safe shell query/verify must not mark analysis_incomplete: {safe_sh}"
        );
    }

    // 3. ln_command records link sources for both symlink and hardlink
    let r_sym = inspect("ln -s ~/.gemini g && echo x > g/settings.json", &tmp.0);
    assert!(r_sym
        .shell_link_sources
        .contains(&resolve_path(".gemini", Some(&home))));
    let r_hard = inspect("ln secret.txt hard.txt", &tmp.0);
    assert_eq!(r_hard.shell_link_sources, res(&["secret.txt"]));

    // 4. Recursive write targets recorded for unzip, install -t, ln -t, chmod/chown/chgrp -R, tar -x
    for (script, expected) in [
        ("unzip -d out bundle.zip", &["out"][..]),
        ("install -t out a b", &["out"]),
        ("ln -t out a b", &["out"]),
        ("chmod -R 755 out", &["out"]),
        ("chown -R user out", &["out"]),
        ("chgrp -R staff out", &["out"]),
        ("tar -xf a.tar -C out", &["out"]),
        ("tar xf a.tar", &["."]),
    ] {
        assert_eq!(
            inspect(script, &tmp.0).shell_recursive_write_targets,
            res(expected),
            "{script}"
        );
    }
    assert!(inspect("chmod 644 a.txt", &tmp.0)
        .shell_recursive_write_targets
        .is_empty());

    // 5. Dynamic/unmatched interpreter writes set analysis_incomplete; Node ('w') mode is NOT read-only
    for dyn_interp in [
        r#"node -e "require('fs').writeFileSync(target, 'hi')""#,
        r#"awk '{print > dyn}' in.txt"#,
        r#"ruby -e "system('rm foo')""#,
    ] {
        assert!(
            inspect(dyn_interp, &tmp.0).analysis_incomplete,
            "dynamic interpreter must set analysis_incomplete: {dyn_interp}"
        );
    }
    let r_paren_mode = inspect(
        r#"node -e "require('fs').openSync('secret.txt', ('w'))""#,
        &tmp.0,
    );
    assert_eq!(r_paren_mode.shell_write_targets, res(&["secret.txt"]));

    // 6. xargs git diff|log|show with output/exec flags is NOT exempted
    for bad_xargs_git in [
        "echo a.rs | xargs git diff --output=out.diff",
        "echo a.rs | xargs git diff --output out.diff",
        "echo a.rs | xargs git log -o out.log",
        "echo HEAD | xargs git show --ext-diff",
        "echo HEAD | xargs git show --textconv",
    ] {
        let r = inspect(bad_xargs_git, &tmp.0);
        assert!(
            r.analysis_incomplete && !r.shell_write_targets.is_empty(),
            "xargs git with output/exec flag must fail closed: {bad_xargs_git}"
        );
    }
    let r_ok_xargs_git = inspect("echo a.rs | xargs git diff --", &tmp.0);
    assert!(r_ok_xargs_git.shell_write_targets.is_empty() && !r_ok_xargs_git.analysis_incomplete);
}
