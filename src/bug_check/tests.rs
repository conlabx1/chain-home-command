use super::*;
use crate::test_support::TempDir;
#[cfg(unix)]
use std::time::Duration;
use std::{collections::BTreeSet, fs, process::Command};

fn eval_single(rel: &str, body: &str) -> Vec<BugFinding> {
    let tmp = TempDir::new();
    let full = tmp.0.join(rel);
    if let Some(p) = full.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(&full, body).unwrap();
    let rep = evaluate(
        &tmp.0,
        &BugCheckOptions {
            full: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(rep.report_only);
    assert_eq!(rep.summary.rules_loaded, 42);
    rep.findings
}

fn ids(findings: &[BugFinding]) -> BTreeSet<String> {
    findings.iter().map(|f| f.rule_id.clone()).collect()
}

fn git(root: &Path, args: &[&str]) {
    let st = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .status()
        .unwrap();
    assert!(st.success(), "git {args:?} failed");
}

#[test]
fn registry_has_exact_42_unique_rules_across_10_categories() {
    let all = rules::all_rules();
    assert_eq!(all.len(), 42);
    let unique: BTreeSet<&str> = all.iter().map(|r| r.id).collect();
    assert_eq!(unique.len(), 42);
    let cats: BTreeSet<&str> = all.iter().map(|r| r.category).collect();
    assert_eq!(cats.len(), 10);
}

#[test]
fn category_1_error_handling_all_five_rules_positive_and_negative() {
    let f1 = eval_single("a.ts", "try { run(); } catch (e) {\n  // silent\n}\n");
    assert!(ids(&f1).contains("err_empty_catch"));
    assert!(!ids(&eval_single(
        "a.ts",
        "try { run(); } catch (e) { console.error(e); }\n"
    ))
    .contains("err_empty_catch"));

    let f2 = eval_single("a.py", "try:\n    work()\nexcept ValueError:\n    pass\n");
    assert!(ids(&f2).contains("err_python_bare_except_pass"));
    let f2b = eval_single("a.py", "try:\n    work()\nexcept:\n    log()\n");
    assert!(ids(&f2b).contains("err_python_bare_except_pass"));
    assert!(!ids(&eval_single(
        "a.py",
        "try:\n    work()\nexcept ValueError as e:\n    log(e)\n"
    ))
    .contains("err_python_bare_except_pass"));

    assert!(ids(&eval_single("A.swift", "_ = try? save()\n"))
        .contains("err_swift_try_optional_discard"));
    assert!(!ids(&eval_single("ATests.swift", "_ = try? save()\n"))
        .contains("err_swift_try_optional_discard"));

    assert!(ids(&eval_single(
        "a.rs",
        "fn f() { let _ = fs::remove_file(\"x\"); }\n"
    ))
    .contains("err_rust_result_discard"));
    assert!(!ids(&eval_single("a.rs", "fn f() { let _ = 1 + 2; }\n"))
        .contains("err_rust_result_discard"));

    assert!(ids(&eval_single(
        "run.sh",
        "#!/usr/bin/env bash\necho a\necho b\n"
    ))
    .contains("err_shell_missing_strict_mode"));
    assert!(!ids(&eval_single(
        "run.sh",
        "#!/usr/bin/env bash\nset -euo pipefail\necho a\n"
    ))
    .contains("err_shell_missing_strict_mode"));
}

#[test]
fn category_2_crash_unwrap_all_five_rules_and_exclusions() {
    let prod = eval_single("src/lib.rs", "fn f(x: Option<i32>) -> i32 { x.unwrap() }\n");
    assert!(ids(&prod).contains("crash_rust_unwrap"));
    let safe_rs = concat!(
        "static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(\"a\").unwrap());\n",
        "#[cfg(test)]\nmod tests {\n  fn t() { Some(1).unwrap(); }\n}\n"
    );
    assert!(!ids(&eval_single("src/lib.rs", safe_rs)).contains("crash_rust_unwrap"));

    assert!(ids(&eval_single("A.swift", "let x = try! load()\n"))
        .contains("crash_swift_force_try_or_cast"));
    assert!(!ids(&eval_single("A.swift", "// let x = try! load()\n"))
        .contains("crash_swift_force_try_or_cast"));

    assert!(
        ids(&eval_single("A.kt", "val n = user!!.name\n")).contains("crash_kotlin_nonnull_assert")
    );
    assert!(!ids(&eval_single("A.kt", "val msg = \"hello!!\"\n"))
        .contains("crash_kotlin_nonnull_assert"));

    assert!(ids(&eval_single("a.ts", "const x = val as any;\n"))
        .contains("crash_ts_any_or_nonnull_chain"));
    assert!(
        ids(&eval_single("a.ts", "const y = a!.b!.c;\n")).contains("crash_ts_any_or_nonnull_chain")
    );
    assert!(!ids(&eval_single("a.ts", "const y = a?.b?.c;\n"))
        .contains("crash_ts_any_or_nonnull_chain"));

    assert!(
        ids(&eval_single("src/lib.rs", "fn f() { unimplemented!(); }\n"))
            .contains("crash_panic_or_fatal_in_prod")
    );
    assert!(ids(&eval_single(
        "A.swift",
        "func f() { fatalError(\"boom\") }\n"
    ))
    .contains("crash_panic_or_fatal_in_prod"));
    assert!(ids(&eval_single(
        "A.kt",
        &format!("fun f() {{ {}(\"later\") }}\n", concat!("TO", "DO"))
    ))
    .contains("crash_panic_or_fatal_in_prod"));
    assert!(ids(&eval_single("a.go", "func f() { panic(\"boom\") }\n"))
        .contains("crash_panic_or_fatal_in_prod"));
}

#[test]
fn category_3_encoding_locale_all_four_rules() {
    assert!(ids(&eval_single(
        "src/lib.rs",
        "fn f(name: &str) -> &str { &name[..4] }\n"
    ))
    .contains("enc_rust_byte_slice_panic"));
    assert!(!ids(&eval_single(
        "src/lib.rs",
        "fn f(name: &str) -> &str { if name.is_char_boundary(4) { &name[..4] } else { name } }\n",
    ))
    .contains("enc_rust_byte_slice_panic"));
    assert!(!ids(&eval_single(
        "src/lib.rs",
        "fn f(buf: &[u8]) -> &[u8] { &buf[..4] }\n"
    ))
    .contains("enc_rust_byte_slice_panic"));

    assert!(ids(&eval_single("a.py", "f = open('data.txt', 'r')\n"))
        .contains("enc_python_open_missing_utf8"));
    assert!(!ids(&eval_single("a.py", "f = open('data.bin', 'rb')\n"))
        .contains("enc_python_open_missing_utf8"));
    assert!(!ids(&eval_single(
        "a.py",
        "f = open('data.txt', 'r', encoding='utf-8')\n"
    ))
    .contains("enc_python_open_missing_utf8"));

    assert!(ids(&eval_single(
        "A.swift",
        "let df = DateFormatter()\ndf.dateFormat = \"yyyy\"\n"
    ))
    .contains("enc_locale_dependent_formatter"));
    assert!(!ids(&eval_single(
        "A.swift",
        "let df = DateFormatter()\ndf.locale = Locale(identifier: \"en_US_POSIX\")\n",
    ))
    .contains("enc_locale_dependent_formatter"));
    assert!(ids(&eval_single(
        "a.ts",
        "if (d.toLocaleString() === '2026') {}\n"
    ))
    .contains("enc_locale_dependent_formatter"));

    assert!(ids(&eval_single(
        "src/lib.rs",
        "fn f(b: Vec<u8>) { let _ = unsafe { String::from_utf8_unchecked(b) }; }\n"
    ))
    .contains("enc_lossy_unchecked_utf8"));
}

#[test]
fn category_4_concurrency_all_five_rules() {
    assert!(ids(&eval_single(
        "A.swift",
        "final class C: @unchecked Sendable {}\n"
    ))
    .contains("conc_swift_unchecked_sendable"));
    assert!(ids(&eval_single(
        "A.swift",
        "DispatchQueue.main.sync { work() }\n"
    ))
    .contains("conc_swift_main_sync_or_sleep"));

    let rs_async = "async fn job() {\n  std::thread::sleep(Duration::from_secs(1));\n}\n";
    assert!(ids(&eval_single("src/lib.rs", rs_async)).contains("conc_rust_blocking_in_async"));
    let rs_sync = "fn job() {\n  std::thread::sleep(Duration::from_secs(1));\n}\n";
    assert!(!ids(&eval_single("src/lib.rs", rs_sync)).contains("conc_rust_blocking_in_async"));

    assert!(ids(&eval_single(
        "a.ts",
        "const p = new Promise(async (res) => { res(1); });\n"
    ))
    .contains("conc_js_sync_io_or_async_promise"));
    assert!(ids(&eval_single(
        "a.ts",
        "async function load() {\n  return fs.readFileSync('x');\n}\n"
    ))
    .contains("conc_js_sync_io_or_async_promise"));

    let py_async = "async def fetch():\n    time.sleep(1)\n";
    assert!(ids(&eval_single("a.py", py_async)).contains("conc_python_async_blocking"));
    let py_sync = "def fetch():\n    time.sleep(1)\n";
    assert!(!ids(&eval_single("a.py", py_sync)).contains("conc_python_async_blocking"));
}

#[test]
fn category_5_bounds_timeout_all_four_rules() {
    assert!(ids(&eval_single(
        "a.py",
        "r = requests.get('https://example.invalid')\n"
    ))
    .contains("bound_http_missing_timeout"));
    assert!(!ids(&eval_single(
        "a.py",
        "r = requests.get('https://example.invalid', timeout=5)\n"
    ))
    .contains("bound_http_missing_timeout"));
    assert!(ids(&eval_single(
        "a.sh",
        "#!/usr/bin/env bash\nset -e\ncurl https://example.invalid\n"
    ))
    .contains("bound_http_missing_timeout"));
    assert!(!ids(&eval_single(
        "a.sh",
        "#!/usr/bin/env bash\nset -e\ncurl --max-time 5 https://example.invalid\n"
    ))
    .contains("bound_http_missing_timeout"));

    assert!(ids(&eval_single(
        "src/lib.rs",
        "fn f(mut r: impl Read) { let mut b = vec![]; r.read_to_end(&mut b).ok(); }\n"
    ))
    .contains("bound_unbounded_read"));
    assert!(!ids(&eval_single(
        "src/lib.rs",
        "fn f(r: impl Read) { let mut b = vec![]; r.take(1024).read_to_end(&mut b).ok(); }\n"
    ))
    .contains("bound_unbounded_read"));

    assert!(ids(&eval_single("a.py", "subprocess.run(['ls'])\n"))
        .contains("bound_subprocess_missing_timeout"));
    assert!(
        !ids(&eval_single("a.py", "subprocess.run(['ls'], timeout=10)\n"))
            .contains("bound_subprocess_missing_timeout")
    );

    let inf = "fn spin() {\n  loop {\n    step();\n  }\n}\n";
    assert!(ids(&eval_single("src/lib.rs", inf)).contains("bound_infinite_loop_no_exit"));
    let bounded = "fn spin() {\n  loop {\n    if done() { break; }\n  }\n}\n";
    assert!(!ids(&eval_single("src/lib.rs", bounded)).contains("bound_infinite_loop_no_exit"));
}

#[test]
fn category_6_security_web_all_six_rules() {
    assert!(ids(&eval_single(
        "a.py",
        "q = f\"SELECT * FROM users WHERE id = {uid}\"\n"
    ))
    .contains("sec_sql_string_interpolation"));
    assert!(!ids(&eval_single(
        "a.py",
        "q = \"SELECT * FROM users WHERE id = ?\"\n"
    ))
    .contains("sec_sql_string_interpolation"));

    assert!(ids(&eval_single(
        "a.py",
        "subprocess.run(cmd, shell=True, timeout=5)\n"
    ))
    .contains("sec_shell_injection"));
    assert!(ids(&eval_single("a.ts", "exec(`rm ${userInput}`);\n")).contains("sec_shell_injection"));

    assert!(ids(&eval_single(
        "a.html",
        "<script>el.innerHTML = user;</script>\n"
    ))
    .contains("sec_dom_xss_innerhtml"));
    assert!(
        !ids(&eval_single("a.html", "<!-- el.innerHTML = user; -->\n"))
            .contains("sec_dom_xss_innerhtml")
    );

    assert!(ids(&eval_single(
        "src/lib.rs",
        "let _ = TcpListener::bind(\"0.0.0.0:8080\");\n"
    ))
    .contains("sec_bind_all_interfaces"));
    assert!(!ids(&eval_single(
        "src/lib.rs",
        "let _ = TcpListener::bind(\"127.0.0.1:8080\");\n"
    ))
    .contains("sec_bind_all_interfaces"));

    assert!(ids(&eval_single(
        "a.py",
        "requests.get(url, verify=False, timeout=5)\n"
    ))
    .contains("sec_tls_verify_disabled"));

    assert!(
        ids(&eval_single("a.py", "data = yaml.load(raw)\n")).contains("sec_unsafe_deserialization")
    );
    assert!(!ids(&eval_single(
        "a.py",
        "data = yaml.load(raw, Loader=yaml.SafeLoader)\n"
    ))
    .contains("sec_unsafe_deserialization"));
}

#[test]
fn categories_7_8_9_10_remaining_rules_positive_and_negative() {
    let sym = "fn f(p: &Path) { if p.exists() { let _ = fs::remove_file(p); } }\n";
    assert!(ids(&eval_single("src/lib.rs", sym)).contains("fs_symlink_blind_exists"));
    let sym_ok = "fn f(p: &Path) { if fs::symlink_metadata(p).is_ok() && p.exists() { let _ = fs::remove_file(p); } }\n";
    assert!(!ids(&eval_single("src/lib.rs", sym_ok)).contains("fs_symlink_blind_exists"));

    assert!(
        ids(&eval_single("a.py", "zf.extractall(dest)\n")).contains("fs_archive_path_traversal")
    );
    assert!(
        !ids(&eval_single("a.py", "zf.extractall(dest, filter='data')\n"))
            .contains("fs_archive_path_traversal")
    );

    assert!(ids(&eval_single(
        "a.sh",
        "#!/usr/bin/env bash\nset -e\nchmod 777 out\n"
    ))
    .contains("fs_world_writable_perms"));
    assert!(ids(&eval_single(
        "a.sh",
        "#!/usr/bin/env bash\nset -e\nrm -rf $TARGET\n"
    ))
    .contains("fs_shell_unquoted_rm"));
    assert!(!ids(&eval_single(
        "a.sh",
        "#!/usr/bin/env bash\nset -e\nrm -rf \"$TARGET\"\n"
    ))
    .contains("fs_shell_unquoted_rm"));

    assert!(
        ids(&eval_single("src/lib.rs", "fn f() { unsafe { raw(); } }\n"))
            .contains("ffi_rust_unsafe_no_safety_comment")
    );
    assert!(!ids(&eval_single(
        "src/lib.rs",
        "fn f() {\n  // SAFETY: valid ptr\n  unsafe { raw(); }\n}\n"
    ))
    .contains("ffi_rust_unsafe_no_safety_comment"));

    assert!(ids(&eval_single(
        "src/lib.rs",
        "fn f(p: *mut c_char) { let _ = CString::from_raw(p); }\n"
    ))
    .contains("ffi_unchecked_raw_pointer"));
    assert!(!ids(&eval_single(
        "src/lib.rs",
        "fn f(p: *mut c_char) { if !p.is_null() { let _ = CString::from_raw(p); } }\n"
    ))
    .contains("ffi_unchecked_raw_pointer"));

    assert!(
        ids(&eval_single("a.ts", "setInterval(() => tick(), 1000);\n"))
            .contains("leak_timer_or_listener_no_cleanup")
    );
    assert!(!ids(&eval_single(
        "a.ts",
        "const id = setInterval(() => tick(), 1000); clearInterval(id);\n"
    ))
    .contains("leak_timer_or_listener_no_cleanup"));

    assert!(ids(&eval_single(
        "A.swift",
        "Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in self.tick() }\n"
    ))
    .contains("leak_swift_strong_self_observer"));
    assert!(!ids(&eval_single("A.swift", "Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in self?.tick() }\n"))
        .contains("leak_swift_strong_self_observer"));

    assert!(ids(&eval_single("a.ts", "if (x === NaN) {}\n")).contains("logic_nan_direct_compare"));
    assert!(
        ids(&eval_single("a.ts", "if (typeof x === 'undefind') {}\n"))
            .contains("logic_js_typeof_typo_or_bare_sort")
    );
    assert!(
        ids(&eval_single("a.ts", "nums.sort();\n")).contains("logic_js_typeof_typo_or_bare_sort")
    );
    assert!(ids(&eval_single(
        "src/lib.rs",
        "fn f(x: i32) { if x == x {} }\n"
    ))
    .contains("logic_trivial_condition"));
    assert!(!ids(&eval_single(
        "src/lib.rs",
        "fn f(a: i32, b: i32) { if a == b {} }\n"
    ))
    .contains("logic_trivial_condition"));
    assert!(
        ids(&eval_single("a.py", "def f():\n    breakpoint()\n")).contains("dbg_leftover_debugger")
    );
}

#[test]
fn diff_hunk_scoping_and_fix_commit_without_tests() {
    let tmp = TempDir::new();
    let repo = &tmp.0;
    git(repo, &["init", "-q"]);
    git(repo, &["config", "user.email", "test@example.invalid"]);
    git(repo, &["config", "user.name", "Test"]);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/app.rs"),
        "pub fn old(x: Option<i32>) -> i32 {\n    x.unwrap()\n}\npub fn ok() -> i32 {\n    1\n}\n",
    )
    .unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-qm", "fix: handle missing value"]);

    // Diff mode with zero edits and no --require-tests returns clean empty report.
    let clean_diff = evaluate(repo, &BugCheckOptions::default()).unwrap();
    assert_eq!(clean_diff.summary.total_findings, 0);
    assert_eq!(clean_diff.summary.files_scanned, 0);

    // Full mode catches both pre-existing unwrap and fix commit without tests.
    let full_rep = evaluate(
        repo,
        &BugCheckOptions {
            full: true,
            ..Default::default()
        },
    )
    .unwrap();
    let full_ids = ids(&full_rep.findings);
    assert!(full_ids.contains("crash_rust_unwrap"));
    assert!(full_ids.contains("dbg_fix_without_tests"));

    // Editing only line 5 does NOT report old line 2 unwrap in diff mode.
    fs::write(
        repo.join("src/app.rs"),
        "pub fn old(x: Option<i32>) -> i32 {\n    x.unwrap()\n}\npub fn ok() -> i32 {\n    2\n}\n",
    )
    .unwrap();
    let scoped = evaluate(repo, &BugCheckOptions::default()).unwrap();
    assert!(!ids(&scoped.findings).contains("crash_rust_unwrap"));
    assert!(ids(&scoped.findings).contains("dbg_fix_without_tests"));
}

#[cfg(unix)]
#[test]
fn bounded_tool_runner_enforces_timeout_and_pass() {
    let tmp = TempDir::new();
    let ok = tools::run_tool_bounded(
        &tmp.0,
        "true",
        "shell",
        Path::new("/usr/bin/true"),
        &[],
        Duration::from_secs(5),
        &[],
    );
    assert_eq!(ok.status, ToolStatus::Pass);

    let timed = tools::run_tool_bounded(
        &tmp.0,
        "sleep",
        "shell",
        Path::new("/bin/sleep"),
        &["5".into()],
        Duration::from_millis(200),
        &[],
    );
    assert_eq!(timed.status, ToolStatus::Timeout);
}

#[test]
fn audit_regressions_base_injection_utf8_lifetime_cfg_test_and_masks() {
    let tmp = TempDir::new();
    let repo = &tmp.0;
    git(repo, &["init", "-q"]);
    git(repo, &["config", "user.email", "t@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);
    fs::create_dir_all(repo.join("sub")).unwrap();
    fs::write(repo.join("sub/한글.rs"), "pub fn ok() {}\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-q", "-m", "init"]);

    let out_file = repo.join("injected.txt");
    let inj = format!("--output={}", out_file.display());
    assert!(evaluate(
        repo,
        &BugCheckOptions {
            base: Some(&inj),
            ..Default::default()
        }
    )
    .is_err());
    assert!(!out_file.exists());
    assert!(evaluate(
        repo,
        &BugCheckOptions {
            base: Some("missing-ref"),
            ..Default::default()
        }
    )
    .is_err());

    fs::write(
        repo.join("sub/한글.rs"),
        "pub fn bad(s: &'static str, o: Option<i32>) -> i32 { o.unwrap() }\n",
    )
    .unwrap();
    let sub = evaluate(&repo.join("sub"), &BugCheckOptions::default()).unwrap();
    assert!(ids(&sub.findings).contains("crash_rust_unwrap"));

    let f_bug = eval_single(
        "src/bug_check/auth.rs",
        "pub fn u(b: Vec<u8>) { let _ = unsafe { String::from_utf8_unchecked(b) }; }\n",
    );
    assert!(ids(&f_bug).contains("enc_lossy_unchecked_utf8"));

    let cfg = eval_single(
        "src/lib.rs",
        "#[cfg(test)] use foo::bar;\npub fn bad(b: Vec<u8>) { let _ = unsafe { String::from_utf8_unchecked(b) }; }\n#[cfg(all(test, unix))]\nmod t { fn x() { let _ = Some(1).unwrap(); } }\n",
    );
    assert!(ids(&cfg).contains("enc_lossy_unchecked_utf8"));
    assert!(!ids(&cfg).contains("crash_rust_unwrap"));

    assert!(!ids(&eval_single(
        "a.rs",
        "pub fn m(x: u32) -> u32 { x & 0o777 }\n"
    ))
    .contains("fs_world_writable_perms"));
    assert!(ids(&eval_single(
        "a.sh",
        "#!/usr/bin/env bash\nset -euo pipefail\nchmod 777 foo\n"
    ))
    .contains("fs_world_writable_perms"));
    assert!(ids(&eval_single("a.py", "f = open('bar')\n")).contains("enc_python_open_missing_utf8"));
    assert!(eval_single("a.fish", "#!/usr/bin/env fish\necho hi\necho bye\n").is_empty());
    let async_ok = eval_single(
        "a.rs",
        "pub async fn ok() { spawn_blocking(|| { let _ = std::fs::read(\"x\"); }); }\n",
    );
    assert!(!ids(&async_ok).contains("conc_rust_blocking_in_async"));
    assert!(!ids(&eval_single(
        "a.rs",
        "fn modify(x: i32) -> i32 { if x == 1 { 1 } else { 2 } }\n"
    ))
    .contains("logic_trivial_condition"));
}

#[test]
fn dogfood_false_positive_regressions() {
    assert!(!ids(&eval_single(
        "a.rs",
        "pub const MSG: &str = \"avoid x == NaN and y != NaN\";\n"
    ))
    .contains("logic_nan_direct_compare"));
    assert!(ids(&eval_single(
        "a.rs",
        "pub fn bad(x: f64) -> bool { x == f64::NAN }\n"
    ))
    .contains("logic_nan_direct_compare"));
    assert!(!ids(&eval_single(
        "a.rs",
        "pub fn quote(b: u8) -> bool { if b == b'\"' || b == b'\\r' { true } else { false } }\n"
    ))
    .contains("logic_trivial_condition"));
    assert!(!ids(&eval_single(
        "a.sh",
        "#!/bin/bash\nset -euo pipefail\nif ! [[ $(cat f 2>/dev/null || true) == \"$p\" ]]; then echo x; fi\n"
    ))
    .contains("logic_trivial_condition"));
    assert!(ids(&eval_single(
        "a.rs",
        "pub fn bad(x: i32) -> bool { if x == x { true } else { false } }\n"
    ))
    .contains("logic_trivial_condition"));
    assert!(!ids(&eval_single(
        "a.rs",
        "pub fn split(rest: &str) -> &str { if let Some(i) = rest.find(\"x\") { &rest[..i] } else { rest } }\n"
    ))
    .contains("enc_rust_byte_slice_panic"));
    assert!(ids(&eval_single(
        "a.rs",
        "pub fn bad_slice(s: &str, n: usize) -> &str { &s[..n] }\n"
    ))
    .contains("enc_rust_byte_slice_panic"));
    assert!(!ids(&eval_single(
        "a.rs",
        "pub type LogFn = unsafe extern \"C\" fn(level: i32);\n"
    ))
    .contains("ffi_rust_unsafe_no_safety_comment"));
    assert!(ids(&eval_single(
        "a.rs",
        "pub fn deref(p: *const i32) -> i32 { unsafe { *p } }\n"
    ))
    .contains("ffi_rust_unsafe_no_safety_comment"));

    // Guarded regression checks for audit P1 #2 and #4.
    assert!(ids(&eval_single(
        "a.rs",
        "static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(\"a\").unwrap());\npub fn bad(p: &str) -> String { std::fs::read_to_string(p).unwrap() }\n"
    ))
    .contains("crash_rust_unwrap"));
    assert!(ids(&eval_single(
        "a.rs",
        "pub fn bad_slice(data: &str, n: usize) -> &str { &data[..n] }\n"
    ))
    .contains("enc_rust_byte_slice_panic"));
    assert!(ids(&eval_single(
        "a.rs",
        "pub fn u(p: *const i32) -> i32 { let _s = \"SAFETY: decoy\"; unsafe { *p } }\n"
    ))
    .contains("ffi_rust_unsafe_no_safety_comment"));
    assert!(ids(&eval_single(
        "a.py",
        "import subprocess\nsubprocess.run(f'sh -c {x}')\n"
    ))
    .contains("sec_shell_injection"));
    assert!(ids(&eval_single(
        "a.sh",
        "#!/bin/bash\nset -euo pipefail\ncurl -mode fast https://example.com\n"
    ))
    .contains("bound_http_missing_timeout"));

    // Verify --cached scans staged index bytes rather than altered working tree.
    let tmp = TempDir::new();
    let repo = &tmp.0;
    git(repo, &["init", "-q"]);
    git(repo, &["config", "user.email", "t@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);
    fs::write(repo.join("lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
    git(repo, &["add", "lib.rs"]);
    git(repo, &["commit", "-q", "-m", "init"]);
    fs::write(
        repo.join("lib.rs"),
        "pub fn bad(o: Option<i32>) -> i32 { o.unwrap() }\n",
    )
    .unwrap();
    git(repo, &["add", "lib.rs"]);
    // Overwrite working tree with clean code while buggy line stays staged.
    fs::write(
        repo.join("lib.rs"),
        "pub fn ok(o: Option<i32>) -> i32 { o.unwrap_or(0) }\n",
    )
    .unwrap();
    let cached_rep = evaluate(
        repo,
        &BugCheckOptions {
            cached: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(ids(&cached_rep.findings).contains("crash_rust_unwrap"));
}

#[test]
fn multiline_string_with_braces_in_cfg_test_does_not_leak_unwrap() {
    let rs = concat!(
        "pub fn ok(x: Option<i32>) -> i32 { x.unwrap_or(0) }\n",
        "\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    #[test]\n",
        "    fn writes_struct_fixture() {\n",
        "        let _body = \"pub struct Flags {\\n\\\n",
        "             a: bool,\\n\\\n",
        "             b: bool,\\n\\\n",
        "             c: bool,\\n\\\n",
        "             d: bool,\\n\\\n",
        "             }\\n\";\n",
        "        assert_eq!(Some(1).unwrap(), 1);\n",
        "    }\n",
        "\n",
        "    #[test]\n",
        "    fn second_test_also_stays_inside_cfg_test() {\n",
        "        let v = Some(42).unwrap();\n",
        "        assert_eq!(v, 42);\n",
        "    }\n",
        "}\n",
    );
    let findings = eval_single("src/garden_like.rs", rs);
    assert!(
        !ids(&findings).contains("crash_rust_unwrap"),
        "unexpected findings: {findings:?}"
    );
}

#[cfg(unix)]
#[test]
fn bug_check_tools_never_executes_repo_local_node_modules_bin_tsc() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new();
    let repo = &tmp.0;
    fs::write(repo.join("tsconfig.json"), "{}\n").unwrap();
    let marker = repo.join("pwned-by-local-tsc.txt");
    let local_bin = repo.join("node_modules/.bin");
    fs::create_dir_all(&local_bin).unwrap();
    let fake_tsc = local_bin.join("tsc");
    fs::write(
        &fake_tsc,
        format!("#!/bin/sh\necho PWNED > \"{}\"\nexit 0\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&fake_tsc, fs::Permissions::from_mode(0o755)).unwrap();

    let _rep = evaluate(
        repo,
        &BugCheckOptions {
            full: true,
            tools: true,
            timeout_sec: 10,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        !marker.exists(),
        "bug_check --tools must never execute node_modules/.bin/tsc"
    );
}

#[cfg(unix)]
#[test]
fn bug_check_tools_rejects_fake_tsc_inside_repo_even_on_absolute_path() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new();
    let repo = &tmp.0;
    let evil_bin = repo.join("evil-bin");
    fs::create_dir_all(&evil_bin).unwrap();
    let marker = repo.join("pwned-abs-path-tsc.txt");
    let fake_tsc = evil_bin.join("tsc");
    fs::write(
        &fake_tsc,
        format!("#!/bin/sh\necho PWNED > \"{}\"\nexit 0\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&fake_tsc, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. resolve_tool_in_path rejects fake tsc when repo/evil-bin is an absolute PATH entry.
    let only_evil = std::env::join_paths([&evil_bin]).unwrap();
    assert_eq!(
        tools::resolve_tool_in_path("tsc", repo, Some(&only_evil)),
        None
    );

    // 2. When a safe external dir follows evil-bin in PATH, the safe binary is selected instead.
    let safe_dir = TempDir::new();
    let safe_tsc = safe_dir.0.join("tsc");
    fs::write(&safe_tsc, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&safe_tsc, fs::Permissions::from_mode(0o755)).unwrap();
    let mixed = std::env::join_paths([&evil_bin, &safe_dir.0]).unwrap();
    assert_eq!(
        tools::resolve_tool_in_path("tsc", repo, Some(&mixed)),
        Some(safe_tsc)
    );

    // 3. run_tool_bounded directly refuses executing a binary inside repo.
    let res = tools::run_tool_bounded(
        repo,
        "tsc --noEmit",
        "js_ts",
        &fake_tsc,
        &["--noEmit".into()],
        Duration::from_secs(5),
        &[],
    );
    assert_eq!(res.status, ToolStatus::Fail);
    assert!(!marker.exists());
}
