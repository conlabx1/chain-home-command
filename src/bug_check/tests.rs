use super::*;
use crate::test_support::TempDir;
#[cfg(unix)]
use std::time::Duration;
use std::{collections::BTreeSet, fs};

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

#[test]
fn registry_has_exact_42_unique_rules_across_10_categories() {
    let all = rules::all_rules();
    assert_eq!(all.len(), 42);
    let unique: BTreeSet<&str> = all.iter().map(|r| r.id).collect();
    assert_eq!(unique.len(), 42);
    let cats: BTreeSet<&str> = all.iter().map(|r| r.category).collect();
    assert_eq!(cats.len(), 10);
}

// One row per fixture, grouped by expected rule.
#[rustfmt::skip]
const CASES: &[(&str, &str, bool, &str)] = &[
    ("err_empty_catch", "a.ts", true, "try { run(); } catch (e) {\n  // silent\n}\n"),
    ("err_empty_catch", "a.ts", false, "try { run(); } catch (e) { console.error(e); }\n"),
    ("err_python_bare_except_pass", "a.py", true, "try:\n    work()\nexcept ValueError:\n    pass\n"),
    ("err_python_bare_except_pass", "a.py", true, "try:\n    work()\nexcept:\n    log()\n"),
    ("err_python_bare_except_pass", "a.py", false, "try:\n    work()\nexcept ValueError as e:\n    log(e)\n"),
    ("err_swift_try_optional_discard", "A.swift", true, "_ = try? save()\n"),
    ("err_swift_try_optional_discard", "ATests.swift", false, "_ = try? save()\n"),
    ("err_rust_result_discard", "a.rs", true, "fn f() { let _ = fs::remove_file(\"x\"); }\n"),
    ("err_rust_result_discard", "a.rs", false, "fn f() { let _ = 1 + 2; }\n"),
    ("err_shell_missing_strict_mode", "run.sh", true, "#!/usr/bin/env bash\necho a\necho b\n"),
    ("err_shell_missing_strict_mode", "run.sh", false, "#!/usr/bin/env bash\nset -euo pipefail\necho a\n"),
    ("crash_rust_unwrap", "src/lib.rs", true, "fn f(x: Option<i32>) -> i32 { x.unwrap() }\n"),
    ("crash_rust_unwrap", "src/lib.rs", false, "static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(\"a\").unwrap());\n#[cfg(test)]\nmod tests {\n  fn t() { Some(1).unwrap(); }\n}\n"),
    ("crash_rust_unwrap", "a.rs", true, "static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(\"a\").unwrap());\npub fn bad(p: &str) -> String { std::fs::read_to_string(p).unwrap() }\n"),
    ("crash_swift_force_try_or_cast", "A.swift", true, "let x = try! load()\n"),
    ("crash_swift_force_try_or_cast", "A.swift", false, "// let x = try! load()\n"),
    ("crash_kotlin_nonnull_assert", "A.kt", true, "val n = user!!.name\n"),
    ("crash_kotlin_nonnull_assert", "A.kt", false, "val msg = \"hello!!\"\n"),
    ("crash_ts_any_or_nonnull_chain", "a.ts", true, "const x = val as any;\n"),
    ("crash_ts_any_or_nonnull_chain", "a.ts", true, "const y = a!.b!.c;\n"),
    ("crash_ts_any_or_nonnull_chain", "a.ts", false, "const y = a?.b?.c;\n"),
    ("crash_panic_or_fatal_in_prod", "src/lib.rs", true, "fn f() { unimplemented!(); }\n"),
    ("crash_panic_or_fatal_in_prod", "A.swift", true, "func f() { fatalError(\"boom\") }\n"),
    ("crash_panic_or_fatal_in_prod", "A.kt", true, concat!("fun f() { TO", "DO(\"later\") }\n")),
    ("crash_panic_or_fatal_in_prod", "a.go", true, "func f() { panic(\"boom\") }\n"),
    ("enc_rust_byte_slice_panic", "src/lib.rs", true, "fn f(name: &str) -> &str { &name[..4] }\n"),
    ("enc_rust_byte_slice_panic", "src/lib.rs", false, "fn f(name: &str) -> &str { if name.is_char_boundary(4) { &name[..4] } else { name } }\n"),
    ("enc_rust_byte_slice_panic", "src/lib.rs", false, "fn f(buf: &[u8]) -> &[u8] { &buf[..4] }\n"),
    ("enc_rust_byte_slice_panic", "a.rs", false, "pub fn split(rest: &str) -> &str { if let Some(i) = rest.find(\"x\") { &rest[..i] } else { rest } }\n"),
    ("enc_rust_byte_slice_panic", "a.rs", true, "pub fn bad_slice(s: &str, n: usize) -> &str { &s[..n] }\n"),
    ("enc_rust_byte_slice_panic", "a.rs", true, "pub fn bad_slice(data: &str, n: usize) -> &str { &data[..n] }\n"),
    ("enc_python_open_missing_utf8", "a.py", true, "f = open('data.txt', 'r')\n"),
    ("enc_python_open_missing_utf8", "a.py", false, "f = open('data.bin', 'rb')\n"),
    ("enc_python_open_missing_utf8", "a.py", false, "f = open('data.txt', 'r', encoding='utf-8')\n"),
    ("enc_python_open_missing_utf8", "a.py", true, "f = open('bar')\n"),
    ("enc_locale_dependent_formatter", "A.swift", true, "let df = DateFormatter()\ndf.dateFormat = \"yyyy\"\n"),
    ("enc_locale_dependent_formatter", "A.swift", false, "let df = DateFormatter()\ndf.locale = Locale(identifier: \"en_US_POSIX\")\n"),
    ("enc_locale_dependent_formatter", "a.ts", true, "if (d.toLocaleString() === '2026') {}\n"),
    ("enc_lossy_unchecked_utf8", "src/lib.rs", true, "fn f(b: Vec<u8>) { let _ = unsafe { String::from_utf8_unchecked(b) }; }\n"),
    ("enc_lossy_unchecked_utf8", "src/bug_check/auth.rs", true, "pub fn u(b: Vec<u8>) { let _ = unsafe { String::from_utf8_unchecked(b) }; }\n"),
    ("conc_swift_unchecked_sendable", "A.swift", true, "final class C: @unchecked Sendable {}\n"),
    ("conc_swift_main_sync_or_sleep", "A.swift", true, "DispatchQueue.main.sync { work() }\n"),
    ("conc_rust_blocking_in_async", "src/lib.rs", true, "async fn job() {\n  std::thread::sleep(Duration::from_secs(1));\n}\n"),
    ("conc_rust_blocking_in_async", "src/lib.rs", false, "fn job() {\n  std::thread::sleep(Duration::from_secs(1));\n}\n"),
    ("conc_rust_blocking_in_async", "a.rs", false, "pub async fn ok() { spawn_blocking(|| { let _ = std::fs::read(\"x\"); }); }\n"),
    ("conc_js_sync_io_or_async_promise", "a.ts", true, "const p = new Promise(async (res) => { res(1); });\n"),
    ("conc_js_sync_io_or_async_promise", "a.ts", true, "async function load() {\n  return fs.readFileSync('x');\n}\n"),
    ("conc_python_async_blocking", "a.py", true, "async def fetch():\n    time.sleep(1)\n"),
    ("conc_python_async_blocking", "a.py", false, "def fetch():\n    time.sleep(1)\n"),
    ("bound_http_missing_timeout", "a.py", true, "r = requests.get('https://example.invalid')\n"),
    ("bound_http_missing_timeout", "a.py", false, "r = requests.get('https://example.invalid', timeout=5)\n"),
    ("bound_http_missing_timeout", "a.sh", true, "#!/usr/bin/env bash\nset -e\ncurl https://example.invalid\n"),
    ("bound_http_missing_timeout", "a.sh", false, "#!/usr/bin/env bash\nset -e\ncurl --max-time 5 https://example.invalid\n"),
    ("bound_http_missing_timeout", "a.sh", true, "#!/bin/bash\nset -euo pipefail\ncurl -mode fast https://example.com\n"),
    ("bound_unbounded_read", "src/lib.rs", true, "fn f(mut r: impl Read) { let mut b = vec![]; r.read_to_end(&mut b).ok(); }\n"),
    ("bound_unbounded_read", "src/lib.rs", false, "fn f(r: impl Read) { let mut b = vec![]; r.take(1024).read_to_end(&mut b).ok(); }\n"),
    ("bound_subprocess_missing_timeout", "a.py", true, "subprocess.run(['ls'])\n"),
    ("bound_subprocess_missing_timeout", "a.py", false, "subprocess.run(['ls'], timeout=10)\n"),
    ("bound_infinite_loop_no_exit", "src/lib.rs", true, "fn spin() {\n  loop {\n    step();\n  }\n}\n"),
    ("bound_infinite_loop_no_exit", "src/lib.rs", false, "fn spin() {\n  loop {\n    if done() { break; }\n  }\n}\n"),
    ("sec_sql_string_interpolation", "a.py", true, "q = f\"SELECT * FROM users WHERE id = {uid}\"\n"),
    ("sec_sql_string_interpolation", "a.py", false, "q = \"SELECT * FROM users WHERE id = ?\"\n"),
    ("sec_shell_injection", "a.py", true, "subprocess.run(cmd, shell=True, timeout=5)\n"),
    ("sec_shell_injection", "a.ts", true, "exec(`rm ${userInput}`);\n"),
    ("sec_shell_injection", "a.py", true, "import subprocess\nsubprocess.run(f'sh -c {x}')\n"),
    ("sec_dom_xss_innerhtml", "a.html", true, "<script>el.innerHTML = user;</script>\n"),
    ("sec_dom_xss_innerhtml", "a.html", false, "<!-- el.innerHTML = user; -->\n"),
    ("sec_bind_all_interfaces", "src/lib.rs", true, "let _ = TcpListener::bind(\"0.0.0.0:8080\");\n"),
    ("sec_bind_all_interfaces", "src/lib.rs", false, "let _ = TcpListener::bind(\"127.0.0.1:8080\");\n"),
    ("sec_tls_verify_disabled", "a.py", true, "requests.get(url, verify=False, timeout=5)\n"),
    ("sec_unsafe_deserialization", "a.py", true, "data = yaml.load(raw)\n"),
    ("sec_unsafe_deserialization", "a.py", false, "data = yaml.load(raw, Loader=yaml.SafeLoader)\n"),
    ("fs_symlink_blind_exists", "src/lib.rs", true, "fn f(p: &Path) { if p.exists() { let _ = fs::remove_file(p); } }\n"),
    ("fs_symlink_blind_exists", "src/lib.rs", false, "fn f(p: &Path) { if fs::symlink_metadata(p).is_ok() && p.exists() { let _ = fs::remove_file(p); } }\n"),
    ("fs_archive_path_traversal", "a.py", true, "zf.extractall(dest)\n"),
    ("fs_archive_path_traversal", "a.py", false, "zf.extractall(dest, filter='data')\n"),
    ("fs_world_writable_perms", "a.sh", true, "#!/usr/bin/env bash\nset -e\nchmod 777 out\n"),
    ("fs_world_writable_perms", "a.rs", false, "pub fn m(x: u32) -> u32 { x & 0o777 }\n"),
    ("fs_world_writable_perms", "a.sh", true, "#!/usr/bin/env bash\nset -euo pipefail\nchmod 777 foo\n"),
    ("fs_shell_unquoted_rm", "a.sh", true, "#!/usr/bin/env bash\nset -e\nrm -rf $TARGET\n"),
    ("fs_shell_unquoted_rm", "a.sh", false, "#!/usr/bin/env bash\nset -e\nrm -rf \"$TARGET\"\n"),
    ("ffi_rust_unsafe_no_safety_comment", "src/lib.rs", true, "fn f() { unsafe { raw(); } }\n"),
    ("ffi_rust_unsafe_no_safety_comment", "src/lib.rs", false, "fn f() {\n  // SAFETY: valid ptr\n  unsafe { raw(); }\n}\n"),
    ("ffi_rust_unsafe_no_safety_comment", "a.rs", false, "pub type LogFn = unsafe extern \"C\" fn(level: i32);\n"),
    ("ffi_rust_unsafe_no_safety_comment", "a.rs", true, "pub fn deref(p: *const i32) -> i32 { unsafe { *p } }\n"),
    ("ffi_rust_unsafe_no_safety_comment", "a.rs", true, "pub fn u(p: *const i32) -> i32 { let _s = \"SAFETY: decoy\"; unsafe { *p } }\n"),
    ("ffi_unchecked_raw_pointer", "src/lib.rs", true, "fn f(p: *mut c_char) { let _ = CString::from_raw(p); }\n"),
    ("ffi_unchecked_raw_pointer", "src/lib.rs", false, "fn f(p: *mut c_char) { if !p.is_null() { let _ = CString::from_raw(p); } }\n"),
    ("leak_timer_or_listener_no_cleanup", "a.ts", true, "setInterval(() => tick(), 1000);\n"),
    ("leak_timer_or_listener_no_cleanup", "a.ts", false, "const id = setInterval(() => tick(), 1000); clearInterval(id);\n"),
    ("leak_swift_strong_self_observer", "A.swift", true, "Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in self.tick() }\n"),
    ("leak_swift_strong_self_observer", "A.swift", false, "Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in self?.tick() }\n"),
    ("logic_nan_direct_compare", "a.ts", true, "if (x === NaN) {}\n"),
    ("logic_nan_direct_compare", "a.rs", false, "pub const MSG: &str = \"avoid x == NaN and y != NaN\";\n"),
    ("logic_nan_direct_compare", "a.rs", true, "pub fn bad(x: f64) -> bool { x == f64::NAN }\n"),
    ("logic_js_typeof_typo_or_bare_sort", "a.ts", true, "if (typeof x === 'undefind') {}\n"),
    ("logic_js_typeof_typo_or_bare_sort", "a.ts", true, "nums.sort();\n"),
    ("logic_trivial_condition", "src/lib.rs", true, "fn f(x: i32) { if x == x {} }\n"),
    ("logic_trivial_condition", "src/lib.rs", false, "fn f(a: i32, b: i32) { if a == b {} }\n"),
    ("logic_trivial_condition", "a.rs", false, "fn modify(x: i32) -> i32 { if x == 1 { 1 } else { 2 } }\n"),
    ("logic_trivial_condition", "a.rs", false, "pub fn quote(b: u8) -> bool { if b == b'\"' || b == b'\\r' { true } else { false } }\n"),
    ("logic_trivial_condition", "a.sh", false, "#!/bin/bash\nset -euo pipefail\nif ! [[ $(cat f 2>/dev/null || true) == \"$p\" ]]; then echo x; fi\n"),
    ("logic_trivial_condition", "a.rs", true, "pub fn bad(x: i32) -> bool { if x == x { true } else { false } }\n"),
    ("dbg_leftover_debugger", "a.py", true, "def f():\n    breakpoint()\n"),
];

#[test]
fn rule_fixtures() {
    for &(rule, path, expected, source) in CASES {
        assert_eq!(
            ids(&eval_single(path, source)).contains(rule),
            expected,
            "{rule} {path}: {source}"
        );
    }
    let covered: BTreeSet<_> = CASES.iter().filter(|row| row.2).map(|row| row.0).collect();
    assert_eq!(covered.len(), 41); // dbg_fix_without_tests needs Git history.
}

#[test]
fn git_diff_scope_revision_validation_and_index() {
    let tmp = TempDir::new();
    let root = &tmp.0;
    tmp.git(&["init", "-q"]);
    let sub = root.join("sub");
    fs::create_dir(&sub).unwrap();
    let path = sub.join("한글.rs");
    let original = "fn old(x: Option<i32>) -> i32 {\n x.unwrap()\n}\nfn ok() -> i32 {\n 1\n}\n";
    fs::write(&path, original).unwrap();
    tmp.commit_all("fix: handle missing value");
    let run = |full, cached| {
        let opts = BugCheckOptions {
            full,
            cached,
            ..Default::default()
        };
        evaluate(root, &opts).unwrap()
    };
    let clean = run(false, false).summary;
    assert_eq!((clean.total_findings, clean.files_scanned), (0, 0));
    let all = ids(&run(true, false).findings);
    assert!(all.contains("dbg_fix_without_tests") && all.contains("crash_rust_unwrap"));
    fs::write(&path, original.replace(" 1\n", " 2\n")).unwrap();
    let scoped = ids(&run(false, false).findings);
    assert!(scoped.contains("dbg_fix_without_tests") && !scoped.contains("crash_rust_unwrap"));

    let output = root.join("injected.txt");
    let injected = format!("--output={}", output.display());
    for base in [injected.as_str(), "missing-ref"] {
        let opts = BugCheckOptions {
            base: Some(base),
            ..Default::default()
        };
        assert!(evaluate(root, &opts).is_err());
    }
    assert!(!output.exists());
    let buggy = "fn bad(s: &'static str, o: Option<i32>) -> i32 { o.unwrap() }\n";
    fs::write(&path, buggy).unwrap();
    let nested = evaluate(&sub, &Default::default()).unwrap();
    assert!(ids(&nested.findings).contains("crash_rust_unwrap"));
    tmp.git(&["add", "sub/한글.rs"]);
    fs::write(&path, buggy.replace("unwrap()", "unwrap_or(0)")).unwrap();
    assert!(ids(&run(false, true).findings).contains("crash_rust_unwrap"));
}

#[test]
fn cfg_test_boundaries_and_non_shell_shebang() {
    let source = r#"#[cfg(test)] use foo::bar;
pub fn bad(b: Vec<u8>) { let _ = unsafe { String::from_utf8_unchecked(b) }; }
#[cfg(all(test, unix))]
mod t { fn x() { let _ = Some(1).unwrap(); } }
#[cfg(test)]
mod tests {
    #[test]
    fn first() {
        let _body = "pub struct Flags {\n\
            a: bool,\n\
            b: bool,\n\
            }\n";
        Some(1).unwrap();
    }
    #[test]
    fn second() { Some(42).unwrap(); }
}
"#;
    let hits = ids(&eval_single("src/lib.rs", source));
    assert!(hits.contains("enc_lossy_unchecked_utf8"));
    assert!(!hits.contains("crash_rust_unwrap"));
    assert!(eval_single("a.fish", "#!/usr/bin/env fish\necho hi\necho bye\n").is_empty());
}

#[cfg(unix)]
#[test]
fn bounded_tools_reject_repo_executables_and_enforce_timeout() {
    use std::os::unix::fs::PermissionsExt;
    use ToolStatus::{Fail, Pass, Timeout};
    let repo = TempDir::new();
    let root = &repo.0;
    let exec = |bin: &Path, args: &[String], ms| {
        let timeout = Duration::from_millis(ms);
        tools::run_tool_bounded(root, "probe", "shell", bin, args, timeout, &[]).status
    };
    assert_eq!(exec(Path::new("/usr/bin/true"), &[], 5000), Pass);
    assert_eq!(exec(Path::new("/bin/sleep"), &["5".into()], 200), Timeout);

    let marker = root.join("executed");
    let fake = format!("#!/bin/sh\necho PWNED > \"{}\"\nexit 0\n", marker.display());
    let install = |dir: &Path, body: &str| {
        fs::create_dir_all(dir).unwrap();
        let bin = dir.join("tsc");
        fs::write(&bin, body).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        bin
    };
    install(&root.join("node_modules/.bin"), &fake);
    fs::write(root.join("tsconfig.json"), "{}").unwrap();
    let opts = BugCheckOptions {
        full: true,
        tools: true,
        timeout_sec: 10,
        ..Default::default()
    };
    evaluate(root, &opts).unwrap();
    let local = root.join("evil-bin");
    let bad = install(&local, &fake);
    let external = TempDir::new();
    let safe = install(&external.0, "#!/bin/sh\nexit 0\n");
    let resolve = |dirs: &[&Path]| {
        let path = std::env::join_paths(dirs).unwrap();
        tools::resolve_tool_in_path("tsc", root, Some(&path))
    };
    assert_eq!(resolve(&[&local]), None);
    assert_eq!(resolve(&[&local, &external.0]), Some(safe));
    assert_eq!(exec(&bad, &["--noEmit".into()], 5000), Fail);
    assert!(!marker.exists());
}
