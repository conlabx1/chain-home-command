use super::*;
use crate::test_support::TempDir;

fn init_repo() -> TempDir {
    let dir = TempDir::new();
    dir.git(&["init", "-q"]);
    dir.git(&["config", "core.autocrlf", "false"]);
    fs::create_dir_all(dir.0.join("src")).unwrap();
    fs::write(dir.0.join("src/lib.rs"), "pub fn x() -> i32 { 1 }\n").unwrap();
    dir.git(&["add", "-A"]);
    dir.git(&["config", "user.name", "Test"]);
    dir.git(&["config", "user.email", "test@example.invalid"]);
    dir.git(&["commit", "-qm", "init"]);
    dir
}

use AttestationFreshness::*;
use GateSource::{CliAdvisory, TrustedVerifyCmd};
const CMD: &str = "cargo test";

fn make_attestation(root: &Path, source: GateSource, dirty: bool) -> VerificationAttestation {
    let fp = capture_tree_fingerprint(root).unwrap();
    let cmd = if source == TrustedVerifyCmd {
        CMD
    } else {
        "true"
    };
    let valid = !dirty;
    let official = source == GateSource::TrustedVerifyCmd && valid;
    VerificationAttestation {
        run_id: "ORCH-TEST-0001".into(),
        timestamp: 1_700_000_000,
        repo_hash: repo_hash(root),
        source,
        official,
        valid,
        dirty_during_verify: dirty,
        execution_mode: VerifyExecutionMode::InPlace,
        tree_hash: fp.tree_hash,
        exclude_hash: fp.exclude_hash,
        cmd_hash: compute_cmd_hash(source, cmd, Some(CMD)),
        exit_code: 0,
        timed_out: false,
        test_files_changed: false,
        receipt_sig: None,
        receipt_key_id: None,
    }
}

#[test]
fn fingerprint_invalidation_covers_tracked_untracked_gitignore_and_exclude() {
    let repo = init_repo();
    let state = TempDir::new();
    let fresh = |cmd| check_attestation_freshness(&state.0, &repo.0, cmd).unwrap();
    let trusted = Some(CMD);
    assert_eq!(fresh(trusted), Missing);
    let att = make_attestation(&repo.0, TrustedVerifyCmd, false);
    assert!(att.official);
    save_attestation(&state.0, &att).unwrap();
    for _ in 0..20 {
        assert_eq!(fresh(trusted), FreshOfficial);
    }
    for path in ["src/lib.rs", "extra.rs", ".gitignore", ".git/info/exclude"] {
        let path = repo.0.join(path);
        let original = fs::read(&path).ok();
        fs::write(&path, "*.tmp\n").unwrap();
        assert_eq!(fresh(trusted), Stale);
        match original {
            Some(data) => fs::write(path, data).unwrap(),
            None => fs::remove_file(path).unwrap(),
        }
        assert_eq!(fresh(trusted), FreshOfficial);
    }
    for cmd in [Some("cargo test --all"), None] {
        assert_eq!(fresh(cmd), Stale);
    }
    for (src, dirty, expected) in [
        (TrustedVerifyCmd, true, Stale),
        (CliAdvisory, false, FreshAdvisory),
    ] {
        let att = make_attestation(&repo.0, src, dirty);
        assert!(!att.official && att.valid != dirty && att.dirty_during_verify == dirty);
        save_attestation(&state.0, &att).unwrap();
        assert_eq!(fresh(trusted), expected);
    }
}

#[test]
fn clean_checkout_materializes_tracked_and_untracked_without_ignored_files() {
    let repo = init_repo();
    fs::write(repo.0.join(".gitignore"), "ignored.cache\n").unwrap();
    fs::write(repo.0.join("ignored.cache"), "stale cache").unwrap();
    fs::write(repo.0.join("src/lib.rs"), "pub fn x() -> i32 { 42 }\n").unwrap();
    fs::write(repo.0.join("src/new.rs"), "pub fn y() {}\n").unwrap();

    let (checkout, fp) = prepare_clean_checkout(&repo.0).unwrap();
    assert_eq!(
        fs::read_to_string(checkout.path().join("src/lib.rs")).unwrap(),
        "pub fn x() -> i32 { 42 }\n"
    );
    assert!(checkout.path().join("src/new.rs").is_file());
    assert!(!checkout.path().join("ignored.cache").exists());
    assert_eq!(fp, capture_tree_fingerprint(&repo.0).unwrap());
    let saved_path = checkout.path().to_path_buf();
    drop(checkout);
    assert!(!saved_path.exists());
}

#[test]
fn bounded_excludes_hash_the_last_byte_and_reject_oversize_and_non_files() {
    let repo = init_repo();
    let path = repo.0.join(".git/info/exclude");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut bytes = vec![b'#'; MAX_EXCLUDE_BYTES as usize];
    fs::write(&path, &bytes).unwrap();
    let first = capture_tree_fingerprint(&repo.0).unwrap();
    *bytes.last_mut().unwrap() = b'!';
    fs::write(&path, &bytes).unwrap();
    let second = capture_tree_fingerprint(&repo.0).unwrap();
    assert_ne!(first.exclude_hash, second.exclude_hash);
    bytes.push(b'\n');
    fs::write(&path, bytes).unwrap();
    invalid(&repo.0);
    assert!(prepare_clean_checkout(&repo.0).is_err());
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(capture_tree_fingerprint(&repo.0).is_err());
}

fn invalid(root: &Path) {
    let error = capture_tree_fingerprint(root).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn core_excludes_file_cannot_hide_untracked_content_from_the_index_or_checkout() {
    let repo = init_repo();
    let rules = repo.0.join(".git/local-rules");
    fs::write(&rules, "hidden.rs\n").unwrap();
    repo.git(&["config", "core.excludesFile", rules.to_str().unwrap()]);
    let first = capture_tree_fingerprint(&repo.0).unwrap();
    fs::write(repo.0.join("hidden.rs"), "new\n").unwrap();
    repo.git(&["check-ignore", "-q", "--", "hidden.rs"]);
    let second = capture_tree_fingerprint(&repo.0).unwrap();
    assert_eq!(first.exclude_hash, second.exclude_hash);
    assert_ne!(first.tree_hash, second.tree_hash);
    let (checkout, fp) = prepare_clean_checkout(&repo.0).unwrap();
    assert_eq!(fp, second);
    assert_eq!(
        fs::read_to_string(checkout.join("hidden.rs")).unwrap(),
        "new\n"
    );
}

#[test]
fn unborn_repo_and_test_path_detection() {
    let unborn = TempDir::new();
    unborn.git(&["init", "-q"]);
    let fp = capture_tree_fingerprint(&unborn.0).unwrap();
    assert!(fp.head.is_empty());
    assert!(!fp.tree_hash.is_empty());
    let (checkout, fp2) = prepare_clean_checkout(&unborn.0).unwrap();
    assert_eq!(fp, fp2);
    drop(checkout);

    for yes in [
        "tests/cli.rs",
        "a/test/foo.py",
        "ui\\__tests__\\app.tsx",
        "spec/auth.rb",
        "specs/flow.tla",
        "src/test_parser.py",
        "src/parser_test.rs",
        "src/parser_tests.rs",
        "src/auth.test.ts",
        "src/auth.spec.js",
        "src/allocate/tests.rs",
        "src/runner/attestation/tests.rs",
        "src/foo/test.rs",
        "src/parser_spec.rb",
        "src/AuthTests.swift",
        "src/FooTest.java",
    ] {
        assert!(is_test_path(yes), "expected test path: {yes}");
    }
    for no in ["src/lib.rs", "src/attestation.rs", "src/contest.rs", ""] {
        assert!(!is_test_path(no), "expected non-test path: {no}");
    }
    assert!(any_test_files_changed(&[
        "src/lib.rs".into(),
        "tests/a.rs".into()
    ]));
    assert!(!any_test_files_changed(&["src/lib.rs".into()]));
}

#[test]
fn nested_gitignore_gitattributes_and_gitmodules_invalidate_exclude_hash() {
    let repo = init_repo();
    let hash = || capture_tree_fingerprint(&repo.0).unwrap().exclude_hash;
    fs::create_dir_all(repo.0.join("sub/nested")).unwrap();
    for (name, rules) in [
        ("sub/.gitignore", "*.tmp"),
        (".gitattributes", "* text=auto"),
        (".gitmodules", "[submodule \"m\"]"),
    ] {
        let before = hash();
        let path = repo.0.join(name);
        fs::write(&path, rules).unwrap();
        assert_ne!(before, hash());
        fs::remove_file(path).unwrap();
    }
    for (rule, pattern, hidden) in [
        (".git/info/exclude", ".gitignore", "sub/.gitignore"),
        (".gitignore", "sub/", "sub/nested/.gitignore"),
    ] {
        fs::write(repo.0.join(rule), pattern).unwrap();
        let path = repo.0.join(hidden);
        fs::write(&path, "*.tmp").unwrap();
        let before = hash();
        fs::write(path, "*.bak").unwrap();
        assert_ne!(before, hash());
        fs::remove_file(repo.0.join(rule)).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn symlinked_nested_rules_fail_closed() {
    use std::os::unix::fs::symlink;
    let repo = init_repo();
    fs::create_dir_all(repo.0.join("sub")).unwrap();
    let target = repo.0.join("rules.txt");
    fs::write(&target, "*.cache\n").unwrap();
    for name in ["sub/.gitignore", ".gitattributes", ".git/info/exclude"] {
        let path = repo.0.join(name);
        if path.exists() {
            fs::remove_file(&path).unwrap();
        }
        symlink(&target, &path).unwrap();
        invalid(&repo.0);
        assert!(prepare_clean_checkout(&repo.0).is_err());
        fs::remove_file(path).unwrap();
    }
}

#[test]
fn dirty_submodule_is_rejected_and_clean_submodule_passes() {
    let sub_src = init_repo();
    let repo = init_repo();
    repo.git(&[
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "-q",
        sub_src.0.to_str().unwrap(),
        "vendor/sub",
    ]);
    repo.git(&["commit", "-qm", "add submodule"]);
    assert!(capture_tree_fingerprint(&repo.0).is_ok());

    let extra = repo.0.join("vendor/sub/untracked.txt");
    fs::write(&extra, "dirty\n").unwrap();
    invalid(&repo.0);
    fs::remove_file(&extra).unwrap();
    assert!(capture_tree_fingerprint(&repo.0).is_ok());

    // An uninitialized empty submodule directory must fail closed (must not walk up to parent).
    let sub_git = repo.0.join("vendor/sub/.git");
    if sub_git.is_dir() {
        fs::remove_dir_all(&sub_git).unwrap();
    } else {
        fs::remove_file(&sub_git).unwrap();
    }
    invalid(&repo.0);
}

#[cfg(unix)]
#[test]
fn non_utf8_nested_rule_path_fails_closed() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    assert_eq!(
        strict_utf8_path(b"bad\xffdir/.gitignore")
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    let repo = init_repo();
    let bad_dir = repo.0.join(OsStr::from_bytes(b"bad\xffdir"));
    if fs::create_dir_all(&bad_dir).is_err() {
        return; // macOS APFS rejects invalid UTF-8 filenames (EILSEQ); Linux CI exercises FS path.
    }
    fs::write(bad_dir.join(".gitignore"), "*.x\n").unwrap();
    invalid(&repo.0);
}

#[test]
fn signed_attestation_enforces_signature_and_require_signed_policy() {
    let repo = init_repo();
    let state = TempDir::new();
    let key = state.0.join("cfg/receipt.key");
    let wrong = state.0.join("cfg/other.key");
    let att = make_attestation(&repo.0, TrustedVerifyCmd, false);
    let check = |k: &Path| {
        let dir = &state.0;
        check_attestation_freshness_with_policy(dir, Some(k), &repo.0, Some(CMD), true).unwrap()
    };
    save_attestation(&state.0, &att).unwrap();
    assert_eq!(check(&key), InvalidSignature);
    save_signed_attestation(&state.0, &key, &att).unwrap();
    assert_eq!(check(&key), FreshOfficial);
    crate::receipt::ensure_or_load_key(&wrong).unwrap();
    assert_eq!(check(&wrong), InvalidSignature);
}
