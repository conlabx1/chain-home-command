use super::*;
use crate::test_support::TempDir;

fn init_repo() -> TempDir {
    let dir = TempDir::new();
    dir.git(&["init", "-q"]);
    dir.git(&["config", "core.autocrlf", "false"]);
    fs::create_dir_all(dir.0.join("src")).unwrap();
    fs::write(dir.0.join("src/lib.rs"), "pub fn x() -> i32 { 1 }\n").unwrap();
    dir.git(&["add", "-A"]);
    dir.git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "init",
    ]);
    dir
}

fn make_attestation(
    root: &Path,
    fp: &TreeFingerprint,
    source: GateSource,
    cmd: &str,
    trusted: Option<&str>,
    dirty: bool,
) -> VerificationAttestation {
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
        tree_hash: fp.tree_hash.clone(),
        exclude_hash: fp.exclude_hash.clone(),
        cmd_hash: compute_cmd_hash(source, cmd, trusted),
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
    let cmd = "cargo test";
    let fresh = || check_attestation_freshness(&state.0, &repo.0, Some(cmd)).unwrap();
    assert_eq!(fresh(), AttestationFreshness::Missing);
    let fp0 = capture_tree_fingerprint(&repo.0).unwrap();
    let att = make_attestation(
        &repo.0,
        &fp0,
        GateSource::TrustedVerifyCmd,
        cmd,
        Some(cmd),
        false,
    );
    save_attestation(&state.0, &att).unwrap();
    for _ in 0..20 {
        assert_eq!(fresh(), AttestationFreshness::FreshOfficial);
    }
    fs::write(repo.0.join("src/lib.rs"), "pub fn x() -> i32 { 2 }\n").unwrap();
    assert_eq!(fresh(), AttestationFreshness::Stale);
    fs::write(repo.0.join("src/lib.rs"), "pub fn x() -> i32 { 1 }\n").unwrap();
    assert_eq!(fresh(), AttestationFreshness::FreshOfficial);

    fs::write(repo.0.join("extra.rs"), "// new\n").unwrap();
    assert_eq!(fresh(), AttestationFreshness::Stale);
    fs::remove_file(repo.0.join("extra.rs")).unwrap();

    fs::write(repo.0.join(".gitignore"), "*.log\n").unwrap();
    assert_eq!(fresh(), AttestationFreshness::Stale);
    fs::remove_file(repo.0.join(".gitignore")).unwrap();
    assert_eq!(fresh(), AttestationFreshness::FreshOfficial);

    let exclude = repo.0.join(".git/info/exclude");
    let orig = fs::read_to_string(&exclude).unwrap_or_default();
    fs::write(&exclude, format!("{orig}\n*.tmp\n")).unwrap();
    assert_eq!(fresh(), AttestationFreshness::Stale);
    fs::write(&exclude, orig).unwrap();
    assert_eq!(fresh(), AttestationFreshness::FreshOfficial);
}

#[test]
fn verify_cmd_change_dirty_verify_and_cli_advisory_semantics() {
    let repo = init_repo();
    let state = TempDir::new();
    let fp = capture_tree_fingerprint(&repo.0).unwrap();
    let fresh = |c| check_attestation_freshness(&state.0, &repo.0, c).unwrap();

    let trusted = make_attestation(
        &repo.0,
        &fp,
        GateSource::TrustedVerifyCmd,
        "cargo test",
        Some("cargo test"),
        false,
    );
    assert!(trusted.official);
    save_attestation(&state.0, &trusted).unwrap();
    assert_eq!(fresh(Some("cargo test --all")), AttestationFreshness::Stale);
    assert_eq!(fresh(None), AttestationFreshness::Stale);

    let dirty = make_attestation(
        &repo.0,
        &fp,
        GateSource::TrustedVerifyCmd,
        "cargo test",
        Some("cargo test"),
        true,
    );
    assert!(!dirty.official && !dirty.valid && dirty.dirty_during_verify);
    save_attestation(&state.0, &dirty).unwrap();
    assert_eq!(fresh(Some("cargo test")), AttestationFreshness::Stale);

    let advisory = make_attestation(
        &repo.0,
        &fp,
        GateSource::CliAdvisory,
        "true",
        Some("cargo test"),
        false,
    );
    assert!(!advisory.official && advisory.valid);
    save_attestation(&state.0, &advisory).unwrap();
    assert_eq!(
        fresh(Some("cargo test")),
        AttestationFreshness::FreshAdvisory
    );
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
    assert_eq!(
        capture_tree_fingerprint(&repo.0).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(prepare_clean_checkout(&repo.0).is_err());
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(capture_tree_fingerprint(&repo.0).is_err());
}

#[cfg(unix)]
#[test]
fn symlinked_info_exclude_cannot_supply_an_attestation_or_clean_checkout() {
    use std::os::unix::fs::symlink;
    let repo = init_repo();
    let path = repo.0.join(".git/info/exclude");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    if path.exists() {
        fs::remove_file(&path).unwrap();
    }
    let target = repo.0.join(".git/alternate-rules");
    fs::write(&target, "hidden.rs\n").unwrap();
    symlink(target, path).unwrap();
    assert_eq!(
        capture_tree_fingerprint(&repo.0).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(prepare_clean_checkout(&repo.0).is_err());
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
    let fp0 = capture_tree_fingerprint(&repo.0).unwrap();

    fs::create_dir_all(repo.0.join("sub")).unwrap();
    fs::write(repo.0.join("sub/.gitignore"), "*.tmp\n").unwrap();
    let fp_sub = capture_tree_fingerprint(&repo.0).unwrap();
    assert_ne!(fp0.exclude_hash, fp_sub.exclude_hash);

    // Even when .gitignore itself is excluded by info/exclude, nested rules remain hashed.
    let exclude = repo.0.join(".git/info/exclude");
    let orig_exclude = fs::read_to_string(&exclude).unwrap_or_default();
    fs::write(&exclude, format!("{orig_exclude}\n.gitignore\n")).unwrap();
    let fp_hidden_a = capture_tree_fingerprint(&repo.0).unwrap();
    fs::write(repo.0.join("sub/.gitignore"), "*.bak\n").unwrap();
    let fp_hidden_b = capture_tree_fingerprint(&repo.0).unwrap();
    assert_ne!(fp_hidden_a.exclude_hash, fp_hidden_b.exclude_hash);
    fs::write(&exclude, orig_exclude).unwrap();
    fs::remove_file(repo.0.join("sub/.gitignore")).unwrap();

    fs::write(repo.0.join(".gitattributes"), "* text=auto\n").unwrap();
    let fp_attr = capture_tree_fingerprint(&repo.0).unwrap();
    assert_ne!(fp0.exclude_hash, fp_attr.exclude_hash);
    fs::remove_file(repo.0.join(".gitattributes")).unwrap();

    fs::write(repo.0.join(".gitmodules"), "[submodule \"m\"]\n").unwrap();
    let fp_mod = capture_tree_fingerprint(&repo.0).unwrap();
    assert_ne!(fp0.exclude_hash, fp_mod.exclude_hash);
}

#[cfg(unix)]
#[test]
fn symlinked_nested_rules_fail_closed() {
    use std::os::unix::fs::symlink;
    let repo = init_repo();
    fs::create_dir_all(repo.0.join("sub")).unwrap();
    let target = repo.0.join("rules.txt");
    fs::write(&target, "*.cache\n").unwrap();
    symlink(&target, repo.0.join("sub/.gitignore")).unwrap();
    assert_eq!(
        capture_tree_fingerprint(&repo.0).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    fs::remove_file(repo.0.join("sub/.gitignore")).unwrap();
    symlink(&target, repo.0.join(".gitattributes")).unwrap();
    assert_eq!(
        capture_tree_fingerprint(&repo.0).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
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
    repo.git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "add submodule",
    ]);
    assert!(capture_tree_fingerprint(&repo.0).is_ok());

    let extra = repo.0.join("vendor/sub/untracked.txt");
    fs::write(&extra, "dirty\n").unwrap();
    assert_eq!(
        capture_tree_fingerprint(&repo.0).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    fs::remove_file(&extra).unwrap();
    assert!(capture_tree_fingerprint(&repo.0).is_ok());

    // An uninitialized empty submodule directory must fail closed (must not walk up to parent).
    let sub_git = repo.0.join("vendor/sub/.git");
    if sub_git.is_dir() {
        fs::remove_dir_all(&sub_git).unwrap();
    } else {
        fs::remove_file(&sub_git).unwrap();
    }
    assert_eq!(
        capture_tree_fingerprint(&repo.0).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn ignored_nested_dir_gitignore_invalidates_exclude_hash() {
    let repo = init_repo();
    fs::create_dir_all(repo.0.join("sub/nested")).unwrap();
    fs::write(repo.0.join(".gitignore"), "sub/\n").unwrap();
    fs::write(repo.0.join("sub/nested/.gitignore"), "*.a\n").unwrap();
    let fp1 = capture_tree_fingerprint(&repo.0).unwrap();
    fs::write(repo.0.join("sub/nested/.gitignore"), "*.b\n").unwrap();
    let fp2 = capture_tree_fingerprint(&repo.0).unwrap();
    assert_ne!(fp1.exclude_hash, fp2.exclude_hash);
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
    assert_eq!(
        capture_tree_fingerprint(&repo.0).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn signed_attestation_enforces_signature_and_require_signed_policy() {
    let repo = init_repo();
    let state = TempDir::new();
    let key_path = state.0.join("cfg").join("receipt.key");
    let fp = capture_tree_fingerprint(&repo.0).unwrap();
    let cmd = "cargo test";
    let att = make_attestation(
        &repo.0,
        &fp,
        GateSource::TrustedVerifyCmd,
        cmd,
        Some(cmd),
        false,
    );
    save_attestation(&state.0, &att).unwrap();
    assert_eq!(
        check_attestation_freshness_with_policy(
            &state.0,
            Some(&key_path),
            &repo.0,
            Some(cmd),
            true
        )
        .unwrap(),
        AttestationFreshness::InvalidSignature
    );
    save_signed_attestation(&state.0, &key_path, &att).unwrap();
    assert_eq!(
        check_attestation_freshness_with_policy(
            &state.0,
            Some(&key_path),
            &repo.0,
            Some(cmd),
            true
        )
        .unwrap(),
        AttestationFreshness::FreshOfficial
    );
    let wrong_key = state.0.join("cfg").join("other.key");
    crate::receipt::ensure_or_load_key(&wrong_key).unwrap();
    assert_eq!(
        check_attestation_freshness_with_policy(
            &state.0,
            Some(&wrong_key),
            &repo.0,
            Some(cmd),
            true
        )
        .unwrap(),
        AttestationFreshness::InvalidSignature
    );
}
