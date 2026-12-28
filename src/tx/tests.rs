use super::*;
use crate::test_support::TempDir;
use std::process::Command;

fn init_git_repo(root: &Path) {
    fs::create_dir_all(root.join("src")).unwrap();
    let run = |args: &[&str]| {
        let status = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    };
    run(&["init", "-q"]);
    run(&["config", "user.email", "test@example.com"]);
    run(&["config", "user.name", "Test"]);
    fs::write(root.join("src/lib.rs"), "pub fn ok() -> u8 { 1 }\n").unwrap();
    fs::write(root.join("data.csv"), "id,name\n1,a\n2,b\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-qm", "init"]);
}

#[test]
fn rollback_preserves_live_repo_after_destructive_clone_edits() {
    let temp = TempDir::new();
    let repo = temp.0.join("repo");
    let state = temp.0.join("state");
    init_git_repo(&repo);
    let cfg = ChainHomeConfig::default();

    let tx = WorkspaceTx::begin(&repo, &state, "rb1", &cfg).unwrap();
    let clone_dir = tx.workdir().to_owned();
    fs::remove_file(clone_dir.join("data.csv")).unwrap();
    fs::write(clone_dir.join("src/lib.rs"), "corrupted\n").unwrap();
    let verif = tx.verify_before_commit(&cfg, &[], false, None).unwrap();
    assert!(!verif.passed);
    tx.rollback();

    assert!(repo.join("data.csv").exists());
    assert_eq!(
        fs::read_to_string(repo.join("src/lib.rs")).unwrap(),
        "pub fn ok() -> u8 { 1 }\n"
    );
    assert!(!clone_dir.exists());
}

#[test]
fn commit_detects_live_conflict_and_signs_clean_commit() {
    let temp = TempDir::new();
    let repo = temp.0.join("repo");
    let state = temp.0.join("state");
    let key_path = temp.0.join("cfg/receipt.key");
    init_git_repo(&repo);
    let cfg = ChainHomeConfig::default();

    let tx_conflict = WorkspaceTx::begin(&repo, &state, "c1", &cfg).unwrap();
    fs::write(
        tx_conflict.workdir().join("src/lib.rs"),
        "pub fn ok() -> u8 { 2 }\n",
    )
    .unwrap();
    let verif = tx_conflict
        .verify_before_commit(&cfg, &[], false, None)
        .unwrap();
    assert!(verif.passed, "unexpected failures: {:?}", verif.reasons);
    fs::write(repo.join("src/lib.rs"), "pub fn ok() -> u8 { 99 }\n").unwrap();
    assert_eq!(
        tx_conflict
            .commit(&verif, Some(&key_path))
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(
        fs::read_to_string(repo.join("src/lib.rs")).unwrap(),
        "pub fn ok() -> u8 { 99 }\n"
    );

    let tx_ok = WorkspaceTx::begin(&repo, &state, "ok1", &cfg).unwrap();
    fs::write(
        tx_ok.workdir().join("src/lib.rs"),
        "pub fn ok() -> u8 { 42 }\n",
    )
    .unwrap();
    let verif = tx_ok.verify_before_commit(&cfg, &[], false, None).unwrap();
    assert!(verif.passed, "unexpected failures: {:?}", verif.reasons);
    let outcome = tx_ok.commit(&verif, Some(&key_path)).unwrap();
    assert_eq!(
        fs::read_to_string(repo.join("src/lib.rs")).unwrap(),
        "pub fn ok() -> u8 { 42 }\n"
    );
    let key = receipt::load_key_strict(&key_path).unwrap();
    let signed = outcome.signed.unwrap();
    let parsed: SignedReceipt<serde_json::Value> =
        serde_json::from_value(serde_json::to_value(&signed).unwrap()).unwrap();
    assert!(receipt::verify_receipt_value(&parsed, &key).valid);
}

#[test]
fn rejects_git_internal_mutation_and_linked_worktree() {
    let temp = TempDir::new();
    let repo = temp.0.join("repo");
    let state = temp.0.join("state");
    init_git_repo(&repo);
    let cfg = ChainHomeConfig::default();

    let tx = WorkspaceTx::begin(&repo, &state, "gitcfg", &cfg).unwrap();
    fs::write(
        tx.workdir().join(".git/config"),
        "[core]\n\tfsmonitor = /bin/true\n",
    )
    .unwrap();
    let verif = tx.verify_before_commit(&cfg, &[], false, None).unwrap();
    assert!(!verif.passed);
    assert!(verif.reasons.iter().any(|r| r.contains(".git internals")));
    tx.rollback();

    let linked = temp.0.join("linked");
    let status = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["worktree", "add", "--detach"])
        .arg(&linked)
        .status()
        .unwrap();
    assert!(status.success());
    assert!(WorkspaceTx::begin(&linked, &state, "wt", &cfg).is_err());
}

#[cfg(unix)]
#[test]
fn rejects_escaping_and_reentering_relative_symlinks_and_bad_key() {
    let temp = TempDir::new();
    let repo = temp.0.join("repo");
    let state = temp.0.join("state");
    init_git_repo(&repo);
    let cfg = ChainHomeConfig::default();

    let tx_abs = WorkspaceTx::begin(&repo, &state, "sym1", &cfg).unwrap();
    std::os::unix::fs::symlink("/etc/hosts", tx_abs.workdir().join("escape.txt")).unwrap();
    assert!(
        !tx_abs
            .verify_before_commit(&cfg, &[], false, None)
            .unwrap()
            .passed
    );
    tx_abs.rollback();

    // ../workspace/src/lib.rs leaves root before re-entering a same-named dir.
    let tx_reenter = WorkspaceTx::begin(&repo, &state, "sym2", &cfg).unwrap();
    std::os::unix::fs::symlink(
        "../workspace/src/lib.rs",
        tx_reenter.workdir().join("reenter.txt"),
    )
    .unwrap();
    let verif = tx_reenter
        .verify_before_commit(&cfg, &[], false, None)
        .unwrap();
    assert!(!verif.passed);
    tx_reenter.rollback();

    // Invalid signing key fails BEFORE mutating repo_root.
    let bad_key = temp.0.join("bad.key");
    fs::write(&bad_key, "not-valid-hex\n").unwrap();
    let tx_key = WorkspaceTx::begin(&repo, &state, "keyfail", &cfg).unwrap();
    fs::write(
        tx_key.workdir().join("src/lib.rs"),
        "pub fn ok() -> u8 { 77 }\n",
    )
    .unwrap();
    let verif = tx_key.verify_before_commit(&cfg, &[], false, None).unwrap();
    assert!(verif.passed);
    assert!(tx_key.commit(&verif, Some(&bad_key)).is_err());
    assert_eq!(
        fs::read_to_string(repo.join("src/lib.rs")).unwrap(),
        "pub fn ok() -> u8 { 1 }\n"
    );
}

#[test]
fn balanced_refactor_does_not_trip_deletion_guard_and_protected_path_blocks() {
    let temp = TempDir::new();
    let repo = temp.0.join("repo");
    let state = temp.0.join("state");
    init_git_repo(&repo);
    let orig: String = (0..20).map(|i| format!("let x{i} = {i};\n")).collect();
    fs::write(repo.join("src/big.rs"), &orig).unwrap();
    fs::write(repo.join("secret.txt"), "top-secret\n").unwrap();
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["add", "."])
        .status()
        .unwrap();
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["commit", "-qm", "big"])
        .status()
        .unwrap();

    let mut cfg = ChainHomeConfig::default();
    cfg.deletion_guard.enabled = true;
    cfg.deletion_guard.max_deleted_lines = 5;
    let tx = WorkspaceTx::begin(&repo, &state, "refac", &cfg).unwrap();
    let updated: String = (0..20).map(|i| format!("let y{i} = {i};\n")).collect();
    fs::write(tx.workdir().join("src/big.rs"), updated).unwrap();
    assert!(
        tx.verify_before_commit(&cfg, &[], false, None)
            .unwrap()
            .passed
    );
    tx.rollback();

    let protected = vec![ProtectedPathConfig {
        path: repo.join("secret.txt").to_string_lossy().into_owned(),
        allow_exceptions: vec![],
    }];
    let tx_p = WorkspaceTx::begin(&repo, &state, "prot1", &cfg).unwrap();
    fs::write(tx_p.workdir().join("secret.txt"), "tampered\n").unwrap();
    let verif = tx_p
        .verify_before_commit(&cfg, &protected, false, None)
        .unwrap();
    assert!(!verif.passed);
    assert!(verif
        .reasons
        .iter()
        .any(|r| r.contains("protected path modified: secret.txt")));
    tx_p.rollback();
    assert_eq!(
        fs::read_to_string(repo.join("secret.txt")).unwrap(),
        "top-secret\n"
    );
}
