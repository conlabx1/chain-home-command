use super::{
    git::{first_parent_sha, is_hex_sha},
    *,
};
use crate::test_support::TempDir;
use std::{fs, process::Command};

fn commit_step(repo: &TempDir, val: &str, msg: &str) -> String {
    fs::write(repo.0.join("state.txt"), val).unwrap();
    repo.git(&["add", "state.txt"]);
    repo.git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        msg,
    ]);
    let out = Command::new("git")
        .arg("-C")
        .arg(&repo.0)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn eval_bisect(
    dir: &Path,
    good: &str,
    bad: &str,
    cmd: &str,
    timeout_sec: u64,
    timeout_is_bad: bool,
) -> io::Result<BisectReport> {
    evaluate(
        dir,
        &BisectOptions {
            good,
            bad,
            cmd,
            timeout_sec,
            allow_zero_work: false,
            timeout_is_bad,
        },
    )
}

fn check_ok_cmd() -> &'static str {
    #[cfg(unix)]
    {
        "grep -Fq 'OK' state.txt"
    }
    #[cfg(windows)]
    {
        "findstr /L /C:\"OK\" state.txt >NUL"
    }
}

fn check_skip_cmd() -> &'static str {
    #[cfg(unix)]
    {
        "if grep -Fq 'SKIP' state.txt; then exit 125; else grep -Fq 'OK' state.txt; fi"
    }
    #[cfg(windows)]
    {
        "findstr /L /C:\"SKIP\" state.txt >NUL && exit 125 || findstr /L /C:\"OK\" state.txt >NUL"
    }
}

fn check_hang_cmd() -> &'static str {
    #[cfg(unix)]
    {
        "if grep -Fq 'HANG' state.txt; then sleep 5; else grep -Fq 'OK' state.txt; fi"
    }
    #[cfg(windows)]
    {
        "findstr /L /C:\"HANG\" state.txt >NUL && ping -n 7 127.0.0.1 >NUL || findstr /L /C:\"OK\" state.txt >NUL"
    }
}

fn check_ignored_isolation_cmd() -> &'static str {
    #[cfg(unix)]
    {
        "if [ -e ignored-marker.txt ]; then exit 1; elif grep -Fq 'REGRESSION' state.txt; then printf x > ignored-marker.txt; exit 1; else exit 0; fi"
    }
    #[cfg(windows)]
    {
        "if exist ignored-marker.txt (exit 1) else (findstr /L /C:\"REGRESSION\" state.txt >NUL && (echo x>ignored-marker.txt & exit 1) || exit 0)"
    }
}

#[test]
fn bisect_finds_exact_first_bad_commit_in_log_n_without_touching_live_tree() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let mut shas = Vec::new();
    for i in 0..8 {
        let content = if i < 5 {
            format!("OK step-{i}\n")
        } else {
            format!("FAIL step-{i}\n")
        };
        shas.push(commit_step(&tmp, &content, &format!("step-{i}")));
    }
    fs::write(tmp.0.join("live-dirty.txt"), "keep-me\n").unwrap();

    let report = eval_bisect(&tmp.0, &shas[0], &shas[7], check_ok_cmd(), 15, false).unwrap();
    assert!(!report.already_clean);
    assert!(!report.ambiguous);
    assert_eq!(report.first_bad_commit.as_deref(), Some(shas[5].as_str()));
    assert_eq!(report.first_bad_subject.as_deref(), Some("step-5"));
    assert_eq!(report.clean_commits, 4);
    assert_eq!(report.suspect_commits, vec![shas[5].clone()]);
    assert!(report.steps_run <= 6, "steps={}", report.steps_run);
    assert_eq!(
        fs::read_to_string(tmp.0.join("live-dirty.txt")).unwrap(),
        "keep-me\n"
    );
}

#[test]
fn bisect_handles_already_clean_bad_good_and_invalid_refs() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let c0 = commit_step(&tmp, "OK 0\n", "c0");
    let c1 = commit_step(&tmp, "OK 1\n", "c1");
    let c2 = commit_step(&tmp, "OK 2\n", "c2");

    let clean = eval_bisect(&tmp.0, &c0, &c2, check_ok_cmd(), 15, false).unwrap();
    assert!(clean.already_clean);
    assert!(!clean.ambiguous);
    assert!(clean.first_bad_commit.is_none());
    assert!(clean.suspect_commits.is_empty());

    let c3 = commit_step(&tmp, "FAIL 3\n", "c3");
    let c4 = commit_step(&tmp, "FAIL 4\n", "c4");
    let err = eval_bisect(&tmp.0, &c3, &c4, check_ok_cmd(), 15, false).unwrap_err();
    assert!(err.to_string().contains("--good"));

    assert!(validate_bisect_ref("--good", "--all").is_err());
    assert!(validate_bisect_ref("--bad", "").is_err());
    let _ = c1;
}

#[test]
fn bisect_skip_125_does_not_block_exact_identification() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let base = commit_step(&tmp, "OK base\n", "base");
    let c0 = commit_step(&tmp, "OK 0\n", "c0");
    let c1 = commit_step(&tmp, "SKIP 1\n", "c1");
    let c2 = commit_step(&tmp, "OK 2\n", "c2");
    let c3 = commit_step(&tmp, "FAIL 3\n", "c3");

    let report = eval_bisect(&tmp.0, &base, &c3, check_skip_cmd(), 15, false).unwrap();
    assert!(!report.ambiguous);
    assert_eq!(report.first_bad_commit.as_deref(), Some(c3.as_str()));
    assert_eq!(report.skipped_commits, 1);
    assert_eq!(report.timed_out_commits, 0);
    assert_eq!(report.suspect_commits, vec![c3]);
    assert!(report
        .probes
        .iter()
        .any(|p| p.sha == c1 && p.outcome == BisectOutcome::Skip && p.exit_code == 125));
    let _ = (c0, c2);
}

#[test]
fn bisect_skip_125_before_first_bad_reports_ambiguous_range() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let base = commit_step(&tmp, "OK base\n", "base");
    let skip_sha = commit_step(&tmp, "SKIP 1\n", "c1");
    let fail_sha = commit_step(&tmp, "FAIL 2\n", "c2");

    let report = eval_bisect(&tmp.0, &base, &fail_sha, check_skip_cmd(), 15, false).unwrap();
    assert!(report.ambiguous);
    assert!(report.first_bad_commit.is_none());
    assert_eq!(report.skipped_commits, 1);
    assert_eq!(
        report.suspect_commits,
        vec![skip_sha.clone(), fail_sha.clone()]
    );
    let human = format_human_report(&report);
    assert!(human.contains("모호한 회귀 구간"), "{human}");
    assert!(human.contains("[스킵(125)]"), "{human}");
}

#[test]
fn bisect_pick_untried_expands_left_and_right_without_hitting_hi() {
    let mut skipped = BTreeSet::new();
    assert_eq!(pick_untried_near_mid(0, 5, &skipped), Some(2));
    skipped.insert(2);
    assert_eq!(pick_untried_near_mid(0, 5, &skipped), Some(3));
    skipped.insert(3);
    assert_eq!(pick_untried_near_mid(0, 5, &skipped), Some(1));
    skipped.insert(1);
    assert_eq!(pick_untried_near_mid(0, 5, &skipped), Some(4));
    skipped.insert(4);
    assert_eq!(pick_untried_near_mid(0, 5, &skipped), Some(0));
    skipped.insert(0);
    assert_eq!(pick_untried_near_mid(0, 5, &skipped), None);
}

#[test]
fn bisect_endpoints_returning_125_fail_closed() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let good_skip = commit_step(&tmp, "SKIP good\n", "g-skip");
    let good_ok = commit_step(&tmp, "OK good\n", "g-ok");
    let bad_skip = commit_step(&tmp, "SKIP bad\n", "b-skip");
    let bad_fail = commit_step(&tmp, "FAIL bad\n", "b-fail");

    let err_good =
        eval_bisect(&tmp.0, &good_skip, &bad_fail, check_skip_cmd(), 15, false).unwrap_err();
    assert!(err_good.to_string().contains("125"), "{err_good}");

    let err_bad =
        eval_bisect(&tmp.0, &good_ok, &bad_skip, check_skip_cmd(), 15, false).unwrap_err();
    assert!(err_bad.to_string().contains("125"), "{err_bad}");
}

#[test]
fn bisect_timeout_indeterminate_by_default_and_bad_when_opted_in() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let c0 = commit_step(&tmp, "OK 0\n", "c0");
    let c1 = commit_step(&tmp, "HANG 1\n", "c1");
    let c2 = commit_step(&tmp, "FAIL 2\n", "c2");

    let amb = eval_bisect(&tmp.0, &c0, &c2, check_hang_cmd(), 2, false).unwrap();
    assert!(amb.ambiguous);
    assert!(amb.first_bad_commit.is_none());
    assert!(amb.timed_out_commits >= 1);
    assert_eq!(amb.suspect_commits, vec![c1.clone(), c2.clone()]);
    assert!(format_human_report(&amb).contains("[시간초과]"));

    let err_good = eval_bisect(&tmp.0, &c1, &c2, check_hang_cmd(), 2, false).unwrap_err();
    assert!(err_good.to_string().contains("--good"), "{err_good}");

    let err_bad = eval_bisect(&tmp.0, &c0, &c1, check_hang_cmd(), 2, false).unwrap_err();
    assert!(
        err_bad.to_string().contains("--timeout-is-bad"),
        "{err_bad}"
    );
    assert!(err_bad.to_string().contains(&c1), "{err_bad}");

    let tmp2 = TempDir::new();
    tmp2.git(&["init", "-q"]);
    let h0 = commit_step(&tmp2, "OK 0\n", "h0");
    let h1 = commit_step(&tmp2, "OK 1\n", "h1");
    let h2 = commit_step(&tmp2, "HANG 2\n", "h2");
    let h3 = commit_step(&tmp2, "HANG 3\n", "h3");
    let hang = eval_bisect(&tmp2.0, &h0, &h3, check_hang_cmd(), 2, true).unwrap();
    assert!(!hang.ambiguous);
    assert_eq!(hang.first_bad_commit.as_deref(), Some(h2.as_str()));
    assert!(hang.timed_out_commits >= 2);
    let _ = h1;
}

#[test]
fn bisect_isolates_ignored_files_across_probes() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    fs::write(tmp.0.join(".gitignore"), "ignored-marker.txt\n").unwrap();
    tmp.git(&["add", ".gitignore"]);

    let mut shas = Vec::new();
    for i in 0..6 {
        let content = if i <= 3 {
            format!("GOOD {i}\n")
        } else {
            format!("REGRESSION {i}\n")
        };
        shas.push(commit_step(&tmp, &content, &format!("c{i}")));
    }

    let report = eval_bisect(
        &tmp.0,
        &shas[0],
        &shas[5],
        check_ignored_isolation_cmd(),
        15,
        false,
    )
    .unwrap();
    assert!(!report.already_clean);
    assert!(!report.ambiguous);
    assert_eq!(report.first_bad_commit.as_deref(), Some(shas[4].as_str()));
    assert_eq!(report.clean_commits, 3);
}

#[test]
fn bisect_rejects_diverged_branches_sharing_common_ancestor() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let base = commit_step(&tmp, "OK base\n", "base");
    assert_eq!(first_parent_sha(&tmp.0, &base).unwrap(), None);
    assert!(is_hex_sha(&base));
    assert!(!is_hex_sha("-abc1234"));
    assert!(!is_hex_sha("short"));

    tmp.git(&["checkout", "-qb", "branch-a"]);
    let good_a = commit_step(&tmp, "OK a\n", "branch-a");
    tmp.git(&["checkout", "-qb", "branch-b", &base]);
    let bad_b = commit_step(&tmp, "FAIL b\n", "branch-b");

    let err = eval_bisect(&tmp.0, &good_a, &bad_b, check_ok_cmd(), 15, false).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert!(
        err.to_string().contains("선형 first-parent"),
        "unexpected error: {err}"
    );
}

fn check_git_config_isolation_cmd() -> &'static str {
    #[cfg(unix)]
    {
        "if [ \"$(git config --local --get user.name || true)\" = \"poisoned\" ]; then exit 1; elif grep -Fq 'REGRESSION' state.txt; then git config --local user.name poisoned && exit 1; else exit 0; fi"
    }
    #[cfg(windows)]
    {
        "git config --local --get user.name 2>NUL | findstr /X /C:\"poisoned\" >NUL && exit 1 || (findstr /L /C:\"REGRESSION\" state.txt >NUL && (git config --local user.name poisoned & exit 1) || exit 0)"
    }
}

#[test]
fn scrub_git_env_and_isolated_probe_command_strip_git_and_cargo_env() {
    use crate::fault_inject::runner::build_isolated_probe_command;
    use std::{
        collections::BTreeMap,
        ffi::{OsStr, OsString},
    };

    let mut git_cmd = Command::new("git");
    git_cmd
        .env("GIT_INDEX_FILE", "/tmp/bad-index")
        .env("GIT_DIR", "/tmp/bad-git")
        .env("GIT_WORK_TREE", "/tmp/bad-tree");
    git::scrub_git_env(&mut git_cmd);
    let git_envs: BTreeMap<&OsStr, Option<&OsStr>> = git_cmd.get_envs().collect();
    for key in [
        "GIT_INDEX_FILE",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_CONFIG_PARAMETERS",
        "GIT_NO_REPLACE_OBJECTS",
    ] {
        assert_eq!(git_envs.get(OsStr::new(key)), Some(&None), "{key}");
    }

    let probe_tmp = PathBuf::from("/tmp/chain-home-probe-tmp-test");
    let probe_cmd = build_isolated_probe_command(Path::new("."), &probe_tmp, "echo ok");
    let probe_envs: BTreeMap<OsString, Option<OsString>> = probe_cmd
        .get_envs()
        .map(|(k, v)| (k.to_os_string(), v.map(OsStr::to_os_string)))
        .collect();
    for key in [
        "GIT_INDEX_FILE",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "CARGO_TARGET_DIR",
    ] {
        assert_eq!(probe_envs.get(OsStr::new(key)), Some(&None), "{key}");
    }
    let expected = Some(probe_tmp.as_os_str().to_os_string());
    for key in ["TMPDIR", "TEMP", "TMP"] {
        assert_eq!(probe_envs.get(OsStr::new(key)), Some(&expected), "{key}");
    }
    for (key, sub) in [
        ("HOME", "home"),
        ("XDG_CONFIG_HOME", "xdg-config"),
        ("XDG_CACHE_HOME", "xdg-cache"),
        ("XDG_DATA_HOME", "xdg-data"),
        ("XDG_STATE_HOME", "xdg-state"),
        ("CARGO_HOME", "cargo-home"),
    ] {
        let sub_expected = Some(probe_tmp.join(sub).as_os_str().to_os_string());
        assert_eq!(
            probe_envs.get(OsStr::new(key)),
            Some(&sub_expected),
            "{key}"
        );
    }
}

#[test]
fn bisect_isolates_local_git_config_across_probes() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let mut shas = Vec::new();
    for i in 0..6 {
        let content = if i <= 3 {
            format!("GOOD {i}\n")
        } else {
            format!("REGRESSION {i}\n")
        };
        shas.push(commit_step(&tmp, &content, &format!("cfg-{i}")));
    }

    let report = eval_bisect(
        &tmp.0,
        &shas[0],
        &shas[5],
        check_git_config_isolation_cmd(),
        15,
        false,
    )
    .unwrap();
    assert!(!report.already_clean);
    assert!(!report.ambiguous);
    assert_eq!(report.first_bad_commit.as_deref(), Some(shas[4].as_str()));
    assert_eq!(report.clean_commits, 3);
}

#[test]
fn bisect_rejects_refs_replace_repository_fail_closed() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let c0 = commit_step(&tmp, "OK 0\n", "c0");
    let c1 = commit_step(&tmp, "OK 1\n", "c1");
    let c2 = commit_step(&tmp, "FAIL 2\n", "c2");
    tmp.git(&["replace", &c1, &c0]);

    let err = eval_bisect(&tmp.0, &c0, &c2, check_ok_cmd(), 15, false).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert!(
        err.to_string().contains("refs/replace"),
        "unexpected error: {err}"
    );
}

#[test]
fn bisect_rejects_ambiguous_short_ref_and_accepts_full_ref() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let c0 = commit_step(&tmp, "OK 0\n", "c0");
    let c1 = commit_step(&tmp, "OK 1\n", "c1");
    let c2 = commit_step(&tmp, "FAIL 2\n", "c2");
    tmp.git(&["branch", "dup-ref", &c2]);
    tmp.git(&["tag", "dup-ref", &c1]);

    let err = eval_bisect(&tmp.0, &c0, "dup-ref", check_ok_cmd(), 15, false).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert!(err.to_string().contains("refs/"), "unexpected error: {err}");

    let report = eval_bisect(&tmp.0, &c0, "refs/heads/dup-ref", check_ok_cmd(), 15, false).unwrap();
    assert!(!report.ambiguous);
    assert_eq!(report.first_bad_commit.as_deref(), Some(c2.as_str()));

    // A branch plus remote-tracking ref with the same short name must NOT be rejected.
    tmp.git(&["branch", "release", &c2]);
    tmp.git(&["update-ref", "refs/remotes/origin/release", &c2]);
    let ok_remote = eval_bisect(&tmp.0, &c0, "release", check_ok_cmd(), 15, false).unwrap();
    assert!(!ok_remote.ambiguous);
    assert_eq!(ok_remote.first_bad_commit.as_deref(), Some(c2.as_str()));
}

#[test]
fn probe_repo_cleanup_recovers_readonly_files_and_dirs() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let c0 = commit_step(&tmp, "OK 0\n", "c0");

    let scratch = TempDir::new();
    let bare_dir = scratch.0.join("bare.git");
    git::clone_bare_isolated(&tmp.0, &bare_dir, &c0, &c0).unwrap();

    let repo = git::ProbeRepo::create(&bare_dir, &scratch.0, 1, &c0).unwrap();
    let locked_dir = repo.probe_dir.join("locked");
    fs::create_dir_all(&locked_dir).unwrap();
    let ro_file = locked_dir.join("readonly.txt");
    fs::write(&ro_file, "immutable").unwrap();
    let mut file_perms = fs::metadata(&ro_file).unwrap().permissions();
    file_perms.set_readonly(true);
    fs::set_permissions(&ro_file, file_perms).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o555)).unwrap();
    }
    fs::create_dir_all(&repo.probe_tmp).unwrap();
    let tmp_ro = repo.probe_tmp.join("tmp-ro.txt");
    fs::write(&tmp_ro, "immutable-tmp").unwrap();
    let mut tmp_perms = fs::metadata(&tmp_ro).unwrap().permissions();
    tmp_perms.set_readonly(true);
    fs::set_permissions(&tmp_ro, tmp_perms).unwrap();

    let probe_dir = repo.probe_dir.clone();
    let probe_tmp = repo.probe_tmp.clone();
    repo.cleanup().unwrap();
    assert!(!probe_dir.exists());
    assert!(!probe_tmp.exists());
}

fn check_home_xdg_poison_isolation_cmd() -> &'static str {
    #[cfg(unix)]
    {
        "if [ -e \"$HOME/.probe-poison\" ] || [ -e \"$XDG_CACHE_HOME/poison\" ]; then exit 1; elif grep -Fq 'REGRESSION' state.txt; then printf x > \"$HOME/.probe-poison\" && printf x > \"$XDG_CACHE_HOME/poison\" && exit 1; else exit 0; fi"
    }
    #[cfg(windows)]
    {
        "if exist \"%HOME%\\.probe-poison\" (exit 1) else if exist \"%XDG_CACHE_HOME%\\poison\" (exit 1) else (findstr /L /C:\"REGRESSION\" state.txt >NUL && (echo x>\"%HOME%\\.probe-poison\" & echo x>\"%XDG_CACHE_HOME%\\poison\" & exit 1) || exit 0)"
    }
}

#[test]
fn bisect_isolates_home_and_xdg_cache_across_probes() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let mut shas = Vec::new();
    for i in 0..6 {
        let content = if i <= 3 {
            format!("GOOD {i}\n")
        } else {
            format!("REGRESSION {i}\n")
        };
        shas.push(commit_step(&tmp, &content, &format!("home-{i}")));
    }

    let report = eval_bisect(
        &tmp.0,
        &shas[0],
        &shas[5],
        check_home_xdg_poison_isolation_cmd(),
        15,
        false,
    )
    .unwrap();
    assert!(!report.already_clean);
    assert!(!report.ambiguous);
    assert_eq!(report.first_bad_commit.as_deref(), Some(shas[4].as_str()));
    assert_eq!(report.clean_commits, 3);
}

#[test]
fn probe_repo_uses_unique_randomized_directories_per_creation() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let c0 = commit_step(&tmp, "OK 0\n", "c0");

    let scratch = TempDir::new();
    let bare_dir = scratch.0.join("bare.git");
    git::clone_bare_isolated(&tmp.0, &bare_dir, &c0, &c0).unwrap();

    let first = git::ProbeRepo::create(&bare_dir, &scratch.0, 1, &c0).unwrap();
    let second = git::ProbeRepo::create(&bare_dir, &scratch.0, 1, &c0).unwrap();
    assert_ne!(first.probe_dir, second.probe_dir);
    assert_ne!(first.probe_tmp, second.probe_tmp);
    assert!(!first.probe_dir.ends_with("probe-1"));
    assert!(!first.probe_tmp.ends_with("tmp-1"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let root_mode = fs::metadata(first.probe_dir.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(root_mode, 0o700);
    }
    first.cleanup().unwrap();
    second.cleanup().unwrap();
}
