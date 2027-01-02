use super::*;
use crate::test_support::TempDir;

struct Repo {
    dir: TempDir,
    guard: DeletionGuardConfig,
    excluded: BTreeSet<String>,
}

impl Repo {
    fn new(files: &[(&str, &str)]) -> Self {
        let dir = TempDir::new();
        dir.git(&["init", "-q"]);
        dir.git(&["config", "core.autocrlf", "false"]);
        for (name, content) in files {
            fs::write(dir.0.join(name), content).unwrap();
        }
        let repo = Self {
            dir,
            guard: DeletionGuardConfig::default(),
            excluded: BTreeSet::new(),
        };
        if !files.is_empty() {
            repo.dir.commit_all("fixture");
        }
        repo
    }

    fn tree(&self) -> Tree {
        Tree::read(&self.dir.0).unwrap()
    }

    fn policy<'a>(&'a self, before: &'a Tree) -> AttemptPolicy<'a> {
        AttemptPolicy {
            max_stall_retries: 1,
            default_idle_timeout: Some(Duration::from_secs(600)),
            allow_deletions: false,
            untrusted: false,
            protected_paths: &[],
            excluded: &self.excluded,
            deletion_guard: &self.guard,
            dir: &self.dir.0,
            repo_dir: &self.dir.0,
            repo_model_rules: &[],
            mode: "write",
            requested_model: "",
            root: Some(&self.dir.0),
            before: Some(before),
            after: None,
        }
    }

    fn delete(&self, names: &[&str]) {
        for name in names {
            fs::remove_file(self.dir.0.join(name)).unwrap();
        }
    }

    fn inspect(&self, before: &Tree) -> Option<DeletionGuardTrip> {
        self.policy(before)
            .inspect_deletion("write", "anthropic")
            .unwrap()
    }
}

#[test]
fn idle_limits_follow_engine_policy() {
    let repo = Repo::new(&[("file", "text")]);
    let tree = repo.tree();
    let policy = repo.policy(&tree);
    for (value, expected) in [(None, Some(600)), (Some(0), None), (Some(42), Some(42))] {
        let engine = EngineConfig {
            idle_timeout_sec: value,
            ..Default::default()
        };
        assert_eq!(
            policy.effective_idle_timeout(&engine),
            expected.map(Duration::from_secs)
        );
    }
}

#[test]
fn openai_reroutes_skip_related_and_excluded_pools() {
    let mut repo = Repo::new(&[]);
    let before = repo.tree();
    let queue = ["openai", "openai-api", "anthropic", "agy-3p", "agy-gemini"].map(|pool| {
        let engine = EngineConfig {
            provider_pool: pool.into(),
            ..Default::default()
        };
        TierCandidate::from_engine(pool, &engine, &Default::default())
    });
    let target = |repo: &Repo, pool: &str| {
        repo.policy(&before)
            .alternate_pool_target(pool, &queue, &BTreeSet::new())
            .map(|c| c.pool.as_str())
    };
    assert_eq!(target(&repo, "openai"), Some("anthropic"));
    repo.excluded.extend(["anthropic".into(), "agy-3p".into()]);
    for pool in ["openai", " OpenAI-Api ", "openai-other"] {
        assert_eq!(target(&repo, pool), Some("agy-gemini"));
    }
}

#[test]
fn deletion_pool_matching_and_overrides() {
    let mut repo = Repo::new(&[]);
    let before = repo.tree();
    let mut policy = repo.policy(&before);
    for pool in [" AnThRoPiC ", "anthropic-mythos", "agy-3p"] {
        assert!(policy.matches_deletion_pool(pool));
    }
    assert!(!policy.matches_deletion_pool("openai"));
    policy.allow_deletions = true;
    assert!(!policy.matches_deletion_pool("anthropic"));
    repo.guard.pools = vec![" Custom ".into()];
    assert!(repo.policy(&before).matches_deletion_pool("CUSTOM"));
    repo.guard.pools.clear();
    assert!(repo.policy(&before).matches_deletion_pool("openai"));
    repo.guard.enabled = false;
    assert!(!repo.policy(&before).matches_deletion_pool("anthropic"));
}

const FILES: &[(&str, &str)] = &[("a", "first\n"), ("b", "second\n"), ("c", "third\n")];

#[test]
fn invalid_restore_base_reports_every_target_as_failed() {
    let repo = Repo::new(FILES);
    let paths = ["a", "b", "c"].map(PathBuf::from);
    repo.delete(&["a", "b", "c"]);
    let report = Tree::restore_clean_files(&repo.dir.0, "missing-ref", &paths);
    assert!(report.restored.is_empty());
    assert_eq!(report.failed, paths);
    assert!(report.error.is_some());
}

#[test]
fn failed_second_chunk_keeps_successes_and_reports_all_remaining_paths() {
    let repo = Repo::new(&[]);
    let paths: Vec<_> = (0..201)
        .map(|i| PathBuf::from(format!("file{i}")))
        .collect();
    for path in &paths[..100] {
        fs::write(repo.dir.0.join(path), "original").unwrap();
    }
    repo.dir.commit_all("fixture");
    for path in &paths[..100] {
        fs::remove_file(repo.dir.0.join(path)).unwrap();
    }
    let report = Tree::restore_clean_files(&repo.dir.0, "HEAD", &paths);
    assert_eq!(report.restored, paths[..100]);
    assert_eq!(report.failed, paths[100..]);
    assert!(report.error.is_some());
    assert!(paths[..100].iter().all(|p| repo.dir.0.join(p).is_file()));
}

#[test]
fn failed_disabled_and_readonly_restores_report_every_file() {
    for (mode, enabled, locked) in [
        ("write", true, true),
        ("write", false, false),
        ("readonly", true, false),
    ] {
        let mut repo = Repo::new(FILES);
        repo.guard.auto_restore = enabled;
        let before = repo.tree();
        repo.delete(&["a", "b", "c"]);
        let deleted = repo.tree();
        if locked {
            fs::write(repo.dir.0.join(".git/index.lock"), "").unwrap();
        }
        let mut policy = repo.policy(&before);
        let trip = policy.inspect_deletion(mode, "anthropic").unwrap().unwrap();
        assert_eq!(trip.restore_error.is_some(), locked);
        assert!(trip.restored_files.is_empty());
        assert_eq!(trip.unrestored_files, ["a", "b", "c"]);
        assert!(!trip.clean_rollback);
        assert_eq!(repo.tree().hash, deleted.hash);
    }
}

#[test]
fn staged_and_committed_deletions_preserve_recreated_untracked_files() {
    for commit in [false, true] {
        let repo = Repo::new(FILES);
        let before = repo.tree();
        repo.dir.git(&["rm", "-q", "a", "b", "c"]);
        if commit {
            repo.dir.commit_all("fixture");
        }
        let file = repo.dir.0.join("a");
        fs::write(&file, "replacement").unwrap();
        let trip = repo.inspect(&before).unwrap();
        assert_eq!(trip.deleted_files, ["a", "b", "c"]);
        assert_eq!(trip.unrestored_files, ["a"]);
        assert_eq!(trip.restored_files, ["b", "c"]);
        assert!(!trip.clean_rollback);
        assert!(repo.tree().is_untracked(Path::new("a")));
        assert_eq!(fs::read_to_string(file).unwrap(), "replacement");
    }
}

#[test]
fn file_limit_is_strict_and_clean_rollback_restores_index_and_worktree() {
    let repo = Repo::new(FILES);
    let before = repo.tree();
    repo.delete(&["c", "b"]);
    assert!(repo.inspect(&before).is_none());
    repo.dir.git(&["rm", "-q", "a"]);
    let trip = repo.inspect(&before).unwrap();
    assert_eq!(trip.deleted_files, ["a", "b", "c"]);
    assert_eq!(trip.restored_files, trip.deleted_files);
    assert!(trip.clean_rollback);
    assert_eq!(repo.tree().hash, before.hash);
    for (name, content) in FILES {
        assert_eq!(fs::read_to_string(repo.dir.0.join(name)).unwrap(), *content);
    }
}

#[test]
fn gutting_trips_but_balanced_refactor_and_exact_limits_do_not() {
    let original = "original\n".repeat(400);
    let repo = Repo::new(&[("large", &original)]);
    let before = repo.tree();
    let file = repo.dir.0.join("large");
    for replacement in [
        "new\n".repeat(380),
        "original\n".repeat(100),
        "original\n".to_owned() + &"new\n".repeat(133),
    ] {
        fs::write(&file, replacement).unwrap();
        assert!(repo.inspect(&before).is_none());
    }
    fs::write(&file, "new\n").unwrap();
    let trip = repo.inspect(&before).unwrap();
    assert_eq!((trip.deleted_lines, trip.added_lines), (400, 1));
    assert_eq!(trip.gutted_files, ["large"]);
    assert!(trip.deleted_files.is_empty());
    assert!(trip.clean_rollback);
    assert_eq!(fs::read_to_string(file).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn dangling_link_to_a_protected_path_is_blocked() {
    use std::os::unix::fs::symlink;
    let repo = TempDir::new();
    fs::create_dir_all(repo.0.join("src")).unwrap();
    symlink("../vault/missing", repo.0.join("src/link")).unwrap();
    let protected = [ProtectedPathConfig {
        path: "vault".into(),
        ..Default::default()
    }];
    assert!(is_protected_change(
        Path::new("src/link"),
        &repo.0,
        &repo.0,
        &protected
    ));
}

#[test]
fn preexisting_dirty_file_and_protected_target_are_never_overwritten() {
    let repo = Repo::new(FILES);
    fs::write(repo.dir.0.join("a"), "user edits").unwrap();
    let before = repo.tree();
    repo.delete(&["a", "b", "c"]);
    let protected = [ProtectedPathConfig {
        path: "b".into(),
        ..Default::default()
    }];
    let mut policy = repo.policy(&before);
    policy.protected_paths = &protected;
    let trip = policy
        .inspect_deletion("write", "anthropic")
        .unwrap()
        .unwrap();
    assert_eq!(trip.unrestored_files, ["a", "b"]);
    assert_eq!(trip.restored_files, ["c"]);
    assert!(!trip.clean_rollback);
    assert!(!repo.dir.0.join("a").exists());
    assert!(!repo.dir.0.join("b").exists());
}

#[test]
fn preexisting_deletion_is_ignored_and_left_untouched() {
    let mut repo = Repo::new(FILES);
    repo.guard.max_deleted_files = 1;
    repo.delete(&["a"]);
    let before = repo.tree();
    repo.delete(&["b", "c"]);
    let trip = repo.inspect(&before).unwrap();
    assert_eq!(trip.deleted_files, ["b", "c"]);
    assert_eq!(trip.deleted_lines, 2);
    assert!(trip.clean_rollback);
    assert!(!repo.dir.0.join("a").exists());
}

#[test]
fn unborn_repo_skips_inspection() {
    let repo = Repo::new(&[]);
    let before = repo.tree();
    assert!(!before.has_head);
    fs::write(repo.dir.0.join("new"), "new").unwrap();
    assert!(repo.inspect(&before).is_none());
    assert!(repo
        .tree()
        .deletion_report(&repo.dir.0, &before)
        .unwrap()
        .deleted_files
        .is_empty());
}

#[test]
fn staged_addition_missing_from_worktree_is_not_a_tracked_deletion() {
    let repo = Repo::new(FILES);
    let before = repo.tree();
    fs::write(repo.dir.0.join("new"), "new").unwrap();
    repo.dir.git(&["add", "new"]);
    repo.delete(&["new", "a", "b"]);
    assert!(repo.inspect(&before).is_none());
    repo.delete(&["c"]);
    let trip = repo.inspect(&before).unwrap();
    assert_eq!(trip.deleted_files, ["a", "b", "c"]);
    assert!(!trip.clean_rollback);
    assert!(!repo.dir.0.join("new").exists());
}

#[test]
fn committed_deletions_are_counted_and_restoration_does_not_reset_head() {
    let repo = Repo::new(FILES);
    let before = repo.tree();
    repo.delete(&["a", "b", "c"]);
    repo.dir.commit_all("fixture");
    let committed = repo.tree();
    let trip = repo.inspect(&before).unwrap();
    assert_eq!(trip.restored_files, ["a", "b", "c"]);
    assert_eq!(trip.deleted_lines, 3);
    assert!(!trip.clean_rollback);
    assert_eq!(repo.tree().base, committed.base);
}

#[test]
fn only_new_line_losses_count_and_dirty_contents_stay_untouched() {
    let repo = Repo::new(&[("large", &"line\n".repeat(800))]);
    let file = repo.dir.0.join("large");
    fs::write(&file, "line\n".repeat(400)).unwrap();
    let before = repo.tree();
    fs::write(&file, "line\n".repeat(399)).unwrap();
    assert!(repo.inspect(&before).is_none());
    fs::write(&file, "line\n").unwrap();
    let trip = repo.inspect(&before).unwrap();
    assert_eq!((trip.deleted_lines, trip.added_lines), (399, 0));
    assert_eq!(trip.unrestored_files, ["large"]);
    assert!(!trip.clean_rollback);
    assert_eq!(fs::read_to_string(file).unwrap(), "line\n");
}

#[test]
fn binary_deletion_and_literal_pathspecs_restore_only_targets() {
    let repo = Repo::new(&[
        ("a[1]", "one\n"),
        ("a1", "other\n"),
        ("binary", "\0data"),
        ("-file", "two\n"),
    ]);
    let before = repo.tree();
    fs::write(repo.dir.0.join("a1"), "keep\n").unwrap();
    repo.delete(&["a[1]", "binary", "-file"]);
    let trip = repo.inspect(&before).unwrap();
    assert_eq!(trip.deleted_lines, 3);
    assert_eq!(trip.restored_files, ["-file", "a[1]", "binary"]);
    assert!(!trip.clean_rollback);
    assert_eq!(fs::read_to_string(repo.dir.0.join("a1")).unwrap(), "keep\n");
}

#[test]
fn limit_fallback_enforces_repo_model_rules_on_fallback_and_queue() {
    let repo = Repo::new(&[]);
    let before = repo.tree();
    let repo_dir = repo.dir.0.join("secret-vault");
    fs::create_dir_all(&repo_dir).unwrap();
    let rules = [crate::policy::RepoModelRule {
        repo_pattern: "*secret-vault*".into(),
        deny_pools: vec!["anthropic".into()],
        deny_models: vec!["claude-*".into()],
        allow_engines: vec!["claude-audit".into()],
        allow_modes: vec!["readonly".into()],
    }];
    let mut engines_cfg = std::collections::BTreeMap::new();
    for (name, pool, model) in [
        ("primary", "openai", "gpt-5.4"),
        ("agy-claude", "agy-3p", "claude-opus-4-6"),
        ("claude-audit", "anthropic", "claude-opus-4-6"),
        ("gemini-deep", "agy-gemini", "gemini-3-pro"),
    ] {
        let mut e = EngineConfig {
            tier: "deep".into(),
            provider_pool: pool.into(),
            model: Some(model.into()),
            ..Default::default()
        };
        match name {
            "primary" => e.fallback_engine = "agy-claude".into(),
            "gemini-deep" => e.args = vec!["--model".into(), "{model}".into()],
            _ => (),
        }
        engines_cfg.insert(name.into(), e);
    }
    let registry = Engines::new(&engines_cfg).unwrap();
    let queue: Vec<_> = ["agy-claude", "claude-audit", "gemini-deep"]
        .into_iter()
        .map(|name| TierCandidate::from_engine(name, &registry.entries[name], &Default::default()))
        .collect();
    let mut policy = repo.policy(&before);
    policy.dir = &repo_dir;
    policy.repo_dir = &repo_dir;
    policy.repo_model_rules = &rules;
    policy.root = None;
    policy.before = None;
    let seen = BTreeSet::from(["primary".to_owned()]);
    let primary = &registry.entries["primary"];
    for (mode, name) in [("write", "gemini-deep"), ("readonly", "claude-audit")] {
        policy.mode = mode;
        let health = EngineHealthStore::default();
        let next = policy.limit_fallback(&registry, "primary", primary, &queue, &seen, &health);
        assert_eq!(next.unwrap(), Some(name));
    }
}

#[test]
fn custom_cli_without_model_forwarding_fails_closed_when_deny_models_is_active() {
    let repo = Repo::new(&[]);
    let repo_dir = repo.dir.0.join("secret-vault");
    fs::create_dir_all(&repo_dir).unwrap();
    let before = repo.tree();
    let rules = [crate::policy::RepoModelRule {
        repo_pattern: "*secret*".into(),
        deny_models: vec!["claude-*".into()],
        ..Default::default()
    }];
    let mut policy = repo.policy(&before);
    policy.repo_dir = &repo_dir;
    policy.mode = "readonly";
    policy.requested_model = "gpt-5.4";
    policy.repo_model_rules = &rules;
    let unforwarded = EngineConfig {
        kind: "cli".into(),
        provider_pool: "openai".into(),
        args: vec!["exec".into(), "{prompt}".into()],
        ..Default::default()
    };
    assert!(policy
        .repo_policy_denial("custom-cli", &unforwarded)
        .unwrap()
        .contains("not forwarded"));
    assert!(policy.repo_policy_denial("codex", &unforwarded).is_none());
    for (args, allowed) in [
        ("--model {model}", true),
        ("--model=gpt-5.4", true),
        ("--model claude-opus-4-6", false),
    ] {
        let mut engine = unforwarded.clone();
        engine.args = args.split_whitespace().map(String::from).collect();
        assert_eq!(
            policy.repo_policy_denial("custom-cli", &engine).is_none(),
            allowed
        );
    }
    policy.repo_model_rules = &[];
    assert!(policy
        .repo_policy_denial("custom-cli", &unforwarded)
        .is_none());
}
