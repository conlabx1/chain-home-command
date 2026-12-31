use super::{preflight::EngineHealthStore, tree::Tree, Engines};
use crate::{
    classifier::protected,
    config::{
        ChainHomeConfig, DeletionGuardConfig, EngineConfig, ProtectedPathConfig, RegisteredProject,
    },
    paths::resolve_path,
    quota::TierCandidate,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
    time::Duration,
};

pub(crate) fn resolve_excluded_pools(
    cfg: &ChainHomeConfig,
    project: Option<&RegisteredProject>,
    cli_pools: &[String],
) -> BTreeSet<String> {
    cfg.excluded_pools
        .iter()
        .chain(project.into_iter().flat_map(|p| &p.excluded_pools))
        .chain(cli_pools)
        .map(|pool| pool.trim().to_ascii_lowercase())
        .filter(|pool| !pool.is_empty())
        .collect()
}

pub(crate) fn is_protected_path(
    path: &Path,
    dir: &Path,
    root: Option<&Path>,
    protected_paths: &[ProtectedPathConfig],
) -> bool {
    protected(path, None, protected_paths)
        || protected(path, Some(dir), protected_paths)
        || root.is_some_and(|root| root != dir && protected(path, Some(root), protected_paths))
}

pub(crate) fn is_protected_change(
    relative: &Path,
    dir: &Path,
    root: &Path,
    protected_paths: &[ProtectedPathConfig],
) -> bool {
    if protected_paths.is_empty() {
        return false;
    }
    let path = root.join(relative);
    let blocked = |p: &Path| is_protected_path(p, dir, Some(root), protected_paths);
    if blocked(&path) {
        return true;
    }
    // A dangling link may still name a protected destination in this repository.
    let target = match relative
        .to_str()
        .map(|raw| super::scope::normalize_repo_path(root, raw))
    {
        Some(Ok(normalized)) => root.join(normalized.display),
        _ => path,
    };
    blocked(&resolve_path(&target.to_string_lossy(), None))
}

pub(super) fn lock_repo(state: &Path, root: &Path, readonly: bool) -> io::Result<fs::File> {
    let locks = state.join("repo-locks");
    fs::create_dir_all(&locks)?;
    let hash = Sha256::digest(root.as_os_str().as_encoded_bytes());
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(locks.join(format!("{hash:x}.lock")))?;
    if readonly {
        file.lock_shared()?;
    } else {
        file.lock()?;
    }
    Ok(file)
}

pub(super) enum AttemptOutcome {
    Completed(i32, Option<Tree>),
    DeletionBlocked,
    TxRolledBack,
}

pub(super) struct DeletionGuardTrip {
    pub deleted_files: Vec<String>,
    pub gutted_files: Vec<String>,
    pub deleted_lines: usize,
    pub added_lines: usize,
    pub restored_files: Vec<String>,
    pub unrestored_files: Vec<String>,
    pub restore_error: Option<String>,
    pub clean_rollback: bool,
}

impl DeletionGuardTrip {
    pub(super) fn warn(&self, canonical: &str, pool: &str, untrusted: bool) {
        debug_assert!(
            !self.deleted_files.is_empty()
                || self.deleted_lines > self.added_lines.saturating_mul(3)
        );
        let unrestored = if self.unrestored_files.is_empty() {
            String::new()
        } else {
            format!(" unrestored={}", self.unrestored_files.len())
        };
        let summary = format!(
            "[ORCH-DELETION-GUARD] engine={canonical} pool={pool} deleted_files={} deleted_lines={} restored={}{unrestored}",
            self.deleted_files.len(), self.deleted_lines, self.restored_files.len()
        );
        if untrusted {
            eprintln!("{summary}");
            return;
        }
        let files = self
            .deleted_files
            .iter()
            .chain(&self.gutted_files)
            .take(5)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(",");
        let restore_error = match &self.restore_error {
            Some(err) => format!(" restore_error={}", err.replace(['\r', '\n'], " ")),
            None => String::new(),
        };
        eprintln!("{summary} files={files}{restore_error}");
    }
}

fn names(paths: Vec<PathBuf>) -> Vec<String> {
    paths
        .into_iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect()
}

pub(super) enum StallRecovery<'a> {
    Reroute(&'a TierCandidate),
    RetrySame,
}

impl<'a> StallRecovery<'a> {
    pub(super) fn next_engine(
        self,
        canonical: &'a str,
        idle_sec: u64,
        attempt: u32,
        max: u32,
    ) -> &'a str {
        match self {
            Self::Reroute(next) => {
                eprintln!(
                    "[ORCH-STALL-REROUTE] {canonical} -> {} (idle_sec={idle_sec})",
                    next.engine
                );
                &next.engine
            }
            Self::RetrySame => {
                eprintln!(
                    "[ORCH-STALL-RETRY] {canonical} (attempt {attempt}/{max}, idle_sec={idle_sec})"
                );
                canonical
            }
        }
    }
}

pub(super) struct AttemptPolicy<'a> {
    pub max_stall_retries: u32,
    pub default_idle_timeout: Option<Duration>,
    pub patch: bool,
    pub allow_deletions: bool,
    pub untrusted: bool,
    pub deletion_guard: &'a DeletionGuardConfig,
    pub dir: &'a Path,
    pub repo_dir: &'a Path,
    pub repo_model_rules: &'a [crate::policy::RepoModelRule],
    pub mode: &'a str,
    pub requested_model: &'a str,
    pub protected_paths: &'a [ProtectedPathConfig],
    pub excluded: &'a BTreeSet<String>,
    pub root: Option<&'a Path>,
    pub before: Option<&'a Tree>,
    pub after: Option<Tree>,
}

impl AttemptPolicy<'_> {
    pub(super) fn effective_idle_timeout(&self, engine: &EngineConfig) -> Option<Duration> {
        match engine.idle_timeout_sec {
            Some(0) => None,
            Some(n) => Some(Duration::from_secs(n)),
            None => self.default_idle_timeout,
        }
    }

    pub(super) fn stall_recovery<'a>(
        &mut self,
        mode: &str,
        pool: &str,
        tier_queue: &'a [TierCandidate],
        seen: &BTreeSet<String>,
        retries: u32,
    ) -> io::Result<Option<StallRecovery<'a>>> {
        if retries >= self.max_stall_retries || !self.safe_to_retry(mode)? {
            return Ok(None);
        }
        Ok(Some(
            self.alternate_pool_target(pool, tier_queue, seen)
                .map_or(StallRecovery::RetrySame, StallRecovery::Reroute),
        ))
    }

    pub(super) fn matches_deletion_pool(&self, pool: &str) -> bool {
        let guard = self.deletion_guard;
        guard.enabled
            && !self.allow_deletions
            && (guard.pools.is_empty()
                || guard
                    .pools
                    .iter()
                    .any(|p| p.trim().eq_ignore_ascii_case(pool.trim())))
    }

    pub(super) fn safe_to_retry(&mut self, mode: &str) -> io::Result<bool> {
        match (mode, self.root, self.before) {
            ("readonly", _, _) => Ok(true),
            ("write", Some(root), Some(before)) => {
                let after = match self.after.take() {
                    Some(tree) => self.after.insert(tree),
                    None => self.after.insert(Tree::read(root)?),
                };
                Ok(after.hash == before.hash)
            }
            _ => Ok(false),
        }
    }

    pub(super) fn alternate_pool_target<'a>(
        &self,
        pool: &str,
        queue: &'a [TierCandidate],
        seen: &BTreeSet<String>,
    ) -> Option<&'a TierCandidate> {
        let related = |p: &str| p.starts_with("anthropic") || p == "agy-3p";
        let openai_pool = |p: &str| p == "openai" || p.starts_with("openai-");
        let current = pool.trim().to_ascii_lowercase();
        queue.iter().find(|c| {
            let other = c.pool.trim().to_ascii_lowercase();
            let same_pool = other == current || (openai_pool(&current) && openai_pool(&other));
            crate::contracts::is_safe_reroute_pool(
                related(&current),
                related(&other),
                self.excluded.contains(&other),
                same_pool,
                seen.contains(&c.engine),
            )
        })
    }

    pub(super) fn repo_policy_denial(&self, name: &str, engine: &EngineConfig) -> Option<String> {
        let pool = engine.effective_pool(name);
        let model = super::active::selected_model(engine, self.requested_model);
        if let Some(reason) = crate::policy::repo_rule_denies_engine(
            self.repo_dir,
            self.repo_model_rules,
            name,
            &pool,
            (!model.is_empty()).then_some(model),
            self.mode,
        ) {
            return Some(reason);
        }
        if !super::process::cli_forwards_model(name, engine, self.mode, model) {
            let restricted =
                crate::policy::matched_repo_model_rules(self.repo_dir, self.repo_model_rules)
                    .into_iter()
                    .find(|rule| {
                        !rule.deny_models.is_empty() && !rule.allows_engine_in_mode(name, self.mode)
                    });
            if let Some(rule) = restricted {
                return Some(format!(
                    "repo policy rule '{}' denies custom CLI engine '{name}': model '{model}' is not forwarded in argv (add --model or {{model}})",
                    rule.repo_pattern
                ));
            }
        }
        None
    }

    pub(super) fn limit_fallback<'a>(
        &self,
        registry: &'a Engines,
        canonical: &str,
        engine: &EngineConfig,
        tier_queue: &'a [TierCandidate],
        seen: &BTreeSet<String>,
        health: Option<(&EngineHealthStore, i64)>,
    ) -> io::Result<Option<&'a str>> {
        let is_unhealthy = |name: &str| {
            health.is_some_and(|(store, now_ts)| store.is_unhealthy(name, now_ts).is_some())
        };
        let routed = !tier_queue.is_empty();
        if !engine.fallback_engine.is_empty() {
            let (target, e) = registry.resolve(&engine.fallback_engine)?;
            let target_pool = e.effective_pool(target);
            if self
                .excluded
                .contains(&target_pool.trim().to_ascii_lowercase())
            {
                eprintln!(
                    "[ORCH-FALLBACK-SKIP] {canonical} -> {target} (excluded pool: {target_pool})"
                );
            } else if let Some(reason) = self.repo_policy_denial(target, e) {
                eprintln!("[ORCH-FALLBACK-SKIP] {canonical} -> {target} ({reason})");
            } else if is_unhealthy(target) {
                eprintln!("[ORCH-FALLBACK-SKIP] {canonical} -> {target} (temporarily unhealthy)");
            } else if seen.contains(target) {
                if !routed {
                    return Err(io::Error::other("worker fallback cycle"));
                }
            } else if engine.tier != e.tier {
                eprintln!(
                    "[ORCH-FALLBACK-SKIP] {canonical} -> {target} (tier mismatch: {} != {})",
                    engine.tier, e.tier
                );
            } else if !routed || tier_queue.iter().any(|c| c.engine == target) {
                return Ok(Some(target));
            }
        }
        Ok(tier_queue
            .iter()
            .find(|c| {
                !seen.contains(&c.engine)
                    && !is_unhealthy(&c.engine)
                    && registry
                        .resolve(&c.engine)
                        .ok()
                        .is_none_or(|(n, e)| self.repo_policy_denial(n, e).is_none())
            })
            .map(|c| c.engine.as_str()))
    }

    pub(super) fn inspect_deletion(
        &mut self,
        mode: &str,
        pool: &str,
    ) -> io::Result<Option<DeletionGuardTrip>> {
        if !self.matches_deletion_pool(pool) {
            return Ok(None);
        }
        let (Some(root), Some(before)) = (self.root, self.before) else {
            return Ok(None);
        };
        if !before.has_head {
            return Ok(None);
        }
        let after = match self.after.take() {
            Some(tree) => tree,
            None => Tree::read(root)?,
        };
        if after.hash == before.hash {
            self.after = Some(after);
            return Ok(None);
        }
        let report = after.deletion_report(root, before)?;
        let files_exceeded = report.deleted_files.len() > self.deletion_guard.max_deleted_files;
        let lines_exceeded = report.deleted_lines > self.deletion_guard.max_deleted_lines
            && report.deleted_lines > report.added_lines.saturating_mul(3);
        if !files_exceeded && !lines_exceeded {
            self.after = Some(after);
            return Ok(None);
        }

        let protected =
            |relative: &Path| is_protected_change(relative, self.dir, root, self.protected_paths);
        let touched_protected = after
            .changed_files(root, before)?
            .iter()
            .any(|p| protected(Path::new(p)));
        let mut targets: BTreeSet<_> = report.deleted_files.iter().cloned().collect();
        if lines_exceeded {
            targets.extend(report.gutted_files.iter().cloned());
        }
        let (clean, mut unrestored): (Vec<_>, Vec<_>) = targets.into_iter().partition(|p| {
            crate::contracts::should_restore_path(
                self.deletion_guard.auto_restore,
                mode == "write",
                before.was_dirty(p),
                protected(p),
                after.is_untracked(p),
            )
        });
        let restore = if !clean.is_empty() {
            Tree::restore_clean_files(root, &before.base, &clean)
        } else {
            Default::default()
        };
        unrestored.extend(restore.failed);
        let tree_matches = restore.error.is_none()
            && unrestored.is_empty()
            && !touched_protected
            && Tree::read(root)?.hash == before.hash;
        let clean_rollback = crate::contracts::can_reroute_after_deletion(
            true,
            restore.error.is_some(),
            touched_protected,
            !unrestored.is_empty(),
            tree_matches,
        );
        Ok(Some(DeletionGuardTrip {
            deleted_files: names(report.deleted_files),
            gutted_files: names(report.gutted_files),
            deleted_lines: report.deleted_lines,
            added_lines: report.added_lines,
            restored_files: names(restore.restored),
            unrestored_files: names(unrestored),
            restore_error: restore.error,
            clean_rollback,
        }))
    }
}

#[cfg(test)]
mod tests {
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
                repo.commit();
            }
            repo
        }

        fn commit(&self) {
            self.dir.git(&["add", "-A"]);
            self.dir.git(&[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "-qm",
                "fixture",
            ]);
        }

        fn tree(&self) -> Tree {
            Tree::read(&self.dir.0).unwrap()
        }

        fn policy<'a>(&'a self, before: &'a Tree) -> AttemptPolicy<'a> {
            AttemptPolicy {
                max_stall_retries: 1,
                default_idle_timeout: Some(Duration::from_secs(600)),
                patch: false,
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
        repo.commit();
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
    fn checkout_failure_still_returns_a_deletion_trip() {
        let repo = Repo::new(FILES);
        let before = repo.tree();
        repo.delete(&["a", "b", "c"]);
        fs::write(repo.dir.0.join(".git/index.lock"), "").unwrap();
        let trip = repo.inspect(&before).unwrap();
        assert!(trip.restore_error.is_some());
        assert!(trip.restored_files.is_empty());
        assert_eq!(trip.unrestored_files, ["a", "b", "c"]);
        assert!(!trip.clean_rollback);
    }

    #[test]
    fn staged_and_committed_deletions_preserve_recreated_untracked_files() {
        for commit in [false, true] {
            let repo = Repo::new(FILES);
            let before = repo.tree();
            repo.dir.git(&["rm", "-q", "a", "b", "c"]);
            if commit {
                repo.commit();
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
    fn readonly_deletion_leaves_index_and_worktree_unchanged() {
        let repo = Repo::new(FILES);
        let before = repo.tree();
        repo.delete(&["a", "b", "c"]);
        let deleted = repo.tree();
        let trip = repo
            .policy(&before)
            .inspect_deletion("readonly", "anthropic")
            .unwrap()
            .unwrap();
        assert!(trip.restored_files.is_empty());
        assert_eq!(trip.unrestored_files, ["a", "b", "c"]);
        assert!(trip.restore_error.is_none());
        assert!(!trip.clean_rollback);
        assert_eq!(repo.tree().hash, deleted.hash);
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
        repo.commit();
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
        let tmp = TempDir::new();
        let repo_dir = tmp.0.join("secret-vault");
        fs::create_dir_all(&repo_dir).unwrap();
        let rules = [crate::policy::RepoModelRule {
            repo_pattern: "*secret-vault*".into(),
            deny_pools: vec!["anthropic".into()],
            deny_models: vec!["claude-*".into()],
            allow_engines: vec!["claude-audit".into()],
            allow_modes: vec!["readonly".into()],
        }];
        let mut engines_cfg = std::collections::BTreeMap::new();
        engines_cfg.insert(
            "primary".into(),
            EngineConfig {
                tier: "deep".into(),
                provider_pool: "openai".into(),
                model: Some("gpt-5.4".into()),
                fallback_engine: "agy-claude".into(),
                ..Default::default()
            },
        );
        engines_cfg.insert(
            "agy-claude".into(),
            EngineConfig {
                tier: "deep".into(),
                provider_pool: "agy-3p".into(),
                model: Some("claude-opus-4-6".into()),
                ..Default::default()
            },
        );
        engines_cfg.insert(
            "claude-audit".into(),
            EngineConfig {
                tier: "deep".into(),
                provider_pool: "anthropic".into(),
                model: Some("claude-opus-4-6".into()),
                ..Default::default()
            },
        );
        engines_cfg.insert(
            "gemini-deep".into(),
            EngineConfig {
                tier: "deep".into(),
                provider_pool: "agy-gemini".into(),
                model: Some("gemini-3-pro".into()),
                args: vec!["--model".into(), "{model}".into()],
                ..Default::default()
            },
        );
        let registry = Engines::new(&engines_cfg).unwrap();
        let queue: Vec<_> = ["agy-claude", "claude-audit", "gemini-deep"]
            .into_iter()
            .map(|name| {
                TierCandidate::from_engine(name, &registry.entries[name], &Default::default())
            })
            .collect();
        let excluded = BTreeSet::new();
        let guard = DeletionGuardConfig::default();
        let make_policy = |mode: &'static str| AttemptPolicy {
            max_stall_retries: 1,
            default_idle_timeout: None,
            patch: false,
            allow_deletions: false,
            untrusted: false,
            protected_paths: &[],
            excluded: &excluded,
            deletion_guard: &guard,
            dir: &repo_dir,
            repo_dir: &repo_dir,
            repo_model_rules: &rules,
            mode,
            requested_model: "",
            root: None,
            before: None,
            after: None,
        };
        let seen = BTreeSet::from(["primary".to_owned()]);
        // In write mode: agy-claude (anthropic family) and claude-audit (readonly only) are skipped -> gemini-deep chosen.
        assert_eq!(
            make_policy("write")
                .limit_fallback(
                    &registry,
                    "primary",
                    &registry.entries["primary"],
                    &queue,
                    &seen,
                    None
                )
                .unwrap(),
            Some("gemini-deep")
        );
        // In readonly mode: agy-claude is skipped, claude-audit is explicitly allowed -> claude-audit chosen.
        assert_eq!(
            make_policy("readonly")
                .limit_fallback(
                    &registry,
                    "primary",
                    &registry.entries["primary"],
                    &queue,
                    &seen,
                    None
                )
                .unwrap(),
            Some("claude-audit")
        );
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
        let with_args = |args: &[&str]| EngineConfig {
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            ..unforwarded.clone()
        };
        assert!(policy
            .repo_policy_denial("custom-cli", &with_args(&["--model", "{model}"]))
            .is_none());
        assert!(policy
            .repo_policy_denial("custom-cli", &with_args(&["--model=gpt-5.4"]))
            .is_none());
        assert!(policy
            .repo_policy_denial("custom-cli", &with_args(&["--model", "claude-opus-4-6"]))
            .is_some());
        policy.repo_model_rules = &[];
        assert!(policy
            .repo_policy_denial("custom-cli", &unforwarded)
            .is_none());
    }

    #[test]
    fn disabled_restoration_leaves_all_targets_unrestored() {
        let mut repo = Repo::new(FILES);
        repo.guard.auto_restore = false;
        let before = repo.tree();
        repo.delete(&["a", "b", "c"]);
        let trip = repo.inspect(&before).unwrap();
        assert_eq!(trip.unrestored_files, ["a", "b", "c"]);
        assert!(trip.restored_files.is_empty());
        assert!(!trip.clean_rollback);
    }
}
