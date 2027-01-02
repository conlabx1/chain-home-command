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
    crate::fs_util::ensure_private_dir(&locks)?;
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
        match mode {
            "readonly" => Ok(true),
            "write" if self.root.is_some() && self.before.is_some() => self.tree_unchanged(),
            _ => Ok(false),
        }
    }
    pub(super) fn tree_unchanged(&mut self) -> io::Result<bool> {
        let (Some(root), Some(before)) = (self.root, self.before) else {
            return Ok(self.mode != "write");
        };
        if self.after.is_none() {
            self.after = Some(Tree::read(root)?);
        }
        Ok(self
            .after
            .as_ref()
            .is_some_and(|after| after.hash == before.hash))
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
        health: &EngineHealthStore,
    ) -> io::Result<Option<&'a str>> {
        let is_unhealthy = |name: &str| health.unhealthy.contains_key(name);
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
#[path = "guard_tests.rs"]
mod tests;
