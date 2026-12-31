use crate::{
    config::{load_config, load_global_config, ChainHomeConfig, ProtectedPathConfig},
    paths::{find_git_root, is_path_equal_or_inside, resolve_path},
};
use serde::Serialize;
use std::{
    io,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassificationResult {
    pub enforced: bool,
    pub exempt: bool,
    pub project: Option<String>,
    pub reason: String,
    pub repo_root: Option<PathBuf>,
    pub worker_blocked_protected_path: bool,
    pub resolved_path: PathBuf,
}

impl ClassificationResult {
    fn matched(mut self, reason: &str, project: Option<String>, exempt: bool) -> Self {
        self.reason = reason.to_owned();
        self.project = project;
        self.exempt = exempt;
        self.enforced = !exempt;
        self
    }
}

pub(crate) fn combined_protected_paths(
    cfg: &ChainHomeConfig,
) -> io::Result<Vec<ProtectedPathConfig>> {
    let mut paths = load_global_config()?.protected_paths;
    for entry in &cfg.protected_paths {
        if !paths.contains(entry) {
            paths.push(entry.clone());
        }
    }
    let key_entry = ProtectedPathConfig {
        path: crate::receipt::default_key_path()
            .to_string_lossy()
            .into_owned(),
        allow_exceptions: vec![],
    };
    if !key_entry.path.is_empty() && !paths.contains(&key_entry) {
        paths.push(key_entry);
    }
    Ok(paths)
}

pub(crate) fn protected(path: &Path, base: Option<&Path>, paths: &[ProtectedPathConfig]) -> bool {
    paths.iter().any(|p| {
        let parent = resolve_path(&p.path, base);
        !p.path.is_empty()
            && is_path_equal_or_inside(path, &parent)
            && !p.allow_exceptions.iter().any(|s| {
                !s.is_empty() && is_path_equal_or_inside(path, &resolve_path(s, Some(&parent)))
            })
    })
}

pub(crate) fn contains_protected_path(
    target: &Path,
    base: Option<&Path>,
    paths: &[ProtectedPathConfig],
) -> bool {
    let target = resolve_path(&target.to_string_lossy(), base);
    paths.iter().any(|p| {
        if p.path.is_empty() {
            return false;
        }
        let parent = resolve_path(&p.path, base);
        is_path_equal_or_inside(&parent, &target)
            && !p.allow_exceptions.iter().any(|s| {
                !s.is_empty() && is_path_equal_or_inside(&parent, &resolve_path(s, Some(&parent)))
            })
    })
}

pub(crate) fn registered_match<'a>(
    path: &Path,
    base: Option<&Path>,
    config: &'a ChainHomeConfig,
) -> Option<(&'a str, &'static str)> {
    let within = |prefix: &str| {
        !prefix.is_empty() && is_path_equal_or_inside(path, &resolve_path(prefix, base))
    };
    if let Some((name, _)) = config
        .registered_projects
        .iter()
        .flat_map(|(name, p)| p.paths.iter().map(move |dir| (name, dir)))
        .filter(|(_, dir)| within(dir))
        .max_by_key(|(_, dir)| dir.len())
    {
        return Some((name, "registered_project"));
    }
    for dir in &config.workspaces_roots {
        let workspace = resolve_path(dir, base);
        if let Some(name) = path
            .strip_prefix(workspace)
            .ok()
            .and_then(|p| p.components().next())
            .and_then(|c| c.as_os_str().to_str())
        {
            if let Some((project, _)) = config
                .registered_projects
                .iter()
                .find(|(_, p)| p.worktree_names.iter().any(|n| n == name))
            {
                return Some((project, "registered_worktree"));
            }
        }
    }
    None
}

fn repo_root_is_enforced(root: &Path, config: &ChainHomeConfig) -> Option<&'static str> {
    let auto = &config.auto_detect;
    if auto
        .marker_files
        .iter()
        .any(|marker| root.join(marker).is_file())
    {
        return Some("marker_file");
    }
    if auto.enabled {
        let mut cmd = Command::new("git");
        crate::child_env::scrub_git_env(&mut cmd);
        if let Ok(out) = cmd.arg("-C").arg(root).args(["ls-files", "-z"]).output() {
            if out.status.success()
                && out.stdout.iter().filter(|&&b| b == 0).count() >= auto.min_git_tracked_files
            {
                return Some("git_tracked_files");
            }
        }
    }
    None
}

fn enforced_ancestor(
    root: &Path,
    base: Option<&Path>,
    config: &ChainHomeConfig,
) -> Option<(Option<String>, &'static str)> {
    let home = resolve_path(&crate::paths::home_dir().to_string_lossy(), None);
    let is_exempt = |p: &Path| {
        config
            .exempt_paths
            .iter()
            .any(|dir| !dir.is_empty() && is_path_equal_or_inside(p, &resolve_path(dir, base)))
    };
    let mut next = root.parent().map(Path::to_path_buf);
    while let Some(anc) = next {
        if let Some((name, reason)) = registered_match(&anc, base, config) {
            return Some((Some(name.to_owned()), reason));
        }
        if let Some(anc_root) = find_git_root(&anc) {
            if anc_root != root && !is_exempt(&anc_root) {
                if let Some((name, reason)) = registered_match(&anc_root, base, config) {
                    return Some((Some(name.to_owned()), reason));
                }
                let opted_out = config
                    .auto_detect
                    .opt_out_marker_files
                    .iter()
                    .any(|marker| anc_root.join(marker).is_file());
                if !opted_out {
                    if let Some(reason) = repo_root_is_enforced(&anc_root, config) {
                        let project = anc_root
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned());
                        return Some((project, reason));
                    }
                }
            }
            if anc_root == home {
                break;
            }
            next = anc_root.parent().map(Path::to_path_buf);
            continue;
        }
        if anc == home {
            break;
        }
        next = anc.parent().map(Path::to_path_buf);
    }
    None
}

pub fn classify_path(
    raw: &str,
    base: Option<&Path>,
    config: &ChainHomeConfig,
    allow_bot_home_mapping: bool,
) -> ClassificationResult {
    let path = resolve_path(raw, base);
    let root = find_git_root(&path);
    let within = |prefix: &str| {
        !prefix.is_empty() && is_path_equal_or_inside(&path, &resolve_path(prefix, base))
    };
    let result = ClassificationResult {
        enforced: false,
        exempt: false,
        project: None,
        reason: "unmanaged".into(),
        repo_root: root.clone(),
        worker_blocked_protected_path: protected(&path, base, &config.protected_paths),
        resolved_path: path.clone(),
    };
    if allow_bot_home_mapping {
        if let Some((_, project)) = config
            .bot_home_projects
            .iter()
            .filter(|(key, _)| within(key))
            .max_by_key(|(key, _)| key.len())
        {
            return result.matched("bot_home_project", Some(project.clone()), false);
        }
    }
    if config.exempt_paths.iter().any(|dir| within(dir)) {
        return result.matched("exempt_path", None, true);
    }
    if let Some((name, reason)) = registered_match(&path, base, config) {
        return result.matched(reason, Some(name.to_owned()), false);
    }
    if let Some(root) = root {
        let auto = &config.auto_detect;
        let project = root.file_name().map(|s| s.to_string_lossy().into_owned());
        let ancestor = enforced_ancestor(&root, base, config);
        if ancestor.is_none()
            && auto
                .opt_out_marker_files
                .iter()
                .any(|marker| root.join(marker).is_file())
        {
            return result.matched("opt_out_marker", project, true);
        }
        if let Some(reason) = repo_root_is_enforced(&root, config) {
            return result.matched(reason, project, false);
        }
        if let Some((anc_project, anc_reason)) = ancestor {
            return result.matched(anc_reason, anc_project, false);
        }
    }
    result
}

pub fn classify_configured(
    raw: &str,
    base: Option<&Path>,
    allow_mapping: bool,
) -> io::Result<ClassificationResult> {
    let repo = find_git_root(&resolve_path(raw, base));
    let config = load_config(repo.as_deref())?;
    Ok(classify_path(raw, base, &config, allow_mapping))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{ProtectedPathConfig, RegisteredProject},
        test_support::TempDir,
    };
    use std::fs;

    #[test]
    fn precedence_and_protected_exceptions() {
        let tmp = TempDir::new();
        let mut cfg = ChainHomeConfig {
            exempt_paths: vec!["work".into()],
            ..Default::default()
        };
        cfg.bot_home_projects
            .insert("work/bot".into(), "sample".into());
        cfg.registered_projects.insert(
            "sample".into(),
            RegisteredProject {
                paths: vec!["work".into()],
                worktree_names: vec!["feature".into()],
                ..Default::default()
            },
        );
        cfg.protected_paths.push(ProtectedPathConfig {
            path: "work".into(),
            allow_exceptions: vec!["public".into()],
        });
        cfg.workspaces_roots.push("trees".into());
        let inspect =
            |s, cfg: &ChainHomeConfig, mapping| classify_path(s, Some(&tmp.0), cfg, mapping);
        assert_eq!(inspect("work/bot/a", &cfg, true).reason, "bot_home_project");
        assert!(inspect("work/bot/a", &cfg, false).exempt);
        cfg.exempt_paths.clear();
        let result = inspect("work/other", &cfg, false);
        assert!(result.enforced && result.worker_blocked_protected_path);
        assert!(!inspect("work/public/a", &cfg, false).worker_blocked_protected_path);
        assert_eq!(
            inspect("trees/feature/new", &cfg, false).reason,
            "registered_worktree"
        );
        assert!(!inspect("trees/feature2", &cfg, false).enforced);
    }

    #[test]
    fn git_threshold_and_markers() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        let mut config = ChainHomeConfig {
            exempt_paths: vec![],
            ..Default::default()
        };
        config.auto_detect.min_git_tracked_files = 1;
        let check = |cfg: &ChainHomeConfig| classify_path("src", Some(&tmp.0), cfg, false);
        assert!(!check(&config).enforced);
        fs::write(tmp.0.join("tracked"), "data").unwrap();
        tmp.git(&["add", "tracked"]);
        assert_eq!(check(&config).reason, "git_tracked_files");
        config.auto_detect.enabled = false;
        assert!(!check(&config).enforced);
        fs::write(tmp.0.join(".chain-home"), "").unwrap();
        assert!(check(&config).enforced);
        fs::write(tmp.0.join(".no-chain-home"), "").unwrap();
        assert!(check(&config).exempt);
    }

    #[test]
    fn nested_git_and_opt_out_marker_cannot_exempt_enforced_parent_repo() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        fs::write(tmp.0.join("tracked.rs"), "fn main() {}\n").unwrap();
        tmp.git(&["add", "tracked.rs"]);

        let mut config = ChainHomeConfig {
            exempt_paths: vec![],
            ..Default::default()
        };
        config.auto_detect.min_git_tracked_files = 1;

        // 1. Fake empty sub/.git + sub/.no-chain-home
        let fake_sub = tmp.0.join("fake_sub");
        fs::create_dir_all(fake_sub.join(".git")).unwrap();
        fs::write(fake_sub.join(".no-chain-home"), "").unwrap();
        fs::write(fake_sub.join("file.rs"), "fn a() {}\n").unwrap();
        let fake_res = classify_path("fake_sub/file.rs", Some(&tmp.0), &config, false);
        assert!(fake_res.enforced);
        assert!(!fake_res.exempt);

        // 2. Real git init in sub/ + sub/.no-chain-home
        let real_sub = tmp.0.join("real_sub");
        fs::create_dir_all(&real_sub).unwrap();
        let st = Command::new("git")
            .arg("-C")
            .arg(&real_sub)
            .args(["init", "-q"])
            .status()
            .unwrap();
        assert!(st.success());
        fs::write(real_sub.join(".no-chain-home"), "").unwrap();
        fs::write(real_sub.join("file.rs"), "fn b() {}\n").unwrap();
        let real_res = classify_path("real_sub/file.rs", Some(&tmp.0), &config, false);
        assert!(real_res.enforced);
        assert!(!real_res.exempt);

        // 3. When parent repo is NOT enforced (auto_detect disabled, no marker, not registered),
        //    a nested git repo must NOT be falsely enforced merely because parent has .git.
        let mut disabled_cfg = ChainHomeConfig {
            exempt_paths: vec![],
            ..Default::default()
        };
        disabled_cfg.auto_detect.enabled = false;
        let nested_unmanaged =
            classify_path("real_sub/file.rs", Some(&tmp.0), &disabled_cfg, false);
        assert!(
            !nested_unmanaged.enforced,
            "unenforced parent repo should not enforce nested repo: {nested_unmanaged:?}"
        );
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn protected_catches_uncreated_uppercase_path_on_case_insensitive_os() {
        let tmp = TempDir::new();
        let cfg = ChainHomeConfig {
            exempt_paths: vec![],
            protected_paths: vec![ProtectedPathConfig {
                path: "secret".into(),
                allow_exceptions: vec![],
            }],
            ..Default::default()
        };
        let result = classify_path("SECRET/new-file.txt", Some(&tmp.0), &cfg, false);
        assert!(result.worker_blocked_protected_path);
        assert!(
            !classify_path("SECRET2/new-file.txt", Some(&tmp.0), &cfg, false)
                .worker_blocked_protected_path
        );
    }
}
