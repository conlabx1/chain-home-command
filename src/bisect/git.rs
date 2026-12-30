use std::{
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Output},
};

pub(super) fn invalid_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn git_err(prefix: &str, out: &Output, fallback: &str) -> io::Error {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let msg = stderr.lines().next().unwrap_or(fallback);
    io::Error::other(format!("{prefix}: {msg}"))
}

pub(super) fn is_hex_sha(s: &str) -> bool {
    (7..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn ensure_hex_sha(sha: &str, kind: io::ErrorKind) -> io::Result<()> {
    if is_hex_sha(sha) {
        Ok(())
    } else {
        Err(io::Error::new(
            kind,
            format!("유효하지 않은 커밋 해시입니다: {sha}"),
        ))
    }
}

const GIT_SCRUB_ENVS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_GRAFT_FILE",
    "GIT_REPLACE_REF_BASE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_PREFIX",
    "GIT_SHALLOW_FILE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_ATTR_SOURCE",
    "GIT_QUARANTINE_PATH",
];

pub(crate) fn scrub_git_env(cmd: &mut Command) {
    for var in GIT_SCRUB_ENVS {
        cmd.env_remove(var);
    }
}

fn git_base_cmd(dir: Option<&Path>) -> Command {
    let mut cmd = Command::new("git");
    scrub_git_env(&mut cmd);
    if let Some(d) = dir {
        cmd.arg("-C").arg(d);
    }
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.attributesFile=/dev/null",
        "--no-replace-objects",
    ]);
    cmd
}

pub(super) fn git_safe_cmd(dir: &Path) -> Command {
    git_base_cmd(Some(dir))
}

pub(super) fn git_safe(dir: &Path, args: &[&str]) -> io::Result<Output> {
    git_safe_cmd(dir).args(args).output()
}

fn ref_exists(root: &Path, full_ref: &str) -> io::Result<bool> {
    let out = git_safe(root, &["show-ref", "--verify", "--quiet", full_ref])?;
    match out.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(git_err("Git 참조 확인 실패", &out, "git show-ref failed")),
    }
}

pub(super) fn resolve_commit_sha(root: &Path, git_ref: &str) -> io::Result<String> {
    if !git_ref.starts_with("refs/") {
        let head_ref = format!("refs/heads/{git_ref}");
        let tag_ref = format!("refs/tags/{git_ref}");
        if ref_exists(root, &head_ref)? && ref_exists(root, &tag_ref)? {
            return Err(invalid_input(format!(
                "모호한 짧은 Git 참조입니다(브랜치와 태그 동시 존재): {git_ref} ({head_ref} 또는 {tag_ref} 전체 참조명을 지정하세요)"
            )));
        }
    }
    let spec = format!("{git_ref}^{{commit}}");
    let out = git_safe(root, &["rev-parse", "--verify", "--end-of-options", &spec])?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains("is ambiguous") {
        return Err(invalid_input(format!(
            "모호한 Git 참조입니다: {git_ref} (refs/heads/... 또는 refs/tags/... 전체 참조명을 지정하세요)"
        )));
    }
    if !out.status.success() {
        return Err(invalid_input(format!(
            "Git 커밋 참조를 찾을 수 없습니다: {git_ref}"
        )));
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    ensure_hex_sha(&sha, io::ErrorKind::InvalidInput)?;
    Ok(sha)
}

pub(super) fn first_parent_sha(root: &Path, sha: &str) -> io::Result<Option<String>> {
    ensure_hex_sha(sha, io::ErrorKind::InvalidInput)?;
    let out = git_safe(
        root,
        &["rev-list", "--parents", "-n", "1", "--end-of-options", sha],
    )?;
    if !out.status.success() {
        return Err(git_err(
            &format!("부모 커밋 조회 실패({sha})"),
            &out,
            "git rev-list failed",
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut parts = stdout.split_whitespace();
    let Some(commit) = parts.next() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("부모 커밋 조회 결과가 비어 있습니다: {sha}"),
        ));
    };
    ensure_hex_sha(commit, io::ErrorKind::InvalidData)?;
    match parts.next() {
        Some(parent) => {
            ensure_hex_sha(parent, io::ErrorKind::InvalidData)?;
            Ok(Some(parent.to_owned()))
        }
        None => Ok(None),
    }
}

pub(super) fn commit_subject(repo: &Path, sha: &str) -> String {
    git_safe(
        repo,
        &["show", "-s", "--format=%s", "--end-of-options", sha],
    )
    .ok()
    .filter(|o| o.status.success())
    .map(|o| {
        String::from_utf8_lossy(&o.stdout)
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
    })
    .unwrap_or_default()
}

pub(super) fn list_commit_range(
    root: &Path,
    good_sha: &str,
    bad_sha: &str,
) -> io::Result<Vec<String>> {
    let range = format!("{good_sha}..{bad_sha}");
    let out = git_safe(
        root,
        &[
            "rev-list",
            "--topo-order",
            "--first-parent",
            "--reverse",
            "--end-of-options",
            &range,
        ],
    )?;
    if !out.status.success() {
        return Err(git_err("커밋 범위 조회 실패", &out, "git rev-list failed"));
    }
    let commits: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if commits.is_empty() {
        return Err(io::Error::other(format!(
            "{good_sha}..{bad_sha} 범위에 검사할 커밋이 없습니다."
        )));
    }
    for sha in &commits {
        ensure_hex_sha(sha, io::ErrorKind::InvalidData)?;
    }
    Ok(commits)
}

pub(super) fn verify_linear_range(
    root: &Path,
    good_sha: &str,
    bad_sha: &str,
    commits: &[String],
) -> io::Result<()> {
    let first_parent = match commits.first() {
        Some(first) => first_parent_sha(root, first)?,
        None => None,
    };
    if commits.last().map(String::as_str) != Some(bad_sha)
        || first_parent.as_deref() != Some(good_sha)
    {
        return Err(invalid_input(format!(
            "--good({good_sha})와 --bad({bad_sha})가 선형 first-parent 범위로 이어지지 않습니다"
        )));
    }
    Ok(())
}

fn has_commit(repo: &Path, sha: &str) -> io::Result<bool> {
    if !is_hex_sha(sha) {
        return Ok(false);
    }
    let spec = format!("{sha}^{{commit}}");
    let args = [
        "rev-parse",
        "--verify",
        "--quiet",
        "--end-of-options",
        &spec,
    ];
    Ok(git_safe(repo, &args)?.status.success())
}

fn reject_replace_refs(root: &Path) -> io::Result<()> {
    let out = git_safe(root, &["for-each-ref", "--count=1", "refs/replace/"])?;
    if !out.status.success() {
        return Err(git_err(
            "refs/replace 검사 실패",
            &out,
            "git for-each-ref failed",
        ));
    }
    if !String::from_utf8_lossy(&out.stdout).trim().is_empty() {
        return Err(invalid_input(
            "refs/replace가 설정된 저장소는 라이브 저장소와 격리 클론 간 커밋 불일치를 방지하기 위해 거부됩니다",
        ));
    }
    Ok(())
}

pub(super) fn clone_bare_isolated(
    root: &Path,
    bare_dir: &Path,
    good_sha: &str,
    bad_sha: &str,
) -> io::Result<()> {
    reject_replace_refs(root)?;
    let out = git_base_cmd(None)
        .args(["clone", "--quiet", "--bare", "--no-hardlinks", "--"])
        .arg(root)
        .arg(bare_dir)
        .output()?;
    if !out.status.success() {
        return Err(git_err(
            "격리 베어 클론 생성 실패",
            &out,
            "git clone failed",
        ));
    }
    if !has_commit(bare_dir, good_sha)? || !has_commit(bare_dir, bad_sha)? {
        let fetch = git_safe_cmd(bare_dir)
            .args(["fetch", "--quiet", "--"])
            .arg(root)
            .args([good_sha, bad_sha])
            .output()?;
        if !fetch.status.success()
            || !has_commit(bare_dir, good_sha)?
            || !has_commit(bare_dir, bad_sha)?
        {
            return Err(git_err(
                "격리 베어 클론에서 대상 커밋을 확보하지 못했습니다",
                &fetch,
                "git fetch failed",
            ));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::permissions_set_readonly_false)]
fn relax_readonly_windows(cur: &Path, mut perms: fs::Permissions) {
    // Only invoked inside temporary per-probe clone/tmp dirs during cleanup after PermissionDenied.
    if perms.readonly() {
        perms.set_readonly(false);
        if let Err(err) = fs::set_permissions(cur, perms) {
            eprintln!(
                "chain-home: warning: failed to relax permissions on {}: {err}",
                cur.display()
            );
        }
    }
}

fn relax_entry_permissions(cur: &Path, meta: &fs::Metadata) {
    #[cfg(unix)]
    {
        // Unlinking files on Unix only requires write+execute permission on the parent directory;
        // never chmod files so object/file modes cannot be broadened during cleanup.
        if !meta.is_dir() {
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let mut perms = meta.permissions();
        let mode = perms.mode();
        let updated = mode | 0o700;
        if updated != mode {
            perms.set_mode(updated);
            if let Err(err) = fs::set_permissions(cur, perms) {
                eprintln!(
                    "chain-home: warning: failed to relax permissions on {}: {err}",
                    cur.display()
                );
            }
        }
    }
    #[cfg(not(unix))]
    relax_readonly_windows(cur, meta.permissions());
}

fn clear_readonly_recursive(path: &Path) {
    let mut stack = vec![path.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        relax_entry_permissions(&cur, &meta);
        if meta.is_dir() {
            if let Ok(entries) = fs::read_dir(&cur) {
                for entry in entries.flatten() {
                    stack.push(entry.path());
                }
            }
        }
    }
}

pub(super) fn remove_dir_recover_readonly(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            clear_readonly_recursive(path);
            match fs::remove_dir_all(path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            }
        }
        Err(err) => Err(err),
    }
}

pub(super) struct ProbeRepo {
    pub(super) probe_dir: PathBuf,
    pub(super) probe_tmp: PathBuf,
    cleaned: bool,
}

impl ProbeRepo {
    pub(super) fn create(
        bare_dir: &Path,
        parent: &Path,
        seq: usize,
        sha: &str,
    ) -> io::Result<Self> {
        ensure_hex_sha(sha, io::ErrorKind::InvalidInput)?;
        let probe_dir = parent.join(format!("probe-{seq}"));
        let probe_tmp = parent.join(format!("tmp-{seq}"));
        let out = git_base_cmd(None)
            .args([
                "clone",
                "--quiet",
                "--local",
                "--no-hardlinks",
                "--no-checkout",
                "--",
            ])
            .arg(bare_dir)
            .arg(&probe_dir)
            .output()?;
        if !out.status.success() {
            let mut err = git_err(
                &format!("프로브 클론 생성 실패({sha})"),
                &out,
                "git clone failed",
            );
            if let Err(clean_err) = remove_dir_recover_readonly(&probe_dir) {
                err = io::Error::new(
                    err.kind(),
                    format!("{err}; cleanup also failed: {clean_err}"),
                );
            }
            return Err(err);
        }
        let repo = Self {
            probe_dir,
            probe_tmp,
            cleaned: false,
        };
        let checkout = git_safe_cmd(&repo.probe_dir)
            .args([
                "checkout",
                "--quiet",
                "--force",
                "--detach",
                "--end-of-options",
                sha,
            ])
            .output()?;
        if !checkout.status.success() {
            let mut err = git_err(
                &format!("프로브 체크아웃 실패({sha})"),
                &checkout,
                "git checkout failed",
            );
            if let Err(clean_err) = repo.cleanup() {
                err = io::Error::new(
                    err.kind(),
                    format!("{err}; cleanup also failed: {clean_err}"),
                );
            }
            return Err(err);
        }
        Ok(repo)
    }

    pub(super) fn cleanup(mut self) -> io::Result<()> {
        let dir_res = remove_dir_recover_readonly(&self.probe_dir);
        let tmp_res = remove_dir_recover_readonly(&self.probe_tmp);
        self.cleaned = true;
        dir_res?;
        tmp_res
    }
}

impl Drop for ProbeRepo {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        for path in [&self.probe_dir, &self.probe_tmp] {
            if let Err(err) = remove_dir_recover_readonly(path) {
                eprintln!(
                    "chain-home: warning: failed to remove probe path {}: {err}",
                    path.display()
                );
            }
        }
        self.cleaned = true;
    }
}
