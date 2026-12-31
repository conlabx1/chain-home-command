use super::{
    git_cmd, is_safe_rel_path,
    mutators::{apply_line_mutation, MutantCandidate},
    FaultInjectReport, MutantResult, MutantStatus,
};
use crate::{
    child_env::{clean_with_credentials, sanitize_path_env, scrub_git_env},
    runner::{gate::detect_zero_work_output, process},
};
use regex::Regex;
use std::{
    fs, io,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::LazyLock,
    time::{Duration, Instant},
};

pub(crate) const SKIP_COPY_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".build",
    "dist",
    "build",
    ".venv",
];

pub(crate) struct TempWorkDir {
    path: PathBuf,
}

impl TempWorkDir {
    pub(crate) fn new(prefix: &str) -> io::Result<Self> {
        let path = std::env::temp_dir().join(format!("{prefix}-{:032x}", rand::random::<u128>()));
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut b = fs::DirBuilder::new();
            b.mode(0o700);
            b
        };
        #[cfg(not(unix))]
        let builder = fs::DirBuilder::new();
        builder.create(&path)?;
        Ok(Self { path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_dir_all(&self.path) {
            if err.kind() != io::ErrorKind::NotFound {
                eprintln!(
                    "chain-home: warning: failed to remove temp dir {}: {err}",
                    self.path.display()
                );
            }
        }
    }
}

const PROBE_SUBDIRS: [&str; 6] = [
    "home",
    "xdg-config",
    "xdg-cache",
    "xdg-data",
    "xdg-state",
    "cargo-home",
];

pub(super) fn prepare_probe_dirs(probe_tmp: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match fs::symlink_metadata(probe_tmp) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to use symlink or non-directory as probe temp dir",
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => builder.create(probe_tmp)?,
        Err(e) => return Err(e),
    }
    for sub in PROBE_SUBDIRS {
        let dir = probe_tmp.join(sub);
        match fs::symlink_metadata(&dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing to use symlink or non-directory for probe subdir {sub}"),
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => builder.create(&dir)?,
            Err(e) => return Err(e),
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

fn verify_regular_target_no_symlinks(root: &Path, rel: &str) -> io::Result<PathBuf> {
    if !is_safe_rel_path(rel) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsafe mutant target path: {rel}"),
        ));
    }
    let mut cur = root.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(part) => {
                cur.push(part);
                let meta = fs::symlink_metadata(&cur)?;
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing to mutate through symlink: {rel}"),
                    ));
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsafe mutant target component: {rel}"),
                ));
            }
        }
    }
    let final_meta = fs::symlink_metadata(&cur)?;
    if !final_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("mutant target is not a regular file: {rel}"),
        ));
    }
    Ok(cur)
}

pub(crate) fn copy_workspace_isolated(src: &Path, dst: &Path) -> io::Result<()> {
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
    while let Some((cur_src, cur_dst)) = stack.pop() {
        fs::create_dir_all(&cur_dst)?;
        let entries = fs::read_dir(&cur_src)?;
        for entry in entries {
            let entry = entry?;
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name();
            if ft.is_dir() {
                if name.to_str().is_some_and(|n| SKIP_COPY_DIRS.contains(&n)) {
                    continue;
                }
                stack.push((entry.path(), cur_dst.join(&name)));
            } else if ft.is_file() {
                fs::copy(entry.path(), cur_dst.join(&name))?;
            }
        }
    }
    Ok(())
}

fn read_staged_blob_bytes(repo_root: &Path, rel: &str) -> io::Result<Vec<u8>> {
    let spec = format!(":{rel}");
    let out = git_cmd(repo_root, &["show", "--end-of-options", &spec])?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = stderr.lines().next().unwrap_or("git show failed");
        return Err(io::Error::other(format!("staged blob read failed: {msg}")));
    }
    Ok(out.stdout)
}

pub(crate) fn apply_cached_overlay(repo_root: &Path, temp_root: &Path) -> io::Result<()> {
    let out = git_cmd(
        repo_root,
        &[
            "diff",
            "--cached",
            "--no-ext-diff",
            "--no-textconv",
            "--name-status",
            "-z",
        ],
    )?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = stderr.lines().next().unwrap_or("git diff --cached failed");
        return Err(io::Error::other(format!("cached overlay failed: {msg}")));
    }
    let mut parts = out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty());
    while let Some(status_bytes) = parts.next() {
        let status = String::from_utf8_lossy(status_bytes);
        let Some(first) = parts.next() else {
            break;
        };
        let rel_bytes = if status.starts_with('R') || status.starts_with('C') {
            let Some(second) = parts.next() else {
                break;
            };
            if status.starts_with('R') {
                if let Ok(old_raw) = std::str::from_utf8(first) {
                    let old_rel = old_raw.replace('\\', "/");
                    if is_safe_rel_path(&old_rel) {
                        if let Err(err) = fs::remove_file(temp_root.join(&old_rel)) {
                            if err.kind() != io::ErrorKind::NotFound {
                                return Err(err);
                            }
                        }
                    }
                }
            }
            second
        } else {
            first
        };
        let Ok(rel_raw) = std::str::from_utf8(rel_bytes) else {
            continue;
        };
        let rel = rel_raw.replace('\\', "/");
        if !is_safe_rel_path(&rel) {
            continue;
        }
        let target = temp_root.join(&rel);
        if status.starts_with('D') {
            if let Err(err) = fs::remove_file(&target) {
                if err.kind() != io::ErrorKind::NotFound {
                    return Err(err);
                }
            }
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let blob = read_staged_blob_bytes(repo_root, &rel)?;
        fs::write(&target, blob)?;
    }
    Ok(())
}

pub(crate) fn build_shell_command(cmd: &str) -> Command {
    #[cfg(unix)]
    {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", cmd]);
        c
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut c = Command::new("cmd");
        c.args(["/D", "/S", "/C"]).raw_arg(format!("\"{cmd}\""));
        c
    }
}

pub(crate) struct ShellRun {
    pub exit_code: i32,
    pub timed_out: bool,
    pub pipe_open_error: bool,
    pub duration_sec: f64,
    pub combined_output: String,
}

fn spawn_and_collect_shell(mut command: Command, timeout: Duration) -> io::Result<ShellRun> {
    let started = Instant::now();
    let mut child = command.spawn()?;
    let collected = process::collect_output_with_idle(&mut child, None, Some(timeout), None, None)?;
    let mut combined = String::from_utf8_lossy(&collected.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&collected.stderr);
    if !stderr.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&stderr);
    }
    Ok(ShellRun {
        exit_code: collected.code,
        timed_out: collected.timed_out,
        pipe_open_error: collected.pipe_open_error,
        duration_sec: started.elapsed().as_secs_f64(),
        combined_output: combined,
    })
}

pub(crate) fn build_isolated_probe_command(dir: &Path, probe_tmp: &Path, cmd: &str) -> Command {
    let mut command = build_shell_command(cmd);
    command
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    clean_with_credentials(&mut command, &[], &[]);
    scrub_git_env(&mut command);
    if std::env::var_os("RUSTUP_HOME").is_none() {
        let host_rustup = crate::paths::home_dir().join(".rustup");
        if host_rustup.is_dir() {
            command.env("RUSTUP_HOME", host_rustup);
        }
    }
    let probe_home = probe_tmp.join("home");
    command
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_TARGET_DIR")
        .env("TMPDIR", probe_tmp)
        .env("TEMP", probe_tmp)
        .env("TMP", probe_tmp)
        .env("HOME", &probe_home)
        .env("XDG_CONFIG_HOME", probe_tmp.join("xdg-config"))
        .env("XDG_CACHE_HOME", probe_tmp.join("xdg-cache"))
        .env("XDG_DATA_HOME", probe_tmp.join("xdg-data"))
        .env("XDG_STATE_HOME", probe_tmp.join("xdg-state"))
        .env("CARGO_HOME", probe_tmp.join("cargo-home"));
    #[cfg(windows)]
    command.env("USERPROFILE", &probe_home);
    sanitize_path_env(&mut command);
    process::process_group(&mut command);
    command
}

pub(crate) fn run_isolated_probe_command(
    dir: &Path,
    probe_tmp: &Path,
    cmd: &str,
    timeout: Duration,
) -> io::Result<ShellRun> {
    prepare_probe_dirs(probe_tmp)?;
    let command = build_isolated_probe_command(dir, probe_tmp, cmd);
    spawn_and_collect_shell(command, timeout)
}

fn round_one_decimal(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

pub(crate) fn is_compile_or_syntax_error(output: &str) -> bool {
    static RUST_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(
            r"(?m)^\s*(?:error\[E[0-9]{4}\]|(?:error:\s*)?(?:could not compile `|aborting due to [0-9]+ previous error))",
        )
        .ok()
    });
    static TS_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(
            r"(?m)^\s*(?:(?:[A-Za-z]:)?[^\s\x22'():]+(?:\([0-9]+,[0-9]+\)|:[0-9]+:[0-9]+)\s*(?::|-)\s*)?error TS[0-9]{4,5}:",
        )
        .ok()
    });
    static GO_LOC_RE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"^\s*(?:[A-Za-z]:)?[^\s\x22'():]+\.go:[0-9]+:[0-9]+:").ok());
    static SWIFT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(r"(?m)^\s*(?:[A-Za-z]:)?[^\s\x22'():]+\.swift:[0-9]+:[0-9]+: error:").ok()
    });
    static C_CPP_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(
            r"(?m)^\s*(?:[A-Za-z]:)?[^\s\x22'():]+\.(?:c|cc|cpp|cxx|h|hpp):[0-9]+:[0-9]+: (?:fatal )?error:",
        )
        .ok()
    });
    static CSHARP_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(
            r"(?m)^\s*(?:(?:(?:[A-Za-z]:)?[^\s\x22'():]+\([0-9]+,[0-9]+\)|CSC)\s*:\s*)?error CS[0-9]{4}:",
        )
        .ok()
    });
    static COMP_FAIL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(
            r"(?mi)^\s*(?:(?:\[ERROR\]\s+)?compilation fail|(?:(?:[A-Za-z]:)?[^\s\x22'():]+\.java:[0-9]+(?::[0-9]+)?:\s*)?error:\s+cannot find symbol\b)",
        )
        .ok()
    });
    static BUILD_FAILED_RE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"(?mi)^\s*(?:failure:\s*)?build failed\b").ok());
    static KT_JAVA_LOC_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(r"(?m)^\s*(?:e:\s*)?(?:[A-Za-z]:)?[^\s\x22'():]+\.(?:kt|kts|java):[0-9]+:").ok()
    });
    static GRADLE_COMPILE_TASK_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(
            r"(?mi)^\s*(?:>\s*task\s+[^\n]*compile|execution failed for task\s+'[^']*compile|:\s*compile[a-z0-9_-]*\s+failed)",
        )
        .ok()
    });

    let matches = |re: &LazyLock<Option<Regex>>| re.as_ref().is_some_and(|r| r.is_match(output));

    if matches(&RUST_RE)
        || matches(&TS_RE)
        || matches(&SWIFT_RE)
        || matches(&C_CPP_RE)
        || matches(&CSHARP_RE)
        || matches(&COMP_FAIL_RE)
    {
        return true;
    }

    let mut saw_go_header = false;
    for line in output.lines() {
        if saw_go_header && GO_LOC_RE.as_ref().is_some_and(|r| r.is_match(line)) {
            return true;
        }
        if line.starts_with("# ") || BUILD_FAILED_RE.as_ref().is_some_and(|r| r.is_match(line)) {
            saw_go_header = true;
        }
    }

    if output
        .lines()
        .any(|l| l.trim_start().starts_with("File \""))
    {
        let has_py_syntax = output.lines().any(|l| {
            let t = l.trim_start();
            let body = t.strip_prefix("E ").map(str::trim_start).unwrap_or(t);
            body.starts_with("SyntaxError:") || body.starts_with("IndentationError:")
        });
        if has_py_syntax {
            return true;
        }
    }

    matches(&BUILD_FAILED_RE) && (matches(&KT_JAVA_LOC_RE) || matches(&GRADLE_COMPILE_TASK_RE))
}

fn canary_syntax_snippet(rel: Option<&str>) -> &'static str {
    let ext = rel
        .and_then(|r| Path::new(r).extension())
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("rs") => "\nfn __chain_home_canary_invalid_( {\n",
        Some("py" | "pyi") => "\ndef __chain_home_canary_invalid_(:\n",
        Some("ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs") => {
            "\nfunction __chain_home_canary_invalid_( {\n"
        }
        Some("go") => "\nfunc __chain_home_canary_invalid_( {\n",
        Some("java" | "kt" | "kts" | "cs" | "swift" | "c" | "cc" | "cpp" | "cxx" | "h" | "hpp") => {
            "\nvoid __chain_home_canary_invalid_( {\n"
        }
        _ => "\nCHAIN_HOME_CANARY_INVALID_SYNTAX {{{{\n",
    }
}

fn run_canary_probe(
    snapshot_root: &Path,
    canary_cmd: &str,
    canary_target: Option<&str>,
    timeout: Duration,
) -> io::Result<Result<(), String>> {
    let Some(rel) = canary_target else {
        return Ok(Err("카나리 대상 코드 파일을 찾을 수 없습니다".to_owned()));
    };

    let base_dir = TempWorkDir::new("chain-home-fault-canary-base")?;
    copy_workspace_isolated(snapshot_root, base_dir.path())?;
    let base_env = TempWorkDir::new("chain-home-fault-env")?;
    let base_run =
        run_isolated_probe_command(base_dir.path(), base_env.path(), canary_cmd, timeout)?;
    drop(base_env);
    drop(base_dir);
    if base_run.pipe_open_error || base_run.timed_out || base_run.exit_code != 0 {
        let detail = if base_run.pipe_open_error {
            "출력 파이프 수집 실패".to_owned()
        } else if base_run.timed_out {
            "시간 초과".to_owned()
        } else {
            format!("exit {}", base_run.exit_code)
        };
        return Ok(Err(format!(
            "카나리 명령이 정상 기준선에서 실패했습니다 ({detail})"
        )));
    }

    let canary_dir = TempWorkDir::new("chain-home-fault-canary")?;
    copy_workspace_isolated(snapshot_root, canary_dir.path())?;
    let snippet = canary_syntax_snippet(Some(rel));
    let target_path = verify_regular_target_no_symlinks(canary_dir.path(), rel)?;
    let mut bytes = fs::read(&target_path)?;
    bytes.extend_from_slice(snippet.as_bytes());
    fs::write(&target_path, bytes)?;
    let env_tmp = TempWorkDir::new("chain-home-fault-env")?;
    let run = run_isolated_probe_command(canary_dir.path(), env_tmp.path(), canary_cmd, timeout)?;
    drop(env_tmp);
    drop(canary_dir);
    if run.pipe_open_error {
        return Ok(Err(
            "카나리 검사 출력 파이프 수집 실패(하위 프로세스 잔류)".to_owned()
        ));
    }
    if run.timed_out {
        return Ok(Err(
            "카나리 검사가 결함 입력에서 시간 초과했습니다".to_owned()
        ));
    }
    if matches!(run.exit_code, 126 | 127) {
        return Ok(Err(format!(
            "카나리 명령 실행 오류 (exit {})",
            run.exit_code
        )));
    }
    if run.exit_code == 0 {
        return Ok(Err(
            "카나리 검사가 결함 입력에서 통과(exit 0)했습니다".to_owned()
        ));
    }
    Ok(Ok(()))
}

fn run_single_mutant(
    snapshot_root: &Path,
    cmd: &str,
    timeout: Duration,
    candidate: &MutantCandidate,
) -> io::Result<MutantResult> {
    let mutant_dir = TempWorkDir::new("chain-home-fault-mut")?;
    copy_workspace_isolated(snapshot_root, mutant_dir.path())?;
    let target_path = verify_regular_target_no_symlinks(mutant_dir.path(), &candidate.file)?;
    let original_bytes = fs::read(&target_path)?;
    let original_str = String::from_utf8(original_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "mutant target is not UTF-8"))?;
    let mutated_str = apply_line_mutation(&original_str, candidate.line, &candidate.mutated_line)
        .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "mutant target line out of range",
        )
    })?;
    fs::write(&target_path, mutated_str.as_bytes())?;
    let env_tmp = TempWorkDir::new("chain-home-fault-env")?;
    let run = run_isolated_probe_command(mutant_dir.path(), env_tmp.path(), cmd, timeout)?;
    drop(env_tmp);
    drop(mutant_dir);
    if run.pipe_open_error {
        return Err(io::Error::other(format!(
            "변이 테스트 출력 파이프 수집 실패(하위 프로세스 잔류): {}:{}",
            candidate.file, candidate.line
        )));
    }
    if !run.timed_out && matches!(run.exit_code, 126 | 127) {
        return Err(io::Error::other(format!(
            "변이 테스트 명령 실행 오류 (exit {}): {}:{}",
            run.exit_code, candidate.file, candidate.line
        )));
    }
    let status = if run.timed_out {
        MutantStatus::Timeout
    } else if run.exit_code != 0 {
        if is_compile_or_syntax_error(&run.combined_output) {
            MutantStatus::CompileError
        } else {
            MutantStatus::Killed
        }
    } else {
        MutantStatus::Survived
    };
    Ok(MutantResult {
        file: candidate.file.clone(),
        line: candidate.line,
        operator: candidate.operator.to_owned(),
        original: candidate.original.clone(),
        mutated: candidate.mutated.clone(),
        status,
        duration_sec: (run.duration_sec * 1000.0).round() / 1000.0,
    })
}

pub(crate) fn execute_fault_injection(
    src_root: &Path,
    cached: bool,
    cmd: &str,
    timeout_sec: u64,
    candidates: &[MutantCandidate],
    canary_cmd: Option<&str>,
    canary_target: Option<&str>,
) -> io::Result<FaultInjectReport> {
    let snapshot = TempWorkDir::new("chain-home-fault-snap")?;
    copy_workspace_isolated(src_root, snapshot.path())?;
    if cached {
        apply_cached_overlay(src_root, snapshot.path())?;
        for candidate in candidates {
            if is_safe_rel_path(&candidate.file) {
                let target = snapshot.path().join(&candidate.file);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                let blob = read_staged_blob_bytes(src_root, &candidate.file)?;
                fs::write(&target, blob)?;
            }
        }
    }
    let timeout = Duration::from_secs(timeout_sec);
    let baseline_dir = TempWorkDir::new("chain-home-fault-base")?;
    copy_workspace_isolated(snapshot.path(), baseline_dir.path())?;
    let baseline_env = TempWorkDir::new("chain-home-fault-env")?;
    let baseline =
        run_isolated_probe_command(baseline_dir.path(), baseline_env.path(), cmd, timeout)?;
    drop(baseline_env);
    drop(baseline_dir);
    let baseline_failure = if baseline.pipe_open_error {
        Some("기준선 출력 파이프 수집 실패(하위 프로세스 잔류)".to_owned())
    } else if baseline.timed_out {
        Some(format!("기준선 테스트 시간 초과 ({timeout_sec}s)"))
    } else if baseline.exit_code != 0 {
        Some(format!("기준선 테스트 실패 (exit {})", baseline.exit_code))
    } else {
        detect_zero_work_output(cmd, &baseline.combined_output)
            .map(|m| format!("기준선 실행에서 0건 테스트 감지 ({m})"))
    };
    if let Some(reason) = baseline_failure {
        return Ok(FaultInjectReport {
            report_only: false,
            isolated: true,
            baseline_passed: false,
            mutants_tested: 0,
            killed: 0,
            timed_out: 0,
            survived: 0,
            compile_errors: 0,
            mutation_score_pct: 0.0,
            canary_passed: None,
            seed_used: None,
            fresh_salt_count: None,
            results: Vec::new(),
            failure_reason: Some(reason),
        });
    }
    let canary_passed = if let Some(canary) = canary_cmd {
        match run_canary_probe(snapshot.path(), canary, canary_target, timeout)? {
            Ok(()) => Some(true),
            Err(reason) => {
                return Ok(FaultInjectReport {
                    report_only: false,
                    isolated: true,
                    baseline_passed: true,
                    mutants_tested: 0,
                    killed: 0,
                    timed_out: 0,
                    survived: 0,
                    compile_errors: 0,
                    mutation_score_pct: 0.0,
                    canary_passed: Some(false),
                    seed_used: None,
                    fresh_salt_count: None,
                    results: Vec::new(),
                    failure_reason: Some(reason),
                });
            }
        }
    } else {
        None
    };
    let mut results = Vec::with_capacity(candidates.len());
    let mut killed = 0usize;
    let mut timed_out = 0usize;
    let mut survived = 0usize;
    let mut compile_errors = 0usize;
    for candidate in candidates {
        let res = run_single_mutant(snapshot.path(), cmd, timeout, candidate)?;
        match res.status {
            MutantStatus::Killed => killed += 1,
            MutantStatus::Timeout => timed_out += 1,
            MutantStatus::Survived => survived += 1,
            MutantStatus::CompileError => compile_errors += 1,
        }
        results.push(res);
    }
    let total = results.len();
    let decided = killed + timed_out + survived;
    let score = if decided == 0 {
        0.0
    } else {
        round_one_decimal(((killed + timed_out) as f64 / decided as f64) * 100.0)
    };
    Ok(FaultInjectReport {
        report_only: false,
        isolated: true,
        baseline_passed: true,
        mutants_tested: total,
        killed,
        timed_out,
        survived,
        compile_errors,
        mutation_score_pct: score,
        canary_passed,
        seed_used: None,
        fresh_salt_count: None,
        results,
        failure_reason: None,
    })
}
