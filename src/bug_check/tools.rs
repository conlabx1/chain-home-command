use super::{ToolCheckResult, ToolStatus};
use crate::{
    child_env::{clean_with_credentials, scrub_git_env},
    fault_inject::runner::TempWorkDir,
    paths::{is_path_equal_or_inside, resolve_path, strip_verbatim_prefix},
    runner::{collect_output, process_group},
};
use std::{
    env,
    ffi::{OsStr, OsString},
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const MAX_EXCERPT_CHARS: usize = 1_500;
const MAX_FILE_ARGS: usize = 60;

fn truncate_excerpt(text: &str) -> String {
    let t = text.trim();
    match t.char_indices().nth(MAX_EXCERPT_CHARS - 3) {
        Some((idx, _)) => format!("{}...", &t[..idx]),
        None => t.to_owned(),
    }
}

fn entry(
    tool: &str,
    lang: &str,
    status: ToolStatus,
    code: Option<i32>,
    summary: impl Into<String>,
    excerpt: String,
) -> ToolCheckResult {
    ToolCheckResult {
        tool: tool.into(),
        language: lang.into(),
        status,
        exit_code: code,
        summary: summary.into(),
        excerpt,
    }
}

fn is_inside_root(candidate: &Path, canon_root: &Path) -> bool {
    let resolved = resolve_path(&candidate.to_string_lossy(), None);
    if is_path_equal_or_inside(&resolved, canon_root) {
        return true;
    }
    if let Ok(canon) = fs::canonicalize(candidate) {
        let canon = strip_verbatim_prefix(canon);
        if is_path_equal_or_inside(&canon, canon_root) {
            return true;
        }
    }
    false
}

pub(super) fn filtered_path_outside_root(
    root: &Path,
    raw_path: Option<&OsStr>,
) -> Option<OsString> {
    let raw = raw_path?;
    let canon_root = resolve_path(&root.to_string_lossy(), None);
    let kept: Vec<PathBuf> = env::split_paths(raw)
        .filter(|entry| {
            !entry.as_os_str().is_empty()
                && entry.is_absolute()
                && !is_inside_root(entry, &canon_root)
        })
        .collect();
    if kept.is_empty() {
        None
    } else {
        env::join_paths(kept).ok()
    }
}

#[cfg(windows)]
fn windows_tool_candidates(path: PathBuf, extensions: &str) -> Vec<PathBuf> {
    if path.extension().is_some() {
        return vec![path];
    }
    extensions
        .split(';')
        .map(|ext| ext.trim().to_ascii_uppercase())
        .filter(|ext| matches!(ext.as_str(), ".EXE" | ".COM" | ".CMD" | ".BAT"))
        .map(|ext| path.with_extension(&ext[1..]))
        .collect()
}

pub(super) fn resolve_tool_in_path(
    cmd: &str,
    root: &Path,
    path_env: Option<&OsStr>,
) -> Option<PathBuf> {
    if cmd.is_empty() {
        return None;
    }
    let canon_root = resolve_path(&root.to_string_lossy(), None);
    let path = Path::new(cmd);
    let candidates: Vec<PathBuf> = if path.components().count() > 1 || path.is_absolute() {
        vec![root.join(path)]
    } else {
        let safe_path = filtered_path_outside_root(root, path_env)?;
        env::split_paths(&safe_path)
            .map(|dir| dir.join(path))
            .collect()
    };
    #[cfg(windows)]
    let extensions = env::var("PATHEXT").unwrap_or_else(|_| ".EXE;.COM;.CMD;.BAT".into());
    #[cfg(windows)]
    let candidates: Vec<PathBuf> = candidates
        .into_iter()
        .flat_map(|p| windows_tool_candidates(p, &extensions))
        .collect();
    candidates.into_iter().find(|p| {
        if is_inside_root(p, &canon_root) {
            return false;
        }
        let Ok(meta) = fs::metadata(p) else {
            return false;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 == 0 {
                return false;
            }
        }
        meta.is_file()
    })
}

fn resolve_tool_outside_root(cmd: &str, root: &Path) -> Option<PathBuf> {
    resolve_tool_in_path(cmd, root, env::var_os("PATH").as_deref())
}

pub(crate) fn run_tool_bounded(
    root: &Path,
    tool: &str,
    lang: &str,
    program: &Path,
    args: &[String],
    timeout: Duration,
    extra_env: &[(&str, &str)],
) -> ToolCheckResult {
    let fail = |msg: String| entry(tool, lang, ToolStatus::Fail, None, msg, String::new());
    let canon_root = resolve_path(&root.to_string_lossy(), None);
    let program_path = if program.is_absolute() {
        program.to_owned()
    } else {
        root.join(program)
    };
    if is_inside_root(&program_path, &canon_root) {
        return fail("저장소 내부 실행 파일은 보안상 실행할 수 없습니다".into());
    }
    let mut cmd = Command::new(&program_path);
    cmd.args(args)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    clean_with_credentials(&mut cmd, &[], &[]);
    scrub_git_env(&mut cmd);
    cmd.env_remove("CARGO_BUILD_TARGET_DIR");
    let mut path_override: Option<OsString> = None;
    for (k, v) in extra_env {
        if *k == "PATH" || (cfg!(windows) && k.eq_ignore_ascii_case("PATH")) {
            path_override = Some(OsString::from(v));
        } else {
            cmd.env(k, v);
        }
    }
    let effective_path = path_override.or_else(|| env::var_os("PATH"));
    match filtered_path_outside_root(root, effective_path.as_deref()) {
        Some(safe_path) => {
            cmd.env("PATH", safe_path);
        }
        None => {
            cmd.env_remove("PATH");
        }
    }
    process_group(&mut cmd);
    let started = Instant::now();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return fail(format!("도구 실행 실패: {e}")),
    };
    let (code, stdout, stderr) = match collect_output(&mut child, None, Some(timeout)) {
        Ok(r) => r,
        Err(e) => return fail(format!("출력 수집 실패: {e}")),
    };
    let excerpt = truncate_excerpt(&format!(
        "{}{}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    ));
    let timed_out =
        code == 124 && started.elapsed() >= timeout.saturating_sub(Duration::from_millis(50));
    if timed_out {
        let msg = format!("제한 시간({}초) 초과로 중단됨", timeout.as_secs().max(1));
        entry(tool, lang, ToolStatus::Timeout, Some(code), msg, excerpt)
    } else if code == 0 {
        entry(
            tool,
            lang,
            ToolStatus::Pass,
            Some(0),
            "오류 없음",
            String::new(),
        )
    } else {
        let head = excerpt.lines().next().unwrap_or("오류 발생");
        let msg = format!("종료 코드 {code}: {head}");
        entry(tool, lang, ToolStatus::Fail, Some(code), msg, excerpt)
    }
}

struct ToolRunner<'a> {
    root: &'a Path,
    timeout: Duration,
    out: Vec<ToolCheckResult>,
}

impl<'a> ToolRunner<'a> {
    fn skip(&mut self, tool: &str, lang: &str, reason: &str) {
        self.out.push(entry(
            tool,
            lang,
            ToolStatus::Skipped,
            None,
            reason,
            String::new(),
        ));
    }

    fn run_vec(
        &mut self,
        bin: PathBuf,
        tool: &str,
        lang: &str,
        args: &[String],
        extra: &[(&str, &str)],
    ) {
        let r = run_tool_bounded(self.root, tool, lang, &bin, args, self.timeout, extra);
        self.out.push(r);
    }

    fn run_or_skip(
        &mut self,
        bin: Option<PathBuf>,
        tool: &str,
        lang: &str,
        args: &[&str],
        msg: &str,
    ) {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        match bin {
            Some(p) => self.run_vec(p, tool, lang, &owned, &[]),
            None => self.skip(tool, lang, msg),
        }
    }

    fn run_if(&mut self, bin: Option<PathBuf>, tool: &str, lang: &str, args: &[&str]) {
        if let Some(p) = bin {
            let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
            self.run_vec(p, tool, lang, &owned, &[]);
        }
    }

    fn check_compiled_and_js(&mut self) {
        let r = self.root;
        let tmp = TempWorkDir::new("ch-bc").ok();
        if r.join("Cargo.toml").is_file() {
            let args = [
                "clippy",
                "--locked",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ]
            .map(String::from);
            match (resolve_tool_outside_root("cargo", r), tmp.as_ref()) {
                (Some(b), Some(t)) => {
                    let td = t.path().join("cargo").to_string_lossy().into_owned();
                    self.run_vec(
                        b,
                        "cargo clippy",
                        "rust",
                        &args,
                        &[("CARGO_TARGET_DIR", &td)],
                    );
                }
                (None, _) => self.skip("cargo clippy", "rust", "cargo 미설치"),
                (Some(_), None) => self.skip("cargo clippy", "rust", "임시 디렉터리 생성 실패"),
            }
        }
        if r.join("Package.swift").is_file() {
            if let Some(t) = tmp.as_ref() {
                let bp = t.path().join("swift").to_string_lossy().into_owned();
                self.run_or_skip(
                    resolve_tool_outside_root("swift", r),
                    "swift build",
                    "swift",
                    &["build", "--build-path", &bp],
                    "swift 미설치",
                );
            } else {
                self.skip("swift build", "swift", "임시 디렉터리 생성 실패");
            }
        }
        if r.join("go.mod").is_file() {
            self.run_or_skip(
                resolve_tool_outside_root("go", r),
                "go vet",
                "go",
                &["vet", "./..."],
                "go 미설치",
            );
        }
        if r.join("tsconfig.json").is_file() {
            self.run_or_skip(
                resolve_tool_outside_root("tsc", r),
                "tsc --noEmit",
                "js_ts",
                &["--noEmit"],
                "tsc 미설치",
            );
        }
        if r.join("package.json").is_file() || r.join("tsconfig.json").is_file() {
            self.run_if(
                resolve_tool_outside_root("oxlint", r),
                "oxlint",
                "js_ts",
                &[],
            );
            if r.join("biome.json").is_file() || r.join("biome.jsonc").is_file() {
                self.run_if(
                    resolve_tool_outside_root("biome", r),
                    "biome check",
                    "js_ts",
                    &["check", "."],
                );
            }
            let eslint = [
                ".eslintrc",
                ".eslintrc.js",
                ".eslintrc.cjs",
                ".eslintrc.json",
                ".eslintrc.yml",
                "eslint.config.js",
                "eslint.config.mjs",
                "eslint.config.cjs",
            ];
            if eslint.iter().any(|n| r.join(n).is_file()) {
                self.run_if(
                    resolve_tool_outside_root("eslint", r),
                    "eslint",
                    "js_ts",
                    &["."],
                );
            }
        }
    }

    fn safe_rel_arg(p: &str) -> String {
        if p.starts_with('-') {
            format!("./{p}")
        } else {
            p.to_owned()
        }
    }

    fn check_python(&mut self, scanned: &[String]) {
        let r = self.root;
        let py_all: Vec<&String> = scanned
            .iter()
            .filter(|p| p.ends_with(".py") || p.ends_with(".pyw"))
            .collect();
        let py: Vec<String> = py_all
            .iter()
            .take(MAX_FILE_ARGS)
            .map(|p| Self::safe_rel_arg(p))
            .collect();
        if !r.join("pyproject.toml").is_file()
            && !r.join("requirements.txt").is_file()
            && py.is_empty()
        {
            return;
        }
        if !py.is_empty() {
            if let Some(bin) = resolve_tool_outside_root("python3", r) {
                if let Ok(cache) = TempWorkDir::new("ch-pyc") {
                    let cache_s = cache.path().to_string_lossy().into_owned();
                    let mut args = vec!["-m".into(), "py_compile".into()];
                    args.extend(py);
                    self.run_vec(
                        bin,
                        "python3 -m py_compile",
                        "python",
                        &args,
                        &[("PYTHONPYCACHEPREFIX", &cache_s)],
                    );
                } else {
                    self.skip("python3 -m py_compile", "python", "임시 디렉터리 생성 실패");
                }
            } else {
                self.skip("python3 -m py_compile", "python", "python3 미설치");
            }
            if py_all.len() > MAX_FILE_ARGS {
                self.skip(
                    "python3 -m py_compile (truncated)",
                    "python",
                    "파일 수 상한 초과로 일부 생략",
                );
            }
        }
        for (n, b, a) in [
            ("pyright", "pyright", &[][..]),
            ("ruff check", "ruff", &["check", "--no-cache", "."][..]),
            (
                "mypy",
                "mypy",
                &["--no-incremental", "--cache-dir", "/dev/null", "."][..],
            ),
            ("bandit", "bandit", &["-q", "-r", "."][..]),
        ] {
            self.run_if(resolve_tool_outside_root(b, r), n, "python", a);
        }
    }

    fn check_shell_and_ast(&mut self, scanned: &[String]) {
        let r = self.root;
        let sh_all: Vec<&String> = scanned
            .iter()
            .filter(|p| p.ends_with(".sh") || p.ends_with(".bash"))
            .collect();
        let sh: Vec<String> = sh_all
            .iter()
            .take(MAX_FILE_ARGS)
            .map(|p| Self::safe_rel_arg(p))
            .collect();
        if !sh.is_empty() {
            let mut args = vec!["-n".into(), "--".into()];
            args.extend(sh.iter().cloned());
            match resolve_tool_outside_root("bash", r) {
                Some(b) => self.run_vec(b, "bash -n", "shell", &args, &[]),
                None => self.skip("bash -n", "shell", "bash 미설치"),
            }
            if let Some(b) = resolve_tool_outside_root("shellcheck", r) {
                let mut sc_args = vec!["--".into()];
                sc_args.extend(sh);
                self.run_vec(b, "shellcheck", "shell", &sc_args, &[]);
            }
            if sh_all.len() > MAX_FILE_ARGS {
                self.skip(
                    "shell (truncated)",
                    "shell",
                    "파일 수 상한 초과로 일부 생략",
                );
            }
        }
        if r.join("sgconfig.yml").is_file() {
            self.run_or_skip(
                resolve_tool_outside_root("ast-grep", r),
                "ast-grep",
                "multi",
                &["scan"],
                "ast-grep 미설치",
            );
        } else {
            self.skip("ast-grep", "multi", "sgconfig.yml 설정 없음");
        }
        let cfg = [".semgrep.yml", ".semgrep"]
            .into_iter()
            .find(|p| r.join(p).exists());
        match cfg {
            Some(c) => self.run_or_skip(
                resolve_tool_outside_root("semgrep", r),
                "semgrep",
                "multi",
                &["--config", c, "--quiet"],
                "semgrep 미설치",
            ),
            None => self.skip("semgrep", "multi", "semgrep 규칙 설정 없음"),
        }
    }
}

pub fn run_native_tools(
    root: &Path,
    scanned_paths: &[String],
    timeout_sec: u64,
) -> Vec<ToolCheckResult> {
    let mut runner = ToolRunner {
        root,
        timeout: Duration::from_secs(timeout_sec.clamp(1, 600)),
        out: Vec::new(),
    };
    runner.check_compiled_and_js();
    runner.check_python(scanned_paths);
    runner.check_shell_and_ast(scanned_paths);
    runner.out
}
