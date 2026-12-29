use super::{ToolCheckResult, ToolStatus};
use crate::{
    child_env::clean_with_credentials,
    runner::{collect_output, executable, process_group},
};
use std::{
    env, fs,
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

pub(crate) fn run_tool_bounded(
    root: &Path,
    tool: &str,
    lang: &str,
    program: &Path,
    args: &[String],
    timeout: Duration,
    extra_env: &[(&str, &str)],
) -> ToolCheckResult {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    clean_with_credentials(&mut cmd, &[], &[]);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    process_group(&mut cmd);
    let started = Instant::now();
    let fail = |msg: String| entry(tool, lang, ToolStatus::Fail, None, msg, String::new());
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
        let tmp = env::temp_dir().join(format!("ch-bc-{:016x}", rand::random::<u64>()));
        if r.join("Cargo.toml").is_file() {
            let td = tmp.join("cargo").to_string_lossy().into_owned();
            let args = [
                "clippy",
                "--locked",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ]
            .map(String::from);
            match executable("cargo", r) {
                Some(b) => self.run_vec(
                    b,
                    "cargo clippy",
                    "rust",
                    &args,
                    &[("CARGO_TARGET_DIR", &td)],
                ),
                None => self.skip("cargo clippy", "rust", "cargo 미설치"),
            }
        }
        if r.join("Package.swift").is_file() {
            let bp = tmp.join("swift").to_string_lossy().into_owned();
            self.run_or_skip(
                executable("swift", r),
                "swift build",
                "swift",
                &["build", "--build-path", &bp],
                "swift 미설치",
            );
        }
        if r.join("go.mod").is_file() {
            self.run_or_skip(
                executable("go", r),
                "go vet",
                "go",
                &["vet", "./..."],
                "go 미설치",
            );
        }
        let local_bin =
            |n: &str| executable(&format!("node_modules/.bin/{n}"), r).or_else(|| executable(n, r));
        if r.join("tsconfig.json").is_file() {
            self.run_or_skip(
                local_bin("tsc"),
                "tsc --noEmit",
                "js_ts",
                &["--noEmit"],
                "tsc 미설치",
            );
        }
        if r.join("package.json").is_file() || r.join("tsconfig.json").is_file() {
            self.run_if(local_bin("oxlint"), "oxlint", "js_ts", &[]);
            if r.join("biome.json").is_file() || r.join("biome.jsonc").is_file() {
                self.run_if(local_bin("biome"), "biome check", "js_ts", &["check", "."]);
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
                self.run_if(local_bin("eslint"), "eslint", "js_ts", &["."]);
            }
        }
        if let Err(e) = fs::remove_dir_all(&tmp) {
            eprintln!("chain-home: bug-check cleanup failed: {e}");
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
            if let Some(bin) = executable("python3", r) {
                let cache = env::temp_dir().join(format!("ch-pyc-{:016x}", rand::random::<u64>()));
                let cache_s = cache.to_string_lossy().into_owned();
                let mut args = vec!["-m".into(), "py_compile".into()];
                args.extend(py);
                self.run_vec(
                    bin,
                    "python3 -m py_compile",
                    "python",
                    &args,
                    &[("PYTHONPYCACHEPREFIX", &cache_s)],
                );
                if let Err(e) = fs::remove_dir_all(&cache) {
                    eprintln!("chain-home: bug-check cleanup failed: {e}");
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
            self.run_if(executable(b, r), n, "python", a);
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
            match executable("bash", r) {
                Some(b) => self.run_vec(b, "bash -n", "shell", &args, &[]),
                None => self.skip("bash -n", "shell", "bash 미설치"),
            }
            if let Some(b) = executable("shellcheck", r) {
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
                executable("ast-grep", r),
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
                executable("semgrep", r),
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
