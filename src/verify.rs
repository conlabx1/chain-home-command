pub(crate) mod trust;

use crate::{paths::home_dir, runner, status::print_json};
use clap::{Args, ValueEnum};
use regex::Regex;
use serde::Serialize;
use std::{
    collections::BTreeSet,
    env, fs, io,
    path::{Path, PathBuf},
    process::Command,
    sync::LazyLock,
};
use trust::ProofRules;

fn built_in_regex(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap_or_else(|e| panic!("invalid built-in pattern: {e}"))
}

#[derive(Clone, Copy, ValueEnum)]
pub enum VerifyTool {
    Auto,
    Tla,
    Kani,
    Lean,
    All,
}

#[derive(Args)]
pub struct VerifyArgs {
    #[arg(default_value = ".")]
    pub path: PathBuf,
    #[arg(long, value_enum, default_value = "auto")]
    pub tool: VerifyTool,
    #[arg(long, help = "도구가 없어 건너뛴 검사도 실패로 처리")]
    pub strict: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Check {
    tool: &'static str,
    name: String,
    status: &'static str,
    must_fail: bool,
    detail: String,
}

impl Check {
    fn new(tool: &'static str, name: String) -> Self {
        Self {
            tool,
            name,
            status: "FAIL",
            must_fail: false,
            detail: String::new(),
        }
    }

    fn finish(mut self, status: &'static str, detail: impl Into<String>) -> Self {
        self.status = status;
        self.detail = detail.into();
        self
    }

    fn execute(self, cmd: &mut Command) -> Self {
        let output = match cmd.output() {
            Ok(output) => output,
            Err(e) => return self.finish("FAIL", format!("launch error: {e}")),
        };
        let code = output.status.code();
        let violation = self.must_fail
            && [output.stdout, output.stderr].iter().any(|bytes| {
                let text = String::from_utf8_lossy(bytes);
                text.contains("is violated") || text.contains("Error: Invariant")
            });
        let (status, detail) = outcome(self.must_fail, code, violation);
        self.finish(status, format!("{detail}, {}", output.status))
    }
}

fn outcome(must_fail: bool, code: Option<i32>, violation: bool) -> (&'static str, &'static str) {
    match (must_fail, code) {
        (false, Some(0)) => ("PASS", "verified"),
        (true, Some(0)) => ("FAIL", "expected invariant violation"),
        (true, Some(c)) if c == 12 || violation => ("PASS", "observed invariant violation"),
        (true, _) => ("FAIL", "no invariant violation confirmed"),
        _ => ("FAIL", "verification failed"),
    }
}

#[derive(Default, Serialize)]
struct Counts {
    passed: usize,
    failed: usize,
    skipped: usize,
}

#[derive(Serialize)]
pub(crate) struct Report {
    pub(crate) passed: bool,
    strict: bool,
    counts: Counts,
    checks: Vec<Check>,
}

impl Report {
    fn print(&self) {
        if self.checks.is_empty() {
            println!("형식 검증 명세가 없습니다.");
        }
        for c in &self.checks {
            println!("[VERIFY] {} {} {} ({})", c.status, c.tool, c.name, c.detail);
        }
        let Counts {
            passed,
            failed,
            skipped,
        } = self.counts;
        println!("[VERIFY-METRICS]\nspecs_passed={passed}\nspecs_failed={failed}\nspecs_skipped={skipped}");
    }
}

pub fn run(args: VerifyArgs) -> io::Result<bool> {
    let report = evaluate(&args)?;
    if args.json {
        print_json(&report)?;
    } else {
        report.print();
    }
    Ok(report.passed)
}

pub(crate) fn evaluate(args: &VerifyArgs) -> io::Result<Report> {
    use VerifyTool::*;
    let root = env::current_dir()?.join(&args.path);
    if !root.is_dir() {
        return Err(io::Error::other("verification directory unavailable"));
    }
    let mut checks = Vec::new();
    let rules = ProofRules::new()?;
    if matches!(args.tool, Auto | Tla | All) {
        tla_checks(&root, &mut checks)?;
    }
    if matches!(args.tool, Auto | Kani | All) && root.join("Cargo.toml").try_exists()? {
        if let Some(check) = kani_check(&root, &rules)? {
            checks.push(check);
        }
    }
    if matches!(args.tool, Auto | Lean | All) {
        for dir in lean_projects(&root)? {
            checks.push(lean_check(&root, &dir, &rules)?);
        }
    }
    let mut counts = Counts::default();
    for check in &checks {
        match check.status {
            "PASS" => counts.passed += 1,
            "SKIP" => counts.skipped += 1,
            _ => counts.failed += 1,
        }
    }
    let strict = args.strict;
    let passed = counts.failed == 0 && (!strict || counts.skipped == 0);
    Ok(Report {
        passed,
        strict,
        counts,
        checks,
    })
}

fn files(root: &Path, dirs: &[&str], depth: usize, ext: &str) -> io::Result<BTreeSet<PathBuf>> {
    let mut found = BTreeSet::new();
    let mut stack = Vec::new();
    for dir in dirs {
        let mut path = root.to_owned();
        for part in Path::new(dir).components() {
            path.push(part);
            if !path.try_exists()? || path.is_symlink() {
                break;
            }
        }
        if path == root.join(dir) && path.is_dir() && !path.is_symlink() {
            stack.push((path, depth));
        }
    }
    while let Some((dir, left)) = stack.pop() {
        for item in fs::read_dir(dir)? {
            let item = item?;
            let ty = item.file_type()?;
            let path = item.path();
            if ty.is_dir()
                && left > 0
                && !matches!(
                    item.file_name().to_str(),
                    Some(".git" | "target" | "node_modules" | ".lake")
                )
            {
                stack.push((path, left - 1));
            } else if ty.is_file() && (ext.is_empty() || path.extension().is_some_and(|e| e == ext))
            {
                found.insert(path);
            }
        }
    }
    Ok(found)
}

fn relative(root: &Path, path: &Path) -> String {
    let name = path.strip_prefix(root).unwrap_or(path);
    if name.as_os_str().is_empty() {
        ".".into()
    } else {
        name.to_string_lossy().replace('\\', "/")
    }
}

fn tla_checks(root: &Path, checks: &mut Vec<Check>) -> io::Result<()> {
    let all = files(
        root,
        &["docs/verification/specs", "formal", "specs", "tla"],
        4,
        "",
    )?;
    static SUFFIX: LazyLock<Regex> = LazyLock::new(|| built_in_regex(r"(?i)_?(bug|sanity)$"));
    for cfg in all
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "cfg"))
    {
        let stem = cfg
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| io::Error::other("invalid TLC configuration name"))?;
        let base = SUFFIX.replace(stem, "");
        let has_base = !base.is_empty();
        let exact = cfg.with_extension("tla");
        let stripped = cfg.with_file_name(format!("{base}.tla"));
        let model = if all.contains(&exact) {
            exact
        } else if has_base && all.contains(&stripped) {
            stripped
        } else {
            let mut models = all.iter().filter(|p| {
                p.parent() == cfg.parent() && p.extension().is_some_and(|e| e == "tla")
            });
            let Some(model) = models.next() else { continue };
            if models.next().is_some() {
                continue;
            }
            model.clone()
        };
        let mut check = Check::new("tla", relative(root, cfg));
        check.must_fail =
            (has_base && base != stem) || fs::read_to_string(cfg)?.contains("@must-fail");
        checks.push(tlc(root, cfg, &model, check)?);
    }
    Ok(())
}

fn tlc(root: &Path, cfg: &Path, model: &Path, check: Check) -> io::Result<Check> {
    let jar = match env::var_os("TLA2TOOLS_JAR") {
        Some(path) => Some(env::current_dir()?.join(path)).filter(|p| p.is_file()),
        None => [
            home_dir().join(".cache/proof-skills/tla2tools.jar"),
            PathBuf::from("/usr/local/share/tla2tools/tla2tools.jar"),
        ]
        .into_iter()
        .find(|p| p.is_file()),
    };
    let Some(jar) = jar else {
        return Ok(check.finish("SKIP", "missing tla2tools.jar (set TLA2TOOLS_JAR)"));
    };
    let Some(java) = [
        "java",
        "/opt/homebrew/opt/openjdk@21/bin/java",
        "/opt/homebrew/opt/openjdk/bin/java",
    ]
    .iter()
    .find_map(|cmd| runner::executable(cmd, root)) else {
        return Ok(check.finish("SKIP", "missing java"));
    };
    let temp = env::temp_dir().join(format!("chain-home-tlc-{:032x}", rand::random::<u128>()));
    fs::create_dir(&temp)?;
    let mut result = check.execute(
        Command::new(java)
            .current_dir(model.parent().unwrap_or(root))
            .arg("-cp")
            .arg(jar)
            .args(["tlc2.TLC", "-noGenerateSpecTE", "-metadir"])
            .arg(&temp)
            .arg("-config")
            .arg(cfg)
            .arg(model),
    );
    if let Err(err) = fs::remove_dir_all(&temp) {
        result.detail = format!("{} (temp cleanup failed: {err})", result.detail);
    }
    Ok(result)
}

fn kani_check(root: &Path, rules: &ProofRules) -> io::Result<Option<Check>> {
    static ATTR: LazyLock<Regex> =
        LazyLock::new(|| built_in_regex(r"^\s*#\s*\[\s*kani::(proof|requires|ensures)\b"));
    let mut found = false;
    let check = Check::new("kani", ".".into());
    for path in files(root, &["src", "tests"], usize::MAX, "rs")? {
        let code = fs::read_to_string(&path)?;
        if !code.lines().any(|line| ATTR.is_match(line)) {
            continue;
        }
        found = true;
        let stripped = trust::rust_code(&code);
        if let Some(n) = stripped
            .lines()
            .position(|line| rules.violation("rs", line))
        {
            let reason = concat!("vacuous kani::assume", "(false)");
            return Ok(Some(check.finish(
                "FAIL",
                format!("{}:{} {reason}", relative(root, &path), n + 1),
            )));
        }
    }
    if !found {
        return Ok(None);
    }
    if runner::executable("cargo-kani", root).is_none() {
        return Ok(Some(check.finish(
            "SKIP",
            "install: cargo install --locked kani-verifier && cargo kani setup",
        )));
    }
    Ok(Some(check.execute(
        Command::new("cargo").arg("kani").current_dir(root),
    )))
}

fn lean_projects(root: &Path) -> io::Result<BTreeSet<PathBuf>> {
    let mut projects = BTreeSet::new();
    for path in files(root, &["", "formal", "proofs", "lean"], 3, "")? {
        if matches!(
            path.file_name().and_then(|s| s.to_str()),
            Some("lakefile.lean" | "lakefile.toml")
        ) {
            if let Some(dir) = path.parent() {
                projects.insert(dir.to_owned());
            }
        }
    }
    Ok(projects)
}

fn lean_check(root: &Path, dir: &Path, rules: &ProofRules) -> io::Result<Check> {
    let check = Check::new("lean", relative(root, dir));
    for path in files(dir, &[""], usize::MAX, "lean")? {
        let code = trust::lean_code(&fs::read_to_string(&path)?);
        if let Some((n, marker)) = code
            .lines()
            .enumerate()
            .find_map(|(n, line)| rules.lean_violation(line).map(|m| (n, m)))
        {
            return Ok(check.finish(
                "FAIL",
                format!("{}:{} disallowed {marker}", relative(root, &path), n + 1),
            ));
        }
    }
    let Some(lake) = runner::executable("lake", dir) else {
        return Ok(check.finish("SKIP", "missing lake"));
    };
    Ok(check.execute(Command::new(lake).arg("build").current_dir(dir)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn must_fail_requires_evidence() {
        assert_eq!(outcome(true, Some(0), true).0, "FAIL");
        assert_eq!(outcome(true, Some(1), false).0, "FAIL");
        assert_eq!(outcome(true, None, true).0, "FAIL");
        assert_eq!(outcome(true, Some(12), false).0, "PASS");
        assert_eq!(outcome(true, Some(1), true).0, "PASS");
        assert_eq!(outcome(false, Some(12), true).0, "FAIL");
    }

    #[test]
    fn nested_lean_comments_preserve_code() {
        let rules = ProofRules::new().unwrap();
        let code = trust::lean_code(concat!(
            "-- /- sorry\n/- axiom\n",
            "/- admit -/ native_decide -/ by trivial\n",
            "/- ok -/ by sorry"
        ));
        assert_eq!(
            code.lines().position(|s| rules.violation("lean", s)),
            Some(3)
        );
    }
}
