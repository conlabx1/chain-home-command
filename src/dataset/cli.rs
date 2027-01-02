use super::{
    compare_fingerprints, fingerprint_file, sqlite::TempDatasetFile, ChildGuard, DatasetDiffReport,
    DatasetFormat, FingerprintResult,
};
use crate::{
    config::DatasetWatchConfig,
    paths::{find_git_root, is_path_equal_or_inside, resolve_path},
    runner,
    status::print_json,
};
use clap::Args;
use std::{
    io::{self, Read},
    path::{Component, Path, PathBuf},
    process::Stdio,
};

pub(super) struct GitBefore {
    pub temp: Result<TempDatasetFile, &'static str>,
    after_path: PathBuf,
    before_label: String,
    after_label: String,
}

#[derive(Args)]
pub struct DatasetDiffArgs {
    /// 비교 기준(이전) 데이터셋 파일 경로
    #[arg(value_name = "BEFORE", conflicts_with = "git")]
    pub before: Option<String>,
    /// 비교 대상(이후) 데이터셋 파일 경로
    #[arg(value_name = "AFTER", conflicts_with = "git")]
    pub after: Option<String>,
    /// Git 저장소 내 지정 파일의 이전 리비전과 현재 작업 파일을 비교
    #[arg(long, value_name = "PATH")]
    pub git: Option<String>,
    /// --git 모드에서 비교 기준으로 사용할 Git 리비전 (기본: HEAD)
    #[arg(long, default_value = "HEAD", value_name = "REF")]
    pub base: String,
    /// 비교 결과를 JSON으로 출력
    #[arg(long)]
    pub json: bool,
    /// 행 손실 감지 최소 감소 행 수
    #[arg(long, value_name = "N")]
    pub min_row_drop: Option<usize>,
    /// 행 손실 감지 최소 감소 비율(%)
    #[arg(long, value_name = "0..100")]
    pub min_row_drop_pct: Option<u8>,
    /// 필드 축소 감지 최소 문자 감소 비율(%)
    #[arg(long, value_name = "0..100")]
    pub field_shrink_pct: Option<u8>,
    /// 필드 축소 감지 최소 문자 감소량
    #[arg(long, value_name = "N")]
    pub field_shrink_chars: Option<usize>,
    /// 비어있지 않은 값 감소 최소 건수
    #[arg(long, value_name = "N")]
    pub non_empty_drop: Option<usize>,
}

fn invalid_arg(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn build_config(args: &DatasetDiffArgs) -> io::Result<DatasetWatchConfig> {
    if args.min_row_drop_pct.is_some_and(|p| p > 100) {
        return Err(invalid_arg("--min-row-drop-pct must be between 0 and 100"));
    }
    if args.field_shrink_pct.is_some_and(|p| p > 100) {
        return Err(invalid_arg("--field-shrink-pct must be between 0 and 100"));
    }
    let d = DatasetWatchConfig::default();
    Ok(DatasetWatchConfig {
        min_row_drop: args.min_row_drop.unwrap_or(d.min_row_drop),
        min_row_drop_percent: args.min_row_drop_pct.unwrap_or(d.min_row_drop_percent),
        field_shrink_min_percent: args.field_shrink_pct.unwrap_or(d.field_shrink_min_percent),
        field_shrink_min_chars: args.field_shrink_chars.unwrap_or(d.field_shrink_min_chars),
        non_empty_drop_min: args.non_empty_drop.unwrap_or(d.non_empty_drop_min),
        ..d
    })
}

fn posix_rel_path(root: &Path, target: &Path) -> io::Result<String> {
    if !is_path_equal_or_inside(target, root) {
        return Err(invalid_arg("target path is outside the git repository"));
    }
    let rel = target
        .strip_prefix(root)
        .map_err(|_| invalid_arg("target path is outside the git repository"))?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| invalid_arg("non-utf8 path in git repository"))?;
                parts.push(s);
            }
            Component::CurDir => (),
            _ => return Err(invalid_arg("invalid path component inside git repository")),
        }
    }
    if parts.is_empty() {
        return Err(invalid_arg(
            "target path must point to a file inside the repository",
        ));
    }
    Ok(parts.join("/"))
}

pub(super) fn prepare_git_before(
    git_path: &str,
    base_ref: &str,
    max_file_bytes: usize,
) -> io::Result<GitBefore> {
    if base_ref.is_empty() || base_ref.starts_with('-') || base_ref.contains('\0') {
        return Err(invalid_arg("invalid --base git revision"));
    }
    let after_path = resolve_path(git_path, None);
    let search_dir = after_path.parent().unwrap_or(&after_path);
    let root =
        find_git_root(search_dir).ok_or_else(|| invalid_arg("not inside a git repository"))?;
    let rel_posix = posix_rel_path(&root, &after_path)?;
    let spec = format!("{base_ref}:{rel_posix}");
    let mut cmd = crate::paths::git_command();
    runner::process_group(&mut cmd);
    cmd.arg("-C")
        .arg(&root)
        .args(["cat-file", "blob", &spec])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let child = cmd.spawn()?;
    let mut guard = ChildGuard(Some(child));
    let Some(stdout) = guard.0.as_mut().and_then(|c| c.stdout.take()) else {
        return Err(io::Error::other("git cat-file stdout unavailable"));
    };
    let mut buf = Vec::new();
    stdout
        .take((max_file_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    let temp = if buf.len() > max_file_bytes {
        Err("file_too_large")
    } else {
        let mut child = guard
            .0
            .take()
            .ok_or_else(|| io::Error::other("git cat-file wait failed"))?;
        if !child.wait()?.success() {
            return Err(io::Error::other(format!(
                "git cat-file failed for '{spec}'"
            )));
        }
        let ext = after_path.extension().and_then(|e| e.to_str());
        Ok(TempDatasetFile::write_bytes(ext, &buf)?)
    };
    Ok(GitBefore {
        temp,
        after_path,
        before_label: spec,
        after_label: rel_posix,
    })
}

fn emit_report(report: &DatasetDiffReport, json: bool) -> io::Result<()> {
    if json {
        return print_json(report);
    }
    if let Some(reason) = &report.skipped_reason {
        println!(
            "[DATASET-DIFF] SKIPPED ({}): {} -> {} ({reason})",
            report.format, report.before_label, report.after_label
        );
        return Ok(());
    }
    if report.passed {
        println!(
            "[DATASET-DIFF] PASS ({}): {} -> {}",
            report.format, report.before_label, report.after_label
        );
    } else {
        println!(
            "[DATASET-DIFF] FAIL ({} issues, {}): {} -> {}",
            report.issues.len(),
            report.format,
            report.before_label,
            report.after_label
        );
        for issue in &report.issues {
            let field = issue
                .field
                .as_deref()
                .map(|f| format!(".{f}"))
                .unwrap_or_default();
            println!(
                "- [{}] {}{}: {}",
                issue.kind, issue.table, field, issue.detail
            );
        }
    }
    Ok(())
}

pub fn run_dataset_diff_cli(args: DatasetDiffArgs) -> io::Result<i32> {
    let cfg = build_config(&args)?;
    let git;
    let (before, after, before_label, after_label) = if let Some(path) = &args.git {
        git = prepare_git_before(path, &args.base, cfg.max_file_bytes)?;
        (
            git.temp.as_ref().map(TempDatasetFile::path),
            git.after_path.as_path(),
            git.before_label,
            git.after_label,
        )
    } else {
        let (Some(b), Some(a)) = (&args.before, &args.after) else {
            return Err(invalid_arg("provide <BEFORE> <AFTER> or --git <PATH>"));
        };
        (Ok(Path::new(b)), Path::new(a), b.clone(), a.clone())
    };
    let format = |p| DatasetFormat::from_path(p, &cfg.extensions);
    let hint = format(after).or_else(|| before.ok().and_then(format));
    let mut report = DatasetDiffReport {
        before_label,
        after_label,
        format: hint.map_or("unknown", DatasetFormat::as_str).into(),
        passed: false,
        skipped_reason: None,
        issues: vec![],
    };
    let read = |p| match fingerprint_file(p, &cfg, true, true) {
        FingerprintResult::Ok(fp) => Ok(fp),
        FingerprintResult::Skipped(reason) => Err(reason),
    };
    let result = before
        .map_err(|s| s.to_string())
        .and_then(read)
        .map_err(|e| format!("before:{e}"))
        .and_then(|b| {
            report.format = b.format.as_str().into();
            let a = read(after).map_err(|e| format!("after:{e}"))?;
            report.format = a.format.as_str().into();
            report.issues = compare_fingerprints(&b, &a, &cfg);
            report.passed = report.issues.is_empty();
            Ok(())
        });
    report.skipped_reason = result.err();
    emit_report(&report, args.json)?;
    Ok(if report.skipped_reason.is_some() {
        2
    } else {
        i32::from(!report.passed)
    })
}
