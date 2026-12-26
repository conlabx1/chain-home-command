use super::{
    compare_fingerprints, fingerprint_file, sqlite::TempDatasetFile, DatasetDiffReport,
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
    process::{Child, Command, Stdio},
};

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn take(&mut self) -> Option<Child> {
        self.0.take()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            runner::kill_tree(child.id());
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub(super) enum GitBefore {
    Ready {
        temp: TempDatasetFile,
        after_path: PathBuf,
        before_label: String,
        after_label: String,
    },
    Skipped {
        after_path: PathBuf,
        before_label: String,
        after_label: String,
        reason: String,
    },
}

#[derive(Args)]
pub struct DatasetDiffArgs {
    #[arg(
        value_name = "BEFORE",
        conflicts_with = "git",
        help = "비교 기준(이전) 데이터셋 파일 경로"
    )]
    pub before: Option<String>,
    #[arg(
        value_name = "AFTER",
        conflicts_with = "git",
        help = "비교 대상(이후) 데이터셋 파일 경로"
    )]
    pub after: Option<String>,
    #[arg(
        long,
        value_name = "PATH",
        help = "Git 저장소 내 지정 파일의 이전 리비전과 현재 작업 파일을 비교"
    )]
    pub git: Option<String>,
    #[arg(
        long,
        default_value = "HEAD",
        value_name = "REF",
        help = "--git 모드에서 비교 기준으로 사용할 Git 리비전 (기본: HEAD)"
    )]
    pub base: String,
    #[arg(long, help = "비교 결과를 JSON으로 출력")]
    pub json: bool,
    #[arg(long, value_name = "N", help = "행 손실 감지 최소 감소 행 수")]
    pub min_row_drop: Option<usize>,
    #[arg(long, value_name = "0..100", help = "행 손실 감지 최소 감소 비율(%)")]
    pub min_row_drop_pct: Option<u8>,
    #[arg(
        long,
        value_name = "0..100",
        help = "필드 축소 감지 최소 문자 감소 비율(%)"
    )]
    pub field_shrink_pct: Option<u8>,
    #[arg(long, value_name = "N", help = "필드 축소 감지 최소 문자 감소량")]
    pub field_shrink_chars: Option<usize>,
    #[arg(long, value_name = "N", help = "비어있지 않은 값 감소 최소 건수")]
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
    let mut cfg = DatasetWatchConfig::default();
    if let Some(v) = args.min_row_drop {
        cfg.min_row_drop = v;
    }
    if let Some(v) = args.min_row_drop_pct {
        cfg.min_row_drop_percent = v;
    }
    if let Some(v) = args.field_shrink_pct {
        cfg.field_shrink_min_percent = v;
    }
    if let Some(v) = args.field_shrink_chars {
        cfg.field_shrink_min_chars = v;
    }
    if let Some(v) = args.non_empty_drop {
        cfg.non_empty_drop_min = v;
    }
    Ok(cfg)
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
    let mut cmd = Command::new("git");
    runner::process_group(&mut cmd);
    cmd.arg("-C")
        .arg(&root)
        .args(["cat-file", "blob", &spec])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let child = cmd.spawn()?;
    let mut guard = ChildGuard::new(child);
    let Some(stdout) = guard.0.as_mut().and_then(|c| c.stdout.take()) else {
        return Err(io::Error::other("git cat-file stdout unavailable"));
    };
    let mut buf = Vec::new();
    stdout
        .take((max_file_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_file_bytes {
        drop(guard);
        return Ok(GitBefore::Skipped {
            after_path,
            before_label: spec,
            after_label: rel_posix,
            reason: "file_too_large".into(),
        });
    }
    let Some(mut child) = guard.take() else {
        return Err(io::Error::other("git cat-file wait failed"));
    };
    let status = child.wait()?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "git cat-file failed for '{spec}'"
        )));
    }
    let ext = after_path.extension().and_then(|e| e.to_str());
    let temp = TempDatasetFile::write_bytes(ext, &buf)?;
    Ok(GitBefore::Ready {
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
    let (_temp_guard, before_path, after_path, before_label, after_label) =
        if let Some(git_path) = &args.git {
            match prepare_git_before(git_path, &args.base, cfg.max_file_bytes)? {
                GitBefore::Ready {
                    temp,
                    after_path,
                    before_label,
                    after_label,
                } => {
                    let b_path = temp.path().to_owned();
                    (Some(temp), b_path, after_path, before_label, after_label)
                }
                GitBefore::Skipped {
                    after_path,
                    before_label,
                    after_label,
                    reason,
                } => {
                    let format_hint = DatasetFormat::from_path(&after_path, &cfg.extensions)
                        .map_or("unknown", DatasetFormat::as_str)
                        .to_owned();
                    let report = DatasetDiffReport {
                        before_label,
                        after_label,
                        format: format_hint,
                        passed: false,
                        skipped_reason: Some(format!("before:{reason}")),
                        issues: vec![],
                    };
                    emit_report(&report, args.json)?;
                    return Ok(2);
                }
            }
        } else {
            let (Some(b), Some(a)) = (&args.before, &args.after) else {
                return Err(invalid_arg("provide <BEFORE> <AFTER> or --git <PATH>"));
            };
            (
                None,
                PathBuf::from(b),
                PathBuf::from(a),
                b.clone(),
                a.clone(),
            )
        };

    let format_hint = DatasetFormat::from_path(&after_path, &cfg.extensions)
        .or_else(|| DatasetFormat::from_path(&before_path, &cfg.extensions))
        .map_or("unknown", DatasetFormat::as_str)
        .to_owned();

    let before_fp = match fingerprint_file(&before_path, &cfg, true, true) {
        FingerprintResult::Ok(fp) => fp,
        FingerprintResult::Skipped(reason) => {
            let report = DatasetDiffReport {
                before_label,
                after_label,
                format: format_hint,
                passed: false,
                skipped_reason: Some(format!("before:{reason}")),
                issues: vec![],
            };
            emit_report(&report, args.json)?;
            return Ok(2);
        }
    };
    let after_fp = match fingerprint_file(&after_path, &cfg, true, true) {
        FingerprintResult::Ok(fp) => fp,
        FingerprintResult::Skipped(reason) => {
            let report = DatasetDiffReport {
                before_label,
                after_label,
                format: before_fp.format.as_str().to_owned(),
                passed: false,
                skipped_reason: Some(format!("after:{reason}")),
                issues: vec![],
            };
            emit_report(&report, args.json)?;
            return Ok(2);
        }
    };

    let issues = compare_fingerprints(&before_fp, &after_fp, &cfg);
    let passed = issues.is_empty();
    let report = DatasetDiffReport {
        before_label,
        after_label,
        format: after_fp.format.as_str().to_owned(),
        passed,
        skipped_reason: None,
        issues,
    };
    emit_report(&report, args.json)?;
    Ok(i32::from(!passed))
}
