use crate::{dataset, deletion_watch, garden, history_audit, skill_audit, slop, test_audit};
use clap::{Args, Subcommand};
use std::{
    fs, io,
    path::{Component, Path},
};

#[derive(Args)]
pub struct DeletionAuditArgs {
    #[arg(long, default_value_t = 50, help = "표시할 최근 감사 항목 수")]
    pub limit: usize,
    #[arg(long, help = "차단·승인요청·은밀감지·미보고차단 항목만 표시")]
    pub blocked_only: bool,
    #[arg(long, help = "JSON으로 출력")]
    pub json: bool,
}

#[derive(Args)]
pub struct AuditArgs {
    #[command(subcommand)]
    pub command: AuditCommand,
}

#[derive(Subcommand)]
pub enum AuditCommand {
    #[command(
        alias = "garden",
        about = "장부·슬롭·암묵적 상태 머신·테스트·버그·스킬 감사를 한 번에 요약(리포트 전용)"
    )]
    All(garden::GardenArgs),
    #[command(about = "Chain Home 장부·삭제감시 실측 기반 병목 감사(Claude 이력 제외)")]
    History(history_audit::HistoryAuditArgs),
    #[command(about = "0토큰 리포트 전용 코드 슬롭 감사 및 내장 Defender 참조 검증")]
    Slop(slop::SlopAuditArgs),
    #[command(about = "30일 회귀 방지 보호 및 N회 플래키 검출 기반 리포트 전용 테스트 감사")]
    Tests(test_audit::TestAuditArgs),
    #[command(about = "0토큰 리포트 전용 스킬·규칙 비대화·기계규칙·중복 지침 감사")]
    Skills(skill_audit::SkillAuditArgs),
    #[command(about = "클로드·에이전트 삭제 감시 및 차단 감사 로그 조회")]
    Deletions(DeletionAuditArgs),
    #[command(about = "JSON·JSONL·CSV·TSV·SQLite·XLSX 데이터셋의 행·컬럼·필드 축소 비교")]
    Dataset(dataset::DatasetDiffArgs),
}

pub fn run(args: AuditArgs) -> io::Result<i32> {
    match args.command {
        AuditCommand::All(a) => {
            garden::run_report(a)?;
            Ok(0)
        }
        AuditCommand::History(a) => {
            history_audit::run(a)?;
            Ok(0)
        }
        AuditCommand::Slop(a) => {
            slop::run(a)?;
            Ok(0)
        }
        AuditCommand::Tests(a) => {
            test_audit::run(a)?;
            Ok(0)
        }
        AuditCommand::Skills(a) => {
            skill_audit::run(a)?;
            Ok(0)
        }
        AuditCommand::Deletions(a) => {
            deletion_watch::run_deletion_audit(a.limit, a.blocked_only, a.json)?;
            Ok(0)
        }
        AuditCommand::Dataset(a) => dataset::run_dataset_diff_cli(a),
    }
}

pub(crate) fn is_safe_rel_path(rel: &str) -> bool {
    let p = Path::new(rel);
    !rel.is_empty()
        && !rel.contains('\0')
        && !p.is_absolute()
        && p.components().all(|c| matches!(c, Component::Normal(_)))
}

pub(crate) fn git_ls_files(root: &Path) -> io::Result<Option<Vec<String>>> {
    let out = crate::paths::git_command()
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-z"])
        .output()?;
    if !out.status.success() {
        return Ok(None);
    }
    let paths = out
        .stdout
        .split(|&b| b == 0)
        .filter(|b| !b.is_empty())
        .filter_map(|b| std::str::from_utf8(b).ok())
        .filter(|s| is_safe_rel_path(s))
        .map(str::to_owned)
        .collect();
    Ok(Some(paths))
}

pub(crate) fn read_safe_rel_text(root: &Path, rel: &str, max_bytes: u64) -> Option<String> {
    if !is_safe_rel_path(rel) {
        return None;
    }
    let mut cur = root.to_owned();
    for comp in Path::new(rel).components() {
        cur.push(comp);
        let meta = fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
    }
    let bytes = crate::receipt::read_regular_file_bounded(&cur, max_bytes, false).ok()?;
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn is_safe_rel_path_validates_components() {
        assert!(is_safe_rel_path("src/lib.rs"));
        assert!(is_safe_rel_path("a/b/c.txt"));
        assert!(!is_safe_rel_path(""));
        assert!(!is_safe_rel_path("../x"));
        assert!(!is_safe_rel_path("src/../x"));
        assert!(!is_safe_rel_path("/abs/path"));
        assert!(!is_safe_rel_path("a\0b"));
    }

    #[cfg(windows)]
    #[test]
    fn is_safe_rel_path_rejects_windows_prefixes_and_traversal() {
        for path in [r"C:\foo", r"C:foo", r"..\foo"] {
            assert!(!is_safe_rel_path(path), "accepted {path}");
        }
    }

    #[test]
    fn read_safe_rel_text_enforces_bounds_and_symlinks() {
        let tmp = TempDir::new();
        fs::create_dir_all(tmp.0.join("nested")).unwrap();
        fs::write(tmp.0.join("nested/ok.txt"), "hello").unwrap();
        assert_eq!(
            read_safe_rel_text(&tmp.0, "nested/ok.txt", 32).as_deref(),
            Some("hello")
        );
        assert_eq!(read_safe_rel_text(&tmp.0, "nested/ok.txt", 3), None);
        assert_eq!(read_safe_rel_text(&tmp.0, "nested/missing.txt", 32), None);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(tmp.0.join("nested/ok.txt"), tmp.0.join("link.txt")).unwrap();
            assert_eq!(read_safe_rel_text(&tmp.0, "link.txt", 32), None);

            symlink(tmp.0.join("nested"), tmp.0.join("dir_link")).unwrap();
            assert_eq!(read_safe_rel_text(&tmp.0, "dir_link/ok.txt", 32), None);
        }
    }

    #[cfg(unix)]
    #[test]
    fn read_safe_rel_text_rejects_fifo() {
        use std::process::Command;

        let tmp = TempDir::new();
        assert!(Command::new("mkfifo")
            .arg(tmp.0.join("pipe"))
            .status()
            .unwrap()
            .success());
        assert_eq!(read_safe_rel_text(&tmp.0, "pipe", 32), None);
    }

    #[test]
    fn git_ls_files_lists_tracked_files_and_returns_none_outside_git() {
        let non_git = TempDir::new();
        assert_eq!(git_ls_files(&non_git.0).unwrap(), None);

        let repo = TempDir::new();
        repo.git(&["init", "-q"]);
        fs::create_dir_all(repo.0.join("src")).unwrap();
        fs::write(repo.0.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        repo.commit_all("init");
        let files = git_ls_files(&repo.0).unwrap().unwrap();
        assert_eq!(files, ["src/lib.rs"]);
    }
}
