use super::{guard::is_protected_path, resolve_path};
use crate::config::ProtectedPathConfig;
use regex::Regex;
use std::{
    borrow::Cow,
    fs, io,
    path::{Path, PathBuf},
    sync::LazyLock,
};
const IGNORED_DIRS: [&str; 7] = [
    ".git",
    "target",
    "node_modules",
    ".venv",
    "dist",
    "build",
    "__pycache__",
];
const MAX_STATUS_ENTRIES: usize = 8;
const MAX_TREE_ENTRIES: usize = 30;
fn is_secret_path(rel: &Path) -> bool {
    const NAMES: [&str; 12] = [
        "auth.json",
        "oauth_creds.json",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "credentials.json",
        ".npmrc",
        ".netrc",
        ".aws",
        ".ssh",
        "passwords.txt",
    ];
    const EXTS: [&str; 5] = [".pem", ".key", ".p12", ".pfx", ".kdbx"];
    rel.components().any(|comp| {
        let name = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        name == ".env"
            || name.starts_with(".env.")
            || NAMES.contains(&name.as_str())
            || EXTS.iter().any(|ext| name.ends_with(ext))
    })
}

pub(super) fn sanitize_snapshot_text(raw: &str) -> String {
    static ANSI_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))").ok()
    });
    let stripped = match ANSI_RE.as_ref() {
        Some(re) => re.replace_all(raw, ""),
        None => Cow::Borrowed(raw),
    };
    let mut out = String::with_capacity(stripped.len());
    for ch in stripped.chars() {
        if matches!(ch, '\r' | '\n' | '\t') {
            out.push(' ');
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

fn git_output(root: &Path, args: &[&str]) -> io::Result<std::process::Output> {
    crate::paths::git_command()
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
}

pub(super) fn git_branch(root: &Path) -> Option<String> {
    [
        &["rev-parse", "--abbrev-ref", "HEAD"][..],
        &["symbolic-ref", "--short", "HEAD"][..],
    ]
    .into_iter()
    .filter_map(|args| git_output(root, args).ok().filter(|o| o.status.success()))
    .map(|out| sanitize_snapshot_text(String::from_utf8_lossy(&out.stdout).trim()))
    .find(|text| !text.is_empty())
}

fn candidate_blocked(
    path: &Path,
    dir: &Path,
    root: Option<&Path>,
    protected_paths: &[ProtectedPathConfig],
) -> bool {
    is_secret_path(path) || is_protected_path(path, dir, root, protected_paths)
}

fn path_is_blocked(
    path: &Path,
    dir: &Path,
    root: Option<&Path>,
    protected_paths: &[ProtectedPathConfig],
) -> bool {
    let blocked = |p: &Path| candidate_blocked(p, dir, root, protected_paths);
    if blocked(path)
        || blocked(&resolve_path(&path.to_string_lossy(), None))
        || fs::canonicalize(path).is_ok_and(|c| blocked(&c))
    {
        return true;
    }
    fs::read_link(path).is_ok_and(|target| {
        blocked(&target)
            || (target.is_relative() && path.parent().is_some_and(|p| blocked(&p.join(&target))))
    })
}

fn git_short_status(
    root: &Path,
    dir: &Path,
    protected_paths: &[ProtectedPathConfig],
) -> Vec<String> {
    let Ok(out) = git_output(
        root,
        &[
            "-c",
            "color.status=false",
            "-c",
            "core.quotepath=false",
            "status",
            "--porcelain=v1",
            "-z",
            "--no-renames",
            "--untracked-files=normal",
        ],
    ) else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut entries = Vec::new();
    let mut records = out.stdout.split(|&b| b == 0).filter(|rec| !rec.is_empty());
    while let Some(rec) = records.next() {
        if rec.len() < 4 || rec[2] != b' ' {
            continue;
        }
        let is_rename = matches!(rec[0], b'R' | b'C');
        let raw_path = String::from_utf8_lossy(&rec[3..]);
        let trimmed = raw_path.trim_end_matches('/');
        let rel = Path::new(trimmed);
        let orig = if is_rename {
            records
                .next()
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        } else {
            None
        };
        let blocked = is_secret_path(rel)
            || path_is_blocked(&root.join(rel), dir, Some(root), protected_paths)
            || orig.as_deref().is_some_and(|p| {
                let rel_orig = Path::new(p.trim_end_matches('/'));
                is_secret_path(rel_orig)
                    || path_is_blocked(&root.join(rel_orig), dir, Some(root), protected_paths)
            });
        if blocked {
            continue;
        }
        let xy = sanitize_snapshot_text(&String::from_utf8_lossy(&rec[..2]));
        let clean_path = sanitize_snapshot_text(&raw_path);
        entries.push(format!("{xy} {clean_path}"));
        if entries.len() >= MAX_STATUS_ENTRIES {
            break;
        }
    }
    entries
}

fn detect_verify_hints(base: &Path) -> Vec<&'static str> {
    let checks: [(&[&str], &str); 7] = [
        (&["check"], "./check"),
        (&["Cargo.toml"], "cargo test"),
        (&["pnpm-lock.yaml"], "pnpm test"),
        (&["package.json"], "npm test"),
        (&["pyproject.toml", "pytest.ini"], "pytest"),
        (&["go.mod"], "go test ./..."),
        (&["Package.swift"], "swift test"),
    ];
    checks
        .into_iter()
        .filter(|(files, _)| files.iter().any(|f| base.join(f).is_file()))
        .map(|(_, hint)| hint)
        .collect()
}

fn sorted_dir_entries(dir: &Path) -> Vec<(String, PathBuf, bool)> {
    let Ok(read) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut items: Vec<_> = read
        .flatten()
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                e.path(),
                e.file_type().map(|t| t.is_dir()).unwrap_or(false),
            )
        })
        .collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));
    items
}

fn depth2_listing(
    base: &Path,
    dir: &Path,
    root: Option<&Path>,
    protected_paths: &[ProtectedPathConfig],
) -> Vec<String> {
    let skip = |name: &str, rel: &Path, p: &Path, is_dir: bool| {
        (is_dir && IGNORED_DIRS.contains(&name))
            || is_secret_path(rel)
            || path_is_blocked(p, dir, root, protected_paths)
    };
    let mut entries = Vec::new();
    for (name, path, is_dir) in sorted_dir_entries(base) {
        if entries.len() >= MAX_TREE_ENTRIES {
            break;
        }
        let rel = PathBuf::from(&name);
        if skip(&name, &rel, &path, is_dir) {
            continue;
        }
        let clean_name = sanitize_snapshot_text(&name);
        entries.push(if is_dir {
            format!("{clean_name}/")
        } else {
            clean_name.clone()
        });
        if !is_dir {
            continue;
        }
        for (child, child_path, child_dir) in sorted_dir_entries(&path) {
            if entries.len() >= MAX_TREE_ENTRIES {
                break;
            }
            if skip(&child, &rel.join(&child), &child_path, child_dir) {
                continue;
            }
            let clean_child = sanitize_snapshot_text(&child);
            let slash = if child_dir { "/" } else { "" };
            entries.push(format!("{clean_name}/{clean_child}{slash}"));
        }
    }
    entries
}

pub fn build_turn0_snapshot(
    dir: &Path,
    root: Option<&Path>,
    protected_paths: &[ProtectedPathConfig],
    max_lines: usize,
) -> String {
    let cap = max_lines.clamp(5, 60);
    let base = root.unwrap_or(dir);
    let mut lines = vec!["[CHAIN-HOME TURN-0 SNAPSHOT]".to_owned()];
    if let Some(branch) = root.and_then(git_branch) {
        lines.push(format!("branch: {branch}"));
    }
    let hints = detect_verify_hints(base);
    if !hints.is_empty() {
        lines.push(format!("verify_hints: {}", hints.join(", ")));
    }
    if let Some(repo) = root {
        let status = git_short_status(repo, dir, protected_paths);
        if status.is_empty() {
            lines.push("status: clean".to_owned());
        } else {
            lines.push("status:".to_owned());
            lines.extend(status.into_iter().map(|entry| format!("  {entry}")));
        }
    }
    let files = depth2_listing(base, dir, root, protected_paths);
    if !files.is_empty() {
        lines.push("files:".to_owned());
        lines.extend(files.into_iter().map(|entry| format!("  {entry}")));
    }
    if lines.len() > cap {
        let omitted = lines.len().saturating_sub(cap - 1);
        lines.truncate(cap - 1);
        lines.push(format!("... (+{omitted} lines omitted)"));
    }
    lines.join("\n")
}
