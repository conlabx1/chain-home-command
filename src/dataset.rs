mod cli;
mod sqlite;
mod text;
mod xlsx;
mod xml;
mod zip;

#[cfg(test)]
mod tests;

pub use cli::{run_dataset_diff_cli, DatasetDiffArgs};

use crate::config::DatasetWatchConfig;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

const MAX_LABEL_CHARS: usize = 64;

const IGNORED_CONFIG_JSONS: [&str; 22] = [
    "package.json",
    "package-lock.json",
    "tsconfig.json",
    "tsconfig.app.json",
    "tsconfig.node.json",
    "jsconfig.json",
    "plugin.json",
    "settings.json",
    "settings.local.json",
    "manifest.json",
    ".eslintrc.json",
    ".prettierrc.json",
    ".mcp.json",
    "composer.json",
    "biome.json",
    "deno.json",
    "turbo.json",
    "vercel.json",
    "firebase.json",
    "launch.json",
    "tasks.json",
    "components.json",
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DatasetFormat {
    #[default]
    Json,
    Jsonl,
    Csv,
    Tsv,
    Sqlite,
    Xlsx,
}

impl DatasetFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Jsonl => "jsonl",
            Self::Csv => "csv",
            Self::Tsv => "tsv",
            Self::Sqlite => "sqlite",
            Self::Xlsx => "xlsx",
        }
    }

    pub fn from_path(path: &Path, allowed_exts: &[String]) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        if !allowed_exts.is_empty()
            && !allowed_exts
                .iter()
                .any(|e| e.trim_start_matches('.').eq_ignore_ascii_case(&ext))
        {
            return None;
        }
        match ext.as_str() {
            "json" => Some(Self::Json),
            "jsonl" | "ndjson" => Some(Self::Jsonl),
            "csv" => Some(Self::Csv),
            "tsv" => Some(Self::Tsv),
            "sqlite" | "sqlite3" | "db" => Some(Self::Sqlite),
            "xlsx" => Some(Self::Xlsx),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct FieldStat {
    pub non_empty: usize,
    pub total_chars: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct TableFingerprint {
    pub rows: usize,
    pub columns: BTreeMap<String, FieldStat>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileMetaSignature {
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nanos: u32,
    pub inode: u64,
    pub ctime_sec: i64,
    pub ctime_nanos: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatSignature {
    pub file: FileMetaSignature,
    pub wal: FileMetaSignature,
    pub wal_untrusted: bool,
}

impl StatSignature {
    pub fn can_trust_skip(&self) -> bool {
        if self.wal_untrusted {
            return false;
        }
        #[cfg(unix)]
        {
            let file_ok = self.file.inode != 0 && self.file.ctime_sec != 0;
            let wal_ok = self.wal == FileMetaSignature::default()
                || (self.wal.inode != 0 && self.wal.ctime_sec != 0);
            file_ok && wal_ok
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DatasetFingerprint {
    pub format: DatasetFormat,
    pub file_size: u64,
    pub mtime_sec: i64,
    pub mtime_nanos: u32,
    pub inode: u64,
    pub ctime_sec: i64,
    pub ctime_nanos: u32,
    pub wal_size: u64,
    pub wal_mtime_sec: i64,
    pub wal_mtime_nanos: u32,
    pub wal_inode: u64,
    pub wal_ctime_sec: i64,
    pub wal_ctime_nanos: u32,
    pub tables: BTreeMap<String, TableFingerprint>,
    pub truncated_scan: bool,
}

impl DatasetFingerprint {
    pub fn signature(&self) -> StatSignature {
        StatSignature {
            file: FileMetaSignature {
                size: self.file_size,
                mtime_sec: self.mtime_sec,
                mtime_nanos: self.mtime_nanos,
                inode: self.inode,
                ctime_sec: self.ctime_sec,
                ctime_nanos: self.ctime_nanos,
            },
            wal: FileMetaSignature {
                size: self.wal_size,
                mtime_sec: self.wal_mtime_sec,
                mtime_nanos: self.wal_mtime_nanos,
                inode: self.wal_inode,
                ctime_sec: self.wal_ctime_sec,
                ctime_nanos: self.wal_ctime_nanos,
            },
            wal_untrusted: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FingerprintResult {
    Ok(DatasetFingerprint),
    Skipped(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DatasetDiffIssue {
    pub kind: String,
    pub table: String,
    pub field: Option<String>,
    pub before: usize,
    pub after: usize,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DatasetDiffReport {
    pub before_label: String,
    pub after_label: String,
    pub format: String,
    pub passed: bool,
    pub skipped_reason: Option<String>,
    pub issues: Vec<DatasetDiffIssue>,
}

pub(crate) struct ParsedTables {
    pub tables: BTreeMap<String, TableFingerprint>,
    pub truncated_scan: bool,
}

pub fn is_ignored_config_json(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| {
            IGNORED_CONFIG_JSONS
                .iter()
                .any(|ignored| ignored.eq_ignore_ascii_case(name))
        })
}

fn is_sqlite_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("sqlite")
                || ext.eq_ignore_ascii_case("sqlite3")
                || ext.eq_ignore_ascii_case("db")
        })
}

pub(crate) fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

fn mtime_parts(meta: &fs::Metadata) -> (i64, u32) {
    let Ok(modified) = meta.modified() else {
        return (0, 0);
    };
    match modified.duration_since(UNIX_EPOCH) {
        Ok(d) => (
            i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
            d.subsec_nanos(),
        ),
        Err(err) => {
            let d = err.duration();
            let secs = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
            (-secs, d.subsec_nanos())
        }
    }
}

fn inode_and_ctime(meta: &fs::Metadata) -> (u64, i64, u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (
            meta.ino(),
            meta.ctime(),
            u32::try_from(meta.ctime_nsec()).unwrap_or(0),
        )
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        (0, 0, 0)
    }
}

fn file_meta_signature(meta: &fs::Metadata) -> FileMetaSignature {
    let (mtime_sec, mtime_nanos) = mtime_parts(meta);
    let (inode, ctime_sec, ctime_nanos) = inode_and_ctime(meta);
    FileMetaSignature {
        size: meta.len(),
        mtime_sec,
        mtime_nanos,
        inode,
        ctime_sec,
        ctime_nanos,
    }
}

pub fn has_non_regular_sqlite_sidecar(path: &Path) -> bool {
    if !is_sqlite_ext(path) {
        return false;
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = sidecar_path(path, suffix);
        match fs::symlink_metadata(&sidecar) {
            Ok(meta) if !meta.file_type().is_file() => return true,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return true,
        }
    }
    false
}

pub fn stat_signature(path: &Path) -> Option<StatSignature> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let file = file_meta_signature(&meta);
    let wal_untrusted = has_non_regular_sqlite_sidecar(path);
    let wal = if is_sqlite_ext(path) && !wal_untrusted {
        let wal_path = sidecar_path(path, "-wal");
        match fs::symlink_metadata(&wal_path) {
            Ok(wm) if wm.file_type().is_file() => file_meta_signature(&wm),
            _ => FileMetaSignature::default(),
        }
    } else {
        FileMetaSignature::default()
    };
    Some(StatSignature {
        file,
        wal,
        wal_untrusted,
    })
}

fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|_| "unreadable_file".to_owned())?;
    let limit = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|_| "unreadable_file".to_owned())?;
    if buf.len() > max_bytes {
        return Err("file_too_large".to_owned());
    }
    Ok(buf)
}

pub(crate) fn sanitize_label(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut truncated = false;
    for (count, ch) in raw.chars().enumerate() {
        let clean = if ch.is_control() { ' ' } else { ch };
        if count >= max_chars {
            truncated = true;
            break;
        }
        out.push(clean);
    }
    let trimmed = out.trim();
    if truncated {
        format!("{trimmed}...")
    } else if trimmed.is_empty() {
        "<unnamed>".to_owned()
    } else {
        trimmed.to_owned()
    }
}

pub fn fingerprint_file(
    path: &Path,
    cfg: &DatasetWatchConfig,
    allow_config_json: bool,
    allow_small_json: bool,
) -> FingerprintResult {
    let Some(format) = DatasetFormat::from_path(path, &cfg.extensions) else {
        return FingerprintResult::Skipped("unsupported_format".into());
    };
    if format == DatasetFormat::Json && !allow_config_json && is_ignored_config_json(path) {
        return FingerprintResult::Skipped("ignored_config_json".into());
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return FingerprintResult::Skipped("unreadable_file".into());
    };
    if meta.file_type().is_symlink() {
        return FingerprintResult::Skipped("symlink_skipped".into());
    }
    if !meta.file_type().is_file() {
        return FingerprintResult::Skipped("not_a_file".into());
    }
    if meta.len() > cfg.max_file_bytes as u64 {
        return FingerprintResult::Skipped("file_too_large".into());
    }
    let Some(sig) = stat_signature(path) else {
        return FingerprintResult::Skipped("unreadable_file".into());
    };
    if format == DatasetFormat::Sqlite && sig.wal_untrusted {
        return FingerprintResult::Skipped("sidecar_not_a_file".into());
    }
    let parsed = match format {
        DatasetFormat::Sqlite => sqlite::parse_sqlite(path, cfg.max_rows_per_file),
        DatasetFormat::Csv => read_bounded(path, cfg.max_file_bytes)
            .and_then(|b| text::parse_delimited(&b, b',', cfg.max_rows_per_file)),
        DatasetFormat::Tsv => read_bounded(path, cfg.max_file_bytes)
            .and_then(|b| text::parse_delimited(&b, b'\t', cfg.max_rows_per_file)),
        DatasetFormat::Jsonl => read_bounded(path, cfg.max_file_bytes)
            .and_then(|b| text::parse_jsonl(&b, cfg.max_rows_per_file)),
        DatasetFormat::Json => read_bounded(path, cfg.max_file_bytes)
            .and_then(|b| text::parse_json(&b, cfg.max_rows_per_file, allow_small_json)),
        DatasetFormat::Xlsx => read_bounded(path, cfg.max_file_bytes)
            .and_then(|b| xlsx::parse_xlsx(&b, cfg.max_rows_per_file)),
    };
    match parsed {
        Ok(p) => FingerprintResult::Ok(DatasetFingerprint {
            format,
            file_size: sig.file.size,
            mtime_sec: sig.file.mtime_sec,
            mtime_nanos: sig.file.mtime_nanos,
            inode: sig.file.inode,
            ctime_sec: sig.file.ctime_sec,
            ctime_nanos: sig.file.ctime_nanos,
            wal_size: sig.wal.size,
            wal_mtime_sec: sig.wal.mtime_sec,
            wal_mtime_nanos: sig.wal.mtime_nanos,
            wal_inode: sig.wal.inode,
            wal_ctime_sec: sig.wal.ctime_sec,
            wal_ctime_nanos: sig.wal.ctime_nanos,
            tables: p.tables,
            truncated_scan: p.truncated_scan,
        }),
        Err(reason) => FingerprintResult::Skipped(reason),
    }
}

fn compare_columns(
    safe_table: &str,
    b_table: &TableFingerprint,
    a_table: &TableFingerprint,
    scan_truncated: bool,
    after_truncated: bool,
    cfg: &DatasetWatchConfig,
    issues: &mut Vec<DatasetDiffIssue>,
) {
    for (col_name, b_stat) in &b_table.columns {
        let safe_col = sanitize_label(col_name, MAX_LABEL_CHARS);
        let Some(a_stat) = a_table.columns.get(col_name) else {
            issues.push(DatasetDiffIssue {
                kind: "dataset_field_dropped".into(),
                table: safe_table.to_owned(),
                field: Some(safe_col.clone()),
                before: b_stat.non_empty,
                after: 0,
                detail: format!(
                    "column '{}' dropped from '{}' (had {} non-empty values)",
                    safe_col, safe_table, b_stat.non_empty
                ),
            });
            continue;
        };
        if scan_truncated {
            if !after_truncated && b_stat.non_empty > 0 && a_stat.non_empty == 0 {
                issues.push(DatasetDiffIssue {
                    kind: "dataset_field_emptied".into(),
                    table: safe_table.to_owned(),
                    field: Some(safe_col.clone()),
                    before: b_stat.non_empty,
                    after: 0,
                    detail: format!(
                        "column '{}' in '{}' non-empty values {} -> 0",
                        safe_col, safe_table, b_stat.non_empty
                    ),
                });
            }
            continue;
        }
        let mut emitted_emptied = false;
        if b_stat.non_empty > 0 && a_stat.non_empty < b_stat.non_empty {
            let ne_drop = b_stat.non_empty - a_stat.non_empty;
            let became_empty = a_stat.non_empty == 0;
            let same_or_more_rows = a_table.rows >= b_table.rows;
            if became_empty || (same_or_more_rows && ne_drop >= cfg.non_empty_drop_min) {
                issues.push(DatasetDiffIssue {
                    kind: "dataset_field_emptied".into(),
                    table: safe_table.to_owned(),
                    field: Some(safe_col.clone()),
                    before: b_stat.non_empty,
                    after: a_stat.non_empty,
                    detail: format!(
                        "column '{}' in '{}' non-empty values {} -> {}",
                        safe_col, safe_table, b_stat.non_empty, a_stat.non_empty
                    ),
                });
                emitted_emptied = true;
            }
        }
        if !emitted_emptied && a_stat.total_chars < b_stat.total_chars && b_stat.total_chars > 0 {
            let drop_chars = b_stat.total_chars - a_stat.total_chars;
            let pct_ok = (drop_chars as u128) * 100
                >= (b_stat.total_chars as u128) * (cfg.field_shrink_min_percent as u128);
            let beyond_row_drop = if a_table.rows >= b_table.rows {
                true
            } else if b_table.rows > 0 {
                (a_stat.total_chars as u128) * (b_table.rows as u128)
                    < (b_stat.total_chars as u128) * (a_table.rows as u128)
            } else {
                false
            };
            if drop_chars >= cfg.field_shrink_min_chars && pct_ok && beyond_row_drop {
                issues.push(DatasetDiffIssue {
                    kind: "dataset_field_shrunk".into(),
                    table: safe_table.to_owned(),
                    field: Some(safe_col.clone()),
                    before: b_stat.total_chars,
                    after: a_stat.total_chars,
                    detail: format!(
                        "column '{}' in '{}' total chars {} -> {} (-{})",
                        safe_col, safe_table, b_stat.total_chars, a_stat.total_chars, drop_chars
                    ),
                });
            }
        }
    }
}

/// Compare two dataset fingerprints for structural data loss.
///
/// Truncation safety:
/// - `dataset_field_dropped` is always checked.
/// - `dataset_table_dropped` and `dataset_row_loss` are checked whenever `!after.truncated_scan`
///   (so capped table scans never emit false drops when a table shifts past the cap, and a
///   strictly smaller non-truncated `after` count guarantees real row loss).
/// - When `before.truncated_scan && !after.truncated_scan`, `dataset_field_emptied` is still
///   emitted if a previously non-empty column becomes completely empty (`0`).
/// - Other per-column `non_empty` and `total_chars` comparisons require both scans to be complete
///   (`!before.truncated_scan && !after.truncated_scan`) so truncated row sampling never causes
///   false positives.
pub fn compare_fingerprints(
    before: &DatasetFingerprint,
    after: &DatasetFingerprint,
    cfg: &DatasetWatchConfig,
) -> Vec<DatasetDiffIssue> {
    let mut issues = Vec::new();
    let scan_truncated = before.truncated_scan || after.truncated_scan;
    for (table_name, b_table) in &before.tables {
        let safe_table = sanitize_label(table_name, MAX_LABEL_CHARS);
        let Some(a_table) = after.tables.get(table_name) else {
            if !after.truncated_scan {
                issues.push(DatasetDiffIssue {
                    kind: "dataset_table_dropped".into(),
                    table: safe_table.clone(),
                    field: None,
                    before: b_table.rows,
                    after: 0,
                    detail: format!(
                        "table/sheet '{}' dropped (was {} rows)",
                        safe_table, b_table.rows
                    ),
                });
            }
            continue;
        };
        if !after.truncated_scan && a_table.rows < b_table.rows {
            let drop = b_table.rows - a_table.rows;
            let pct_ok = cfg.min_row_drop_percent == 0
                || (drop as u128) * 100
                    >= (b_table.rows as u128) * (cfg.min_row_drop_percent as u128);
            if drop >= cfg.min_row_drop && pct_ok {
                issues.push(DatasetDiffIssue {
                    kind: "dataset_row_loss".into(),
                    table: safe_table.clone(),
                    field: None,
                    before: b_table.rows,
                    after: a_table.rows,
                    detail: format!(
                        "table '{}' rows {} -> {} (-{})",
                        safe_table, b_table.rows, a_table.rows, drop
                    ),
                });
            }
        }
        compare_columns(
            &safe_table,
            b_table,
            a_table,
            scan_truncated,
            after.truncated_scan,
            cfg,
            &mut issues,
        );
    }
    issues
}

#[cfg(test)]
pub(crate) fn fuzz_parse_bytes(format: DatasetFormat, bytes: &[u8]) {
    const MAX_FUZZ_ROWS: usize = 512;
    match format {
        DatasetFormat::Csv => {
            let _ = text::parse_delimited(bytes, b',', MAX_FUZZ_ROWS);
        }
        DatasetFormat::Tsv => {
            let _ = text::parse_delimited(bytes, b'\t', MAX_FUZZ_ROWS);
        }
        DatasetFormat::Json => {
            let _ = text::parse_json(bytes, MAX_FUZZ_ROWS, true);
        }
        DatasetFormat::Jsonl => {
            let _ = text::parse_jsonl(bytes, MAX_FUZZ_ROWS);
        }
        DatasetFormat::Xlsx => {
            let _ = xlsx::parse_xlsx(bytes, MAX_FUZZ_ROWS);
            let _ = zip::parse_zip_directory(bytes);
            if let Ok(text) = std::str::from_utf8(bytes) {
                let _ = xml::decode_xml_entities(text);
                let mut pos = 0usize;
                let mut steps = 0usize;
                while steps < 512 && xml::next_xml_token(text, &mut pos).is_some() {
                    steps += 1;
                }
            }
        }
        DatasetFormat::Sqlite => {}
    }
}
