use super::{sidecar_path, FieldStat, ParsedTables, TableFingerprint};
use crate::{ledger::private_options, runner};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const SQLITE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_SQLITE_STDOUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_SQLITE_TABLES: usize = 64;
const MAX_SQLITE_COLUMNS: usize = 128;
const MAX_SQL_QUERY_BYTES: usize = 64 * 1024;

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

fn sidecar_present(path: &Path, suffix: &str) -> bool {
    !matches!(
        fs::symlink_metadata(sidecar_path(path, suffix)),
        Err(e) if e.kind() == io::ErrorKind::NotFound
    )
}

fn is_wal_without_sidecars(path: &Path) -> bool {
    if sidecar_present(path, "-wal")
        || sidecar_present(path, "-shm")
        || sidecar_present(path, "-journal")
    {
        return false;
    }
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 20];
    let mut read = 0usize;
    while read < buf.len() {
        match file.read(&mut buf[read..]) {
            Ok(0) => return false,
            Ok(n) => read += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    &buf[..16] == SQLITE_MAGIC && buf[18] == 2 && buf[19] == 2
}

fn sqlite_immutable_uri(path: &Path) -> Option<String> {
    let abs = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let raw = abs.to_str()?;
    let normalized = if cfg!(windows) {
        raw.strip_prefix(r"\\?\").unwrap_or(raw).replace('\\', "/")
    } else {
        raw.to_owned()
    };
    let mut encoded = String::with_capacity(normalized.len() + 32);
    encoded.push_str("file://");
    if !normalized.starts_with('/') {
        encoded.push('/');
    }
    let bytes = normalized.as_bytes();
    let keep_drive_colon =
        cfg!(windows) && bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/')
            || (keep_drive_colon && idx == 1)
        {
            encoded.push(byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut encoded, "%{byte:02X}");
        }
    }
    encoded.push_str("?mode=ro&immutable=1");
    Some(encoded)
}

fn sqlite_db_arg(db_path: &Path) -> String {
    if is_wal_without_sidecars(db_path) {
        if let Some(uri) = sqlite_immutable_uri(db_path) {
            return uri;
        }
    }
    let resolved =
        if db_path.is_relative() && db_path.as_os_str().as_encoded_bytes().starts_with(b"-") {
            Path::new(".").join(db_path)
        } else {
            db_path.to_owned()
        };
    resolved.to_string_lossy().into_owned()
}

pub(super) struct TempDatasetFile {
    path: PathBuf,
}

impl TempDatasetFile {
    pub(super) fn write_bytes(ext: Option<&str>, bytes: &[u8]) -> io::Result<Self> {
        let suffix = ext
            .filter(|e| !e.is_empty() && e.chars().all(|c| c.is_ascii_alphanumeric()))
            .map(|e| format!(".{e}"))
            .unwrap_or_default();
        let path = std::env::temp_dir().join(format!(
            "chain-home-ds-{:032x}{suffix}",
            rand::random::<u128>()
        ));
        let mut file = private_options().create_new(true).open(&path)?;
        let guard = Self { path };
        file.write_all(bytes)?;
        file.flush()?;
        Ok(guard)
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDatasetFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_file(sidecar_path(&self.path, "-wal"));
        let _ = fs::remove_file(sidecar_path(&self.path, "-shm"));
        let _ = fs::remove_file(sidecar_path(&self.path, "-journal"));
    }
}

fn has_sqlite_magic(path: &Path) -> Result<bool, String> {
    let mut file = File::open(path).map_err(|_| "unreadable_file".to_owned())?;
    let mut buf = [0u8; 16];
    let mut read = 0usize;
    while read < buf.len() {
        match file.read(&mut buf[read..]) {
            Ok(0) => return Ok(false),
            Ok(n) => read += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("unreadable_file".to_owned()),
        }
    }
    Ok(&buf == SQLITE_MAGIC)
}

fn quote_ident(name: &str) -> Option<String> {
    if name.contains('\0') {
        return None;
    }
    Some(format!("\"{}\"", name.replace('"', "\"\"")))
}

fn is_virtual_table_sql(sql: &str) -> bool {
    let mut tokens = sql.split_whitespace();
    matches!(
        (tokens.next(), tokens.next(), tokens.next()),
        (Some(a), Some(b), Some(c))
            if a.eq_ignore_ascii_case("create")
                && b.eq_ignore_ascii_case("virtual")
                && c.eq_ignore_ascii_case("table")
    )
}

fn is_timeout_pragma_result(rows: &[Value]) -> bool {
    rows.len() == 1
        && rows[0]
            .as_object()
            .is_some_and(|obj| obj.len() == 1 && obj.contains_key("timeout"))
}

fn parse_sqlite_json_stream(bytes: &[u8]) -> Result<Vec<Value>, String> {
    let trimmed = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[][..], |start| &bytes[start..]);
    if trimmed.is_empty() {
        return Ok(vec![]);
    }
    let mut iter = serde_json::Deserializer::from_slice(trimmed).into_iter::<Vec<Value>>();
    let first = match iter.next() {
        Some(Ok(rows)) => rows,
        Some(Err(_)) => return Err("sqlite3_parse_error".to_owned()),
        None => return Ok(vec![]),
    };
    if is_timeout_pragma_result(&first) {
        return match iter.next() {
            Some(Ok(rows)) => Ok(rows),
            Some(Err(_)) => Err("sqlite3_parse_error".to_owned()),
            None => Ok(vec![]),
        };
    }
    Ok(first)
}

pub(super) fn run_sqlite_query(
    bin: &Path,
    db_path: &Path,
    sql: &str,
) -> Result<Vec<Value>, String> {
    let mut cmd = Command::new(bin);
    runner::process_group(&mut cmd);
    cmd.arg("-readonly")
        .arg("-json")
        .arg("--")
        .arg(sqlite_db_arg(db_path))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let child = cmd.spawn().map_err(|_| "sqlite3_spawn_failed".to_owned())?;
    let mut guard = ChildGuard::new(child);

    let Some(mut stdin) = guard.0.as_mut().and_then(|c| c.stdin.take()) else {
        return Err("sqlite3_spawn_failed".to_owned());
    };
    let Some(stdout) = guard.0.as_mut().and_then(|c| c.stdout.take()) else {
        return Err("sqlite3_spawn_failed".to_owned());
    };
    let deadline = Instant::now() + SQLITE_TIMEOUT;
    let script = format!("PRAGMA query_only = ON;\nPRAGMA busy_timeout = 1000;\n{sql}\n");
    let (wtx, wrx) = mpsc::channel();
    thread::spawn(move || {
        let res = stdin
            .write_all(script.as_bytes())
            .and_then(|()| stdin.flush());
        drop(stdin);
        let _ = wtx.send(res);
    });
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let res = stdout
            .take((MAX_SQLITE_STDOUT_BYTES as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map(|_| buf);
        let _ = tx.send(res);
    });

    let raw = match rx.recv_timeout(SQLITE_TIMEOUT) {
        Ok(Ok(buf)) if buf.len() <= MAX_SQLITE_STDOUT_BYTES => buf,
        Ok(Ok(_)) => return Err("sqlite3_output_too_large".to_owned()),
        Ok(Err(_)) => return Err("sqlite3_read_failed".to_owned()),
        Err(_) => return Err("sqlite3_timeout".to_owned()),
    };

    let remaining = deadline.saturating_duration_since(Instant::now());
    let write_res = wrx.recv_timeout(remaining);
    let Some(mut child) = guard.take() else {
        return Err("sqlite3_wait_failed".to_owned());
    };
    let status = child.wait().map_err(|_| "sqlite3_wait_failed".to_owned())?;
    if !status.success() {
        return Err("sqlite3_query_failed".to_owned());
    }
    match write_res {
        Ok(Ok(())) => (),
        Ok(Err(_)) => return Err("sqlite3_write_failed".to_owned()),
        Err(_) => return Err("sqlite3_timeout".to_owned()),
    }
    parse_sqlite_json_stream(&raw)
}

fn value_as_usize(val: Option<&Value>) -> usize {
    val.and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0)
}

fn inspect_table(
    bin: &Path,
    db_path: &Path,
    table_name: &str,
) -> Result<(TableFingerprint, bool), String> {
    let Some(q_table) = quote_ident(table_name) else {
        return Err("invalid_table_name".to_owned());
    };
    let pragma_sql = format!("PRAGMA table_info({q_table});");
    let col_rows = run_sqlite_query(bin, db_path, &pragma_sql)?;
    let mut truncated = col_rows.len() > MAX_SQLITE_COLUMNS;
    let mut col_names = Vec::new();
    for row in col_rows.iter().take(MAX_SQLITE_COLUMNS) {
        if let Some(name) = row.get("name").and_then(Value::as_str) {
            if quote_ident(name).is_some() {
                col_names.push(name.to_owned());
            }
        }
    }

    let mut sql = String::from("SELECT COUNT(*) AS \"__ch_rows__\"");
    let mut included = Vec::new();
    for (idx, col) in col_names.iter().enumerate() {
        let Some(q_col) = quote_ident(col) else {
            continue;
        };
        let frag = format!(
            ", COALESCE(SUM(CASE WHEN {q_col} IS NOT NULL AND TRIM(CAST({q_col} AS TEXT)) != '' THEN 1 ELSE 0 END), 0) AS \"ne_{idx}\", COALESCE(SUM(CASE WHEN {q_col} IS NOT NULL THEN LENGTH(CAST({q_col} AS TEXT)) ELSE 0 END), 0) AS \"len_{idx}\""
        );
        if sql.len() + frag.len() + q_table.len() + 16 > MAX_SQL_QUERY_BYTES {
            truncated = true;
            break;
        }
        sql.push_str(&frag);
        included.push((idx, col.clone()));
    }
    sql.push_str(" FROM ");
    sql.push_str(&q_table);
    sql.push(';');

    let agg_rows = run_sqlite_query(bin, db_path, &sql)?;
    let Some(row) = agg_rows.first() else {
        return Ok((TableFingerprint::default(), truncated));
    };
    let rows = value_as_usize(row.get("__ch_rows__"));
    let mut columns = BTreeMap::new();
    for (idx, name) in included {
        let ne_key = format!("ne_{idx}");
        let len_key = format!("len_{idx}");
        columns.insert(
            name,
            FieldStat {
                non_empty: value_as_usize(row.get(&ne_key)),
                total_chars: value_as_usize(row.get(&len_key)),
            },
        );
    }
    Ok((TableFingerprint { rows, columns }, truncated))
}

pub(super) fn parse_sqlite(path: &Path, _max_rows: usize) -> Result<ParsedTables, String> {
    if !has_sqlite_magic(path)? {
        return Err("not_sqlite".to_owned());
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Some(bin) = runner::executable("sqlite3", dir) else {
        return Err("sqlite3_unavailable".to_owned());
    };
    let limit = MAX_SQLITE_TABLES + 1;
    let list_sql = format!(
        "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT {limit};"
    );
    let rows = run_sqlite_query(&bin, path, &list_sql)?;
    let mut truncated_scan = rows.len() > MAX_SQLITE_TABLES;
    let mut tables = BTreeMap::new();
    for row in rows.into_iter().take(MAX_SQLITE_TABLES) {
        let Some(name) = row.get("name").and_then(Value::as_str) else {
            continue;
        };
        if let Some(create_sql) = row.get("sql").and_then(Value::as_str) {
            if is_virtual_table_sql(create_sql) {
                continue;
            }
        }
        let (fp, col_truncated) = inspect_table(&bin, path, name)?;
        truncated_scan |= col_truncated;
        tables.insert(name.to_owned(), fp);
    }
    Ok(ParsedTables {
        tables,
        truncated_scan,
    })
}
