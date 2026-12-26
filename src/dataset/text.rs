use super::{FieldStat, ParsedTables, TableFingerprint};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const MAX_COLUMNS: usize = 1024;
const MAX_JSON_TABLES: usize = 64;

fn strip_bom_utf8(bytes: &[u8]) -> Result<&str, String> {
    let trimmed = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    std::str::from_utf8(trimmed).map_err(|_| "invalid_utf8".to_owned())
}

fn read_quoted_field(bytes: &[u8], pos: &mut usize, delimiter: u8) -> Result<String, String> {
    *pos += 1; // skip opening quote
    let mut out = Vec::new();
    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b == b'"' {
            if *pos + 1 < bytes.len() && bytes[*pos + 1] == b'"' {
                out.push(b'"');
                *pos += 2;
                continue;
            }
            *pos += 1;
            if *pos < bytes.len() {
                let next = bytes[*pos];
                if next != delimiter && next != b'\r' && next != b'\n' {
                    return Err("malformed_csv".to_owned());
                }
            }
            return String::from_utf8(out).map_err(|_| "invalid_utf8".to_owned());
        }
        out.push(b);
        *pos += 1;
    }
    Err("unclosed_quote".to_owned())
}

fn read_csv_record(
    bytes: &[u8],
    pos: &mut usize,
    delimiter: u8,
) -> Result<Option<Vec<String>>, String> {
    if *pos >= bytes.len() {
        return Ok(None);
    }
    let mut fields = Vec::new();
    loop {
        if fields.len() >= MAX_COLUMNS {
            return Err("too_many_columns".to_owned());
        }
        let field = if *pos < bytes.len() && bytes[*pos] == b'"' {
            read_quoted_field(bytes, pos, delimiter)?
        } else {
            let start = *pos;
            while *pos < bytes.len() {
                let b = bytes[*pos];
                if b == delimiter || b == b'\r' || b == b'\n' {
                    break;
                }
                *pos += 1;
            }
            std::str::from_utf8(&bytes[start..*pos])
                .map_err(|_| "invalid_utf8".to_owned())?
                .to_owned()
        };
        fields.push(field);
        if *pos >= bytes.len() {
            break;
        }
        let b = bytes[*pos];
        if b == delimiter {
            *pos += 1;
            if *pos >= bytes.len() {
                if fields.len() >= MAX_COLUMNS {
                    return Err("too_many_columns".to_owned());
                }
                fields.push(String::new());
                break;
            }
            continue;
        }
        if b == b'\r' {
            *pos += 1;
            if *pos < bytes.len() && bytes[*pos] == b'\n' {
                *pos += 1;
            }
            break;
        }
        if b == b'\n' {
            *pos += 1;
            break;
        }
    }
    Ok(Some(fields))
}

pub(super) fn unique_headers(raw: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut headers = Vec::with_capacity(raw.len());
    for (idx, cell) in raw.into_iter().enumerate() {
        let base = cell.trim();
        let stem = if base.is_empty() {
            format!("col_{idx}")
        } else {
            base.to_owned()
        };
        if seen.insert(stem.clone()) {
            headers.push(stem);
            continue;
        }
        let mut suffix = 2usize;
        loop {
            let candidate = format!("{stem}_{suffix}");
            if seen.insert(candidate.clone()) {
                headers.push(candidate);
                break;
            }
            suffix += 1;
        }
    }
    headers
}

fn record_cell(stat: &mut FieldStat, value: &str) {
    if !value.trim().is_empty() {
        stat.non_empty += 1;
    }
    stat.total_chars += value.chars().count();
}

pub(super) fn parse_delimited(
    bytes: &[u8],
    delimiter: u8,
    max_rows: usize,
) -> Result<ParsedTables, String> {
    let text = strip_bom_utf8(bytes)?;
    let raw = text.as_bytes();
    let mut pos = 0usize;
    let mut table = TableFingerprint::default();
    let mut tables = BTreeMap::new();
    let Some(header_row) = read_csv_record(raw, &mut pos, delimiter)? else {
        tables.insert("data".to_owned(), table);
        return Ok(ParsedTables {
            tables,
            truncated_scan: false,
        });
    };
    let mut headers = unique_headers(header_row);
    for h in &headers {
        table.columns.entry(h.clone()).or_default();
    }
    let mut truncated_scan = false;
    while let Some(fields) = read_csv_record(raw, &mut pos, delimiter)? {
        if fields.len() == 1 && fields[0].is_empty() && headers.len() > 1 {
            continue;
        }
        if table.rows >= max_rows {
            truncated_scan = true;
            break;
        }
        table.rows += 1;
        for (idx, val) in fields.iter().enumerate() {
            if idx >= MAX_COLUMNS {
                break;
            }
            if idx >= headers.len() {
                let mut name = format!("col_{idx}");
                let mut n = 2usize;
                while table.columns.contains_key(&name) {
                    name = format!("col_{idx}_{n}");
                    n += 1;
                }
                headers.push(name);
            }
            let stat = table.columns.entry(headers[idx].clone()).or_default();
            record_cell(stat, val);
        }
    }
    tables.insert("data".to_owned(), table);
    Ok(ParsedTables {
        tables,
        truncated_scan,
    })
}

fn value_to_stat(value: &Value) -> (usize, usize) {
    match value {
        Value::Null => (0, 0),
        Value::String(s) => (usize::from(!s.trim().is_empty()), s.chars().count()),
        Value::Bool(b) => (1, if *b { 4 } else { 5 }),
        Value::Number(n) => (1, n.to_string().chars().count()),
        Value::Array(_) | Value::Object(_) => {
            let len = serde_json::to_string(value)
                .map(|s| s.chars().count())
                .unwrap_or(0);
            (1, len)
        }
    }
}

fn accumulate_json_item(table: &mut TableFingerprint, item: &Value) {
    table.rows += 1;
    match item {
        Value::Object(map) => {
            for (k, v) in map {
                if table.columns.len() >= MAX_COLUMNS && !table.columns.contains_key(k) {
                    continue;
                }
                let (ne, chars) = value_to_stat(v);
                let stat = table.columns.entry(k.clone()).or_default();
                stat.non_empty += ne;
                stat.total_chars += chars;
            }
        }
        other => {
            let (ne, chars) = value_to_stat(other);
            let stat = table.columns.entry("$value".to_owned()).or_default();
            stat.non_empty += ne;
            stat.total_chars += chars;
        }
    }
}

fn parse_json_array(items: &[Value], max_rows: usize) -> (TableFingerprint, bool) {
    let mut table = TableFingerprint::default();
    let mut truncated = false;
    for item in items {
        if table.rows >= max_rows {
            truncated = true;
            break;
        }
        accumulate_json_item(&mut table, item);
    }
    (table, truncated)
}

pub(super) fn parse_jsonl(bytes: &[u8], max_rows: usize) -> Result<ParsedTables, String> {
    let text = strip_bom_utf8(bytes)?;
    let mut table = TableFingerprint::default();
    let mut truncated_scan = false;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if table.rows >= max_rows {
            truncated_scan = true;
            break;
        }
        let val: Value = serde_json::from_str(line).map_err(|_| "invalid_jsonl".to_owned())?;
        accumulate_json_item(&mut table, &val);
    }
    let mut tables = BTreeMap::new();
    tables.insert("data".to_owned(), table);
    Ok(ParsedTables {
        tables,
        truncated_scan,
    })
}

pub(super) fn parse_json(
    bytes: &[u8],
    max_rows: usize,
    allow_small_json: bool,
) -> Result<ParsedTables, String> {
    let text = strip_bom_utf8(bytes)?;
    let val: Value = serde_json::from_str(text).map_err(|_| "invalid_json".to_owned())?;
    let mut tables = BTreeMap::new();
    let mut truncated_scan = false;
    match val {
        Value::Array(items) => {
            let (table, trunc) = parse_json_array(&items, max_rows);
            tables.insert("data".to_owned(), table);
            truncated_scan = trunc;
        }
        Value::Object(map) => {
            let min_array_len = if allow_small_json { 0 } else { 2 };
            for (k, v) in &map {
                if let Some(arr) = v.as_array().filter(|a| a.len() >= min_array_len) {
                    if tables.len() >= MAX_JSON_TABLES {
                        truncated_scan = true;
                        break;
                    }
                    let (table, trunc) = parse_json_array(arr, max_rows);
                    tables.insert(k.clone(), table);
                    truncated_scan |= trunc;
                }
            }
            if tables.is_empty() {
                let obj_vals: Vec<&Value> = map.values().filter(|v| v.is_object()).collect();
                if obj_vals.len() >= 5
                    || (allow_small_json && !map.is_empty() && obj_vals.len() == map.len())
                {
                    let mut table = TableFingerprint::default();
                    for item in obj_vals {
                        if table.rows >= max_rows {
                            truncated_scan = true;
                            break;
                        }
                        accumulate_json_item(&mut table, item);
                    }
                    tables.insert("data".to_owned(), table);
                } else if allow_small_json {
                    let mut table = TableFingerprint::default();
                    if !map.is_empty() {
                        accumulate_json_item(&mut table, &Value::Object(map));
                    }
                    tables.insert("data".to_owned(), table);
                } else {
                    return Err("not_tabular_json".to_owned());
                }
            }
        }
        _ => return Err("not_tabular_json".to_owned()),
    }
    Ok(ParsedTables {
        tables,
        truncated_scan,
    })
}
