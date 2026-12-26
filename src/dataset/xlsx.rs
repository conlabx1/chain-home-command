use super::{
    text::unique_headers,
    xml::{decode_xml_entities, next_xml_token, xml_attr, XmlToken},
    zip::{parse_zip_directory, read_zip_entry, ZipEntry},
    ParsedTables, TableFingerprint,
};
use std::collections::BTreeMap;

const MAX_COLUMNS: usize = 1024;
const MAX_SHEETS: usize = 64;
const MAX_SHARED_STRINGS: usize = 500_000;
const MAX_WORKBOOK_BYTES: usize = 64 * 1024 * 1024;

enum ColRef {
    Index(usize),
    OutOfRange,
    Missing,
}

fn parse_shared_strings(xml: &str) -> Vec<String> {
    let mut strings = Vec::new();
    let mut pos = 0usize;
    let mut in_si = false;
    let mut rph_depth = 0usize;
    let mut in_t = false;
    let mut current = String::new();
    while let Some(tok) = next_xml_token(xml, &mut pos) {
        match tok {
            XmlToken::Start {
                name: "si",
                self_closing,
                ..
            } => {
                current.clear();
                if self_closing {
                    if strings.len() < MAX_SHARED_STRINGS {
                        strings.push(String::new());
                    }
                } else {
                    in_si = true;
                }
            }
            XmlToken::Start {
                name: "rPh",
                self_closing: false,
                ..
            } if in_si => rph_depth += 1,
            XmlToken::End("rPh") => rph_depth = rph_depth.saturating_sub(1),
            XmlToken::Start {
                name: "t",
                self_closing: false,
                ..
            } if in_si && rph_depth == 0 => in_t = true,
            XmlToken::Text(t) if in_t => current.push_str(&decode_xml_entities(t)),
            XmlToken::End("t") => in_t = false,
            XmlToken::End("si") if in_si => {
                in_si = false;
                in_t = false;
                rph_depth = 0;
                if strings.len() < MAX_SHARED_STRINGS {
                    strings.push(std::mem::take(&mut current));
                }
            }
            _ => (),
        }
    }
    strings
}

fn normalize_xlsx_target(target: &str) -> String {
    let trimmed = target.trim().trim_start_matches('/');
    let mut parts = Vec::new();
    let base: Vec<&str> = if trimmed.starts_with("xl/") {
        vec![]
    } else {
        vec!["xl"]
    };
    for seg in base.into_iter().chain(trimmed.split('/')) {
        match seg {
            "" | "." => (),
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn resolve_sheets(
    entries: &BTreeMap<String, ZipEntry>,
    bytes: &[u8],
    cd_start: usize,
    remaining_budget: &mut usize,
) -> Result<Vec<(String, String)>, String> {
    let mut rels = BTreeMap::new();
    if let Some(entry) = entries.get("xl/_rels/workbook.xml.rels") {
        let xml = read_zip_entry(bytes, entry, cd_start, remaining_budget)?;
        let mut pos = 0usize;
        while let Some(tok) = next_xml_token(&xml, &mut pos) {
            if let XmlToken::Start {
                name: "Relationship",
                attrs,
                ..
            } = tok
            {
                if let (Some(id), Some(target)) = (xml_attr(attrs, "Id"), xml_attr(attrs, "Target"))
                {
                    rels.insert(id, normalize_xlsx_target(&target));
                }
            }
        }
    }
    let mut sheets = Vec::new();
    if let Some(entry) = entries.get("xl/workbook.xml") {
        let xml = read_zip_entry(bytes, entry, cd_start, remaining_budget)?;
        let mut pos = 0usize;
        while let Some(tok) = next_xml_token(&xml, &mut pos) {
            if let XmlToken::Start {
                name: "sheet",
                attrs,
                ..
            } = tok
            {
                if sheets.len() >= MAX_SHEETS {
                    break;
                }
                let name = xml_attr(attrs, "name").unwrap_or_default();
                let rid = xml_attr(attrs, "r:id").or_else(|| xml_attr(attrs, "id"));
                if let Some(target) = rid.and_then(|id| rels.get(&id).cloned()) {
                    let label = if name.is_empty() {
                        format!("sheet{}", sheets.len() + 1)
                    } else {
                        name
                    };
                    sheets.push((label, target));
                }
            }
        }
    }
    if sheets.is_empty() {
        for key in entries.keys() {
            if sheets.len() >= MAX_SHEETS {
                break;
            }
            if let Some(stem) = key
                .strip_prefix("xl/worksheets/")
                .and_then(|s| s.strip_suffix(".xml"))
            {
                if !stem.contains('/') {
                    sheets.push((stem.to_owned(), key.clone()));
                }
            }
        }
    }
    Ok(sheets)
}

fn col_ref_to_index(cell_ref: &str) -> ColRef {
    let mut acc = 0usize;
    let mut digits = 0usize;
    let mut overflow = false;
    for b in cell_ref.bytes() {
        if b.is_ascii_alphabetic() {
            digits += 1;
            let val = usize::from(b.to_ascii_uppercase() - b'A') + 1;
            match acc.checked_mul(26).and_then(|v| v.checked_add(val)) {
                Some(next) => acc = next,
                None => overflow = true,
            }
        } else {
            break;
        }
    }
    if digits == 0 {
        return ColRef::Missing;
    }
    if overflow {
        return ColRef::OutOfRange;
    }
    match acc.checked_sub(1) {
        Some(idx) if idx < MAX_COLUMNS => ColRef::Index(idx),
        _ => ColRef::OutOfRange,
    }
}

fn resolve_cell_col(attrs: &str, next_col: &mut usize) -> Option<usize> {
    let col_ref = xml_attr(attrs, "r")
        .map(|r| col_ref_to_index(&r))
        .unwrap_or(ColRef::Missing);
    match col_ref {
        ColRef::Index(idx) => {
            *next_col = idx.saturating_add(1);
            Some(idx)
        }
        ColRef::OutOfRange => None,
        ColRef::Missing => {
            let idx = *next_col;
            *next_col = next_col.saturating_add(1);
            (idx < MAX_COLUMNS).then_some(idx)
        }
    }
}

fn index_to_col_letter(mut idx: usize) -> String {
    let mut chars = Vec::new();
    loop {
        let rem = (idx % 26) as u8;
        chars.push((b'A' + rem) as char);
        if idx < 26 {
            break;
        }
        idx = idx / 26 - 1;
    }
    chars.into_iter().rev().collect()
}

fn commit_sheet_row(
    row_cells: &[(usize, String)],
    has_header: &mut bool,
    headers: &mut BTreeMap<usize, String>,
    table: &mut TableFingerprint,
    max_rows: usize,
) -> bool {
    if row_cells.iter().all(|(_, v)| v.trim().is_empty()) {
        return false;
    }
    if !*has_header {
        let max_col = row_cells.iter().map(|(c, _)| *c).max().unwrap_or(0);
        let mut raw = vec![String::new(); (max_col + 1).min(MAX_COLUMNS)];
        for (col, val) in row_cells {
            if *col < raw.len() {
                raw[*col] = val.clone();
            }
        }
        let filled: Vec<String> = raw
            .into_iter()
            .enumerate()
            .map(|(i, v)| {
                if v.trim().is_empty() {
                    index_to_col_letter(i)
                } else {
                    v
                }
            })
            .collect();
        for (idx, name) in unique_headers(filled).into_iter().enumerate() {
            table.columns.entry(name.clone()).or_default();
            headers.insert(idx, name);
        }
        *has_header = true;
        return false;
    }
    if table.rows >= max_rows {
        return true;
    }
    table.rows += 1;
    for (col, val) in row_cells {
        if *col >= MAX_COLUMNS {
            continue;
        }
        let col_name = headers.entry(*col).or_insert_with(|| {
            let base = index_to_col_letter(*col);
            let mut candidate = base.clone();
            let mut n = 2usize;
            while table.columns.contains_key(&candidate) {
                candidate = format!("{base}_{n}");
                n += 1;
            }
            candidate
        });
        let stat = table.columns.entry(col_name.clone()).or_default();
        if !val.trim().is_empty() {
            stat.non_empty += 1;
        }
        stat.total_chars += val.chars().count();
    }
    false
}

#[derive(Default)]
struct CellState {
    col: Option<usize>,
    kind: String,
    val: String,
    in_v: bool,
    in_is: bool,
    in_is_t: bool,
    rph_depth: usize,
}

impl CellState {
    fn reset(&mut self, col: Option<usize>, kind: String) {
        self.col = col;
        self.kind = kind;
        self.val.clear();
        self.in_v = false;
        self.in_is = false;
        self.in_is_t = false;
        self.rph_depth = 0;
    }

    fn finish(&mut self, shared_strings: &[String]) -> String {
        match self.kind.as_str() {
            "s" => self
                .val
                .trim()
                .parse::<usize>()
                .ok()
                .and_then(|i| shared_strings.get(i))
                .cloned()
                .unwrap_or_default(),
            "b" => match self.val.trim() {
                "1" => "TRUE".to_owned(),
                "0" => "FALSE".to_owned(),
                other => other.to_owned(),
            },
            _ => std::mem::take(&mut self.val),
        }
    }
}

fn parse_worksheet(
    xml: &str,
    shared_strings: &[String],
    max_rows: usize,
) -> (TableFingerprint, bool) {
    let mut table = TableFingerprint::default();
    let mut headers = BTreeMap::new();
    let mut has_header = false;
    let mut truncated = false;
    let mut pos = 0usize;
    let mut row_cells: Vec<(usize, String)> = Vec::new();
    let mut next_col = 0usize;
    let mut cell = CellState::default();

    while let Some(tok) = next_xml_token(xml, &mut pos) {
        match tok {
            XmlToken::Start { name: "row", .. } => {
                row_cells.clear();
                next_col = 0;
            }
            XmlToken::Start {
                name: "c",
                attrs,
                self_closing,
            } => {
                let col = resolve_cell_col(attrs, &mut next_col);
                let active_col = if self_closing { None } else { col };
                cell.reset(active_col, xml_attr(attrs, "t").unwrap_or_default());
                if self_closing {
                    if let Some(idx) = col {
                        row_cells.push((idx, String::new()));
                    }
                }
            }
            XmlToken::Start {
                name: "v",
                self_closing: false,
                ..
            } if cell.col.is_some() => cell.in_v = true,
            XmlToken::End("v") => cell.in_v = false,
            XmlToken::Start {
                name: "is",
                self_closing: false,
                ..
            } if cell.col.is_some() => cell.in_is = true,
            XmlToken::End("is") => {
                cell.in_is = false;
                cell.in_is_t = false;
                cell.rph_depth = 0;
            }
            XmlToken::Start {
                name: "rPh",
                self_closing: false,
                ..
            } if cell.col.is_some() && cell.in_is => cell.rph_depth += 1,
            XmlToken::End("rPh") => cell.rph_depth = cell.rph_depth.saturating_sub(1),
            XmlToken::Start {
                name: "t",
                self_closing: false,
                ..
            } if cell.col.is_some() && cell.in_is && cell.rph_depth == 0 => cell.in_is_t = true,
            XmlToken::End("t") => cell.in_is_t = false,
            XmlToken::Text(t) if cell.col.is_some() && (cell.in_v || cell.in_is_t) => {
                cell.val.push_str(&decode_xml_entities(t))
            }
            XmlToken::End("c") => {
                if let Some(col) = cell.col.take() {
                    row_cells.push((col, cell.finish(shared_strings)));
                }
            }
            XmlToken::End("row")
                if !row_cells.is_empty()
                    && commit_sheet_row(
                        &row_cells,
                        &mut has_header,
                        &mut headers,
                        &mut table,
                        max_rows,
                    ) =>
            {
                truncated = true;
                break;
            }
            _ => (),
        }
    }
    (table, truncated)
}

fn unique_sheet_key(tables: &BTreeMap<String, TableFingerprint>, sheet_name: &str) -> String {
    if !tables.contains_key(sheet_name) {
        return sheet_name.to_owned();
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{sheet_name} ({n})");
        if !tables.contains_key(&candidate) {
            return candidate;
        }
        n += 1;
    }
}

pub(super) fn parse_xlsx(bytes: &[u8], max_rows: usize) -> Result<ParsedTables, String> {
    let dir = parse_zip_directory(bytes)?;
    let mut remaining_budget = MAX_WORKBOOK_BYTES;
    let shared_strings = match dir.entries.get("xl/sharedStrings.xml") {
        Some(entry) => parse_shared_strings(&read_zip_entry(
            bytes,
            entry,
            dir.cd_start,
            &mut remaining_budget,
        )?),
        None => Vec::new(),
    };
    let sheets = resolve_sheets(&dir.entries, bytes, dir.cd_start, &mut remaining_budget)?;
    if sheets.is_empty() {
        return Err("xlsx_no_worksheets".to_owned());
    }
    let mut tables = BTreeMap::new();
    let mut truncated_scan = false;
    for (sheet_name, path) in sheets {
        let Some(entry) = dir.entries.get(&path) else {
            continue;
        };
        let xml = read_zip_entry(bytes, entry, dir.cd_start, &mut remaining_budget)?;
        let (table, trunc) = parse_worksheet(&xml, &shared_strings, max_rows);
        let key = unique_sheet_key(&tables, &sheet_name);
        tables.insert(key, table);
        truncated_scan |= trunc;
    }
    if tables.is_empty() {
        return Err("xlsx_no_worksheets".to_owned());
    }
    Ok(ParsedTables {
        tables,
        truncated_scan,
    })
}
