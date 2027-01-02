use super::*;
use crate::test_support::TempDir;
use serde_json::json;
use std::process::Command;
use DatasetWatchConfig as Config;

fn write(d: &TempDir, name: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
    let path = d.0.join(name);
    fs::write(&path, bytes).unwrap();
    path
}

fn parse(path: &Path, cfg: &Config, cli: bool) -> DatasetFingerprint {
    match fingerprint_file(path, cfg, cli, cli) {
        FingerprintResult::Ok(fp) => fp,
        FingerprintResult::Skipped(r) => panic!("{}: {r}", path.display()),
    }
}
fn fp(path: &Path) -> DatasetFingerprint {
    parse(path, &Config::default(), false)
}
fn skipped(path: &Path, reason: &str) {
    let got = fingerprint_file(path, &Config::default(), false, false);
    assert_eq!(got, FingerprintResult::Skipped(reason.into()), "{path:?}");
}
const ROWS: &str = "dataset_row_loss";
const DROPPED: &str = "dataset_field_dropped";
const EMPTIED: &str = "dataset_field_emptied";
const SHRUNK: &str = "dataset_field_shrunk";
const SHEET: &str = "dataset_table_dropped";
fn diff(before: &DatasetFingerprint, after: &DatasetFingerprint, expected: &[(&str, &str)]) {
    let issues = compare_fingerprints(before, after, &Config::default());
    for &(kind, label) in expected {
        assert!(
            issues
                .iter()
                .any(|i| i.kind == kind && i.field.as_deref().unwrap_or(&i.table) == label),
            "{kind} {label}: {issues:?}"
        );
    }
}

#[test]
fn text_formats_and_config_policy() {
    let d = TempDir::new();
    let long = "x".repeat(120);
    let csv=format!("\u{feff}id,이름,설명\r\n1,\"홍길동, \"\"의적\"\"\",\"첫 줄\n둘째 줄 {long}\"\r\n2,김철수,둘\r\n3,이영희,셋\r\n");
    let b = fp(&write(&d, "a.csv", csv));
    let after = "id,설명\n1,\"짧음\"\n2,\"짧음\"\n3,\"\"\n";
    let a = fp(&write(&d, "b.csv", after));
    assert_eq!(b.tables["data"].rows, 3);
    assert_eq!(b.tables["data"].columns["이름"].non_empty, 3);
    diff(&b, &a, &[(DROPPED, "이름"), (EMPTIED, "설명")]);
    let tsv = format!("k\tbody\n1\t{long}\n2\t{long}\n3\t{long}\n");
    let b = fp(&write(&d, "a.tsv", tsv));
    let a = fp(&write(&d, "b.tsv", "k\tbody\n1\tshort\n2\tshort\n"));
    diff(&b, &a, &[(ROWS, "data"), (SHRUNK, "body")]);
    let event = "{\"id\":1,\"msg\":\"alpha\"}\n";
    let b = fp(&write(
        &d,
        "a.jsonl",
        format!("{event}{{\"id\":2,\"msg\":\"beta\"}}\n"),
    ));
    let a = fp(&write(&d, "a.ndjson", event));
    diff(&b, &a, &[(ROWS, "data")]);
    let t = &fp(&write(&d, "trailing.csv", "h1,h2,h3\na,b,")).tables["data"];
    assert_eq!((t.rows, t.columns.len()), (1, 3));
    for (name, count) in [("h1", 1), ("h2", 1), ("h3", 0)] {
        assert_eq!(t.columns[name].non_empty, count);
    }
    for (text, table, n) in [
        (r#"[{"k":1},{"k":2}]"#, "data", 2),
        (
            r#"{"meta":"ok","items":[{"a":1},{"a":2},{"a":3}]}"#,
            "items",
            3,
        ),
    ] {
        assert_eq!(fp(&write(&d, "a.json", text)).tables[table].rows, n);
    }
    for (name, data, reason) in [
        ("bad.jsonl", "{\"id\":1}\nnot-json\n", "invalid_jsonl"),
        ("bad.db", "not sqlite", "not_sqlite"),
        ("bad.xlsx", "not zip", "invalid_zip"),
    ] {
        skipped(&write(&d, name, data), reason);
    }
    for name in IGNORED_CONFIG_JSONS {
        let p = write(&d, name, r#"{"name":"demo","version":"1.0.0"}"#);
        skipped(&p, "ignored_config_json");
        assert_eq!(parse(&p, &Config::default(), true).tables["data"].rows, 1);
    }
}

fn assert_table_cap(before: &DatasetFingerprint, after: &DatasetFingerprint) {
    for f in [before, after] {
        assert!(f.truncated_scan);
        assert_eq!(f.tables.len(), 64);
    }
    let issues = compare_fingerprints(before, after, &Config::default());
    assert!(
        !issues.iter().any(|i| i.kind == "dataset_table_dropped"),
        "{issues:?}"
    );
}

#[test]
fn capped_json_and_csv() {
    let d = TempDir::new();
    let many = |start| {
        let mut map = json!({});
        for i in start..=65 {
            map[format!("t{i:02}")] = json!([{"x":1},{"x":2}]);
        }
        fp(&write(&d, "many.json", map.to_string()))
    };
    assert_table_cap(&many(1), &many(0));
    let cfg = Config {
        max_rows_per_file: 3,
        ..Default::default()
    };
    let sample = |body: &str| parse(&write(&d, "sample.csv", body), &cfg, false);
    let b = sample("id,note\n1,a\n2,b\n3,c\n4,d\n");
    let a = sample("id,note\n1,\n2,\n3,\n");
    assert!(b.truncated_scan && !a.truncated_scan);
    assert_eq!(b.tables["data"].rows, a.tables["data"].rows);
    diff(&b, &a, &[(EMPTIED, "note")]);
}

fn build_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for &(name, raw, deflate) in entries {
        let offset = out.len() as u32;
        let (method, payload) = if deflate {
            (8u16, miniz_oxide::deflate::compress_to_vec(raw, 6))
        } else {
            (0u16, raw.to_vec())
        };
        let mut header = Vec::from(20u16.to_le_bytes());
        header.extend([0; 2]);
        header.extend(method.to_le_bytes());
        header.extend([0; 8]); // timestamps and CRC
        header.extend((payload.len() as u32).to_le_bytes());
        header.extend((raw.len() as u32).to_le_bytes());
        header.extend((name.len() as u16).to_le_bytes());
        header.extend([0; 2]);
        out.extend(b"PK\x03\x04");
        out.extend(&header);
        out.extend(name.as_bytes());
        out.extend(payload);
        central.extend(b"PK\x01\x02");
        central.extend(20u16.to_le_bytes());
        central.extend(header);
        central.extend([0; 10]);
        central.extend(offset.to_le_bytes());
        central.extend(name.as_bytes());
    }
    let start = out.len() as u32;
    let size = central.len() as u32;
    out.extend(central);
    out.extend(b"PK\x05\x06");
    for value in [0, 0, entries.len() as u16, entries.len() as u16] {
        out.extend(value.to_le_bytes());
    }
    out.extend(size.to_le_bytes());
    out.extend(start.to_le_bytes());
    out.extend([0; 2]);
    out
}

#[test]
fn xlsx_multisheet_stored_deflate_entities_and_rph() {
    let d = TempDir::new();
    let book = |bytes| fp(&write(&d, "book.xlsx", bytes));
    let wb = br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Orders" sheetId="1" r:id="rId1"/><sheet name="Summary" sheetId="2" r:id="rId2"/></sheets></workbook>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="/xl/worksheets/sheet2.xml"/></Relationships>"#;
    let sst = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<sst>
  <si><t>id</t></si>
  <si><t>desc</t></si>
  <si><t>A &amp; B &#x2605; {}</t><rPh sb="0" eb="1"><t>IGNORED_PHONETIC</t></rPh></si>
  <si><t>total</t></si>
</sst>"#,
        "z".repeat(90)
    );
    let sheet1 = br#"<?xml version="1.0" encoding="UTF-8"?><worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row><row r="2"><c r="A2" t="n"><v>10</v></c><c r="B2" t="s"><v>2</v></c></row><row r="3"><c r="A3" t="n"><v>20</v></c><c r="B3" t="inlineStr"><is><t>inline &lt;ok&gt; data</t></is></c></row></sheetData></worksheet>"#;
    let sheet2 = br#"<?xml version="1.0" encoding="UTF-8"?><worksheet><sheetData><row r="1"><c r="A1" t="s"><v>3</v></c></row><row r="2"><c r="A2"><v>999</v></c></row></sheetData></worksheet>"#;
    let before_bytes = build_zip(&[
        ("xl/workbook.xml", wb, false),
        ("xl/_rels/workbook.xml.rels", rels, true),
        ("xl/sharedStrings.xml", sst.as_bytes(), true),
        ("xl/worksheets/sheet1.xml", sheet1, true),
        ("xl/worksheets/sheet2.xml", sheet2, false),
    ]);
    let b = book(before_bytes);
    assert_eq!(b.tables["Orders"].rows, 2);
    assert_eq!(b.tables["Summary"].rows, 1);
    let desc_chars = b.tables["Orders"].columns["desc"].total_chars;
    assert_eq!(
        desc_chars,
        ("A & B ★ ".chars().count() + 90) + "inline <ok> data".chars().count()
    );
    let wb_after = br#"<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Orders" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
    let sheet1_after = br#"<worksheet><sheetData>
  <row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>
  <row r="2"><c r="A2" t="n"><v>10</v></c><c r="B2" t="inlineStr"><is><t>tiny</t></is></c></row>
</sheetData></worksheet>"#;
    let after_bytes = build_zip(&[
        ("xl/workbook.xml", wb_after, true),
        ("xl/_rels/workbook.xml.rels", rels, true),
        ("xl/sharedStrings.xml", sst.as_bytes(), true),
        ("xl/worksheets/sheet1.xml", sheet1_after, true),
    ]);
    let a = book(after_bytes);
    diff(
        &b,
        &a,
        &[(SHEET, "Summary"), (ROWS, "Orders"), (SHRUNK, "desc")],
    );
}

#[test]
fn xlsx_column_overflow_duplicates_and_blank_headers() {
    let wb = br#"<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Dup" sheetId="1" r:id="rId1"/><sheet name="Dup" sheetId="2" r:id="rId2"/></sheets></workbook>"#;
    let rels = br#"<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>"#;
    let sst = br#"<sst></si><si><t>header1</t></si><si><t>val1</t></si></sst>"#;
    let sheet1 = br#"<worksheet><sheetData>
  <row r="1"><c r="A1" t="s"><v>0</v></c><c r="AMK1" t="inlineStr"><is><t>overflow</t></is></c></row>
  <row r="2"><c r="A2" t="s"><v>1</v></c><c r="AMK2"><v>val2</v></c></row>
</sheetData></worksheet>"#;
    let sheet2 = br#"<worksheet><sheetData>
  <row r="1"><c r="A1"/><c r="B1" t="inlineStr"><is><t>   </t></is></c></row>
  <row r="2"><c r="A2" t="inlineStr"><is><t>id</t></is></c><c r="B2" t="inlineStr"><is><t>name</t></is></c></row>
  <row r="3"><c r="A3"><v>1</v></c><c r="B3" t="inlineStr"><is><t>alice</t></is></c></row>
  <row r="4"><c r="A4"><v>2</v></c><c r="B4" t="inlineStr"><is><t>bob</t></is></c></row>
</sheetData></worksheet>"#;
    let bytes = build_zip(&[
        ("xl/workbook.xml", wb, true),
        ("xl/_rels/workbook.xml.rels", rels, true),
        ("xl/sharedStrings.xml", sst, true),
        ("xl/worksheets/sheet1.xml", sheet1, true),
        ("xl/worksheets/sheet2.xml", sheet2, true),
    ]);
    let fp = fp(&write(&TempDir::new(), "book.xlsx", bytes));
    assert_eq!(fp.tables["Dup"].rows, 1);
    assert_eq!(fp.tables["Dup"].columns.len(), 1);
    assert_eq!(fp.tables["Dup"].columns["header1"].non_empty, 1);
    assert!(!fp.tables["Dup"].columns.contains_key("B"));
    assert_eq!(fp.tables["Dup (2)"].rows, 2);
    assert!(fp.tables["Dup (2)"].columns.contains_key("id"));
    assert!(fp.tables["Dup (2)"].columns.contains_key("name"));
}

#[test]
fn zip_guards() {
    let d = TempDir::new();
    let reject = |bytes, reason| skipped(&write(&d, "bad.xlsx", bytes), reason);
    let wb = br#"<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/><sheet name="S2" sheetId="2" r:id="rId2"/><sheet name="S3" sheetId="3" r:id="rId3"/></sheets></workbook>"#;
    let rels = br#"<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Target="worksheets/sheet3.xml"/></Relationships>"#;
    let stored = build_zip(&[("xl/workbook.xml", wb, false)]);
    let eocd = stored.len() - 22;
    let cd = 30 + "xl/workbook.xml".len() + wb.len();
    for (index, reason) in [
        (30, "invalid_zip"),
        (cd + 24, "invalid_zip"),
        (cd + 8, "encrypted_zip"),
        (eocd + 4, "invalid_zip"),
    ] {
        let mut bytes = stored.clone();
        bytes[index] ^= 1;
        reject(bytes, reason);
    }
    let bomb = vec![b'A'; 33 * 1024 * 1024];
    let mut bytes = build_zip(&[("xl/workbook.xml", &bomb, true)]);
    let end = bytes.len() - 6;
    let cd = u32::from_le_bytes(bytes[end..end + 4].try_into().unwrap()) as usize;
    bytes[cd + 24..cd + 28].copy_from_slice(&100u32.to_le_bytes());
    reject(bytes, "xlsx_inflate_error");
    let big_sheet = vec![b'A'; 25 * 1024 * 1024];
    let cum_zip = build_zip(&[
        ("xl/workbook.xml", wb, true),
        ("xl/_rels/workbook.xml.rels", rels, true),
        ("xl/worksheets/sheet1.xml", &big_sheet, true),
        ("xl/worksheets/sheet2.xml", &big_sheet, true),
        ("xl/worksheets/sheet3.xml", &big_sheet, true),
    ]);
    reject(cum_zip, "zip_workbook_too_large");
}

#[test]
fn sqlite_wal_virtual_tables_and_symlink_sidecars() {
    let d = TempDir::new();
    let isolated = write(&d, "wal_probe.db", b"SQLite format 3\0");
    let s0 = stat_signature(&isolated).unwrap();
    fs::write(sidecar_path(&isolated, "-wal"), vec![0u8; 4096]).unwrap();
    let s1 = stat_signature(&isolated).unwrap();
    assert_eq!((s0.wal.size, s1.wal.size), (0, 4096));
    assert_ne!(s0, s1);
    let Some(bin) = crate::runner::executable("sqlite3", &d.0) else {
        return;
    };
    let db = d.0.join("app.sqlite");
    let sql = |s: &str| {
        Command::new(&bin)
            .arg(&db)
            .arg(s)
            .output()
            .unwrap()
            .status
            .success()
    };
    let long = "v".repeat(120);
    let init_sql = format!(
        "PRAGMA journal_mode=WAL;\n\
         CREATE TABLE items (id INTEGER PRIMARY KEY, \"note\"\"col\" TEXT);\n\
         INSERT INTO items VALUES (1, '{long}'), (2, '{long}'), (3, '{long}'), (4, '{long}');\n\
         PRAGMA wal_checkpoint(TRUNCATE);\n"
    );
    assert!(sql(&init_sql));
    for m in ["fts5", "fts4", "fts3"] {
        let stmt=format!("CREATE VIRTUAL TABLE docs USING {m}(content); INSERT INTO docs VALUES ('virtual row'); PRAGMA wal_checkpoint(TRUNCATE);");
        if sql(&stmt) {
            break;
        }
    }
    let b = fp(&db);
    assert!(!b.tables.contains_key("docs"));
    assert_eq!(b.tables["items"].rows, 4);
    assert_eq!(b.tables["items"].columns["note\"col"].non_empty, 4);
    let mut_sql = "PRAGMA wal_autocheckpoint=0;\n\
                   DELETE FROM items WHERE id = 4;\n\
                   UPDATE items SET \"note\"\"col\" = 'x' WHERE id IN (1, 2, 3);\n";
    assert!(sql(mut_sql));
    let a = fp(&db);
    assert_eq!(b.file_size, a.file_size);
    assert_ne!(b.signature(), a.signature());
    diff(&b, &a, &[(ROWS, "items"), (SHRUNK, "note\"col")]);
    #[cfg(unix)]
    for suffix in ["-wal", "-shm", "-journal"] {
        assert!(a.signature().can_trust_skip());
        let target = d.0.join(format!("real{suffix}"));
        if suffix == "-wal" {
            fs::write(&target, b"fake wal").unwrap();
        }
        let link = sidecar_path(&db, suffix);
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(target, &link).unwrap();
        let sig = stat_signature(&db).unwrap();
        assert!(sig.wal_untrusted && !sig.can_trust_skip());
        assert_ne!(sig, a.signature());
        skipped(&db, "sidecar_not_a_file");
        fs::remove_file(link).unwrap();
    }
}

#[test]
fn sqlite_table_cap_and_large_query() {
    let dir = TempDir::new();
    let Some(sqlite_bin) = crate::runner::executable("sqlite3", &dir.0) else {
        return;
    };
    let db = dir.0.join("many.sqlite");
    let create = |start, end| {
        let sql: String = (start..=end)
            .map(|i| format!("CREATE TABLE a{i:02} (id INT);\n"))
            .collect();
        let status = Command::new(&sqlite_bin)
            .arg(&db)
            .arg(sql)
            .status()
            .unwrap();
        assert!(status.success());
        fp(&db)
    };
    assert_table_cap(&create(1, 65), &create(0, 0));
    let big_sql = format!("/* {} */\nSELECT 1 AS ok;", "x".repeat(131_072));
    let rows = sqlite::run_sqlite_query(&sqlite_bin, &db, &big_sql).unwrap();
    assert_eq!(rows[0]["ok"], 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let stub = dir.0.join("fake-sqlite-sleep.sh");
        fs::write(&stub, "#!/bin/sh\nsleep 10\n").unwrap();
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
        let start = std::time::Instant::now();
        let err = sqlite::run_sqlite_query(&stub, &db, &big_sql).unwrap_err();
        assert_eq!(err, "sqlite3_timeout");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }
}

#[test]
fn git_cat_file_blob_enforces_max_file_bytes() {
    let dir = TempDir::new();
    dir.git(&["init", "-q"]);
    let csv = write(&dir, "blob.csv", "id,val\n1,aaaaaaaaaaaaaaaaaaaaaa\n");
    dir.commit_all("seed");
    let skipped = cli::prepare_git_before(csv.to_str().unwrap(), "HEAD", 10).unwrap();
    assert!(matches!(skipped.temp, Err("file_too_large")));
    let ready = cli::prepare_git_before(csv.to_str().unwrap(), "HEAD", 10_000).unwrap();
    assert!(ready.temp.is_ok());
}

#[test]
fn stat_signature_catches_same_size_mtime_restored_overwrite_and_rename() {
    let d = TempDir::new();
    let csv = write(&d, "data.csv", "id,val\n1,aaaa\n2,bbbb\n3,cccc\n");
    let meta = fs::metadata(&csv).unwrap();
    let original = stat_signature(&csv).unwrap();
    let legacy: DatasetFingerprint = serde_json::from_value(json!({
        "format":"csv","fileSize":meta.len(),"mtimeSec":original.file.mtime_sec,
        "mtimeNanos":original.file.mtime_nanos,"tables":{},"truncatedScan":false
    }))
    .unwrap();
    assert_eq!((legacy.inode, legacy.ctime_sec), (0, 0));
    let mut partial = legacy.signature();
    assert!(!partial.can_trust_skip());
    partial.file.inode = 42;
    assert!(!partial.can_trust_skip());
    #[cfg(unix)]
    {
        assert!(original.can_trust_skip());
        assert_ne!(legacy.signature(), original);
        std::thread::sleep(std::time::Duration::from_millis(25));
        let mut previous = original;
        for dest in [csv.clone(), d.0.join("replacement.csv")] {
            fs::write(&dest, "id,val\n1,aaaaaaaaaaa\n2,bbbb\n").unwrap();
            let file = fs::File::options().write(true).open(&dest).unwrap();
            file.set_modified(meta.modified().unwrap()).unwrap();
            if dest != csv {
                fs::rename(dest, &csv).unwrap();
            }
            let current = fs::metadata(&csv).unwrap();
            assert_eq!(current.len(), meta.len());
            assert_eq!(current.modified().unwrap(), meta.modified().unwrap());
            let sig = stat_signature(&csv).unwrap();
            assert_ne!(sig, original);
            assert_ne!(sig, previous);
            previous = sig;
        }
    }
}
