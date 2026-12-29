use super::*;
use crate::config::DatasetWatchConfig;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "chain-home-ds-test-{prefix}-{:032x}",
            rand::random::<u128>()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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
        let nb = name.as_bytes();
        // Local file header
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // crc unused by reader
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(&payload);

        // Central directory header
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        central.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        central.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(nb);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn fp_ok(
    path: &Path,
    cfg: &DatasetWatchConfig,
    allow_cfg: bool,
    allow_small: bool,
) -> DatasetFingerprint {
    match fingerprint_file(path, cfg, allow_cfg, allow_small) {
        FingerprintResult::Ok(fp) => fp,
        FingerprintResult::Skipped(r) => {
            panic!("expected Ok fingerprint for {}: {r}", path.display())
        }
    }
}

#[test]
fn csv_bom_korean_quoted_multiline_and_tsv_diff() {
    let dir = TempDir::new("csv");
    let cfg = DatasetWatchConfig::default();
    let before_p = dir.path().join("before.csv");
    let after_p = dir.path().join("after.csv");

    let mut bom_csv = vec![0xEF, 0xBB, 0xBF];
    bom_csv.extend_from_slice(
        "id,이름,설명\r\n\
         1,\"홍길동, \"\"의적\"\"\",\"첫 줄\n둘째 줄 아주 긴 한국어 설명 데이터입니다 아주 충분히 길어야 합니다 추가 텍스트\"\r\n\
         2,\"김철수\",\"두번째 항목의 상세한 설명 데이터 텍스트가 길게 들어가 있습니다 추가 텍스트입니다\"\r\n\
         3,\"이영희\",\"세번째 항목의 상세한 설명 데이터 텍스트가 길게 들어가 있습니다 추가 텍스트입니다\"\r\n"
            .as_bytes(),
    );
    fs::write(&before_p, &bom_csv).unwrap();

    // Same 3 rows, but drop column "이름" and shrink "설명", plus empty one value
    let after_csv = "id,설명\n1,\"짧음\"\n2,\"짧음\"\n3,\"\"\n";
    fs::write(&after_p, after_csv).unwrap();

    let b = fp_ok(&before_p, &cfg, false, false);
    assert_eq!(b.tables["data"].rows, 3);
    assert_eq!(b.tables["data"].columns["이름"].non_empty, 3);
    let a = fp_ok(&after_p, &cfg, false, false);
    let issues = compare_fingerprints(&b, &a, &cfg);
    assert!(issues
        .iter()
        .any(|i| i.kind == "dataset_field_dropped" && i.field.as_deref() == Some("이름")));
    assert!(issues
        .iter()
        .any(|i| i.kind == "dataset_field_emptied" && i.field.as_deref() == Some("설명")));

    // TSV row loss + field shrink
    let tsv_b = dir.path().join("a.tsv");
    let tsv_a = dir.path().join("b.tsv");
    let long = "x".repeat(120);
    fs::write(
        &tsv_b,
        format!("k\tbody\n1\t{long}\n2\t{long}\n3\t{long}\n"),
    )
    .unwrap();
    fs::write(&tsv_a, "k\tbody\n1\tshort\n2\tshort\n").unwrap();
    let tb = fp_ok(&tsv_b, &cfg, false, false);
    let ta = fp_ok(&tsv_a, &cfg, false, false);
    let t_issues = compare_fingerprints(&tb, &ta, &cfg);
    assert!(t_issues.iter().any(|i| i.kind == "dataset_row_loss"));
    assert!(t_issues.iter().any(|i| i.kind == "dataset_field_shrunk"));
}

#[test]
fn jsonl_and_json_modes_and_config_ignore() {
    let dir = TempDir::new("json");
    let cfg = DatasetWatchConfig::default();

    let jl_b = dir.path().join("events.jsonl");
    let jl_a = dir.path().join("events_after.ndjson");
    let jl_bad = dir.path().join("broken.jsonl");
    fs::write(
        &jl_b,
        "{\"id\":1,\"msg\":\"alpha\"}\n{\"id\":2,\"msg\":\"beta\"}\n",
    )
    .unwrap();
    fs::write(&jl_a, "{\"id\":1,\"msg\":\"alpha\"}\n").unwrap();
    fs::write(&jl_bad, "{\"id\":1}\nnot-json\n").unwrap();

    let b = fp_ok(&jl_b, &cfg, false, false);
    let a = fp_ok(&jl_a, &cfg, false, false);
    let issues = compare_fingerprints(&b, &a, &cfg);
    assert!(issues.iter().any(|i| i.kind == "dataset_row_loss"));
    assert_eq!(
        fingerprint_file(&jl_bad, &cfg, false, false),
        FingerprintResult::Skipped("invalid_jsonl".into())
    );

    // Top-level array + object with collection array
    let arr_p = dir.path().join("arr.json");
    fs::write(&arr_p, r#"[{"k":1},{"k":2}]"#).unwrap();
    assert_eq!(fp_ok(&arr_p, &cfg, false, false).tables["data"].rows, 2);

    let obj_p = dir.path().join("records.json");
    fs::write(&obj_p, r#"{"meta":"ok","items":[{"a":1},{"a":2},{"a":3}]}"#).unwrap();
    let obj_fp = fp_ok(&obj_p, &cfg, false, false);
    assert_eq!(obj_fp.tables["items"].rows, 3);

    // package.json ignored in hook mode, inspected in CLI mode
    let pkg = dir.path().join("package.json");
    fs::write(&pkg, r#"{"name":"demo","version":"1.0.0"}"#).unwrap();
    assert_eq!(
        fingerprint_file(&pkg, &cfg, false, false),
        FingerprintResult::Skipped("ignored_config_json".into())
    );
    let cli_pkg = fp_ok(&pkg, &cfg, true, true);
    assert_eq!(cli_pkg.tables["data"].rows, 1);
}

#[test]
fn xlsx_multisheet_stored_deflate_entities_and_rph() {
    let dir = TempDir::new("xlsx");
    let cfg = DatasetWatchConfig::default();

    let wb = br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Orders" sheetId="1" r:id="rId1"/>
    <sheet name="Summary" sheetId="2" r:id="rId2"/>
  </sheets>
</workbook>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Target="/xl/worksheets/sheet2.xml"/>
</Relationships>"#;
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
    let sheet1 = br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet><sheetData>
  <row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>
  <row r="2"><c r="A2" t="n"><v>10</v></c><c r="B2" t="s"><v>2</v></c></row>
  <row r="3"><c r="A3" t="n"><v>20</v></c><c r="B3" t="inlineStr"><is><t>inline &lt;ok&gt; data</t></is></c></row>
</sheetData></worksheet>"#;
    let sheet2 = br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet><sheetData>
  <row r="1"><c r="A1" t="s"><v>3</v></c></row>
  <row r="2"><c r="A2"><v>999</v></c></row>
</sheetData></worksheet>"#;

    let before_bytes = build_zip(&[
        ("xl/workbook.xml", wb, false),
        ("xl/_rels/workbook.xml.rels", rels, true),
        ("xl/sharedStrings.xml", sst.as_bytes(), true),
        ("xl/worksheets/sheet1.xml", sheet1, true),
        ("xl/worksheets/sheet2.xml", sheet2, false),
    ]);
    let before_p = dir.path().join("book_before.xlsx");
    fs::write(&before_p, &before_bytes).unwrap();
    let b = fp_ok(&before_p, &cfg, false, false);
    assert_eq!(b.tables["Orders"].rows, 2);
    assert_eq!(b.tables["Summary"].rows, 1);
    // Ensure phonetic <rPh> text was NOT counted in desc total_chars
    let desc_chars = b.tables["Orders"].columns["desc"].total_chars;
    assert_eq!(
        desc_chars,
        ("A & B ★ ".chars().count() + 90) + "inline <ok> data".chars().count()
    );

    // After: drop Summary sheet, drop 1 row in Orders, shrink remaining desc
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
    let after_p = dir.path().join("book_after.xlsx");
    fs::write(&after_p, &after_bytes).unwrap();
    let a = fp_ok(&after_p, &cfg, false, false);
    let issues = compare_fingerprints(&b, &a, &cfg);
    assert!(issues
        .iter()
        .any(|i| i.kind == "dataset_table_dropped" && i.table == "Summary"));
    assert!(issues
        .iter()
        .any(|i| i.kind == "dataset_row_loss" && i.table == "Orders"));
    assert!(issues
        .iter()
        .any(|i| i.kind == "dataset_field_shrunk" && i.field.as_deref() == Some("desc")));
}

#[test]
fn xlsx_rejects_malformed_and_oversized_archives() {
    let dir = TempDir::new("zip_guards");
    let cfg = DatasetWatchConfig::default();
    let bad_p = dir.path().join("bad.xlsx");
    fs::write(&bad_p, b"not a zip file").unwrap();
    assert_eq!(
        fingerprint_file(&bad_p, &cfg, false, false),
        FingerprintResult::Skipped("invalid_zip".into())
    );

    // Zip bomb (declared uncompressed > 32 MiB or inflated > 32 MiB) rejected cleanly
    let bomb_raw = vec![b'A'; 33 * 1024 * 1024];
    let mut bomb_zip = build_zip(&[("xl/workbook.xml", &bomb_raw, true)]);
    // Also forge uncomp_size in central directory to 100 so inflate limit itself is exercised!
    let eocd_pos = bomb_zip.len() - 22;
    let cd_off =
        u32::from_le_bytes(bomb_zip[eocd_pos + 16..eocd_pos + 20].try_into().unwrap()) as usize;
    bomb_zip[cd_off + 24..cd_off + 28].copy_from_slice(&100u32.to_le_bytes());
    let bomb_p = dir.path().join("bomb.xlsx");
    fs::write(&bomb_p, &bomb_zip).unwrap();
    assert_eq!(
        fingerprint_file(&bomb_p, &cfg, false, false),
        FingerprintResult::Skipped("xlsx_inflate_error".into())
    );
}

#[test]
fn sqlite_wal_delete_without_vacuum_virtual_table_and_magic() {
    let dir = TempDir::new("sqlite");
    let cfg = DatasetWatchConfig::default();

    // Non-SQLite magic skipped cleanly
    let fake = dir.path().join("fake.db");
    fs::write(&fake, b"not a sqlite file at all").unwrap();
    assert_eq!(
        fingerprint_file(&fake, &cfg, false, false),
        FingerprintResult::Skipped("not_sqlite".into())
    );

    let Some(sqlite_bin) = crate::runner::executable("sqlite3", dir.path()) else {
        return;
    };

    let db = dir.path().join("app.sqlite");
    let long = "v".repeat(120);
    let init_sql = format!(
        "PRAGMA journal_mode=WAL;\n\
         CREATE TABLE items (id INTEGER PRIMARY KEY, \"note\"\"col\" TEXT);\n\
         INSERT INTO items VALUES (1, '{long}'), (2, '{long}'), (3, '{long}'), (4, '{long}');\n\
         PRAGMA wal_checkpoint(TRUNCATE);\n"
    );
    let out1 = Command::new(&sqlite_bin)
        .arg(&db)
        .arg(&init_sql)
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "sqlite3 init failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let _vtab_module = ["fts5", "fts4", "fts3"].into_iter().find(|m| {
        Command::new(&sqlite_bin)
            .arg(&db)
            .arg(format!(
                "CREATE VIRTUAL TABLE docs USING {m}(content);\n\
                 INSERT INTO docs VALUES ('virtual row');\n\
                 PRAGMA wal_checkpoint(TRUNCATE);\n"
            ))
            .output()
            .is_ok_and(|o| o.status.success())
    });

    let size_before = fs::metadata(&db).unwrap().len();
    let sig_before = stat_signature(&db).unwrap();
    let fp_before = fp_ok(&db, &cfg, false, false);
    assert!(fp_before.tables.contains_key("items"));
    assert!(!fp_before.tables.contains_key("docs")); // virtual table skipped
    assert_eq!(fp_before.tables["items"].rows, 4);
    assert_eq!(fp_before.tables["items"].columns["note\"col"].non_empty, 4);

    // Keep WAL file non-empty by running DELETE + UPDATE with wal_autocheckpoint=0.
    // Even if sqlite3 checkpoints on exit, DELETE without VACUUM does NOT shrink db size!
    let mut_sql = "PRAGMA wal_autocheckpoint=0;\n\
                   DELETE FROM items WHERE id = 4;\n\
                   UPDATE items SET \"note\"\"col\" = 'x' WHERE id IN (1, 2, 3);\n";
    let out2 = Command::new(&sqlite_bin)
        .arg(&db)
        .arg(mut_sql)
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "sqlite3 mutate failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );

    let size_after = fs::metadata(&db).unwrap().len();
    assert_eq!(
        size_before, size_after,
        "DELETE without VACUUM must not shrink main DB file"
    );

    let sig_after = stat_signature(&db).unwrap();
    assert_ne!(
        sig_before, sig_after,
        "stat_signature must detect WAL/mtime mutation"
    );

    let fp_after = fp_ok(&db, &cfg, false, false);
    let issues = compare_fingerprints(&fp_before, &fp_after, &cfg);
    assert!(issues
        .iter()
        .any(|i| i.kind == "dataset_row_loss" && i.table == "items"));
    assert!(issues
        .iter()
        .any(|i| i.kind == "dataset_field_shrunk" && i.field.as_deref() == Some("note\"col")));
}

#[test]
fn sqlite_signature_tracks_wal_without_changes_to_main_file() {
    let dir = TempDir::new("wal");
    let isolated = dir.path().join("wal_probe.db");
    fs::write(&isolated, b"SQLite format 3\0").unwrap();
    let s0 = stat_signature(&isolated).unwrap();
    assert_eq!(s0.wal.size, 0);
    fs::write(sidecar_path(&isolated, "-wal"), vec![0u8; 4096]).unwrap();
    let s1 = stat_signature(&isolated).unwrap();
    assert_eq!(s1.wal.size, 4096);
    assert_ne!(s0, s1);
}

#[test]
fn xlsx_out_of_range_cols_duplicate_sheets_stray_si_and_blank_row1() {
    let dir = TempDir::new("xlsx-edges");
    let cfg = DatasetWatchConfig::default();

    let wb = br#"<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>
  <sheet name="Dup" sheetId="1" r:id="rId1"/>
  <sheet name="Dup" sheetId="2" r:id="rId2"/>
</sheets></workbook>"#;
    let rels = br#"<Relationships>
  <Relationship Id="rId1" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Target="worksheets/sheet2.xml"/>
</Relationships>"#;
    // Stray </si> before real <si> must NOT shift index 0.
    let sst = br#"<sst></si><si><t>header1</t></si><si><t>val1</t></si></sst>"#;
    // AMK1/AMK2 are >= MAX_COLUMNS (1024); must be ignored without aliasing into column B.
    let sheet1 = br#"<worksheet><sheetData>
  <row r="1"><c r="A1" t="s"><v>0</v></c><c r="AMK1" t="inlineStr"><is><t>overflow</t></is></c></row>
  <row r="2"><c r="A2" t="s"><v>1</v></c><c r="AMK2"><v>val2</v></c></row>
</sheetData></worksheet>"#;
    // Empty placeholder row 1 must be skipped so real headers on row 2 are used.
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
    let p = dir.path().join("edges.xlsx");
    fs::write(&p, &bytes).unwrap();
    let fp = fp_ok(&p, &cfg, false, false);

    assert_eq!(fp.tables["Dup"].rows, 1);
    assert_eq!(fp.tables["Dup"].columns.len(), 1);
    assert_eq!(fp.tables["Dup"].columns["header1"].non_empty, 1);
    assert!(!fp.tables["Dup"].columns.contains_key("B"));

    assert_eq!(fp.tables["Dup (2)"].rows, 2);
    assert!(fp.tables["Dup (2)"].columns.contains_key("id"));
    assert!(fp.tables["Dup (2)"].columns.contains_key("name"));
}

#[test]
fn zip_header_consistency_and_workbook_cumulative_budget() {
    let dir = TempDir::new("zip-sec");
    let cfg = DatasetWatchConfig::default();

    let wb = br#"<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/><sheet name="S2" sheetId="2" r:id="rId2"/><sheet name="S3" sheetId="3" r:id="rId3"/></sheets></workbook>"#;
    let rels = br#"<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Target="worksheets/sheet3.xml"/></Relationships>"#;
    let small_sheet =
        br#"<worksheet><sheetData><row r="1"><c r="A1"><v>1</v></c></row></sheetData></worksheet>"#;

    // 1. Mismatched local vs central directory filename rejected cleanly.
    let mut mismatch = build_zip(&[
        ("xl/workbook.xml", wb, false),
        ("xl/_rels/workbook.xml.rels", rels, false),
        ("xl/worksheets/sheet1.xml", small_sheet, false),
    ]);
    mismatch[30] = b'y'; // flip 'x' -> 'y' in first local header filename
    let mismatch_p = dir.path().join("mismatch.xlsx");
    fs::write(&mismatch_p, &mismatch).unwrap();
    assert_eq!(
        fingerprint_file(&mismatch_p, &cfg, false, false),
        FingerprintResult::Skipped("invalid_zip".into())
    );

    // 2. Stored method 0 with comp_size != uncomp_size rejected.
    let mut stored_bad = build_zip(&[("xl/workbook.xml", wb, false)]);
    let eocd_pos = stored_bad.len() - 22;
    let cd_off =
        u32::from_le_bytes(stored_bad[eocd_pos + 16..eocd_pos + 20].try_into().unwrap()) as usize;
    let bad_uncomp = (wb.len() as u32) + 5;
    stored_bad[cd_off + 24..cd_off + 28].copy_from_slice(&bad_uncomp.to_le_bytes());
    let stored_p = dir.path().join("stored_bad.xlsx");
    fs::write(&stored_p, &stored_bad).unwrap();
    assert_eq!(
        fingerprint_file(&stored_p, &cfg, false, false),
        FingerprintResult::Skipped("invalid_zip".into())
    );

    // 3. Encrypted flag bit 0 in central directory rejected.
    let mut enc = build_zip(&[("xl/workbook.xml", wb, false)]);
    let eocd_pos = enc.len() - 22;
    let cd_off = u32::from_le_bytes(enc[eocd_pos + 16..eocd_pos + 20].try_into().unwrap()) as usize;
    enc[cd_off + 8..cd_off + 10].copy_from_slice(&1u16.to_le_bytes());
    let enc_p = dir.path().join("enc.xlsx");
    fs::write(&enc_p, &enc).unwrap();
    assert_eq!(
        fingerprint_file(&enc_p, &cfg, false, false),
        FingerprintResult::Skipped("encrypted_zip".into())
    );

    // 4. Multi-disk EOCD rejected.
    let mut multidisk = build_zip(&[("xl/workbook.xml", wb, false)]);
    let eocd_pos = multidisk.len() - 22;
    multidisk[eocd_pos + 4..eocd_pos + 6].copy_from_slice(&1u16.to_le_bytes());
    let md_p = dir.path().join("multidisk.xlsx");
    fs::write(&md_p, &multidisk).unwrap();
    assert_eq!(
        fingerprint_file(&md_p, &cfg, false, false),
        FingerprintResult::Skipped("invalid_zip".into())
    );

    // 5. Workbook exceeding cumulative 64 MiB budget across 3 sheets (each 25 MiB <= 32 MiB) rejected.
    let big_sheet = vec![b'A'; 25 * 1024 * 1024];
    let cum_zip = build_zip(&[
        ("xl/workbook.xml", wb, true),
        ("xl/_rels/workbook.xml.rels", rels, true),
        ("xl/worksheets/sheet1.xml", &big_sheet, true),
        ("xl/worksheets/sheet2.xml", &big_sheet, true),
        ("xl/worksheets/sheet3.xml", &big_sheet, true),
    ]);
    let cum_p = dir.path().join("cumulative_bomb.xlsx");
    fs::write(&cum_p, &cum_zip).unwrap();
    assert_eq!(
        fingerprint_file(&cum_p, &cfg, false, false),
        FingerprintResult::Skipped("zip_workbook_too_large".into())
    );
}

#[test]
fn csv_trailing_delimiter_config_jsons_and_truncation_edge_cases() {
    let dir = TempDir::new("text-edges");
    let cfg = DatasetWatchConfig::default();

    // CSV trailing delimiter without newline keeps final empty field.
    let csv_p = dir.path().join("trailing.csv");
    fs::write(&csv_p, "h1,h2,h3\na,b,").unwrap();
    let csv_fp = fp_ok(&csv_p, &cfg, false, false);
    assert_eq!(csv_fp.tables["data"].rows, 1);
    assert_eq!(csv_fp.tables["data"].columns.len(), 3);
    assert_eq!(csv_fp.tables["data"].columns["h1"].non_empty, 1);
    assert_eq!(csv_fp.tables["data"].columns["h2"].non_empty, 1);
    assert_eq!(csv_fp.tables["data"].columns["h3"].non_empty, 0);

    // Expanded config JSON ignore list applies in hook mode but not CLI mode.
    for name in [
        "tsconfig.app.json",
        "tsconfig.node.json",
        ".mcp.json",
        "vercel.json",
        "firebase.json",
        "launch.json",
        "tasks.json",
        "settings.json",
        "components.json",
    ] {
        let p = dir.path().join(name);
        fs::write(&p, r#"{"k":"v"}"#).unwrap();
        assert_eq!(
            fingerprint_file(&p, &cfg, false, false),
            FingerprintResult::Skipped("ignored_config_json".into()),
            "expected {name} to be ignored in hook mode"
        );
        assert_eq!(fp_ok(&p, &cfg, true, true).tables["data"].rows, 1);
    }

    // JSON object exceeding MAX_JSON_TABLES (64) sets truncated_scan and suppresses false table drop.
    let mut map_before = serde_json::Map::new();
    for i in 1..=65 {
        map_before.insert(format!("t{i:02}"), serde_json::json!([{"x": 1}, {"x": 2}]));
    }
    let jb = dir.path().join("many_before.json");
    fs::write(&jb, serde_json::to_string(&map_before).unwrap()).unwrap();
    let j_before = fp_ok(&jb, &cfg, false, false);
    assert!(j_before.truncated_scan);
    assert_eq!(j_before.tables.len(), 64);

    let mut map_after = serde_json::Map::new();
    map_after.insert("t00".to_owned(), serde_json::json!([{"x": 1}, {"x": 2}]));
    for (k, v) in map_before {
        map_after.insert(k, v);
    }
    let ja = dir.path().join("many_after.json");
    fs::write(&ja, serde_json::to_string(&map_after).unwrap()).unwrap();
    let j_after = fp_ok(&ja, &cfg, false, false);
    assert!(j_after.truncated_scan);
    let j_issues = compare_fingerprints(&j_before, &j_after, &cfg);
    assert!(
        !j_issues.iter().any(|i| i.kind == "dataset_table_dropped"),
        "unexpected false table drop: {j_issues:?}"
    );

    // P2-6: before.truncated_scan && !after.truncated_scan at equal capped row count still emits dataset_field_emptied.
    let small_cfg = DatasetWatchConfig {
        max_rows_per_file: 3,
        ..DatasetWatchConfig::default()
    };
    let cap_b = dir.path().join("cap_before.csv");
    let cap_a = dir.path().join("cap_after.csv");
    fs::write(&cap_b, "id,note\n1,a\n2,b\n3,c\n4,d\n").unwrap();
    fs::write(&cap_a, "id,note\n1,\n2,\n3,\n").unwrap();
    let cb = fp_ok(&cap_b, &small_cfg, false, false);
    let ca = fp_ok(&cap_a, &small_cfg, false, false);
    assert!(cb.truncated_scan);
    assert!(!ca.truncated_scan);
    assert_eq!(cb.tables["data"].rows, ca.tables["data"].rows);
    let cap_issues = compare_fingerprints(&cb, &ca, &small_cfg);
    assert!(
        cap_issues
            .iter()
            .any(|i| i.kind == "dataset_field_emptied" && i.field.as_deref() == Some("note")),
        "expected dataset_field_emptied in {cap_issues:?}"
    );
}

#[test]
fn sqlite_65_tables_no_false_drop_and_large_query_no_deadlock() {
    let dir = TempDir::new("sqlite-edges");
    let cfg = DatasetWatchConfig::default();

    let Some(sqlite_bin) = crate::runner::executable("sqlite3", dir.path()) else {
        return;
    };

    let db = dir.path().join("many.sqlite");
    let mut create_sql = String::new();
    for i in 1..=65 {
        create_sql.push_str(&format!("CREATE TABLE a{i:02} (id INT);\n"));
    }
    let st1 = Command::new(&sqlite_bin)
        .arg(&db)
        .arg(&create_sql)
        .status()
        .unwrap();
    assert!(st1.success());

    let before = fp_ok(&db, &cfg, false, false);
    assert!(before.truncated_scan);
    assert_eq!(before.tables.len(), 64);

    let st2 = Command::new(&sqlite_bin)
        .arg(&db)
        .arg("CREATE TABLE a00 (id INT);")
        .status()
        .unwrap();
    assert!(st2.success());

    let after = fp_ok(&db, &cfg, false, false);
    assert!(after.truncated_scan);
    assert_eq!(after.tables.len(), 64);
    let issues = compare_fingerprints(&before, &after, &cfg);
    assert!(
        !issues.iter().any(|i| i.kind == "dataset_table_dropped"),
        "unexpected false dataset_table_dropped: {issues:?}"
    );

    // Query exceeding 64 KiB pipe buffer does not deadlock against real sqlite3.
    let big_sql = format!("/* {} */\nSELECT 1 AS ok;", "x".repeat(131_072));
    let rows = sqlite::run_sqlite_query(&sqlite_bin, &db, &big_sql).unwrap();
    assert_eq!(
        rows.first().and_then(|r| r.get("ok")),
        Some(&serde_json::json!(1))
    );

    // Sleeping stub ignoring >128 KiB stdin times out cleanly without deadlocking.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let stub = dir.path().join("fake-sqlite-sleep.sh");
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
    let dir = TempDir::new("git-cat-file");
    assert!(Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir.path())
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["config", "user.email", "test@example.com"])
        .current_dir(dir.path())
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["config", "user.name", "Test"])
        .current_dir(dir.path())
        .status()
        .unwrap()
        .success());
    let csv = dir.path().join("blob.csv");
    fs::write(&csv, "id,val\n1,aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n").unwrap();
    assert!(Command::new("git")
        .args(["add", "blob.csv"])
        .current_dir(dir.path())
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["commit", "-q", "-m", "seed"])
        .current_dir(dir.path())
        .status()
        .unwrap()
        .success());

    let skipped = cli::prepare_git_before(csv.to_str().unwrap(), "HEAD", 10).unwrap();
    match skipped {
        cli::GitBefore::Skipped { reason, .. } => assert_eq!(reason, "file_too_large"),
        cli::GitBefore::Ready { .. } => panic!("expected file_too_large skip"),
    }
    let ready = cli::prepare_git_before(csv.to_str().unwrap(), "HEAD", 10_000).unwrap();
    assert!(matches!(ready, cli::GitBefore::Ready { .. }));
}

#[test]
fn stat_signature_catches_same_size_mtime_restored_overwrite_and_rename() {
    let dir = TempDir::new("stat-sig-hardening");
    let csv = dir.path().join("data.csv");
    let original = "id,val\n1,aaaa\n2,bbbb\n3,cccc\n";
    fs::write(&csv, original).unwrap();
    let orig_meta = fs::metadata(&csv).unwrap();
    let sig_before = stat_signature(&csv).unwrap();

    // Legacy v2.13.0 JSON lacking inode/ctime fields deserializes cleanly and refuses skip.
    let legacy_json = serde_json::json!({
        "format": "csv",
        "fileSize": orig_meta.len(),
        "mtimeSec": sig_before.file.mtime_sec,
        "mtimeNanos": sig_before.file.mtime_nanos,
        "walSize": 0,
        "walMtimeSec": 0,
        "walMtimeNanos": 0,
        "tables": {},
        "truncatedScan": false
    });
    let legacy_fp: DatasetFingerprint = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(legacy_fp.inode, 0);
    assert_eq!(legacy_fp.ctime_sec, 0);
    assert!(!legacy_fp.signature().can_trust_skip());
    let partial_sig = StatSignature {
        file: FileMetaSignature {
            size: orig_meta.len(),
            inode: 42,
            ctime_sec: 0,
            ..FileMetaSignature::default()
        },
        wal: FileMetaSignature::default(),
        wal_untrusted: false,
    };
    assert!(!partial_sig.can_trust_skip());

    #[cfg(unix)]
    {
        assert!(sig_before.can_trust_skip());
        assert_ne!(legacy_fp.signature(), sig_before);

        let ts_ref = dir.path().join("ts_ref");
        fs::write(&ts_ref, b"").unwrap();
        assert!(Command::new("touch")
            .arg("-r")
            .arg(&csv)
            .arg(&ts_ref)
            .status()
            .unwrap()
            .success());

        // Advance past coarse filesystem timer granularity before mutating in place.
        std::thread::sleep(std::time::Duration::from_millis(25));

        let replacement = "id,val\n1,aaaaaaaaaaa\n2,bbbb\n";
        assert_eq!(replacement.len(), original.len());
        fs::write(&csv, replacement).unwrap();
        assert!(Command::new("touch")
            .arg("-r")
            .arg(&ts_ref)
            .arg(&csv)
            .status()
            .unwrap()
            .success());

        let after_overwrite = fs::metadata(&csv).unwrap();
        assert_eq!(after_overwrite.len(), orig_meta.len());
        assert_eq!(
            after_overwrite.modified().unwrap(),
            orig_meta.modified().unwrap()
        );
        let sig_overwrite = stat_signature(&csv).unwrap();
        assert_ne!(
            sig_overwrite, sig_before,
            "in-place same-size overwrite with restored mtime must invalidate skip signature"
        );

        let tmp = dir.path().join("replacement.csv");
        fs::write(&tmp, replacement).unwrap();
        assert!(Command::new("touch")
            .arg("-r")
            .arg(&ts_ref)
            .arg(&tmp)
            .status()
            .unwrap()
            .success());
        fs::rename(&tmp, &csv).unwrap();

        let after_rename = fs::metadata(&csv).unwrap();
        assert_eq!(after_rename.len(), orig_meta.len());
        assert_eq!(
            after_rename.modified().unwrap(),
            orig_meta.modified().unwrap()
        );
        let sig_rename = stat_signature(&csv).unwrap();
        assert_ne!(sig_rename, sig_before);
        assert_ne!(sig_rename, sig_overwrite);
    }
}

#[cfg(unix)]
#[test]
fn sqlite_symlink_wal_sidecar_disables_skip_and_fails_fingerprint() {
    use std::os::unix::fs::symlink;
    let dir = TempDir::new("sqlite-wal-symlink");
    let Some(sqlite_bin) = crate::runner::executable("sqlite3", dir.path()) else {
        return;
    };
    let cfg = DatasetWatchConfig::default();
    let db = dir.path().join("app.sqlite");
    let status = Command::new(&sqlite_bin)
        .arg(&db)
        .arg("PRAGMA journal_mode=WAL; CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT); INSERT INTO items VALUES (1, 'a'), (2, 'b'); PRAGMA wal_checkpoint(TRUNCATE);")
        .output()
        .unwrap();
    assert!(status.status.success());

    let fp_before = fp_ok(&db, &cfg, false, false);
    assert!(fp_before.signature().can_trust_skip());
    let target_wal = dir.path().join("real.wal");
    fs::write(&target_wal, b"fake wal bytes").unwrap();
    let wal_link = sidecar_path(&db, "-wal");
    let _ = fs::remove_file(&wal_link);
    symlink(&target_wal, &wal_link).unwrap();

    let sig_wal = stat_signature(&db).unwrap();
    assert!(sig_wal.wal_untrusted);
    assert!(!sig_wal.can_trust_skip());
    assert_ne!(sig_wal, fp_before.signature());
    assert_eq!(
        fingerprint_file(&db, &cfg, false, false),
        FingerprintResult::Skipped("sidecar_not_a_file".into())
    );

    fs::remove_file(&wal_link).unwrap();
    let shm_link = sidecar_path(&db, "-shm");
    let _ = fs::remove_file(&shm_link);
    symlink(dir.path().join("missing.shm"), &shm_link).unwrap();
    let sig_shm = stat_signature(&db).unwrap();
    assert!(sig_shm.wal_untrusted);
    assert!(!sig_shm.can_trust_skip());
    assert_eq!(
        fingerprint_file(&db, &cfg, false, false),
        FingerprintResult::Skipped("sidecar_not_a_file".into())
    );

    fs::remove_file(&shm_link).unwrap();
    let journal_link = sidecar_path(&db, "-journal");
    let _ = fs::remove_file(&journal_link);
    symlink(dir.path().join("missing.journal"), &journal_link).unwrap();
    let sig_journal = stat_signature(&db).unwrap();
    assert!(sig_journal.wal_untrusted);
    assert!(!sig_journal.can_trust_skip());
    assert_eq!(
        fingerprint_file(&db, &cfg, false, false),
        FingerprintResult::Skipped("sidecar_not_a_file".into())
    );
}
