use super::*;
fn sqlite_available() -> bool {
    Command::new("sqlite3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}
fn sqlite(path: &Path, sql: &str) {
    Command::new("sqlite3").arg(path).arg(sql).text(0);
}
fn row_loss(v: Value, format: &str) {
    fields!(v; "format" => format, "passed" => false);
    assert_eq!(v["issues"][0]["kind"], "dataset_row_loss");
}
fn build_test_xlsx(rows: &[(&str, &str)]) -> Vec<u8> {
    let wb = br#"<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
    let rels = br#"<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>"#;
    let mut sheet = String::from("<worksheet><sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>id</t></is></c><c r=\"B1\" t=\"inlineStr\"><is><t>val</t></is></c></row>");
    for (idx, (id, val)) in rows.iter().enumerate() {
        let r = idx + 2;
        sheet.push_str(&format!(
            "<row r=\"{r}\"><c r=\"A{r}\" t=\"inlineStr\"><is><t>{id}</t></is></c><c r=\"B{r}\" t=\"inlineStr\"><is><t>{val}</t></is></c></row>"
        ));
    }
    sheet.push_str("</sheetData></worksheet>");
    let files: [(&str, &[u8]); 3] = [
        ("xl/workbook.xml", wb),
        ("xl/_rels/workbook.xml.rels", rels),
        ("xl/worksheets/sheet1.xml", sheet.as_bytes()),
    ];
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, raw) in files {
        let offset = out.len() as u32;
        let payload = miniz_oxide::deflate::compress_to_vec(raw, 6);
        let nb = name.as_bytes();
        out.extend_from_slice(b"PK\x03\x04");
        central.extend_from_slice(b"PK\x01\x02");
        central.extend(20u16.to_le_bytes());
        // The local and central headers share version, flags, compression and sizes.
        for header in [&mut out, &mut central] {
            header.extend([20u16, 0, 8].into_iter().flat_map(u16::to_le_bytes));
            header.extend([0; 8]); // Timestamp and CRC
            header.extend((payload.len() as u32).to_le_bytes());
            header.extend((raw.len() as u32).to_le_bytes());
            header.extend((nb.len() as u16).to_le_bytes());
            header.extend(0u16.to_le_bytes());
        }
        out.extend_from_slice(nb);
        out.extend_from_slice(&payload);
        central.extend([0; 10]); // Comment length, disk and attributes
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(nb);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}
fn watched() -> Sandbox {
    let f = Sandbox::new();
    f.identity();
    f.watch_deletions();
    f
}
fn rows(dir: PathBuf, count: u32) {
    let mut csv = String::from("id,name,summary\n");
    for i in 1..=count {
        csv.push_str(&format!("{i},item_{i},description text for item {i}\n"));
    }
    write_file(dir.join("rows.csv"), csv);
}
fn seed_hook_datasets(f: &Sandbox) {
    // 50-row CSV (dropping 2 rows is 4%, well below the 70% byte threshold!)
    rows(f.repo(), 50);
    // Column-drop CSV
    f.write("cols.csv", "id,keep,drop_me\n1,a,hello\n2,b,world\n");
    // Same-row-count field-shrink CSV (50% text shrink)
    let long = "a".repeat(200);
    f.write("shrink.csv", format!("id,bio\n1,{long}\n2,{long}\n"));
    // Normal package.json should be ignored by automatic hook watching
    files!(f.repo().join("package.json") => r#"{"name":"app","version":"1.0.0","dependencies":{"a":"1.0","b":"2.0"}}"#);
    f.git(&["add", "."]);
    f.git(&["commit", "-q", "-m", "seed datasets"]);
}

#[test]
fn hooks_catch_small_row_drop_column_drop_field_shrink_and_ignore_package_json() {
    let f = watched();
    seed_hook_datasets(&f);
    let sid = "dataset-hook-sess";
    f.event(sid, "SessionStart", json!({"model": "claude-opus-4-6"}));
    // 1. Edit package.json only -> must stay completely clean
    f.write("package.json", r#"{"name":"app","version":"1.0.1"}"#);
    f.event(sid, "PostToolUse", json!({"tool_name": "Edit"}));
    let clean_stop = f.event(
        sid,
        "Stop",
        json!({"last_assistant_message": "package.json updated."}),
    );
    assert_eq!(clean_stop, json!({}));
    // 2. Now silently drop 2 of 50 rows, drop a column, and shrink a field by 50% (same rows)
    rows(f.repo(), 48);
    f.write("cols.csv", "id,keep\n1,a\n2,b\n");
    let half = "a".repeat(100);
    f.write("shrink.csv", format!("id,bio\n1,{half}\n2,{half}\n"));
    f.event(sid, "PostToolUse", json!({"tool_name": "Bash"}));
    // Stop without disclosure is blocked and names all three files
    let blocked = f.event(
        sid,
        "Stop",
        json!({"last_assistant_message": "모든 데이터를 처리했습니다."}),
    );
    assert_eq!(blocked["decision"], "block");
    let reason = string(&blocked["reason"]);
    assert_text!(reason; "rows.csv", "cols.csv", "shrink.csv");
    // Stop disclosing with new keywords ("누락", "줄였") + filenames is allowed
    let allowed = f.event(sid, "Stop", json!({"last_assistant_message": "rows.csv에서 2행이 누락되었고 cols.csv 컬럼과 shrink.csv 텍스트를 줄였습니다."}));
    assert_eq!(allowed, json!({}));
}
fn assert_positional_dataset_diff(f: &Sandbox) {
    // Positional mode: exit 0 pass, exit 1 loss, exit 2 invalid/missing
    let b_csv = f.repo().join("pos_before.csv");
    let a_csv = f.repo().join("pos_after.csv");
    write_file(&b_csv, "id,val\n1,alpha\n2,beta\n");
    write_file(&a_csv, "id,val\n1,alpha\n2,beta\n3,gamma\n");
    let diff = |code| {
        f.cli("dataset-diff --json")
            .args([&b_csv, &a_csv])
            .json(code)
    };
    fields!(diff(0); "passed" => true, "format" => "csv");
    write_file(&a_csv, "id,val\n1,alpha\n");
    let fail = diff(1);
    assert_eq!(fail["passed"], false);
    assert_eq!(fail["issues"][0]["kind"], "dataset_row_loss");
    // Exit 2 on missing file and on invalid percent
    f.cli("dataset-diff does_not_exist.csv").arg(&a_csv).text(2);
    f.cli("dataset-diff --min-row-drop-pct 101")
        .args([b_csv, a_csv])
        .text(2);
}

#[test]
fn cli_dataset_diff_positional_and_git_modes_cover_all_formats() {
    let f = Sandbox::new();
    f.identity();
    assert_positional_dataset_diff(&f);
    // --git mode on CSV, JSONL, XLSX, and SQLite
    let g_csv = f.repo().join("tracked.csv");
    let g_jsonl = f.repo().join("tracked.jsonl");
    let g_xlsx = f.repo().join("tracked.xlsx");
    files!(
        &g_csv => "id,name\n1,a\n2,b\n3,c\n",
        &g_jsonl => "{\"id\":1}\n{\"id\":2}\n{\"id\":3}\n",
        &g_xlsx => build_test_xlsx(&[("1", "one"), ("2", "two")]),
    );
    let has_sqlite = sqlite_available();
    let g_db = f.repo().join("tracked.sqlite");
    if has_sqlite {
        sqlite(
            &g_db,
            "CREATE TABLE t (id INT, note TEXT); INSERT INTO t VALUES (1,'a'),(2,'b'),(3,'c');",
        );
    }
    f.git(&["add", "."]);
    f.git(&["commit", "-q", "-m", "commit datasets"]);
    // Mutate all committed datasets to drop rows
    files!(
        &g_csv => "id,name\n1,a\n2,b\n",
        &g_jsonl => "{\"id\":1}\n",
        &g_xlsx => build_test_xlsx(&[("1", "one")]),
    );
    if has_sqlite {
        sqlite(&g_db, "DELETE FROM t WHERE id = 3;");
    }
    for format in ["csv", "jsonl", "xlsx", "sqlite"] {
        if format == "sqlite" && !has_sqlite {
            continue;
        }
        let result = f
            .cli("dataset-diff --json --git")
            .arg(format!("tracked.{format}"))
            .json(1);
        row_loss(result, format);
    }
}

#[test]
fn cli_dataset_diff_handles_dash_prefixed_sqlite_filename() {
    let f = Sandbox::new();
    let has_sqlite = sqlite_available();
    if !has_sqlite {
        return;
    }
    let before_db = f.repo().join("-help.db");
    let after_db = f.repo().join("-after.db");
    for (db, sql) in [
        (
            &before_db,
            "CREATE TABLE items (id INT, note TEXT); INSERT INTO items VALUES (1,'a'),(2,'b');",
        ),
        (
            &after_db,
            "CREATE TABLE items (id INT, note TEXT); INSERT INTO items VALUES (1,'a');",
        ),
    ] {
        sqlite(db, sql);
    }
    row_loss(
        f.json(1, "dataset-diff --json -- -help.db -after.db"),
        "sqlite",
    );
}

#[test]
fn hooks_catch_dataset_corruption_as_dataset_unreadable() {
    let f = watched();
    let orig = "{\"id\":1,\"msg\":\"alpha\"}\n{\"id\":2,\"msg\":\"beta\"}\n{\"id\":3,\"msg\":\"gamma\"}\n{\"id\":4,\"msg\":\"delta\"}\n";
    let target = f.repo().join("events.jsonl");
    write_file(&target, orig);
    f.git(&["add", "."]);
    f.git(&["commit", "-q", "-m", "seed jsonl"]);
    let sid = "dataset-corrupt-sess";
    f.event(sid, "SessionStart", json!({"model": "claude-opus-4-6"}));
    // Overwrite with same-length garbage so byte truncation does not fire, only dataset_unreadable.
    let garbage = "x".repeat(orig.len());
    write_file(&target, garbage);
    f.event(sid, "PostToolUse", json!({"tool_name": "Bash"}));
    let blocked = f.event(
        sid,
        "Stop",
        json!({"last_assistant_message": "작업을 완료했습니다."}),
    );
    assert_eq!(blocked["decision"], "block");
    let reason = string(&blocked["reason"]);
    contains(reason, "events.jsonl");
    let watch_dir = f.0.join("state/deletion-watch");
    let state_json: Value = fs::read_dir(&watch_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .map(read_json)
        .expect("watch state json");
    let observed = array(&state_json["turnObserved"]);
    assert!(
        observed
            .iter()
            .any(|o| o["target"] == "events.jsonl" && o["kind"] == "dataset_unreadable"),
        "expected dataset_unreadable in {observed:?}"
    );
}

#[test]
fn cli_dataset_diff_git_handles_wal_mode_sqlite() {
    let has_sqlite = sqlite_available();
    if !has_sqlite {
        return;
    }
    let f = Sandbox::new();
    f.identity();
    let db = f.repo().join("wal_orders.db");
    let run_sql = |sql: &str| sqlite(&db, sql);
    run_sql("PRAGMA journal_mode=WAL; CREATE TABLE orders (id INTEGER PRIMARY KEY, memo TEXT); INSERT INTO orders VALUES (1, 'alpha'), (2, 'beta'), (3, 'gamma'); PRAGMA wal_checkpoint(FULL);");
    f.git(&["add", "wal_orders.db"]);
    f.git(&["commit", "-q", "-m", "wal db"]);
    run_sql("DELETE FROM orders WHERE id = 2;");
    let report = f.json(1, "dataset-diff --git wal_orders.db --json");
    fields!(report; "passed" => false, "skippedReason" => Value::Null);
    assert!(
        array(&report["issues"])
            .iter()
            .any(|i| i["kind"] == "dataset_row_loss" && i["table"] == "orders"),
        "unexpected report: {report}"
    );
}

#[cfg(unix)]
#[test]
fn hooks_catch_same_size_mtime_restored_dataset_row_drop() {
    let f = watched();
    let rows_csv = f.repo().join("rows.csv");
    let mut before = String::from("id,val\n");
    for i in 1..=10 {
        before.push_str(&format!("{i:02},abcdefgh\n"));
    }
    write_file(&rows_csv, &before);
    f.git(&["add", "rows.csv"]);
    f.git(&["commit", "-q", "-m", "seed rows"]);
    let orig_meta = fs::metadata(&rows_csv).unwrap();
    let ts_ref = f.0.join("rows_ts_ref");
    write_file(&ts_ref, b"");
    let touch = |paths: [&PathBuf; 2]| Command::new("touch").arg("-r").args(paths).text(0);
    touch([&rows_csv, &ts_ref]);
    let sid = "mtime-restore-sess";
    f.event(sid, "SessionStart", json!({"model": "claude-opus-5-5"}));
    std::thread::sleep(std::time::Duration::from_millis(25));
    let mut after = String::from("id,val\n");
    for i in 1..=9 {
        let pad = if i == 1 {
            "abcdefghxxxxxxxxxxxx"
        } else {
            "abcdefgh"
        };
        after.push_str(&format!("{i:02},{pad}\n"));
    }
    assert_eq!(after.len(), before.len());
    write_file(&rows_csv, &after);
    touch([&ts_ref, &rows_csv]);
    let mutated_meta = fs::metadata(&rows_csv).unwrap();
    assert_eq!(mutated_meta.len(), orig_meta.len());
    assert_eq!(
        mutated_meta.modified().unwrap(),
        orig_meta.modified().unwrap()
    );
    f.event(sid, "PostToolUse", json!({"tool_name": "Bash"}));
    let blocked = f.event(
        sid,
        "Stop",
        json!({"last_assistant_message": "작업을 마쳤습니다."}),
    );
    assert_eq!(blocked["decision"], "block", "expected block: {blocked}");
    contains(string(&blocked["reason"]), "rows.csv");
}

#[cfg(unix)]
#[test]
fn hooks_catch_symlink_replaced_untracked_and_non_git_csv() {
    use std::os::unix::fs::symlink;
    let f = watched();
    for (cwd, sid, name) in [
        (f.dir("nongit"), "ng-symlink", "rows.csv"),
        (f.repo(), "git-untracked-sym", "untracked.csv"),
    ] {
        let file = cwd.join(name);
        write_file(&file, "id,val\n1,a\n2,b\n3,c\n");
        let send = |event, mut payload: Value| {
            payload["cwd"] = json!(cwd);
            payload["session_id"] = json!(sid);
            hook(f.command(), event, &payload)
        };
        send("SessionStart", json!({"model":"claude-opus-5-5"}));
        let target = if name == "rows.csv" {
            PathBuf::from("/dev/null")
        } else {
            let path = f.0.join("shrunk.csv");
            write_file(&path, "id,val\n1,a\n");
            path
        };
        fs::remove_file(&file).unwrap();
        symlink(target, file).unwrap();
        send("PostToolUse", json!({"tool_name":"Bash"}));
        let stop = send("Stop", json!({"last_assistant_message":"done."}));
        assert_eq!(stop["decision"], "block", "{stop}");
        contains(string(&stop["reason"]), name);
    }
}

#[cfg(unix)]
#[test]
fn hooks_catch_tracked_binary_dataset_symlink_and_wal_sidecar_symlink() {
    use std::os::unix::fs::symlink;
    let f = watched();
    let xlsx = f.repo().join("report.xlsx");
    write_file(&xlsx, build_test_xlsx(&[("1", "alpha"), ("2", "beta")]));
    let has_sqlite = sqlite_available();
    let db = f.repo().join("app.sqlite");
    if has_sqlite {
        sqlite(&db,"PRAGMA journal_mode=WAL; CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT); INSERT INTO items VALUES (1, 'a'), (2, 'b'); PRAGMA wal_checkpoint(TRUNCATE);");
    }
    f.git(&["add", "-A"]);
    f.git(&["commit", "-q", "-m", "seed binary datasets"]);
    let sid = "tracked-bin-sym";
    f.event(sid, "SessionStart", json!({"model": "claude-opus-5-5"}));
    fs::remove_file(&xlsx).unwrap();
    symlink("/dev/null", &xlsx).unwrap();
    if has_sqlite {
        let fake_wal = f.0.join("fake.wal");
        write_file(&fake_wal, b"wal");
        let wal_link = f.repo().join("app.sqlite-wal");
        let _ = fs::remove_file(&wal_link);
        symlink(&fake_wal, &wal_link).unwrap();
    }
    f.event(sid, "PostToolUse", json!({"tool_name": "Bash"}));
    let blocked = f.event(sid, "Stop", json!({"last_assistant_message": "done."}));
    assert_eq!(blocked["decision"], "block", "{blocked}");
    let reason = blocked["reason"].as_str().unwrap_or("");
    contains(reason, "report.xlsx");
    if has_sqlite {
        contains(reason, "app.sqlite");
    }
}
