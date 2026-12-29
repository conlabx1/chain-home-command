use super::*;

fn init_git_identity(f: &Sandbox) {
    stdout(
        &f.isolated("git")
            .args(["config", "user.email", "test@example.com"])
            .output()
            .unwrap(),
        0,
    );
    stdout(
        &f.isolated("git")
            .args(["config", "user.name", "Test"])
            .output()
            .unwrap(),
        0,
    );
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
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(&payload);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&8u16.to_le_bytes());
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
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn seed_hook_datasets(f: &Sandbox) {
    // 50-row CSV (dropping 2 rows is 4%, well below the 70% byte threshold!)
    let mut csv_50 = String::from("id,name,summary\n");
    for i in 1..=50 {
        csv_50.push_str(&format!("{i},item_{i},description text for item {i}\n"));
    }
    fs::write(f.repo().join("rows.csv"), &csv_50).unwrap();

    // Column-drop CSV
    fs::write(
        f.repo().join("cols.csv"),
        "id,keep,drop_me\n1,a,hello\n2,b,world\n",
    )
    .unwrap();

    // Same-row-count field-shrink CSV (50% text shrink)
    let long = "a".repeat(200);
    fs::write(
        f.repo().join("shrink.csv"),
        format!("id,bio\n1,{long}\n2,{long}\n"),
    )
    .unwrap();

    // Normal package.json should be ignored by automatic hook watching
    fs::write(
        f.repo().join("package.json"),
        r#"{"name":"app","version":"1.0.0","dependencies":{"a":"1.0","b":"2.0"}}"#,
    )
    .unwrap();

    stdout(&f.isolated("git").args(["add", "."]).output().unwrap(), 0);
    stdout(
        &f.isolated("git")
            .args(["commit", "-q", "-m", "seed datasets"])
            .output()
            .unwrap(),
        0,
    );
}

#[test]
fn hooks_catch_small_row_drop_column_drop_field_shrink_and_ignore_package_json() {
    let f = Sandbox::new();
    init_git_identity(&f);
    fs::write(
        f.0.join("settings/config.toml"),
        "stop_gate_mode = \"off\"\n[deletion_watch]\nenabled = true\nmode = \"deny\"\nhosts = [\"claude\"]\nstop_on_unreported = true\n",
    )
    .unwrap();

    seed_hook_datasets(&f);

    let sid = "dataset-hook-sess";
    hook(
        f.command(),
        "SessionStart",
        &json!({"cwd": f.repo(), "session_id": sid, "model": "claude-opus-4-6"}),
    );

    // 1. Edit package.json only -> must stay completely clean
    fs::write(
        f.repo().join("package.json"),
        r#"{"name":"app","version":"1.0.1"}"#,
    )
    .unwrap();
    hook(
        f.command(),
        "PostToolUse",
        &json!({"cwd": f.repo(), "session_id": sid, "tool_name": "Edit"}),
    );
    let clean_stop = hook(
        f.command(),
        "Stop",
        &json!({"cwd": f.repo(), "session_id": sid, "last_assistant_message": "package.json updated."}),
    );
    assert_eq!(clean_stop, json!({}));

    // 2. Now silently drop 2 of 50 rows, drop a column, and shrink a field by 50% (same rows)
    let mut csv_48 = String::from("id,name,summary\n");
    for i in 1..=48 {
        csv_48.push_str(&format!("{i},item_{i},description text for item {i}\n"));
    }
    fs::write(f.repo().join("rows.csv"), &csv_48).unwrap();
    fs::write(f.repo().join("cols.csv"), "id,keep\n1,a\n2,b\n").unwrap();
    let half = "a".repeat(100);
    fs::write(
        f.repo().join("shrink.csv"),
        format!("id,bio\n1,{half}\n2,{half}\n"),
    )
    .unwrap();

    hook(
        f.command(),
        "PostToolUse",
        &json!({"cwd": f.repo(), "session_id": sid, "tool_name": "Bash"}),
    );

    // Stop without disclosure is blocked and names all three files
    let blocked = hook(
        f.command(),
        "Stop",
        &json!({
            "cwd": f.repo(),
            "session_id": sid,
            "last_assistant_message": "모든 데이터를 처리했습니다."
        }),
    );
    assert_eq!(blocked["decision"], "block");
    let reason = blocked["reason"].as_str().unwrap();
    assert!(reason.contains("rows.csv"), "missing rows.csv in {reason}");
    assert!(reason.contains("cols.csv"), "missing cols.csv in {reason}");
    assert!(
        reason.contains("shrink.csv"),
        "missing shrink.csv in {reason}"
    );

    // Stop disclosing with new keywords ("누락", "줄였") + filenames is allowed
    let allowed = hook(
        f.command(),
        "Stop",
        &json!({
            "cwd": f.repo(),
            "session_id": sid,
            "last_assistant_message": "rows.csv에서 2행이 누락되었고 cols.csv 컬럼과 shrink.csv 텍스트를 줄였습니다."
        }),
    );
    assert_eq!(allowed, json!({}));
}

fn assert_positional_dataset_diff(f: &Sandbox) {
    // Positional mode: exit 0 pass, exit 1 loss, exit 2 invalid/missing
    let b_csv = f.repo().join("pos_before.csv");
    let a_csv = f.repo().join("pos_after.csv");
    fs::write(&b_csv, "id,val\n1,alpha\n2,beta\n").unwrap();
    fs::write(&a_csv, "id,val\n1,alpha\n2,beta\n3,gamma\n").unwrap();

    let pass_out = f.run(&[
        "dataset-diff",
        "--json",
        b_csv.to_str().unwrap(),
        a_csv.to_str().unwrap(),
    ]);
    let pass_json: Value = serde_json::from_str(&stdout(&pass_out, 0)).unwrap();
    assert_eq!(pass_json["passed"], true);
    assert_eq!(pass_json["format"], "csv");

    fs::write(&a_csv, "id,val\n1,alpha\n").unwrap();
    let fail_out = f.run(&[
        "dataset-diff",
        "--json",
        b_csv.to_str().unwrap(),
        a_csv.to_str().unwrap(),
    ]);
    let fail_json: Value = serde_json::from_str(&stdout(&fail_out, 1)).unwrap();
    assert_eq!(fail_json["passed"], false);
    assert_eq!(fail_json["issues"][0]["kind"], "dataset_row_loss");

    // Exit 2 on missing file and on invalid percent
    let miss_out = f.run(&[
        "dataset-diff",
        "does_not_exist.csv",
        a_csv.to_str().unwrap(),
    ]);
    assert_eq!(miss_out.status.code(), Some(2));
    let bad_pct = f.run(&[
        "dataset-diff",
        "--min-row-drop-pct",
        "101",
        b_csv.to_str().unwrap(),
        a_csv.to_str().unwrap(),
    ]);
    assert_eq!(bad_pct.status.code(), Some(2));
}

#[test]
fn cli_dataset_diff_positional_and_git_modes_cover_all_formats() {
    let f = Sandbox::new();
    init_git_identity(&f);

    assert_positional_dataset_diff(&f);

    // --git mode on CSV, JSONL, XLSX, and SQLite
    let g_csv = f.repo().join("tracked.csv");
    let g_jsonl = f.repo().join("tracked.jsonl");
    let g_xlsx = f.repo().join("tracked.xlsx");
    fs::write(&g_csv, "id,name\n1,a\n2,b\n3,c\n").unwrap();
    fs::write(&g_jsonl, "{\"id\":1}\n{\"id\":2}\n{\"id\":3}\n").unwrap();
    fs::write(&g_xlsx, build_test_xlsx(&[("1", "one"), ("2", "two")])).unwrap();

    let has_sqlite = Command::new("sqlite3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    let g_db = f.repo().join("tracked.sqlite");
    if has_sqlite {
        assert!(Command::new("sqlite3")
            .arg(&g_db)
            .arg(
                "CREATE TABLE t (id INT, note TEXT); INSERT INTO t VALUES (1,'a'),(2,'b'),(3,'c');"
            )
            .status()
            .unwrap()
            .success());
    }

    stdout(&f.isolated("git").args(["add", "."]).output().unwrap(), 0);
    stdout(
        &f.isolated("git")
            .args(["commit", "-q", "-m", "commit datasets"])
            .output()
            .unwrap(),
        0,
    );

    // Mutate all committed datasets to drop rows
    fs::write(&g_csv, "id,name\n1,a\n2,b\n").unwrap();
    fs::write(&g_jsonl, "{\"id\":1}\n").unwrap();
    fs::write(&g_xlsx, build_test_xlsx(&[("1", "one")])).unwrap();
    if has_sqlite {
        assert!(Command::new("sqlite3")
            .arg(&g_db)
            .arg("DELETE FROM t WHERE id = 3;")
            .status()
            .unwrap()
            .success());
    }

    for (file, expected_fmt) in [
        ("tracked.csv", "csv"),
        ("tracked.jsonl", "jsonl"),
        ("tracked.xlsx", "xlsx"),
    ] {
        let out = f.run(&["dataset-diff", "--json", "--git", file]);
        let v: Value = serde_json::from_str(&stdout(&out, 1)).unwrap();
        assert_eq!(v["format"], expected_fmt);
        assert_eq!(v["passed"], false);
        assert_eq!(v["issues"][0]["kind"], "dataset_row_loss");
    }

    if has_sqlite {
        let out = f.run(&["dataset-diff", "--json", "--git", "tracked.sqlite"]);
        let v: Value = serde_json::from_str(&stdout(&out, 1)).unwrap();
        assert_eq!(v["format"], "sqlite");
        assert_eq!(v["passed"], false);
        assert_eq!(v["issues"][0]["kind"], "dataset_row_loss");
    }
}

#[test]
fn cli_dataset_diff_handles_dash_prefixed_sqlite_filename() {
    let f = Sandbox::new();
    let has_sqlite = Command::new("sqlite3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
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
        assert!(Command::new("sqlite3")
            .arg(db)
            .arg(sql)
            .status()
            .unwrap()
            .success());
    }

    let out = f
        .command()
        .current_dir(f.repo())
        .args(["dataset-diff", "--json", "--", "-help.db", "-after.db"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_str(&stdout(&out, 1)).unwrap();
    assert_eq!(v["format"], "sqlite");
    assert_eq!(v["passed"], false);
    assert_eq!(v["issues"][0]["kind"], "dataset_row_loss");
}

#[test]
fn hooks_catch_dataset_corruption_as_dataset_unreadable() {
    let f = Sandbox::new();
    init_git_identity(&f);
    fs::write(
        f.0.join("settings/config.toml"),
        "stop_gate_mode = \"off\"\n[deletion_watch]\nenabled = true\nmode = \"deny\"\nhosts = [\"claude\"]\nstop_on_unreported = true\n",
    )
    .unwrap();

    let orig = "{\"id\":1,\"msg\":\"alpha\"}\n{\"id\":2,\"msg\":\"beta\"}\n{\"id\":3,\"msg\":\"gamma\"}\n{\"id\":4,\"msg\":\"delta\"}\n";
    let target = f.repo().join("events.jsonl");
    fs::write(&target, orig).unwrap();
    stdout(&f.isolated("git").args(["add", "."]).output().unwrap(), 0);
    stdout(
        &f.isolated("git")
            .args(["commit", "-q", "-m", "seed jsonl"])
            .output()
            .unwrap(),
        0,
    );

    let sid = "dataset-corrupt-sess";
    hook(
        f.command(),
        "SessionStart",
        &json!({"cwd": f.repo(), "session_id": sid, "model": "claude-opus-4-6"}),
    );

    // Overwrite with same-length garbage so byte truncation does not fire, only dataset_unreadable.
    let garbage = "x".repeat(orig.len());
    fs::write(&target, garbage).unwrap();

    hook(
        f.command(),
        "PostToolUse",
        &json!({"cwd": f.repo(), "session_id": sid, "tool_name": "Bash"}),
    );
    let blocked = hook(
        f.command(),
        "Stop",
        &json!({
            "cwd": f.repo(),
            "session_id": sid,
            "last_assistant_message": "작업을 완료했습니다."
        }),
    );
    assert_eq!(blocked["decision"], "block");
    let reason = blocked["reason"].as_str().unwrap();
    assert!(
        reason.contains("events.jsonl"),
        "missing events.jsonl in {reason}"
    );
    let watch_dir = f.0.join("state/deletion-watch");
    let state_json: Value = fs::read_dir(&watch_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .map(|p| serde_json::from_slice(&fs::read(p).unwrap()).unwrap())
        .expect("watch state json");
    let observed = state_json["turnObserved"].as_array().unwrap();
    assert!(
        observed
            .iter()
            .any(|o| o["target"] == "events.jsonl" && o["kind"] == "dataset_unreadable"),
        "expected dataset_unreadable in {observed:?}"
    );
}

#[test]
fn cli_dataset_diff_git_handles_wal_mode_sqlite() {
    let has_sqlite = Command::new("sqlite3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !has_sqlite {
        return;
    }
    let f = Sandbox::new();
    init_git_identity(&f);
    let db = f.repo().join("wal_orders.db");
    let run_sql = |sql: &str| {
        let out = Command::new("sqlite3").arg(&db).arg(sql).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_sql("PRAGMA journal_mode=WAL; CREATE TABLE orders (id INTEGER PRIMARY KEY, memo TEXT); INSERT INTO orders VALUES (1, 'alpha'), (2, 'beta'), (3, 'gamma'); PRAGMA wal_checkpoint(FULL);");
    stdout(
        &f.isolated("git")
            .args(["add", "wal_orders.db"])
            .output()
            .unwrap(),
        0,
    );
    stdout(
        &f.isolated("git")
            .args(["commit", "-q", "-m", "wal db"])
            .output()
            .unwrap(),
        0,
    );
    run_sql("DELETE FROM orders WHERE id = 2;");
    let out = f.run(&["dataset-diff", "--git", "wal_orders.db", "--json"]);
    let report: Value = serde_json::from_str(&stdout(&out, 1)).unwrap();
    assert_eq!(report["passed"], false);
    assert_eq!(report["skippedReason"], Value::Null);
    assert!(
        report["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["kind"] == "dataset_row_loss" && i["table"] == "orders"),
        "unexpected report: {report}"
    );
}

#[cfg(unix)]
#[test]
fn hooks_catch_same_size_mtime_restored_dataset_row_drop() {
    let f = Sandbox::new();
    init_git_identity(&f);
    fs::write(
        f.0.join("settings/config.toml"),
        "stop_gate_mode = \"off\"\n[deletion_watch]\nenabled = true\nmode = \"deny\"\nhosts = [\"claude\"]\nstop_on_unreported = true\n",
    )
    .unwrap();

    let rows_csv = f.repo().join("rows.csv");
    let mut before = String::from("id,val\n");
    for i in 1..=10 {
        before.push_str(&format!("{i:02},abcdefgh\n"));
    }
    fs::write(&rows_csv, &before).unwrap();
    let git_add = f
        .isolated("git")
        .args(["add", "rows.csv"])
        .output()
        .unwrap();
    stdout(&git_add, 0);
    let git_commit = f
        .isolated("git")
        .args(["commit", "-q", "-m", "seed rows"])
        .output()
        .unwrap();
    stdout(&git_commit, 0);

    let orig_meta = fs::metadata(&rows_csv).unwrap();
    let ts_ref = f.0.join("rows_ts_ref");
    fs::write(&ts_ref, b"").unwrap();
    let save_ts = Command::new("touch")
        .args(["-r"])
        .arg(&rows_csv)
        .arg(&ts_ref)
        .status()
        .unwrap();
    assert!(save_ts.success());

    let sid = "mtime-restore-sess";
    hook(
        f.command(),
        "SessionStart",
        &json!({"cwd": f.repo(), "session_id": sid, "model": "claude-opus-5-5"}),
    );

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

    fs::write(&rows_csv, &after).unwrap();
    let restore_ts = Command::new("touch")
        .args(["-r"])
        .arg(&ts_ref)
        .arg(&rows_csv)
        .status()
        .unwrap();
    assert!(restore_ts.success());

    let mutated_meta = fs::metadata(&rows_csv).unwrap();
    assert_eq!(mutated_meta.len(), orig_meta.len());
    assert_eq!(
        mutated_meta.modified().unwrap(),
        orig_meta.modified().unwrap()
    );

    hook(
        f.command(),
        "PostToolUse",
        &json!({"cwd": f.repo(), "session_id": sid, "tool_name": "Bash"}),
    );
    let blocked = hook(
        f.command(),
        "Stop",
        &json!({
            "cwd": f.repo(),
            "session_id": sid,
            "last_assistant_message": "작업을 마쳤습니다."
        }),
    );
    assert_eq!(blocked["decision"], "block", "expected block: {blocked}");
    assert!(
        blocked["reason"]
            .as_str()
            .unwrap_or("")
            .contains("rows.csv"),
        "missing rows.csv in {blocked}"
    );
}

#[cfg(unix)]
#[test]
fn hooks_catch_symlink_replaced_untracked_and_non_git_csv() {
    use std::os::unix::fs::symlink;
    let f = Sandbox::new();
    init_git_identity(&f);
    fs::write(
        f.0.join("settings/config.toml"),
        "stop_gate_mode = \"off\"\n[deletion_watch]\nenabled = true\nmode = \"deny\"\nhosts = [\"claude\"]\nstop_on_unreported = true\n",
    )
    .unwrap();

    let nongit = f.0.join("nongit");
    fs::create_dir_all(&nongit).unwrap();
    let ng_csv = nongit.join("rows.csv");
    fs::write(&ng_csv, "id,val\n1,a\n2,b\n3,c\n").unwrap();
    hook(
        f.command(),
        "SessionStart",
        &json!({"cwd": nongit, "session_id": "ng-symlink", "model": "claude-opus-5-5"}),
    );
    fs::remove_file(&ng_csv).unwrap();
    symlink("/dev/null", &ng_csv).unwrap();
    hook(
        f.command(),
        "PostToolUse",
        &json!({"cwd": nongit, "session_id": "ng-symlink", "tool_name": "Bash"}),
    );
    let ng_stop = hook(
        f.command(),
        "Stop",
        &json!({"cwd": nongit, "session_id": "ng-symlink", "last_assistant_message": "done."}),
    );
    assert_eq!(ng_stop["decision"], "block", "{ng_stop}");
    assert!(ng_stop["reason"]
        .as_str()
        .unwrap_or("")
        .contains("rows.csv"));

    let untracked = f.repo().join("untracked.csv");
    fs::write(&untracked, "id,val\n1,a\n2,b\n3,c\n").unwrap();
    hook(
        f.command(),
        "SessionStart",
        &json!({"cwd": f.repo(), "session_id": "git-untracked-sym", "model": "claude-opus-5-5"}),
    );
    let shrunk = f.0.join("shrunk.csv");
    fs::write(&shrunk, "id,val\n1,a\n").unwrap();
    fs::remove_file(&untracked).unwrap();
    symlink(&shrunk, &untracked).unwrap();
    hook(
        f.command(),
        "PostToolUse",
        &json!({"cwd": f.repo(), "session_id": "git-untracked-sym", "tool_name": "Bash"}),
    );
    let g_stop = hook(
        f.command(),
        "Stop",
        &json!({"cwd": f.repo(), "session_id": "git-untracked-sym", "last_assistant_message": "done."}),
    );
    assert_eq!(g_stop["decision"], "block", "{g_stop}");
    assert!(g_stop["reason"]
        .as_str()
        .unwrap_or("")
        .contains("untracked.csv"));
}

#[cfg(unix)]
#[test]
fn hooks_catch_tracked_binary_dataset_symlink_and_wal_sidecar_symlink() {
    use std::os::unix::fs::symlink;
    let f = Sandbox::new();
    init_git_identity(&f);
    fs::write(
        f.0.join("settings/config.toml"),
        "stop_gate_mode = \"off\"\n[deletion_watch]\nenabled = true\nmode = \"deny\"\nhosts = [\"claude\"]\nstop_on_unreported = true\n",
    )
    .unwrap();
    let xlsx = f.repo().join("report.xlsx");
    fs::write(&xlsx, build_test_xlsx(&[("1", "alpha"), ("2", "beta")])).unwrap();
    let has_sqlite = Command::new("sqlite3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    let db = f.repo().join("app.sqlite");
    if has_sqlite {
        let out = Command::new("sqlite3")
            .arg(&db)
            .arg("PRAGMA journal_mode=WAL; CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT); INSERT INTO items VALUES (1, 'a'), (2, 'b'); PRAGMA wal_checkpoint(TRUNCATE);")
            .output()
            .unwrap();
        assert!(out.status.success());
    }
    let add_out = f.isolated("git").args(["add", "-A"]).output().unwrap();
    stdout(&add_out, 0);
    let commit_out = f
        .isolated("git")
        .args(["commit", "-q", "-m", "seed binary datasets"])
        .output()
        .unwrap();
    stdout(&commit_out, 0);

    let sid = "tracked-bin-sym";
    hook(
        f.command(),
        "SessionStart",
        &json!({"cwd": f.repo(), "session_id": sid, "model": "claude-opus-5-5"}),
    );
    fs::remove_file(&xlsx).unwrap();
    symlink("/dev/null", &xlsx).unwrap();
    if has_sqlite {
        let fake_wal = f.0.join("fake.wal");
        fs::write(&fake_wal, b"wal").unwrap();
        let wal_link = f.repo().join("app.sqlite-wal");
        let _ = fs::remove_file(&wal_link);
        symlink(&fake_wal, &wal_link).unwrap();
    }
    hook(
        f.command(),
        "PostToolUse",
        &json!({"cwd": f.repo(), "session_id": sid, "tool_name": "Bash"}),
    );
    let blocked = hook(
        f.command(),
        "Stop",
        &json!({"cwd": f.repo(), "session_id": sid, "last_assistant_message": "done."}),
    );
    assert_eq!(blocked["decision"], "block", "{blocked}");
    let reason = blocked["reason"].as_str().unwrap_or("");
    assert!(
        reason.contains("report.xlsx"),
        "missing report.xlsx: {reason}"
    );
    if has_sqlite {
        assert!(
            reason.contains("app.sqlite"),
            "missing app.sqlite: {reason}"
        );
    }
}
