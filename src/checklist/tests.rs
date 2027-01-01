const WEB: &[(&str, &str)] = &[
    (".gitignore", ".env\nnode_modules/\n"),
    (".env.example", "DATABASE_URL=postgres://localhost/app\n"),
    ("package.json", "{\"dependencies\": {\"next\": \"15.0.0\", \"react\": \"19.0.0\", \"next-auth\": \"5.0.0\", \"stripe\": \"16.0.0\", \"@prisma/client\": \"6.0.0\", \"argon2\": \"0.41.0\"}}"),
    ("package-lock.json", "{}"),
    ("Dockerfile", "FROM node:22-alpine\n"),
    (".github/workflows/ci.yml", "name: CI\n"),
    ("prisma/schema.prisma", "model User { id String @id @@index([id]) }\n"),
    ("app/layout.tsx", "export const metadata = { title: 'SaaS' };\nexport default function L({children}: any) { return <div>{children}</div>; }\n"),
    ("app/robots.txt", "User-agent: *\n"),
    ("app/rbac.ts", "export function hasRole(r: string) { return r === 'admin'; }\n"),
    ("app/api/webhooks/stripe/route.ts", "import Stripe from 'stripe';\nexport async function POST(req: Request) { /* constructEvent */ return new Response('ok'); }\n"),
    ("tests/auth.test.ts", "test('ok', () => {});\n"),
    ("tests/e2e/login.spec.ts", "test('e2e', () => {});\n"),
    ("docs/rollback.md", "# Rollback\nRevert deployment.\n"),
    ("public/hero.png", "fakepng"),
];
const LOOPBACK: &[(&str, &str)] = &[
    (".gitignore", ".env\ntarget/\n"),
    ("Cargo.toml", "[package]\nname = \"tool\"\n"),
    ("Cargo.lock", ""),
    ("src/main.rs", "fn main() {}\n#[cfg(test)]\nmod tests {}\n"),
    ("src/client.rs", "pub fn call() { /* reqwest::get */ }\n"),
    (
        "src/ui/server.rs",
        "fn bind() { /* TcpListener::bind validate_loopback_host 127.0.0.1 */ }\n",
    ),
    (
        "src/ui/orca.rs",
        "fn ok(u: &str) -> bool { u.starts_with(\"https://\") || u.starts_with(\"http://\") }\n",
    ),
    (
        "assets/dashboard.html",
        "<!doctype html><title>UI</title><button aria-label='ok'>x</button>\n",
    ),
    ("tests/cli.rs", "#[test]\nfn cli() {}\n"),
    (".github/workflows/ci.yml", "name: CI\n"),
    ("CHANGELOG.md", "# Changelog\n"),
];
const SWIFT: &[(&str, &str)] = &[
    (".gitignore", ".env\n.build/\n"),
    ("Package.swift", "// swift-tools-version: 6.2\n// linkerSettings: [.linkedLibrary(\"sqlite3\")]\n"),
    ("Sources/App/AppView.swift", "import SwiftUI\nlet msg = \"Select an advisor (\\(name)) and expression with guardrails\"\nlet lbl = \"accessibilityLabel\"\n"),
    ("Sources/App/Formatters.swift", "public func fmt() {}\n"),
    ("Sources/Channels/LocalCLILogin.swift", "func status() {}\n"),
    ("Sources/Core/CentralServerRBACService.swift", "let _ = \"NWListener\"\nfunc hasRole() -> Bool { true }\n"),
    ("Sources/Connectors/SecretStore.swift", "let k = \"Keychain\"\n"),
    ("Tests/AppTests.swift", "func testOk() {}\n"),
    ("CHANGELOG.md", "# Changelog\n"),
    ("skills/orchestrate/SKILL.md", "# Skill\n"),
];
const ENV: &[(&str, &str)] = &[
    (
        ".env",
        "DO_NOT_READ_TOKEN=super_secret_should_never_appear_in_output\n",
    ),
    ("src/main.rs", "fn main() {}\n"),
];

use super::*;
use crate::test_support::TempDir;
use ChecklistMode::{Dev, Release};

fn write(dir: &TempDir, name: &str, body: &str) {
    let path = dir.0.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}
fn commit(dir: &TempDir) {
    dir.git(&["add", "-A"]);
    dir.git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "commit",
        "-qm",
        "fixture",
    ]);
}
fn fixture(files: &[(&str, &str)]) -> TempDir {
    let dir = TempDir::new();
    dir.git(&["init", "-q"]);
    for (name, body) in files {
        write(&dir, name, body);
    }
    commit(&dir);
    dir
}
fn evaluate_with_key(
    dir: &TempDir,
    mode: ChecklistMode,
    base: Option<&str>,
    state: &State,
    days: i64,
    strict: bool,
    key_path: &Path,
) -> Value {
    let root = dir.0.canonicalize().unwrap();
    let r = report::evaluate_with_key(
        &root,
        mode,
        base,
        state,
        strict,
        1_700_000_000 + days * 86400,
        key_path,
    )
    .unwrap();
    serde_json::to_value(r).unwrap()
}
fn evaluate(
    dir: &TempDir,
    mode: ChecklistMode,
    base: Option<&str>,
    state: &State,
    days: i64,
    strict: bool,
) -> Value {
    let key_dir = TempDir::new();
    let key_path = key_dir.0.join("receipt.key");
    evaluate_with_key(dir, mode, base, state, days, strict, &key_path)
}
fn release(dir: &TempDir) -> Value {
    evaluate(dir, Release, None, &State::default(), 0, false)
}
fn diff(dir: &TempDir) -> Value {
    evaluate(dir, Dev, Some("HEAD~1"), &State::default(), 0, false)
}
fn status(r: &Value, id: usize) -> &str {
    r["items"][id - 1]["status"].as_str().unwrap()
}

#[test]
fn web_saas_diff_cache_and_attestation_lifecycle() {
    let dir = fixture(WEB);
    let r = release(&dir);
    assert_eq!(r["profile"], "web-saas");
    assert_eq!(r["counts"]["total"], 50);
    assert!(r["counts"]["applicable"].as_u64().unwrap() >= 48);
    assert!(r["counts"]["det_pass"].as_u64().unwrap() > 8);
    let webhook = "app/api/webhooks/stripe/route.ts";
    write(
        &dir,
        webhook,
        "// verifyWebhook\nexport async function POST() {}",
    );
    commit(&dir);
    let r = diff(&dir);
    assert!(r["counts"]["ai_needed"].as_u64().unwrap() <= 8);
    assert_eq!(status(&r, 19), "AI_NEEDED");
    assert!(
        r["token_efficiency"]["estimated_token_saving_pct"]
            .as_f64()
            .unwrap()
            >= 85.
    );
    write(
        &dir,
        "components/EmptyState.tsx",
        "export function EmptyState() { return <div>No items</div>; }",
    );
    commit(&dir);
    assert!(diff(&dir)["counts"]["ai_needed"].as_u64().unwrap() <= 6);
    let key_dir = TempDir::new();
    let key_path = key_dir.0.join("receipt.key");
    let mut state = State::default();
    let sha = repo::head(&dir.0).unwrap();
    for item in catalog().unwrap() {
        let id = item.id.to_string();
        if item.layer == "attestation" {
            state.attestations.insert(
                id,
                json!({"attested_at":"2023-11-14T22:13:20Z","sha":sha,"ttl_days":90}),
            );
        } else if matches!(item.layer.as_str(), "hybrid" | "ai_diff") {
            state.items.insert(id, json!({"verified_sha":sha}));
        }
    }
    let root = dir.0.canonicalize().unwrap();
    sign_state(&mut state, &root, &key_path).unwrap();
    let check = |days| evaluate_with_key(&dir, Release, None, &state, days, true, &key_path);
    let cached = check(89);
    assert_eq!(cached["counts"]["ai_needed"], 0);
    assert_eq!(cached["counts"]["attestation_pending"], 0);
    assert_eq!(cached["token_efficiency"]["optimized_prompt_tokens_est"], 0);
    assert_eq!(cached["release_blocked"], false);
    let expired = check(90);
    assert_eq!(status(&expired, 39), "ATTESTATION_PENDING");
    assert_eq!(expired["release_blocked"], true);
    write(&dir, "docs/note.md", "note");
    commit(&dir);
    assert_eq!(check(0)["counts"]["ai_needed"], 0);
    write(&dir, "backup.sh", "changed");
    write(&dir, webhook, "changed");
    commit(&dir);
    let changed = check(1);
    assert_eq!(status(&changed, 39), "ATTESTATION_PENDING");
    assert_eq!(status(&changed, 19), "AI_NEEDED");
    assert_eq!(status(&changed, 7), "CACHED_PASS");
}

#[test]
fn release_diff_includes_worktree_and_index_in_cache_and_attestations() {
    let dir = fixture(WEB);
    write(&dir, "backup.sh", "initial");
    commit(&dir);
    let key_dir = TempDir::new();
    let key_path = key_dir.0.join("receipt.key");
    let root = dir.0.canonicalize().unwrap();
    let sha = repo::head(&dir.0).unwrap();
    let mut state = State::default();
    state.items.insert("19".into(), json!({"verified_sha":sha}));
    state.attestations.insert(
        "39".into(),
        json!({"attested_at":"2023-11-14T22:13:20Z","sha":sha}),
    );
    sign_state(&mut state, &root, &key_path).unwrap();
    let check = |base| evaluate_with_key(&dir, Release, base, &state, 1, false, &key_path);
    let clean = check(Some("WORKTREE"));
    assert_eq!(status(&clean, 19), "CACHED_PASS");
    assert_eq!(status(&clean, 39), "ATTESTED_PASS");

    write(&dir, "app/api/webhooks/stripe/route.ts", "// verifyWebhook");
    write(&dir, "backup.sh", "changed");
    let assert_dirty = |dirty: Value| {
        assert_eq!(status(&dirty, 19), "AI_NEEDED");
        assert_eq!(status(&dirty, 39), "ATTESTATION_PENDING");
    };
    // Release mode without --diff MUST also invalidate dirty worktree items and attestations.
    assert_dirty(check(None));
    assert_dirty(check(Some("WORKTREE")));
    dir.git(&["add", "-A"]);
    assert_dirty(check(Some("worktree")));
    assert_dirty(check(Some("HEAD~1")));

    commit(&dir);
    write(&dir, "backup.sh", "changed again");
    write(&dir, "db/backup.sh", "untracked");
    let combined = check(Some("WORKTREE"));
    assert_eq!(
        combined["items"][38]["matched_files"],
        json!(["backup.sh", "db/backup.sh"])
    );
    assert_dirty(combined);
}

#[test]
fn loopback_ui_excludes_saas_and_bare_scheme() {
    let dir = fixture(LOOPBACK);
    let r = release(&dir);
    assert_eq!(r["profile"], "cli-tool+web-ui");
    for id in [
        3, 6, 8, 13, 15, 16, 18, 19, 21, 28, 31, 33, 39, 43, 44, 45, 48, 50,
    ] {
        assert_eq!(status(&r, id), "NA", "{id}");
    }
    assert_eq!(status(&r, 46), "DET_PASS");
    write(
        &dir,
        "src/ui/orca.rs",
        "// \"http://remote.invalid\"\n\"http://localhost\"\n\"http://remote.invalid\"",
    );
    assert_eq!(status(&release(&dir), 46), "DET_WARN");
}

#[test]
fn swift_desktop_sql_and_false_diff_matches() {
    let dir = fixture(SWIFT);
    let r = release(&dir);
    assert_eq!(r["profile"], "desktop-app");
    assert_eq!(status(&r, 6), "AI_NEEDED");
    assert!(r["items"][5]["reason"].as_str().unwrap().contains("미검출"));
    assert_eq!(status(&r, 17), "DET_PASS");
    for id in [8, 15, 16, 18, 21, 22, 33, 43, 44, 45, 48] {
        assert_eq!(status(&r, id), "NA", "{id}");
    }
    write(&dir, "CHANGELOG.md", "v2");
    write(&dir, "skills/orchestrate/SKILL.md", "v2");
    write(
        &dir,
        "Sources/App/Formatters.swift",
        "public func fmt() { _ = 1 }",
    );
    commit(&dir);
    let r = diff(&dir);
    for id in [10, 23, 24, 25, 32, 40] {
        assert_ne!(status(&r, id), "AI_NEEDED", "{id}");
    }
    for clause in [
        "SELECT name FROM",
        "INSERT INTO",
        "DELETE FROM",
        "UPDATE records SET",
    ] {
        write(
            &dir,
            "Sources/App/Formatters.swift",
            &format!(r#"let msg = "{clause} \(name)""#),
        );
        assert!(release(&dir)["items"][5]["reason"]
            .as_str()
            .unwrap()
            .contains("확인 필요"));
    }
}

#[test]
fn token_boundaries_and_plural_forms() {
    for (word, path, expected) in [
        ("auth", "OwnerAuthService.swift", true),
        ("view", "AppViews.swift", true),
        ("index", "Indexes.ts", true),
        ("log", "CHANGELOG", false),
        ("log", "errorLogs.ts", true),
        ("rate", "orchestrate", false),
        ("view", "Preview", false),
        ("sql", "cache_SQL.rs", true),
        ("sql", "SQLite.swift", false),
        ("sqlite", "LocalSQLiteStore.swift", true),
        ("rate", "rate2", false),
        ("log", "파일Log.swift", true),
    ] {
        assert_eq!(
            paths::word_matches(word.as_bytes(), path.as_bytes()),
            expected,
            "{path}"
        );
    }
}

#[test]
fn tracked_env_blocks_release_without_reading_and_never_caches_failures() {
    let dir = fixture(ENV);
    let mut state = State::default();
    state
        .items
        .insert("11".into(), json!({"verified_sha":repo::head(&dir.0)}));
    for mode in [Release, Dev] {
        let r = evaluate(&dir, mode, None, &state, 0, false);
        assert_eq!(status(&r, 11), "DET_FAIL");
        assert_eq!(r["release_blocked"], mode == Release);
        assert!(!r.to_string().contains("super_secret"));
    }
    for name in [
        ".env",
        ".ENV.dev",
        "auth.json",
        "credentials.json",
        "passwords.txt",
        "secrets.json",
        "secrets.toml",
        "secrets.yaml",
        "secrets.yml",
        "a.pem",
        "a.key",
        "a.p12",
        "a.pfx",
        "a.jks",
        "a.keystore",
        "a.mobileprovision",
    ] {
        assert!(validate_path(&dir.0.join(name)).is_err());
    }
}

#[test]
fn tracked_secrets_are_reported_by_path_only_and_rejected_as_state() {
    let marker = "private-fixture-content";
    let dir = fixture(&[("secrets.txt", marker), ("secrets.xml", marker)]);
    let root = dir.0.canonicalize().unwrap();
    let repo = repo::Repo::load(&root, None).unwrap();
    let report = release(&dir);
    assert_eq!(status(&report, 11), "DET_FAIL");
    assert!(!report.to_string().contains(marker));
    for name in ["secrets.txt", "secrets.xml"] {
        assert!(report["items"][10]["reason"]
            .as_str()
            .unwrap()
            .contains(name));
        assert_eq!(repo.text(name), "");
        assert!(validate_path(&root.join(name)).is_err());
    }
    for name in [
        "secrets",
        "secrets.ini",
        "secrets.conf",
        "secrets.env",
        "secrets.cfg",
        "secrets.properties",
        "nested/Secrets.prod.JSON",
        "secrets.unknown",
    ] {
        assert!(validate_path(&root.join(name)).is_err(), "{name}");
    }

    let templates = fixture(&[("secrets.example.json", "{}")]);
    let root = templates.0.canonicalize().unwrap();
    assert_eq!(status(&release(&templates), 11), "DET_PASS");
    assert_eq!(
        repo::Repo::load(&root, None)
            .unwrap()
            .text("secrets.example.json"),
        "{}"
    );
    for name in [
        "secrets.example.json",
        "secrets.template.ini",
        "secrets.sample",
        "secrets.rs",
        "secrets.md",
        "secrets.client.tsx",
        ".env.example",
        ".env.template",
        ".env.sample",
    ] {
        validate_path(&root.join(name)).unwrap();
    }
}

#[test]
fn uncanonicalized_tempdir_reads_source_text() {
    let dir = fixture(&[("main.rs", "reqwest::get")]);
    let repo = repo::Repo::load(&dir.0, None).unwrap();
    assert_eq!(repo.text("main.rs"), "reqwest::get");
    #[cfg(unix)]
    {
        let alias = TempDir::new();
        let root = alias.0.join("repo");
        std::os::unix::fs::symlink(&dir.0, &root).unwrap();
        assert_eq!(
            repo::Repo::load(&root, None).unwrap().text("main.rs"),
            "reqwest::get"
        );
    }
}

#[cfg(unix)]
#[test]
fn tracked_links_to_secrets_are_not_read_even_within_root() {
    use std::os::unix::fs::symlink;
    let dir = fixture(&[("secrets.txt", "private"), ("src/main.rs", "private")]);
    let root = dir.0.canonicalize().unwrap();
    symlink("secrets.txt", root.join("public.txt")).unwrap();
    dir.git(&["add", "public.txt"]);
    fs::rename(root.join("src"), root.join("hidden")).unwrap();
    symlink("hidden", root.join("src")).unwrap();
    let repo = repo::Repo::load(&root, None).unwrap();
    for name in ["public.txt", "src/main.rs"] {
        assert!(repo.files.iter().any(|f| f.path == name));
        assert_eq!(repo.text(name), "");
    }
}

#[test]
fn non_git_ignores_build_trees_and_reports_only_synthetic_labels() {
    let dir = TempDir::new();
    write(&dir, ".gitignore", "local/\n.env\n");
    for name in ["target/.env", "node_modules/.env", "local/.env", ".env"] {
        write(&dir, name, "");
    }
    write(&dir, ".env.example", "placeholder");
    assert_eq!(status(&release(&dir), 11), "DET_PASS");
    for token in [
        concat!("AK", "IA", "0123456789ABCDEF"),
        concat!("gh", "p_", "012345678901234567890123456789"),
        concat!("sk", "-ant-", "0123456789abcdef"),
        concat!("-----", "BEGIN RSA PRIVATE ", "KEY-----"),
    ] {
        write(&dir, "main.rs", token);
        let r = release(&dir);
        assert_eq!(status(&r, 11), "DET_FAIL");
        assert!(!r.to_string().contains(token));
    }
}

#[test]
fn classifier_patterns_and_store_labels_are_not_product_features() {
    let dir = fixture(&[
        ("Cargo.toml", "[package]"),
        ("src/profile.rs", include_str!("profile.rs")),
        ("src/checks.rs", include_str!("checks.rs")),
        (
            "src/main.rs",
            "let labels = \"orders inventory shipping ecommerce\";",
        ),
        ("icon.icns", ""),
        ("icon.ico", ""),
    ]);
    let flags = release(&dir);
    for name in [
        "has_payments",
        "has_webhooks",
        "has_rbac",
        "has_local_credentials",
        "has_images",
        "is_desktop_gui",
    ] {
        assert!(flags["capabilities"].get(name).is_none(), "{name}");
    }
    write(&dir, "src/main.rs", "import StoreKit");
    assert_eq!(release(&dir)["capabilities"]["has_payments"], true);
}

#[test]
fn error_handling_static_counts_occurrences_in_production_only() {
    let dir = fixture(&[
        (
            "src/a.rs",
            "let s = \"#[cfg(test)]\";\ninput.unwrap(); panic!(\"bad\");\n  #[cfg(test)]\nmod tests { value.unwrap(); }",
        ),
        ("src/b.swift", "let n = try! read() as! Int\nfatalError(\"bad\")\ncatch { }"),
        ("src/c.ts", "catch (err) {\n}\n  // catch {}\n/* panic!( */"),
        ("src/d.py", "except ValueError:\n    pass\n  # except: pass"),
        ("tests/b.rs", "other.unwrap();"),
    ]);
    let repo = repo::Repo::load(&dir.0, None).unwrap();
    let result = checks::run("error_handling_static", &repo);
    assert_eq!(result.0, "DET_WARN");
    assert_eq!(release(&dir)["items"][19]["reason"], result.1);
    assert_eq!(
        result.1,
        "빈 catch 또는 except pass 3건(src/b.swift, src/c.ts), 종료 위험 지점 5건(src/a.rs, src/b.swift)"
    );
}

#[test]
fn code_hygiene_static_counts_all_hits_and_limits_examples() {
    let large = "run();\n".repeat(1001);
    let dir = fixture(&[
        ("src/a.rs", &large),
        ("src/b.rs", "#[allow(dead_code)]"),
        ("src/c.js", "// eslint-disable"),
        ("src/d.swift", "// swiftlint:disable all"),
        ("src/e.ts", "// @ts-ignore\n// @ts-expect-error"),
        ("src/f.py", "run()  # noqa"),
    ]);
    let repo = repo::Repo::load(&dir.0, None).unwrap();
    let result = checks::run("code_hygiene_static", &repo);
    assert_eq!(result.0, "DET_WARN");
    assert_eq!(
        result.1,
        "1,000줄 초과 파일 1개(src/a.rs (1001줄)), 경고 억제 주석 6건(src/b.rs, src/c.js, src/d.swift)"
    );
    let r = release(&dir);
    assert_eq!(r["items"][26]["layer"], "hybrid");
    assert_eq!(r["items"][26]["reason"], result.1);
}

#[test]
fn quality_checks_ignore_own_source_comments_and_inline_tests() {
    let limit = format!(
        "{}#[cfg(test)]\r\nmod tests {{ #[allow(dead_code)] fn t() {{ input.unwrap(); }} }}",
        "run();\r\n".repeat(1000)
    );
    let dir = fixture(&[
        ("src/checks.rs", include_str!("checks.rs")),
        ("src/main.rs", &limit),
        (
            "src/app.swift",
            "  // try! f() as! Int\n /* catch {} */\n * fatalError()\n",
        ),
        ("src/app.py", "# except: pass\n"),
    ]);
    let repo = repo::Repo::load(&dir.0, None).unwrap();
    for id in ["error_handling_static", "code_hygiene_static"] {
        let (status, reason) = checks::run(id, &repo);
        assert_eq!(status, "DET_PASS", "{reason}");
    }
}

#[test]
fn rejects_forged_unsigned_tampered_null_sha_and_excessive_ttl_checklist_states() {
    let dir = fixture(WEB);
    let root = dir.0.canonicalize().unwrap();
    let sha = repo::head(&dir.0).unwrap();
    let key_dir = TempDir::new();
    let key_path = key_dir.0.join("receipt.key");

    // 1. Unsigned state JSON -> rejected as untrusted
    let mut unsigned = State::default();
    unsigned
        .items
        .insert("19".into(), json!({"verified_sha": sha}));
    unsigned.attestations.insert(
        "39".into(),
        json!({"attested_at":"2023-11-14T22:13:20Z","sha":sha,"ttl_days":30}),
    );
    let res = evaluate_with_key(&dir, Release, None, &unsigned, 1, false, &key_path);
    assert_eq!(status(&res, 19), "AI_NEEDED");
    assert_eq!(status(&res, 39), "ATTESTATION_PENDING");
    assert_eq!(res["items"][38]["reason"], "상태 파일 서명 검증 실패");

    // 2. Signed then tampered -> rejected as untrusted
    let mut tampered = State::default();
    tampered
        .items
        .insert("19".into(), json!({"verified_sha": sha}));
    tampered.attestations.insert(
        "39".into(),
        json!({"attested_at":"2023-11-14T22:13:20Z","sha":sha,"ttl_days":30}),
    );
    sign_state(&mut tampered, &root, &key_path).unwrap();
    tampered.attestations.insert(
        "39".into(),
        json!({"attested_at":"2023-11-14T22:13:20Z","sha":sha,"ttl_days":90}),
    );
    let res = evaluate_with_key(&dir, Release, None, &tampered, 1, false, &key_path);
    assert_eq!(status(&res, 19), "AI_NEEDED");
    assert_eq!(status(&res, 39), "ATTESTATION_PENDING");
    assert_eq!(res["items"][38]["reason"], "상태 파일 서명 검증 실패");

    // 3. Signed with ttl_days = 999999 or 0 -> rejected even with valid signature
    for bad_ttl in [0_i64, 366, 999_999] {
        let mut st = State::default();
        st.attestations.insert(
            "39".into(),
            json!({"attested_at":"2023-11-14T22:13:20Z","sha":sha,"ttl_days":bad_ttl}),
        );
        sign_state(&mut st, &root, &key_path).unwrap();
        let res = evaluate_with_key(&dir, Release, None, &st, 1, false, &key_path);
        assert_eq!(status(&res, 39), "ATTESTATION_PENDING", "ttl={bad_ttl}");
    }

    // 4. Signed with sha: null on git repo -> NEVER ATTESTED_PASS
    let mut null_sha = State::default();
    null_sha.attestations.insert(
        "39".into(),
        json!({"attested_at":"2023-11-14T22:13:20Z","sha":Value::Null,"ttl_days":30}),
    );
    sign_state(&mut null_sha, &root, &key_path).unwrap();
    let res = evaluate_with_key(&dir, Release, None, &null_sha, 1, false, &key_path);
    assert_eq!(status(&res, 39), "ATTESTATION_PENDING");
    assert_eq!(res["items"][38]["reason"], "오너 확인 커밋 SHA 누락");
}

#[test]
fn load_rejects_oversized_state_file_and_summary_counts_only_valid_attestations() {
    let dir = fixture(WEB);
    let root = dir.0.canonicalize().unwrap();
    let sha = repo::head(&dir.0).unwrap();
    let state_dir = TempDir::new();
    let key_dir = TempDir::new();
    let key_path = key_dir.0.join("receipt.key");

    // 1. State file exceeding MAX_STATE_BYTES (1 MiB) is rejected by load().
    let big_path = state_dir.0.canonicalize().unwrap().join("oversized.json");
    let big_payload = format!(
        "{{\"schema_version\":1,\"pad\":\"{}\"}}",
        "a".repeat((MAX_STATE_BYTES as usize) + 64)
    );
    fs::write(&big_path, big_payload).unwrap();
    let err = load(&big_path).err().expect("oversized state should fail");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("1 MiB"), "{err}");

    // 2. read_state_summary_with counts only valid non-expired attestations with valid hex SHA.
    let now = Utc::now().timestamp();
    let fresh_ts = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let expired_ts = chrono::DateTime::from_timestamp(now - 31 * 86400, 0)
        .unwrap()
        .to_rfc3339_opts(SecondsFormat::Secs, true);
    let mut items = BTreeMap::new();
    items.insert("19".into(), json!({"verified_sha": sha}));
    let mut attestations = BTreeMap::new();
    attestations.insert(
        "39".into(),
        json!({"attested_at": fresh_ts, "ttl_days": 30, "sha": sha}),
    );
    attestations.insert(
        "40".into(),
        json!({"attested_at": expired_ts, "ttl_days": 30, "sha": sha}),
    );
    attestations.insert(
        "41".into(),
        json!({"attested_at": fresh_ts, "ttl_days": 400, "sha": sha}),
    );
    attestations.insert(
        "42".into(),
        json!({"attested_at": fresh_ts, "ttl_days": 30, "sha": "not-a-hex-sha"}),
    );
    write_signed_state_for_test(&root, &state_dir.0, &key_path, items, attestations).unwrap();
    let summary = read_state_summary_with(&root, &state_dir.0, &key_path).unwrap();
    assert_eq!(summary.recorded, 1);
    assert_eq!(summary.attestations, 1);

    // 3. Unrelated commit preserves attestation in summary, whereas modifying matching file invalidates it.
    write(&dir, "docs/unrelated.md", "note\n");
    commit(&dir);
    let after_unrelated = read_state_summary_with(&root, &state_dir.0, &key_path).unwrap();
    assert_eq!(after_unrelated.attestations, 1);

    write(&dir, "backup.sh", "changed\n");
    commit(&dir);
    let after_matching = read_state_summary_with(&root, &state_dir.0, &key_path).unwrap();
    assert_eq!(after_matching.attestations, 0);

    // 4. Non-UTF-8 path in porcelain output fails closed with InvalidData.
    let bad = report::parse_porcelain_paths(b"M  src/\xffbad.rs\0").unwrap_err();
    assert_eq!(bad.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn record_enforces_max_state_bytes_before_writing() {
    let dir = fixture(WEB);
    let root = dir.0.canonicalize().unwrap();
    let state_dir = TempDir::new();
    let key_dir = TempDir::new();
    let key_path = key_dir.0.join("receipt.key");
    let state_path = state_dir
        .0
        .canonicalize()
        .unwrap()
        .join("oversized-write.json");
    let args = ChecklistArgs {
        workdir: root.clone(),
        mode: ChecklistMode::Dev,
        diff: None,
        state: Some(state_path.clone()),
        format: ChecklistFormat::Text,
        strict_p0: false,
        record_pass: None,
        attest: Some(39),
        by: "owner".into(),
        evidence: "x".repeat((MAX_STATE_BYTES as usize) + 128),
        ttl_days: 30,
    };
    let err = record_with_paths(&args, &root, &state_path, &state_dir.0, &key_path).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(!state_path.exists());
}
