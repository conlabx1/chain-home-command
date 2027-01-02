use super::*;
use crate::test_support::TempDir as Dir;
use clap::FromArgMatches;
use repo::Repo;
use ChecklistMode::{Dev, Release};

#[rustfmt::skip]
const WEB: &[(&str, &str)] = &[
    (".gitignore", ".env\nnode_modules/\n"),
    (".env.example", "DATABASE_URL=postgres://localhost/app\n"),
    ("package.json", "{\"dependencies\": {\"next\": \"15.0.0\", \"react\": \"19.0.0\", \"next-auth\": \"5.0.0\", \"stripe\": \"16.0.0\", \"@prisma/client\": \"6.0.0\", \"argon2\": \"0.41.0\"}}"),
    ("package-lock.json", "{}"), ("Dockerfile", "FROM node:22-alpine\n"),
    (".github/workflows/ci.yml", "name: CI\n"),
    ("prisma/schema.prisma", "model User { id String @id @@index([id]) }\n"),
    ("app/layout.tsx", "export const metadata = { title: 'SaaS' };\nexport default function L({children}: any) { return <div>{children}</div>; }\n"),
    ("app/robots.txt", "User-agent: *\n"),
    ("app/rbac.ts", "export function hasRole(r: string) { return r === 'admin'; }\n"),
    (WEBHOOK, "import Stripe from 'stripe';\nexport async function POST(req: Request) { /* constructEvent */ return new Response('ok'); }\n"),
    ("tests/auth.test.ts", "test('ok', () => {});\n"), ("tests/e2e/login.spec.ts", "test('e2e', () => {});\n"),
    ("docs/rollback.md", "# Rollback\nRevert deployment.\n"), ("public/hero.png", "fakepng"),
];
#[rustfmt::skip]
const LOOPBACK: &[(&str, &str)] = &[
    (".gitignore", ".env\ntarget/\n"), ("Cargo.toml", "[package]\nname = \"tool\"\n"),
    ("Cargo.lock", ""), ("src/main.rs", "fn main() {}\n#[cfg(test)]\nmod tests {}\n"),
    ("src/client.rs", "pub fn call() { /* reqwest::get */ }\n"),
    ("src/ui/server.rs", "TcpListener::bind validate_loopback_host 127.0.0.1"),
    ("src/ui/orca.rs", r#"u.starts_with("https://") || u.starts_with("http://")"#),
    ("assets/dashboard.html", "<!doctype html><title>UI</title><button aria-label='ok'>x</button>"),
    ("tests/cli.rs", "#[test]\nfn cli() {}\n"), (".github/workflows/ci.yml", "name: CI\n"),
    ("CHANGELOG.md", "# Changelog\n"),
];
#[rustfmt::skip]
const SWIFT: &[(&str, &str)] = &[
    (".gitignore", ".env\n.build/\n"),
    ("Package.swift", "// swift-tools-version: 6.2\n// linkerSettings: [.linkedLibrary(\"sqlite3\")]\n"),
    ("Sources/App/AppView.swift", "import SwiftUI\nlet msg = \"Select an advisor (\\(name)) and expression with guardrails\"\nlet lbl = \"accessibilityLabel\"\n"),
    ("Sources/App/Formatters.swift", "public func fmt() {}\n"),
    ("Sources/Channels/LocalCLILogin.swift", "func status() {}\n"),
    ("Sources/Core/CentralServerRBACService.swift", "let _ = \"NWListener\"\nfunc hasRole() -> Bool { true }\n"),
    ("Sources/Connectors/SecretStore.swift", "let k = \"Keychain\"\n"),
    ("Tests/AppTests.swift", "func testOk() {}\n"),
    ("CHANGELOG.md", "# Changelog\n"), ("skills/orchestrate/SKILL.md", "# Skill\n"),
];
fn write(dir: &Dir, name: &str, body: &str) {
    let path = dir.0.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}
fn fixture(files: &[(&str, &str)]) -> Dir {
    let dir = Dir::new();
    dir.git(&["init", "-q"]);
    for (name, body) in files {
        write(&dir, name, body);
    }
    dir.commit_all("fixture");
    dir
}
fn eval(d: &Dir, m: ChecklistMode, base: Option<&str>, s: &State, days: i64, key: &Path) -> Value {
    let root = d.0.canonicalize().unwrap();
    let now = 1_700_000_000 + days * 86400;
    let r = report::evaluate_with_key(&root, m, base, s, true, now, key).unwrap();
    serde_json::to_value(r).unwrap()
}
fn release(d: &Dir) -> Value {
    eval(d, Release, None, &State::default(), 0, Path::new(""))
}
fn diff(d: &Dir) -> Value {
    eval(d, Dev, Some("HEAD~1"), &State::default(), 0, Path::new(""))
}
fn status(r: &Value, id: usize) -> &str {
    r["items"][id - 1]["status"].as_str().unwrap()
}
fn reason(r: &Value, id: usize) -> &str {
    r["items"][id - 1]["reason"].as_str().unwrap()
}

const WEBHOOK: &str = "app/api/webhooks/stripe/route.ts";
const BACKUP: &str = "backup.sh";

fn web_state(dir: &Dir) -> State {
    let mut state = State::default();
    let sha = repo::head(&dir.0).unwrap();
    let att = json!({"attested_at":"2023-11-14T22:13:20Z","sha":sha,"ttl_days":90});
    for item in catalog().unwrap() {
        let id = item.id.to_string();
        match item.layer.as_str() {
            "attestation" => state.attestations.insert(id, att.clone()),
            "hybrid" | "ai_diff" => state.items.insert(id, json!({"verified_sha":sha})),
            _ => None,
        };
    }
    state
}

#[test]
fn web_saas_diff_cache_and_attestation_lifecycle() {
    let dir = fixture(WEB);
    let r = release(&dir);
    assert_eq!(r["profile"], "web-saas");
    assert_eq!(r["counts"]["total"], 50);
    assert!(r["counts"]["applicable"].as_u64().unwrap() >= 48);
    assert!(r["counts"]["det_pass"].as_u64().unwrap() > 8);
    write(&dir, WEBHOOK, "// verifyWebhook");
    dir.commit_all("webhook");
    let r = diff(&dir);
    assert!(r["counts"]["ai_needed"].as_u64().unwrap() <= 8);
    assert_eq!(status(&r, 19), "AI_NEEDED");
    let stats = &r["token_efficiency"];
    assert!(stats["estimated_token_saving_pct"].as_f64().unwrap() >= 85.);
    write(&dir, "components/EmptyState.tsx", "<div>No items</div>");
    dir.commit_all("fixture");
    assert!(diff(&dir)["counts"]["ai_needed"].as_u64().unwrap() <= 6);
    let keys = Dir::new();
    let key_path = keys.0.join("receipt.key");
    let root = dir.0.canonicalize().unwrap();
    for case in ["unsigned", "tamper", "null", "0", "366", "999999"] {
        let mut state = web_state(&dir);
        let entry = state.attestations.get_mut("39").unwrap();
        entry["ttl_days"] = json!(case.parse::<u32>().unwrap_or(30));
        if case == "null" {
            entry["sha"] = Value::Null;
        }
        if case != "unsigned" {
            sign_state(&mut state, &root, &key_path).unwrap();
        }
        if case == "tamper" {
            state.attestations.get_mut("39").unwrap()["ttl_days"] = json!(90);
        }
        let r = eval(&dir, Release, None, &state, 1, &key_path);
        assert_eq!(status(&r, 39), "ATTESTATION_PENDING", "{case}");
        if matches!(case, "unsigned" | "tamper") {
            assert_eq!(status(&r, 19), "AI_NEEDED");
            assert_eq!(reason(&r, 39), "상태 파일 서명 검증 실패");
        } else if case == "null" {
            assert_eq!(reason(&r, 39), "오너 확인 커밋 SHA 누락");
        }
    }
    let mut state = web_state(&dir);
    sign_state(&mut state, &root, &key_path).unwrap();
    let check = |days| eval(&dir, Release, None, &state, days, &key_path);
    let cached = check(89);
    assert_eq!(cached["counts"]["ai_needed"], 0);
    assert_eq!(cached["counts"]["attestation_pending"], 0);
    assert_eq!(cached["token_efficiency"]["optimized_prompt_tokens_est"], 0);
    assert_eq!(cached["release_blocked"], false);
    let expired = check(90);
    assert_eq!(status(&expired, 39), "ATTESTATION_PENDING");
    assert_eq!(expired["release_blocked"], true);
    write(&dir, "docs/note.md", "note");
    dir.commit_all("fixture");
    assert_eq!(check(0)["counts"]["ai_needed"], 0);
    write(&dir, BACKUP, "changed");
    write(&dir, WEBHOOK, "changed");
    dir.commit_all("fixture");
    let changed = check(1);
    assert_eq!(status(&changed, 7), "CACHED_PASS");
    let dirty = |r: &Value| {
        assert_eq!(status(r, 19), "AI_NEEDED");
        assert_eq!(status(r, 39), "ATTESTATION_PENDING");
    };
    dirty(&changed);
    let mut state = web_state(&dir);
    let backup = state.attestations.get_mut("39").unwrap();
    backup.as_object_mut().unwrap().remove("ttl_days");
    sign_state(&mut state, &root, &key_path).unwrap();
    let check = |base| eval(&dir, Release, base, &state, 1, &key_path);
    let clean = check(Some("WORKTREE"));
    assert_eq!(status(&clean, 19), "CACHED_PASS");
    assert_eq!(status(&clean, 39), "ATTESTED_PASS");
    write(&dir, WEBHOOK, "// verifyWebhook");
    write(&dir, BACKUP, "dirty");
    for base in [None, Some("WORKTREE"), Some("worktree"), Some("HEAD~1")] {
        if base == Some("worktree") {
            dir.git(&["add", "-A"]);
        }
        dirty(&check(base));
    }
    dir.commit_all("fixture");
    write(&dir, BACKUP, "changed again");
    write(&dir, "db/backup.sh", "untracked");
    let combined = check(Some("WORKTREE"));
    let matched = &combined["items"][38]["matched_files"];
    assert_eq!(matched, &json!([BACKUP, "db/backup.sh"]));
    dirty(&combined);
}

#[test]
fn profiles_and_sql_interpolation() {
    let dir = fixture(LOOPBACK);
    let r = release(&dir);
    assert_eq!(r["profile"], "cli-tool+web-ui");
    #[rustfmt::skip]
    let na = [3, 6, 8, 13, 15, 16, 18, 19, 21, 28, 31, 33, 39, 43, 44, 45, 48, 50];
    assert!(na.into_iter().all(|id| status(&r, id) == "NA"));
    assert_eq!(status(&r, 46), "DET_PASS");
    let http = "// \"http://remote.invalid\"\n\"http://localhost\"\n\"http://remote.invalid\"";
    write(&dir, "src/ui/orca.rs", http);
    assert_eq!(status(&release(&dir), 46), "DET_WARN");
    let dir = fixture(SWIFT);
    let r = release(&dir);
    assert_eq!(r["profile"], "desktop-app");
    assert_eq!(status(&r, 6), "AI_NEEDED");
    assert!(reason(&r, 6).contains("미검출"));
    assert_eq!(status(&r, 17), "DET_PASS");
    for id in [8, 15, 16, 18, 21, 22, 33, 43, 44, 45, 48] {
        assert_eq!(status(&r, id), "NA", "{id}");
    }
    let swift = "Sources/App/Formatters.swift";
    for path in ["CHANGELOG.md", "skills/orchestrate/SKILL.md", swift] {
        write(&dir, path, "v2");
    }
    dir.commit_all("fixture");
    let r = diff(&dir);
    let ids = [10, 23, 24, 25, 32, 40];
    assert!(ids.into_iter().all(|id| status(&r, id) != "AI_NEEDED"));
    let clauses = "SELECT name FROM|INSERT INTO|DELETE FROM|UPDATE records SET";
    for clause in clauses.split('|') {
        let source = format!(r#"let msg = "{clause} \(name)""#);
        write(&dir, swift, &source);
        assert!(reason(&release(&dir), 6).contains("확인 필요"));
    }
}

#[test]
fn token_boundaries_and_plural_forms() {
    let yes = "auth:OwnerAuthService.swift view:AppViews.swift index:Indexes.ts log:errorLogs.ts
        sql:cache_SQL.rs sqlite:LocalSQLiteStore.swift log:파일Log.swift";
    let no = "log:CHANGELOG rate:orchestrate view:Preview sql:SQLite.swift rate:rate2";
    for (cases, expected) in [(yes, true), (no, false)] {
        for case in cases.split_whitespace() {
            let (word, path) = case.split_once(':').unwrap();
            let hit = paths::word_matches(word.as_bytes(), path.as_bytes());
            assert_eq!(hit, expected, "{case}");
        }
    }
}

#[test]
fn tracked_env_blocks_release_without_reading_and_never_caches_failures() {
    let marker = "super_secret";
    let files = [".env", "secrets.txt", "secrets.xml"];
    let [a, b, c] = files.map(|p| (p, marker));
    let dir = fixture(&[a, b, c, ("src/main.rs", "reqwest::get")]);
    let mut state = State::default();
    let sha = repo::head(&dir.0);
    state.items.insert("11".into(), json!({"verified_sha":sha}));
    let repo = Repo::load(&dir.0, None).unwrap();
    for mode in [Release, Dev] {
        let r = eval(&dir, mode, None, &state, 0, Path::new(""));
        assert_eq!(status(&r, 11), "DET_FAIL");
        assert_eq!(r["release_blocked"], mode == Release);
        assert!(!r.to_string().contains(marker));
        for name in files {
            assert!(reason(&r, 11).contains(name));
            assert_eq!(repo.text(name), "");
        }
    }
    assert_eq!(repo.text("src/main.rs"), "reqwest::get");
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let alias = Dir::new();
        let root = alias.0.join("repo");
        symlink(&dir.0, &root).unwrap();
        let linked = Repo::load(&root, None).unwrap();
        assert_eq!(linked.text("src/main.rs"), "reqwest::get");
        symlink("secrets.txt", root.join("public.txt")).unwrap();
        dir.git(&["add", "public.txt"]);
        fs::rename(root.join("src"), root.join("hidden")).unwrap();
        symlink("hidden", root.join("src")).unwrap();
        let repo = Repo::load(&root, None).unwrap();
        for name in ["public.txt", "src/main.rs"] {
            assert!(repo.files.iter().any(|f| f.path == name));
            assert_eq!(repo.text(name), "");
        }
    }
    let forbidden=".env .ENV.dev auth.json credentials.json passwords.txt secrets.json secrets.toml secrets.yaml secrets.yml
        a.pem a.key a.p12 a.pfx a.jks a.keystore a.mobileprovision secrets.txt secrets.xml secrets secrets.ini
        secrets.conf secrets.env secrets.cfg secrets.properties nested/Secrets.prod.JSON secrets.unknown";
    let allowed="secrets.example.json secrets.template.ini secrets.sample secrets.rs secrets.md secrets.client.tsx
        .env.example .env.template .env.sample";
    let root = dir.0.canonicalize().unwrap();
    for (names, valid) in [(forbidden, false), (allowed, true)] {
        for name in names.split_whitespace() {
            assert_eq!(validate_path(&root.join(name)).is_ok(), valid, "{name}");
        }
    }
    let example = "secrets.example.json";
    let dir = Dir::new();
    write(&dir, ".gitignore", "local/\n.env\n*.skip\n");
    write(&dir, "a/.gitignore", "*.skip\n!visible.skip\n");
    write(&dir, "b/.gitignore", "*.skip\n");
    let paths = "target/.env node_modules/.env local/.env .env a/visible.skip b/visible.skip";
    for name in paths.split_whitespace() {
        write(&dir, name, "");
    }
    write(&dir, example, "{}");
    let repo = Repo::load(&dir.0, None).unwrap();
    assert_eq!(status(&release(&dir), 11), "DET_PASS");
    assert_eq!(repo.text(example), "{}");
    let visible = |name: &str| repo.files.iter().any(|f| f.path == name);
    assert!(visible("a/visible.skip") && !visible("b/visible.skip"));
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
    let tests = "#[cfg(test)]\r\nmod tests { #[allow(dead_code)] fn t() { input.unwrap(); } }";
    let limit = "run();\r\n".repeat(1000) + tests;
    #[rustfmt::skip]
    let files: &[(&str,&str)]=&[
        ("src/app.swift", "  // try! f() as! Int\n /* catch {} */\n * fatalError()\n"), ("src/app.py", "# except: pass\n"),
        ("Cargo.toml","[package]"), ("icon.icns",""), ("icon.ico",""),
        ("src/profile.rs",include_str!("profile.rs")), ("src/checks.rs",include_str!("checks.rs")),
        ("src/limit.rs",&limit), ("src/main.rs",r#""orders inventory shipping ecommerce""#),
    ];
    let dir = fixture(files);
    let caps = &release(&dir)["capabilities"];
    let absent =
        "has_payments has_webhooks has_rbac has_local_credentials has_images is_desktop_gui";
    assert!(absent.split_whitespace().all(|key| caps.get(key).is_none()));
    write(&dir, "src/main.rs", "import StoreKit");
    assert_eq!(release(&dir)["capabilities"]["has_payments"], true);
    let repo = Repo::load(&dir.0, None).unwrap();
    for id in ["error_handling_static", "code_hygiene_static"] {
        assert_eq!(checks::run(id, &repo).0, "DET_PASS");
    }
}

#[test]
fn quality_counts_and_example_limits() {
    let large = "run();\n".repeat(1001);
    let crashes="let s = \"#[cfg(test)]\";\ninput.unwrap(); panic!(\"bad\");\n  #[cfg(test)]\nmod tests { value.unwrap(); }";
    #[rustfmt::skip]
    let files: &[(&str,&str)] = &[
        ("src/a.rs", crashes),
        ("src/b.swift", "try! read() as! Int\nfatalError(\"bad\")\ncatch { }"),
        ("src/c.ts", "catch (err) {\n}\n  // catch {}\n/* panic!( */"),
        ("src/d.py", "except ValueError:\n    pass\n  # except: pass"),
        ("tests/b.rs", "other.unwrap();"), ("src/large.rs", &large),
        ("src/b.rs", "#[allow(dead_code)]"), ("src/c.js", "// eslint-disable"),
        ("src/d.swift", "// swiftlint:disable all"), ("src/f.py", "run()  # noqa"),
        ("src/e.ts", "// @ts-ignore\n// @ts-expect-error"),
    ];
    let dir = fixture(files);
    let errors="빈 catch 또는 except pass 3건(src/b.swift, src/c.ts), 종료 위험 지점 5건(src/a.rs, src/b.swift)";
    let hygiene="1,000줄 초과 파일 1개(src/large.rs (1001줄)), 경고 억제 주석 6건(src/b.rs, src/c.js, src/d.swift)";
    let r = release(&dir);
    assert_eq!(r["items"][26]["layer"], "hybrid");
    let repo = Repo::load(&dir.0, None).unwrap();
    let errors = (20, "error_handling_static", errors);
    for (id, name, want) in [errors, (27, "code_hygiene_static", hygiene)] {
        let (status, msg) = checks::run(name, &repo);
        assert_eq!(status, "DET_WARN");
        assert_eq!(msg, want);
        assert_eq!(reason(&r, id), msg);
    }
}

#[test]
fn load_rejects_oversized_state_file_and_summary_counts_only_valid_attestations() {
    let dir = fixture(WEB);
    let root = dir.0.canonicalize().unwrap();
    let sha = repo::head(&dir.0).unwrap();
    let state_dir = Dir::new();
    let key_path = state_dir.0.join("receipt.key");
    let state_path = state_dir.0.canonicalize().unwrap().join("state.json");
    let pad = "a".repeat(MAX_STATE_BYTES as usize + 128);
    let payload = json!({"schema_version":1,"pad":pad});
    fs::write(&state_path, payload.to_string()).unwrap();
    let err = load(&state_path).err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("1 MiB"));
    fs::remove_file(&state_path).unwrap();
    let matches = ChecklistArgs::augment_args(clap::Command::new("test")).get_matches_from([
        "test",
        "--attest",
        "39",
        "--evidence",
        &pad,
    ]);
    let args = ChecklistArgs::from_arg_matches(&matches).unwrap();
    let err = record_with_paths(&args, &root, &state_path, &state_dir.0, &key_path).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(!state_path.exists());
    let items = BTreeMap::from([("19".into(), json!({"verified_sha":sha}))]);
    let mut entries = BTreeMap::new();
    #[rustfmt::skip]
    let rows=[(39, 0, 30, sha.as_str()), (40, 31, 30, &sha),
              (41, 0, 400, &sha), (42, 0, 30, "not-a-hex-sha")];
    for (id, days, ttl, head) in rows {
        let at = (Utc::now() - chrono::Duration::days(days)).to_rfc3339();
        let entry = json!({"attested_at":at,"ttl_days":ttl,"sha":head});
        entries.insert(id.to_string(), entry);
    }
    write_signed_state_for_test(&root, &state_dir.0, &key_path, items, entries).unwrap();
    let summary = || read_state_summary_with(&root, &state_dir.0, &key_path).unwrap();
    let s = summary();
    assert_eq!((s.recorded, s.attestations), (1, 1));
    for (file, n) in [("docs/unrelated.md", 1), (BACKUP, 0)] {
        write(&dir, file, "changed");
        dir.commit_all("edit");
        assert_eq!(summary().attestations, n);
    }
    let bad = report::parse_porcelain_paths(b"M  src/\xffbad.rs\0").unwrap_err();
    assert_eq!(bad.kind(), io::ErrorKind::InvalidData);
}
