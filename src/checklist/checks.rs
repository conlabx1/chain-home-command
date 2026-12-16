use super::repo::{example, forbidden, File, Repo};
use regex::Regex;
use std::path::Path;
pub(super) type Outcome = (&'static str, String);
fn pass(s: impl Into<String>) -> Outcome {
    ("DET_PASS", s.into())
}
fn warn(s: impl Into<String>) -> Outcome {
    ("DET_WARN", s.into())
}
fn fail(s: impl Into<String>) -> Outcome {
    ("DET_FAIL", s.into())
}

fn secrets_scan(repo: &Repo) -> Outcome {
    let paths: Vec<_> = repo
        .files
        .iter()
        .filter(|f| forbidden(Path::new(&f.path)))
        .take(5)
        .map(|f| f.path.as_str())
        .collect();
    if !paths.is_empty() {
        return fail(format!(
            "민감/환경 파일이 git 추적에 포함됨: {}",
            paths.join(", ")
        ));
    }
    let patterns = [
        ("AWS Access Key", rx!(r"\bAK[I]A[0-9A-Z]{16}\b")),
        ("GitHub Token", rx!(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
        ("API Key", rx!(r"\bsk[-][a]nt-[A-Za-z0-9_-]{16,}\b")),
        (
            "Stripe Live Key",
            rx!(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"),
        ),
        (
            "Private Key PEM",
            rx!(concat!(
                "-----",
                "BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE ",
                "KEY-----"
            )),
        ),
        (
            "Slack Token",
            rx!(r"\bxox[baprs]-[0-9]{10,}-[A-Za-z0-9-]{10,}\b"),
        ),
    ];
    let hits: Vec<_> = repo
        .files
        .iter()
        .filter(|f| !f.test)
        .filter_map(|f| {
            patterns
                .iter()
                .find(|(_, re)| re.is_match(&f.text))
                .map(|(label, _)| format!("{} ({label})", f.path))
        })
        .take(5)
        .collect();
    if hits.is_empty() {
        pass("추적 중인 .env/키 파일 및 하드코딩 시크릿 패턴 0건")
    } else {
        fail(format!("고신뢰 시크릿 패턴 발견: {}", hits.join(", ")))
    }
}

fn env_config(repo: &Repo) -> Outcome {
    let mut notes = Vec::new();
    if rx!(r"(^|\n)\s*\.env(\*|\s|$)").is_match(repo.text(".gitignore")) {
        notes.push(".gitignore .env 제외");
    }
    if repo.files.iter().any(|f| example(f.name())) {
        notes.push(".env 예제 템플릿 존재");
    }
    if repo
        .files
        .iter()
        .any(|f| rx!(r"(?i)child_env|config\.[a-z]+$").is_match(&f.path))
    {
        notes.push("환경 필터/설정 모듈 존재");
    }
    if !notes.is_empty() {
        pass(notes.join(", "))
    } else if repo.contains(rx!(
        r"\b(env::var|process\.env|os\.environ|ProcessInfo\.processInfo\.environment)\b"
    )) {
        warn("환경 변수 사용이 있으나 .gitignore .env 제외 또는 .env.example 미확인")
    } else {
        pass("직접 환경 변수 의존 최소")
    }
}

fn cors_config(repo: &Repo) -> Outcome {
    let mut creds = Vec::new();
    let mut wildcard = Vec::new();
    for f in repo
        .code()
        .filter(|f| rx!(r"Access-Control-Allow-Origin[^;\n]*\*").is_match(&f.text))
    {
        let hits = if rx!(r"(?i)Access-Control-Allow-Credentials[^;\n]*true|credentials:\s*true")
            .is_match(&f.text)
        {
            &mut creds
        } else {
            &mut wildcard
        };
        if hits.len() < 4 {
            hits.push(f.path.as_str());
        }
    }
    if !creds.is_empty() {
        fail(format!(
            "CORS 와일드카드(*)와 credentials=true 동시 사용: {}",
            creds.join(", ")
        ))
    } else if !wildcard.is_empty() {
        warn(format!(
            "CORS 와일드카드(*) 응답 헤더 존재: {}",
            wildcard.join(", ")
        ))
    } else if repo.contains(rx!(
        r"validate_loopback_host|allowedOrigins|ALLOWED_ORIGINS|Access-Control-Allow-Origin"
    )) {
        pass("루프백/허용 오리진 검증 확인")
    } else {
        pass("개방형 CORS 와일드카드 설정 미검출")
    }
}

fn https_static(repo: &Repo) -> Outcome {
    let url = rx!(r#"['"\x60]http://([a-zA-Z0-9.-]+(?::\d+)?(?:/[^'"\x60\s]*)?)['"\x60]"#);
    let mut hits = Vec::new();
    'files: for f in repo.code() {
        for line in f.text.lines().map(str::trim) {
            if !line.contains("http://")
                || is_comment(line)
                || line.to_ascii_lowercase().contains("xmlns")
            {
                continue;
            }
            for m in url.captures_iter(line) {
                let host = m[1]
                    .split(['/', ':'])
                    .next()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if matches!(
                    host.as_str(),
                    "localhost"
                        | "127.0.0.1"
                        | "0.0.0.0"
                        | "example.com"
                        | "example.org"
                        | "www.w3.org"
                        | "w3.org"
                ) || host.ends_with(".local")
                    || host.contains("schemas.")
                {
                    continue;
                }
                hits.push(format!("{}: http://{:.48}", f.path, &m[1]));
                if hits.len() == 4 {
                    break 'files;
                }
                break;
            }
        }
    }
    if hits.is_empty() {
        pass("비테스트 코드에서 평문 외부 http:// 엔드포인트 미검출")
    } else {
        warn(format!(
            "평문 http:// 하드코딩 URL 확인 필요: {}",
            hits.join(", ")
        ))
    }
}

fn deps_scan(repo: &Repo) -> Outcome {
    let locks: Vec<_> = repo
        .files
        .iter()
        .map(File::name)
        .filter(|n| {
            matches!(
                *n,
                "Cargo.lock"
                    | "package-lock.json"
                    | "pnpm-lock.yaml"
                    | "yarn.lock"
                    | "Package.resolved"
                    | "poetry.lock"
                    | "uv.lock"
                    | "go.sum"
                    | "Gemfile.lock"
            )
        })
        .take(3)
        .collect();
    let mut reasons = Vec::new();
    if !locks.is_empty() {
        reasons.push(format!("락파일({})", locks.join(", ")));
    }
    let swift = repo.text("Package.swift");
    if !swift.is_empty() && !swift.contains(".package(") {
        reasons.push("Swift 외부 원격 패키지 0건".into());
    }
    if repo
        .files
        .iter()
        .any(|f| f.lower.contains("sbom") || f.lower.contains("audit"))
    {
        reasons.push("SBOM/감사 파일 존재".into());
    }
    if reasons.is_empty() {
        warn("의존성 락파일 또는 SBOM 미확인")
    } else {
        pass(reasons.join(", "))
    }
}

fn sqli_static(repo: &Repo) -> Outcome {
    let pair = rx!(
        r"(?is)SELECT\s+.{1,80}\bFROM\b|INSERT\s+INTO\b|UPDATE\s+[A-Za-z_][A-Za-z0-9_]*\s+SET\b|DELETE\s+FROM\b"
    );
    let literal = rx!(r#"(?is)(format!\s*\(\s*|f)?"([^"]*)"|\x60([^\x60]*)\x60"#);
    let hits: Vec<_> = repo
        .code()
        .filter(|f| {
            literal.captures_iter(&f.text).any(|m| {
                let Some(literal) = m.get(2).or_else(|| m.get(3)) else {
                    return false;
                };
                let text = literal.as_str();
                let Some(found) = pair.find(text) else {
                    return false;
                };
                let tail = &text[found.end()..];
                if m.get(3).is_some() {
                    return tail.contains("\x24{");
                }
                tail.contains(r"\(")
                    || m.get(1).is_some_and(|prefix| {
                        tail.contains(if prefix.as_str().len() == 1 {
                            "{"
                        } else {
                            "{}"
                        })
                    })
            })
        })
        .take(5)
        .map(|f| f.path.as_str())
        .collect();
    if hits.is_empty() {
        pass("비테스트 코드에서 문자열 보간 SQL 패턴 미검출")
    } else {
        warn(format!(
            "문자열 보간 형태 SQL 의심 구문 확인 필요: {}",
            hits.join(", ")
        ))
    }
}

fn prod_text(file: &File) -> &str {
    if !file.lower.ends_with(".rs") {
        return &file.text;
    }
    let marker = concat!("#[cfg", "(test)]");
    let len = file
        .text
        .split_inclusive('\n')
        .take_while(|line| !line.trim_start().starts_with(marker))
        .map(str::len)
        .sum::<usize>();
    &file.text[..len]
}

fn is_comment(line: &str) -> bool {
    let line = line.trim_start();
    ["//", "#", "/*", "*"].iter().any(|p| line.starts_with(p))
}

#[derive(Default)]
struct Findings {
    count: usize,
    examples: Vec<String>,
}

impl Findings {
    fn record(&mut self, hits: usize, example: impl FnOnce() -> String) {
        self.count += hits;
        if hits > 0 && self.examples.len() < 4 {
            self.examples.push(example());
        }
    }
}

fn quality_result(clean: &str, groups: [(&str, &str, Findings); 2]) -> Outcome {
    let mut notes = Vec::new();
    for (index, (label, unit, hits)) in groups.iter().enumerate() {
        if hits.count == 0 {
            continue;
        }
        // Share four example slots, reserving up to two for the other category.
        let reserved = groups[1 - index].2.examples.len().min(2);
        let paths = &hits.examples[..hits.examples.len().min(4 - reserved)];
        notes.push(format!(
            "{label} {}{unit}({})",
            hits.count,
            paths.join(", ")
        ));
    }
    if notes.is_empty() {
        pass(clean)
    } else {
        warn(notes.join(", "))
    }
}

fn error_handling_static(repo: &Repo) -> Outcome {
    let silent = rx!(r"catch\s*(?:\([^)]*\))?\s*\{\s*\}|except(?:\s+[^:\n]+)?:\s*pass\b");
    let crash = rx!(r"\.unw[r]ap\(\)|pan[i]c!\(|\btr[y]!|\ba[s]!|\bfatal[E]rror\(");
    let mut swallowed = Findings::default();
    let mut crashes = Findings::default();
    for file in repo.code() {
        let text = prod_text(file);
        let failures = silent
            .find_iter(text)
            .filter(|hit| {
                let prefix = &text[..hit.start()];
                !is_comment(prefix.rsplit_once('\n').map_or(prefix, |(_, line)| line))
            })
            .count();
        swallowed.record(failures, || file.path.clone());
        let points = text
            .lines()
            .filter(|line| !is_comment(line))
            .map(|line| crash.find_iter(line).count())
            .sum();
        crashes.record(points, || file.path.clone());
    }
    quality_result(
        "비테스트 코드에서 빈 catch 및 종료 위험 지점 0건",
        [
            ("빈 catch 또는 except pass", "건", swallowed),
            ("종료 위험 지점", "건", crashes),
        ],
    )
}

fn code_hygiene_static(repo: &Repo) -> Outcome {
    let suppression = rx!(
        r"#\[all[o]w\(|eslint[-]disable|@ts[-]ignore|@ts[-]expect[-]error|#\s*noq[a]\b|swiftlint[:]disable"
    );
    let mut large = Findings::default();
    let mut suppressed = Findings::default();
    for file in repo.code() {
        let text = prod_text(file);
        let lines = text.lines().count();
        if lines > 1000 {
            large.record(1, || format!("{} ({}줄)", file.path, lines));
        }
        let hits = text
            .lines()
            .map(|line| suppression.find_iter(line).count())
            .sum();
        suppressed.record(hits, || file.path.clone());
    }
    quality_result(
        "1,000줄 초과 파일 및 경고 억제 주석 0건",
        [
            ("1,000줄 초과 파일", "개", large),
            ("경고 억제 주석", "건", suppressed),
        ],
    )
}

pub(super) fn run(id: &str, repo: &Repo) -> Outcome {
    let signal = |re: &Regex, yes: &str, no: &str| {
        if repo.contains(re) {
            pass(yes)
        } else {
            warn(no)
        }
    };
    let count = |re: &Regex| repo.files.iter().filter(|f| re.is_match(&f.path)).count();
    let list = |re: &Regex, n: usize| {
        repo.files
            .iter()
            .filter(|f| re.is_match(&f.path))
            .take(n)
            .map(|f| f.path.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    match id {
        "secrets_scan" => secrets_scan(repo),
        "env_config" => env_config(repo),
        "cors_config" => cors_config(repo),
        "xss_static" => {
            let risky = rx!(
                r"\.(?:innerHTML|outerHTML)\s*=|dangerouslySetInnerHTML|v-html\s*=|document\.write\("
            );
            let hits: Vec<_> = repo
                .code()
                .filter(|f| risky.is_match(&f.text))
                .take(5)
                .map(|f| f.path.as_str())
                .collect();
            if hits.is_empty() {
                signal(
                    rx!(r"(?i)Content-Security-Policy"),
                    "위험 DOM API 미사용 및 CSP 헤더 확인",
                    "위험 DOM API는 없으나 명시적 Content-Security-Policy 미확인",
                )
            } else {
                warn(format!(
                    "비이스케이프 DOM 삽입 API 확인 필요: {}",
                    hits.join(", ")
                ))
            }
        }
        "sqli_static" => sqli_static(repo),
        "https_static" => https_static(repo),
        "deps_scan" => deps_scan(repo),
        "image_opt" => {
            let hits: Vec<_> = repo
                .files
                .iter()
                .filter(|f| f.image && f.size > 500 * 1024)
                .take(5)
                .map(|f| format!("{} ({}KB)", f.path, f.size / 1024))
                .collect();
            if hits.is_empty() {
                pass("500KB 초과 비압축 이미지 0건")
            } else {
                warn(format!("500KB 초과 이미지 존재: {}", hits.join(", ")))
            }
        }
        "seo_static" => match (
            repo.files.iter().any(File::seo),
            repo.contains(rx!(
                r#"<title>|export\s+const\s+metadata|generateMetadata|<meta\s+name=["']description"#
            )),
        ) {
            (true, true) => pass("robots/sitemap 및 메타데이터 확인"),
            (false, false) => warn("메타데이터 또는 robots/sitemap 중 일부 누락"),
            _ => warn("메타데이터 또는 robots/sitemap 미확인"),
        },
        "unit_tests" => {
            let n = repo.files.iter().filter(|f| f.test).count()
                + repo
                    .code()
                    .filter(|f| {
                        prod_text(f).len() != f.text.len() || f.text.contains("unittest.TestCase")
                    })
                    .count();
            if n > 0 {
                pass(format!("단위 테스트/검증 모듈 {n}개 확인"))
            } else {
                fail("단위 테스트 파일 또는 인라인 테스트 미발견")
            }
        }
        "integration_tests" => {
            let n = count(rx!(
                r"(?i)^tests/|integration|selftest|DebugUXSelfTest|check$"
            ));
            if n > 0 {
                pass(format!("통합/CLI/셀프테스트 {n}건 확인"))
            } else {
                warn("별도 통합 테스트 스위트 미확인")
            }
        }
        "e2e_tests" => {
            let hits = list(
                rx!(r"(?i)e2e|playwright|cypress|tests/cli/ui|uxselftest"),
                3,
            );
            if hits.is_empty() {
                warn("E2E/UI 자동 테스트 미확인")
            } else {
                pass(format!("UI/E2E 흐름 테스트 존재: {hits}"))
            }
        }
        "security_tests" => {
            let n = count(rx!(
                r"(?i)static_audit|pii-scan|\.tla$|security|auth.*test|guard"
            ));
            if n > 0 {
                pass(format!("보안 감사/PII/형식명세 파일 {n}건 확인"))
            } else {
                warn("전담 보안 테스트 또는 정적 감사 규칙 미확인")
            }
        }
        "ci_cd" => {
            let n = count(rx!(r"^\.github/workflows/"))
                + repo
                    .files
                    .iter()
                    .filter(|f| matches!(f.name(), "check" | "Makefile" | ".gitlab-ci.yml"))
                    .count();
            if n > 0 {
                pass(format!("워크플로/체크 스크립트 {n}개 확인"))
            } else {
                warn("CI/CD 워크플로 또는 ./check 스크립트 미확인")
            }
        }
        "api_security_static" => signal(
            rx!(
                r"(?i)(validate_loopback_host|Host|bearer|authorization|hmac|X-API-Key|clean_with_credentials)"
            ),
            "호스트/인증/자격증명 분리 경계 흔적 확인(세부 로직 AI 검토 권장)",
            "명시적 API 인증/호스트 검증 키워드 미확인",
        ),
        "auth_static" => signal(
            rx!(r"(?i)(keychain|SecItem|secretstore|getSession|verify|jwt|oauth|token)"),
            "인증/토큰 모듈 존재",
            "명시적 인증/토큰 가드 미확인",
        ),
        "db_perms_static" => signal(
            rx!(r"(?i)(0o?600|chmod|RLSEnabled|ROW LEVEL SECURITY|GRANT |PosixPermissions)"),
            "파일 권한(0600) 또는 DB RLS 설정 확인",
            "DB 최소 권한/파일 0600 제한 코드 미확인",
        ),
        "session_static" => signal(
            rx!(r"(?i)httpOnly.*true|sameSite|Max-Age|expiresIn"),
            "HttpOnly/SameSite/만료 설정 확인",
            "세션 쿠키 보안 플래그 미확인",
        ),
        "password_hash_static" => signal(
            rx!(r"(?i)\b(argon2|bcrypt|scrypt|pbkdf2)\b"),
            "적응형 비밀번호 해시(Argon2/bcrypt/scrypt) 확인",
            "적응형 비밀번호 해시 라이브러리 미확인",
        ),
        "webhook_sig_static" => signal(
            rx!(r"(?i)(constructEvent|timingSafeEqual|constant_time|hmac|x-hub-signature|svix)"),
            "웹훅 서명/상수 시간 검증 확인",
            "웹훅 서명 검증 로직 미확인",
        ),
        "caching_static" => signal(
            rx!(r"(?i)(CACHE_TTL|Cache-Control|max-age|ttl|backoff|expires)"),
            "캐시 TTL/헤더 설정 확인",
            "명시적 캐싱 TTL 설정 미확인",
        ),
        "error_logging" => signal(
            rx!(r"(eprintln!|Logger\(|os_log|tracing::|console\.error|redact|pii)"),
            "오류 로깅 경로 확인",
            "오류 로깅 구현 미확인",
        ),

        "crypto_static" => {
            let weak: Vec<_> = repo
                .code()
                .filter(|f| {
                    rx!(r"\b(MD5|SHA1|Insecure\.MD5|createCipher\()").is_match(&f.text)
                        && !rx!(r"(?i)ETag|cache|checksum").is_match(&f.text)
                })
                .take(4)
                .map(|f| f.path.as_str())
                .collect();
            if weak.is_empty() {
                signal(
                    rx!(
                        r"CryptoKit|AES\.GCM|ChaChaPoly|SecItem|TLS|https://|rustls|ring::|sha2::Sha256"
                    ),
                    "표준 암호화/TLS 구성 확인",
                    "암호화 라이브러리 흔적 미확인",
                )
            } else {
                warn(format!(
                    "구식 해시/암호 API 사용 확인 필요: {}",
                    weak.join(", ")
                ))
            }
        }
        "error_handling_static" => error_handling_static(repo),
        "code_hygiene_static" => code_hygiene_static(repo),
        "a11y_static" => {
            let n = repo
                .code()
                .filter(|f| {
                    rx!(r"accessibilityLabel|accessibilityIdentifier|aria-|role=|alt=|<label")
                        .is_match(&f.text)
                })
                .count();
            if n > 0 {
                pass(format!("접근성 속성 적용 파일 {n}개 확인"))
            } else {
                warn("ARIA/accessibilityLabel 속성 미확인")
            }
        }
        "db_index_static" => {
            if repo.files.iter().any(|f| {
                (f.code || f.lower.ends_with(".sql") || f.lower.ends_with(".prisma"))
                    && rx!(r"(?i)CREATE\s+INDEX|@@index|index\(|PRAGMA").is_match(&f.text)
            }) {
                pass("DB 인덱스 정의 확인")
            } else {
                warn("명시적 CREATE INDEX/@@index 미확인")
            }
        }
        "rollback_docs" => {
            let hits = list(
                rx!(r"(^|/)(RELEASING|CHANGELOG|RUNBOOK)\.md$|(?i:rollback)"),
                4,
            );
            if hits.is_empty() {
                warn("롤백/릴리스 복구 문서 미확인")
            } else {
                pass(format!("릴리스/복구 문서 존재: {hits}"))
            }
        }
        _ => unreachable!("unknown embedded check {id}"),
    }
}
