use super::Severity;
use regex::Regex;
use std::{path::Path, sync::LazyLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LangMask(u16);

// Each language has a single stable bit, report label and set of extensions.
macro_rules! languages {
    ($($variant:ident, $mask:ident, $bit:literal, $label:literal, $($ext:literal)|+;)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Language { $($variant = $bit,)* }

        impl LangMask {
            $(pub const $mask: Self = Self(1 << $bit);)*
        }

        impl Language {
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $label,)* }
            }
            fn from_extension(ext: &str) -> Option<Self> {
                match ext { $($($ext)|+ => Some(Self::$variant),)* _ => None }
            }
        }
    };
}

languages! {
    Rust,   RUST,   0, "rust",   "rs";
    Swift,  SWIFT,  1, "swift",  "swift";
    Kotlin, KOTLIN, 2, "kotlin", "kt" | "kts";
    JsTs,   JS_TS,  3, "js_ts",  "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "mts" | "cts";
    Html,   HTML,   4, "html",   "html" | "htm" | "vue" | "svelte";
    Python, PYTHON, 5, "python", "py" | "pyw";
    Go,     GO,     6, "go",     "go";
    Shell,  SHELL,  7, "shell",  "sh" | "bash" | "zsh";
}

impl Language {
    pub const fn mask(self) -> LangMask {
        LangMask(1 << self as u16)
    }

    pub fn from_path(rel: &str, first_line: Option<&str>) -> Option<Self> {
        let ext = Path::new(rel)
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        if let Some(lang) = ext.as_deref().and_then(Self::from_extension) {
            return Some(lang);
        }
        first_line.and_then(|line| {
            let t = line.trim();
            let rest = t.strip_prefix("#!")?.trim();
            let mut parts = rest.split_whitespace();
            let prog = parts.next()?;
            let name = Path::new(prog).file_name()?.to_str()?;
            let interp = if name == "env" {
                let next = parts.find(|a| !a.starts_with('-') && !a.contains('='))?;
                Path::new(next).file_name()?.to_str()?
            } else {
                name
            };
            if interp.starts_with("python") {
                Some(Self::Python)
            } else if matches!(interp, "sh" | "bash" | "zsh" | "dash" | "ksh") {
                Some(Self::Shell)
            } else {
                None
            }
        })
    }
}

impl LangMask {
    pub const ALL: Self = Self(0x00FF);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, lang: Language) -> bool {
        (self.0 & lang.mask().0) != 0
    }
}

pub struct BugRule {
    pub id: &'static str,
    pub category: &'static str,
    pub severity: Severity,
    pub languages: LangMask,
    pub skip_tests: bool,
    pub title_ko: &'static str,
    pub why_ko: &'static str,
    pub fix_ko: &'static str,
    pub matcher: Option<&'static LazyLock<Regex>>,
}

pub(crate) fn compile(pat: &str) -> Regex {
    Regex::new(pat).unwrap_or_else(|e| panic!("invalid bug_check regex: {e}"))
}

macro_rules! patterns {
    ($($name:ident: $pat:literal),* $(,)?) => {
        $(pub(crate) static $name: LazyLock<Regex> = LazyLock::new(|| compile($pat));)*
    };
}

patterns! {
    RE_EMPTY_CATCH: r"\bcatch\b(?:\s*\([^)]*\))?(?:\s+[A-Za-z_][\w.\s]*)?\s*\{\s*\}",
    RE_CATCH_OPEN: r"\bcatch\b(?:\s*\([^)]*\))?(?:\s+[A-Za-z_][\w.\s]*)?\s*\{\s*$",
    RE_PY_BARE_EXCEPT: r"^\s*except\s*:",
    RE_PY_EXCEPT_INLINE_PASS: r"^\s*except\b[^:]*:\s*(?:pass|\.\.\.)\s*$",
    RE_PY_EXCEPT_HEAD: r"^\s*except\b[^:]*:\s*$",
    RE_SWIFT_TRY_OPT: r"\b_\s*=\s*try\?",
    RE_RUST_RESULT_DISCARD: r"\blet\s+_\s*=.*\b(?:write|write_all|remove_file|remove_dir|remove_dir_all|rename|send|try_send|flush|sync_all|sync_data|kill|set_permissions|create_dir|create_dir_all)\s*\(",
    RE_RUST_UNWRAP: r"\.(?:unwrap\s*\(\s*\)|expect\s*\()",
    RE_SWIFT_FORCE: r"\b(?:try|as)!",
    RE_KOTLIN_NONNULL: r"!!",
    RE_TS_ANY_OR_CHAIN: r"\bas\s+any\b|!\.[A-Za-z_$][\w$]*(?:\([^)]*\))?[^\n;]*!\.",
    RE_RUST_PANIC_TODO: r"\b(?:todo|unimplemented)!\s*\(",
    RE_SWIFT_FATAL: r"\bfatalError\s*\(",
    RE_KOTLIN_TODO_CALL: r"\b[T]ODO\s*\(",
    RE_GO_PANIC: r"\bpanic\s*\(",
    RE_RUST_BYTE_SLICE: r"&([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*(?:[0-9A-Za-z_]+\s*)?\.\.=?[0-9A-Za-z_]+\s*\]",
    RE_PY_OPEN: r"(?:^|[^.\w])open\s*\(",
    RE_SWIFT_DATE_FMT: r"\bDateFormatter\s*\(\s*\)",
    RE_JS_LOCALE_STR: r"\.toLocale(?:Date|Time)?String\s*\(",
    RE_PY_LOCALE_FMT: r"\bstr[fp]time\s*\([^)]*%[xXcbaBA]",
    RE_RUST_UNCHECKED_UTF8: r"\bfrom_utf8_unchecked\b",
    RE_SWIFT_UNCHECKED_SENDABLE: r"@unchecked\s+Sendable\b|\bnonisolated\s*\(\s*unsafe\s*\)",
    RE_SWIFT_MAIN_SYNC_SLEEP: r"\bDispatchQueue\.main\.sync\b|\bThread\.sleep\s*\(",
    RE_RUST_BLOCKING_IO: r"\b(?:std::)?thread::sleep\s*\(|\bstd::fs::",
    RE_JS_ASYNC_PROMISE: r"\bnew\s+Promise\s*\(\s*async\b",
    RE_JS_SYNC_IO: r"\b(?:readFileSync|writeFileSync|execSync)\s*\(",
    RE_PY_ASYNC_BLOCKING: r"\btime\.sleep\s*\(|\brequests\.(?:get|post|put|delete|patch|head|request)\s*\(",
    RE_PY_REQUESTS: r"\brequests\.(?:get|post|put|delete|patch|head|request)\s*\(",
    RE_SHELL_CURL: r"(?:^|[;&|(\s])curl(?:\s|$)",
    RE_RUST_REQWEST_BLOCKING: r"\breqwest::blocking::(?:get|post)\s*\(",
    RE_GO_HTTP_DEFAULT: r"\bhttp\.(?:Get|Post|Head)\s*\(",
    RE_UNBOUNDED_READ: r"\.read_to_(?:end|string)\s*\(|\b(?:io|ioutil)\.ReadAll\s*\(",
    RE_PY_SUBPROC: r"\bsubprocess\.(?:run|check_output|check_call)\s*\(",
    RE_JS_SYNC_PROC: r"\b(?:execSync|spawnSync)\s*\(",
    RE_INFINITE_LOOP: r"\bwhile\s*\(\s*true\s*\)|\bwhile\s+True\s*:|\bloop\s*\{",
    RE_SQL_KEYWORDS: r#"(?i)\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+[A-Za-z0-9_."`]+\s+SET|DELETE\s+FROM)\b"#,
    RE_PY_SHELL_TRUE: r"\bshell\s*=\s*True\b",
    RE_JS_EXEC_DYNAMIC: r"\b(?:exec|execSync)\s*\([^)]*(?:\$\{|\+)",
    RE_SH_DASH_C: r#"\b(?:ba|z)?sh\b[^\n]*-c\b|"(?:ba|z)?sh"[^\n]*"-c""#,
    RE_DOM_XSS: r"\.innerHTML\s*=|\bdangerouslySetInnerHTML\b|\bdocument\.write\s*\(|\beval\s*\(|\bnew\s+Function\s*\(",
    RE_BIND_ALL_IFACE: r#"["']0\.0\.0\.0(?::\d+)?["']"#,
    RE_TLS_DISABLED: r#"\bverify\s*=\s*False\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|danger_accept_invalid_certs\s*\(\s*true\s*\)|InsecureSkipVerify\s*:\s*true|\bcurl\b[^\n]*(?:\s-k(?:\s|$)|\s--insecure(?:\s|$))"#,
    RE_PY_UNSAFE_DESER: r"\b(?:pickle|marshal)\.loads?\s*\(|\byaml\.load\s*\(",
    RE_EXISTS_CALL: r"(?:\.exists|os\.path\.exists|fileExists)\s*\(",
    RE_ARCHIVE_EXTRACT: r"\.(?:extractall|unpack)\s*\(",
    RE_WORLD_WRITABLE: r"\bchmod\s+(?:-[A-Za-z]+\s+)*0?(?:777|666)\b|(?:from_mode|set_mode|os\.chmod|FileMode)\s*\([^\n)]*\b0o?(?:777|666)\b",
    RE_SHELL_UNQUOTED_RM: r"\brm\s+[^\n]*-(?:[A-Za-z]*r[A-Za-z]*f|[A-Za-z]*f[A-Za-z]*r)[^\n]*\s\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})",
    RE_RUST_UNSAFE: r#"\bunsafe\s*(?:\{|(?:extern\s+(?:"[^"]+"\s+)?)?fn\b)"#,
    RE_FFI_RAW_PTR: r"\b(?:CString|Box)::from_raw\s*\(|\bUnsafeMutablePointer\s*\(|\.assumingMemoryBound\s*\(",
    RE_JS_LEAK_HOOK: r"\b(?:setInterval|addEventListener)\s*\(",
    RE_SWIFT_OBSERVER: r"\b(?:addObserver\s*\(\s*forName:|Timer\.scheduledTimer\s*\()",
    RE_NAN_COMPARE: r#"(?:==|!=|===|!==)\s*(?:NaN\b|f(?:32|64)::NAN\b|(?:Float|Double)\.nan\b|float\s*\(\s*['"]nan['"]\s*\))|(?:NaN\b|f(?:32|64)::NAN\b|(?:Float|Double)\.nan\b|float\s*\(\s*['"]nan['"]\s*\))\s*(?:==|!=|===|!==)"#,
    RE_JS_TYPEOF_OR_SORT: r#"\btypeof\b[^\n]*(?:===?|!==?)\s*["'](?:undefind|undefiend|fuction|funtion|strng|numbr|objct|bolean|boolen|sybol|bignt)["']|\.sort\s*\(\s*\)"#,
    RE_TRIVIAL_BOOL_COND: r"\bif\b[^\n]*(?:\|\|\s*true\b|&&\s*false\b|\bor\s+True\b|\band\s+False\b)",
    RE_SAME_IDENT_EQ: r#"(?:^|[^.\w])([A-Za-z_][A-Za-z0-9_]*)\s*(?:===?|!==?)\s*([A-Za-z_][A-Za-z0-9_]*)(?:[^.(\w'"]|$)"#,
    RE_LEFTOVER_DEBUGGER: r"^\s*debugger\s*;?\s*$|\bbreakpoint\s*\(\s*\)|\bpdb\.set_trace\s*\(\s*\)|\bdbg!\s*\(",
}

// The array length checks the registry size at compile time. Regexes remain lazy.
macro_rules! registry {
    ($($id:literal, $cat:literal, $sev:ident, $first:ident $(| $lang:ident)*, $skip:literal, $re:expr =>
        $title:literal, $why:literal, $fix:literal;)*) => {
        static RULES: [BugRule; 42] = [$(BugRule {
            id: $id, category: $cat, severity: Severity::$sev,
            languages: LangMask::$first$(.union(LangMask::$lang))*,
            skip_tests: $skip, matcher: $re, title_ko: $title, why_ko: $why, fix_ko: $fix,
        }),*];
    };
}

registry! {
    "err_empty_catch", "error_handling", P1, JS_TS | SWIFT | KOTLIN | GO, false, Some(&RE_EMPTY_CATCH) =>
        "오류를 아무 처리 없이 삼키는 빈 catch 블록",
        "실패 원인이 기록되지 않고 정상 흐름처럼 계속 진행되어 숨은 장애를 만듭니다.",
        "오류를 로그로 남기거나 호출자에게 반환하고, 의도된 무시라면 이유와 복구 동작을 명시하세요.";
    "err_python_bare_except_pass", "error_handling", P1, PYTHON, false, Some(&RE_PY_BARE_EXCEPT) =>
        "예외 종류를 가리지 않거나 무시하는 Python except 문",
        "시스템 종료 신호나 예기치 않은 버그까지 조용히 삼켜 문제 추적을 어렵게 만듭니다.",
        "구체적인 예외 타입을 지정하고 로그 출력이나 복구 처리를 추가하세요.";
    "err_swift_try_optional_discard", "error_handling", P2, SWIFT, true, Some(&RE_SWIFT_TRY_OPT) =>
        "실패 결과를 버리는 Swift `_ = try?` 구문",
        "작업이 실패해도 원인을 알 수 없어 데이터 저장 누락이나 상태 불일치가 생길 수 있습니다.",
        "`do { try ... } catch`로 오류를 기록하거나 상위 함수로 전달하세요.";
    "err_rust_result_discard", "error_handling", P2, RUST, true, Some(&RE_RUST_RESULT_DISCARD) =>
        "중요 입출력 Result 반환값을 버리는 `let _ =` 구문",
        "파일 쓰기, 삭제, 전송, 권한 변경 실패를 놓쳐 데이터가 깨지거나 부분 반영될 수 있습니다.",
        "`?` 연산자로 오류를 전파하거나 `if let Err(e) = ...`로 실패를 기록하고 복구하세요.";
    "err_shell_missing_strict_mode", "error_handling", P1, SHELL, false, None =>
        "오류 즉시 중단 설정(`set -e`)이 빠진 셸 스크립트",
        "중간 명령이 실패해도 뒤 명령이 그대로 실행되어 잘못된 경로에 쓰거나 삭제할 위험이 있습니다.",
        "스크립트 상단에 `set -euo pipefail` 또는 `set -e`를 추가하세요.";
    "crash_rust_unwrap", "crash_unwrap", P1, RUST, true, Some(&RE_RUST_UNWRAP) =>
        "운영 코드에서 앱을 즉시 종료시킬 수 있는 `.unwrap()`/`.expect()`",
        "예상 밖의 입력이나 외부 오류 한 건으로 전체 프로세스가 즉시 패닉 종료됩니다.",
        "`?`, `ok_or_else`, `unwrap_or_else` 등으로 안전하게 오류를 반환하거나 기본 처리하세요.";
    "crash_swift_force_try_or_cast", "crash_unwrap", P1, SWIFT, true, Some(&RE_SWIFT_FORCE) =>
        "실패 시 앱을 강제 종료하는 Swift `try!`/`as!`",
        "예외가 발생하거나 타입이 다르면 복구 기회 없이 앱이 즉시 크래시합니다.",
        "`do/catch`의 `try` 또는 안전한 옵셔널 캐스팅 `as?`와 `guard let`으로 바꾸세요.";
    "crash_kotlin_nonnull_assert", "crash_unwrap", P1, KOTLIN, true, Some(&RE_KOTLIN_NONNULL) =>
        "null일 때 즉시 크래시하는 Kotlin `!!` 강제 단언",
        "값이 비어 있는 순간 `NullPointerException`으로 화면이나 작업이 중단됩니다.",
        "안전 호출 `?.`, 엘비스 연산자 `?:`, 또는 `requireNotNull`로 대체하세요.";
    "crash_ts_any_or_nonnull_chain", "crash_unwrap", P2, JS_TS, true, Some(&RE_TS_ANY_OR_CHAIN) =>
        "타입 안전망을 우회하는 `as any` 또는 연쇄 `!.` 단언",
        "컴파일러가 누락된 속성이나 undefined 접근을 잡지 못해 실행 중 화면 오류가 납니다.",
        "구체적인 타입 가드나 옵셔널 체이닝(`?.`)과 기본값(`??`)을 사용하세요.";
    "crash_panic_or_fatal_in_prod", "crash_unwrap", P1, RUST | SWIFT | KOTLIN | GO, true, None =>
        "운영 코드에 남은 미구현 매크로 또는 강제 종료 호출",
        "해당 분기에 도달하면 사용자 요청 처리 도중 프로그램이 즉시 비정상 종료됩니다.",
        "실제 구현을 채우거나 복구 가능한 오류 값을 반환하도록 변경하세요.";
    "enc_rust_byte_slice_panic", "encoding_locale", P1, RUST, true, Some(&RE_RUST_BYTE_SLICE) =>
        "한글·이모지 중간을 자르면 패닉하는 Rust 문자열 바이트 슬라이싱",
        "멀티바이트 UTF-8 문자의 경계가 아닌 바이트 인덱스로 자르면 실행 중 즉시 패닉합니다.",
        "`chars().take(n)`, `is_char_boundary`, 또는 `.get(..n)`을 사용해 문자 경계를 지키세요.";
    "enc_python_open_missing_utf8", "encoding_locale", P2, PYTHON, true, Some(&RE_PY_OPEN) =>
        "문자 인코딩(`encoding=\"utf-8\"`)이 빠진 Python 텍스트 파일 열기",
        "운영체제 기본 로케일이 다르면 한글 파일 읽기·쓰기 시 `UnicodeDecodeError`가 발생합니다.",
        "`open(..., encoding=\"utf-8\")`처럼 인코딩을 명시하세요.";
    "enc_locale_dependent_formatter", "encoding_locale", P2, SWIFT | PYTHON | JS_TS, true, None =>
        "기기 언어 설정에 따라 결과가 달라지는 날짜·숫자 포맷터",
        "사용자 기기 로케일이 바뀌면 날짜 파싱이나 문자열 비교가 갑자기 실패합니다.",
        "고정 로케일(`en_US_POSIX`)이나 ISO-8601 표준 포맷을 지정하세요.";
    "enc_lossy_unchecked_utf8", "encoding_locale", P0, RUST, true, Some(&RE_RUST_UNCHECKED_UTF8) =>
        "UTF-8 검증을 건너뛰는 위험한 `from_utf8_unchecked` 호출",
        "잘못된 바이트가 들어오면 Rust 메모리 안전성이 깨지고 정의되지 않은 동작이 발생합니다.",
        "`String::from_utf8` 또는 `std::str::from_utf8`로 검증 후 오류를 처리하세요.";
    "conc_swift_unchecked_sendable", "concurrency", P1, SWIFT, true, Some(&RE_SWIFT_UNCHECKED_SENDABLE) =>
        "동시성 안전 검사를 끄는 `@unchecked Sendable`/`nonisolated(unsafe)`",
        "여러 스레드가 동시에 값을 바꿀 때 데이터 경합이나 간헐적 크래시가 숨어듭니다.",
        "`actor`, 불변 값 타입(`struct`), 또는 명시적 락으로 스레드 안전성을 보장하세요.";
    "conc_swift_main_sync_or_sleep", "concurrency", P1, SWIFT, true, Some(&RE_SWIFT_MAIN_SYNC_SLEEP) =>
        "메인 스레드 교착·멈춤을 유발하는 `DispatchQueue.main.sync`/`Thread.sleep`",
        "이미 메인 스레드에서 호출되면 영구 교착(데드락)이 나고, 화면이 그대로 얼어붙습니다.",
        "`DispatchQueue.main.async`, `@MainActor`, 또는 `Task.sleep`으로 비동기 처리하세요.";
    "conc_rust_blocking_in_async", "concurrency", P1, RUST, true, Some(&RE_RUST_BLOCKING_IO) =>
        "비동기 함수 안에서 스레드를 막는 동기 sleep 또는 동기 파일 I/O",
        "비동기 런타임 워커 스레드를 점유해 다른 모든 요청 처리가 멈추거나 지연됩니다.",
        "비동기 타이머·파일 API나 전용 블로킹 풀(`spawn_blocking`)로 분리하세요.";
    "conc_js_sync_io_or_async_promise", "concurrency", P2, JS_TS, true, None =>
        "이벤트 루프를 막는 동기 I/O 또는 `new Promise(async ...)` 안티패턴",
        "동기 I/O는 서버 응답을 멈추고, `new Promise(async)` 내부 예외는 reject되지 않아 묻힙니다.",
        "`fs.promises` 비동기 API와 일반 `async/await` 함수를 사용하세요.";
    "conc_python_async_blocking", "concurrency", P1, PYTHON, true, Some(&RE_PY_ASYNC_BLOCKING) =>
        "Python `async def` 안에서 이벤트 루프를 막는 `time.sleep`/`requests`",
        "동기 대기가 실행되는 동안 같은 이벤트 루프의 다른 비동기 작업이 전부 정지합니다.",
        "`await asyncio.sleep(...)`과 `httpx`/`aiohttp` 같은 비동기 클라이언트를 사용하세요.";
    "bound_http_missing_timeout", "bounds_timeout", P1, PYTHON | RUST | GO | SHELL, true, None =>
        "시간 제한(timeout)이 없는 외부 HTTP 요청",
        "상대 서버가 응답하지 않으면 작업이 끝없이 대기하며 워커나 앱이 멈춰 버립니다.",
        "요청마다 명시적 타임아웃(`timeout=`, `--max-time`, `http.Client{Timeout}`)을 설정하세요.";
    "bound_unbounded_read", "bounds_timeout", P2, RUST | GO | PYTHON, true, Some(&RE_UNBOUNDED_READ) =>
        "최대 크기 제한 없이 전체를 메모리에 읽는 입력 처리",
        "예상보다 큰 파일이나 악의적 응답을 읽을 때 메모리가 고갈되어 프로세스가 종료됩니다.",
        "`.take(MAX)` 또는 `io.LimitReader`로 읽을 최대 바이트 상한을 먼저 거세요.";
    "bound_subprocess_missing_timeout", "bounds_timeout", P1, PYTHON | JS_TS, true, None =>
        "실행 시간 제한이 없는 외부 프로세스 호출",
        "자식 명령이 입력을 기다리거나 멈추면 상위 프로그램도 영원히 끝나지 않습니다.",
        "`timeout=` 옵션을 지정하고 시간 초과 시 정리 로직을 넣으세요.";
    "bound_infinite_loop_no_exit", "bounds_timeout", P2, ALL, true, Some(&RE_INFINITE_LOOP) =>
        "탈출 조건이 보이지 않는 무한 반복문",
        "종료 조건이나 최대 반복 상한이 없으면 CPU를 100% 점유한 채 멈출 수 있습니다.",
        "명확한 `break`/`return` 조건과 최대 반복 횟수 상한을 함께 두세요.";
    "sec_sql_string_interpolation", "security_web", P0, RUST | PYTHON | JS_TS | SWIFT | KOTLIN | GO, true, Some(&RE_SQL_KEYWORDS) =>
        "문자열 조합으로 만든 SQL 쿼리(SQL 인젝션 위험)",
        "사용자 입력에 따옴표나 SQL 구문이 섞이면 데이터베이스 조회·변조·삭제가 가능합니다.",
        "문자열 결합 대신 바인드 파라미터(`?`, `$1`, `:name`)를 사용하세요.";
    "sec_shell_injection", "security_web", P0, PYTHON | JS_TS | RUST | SWIFT | GO, true, None =>
        "동적 문자열을 셸로 직접 실행하는 명령 주입 위험",
        "파일명이나 입력값에 `;`, `|`, `$()`가 포함되면 임의 시스템 명령이 실행됩니다.",
        "`shell=False`로 인자 배열을 전달하고 문자열을 셸 명령으로 조립하지 마세요.";
    "sec_dom_xss_innerhtml", "security_web", P0, JS_TS | HTML, true, Some(&RE_DOM_XSS) =>
        "스크립트 실행 위험이 있는 `innerHTML`/`eval`/`document.write`",
        "검증되지 않은 텍스트가 HTML·자바스크립트로 해석되어 계정 탈취(XSS)로 이어집니다.",
        "`textContent`나 안전한 DOM API를 쓰고, `eval`/`new Function`을 제거하세요.";
    "sec_bind_all_interfaces", "security_web", P1, ALL, true, Some(&RE_BIND_ALL_IFACE) =>
        "모든 네트워크 인터페이스(`0.0.0.0`)에 서버를 여는 설정",
        "로컬 전용 서비스가 같은 네트워크의 외부 기기에도 노출될 수 있습니다.",
        "외부 공개가 꼭 필요한 경우가 아니라면 `127.0.0.1` 루프백으로 제한하세요.";
    "sec_tls_verify_disabled", "security_web", P0, ALL, true, Some(&RE_TLS_DISABLED) =>
        "HTTPS 인증서 검증을 끄는 설정",
        "중간자 공격자가 통신 내용을 훔쳐보거나 변조해도 경고 없이 통과됩니다.",
        "인증서 검증 비활성화 옵션을 제거하고 신뢰할 수 있는 인증서를 등록하세요.";
    "sec_unsafe_deserialization", "security_web", P0, PYTHON, true, Some(&RE_PY_UNSAFE_DESER) =>
        "임의 코드 실행이 가능한 안전하지 않은 역직렬화(`pickle`/`yaml.load`)",
        "조작된 파일이나 네트워크 데이터를 읽는 순간 악성 코드가 실행될 수 있습니다.",
        "`json` 또는 `yaml.safe_load` / `yaml.load(..., Loader=yaml.SafeLoader)`를 사용하세요.";
    "fs_symlink_blind_exists", "filesystem_integrity", P2, RUST | PYTHON | SWIFT | GO, true, Some(&RE_EXISTS_CALL) =>
        "심볼릭 링크 확인 없이 `.exists()` 직후 파일 삭제",
        "심볼릭 링크를 따라가 의도치 않은 원본 파일이나 디렉터리를 건드릴 수 있습니다.",
        "`symlink_metadata`/`lstat`/`is_symlink`로 대상 유형을 먼저 확인하세요.";
    "fs_archive_path_traversal", "filesystem_integrity", P0, RUST | PYTHON | GO | KOTLIN, true, Some(&RE_ARCHIVE_EXTRACT) =>
        "경로 검증 없이 압축을 푸는 Zip Slip 위험(`extractall`/`unpack`)",
        "압축 파일 안에 `../` 경로가 있으면 지정 폴더 밖의 중요 파일을 덮어쓸 수 있습니다.",
        "각 항목의 최종 경로가 대상 디렉터리 내부인지 검사한 뒤 압축을 푸세요.";
    "fs_world_writable_perms", "filesystem_integrity", P0, ALL, true, Some(&RE_WORLD_WRITABLE) =>
        "모든 사용자에게 쓰기 권한을 여는 `777`/`666` 권한 설정",
        "같은 기기의 다른 계정이나 프로세스가 파일과 스크립트를 임의로 변조할 수 있습니다.",
        "실행 파일은 `0o755`, 일반 파일은 `0o644`, 민감한 파일은 `0o600`을 사용하세요.";
    "fs_shell_unquoted_rm", "filesystem_integrity", P0, SHELL, true, Some(&RE_SHELL_UNQUOTED_RM) =>
        "따옴표 없이 변수를 넘기는 위험한 `rm -rf $VAR`",
        "변수에 공백이나 비정상 값이 들어가면 의도치 않은 상위 경로까지 삭제될 수 있습니다.",
        "변수를 반드시 큰따옴표(`rm -rf \"${VAR:?}\"`)로 감싸고 비어 있는지 검증하세요.";
    "ffi_rust_unsafe_no_safety_comment", "memory_ffi_leak", P1, RUST, true, Some(&RE_RUST_UNSAFE) =>
        "`SAFETY:` 근거 주석이 빠진 Rust `unsafe` 블록/함수",
        "왜 메모리 안전성이 보장되는지 기록이 없으면 이후 수정 시 쉽게 메모리 오류가 생깁니다.",
        "바로 위 3줄 이내에 `// SAFETY: ...` 주석으로 불변 조건을 명시하세요.";
    "ffi_unchecked_raw_pointer", "memory_ffi_leak", P1, RUST | SWIFT, true, Some(&RE_FFI_RAW_PTR) =>
        "널(null) 검사 없이 원시 포인터를 변환하는 FFI 호출",
        "널 포인터나 잘못된 주소를 역참조하면 즉시 세그멘테이션 오류로 프로세스가 종료됩니다.",
        "`is_null()` 또는 `guard let`으로 유효성을 먼저 확인하고 소유권 규칙을 남기세요.";
    "leak_timer_or_listener_no_cleanup", "memory_ffi_leak", P2, JS_TS, true, Some(&RE_JS_LEAK_HOOK) =>
        "해제 코드가 보이지 않는 `setInterval`/`addEventListener`",
        "화면이 닫히거나 다시 열릴 때마다 타이머·리스너가 누적되어 메모리가 계속 늘어납니다.",
        "대응하는 `clearInterval`, `removeEventListener`, 또는 `AbortController` 해제를 추가하세요.";
    "leak_swift_strong_self_observer", "memory_ffi_leak", P2, SWIFT, true, Some(&RE_SWIFT_OBSERVER) =>
        "`[weak self]` 없이 `self`를 강하게 잡는 Swift 옵저버/타이머",
        "객체가 서로를 붙잡는 순환 참조가 생겨 화면을 닫아도 메모리가 해제되지 않습니다.",
        "클로저 캡처 목록에 `[weak self]`를 넣고 `guard let self`로 안전하게 참조하세요.";
    "logic_nan_direct_compare", "logic_numeric", P0, ALL, true, Some(&RE_NAN_COMPARE) =>
        "항상 거짓/참으로 오동작하는 NaN 직접 비교(`== NaN`/`!= NaN`)",
        "부동소수점 표준상 `NaN == NaN`은 항상 거짓이라 오류 감지가 전혀 작동하지 않습니다.",
        "`is_nan()`, `Number.isNaN()`, `math.isnan()` 같은 전용 함수를 사용하세요.";
    "logic_js_typeof_typo_or_bare_sort", "logic_numeric", P2, JS_TS, true, Some(&RE_JS_TYPEOF_OR_SORT) =>
        "오타가 난 `typeof` 비교 또는 비교 함수 없는 `.sort()`",
        "오타 난 타입 비교는 항상 실패하고, 기본 `.sort()`는 숫자 10을 2보다 앞에 정렬합니다.",
        "정확한 타입 문자열을 쓰고, 숫자 정렬은 `.sort((a, b) => a - b)`처럼 비교 함수를 넣으세요.";
    "logic_trivial_condition", "logic_numeric", P1, ALL, true, None =>
        "항상 참 또는 거짓이 되는 무의미한 조건식(`x == x`, `|| true`, `&& false`)",
        "변수명 오타나 남은 디버그 조건 때문에 분기 로직이 의도와 다르게 고정됩니다.",
        "비교 대상 변수를 다시 확인하고 불필요한 상수 논리식을 제거하세요.";
    "dbg_leftover_debugger", "debug_hygiene", P1, ALL, true, Some(&RE_LEFTOVER_DEBUGGER) =>
        "운영 코드에 남아 있는 디버거 중단점(`debugger`/`breakpoint()`/`dbg!`)",
        "실행 중 프로그램이 멈추거나 민감한 내부 값이 콘솔에 그대로 출력됩니다.",
        "배포 전 디버그 중단점과 임시 `dbg!` 호출을 제거하세요.";
    "dbg_fix_without_tests", "debug_hygiene", P1, ALL, false, None =>
        "버그 수정 변경에 회귀 방지 테스트가 함께 추가되지 않음",
        "고친 버그를 검증하는 테스트가 없으면 다음 수정 때 같은 문제가 다시 생길 수 있습니다.",
        "문제를 재현하고 수정 결과를 확인하는 단위 또는 통합 테스트를 함께 추가하세요.";
}

pub fn all_rules() -> &'static [BugRule] {
    &RULES
}

pub fn rule_by_id(id: &str) -> Option<&'static BugRule> {
    all_rules().iter().find(|r| r.id == id)
}
