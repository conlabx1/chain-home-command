use super::{
    rules::{self, BugRule, Language},
    BugFinding,
};
use regex::Regex;
use std::{collections::BTreeSet, sync::LazyLock};

const NON_STRING_SLICE_IDENTS: &[&str] = &[
    "buf", "bytes", "slice", "chunk", "parts", "args", "lines", "items", "entries", "tokens",
    "rows", "fields", "argv", "files", "findings", "records", "paths", "sorted", "arr", "vec",
    "list",
];

pub(super) struct FileCtx<'a> {
    pub rel: &'a str,
    pub lang: Language,
    pub is_test: bool,
    pub raw: &'a [&'a str],
    pub code: &'a [String],
    pub masked: &'a [String],
    pub changed: Option<&'a BTreeSet<usize>>,
    pub categories: &'a BTreeSet<String>,
}

pub(super) fn truncate_snippet(raw: &str) -> String {
    let collapsed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for (idx, ch) in collapsed.chars().enumerate() {
        if idx >= 157 {
            out.push_str("...");
            return out;
        }
        out.push(ch);
    }
    out
}

fn push_finding(ctx: &FileCtx<'_>, rule: &BugRule, line_idx: usize, out: &mut Vec<BugFinding>) {
    if (rule.skip_tests && ctx.is_test)
        || (!ctx.categories.is_empty() && !ctx.categories.contains(rule.category))
    {
        return;
    }
    out.push(BugFinding {
        rule_id: rule.id.into(),
        category: rule.category.into(),
        severity: rule.severity,
        language: ctx.lang.as_str().into(),
        file: ctx.rel.into(),
        line: line_idx + 1,
        snippet: truncate_snippet(ctx.raw.get(line_idx).copied().unwrap_or("")),
        title_ko: rule.title_ko.into(),
        why_ko: rule.why_ko.into(),
        fix_ko: rule.fix_ko.into(),
    });
}

fn emit(ctx: &FileCtx<'_>, rule_id: &str, line_idx: usize, out: &mut Vec<BugFinding>) {
    if let Some(rule) = rules::rule_by_id(rule_id) {
        if rule.languages.contains(ctx.lang) {
            push_finding(ctx, rule, line_idx, out);
        }
    }
}

fn window_text(lines: &[String], center: usize, before: usize, after: usize) -> String {
    let lo = center.saturating_sub(before);
    let hi = (center + after + 1).min(lines.len());
    lines[lo..hi].join("\n")
}

fn check_error_and_crash(ctx: &FileCtx<'_>, i: usize, out: &mut Vec<BugFinding>) {
    let masked = &ctx.masked[i];
    if matches!(
        ctx.lang,
        Language::JsTs | Language::Swift | Language::Kotlin | Language::Go
    ) {
        let single = rules::RE_EMPTY_CATCH.is_match(masked);
        let multi = !single && rules::RE_CATCH_OPEN.is_match(masked) && {
            let mut j = i + 1;
            while j < ctx.masked.len() && ctx.masked[j].trim().is_empty() {
                j += 1;
            }
            j < ctx.masked.len() && ctx.masked[j].trim().starts_with('}')
        };
        if single || multi {
            emit(ctx, "err_empty_catch", i, out);
        }
    }
    if ctx.lang == Language::Python {
        let bare = rules::RE_PY_BARE_EXCEPT.is_match(masked);
        let inline_pass = rules::RE_PY_EXCEPT_INLINE_PASS.is_match(masked);
        let block_pass = !bare && !inline_pass && rules::RE_PY_EXCEPT_HEAD.is_match(masked) && {
            let base = ctx.raw[i].len() - ctx.raw[i].trim_start().len();
            let mut stmts = Vec::new();
            for j in (i + 1)..ctx.code.len() {
                let t = ctx.code[j].trim();
                if t.is_empty() {
                    continue;
                }
                let ind = ctx.raw[j].len() - ctx.raw[j].trim_start().len();
                if ind <= base {
                    break;
                }
                stmts.push(t);
            }
            stmts.len() == 1 && matches!(stmts[0], "pass" | "...")
        };
        if bare || inline_pass || block_pass {
            emit(ctx, "err_python_bare_except_pass", i, out);
        }
    }
    if ctx.lang == Language::Swift && rules::RE_SWIFT_TRY_OPT.is_match(masked) {
        emit(ctx, "err_swift_try_optional_discard", i, out);
    }
    if ctx.lang == Language::Rust && rules::RE_RUST_RESULT_DISCARD.is_match(masked) {
        emit(ctx, "err_rust_result_discard", i, out);
    }
    if ctx.lang == Language::Rust && rules::RE_RUST_UNWRAP.is_match(masked) {
        let same_init = ctx.code[i].contains("Regex::new(")
            || (i > 0 && {
                let prev = ctx.code[i - 1].trim_end();
                !prev.ends_with(';')
                    && (prev.contains("Regex::new(") || prev.contains("LazyLock::new("))
            });
        if !same_init {
            emit(ctx, "crash_rust_unwrap", i, out);
        }
    }
    if ctx.lang == Language::Swift && rules::RE_SWIFT_FORCE.is_match(masked) {
        emit(ctx, "crash_swift_force_try_or_cast", i, out);
    }
    if ctx.lang == Language::Kotlin && rules::RE_KOTLIN_NONNULL.is_match(masked) {
        emit(ctx, "crash_kotlin_nonnull_assert", i, out);
    }
    if ctx.lang == Language::JsTs && rules::RE_TS_ANY_OR_CHAIN.is_match(masked) {
        emit(ctx, "crash_ts_any_or_nonnull_chain", i, out);
    }
    let panic_hit = match ctx.lang {
        Language::Rust => rules::RE_RUST_PANIC_TODO.is_match(masked),
        Language::Swift => rules::RE_SWIFT_FATAL.is_match(masked),
        Language::Kotlin => rules::RE_KOTLIN_TODO_CALL.is_match(masked),
        Language::Go => rules::RE_GO_PANIC.is_match(masked),
        _ => false,
    };
    if panic_hit {
        emit(ctx, "crash_panic_or_fatal_in_prod", i, out);
    }
}

fn check_encoding_and_concurrency(
    ctx: &FileCtx<'_>,
    i: usize,
    async_lines: &BTreeSet<usize>,
    out: &mut Vec<BugFinding>,
) {
    let (code, masked) = (&ctx.code[i], &ctx.masked[i]);
    if ctx.lang == Language::Rust {
        if let Some(cap) = rules::RE_RUST_BYTE_SLICE.captures(masked) {
            let ident = &cap[1];
            let near = window_text(ctx.code, i, 3, 1);
            let same_var_guards = [
                format!("{ident}.is_char_boundary("),
                format!("{ident}.char_indices("),
                format!("{ident}.chars("),
                format!("{ident}.get("),
                format!("{ident}.find("),
                format!("{ident}.rfind("),
                format!("{ident}.as_bytes("),
                format!("{ident}.into_bytes("),
            ];
            let byte_ctx = [
                "extend_from_slice",
                "from_utf8_lossy",
                "&[u8]",
                "Vec<u8>",
                "[u8;",
            ];
            let guarded = NON_STRING_SLICE_IDENTS.contains(&ident)
                || same_var_guards.iter().any(|k| near.contains(k))
                || byte_ctx.iter().any(|k| near.contains(k));
            if !guarded {
                emit(ctx, "enc_rust_byte_slice_panic", i, out);
            }
        }
        if rules::RE_RUST_UNCHECKED_UTF8.is_match(masked) {
            emit(ctx, "enc_lossy_unchecked_utf8", i, out);
        }
        if async_lines.contains(&i) && rules::RE_RUST_BLOCKING_IO.is_match(masked) {
            emit(ctx, "conc_rust_blocking_in_async", i, out);
        }
    }
    if ctx.lang == Language::Python {
        if rules::RE_PY_OPEN.is_match(masked) {
            let call = window_text(ctx.code, i, 0, 2);
            let call_masked = window_text(ctx.masked, i, 0, 2);
            static BIN_MODE: LazyLock<Regex> = LazyLock::new(|| {
                rules::compile(r#"(?:,\s*|mode\s*=\s*)["'][rwxat+]*b[rwxat+]*["']"#)
            });
            if !call_masked.contains("encoding") && !BIN_MODE.is_match(&call) {
                emit(ctx, "enc_python_open_missing_utf8", i, out);
            }
        }
        if rules::RE_PY_LOCALE_FMT.is_match(code) {
            emit(ctx, "enc_locale_dependent_formatter", i, out);
        }
        if async_lines.contains(&i) && rules::RE_PY_ASYNC_BLOCKING.is_match(masked) {
            emit(ctx, "conc_python_async_blocking", i, out);
        }
    }
    if ctx.lang == Language::Swift {
        if rules::RE_SWIFT_DATE_FMT.is_match(masked)
            && !window_text(ctx.code, i, 0, 6).contains("locale")
        {
            emit(ctx, "enc_locale_dependent_formatter", i, out);
        }
        if rules::RE_SWIFT_UNCHECKED_SENDABLE.is_match(masked) {
            emit(ctx, "conc_swift_unchecked_sendable", i, out);
        }
        if rules::RE_SWIFT_MAIN_SYNC_SLEEP.is_match(masked) {
            emit(ctx, "conc_swift_main_sync_or_sleep", i, out);
        }
    }
    if ctx.lang == Language::JsTs {
        static PARSE_CTX: LazyLock<Regex> = LazyLock::new(|| {
            rules::compile(
                r"===|!==|==|!=|\b(?:parse|split|match|startsWith|includes|indexOf|compare|sort|Date)\b",
            )
        });
        if rules::RE_JS_LOCALE_STR.is_match(code) && PARSE_CTX.is_match(code) {
            emit(ctx, "enc_locale_dependent_formatter", i, out);
        }
        let sync_in_async = rules::RE_JS_SYNC_IO.is_match(masked) && {
            let prev = window_text(ctx.code, i, 15, 0);
            prev.contains("async ") || prev.contains("(req, res)") || prev.contains("app.")
        };
        if rules::RE_JS_ASYNC_PROMISE.is_match(masked) || sync_in_async {
            emit(ctx, "conc_js_sync_io_or_async_promise", i, out);
        }
    }
}

fn check_bounds(ctx: &FileCtx<'_>, i: usize, out: &mut Vec<BugFinding>) {
    let (code, masked) = (&ctx.code[i], &ctx.masked[i]);
    let call_win = std::cell::LazyCell::new(|| window_text(ctx.masked, i, 0, 3));
    let http_hit = match ctx.lang {
        Language::Python => {
            rules::RE_PY_REQUESTS.is_match(masked) && !call_win.contains("timeout=")
        }
        Language::Shell => {
            static CURL_TIMEOUT: LazyLock<Regex> =
                LazyLock::new(|| rules::compile(r"(?:^|\s)(?:--max-time|-m)(?:\s|=|\d)"));
            rules::RE_SHELL_CURL.is_match(code)
                && !code.contains("command -v")
                && !CURL_TIMEOUT.is_match(code)
        }
        Language::Rust => rules::RE_RUST_REQWEST_BLOCKING.is_match(masked),
        Language::Go => rules::RE_GO_HTTP_DEFAULT.is_match(masked),
        _ => false,
    };
    if http_hit {
        emit(ctx, "bound_http_missing_timeout", i, out);
    }
    if matches!(ctx.lang, Language::Rust | Language::Go | Language::Python)
        && rules::RE_UNBOUNDED_READ.is_match(masked)
    {
        let near = window_text(ctx.code, i, 5, 2);
        if ![".take(", "LimitReader", "max_bytes", "MAX_"]
            .iter()
            .any(|k| near.contains(k))
        {
            emit(ctx, "bound_unbounded_read", i, out);
        }
    }
    let subproc_hit = match ctx.lang {
        Language::Python => rules::RE_PY_SUBPROC.is_match(masked) && !call_win.contains("timeout="),
        Language::JsTs => rules::RE_JS_SYNC_PROC.is_match(masked) && !call_win.contains("timeout"),
        _ => false,
    };
    if subproc_hit {
        emit(ctx, "bound_subprocess_missing_timeout", i, out);
    }
    if rules::RE_INFINITE_LOOP.is_match(masked) {
        static EXIT_RE: LazyLock<Regex> =
            LazyLock::new(|| rules::compile(r"\b(?:break|return|yield|throw|exit|abort|panic)\b"));
        if !EXIT_RE.is_match(&window_text(ctx.masked, i, 0, 20)) {
            emit(ctx, "bound_infinite_loop_no_exit", i, out);
        }
    }
}

fn check_security(ctx: &FileCtx<'_>, i: usize, out: &mut Vec<BugFinding>) {
    let (code, masked) = (&ctx.code[i], &ctx.masked[i]);
    if rules::RE_SQL_KEYWORDS.is_match(code) {
        static SQL_INTERP: LazyLock<Regex> = LazyLock::new(|| {
            rules::compile(r#"\bformat!\s*\(|f["']|\.format\s*\(|\$\{|\\\(|["'`]\s*\+|\+\s*["'`]"#)
        });
        if SQL_INTERP.is_match(code) {
            emit(ctx, "sec_sql_string_interpolation", i, out);
        }
    }
    static SH_INTERP: LazyLock<Regex> =
        LazyLock::new(|| rules::compile(r#"\bformat!\s*\(|\$\{|\\\(|f["']|["'`]\s*\+|\+\s*["'`]"#));
    let shell_inj = (ctx.lang == Language::Python && rules::RE_PY_SHELL_TRUE.is_match(masked))
        || (ctx.lang == Language::JsTs && rules::RE_JS_EXEC_DYNAMIC.is_match(code))
        || (rules::RE_SH_DASH_C.is_match(code) && SH_INTERP.is_match(code));
    if shell_inj {
        emit(ctx, "sec_shell_injection", i, out);
    }
    if matches!(ctx.lang, Language::JsTs | Language::Html) && rules::RE_DOM_XSS.is_match(code) {
        emit(ctx, "sec_dom_xss_innerhtml", i, out);
    }
    if rules::RE_BIND_ALL_IFACE.is_match(code) {
        let lower = code.to_ascii_lowercase();
        if [
            "bind", "listen", "host", "addr", "serve", "run", "server", "tcp", "socket", "0.0.0.0:",
        ]
        .iter()
        .any(|k| lower.contains(k))
        {
            emit(ctx, "sec_bind_all_interfaces", i, out);
        }
    }
    if rules::RE_TLS_DISABLED.is_match(code) {
        emit(ctx, "sec_tls_verify_disabled", i, out);
    }
    if ctx.lang == Language::Python && rules::RE_PY_UNSAFE_DESER.is_match(code) {
        let call_win = std::cell::LazyCell::new(|| window_text(ctx.masked, i, 0, 3));
        let safe_yaml = code.contains("yaml.load(")
            && ["SafeLoader", "BaseLoader", "CSafeLoader"]
                .iter()
                .any(|k| call_win.contains(k));
        if !safe_yaml {
            emit(ctx, "sec_unsafe_deserialization", i, out);
        }
    }
}

fn check_fs_and_ffi(ctx: &FileCtx<'_>, i: usize, out: &mut Vec<BugFinding>) {
    let (code, masked) = (&ctx.code[i], &ctx.masked[i]);
    if matches!(
        ctx.lang,
        Language::Rust | Language::Python | Language::Swift | Language::Go
    ) && rules::RE_EXISTS_CALL.is_match(masked)
    {
        let near = window_text(ctx.code, i, 4, 4);
        let deletes = [
            "remove_file",
            "remove_dir",
            "unlink",
            "rmtree",
            "removeItem",
            "os.Remove",
        ]
        .iter()
        .any(|k| near.contains(k));
        let checked = [
            "symlink_metadata",
            "lstat",
            "is_symlink",
            "isLink",
            "symbolicLink",
        ]
        .iter()
        .any(|k| near.contains(k));
        if deletes && !checked {
            emit(ctx, "fs_symlink_blind_exists", i, out);
        }
    }
    if matches!(
        ctx.lang,
        Language::Python | Language::Rust | Language::Go | Language::Kotlin
    ) && rules::RE_ARCHIVE_EXTRACT.is_match(masked)
    {
        let near = window_text(ctx.code, i, 5, 5);
        let safe = [
            "is_relative_to",
            "commonpath",
            "canonicalize",
            "strip_prefix",
            "filter=",
            "ParentDir",
            "realpath",
        ]
        .iter()
        .any(|k| near.contains(k));
        if !safe {
            emit(ctx, "fs_archive_path_traversal", i, out);
        }
    }
    if rules::RE_WORLD_WRITABLE.is_match(code) {
        emit(ctx, "fs_world_writable_perms", i, out);
    }
    if ctx.lang == Language::Shell && rules::RE_SHELL_UNQUOTED_RM.is_match(code) {
        emit(ctx, "fs_shell_unquoted_rm", i, out);
    }
    let raw_safety = has_safety_comment(ctx.raw, i);
    static UNSAFE_TYPE_ALIAS: LazyLock<Regex> = LazyLock::new(|| {
        rules::compile(r"\btype\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:<[^>]*>)?\s*=\s*unsafe\b")
    });
    if ctx.lang == Language::Rust
        && rules::RE_RUST_UNSAFE.is_match(masked)
        && !UNSAFE_TYPE_ALIAS.is_match(masked)
        && !raw_safety
    {
        emit(ctx, "ffi_rust_unsafe_no_safety_comment", i, out);
    }
    if matches!(ctx.lang, Language::Rust | Language::Swift)
        && rules::RE_FFI_RAW_PTR.is_match(masked)
    {
        let near = window_text(ctx.code, i, 4, 2);
        if !raw_safety
            && !["is_null()", "!= nil", "guard let"]
                .iter()
                .any(|k| near.contains(k))
        {
            emit(ctx, "ffi_unchecked_raw_pointer", i, out);
        }
    }
}

fn has_safety_comment(raw: &[&str], idx: usize) -> bool {
    if let Some(comment_pos) = raw[idx].find("//").or_else(|| raw[idx].find("/*")) {
        if raw[idx][comment_pos..].contains("SAFETY:") {
            return true;
        }
    }
    let lo = idx.saturating_sub(3);
    for line in raw[lo..idx].iter().rev() {
        let trimmed = line.trim();
        let is_comment =
            trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*');
        if is_comment && trimmed.contains("SAFETY:") {
            return true;
        }
        if !trimmed.is_empty() && !is_comment {
            break;
        }
    }
    false
}

fn check_logic_and_debug(ctx: &FileCtx<'_>, i: usize, out: &mut Vec<BugFinding>) {
    let (code, masked) = (&ctx.code[i], &ctx.masked[i]);
    if ctx.lang == Language::Swift && rules::RE_SWIFT_OBSERVER.is_match(masked) {
        let block = window_text(ctx.code, i, 0, 8);
        if block.contains("self.")
            && !block.contains("[weak self]")
            && !block.contains("[unowned self]")
        {
            emit(ctx, "leak_swift_strong_self_observer", i, out);
        }
    }
    if rules::RE_NAN_COMPARE.is_match(masked) {
        emit(ctx, "logic_nan_direct_compare", i, out);
    }
    if ctx.lang == Language::JsTs && rules::RE_JS_TYPEOF_OR_SORT.is_match(code) {
        emit(ctx, "logic_js_typeof_typo_or_bare_sort", i, out);
    }
    static IF_KW: LazyLock<Regex> = LazyLock::new(|| rules::compile(r"\bif\b"));
    static SHELL_SUBSHELL_OR_TRUE: LazyLock<Regex> =
        LazyLock::new(|| rules::compile(r"\$\([^)]*\|\|\s*true\s*\)"));
    let cond_line = if ctx.lang == Language::Shell {
        SHELL_SUBSHELL_OR_TRUE.replace_all(masked, "$(sub)")
    } else {
        std::borrow::Cow::Borrowed(masked.as_str())
    };
    let trivial = rules::RE_TRIVIAL_BOOL_COND.is_match(&cond_line)
        || (IF_KW.is_match(masked)
            && rules::RE_SAME_IDENT_EQ.captures_iter(masked).any(|c| {
                let a = &c[1];
                a == &c[2] && !matches!(a, "true" | "false" | "True" | "False" | "null" | "nil")
            }));
    if trivial {
        emit(ctx, "logic_trivial_condition", i, out);
    }
    if rules::RE_LEFTOVER_DEBUGGER.is_match(masked) {
        emit(ctx, "dbg_leftover_debugger", i, out);
    }
}

pub(super) fn check_file_rules(ctx: &FileCtx<'_>, out: &mut Vec<BugFinding>) {
    if ctx.lang == Language::Shell {
        static STRICT_RE: LazyLock<Regex> =
            LazyLock::new(|| rules::compile(r"\bset\s+(?:-[a-zA-Z]*e[a-zA-Z]*\b|-o\s+errexit\b)"));
        let non_empty = ctx.code.iter().filter(|l| !l.trim().is_empty()).count();
        if non_empty >= 2
            && ctx.changed.is_none_or(|s| s.contains(&1))
            && !ctx.code.iter().any(|l| STRICT_RE.is_match(l))
        {
            emit(ctx, "err_shell_missing_strict_mode", 0, out);
        }
    }
    if ctx.lang == Language::JsTs && !ctx.is_test {
        let full = ctx.code.join("\n");
        let has_clear = full.contains("clearInterval");
        let has_unlisten = full.contains("removeEventListener")
            || full.contains("AbortController")
            || full.contains("once: true")
            || full.contains("once:true");
        for (i, line) in ctx.masked.iter().enumerate() {
            if ctx.changed.is_some_and(|set| !set.contains(&(i + 1))) {
                continue;
            }
            if (line.contains("setInterval(") && !has_clear)
                || (line.contains("addEventListener(") && !has_unlisten)
            {
                emit(ctx, "leak_timer_or_listener_no_cleanup", i, out);
                break;
            }
        }
    }
}

#[derive(Clone, Copy)]
enum StrState {
    Normal,
    Quoted(char),
    Triple(char),
    RustRaw(usize),
}

fn is_rust_char_literal(chars: &[char], idx: usize) -> bool {
    let Some(&next) = chars.get(idx + 1) else {
        return false;
    };
    if next == '\\' {
        return chars.get(idx + 2).is_some()
            && (chars.get(idx + 3) == Some(&'\'')
                || chars.get(idx + 4) == Some(&'\'')
                || (chars.get(idx + 2) == Some(&'u')
                    && chars[idx + 3..].iter().take(10).any(|&c| c == '\'')));
    }
    chars.get(idx + 2) == Some(&'\'')
}

fn rust_raw_start(chars: &[char], idx: usize) -> Option<(usize, usize)> {
    let mut pos = idx;
    if chars[pos] == 'b' && chars.get(pos + 1) == Some(&'r') {
        pos += 2;
    } else if chars[pos] == 'r' {
        pos += 1;
    } else {
        return None;
    }
    if idx > 0 && (chars[idx - 1].is_ascii_alphanumeric() || chars[idx - 1] == '_') {
        return None;
    }
    let mut hashes = 0usize;
    while chars.get(pos + hashes) == Some(&'#') {
        hashes += 1;
    }
    (chars.get(pos + hashes) == Some(&'"')).then_some((hashes, pos + hashes + 1 - idx))
}

fn matches_triple(chars: &[char], idx: usize, q: char) -> bool {
    chars.get(idx) == Some(&q) && chars.get(idx + 1) == Some(&q) && chars.get(idx + 2) == Some(&q)
}

fn matches_raw_end(chars: &[char], idx: usize, hashes: usize) -> bool {
    chars.get(idx) == Some(&'"') && (0..hashes).all(|k| chars.get(idx + 1 + k) == Some(&'#'))
}

fn step_normal_char(
    chars: &[char],
    i: usize,
    lang: Language,
    strip: bool,
    in_block: &mut bool,
    state: &mut StrState,
    out: &mut String,
) -> Option<usize> {
    let ch = chars[i];
    let c_like = matches!(
        lang,
        Language::Rust | Language::Swift | Language::Kotlin | Language::JsTs | Language::Go
    );
    let hash_like = matches!(lang, Language::Python | Language::Shell);
    if strip && c_like && ch == '/' && chars.get(i + 1) == Some(&'/') {
        return None;
    }
    if strip && c_like && ch == '/' && chars.get(i + 1) == Some(&'*') {
        *in_block = true;
        return Some(i + 2);
    }
    if strip && hash_like && ch == '#' {
        return None;
    }
    if lang == Language::Rust {
        if let Some((h, adv)) = rust_raw_start(chars, i) {
            out.extend(&chars[i..i + adv]);
            *state = StrState::RustRaw(h);
            return Some(i + adv);
        }
    }
    if matches!(lang, Language::Python | Language::Swift | Language::Kotlin)
        && matches!(ch, '"' | '\'')
        && (lang == Language::Python || ch == '"')
        && matches_triple(chars, i, ch)
    {
        if !strip || lang != Language::Python {
            out.extend(std::iter::repeat_n(ch, 3));
        }
        *state = StrState::Triple(ch);
        return Some(i + 3);
    }
    if ch == '\'' && lang == Language::Rust && !is_rust_char_literal(chars, i) {
        out.push(ch);
        return Some(i + 1);
    }
    if matches!(ch, '"' | '\'') || (ch == '`' && matches!(lang, Language::JsTs | Language::Go)) {
        *state = StrState::Quoted(ch);
    }
    out.push(ch);
    Some(i + 1)
}

fn process_line_state(
    line: &str,
    lang: Language,
    strip: bool,
    in_block: &mut bool,
    state: &mut StrState,
) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let (mut i, mut escaped) = (0usize, false);
    while i < chars.len() {
        let ch = chars[i];
        if strip && *in_block {
            if ch == '*' && chars.get(i + 1) == Some(&'/') {
                *in_block = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        match *state {
            StrState::RustRaw(h) if matches_raw_end(&chars, i, h) => {
                out.push('"');
                out.extend(std::iter::repeat_n('#', h));
                i += 1 + h;
                *state = StrState::Normal;
            }
            StrState::RustRaw(_) => {
                out.push(if strip { ch } else { ' ' });
                i += 1;
            }
            StrState::Triple(q) if matches_triple(&chars, i, q) => {
                if !strip || lang != Language::Python {
                    out.extend(std::iter::repeat_n(q, 3));
                }
                i += 3;
                *state = StrState::Normal;
            }
            StrState::Triple(_) => {
                if strip && lang != Language::Python {
                    out.push(ch);
                } else if !strip {
                    out.push(' ');
                }
                i += 1;
            }
            StrState::Quoted(q) => {
                if escaped {
                    out.push(if strip { ch } else { ' ' });
                    escaped = false;
                } else if ch == '\\' && q != '`' && !(lang == Language::Shell && q == '\'') {
                    out.push(if strip { ch } else { ' ' });
                    escaped = true;
                } else if ch == q {
                    out.push(ch);
                    *state = StrState::Normal;
                } else {
                    out.push(if strip { ch } else { ' ' });
                }
                i += 1;
            }
            StrState::Normal => {
                match step_normal_char(&chars, i, lang, strip, in_block, state, &mut out) {
                    Some(next) => i = next,
                    None => break,
                }
            }
        }
    }
    let keep_quoted = match *state {
        StrState::Quoted('"') if lang == Language::Rust => true,
        StrState::Quoted('`') if matches!(lang, Language::JsTs | Language::Go) => true,
        StrState::Quoted(_) if escaped => true,
        _ => false,
    };
    if matches!(*state, StrState::Quoted(_)) && !keep_quoted {
        *state = StrState::Normal;
    }
    out
}

fn strip_html_line(line: &str, in_comment: &mut bool) -> String {
    let mut rest = line;
    let mut out = String::with_capacity(line.len());
    while !rest.is_empty() {
        if *in_comment {
            if let Some(idx) = rest.find("-->") {
                rest = &rest[idx + 3..];
                *in_comment = false;
            } else {
                break;
            }
        } else if let Some(idx) = rest.find("<!--") {
            out.push_str(&rest[..idx]);
            rest = &rest[idx + 4..];
            *in_comment = true;
        } else {
            out.push_str(rest);
            break;
        }
    }
    out
}

pub(super) fn strip_comments(lines: &[&str], lang: Language) -> Vec<String> {
    let mut out = Vec::with_capacity(lines.len());
    let mut in_block = false;
    let mut state = StrState::Normal;
    for &line in lines {
        if lang == Language::Html {
            out.push(strip_html_line(line, &mut in_block));
        } else {
            out.push(process_line_state(
                line,
                lang,
                true,
                &mut in_block,
                &mut state,
            ));
        }
    }
    out
}

pub(super) fn mask_strings_for_lang(code_lines: &[String], lang: Language) -> Vec<String> {
    let mut in_block = false;
    let mut state = StrState::Normal;
    code_lines
        .iter()
        .map(|l| {
            if lang == Language::Html {
                process_line_state(l, Language::JsTs, false, &mut in_block, &mut state)
            } else {
                process_line_state(l, lang, false, &mut in_block, &mut state)
            }
        })
        .collect()
}

pub(super) fn check_line(
    ctx: &FileCtx<'_>,
    i: usize,
    async_lines: &BTreeSet<usize>,
    out: &mut Vec<BugFinding>,
) {
    check_error_and_crash(ctx, i, out);
    check_encoding_and_concurrency(ctx, i, async_lines, out);
    check_bounds(ctx, i, out);
    check_security(ctx, i, out);
    check_fs_and_ffi(ctx, i, out);
    check_logic_and_debug(ctx, i, out);
}

pub fn format_human_report(report: &super::BugCheckReport) -> String {
    let s = &report.summary;
    let mut out = format!(
        "[BUG-CHECK] scope={} files={} findings={} (P0={}, P1={}, P2={})\n",
        s.scope, s.files_scanned, s.total_findings, s.p0, s.p1, s.p2
    );
    if report.truncated {
        out.push_str("참고: 파일 수 상한에 도달해 일부 파일이 생략되었습니다.\n");
    }
    for f in &report.findings {
        out.push_str(&format!(
            "- [{}] {}:{} ({}, {}) {}\n",
            f.severity.as_str(),
            f.file,
            f.line,
            f.rule_id,
            f.category,
            f.title_ko
        ));
        if !f.snippet.is_empty() {
            out.push_str(&format!("  코드: {}\n", f.snippet));
        }
        out.push_str(&format!("  이유: {}\n  조치: {}\n", f.why_ko, f.fix_ko));
    }
    if !report.tools.is_empty() {
        out.push_str(&format!(
            "[BUG-CHECK-TOOLS] run={} failed={} skipped={}\n",
            s.tools_run, s.tools_failed, s.tools_skipped
        ));
        for t in &report.tools {
            let code = t
                .exit_code
                .map(|c| format!(" (exit={c})"))
                .unwrap_or_default();
            out.push_str(&format!(
                "- [{}] {} ({}){}: {}\n",
                t.status.as_str(),
                t.tool,
                t.language,
                code,
                t.summary
            ));
            if matches!(
                t.status,
                super::ToolStatus::Fail | super::ToolStatus::Timeout
            ) && !t.excerpt.is_empty()
            {
                for line in t.excerpt.lines().take(6) {
                    out.push_str(&format!("  | {line}\n"));
                }
            }
        }
    }
    out
}
