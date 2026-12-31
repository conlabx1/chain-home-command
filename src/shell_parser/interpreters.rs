use super::{compile_re, Context, Inspector};
use regex::Regex;
use std::sync::LazyLock;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lang {
    Js,
    Ruby,
    Php,
    Lua,
}

static JS_WRITE_RE: LazyLock<Regex> = LazyLock::new(|| {
    compile_re(concat!(
        r"\b(?:writeFile(?:Sync)?|appendFile(?:Sync)?|rmSync|unlink(?:Sync)?|rmdir(?:Sync)?",
        r"|rename(?:Sync)?|copyFile(?:Sync)?|cpSync|symlinkSync|linkSync|mkdir(?:Sync)?|chmod(?:Sync)?|truncate(?:Sync)?",
        r"|createWriteStream|openSync|Bun\.write",
        r"|Deno\.(?:write(?:TextFile|File)?(?:Sync)?|remove(?:Sync)?|rename(?:Sync)?|mkdir(?:Sync)?|chmod(?:Sync)?|truncate(?:Sync)?))\b",
        r"|\bfs\.(?:promises\.)?(?:rm|cp|symlink|link|open)\s*\(",
        r"|\b(?:rm|cp|symlink|link)\s*(?:\(|:|\bas\b)",
    ))
});
static JS_EXEC_RE: LazyLock<Regex> = LazyLock::new(|| {
    compile_re(concat!(
        r"\b(?:child_process|execSync|spawnSync|execFile(?:Sync)?|Deno\.Command|Bun\.spawn(?:Sync)?)\b",
        r"|\bBun\.\$\s*`",
    ))
});
static JS_TARGET_RE: LazyLock<Regex> = LazyLock::new(|| {
    compile_re(concat!(
        r#"^(?:(?:fs\.(?:promises\.)?)?(?:writeFile(?:Sync)?|appendFile(?:Sync)?|rm(?:Sync)?|unlink(?:Sync)?|rmdir(?:Sync)?|mkdir(?:Sync)?|chmod(?:Sync)?|truncate(?:Sync)?|createWriteStream|open(?:Sync)?)|Bun\.write|Deno\.(?:write(?:TextFile|File)?(?:Sync)?|remove(?:Sync)?|mkdir(?:Sync)?|chmod(?:Sync)?|truncate(?:Sync)?))\s*\(\s*['"]([^'"]+)['"]\s*[,)]"#,
        r#"|^(?:(?:fs\.(?:promises\.)?)?(?:rename|copyFile|cp|symlink|link)(?:Sync)?|Deno\.rename(?:Sync)?)\s*\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]\s*[,)]"#,
    ))
});

static RUBY_WRITE_RE: LazyLock<Regex> = LazyLock::new(|| {
    compile_re(concat!(
        r"\b(?:File\.(?:write|binwrite|open|delete|unlink|rename|truncate|chmod)",
        r"|FileUtils\b|IO\.(?:write|binwrite)|Dir\.(?:delete|rmdir|mkdir))\b",
    ))
});
static RUBY_EXEC_RE: LazyLock<Regex> =
    LazyLock::new(|| compile_re(r"\b(?:system|exec|spawn|Open3)\b|`[^`]+`|%x[\(\[\{<]"));
static RUBY_TARGET_RE: LazyLock<Regex> = LazyLock::new(|| {
    compile_re(concat!(
        r#"^(?:File\.(?:write|binwrite|open|delete|unlink|truncate|chmod)|IO\.(?:write|binwrite)|Dir\.(?:delete|rmdir|mkdir)|FileUtils\.(?:rm(?:_r|_rf)?|mkdir_p?|touch))\s*\(?\s*['"]([^'"]+)['"]\s*(?:[,);\n]|$)"#,
        r#"|^(?:File\.rename|FileUtils\.(?:cp|mv))\s*\(?\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]\s*(?:[,);\n]|$)"#,
    ))
});

static PHP_WRITE_RE: LazyLock<Regex> = LazyLock::new(|| {
    compile_re(
        r"\b(?:file_put_contents|fopen|unlink|rename|copy|mkdir|rmdir|chmod|touch|ftruncate)\s*\(",
    )
});
static PHP_EXEC_RE: LazyLock<Regex> = LazyLock::new(|| {
    compile_re(r"\b(?:system|exec|shell_exec|passthru|proc_open|popen|pcntl_exec)\s*\(|`[^`]+`")
});
static PHP_TARGET_RE: LazyLock<Regex> = LazyLock::new(|| {
    compile_re(concat!(
        r#"^(?:file_put_contents|fopen|unlink|mkdir|rmdir|chmod|touch|ftruncate)\s*\(\s*['"]([^'"]+)['"]\s*[,)]"#,
        r#"|^(?:rename|copy)\s*\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]\s*[,)]"#,
    ))
});

static LUA_WRITE_RE: LazyLock<Regex> =
    LazyLock::new(|| compile_re(r"\b(?:io\.(?:open|output)|os\.(?:remove|rename))\s*\("));
static LUA_EXEC_RE: LazyLock<Regex> =
    LazyLock::new(|| compile_re(r"\b(?:os\.execute|io\.popen)\s*\("));
static LUA_TARGET_RE: LazyLock<Regex> = LazyLock::new(|| {
    compile_re(concat!(
        r#"^(?:io\.(?:open|output)|os\.remove)\s*\(\s*['"]([^'"]+)['"]\s*[,)]"#,
        r#"|^os\.rename\s*\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]\s*[,)]"#,
    ))
});

static AWK_EXEC_RE: LazyLock<Regex> =
    LazyLock::new(|| compile_re(r"\bsystem\s*\(|\|&?\s*getline\b"));
static AWK_PRINT_RE: LazyLock<Regex> = LazyLock::new(|| compile_re(r"\b(?:print|printf)\b"));

fn extract_short_flag_value<'a>(
    arg: &'a str,
    prefix_flags: &str,
    target_chars: &[char],
) -> Option<Option<&'a str>> {
    let flags = arg.strip_prefix('-')?;
    if flags.is_empty() || flags.starts_with('-') {
        return None;
    }
    for (idx, ch) in flags.char_indices() {
        if target_chars.contains(&ch) {
            let rest = &flags[idx + ch.len_utf8()..];
            return Some((!rest.is_empty()).then_some(rest));
        }
        if !prefix_flags.contains(ch) {
            return None;
        }
    }
    None
}

fn collect_js_scripts<'a>(cmd: &str, args: &'a [String], bodies: &[&'a str]) -> Vec<&'a str> {
    let mut scripts = bodies.to_vec();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        i += 1;
        if a == "--" {
            break;
        }
        if matches!(a, "--eval" | "--print" | "-p" | "-ep" | "-pe")
            || (cmd == "deno" && a == "eval")
        {
            if let Some(code) = args.get(i) {
                scripts.push(code.as_str());
                i += 1;
            }
        } else if let Some(code) = a
            .strip_prefix("--eval=")
            .or_else(|| a.strip_prefix("--print="))
        {
            scripts.push(code);
        } else if let Some(attached) = extract_short_flag_value(a, "ni", &['e', 'p']) {
            if let Some(code) = attached {
                scripts.push(code);
            } else if let Some(code) = args.get(i) {
                scripts.push(code.as_str());
                i += 1;
            }
        }
    }
    scripts
}

fn collect_ruby_scripts<'a>(
    args: &'a [String],
    bodies: &[&'a str],
) -> (Vec<&'a str>, bool, Vec<&'a str>) {
    let mut scripts = bodies.to_vec();
    let mut inplace = false;
    let mut files = Vec::new();
    let mut options = true;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        i += 1;
        if !options || !a.starts_with('-') || a == "-" {
            files.push(a);
            continue;
        }
        if a == "--" {
            options = false;
            continue;
        }
        if a.starts_with("--") {
            continue;
        }
        let flags = &a[1..];
        for (idx, ch) in flags.char_indices() {
            let rest = &flags[idx + ch.len_utf8()..];
            match ch {
                'i' => {
                    inplace = true;
                    break;
                }
                'e' => {
                    if !rest.is_empty() {
                        scripts.push(rest);
                    } else if let Some(code) = args.get(i) {
                        scripts.push(code.as_str());
                        i += 1;
                    }
                    break;
                }
                'r' | 'I' | 'E' | 'C' | 'F' | 'K' | 'T' | 'W' => {
                    if rest.is_empty() {
                        i = (i + 1).min(args.len());
                    }
                    break;
                }
                _ => (),
            }
        }
    }
    (scripts, inplace, files)
}

fn collect_php_scripts<'a>(args: &'a [String], bodies: &[&'a str]) -> Vec<&'a str> {
    let mut scripts = bodies.to_vec();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        i += 1;
        if a == "--" {
            break;
        }
        if matches!(a, "-r" | "--run" | "-R" | "-E" | "-B" | "-F") {
            if let Some(code) = args.get(i) {
                scripts.push(code.as_str());
                i += 1;
            }
        } else if let Some(code) = a.strip_prefix("--run=") {
            scripts.push(code);
        } else if let Some(attached) = extract_short_flag_value(a, "n", &['r', 'R', 'E']) {
            if let Some(code) = attached {
                scripts.push(code);
            } else if let Some(code) = args.get(i) {
                scripts.push(code.as_str());
                i += 1;
            }
        }
    }
    scripts
}

fn collect_lua_scripts<'a>(args: &'a [String], bodies: &[&'a str]) -> Vec<&'a str> {
    let mut scripts = bodies.to_vec();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        i += 1;
        if a == "--" {
            break;
        }
        if a == "-e" {
            if let Some(code) = args.get(i) {
                scripts.push(code.as_str());
                i += 1;
            }
        } else if let Some(code) = a.strip_prefix("-e").filter(|s| !s.is_empty()) {
            scripts.push(code);
        } else if a == "-l" {
            i = (i + 1).min(args.len());
        }
    }
    scripts
}

fn collect_awk_scripts<'a>(
    args: &'a [String],
    bodies: &[&'a str],
) -> (Vec<&'a str>, bool, Vec<&'a str>) {
    let mut scripts = bodies.to_vec();
    let mut inplace = false;
    let mut has_prog_opt = false;
    let mut files = Vec::new();
    let mut options = true;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        i += 1;
        if !options || !a.starts_with('-') || a == "-" {
            if !has_prog_opt && scripts.len() == bodies.len() {
                scripts.push(a);
                has_prog_opt = true;
            } else {
                files.push(a);
            }
            continue;
        }
        if a == "--" {
            options = false;
            continue;
        }
        if a == "-i" || a == "--include" {
            if let Some(val) = args.get(i) {
                if val == "inplace" {
                    inplace = true;
                }
                i += 1;
            }
        } else if let Some(val) = a
            .strip_prefix("-i")
            .or_else(|| a.strip_prefix("--include="))
        {
            if val == "inplace" {
                inplace = true;
            }
        } else if matches!(a, "-e" | "--source") {
            has_prog_opt = true;
            if let Some(code) = args.get(i) {
                scripts.push(code.as_str());
                i += 1;
            }
        } else if let Some(code) = a.strip_prefix("--source=") {
            has_prog_opt = true;
            scripts.push(code);
        } else if matches!(a, "-f" | "--file") {
            has_prog_opt = true;
            i = (i + 1).min(args.len());
        } else if a.starts_with("-f") || a.starts_with("--file=") {
            has_prog_opt = true;
        } else if matches!(a, "-F" | "-v" | "--field-separator" | "--assign") {
            i = (i + 1).min(args.len());
        }
    }
    (scripts, inplace, files)
}

fn split_call_args(arg_list: &str) -> Vec<&str> {
    let mut args = Vec::new();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut start = 0;
    let mut chars = arg_list.char_indices();
    while let Some((i, ch)) = chars.next() {
        if let Some(q) = quote {
            if ch == '\\' {
                chars.next();
                continue;
            }
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if let Some(piece) = arg_list.get(start..i) {
                    args.push(piece.trim());
                }
                start = i + ch.len_utf8();
            }
            _ => (),
        }
    }
    if let Some(tail) = arg_list.get(start..).map(str::trim) {
        if !tail.is_empty() || !args.is_empty() {
            args.push(tail);
        }
    }
    args
}

fn extract_paren_arg_list(call_slice: &str, allow_unparenthesized: bool) -> Option<&str> {
    let open = call_slice.find('(');
    let first_non_call = call_slice
        .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '.'))
        .unwrap_or(call_slice.len());
    let after_name = call_slice.get(first_non_call..)?.trim_start();
    if after_name.starts_with('(') {
        let open_idx = open?;
        let rest = call_slice.get(open_idx + 1..)?;
        let mut depth = 1usize;
        let mut quote: Option<char> = None;
        let mut chars = rest.char_indices();
        while let Some((i, ch)) = chars.next() {
            if let Some(q) = quote {
                if ch == '\\' {
                    chars.next();
                    continue;
                }
                if ch == q {
                    quote = None;
                }
                continue;
            }
            match ch {
                '\'' | '"' => quote = Some(ch),
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return rest.get(..i);
                    }
                }
                _ => (),
            }
        }
        return None;
    }
    if !allow_unparenthesized {
        return None;
    }
    let end = after_name
        .find([';', '\n', '{'])
        .unwrap_or(after_name.len());
    after_name.get(..end).map(str::trim)
}

fn unquote_simple_str(arg: &str) -> Option<&str> {
    let trimmed = arg.trim();
    let inner = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .or_else(|| trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')))?;
    (!inner.contains(['\'', '"'])).then_some(inner)
}

fn is_readonly_mode_literal(mode: &str, lang: Lang) -> bool {
    let base = if lang == Lang::Ruby {
        mode.split(':').next().unwrap_or(mode)
    } else {
        mode
    };
    if base.is_empty() || base.contains(['w', 'a', 'x', '+', 'W', 'A', 'X']) {
        return false;
    }
    match lang {
        Lang::Js => matches!(base, "r" | "rs" | "sr"),
        Lang::Ruby => matches!(base, "r" | "rb" | "rt"),
        Lang::Lua => matches!(base, "r" | "rb"),
        Lang::Php => matches!(base, "r" | "rb" | "rt"),
    }
}

fn is_non_writing_open_or_query(matched: &str, call_slice: &str, lang: Lang) -> bool {
    let is_open = match lang {
        Lang::Js => {
            matched == "openSync" || matched.ends_with(".open(") || matched.contains(".open ")
        }
        Lang::Ruby => matched == "File.open",
        Lang::Lua => matched.starts_with("io.open") || matched.starts_with("io.output"),
        Lang::Php => matched.starts_with("fopen"),
    };
    if !is_open {
        return false;
    }
    let Some(raw_args) = extract_paren_arg_list(call_slice, lang == Lang::Ruby) else {
        return false;
    };
    let args = split_call_args(raw_args);
    if lang == Lang::Lua && matched.starts_with("io.output") {
        return args.is_empty() || (args.len() == 1 && args[0].is_empty());
    }
    if args.is_empty() {
        return false;
    }
    if args.len() == 1 {
        return lang != Lang::Php;
    }
    let mode_arg = args[1];
    if lang == Lang::Js
        && (mode_arg.starts_with("function")
            || (mode_arg.contains("=>") && !mode_arg.contains(['\'', '"', '`'])))
    {
        return true;
    }
    unquote_simple_str(mode_arg).is_some_and(|m| is_readonly_mode_literal(m, lang))
}

fn parse_awk_static_target(after_op: &str) -> Option<&str> {
    let trimmed = after_op.trim_start();
    let rest = trimmed.strip_prefix('"')?;
    let mut chars = rest.char_indices();
    while let Some((i, ch)) = chars.next() {
        if ch == '\\' {
            chars.next();
            continue;
        }
        if ch == '"' {
            let path = rest.get(..i)?;
            let trailing = rest.get(i + 1..)?.trim_start();
            return (!path.is_empty()
                && (trailing.is_empty() || trailing.starts_with([';', '}', '\n', '#'])))
            .then_some(path);
        }
    }
    None
}

impl Inspector<'_> {
    fn record_interpreter_scripts(
        &mut self,
        lang: Lang,
        scripts: &[&str],
        write_re: &Regex,
        exec_re: &Regex,
        target_re: &Regex,
        ctx: &Context,
    ) {
        for &script in scripts {
            let is_exec = exec_re.is_match(script);
            let mut has_dynamic_write = false;
            for m in write_re.find_iter(script) {
                let matched = m.as_str();
                let after = script[m.end()..].trim_start();
                if lang == Lang::Js && !matched.ends_with('(') && !after.starts_with('(') {
                    let is_destructured_binding =
                        matches!(after.as_bytes().first(), Some(b',' | b'}'))
                            && script[m.end()..].contains(&format!("{matched}("));
                    if is_destructured_binding {
                        continue;
                    }
                }
                let call_slice = &script[m.start()..];
                if is_non_writing_open_or_query(matched, call_slice, lang) {
                    continue;
                }
                if let Some(captures) = target_re.captures(call_slice) {
                    let mut extracted = false;
                    for cap in captures.iter().skip(1).flatten() {
                        let p = cap.as_str();
                        if !p.is_empty() {
                            self.write(p, ctx);
                            extracted = true;
                        }
                    }
                    if !extracted {
                        has_dynamic_write = true;
                    }
                } else {
                    has_dynamic_write = true;
                }
            }
            if is_exec || has_dynamic_write {
                self.write(".", ctx);
                self.result.analysis_incomplete = true;
            }
        }
    }

    fn inspect_awk_scripts(&mut self, scripts: &[&str], ctx: &Context) {
        for &script in scripts {
            let mut has_dynamic_or_exec = AWK_EXEC_RE.is_match(script);
            for m in AWK_PRINT_RE.find_iter(script) {
                let tail = &script[m.end()..];
                let mut depth = 0usize;
                let mut in_str = false;
                let mut chars = tail.char_indices().peekable();
                while let Some((i, ch)) = chars.next() {
                    if in_str {
                        if ch == '\\' {
                            chars.next();
                            continue;
                        }
                        if ch == '"' {
                            in_str = false;
                        }
                        continue;
                    }
                    match ch {
                        '"' => in_str = true,
                        '(' => depth += 1,
                        ')' => depth = depth.saturating_sub(1),
                        ';' | '}' | '\n' if depth == 0 => break,
                        '|' if depth == 0 => {
                            has_dynamic_or_exec = true;
                            break;
                        }
                        '>' if depth == 0 => {
                            let op_end = if matches!(chars.peek(), Some(&(_, '>'))) {
                                chars.next();
                                i + 2
                            } else {
                                i + 1
                            };
                            if let Some(after) = tail.get(op_end..) {
                                let stmt_end = after.find([';', '}', '\n']).unwrap_or(after.len());
                                if let Some(path) =
                                    after.get(..stmt_end).and_then(parse_awk_static_target)
                                {
                                    self.write(path, ctx);
                                } else {
                                    has_dynamic_or_exec = true;
                                }
                            } else {
                                has_dynamic_or_exec = true;
                            }
                            break;
                        }
                        _ => (),
                    }
                }
            }
            if has_dynamic_or_exec {
                self.write(".", ctx);
                self.result.analysis_incomplete = true;
            }
        }
    }

    pub(super) fn interpreter_command(
        &mut self,
        cmd: &str,
        args: &[String],
        bodies: &[&str],
        ctx: &Context,
    ) {
        match cmd {
            "node" | "deno" | "bun" => {
                let scripts = collect_js_scripts(cmd, args, bodies);
                self.record_interpreter_scripts(
                    Lang::Js,
                    &scripts,
                    &JS_WRITE_RE,
                    &JS_EXEC_RE,
                    &JS_TARGET_RE,
                    ctx,
                );
            }
            "ruby" => {
                let (scripts, inplace, files) = collect_ruby_scripts(args, bodies);
                if inplace {
                    if files.is_empty() {
                        self.write(".", ctx);
                    } else {
                        for f in files {
                            self.write(f, ctx);
                        }
                    }
                }
                self.record_interpreter_scripts(
                    Lang::Ruby,
                    &scripts,
                    &RUBY_WRITE_RE,
                    &RUBY_EXEC_RE,
                    &RUBY_TARGET_RE,
                    ctx,
                );
            }
            "php" => {
                let scripts = collect_php_scripts(args, bodies);
                self.record_interpreter_scripts(
                    Lang::Php,
                    &scripts,
                    &PHP_WRITE_RE,
                    &PHP_EXEC_RE,
                    &PHP_TARGET_RE,
                    ctx,
                );
            }
            "lua" => {
                let scripts = collect_lua_scripts(args, bodies);
                self.record_interpreter_scripts(
                    Lang::Lua,
                    &scripts,
                    &LUA_WRITE_RE,
                    &LUA_EXEC_RE,
                    &LUA_TARGET_RE,
                    ctx,
                );
            }
            "awk" | "gawk" | "mawk" => {
                let (scripts, inplace, files) = collect_awk_scripts(args, bodies);
                if inplace {
                    if files.is_empty() {
                        self.write(".", ctx);
                    } else {
                        for f in files {
                            self.write(f, ctx);
                        }
                    }
                }
                self.inspect_awk_scripts(&scripts, ctx);
            }
            _ => (),
        }
    }
}
