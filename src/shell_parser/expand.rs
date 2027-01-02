use super::*;

// List short options that own the rest of a bundle, then standalone options taking a value.
fn wrapper_options(cmd: &str) -> Option<(&'static str, &'static str)> {
    Some(match cmd {
        "env" => ("uCSPa", "--unset --chdir --split-string"),
        "sudo" => ("ughpCDRTUrt", "--user --group --host --prompt --chdir --chroot --command-timeout --role --type --close-from --other-user"),
        "doas" => ("Cua", ""),
        "nice" => ("n", "--adjustment"),
        "timeout" | "gtimeout" => ("ks", "--kill-after --signal"),
        "xargs" => ("", "-n -I -J -P -L -R -S -a -d -s -E --max-args --max-procs --max-lines --arg-file --delimiter --max-chars --process-slot-var"),
        "caffeinate" => ("tw", ""),
        "time" => ("fo", "--format --output"),
        "exec" => ("", "-a"),
        "stdbuf" => ("ioe", "--input --output --error"),
        "ionice" => ("cnpPu", "--class --classdata --pid --pgid --uid"),
        "taskset" => ("cp", "--cpu-list --pid"),
        "flock" => ("", "-w --wait --timeout -E --conflict-exit-code"),
        "strace" | "ltrace" => ("eopusSPEIOabAF", "--trace --output --attach --user --string-limit --status --decode-fds --signal --syscall-limit --env"),
        "rlwrap" => ("abCDfgHlmMOpPqSstwz", "--command-name --file --history-filename --logfile --prompt-colour --substitute-prompt --wait-before-prompt --filter"),
        "watch" => ("nq", "--interval --equexit"),
        "sshpass" => ("pfdP", ""),
        "arch" => ("", "-arch -d -e"),
        "script" => ("", "-O -I -B -T -o --log-in --log-out --log-io --log-timing --output-limit"),
        "nohup" | "command" | "busybox" | "setsid" | "chrt" | "unbuffer" | "builtin" | "su" => ("", ""),
        _ => return None,
    })
}
#[derive(Default)]
pub(super) struct Wrapper {
    pub scripts: Vec<String>,
    pub outputs: Vec<String>,
    pub bypass: bool,
    pub xargs: bool,
}
fn option<'a>(s: &'a str, short: &str) -> (&'a str, Option<&'a str>) {
    if s.starts_with("--") {
        return option_value(s);
    }
    if let Some(i) = s
        .strip_prefix('-')
        .and_then(|v| v.find(|c| short.contains(c)))
    {
        let (key, tail) = s[i + 1..].split_at(1);
        return (key, (!tail.is_empty()).then_some(tail));
    }
    ("", None)
}
fn su<'a>(args: &'a [String], info: &mut Wrapper) -> &'a [String] {
    let mut rest = None;
    let mut it = args.iter();
    while let Some(s) = it.next() {
        let (key, attached) = option(s, "csgGw");
        let takes = "s g G w --shell --group --supp-group --whitelist-environment";
        match key {
            "c" | "--command" | "--session-command" => {
                let value = attached.or_else(|| it.next().map(String::as_str));
                info.scripts.extend(value.map(str::to_owned));
                return &[];
            }
            "--" if rest.is_none() => rest = Some(it.as_slice()),
            _ if attached.is_none() && listed(takes, key) => {
                it.next();
            }
            _ => (),
        }
    }
    rest.unwrap_or_default()
}
fn script_option(s: &str) -> Option<Option<&str>> {
    match option(s, "cwE") {
        ("c" | "--command", v) => Some(v),
        _ => None,
    }
}
fn wrapper_args<'a>(
    cmd: &str,
    args: &'a [String],
    opts: (&str, &str),
    ctx: &mut Context,
    info: &mut Wrapper,
) -> &'a [String] {
    let (short, long) = opts;
    let mut it = args.iter().peekable();
    let mut skip = listed("timeout gtimeout chrt taskset flock script", cmd);
    let mut watch = cmd == "watch";
    let mut script = None;
    while let Some(s) = it.next_if(|s| s.starts_with('-')) {
        if s == "--" {
            break;
        }
        if matches!(cmd, "script" | "flock") {
            if let Some(v) = script_option(s) {
                if let Some(v) = v.or_else(|| it.next().map(String::as_str)) {
                    script = Some(v);
                }
                continue;
            }
            if cmd == "script" && s == "-t" {
                it.next_if(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()));
            }
        }
        let taskset =
            listed("-p --pid --cpu-list", s) || s.starts_with("-c") || s.starts_with("--cpu-list=");
        match cmd {
            "watch" if s == "--exec" || option(s, "xnq").0 == "x" => watch = false,
            "chrt" if listed("-p --pid -m --max", s) => skip = false,
            "taskset" if taskset => skip = false,
            _ => (),
        }
        let (key, attached) = option(s, short);
        let takes = listed(long, s) || key.len() == 1 && short.contains(key);
        let mut next = || if takes { it.next() } else { it.peek().copied() };
        let Some(v) = attached.or_else(|| next().map(String::as_str)) else {
            continue;
        };
        match (cmd, key) {
            ("env", "S" | "--split-string") => {
                let mut out = v.to_owned();
                for extra in it {
                    out.push(' ');
                    out.push_str(&shell_quote_arg(extra));
                }
                info.scripts.push(out);
                return &[];
            }
            ("env", "C") | ("sudo", "D") | ("sudo" | "env" | "time", "--chdir") => {
                ctx.cwd = resolve_path(v, Some(&ctx.cwd))
            }
            ("time", "o" | "--output") if !ignored(v) => info.outputs.push(v.into()),
            _ => (),
        }
    }
    let mut rest = &args[args.len() - it.len()..];
    if cmd == "script" {
        info.outputs
            .extend(rest.first().filter(|f| f.as_str() != "/dev/null").cloned());
    }
    if skip && !rest.is_empty() {
        rest = &rest[1..];
    }
    if cmd == "flock" && script.is_none() {
        if let Some(v) = rest.first().and_then(|s| script_option(s)) {
            script = v.or_else(|| rest.get(1).map(String::as_str));
            rest = &[];
        }
    }
    if let Some(s) = script {
        info.scripts.push(s.into());
        return &[];
    }
    if watch && !rest.is_empty() {
        info.scripts.push(rest.join(" "));
        return &[];
    }
    rest
}
pub(super) fn unwrap_command<'a>(
    mut words: &'a [String],
    ctx: &mut Context,
) -> (&'a [String], Wrapper) {
    let mut info = Wrapper::default();
    while let Some((first, args)) = words.split_first() {
        if let Some((k, v)) = assignment(first) {
            ctx.vars.insert(k.into(), v.into());
        } else if first != "&" && !control_prefix(first) {
            let cmd = command_name(first);
            let Some(opts) = wrapper_options(cmd) else {
                break;
            };
            info.bypass |= !matches!(cmd, "time" | "caffeinate");
            info.xargs |= cmd == "xargs";
            let query = args.first().is_some_and(|s| listed("-v -V", s));
            words = match cmd {
                "command" if query => &[],
                "su" => su(args, &mut info),
                _ => wrapper_args(cmd, args, opts, ctx, &mut info),
            };
            continue;
        }
        words = args;
    }
    (words, info)
}
fn shell_quote_arg(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
impl Inspector<'_> {
    pub(super) fn shell(
        &mut self,
        cmd: &str,
        args: &[String],
        bodies: &[&str],
        ctx: &mut Context,
        depth: u8,
    ) {
        let mut it = args.iter().map(String::as_str);
        let mut noexec = false;
        let file = loop {
            let Some(s) = it.next() else { break None };
            match s {
                "--" if is_shell(cmd) => break it.next(),
                "--" => continue,
                _ if !is_shell(cmd) => break Some(s),
                "--help" | "--version" => return,
                "-o" | "+o" => noexec |= it.next() == Some("noexec"),
                _ if s.starts_with("--") || s.starts_with('+') && s.len() > 1 => (),
                _ if !s.starts_with('-') => break Some(s),
                _ if s.contains('c') => {
                    if let Some(code) = it.next() {
                        let mut sub = ctx.clone();
                        let rest: Vec<String> = it.map(str::to_owned).collect();
                        if rest.len() > 1 {
                            set_positional_args(&mut sub, &rest[1..]);
                        } else {
                            clear_positional_args(&mut sub);
                        }
                        self.shell_body(cmd, code, &mut sub, depth);
                    }
                    return;
                }
                _ => noexec |= s.contains('n'),
            }
        };
        if noexec {
            return;
        }
        match file {
            Some(f) if is_shell(cmd) && command_name(f) == "run-worker.sh" => {
                let rest = &args[args.len() - it.len()..];
                self.command("run-worker.sh", rest, ctx, bodies, depth);
            }
            Some(f) => {
                let path = resolve_path(f, Some(&ctx.cwd));
                if !listed("verify.sh ./verify.sh check.sh ./check.sh", f)
                    || self.result.shell_write_targets.contains(&path)
                {
                    self.incomplete(ctx);
                }
            }
            None if is_shell(cmd) => {
                let mut sub = ctx.clone();
                clear_positional_args(&mut sub);
                for s in bodies {
                    self.shell_body(cmd, s, &mut sub, depth);
                }
            }
            None => (),
        }
    }
    pub(super) fn shell_body(&mut self, cmd: &str, s: &str, ctx: &mut Context, depth: u8) {
        if depth >= MAX_SHELL_DEPTH {
            self.fail_closed_max_depth(cmd, ctx);
        } else {
            self.inspect(s, ctx, depth + 1, is_powershell(cmd));
        }
    }
}
const MAX_FN_DEPTH: u8 = 4;
const MAX_FN_EXPANSIONS: usize = 32;
const MAX_LOOP_ITEMS: usize = 32;
const MAX_LOOP_ITERATIONS: usize = 128;
const MAX_LOOP_DEPTH: u8 = 4;
const MAX_EXPANDED_FIELDS: usize = 64;
pub(super) fn identifier(name: &str) -> bool {
    name.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic())
        && name.chars().all(variable_char)
}
fn function_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| variable_char(c) || matches!(c, '-' | '.' | ':'))
        && name.chars().any(|c| c.is_ascii_alphabetic() || c == '_')
}
fn literal(t: &Token) -> Option<&str> {
    let Token::Word(w) = t else { return None };
    let [Part::Literal(s)] = w.as_slice() else {
        return None;
    };
    Some(s)
}
fn skip_sequences(tokens: &[Token], mut index: usize) -> usize {
    while matches!(tokens.get(index), Some(Token::Break(Separator::Sequence))) {
        index += 1;
    }
    index
}
fn command_start(tokens: &[Token], index: usize) -> bool {
    index == 0
        || matches!(
            tokens[index - 1],
            Token::Break(_) | Token::GroupStart | Token::GroupEnd
        )
        || literal(&tokens[index - 1]).is_some_and(control_prefix)
        || (index >= 2
            && literal(&tokens[index]) == Some("{")
            && literal(&tokens[index - 2]) == Some("function")
            && literal(&tokens[index - 1]).is_some_and(function_name))
}
fn definition(tokens: &[Token]) -> Option<(&str, &[Token], usize)> {
    let keyword = literal(tokens.first()?) == Some("function");
    let mut i = usize::from(keyword);
    let name = literal(tokens.get(i)?).filter(|name| function_name(name))?;
    i += 1;
    if matches!(tokens[i..], [Token::GroupStart, Token::GroupEnd, ..]) {
        i += 2;
    } else if !keyword {
        return None;
    }
    i = skip_sequences(tokens, i);
    let subshell = matches!(tokens.get(i)?, Token::GroupStart);
    if !subshell && literal(&tokens[i]) != Some("{") {
        return None;
    }
    let j = block_end(tokens, i + 1, if subshell { "(" } else { "{" })?;
    Some((name, &tokens[i + 1..j], j + 1))
}
fn block_end(t: &[Token], start: usize, kind: &str) -> Option<usize> {
    let mut level = 1;
    for i in start..t.len() {
        let s = if kind == "(" {
            match t[i] {
                Token::GroupStart => "(",
                Token::GroupEnd => ")",
                _ => continue,
            }
        } else if command_start(t, i) {
            literal(&t[i]).unwrap_or("")
        } else {
            continue;
        };
        match (kind, s) {
            ("(", "(") | ("{", "{") | ("for", "for" | "while" | "until" | "select") => level += 1,
            ("(", ")") | ("{", "}") | ("for", "done") => level -= 1,
            _ => continue,
        }
        if level == 0 {
            return Some(i);
        }
    }
    None
}
pub(super) fn assignment_statement(words: &[String]) -> bool {
    if words.is_empty() {
        return false;
    }
    let mut rest = words
        .iter()
        .map(String::as_str)
        .skip_while(|s| assignment(s).is_some());
    match rest.next() {
        None => true,
        Some("export" | "local" | "declare" | "typeset" | "readonly") => rest
            .skip_while(|s| s.starts_with('-'))
            .all(|s| assignment(s).is_some() || identifier(s)),
        _ => false,
    }
}
pub(super) fn record_local_declarations(words: &[String], scope: &mut HashSet<String>) {
    let mut it = words.iter().map(String::as_str).peekable();
    while it.next_if(|s| assignment(s).is_some()).is_some() {}
    if !matches!(it.next(), Some("local" | "declare" | "typeset")) {
        return;
    }
    while let Some(flag) = it.next_if(|s| s.starts_with('-')) {
        if flag == "--" {
            break;
        }
        if flag.contains('g') {
            return;
        }
    }
    scope.extend(it.map(|s| assignment(s).map_or(s, |a| a.0).to_owned()));
}
fn is_positional_var(name: &str) -> bool {
    matches!(name, "@" | "*") || (!name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()))
}
pub(super) fn positional_args(ctx: &Context) -> Vec<String> {
    (1..)
        .map_while(|n| ctx.vars.get(&n.to_string()).cloned())
        .collect()
}
pub(super) fn clear_positional_args(ctx: &mut Context) {
    ctx.vars.retain(|k, _| !is_positional_var(k));
}
pub(super) fn set_positional_args(ctx: &mut Context, args: &[String]) {
    clear_positional_args(ctx);
    for (i, arg) in args.iter().enumerate() {
        ctx.vars.insert((i + 1).to_string(), arg.clone());
    }
    let joined = args.join(" ");
    ctx.vars.insert("@".into(), joined.clone());
    ctx.vars.insert("*".into(), joined);
}

impl Inspector<'_> {
    pub(super) fn limit(&mut self) {
        self.result.checks.clear();
        self.result.analysis_incomplete = true;
    }
    pub(super) fn compound(
        &mut self,
        tokens: &[Token],
        ctx: &mut Context,
        depth: u8,
    ) -> Option<usize> {
        let prefix = tokens
            .iter()
            .take_while(|token| literal(token).is_some_and(control_prefix))
            .count();
        let tokens = &tokens[prefix..];
        if let Some((name, body, consumed)) = definition(tokens) {
            self.functions.insert(name.to_owned(), body.to_vec());
            return Some(prefix + consumed);
        }
        if literal(tokens.first()?) != Some("for") {
            return None;
        }
        let name = literal(tokens.get(1)?).filter(|name| identifier(name))?;
        let explicit = literal(tokens.get(2)?) == Some("in");
        let mut end = if explicit { 3 } else { 2 };
        while explicit && matches!(tokens.get(end), Some(Token::Word(_))) {
            end += 1;
        }
        let start = skip_sequences(tokens, end);
        if explicit && start == end || literal(tokens.get(start)?) != Some("do") {
            return None;
        }
        let body = start + 1;
        let done = block_end(&tokens[body..], 0, "for")? + body;
        let mut items = vec![];
        let mut truncated = false;
        if explicit {
            for t in &tokens[3..end] {
                if let Token::Word(w) = t {
                    items.extend(self.expand_fields(w, ctx, depth));
                }
                if items.len() > MAX_LOOP_ITEMS {
                    truncated = true;
                    break;
                }
            }
        } else if ctx.vars.contains_key("@") {
            items = positional_args(ctx);
            if items.len() > MAX_LOOP_ITEMS {
                truncated = true;
            }
        } else {
            truncated = true;
        }
        items.truncate(MAX_LOOP_ITEMS);
        let prior = self.attest;
        self.attest = false;
        if depth >= MAX_LOOP_DEPTH || self.loop_iterations >= MAX_LOOP_ITERATIONS {
            self.limit();
            if depth == MAX_LOOP_DEPTH {
                self.inspect_tokens(&tokens[body..done], ctx, depth + 1);
            }
        } else {
            for item in items {
                if self.loop_iterations >= MAX_LOOP_ITERATIONS {
                    truncated = true;
                    break;
                }
                self.loop_iterations += 1;
                ctx.vars.insert(name.to_owned(), item);
                self.inspect_tokens(&tokens[body..done], ctx, depth + 1);
            }
            if truncated {
                self.limit();
                let mut fallback = ctx.clone();
                fallback.vars.remove(name);
                fallback.loop_placeholder = Some(format!("${name}"));
                self.inspect_tokens(&tokens[body..done], &mut fallback, depth + 1);
            }
        }
        self.attest = prior;
        Some(prefix + done + 1)
    }
    pub(super) fn expand_fields(
        &mut self,
        word: &[Part],
        ctx: &mut Context,
        depth: u8,
    ) -> Vec<String> {
        let mut pieces = word.splitn(2, |p| matches!(p, Part::Var(k) if k == "@"));
        let before = pieces.next().unwrap_or_default();
        let Some(suffix_word) = pieces.next().filter(|_| ctx.vars.contains_key("@")) else {
            return vec![self.expand(word, ctx, depth)];
        };
        let args = positional_args(ctx);
        let prefix = self.expand(before, ctx, depth);
        if args.is_empty() {
            if prefix.is_empty() && suffix_word.is_empty() {
                return Vec::new();
            }
            let suffix = self.expand(suffix_word, ctx, depth);
            return vec![format!("{prefix}{suffix}")];
        }
        let suffix_fields = self.expand_fields(suffix_word, ctx, depth);
        let mut out = Vec::new();
        for arg in &args {
            for suffix in &suffix_fields {
                if out.len() >= MAX_EXPANDED_FIELDS {
                    self.limit();
                    return out;
                }
                out.push(format!("{prefix}{arg}{suffix}"));
            }
        }
        out
    }
    pub(super) fn call_function(
        &mut self,
        name: &str,
        args: &[String],
        call_env: &Context,
        caller_ctx: &mut Context,
        depth: u8,
    ) -> bool {
        let Some(body) = self.functions.get(name) else {
            return false;
        };
        if self.fn_depth >= MAX_FN_DEPTH || self.fn_expansions >= MAX_FN_EXPANSIONS {
            self.limit();
            return true;
        }
        let body = body.clone();
        let mut local = call_env.clone();
        set_positional_args(&mut local, args);
        self.fn_expansions += 1;
        self.fn_depth += 1;
        self.local_scopes.push(HashSet::new());
        self.inspect_tokens(&body, &mut local, depth);
        let locals = self.local_scopes.pop().unwrap_or_default();
        self.fn_depth -= 1;
        caller_ctx.cwd = local.cwd;
        for (k, v) in local.vars {
            if !is_positional_var(&k) && !locals.contains(&k) && call_env.vars.get(&k) != Some(&v) {
                caller_ctx.vars.insert(k, v);
            }
        }
        true
    }
}

// Expand at most 16 alternatives across three nested or consecutive braces.
fn range(inner: &str) -> Option<Result<Vec<String>, ()>> {
    let mut parts = inner.split("..");
    let (a, b) = (parts.next()?, parts.next()?);
    let raw = parts.next().unwrap_or("1").parse::<i64>().ok()?;
    let step = raw.unsigned_abs();
    if parts.next().is_some() {
        return None;
    }
    if step == 0 {
        return Some(Err(()));
    }
    let (start, end, letters) = match (a.as_bytes(), b.as_bytes()) {
        ([x], [y]) if x.is_ascii_alphabetic() && y.is_ascii_alphabetic() => {
            (*x as i64, *y as i64, true)
        }
        _ => (a.parse::<i64>().ok()?, b.parse().ok()?, false),
    };
    let n = start.abs_diff(end) / step;
    if n >= 16 {
        return Some(Err(()));
    }
    let pad = |s: &str| {
        let digits = s.strip_prefix('-').unwrap_or(s);
        usize::from(digits.len() > 1 && digits.starts_with('0')) * s.len()
    };
    let width = pad(a).max(pad(b));
    let delta = if end >= start {
        step as i128
    } else {
        -(step as i128)
    };
    let mut values = vec![];
    for i in 0..=n {
        let x = i128::from(start) + i128::from(i) * delta;
        let value = if letters {
            char::from(x as u8).to_string()
        } else {
            format!("{x:0width$}")
        };
        values.push(value);
    }
    Some(Ok(values))
}
fn braces(s: &str, depth: u8, out: &mut Vec<String>) -> Result<(), ()> {
    for (open, _) in s.match_indices('{') {
        let (prefix, rest) = s.split_at_checked(open).ok_or(())?;
        if prefix.ends_with('$') {
            continue;
        }
        let inner = rest.strip_prefix('{').ok_or(())?;
        let mut level = 0;
        let mut start = 0;
        let mut parts = vec![];
        for (i, c) in inner.char_indices() {
            match c {
                '{' => level += 1,
                '}' if level > 0 => level -= 1,
                ',' if level == 0 => {
                    parts.push(inner.get(start..i).ok_or(())?.to_owned());
                    if parts.len() >= 16 {
                        return Err(());
                    }
                    start = i + 1;
                }
                '}' => {
                    let last = inner.get(start..i).ok_or(())?;
                    if parts.is_empty() {
                        let Some(r) = range(last) else { break };
                        parts = r?;
                    } else {
                        parts.push(last.to_owned());
                    }
                    if depth >= 3 {
                        return Err(());
                    }
                    let suffix = inner.get(i + c.len_utf8()..).ok_or(())?;
                    for alt in parts {
                        let next = format!("{prefix}{alt}{suffix}");
                        braces(&next, depth + 1, out)?;
                    }
                    return Ok(());
                }
                _ => (),
            }
        }
    }
    if out.len() >= 16 {
        return Err(());
    }
    out.push(s.to_owned());
    Ok(())
}
fn parent(raw: &str) -> String {
    let path = if cfg!(windows) {
        raw.replace('\\', "/")
    } else {
        raw.to_owned()
    };
    let prefix = path
        .split('/')
        .take_while(|s| !has_dynamic_pattern(s))
        .collect::<Vec<_>>()
        .join("/");
    match prefix.as_str() {
        "" if path.starts_with('/') => "/".into(),
        "" => ".".into(),
        _ => prefix,
    }
}

// Expand all target kinds consistently, including the static ancestor of a dynamic path.
use Target::*;

#[derive(Clone, Copy)]
pub(super) enum Target {
    Write,
    DeleteTree,
    WriteTree,
    Link,
}
fn insert(list: &mut Vec<PathBuf>, p: &str, ctx: &Context) {
    if !ignored(p) {
        let path = resolve_path(p, Some(&ctx.cwd));
        if !list.contains(&path) {
            list.push(path);
        }
    }
}
impl Inspector<'_> {
    pub(super) fn target(&mut self, path: &str, ctx: &Context, kind: Target) {
        if ignored(path) {
            return;
        }
        let r = &mut self.result;
        if !matches!(kind, Link) {
            r.checks.clear();
        }
        let mut items = vec![];
        let overflow = braces(path, 0, &mut items).is_err();
        if overflow {
            items = vec![parent(path)];
        }
        for p in items {
            let dynamic = p.contains(['*', '?', '[', '$', '`'])
                || p.split('{')
                    .skip(1)
                    .any(|s| s.split_once('}').is_some_and(|(s, _)| s.contains("..")));
            let list = match kind {
                Write => &mut r.shell_write_targets,
                DeleteTree => &mut r.shell_recursive_delete_targets,
                WriteTree => &mut r.shell_recursive_write_targets,
                Link => &mut r.shell_link_sources,
            };
            // Keep the dynamic ancestor without counting the fallback variable as a file.
            if !matches!(kind, Write) || ctx.loop_placeholder.as_deref() != Some(p.as_str()) {
                insert(list, &p, ctx);
            }
            if overflow || dynamic {
                let ancestor = if overflow { p } else { parent(&p) };
                if matches!(kind, Write) {
                    insert(&mut r.shell_recursive_delete_targets, &ancestor, ctx);
                } else {
                    insert(list, &ancestor, ctx);
                }
            }
        }
    }
    pub(super) fn write(&mut self, path: &str, ctx: &Context) {
        self.target(path, ctx, Write);
    }
    pub(super) fn tree(&mut self, path: &str, ctx: &Context, kind: Target) {
        self.write(path, ctx);
        self.target(path, ctx, kind);
    }
}
