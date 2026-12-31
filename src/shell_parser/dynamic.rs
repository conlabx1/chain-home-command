use super::{
    assignment, command_name, control_prefix, has_dynamic_pattern, Context, DeletionCategory,
    DeletionSignal, Inspector,
};
use crate::paths::resolve_path;

const MAX_BRACE_EXPANSIONS: usize = 16;
const MAX_BRACE_DEPTH: usize = 3;

#[derive(Default, Debug)]
pub(super) struct UnwrapInfo {
    pub(super) nested_scripts: Vec<String>,
    pub(super) wrapper_write_targets: Vec<String>,
    pub(super) from_xargs: bool,
}

pub(super) enum ShellInvocation<'a> {
    Query,
    InlineCommand(Option<&'a str>),
    Stdin,
    RunWorker(&'a str, &'a [String]),
    ExternalScript(&'a str),
}

pub(super) fn parse_shell_invocation(args: &[String]) -> ShellInvocation<'_> {
    let mut noexec = false;
    let mut i = 0;
    while i < args.len() {
        let s = args[i].as_str();
        if s == "--" {
            i += 1;
            break;
        }
        if matches!(s, "--help" | "--version") {
            return ShellInvocation::Query;
        }
        if matches!(s, "-o" | "+o") {
            if args.get(i + 1).is_some_and(|v| v == "noexec") {
                noexec = true;
            }
            i = (i + 2).min(args.len());
            continue;
        }
        if s.starts_with("--") {
            i += 1;
            continue;
        }
        if s.starts_with('-') && s.len() > 1 {
            if s[1..].contains('c') {
                return ShellInvocation::InlineCommand(args.get(i + 1).map(String::as_str));
            }
            if s[1..].contains('n') {
                noexec = true;
            }
            i += 1;
            continue;
        }
        if s.starts_with('+') && s.len() > 1 {
            i += 1;
            continue;
        }
        if s == "-" {
            i += 1;
            continue;
        }
        break;
    }
    if noexec {
        return ShellInvocation::Query;
    }
    match args.get(i) {
        None => ShellInvocation::Stdin,
        Some(file) if command_name(file) == "run-worker.sh" => {
            ShellInvocation::RunWorker(file.as_str(), &args[i + 1..])
        }
        Some(file) => ShellInvocation::ExternalScript(file.as_str()),
    }
}

fn shell_quote_arg(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':' | b'=' | b'~')
        })
    {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn join_script_with_rest(base: &str, rest: &[String]) -> String {
    let mut out = base.to_owned();
    for extra in rest {
        out.push(' ');
        out.push_str(&shell_quote_arg(extra));
    }
    out
}

fn extract_flock_c_flag(s: &str) -> Option<Option<&str>> {
    if matches!(s, "-c" | "--command") {
        return Some(None);
    }
    if let Some(script) = s.strip_prefix("--command=") {
        return Some(Some(script));
    }
    if s.starts_with('-') && !s.starts_with("--") && s.len() > 1 {
        for (ci, ch) in s[1..].char_indices() {
            let rest = &s[1 + ci + ch.len_utf8()..];
            if ch == 'c' {
                return Some((!rest.is_empty()).then_some(rest));
            }
            if matches!(ch, 'w' | 'E') {
                break;
            }
        }
    }
    None
}

fn is_readonly_git_xargs(args: &[String]) -> bool {
    let mut iter = args.iter().map(String::as_str);
    let mut subcmd = None;
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        if subcmd.is_none() {
            if matches!(arg, "-c" | "--config-env")
                || arg.starts_with("-c")
                || arg.starts_with("--config-env=")
            {
                return false;
            }
            if matches!(arg, "-C" | "--git-dir" | "--work-tree" | "--namespace") {
                iter.next();
                continue;
            }
            if arg.starts_with('-') {
                continue;
            }
            if matches!(arg, "status" | "diff" | "log" | "show") {
                subcmd = Some(arg);
                continue;
            }
            return false;
        }
        if matches!(arg, "--output" | "-o" | "--ext-diff" | "--textconv")
            || arg.starts_with("--output=")
            || (arg.starts_with("-o") && !arg.starts_with("--"))
        {
            return false;
        }
    }
    subcmd.is_some()
}

pub(super) fn unwrap_command<'a>(
    mut words: &'a [String],
    ctx: &mut Context,
) -> (&'a [String], bool, UnwrapInfo) {
    let mut bypassed_functions = false;
    let mut info = UnwrapInfo::default();
    while let Some((first, args)) = words.split_first() {
        if first == "&" || control_prefix(first) {
            words = args;
            continue;
        }
        if let Some((k, v)) = assignment(first) {
            ctx.vars.insert(k.into(), v.into());
            words = args;
            continue;
        }
        let cmd = command_name(first);
        if !matches!(
            cmd,
            "env"
                | "nohup"
                | "exec"
                | "command"
                | "time"
                | "sudo"
                | "caffeinate"
                | "nice"
                | "timeout"
                | "gtimeout"
                | "xargs"
                | "busybox"
                | "stdbuf"
                | "setsid"
                | "chrt"
                | "ionice"
                | "taskset"
                | "doas"
                | "su"
                | "flock"
                | "strace"
                | "ltrace"
                | "unbuffer"
                | "rlwrap"
                | "watch"
                | "sshpass"
                | "arch"
                | "script"
                | "builtin"
        ) {
            break;
        }
        if cmd == "command"
            && args
                .first()
                .is_some_and(|a| matches!(a.as_str(), "-v" | "-V"))
        {
            return (&[], true, info);
        }
        if !matches!(cmd, "time" | "caffeinate") {
            bypassed_functions = true;
        }
        if cmd == "xargs" {
            info.from_xargs = true;
        }
        if cmd == "su" {
            let mut i = 0;
            while i < args.len() {
                let s = args[i].as_str();
                if matches!(s, "-c" | "--command") {
                    if let Some(script) = args.get(i + 1) {
                        info.nested_scripts.push(script.clone());
                    }
                    return (&[], bypassed_functions, info);
                }
                if let Some(script) = s.strip_prefix("--command=") {
                    info.nested_scripts.push(script.to_owned());
                    return (&[], bypassed_functions, info);
                }
                if s == "--" {
                    words = &args[i + 1..];
                    break;
                }
                if matches!(
                    s,
                    "--shell" | "--group" | "--supp-group" | "--whitelist-environment"
                ) {
                    i = (i + 2).min(args.len());
                    continue;
                }
                if s.starts_with('-') && !s.starts_with("--") && s.len() > 1 {
                    let mut consumed_next = false;
                    for (ci, ch) in s[1..].char_indices() {
                        let rest = &s[1 + ci + ch.len_utf8()..];
                        if ch == 'c' {
                            if !rest.is_empty() {
                                info.nested_scripts.push(rest.to_owned());
                            } else if let Some(script) = args.get(i + 1) {
                                info.nested_scripts.push(script.clone());
                            }
                            return (&[], bypassed_functions, info);
                        }
                        if matches!(ch, 's' | 'g' | 'G' | 'w') {
                            if rest.is_empty() {
                                consumed_next = true;
                            }
                            break;
                        }
                    }
                    i = (i + 1 + usize::from(consumed_next)).min(args.len());
                    continue;
                }
                i += 1;
            }
            if i >= args.len() {
                return (&[], bypassed_functions, info);
            }
            continue;
        }
        let mut i = 0;
        let mut saw_chrt_pid = false;
        let mut saw_taskset_list_or_pid = false;
        let mut watch_exec_mode = false;
        let mut flock_cmd_script: Option<String> = None;
        let mut script_cmd: Option<String> = None;
        while let Some(s) = args.get(i).filter(|s| s.starts_with('-')) {
            i += 1;
            if s == "--" {
                break;
            }
            if cmd == "script" {
                if let Some(attached) = extract_flock_c_flag(s) {
                    if let Some(script) = attached {
                        script_cmd = Some(script.to_owned());
                    } else if let Some(script) = args.get(i) {
                        script_cmd = Some(script.clone());
                        i = (i + 1).min(args.len());
                    }
                    continue;
                }
                if s == "-t"
                    && args
                        .get(i)
                        .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                {
                    i = (i + 1).min(args.len());
                    continue;
                }
            }
            if cmd == "env" {
                if matches!(s.as_str(), "-S" | "--split-string") {
                    if let Some(raw) = args.get(i) {
                        let rest = args.get(i + 1..).unwrap_or(&[]);
                        info.nested_scripts.push(join_script_with_rest(raw, rest));
                    }
                    return (&[], bypassed_functions, info);
                }
                if let Some(raw) = s
                    .strip_prefix("--split-string=")
                    .or_else(|| s.strip_prefix("-S").filter(|v| !v.is_empty()))
                {
                    let rest = &args[i..];
                    info.nested_scripts.push(join_script_with_rest(raw, rest));
                    return (&[], bypassed_functions, info);
                }
                if let Some(p) = s.strip_prefix("--chdir=") {
                    ctx.cwd = resolve_path(p, Some(&ctx.cwd));
                    continue;
                }
            }
            if cmd == "flock" {
                if let Some(attached) = extract_flock_c_flag(s) {
                    if let Some(script) = attached {
                        flock_cmd_script = Some(script.to_owned());
                    } else if let Some(script) = args.get(i) {
                        flock_cmd_script = Some(script.clone());
                        i = (i + 1).min(args.len());
                    }
                    continue;
                }
            }
            if cmd == "chrt" && matches!(s.as_str(), "-p" | "--pid" | "-m" | "--max") {
                saw_chrt_pid = true;
            }
            if cmd == "taskset"
                && (matches!(s.as_str(), "-p" | "--pid" | "-c" | "--cpu-list")
                    || s.starts_with("-c")
                    || s.starts_with("--cpu-list="))
            {
                saw_taskset_list_or_pid = true;
            }
            if cmd == "watch" && matches!(s.as_str(), "-x" | "--exec") {
                watch_exec_mode = true;
            }
            let takes_next = matches!(
                (cmd, s.as_str()),
                ("env", "-u" | "--unset" | "-C" | "--chdir")
                    | ("sudo", "-u" | "-g" | "-h" | "-p" | "-C")
                    | ("doas", "-C" | "-u")
                    | ("nice", "-n" | "--adjustment")
                    | (
                        "timeout" | "gtimeout",
                        "-k" | "--kill-after" | "-s" | "--signal"
                    )
                    | (
                        "xargs",
                        "-n" | "-I"
                            | "-J"
                            | "-P"
                            | "-L"
                            | "-R"
                            | "-S"
                            | "-a"
                            | "-d"
                            | "-s"
                            | "-E"
                            | "--max-args"
                            | "--max-procs"
                            | "--max-lines"
                            | "--arg-file"
                            | "--delimiter"
                            | "--max-chars"
                            | "--process-slot-var"
                    )
                    | ("caffeinate", "-t" | "-w")
                    | ("time", "-f" | "-o")
                    | ("exec", "-a")
                    | ("stdbuf", "--input" | "--output" | "--error")
                    | (
                        "ionice",
                        "--class" | "--classdata" | "--pid" | "--pgid" | "--uid"
                    )
                    | ("taskset", "--cpu-list" | "--pid")
                    | (
                        "flock",
                        "-w" | "--wait" | "--timeout" | "-E" | "--conflict-exit-code"
                    )
                    | (
                        "strace" | "ltrace",
                        "--trace"
                            | "--output"
                            | "--attach"
                            | "--user"
                            | "--string-limit"
                            | "--status"
                            | "--decode-fds"
                            | "--signal"
                            | "--syscall-limit"
                            | "--env"
                    )
                    | (
                        "rlwrap",
                        "--command-name"
                            | "--file"
                            | "--history-filename"
                            | "--logfile"
                            | "--prompt-colour"
                            | "--substitute-prompt"
                            | "--wait-before-prompt"
                            | "--filter"
                    )
                    | ("watch", "-n" | "--interval" | "-q" | "--equexit")
                    | ("sshpass", "-p" | "-f" | "-d" | "-P")
                    | ("arch", "-arch" | "-d" | "-e")
                    | (
                        "script",
                        "-O" | "-I"
                            | "-B"
                            | "-T"
                            | "-o"
                            | "--log-in"
                            | "--log-out"
                            | "--log-io"
                            | "--log-timing"
                            | "--output-limit"
                    )
            ) || match cmd {
                "stdbuf" => short_flag_takes_next(s, "ioe"),
                "ionice" => short_flag_takes_next(s, "cnpPu"),
                "taskset" => short_flag_takes_next(s, "cp"),
                "strace" | "ltrace" => short_flag_takes_next(s, "eopusSPEIOabAF"),
                "rlwrap" => short_flag_takes_next(s, "abcCDfgHilmMnoOpPqSstvwz"),
                _ => false,
            };
            if takes_next {
                if cmd == "env" && matches!(s.as_str(), "-C" | "--chdir") {
                    if let Some(p) = args.get(i) {
                        ctx.cwd = resolve_path(p, Some(&ctx.cwd));
                    }
                }
                i = (i + 1).min(args.len());
            }
        }
        if matches!(cmd, "timeout" | "gtimeout")
            || (cmd == "chrt" && !saw_chrt_pid)
            || (cmd == "taskset" && !saw_taskset_list_or_pid)
        {
            i = (i + 1).min(args.len());
        } else if cmd == "flock" {
            if let Some(script) = flock_cmd_script {
                info.nested_scripts.push(script);
                return (&[], bypassed_functions, info);
            }
            // Skip lockfile operand; check if `-c <script>` / `-c<script>` follows lockfile.
            i = (i + 1).min(args.len());
            if let Some(attached) = args.get(i).and_then(|a| extract_flock_c_flag(a)) {
                if let Some(script) = attached {
                    info.nested_scripts.push(script.to_owned());
                } else if let Some(script) = args.get(i + 1) {
                    info.nested_scripts.push(script.clone());
                }
                return (&[], bypassed_functions, info);
            }
        } else if cmd == "watch" && !watch_exec_mode {
            let rest = &args[i..];
            if !rest.is_empty() {
                info.nested_scripts.push(rest.join(" "));
                return (&[], bypassed_functions, info);
            }
        } else if cmd == "script" {
            if let Some(logfile) = args.get(i).filter(|f| f.as_str() != "/dev/null") {
                info.wrapper_write_targets.push(logfile.clone());
            }
            if let Some(script) = script_cmd {
                info.nested_scripts.push(script);
                return (&[], bypassed_functions, info);
            }
            i = (i + 1).min(args.len());
        }
        words = &args[i..];
    }
    (words, bypassed_functions, info)
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum BraceExpansion {
    Plain,
    Expanded(Vec<String>),
    Overflow { static_parent: String },
}

fn short_flag_takes_next(arg: &str, valued_chars: &str) -> bool {
    if arg.starts_with("--") || !arg.starts_with('-') || arg.len() < 2 {
        return false;
    }
    let flags = &arg[1..];
    for (idx, ch) in flags.char_indices() {
        if valued_chars.contains(ch) {
            return idx + ch.len_utf8() == flags.len();
        }
    }
    false
}

fn parse_brace_range(inner: &str) -> Option<Result<Vec<String>, ()>> {
    let parts: Vec<&str> = inner.split("..").collect();
    if !matches!(parts.len(), 2 | 3) {
        return None;
    }
    let step: usize = if parts.len() == 3 {
        let s: i64 = parts[2].parse().ok()?;
        if s == 0 {
            return Some(Err(()));
        }
        usize::try_from(s.unsigned_abs()).ok()?
    } else {
        1
    };
    if let (Ok(start), Ok(end)) = (parts[0].parse::<i64>(), parts[1].parse::<i64>()) {
        let diff = start.abs_diff(end);
        let count = diff / (step as u64) + 1;
        if count > MAX_BRACE_EXPANSIONS as u64 {
            return Some(Err(()));
        }
        let pad_width = [parts[0], parts[1]]
            .iter()
            .filter_map(|p| {
                let digits = p.strip_prefix('-').unwrap_or(p);
                (digits.len() > 1 && digits.starts_with('0')).then_some(p.len())
            })
            .max()
            .unwrap_or(0);
        let mut items = Vec::with_capacity(count as usize);
        let mut cur = start;
        let dir = if end >= start { 1i64 } else { -1i64 };
        let delta = i64::try_from(step).ok()?.checked_mul(dir)?;
        for _ in 0..count {
            if pad_width > 0 {
                items.push(format!("{cur:0pad_width$}"));
            } else {
                items.push(cur.to_string());
            }
            cur = cur.saturating_add(delta);
        }
        return Some(Ok(items));
    }
    let (b0, b1) = (parts[0].as_bytes(), parts[1].as_bytes());
    if b0.len() == 1 && b1.len() == 1 && b0[0].is_ascii_alphabetic() && b1[0].is_ascii_alphabetic()
    {
        let diff = b0[0].abs_diff(b1[0]) as usize;
        let count = diff / step + 1;
        if count > MAX_BRACE_EXPANSIONS {
            return Some(Err(()));
        }
        let mut items = Vec::with_capacity(count);
        for k in 0..count {
            let off = (k * step) as u8;
            let ch = if b1[0] >= b0[0] {
                b0[0] + off
            } else {
                b0[0] - off
            };
            items.push(String::from(ch as char));
        }
        return Some(Ok(items));
    }
    None
}

fn has_brace_range(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' && (i == 0 || bytes[i - 1] != b'$') {
            if let Some(rel_end) = raw[i + 1..].find('}') {
                let inner = &raw[i + 1..i + 1 + rel_end];
                if inner.contains("..") {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

pub(super) fn has_glob_or_var(raw: &str) -> bool {
    raw.contains(['*', '?', '[', '$', '`']) || has_brace_range(raw)
}

pub(super) fn static_parent_before_dynamic(raw: &str) -> String {
    let normalized = if cfg!(windows) {
        raw.replace('\\', "/")
    } else {
        raw.to_owned()
    };
    let is_abs = normalized.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in normalized.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg.contains(['*', '?', '[', '$', '`', '{', '}']) {
            break;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        if is_abs {
            "/".into()
        } else {
            ".".into()
        }
    } else if is_abs {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

fn find_expandable_brace(s: &str) -> Option<(usize, usize, Result<Vec<String>, ()>)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' && (i == 0 || bytes[i - 1] != b'$') {
            let mut depth = 1usize;
            let mut j = i + 1;
            let mut commas = Vec::new();
            while j < bytes.len() && depth > 0 {
                match bytes[j] {
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    b',' if depth == 1 => commas.push(j),
                    _ => (),
                }
                j += 1;
            }
            if depth == 0 {
                if !commas.is_empty() {
                    let mut alts = Vec::with_capacity(commas.len() + 1);
                    let mut start = i + 1;
                    for c in commas {
                        alts.push(s.get(start..c)?.to_owned());
                        start = c + 1;
                    }
                    alts.push(s.get(start..j)?.to_owned());
                    return Some((i, j, Ok(alts)));
                }
                let inner = s.get(i + 1..j)?;
                if let Some(range) = parse_brace_range(inner) {
                    return Some((i, j, range));
                }
            }
        }
        i += 1;
    }
    None
}

fn expand_braces_inner(s: &str, depth: usize, out: &mut Vec<String>) -> bool {
    let Some((open, close, alts_res)) = find_expandable_brace(s) else {
        if out.len() >= MAX_BRACE_EXPANSIONS {
            return false;
        }
        out.push(s.to_owned());
        return true;
    };
    if depth >= MAX_BRACE_DEPTH {
        return false;
    }
    let Ok(alts) = alts_res else {
        return false;
    };
    let (Some(prefix), Some(suffix)) = (s.get(..open), s.get(close + 1..)) else {
        return false;
    };
    for alt in alts {
        let candidate = format!("{prefix}{alt}{suffix}");
        if !expand_braces_inner(&candidate, depth + 1, out) {
            return false;
        }
    }
    true
}

pub(super) fn expand_braces(raw: &str) -> BraceExpansion {
    if !raw.contains('{') || !raw.contains('}') {
        return BraceExpansion::Plain;
    }
    if find_expandable_brace(raw).is_none() {
        return BraceExpansion::Plain;
    }
    let mut out = Vec::new();
    if expand_braces_inner(raw, 0, &mut out) {
        BraceExpansion::Expanded(out)
    } else {
        BraceExpansion::Overflow {
            static_parent: static_parent_before_dynamic(raw),
        }
    }
}

pub(super) fn is_xargs_mutating_or_shell(cmd: &str) -> bool {
    if matches!(cmd, "[" | "[[" | "test") {
        return false;
    }
    has_dynamic_pattern(cmd)
        || matches!(
            cmd,
            "sh" | "bash"
                | "zsh"
                | "dash"
                | "ksh"
                | "fish"
                | "powershell"
                | "pwsh"
                | "eval"
                | "python"
                | "python3"
                | "node"
                | "deno"
                | "bun"
                | "ruby"
                | "perl"
                | "php"
                | "lua"
                | "awk"
                | "gawk"
                | "mawk"
                | "osascript"
                | "sed"
                | "rm"
                | "unlink"
                | "rmdir"
                | "trash"
                | "shred"
                | "srm"
                | "wipe"
                | "mv"
                | "cp"
                | "touch"
                | "tee"
                | "truncate"
                | "patch"
                | "dd"
                | "rsync"
                | "curl"
                | "wget"
                | "install"
                | "ln"
                | "chmod"
                | "chown"
                | "chgrp"
                | "tar"
                | "unzip"
                | "find"
                | "git"
                | "remove-item"
                | "ri"
                | "del"
                | "erase"
                | "rd"
                | "set-content"
                | "out-file"
                | "add-content"
                | "clear-content"
        )
        || cmd.starts_with("python3.")
}

impl Inspector<'_> {
    pub(super) fn fail_closed_max_depth(&mut self, tool: &str, ctx: &Context) {
        self.result.analysis_incomplete = true;
        self.write(".", ctx);
        self.push_deletion_signal(DeletionSignal {
            category: DeletionCategory::ScriptDelete,
            tool: tool.to_owned(),
            targets: vec![ctx.cwd.clone()],
            target_label: "<max-depth>".into(),
            allow_if_all_temp: false,
        });
    }

    pub(super) fn inspect_dynamic_command(
        &mut self,
        program: &str,
        args: &[String],
        ctx: &Context,
    ) {
        self.result.analysis_incomplete = true;
        let mut positional = Vec::new();
        let mut after_sep = false;
        for arg in args {
            if !after_sep && arg == "--" {
                after_sep = true;
                continue;
            }
            if after_sep || !arg.starts_with('-') || arg == "-" {
                positional.push(arg.as_str());
            }
        }
        let mut targets = Vec::new();
        if positional.is_empty() {
            self.write(".", ctx);
            targets.push(ctx.cwd.clone());
        } else {
            for arg in positional {
                self.write(arg, ctx);
                targets.push(resolve_path(arg, Some(&ctx.cwd)));
            }
        }
        self.push_deletion_signal(DeletionSignal {
            category: DeletionCategory::FsDelete,
            tool: "<dynamic>".into(),
            targets,
            target_label: program.to_owned(),
            allow_if_all_temp: false,
        });
    }

    pub(super) fn fail_closed_xargs(
        &mut self,
        cmd: &str,
        args: &[String],
        ctx: &Context,
        prev_writes: usize,
        prev_signals: usize,
        has_dynamic_pipe: bool,
    ) {
        let lower = cmd.to_ascii_lowercase();
        if lower == "git" && is_readonly_git_xargs(args) {
            return;
        }
        let mutating = is_xargs_mutating_or_shell(&lower);
        let no_static_writes = self.result.shell_write_targets.len() == prev_writes;
        let has_placeholder = args
            .iter()
            .any(|a| a.contains("{}") || has_dynamic_pattern(a));
        if mutating && (no_static_writes || has_placeholder || has_dynamic_pipe) {
            self.result.analysis_incomplete = true;
            self.write(".", ctx);
            let has_fail_closed = self.result.deletion_signals[prev_signals..]
                .iter()
                .any(|s| !s.allow_if_all_temp);
            if !has_fail_closed {
                self.push_deletion_signal(DeletionSignal {
                    category: DeletionCategory::FsDelete,
                    tool: format!("xargs {cmd}"),
                    targets: vec![ctx.cwd.clone()],
                    target_label: "<xargs-dynamic>".into(),
                    allow_if_all_temp: false,
                });
            }
        }
    }
}
