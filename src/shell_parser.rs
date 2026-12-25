use crate::{
    classifier::{classify_path, protected},
    config::ChainHomeConfig,
    paths::{home_dir, resolve_path},
    runner::CLIS,
};
use regex::Regex;
use serde::Serialize;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::LazyLock,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerCallHint {
    pub mode: String,
    pub workdir: PathBuf,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum CheckKind {
    Git,
    Test,
    Static,
}

#[derive(Default, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellCommandInspection {
    pub raw_worker_engine: Option<String>,
    pub raw_worker_target_dir: Option<PathBuf>,
    pub raw_worker_blocked: bool,
    pub shell_write_targets: Vec<PathBuf>,
    pub shell_recursive_delete_targets: Vec<PathBuf>,
    pub deletion_signals: Vec<DeletionSignal>,
    pub has_run_worker_wrapper: bool,
    pub has_orca_worker_start: bool,
    pub has_git_diff_or_status: bool,
    pub has_test_command: bool,
    pub has_static_audit_command: bool,
    pub detected_worker_workdir: Option<PathBuf>,
    pub detected_worker_mode: Option<String>,
    pub detected_worker_calls: Vec<WorkerCallHint>,
    #[serde(skip)]
    pub(crate) checks: Vec<(CheckKind, PathBuf)>,
}

mod commands;
mod deletions;
mod git_delete;
mod lexer;
mod pipe;
pub(crate) use deletions::has_dynamic_pattern;
pub use deletions::{DeletionCategory, DeletionSignal};
use lexer::{render_literal, variable_char, Lexer, Part, Separator, Token, Word};

#[derive(Clone)]
pub(super) struct Context {
    pub(super) cwd: PathBuf,
    pub(super) vars: HashMap<String, String>,
}

fn command_name(s: &str) -> &str {
    let name = s.rsplit(['/', '\\']).next().unwrap_or(s);
    match name.len().checked_sub(4) {
        Some(i) if name.is_char_boundary(i) && name[i..].eq_ignore_ascii_case(".exe") => &name[..i],
        _ => name,
    }
}
fn is_shell(s: &str) -> bool {
    matches!(s, "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish")
}
fn is_powershell(s: &str) -> bool {
    s.eq_ignore_ascii_case("powershell") || s.eq_ignore_ascii_case("pwsh")
}

mod powershell;
use powershell::powershell_write_targets;

fn assignment(s: &str) -> Option<(&str, &str)> {
    let (k, v) = s.split_once('=')?;
    (k.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic()) && k.chars().all(variable_char))
        .then_some((k, v))
}
fn argument<'a>(args: &'a [String], names: &[&str]) -> Option<&'a str> {
    for (i, s) in args.iter().enumerate() {
        if names.contains(&s.as_str()) {
            return args.get(i + 1).map(String::as_str);
        }
        if let Some((key, value)) = s.split_once('=') {
            if names.contains(&key) {
                return Some(value);
            }
        }
    }
    None
}

fn mktemp_value(command: &str, ctx: &Context) -> Option<String> {
    let tokens = Lexer {
        chars: command.chars().collect(),
        pos: 0,
    }
    .tokens();
    let mut words = Vec::new();
    for token in tokens {
        let Token::Word(w) = token else {
            return None;
        };
        words.push(
            w.iter()
                .map(|p| match p {
                    Part::Var(k) => ctx.vars.get(k).cloned().unwrap_or_default(),
                    _ => render_literal(std::slice::from_ref(p)),
                })
                .collect::<String>(),
        );
    }
    if words.first().map(|s| command_name(s)) != Some("mktemp") {
        return None;
    }
    let temp = ctx
        .vars
        .get("TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let args = &words[1..];
    let parent = argument(args, &["-p", "--tmpdir"]).map(|s| resolve_path(s, Some(&ctx.cwd)));
    let mut template = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-p" | "--tmpdir" => i += 1,
            v if !v.starts_with('-') => template = Some(v),
            _ => (),
        }
        i += 1;
    }
    let root = parent.unwrap_or_else(|| {
        if template.is_none() || args.iter().any(|a| a == "-t") {
            temp
        } else {
            ctx.cwd.clone()
        }
    });
    Some(
        resolve_path(template.unwrap_or("tmp.XXXXXXXX"), Some(&root))
            .to_string_lossy()
            .into_owned(),
    )
}

pub fn is_simple_cli_query(args: &[String]) -> bool {
    let a: Vec<_> = args.iter().map(String::as_str).collect();
    matches!(
        a.as_slice(),
        ["--version" | "-v" | "-V" | "--help" | "-h" | "models" | "whoami"]
            | ["login" | "auth", "status"]
            | ["plugin" | "plugins" | "mcp", "list"]
    )
}

fn agy_plugin_query(args: &[&str]) -> bool {
    matches!(
        args,
        ["usage", ..]
            | ["plugin", "--help" | "-h"]
            | [
                "plugin",
                "validate" | "list" | "check" | "show" | "info" | "status" | "inspect",
                ..
            ]
    ) && !args.iter().any(|arg| {
        matches!(
            arg.split('=').next(),
            Some("-p" | "--print" | "--prompt" | "--mode")
        )
    })
}

fn control_prefix(word: &str) -> bool {
    matches!(
        word,
        "{" | "}" | "!" | "then" | "do" | "else" | "elif" | "if" | "while" | "until"
    )
}

fn unwrap_command<'a>(mut words: &'a [String], ctx: &mut Context) -> &'a [String] {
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
        ) {
            break;
        }
        if cmd == "command"
            && args
                .first()
                .is_some_and(|a| matches!(a.as_str(), "-v" | "-V"))
        {
            return &[];
        }
        let mut i = 0;
        while let Some(s) = args.get(i).filter(|s| s.starts_with('-')) {
            i += 1;
            if s == "--" {
                break;
            }
            if matches!(
                (cmd, s.as_str()),
                ("env", "-u" | "--unset" | "-C" | "--chdir")
                    | ("sudo", "-u" | "-g" | "-h" | "-p" | "-C")
                    | ("nice", "-n" | "--adjustment")
                    | (
                        "timeout" | "gtimeout",
                        "-k" | "--kill-after" | "-s" | "--signal"
                    )
                    | (
                        "xargs",
                        "-n" | "-I"
                            | "-P"
                            | "-L"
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
            ) {
                if cmd == "env" && matches!(s.as_str(), "-C" | "--chdir") {
                    if let Some(p) = args.get(i) {
                        ctx.cwd = resolve_path(p, Some(&ctx.cwd));
                    }
                }
                i = (i + 1).min(args.len());
            }
        }
        if matches!(cmd, "timeout" | "gtimeout") {
            i = (i + 1).min(args.len());
        }
        words = &args[i..];
    }
    words
}

fn skips_verification(args: &[&str]) -> bool {
    args.iter().any(|arg| {
        matches!(
            *arg,
            "--help" | "-h" | "--version" | "-V" | "--list" | "--list-tests" | "--no-run"
        )
    })
}

fn test_command(cmd: &str, args: &[&str]) -> bool {
    let args = args.split(|s| *s == "--").next().unwrap_or_default();
    if skips_verification(args) {
        return false;
    }
    let action = args.first().copied().unwrap_or("");
    let common = |s: &str| {
        matches!(
            s,
            "test" | "check" | "typecheck" | "lint" | "build" | "verify"
        )
    };
    match cmd {
        "swift" | "bazel" => matches!(action, "test" | "build"),
        "dotnet" => action.eq_ignore_ascii_case("test") || action.eq_ignore_ascii_case("build"),
        "cargo" => matches!(action, "test" | "check" | "clippy"),
        "pytest" | "vitest" | "jest" | "tsc" | "check" | "verify.sh" | "check.ps1"
        | "verify.ps1" => true,
        // The POSIX lexer drops the backslash of `.\name.ps1`, leaving a leading dot.
        ".check.ps1" | ".verify.ps1" => true,
        "npm" | "pnpm" | "yarn" | "bun" => {
            common(action) || (action == "run" && args.get(1).is_some_and(|s| common(s)))
        }
        "npx" | "pnpx" | "bunx" => args
            .iter()
            .find(|s| !s.starts_with('-'))
            .is_some_and(|s| matches!(*s, "pytest" | "vitest" | "jest" | "tsc" | "eslint")),
        "python" | "python3" => args.windows(2).any(|w| {
            w[0] == "-m" && matches!(w[1], "pytest" | "unittest" | "mypy" | "ruff" | "flake8")
        }),
        "make" => args.iter().any(|s| common(s)),
        "node" => args.contains(&"--test"),
        "gradle" | "gradlew" | "mvn" => args
            .iter()
            .any(|s| matches!(*s, "test" | "check" | "verify")),
        "go" => action == "test",
        "agy" => args.starts_with(&["plugin", "validate"]) && agy_plugin_query(args),
        _ => false,
    }
}

static PY_WRITE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?x)(?:\bopen\s*\(\s*(?:[rbu]*['"][^'"]*['"]|[^,;\n]+)\s*,|\.open\s*\(|\bmode\s*=)"#,
        r#"\s*['"](?:[bt+]*[wax][bt+]*|[rbt]*\+[rbt]*)['"]"#,
        r#"|\b(?:write_text|write_bytes|shutil\.copy\w*|os\.(?:replace|rename|remove|unlink))\s*\("#,
    )).unwrap()
});
static PY_TARGET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?x)(?:\bopen\s*\(\s*[rbu]*['"]([^'"]+)['"]\s*,\s*(?:mode\s*=\s*)?['"][waxrbt+]*[wax+][waxrbt+]*['"]"#,
        r#"|\bPath\s*\(\s*[rbu]*['"]([^'"]+)['"]\s*\)\s*\.\s*write_(?:text|bytes)\s*\("#,
        r#"|\bPath\s*\(\s*[rbu]*['"]([^'"]+)['"]\s*\)\s*\.open\s*\(\s*(?:mode\s*=\s*)?['"][rwaxbt+]*[wax+][rwaxbt+]*['"]"#,
        r#"|os\.(?:remove|unlink)\s*\(\s*[rbu]*['"]([^'"]+)['"]"#,
        r#"|os\.(?:replace|rename)\s*\(\s*[rbu]*['"]([^'"]+)['"]\s*,\s*[rbu]*['"]([^'"]+)['"]"#,
        r#"|(?:shutil\.copy\w*|os\.(?:replace|rename))\s*\([^,]+,\s*[rbu]*['"]([^'"]+)['"])"#
    )).unwrap()
});
static PY_ARGV: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"sys\.argv\[(\d+)\]").unwrap());

pub(super) struct Inspector<'a> {
    result: ShellCommandInspection,
    config: &'a ChainHomeConfig,
    base: &'a Path,
    attest: bool,
}
impl Inspector<'_> {
    fn check(&mut self, kind: CheckKind, dir: PathBuf) {
        if self.attest {
            self.result.checks.push((kind, dir));
        }
    }

    pub(super) fn write(&mut self, path: &str, ctx: &Context) {
        if path.is_empty()
            || path == "/dev/null"
            || cfg!(windows) && path.eq_ignore_ascii_case("NUL")
        {
            return;
        }
        self.result.checks.clear();
        let resolved = resolve_path(path, Some(&ctx.cwd));
        if !self.result.shell_write_targets.contains(&resolved) {
            self.result.shell_write_targets.push(resolved);
        }
    }

    pub(super) fn recursive_delete(&mut self, path: &str, ctx: &Context) {
        if path.is_empty()
            || path == "/dev/null"
            || cfg!(windows) && path.eq_ignore_ascii_case("NUL")
        {
            return;
        }
        self.result.checks.clear();
        let resolved = resolve_path(path, Some(&ctx.cwd));
        if !self
            .result
            .shell_recursive_delete_targets
            .contains(&resolved)
        {
            self.result.shell_recursive_delete_targets.push(resolved);
        }
    }
    fn expand(&mut self, w: &Word, ctx: &Context, depth: u8) -> String {
        w.iter()
            .map(|part| match part {
                Part::Literal(t) => t.clone(),
                Part::Var(k) => ctx.vars.get(k).cloned().unwrap_or_else(|| format!("${k}")),
                Part::Command(command) => {
                    if depth < 4 {
                        let prior = self.attest;
                        self.attest = false;
                        self.inspect(command, &mut ctx.clone(), depth + 1);
                        self.attest = prior;
                    }
                    mktemp_value(command, ctx).unwrap_or_else(|| format!("$({command})"))
                }
            })
            .collect()
    }
    pub(super) fn inspect_nested(&mut self, script: &str, ctx: &Context, depth: u8) {
        if depth < 4 && !script.trim().is_empty() {
            let prior = self.attest;
            self.attest = false;
            self.inspect(script, &mut ctx.clone(), depth + 1);
            self.attest = prior;
        }
    }
    fn inspect(&mut self, script: &str, ctx: &mut Context, depth: u8) {
        let mut segment = Vec::new();
        let mut stack = Vec::new();
        let mut piped_bodies = Vec::new();
        let mut tokens = Lexer {
            chars: script.chars().collect(),
            pos: 0,
        }
        .tokens();
        while matches!(tokens.last(), Some(Token::Break(Separator::Sequence))) {
            tokens.pop();
        }
        // Only commands whose exit status contributes to the final success provide audit evidence.
        let last_reset = tokens
            .iter()
            .rposition(|t| matches!(t, Token::Break(op) if *op != Separator::And));
        let mut conditional = false;
        let mut start = 0;
        for (i, token) in tokens
            .into_iter()
            .chain([Token::Break(Separator::Sequence)])
            .enumerate()
        {
            match token {
                Token::Break(_) | Token::GroupStart | Token::GroupEnd => {
                    let prior = self.attest;
                    self.attest &=
                        !conditional && last_reset.is_none_or(|boundary| start > boundary);
                    let incoming = std::mem::take(&mut piped_bodies);
                    let produced = self.segment(&segment, ctx, depth, incoming);
                    self.attest = prior;
                    if let Token::Break(op) = token {
                        conditional = op == Separator::Or;
                        if op == Separator::Pipe {
                            piped_bodies = produced;
                        }
                    }
                    start = i + 1;
                    segment.clear();
                    match token {
                        Token::GroupStart => stack.push(ctx.clone()),
                        Token::GroupEnd => {
                            if let Some(parent) = stack.pop() {
                                *ctx = parent;
                            }
                        }
                        _ => (),
                    }
                }
                t => segment.push(t),
            }
        }
    }
    fn segment(
        &mut self,
        tokens: &[Token],
        ctx: &mut Context,
        depth: u8,
        incoming_pipe: Vec<String>,
    ) -> Vec<String> {
        let mut words = vec![];
        let mut bodies = incoming_pipe;
        let mut trunc_redirects = vec![];
        let mut stream = None;
        let mut local = ctx.clone();
        for token in tokens {
            match token {
                Token::Redirect(op) => stream = Some(op.as_str()),
                Token::HereDoc(body) => bodies.push(body.clone()),
                Token::Word(w) => {
                    let s = self.expand(w, &local, depth);
                    if let Some(op) = stream.take() {
                        if op.contains('>')
                            && !(op.ends_with('&')
                                && (s == "-" || s.bytes().all(|b| b.is_ascii_digit())))
                        {
                            self.write(&s, ctx);
                            if !op.contains(">>")
                                && !s.is_empty()
                                && s != "/dev/null"
                                && !(cfg!(windows) && s.eq_ignore_ascii_case("NUL"))
                            {
                                trunc_redirects.push(s.clone());
                            }
                        }
                        if op.ends_with("<<<") {
                            bodies.push(s);
                        }
                    } else if words.is_empty() && control_prefix(&s) {
                        self.attest &= s != "!";
                    } else {
                        if words
                            .iter()
                            .all(|v: &String| assignment(v).is_some() || v == "export")
                        {
                            if let Some((k, v)) = assignment(&s) {
                                local.vars.insert(k.into(), v.into());
                            }
                        }
                        words.push(s);
                    }
                }
                _ => (),
            }
        }
        if !trunc_redirects.is_empty() {
            let mut redir_ctx = local.clone();
            let unwrapped = unwrap_command(&words, &mut redir_ctx);
            self.inspect_redirect_truncations(&trunc_redirects, unwrapped, ctx);
        }
        if words.is_empty() {
            return vec![];
        }
        if words
            .iter()
            .all(|v| assignment(v).is_some() || v == "export")
        {
            ctx.vars = local.vars;
            return vec![];
        }
        let words = unwrap_command(&words, &mut local);
        let Some((program, args)) = words.split_first() else {
            return vec![];
        };
        let cmd = command_name(program);
        let produced = pipe::extract_pipe_payload(cmd, args, &bodies);
        let bodies_ref: Vec<_> = bodies.iter().map(String::as_str).collect();
        if cmd == "cd" {
            let path = args
                .iter()
                .find(|s| s.as_str() != "--")
                .map(String::as_str)
                .unwrap_or("~");
            let path = if path == "-" {
                &ctx.vars["OLDPWD"]
            } else {
                path
            };
            let next = resolve_path(path, Some(&ctx.cwd));
            ctx.vars
                .insert("OLDPWD".into(), ctx.cwd.to_string_lossy().into_owned());
            ctx.cwd = next;
            ctx.vars
                .insert("PWD".into(), ctx.cwd.to_string_lossy().into_owned());
            return vec![];
        }
        if depth < 4 {
            if is_shell(cmd) {
                if let Some(i) = args
                    .iter()
                    .position(|s| s.starts_with('-') && !s.starts_with("--") && s.contains('c'))
                {
                    if let Some(script) = args.get(i + 1) {
                        self.inspect(script, &mut local, depth + 1);
                    }
                } else if args.is_empty() || args.iter().all(|s| s == "-" || s == "-s") {
                    for script in &bodies_ref {
                        self.inspect(script, &mut local, depth + 1);
                    }
                } else if let Some((script, rest)) = args
                    .split_first()
                    .filter(|(s, _)| command_name(s) == "run-worker.sh")
                {
                    self.command(command_name(script), rest, &local, &bodies_ref, depth);
                }
            }
            if is_powershell(cmd) {
                if let Some(i) = args.iter().position(|s| {
                    s.eq_ignore_ascii_case("-c") || s.eq_ignore_ascii_case("-command")
                }) {
                    let script = args[i + 1..].join(" ");
                    if !script.is_empty() {
                        self.inspect(&script, &mut local, depth + 1);
                    }
                }
            }
            if cmd == "eval" {
                self.inspect(&args.join(" "), ctx, depth + 1);
                return vec![];
            }
        }
        if cmd == "uv" && args.first().is_some_and(|s| s == "run") {
            if let Some(i) = args[1..].iter().position(|s| !s.starts_with('-')) {
                self.command(
                    command_name(&args[i + 1]),
                    &args[i + 2..],
                    &local,
                    &bodies_ref,
                    depth,
                );
            }
            return vec![];
        }
        self.command(cmd, args, &local, &bodies_ref, depth);
        produced
    }

    fn git_command(&mut self, args: &[&str], ctx: &Context) {
        let mut git_ctx = ctx.clone();
        let mut args = args.iter();
        let mut work_tree = None;
        let action = loop {
            match args.next().copied() {
                Some("-C") => {
                    if let Some(path) = args.next() {
                        git_ctx.cwd = resolve_path(path, Some(&git_ctx.cwd));
                    }
                }
                Some("--work-tree") => work_tree = args.next().copied(),
                Some("-c" | "--git-dir" | "--namespace" | "--config-env") => {
                    args.next();
                }
                Some(s) if s.starts_with("-C") => {
                    git_ctx.cwd = resolve_path(&s[2..], Some(&git_ctx.cwd));
                }
                Some(s) if s.starts_with("--work-tree=") => {
                    work_tree = s.strip_prefix("--work-tree=")
                }
                Some(s) if s.starts_with('-') => (),
                Some(s) => break s,
                None => return,
            }
        };
        if let Some(path) = work_tree {
            git_ctx.cwd = resolve_path(path, Some(&git_ctx.cwd));
        }
        let args = args.as_slice();
        let (options, explicit_paths) = match args.iter().position(|s| *s == "--") {
            Some(i) => (&args[..i], Some(&args[i + 1..])),
            None => (args, None),
        };
        match action {
            "diff" | "status" => {
                self.result.has_git_diff_or_status = true;
                self.check(CheckKind::Git, git_ctx.cwd);
                return;
            }
            "apply" => {
                if !options
                    .iter()
                    .any(|s| matches!(*s, "--check" | "--stat" | "--summary" | "--numstat"))
                {
                    self.write(".", &git_ctx);
                }
                return;
            }
            "reset" => {
                if options.contains(&"--hard") {
                    self.write(".", &git_ctx);
                }
                return;
            }
            "checkout" | "restore" | "clean" | "rm" | "mv" | "switch" => (),
            _ => return,
        }
        let valued = match action {
            "checkout" => "bB",
            "restore" => "s",
            "clean" => "e",
            _ => "",
        };
        let mut paths = Vec::new();
        let mut short = String::new();
        let mut iter = options.iter().copied();
        while let Some(arg) = iter.next() {
            if arg.starts_with("--") {
                if matches!(
                    arg,
                    "--source" | "--exclude" | "--orphan" | "--conflict" | "--pathspec-from-file"
                ) {
                    iter.next();
                }
            } else if let Some(flags) = arg.strip_prefix('-') {
                for (i, flag) in flags.char_indices() {
                    short.push(flag);
                    if valued.contains(flag) {
                        if i + 1 == flags.len() {
                            iter.next();
                        }
                        break;
                    }
                }
            } else {
                paths.push(arg);
            }
        }
        let force = short.contains('f') || options.contains(&"--force");
        let dry_run = short.contains('n') || options.contains(&"--dry-run");
        let staged = short.contains('S') || options.contains(&"--staged");
        let worktree = short.contains('W') || options.contains(&"--worktree");
        let new_branch = short.contains(['b', 'B']) || options.contains(&"--orphan");
        let path_file = options
            .iter()
            .any(|s| s.starts_with("--pathspec-from-file"));
        match action {
            "checkout" => {
                if force || path_file || explicit_paths.is_some() {
                    paths.clear();
                } else if new_branch || paths.is_empty() {
                    return;
                }
            }
            "switch" if force || options.contains(&"--discard-changes") => paths.clear(),
            "restore" if !staged || worktree => (),
            "clean" if force && !dry_run => (),
            "rm" | "mv" if !dry_run => (),
            _ => return,
        }
        paths.extend_from_slice(explicit_paths.unwrap_or_default());
        if paths.is_empty() {
            self.write(".", &git_ctx);
        }
        for path in paths {
            self.write(path, &git_ctx);
        }
    }

    fn command(&mut self, cmd: &str, args: &[String], ctx: &Context, bodies: &[&str], depth: u8) {
        let names: Vec<_> = args.iter().map(String::as_str).collect();
        if matches!(cmd, "echo" | "printf") {
            return;
        }
        let lowercase = cmd.to_ascii_lowercase();
        if test_command(&lowercase, &names) {
            self.result.has_test_command = true;
            // A test runner can receive its own query flags after the CLI separator.
            if !skips_verification(&names) {
                self.check(CheckKind::Test, ctx.cwd.clone());
            }
        } else if cmd == "run-worker.sh"
            && matches!(names.as_slice(), ["--self-test" | "--selftest"])
        {
            // The wrapper diagnostic is visible to callers but cannot certify the project.
            self.result.has_test_command = true;
        }
        let guard = matches!(cmd, "chain-home" | "chain-home-guard" | "orch-guard");
        let orca = cmd == "orca" && names.starts_with(&["orchestration", "worker-start"]);
        let wrapper = cmd == "run-worker.sh" || guard && names.first() == Some(&"run");
        let query = names
            .iter()
            .take_while(|s| !matches!(*s, &"--prompt" | &"--"))
            .any(|s| matches!(*s, "--help" | "-h" | "--self-test" | "--selftest"));
        if (wrapper || orca) && !query {
            self.result.has_run_worker_wrapper |= wrapper;
            self.result.has_orca_worker_start |= orca;
            let positional = if guard && wrapper && args.len() == 5 && !args[1].starts_with('-') {
                Some(&args[1..])
            } else {
                None
            };
            let workdir = resolve_path(
                argument(args, &["--workdir", "--cwd", "-C", "--working-directory"])
                    .or_else(|| positional.map(|p| p[2].as_str()))
                    .unwrap_or("."),
                Some(&ctx.cwd),
            );
            let mode = argument(args, &["--mode"])
                .or_else(|| positional.map(|p| p[1].as_str()))
                .unwrap_or("readonly")
                .to_owned();
            if mode != "readonly" {
                self.result.checks.clear();
            }
            self.result.detected_worker_mode = Some(mode.clone());
            self.result.detected_worker_workdir = Some(workdir.clone());
            self.result
                .detected_worker_calls
                .push(WorkerCallHint { mode, workdir });
        }
        if guard
            && names.first() == Some(&"static-audit")
            && !query
            && !names.iter().any(|arg| {
                arg.starts_with("--allow-") || matches!(*arg, "--cached" | "--help" | "-h")
            })
        {
            self.result.has_static_audit_command = true;
            let mut options = names[1..].iter().copied();
            let mut path = ".";
            while let Some(arg) = options.next() {
                match arg {
                    "--base" | "--base-ref" => {
                        options.next();
                    }
                    "--" => {
                        path = options.next().unwrap_or(".");
                        break;
                    }
                    p if !p.starts_with('-') => {
                        path = p;
                        break;
                    }
                    _ => (),
                }
            }
            self.check(CheckKind::Static, resolve_path(path, Some(&ctx.cwd)));
        }
        if CLIS.contains(&lowercase.as_str()) {
            let target = resolve_path(
                argument(args, &["-C", "--cd", "--cwd", "--workdir"]).unwrap_or("."),
                Some(&ctx.cwd),
            );
            let classification = classify_path(&target.to_string_lossy(), None, self.config, false);
            let query = is_simple_cli_query(args) || lowercase == "agy" && agy_plugin_query(&names);
            let blocked = !query
                && (classification.enforced
                    || classification.worker_blocked_protected_path
                    || [
                        Some(self.base),
                        classification.repo_root.as_deref(),
                        Some(&ctx.cwd),
                    ]
                    .into_iter()
                    .flatten()
                    .any(|root| protected(&target, Some(root), &self.config.protected_paths)));
            if blocked || !self.result.raw_worker_blocked {
                self.result.raw_worker_engine = Some(lowercase);
                self.result.raw_worker_target_dir = Some(target);
            }
            self.result.raw_worker_blocked |= blocked;
            return;
        }
        let cmd = lowercase.as_str();
        self.inspect_command_deletions(cmd, args, &names, ctx, bodies, depth);
        if let Some(targets) = powershell_write_targets(cmd, args) {
            for target in targets {
                self.write(target, ctx);
            }
            return;
        }
        match cmd {
            "tee" | "touch" | "cp" | "mv" | "rm" | "unlink" | "patch" | "truncate" | "rsync"
            | "curl" | "find" => self.file_command(cmd, &names, ctx),
            "dd" => {
                for path in names.iter().filter_map(|s| s.strip_prefix("of=")) {
                    self.write(path, ctx);
                }
            }
            "git" => self.git_command(&names, ctx),
            "sed" | "perl" => {
                let mut inplace = false;
                let mut expression = false;
                let mut options = true;
                let mut files = vec![];
                let mut i = 0;
                while i < args.len() {
                    let a = &args[i];
                    i += 1;
                    if !options || !a.starts_with('-') {
                        if expression {
                            files.push(a);
                        } else {
                            expression = true;
                        }
                        continue;
                    }
                    if a == "--" {
                        options = false;
                        continue;
                    }
                    if matches!(a.as_str(), "-e" | "-f" | "--expression" | "--file")
                        || cmd == "perl" && !a.starts_with("--") && a.ends_with('e')
                    {
                        expression = true;
                        i += 1;
                    } else if a.starts_with("-e")
                        || a.starts_with("-f")
                        || a.starts_with("--expression=")
                        || a.starts_with("--file=")
                    {
                        expression = true;
                        continue;
                    }
                    if a == "--in-place"
                        || a.starts_with("--in-place=")
                        || !a.starts_with("--") && a[1..].contains('i')
                    {
                        inplace = true;
                        if cmd == "sed"
                            && a == "-i"
                            && args
                                .get(i)
                                .is_some_and(|s| s.is_empty() || s.starts_with('.'))
                        {
                            i += 1;
                        }
                    }
                }
                if inplace {
                    for f in files {
                        self.write(f, ctx);
                    }
                }
            }
            "python" | "python3" => {
                let mut scripts = bodies.to_vec();
                let first_arg = if let Some(index) = args.iter().position(|s| s == "-c") {
                    if let Some(code) = args.get(index + 1) {
                        scripts.push(code);
                    }
                    index + 2
                } else {
                    args.iter().position(|s| s == "-").map_or(0, |i| i + 1)
                };
                for script in scripts.into_iter().filter(|s| PY_WRITE.is_match(s)) {
                    let mut found = false;
                    for captures in PY_TARGET.captures_iter(script) {
                        for path in captures.iter().skip(1).flatten() {
                            self.write(path.as_str(), ctx);
                            found = true;
                        }
                    }
                    for capture in PY_ARGV.captures_iter(script) {
                        if let Some(arg) = capture[1]
                            .parse::<usize>()
                            .ok()
                            .and_then(|n| n.checked_sub(1))
                            .and_then(|n| args.get(first_arg.saturating_add(n)))
                        {
                            self.write(arg, ctx);
                            found = true;
                        }
                    }
                    if !found {
                        self.write(".", ctx);
                    }
                }
            }
            _ => (),
        }
    }
}

pub fn inspect_shell_command(
    script: &str,
    base: &Path,
    config: &ChainHomeConfig,
) -> ShellCommandInspection {
    let cwd = resolve_path(".", Some(base));
    let vars = HashMap::from([
        ("HOME".into(), home_dir().to_string_lossy().into_owned()),
        (
            "TMPDIR".into(),
            std::env::var_os("TMPDIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir)
                .to_string_lossy()
                .into_owned(),
        ),
        ("PWD".into(), cwd.to_string_lossy().into_owned()),
        ("OLDPWD".into(), cwd.to_string_lossy().into_owned()),
    ]);
    let mut inspector = Inspector {
        result: Default::default(),
        config,
        base,
        attest: true,
    };
    inspector.inspect(script, &mut Context { cwd, vars }, 0);
    inspector.result
}

#[cfg(test)]
mod tests;
