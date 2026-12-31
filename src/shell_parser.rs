use crate::{
    classifier::{classify_path, protected},
    config::ChainHomeConfig,
    paths::{home_dir, resolve_path},
    runner::CLIS,
};
use regex::Regex;
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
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
    pub shell_link_sources: Vec<PathBuf>,
    pub shell_recursive_write_targets: Vec<PathBuf>,
    pub deletion_signals: Vec<DeletionSignal>,
    pub has_run_worker_wrapper: bool,
    pub has_orca_worker_start: bool,
    pub has_git_diff_or_status: bool,
    pub has_test_command: bool,
    pub has_static_audit_command: bool,
    pub detected_worker_workdir: Option<PathBuf>,
    pub detected_worker_mode: Option<String>,
    pub detected_worker_calls: Vec<WorkerCallHint>,
    pub analysis_incomplete: bool,
    #[serde(skip)]
    pub(crate) checks: Vec<(CheckKind, PathBuf)>,
}

impl ShellCommandInspection {
    pub(crate) fn merge(&mut self, other: Self) {
        if self.raw_worker_engine.is_none() {
            self.raw_worker_engine = other.raw_worker_engine;
        }
        if self.raw_worker_target_dir.is_none() {
            self.raw_worker_target_dir = other.raw_worker_target_dir;
        }
        self.raw_worker_blocked |= other.raw_worker_blocked;
        self.shell_write_targets.extend(other.shell_write_targets);
        self.shell_recursive_delete_targets
            .extend(other.shell_recursive_delete_targets);
        self.shell_link_sources.extend(other.shell_link_sources);
        self.shell_recursive_write_targets
            .extend(other.shell_recursive_write_targets);
        self.deletion_signals.extend(other.deletion_signals);
        self.has_run_worker_wrapper |= other.has_run_worker_wrapper;
        self.has_orca_worker_start |= other.has_orca_worker_start;
        self.has_git_diff_or_status |= other.has_git_diff_or_status;
        self.has_test_command |= other.has_test_command;
        self.has_static_audit_command |= other.has_static_audit_command;
        if self.detected_worker_workdir.is_none() {
            self.detected_worker_workdir = other.detected_worker_workdir;
        }
        if self.detected_worker_mode.is_none() {
            self.detected_worker_mode = other.detected_worker_mode;
        }
        self.detected_worker_calls
            .extend(other.detected_worker_calls);
        self.analysis_incomplete |= other.analysis_incomplete;
        self.checks.extend(other.checks);
    }
}

mod commands;
mod deletions;
mod dynamic;
mod functions;
mod git_delete;
mod interpreters;
mod lexer;
mod pipe;
mod writers;
pub(crate) use deletions::has_dynamic_pattern;
pub use deletions::{DeletionCategory, DeletionSignal};
use dynamic::{parse_shell_invocation, unwrap_command, ShellInvocation};
use functions::{assignment_statement, identifier, record_local_declarations};
use lexer::{render_literal, variable_char, Lexer, Part, Separator, Token, MAX_EXPANSION_DEPTH};

pub(super) const MAX_SHELL_DEPTH: u8 = 8;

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
    identifier(k).then_some((k, v))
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

fn is_test_builtin(cmd: &str) -> bool {
    matches!(cmd, "[" | "[[" | "test")
}

fn substitution_value(command: &str, ctx: &Context) -> Option<String> {
    let tokens = Lexer::new(command).tokens();
    let mut words = Vec::new();
    for token in tokens {
        let Token::Word(w) = token else {
            return None;
        };
        let mut text = String::new();
        for p in &w {
            match p {
                Part::Var(k) => text.push_str(ctx.vars.get(k)?),
                Part::VarDefault {
                    name,
                    default,
                    colon,
                    ..
                } => match ctx.vars.get(name) {
                    Some(v) if !*colon || !v.is_empty() => text.push_str(v),
                    _ => {
                        for dp in default {
                            match dp {
                                Part::Var(k) => text.push_str(ctx.vars.get(k)?),
                                Part::ExpansionOverflow(_) => return None,
                                _ => text.push_str(&render_literal(std::slice::from_ref(dp))),
                            }
                        }
                    }
                },
                Part::ExpansionOverflow(_) => return None,
                _ => text.push_str(&render_literal(std::slice::from_ref(p))),
            }
        }
        words.push(text);
    }
    let (program, args) = words.split_first()?;
    match command_name(program) {
        "mktemp" => Some(mktemp_value(args, ctx)),
        "dirname" => {
            let path = match args {
                [path] => path,
                [flag, path] if flag == "--" => path,
                _ => return None,
            };
            let path = Path::new(path);
            let parent = path.parent().unwrap_or(path);
            Some(if parent.as_os_str().is_empty() {
                ".".into()
            } else {
                parent.to_string_lossy().into_owned()
            })
        }
        _ => None,
    }
}

fn mktemp_value(args: &[String], ctx: &Context) -> String {
    let temp = ctx
        .vars
        .get("TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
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
    resolve_path(template.unwrap_or("tmp.XXXXXXXX"), Some(&root))
        .to_string_lossy()
        .into_owned()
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

fn compile_re(pat: &str) -> Regex {
    Regex::new(pat).unwrap_or_else(|e| panic!("invalid shell regex: {e}"))
}

static PY_WRITE: LazyLock<Regex> = LazyLock::new(|| {
    compile_re(concat!(
        r#"(?x)(?:\bopen\s*\(\s*(?:[rbu]*['"][^'"]*['"]|[^,;\n]+)\s*,|\.open\s*\(|\bmode\s*=)"#,
        r#"\s*['"](?:[bt+]*[wax][bt+]*|[rbt]*\+[rbt]*)['"]"#,
        r#"|\b(?:write_text|write_bytes|shutil\.copy\w*|os\.(?:replace|rename|remove|unlink))\s*\("#,
    ))
});
static PY_TARGET: LazyLock<Regex> = LazyLock::new(|| {
    compile_re(concat!(
        r#"(?x)(?:\bopen\s*\(\s*[rbu]*['"]([^'"]+)['"]\s*,\s*(?:mode\s*=\s*)?['"][waxrbt+]*[wax+][waxrbt+]*['"]"#,
        r#"|\bPath\s*\(\s*[rbu]*['"]([^'"]+)['"]\s*\)\s*\.\s*write_(?:text|bytes)\s*\("#,
        r#"|\bPath\s*\(\s*[rbu]*['"]([^'"]+)['"]\s*\)\s*\.open\s*\(\s*(?:mode\s*=\s*)?['"][rwaxbt+]*[wax+][rwaxbt+]*['"]"#,
        r#"|os\.(?:remove|unlink)\s*\(\s*[rbu]*['"]([^'"]+)['"]"#,
        r#"|os\.(?:replace|rename)\s*\(\s*[rbu]*['"]([^'"]+)['"]\s*,\s*[rbu]*['"]([^'"]+)['"]"#,
        r#"|(?:shutil\.copy\w*|os\.(?:replace|rename))\s*\([^,]+,\s*[rbu]*['"]([^'"]+)['"])"#
    ))
});
static PY_ARGV: LazyLock<Regex> = LazyLock::new(|| compile_re(r"sys\.argv\[(\d+)\]"));

pub(super) struct Inspector<'a> {
    result: ShellCommandInspection,
    config: &'a ChainHomeConfig,
    base: &'a Path,
    attest: bool,
    functions: HashMap<String, Vec<Token>>,
    fn_depth: u8,
    fn_expansions: usize,
    loop_iterations: usize,
    local_scopes: Vec<HashSet<String>>,
}
impl Inspector<'_> {
    fn check(&mut self, kind: CheckKind, dir: PathBuf) {
        if self.attest {
            self.result.checks.push((kind, dir));
        }
    }

    fn is_safe_unwritten_verify_script(&self, file: &str, ctx: &Context) -> bool {
        if !matches!(
            file,
            "verify.sh" | "./verify.sh" | "check.sh" | "./check.sh"
        ) {
            return false;
        }
        let resolved = resolve_path(file, Some(&ctx.cwd));
        !self.result.shell_write_targets.contains(&resolved)
    }
    fn expand_inner(
        &mut self,
        w: &[Part],
        ctx: &mut Context,
        depth: u8,
        param_depth: u8,
    ) -> String {
        if param_depth > MAX_EXPANSION_DEPTH {
            self.result.analysis_incomplete = true;
            return render_literal(w);
        }
        w.iter()
            .map(|part| match part {
                Part::Literal(t) => t.clone(),
                Part::Var(k) => ctx.vars.get(k).cloned().unwrap_or_else(|| format!("${k}")),
                Part::VarDefault {
                    name,
                    default,
                    colon,
                    assign,
                } => match ctx.vars.get(name) {
                    Some(v) if !*colon || !v.is_empty() => v.clone(),
                    _ => {
                        let value = self.expand_inner(default, ctx, depth, param_depth + 1);
                        if *assign {
                            ctx.vars.insert(name.clone(), value.clone());
                        }
                        value
                    }
                },
                Part::ExpansionOverflow(raw) => {
                    self.result.analysis_incomplete = true;
                    format!("${{{raw}}}")
                }
                Part::Command(command) => {
                    self.inspect_nested(command, ctx, depth);
                    substitution_value(command, ctx).unwrap_or_else(|| format!("$({command})"))
                }
            })
            .collect()
    }
    fn expand(&mut self, w: &[Part], ctx: &mut Context, depth: u8) -> String {
        self.expand_inner(w, ctx, depth, 0)
    }
    pub(super) fn inspect_nested(&mut self, script: &str, ctx: &Context, depth: u8) {
        if script.trim().is_empty() {
            return;
        }
        if depth >= MAX_SHELL_DEPTH {
            self.fail_closed_max_depth("nested-shell", ctx);
            return;
        }
        let prior = self.attest;
        self.attest = false;
        self.inspect(script, &mut ctx.clone(), depth + 1);
        self.attest = prior;
    }
    fn inspect(&mut self, script: &str, ctx: &mut Context, depth: u8) {
        self.inspect_with_mode(script, ctx, depth, false);
    }

    fn inspect_with_mode(
        &mut self,
        script: &str,
        ctx: &mut Context,
        depth: u8,
        powershell_mode: bool,
    ) {
        let tokens = if powershell_mode {
            Lexer::new_powershell(script).tokens()
        } else {
            Lexer::new(script).tokens()
        };
        self.inspect_tokens(&tokens, ctx, depth);
    }

    fn inspect_tokens(&mut self, mut tokens: &[Token], ctx: &mut Context, depth: u8) {
        let mut stack = Vec::new();
        let mut piped_bodies = Vec::new();
        while let [rest @ .., Token::Break(Separator::Sequence)] = tokens {
            tokens = rest;
        }
        // Only commands whose exit status contributes to the final success provide audit evidence.
        let last_reset = tokens
            .iter()
            .rposition(|t| matches!(t, Token::Break(op) if *op != Separator::And));
        let mut conditional = false;
        let mut from_pipe = false;
        let mut start = 0;
        while start < tokens.len() {
            let rest = &tokens[start..];
            if let Some(consumed) = self.compound(rest, ctx, depth) {
                start += consumed;
                piped_bodies.clear();
                from_pipe = false;
                continue;
            }
            let len = rest
                .iter()
                .position(|t| matches!(t, Token::Break(_) | Token::GroupStart | Token::GroupEnd))
                .unwrap_or(rest.len());
            let prior = self.attest;
            self.attest &= !conditional && last_reset.is_none_or(|boundary| start > boundary);
            let incoming = std::mem::take(&mut piped_bodies);
            let produced = self.segment(
                rest.get(..len).unwrap_or(rest),
                ctx,
                depth,
                incoming,
                from_pipe,
            );
            self.attest = prior;
            from_pipe = false;
            match rest.get(len) {
                Some(Token::Break(op)) => {
                    conditional = *op == Separator::Or;
                    if *op == Separator::Pipe {
                        piped_bodies = produced;
                        from_pipe = true;
                    }
                }
                Some(Token::GroupStart) => stack.push(ctx.clone()),
                Some(Token::GroupEnd) => {
                    if let Some(parent) = stack.pop() {
                        *ctx = parent;
                    }
                }
                _ => (),
            }
            start += len + 1;
        }
    }

    fn segment(
        &mut self,
        tokens: &[Token],
        ctx: &mut Context,
        depth: u8,
        incoming_pipe: Vec<String>,
        from_pipe: bool,
    ) -> Vec<String> {
        let mut words = vec![];
        let mut bodies = incoming_pipe;
        let mut trunc_redirects = vec![];
        let mut stream = None;
        let mut local = ctx.clone();
        let mut prefix_assigned: HashSet<String> = HashSet::new();
        for token in tokens {
            match token {
                Token::Redirect(op) => stream = Some(op.as_str()),
                Token::HereDoc(body) => bodies.push(body.clone()),
                Token::Word(w) => {
                    if let Some(op) = stream.take() {
                        let s = self.expand(w, &mut local, depth);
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
                        continue;
                    }
                    for s in self.expand_fields(w, &mut local, depth) {
                        if words.is_empty() && control_prefix(&s) {
                            self.attest &= s != "!";
                            continue;
                        }
                        if let Some((k, v)) = assignment(&s) {
                            if words.is_empty() || assignment_statement(&words) {
                                local.vars.insert(k.into(), v.into());
                                prefix_assigned.insert(k.into());
                            }
                        }
                        words.push(s);
                    }
                }
                _ => (),
            }
        }
        // Propagate `${VAR:=default}` assignments back to the caller shell environment.
        for (k, v) in &local.vars {
            if !prefix_assigned.contains(k) && ctx.vars.get(k) != Some(v) {
                ctx.vars.insert(k.clone(), v.clone());
            }
        }
        if !trunc_redirects.is_empty() {
            let mut redir_ctx = local.clone();
            let (unwrapped, _, _) = unwrap_command(&words, &mut redir_ctx);
            self.inspect_redirect_truncations(&trunc_redirects, unwrapped, ctx);
        }
        if !words.is_empty() && assignment_statement(&words) {
            if let Some(scope) = self.local_scopes.last_mut() {
                record_local_declarations(&words, scope);
            }
            ctx.vars = local.vars;
            return vec![];
        }
        let (words, bypassed_functions, unwrap_info) = unwrap_command(&words, &mut local);
        for target in &unwrap_info.wrapper_write_targets {
            self.write(target, &local);
        }
        let prev_writes = self.result.shell_write_targets.len();
        let prev_signals = self.result.deletion_signals.len();
        for nested in &unwrap_info.nested_scripts {
            self.inspect_nested(nested, &local, depth);
        }
        let Some((program, args)) = words.split_first() else {
            if unwrap_info.from_xargs && !unwrap_info.nested_scripts.is_empty() {
                self.fail_closed_xargs(
                    "sh",
                    &unwrap_info.nested_scripts,
                    &local,
                    prev_writes,
                    prev_signals,
                    from_pipe,
                );
            }
            return vec![];
        };
        if !bypassed_functions && self.call_function(program, args, &local, ctx, depth) {
            return vec![];
        }
        if is_test_builtin(program) {
            return vec![];
        }
        if has_dynamic_pattern(program) {
            self.inspect_dynamic_command(program, args, &local);
            return vec![];
        }
        let cmd = command_name(program);
        let produced = self.dispatch(cmd, args, &bodies, ctx, local.clone(), depth);
        if unwrap_info.from_xargs {
            self.fail_closed_xargs(cmd, args, &local, prev_writes, prev_signals, from_pipe);
        }
        produced
    }

    pub(super) fn dispatch(
        &mut self,
        cmd: &str,
        args: &[String],
        bodies: &[String],
        ctx: &mut Context,
        mut local: Context,
        depth: u8,
    ) -> Vec<String> {
        if is_test_builtin(cmd) {
            return vec![];
        }
        if has_dynamic_pattern(cmd) {
            self.inspect_dynamic_command(cmd, args, &local);
            return vec![];
        }
        let produced = pipe::extract_pipe_payload(cmd, args, bodies);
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
        if is_shell(cmd) {
            match parse_shell_invocation(args) {
                ShellInvocation::Query => (),
                ShellInvocation::InlineCommand(Some(script)) => {
                    if depth >= MAX_SHELL_DEPTH {
                        self.fail_closed_max_depth(cmd, &local);
                    } else {
                        self.inspect(script, &mut local, depth + 1);
                    }
                }
                ShellInvocation::InlineCommand(None) => (),
                ShellInvocation::Stdin => {
                    if !bodies_ref.is_empty() {
                        if depth >= MAX_SHELL_DEPTH {
                            self.fail_closed_max_depth(cmd, &local);
                        } else {
                            for script in &bodies_ref {
                                self.inspect(script, &mut local, depth + 1);
                            }
                        }
                    }
                }
                ShellInvocation::RunWorker(script, rest) => {
                    self.command(command_name(script), rest, &local, &bodies_ref, depth);
                }
                ShellInvocation::ExternalScript(file) => {
                    if !self.is_safe_unwritten_verify_script(file, &local) {
                        self.write(".", &local);
                        self.result.analysis_incomplete = true;
                    }
                }
            }
        }
        if matches!(cmd, "source" | ".") {
            if let Some(file) = args.iter().find(|a| a.as_str() != "--") {
                if !self.is_safe_unwritten_verify_script(file, &local) {
                    self.write(".", &local);
                    self.result.analysis_incomplete = true;
                }
            }
            return vec![];
        }
        if is_powershell(cmd) {
            if let Some(i) = args
                .iter()
                .position(|s| s.eq_ignore_ascii_case("-c") || s.eq_ignore_ascii_case("-command"))
            {
                let script = args[i + 1..].join(" ");
                if !script.is_empty() {
                    if depth >= MAX_SHELL_DEPTH {
                        self.fail_closed_max_depth(cmd, &local);
                    } else {
                        self.inspect_with_mode(&script, &mut local, depth + 1, true);
                    }
                }
            }
        }
        if cmd == "eval" {
            if depth >= MAX_SHELL_DEPTH {
                self.fail_closed_max_depth("eval", ctx);
            } else {
                self.inspect(&args.join(" "), ctx, depth + 1);
            }
            return vec![];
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

    fn inspect_guard_command(&mut self, cmd: &str, args: &[String], names: &[&str], ctx: &Context) {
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
        if guard && !query {
            let sub: Vec<&str> = names
                .iter()
                .copied()
                .skip_while(|a| a.starts_with('-'))
                .collect();
            let is_pipeline_approve = matches!(sub.as_slice(), ["pipeline", "approve", ..]);
            let is_record_worker = sub.first() == Some(&"record-worker");
            let is_checklist_attest = sub.first() == Some(&"checklist")
                && sub.iter().any(|a| {
                    *a == "--attest"
                        || a.starts_with("--attest=")
                        || *a == "--record-pass"
                        || a.starts_with("--record-pass=")
                });
            if is_pipeline_approve || is_record_worker || is_checklist_attest {
                self.result.raw_worker_blocked = true;
                self.result.checks.clear();
            }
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
        self.inspect_guard_command(cmd, args, &names, ctx);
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
            | "curl" | "find" | "install" | "ln" | "wget" | "chmod" | "chown" | "chgrp" | "tar"
            | "unzip" => self.file_command(cmd, &names, ctx, depth),
            "dd" => {
                for path in names.iter().filter_map(|s| s.strip_prefix("of=")) {
                    self.write(path, ctx);
                }
            }
            "git" => self.git_command(&names, ctx),
            "open" => self.open_command(&names, ctx),
            "launchctl" => self.launchctl_command(&names, ctx),
            "sed" | "perl" => self.inplace_command(cmd, args, ctx),
            "python" | "python3" => self.python_command(args, bodies, ctx),
            "node" | "deno" | "bun" | "ruby" | "php" | "lua" | "awk" | "gawk" | "mawk" => {
                self.interpreter_command(cmd, args, bodies, ctx)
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
    inspect_shell_command_inner(script, base, config, false)
}

pub fn inspect_powershell_command(
    script: &str,
    base: &Path,
    config: &ChainHomeConfig,
) -> ShellCommandInspection {
    inspect_shell_command_inner(script, base, config, true)
}

fn inspect_shell_command_inner(
    script: &str,
    base: &Path,
    config: &ChainHomeConfig,
    powershell_mode: bool,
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
        functions: HashMap::new(),
        fn_depth: 0,
        fn_expansions: 0,
        loop_iterations: 0,
        local_scopes: Vec::new(),
    };
    inspector.inspect_with_mode(script, &mut Context { cwd, vars }, 0, powershell_mode);
    inspector.result
}

#[cfg(test)]
mod tests;
