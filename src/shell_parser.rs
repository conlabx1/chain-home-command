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
        macro_rules! merge {
            (first: $($key:ident),+) => {$(if self.$key.is_none() {self.$key = other.$key;})+};
            (flags: $($key:ident),+) => {$(self.$key |= other.$key;)+};
            (append: $($key:ident),+) => {$(self.$key.extend(other.$key);)+};
        }
        merge!(first: raw_worker_engine, raw_worker_target_dir,
               detected_worker_workdir, detected_worker_mode);
        merge!(flags: raw_worker_blocked, has_run_worker_wrapper, has_orca_worker_start,
               has_git_diff_or_status, has_test_command, has_static_audit_command, analysis_incomplete);
        merge!(append: shell_write_targets, shell_recursive_delete_targets, shell_link_sources,
               shell_recursive_write_targets, deletion_signals, detected_worker_calls, checks);
    }
}

macro_rules! patterns {
    ($($name:ident = $($pat:literal)+;)*) => {$(
        static $name: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(concat!($($pat),+)).unwrap_or_else(|e| panic!("invalid shell regex: {e}"))
        });
    )*};
}
mod commands;
mod deletions;
mod expand;
mod lexer;
pub(crate) use deletions::has_dynamic_pattern;
pub use deletions::{DeletionCategory, DeletionSignal};
use expand::{assignment_statement, identifier, unwrap_command};
use lexer::{variable_char, Lexer, Part, Separator, Token};
fn listed(list: &str, key: &str) -> bool {
    list.split_ascii_whitespace().any(|k| k == key)
}
fn names(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}
fn ignored(path: &str) -> bool {
    path.is_empty() || path == "/dev/null" || cfg!(windows) && path.eq_ignore_ascii_case("NUL")
}

pub(super) const MAX_SHELL_DEPTH: u8 = 8;

const SET_NAMED_OPTIONS: &[&str] = &[
    "allexport",
    "braceexpand",
    "emacs",
    "errexit",
    "errtrace",
    "functrace",
    "hashall",
    "histexpand",
    "history",
    "ignoreeof",
    "interactive-comments",
    "keyword",
    "monitor",
    "noclobber",
    "noexec",
    "noglob",
    "nolog",
    "notify",
    "nounset",
    "onecmd",
    "physical",
    "pipefail",
    "posix",
    "privileged",
    "verbose",
    "vi",
    "xtrace",
];

#[derive(Clone)]
pub(super) struct Context {
    pub(super) cwd: PathBuf,
    pub(super) vars: HashMap<String, String>,
    loop_placeholder: Option<String>,
}

impl Context {
    fn at(&self, path: Option<&str>) -> Self {
        let mut local = self.clone();
        if let Some(p) = path {
            local.cwd = resolve_path(p, Some(&self.cwd));
        }
        local
    }
}
fn command_name(s: &str) -> &str {
    let name = s.rsplit(['/', '\\']).next().unwrap_or(s);
    match name.rsplit_once('.') {
        Some((stem, ext)) if ext.eq_ignore_ascii_case("exe") => stem,
        _ => name,
    }
}
fn is_shell(s: &str) -> bool {
    listed("sh bash zsh dash ksh fish", s)
}
fn is_powershell(s: &str) -> bool {
    s.eq_ignore_ascii_case("powershell") || s.eq_ignore_ascii_case("pwsh")
}
fn assignment(s: &str) -> Option<(&str, &str)> {
    let (k, v) = s.split_once('=')?;
    identifier(k).then_some((k, v))
}
fn option_value(s: &str) -> (&str, Option<&str>) {
    s.split_once('=').map_or((s, None), |(k, v)| (k, Some(v)))
}
fn argument<'a>(a: &'a [String], keys: &[&str]) -> Option<&'a str> {
    for (i, s) in a.iter().enumerate() {
        let (key, v) = option_value(s);
        if keys.contains(&key) {
            return v.or_else(|| a.get(i + 1).map(String::as_str));
        }
    }
    None
}
fn is_test_builtin(cmd: &str) -> bool {
    matches!(cmd, "[" | "[[" | "test")
}
pub fn is_simple_cli_query(args: &[String]) -> bool {
    matches!(
        names(args).as_slice(),
        ["--version" | "-v" | "-V" | "--help" | "-h" | "models" | "whoami"]
            | ["login" | "auth", "status"]
            | ["plugin" | "plugins" | "mcp", "list"]
    )
}
fn agy_plugin_query(args: &[&str]) -> bool {
    let query = match args {
        ["usage", ..] | ["plugin", "--help" | "-h"] => true,
        ["plugin", s, ..] => listed("validate list check show info status inspect", s),
        _ => false,
    };
    let flags = "-p --print --prompt --mode";
    query && !args.iter().any(|s| listed(flags, option_value(s).0))
}
fn control_prefix(s: &str) -> bool {
    listed("{ } ! then do else elif if while until", s)
}
fn skips_verification(a: &[&str]) -> bool {
    a.iter()
        .any(|s| listed("--help -h --version -V --list --list-tests --no-run", s))
}
fn test_command(cmd: &str, args: &[&str]) -> bool {
    let args = args.split(|s| *s == "--").next().unwrap_or_default();
    if skips_verification(args) {
        return false;
    }
    let action = args.first().copied().unwrap_or("");
    let common = |s: &str| listed("test check typecheck lint build verify", s);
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
    fn incomplete(&mut self, ctx: &Context) {
        self.result.analysis_incomplete = true;
        self.write(".", ctx);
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
        self.inspect(script, &mut ctx.clone(), depth + 1, false);
        self.attest = prior;
    }
    fn inspect(&mut self, script: &str, ctx: &mut Context, depth: u8, powershell_mode: bool) {
        let tokens = Lexer::new(script, powershell_mode).tokens();
        self.inspect_tokens(&tokens, ctx, depth);
    }
    fn inspect_tokens(&mut self, mut tokens: &[Token], ctx: &mut Context, depth: u8) {
        let mut stack = Vec::new();
        let mut pipe = None;
        while let [rest @ .., Token::Break(Separator::Sequence)] = tokens {
            tokens = rest;
        }
        // Only commands whose exit status contributes to the final success provide audit evidence.
        let last_reset = tokens
            .iter()
            .rposition(|t| matches!(t, Token::Break(op) if *op != Separator::And));
        let mut conditional = false;
        let mut start = 0;
        while start < tokens.len() {
            let rest = &tokens[start..];
            if let Some(consumed) = self.compound(rest, ctx, depth) {
                start += consumed;
                pipe = None;
                continue;
            }
            let len = rest
                .iter()
                .position(|t| matches!(t, Token::Break(_) | Token::GroupStart | Token::GroupEnd))
                .unwrap_or(rest.len());
            let prior = self.attest;
            self.attest &= !conditional && last_reset.is_none_or(|boundary| start > boundary);
            let (segment, tail) = rest.split_at(len);
            let produced = self.segment(segment, ctx, depth, pipe.take());
            self.attest = prior;
            match tail.first() {
                Some(Token::Break(op)) => {
                    conditional = *op == Separator::Or;
                    if *op == Separator::Pipe {
                        pipe = Some(produced);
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
        incoming: Option<Vec<String>>,
    ) -> Vec<String> {
        let mut words = vec![];
        let from_pipe = incoming.is_some();
        let mut bodies = incoming.unwrap_or_default();
        let mut trunc_redirects = vec![];
        let mut stream = None;
        let mut local = ctx.clone();
        let mut prefix_assigned = HashSet::<String>::new();
        for token in tokens {
            match token {
                Token::Redirect(op) => stream = Some(op.as_str()),
                Token::HereDoc(body) => bodies.push(body.clone()),
                Token::Word(w) => {
                    if let Some(op) = stream.take() {
                        let s = self.expand(w, &mut local, depth);
                        let fd = op.ends_with('&')
                            && (s == "-" || s.bytes().all(|b| b.is_ascii_digit()));
                        if op.ends_with("<<<") {
                            bodies.push(s);
                        } else if op.contains('>') && !fd && !ignored(&s) {
                            self.write(&s, ctx);
                            if !op.contains(">>") {
                                trunc_redirects.push(s);
                            }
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
        let assigning = assignment_statement(&words);
        let (words, info) = unwrap_command(&words, &mut local);
        self.redirects(&trunc_redirects, words, ctx);
        if assigning {
            if let Some(scope) = self.local_scopes.last_mut() {
                expand::record_local_declarations(words, scope);
            }
            ctx.vars = local.vars;
            return vec![];
        }
        for path in &info.outputs {
            self.write(path, &local);
        }
        self.run((words, info), &bodies, ctx, local, depth, from_pipe)
    }
    fn run(
        &mut self,
        (words, info): (&[String], expand::Wrapper),
        bodies: &[String],
        ctx: &mut Context,
        local: Context,
        depth: u8,
        from_pipe: bool,
    ) -> Vec<String> {
        let before = (
            self.result.shell_write_targets.len(),
            self.result.deletion_signals.len(),
        );
        for script in &info.scripts {
            self.inspect_nested(script, &local, depth);
        }
        let mut produced = vec![];
        let (cmd, args) = if let Some((program, args)) = words.split_first() {
            if !info.bypass && self.call_function(program, args, &local, ctx, depth) {
                return vec![];
            }
            let cmd = command_name(program);
            if is_test_builtin(program) {
                return vec![];
            }
            if has_dynamic_pattern(program) {
                self.dynamic(program, args, &local);
                return vec![];
            }
            produced = self.dispatch(cmd, args, bodies, ctx, local.clone(), depth);
            (cmd, args)
        } else if !info.scripts.is_empty() {
            ("sh", info.scripts.as_slice())
        } else {
            return vec![];
        };
        if info.xargs {
            self.fail_closed_xargs(cmd, args, &local, before, from_pipe);
        }
        produced
    }
    fn apply_set_builtin(&mut self, ctx: &mut Context, args: &[String]) {
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--" => {
                    expand::set_positional_args(ctx, &args[i + 1..]);
                    break;
                }
                "-" => {
                    if i + 1 < args.len() {
                        expand::set_positional_args(ctx, &args[i + 1..]);
                    }
                    break;
                }
                "+" => {
                    self.limit();
                    break;
                }
                "-o" | "+o" if i + 1 == args.len() => break,
                arg if arg.starts_with("--") => {
                    self.limit();
                    break;
                }
                arg if arg.len() > 1 && arg.starts_with(['-', '+']) => {
                    let o_count = arg[1..].bytes().filter(|&b| b == b'o').count();
                    let invalid_flag = arg.as_bytes()[1..]
                        .iter()
                        .any(|b| !b"abefhkmnoptuvxBCEHPT".contains(b));
                    let invalid_named = i + 1 + o_count > args.len()
                        || args[i + 1..i + 1 + o_count]
                            .iter()
                            .any(|name| !SET_NAMED_OPTIONS.contains(&name.as_str()));
                    if invalid_flag || invalid_named {
                        self.limit();
                        break;
                    }
                    i += 1 + o_count;
                }
                _ => {
                    expand::set_positional_args(ctx, &args[i..]);
                    break;
                }
            }
        }
    }
    fn apply_shift_builtin(&mut self, ctx: &mut Context, args: &[String]) {
        if args.len() > 1 {
            self.limit();
            return;
        }
        let count = args.first().map_or(Ok(1usize), |s| s.parse::<usize>());
        match count {
            Ok(n) if ctx.vars.contains_key("@") => {
                let pos = expand::positional_args(ctx);
                if n <= pos.len() {
                    expand::set_positional_args(ctx, &pos[n..]);
                } else {
                    self.limit();
                }
            }
            Ok(0) => (),
            Ok(_) | Err(_) => self.limit(),
        }
    }
    fn dispatch(
        &mut self,
        cmd: &str,
        args: &[String],
        bodies: &[String],
        ctx: &mut Context,
        mut local: Context,
        depth: u8,
    ) -> Vec<String> {
        let produced = deletions::extract_pipe_payload(cmd, args, bodies);
        let input = names(bodies);
        let a = names(args);
        match cmd {
            "set" => self.apply_set_builtin(ctx, args),
            "shift" => self.apply_shift_builtin(ctx, args),
            "cd" => {
                let p = a.into_iter().find(|s| *s != "--").unwrap_or("~");
                let path = if p == "-" {
                    match ctx.vars.get("OLDPWD") {
                        Some(old) if !old.is_empty() => old.as_str(),
                        _ => {
                            self.limit();
                            return vec![];
                        }
                    }
                } else {
                    p
                };
                let next = resolve_path(path, Some(&ctx.cwd));
                ctx.vars
                    .insert("OLDPWD".into(), ctx.cwd.to_string_lossy().into_owned());
                ctx.cwd = next;
                ctx.vars
                    .insert("PWD".into(), ctx.cwd.to_string_lossy().into_owned());
            }
            "eval" => self.shell_body(cmd, &args.join(" "), ctx, depth),
            "uv" if a.first() == Some(&"run") => {
                if let Some(i) = a[1..].iter().position(|s| !s.starts_with('-')) {
                    let cmd = command_name(a[i + 1]);
                    self.command(cmd, &args[i + 2..], &local, &input, depth);
                }
            }
            _ if is_shell(cmd) || matches!(cmd, "source" | ".") => {
                self.shell(cmd, args, &input, &mut local, depth)
            }
            _ if is_powershell(cmd) => {
                if let Some(i) = a
                    .iter()
                    .position(|s| listed("-c -command", &s.to_ascii_lowercase()))
                {
                    let s = a[i + 1..].join(" ");
                    if !s.is_empty() {
                        self.shell_body(cmd, &s, &mut local, depth);
                    }
                }
            }
            _ => self.command(cmd, args, &local, &input, depth),
        }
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
        if query {
            return;
        }
        if wrapper || orca {
            self.result.has_run_worker_wrapper |= wrapper;
            self.result.has_orca_worker_start |= orca;
            let (dir, mode) = match names {
                [_, engine, m, d, _] if guard && !engine.starts_with('-') => (*d, *m),
                _ => (".", "readonly"),
            };
            let path = argument(args, &["--workdir", "--cwd", "-C", "--working-directory"]);
            let workdir = resolve_path(path.unwrap_or(dir), Some(&ctx.cwd));
            let mode = argument(args, &["--mode"]).unwrap_or(mode).to_owned();
            if mode != "readonly" {
                self.result.checks.clear();
            }
            self.result.detected_worker_mode = Some(mode.clone());
            self.result.detected_worker_workdir = Some(workdir.clone());
            self.result
                .detected_worker_calls
                .push(WorkerCallHint { mode, workdir });
        }
        if guard {
            let sub = &names[names.iter().take_while(|a| a.starts_with('-')).count()..];
            let is_pipeline_approve = matches!(sub, ["pipeline", "approve", ..]);
            let is_record_worker = sub.first() == Some(&"record-worker");
            let is_checklist_attest = sub.first() == Some(&"checklist")
                && sub
                    .iter()
                    .any(|a| matches!(a.split('=').next(), Some("--attest" | "--record-pass")));
            if is_pipeline_approve || is_record_worker || is_checklist_attest {
                self.result.raw_worker_blocked = true;
                self.result.checks.clear();
            }
        }
        if guard
            && names.first() == Some(&"static-audit")
            && !names.iter().any(|arg| {
                arg.starts_with("--allow-") || matches!(*arg, "--cached" | "--help" | "-h")
            })
        {
            self.result.has_static_audit_command = true;
            let pos = deletions::positional(&names[1..], "--base --base-ref");
            let path = pos.first().copied().unwrap_or(".");
            self.check(CheckKind::Static, resolve_path(path, Some(&ctx.cwd)));
        }
    }
    fn command(&mut self, cmd: &str, args: &[String], ctx: &Context, bodies: &[&str], depth: u8) {
        let names: Vec<_> = names(args);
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
        self.deletions(cmd, &names, ctx, bodies, depth);
        self.mutations(cmd, &names, ctx, bodies, depth);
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
    let tmp = std::env::var_os("TMPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let vars = HashMap::from([
        ("HOME".into(), home_dir().to_string_lossy().into_owned()),
        ("TMPDIR".into(), tmp.to_string_lossy().into_owned()),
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
    let mut ctx = Context {
        cwd,
        vars,
        loop_placeholder: None,
    };
    inspector.inspect(script, &mut ctx, 0, powershell_mode);
    inspector.result
}

#[cfg(test)]
mod tests;
