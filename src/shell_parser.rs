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

#[derive(Clone, Debug)]
enum Part {
    Literal(String),
    Var(String),
    Command(String),
}
type Word = Vec<Part>;

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
enum Separator {
    Sequence,
    And,
    Or,
    Pipe,
    Background,
}

#[derive(Debug)]
enum Token {
    Word(Word),
    Redirect(String),
    HereDoc(String),
    Break(Separator),
    GroupStart,
    GroupEnd,
}

fn variable_char(c: char) -> bool {
    c == '_' || c.is_ascii_alphanumeric()
}
fn literal(w: &mut Word, c: char) {
    if let Some(Part::Literal(s)) = w.last_mut() {
        s.push(c);
    } else {
        w.push(Part::Literal(c.to_string()));
    }
}

struct Lexer {
    chars: Vec<char>,
    pos: usize,
}
impl Lexer {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn take(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }
    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn substitution(&mut self, end: char) -> String {
        let start = self.pos;
        let mut level = 1;
        let mut quote = None;
        while let Some(c) = self.take() {
            if c == '\\' && quote != Some('\'') {
                self.take();
                continue;
            }
            if quote == Some(c) {
                quote = None;
                continue;
            }
            if quote.is_some() {
                continue;
            }
            if c == end {
                level -= 1;
                if level == 0 {
                    return self.chars[start..self.pos - 1].iter().collect();
                }
            } else if matches!(c, '\'' | '"' | '`') {
                quote = Some(c);
            } else if c == '(' && end == ')' {
                level += 1;
            }
        }
        self.chars[start..].iter().collect()
    }

    fn word(&mut self) -> Word {
        let mut w = vec![];
        let mut quote = None;
        while let Some(c) = self.peek() {
            if quote.is_none() && (c.is_whitespace() || ";&|<>()".contains(c)) {
                break;
            }
            self.pos += 1;
            if quote == Some(c) {
                quote = None;
                continue;
            }
            if quote.is_none() && matches!(c, '\'' | '"') {
                quote = Some(c);
                continue;
            }
            if quote == Some('\'') {
                literal(&mut w, c);
                continue;
            }
            match c {
                '\\' => {
                    if quote == Some('"') && !self.peek().is_some_and(|n| "$`\"\\\n".contains(n)) {
                        literal(&mut w, c);
                        continue;
                    }
                    match self.take() {
                        Some('\n') => (),
                        Some(next) => literal(&mut w, next),
                        None => literal(&mut w, c),
                    }
                }
                '`' => w.push(Part::Command(self.substitution('`'))),
                '$' if self.eat('(') => w.push(Part::Command(self.substitution(')'))),
                '$' => {
                    let brace = self.eat('{');
                    let start = self.pos;
                    while self.peek().is_some_and(variable_char) {
                        self.pos += 1;
                    }
                    if self.pos > start && (!brace || self.peek() == Some('}')) {
                        w.push(Part::Var(self.chars[start..self.pos].iter().collect()));
                        if brace {
                            self.pos += 1;
                        }
                    } else {
                        literal(&mut w, '$');
                        if brace {
                            literal(&mut w, '{');
                        }
                        self.pos = start;
                    }
                }
                _ => literal(&mut w, c),
            }
        }
        w
    }

    fn tokens(mut self) -> Vec<Token> {
        let mut result = vec![];
        let mut pending: Vec<(usize, String, bool)> = vec![];
        while let Some(c) = self.peek() {
            if c == '\n' {
                self.pos += 1;
                for (idx, delimiter, strip) in pending.drain(..) {
                    let mut body = String::new();
                    while self.peek().is_some() {
                        let start = self.pos;
                        while self.peek().is_some_and(|v| v != '\n') {
                            self.pos += 1;
                        }
                        let line: String = self.chars[start..self.pos].iter().collect();
                        self.eat('\n');
                        let text = if strip {
                            line.trim_start_matches('\t')
                        } else {
                            &line
                        };
                        if text.trim_end_matches('\r') == delimiter {
                            break;
                        }
                        body.push_str(text);
                        body.push('\n');
                    }
                    if let Token::HereDoc(text) = &mut result[idx] {
                        *text = body;
                    }
                }
                if !matches!(
                    result.last(),
                    Some(Token::Break(
                        Separator::And | Separator::Or | Separator::Pipe
                    ))
                ) {
                    result.push(Token::Break(Separator::Sequence));
                }
                continue;
            }
            if c.is_whitespace() {
                self.pos += 1;
                continue;
            }
            if c == '#' {
                while self.peek().is_some_and(|v| v != '\n') {
                    self.pos += 1;
                }
                continue;
            }
            let start = self.pos;
            while self.peek().is_some_and(|v| v.is_ascii_digit()) {
                self.pos += 1;
            }
            let amp = self.peek() == Some('&') && self.chars.get(self.pos + 1) == Some(&'>');
            if amp {
                self.pos += 1;
            }
            if self.peek().is_some_and(|v| v == '<' || v == '>') {
                let operator = self.take().unwrap();
                let double = self.eat(operator);
                if operator == '<' && double && !self.eat('<') {
                    let strip = self.eat('-');
                    while self.peek().is_some_and(|c| c == ' ' || c == '\t') {
                        self.pos += 1;
                    }
                    let word = self.word();
                    let delimiter = render_literal(&word);
                    pending.push((result.len(), delimiter, strip));
                    result.push(Token::HereDoc(String::new()));
                } else {
                    if !double && !self.eat('&') {
                        self.eat('|');
                    }
                    result.push(Token::Redirect(
                        self.chars[start..self.pos].iter().collect(),
                    ));
                }
                continue;
            }
            self.pos = start;
            match c {
                ';' | '&' | '|' => {
                    self.pos += 1;
                    let doubled = self.eat(c);
                    if c == '&'
                        && !doubled
                        && matches!(
                            result.last(),
                            None | Some(Token::Break(_) | Token::GroupStart)
                        )
                        && self.chars[self.pos..]
                            .iter()
                            .find(|&&v| !matches!(v, ' ' | '\t'))
                            .is_some_and(|v| !";&|)\n".contains(*v))
                    {
                        // A leading ampersand is the PowerShell call operator, not a job separator.
                        result.push(Token::Word(vec![Part::Literal("&".into())]));
                        continue;
                    }
                    let op = match (c, doubled) {
                        ('&', true) => Separator::And,
                        ('&', false) => Separator::Background,
                        ('|', true) => Separator::Or,
                        ('|', false) => Separator::Pipe,
                        _ => Separator::Sequence,
                    };
                    result.push(Token::Break(op));
                }
                '(' => {
                    self.pos += 1;
                    result.push(Token::GroupStart);
                }
                ')' => {
                    self.pos += 1;
                    result.push(Token::GroupEnd);
                }
                _ => result.push(Token::Word(self.word())),
            }
        }
        result
    }
}

fn render_literal(word: &[Part]) -> String {
    word.iter()
        .map(|p| match p {
            Part::Literal(s) => s.clone(),
            Part::Var(v) => format!("${v}"),
            Part::Command(c) => format!("$({c})"),
        })
        .collect()
}

#[derive(Clone)]
struct Context {
    cwd: PathBuf,
    vars: HashMap<String, String>,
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

const PS_PATH_FLAGS: [&str; 4] = ["-path", "-literalpath", "-filepath", "-destination"];
const PS_VALUE_FLAGS: [&str; 16] = [
    "-value",
    "-encoding",
    "-itemtype",
    "-filter",
    "-include",
    "-exclude",
    "-stream",
    "-delimiter",
    "-width",
    "-name",
    "-credential",
    "-erroraction",
    "-warningaction",
    "-outvariable",
    "-outbuffer",
    "-pipelinevariable",
];

/// Splits PowerShell arguments into lowercased value-taking flags and positional arguments.
fn powershell_args(args: &[String]) -> (Vec<(String, &str)>, Vec<&str>) {
    let mut named = vec![];
    let mut positional = vec![];
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        i += 1;
        if !arg.starts_with('-') {
            positional.push(arg);
            continue;
        }
        let (flag, inline) = match arg.split_once([':', '=']) {
            Some((flag, value)) => (flag, Some(value)),
            None => (arg, None),
        };
        let flag = flag.to_ascii_lowercase();
        if !PS_PATH_FLAGS.contains(&flag.as_str()) && !PS_VALUE_FLAGS.contains(&flag.as_str()) {
            continue;
        }
        let value = inline.or_else(|| args.get(i).map(String::as_str));
        if inline.is_none() {
            i += 1;
        }
        if let Some(value) = value {
            named.push((flag, value));
        }
    }
    (named, positional)
}

fn powershell_write_targets<'a>(cmd: &str, args: &'a [String]) -> Option<Vec<&'a str>> {
    let (named, positional) = powershell_args(args);
    // Shared aliases with Unix options need file_command's operand and target-directory rules.
    if matches!(cmd, "cp" | "mv" | "rm")
        && named.is_empty()
        && args.iter().any(|arg| arg.starts_with('-'))
    {
        return None;
    }
    let flags = |names: &[&str]| -> Vec<&'a str> {
        named
            .iter()
            .filter(|(flag, _)| names.contains(&flag.as_str()))
            .map(|(_, value)| *value)
            .collect()
    };
    let mut targets = match cmd {
        "set-content" | "sc" | "add-content" | "ac" | "out-file" | "new-item" | "ni" => {
            let mut target = flags(&["-path", "-literalpath", "-filepath"]);
            if target.is_empty() && matches!(cmd, "new-item" | "ni") {
                target = flags(&["-name"]);
            }
            target.truncate(1);
            if target.is_empty() {
                target.extend(positional.first());
            }
            target
        }
        "copy-item" | "cp" | "cpi" => {
            let mut target = flags(&["-destination"]);
            target.truncate(1);
            if target.is_empty() {
                if !flags(&["-path", "-literalpath"]).is_empty() {
                    target.extend(positional.first());
                } else if positional.len() >= 2 {
                    target.extend(positional.last());
                }
            }
            target
        }
        "move-item" | "mv" | "mi" => {
            let mut target = flags(&["-path", "-literalpath", "-destination"]);
            target.extend(positional);
            target
        }
        "remove-item" | "rm" | "ri" | "del" => {
            let mut target = flags(&["-path", "-literalpath"]);
            target.extend(positional);
            target
        }
        _ => return None,
    };
    if targets.is_empty() {
        targets.push(".");
    }
    Some(targets)
}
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
                    | ("xargs", "-n" | "-I" | "-P" | "-L" | "-a" | "-d" | "-s")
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

struct Inspector<'a> {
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

    fn write(&mut self, path: &str, ctx: &Context) {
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
    fn inspect(&mut self, script: &str, ctx: &mut Context, depth: u8) {
        let mut segment = Vec::new();
        let mut stack = Vec::new();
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
                    self.segment(&segment, ctx, depth);
                    self.attest = prior;
                    if let Token::Break(op) = token {
                        conditional = op == Separator::Or;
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
    fn segment(&mut self, tokens: &[Token], ctx: &mut Context, depth: u8) {
        let mut words = vec![];
        let mut bodies = vec![];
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
        if words.is_empty() {
            return;
        }
        if words
            .iter()
            .all(|v| assignment(v).is_some() || v == "export")
        {
            ctx.vars = local.vars;
            return;
        }
        let bodies: Vec<_> = bodies.iter().map(String::as_str).collect();
        let words = unwrap_command(&words, &mut local);
        let Some((program, args)) = words.split_first() else {
            return;
        };
        let cmd = command_name(program);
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
            return;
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
                    for script in &bodies {
                        self.inspect(script, &mut local, depth + 1);
                    }
                } else if let Some((script, rest)) = args
                    .split_first()
                    .filter(|(s, _)| command_name(s) == "run-worker.sh")
                {
                    self.command(command_name(script), rest, &local, &bodies);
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
                return;
            }
        }
        if cmd == "uv" && args.first().is_some_and(|s| s == "run") {
            if let Some(i) = args[1..].iter().position(|s| !s.starts_with('-')) {
                self.command(command_name(&args[i + 1]), &args[i + 2..], &local, &bodies);
            }
            return;
        }
        self.command(cmd, args, &local, &bodies);
    }

    fn file_command(&mut self, cmd: &str, args: &[&str], ctx: &Context) {
        let mut paths = Vec::new();
        let mut target = None;
        let mut directory = None;
        let mut args = args.iter().copied();
        while let Some(arg) = args.next() {
            if arg == "--" {
                paths.extend(args);
                break;
            }
            if !arg.starts_with('-') || arg == "-" {
                paths.push(arg);
                continue;
            }
            if cmd == "patch" && matches!(arg, "--dry-run" | "--check") {
                return;
            }
            let (key, attached) = if arg.starts_with("--") {
                arg.split_once('=')
                    .map_or((arg, None), |(k, v)| (k, Some(v)))
            } else {
                let takes_value = match cmd {
                    "touch" => "rtdA",
                    "cp" | "mv" => "tS",
                    "patch" => "diopFrBDVYz",
                    _ => "",
                };
                let Some(i) = arg.find(|c| takes_value.contains(c)) else {
                    continue;
                };
                let suffix = &arg[i + 1..];
                (&arg[i..=i], (!suffix.is_empty()).then_some(suffix))
            };
            let mut value = || attached.or_else(|| args.next());
            match (cmd, key) {
                ("cp" | "mv", "t" | "--target-directory") | ("patch", "o" | "--output") => {
                    target = value()
                }
                ("patch", "d" | "--directory") => directory = value(),
                ("touch", "r" | "t" | "d" | "A" | "--reference" | "--date")
                | ("cp" | "mv", "S" | "--suffix")
                | (
                    "patch",
                    "i" | "p" | "F" | "r" | "B" | "D" | "V" | "Y" | "z" | "--input" | "--strip"
                    | "--fuzz" | "--reject-file" | "--prefix" | "--ifdef" | "--version-control"
                    | "--basename-prefix" | "--suffix",
                ) => {
                    value();
                }
                _ => (),
            }
        }
        match cmd {
            "cp" => {
                if let Some(dest) = target.or_else(|| paths.pop()) {
                    self.write(dest, ctx);
                }
            }
            "patch" => {
                let mut patch_ctx = ctx.clone();
                if let Some(dir) = directory {
                    patch_ctx.cwd = resolve_path(dir, Some(&ctx.cwd));
                }
                self.write(
                    target.or_else(|| paths.first().copied()).unwrap_or("."),
                    &patch_ctx,
                );
            }
            _ => {
                for path in paths.into_iter().chain(target) {
                    self.write(path, ctx);
                }
            }
        }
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

    fn command(&mut self, cmd: &str, args: &[String], ctx: &Context, bodies: &[&str]) {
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
        if let Some(targets) = powershell_write_targets(cmd, args) {
            for target in targets {
                self.write(target, ctx);
            }
            return;
        }
        match cmd {
            "tee" | "touch" | "cp" | "mv" | "rm" | "unlink" | "patch" => {
                self.file_command(cmd, &names, ctx)
            }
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
mod tests {
    use super::*;
    use crate::{config::RegisteredProject, test_support::TempDir};

    fn inspect(script: &str, base: &Path) -> ShellCommandInspection {
        let mut cfg = ChainHomeConfig {
            exempt_paths: vec![],
            ..Default::default()
        };
        cfg.registered_projects.insert(
            "sample".into(),
            RegisteredProject {
                paths: vec![base.to_string_lossy().into_owned()],
                ..Default::default()
            },
        );
        inspect_shell_command(script, base, &cfg)
    }

    #[test]
    fn quoting_assignments_redirects_and_workdirs() {
        let tmp = TempDir::new();
        let r = inspect(
            r#"OUT="one two"; cd sub && printf x >> "${OUT}" 2>/dev/null; echo ok >|a; echo x 1>b &>c; tee 'd e' f\ g; echo x >'$OUT' 2>&1"#,
            &tmp.0,
        );
        let expected = ["one two", "a", "b", "c", "d e", "f g", "$OUT"]
            .map(|p| resolve_path(&format!("sub/{p}"), Some(&tmp.0)));
        assert_eq!(r.shell_write_targets, expected);
    }

    #[test]
    fn substitutions_temp_templates_heredocs_and_nested_shells() {
        let tmp = TempDir::new();
        let cmd="OUT=$(mktemp -p \"$TMPDIR\" work.XXXXXX); echo x > \"$OUT\"\npython3 - <<-'PY'\n\tif a > b: pass\n\tPY\npython <<EOF\nopen('file','wb')\nEOF\nsh -c 'eval \"cargo test\"'\necho `tee other`\ncat <<< 'x > y'";
        let r = inspect(cmd, &tmp.0);
        assert_eq!(
            r.shell_write_targets,
            [
                resolve_path("work.XXXXXX", Some(&std::env::temp_dir())),
                resolve_path("file", Some(&tmp.0)),
                resolve_path("other", Some(&tmp.0))
            ]
        );
        assert!(r.has_test_command);
    }

    #[test]
    fn wrappers_raw_queries_and_call_hints() {
        let tmp = TempDir::new();
        for prefix in [
            "env KEY=value nohup",
            "exec command",
            "time sudo -u user",
            "caffeinate -i nice -n 3",
            "gtimeout -k 2 10",
            "timeout 5",
            "xargs -n 1",
        ] {
            assert!(
                inspect(&format!("{prefix} codex exec task"), &tmp.0).raw_worker_blocked,
                "{prefix}"
            );
        }
        for args in [
            "--version",
            "-v",
            "-V",
            "--help",
            "-h",
            "login status",
            "auth status",
            "plugin list",
            "plugins list",
            "mcp list",
        ] {
            assert!(
                !inspect(&format!("claude {args}"), &tmp.0).raw_worker_blocked,
                "{args}"
            );
        }
        let r=inspect("chain-home run --help; run-worker.sh --selftest; chain-home-guard run --mode write --workdir sub; orca orchestration worker-start --workdir other; orch-guard static-audit; git -C sub status",&tmp.0);
        assert_eq!(r.detected_worker_calls.len(), 2);
        assert_eq!(
            r.detected_worker_calls[0].workdir,
            resolve_path("sub", Some(&tmp.0))
        );
        assert_eq!(r.detected_worker_calls[0].mode, "write");
        assert!(
            r.has_orca_worker_start
                && r.has_run_worker_wrapper
                && r.has_static_audit_command
                && r.has_git_diff_or_status
        );
        assert!(!inspect("chain-home run --self-test", &tmp.0).has_run_worker_wrapper);
    }

    #[test]
    fn write_commands_and_read_only_alternatives() {
        let tmp = TempDir::new();
        let r=inspect("sed -i '' 's/a/b/' a b; perl -pi -e 's/a/b/' c; git -C sub apply change.patch; python -c \"from pathlib import Path; Path('d').write_text('v')\"",&tmp.0);
        assert_eq!(
            r.shell_write_targets,
            ["a", "b", "c", "sub", "d"].map(|p| resolve_path(p, Some(&tmp.0)))
        );
        for s in [
            "git apply --check p",
            "git apply --summary p",
            "git apply --stat p",
            "git apply --numstat p",
            "sed -e 's/a/b/' a",
            "python -c 'print(3 > 2)'",
        ] {
            assert!(inspect(s, &tmp.0).shell_write_targets.is_empty(), "{s}");
        }
    }

    #[test]
    fn successful_shell_exit_only_attests_to_required_checks() {
        let tmp = TempDir::new();
        for script in [
            "cargo test || echo failed",
            "echo ok || cargo test",
            "cargo test | tee log",
            "echo $(cargo test)",
            "cargo test &",
        ] {
            let r = inspect(script, &tmp.0);
            assert!(r.has_test_command, "{script}");
            assert!(r.checks.is_empty(), "{script}");
        }
        assert_eq!(
            inspect("cargo test && git diff && chain-home static-audit;", &tmp.0)
                .checks
                .len(),
            3
        );
    }

    #[test]
    fn powershell_write_cmdlets_report_their_targets() {
        let tmp = TempDir::new();
        for (script, expected) in [
            ("Set-Content out.txt hello", vec!["out.txt"]),
            (
                "Set-Content -Encoding utf8 out.txt \"hello\"",
                vec!["out.txt"],
            ),
            ("set-content -Path:a.txt -Value x", vec!["a.txt"]),
            ("sc b.txt hello", vec!["b.txt"]),
            ("Add-Content -LiteralPath c.txt -Value x", vec!["c.txt"]),
            ("ac d.txt x", vec!["d.txt"]),
            (
                "Get-Content in.txt | Out-File -FilePath=e.txt",
                vec!["e.txt"],
            ),
            ("Out-File", vec!["."]),
            ("Copy-Item src.txt dst.txt", vec!["dst.txt"]),
            ("cpi -Path src.txt dst.txt", vec!["dst.txt"]),
            ("cp src.txt -Destination dst.txt", vec!["dst.txt"]),
            ("cp -Destination:dst.txt -Path src.txt", vec!["dst.txt"]),
            ("mv -Path:a.txt -Destination:b.txt", vec!["a.txt", "b.txt"]),
            ("rm -LiteralPath:a.txt -Force", vec!["a.txt"]),
            ("Copy-Item -Path src.txt", vec!["."]),
            ("Copy-Item src.txt", vec!["."]),
            ("Move-Item old.txt new.txt", vec!["old.txt", "new.txt"]),
            (
                "mi -LiteralPath old.txt -Destination new.txt",
                vec!["old.txt", "new.txt"],
            ),
            ("Move-Item", vec!["."]),
            (
                "Remove-Item -Recurse -Force a.txt b.txt",
                vec!["a.txt", "b.txt"],
            ),
            ("ri -Path a.txt", vec!["a.txt"]),
            ("del a.txt", vec!["a.txt"]),
            ("Remove-Item", vec!["."]),
            ("New-Item -ItemType File -Path f.txt", vec!["f.txt"]),
            ("New-Item -Name g.txt -ItemType File", vec!["g.txt"]),
            ("ni h.txt", vec!["h.txt"]),
            ("New-Item -ItemType Directory", vec!["."]),
        ] {
            let expected: Vec<_> = expected
                .into_iter()
                .map(|p| resolve_path(p, Some(&tmp.0)))
                .collect();
            assert_eq!(
                inspect(script, &tmp.0).shell_write_targets,
                expected,
                "{script}"
            );
        }
        for script in ["Get-Content file.txt", "Write-Output \"hello\""] {
            assert!(
                inspect(script, &tmp.0).shell_write_targets.is_empty(),
                "{script}"
            );
        }
    }

    #[test]
    fn powershell_commands_and_call_operators_are_unwrapped() {
        let tmp = TempDir::new();
        let out = [resolve_path("out.txt", Some(&tmp.0))];
        for script in [
            "pwsh -Command \"Set-Content out.txt hello\"",
            "PowerShell.EXE -NoProfile -c Set-Content out.txt hello",
            "& Set-Content out.txt hello",
            "cd . && & Set-Content out.txt hello",
        ] {
            assert_eq!(inspect(script, &tmp.0).shell_write_targets, out, "{script}");
        }
        for script in [
            "& claude -p task",
            "& codex exec task",
            "& 'C:\\Tools\\Claude.EXE' -p task",
            "CODEX exec task",
            "pwsh -Command \"& codex exec task\"",
        ] {
            let r = inspect(script, &tmp.0);
            assert!(r.raw_worker_blocked, "{script}");
            assert!(
                matches!(r.raw_worker_engine.as_deref(), Some("claude" | "codex")),
                "{script}"
            );
        }
        for script in [
            "& dotnet test",
            "pwsh -Command \"dotnet test\"",
            "powershell -NoProfile -c dotnet test",
        ] {
            let r = inspect(script, &tmp.0);
            assert!(r.has_test_command, "{script}");
            assert_eq!(r.checks.len(), 1, "{script}");
        }
        for script in [
            "cargo test &",
            "cargo test & echo ok",
            "dotnet test; echo ok",
        ] {
            let r = inspect(script, &tmp.0);
            assert!(r.has_test_command, "{script}");
            assert!(r.checks.is_empty(), "{script}");
        }
    }

    #[test]
    fn raw_cli_detection_covers_all_engines_and_compound_prefixes() {
        let tmp = TempDir::new();
        for engine in CLIS {
            for query in [
                "--help",
                "-h",
                "--version",
                "-V",
                "models",
                "auth status",
                "whoami",
            ] {
                let r = inspect(&format!("{engine} {query}"), &tmp.0);
                assert_eq!(r.raw_worker_engine.as_deref(), Some(engine));
                assert!(!r.raw_worker_blocked, "{engine} {query}");
            }
            for script in [
                format!("{{ {engine} exec x; }}"),
                format!("if true; then {engine} exec x; fi"),
                format!("if false; then true; elif {engine} -p x; then true; fi"),
                format!("if false; then true; else ! time {engine} --prompt task; fi"),
                format!("while true; do {engine} task; done"),
                format!("for f in a b; do {engine} -p task; done"),
                format!("case x in x) {engine} -p task ;; esac"),
                format!("(cd sub && {engine} -p task)"),
                format!(
                    "pwsh -Command \"& {}.EXE -p task\"",
                    engine.to_ascii_uppercase()
                ),
                format!("{engine} --help task"),
            ] {
                assert!(inspect(&script, &tmp.0).raw_worker_blocked, "{script}");
            }
        }
        for script in [
            "agy plugin validate",
            "agy plugin validate .",
            "agy plugin list",
            "agy plugin info name",
            "agy usage",
            "agy usage --json",
            "pwsh -Command \"& AGY.EXE plugin validate .\"",
        ] {
            assert!(!inspect(script, &tmp.0).raw_worker_blocked, "{script}");
        }
        for script in [
            "agy --print prompt",
            "agy plugin install name",
            "agy plugin validate --prompt task",
            "agy usage --json -p task",
            "agy usage --mode=plan",
            "agy usage --prompt task",
            "agy usage --print=task",
            "gemini -p x",
        ] {
            assert!(inspect(script, &tmp.0).raw_worker_blocked, "{script}");
        }
        let mut cfg = ChainHomeConfig {
            exempt_paths: vec![],
            ..Default::default()
        };
        cfg.protected_paths
            .push(crate::config::ProtectedPathConfig {
                path: "private".into(),
                allow_exceptions: vec!["public".into()],
            });
        tmp.git(&["init", "-q"]);
        for engine in CLIS {
            let run =
                |dir| inspect_shell_command(&format!("cd {dir} && {engine} -p x"), &tmp.0, &cfg);
            assert!(run("private").raw_worker_blocked);
            assert!(!run("private/public").raw_worker_blocked);
        }
    }

    #[test]
    fn compound_writes_and_directory_history_respect_subshell_scope() {
        let tmp = TempDir::new();
        let r = inspect(
            r#"{ echo x > f; }; for f in *; do sed -i "" s/a/b/ "$f"; done"#,
            &tmp.0,
        );
        assert_eq!(
            r.shell_write_targets,
            ["f", "$f"].map(|p| resolve_path(p, Some(&tmp.0)))
        );
        let script = r#"echo 1 > "$OLDPWD/before"; (cd /tmp && echo x > "$OLDPWD/src/a"); { cd sub && touch "$OLDPWD/b"; }; cd next && touch "$OLDPWD/c"; cd - && touch d"#;
        assert_eq!(
            inspect(script, &tmp.0).shell_write_targets,
            ["before", "src/a", "b", "sub/c", "sub/d"].map(|p| resolve_path(p, Some(&tmp.0)))
        );
        let group = r#"{ ROOT="$PWD"; cd /tmp && touch "$ROOT/file"; }"#;
        assert_eq!(
            inspect(group, &tmp.0).shell_write_targets,
            [resolve_path("file", Some(&tmp.0))]
        );
    }

    #[test]
    fn file_commands_only_mark_written_operands() {
        let tmp = TempDir::new();
        let cases: &[(&str, &[&str])] = &[
            (
                "touch .no-chain-home .no-legacy-orchestrate src/a",
                &[".no-chain-home", ".no-legacy-orchestrate", "src/a"],
            ),
            (
                "touch --reference from -r file -t 01230000 -d yesterday -- -file",
                &["-file"],
            ),
            ("touch -arref --date=now --reference=other out", &["out"]),
            ("cp -a from dest", &["dest"]),
            ("cp -rt target src/a src/b", &["target"]),
            ("cp --target-directory=target a b", &["target"]),
            ("mv --target-directory dest a b", &["a", "b", "dest"]),
            ("mv -tother a b", &["a", "b", "other"]),
            ("mv -f old new", &["old", "new"]),
            ("rm -rf a b -- -c; unlink d", &["a", "b", "-c", "d"]),
            ("dd if=input of='output file' bs=4", &["output file"]),
            ("dd if=input of=/dev/null", &[]),
            ("patch -p 1 -i update.patch", &["."]),
            ("patch -i changes.diff -d sub -o result", &["sub/result"]),
            ("patch --directory=sub --input=update.patch", &["sub"]),
            ("patch src/file changes.patch", &["src/file"]),
            ("patch --dry-run -i diff", &[]),
            (
                "sed --in-place=.old --expression 's/x/y/' -- -a b",
                &["-a", "b"],
            ),
            ("perl --in-place -pe 's/a/b/' file", &["file"]),
            (
                "sed --in-place 's/a/b/' f; perl --in-place=.bak -pe 's/c/d/' g",
                &["f", "g"],
            ),
        ];
        for &(script, paths) in cases {
            assert_eq!(
                inspect(script, &tmp.0).shell_write_targets,
                paths
                    .iter()
                    .map(|p| resolve_path(p, Some(&tmp.0)))
                    .collect::<Vec<_>>(),
                "{script}"
            );
        }
    }

    #[test]
    fn git_mutations_follow_the_worktree_and_explicit_paths() {
        let tmp = TempDir::new();
        for (cmd, dest) in [
            ("checkout HEAD -- src/a", "src/a"),
            ("checkout -- src/a", "src/a"),
            ("checkout src/a", "src/a"),
            ("checkout -f", "."),
            ("switch --discard-changes branch", "."),
            ("restore -s HEAD -- src/a", "src/a"),
            ("restore -sSOURCE src/a", "src/a"),
            ("restore --staged --worktree src/a", "src/a"),
            ("restore -SW src/a", "src/a"),
            ("reset --hard HEAD", "."),
            ("clean -fdx", "."),
            ("clean -f -eignored dir", "dir"),
            ("clean --force -- src", "src"),
            ("rm -r -- dir", "dir"),
        ] {
            assert_eq!(
                inspect(&format!("git -C sub {cmd}"), &tmp.0).shell_write_targets,
                [resolve_path(&format!("sub/{dest}"), Some(&tmp.0))],
                "{cmd}"
            );
        }
        assert_eq!(
            inspect("git --work-tree=sub mv old new", &tmp.0).shell_write_targets,
            ["sub/old", "sub/new"].map(|p| resolve_path(p, Some(&tmp.0)))
        );
        for cmd in [
            "checkout -b newbranch",
            "checkout -bfeature",
            "checkout -b newbranch main",
            "switch topic",
            "branch",
            "restore --staged -- f",
            "restore -S f",
            "reset --soft HEAD",
            "clean -nfd",
            "clean -n",
            "rm --dry-run src/a",
        ] {
            assert!(
                inspect(&format!("git {cmd}"), &tmp.0)
                    .shell_write_targets
                    .is_empty(),
                "{cmd}"
            );
        }
    }

    #[test]
    fn only_checks_after_the_last_mutation_count() {
        let tmp = TempDir::new();
        let checks = "git status && cargo test && chain-home static-audit";
        for cmd in [
            "chain-home run --mode write . p",
            "chain-home run codex write . prompt",
            "orca orchestration worker-start --mode write",
            "run-worker.sh --mode write",
            "echo ok > f",
            "touch f",
            "git reset --hard",
            "echo $(touch f && cargo test)",
            "pwsh -Command \"& Set-Content -Path f -Value x\"",
            "PowerShell.EXE -c cp -Path src -Destination dst",
        ] {
            let script = format!("{checks} && {cmd}");
            assert!(inspect(&script, &tmp.0).checks.is_empty(), "{script}");
        }
        assert!(inspect(&format!("touch f && {checks} && touch f"), &tmp.0)
            .checks
            .is_empty());
        let r = inspect(&format!("{checks} && touch f && ./check"), &tmp.0);
        assert!(matches!(r.checks.as_slice(), [(CheckKind::Test, _)]));
        let r = inspect(
            r#"dotnet test && pwsh -c "Set-Content f x && & .\check.ps1""#,
            &tmp.0,
        );
        assert!(matches!(r.checks.as_slice(), [(CheckKind::Test, _)]));
        assert_eq!(r.shell_write_targets, [resolve_path("f", Some(&tmp.0))]);
        for cmd in [
            "chain-home run --mode readonly",
            "chain-home run --mode write --help",
        ] {
            assert_eq!(
                inspect(&format!("{checks} && {cmd}"), &tmp.0).checks.len(),
                3
            );
        }
    }

    #[test]
    fn help_and_partial_checks_cannot_attest_to_a_full_verification() {
        let tmp = TempDir::new();
        for cmd in [
            "true --self-test",
            "true --selftest",
            "chain-home --self-test",
            "chain-home --selftest",
            "! cargo test",
        ] {
            assert!(inspect(cmd, &tmp.0).checks.is_empty(), "{cmd}");
        }
        for cmd in [
            "cargo test",
            "pytest",
            "npm test",
            "swift test",
            "python3 -m pytest",
            "./check",
            "check",
            "verify.sh",
            "agy plugin validate",
            "dotnet build",
            "dotnet test",
            r"& .\verify.ps1",
        ] {
            assert!(
                matches!(
                    inspect(cmd, &tmp.0).checks.as_slice(),
                    [(CheckKind::Test, _)]
                ),
                "{cmd}"
            );
            for flag in ["--help", "-h", "--version", "-V", "--list", "--no-run"] {
                let script = format!("{cmd} {flag}");
                let r = inspect(&script, &tmp.0);
                assert!(!r.has_test_command && r.checks.is_empty(), "{script}");
            }
        }
        assert!(inspect("cargo test -- --list", &tmp.0).has_test_command);
        for cmd in [
            "cargo test -- --list",
            "dotnet test --list-tests",
            "pwsh -c \"dotnet test --list-tests\"",
        ] {
            assert!(inspect(cmd, &tmp.0).checks.is_empty(), "{cmd}");
        }
        for flag in [
            "--allow-new-md",
            "--allow-style",
            "--allow-forbidden-style",
            "--allow-workaround",
            "--allow-workaround-comment",
            "--allow-test-weakening",
            "--allow-branding",
            "--allow-branding-injection",
            "--cached",
            "--help",
            "-h",
        ] {
            let script = format!("chain-home static-audit . {flag}");
            let r = inspect(&script, &tmp.0);
            assert!(
                !r.has_static_audit_command && r.checks.is_empty(),
                "{script}"
            );
        }
    }

    #[test]
    fn python_mode_like_strings_only_count_in_write_calls() {
        let tmp = TempDir::new();
        for code in [
            "print('bar')",
            "print('raw')",
            "print('w')",
            "open('bar')",
            "io.open('bar')",
            "open('raw', 'rb')",
        ] {
            let script = format!("python3 -c \"{code}\"");
            assert!(
                inspect(&script, &tmp.0).shell_write_targets.is_empty(),
                "{script}"
            );
        }
        let script = r#"python3 -c "open('a', mode='r+'); os.unlink('b'); Path('c').open('wb'); shutil.copymode('c','d')""#;
        assert_eq!(
            inspect(script, &tmp.0).shell_write_targets,
            ["a", "b", "c", "d"].map(|p| resolve_path(p, Some(&tmp.0)))
        );
        for code in ["open(name, 'w')", "p.open('a')", "open(name, mode='rb+')"] {
            assert_eq!(
                inspect(&format!("python3 -c \"{code}\""), &tmp.0).shell_write_targets,
                [resolve_path(".", Some(&tmp.0))]
            );
        }
    }

    #[test]
    fn python_targets_distinguish_reads_writes_and_arguments() {
        let tmp = TempDir::new();
        let script = r#"python -c "open('input','r'); open('output','w+b'); os.rename('old','new'); shutil.copy('input','copy')"; python - arg <<'PY'
open(sys.argv[1], 'w')
PY
python <<< "Path('here').write_bytes(data)""#;
        let r = inspect(script, &tmp.0);
        assert_eq!(
            r.shell_write_targets,
            ["output", "old", "new", "copy", "arg", "here"].map(|p| resolve_path(p, Some(&tmp.0)))
        );
    }

    #[test]
    fn build_and_test_commands_require_a_command_position() {
        let tmp = TempDir::new();
        for s in [
            "swift build",
            "cargo clippy",
            "pytest",
            "vitest run",
            "jest",
            "tsc",
            "npm run typecheck",
            "pnpm lint",
            "yarn test",
            "bun run build",
            "npx -y jest",
            "bunx tsc",
            "pnpx vitest",
            "python -m unittest",
            "uv run python -m ruff",
            "make verify",
            "node --test",
            "./gradlew check",
            "mvn verify",
            "bazel build //target",
            "go test ./...",
            "agy plugin validate",
            "./check",
            "./verify.sh",
            "dotnet test",
            "dotnet.exe build",
            "DotNet Test",
            ".\\check.ps1",
            ".\\verify.ps1",
            "./check.ps1",
            "run-worker.sh --self-test",
        ] {
            assert!(inspect(s, &tmp.0).has_test_command, "{s}");
        }
        for s in [
            "echo cargo test",
            "printf 'pytest'",
            "git status",
            "npm publish",
            "dotnet restore",
            "echo --selftest",
        ] {
            assert!(!inspect(s, &tmp.0).has_test_command, "{s}");
        }
    }
}
