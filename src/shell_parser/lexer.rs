use super::{argument, command_name, listed, resolve_path, Context, Inspector, Path, PathBuf};
pub(super) const MAX_EXPANSION_DEPTH: u8 = 8;

#[derive(Clone, Debug)]
pub(super) enum Part {
    Literal(String),
    Var(String),
    VarDefault(String, &'static str, Word),
    ExpansionOverflow(String),
    Command(String),
}
pub(super) type Word = Vec<Part>;

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub(super) enum Separator {
    Sequence,
    And,
    Or,
    Pipe,
    Background,
}

#[derive(Clone, Debug)]
pub(super) enum Token {
    Word(Word),
    Redirect(String),
    HereDoc(String),
    Break(Separator),
    GroupStart,
    GroupEnd,
}
pub(super) fn variable_char(c: char) -> bool {
    c == '_' || c.is_ascii_alphanumeric()
}
fn literal(w: &mut Word, c: char) {
    if let Some(Part::Literal(s)) = w.last_mut() {
        s.push(c);
    } else {
        w.push(Part::Literal(c.to_string()));
    }
}

pub(super) struct Lexer {
    chars: Vec<char>,
    pos: usize,
    expansion_depth: u8,
    powershell_mode: bool,
}
impl Lexer {
    pub(super) fn new(script: &str, powershell_mode: bool) -> Self {
        Self {
            chars: script.chars().collect(),
            pos: 0,
            expansion_depth: 0,
            powershell_mode,
        }
    }
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn take(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }
    fn eat(&mut self, c: char) -> bool {
        let hit = self.peek() == Some(c);
        self.pos += usize::from(hit);
        hit
    }
    fn balanced(&mut self, end: char) -> Option<String> {
        let start = self.pos;
        let mut level = 1;
        let mut quote = None;
        while let Some(c) = self.take() {
            if c == '\\' && quote != Some('\'') {
                self.take();
                continue;
            }
            match quote {
                Some(q) if c == q => quote = None,
                Some(_) => (),
                None if c == end && level == 1 => {
                    return Some(self.chars[start..self.pos - 1].iter().collect())
                }
                None if c == end => level -= 1,
                None if matches!(c, '\'' | '"' | '`') => quote = Some(c),
                None if matches!((c, end), ('(', ')') | ('{', '}')) => level += 1,
                _ => (),
            }
        }
        None
    }
    fn substitution(&mut self, end: char) -> String {
        let start = self.pos;
        self.balanced(end)
            .unwrap_or_else(|| self.chars[start..].iter().collect())
    }
    fn digits(&mut self, max: usize, radix: u32) -> Option<u32> {
        let start = self.pos;
        let mut n = 0;
        while self.pos - start < max {
            let Some(d) = self.peek().and_then(|c| c.to_digit(radix)) else {
                break;
            };
            self.pos += 1;
            n = n * radix + d;
        }
        (self.pos > start).then_some(n)
    }
    fn ansi_c_quote(&mut self, w: &mut Word) {
        let mut bytes = vec![];
        // Consecutive octal and hex escapes may form one UTF-8 character.
        let flush = |w: &mut Word, b: &mut Vec<u8>| {
            match std::str::from_utf8(b) {
                Ok(s) => s.chars().for_each(|c| literal(w, c)),
                Err(_) => b.iter().for_each(|&c| literal(w, char::from(c))),
            }
            b.clear();
        };
        while let Some(c) = self.take() {
            if c == '\'' {
                break;
            }
            if c != '\\' || self.peek().is_none() {
                flush(w, &mut bytes);
                literal(w, c);
                continue;
            }
            let byte = match self.peek() {
                Some('0'..='7') => self.digits(3, 8),
                Some('x') => {
                    self.pos += 1;
                    let value = self.digits(2, 16);
                    if value.is_none() {
                        self.pos -= 1;
                    }
                    value
                }
                _ => None,
            };
            if let Some(b) = byte {
                bytes.push(b as u8);
                continue;
            }
            flush(w, &mut bytes);
            let Some(esc) = self.take() else { break };
            let decoded = match esc {
                'u' => self.digits(4, 16).and_then(char::from_u32),
                'U' => self.digits(8, 16).and_then(char::from_u32),
                _ => "\\'\"abeEfnrtv"
                    .find(esc)
                    .and_then(|i| "\\'\"\x07\x08\x1b\x1b\x0c\n\r\t\x0b".chars().nth(i)),
            };
            if decoded.is_none() {
                literal(w, '\\');
            }
            literal(w, decoded.unwrap_or(esc));
        }
        flush(w, &mut bytes);
    }
    fn brace_default_word(&mut self) -> Option<Word> {
        let raw = self.balanced('}')?;
        if self.expansion_depth >= MAX_EXPANSION_DEPTH {
            return Some(vec![Part::ExpansionOverflow(raw)]);
        }
        let mut sub = Self::new(&raw, self.powershell_mode);
        sub.expansion_depth = self.expansion_depth + 1;
        Some(sub.word())
    }
    fn parse_dollar_var(&mut self, w: &mut Word) {
        let brace = self.eat('{');
        let start = self.pos;
        if !self.eat('@') && !self.eat('*') {
            while self.peek().is_some_and(variable_char) {
                self.pos += 1;
            }
        }
        if self.pos > start {
            let name = self.chars[start..self.pos].iter().collect();
            if !brace || self.eat('}') {
                w.push(Part::Var(name));
                return;
            }
            let op = match (self.eat(':'), self.take()) {
                (true, Some('=')) => ":=",
                (true, Some('-')) => ":-",
                (false, Some('=')) => "=",
                (false, Some('-')) => "-",
                _ => "",
            };
            if !op.is_empty() {
                if let Some(word) = self.brace_default_word() {
                    w.push(Part::VarDefault(name, op, word));
                    return;
                }
            }
        }
        literal(w, '$');
        if brace {
            literal(w, '{');
        }
        self.pos = start;
    }
    fn word(&mut self) -> Word {
        let mut w = vec![];
        let mut quote = None;
        while let Some(c) = self.peek() {
            if self.expansion_depth == 0
                && quote.is_none()
                && (c.is_whitespace() || ";&|<>()".contains(c))
            {
                break;
            }
            self.pos += 1;
            let normal = self.expansion_depth == 0;
            let ps = normal && self.powershell_mode;
            let double = normal && quote == Some('"');
            match c {
                _ if quote == Some(c) => quote = None,
                '\'' | '"' if quote.is_none() => quote = Some(c),
                _ if quote == Some('\'') => literal(&mut w, c),
                '\\' if ps || double && !self.peek().is_some_and(|n| "$`\"\\\n".contains(n)) => {
                    literal(&mut w, c)
                }
                '\\' | '`' if c == '\\' || ps => match self.take() {
                    Some('\n') => (),
                    next => literal(&mut w, next.unwrap_or(c)),
                },
                '`' => w.push(Part::Command(self.substitution('`'))),
                '$' if normal && quote.is_none() && self.eat('\'') => self.ansi_c_quote(&mut w),
                '$' if normal && quote.is_none() && self.eat('"') => quote = Some('"'),
                '$' if self.eat('(') => w.push(Part::Command(self.substitution(')'))),
                '$' => self.parse_dollar_var(&mut w),
                _ => literal(&mut w, c),
            }
        }
        w
    }
    fn heredoc(&mut self, delimiter: &str, strip: bool) -> String {
        let mut body = String::new();
        while self.peek().is_some() {
            let mut line = String::new();
            if strip {
                while self.eat('\t') {}
            }
            while let Some(c) = self.take() {
                if c == '\n' {
                    break;
                }
                line.push(c);
            }
            if line.trim_end_matches('\r') == delimiter {
                break;
            }
            body.push_str(&line);
            body.push('\n');
        }
        body
    }
    // PowerShell accepts a leading ampersand as a call operator.
    fn is_call_operator(&self, previous: Option<&Token>) -> bool {
        matches!(previous, None | Some(Token::Break(_) | Token::GroupStart))
            && self.chars[self.pos..]
                .iter()
                .find(|&&v| !matches!(v, ' ' | '\t'))
                .is_some_and(|v| !";&|)\n".contains(*v))
    }
    fn redirect(
        &mut self,
        result: &mut Vec<Token>,
        pending: &mut Vec<(usize, String, bool)>,
    ) -> bool {
        let start = self.pos;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.chars[self.pos..].starts_with(&['&', '>']) {
            self.pos += 1;
        }
        let Some(op @ ('<' | '>')) = self.peek() else {
            self.pos = start;
            return false;
        };
        self.pos += 1;
        let double = self.eat(op);
        if op == '<' && double && !self.eat('<') {
            let strip = self.eat('-');
            while self.eat(' ') || self.eat('\t') {}
            pending.push((result.len(), render_literal(&self.word()), strip));
            result.push(Token::HereDoc(String::new()));
        } else {
            if !double && !self.eat('&') {
                self.eat('|');
            }
            let raw = self.chars[start..self.pos].iter().collect();
            result.push(Token::Redirect(raw));
        }
        true
    }
    pub(super) fn tokens(mut self) -> Vec<Token> {
        let mut result = vec![];
        let mut pending: Vec<(usize, String, bool)> = vec![];
        use Separator::*;
        while let Some(c) = self.peek() {
            if self.redirect(&mut result, &mut pending) {
                continue;
            }
            self.pos += 1;
            let token = match c {
                '\n' => {
                    for (idx, delimiter, strip) in pending.drain(..) {
                        result[idx] = Token::HereDoc(self.heredoc(&delimiter, strip));
                    }
                    if matches!(result.last(), Some(Token::Break(And | Or | Pipe))) {
                        continue;
                    }
                    Token::Break(Sequence)
                }
                _ if c.is_whitespace() => continue,
                '#' => {
                    while self.peek().is_some_and(|v| v != '\n') {
                        self.pos += 1;
                    }
                    continue;
                }
                '(' => Token::GroupStart,
                ')' => Token::GroupEnd,
                ';' => {
                    self.eat(';');
                    Token::Break(Sequence)
                }
                '&' if self.eat('&') => Token::Break(And),
                '&' if self.is_call_operator(result.last()) => {
                    Token::Word(vec![Part::Literal("&".into())])
                }
                '&' => Token::Break(Background),
                '|' => Token::Break(if self.eat('|') { Or } else { Pipe }),
                _ => {
                    self.pos -= 1;
                    Token::Word(self.word())
                }
            };
            result.push(token);
        }
        result
    }
}
fn render_literal(word: &[Part]) -> String {
    word.iter()
        .map(|p| match p {
            Part::Literal(s) => s.clone(),
            Part::Var(k) => format!("${k}"),
            Part::VarDefault(k, op, w) => format!("${{{k}{op}{}}}", render_literal(w)),
            Part::ExpansionOverflow(s) => format!("${{{s}}}"),
            Part::Command(s) => format!("$({s})"),
        })
        .collect()
}
fn substitution_value(command: &str, ctx: &Context) -> Option<String> {
    fn known(w: &[Part], ctx: &Context, defaults: bool) -> Option<String> {
        let mut text = String::new();
        for part in w {
            match part {
                Part::Var(k) => text.push_str(ctx.vars.get(k)?),
                Part::VarDefault(k, op, d) if defaults => match ctx.vars.get(k) {
                    Some(v) if !op.starts_with(':') || !v.is_empty() => text.push_str(v),
                    _ => text.push_str(&known(d, ctx, false)?),
                },
                Part::ExpansionOverflow(_) => return None,
                _ => text.push_str(&render_literal(std::slice::from_ref(part))),
            }
        }
        Some(text)
    }
    let mut words = vec![];
    for t in Lexer::new(command, false).tokens() {
        let Token::Word(w) = t else { return None };
        words.push(known(&w, ctx, true)?);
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
    let mut template = None;
    let mut it = args.iter().map(String::as_str);
    while let Some(s) = it.next() {
        match s {
            "-p" | "--tmpdir" => {
                it.next();
            }
            _ if !s.starts_with('-') => template = Some(s),
            _ => (),
        }
    }
    let root = match argument(args, &["-p", "--tmpdir"]) {
        Some(p) => resolve_path(p, Some(&ctx.cwd)),
        None if template.is_some() && !args.iter().any(|s| s == "-t") => ctx.cwd.clone(),
        None => ctx
            .vars
            .get("TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir),
    };
    resolve_path(template.unwrap_or("tmp.XXXXXXXX"), Some(&root))
        .to_string_lossy()
        .into_owned()
}

impl Inspector<'_> {
    pub(super) fn expand(&mut self, w: &[Part], ctx: &mut Context, depth: u8) -> String {
        w.iter()
            .map(|part| match part {
                Part::Literal(t) => t.clone(),
                Part::Var(k) => ctx.vars.get(k).cloned().unwrap_or_else(|| format!("${k}")),
                Part::VarDefault(name, op, default) => match ctx.vars.get(name) {
                    Some(v) if !op.starts_with(':') || !v.is_empty() => v.clone(),
                    _ => {
                        let value = self.expand(default, ctx, depth);
                        if op.ends_with('=') {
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
}

// Retain order for repeated options. Only value-taking flags terminate a short bundle.
#[derive(Default)]
pub(super) struct Options<'a> {
    pub paths: Vec<&'a str>,
    pub flags: Vec<&'a str>,
    pub values: Vec<(&'a str, &'a str)>,
}
impl<'a> Options<'a> {
    pub fn has(&self, flags: &str) -> bool {
        self.flags.iter().any(|k| listed(flags, k))
    }
    pub fn all<'b>(&'b self, keys: &'b str) -> impl DoubleEndedIterator<Item = &'a str> + 'b {
        self.values
            .iter()
            .filter(move |(k, _)| listed(keys, k))
            .map(|p| p.1)
    }
    pub fn get(&self, keys: &str) -> Option<&'a str> {
        self.all(keys).next_back()
    }
    pub fn parse(args: &[&'a str], short: &str, long: &str) -> Self {
        // Flags after ':' take an optional attached value and end their bundle.
        let (short, optional) = short.split_once(':').unwrap_or((short, ""));
        let mut result = Self::default();
        let mut it = args.iter().copied();
        while let Some(arg) = it.next() {
            if arg == "--" {
                result.paths.extend(it);
                break;
            }
            if !arg.starts_with('-') || arg == "-" {
                result.paths.push(arg);
                continue;
            }
            let (key, value) = if arg.starts_with("--") || listed(long, arg) {
                let (k, v) = super::option_value(arg);
                result.flags.push(k);
                if !listed(long, k) {
                    continue;
                }
                (k, v)
            } else {
                let mut value = None;
                for (i, ch) in arg.char_indices().skip(1) {
                    let end = i + ch.len_utf8();
                    let key = &arg[i..end];
                    result.flags.push(key);
                    if optional.contains(ch) {
                        break;
                    }
                    if short.contains(ch) {
                        value = Some((key, (arg.len() > end).then_some(&arg[end..])));
                        break;
                    }
                }
                let Some(pair) = value else { continue };
                pair
            };
            if let Some(v) = value.or_else(|| it.next()) {
                result.values.push((key, v));
            }
        }
        result
    }
}
// Walk top-level delimiters without treating quoted commas or nested calls as arguments.
pub(super) fn delimiters(s: &str, awk: bool) -> impl Iterator<Item = (usize, char)> + '_ {
    let (mut quote, mut escaped, mut level) = (None, false, 0usize);
    s.char_indices().filter(move |&(_, c)| {
        if escaped {
            escaped = false;
            return false;
        }
        if let Some(q) = quote {
            escaped = c == '\\';
            if c == q {
                quote = None;
            }
        } else if c == '"' || !awk && c == '\'' {
            quote = Some(c);
        } else if c == '(' || !awk && "[{".contains(c) {
            level += 1;
        } else if level == 0 {
            return true;
        } else if c == ')' || !awk && "]}".contains(c) {
            level -= 1;
        }
        false
    })
}
pub(super) fn readonly_open(cmd: &str, key: &str, call: &str) -> bool {
    if !key.contains("open") && !key.starts_with("io.output") {
        return false;
    }
    let tail = call
        .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || "._".contains(c))
        .trim_start();
    let paren = tail.starts_with('(');
    if !paren && cmd != "ruby" {
        return false;
    }
    let s = tail.strip_prefix('(').unwrap_or(tail);
    let separators = if paren { ",)" } else { ",;\n{" };
    let mut ends = delimiters(s, false).filter(|(_, c)| separators.contains(*c));
    let Some((end, c)) = ends.next().or_else(|| (!paren).then_some((s.len(), ';'))) else {
        return false;
    };
    if key.starts_with("io.output") {
        return c != ',' && s[..end].trim().is_empty();
    }
    if c != ',' {
        return cmd != "php" && !s[..end].trim().is_empty();
    }
    let last = ends.next().map_or(s.len(), |p| p.0);
    let mode = s[end + 1..last].trim();
    if listed("bun node deno", cmd)
        && (mode.starts_with("function") || mode.contains("=>") && !mode.contains(['\'', '"', '`']))
    {
        return true;
    }
    let quoted = |q: char| mode.strip_prefix(q)?.strip_suffix(q);
    let Some(m) = quoted('\'').or_else(|| quoted('"')) else {
        return false;
    };
    match cmd {
        "ruby" => listed("r rb rt", m.split(':').next().unwrap_or(m)),
        "lua" => listed("r rb", m),
        "php" => listed("r rb rt", m),
        _ => listed("r rs sr", m),
    }
}
