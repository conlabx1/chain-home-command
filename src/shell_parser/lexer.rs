#[derive(Clone, Debug)]
pub(super) enum Part {
    Literal(String),
    Var(String),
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

#[derive(Debug)]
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
    pub(super) chars: Vec<char>,
    pub(super) pos: usize,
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

    fn read_radix_digits(&mut self, max: usize, radix: u32) -> (u32, usize) {
        let mut val = 0u32;
        let mut count = 0usize;
        while count < max {
            let Some(ch) = self.peek() else {
                break;
            };
            let Some(digit) = ch.to_digit(radix) else {
                break;
            };
            self.pos += 1;
            val = val.saturating_mul(radix).saturating_add(digit);
            count += 1;
        }
        (val, count)
    }

    fn flush_raw_bytes(w: &mut Word, bytes: &mut Vec<u8>) {
        if bytes.is_empty() {
            return;
        }
        match std::str::from_utf8(bytes) {
            Ok(text) => {
                for ch in text.chars() {
                    literal(w, ch);
                }
            }
            Err(_) => {
                for &b in bytes.iter() {
                    literal(w, char::from(b));
                }
            }
        }
        bytes.clear();
    }

    fn ansi_c_quote(&mut self, w: &mut Word) {
        let mut raw_bytes = Vec::new();
        while let Some(c) = self.take() {
            if c == '\'' {
                break;
            }
            if c != '\\' {
                Self::flush_raw_bytes(w, &mut raw_bytes);
                literal(w, c);
                continue;
            }
            let Some(esc) = self.take() else {
                Self::flush_raw_bytes(w, &mut raw_bytes);
                literal(w, '\\');
                break;
            };
            match esc {
                'x' => {
                    let (val, count) = self.read_radix_digits(2, 16);
                    if count > 0 {
                        raw_bytes.push((val & 0xff) as u8);
                    } else {
                        Self::flush_raw_bytes(w, &mut raw_bytes);
                        literal(w, '\\');
                        literal(w, 'x');
                    }
                }
                '0'..='7' => {
                    self.pos -= 1;
                    let (val, _) = self.read_radix_digits(3, 8);
                    raw_bytes.push((val & 0xff) as u8);
                }
                _ => {
                    Self::flush_raw_bytes(w, &mut raw_bytes);
                    match esc {
                        '\\' | '\'' | '"' => literal(w, esc),
                        'a' => literal(w, '\x07'),
                        'b' => literal(w, '\x08'),
                        'e' | 'E' => literal(w, '\x1b'),
                        'f' => literal(w, '\x0c'),
                        'n' => literal(w, '\n'),
                        'r' => literal(w, '\r'),
                        't' => literal(w, '\t'),
                        'v' => literal(w, '\x0b'),
                        'u' | 'U' => {
                            let max = if esc == 'u' { 4 } else { 8 };
                            let (val, count) = self.read_radix_digits(max, 16);
                            match (count > 0).then(|| char::from_u32(val)).flatten() {
                                Some(ch) => literal(w, ch),
                                None => {
                                    literal(w, '\\');
                                    literal(w, esc);
                                }
                            }
                        }
                        other => {
                            literal(w, '\\');
                            literal(w, other);
                        }
                    }
                }
            }
        }
        Self::flush_raw_bytes(w, &mut raw_bytes);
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
                '$' if quote.is_none() && self.eat('\'') => self.ansi_c_quote(&mut w),
                '$' if quote.is_none() && self.eat('"') => quote = Some('"'),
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

    pub(super) fn tokens(mut self) -> Vec<Token> {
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

pub(super) fn render_literal(word: &[Part]) -> String {
    word.iter()
        .map(|p| match p {
            Part::Literal(s) => s.clone(),
            Part::Var(v) => format!("${v}"),
            Part::Command(c) => format!("$({c})"),
        })
        .collect()
}
