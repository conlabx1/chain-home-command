use super::{
    assignment, control_prefix, home_dir, protected, resolve_path, variable_char, Context,
    Inspector, Part, Separator, Token,
};

use std::collections::HashSet;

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

fn literal(token: &Token) -> Option<&str> {
    if let Token::Word(word) = token {
        if let [Part::Literal(value)] = word.as_slice() {
            return Some(value);
        }
    }
    None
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
    let mut level = 1;
    for j in i + 1..tokens.len() {
        if subshell {
            match tokens[j] {
                Token::GroupStart => level += 1,
                Token::GroupEnd => level -= 1,
                _ => continue,
            }
        } else if command_start(tokens, j) {
            match literal(&tokens[j]) {
                Some("{") => level += 1,
                Some("}") => level -= 1,
                _ => continue,
            }
        }
        if level == 0 {
            return Some((name, &tokens[i + 1..j], j + 1));
        }
    }
    None
}

fn loop_end(tokens: &[Token]) -> Option<usize> {
    let mut level = 1;
    for (i, token) in tokens.iter().enumerate() {
        if !command_start(tokens, i) {
            continue;
        }
        match literal(token) {
            Some("for" | "while" | "until" | "select") => level += 1,
            Some("done") => level -= 1,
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
    let Some(first) = words
        .iter()
        .map(String::as_str)
        .find(|s| assignment(s).is_none())
    else {
        return;
    };
    if !matches!(first, "local" | "declare" | "typeset") {
        return;
    }
    let rest = words
        .iter()
        .map(String::as_str)
        .skip_while(|s| assignment(s).is_some())
        .skip(1);
    let mut global = false;
    let mut names = Vec::new();
    let mut flags_done = false;
    for tok in rest {
        if !flags_done && tok.starts_with('-') {
            if tok == "--" {
                flags_done = true;
            } else if tok[1..].contains('g') {
                global = true;
            }
            continue;
        }
        flags_done = true;
        if let Some((k, _)) = assignment(tok) {
            names.push(k);
        } else if identifier(tok) {
            names.push(tok);
        }
    }
    if !global {
        scope.extend(names.into_iter().map(str::to_owned));
    }
}

fn is_positional_var(name: &str) -> bool {
    matches!(name, "@" | "*") || (!name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()))
}

fn positional_args(ctx: &Context) -> Vec<String> {
    (1..)
        .map_while(|n| ctx.vars.get(&n.to_string()).cloned())
        .collect()
}

impl Inspector<'_> {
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
        let (items_tokens, end) = if literal(tokens.get(2)?) == Some("in") {
            let end = 3 + tokens[3..]
                .iter()
                .position(|t| !matches!(t, Token::Word(_)))?;
            (Some(&tokens[3..end]), end)
        } else {
            (None, 2)
        };
        let start = skip_sequences(tokens, end);
        let do_pos = if start == end && items_tokens.is_some() {
            return None;
        } else {
            start
        };
        if literal(tokens.get(do_pos)?) != Some("do") {
            return None;
        }
        let body = do_pos + 1;
        let done = body + loop_end(&tokens[body..])?;
        let mut items = Vec::new();
        let mut truncated = false;
        if let Some(word_tokens) = items_tokens {
            for token in word_tokens {
                if let Token::Word(word) = token {
                    let expanded = self.expand_fields(word, ctx, depth);
                    if expanded.len() + items.len() > MAX_LOOP_ITEMS {
                        truncated = true;
                    }
                    items.extend(expanded.into_iter().take(MAX_LOOP_ITEMS - items.len()));
                }
                if items.len() == MAX_LOOP_ITEMS {
                    break;
                }
            }
        } else if ctx.vars.contains_key("@") {
            let expanded = positional_args(ctx);
            truncated = expanded.len() > MAX_LOOP_ITEMS;
            items.extend(expanded.into_iter().take(MAX_LOOP_ITEMS));
        }
        let prior = self.attest;
        self.attest = false;
        if depth >= MAX_LOOP_DEPTH || self.loop_iterations >= MAX_LOOP_ITERATIONS {
            self.result.checks.clear();
            self.result.analysis_incomplete = true;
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
                self.result.checks.clear();
                self.result.analysis_incomplete = true;
                let mut fallback = ctx.clone();
                fallback.vars.remove(name);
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
        if !ctx.vars.contains_key("@") {
            return vec![self.expand(word, ctx, depth)];
        }
        let Some(pos) = word
            .iter()
            .position(|part| matches!(part, Part::Var(k) if k == "@"))
        else {
            return vec![self.expand(word, ctx, depth)];
        };
        let args = positional_args(ctx);
        let prefix = self.expand(&word[..pos], ctx, depth);
        let suffix_word = &word[pos + 1..];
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
                    self.result.checks.clear();
                    self.result.analysis_incomplete = true;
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
            self.result.checks.clear();
            self.result.analysis_incomplete = true;
            return true;
        }
        let body = body.clone();
        let mut local = call_env.clone();
        local.vars.retain(|k, _| !is_positional_var(k));
        for (i, arg) in args.iter().enumerate() {
            local.vars.insert((i + 1).to_string(), arg.clone());
        }
        let joined = args.join(" ");
        local.vars.insert("@".into(), joined.clone());
        local.vars.insert("*".into(), joined);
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

    fn protected_launch(&mut self, path: &str, ctx: &Context) {
        let candidate = resolve_path(path, Some(&ctx.cwd));
        if !path.is_empty()
            && [Some(self.base), Some(&ctx.cwd), None]
                .into_iter()
                .any(|base| protected(&candidate, base, &self.config.protected_paths))
        {
            self.write(&candidate.to_string_lossy(), ctx);
        }
    }

    pub(super) fn open_command(&mut self, args: &[&str], ctx: &Context) {
        let mut args = args.iter().copied();
        while let Some(arg) = args.next() {
            match arg {
                "-a" => {
                    let Some(app) = args.next().filter(|a| !a.is_empty()) else {
                        break;
                    };
                    self.open_app(app, ctx);
                }
                arg if arg.starts_with("-a") && arg.len() > 2 => {
                    self.open_app(&arg[2..], ctx);
                }
                "--" => {
                    for path in args {
                        self.protected_launch(path, ctx);
                    }
                    break;
                }
                "--args" => break,
                "-b" | "--env" => {
                    args.next();
                }
                path if !path.starts_with('-') => self.protected_launch(path, ctx),
                _ => (),
            }
        }
    }

    fn open_app(&mut self, app: &str, ctx: &Context) {
        if app.contains('/') {
            self.protected_launch(app, ctx);
        } else {
            let apps = home_dir().join("Applications");
            self.protected_launch(&apps.join(app).to_string_lossy(), ctx);
            let bundle = if app.ends_with(".app") {
                app.to_owned()
            } else {
                format!("{app}.app")
            };
            self.protected_launch(&apps.join(&bundle).to_string_lossy(), ctx);
            self.protected_launch(&format!("/Applications/{bundle}"), ctx);
        }
    }

    pub(super) fn launchctl_command(&mut self, args: &[&str], ctx: &Context) {
        let Some((&action, rest)) = args.split_first() else {
            return;
        };
        if matches!(
            action,
            "bootstrap"
                | "bootout"
                | "load"
                | "unload"
                | "enable"
                | "disable"
                | "remove"
                | "kickstart"
        ) {
            for path in rest {
                if path.ends_with(".plist") || path.starts_with(['/', '~', '.']) {
                    self.protected_launch(path, ctx);
                }
            }
        }
    }
}
