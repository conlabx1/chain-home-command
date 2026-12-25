fn unescape_basic(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn format_printf_payload(fmt: &str, args: &[&str]) -> String {
    if args.is_empty() || !fmt.contains('%') {
        let mut out = unescape_basic(fmt);
        for extra in args {
            out.push(' ');
            out.push_str(extra);
        }
        return out;
    }
    let mut out = String::new();
    let mut idx = 0usize;
    let mut chars = fmt.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            match chars.peek().copied() {
                Some('%') => {
                    chars.next();
                    out.push('%');
                }
                Some('s' | 'q') => {
                    chars.next();
                    if let Some(arg) = args.get(idx) {
                        out.push_str(arg);
                        idx += 1;
                    }
                }
                Some('b') => {
                    chars.next();
                    if let Some(arg) = args.get(idx) {
                        out.push_str(&unescape_basic(arg));
                        idx += 1;
                    }
                }
                _ => out.push('%'),
            }
        } else if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    while idx < args.len() {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push(' ');
        }
        out.push_str(args[idx]);
        idx += 1;
    }
    out
}

pub(super) fn extract_pipe_payload(cmd: &str, args: &[String], bodies: &[String]) -> Vec<String> {
    match cmd.to_ascii_lowercase().as_str() {
        "cat" | "tee" => bodies.to_vec(),
        "echo" => {
            let mut idx = 0;
            let mut interpret_escapes = false;
            while let Some(arg) = args.get(idx) {
                if arg.starts_with('-')
                    && arg.len() > 1
                    && arg[1..].bytes().all(|b| matches!(b, b'n' | b'e' | b'E'))
                {
                    if arg.contains('e') {
                        interpret_escapes = true;
                    }
                    if arg.contains('E') {
                        interpret_escapes = false;
                    }
                    idx += 1;
                } else {
                    break;
                }
            }
            let joined = args[idx..].join(" ");
            if joined.is_empty() {
                vec![]
            } else if interpret_escapes {
                vec![unescape_basic(&joined)]
            } else {
                vec![joined]
            }
        }
        "printf" => {
            let mut slice: Vec<&str> = args.iter().map(String::as_str).collect();
            if slice.first().copied() == Some("--") {
                slice.remove(0);
            }
            if slice.first().copied() == Some("-v") {
                return vec![];
            }
            let Some((&fmt, rest)) = slice.split_first() else {
                return vec![];
            };
            let rendered = format_printf_payload(fmt, rest);
            if rendered.is_empty() {
                vec![]
            } else {
                vec![rendered]
            }
        }
        _ => vec![],
    }
}
