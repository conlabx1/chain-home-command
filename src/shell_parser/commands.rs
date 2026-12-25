use super::{command_name, unwrap_command, Context, Inspector};
use crate::paths::resolve_path;

const MAX_FIND_EXEC_DEPTH: u8 = 4;

fn find_predicate_operand_count(arg: &str) -> usize {
    match arg {
        "-fprintf" => 2,
        "-name" | "-iname" | "-path" | "-ipath" | "-regex" | "-iregex" | "-wholename"
        | "-iwholename" | "-lname" | "-ilname" | "-type" | "-xtype" | "-perm" | "-user"
        | "-group" | "-size" | "-mtime" | "-mmin" | "-atime" | "-amin" | "-ctime" | "-cmin"
        | "-newer" | "-anewer" | "-cnewer" | "-samefile" | "-inum" | "-links" | "-printf"
        | "-fls" | "-fprint" | "-fprint0" | "-maxdepth" | "-mindepth" | "-regextype"
        | "-fstype" | "-uid" | "-gid" | "-used" => 1,
        _ => 0,
    }
}

fn is_rsync_value_long_option(opt: &str) -> bool {
    matches!(
        opt,
        "--rsh"
            | "--exclude"
            | "--include"
            | "--filter"
            | "--files-from"
            | "--exclude-from"
            | "--include-from"
            | "--log-file"
            | "--log-file-format"
            | "--out-format"
            | "--bwlimit"
            | "--max-size"
            | "--min-size"
            | "--chmod"
            | "--chown"
            | "--backup-dir"
            | "--partial-dir"
            | "--temp-dir"
            | "--compare-dest"
            | "--copy-dest"
            | "--link-dest"
            | "--port"
            | "--timeout"
            | "--suffix"
            | "--iconv"
            | "--rsync-path"
            | "--remote-option"
            | "--compress-level"
            | "--contimeout"
            | "--sockopts"
            | "--block-size"
            | "--modify-window"
            | "--address"
            | "--password-file"
            | "--usermap"
            | "--groupmap"
            | "--skip-compress"
            | "--debug"
            | "--info"
            | "--protocol"
            | "--write-batch"
            | "--only-write-batch"
            | "--read-batch"
            | "--max-delete"
            | "--max-alloc"
            | "--early-input"
    )
}

pub(super) fn is_remote_rsync_dest(dest: &str) -> bool {
    if dest.starts_with("rsync://") || (dest.starts_with('[') && dest.contains("]:")) {
        return true;
    }
    let Some((before, after)) = dest.split_once(':') else {
        return false;
    };
    if before.is_empty() || before.contains(['/', '\\']) {
        return false;
    }
    if before.len() == 1
        && before.as_bytes()[0].is_ascii_alphabetic()
        && (cfg!(windows) || after.starts_with(['/', '\\']))
    {
        return false;
    }
    true
}

fn is_curl_value_long_option(opt: &str) -> bool {
    matches!(
        opt,
        "--request"
            | "--header"
            | "--data"
            | "--data-raw"
            | "--data-binary"
            | "--data-urlencode"
            | "--data-ascii"
            | "--json"
            | "--form"
            | "--form-string"
            | "--user"
            | "--user-agent"
            | "--referer"
            | "--cookie"
            | "--cookie-jar"
            | "--upload-file"
            | "--config"
            | "--write-out"
            | "--max-time"
            | "--connect-timeout"
            | "--proxy"
            | "--proxy-user"
            | "--cert"
            | "--key"
            | "--cacert"
            | "--range"
            | "--dump-header"
            | "--resolve"
            | "--retry"
            | "--retry-delay"
            | "--retry-max-time"
            | "--interface"
            | "--unix-socket"
            | "--oauth2-bearer"
            | "--netrc-file"
            | "--max-redirs"
    )
}

fn url_remote_filename(url: &str) -> Option<&str> {
    let no_frag = url.split('#').next().unwrap_or(url);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag);
    let after_scheme = no_query
        .split_once("://")
        .map_or(no_query, |(_, rest)| rest);
    let (_, path) = after_scheme.split_once('/')?;
    let name = path.rsplit('/').next().unwrap_or("");
    (!name.is_empty()).then_some(name)
}

fn parse_curl_short_flags<'a>(
    arg: &'a str,
    iter: &mut std::iter::Copied<std::slice::Iter<'_, &'a str>>,
    outputs: &mut Vec<&'a str>,
    remote_name: &mut bool,
) {
    for (idx, ch) in arg[1..].char_indices() {
        let rest = &arg[1 + idx + ch.len_utf8()..];
        if ch == 'o' {
            if !rest.is_empty() {
                outputs.push(rest);
            } else if let Some(val) = iter.next() {
                outputs.push(val);
            }
            break;
        }
        if ch == 'O' {
            *remote_name = true;
        } else if "XHdFuAebcTKwmxUErzD".contains(ch) {
            if rest.is_empty() {
                iter.next();
            }
            break;
        }
    }
}

impl Inspector<'_> {
    pub(super) fn file_command(&mut self, cmd: &str, args: &[&str], ctx: &Context) {
        match cmd {
            "rm" => return self.rm_command(args, ctx),
            "truncate" => return self.truncate_command(args, ctx),
            "rsync" => return self.rsync_command(args, ctx),
            "curl" => return self.curl_command(args, ctx),
            "find" => return self.find_command(args, ctx),
            _ => (),
        }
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

    fn rm_command(&mut self, args: &[&str], ctx: &Context) {
        let mut recursive = false;
        let mut stop_options = false;
        let mut paths = Vec::new();
        for &arg in args {
            if !stop_options && arg == "--" {
                stop_options = true;
                continue;
            }
            if !stop_options && arg.starts_with('-') && arg != "-" {
                if (arg.len() >= 4 && "--recursive".starts_with(arg))
                    || (!arg.starts_with("--") && arg[1..].contains(['r', 'R']))
                {
                    recursive = true;
                }
                continue;
            }
            paths.push(arg);
        }
        for path in paths {
            self.write(path, ctx);
            if recursive {
                self.recursive_delete(path, ctx);
            }
        }
    }

    fn truncate_command(&mut self, args: &[&str], ctx: &Context) {
        let mut paths = Vec::new();
        let mut iter = args.iter().copied();
        while let Some(arg) = iter.next() {
            if arg == "--" {
                paths.extend(iter);
                break;
            }
            if !arg.starts_with('-') || arg == "-" {
                paths.push(arg);
                continue;
            }
            if arg.starts_with("--") {
                if matches!(arg, "--size" | "--reference") {
                    iter.next();
                }
                continue;
            }
            for (idx, ch) in arg[1..].char_indices() {
                if matches!(ch, 's' | 'r') {
                    if idx + ch.len_utf8() == arg.len() - 1 {
                        iter.next();
                    }
                    break;
                }
            }
        }
        for path in paths {
            self.write(path, ctx);
        }
    }

    fn rsync_command(&mut self, args: &[&str], ctx: &Context) {
        let mut paths = Vec::new();
        let mut has_delete = false;
        let mut iter = args.iter().copied();
        while let Some(arg) = iter.next() {
            if arg == "--" {
                paths.extend(iter);
                break;
            }
            if !arg.starts_with('-') || arg == "-" {
                paths.push(arg);
                continue;
            }
            if arg == "--dry-run" {
                return;
            }
            if matches!(arg, "--delete" | "--del") || arg.starts_with("--delete-") {
                has_delete = true;
                continue;
            }
            if arg.starts_with("--") {
                if !arg.contains('=') && is_rsync_value_long_option(arg) {
                    iter.next();
                }
                continue;
            }
            for (idx, ch) in arg[1..].char_indices() {
                if ch == 'n' {
                    return;
                }
                if matches!(ch, 'e' | 'f' | 'T' | 'B' | 'M' | '@') {
                    if idx + ch.len_utf8() == arg.len() - 1 {
                        iter.next();
                    }
                    break;
                }
            }
        }
        if has_delete {
            self.record_rsync_delete(&paths, ctx);
        }
        if paths.len() < 2 {
            return;
        }
        let dest = paths[paths.len() - 1];
        if !is_remote_rsync_dest(dest) {
            self.write(dest, ctx);
            if has_delete {
                self.recursive_delete(dest, ctx);
            }
        }
    }

    fn curl_command(&mut self, args: &[&str], ctx: &Context) {
        let mut outputs = Vec::new();
        let mut urls = Vec::new();
        let mut output_dir = None;
        let mut remote_name = false;
        let mut iter = args.iter().copied();
        while let Some(arg) = iter.next() {
            if arg == "--" {
                urls.extend(iter);
                break;
            }
            if !arg.starts_with('-') || arg == "-" {
                urls.push(arg);
                continue;
            }
            if let Some(val) = arg.strip_prefix("--output=") {
                outputs.push(val);
            } else if arg == "--output" {
                if let Some(val) = iter.next() {
                    outputs.push(val);
                }
            } else if let Some(val) = arg.strip_prefix("--output-dir=") {
                output_dir = Some(val);
            } else if arg == "--output-dir" {
                if let Some(val) = iter.next() {
                    output_dir = Some(val);
                }
            } else if matches!(arg, "--remote-name" | "--remote-name-all") {
                remote_name = true;
            } else if let Some(val) = arg.strip_prefix("--url=") {
                urls.push(val);
            } else if arg == "--url" {
                if let Some(val) = iter.next() {
                    urls.push(val);
                }
            } else if arg.starts_with("--") {
                if !arg.contains('=') && is_curl_value_long_option(arg) {
                    iter.next();
                }
            } else {
                parse_curl_short_flags(arg, &mut iter, &mut outputs, &mut remote_name);
            }
        }
        let mut out_ctx = ctx.clone();
        if let Some(dir) = output_dir {
            out_ctx.cwd = resolve_path(dir, Some(&ctx.cwd));
        }
        for out in outputs {
            if out != "-" {
                self.write(out, &out_ctx);
            }
        }
        if remote_name {
            let mut wrote = false;
            for url in urls {
                if let Some(name) = url_remote_filename(url) {
                    self.write(name, &out_ctx);
                    wrote = true;
                }
            }
            if !wrote {
                self.write(".", &out_ctx);
            }
        }
    }

    fn find_command(&mut self, args: &[&str], ctx: &Context) {
        self.find_command_depth(args, ctx, 0);
    }

    fn find_command_depth(&mut self, args: &[&str], ctx: &Context, depth: u8) {
        let mut roots = Vec::new();
        let mut idx = 0;
        while idx < args.len() {
            match args[idx] {
                "-H" | "-L" | "-P" | "-E" | "-X" | "-d" | "-s" | "-x" => idx += 1,
                "-D" => idx = (idx + 2).min(args.len()),
                arg if arg.starts_with("-O") => idx += 1,
                "--" => {
                    idx += 1;
                    break;
                }
                "-f" => {
                    if let Some(&path) = args.get(idx + 1) {
                        roots.push(path);
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
                _ => break,
            }
        }
        while idx < args.len() {
            let arg = args[idx];
            if arg.starts_with('-') || arg == "!" || arg == "(" {
                break;
            }
            roots.push(arg);
            idx += 1;
        }
        if roots.is_empty() {
            roots.push(".");
        }
        self.find_actions(&args[idx..], &roots, ctx, depth);
    }

    fn find_actions(&mut self, expr: &[&str], roots: &[&str], ctx: &Context, depth: u8) {
        let mut has_delete = false;
        let mut idx = 0;
        while idx < expr.len() {
            let tok = expr[idx];
            if tok == "-delete" {
                has_delete = true;
                idx += 1;
                continue;
            }
            if matches!(tok, "-exec" | "-execdir" | "-ok" | "-okdir") {
                let action = tok;
                idx += 1;
                let mut embedded = Vec::new();
                while idx < expr.len() {
                    let arg = expr[idx];
                    idx += 1;
                    if arg == ";"
                        || (matches!(arg, "+" | "\\+")
                            && matches!(action, "-exec" | "-execdir")
                            && embedded.last() == Some(&"{}"))
                    {
                        break;
                    }
                    embedded.push(arg);
                }
                if !embedded.is_empty() {
                    self.dispatch_find_exec(&embedded, roots, ctx, depth);
                }
                continue;
            }
            let skip = find_predicate_operand_count(tok);
            idx = (idx + 1 + skip).min(expr.len());
        }
        if has_delete {
            self.record_find_delete(roots, ctx);
            for root in roots {
                self.write(root, ctx);
                self.recursive_delete(root, ctx);
            }
        }
    }

    fn dispatch_find_exec(&mut self, embedded: &[&str], roots: &[&str], ctx: &Context, depth: u8) {
        let has_placeholder = embedded.iter().any(|tok| tok.contains("{}"));
        let run = |this: &mut Self, words: Vec<String>| {
            let mut exec_ctx = ctx.clone();
            let unwrapped = unwrap_command(&words, &mut exec_ctx);
            let Some((program, args)) = unwrapped.split_first() else {
                return;
            };
            let name = command_name(program);
            let prior_attest = this.attest;
            this.attest = false;
            if name.eq_ignore_ascii_case("find") {
                if depth < MAX_FIND_EXEC_DEPTH {
                    let arg_refs: Vec<_> = args.iter().map(String::as_str).collect();
                    this.find_command_depth(&arg_refs, &exec_ctx, depth + 1);
                }
            } else {
                this.command(name, args, &exec_ctx, &[], depth);
            }
            this.attest = prior_attest;
        };
        if has_placeholder {
            for root in roots {
                let words = embedded.iter().map(|tok| tok.replace("{}", root)).collect();
                run(self, words);
            }
        } else {
            let words = embedded.iter().map(|&tok| tok.to_owned()).collect();
            run(self, words);
        }
    }
}
