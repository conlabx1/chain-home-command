use super::{commands::url_remote_filename, Context, Inspector};
use crate::paths::resolve_path;

fn is_wget_value_long_option(opt: &str) -> bool {
    matches!(
        opt,
        "--input-file"
            | "--tries"
            | "--timeout"
            | "--dns-timeout"
            | "--connect-timeout"
            | "--read-timeout"
            | "--wait"
            | "--waitretry"
            | "--quota"
            | "--user-agent"
            | "--header"
            | "--user"
            | "--password"
            | "--http-user"
            | "--http-password"
            | "--post-data"
            | "--post-file"
            | "--body-data"
            | "--body-file"
            | "--method"
            | "--ca-certificate"
            | "--ca-directory"
            | "--certificate"
            | "--private-key"
            | "--execute"
            | "--accept"
            | "--reject"
            | "--level"
            | "--limit-rate"
            | "--bind-address"
            | "--referer"
            | "--load-cookies"
            | "--save-cookies"
            | "--default-page"
    )
}

impl Inspector<'_> {
    pub(super) fn install_command(&mut self, args: &[&str], ctx: &Context) {
        let mut paths = Vec::new();
        let mut target = None;
        let mut directory_mode = false;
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
            if arg == "-d" || arg == "--directory" {
                directory_mode = true;
                continue;
            }
            if let Some(val) = arg.strip_prefix("--target-directory=") {
                target = Some(val);
            } else if arg == "--target-directory" {
                target = iter.next();
            } else if arg.starts_with("--") {
                if !arg.contains('=')
                    && matches!(
                        arg,
                        "--group"
                            | "--mode"
                            | "--owner"
                            | "--suffix"
                            | "--context"
                            | "--strip-program"
                    )
                {
                    iter.next();
                }
            } else {
                for (idx, ch) in arg[1..].char_indices() {
                    let rest = &arg[1 + idx + ch.len_utf8()..];
                    if ch == 'd' {
                        directory_mode = true;
                    } else if ch == 't' {
                        target = if rest.is_empty() {
                            iter.next()
                        } else {
                            Some(rest)
                        };
                        break;
                    } else if "gmoSZ".contains(ch) {
                        if rest.is_empty() {
                            iter.next();
                        }
                        break;
                    }
                }
            }
        }
        if let Some(dir) = target {
            self.write(dir, ctx);
        } else if directory_mode {
            for p in paths {
                self.write(p, ctx);
            }
        } else if paths.len() >= 2 {
            if let Some(dest) = paths.last() {
                self.write(dest, ctx);
            }
        }
    }

    pub(super) fn ln_command(&mut self, args: &[&str], ctx: &Context) {
        let mut paths = Vec::new();
        let mut target = None;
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
            if let Some(val) = arg.strip_prefix("--target-directory=") {
                target = Some(val);
            } else if arg == "--target-directory" {
                target = iter.next();
            } else if arg.starts_with("--") {
                if !arg.contains('=') && arg == "--suffix" {
                    iter.next();
                }
            } else {
                for (idx, ch) in arg[1..].char_indices() {
                    let rest = &arg[1 + idx + ch.len_utf8()..];
                    if ch == 't' {
                        target = if rest.is_empty() {
                            iter.next()
                        } else {
                            Some(rest)
                        };
                        break;
                    } else if ch == 'S' {
                        if rest.is_empty() {
                            iter.next();
                        }
                        break;
                    }
                }
            }
        }
        if let Some(dir) = target {
            self.write(dir, ctx);
        } else if paths.len() >= 2 {
            if let Some(dest) = paths.last() {
                self.write(dest, ctx);
            }
        } else if paths.len() == 1 {
            self.write(".", ctx);
        }
    }

    pub(super) fn wget_command(&mut self, args: &[&str], ctx: &Context) {
        let mut output_doc = None;
        let mut dir_prefix = None;
        let mut log_outputs = Vec::new();
        let mut urls = Vec::new();
        let mut spider = false;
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
            if matches!(arg, "--help" | "-h" | "--version" | "-V") {
                return;
            }
            if arg == "--spider" {
                spider = true;
                continue;
            }
            if let Some(val) = arg.strip_prefix("--output-document=") {
                output_doc = Some(val);
            } else if arg == "--output-document" {
                output_doc = iter.next();
            } else if let Some(val) = arg
                .strip_prefix("--output-file=")
                .or_else(|| arg.strip_prefix("--append-output="))
            {
                log_outputs.push(val);
            } else if matches!(arg, "--output-file" | "--append-output") {
                if let Some(val) = iter.next() {
                    log_outputs.push(val);
                }
            } else if let Some(val) = arg.strip_prefix("--directory-prefix=") {
                dir_prefix = Some(val);
            } else if arg == "--directory-prefix" {
                dir_prefix = iter.next();
            } else if arg.starts_with("--") {
                if !arg.contains('=') && is_wget_value_long_option(arg) {
                    iter.next();
                }
            } else {
                for (idx, ch) in arg[1..].char_indices() {
                    let rest = &arg[1 + idx + ch.len_utf8()..];
                    if ch == 'O' {
                        output_doc = if rest.is_empty() {
                            iter.next()
                        } else {
                            Some(rest)
                        };
                        break;
                    } else if matches!(ch, 'o' | 'a') {
                        if let Some(val) = if rest.is_empty() {
                            iter.next()
                        } else {
                            Some(rest)
                        } {
                            log_outputs.push(val);
                        }
                        break;
                    } else if ch == 'P' {
                        dir_prefix = if rest.is_empty() {
                            iter.next()
                        } else {
                            Some(rest)
                        };
                        break;
                    } else if "itTwQUeARl".contains(ch) {
                        if rest.is_empty() {
                            iter.next();
                        }
                        break;
                    }
                }
            }
        }
        for log in log_outputs {
            if log != "-" {
                self.write(log, ctx);
            }
        }
        if let Some(out) = output_doc {
            if out != "-" {
                self.write(out, ctx);
            }
            return;
        }
        if spider || urls.is_empty() {
            return;
        }
        let mut out_ctx = ctx.clone();
        if let Some(prefix) = dir_prefix {
            out_ctx.cwd = resolve_path(prefix, Some(&ctx.cwd));
        }
        for url in urls {
            let name = url_remote_filename(url).unwrap_or("index.html");
            self.write(name, &out_ctx);
        }
    }

    pub(super) fn perm_owner_command(&mut self, cmd: &str, args: &[&str], ctx: &Context) {
        let mut has_reference = false;
        let mut seen_spec = false;
        let mut targets = Vec::new();
        let mut after_sep = false;
        let mut iter = args.iter().copied();
        while let Some(arg) = iter.next() {
            if !after_sep && arg == "--" {
                after_sep = true;
                continue;
            }
            if !after_sep && arg.starts_with('-') && arg != "-" {
                if matches!(arg, "--help" | "--version") {
                    return;
                }
                if arg == "--reference" {
                    has_reference = true;
                    iter.next();
                    continue;
                }
                if arg.starts_with("--reference=") {
                    has_reference = true;
                    continue;
                }
                if arg == "--from" {
                    iter.next();
                    continue;
                }
                if arg.starts_with("--") {
                    continue;
                }
                let known_flags = if cmd == "chmod" {
                    "RfvcHLP"
                } else {
                    "RfvcHLPh"
                };
                if arg[1..].chars().all(|c| known_flags.contains(c)) {
                    continue;
                }
                // For chmod, options like `-x`, `-w`, `-r` before the file list are mode specs.
                if cmd == "chmod" && !has_reference && !seen_spec {
                    seen_spec = true;
                    continue;
                }
                continue;
            }
            if !has_reference && !seen_spec {
                seen_spec = true;
                continue;
            }
            targets.push(arg);
        }
        for target in targets {
            self.write(target, ctx);
        }
    }

    pub(super) fn tar_command(&mut self, args: &[&str], ctx: &Context) {
        if args.is_empty() {
            return;
        }
        let mut extract = false;
        let mut create = false;
        let mut list_only = false;
        let mut archive_file = None;
        let mut dirs = Vec::new();
        let mut iter = args.iter().copied().enumerate();
        while let Some((idx, arg)) = iter.next() {
            if arg == "--" {
                break;
            }
            if matches!(arg, "--help" | "--version") {
                return;
            }
            if matches!(arg, "--extract" | "--get") {
                extract = true;
                continue;
            }
            if matches!(arg, "--create" | "--append" | "--update") {
                create = true;
                continue;
            }
            if arg == "--list" {
                list_only = true;
                continue;
            }
            if let Some(val) = arg.strip_prefix("--directory=") {
                dirs.push(val);
                continue;
            }
            if arg == "--directory" {
                if let Some((_, val)) = iter.next() {
                    dirs.push(val);
                }
                continue;
            }
            if let Some(val) = arg.strip_prefix("--file=") {
                archive_file = Some(val);
                continue;
            }
            if arg == "--file" {
                archive_file = iter.next().map(|(_, val)| val);
                continue;
            }
            if arg.starts_with("--") {
                if !arg.contains('=')
                    && matches!(arg, "--exclude" | "--strip-components" | "--transform")
                {
                    iter.next();
                }
                continue;
            }
            if idx == 0 && !arg.starts_with('-') {
                if arg.contains('x') {
                    extract = true;
                }
                if arg.contains(['c', 'r', 'u']) {
                    create = true;
                }
                if arg.contains('t') {
                    list_only = true;
                }
                if arg.contains('f') {
                    archive_file = iter.next().map(|(_, val)| val);
                }
                continue;
            }
            if let Some(flags) = arg.strip_prefix('-') {
                for (ci, ch) in flags.char_indices() {
                    let rest = &flags[ci + ch.len_utf8()..];
                    match ch {
                        'x' => extract = true,
                        'c' | 'r' | 'u' => create = true,
                        't' => list_only = true,
                        'C' => {
                            if !rest.is_empty() {
                                dirs.push(rest);
                            } else if let Some((_, val)) = iter.next() {
                                dirs.push(val);
                            }
                            break;
                        }
                        'f' => {
                            archive_file = if !rest.is_empty() {
                                Some(rest)
                            } else {
                                iter.next().map(|(_, val)| val)
                            };
                            break;
                        }
                        'T' | 'X' | 'b' | 'I' => {
                            if rest.is_empty() {
                                iter.next();
                            }
                            break;
                        }
                        _ => (),
                    }
                }
            }
        }
        if list_only {
            return;
        }
        if create {
            if let Some(out) = archive_file.filter(|f| *f != "-") {
                self.write(out, ctx);
            }
        }
        if extract {
            if dirs.is_empty() {
                self.write(".", ctx);
            } else {
                for d in dirs {
                    self.write(d, ctx);
                }
            }
        }
    }

    pub(super) fn unzip_command(&mut self, args: &[&str], ctx: &Context) {
        if args.is_empty() {
            return;
        }
        let mut dest_dir = None;
        let mut has_archive = false;
        let mut in_exclude = false;
        let mut iter = args.iter().copied();
        while let Some(arg) = iter.next() {
            if arg == "--" {
                if !in_exclude && iter.next().is_some() {
                    has_archive = true;
                }
                break;
            }
            if !arg.starts_with('-') || arg == "-" {
                if !in_exclude {
                    has_archive = true;
                }
                continue;
            }
            if matches!(arg, "--help" | "-h" | "-hh") {
                return;
            }
            if arg.starts_with("--") {
                continue;
            }
            for (ci, ch) in arg[1..].char_indices() {
                let rest = &arg[1 + ci + ch.len_utf8()..];
                match ch {
                    'd' => {
                        dest_dir = if rest.is_empty() {
                            iter.next()
                        } else {
                            Some(rest)
                        };
                        break;
                    }
                    'x' => {
                        in_exclude = true;
                        break;
                    }
                    'l' | 't' | 'p' | 'c' | 'Z' | 'v' | 'h' if !in_exclude => return,
                    _ => (),
                }
            }
        }
        if !has_archive {
            return;
        }
        self.write(dest_dir.unwrap_or("."), ctx);
    }
}
