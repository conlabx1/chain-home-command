use super::*;
use expand::Target::*;
use lexer::{delimiters, readonly_open, Options};
use DeletionCategory::{FileTruncate, FsDelete};

fn file_options<'a>(cmd: &str, args: &[&'a str]) -> Options<'a> {
    let (short, long) = match cmd {
        "truncate" => ("sr", "--size --reference"),
        "touch" => ("rtdA", "--reference --date"),
        "cp" | "mv" | "ln" => ("tS", "--target-directory --suffix"),
        "install" => ("tgmoSZ", "--target-directory --group --mode --owner --suffix --context --strip-program"),
        "patch" => ("diopFrBDVYz", "--directory --output --input --strip --fuzz --reject-file --prefix --ifdef --version-control --basename-prefix --suffix"),
        "rsync" => ("efTBM@", "--rsh --exclude --include --filter --files-from --exclude-from --include-from --log-file --log-file-format
                --out-format --bwlimit --max-size --min-size --chmod --chown --backup-dir --partial-dir --temp-dir --compare-dest
                --copy-dest --link-dest --port --timeout --suffix --iconv --rsync-path --remote-option --compress-level
                --contimeout --sockopts --block-size --modify-window --address --password-file --usermap --groupmap
                --skip-compress --debug --info --protocol --write-batch --only-write-batch --read-batch --max-delete --max-alloc
                --early-input"),
        "curl" => ("oXHdFuAebcTKwmxUErzD", "--output --output-dir --url --request --header --data --data-raw --data-binary --data-urlencode --data-ascii
                --json --form --form-string --user --user-agent --referer --cookie --cookie-jar --upload-file --config
                --write-out --max-time --connect-timeout --proxy --proxy-user --cert --key --cacert --range --dump-header
                --resolve --retry --retry-delay --retry-max-time --interface --unix-socket --oauth2-bearer --netrc-file
                --max-redirs"),
        "wget" => ("OoaPitTwQUeARl", "--output-document --output-file --append-output --directory-prefix --input-file --tries --timeout --dns-timeout
                --connect-timeout --read-timeout --wait --waitretry --quota --user-agent --header --user --password --http-user
                --http-password --post-data --post-file --body-data --body-file --method --ca-certificate --ca-directory
                --certificate --private-key --execute --accept --reject --level --limit-rate --bind-address --referer
                --load-cookies --save-cookies --default-page"),
        "tar" => ("CfTXbI", "--directory --file --exclude --strip-components --transform"),
        "ruby" => ("erIECFKTW:i", ""),
        "awk" | "mawk" | "gawk" => ("iefFv", "--source --file --include --field-separator --assign"),
        _ => ("", ""),
    };
    Options::parse(args, short, long)
}
fn remote(s: &str) -> bool {
    if s.starts_with("rsync://") || s.starts_with('[') && s.contains("]:") {
        return true;
    }
    let Some((host, path)) = s.split_once(':') else {
        return false;
    };
    let drive = host.len() == 1
        && host.as_bytes()[0].is_ascii_alphabetic()
        && (cfg!(windows) || path.starts_with(['/', '\\']));
    !drive && !host.is_empty() && !host.contains(['/', '\\'])
}
fn url_remote_filename(s: &str) -> Option<&str> {
    let url = s.split(['?', '#']).next()?;
    let host = url.split_once("://").map_or(url, |p| p.1);
    let (_, path) = host.split_once('/')?;
    path.rsplit('/').next().filter(|s| !s.is_empty())
}
fn powershell<'a>(cmd: &str, a: &[&'a str]) -> Option<Vec<&'a str>> {
    let remove = listed("remove-item rm ri del erase rd", cmd);
    let mv = listed("move-item mv mi", cmd);
    let cp = listed("copy-item cp cpi", cmd);
    if !remove && !mv && !cp && !listed("set-content sc add-content ac out-file new-item ni", cmd) {
        return None;
    }
    let mut it = a.iter().copied();
    let (mut pos, mut targets) = (vec![], vec![]);
    let (mut dest, mut name) = (None, None);
    let mut named = false;
    while let Some(s) = it.next() {
        if !s.starts_with('-') {
            pos.push(s);
            continue;
        }
        let (key, inline) = s
            .split_once([':', '='])
            .map_or((s, None), |(k, v)| (k, Some(v)));
        let key = key.to_ascii_lowercase();
        let flags = "-path -literalpath -filepath -destination -value -encoding -itemtype -filter -include -exclude -stream
              -delimiter -width -name -credential -erroraction -warningaction -outvariable -outbuffer -pipelinevariable";
        if !listed(flags, &key) {
            continue;
        }
        let Some(v) = inline.or_else(|| it.next()) else {
            continue;
        };
        named = true;
        match key.as_str() {
            "-path" | "-literalpath" => targets.push(v),
            "-filepath" if !mv && !cp && !remove => targets.push(v),
            "-destination" if mv => targets.push(v),
            "-destination" if dest.is_none() => dest = Some(v),
            "-name" if name.is_none() && listed("ni new-item", cmd) => name = Some(v),
            _ => (),
        }
    }
    if !named && listed("cp mv rm", cmd) && a.iter().any(|s| s.starts_with('-')) {
        return None;
    }
    if mv || remove {
        targets.extend(pos);
        return Some(targets);
    }
    let single = if cp {
        dest.or_else(|| {
            if !targets.is_empty() {
                pos.first().copied()
            } else {
                pos.pop().filter(|_| !pos.is_empty())
            }
        })
    } else {
        targets
            .first()
            .copied()
            .or(name)
            .or_else(|| pos.first().copied())
    };
    Some(single.into_iter().collect())
}
impl Inspector<'_> {
    pub(super) fn mutations(
        &mut self,
        cmd: &str,
        a: &[&str],
        ctx: &Context,
        bodies: &[&str],
        depth: u8,
    ) {
        if matches!(cmd, "cp" | "mv") {
            let o = file_options(cmd, a);
            let target = o.get("t --target-directory");
            let mut paths = o.paths;
            let dst = target.or_else(|| if paths.len() > 1 { paths.pop() } else { None });
            if cmd == "cp" && paths.contains(&"/dev/null") {
                self.paths(FileTruncate, cmd, dst.as_slice(), ctx, false);
            }
            if cmd == "mv" && dst.is_some_and(|d| deletions::is_trash_or_null_dest(d, ctx)) {
                self.paths(FsDelete, cmd, &paths, ctx, false);
            }
        }
        if let Some(mut targets) = powershell(cmd, a) {
            if listed("remove-item ri del erase rd", cmd) {
                self.paths(FsDelete, cmd, &targets, ctx, false);
            }
            if targets.is_empty() {
                targets.push(".");
            }
            for p in targets {
                self.write(p, ctx);
            }
            return;
        }
        match cmd {
            "git" => self.git_command(a, ctx, depth),
            "find" => self.find(a, ctx, depth),
            "open" | "launchctl" => self.launch(cmd, a, ctx),
            "sed" | "perl" => self.inplace_command(cmd, a, ctx),
            "python" | "python3" => self.python_command(a, bodies, ctx),
            "node" | "bun" | "deno" | "ruby" | "lua" | "php" | "awk" | "gawk" | "mawk" => {
                self.interpreter(cmd, a, bodies, ctx)
            }
            "dd" => {
                let paths: Vec<_> = a
                    .iter()
                    .filter_map(|s| s.strip_prefix("of="))
                    .filter(|s| !s.is_empty() && *s != "/dev/null")
                    .collect();
                if !paths.is_empty()
                    && a.iter()
                        .any(|s| matches!(*s, "if=/dev/null" | "if=/dev/zero"))
                {
                    self.paths(FileTruncate, cmd, &paths, ctx, false);
                }
                for p in paths {
                    self.write(p, ctx);
                }
            }
            "tar" | "unzip" => self.archive(cmd, a, ctx),
            "tee" | "touch" | "cp" | "mv" | "rm" | "unlink" | "patch" | "truncate" | "rsync"
            | "curl" | "wget" | "ln" | "install" | "chmod" | "chown" | "chgrp" => {
                self.files(cmd, a, ctx)
            }
            _ => (),
        }
    }
    fn files(&mut self, cmd: &str, a: &[&str], ctx: &Context) {
        let o = file_options(cmd, a);
        let mut paths = o.paths.clone();
        let dest = o.get("t --target-directory");
        match cmd {
            "patch" => {
                if !o.has("--dry-run --check") {
                    let path = o.get("o --output").or_else(|| paths.first().copied());
                    self.write(path.unwrap_or("."), &ctx.at(o.get("d --directory")));
                }
                return;
            }
            "curl" | "wget" => return self.download(cmd, &o, ctx),
            "rsync" => {
                if o.has("n --dry-run") {
                    return;
                }
                let del = o.has("--delete --del")
                    || o.flags.iter().copied().any(|k| k.starts_with("--delete-"));
                let dest = paths.pop().filter(|_| !paths.is_empty());
                let fail = dest.is_some_and(remote);
                if del {
                    self.paths(FsDelete, cmd, dest.as_slice(), ctx, fail);
                }
                if let Some(d) = dest.filter(|_| !fail) {
                    self.write(d, ctx);
                    if del {
                        self.target(d, ctx, DeleteTree);
                    }
                }
                return;
            }
            "ln" | "install" if dest.is_some() || cmd == "ln" || !o.has("d --directory") => {
                let dir = dest.is_some() || paths.len() > 2;
                let target = match (dest, paths.len()) {
                    (Some(d), _) => d,
                    (None, 1) if cmd == "ln" => ".",
                    (None, 0..=1) => return,
                    _ => paths.pop().unwrap_or("."),
                };
                self.write(target, ctx);
                if dir {
                    self.target(target, ctx, WriteTree);
                }
                if cmd == "ln" {
                    let parent = Path::new(target).parent().and_then(Path::to_str);
                    let base = if dir {
                        Some(target)
                    } else {
                        parent.filter(|s| !s.is_empty())
                    };
                    let relative = base
                        .filter(|_| o.has("s --symbolic"))
                        .map(|b| ctx.at(Some(b)));
                    for p in paths {
                        self.target(p, ctx, Link);
                        if let Some(c) = relative
                            .as_ref()
                            .filter(|_| !p.starts_with('~') && !Path::new(p).is_absolute())
                        {
                            self.target(p, c, Link);
                        }
                    }
                }
                return;
            }
            "cp" => {
                if let Some(d) = dest.or_else(|| paths.pop()) {
                    self.write(d, ctx);
                }
                return;
            }
            "mv" => paths.extend(dest),
            "truncate" if !deletions::is_help_or_version(a) => {
                self.paths(FileTruncate, cmd, &paths, ctx, false)
            }
            "chmod" | "chown" | "chgrp" => return self.permissions(cmd, a, ctx),
            _ => (),
        }
        let recursive = cmd == "rm"
            && (o.has("r R")
                || o.flags
                    .iter()
                    .copied()
                    .any(|s| s.len() >= 4 && "--recursive".starts_with(s)));
        for path in paths {
            self.write(path, ctx);
            if recursive {
                self.target(path, ctx, DeleteTree);
            }
        }
    }
    fn permissions(&mut self, cmd: &str, a: &[&str], ctx: &Context) {
        let (mut spec, mut rec) = (false, false);
        let mut paths = vec![];
        let mut it = a.iter().copied();
        let known = if cmd == "chmod" {
            "RfvcHLP"
        } else {
            "RfvcHLPh"
        };
        while let Some(s) = it.next() {
            match s {
                "--" => {
                    paths.extend(it.skip(usize::from(!spec)));
                    break;
                }
                "--help" | "--version" => return,
                "--recursive" => rec = true,
                "--reference" | "--from" => {
                    spec |= s == "--reference";
                    it.next();
                }
                _ if s.starts_with("--") => spec |= s.starts_with("--reference="),
                _ if !s.starts_with('-') || s == "-" => {
                    if spec {
                        paths.push(s);
                    }
                    spec = true;
                }
                _ if s[1..].chars().all(|c| known.contains(c)) => rec |= s.contains('R'),
                _ => spec |= cmd == "chmod",
            }
        }
        for p in paths {
            self.write(p, ctx);
            if rec {
                self.target(p, ctx, WriteTree);
            }
        }
    }
    fn download(&mut self, cmd: &str, o: &Options, ctx: &Context) {
        let wget = cmd == "wget";
        let local = ctx.at(o.get("P --directory-prefix --output-dir"));
        let keys = if wget {
            "o a --output-file --append-output"
        } else {
            "o --output"
        };
        if wget && o.has("--help --version h V") {
            return;
        }
        for p in o.all(keys).filter(|s| *s != "-") {
            self.write(p, if wget { ctx } else { &local });
        }
        if wget {
            if let Some(doc) = o.get("O --output-document") {
                if doc != "-" {
                    self.write(doc, ctx);
                }
                return;
            }
            if o.has("--spider") {
                return;
            }
        } else if !o.has("O --remote-name --remote-name-all") {
            return;
        }
        let urls = o.paths.iter().copied().chain(o.all("--url"));
        let mut wrote = false;
        for url in urls {
            if let Some(p) = url_remote_filename(url).or(wget.then_some("index.html")) {
                self.write(p, &local);
                wrote = true;
            }
        }
        if !wget && !wrote {
            self.write(".", &local);
        }
    }
    fn archive(&mut self, cmd: &str, a: &[&str], ctx: &Context) {
        if cmd == "unzip" {
            let (mut archive, mut exclude, mut dest) = (false, false, None);
            let mut it = a.iter().copied();
            while let Some(s) = it.next() {
                match s {
                    "--" => {
                        archive |= !exclude && it.next().is_some();
                        break;
                    }
                    "--help" | "-h" | "-hh" => return,
                    _ if s.starts_with("--") => (),
                    _ if !s.starts_with('-') || s == "-" => archive |= !exclude,
                    _ => {
                        let flags = &s[1..];
                        let Some(i) =
                            flags.find(|c| "xd".contains(c) || !exclude && "ltpcZvh".contains(c))
                        else {
                            continue;
                        };
                        match flags.as_bytes()[i] {
                            b'x' => exclude = true,
                            b'd' => {
                                dest = flags
                                    .get(i + 1..)
                                    .filter(|s| !s.is_empty())
                                    .or_else(|| it.next())
                            }
                            _ => return,
                        }
                    }
                }
            }
            if archive {
                self.tree(dest.unwrap_or("."), ctx, WriteTree);
            }
            return;
        }
        let (old, rest) = match a {
            [s, rest @ ..] if !s.starts_with('-') => (*s, rest),
            _ => ("", a),
        };
        let (file, args) = match rest {
            [f, rest @ ..] if old.contains('f') => (Some(*f), rest),
            _ => (None, rest),
        };
        let o = file_options("tar", args);
        if old.contains('t') || o.has("t --list --help --version") {
            return;
        }
        if old.contains(['c', 'r', 'u']) || o.has("c r u --create --append --update") {
            if let Some(p) = o.get("f --file").or(file).filter(|s| *s != "-") {
                self.write(p, ctx);
            }
        }
        if old.contains('x') || o.has("x --get --extract") {
            let dirs = o.all("C --directory");
            for d in dirs.chain(o.get("C --directory").is_none().then_some(".")) {
                self.tree(d, ctx, WriteTree);
            }
        }
    }
    fn find(&mut self, a: &[&str], ctx: &Context, depth: u8) {
        let mut it = a.iter().copied().peekable();
        let mut roots = vec![];
        let option =
            |s: &&str| listed("-f -D -- -H -L -P -E -X -d -s -x", s) || s.starts_with("-O");
        while let Some(s) = it.next_if(option) {
            match s {
                "-f" => roots.extend(it.next()),
                "-D" => {
                    it.next();
                }
                "--" => break,
                _ => (),
            }
        }
        while let Some(p) = it.next_if(|s| !s.starts_with('-') && !matches!(*s, "!" | "(")) {
            roots.push(p);
        }
        if roots.is_empty() {
            roots.push(".");
        }
        let mut delete = false;
        while let Some(tok) = it.next() {
            match tok {
                "-delete" => delete = true,
                "-exec" | "-execdir" | "-ok" | "-okdir" => {
                    let mut exec = vec![];
                    for s in it.by_ref() {
                        let plus = matches!(s, "+" | "\\+") && tok.starts_with("-exec");
                        if s == ";" || plus && exec.last() == Some(&"{}") { break; }
                        exec.push(s);
                    }
                    if exec.is_empty() { continue; }
                    if depth >= MAX_SHELL_DEPTH {
                        self.fail_closed_max_depth("find -exec", ctx);
                        continue;
                    }
                    let prior = self.attest;
                    self.attest = false;
                    for root in &roots {
                        let words: Vec<_> = exec.iter().map(|s| s.replace("{}", root)).collect();
                        let mut local = ctx.clone();
                        let (words, mut info) = unwrap_command(&words, &mut local);
                        info.bypass = true; // find executes a program, outside the caller's function scope.
                        self.run((words, info), &[], &mut local.clone(), local, depth + 1, false);
                        if !exec.iter().any(|s| s.contains("{}")) { break; }
                    }
                    self.attest = prior;
                }
                "-fprintf" => { it.nth(1); }
                _ if listed("-name -iname -path -ipath -regex -iregex -wholename -iwholename -lname -ilname -type -xtype -perm -user -group
                      -size -mtime -mmin -atime -amin -ctime -cmin -newer -anewer -cnewer -samefile -inum -links -printf -fls -fprint
                      -fprint0 -maxdepth -mindepth -regextype -fstype -uid -gid -used", tok) => { it.next(); }
                _ => ()
            }
        }
        if delete {
            self.paths(FsDelete, "find -delete", &roots, ctx, false);
            for p in roots {
                self.tree(p, ctx, DeleteTree);
            }
        }
    }
    fn launch(&mut self, cmd: &str, a: &[&str], ctx: &Context) {
        let mut check = |path: &str| {
            let p = resolve_path(path, Some(&ctx.cwd));
            if !path.is_empty()
                && [Some(self.base), Some(&ctx.cwd), None]
                    .into_iter()
                    .any(|base| protected(&p, base, &self.config.protected_paths))
            {
                self.write(&p.to_string_lossy(), ctx);
            }
        };
        let mut it = a.iter().copied();
        if cmd == "launchctl" {
            let verbs = "bootstrap bootout load unload enable disable remove kickstart";
            if it.next().is_some_and(|s| listed(verbs, s)) {
                for p in it.filter(|p| p.ends_with(".plist") || p.starts_with(['/', '~', '.'])) {
                    check(p);
                }
            }
            return;
        }
        while let Some(s) = it.next() {
            match s {
                "--args" => break,
                "--" => return it.for_each(check),
                "-b" | "--env" => {
                    it.next();
                }
                _ if s.starts_with("-a") => {
                    let app = if s == "-a" {
                        it.next().unwrap_or("")
                    } else {
                        &s[2..]
                    };
                    if app.is_empty() {
                        break;
                    }
                    if app.contains('/') {
                        check(app);
                        continue;
                    }
                    let apps = home_dir().join("Applications");
                    check(&apps.join(app).to_string_lossy());
                    let bundle = format!("{}.app", app.strip_suffix(".app").unwrap_or(app));
                    check(&apps.join(&bundle).to_string_lossy());
                    check(&format!("/Applications/{bundle}"));
                }
                _ if !s.starts_with('-') => check(s),
                _ => (),
            }
        }
    }
}
patterns! {
    PY_WRITE = r#"(?x)(?:\bopen\s*\(\s*(?:[rbu]*['"][^'"]*['"]|[^,;\n]+)\s*,|\.open\s*\(|\bmode\s*=)"#
        r#"\s*['"](?:[bt+]*[wax][bt+]*|[rbt]*\+[rbt]*)['"]"#
        r#"|\b(?:write_text|write_bytes|shutil\.copy\w*|os\.(?:replace|rename|remove|unlink))\s*\("#;
    PY_TARGET = r#"(?x)(?:\bopen\s*\(\s*[rbu]*['"]([^'"]+)['"]\s*,\s*(?:mode\s*=\s*)?['"][waxrbt+]*[wax+][waxrbt+]*['"]"#
        r#"|\bPath\s*\(\s*[rbu]*['"]([^'"]+)['"]\s*\)\s*\.\s*write_(?:text|bytes)\s*\("#
        r#"|\bPath\s*\(\s*[rbu]*['"]([^'"]+)['"]\s*\)\s*\.open\s*\(\s*(?:mode\s*=\s*)?['"][rwaxbt+]*[wax+][rwaxbt+]*['"]"#
        r#"|os\.(?:remove|unlink)\s*\(\s*[rbu]*['"]([^'"]+)['"]"#
        r#"|os\.(?:replace|rename)\s*\(\s*[rbu]*['"]([^'"]+)['"]\s*,\s*[rbu]*['"]([^'"]+)['"]"#
        r#"|(?:shutil\.copy\w*|os\.(?:replace|rename))\s*\([^,]+,\s*[rbu]*['"]([^'"]+)['"])"#;
    PY_ARGV = r"sys\.argv\[(\d+)\]";
    JS_WRITE_RE = r"\b(?:writeFile(?:Sync)?|appendFile(?:Sync)?|rmSync|unlink(?:Sync)?|rmdir(?:Sync)?"
        r"|rename(?:Sync)?|copyFile(?:Sync)?|cpSync|symlinkSync|linkSync|mkdir(?:Sync)?|chmod(?:Sync)?|truncate(?:Sync)?"
        r"|createWriteStream|openSync|Bun\.write"
        r"|Deno\.(?:write(?:TextFile|File)?(?:Sync)?|remove(?:Sync)?|rename(?:Sync)?|mkdir(?:Sync)?|chmod(?:Sync)?|truncate(?:Sync)?))\b"
        r"|\bfs\.(?:promises\.)?(?:rm|cp|symlink|link|open)\s*\("
        r"|\b(?:rm|cp|symlink|link)\s*(?:\(|:|\bas\b)";
    JS_EXEC_RE = r"\b(?:child_process|execSync|spawnSync|execFile(?:Sync)?|Deno\.Command|Bun\.spawn(?:Sync)?)\b"
        r"|\bBun\.\$\s*`";
    JS_TARGET_RE = r#"^(?:(?:fs\.(?:promises\.)?)?(?:writeFile(?:Sync)?|appendFile(?:Sync)?|rm(?:Sync)?|unlink(?:Sync)?|rmdir(?:Sync)?|mkdir(?:Sync)?|chmod(?:Sync)?|truncate(?:Sync)?|createWriteStream|open(?:Sync)?)|Bun\.write|Deno\.(?:write(?:TextFile|File)?(?:Sync)?|remove(?:Sync)?|mkdir(?:Sync)?|chmod(?:Sync)?|truncate(?:Sync)?))\s*\(\s*['"]([^'"]+)['"]\s*[,)]"#
        r#"|^(?:(?:fs\.(?:promises\.)?)?(?:rename|copyFile|cp|symlink|link)(?:Sync)?|Deno\.rename(?:Sync)?)\s*\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]\s*[,)]"#;
    RUBY_WRITE_RE = r"\b(?:File\.(?:write|binwrite|open|delete|unlink|rename|truncate|chmod)"
        r"|FileUtils\b|IO\.(?:write|binwrite)|Dir\.(?:delete|rmdir|mkdir))\b";
    RUBY_EXEC_RE = r"\b(?:system|exec|spawn|Open3)\b|`[^`]+`|%x[\(\[\{<]";
    RUBY_TARGET_RE = r#"^(?:File\.(?:write|binwrite|open|delete|unlink|truncate|chmod)|IO\.(?:write|binwrite)|Dir\.(?:delete|rmdir|mkdir)|FileUtils\.(?:rm(?:_r|_rf)?|mkdir_p?|touch))\s*\(?\s*['"]([^'"]+)['"]\s*(?:[,);\n]|$)"#
        r#"|^(?:File\.rename|FileUtils\.(?:cp|mv))\s*\(?\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]\s*(?:[,);\n]|$)"#;
    PHP_WRITE_RE = r"\b(?:file_put_contents|fopen|unlink|rename|copy|mkdir|rmdir|chmod|touch|ftruncate)\s*\(";
    PHP_EXEC_RE = r"\b(?:system|exec|shell_exec|passthru|proc_open|popen|pcntl_exec)\s*\(|`[^`]+`";
    PHP_TARGET_RE = r#"^(?:file_put_contents|fopen|unlink|mkdir|rmdir|chmod|touch|ftruncate)\s*\(\s*['"]([^'"]+)['"]\s*[,)]"#
        r#"|^(?:rename|copy)\s*\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]\s*[,)]"#;
    LUA_WRITE_RE = r"\b(?:io\.(?:open|output)|os\.(?:remove|rename))\s*\(";
    LUA_EXEC_RE = r"\b(?:os\.execute|io\.popen)\s*\(";
    LUA_TARGET_RE = r#"^(?:io\.(?:open|output)|os\.remove)\s*\(\s*['"]([^'"]+)['"]\s*[,)]"#
        r#"|^os\.rename\s*\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]\s*[,)]"#;
    AWK_EXEC_RE = r"\bsystem\s*\(|\|&?\s*getline\b";
    AWK_PRINT_RE = r"\b(?:print|printf)\b";
    AWK_TARGET = r#"^\s*"((?:\\.|[^"\\])+)"\s*(?:[;}\n#]|$)"#;
}
impl Inspector<'_> {
    fn interpreter(&mut self, cmd: &str, a: &[&str], bodies: &[&str], ctx: &Context) {
        let awk = listed("awk gawk mawk", cmd);
        let scripts = if awk || cmd == "ruby" {
            let mut scripts = bodies.to_vec();
            let o = file_options(cmd, a);
            let mut files = o.paths.as_slice();
            scripts.extend(o.all("e --source"));
            if awk && !o.has("e f --file --source") && !files.is_empty() {
                scripts.push(files[0]);
                files = &files[1..];
            }
            let inplace = awk && o.all("i --include").any(|s| s == "inplace");
            if inplace || !awk && o.has("i") {
                for p in files.iter().copied().chain(files.is_empty().then_some(".")) {
                    self.write(p, ctx);
                }
            }
            scripts
        } else {
            deletions::scripts(cmd, a, bodies)
        };
        for s in scripts {
            if awk {
                let mut unknown = AWK_EXEC_RE.is_match(s);
                for m in AWK_PRINT_RE.find_iter(s) {
                    let tail = &s[m.end()..];
                    match delimiters(tail, true).find(|(_, c)| ";}\n|>".contains(*c)) {
                        Some((i, '>')) => {
                            let rest = &tail[i + 1..];
                            let rhs = rest.strip_prefix('>').unwrap_or(rest);
                            if let Some(cap) = AWK_TARGET.captures(rhs) {
                                self.write(&cap[1], ctx);
                            } else {
                                unknown = true;
                            }
                        }
                        Some((_, '|')) => unknown = true,
                        _ => (),
                    }
                }
                if unknown {
                    self.incomplete(ctx);
                }
                continue;
            }
            let (write, exec, target) = match cmd {
                "php" => (&PHP_WRITE_RE, &PHP_EXEC_RE, &PHP_TARGET_RE),
                "lua" => (&LUA_WRITE_RE, &LUA_EXEC_RE, &LUA_TARGET_RE),
                "ruby" => (&RUBY_WRITE_RE, &RUBY_EXEC_RE, &RUBY_TARGET_RE),
                _ => (&JS_WRITE_RE, &JS_EXEC_RE, &JS_TARGET_RE),
            };
            let mut unknown = exec.is_match(s);
            for m in write.find_iter(s) {
                let after = &s[m.end()..];
                let call = &s[m.start()..];
                if listed("node deno bun", cmd)
                    && !m.as_str().ends_with('(')
                    && after.trim_start().starts_with([',', '}'])
                    && after.contains(&format!("{}(", m.as_str()))
                {
                    continue;
                }
                if readonly_open(cmd, m.as_str(), call) {
                    continue;
                }
                if let Some(cap) = target.captures(call) {
                    for p in cap.iter().skip(1).flatten() {
                        self.write(p.as_str(), ctx);
                    }
                } else {
                    unknown = true;
                }
            }
            if unknown {
                self.incomplete(ctx);
            }
        }
    }
    fn inplace_command(&mut self, cmd: &str, a: &[&str], ctx: &Context) {
        let (mut inplace, mut expr, mut flags) = (false, false, true);
        let mut files = vec![];
        let mut it = a.iter().copied().peekable();
        while let Some(s) = it.next() {
            if !flags || !s.starts_with('-') {
                if expr {
                    files.push(s);
                }
                expr = true;
                continue;
            }
            if s == "--" {
                flags = false;
                continue;
            }
            let short = !s.starts_with("--");
            if listed("-e -f --expression --file", s) || cmd == "perl" && short && s.ends_with('e')
            {
                expr = true;
                it.next();
            } else if ["-e", "-f", "--expression=", "--file="]
                .iter()
                .any(|k| s.starts_with(k))
            {
                expr = true;
                continue;
            }
            inplace |=
                s == "--in-place" || s.starts_with("--in-place=") || short && s.contains('i');
            if cmd == "sed" && s == "-i" {
                it.next_if(|s| s.is_empty() || s.starts_with('.'));
            }
        }
        if inplace {
            for p in files {
                self.write(p, ctx);
            }
        }
    }
    fn python_command(&mut self, args: &[&str], bodies: &[&str], ctx: &Context) {
        let mut scripts = bodies.to_vec();
        let first_arg = if let Some(index) = args.iter().position(|s| *s == "-c") {
            if let Some(code) = args.get(index + 1) {
                scripts.push(code);
            }
            index + 2
        } else {
            args.iter().position(|s| *s == "-").map_or(0, |i| i + 1)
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
                self.incomplete(ctx);
            }
        }
    }
}
