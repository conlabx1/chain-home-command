use super::*;
use serde::Deserialize;
use DeletionCategory::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeletionCategory {
    FsDelete,
    FileTruncate,
    ScriptDelete,
    GitDestructive,
    DbDelete,
    ExternalDelete,
    McpDelete,
    SilentFsChange,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletionSignal {
    pub category: DeletionCategory,
    pub tool: String,
    pub targets: Vec<PathBuf>,
    pub target_label: String,
    pub allow_if_all_temp: bool,
}

patterns! {
    GIT_ALIAS = r"(?is)^alias\.[^=]+=\s*!(.*)";
    SQL_DELETE_RE = r"(?i)\b(?:drop\s+(?:table|database|schema|index|view)"
        r"|truncate\s+(?:table\s+)?\w+"
        r"|delete\s+from\b"
        r"|alter\s+table\s+(?:if\s+exists\s+)?\S+\s+drop(?:\s+(?:column|constraint|index|partition))?\b)";
    PY_DELETE_RE = r"\b(?:os\.(?:remove|unlink|rmdir|removedirs|truncate)|shutil\.rmtree|send2trash)\b"
        r"|\.(?:unlink|rmdir)\s*\("
        r"|(?:^|[^.\w])(?:remove|rmtree|unlink|rmdir)\s*\("
        r"|\bfrom\s+(?:os|shutil|pathlib|send2trash)\s+import\s+[^;\n]*\b(?:remove|unlink|rmdir|removedirs|truncate|rmtree|send2trash)\b"
        r"|\bopen\s*\([^)]*['\x22]w[bt+]?['\x22][^)]*\)\s*(?:\.\s*(?:close\s*\(\s*\)|write\s*\(\s*[rbu]*['\x22]{2}\s*\))|:\s*pass\b)"
        r"|\.write_(?:text|bytes)\s*\(\s*[rbu]*['\x22]{2}\s*\)"
        r"|\b(?:subprocess\.(?:run|call|Popen|check_call|check_output)|os\.system)\s*\([^)]*\b(?:rm|unlink|rmdir|trash|git\b[^)\n]*\b(?:rm|clean|reset|checkout|restore|push|stash|branch|worktree|tag))\b";
    JS_DELETE_RE = r"\b(?:rmSync|unlinkSync|rmdirSync|truncateSync|rmtree|rimraf|Deno\.(?:remove|removeSync|truncate))\b"
        r"|\bfs\.(?:promises\.)?(?:rm|unlink|rmdir|truncate)\s*\("
        r"|\bBun\.write\s*\([^,]+,\s*(?:''|\x22\x22|``)\s*\)";
    PERL_RUBY_DELETE_RE = r"\b(?:unlink|rmtree)\b"
        r"|\b(?:File\.(?:delete|unlink|truncate)|FileUtils\.rm(?:_r|_rf)?|Dir\.(?:delete|rmdir))\b";
    OSASCRIPT_DELETE_RE = r"(?i)\b(?:delete|to\s+trash|do\s+shell\s+script)\b";
    OSASCRIPT_SHELL_RE = r#"(?i)\bdo\s+shell\s+script\s+"((?:[^"\\]|\\.)*)""#;
    REDIS_DELETE_RE = r"(?i)\b(flushall|flushdb|del|unlink)\b";
    MONGO_DELETE_RE = r"(?i)\.(drop|dropDatabase|deleteOne|deleteMany|remove)\s*\(";
}
pub(crate) fn has_dynamic_pattern(raw: &str) -> bool {
    raw.contains(['$', '`', '*', '?', '[', '{', '}'])
}
pub(super) fn is_help_or_version(args: &[&str]) -> bool {
    args.iter()
        .take_while(|a| **a != "--")
        .any(|a| matches!(*a, "--help" | "--version"))
}
pub(super) fn is_trash_or_null_dest(dest: &str, ctx: &Context) -> bool {
    if dest == "/dev/null" || (cfg!(windows) && dest.eq_ignore_ascii_case("NUL")) {
        return true;
    }
    let resolved = resolve_path(dest, Some(&ctx.cwd));
    resolved.components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case(".trash") || s.eq_ignore_ascii_case("trash"))
    })
}
pub(super) fn positional<'a>(a: &[&'a str], flags: &str) -> Vec<&'a str> {
    let mut it = a.iter().copied();
    let mut pos = vec![];
    while let Some(s) = it.next() {
        match s {
            "--" => {
                pos.extend(it);
                break;
            }
            _ if listed(flags, s) => {
                it.next();
            }
            _ if !s.starts_with('-') => pos.push(s),
            _ => (),
        }
    }
    pos
}
fn method(cmd: &str, args: &[&str]) -> bool {
    let mut it = args.iter().copied();
    while let Some(s) = it.next() {
        if s == "--" {
            break;
        }
        let v = match s {
            "-X" | "--method" | "--request" => it.next(),
            _ if cmd != "wget" && s.starts_with('-') && !s.starts_with("--") => s
                .split_once('X')
                .and_then(|(_, v)| if v.is_empty() { it.next() } else { Some(v) }),
            _ => s
                .strip_prefix("--method=")
                .or_else(|| s.strip_prefix("--request=")),
        };
        if v.is_some_and(|s| s.eq_ignore_ascii_case("delete")) {
            return true;
        }
    }
    false
}
fn external(cmd: &str, a: &[&str]) -> Option<String> {
    let flags = match cmd {
        "aws" => "--profile --region --endpoint-url --output",
        "gcloud" => "--project --zone --region --format --account --configuration",
        "az" => "--subscription --resource-group -g --name -n --output -o",
        "kubectl" => "-n --namespace --context --kubeconfig --cluster --user",
        "helm" => "-n --namespace --kube-context --kubeconfig",
        "docker" => "-H --host --context --config -l --log-level",
        "prisma" => "--schema",
        "supabase" => "--workdir --project-ref",
        "http" | "xh" => "-a --auth -A --auth-type --session",
        "gh" => "-R --repo --hostname",
        "curl" | "wget" | "terraform" => "",
        _ => return None,
    };
    let pos = positional(a, flags);
    let p = pos.first().copied().unwrap_or("");
    let q = pos.get(1).copied().unwrap_or("");
    let action = match cmd {
        "http" | "xh" if p.eq_ignore_ascii_case("delete") => "DELETE",
        "curl" | "wget" | "xh" if method(cmd, a) => "DELETE",
        "gh" if p == "api" && method(cmd, a) => "api DELETE",
        "gh" if q == "delete" && listed("repo release issue gist secret variable ssh-key", p) => {
            return Some(format!("gh {p} delete"))
        }
        "aws" if p == "s3" && listed("rm rb", q) => return Some(format!("aws s3 {q}")),
        "aws" => *pos.iter().find(|s| s.starts_with("delete-"))?,
        "gcloud" | "az" if pos.contains(&"delete") => "delete",
        "kubectl" if p == "delete" => p,
        "helm" if listed("delete uninstall", p) => "uninstall",
        "terraform" if p == "destroy" => p,
        "docker" if listed("rm rmi", p) => p,
        "docker" if (p, q) == ("volume", "rm") => "volume rm",
        "docker" if (p, q) == ("system", "prune") => "system prune",
        "supabase" if (p, q) == ("db", "reset") => "db reset",
        "prisma" if (p, q) == ("migrate", "reset") => "migrate reset",
        _ => return None,
    };
    Some(format!("{cmd} {action}"))
}
fn database(cmd: &str, a: &[&str], bodies: &[&str]) -> Option<String> {
    let hit = |re: &Regex, words: &[&str]| {
        re.is_match(&words.join(" ")) || bodies.iter().any(|s| re.is_match(s))
    };
    let action = match cmd {
        "sqlite3" | "duckdb" | "psql" | "mysql" | "mariadb" if hit(&SQL_DELETE_RE, a) => {
            "SQL delete"
        }
        "mongo" | "mongosh" if hit(&MONGO_DELETE_RE, a) => "delete",
        "redis-cli"
            if hit(
                &REDIS_DELETE_RE,
                &positional(a, "-h -p -s -a -u -n --user --pass -r -i"),
            ) =>
        {
            "delete"
        }
        "defaults" if positional(a, "").first() == Some(&"delete") => "delete",
        "security" => {
            let key = *positional(a, "").first()?;
            listed(
                "delete-generic-password delete-internet-password delete-keychain",
                key,
            )
            .then_some(key)?
        }
        _ => return None,
    };
    Some(format!("{cmd} {action}"))
}
pub(super) fn scripts<'a>(cmd: &str, a: &[&'a str], bodies: &[&'a str]) -> Vec<&'a str> {
    let mut out = bodies.to_vec();
    let (prefix, eval) = match cmd {
        "python" | "python3" => ("IOBEsSuvqbd", "c"),
        "ruby" | "perl" => ("pnilaws0", "eE"),
        "osascript" => ("i", "e"),
        "lua" => ("", "e"),
        "php" => ("n", "rRE"),
        _ => ("ni", "ep"),
    };
    let mut it = a.iter().copied();
    while let Some(s) = it.next() {
        if s == "--" {
            break;
        }
        if eval == "c" && listed("-m -W -X", s) || cmd == "lua" && s == "-l" {
            it.next();
            continue;
        }
        let code = match s {
            "eval" if cmd == "deno" => Some(""),
            "--eval" | "--print" | "-ep" | "-pe" if eval == "ep" => Some(""),
            "--run" | "-B" | "-F" if cmd == "php" => Some(""),
            _ if s.starts_with("--") && eval == "ep" => s
                .strip_prefix("--eval=")
                .or_else(|| s.strip_prefix("--print=")),
            _ if s.starts_with("--") && cmd == "php" => s.strip_prefix("--run="),
            _ => s.strip_prefix('-').and_then(|f| {
                let flags = f.trim_start_matches(|c| prefix.contains(c));
                flags.strip_prefix(|c| eval.contains(c))
            }),
        };
        if let Some(v) = code {
            if v.is_empty() {
                out.extend(it.next());
            } else {
                out.push(v);
            }
        }
    }
    out
}
impl Inspector<'_> {
    fn signal(
        &mut self,
        category: DeletionCategory,
        tool: &str,
        label: &str,
        targets: Vec<PathBuf>,
        allow: bool,
    ) {
        let signal = DeletionSignal {
            category,
            tool: tool.into(),
            target_label: label.into(),
            targets,
            allow_if_all_temp: allow,
        };
        if !self.result.deletion_signals.contains(&signal) {
            self.result.deletion_signals.push(signal);
        }
    }
    pub(super) fn paths(
        &mut self,
        cat: DeletionCategory,
        tool: &str,
        p: &[&str],
        ctx: &Context,
        force: bool,
    ) {
        let targets: Vec<_> = p
            .iter()
            .filter(|s| !s.is_empty() && **s != "/dev/null")
            .map(|s| resolve_path(s, Some(&ctx.cwd)))
            .collect();
        let allow = !force && !targets.is_empty() && !p.iter().any(|s| has_dynamic_pattern(s));
        let label = match p.len() {
            0 => "<dynamic>".to_owned(),
            n if n > 5 => format!("{} (+{} more)", p[..5].join(", "), n - 5),
            _ => p.join(", "),
        };
        self.signal(cat, tool, &label, targets, allow);
    }
    pub(super) fn redirects(&mut self, targets: &[String], words: &[String], ctx: &Context) {
        if targets.is_empty() {
            return;
        }
        let empty = words.split_first().is_none_or(|(cmd, a)| {
            match command_name(cmd).to_ascii_lowercase().as_str() {
                ":" | "true" => true,
                "cat" => a == ["/dev/null"],
                "printf" => matches!(names(a).as_slice(), [] | [""] | ["%s", ""]),
                "echo" => matches!(names(a).as_slice(), ["-n"] | ["-n", ""]),
                _ => false,
            }
        });
        for raw in targets {
            let path = resolve_path(raw, Some(&ctx.cwd));
            let known = !has_dynamic_pattern(raw);
            if empty || known && path.metadata().is_ok_and(|m| m.is_file() && m.len() > 0) {
                self.signal(FileTruncate, "redirect", raw, vec![path], known);
            }
        }
    }
    pub(super) fn deletions(
        &mut self,
        cmd: &str,
        a: &[&str],
        ctx: &Context,
        bodies: &[&str],
        depth: u8,
    ) {
        let cmd = cmd.strip_prefix("python3.").map_or(cmd, |_| "python3");
        match cmd {
            "rm" | "unlink" | "rmdir" | "trash" | "shred" | "srm" | "wipe" => {
                let shred = "-n -s --iterations --size --random-source";
                let o = lexer::Options::parse(a, "", if cmd == "shred" { shred } else { "" });
                if !o.paths.is_empty() || !is_help_or_version(a) {
                    self.paths(FsDelete, cmd, &o.paths, ctx, false);
                }
            }
            "npx" | "pnpx" | "bunx" => {
                let pos = positional(a, "-p --package -c --call");
                if let Some((inner, rest)) = pos.split_first() {
                    let key = command_name(inner).to_ascii_lowercase();
                    if key == "rimraf" {
                        self.paths(ScriptDelete, "rimraf", rest, ctx, true);
                    } else if let Some(s) = external(&key, rest) {
                        self.signal(ExternalDelete, &s, &s, vec![], false);
                    }
                }
            }
            "python" | "python3" | "node" | "bun" | "deno" | "perl" | "ruby" | "osascript" => {
                let mut hit = false;
                for s in scripts(cmd, a, bodies) {
                    hit |= match cmd {
                        "python" | "python3" => {
                            PY_DELETE_RE.is_match(s) || SQL_DELETE_RE.is_match(s)
                        }
                        "perl" | "ruby" => PERL_RUBY_DELETE_RE.is_match(s),
                        "osascript" => {
                            for cap in OSASCRIPT_SHELL_RE.captures_iter(s) {
                                let script = cap[1].replace("\\\"", "\"").replace("\\\\", "\\");
                                self.inspect_nested(&script, ctx, depth);
                            }
                            OSASCRIPT_DELETE_RE.is_match(s)
                        }
                        _ => JS_DELETE_RE.is_match(s),
                    };
                }
                if hit {
                    let label = format!("{cmd} inline script");
                    self.signal(ScriptDelete, cmd, &label, vec![], false);
                }
            }
            _ => {
                if let Some(s) = database(cmd, a, bodies) {
                    self.signal(DbDelete, cmd, &s, vec![], false);
                } else if let Some(s) = external(cmd, a) {
                    self.signal(ExternalDelete, &s, &s, vec![], false);
                }
            }
        }
    }
}

patterns! {
    ESCAPE = r"\\(.)";
    PRINTF = r"\\(.)|%([sqb%])";
}
fn render(fmt: &str, mut args: &[&str], printf: bool) -> String {
    let re = if printf { &PRINTF } else { &ESCAPE };
    let mut out = re
        .replace_all(fmt, |cap: &regex::Captures| {
            if let Some(c) = cap.get(1) {
                return match c.as_str() {
                    "n" => "\n",
                    "r" => "\r",
                    "t" => "\t",
                    "\\" => "\\",
                    _ => &cap[0],
                }
                .to_owned();
            }
            if &cap[2] == "%" {
                return "%".to_owned();
            }
            let Some((arg, rest)) = args.split_first() else {
                return String::new();
            };
            args = rest;
            if &cap[2] == "b" {
                render(arg, &[], false)
            } else {
                arg.to_string()
            }
        })
        .into_owned();
    for s in args {
        if !fmt.contains('%') || !out.is_empty() && !out.ends_with('\n') {
            out.push(' ');
        }
        out.push_str(s);
    }
    out
}
pub(super) fn extract_pipe_payload(cmd: &str, args: &[String], bodies: &[String]) -> Vec<String> {
    let a = names(args);
    let s = match cmd.to_ascii_lowercase().as_str() {
        "cat" | "tee" => return bodies.to_vec(),
        "echo" => {
            let mut escapes = false;
            let mut it = a.iter().copied().peekable();
            while let Some(s) = it.next_if(|s| {
                s.strip_prefix('-')
                    .is_some_and(|f| !f.is_empty() && f.chars().all(|c| "neE".contains(c)))
            }) {
                escapes = (escapes || s.contains('e')) && !s.contains('E');
            }
            let s = it.collect::<Vec<_>>().join(" ");
            if escapes {
                render(&s, &[], false)
            } else {
                s
            }
        }
        "printf" => match a.strip_prefix(&["--"]).unwrap_or(&a) {
            [] | ["-v", ..] => return vec![],
            [fmt, rest @ ..] => render(fmt, rest, !rest.is_empty()),
        },
        _ => return vec![],
    };
    if s.is_empty() {
        vec![]
    } else {
        vec![s]
    }
}

impl Inspector<'_> {
    pub(super) fn git_command(&mut self, a: &[&str], ctx: &Context, depth: u8) {
        let mut local = ctx.clone();
        let mut args = a.iter();
        let mut work = None;
        let mut aliases = vec![];
        let action = loop {
            let Some(&s) = args.next() else { break None };
            match s {
                "--work-tree" => work = args.next().copied(),
                "--git-dir" | "--namespace" | "--config-env" => {
                    args.next();
                }
                _ if s.starts_with("--work-tree=") => work = s.split_once('=').map(|p| p.1),
                _ if s.starts_with("-C") || s.starts_with("-c") => {
                    let Some(v) = s
                        .get(2..)
                        .filter(|v| !v.is_empty())
                        .or_else(|| args.next().copied())
                    else {
                        break None;
                    };
                    if s.starts_with("-C") {
                        local.cwd = resolve_path(v, Some(&local.cwd));
                        continue;
                    }
                    if let Some(cap) = GIT_ALIAS.captures(v) {
                        aliases.push(cap[1].trim().to_owned());
                    }
                }
                _ if s.starts_with('-') => (),
                _ => break Some(s),
            }
        };
        if let Some(p) = work {
            local.cwd = resolve_path(p, Some(&local.cwd));
        }
        for s in aliases {
            self.inspect_nested(&s, &local, depth);
        }
        let Some(cmd) = action else { return };
        let ctx = &local;
        let a = args.as_slice();
        let i = a.iter().position(|s| *s == "--").unwrap_or(a.len());
        let opts = &a[..i];
        let explicit = a.get(i + 1..);
        let mut read_only = true;
        if listed("diff log show", cmd) {
            let mut it = opts.iter().copied();
            while let Some(s) = it.next() {
                let path = match s {
                    "--output" | "-o" => it.next(),
                    "--ext-diff" | "--textconv" => None,
                    _ if s.starts_with("-o") => s.strip_prefix("-o"),
                    _ if s.starts_with("--output=") => s.strip_prefix("--output="),
                    _ => continue,
                };
                read_only = false;
                match path {
                    Some(p) => self.write(p, ctx),
                    None => self.incomplete(ctx),
                }
            }
        }
        if read_only && listed("status diff", cmd) {
            self.result.has_git_diff_or_status = true;
            self.check(CheckKind::Git, ctx.cwd.clone());
        }
        if listed("diff log show status", cmd) {
            return;
        }
        self.git_action(cmd, opts, explicit, ctx);
    }
    fn git_action(&mut self, cmd: &str, a: &[&str], explicit: Option<&[&str]>, ctx: &Context) {
        let short = match cmd {
            "checkout" => "bB",
            "restore" => "s",
            "clean" => "e",
            "tag" => "muF",
            _ => "",
        };
        let o = lexer::Options::parse(
            a,
            short,
            "--source --exclude --orphan --conflict --pathspec-from-file",
        );
        let force = o.has("f --force");
        let dry = o.has("n --dry-run");
        let checkout =
            force || explicit.is_some() || a.iter().any(|s| s.starts_with("--pathspec-from-file"));
        let mut paths = o.paths.clone();
        let sub = paths.first().copied().unwrap_or("");
        let branch = o.has("b B --orphan") || paths.is_empty();
        let looks_like_path = || {
            paths.len() > 1
                || listed(". ..", sub)
                || sub.starts_with("./")
                || sub.starts_with("../")
                || sub.contains(['*', '?', '['])
                || resolve_path(sub, Some(&ctx.cwd)).exists()
        };
        let destructive = match cmd {
            "checkout" => checkout || !branch && looks_like_path(),
            "rm" => !dry,
            "clean" => force && !dry,
            "reset" => a.contains(&"--hard"),
            "restore" => !o.has("S --staged") || o.has("W --worktree"),
            "switch" => force || a.contains(&"--discard-changes"),
            "stash" => listed("drop clear", sub),
            "branch" => o.has("D") || force && o.has("d --delete"),
            "push" => {
                force
                    || o.has("d --delete --force-with-lease --force-if-includes --mirror")
                    || paths
                        .iter()
                        .any(|s| s.len() > 1 && s.starts_with([':', '+']))
            }
            "worktree" => sub == "remove",
            "tag" => o.has("d --delete"),
            "filter-branch" | "filter-repo" => true,
            "update-ref" => o.has("d"),
            "reflog" => sub == "expire",
            "gc" => a.contains(&"--prune=now") || a.windows(2).any(|p| p == ["--prune", "now"]),
            _ => false,
        };
        if destructive && !is_help_or_version(a) {
            let label = format!("git {cmd}");
            self.signal(GitDestructive, &label, &label, vec![], false);
        }
        if listed("checkout restore clean rm mv", cmd) {
            match cmd {
                "checkout" if checkout => paths.clear(),
                "checkout" if !branch => (),
                "mv" if !dry => (),
                _ if !destructive => return,
                _ => (),
            }
            paths.extend_from_slice(explicit.unwrap_or_default());
            if paths.is_empty() {
                paths.push(".");
            }
            for p in paths {
                self.write(p, ctx);
            }
            return;
        }
        if a.contains(&"--help") || a.contains(&"-h") {
            return;
        }
        match cmd {
            "apply" if !o.has("--check --stat --summary --numstat") => (),
            "reset" if destructive => (),
            "switch" | "pull" | "merge" | "rebase" | "cherry-pick" | "am" | "revert" => (),
            "stash" if sub.is_empty() || listed("push save pop apply drop clear branch", sub) => (),
            "worktree" if listed("add remove move", sub) => {
                self.write(".", ctx);
                for p in paths[1..].iter().chain(explicit.unwrap_or_default()) {
                    if sub == "add" || !p.starts_with('-') {
                        self.write(p, ctx);
                    }
                }
                return;
            }
            _ => return,
        }
        self.write(".", ctx);
    }
}
fn readonly_git(args: &[String]) -> bool {
    let mut args = args.iter().map(String::as_str).take_while(|s| *s != "--");
    while let Some(s) = args.next() {
        if s.starts_with("-c") || s == "--config-env" || s.starts_with("--config-env=") {
            return false;
        }
        if listed("-C --git-dir --work-tree --namespace", s) {
            args.next();
        } else if !s.starts_with('-') {
            return listed("status diff log show", s)
                && !args.any(|s| {
                    s.starts_with("-o")
                        || s.starts_with("--output=")
                        || listed("--output --ext-diff --textconv", s)
                });
        }
    }
    false
}
impl Inspector<'_> {
    pub(super) fn fail_closed_max_depth(&mut self, tool: &str, ctx: &Context) {
        self.incomplete(ctx);
        let targets = vec![ctx.cwd.clone()];
        self.signal(ScriptDelete, tool, "<max-depth>", targets, false);
    }
    pub(super) fn dynamic(&mut self, cmd: &str, args: &[String], ctx: &Context) {
        self.result.analysis_incomplete = true;
        let mut paths = lexer::Options::parse(&names(args), "", "").paths;
        if paths.is_empty() {
            paths.push(".");
        }
        let targets = paths
            .iter()
            .map(|p| {
                self.write(p, ctx);
                resolve_path(p, Some(&ctx.cwd))
            })
            .collect();
        self.signal(FsDelete, "<dynamic>", cmd, targets, false);
    }
    pub(super) fn fail_closed_xargs(
        &mut self,
        cmd: &str,
        a: &[String],
        ctx: &Context,
        before: (usize, usize),
        pipe: bool,
    ) {
        let lower = cmd.to_ascii_lowercase();
        if is_test_builtin(&lower) || lower == "git" && readonly_git(a) {
            return;
        }
        const MUTATING: &str = "sh bash zsh dash ksh fish powershell pwsh eval python python3 node deno bun ruby perl php lua awk gawk mawk
                osascript sed rm unlink rmdir trash shred srm wipe mv cp touch tee truncate patch dd rsync curl wget install ln
                chmod chown chgrp tar unzip find git remove-item ri del erase rd set-content out-file add-content clear-content";
        let mutating = listed(MUTATING, &lower)
            || lower.starts_with("python3.")
            || has_dynamic_pattern(&lower);
        let unknown = pipe
            || self.result.shell_write_targets.len() == before.0
            || a.iter().any(|s| has_dynamic_pattern(s));
        if mutating && unknown {
            self.incomplete(ctx);
            if self.result.deletion_signals[before.1..]
                .iter()
                .all(|s| s.allow_if_all_temp)
            {
                let tool = format!("xargs {cmd}");
                let paths = vec![ctx.cwd.clone()];
                self.signal(FsDelete, &tool, "<xargs-dynamic>", paths, false);
            }
        }
    }
}
