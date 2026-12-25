use super::{
    command_name, commands::is_remote_rsync_dest, powershell::powershell_delete_targets, Context,
    Inspector,
};
use crate::paths::resolve_path;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{fs, path::PathBuf, sync::LazyLock};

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

static SQL_DELETE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)\b(?:drop\s+(?:table|database|schema|index|view)",
        r"|truncate\s+(?:table\s+)?\w+",
        r"|delete\s+from\b",
        r"|alter\s+table\s+(?:if\s+exists\s+)?\S+\s+drop(?:\s+(?:column|constraint|index|partition))?\b)",
    ))
    .ok()
});
static PY_DELETE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:os\.(?:remove|unlink|rmdir|removedirs|truncate)|shutil\.rmtree|send2trash)\b",
        r"|\.(?:unlink|rmdir)\s*\(",
        r"|(?:^|[^.\w])(?:remove|rmtree|unlink|rmdir)\s*\(",
        r"|\bfrom\s+(?:os|shutil|pathlib|send2trash)\s+import\s+[^;\n]*\b(?:remove|unlink|rmdir|removedirs|truncate|rmtree|send2trash)\b",
        r"|\bopen\s*\([^)]*['\x22]w[bt+]?['\x22][^)]*\)\s*(?:\.\s*(?:close\s*\(\s*\)|write\s*\(\s*[rbu]*['\x22]{2}\s*\))|:\s*pass\b)",
        r"|\.write_(?:text|bytes)\s*\(\s*[rbu]*['\x22]{2}\s*\)",
        r"|\b(?:subprocess\.(?:run|call|Popen|check_call|check_output)|os\.system)\s*\([^)]*\b(?:rm|unlink|rmdir|trash|git\b[^)\n]*\b(?:rm|clean|reset|checkout|restore|push|stash|branch|worktree|tag))\b",
    ))
    .ok()
});
static JS_DELETE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:rmSync|unlinkSync|rmdirSync|truncateSync|rmtree|rimraf|Deno\.(?:remove|removeSync|truncate))\b",
        r"|\bfs\.(?:promises\.)?(?:rm|unlink|rmdir|truncate)\s*\(",
        r"|\bBun\.write\s*\([^,]+,\s*(?:''|\x22\x22|``)\s*\)",
    ))
    .ok()
});
static PERL_RUBY_DELETE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:unlink|rmtree)\b",
        r"|\b(?:File\.(?:delete|unlink|truncate)|FileUtils\.rm(?:_r|_rf)?|Dir\.(?:delete|rmdir))\b",
    ))
    .ok()
});
static OSASCRIPT_DELETE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:delete|to\s+trash|do\s+shell\s+script)\b").ok());
static OSASCRIPT_SHELL_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)\bdo\s+shell\s+script\s+"((?:[^"\\]|\\.)*)""#).ok());
static REDIS_DELETE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\b(flushall|flushdb|del|unlink)\b").ok());
static MONGO_DELETE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)\.(drop|dropDatabase|deleteOne|deleteMany|remove)\s*\(").ok()
});

fn matches_re(re: &LazyLock<Option<Regex>>, text: &str) -> bool {
    re.as_ref().is_some_and(|r| r.is_match(text))
}

pub(crate) fn has_dynamic_pattern(raw: &str) -> bool {
    raw.contains(['$', '`', '*', '?', '[', '{', '}'])
}

pub(super) fn is_help_or_version(args: &[&str]) -> bool {
    args.iter()
        .take_while(|a| **a != "--")
        .any(|a| matches!(*a, "--help" | "--version"))
}

fn join_labels(paths: &[&str], fallback: &str) -> String {
    if paths.is_empty() {
        return fallback.to_owned();
    }
    let joined: Vec<&str> = paths.iter().copied().take(5).collect();
    if paths.len() > 5 {
        format!("{} (+{} more)", joined.join(", "), paths.len() - 5)
    } else {
        joined.join(", ")
    }
}

fn build_path_signal(
    category: DeletionCategory,
    tool: &str,
    raw_paths: &[&str],
    ctx: &Context,
    force_fail_closed: bool,
) -> DeletionSignal {
    let any_dynamic = raw_paths.iter().any(|p| has_dynamic_pattern(p));
    let targets: Vec<PathBuf> = raw_paths
        .iter()
        .filter(|p| !p.is_empty() && **p != "/dev/null")
        .map(|p| resolve_path(p, Some(&ctx.cwd)))
        .collect();
    let allow_if_all_temp = !force_fail_closed && !targets.is_empty() && !any_dynamic;
    DeletionSignal {
        category,
        tool: tool.to_owned(),
        targets,
        target_label: join_labels(raw_paths, "<dynamic>"),
        allow_if_all_temp,
    }
}

fn is_trash_or_null_dest(dest: &str, ctx: &Context) -> bool {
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

fn parse_fs_delete_paths<'a>(cmd: &str, args: &[&'a str]) -> Vec<&'a str> {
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
        if cmd == "shred"
            && matches!(
                arg,
                "-n" | "-s" | "--iterations" | "--size" | "--random-source"
            )
        {
            iter.next();
        }
    }
    paths
}

fn parse_cp_mv<'a>(args: &[&'a str]) -> (Vec<&'a str>, Option<&'a str>) {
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
        } else if matches!(arg, "-S" | "--suffix") {
            iter.next();
        } else if !arg.starts_with("--") {
            for (idx, ch) in arg[1..].char_indices() {
                let rest = &arg[1 + idx + ch.len_utf8()..];
                if ch == 't' {
                    target = if rest.is_empty() {
                        iter.next()
                    } else {
                        Some(rest)
                    };
                    break;
                }
                if ch == 'S' {
                    if rest.is_empty() {
                        iter.next();
                    }
                    break;
                }
            }
        }
    }
    (paths, target)
}

fn parse_truncate_paths<'a>(args: &[&'a str]) -> Vec<&'a str> {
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
        if matches!(arg, "--size" | "--reference") {
            iter.next();
            continue;
        }
        if !arg.starts_with("--") {
            for (idx, ch) in arg[1..].char_indices() {
                if matches!(ch, 's' | 'r') {
                    if idx + ch.len_utf8() == arg.len() - 1 {
                        iter.next();
                    }
                    break;
                }
            }
        }
    }
    paths
}

fn is_empty_truncation_cmd(unwrapped: &[String]) -> bool {
    let Some((first, args)) = unwrapped.split_first() else {
        return true;
    };
    let cmd = command_name(first).to_ascii_lowercase();
    let names: Vec<&str> = args.iter().map(String::as_str).collect();
    match cmd.as_str() {
        ":" | "true" => true,
        "cat" => names.as_slice() == ["/dev/null"],
        "printf" => matches!(names.as_slice(), [] | [""] | ["%s", ""]),
        "echo" => matches!(names.as_slice(), ["-n"] | ["-n", ""]),
        _ => false,
    }
}

fn extract_short_eval<'a>(
    arg: &'a str,
    prefix_flags: &str,
    eval_chars: &[char],
) -> Option<Option<&'a str>> {
    let flags = arg.strip_prefix('-')?;
    if flags.is_empty() || flags.starts_with('-') {
        return None;
    }
    for (idx, ch) in flags.char_indices() {
        if eval_chars.contains(&ch) {
            let rest = &flags[idx + ch.len_utf8()..];
            return Some((!rest.is_empty()).then_some(rest));
        }
        if !prefix_flags.contains(ch) {
            return None;
        }
    }
    None
}

fn collect_inline_scripts<'a>(cmd: &str, args: &[&'a str], bodies: &[&'a str]) -> Vec<&'a str> {
    let mut scripts = bodies.to_vec();
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        i += 1;
        if a == "--" {
            break;
        }
        match cmd {
            "python" | "python3" => {
                if let Some(attached) = extract_short_eval(a, "IOBEsSuvqbd", &['c']) {
                    if let Some(code) = attached {
                        scripts.push(code);
                    } else if let Some(&code) = args.get(i) {
                        scripts.push(code);
                        i += 1;
                    }
                } else if matches!(a, "-m" | "-W" | "-X") {
                    i = (i + 1).min(args.len());
                }
            }
            "node" | "bun" | "deno" => {
                if matches!(a, "--eval" | "--print" | "-p" | "-ep" | "-pe")
                    || (cmd == "deno" && a == "eval")
                {
                    if let Some(&code) = args.get(i) {
                        scripts.push(code);
                        i += 1;
                    }
                } else if let Some(code) = a
                    .strip_prefix("--eval=")
                    .or_else(|| a.strip_prefix("--print="))
                {
                    scripts.push(code);
                } else if let Some(attached) = extract_short_eval(a, "ni", &['e', 'p']) {
                    if let Some(code) = attached {
                        scripts.push(code);
                    } else if let Some(&code) = args.get(i) {
                        scripts.push(code);
                        i += 1;
                    }
                }
            }
            "perl" | "ruby" => {
                if let Some(attached) = extract_short_eval(a, "pnilaws0", &['e', 'E']) {
                    if let Some(code) = attached {
                        scripts.push(code);
                    } else if let Some(&code) = args.get(i) {
                        scripts.push(code);
                        i += 1;
                    }
                }
            }
            "osascript" => {
                if let Some(attached) = extract_short_eval(a, "i", &['e']) {
                    if let Some(code) = attached {
                        scripts.push(code);
                    } else if let Some(&code) = args.get(i) {
                        scripts.push(code);
                        i += 1;
                    }
                }
            }
            _ => (),
        }
    }
    scripts
}

fn has_http_delete_method(cmd: &str, args: &[&str]) -> bool {
    let mut iter = args.iter().copied();
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        if matches!(arg, "-X" | "--request" | "--method") {
            if iter
                .next()
                .is_some_and(|v| v.eq_ignore_ascii_case("delete"))
            {
                return true;
            }
            continue;
        }
        if let Some(val) = arg
            .strip_prefix("--request=")
            .or_else(|| arg.strip_prefix("--method="))
        {
            if val.eq_ignore_ascii_case("delete") {
                return true;
            }
            continue;
        }
        if cmd == "curl" && arg.starts_with('-') && !arg.starts_with("--") {
            for (idx, ch) in arg[1..].char_indices() {
                if ch == 'X' {
                    let rest = &arg[1 + idx + ch.len_utf8()..];
                    let val = if rest.is_empty() {
                        iter.next()
                    } else {
                        Some(rest)
                    };
                    if val.is_some_and(|v| v.eq_ignore_ascii_case("delete")) {
                        return true;
                    }
                    break;
                }
            }
        }
    }
    false
}

fn positional_args<'a>(args: &[&'a str], valued_flags: &[&str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut iter = args.iter().copied();
    while let Some(arg) = iter.next() {
        if arg == "--" {
            out.extend(iter);
            break;
        }
        if arg.starts_with('-') {
            if !arg.contains('=') && valued_flags.contains(&arg) {
                iter.next();
            }
            continue;
        }
        out.push(arg);
    }
    out
}

fn inspect_external_delete(cmd: &str, args: &[&str]) -> Option<String> {
    match cmd {
        "curl" | "wget" => has_http_delete_method(cmd, args).then(|| format!("{cmd} DELETE")),
        "xh" => {
            let pos = positional_args(args, &["-a", "--auth", "-A", "--auth-type", "--session"]);
            (has_http_delete_method("curl", args)
                || pos
                    .first()
                    .is_some_and(|s| s.eq_ignore_ascii_case("delete")))
            .then(|| "xh DELETE".into())
        }
        "http" => {
            let pos = positional_args(args, &["-a", "--auth", "-A", "--auth-type", "--session"]);
            pos.first()
                .is_some_and(|s| s.eq_ignore_ascii_case("delete"))
                .then(|| "http DELETE".into())
        }
        "gh" => {
            let pos = positional_args(args, &["-R", "--repo", "--hostname"]);
            match pos.as_slice() {
                [res, "delete", ..]
                    if matches!(
                        *res,
                        "repo" | "release" | "issue" | "gist" | "secret" | "variable" | "ssh-key"
                    ) =>
                {
                    Some(format!("gh {res} delete"))
                }
                ["api", ..] if has_http_delete_method("curl", args) => Some("gh api DELETE".into()),
                _ => None,
            }
        }
        _ => inspect_cloud_infra_delete(cmd, args),
    }
}

fn inspect_cloud_infra_delete(cmd: &str, args: &[&str]) -> Option<String> {
    match cmd {
        "aws" => {
            let pos = positional_args(
                args,
                &["--profile", "--region", "--endpoint-url", "--output"],
            );
            if matches!(pos.as_slice(), ["s3", "rm" | "rb", ..]) {
                Some(format!("aws s3 {}", pos[1]))
            } else {
                pos.iter()
                    .find(|w| w.starts_with("delete-"))
                    .map(|w| format!("aws {w}"))
            }
        }
        "gcloud" => {
            let pos = positional_args(
                args,
                &[
                    "--project",
                    "--zone",
                    "--region",
                    "--format",
                    "--account",
                    "--configuration",
                ],
            );
            pos.contains(&"delete").then(|| "gcloud delete".into())
        }
        "az" => {
            let pos = positional_args(
                args,
                &[
                    "--subscription",
                    "--resource-group",
                    "-g",
                    "--name",
                    "-n",
                    "--output",
                    "-o",
                ],
            );
            pos.contains(&"delete").then(|| "az delete".into())
        }
        "kubectl" => {
            let pos = positional_args(
                args,
                &[
                    "-n",
                    "--namespace",
                    "--context",
                    "--kubeconfig",
                    "--cluster",
                    "--user",
                ],
            );
            (pos.first().copied() == Some("delete")).then(|| "kubectl delete".into())
        }
        "helm" => {
            let pos = positional_args(
                args,
                &["-n", "--namespace", "--kube-context", "--kubeconfig"],
            );
            matches!(pos.first().copied(), Some("uninstall" | "delete"))
                .then(|| "helm uninstall".into())
        }
        "terraform" => {
            let pos = positional_args(args, &[]);
            (pos.first().copied() == Some("destroy")).then(|| "terraform destroy".into())
        }
        "docker" => {
            let pos = positional_args(
                args,
                &["-H", "--host", "--context", "--config", "-l", "--log-level"],
            );
            match pos.as_slice() {
                ["rm", ..] => Some("docker rm".into()),
                ["rmi", ..] => Some("docker rmi".into()),
                ["volume", "rm", ..] => Some("docker volume rm".into()),
                ["system", "prune", ..] => Some("docker system prune".into()),
                _ => None,
            }
        }
        "supabase" => {
            let pos = positional_args(args, &["--workdir", "--project-ref"]);
            matches!(pos.as_slice(), ["db", "reset", ..]).then(|| "supabase db reset".into())
        }
        "prisma" => {
            let pos = positional_args(args, &["--schema"]);
            matches!(pos.as_slice(), ["migrate", "reset", ..])
                .then(|| "prisma migrate reset".into())
        }
        _ => None,
    }
}

impl Inspector<'_> {
    pub(super) fn push_deletion_signal(&mut self, signal: DeletionSignal) {
        if !self.result.deletion_signals.contains(&signal) {
            self.result.deletion_signals.push(signal);
        }
    }

    pub(super) fn record_find_delete(&mut self, roots: &[&str], ctx: &Context) {
        self.push_deletion_signal(build_path_signal(
            DeletionCategory::FsDelete,
            "find -delete",
            roots,
            ctx,
            false,
        ));
    }

    pub(super) fn record_rsync_delete(&mut self, paths: &[&str], ctx: &Context) {
        if paths.len() < 2 {
            self.push_deletion_signal(DeletionSignal {
                category: DeletionCategory::FsDelete,
                tool: "rsync".into(),
                targets: vec![],
                target_label: "<dynamic>".into(),
                allow_if_all_temp: false,
            });
            return;
        }
        let dest = paths[paths.len() - 1];
        let remote = is_remote_rsync_dest(dest);
        self.push_deletion_signal(build_path_signal(
            DeletionCategory::FsDelete,
            "rsync",
            &[dest],
            ctx,
            remote,
        ));
    }

    pub(super) fn inspect_redirect_truncations(
        &mut self,
        targets: &[String],
        unwrapped: &[String],
        ctx: &Context,
    ) {
        let empty_cmd = is_empty_truncation_cmd(unwrapped);
        for raw in targets {
            let dynamic = has_dynamic_pattern(raw);
            let resolved = resolve_path(raw, Some(&ctx.cwd));
            let existing_non_empty = !dynamic
                && fs::metadata(&resolved)
                    .ok()
                    .is_some_and(|m| m.is_file() && m.len() >= 1);
            if empty_cmd || existing_non_empty {
                self.push_deletion_signal(DeletionSignal {
                    category: DeletionCategory::FileTruncate,
                    tool: "redirect".into(),
                    targets: vec![resolved],
                    target_label: raw.clone(),
                    allow_if_all_temp: !dynamic,
                });
            }
        }
    }

    pub(super) fn inspect_command_deletions(
        &mut self,
        cmd: &str,
        raw_args: &[String],
        args: &[&str],
        ctx: &Context,
        bodies: &[&str],
        depth: u8,
    ) {
        if matches!(cmd, "npx" | "pnpx" | "bunx") {
            let pos = positional_args(args, &["-p", "--package", "-c", "--call"]);
            if let Some((&inner, rest)) = pos.split_first() {
                let inner_cmd = command_name(inner).to_ascii_lowercase();
                if inner_cmd == "rimraf" {
                    self.push_deletion_signal(build_path_signal(
                        DeletionCategory::ScriptDelete,
                        "rimraf",
                        rest,
                        ctx,
                        true,
                    ));
                } else if let Some(label) = inspect_external_delete(&inner_cmd, rest) {
                    self.push_deletion_signal(DeletionSignal {
                        category: DeletionCategory::ExternalDelete,
                        tool: label.clone(),
                        targets: vec![],
                        target_label: label,
                        allow_if_all_temp: false,
                    });
                }
            }
            return;
        }
        match cmd {
            "rm" | "unlink" | "rmdir" | "trash" | "shred" | "srm" | "wipe" => {
                let paths = parse_fs_delete_paths(cmd, args);
                if paths.is_empty() && is_help_or_version(args) {
                    return;
                }
                self.push_deletion_signal(build_path_signal(
                    DeletionCategory::FsDelete,
                    cmd,
                    &paths,
                    ctx,
                    false,
                ));
            }
            "remove-item" | "ri" | "del" | "erase" | "rd" => {
                let paths = powershell_delete_targets(cmd, raw_args).unwrap_or_default();
                self.push_deletion_signal(build_path_signal(
                    DeletionCategory::FsDelete,
                    cmd,
                    &paths,
                    ctx,
                    false,
                ));
            }
            "mv" => self.inspect_mv_trash(args, ctx),
            "truncate" => {
                if !is_help_or_version(args) {
                    let paths = parse_truncate_paths(args);
                    self.push_deletion_signal(build_path_signal(
                        DeletionCategory::FileTruncate,
                        "truncate",
                        &paths,
                        ctx,
                        false,
                    ));
                }
            }
            "cp" => self.inspect_cp_dev_null(args, ctx),
            "dd" => self.inspect_dd_dev_null(args, ctx),
            "git" => self.inspect_git_deletion(args, ctx, depth),
            "sqlite3" | "duckdb" | "psql" | "mysql" | "mariadb" | "redis-cli" | "mongosh"
            | "mongo" | "defaults" | "security" => self.inspect_db_deletion(cmd, args, bodies),
            "python" | "python3" | "node" | "bun" | "deno" | "perl" | "ruby" | "osascript" => {
                self.inspect_script_deletion(cmd, args, ctx, bodies, depth);
            }
            _ if cmd.starts_with("python3.") => {
                self.inspect_script_deletion("python3", args, ctx, bodies, depth);
            }
            _ => {
                if let Some(label) = inspect_external_delete(cmd, args) {
                    self.push_deletion_signal(DeletionSignal {
                        category: DeletionCategory::ExternalDelete,
                        tool: label.clone(),
                        targets: vec![],
                        target_label: label,
                        allow_if_all_temp: false,
                    });
                }
            }
        }
    }

    fn inspect_db_deletion(&mut self, cmd: &str, args: &[&str], bodies: &[&str]) {
        let hit_label: Option<String> = match cmd {
            "sqlite3" | "duckdb" | "psql" | "mysql" | "mariadb" => {
                let combined = args.join(" ");
                (matches_re(&SQL_DELETE_RE, &combined)
                    || bodies.iter().any(|b| matches_re(&SQL_DELETE_RE, b)))
                .then(|| format!("{cmd} SQL delete"))
            }
            "redis-cli" => {
                let pos = positional_args(
                    args,
                    &[
                        "-h", "-p", "-s", "-a", "-u", "-n", "--user", "--pass", "-r", "-i",
                    ],
                );
                let combined = pos.join(" ");
                (matches_re(&REDIS_DELETE_RE, &combined)
                    || bodies.iter().any(|b| matches_re(&REDIS_DELETE_RE, b)))
                .then(|| "redis-cli delete".into())
            }
            "mongosh" | "mongo" => {
                let combined = args.join(" ");
                (matches_re(&MONGO_DELETE_RE, &combined)
                    || bodies.iter().any(|b| matches_re(&MONGO_DELETE_RE, b)))
                .then(|| format!("{cmd} delete"))
            }
            "defaults" => {
                let pos = positional_args(args, &[]);
                (pos.first().copied() == Some("delete")).then(|| "defaults delete".into())
            }
            "security" => {
                let pos = positional_args(args, &[]);
                pos.first().copied().and_then(|sub| {
                    matches!(
                        sub,
                        "delete-generic-password" | "delete-internet-password" | "delete-keychain"
                    )
                    .then(|| format!("security {sub}"))
                })
            }
            _ => None,
        };
        if let Some(label) = hit_label {
            self.push_deletion_signal(DeletionSignal {
                category: DeletionCategory::DbDelete,
                tool: cmd.into(),
                targets: vec![],
                target_label: label,
                allow_if_all_temp: false,
            });
        }
    }

    fn inspect_mv_trash(&mut self, args: &[&str], ctx: &Context) {
        let (mut paths, target) = parse_cp_mv(args);
        let dest = if let Some(t) = target {
            Some(t)
        } else if paths.len() >= 2 {
            paths.pop()
        } else {
            None
        };
        if let Some(d) = dest {
            if is_trash_or_null_dest(d, ctx) {
                self.push_deletion_signal(build_path_signal(
                    DeletionCategory::FsDelete,
                    "mv",
                    &paths,
                    ctx,
                    false,
                ));
            }
        }
    }

    fn inspect_cp_dev_null(&mut self, args: &[&str], ctx: &Context) {
        let (mut paths, target) = parse_cp_mv(args);
        let dest = if let Some(t) = target {
            Some(t)
        } else if paths.len() >= 2 {
            paths.pop()
        } else {
            None
        };
        if paths.contains(&"/dev/null") {
            let dst_slice: Vec<&str> = dest.into_iter().collect();
            self.push_deletion_signal(build_path_signal(
                DeletionCategory::FileTruncate,
                "cp",
                &dst_slice,
                ctx,
                false,
            ));
        }
    }

    fn inspect_dd_dev_null(&mut self, args: &[&str], ctx: &Context) {
        if !args
            .iter()
            .any(|a| matches!(*a, "if=/dev/null" | "if=/dev/zero"))
        {
            return;
        }
        let outputs: Vec<&str> = args
            .iter()
            .filter_map(|s| s.strip_prefix("of="))
            .filter(|s| !s.is_empty() && *s != "/dev/null")
            .collect();
        if !outputs.is_empty() {
            self.push_deletion_signal(build_path_signal(
                DeletionCategory::FileTruncate,
                "dd",
                &outputs,
                ctx,
                false,
            ));
        }
    }

    fn inspect_script_deletion(
        &mut self,
        cmd: &str,
        args: &[&str],
        ctx: &Context,
        bodies: &[&str],
        depth: u8,
    ) {
        let scripts = collect_inline_scripts(cmd, args, bodies);
        if cmd == "osascript" {
            if let Some(re) = OSASCRIPT_SHELL_RE.as_ref() {
                for script in &scripts {
                    for cap in re.captures_iter(script) {
                        if let Some(inner) = cap.get(1) {
                            let unescaped =
                                inner.as_str().replace("\\\"", "\"").replace("\\\\", "\\");
                            self.inspect_nested(&unescaped, ctx, depth);
                        }
                    }
                }
            }
        }
        let hit = scripts.iter().any(|s| match cmd {
            "python" | "python3" => matches_re(&PY_DELETE_RE, s) || matches_re(&SQL_DELETE_RE, s),
            "node" | "bun" | "deno" => matches_re(&JS_DELETE_RE, s),
            "perl" | "ruby" => matches_re(&PERL_RUBY_DELETE_RE, s),
            "osascript" => matches_re(&OSASCRIPT_DELETE_RE, s),
            _ => false,
        });
        if hit {
            self.push_deletion_signal(DeletionSignal {
                category: DeletionCategory::ScriptDelete,
                tool: cmd.into(),
                targets: vec![],
                target_label: format!("{cmd} inline script"),
                allow_if_all_temp: false,
            });
        }
    }
}
