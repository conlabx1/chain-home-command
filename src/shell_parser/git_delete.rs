use super::{
    deletions::{is_help_or_version, DeletionCategory, DeletionSignal},
    Context, Inspector,
};
use crate::paths::resolve_path;

fn git_checkout_destructive(
    options: &[&str],
    explicit_paths: Option<&[&str]>,
    short: &str,
    positional: &[&str],
    force: bool,
    git_ctx: &Context,
) -> bool {
    let path_file = options
        .iter()
        .any(|s| s.starts_with("--pathspec-from-file"));
    if explicit_paths.is_some() || force || path_file {
        return true;
    }
    let new_branch = short.contains(['b', 'B']) || options.contains(&"--orphan");
    if new_branch || positional.is_empty() {
        return false;
    }
    if positional.len() >= 2 {
        return true;
    }
    let target = positional[0];
    if matches!(target, "." | "..")
        || target.starts_with("./")
        || target.starts_with("../")
        || target.contains(['*', '?', '['])
    {
        return true;
    }
    resolve_path(target, Some(&git_ctx.cwd)).exists()
}

fn is_git_destructive(action: &str, args: &[&str], git_ctx: &Context) -> bool {
    if is_help_or_version(args) {
        return false;
    }
    let (options, explicit_paths) = match args.iter().position(|s| *s == "--") {
        Some(i) => (&args[..i], Some(&args[i + 1..])),
        None => (args, None),
    };
    let mut short = String::new();
    let mut positional = Vec::new();
    let valued = match action {
        "checkout" => "bB",
        "restore" => "s",
        "clean" => "e",
        "tag" => "muF",
        _ => "",
    };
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
            for (idx, flag) in flags.char_indices() {
                short.push(flag);
                if valued.contains(flag) {
                    if idx + flag.len_utf8() == flags.len() {
                        iter.next();
                    }
                    break;
                }
            }
        } else {
            positional.push(arg);
        }
    }
    let force = short.contains('f') || options.contains(&"--force");
    let dry_run = short.contains('n') || options.contains(&"--dry-run");
    let staged = short.contains('S') || options.contains(&"--staged");
    let worktree = short.contains('W') || options.contains(&"--worktree");
    match action {
        "rm" => !dry_run,
        "clean" => force && !dry_run,
        "reset" => options.contains(&"--hard"),
        "checkout" => {
            git_checkout_destructive(options, explicit_paths, &short, &positional, force, git_ctx)
        }
        "restore" => !staged || worktree,
        "switch" => force || options.contains(&"--discard-changes"),
        "stash" => matches!(positional.first().copied(), Some("drop" | "clear")),
        "branch" => {
            short.contains('D') || ((short.contains('d') || options.contains(&"--delete")) && force)
        }
        "push" => {
            force
                || short.contains('d')
                || options.iter().any(|o| {
                    matches!(
                        *o,
                        "--delete" | "--force-with-lease" | "--force-if-includes" | "--mirror"
                    ) || o.starts_with("--force-with-lease=")
                })
                || positional
                    .iter()
                    .any(|r| (r.starts_with(':') || r.starts_with('+')) && r.len() > 1)
        }
        "worktree" => positional.first().copied() == Some("remove"),
        "tag" => short.contains('d') || options.contains(&"--delete"),
        "filter-repo" | "filter-branch" => true,
        "update-ref" => short.contains('d'),
        "reflog" => positional.first().copied() == Some("expire"),
        "gc" => {
            options.contains(&"--prune=now")
                || options
                    .windows(2)
                    .any(|w| w[0] == "--prune" && w[1] == "now")
        }
        _ => false,
    }
}

fn extract_shell_alias_cmd(pair: &str) -> Option<&str> {
    let (key, val) = pair.split_once('=')?;
    if key.len() > 6
        && key
            .get(..6)
            .is_some_and(|p| p.eq_ignore_ascii_case("alias."))
    {
        let cmd = val.trim_start().strip_prefix('!')?.trim();
        if !cmd.is_empty() {
            return Some(cmd);
        }
    }
    None
}

impl Inspector<'_> {
    pub(super) fn inspect_git_deletion(&mut self, args: &[&str], ctx: &Context, depth: u8) {
        let mut git_ctx = ctx.clone();
        let mut work_tree = None;
        let mut shell_aliases: Vec<&str> = Vec::new();
        let mut iter = args.iter();
        let action = loop {
            match iter.next().copied() {
                Some("-C") => {
                    if let Some(path) = iter.next() {
                        git_ctx.cwd = resolve_path(path, Some(&git_ctx.cwd));
                    }
                }
                Some("--work-tree") => work_tree = iter.next().copied(),
                Some("-c") => {
                    if let Some(pair) = iter.next().copied() {
                        if let Some(cmd) = extract_shell_alias_cmd(pair) {
                            shell_aliases.push(cmd);
                        }
                    }
                }
                Some("--git-dir" | "--namespace" | "--config-env") => {
                    iter.next();
                }
                Some(s) if s.starts_with("-C") && s.len() > 2 => {
                    git_ctx.cwd = resolve_path(&s[2..], Some(&git_ctx.cwd));
                }
                Some(s) if s.starts_with("-c") && s.len() > 2 => {
                    if let Some(cmd) = extract_shell_alias_cmd(&s[2..]) {
                        shell_aliases.push(cmd);
                    }
                }
                Some(s) if s.starts_with("--work-tree=") => {
                    work_tree = s.strip_prefix("--work-tree=");
                }
                Some(s) if s.starts_with('-') => (),
                Some(s) => break Some(s),
                None => break None,
            }
        };
        if let Some(path) = work_tree {
            git_ctx.cwd = resolve_path(path, Some(&git_ctx.cwd));
        }
        for shell_cmd in shell_aliases {
            self.inspect_nested(shell_cmd, &git_ctx, depth);
        }
        let Some(action) = action else {
            return;
        };
        let rest = iter.as_slice();
        if is_git_destructive(action, rest, &git_ctx) {
            let label = format!("git {action}");
            self.push_deletion_signal(DeletionSignal {
                category: DeletionCategory::GitDestructive,
                tool: label.clone(),
                targets: vec![],
                target_label: label,
                allow_if_all_temp: false,
            });
        }
    }
}
