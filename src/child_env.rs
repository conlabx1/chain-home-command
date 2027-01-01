use std::{
    env,
    ffi::OsString,
    io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub(crate) const PROVIDER_KEYS: [&str; 5] = [
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "XAI_API_KEY",
];

pub(crate) const GIT_SCRUB_ENVS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_GRAFT_FILE",
    "GIT_REPLACE_REF_BASE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_PREFIX",
    "GIT_SHALLOW_FILE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_ATTR_SOURCE",
    "GIT_QUARANTINE_PATH",
    "GIT_EXEC_PATH",
    "GIT_SSH_COMMAND",
    "GIT_TEMPLATE_DIR",
    "GIT_TRACE",
    "GIT_TRACE_PACKET",
    "GIT_TRACE_PERFORMANCE",
    "GIT_TRACE_SETUP",
    "GIT_TRACE2",
    "GIT_TRACE2_EVENT",
    "GIT_TRACE2_PERF",
    "GIT_TRACE2_CONFIG_PARAMS",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_ASKPASS",
];

const ALWAYS_STRIP_EXACT: &[&str] = &[
    // Internal / orchestration isolation vars
    "TMUX",
    "STY",
    "NVIM",
    "VSCODE_IPC_HOOK_CLI",
    "KITTY_LISTEN_ON",
    "EMACS_SOCKET_NAME",
    "ITERM_SESSION_ID",
    "CLAUDECODE",
    "CLAUDE_SESSION_ID",
    "CHAIN_HOME_CONVERSATION_ID",
    "CHAIN_HOME_RUN_ID",
    "CHAIN_HOME_LEAF_TOKEN",
    "CHAIN_HOME_RECEIPT_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "PARENT_CONV_ID",
    // Dynamic linker & runtime injection vars
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "CDPATH",
    "IFS",
    "PROMPT_COMMAND",
    "PERL5OPT",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "RUBYOPT",
    "NODE_OPTIONS",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "MAVEN_OPTS",
    "GRADLE_OPTS",
];

const CREDENTIAL_PREFIXES: &[&str] = &[
    "AWS_", "AZURE_", "GCP_", "STRIPE_", "SLACK_", "LINEAR_", "NOTION_",
];

const CREDENTIAL_EXACT: &[&str] = &[
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GITLAB_TOKEN",
    "NPM_TOKEN",
    "NODE_AUTH_TOKEN",
    "PYPI_TOKEN",
    "TWINE_PASSWORD",
    "CARGO_REGISTRY_TOKEN",
    "DOCKER_PASSWORD",
    "DOCKER_HOST",
    "CONTAINER_HOST",
    "PODMAN_SOCK",
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "GPG_AGENT_INFO",
    "KUBECONFIG",
    "DATABASE_URL",
    "POSTGRES_PASSWORD",
    "REDIS_URL",
    "NETRC",
];

const CREDENTIAL_SUFFIXES: &[&str] = &[
    "_TOKEN",
    "_SECRET",
    "_API_KEY",
    "_ACCESS_KEY",
    "_PRIVATE_KEY",
    "_PASSWORD",
    "_PASSWD",
    "_CREDENTIAL",
    "_CREDENTIALS",
    "_AUTH",
];

pub(crate) fn scrub_git_env(cmd: &mut Command) {
    for var in GIT_SCRUB_ENVS {
        cmd.env_remove(var);
    }
}

pub(crate) fn scrub_git_env_preserving_index(cmd: &mut Command) {
    for var in GIT_SCRUB_ENVS {
        if *var != "GIT_INDEX_FILE" {
            cmd.env_remove(var);
        }
    }
}

fn is_always_stripped(upper: &str) -> bool {
    GIT_SCRUB_ENVS.contains(&upper)
        || upper.starts_with("ANTIGRAVITY_")
        || upper.starts_with("AGY_")
        || upper.starts_with("DYLD_")
        || ALWAYS_STRIP_EXACT.contains(&upper)
}

fn is_credential_env(upper: &str) -> bool {
    PROVIDER_KEYS.contains(&upper)
        || CREDENTIAL_EXACT.contains(&upper)
        || CREDENTIAL_PREFIXES.iter().any(|p| upper.starts_with(p))
        || CREDENTIAL_SUFFIXES.iter().any(|s| upper.ends_with(s))
}

pub(crate) fn clean_with_credentials(
    command: &mut Command,
    unset: &[String],
    allowed_key_envs: &[&str],
) {
    let keys = env::vars_os()
        .map(|(key, _)| key)
        .chain(command.get_envs().map(|(key, _)| key.to_owned()));
    let remove: Vec<_> = keys
        .filter(|key| {
            let upper = key.to_string_lossy().to_ascii_uppercase();
            if is_always_stripped(&upper) {
                return true;
            }
            if is_credential_env(&upper) {
                let allowed = allowed_key_envs.iter().any(|name| {
                    key == *name || (cfg!(windows) && upper.eq_ignore_ascii_case(name))
                });
                return !allowed;
            }
            false
        })
        .collect();
    for key in remove {
        command.env_remove(key);
    }
    for key in unset {
        command.env_remove(key);
    }
}

pub(crate) fn sanitize_path_env(cmd: &mut Command) {
    let mut override_path: Option<Option<OsString>> = None;
    for (key, value) in cmd.get_envs() {
        if key == "PATH" || (cfg!(windows) && key.eq_ignore_ascii_case("PATH")) {
            override_path = Some(value.map(std::ffi::OsStr::to_owned));
        }
    }
    let effective = match override_path {
        Some(Some(val)) => Some(val),
        Some(None) => None,
        None => env::var_os("PATH"),
    };
    let Some(raw) = effective else {
        return;
    };
    let cleaned: Vec<PathBuf> = env::split_paths(&raw)
        .filter(|p| !p.as_os_str().is_empty() && p.is_absolute())
        .collect();
    if cleaned.is_empty() {
        cmd.env_remove("PATH");
    } else if let Ok(joined) = env::join_paths(&cleaned) {
        cmd.env("PATH", joined);
    } else {
        cmd.env_remove("PATH");
    }
}

pub(crate) fn run_secret_cmd(argv: &[String], dir: &Path, unset: &[String]) -> io::Result<String> {
    let expand = |s: &String| {
        s.replace(
            "$USER",
            &env::var("USER")
                .or_else(|_| env::var("USERNAME"))
                .unwrap_or_default(),
        )
        .replace("$HOME", &crate::paths::home_dir().to_string_lossy())
    };
    let (cmd, args) = argv
        .split_first()
        .ok_or_else(|| io::Error::other("credential unavailable"))?;
    let mut command = Command::new(expand(cmd));
    clean_with_credentials(&mut command, unset, &[]);
    let output = command
        .args(args.iter().map(expand))
        .current_dir(dir)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| io::Error::other("credential command unavailable"))?;
    let secret = String::from_utf8(output.stdout)
        .ok()
        .filter(|s| output.status.success() && !s.trim().is_empty())
        .ok_or_else(|| io::Error::other("credential command failed"))?;
    Ok(secret.trim().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_environment_obeys_isolation_and_unset_precedence() {
        let mut cmd = Command::new("worker");
        let private = [
            "ANTIGRAVITY_SESSION",
            "AGY_STATE",
            "CLAUDECODE",
            "CLAUDE_SESSION_ID",
            "CHAIN_HOME_CONVERSATION_ID",
            "CHAIN_HOME_RUN_ID",
            "CHAIN_HOME_LEAF_TOKEN",
            "CHAIN_HOME_RECEIPT_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "PARENT_CONV_ID",
        ];
        for key in private
            .into_iter()
            .chain(PROVIDER_KEYS)
            .chain(["OTHER", "KEEP"])
        {
            cmd.env(key, "value");
        }
        clean_with_credentials(
            &mut cmd,
            &["OPENAI_API_KEY".into(), "OTHER".into()],
            &["OPENAI_API_KEY", "GEMINI_API_KEY", "CLAUDECODE"],
        );
        let present = |name: &str| {
            cmd.get_envs()
                .any(|(key, value)| key == name && value.is_some())
        };
        for name in private
            .into_iter()
            .chain(PROVIDER_KEYS)
            .chain(["OTHER", "KEEP"])
        {
            assert_eq!(
                present(name),
                matches!(name, "KEEP" | "GEMINI_API_KEY"),
                "{name}"
            );
        }
        clean_with_credentials(&mut cmd, &[], &[]);
        assert!(cmd
            .get_envs()
            .all(|(key, value)| value.is_none() || key == "KEEP"));
    }

    #[test]
    fn strips_secrets_runtime_injections_and_git_vars_while_respecting_allowlist() {
        let mut cmd = Command::new("worker");
        let always_blocked = [
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "GIT_DIR",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "BASH_ENV",
            "JAVA_TOOL_OPTIONS",
        ];
        let cred_vars = [
            "GITHUB_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "SSH_AUTH_SOCK",
            "DOCKER_HOST",
            "CONTAINER_HOST",
            "PODMAN_SOCK",
            "CUSTOM_API_KEY",
            "MY_SERVICE_PASSWORD",
            "DATABASE_URL",
            "STRIPE_SECRET_KEY",
        ];
        for key in always_blocked
            .into_iter()
            .chain(cred_vars)
            .chain(["SAFE_VAR"])
        {
            cmd.env(key, "val");
        }
        // Even if an always-stripped var is in allowed_key_envs, it MUST be removed;
        // credential vars in allowed_key_envs survive unless also in unset.
        clean_with_credentials(
            &mut cmd,
            &["CUSTOM_API_KEY".into()],
            &[
                "LD_PRELOAD",
                "GIT_DIR",
                "DYLD_INSERT_LIBRARIES",
                "NODE_OPTIONS",
                "GITHUB_TOKEN",
                "CUSTOM_API_KEY",
            ],
        );
        let present = |name: &str| {
            cmd.get_envs()
                .any(|(key, value)| key == name && value.is_some())
        };
        for name in always_blocked {
            assert!(!present(name), "must always strip {name}");
        }
        assert!(present("GITHUB_TOKEN"));
        assert!(!present("CUSTOM_API_KEY"));
        assert!(!present("AWS_SECRET_ACCESS_KEY"));
        assert!(!present("SSH_AUTH_SOCK"));
        assert!(!present("DOCKER_HOST"));
        assert!(!present("CONTAINER_HOST"));
        assert!(!present("PODMAN_SOCK"));
        assert!(!present("MY_SERVICE_PASSWORD"));
        assert!(!present("DATABASE_URL"));
        assert!(!present("STRIPE_SECRET_KEY"));
        assert!(present("SAFE_VAR"));
    }

    #[test]
    fn sanitize_path_env_strips_relative_and_empty_segments() {
        let mut cmd = Command::new("worker");
        #[cfg(unix)]
        let raw = ":/usr/bin::.:rel/bin:/bin:";
        #[cfg(windows)]
        let raw = r";C:\Windows\System32;;.;rel\bin;C:\Tools;";
        cmd.env("PATH", raw);
        sanitize_path_env(&mut cmd);
        let path_val = cmd
            .get_envs()
            .find(|(k, _)| *k == "PATH")
            .and_then(|(_, v)| v)
            .unwrap();
        let parts: Vec<PathBuf> = env::split_paths(path_val).collect();
        #[cfg(unix)]
        assert_eq!(
            parts,
            vec![PathBuf::from("/usr/bin"), PathBuf::from("/bin")]
        );
        #[cfg(windows)]
        assert_eq!(
            parts,
            vec![
                PathBuf::from(r"C:\Windows\System32"),
                PathBuf::from(r"C:\Tools")
            ]
        );

        let mut only_rel = Command::new("worker");
        #[cfg(unix)]
        only_rel.env("PATH", ".:./bin::");
        #[cfg(windows)]
        only_rel.env("PATH", r".;.\bin;;");
        sanitize_path_env(&mut only_rel);
        assert!(only_rel.get_envs().any(|(k, v)| k == "PATH" && v.is_none()));
    }

    #[test]
    fn scrub_git_env_strips_all_while_preserving_index_keeps_only_git_index_file() {
        let mut strict = Command::new("git");
        let mut preserve = Command::new("git");
        for var in GIT_SCRUB_ENVS {
            strict.env(var, "val");
            preserve.env(var, "val");
        }
        scrub_git_env(&mut strict);
        scrub_git_env_preserving_index(&mut preserve);

        let present = |cmd: &Command, name: &str| {
            cmd.get_envs()
                .any(|(key, value)| key == name && value.is_some())
        };
        for var in GIT_SCRUB_ENVS {
            assert!(!present(&strict, var), "strict must remove {var}");
            assert_eq!(
                present(&preserve, var),
                *var == "GIT_INDEX_FILE",
                "preserving_index mismatch for {var}"
            );
        }
        assert!(GIT_SCRUB_ENVS.contains(&"GIT_EXEC_PATH"));
        assert!(GIT_SCRUB_ENVS.contains(&"GIT_SSH_COMMAND"));
        assert!(GIT_SCRUB_ENVS.contains(&"GIT_TRACE2_CONFIG_PARAMS"));
        assert!(GIT_SCRUB_ENVS.contains(&"GIT_ASKPASS"));
    }
}
