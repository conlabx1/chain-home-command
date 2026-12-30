use std::{env, process::Command};

pub(crate) const PROVIDER_KEYS: [&str; 5] = [
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "XAI_API_KEY",
];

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
            upper.starts_with("ANTIGRAVITY_")
                || upper.starts_with("AGY_")
                || matches!(
                    upper.as_str(),
                    "CLAUDECODE"
                        | "CLAUDE_SESSION_ID"
                        | "CHAIN_HOME_CONVERSATION_ID"
                        | "CHAIN_HOME_RUN_ID"
                        | "CHAIN_HOME_LEAF_TOKEN"
                        | "CHAIN_HOME_RECEIPT_KEY"
                        | "ANTHROPIC_AUTH_TOKEN"
                        | "CLAUDE_CODE_OAUTH_TOKEN"
                        | "PARENT_CONV_ID"
                )
                || (PROVIDER_KEYS.contains(&upper.as_str())
                    && !allowed_key_envs.iter().any(|name| {
                        key == *name || (cfg!(windows) && upper.eq_ignore_ascii_case(name))
                    }))
        })
        .collect();
    for key in remove {
        command.env_remove(key);
    }
    for key in unset {
        command.env_remove(key);
    }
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
}
