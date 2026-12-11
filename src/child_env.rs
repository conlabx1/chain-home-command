use std::{env, process::Command};

pub(crate) fn clean(command: &mut Command, unset: &[String]) {
    for (key, _) in env::vars_os() {
        let upper = key.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("ANTIGRAVITY_")
            || upper.starts_with("AGY_")
            || matches!(
                upper.as_str(),
                "CLAUDECODE"
                    | "CLAUDE_SESSION_ID"
                    | "CHAIN_HOME_CONVERSATION_ID"
                    | "CHAIN_HOME_RUN_ID"
                    | "CHAIN_HOME_LEAF_TOKEN"
                    | "PARENT_CONV_ID"
            )
        {
            command.env_remove(key);
        }
    }
    for key in unset {
        command.env_remove(key);
    }
}
