use super::*;
use chain_home_command::ledger::now;

fn quota_store(f: &Sandbox) -> Value {
    serde_json::from_slice(&fs::read(f.0.join("state/quota.json")).unwrap()).unwrap()
}

#[test]
fn orca_syncs_codex_refreshes_limit_fallback_strips_pii_and_skips_backoff_on_unchanged() {
    let f = Sandbox::new();
    let time = now();
    let response = json!({"ok":true,"result":{
        "accounts":[{"email":"user@example.com","home":"/Users/example"}],
        "rateLimits":{
            "claude":{
                "status":"ok","updatedAt":(time - 10) * 1000,"organizationName":"secret-org",
                "claudeResetGrants":{"g":1},"rateLimitResetCredits":{"c":2},
                "session":{"usedPercent":25,"windowMinutes":300,"resetsAt":time + 9_000},
                "weekly":{"usedPercent":40,"windowMinutes":10080,"resetsAt":time + 300_000}
            },
            "codex":{
                "status":"ok","updatedAt":(time - 10) * 1000,"planType":"pro",
                "usageMetadata":{"internal":"hidden"},
                "session":{"usedPercent":20,"windowMinutes":300,"resetsAt":time + 7_200},
                "weekly":{"usedPercent":10,"windowMinutes":10080,"resetsAt":time + 300_000}
            }
        }
    }});
    fs::write(f.repo().join("response.json"), response.to_string()).unwrap();
    let binary = mock(
        &f,
        "orca-sync",
        "echo call >> orca-calls\ncat response.json",
        "echo call >> orca-calls\r\ntype response.json",
    );
    fs::create_dir_all(f.0.join("state")).unwrap();
    fs::write(
        f.0.join("state/quota.json"),
        json!({"pools":{
            "anthropic":{"source":"limit-fallback","updatedAt":time - 120,"remainingPercent":0.0,
                "weeklyRemaining":25.0,"resetsAt":time + 300_000,"cooldownUntil":time + 300_000},
            "openai":{"source":"codex-session","updatedAt":time - 5_000,"remainingPercent":50.0}
        }})
        .to_string(),
    )
    .unwrap();
    let run = || {
        json_output(
            f.command()
                .env_remove("CHAIN_HOME_DISABLE_ORCA_PROBE")
                .env("ORCA_CLI_COMMAND", &binary)
                .args(["quota", "--json"])
                .output()
                .unwrap(),
        )
    };
    let out = run();
    assert_eq!(out["anthropic"]["source"], "orca-claude");
    assert_eq!(out["anthropic"]["weeklyRemaining"], 60.0);
    assert_eq!(out["anthropic"]["inCooldown"], false);
    assert_eq!(out["openai"]["source"], "orca-codex");
    assert_eq!(out["openai"]["remainingPercent"], 80.0);
    let raw = fs::read_to_string(f.0.join("state/quota.json")).unwrap();
    for pii in [
        "user@example.com",
        "/Users/example",
        "secret-org",
        "claudeResetGrants",
        "rateLimitResetCredits",
        "usageMetadata",
        "planType",
    ] {
        assert!(!raw.contains(pii) && !out.to_string().contains(pii));
    }
    let mut store = quota_store(&f);
    store["pools"]["anthropic"] = json!({"source":"claude-stream","updatedAt":time,"remainingPercent":70.0,"resetsAt":time + 9_000});
    fs::write(f.0.join("state/quota.json"), store.to_string()).unwrap();
    run();
    let saved = quota_store(&f);
    assert!(saved.get("probeBackoffUntil").is_none());
    assert!(saved["probeCheckedAt"]["orca-claude"].as_i64().is_some());
    run();
    assert_eq!(
        fs::read_to_string(f.repo().join("orca-calls"))
            .unwrap()
            .lines()
            .count(),
        2
    );
}
