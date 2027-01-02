use super::*;
use chain_home_command::testing::now;
fn quota_store(f: &Sandbox) -> Value {
    read_json(f.0.join("state/quota.json"))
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
    f.write("response.json", response.to_string());
    let binary = mock!(f, "orca-sync"; "echo call >> orca-calls\ncat response.json",
        "echo call >> orca-calls\r\ntype response.json");
    f.dir("state");
    files!(f.0.join("state/quota.json") => json!({"pools":{
            "anthropic":{"source":"limit-fallback","updatedAt":time - 120,"remainingPercent":0.0,
                "weeklyRemaining":25.0,"resetsAt":time + 300_000,"cooldownUntil":time + 300_000},
            "openai":{"source":"codex-session","updatedAt":time - 5_000,"remainingPercent":50.0}
        }})
        .to_string());
    let run = || f.orca(&binary).args(["quota", "--json"]).json(0);
    let out = run();
    fields!(out["anthropic"]; "source" => "orca-claude", "weeklyRemaining" => 60.0,
        "inCooldown" => false);
    fields!(out["openai"]; "source" => "orca-codex", "remainingPercent" => 80.0);
    let raw = read(f.0.join("state/quota.json"));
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
    write_file(f.0.join("state/quota.json"), store.to_string());
    run();
    let saved = quota_store(&f);
    assert!(saved.get("probeBackoffUntil").is_none());
    assert!(saved["probeCheckedAt"]["orca-claude"].as_i64().is_some());
    run();
    assert_eq!(read(f.repo().join("orca-calls")).lines().count(), 2);
}
