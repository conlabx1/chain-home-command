use super::*;
use crate::config::QuotaConfig;

#[test]
fn probe_flags_honor_config_and_env_overrides() {
    let default_cfg = QuotaConfig::default();
    assert_eq!(
        probe_flags_with(&default_cfg, |_| None),
        (false, false, false)
    );
    assert_eq!(
        probe_flags_with(&default_cfg, |k| {
            (k == "CHAIN_HOME_DISABLE_ORCA_QUOTA_PROBE").then(|| "1".into())
        }),
        (false, true, false)
    );
    assert_eq!(
        probe_flags_with(&default_cfg, |k| {
            (k == "CHAIN_HOME_DISABLE_CLAUDE_QUOTA_PROBE").then(|| "1".into())
        }),
        (true, true, false)
    );
    assert_eq!(
        probe_flags_with(&default_cfg, |k| {
            (k == "CHAIN_HOME_DISABLE_CODEX_QUOTA_PROBE").then(|| "1".into())
        }),
        (false, false, true)
    );
    assert_eq!(
        probe_flags_with(
            &QuotaConfig {
                disable_claude_probe: false,
                disable_orca_quota_probe: true,
                disable_codex_probe: false,
            },
            |_| None
        ),
        (false, true, false)
    );
    assert_eq!(
        probe_flags_with(
            &QuotaConfig {
                disable_claude_probe: true,
                disable_orca_quota_probe: false,
                disable_codex_probe: false,
            },
            |_| None
        ),
        (true, true, false)
    );
    assert_eq!(
        probe_flags_with(
            &QuotaConfig {
                disable_claude_probe: false,
                disable_orca_quota_probe: false,
                disable_codex_probe: true,
            },
            |_| None
        ),
        (false, false, true)
    );
}

#[test]
fn disable_claude_probe_hides_orca_claude_without_disk_writes_and_keeps_others() -> io::Result<()> {
    let state = TempDir::new();
    let homes_dir = TempDir::new();
    let codex_home = homes_dir.0.join("codex");
    let claude_home = homes_dir.0.join("claude");
    fs::create_dir_all(codex_home.join("sessions"))?;
    fs::create_dir_all(claude_home.join("projects/app"))?;

    let time = now();
    fs::write(
        codex_home.join("sessions/rollout-live.jsonl"),
        json!({
            "timestamp": time - 5,
            "payload": {"rate_limits": {"primary": {"used_percent": 20, "resets_at": time + 3600}}}
        })
        .to_string(),
    )?;
    fs::write(
        claude_home.join("projects/app/session.jsonl"),
        json!({
            "error": "rate_limit",
            "quotaLimits": {"status": "rejected", "resetsAt": time + 3600}
        })
        .to_string(),
    )?;

    let mut orca_anth = PoolCache::new("orca-claude", time - 10);
    orca_anth.remaining_percent = Some(77.0);
    orca_anth.resets_at = Some(time + 3600);

    let mut orca_mythos = PoolCache::new("orca-claude", time - 10);
    orca_mythos.remaining_percent = Some(88.0);
    orca_mythos.resets_at = Some(time + 3600);

    let mut agy = PoolCache::new("agy-usage", time - 10);
    agy.remaining_percent = Some(91.0);
    agy.resets_at = Some(time + 3600);

    QuotaStore::update(&state.0, |s| {
        s.pools.insert("anthropic".into(), orca_anth.clone());
        s.pools
            .insert("anthropic-mythos".into(), orca_mythos.clone());
        s.pools.insert("agy-gemini".into(), agy.clone());
        s.pools.insert("agy-3p".into(), agy.clone());
    })?;

    let engines = BTreeMap::new();
    let statuses = inspect_pools_with_flags(
        &state.0,
        &state.0,
        &engines,
        ProbeOptions {
            refresh: false,
            probe_orca: true,
            claude_disabled: true,
            orca_quota_disabled: true,
            codex_disabled: true,
            homes: (codex_home.clone(), claude_home.clone()),
        },
    )?;

    // In-memory orca-claude entries for anthropic/anthropic-mythos are stripped,
    // claude session rejections are skipped, while codex & agy remain active.
    assert_eq!(statuses["anthropic"].remaining_percent, None);
    assert_eq!(statuses["anthropic"].source, "");
    assert!(!statuses["anthropic"].in_cooldown);
    assert!(!statuses.contains_key("anthropic-mythos"));
    assert_eq!(statuses["openai"].source, "codex-session");
    assert_eq!(statuses["openai"].remaining_percent, Some(80.0));
    assert_eq!(statuses["agy-gemini"].source, "agy-usage");
    assert_eq!(statuses["agy-gemini"].remaining_percent, Some(91.0));
    assert_eq!(statuses["agy-3p"].source, "agy-usage");

    // Disk quota.json is NOT mutated by in-memory stripping and no orca backoff is written.
    let on_disk = QuotaStore::load(&state.0)?;
    assert_eq!(on_disk.pools["anthropic"], orca_anth);
    assert_eq!(on_disk.pools["anthropic-mythos"], orca_mythos);
    assert!(!on_disk.probe_backoff_until.contains_key("orca-claude"));

    // Manual overrides and active limit-fallback cooldowns survive claude_disabled.
    let mut manual = PoolCache::new("manual", time - 5);
    manual.remaining_percent = Some(42.0);
    let mut fallback = PoolCache::new("limit-fallback", time - 5);
    fallback.remaining_percent = Some(0.0);
    fallback.cooldown_until = Some(time + 1800);
    QuotaStore::update(&state.0, |s| {
        s.pools.insert("anthropic".into(), manual.clone());
        s.pools.insert("anthropic-mythos".into(), fallback.clone());
    })?;
    let preserved = inspect_pools_with_flags(
        &state.0,
        &state.0,
        &engines,
        ProbeOptions {
            refresh: false,
            probe_orca: true,
            claude_disabled: true,
            orca_quota_disabled: true,
            codex_disabled: true,
            homes: (codex_home.clone(), claude_home.clone()),
        },
    )?;
    assert_eq!(preserved["anthropic"].source, "manual");
    assert_eq!(preserved["anthropic"].remaining_percent, Some(42.0));
    assert_eq!(preserved["anthropic-mythos"].source, "limit-fallback");
    assert!(preserved["anthropic-mythos"].in_cooldown);

    // disable_orca_quota_probe alone (claude_disabled = false) suppresses orca probe
    // while still merging local claude and codex session readings.
    QuotaStore::update(&state.0, |s| {
        s.pools.remove("anthropic");
        s.pools.remove("anthropic-mythos");
    })?;
    let orca_only_off = inspect_pools_with_flags(
        &state.0,
        &state.0,
        &engines,
        ProbeOptions {
            refresh: false,
            probe_orca: true,
            claude_disabled: false,
            orca_quota_disabled: true,
            codex_disabled: true,
            homes: (codex_home, claude_home),
        },
    )?;
    assert_eq!(orca_only_off["anthropic"].source, "claude-session");
    assert!(orca_only_off["anthropic"].in_cooldown);
    assert_eq!(orca_only_off["openai"].source, "codex-session");
    assert!(!QuotaStore::load(&state.0)?
        .probe_backoff_until
        .contains_key("orca-claude"));
    Ok(())
}

#[test]
fn disable_claude_probe_strips_session_and_stream_and_caches_codex_readings() -> io::Result<()> {
    let state = TempDir::new();
    let homes_dir = TempDir::new();
    let codex_home = homes_dir.0.join("codex");
    let claude_home = homes_dir.0.join("claude");
    fs::create_dir_all(codex_home.join("sessions"))?;
    fs::create_dir_all(claude_home.join("projects/app"))?;

    let time = now();
    let codex_file = codex_home.join("sessions/rollout-cache.jsonl");
    fs::write(
        &codex_file,
        json!({
            "timestamp": time - 5,
            "payload": {"rate_limits": {"primary": {"used_percent": 30, "resets_at": time + 3600}}}
        })
        .to_string(),
    )?;
    fs::write(
        claude_home.join("projects/app/session.jsonl"),
        json!({
            "error": "rate_limit",
            "quotaLimits": {"status": "rejected", "resetsAt": time + 3600}
        })
        .to_string(),
    )?;

    let mut csess = PoolCache::new("claude-session", time - 10);
    csess.remaining_percent = Some(0.0);
    csess.cooldown_until = Some(time + 3600);
    let mut cstream = PoolCache::new("claude-stream", time - 10);
    cstream.remaining_percent = Some(55.0);
    cstream.resets_at = Some(time + 3600);
    QuotaStore::update(&state.0, |s| {
        s.pools.insert("anthropic".into(), csess);
        s.pools.insert("anthropic-mythos".into(), cstream);
    })?;

    let engines = BTreeMap::new();
    let first = inspect_pools_with_flags(
        &state.0,
        &state.0,
        &engines,
        ProbeOptions {
            refresh: false,
            probe_orca: false,
            claude_disabled: true,
            orca_quota_disabled: true,
            codex_disabled: true,
            homes: (codex_home.clone(), claude_home.clone()),
        },
    )?;
    assert_eq!(first["anthropic"].source, "");
    assert_eq!(first["anthropic"].remaining_percent, None);
    assert!(!first.contains_key("anthropic-mythos"));
    assert_eq!(first["openai"].remaining_percent, Some(70.0));

    // Delete codex rollout file on disk: cached Codex reading must be reused while !refresh.
    fs::remove_file(&codex_file)?;
    let second = inspect_pools_with_flags(
        &state.0,
        &state.0,
        &engines,
        ProbeOptions {
            refresh: false,
            probe_orca: false,
            claude_disabled: true,
            orca_quota_disabled: true,
            codex_disabled: true,
            homes: (codex_home.clone(), claude_home.clone()),
        },
    )?;
    assert_eq!(second["openai"].source, "codex-session");
    assert_eq!(second["openai"].remaining_percent, Some(70.0));

    // Switching back to claude_disabled=false within TTL still probes Claude sessions.
    QuotaStore::update(&state.0, |s| {
        s.pools.remove("anthropic");
        s.pools.remove("anthropic-mythos");
    })?;
    let third = inspect_pools_with_flags(
        &state.0,
        &state.0,
        &engines,
        ProbeOptions {
            refresh: false,
            probe_orca: false,
            claude_disabled: false,
            orca_quota_disabled: true,
            codex_disabled: true,
            homes: (codex_home, claude_home),
        },
    )?;
    assert_eq!(third["anthropic"].source, "claude-session");
    assert!(third["anthropic"].in_cooldown);
    assert_eq!(third["openai"].remaining_percent, Some(70.0));
    Ok(())
}

#[test]
fn session_readings_preserves_cached_codex_timestamp_when_populating_claude() -> io::Result<()> {
    let homes_dir = TempDir::new();
    let codex_home = homes_dir.0.join("codex");
    let claude_home = homes_dir.0.join("claude");
    fs::create_dir_all(codex_home.join("sessions"))?;
    fs::create_dir_all(claude_home.join("projects/app"))?;

    let time = now();
    fs::write(
        claude_home.join("projects/app/session.jsonl"),
        json!({
            "error": "rate_limit",
            "quotaLimits": {"status": "rejected", "resetsAt": time + 3600}
        })
        .to_string(),
    )?;

    let mut cached = PoolCache::new("codex-session", time - 10);
    cached.remaining_percent = Some(73.0);
    let old_instant = Instant::now()
        .checked_sub(Duration::from_secs(5))
        .expect("instant minus 5s");
    let homes = (codex_home, claude_home);
    let mut map = SessionCache::new();
    map.insert(homes.clone(), (old_instant, Some(cached.clone()), None));
    let cache = Mutex::new(map);

    let (codex, claude) = session_readings(&cache, homes.clone(), time, false);
    assert_eq!(codex, Some(cached));
    assert_eq!(claude.len(), 1);

    let entries = cache.lock().unwrap_or_else(|e| e.into_inner());
    let (new_instant, _, cached_claude) = entries.get(&homes).expect("entry present");
    assert_eq!(*new_instant, old_instant);
    assert!(cached_claude.is_some());
    Ok(())
}
