use super::*;
use crate::{
    paths::resolve_path,
    policy::{resolve_capabilities, CapabilitySet, PolicyConfig},
    sandbox::SandboxSpec,
    test_support::TempDir,
};
use std::fs;

#[test]
fn fallback_attempt_recomputes_sandbox_deny_read_paths_per_engine() {
    let tmp = TempDir::new();
    let (home, state, work) = (tmp.0.join("home"), tmp.0.join("state"), tmp.0.join("work"));
    for d in [&home, &state, &work] {
        fs::create_dir_all(d).unwrap();
    }
    let deny = crate::sandbox::default_deny_read_paths(
        &home,
        &state,
        &work,
        Some("codex"),
        Some("openai"),
    );
    let caps = resolve_capabilities(&PolicyConfig::default(), Some("fast"), "write", false);
    let base = SandboxSpec {
        workdir: work.clone(),
        allowed_paths: vec![],
        protected_paths: vec![],
        deny_write_paths: vec![state.clone()],
        deny_read_paths: deny,
        home_read_allows: vec![],
        allow_read_files: vec![],
        deny_ipc_dirs: vec![],
        deny_loopback: true,
        receipt_key_path: tmp.0.join("receipt.key"),
        capabilities: caps.clone(),
        temp_dir: None,
        ephemeral_codex_home: false,
        workspace_root: None,
        codex_staging_root: None,
    };
    let codex_auth = resolve_path(".codex/auth.json", Some(&home));
    let claude_cred = resolve_path(".claude/.credentials.json", Some(&home));
    let gemini_dir = resolve_path(".gemini", Some(&home));
    assert!(!base.deny_read_paths.contains(&codex_auth));
    assert!(base.deny_read_paths.contains(&claude_cred));
    let fc = sandbox_spec_for_attempt(&base, &caps, &home, &state, &work, "claude", "anthropic");
    assert!(fc.deny_read_paths.contains(&codex_auth) && !fc.deny_read_paths.contains(&claude_cred));
    assert!(fc.deny_read_paths.contains(&gemini_dir));
    assert!(!fc.ephemeral_codex_home);
    let fo = sandbox_spec_for_attempt(&base, &caps, &home, &state, &work, "codex", "openai");
    assert!(fo.ephemeral_codex_home);
    let fg = sandbox_spec_for_attempt(&base, &caps, &home, &state, &work, "gemini", "google");
    assert!(fg.deny_read_paths.contains(&codex_auth) && fg.deny_read_paths.contains(&claude_cred));
    assert!(!fg.deny_read_paths.contains(&gemini_dir));
    assert!(!fg.ephemeral_codex_home);
}

#[test]
fn escalation_fast_to_deep_drops_network_and_never_widens_capabilities() {
    let tmp = TempDir::new();
    let (home, state, work) = (tmp.0.join("home"), tmp.0.join("state"), tmp.0.join("work"));
    for d in [&home, &state, &work] {
        fs::create_dir_all(d).unwrap();
    }

    // 1. fast (network=true, max_deletions=3) -> deep (network=false, max_deletions=1)
    let mut strict_deep = PolicyConfig::default();
    strict_deep.capabilities.insert(
        "fast".into(),
        CapabilitySet {
            network: true,
            max_deletions: 3,
            ..CapabilitySet::worker_default()
        },
    );
    strict_deep.capabilities.insert(
        "deep".into(),
        CapabilitySet {
            network: false,
            max_deletions: 1,
            ..CapabilitySet::worker_default()
        },
    );
    let mut caps = resolve_capabilities(&strict_deep, Some("fast"), "write", false);
    assert!(caps.capabilities.network);
    let mut max_del_cap = Some(caps.capabilities.max_deletions);
    let base = SandboxSpec {
        workdir: work.clone(),
        allowed_paths: vec![],
        protected_paths: vec![],
        deny_write_paths: vec![state.clone()],
        deny_read_paths: vec![],
        home_read_allows: vec![],
        allow_read_files: vec![],
        deny_ipc_dirs: vec![],
        deny_loopback: true,
        receipt_key_path: tmp.0.join("receipt.key"),
        capabilities: caps.clone(),
        temp_dir: None,
        ephemeral_codex_home: false,
        workspace_root: None,
        codex_staging_root: None,
    };

    escalate_capabilities(
        &strict_deep,
        &mut caps,
        &mut max_del_cap,
        "deep",
        "write",
        false,
    );
    assert_eq!(caps.tier, "deep");
    assert!(!caps.capabilities.network);
    assert_eq!(caps.capabilities.max_deletions, 1);
    assert_eq!(max_del_cap, Some(1));

    let escalated_spec =
        sandbox_spec_for_attempt(&base, &caps, &home, &state, &work, "claude", "anthropic");
    assert!(!escalated_spec.capabilities.capabilities.network);
    let profile = crate::sandbox::render_seatbelt_profile(&escalated_spec).unwrap();
    assert!(profile.contains("(deny network-outbound)\n(deny network-inbound)\n"));

    // 2. fast (network=false, max_deletions=1) -> deep (network=true, max_deletions=5)
    //    must intersect with prior ceiling so privileges never widen.
    let mut wider_deep = PolicyConfig::default();
    wider_deep.capabilities.insert(
        "fast".into(),
        CapabilitySet {
            network: false,
            max_deletions: 1,
            ..CapabilitySet::worker_default()
        },
    );
    wider_deep.capabilities.insert(
        "deep".into(),
        CapabilitySet {
            network: true,
            max_deletions: 5,
            ..CapabilitySet::worker_default()
        },
    );
    let mut tight_caps = resolve_capabilities(&wider_deep, Some("fast"), "write", false);
    let mut tight_del_cap = Some(tight_caps.capabilities.max_deletions);
    escalate_capabilities(
        &wider_deep,
        &mut tight_caps,
        &mut tight_del_cap,
        "deep",
        "write",
        false,
    );
    assert!(!tight_caps.capabilities.network);
    assert_eq!(tight_caps.capabilities.max_deletions, 1);
    assert_eq!(tight_del_cap, Some(1));
}
