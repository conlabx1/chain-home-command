use super::*;
use crate::{
    paths::resolve_path,
    policy::{resolve_capabilities, CapabilitySet, PolicyConfig},
    runner::tx_flow::base_spec,
    test_support::TempDir,
};
use std::fs;

#[test]
fn fallback_and_escalation_restrict_credentials_network_and_deletions() {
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
    let mut base = base_spec(&work, None, &state, &home, caps.clone());
    base.deny_read_paths = deny;
    let codex_auth = resolve_path(".codex/auth.json", Some(&home));
    let claude_cred = resolve_path(".claude/.credentials.json", Some(&home));
    let gemini_dir = resolve_path(".gemini", Some(&home));
    assert!(!base.deny_read_paths.contains(&codex_auth));
    assert!(base.deny_read_paths.contains(&claude_cred));
    for (engine, pool, allowed) in [
        ("claude", "anthropic", 1),
        ("codex", "openai", 0),
        ("gemini", "google", 2),
    ] {
        let spec = sandbox_spec_for_attempt(&base, &caps, &home, &state, &work, engine, pool);
        for (i, path) in [&codex_auth, &claude_cred, &gemini_dir]
            .into_iter()
            .enumerate()
        {
            assert_eq!(
                spec.deny_read_paths.contains(path),
                i != allowed,
                "{engine}"
            );
        }
        assert_eq!(spec.ephemeral_codex_home, engine == "codex");
    }
    for (fast, deep) in [((true, 3), (false, 1)), ((false, 1), (true, 5))] {
        let mut cfg = PolicyConfig::default();
        for (name, (network, max_deletions)) in [("fast", fast), ("deep", deep)] {
            let mut c = CapabilitySet::worker_default();
            c.network = network;
            c.max_deletions = max_deletions;
            cfg.capabilities.insert(name.into(), c);
        }
        let mut caps = resolve_capabilities(&cfg, Some("fast"), "write", false);
        assert_eq!(caps.capabilities.network, fast.0);
        let mut limit = Some(caps.capabilities.max_deletions);
        escalate_capabilities(&cfg, &mut caps, &mut limit, "deep", "write", false);
        assert_eq!(caps.tier, "deep");
        assert!(!caps.capabilities.network);
        assert_eq!(caps.capabilities.max_deletions, 1);
        assert_eq!(limit, Some(1));
        let spec =
            sandbox_spec_for_attempt(&base, &caps, &home, &state, &work, "claude", "anthropic");
        assert!(!spec.capabilities.capabilities.network);
        let profile = crate::sandbox::render_seatbelt_profile(&spec).unwrap();
        assert!(profile.contains("(deny network-outbound)\n(deny network-inbound)\n"));
    }
}
