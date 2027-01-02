use super::*;

fn base_input() -> PipelineEvalInput {
    PipelineEvalInput {
        implement_pool: "openai".into(),
        audit_pool: "agy-gemini".into(),
        excluded_pools: BTreeSet::new(),
        static_audit_passed: true,
        require_attestation: true,
        attestation_fresh: true,
        require_formal_verify: true,
        formal_verify_passed: true,
        required_human_gates: Vec::new(),
        approved_human_gates: BTreeSet::new(),
        consecutive_empty_rounds: 0,
        max_empty_rounds: 2,
        require_live_repro: false,
        unverified_findings: None,
    }
}

fn verified_evidence() -> PipelineEvidenceInput {
    PipelineEvidenceInput {
        impl_run_verified: true,
        audit_run_verified: true,
        ..Default::default()
    }
}

#[test]
fn enforces_cross_vendor_diversity_aliases_and_exclusions() {
    for (p1, p2) in [
        ("anthropic", "agy-3p"),
        ("agy-3p-alt", "claude-sonnet"),
        ("agy-gemini-pro", "gemini"),
        ("codex-fast", "openai"),
    ] {
        let mut same = base_input();
        same.implement_pool = p1.into();
        same.audit_pool = p2.into();
        assert_eq!(
            evaluate_pipeline_readiness_with_evidence(&same, &verified_evidence()).stage,
            PipelineStage::Halted
        );
    }
    let mut excl = base_input();
    excl.excluded_pools.insert("agy-gemini".into());
    excl.audit_pool = "google-pro".into();
    assert_eq!(
        evaluate_pipeline_readiness_with_evidence(&excl, &verified_evidence()).stage,
        PipelineStage::Halted
    );
}

#[test]
fn fails_closed_without_verified_ledger_audit_run() {
    let verdict = evaluate_pipeline_readiness(&base_input());
    assert_eq!(verdict.stage, PipelineStage::CrossVendorAudit);
    assert!(!verdict.ready);
    assert!(verdict
        .reasons
        .iter()
        .any(|r| r == "unverified_cross_vendor_audit: no matching ledger audit run found"));
}

#[test]
fn parses_porcelain_z_rename_records_without_slicing_old_path() {
    let data = b"R  src/new.rs\0src/auth/login.rs\0";
    let (paths, deleted) = evidence::parse_porcelain_z(data).unwrap();
    assert!(!deleted);
    assert_eq!(paths, vec!["src/new.rs", "src/auth/login.rs"]);

    let bad = b"M  src/\xffinvalid.rs\0";
    let err = evidence::parse_porcelain_z(bad).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn effective_model_family_classifies_multi_vendor_proxy_models() {
    assert_eq!(effective_model_family("agy-3p", "gpt-5.4"), "openai");
    assert_eq!(effective_model_family("agy-3p", "o3-mini"), "openai");
    assert_eq!(effective_model_family("agy-3p", "o4-mini"), "openai");
    assert_eq!(effective_model_family("agy-3p", "codex-mini"), "openai");
    assert_eq!(
        effective_model_family("agy-3p", "claude-sonnet-4-6"),
        "anthropic"
    );
    assert_eq!(effective_model_family("agy-3p", "mythos-1"), "anthropic");
    assert_eq!(effective_model_family("agy-3p", "gemini-3-pro"), "google");
    assert_eq!(effective_model_family("agy-3p", "neon-high"), "google");
    assert_eq!(effective_model_family("agy-3p", ""), "anthropic");
    assert_eq!(effective_model_family("openai", "gpt-5.4"), "openai");

    let mut same = base_input();
    same.implement_pool = "openai".into();
    same.audit_pool = "agy-3p".into();
    let mut ev = verified_evidence();
    ev.impl_model = Some("gpt-5.4".into());
    ev.audit_model = Some("gpt-5.4".into());
    assert_eq!(
        evaluate_pipeline_readiness_with_evidence(&same, &ev).stage,
        PipelineStage::Halted
    );

    ev.audit_model = Some("claude-sonnet-4-6".into());
    assert_eq!(
        evaluate_pipeline_readiness_with_evidence(&same, &ev).stage,
        PipelineStage::SignedMergeReady
    );
}

#[test]
fn enforces_empty_round_stop_and_human_gates() {
    let mut stalled = base_input();
    stalled.consecutive_empty_rounds = 2;
    assert_eq!(
        evaluate_pipeline_readiness_with_evidence(&stalled, &verified_evidence()).stage,
        PipelineStage::Halted
    );

    let mut gated = base_input();
    gated.required_human_gates = vec!["billing".into(), "delete".into()];
    let wait = evaluate_pipeline_readiness_with_evidence(&gated, &verified_evidence());
    assert_eq!(wait.stage, PipelineStage::HumanGateWait);
    assert_eq!(wait.missing_human_gates, vec!["billing", "delete"]);

    let mut unverified_ev = verified_evidence();
    unverified_ev
        .unverified_approved_gates
        .insert("billing".into());
    let unverified_wait = evaluate_pipeline_readiness_with_evidence(&gated, &unverified_ev);
    assert_eq!(unverified_wait.stage, PipelineStage::HumanGateWait);
    assert!(unverified_wait
        .reasons
        .iter()
        .any(|r| r == "human_gate_approval_unverified: run chain-home pipeline approve"));

    gated.approved_human_gates.insert("billing".into());
    gated.approved_human_gates.insert("delete".into());
    let ok = evaluate_pipeline_readiness_with_evidence(&gated, &verified_evidence());
    assert_eq!(ok.stage, PipelineStage::SignedMergeReady);
    assert!(ok.ready);
}

#[test]
fn rejects_option_injection_base_ref_and_unregistered_pool() {
    assert!(validate_base_ref("--output=/tmp/evil").is_err());
    assert!(validate_base_ref("main --exec=id").is_err());
    assert!(validate_base_ref("origin/main").is_ok());
    assert!(validate_registered_pool("unregistered-fake-pool").is_err());
    assert!(validate_registered_pool("openai").is_ok());
}

#[test]
fn blinded_plan_omits_builder_identity_and_forbids_self_review() {
    let cfg = ChainHomeConfig::default();
    let make_cand = |engine: &str, pool: &str| quota::TierCandidate {
        boosted: false,
        boost_bonus: 0.0,
        engine: engine.into(),
        pool: pool.into(),
        remaining_percent: Some(80.0),
        in_cooldown: false,
        pace_status: String::new(),
        pace_adjustment: 0.0,
    };
    let ranked = vec![
        make_cand("codex", "openai"),
        make_cand("codex-2", "openai"),
        make_cand("agy-deep", "agy-gemini"),
        make_cand("claude-opus", "anthropic"),
    ];
    let plan = build_blinded_plan_from_ranked(&cfg, "deep", &ranked, &BTreeSet::new()).unwrap();
    assert!(plan.blinded);
    assert!(plan.self_review_forbidden);
    assert!(plan.require_live_repro);
    assert_eq!(plan.max_review_rounds, 2);
    assert_eq!(plan.builders.len(), 2);
    assert_eq!(plan.reviewers.len(), 2);
    let b_fams: BTreeSet<&str> = plan.builders.iter().map(|b| b.family.as_str()).collect();
    for rev in &plan.reviewers {
        assert!(!b_fams.contains(rev.family.as_str()));
    }
    let ctx_json = serde_json::to_string(&plan.blinded_reviewer_context).unwrap();
    assert!(!ctx_json.contains("implementEngine"));
    assert!(!ctx_json.contains("implementModel"));
    assert!(!ctx_json.contains("codex"));
}

#[test]
fn require_live_repro_halts_on_unverified_findings() {
    let mut missing = base_input();
    missing.require_live_repro = true;
    missing.unverified_findings = None;
    let missing_v = evaluate_pipeline_readiness(&missing);
    assert_eq!(missing_v.stage, PipelineStage::Halted);
    assert!(missing_v
        .reasons
        .iter()
        .any(|r| r == "unverified_findings_count_required_for_live_repro"));

    let mut unverified = base_input();
    unverified.require_live_repro = true;
    unverified.unverified_findings = Some(2);
    let verdict = evaluate_pipeline_readiness(&unverified);
    assert_eq!(verdict.stage, PipelineStage::Halted);
    assert!(!verdict.ready);
    assert!(verdict
        .reasons
        .iter()
        .any(|r| r == "unverified_review_findings_without_live_repro"));

    unverified.unverified_findings = Some(0);
    let ok = evaluate_pipeline_readiness_with_evidence(&unverified, &verified_evidence());
    assert_eq!(ok.stage, PipelineStage::SignedMergeReady);
    assert!(ok.ready);
}
