use crate::{
    config::ChainHomeConfig,
    contracts,
    dataset::{fuzz_parse_bytes, DatasetFormat},
    paths::{is_path_equal_or_inside, resolve_path, same_path, strip_path_prefix},
    policy::{resolve_capabilities, CapabilitySet, PolicyConfig},
    receipt::{self, ReceiptKind},
    shell_parser::inspect_shell_command,
    test_support::TempDir,
    ui::fuzz_parse_and_route,
};
use rand::{rngs::StdRng, Rng, SeedableRng};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

const KEY_LEN: usize = 32;
const DEFAULT_SEED: u64 = 0x5EED_3100_0000_0001;
const DEFAULT_CASES: usize = 256;

fn prop_config() -> (u64, usize) {
    let seed = std::env::var("CHAIN_HOME_PROP_SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_SEED);
    let cases = std::env::var("CHAIN_HOME_PROP_CASES")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(DEFAULT_CASES)
        .clamp(16, 4096);
    (seed, cases)
}

fn random_shell_fragment(rng: &mut StdRng) -> String {
    const TOKENS: &[&str] = &[
        "rm",
        "'rm'",
        "\"rm\"",
        "$'rm'",
        "$'\\x72\\x6d'",
        "$\"rm\"",
        "-rf",
        "--",
        "|",
        "&&",
        "||",
        ";",
        "$(",
        ")",
        "`",
        "\\",
        "\n",
        "\t",
        "env",
        "xargs",
        "git",
        "status",
        "foo/bar",
        "../x",
        "한글",
        "é",
    ];
    let len = rng.gen_range(1..=14);
    let mut out = String::new();
    for i in 0..len {
        if i > 0 && rng.gen_bool(0.75) {
            out.push(' ');
        }
        out.push_str(TOKENS[rng.gen_range(0..TOKENS.len())]);
    }
    out
}

#[test]
fn prop_shell_parser_never_panics_and_catches_quoted_rm() {
    let (seed, cases) = prop_config();
    let mut rng = StdRng::seed_from_u64(seed);
    let tmp = TempDir::new();
    let cfg = ChainHomeConfig::default();

    for case in 0..cases {
        let script = random_shell_fragment(&mut rng);
        let _ = inspect_shell_command(&script, &tmp.0, &cfg);
        if case % 8 == 0 {
            let mut raw = String::new();
            for _ in 0..rng.gen_range(0..48) {
                raw.push(char::from_u32(rng.gen_range(0x20..0x7f)).unwrap_or(' '));
            }
            let _ = inspect_shell_command(&raw, &tmp.0, &cfg);
        }
    }

    const RM_FORMS: &[&str] = &["rm", "'rm'", "\"rm\"", "$'rm'", "$'\\x72\\x6d'", "$\"rm\""];
    const PREFIXES: &[&str] = &["", "env ", "true && ", "echo ok | xargs "];
    const TARGETS: &[&str] = &["foo", "data/a", "dir_1", "sub/x.txt"];
    for case in 0..cases {
        let prefix = PREFIXES[rng.gen_range(0..PREFIXES.len())];
        let rm = RM_FORMS[rng.gen_range(0..RM_FORMS.len())];
        let target = TARGETS[rng.gen_range(0..TARGETS.len())];
        let script = format!("{prefix}{rm} -rf {target}");
        let res = inspect_shell_command(&script, &tmp.0, &cfg);
        assert!(
            !res.deletion_signals.is_empty() || !res.shell_recursive_delete_targets.is_empty(),
            "seed={seed} case={case} missed quoted rm deletion: {script:?}"
        );
    }
}

fn random_segment(rng: &mut StdRng) -> String {
    const SEGMENTS: &[&str] = &[
        "alpha",
        "ALPHA",
        "Beta",
        "cafe\u{301}",
        "café",
        ".",
        "..",
        "sub_1",
        "e\u{301}",
        "é",
    ];
    SEGMENTS[rng.gen_range(0..SEGMENTS.len())].to_owned()
}

#[test]
fn prop_paths_normalization_and_prefix_invariants() {
    let (seed, cases) = prop_config();
    let mut rng = StdRng::seed_from_u64(seed);
    let tmp = TempDir::new();
    let base = resolve_path(".", Some(&tmp.0));

    for case in 0..cases {
        let mut parent_rel = String::from("root");
        for _ in 0..rng.gen_range(1..=4) {
            parent_rel.push('/');
            parent_rel.push_str(&random_segment(&mut rng));
        }
        let child_rel = format!("{parent_rel}/{}", random_segment(&mut rng));
        let parent = resolve_path(&parent_rel, Some(&base));
        let child = resolve_path(&child_rel, Some(&base));
        assert!(
            is_path_equal_or_inside(&parent, &parent) && same_path(&parent, &parent),
            "seed={seed} case={case} reflexivity failed for {parent:?}"
        );
        assert_eq!(
            strip_path_prefix(&child, &parent).is_some(),
            is_path_equal_or_inside(&child, &parent),
            "seed={seed} case={case} prefix equivalence failed: child={child:?} parent={parent:?}"
        );
        assert_eq!(
            strip_path_prefix(&parent, &child).is_some(),
            is_path_equal_or_inside(&parent, &child),
            "seed={seed} case={case} reverse prefix equivalence failed"
        );
    }
}

fn random_cap(rng: &mut StdRng) -> CapabilitySet {
    const GATES: &[&str] = &["delete", "billing", "auth", "migrations", "close", "custom"];
    let mut require_human_gate = Vec::new();
    for &gate in GATES {
        if rng.gen_bool(0.45) {
            require_human_gate.push(gate.to_owned());
        }
    }
    CapabilitySet {
        fs_write: rng.gen_bool(0.5),
        network: rng.gen_bool(0.5),
        allow_loopback: rng.gen_bool(0.5),
        shell: rng.gen_bool(0.5),
        dataset_mutate: rng.gen_bool(0.5),
        max_deletions: rng.gen_range(0..=10),
        require_human_gate,
    }
}

#[test]
fn prop_policy_lattice_and_fail_closed_ceilings() {
    let (seed, cases) = prop_config();
    let mut rng = StdRng::seed_from_u64(seed);
    const TIERS: &[&str] = &["lite", "fast", "deep", "security"];

    for case in 0..cases {
        let a = random_cap(&mut rng);
        let b = random_cap(&mut rng);
        let ab = a.intersect(&b);
        let ba = b.intersect(&a);
        let aa = a.intersect(&a);
        assert_eq!(aa.fs_write, a.fs_write, "seed={seed} case={case}");
        assert_eq!(aa.network, a.network, "seed={seed} case={case}");
        assert_eq!(
            aa.allow_loopback, a.allow_loopback,
            "seed={seed} case={case}"
        );
        assert_eq!(aa.shell, a.shell, "seed={seed} case={case}");
        assert_eq!(
            aa.dataset_mutate, a.dataset_mutate,
            "seed={seed} case={case}"
        );
        assert_eq!(aa.max_deletions, a.max_deletions, "seed={seed} case={case}");
        let a_gates: BTreeSet<_> = a
            .require_human_gate
            .iter()
            .map(|g| g.to_ascii_lowercase())
            .collect();
        let b_gates: BTreeSet<_> = b
            .require_human_gate
            .iter()
            .map(|g| g.to_ascii_lowercase())
            .collect();
        let aa_gates: BTreeSet<_> = aa
            .require_human_gate
            .iter()
            .map(|g| g.to_ascii_lowercase())
            .collect();
        assert_eq!(aa_gates, a_gates, "seed={seed} case={case}");
        assert_eq!(ab.fs_write, ba.fs_write, "seed={seed} case={case}");
        assert_eq!(ab.network, ba.network, "seed={seed} case={case}");
        assert_eq!(
            ab.allow_loopback,
            a.allow_loopback && b.allow_loopback,
            "seed={seed} case={case}"
        );
        assert_eq!(
            ab.allow_loopback, ba.allow_loopback,
            "seed={seed} case={case}"
        );
        assert_eq!(ab.shell, ba.shell, "seed={seed} case={case}");
        assert_eq!(
            ab.dataset_mutate, ba.dataset_mutate,
            "seed={seed} case={case}"
        );
        assert_eq!(
            ab.max_deletions, ba.max_deletions,
            "seed={seed} case={case}"
        );
        assert!(ab.max_deletions <= a.max_deletions && ab.max_deletions <= b.max_deletions);
        let ab_gates: BTreeSet<_> = ab
            .require_human_gate
            .iter()
            .map(|g| g.to_ascii_lowercase())
            .collect();
        let ba_gates: BTreeSet<_> = ba
            .require_human_gate
            .iter()
            .map(|g| g.to_ascii_lowercase())
            .collect();
        assert_eq!(ab_gates, ba_gates, "seed={seed} case={case}");
        let union_gates: BTreeSet<_> = a_gates.union(&b_gates).cloned().collect();
        assert_eq!(ab_gates, union_gates, "seed={seed} case={case}");

        let mut policy = PolicyConfig::default();
        let tier = TIERS[rng.gen_range(0..TIERS.len())];
        policy.capabilities.insert(tier.into(), a);
        let ro = resolve_capabilities(&policy, Some(tier), "readonly", false);
        let ut = resolve_capabilities(&policy, Some(tier), "write", true);
        assert!(
            !ro.capabilities.fs_write
                && !ro.capabilities.dataset_mutate
                && ro.capabilities.max_deletions == 0
        );
        assert!(
            !ut.capabilities.fs_write
                && !ut.capabilities.dataset_mutate
                && ut.capabilities.max_deletions == 0
        );
    }
}

#[test]
fn prop_contracts_slot_caps_boost_floor_and_wake_stages() {
    let (seed, cases) = prop_config();
    let mut rng = StdRng::seed_from_u64(seed);

    for case in 0..cases {
        let gf = rng.gen_range(0..=20);
        let gl = rng.gen_range(0..=500);
        let rf = rng.gen_bool(0.5).then(|| rng.gen_range(0..=30));
        let rl = rng.gen_bool(0.5).then(|| rng.gen_range(0..=800));
        let (tf, tl) = contracts::tighten_deletion_guard_limits(gf, gl, rf, rl);
        assert!(tf <= gf && tl <= gl, "seed={seed} case={case}");

        let in_cooldown = rng.gen_bool(0.25);
        let stale = rng.gen_bool(0.25);
        let known = rng.gen_bool(0.8);
        let rem = rng.gen_range(0..=100u8);
        let base_max = rng.gen_range(0..=8usize);
        let cap = contracts::compute_pool_slot_cap(
            in_cooldown,
            stale,
            known,
            rem,
            rng.gen_range(0..=30),
            rng.gen_bool(0.3),
            rng.gen_bool(0.3),
            rng.gen_bool(0.3),
            base_max,
        );
        assert!(cap <= base_max, "seed={seed} case={case}");
        if in_cooldown {
            assert_eq!(cap, 0, "seed={seed} case={case}");
        }

        let hard = rng.gen_range(0..=contracts::MAX_BOOST_SLOTS);
        let boost_req = rng.gen_bool(0.8).then(|| rng.gen_range(0..=20));
        let bcap = contracts::compute_boosted_pool_slot_cap(
            cap,
            in_cooldown,
            stale,
            known,
            rem,
            boost_req,
            hard,
        );
        assert!(bcap <= cap.max(hard), "seed={seed} case={case}");
        if boost_req.is_some() && (in_cooldown || (known && !stale && rem <= 5)) {
            assert_eq!(bcap, 0, "seed={seed} case={case}");
        }

        let is_working = rng.gen_bool(0.7);
        let idle_exceeded = rng.gen_bool(0.7);
        let already_escalated = rng.gen_bool(0.2);
        let wake_count = rng.gen_range(0..=5);
        let max_wakes = rng.gen_range(1..=4);
        let stage = contracts::decide_wake_stage(
            is_working,
            idle_exceeded,
            in_cooldown,
            already_escalated,
            wake_count,
            max_wakes,
        );
        let expected = if !is_working || !idle_exceeded || already_escalated {
            contracts::WakeStage::None
        } else if in_cooldown {
            contracts::WakeStage::Cooldown
        } else if wake_count >= max_wakes {
            contracts::WakeStage::Escalate
        } else if wake_count == 0 {
            contracts::WakeStage::Nudge
        } else {
            contracts::WakeStage::Interrupt
        };
        assert_eq!(
            stage, expected,
            "seed={seed} case={case} wake stage mismatch"
        );

        let files = rng.gen_range(0..=10);
        let lines = rng.gen_range(0..=400);
        let ok = contracts::automerge_eligible(files, lines, 5, 200, true, false);
        if !ok {
            assert!(
                !contracts::automerge_eligible(files + 1, lines + 1, 5, 200, true, false),
                "seed={seed} case={case} automerge monotonicity violated"
            );
        }
    }
}

fn mutate_bytes(rng: &mut StdRng, seed_buf: &[u8]) -> Vec<u8> {
    let mut out = seed_buf.to_vec();
    let ops = rng.gen_range(1..=6);
    for _ in 0..ops {
        if out.is_empty() || rng.gen_bool(0.35) {
            out.push(rng.gen());
        } else {
            let idx = rng.gen_range(0..out.len());
            if rng.gen_bool(0.25) {
                out.remove(idx);
            } else {
                out[idx] ^= 1u8 << rng.gen_range(0..8);
            }
        }
    }
    if out.len() > 2048 {
        out.truncate(2048);
    }
    out
}

#[test]
fn prop_dataset_parsers_survive_mutated_text_zip_xlsx_xml() {
    let (seed, cases) = prop_config();
    let mut rng = StdRng::seed_from_u64(seed);
    let seeds: &[(DatasetFormat, &[u8])] = &[
        (DatasetFormat::Csv, b"a,b,c\n\"1,2\",3,4\n\"unclosed"),
        (DatasetFormat::Tsv, b"h1\th2\nv1\tv2\n\"x\ty\""),
        (
            DatasetFormat::Json,
            br#"[{"id":1,"v":"ok"},{"id":2,"v":null}]"#,
        ),
        (DatasetFormat::Jsonl, b"{\"a\":1}\n{\"a\":\"x\"}\n{bad"),
        (
            DatasetFormat::Xlsx,
            b"PK\x03\x04\x14\x00\x00\x00\x08\x00\x00\x00\x00\x00PK\x05\x06\x00\x00\x00\x00",
        ),
        (
            DatasetFormat::Xlsx,
            b"<si><t xml:space=\"preserve\">&lt;&#x41;&#99999999;&unknown;</t></si>",
        ),
    ];

    for case in 0..cases {
        let (fmt, base) = seeds[rng.gen_range(0..seeds.len())];
        let mutated = mutate_bytes(&mut rng, base);
        fuzz_parse_bytes(fmt, &mutated);
        if case % 4 == 0 {
            let len = rng.gen_range(0..=160);
            let random_buf: Vec<u8> = (0..len).map(|_| rng.gen()).collect();
            fuzz_parse_bytes(fmt, &random_buf);
        }
    }
}

fn shuffled_object(rng: &mut StdRng, entries: &[(&str, Value)]) -> Value {
    let mut idxs: Vec<usize> = (0..entries.len()).collect();
    for i in (1..idxs.len()).rev() {
        let j = rng.gen_range(0..=i);
        idxs.swap(i, j);
    }
    let mut map = Map::new();
    for i in idxs {
        map.insert(entries[i].0.to_owned(), entries[i].1.clone());
    }
    Value::Object(map)
}

#[test]
fn prop_http_header_fuzz_and_hmac_receipt_tamper_invariants() {
    let (seed, cases) = prop_config();
    let mut rng = StdRng::seed_from_u64(seed);
    let http_seeds: &[&[u8]] = &[
        b"GET /health HTTP/1.1\r\nHost: 127.0.0.1:7420\r\n\r\n",
        b"POST /api/boost HTTP/1.1\r\nHost: localhost:7420\r\nX-Chain-Home-Action: boost\r\n\r\n",
        b"GET /api/policy HTTP/1.1\r\nHost: [::1]:7420\r\nSec-Fetch-Site: same-origin\r\n\r\n",
    ];
    for case in 0..cases {
        let seed_buf = http_seeds[rng.gen_range(0..http_seeds.len())];
        let mutated = mutate_bytes(&mut rng, seed_buf);
        let _ = fuzz_parse_and_route(&mutated, rng.gen_bool(0.5));
        if case % 8 == 0 {
            let evil_origin = format!(
                "POST /api/boost HTTP/1.1\r\nHost: 127.0.0.1:7420\r\n\
                 X-Chain-Home-Action: boost\r\nOrigin: http://evil{case}.example\r\n\r\n"
            );
            assert!(
                fuzz_parse_and_route(evil_origin.as_bytes(), false).is_err(),
                "seed={seed} case={case} accepted evil origin over TCP"
            );
            assert!(
                fuzz_parse_and_route(evil_origin.as_bytes(), true).is_err(),
                "seed={seed} case={case} accepted evil origin over UDS"
            );
            let cross = "GET /api/policy HTTP/1.1\r\nHost: localhost:7420\r\n\
                         Sec-Fetch-Site: cross-site\r\n\r\n";
            assert!(fuzz_parse_and_route(cross.as_bytes(), false).is_err());
            assert!(fuzz_parse_and_route(cross.as_bytes(), true).is_err());
        }
    }

    let key = [0x5Au8; KEY_LEN];
    for case in 0..cases.min(64) {
        let entries = [
            ("alpha", Value::from(case as u64)),
            ("beta", Value::from(rng.gen::<bool>())),
            (
                "nested",
                shuffled_object(&mut rng, &[("z", Value::from(1)), ("a", Value::from("v"))]),
            ),
        ];
        let v1 = shuffled_object(&mut rng, &entries);
        let v2 = shuffled_object(&mut rng, &entries);
        assert_eq!(
            receipt::canonical_json_bytes(&v1).unwrap(),
            receipt::canonical_json_bytes(&v2).unwrap(),
            "seed={seed} case={case} canonical JSON differs by key order"
        );
        let signed =
            receipt::sign_receipt(ReceiptKind::MergeReceipt, v1, 1_700_000_000, &key).unwrap();
        assert!(receipt::verify_receipt_value(&signed, &key).valid);
        let mut bad_sig = signed.clone();
        let mut chars: Vec<char> = bad_sig.signature.chars().collect();
        let pos = rng.gen_range(0..chars.len());
        let nibble = u8::from_str_radix(&bad_sig.signature[pos..=pos], 16).unwrap();
        let flipped = nibble ^ (1u8 << rng.gen_range(0..4));
        chars[pos] = format!("{flipped:x}").chars().next().unwrap();
        bad_sig.signature = chars.into_iter().collect();
        assert!(
            !receipt::verify_receipt_value(&bad_sig, &key).valid,
            "seed={seed} case={case} tampered signature passed verification"
        );
        let mut bad_payload = signed;
        bad_payload.payload["alpha"] = Value::from(case as u64 + 1);
        assert!(
            !receipt::verify_receipt_value(&bad_payload, &key).valid,
            "seed={seed} case={case} tampered payload passed verification"
        );
    }
}
