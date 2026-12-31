//! Integration tests: the happy path and every kill.
//!
//! A forged or altered certificate must be refused. The kills are exercised
//! by mutating a valid certificate and (where the integrity digest would
//! otherwise catch it first) re-sealing it, so the semantic check is reached.

use determinism_cert::cert;
use determinism_cert::envelope;
use determinism_cert::json::Json;
use life_replay_cert::{issue, parse, seal, verify};

fn valid() -> Json {
    issue().expect("the pinned record issues")
}

/// Replace one field of a JSON object, returning a new object.
fn replace(obj: &Json, key: &str, value: Json) -> Json {
    match obj {
        Json::Obj(fields) => Json::Obj(
            fields
                .iter()
                .map(|(k, v)| {
                    if k == key {
                        (k.clone(), value.clone())
                    } else {
                        (k.clone(), v.clone())
                    }
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Read the whole_life_chain arm out of a certificate.
fn arm(doc: &Json) -> Json {
    doc.get("arms")
        .unwrap()
        .get("whole_life_chain")
        .unwrap()
        .clone()
}

/// Put a modified arm back into a certificate.
fn with_arm(doc: &Json, new_arm: Json) -> Json {
    let arms = doc.get("arms").unwrap();
    replace(doc, "arms", replace(arms, "whole_life_chain", new_arm))
}

#[test]
fn happy_path_is_bit_identical() {
    let report = verify(&valid());
    assert!(report.accepted(), "{}", report.detail());
    assert_eq!(
        report.claim_class().map(|c| c.as_str()),
        Some("bit-identical")
    );
    let d = report.derivation().unwrap();
    assert_eq!(d.receipts_gpu_certified, 20);
    assert!(!d.eval_gpu_certified);
    assert_eq!(d.arm.divergent.numerator(), 0);
    assert_eq!(d.arm.divergent.denominator(), 100);
    assert_eq!(d.arm.distinct, 1);
    assert_eq!(d.arm.records, 101);
}

#[test]
fn summary_keeps_every_denominator() {
    let report = verify(&valid());
    let s = report.summary();
    assert!(s.contains("0 divergent of 100 launches"), "{s}");
    assert!(s.contains("20 of 20"), "{s}");
    assert!(s.contains("CPU-only"), "{s}");
}

#[test]
fn cpu_rederivation_matches_the_pinned_golden() {
    let cpu = life_replay_cert::derive::derive_cpu_life().unwrap();
    assert_eq!(cpu.root_hex, life_replay_cert::golden::CHAIN_ROOT_HEX);
    assert_eq!(cpu.chain_sha_hex, life_replay_cert::golden::CHAIN_SHA_HEX);
    assert_eq!(cpu.chain_bytes.len(), 2445);
    assert_eq!(cpu.receipts, 20);
    assert!(cpu.receipt_row_lens.iter().all(|&n| n == 80));
    assert!(cpu.receipt_head_lens.iter().all(|&n| n == 32));
    assert_eq!(cpu.baseline_reward, -142);
    assert_eq!(cpu.trained_reward, 230);
    assert_eq!(cpu.concepts, 19);
    assert_eq!(cpu.steps, 1280);
}

#[test]
fn wrong_schema_is_refused() {
    let doc = replace(&valid(), "schema", Json::Str("not-the-schema".into()));
    let report = verify(&doc);
    assert!(!report.accepted());
}

#[test]
fn missing_integrity_is_refused() {
    let doc = valid();
    let stripped = match &doc {
        Json::Obj(fields) => Json::Obj(
            fields
                .iter()
                .filter(|(k, _)| k != "integrity")
                .cloned()
                .collect(),
        ),
        other => other.clone(),
    };
    let report = verify(&stripped);
    assert!(!report.accepted());
}

#[test]
fn tampered_without_reseal_is_refused() {
    // Change the device name but do not re-seal: the integrity digest catches it.
    let doc = valid();
    let device = doc.get("device").unwrap();
    let doc = replace(
        &doc,
        "device",
        replace(device, "name", Json::Str("Some Other GPU".into())),
    );
    let report = verify(&doc);
    assert!(!report.accepted());
}

#[test]
fn forged_chain_root_is_refused() {
    let doc = valid();
    let a = arm(&doc);
    let a = replace(&a, "chain_root", Json::Str("0".repeat(64)));
    let doc = seal(&with_arm(&doc, a));
    let report = verify(&doc);
    assert!(!report.accepted(), "a forged root must be refused");
}

#[test]
fn forged_chain_len_is_refused() {
    let doc = valid();
    let a = arm(&doc);
    let a = replace(&a, "chain_len", Json::Int(9999));
    let doc = seal(&with_arm(&doc, a));
    assert!(!verify(&doc).accepted());
}

#[test]
fn forged_receipt_count_is_refused() {
    let doc = valid();
    let a = arm(&doc);
    let a = replace(&a, "receipts", Json::Int(21));
    let doc = seal(&with_arm(&doc, a));
    assert!(!verify(&doc).accepted());
}

#[test]
fn eval_overclaim_is_refused() {
    // Claim the frozen eval was GPU-certified: the scope check must refuse.
    let doc = valid();
    let cpu_only = doc.get("cpu_only").unwrap();
    let doc = replace(
        &doc,
        "cpu_only",
        replace(cpu_only, "eval_gpu_certified", Json::Bool(true)),
    );
    let doc = seal(&doc);
    let report = verify(&doc);
    assert!(!report.accepted(), "an eval over-claim must be refused");
}

#[test]
fn forged_verdict_class_is_refused() {
    let doc = valid();
    let v = doc.get("verdict").unwrap();
    let doc = replace(
        &doc,
        "verdict",
        replace(v, "claim_class", Json::Str("bounded-agreement".into())),
    );
    let doc = seal(&doc);
    assert!(!verify(&doc).accepted());
}

#[test]
fn forged_claim_scope_is_refused() {
    let doc = valid();
    let c = doc.get("claim").unwrap();
    let doc = replace(
        &doc,
        "claim",
        replace(c, "scope", Json::Str("everything-gpu".into())),
    );
    let doc = seal(&doc);
    assert!(!verify(&doc).accepted());
}

#[test]
fn divergent_launch_is_refused() {
    // Re-issue the arm envelope with one launch carrying a different digest.
    // determinism-cert then re-derives FAIL (two distinct chain images), and
    // the certificate must refuse the bit-identical claim.
    let doc = valid();
    let a = arm(&doc);
    let env = a.get("envelope").unwrap();
    let (statement, _) = envelope::open_envelope(env).unwrap();
    let pred = statement.get("predicate").unwrap().clone();
    let devices = pred.get("devices").unwrap().as_array().unwrap().to_vec();
    let mut forged_devices = devices.clone();
    forged_devices[5] = replace(&devices[5], "output_sha256", Json::Str("ab".repeat(32)));
    let forged_pred = replace(&pred, "devices", Json::Arr(forged_devices));
    let (forged_env, _) = cert::issue(&forged_pred).expect("re-issue the forged arm");
    let a = replace(&a, "envelope", forged_env);
    let doc = seal(&with_arm(&doc, a));
    let report = verify(&doc);
    assert!(!report.accepted(), "a divergent launch must be refused");
}

#[test]
fn parse_round_trips_the_canonical_document() {
    let doc = valid();
    let text = doc.canonical();
    let back = parse(&text).unwrap();
    assert!(verify(&back).accepted());
}
