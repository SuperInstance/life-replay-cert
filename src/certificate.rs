//! The certificate: how it is built, how it is sealed, how it is verified.
//!
//! A certificate is one JSON document with these parts:
//!
//! - the **arm**: one `determinism-cert/2` envelope carrying one device
//!   record per GPU launch observation plus a record for the independent
//!   CPU re-derivation of the life;
//! - the **scope**: the CPU-only quantities (the frozen eval) that a chain
//!   match does NOT GPU-certify, carried explicitly so an over-claim is a
//!   refusal rather than a silence;
//! - the **verdict**: what the certificate claims, which the verifier
//!   re-derives and compares rather than believes;
//! - the **integrity digest**: a SHA-256 over the canonical bytes of
//!   everything else.
//!
//! The verification order is deliberate. The integrity digest is checked
//! first, so an altered document is refused before any of its contents are
//! believed. Then the CPU re-derivation must reproduce the recorded life
//! (the anchor). Then the pinned GPU chain must equal the CPU chain byte for
//! byte. Then the arm is re-derived by `determinism-cert`. Then the claim
//! class is derived from the records themselves. Only then is the stored
//! verdict compared with the re-derived one.

use crate::derive::{derive_cpu_life, CpuLife};
use crate::golden;
use crate::verdict::{ArmDerivation, ClaimClass, Derivation, Rate};

use determinism_cert::base64;
use determinism_cert::cert;
use determinism_cert::envelope;
use determinism_cert::json::{parse_json, Json};

use honest_core::{Cert, Refusal, Verdict};

/// The schema tag of this certificate document.
pub const SCHEMA: &str = "life-replay-cert/1";

const PLATFORM_GPU: &str = "cuda-sm_89";
const PLATFORM_CPU: &str = "cpu-rust";

const INTEGRITY_DOMAIN: &[u8] = b"life-replay-cert/1";

const ARM_CHAIN: &str = "whole_life_chain";
const ORACLE_CPU: &str = "cpu-life-oracle";
const SCOPE: &str = "whole-life-training-receipts";

const OBSERVATION_RULE: &str = "the upstream run compared every launch against launch 1 and \
against the CPU crate image; a divergent count of zero therefore means every launch emitted \
the launch-1 chain bytes, and the per-launch observations carried here are those bytes' digest";

const PROVENANCE_NOTES: &str = "measured on one NVIDIA GeForce RTX 4050 Laptop GPU by the \
dianoia-gpu-kernel and whole-life-gpu-replay lanes under their frozen pre-registrations; the \
life is re-derived here on the CPU through the published first-life crate; the kernel is one \
block, one thread, integer only, and makes no throughput claim";

const CPU_ONLY_NOTE: &str = "the frozen eval reward sums and the concept-referential tally are \
part of the first-life record but are not receipts on the chain; a chain match does not \
GPU-certify them, and this certificate does not claim it does";

/// A refusal, with the reason and optionally the bound that decided it.
struct RefusalInfo {
    why: Refusal,
    detail: String,
    cert: Option<Cert>,
}

fn refuse(why: Refusal, detail: impl Into<String>) -> RefusalInfo {
    RefusalInfo {
        why,
        detail: detail.into(),
        cert: None,
    }
}

/// The outcome of verifying a certificate.
#[derive(Clone, Debug)]
pub struct Report {
    verdict: Verdict,
    derivation: Option<Derivation>,
    detail: String,
}

impl Report {
    /// The verdict, in the family's closed vocabulary.
    pub fn verdict(&self) -> Verdict {
        self.verdict
    }

    /// Whether the certificate verified.
    pub fn accepted(&self) -> bool {
        self.verdict.accepted()
    }

    /// One line saying why, in either direction.
    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// What the verifier re-derived, when it got that far.
    pub fn derivation(&self) -> Option<&Derivation> {
        self.derivation.as_ref()
    }

    /// The re-derived claim class, when the certificate verified.
    pub fn claim_class(&self) -> Option<ClaimClass> {
        self.derivation.as_ref().map(|d| d.claim_class)
    }

    /// The re-derived verdict, line by line, with every rate beside its
    /// denominator.
    pub fn summary(&self) -> String {
        match &self.derivation {
            Some(d) => summarise(d),
            None => format!("refused: {}", self.detail),
        }
    }
}

fn summarise(d: &Derivation) -> String {
    let mut out = format!("device: {}\n", d.device);
    out.push_str(&format!(
        "{}: {} - {} divergent of {} launches; {} distinct chain image(s) of {} records\n",
        d.arm.arm,
        d.arm.class,
        d.arm.divergent.numerator(),
        d.arm.divergent.denominator(),
        d.arm.distinct,
        d.arm.records
    ));
    out.push_str(&format!(
        "claim class: {}; receipts GPU-certified: {} of {}\n",
        d.claim_class,
        d.receipts_gpu_certified,
        golden::RECEIPTS
    ));
    out.push_str(&format!(
        "eval GPU-certified: {} (the frozen eval stays CPU-only)\n",
        d.eval_gpu_certified
    ));
    for note in &d.notes {
        out.push_str(&format!("note: {note}\n"));
    }
    out
}

// ---------------------------------------------------------------- building

fn observation(id: &str, platform: &str, sha: &str, bytes: Option<&[u8]>) -> Json {
    Json::Obj(vec![
        ("id".into(), Json::Str(id.to_string())),
        ("platform".into(), Json::Str(platform.to_string())),
        ("output_sha256".into(), Json::Str(sha.to_string())),
        (
            "values_b64".into(),
            match bytes {
                Some(b) => Json::Str(base64::encode(b)),
                None => Json::Null,
            },
        ),
    ])
}

fn claim_json(class: &str, bound: Option<&str>) -> Json {
    Json::Obj(vec![
        ("class".into(), Json::Str(class.to_string())),
        (
            "bound".into(),
            match bound {
                Some(t) => Json::Str(t.to_string()),
                None => Json::Null,
            },
        ),
    ])
}

fn chain_devices(cpu: &CpuLife) -> Vec<Json> {
    let mut devices = Vec::with_capacity(golden::LAUNCHES + 1);
    for index in 0..golden::LAUNCHES {
        // Launch 1 carries the pinned GPU chain bytes; every later launch
        // carries the same digest (the upstream run compared each to it).
        let bytes = if index == 0 {
            Some(golden::GPU_CHAIN)
        } else {
            None
        };
        devices.push(observation(
            &format!("life-gpu-obs-{index:03}"),
            PLATFORM_GPU,
            golden::CHAIN_SHA_HEX,
            bytes,
        ));
    }
    devices.push(observation(
        ORACLE_CPU,
        PLATFORM_CPU,
        &cpu.chain_sha_hex,
        Some(&cpu.chain_bytes),
    ));
    devices
}

fn chain_arm(cpu: &CpuLife) -> Result<Json, String> {
    let body = Json::Obj(vec![
        ("claim".into(), claim_json("bitwise", None)),
        (
            "artefact".into(),
            Json::Obj(vec![
                ("name".into(), Json::Str("first-life-bandit-chain".into())),
                ("dtype".into(), Json::Str("bytes".into())),
                ("count".into(), Json::Int(golden::CHAIN_LEN as i128)),
                ("by_construction".into(), Json::Bool(false)),
            ]),
        ),
        ("fixture_kind".into(), Json::Str("measured".into())),
        ("devices".into(), Json::Arr(chain_devices(cpu))),
    ]);
    let (issued, _) = cert::issue(&body)?;
    Ok(Json::Obj(vec![
        ("envelope".into(), issued),
        (
            "class".into(),
            Json::Str(ClaimClass::BitIdentical.as_str().to_string()),
        ),
        ("launches".into(), Json::Int(golden::LAUNCHES as i128)),
        ("divergent_launches".into(), Json::Int(0)),
        ("divergence_checked".into(), Json::Bool(true)),
        (
            "chain_root".into(),
            Json::Str(golden::CHAIN_ROOT_HEX.to_string()),
        ),
        (
            "chain_sha256".into(),
            Json::Str(golden::CHAIN_SHA_HEX.to_string()),
        ),
        ("chain_len".into(), Json::Int(golden::CHAIN_LEN as i128)),
        ("receipts".into(), Json::Int(golden::RECEIPTS as i128)),
        (
            "receipt_row_len".into(),
            Json::Int(golden::RECEIPT_ROW_LEN as i128),
        ),
        (
            "receipt_head_len".into(),
            Json::Int(golden::RECEIPT_HEAD_LEN as i128),
        ),
        (
            "observation_rule".into(),
            Json::Str(OBSERVATION_RULE.to_string()),
        ),
    ]))
}

fn verdict_json(
    claim_class: ClaimClass,
    receipts: i128,
    launches: i128,
    divergent: i128,
    eval_gpu: bool,
) -> Json {
    Json::Obj(vec![
        (
            "claim_class".into(),
            Json::Str(claim_class.as_str().to_string()),
        ),
        ("receipts_gpu_certified".into(), Json::Int(receipts)),
        ("launches".into(), Json::Int(launches)),
        ("divergent_launches".into(), Json::Int(divergent)),
        ("eval_gpu_certified".into(), Json::Bool(eval_gpu)),
    ])
}

fn build(cpu: &CpuLife) -> Result<Json, String> {
    let arms = Json::Obj(vec![(ARM_CHAIN.into(), chain_arm(cpu)?)]);
    let device = Json::Obj(vec![
        ("name".into(), Json::Str(golden::DEVICE.name.to_string())),
        (
            "vendor".into(),
            Json::Str(golden::DEVICE.vendor.to_string()),
        ),
        (
            "compute_capability".into(),
            Json::Str(golden::DEVICE.compute_capability.to_string()),
        ),
        (
            "sm_count".into(),
            Json::Int(golden::DEVICE.sm_count as i128),
        ),
    ]);
    let claim = Json::Obj(vec![
        (
            "class".into(),
            Json::Str(ClaimClass::BitIdentical.as_str().to_string()),
        ),
        ("scope".into(), Json::Str(SCOPE.to_string())),
        ("fixture_kind".into(), Json::Str("measured".into())),
    ]);
    let cpu_only = Json::Obj(vec![
        (
            "baseline_reward".into(),
            Json::Int(golden::BASELINE_REWARD_CPU as i128),
        ),
        (
            "trained_reward".into(),
            Json::Int(golden::TRAINED_REWARD_CPU as i128),
        ),
        (
            "concept_referential_steps".into(),
            Json::Int(golden::CONCEPT_REFERENTIAL_STEPS_CPU as i128),
        ),
        ("total_steps".into(), Json::Int(cpu.total_steps as i128)),
        ("eval_gpu_certified".into(), Json::Bool(false)),
        ("note".into(), Json::Str(CPU_ONLY_NOTE.to_string())),
    ]);
    let provenance = Json::Obj(vec![
        ("lane".into(), Json::Str(golden::SOURCE_LANE.to_string())),
        (
            "logs".into(),
            Json::Arr(
                golden::SOURCE_LOGS
                    .iter()
                    .map(|l| Json::Str(l.to_string()))
                    .collect(),
            ),
        ),
        (
            "prereg_sha256".into(),
            Json::Str(golden::SOURCE_PREREG.to_string()),
        ),
        (
            "kernel_prereg_sha256".into(),
            Json::Str(golden::KERNEL_PREREG.to_string()),
        ),
        ("notes".into(), Json::Str(PROVENANCE_NOTES.to_string())),
    ]);
    Ok(Json::Obj(vec![
        ("schema".into(), Json::Str(SCHEMA.to_string())),
        ("device".into(), device),
        ("claim".into(), claim),
        ("arms".into(), arms),
        ("cpu_only".into(), cpu_only),
        (
            "verdict".into(),
            verdict_json(
                ClaimClass::BitIdentical,
                golden::RECEIPTS as i128,
                golden::LAUNCHES as i128,
                0,
                false,
            ),
        ),
        ("provenance".into(), provenance),
    ]))
}

/// Issue the certificate for the pinned, measured record.
pub fn issue() -> Result<Json, String> {
    let cpu = derive_cpu_life()?;
    let document = build(&cpu)?;
    Ok(seal(&document))
}

/// Parse a certificate document from text.
pub fn parse(text: &str) -> Result<Json, String> {
    parse_json(text)
}

// --------------------------------------------------------------- integrity

fn payload_bytes(document: &Json) -> Vec<u8> {
    without_integrity(document).canonical().into_bytes()
}

fn without_integrity(document: &Json) -> Json {
    match document {
        Json::Obj(fields) => Json::Obj(
            fields
                .iter()
                .filter(|(k, _)| k != "integrity")
                .cloned()
                .collect(),
        ),
        other => other.clone(),
    }
}

fn integrity_hex(bytes: &[u8]) -> String {
    let digest = honest_core::Sha256::digest_parts(&[INTEGRITY_DOMAIN, bytes]);
    String::from_utf8_lossy(&honest_core::sha256::hex(&digest)).into_owned()
}

/// Recompute the certificate's integrity digest.
///
/// This is not a signature and not a secret: it detects corruption and edits
/// that were not re-sealed. A forger who re-seals can defeat it, which is why
/// the pinned measurement and the CPU re-derivation are checked too.
pub fn seal(document: &Json) -> Json {
    let digest = integrity_hex(&payload_bytes(document));
    let mut sealed = without_integrity(document);
    if let Json::Obj(fields) = &mut sealed {
        fields.push((
            "integrity".into(),
            Json::Obj(vec![
                ("algorithm".into(), Json::Str("sha256".into())),
                ("payload_sha256".into(), Json::Str(digest)),
            ]),
        ));
    }
    sealed
}

fn check_integrity(document: &Json) -> Result<(), RefusalInfo> {
    let integrity = document.get("integrity").ok_or_else(|| {
        refuse(
            Refusal::Malformed,
            "the certificate carries no integrity digest",
        )
    })?;
    let stored = integrity
        .get("payload_sha256")
        .and_then(|v| v.as_str())
        .ok_or_else(|| refuse(Refusal::Malformed, "the integrity digest is missing"))?;
    let computed = integrity_hex(&payload_bytes(document));
    if stored != computed {
        return Err(refuse(Refusal::Malformed, format!(
            "the integrity digest does not match the certificate bytes: stored {stored}, computed {computed}"
        )));
    }
    Ok(())
}

// -------------------------------------------------------------- observing

#[derive(Clone, Debug)]
struct Observed {
    launch_digests: Vec<String>,
    oracle_digests: Vec<String>,
    records: u64,
    distinct: u64,
    divergent: Rate,
}

fn arm_devices(issued: &Json) -> Result<Vec<Json>, RefusalInfo> {
    let (statement, _) = envelope::open_envelope(issued).map_err(|e| {
        refuse(
            Refusal::Malformed,
            format!("the arm envelope does not open: {e}"),
        )
    })?;
    statement
        .get("predicate")
        .and_then(|p| p.get("devices"))
        .and_then(|d| d.as_array())
        .map(|d| d.to_vec())
        .ok_or_else(|| {
            refuse(
                Refusal::Malformed,
                "the arm envelope carries no device records",
            )
        })
}

fn observe(devices: &[Json], oracle_ids: &[&str]) -> Observed {
    let mut launch_digests: Vec<String> = Vec::new();
    let mut oracle_digests: Vec<String> = Vec::new();
    for device in devices {
        let id = device.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let digest = device
            .get("output_sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if oracle_ids.contains(&id) {
            oracle_digests.push(digest);
        } else {
            launch_digests.push(digest);
        }
    }
    let mut distinct: Vec<&str> = Vec::new();
    for digest in launch_digests.iter().chain(oracle_digests.iter()) {
        if !distinct.contains(&digest.as_str()) {
            distinct.push(digest);
        }
    }
    let reference = launch_digests.first().cloned();
    let divergent_count = launch_digests
        .iter()
        .filter(|d| Some(*d) != reference.as_ref())
        .count() as u64;
    Observed {
        records: (launch_digests.len() + oracle_digests.len()) as u64,
        distinct: distinct.len() as u64,
        divergent: Rate::new(divergent_count, launch_digests.len() as u64),
        launch_digests,
        oracle_digests,
    }
}

fn classify(observed: &Observed) -> ClaimClass {
    let reference = match observed.launch_digests.first() {
        Some(d) => d,
        None => return ClaimClass::BoundedAgreement,
    };
    if observed.distinct == 1
        && observed.launch_digests.iter().all(|d| d == reference)
        && !observed.oracle_digests.is_empty()
        && observed.oracle_digests.iter().all(|d| d == reference)
    {
        ClaimClass::BitIdentical
    } else {
        ClaimClass::BoundedAgreement
    }
}

fn oracle_bytes(devices: &[Json], oracle_id: &str) -> Result<Vec<u8>, RefusalInfo> {
    let device = devices
        .iter()
        .find(|d| d.get("id").and_then(|v| v.as_str()) == Some(oracle_id))
        .ok_or_else(|| {
            refuse(
                Refusal::Malformed,
                format!("the arm carries no {oracle_id} record"),
            )
        })?;
    let encoded = device
        .get("values_b64")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            refuse(
                Refusal::Malformed,
                format!("the {oracle_id} record carries no values"),
            )
        })?;
    base64::decode(encoded).map_err(|e| {
        refuse(
            Refusal::Malformed,
            format!("the {oracle_id} record is not base64: {e}"),
        )
    })
}

// -------------------------------------------------------------- verifying

fn arm_object<'a>(arms: &'a [(String, Json)], name: &str) -> Result<&'a Json, RefusalInfo> {
    arms.iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
        .ok_or_else(|| {
            refuse(
                Refusal::Malformed,
                format!("the certificate has no {name} arm"),
            )
        })
}

fn need_str<'a>(obj: &'a Json, key: &str, what: &str) -> Result<&'a str, RefusalInfo> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| refuse(Refusal::Malformed, format!("{what} carries no {key}")))
}

fn need_int(obj: &Json, key: &str, what: &str) -> Result<i128, RefusalInfo> {
    obj.get(key)
        .and_then(|v| v.as_i128())
        .ok_or_else(|| refuse(Refusal::Malformed, format!("{what} carries no {key}")))
}

fn need_bool(obj: &Json, key: &str, what: &str) -> Result<bool, RefusalInfo> {
    obj.get(key)
        .and_then(|v| v.as_bool())
        .ok_or_else(|| refuse(Refusal::Malformed, format!("{what} carries no {key}")))
}

/// Verify a certificate: re-derive everything, believe nothing.
pub fn verify(document: &Json) -> Report {
    match verify_inner(document) {
        Ok(d) => {
            let detail = format!(
                "the certificate re-derives to {} for the whole-life chain; {} of {} receipts GPU-certified; the eval stays CPU-only",
                d.claim_class, d.receipts_gpu_certified, golden::RECEIPTS
            );
            Report {
                verdict: Verdict::Accept,
                derivation: Some(d),
                detail,
            }
        }
        Err(info) => Report {
            verdict: Verdict::Refuse {
                why: info.why,
                cert: info.cert,
            },
            derivation: None,
            detail: info.detail,
        },
    }
}

fn verify_inner(document: &Json) -> Result<Derivation, RefusalInfo> {
    if document.get("schema").and_then(|v| v.as_str()) != Some(SCHEMA) {
        return Err(refuse(
            Refusal::Malformed,
            format!("the schema must be {SCHEMA}"),
        ));
    }
    check_integrity(document)?;

    let device = document
        .get("device")
        .and_then(|d| d.get("name"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| refuse(Refusal::Malformed, "the certificate names no device"))?
        .to_string();
    let arms = document
        .get("arms")
        .and_then(|a| a.as_obj())
        .ok_or_else(|| refuse(Refusal::Malformed, "the certificate has no arms"))?;

    // ---- K-ANCHOR: the CPU must reproduce the recorded life before the GPU
    // ---- arm is interpreted.
    let cpu = derive_cpu_life().map_err(|e| {
        refuse(
            Refusal::Inconsistent,
            format!("the CPU re-derivation failed: {e}"),
        )
    })?;
    if cpu.root_hex != golden::CHAIN_ROOT_HEX
        || cpu.chain_sha_hex != golden::CHAIN_SHA_HEX
        || cpu.chain_bytes.len() != golden::CHAIN_LEN
    {
        return Err(refuse(Refusal::Inconsistent, format!(
            "K-ANCHOR: the CPU re-run does not reproduce the recorded life (root {}, sha {}, {} bytes)",
            cpu.root_hex, cpu.chain_sha_hex, cpu.chain_bytes.len()
        )));
    }

    // ---- the pinned GPU chain must equal the CPU chain byte for byte.
    if golden::GPU_CHAIN != cpu.chain_bytes.as_slice() {
        return Err(refuse(
            Refusal::Inconsistent,
            "the pinned GPU chain is not byte-identical to the CPU re-derivation",
        ));
    }
    if cpu.receipts != golden::RECEIPTS {
        return Err(refuse(
            Refusal::Inconsistent,
            format!(
                "the CPU life carries {} receipts, not the pinned {}",
                cpu.receipts,
                golden::RECEIPTS
            ),
        ));
    }
    for (i, row) in cpu.receipt_row_lens.iter().enumerate() {
        if *row != golden::RECEIPT_ROW_LEN {
            return Err(refuse(
                Refusal::Inconsistent,
                format!(
                    "receipt {i} row is {row} bytes, not the pinned {}",
                    golden::RECEIPT_ROW_LEN
                ),
            ));
        }
    }
    for (i, head) in cpu.receipt_head_lens.iter().enumerate() {
        if *head != golden::RECEIPT_HEAD_LEN {
            return Err(refuse(
                Refusal::Inconsistent,
                format!(
                    "receipt {i} head is {head} bytes, not the pinned {}",
                    golden::RECEIPT_HEAD_LEN
                ),
            ));
        }
    }

    // ---- the replay arm, re-derived by determinism-cert.
    let arm = arm_object(arms, ARM_CHAIN)?;
    let arm_envelope = arm
        .get("envelope")
        .cloned()
        .ok_or_else(|| refuse(Refusal::Malformed, "the arm carries no envelope"))?;
    let report = cert::verify(&arm_envelope);
    if !report.ok {
        return Err(refuse(
            Refusal::Inconsistent,
            format!("the arm does not re-derive: {}", report.errors.join("; ")),
        ));
    }
    match report.decision.as_deref() {
        Some("PASS") => {}
        Some(other) => {
            return Err(refuse(
                Refusal::UncertifiedClaim,
                format!("the arm re-derives {other}, not PASS"),
            ))
        }
        None => {
            return Err(refuse(
                Refusal::Inconsistent,
                "the arm re-derives no decision",
            ))
        }
    }
    let devices = arm_devices(&arm_envelope)?;
    let observed = observe(&devices, &[ORACLE_CPU]);
    let class = classify(&observed);

    let stored_class = need_str(arm, "class", "the arm")?;
    if stored_class != class.as_str() {
        return Err(refuse(
            Refusal::UncertifiedClaim,
            format!(
                "the arm claims {stored_class}, but its own observations support {}",
                class.as_str()
            ),
        ));
    }
    let launches = need_int(arm, "launches", "the arm")?;
    if launches as usize != observed.launch_digests.len() {
        return Err(refuse(
            Refusal::Inconsistent,
            format!(
                "the arm states {launches} launches but carries {} launch observations",
                observed.launch_digests.len()
            ),
        ));
    }
    let divergent = need_int(arm, "divergent_launches", "the arm")?;
    if divergent as u64 != observed.divergent.numerator() {
        return Err(refuse(
            Refusal::Inconsistent,
            format!(
                "the arm states {divergent} divergent launches but its observations show {}",
                observed.divergent.numerator()
            ),
        ));
    }

    // ---- the replay must be bit-identical, or the claim fails.
    if class != ClaimClass::BitIdentical {
        let mut info = refuse(Refusal::UncertifiedClaim, format!(
            "the whole-life replay is not bit-identical: {} distinct chain images, {} divergent of {} launches",
            observed.distinct, observed.divergent.numerator(), observed.divergent.denominator()
        ));
        info.cert = observed
            .divergent
            .as_value()
            .map(|v| Cert::new("life-replay-cert/divergent-launches", "launches", v));
        return Err(info);
    }

    // ---- the oracle record must be the CPU re-derived chain bytes.
    let oracle = oracle_bytes(&devices, ORACLE_CPU)?;
    if oracle != cpu.chain_bytes {
        return Err(refuse(
            Refusal::Inconsistent,
            "the arm's CPU oracle record is not the chain the CPU re-derivation produces",
        ));
    }
    if !observed
        .launch_digests
        .iter()
        .all(|d| d == golden::CHAIN_SHA_HEX)
    {
        return Err(refuse(
            Refusal::Inconsistent,
            "a GPU launch observation is not the pinned chain digest",
        ));
    }

    // ---- the arm's pinned chain metadata.
    if need_str(arm, "chain_root", "the arm")? != golden::CHAIN_ROOT_HEX {
        return Err(refuse(
            Refusal::Inconsistent,
            "the arm's chain root is not the pinned root",
        ));
    }
    if need_str(arm, "chain_sha256", "the arm")? != golden::CHAIN_SHA_HEX {
        return Err(refuse(
            Refusal::Inconsistent,
            "the arm's chain sha is not the pinned sha",
        ));
    }
    if need_int(arm, "chain_len", "the arm")? != golden::CHAIN_LEN as i128 {
        return Err(refuse(
            Refusal::Inconsistent,
            "the arm's chain length is not the pinned length",
        ));
    }
    if need_int(arm, "receipts", "the arm")? != golden::RECEIPTS as i128 {
        return Err(refuse(
            Refusal::Inconsistent,
            "the arm's receipt count is not the pinned count",
        ));
    }

    // ---- the scope: the CPU-only eval must NOT be claimed as GPU-measured.
    let cpu_only = document.get("cpu_only").ok_or_else(|| {
        refuse(
            Refusal::Malformed,
            "the certificate carries no cpu_only scope",
        )
    })?;
    if need_bool(cpu_only, "eval_gpu_certified", "the cpu_only scope")? {
        return Err(refuse(Refusal::UncertifiedClaim,
            "the certificate claims the frozen eval is GPU-certified, but a chain match does not measure the eval"));
    }
    if need_int(cpu_only, "baseline_reward", "the cpu_only scope")?
        != golden::BASELINE_REWARD_CPU as i128
        || need_int(cpu_only, "trained_reward", "the cpu_only scope")?
            != golden::TRAINED_REWARD_CPU as i128
    {
        return Err(refuse(
            Refusal::Inconsistent,
            "the cpu_only eval rewards are not the pinned CPU measurements",
        ));
    }

    // ---- the stored verdict, compared with the re-derived one.
    let derived_verdict = verdict_json(
        ClaimClass::BitIdentical,
        golden::RECEIPTS as i128,
        golden::LAUNCHES as i128,
        0,
        false,
    );
    let stored_verdict = document
        .get("verdict")
        .ok_or_else(|| refuse(Refusal::Malformed, "the certificate stores no verdict"))?;
    if stored_verdict.canonical() != derived_verdict.canonical() {
        return Err(refuse(
            Refusal::Inconsistent,
            "the stored verdict differs from the re-derived verdict",
        ));
    }
    if need_bool(stored_verdict, "eval_gpu_certified", "the verdict")? {
        return Err(refuse(
            Refusal::UncertifiedClaim,
            "the verdict claims the eval is GPU-certified",
        ));
    }
    let claim = document
        .get("claim")
        .ok_or_else(|| refuse(Refusal::Malformed, "the certificate states no claim"))?;
    if need_str(claim, "class", "the claim")? != ClaimClass::BitIdentical.as_str() {
        return Err(refuse(
            Refusal::UncertifiedClaim,
            "the claim class is not bit-identical",
        ));
    }
    if need_str(claim, "scope", "the claim")? != SCOPE {
        return Err(refuse(
            Refusal::UncertifiedClaim,
            format!("the claim scope is not {SCOPE}"),
        ));
    }

    let mut notes = Vec::new();
    notes.push(format!(
        "the GPU replayed the whole life over {} launches; {} of {} launches diverged",
        observed.launch_digests.len(),
        observed.divergent.numerator(),
        observed.divergent.denominator()
    ));
    notes.push(format!(
        "the chain is {} bytes, root {}, sha {}",
        golden::CHAIN_LEN,
        golden::CHAIN_ROOT_HEX,
        golden::CHAIN_SHA_HEX
    ));
    notes.push(format!(
        "{} of {} session receipts are GPU-certified by the byte-exact chain match (row {} bytes, head {} bytes each)",
        golden::RECEIPTS, golden::RECEIPTS, golden::RECEIPT_ROW_LEN, golden::RECEIPT_HEAD_LEN
    ));
    notes.push(format!(
        "the frozen eval ({} blank, {} trained) and the concept-referential tally ({}/{}) stay CPU-only",
        golden::BASELINE_REWARD_CPU, golden::TRAINED_REWARD_CPU,
        golden::CONCEPT_REFERENTIAL_STEPS_CPU, cpu.total_steps
    ));
    notes.push("one card, one sequential integer kernel; not a second-machine replay and no throughput claim".to_string());

    Ok(Derivation {
        device,
        claim_class: ClaimClass::BitIdentical,
        receipts_gpu_certified: golden::RECEIPTS as u64,
        eval_gpu_certified: false,
        arm: ArmDerivation {
            arm: ARM_CHAIN.to_string(),
            class,
            launches: observed.launch_digests.len() as u64,
            records: observed.records,
            distinct: observed.distinct,
            divergent: observed.divergent,
        },
        notes,
    })
}
