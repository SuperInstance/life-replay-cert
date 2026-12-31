//! CPU re-derivation of the first-life bandit chain.
//!
//! The upstream lane measured the life on a GPU (a sequential integer CUDA
//! kernel) and on an independent CPU run of the published `dianoia` crate.
//! This module re-produces the life on the CPU through the published
//! `first-life` crate: a blank mind, seed 1, twenty bandit sessions, eight
//! frozen evals. The chain it emits must equal the pinned GPU chain byte for
//! byte, or the cross-device claim is refused.
//!
//! No floating point decides a claim class here: the mind is integer, and
//! the only comparison is byte equality of the canonical chain image.

use first_life::{run_life, LifeConfig};

/// What the CPU re-derivation of the life produced.
#[derive(Clone, Debug)]
pub struct CpuLife {
    /// The canonical chain image (`Ledger::to_bytes`).
    pub chain_bytes: Vec<u8>,
    /// The chain root, lowercase hex.
    pub root_hex: String,
    /// The SHA-256 of the chain image, lowercase hex.
    pub chain_sha_hex: String,
    /// Identity of the blank mind.
    pub identity_before: String,
    /// Identity of the trained mind.
    pub identity_after: String,
    /// Frozen eval reward of the blank mind (CPU-only).
    pub baseline_reward: i64,
    /// Frozen eval reward of the trained mind (CPU-only).
    pub trained_reward: i64,
    /// Decision steps lived.
    pub steps: u64,
    /// Concepts admitted.
    pub concepts: usize,
    /// Concept-referential steps (CPU-only).
    pub concept_referential_steps: usize,
    /// Total decision steps across training (CPU-only).
    pub total_steps: usize,
    /// Number of session receipts.
    pub receipts: usize,
    /// Canonical row length of each receipt, in order.
    pub receipt_row_lens: Vec<usize>,
    /// Chain head length after each receipt, in order.
    pub receipt_head_lens: Vec<usize>,
}

/// Re-derive the standard bandit life on the CPU.
pub fn derive_cpu_life() -> Result<CpuLife, String> {
    let life = run_life(&LifeConfig::bandit())?;
    let chain_bytes = life.ledger.to_bytes();
    let root_hex = crate::golden::hex(&life.ledger.root());
    let chain_sha_hex = crate::golden::hex(&receipt_ledger::payload_sha256(&chain_bytes));
    let mut receipt_row_lens = Vec::new();
    let mut receipt_head_lens = Vec::new();
    for entry in life.ledger.iter() {
        receipt_row_lens.push(entry.receipt.encode_vec().len());
        let head: &[u8] = &entry.head;
        receipt_head_lens.push(head.len());
    }
    Ok(CpuLife {
        chain_bytes,
        root_hex,
        chain_sha_hex,
        identity_before: life.identity_before,
        identity_after: life.identity_after,
        baseline_reward: life.baseline_reward,
        trained_reward: life.trained_reward,
        steps: life.steps,
        concepts: life.concepts,
        concept_referential_steps: life.concept_referential_steps,
        total_steps: life.total_steps,
        receipts: life.ledger.len(),
        receipt_row_lens,
        receipt_head_lens,
    })
}
