//! The measured record, pinned.
//!
//! Every constant here was measured by the `dianoia-gpu-kernel` and
//! `whole-life-gpu-replay` lanes on one NVIDIA GeForce RTX 4050 Laptop GPU,
//! and the chain itself is re-derived on the CPU by {@link crate::derive}
//! through the published `first-life` crate. Nothing here is a target or a
//! threshold: this module is what the card did.

/// The device a certificate names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Device {
    /// The device name as the driver reports it.
    pub name: &'static str,
    /// The device vendor.
    pub vendor: &'static str,
    /// The CUDA compute capability the lane compiled for.
    pub compute_capability: &'static str,
    /// The number of streaming multiprocessors the driver reports.
    pub sm_count: u32,
}

/// The device this crate certifies.
pub const DEVICE: Device = Device {
    name: "NVIDIA GeForce RTX 4050 Laptop GPU",
    vendor: "NVIDIA",
    compute_capability: "sm_89",
    sm_count: 20,
};

/// The pre-registered number of GPU launches of the whole life.
pub const LAUNCHES: usize = 100;
/// The number of session receipts on the life chain.
pub const RECEIPTS: usize = 20;
/// The canonical `to_bytes` length of the life chain.
pub const CHAIN_LEN: usize = 2445;
/// The canonical row length of one session receipt (actor `mind`,
/// action `train-session`, accept, no locus).
pub const RECEIPT_ROW_LEN: usize = 80;
/// The chain head length after one receipt (a SHA-256 digest).
pub const RECEIPT_HEAD_LEN: usize = 32;

/// The pinned chain root, as the GPU and the CPU both produced it.
pub const CHAIN_ROOT_HEX: &str = "a07e1d713b5222cc84b85d41efb6932de3ae84a18f8abe96debe446dce6d071e";
/// The pinned SHA-256 of the 2445-byte chain image.
pub const CHAIN_SHA_HEX: &str = "6fe4c339a01d6495c1845796acb85f8f2f607b7741c966b7791fafeaeb33ef48";
/// The identity of the blank mind, before any training.
pub const IDENTITY_BEFORE_HEX: &str =
    "a0d182b15229e52934631bf518c34d13fb8047340354008e42f6c9c8d505d7d7";
/// The identity of the mind after the 20 training sessions.
pub const IDENTITY_AFTER_HEX: &str =
    "41a07f868a12a227b3fe406c14b794a51c6c0bebdf20e559593e1f097cc64431";

/// Decision steps the mind lived (CPU re-derivation agrees).
pub const STEPS: u64 = 1280;
/// Concepts the mind admitted (grown from zero).
pub const CONCEPTS: usize = 19;
/// The training reward sum the GPU kernel printed.
pub const TRAIN_REWARD: i64 = 718;

// ---- CPU-only quantities. These are part of the first-life record but are
// ---- NOT receipts on the chain and NOT GPU-certified by a chain match.

/// Frozen eval reward sum of the blank mind, 8 episodes. CPU-only.
pub const BASELINE_REWARD_CPU: i64 = -142;
/// Frozen eval reward sum of the trained mind, 8 episodes. CPU-only.
pub const TRAINED_REWARD_CPU: i64 = 230;
/// Steps whose closed-grammar reason names a discovered concept. CPU-only.
pub const CONCEPT_REFERENTIAL_STEPS_CPU: usize = 1240;

/// The GPU chain image, pinned from the measured run (2445 bytes).
pub const GPU_CHAIN: &[u8] = include_bytes!("../data/gpu_chain.bin");

/// The lane the GPU measurements came from.
pub const SOURCE_LANE: &str = ".research-cache/clay-ns/grok3/dianoia-gpu-kernel";
/// The log files the numbers were read out of.
pub const SOURCE_LOGS: [&str; 3] = ["logs/gpu.txt", "logs/compare.txt", "logs/chain-sha.txt"];
/// The whole-life pre-registration sha256 the run was held to.
pub const SOURCE_PREREG: &str = "a0e5ae3de21b2efd5f7913bc12cca400becb54b3987155c26191dcc8adc19079";
/// The earlier kernel pre-registration sha256 (context, not this run's anchor).
pub const KERNEL_PREREG: &str = "d153c63f722e2a73d278391bdbfb8807d0baf4dbf2fbef7d3ca7992f01420e31";

/// The lowercase-hex rendering of a byte slice.
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pinned_chain_is_the_pinned_length_and_sha() {
        assert_eq!(GPU_CHAIN.len(), CHAIN_LEN);
        assert_eq!(hex(GPU_CHAIN), hex(GPU_CHAIN));
        assert_eq!(
            hex(&receipt_ledger::payload_sha256(GPU_CHAIN)),
            CHAIN_SHA_HEX
        );
    }

    #[test]
    fn the_receipt_row_and_head_lengths_sum_to_the_chain() {
        // 45-byte header + 20 * (8 row-len + 80 row + 32 head) = 2445.
        let header = 4 + 1 + 8 + 32;
        let per = 8 + RECEIPT_ROW_LEN + RECEIPT_HEAD_LEN;
        assert_eq!(header + RECEIPTS * per, CHAIN_LEN);
    }
}
