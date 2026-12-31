//! # life-replay-cert
//!
//! A device certificate for one whole life replayed across devices.
//!
//! The certificate names a GPU, **re-derives** the first-life bandit chain on
//! the CPU through the published `first-life` crate, and certifies that the
//! GPU's 100 launches reproduced that chain byte for byte: same root, same
//! 2445-byte `to_bytes` image, 20 session receipts. It never trusts the
//! verdict it stores: the stored verdict is checked against the re-derived
//! one, and a mismatch is a refusal.
//!
//! The life is a receipt chain. A blank integer mind is planted in a bandit
//! niche, lives twenty sessions, and every session is a receipt on a hash
//! chain. The GPU kernel recomputed that life from a blank mind on every
//! launch; the chain it emitted is the chain the CPU emits. That is the
//! measured claim.
//!
//! ## What is certified, and what is not
//!
//! The byte-exact chain match GPU-certifies the **20 training receipts**. It
//! does **not** GPU-certify the frozen eval reward sums (−142 blank, 230
//! trained) or the concept-referential tally: those are not receipts on the
//! chain, and this certificate carries them in an explicit `cpu_only` scope
//! so that claiming they were GPU-measured is a refusal, not a silence.
//!
//! ## What is pinned, and what is re-derived
//!
//! The measured GPU chain is pinned in {@link golden}; the life is
//! **re-derived on the CPU** by {@link derive} through `first-life`. A
//! certificate whose pinned chain disagrees with the CPU re-derivation, or
//! whose launches diverge, is refused.
//!
//! ## What this does not do
//!
//! - It does not prove which hardware ran: the device identity is as
//!   reported by the issuer.
//! - It does not authenticate the issuer: the certificate carries a SHA-256
//!   integrity digest, not a signature. The defence against a re-sealed
//!   forgery is the pinned measurement and the CPU re-derivation.
//! - It is not a second-machine replay and makes no throughput claim: one
//!   card, one sequential integer kernel.
//!
//! ```rust
//! use life_replay_cert::{issue, verify};
//!
//! let certificate = issue().expect("the pinned record issues");
//! let report = verify(&certificate);
//! assert!(report.accepted());
//! assert_eq!(report.claim_class().map(|c| c.as_str()), Some("bit-identical"));
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod certificate;
pub mod derive;
pub mod golden;
pub mod verdict;

pub use certificate::{issue, parse, seal, verify, Report};
pub use derive::CpuLife;
pub use golden::DEVICE;
pub use verdict::{ArmDerivation, ClaimClass, Derivation, Rate};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
