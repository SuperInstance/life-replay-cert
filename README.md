# life-replay-cert

A device certificate for one whole life, replayed across devices.

A *life* here is a receipt chain. A blank integer mind is planted in a bandit
niche, lives twenty training sessions, and every session is recorded as a
receipt on a hash chain. The chain **is** the life: its root, its bytes, and
the twenty receipts it carries. This crate certifies that a GPU replayed that
whole life byte for byte — and it proves the claim by re-deriving the life on
the CPU rather than asking you to trust the GPU's word.

## What the certificate says

On one NVIDIA GeForce RTX 4050 Laptop GPU, a sequential integer kernel
recomputed the life from a blank mind on **100 launches**. Every launch
emitted the same chain: **0 of 100** launches diverged. The chain the GPU
emitted is byte-identical to the chain the CPU produces:

- root `a07e1d713b5222cc84b85d41efb6932de3ae84a18f8abe96debe446dce6d071e`,
- SHA-256 `6fe4c339a01d6495c1845796acb85f8f2f607b7741c966b7791fafeaeb33ef48`,
- **2445 bytes**, **20 of 20** session receipts GPU-certified.

The claim class is **bit-identical**. The certificate re-derives that class
from the per-launch observations it carries; it never trusts the verdict it
stores.

## What it refuses to say

A chain match GPU-certifies the twenty *training receipts*. It does **not**
GPU-certify the frozen evaluation reward sums (−142 for the blank mind, 230
for the trained mind) or the concept-referential tally: those are not receipts
on the chain. The certificate carries them in an explicit `cpu_only` scope, so
a document claiming the eval was GPU-measured is **refused**, not silently
accepted. The honest boundary is part of the artifact.

## Verify it yourself

The certificate is a JSON document. Verifying it re-runs the life on your CPU
(through the published `first-life` crate), re-derives the receipt chain, and
checks the pinned GPU chain against it byte for byte. No GPU is needed to
verify; the GPU measurement is carried, the CPU re-derivation is performed.

```rust
use life_replay_cert::{issue, verify};

let certificate = issue().expect("the pinned record issues");
let report = verify(&certificate);
assert!(report.accepted());
assert_eq!(report.claim_class().map(|c| c.as_str()), Some("bit-identical"));

// Every rate keeps its denominator.
let summary = report.summary();
assert!(summary.contains("0 divergent of 100 launches"));
assert!(summary.contains("20 of 20"));
```

To see the full re-derived verdict:

```text
cargo run --example summary
```

## How it is built

This crate composes published organs; it does not reimplement them:

- `first-life` re-derives the bandit life on the CPU (the `dianoia` mind);
- `receipt-ledger` is the hash-chained receipt chain the life is;
- `determinism-cert` issues and re-derives the cert-envelope v2 arm;
- `honest-core` supplies the SHA-256 studs and the closed refusal vocabulary.

The measured GPU chain is pinned from the recorded run; the life is re-derived
on the CPU. A certificate whose pinned chain disagrees with the CPU
re-derivation, whose launches diverge, or whose stored verdict differs from
the re-derived one, is refused. The integrity digest is checked first, so an
altered document is refused before any of its contents are believed.

## Limits, stated plainly

- One card, one sequential integer kernel. This is **not** a throughput claim
  and **not** a second-physical-machine replay.
- The device identity is as reported by the issuer; the certificate carries a
  SHA-256 integrity digest, not a signature. The defence against a re-sealed
  forgery is the pinned measurement and the CPU re-derivation, not the digest.
- No consciousness claim is made. "Life" and "mind" are operational: rows and
  receipts.

## License

MIT OR Apache-2.0.
