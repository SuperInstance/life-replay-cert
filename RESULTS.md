# RESULTS — life-replay-cert

The measured record and the gates. Every number here was taken on this
machine; the life is re-derived on the CPU through the published `first-life`
crate, and the GPU chain is pinned from the recorded run.

## The measured claim

On one NVIDIA GeForce RTX 4050 Laptop GPU (`sm_89`, 20 SMs), a sequential
integer kernel (1 block, 1 thread) recomputed the first-life bandit life from
a blank mind on **100 launches**.

| quantity | value |
|---|---|
| divergent launches | **0 / 100** |
| agreeing launches | **100 / 100** |
| chain root | `a07e1d713b5222cc84b85d41efb6932de3ae84a18f8abe96debe446dce6d071e` |
| chain SHA-256 | `6fe4c339a01d6495c1845796acb85f8f2f607b7741c966b7791fafeaeb33ef48` |
| `to_bytes` length | **2445 bytes** (CPU == GPU, `cmp` identical) |
| session receipts GPU-certified | **20 / 20** (row 80 bytes, head 32 bytes each) |
| identity before | `a0d182b15229e52934631bf518c34d13fb8047340354008e42f6c9c8d505d7d7` |
| identity after | `41a07f868a12a227b3fe406c14b794a51c6c0bebdf20e559593e1f097cc64431` |
| steps / concepts | 1280 / 19 |
| claim class | **bit-identical** |

The CPU re-derivation (`first_life::run_life(LifeConfig::bandit())`) reproduces
the root, the SHA-256, the 2445-byte image, both identities, and all 20
receipts. The pinned GPU chain equals the CPU chain byte for byte.

## The scope boundary (what is NOT GPU-certified)

A chain match GPU-certifies the 20 training receipts. It does **not**
GPU-certify:

- frozen eval of the blank mind, 8 episodes: CPU reward sum **−142**;
- frozen eval of the trained mind, 8 episodes: CPU reward sum **230**;
- concept-referential tally **1240 / 1280**;
- `apply_terminal` (the bandit life does not call it);
- other worlds.

These are carried in an explicit `cpu_only` scope. A document claiming the
eval was GPU-measured is **refused** (`UncertifiedClaim`), not silently
accepted.

## Kills exercised (each one fires)

| kill / forgery | verdict |
|---|---|
| happy path | Accept, bit-identical, 20/20 receipts, 0/100 divergent |
| wrong schema | Refuse (Malformed) |
| missing integrity digest | Refuse (Malformed) |
| tampered field, not re-sealed | Refuse (Malformed, integrity mismatch) |
| forged chain root (re-sealed) | Refuse (Inconsistent) |
| forged chain length (re-sealed) | Refuse (Inconsistent) |
| forged receipt count (re-sealed) | Refuse (Inconsistent) |
| eval over-claim `eval_gpu_certified=true` (re-sealed) | Refuse (UncertifiedClaim) |
| forged verdict class (re-sealed) | Refuse (Inconsistent) |
| forged claim scope (re-sealed) | Refuse (UncertifiedClaim) |
| divergent launch (envelope re-issued, one digest changed) | Refuse (bit-identical fails) |
| parse round-trip | Accept |

## Gates

- `cargo test`: **18 passed** (2 unit + 14 integration + 2 doctest) on stable
  1.99.1 and on MSRV 1.77.0.
- `cargo clippy --all-targets -- -D warnings`: clean on stable and 1.101.0.
- `cargo fmt --check`: clean.
- MSRV lock dance: `Cargo.lock` sha256
  `014d0cc3b3e5fea8871905585fe3e39e7bb6a0e4459fd01243b508f00e98ff96`
  byte-identical before and after the 1.77.0 run.
- Package: 14 files, 74.5 KiB (22.7 KiB compressed).

## MSRV

`rust-version = "1.77"`, inherited from `first-life` 0.1.1 (which inherits from
`dianoia`). Verified on the 1.77.0 toolchain. The zero-dep leaves alone would
allow 1.70, but this crate COMPOSES `first-life`, so the floor is 1.77.

## Limits

One card, one sequential integer kernel. Not a throughput claim, not a
second-physical-machine replay. The device identity is as reported by the
issuer; the integrity digest is SHA-256, not a signature — the defence against
a re-sealed forgery is the pinned measurement and the CPU re-derivation. No
consciousness claim: "life" and "mind" are operational (rows and receipts).

## Provenance

GPU measurements: `.research-cache/clay-ns/grok3/dianoia-gpu-kernel/` and
`whole-life-gpu-replay/` (logs/gpu.txt, logs/compare.txt, logs/chain-sha.txt).
Whole-life pre-registration sha256
`a0e5ae3de21b2efd5f7913bc12cca400becb54b3987155c26191dcc8adc19079`; kernel
pre-registration sha256
`d153c63f722e2a73d278391bdbfb8807d0baf4dbf2fbef7d3ca7992f01420e31`.
