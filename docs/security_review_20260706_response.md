# Response to the 2026-07-06 Security Review

**Date:** 2026-08-26

All findings in [security_review_20260706.md](security_review_20260706.md) have been addressed. Fixes were made one commit per finding on `main`, each verified by the Rust test suite plus live testing through PHP 8.4 against both debug and release builds of the extension. This document maps each finding to its resolution.

## Findings

| Finding | Resolution | Commit |
|---|---|---|
| **C1** — silent `i64`→`u32` truncation corrupted encrypted integers | Fixed: integer messages are built from the full `i64` (same pattern as `pal_multiply`). Negative and >32-bit values now round-trip exactly; regression test covers `-1`, `-1000000`, `2^32+1`, `i64::MAX`, `i64::MIN`. | `eafc790` |
| **C2** — unbounded input sizes allowed single-call CPU-exhaustion DoS | Fixed: length caps checked before any bignum is constructed (keys/messages 1,000 chars, ciphertexts 2,000, arrays 10,000 elements). The review's reproductions (500k-char key that ran 30+ seconds; 200k-char ciphertext) now fail in under 30 ms. Limits documented in the README. | `696a7bf` |
| **H1** — no ciphertext validation; garbage accepted by all homomorphic/decrypt functions | Fixed as far as is mathematically possible: every entry point now rejects values that are not units of Z*<sub>n²</sub> (in `(0, n²)` and coprime to `n²`), with a uniform error. This closed a genuine gap: the first element of `pal_add_array` bypassed validation entirely. Deliberate forgeries by a public-key holder cannot be detected — Paillier is malleable by design — so the README gained a **Security model** section covering ciphertext authentication and the decryption-oracle risk (Paillier is not CCA-secure). | `8a59314` |
| **H2** — `pal_get_encryption_key_numbers` docs contradicted the code (n/g order) | Fixed: docs corrected to the actual order `[0 => n, 1 => g]` (verified live); named keys recommended. Return order unchanged — no API break. | `2440281` |
| **M1** — production installs used the committed, unoptimized debug `.so` | Fixed: the binary is no longer committed (kept in history — it contains no secrets); the README instructs release builds (`cargo build --release`, measured ~10× to ~100× faster); CI uploads a release `.so` with SHA-256 checksum as a traceable artifact. | `d89f05c` |
| **M2** — `ext-php-rs = "*"` and the `fast-paillier` fork tracked by branch | Fixed: `ext-php-rs` pinned to 0.14.2; `fast-paillier` pinned in `Cargo.toml` to exact commit `beb2c448`; CI builds with `--locked` and runs `cargo audit`. The first audit run caught two vulnerabilities in transitive dependencies, fixed in the same commit: `bytes` 1.10.1→1.12.1 (RUSTSEC-2026-0007) and `time` 0.3.44→0.3.55 (RUSTSEC-2026-0009). | `4fa4850` |
| **M3** — decryption key handled as a plaintext string through PHP userland | Documented (inherent to the string-based API): the README Security model section now covers key handling — secrets-manager sourcing, keeping keys out of logs/traces/dumps, least-distribution (homomorphic ops need only the encryption key), and process isolation for decryption. | `aab283f` |
| **L1** — `pal_multiply` by scalar `0` threw an error | Fixed: a zero factor returns a fresh, properly randomized encryption of zero (better than the degenerate `c^0 = 1`). The "multipy" typo in the error message is also fixed. | `e722294` |
| **L2** — decryption can return leading-minus base-36 strings | Documented in the README Security model section: plaintexts are interpreted in the signed range `(-n/2, n/2]`. | `8a59314` |
| **L3** — stray local settings file on disk | Removed from the review document as a local working-tree glitch, not a code issue; the file was deleted from disk and was never committed. | `aa262cb` |
| **L4** — CI gaps: no release build, no `cargo audit`, no clippy | Fixed across three commits: release build + checksummed artifact (`d89f05c`), `cargo audit` + `--locked` builds (`4fa4850`), and `cargo clippy -D warnings` (`6bc9dcc`, which also fixed the two lints it flagged). CI also gained a `workflow_dispatch` trigger for manual runs. | `6bc9dcc` |
| **L5** — distinct error messages reveal which validation stage failed | Largely addressed in the H1 work: all ciphertext parse/validation failures for a given input produce the same uniform "Bad ..." message. Remaining distinctions (e.g. key errors vs ciphertext errors vs "Failed to decrypt") are considered acceptable for Paillier. | `8a59314` |

## Supporting work (not review findings)

- **Test keypair caching** (`b566f3c`): tests share a keypair cached in the gitignored `test_keys.local` instead of each generating a 3072-bit key, cutting the suite from 1–2 hours (as seen in historical CI runs) to ~2 seconds, and CI runs to a few minutes.
- The review document itself was committed as `cc1ee13`.

## Outstanding follow-ups

- **Audit the `bafta/fast-paillier` fork's diff against upstream** — recommended by the review; the pin (M2) guarantees repeatability, not correctness, of the forked code.
- **Return to the crates.io `fast-paillier` release** once the upstream build issue is fixed (still broken as of 2026-08); registry packages are immutable and checksum-verified, which is stronger than any git pin.
- Five `cargo audit` "allowed warnings" remain (unmaintained/unsound advisories in transitive dependencies with no fixed versions available); CI will flag them if any escalates to a real vulnerability.
