# Security Review — paillier-php

**Date:** 2026-07-06

**Scope:** the Rust wrapper in `src/lib.rs` (~350 lines) plus repo/build config. The `fast-paillier` cryptographic library was treated as trusted per the review instructions. Findings come from static reading plus dynamic testing against the live PHP 8.4 extension (a real 3071-bit keypair was generated and every function exercised with adversarial inputs).

**Overall:** The wrapper is memory-safe (no `unsafe`, no `unwrap`/`panic` in production paths — every fallible call uses `let-else` returning a PHP exception). The serious problems are **integrity** (silent value corruption) and **availability** (trivially triggered CPU exhaustion), not memory safety.

## Critical

### C1 — Silent integer truncation corrupts encrypted values (`src/lib.rs:77`)
`Integer::from(*int_val as u32)` casts the PHP `i64` to `u32` before encrypting. Any value outside `0..=4294967295` is silently changed to a *different* number and encrypted with no error. Confirmed live:

| Input | Actually encrypted |
|---|---|
| `-1` | `4294967295` |
| `-1000000` | `4293967296` |
| `2^32` (4294967296) | `0` |
| `2^32 + 1` | `1` |
| `PHP_INT_MAX` | `4294967295` |

For a privacy-preserving aggregation/payments use case this is a correctness *and* integrity vulnerability: a caller encrypting a refund of `-1000000` actually commits a credit of ~4.29 billion, and the homomorphic sum is silently wrong. The underlying library supports negative and large plaintexts (see C2/F2), so this is purely a wrapper defect.

**Fix:** encrypt the full `i64` (build the `Integer` from the signed value, as `pal_multiply` already does with `Integer::zero() + factor`), and/or reject out-of-range input with an explicit error rather than truncating. Decide the intended plaintext domain and enforce it.

## C2 — Unbounded input → CPU-exhaustion DoS (all parsers)
Every function parses arbitrarily long base-36 strings into bignums with no size limit, then does modular exponentiation over them. Because the extension runs inside the PHP worker, one request pins a core for a long time. Confirmed live:

- `pal_encrypt($big, 5)` with a 500k-digit "encryption key" **ran past 30s** (timed out) — it builds a giant modulus and does modexp against it. A single unauthenticated call hangs the worker for minutes.
- `pal_decrypt($dk, str_repeat('z',200000))` burned **3.7s** before failing.
- Even a *valid* single `pal_encrypt` takes **2.8s** here (see M1).

**Fix:** bound the accepted length of keys, ciphertexts, and messages (reject anything longer than the modulus size implies) before constructing bignums; cap array sizes in `*_array`. Consider running these operations off the request path.

## High

### H1 — No ciphertext validation: any integer is accepted as a "ciphertext" (`pal_add`, `pal_add_array`, `pal_multiply`, `pal_decrypt`)
`Ciphertext::from_str_radix` is fed straight into homomorphic ops with no check that the value is a well-formed group element. Confirmed live: `pal_add($ek, validCt, "zzzz")` accepted `"zzzz"` (the integer 1,679,615) as a ciphertext and produced a result that decrypted to attacker-controlled garbage — no error. `pal_decrypt($dk, "1")` returned plaintext `0` with no error. An attacker who can supply ciphertexts to an aggregation endpoint can inject arbitrary values that silently corrupt the total. Paillier itself is unauthenticated, so this is inherent — but the wrapper should at minimum reject values not in `[0, n²)` / not coprime to `n`, and the application must not treat these results as trustworthy.

**Fix:** validate ciphertexts against the key's `n²` range on input; document that ciphertext integrity/authentication is the caller's responsibility (e.g. sign ciphertexts).

### H2 — `pal_get_encryption_key_numbers` index/name ordering contradicts its own docs (`src/lib.rs:38-39`)
The doc comment says `[0 => g, 1 => n]`, but the code inserts `0 => n, 1 => g` (confirmed live: `$result[0] === $result['n']`). The README gives yet another description. This function exists specifically for **interop with other Paillier libraries**; a consumer selecting parameters by numeric index will swap `n` and `g` and produce cross-library ciphertexts that fail or leak. Documentation defect with real crypto-interop consequences.

**Fix:** correct the doc comment to match the code (or vice-versa) and align the README; prefer the named keys and consider dropping the ambiguous numeric ones.

## Medium

### M1 — Production install uses an unoptimized debug build (`README.md:29-33`, committed `target/debug/libpaillier_php.so`)
The README tells users to copy `target/debug/libpaillier_php.so` into `/usr/lib/php/...`, and a 12 MB debug `.so` is committed to git. Debug builds are far slower (compounding the C2 DoS surface — 2.8s per encrypt here) and a committed binary can't be verified against source. `target/` is even in `.gitignore`, so the binary was force-added.

**Fix:** ship `cargo build --release`; remove the committed `.so` from git history; distribute via a verifiable build (CI artifact with checksum) rather than a checked-in blob.

### M2 — Unpinned and forked dependencies (`Cargo.toml:11,13`)
- `ext-php-rs = "*"` accepts *any* future version, including breaking or malicious releases.
- `fast-paillier` is pulled from a personal fork (`github.com/bafta/fast-paillier`) with no rev/tag in `Cargo.toml`. The fork owner can silently change the crypto. (`Cargo.lock` currently pins commit `beb2c448…`, which helps only as long as the lockfile is respected.)

**Fix:** pin `ext-php-rs` to a specific minor version; pin `fast-paillier` to the exact commit in `Cargo.toml`; add `cargo audit`/`cargo deny` to CI. Auditing the fork's diff vs upstream is a recommended follow-up review.

### M3 — Secret key handled as a plaintext string through PHP userland (`pal_generate_keys`, `pal_decrypt*`)
The decryption key travels as a base-36 `p||q` string. It will land in PHP variables, and can leak via logs, stack traces, `var_dump`, opcache, or core dumps; there is no zeroization on the Rust side. Inherent to the string-based API, but worth documenting as a handling requirement, and the intentional `show_keys` test (`src/lib.rs:236-240`) prints keys — ensure no analogous path exists in production error messages.

**Fix:** document secret-handling expectations; avoid logging key material; consider zeroizing sensitive `Integer`/`String` buffers.

## Low / informational

- **L1 — `pal_multiply` by scalar `0` throws** `"Failed to multipy"` (confirmed live) instead of returning an encryption of zero. A legitimate zero weight in an aggregation crashes the request. Handle `factor == 0` explicitly.
- **L2 — Decryption can return a leading-minus base-36 string** (e.g. `pal_multiply(ct,-1)` → `-2s…`, confirmed live). Downstream base-36 parsers that don't expect `-` may break or misparse. Document the signed output, or normalize into `[0, n)`.
- **L3 — Stray untracked file on disk:** `target/debug/.claude/settings.local.json` (grants `Bash(sudo:*)`) exists in the working tree. It is *not* committed and is already covered by the `/target` rule in `.gitignore` (`git check-ignore` confirms), so no gitignore change is needed. Delete it from disk if unwanted; no repo impact.
- **L4 — CI gaps** (`.github/workflows/rust.yml`): no `clippy`, no `cargo audit`, no release build. Add them.
- **L5 — Minor error-oracle surface:** distinct messages (`"Failed to decrypt"` vs `"Bad ciphertext data"` vs per-index errors in `pal_decrypt_array`) reveal which validation stage failed. Low impact for Paillier but worth a uniform error if these are exposed to untrusted callers.
- **Resolved:** the `INT always returns 0` note from commit `142d59e` no longer applies — decryption now returns a base-36 `String` (commit `5207464`).

## Not run (no Rust toolchain on the review host)
`cargo clippy`, `cargo audit`, and `cargo-fuzz` were not runnable on this host. Dynamic testing against the live extension was substituted, covering the parser/DoS/truncation surface those tools would target. Running all three in CI is still recommended; the three parsers (`validate_encryption_key`, `validate_decryption_key`, ciphertext parsing) are the right fuzz targets.

## Top priorities
1. **C1** — fix the `as u32` truncation (silent data corruption).
2. **C2** — bound input sizes (single-call DoS).
3. **H1** — validate ciphertexts / document integrity model.
4. **M1/M2** — release build + pinned dependencies before any production use.
