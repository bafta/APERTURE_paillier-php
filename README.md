# paillier-php

A PHP extension providing [Paillier homomorphic encryption](https://en.wikipedia.org/wiki/Paillier_cryptosystem), built in Rust using [ext-php-rs](https://ext-php.rs/).

Paillier is a partially homomorphic encryption scheme, meaning you can perform arithmetic on encrypted data without decrypting it first. Specifically, given ciphertexts you can:

- **Add** two encrypted values to get an encrypted sum
- **Multiply** an encrypted value by a plaintext scalar

This is useful for privacy-preserving computation -- for example, a server can compute totals over encrypted data without ever seeing the underlying values.

The cryptographic implementation is provided by the [fast-paillier](https://crates.io/crates/fast-paillier) Rust crate (currently using [a fork](https://github.com/bafta/fast-paillier) at v0.3.2 due to an upstream build issue).

This repository is part of the [BFI-funded APERTURE project](https://github.com/bafta/APERTURE).

## Prerequisites

- **Rust** toolchain (install via [rustup](https://rustup.rs/))
- **PHP 8.4+** with development headers
- **ext-php-rs** dev environment -- follow the [installation instructions](https://ext-php.rs/getting-started/installation.html)

## Installation

Build and install the extension (always use a release build in production -- debug builds are drastically slower, e.g. key generation takes 10+ minutes instead of ~1):

```bash
cargo build --release
sudo -E path/to/cargo php install --release
```

Or copy the built shared object into place directly:

```bash
sudo cp ./target/release/libpaillier_php.so /usr/lib/php/20240924/libpaillier_php.so
```

You may also need to add `extension=libpaillier_php.so` to your php.ini although `cargo php install` should have done this.

Pre-built binaries are no longer committed to the repository (a checked-in binary can't be verified against the source). Each CI run on `main` uploads a release-build `libpaillier_php.so` with a SHA-256 checksum as a workflow artifact if you need a build you can trace to a commit.

## Data format

All keys, ciphertexts, and large numeric return values are represented as **base-36 encoded strings**.

### Input size limits

To prevent a single call tying up a CPU core with huge bignum arithmetic, inputs over a maximum size are rejected with an error before being parsed: keys and message strings are limited to 1,000 characters, ciphertexts to 2,000 characters, and arrays to 10,000 elements. The limits comfortably accommodate keys up to 4096 bits (a 4096-bit modulus is ~793 base-36 characters).

## Security model

**Ciphertexts are unauthenticated and malleable by design** -- malleability is exactly what makes the homomorphic operations work. This has consequences your application must handle:

- **Anyone holding the encryption (public) key can construct a valid ciphertext of any value they choose.** No validation can detect this: a forged encryption of an attacker-chosen value is mathematically indistinguishable from an honest one. A homomorphic total is therefore only as trustworthy as the channel each input ciphertext arrived through. If integrity matters, authenticate ciphertexts at the application layer -- e.g. sign or HMAC each ciphertext (and its context: who submitted it, for which aggregation) and verify before including it in any computation.
- **Never expose a decryption oracle.** Paillier is not CCA-secure. If an attacker can submit ciphertexts and observe decryptions (or even distinguishable errors), they can take an honest ciphertext, transform it homomorphically, submit the result, and recover the original plaintext. Only decrypt values whose provenance you trust, and don't reveal decryption results or errors to untrusted parties.
- **What this extension does validate:** input sizes (above), and that every supplied ciphertext is a well-formed group element (in `(0, n²)` and coprime to `n²` for the key in use -- malformed values are rejected with a "Bad ..." error). This catches accidental corruption and ciphertexts paired with the wrong key, not deliberate forgery.
- Decrypted values can be **negative** (a leading `-` on the base-36 string): plaintexts are interpreted in the signed range `(-n/2, n/2]`, so e.g. an encryption of -1 decrypts to `-1`, not `n - 1`.

### Handling the decryption key

The decryption key is an ordinary PHP string containing the prime factors of the modulus (`p||q`, base-36). Anyone who obtains it can decrypt everything ever encrypted under the corresponding encryption key, and neither PHP nor this extension zeroizes it from memory. Treat it like any other high-value secret:

- Load it from a secrets manager or tightly-permissioned config at the point of use -- never hard-code it or commit it to version control.
- Keep it out of anything that persists or is visible elsewhere: logs, exception messages and stack traces (beware exception handlers that dump function arguments), `var_dump`/debug output, APM/error-reporting services, and core dumps.
- Don't send it to processes that only encrypt or aggregate: only the component that actually decrypts needs it. `pal_add`, `pal_add_array` and `pal_multiply` operate with the *encryption* key.
- Be aware that PHP may keep copies of the string in memory (copy-on-write values, opcache, swapped pages) for the lifetime of the worker; on shared or untrusted hosts, run decryption in its own isolated service.

## API

### Key management

```php
/**
 * Generate a random Paillier keypair.
 * @return array [0 => encryption_key, 1 => decryption_key, 'encryption_key' -> encryption_key, 'decryption_key' => decryption_key]
 */
function pal_generate_keys(): array

/**
 * Extract the public parameters (n, g) from an encryption key for interop with other Paillier libraries.
 * Prefer the named keys ('n', 'g'); the numeric indices are kept for backwards compatibility.
 * @param string $encryption_key The encryption key (base-36 encoded)
 * @return array [0 => n, 1 => g, 'n' => n, 'g' => g]
 */
function pal_get_encryption_key_numbers(string $encryption_key): array
```

### Encryption

```php
/**
 * Encrypt a single message.
 * @param string $encryption_key The encryption key (base-36 encoded)
 * @param int|string $msg An integer or base-36 encoded string to encrypt
 * @return string The ciphertext (base-36 encoded)
 */
function pal_encrypt(string $encryption_key, int|string $msg): string

/**
 * Encrypt an array of messages. Array keys are preserved.
 * @param string $encryption_key The encryption key (base-36 encoded)
 * @param (int|string)[] $msgs Messages to encrypt
 * @return (int|string)[] Ciphertexts (base-36 encoded)
 */
function pal_encrypt_array(string $encryption_key, array $msgs): array
```

### Homomorphic operations

```php
/**
 * Add two ciphertexts (homomorphic addition).
 * @param string $encryption_key The encryption key (base-36 encoded)
 * @param string $ct1_data First ciphertext (base-36 encoded)
 * @param string $ct2_data Second ciphertext (base-36 encoded)
 * @return string The encrypted sum (base-36 encoded)
 */
function pal_add(string $encryption_key, string $ct1_data, string $ct2_data): string

/**
 * Sum all ciphertexts in an array (homomorphic addition).
 * @param string $encryption_key The encryption key (base-36 encoded)
 * @param string[] $ciphertext_data Ciphertexts to sum (base-36 encoded)
 * @return string The encrypted total (base-36 encoded)
 */
function pal_add_array(string $encryption_key, array $ciphertext_data): string

/**
 * Multiply a ciphertext by a plaintext scalar (homomorphic scalar multiplication).
 * @param string $encryption_key The encryption key (base-36 encoded)
 * @param string $ct_data The ciphertext (base-36 encoded)
 * @param int $factor The scalar to multiply by
 * @return string The encrypted product (base-36 encoded)
 */
function pal_multiply(string $encryption_key, string $ct_data, int $factor): string
```

### Decryption

```php
/**
 * Decrypt a ciphertext.
 * @param string $decryption_key The decryption key (base-36 encoded)
 * @param string $ct_data The ciphertext (base-36 encoded)
 * @return string The decrypted plaintext (base-36 encoded)
 */
function pal_decrypt(string $decryption_key, string $ct_data): string

/**
 * Decrypt an array of ciphertexts. Array keys are preserved.
 * @param string $decryption_key The decryption key (base-36 encoded)
 * @param string[] $ciphertext_data Ciphertexts to decrypt (base-36 encoded)
 * @return string[] Decrypted plaintexts (base-36 encoded)
 */
function pal_decrypt_array(string $decryption_key, array $ciphertext_data): array
```

## Example

```php
// Generate a keypair
$keys = pal_generate_keys();
$ek = $keys['encryption_key'];
$dk = $keys['decryption_key'];

// Encrypt two values
$enc_a = pal_encrypt($ek, 42);
$enc_b = pal_encrypt($ek, 8);

// Add them while still encrypted
$enc_sum = pal_add($ek, $enc_a, $enc_b);

// Decrypt the result
$sum = pal_decrypt($dk, $enc_sum); // "1e" (50 in base-36)

// Scalar multiplication
$enc_doubled = pal_multiply($ek, $enc_a, 2);
$doubled = pal_decrypt($dk, $enc_doubled); // "2a" (84 in base-36)
```

## Running tests

```bash
cargo test -- --test-threads=1
```
