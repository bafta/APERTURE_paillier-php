/// Thin wrapper over Paillier-rs to make it a PHP module
/// Install the dev environment following the instructions here... https://ext-php.rs/getting-started/installation.html
/// Paillier-rs docs https://crates.io/crates/libpaillier
use std::collections::HashMap;
use ext_php_rs::{info_table_end, info_table_row, info_table_start, prelude::*, zend::ModuleEntry};
use fast_paillier::*;
use fast_paillier::backend::Integer;

#[derive(ZvalConvert, PartialEq, Debug)]
pub enum MsgType {
    Int(i64),
    Str(String),
    None
}

// Input size limits (security review C2). Parsing arbitrarily long base-36
// strings into bignums and then doing modular arithmetic on them lets a single
// call pin a CPU core for minutes, so reject oversized input before any bignum
// is constructed. A 4096-bit modulus is ~793 base-36 chars, so these caps leave
// generous headroom for any plausible key size.
const MAX_KEY_CHARS: usize = 1000; // n, and also p||q which together are about the same size
const MAX_CIPHERTEXT_CHARS: usize = 2000; // ciphertexts live in [0, n²), roughly twice the size of n
const MAX_MSG_CHARS: usize = 1000; // messages must be < n
const MAX_ARRAY_ELEMENTS: usize = 10_000;

/// Generate a random Paillier keypair.
/// @return array [0 => encryption_key, 1 => decryption_key, 'encryption_key' -> encryption_key, 'decryption_key' => decryption_key]
#[php_function]
pub fn pal_generate_keys() -> Result<HashMap<String, String>, &'static str> {
    let Ok(dk) = DecryptionKey::generate(&mut rand_core::OsRng) else { return Err("Failed to generate decryption key") };
    let ek = EncryptionKey::from_n(dk.n().clone());
    let mut keys = HashMap::new();
    keys.insert("0".to_string(), ek.n().to_str_radix(36));
    keys.insert("1".to_string(), format!("{}||{}", dk.p().to_str_radix(36), dk.q().to_str_radix(36)));
    keys.insert("encryption_key".to_string(), ek.n().to_str_radix(36));
    keys.insert("decryption_key".to_string(), format!("{}||{}", dk.p().to_str_radix(36), dk.q().to_str_radix(36)));
    Ok(keys)
}

/// Extract the public parameters (n, g) from an encryption key for interop with other Paillier libraries.
/// Prefer the named keys; the numeric indices are kept for backwards compatibility.
/// @param string $encryption_key Base 36 encoded string containing the encryption key
/// @return array [0 => n, 1 => g, 'n' => n, 'g' => g]
#[php_function]
pub fn pal_get_encryption_key_numbers(encryption_key: String) -> Result<HashMap<String, String>, String> {
    if encryption_key.len() > MAX_KEY_CHARS {
        return Err("Encryption key too long".to_string());
    }
    let Some(n) = Integer::from_str_radix(&encryption_key, 36) else { return Err("Bad encryption key data".to_string()) };
    let g: Integer = n.clone() + 1; // As best I can tell this is a standard optimisation that fast_paillier uses
    let mut numbers = HashMap::new();
    numbers.insert("0".to_string(), n.to_str_radix(36));
    numbers.insert("1".to_string(), g.to_str_radix(36));
    numbers.insert("n".to_string(), n.to_str_radix(36));
    numbers.insert("g".to_string(), g.to_str_radix(36));
    Ok(numbers)
}

/// Encrypt a single message.
/// @param string $encryption_key The encryption key (base-36 encoded)
/// @param int|string $msg An integer or base-36 encoded string to encrypt
/// @return string The ciphertext (base-36 encoded)
#[php_function]
pub fn pal_encrypt(encryption_key: String, msg: MsgType) -> Result<String, String> {
    let ek = validate_encryption_key(encryption_key)?;
    Ok((encrypt_msg(&ek, &msg)?).to_str_radix(36))
}

/// Encrypt an array of messages. Array keys are preserved.
/// @param string $encryption_key The encryption key (base-36 encoded)
/// @param (int|string)[] $msgs Messages to encrypt
/// @return (int|string)[] Ciphertexts (base-36 encoded)
#[php_function]
pub fn pal_encrypt_array(encryption_key: String, msgs: HashMap<String, MsgType>) -> Result<HashMap<String, String>, String> {
    let ek = validate_encryption_key(encryption_key)?;
    if msgs.len() > MAX_ARRAY_ELEMENTS {
        return Err("Too many messages".to_string());
    }
    let mut encrypted: HashMap<String, String> = HashMap::new();
    for (key, msg) in msgs.iter() {
        encrypted.insert(key.clone(), (encrypt_msg(&ek, msg)?).to_str_radix(36));
    }

    Ok(encrypted)
}

fn validate_encryption_key(encryption_key_data: String) -> Result<EncryptionKey, String> {
    if encryption_key_data.len() > MAX_KEY_CHARS {
        return Err("Encryption key too long".to_string());
    }
    let Some(n) = Integer::from_str_radix(&encryption_key_data, 36) else { return Err("Bad encryption key data".to_string()) };
    Ok(EncryptionKey::from_n(n))
}

fn encrypt_msg(ek: &EncryptionKey, msg: &MsgType) -> Result<Ciphertext, String> {
    let msg_data = match msg {
        MsgType::Int(int_val) => Integer::zero() + *int_val, // can't create from<i64> but can add it to zero
        // TODO vvv Which string format do we want? vvv
        //MsgResultType::Str(str_val) => Integer::parse(str_val.as_bytes()).unwrap().complete(),
        MsgType::Str(str_val) => {
            if str_val.len() > MAX_MSG_CHARS {
                return Err("Message too long".to_string());
            }
            match Integer::from_str_radix(str_val, 36) {
                Some(int) => int,
                None => return Err("Bad message data".to_string()),
            }
        },
        MsgType::None => return Err("Bad type".to_string()),
    };
    let Ok((ciphertext, _)) = ek.encrypt_with_random(&mut rand_core::OsRng, &msg_data) else { return Err("Failed to encrypt".to_string()) };
    Ok(ciphertext)
}

/// Decrypt a ciphertext.
/// @param string $decryption_key The decryption key (base-36 encoded)
/// @param string $ct_data The ciphertext (base-36 encoded)
/// @return string The decrypted plaintext (base-36 encoded)
#[php_function]
pub fn pal_decrypt(decryption_key_data: String, ct_data: String) -> Result<String, String> {
    let dk = validate_decryption_key(decryption_key_data)?;
    let ciphertext = parse_ciphertext(&ct_data, dk.encryption_key().nn(), "ciphertext data")?;
    decrypt_ciphertext(&dk, &ciphertext)
}

/// Decrypt an array of ciphertexts. Array keys are preserved.
/// @param string $decryption_key The decryption key (base-36 encoded)
/// @param string[] $ciphertext_data Ciphertexts to decrypt (base-36 encoded)
/// @return string[] Decrypted plaintexts (base-36 encoded)
#[php_function]
pub fn pal_decrypt_array(decryption_key_data: String, ciphertext_data: HashMap<String, String>) -> Result<HashMap<String, String>, String> {
    let dk = validate_decryption_key(decryption_key_data)?;
    if ciphertext_data.len() > MAX_ARRAY_ELEMENTS {
        return Err("Too many ciphertexts".to_string());
    }
    let mut decrypted: HashMap<String, String> = HashMap::new();
    for (key, ct_data) in ciphertext_data.iter() {
        let ciphertext = parse_ciphertext(ct_data, dk.encryption_key().nn(), &format!("ciphertext_data[{}]", key))?;
        decrypted.insert(key.clone(), decrypt_ciphertext(&dk, &ciphertext)?);
    }

    Ok(decrypted)
}

fn validate_decryption_key(decryption_key_data: String) -> Result<DecryptionKey, String> {
    if decryption_key_data.len() > MAX_KEY_CHARS {
        return Err("Decryption key too long".to_string());
    }
    let pq: Vec<&str> = decryption_key_data.split("||").collect();
    if pq.len() != 2 {
        return Err("Bad decryption key data".to_string());
    }
    let Some(p) = Integer::from_str_radix(pq[0], 36) else { return Err("Bad decryption key data (p)".to_string()) };
    let Some(q) = Integer::from_str_radix(pq[1], 36) else { return Err("Bad decryption key data (q)".to_string()) };
    let Ok(dk) = DecryptionKey::from_primes(p, q) else { return Err("Failed to recreate decryption key".to_string()) };
    Ok(dk)
}

fn parse_ciphertext(ct_data: &str, nn: &Integer, label: &str) -> Result<Ciphertext, String> {
    if ct_data.len() > MAX_CIPHERTEXT_CHARS {
        return Err(format!("Too long {}", label));
    }
    let Some(ciphertext) = Ciphertext::from_str_radix(ct_data, 36) else { return Err(format!("Bad {}", label)) };
    // Well-formed ciphertexts are units of Z*_n²: in (0, n²) and coprime to n².
    // fast-paillier checks this in oadd/omul/decrypt too, but checking here means
    // every entry point rejects malformed values up front with a clear error
    // (notably the first element of pal_add_array, which never goes through
    // oadd). NB this cannot detect a forged encryption of an attacker-chosen
    // value - see "Security model" in the README.
    if !ciphertext.in_mult_group_of(nn) {
        return Err(format!("Bad {}", label));
    }
    Ok(ciphertext)
}

fn decrypt_ciphertext(dk: &DecryptionKey, ciphertext: &Ciphertext) -> Result<String, String> {
    let Ok(plaintext) = dk.decrypt(ciphertext) else { return Err("Failed to decrypt".to_string()) };
    Ok(plaintext.to_str_radix(36))
}

/// Add two ciphertexts (homomorphic addition).
/// @param string $encryption_key The encryption key (base-36 encoded)
/// @param string $ct1_data First ciphertext (base-36 encoded)
/// @param string $ct2_data Second ciphertext (base-36 encoded)
/// @return string The encrypted sum (base-36 encoded)
#[php_function]
pub fn pal_add(encryption_key: String, ct1_data: String, ct2_data: String) -> Result<String, String> {
    let ek = validate_encryption_key(encryption_key)?;
    let ciphertext1 = parse_ciphertext(&ct1_data, ek.nn(), "ct1_data")?;
    let ciphertext2 = parse_ciphertext(&ct2_data, ek.nn(), "ct2_data")?;
    let sum = add_ciphertexts(&ek, &ciphertext1, &ciphertext2)?;
    Ok(sum.to_str_radix(36))
}

/// Sum all ciphertexts in an array (homomorphic addition).
/// @param string $encryption_key The encryption key (base-36 encoded)
/// @param string[] $ciphertext_data Ciphertexts to sum (base-36 encoded)
/// @return string The encrypted total (base-36 encoded)
#[php_function]
pub fn pal_add_array(encryption_key: String, ciphertext_data: HashMap<String, String>) -> Result<String, String> {
    let ek = validate_encryption_key(encryption_key)?;
    if ciphertext_data.is_empty() {
        return Err("Nothing to add".to_string());
    }
    if ciphertext_data.len() > MAX_ARRAY_ELEMENTS {
        return Err("Too many ciphertexts".to_string());
    }

    let mut enc_total: Option<Ciphertext> = None;
    for (_, ct_data) in ciphertext_data.iter() {
        let ciphertext = parse_ciphertext(ct_data, ek.nn(), "ciphertext data")?;
        match enc_total {
            Some(curr_total) => enc_total = Some(add_ciphertexts(&ek, &curr_total, &ciphertext)?),
            None => enc_total = Some(ciphertext),
        }
    }

    match enc_total {
        Some(final_total) => Ok(final_total.to_str_radix(36)),
        None => Err("Error adding array".to_string()),
    }
}

fn add_ciphertexts(ek: &EncryptionKey, ciphertext1: &Ciphertext, ciphertext2: &Ciphertext) -> Result<Ciphertext, String> {
    let Ok(sum) = ek.oadd(ciphertext1, ciphertext2) else { return Err("Add failed".to_string()) };
    Ok(sum)
}

/// Multiply a ciphertext by a plaintext scalar (homomorphic scalar multiplication).
/// @param string $encryption_key The encryption key (base-36 encoded)
/// @param string $ct_data The ciphertext (base-36 encoded)
/// @param int $factor The scalar to multiply by
/// @return string The encrypted product (base-36 encoded)
#[php_function]
pub fn pal_multiply(encryption_key: String, ct_data: String, factor: i64) -> Result<String, String> {
    let ek = validate_encryption_key(encryption_key)?;
    let ciphertext = parse_ciphertext(&ct_data, ek.nn(), "ciphertext data")?;
    if factor == 0 {
        // omul rejects a zero scalar (it isn't in the multiplicative group), but a
        // zero weight is a legitimate request: return a fresh encryption of zero
        return Ok(encrypt_msg(&ek, &MsgType::Int(0))?.to_str_radix(36));
    }
    let fac = Integer::zero() + factor; // can't create from<i64> but can add it to zero
    let mult_ciphertext = multiply_ciphertext(&ek, &ciphertext, fac)?;
    Ok(mult_ciphertext.to_str_radix(36))
}

fn multiply_ciphertext(ek: &EncryptionKey, ciphertext: &Ciphertext, factor: Integer) -> Result<Ciphertext, String> {
    let Ok(mult_ciphertext) = ek.omul(&factor, ciphertext) else { return Err("Failed to multiply".to_string()) };
    Ok(mult_ciphertext)
}

pub extern "C" fn php_module_info(_module: *mut ModuleEntry) {
    info_table_start!();
    info_table_row!("Paillier PHP", "enabled");
    info_table_row!("Version", env!("CARGO_PKG_VERSION"));
    info_table_end!();
}

#[php_module]
pub fn get_module(module: ModuleBuilder) -> ModuleBuilder {
    module
        .function(wrap_function!(pal_generate_keys))
        .function(wrap_function!(pal_get_encryption_key_numbers))
        .function(wrap_function!(pal_encrypt))
        .function(wrap_function!(pal_encrypt_array))
        .function(wrap_function!(pal_add))
        .function(wrap_function!(pal_add_array))
        .function(wrap_function!(pal_multiply))
        .function(wrap_function!(pal_decrypt))
        .function(wrap_function!(pal_decrypt_array))
        .info_function(php_module_info)
}

#[cfg(test)]
mod tests {
    use rand_core::RngCore;

    use super::*;

    // Generating a 3072-bit keypair takes over a minute even in release builds, so
    // the tests share one keypair cached in TEST_KEYS_FILE (gitignored; encryption
    // key on the first line, decryption key on the second). The file is created
    // automatically the first time a test needs keys; delete it to force fresh
    // keys. Never use the cached keypair for anything other than tests.
    const TEST_KEYS_FILE: &str = "test_keys.local";

    fn test_keys() -> Result<(EncryptionKey, DecryptionKey), String> {
        let (ek_data, dk_data) = cached_key_data()?;
        let ek = validate_encryption_key(ek_data)?;
        let dk = validate_decryption_key(dk_data)?;
        Ok((ek, dk))
    }

    fn cached_key_data() -> Result<(String, String), String> {
        if let Ok(contents) = std::fs::read_to_string(TEST_KEYS_FILE) {
            let mut lines = contents.lines();
            if let (Some(ek), Some(dk)) = (lines.next(), lines.next()) {
                return Ok((ek.to_string(), dk.to_string()));
            }
        }
        let keys = pal_generate_keys()?;
        let Some(ek) = keys.get("encryption_key") else { return Err("No encryption key".to_string()) };
        let Some(dk) = keys.get("decryption_key") else { return Err("No decryption key".to_string()) };
        let _ = std::fs::write(TEST_KEYS_FILE, format!("{ek}\n{dk}\n"));
        Ok((ek.clone(), dk.clone()))
    }

    #[test]
    fn keys() -> Result<(), String> {
        // Skipped when a cached test keypair exists on disk, because generation is
        // so slow; delete TEST_KEYS_FILE to exercise key generation again.
        if std::path::Path::new(TEST_KEYS_FILE).exists() {
            return Ok(());
        }
        let keys = pal_generate_keys()?;
        let Some(_) = keys.get("0") else { return Err("Missing key 0".to_string()) };
        let Some(_) = keys.get("1") else { return Err("Missing key 1".to_string()) };
        let Some(ek) = keys.get("encryption_key") else { return Err("Missing key encryption_key".to_string()) };
        let Some(dk) = keys.get("decryption_key") else { return Err("Missing key decryption_key".to_string()) };
        // Cache the freshly generated keypair so the other tests can reuse it
        let _ = std::fs::write(TEST_KEYS_FILE, format!("{ek}\n{dk}\n"));
        Ok(())
    }

    #[test]
    #[ignore]
    fn show_keys() -> Result<(), String> {
        let keys = pal_generate_keys()?;
        return Err(format!("{:?}", keys));
    }

    #[test]
    fn encrypt_decrypt() -> Result<(), String> {
        let (ek, dk) = test_keys()?;

        let mut rng = rand_core::OsRng;
        let plain_val = rng.next_u32() as i64;
        let plain_str = (Integer::zero() + plain_val).to_str_radix(36);
        let enc_val = encrypt_msg(&ek, &MsgType::Int(plain_val))?;
        let dec_val = decrypt_ciphertext(&dk, &enc_val)?;
        assert_eq!(plain_str, dec_val);
        Ok(())
    }

    #[test]
    fn enc_add() -> Result<(), String> {
        let (ek, dk) = test_keys()?;

        let mut rng = rand_core::OsRng;
        let plain1 = rng.next_u32() as i64;
        let plain2 = rng.next_u32() as i64;
        let plain_sum = plain1 + plain2;
        let plain_str = (Integer::zero() + plain_sum).to_str_radix(36);

        let enc1 = encrypt_msg(&ek, &MsgType::Int(plain1))?;
        let enc2 = encrypt_msg(&ek, &MsgType::Int(plain2))?;
        let enc_sum = add_ciphertexts(&ek, &enc1, &enc2)?;
        let sum = decrypt_ciphertext(&dk, &enc_sum)?;

        assert_eq!(sum, plain_str, "p1 {plain1} p2 {plain2} psum {plain_sum} sum {sum:?}");
        Ok(())
    }

    #[test]
    fn enc_add_array() -> Result<(), String> {
        let (ek_data, dk_data) = cached_key_data()?;
        let ek = validate_encryption_key(ek_data.clone())?;
        let dk = validate_decryption_key(dk_data)?;

        let mut rng = rand_core::OsRng;
        let plain1 = rng.next_u32() as i64;
        let enc1 = (encrypt_msg(&ek, &MsgType::Int(plain1))?).to_str_radix(36);
        let plain2 = rng.next_u32() as i64;
        let enc2 = (encrypt_msg(&ek, &MsgType::Int(plain2))?).to_str_radix(36);
        let plain3 = rng.next_u32() as i64;
        let enc3 = (encrypt_msg(&ek, &MsgType::Int(plain3))?).to_str_radix(36);
        let plain_sum = plain1 + plain2 + plain3;
        let plain_str = (Integer::zero() + plain_sum).to_str_radix(36);

        let mut ary = HashMap::new();
        ary.insert("1".to_string(), enc1);
        ary.insert("2".to_string(), enc2);
        ary.insert("3".to_string(), enc3);
        let array_sum_data = pal_add_array(ek_data, ary)?;
        let Some(array_sum) = Integer::from_str_radix(&array_sum_data, 36) else { return Err("Bad array sum data".to_string()) };
        let dec_sum = decrypt_ciphertext(&dk, &array_sum)?;
        assert_eq!(plain_str, dec_sum);
        Ok(())
    }

    #[test]
    fn multiply() -> Result<(), String> {
        let (ek, dk) = test_keys()?;

        let mut rng = rand_core::OsRng;
        let plain_val = rng.next_u32() as i64;
        let enc_val = encrypt_msg(&ek, &MsgType::Int(plain_val))?;
        let factor = (rng.next_u32() as u16) as i64;
        let fac = Integer::zero() + factor;
        let plain_str = (fac.clone() * plain_val).to_str_radix(36);
        let mult_val = multiply_ciphertext(&ek, &enc_val, fac)?;
        let dec_val = decrypt_ciphertext(&dk, &mult_val)?;
        assert_eq!(plain_str, dec_val);
        Ok(())
    }

    #[test]
    fn encrypt_decrypt_beyond_u32() -> Result<(), String> {
        // Regression test for C1: values outside 0..=u32::MAX were silently
        // truncated by an `as u32` cast before encryption.
        let (ek, dk) = test_keys()?;

        for plain_val in [-1_i64, -1000000, (u32::MAX as i64) + 1, i64::MAX, i64::MIN] {
            let plain_str = (Integer::zero() + plain_val).to_str_radix(36);
            let enc_val = encrypt_msg(&ek, &MsgType::Int(plain_val))?;
            let dec_val = decrypt_ciphertext(&dk, &enc_val)?;
            assert_eq!(plain_str, dec_val, "round-trip failed for {plain_val}");
        }
        Ok(())
    }

    #[test]
    fn oversized_inputs_rejected() -> Result<(), String> {
        // Regression test for C2: oversized inputs must be rejected before any
        // bignum is built, otherwise a single call can pin a core for minutes.
        let (ek_data, _) = cached_key_data()?;
        let ek = validate_encryption_key(ek_data.clone())?;
        let long_key = "z".repeat(MAX_KEY_CHARS + 1);
        let long_ct = "z".repeat(MAX_CIPHERTEXT_CHARS + 1);
        let long_msg = "z".repeat(MAX_MSG_CHARS + 1);

        assert_eq!(validate_encryption_key(long_key.clone()).unwrap_err(), "Encryption key too long");
        assert_eq!(validate_decryption_key(long_key.clone()).err(), Some("Decryption key too long".to_string()));
        assert_eq!(pal_get_encryption_key_numbers(long_key).unwrap_err(), "Encryption key too long");
        assert_eq!(parse_ciphertext(&long_ct, ek.nn(), "ciphertext data").unwrap_err(), "Too long ciphertext data");
        assert_eq!(encrypt_msg(&ek, &MsgType::Str(long_msg)).unwrap_err(), "Message too long");

        let mut too_many = HashMap::new();
        for i in 0..(MAX_ARRAY_ELEMENTS + 1) {
            too_many.insert(i.to_string(), "1".to_string());
        }
        assert_eq!(pal_add_array(ek_data, too_many).unwrap_err(), "Too many ciphertexts");
        Ok(())
    }

    #[test]
    fn multiply_by_zero() -> Result<(), String> {
        // Regression test for L1: a zero scalar used to throw "Failed to multipy"
        // because omul rejects it; it must return an encryption of zero instead.
        let (ek_data, dk_data) = cached_key_data()?;
        let ek = validate_encryption_key(ek_data.clone())?;
        let dk = validate_decryption_key(dk_data)?;

        let ct = encrypt_msg(&ek, &MsgType::Int(1234))?.to_str_radix(36);
        let zero_ct_data = pal_multiply(ek_data, ct, 0)?;
        let Some(zero_ct) = Integer::from_str_radix(&zero_ct_data, 36) else { return Err("Bad zero ciphertext".to_string()) };
        assert_eq!(decrypt_ciphertext(&dk, &zero_ct)?, "0");
        Ok(())
    }

    #[test]
    fn invalid_ciphertexts_rejected() -> Result<(), String> {
        // Regression test for H1: values that are not units of Z*_n² must be
        // rejected at every entry point, with a uniform error message.
        let (ek_data, dk_data) = cached_key_data()?;
        let ek = validate_encryption_key(ek_data.clone())?;
        let nn_str = ek.nn().to_str_radix(36);

        // Zero, negatives, and values >= n² are not group elements
        for bad in ["0", "-5", nn_str.as_str()] {
            assert_eq!(parse_ciphertext(bad, ek.nn(), "ciphertext data").unwrap_err(), "Bad ciphertext data");
        }
        assert_eq!(pal_decrypt(dk_data, "0".to_string()).unwrap_err(), "Bad ciphertext data");
        // The first element of pal_add_array previously bypassed validation
        // entirely because it was never passed through oadd
        let mut single = HashMap::new();
        single.insert("0".to_string(), "0".to_string());
        assert_eq!(pal_add_array(ek_data, single).unwrap_err(), "Bad ciphertext data");
        Ok(())
    }

    #[test]
    pub fn enc_dec_zero() -> Result<(), String> {
        let (ek, dk) = test_keys()?;

        let plain_zero = 0_i64;
        let plain_str = (Integer::zero() + plain_zero).to_str_radix(36);
        let enc_zero = encrypt_msg(&ek, &MsgType::Int(plain_zero))?;
        let dec_zero = decrypt_ciphertext(&dk, &enc_zero)?;
        assert_eq!(plain_str, dec_zero);
        Ok(())
    }
}
