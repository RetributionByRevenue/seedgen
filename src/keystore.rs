//! The "xchain-keystore" file format used by THORSwap (SwapKit), Asgardex and
//! other THORChain wallets: the seed phrase encrypted with AES-128-CTR under a
//! key stretched from the password with PBKDF2-HMAC-SHA256, plus a BLAKE2b-256
//! check value over the second half of the key and the ciphertext.

use aes::Aes128;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use ctr::cipher::{KeyIvInit, StreamCipher};
use pbkdf2::pbkdf2_hmac;
use serde_json::{json, Value};
use sha2::Sha256;
use zeroize::Zeroize;

type Aes128Ctr = ctr::Ctr128BE<Aes128>;
type Blake2b256 = Blake2b<U32>;

const ITERATIONS: u32 = 262_144;
const META: &str = "xchain-keystore";

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        return Err("keystore contains invalid hex".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "keystore contains invalid hex".to_string()))
        .collect()
}

fn mac(key: &[u8; 32], ciphertext: &[u8]) -> String {
    let mut h = Blake2b256::new();
    h.update(&key[16..]);
    h.update(ciphertext);
    to_hex(&h.finalize())
}

fn uuid_v4(mut b: [u8; 16]) -> String {
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = to_hex(&b);
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

/// Encrypt with caller-supplied randomness: 32-byte salt, 16-byte IV, 16-byte id.
pub fn encrypt_with(phrase: &str, password: &str, salt: &[u8; 32], iv: &[u8; 16], id: [u8; 16]) -> String {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, ITERATIONS, &mut key);
    let mut ciphertext = phrase.as_bytes().to_vec();
    Aes128Ctr::new(key[..16].into(), iv.into()).apply_keystream(&mut ciphertext);
    let mac = mac(&key, &ciphertext);
    key.zeroize();

    let keystore = json!({
        "crypto": {
            "cipher": "aes-128-ctr",
            "ciphertext": to_hex(&ciphertext),
            "cipherparams": { "iv": to_hex(iv) },
            "kdf": "pbkdf2",
            "kdfparams": {
                "prf": "hmac-sha256",
                "dklen": 32,
                "salt": to_hex(salt),
                "c": ITERATIONS,
            },
            "mac": mac,
        },
        "id": uuid_v4(id),
        "version": 1,
        "meta": META,
    });
    serde_json::to_string_pretty(&keystore).expect("serialisable") + "\n"
}

pub fn encrypt(phrase: &str, password: &str) -> Result<String, String> {
    let mut rnd = [0u8; 64];
    getrandom::getrandom(&mut rnd).map_err(|e| format!("could not read OS randomness: {e}"))?;
    let salt: [u8; 32] = rnd[..32].try_into().unwrap();
    let iv: [u8; 16] = rnd[32..48].try_into().unwrap();
    let id: [u8; 16] = rnd[48..].try_into().unwrap();
    Ok(encrypt_with(phrase, password, &salt, &iv, id))
}

pub fn decrypt(keystore: &str, password: &str) -> Result<String, String> {
    let v: Value = serde_json::from_str(keystore).map_err(|e| format!("keystore is not valid JSON: {e}"))?;
    let text = |v: &Value, name: &str| -> Result<String, String> {
        v.get(name)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| format!("keystore is missing \"{name}\""))
    };
    if v.get("version").and_then(Value::as_u64) != Some(1) {
        return Err("unsupported keystore version (expected 1)".into());
    }
    let crypto = v.get("crypto").ok_or("keystore is missing \"crypto\"")?;
    let params = crypto.get("kdfparams").ok_or("keystore is missing \"kdfparams\"")?;
    if text(crypto, "cipher")? != "aes-128-ctr" || text(crypto, "kdf")? != "pbkdf2" || text(params, "prf")? != "hmac-sha256" {
        return Err("unsupported keystore cipher or key derivation".into());
    }
    if params.get("dklen").and_then(Value::as_u64) != Some(32) {
        return Err("unsupported keystore key length (expected 32)".into());
    }
    let rounds = params
        .get("c")
        .and_then(Value::as_u64)
        .filter(|c| (1..=u32::MAX as u64).contains(c))
        .ok_or("keystore has an invalid iteration count")? as u32;
    let salt = from_hex(&text(params, "salt")?)?;
    let iv = from_hex(&text(crypto.get("cipherparams").ok_or("keystore is missing \"cipherparams\"")?, "iv")?)?;
    let iv: [u8; 16] = iv.try_into().map_err(|_| "keystore IV must be 16 bytes".to_string())?;
    let mut ciphertext = from_hex(&text(crypto, "ciphertext")?)?;

    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, rounds, &mut key);
    if mac(&key, &ciphertext) != text(crypto, "mac")?.to_lowercase() {
        key.zeroize();
        return Err("wrong password (or the keystore is damaged)".into());
    }
    Aes128Ctr::new(key[..16].into(), (&iv).into()).apply_keystream(&mut ciphertext);
    key.zeroize();
    String::from_utf8(ciphertext).map_err(|_| "keystore did not decrypt to text".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHRASE: &str = "test test test test test test test test test test test junk";

    #[test]
    fn round_trip() {
        let ks = encrypt(PHRASE, "hunter2").unwrap();
        assert_eq!(decrypt(&ks, "hunter2").unwrap(), PHRASE);
        assert!(decrypt(&ks, "hunter3").is_err());
    }

    // Produced by an independent Python implementation of SwapKit's
    // encryptToKeyStore (hashlib PBKDF2 and BLAKE2b, AES-CTR from `cryptography`).
    #[test]
    fn reference_vector() {
        let salt: [u8; 32] = std::array::from_fn(|i| i as u8);
        let iv: [u8; 16] = std::array::from_fn(|i| 100 + i as u8);
        let ks = encrypt_with(PHRASE, "correct horse", &salt, &iv, [0; 16]);
        let v: Value = serde_json::from_str(&ks).unwrap();
        assert_eq!(
            v["crypto"]["ciphertext"],
            "ad072cf545e57798bc0e4a07974f9c6f39bac76a1a435827089eb30d1bd034a4502860f5de6656bf45bc8958e0edcc53a771e8e8e5a86673e4932e"
        );
        assert_eq!(v["crypto"]["mac"], "a766f7152bc564a0533e58fbaefd35d0776f9b8723f9f5ebc9a26a2607921f57");
        assert_eq!(v["meta"], "xchain-keystore");
        assert_eq!(decrypt(&ks, "correct horse").unwrap(), PHRASE);
    }
}
