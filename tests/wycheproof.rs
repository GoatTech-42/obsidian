//! Runs vendored Wycheproof vectors (see tests/wycheproof/SOURCE.md) against the
//! RustCrypto primitives that src/lib.rs calls, at the pinned crate versions.
//!
//! Scope: these check the upstream primitive crates, not the OBS1 envelope.
//! The envelope fixes its AAD to the 8+nonce header, so Wycheproof's per-vector
//! AAD cannot be passed through `seal`/`open`. Mode 0 has no Wycheproof vectors.
//! This is a test of known answers, not a security claim.
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn load(name: &str) -> Value {
    let path = format!("{}/tests/wycheproof/{}", env!("CARGO_MANIFEST_DIR"), name);
    serde_json::from_str(&std::fs::read_to_string(path).expect("read vectors")).expect("json")
}

#[derive(Default, Debug)]
struct Tally {
    total: usize,
    ran: usize,
    passed: usize,
    skipped: usize,
    failed: Vec<String>,
}

impl Tally {
    fn report(&self, label: &str, skips: &str) {
        println!(
            "wycheproof {label}: vectors={} ran={} passed={} failed={} skipped={} ({skips})",
            self.total,
            self.ran,
            self.passed,
            self.failed.len(),
            self.skipped
        );
        assert_eq!(self.ran + self.skipped, self.total, "every vector accounted for");
        assert!(self.failed.is_empty(), "failures: {:?}", self.failed);
    }
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("missing {k}"))
}

/// AEAD vectors: valid ones must encrypt to ct||tag and decrypt back; invalid ones must not decrypt.
fn run_aead<E: Fn(&[u8], &[u8], &[u8], &[u8]) -> Option<Vec<u8>>, D: Fn(&[u8], &[u8], &[u8], &[u8]) -> Option<Vec<u8>>>(
    file: &str,
    key_bits: u64,
    iv_bits: u64,
    enc: E,
    dec: D,
) -> Tally {
    let doc = load(file);
    let mut t = Tally::default();
    for g in doc["testGroups"].as_array().unwrap() {
        let run = g["keySize"] == key_bits && g["ivSize"] == iv_bits && g["tagSize"] == 128;
        for c in g["tests"].as_array().unwrap() {
            t.total += 1;
            if !run {
                t.skipped += 1;
                continue;
            }
            t.ran += 1;
            let id = c["tcId"].as_u64().unwrap();
            let (key, iv, aad, msg) = (hex(s(c, "key")), hex(s(c, "iv")), hex(s(c, "aad")), hex(s(c, "msg")));
            let mut ct = hex(s(c, "ct"));
            ct.extend(hex(s(c, "tag")));
            let ok = match s(c, "result") {
                "valid" => {
                    enc(&key, &iv, &aad, &msg).as_deref() == Some(&ct[..])
                        && dec(&key, &iv, &aad, &ct).as_deref() == Some(&msg[..])
                }
                "invalid" => dec(&key, &iv, &aad, &ct).is_none(),
                other => panic!("unexpected result class {other} in tc {id}"),
            };
            if ok {
                t.passed += 1;
            } else {
                t.failed.push(format!("tcId {id} ({})", s(c, "comment")));
            }
        }
    }
    t
}

#[test]
fn aes_256_gcm_96bit_iv() {
    let enc = |k: &[u8], n: &[u8], a: &[u8], m: &[u8]| {
        Aes256Gcm::new_from_slice(k).unwrap().encrypt(Nonce::from_slice(n), Payload { msg: m, aad: a }).ok()
    };
    let dec = |k: &[u8], n: &[u8], a: &[u8], c: &[u8]| {
        Aes256Gcm::new_from_slice(k).unwrap().decrypt(Nonce::from_slice(n), Payload { msg: c, aad: a }).ok()
    };
    run_aead("aes_gcm_test.json", 256, 96, enc, dec)
        .report("AES-256-GCM", "skipped: 128/192-bit keys and non-96-bit IVs, which Obsidian does not use");
}

#[test]
fn xchacha20_poly1305() {
    let enc = |k: &[u8], n: &[u8], a: &[u8], m: &[u8]| {
        XChaCha20Poly1305::new_from_slice(k).unwrap().encrypt(XNonce::from_slice(n), Payload { msg: m, aad: a }).ok()
    };
    let dec = |k: &[u8], n: &[u8], a: &[u8], c: &[u8]| {
        XChaCha20Poly1305::new_from_slice(k).unwrap().decrypt(XNonce::from_slice(n), Payload { msg: c, aad: a }).ok()
    };
    run_aead("xchacha20_poly1305_test.json", 256, 192, enc, dec)
        .report("XChaCha20-Poly1305", "skipped: non-192-bit IV groups; the crate's XNonce is fixed at 24 bytes");
}

#[test]
fn hmac_sha256() {
    let doc = load("hmac_sha256_test.json");
    let mut t = Tally::default();
    for g in doc["testGroups"].as_array().unwrap() {
        let full = g["tagSize"] == 256;
        for c in g["tests"].as_array().unwrap() {
            t.total += 1;
            // Obsidian only ever compares full 32-byte tags.
            if !full {
                t.skipped += 1;
                continue;
            }
            t.ran += 1;
            let id = c["tcId"].as_u64().unwrap();
            let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&hex(s(c, "key"))).expect("any key length");
            m.update(&hex(s(c, "msg")));
            let ok = match s(c, "result") {
                "valid" => m.verify_slice(&hex(s(c, "tag"))).is_ok(),
                "invalid" => m.verify_slice(&hex(s(c, "tag"))).is_err(),
                other => panic!("unexpected result class {other}"),
            };
            if ok {
                t.passed += 1;
            } else {
                t.failed.push(format!("tcId {id} ({})", s(c, "comment")));
            }
        }
    }
    t.report("HMAC-SHA256", "skipped: truncated 128-bit tag groups, which Obsidian does not use");
}

#[test]
fn hkdf_sha256() {
    let doc = load("hkdf_sha256_test.json");
    let mut t = Tally::default();
    for g in doc["testGroups"].as_array().unwrap() {
        for c in g["tests"].as_array().unwrap() {
            t.total += 1;
            t.ran += 1;
            let id = c["tcId"].as_u64().unwrap();
            let (ikm, salt, info) = (hex(s(c, "ikm")), hex(s(c, "salt")), hex(s(c, "info")));
            let size = c["size"].as_u64().unwrap() as usize;
            let mut out = vec![0u8; size];
            let res = Hkdf::<Sha256>::new(Some(&salt), &ikm).expand(&info, &mut out);
            let ok = match s(c, "result") {
                "valid" => res.is_ok() && out == hex(s(c, "okm")),
                "invalid" => res.is_err(),
                other => panic!("unexpected result class {other}"),
            };
            if ok {
                t.passed += 1;
            } else {
                t.failed.push(format!("tcId {id} ({})", s(c, "comment")));
            }
        }
    }
    t.report("HKDF-SHA256", "none skipped; Obsidian itself only requests 64 bytes");
}
