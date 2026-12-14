//! Known-answer tests: every cryptographic primitive BQPCoin uses, checked
//! against vectors published by the algorithm's designers or by NIST,
//! extracted from pinned upstream commits by `scripts/extract_kats.py` into
//! `tests/data/kat/` (each file records its source URL and SHA-256).
//!
//! | Primitive | Used for | Vectors |
//! |---|---|---|
//! | SLH-DSA-SHAKE-128f/128s/192s/256s (FIPS 205) | consensus signatures, node identities | NIST ACVP keyGen, sigGen, sigVer |
//! | SHAKE256 (FIPS 202) | every consensus hash, PoW, key derivation | NIST ACVP SHAKE-256 |
//! | ChaCha20-Poly1305 (RFC 8439) | P2P transport records | Wycheproof |
//! | Argon2id (RFC 9106) | the wallet file's passphrase key | the reference implementation's KATs |
//! | FrodoKEM-976-SHAKE | P2P key exchange (with HQC) | the FrodoKEM team's KAT |
//! | HQC-192 | P2P key exchange (with FrodoKEM) | the HQC team's KATs, and the crate's |
//!
//! LMS (SP 800-208) has its own: `tests/lms.rs` (RFC 8554 and NIST ACVP).
//!
//! What an implementation produces (keys, ciphertexts, signatures) is
//! vendored as the SHA-256 of the expected bytes; inputs are whole.

use bqpcoin::crypto::{KeyPair, PublicKey, SigScheme};
use bqpcoin::hash::from_hex;
use serde_json::Value;
use sha2::{Digest, Sha256};

fn load(name: &str) -> Value {
    let path = format!("{}/tests/data/kat/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn hex(v: &Value) -> Vec<u8> {
    from_hex(v.as_str().unwrap()).unwrap()
}

fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

fn scheme(set: &str) -> SigScheme {
    match set {
        "SLH-DSA-SHAKE-128f" => SigScheme::SlhDsaShake128f,
        "SLH-DSA-SHAKE-128s" => SigScheme::SlhDsaShake128s,
        "SLH-DSA-SHAKE-192s" => SigScheme::SlhDsaShake192s,
        "SLH-DSA-SHAKE-256s" => SigScheme::SlhDsaShake256s,
        other => panic!("not a parameter set BQPCoin uses: {other}"),
    }
}

/// FIPS 205 key generation from its three seeds, through BQPCoin's own key
/// type: 10 NIST cases for each of the four parameter sets.
#[test]
fn slh_dsa_key_generation() {
    let v = load("slh_dsa.json");
    let cases = v["keyGen"].as_array().unwrap();
    assert_eq!(cases.len(), 40);
    for t in cases {
        let s = scheme(t["set"].as_str().unwrap());
        let kp = KeyPair::from_fips205_seeds(
            s,
            &hex(&t["skSeed"]),
            &hex(&t["skPrf"]),
            &hex(&t["pkSeed"]),
        );
        assert_eq!(kp.public_key().bytes, hex(&t["pk"]), "tcId {}", t["tcId"]);
    }
}

/// Signing as BQPCoin signs: FIPS 205's external ("pure") interface with a
/// context. Deterministic signing (BQPCoin's) goes through its own key type;
/// the hedged variant, with NIST's additional randomness, through the crate.
/// Each signature is compared with NIST's (by digest), and verifies.
#[test]
fn slh_dsa_signing() {
    let v = load("slh_dsa.json");
    let cases = v["sigGen"].as_array().unwrap();
    assert_eq!(cases.len(), 56);
    for t in cases {
        let s = scheme(t["set"].as_str().unwrap());
        let (sk, msg, ctx) = (hex(&t["sk"]), hex(&t["message"]), hex(&t["context"]));
        let n = s.n();
        let pk = PublicKey {
            scheme: s,
            bytes: sk[2 * n..].to_vec(),
        };
        let sig = if t["deterministic"].as_bool().unwrap() {
            let kp = KeyPair::from_fips205_seeds(s, &sk[..n], &sk[n..2 * n], &sk[2 * n..3 * n]);
            assert_eq!(kp.public_key(), &pk);
            kp.sign_with_context(&ctx, &msg)
        } else {
            hedged(s, &sk, &msg, &ctx, &hex(&t["additionalRandomness"]))
        };
        assert_eq!(sig.len() as u64, t["signatureLen"].as_u64().unwrap());
        assert_eq!(
            sha256_hex(&sig),
            t["signatureSha256"].as_str().unwrap(),
            "tcId {}",
            t["tcId"]
        );
        assert!(pk.verify_with_context(&ctx, &msg, &sig));
    }
}

fn hedged(s: SigScheme, sk: &[u8], msg: &[u8], ctx: &[u8], rand: &[u8]) -> Vec<u8> {
    use slh_dsa::{Shake128f, Shake128s, Shake192s, Shake256s, SigningKey};
    fn go<P: slh_dsa::ParameterSet>(sk: &[u8], msg: &[u8], ctx: &[u8], rand: &[u8]) -> Vec<u8> {
        SigningKey::<P>::try_from(sk)
            .unwrap()
            .try_sign_with_context(msg, ctx, Some(rand))
            .unwrap()
            .to_vec()
    }
    match s {
        SigScheme::SlhDsaShake128f => go::<Shake128f>(sk, msg, ctx, rand),
        SigScheme::SlhDsaShake128s => go::<Shake128s>(sk, msg, ctx, rand),
        SigScheme::SlhDsaShake192s => go::<Shake192s>(sk, msg, ctx, rand),
        SigScheme::SlhDsaShake256s => go::<Shake256s>(sk, msg, ctx, rand),
        _ => unreachable!(),
    }
}

/// Verification through BQPCoin's own key type: per parameter set, a valid
/// signature, and ones NIST modified in R, the FORS signature or the
/// hypertree signature, or whose message was modified, which must fail.
/// A signature one byte short or long fails on its length alone.
#[test]
fn slh_dsa_verification() {
    let v = load("slh_dsa.json");
    let cases = v["sigVer"].as_array().unwrap();
    assert_eq!(cases.len(), 20);
    for t in cases {
        let pk = PublicKey {
            scheme: scheme(t["set"].as_str().unwrap()),
            bytes: hex(&t["pk"]),
        };
        let (msg, ctx, sig) = (hex(&t["message"]), hex(&t["context"]), hex(&t["signature"]));
        assert_eq!(
            pk.verify_with_context(&ctx, &msg, &sig),
            t["testPassed"].as_bool().unwrap(),
            "tcId {} ({})",
            t["tcId"],
            t["reason"]
        );
        if t["testPassed"].as_bool().unwrap() {
            let mut long = sig.clone();
            long.push(0);
            assert!(!pk.verify_with_context(&ctx, &msg, &long));
            assert!(!pk.verify_with_context(&ctx, &msg, &sig[..sig.len() - 1]));
        }
    }
}

/// SHAKE256, as the `shake` crate computes it for every hash BQPCoin takes:
/// NIST's AFT cases whose input and output are whole bytes (41 of its
/// 237: most of its outputs are a bit-length not a multiple of 8).
#[test]
fn shake256() {
    use shake::{ExtendableOutput, Shake256, Update, XofReader};
    let v = load("shake256.json");
    let cases = v["AFT"].as_array().unwrap();
    assert_eq!(cases.len(), 41);
    for t in cases {
        let md = hex(&t["md"]);
        let mut h = Shake256::default();
        h.update(&hex(&t["msg"]));
        let mut out = vec![0u8; md.len()];
        h.finalize_xof().read(&mut out);
        assert_eq!(out, md, "tcId {}", t["tcId"]);
    }
}

/// ChaCha20-Poly1305 as the transport uses it: every Wycheproof case with a
/// 96-bit nonce (the only size the AEAD takes) encrypts to the expected
/// ciphertext and tag when valid, and decrypts only when valid.
#[test]
fn chacha20_poly1305() {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};
    let v = load("chacha20_poly1305.json");
    let mut checked = 0;
    for t in v["tests"].as_array().unwrap() {
        let iv = hex(&t["iv"]);
        if iv.len() != 12 {
            // Other nonce sizes don't exist for this AEAD (Wycheproof marks
            // them invalid): its API can't be given one.
            assert_eq!(t["result"], "invalid", "tcId {}", t["tcId"]);
            continue;
        }
        let aead = ChaCha20Poly1305::new_from_slice(&hex(&t["key"])).unwrap();
        let (aad, msg) = (hex(&t["aad"]), hex(&t["msg"]));
        let mut sealed = hex(&t["ct"]);
        sealed.extend(hex(&t["tag"]));
        let nonce = &Nonce::try_from(&iv[..]).unwrap();
        let opened = aead.decrypt(
            nonce,
            Payload {
                msg: &sealed,
                aad: &aad,
            },
        );
        match t["result"].as_str().unwrap() {
            "valid" => {
                let enc = aead
                    .encrypt(
                        nonce,
                        Payload {
                            msg: &msg,
                            aad: &aad,
                        },
                    )
                    .unwrap();
                assert_eq!(enc, sealed, "tcId {}", t["tcId"]);
                assert_eq!(opened.unwrap(), msg, "tcId {}", t["tcId"]);
            }
            "invalid" => assert!(opened.is_err(), "tcId {}: {}", t["tcId"], t["comment"]),
            other => panic!("tcId {}: result {other}", t["tcId"]),
        }
        checked += 1;
    }
    assert!(checked >= 300);
}

/// The Argon2id primitive (version 0x13), run directly through the crate:
/// RFC 9106's vector (m = 32 KiB, t = 3, p = 4, with a secret and associated
/// data), and the eight hashes the reference implementation's test.c checks
/// (no secret or data; m = 64 MiB with t = 1, 2 or 4, and smaller m). None
/// uses the wallet's default parameters: `wallet_key_derivation` below
/// covers those, through the wallet's own code.
#[test]
fn argon2id() {
    use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
    let v = load("argon2id.json");
    let r = &v["rfc9106"];
    let params = ParamsBuilder::new()
        .m_cost(r["m_kib"].as_u64().unwrap() as u32)
        .t_cost(r["t"].as_u64().unwrap() as u32)
        .p_cost(r["p"].as_u64().unwrap() as u32)
        .output_len(32)
        .data(AssociatedData::new(&hex(&r["ad"])).unwrap())
        .build()
        .unwrap();
    let secret = hex(&r["secret"]);
    let a = Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut out = [0u8; 32];
    a.hash_password_into(&hex(&r["password"]), &hex(&r["salt"]), &mut out)
        .unwrap();
    assert_eq!(out.to_vec(), hex(&r["tag"]), "RFC 9106");
    let cases = v["hashtest"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for t in cases {
        let params = argon2::Params::new(
            t["m_kib"].as_u64().unwrap() as u32,
            t["t"].as_u64().unwrap() as u32,
            t["p"].as_u64().unwrap() as u32,
            Some(32),
        )
        .unwrap();
        let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; 32];
        a.hash_password_into(
            t["password"].as_str().unwrap().as_bytes(),
            t["salt"].as_str().unwrap().as_bytes(),
            &mut out,
        )
        .unwrap();
        assert_eq!(out.to_vec(), hex(&t["tag"]), "{t}");
    }
}

/// The wallet's own key derivation (`wallet_file::derive_key`) with its
/// default parameters, `KdfParams::DEFAULT` (64 MiB, 3 passes, 1 lane).
/// The expected key was computed independently, with the P-H-C reference C
/// implementation (as bundled by argon2-cffi-bindings 26.2.0, through
/// argon2-cffi 23.1.0's `hash_secret_raw`, type ID, version 19, 32 bytes),
/// which reproduces test.c's (t = 2, 64 MiB) vector `09316115…` too.
#[test]
fn wallet_key_derivation() {
    use bqpcoin::wallet_file::{KdfParams, derive_key};
    assert_eq!(
        (
            KdfParams::DEFAULT.m_cost,
            KdfParams::DEFAULT.t_cost,
            KdfParams::DEFAULT.p_cost
        ),
        (65_536, 3, 1)
    );
    let salt: [u8; 32] = core::array::from_fn(|i| i as u8);
    let key = derive_key(b"correct horse battery staple", &salt, KdfParams::DEFAULT).unwrap();
    assert_eq!(
        key.to_vec(),
        from_hex("6ed12d7d594a6ae56c7ad1725982ae0d41317bd2b239dd1e0916d913d4da0757").unwrap()
    );
}

/// NIST's deterministic random bit generator for KAT files (AES-256 in CTR
/// mode, `randombytes` in the reference implementations' rng.c).
struct NistDrbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl NistDrbg {
    fn new(seed: &[u8]) -> Self {
        let mut d = NistDrbg {
            key: [0; 32],
            v: [0; 16],
        };
        d.update(Some(seed));
        d
    }

    fn block(&mut self) -> [u8; 16] {
        use aes::cipher::{BlockEncrypt, KeyInit};
        for b in self.v.iter_mut().rev() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
        let mut out = aes::cipher::generic_array::GenericArray::from(self.v);
        aes::Aes256::new_from_slice(&self.key)
            .unwrap()
            .encrypt_block(&mut out);
        out.into()
    }

    fn update(&mut self, provided: Option<&[u8]>) {
        let mut temp = [0u8; 48];
        for chunk in temp.chunks_mut(16) {
            chunk.copy_from_slice(&self.block());
        }
        if let Some(p) = provided {
            for (t, x) in temp.iter_mut().zip(p) {
                *t ^= x;
            }
        }
        self.key.copy_from_slice(&temp[..32]);
        self.v.copy_from_slice(&temp[32..]);
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n + 16);
        while out.len() < n {
            out.extend(self.block());
        }
        out.truncate(n);
        self.update(None);
        out
    }
}

/// FrodoKEM-976-SHAKE, the transport's lattice KEM: all 100 cases of the
/// FrodoKEM team's KAT. Each case's randomness is NIST's DRBG from its seed,
/// one draw for the key pair (s ‖ seedSE ‖ z) and one for encapsulation
/// (μ ‖ salt), as the reference implementation draws it.
#[test]
fn frodokem_976_shake() {
    use frodo_kem_rs::Algorithm;
    let alg = Algorithm::FrodoKem976Shake;
    let p = alg.params();
    let v = load("frodokem976shake.json");
    let cases = v["tests"].as_array().unwrap();
    assert_eq!(cases.len(), 100);
    for t in cases {
        let c = &t["count"];
        let mut drbg = NistDrbg::new(&hex(&t["seed"]));
        let (ek, dk) = alg
            .generate_keypair_from_seed(drbg.bytes(p.key_seed_length))
            .unwrap();
        assert_eq!(
            sha256_hex(ek.value()),
            t["pkSha256"].as_str().unwrap(),
            "count {c}"
        );
        assert_eq!(
            sha256_hex(dk.value()),
            t["skSha256"].as_str().unwrap(),
            "count {c}"
        );
        let r = drbg.bytes(p.message_length + p.salt_length);
        let (ct, ss) = ek
            .encapsulate(&r[..p.message_length], &r[p.message_length..])
            .unwrap();
        assert_eq!(
            sha256_hex(ct.value()),
            t["ctSha256"].as_str().unwrap(),
            "count {c}"
        );
        assert_eq!(ss.value(), &hex(&t["ss"])[..], "count {c}");
        let (back, _) = dk.decapsulate(&ct).unwrap();
        assert_eq!(back.value(), ss.value(), "count {c}");
    }
}

/// The KAT randomness this harness uses: SHAKE256 of the case's seed and a
/// 0x00 domain byte, read as one stream for key generation and then
/// encapsulation. It reproduces the KAT the crate ships; whether it is how
/// the v5.0.0 and v5.1.0 reference KAT generators expand their seeds hasn't
/// been established (see the test below).
struct HqcKatRng(shake::Shake256Reader);

impl HqcKatRng {
    fn new(seed: &[u8]) -> Self {
        use shake::{ExtendableOutput, Update};
        let mut h = shake::Shake256::default();
        h.update(seed);
        h.update(&[0x00]);
        HqcKatRng(h.finalize_xof())
    }
}

impl rand::TryRng for HqcKatRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        use shake::XofReader;
        self.0.read(dest);
        Ok(())
    }
}

impl rand::TryCryptoRng for HqcKatRng {}

/// One HQC-192 KAT case run through the crate: digests of its key pair and
/// ciphertext, and its shared secret.
fn hqc_case(seed: &[u8]) -> (String, String, String, Vec<u8>) {
    let mut rng = HqcKatRng::new(seed);
    let (ek, dk) = hqc_kem::hqc192::generate_key(&mut rng);
    let (ct, ss) = ek.encapsulate(&mut rng);
    assert_eq!(dk.decapsulate(&ct).as_ref(), ss.as_ref());
    (
        sha256_hex(ek.as_ref()),
        sha256_hex(dk.as_ref()),
        sha256_hex(ct.as_ref()),
        ss.as_ref().to_vec(),
    )
}

/// HQC-192, the transport's code-based KEM. What this establishes:
///
/// * the crate reproduces, in every output of all 100 cases, the KAT it
///   ships (which it attributes to reference commit 161cd4f, 2026-02-10,
///   not in the published repository);
/// * run through this harness from the same seeds, its outputs differ from
///   the HQC team's v5.0.0 and v5.1.0 KATs in every output of every case.
///
/// What it doesn't establish: that the crate's algorithm differs from those
/// releases (a KAT generator that expands or consumes its seed differently
/// would change every output too), or anything about interoperability, which
/// would need keys and ciphertexts exchanged with a reference
/// implementation. docs/REVIEW.md §3.1 records this as open. The test pins
/// the observed state, so a crate update that changes it is noticed.
#[test]
fn hqc_192_against_the_reference_kats() {
    let v500 = load("hqc192_v5.0.0.json");
    let v510 = load("hqc192_v5.1.0.json");
    let krate = load("hqc192_crate.json");
    let (a, b, k) = (
        v500["tests"].as_array().unwrap(),
        v510["tests"].as_array().unwrap(),
        krate["tests"].as_array().unwrap(),
    );
    assert_eq!((a.len(), b.len(), k.len()), (100, 100, 100));
    let field = |v: &Value, f: &str| v[f].as_str().unwrap().to_string();
    for i in 0..100 {
        // The crate's own KAT: v5.0.0's seeds, every output matching.
        assert_eq!(k[i]["seed"], a[i]["seed"]);
        let (pk, sk, ct, ss) = hqc_case(&hex(&k[i]["seed"]));
        assert_eq!(pk, field(&k[i], "pkSha256"), "crate count {i}: pk");
        assert_eq!(sk, field(&k[i], "skSha256"), "crate count {i}: sk");
        assert_eq!(ct, field(&k[i], "ctSha256"), "crate count {i}: ct");
        assert_eq!(ss, hex(&k[i]["ss"]), "crate count {i}: ss");
        // The published releases, under this harness: nothing matches.
        for (name, r) in [("v5.0.0", &a[i]), ("v5.1.0", &b[i])] {
            let (pk, sk, ct, ss) = hqc_case(&hex(&r["seed"]));
            assert_ne!(pk, field(r, "pkSha256"), "{name} count {i}: pk now matches");
            assert_ne!(sk, field(r, "skSha256"), "{name} count {i}: sk now matches");
            assert_ne!(ct, field(r, "ctSha256"), "{name} count {i}: ct now matches");
            assert_ne!(ss, hex(&r["ss"]), "{name} count {i}: ss now matches");
        }
    }
}
