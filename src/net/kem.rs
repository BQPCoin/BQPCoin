//! Key encapsulation for the P2P transport: FrodoKEM-976-SHAKE (plain,
//! unstructured LWE).
//!
//! Until P2P protocol 6 this was a hybrid with HQC-192, secure while either
//! KEM held. PR #41 found that the HQC implementation (`hqc-kem`
//! 0.1.0-rc.0) can't be shown to match any published HQC, while FrodoKEM
//! matches all 100 cases of its team's KAT; mainnet's decision record
//! (docs/MAINNET.md) dropped HQC. FrodoKEM is the conservative choice of
//! the two: no ring or module structure for an attack to use. Only the
//! transport uses it; consensus never depends on it, and a failure costs
//! privacy, never funds.
//!
//! The session secret:
//!
//! ```text
//! K = SHAKE256("BQPCOIN/p2p-kem/v2", lengths ‖ ss ‖ ct ‖ pk)
//! ```
//!
//! FrodoKEM is already IND-CCA (Fujisaki–Okamoto, implicit rejection);
//! hashing the ciphertext and public key into `K` as well binds the secret
//! to this exchange, as the hybrid's combiner did.

use crate::hash::{Hash512, tagged_hash};
use frodo_kem_rs::Algorithm;

const FRODO: Algorithm = Algorithm::FrodoKem976Shake;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KemError {
    BadLength,
    Frodo,
}

impl std::fmt::Display for KemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for KemError {}

/// A serialized FrodoKEM-976-SHAKE public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KemPublicKey(pub Vec<u8>);

/// A serialized FrodoKEM-976-SHAKE ciphertext (salted variant).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KemCiphertext(pub Vec<u8>);

fn random_vec(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("OS randomness unavailable");
    b
}

/// An ephemeral key pair, used for exactly one handshake. The secret key is
/// zeroised on drop by the underlying crate.
pub struct EphemeralKeyPair {
    dk: frodo_kem_rs::DecryptionKey,
    public: KemPublicKey,
}

impl EphemeralKeyPair {
    pub fn generate() -> Self {
        let seed = random_vec(FRODO.params().key_seed_length);
        let (ek, dk) = FRODO
            .generate_keypair_from_seed(&seed)
            .expect("seed length from params");
        EphemeralKeyPair {
            dk,
            public: KemPublicKey(ek.as_ref().to_vec()),
        }
    }

    pub fn public(&self) -> &KemPublicKey {
        &self.public
    }

    /// Recover the session secret. FrodoKEM uses implicit rejection, so a
    /// malformed-but-well-sized ciphertext yields an unrelated secret
    /// rather than an error; the mismatch then surfaces as an AEAD failure,
    /// with no decryption-failure oracle.
    pub fn decapsulate(&self, ct: &KemCiphertext) -> Result<Hash512, KemError> {
        let fct = FRODO
            .ciphertext_from_bytes(&ct.0)
            .map_err(|_| KemError::BadLength)?;
        let (ss, _msg) = self.dk.decapsulate(&fct).map_err(|_| KemError::Frodo)?;
        Ok(derive(ss.as_ref(), ct, &self.public))
    }
}

/// Encapsulate to a peer's ephemeral public key.
pub fn encapsulate(pk: &KemPublicKey) -> Result<(KemCiphertext, Hash512), KemError> {
    let ek = FRODO
        .encryption_key_from_bytes(&pk.0)
        .map_err(|_| KemError::BadLength)?;
    let p = FRODO.params();
    let (fct, ss) = FRODO
        .encapsulate(&ek, random_vec(p.message_length), random_vec(p.salt_length))
        .map_err(|_| KemError::Frodo)?;
    let ct = KemCiphertext(fct.as_ref().to_vec());
    let k = derive(ss.as_ref(), &ct, pk);
    Ok((ct, k))
}

fn derive(ss: &[u8], ct: &KemCiphertext, pk: &KemPublicKey) -> Hash512 {
    let lens: Vec<u8> = [ss.len(), ct.0.len(), pk.0.len()]
        .iter()
        .flat_map(|l| (*l as u32).to_le_bytes())
        .collect();
    tagged_hash("BQPCOIN/p2p-kem/v2", &[&lens, ss, &ct.0, &pk.0])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_sizes() {
        let kp = EphemeralKeyPair::generate();
        let (ct, k1) = encapsulate(kp.public()).unwrap();
        assert_eq!(kp.decapsulate(&ct).unwrap(), k1);
        assert_eq!(kp.public().0.len(), 15_632);
        // FrodoKEM-976 (salted variant): 15,744 B + 48 B salt.
        assert_eq!(ct.0.len(), 15_792);
    }

    #[test]
    fn tampering_changes_the_secret_and_a_bad_length_is_refused() {
        let kp = EphemeralKeyPair::generate();
        let (ct, k) = encapsulate(kp.public()).unwrap();
        let mut a = ct.clone();
        a.0[100] ^= 1;
        assert_ne!(kp.decapsulate(&a).unwrap(), k);
        let mut b = ct;
        b.0.pop();
        assert_eq!(kp.decapsulate(&b), Err(KemError::BadLength));
    }

    #[test]
    fn wrong_keypair_gets_different_secret() {
        let a = EphemeralKeyPair::generate();
        let b = EphemeralKeyPair::generate();
        let (ct, k) = encapsulate(a.public()).unwrap();
        assert_ne!(b.decapsulate(&ct).unwrap(), k);
    }
}
