use bls12_381::hash_to_curve::{ExpandMessage, ExpandMsgXmd, ExpandMsgXof};
use sha2::Sha256;
use sha3::Shake256;

use crate::constants::{API_ID_SUFFIX, KEYGEN_DST_SUFFIX};

/// Supported ciphersuite configuration for this library.
///
/// Implementations bind the hash-to-curve expander and ciphersuite id
/// used by key generation, signatures, and proofs.
pub trait Ciphersuite {
    const ID: &'static [u8];

    type Expander: ExpandMessage;

    fn api_id() -> Vec<u8> {
        [Self::ID, API_ID_SUFFIX].concat()
    }

    fn default_keygen_dst() -> Vec<u8> {
        [Self::ID, KEYGEN_DST_SUFFIX].concat()
    }
}

/// BLS12-381 ciphersuite using SHA-256 XMD.
#[derive(Debug, Clone, Copy)]
pub struct Bls12381Sha256;

impl Ciphersuite for Bls12381Sha256 {
    const ID: &'static [u8] = b"BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_";

    type Expander = ExpandMsgXmd<Sha256>;
}

/// BLS12-381 ciphersuite using SHAKE-256 XOF.
#[derive(Debug, Clone, Copy)]
pub struct Bls12381Shake256;

impl Ciphersuite for Bls12381Shake256 {
    const ID: &'static [u8] = b"BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_";

    type Expander = ExpandMsgXof<Shake256>;
}
