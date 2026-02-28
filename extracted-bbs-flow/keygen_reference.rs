use bls12_381::{
    hash_to_curve::{ExpandMessage, ExpandMsgXmd, ExpandMsgXof, HashToField},
    G2Projective, Scalar,
};
use ff::Field;
use group::Curve;
use sha2::Sha256;
use sha3::Shake256;

#[derive(Debug, Clone)]
pub struct SecretKey(pub Scalar);

impl SecretKey {
    pub fn to_bytes_be(&self) -> [u8; 32] {
        let mut bytes = self.0.to_bytes();
        bytes.reverse();
        bytes
    }
}

#[derive(Debug, Clone)]
pub struct KeyPair {
    pub secret_key: [u8; 32],
    pub public_key: [u8; 96],
}

pub trait Ciphersuite {
    const KEYGEN_DST: &'static [u8];

    type Expander: ExpandMessage;
}

#[derive(Debug, Clone, Copy)]
pub struct Bls12381XmdSha256;

impl Ciphersuite for Bls12381XmdSha256 {
    const KEYGEN_DST: &'static [u8] =
        b"BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_KEYGEN_DST_";

    type Expander = ExpandMsgXmd<Sha256>;
}

#[derive(Debug, Clone, Copy)]
pub struct Bls12381XofShake256;

impl Ciphersuite for Bls12381XofShake256 {
    const KEYGEN_DST: &'static [u8] =
        b"BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_KEYGEN_DST_";

    type Expander = ExpandMsgXof<Shake256>;
}

pub fn hash_to_scalar<X: ExpandMessage>(
    msg_octets: &[u8],
    dst: &[u8],
) -> Result<Scalar, &'static str> {
    let mut counter: usize = 0;
    let mut hashed_scalar = Scalar::zero();
    let mut msg_prime = Vec::with_capacity(msg_octets.len() + 1);

    while hashed_scalar.is_zero().into() {
        if counter > 255 {
            return Err("Exceeded hash_to_scalar counter");
        }

        msg_prime.clear();
        msg_prime.extend_from_slice(msg_octets);
        msg_prime.push(counter as u8);

        Scalar::hash_to_field::<X>(
            &msg_prime,
            dst,
            std::slice::from_mut(&mut hashed_scalar),
        );

        counter += 1;
    }

    Ok(hashed_scalar)
}

pub fn keygen<C: Ciphersuite>(
    key_material: &[u8],
    key_info: Option<&[u8]>,
    key_dst: Option<&[u8]>,
) -> Result<KeyPair, &'static str> {
    let key_info = key_info.unwrap_or_default();
    let key_dst = key_dst.unwrap_or(C::KEYGEN_DST);

    if key_material.len() < 32 {
        return Err("Invalid key material length. Must be at least 32 bytes.");
    }
    if key_info.len() > 65535 {
        return Err("Invalid key info length. Must be less than 65536 bytes.");
    }

    let mut derive_input = Vec::with_capacity(key_material.len() + 2 + key_info.len());
    derive_input.extend_from_slice(key_material);
    derive_input.extend_from_slice(&(key_info.len() as u16).to_be_bytes());
    derive_input.extend_from_slice(key_info);

    let sk = SecretKey(hash_to_scalar::<C::Expander>(&derive_input, key_dst)?);
    Ok(KeyPair {
        secret_key: sk.to_bytes_be(),
        public_key: sk_to_pk(&sk),
    })
}

pub fn sk_to_pk(sk: &SecretKey) -> [u8; 96] {
    let pk = G2Projective::generator() * sk.0;
    pk.to_affine().to_compressed()
}
