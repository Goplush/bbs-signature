pub mod ciphersuite;
pub mod constants;
pub mod crypto;
mod encoding;
pub mod error;
pub mod protocol;
pub mod types;

pub use ciphersuite::{Bls12381Sha256, Bls12381Shake256, Ciphersuite};
pub use constants::{
    G1_POINT_LEN, G2_POINT_LEN, PROOF_LEN_FLOOR, PUBLIC_KEY_LEN, SCALAR_LEN, SECRET_KEY_LEN,
    SIGNATURE_LEN,
};
pub use crypto::GeneratorSet;
pub use error::Error;
pub use protocol::{
    keygen, proof_gen, proof_gen_to_bytes, proof_gen_with_generators_and_random_scalars,
    proof_gen_with_random_scalars, proof_gen_with_rng, proof_verify, proof_verify_bytes,
    proof_verify_with_generators, sign, sign_to_bytes, sign_with_generators, verify,
    verify_bytes, verify_with_generators,
};
pub use types::{Proof, ProofRandomScalars, PublicKey, SecretKey, Signature};

#[cfg(test)]
mod tests;
