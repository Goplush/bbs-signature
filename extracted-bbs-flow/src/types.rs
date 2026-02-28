use bls12_381::{G1Affine, G1Projective, G2Affine, G2Projective, Scalar};
use ff::Field;
use group::Curve;
use rand::{CryptoRng, RngCore};

use crate::{
    constants::{
        G1_POINT_LEN, PROOF_LEN_FLOOR, PUBLIC_KEY_LEN, SCALAR_LEN, SECRET_KEY_LEN,
        SIGNATURE_LEN,
    },
    encoding::{
        copy_fixed, parse_g1_point, scalar_from_bytes, scalar_to_bytes, validate_nonzero_scalar,
    },
    error::Error,
};

/// Parsed BBS secret key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretKey(pub(crate) Scalar);

impl SecretKey {
    /// Parses a big-endian secret key encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut le = copy_fixed::<SECRET_KEY_LEN>(bytes).ok_or(Error::InvalidSecretKey)?;
        le.reverse();

        let scalar =
            Option::<Scalar>::from(Scalar::from_bytes(&le)).ok_or(Error::InvalidSecretKey)?;
        if bool::from(scalar.is_zero()) {
            return Err(Error::InvalidSecretKey);
        }

        Ok(Self(scalar))
    }

    /// Serializes the secret key as big-endian bytes.
    pub fn to_bytes(&self) -> [u8; SECRET_KEY_LEN] {
        scalar_to_bytes(self.0)
    }

    /// Derives the corresponding public key.
    pub fn to_public_key(&self) -> PublicKey {
        let point = (G2Projective::generator() * self.0).to_affine();
        PublicKey {
            bytes: point.to_compressed(),
            point,
        }
    }

    /// Returns the underlying scalar value.
    pub fn as_scalar(&self) -> Scalar {
        self.0
    }
}

/// Parsed BBS public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub(crate) bytes: [u8; PUBLIC_KEY_LEN],
    pub(crate) point: G2Affine,
}

impl PublicKey {
    /// Parses a compressed public key encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let bytes = copy_fixed::<PUBLIC_KEY_LEN>(bytes).ok_or(Error::InvalidPublicKey)?;
        let point =
            Option::<G2Affine>::from(G2Affine::from_compressed(&bytes)).ok_or(Error::InvalidPublicKey)?;

        if bool::from(G2Projective::from(point).is_identity()) {
            return Err(Error::InvalidPublicKey);
        }

        Ok(Self { bytes, point })
    }

    /// Serializes the public key as compressed bytes.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.bytes
    }

    /// Returns the underlying affine G2 point.
    pub fn as_affine(&self) -> G2Affine {
        self.point
    }
}

/// Parsed BBS signature `(A, e)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub(crate) a: G1Affine,
    pub(crate) e: Scalar,
}

impl Signature {
    /// Parses a signature from its canonical octet encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != SIGNATURE_LEN {
            return Err(Error::InvalidSignature);
        }

        let a_bytes = copy_fixed::<G1_POINT_LEN>(&bytes[..G1_POINT_LEN])
            .ok_or(Error::InvalidSignature)?;
        let a = Option::<G1Affine>::from(G1Affine::from_compressed(&a_bytes))
            .ok_or(Error::InvalidSignature)?;
        if bool::from(G1Projective::from(a).is_identity()) {
            return Err(Error::InvalidSignature);
        }

        let e = scalar_from_bytes(&bytes[G1_POINT_LEN..]).ok_or(Error::InvalidSignature)?;
        if bool::from(e.is_zero()) {
            return Err(Error::InvalidSignature);
        }

        Ok(Self { a, e })
    }

    /// Serializes the signature to its canonical octet encoding.
    pub fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
        let mut out = [0u8; SIGNATURE_LEN];
        out[..G1_POINT_LEN].copy_from_slice(&self.a.to_compressed());
        out[G1_POINT_LEN..].copy_from_slice(&scalar_to_bytes(self.e));
        out
    }

    /// Returns the signature point component.
    pub fn a(&self) -> G1Affine {
        self.a
    }

    /// Returns the signature scalar component.
    pub fn e(&self) -> Scalar {
        self.e
    }
}

/// Parsed BBS proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub(crate) a_bar: G1Affine,
    pub(crate) b_bar: G1Affine,
    pub(crate) d: G1Affine,
    pub(crate) e_hat: Scalar,
    pub(crate) r1_hat: Scalar,
    pub(crate) r3_hat: Scalar,
    pub(crate) commitments: Vec<Scalar>,
    pub(crate) challenge: Scalar,
}

impl Proof {
    /// Parses a proof from its canonical octet encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < PROOF_LEN_FLOOR {
            return Err(Error::InvalidProof);
        }
        if (bytes.len() - (3 * G1_POINT_LEN)) % SCALAR_LEN != 0 {
            return Err(Error::InvalidProof);
        }

        let a_bar = parse_g1_point(&bytes[0..G1_POINT_LEN]).ok_or(Error::InvalidProof)?;
        let b_bar =
            parse_g1_point(&bytes[G1_POINT_LEN..(2 * G1_POINT_LEN)]).ok_or(Error::InvalidProof)?;
        let d = parse_g1_point(&bytes[(2 * G1_POINT_LEN)..(3 * G1_POINT_LEN)])
            .ok_or(Error::InvalidProof)?;

        let scalar_bytes = &bytes[3 * G1_POINT_LEN..];
        let scalar_count = scalar_bytes.len() / SCALAR_LEN;
        if scalar_count < 4 {
            return Err(Error::InvalidProof);
        }

        let mut scalars = Vec::with_capacity(scalar_count);
        for chunk in scalar_bytes.chunks_exact(SCALAR_LEN) {
            let scalar = scalar_from_bytes(chunk).ok_or(Error::InvalidProof)?;
            if bool::from(scalar.is_zero()) {
                return Err(Error::InvalidProof);
            }
            scalars.push(scalar);
        }

        let e_hat = scalars[0];
        let r1_hat = scalars[1];
        let r3_hat = scalars[2];
        let challenge = *scalars.last().ok_or(Error::InvalidProof)?;
        let commitments = if scalar_count > 4 {
            scalars[3..(scalar_count - 1)].to_vec()
        } else {
            Vec::new()
        };

        Ok(Self {
            a_bar,
            b_bar,
            d,
            e_hat,
            r1_hat,
            r3_hat,
            commitments,
            challenge,
        })
    }

    /// Serializes the proof to its canonical octet encoding.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        validate_nonzero_scalar(self.e_hat)?;
        validate_nonzero_scalar(self.r1_hat)?;
        validate_nonzero_scalar(self.r3_hat)?;
        validate_nonzero_scalar(self.challenge)?;

        let mut out = Vec::with_capacity(PROOF_LEN_FLOOR + self.commitments.len() * SCALAR_LEN);
        out.extend_from_slice(&self.a_bar.to_compressed());
        out.extend_from_slice(&self.b_bar.to_compressed());
        out.extend_from_slice(&self.d.to_compressed());
        out.extend_from_slice(&scalar_to_bytes(self.e_hat));
        out.extend_from_slice(&scalar_to_bytes(self.r1_hat));
        out.extend_from_slice(&scalar_to_bytes(self.r3_hat));

        for commitment in &self.commitments {
            validate_nonzero_scalar(*commitment)?;
            out.extend_from_slice(&scalar_to_bytes(*commitment));
        }

        out.extend_from_slice(&scalar_to_bytes(self.challenge));
        Ok(out)
    }

    /// Returns the number of undisclosed message commitments carried by the proof.
    pub fn commitment_count(&self) -> usize {
        self.commitments.len()
    }

    /// Returns the Fiat-Shamir challenge scalar.
    pub fn challenge(&self) -> Scalar {
        self.challenge
    }
}

/// Random scalars consumed by proof generation.
///
/// This type exists so tests and deterministic fixtures can inject
/// known randomness while the default API still uses `OsRng`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofRandomScalars {
    pub r1: Scalar,
    pub r2: Scalar,
    pub e_tilde: Scalar,
    pub r1_tilde: Scalar,
    pub r3_tilde: Scalar,
    pub m_tilde_scalars: Vec<Scalar>,
}

impl ProofRandomScalars {
    /// Builds a validated set of proof random scalars.
    pub fn new(
        r1: Scalar,
        r2: Scalar,
        e_tilde: Scalar,
        r1_tilde: Scalar,
        r3_tilde: Scalar,
        m_tilde_scalars: Vec<Scalar>,
    ) -> Result<Self, Error> {
        validate_nonzero_scalar(r1).map_err(|_| Error::InvalidRandomScalars)?;
        validate_nonzero_scalar(r2).map_err(|_| Error::InvalidRandomScalars)?;
        validate_nonzero_scalar(e_tilde).map_err(|_| Error::InvalidRandomScalars)?;
        validate_nonzero_scalar(r1_tilde).map_err(|_| Error::InvalidRandomScalars)?;
        validate_nonzero_scalar(r3_tilde).map_err(|_| Error::InvalidRandomScalars)?;

        for scalar in &m_tilde_scalars {
            validate_nonzero_scalar(*scalar).map_err(|_| Error::InvalidRandomScalars)?;
        }

        Ok(Self {
            r1,
            r2,
            e_tilde,
            r1_tilde,
            r3_tilde,
            m_tilde_scalars,
        })
    }

    pub(crate) fn generate<R: RngCore + CryptoRng>(undisclosed_count: usize, rng: &mut R) -> Self {
        fn sample_nonzero<R: RngCore + CryptoRng>(rng: &mut R) -> Scalar {
            loop {
                let scalar = Scalar::random(&mut *rng);
                if !bool::from(scalar.is_zero()) {
                    return scalar;
                }
            }
        }

        let mut m_tilde_scalars = Vec::with_capacity(undisclosed_count);
        for _ in 0..undisclosed_count {
            m_tilde_scalars.push(sample_nonzero(rng));
        }

        Self {
            r1: sample_nonzero(rng),
            r2: sample_nonzero(rng),
            e_tilde: sample_nonzero(rng),
            r1_tilde: sample_nonzero(rng),
            r3_tilde: sample_nonzero(rng),
            m_tilde_scalars,
        }
    }

    pub(crate) fn len(&self) -> usize {
        5 + self.m_tilde_scalars.len()
    }
}

pub(crate) fn validate_random_scalars(random_scalars: &ProofRandomScalars) -> Result<(), Error> {
    validate_nonzero_scalar(random_scalars.r1).map_err(|_| Error::InvalidRandomScalars)?;
    validate_nonzero_scalar(random_scalars.r2).map_err(|_| Error::InvalidRandomScalars)?;
    validate_nonzero_scalar(random_scalars.e_tilde).map_err(|_| Error::InvalidRandomScalars)?;
    validate_nonzero_scalar(random_scalars.r1_tilde).map_err(|_| Error::InvalidRandomScalars)?;
    validate_nonzero_scalar(random_scalars.r3_tilde).map_err(|_| Error::InvalidRandomScalars)?;

    for scalar in &random_scalars.m_tilde_scalars {
        validate_nonzero_scalar(*scalar).map_err(|_| Error::InvalidRandomScalars)?;
    }

    Ok(())
}
