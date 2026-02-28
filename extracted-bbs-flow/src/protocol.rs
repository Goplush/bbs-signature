use bls12_381::{pairing, G1Projective, G2Projective, Scalar};
use ff::Field;
use group::Curve;
use rand::{rngs::OsRng, CryptoRng, RngCore};

use crate::{
    ciphersuite::Ciphersuite,
    constants::{G1_POINT_LEN, SCALAR_LEN, SECRET_KEY_LEN, SIGNATURE_LEN},
    crypto::{
        calculate_domain, compute_b, h2s_dst, hash_to_scalar, messages_to_scalars, split_indexes,
        GeneratorSet,
    },
    encoding::{append_scalar, scalar_to_bytes, validate_header_len, validate_nonzero_scalar},
    error::Error,
    types::{
        validate_random_scalars, Proof, ProofRandomScalars, PublicKey, SecretKey, Signature,
    },
};

/// Deterministically derives a secret key from key material.
pub fn keygen<C: Ciphersuite>(
    key_material: &[u8],
    key_info: Option<&[u8]>,
    key_dst: Option<&[u8]>,
) -> Result<SecretKey, Error> {
    let key_info = key_info.unwrap_or_default();
    let default_keygen_dst = C::default_keygen_dst();
    let key_dst = key_dst.unwrap_or(default_keygen_dst.as_slice());

    if key_material.len() < SECRET_KEY_LEN {
        return Err(Error::InvalidKeyMaterialLength);
    }
    if key_info.len() > u16::MAX as usize {
        return Err(Error::InvalidKeyInfoLength);
    }

    let mut derive_input = Vec::with_capacity(key_material.len() + 2 + key_info.len());
    derive_input.extend_from_slice(key_material);
    derive_input.extend_from_slice(&(key_info.len() as u16).to_be_bytes());
    derive_input.extend_from_slice(key_info);

    let sk = hash_to_scalar::<C>(&derive_input, key_dst)?;
    if bool::from(sk.is_zero()) {
        return Err(Error::InvalidSecretKey);
    }

    Ok(SecretKey(sk))
}

/// Signs a sequence of messages with freshly derived generators.
pub fn sign<C: Ciphersuite, M: AsRef<[u8]>>(
    secret_key: &SecretKey,
    header: Option<&[u8]>,
    messages: &[M],
) -> Result<Signature, Error> {
    let generators = GeneratorSet::<C>::new(messages.len())?;
    sign_with_generators::<C, M>(secret_key, header, messages, &generators)
}

/// Signs and returns the encoded signature bytes.
pub fn sign_to_bytes<C: Ciphersuite, M: AsRef<[u8]>>(
    secret_key: &SecretKey,
    header: Option<&[u8]>,
    messages: &[M],
) -> Result<[u8; SIGNATURE_LEN], Error> {
    Ok(sign::<C, M>(secret_key, header, messages)?.to_bytes())
}

/// Signs using a caller-supplied precomputed generator set.
pub fn sign_with_generators<C: Ciphersuite, M: AsRef<[u8]>>(
    secret_key: &SecretKey,
    header: Option<&[u8]>,
    messages: &[M],
    generators: &GeneratorSet<C>,
) -> Result<Signature, Error> {
    if generators.message_count() != messages.len() {
        return Err(Error::InvalidGeneratorCount);
    }

    let header = header.unwrap_or_default();
    validate_header_len(header)?;

    let public_key = secret_key.to_public_key();
    let message_scalars = messages_to_scalars::<C, M>(messages, generators.api_id())?;
    let domain = calculate_domain::<C>(&public_key, generators, header)?;

    let mut e_input = Vec::with_capacity((message_scalars.len() + 2) * SCALAR_LEN);
    append_scalar(&mut e_input, secret_key.as_scalar());
    for message in &message_scalars {
        append_scalar(&mut e_input, *message);
    }
    append_scalar(&mut e_input, domain);

    let h2s_dst = h2s_dst(generators.api_id());
    let e = hash_to_scalar::<C>(&e_input, &h2s_dst)?;
    if bool::from(e.is_zero()) {
        return Err(Error::InvalidSignatureScalar);
    }

    let denominator = secret_key.as_scalar() + e;
    let inverse = Option::<Scalar>::from(denominator.invert()).ok_or(Error::ZeroDenominator)?;

    let b = compute_b(generators, domain, &message_scalars);
    let a = (b * inverse).to_affine();
    if bool::from(G1Projective::from(a).is_identity()) {
        return Err(Error::InvalidSignature);
    }

    Ok(Signature { a, e })
}

/// Verifies a signature against the supplied messages.
pub fn verify<C: Ciphersuite, M: AsRef<[u8]>>(
    public_key: &PublicKey,
    signature: &Signature,
    header: Option<&[u8]>,
    messages: &[M],
) -> Result<(), Error> {
    let generators = GeneratorSet::<C>::new(messages.len())?;
    verify_with_generators::<C, M>(public_key, signature, header, messages, &generators)
}

/// Decodes the public key and signature, then verifies them.
pub fn verify_bytes<C: Ciphersuite, M: AsRef<[u8]>>(
    public_key: &[u8],
    signature: &[u8],
    header: Option<&[u8]>,
    messages: &[M],
) -> Result<(), Error> {
    let public_key = PublicKey::from_bytes(public_key)?;
    let signature = Signature::from_bytes(signature)?;
    verify::<C, M>(&public_key, &signature, header, messages)
}

/// Generates a proof using `OsRng` for the required blinding scalars.
pub fn proof_gen<C: Ciphersuite, M: AsRef<[u8]>>(
    public_key: &PublicKey,
    signature: &Signature,
    header: Option<&[u8]>,
    presentation_header: Option<&[u8]>,
    messages: &[M],
    disclosed_indexes: &[usize],
) -> Result<Proof, Error> {
    let mut rng = OsRng;
    proof_gen_with_rng::<C, M, _>(
        public_key,
        signature,
        header,
        presentation_header,
        messages,
        disclosed_indexes,
        &mut rng,
    )
}

/// Generates a proof and returns its encoded octets.
pub fn proof_gen_to_bytes<C: Ciphersuite, M: AsRef<[u8]>>(
    public_key: &PublicKey,
    signature: &Signature,
    header: Option<&[u8]>,
    presentation_header: Option<&[u8]>,
    messages: &[M],
    disclosed_indexes: &[usize],
) -> Result<Vec<u8>, Error> {
    proof_gen::<C, M>(
        public_key,
        signature,
        header,
        presentation_header,
        messages,
        disclosed_indexes,
    )?
    .to_bytes()
}

/// Generates a proof using a caller-provided CSPRNG.
pub fn proof_gen_with_rng<C: Ciphersuite, M: AsRef<[u8]>, R: RngCore + CryptoRng>(
    public_key: &PublicKey,
    signature: &Signature,
    header: Option<&[u8]>,
    presentation_header: Option<&[u8]>,
    messages: &[M],
    disclosed_indexes: &[usize],
    rng: &mut R,
) -> Result<Proof, Error> {
    let total = messages.len();
    let (_, undisclosed_indexes) = split_indexes(total, disclosed_indexes)?;

    loop {
        let random_scalars = ProofRandomScalars::generate(undisclosed_indexes.len(), rng);
        match proof_gen_with_random_scalars::<C, M>(
            public_key,
            signature,
            header,
            presentation_header,
            messages,
            disclosed_indexes,
            &random_scalars,
        ) {
            Ok(proof) => return Ok(proof),
            Err(Error::InvalidProofScalar) => continue,
            Err(err) => return Err(err),
        }
    }
}

/// Generates a proof using explicit random scalars.
///
/// This is mainly useful for deterministic testing and fixture replay.
pub fn proof_gen_with_random_scalars<C: Ciphersuite, M: AsRef<[u8]>>(
    public_key: &PublicKey,
    signature: &Signature,
    header: Option<&[u8]>,
    presentation_header: Option<&[u8]>,
    messages: &[M],
    disclosed_indexes: &[usize],
    random_scalars: &ProofRandomScalars,
) -> Result<Proof, Error> {
    let generators = GeneratorSet::<C>::new(messages.len())?;
    proof_gen_with_generators_and_random_scalars::<C, M>(
        public_key,
        signature,
        header,
        presentation_header,
        messages,
        disclosed_indexes,
        &generators,
        random_scalars,
    )
}

/// Generates a proof using precomputed generators and explicit random scalars.
pub fn proof_gen_with_generators_and_random_scalars<C: Ciphersuite, M: AsRef<[u8]>>(
    public_key: &PublicKey,
    signature: &Signature,
    header: Option<&[u8]>,
    presentation_header: Option<&[u8]>,
    messages: &[M],
    disclosed_indexes: &[usize],
    generators: &GeneratorSet<C>,
    random_scalars: &ProofRandomScalars,
) -> Result<Proof, Error> {
    if generators.message_count() != messages.len() {
        return Err(Error::InvalidGeneratorCount);
    }

    let header = header.unwrap_or_default();
    let presentation_header = presentation_header.unwrap_or_default();
    validate_header_len(header)?;
    validate_header_len(presentation_header)?;
    verify_with_generators::<C, M>(public_key, signature, Some(header), messages, generators)?;

    let (disclosed_indexes, undisclosed_indexes) = split_indexes(messages.len(), disclosed_indexes)?;
    if random_scalars.m_tilde_scalars.len() != undisclosed_indexes.len()
        || random_scalars.len() != undisclosed_indexes.len() + 5
    {
        return Err(Error::InvalidRandomScalars);
    }
    validate_random_scalars(random_scalars)?;

    let message_scalars = messages_to_scalars::<C, M>(messages, generators.api_id())?;
    let disclosed_scalars = disclosed_indexes
        .iter()
        .map(|&idx| message_scalars[idx])
        .collect::<Vec<_>>();
    let undisclosed_scalars = undisclosed_indexes
        .iter()
        .map(|&idx| message_scalars[idx])
        .collect::<Vec<_>>();

    let init_res = proof_init::<C>(
        public_key,
        signature,
        generators,
        header,
        &message_scalars,
        &undisclosed_indexes,
        random_scalars,
    )?;
    let challenge = proof_challenge_calculate::<C>(
        &init_res,
        &disclosed_scalars,
        &disclosed_indexes,
        presentation_header,
        generators.api_id(),
    )?;
    let proof = proof_finalize(
        signature.e(),
        &init_res,
        challenge,
        random_scalars,
        &undisclosed_scalars,
    )?;

    Ok(proof)
}

/// Verifies a proof using freshly derived generators.
pub fn proof_verify<C: Ciphersuite, M: AsRef<[u8]>>(
    public_key: &PublicKey,
    proof: &Proof,
    header: Option<&[u8]>,
    presentation_header: Option<&[u8]>,
    disclosed_messages: &[M],
    disclosed_indexes: &[usize],
) -> Result<(), Error> {
    let total = proof
        .commitment_count()
        .checked_add(disclosed_indexes.len())
        .ok_or(Error::InvalidProof)?;
    let generators = GeneratorSet::<C>::new(total)?;
    proof_verify_with_generators::<C, M>(
        public_key,
        proof,
        header,
        presentation_header,
        disclosed_messages,
        disclosed_indexes,
        &generators,
    )
}

/// Decodes the public key and proof, then verifies them.
pub fn proof_verify_bytes<C: Ciphersuite, M: AsRef<[u8]>>(
    public_key: &[u8],
    proof: &[u8],
    header: Option<&[u8]>,
    presentation_header: Option<&[u8]>,
    disclosed_messages: &[M],
    disclosed_indexes: &[usize],
) -> Result<(), Error> {
    let public_key = PublicKey::from_bytes(public_key)?;
    let proof = Proof::from_bytes(proof)?;
    proof_verify::<C, M>(
        &public_key,
        &proof,
        header,
        presentation_header,
        disclosed_messages,
        disclosed_indexes,
    )
}

/// Verifies a proof using a caller-supplied precomputed generator set.
pub fn proof_verify_with_generators<C: Ciphersuite, M: AsRef<[u8]>>(
    public_key: &PublicKey,
    proof: &Proof,
    header: Option<&[u8]>,
    presentation_header: Option<&[u8]>,
    disclosed_messages: &[M],
    disclosed_indexes: &[usize],
    generators: &GeneratorSet<C>,
) -> Result<(), Error> {
    let header = header.unwrap_or_default();
    let presentation_header = presentation_header.unwrap_or_default();
    validate_header_len(header)?;
    validate_header_len(presentation_header)?;

    let disclosed_scalars = messages_to_scalars::<C, M>(disclosed_messages, generators.api_id())?;
    let init_res = proof_verify_init::<C>(
        public_key,
        proof,
        generators,
        header,
        &disclosed_scalars,
        disclosed_indexes,
    )?;
    let challenge = proof_challenge_calculate::<C>(
        &init_res,
        &disclosed_scalars,
        disclosed_indexes,
        presentation_header,
        generators.api_id(),
    )?;

    if proof.challenge != challenge {
        return Err(Error::InvalidProof);
    }

    let lhs = pairing(&proof.a_bar, &public_key.as_affine());
    let bp2 = G2Projective::generator().to_affine();
    let rhs = pairing(&proof.b_bar, &bp2);

    if lhs == rhs {
        Ok(())
    } else {
        Err(Error::InvalidProof)
    }
}

/// Verifies a signature using a caller-supplied precomputed generator set.
pub fn verify_with_generators<C: Ciphersuite, M: AsRef<[u8]>>(
    public_key: &PublicKey,
    signature: &Signature,
    header: Option<&[u8]>,
    messages: &[M],
    generators: &GeneratorSet<C>,
) -> Result<(), Error> {
    if generators.message_count() != messages.len() {
        return Err(Error::InvalidGeneratorCount);
    }

    let header = header.unwrap_or_default();
    validate_header_len(header)?;

    let message_scalars = messages_to_scalars::<C, M>(messages, generators.api_id())?;
    let domain = calculate_domain::<C>(public_key, generators, header)?;
    let b = compute_b(generators, domain, &message_scalars).to_affine();

    let lhs_g2 =
        (G2Projective::from(public_key.as_affine()) + (G2Projective::generator() * signature.e()))
            .to_affine();

    let bp2 = G2Projective::generator().to_affine();
    let lhs = pairing(&signature.a(), &lhs_g2);
    let rhs = pairing(&b, &bp2);

    if lhs == rhs {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    }
}

#[derive(Debug, Clone)]
struct ProofInitResult {
    a_bar: G1Projective,
    b_bar: G1Projective,
    d: G1Projective,
    t1: G1Projective,
    t2: G1Projective,
    domain: Scalar,
}

// Computes the proof initialization transcript used by Fiat-Shamir.
fn proof_init<C: Ciphersuite>(
    public_key: &PublicKey,
    signature: &Signature,
    generators: &GeneratorSet<C>,
    header: &[u8],
    message_scalars: &[Scalar],
    undisclosed_indexes: &[usize],
    random_scalars: &ProofRandomScalars,
) -> Result<ProofInitResult, Error> {
    if generators.message_count() != message_scalars.len() {
        return Err(Error::InvalidGeneratorCount);
    }
    if random_scalars.m_tilde_scalars.len() != undisclosed_indexes.len() {
        return Err(Error::InvalidRandomScalars);
    }
    validate_random_scalars(random_scalars)?;

    let domain = calculate_domain::<C>(public_key, generators, header)?;
    let b = compute_b(generators, domain, message_scalars);
    let d = b * random_scalars.r2;

    let a_bar = G1Projective::from(signature.a()) * (random_scalars.r1 * random_scalars.r2);
    let b_bar = (d * random_scalars.r1) - (a_bar * signature.e());
    let t1 = (a_bar * random_scalars.e_tilde) + (d * random_scalars.r1_tilde);

    let mut t2 = d * random_scalars.r3_tilde;
    for (&idx, m_tilde) in undisclosed_indexes
        .iter()
        .zip(random_scalars.m_tilde_scalars.iter())
    {
        t2 += generators.h_points[idx] * *m_tilde;
    }

    Ok(ProofInitResult {
        a_bar,
        b_bar,
        d,
        t1,
        t2,
        domain,
    })
}

// Finalizes a proof after the challenge has been computed.
fn proof_finalize(
    e_value: Scalar,
    init_res: &ProofInitResult,
    challenge: Scalar,
    random_scalars: &ProofRandomScalars,
    undisclosed_messages: &[Scalar],
) -> Result<Proof, Error> {
    if random_scalars.m_tilde_scalars.len() != undisclosed_messages.len() {
        return Err(Error::InvalidRandomScalars);
    }

    validate_nonzero_scalar(challenge).map_err(|_| Error::InvalidProofScalar)?;
    let r3 =
        Option::<Scalar>::from(random_scalars.r2.invert()).ok_or(Error::InvalidRandomScalars)?;

    let e_hat = random_scalars.e_tilde + (e_value * challenge);
    let r1_hat = random_scalars.r1_tilde - (random_scalars.r1 * challenge);
    let r3_hat = random_scalars.r3_tilde - (r3 * challenge);
    let commitments = random_scalars
        .m_tilde_scalars
        .iter()
        .zip(undisclosed_messages.iter())
        .map(|(m_tilde, message)| *m_tilde + (*message * challenge))
        .collect::<Vec<_>>();

    validate_nonzero_scalar(e_hat).map_err(|_| Error::InvalidProofScalar)?;
    validate_nonzero_scalar(r1_hat).map_err(|_| Error::InvalidProofScalar)?;
    validate_nonzero_scalar(r3_hat).map_err(|_| Error::InvalidProofScalar)?;
    for commitment in &commitments {
        validate_nonzero_scalar(*commitment).map_err(|_| Error::InvalidProofScalar)?;
    }

    Ok(Proof {
        a_bar: init_res.a_bar.to_affine(),
        b_bar: init_res.b_bar.to_affine(),
        d: init_res.d.to_affine(),
        e_hat,
        r1_hat,
        r3_hat,
        commitments,
        challenge,
    })
}

// Reconstructs the verification transcript from a received proof.
fn proof_verify_init<C: Ciphersuite>(
    public_key: &PublicKey,
    proof: &Proof,
    generators: &GeneratorSet<C>,
    header: &[u8],
    disclosed_messages: &[Scalar],
    disclosed_indexes: &[usize],
) -> Result<ProofInitResult, Error> {
    let total = proof
        .commitment_count()
        .checked_add(disclosed_indexes.len())
        .ok_or(Error::InvalidProof)?;
    if generators.message_count() != total {
        return Err(Error::InvalidGeneratorCount);
    }
    if disclosed_messages.len() != disclosed_indexes.len() {
        return Err(Error::InvalidDisclosureIndexes);
    }

    let (validated_disclosed, undisclosed_indexes) = split_indexes(total, disclosed_indexes)?;
    let domain = calculate_domain::<C>(public_key, generators, header)?;

    let a_bar = G1Projective::from(proof.a_bar);
    let b_bar = G1Projective::from(proof.b_bar);
    let d = G1Projective::from(proof.d);

    let t1 = (b_bar * proof.challenge) + (a_bar * proof.e_hat) + (d * proof.r1_hat);

    let mut bv = generators.p1 + (generators.q1 * domain);
    for (index, msg) in validated_disclosed.iter().zip(disclosed_messages.iter()) {
        bv += generators.h_points[*index] * *msg;
    }

    let mut t2 = (bv * proof.challenge) + (d * proof.r3_hat);
    for (&idx, commitment) in undisclosed_indexes.iter().zip(proof.commitments.iter()) {
        t2 += generators.h_points[idx] * *commitment;
    }

    Ok(ProofInitResult {
        a_bar,
        b_bar,
        d,
        t1,
        t2,
        domain,
    })
}

// Computes the Fiat-Shamir challenge used by proof generation and verification.
fn proof_challenge_calculate<C: Ciphersuite>(
    init_res: &ProofInitResult,
    disclosed_messages: &[Scalar],
    disclosed_indexes: &[usize],
    presentation_header: &[u8],
    api_id: &[u8],
) -> Result<Scalar, Error> {
    if disclosed_messages.len() != disclosed_indexes.len() {
        return Err(Error::InvalidDisclosureIndexes);
    }
    let _ = u64::try_from(disclosed_indexes.len()).map_err(|_| Error::InvalidDisclosureIndexes)?;
    validate_header_len(presentation_header)?;

    let mut c_octs = Vec::with_capacity(
        8 + disclosed_indexes.len() * (8 + SCALAR_LEN)
            + (5 * G1_POINT_LEN)
            + SCALAR_LEN
            + 8
            + presentation_header.len(),
    );
    c_octs.extend_from_slice(&(disclosed_indexes.len() as u64).to_be_bytes());

    for (&index, message) in disclosed_indexes.iter().zip(disclosed_messages.iter()) {
        let index = u64::try_from(index).map_err(|_| Error::InvalidDisclosureIndexes)?;
        c_octs.extend_from_slice(&index.to_be_bytes());
        c_octs.extend_from_slice(&scalar_to_bytes(*message));
    }

    c_octs.extend_from_slice(&init_res.a_bar.to_affine().to_compressed());
    c_octs.extend_from_slice(&init_res.b_bar.to_affine().to_compressed());
    c_octs.extend_from_slice(&init_res.d.to_affine().to_compressed());
    c_octs.extend_from_slice(&init_res.t1.to_affine().to_compressed());
    c_octs.extend_from_slice(&init_res.t2.to_affine().to_compressed());
    c_octs.extend_from_slice(&scalar_to_bytes(init_res.domain));
    c_octs.extend_from_slice(&(presentation_header.len() as u64).to_be_bytes());
    c_octs.extend_from_slice(presentation_header);

    let h2s_dst = h2s_dst(api_id);
    hash_to_scalar::<C>(&c_octs, &h2s_dst)
}
