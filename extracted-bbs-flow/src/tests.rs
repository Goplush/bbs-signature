use serde::Deserialize;

use crate::{encoding::scalar_from_bytes, *};

#[derive(Debug, Deserialize)]
#[allow(non_snake_case)]
struct SignerKeyPair {
    secretKey: String,
    publicKey: String,
}

#[derive(Debug, Deserialize)]
#[allow(non_snake_case)]
struct SignatureFixture {
    signerKeyPair: SignerKeyPair,
    header: String,
    messages: Vec<String>,
    signature: String,
}

#[derive(Debug, Deserialize)]
#[allow(non_snake_case)]
struct ProofFixture {
    signerPublicKey: String,
    signature: String,
    header: String,
    presentationHeader: String,
    messages: Vec<String>,
    disclosedIndexes: Vec<usize>,
    proof: String,
    trace: ProofTrace,
}

#[derive(Debug, Deserialize)]
struct ProofTrace {
    random_scalars: ProofTraceRandomScalars,
}

#[derive(Debug, Deserialize)]
struct ProofTraceRandomScalars {
    r1: String,
    r2: String,
    e_tilde: String,
    r1_tilde: String,
    r3_tilde: String,
    m_tilde_scalars: Vec<String>,
}

#[test]
fn sha256_sign_matches_reference_fixture() {
    let fixture: SignatureFixture = serde_json::from_str(include_str!(
        "../../tooling/fixtures/fixture_data/bls12-381-sha-256/signature/signature001.json"
    ))
    .unwrap();

    let secret_key = SecretKey::from_bytes(&hex::decode(&fixture.signerKeyPair.secretKey).unwrap()).unwrap();
    let public_key = PublicKey::from_bytes(&hex::decode(&fixture.signerKeyPair.publicKey).unwrap()).unwrap();
    let header = hex::decode(&fixture.header).unwrap();
    let messages = decode_messages(&fixture.messages);
    let message_slices = message_refs(&messages);

    let signature = sign::<Bls12381Sha256, _>(&secret_key, Some(&header), &message_slices).unwrap();

    assert_eq!(hex::encode(signature.to_bytes()), fixture.signature);
    assert_eq!(secret_key.to_public_key(), public_key);
    assert!(verify::<Bls12381Sha256, _>(&public_key, &signature, Some(&header), &message_slices).is_ok());
}

#[test]
fn sha256_rejects_modified_message_fixture() {
    let fixture: SignatureFixture = serde_json::from_str(include_str!(
        "../../tooling/fixtures/fixture_data/bls12-381-sha-256/signature/signature002.json"
    ))
    .unwrap();

    let public_key = PublicKey::from_bytes(&hex::decode(&fixture.signerKeyPair.publicKey).unwrap()).unwrap();
    let signature = Signature::from_bytes(&hex::decode(&fixture.signature).unwrap()).unwrap();
    let header = hex::decode(&fixture.header).unwrap();
    let messages = decode_messages(&fixture.messages);
    let message_slices = message_refs(&messages);

    assert_eq!(
        verify::<Bls12381Sha256, _>(&public_key, &signature, Some(&header), &message_slices),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn shake256_sign_matches_reference_fixture() {
    let fixture: SignatureFixture = serde_json::from_str(include_str!(
        "../../tooling/fixtures/fixture_data/bls12-381-shake-256/signature/signature001.json"
    ))
    .unwrap();

    let secret_key = SecretKey::from_bytes(&hex::decode(&fixture.signerKeyPair.secretKey).unwrap()).unwrap();
    let public_key = PublicKey::from_bytes(&hex::decode(&fixture.signerKeyPair.publicKey).unwrap()).unwrap();
    let header = hex::decode(&fixture.header).unwrap();
    let messages = decode_messages(&fixture.messages);
    let message_slices = message_refs(&messages);

    let signature = sign::<Bls12381Shake256, _>(&secret_key, Some(&header), &message_slices).unwrap();

    assert_eq!(hex::encode(signature.to_bytes()), fixture.signature);
    assert_eq!(secret_key.to_public_key(), public_key);
    assert!(verify::<Bls12381Shake256, _>(&public_key, &signature, Some(&header), &message_slices).is_ok());
}

#[test]
fn shake256_rejects_modified_message_fixture() {
    let fixture: SignatureFixture = serde_json::from_str(include_str!(
        "../../tooling/fixtures/fixture_data/bls12-381-shake-256/signature/signature002.json"
    ))
    .unwrap();

    let public_key = PublicKey::from_bytes(&hex::decode(&fixture.signerKeyPair.publicKey).unwrap()).unwrap();
    let signature = Signature::from_bytes(&hex::decode(&fixture.signature).unwrap()).unwrap();
    let header = hex::decode(&fixture.header).unwrap();
    let messages = decode_messages(&fixture.messages);
    let message_slices = message_refs(&messages);

    assert_eq!(
        verify::<Bls12381Shake256, _>(&public_key, &signature, Some(&header), &message_slices),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn sha256_proof_matches_reference_fixture() {
    let fixture: ProofFixture = serde_json::from_str(include_str!(
        "../../tooling/fixtures/fixture_data/bls12-381-sha-256/proof/proof003.json"
    ))
    .unwrap();

    let public_key = PublicKey::from_bytes(&hex::decode(&fixture.signerPublicKey).unwrap()).unwrap();
    let signature = Signature::from_bytes(&hex::decode(&fixture.signature).unwrap()).unwrap();
    let header = hex::decode(&fixture.header).unwrap();
    let presentation_header = hex::decode(&fixture.presentationHeader).unwrap();
    let messages = decode_messages(&fixture.messages);
    let message_slices = message_refs(&messages);
    let random_scalars = decode_proof_random_scalars(&fixture.trace.random_scalars);

    let proof = proof_gen_with_random_scalars::<Bls12381Sha256, _>(
        &public_key,
        &signature,
        Some(&header),
        Some(&presentation_header),
        &message_slices,
        &fixture.disclosedIndexes,
        &random_scalars,
    )
    .unwrap();

    assert_eq!(hex::encode(proof.to_bytes().unwrap()), fixture.proof);

    let disclosed_messages = disclosed_messages(&messages, &fixture.disclosedIndexes);
    let disclosed_refs = message_refs(&disclosed_messages);
    assert!(
        proof_verify::<Bls12381Sha256, _>(
            &public_key,
            &proof,
            Some(&header),
            Some(&presentation_header),
            &disclosed_refs,
            &fixture.disclosedIndexes
        )
        .is_ok()
    );
}

#[test]
fn shake256_proof_matches_reference_fixture() {
    let fixture: ProofFixture = serde_json::from_str(include_str!(
        "../../tooling/fixtures/fixture_data/bls12-381-shake-256/proof/proof003.json"
    ))
    .unwrap();

    let public_key = PublicKey::from_bytes(&hex::decode(&fixture.signerPublicKey).unwrap()).unwrap();
    let signature = Signature::from_bytes(&hex::decode(&fixture.signature).unwrap()).unwrap();
    let header = hex::decode(&fixture.header).unwrap();
    let presentation_header = hex::decode(&fixture.presentationHeader).unwrap();
    let messages = decode_messages(&fixture.messages);
    let message_slices = message_refs(&messages);
    let random_scalars = decode_proof_random_scalars(&fixture.trace.random_scalars);

    let proof = proof_gen_with_random_scalars::<Bls12381Shake256, _>(
        &public_key,
        &signature,
        Some(&header),
        Some(&presentation_header),
        &message_slices,
        &fixture.disclosedIndexes,
        &random_scalars,
    )
    .unwrap();

    assert_eq!(hex::encode(proof.to_bytes().unwrap()), fixture.proof);

    let disclosed_messages = disclosed_messages(&messages, &fixture.disclosedIndexes);
    let disclosed_refs = message_refs(&disclosed_messages);
    assert!(
        proof_verify::<Bls12381Shake256, _>(
            &public_key,
            &proof,
            Some(&header),
            Some(&presentation_header),
            &disclosed_refs,
            &fixture.disclosedIndexes
        )
        .is_ok()
    );
}

#[test]
fn sha256_proof_rejects_wrong_presentation_header() {
    let fixture: ProofFixture = serde_json::from_str(include_str!(
        "../../tooling/fixtures/fixture_data/bls12-381-sha-256/proof/proof003.json"
    ))
    .unwrap();

    let public_key = PublicKey::from_bytes(&hex::decode(&fixture.signerPublicKey).unwrap()).unwrap();
    let proof = Proof::from_bytes(&hex::decode(&fixture.proof).unwrap()).unwrap();
    let header = hex::decode(&fixture.header).unwrap();
    let wrong_presentation_header = vec![0u8; 32];
    let messages = decode_messages(&fixture.messages);
    let disclosed_messages = disclosed_messages(&messages, &fixture.disclosedIndexes);
    let disclosed_refs = message_refs(&disclosed_messages);

    assert_eq!(
        proof_verify::<Bls12381Sha256, _>(
            &public_key,
            &proof,
            Some(&header),
            Some(&wrong_presentation_header),
            &disclosed_refs,
            &fixture.disclosedIndexes
        ),
        Err(Error::InvalidProof)
    );
}

fn decode_messages(messages: &[String]) -> Vec<Vec<u8>> {
    messages
        .iter()
        .map(|message| hex::decode(message).unwrap())
        .collect()
}

fn message_refs(messages: &[Vec<u8>]) -> Vec<&[u8]> {
    messages.iter().map(Vec::as_slice).collect()
}

fn disclosed_messages(messages: &[Vec<u8>], indexes: &[usize]) -> Vec<Vec<u8>> {
    indexes.iter().map(|&idx| messages[idx].clone()).collect()
}

fn decode_proof_random_scalars(trace: &ProofTraceRandomScalars) -> ProofRandomScalars {
    ProofRandomScalars::new(
        decode_scalar(&trace.r1),
        decode_scalar(&trace.r2),
        decode_scalar(&trace.e_tilde),
        decode_scalar(&trace.r1_tilde),
        decode_scalar(&trace.r3_tilde),
        trace
            .m_tilde_scalars
            .iter()
            .map(|scalar| decode_scalar(scalar))
            .collect(),
    )
    .unwrap()
}

fn decode_scalar(value: &str) -> bls12_381::Scalar {
    scalar_from_bytes(&hex::decode(value).unwrap()).unwrap()
}
