use extracted_bbs_flow::{
    keygen, proof_gen, proof_verify, proof_verify_bytes, sign, verify_bytes, Bls12381Sha256,
    Bls12381Shake256, Error, Proof, PublicKey, SecretKey, Signature,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[allow(non_snake_case)]
struct KeyPairFixture {
    keyMaterial: String,
    keyInfo: String,
    keyDst: String,
    keyPair: KeyPairValue,
}

#[derive(Debug, Deserialize)]
#[allow(non_snake_case)]
struct KeyPairValue {
    secretKey: String,
    publicKey: String,
}

#[derive(Debug, Deserialize)]
#[allow(non_snake_case)]
struct SignatureFixture {
    signerKeyPair: KeyPairValue,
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
}

#[test]
fn sha256_keygen_matches_reference_fixture() {
    let fixture: KeyPairFixture = serde_json::from_str(include_str!(
        "../../tooling/fixtures/fixture_data/bls12-381-sha-256/keypair.json"
    ))
    .unwrap();

    let key_material = hex::decode(&fixture.keyMaterial).unwrap();
    let key_info = hex::decode(&fixture.keyInfo).unwrap();
    let key_dst = hex::decode(&fixture.keyDst).unwrap();

    let secret_key = keygen::<Bls12381Sha256>(&key_material, Some(&key_info), Some(&key_dst)).unwrap();
    let public_key = secret_key.to_public_key();

    assert_eq!(hex::encode(secret_key.to_bytes()), fixture.keyPair.secretKey);
    assert_eq!(hex::encode(public_key.to_bytes()), fixture.keyPair.publicKey);
}

#[test]
fn shake256_keygen_matches_reference_fixture() {
    let fixture: KeyPairFixture = serde_json::from_str(include_str!(
        "../../tooling/fixtures/fixture_data/bls12-381-shake-256/keypair.json"
    ))
    .unwrap();

    let key_material = hex::decode(&fixture.keyMaterial).unwrap();
    let key_info = hex::decode(&fixture.keyInfo).unwrap();
    let key_dst = hex::decode(&fixture.keyDst).unwrap();

    let secret_key = keygen::<Bls12381Shake256>(&key_material, Some(&key_info), Some(&key_dst)).unwrap();
    let public_key = secret_key.to_public_key();

    assert_eq!(hex::encode(secret_key.to_bytes()), fixture.keyPair.secretKey);
    assert_eq!(hex::encode(public_key.to_bytes()), fixture.keyPair.publicKey);
}

#[test]
fn verify_bytes_accepts_valid_signature_fixture() {
    let fixture = load_sha256_signature_fixture();
    let public_key = hex::decode(&fixture.signerKeyPair.publicKey).unwrap();
    let signature = hex::decode(&fixture.signature).unwrap();
    let header = hex::decode(&fixture.header).unwrap();
    let messages = decode_messages(&fixture.messages);
    let message_slices = message_refs(&messages);

    assert!(verify_bytes::<Bls12381Sha256, _>(
        &public_key,
        &signature,
        Some(&header),
        &message_slices
    )
    .is_ok());
}

#[test]
fn signature_roundtrip_preserves_bytes() {
    let fixture = load_sha256_signature_fixture();
    let signature_bytes = hex::decode(&fixture.signature).unwrap();
    let signature = Signature::from_bytes(&signature_bytes).unwrap();

    assert_eq!(signature.to_bytes().to_vec(), signature_bytes);
}

#[test]
fn proof_roundtrip_and_verify_bytes_accept_fixture() {
    let fixture = load_sha256_proof_fixture();
    let public_key = hex::decode(&fixture.signerPublicKey).unwrap();
    let proof_bytes = hex::decode(&fixture.proof).unwrap();
    let header = hex::decode(&fixture.header).unwrap();
    let presentation_header = hex::decode(&fixture.presentationHeader).unwrap();
    let all_messages = decode_messages(&fixture.messages);
    let disclosed = disclosed_messages(&all_messages, &fixture.disclosedIndexes);
    let disclosed_refs = message_refs(&disclosed);

    let proof = Proof::from_bytes(&proof_bytes).unwrap();
    assert_eq!(proof.to_bytes().unwrap(), proof_bytes);

    assert!(proof_verify_bytes::<Bls12381Sha256, _>(
        &public_key,
        &proof_bytes,
        Some(&header),
        Some(&presentation_header),
        &disclosed_refs,
        &fixture.disclosedIndexes
    )
    .is_ok());
}

#[test]
fn proof_gen_random_output_verifies() {
    let fixture: ProofFixture = serde_json::from_str(include_str!(
        "../../tooling/fixtures/fixture_data/bls12-381-sha-256/proof/proof002.json"
    ))
    .unwrap();

    let public_key = PublicKey::from_bytes(&hex::decode(&fixture.signerPublicKey).unwrap()).unwrap();
    let signature = Signature::from_bytes(&hex::decode(&fixture.signature).unwrap()).unwrap();
    let header = hex::decode(&fixture.header).unwrap();
    let presentation_header = hex::decode(&fixture.presentationHeader).unwrap();
    let messages = decode_messages(&fixture.messages);
    let message_slices = message_refs(&messages);
    let disclosed = disclosed_messages(&messages, &fixture.disclosedIndexes);
    let disclosed_refs = message_refs(&disclosed);

    let proof = proof_gen::<Bls12381Sha256, _>(
        &public_key,
        &signature,
        Some(&header),
        Some(&presentation_header),
        &message_slices,
        &fixture.disclosedIndexes,
    )
    .unwrap();

    assert!(proof_verify::<Bls12381Sha256, _>(
        &public_key,
        &proof,
        Some(&header),
        Some(&presentation_header),
        &disclosed_refs,
        &fixture.disclosedIndexes
    )
    .is_ok());
}

#[test]
fn proof_gen_rejects_duplicate_disclosed_indexes() {
    let fixture: ProofFixture = serde_json::from_str(include_str!(
        "../../tooling/fixtures/fixture_data/bls12-381-sha-256/proof/proof002.json"
    ))
    .unwrap();

    let public_key = PublicKey::from_bytes(&hex::decode(&fixture.signerPublicKey).unwrap()).unwrap();
    let signature = Signature::from_bytes(&hex::decode(&fixture.signature).unwrap()).unwrap();
    let header = hex::decode(&fixture.header).unwrap();
    let presentation_header = hex::decode(&fixture.presentationHeader).unwrap();
    let messages = decode_messages(&fixture.messages);
    let message_slices = message_refs(&messages);

    assert_eq!(
        proof_gen::<Bls12381Sha256, _>(
            &public_key,
            &signature,
            Some(&header),
            Some(&presentation_header),
            &message_slices,
            &[0, 0]
        ),
        Err(Error::InvalidDisclosureIndexes)
    );
}

#[test]
fn proof_verify_rejects_wrong_disclosed_message_count() {
    let fixture = load_sha256_proof_fixture();
    let public_key = PublicKey::from_bytes(&hex::decode(&fixture.signerPublicKey).unwrap()).unwrap();
    let proof = Proof::from_bytes(&hex::decode(&fixture.proof).unwrap()).unwrap();
    let header = hex::decode(&fixture.header).unwrap();
    let presentation_header = hex::decode(&fixture.presentationHeader).unwrap();
    let all_messages = decode_messages(&fixture.messages);
    let mut disclosed = disclosed_messages(&all_messages, &fixture.disclosedIndexes);
    disclosed.pop();
    let disclosed_refs = message_refs(&disclosed);

    assert_eq!(
        proof_verify::<Bls12381Sha256, _>(
            &public_key,
            &proof,
            Some(&header),
            Some(&presentation_header),
            &disclosed_refs,
            &fixture.disclosedIndexes
        ),
        Err(Error::InvalidDisclosureIndexes)
    );
}

#[test]
fn sign_output_is_accepted_by_verify_bytes() {
    let fixture = load_sha256_signature_fixture();
    let secret_key = SecretKey::from_bytes(&hex::decode(&fixture.signerKeyPair.secretKey).unwrap()).unwrap();
    let header = hex::decode(&fixture.header).unwrap();
    let messages = decode_messages(&fixture.messages);
    let message_slices = message_refs(&messages);

    let signature = sign::<Bls12381Sha256, _>(&secret_key, Some(&header), &message_slices).unwrap();
    let public_key = secret_key.to_public_key();

    assert!(verify_bytes::<Bls12381Sha256, _>(
        &public_key.to_bytes(),
        &signature.to_bytes(),
        Some(&header),
        &message_slices
    )
    .is_ok());
}

fn load_sha256_signature_fixture() -> SignatureFixture {
    serde_json::from_str(include_str!(
        "../../tooling/fixtures/fixture_data/bls12-381-sha-256/signature/signature001.json"
    ))
    .unwrap()
}

fn load_sha256_proof_fixture() -> ProofFixture {
    serde_json::from_str(include_str!(
        "../../tooling/fixtures/fixture_data/bls12-381-sha-256/proof/proof003.json"
    ))
    .unwrap()
}

fn decode_messages(messages: &[String]) -> Vec<Vec<u8>> {
    messages
        .iter()
        .map(|message| hex::decode(message).unwrap())
        .collect()
}

fn disclosed_messages(messages: &[Vec<u8>], indexes: &[usize]) -> Vec<Vec<u8>> {
    indexes.iter().map(|&idx| messages[idx].clone()).collect()
}

fn message_refs(messages: &[Vec<u8>]) -> Vec<&[u8]> {
    messages.iter().map(Vec::as_slice).collect()
}
