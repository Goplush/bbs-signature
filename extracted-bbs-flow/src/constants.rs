/// Encoded secret key length in bytes.
pub const SECRET_KEY_LEN: usize = 32;
/// Encoded public key length in bytes.
pub const PUBLIC_KEY_LEN: usize = 96;
/// Encoded signature length in bytes.
pub const SIGNATURE_LEN: usize = 80;
/// Compressed G1 point length in bytes.
pub const G1_POINT_LEN: usize = 48;
/// Compressed G2 point length in bytes.
pub const G2_POINT_LEN: usize = 96;
/// Scalar encoding length in bytes.
pub const SCALAR_LEN: usize = 32;
/// Minimum encoded proof length with zero undisclosed commitments.
pub const PROOF_LEN_FLOOR: usize = 3 * G1_POINT_LEN + 4 * SCALAR_LEN;

pub(crate) const EXPAND_LEN: usize = 48;

pub(crate) const API_ID_SUFFIX: &[u8] = b"H2G_HM2S_";
pub(crate) const KEYGEN_DST_SUFFIX: &[u8] = b"KEYGEN_DST_";
pub(crate) const H2S_DST_SUFFIX: &[u8] = b"H2S_";
pub(crate) const MAP_MSG_TO_SCALAR_AS_HASH_SUFFIX: &[u8] = b"MAP_MSG_TO_SCALAR_AS_HASH_";
pub(crate) const SIG_GENERATOR_SEED_SUFFIX: &[u8] = b"SIG_GENERATOR_SEED_";
pub(crate) const SIG_GENERATOR_DST_SUFFIX: &[u8] = b"SIG_GENERATOR_DST_";
pub(crate) const MESSAGE_GENERATOR_SEED_SUFFIX: &[u8] = b"MESSAGE_GENERATOR_SEED";
pub(crate) const BP_MESSAGE_GENERATOR_SEED_SUFFIX: &[u8] = b"BP_MESSAGE_GENERATOR_SEED";
