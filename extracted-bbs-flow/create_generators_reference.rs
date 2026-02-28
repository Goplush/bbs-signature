use bls12_381_plus::{
    ExpandMsg, ExpandMsgXmd, ExpandMsgXof, G1Projective, G2Affine, G2Projective, Scalar,
};
use sha2::Sha256;
use sha3::Shake256;

pub trait BbsCiphersuite<'a> {
    const ID: &'a [u8];
    const API_ID_SUFFIX: &'a [u8] = b"H2G_HM2S_";

    type Expander: ExpandMsg;

    fn generator_seed() -> Vec<u8> {
        [Self::ID, Self::API_ID_SUFFIX, b"MESSAGE_GENERATOR_SEED"].concat()
    }

    fn bp_generator_seed() -> Vec<u8> {
        [Self::ID, Self::API_ID_SUFFIX, b"BP_MESSAGE_GENERATOR_SEED"].concat()
    }

    fn generator_seed_dst() -> Vec<u8> {
        [Self::ID, Self::API_ID_SUFFIX, b"SIG_GENERATOR_SEED_"].concat()
    }

    fn generator_dst() -> Vec<u8> {
        [Self::ID, Self::API_ID_SUFFIX, b"SIG_GENERATOR_DST_"].concat()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Bls12381Shake256;

impl<'a> BbsCiphersuite<'a> for Bls12381Shake256 {
    const ID: &'a [u8] = b"BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_";
    type Expander = ExpandMsgXof<Shake256>;
}

#[derive(Debug, Clone, Copy)]
pub struct Bls12381Sha256;

impl<'a> BbsCiphersuite<'a> for Bls12381Sha256 {
    const ID: &'a [u8] = b"BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_";
    type Expander = ExpandMsgXmd<Sha256>;
}

#[derive(Debug, Clone)]
pub struct Generators {
    pub g1_base_point: G1Projective,
    pub q1: G1Projective,
    pub message_generators: Vec<G1Projective>,
}

pub fn global_generators<'a, X>(len: usize) -> Generators
where
    X: BbsCiphersuite<'a>,
{
    make_generators::<X>(None, len)
}

pub fn signer_specific_generators<'a, X>(len: usize) -> Generators
where
    X: BbsCiphersuite<'a>,
{
    let sk = Scalar::random(rand::thread_rng());
    let pk = G2Projective::GENERATOR * sk;
    let seed = G2Affine::from(pk).to_compressed();

    make_generators::<X>(Some(seed.as_ref()), len)
}

pub fn make_generators<'a, X>(seed: Option<&[u8]>, len: usize) -> Generators
where
    X: BbsCiphersuite<'a>,
{
    const EXPAND_LEN: usize = 48;

    let default_seed = X::generator_seed();
    let seed = seed.unwrap_or(default_seed.as_slice());

    let base_point = make_g1_base_point::<X>();
    let mut generators = Vec::new();

    let mut v = vec![0u8; EXPAND_LEN];
    let mut buffer = vec![0u8; EXPAND_LEN];
    X::Expander::expand_message(seed, &X::generator_seed_dst(), &mut v);

    let mut n = 1u64;
    while generators.len() < len {
        v.extend_from_slice(&n.to_be_bytes());
        X::Expander::expand_message(&v, &X::generator_seed_dst(), &mut buffer);
        v = buffer.clone();
        n += 1;

        let candidate =
            G1Projective::hash::<<X as BbsCiphersuite>::Expander>(&v, &X::generator_dst());

        if !generators.contains(&candidate) {
            generators.push(candidate);
        }
    }

    Generators {
        g1_base_point: base_point,
        q1: generators[0],
        message_generators: generators[1..].to_vec(),
    }
}

pub fn make_g1_base_point<'a, X>() -> G1Projective
where
    X: BbsCiphersuite<'a>,
{
    let mut v = [0u8; 48];
    X::Expander::expand_message(&X::bp_generator_seed(), &X::generator_seed_dst(), &mut v);

    let extra = 1u64.to_be_bytes();
    let buffer = [v.as_ref(), extra.as_ref()].concat();

    X::Expander::expand_message(&buffer, &X::generator_seed_dst(), &mut v);
    G1Projective::hash::<<X as BbsCiphersuite>::Expander>(&v, &X::generator_dst())
}
