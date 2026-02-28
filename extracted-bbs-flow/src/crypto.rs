use std::marker::PhantomData;

use bls12_381::{
    hash_to_curve::{ExpandMessageState, HashToCurve, HashToField, InitExpandMessage},
    G1Projective, Scalar,
};

use crate::{
    ciphersuite::Ciphersuite,
    constants::{
        API_ID_SUFFIX, BP_MESSAGE_GENERATOR_SEED_SUFFIX, EXPAND_LEN, G1_POINT_LEN, H2S_DST_SUFFIX,
        MAP_MSG_TO_SCALAR_AS_HASH_SUFFIX, MESSAGE_GENERATOR_SEED_SUFFIX, SIG_GENERATOR_DST_SUFFIX,
        SIG_GENERATOR_SEED_SUFFIX,
    },
    encoding::{append_g1, validate_header_len},
    error::Error,
    types::PublicKey,
};

/// Precomputed generator set for a fixed message count and ciphersuite.
///
/// Reusing this avoids regenerating `P1`, `Q1`, and message generators
/// across repeated sign/verify/proof operations.
#[derive(Debug, Clone)]
pub struct GeneratorSet<C: Ciphersuite> {
    pub(crate) p1: G1Projective,
    pub(crate) q1: G1Projective,
    pub(crate) h_points: Vec<G1Projective>,
    pub(crate) api_id: Vec<u8>,
    pub(crate) _marker: PhantomData<C>,
}

impl<C: Ciphersuite> GeneratorSet<C> {
    /// Creates the generator set required for `message_count` messages.
    pub fn new(message_count: usize) -> Result<Self, Error> {
        let _ = u64::try_from(message_count).map_err(|_| Error::InvalidMessageCount)?;
        let generator_count = message_count
            .checked_add(1)
            .ok_or(Error::InvalidMessageCount)?;

        let api_id = C::api_id();
        let p1 = create_p1::<C>()?;
        let generators = create_generators::<C>(generator_count, &api_id)?;
        let q1 = generators[0];
        let h_points = generators[1..].to_vec();

        Ok(Self {
            p1,
            q1,
            h_points,
            api_id,
            _marker: PhantomData,
        })
    }

    /// Returns the number of message generators in the set.
    pub fn message_count(&self) -> usize {
        self.h_points.len()
    }

    /// Returns the API id bound to this generator set.
    pub fn api_id(&self) -> &[u8] {
        &self.api_id
    }
}

pub(crate) fn messages_to_scalars<C: Ciphersuite, M: AsRef<[u8]>>(
    messages: &[M],
    api_id: &[u8],
) -> Result<Vec<Scalar>, Error> {
    let _ = u64::try_from(messages.len()).map_err(|_| Error::InvalidMessageCount)?;
    let map_dst = map_dst(api_id);

    let mut out = Vec::with_capacity(messages.len());
    for message in messages {
        out.push(hash_to_scalar::<C>(message.as_ref(), &map_dst)?);
    }

    Ok(out)
}

pub(crate) fn calculate_domain<C: Ciphersuite>(
    public_key: &PublicKey,
    generators: &GeneratorSet<C>,
    header: &[u8],
) -> Result<Scalar, Error> {
    validate_header_len(header)?;
    let h_len = u64::try_from(generators.h_points.len()).map_err(|_| Error::InvalidMessageCount)?;

    let mut dom_octs =
        Vec::with_capacity(8 + G1_POINT_LEN * (1 + generators.h_points.len()) + generators.api_id.len());
    dom_octs.extend_from_slice(&h_len.to_be_bytes());
    append_g1(&mut dom_octs, generators.q1);
    for point in &generators.h_points {
        append_g1(&mut dom_octs, *point);
    }
    dom_octs.extend_from_slice(generators.api_id());

    let mut dom_input = Vec::with_capacity(public_key.bytes.len() + dom_octs.len() + 8 + header.len());
    dom_input.extend_from_slice(&public_key.bytes);
    dom_input.extend_from_slice(&dom_octs);
    dom_input.extend_from_slice(&(header.len() as u64).to_be_bytes());
    dom_input.extend_from_slice(header);

    let h2s_dst = h2s_dst(generators.api_id());
    hash_to_scalar::<C>(&dom_input, &h2s_dst)
}

pub(crate) fn compute_b<C: Ciphersuite>(
    generators: &GeneratorSet<C>,
    domain: Scalar,
    message_scalars: &[Scalar],
) -> G1Projective {
    let mut b = generators.p1 + (generators.q1 * domain);
    for (generator, message) in generators.h_points.iter().zip(message_scalars.iter()) {
        b += *generator * *message;
    }

    b
}

pub(crate) fn hash_to_scalar<C: Ciphersuite>(msg: &[u8], dst: &[u8]) -> Result<Scalar, Error> {
    if dst.len() > u8::MAX as usize {
        return Err(Error::InvalidDstLength);
    }

    let mut scalar = Scalar::zero();
    Scalar::hash_to_field::<C::Expander>(msg, dst, std::slice::from_mut(&mut scalar));
    Ok(scalar)
}

pub(crate) fn split_indexes(
    total: usize,
    disclosed_indexes: &[usize],
) -> Result<(Vec<usize>, Vec<usize>), Error> {
    let mut disclosed = Vec::with_capacity(disclosed_indexes.len());
    let mut cursor = 0usize;

    for &idx in disclosed_indexes {
        if idx >= total {
            return Err(Error::InvalidDisclosureIndexes);
        }
        if idx < cursor {
            return Err(Error::InvalidDisclosureIndexes);
        }
        if idx == cursor && disclosed.last().copied() == Some(idx) {
            return Err(Error::InvalidDisclosureIndexes);
        }
        disclosed.push(idx);
        cursor = idx.saturating_add(1);
    }

    let mut undisclosed = Vec::with_capacity(total.saturating_sub(disclosed.len()));
    let mut next_disclosed = 0usize;
    for idx in 0..total {
        if next_disclosed < disclosed.len() && disclosed[next_disclosed] == idx {
            next_disclosed += 1;
        } else {
            undisclosed.push(idx);
        }
    }

    Ok((disclosed, undisclosed))
}

pub(crate) fn h2s_dst(api_id: &[u8]) -> Vec<u8> {
    [api_id, H2S_DST_SUFFIX].concat()
}

fn create_p1<C: Ciphersuite>() -> Result<G1Projective, Error> {
    let seed_dst = [C::ID, API_ID_SUFFIX, SIG_GENERATOR_SEED_SUFFIX].concat();
    let generator_dst = [C::ID, API_ID_SUFFIX, SIG_GENERATOR_DST_SUFFIX].concat();
    let generator_seed = [C::ID, API_ID_SUFFIX, BP_MESSAGE_GENERATOR_SEED_SUFFIX].concat();

    expand_to_generator::<C>(&generator_seed, &seed_dst, &generator_dst)
}

fn create_generators<C: Ciphersuite>(
    count: usize,
    api_id: &[u8],
) -> Result<Vec<G1Projective>, Error> {
    let _ = u64::try_from(count).map_err(|_| Error::InvalidMessageCount)?;

    let seed_dst = [api_id, SIG_GENERATOR_SEED_SUFFIX].concat();
    let generator_dst = [api_id, SIG_GENERATOR_DST_SUFFIX].concat();
    let generator_seed = [api_id, MESSAGE_GENERATOR_SEED_SUFFIX].concat();

    let mut state = expand_once::<C>(&generator_seed, &seed_dst)?;
    let mut out = Vec::with_capacity(count);

    for i in 1..=count {
        let i = u64::try_from(i).map_err(|_| Error::InvalidMessageCount)?;
        let mut msg = Vec::with_capacity(state.len() + 8);
        msg.extend_from_slice(&state);
        msg.extend_from_slice(&i.to_be_bytes());
        state = expand_once::<C>(&msg, &seed_dst)?;
        out.push(hash_to_curve_g1::<C>(&state, &generator_dst)?);
    }

    Ok(out)
}

fn expand_to_generator<C: Ciphersuite>(
    seed: &[u8],
    seed_dst: &[u8],
    generator_dst: &[u8],
) -> Result<G1Projective, Error> {
    let state = expand_once::<C>(seed, seed_dst)?;
    let mut msg = Vec::with_capacity(state.len() + 8);
    msg.extend_from_slice(&state);
    msg.extend_from_slice(&1u64.to_be_bytes());

    let v = expand_once::<C>(&msg, seed_dst)?;
    hash_to_curve_g1::<C>(&v, generator_dst)
}

fn hash_to_curve_g1<C: Ciphersuite>(msg: &[u8], dst: &[u8]) -> Result<G1Projective, Error> {
    if dst.len() > u8::MAX as usize {
        return Err(Error::InvalidDstLength);
    }

    Ok(<G1Projective as HashToCurve<C::Expander>>::hash_to_curve(msg, dst))
}

fn expand_once<C: Ciphersuite>(msg: &[u8], dst: &[u8]) -> Result<Vec<u8>, Error> {
    if dst.len() > u8::MAX as usize {
        return Err(Error::InvalidDstLength);
    }

    let mut out = vec![0u8; EXPAND_LEN];
    let mut expander = C::Expander::init_expand(msg, dst, EXPAND_LEN);
    expander.read_into(&mut out);
    Ok(out)
}

fn map_dst(api_id: &[u8]) -> Vec<u8> {
    [api_id, MAP_MSG_TO_SCALAR_AS_HASH_SUFFIX].concat()
}
