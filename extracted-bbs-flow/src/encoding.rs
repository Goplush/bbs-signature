use std::convert::TryInto;

use bls12_381::{G1Affine, G1Projective, Scalar};
use ff::Field;
use group::Curve;

use crate::{
    constants::{G1_POINT_LEN, SCALAR_LEN},
    error::Error,
};

pub(crate) fn append_scalar(out: &mut Vec<u8>, value: Scalar) {
    out.extend_from_slice(&scalar_to_bytes(value));
}

pub(crate) fn append_g1(out: &mut Vec<u8>, value: G1Projective) {
    out.extend_from_slice(&value.to_affine().to_compressed());
}

pub(crate) fn scalar_to_bytes(value: Scalar) -> [u8; SCALAR_LEN] {
    let mut out = value.to_bytes();
    out.reverse();
    out
}

pub(crate) fn scalar_from_bytes(bytes: &[u8]) -> Option<Scalar> {
    let mut le = copy_fixed::<SCALAR_LEN>(bytes)?;
    le.reverse();
    Option::<Scalar>::from(Scalar::from_bytes(&le))
}

pub(crate) fn copy_fixed<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    bytes.try_into().ok()
}

pub(crate) fn parse_g1_point(bytes: &[u8]) -> Option<G1Affine> {
    let point_bytes = copy_fixed::<G1_POINT_LEN>(bytes)?;
    let point = Option::<G1Affine>::from(G1Affine::from_compressed(&point_bytes))?;
    if bool::from(G1Projective::from(point).is_identity()) {
        return None;
    }

    Some(point)
}

pub(crate) fn validate_header_len(header: &[u8]) -> Result<(), Error> {
    let _ = u64::try_from(header.len()).map_err(|_| Error::InvalidHeaderLength)?;
    Ok(())
}

pub(crate) fn validate_nonzero_scalar(value: Scalar) -> Result<(), Error> {
    if bool::from(value.is_zero()) {
        Err(Error::InvalidProofScalar)
    } else {
        Ok(())
    }
}
