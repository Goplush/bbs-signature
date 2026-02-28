use std::fmt;

/// Errors returned by the extracted BBS implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidKeyMaterialLength,
    InvalidKeyInfoLength,
    InvalidDstLength,
    InvalidSecretKey,
    InvalidPublicKey,
    InvalidSignature,
    InvalidProof,
    InvalidGeneratorCount,
    InvalidHeaderLength,
    InvalidMessageCount,
    InvalidSignatureScalar,
    InvalidProofScalar,
    InvalidRandomScalars,
    InvalidDisclosureIndexes,
    ZeroDenominator,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidKeyMaterialLength => "key material must be at least 32 bytes",
            Self::InvalidKeyInfoLength => "key_info must be at most 65535 bytes",
            Self::InvalidDstLength => "domain separation tag must be at most 255 bytes",
            Self::InvalidSecretKey => "invalid secret key encoding",
            Self::InvalidPublicKey => "invalid public key encoding",
            Self::InvalidSignature => "invalid signature encoding or verification failure",
            Self::InvalidProof => "invalid proof encoding or verification failure",
            Self::InvalidGeneratorCount => "generator count does not match message count",
            Self::InvalidHeaderLength => "header length exceeds the allowed range",
            Self::InvalidMessageCount => "message count exceeds the allowed range",
            Self::InvalidSignatureScalar => "signature scalar is zero",
            Self::InvalidProofScalar => "proof scalar is zero",
            Self::InvalidRandomScalars => "invalid random scalars for proof generation",
            Self::InvalidDisclosureIndexes => "disclosed indexes are invalid",
            Self::ZeroDenominator => "signature denominator is zero",
        };

        f.write_str(message)
    }
}

impl std::error::Error for Error {}
