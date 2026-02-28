# Extracted BBS Flow

This folder pulls together the key material needed to follow the BBS
key-generation, signing, and verification path from this repository.

The repository does not contain an executable `Sign` / `Verify`
implementation. It contains:

- a Rust key generation tool in `tooling/keygen`
- a Rust generator derivation tool in `tooling/message-generators`
- normative signing and verification algorithms in
  `draft-irtf-cfrg-bbs-signatures.md`

To keep that distinction clear, this folder is organized as:

- `src/lib.rs`
  Runnable Rust implementation of BBS `KeyGen`, `Sign`, `Verify`,
  `ProofGen`, and `ProofVerify` over the repository's BLS12-381
  ciphersuites, with fixture-based tests.
- `Cargo.toml`
  Standalone crate manifest for the implementation above.
- `keygen_reference.rs`
  Extracted Rust reference code for `KeyGen`, `SkToPk`, and the
  `hash_to_scalar` helper.
- `create_generators_reference.rs`
  Extracted Rust reference code for the generator derivation used by the
  high-level `Sign` / `Verify` interface.
- `sign_verify_reference.md`
  Complete signing and verification flow assembled from the draft:
  interface procedures, core procedures, and required helper algorithms.

If you want a fully runnable BBS implementation, the next step is to wire
the draft algorithms in `sign_verify_reference.md` to a pairing library
using the same BLS12-381 ciphersuite definitions already used here.

That runnable implementation is now provided in `src/lib.rs`. The
reference files remain alongside it so the source can be audited against
the original draft and repository tooling.
