# Sign / Verify Reference Flow

This repository does not ship runnable `Sign` / `Verify` source code.
The complete flow below is extracted from
`draft-irtf-cfrg-bbs-signatures.md` and grouped so the path from key
generation to verification is easy to follow in one place.

## 1. Key Material

### `KeyGen`

```text
SK = KeyGen(key_material, key_info, key_dst)

Inputs:
- key_material (required), secret octet string, length >= 32
- key_info (optional), defaults to ""
- key_dst (optional), defaults to ciphersuite_id || "KEYGEN_DST_"

Procedure:
1. if length(key_material) < 32, return INVALID
2. if length(key_info) > 65535, return INVALID
3. derive_input = key_material || I2OSP(length(key_info), 2) || key_info
4. SK = hash_to_scalar(derive_input, key_dst)
5. if SK is INVALID, return INVALID
6. return SK
```

### `SkToPk`

```text
PK = SkToPk(SK)

Procedure:
1. W = SK * BP2
2. return point_to_octets_E2(W)
```

## 2. High-Level Interface

### `Sign`

```text
signature = Sign(SK, PK, header, messages)

Parameters:
- api_id = ciphersuite_id || "H2G_HM2S_"

Procedure:
1. message_scalars = messages_to_scalars(messages, api_id)
2. generators = create_generators(length(messages) + 1, api_id)
3. signature = CoreSign(SK, PK, generators, header, message_scalars, api_id)
4. if signature is INVALID, return INVALID
5. return signature
```

### `Verify`

```text
result = Verify(PK, signature, header, messages)

Parameters:
- api_id = ciphersuite_id || "H2G_HM2S_"

Procedure:
1. message_scalars = messages_to_scalars(messages, api_id)
2. generators = create_generators(length(messages) + 1, api_id)
3. result = CoreVerify(PK, signature, generators, header, message_scalars, api_id)
4. return result
```

## 3. Core Algorithms

### `CoreSign`

```text
signature = CoreSign(SK, PK, generators, header, messages, api_id)

Definitions:
- hash_to_scalar_dst = api_id || "H2S_"

Deserialization:
1. L = length(messages)
2. if length(generators) != L + 1, return INVALID
3. (msg_1, ..., msg_L) = messages
4. (Q_1, H_1, ..., H_L) = generators

Procedure:
1. domain = calculate_domain(PK, Q_1, (H_1, ..., H_L), header, api_id)
2. e = hash_to_scalar(serialize((SK, msg_1, ..., msg_L, domain)), hash_to_scalar_dst)
3. B = P1 + Q_1 * domain + H_1 * msg_1 + ... + H_L * msg_L
4. A = B * (1 / (SK + e))
5. return signature_to_octets((A, e))
```

### `CoreVerify`

```text
result = CoreVerify(PK, signature, generators, header, messages, api_id)

Deserialization:
1. signature_result = octets_to_signature(signature)
2. if signature_result is INVALID, return INVALID
3. (A, e) = signature_result
4. W = octets_to_pubkey(PK)
5. if W is INVALID, return INVALID
6. L = length(messages)
7. if length(generators) != L + 1, return INVALID
8. (msg_1, ..., msg_L) = messages
9. (Q_1, H_1, ..., H_L) = generators

Procedure:
1. domain = calculate_domain(PK, Q_1, (H_1, ..., H_L), header, api_id)
2. B = P1 + Q_1 * domain + H_1 * msg_1 + ... + H_L * msg_L
3. if h(A, W) * h(A * e - B, BP2) != Identity_GT, return INVALID
4. return VALID
```

## 4. Required Helper Algorithms

### `create_generators`

```text
generators = create_generators(count, api_id)

Definitions:
- seed_dst = api_id || "SIG_GENERATOR_SEED_"
- generator_dst = api_id || "SIG_GENERATOR_DST_"
- generator_seed = api_id || "MESSAGE_GENERATOR_SEED"

Procedure:
1. v = expand_message(generator_seed, seed_dst, expand_len)
2. for i in (1, 2, ..., count):
3.    v = expand_message(v || I2OSP(i, 8), seed_dst, expand_len)
4.    generator_i = hash_to_curve_g1(v, generator_dst)
5. return (generator_1, ..., generator_count)
```

This repo's closest executable equivalent is `create_generators_reference.rs`.

### `messages_to_scalars`

```text
msg_scalars = messages_to_scalars(messages, api_id)

Definitions:
- map_dst = api_id || "MAP_MSG_TO_SCALAR_AS_HASH_"

Procedure:
1. L = length(messages)
2. for i in (1, ..., L):
3.    msg_scalar_i = hash_to_scalar(messages[i], map_dst)
4. return (msg_scalar_1, ..., msg_scalar_L)
```

### `hash_to_scalar`

```text
hashed_scalar = hash_to_scalar(msg_octets, dst)

Procedure:
1. uniform_bytes = expand_message(msg_octets, dst, expand_len)
2. return OS2IP(uniform_bytes) mod r
```

The extracted Rust implementation in `keygen_reference.rs` uses the
repository's actual loop-until-nonzero logic from `tooling/keygen`.

### `calculate_domain`

```text
domain = calculate_domain(PK, Q_1, H_Points, header, api_id)

Definitions:
- hash_to_scalar_dst = api_id || "H2S_"

Deserialization:
1. L = length(H_Points)
2. (H_1, ..., H_L) = H_Points

Procedure:
1. dom_array = (L, Q_1, H_1, ..., H_L)
2. dom_octs = serialize(dom_array) || api_id
3. dom_input = PK || dom_octs || I2OSP(length(header), 8) || header
4. return hash_to_scalar(dom_input, hash_to_scalar_dst)
```

### `serialize`

```text
octets_result = serialize(input_array)

Procedure:
1. let octets_result be an empty octet string
2. for el in input_array:
3.    if el is a point of G1: el_octs = point_to_octets_E1(el)
4.    else if el is a point of G2: el_octs = point_to_octets_E2(el)
5.    else if el is a scalar: el_octs = I2OSP(el, octet_scalar_length)
6.    else if el is an integer between 0 and 2^64 - 1: el_octs = I2OSP(el, 8)
7.    else: return INVALID
8.    octets_result = octets_result || el_octs
9. return octets_result
```

### `signature_to_octets`

```text
signature_octets = signature_to_octets((A, e))

Procedure:
1. return serialize((A, e))
```

### `octets_to_signature`

```text
signature = octets_to_signature(signature_octets)

Procedure:
1. expected_len = octet_point_length + octet_scalar_length
2. if length(signature_octets) != expected_len, return INVALID
3. A_octets = signature_octets[0..(octet_point_length - 1)]
4. A = octets_to_point_E1(A_octets)
5. if A is INVALID, return INVALID
6. if A == Identity_G1, return INVALID
7. if subgroup_check_G1(A) returns INVALID, return INVALID
8. index = octet_point_length
9. end_index = index + octet_scalar_length - 1
10. e = OS2IP(signature_octets[index..end_index])
11. if e = 0 or e >= r, return INVALID
12. return (A, e)
```

### `octets_to_pubkey`

```text
W = octets_to_pubkey(PK)

Procedure:
1. W = octets_to_point_E2(PK)
2. if W is INVALID, return INVALID
3. if subgroup_check_G2(W) is INVALID, return INVALID
4. if W == Identity_G2, return INVALID
5. return W
```

## 5. What Is Still Missing

To make this a runnable signer/verifier, you still need to implement the
glue code that:

- serializes scalars exactly as the ciphersuite requires
- deserializes and subgroup-checks G1 and G2 points
- computes the pairing equation in `CoreVerify`
- wires the helper procedures together in a concrete Rust module
