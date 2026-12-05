# D5 - Signature Design

## 1. Algorithms and versions

| Item | Value |
|---|---|
| Signature algorithm | Ed25519ph (RFC 8032), SHA-512 prehash, empty context |
| Identifier in the container | `metadata.signature_algorithm = "Ed25519ph-SHA512"` |
| Signed container version | `metadata.version = 3` |
| Embedded D3 header version | `header.version = 2` |
| Embedded D2 payload version | `payload.header.version = 1` |
| File key encryption (D3) | ECIES on Ed25519 (`ECIES-Ed25519-AES-256-GCM`) |
| Document encryption (D2) | AES-256-GCM |
| Signature encoding | 64 raw bytes, standard Base64 |
| Signer identifier | SHA-256 of the signer's DER SubjectPublicKeyInfo, lowercase hex |

RSA is not used for signing or for key encryption.

## 2. Why Ed25519ph instead of ordinary Ed25519

- The D5 flow is explicitly **Hash, Sign, Verify**. Ed25519ph is the standardized variant in which the caller prehashes the message with SHA-512, so that step is visible in the code and defined by RFC 8032.
- PyCryptodome selects Ed25519ph when it receives a SHA-512 hash object, so no custom "hash then sign" construction is needed.
- Trade-off: ordinary (pure) Ed25519 does not depend on the collision resistance of the prehash, and is the usual default when the whole message is available. Ed25519ph does depend on SHA-512 collision resistance, for which no practical attack is known. Our files are limited to 10 MiB, so we do not rely on a performance advantage.
- The two variants are not interchangeable: a signature made with one does not verify with the other. The algorithm is fixed and is never chosen from untrusted input.

## 3. Exact signed bytes

Let `S` be the object with exactly these five top-level fields of the container: `header`, `metadata`, `payload`, `recipients`, `signer_id`. The `signature` field is excluded.

```
M = ASCII("SDDV|v3|signature|") || ASCII(JSON(S))
signature = Ed25519ph-Sign(sender_private_key, SHA-512(M))
```

`JSON(S)` is produced by Python's `json.dumps` with:

| Option | Effect |
|---|---|
| `sort_keys=True` | Object keys sorted at every level |
| `separators=(",", ":")` | No spaces or line breaks |
| `ensure_ascii=True` | Non-ASCII characters escaped as `\uXXXX` |
| `allow_nan=False` | `NaN` and infinity are refused |

Array order is preserved, so the order of recipients is signed. Binary values are signed as the Base64 strings stored in the container. There is no length prefix, separator or trailing newline between or after the two parts of `M`.

Layout of `M` (values shortened, shown on several lines only for reading):

```
SDDV|v3|signature|{"header":{"format":"SDDV","key_encryption":"ECIES-Ed25519-AES-256-GCM",
"key_id_algorithm":"SHA-256-SPKI-DER","version":2},
"metadata":{"format":"SDDV","signature_algorithm":"Ed25519ph-SHA512","version":3},
"payload":{"authentication_tag":"...","ciphertext":"...","header":{...},"nonce":"..."},
"recipients":[{"encrypted_key":"...","id":"bob","key_id":"..."}],
"signer_id":"..."}
```

The implementation is `_signature_hash()` in `vault_signed.py`.

## 4. Sender trust

A valid signature only proves that the holder of a given private key signed the container. The recipient must separately establish whose key that is.

1. **Obtain:** the sender creates a key pair (`keygen`) and sends only the `.public.pem` file.
2. **Authenticate:** the recipient imports it (`import-public NAME FILE`), which prints the key ID. The recipient compares the full 64-character ID with the one the sender reads from their own computer (`fingerprint NAME`), over a separate trusted channel such as in person or a call with a known person. If they differ, the recipient deletes the imported file and does not use it.
3. **Associate:** the identity is the local name under which the verified key is stored in the recipient's key directory.
4. **Expect:** the recipient states the expected sender with `--signer NAME`. The key is loaded from the local key directory, never from the container. `signer_id` must match that key's ID, and the signature must verify.

Limits: the comparison in step 2 is a manual procedure that the program does not enforce. There is no certificate authority, revocation or rotation. Anyone who can write to the recipient's key directory can replace a trusted key.

## 5. Security decisions

- **Why hash before signing:** SHA-512 turns the signed bytes into a fixed-size digest, which Ed25519ph signs. The hash alone gives no authenticity; the private-key signature does.
- **Why sign ciphertext and not plaintext:** the recipient can reject a forged container before decrypting anything.
- **If the signature is not verified first:** unauthenticated content would reach key decryption and the parser, and plaintext of unknown origin could be accepted.
- **If metadata is excluded:** recipients, algorithm identifiers or the signer ID could be changed without invalidating the signature.
