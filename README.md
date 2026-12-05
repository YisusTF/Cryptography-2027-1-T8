# Secure Digital Document Vault

A Python command-line tool for encrypting documents, sharing them with selected
recipients and verifying the sender with digital signatures.

| Deliverable | Function |
|---|---|
| D2 | Password-based encryption with AES-256-GCM |
| D3 | Multi-recipient access with ECIES and Ed25519 keys |
| D5 | Sender authentication with Ed25519ph signatures |
| D6 | Password-protected key storage, secure backup/recovery and key lifecycle |

## Installation

Python 3.10 or newer is required (CI uses 3.12). Run from the project directory, in a new virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -c "import Cryptodome, ecies; print('dependencies OK')"
python -m unittest discover -s tests -v
```

On Windows, activate the environment with `.venv\Scripts\activate`. The `Cryptodome` module is provided by `pycryptodomex`; `ModuleNotFoundError: No module named 'Cryptodome'` means the dependencies were not installed in the interpreter running the tests. A recorded run is in [docs/D6_test_results.txt](docs/D6_test_results.txt).

## Usage

Use `vault_signed.py`. Every user gets **two separate key pairs** (signing and encryption), tracked with a persistent status. Passphrases need at least 12 characters. Add `--keys-dir DIR` to any command to choose a keystore.

```bash
python vault_signed.py keygen alice
python vault_signed.py keygen bob
python vault_signed.py status
python vault_signed.py encrypt sample_document.txt --to bob --signer alice --out signed_document.sddv
python vault_signed.py inspect signed_document.sddv --signer alice
python vault_signed.py decrypt signed_document.sddv --as bob --signer alice --out recovered_document.txt
```

### Using another person's key

Exchange only `.public.pem` files. Confirm the key ID with its owner over a separate trusted channel, then import it with that verified value:

```bash
python vault_signed.py import-public alice path/to/alice-sign-v1.public.pem --purpose signing --fingerprint KEY_ID
python vault_signed.py import-public bob path/to/bob-enc-v1.public.pem --purpose encryption --fingerprint KEY_ID
```

### Key lifecycle

```bash
python vault_signed.py rotate alice --purpose signing
python vault_signed.py retire alice-enc-v1 --reason "scheduled replacement"
python vault_signed.py revoke alice-sign-v1 --reason "no longer trusted"
python vault_signed.py compromise bob-enc-v1 --reason "laptop stolen"
python vault_signed.py migrate alice path/to/old-alice.private.pem
```

### Backup and recovery

```bash
python vault_signed.py backup-keystore --out keystore_backup
python vault_signed.py restore-keystore keystore_backup --keys-dir restored_keys
```

`backup-key ALIAS --out FILE` and `restore-key ALIAS FILE` handle a single encrypted private key. Never upload keystores or backups. See [D6 Key Management Design](docs/D6_key_management.md).

## Signature design

D5 follows **Encrypt → Add metadata → Hash → Sign → Store**.

The signature algorithm is **Ed25519ph**, the prehash variant of Ed25519 defined
in RFC 8032. The code passes a SHA-512 hash object to PyCryptodomex's EdDSA API,
which performs the standard Ed25519ph operation. Verification uses the same
algorithm. This is one fixed algorithm, with no algorithm selection from input.

The signed message is the ASCII encoding of JSON with sorted object keys,
compact separators and ASCII escapes. Recipient array order is preserved.
The prefix `SDDV|v3|signature|` identifies the signing context. The SHA-512 hash
covers every top-level field except `signature`:

- `metadata`: D5 format, version and signature algorithm.
- `header`: the original D3 format and algorithm identifiers.
- `recipients`: the complete ordered list of labels, key IDs and encrypted keys.
- `payload`: the complete D2 output, including its header, ciphertext, nonce
  and authentication tag.
- `signer_id`: SHA-256 of the signer's DER SubjectPublicKeyInfo public key,
  represented by 64 lowercase hexadecimal characters.

The raw 64-byte signature is stored as standard Base64. A version 3 signed
container keeps the D3 structure and adds three fields:

```text
{
  metadata: {format: SDDV, version: 3, signature_algorithm: Ed25519ph-SHA512},
  header: <D3 header, version 2>,
  recipients: <D3 recipient list>,
  payload: <complete D2 container: header, nonce, ciphertext, authentication_tag>,
  signer_id: <sender public key fingerprint>,
  signature: <Base64 signature>
}
```

The ciphertext and tag remain inside `payload`, preserving the existing D2/D3
implementation. The outer version is 3; the embedded D3 header remains version 2.
Whitespace and JSON object key order do not change the signed data. Any change
to a signed value, addition/removal of a field, or recipient reordering is
rejected. Duplicate JSON keys are rejected when reading the file.

### Why hash before signing?

SHA-512 represents the complete signed message with a fixed-size, collision
resistant digest. Ed25519ph defines how this prehash is signed, so verification
requires exactly the same signed content. The hash alone cannot authenticate
the sender: the private-key signature supplies authentication.

### Why sign ciphertext instead of plaintext?

A recipient can verify the encrypted package before decrypting it. The signature
binds the exact encrypted content and metadata without needing plaintext or a
recipient's private key. AES-GCM still authenticates the decrypted payload.

### What if verification is skipped or delayed?

An attacker could supply a container encrypted by someone else and claim it came
from Alice. Decrypting first could process or expose unauthenticated content.
D5 verifies the expected sender's signature before calling D3 decryption.

### What if metadata is excluded?

A signature over ciphertext alone would not authenticate recipient identities,
algorithm identifiers or other context. D5 signs all D3 AAD fields and the
complete D2 payload, plus the D5 metadata and signer fingerprint.

### Limits

A fingerprint proves identity only after the public key has been authenticated
through a trusted channel. A stolen private key can be used to forge signatures.
D5 does not implement replay detection or protection against a compromised
computer. Since D6, signing and encryption use separate key pairs and revocation
is recorded in the local key registry.

`vault_crypto.py` and `vault_hybrid.py` remain available for the earlier
assignments. They do not provide D5 sender authentication. D5 rejects unsigned
D2/D3 containers rather than silently falling back to unsigned decryption.

## Tests

Run all tests, including the existing D3 tests:

```bash
python -m unittest discover -s tests -v
```

Run only the signature tests:

```bash
python -m unittest discover -s tests -p test_vault_signed.py -v
```

Run only the D6 key-management acceptance tests:

```bash
python -m unittest discover -s tests -p test_vault_key_management.py -v
```

Each D5 test prints a description of the acceptance or rejection being checked;
`ok` confirms the expected result. Negative tests pass when the attack is rejected.
D5 tests are separated by a blank line. The five required tests are displayed as
`REQUIRED_TEST_01` through `REQUIRED_TEST_05`; their method names remain unchanged.

| Required case | Test |
|---|---|
| Valid signature accepted | `test_01_valid_signature_is_accepted` |
| Modified ciphertext rejected | `test_02_modified_ciphertext_is_rejected` |
| Modified metadata rejected | `test_03_modified_metadata_is_rejected` |
| Wrong public key rejected | `test_04_wrong_public_key_is_rejected` |
| Missing signature rejected | `test_05_removed_signature_is_rejected` |

Additional tests check forgery, unsigned containers, verification before
decryption, absence of plaintext after failure, file round trips, overwrite
protection and CLI behavior. GitHub Actions runs the suite on pushes and pull
requests.

## Files

| File | Purpose |
|---|---|
| `vault_crypto.py` | Existing D2 symmetric encryption |
| `vault_keys.py` | Existing D3 Ed25519 key management |
| `vault_hybrid.py` | Existing D3 multi-recipient encryption |
| `vault_signed.py` | D5 signatures, verification and command-line interface |
| `tests/test_vault_signed.py` | D5 tests |
| `tests/test_vault_keys.py`, `tests/test_vault_hybrid.py` | Existing D3 tests |
| `tests/test_vault_key_management.py` | D6 protection, tampering and recovery tests |
| `vault_lifecycle.py` | D6 key registry, lifecycle, policy and recovery |
| `tests/test_vault_lifecycle.py` | D6 lifecycle, key separation and recovery tests |
| `docs/D6_key_management.md` | D6 keystore design, lifecycle and threat-model discussion |
| `requirements.txt` | Existing dependencies |
| `.github/workflows/python-tests.yml` | Automated tests |

Never upload private keys, virtual environments or decrypted documents.

## References

- [RFC 8032: Ed25519 and Ed25519ph](https://www.rfc-editor.org/rfc/rfc8032)
- [PyCryptodome: EdDSA](https://www.pycryptodome.org/src/signature/eddsa)
