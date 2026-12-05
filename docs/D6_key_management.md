# D6 - Key Management Design and Security Discussion

## 1. Private key protection and storage format

The existing `KeyStore` is reused. No server, database, password file or new
dependency is needed. Private keys are stored as password-protected PKCS#8 PEM
(`EncryptedPrivateKeyInfo`), never as plaintext. New D6 keys use:

| Item | Choice |
| --- | --- |
| Curve | Ed25519 |
| KDF | scrypt |
| KDF work factor | N = 32768, r = 8, p = 1 |
| Salt | Random 16 bytes, unique to each encryption |
| Private-key protection | AES-256-GCM, with random 12-byte nonce and 16-byte authentication tag |
| Public-key identifier | SHA-256 fingerprint of DER SubjectPublicKeyInfo (64 hex characters) |
| Minimum passphrase length | 12 characters (length alone does not guarantee strength) |

This is the structured keystore format:

```text
vault_keys/
  registry.json               # key metadata and lifecycle status (no secrets)
  alice-sign-v1.private.pem   # encrypted PKCS#8: KDF/salt/nonce/tag/ciphertext inside PEM
  alice-sign-v1.public.pem    # public Ed25519 key, unencrypted
  alice-enc-v1.private.pem
  alice-enc-v1.public.pem
```

PKCS#8 embeds the key-encryption algorithm and its parameters in a standard
ASN.1 structure; a separate plaintext salt or JSON password file is **not**
required. File names identify aliases; the public key fingerprint identifies
the actual cryptographic key. The private/public fingerprint must match when
loading a private key. On POSIX, new private keys and backups use mode `0600`.
Public PEM files are intentionally shareable; the recipient must verify their
fingerprints by an independent trusted channel.

Each `registry.json` entry is indexed by key ID and stores `alias`, `owner`, `purpose`, `status`, `created_utc`, `expires_utc`, `changed_utc`, `reason` and `replaces`. It is written atomically. User names can have at most 22 characters, so that aliases fit the 32-character limit.

### Legacy AES-CBC keys

| | New keys | Legacy D3/D5 keys |
|---|---|---|
| Protection | scrypt + AES-256-GCM | scrypt + AES-256-CBC |
| Detects modification of the encrypted key | Yes, authentication tag | No authentication guarantee |
| Sign or decrypt | Allowed according to status | **Refused until migrated** |

`migrate USER FILE` opens the old key with its passphrase, writes an AES-GCM copy and registers it with purpose `legacy` and status `retired`: it can decrypt documents with a supported payload format and verify old signatures, but cannot create signatures or receive new files. D2 payload version 1 requires the previous implementation for recovery. Migration does not delete the old file; the user must remove it securely. It cannot prove that the CBC file was not altered before migration, so compare the printed key ID with the known one.

## 2. Password-based access

The CLI uses `getpass` when a private key is needed to sign, decrypt or restore.
The password is not stored on disk or cached. The encrypted private key is
decrypted into process memory only for that operation. Public-key operations
(`list-keys`, `fingerprint`, `inspect`, and recipient encryption) do not need
the recipient's private-key password. Copying a backup does not decrypt it.

The correct passphrase is required, but users must choose an unpredictable
one: twelve repeated characters would be weak. scrypt makes offline password
guesses more expensive; it cannot make a weak passphrase unguessable.

## 3. Secure backup and recovery

```bash
python vault_signed.py backup-keystore --out keystore_backup
python vault_signed.py restore-keystore keystore_backup --keys-dir restored_keys
```

- The backup contains the registry, public keys and the still-encrypted private keys. No key is decrypted to create it.
- Restore requires an empty keys directory and checks the passphrase and key ID of every private key **before** writing anything.
- Lifecycle status is restored as it was at backup time. Revocations made **after** the backup must be applied again, so back up after every status change.
- `backup-key` and `restore-key` copy a single private key. A key restored into a directory where it is not registered cannot be used by the signed CLI until it is registered.
- There is no password reset or key escrow: losing the passphrase means losing the key.

## 4. Key lifecycle

### Key separation

Every user has two independently generated Ed25519 key pairs: `signing` (Ed25519ph signatures) and `encryption` (ECIES sharing-secret encryption). The registry gives each key ID exactly one purpose, and the signed CLI refuses to use a key for the other one. Both keys of a new user may share a passphrase. The separation is enforced by the keystore policy; both use the same key type, so direct calls to the low-level library functions are not restricted.

### States and permissions

Status only moves forward: `active` → `retired` → `revoked` → `compromised` (steps may be skipped). Expiration is computed from `expires_utc` (default 365 days).

| State | Sign / receive new files | Verify signatures | Decrypt old files |
|---|---|---|---|
| active | Yes | Yes | Yes |
| expired | No | Yes | Yes |
| retired | No | Yes | Yes |
| revoked | No | No | Only with `--recovery` |
| compromised | No | No | Only with `--recovery` |

### Operations

| Stage | Command and behavior |
|---|---|
| Generation | `keygen USER [--days N]` creates both key pairs. |
| Usage | `--signer USER`, `--to USER` and `--as USER` select keys according to the table above. |
| Rotation | `rotate USER --purpose P` creates a new key and retires the previous one. Other users import the new public key, which supersedes the old one in their keystore. |
| Retirement | `retire ALIAS --reason TEXT` |
| Revocation | `revoke ALIAS --reason TEXT` |
| Compromise | `compromise ALIAS --reason TEXT` blocks the key first and then creates a replacement for a local active key. |
| Expiration | Automatic; rotate to continue signing or receiving. |

**Compromise response:** run `compromise`; tell every contact to run it for the same key in their keystores; distribute and verify the new public key; use `decrypt --recovery` to recover old documents and encrypt them again to the new key; back up the keystore. Signatures from a compromised key are rejected even for old files, because the signing date cannot be proven.

Rotation does not rewrite existing documents: their sharing secrets remain encrypted for the old key.

## 5. Access control and D3 sharing

The algorithm labels refer to separate operations in the implementation. D3
generates a random 256-bit sharing secret and calls ECIES for each recipient
to encrypt that secret; this is implemented in `vault_hybrid.py`, not only
named in its header. D2 derives the payload AES-256-GCM key directly with
scrypt, using the Base64 representation of the sharing secret as the password
and a fresh random salt. D6 private-key files independently use encrypted
PKCS#8 with scrypt and AES-256-GCM. D3 accepts 1–16 distinct recipients.
D5 signatures use Ed25519ph with SHA-512 as defined by RFC 8032.

- Only the private key matching an ECIES recipient `key_id` can recover that
  recipient's encrypted sharing secret; D2 AES-GCM still authenticates the payload.
- A correct password permits local use of an encrypted private key; an
  incorrect password is rejected.
- D5 checks a signature against the recipient's independently trusted sender
  public key **before** calling D3 decryption.
- D3 recipient selection remains unchanged. A backup does not add or remove
  recipients from an existing encrypted document.
- A private key cannot be loaded under a different public key identity without
  triggering a mismatch error.

## 6. D1 threat model alignment

The sender and recipient devices/key stores are trusted. Mallory can read,
copy, alter, delete or replay items in **untrusted storage and transit**.

**A. What if an attacker steals the keystore?** The private PEM is encrypted
with a password-derived AES-256-GCM key, while public PEMs do not grant
decryption rights. The attacker can attempt offline password guessing; their
success depends strongly on password entropy. Loss or deletion of the backup
cannot be prevented by encryption.

**B. What if a password is weak?** An attacker who stole the encrypted private
PEM may guess it offline. scrypt raises the cost of each guess but cannot
prevent success with a weak password. Users must select strong passphrases.

**C. What if a device is compromised?** Malware running on a trusted endpoint
could capture the password when it is typed, steal decrypted private-key
material from memory, modify trusted public keys, or read recovered plaintext.
This is outside the protection offered by the current application.

**Additional assumptions and limits:**

- The user authenticates exchanged public-key fingerprints out of band; file
  names and untrusted directories are not identity authorities.
- The local operating system protects a trusted user's files and processes.
- Revocation is local: there is no revocation server, so each user must apply it.
- The registry is not authenticated. Someone who can write to the keystore could
  change a status or replace entries; D1 assumes the local keystore is trusted.
- Concurrent commands on the same keystore are not supported.
- No replay defense, hardware security module, malware defense or password
  recovery is implemented. Expiration depends on the local clock.
- GCM detects tampering of new encrypted private keys; legacy CBC keys must be
  migrated before use. Valid signed documents with supported payload formats
  can still be replayed. D2 payload version 1 must be recovered using the
  previous implementation before re-encryption with the current version.

## 7. Automated acceptance tests

Run:

```bash
python -m unittest discover -s tests -v
```

The D6 test file demonstrates all five mandatory cases:

1. Correct password grants access.
2. Wrong password denies access.
3. Modified encrypted keystore is rejected.
4. Encrypted backup restores the same key, which can decrypt an old document.
5. Stolen keystore alone (without the password) cannot decrypt.

`tests/test_vault_lifecycle.py` covers key separation, verified import, rotation,
revocation, compromise, expiration, recovery after loss of the original keystore,
damaged registries and mandatory legacy migration. A recorded run is in
[D6_test_results.txt](D6_test_results.txt).

Additional tests protect against overwrites, identity substitution during
restore, incorrect recovery passwords and legacy D5 backup compatibility.

## References

- [PyCryptodome ECC key import/export](https://www.pycryptodome.org/src/public_key/ecc)
- [PyCryptodome password-based encryption](https://www.pycryptodome.org/src/io/pkcs8)
- [RFC 8032: Ed25519 signatures](https://www.rfc-editor.org/rfc/rfc8032)
