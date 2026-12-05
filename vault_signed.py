"""D5: Ed25519ph signatures over complete D3 encrypted containers."""

# >>>>>>>>>> Libraries <<<<<<<<<<
import argparse
import getpass
import json
from pathlib import Path

from Cryptodome.Hash import SHA512
from Cryptodome.Signature import eddsa

import vault_hybrid as hybrid
from vault_crypto import VaultError, _b64, _unb64, _check_paths, _safe_write_new
from vault_lifecycle import DEFAULT_DAYS, ManagedKeyStore, is_expired
from vault_keys import (
    KeyStore, public_key_fingerprint, validate_private_key, validate_public_key,
)

# >>>>>>>>>> Signed container format <<<<<<<<<<
METADATA = {"format": "SDDV", "version": 3, "signature_algorithm": "Ed25519ph-SHA512"}
SIGNED_FIELDS = {"metadata", "header", "recipients", "payload", "signer_id"}
SIGNATURE_FAILED = "Signature verification failed: wrong sender key or modified container."


def _signature_hash(container):
    content = {name: container[name] for name in SIGNED_FIELDS}
    encoded = json.dumps(content, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True, allow_nan=False).encode("ascii")
    return SHA512.new(b"SDDV|v3|signature|" + encoded)


# >>>>>>>>>> Signature generation and verification <<<<<<<<<<
def sign_container(container, private_key):
    validate_private_key(private_key)
    hybrid._validate_container(container)
    signed = {
        **container, "metadata": dict(METADATA),
        "signer_id": public_key_fingerprint(private_key),
    }
    signed["signature"] = _b64(
        eddsa.new(private_key, "rfc8032").sign(_signature_hash(signed))
    )
    return signed


def verify_container(container, sender_public_key):
    validate_public_key(sender_public_key)
    if not isinstance(container, dict) or set(container) != SIGNED_FIELDS | {"signature"}:
        raise VaultError("Invalid signed container: signature and all signed fields are required.")
    if container["metadata"] != METADATA or type(container["metadata"].get("version")) is not int:
        raise VaultError("Unsupported signed container metadata.")
    if container["signer_id"] != public_key_fingerprint(sender_public_key):
        raise VaultError(SIGNATURE_FAILED)
    signature = _unb64(container["signature"], "signature", 64)
    try:
        eddsa.new(sender_public_key, "rfc8032").verify(_signature_hash(container), signature)
    except (ValueError, TypeError, OverflowError, RecursionError):
        raise VaultError(SIGNATURE_FAILED) from None
    return {name: container[name] for name in ("header", "recipients", "payload")}


# >>>>>>>>>> Encryption and verified decryption <<<<<<<<<<
def signed_encrypt_bytes(plaintext, recipients, sender_private_key):
    return sign_container(hybrid.hybrid_encrypt_bytes(plaintext, recipients), sender_private_key)


def signed_decrypt_bytes(container, recipient_private_key, sender_public_key):
    encrypted = verify_container(container, sender_public_key)
    return hybrid.hybrid_decrypt_bytes(encrypted, recipient_private_key)


def signed_encrypt_file(input_path, output_path, recipients, sender_private_key):
    source, target = Path(input_path), Path(output_path)
    _check_paths(source, target)
    if source.stat().st_size > hybrid.MAX_FILE_SIZE:
        raise VaultError("Input file exceeds the 10 MiB limit.")
    container = signed_encrypt_bytes(source.read_bytes(), recipients, sender_private_key)
    _safe_write_new(target, (json.dumps(container, indent=2) + "\n").encode("utf-8"))
    return target


def signed_decrypt_file(input_path, output_path, recipient_private_key, sender_public_key):
    source, target = Path(input_path), Path(output_path)
    _check_paths(source, target)
    plaintext = signed_decrypt_bytes(
        hybrid._read_container(source), recipient_private_key, sender_public_key)
    _safe_write_new(target, plaintext)
    return target


# >>>>>>>>>> Command line interface <<<<<<<<<<
def _build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--keys-dir", default=hybrid.DEFAULT_KEYS_DIR)
    parser = argparse.ArgumentParser(description="Signed multi-recipient document vault (D5/D6)")
    sub = parser.add_subparsers(dest="command", required=True)

    def add(name, *positional):
        item = sub.add_parser(name, parents=[common])
        for argument in positional:
            item.add_argument(argument)
        return item

    purposes = ("signing", "encryption")
    add("keygen", "name").add_argument("--days", type=int, default=DEFAULT_DAYS)
    add("list-keys")
    add("status")
    add("fingerprint", "name")
    item = add("import-public", "name", "file")
    item.add_argument("--purpose", choices=purposes, required=True)
    item.add_argument("--fingerprint", required=True, help="Key ID verified with the owner")
    item = add("rotate", "name")
    item.add_argument("--purpose", choices=purposes, required=True)
    item.add_argument("--days", type=int, default=DEFAULT_DAYS)
    for name in ("retire", "revoke", "compromise"):
        add(name, "alias").add_argument("--reason", required=True)
    add("migrate", "name", "file")
    add("backup-key", "name").add_argument("--out", required=True)
    add("restore-key", "name", "file")
    add("backup-keystore").add_argument("--out", required=True)
    add("restore-keystore", "source")
    for name in ("encrypt", "decrypt", "inspect"):
        item = add(name, "input")
        item.add_argument("--signer", required=True, help="Expected sender's user name")
        if name != "inspect":
            item.add_argument("--out", required=True)
        if name == "encrypt":
            item.add_argument("--to", action="append", required=True, metavar="NAME")
        if name == "decrypt":
            item.add_argument("--as", dest="user", required=True, metavar="NAME")
            item.add_argument("--recovery", action="store_true",
                              help="Allow a revoked or compromised key to read old documents")
    return parser


def _run_keys(args, managed):
    """Key lifecycle, backup and recovery commands."""
    command = args.command
    if command == "keygen":
        created = managed.create_user(args.name, hybrid._prompt_new_passphrase(), args.days)
        for purpose, (alias, key_id) in created.items():
            print(f"Created {purpose} key '{alias}' | Key ID: {key_id}")
    elif command == "status":
        for key_id, record in managed.records().items():
            expired = " (expired)" if is_expired(record) else ""
            print(f"{record['alias']}\t{record['owner']}\t{record['purpose']}\t"
                  f"{record['status']}{expired}\texpires {record['expires_utc']}\t{key_id}")
    elif command == "import-public":
        path = Path(args.file)
        if not path.is_file():
            raise VaultError("Public key file does not exist.")
        alias, _ = managed.import_public(args.name, args.purpose, path.read_bytes(), args.fingerprint)
        print(f"Imported verified {args.purpose} key as '{alias}'.")
    elif command == "rotate":
        alias, key_id = managed.rotate(args.name, args.purpose, hybrid._prompt_new_passphrase(), args.days)
        print(f"Rotated. New key '{alias}' | Key ID: {key_id}\nShare and verify the new public key.")
    elif command in ("retire", "revoke"):
        managed.set_status(args.alias, "retired" if command == "retire" else "revoked", args.reason)
        print(f"Key '{args.alias}' is now {'retired' if command == 'retire' else 'revoked'}.")
    elif command == "compromise":
        _, record = managed.find(args.alias)
        local = managed.store._path(args.alias, "private").is_file()
        # Block the key before asking for anything else.
        managed.set_status(args.alias, "compromised", args.reason)
        print(f"Key '{args.alias}' is marked compromised and will no longer sign or encrypt.")
        if local and record["purpose"] != "legacy" and record["status"] == "active":
            alias, key_id = managed.rotate(record["owner"], record["purpose"],
                                           hybrid._prompt_new_passphrase())
            print(f"Replacement key '{alias}' | Key ID: {key_id}")
        print("Notify the other users: their keystores must mark this key too.")
    elif command == "migrate":
        alias, key_id = managed.migrate_legacy(
            args.name, args.file, getpass.getpass("Legacy key passphrase: "))
        print(f"Migrated to AES-GCM as retired key '{alias}' | Key ID: {key_id}")
    elif command == "backup-key":
        print(f"Encrypted key backup saved to: {managed.store.backup_private(args.name, args.out)}")
    elif command == "restore-key":
        password = getpass.getpass("Backup private key passphrase: ")
        fingerprint = managed.store.restore_private(args.name, args.file, password)
        print(f"Restored '{args.name}' | Key ID: {fingerprint}")
    elif command == "backup-keystore":
        print(f"Keystore backup saved to: {managed.backup(args.out)}")
    elif command == "restore-keystore":
        count = managed.restore(args.source,
                                lambda alias: getpass.getpass(f"Passphrase for {alias}: "))
        print(f"Restored {count} key(s). Re-apply any revocation made after this backup.")
    else:
        hybrid._run(args)


def _run(args):
    managed = ManagedKeyStore(args.keys_dir)
    if args.command not in ("encrypt", "decrypt", "inspect"):
        _run_keys(args, managed)
        return
    if args.command == "encrypt":
        recipients = [(name, managed.recipient_public(name)) for name in args.to]
        sender = managed.signing_key(args.signer, getpass.getpass("Sender private key passphrase: "))
        result = signed_encrypt_file(args.input, args.out, recipients, sender)
        print(f"SUCCESS: Encrypted the document for {len(recipients)} recipient(s) and signed it.")
        print(f"Signer: {args.signer} | Key ID: {public_key_fingerprint(sender)}")
        print(f"Signed container saved to: {result}")
        return
    container = hybrid._read_container(Path(args.input))
    signer_id = container.get("signer_id") if isinstance(container, dict) else None
    encrypted = verify_container(container, managed.verification_public(args.signer, signer_id))
    print(f"VERIFIED: Signature matches sender '{args.signer}'.")
    print(f"Signer Key ID: {signer_id}")
    print("The encrypted content, recipient list and metadata passed signature verification.")
    hybrid._validate_container(encrypted)
    if args.command == "inspect":
        for recipient in encrypted["recipients"]:
            print(f"Recipient: {recipient['id']} | Key ID: {recipient['key_id']}")
        return
    source, target = Path(args.input), Path(args.out)
    _check_paths(source, target)
    private = managed.decryption_key(
        args.user, {entry["key_id"] for entry in encrypted["recipients"]},
        getpass.getpass("Recipient private key passphrase: "), args.recovery)
    _safe_write_new(target, hybrid.hybrid_decrypt_bytes(encrypted, private))
    print(f"SUCCESS: Decrypted as '{args.user}'; recovered document saved to: {target}")


def main(argv=None):
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        _run(args)
    except (VaultError, OSError) as exc:
        parser.exit(status=1, message=f"REJECTED: {exc}\n")


if __name__ == "__main__":
    main()
