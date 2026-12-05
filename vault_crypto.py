"""D2 - Secure Digital Document Vault, single-owner AES-256-GCM module.

Python 3.10+; cryptographic operations use PyCryptodomex.
Each encryption derives a 256-bit AES key from the password and a fresh salt.
The derived key is never stored in the container.
"""

import argparse
import base64
import binascii
import getpass
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from Cryptodome.Cipher import AES
from Cryptodome.Protocol.KDF import scrypt
from Cryptodome.Random import get_random_bytes


# Parameters are fixed by D2 payload format version 2, not controlled by input.
D2_FORMAT_VERSION = 2
MAX_FILE_SIZE = 10 * 1024 * 1024
MAX_CONTAINER_SIZE = 20 * 1024 * 1024
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
TAG_SIZE = 16
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
EXPECTED_OUTER = {"header", "nonce", "ciphertext", "authentication_tag"}
EXPECTED_HEADER = {
	"format", "version", "algorithm", "kdf", "kdf_params",
	"salt", "created_utc"
}


class VaultError(Exception):
	"""Expected invalid input or failed authentication (generic external error)."""


def _canonical_header(header):
	"""Canonical UTF-8 JSON is authenticated as additional authenticated data."""
	return b"SDDV|d2|v2|" + json.dumps(
		header, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
		allow_nan=False
	).encode("ascii")


def _extra_aad_bytes(extra_aad):
	"""Caller-supplied data, length-prefixed, authenticated after the header.

	Empty data adds nothing; nonempty data is length-prefixed.
	"""
	if not isinstance(extra_aad, bytes):
		raise VaultError("Additional authenticated data must be bytes.")
	if not extra_aad:
		return b""
	return len(extra_aad).to_bytes(8, "big") + extra_aad


def _b64(data):
	return base64.b64encode(data).decode("ascii")


def _unb64(value, field, expected_size=None):
	if not isinstance(value, str):
		raise VaultError("Invalid encrypted container.")
	try:
		data = base64.b64decode(value, validate=True)
	except (binascii.Error, ValueError):
		raise VaultError("Invalid encrypted container.") from None
	if _b64(data) != value or (expected_size is not None and len(data) != expected_size):
		raise VaultError("Invalid encrypted container.")
	return data


def _derive_key(password, salt):
	if not isinstance(password, str) or len(password) < 12:
		raise VaultError("Password must contain at least 12 characters.")
	return scrypt(password.encode("utf-8"), salt, KEY_SIZE,
		N=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)


def _validate_container(container):
	"""Reject malformed/unknown fields before expensive password derivation."""
	if not isinstance(container, dict) or set(container) != EXPECTED_OUTER:
		raise VaultError("Invalid encrypted container.")
	header = container["header"]
	if isinstance(header, dict) and header.get("version") == 1:
		raise VaultError("Legacy D2 payload version 1 is not supported; use the previous release to recover it.")
	if not isinstance(header, dict) or set(header) != EXPECTED_HEADER:
		raise VaultError("Invalid encrypted container.")
	params = header["kdf_params"]
	if (not isinstance(params, dict) or set(params) != {"n", "r", "p"}
		or any(type(value) is not int for value in params.values())):
		raise VaultError("Invalid KDF parameters.")
	if (header["format"] != "SDDV" or type(header["version"]) is not int
		or header["version"] != D2_FORMAT_VERSION or header["algorithm"] != "AES-256-GCM"
		or header["kdf"] != "scrypt"
		or header["kdf_params"] != {"n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P}):
		raise VaultError("Unsupported or invalid encrypted container.")
	created = header["created_utc"]
	if not isinstance(created, str) or not re.fullmatch(
		r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", created
	):
		raise VaultError("Invalid encrypted container.")
	try:
		datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ")
	except ValueError:
		raise VaultError("Invalid encrypted container.") from None
	_unb64(header["salt"], "salt", SALT_SIZE)
	_unb64(container["nonce"], "nonce", NONCE_SIZE)
	_unb64(container["authentication_tag"], "authentication_tag", TAG_SIZE)
	if len(_unb64(container["ciphertext"], "ciphertext")) > MAX_FILE_SIZE:
		raise VaultError("Encrypted file exceeds the 10 MiB limit.")
	return header


def encrypt_bytes(plaintext, password, extra_aad=b""):
	"""Return a JSON-serializable authenticated encrypted container.

	extra_aad is optional caller data (bytes) that is authenticated together
	with the header but not stored; the same bytes are required to decrypt.
	"""
	if not isinstance(plaintext, bytes):
		raise VaultError("Input content must be bytes.")
	if len(plaintext) > MAX_FILE_SIZE:
		raise VaultError("Input file exceeds the 10 MiB limit.")
	extra = _extra_aad_bytes(extra_aad)
	# Generate a fresh salt and nonce from the OS-backed CSPRNG.
	salt = get_random_bytes(SALT_SIZE)
	nonce = get_random_bytes(NONCE_SIZE)
	dek = _derive_key(password, salt)
	header = {
		"format": "SDDV",
		"version": D2_FORMAT_VERSION,
		"algorithm": "AES-256-GCM",
		"kdf": "scrypt",
		"kdf_params": {"n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P},
		"salt": _b64(salt),
		"created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
	}
	cipher = AES.new(dek, AES.MODE_GCM, nonce=nonce, mac_len=TAG_SIZE)
	cipher.update(_canonical_header(header))
	if extra:
		cipher.update(extra)
	ciphertext, tag = cipher.encrypt_and_digest(plaintext)
	return {
		"header": header,
		"nonce": _b64(nonce),
		"ciphertext": _b64(ciphertext),
		"authentication_tag": _b64(tag)
	}


def decrypt_bytes(container, password, extra_aad=b""):
	"""Only returns plaintext after AES-GCM tag verification succeeds."""
	header = _validate_container(container)
	extra = _extra_aad_bytes(extra_aad)
	dek = _derive_key(password, _unb64(header["salt"], "salt", SALT_SIZE))
	try:
		cipher = AES.new(dek, AES.MODE_GCM,
			nonce=_unb64(container["nonce"], "nonce", NONCE_SIZE), mac_len=TAG_SIZE)
		cipher.update(_canonical_header(header))
		if extra:
			cipher.update(extra)
		return cipher.decrypt_and_verify(
			_unb64(container["ciphertext"], "ciphertext"),
			_unb64(container["authentication_tag"], "authentication_tag", TAG_SIZE)
		)
	except ValueError:
		# Wrong password and failed GCM tag get the same message.
		raise VaultError("Authentication failed: wrong password or modified container.") from None


def _reject_duplicate_keys(pairs):
	result = {}
	for key, value in pairs:
		if key in result:
			raise VaultError("Invalid encrypted container: duplicate fields.")
		result[key] = value
	return result


def _reject_nonjson_constant(value):
	raise VaultError("Invalid encrypted container.")


def _safe_write_new(path, data):
	"""Never overwrite files; remove a partial output if writing fails."""
	created = False
	try:
		with path.open("xb") as output:
			created = True
			output.write(data)
	except Exception:
		if created:
			try:
				path.unlink()
			except OSError:
				pass
		raise


def _check_paths(source, target):
	if not source.is_file():
		raise VaultError("Input file does not exist.")
	if source.resolve() == target.resolve():
		raise VaultError("Input and output must be different files.")
	if target.exists():
		raise VaultError("Output already exists; choose another name.")
	if not target.parent.is_dir():
		raise VaultError("Output directory does not exist.")


def encrypt_file(input_path, output_path, password):
	source, target = Path(input_path), Path(output_path)
	_check_paths(source, target)
	if source.stat().st_size > MAX_FILE_SIZE:
		raise VaultError("Input file exceeds the 10 MiB limit.")
	container = encrypt_bytes(source.read_bytes(), password)
	encoded = (json.dumps(container, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
	_safe_write_new(target, encoded)
	return target


def decrypt_file(input_path, output_path, password):
	source, target = Path(input_path), Path(output_path)
	_check_paths(source, target)
	if source.stat().st_size > MAX_CONTAINER_SIZE:
		raise VaultError("Encrypted container exceeds the size limit.")
	try:
		container = json.loads(source.read_text(encoding="utf-8"),
			object_pairs_hook=_reject_duplicate_keys,
			parse_constant=_reject_nonjson_constant)
	except (UnicodeError, ValueError, RecursionError):
		raise VaultError("Invalid encrypted container.") from None
	plaintext = decrypt_bytes(container, password)
	# No plaintext is created until all authentication checks have passed.
	_safe_write_new(target, plaintext)
	return target


def main():
	parser = argparse.ArgumentParser(description="Single-owner AES-256-GCM document vault (D2)")
	sub = parser.add_subparsers(dest="command", required=True)
	for command in ("encrypt", "decrypt"):
		item = sub.add_parser(command)
		item.add_argument("input", help="Path of the source file")
		item.add_argument("--out", required=True, help="Path for the NEW output file")
	args = parser.parse_args()
	try:
		password = getpass.getpass("Vault password: ")
		if args.command == "encrypt":
			confirm = getpass.getpass("Confirm password: ")
			if password != confirm:
				raise VaultError("Passwords do not match.")
			result = encrypt_file(args.input, args.out, password)
		else:
			result = decrypt_file(args.input, args.out, password)
		print(f"Success: {result}")
	except (VaultError, OSError) as exc:
		parser.exit(status=1, message=f"Error: {exc}\n")


if __name__ == "__main__":
	main()
