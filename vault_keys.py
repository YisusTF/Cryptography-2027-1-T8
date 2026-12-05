"""D3 - Functions & constants (helper file)
This file exist just for readeability of the project
"""

import hashlib
import os
import re
from pathlib import Path

from Cryptodome.PublicKey import ECC
from Cryptodome.IO import PEM
from Cryptodome.Util.asn1 import DerObjectId, DerSequence

from vault_crypto import VaultError


# Constants 
CURVE = "Ed25519"
RAW_KEY_SIZE = 32
MIN_PASSPHRASE_LENGTH = 12
MAX_KEY_FILE_SIZE = 64 * 1024
NAME_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,32}")
PRIVATE_PEM_HEADER = b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
# D6: authenticated encryption protects new private-key files against tampering.
# Existing D3/D5 AES-CBC PEM files remain readable and can be restored as GCM.
KEY_PROTECTION = "scryptAndAES256-GCM"
KEY_PROTECTION_PARAMS = {
	"iteration_count": 2**15, "salt_size": 16, "block_size": 8, "parallelization": 1
}


#  Validation helpers 
def validate_name(name):
	"""Names are restricted so they cannot alter the key file path."""
	if not isinstance(name, str) or not NAME_PATTERN.fullmatch(name):
		raise VaultError("Invalid name: use 1-32 letters, digits, '_' or '-'.")
	return name


def _check_passphrase(passphrase):
	if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE_LENGTH:
		raise VaultError("Passphrase must contain at least 12 characters.")


def validate_public_key(key):
	"""Accept only Ed25519 public keys."""
	if not isinstance(key, ECC.EccKey) or key.has_private():
		raise VaultError("A valid Ed25519 public key is required.")
	if key.curve != CURVE:
		raise VaultError("Unsupported public key: Ed25519 required.")
	return key


def validate_private_key(key):
	if not isinstance(key, ECC.EccKey) or not key.has_private():
		raise VaultError("A valid Ed25519 private key is required.")
	validate_public_key(key.public_key())
	return key


#  Key generation, identification and raw encoding
def generate_key_pair():
	"""Random Ed25519 key pair from the OS-backed CSPRNG."""
	return ECC.generate(curve=CURVE)


def public_key_fingerprint(key):
	"""Key ID: SHA-256 of the DER SubjectPublicKeyInfo, as lowercase hex."""
	return hashlib.sha256(key.public_key().export_key(format="DER")).hexdigest()


def private_key_bytes(key):
	"""Raw 32-byte Ed25519 seed, the private-key format eciespy expects."""
	validate_private_key(key)
	return key.seed


def public_key_bytes(key):
	"""Raw 32-byte Ed25519 public key, the public-key format eciespy expects."""
	validate_public_key(key.public_key())
	return key.public_key().export_key(format="raw")


# PEM import and export 
def export_private_pem(key, passphrase):
	_check_passphrase(passphrase)
	validate_private_key(key)
	return key.export_key(
		format="PEM", passphrase=passphrase,
		protection=KEY_PROTECTION, prot_params=KEY_PROTECTION_PARAMS
	).encode("ascii")


def export_public_pem(key):
	return key.public_key().export_key(format="PEM").encode("ascii")


def import_private_pem(data, passphrase):
	if (not isinstance(data, bytes) or len(data) > MAX_KEY_FILE_SIZE
		or not data.lstrip().startswith(PRIVATE_PEM_HEADER)):
		raise VaultError("The file is not a password-protected private key.")
	try:
		key = ECC.import_key(data, passphrase=passphrase)
	except (ValueError, IndexError, TypeError, KeyError):
		raise VaultError("Could not open the private key: wrong passphrase or damaged file.") from None
	return validate_private_key(key)


def import_public_pem(data):
	if not isinstance(data, bytes) or len(data) > MAX_KEY_FILE_SIZE:
		raise VaultError("Invalid public key file.")
	try:
		key = ECC.import_key(data)
	except (ValueError, IndexError, TypeError, KeyError):
		raise VaultError("Invalid public key file.") from None
	return validate_public_key(key)


def is_authenticated_pem(data):
	"""True only if the private key is protected with AES-256-GCM."""
	try:
		der = PEM.decode(data.decode("ascii"))[0]
		algorithm = DerSequence().decode(DerSequence().decode(der)[0])
		scheme = DerSequence().decode(DerSequence().decode(algorithm[1])[1])
		return DerObjectId().decode(scheme[0]).value == "2.16.840.1.101.3.4.1.46"
	except (ValueError, IndexError, TypeError, UnicodeError):
		return False


# File helpers 
def _write_new(path, data, mode):
	"""Create a new file exclusively; an existing file is never replaced."""
	flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
	try:
		descriptor = os.open(path, flags, mode)
	except FileExistsError:
		raise VaultError(f"File already exists: {path.name}") from None
	with os.fdopen(descriptor, "wb") as output:
		output.write(data)


def _read_key_file(path):
	if not path.is_file():
		raise VaultError(f"Key file not found: {path.name}")
	if path.stat().st_size > MAX_KEY_FILE_SIZE:
		raise VaultError("Key file exceeds the size limit.")
	return path.read_bytes()


# Key storing 
class KeyStore:
	"""Directory holding <name>.private.pem and <name>.public.pem files."""

	def __init__(self, directory):
		self.directory = Path(directory)

	def _path(self, name, kind):
		return self.directory / f"{validate_name(name)}.{kind}.pem"

	def create_key_pair(self, name, passphrase):
		private_path, public_path = self._path(name, "private"), self._path(name, "public")
		_check_passphrase(passphrase)
		if private_path.exists() or public_path.exists():
			raise VaultError(f"A key named '{name}' already exists.")
		key = generate_key_pair()
		private_pem = export_private_pem(key, passphrase)
		self.directory.mkdir(parents=True, exist_ok=True)
		_write_new(private_path, private_pem, 0o600)
		try:
			_write_new(public_path, export_public_pem(key) + b"\n", 0o644)
		except Exception:
			private_path.unlink(missing_ok=True)
			raise
		return public_key_fingerprint(key)

	def load_public(self, name):
		return import_public_pem(_read_key_file(self._path(name, "public")))

	def load_private(self, name, passphrase):
		data = _read_key_file(self._path(name, "private"))
		key = import_private_pem(data, passphrase)
		if not is_authenticated_pem(data):
			raise VaultError("Legacy AES-CBC private key: migrate it before use "
				"(vault_signed.py migrate).")
		public = self.load_public(name)
		if public_key_fingerprint(key) != public_key_fingerprint(public):
			raise VaultError("Private and public key identities do not match.")
		return key

	def _write_private(self, name, data):
		"""Write an already encrypted private PEM with owner-only permissions."""
		_write_new(self._path(name, "private"), data, 0o600)

	def backup_private(self, name, output_path):
		"""Copy only the encrypted private PEM, never plaintext key material."""
		data = _read_key_file(self._path(name, "private"))
		if not data.lstrip().startswith(PRIVATE_PEM_HEADER):
			raise VaultError("The private key is not encrypted.")
		_write_new(Path(output_path), data, 0o600)
		return Path(output_path)

	def restore_private(self, name, backup_path, passphrase):
		"""Restore a protected private key, keeping its public identity consistent."""
		private_path, public_path = self._path(name, "private"), self._path(name, "public")
		if private_path.exists() or private_path.is_symlink():
			raise VaultError(f"A private key named '{name}' already exists.")
		key = import_private_pem(_read_key_file(Path(backup_path)), passphrase)
		fingerprint = public_key_fingerprint(key)
		if public_path.exists():
			if public_key_fingerprint(self.load_public(name)) != fingerprint:
				raise VaultError("Backup key does not match the stored public key.")
		elif public_path.is_symlink():
			raise VaultError("Invalid public key path.")
		# Convert legacy AES-CBC backups into authenticated AES-GCM on restore.
		protected = export_private_pem(key, passphrase)
		self.directory.mkdir(parents=True, exist_ok=True)
		_write_new(private_path, protected, 0o600)
		try:
			if not public_path.exists():
				_write_new(public_path, export_public_pem(key) + b"\n", 0o644)
		except Exception:
			private_path.unlink(missing_ok=True)
			raise
		return fingerprint

	def import_public(self, name, pem_data):
		"""Register another user's public key after validating it."""
		key = import_public_pem(pem_data)
		self.directory.mkdir(parents=True, exist_ok=True)
		_write_new(self._path(name, "public"), export_public_pem(key) + b"\n", 0o644)
		return public_key_fingerprint(key)

	def list_keys(self):
		"""Return (name, fingerprint, has_private_key) for each stored public key."""
		if not self.directory.is_dir():
			return []
		entries = []
		for path in sorted(self.directory.glob("*.public.pem")):
			name = path.name[: -len(".public.pem")]
			if not NAME_PATTERN.fullmatch(name):
				continue
			key = import_public_pem(_read_key_file(path))
			has_private = self._path(name, "private").is_file()
			entries.append((name, public_key_fingerprint(key), has_private))
		return entries
