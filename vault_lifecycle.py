"""D6: persistent key lifecycle management on top of the encrypted KeyStore.

Every key has ONE purpose and a status stored in <keys-dir>/registry.json:

	purpose  signing | encryption | legacy
	status   active -> retired -> revoked -> compromised   (never backwards)

Expiration is derived from expires_utc. Operations fail closed: a key that is
not registered, or whose files do not match its registered key ID, is refused.
The registry contains no secrets, but it is not authenticated: it relies on
the D1 assumption that the local keystore cannot be written by an attacker.
"""

import json
import os
import shutil
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from vault_crypto import VaultError, _reject_duplicate_keys
from vault_keys import (
	KeyStore, export_public_pem, import_private_pem, import_public_pem,
	public_key_fingerprint, validate_name,
)

REGISTRY_NAME = "registry.json"
REGISTRY_FORMAT = {"format": "SDDV-registry", "version": 1}
PURPOSES = {"signing": "sign", "encryption": "enc", "legacy": "legacy"}
STATUS_RANK = {"active": 0, "retired": 1, "revoked": 2, "compromised": 3}
DEFAULT_DAYS = 365
MAX_REGISTRY_SIZE = 1024 * 1024
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
FIELDS = {"alias", "owner", "purpose", "status", "created_utc", "expires_utc",
	"changed_utc", "reason", "replaces"}


def _now():
	return datetime.now(timezone.utc)


def _stamp(moment):
	return moment.strftime(TIME_FORMAT)


def _parse(value):
	return datetime.strptime(value, TIME_FORMAT).replace(tzinfo=timezone.utc)


def is_expired(record, now=None):
	return (now or _now()) >= _parse(record["expires_utc"])


class ManagedKeyStore:
	def __init__(self, directory):
		self.store = KeyStore(directory)
		self.directory = self.store.directory
		self.path = self.directory / REGISTRY_NAME

	# ----- registry persistence -----
	def records(self):
		"""Return {key_id: record}; a damaged registry is rejected."""
		if not self.path.exists():
			return {}
		try:
			if self.path.stat().st_size > MAX_REGISTRY_SIZE:
				raise ValueError
			data = json.loads(self.path.read_text(encoding="utf-8"),
				object_pairs_hook=_reject_duplicate_keys)
			if set(data) != {"format", "version", "keys"} or any(
					data[name] != value for name, value in REGISTRY_FORMAT.items()):
				raise ValueError
			for key_id, record in data["keys"].items():
				if (len(key_id) != 64 or set(record) != FIELDS
						or record["purpose"] not in PURPOSES
						or record["status"] not in STATUS_RANK):
					raise ValueError
				validate_name(record["alias"])
				validate_name(record["owner"])
				_parse(record["expires_utc"])
			return data["keys"]
		except (ValueError, TypeError, KeyError, AttributeError, UnicodeError):
			raise VaultError("Key registry is damaged or invalid.") from None

	def _save(self, keys):
		"""Atomic replacement, so an interrupted write keeps the old registry."""
		self.directory.mkdir(parents=True, exist_ok=True)
		handle, temporary = tempfile.mkstemp(dir=self.directory, suffix=".tmp")
		try:
			with os.fdopen(handle, "w", encoding="utf-8") as output:
				json.dump({**REGISTRY_FORMAT, "keys": keys}, output, indent=2, sort_keys=True)
			os.replace(temporary, self.path)
		finally:
			if os.path.exists(temporary):
				os.unlink(temporary)

	# ----- lookup -----
	def find(self, alias):
		for key_id, record in self.records().items():
			if record["alias"] == alias:
				return key_id, record
		raise VaultError(f"No registered key named '{alias}'.")

	def _owned(self, owner, purposes):
		return [(key_id, record) for key_id, record in self.records().items()
			if record["owner"] == owner and record["purpose"] in purposes]

	def _next_alias(self, owner, purpose):
		number = 1
		used = {record["alias"] for record in self.records().values()}
		while True:
			alias = validate_name(f"{owner}-{PURPOSES[purpose]}-v{number}")
			if alias not in used and not self.store._path(alias, "public").exists():
				return alias
			number += 1

	def _record(self, alias, owner, purpose, days, status="active", replaces=None):
		if not isinstance(days, int) or not 1 <= days <= 3650:
			raise VaultError("Validity must be between 1 and 3650 days.")
		now = _now()
		return {"alias": alias, "owner": owner, "purpose": purpose, "status": status,
			"created_utc": _stamp(now), "expires_utc": _stamp(now + timedelta(days=days)),
			"changed_utc": _stamp(now), "reason": None, "replaces": replaces}

	def _checked_public(self, key_id, record):
		key = self.store.load_public(record["alias"])
		if public_key_fingerprint(key) != key_id:
			raise VaultError("Key file does not match its registered key ID.")
		return key

	def _private(self, key_id, record, passphrase):
		self._checked_public(key_id, record)
		return self.store.load_private(record["alias"], passphrase)

	# ----- generation, import and migration -----
	def _generate(self, owner, purpose, passphrase, days, replaces=None):
		alias = self._next_alias(owner, purpose)
		record = self._record(alias, owner, purpose, days, replaces=replaces)
		return self.store.create_key_pair(alias, passphrase), record

	def create_user(self, owner, passphrase, days=DEFAULT_DAYS):
		"""Create two independent key pairs: one for signing, one for encryption."""
		validate_name(owner)
		if self._owned(owner, PURPOSES):
			raise VaultError(f"User '{owner}' already has keys; use rotate.")
		keys, created = self.records(), {}
		for purpose in ("signing", "encryption"):
			key_id, record = self._generate(owner, purpose, passphrase, days)
			keys[key_id] = record
			created[purpose] = (record["alias"], key_id)
			self._save(keys)
		return created

	def import_public(self, owner, purpose, pem_data, expected_key_id, days=DEFAULT_DAYS):
		"""Register another user's key only if its verified key ID matches."""
		if purpose not in ("signing", "encryption"):
			raise VaultError("Purpose must be signing or encryption.")
		key = import_public_pem(pem_data)
		key_id = public_key_fingerprint(key)
		if key_id != expected_key_id:
			raise VaultError("Key ID does not match the expected fingerprint; key not imported.")
		keys = self.records()
		if key_id in keys:
			raise VaultError("This key is already registered; one key has one purpose.")
		alias = self._next_alias(validate_name(owner), purpose)
		record = self._record(alias, owner, purpose, days)
		self.store.import_public(alias, export_public_pem(key))
		# A newly verified key supersedes the previous active one of that purpose.
		for old, previous in self._owned(owner, (purpose,)):
			if previous["status"] == "active":
				keys[old] = {**previous, "status": "retired", "reason": "superseded",
					"changed_utc": _stamp(_now())}
				record["replaces"] = old
		keys[key_id] = record
		self._save(keys)
		return alias, key_id

	def migrate_legacy(self, owner, backup_path, passphrase):
		"""Re-encrypt a D3/D5 key with AES-GCM and register it as retired.

		A legacy key was used for both purposes, so it may only read old data:
		decrypt old containers and verify old signatures.
		"""
		data = Path(backup_path)
		if not data.is_file():
			raise VaultError("Key file does not exist.")
		key = import_private_pem(data.read_bytes(), passphrase)
		keys = self.records()
		if public_key_fingerprint(key) in keys:
			raise VaultError("This key is already registered.")
		alias = self._next_alias(validate_name(owner), "legacy")
		record = self._record(alias, owner, "legacy", DEFAULT_DAYS, status="retired")
		key_id = self.store.restore_private(alias, data, passphrase)
		keys[key_id] = record
		self._save(keys)
		return alias, key_id

	# ----- status changes -----
	def set_status(self, alias, status, reason):
		key_id, record = self.find(alias)
		if status not in STATUS_RANK or STATUS_RANK[status] <= STATUS_RANK[record["status"]]:
			raise VaultError(f"Cannot change a {record['status']} key to {status}.")
		if not isinstance(reason, str) or not reason.strip():
			raise VaultError("A reason is required.")
		keys = self.records()
		keys[key_id] = {**record, "status": status, "reason": reason.strip()[:200],
			"changed_utc": _stamp(_now())}
		self._save(keys)
		return key_id

	def rotate(self, owner, purpose, passphrase, days=DEFAULT_DAYS):
		"""Create a replacement key and retire the active one."""
		if purpose not in ("signing", "encryption"):
			raise VaultError("Purpose must be signing or encryption.")
		owned = self._owned(owner, (purpose,))
		if not any(self.store._path(r["alias"], "private").is_file() for _, r in owned):
			raise VaultError(f"No local {purpose} private key to rotate for '{owner}'.")
		active = [key_id for key_id, r in owned if r["status"] == "active"]
		previous = active[0] if active else owned[-1][0]
		key_id, record = self._generate(owner, purpose, passphrase, days, replaces=previous)
		keys = self.records()
		for old in active:
			keys[old] = {**keys[old], "status": "retired", "reason": "rotated",
				"changed_utc": _stamp(_now())}
		keys[key_id] = record
		self._save(keys)
		return record["alias"], key_id

	def report_compromise(self, alias, reason, passphrase=None, days=DEFAULT_DAYS):
		"""Mark the key compromised first; then replace it if it is a local key."""
		_, record = self.find(alias)
		self.set_status(alias, "compromised", reason)
		local = self.store._path(alias, "private").is_file()
		if local and record["purpose"] != "legacy" and passphrase is not None:
			if not any(r["status"] == "active"
					for _, r in self._owned(record["owner"], (record["purpose"],))):
				return self.rotate(record["owner"], record["purpose"], passphrase, days)
		return None

	# ----- policy: which key may do what -----
	def _active(self, owner, purpose):
		for key_id, record in self._owned(owner, (purpose,)):
			if record["status"] == "active" and not is_expired(record):
				return key_id, record
		raise VaultError(f"No active, unexpired {purpose} key for '{owner}'.")

	def signing_key(self, owner, passphrase):
		return self._private(*self._active(owner, "signing"), passphrase)

	def recipient_public(self, owner):
		return self._checked_public(*self._active(owner, "encryption"))

	def verification_public(self, owner, signer_id):
		"""Active, retired or expired keys verify; revoked and compromised never do."""
		for key_id, record in self._owned(owner, ("signing", "legacy")):
			if key_id == signer_id:
				if record["status"] in ("revoked", "compromised"):
					raise VaultError(f"Signer key is {record['status']}; signature not trusted.")
				return self._checked_public(key_id, record)
		raise VaultError(f"The signer is not a registered signing key of '{owner}'.")

	def decryption_key(self, owner, recipient_key_ids, passphrase, recovery=False):
		"""Old keys still read old data; revoked/compromised need explicit recovery."""
		for key_id, record in self._owned(owner, ("encryption", "legacy")):
			if key_id in recipient_key_ids:
				if record["status"] in ("revoked", "compromised") and not recovery:
					raise VaultError(f"Recipient key is {record['status']}; "
						"use --recovery only to re-protect old documents.")
				return self._private(key_id, record, passphrase)
		raise VaultError("Access denied: no registered key of this user is a recipient.")

	# ----- whole keystore backup and recovery -----
	def backup(self, destination):
		"""Copy registry, public keys and still-encrypted private keys."""
		target = Path(destination)
		keys = self.records()
		if not keys:
			raise VaultError("There is no registered key to back up.")
		if target.exists():
			raise VaultError("Backup destination already exists.")
		target.mkdir(parents=True, mode=0o700)
		try:
			for key_id, record in keys.items():
				self._checked_public(key_id, record)
				alias = record["alias"]
				shutil.copyfile(self.store._path(alias, "public"), target / f"{alias}.public.pem")
				if self.store._path(alias, "private").is_file():
					self.store.backup_private(alias, target / f"{alias}.private.pem")
			shutil.copyfile(self.path, target / REGISTRY_NAME)
		except Exception:
			shutil.rmtree(target, ignore_errors=True)
			raise
		return target

	def restore(self, source, passphrase_for):
		"""Restore into an empty keystore after checking every key.

		passphrase_for(alias) returns the passphrase of that private key.
		"""
		if self.directory.exists() and any(self.directory.iterdir()):
			raise VaultError("Restore requires an empty keys directory.")
		backup = ManagedKeyStore(source)
		keys = backup.records()
		if not keys:
			raise VaultError("The backup has no valid key registry.")
		private = []
		for key_id, record in keys.items():
			backup._checked_public(key_id, record)
			if backup.store._path(record["alias"], "private").is_file():
				backup._private(key_id, record, passphrase_for(record["alias"]))
				private.append(record["alias"])
		self.directory.mkdir(parents=True, exist_ok=True)
		for path in backup.directory.iterdir():
			if path.name.endswith(".public.pem"):
				shutil.copyfile(path, self.directory / path.name)
		for alias in private:
			self.store._write_private(alias, backup.store._path(alias, "private").read_bytes())
		self._save(keys)
		return len(keys)
