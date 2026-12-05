"""D6 follow-up: persistent lifecycle, key separation and recovery tests."""

import contextlib
import io
import json
import shutil
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import vault_hybrid
import vault_lifecycle
import vault_signed
from vault_crypto import VaultError
from vault_keys import (
	KEY_PROTECTION_PARAMS, KeyStore, export_public_pem, is_authenticated_pem,
	public_key_fingerprint,
)
from vault_lifecycle import ManagedKeyStore

PASSPHRASE = "Course-Project-Secure-Passphrase-2026!"
NEW_PASSPHRASE = "Another-Strong-Passphrase-2027!"
DOCUMENT = b"Lifecycle test document."


class LifecycleTests(unittest.TestCase):
	def setUp(self):
		temp = tempfile.TemporaryDirectory()
		self.addCleanup(temp.cleanup)
		self.folder = Path(temp.name)
		self.keys = ManagedKeyStore(self.folder / "keys")
		self.created = self.keys.create_user("alice", PASSPHRASE)

	def container(self):
		return vault_signed.signed_encrypt_bytes(
			DOCUMENT, [("alice", self.keys.recipient_public("alice"))],
			self.keys.signing_key("alice", PASSPHRASE))

	def open(self, store, container, passphrase=PASSPHRASE, recovery=False):
		public = store.verification_public("alice", container["signer_id"])
		private = store.decryption_key(
			"alice", {e["key_id"] for e in container["recipients"]}, passphrase, recovery)
		return vault_signed.signed_decrypt_bytes(container, private, public)

	def status(self, alias, store=None):
		return (store or self.keys).find(alias)[1]["status"]

	def test_01_signing_and_encryption_keys_are_separate(self):
		self.assertNotEqual(self.created["signing"][1], self.created["encryption"][1])
		container = self.container()
		self.assertEqual(container["signer_id"], self.created["signing"][1])
		self.assertEqual(container["recipients"][0]["key_id"], self.created["encryption"][1])
		with self.assertRaises(VaultError):
			self.keys.verification_public("alice", self.created["encryption"][1])
		with self.assertRaises(VaultError):
			self.keys.decryption_key("alice", {self.created["signing"][1]}, PASSPHRASE)

	def test_02_one_key_cannot_be_registered_for_two_purposes(self):
		other = ManagedKeyStore(self.folder / "bob")
		alias, key_id = self.created["signing"]
		pem = export_public_pem(self.keys.store.load_public(alias))
		other.import_public("alice", "signing", pem, key_id)
		with self.assertRaises(VaultError):
			other.import_public("alice", "encryption", pem, key_id)

	def test_03_import_requires_the_verified_fingerprint(self):
		other = ManagedKeyStore(self.folder / "bob")
		pem = export_public_pem(self.keys.recipient_public("alice"))
		with self.assertRaises(VaultError):
			other.import_public("alice", "encryption", pem, "0" * 64)
		self.assertEqual(other.records(), {})

	def test_03b_importing_a_rotated_key_supersedes_the_old_one(self):
		bob = ManagedKeyStore(self.folder / "bob")
		for alias_number in (1, 2):
			if alias_number == 2:
				self.keys.rotate("alice", "encryption", NEW_PASSPHRASE)
			public = self.keys.recipient_public("alice")
			bob.import_public("alice", "encryption", export_public_pem(public),
				public_key_fingerprint(public))
		self.assertEqual(self.status("alice-enc-v1", bob), "retired")
		self.assertEqual(public_key_fingerprint(bob.recipient_public("alice")),
			public_key_fingerprint(self.keys.recipient_public("alice")))

	def test_04_rotation_persists_and_old_documents_stay_readable(self):
		old = self.container()
		for purpose in ("signing", "encryption"):
			self.keys.rotate("alice", purpose, NEW_PASSPHRASE)
		reopened = ManagedKeyStore(self.keys.directory)
		self.assertEqual(self.status("alice-sign-v1", reopened), "retired")
		self.assertEqual(self.status("alice-enc-v2", reopened), "active")
		self.assertEqual(self.open(reopened, old), DOCUMENT)
		new = vault_signed.signed_encrypt_bytes(
			DOCUMENT, [("alice", reopened.recipient_public("alice"))],
			reopened.signing_key("alice", NEW_PASSPHRASE))
		self.assertNotEqual(new["signer_id"], old["signer_id"])
		self.assertNotEqual(new["recipients"][0]["key_id"], old["recipients"][0]["key_id"])

	def test_05_revoked_signer_is_rejected(self):
		container = self.container()
		self.keys.set_status("alice-sign-v1", "revoked", "left the team")
		with self.assertRaises(VaultError):
			self.open(ManagedKeyStore(self.keys.directory), container)
		with self.assertRaises(VaultError):
			self.keys.signing_key("alice", PASSPHRASE)

	def test_06_revoked_recipient_cannot_receive_new_files(self):
		self.keys.set_status("alice-enc-v1", "revoked", "no longer used")
		with self.assertRaises(VaultError):
			self.keys.recipient_public("alice")

	def test_07_status_never_moves_backwards(self):
		self.keys.set_status("alice-sign-v1", "revoked", "test")
		for status in ("active", "retired", "revoked"):
			with self.subTest(status=status), self.assertRaises(VaultError):
				self.keys.set_status("alice-sign-v1", status, "undo")

	def test_08_compromise_blocks_the_key_and_creates_a_replacement(self):
		container = self.container()
		alias, _ = self.keys.report_compromise("alice-enc-v1", "stolen laptop", NEW_PASSPHRASE)
		self.assertEqual(alias, "alice-enc-v2")
		self.assertEqual(self.status("alice-enc-v1"), "compromised")
		with self.assertRaises(VaultError):
			self.open(self.keys, container)
		self.assertEqual(self.open(self.keys, container, recovery=True), DOCUMENT)

	def test_09_compromised_signer_is_never_trusted(self):
		container = self.container()
		self.keys.report_compromise("alice-sign-v1", "leaked", NEW_PASSPHRASE)
		with self.assertRaises(VaultError):
			self.open(self.keys, container, recovery=True)

	def test_10_expired_keys_cannot_sign_or_receive_but_can_read(self):
		container = self.container()
		later = vault_lifecycle._now() + timedelta(days=400)
		with patch.object(vault_lifecycle, "_now", return_value=later):
			with self.assertRaises(VaultError):
				self.keys.signing_key("alice", PASSPHRASE)
			with self.assertRaises(VaultError):
				self.keys.recipient_public("alice")
			self.assertEqual(self.open(self.keys, container), DOCUMENT)

	def test_11_recovery_after_loss_of_the_original_keystore(self):
		container = self.container()
		backup = self.keys.backup(self.folder / "backup")
		shutil.rmtree(self.keys.directory)
		restored = ManagedKeyStore(self.folder / "new-device")
		self.assertEqual(restored.restore(backup, lambda alias: PASSPHRASE), 2)
		self.assertEqual(self.open(restored, container), DOCUMENT)

	def test_12_restore_preserves_lifecycle_status(self):
		self.keys.set_status("alice-sign-v1", "revoked", "test")
		backup = self.keys.backup(self.folder / "backup")
		restored = ManagedKeyStore(self.folder / "new-device")
		restored.restore(backup, lambda alias: PASSPHRASE)
		self.assertEqual(self.status("alice-sign-v1", restored), "revoked")

	def test_13_restore_with_wrong_passphrase_writes_nothing(self):
		backup = self.keys.backup(self.folder / "backup")
		restored = ManagedKeyStore(self.folder / "new-device")
		with self.assertRaises(VaultError):
			restored.restore(backup, lambda alias: "wrong-passphrase-2026")
		self.assertFalse(restored.directory.exists())

	def test_14_damaged_registry_and_swapped_key_files_fail_closed(self):
		sign = self.keys.store._path("alice-sign-v1", "public")
		original = sign.read_bytes()
		sign.write_bytes(self.keys.store._path("alice-enc-v1", "public").read_bytes())
		with self.assertRaises(VaultError):
			self.keys.signing_key("alice", PASSPHRASE)
		sign.write_bytes(original)
		self.keys.path.write_text("{}", encoding="utf-8")
		with self.assertRaises(VaultError):
			self.keys.signing_key("alice", PASSPHRASE)

	def test_15_legacy_cbc_key_must_be_migrated_before_use(self):
		old = KeyStore(self.folder / "legacy")
		old.create_key_pair("carol", PASSPHRASE)
		key = old.load_private("carol", PASSPHRASE)
		path = old._path("carol", "private")
		path.write_bytes(key.export_key(format="PEM", passphrase=PASSPHRASE,
			protection="scryptAndAES256-CBC", prot_params=KEY_PROTECTION_PARAMS).encode("ascii"))
		self.assertFalse(is_authenticated_pem(path.read_bytes()))
		with self.assertRaises(VaultError):
			old.load_private("carol", PASSPHRASE)
		document = vault_hybrid.hybrid_encrypt_bytes(DOCUMENT, [("carol", key.public_key())])
		alias, key_id = self.keys.migrate_legacy("carol", path, PASSPHRASE)
		self.assertTrue(is_authenticated_pem(self.keys.store._path(alias, "private").read_bytes()))
		private = self.keys.decryption_key("carol", {key_id}, PASSPHRASE)
		self.assertEqual(vault_hybrid.hybrid_decrypt_bytes(document, private), DOCUMENT)
		with self.assertRaises(VaultError):
			self.keys.signing_key("carol", PASSPHRASE)
		with self.assertRaises(VaultError):
			self.keys.recipient_public("carol")

	def test_16_cli_lifecycle_commands(self):
		keys = ["--keys-dir", str(self.keys.directory)]
		with patch.object(vault_signed.getpass, "getpass", return_value=NEW_PASSPHRASE), \
				contextlib.redirect_stdout(io.StringIO()) as output:
			vault_signed.main(["rotate", "alice", "--purpose", "signing"] + keys)
			vault_signed.main(["revoke", "alice-sign-v1", "--reason", "old"] + keys)
			vault_signed.main(["compromise", "alice-enc-v1", "--reason", "leak"] + keys)
			vault_signed.main(["status"] + keys)
			vault_signed.main(["backup-keystore", "--out", str(self.folder / "b")] + keys)
		self.assertIn("compromised", output.getvalue())
		self.assertEqual(self.status("alice-enc-v2"), "active")

	def test_17_old_cli_cannot_bypass_the_lifecycle(self):
		with patch("sys.stderr", new_callable=io.StringIO) as error:
			with self.assertRaises(SystemExit):
				vault_hybrid.main(["list-keys", "--keys-dir", str(self.keys.directory)])
		self.assertIn("lifecycle-managed", error.getvalue())


if __name__ == "__main__":
	unittest.main()
