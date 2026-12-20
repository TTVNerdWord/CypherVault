import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "CypherVault.py"
SPEC = importlib.util.spec_from_file_location("cyphervault", MODULE_PATH)
assert SPEC and SPEC.loader
cv = importlib.util.module_from_spec(SPEC)
sys.modules["cyphervault"] = cv
SPEC.loader.exec_module(cv)


class FastKdfCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original_iterations = cv.KDF_ITERATIONS
        cv.KDF_ITERATIONS = cv.MIN_KDF_ITERATIONS

    @classmethod
    def tearDownClass(cls):
        cv.KDF_ITERATIONS = cls.original_iterations


class EnvelopeTests(FastKdfCase):
    def test_round_trip_and_fresh_nonces(self):
        plaintext = b"secret payload " * 500
        first = cv.encrypt_blob(plaintext, "master-password", cv.OUTER_MAGIC, padded=True)
        second = cv.encrypt_blob(plaintext, "master-password", cv.OUTER_MAGIC, padded=True)
        self.assertNotEqual(first, second)
        self.assertNotIn(b"secret payload", first)
        self.assertEqual(
            cv.decrypt_blob(first, "master-password", cv.OUTER_MAGIC, padded=True),
            plaintext,
        )
        self.assertEqual(
            cv.decrypt_blob(second, "master-password", cv.OUTER_MAGIC, padded=True),
            plaintext,
        )

    def test_wrong_password_is_rejected(self):
        blob = cv.encrypt_blob(b"payload", "correct-password", cv.OUTER_MAGIC)
        with self.assertRaises(cv.AuthenticationError):
            cv.decrypt_blob(blob, "wrong-password", cv.OUTER_MAGIC)

    def test_tampering_is_rejected(self):
        blob = bytearray(
            cv.encrypt_blob(b"payload that must not be modified", "correct-password", cv.OUTER_MAGIC)
        )
        for offset in (9, 25, 41, len(blob) - 33, len(blob) - 1):
            altered = bytearray(blob)
            altered[offset] ^= 1
            with self.assertRaises((cv.AuthenticationError, cv.FormatError)):
                cv.decrypt_blob(bytes(altered), "correct-password", cv.OUTER_MAGIC)

    def test_header_magic_and_version_are_checked(self):
        blob = bytearray(cv.encrypt_blob(b"payload", "correct-password", cv.OUTER_MAGIC))
        blob[0] ^= 1
        with self.assertRaises(cv.FormatError):
            cv.decrypt_blob(bytes(blob), "correct-password", cv.OUTER_MAGIC)
        blob = bytearray(cv.encrypt_blob(b"payload", "correct-password", cv.OUTER_MAGIC))
        blob[4] = 9
        with self.assertRaises(cv.FormatError):
            cv.decrypt_blob(bytes(blob), "correct-password", cv.OUTER_MAGIC)

    def test_envelope_aad_binds_its_context(self):
        blob = cv.encrypt_blob(
            b"payload", "correct-password", cv.RECORD_MAGIC, aad=b"record-one"
        )
        self.assertEqual(
            cv.decrypt_blob(
                blob, "correct-password", cv.RECORD_MAGIC, aad=b"record-one"
            ),
            b"payload",
        )
        with self.assertRaises(cv.AuthenticationError):
            cv.decrypt_blob(
                blob, "correct-password", cv.RECORD_MAGIC, aad=b"record-two"
            )


class CipherTests(unittest.TestCase):
    def test_classical_round_trips(self):
        self.assertEqual(cv.atbash(cv.atbash("The Quick Brown Fox, 123!")), "The Quick Brown Fox, 123!")
        for shift in (-31, -3, 0, 3, 29):
            text = "Attack at Dawn! café"
            self.assertEqual(
                cv.caesar(cv.caesar(text, shift, True), shift, False), text
            )
        encrypted = cv.vigenere("Attack at dawn!", "LEMON", True)
        self.assertEqual(encrypted, "Lxfopv ef rnhr!")
        self.assertEqual(cv.vigenere(encrypted, "LEMON", False), "Attack at dawn!")
        for key in ("", "abc1", "ключ"):
            with self.assertRaises(cv.CipherError):
                cv.vigenere("text", key)

    def test_xor_unicode_and_bad_hex(self):
        text = "XOR works on café and 日本語"
        ciphertext = cv.xor_encrypt(text, "key")
        self.assertEqual(cv.xor_decrypt(ciphertext, "key"), text)
        with self.assertRaises(cv.CipherError):
            cv.xor_decrypt("not-hex", "key")
        with self.assertRaises(cv.CipherError):
            cv.xor_encrypt(text, "")

    def test_rail_fence_and_affine(self):
        for text in ("WEAREDISCOVEREDFLEEATONCE", "", "short", "café 123"):
            for rails in (2, 3, 5, 20):
                encrypted = cv.rail_fence_cipher(text, rails)
                self.assertEqual(cv.rail_fence_decipher(encrypted, rails), text)
        for bad in (0, 1, 10001, "x"):
            with self.assertRaises(cv.CipherError):
                cv.rail_fence_cipher("hello", bad)
        text = "Affine at Dawn, 123!"
        encrypted = cv.affine_cipher(text, 5, 8)
        self.assertEqual(cv.affine_decipher(encrypted, 5, 8), text)
        for key in ("2,3", "13,1", "0,5", "5", "a,b"):
            with self.assertRaises(cv.CipherError):
                cv.parse_affine_key(key)

    def test_morse_is_reversible_and_rejects_loss(self):
        for text in ("SOS", "Hello World", "  Two  SPACES  ", "ABC 123"):
            self.assertEqual(cv.morse_decrypt(cv.morse_encrypt(text)), text)
        with self.assertRaises(cv.CipherError):
            cv.morse_encrypt("HELLO, WORLD!")
        with self.assertRaises(cv.CipherError):
            cv.morse_encrypt("Straße")
        with self.assertRaises(cv.CipherError):
            cv.morse_decrypt("... --- ... x")

    def test_camouflage_is_reversible_and_rejects_loss(self):
        for text in ("Hello World", "  leading and trailing  ", "MiXeD Case"):
            self.assertEqual(cv.camouflage_decrypt(cv.camouflage_encrypt(text)), text)
        with self.assertRaises(cv.CipherError):
            cv.camouflage_encrypt("not supported: punctuation!")
        with self.assertRaises(cv.CipherError):
            cv.camouflage_decrypt("valid __not-a-word")

    def test_all_base_codecs_round_trip(self):
        values = (b"", b"\x00", b"\x00\x00\x01A\xff", "Hello café".encode("utf-8"))
        for base in ("2", "4", "8", "16", "32", "64", "128", "256"):
            for raw in values:
                encoded = cv.multi_base_codec(raw, base, encrypt=True)
                self.assertIsInstance(encoded, str)
                self.assertEqual(cv.multi_base_codec(encoded, base, encrypt=False), raw)
        for base in ("2", "4", "8", "128"):
            with self.assertRaises(cv.CipherError):
                cv.multi_base_codec("0", base, encrypt=False)
        with self.assertRaises(cv.CipherError):
            cv.multi_base_codec("not base64!", "64", encrypt=False)
        with self.assertRaises(cv.CipherError):
            cv.multi_base_codec("10", "3", encrypt=False)

    def test_otp_requires_matching_pad_length(self):
        ciphertext, pad = cv.otp_encrypt("OTP test café")
        self.assertEqual(cv.otp_decrypt(ciphertext, pad), "OTP test café")
        with self.assertRaises(cv.CipherError):
            cv.otp_decrypt(ciphertext, pad[:-2])
        with self.assertRaises(cv.CipherError):
            cv.otp_decrypt("zz", "00")

    def test_secure_seal_is_authenticated(self):
        sealed = cv.psk_encrypt("top secret", "seal-passphrase")
        self.assertEqual(cv.psk_decrypt(sealed, "seal-passphrase"), "top secret")
        with self.assertRaises(cv.CipherError):
            cv.psk_decrypt(sealed, "wrong-passphrase")
        tampered = sealed[:-2] + ("AA" if not sealed.endswith("AA") else "BB")
        with self.assertRaises(cv.CipherError):
            cv.psk_decrypt(tampered, "seal-passphrase")

    def test_stack_encrypt_decrypt(self):
        ops = [
            {"cipher": "caesar", "key": "5"},
            {"cipher": "vigenere", "key": "KEY"},
            {"cipher": "xor", "key": "stack-key"},
            {"cipher": "atbash"},
            {"cipher": "rail_fence", "key": "3"},
        ]
        text = "Stacked layers should reverse exactly, 123!"
        encrypted = cv.encrypt_stack(text, ops)
        self.assertEqual(cv.decrypt_stack(encrypted, ops), text)
        secret = {"cipher": "stacked", "key": "", "ops": ops, "ciphertext": encrypted}
        self.assertEqual(cv.decrypt_secret(secret), text)
        other_ops = [
            {"cipher": "caesar", "key": "11"},
            {"cipher": "camouflage"},
        ]
        encrypted = cv.encrypt_stack("Mixed Case Message", other_ops)
        self.assertEqual(cv.decrypt_stack(encrypted, other_ops), "Mixed Case Message")
        with self.assertRaises(cv.CipherError):
            cv.encrypt_stack("punctuation!", [{"cipher": "morse"}] + other_ops)

    def test_new_ciphers_round_trip(self):
        text = "HelloW, Worlds! 123"
        encrypted = cv.playfair_encrypt(text, "KEYWORD")
        self.assertNotEqual(encrypted, text)
        self.assertEqual(cv.playfair_decrypt(encrypted, "KEYWORD"), text)
        with self.assertRaises(cv.CipherError):
            cv.playfair_encrypt("Hello", "KEYWORD")
        with self.assertRaises(cv.CipherError):
            cv.playfair_encrypt("JJ", "KEYWORD")
        self.assertEqual(cv.beaufort(cv.beaufort(text, "LEMON"), "LEMON"), text)
        encrypted = cv.autokey_encrypt(text, "QUEENLY")
        self.assertEqual(cv.autokey_decrypt(encrypted, "QUEENLY"), text)
        for sample in (text, "Columnar roundtrip with spaces, punctuation & café", ""):
            encrypted = cv.columnar_encrypt(sample, "ZEBRAS")
            self.assertEqual(cv.columnar_decrypt(encrypted, "ZEBRAS"), sample)
        self.assertEqual(cv.rot47(cv.rot47(text)), text)

    def test_stack_supports_new_ciphers_base_otp_and_secure_seal(self):
        ops = [
            {"cipher": "columnar", "key": "ZEBRAS"},
            {"cipher": "rot47"},
            {"cipher": "base", "key": "64"},
            {"cipher": "otp"},
            {"cipher": "psk", "key": "stack-passphrase"},
        ]
        text = "Stack all the things! café"
        encrypted = cv.encrypt_stack(text, ops)
        self.assertTrue(ops[3].get("key"))
        self.assertEqual(cv.decrypt_stack(encrypted, ops), text)
        secret = {"cipher": "stacked", "key": "", "ops": ops, "ciphertext": encrypted}
        self.assertEqual(cv.decrypt_secret(secret), text)
        playfair_ops = [{"cipher": "playfair", "key": "KEYWORD"}, {"cipher": "rot47"}]
        encrypted = cv.encrypt_stack("HelloW Worlds!", playfair_ops)
        self.assertEqual(cv.decrypt_stack(encrypted, playfair_ops), "HelloW Worlds!")
        self.assertEqual(cv.normalize_stack_op("base", "32")["key"], "32")
        with self.assertRaises(cv.CipherError):
            cv.normalize_stack_op("base", "3")
        with self.assertRaises(cv.CipherError):
            cv.normalize_stack_op("playfair", "123")

    def test_normalization(self):
        self.assertEqual(cv.normalize_stack_op("caesar", "-1")["key"], "25")
        self.assertEqual(cv.normalize_stack_op("affine", "5, 34")["key"], "5,8")
        self.assertEqual(cv.normalize_stack_op("vigenere", "lemon")["key"], "LEMON")
        with self.assertRaises(cv.CipherError):
            cv.normalize_stack_op("affine", "2,3")

    def test_non_ascii_password_comparison(self):
        password = "pässwörd-密码-1"
        self.assertTrue(cv.secure_equals(password, password))
        self.assertFalse(cv.secure_equals(password, "pässwörd-密码-2"))


class VaultTests(FastKdfCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.dir = Path(self.temp.name) / "vault"
        self.password = "master-password-1"
        self.vault = cv.Vault.create(self.dir, self.password)

    def tearDown(self):
        self.temp.cleanup()

    def _create(self, name="Entry", plaintext="Hidden message", cipher="caesar", key="3", ciphertext="KHOOR", password=None, single_use=False):
        secret = {"cipher": cipher, "key": key, "ciphertext": ciphertext}
        return self.vault.create_record(
            name,
            secret,
            individual_password=password,
            single_use=single_use,
        )

    def test_file_contains_no_plaintext_or_metadata(self):
        record = self._create(
            name="ExtremelyPrivateFilename",
            plaintext="Not stored here",
            cipher="psk",
            key="super-secret-passphrase",
            ciphertext=cv.psk_encrypt("Ultra private message 8675309", "super-secret-passphrase"),
            password="individual-password-42",
        )
        raw = self.vault.path.read_bytes()
        for value in (
            "ExtremelyPrivateFilename",
            "Ultra private message 8675309",
            "super-secret-passphrase",
            "individual-password-42",
            self.password,
            "RECORD_CREATED",
            "Hidden message",
        ):
            self.assertNotIn(value.encode("utf-8"), raw)
        self.assertTrue(raw.startswith(cv.OUTER_MAGIC))
        self.assertNotEqual(raw.find(b"PK"), 0)
        with self.assertRaises(cv.AuthenticationError):
            cv.Vault.open(self.dir, "wrong-master-password")
        opened = cv.Vault.open(self.dir, self.password)
        self.assertEqual(len(opened.records()), 1)
        self.assertEqual(opened.records()[0]["id"], record["id"])

    def test_tampered_vault_does_not_open(self):
        self._create()
        raw = bytearray(self.vault.path.read_bytes())
        raw[len(raw) // 2] ^= 0x80
        self.vault.path.write_bytes(raw)
        with self.assertRaises((cv.AuthenticationError, cv.FormatError)):
            cv.Vault.open(self.dir, self.password)

    def test_individual_password_is_required_to_view_change_and_remove(self):
        record = self._create(
            name="Protected",
            plaintext="secret",
            password="old-individual-password",
        )
        rid = record["id"]
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.decrypt_record_secret(rid)
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.decrypt_record_secret(rid, "wrong-individual-password")
        self.assertEqual(
            self.vault.decrypt_record_secret(rid, "old-individual-password")["ciphertext"],
            "KHOOR",
        )
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.set_individual_password(rid, "attacker-new-password")
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.set_individual_password(rid, "attacker-new-password", "wrong-individual-password")
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.set_individual_password(rid, "", "wrong-individual-password")
        self.assertEqual(
            self.vault.decrypt_record_secret(rid, "old-individual-password")["ciphertext"],
            "KHOOR",
        )
        self.vault.set_individual_password(rid, "new-individual-password", "old-individual-password")
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.decrypt_record_secret(rid, "old-individual-password")
        self.assertEqual(
            self.vault.decrypt_record_secret(rid, "new-individual-password")["ciphertext"],
            "KHOOR",
        )
        reopened = cv.Vault.open(self.dir, self.password)
        with self.assertRaises(cv.IndividualPasswordError):
            reopened.decrypt_record_secret(rid, "old-individual-password")
        with self.assertRaises(cv.IndividualPasswordError):
            reopened.set_individual_password(rid, "", None)
        with self.assertRaises(cv.IndividualPasswordError):
            reopened.set_individual_password(rid, "", "old-individual-password")
        reopened.set_individual_password(rid, "", "new-individual-password")
        self.assertFalse(reopened.is_protected(reopened.records()[0]))
        self.assertEqual(reopened.decrypt_record_secret(rid)["ciphertext"], "KHOOR")
        raw = reopened.path.read_bytes()
        for value in ("old-individual-password", "new-individual-password", "Protected", "KHOOR"):
            self.assertNotIn(value.encode("utf-8"), raw)

    def test_set_and_remove_individual_password_changes_verification(self):
        rid = self._create()["id"]
        self.vault.set_individual_password(rid, "fresh-individual-pw")
        self.assertTrue(self.vault.is_protected(self.vault._record(rid)))
        self.assertEqual(
            self.vault.decrypt_record_secret(rid, "fresh-individual-pw")["ciphertext"],
            "KHOOR",
        )
        with self.assertRaises(cv.VaultError):
            self.vault.set_individual_password(rid, "another-individual-pw", "wrong")
        with self.assertRaises(cv.VaultError):
            self.vault.set_individual_password(rid, "another-individual-pw", None)

    def test_non_ascii_individual_passwords_work(self):
        rid = self._create()["id"]
        first = "pässwörd-密码-1"
        second = "nouveau-pässwörd-2"
        self.vault.set_individual_password(rid, first)
        self.assertEqual(self.vault.decrypt_record_secret(rid, first)["ciphertext"], "KHOOR")
        self.vault.set_individual_password(rid, second, first)
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.decrypt_record_secret(rid, first)
        self.assertEqual(self.vault.decrypt_record_secret(rid, second)["ciphertext"], "KHOOR")

    def test_protected_record_mutations_require_individual_password(self):
        self.vault.create_folder("Work")
        rid = self._create(name="Locked", password="individual-password")["id"]
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.rename_record(rid, "Hijacked")
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.rename_record(rid, "Hijacked", "wrong-individual-password")
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.move_to_folder(rid, "Work")
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.move_to_folder(rid, "Work", "wrong-individual-password")
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.set_immune(rid, True, self.password)
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.set_immune(rid, True, self.password, "wrong-individual-password")
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.enable_single_use(rid, self.password)
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.enable_single_use(rid, self.password, "wrong-individual-password")
        self.assertEqual(self.vault._record(rid)["name"], "Locked")
        self.vault.rename_record(rid, "Renamed", "individual-password")
        self.vault.move_to_folder(rid, "Work", "individual-password")
        self.vault.set_immune(rid, True, self.password, "individual-password")
        self.assertTrue(self.vault._record(rid)["immune"])
        self.vault.set_immune(rid, False, self.password, "individual-password")
        self.vault.enable_single_use(rid, self.password, "individual-password")
        self.assertTrue(self.vault._record(rid)["single_use"])
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.complete_view(rid)
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.complete_view(rid, "wrong-individual-password")
        self.assertIn(rid, [record["id"] for record in self.vault.records()])
        self.assertTrue(self.vault.complete_view(rid, "individual-password"))
        self.assertNotIn(rid, [record["id"] for record in self.vault.records()])

    def test_sealed_secret_is_bound_to_record_and_record_copies_are_isolated(self):
        victim = self._create(name="Victim", password="victim-individual-pw")
        attacker = self._create(name="Attacker", password="attacker-individual-pw")
        attacker_blob = attacker["sealed"]
        exposed = self.vault.records()
        exposed[0]["sealed"] = attacker_blob
        exposed[0]["name"] = "Modified copy"
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.decrypt_record_secret(victim["id"], "attacker-individual-pw")
        self.assertEqual(self.vault._record(victim["id"])["name"], "Victim")
        self.assertEqual(
            self.vault.decrypt_record_secret(victim["id"], "victim-individual-pw")["ciphertext"],
            "KHOOR",
        )
        # Even a raw in-memory transplant followed by a legitimate save must fail:
        # the record ID is authenticated as AAD for the sealed secret.
        live_victim = self.vault._record(victim["id"])
        live_attacker = self.vault._record(attacker["id"])
        live_victim["sealed"] = live_attacker["sealed"]
        self.vault._save()
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.decrypt_record_secret(victim["id"], "attacker-individual-pw")
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.decrypt_record_secret(victim["id"], "victim-individual-pw")
        self.assertEqual(
            self.vault.decrypt_record_secret(attacker["id"], "attacker-individual-pw")["ciphertext"],
            "KHOOR",
        )

    def test_view_counts_and_single_use(self):
        normal = self._create(name="Normal")["id"]
        single = self._create(name="Burn after reading", single_use=True)["id"]
        self.assertFalse(self.vault.complete_view(normal))
        self.assertEqual(self.vault._record(normal)["view_count"], 1)
        self.assertIsNotNone(self.vault._record(normal)["last_viewed"])
        self.assertTrue(self.vault.complete_view(single))
        self.assertEqual([record["id"] for record in self.vault.records()], [normal])
        reopened = cv.Vault.open(self.dir, self.password)
        self.assertEqual(reopened._record(normal)["view_count"], 1)
        self.assertEqual(len(reopened.records()), 1)
        with self.assertRaises(cv.VaultError):
            reopened.complete_view(single)

    def test_immune_and_single_use_rules(self):
        rid = self._create(name="Keep me")["id"]
        with self.assertRaises(cv.AuthenticationError):
            self.vault.set_immune(rid, True, "wrong-master-password")
        self.vault.set_immune(rid, True, self.password)
        self.assertTrue(self.vault._record(rid)["immune"])
        with self.assertRaises(cv.VaultError):
            self.vault.delete_record(rid, self.password)
        with self.assertRaises(cv.VaultError):
            self.vault.delete_records([rid], self.password)
        with self.assertRaises(cv.VaultError):
            self.vault.enable_single_use(rid, self.password)
        self.vault.set_immune(rid, False, self.password)
        self.vault.enable_single_use(rid, self.password)
        with self.assertRaises(cv.VaultError):
            self.vault.enable_single_use(rid, self.password)
        with self.assertRaises(cv.VaultError):
            self.vault.set_immune(rid, True, self.password)

    def test_individual_password_required_for_delete_and_mass_delete_is_atomic(self):
        protected = self._create(name="Protected delete", password="individual-password")["id"]
        normal = self._create(name="Normal delete")["id"]
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.delete_record(protected, self.password)
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.delete_record(protected, self.password, "wrong-individual-password")
        with self.assertRaises(cv.IndividualPasswordError):
            self.vault.delete_records([normal, protected], self.password, {protected: "wrong-individual-password"})
        self.assertEqual(len(self.vault.records()), 2)
        with self.assertRaises(cv.AuthenticationError):
            self.vault.delete_records([normal, protected], "wrong-master-password", {protected: "individual-password"})
        self.assertEqual(len(self.vault.records()), 2)
        removed = self.vault.delete_records(
            [normal, protected], self.password, {protected: "individual-password"}
        )
        self.assertEqual(removed, 2)
        self.assertEqual(self.vault.records(), [])

    def test_folder_rename_and_persistence(self):
        rid = self._create(name="Original")["id"]
        self.vault.create_folder("Work")
        with self.assertRaises(cv.VaultError):
            self.vault.create_folder("Work")
        self.vault.move_to_folder(rid, "Work")
        with self.assertRaises(cv.VaultError):
            self.vault.delete_folder("Work")
        self.vault.rename_record(rid, "Renamed")
        self.vault.move_to_folder(rid, "")
        self.vault.delete_folder("Work")
        self.vault.create_folder("Later")
        reopened = cv.Vault.open(self.dir, self.password)
        self.assertEqual(reopened._record(rid)["name"], "Renamed")
        self.assertEqual(reopened._record(rid)["folder"], "")
        self.assertEqual(reopened.folders(), ["Later"])
        raw = reopened.path.read_bytes()
        for value in ("Work", "Later", "Renamed", "FOLDER_CREATED", "RECORD_MOVED"):
            self.assertNotIn(value.encode("utf-8"), raw)

    def test_audit_persists_and_is_encrypted(self):
        rid = self._create()["id"]
        self.vault.complete_view(rid)
        reopened = cv.Vault.open(self.dir, self.password)
        actions = [entry["action"] for entry in reopened.audit_entries()]
        self.assertIn("RECORD_CREATED", actions)
        self.assertIn("RECORD_VIEWED", actions)
        self.assertNotIn(b"RECORD_VIEWED", reopened.path.read_bytes())

    def test_master_password_change_reencrypts_whole_vault(self):
        protected = self._create(name="Survives", password="individual-password")
        with self.assertRaises(cv.AuthenticationError):
            self.vault.change_master_password("wrong-master-password", "new-master-password")
        with self.assertRaises(cv.VaultError):
            self.vault.change_master_password(self.password, "short")
        old_size = self.vault.path.stat().st_size
        self.vault.change_master_password(self.password, "new-master-password")
        self.assertNotEqual(old_size, 0)
        with self.assertRaises(cv.AuthenticationError):
            cv.Vault.open(self.dir, self.password)
        reopened = cv.Vault.open(self.dir, "new-master-password")
        self.assertEqual(len(reopened.records()), 1)
        self.assertEqual(
            reopened.decrypt_record_secret(protected["id"], "individual-password")["ciphertext"],
            "KHOOR",
        )
        raw = reopened.path.read_bytes()
        self.assertNotIn(b"new-master-password", raw)
        self.assertNotIn(b"Survives", raw)

    def test_wipe_requires_master_password_and_removes_file(self):
        self._create()
        with self.assertRaises(cv.AuthenticationError):
            self.vault.wipe("wrong-master-password")
        self.assertTrue(self.vault.path.exists())
        self.vault.wipe(self.password)
        self.assertFalse(self.vault.path.exists())
        self.assertEqual(self.vault.records(), [])
        with self.assertRaises(cv.VaultError):
            cv.Vault.open(self.dir, self.password)

    def test_new_vault_does_not_overwrite_existing_file(self):
        with self.assertRaises(cv.VaultError):
            cv.Vault.create(self.dir, "another-master-password")
        self.assertEqual(len(cv.Vault.open(self.dir, self.password).records()), 0)

    def test_stale_session_cannot_overwrite_newer_vault_state(self):
        second_session = cv.Vault.open(self.dir, self.password)
        second_session.create_record(
            "From second session",
            {"cipher": "caesar", "key": "1", "ciphertext": "IFMMP"},
        )
        with self.assertRaises(cv.VaultConflict):
            self.vault.create_record(
                "From stale session",
                {"cipher": "caesar", "key": "2", "ciphertext": "JGNNQ"},
            )
        reopened = cv.Vault.open(self.dir, self.password)
        self.assertEqual([record["name"] for record in reopened.records()], ["From second session"])


class ShareFileTests(FastKdfCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.export_dir = Path(self.temp.name) / "exports"
        self.old_export_dir = os.environ.get("CYPHER_EXPORT_DIR")
        os.environ["CYPHER_EXPORT_DIR"] = str(self.export_dir)
        self.entries = [
            {
                "name": "Caesar note",
                "secret": {
                    "cipher": "caesar",
                    "key": "5",
                    "ciphertext": cv.caesar("PRIVATE SHARE TEXT", 5, True),
                },
            },
            {
                "name": "Stacked note",
                "secret": {
                    "cipher": "stacked",
                    "key": "",
                    "ops": [{"cipher": "atbash"}, {"cipher": "xor", "key": "share-key"}],
                    "ciphertext": cv.encrypt_stack(
                        "STACKED PRIVATE", [{"cipher": "atbash"}, {"cipher": "xor", "key": "share-key"}]
                    ),
                },
            },
        ]

    def tearDown(self):
        if self.old_export_dir is None:
            os.environ.pop("CYPHER_EXPORT_DIR", None)
        else:
            os.environ["CYPHER_EXPORT_DIR"] = self.old_export_dir
        self.temp.cleanup()

    def _caesar_file(self, plaintext):
        return {"cipher": "caesar", "key": "5", "ciphertext": cv.caesar(plaintext, 5, True)}

    def test_cipher_file_round_trip_hides_contents(self):
        text = cv.make_share_text(self.entries, self._caesar_file)
        self.assertTrue(text.startswith(cv.SHARE_ARMOR + "\n"))
        for secret in ("PRIVATE SHARE TEXT", "STACKED PRIVATE", "Caesar note", "Stacked note", "share-key"):
            self.assertNotIn(secret, text)
        recipe, ciphertext = cv.parse_share_text(text)
        self.assertEqual(recipe, {"cipher": "caesar"})
        parsed = cv.decrypt_share_entries(recipe, ciphertext, ["5"])
        self.assertEqual([entry["name"] for entry in parsed], ["Caesar note", "Stacked note"])
        self.assertEqual(cv.decrypt_secret(parsed[0]["secret"]), "PRIVATE SHARE TEXT")
        self.assertEqual(cv.decrypt_secret(parsed[1]["secret"]), "STACKED PRIVATE")

    def test_cipher_file_uses_chosen_stack_without_storing_keys(self):
        def encrypt_stack_file(plaintext):
            ops = [{"cipher": "caesar", "key": "9"}, {"cipher": "xor", "key": "file-key"}]
            return {
                "cipher": "stacked",
                "ops": ops,
                "ciphertext": cv.encrypt_stack(plaintext, ops),
            }

        text = cv.make_share_text(self.entries, encrypt_stack_file)
        self.assertNotIn("file-key", text)
        recipe, ciphertext = cv.parse_share_text(text)
        self.assertEqual(
            recipe,
            {"cipher": "stacked", "ops": [{"cipher": "caesar"}, {"cipher": "xor"}]},
        )
        parsed = cv.decrypt_share_entries(recipe, ciphertext, ["9", "file-key"])
        self.assertEqual(cv.decrypt_secret(parsed[0]["secret"]), "PRIVATE SHARE TEXT")
        with self.assertRaises(cv.ShareFileError):
            cv.decrypt_share_entries(recipe, ciphertext, ["9", "wrong-file-key"])

    def test_cipher_file_uses_secure_seal_when_selected(self):
        def secure_seal_file(plaintext):
            return {
                "cipher": "psk",
                "key": "file-passphrase",
                "ciphertext": cv.psk_encrypt(plaintext, "file-passphrase"),
            }

        text = cv.make_share_text(self.entries, secure_seal_file)
        self.assertNotIn("file-passphrase", text)
        recipe, ciphertext = cv.parse_share_text(text)
        self.assertEqual(recipe, {"cipher": "psk"})
        parsed = cv.decrypt_share_entries(recipe, ciphertext, ["file-passphrase"])
        self.assertEqual(len(parsed), 2)
        with self.assertRaises(cv.ShareFileError):
            cv.decrypt_share_entries(recipe, ciphertext, ["wrong-file-passphrase"])

    def test_cipher_file_rejects_wrong_pass_tamper_and_bad_input(self):
        text = cv.make_share_text(self.entries, self._caesar_file)
        recipe, ciphertext = cv.parse_share_text(text)
        with self.assertRaises(cv.ShareFileError):
            cv.decrypt_share_entries(recipe, ciphertext, ["6"])
        lines = text.splitlines()
        position = len(lines[-1]) // 2
        replacement = "A" if lines[-1][position] != "A" else "B"
        lines[-1] = lines[-1][:position] + replacement + lines[-1][position + 1 :]
        tampered = "\n".join(lines)
        try:
            bad_recipe, bad_ciphertext = cv.parse_share_text(tampered)
        except cv.ShareFileError:
            pass
        else:
            with self.assertRaises(cv.ShareFileError):
                cv.decrypt_share_entries(bad_recipe, bad_ciphertext, ["5"])
        with self.assertRaises(cv.ShareFileError):
            cv.parse_share_text("not a cipher file")
        with self.assertRaises(cv.ShareFileError):
            cv.make_share_text([], self._caesar_file)
        with self.assertRaises(cv.ShareFileError):
            cv.make_share_text(
                [{"name": "Broken", "secret": {"cipher": "caesar", "key": "bad", "ciphertext": "X"}}],
                self._caesar_file,
            )

    def test_write_and_read_export_files_are_unique(self):
        text = cv.make_share_text(self.entries, self._caesar_file)
        first = cv.write_share_export(text, "My Note / 1")
        second = cv.write_share_export(text, "My Note / 1")
        self.assertNotEqual(first, second)
        self.assertEqual(first.parent, self.export_dir)
        self.assertEqual(first.suffix, cv.SHARE_EXTENSION)
        self.assertTrue(first.is_file())
        raw = first.read_bytes()
        for secret in (b"PRIVATE SHARE TEXT", b"STACKED PRIVATE", b"Caesar note", b"share-key"):
            self.assertNotIn(secret, raw)
        recipe, ciphertext = cv.read_share_file(first)
        entries = cv.decrypt_share_entries(recipe, ciphertext, ["5"])
        self.assertEqual(cv.decrypt_secret(entries[0]["secret"]), "PRIVATE SHARE TEXT")
        with self.assertRaises(cv.ShareFileError):
            cv.decrypt_share_entries(recipe, ciphertext, ["wrong-passphrase"])

    def test_vault_import_records_is_normal_vault_storage(self):
        vault = cv.Vault.create(Path(self.temp.name) / "vault", "master-password-1")
        imported = vault.import_records(self.entries)
        self.assertEqual(len(imported), 2)
        self.assertTrue(all(not vault.is_protected(record) for record in imported))
        self.assertTrue(all(not record["single_use"] and not record["immune"] for record in imported))
        reopened = cv.Vault.open(Path(self.temp.name) / "vault", "master-password-1")
        self.assertEqual(len(reopened.records()), 2)
        self.assertEqual(cv.decrypt_secret(reopened.decrypt_record_secret(imported[0]["id"])), "PRIVATE SHARE TEXT")
        self.assertIn("SHARE_ENTRIES_IMPORTED", [entry["action"] for entry in reopened.audit_entries()])
        raw = reopened.path.read_bytes()
        self.assertNotIn(b"PRIVATE SHARE TEXT", raw)


class CliTests(FastKdfCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.dir = Path(self.temp.name) / "cli-vault"
        self.env = os.environ.copy()
        self.env.update(
            {
                "NO_COLOR": "1",
                "CYPHER_NO_CLEAR": "1",
                "CYPHER_IDLE_TIMEOUT": "0",
                "PYTHONIOENCODING": "utf-8",
            }
        )

    def tearDown(self):
        self.temp.cleanup()

    def _run(self, script_path, inputs):
        return subprocess.run(
            [sys.executable, str(script_path), "--vault-dir", str(self.dir)],
            input="\n".join(inputs) + "\n",
            text=True,
            encoding="utf-8",
            capture_output=True,
            cwd=ROOT,
            env=self.env,
            timeout=30,
        )

    def test_create_vault_and_exit_via_stdin(self):
        result = self._run(MODULE_PATH, ["master-password-1", "master-password-1", "", "0"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Encrypted vault created.", result.stdout)
        self.assertIn("=== CYPHER VAULT 2 ===", result.stdout)
        self.assertIn("Vault locked. Goodbye.", result.stdout)
        self.assertIn("Press Enter to continue...", result.stdout)
        self.assertRegex(result.stdout, r"Time: \d{2}:\d{2}:\d{2}")
        self.assertTrue((self.dir / cv.Vault.FILENAME).exists())
        self.assertNotIn(b"master-password-1", (self.dir / cv.Vault.FILENAME).read_bytes())

    def test_unlock_manual_decrypt_and_exit(self):
        vault = cv.Vault.create(self.dir, "master-password-1")
        vault.create_record(
            "Known Caesar",
            {"cipher": "caesar", "key": "3", "ciphertext": cv.caesar("HELLO FROM VAULT", 3, True)},
        )
        result = self._run(
            MODULE_PATH,
            [
                "master-password-1",
                "2",  # Manual Decrypt
                "4",  # Caesar
                "KHOOR IURP PDQXDO",
                "3",
                "",
                "0",
            ],
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("HELLO FROM MANUAL", result.stdout)
        self.assertIn("Master Password: ", result.stdout)
        self.assertIn("Cipher: Caesar", result.stdout)
        self.assertIn("Key: 3", result.stdout)
        self.assertIn("Ciphertext:", result.stdout)
        self.assertIn("KHOOR IURP PDQXDO", result.stdout)
        self.assertIn("Plaintext:", result.stdout)
        self.assertNotIn("master-password-1", result.stdout)

    def test_wrong_password_cli_does_not_unlock(self):
        cv.Vault.create(self.dir, "master-password-1")
        result = self._run(MODULE_PATH, ["wrong-master-password"] * 5)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Too many failed attempts.", result.stdout)
        self.assertNotIn("=== CYPHER VAULT 2 ===", result.stdout)

    def test_non_ascii_master_password_via_cli(self):
        password = "pässwörd-密码-1"
        created = self._run(MODULE_PATH, [password, password, "", "0"])
        self.assertEqual(created.returncode, 0, created.stderr)
        self.assertIn("Encrypted vault created.", created.stdout)
        self.assertNotIn(password, created.stdout)
        opened = self._run(MODULE_PATH, [password, "0"])
        self.assertEqual(opened.returncode, 0, opened.stderr)
        self.assertIn("Vault unlocked.", opened.stdout)
        self.assertNotIn("Incorrect password", opened.stdout)

    def test_stack_menu_is_top_down_and_saves_in_one_pass(self):
        inputs = [
            "master-password-1",
            "master-password-1",
            "",           # Press Enter after vault creation
            "1",          # Encrypt & Save
            "S",          # Stack mode
            "3", "3",     # Caesar, shift 3
            "5", "k",     # XOR, key k
            "E",          # Encrypt & Save
            "HELLO STACK",
            "Stacked entry",
            "",           # no individual password
            "",           # single-use default No
            "",           # Press Enter after saving
            "0",
        ]
        result = self._run(MODULE_PATH, inputs)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Saved Stacked entry", result.stdout)
        self.assertIn("Press Enter to continue...", result.stdout)
        self.assertIn("1. Atbash\n2. ROT13\n3. Caesar\n4. Vigenere\n5. XOR", result.stdout)
        self.assertNotIn("1 Atbash | 2 ROT13", result.stdout)
        self.assertIn("Cipher: Cipher stack", result.stdout)
        self.assertIn("Stack:", result.stdout)
        self.assertIn("Ciphertext:", result.stdout)
        vault = cv.Vault.open(self.dir, "master-password-1")
        records = vault.records()
        self.assertEqual(len(records), 1)
        secret = vault.decrypt_record_secret(records[0]["id"])
        self.assertEqual(secret["cipher"], "stacked")
        self.assertEqual([op["cipher"] for op in secret["ops"]], ["caesar", "xor"])
        self.assertEqual(cv.decrypt_secret(secret), "HELLO STACK")

    def test_flag_toggles_do_not_reask_master_password(self):
        cv.Vault.create(self.dir, "master-password-1").create_record(
            "Quick flags",
            {"cipher": "caesar", "key": "1", "ciphertext": "IFMMP"},
        )
        result = self._run(
            MODULE_PATH,
            ["master-password-1", "3", "master-password-1", "1", "3", "", "3", "", "4", "", "0", "0", "0"],
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Immune flag enabled.", result.stdout)
        self.assertIn("Immune flag cleared.", result.stdout)
        self.assertIn("Single-use enabled.", result.stdout)
        self.assertNotIn("Confirm Master Password", result.stdout)
        self.assertTrue(cv.Vault.open(self.dir, "master-password-1").records()[0]["single_use"])

    def test_encrypt_wizard_has_new_ciphers_and_shows_details(self):
        result = self._run(
            MODULE_PATH,
            [
                "master-password-1",
                "master-password-1",
                "",
                "1",
                "13",
                "HelloW Worlds",
                "KEYWORD",
                "Playfair entry",
                "",
                "",
                "",
                "0",
            ],
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("13. Playfair (5x5)", result.stdout)
        self.assertIn("17. ROT47", result.stdout)
        self.assertIn("Cipher: Playfair (5x5)", result.stdout)
        self.assertIn("Key: KEYWORD", result.stdout)
        self.assertIn("Ciphertext:", result.stdout)
        vault = cv.Vault.open(self.dir, "master-password-1")
        secret = vault.decrypt_record_secret(vault.records()[0]["id"])
        self.assertEqual(secret["cipher"], "playfair")
        self.assertEqual(cv.decrypt_secret(secret), "HelloW Worlds")

    def test_stack_menu_includes_extended_ciphers(self):
        result = self._run(
            MODULE_PATH,
            [
                "master-password-1",
                "master-password-1",
                "",
                "1",
                "S",
                "13",
                "ZEBRAS",
                "14",
                "E",
                "Columnar stack test",
                "Extended stack",
                "",
                "",
                "",
                "0",
            ],
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("13. Columnar Transposition", result.stdout)
        self.assertIn("17. One-time pad (OTP)", result.stdout)
        self.assertIn("Stack:", result.stdout)
        vault = cv.Vault.open(self.dir, "master-password-1")
        secret = vault.decrypt_record_secret(vault.records()[0]["id"])
        self.assertEqual([op["cipher"] for op in secret["ops"]], ["columnar", "rot47"])
        self.assertEqual(cv.decrypt_secret(secret), "Columnar stack test")

    def test_wipe_is_one_confirmation_and_needs_no_password(self):
        cv.Vault.create(self.dir, "master-password-1")
        result = self._run(MODULE_PATH, ["master-password-1", "4", "y"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Wipe entire vault now? (y/N):", result.stdout)
        self.assertIn("Vault wiped.", result.stdout)
        self.assertNotIn("Confirm Master Password", result.stdout)
        self.assertNotIn("Type WIPE", result.stdout)
        self.assertFalse((self.dir / cv.Vault.FILENAME).exists())
        cv.Vault.create(self.dir, "master-password-1")
        cancelled = self._run(MODULE_PATH, ["master-password-1", "4", "n", "0"])
        self.assertEqual(cancelled.returncode, 0, cancelled.stderr)
        self.assertTrue((self.dir / cv.Vault.FILENAME).exists())
        self.assertIn("Vault locked. Goodbye.", cancelled.stdout)

    def test_share_menu_export_read_and_import_round_trip(self):
        exports = Path(self.temp.name) / "share-exports"
        self.env["CYPHER_EXPORT_DIR"] = str(exports)
        password = "master-password-1"
        vault = cv.Vault.create(self.dir, password)
        vault.create_record(
            "Shared entry",
            {"cipher": "caesar", "key": "5", "ciphertext": cv.caesar("HELLO SHARE", 5, True)},
        )
        exported = self._run(
            MODULE_PATH,
            [password, "8", password, "2", "4", "7", "", "0", "0"],
        )
        self.assertEqual(exported.returncode, 0, exported.stderr)
        self.assertIn("Exported 1 entry(s)", exported.stdout)
        self.assertIn("Press Enter to continue...", exported.stdout)
        self.assertIn("File cipher details:", exported.stdout)
        self.assertIn("Cipher: Caesar", exported.stdout)
        self.assertIn("Key: 7", exported.stdout)
        self.assertIn("Ciphertext:", exported.stdout)
        self.assertIn("1. Secure Seal (password-based)\n2. One-time pad (OTP)\n3. Vigenere\n4. Caesar", exported.stdout)
        files = list(exports.glob("*.cvshare"))
        self.assertEqual(len(files), 1)
        self.assertNotIn("Shared", files[0].name)
        raw = files[0].read_bytes()
        self.assertNotIn(b"HELLO SHARE", raw)
        self.assertNotIn(b"Shared entry", raw)
        recipe, ciphertext = cv.read_share_file(files[0])
        self.assertEqual(recipe, {"cipher": "caesar"})
        exported_entries = cv.decrypt_share_entries(recipe, ciphertext, ["7"])
        self.assertEqual(cv.decrypt_secret(exported_entries[0]["secret"]), "HELLO SHARE")

        self.dir = Path(self.temp.name) / "reader-vault"
        cv.Vault.create(self.dir, password)
        imported = self._run(
            MODULE_PATH,
            [password, "8", password, "3", "1", "7", "", "4", "1", "7", "", "0", "0"],
        )
        self.assertEqual(imported.returncode, 0, imported.stderr)
        self.assertIn("HELLO SHARE", imported.stdout)
        self.assertIn("Imported 1 entry(s)", imported.stdout)
        self.assertIn("File cipher: Caesar", imported.stdout)
        self.assertIn("Cipher: Caesar", imported.stdout)
        self.assertIn("Key: 5", imported.stdout)
        reopened = cv.Vault.open(self.dir, password)
        self.assertEqual([record["name"] for record in reopened.records()], ["Shared entry"])
        self.assertEqual(cv.decrypt_secret(reopened.decrypt_record_secret(reopened.records()[0]["id"])), "HELLO SHARE")

    def test_exporting_protected_entry_requires_individual_password(self):
        exports = Path(self.temp.name) / "protected-exports"
        self.env["CYPHER_EXPORT_DIR"] = str(exports)
        password = "master-password-1"
        share_pass = "share-passphrase-1"
        vault = cv.Vault.create(self.dir, password)
        vault.create_record(
            "Protected share",
            {"cipher": "caesar", "key": "2", "ciphertext": cv.caesar("PROTECTED SHARE", 2, True)},
            individual_password="individual-passphrase",
        )
        denied = self._run(
            MODULE_PATH,
            [password, "8", password, "1", "1", "wrong-individual-password", "", "0", "0"],
        )
        self.assertEqual(denied.returncode, 0, denied.stderr)
        self.assertIn("Export failed", denied.stdout)
        self.assertFalse(exports.exists() and any(exports.glob("*.cvshare")))
        allowed = self._run(
            MODULE_PATH,
            [password, "8", password, "1", "1", "individual-passphrase", "1", share_pass, "", "0", "0"],
        )
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        self.assertIn("Cipher: Secure Seal (PSK)", allowed.stdout)
        self.assertIn(f"Key: {share_pass}", allowed.stdout)
        files = list(exports.glob("*.cvshare"))
        self.assertEqual(len(files), 1)
        recipe, ciphertext = cv.read_share_file(files[0])
        self.assertEqual(recipe, {"cipher": "psk"})
        entries = cv.decrypt_share_entries(recipe, ciphertext, [share_pass])
        self.assertEqual(
            cv.decrypt_secret(entries[0]["secret"]),
            "PROTECTED SHARE",
        )

    def test_vault_share_and_audit_require_master_password(self):
        cv.Vault.create(self.dir, "master-password-1").create_record(
            "VerySecretEntry",
            {"cipher": "caesar", "key": "1", "ciphertext": "IFMMP"},
        )
        result = self._run(
            MODULE_PATH,
            [
                "master-password-1",
                "3", "wrong-master-password", "",
                "8", "wrong-master-password", "",
                "6", "wrong-master-password", "",
                "0",
            ],
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("VerySecretEntry", result.stdout)
        self.assertNotIn("=== VAULT CONTENT ===", result.stdout)
        self.assertNotIn("=== IMPORT / EXPORT ===", result.stdout)
        self.assertNotIn("=== AUDIT LOG ===", result.stdout)
        self.assertIn("Incorrect master password. Vault remains locked.", result.stdout)
        self.assertIn("Incorrect master password. Import / Export remains locked.", result.stdout)
        self.assertIn("Incorrect master password. Audit log remains locked.", result.stdout)

    def test_viewing_vault_entry_shows_cipher_key_ciphertext_and_plaintext(self):
        cv.Vault.create(self.dir, "master-password-1").create_record(
            "Display me",
            {"cipher": "caesar", "key": "5", "ciphertext": cv.caesar("HELLO DISPLAY", 5, True)},
        )
        result = self._run(
            MODULE_PATH,
            ["master-password-1", "3", "master-password-1", "1", "1", "", "0", "0", "0"],
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ENTRY: Display me", result.stdout)
        self.assertIn("Cipher: Caesar", result.stdout)
        self.assertIn("Key: 5", result.stdout)
        self.assertIn("Ciphertext:", result.stdout)
        self.assertIn("MJQQT INXUQFD", result.stdout)
        self.assertIn("Plaintext:", result.stdout)
        self.assertIn("HELLO DISPLAY", result.stdout)


if __name__ == "__main__":
    unittest.main()
