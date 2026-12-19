"""Behavioral tests for the offline keystore engine."""

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))

from dashprivate.engine import (  # noqa: E402
    KeystoreError,
    KeyExtractor,
    WalletRecord,
)

SALT = bytes(range(16))
NONCE = bytes(range(16, 32))


def build_keystore(path: Path, entries, passphrase: str, iterations: int) -> None:
    extractor = KeyExtractor(iterations=iterations)
    records = []
    for entry in entries:
        plaintext = json.dumps(entry).encode("utf-8")
        record = extractor.encrypt(plaintext, passphrase, SALT, NONCE)
        records.append(record.to_mapping())
    payload = {
        "salt": base64.b64encode(SALT).decode("ascii"),
        "entries": records,
    }
    path.write_text(json.dumps(payload), encoding="utf-8")


class KeyExtractorTests(unittest.TestCase):
    def test_encrypt_decrypt_roundtrip(self):
        extractor = KeyExtractor(iterations=64)
        plaintext = b"dash raw key material"
        record = extractor.encrypt(plaintext, "correct horse", SALT, NONCE)
        self.assertEqual(extractor.decrypt(record, "correct horse", SALT), plaintext)
        with self.assertRaises(KeystoreError):
            extractor.decrypt(record, "wrong horse", SALT)

    def test_recover_passphrase_and_extract_vault(self):
        extractor = KeyExtractor(iterations=64)
        entries = [
            {"asset": "DASH", "raw_key": "dummy-key-material", "address": "", "notes": ["primary"]}
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "keystore.json"
            build_keystore(path, entries, "s3cret-vault", 64)
            salt, records = extractor.load_keystore(path)
            self.assertEqual(len(records), 1)
            self.assertIsInstance(records[0], WalletRecord)
            found = extractor.recover_passphrase(
                records[0], salt, ["alpha", "beta", "s3cret-vault"], limit=10
            )
            self.assertEqual(found, "s3cret-vault")
            extracted = extractor.extract_vault(path, found)
            self.assertEqual(len(extracted), 1)
            self.assertEqual(extracted[0].asset, "DASH")
            self.assertEqual(extracted[0].raw_key, "dummy-key-material")
            self.assertEqual(extracted[0].notes, ["primary"])

    def test_recovery_respects_limit_and_missing_match(self):
        extractor = KeyExtractor(iterations=32)
        record = extractor.encrypt(b"payload", "target", SALT, NONCE)
        self.assertIsNone(extractor.recover_passphrase(record, SALT, ["a", "b", "target"], limit=2))
        self.assertIsNone(extractor.recover_passphrase(record, SALT, ["a", "b"]))


if __name__ == "__main__":
    unittest.main()
