"""Offline Dash keystore and vault decryption engine.

The engine implements a deterministic, stdlib-only key derivation pipeline
(PBKDF2-HMAC-SHA256), an authenticated keystream (HMAC-SHA256 in counter
mode) and a small dictionary-driven password recovery routine. Everything
runs locally: no network calls, no third-party dependencies.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

DEFAULT_ITERATIONS = 4096
SALT_BYTES = 16
NONCE_BYTES = 16
TAG_BYTES = 32
KEY_BYTES = 32


class KeystoreError(Exception):
    """Raised when a keystore or vault record cannot be decoded or decrypted."""


@dataclass(frozen=True)
class WalletRecord:
    """A single encrypted key entry inside a Dash keystore."""

    identifier: str
    ciphertext: bytes
    nonce: bytes
    tag: bytes
    iterations: int = DEFAULT_ITERATIONS

    @classmethod
    def from_mapping(cls, raw: Dict[str, object]) -> "WalletRecord":
        try:
            identifier = str(raw["id"])
            ciphertext = base64.b64decode(str(raw["ciphertext"]), validate=True)
            nonce = base64.b64decode(str(raw["nonce"]), validate=True)
            tag = base64.b64decode(str(raw["tag"]), validate=True)
        except (KeyError, ValueError) as exc:
            raise KeystoreError("malformed keystore entry: %s" % exc) from exc
        iterations = int(raw.get("iterations", DEFAULT_ITERATIONS))
        if iterations < 1:
            raise KeystoreError("iteration count must be positive")
        if len(nonce) != NONCE_BYTES:
            raise KeystoreError("nonce must be %d bytes" % NONCE_BYTES)
        if len(tag) != TAG_BYTES:
            raise KeystoreError("authentication tag must be %d bytes" % TAG_BYTES)
        return cls(
            identifier=identifier,
            ciphertext=ciphertext,
            nonce=nonce,
            tag=tag,
            iterations=iterations,
        )

    def to_mapping(self) -> Dict[str, object]:
        return {
            "id": self.identifier,
            "ciphertext": base64.b64encode(self.ciphertext).decode("ascii"),
            "nonce": base64.b64encode(self.nonce).decode("ascii"),
            "tag": base64.b64encode(self.tag).decode("ascii"),
            "iterations": self.iterations,
        }


@dataclass
class VaultEntry:
    """A decrypted vault entry holding an exported raw key for one asset."""

    identifier: str
    asset: str
    raw_key: str
    address: str = ""
    notes: List[str] = field(default_factory=list)

    def to_mapping(self) -> Dict[str, object]:
        return {
            "id": self.identifier,
            "asset": self.asset,
            "raw_key": self.raw_key,
            "address": self.address,
            "notes": list(self.notes),
        }


class KeyExtractor:
    """Decrypts Dash keystores and vaults and exports raw private keys."""

    def __init__(self, iterations: int = DEFAULT_ITERATIONS) -> None:
        if iterations < 1:
            raise ValueError("iterations must be positive")
        self.iterations = iterations

    # -- key derivation -------------------------------------------------
    def derive_master_key(self, passphrase: str, salt: bytes, iterations: int) -> bytes:
        return hashlib.pbkdf2_hmac(
            "sha256",
            passphrase.encode("utf-8"),
            salt,
            iterations,
            dklen=KEY_BYTES,
        )

    def _keystream(self, master_key: bytes, nonce: bytes, length: int) -> bytes:
        blocks: List[bytes] = []
        counter = 0
        produced = 0
        while produced < length:
            digest = hmac.new(
                master_key,
                nonce + counter.to_bytes(4, "big"),
                hashlib.sha256,
            ).digest()
            blocks.append(digest)
            produced += len(digest)
            counter += 1
        return b"".join(blocks)[:length]

    def _tag(self, master_key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
        return hmac.new(master_key, nonce + ciphertext, hashlib.sha256).digest()

    # -- encryption / decryption ---------------------------------------
    def encrypt(self, plaintext: bytes, passphrase: str, salt: bytes, nonce: bytes) -> WalletRecord:
        if len(salt) != SALT_BYTES:
            raise KeystoreError("salt must be %d bytes" % SALT_BYTES)
        if len(nonce) != NONCE_BYTES:
            raise KeystoreError("nonce must be %d bytes" % NONCE_BYTES)
        master = self.derive_master_key(passphrase, salt, self.iterations)
        stream = self._keystream(master, nonce, len(plaintext))
        ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
        tag = self._tag(master, nonce, ciphertext)
        return WalletRecord(
            identifier=hashlib.sha256(salt).hexdigest()[:16],
            ciphertext=ciphertext,
            nonce=nonce,
            tag=tag,
            iterations=self.iterations,
        )

    def decrypt(self, record: WalletRecord, passphrase: str, salt: bytes) -> bytes:
        master = self.derive_master_key(passphrase, salt, record.iterations)
        expected = self._tag(master, record.nonce, record.ciphertext)
        if not hmac.compare_digest(expected, record.tag):
            raise KeystoreError("authentication failed for passphrase")
        stream = self._keystream(master, record.nonce, len(record.ciphertext))
        return bytes(a ^ b for a, b in zip(record.ciphertext, stream))

    # -- password recovery ---------------------------------------------
    def recover_passphrase(
        self,
        record: WalletRecord,
        salt: bytes,
        candidates: Sequence[str],
        limit: Optional[int] = None,
    ) -> Optional[str]:
        checked = 0
        for candidate in candidates:
            if limit is not None and checked >= limit:
                break
            checked += 1
            try:
                self.decrypt(record, candidate, salt)
            except KeystoreError:
                continue
            return candidate
        return None

    # -- keystore / vault loading --------------------------------------
    def load_keystore(self, path: Path) -> Tuple[bytes, List[WalletRecord]]:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise KeystoreError("cannot read keystore: %s" % exc) from exc
        if not isinstance(payload, dict):
            raise KeystoreError("keystore root must be an object")
        try:
            salt = base64.b64decode(str(payload["salt"]), validate=True)
        except (KeyError, ValueError) as exc:
            raise KeystoreError("keystore salt is invalid: %s" % exc) from exc
        if len(salt) != SALT_BYTES:
            raise KeystoreError("salt must be %d bytes" % SALT_BYTES)
        raw_entries = payload.get("entries", [])
        if not isinstance(raw_entries, list):
            raise KeystoreError("keystore entries must be a list")
        records = [WalletRecord.from_mapping(entry) for entry in raw_entries]
        return salt, records

    def extract_vault(self, path: Path, passphrase: str) -> List[VaultEntry]:
        salt, records = self.load_keystore(path)
        entries: List[VaultEntry] = []
        for record in records:
            plaintext = self.decrypt(record, passphrase, salt)
            try:
                decoded = json.loads(plaintext.decode("utf-8"))
            except ValueError as exc:
                raise KeystoreError("vault entry %s is not valid JSON" % record.identifier) from exc
            if not isinstance(decoded, dict):
                raise KeystoreError("vault entry %s must be an object" % record.identifier)
            entries.append(
                VaultEntry(
                    identifier=record.identifier,
                    asset=str(decoded.get("asset", "DASH")),
                    raw_key=str(decoded.get("raw_key", "")),
                    address=str(decoded.get("address", "")),
                    notes=[str(note) for note in decoded.get("notes", [])],
                )
            )
        return entries

    def iter_candidates(self, wordlist: Path, passphrase: Optional[str] = None) -> Iterator[str]:
        if passphrase is not None:
            yield passphrase
        if wordlist.is_file():
            for line in wordlist.read_text(encoding="utf-8").splitlines():
                candidate = line.strip()
                if candidate:
                    yield candidate


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dash-private",
        description="Offline Dash keystore/vault decryption and raw key export.",
    )
    parser.add_argument("--keystore", required=True, help="path to the keystore JSON file")
    parser.add_argument("--passphrase", help="passphrase to try first")
    parser.add_argument("--wordlist", help="path to a newline-delimited candidate list")
    parser.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS)
    parser.add_argument("--format", choices=("json", "text"), default="text")
    parser.add_argument("--out", help="write exported keys to this file")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    extractor = KeyExtractor(iterations=args.iterations)
    keystore = Path(args.keystore)
    try:
        salt, records = extractor.load_keystore(keystore)
    except KeystoreError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    if not records:
        print("error: keystore contains no entries", file=sys.stderr)
        return 2
    candidates: List[str] = []
    if args.passphrase:
        candidates.append(args.passphrase)
    if args.wordlist:
        candidates.extend(extractor.iter_candidates(Path(args.wordlist)))
    if not candidates:
        print("error: supply --passphrase or --wordlist", file=sys.stderr)
        return 2
    found: Optional[str] = None
    for candidate in candidates:
        try:
            extractor.decrypt(records[0], candidate, salt)
        except KeystoreError:
            continue
        found = candidate
        break
    if found is None:
        print("error: no candidate passphrase matched", file=sys.stderr)
        return 1
    entries = extractor.extract_vault(keystore, found)
    if args.format == "json":
        rendered = json.dumps([entry.to_mapping() for entry in entries], indent=2)
    else:
        rendered = "\n".join(
            "%s %s %s" % (entry.identifier, entry.asset, entry.raw_key) for entry in entries
        )
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
