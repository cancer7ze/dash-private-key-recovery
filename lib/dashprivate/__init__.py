"""Dash Private Key Extractor: offline keystore/vault decryption and key export."""

from .engine import (
    KeystoreError,
    KeyExtractor,
    VaultEntry,
    WalletRecord,
    main,
)

__all__ = [
    "KeystoreError",
    "KeyExtractor",
    "VaultEntry",
    "WalletRecord",
    "main",
]

__version__ = "1.0.0"
