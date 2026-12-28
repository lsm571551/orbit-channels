"""Stellar strkeys and ed25519 helpers, with no dependency beyond PyNaCl.

A Stellar *strkey* is simply ``base32(version_byte || payload || crc16_xmodem)``.
Implementing the two versions we need here (``G`` account ids and ``S`` seeds)
keeps Orbit Channels free of a full Stellar SDK on the client side: an agent
only needs to sign 32-byte vouchers and know its own address.
"""

from __future__ import annotations

import base64
import hashlib

import nacl.signing

VERSION_ACCOUNT = 6 << 3  # 'G'
VERSION_CONTRACT = 2 << 3  # 'C'
VERSION_SEED = 18 << 3  # 'S'

_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_LOOKUP = {c: i for i, c in enumerate(_ALPHABET)}


def _crc16_xmodem(data: bytes) -> int:
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) if crc & 0x8000 else (crc << 1)
            crc &= 0xFFFF
    return crc


def _base32_encode(data: bytes) -> str:
    bits = "".join(f"{byte:08b}" for byte in data)
    bits += "0" * (-len(bits) % 5)
    return "".join(_ALPHABET[int(bits[i : i + 5], 2)] for i in range(0, len(bits), 5))


def _base32_decode(text: str) -> bytes:
    bits = "".join(f"{_LOOKUP[c]:05b}" for c in text)
    return bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits) - len(bits) % 8, 8))


def strkey_encode(version: int, payload: bytes) -> str:
    if len(payload) != 32:
        raise ValueError("a strkey payload is 32 bytes")
    raw = bytes([version]) + payload
    # Stellar stores the CRC16-XModem checksum little-endian.
    return _base32_encode(raw + _crc16_xmodem(raw).to_bytes(2, "little"))


def strkey_decode(value: str) -> tuple[int, bytes]:
    raw = _base32_decode(value)
    if len(raw) != 35:
        raise ValueError("not a Stellar strkey")
    version, payload, checksum = raw[0], raw[1:33], int.from_bytes(raw[33:], "little")
    if _crc16_xmodem(raw[:33]) != checksum:
        raise ValueError("strkey checksum mismatch")
    return version, payload


def keypair_from_seed(seed: bytes) -> nacl.signing.SigningKey:
    """Build an ed25519 keypair from a 32-byte seed."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    return nacl.signing.SigningKey(seed)


def secret_seed(secret: str) -> bytes:
    """``S...`` -> 32-byte ed25519 seed."""
    version, payload = strkey_decode(secret)
    if version != VERSION_SEED:
        raise ValueError("not a secret seed (S...)")
    return payload


def public_key_bytes(address_or_key: str | bytes) -> bytes:
    """``G...`` (or raw bytes) -> 32-byte ed25519 public key."""
    if isinstance(address_or_key, bytes):
        if len(address_or_key) != 32:
            raise ValueError("public key must be 32 bytes")
        return address_or_key
    version, payload = strkey_decode(address_or_key)
    if version != VERSION_ACCOUNT:
        raise ValueError("not an account id (G...)")
    return payload


def address_of(public_key: bytes) -> str:
    """32-byte ed25519 public key -> ``G...``."""
    return strkey_encode(VERSION_ACCOUNT, public_key)


def address_from_seed(seed: bytes) -> str:
    return address_of(bytes(keypair_from_seed(seed).verify_key))


def seed_from_phrase(phrase: str) -> bytes:
    """A 24-word Stellar seed phrase -> 32-byte ed25519 seed (BIP-39 style).

    The agent demo stores its session key as raw bytes, but letting people reuse
    a ``stellar keys generate`` phrase means we need this conversion as well:
    Stellar derives the ed25519 seed from the mnemonic with PBKDF2-HMAC-SHA512
    (2048 rounds, salt ``mnemonic``), which is what this does.
    """
    import hashlib as _hashlib

    mnemonic = " ".join(phrase.split()).encode("utf-8")
    return _hashlib.pbkdf2_hmac("sha512", mnemonic, b"mnemonic", 2048, 64)[:32]


def digest_hex(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def b64_to_bytes(value: str) -> bytes:
    return base64.b64decode(value)
