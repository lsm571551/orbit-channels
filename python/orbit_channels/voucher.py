"""Vouchers: the off-chain half of a channel.

A voucher is a promise signed by the agent's session key:

    digest = sha256( channel_id[32] || cumulative_i128_be[16] || nonce_u64_be[8] )

``cumulative`` is the total amount the agent has authorised for the whole
channel so far — not a per-request amount — so a voucher can never be replayed
for a second payment and an out-of-order delivery can never overpay.

The contract recomputes exactly this digest (``OrbitChannel::voucher_digest``);
the encoding is kept deliberately boring so any language can produce it.
"""

from __future__ import annotations

import hmac

import nacl.exceptions
import nacl.signing

DIGEST_SIZE = 32


def voucher_digest(channel_id: bytes, cumulative: int, nonce: int) -> bytes:
    """The 32-byte digest a session key signs."""
    if len(channel_id) != DIGEST_SIZE:
        raise ValueError("channel id must be 32 bytes")
    if cumulative < 0:
        raise ValueError("cumulative cannot be negative")
    if nonce < 0:
        raise ValueError("nonce cannot be negative")
    import hashlib

    return hashlib.sha256(
        channel_id
        + cumulative.to_bytes(16, "big", signed=True)
        + nonce.to_bytes(8, "big")
    ).digest()


def sign_voucher(
    signing_key: nacl.signing.SigningKey, channel_id: bytes, cumulative: int, nonce: int
) -> bytes:
    return signing_key.sign(voucher_digest(channel_id, cumulative, nonce)).signature


def verify_voucher(
    public_key: bytes,
    channel_id: bytes,
    cumulative: int,
    nonce: int,
    signature: bytes,
) -> bool:
    try:
        nacl.signing.VerifyKey(public_key).verify(
            voucher_digest(channel_id, cumulative, nonce), signature
        )
    except (nacl.exceptions.BadSignatureError, ValueError):
        return False
    return True


def same_signature(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)
