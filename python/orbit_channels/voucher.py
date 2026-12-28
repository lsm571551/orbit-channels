"""Vouchers: the off-chain half of a channel (protocol ``orbit-channel/2``).

A voucher is a promise signed by the agent's session key:

    digest = sha256( "orbit-channel:voucher:v2"
                     || network_id[32]
                     || ScVal(contract_address)          # 40 bytes, see below
                     || channel_id[32]
                     || cumulative_i128_be[16]
                     || nonce_u64_be[8] )

Every part of the domain is load-bearing:

* the **version tag** separates this signature from v1 vouchers and from any
  other protocol that signs a 32-byte digest;
* the **network id** is ``sha256(network passphrase)`` — the same value the
  contract reads from ``env.ledger().network_id()`` — so a signature made for
  testnet is meaningless on another network;
* the **contract address** means a voucher from one deployment cannot be
  replayed against another deployment of the same code (the channel id is
  scoped to it as well).

``cumulative`` is the total amount the agent has authorised for the whole
channel so far — not a per-request amount — so a voucher can never be replayed
for a second payment and an out-of-order delivery can never overpay.

The contract recomputes exactly this digest (``OrbitChannel::voucher_digest``);
``python/tests/test_voucher.py`` checks a digest produced by the Rust contract
against this implementation (the cross-language vector).
"""

from __future__ import annotations

import hashlib
import hmac

import nacl.exceptions
import nacl.signing

from .keys import strkey_decode

DIGEST_SIZE = 32

#: Version tag mixed into the channel id (see ``channel_id_for``).
DOMAIN_CHANNEL_ID = b"orbit-channel:channel-id:v2"
#: Version tag mixed into every voucher digest.
DOMAIN_VOUCHER = b"orbit-channel:voucher:v2"

_VERSION_ACCOUNT = 6 << 3  # 'G'
_VERSION_CONTRACT = 2 << 3  # 'C'

#: Stellar network passphrases. Any other string is hashed as a raw passphrase.
NETWORK_PASSPHRASES = {
    "testnet": "Test SDF Network ; September 2015",
    "public": "Public Global Stellar Network ; September 2015",
    "mainnet": "Public Global Stellar Network ; September 2015",
    "futurenet": "Test SDF Future Network ; October 2022",
    "local": "Standalone Network ; February 2017",
    "standalone": "Standalone Network ; February 2017",
}

# XDR discriminants of ScVal::Address(ScAddress::Contract(hash)).
_SCVAL_ADDRESS = b"\x00\x00\x00\x12"
_SCADDRESS_CONTRACT = b"\x00\x00\x00\x01"
_SCADDRESS_ACCOUNT = b"\x00\x00\x00\x00\x00\x00\x00\x00"  # SC_ADDRESS_TYPE_ACCOUNT + PUBLIC_KEY_TYPE_ED25519


def network_id_for(network: str | bytes) -> bytes:
    """``"testnet"`` (or a passphrase, or 32 raw bytes) -> 32-byte network id."""
    if isinstance(network, (bytes, bytearray)):
        if len(network) != DIGEST_SIZE:
            raise ValueError("network id must be 32 bytes")
        return bytes(network)
    passphrase = NETWORK_PASSPHRASES.get(network, network)
    return hashlib.sha256(passphrase.encode("utf-8")).digest()


def scval_address_xdr(address: str) -> bytes:
    """The XDR bytes of ``ScVal::Address(...)`` for a G... or C... strkey.

    This is what ``Address::to_xdr`` produces on the Rust side.
    """
    version, payload = strkey_decode(address)
    if version == _VERSION_CONTRACT:
        return _SCVAL_ADDRESS + _SCADDRESS_CONTRACT + payload
    if version == _VERSION_ACCOUNT:
        return _SCVAL_ADDRESS + _SCADDRESS_ACCOUNT + payload
    raise ValueError("not a Stellar account (G...) or contract (C...) address")


def _domain_prefix(contract_id: str, network_id: bytes) -> bytes:
    nid = network_id_for(network_id)
    return nid + scval_address_xdr(contract_id)


def channel_id_for(
    payer: str,
    payee: str,
    token: str,
    salt: bytes,
    *,
    contract_id: str,
    network_id: str | bytes,
) -> bytes:
    """The channel id the contract derives in ``channel_id`` / ``open``.

    ``sha256(DOMAIN_CHANNEL_ID || network_id[32] || ScVal(contract_id) ||
    ScVal(payer) || ScVal(payee) || ScVal(token) || salt[32])``
    """
    if len(salt) != DIGEST_SIZE:
        raise ValueError("salt must be 32 bytes")
    return hashlib.sha256(
        DOMAIN_CHANNEL_ID
        + _domain_prefix(contract_id, network_id)
        + scval_address_xdr(payer)
        + scval_address_xdr(payee)
        + scval_address_xdr(token)
        + bytes(salt)
    ).digest()


def voucher_digest(
    channel_id: bytes,
    cumulative: int,
    nonce: int,
    *,
    contract_id: str,
    network_id: str | bytes,
) -> bytes:
    """The 32-byte digest a session key signs."""
    if len(channel_id) != DIGEST_SIZE:
        raise ValueError("channel id must be 32 bytes")
    if cumulative < 0:
        raise ValueError("cumulative cannot be negative")
    if nonce < 0:
        raise ValueError("nonce cannot be negative")
    return hashlib.sha256(
        DOMAIN_VOUCHER
        + _domain_prefix(contract_id, network_id)
        + channel_id
        + cumulative.to_bytes(16, "big", signed=True)
        + nonce.to_bytes(8, "big")
    ).digest()


def sign_voucher(
    signing_key: nacl.signing.SigningKey,
    channel_id: bytes,
    cumulative: int,
    nonce: int,
    *,
    contract_id: str,
    network_id: str | bytes,
) -> bytes:
    digest = voucher_digest(
        channel_id, cumulative, nonce, contract_id=contract_id, network_id=network_id
    )
    return signing_key.sign(digest).signature


def verify_voucher(
    public_key: bytes,
    channel_id: bytes,
    cumulative: int,
    nonce: int,
    signature: bytes,
    *,
    contract_id: str,
    network_id: str | bytes,
) -> bool:
    try:
        digest = voucher_digest(
            channel_id, cumulative, nonce, contract_id=contract_id, network_id=network_id
        )
        nacl.signing.VerifyKey(public_key).verify(digest, signature)
    except (nacl.exceptions.BadSignatureError, ValueError):
        return False
    return True


def same_signature(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)
