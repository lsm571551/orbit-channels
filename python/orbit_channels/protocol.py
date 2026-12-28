"""The wire protocol: how a service asks to be paid and how an agent answers.

Protocol ``orbit-channel/2``. It is a deliberately thin layer on top of HTTP 402
that borrows the *shape* of `x402 <https://www.x402.org>`_ (a 402 response that
describes exactly what to pay, and a retry that carries proof of payment) and of
Stellar MPP's 402 handshake, but it is **not wire-compatible with either**:
the header is ``X-Orbit-Voucher`` and the proof is a cumulative ed25519 voucher
for an Orbit channel rather than a per-request transaction or an MPP credential.

402 challenge (body of the 402 response)::

    {
      "error": "payment_required",
      "scheme": "orbit-channel",
      "network": "testnet",
      "contract": "C...",          # OrbitChannel contract
      "payee": "G...",             # who must be the channel's payee
      "token": "C...",             # token the channel is denominated in
      "amount": "2000",            # price of this request, in token base units
      "min_deposit": "20000",      # smallest channel this service will accept
      "ttl_secs": 86400,           # longest channel lifetime accepted
      "resource": "/api/summarize"
    }

Retry (any request):

    X-Orbit-Voucher: <channel_id_hex>:<cumulative>:<nonce>:<signature_hex>

The agent keeps the security-relevant state (the running cumulative amount and
nonce); the service only has to check ``cumulative`` advanced by at least the
price, and that the signature matches the session key the channel was opened
with — over the domain-separated v2 digest (see ``voucher.py``).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

SCHEME = "orbit-channel"
HEADER = "X-Orbit-Voucher"
CHALLENGE_HEADER = "WWW-Authenticate"


class PaywallError(Exception):
    """Raised when a voucher cannot be accepted."""

    def __init__(self, message: str, status: int = 402, code: str = "invalid_voucher"):
        super().__init__(message)
        self.status = status
        self.code = code


@dataclass(frozen=True)
class Price:
    """What a service charges, and the channel it will accept."""

    token: str
    amount: int
    min_deposit: int = 0
    ttl_secs: int = 86_400

    def __post_init__(self) -> None:
        if self.amount <= 0:
            raise ValueError("amount must be positive")
        if self.min_deposit and self.min_deposit < self.amount:
            raise ValueError("min_deposit must be at least one request")


@dataclass(frozen=True)
class Challenge:
    contract: str
    network: str
    payee: str
    token: str
    amount: int
    min_deposit: int
    ttl_secs: int
    resource: str = field(default="/")

    def to_dict(self) -> dict:
        return {
            "error": "payment_required",
            "scheme": SCHEME,
            "network": self.network,
            "contract": self.contract,
            "payee": self.payee,
            "token": self.token,
            "amount": str(self.amount),
            "min_deposit": str(self.min_deposit),
            "ttl_secs": self.ttl_secs,
            "resource": self.resource,
        }

    def to_header(self) -> str:
        return (
            f'{SCHEME} contract="{self.contract}", payee="{self.payee}", '
            f'token="{self.token}", amount="{self.amount}", '
            f'min_deposit="{self.min_deposit}", ttl_secs="{self.ttl_secs}", '
            f'network="{self.network}"'
        )

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @classmethod
    def from_dict(cls, data: dict) -> "Challenge":
        return cls(
            contract=data["contract"],
            network=data["network"],
            payee=data["payee"],
            token=data["token"],
            amount=int(data["amount"]),
            min_deposit=int(data.get("min_deposit", 0)),
            ttl_secs=int(data.get("ttl_secs", 86_400)),
            resource=data.get("resource", "/"),
        )


@dataclass(frozen=True)
class Voucher:
    """A signed voucher as it travels in the ``X-Orbit-Voucher`` header."""

    channel_id: bytes
    cumulative: int
    nonce: int
    signature: bytes

    def encode(self) -> str:
        return (
            f"{self.channel_id.hex()}:{self.cumulative}:{self.nonce}:"
            f"{self.signature.hex()}"
        )

    @classmethod
    def decode(cls, header: str) -> "Voucher":
        parts = header.strip().split(":")
        if len(parts) != 4:
            raise PaywallError("malformed voucher header", code="malformed_voucher")
        channel_hex, cumulative, nonce, signature_hex = parts
        try:
            channel_id = bytes.fromhex(channel_hex)
            signature = bytes.fromhex(signature_hex)
            cumulative_i = int(cumulative)
            nonce_i = int(nonce)
        except ValueError as exc:
            raise PaywallError(
                "malformed voucher header", code="malformed_voucher"
            ) from exc
        if len(channel_id) != 32 or len(signature) != 64:
            raise PaywallError("malformed voucher header", code="malformed_voucher")
        return cls(channel_id, cumulative_i, nonce_i, signature)
