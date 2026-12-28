"""Orbit Channels — payment channels for machine-to-machine micro-payments on Stellar.

Protocol ``orbit-channel/2``. The Python side of Orbit Channels is deliberately
small: it signs vouchers over the domain-separated digest (version tag +
network id + contract address), verifies them locally, speaks the ``402``
handshake, and drives the on-chain calls through the `stellar` CLI (which is
the wallet).

Typical use
-----------
Service side::

    from orbit_channels import Paywall, Price

    paywall = Paywall(chain=chain, price=Price(token=TOKEN, amount=2_000),
                      payee=PAYEE, network="testnet", state_path="sessions.db")
    app = paywall.wrap(app)          # any WSGI app

Agent side::

    from orbit_channels import ChannelAgent

    agent = ChannelAgent(chain_factory=..., session_seed=SEED, budget=2_000_000,
                         payer_address=PAYER)
    agent.request("http://service/api/summarize", {"text": "..."})
    report = agent.close()           # close_start + cooperative close / refund
"""

from .chain import Chain, ChainError
from .client import ChannelAgent, PaymentRequired
from .keys import (
    keypair_from_seed,
    public_key_bytes,
    secret_seed,
    strkey_decode,
    strkey_encode,
)
from .protocol import (
    HEADER,
    SCHEME,
    Challenge,
    PaywallError,
    Price,
    Voucher,
)
from .server import Paywall, Settler
from .store import SessionStore
from .voucher import (
    channel_id_for,
    network_id_for,
    scval_address_xdr,
    sign_voucher,
    verify_voucher,
    voucher_digest,
)

__all__ = [
    "Chain",
    "ChainError",
    "Challenge",
    "ChannelAgent",
    "HEADER",
    "PaymentRequired",
    "Paywall",
    "PaywallError",
    "Price",
    "SCHEME",
    "SessionStore",
    "Settler",
    "Voucher",
    "channel_id_for",
    "keypair_from_seed",
    "network_id_for",
    "public_key_bytes",
    "scval_address_xdr",
    "secret_seed",
    "sign_voucher",
    "strkey_decode",
    "strkey_encode",
    "verify_voucher",
    "voucher_digest",
]

__version__ = "0.1.0"
