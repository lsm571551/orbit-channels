"""Orbit Channels — payment channels for machine-to-machine micro-payments on Stellar.

The Python side of Orbit Channels is deliberately small: it signs vouchers,
verifies them, speaks the ``402`` handshake, and drives the on-chain calls
through the `stellar` CLI (which is the wallet).

Typical use
-----------
Service side::

    from orbit_channels import Paywall, Price

    paywall = Paywall(chain=chain, price=Price(token=TOKEN, amount=2_000))
    app = paywall.wrap(app)          # any WSGI app

Agent side::

    from orbit_channels import ChannelAgent

    agent = ChannelAgent(chain=chain, contract=CONTRACT, payee=PAYEE,
                         token=TOKEN, session_seed=SEED, budget=2_000_000)
    agent.open()
    body = agent.request("http://service/api/summarize", {"text": "..."})
    agent.close()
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
from .server import Paywall
from .voucher import sign_voucher, verify_voucher, voucher_digest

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
    "Voucher",
    "keypair_from_seed",
    "public_key_bytes",
    "secret_seed",
    "sign_voucher",
    "strkey_decode",
    "strkey_encode",
    "verify_voucher",
    "voucher_digest",
]

__version__ = "0.1.0"
