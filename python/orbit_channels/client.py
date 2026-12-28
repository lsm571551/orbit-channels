"""The agent side: hold a budget, sign vouchers, talk to the service.

An agent never needs the wallet key on the wire. It needs:

* a *session seed* (an ed25519 key that the channel names as its signer),
* the ability to call the chain once to open the channel and once to close it.

Everything in between is a signed 32-byte digest per request — no round trip to
the chain, no per-request fee, no wallet pop-up. Vouchers are signed over the
protocol-v2 domain (version tag + network id + contract address + channel id),
so they cannot be replayed on another deployment or network.

Closing (protocol v2): the agent starts a payer-only ``close_start`` with its
last voucher (which pays the payee immediately) and opens the dispute window.
A cooperative payee answers with a payee-authorised ``close`` that refunds the
remainder right away; otherwise the agent calls ``refund`` once the window has
elapsed. ``ChannelAgent.close`` starts the close, waits briefly for the
cooperative finalisation and falls back to ``refund``.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable

import nacl.signing

from .chain import Chain
from .keys import address_from_seed, public_key_bytes
from .protocol import HEADER, Challenge
from .voucher import network_id_for, sign_voucher


class PaymentRequired(Exception):
    """The service demanded a payment the agent could not satisfy."""


@dataclass
class OpenChannel:
    channel_id: str
    contract: str
    payee: str
    token: str
    price: int
    budget: int
    network: str = "testnet"
    cumulative: int = 0
    nonce: int = 0
    requests: int = 0
    settled: int = 0
    refunded: int | None = None
    closing: bool = False
    close_until: int | None = None

    @property
    def outstanding(self) -> int:
        return self.cumulative - self.settled


@dataclass
class AgentReport:
    channel_id: str
    requests: int
    spent: int
    refunded: int | None
    budget: int
    pending: bool = False
    close_until: int | None = None

    @property
    def utilisation(self) -> float:
        return self.spent / self.budget if self.budget else 0.0


class ChannelAgent:
    """An HTTP client that pays per request through one Orbit channel."""

    def __init__(
        self,
        chain_factory: Callable[[str], Chain],
        session_seed: bytes,
        budget: int,
        ttl_secs: int = 3_600,
        payer_address: str | None = None,
        salt: bytes | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.chain_factory = chain_factory
        self.session = nacl.signing.SigningKey(session_seed)
        self.session_public = bytes(self.session.verify_key)
        self.budget = budget
        self.ttl_secs = ttl_secs
        self.payer_address = payer_address or address_from_seed(session_seed)
        self.salt = salt or os.urandom(32)
        self.timeout = timeout
        self.channel: OpenChannel | None = None
        self.history: list[dict[str, Any]] = []

    # ------------------------------------------------------------- lifecycle

    def open(self, challenge: Challenge) -> OpenChannel:
        """Open a channel sized to the agent's budget."""
        if self.budget < challenge.amount:
            raise PaymentRequired(
                f"budget {self.budget} is below one request ({challenge.amount})"
            )
        if challenge.min_deposit and self.budget < challenge.min_deposit:
            raise PaymentRequired(
                f"service requires a minimum deposit of {challenge.min_deposit}"
            )
        chain = self.chain_factory(challenge.contract)
        channel_id = chain.open(
            payer=self.payer_address,
            signer=self.session_public,
            payee=challenge.payee,
            token=challenge.token,
            deposit=self.budget,
            salt=self.salt,
            ttl_secs=min(self.ttl_secs, challenge.ttl_secs),
        )
        self.channel = OpenChannel(
            channel_id=channel_id,
            contract=challenge.contract,
            payee=challenge.payee,
            token=challenge.token,
            price=challenge.amount,
            budget=self.budget,
            network=challenge.network,
        )
        return self.channel

    def close(self, wait_secs: float = 30.0, poll_interval: float = 0.25) -> AgentReport:
        """Start a close with the last voucher and take the unspent budget back.

        Protocol v2:

        1. ``close_start`` — payer-authorised. Settles the last voucher (the
           payee is paid immediately) and opens the dispute window.
        2. A cooperative payee answers with a payee-authorised ``close`` that
           refunds the remainder; we poll for up to ``wait_secs`` for it.
        3. If the payee is gone, ``refund`` returns the remainder once the
           dispute window has elapsed. If it has not elapsed yet the report
           comes back with ``pending=True`` and ``refunded=None`` —
           ``close_until`` says when the payer can call ``refund``.
        """
        if self.channel is None:
            raise RuntimeError("no channel is open")
        chain = self.chain_factory(self.channel.contract)
        refunded: int | None
        pending = False
        if self.channel.nonce == 0:
            # Nothing was ever served; let the deposit come back via expiry.
            refunded = chain.refund(self.channel.channel_id)
        else:
            cumulative, nonce, signature = self._last_voucher()
            close_until = chain.close_start(
                self.channel.channel_id, cumulative, nonce, signature
            )
            self.channel.closing = True
            self.channel.close_until = close_until
            deadline = time.monotonic() + max(wait_secs, 0.0)
            state = chain.get(self.channel.channel_id)
            while state.status == "Closing" and time.monotonic() < deadline:
                time.sleep(poll_interval)
                state = chain.get(self.channel.channel_id)
            if state.status in ("Closed", "Refunded"):
                refunded = state.deposit - state.spent
            else:
                try:
                    refunded = chain.refund(self.channel.channel_id)
                except Exception as exc:
                    if not _is_dispute_window_active(exc):
                        raise
                    refunded = None
                    pending = True
        self.channel.refunded = refunded
        return AgentReport(
            channel_id=self.channel.channel_id,
            requests=self.channel.requests,
            spent=self.channel.cumulative,
            refunded=refunded,
            budget=self.channel.budget,
            pending=pending,
            close_until=self.channel.close_until,
        )

    def refund(self) -> AgentReport:
        """Payer-only final step: call ``refund`` after the dispute window / expiry."""
        if self.channel is None:
            raise RuntimeError("no channel is open")
        chain = self.chain_factory(self.channel.contract)
        refunded = chain.refund(self.channel.channel_id)
        self.channel.refunded = refunded
        return AgentReport(
            channel_id=self.channel.channel_id,
            requests=self.channel.requests,
            spent=self.channel.cumulative,
            refunded=refunded,
            budget=self.channel.budget,
            pending=False,
            close_until=self.channel.close_until,
        )

    # ----------------------------------------------------------------- request

    def request(
        self,
        url: str,
        payload: dict[str, Any] | None = None,
        method: str = "POST",
        headers: dict[str, str] | None = None,
    ) -> Any:
        """Call a service, settling the 402 handshake automatically."""
        body = json.dumps(payload).encode() if payload is not None else None
        response = self._send(url, method, body, headers or {})
        if response.status != 402:
            return response.body

        challenge = _parse_challenge(response.body, dict(response.headers))
        if self.channel is None:
            self.open(challenge)

        voucher_header = self._next_voucher()
        retry_headers = dict(headers or {})
        retry_headers[HEADER] = voucher_header
        response = self._send(url, method, body, retry_headers)
        if response.status == 402:
            self._rollback()
            detail = _reason(response.body)
            raise PaymentRequired(f"service rejected the voucher: {detail}")

        self._commit()
        return response.body

    def _next_voucher(self) -> str:
        """Sign the voucher for the *next* request; committed when it succeeds."""
        assert self.channel is not None
        cumulative = self.channel.cumulative + self.channel.price
        nonce = self.channel.nonce + 1
        signature = sign_voucher(
            self.session,
            bytes.fromhex(self.channel.channel_id),
            cumulative,
            nonce,
            contract_id=self.channel.contract,
            network_id=network_id_for(self.channel.network),
        )
        self._pending = (cumulative, nonce, signature)
        return f"{self.channel.channel_id}:{cumulative}:{nonce}:{signature.hex()}"

    def _commit(self) -> None:
        assert self.channel is not None
        cumulative, nonce, signature = self._pending
        self.channel.cumulative = cumulative
        self.channel.nonce = nonce
        self.channel.requests += 1
        self._last = (cumulative, nonce, signature)

    def _rollback(self) -> None:
        self._pending = None  # type: ignore[assignment]

    def _last_voucher(self) -> tuple[int, int, bytes]:
        cumulative, nonce, signature = self._last
        return cumulative, nonce, signature

    # ------------------------------------------------------------------- http

    def _send(
        self, url: str, method: str, body: bytes | None, headers: dict[str, str]
    ) -> "_HttpResponse":
        request = urllib.request.Request(url, data=body, method=method)
        request.add_header("Content-Type", "application/json")
        for key, value in headers.items():
            request.add_header(key, value)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return _HttpResponse(
                    response.status, response.read(), list(response.headers.items())
                )
        except urllib.error.HTTPError as exc:
            return _HttpResponse(exc.code, exc.read(), list(exc.headers.items()))


@dataclass
class _HttpResponse:
    status: int
    raw: bytes
    headers: list[tuple[str, str]]

    @property
    def body(self) -> Any:
        try:
            return json.loads(self.raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return self.raw.decode("utf-8", "replace")


def _parse_challenge(body: Any, headers: dict[str, str]) -> Challenge:
    if isinstance(body, dict):
        data = body.get("challenge", body)
        if isinstance(data, dict) and data.get("scheme") == "orbit-channel":
            return Challenge.from_dict(data)
    header = headers.get("WWW-Authenticate", "")
    if header.startswith("orbit-channel"):
        fields = {
            key.strip(): value.strip().strip('"')
            for key, _, value in (
                part.partition("=") for part in header[len("orbit-channel") :].split(",")
            )
            if value
        }
        fields["resource"] = fields.get("resource", "/")
        return Challenge.from_dict(fields)
    raise PaymentRequired("402 response did not describe an Orbit channel")


def _reason(body: Any) -> str:
    if isinstance(body, dict):
        return str(body.get("reason") or body.get("detail") or body)
    return str(body)


def _is_dispute_window_active(exc: Exception) -> bool:
    text = str(exc)
    return (
        "dispute_window_active" in text
        or "DisputeWindowActive" in text
        or "Error(Contract, #11)" in text
    )


def session_address(seed: bytes) -> str:
    return address_from_seed(seed)


def signer_bytes(seed: bytes) -> bytes:
    return public_key_bytes(address_from_seed(seed))
