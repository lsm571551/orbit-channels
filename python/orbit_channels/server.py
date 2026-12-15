"""The service side: verify vouchers, serve the request, settle in batches."""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from .chain import Chain, ChannelState
from .protocol import HEADER, Challenge, PaywallError, Price, Voucher
from .voucher import verify_voucher


@dataclass
class Session:
    """What the service knows about one channel it is serving."""

    channel_id: str
    cumulative: int = 0  # highest cumulative amount accepted
    nonce: int = 0
    settled: int = 0  # highest cumulative amount already settled on-chain
    requests: int = 0
    latest: Voucher | None = None
    last_settle_at: float = field(default_factory=time.monotonic)
    closed: bool = False


@dataclass
class Receipt:
    channel_id: str
    cumulative: int
    remaining: int
    requests: int


@dataclass
class Settlement:
    channel_id: str
    paid: int
    cumulative: int
    at: float
    refunded: int | None = None
    tx: str | None = None


class Paywall:
    """Gate any WSGI app behind an Orbit channel.

    Parameters
    ----------
    chain:
        A :class:`orbit_channels.chain.Chain` bound to the OrbitChannel contract.
    price:
        The per-request price and which token the service accepts.
    payee:
        The service's Stellar account. A channel is only honoured when the
        on-chain channel names this account as its payee.
    settle_every:
        Settle on-chain after this many accepted requests (also time based).
    settle_interval:
        Settle at most once per this many seconds, even under light traffic.
    channel_cache_ttl:
        How long a channel's on-chain state is trusted before it is re-read.
    """

    def __init__(
        self,
        chain: Chain,
        price: Price,
        payee: str,
        network: str = "testnet",
        settle_every: int = 25,
        settle_interval: float = 30.0,
        channel_cache_ttl: float = 20.0,
        clock: Callable[[], float] = time.time,
        lock: threading.RLock | None = None,
    ) -> None:
        self.chain = chain
        self.price = price
        self.payee = payee
        self.network = network
        self.settle_every = max(1, settle_every)
        self.settle_interval = settle_interval
        self.channel_cache_ttl = channel_cache_ttl
        self.clock = clock
        self._lock = lock or threading.RLock()
        self.sessions: dict[str, Session] = {}
        self.settlements: list[Settlement] = []
        self._channels: dict[str, tuple[float, ChannelState]] = {}
        self._errors: list[tuple[float, str, str]] = []

    # ------------------------------------------------------------- challenge

    def challenge(self, resource: str = "/") -> Challenge:
        return Challenge(
            contract=self.chain.contract_id,
            network=self.network,
            payee=self.payee,
            token=self.price.token,
            amount=self.price.amount,
            min_deposit=self.price.min_deposit or self.price.amount,
            ttl_secs=self.price.ttl_secs,
            resource=resource,
        )

    # ---------------------------------------------------------- verification

    def channel(self, channel_id: str, *, refresh: bool = False) -> ChannelState:
        now = time.monotonic()
        cached = self._channels.get(channel_id)
        if cached and not refresh and now - cached[0] < self.channel_cache_ttl:
            return cached[1]
        state = self.chain.get(channel_id)
        self._channels[channel_id] = (now, state)
        return state

    def authorize(self, voucher_header: str, resource: str = "/") -> Receipt:
        """Check a voucher and, if it is good, count one billable request."""
        if not voucher_header:
            raise PaywallError("payment required", code="payment_required")

        voucher = Voucher.decode(voucher_header)
        channel = self.channel(voucher.channel_id.hex())

        if channel.payee != self.payee:
            raise PaywallError(
                "channel is not payable to this service", code="wrong_payee"
            )
        if channel.token != self.price.token:
            raise PaywallError("channel is in a different token", code="wrong_token")
        if not channel.is_open:
            raise PaywallError("channel is already closed", code="channel_closed")
        if channel.expires_at < self.clock():
            raise PaywallError("channel has expired", code="channel_expired")
        if voucher.cumulative > channel.deposit:
            raise PaywallError(
                "voucher exceeds the channel deposit", code="exceeds_deposit"
            )
        if not verify_voucher(
            channel.signer,
            voucher.channel_id,
            voucher.cumulative,
            voucher.nonce,
            voucher.signature,
        ):
            raise PaywallError("bad voucher signature", code="bad_signature")

        with self._lock:
            session = self.sessions.get(voucher.channel_id.hex())
            if session is None:
                session = Session(channel_id=voucher.channel_id.hex())
                self.sessions[session.channel_id] = session

            if voucher.nonce <= session.nonce and session.requests:
                raise PaywallError("stale voucher nonce", code="stale_nonce")
            advance = voucher.cumulative - session.cumulative
            if session.requests and advance < self.price.amount:
                raise PaywallError(
                    f"voucher must advance by at least {self.price.amount}",
                    code="underpaid_voucher",
                )
            if advance < 0:
                raise PaywallError("voucher went backwards", code="stale_voucher")

            session.cumulative = voucher.cumulative
            session.nonce = voucher.nonce
            session.latest = voucher
            session.requests += 1

            return Receipt(
                channel_id=session.channel_id,
                cumulative=session.cumulative,
                remaining=channel.deposit - session.cumulative,
                requests=session.requests,
            )

    # ------------------------------------------------------------- settling

    def settle_due(self, *, force: bool = False, close: bool = False) -> list[Settlement]:
        """Push outstanding vouchers on-chain (batched)."""
        results: list[Settlement] = []
        with self._lock:
            candidates = list(self.sessions.values())

        for session in candidates:
            with self._lock:
                if session.closed:
                    continue
                if session.latest is None or session.cumulative <= session.settled:
                    continue
                # last_settle_at is a monotonic clock; never mix it with wall time.
                due = (
                    force
                    or time.monotonic() - session.last_settle_at >= self.settle_interval
                    or (self.settle_every > 0 and session.requests % self.settle_every == 0)
                )
                if not due:
                    continue
                voucher = session.latest
                cumulative = session.cumulative

                paid = cumulative - session.settled
                refunded = None
            try:
                if close:
                    refunded = self.chain.close(
                        session.channel_id, cumulative, voucher.nonce, voucher.signature
                    )
                    self._mark_closed(session.channel_id)
                else:
                    self.chain.settle(
                        session.channel_id, cumulative, voucher.nonce, voucher.signature
                    )
            except Exception as exc:  # keep serving; retry next round
                # The payer may have closed the channel itself (an agent that
                # finishes its work early calls close() with its last voucher).
                # Adopt what the chain says was paid instead of reporting an error.
                try:
                    state = self.channel(session.channel_id, refresh=True)
                except Exception:
                    state = None
                if state is not None and not state.is_open:
                    with self._lock:
                        session.closed = True
                        session.settled = max(session.settled, min(state.spent, session.cumulative))
                    continue
                self._errors.append((self.clock(), session.channel_id, str(exc)))
                continue

            with self._lock:
                session.settled = cumulative
                session.closed = close
                session.last_settle_at = time.monotonic()
                settlement = Settlement(
                    channel_id=session.channel_id,
                    paid=paid,
                    cumulative=cumulative,
                    refunded=refunded,
                    at=self.clock(),
                    tx=self.chain.last_tx_hash,
                )
                self.settlements.append(settlement)
                results.append(settlement)

        return results

    def close_all(self) -> list[Settlement]:
        """Settle the last voucher of every channel and refund the leftovers."""
        return self.settle_due(force=True, close=True)

    def _mark_closed(self, channel_id: str) -> None:
        cached = self._channels.get(channel_id)
        if not cached:
            return
        state = cached[1]
        state.status = "Closed"
        self._channels[channel_id] = (time.monotonic(), state)

    # --------------------------------------------------------------- report

    def report(self) -> dict[str, Any]:
        with self._lock:
            sessions = [
                {
                    "channel_id": s.channel_id,
                    "requests": s.requests,
                    "authorized": s.cumulative,
                    "settled": s.settled,
                    "outstanding": max(s.cumulative - s.settled, 0),
                    "closed": s.closed,
                }
                for s in self.sessions.values()
            ]
            return {
                "payee": self.payee,
                "price": {"token": self.price.token, "amount": self.price.amount},
                "requests": sum(s["requests"] for s in sessions),
                "authorized": sum(s["authorized"] for s in sessions),
                "settled": sum(s["settled"] for s in sessions),
                "sessions": sessions,
                "settlements": [
                    {
                        "channel_id": s.channel_id,
                        "paid": s.paid,
                        "cumulative": s.cumulative,
                        "refunded": s.refunded,
                        "tx": s.tx,
                    }
                    for s in self.settlements
                ],
                "errors": [{"channel_id": c, "error": e} for _, c, e in self._errors[-5:]],
            }

    # ------------------------------------------------------------------ WSGI

    def wrap(self, app: Callable) -> Callable:
        """Return a WSGI app that bills every request before delegating to ``app``."""

        def paywalled(environ, start_response):
            resource = environ.get("PATH_INFO", "/")
            header = environ.get(f"HTTP_{HEADER.upper().replace('-', '_')}", "")
            try:
                receipt = self.authorize(header, resource)
            except PaywallError as exc:
                challenge = self.challenge(resource)
                body = json.dumps(
                    {"challenge": challenge.to_dict(), "reason": exc.code, "detail": str(exc)}
                ).encode()
                start_response(
                    f"{exc.status} Payment Required",
                    [
                        ("Content-Type", "application/json"),
                        ("Content-Length", str(len(body))),
                        ("WWW-Authenticate", challenge.to_header()),
                        ("X-Orbit-Reason", exc.code),
                    ],
                )
                return [body]

            environ["orbit.receipt"] = receipt
            environ["orbit.channel_id"] = receipt.channel_id
            environ["orbit.cumulative"] = str(receipt.cumulative)

            def start_with_headers(status, headers, exc_info=None):
                headers = list(headers) + [
                    ("X-Orbit-Channel", receipt.channel_id),
                    ("X-Orbit-Cumulative", str(receipt.cumulative)),
                    ("X-Orbit-Remaining", str(receipt.remaining)),
                    ("X-Orbit-Requests", str(receipt.requests)),
                ]
                return start_response(status, headers, exc_info)

            return app(environ, start_with_headers)

        paywalled.paywall = self  # type: ignore[attr-defined]
        return paywalled


class Settler:
    """A tiny background thread that keeps on-chain settlement caught up."""

    def __init__(self, paywall: Paywall, interval: float = 5.0) -> None:
        self.paywall = paywall
        self.interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> "Settler":
        if self._thread and self._thread.is_alive():
            return self
        self._thread = threading.Thread(target=self._run, name="orbit-settler", daemon=True)
        self._thread.start()
        return self

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                for settlement in self.paywall.settle_due():
                    print(
                        f"[orbit] settled {settlement.paid} (cumulative "
                        f"{settlement.cumulative}) tx={settlement.tx}",
                        flush=True,
                    )
            except Exception as exc:  # pragma: no cover - defensive
                print(f"[orbit] settler error: {exc}", flush=True)

    def stop(self, *, close: bool = False) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=10)
        if close:
            self.paywall.close_all()
