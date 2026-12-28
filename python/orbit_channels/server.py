"""The service side: verify vouchers, serve the request, settle in batches.

Protocol ``orbit-channel/2``. Verification of a voucher is local (one ed25519
check over the domain-separated digest); the channel's on-chain record is read
once and cached (``channel_cache_ttl``), never per request. A background
:class:`Settler` pushes the latest voucher on-chain when it is due — and also
when the chain says the payer started a unilateral close (``Closing``) or the
channel is about to expire, so the service collects what it was signed for
inside the dispute window.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .chain import Chain, ChannelState
from .protocol import HEADER, Challenge, PaywallError, Price, Voucher
from .store import SessionStore
from .voucher import network_id_for, verify_voucher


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
    closing: bool = False
    close_until: int | None = None
    expires_at: int | None = None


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
    network:
        Network name or passphrase; mixed into the voucher digest together with
        the contract address (domain separation).
    settle_every:
        Settle on-chain after this many accepted requests (also time based).
    settle_interval:
        Settle at most once per this many seconds, even under light traffic.
    channel_cache_ttl:
        How long a channel's on-chain state is trusted before it is re-read
        (seconds). Reads are at most one per channel per this interval — never
        one per request.
    expiry_margin:
        Settle unconditionally when the channel expires within this many seconds.
    clock:
        Wall clock used for ``expires_at`` comparisons (the chain's clock).
    state_path / store:
        Optional SQLite path (or :class:`SessionStore`) that persists the latest
        accepted voucher across restarts.
    """

    def __init__(
        self,
        chain: Chain,
        price: Price,
        payee: str,
        network: str = "testnet",
        settle_every: int = 25,
        settle_interval: float = 30.0,
        channel_cache_ttl: float = 5.0,
        expiry_margin: float = 120.0,
        clock: Callable[[], float] = time.time,
        lock: threading.RLock | None = None,
        state_path: str | None = None,
        store: SessionStore | None = None,
    ) -> None:
        self.chain = chain
        self.price = price
        self.payee = payee
        self.network = network
        self.network_id = network_id_for(network)
        self.settle_every = max(1, settle_every)
        self.settle_interval = settle_interval
        self.channel_cache_ttl = channel_cache_ttl
        self.expiry_margin = expiry_margin
        self.clock = clock
        self._lock = lock or threading.RLock()
        self.sessions: dict[str, Session] = {}
        self.settlements: list[Settlement] = []
        self._channels: dict[str, tuple[float, ChannelState]] = {}
        self._errors: list[tuple[float, str, str]] = []
        if store is not None:
            self.store: SessionStore | None = store
        elif state_path:
            self.store = SessionStore(state_path)
        else:
            self.store = None
        if self.store is not None:
            self._restore()

    # ------------------------------------------------------------ persistence

    def _restore(self) -> None:
        assert self.store is not None
        for row in self.store.load_all():
            latest = None
            if row["latest_signature"] is not None:
                latest = Voucher(
                    channel_id=bytes.fromhex(row["channel_id"]),
                    cumulative=int(row["latest_cumulative"]),
                    nonce=int(row["latest_nonce"]),
                    signature=bytes(row["latest_signature"]),
                )
            self.sessions[row["channel_id"]] = Session(
                channel_id=row["channel_id"],
                cumulative=int(row["cumulative"]),
                nonce=int(row["nonce"]),
                settled=int(row["settled"]),
                requests=int(row["requests"]),
                latest=latest,
                closed=bool(row["closed"]),
                closing=bool(row["closing"]),
                close_until=row["close_until"],
                expires_at=row["expires_at"],
            )

    def _persist(self, session: Session) -> None:
        if self.store is not None:
            self.store.save(session)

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
        channel_id_hex = voucher.channel_id.hex()
        try:
            channel = self.channel(channel_id_hex)
        except Exception:
            raise PaywallError("unknown channel", code="unknown_channel")

        if channel.payee != self.payee:
            raise PaywallError(
                "channel is not payable to this service", code="wrong_payee"
            )
        if channel.token != self.price.token:
            raise PaywallError("channel is in a different token", code="wrong_token")
        if not channel.is_open:
            detail = "channel is closing" if channel.is_closing else "channel is already closed"
            raise PaywallError(detail, code="channel_closed")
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
            contract_id=self.chain.contract_id,
            network_id=self.network_id,
        ):
            raise PaywallError("bad voucher signature", code="bad_signature")

        with self._lock:
            session = self.sessions.get(channel_id_hex)
            if session is None:
                session = Session(channel_id=channel_id_hex)
                self.sessions[channel_id_hex] = session

            # Same nonce twice — sequentially or from two concurrent requests —
            # is always refused: only the first request is counted.
            if session.requests and voucher.nonce <= session.nonce:
                raise PaywallError("stale voucher nonce", code="stale_nonce")
            advance = voucher.cumulative - session.cumulative
            if advance <= 0:
                raise PaywallError("voucher went backwards", code="stale_voucher")
            if advance < self.price.amount:
                raise PaywallError(
                    f"voucher must advance by at least {self.price.amount}",
                    code="underpaid_voucher",
                )

            session.cumulative = voucher.cumulative
            session.nonce = voucher.nonce
            session.latest = voucher
            session.requests += 1
            session.expires_at = channel.expires_at
            self._persist(session)

            return Receipt(
                channel_id=session.channel_id,
                cumulative=session.cumulative,
                remaining=channel.deposit - session.cumulative,
                requests=session.requests,
            )

    # ------------------------------------------------------------- settling

    def _due(self, session: Session, state: ChannelState, *, force: bool) -> bool:
        if force or state.is_closing:
            return True
        if self.settle_interval <= 0:
            return True
        if self.settle_every > 0 and session.requests % self.settle_every == 0:
            return True
        if time.monotonic() - session.last_settle_at >= self.settle_interval:
            return True
        # Settle before the channel expires (or the dispute window closes).
        deadline = state.close_until if state.is_closing else state.expires_at
        if deadline and self.clock() >= deadline - self.expiry_margin:
            return True
        return False

    def settle_due(self, *, force: bool = False, close: bool = False) -> list[Settlement]:
        """Push outstanding vouchers on-chain (batched).

        * On an ``Open`` channel this is a plain ``settle``.
        * When the chain reports ``Closing`` (the payer called ``close_start``),
          or when ``close=True``, the service uses the payee-authorised
          ``close`` instead: it settles its latest voucher and refunds the rest
          to the payer in the same call — before the dispute window can end.
        """
        results: list[Settlement] = []
        with self._lock:
            candidates = list(self.sessions.values())

        for session in candidates:
            with self._lock:
                if session.closed or session.latest is None:
                    continue
                voucher = session.latest
                cumulative = session.cumulative
            try:
                # `force` bypasses the cache: close_all and tests want the
                # current chain state, the periodic settler uses the cache.
                state = self.channel(session.channel_id, refresh=force or close)
            except Exception as exc:  # keep serving; retry next round
                self._errors.append((self.clock(), session.channel_id, str(exc)))
                continue

            with self._lock:
                if state.status in ("Closed", "Refunded"):
                    session.closed = True
                    session.closing = False
                    session.settled = max(
                        session.settled, min(state.spent, session.cumulative)
                    )
                    self._persist(session)
                    continue
                session.closing = state.is_closing
                session.close_until = state.close_until or None
                session.expires_at = state.expires_at
                outstanding = session.cumulative > max(session.settled, state.spent)
                use_close = close or state.is_closing
                if not outstanding and not use_close:
                    continue
                if state.is_closing and not outstanding and self.clock() >= (state.close_until or 0):
                    # Window already over and nothing left to claim.
                    continue
                if state.is_closing and state.spent > session.cumulative:
                    # The payer's close_start already paid a newer voucher than
                    # the latest one we hold, so our voucher cannot close the
                    # channel. Nothing left to claim: the payer gets the
                    # remainder back with refund() after the window.
                    continue
                if not self._due(session, state, force=force):
                    continue
                already = max(session.settled, state.spent)

            paid = max(cumulative - already, 0)
            refunded = None
            try:
                if use_close:
                    refunded = self.chain.close(
                        session.channel_id, cumulative, voucher.nonce, voucher.signature
                    )
                    self._mark_closed(session.channel_id)
                else:
                    self.chain.settle(
                        session.channel_id, cumulative, voucher.nonce, voucher.signature
                    )
            except Exception as exc:  # keep serving; retry next round
                # The channel may have been closed, refunded, or its dispute
                # window may have ended. Adopt what the chain says.
                try:
                    fresh = self.channel(session.channel_id, refresh=True)
                except Exception:
                    fresh = None
                if fresh is not None and fresh.status in ("Closed", "Refunded"):
                    with self._lock:
                        session.closed = True
                        session.closing = False
                        session.settled = max(
                            session.settled, min(fresh.spent, session.cumulative)
                        )
                        self._persist(session)
                    continue
                if fresh is not None and fresh.is_closing:
                    # The payer's close_start landed before this voucher did:
                    # it already paid the same (or a newer) voucher, so the
                    # channel is NOT closed — it is `Closing`. The payee can
                    # still finalise it with a payee-authorised close() using
                    # its latest voucher, which is what the next round does.
                    with self._lock:
                        session.closing = True
                        session.close_until = fresh.close_until or None
                        session.expires_at = fresh.expires_at
                        self._persist(session)
                    if use_close:
                        # close() itself failed (not just the racing settle).
                        self._errors.append((self.clock(), session.channel_id, str(exc)))
                    continue
                self._errors.append((self.clock(), session.channel_id, str(exc)))
                continue

            with self._lock:
                session.settled = cumulative
                session.closed = use_close
                if use_close:
                    session.closing = False
                session.last_settle_at = time.monotonic()
                self._persist(session)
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
                    "closing": s.closing,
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
