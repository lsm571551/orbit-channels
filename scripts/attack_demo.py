#!/usr/bin/env python3
"""Orbit Channels — attack demo against the protocol-v2 contract rules (in-memory).

This script runs *locally*: it drives the real Python paywall/agent code
against ``FakeChain`` (python/tests/fakes.py), an in-memory model of the
protocol-v2 contract whose rules mirror ``contracts/orbit-channel`` and are
locked by the Rust tests in ``cargo test`` (same rules, same rejections).

Section B of ``scripts/attack.sh`` runs the read-only live checks against the
deployed testnet contract instead — see the banner there.

Scenario numbers are the same as the testnet demo: TUSDC has 7 decimals,
budget 10,000,000 = 1.0 tUSDC, price 10,000 = 0.001 tUSDC per call, 200 calls
= 2,000,000 = 0.2 tUSDC.
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "python"))
sys.path.insert(0, str(ROOT / "python" / "tests"))

import nacl.signing  # noqa: E402

from fakes import FakeChain, FakeContractError  # noqa: E402
from orbit_channels import Paywall, PaywallError, Price  # noqa: E402
from orbit_channels.keys import address_from_seed, strkey_encode  # noqa: E402
from orbit_channels.voucher import network_id_for, sign_voucher  # noqa: E402

DECIMALS = 7
SYMBOL = "tUSDC"
PRICE = 10_000
BUDGET = 10_000_000
REQUESTS = 200
SETTLE_FIRST = 40

PAYEE = address_from_seed(bytes.fromhex("44" * 32))
PAYER = address_from_seed(bytes.fromhex("55" * 32))
SESSION = nacl.signing.SigningKey(bytes.fromhex("66" * 32))
ATTACKER = nacl.signing.SigningKey(bytes.fromhex("77" * 32))
CONTRACT = strkey_encode(2 << 3, b"\xaa" * 32)
OTHER_CONTRACT = strkey_encode(2 << 3, b"\xbb" * 32)
TOKEN = strkey_encode(2 << 3, b"\x77" * 32)
SALT = b"\x01" * 32


def human(units: int) -> str:
    text = f"{units / (10 ** DECIMALS):,.{DECIMALS}f}".rstrip("0")
    if text.endswith("."):
        text += "0"
    return f"{text or '0'} {SYMBOL}"


def line(label: str, verdict: str) -> None:
    print(f"  {label:<58} {verdict}")


class World:
    """One fresh channel, one paywall, one in-memory v2 contract."""

    def __init__(self, *, contract: str = CONTRACT, network: str = "testnet", salt: bytes = SALT):
        self.now = [1_800_000_000.0]
        self.contract = contract
        self.network = network
        self.chain = FakeChain(contract_id=contract, clock=lambda: self.now[0], network=network)
        self.paywall = Paywall(
            chain=self.chain,
            price=Price(token=TOKEN, amount=PRICE, min_deposit=PRICE * 10, ttl_secs=86_400),
            payee=PAYEE,
            network=network,
            settle_every=1_000_000,
            settle_interval=10**9,
            channel_cache_ttl=0.0,
            clock=lambda: self.now[0],
        )
        self.channel_id = self.chain.open(
            PAYER,
            bytes(SESSION.verify_key),
            PAYEE,
            TOKEN,
            BUDGET,
            salt,
            86_400,
        )
        self.cumulative = 0
        self.nonce = 0

    def sign(self, cumulative: int, nonce: int, *, key=SESSION, contract=None, network=None):
        return sign_voucher(
            key,
            bytes.fromhex(self.channel_id),
            cumulative,
            nonce,
            contract_id=contract or self.contract,
            network_id=network_id_for(network or self.network),
        )

    def header(self, cumulative: int, nonce: int, **kw) -> str:
        signature = self.sign(cumulative, nonce, **kw)
        return f"{self.channel_id}:{cumulative}:{nonce}:{signature.hex()}"

    def next_voucher(self) -> str:
        self.cumulative += PRICE
        self.nonce += 1
        return self.header(self.cumulative, self.nonce)


def refused(fn) -> str:
    try:
        fn()
    except PaywallError as exc:
        return f"REJECTED ({exc.code})"
    except FakeContractError as exc:
        return f"REJECTED ({exc.code})"
    return "ACCEPTED  <-- ATTACK SUCCEEDED"


def main() -> int:
    print(
        f"  budget {BUDGET:,} = {human(BUDGET)} | price {PRICE:,} = {human(PRICE)} | "
        f"{REQUESTS} calls = {human(PRICE * REQUESTS)} | TUSDC decimals = {DECIMALS}"
    )
    print("  model: FakeChain (protocol v2 contract rules, same as cargo test) + real orbit_channels Paywall")
    print()

    # 1. Forged signature ------------------------------------------------------
    w = World()
    forged = w.header(PRICE, 1, key=ATTACKER)
    line("[1] Forged signature (attacker key, not the session key)", refused(lambda: w.paywall.authorize(forged)))

    # 2. Replay ----------------------------------------------------------------
    w = World()
    header = w.next_voucher()
    w.paywall.authorize(header)  # first time: accepted
    line("[2] Replay of an accepted voucher", refused(lambda: w.paywall.authorize(header)))

    # 3. Over budget -----------------------------------------------------------
    w = World()
    over = w.header(BUDGET + 1, 1)
    line("[3] Voucher above the channel budget", refused(lambda: w.paywall.authorize(over)))

    # 4. Under-priced increment ------------------------------------------------
    w = World()
    w.paywall.authorize(w.next_voucher())
    cheap = w.header(w.cumulative + PRICE - 1, w.nonce + 1)
    line("[4] Under-priced increment (price - 1)", refused(lambda: w.paywall.authorize(cheap)))

    # 5. Same voucher concurrently --------------------------------------------
    w = World()
    header = w.next_voucher()
    workers = 8
    barrier = threading.Barrier(workers)
    outcomes: list[str] = []
    lock = threading.Lock()

    def hammer():
        barrier.wait()
        try:
            w.paywall.authorize(header)
            result = "ACCEPTED"
        except PaywallError as exc:
            result = exc.code
        with lock:
            outcomes.append(result)

    threads = [threading.Thread(target=hammer) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    accepted = outcomes.count("ACCEPTED")
    line(
        f"[5] Same voucher sent by {workers} concurrent requests",
        f"1 accepted, {workers - accepted} REJECTED (stale_nonce)"
        if accepted == 1
        else f"ACCEPTED {accepted} times  <-- ATTACK SUCCEEDED",
    )

    # 6. Cross-contract / cross-network replay (P0-3) -------------------------
    w = World()
    w_other = World(contract=OTHER_CONTRACT)
    other_id = w_other.channel_id
    assert other_id != w.channel_id
    signed_for_other = w_other.header(PRICE, 1, contract=OTHER_CONTRACT)
    line(
        "[6] Voucher signed for another contract deployment",
        refused(lambda: w.paywall.authorize(signed_for_other)),
    )
    w_replay = World()
    wrong_contract_digest = w_replay.header(PRICE, 1, contract=OTHER_CONTRACT)
    line(
        "[6b] Signature over another contract's digest",
        refused(lambda: w_replay.paywall.authorize(wrong_contract_digest)),
    )
    wrong_network = w_replay.header(PRICE, 1, network="public")
    line("[6c] Voucher signed for another network (public)", refused(lambda: w_replay.paywall.authorize(wrong_network)))

    # 7. Stale-voucher unilateral close (P0-2) ---------------------------------
    print()
    print("  [7] Stale-voucher unilateral close (P0-2) — 200 calls signed, service settled only the first 40")
    w = World()
    for _ in range(SETTLE_FIRST):
        w.paywall.authorize(w.next_voucher())
    settled_first = w.paywall.settle_due(force=True)
    assert len(settled_first) == 1 and settled_first[0].paid == PRICE * SETTLE_FIRST
    stale_cumulative, stale_nonce = w.cumulative, w.nonce
    stale_signature = w.sign(stale_cumulative, stale_nonce)
    for _ in range(SETTLE_FIRST, REQUESTS):
        w.paywall.authorize(w.next_voucher())
    print(f"      service accepted {REQUESTS} calls ({human(PRICE * REQUESTS)}), settled so far "
          f"{human(PRICE * SETTLE_FIRST)}; latest voucher = {w.cumulative:,}/{w.nonce}")

    line(
        "      7a payer calls everyone's close() directly (no payee auth)",
        refused(
            lambda: w.chain.close(
                w.channel_id, stale_cumulative, stale_nonce, stale_signature, caller="payer"
            )
        ),
    )
    close_until = w.chain.close_start(w.channel_id, stale_cumulative, stale_nonce, stale_signature)
    print(f"      7b payer close_start() with the stale voucher #{stale_nonce}: accepted as a close REQUEST")
    print(f"         status=Closing, close_until=now+{int(close_until - w.now[0])}s, "
          f"paid now={human(w.chain.paid_to_payee)}")
    line(
        "      7c payer calls refund() during the dispute window",
        refused(lambda: w.chain.refund(w.channel_id)),
    )
    answers = w.paywall.settle_due(force=True)
    assert len(answers) == 1
    print(f"      7d service answers inside the window: payee close with voucher #{w.nonce} -> "
          f"paid {answers[0].paid:,} + refunded {answers[0].refunded:,}")
    print(f"         status={w.chain.channels[w.channel_id]['status']} "
          f"(finalised in 1 tx, no 1-hour wait needed)")
    line(
        "      -> attacker goal: payee stuck at 0.04 tUSDC, payer keeps 0.96",
        "NEUTRALISED (payee got the full 0.2 tUSDC)" if w.chain.paid_to_payee == PRICE * REQUESTS else "ATTACK SUCCEEDED",
    )

    print()
    print("  == Final balances after the stale-voucher attack (local simulation)")
    print(f"     payee received : {w.chain.paid_to_payee:>10,} base units = {human(w.chain.paid_to_payee)}")
    print(f"     payer refunded : {w.chain.refunded_to_payer:>10,} base units = {human(w.chain.refunded_to_payer)}")
    contract_left = BUDGET - w.chain.paid_to_payee - w.chain.refunded_to_payer
    print(f"     left in contract: {contract_left:>9,} base units = {human(contract_left)}")
    print()
    print("  NOTE: the deployed testnet contract CCKY55V4…6ATJ is protocol v1 (commit ce5cf35),")
    print("        which is affected by P0-2/P0-3. On v1 this sequence refunded 9,600,000 (0.96 tUSDC)")
    print("        to the payer and left the payee 400,000 (0.04 tUSDC) — see PR 'feat/p0-hardening'.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
