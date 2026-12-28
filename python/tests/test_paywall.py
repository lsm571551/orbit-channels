"""Paywall behaviour: what it accepts, what it refuses, and how it settles.

Protocol orbit-channel/2: vouchers are signed over a domain-separated digest
(version tag + network id + contract address), same-nonce concurrency is
rejected, under-priced increments are rejected, sessions survive a restart in
SQLite, and a unilateral close (``close_start``) is answered with a
payee-authorised ``close`` during the dispute window.
"""

import os
import tempfile
import threading
import unittest

import nacl.signing

from orbit_channels.protocol import PaywallError, Price
from orbit_channels.server import Paywall
from orbit_channels.voucher import network_id_for, sign_voucher

from fakes import FakeChain

from orbit_channels.keys import strkey_encode

TOKEN = strkey_encode(2 << 3, b"\x77" * 32)
PAYEE_SEED = bytes.fromhex("44" * 32)
PAYER_SEED = bytes.fromhex("55" * 32)
SESSION_SEED = bytes.fromhex("66" * 32)
SESSION = nacl.signing.SigningKey(SESSION_SEED)
PRICE = 2_000
BUDGET = 100_000
CONTRACT = strkey_encode(2 << 3, b"\xaa" * 32)
OTHER_CONTRACT = strkey_encode(2 << 3, b"\xbb" * 32)


def address_from_seed_v2(seed: bytes) -> str:
    from orbit_channels.keys import address_from_seed

    return address_from_seed(seed)


PAYEE = address_from_seed_v2(PAYEE_SEED)
PAYER = address_from_seed_v2(PAYER_SEED)


class PaywallTestBase(unittest.TestCase):
    channel_cache_ttl = 0.0

    def setUp(self):
        self.now = [1_700_000_000.0]
        self.chain = FakeChain(contract_id=CONTRACT, clock=lambda: self.now[0])
        self.paywall = Paywall(
            chain=self.chain,
            price=Price(token=TOKEN, amount=PRICE, min_deposit=PRICE * 10),
            payee=PAYEE,
            settle_every=10,
            settle_interval=10_000,  # only settle when we ask
            channel_cache_ttl=self.channel_cache_ttl,
            clock=lambda: self.now[0],
        )
        self.channel_id = self.chain.open(
            payer=PAYER,
            signer=bytes(SESSION.verify_key),
            payee=PAYEE,
            token=TOKEN,
            deposit=BUDGET,
            salt=b"\x01" * 32,
            ttl_secs=3_600,
        )
        self.cumulative = 0
        self.nonce = 0

    def sign(self, channel_id, cumulative, nonce, *, contract_id=CONTRACT, network="testnet"):
        return sign_voucher(
            SESSION,
            bytes.fromhex(channel_id),
            cumulative,
            nonce,
            contract_id=contract_id,
            network_id=network_id_for(network),
        )

    def voucher(self, advance=None, *, channel_id=None, cumulative=None, nonce=None):
        if cumulative is None:
            self.cumulative += advance if advance is not None else PRICE
            cumulative = self.cumulative
        if nonce is None:
            self.nonce += 1
            nonce = self.nonce
        signature = self.sign(channel_id or self.channel_id, cumulative, nonce)
        return f"{channel_id or self.channel_id}:{cumulative}:{nonce}:{signature.hex()}"


class AcceptTest(PaywallTestBase):
    def test_accepts_and_counts_requests(self):
        receipt = self.paywall.authorize(self.voucher(), "/api/x")
        self.assertEqual(receipt.channel_id, self.channel_id)
        self.assertEqual(receipt.cumulative, PRICE)
        self.assertEqual(receipt.remaining, BUDGET - PRICE)
        self.assertEqual(receipt.requests, 1)

        receipt = self.paywall.authorize(self.voucher(), "/api/x")
        self.assertEqual(receipt.cumulative, PRICE * 2)
        self.assertEqual(receipt.requests, 2)

    def test_receipts_are_the_source_of_truth_for_the_response_headers(self):
        header = self.voucher()
        self.assertEqual(header.split(":")[1], str(PRICE))

    def test_a_larger_jump_is_allowed(self):
        """An agent may pre-pay several requests in one voucher."""
        receipt = self.paywall.authorize(self.voucher(PRICE * 5), "/api/x")
        self.assertEqual(receipt.cumulative, PRICE * 5)
        # The next voucher only has to advance by one price again.
        receipt = self.paywall.authorize(self.voucher(PRICE), "/api/x")
        self.assertEqual(receipt.cumulative, PRICE * 6)


class RejectTest(PaywallTestBase):
    def assertRefused(self, header, code):
        with self.assertRaises(PaywallError) as caught:
            self.paywall.authorize(header, "/api/x")
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(caught.exception.status, 402)

    def test_missing_header(self):
        self.assertRefused("", "payment_required")

    def test_underpaid_voucher(self):
        self.paywall.authorize(self.voucher(), "/api/x")
        self.assertRefused(self.voucher(advance=1), "underpaid_voucher")

    def test_first_voucher_must_cover_one_price(self):
        # A zero-value voucher cannot buy a free request.
        signature = self.sign(self.channel_id, 0, 1)
        self.assertRefused(f"{self.channel_id}:0:1:{signature.hex()}", "stale_voucher")

    def test_replayed_voucher(self):
        header = self.voucher()
        self.paywall.authorize(header, "/api/x")
        self.assertRefused(header, "stale_nonce")

    def test_bad_signature(self):
        attacker = nacl.signing.SigningKey(bytes.fromhex("77" * 32))
        signature = sign_voucher(
            attacker,
            bytes.fromhex(self.channel_id),
            PRICE,
            1,
            contract_id=CONTRACT,
            network_id=network_id_for("testnet"),
        )
        self.assertRefused(
            f"{self.channel_id}:{PRICE}:1:{signature.hex()}", "bad_signature"
        )

    def test_tampered_amount(self):
        signature = self.sign(self.channel_id, PRICE, 1)
        self.assertRefused(
            f"{self.channel_id}:{PRICE * 2}:1:{signature.hex()}", "bad_signature"
        )

    def test_voucher_signed_for_another_contract(self):
        """P0-3: a signature for another deployment must not be accepted."""
        signature = self.sign(self.channel_id, PRICE, 1, contract_id=OTHER_CONTRACT)
        self.assertRefused(
            f"{self.channel_id}:{PRICE}:1:{signature.hex()}", "bad_signature"
        )

    def test_voucher_signed_for_another_network(self):
        signature = self.sign(self.channel_id, PRICE, 1, network="public")
        self.assertRefused(
            f"{self.channel_id}:{PRICE}:1:{signature.hex()}", "bad_signature"
        )

    def test_channel_of_another_contract_is_unknown_here(self):
        other = FakeChain(contract_id=OTHER_CONTRACT, clock=lambda: self.now[0])
        other_id = other.open(
            payer=PAYER,
            signer=bytes(SESSION.verify_key),
            payee=PAYEE,
            token=TOKEN,
            deposit=BUDGET,
            salt=b"\x01" * 32,
            ttl_secs=3_600,
        )
        self.assertNotEqual(other_id, self.channel_id)
        signature = self.sign(other_id, PRICE, 1, contract_id=OTHER_CONTRACT)
        self.assertRefused(f"{other_id}:{PRICE}:1:{signature.hex()}", "unknown_channel")

    def test_exceeds_deposit(self):
        self.assertRefused(
            self.voucher(advance=BUDGET + 1, cumulative=BUDGET + 1), "exceeds_deposit"
        )

    def test_wrong_payee(self):
        other_payee = address_from_seed_v2(bytes.fromhex("88" * 32))
        channel_id = self.chain.open(
            payer=PAYER,
            signer=bytes(SESSION.verify_key),
            payee=other_payee,
            token=TOKEN,
            deposit=BUDGET,
            salt=b"\x02" * 32,
            ttl_secs=3_600,
        )
        signature = self.sign(channel_id, PRICE, 1)
        self.assertRefused(f"{channel_id}:{PRICE}:1:{signature.hex()}", "wrong_payee")

    def test_wrong_token(self):
        channel_id = self.chain.open(
            payer=PAYER,
            signer=bytes(SESSION.verify_key),
            payee=PAYEE,
            token=strkey_encode(2 << 3, b"\x99" * 32),
            deposit=BUDGET,
            salt=b"\x03" * 32,
            ttl_secs=3_600,
        )
        signature = self.sign(channel_id, PRICE, 1)
        self.assertRefused(f"{channel_id}:{PRICE}:1:{signature.hex()}", "wrong_token")

    def test_expired_channel(self):
        header = self.voucher()
        self.chain.channels[self.channel_id]["expires_at"] = int(self.now[0]) - 1
        self.assertRefused(header, "channel_expired")

    def test_closed_channel(self):
        self.paywall.authorize(self.voucher(), "/api/x")
        self.paywall.close_all()
        payload = self.voucher()
        with self.assertRaises(PaywallError):
            self.paywall.authorize(payload, "/api/x")

    def test_closing_channel_refuses_new_requests(self):
        self.paywall.authorize(self.voucher(), "/api/x")
        header = self.voucher()
        self.chain.close_start(
            self.channel_id, PRICE, 1, self.sign(self.channel_id, PRICE, 1)
        )
        self.assertRefused(header, "channel_closed")


class ConcurrencyTest(PaywallTestBase):
    def test_same_voucher_concurrently_is_accepted_once(self):
        header = self.voucher()
        workers = 8
        barrier = threading.Barrier(workers)
        receipts = []
        errors = []
        lock = threading.Lock()

        def call():
            barrier.wait()
            try:
                receipt = self.paywall.authorize(header, "/api/x")
                with lock:
                    receipts.append(receipt)
            except PaywallError as exc:
                with lock:
                    errors.append(exc.code)

        threads = [threading.Thread(target=call) for _ in range(workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(receipts), 1, "exactly one concurrent request is billable")
        self.assertEqual(len(errors), workers - 1)
        self.assertTrue(all(code == "stale_nonce" for code in errors))
        self.assertEqual(self.paywall.report()["requests"], 1)


class SettlementTest(PaywallTestBase):
    def test_settles_the_latest_voucher_only(self):
        for _ in range(3):
            self.paywall.authorize(self.voucher(), "/api/x")
        self.paywall.settle_due(force=True)

        self.assertEqual(len(self.chain.settle_calls), 1, "one settle for three requests")
        call = self.chain.settle_calls[0]
        self.assertEqual(call["cumulative"], PRICE * 3)
        self.assertEqual(call["paid"], PRICE * 3)

        # A second settle before any new traffic is a no-op.
        self.assertEqual(self.paywall.settle_due(force=True), [])

    def test_settles_periodically_as_requests_arrive(self):
        for i in range(1, 21):
            self.paywall.authorize(self.voucher(), "/api/x")
            if i % 10 == 0:
                self.paywall.settle_due()
        self.assertEqual(len(self.chain.settle_calls), 2)
        self.assertEqual(self.chain.settle_calls[-1]["cumulative"], PRICE * 20)

    def test_settles_before_the_channel_expires(self):
        for _ in range(3):
            self.paywall.authorize(self.voucher(), "/api/x")
        self.assertEqual(self.paywall.settle_due(), [], "nothing is due yet")
        # 30 s to expiry, inside the 120 s expiry margin.
        self.chain.channels[self.channel_id]["expires_at"] = int(self.now[0]) + 30
        settled = self.paywall.settle_due()
        self.assertEqual(len(settled), 1)
        self.assertEqual(settled[0].paid, PRICE * 3)

    def test_close_all_settles_and_refunds(self):
        for _ in range(4):
            self.paywall.authorize(self.voucher(), "/api/x")
        settlements = self.paywall.close_all()

        self.assertEqual(len(settlements), 1)
        self.assertEqual(settlements[0].paid, PRICE * 4)
        self.assertEqual(len(self.chain.close_calls), 1)
        self.assertEqual(self.chain.close_calls[0]["refunded"], BUDGET - PRICE * 4)
        self.assertEqual(self.chain.channels[self.channel_id]["status"], "Closed")

    def test_payer_close_start_is_answered_with_payee_close_during_the_window(self):
        """P0-2: a stale-voucher close_start cannot stop the payee from settling.

        The service accepted 10 requests but had only settled the first 5 when
        the payer tried to leave with the voucher from request 5.
        """
        for _ in range(5):
            self.paywall.authorize(self.voucher(), "/api/x")
        self.paywall.settle_due(force=True)  # settles #5 (10_000)
        self.assertEqual(self.chain.settle_calls[-1]["cumulative"], PRICE * 5)
        for _ in range(5):
            self.paywall.authorize(self.voucher(), "/api/x")

        # The payer starts a unilateral close with the stale voucher #5 (== spent).
        stale_cumulative = PRICE * 5
        self.chain.close_start(
            self.channel_id,
            stale_cumulative,
            5,
            self.sign(self.channel_id, stale_cumulative, 5),
        )
        self.assertEqual(self.chain.channels[self.channel_id]["status"], "Closing")
        self.assertEqual(self.chain.paid_to_payee, PRICE * 5, "the stale voucher pays nothing new")

        # The service notices Closing and uses the payee-authorised close with
        # its latest voucher (#10): delta paid to the payee + remainder refunded.
        settlements = self.paywall.settle_due(force=True)
        self.assertEqual(len(settlements), 1)
        self.assertEqual(settlements[0].paid, PRICE * 5)
        self.assertEqual(settlements[0].refunded, BUDGET - PRICE * 10)
        self.assertEqual(self.chain.channels[self.channel_id]["status"], "Closed")
        self.assertEqual(self.chain.paid_to_payee, PRICE * 10)
        self.assertEqual(self.chain.refunded_to_payer, BUDGET - PRICE * 10)
        self.assertTrue(self.paywall.report()["sessions"][0]["closed"])

        # After the finalisation the payee cannot be paid again.
        again = self.paywall.settle_due(force=True)
        self.assertEqual(again, [])

    def test_report_totals(self):
        for _ in range(5):
            self.paywall.authorize(self.voucher(), "/api/x")
        self.paywall.settle_due(force=True)
        report = self.paywall.report()
        self.assertEqual(report["requests"], 5)
        self.assertEqual(report["authorized"], PRICE * 5)
        self.assertEqual(report["settled"], PRICE * 5)
        self.assertEqual(report["sessions"][0]["outstanding"], 0)


class PersistenceTest(PaywallTestBase):
    def make_paywall(self, path):
        return Paywall(
            chain=self.chain,
            price=Price(token=TOKEN, amount=PRICE, min_deposit=PRICE * 10),
            payee=PAYEE,
            settle_every=10,
            settle_interval=10_000,
            channel_cache_ttl=self.channel_cache_ttl,
            clock=lambda: self.now[0],
            state_path=path,
        )

    def test_latest_voucher_survives_a_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sessions.db")
            first = self.make_paywall(path)
            headers = []
            for _ in range(5):
                headers.append(self.voucher())
                first.authorize(headers[-1], "/api/x")
            first.store.close()

            # "Restart": a brand-new Paywall reading the same SQLite file.
            second = self.make_paywall(path)
            self.addCleanup(second.store.close)
            report = second.report()
            self.assertEqual(report["requests"], 5)
            self.assertEqual(report["authorized"], PRICE * 5)
            self.assertEqual(report["settled"], 0)

            # The same voucher is still refused (no double counting) ...
            with self.assertRaises(PaywallError) as caught:
                second.authorize(headers[-1], "/api/x")
            self.assertEqual(caught.exception.code, "stale_nonce")

            # ... a newer voucher is accepted, and the restored latest voucher
            # can still be settled on-chain.
            second.authorize(self.voucher(), "/api/x")
            settled = second.settle_due(force=True)
            self.assertEqual(len(settled), 1)
            self.assertEqual(settled[0].cumulative, PRICE * 6)
            self.assertEqual(self.chain.settle_calls[-1]["paid"], PRICE * 6)

    def test_settled_state_survives_a_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sessions.db")
            first = self.make_paywall(path)
            for _ in range(3):
                first.authorize(self.voucher(), "/api/x")
            first.settle_due(force=True)
            first.store.close()

            second = self.make_paywall(path)
            self.addCleanup(second.store.close)
            report = second.report()
            self.assertEqual(report["settled"], PRICE * 3)
            self.assertEqual(report["sessions"][0]["outstanding"], 0)
            self.assertEqual(second.settle_due(force=True), [])


if __name__ == "__main__":
    unittest.main()
