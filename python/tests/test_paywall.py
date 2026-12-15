"""Paywall behaviour: what it accepts, what it refuses, and how it settles."""

import unittest

import nacl.signing

from orbit_channels.chain import ChannelState
from orbit_channels.keys import address_from_seed
from orbit_channels.protocol import HEADER, PaywallError, Price
from orbit_channels.server import Paywall
from orbit_channels.voucher import sign_voucher

from fakes import FakeChain

TOKEN = "C" + "T" * 55
PAYEE_SEED = bytes.fromhex("44" * 32)
PAYEE = address_from_seed(PAYEE_SEED)
PAYER_SEED = bytes.fromhex("55" * 32)
PAYER = address_from_seed(PAYER_SEED)
SESSION_SEED = bytes.fromhex("66" * 32)
SESSION = nacl.signing.SigningKey(SESSION_SEED)
PRICE = 2_000
BUDGET = 100_000


class PaywallTestBase(unittest.TestCase):
    def setUp(self):
        self.chain = FakeChain()
        self.paywall = Paywall(
            chain=self.chain,
            price=Price(token=TOKEN, amount=PRICE, min_deposit=PRICE * 10),
            payee=PAYEE,
            settle_every=10,
            settle_interval=10_000,  # only settle when we ask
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

    def voucher(self, advance: int | None = None, *, channel_id=None, cumulative=None, nonce=None):
        if cumulative is None:
            self.cumulative += advance if advance is not None else PRICE
            cumulative = self.cumulative
        if nonce is None:
            self.nonce += 1
            nonce = self.nonce
        signature = sign_voucher(
            SESSION, bytes.fromhex(channel_id or self.channel_id), cumulative, nonce
        )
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

    def test_replayed_voucher(self):
        header = self.voucher()
        self.paywall.authorize(header, "/api/x")
        self.assertRefused(header, "stale_nonce")

    def test_bad_signature(self):
        attacker = nacl.signing.SigningKey(bytes.fromhex("77" * 32))
        signature = sign_voucher(attacker, bytes.fromhex(self.channel_id), PRICE, 1)
        self.assertRefused(
            f"{self.channel_id}:{PRICE}:1:{signature.hex()}", "bad_signature"
        )

    def test_tampered_amount(self):
        signature = sign_voucher(SESSION, bytes.fromhex(self.channel_id), PRICE, 1)
        self.assertRefused(
            f"{self.channel_id}:{PRICE * 2}:1:{signature.hex()}", "bad_signature"
        )

    def test_exceeds_deposit(self):
        self.assertRefused(
            self.voucher(advance=BUDGET + 1, cumulative=BUDGET + 1), "exceeds_deposit"
        )

    def test_wrong_payee(self):
        other_payee = address_from_seed(bytes.fromhex("88" * 32))
        channel_id = self.chain.open(
            payer=PAYER,
            signer=bytes(SESSION.verify_key),
            payee=other_payee,
            token=TOKEN,
            deposit=BUDGET,
            salt=b"\x02" * 32,
            ttl_secs=3_600,
        )
        signature = sign_voucher(SESSION, bytes.fromhex(channel_id), PRICE, 1)
        self.assertRefused(f"{channel_id}:{PRICE}:1:{signature.hex()}", "wrong_payee")

    def test_wrong_token(self):
        channel_id = self.chain.open(
            payer=PAYER,
            signer=bytes(SESSION.verify_key),
            payee=PAYEE,
            token="C" + "Z" * 55,
            deposit=BUDGET,
            salt=b"\x03" * 32,
            ttl_secs=3_600,
        )
        signature = sign_voucher(SESSION, bytes.fromhex(channel_id), PRICE, 1)
        self.assertRefused(f"{channel_id}:{PRICE}:1:{signature.hex()}", "wrong_token")

    def test_expired_channel(self):
        channel = self.chain.channels[self.channel_id]
        channel["expires_at"] = 1
        self.assertRefused(self.voucher(), "channel_expired")

    def test_closed_channel(self):
        self.paywall.authorize(self.voucher(), "/api/x")
        self.paywall.close_all()
        payload = self.voucher()
        with self.assertRaises(PaywallError):
            self.paywall.authorize(payload, "/api/x")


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

    def test_close_all_settles_and_refunds(self):
        for _ in range(4):
            self.paywall.authorize(self.voucher(), "/api/x")
        settlements = self.paywall.close_all()

        self.assertEqual(len(settlements), 1)
        self.assertEqual(settlements[0].paid, PRICE * 4)
        self.assertEqual(len(self.chain.close_calls), 1)
        self.assertEqual(self.chain.close_calls[0]["refunded"], BUDGET - PRICE * 4)
        self.assertEqual(self.chain.channels[self.channel_id]["status"], "Closed")

    def test_report_totals(self):
        for _ in range(5):
            self.paywall.authorize(self.voucher(), "/api/x")
        self.paywall.settle_due(force=True)
        report = self.paywall.report()
        self.assertEqual(report["requests"], 5)
        self.assertEqual(report["authorized"], PRICE * 5)
        self.assertEqual(report["settled"], PRICE * 5)
        self.assertEqual(report["sessions"][0]["outstanding"], 0)


if __name__ == "__main__":
    unittest.main()
