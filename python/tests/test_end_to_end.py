"""End-to-end: a real HTTP 402 handshake over a loopback WSGI server."""

import json
import threading
import time
import unittest
from wsgiref.simple_server import WSGIRequestHandler, make_server

from orbit_channels import ChannelAgent, PaymentRequired, Paywall, Price, Settler
from orbit_channels.keys import address_from_seed
from orbit_channels.voucher import network_id_for, sign_voucher

from fakes import FakeChain

from orbit_channels.keys import strkey_encode

TOKEN = strkey_encode(2 << 3, b"\x77" * 32)
PAYEE = address_from_seed(bytes.fromhex("44" * 32))
PAYER = address_from_seed(bytes.fromhex("55" * 32))
SESSION_SEED = bytes.fromhex("66" * 32)
PRICE = 2_000
BUDGET = PRICE * 50
CONTRACT = strkey_encode(2 << 3, b"\xaa" * 32)


def summarizer(environ, start_response):
    """The paid resource: a tiny 'summarise this text' endpoint."""
    length = int(environ.get("CONTENT_LENGTH") or 0)
    payload = json.loads(environ["wsgi.input"].read(length) or b"{}")
    text = payload.get("text", "")
    body = json.dumps(
        {
            "summary": text[:20].upper(),
            "channel": environ.get("orbit.channel_id"),
            "cumulative": environ.get("orbit.cumulative"),
        }
    ).encode()
    start_response(
        "200 OK", [("Content-Type", "application/json"), ("Content-Length", str(len(body)))]
    )
    return [body]


class QuietHandler(WSGIRequestHandler):
    def log_message(self, *args):  # keep test output clean
        pass


class EndToEndTest(unittest.TestCase):
    def setUp(self):
        self.chain = FakeChain(contract_id=CONTRACT)
        self.paywall = Paywall(
            chain=self.chain,
            price=Price(token=TOKEN, amount=PRICE, min_deposit=PRICE * 10),
            payee=PAYEE,
            settle_every=20,
            settle_interval=10_000,
            channel_cache_ttl=0.0,
        )
        self.server = make_server(
            "127.0.0.1", 0, self.paywall.wrap(summarizer), handler_class=QuietHandler
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/api/summarize"
        self.settler = None

    def tearDown(self):
        if self.settler is not None:
            self.settler.stop()
        self.server.shutdown()
        self.server.server_close()

    def start_settler(self, interval=0.05):
        """A cooperative payee: answers a close_start with a payee close."""
        self.settler = Settler(self.paywall, interval=interval).start()
        return self.settler

    def agent(self, budget=BUDGET):
        return ChannelAgent(
            chain_factory=lambda contract: self.chain,
            session_seed=SESSION_SEED,
            budget=budget,
            payer_address=PAYER,
        )

    def test_first_request_is_a_402_and_the_agent_opens_a_channel(self):
        agent = self.agent()
        agent.request(self.url, {"text": "hello world"})
        self.assertIsNotNone(agent.channel)
        channel = self.chain.get(agent.channel.channel_id)
        self.assertEqual(channel.payee, PAYEE)
        self.assertEqual(channel.deposit, BUDGET)
        self.assertEqual(channel.signer, bytes(agent.session.verify_key))
        self.assertEqual(channel.spent, 0, "opening does not spend anything")
        self.assertEqual(agent.channel.network, "testnet")

    def test_many_requests_cost_one_signed_digest_each(self):
        agent = self.agent()
        for i in range(30):
            body = agent.request(self.url, {"text": f"chunk {i}"})
            self.assertEqual(body["cumulative"], str(PRICE * (i + 1)))

        # Off-chain the agent has consumed 30 vouchers, but nothing is on-chain yet.
        self.assertEqual(agent.channel.nonce, 30)
        self.assertEqual(self.chain.get(agent.channel.channel_id).nonce, 0)
        report = self.paywall.report()
        self.assertEqual(report["requests"], 30)
        self.assertEqual(report["authorized"], PRICE * 30)

        # Settlement is batched: 30 requests -> a single on-chain transaction.
        self.paywall.settle_due(force=True)
        self.assertEqual(len(self.chain.settle_calls), 1)
        self.assertEqual(self.chain.settle_calls[0]["paid"], PRICE * 30)
        self.assertEqual(self.chain.get(agent.channel.channel_id).nonce, 30)

    def test_closing_returns_the_unspent_budget(self):
        self.start_settler()
        agent = self.agent()
        for i in range(10):
            agent.request(self.url, {"text": f"chunk {i}"})
        report = agent.close(wait_secs=5.0, poll_interval=0.05)

        self.assertFalse(report.pending)
        self.assertEqual(report.requests, 10)
        self.assertEqual(report.spent, PRICE * 10)
        self.assertEqual(report.refunded, BUDGET - PRICE * 10)
        self.assertEqual(report.utilisation, 0.2)
        self.assertEqual(self.chain.get(agent.channel.channel_id).status, "Closed")
        self.assertEqual(self.chain.paid_to_payee, PRICE * 10)
        self.assertEqual(self.chain.refunded_to_payer, BUDGET - PRICE * 10)

    def test_close_without_the_payee_stays_pending_until_the_window(self):
        # No settler: the payee is gone. The payer starts the close (the last
        # voucher is paid at once) and cannot get the remainder back until the
        # dispute window has elapsed.
        agent = self.agent()
        for i in range(3):
            agent.request(self.url, {"text": f"chunk {i}"})
        report = agent.close(wait_secs=0.0)
        self.assertTrue(report.pending)
        self.assertIsNone(report.refunded)
        self.assertIsNotNone(report.close_until)
        self.assertEqual(self.chain.get(agent.channel.channel_id).status, "Closing")
        self.assertEqual(self.chain.paid_to_payee, PRICE * 3)

        # Before the window: refund is refused.
        with self.assertRaises(Exception):
            agent.refund()

        # After the window: refund returns the remainder.
        self.chain.clock = lambda: report.close_until + 1
        self.chain.channels[agent.channel.channel_id]["expires_at"] = report.close_until + 1
        final = agent.refund()
        self.assertEqual(final.refunded, BUDGET - PRICE * 3)
        self.assertEqual(self.chain.channels[agent.channel.channel_id]["status"], "Refunded")

    def test_budget_is_a_hard_cap(self):
        self.start_settler()
        agent = self.agent(budget=PRICE * 10)
        for i in range(10):
            agent.request(self.url, {"text": f"chunk {i}"})
        with self.assertRaises(PaymentRequired):
            agent.request(self.url, {"text": "one too many"})
        # Ten requests are billable, the capped one is not, nothing is refunded.
        report = agent.close(wait_secs=5.0, poll_interval=0.05)
        self.assertEqual(report.spent, PRICE * 10)
        self.assertEqual(report.refunded, 0)

    def test_a_second_agent_cannot_use_the_first_agents_channel(self):
        first = self.agent()
        first.request(self.url, {"text": "mine"})

        thief = ChannelAgent(
            chain_factory=lambda contract: self.chain,
            session_seed=bytes.fromhex("99" * 32),
            budget=BUDGET,
            payer_address=PAYER,
        )
        thief.channel = first.channel  # steal the id, keep our own key
        with self.assertRaises(PaymentRequired):
            thief.request(self.url, {"text": "stolen"})

    def test_agent_can_close_after_the_service_settled_its_last_voucher(self):
        """The payee settling first must not lock the agent out of its refund."""
        self.start_settler()
        self.paywall.settle_every = 10
        self.paywall.settle_interval = 0
        agent = self.agent()
        for i in range(10):
            agent.request(self.url, {"text": f"chunk {i}"})
        settled = self.paywall.settle_due(force=True)
        self.assertEqual(len(settled), 1)

        report = agent.close(wait_secs=5.0, poll_interval=0.05)  # same voucher
        self.assertFalse(report.pending)
        self.assertEqual(report.spent, PRICE * 10)
        self.assertEqual(report.refunded, BUDGET - PRICE * 10)
        self.assertEqual(self.chain.get(agent.channel.channel_id).status, "Closed")

    def test_stale_voucher_close_start_is_neutralised_end_to_end(self):
        """P0-2: 200-style run; the payer closes with an old voucher; the payee
        still collects everything it was signed for."""
        self.paywall.settle_every = 100  # no automatic settle during the run
        agent = self.agent()
        for i in range(10):
            agent.request(self.url, {"text": f"chunk {i}"})
        self.paywall.settle_due(force=True)  # service settles only the 10th (20_000)
        for i in range(10, 30):
            agent.request(self.url, {"text": f"chunk {i}"})
        channel_id = agent.channel.channel_id
        self.assertEqual(self.chain.paid_to_payee, PRICE * 10)

        # Payer attacks: close_start with the stale voucher from request #10
        # (the one the service already settled — pays nothing new).
        stale = sign_voucher(
            agent.session,
            bytes.fromhex(channel_id),
            PRICE * 10,
            10,
            contract_id=CONTRACT,
            network_id=network_id_for("testnet"),
        )
        self.chain.close_start(channel_id, PRICE * 10, 10, stale)
        self.assertEqual(self.chain.paid_to_payee, PRICE * 10, "stale voucher pays nothing new")

        # The payee answers within the window with a payee-authorised close:
        # the 20 outstanding requests are paid and the rest goes back to the payer.
        settlements = self.paywall.settle_due(force=True)
        self.assertEqual(len(settlements), 1)
        self.assertEqual(settlements[0].paid, PRICE * 20)
        self.assertEqual(settlements[0].refunded, BUDGET - PRICE * 30)
        self.assertEqual(self.chain.paid_to_payee, PRICE * 30)
        self.assertEqual(self.chain.refunded_to_payer, BUDGET - PRICE * 30)
        self.assertEqual(self.chain.get(channel_id).status, "Closed")

    def test_racing_settle_that_loses_to_close_start_still_closes_cooperatively(self):
        """A settle decided on a cached Open state can be refused because the
        payer's close_start landed first and already paid that voucher. The
        channel is `Closing`, not `Closed`: the service must not give up on
        the session — it still answers with a payee-authorised close() (next
        round), which refunds the remainder to the payer."""
        self.paywall.channel_cache_ttl = 60.0  # keep the Open state cached
        self.paywall.settle_every = 10
        self.paywall.settle_interval = 10_000.0
        agent = self.agent()
        for i in range(10):
            agent.request(self.url, {"text": f"chunk {i}"})
        channel_id = agent.channel.channel_id

        # The payer starts a close with the same voucher the service holds.
        last = sign_voucher(
            agent.session,
            bytes.fromhex(channel_id),
            PRICE * 10,
            10,
            contract_id=CONTRACT,
            network_id=network_id_for("testnet"),
        )
        self.chain.close_start(channel_id, PRICE * 10, 10, last)
        self.assertEqual(self.chain.get(channel_id).status, "Closing")

        # This round still believes the cached Open state and presents the
        # voucher; the contract refuses it (close_start just paid it).
        self.assertEqual(self.paywall.settle_due(), [])
        session = self.paywall.report()["sessions"][0]
        self.assertFalse(session["closed"], "Closing is not Closed")
        self.assertTrue(session["closing"])
        self.assertEqual(self.chain.get(channel_id).status, "Closing")

        # Next round: the payee answers with its own close(): nothing extra
        # is owed (close_start already paid the voucher) and the unspent
        # budget goes back to the payer.
        settlements = self.paywall.settle_due()
        self.assertEqual(len(settlements), 1)
        self.assertEqual(settlements[0].paid, 0)
        self.assertEqual(settlements[0].refunded, BUDGET - PRICE * 10)
        self.assertEqual(self.chain.get(channel_id).status, "Closed")
        self.assertEqual(self.chain.paid_to_payee, PRICE * 10)
        self.assertEqual(self.chain.refunded_to_payer, BUDGET - PRICE * 10)
        session = self.paywall.report()["sessions"][0]
        self.assertTrue(session["closed"])
        self.assertFalse(session["closing"])

    def test_report_endpoint_lists_settlements(self):
        agent = self.agent()
        for i in range(5):
            agent.request(self.url, {"text": f"chunk {i}"})
        self.paywall.settle_due(force=True)
        report = self.paywall.report()
        self.assertEqual(len(report["settlements"]), 1)
        self.assertEqual(report["settlements"][0]["cumulative"], PRICE * 5)


if __name__ == "__main__":
    unittest.main()
