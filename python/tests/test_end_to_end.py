"""End-to-end: a real HTTP 402 handshake over a loopback WSGI server."""

import json
import threading
import unittest
from wsgiref.simple_server import WSGIRequestHandler, make_server

from orbit_channels import ChannelAgent, PaymentRequired, Paywall, Price
from orbit_channels.keys import address_from_seed

from fakes import FakeChain

TOKEN = "C" + "T" * 55
PAYEE = address_from_seed(bytes.fromhex("44" * 32))
PAYER = address_from_seed(bytes.fromhex("55" * 32))
SESSION_SEED = bytes.fromhex("66" * 32)
PRICE = 2_000
BUDGET = PRICE * 50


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
        self.chain = FakeChain()
        self.paywall = Paywall(
            chain=self.chain,
            price=Price(token=TOKEN, amount=PRICE, min_deposit=PRICE * 10),
            payee=PAYEE,
            settle_every=20,
            settle_interval=10_000,
        )
        self.server = make_server(
            "127.0.0.1", 0, self.paywall.wrap(summarizer), handler_class=QuietHandler
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/api/summarize"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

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
        agent = self.agent()
        for i in range(10):
            agent.request(self.url, {"text": f"chunk {i}"})
        report = agent.close()

        self.assertEqual(report.requests, 10)
        self.assertEqual(report.spent, PRICE * 10)
        self.assertEqual(report.refunded, BUDGET - PRICE * 10)
        self.assertEqual(report.utilisation, 0.2)
        self.assertEqual(self.chain.get(agent.channel.channel_id).status, "Closed")

    def test_budget_is_a_hard_cap(self):
        agent = self.agent(budget=PRICE * 10)
        for i in range(10):
            agent.request(self.url, {"text": f"chunk {i}"})
        with self.assertRaises(PaymentRequired):
            agent.request(self.url, {"text": "one too many"})
        # Ten requests are billable, the capped one is not, nothing is refunded.
        report = agent.close()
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
        self.paywall.settle_every = 10
        self.paywall.settle_interval = 0
        agent = self.agent()
        for i in range(10):
            agent.request(self.url, {"text": f"chunk {i}"})
        settled = self.paywall.settle_due(force=True)
        self.assertEqual(len(settled), 1)

        report = agent.close()  # same voucher the service just settled
        self.assertEqual(report.spent, PRICE * 10)
        self.assertEqual(report.refunded, BUDGET - PRICE * 10)
        self.assertEqual(self.chain.get(agent.channel.channel_id).status, "Closed")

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
