"""A paid API, in the shape of the services agents actually call.

    POST /api/summarize   paid (Orbit channel)
    GET  /orbit/report    free: what this service has earned and settled
    GET  /healthz         free

Run it with::

    python demo/service.py --deployment deployments/testnet.json --port 8402
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import threading
import time
from pathlib import Path
from wsgiref.simple_server import WSGIRequestHandler, make_server

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))

from orbit_channels import Chain, Paywall, Price  # noqa: E402
from orbit_channels.server import Settler  # noqa: E402

STOPWORDS = {
    "the", "a", "an", "and", "or", "but", "if", "then", "than", "that", "this",
    "these", "those", "is", "are", "was", "were", "be", "been", "being", "to",
    "of", "in", "on", "at", "for", "with", "by", "from", "as", "it", "its",
    "we", "you", "they", "he", "she", "i", "not", "no", "so", "do", "does",
}


def summarize(text: str) -> dict:
    """A deterministic stand-in for an LLM call: keywords + a one-line summary."""
    words = re.findall(r"[A-Za-z0-9']+", text)
    if not words:
        return {"summary": "", "keywords": [], "words": 0}
    keywords = []
    for word in words:
        lower = word.lower()
        if len(lower) > 3 and lower not in STOPWORDS and lower not in keywords:
            keywords.append(lower)
    first_sentence = re.split(r"(?<=[.!?])\s+", text.strip())[0]
    return {
        "summary": first_sentence[:160],
        "keywords": keywords[:5],
        "words": len(words),
    }


def json_response(start_response, payload, status="200 OK", extra_headers=None):
    body = json.dumps(payload).encode()
    headers = [
        ("Content-Type", "application/json"),
        ("Content-Length", str(len(body))),
    ] + list(extra_headers or [])
    start_response(status, headers)
    return [body]


def build_app(paywall: Paywall, started_at: float):
    def paid_resource(environ, start_response):
        length = int(environ.get("CONTENT_LENGTH") or 0)
        try:
            payload = json.loads(environ["wsgi.input"].read(length) or b"{}")
        except json.JSONDecodeError:
            return json_response(start_response, {"error": "bad_json"}, "400 Bad Request")

        result = summarize(str(payload.get("text", "")))
        result["billed"] = {
            "channel": environ.get("orbit.channel_id"),
            "cumulative": environ.get("orbit.cumulative"),
        }
        return json_response(start_response, result)

    def report(environ, start_response):
        data = paywall.report()
        data["uptime_secs"] = round(time.time() - started_at, 1)
        return json_response(start_response, data)

    gate = paywall.wrap(paid_resource)

    def app(environ, start_response):
        path = environ.get("PATH_INFO", "/")
        if environ.get("REQUEST_METHOD") == "GET" and path in ("/orbit/report", "/healthz"):
            return report(environ, start_response)
        if path != "/api/summarize":
            return json_response(start_response, {"error": "not_found"}, "404 Not Found")
        return gate(environ, start_response)

    return app


class QuietHandler(WSGIRequestHandler):
    def log_message(self, *args):  # keep the demo output readable
        pass


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deployment", default="deployments/testnet.json")
    parser.add_argument("--port", type=int, default=8402)
    parser.add_argument("--price", type=int, default=10_000, help="price per request, base units")
    parser.add_argument("--settle-every", type=int, default=50)
    parser.add_argument("--settle-interval", type=float, default=30.0)
    parser.add_argument("--settler-interval", type=float, default=1.0, help="how often the background settler wakes up")
    parser.add_argument("--state", default="evidence/sessions.db",
                        help="SQLite file that keeps the latest voucher across restarts")
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()

    deployment = json.loads(Path(args.deployment).read_text())
    Path(args.state).parent.mkdir(parents=True, exist_ok=True)
    chain = Chain(
        deployment["contract"],
        network=deployment["network"],
        source="payee",
    )
    paywall = Paywall(
        chain=chain,
        price=Price(
            token=deployment["token"],
            amount=args.price,
            min_deposit=args.price * 10,
            ttl_secs=86_400,
        ),
        payee=deployment["payee"],
        network=deployment["network"],
        settle_every=args.settle_every,
        settle_interval=args.settle_interval,
        state_path=args.state,
    )
    settler = Settler(paywall, interval=args.settler_interval).start()

    server = make_server(args.host, args.port, build_app(paywall, time.time()), handler_class=QuietHandler)
    url = f"http://{args.host}:{args.port}"
    print(json.dumps({
        "service": "orbit-demo",
        "url": url,
        "paid": f"POST {url}/api/summarize",
        "report": f"GET {url}/orbit/report",
        "contract": deployment["contract"],
        "token": deployment["token"],
        "payee": deployment["payee"],
        "price_per_request": args.price,
    }), flush=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        settler.stop()
        print("closing channels…", flush=True)
        for settlement in paywall.close_all():
            print(f"  settled {settlement.paid} on {settlement.channel_id[:12]}…", flush=True)
        server.server_close()


if __name__ == "__main__":
    main()
