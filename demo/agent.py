"""An agent that buys 200 summariser calls with a 1.0 tUSDC budget and gives the rest back.

    python demo/agent.py --deployment deployments/testnet.json --requests 200

Amounts (TUSDC has 7 decimals): budget 10,000,000 = 1.0 tUSDC, price 10,000 =
0.001 tUSDC per call, 200 calls = 2,000,000 = 0.2 tUSDC, refunded on close
8,000,000 = 0.8 tUSDC (80%).

The agent opens one channel (one on-chain transaction), signs a 32-byte digest
per request (no network round trip), and closes the channel at the end:
close_start pays the last voucher and opens the dispute window; the cooperative
payee answers with a payee-authorised close that refunds the remainder (one
more transaction). If the payee never answers, the agent can refund() after the
window.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))

from orbit_channels import Chain, ChannelAgent  # noqa: E402

CORPUS = [
    "Stellar added three cross-chain rails this year, so wrapped assets can now move to and from other chains without a bridge operator.",
    "Agent payments arrived with x402 and MPP, which lets a program pay for an API call without a human opening a wallet.",
    "Soroban's delegated authentication lets a smart account hand a session key limited authority for a limited time.",
    "Stablecoins on Stellar grew from a niche to the default settlement rail for remittances and payouts in a single year.",
    "Confidential tokens use zero-knowledge proofs to hide balances while keeping the ledger auditable for auditors.",
    "Smart account kits reduced the amount of glue code an application needs before it can sponsor a user's first transaction.",
    "Price oracles from Reflector, Pyth and Chainlink give Soroban contracts a shared view of real-world asset values.",
    "A payment channel turns thousands of tiny charges into three transactions: open, a batched settle, and close.",
]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deployment", default="deployments/testnet.json")
    parser.add_argument("--url", default="http://127.0.0.1:8402/api/summarize")
    parser.add_argument("--requests", type=int, default=200)
    parser.add_argument("--budget", type=int, default=10_000_000, help="channel deposit, base units")
    parser.add_argument("--payer", default="agent", help="stellar CLI identity that funds the channel")
    parser.add_argument("--delay-ms", type=float, default=0.0, help="simulated thinking time per call")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--close-wait", type=float, default=30.0,
                        help="seconds to wait for the payee's cooperative close after close_start")
    parser.add_argument("--summary-out", default="evidence/last-agent-run.json")
    args = parser.parse_args()

    deployment = json.loads(Path(args.deployment).read_text())
    network = deployment["network"]
    payer_address = Chain.identity_address(args.payer)

    chains: dict[str, Chain] = {}

    def chain_factory(contract_id: str) -> Chain:
        if contract_id not in chains:
            chains[contract_id] = Chain(contract_id, network=network, source=args.payer)
        return chains[contract_id]

    session_seed = os.urandom(32)
    agent = ChannelAgent(
        chain_factory=chain_factory,
        session_seed=session_seed,
        budget=args.budget,
        ttl_secs=3_600,
        payer_address=payer_address,
    )

    latencies: list[float] = []
    started = time.perf_counter()
    for i in range(args.requests):
        text = CORPUS[i % len(CORPUS)]
        if args.delay_ms:
            time.sleep(args.delay_ms / 1000)
        began = time.perf_counter()
        result = agent.request(args.url, {"text": text})
        latencies.append((time.perf_counter() - began) * 1000)
        if not args.quiet and (i + 1) % 50 == 0:
            print(
                f"  {i + 1:>4} calls  spent {agent.channel.cumulative:>10}  "
                f"last {latencies[-1]:.1f} ms",
                flush=True,
            )
        if not isinstance(result, dict) or "keywords" not in result:
            raise SystemExit(f"unexpected response: {result!r}")

    wall = time.perf_counter() - started
    report = agent.close(wait_secs=args.close_wait)

    summary = {
        "channel_id": report.channel_id,
        "requests": report.requests,
        "spent": report.spent,
        "refunded": report.refunded,
        "pending": report.pending,
        "close_until": report.close_until,
        "budget": report.budget,
        "utilisation": round(report.utilisation, 4),
        "wall_secs": round(wall, 2),
        "latency_ms_p50": round(statistics.median(latencies), 2),
        "latency_ms_p95": round(sorted(latencies)[int(len(latencies) * 0.95) - 1], 2),
        "transactions": [
            f"https://stellar.expert/explorer/{network}/tx/{tx}"
            for tx in chains[deployment["contract"]].tx_hashes
        ],
        "explorer": f"https://stellar.expert/explorer/{network}/contract/{deployment['contract']}",
    }
    print(json.dumps(summary, indent=2), flush=True)
    if args.summary_out:
        Path(args.summary_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.summary_out).write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main()
