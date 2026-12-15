# Orbit Channels

**Per-request payments are the wrong shape for agents. Orbit Channels turns
thousands of them into two transactions on Stellar.**

An AI agent that buys an API call needs to pay ~$0.0001 per request. Doing that
on-chain per request means an agent that makes 10,000 calls a day signs and
broadcasts 10,000 Soroban transactions, waits for finality between each one, and
burns budget on fees that dwarf the thing it is buying. Orbit Channels replaces
that with a **payment channel**:

| | naive per-request payment (x402-style) | Orbit Channels |
|---|---|---|
| on-chain transactions for 200 calls | 200 | **3** (open, 1 batched settle, close) |
| latency added to a request | one ledger close (~5 s) | **1.5 ms** (measured, p50) |
| voucher cost | full Soroban resource fee | one ed25519 signature |
| agent overspend risk | none (pays first) | **hard cap**: the deposit |
| unspent budget | n/a | **refunded on close** (8.0 of 10.0 tUSDC in the demo) |
| service risk | must be online to be paid | holds a **signed voucher**, can settle later |

Measured on Stellar testnet with the code in this repository
(`evidence/testnet-demo.log`): 200 paid requests, 2 transactions from the agent,
1 batched settlement from the service, 1.5–2.5 ms per request, and the agent got
80% of its budget back when it closed the channel.

---

## How it works

```
        agent (payer)                                        service (payee)
   ┌──────────────────────┐                            ┌──────────────────────┐
   │ wallet key (stellar) │  open(deposit) ──┐         │                      │
   │ session key (ed25519)│                  │         │ 402 + challenge      │
   └──────────┬───────────┘                  ▼         └──────────┬───────────┘
              │                    ┌──────────────────┐           │
              │                    │  OrbitChannel    │           │
              │                    │  contract        │           │
              │                    │  deposit: 10.0   │           │
              │                    │  spent:   2.0    │           │
              │                    └──────────────────┘           │
              │                              ▲                    │
              │  ① X-Orbit-Voucher: id:cumulative:nonce:signature  │
              ├──────────────────────────────────────────────────▶ │ verify
              │            (per request, off-chain, ~1 ms)         │ offline
              │                                                    │
              │                    ② settle(voucher) ──────────────┤ every N
              │                              ▲                     │ requests
              │  ③ close(final voucher) ─────┘                     │
              └───────────── refund = deposit − spent ─────────────┘
```

1. The service answers an unpaid request with **402** and a challenge describing
   the contract, token, payee, price and minimum deposit.
2. The agent opens **one** channel, locking a budget in the contract.
3. Every request carries `X-Orbit-Voucher`, a voucher signed by the agent's
   **session key**: `sha256(channel_id ‖ cumulative_i128_be ‖ nonce_u64_be)`.
   The service verifies it locally — no network, no fee.
4. The service settles a voucher on-chain in batches (or as often as it likes).
5. When the agent is done it submits its last voucher and **takes back whatever
   it did not spend**. If the agent vanishes instead, the service still holds a
   valid voucher; if the *service* vanishes, the agent recovers the deposit after
   `expires_at`.

### Why this is safe in both directions

* The payee can never be paid more than the agent signed for — the contract
  verifies the ed25519 signature itself (`Env::crypto().ed25519_verify`).
* The agent can never claw back money it already signed for — a voucher only
  moves `cumulative` forward, and settlement pays the delta.
* Nobody can replay a voucher: nonces must increase and the cumulative amount
  must strictly advance, so re-submitting an old voucher is rejected, not paid
  twice.
* The agent's wallet key never leaves the wallet. The channel is signed by a
  **session key** so a compromised agent process can only spend the deposit of
  the channel it holds — not the account.

Full specification: [`docs/PROTOCOL.md`](docs/PROTOCOL.md).
Threat model: [`docs/SECURITY.md`](docs/SECURITY.md).

---

## Live on testnet

| what | value |
|---|---|
| contract | [`CBJISZASN3XONSGC26NKW7AECEWFKEKLK3TCJXYFGU4XEBG5WTGZ32KO`](https://stellar.expert/explorer/testnet/contract/CBJISZASN3XONSGC26NKW7AECEWFKEKLK3TCJXYFGU4XEBG5WTGZ32KO) |
| wasm | 12,404 bytes, `sha256:aa41d375ce53ed62718968e9e438536be64453d012ea72187346d55634bfbdcf` |
| demo token | `CDYFECGOJ6WSWOMMZN47URHW4TCTIXBRPWFK65IUX5VAVHLETKPGRZVI` (`TUSDC`, 7 decimals) |
| service account | `GDDH42SHMTZZKQ77FQIZ4PRQJU6AZ2NFHKJ2EALOED63RI2UZVX33HQR` |
| agent account | `GBESR3LGAAAGMP4T3KMTOLLEJILA4WVNIYGZN6Y3TVIGVIXJOFLPTMTU` |

Evidence from the run in `evidence/testnet-demo.log`:

* channel `93bdfe1e5d541aababd8974d13506e4dc7c3e796f6277fb14f97b201ef146b5e`
  — 200 requests, `spent=2,000,000`, `nonce=200`, `status=Closed`
* one batched settlement of 1,100,000 base units:
  [`8ec0655b…451a7e`](https://stellar.expert/explorer/testnet/tx/8ec0655bc90a939d58a8541fc7382e67e5d40c3db7f36595b33efe5f02451a7e)
* agent open/close transactions:
  [`efc02aaa…22fe58`](https://stellar.expert/explorer/testnet/tx/efc02aaa367fcb90e131116c4163dacd986dbe5ccacd8969f245b3ea5622fe58),
  [`012bcd72…3371cab`](https://stellar.expert/explorer/testnet/tx/012bcd72a2119566999d93a454ecb1acfe6e76893018b6a2b4ba4223f3371cab)

---

## Quickstart

Requirements: Rust 1.84+ (`wasm32v1-none` target), the
[`stellar` CLI](https://github.com/stellar/stellar-cli) v25.2+ (built against
v30.0.1), Python 3.10+ and `pynacl`.

```bash
git clone <this repo> && cd orbit-channels

# 1. unit tests, no network needed
cargo test                                   # 14 contract tests
cd python && PYTHONPATH=. python3 -m unittest discover -s tests   # 36 client tests

# 2. deploy to testnet (creates 4 identities, the contract and a TUSDC token)
cd .. && bash scripts/setup_testnet.sh

# 3. buy 200 API calls with an agent and watch it settle + refund
bash scripts/demo.sh                         # writes evidence/demo-<timestamp>.log
```

The demo starts `demo/service.py` (a paid summariser API), runs `demo/agent.py`
against it, and prints the service's settlement report plus the final on-chain
channel state.

### Using it in your own code

Service:

```python
from orbit_channels import Chain, Paywall, Price

chain = Chain(CONTRACT_ID, network="testnet", source="payee")
paywall = Paywall(chain=chain, price=Price(token=TOKEN, amount=10_000), payee=PAYEE_ADDRESS)
app = paywall.wrap(my_wsgi_app)          # any WSGI app is now metered
```

Agent:

```python
from orbit_channels import Chain, ChannelAgent

agent = ChannelAgent(
    chain_factory=lambda contract: Chain(contract, network="testnet", source="agent"),
    session_seed=os.urandom(32),        # session key, not the wallet key
    budget=10_000_000,                  # hard cap, in token base units
    payer_address="GBESR…",             # the wallet that funds the channel
)
agent.request("http://service/api/summarize", {"text": "…"})   # handles 402 for you
report = agent.close()                  # settles, then refunds the rest
print(report.spent, report.refunded)
```

Any HTTP client works — the protocol is one request header. See
`docs/PROTOCOL.md` for the wire format if you want to implement it in another
language.

---

## Layout

```
contracts/orbit-channel/   Soroban contract (Rust) + 14 tests
python/orbit_channels/     client SDK: vouchers, paywall, agent, chain wrapper
python/tests/              36 unit + end-to-end tests (in-memory contract fake)
demo/                      paid summariser service + budget-bounded agent
scripts/setup_testnet.sh   identities, contract, TUSDC, trustlines, mint
scripts/demo.sh            one-command live demo
docs/                      protocol, architecture, security model
evidence/                  real testnet run output and transaction ids
```

## What is in the 2026 mix

* **Agent payments.** Orbit Channels is the settlement layer x402 leaves open:
  x402 says "pay this to continue", Orbit says "here is a budget, meter it".
* **Smart-account delegation.** The per-channel *session key* is the same idea as
  a delegated signer with a hard, on-chain spending limit — the deposit.
* **Stablecoin rails.** Channels are denominated in any Stellar Asset Contract,
  so USDC/EURC payroll for machines works the same as the TUSDC demo.
* **No new trust.** No custodian, no relayer, no oracle: the contract, the agent
  key and arithmetic.

## Roadmap

* multi-service channels (one deposit, many payees, one withdrawal) — a channel
  per `(contract, payee, token)` is already possible; batching them per agent is
  the next step;
* an `soroban-auth`-based variant so a smart account can authorise a session key
  with `require_auth_for_args` instead of an ed25519 check;
* a receipts indexer (the contract already emits `orbit/opened`, `orbit/settled`,
  `orbit/topped_up`, `orbit/closed` events) so a dashboard can show spend per
  agent without touching the RPC per request;
* a TypeScript agent client and an MCP tool wrapper.

## License

MIT — see [`LICENSE`](LICENSE).
