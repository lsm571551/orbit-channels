# Orbit Channels

**Per-request payments are the wrong shape for agents. Orbit Channels turns thousands of them into 3 transactions on Stellar.**

An AI agent that buys an API call needs to pay ~$0.0001 per request. Doing that
on-chain per request means an agent that makes 10,000 calls a day signs and
broadcasts 10,000 Soroban transactions, waits for finality between each one, and
burns budget on fees that dwarf the thing it is buying. Orbit Channels replaces
that with a **payment channel**:

| | naive per-request payment (x402-style: one tx per request — *design comparison, not a measured run*) | Orbit Channels (measured, testnet demo) |
|---|---|---|
| on-chain transactions for 200 calls | 200 (by design) | **3** (open, 1 batched settle, close) |
| latency added to a request | one ledger close (~5 s) | **1.63 ms** (measured, p50) |
| voucher cost | full Soroban resource fee | one ed25519 signature |
| agent overspend risk | none (pays first) | **hard cap**: the deposit |
| unspent budget | n/a | **refunded on close** — 8,000,000 of 10,000,000 base units = **0.8 of 1.0 tUSDC** (80%) |
| service risk | must be online to be paid | holds a **signed voucher**, can settle later |

Measured on Stellar testnet with the code in this repository
(`evidence/testnet-demo.log`): 200 paid requests, **3 transactions** (open, 1
batched settlement, close), 1.63 ms p50 / 2.60 ms p95 per request. TUSDC has
**7 decimals** on-chain (`decimals() = 7`): the deposit was **10,000,000 base
units = 1.0 tUSDC**, 200 calls at 10,000 base units each (0.001 tUSDC) spent
**2,000,000 = 0.2 tUSDC**, and the agent got **8,000,000 = 0.8 tUSDC (80%)** back
when it closed the channel.

> ## Known issues in this live v1 deployment
>
> The testnet contract `CCKY55V4…6ATJ` below was deployed from commit `ce5cf35`
> and speaks **protocol v1**. A review on 2026-12-28 found two P0 issues in
> this v1 code, both fixed on branch **`feat/p0-hardening`** (PR) but **not yet
> redeployed** (the deployer identity is not on the machine that prepared the
> branch):
>
> * **P0-2 stale-voucher unilateral close.** v1's `close` is callable by the
>   payer and accepts a voucher that has already been settled, so after 40 of
>   200 calls were settled the payer could close with voucher #40 and leave the
>   service 400,000 (0.04 tUSDC) instead of 2,000,000 (0.2 tUSDC).
> * **P0-3 no domain separation.** `channel_id` and the voucher digest contain
>   no version tag, network id or contract address, so the same inputs on
>   another deployment / network yield the same channel id and signatures.
>
> The v2 branch replaces payer-callable `close` with payee-authorised `close`
> plus a payer-only `close_start` → 3,600 s dispute window → `refund`, and
> hashes version tag + network id + contract address into both. **Do not put
> real funds on the v1 deployment.**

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
              │                    │  deposit: 1.0    │           │
              │                    │  spent:   0.2    │           │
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
* The agent can never claw back money it already signed for **through
  `settle`** — a voucher only moves `cumulative` forward, and settlement pays
  the delta. (v1's `close` is the exception that P0-2 fixes in the v2 branch:
  without a payee authorisation a payer could close on a stale voucher.)
* Nobody can replay a voucher: nonces must increase and the cumulative amount
  must strictly advance, so re-submitting an old voucher is rejected, not paid
  twice.
* **Keys (honest boundary).** The voucher signer is a per-channel ed25519
  *session key*; on-chain it can only authorise vouchers up to the channel's
  deposit, paid to the channel's fixed payee — it cannot move funds anywhere
  else. But the demo agent process **also** drives the `stellar` CLI identity
  `agent` to call `open`/`close`; whoever compromises that process can use that
  wallet identity for anything that account holds. "A compromised agent loses
  only the deposit" holds only if the channel lifecycle calls are isolated
  behind a smart-account signer with a spending policy (roadmap), not for the
  demo's CLI-identity setup.

Full specification: [`docs/PROTOCOL.md`](docs/PROTOCOL.md).
Threat model: [`docs/SECURITY.md`](docs/SECURITY.md).

### "x402-style" — HTTP 402 flow only, not wire compatible

Orbit borrows the 402 handshake *shape* (answer 402 with what to pay, retry
with proof of payment). It is **not** wire-compatible with Coinbase's x402
(`X-PAYMENT` / x402 `accepts` scheme) and **not** compatible with Stellar MPP's
402 (`@stellar/mpp`, `WWW-Authenticate: Payment …`): the header here is
`X-Orbit-Voucher` and the scheme is `orbit-channel`.

Stellar already has `stellar-experimental/one-way-channel` (an unaudited
unidirectional payment channel) and the MPP "channel" session intent built on
it, with the same core ideas (cumulative ed25519 commitments, a commitment key
separate from the wallet, `close_start` → refund waiting period → `refund`).
Orbit is not the first payment channel on Stellar; the v2 branch aligns its
close flow and domain separation with that design and differs mainly in the
verification path (local ed25519 verify over a cached channel record — zero RPC
calls per request — versus MPP's documented contract simulation per request;
the current MPP SDK caches the commitment key but by default still reads channel
state on-chain per voucher). See `docs/PROTOCOL.md` §6 for the comparison.

---

## Live on testnet (v1 deployment, commit `ce5cf35`)

| what | value |
|---|---|
| contract | [`CCKY55V4QWAQWC4HPXQ77VEJGMQRUWCRNV72AGUIULL27ZRIU6J26ATJ`](https://stellar.expert/explorer/testnet/contract/CCKY55V4QWAQWC4HPXQ77VEJGMQRUWCRNV72AGUIULL27ZRIU6J26ATJ) (protocol v1) |
| wasm | 12,766 bytes, `sha256:2cbc0eab2a8fc3c38b475544a652bcfdbf76a8a4f6ca050d66432e33ef240f41` |
| demo token | `CDYFECGOJ6WSWOMMZN47URHW4TCTIXBRPWFK65IUX5VAVHLETKPGRZVI` (`TUSDC`, **7 decimals**, verified on-chain) |
| service account | `GDDH42SHMTZZKQ77FQIZ4PRQJU6AZ2NFHKJ2EALOED63RI2UZVX33HQR` |
| agent account | `GBESR3LGAAAGMP4T3KMTOLLEJILA4WVNIYGZN6Y3TVIGVIXJOFLPTMTU` |

Evidence from the run in `evidence/testnet-demo.log`, re-checked live by
`make verify`:

* channel `01ec587bdcd2bc150b77d45fa5054a574569638e85793b18abd1419772c08dc8`
  — 200 requests, deposit `10,000,000` (1.0 tUSDC), `spent=2,000,000` (0.2
  tUSDC), refunded `8,000,000` (0.8 tUSDC), `nonce=200`, `status=Closed`
* **3 transactions**:
  * open — [`c63670ec…0c5301`](https://stellar.expert/explorer/testnet/tx/c63670eccb9199c6fe4a92ad0be335d9e7fb6c0ac0d06502a946bd9f5f0c5301)
  * one batched settlement of 400,000 base units (0.04 tUSDC, calls 1–40) —
    [`c336f8ec…a7b617`](https://stellar.expert/explorer/testnet/tx/c336f8ecd93af30d40728b231f97a1030ff4586c73563363d76a2bed90a7b617)
  * close — [`be46c36d…b11372`](https://stellar.expert/explorer/testnet/tx/be46c36df31b1a9bfdf765bf77f54388033d9a048812b1b82f27bf786fb11372)

---

## Verify it yourself

Requirements: Rust 1.84+ (`wasm32v1-none` target), the
[`stellar` CLI](https://github.com/stellar/stellar-cli) v30.0.1, Python 3.10+
and `pynacl`. For `make verify` you only need the `stellar` CLI and Python —
**no secret keys**.

```bash
git clone https://github.com/lsm571551/orbit-channels && cd orbit-channels

# 1. unit tests, no network needed
cargo test                                   # 16 contract tests (v1 on main)
cd python && PYTHONPATH=. python3 -m unittest discover -s tests   # 37 client tests
cd ..

# 2. read-only check of the LIVE testnet deployment (no keys, --send=no)
make verify

# 3. deploy to testnet (creates 4 identities, the contract and a TUSDC token)
bash scripts/setup_testnet.sh
bash scripts/demo.sh                         # writes evidence/demo-<timestamp>.log
```

`make verify` (`scripts/verify.sh`) reads the live deployment without keys:
TUSDC name/symbol/decimals (7), the demo channel record (deposit, spent,
nonce, status), live token balances of payee / agent / contract, and the three
explorer links (open, settle, close).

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
    budget=10_000_000,                  # hard cap, in token base units (1.0 tUSDC at 7 decimals)
    payer_address="GBESR…",             # the wallet that funds the channel
)
agent.request("http://service/api/summarize", {"text": "…"})   # handles 402 for you
report = agent.close()                  # settles, then refunds the rest
print(report.spent, report.refunded)    # 2_000_000, 8_000_000
```

Any HTTP client works — the protocol is one request header. See
`docs/PROTOCOL.md` for the wire format if you want to implement it in another
language.

---

## Layout

```
contracts/orbit-channel/   Soroban contract (Rust) + 16 tests
python/orbit_channels/     client SDK: vouchers, paywall, agent, chain wrapper
python/tests/              37 unit + end-to-end tests (in-memory contract fake)
demo/                      paid summariser service + budget-bounded agent
scripts/verify.sh          make verify — read-only check of the live deployment (no keys)
scripts/setup_testnet.sh   identities, contract, TUSDC, trustlines, mint
scripts/demo.sh            one-command live demo
docs/                      protocol, architecture, security model
evidence/                  real testnet run output and transaction ids
```

## What is in the 2026 mix

* **Agent payments.** HTTP 402 + signed cumulative vouchers: a service answers
  "pay to continue" and the agent pays per request off-chain from one budget.
* **Smart-account delegation.** The per-channel *session key* is the same idea as
  a delegated signer with a hard, on-chain spending limit — the deposit.
* **Stablecoin rails.** Channels are denominated in any Stellar Asset Contract,
  so USDC/EURC payroll for machines works the same as the TUSDC demo.
* **No new trust.** No custodian, no relayer, no oracle: the contract, the agent
  key and arithmetic.

## Roadmap

* **`feat/p0-hardening` (PR):** protocol v2 — payee-authorised `close`,
  `close_start` → dispute window → `refund`, domain-separated ids/digests,
  SQLite voucher persistence, `make attack`, then a testnet redeploy;
* multi-service channels (one deposit, many payees, one withdrawal) — a channel
  per `(contract, payee, token)` is already possible; batching them per agent is
  the next step;
* an `soroban-auth`-based variant so a smart account can authorise a session key
  with `require_auth_for_args` instead of an ed25519 check (and isolate the
  agent's channel calls from its funding wallet);
* a receipts indexer (the contract already emits `orbit/opened`, `orbit/settled`,
  `orbit/topped_up`, `orbit/closed` events) so a dashboard can show spend per
  agent without touching the RPC per request;
* a TypeScript agent client and an MCP tool wrapper.

## License

MIT — see [`LICENSE`](LICENSE).
