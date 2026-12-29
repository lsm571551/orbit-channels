# Orbit Channels

**Per-request payments are the wrong shape for agents. Orbit Channels turns thousands of them into 3–5 transactions on Stellar — 5 in the measured 200-call run (open, 2 batched settles, close_start, cooperative close).**

An AI agent that buys an API call needs to pay ~$0.0001 per request. Doing that
on-chain per request means an agent that makes 10,000 calls a day signs and
broadcasts 10,000 Soroban transactions, waits for finality between each one, and
burns budget on fees that dwarf the thing it is buying. Orbit Channels replaces
that with a **payment channel**: the agent locks a budget once, signs a cheap
off-chain voucher per request, and the service settles the vouchers on-chain in
batches.

> ## Deployment status — read this first
>
> | | protocol | wasm | testnet |
> |---|---|---|---|
> | **Live deployment** (evidence, explorer links, `make verify`) | `orbit-channel/2` (branch `feat/p0-hardening`) | 15,713 B<br>`sha256:fdc95851…f70b3099` | `CCIVH45VNVD37NVLWNLKAIGOWWQDNSHEJHSZMLQR56UVO6DBGRHGKTIU` |
> | Previous v1 deployment — **superseded, do not use** | `orbit-channel/1` (commit `ce5cf35`) | 12,766 B<br>`sha256:2cbc0eab…240f41` | `CCKY55V4QWAQWC4HPXQ77VEJGMQRUWCRNV72AGUIULL27ZRIU6J26ATJ` |
>
> * **Redeployed 2026-12-28.** `FORCE_DEPLOY=1 bash scripts/setup_testnet.sh`
>   deployed the v2 wasm to the new contract id `CCIVH45V…GKTIU`;
>   `evidence/testnet-demo.log`, the explorer links below and `make verify` all
>   refer to that contract. The wasm fetched back from testnet matches the
>   local build byte-for-byte (`sha256:fdc95851…f70b3099`, 15,713 bytes).
> * The live deployment is **v2**: it fixes two P0 findings of the 2026-12-28
>   review (P0-2 stale-voucher unilateral close, P0-3 missing domain
>   separation — details in [`docs/SECURITY.md`](docs/SECURITY.md)), adds
>   SQLite voucher persistence, and is covered by the Rust/Python suites,
>   `make verify` and `make attack`.
> * The previous v1 contract `CCKY55V4…6ATJ` is **superseded and affected by
>   P0-2/P0-3 — do not use it**. Do not move real money to any version before
>   the external review listed under *Audit status* in
>   [`docs/SECURITY.md`](docs/SECURITY.md).
> * **Demo video (93 s, English, 720p):** [https://youtu.be/28MIei6no7U](https://youtu.be/28MIei6no7U) —
>   real `verify.sh` / `attack.sh` / test output, contract code and architecture.

| | naive per-request payment (x402-style: one transaction per request — *design comparison, not a measured run*) | Orbit Channels (measured, v2 testnet demo) |
|---|---|---|
| on-chain transactions for 200 calls | 200 (by design) | **5** (open, 2 batched settles, close_start, payee close) |
| latency added to a request | one ledger close (~5 s) | **0.87 ms** p50 / **1.14 ms** p95 |
| voucher cost | full Soroban resource fee | one ed25519 signature |
| agent overspend risk | none (pays first) | **hard cap**: the deposit |
| unspent budget | n/a | **refunded on close** — 8,000,000 of 10,000,000 base units = **0.8 of 1.0 tUSDC** (80%) |
| service risk | must be online to be paid | holds a **signed voucher**, can settle later (and during the dispute window) |

Measured on Stellar testnet with the code in this repository
(`evidence/testnet-demo.log`, re-checked by `make verify`): TUSDC has **7
decimals** on-chain (`decimals() = 7`), the channel deposit was **10,000,000
base units = 1.0 tUSDC**, 200 calls at 10,000 base units each (0.001 tUSDC)
spent **2,000,000 = 0.2 tUSDC**, and the agent got **8,000,000 = 0.8 tUSDC
(80%)** back when it closed the channel. The v2 run used 5 transactions: open,
two batched settles (calls 1–112 and 113–200), the payer's `close_start`, and
the payee's cooperative `close` that refunded the remainder. Without a batched
settle in between the same flow is 3 transactions: open → `close_start` →
`close`.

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
              │            (per request, off-chain, ~1.6 ms)       │ locally
              │                                                    │
              │                    ② settle(voucher) ──────────────┤ every N
              │                              ▲                     │ requests
              │  ③ close_start(last voucher) ┘                     │
              │     └─ dispute window (1 h) ─ payee close() ───────┤  ④ instant
              │        or refund() after the window                │     refund
              └───────────── refund = deposit − spent ─────────────┘
```

1. The service answers an unpaid request with **402** and a challenge describing
   the contract, token, payee, price and minimum deposit.
2. The agent opens **one** channel, locking a budget in the contract.
3. Every request carries `X-Orbit-Voucher`, a voucher signed by the agent's
   **session key** (protocol v2 digest):
   `sha256("orbit-channel:voucher:v2" ‖ network_id ‖ ScVal(contract address) ‖ channel_id ‖ cumulative_i128_be ‖ nonce_u64_be)`.
   The service verifies it locally — no network, no fee, no RPC call per request.
4. The service settles a voucher on-chain in batches (or as often as it likes).
5. When the agent is done it calls **`close_start`** with its last voucher: the
   voucher is paid out at once and a **dispute window** (3,600 s) opens. A
   cooperative payee answers with a payee-authorised **`close`** that refunds
   the remainder immediately; a silent payee costs the agent only the wait —
   `refund` returns `deposit − spent` after the window. If the payer vanishes
   instead, the service still holds a valid voucher and settles inside the
   window. If the service vanishes, the agent recovers the deposit after
   `expires_at`.

### Why this is safe in both directions

* **The payee can never be paid more than the agent signed for** — the contract
  verifies the ed25519 signature itself (`Env::crypto().ed25519_verify`).
* **The agent can never claw back money it already signed for** —
  * an instant `close` requires the **payee's authorisation**
    (`channel.payee.require_auth()`), so a payer cannot call it on its own;
  * a unilateral `close_start` (payer-only) pays the voucher it presents and
    opens a 3,600 s dispute window in which the payee can still `settle` a newer
    voucher or `close` with its latest one; `refund` is refused until the window
    has elapsed (`DisputeWindowActive`).
* **Nobody can replay a voucher** — nonces and the cumulative amount must
  advance, so re-submitting an old voucher is rejected, not paid twice.
* **Nothing transfers across contracts or networks** — the channel id and every
  voucher digest mix in a version tag, the network id
  (`sha256(passphrase)`) and this contract's address, so a signature or channel
  from another deployment / network fails (`bad_signature`,
  `unknown_channel`).
* **What the session key can and cannot do (honest version).** The voucher
  signer is a per-channel ed25519 *session key*: on-chain it can only authorise
  vouchers up to the channel's deposit, paid to the channel's fixed payee — it
  cannot move funds anywhere else. But the demo agent process **also** drives
  the `stellar` CLI identity `agent` to call `open` / `close_start`; whoever
  compromises that process can use that wallet identity for whatever that
  account is funded for. The "a compromised agent loses only the deposit" claim
  therefore holds only if the channel lifecycle calls are isolated behind a
  smart-account signer with a spending policy (roadmap item), not for the demo's
  CLI-identity setup.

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

## How this relates to x402 and Stellar MPP (honest comparison)

* **HTTP 402 flow, "x402-style" — not wire compatible.** Orbit borrows the 402
  handshake shape (answer 402 with what to pay, retry with proof of payment).
  It is **not** compatible with Coinbase's x402 wire format (`X-PAYMENT` /
  x402 `accepts` scheme) and **not** compatible with Stellar MPP's 402
  (`@stellar/mpp`, `WWW-Authenticate: Payment …`): Orbit's header is
  `X-Orbit-Voucher` and the challenge scheme is `orbit-channel`. A service that
  wants to accept x402 or MPP clients as well has to speak their formats too.
* **Overlap with Stellar's official channel work.** Stellar already has
  `stellar-experimental/one-way-channel` (an unaudited unidirectional payment
  channel contract) and the MPP "channel" session intent built on it. Orbit
  Channels is not the first payment channel on Stellar; what this repository
  adds is a small self-contained implementation, a local-verification paywall
  design, a measured testnet demo and an attack demo.

| | Stellar MPP channel intent (`@stellar/mpp` / `stellar-mpp-sdk`, spec in progress) | Orbit Channels v2 |
|---|---|---|
| contract | `stellar-experimental/one-way-channel` (deployed out-of-band) | `contracts/orbit-channel` (deployed out-of-band) |
| payment proof | cumulative ed25519 commitment, XDR `Commitment` with domain separator `chancmmt` + network id + contract address | cumulative ed25519 voucher, digest = version tag + network id + contract address + channel id + cumulative + nonce |
| per-request verification | MPP docs: server verifies via contract simulation (`prepare_commitment`); the current SDK caches the commitment key so the signature check is local, but with `checkOnChainState` (default on) still reads channel state on-chain per voucher | pure local ed25519 verify over `(channel_id → ChannelState)` cached for `channel_cache_ttl` (default 5 s; at most one read per channel per TTL, **0 RPC calls per request**) |
| payer exit | funder `close_start` → `refund_waiting_period` → `refund`; recipient settles/closes meanwhile | `close_start` → 3,600 s dispute window → `refund`; instant `close` requires payee auth |
| wire format | MPP 402 | custom `X-Orbit-Voucher` header |
| audited | repo states not audited | **unaudited** (hackathon code) |

---

## Live on testnet (protocol v2 deployment, 2026-12-28)

| what | value |
|---|---|
| contract | [`CCIVH45VNVD37NVLWNLKAIGOWWQDNSHEJHSZMLQR56UVO6DBGRHGKTIU`](https://stellar.expert/explorer/testnet/contract/CCIVH45VNVD37NVLWNLKAIGOWWQDNSHEJHSZMLQR56UVO6DBGRHGKTIU) (protocol v2) |
| wasm (deployed, v2) | 15,713 bytes, `sha256:fdc95851cdf713f6129cd95faee86ec55a725fc0be21d6a6af6919c6f70b3099` (fetched back from testnet; equals the local build) |
| demo token | `CDYFECGOJ6WSWOMMZN47URHW4TCTIXBRPWFK65IUX5VAVHLETKPGRZVI` (`TUSDC`, **7 decimals**, verified on-chain) |
| service account | `GDDH42SHMTZZKQ77FQIZ4PRQJU6AZ2NFHKJ2EALOED63RI2UZVX33HQR` |
| agent account | `GBESR3LGAAAGMP4T3KMTOLLEJILA4WVNIYGZN6Y3TVIGVIXJOFLPTMTU` |

Evidence from the run in `evidence/testnet-demo.log`, re-checked live by
`make verify`:

* channel `e0713d71d8366e3c6e5e09277bc082da2540237ad66a8a0d092f7279278f67cf`
  — 200 requests, deposit `10,000,000` (1.0 tUSDC), `spent=2,000,000` (0.2
  tUSDC), refunded `8,000,000` (0.8 tUSDC), `nonce=200`, `status=Closed`
* **5 transactions**:
  * open — [`798a9f8f…3c40b1`](https://stellar.expert/explorer/testnet/tx/798a9f8fb38f78f54532427db01167ce7768f912d4ddf6e959259f0db33c40b1)
  * batched settle of 1,120,000 base units (0.112 tUSDC, calls 1–112) — [`502dba44…320f94`](https://stellar.expert/explorer/testnet/tx/502dba44d99f8f28d61f04ff14bba59aa26fce02dae9f8d7d095543506320f94)
  * batched settle of 880,000 base units (0.088 tUSDC, calls 113–200; cumulative 2,000,000) — [`143d955b…2e0ca5`](https://stellar.expert/explorer/testnet/tx/143d955b5b1c1f41865671524d44dd8d494127d886c0c048980c724e9f2e0ca5)
  * `close_start` (payer, last voucher — already settled, pays 0; opens the 3,600 s dispute window) — [`0df57c3c…d91071`](https://stellar.expert/explorer/testnet/tx/0df57c3c826cfca8c23ee86a7ab0f4153882e639edf4e467d03e105651d91071)
  * cooperative `close` (payee, pays 0 extra and refunds 8,000,000 = 0.8 tUSDC to the agent) — [`df776ca8…024a85`](https://stellar.expert/explorer/testnet/tx/df776ca82c2e0374ac41f5f08269e1cf885cec21267a9edce75308d162024a85)

Previous v1 deployment (superseded, commit `ce5cf35`, 2026-12-15 run): contract
`CCKY55V4…6ATJ`, wasm 12,766 B `sha256:2cbc0eab…240f41`, channel
`01ec587b…c08dc8` — open, one batched settle (400,000, calls 1–40), close.

---

## Verify it yourself

Requirements: Rust 1.84+ (`wasm32v1-none` target), the
[`stellar` CLI](https://github.com/stellar/stellar-cli) v30.0.1, Python 3.10+
and `pynacl`. For `make verify` / `make attack` you only need the `stellar` CLI
and Python — **no secret keys**.

```bash
git clone https://github.com/lsm571551/orbit-channels && cd orbit-channels

# 1. unit tests, no network needed
cargo test                                   # 28 contract tests (v2)
cd python && PYTHONPATH=. python3 -m unittest discover -s tests   # 59 client tests
cd ..

# 2. read-only check of the LIVE testnet deployment (no keys, --send=no)
make verify                                  # decimals, channel record, balances, explorer links of the run

# 3. attack demo: local v2 simulation + live read-only state
make attack                                  # = bash scripts/attack.sh
```

`scripts/attack.sh` prints each attack with its verdict — locally against the
protocol-v2 contract rules (in-memory model, same rules as `cargo test`):

```
[1] Forged signature (attacker key, not the session key)   REJECTED (bad_signature)
[2] Replay of an accepted voucher                          REJECTED (stale_nonce)
[3] Voucher above the channel budget                       REJECTED (exceeds_deposit)
[4] Under-priced increment (price - 1)                     REJECTED (underpaid_voucher)
[5] Same voucher sent by 8 concurrent requests             1 accepted, 7 REJECTED (stale_nonce)
[6] Voucher signed for another contract deployment         REJECTED (unknown_channel)
[6b] Signature over another contract's digest              REJECTED (bad_signature)
[6c] Voucher signed for another network (public)           REJECTED (bad_signature)
[7] Stale-voucher unilateral close (P0-2)
    7a payer calls everyone's close() directly             REJECTED (payee_auth_required)
    7b close_start() with stale voucher #40                -> Closing, dispute window 3600 s
    7c refund() during the dispute window                  REJECTED (dispute_window_active)
    7d service payee close with voucher #200               paid 1,600,000 + refunded 8,000,000
    -> payee 2,000,000 (0.2 tUSDC), payer refunded 8,000,000 (0.8 tUSDC), contract 0
```

The second half of `scripts/attack.sh` calls `scripts/verify.sh` against the
live deployment and shows the real on-chain channel record, the real token
balances of payee / agent / contract and the explorer links of the recorded
run (in the v2 demo: open → 2 batched settles → `close_start` → cooperative
`close`).

Deploy to testnet from scratch (creates 4 identities, the contract and TUSDC):

```bash
bash scripts/setup_testnet.sh             # writes deployments/testnet.json
bash scripts/demo.sh                      # 200 calls, budget 1.0 tUSDC -> evidence/demo-<ts>.log
```

### Using it in your own code

Service (paywall — local verification, one-line wrap of any WSGI app):

```python
from orbit_channels import Chain, Paywall, Price

chain = Chain(CONTRACT_ID, network="testnet", source="payee")
paywall = Paywall(chain=chain, price=Price(token=TOKEN, amount=10_000), payee=PAYEE_ADDRESS,
                  network="testnet", state_path="evidence/sessions.db")
app = paywall.wrap(my_wsgi_app)          # any WSGI app is now metered; the latest voucher survives restarts
```

Agent:

```python
from orbit_channels import ChannelAgent

agent = ChannelAgent(
    chain_factory=lambda contract: Chain(contract, network="testnet", source="agent"),
    session_seed=os.urandom(32),        # session key, not the wallet key
    budget=10_000_000,                  # hard cap, in token base units (1.0 tUSDC at 7 decimals)
    payer_address="GBESR…",             # the wallet that funds the channel
)
agent.request("http://service/api/summarize", {"text": "…"})   # handles 402 for you
report = agent.close()                  # close_start -> payee close (fast) or refund after the window
print(report.spent, report.refunded)    # 2_000_000, 8_000_000
```

Any HTTP client works — the protocol is one request header. See
`docs/PROTOCOL.md` for the wire format and the exact digest layout if you want
to implement it in another language.

---

## Layout

```
contracts/orbit-channel/   Soroban contract (Rust) + 28 tests (protocol v2)
python/orbit_channels/     client SDK: vouchers, paywall, agent, SQLite session store, chain wrapper
python/tests/              59 unit + end-to-end tests (in-memory contract model)
demo/                      paid summariser service + budget-bounded agent
scripts/verify.sh          make verify — read-only check of the live testnet deployment (no keys)
scripts/attack.sh          make attack — attack demo (local v2 simulation + live read-only state)
scripts/setup_testnet.sh   identities, contract, TUSDC, trustlines, mint
scripts/demo.sh            one-command live demo
docs/                      protocol, architecture, security model
evidence/                  real testnet run output and transaction ids
```

## Hackathon scope (Stellar Hacks: Full Orbit, deadline 2026-12-30 05:00 KST)

Built during the hackathon:

* **Before this branch (v1, commit `ce5cf35`, 2026-12-15 evidence run):** the
  OrbitChannel contract, the Python SDK (vouchers, paywall, agent), the
  summariser demo, the testnet deployment `CCKY55V4…` and the test suites.
* **This branch `feat/p0-hardening` (2026-12-28):** P0-2 stale-voucher close fix
  (`close_start` / dispute window / payee-authorised `close` / `refund`),
  P0-3 domain-separated channel id and voucher digest, SQLite voucher
  persistence, stricter paywall checks (first voucher, concurrency), a
  little-endian strkey checksum fix in `keys.py`, `scripts/verify.sh`,
  `scripts/attack.sh`, the unit corrections in these docs and the new tests.
* **Redeploy (2026-12-28):** the v2 wasm was deployed to testnet
  (`CCIVH45V…GKTIU`, `deployments/testnet.json` refreshed), the 200-call demo
  was re-measured (`evidence/testnet-demo.log`: 5 tx, spent 0.2 tUSDC, refunded
  0.8 tUSDC) and `make verify` / `make attack` were checked against it. A
  paywall bug found during that run is fixed too: a `settle` that loses the
  race with the payer's `close_start` used to mark the session closed and
  strand the refund — the service now answers with its cooperative `close`
  (regression test added; Python suite 58 → 59 tests).
* **Final submission (2026-12-29):** the 93-second English demo video
  ([https://youtu.be/28MIei6no7U](https://youtu.be/28MIei6no7U)) was published on
  YouTube and DoraHacks Build #56019 was updated with the protocol v2 contract,
  the video link and the corrected measured numbers (200 calls, 1.0 → 0.2 tUSDC
  spent, 0.8 tUSDC refunded, p50 0.87 ms / p95 1.14 ms, 5 tx, 87 tests).
* **Testnet cleanup (2026-12-29):** the two channels left in `Closing` by the
  earlier race tests were refunded after their 3,600 s dispute windows
  (`refund()` returned 9,800,000 base units = 0.98 tUSDC and 800,000 base units
  = 0.08 tUSDC to the agent; tx `1ca92698…23967d` and `765bbf59…5df2eeba`).
  Both channels are now `status=Refunded` (2); `make verify` shows zero
  contract balance and still passes.
* AI-assisted work; the contract is **unaudited** (see `docs/SECURITY.md`).

## Roadmap

* isolate `open` / `close_start` behind a smart-account signer with a spending
  policy (`soroban-auth`), so a compromised agent process cannot use the funding
  wallet;
* multi-service channels (one deposit, many payees, one withdrawal) — a channel
  per `(contract, payee, token)` is already possible; batching them per agent is
  the next step;
* a receipts indexer (the contract already emits `orbit/opened`, `orbit/settled`,
  `orbit/close_started`, `orbit/topped_up`, `orbit/closed` events) so a
  dashboard can show spend per agent without touching the RPC per request;
* an external security review, property tests, a TypeScript agent client and an
  MCP tool wrapper.

## License

MIT — see [`LICENSE`](LICENSE).
