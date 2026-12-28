# Architecture

> **Deployment note.** The live testnet contract `CCIVH45V…GKTIU` is protocol
> v2 (branch `feat/p0-hardening`), redeployed on 2026-12-28 (wasm 15,713 B,
> `sha256:fdc95851…f70b3099`, verified by fetching it back from testnet).
> `evidence/testnet-demo.log` and `make verify` refer to that contract. The old
> v1 contract `CCKY55V4…6ATJ` (commit `ce5cf35`) is superseded — it has the
> P0-2/P0-3 issues listed in `docs/SECURITY.md`.

```
┌──────────────────────────────────────────────────────────────────────────┐
│ contracts/orbit-channel  (Rust, no_std, soroban-sdk 29)  protocol v2     │
│   Channel { payer, signer, payee, token, deposit, spent, nonce,          │
│             opened_at, expires_at, close_until, status }                 │
│   open · settle · close_start · close · refund · top_up · get ·          │
│   remaining · channel_id · voucher_digest                                │
│   28 tests against soroban-sdk's test harness (real ed25519, real SAC)   │
└──────────────────────────────────────────────────────────────────────────┘
              ▲                                        ▲
              │ `stellar` CLI (simulate/sign/submit)    │
┌─────────────┴───────────────┐          ┌─────────────┴──────────────────┐
│ python/orbit_channels       │          │ python/orbit_channels          │
│   chain.Chain               │          │   server.Paywall + Settler     │
│   keys (strkey, ed25519)    │          │   protocol (402 / header)      │
│   voucher (v2 digest, sign) │          │   voucher.verify_voucher       │
│   client.ChannelAgent       │          │   store.SessionStore (SQLite)  │
└─────────────────────────────┘          └────────────────────────────────┘
             agent                                    service
```

> The diagram and the notes below describe the v2 contract deployed at
> `CCIVH45V…GKTIU` on 2026-12-28 (README → *Deployment status*).

## Design decisions

**The chain is the only source of truth for money; the service is the source of
truth for *work*.** The paywall verifies vouchers locally (an ed25519 verify is
microseconds) and pushes them on-chain in batches. Before honouring a voucher
it reads the channel and checks payee, token, status, expiry and deposit; that
record is cached for `channel_cache_ttl` (default 5 s), so there is **at most
one RPC read per channel per 5 s — never one per request**.

**The wallet stays outside the Python process.** `stellar` already builds,
simulates, signs and submits protocol-30 Soroban transactions, including the auth
entries `open`/`close_start`/`refund` need. Re-implementing that in Python would
be a second place for signing bugs, so `Chain` is a thin, testable wrapper around
the CLI and the Python side only ever produces *vouchers*. (The honest caveat:
the demo agent process still runs the `agent` CLI identity — see
`docs/SECURITY.md` → *The honest boundary*.)

**Settling is batched and asynchronous.** `Paywall.settle_due()` runs from a
background `Settler` thread. It settles when

* `settle_every` requests arrived or `settle_interval` seconds passed;
* the chain reports the channel is `Closing` (the payer called `close_start`):
  the service immediately answers with the **payee-authorised `close`** using
  its latest voucher, which pays the delta and refunds the remainder in one
  transaction, before the 3,600 s dispute window can end;
* the channel expires within `expiry_margin` (120 s) — auto-settle before
  expiry.

**Every accepted voucher is persisted (SQLite).** `SessionStore` writes the
latest voucher and counters on every accepted request, so a service that
restarts does not lose the last signed voucher: the same nonce is still
refused and the last voucher can still be settled.

**Session keys are per channel, not per agent.** A single agent that talks to ten
services holds ten channels, ten session keys and one wallet. Compromising the
*session key* costs that channel's deposit at most (and only pays the fixed
payee). Compromising the whole agent process is a wider question — see
`docs/SECURITY.md`.

**Domain separation everywhere.** `channel_id` and `voucher_digest` both hash a
version tag, the network id and the contract address before any channel data,
so a channel id or signature from another deployment or network is rejected.

**Testability by seam.** `Chain` is the only object that touches the network.
`python/tests/fakes.py` implements the same v2 rules in memory, so the paywall
and the agent are tested end-to-end (including a real HTTP 402 round trip on a
loopback WSGI server) without a testnet.

## Sequence (cooperative demo run, protocol v2)

```
agent                          service                        contract
  │  POST /api/summarize           │                              │
  ├───────────────────────────────▶│                              │
  │  402 challenge                 │                              │
  │◀───────────────────────────────┤                              │
  │  open(payer, signer, …) ───────┼─────────────────────────────▶│ deposit locked
  │  POST + X-Orbit-Voucher        │                              │
  ├───────────────────────────────▶│ verify signature (local)     │
  │  200 OK (+ X-Orbit-*)          │                              │
  │◀───────────────────────────────┤                              │
  │  … 199 more requests …         │                              │
  │                                │ settle(cumulative=1_120_000) │
  │                                ├─────────────────────────────▶│ 1 tx, batching
  │  close_start(last voucher) ────┼─────────────────────────────▶│ pays the last voucher,
  │                                │                              │ Closing, window 3600 s
  │                                │ settle_due sees Closing      │
  │                                │ close(latest voucher) ───────▶│ payee auth: refund remainder
  │◀── X-Orbit-… ──────────────────┼── refund to agent            │
```

## Numbers from the reference run (v2 deployment, `evidence/testnet-demo.log`, 2026-12-28)

| metric | value |
|---|---|
| contract | `CCIVH45VNVD37NVLWNLKAIGOWWQDNSHEJHSZMLQR56UVO6DBGRHGKTIU` (protocol v2) |
| requests | 200 |
| on-chain transactions | 5 (open, 2 batched settles, close_start, cooperative close) |
| per-request latency, p50 / p95 | 0.87 ms / 1.14 ms |
| per-request on-chain calls | 0 |
| TUSDC decimals | 7 (on-chain `decimals()`) |
| budget (deposit) | 10,000,000 base units = 1.0 tUSDC |
| spend | 2,000,000 base units = 0.2 tUSDC (200 × 10,000 = 0.001 tUSDC) |
| batched settles | 1,120,000 = 0.112 tUSDC (calls 1–112), then 880,000 = 0.088 tUSDC (calls 113–200; cumulative 2,000,000) |
| close_start (payer) | pays the delta to the last voucher (0 here), opens the 3,600 s dispute window |
| cooperative close (payee) | refunds 8,000,000 base units = 0.8 tUSDC (80%) to the agent |
| voucher size on the wire | 64 hex channel id + amount + nonce + 128 hex signature ≈ 240 hex chars |

Source: `evidence/testnet-demo.log`; re-check live with `make verify`.
Without a batched settle in between, the same v2 flow is 3 transactions:
open → close_start → cooperative close.

## Hardening pass (2026-12-28, branch `feat/p0-hardening`)

* **P0-2 stale-voucher close.** v1's `close` was callable by the payer and
  accepted a voucher already settled; after 40 of 200 calls were settled the
  payer could close with voucher #40 and leave the service 400,000 instead of
  2,000,000. v2: `close` requires the payee's auth; payer-only `close_start`
  opens a 3,600 s dispute window (`Closing`, `close_until`) during which the
  payee settles the latest voucher; `refund` waits for the window. Covered by
  `stale_voucher_close_is_neutralised_by_the_dispute_window` and the Python
  end-to-end tests; demonstrated by `scripts/attack.sh` [7].
* **P0-3 domain separation.** `channel_id` and `voucher_digest` now hash
  version tag + network id + contract address. Cross-language vector test pins
  the encoding (`cross_language_vector_matches_python` ↔
  `CrossLanguageVectorTest`).
* **Paywall hardening.** first voucher must cover a price; same nonce from
  concurrent requests accepted once; SQLite `SessionStore` persists the latest
  voucher across restarts; auto-settle near expiry and on `Closing`.
* **Python strkey checksum** (bonus bug): CRC16-XModem was written big-endian;
  Stellar uses little-endian. Fixed and locked to the deployed addresses.
* **Docs**: units corrected (deposit 1.0 / spent 0.2 / refunded 0.8 tUSDC),
  "two transactions" → 3, x402/MPP claims made precise, session-key/wallet-key
  boundary corrected.

A v1 bug the demo had already found (the payee settling first locked the agent
out of `close` with `VoucherNotIncreasing`) is superseded by the v2 flow: the
agent calls `close_start` (non-strict bounds: the already-settled voucher is
accepted, paying nothing extra) and the payee's `close` finalises.

**Redeploy + paywall fix (2026-12-28).** The v2 wasm was deployed to testnet
(`CCIVH45V…GKTIU`) and the 200-call demo re-measured. That run exposed one more
bug in the Python service: a `settle` decided on the cached `Open` state can be
refused because the payer's `close_start` landed first and already paid that
voucher (`NonceNotIncreasing`). The old handler treated any non-`Open` state as
closed and marked the session done — stranding the refund until the payer's
`refund()` after the window. Now `Closing` is handled as `Closing`: the service
records it and answers on the next round with its payee-authorised `close`
(which refunds the remainder), with a regression test in
`python/tests/test_end_to_end.py`. Python suite: 58 → 59 tests.

## Known limits

* One payee per channel. An agent talking to many services holds many channels;
  batching them behind a single deposit is the next contract version.
* Persistent storage per channel (~1 KB) means channels should not be created and
  abandoned at high frequency; the TTL and the deposit take care of this.
* The demo service is a WSGI app on `wsgiref` (single threaded). A production
  deployment would put the paywall in front of gunicorn/uvicorn — `Paywall` is
  framework-agnostic WSGI and holds no request state beyond the persisted
  sessions.
* Unaudited.
