# Architecture

> **Deployment note.** The live testnet contract `CCKY55V4…6ATJ` is protocol v1
> (commit `ce5cf35`), with the P0-2/P0-3 issues listed in `docs/SECURITY.md`.
> The v2 fixes (payee-authorised `close`, `close_start` dispute window, domain
> separation, SQLite persistence, `make attack`) live on branch
> `feat/p0-hardening` (PR) and await a testnet redeploy.

```
┌──────────────────────────────────────────────────────────────────────────┐
│ contracts/orbit-channel  (Rust, no_std, soroban-sdk 29)                  │
│   Channel { payer, signer, payee, token, deposit, spent, nonce,          │
│             opened_at, expires_at, status }                              │
│   open · settle · close · refund · top_up · get · remaining ·            │
│   channel_id · voucher_digest                                            │
│   16 tests against soroban-sdk's test harness (real ed25519, real SAC)   │
└──────────────────────────────────────────────────────────────────────────┘
              ▲                                        ▲
              │ `stellar` CLI (simulate/sign/submit)    │
┌─────────────┴───────────────┐          ┌─────────────┴──────────────────┐
│ python/orbit_channels       │          │ python/orbit_channels          │
│   chain.Chain               │          │   server.Paywall + Settler     │
│   keys (strkey, ed25519)    │          │   protocol (402 / header)      │
│   voucher (digest, sign)    │          │   voucher.verify_voucher       │
│   client.ChannelAgent       │          │                                │
└─────────────────────────────┘          └────────────────────────────────┘
             agent                                    service
```

## Design decisions

**The chain is the only source of truth for money; the service is the source of
truth for *work*.** The paywall verifies vouchers locally (an ed25519 verify is
microseconds) and pushes them on-chain in batches. It never guesses: before
honouring a voucher it reads the channel (cached for 20 s) and checks payee,
token, status, expiry and deposit.

**The wallet stays outside the Python process.** `stellar` already builds,
simulates, signs and submits protocol-30 Soroban transactions, including the auth
entries `open`/`refund` need. Re-implementing that in Python would be a second
place for signing bugs, so `Chain` is a thin, testable wrapper around the CLI and
the Python side only ever produces *vouchers*. This also means the SDK works with
hardware wallets and smart accounts without changes.

**Settling is batched and asynchronous.** `Paywall.settle_due()` runs from a
background `Settler` thread every second, and settles when either

* the cumulative amount advanced since the last settlement, and at least
  `settle_interval` seconds passed (default 1 s in the demo, 30 s in
  production-ish settings), or
* a fixed number of requests arrived (`settle_every`, default 25).

Because settlement is the only thing that costs a transaction, the on-chain cost
is independent of the request rate. The service can also settle immediately after
every request if it likes latency over cost — the contract does not care.

**Session keys are per channel, not per agent.** A single agent that talks to ten
services holds ten channels, ten session keys and one wallet. Compromising one
process costs that process's deposits, nothing else.

**Restarts.** Everything needed to settle is in the voucher header plus the
channel record, but a service that only keeps `Session` in memory (v1) loses the
latest signed voucher on restart. The v2 branch writes every accepted voucher
to SQLite (`store.SessionStore`), so a restarted paywall refuses the same nonce
and can still settle the last voucher.

**Testability by seam.** `Chain` is the only object that touches the network.
`python/tests/fakes.py` implements the same rules in memory, so the paywall and
the agent are tested end-to-end (including a real HTTP 402 round trip on a
loopback WSGI server) without a testnet.

## Sequence (one demo run)

```
agent                          service                        contract
  │  POST /api/summarize           │                              │
  ├───────────────────────────────▶│                              │
  │  402 challenge                 │                              │
  │◀───────────────────────────────┤                              │
  │  open(payer, signer, …) ───────┼─────────────────────────────▶│ deposit locked
  │  POST + X-Orbit-Voucher        │                              │
  ├───────────────────────────────▶│ verify signature (offline)   │
  │  200 OK (+ X-Orbit-*)          │                              │
  │◀───────────────────────────────┤                              │
  │  … 199 more requests …         │                              │
  │                                │ settle(cumulative=1_030_000) │
  │                                ├─────────────────────────────▶│ 1 tx, batching
  │  … more requests …             │                              │
  │  close(final voucher) ─────────┼─────────────────────────────▶│ refund to agent
  │◀───────────────────────────────┼── refund                    │
```

## Numbers from the reference run

| metric | value |
|---|---|
| requests | 200 |
| on-chain transactions | 3 (open, 1 batched settle, close) |
| per-request latency, p50 / p95 | 1.63 ms / 2.60 ms |
| per-request on-chain calls | 0 |
| spend | 2,000,000 base units (0.2 tUSDC) |
| refunded on close | 8,000,000 base units (80%) |
| voucher size on the wire | 32 + 16 + 8 + 64 bytes ≈ 240 hex chars |

Source: `evidence/testnet-demo.log`.

## A bug the demo found

Running the demo with `SETTLE_EVERY` equal to the number of requests exposed a
race the unit tests had missed: if the **payee** settled the last voucher first,
the **agent**'s `close()` was rejected with `VoucherNotIncreasing`, and the agent
could not get its refund until `expires_at`. Both parties were behaving correctly;
the contract was too strict. `close` now accepts a voucher whose cumulative amount
equals what has already been paid out (paying nothing extra, refunding the rest),
while still rejecting anything *below* the settled amount so the meter can never
be rewound. Two regression tests cover it (`close_accepts_the_voucher_the_service_already_settled`,
`close_cannot_rewind_the_meter`), and `evidence/race-check.log` is the live run that
used to fail.

## Known limits

* One payee per channel. An agent talking to many services holds many channels;
  batching them behind a single deposit is the next contract version.
* Persistent storage per channel (~1 KB) means channels should not be created and
  abandoned at high frequency; the TTL and the deposit take care of this.
* The demo service is a WSGI app on `wsgiref` (single threaded). A production
  deployment would put the paywall in front of gunicorn/uvicorn — `Paywall` is
  framework-agnostic WSGI and holds no request state.
