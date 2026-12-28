# Security model

Orbit Channels has two parties and no third one: no custodian, no relayer, no
oracle. The contract holds money, so the interesting question for every attack is
"whose money moves, and can it move without a signature". This file states what
protocol `orbit-channel/2` (branch `feat/p0-hardening`) guarantees, which test
proves each property, and what remains open.

> **Audit status: unaudited.** Hackathon code, single implementer. The suites
> (28 Rust contract tests, 59 Python tests) cover the state machine and the
> attacks below, but a production deployment needs an external review, property
> tests and a bug bounty.
>
> **The live testnet contract `CCIVH45V…GKTIU` is protocol v2** (branch
> `feat/p0-hardening`, redeployed 2026-12-28; wasm 15,713 B,
> `sha256:fdc95851…f70b3099`). The old v1 contract `CCKY55V4…6ATJ` (commit
> `ce5cf35`) is superseded — it is affected by the two findings P0-2 and P0-3
> below — and must not be used. Do not put real funds on any version.

> **Issues found in v1 (`CCKY55V4…`, commit `ce5cf35`) on 2026-12-28, fixed and
> redeployed in v2 (`CCIVH45V…`, branch `feat/p0-hardening`)**:
>
> The live v2 deployment is no longer affected; the description below records
> what was wrong in v1 and what changed:
>
> * **P0-2 stale-voucher unilateral close.** `close` is callable by anyone and
>   accepts a voucher already settled. After 40 of 200 calls were settled
>   (400,000 = 0.04 tUSDC), the payer could call `close` with the stale voucher
>   #40, recover 9,600,000 (0.96 tUSDC), and the service's latest voucher
>   (2,000,000 = 0.2 tUSDC) became unsettleable (`ChannelNotOpen`).
> * **P0-3 missing domain separation.** `channel_id = sha256(XDR(payer) ‖
>   XDR(payee) ‖ XDR(token) ‖ salt)` and `digest = sha256(channel_id ‖
>   cumulative ‖ nonce)` carry no version tag, network id or contract address;
>   two deployments with the same inputs yield the same id and signatures.
>
> The v2 contract: `close` requires `channel.payee.require_auth()`; payer-only
> `close_start` pays the presented voucher and opens a 3,600 s dispute window
> in which the payee settles/closes a newer voucher; `refund` waits for the
> window; ids and digests hash a version tag + network id + contract address.
> **Do not put real funds on the old v1 deployment (`CCKY55V4…6ATJ`).**

## Keys

| key | where it lives | what it can do | what it cannot do |
|---|---|---|---|
| wallet key (Stellar account) | `stellar` CLI identity `agent` / `payee` | fund a channel, `open`, `close_start`, `refund`, `top_up` | settle a voucher the session key did not sign |
| session key (ed25519, per channel) | agent process memory | sign vouchers that pay the channel's fixed payee up to the deposit | move money on-chain, change the payee, touch other channels, touch the account |
| payee key | `stellar` CLI identity `payee` | `close` (cooperative fast close), `settle` relays | sign vouchers, refund to itself |

**The honest boundary.** The session key is deliberately separate, and on-chain
it can only ever authorise vouchers up to the deposit, paid to the fixed payee.
But the demo agent process **also** runs the `stellar` CLI identity `agent` to
call `open` and `close_start`. Whoever compromises that process can use that
identity for anything the `agent` account holds (in the testnet demo: ~492
tUSDC). So "a compromised agent loses at most the deposit" holds only for the
session key in isolation — not for the demo process as a whole. Isolating the
channel lifecycle calls behind a smart-account signer with a spending policy is
a roadmap item. The session key is also *not* derived from the account address:
the Soroban SDK warns that an account's master key may not be a signer at all,
and deriving a signer from an address would silently break for smart accounts.

## Threats and the tests that prove the answer

| threat | contract / protocol answer | tests |
|---|---|---|
| **Forged voucher** (attacker key, tampered amount) | `ed25519_verify` over the v2 digest reverts the whole call | Rust `settle_rejects_a_voucher_signed_by_someone_else`, `settle_rejects_a_tampered_amount`; Python `test_bad_signature`, `test_tampered_amount`; `attack.sh` [1] |
| **Replay / ordering** (same or older voucher) | `cumulative` and `nonce` must strictly advance on `settle` | Rust `settle_rejects_a_replayed_voucher`, `settle_rejects_a_stale_nonce`; Python `test_replayed_voucher`, `test_same_voucher_concurrently_is_accepted_once`; `attack.sh` [2], [5] |
| **Under-priced increment / free first request** | service requires `advance >= price` on every request, including the first; `advance <= 0` is rejected | Python `test_underpaid_voucher`, `test_first_voucher_must_cover_one_price`; `attack.sh` [4] |
| **Over budget** | `cumulative <= deposit` in the contract and in the paywall | Rust `settle_rejects_more_than_the_deposit`, `close_start_cannot_rewind_or_exceed_the_deposit`, `top_up_extends_the_budget`; Python `test_exceeds_deposit`; `attack.sh` [3] |
| **P0-2 — stale-voucher unilateral close** | `close` needs the **payee's** `require_auth()`; payer-only `close_start` pays the voucher it presents and opens a **3,600 s dispute window**; during the window the payee can `settle`/`close` a newer voucher; `refund` is refused until `close_until`; `settle` is refused after it | Rust `stale_voucher_close_is_neutralised_by_the_dispute_window`, `close_requires_the_payee_authorisation`, `close_start_requires_the_payer_authorisation`, `close_start_cannot_rewind_or_exceed_the_deposit`, `settle_is_rejected_after_the_dispute_window_ends`, `cooperative_close_start_and_payee_close_finalises_immediately`; Python `test_payer_close_start_is_answered_with_payee_close_during_the_window`, `test_stale_voucher_close_start_is_neutralised_end_to_end`, `test_closing_channel_refuses_new_requests`, `test_close_without_the_payee_stays_pending_until_the_window`; `attack.sh` [7] |
| **P0-3 — cross-contract / cross-network replay** | channel id and voucher digest both hash a version tag, `network_id`, and this contract's address | Rust `channel_id_is_scoped_to_the_contract_address`, `channel_id_is_scoped_to_the_network_id`, `voucher_digest_is_scoped_to_the_contract_address`, `voucher_digest_is_scoped_to_the_network_id`, `voucher_digest_layout_is_domain_separated`, `cross_language_vector_matches_python`; Python `CrossLanguageVectorTest`, `test_signature_does_not_transfer_to_another_contract_or_network`, `test_voucher_signed_for_another_contract`, `test_voucher_signed_for_another_network`, `test_channel_of_another_contract_is_unknown_here`; `attack.sh` [6], [6b], [6c] |
| **Service disappears mid-job** | agent waits for `expires_at` and calls `refund`; unspent budget comes back | Rust `refund_waits_for_expiry_then_returns_the_budget`; Python `test_close_without_the_payee_stays_pending_until_the_window` |
| **Agent disappears / is slow mid-job** | service holds the latest voucher; it settles before expiry (`expiry_margin`, 120 s) and as soon as it sees `Closing` | Python `test_settles_before_the_channel_expires` |
| **Service loses its memory (restart)** | latest voucher + counters are persisted in SQLite on every accepted request; a restarted paywall rejects the same nonce and can still settle | Python `PersistenceTest` (`test_latest_voucher_survives_a_restart`, `test_settled_state_survives_a_restart`) |
| **Wrong service / wrong token** | payee and token fixed at `open`; the service checks both `channel.payee == self.payee` and the token | Python `test_wrong_payee`, `test_wrong_token` |
| **Expiry race** | on an `Open` channel `settle` is allowed right up to (and past) `expires_at`; `refund` is gated on `now >= expires_at` **and** payer auth. A payer cannot pull the rug out from under work already done: with `close_start` the payee has the whole dispute window to settle | Rust `refund_waits_for_expiry_then_returns_the_budget`; Python `test_expired_channel` |
| **Griefing with fake channels** | opening costs a real deposit and a fee; an unknown channel costs one cached `get`; rate-limiting by address is a service-side option | `test_channel_of_another_contract_is_unknown_here` (unknown ids are refused) |
| **Ledger-storage griefing** | channel records are persistent storage with ~30-day TTL extended on write; closed channels are kept (not deleted) so an old voucher cannot hit a re-opened channel | — (by construction) |
| **Strkey checksum bug (found and fixed in this branch)** | `keys.py` wrote the CRC16-XModem checksum big-endian; Stellar strkeys use little-endian, so `address_from_seed()` produced addresses the chain rejects | Python `StrkeyTest.test_matches_real_stellar_strkeys` (locked to the deployed testnet addresses) |

### P0-2 in detail (what was wrong in v1, what changed)

In v1 `close(channel_id, cumulative, nonce, signature)` could be called by
**anyone** and accepted a voucher whose `cumulative` equalled what had already
been settled. So after 200 calls were signed (2,000,000 base units = 0.2 tUSDC)
and the service had settled only calls 1–40 (400,000 = 0.04 tUSDC), the payer
could call `close` with the stale voucher #40, receive 9,600,000 back, and the
service's latest voucher (#200) was dead (`ChannelNotOpen`). Reproduced on the
v1 code with `payee_final=400000` vs `2_000_000` signed.

v2:

* `close` requires `channel.payee.require_auth()` (cooperative instant close);
* `close_start` is payer-only, pays the presented voucher at once and sets
  `status = Closing`, `close_until = now + 3,600`;
* during the window `settle` (newer voucher) and payee `close` still work, so
  the service collects the full 2,000,000; `refund` is rejected with
  `DisputeWindowActive`;
* at/after `close_until` the payee can no longer settle (`DisputeWindowEnded`)
  and the payer's `refund` returns `deposit − spent` (8,000,000 = 0.8 tUSDC);
* if the payer used its latest voucher for `close_start`, the voucher is paid
  immediately and a cooperative payee's `close` finalises in one transaction
  (the normal demo path); a silent payee is the only case that waits 3,600 s.

The design follows the same pattern as Stellar's `stellar-experimental/one-way-channel`
(`close_start` → refund waiting period → `refund`), independently reached for
this challenge.

### P0-3 in detail (what was wrong in v1, what changed)

v1: `channel_id = sha256(XDR(payer) ‖ XDR(payee) ‖ XDR(token) ‖ salt)` and
`digest = sha256(channel_id ‖ cumulative ‖ nonce)` — neither contained a
version tag, the network id, or the contract address. Two deployments of the
same code with the same inputs produced the **same channel id and the same
digest** (reproduced: `id_a == id_b`, `same_digest=true`), so signatures were
portable across contracts and networks.

v2: both hashes start with a version tag (`orbit-channel:channel-id:v2` /
`orbit-channel:voucher:v2`), the 32-byte network id (`sha256(passphrase)`), and
the 40-byte `ScVal(contract_address)`. The Python SDK computes the same bytes
(`voucher.py`) and a Rust ↔ Python vector test locks the encoding. Replay
attempts on another contract fail with `ChannelNotFound`/`unknown_channel` or
`bad_signature`; on another network with `bad_signature`.

### P0-1 (documentation, not code)

TUSDC has **7 decimals** on-chain (`make verify` prints `decimals: 7`). The
v1 README said the refund was "8.0 of 10.0 tUSDC", which mixed up base units
and token units. The measured run is: deposit `10,000,000` = **1.0 tUSDC**,
spent `2,000,000` = **0.2 tUSDC** (200 × 0.001), refunded `8,000,000` =
**0.8 tUSDC** (80%). All docs and examples now use that one set of numbers.

## What is out of scope (deliberately)

* **Disputes.** The service can only settle what was signed. If a service
  delivers garbage, the agent's remedy is to stop signing vouchers and close
  the channel — there is no arbitration layer, and adding one would add a
  custodian.
* **Confidential amounts.** Deposits and vouchers are public on-chain.
* **Per-request proof of delivery.** The protocol meters *spending*, not
  *quality*. Receipts (`X-Orbit-Cumulative`) let the agent cross-check what it
  is being charged for, and the contract's `settled` events let anyone audit it
  after the fact.
* **Liveness assumption of the dispute window.** The payee must settle (or
  close) within 3,600 s of a `close_start`. A permanently offline service loses
  the unsettled delta — the same assumption `one-way-channel` makes with its
  `refund_waiting_period`.
* **Compromised payee key.** The payee can close or settle, never refund to
  itself; but whoever holds the payee identity can settle any valid voucher it
  holds, which is exactly what it is supposed to do.
* **Payer wallet key.** Whoever holds the payer's account key controls the
  account (open, close_start, refund, top_up). Orbit bounds what the *session*
  key can do, not the account key.

## Test inventory

* Rust: 28 tests in `contracts/orbit-channel/src/test.rs` (`cargo test`).
* Python: 59 tests in `python/tests/` (`PYTHONPATH=. python3 -m unittest discover -s tests`).
* `scripts/attack.sh`: local v2 attack simulation + live read-only state.
* `scripts/verify.sh`: read-only check of the live deployment (no keys).
