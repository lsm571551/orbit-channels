# Security model

Orbit Channels has two parties and no third one: no custodian, no relayer, no
oracle. The contract holds money, so the interesting question for every attack is
"whose money moves, and can it move without a signature".

> **Known issues in the live v1 deployment (`CCKY55V4…`, commit `ce5cf35`).**
> Found in the 2026-12-28 review, fixed on branch `feat/p0-hardening` (PR) but
> **not yet redeployed**:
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
> The v2 branch: `close` requires `channel.payee.require_auth()`; payer-only
> `close_start` pays the presented voucher and opens a 3,600 s dispute window
> in which the payee settles/closes a newer voucher; `refund` waits for the
> window; ids and digests hash a version tag + network id + contract address.
> **Do not put real funds on the v1 deployment.**

## Keys

| key | where it lives | what it can do | what it cannot do |
|---|---|---|---|
| wallet key (Stellar account) | `stellar` CLI identity | fund a channel, `close`, `refund`, `top_up` | spend a channel's budget without a voucher |
| session key (ed25519, per channel) | agent process memory | authorise vouchers up to the deposit | move money on-chain, touch other channels, touch the account |

The session key is deliberately separate, and on-chain it can only authorise
vouchers up to the channel's deposit paid to the fixed payee. **Honest
boundary:** the demo agent process also runs the `stellar` CLI identity `agent`
to call `open`/`close`, so whoever compromises that whole process can use that
wallet identity for anything the `agent` account holds. "A compromised agent
loses only the deposit" therefore holds only for the session key in isolation,
not for the demo's CLI-identity setup; isolating the lifecycle calls behind a
smart-account signer is a roadmap item. The session key is also *not* derived
from the account address — the Soroban SDK warns that an account's master key
may not be a signer at all, and deriving a signer from an address would
silently break for smart accounts.

## Threats

### The agent disappears mid-job
The service keeps the last voucher it accepted. It can call `settle` at any time
before the channel is refunded, so it is paid for the work it actually did.

### The service disappears mid-job
The agent waits for `expires_at` and calls `refund`. Unspent budget comes back.
The signature scheme is one-way: the service cannot settle more than the agent
signed, so a vanished service cannot steal the deposit, and a returned service
cannot resurrect a refunded channel (`ChannelNotOpen`).

### Replay and ordering
Nonces must strictly increase and the cumulative amount must strictly advance.
Re-submitting the last voucher is rejected (`VoucherNotIncreasing` /
`NonceNotIncreasing`), so a hostile service cannot charge twice for the same
work, and a reordered request stream cannot underpay. (v1's `close` accepts
the already-settled voucher — that is the P0-2 issue; only `settle` is strict
in v1.)

### Stale-voucher close (P0-2, v1 is vulnerable; fixed in v2)
See the banner at the top. v2 tests: `stale_voucher_close_is_neutralised_by_the_dispute_window`,
`close_requires_the_payee_authorisation`, `close_start_requires_the_payer_authorisation`,
`settle_is_rejected_after_the_dispute_window_ends`.

### Cross-contract / cross-network replay (P0-3, v1 is vulnerable; fixed in v2)
See the banner at the top. v2 tests: `channel_id_is_scoped_to_the_contract_address`,
`voucher_digest_is_scoped_to_the_network_id`, `voucher_digest_layout_is_domain_separated`, `voucher_digest_is_scoped_to_the_contract_address`.

### Units (doc fix)
TUSDC has 7 decimals on-chain. The measured run is deposit 10,000,000 = 1.0
tUSDC, spent 2,000,000 = 0.2 tUSDC (200 × 0.001), refunded 8,000,000 = 0.8
tUSDC (80%).

### Tampering
The signed digest binds `channel_id`, `cumulative` and `nonce` together. Changing
any of them invalidates the signature, and the contract reverts the entire call
when `ed25519_verify` fails.

### Free-riding
A request without a valid voucher gets `402` before the resource is produced. A
voucher that does not advance by at least the price is rejected
(`underpaid_voucher`), so a client cannot pay once and replay the same header for
a hundred requests.

### Two services, one channel
Each channel fixes its payee at `open`. A channel that names service A cannot be used
to pay service B: the check is `channel.payee == self.payee` and the contract
would also only ever pay A.

### Expiry race
`refund` is gated on `now >= expires_at` and `require_auth` from the payer;
`settle` is allowed right up to (and past) `expires_at` while the channel is still
`Open`. So the agent cannot pull the rug out from under a service that has
already done the work but not yet settled — the service's window closes only when
the agent actually refunds, which the agent will only do once it believes it is
done.

### Griefing a service with fake channels
Opening a channel costs a real deposit and a transaction fee. A channel that
never carries a voucher costs the service one `get` call (cached). The service
should rate-limit channel-opening by address if that ever becomes a problem; the
protocol does not need to.

### Ledger-storage griefing
Every channel record is persistent storage with an explicit TTL
(`extend_ttl` on every write, ~30 days from the last touch). A closed channel is
kept (with `status = Closed`) rather than deleted, so an old voucher cannot be
replayed against a re-opened channel; the record expires on its own once nobody
touches it.

## What is out of scope (deliberately)

* **Disputes.** The service can only settle what was signed. If a service
  delivers garbage, the agent's remedy is to stop signing vouchers and close the
  channel — there is no arbitration layer, and adding one would add a custodian.
* **Confidential amounts.** Deposits and vouchers are public on-chain. A
  confidential-token variant (the audited library shipped in 2026) is the natural
  next step for salary-style use.
* **Per-request proof of delivery.** The protocol meters *spending*, not
  *quality*. Receipts (`X-Orbit-Cumulative`) let the agent cross-check what it is
  being charged for, and the contract's `settled` events let anyone audit it after
  the fact.

## Audit status

Unaudited, single-implementer, written for a hackathon. The test suite covers the
state machine (16 contract tests, 37 client tests) but a production deployment
needs an external review, a bigger property-test suite (e.g. random voucher
sequences against a model) and a bug bounty.
