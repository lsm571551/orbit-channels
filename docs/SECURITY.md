# Security model

Orbit Channels has two parties and no third one: no custodian, no relayer, no
oracle. The contract holds money, so the interesting question for every attack is
"whose money moves, and can it move without a signature".

## Keys

| key | where it lives | what it can do | what it cannot do |
|---|---|---|---|
| wallet key (Stellar account) | `stellar` CLI identity | fund a channel, `close`, `refund`, `top_up` | spend a channel's budget without a voucher |
| session key (ed25519, per channel) | agent process memory | authorise vouchers up to the deposit | move money on-chain, touch other channels, touch the account |

The session key is deliberately separate: an agent process that is compromised
should cost at most the deposit of the channels it holds, and should not be able
to drain the wallet. It is also *not* derived from the account address — the
Soroban SDK warns that an account's master key may not be a signer at all, and
deriving a signer from an address would silently break for smart accounts.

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
work, and a reordered request stream cannot underpay.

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
state machine (14 contract tests, 36 client tests) but a production deployment
needs an external review, a bigger property-test suite (e.g. random voucher
sequences against a model) and a bug bounty.
