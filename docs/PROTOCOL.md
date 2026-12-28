# Orbit Channels — protocol

Version `orbit-channel/2`. Everything here is implemented by
`python/orbit_channels/` (client + service) and enforced by
`contracts/orbit-channel/` (chain).

> **Deployment note.** The testnet contract `CCKY55V4…6ATJ` referenced by
> `evidence/` and `make verify` was deployed from commit `ce5cf35` and speaks
> **v1** (no domain separation, payer-callable `close`). This document describes
> the **v2** code on branch `feat/p0-hardening`, which still awaits a testnet
> redeploy (see README → *Deployment status*).

## 1. Channel identity

```
channel_id = sha256( "orbit-channel:channel-id:v2"        # version tag (28 bytes)
                     ‖ network_id[32]
                     ‖ ScVal(contract_address)            # 40 bytes
                     ‖ ScVal(payer)
                     ‖ ScVal(payee)
                     ‖ ScVal(token)
                     ‖ salt[32] )
```

* `network_id` = `sha256(network passphrase)` — `cee0302d…d472` for testnet,
  `7ac33997…a979` for the public network — the same value the contract reads
  from `env.ledger().network_id()`.
* `ScVal(addr)` is the XDR of `ScVal::Address(...)`, which is what
  `Address::to_xdr` produces: `00000012 00000001 ‖ hash32` (40 bytes) for a
  contract `C…` address and `00000012 00000000 00000000 ‖ key32` (44 bytes) for
  a `G…` account.
* `salt` is 32 random bytes chosen by the payer. The id stays derived (not
  random), so the same payer can pre-compute it and a service can confirm that
  a channel id it is handed really names it as the payee. The contract exposes
  `channel_id(payer, payee, token, salt)` as a read-only function, and
  `python/orbit_channels/voucher.py::channel_id_for` computes the same bytes.

Because the contract address and the network are inside the hash, the same
`(payer, payee, token, salt)` on another deployment or another network is a
different channel — a channel id from one cannot be replayed on the other.

## 2. Vouchers

```
digest    = sha256( "orbit-channel:voucher:v2"            # version tag (27 bytes)
                    ‖ network_id[32]
                    ‖ ScVal(contract_address)             # 40 bytes
                    ‖ channel_id[32]
                    ‖ cumulative_i128_big_endian[16]
                    ‖ nonce_u64_big_endian[8] )
signature = ed25519_sign(session_key, digest)             # 64 bytes
```

* `cumulative` is the total amount the agent authorises for the whole channel,
  **not** the amount for one request. Settlement pays `cumulative − spent`.
* `nonce` is a strictly increasing counter. It exists so that two vouchers with
  the same cumulative amount can never be confused, and so that out-of-order
  delivery (an old voucher arriving after a newer one) is rejected rather than
  silently honoured.
* The domain tag, network id and contract address make the signature useless on
  another contract, another network, or for any other protocol that signs a
  32-byte digest.
* The session key is an ed25519 key chosen when the channel is opened. It is
  *not* the wallet key, and it is not derived from the payer's account address —
  the contract stores it explicitly.

The contract exposes `voucher_digest(channel_id, cumulative, nonce)` (read-only)
so a third-party implementation can check its own encoding against the chain.

### Cross-language test vector

Produced by the Rust test `cross_language_vector_matches_python` (soroban test
env, network id = 32 zero bytes) and checked by
`python/tests/test_voucher.py::CrossLanguageVectorTest`:

| field | value |
|---|---|
| contract | `C…` with hash `000…001` |
| payer / payee | contract addresses with hashes `000…004` / `000…005` |
| token | contract address hash `692c360a04a982db02db346a106cbf008ad9e058c384bdaaf77bc0c48799b3a4` |
| salt | `0x01` × 32 |
| → `channel_id` | `4f790e6aecf601b5b195b9fa06ecdf274f61d849b90b70225dc319b85df92192` |
| → `voucher_digest(1_234_567, 42)` | `a7bca581b49f322195e3b2aa523c6d588a992665c088f0fadb88cdb29705158e` |

## 3. Wire format

### 3.1 Challenge (402)

`HTTP/1.1 402 Payment Required`

```http
Content-Type: application/json
WWW-Authenticate: orbit-channel contract="C…", payee="G…", token="C…", amount="10000", min_deposit="100000", ttl_secs="86400", network="testnet"
X-Orbit-Reason: payment_required
```

```json
{
  "challenge": {
    "error": "payment_required",
    "scheme": "orbit-channel",
    "network": "testnet",
    "contract": "CCKY55V4…",
    "payee": "GDDH42SH…",
    "token": "CDYFECGO…",
    "amount": "10000",
    "min_deposit": "100000",
    "ttl_secs": 86400,
    "resource": "/api/summarize"
  },
  "reason": "payment_required",
  "detail": "payment required"
}
```

Amounts are strings of **integer base units**. TUSDC has **7 decimals** on
chain (`decimals() = 7`): `10,000` base units = `0.001` tUSDC per request,
`10,000,000` = `1.0` tUSDC of budget, 200 calls = `2,000,000` = `0.2` tUSDC,
`8,000,000` = `0.8` tUSDC refunded. `amount` is the price of the request that
was refused; `min_deposit` is the smallest channel the service will accept.

This handshake is *shaped like* x402 / MPP (402 + challenge + retry with proof)
but is **not wire-compatible** with either: the header is `X-Orbit-Voucher`
and the scheme is `orbit-channel`.

### 3.2 Payment

```http
X-Orbit-Voucher: 31f2090e…ba76:20000:2:9f86d081…b7c1
```

Four colon-separated fields: `channel_id_hex`, `cumulative`, `nonce`,
`signature_hex`.

The service accepts the voucher when **all** of the following hold (the first
five use the channel record cached for `channel_cache_ttl`, default 5 s; the
signature check is local — no RPC per request):

| check | rejection code |
|---|---|
| a voucher header is present | `payment_required` |
| the channel exists on this contract | `unknown_channel` |
| the channel's payee is this service | `wrong_payee` |
| the channel's token is the priced token | `wrong_token` |
| the channel is `Open` (not `Closing`/`Closed`/`Refunded`) | `channel_closed` |
| `expires_at >= now` | `channel_expired` |
| `cumulative <= deposit` | `exceeds_deposit` |
| the signature verifies against the channel's session key **over the v2 domain digest** (contract + network scoped) | `bad_signature` |
| `nonce` advanced past the last accepted nonce (same nonce twice — including two concurrent requests — is refused) | `stale_nonce` |
| `cumulative` advanced (`advance > 0`) | `stale_voucher` |
| `cumulative` advanced by at least `amount` (also for the first request) | `underpaid_voucher` |

On success the response carries:

```http
X-Orbit-Channel: 31f2090e…ba76
X-Orbit-Cumulative: 20000
X-Orbit-Remaining: 9980000
X-Orbit-Requests: 2
```

## 4. Contract interface (protocol v2)

| function | who calls it | effect |
|---|---|---|
| `open(payer, signer, payee, token, deposit, salt, ttl_secs) -> BytesN<32>` | payer | locks `deposit`, returns `channel_id`; `ttl_secs >= 60` |
| `channel_id(payer, payee, token, salt) -> BytesN<32>` | anyone | derived id (read-only, scoped to contract + network) |
| `voucher_digest(channel_id, cumulative, nonce) -> BytesN<32>` | anyone | digest a session key must sign (v2 domain) |
| `settle(channel_id, cumulative, nonce, signature) -> i128` | anyone holding a voucher | pays `cumulative − spent` to the payee; allowed while `Open`, or while `Closing` and `now < close_until` |
| `close_start(channel_id, cumulative, nonce, signature) -> u64` | **payer** (`payer.require_auth()`) | unilateral close, step 1: pays the presented voucher (`cumulative − spent`), status → `Closing`, `close_until = now + 3,600`, returns `close_until` |
| `close(channel_id, cumulative, nonce, signature) -> i128` | **payee** (`payee.require_auth()`; anybody may relay) | instant close: settles the voucher, refunds `deposit − cumulative` to the payer, status → `Closed` |
| `refund(channel_id) -> i128` | **payer** (`payer.require_auth()`) | on `Open`: after `expires_at`; on `Closing`: after `close_until`. Returns `deposit − spent`, status → `Refunded` |
| `top_up(channel_id, amount) -> i128` | payer | raises the budget of an `Open` channel only |
| `get(channel_id) -> Channel` | anyone | full channel record (`close_until` included) |
| `remaining(channel_id) -> i128` | anyone | `deposit − spent` |

`close` is the cooperative fast path and needs the payee's authorisation: a
payer cannot call it alone. `close_start` is the payer's unilateral path and is
deliberately slow (a dispute window) so that a stale voucher cannot cut the
payee off from what it was already signed for.

### Errors

| code | name | meaning |
|---|---|---|
| 1 | `DepositTooSmall` | `deposit <= 0` |
| 2 | `TtlTooShort` | `ttl_secs < 60` |
| 3 | `ChannelAlreadyExists` | that `(payer, payee, token, salt)` is already used on this contract |
| 4 | `ChannelNotFound` | unknown id |
| 5 | `ChannelNotOpen` | already closed/refunded, or not in a state the call allows (e.g. `close_start` on `Closing`) |
| 6 | `ChannelNotExpired` | `refund` on an `Open` channel before `expires_at` |
| 7 | `AmountExceedsDeposit` | voucher larger than the budget |
| 8 | `VoucherNotIncreasing` | `cumulative < spent` (or `<= spent` for `settle`) — the meter cannot be rewound |
| 9 | `NonceNotIncreasing` | `nonce < last nonce` (or `<=` for `settle`) |
| 10 | `AmountTooSmall` | `top_up` with a non-positive amount |
| 11 | `DisputeWindowActive` | `refund` on a `Closing` channel before `close_until` |
| 12 | `DisputeWindowEnded` | `settle` on a `Closing` channel at/after `close_until` |

A voucher signed by the wrong key, for another contract/network, or with a
tampered amount makes `ed25519_verify` panic and revert the whole call — an
invalid signature is never a partial success. A missing authorisation
(`payee.require_auth()` on `close`, `payer.require_auth()` on `close_start` /
`refund`) also reverts the call.

### Events

```
orbit / opened         { channel_id, payer, signer, payee, token, deposit, expires_at }
orbit / settled        { channel_id, cumulative, paid, nonce }
orbit / close_started  { channel_id, cumulative, paid, close_until }
orbit / topped_up      { channel_id, amount, deposit }
orbit / closed         { channel_id, paid, refunded }
```

`channel_id` is a topic in every event, so an indexer can follow one channel with
a single filter.

## 5. Timelines

### 5.1 Cooperative (the normal path)

```
t0            open()                         deposit locked, expires_at = t0 + ttl
t0 … t1       requests                       one voucher each, verified locally
t1            settle()                       batched payout to the payee
t1            close_start(last voucher)      pays the last voucher, status Closing, close_until = t1 + 3600
t1 + ε        close(last voucher)            PAYEE-authorised: refunds deposit − spent at once, Closed
```

### 5.2 Payer wants out, payee is silent

```
t1            close_start(voucher)           pays that voucher; close_until = t1 + 3600
t1 … t1+3600  (payee may still settle a newer voucher / close with its latest)
t1 + 3600     refund()                       payer gets deposit − spent, status Refunded
```

### 5.3 Payee vanished entirely

```
t0 + ttl      refund() on an Open channel    payer gets deposit − spent (no voucher needed)
```

### 5.4 Payer tries to leave with a stale voucher (the P0-2 attack)

```
200 calls signed (cumulative 2,000,000 = 0.2 tUSDC), service settled only calls 1–40 (400,000)
payer close_start(voucher #40)               pays 0 new, status Closing, window 3,600 s
payer refund()                               REJECTED (DisputeWindowActive)
service settle(voucher #200) within window   pays 1,600,000 -> payee total 2,000,000 (0.2 tUSDC)
payer refund() after the window              returns 8,000,000 (0.8 tUSDC)  = deposit − spent
```

TTL and the dispute window are the only timing assumptions. The service should
keep its latest voucher (the Python `Paywall` persists it to SQLite on every
accepted request and settles automatically before `expires_at` and as soon as it
sees `Closing`).

## 6. Relation to x402 and Stellar MPP

* **x402-style** here means only "HTTP 402 flow": an unpaid request gets a 402
  describing what to pay, and the retry carries proof of payment. Orbit is not
  wire-compatible with Coinbase's x402 nor with Stellar MPP's 402 format; the
  scheme and header are Orbit's own (`orbit-channel`, `X-Orbit-Voucher`).
* Stellar's official channel work — `stellar-experimental/one-way-channel` and
  the MPP "channel" session intent (`@stellar/mpp`, spec in progress) — uses
  the same ideas: cumulative ed25519 commitments, a commitment key separate
  from the wallet, domain separator + network id + contract address in the
  signed message, and `close_start` → `refund_waiting_period` → `refund` for a
  unilateral exit. Orbit's difference is mainly the **verification path**: the
  service checks the signature locally against a cached channel record (zero
  RPC calls per request), whereas MPP's documented flow simulates the contract
  per request (the current SDK caches the commitment key and, with
  `checkOnChainState` on by default, still reads channel state on-chain per
  voucher). See the comparison table in the README.
