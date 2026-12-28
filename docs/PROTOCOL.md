# Orbit Channels — protocol

Version `orbit-channel/1`. Everything here is implemented by
`python/orbit_channels/` (client + service) and enforced by
`contracts/orbit-channel/` (chain).

> **Known v1 limitations (fixed on branch `feat/p0-hardening`, PR, not yet
> redeployed).** (P0-2) `close` is callable by the payer and accepts an
> already-settled voucher, so a payer can end the channel on a stale voucher
> and leave the service the unstated delta. (P0-3) `channel_id` and the voucher
> digest contain no version tag, network id or contract address, so the same
> inputs on another deployment or network give the same id and signatures. The
> v2 branch replaces `close` with payee-authorised `close` + payer-only
> `close_start` → 3,600 s dispute window → `refund`, and hashes the version
> tag, network id and contract address into both. See the v2 `docs/PROTOCOL.md`
> on that branch.

## 1. Channel identity

```
channel_id = sha256( ScVal(payer) ‖ ScVal(payee) ‖ ScVal(token) ‖ salt[32] )
```

`ScVal(addr)` is the XDR encoding of the address as a Soroban value (this is what
`soroban_sdk::xdr::ToXdr` produces), and `salt` is 32 random bytes chosen by the
payer. Because the id is derived and not random, the same payer can pre-compute
and re-open a channel after a failed attempt, and a service can confirm that a
channel id it is handed really names it as the payee. The contract exposes this
as a read-only function (`channel_id`) so nobody has to reimplement it off-chain.

## 2. Vouchers

```
digest    = sha256( channel_id[32] ‖ cumulative_i128_big_endian[16] ‖ nonce_u64_big_endian[8] )
signature = ed25519_sign(session_key, digest)          # 64 bytes
```

* `cumulative` is the total amount the agent authorises for the whole channel,
  **not** the amount for one request. Settlement pays `cumulative − spent`.
* `nonce` is a strictly increasing counter. It exists so that two vouchers with
  the same cumulative amount can never be confused, and so that out-of-order
  delivery (an old voucher arriving after a newer one) is rejected rather than
  silently honoured.
* The session key is an ed25519 key chosen when the channel is opened. It is
  *not* the wallet key, and it is not derived from the payer's account address —
  the contract stores it explicitly.

The contract exposes `voucher_digest(channel_id, cumulative, nonce)` so a
third-party implementation can check its own encoding against the chain.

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
    "contract": "CARURN…",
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

Amounts are strings of integer base units (7 decimals for a Stellar Asset
Contract by default). `amount` is the price of the request that was refused;
`min_deposit` is the smallest channel the service will accept.

### 3.2 Payment

```http
X-Orbit-Voucher: 31f2090e…ba76:20000:2:9f86d081…b7c1
```

Four colon-separated fields: `channel_id_hex`, `cumulative`, `nonce`,
`signature_hex`.

The service accepts the voucher when **all** of the following hold:

| check | rejection code |
|---|---|
| a voucher header is present | `payment_required` |
| the channel exists and its payee is this service | `wrong_payee` |
| the channel's token is the priced token | `wrong_token` |
| the channel is `Open` | `channel_closed` |
| `expires_at >= now` | `channel_expired` |
| `cumulative <= deposit` | `exceeds_deposit` |
| the signature verifies against the channel's session key | `bad_signature` |
| `nonce` advanced past the last accepted nonce | `stale_nonce` |
| `cumulative` advanced by at least `amount` | `underpaid_voucher` / `stale_voucher` |

On success the response carries:

```http
X-Orbit-Channel: 31f2090e…ba76
X-Orbit-Cumulative: 20000
X-Orbit-Remaining: 9980000
X-Orbit-Requests: 2
```

## 4. Contract interface

| function | who calls it | effect |
|---|---|---|
| `open(payer, signer, payee, token, deposit, salt, ttl_secs) -> BytesN<32>` | payer | locks `deposit`, returns `channel_id`; `ttl_secs >= 60` |
| `channel_id(payer, payee, token, salt) -> BytesN<32>` | anyone | derived id (read-only) |
| `voucher_digest(channel_id, cumulative, nonce) -> BytesN<32>` | anyone | digest a session key must sign |
| `settle(channel_id, cumulative, nonce, signature) -> i128` | anyone holding a voucher | pays `cumulative − spent` to the payee |
| `close(channel_id, cumulative, nonce, signature) -> i128` | agent or service | final settle + refunds the rest; also accepts the voucher that was already settled (nothing extra is paid) |
| `refund(channel_id) -> i128` | payer | after `expires_at`, returns the unspent deposit |
| `top_up(channel_id, amount) -> i128` | payer | raises the budget of an open channel |
| `get(channel_id) -> Channel` | anyone | full channel record |
| `remaining(channel_id) -> i128` | anyone | `deposit − spent` |

### Errors

| code | name | meaning |
|---|---|---|
| 1 | `DepositTooSmall` | `deposit <= 0` |
| 2 | `TtlTooShort` | `ttl_secs < 60` |
| 3 | `ChannelAlreadyExists` | that `(payer, payee, token, salt)` is already used |
| 4 | `ChannelNotFound` | unknown id |
| 5 | `ChannelNotOpen` | already closed or refunded |
| 6 | `ChannelNotExpired` | `refund` called before `expires_at` |
| 7 | `AmountExceedsDeposit` | voucher larger than the budget |
| 8 | `VoucherNotIncreasing` | `cumulative <= spent` (replay) |
| 9 | `NonceNotIncreasing` | `nonce <= last nonce` |
| 10 | `AmountTooSmall` | `top_up` with a non-positive amount |

A voucher signed by the wrong key, or with a tampered amount, makes
`ed25519_verify` panic and revert the whole call — an invalid signature is never
a partial success.

### Events

```
orbit / opened     { channel_id, payer, signer, payee, token, deposit, expires_at }
orbit / settled    { channel_id, cumulative, paid, nonce }
orbit / topped_up  { channel_id, amount, deposit }
orbit / closed     { channel_id, paid, refunded }
```

`channel_id` is a topic in every event, so an indexer can follow one channel with
a single filter.

## 5. Timelines

```
t0            open()                 deposit locked, expires_at = t0 + ttl
t0 … t1       requests               one voucher each, verified offline
t1            settle()               batched payout to the payee
t1            close()                final vouchers + refund to the payer
t0 + ttl      refund()               payer's escape hatch if the service stopped
```

`ttl` is the only timing assumption. The service should settle (or at least keep
its latest voucher) before `expires_at`; the agent should choose a `ttl` longer
than the longest expected job.

## 6. Interaction with x402

The 402 handshake is deliberately shaped like x402 so that a service can support
both: answer `402` with an x402 `accepts` entry *and* an Orbit challenge, and let
the client choose. The difference is only in what the payment proves — a
transaction hash (x402) versus a signed cumulative voucher (Orbit).
