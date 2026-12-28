#![no_std]
// A contract ABI reads better as a flat argument list (`open(payer, signer, …)`)
// than as a bag of packed structs, so the width of `open`, `close` and
// `close_start` is intended.
#![allow(clippy::too_many_arguments)]
//! Orbit Channels — unidirectional payment channels for machine-to-machine
//! micro-payments on Stellar. Protocol `orbit-channel/2`.
//!
//! An *agent* (the payer) locks a budget in this contract. Its *session key*
//! then signs cheap, off-chain vouchers that state how much of the budget has
//! been consumed so far. The *service* (the payee) settles a voucher on-chain
//! whenever it wants, and the agent can always recover whatever the service
//! never claimed, once the channel expires.
//!
//! Property this contract guarantees:
//!   * The payee can never receive more than the agent signed for.
//!   * The agent can never claw back money the agent already signed for.
//!   * Unused budget always returns to the agent after `expires_at`, even if the
//!     service disappears — so an agent that dies can never burn its budget.
//!   * A payer cannot end a channel on its own without a waiting period: a
//!     unilateral close (`close_start`) opens a dispute window in which the
//!     payee can settle a newer voucher, and the rest is refunded only after
//!     the window has elapsed. An instant close (`close`) needs the payee's
//!     own authorisation.
//!
//! The voucher signer is an explicit, per-channel ed25519 session key that is
//! chosen at `open` time. It is deliberately *not* derived from the payer's
//! account address: the account master key may not be a usable signer (see the
//! warning in soroban-sdk's `AddressPayload`), and an agent should be able to
//! spend from a channel without holding the wallet key at all.
//!
//! Every hash is domain-separated (version tag + network id + this contract's
//! address) so a channel id or a voucher signature from another contract,
//! another network, or another protocol use can never be replayed here.

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, token, xdr::ToXdr, Address,
    Bytes, BytesN, Env,
};

/// Extend a channel record when it is touched if it is below this many ledgers.
const CHANNEL_TTL_THRESHOLD: u32 = 17_280; // ~1 day at 5s ledgers
/// Keep channel records alive for this many ledgers after the last touch.
const CHANNEL_TTL_EXTEND_TO: u32 = 518_400; // ~30 days

/// Protocol version tag mixed into the channel id.
const CHANNEL_ID_DOMAIN: &[u8] = b"orbit-channel:channel-id:v2";
/// Protocol version tag mixed into every voucher digest.
const VOUCHER_DOMAIN: &[u8] = b"orbit-channel:voucher:v2";

/// How long the payee has, after the payer starts a unilateral close, to settle
/// a newer voucher before the remaining budget can be refunded. One hour is
/// ~720 ledgers at 5s.
pub const DISPUTE_WINDOW_SECS: u64 = 3_600;

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ChannelStatus {
    Open = 0,
    /// The payee authorised a close (or a refund settled it).
    Closed = 1,
    /// The channel expired (or its dispute window elapsed) and the rest was refunded.
    Refunded = 2,
    /// The payer started a unilateral close; the dispute window is running.
    Closing = 3,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Channel {
    pub id: BytesN<32>,
    pub payer: Address,
    /// ed25519 public key allowed to sign vouchers for this channel.
    pub signer: BytesN<32>,
    pub payee: Address,
    pub token: Address,
    /// Total amount locked at open + top-ups.
    pub deposit: i128,
    /// Cumulative amount already paid out to the payee.
    pub spent: i128,
    /// Highest voucher nonce accepted so far.
    pub nonce: u64,
    pub opened_at: u64,
    pub expires_at: u64,
    /// When the dispute window of a unilateral close ends (0 while `Open`).
    pub close_until: u64,
    pub status: ChannelStatus,
}

#[contracttype]
pub enum DataKey {
    Channel(BytesN<32>),
}

#[contracterror]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    DepositTooSmall = 1,
    TtlTooShort = 2,
    ChannelAlreadyExists = 3,
    ChannelNotFound = 4,
    ChannelNotOpen = 5,
    ChannelNotExpired = 6,
    AmountExceedsDeposit = 7,
    /// A voucher must not go below what has already been paid out.
    VoucherNotIncreasing = 8,
    /// Voucher nonce must not go below the last accepted nonce.
    NonceNotIncreasing = 9,
    AmountTooSmall = 10,
    /// `refund` was called while the dispute window of `close_start` is still running.
    DisputeWindowActive = 11,
    /// `settle` was called on a `Closing` channel after its dispute window ended.
    DisputeWindowEnded = 12,
}

#[contractevent(topics = ["orbit", "opened"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChannelOpened {
    #[topic]
    pub channel_id: BytesN<32>,
    pub payer: Address,
    pub signer: BytesN<32>,
    pub payee: Address,
    pub token: Address,
    pub deposit: i128,
    pub expires_at: u64,
}

#[contractevent(topics = ["orbit", "settled"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VoucherSettled {
    #[topic]
    pub channel_id: BytesN<32>,
    pub cumulative: i128,
    pub paid: i128,
    pub nonce: u64,
}

#[contractevent(topics = ["orbit", "close_started"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloseStarted {
    #[topic]
    pub channel_id: BytesN<32>,
    pub cumulative: i128,
    pub paid: i128,
    pub close_until: u64,
}

#[contractevent(topics = ["orbit", "topped_up"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChannelToppedUp {
    #[topic]
    pub channel_id: BytesN<32>,
    pub amount: i128,
    pub deposit: i128,
}

#[contractevent(topics = ["orbit", "closed"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChannelClosed {
    #[topic]
    pub channel_id: BytesN<32>,
    pub paid: i128,
    pub refunded: i128,
}

#[contract]
pub struct OrbitChannel;

#[contractimpl]
impl OrbitChannel {
    /// Open a channel and lock `deposit` of `token` inside the contract.
    ///
    /// * `signer` — ed25519 public key whose vouchers this channel will accept
    ///   (an agent session key, not necessarily the account key).
    /// * `salt` — 32 random bytes chosen by the payer; makes channel ids unique
    ///   and unguessable, while still derivable off-chain.
    /// * `ttl_secs` — how long the payee has to settle before the payer can
    ///   reclaim the unspent budget.
    ///
    /// Returns the channel id.
    pub fn open(
        env: Env,
        payer: Address,
        signer: BytesN<32>,
        payee: Address,
        token: Address,
        deposit: i128,
        salt: BytesN<32>,
        ttl_secs: u64,
    ) -> Result<BytesN<32>, Error> {
        payer.require_auth();

        if deposit <= 0 {
            return Err(Error::DepositTooSmall);
        }
        if ttl_secs < 60 {
            return Err(Error::TtlTooShort);
        }

        let id = Self::channel_id_for(&env, &payer, &payee, &token, &salt);
        let key = DataKey::Channel(id.clone());
        if env.storage().persistent().has(&key) {
            return Err(Error::ChannelAlreadyExists);
        }

        let now = env.ledger().timestamp();
        let expires_at = now.saturating_add(ttl_secs);

        token::Client::new(&env, &token).transfer(&payer, env.current_contract_address(), &deposit);

        let channel = Channel {
            id: id.clone(),
            payer: payer.clone(),
            signer: signer.clone(),
            payee: payee.clone(),
            token: token.clone(),
            deposit,
            spent: 0,
            nonce: 0,
            opened_at: now,
            expires_at,
            close_until: 0,
            status: ChannelStatus::Open,
        };
        Self::store(&env, &channel);

        ChannelOpened {
            channel_id: id.clone(),
            payer,
            signer,
            payee,
            token,
            deposit,
            expires_at,
        }
        .publish(&env);

        Ok(id)
    }

    /// The deterministic channel id for (payer, payee, token, salt) under this
    /// contract on this network.
    ///
    /// `sha256(CHANNEL_ID_DOMAIN ‖ network_id[32] ‖ contract_xdr ‖
    /// XDR(payer) ‖ XDR(payee) ‖ XDR(token) ‖ salt[32])`
    pub fn channel_id(
        env: Env,
        payer: Address,
        payee: Address,
        token: Address,
        salt: BytesN<32>,
    ) -> BytesN<32> {
        Self::channel_id_for(&env, &payer, &payee, &token, &salt)
    }

    /// The 32-byte digest a session key must sign to authorise `cumulative`
    /// units of work at `nonce`.
    ///
    /// `sha256(VOUCHER_DOMAIN ‖ network_id[32] ‖ contract_xdr ‖ channel_id[32]
    /// ‖ cumulative_be_i128[16] ‖ nonce_be_u64[8])`
    pub fn voucher_digest(
        env: Env,
        channel_id: BytesN<32>,
        cumulative: i128,
        nonce: u64,
    ) -> BytesN<32> {
        Self::digest_for(&env, &channel_id, cumulative, nonce)
    }

    /// Pay the payee everything the voucher shows as earned but not yet paid.
    ///
    /// The payable delta is `cumulative - spent`, so settling is
    /// idempotent-safe: re-submitting an old voucher is rejected instead of
    /// double-paying. While a unilateral close is in its dispute window
    /// (`Closing`), the payee may still settle a newer voucher to collect what
    /// the payer actually signed; after the window or after a close/refund it
    /// cannot.
    pub fn settle(
        env: Env,
        channel_id: BytesN<32>,
        cumulative: i128,
        nonce: u64,
        signature: BytesN<64>,
    ) -> Result<i128, Error> {
        let mut channel = Self::load(&env, &channel_id)?;
        match channel.status {
            ChannelStatus::Open => {}
            ChannelStatus::Closing => {
                if env.ledger().timestamp() >= channel.close_until {
                    return Err(Error::DisputeWindowEnded);
                }
            }
            _ => return Err(Error::ChannelNotOpen),
        }
        if cumulative > channel.deposit {
            return Err(Error::AmountExceedsDeposit);
        }
        if cumulative <= channel.spent {
            return Err(Error::VoucherNotIncreasing);
        }
        if nonce <= channel.nonce {
            return Err(Error::NonceNotIncreasing);
        }

        Self::verify_voucher_sig(&env, &channel, &channel_id, cumulative, nonce, &signature);

        let paid = cumulative - channel.spent;
        token::Client::new(&env, &channel.token).transfer(
            &env.current_contract_address(),
            &channel.payee,
            &paid,
        );

        channel.spent = cumulative;
        channel.nonce = nonce;
        Self::store(&env, &channel);

        VoucherSettled {
            channel_id,
            cumulative,
            paid,
            nonce,
        }
        .publish(&env);

        Ok(paid)
    }

    /// Cooperative instant close: settle a final voucher and refund the rest
    /// to the payer in one call, **authorised by the payee**.
    ///
    /// Because the payee authorises it, a payer cannot use `close` to walk
    /// away from a voucher the payee is holding: the payee only signs off once
    /// it has presented its latest voucher. Anybody can relay the payee's
    /// authorisation (the caller needs no key of its own).
    ///
    /// The voucher may be the one that has already been settled (same
    /// `cumulative` and `nonce` are accepted, paying nothing extra) so the
    /// payee can finalise a channel whose state it already settled. Anything
    /// below what has been paid out is rejected, so the meter can never be
    /// rewound.
    pub fn close(
        env: Env,
        channel_id: BytesN<32>,
        cumulative: i128,
        nonce: u64,
        signature: BytesN<64>,
    ) -> Result<i128, Error> {
        let mut channel = Self::load(&env, &channel_id)?;
        if channel.status != ChannelStatus::Open && channel.status != ChannelStatus::Closing {
            return Err(Error::ChannelNotOpen);
        }
        channel.payee.require_auth();

        if cumulative > channel.deposit {
            return Err(Error::AmountExceedsDeposit);
        }
        if cumulative < channel.spent {
            return Err(Error::VoucherNotIncreasing);
        }
        if nonce < channel.nonce {
            return Err(Error::NonceNotIncreasing);
        }

        Self::verify_voucher_sig(&env, &channel, &channel_id, cumulative, nonce, &signature);

        let paid = cumulative - channel.spent;
        let refunded = channel.deposit - cumulative;
        let token_client = token::Client::new(&env, &channel.token);
        if paid > 0 {
            token_client.transfer(&env.current_contract_address(), &channel.payee, &paid);
        }
        if refunded > 0 {
            token_client.transfer(&env.current_contract_address(), &channel.payer, &refunded);
        }

        channel.spent = cumulative;
        channel.nonce = nonce;
        channel.close_until = 0;
        channel.status = ChannelStatus::Closed;
        Self::store(&env, &channel);

        ChannelClosed {
            channel_id,
            paid,
            refunded,
        }
        .publish(&env);

        Ok(refunded)
    }

    /// Payer-only unilateral close, step 1 of 2.
    ///
    /// The voucher presented here is paid out immediately (exactly like
    /// `settle`), and the channel enters `Closing` for `DISPUTE_WINDOW_SECS`.
    /// A payer holding only a stale voucher cannot cut the payee off: during
    /// the window the payee can still `settle` a newer voucher or `close` with
    /// its latest one, and the payer can reclaim the rest with `refund` only
    /// once the window has elapsed.
    ///
    /// Returns `close_until` (ledger timestamp when `refund` becomes callable).
    pub fn close_start(
        env: Env,
        channel_id: BytesN<32>,
        cumulative: i128,
        nonce: u64,
        signature: BytesN<64>,
    ) -> Result<u64, Error> {
        let mut channel = Self::load(&env, &channel_id)?;
        if channel.status != ChannelStatus::Open {
            return Err(Error::ChannelNotOpen);
        }
        channel.payer.require_auth();

        if cumulative > channel.deposit {
            return Err(Error::AmountExceedsDeposit);
        }
        if cumulative < channel.spent {
            return Err(Error::VoucherNotIncreasing);
        }
        if nonce < channel.nonce {
            return Err(Error::NonceNotIncreasing);
        }

        Self::verify_voucher_sig(&env, &channel, &channel_id, cumulative, nonce, &signature);

        let paid = cumulative - channel.spent;
        if paid > 0 {
            token::Client::new(&env, &channel.token).transfer(
                &env.current_contract_address(),
                &channel.payee,
                &paid,
            );
        }

        let close_until = env.ledger().timestamp().saturating_add(DISPUTE_WINDOW_SECS);
        channel.spent = cumulative;
        channel.nonce = nonce;
        channel.close_until = close_until;
        channel.status = ChannelStatus::Closing;
        Self::store(&env, &channel);

        CloseStarted {
            channel_id,
            cumulative,
            paid,
            close_until,
        }
        .publish(&env);

        Ok(close_until)
    }

    /// Payer-only: reclaim the unspent budget.
    ///
    /// * On an `Open` channel: only after `expires_at` (the payee had the whole
    ///   channel lifetime to settle).
    /// * On a `Closing` channel: only after the dispute window opened by
    ///   `close_start` has elapsed (`DisputeWindowActive` before that).
    pub fn refund(env: Env, channel_id: BytesN<32>) -> Result<i128, Error> {
        let mut channel = Self::load(&env, &channel_id)?;
        if channel.status != ChannelStatus::Open && channel.status != ChannelStatus::Closing {
            return Err(Error::ChannelNotOpen);
        }
        channel.payer.require_auth();

        let now = env.ledger().timestamp();
        match channel.status {
            ChannelStatus::Open => {
                if now < channel.expires_at {
                    return Err(Error::ChannelNotExpired);
                }
            }
            ChannelStatus::Closing => {
                if now < channel.close_until {
                    return Err(Error::DisputeWindowActive);
                }
            }
            _ => return Err(Error::ChannelNotOpen),
        }

        let refunded = channel.deposit - channel.spent;
        if refunded > 0 {
            token::Client::new(&env, &channel.token).transfer(
                &env.current_contract_address(),
                &channel.payer,
                &refunded,
            );
        }

        channel.close_until = 0;
        channel.status = ChannelStatus::Refunded;
        Self::store(&env, &channel);

        ChannelClosed {
            channel_id,
            paid: 0,
            refunded,
        }
        .publish(&env);

        Ok(refunded)
    }

    /// Increase the budget of an open channel.
    pub fn top_up(env: Env, channel_id: BytesN<32>, amount: i128) -> Result<i128, Error> {
        let mut channel = Self::load(&env, &channel_id)?;
        if channel.status != ChannelStatus::Open {
            return Err(Error::ChannelNotOpen);
        }
        if amount <= 0 {
            return Err(Error::AmountTooSmall);
        }
        channel.payer.require_auth();

        token::Client::new(&env, &channel.token).transfer(
            &channel.payer,
            env.current_contract_address(),
            &amount,
        );

        channel.deposit += amount;
        Self::store(&env, &channel);

        ChannelToppedUp {
            channel_id,
            amount,
            deposit: channel.deposit,
        }
        .publish(&env);

        Ok(channel.deposit)
    }

    /// Read a channel.
    pub fn get(env: Env, channel_id: BytesN<32>) -> Result<Channel, Error> {
        Self::load(&env, &channel_id)
    }

    /// How much of the deposit is still unclaimed.
    pub fn remaining(env: Env, channel_id: BytesN<32>) -> Result<i128, Error> {
        let channel = Self::load(&env, &channel_id)?;
        Ok(channel.deposit - channel.spent)
    }

    // ---------------------------------------------------------------- internals

    fn channel_id_for(
        env: &Env,
        payer: &Address,
        payee: &Address,
        token: &Address,
        salt: &BytesN<32>,
    ) -> BytesN<32> {
        let mut buf = Bytes::new(env);
        buf.append(&Bytes::from_slice(env, CHANNEL_ID_DOMAIN));
        buf.append(&Bytes::from_array(env, &env.ledger().network_id().to_array()));
        buf.append(&env.current_contract_address().to_xdr(env));
        buf.append(&payer.clone().to_xdr(env));
        buf.append(&payee.clone().to_xdr(env));
        buf.append(&token.clone().to_xdr(env));
        buf.append(&Bytes::from_array(env, &salt.to_array()));
        env.crypto().sha256(&buf).to_bytes()
    }

    fn digest_for(env: &Env, channel_id: &BytesN<32>, cumulative: i128, nonce: u64) -> BytesN<32> {
        let mut buf = Bytes::new(env);
        buf.append(&Bytes::from_slice(env, VOUCHER_DOMAIN));
        buf.append(&Bytes::from_array(env, &env.ledger().network_id().to_array()));
        buf.append(&env.current_contract_address().to_xdr(env));
        buf.append(&Bytes::from_array(env, &channel_id.to_array()));
        buf.append(&Bytes::from_array(env, &cumulative.to_be_bytes()));
        buf.append(&Bytes::from_array(env, &nonce.to_be_bytes()));
        env.crypto().sha256(&buf).to_bytes()
    }

    /// Panics (and so reverts the whole call) when the signature is not a
    /// valid ed25519 signature by `channel.signer` over the voucher digest.
    fn verify_voucher_sig(
        env: &Env,
        channel: &Channel,
        channel_id: &BytesN<32>,
        cumulative: i128,
        nonce: u64,
        signature: &BytesN<64>,
    ) {
        let digest = Self::digest_for(env, channel_id, cumulative, nonce);
        env.crypto().ed25519_verify(
            &channel.signer,
            &Bytes::from_array(env, &digest.to_array()),
            signature,
        );
    }

    fn load(env: &Env, id: &BytesN<32>) -> Result<Channel, Error> {
        env.storage()
            .persistent()
            .get(&DataKey::Channel(id.clone()))
            .ok_or(Error::ChannelNotFound)
    }

    fn store(env: &Env, channel: &Channel) {
        let key = DataKey::Channel(channel.id.clone());
        env.storage().persistent().set(&key, channel);
        env.storage()
            .persistent()
            .extend_ttl(&key, CHANNEL_TTL_THRESHOLD, CHANNEL_TTL_EXTEND_TO);
    }
}

mod test;
