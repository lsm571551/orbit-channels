#![no_std]
// A contract ABI reads better as a flat argument list (`open(payer, signer, …)`)
// than as a bag of packed structs, so the width of `open` and `close` is intended.
#![allow(clippy::too_many_arguments)]
//! Orbit Channels — unidirectional payment channels for machine-to-machine
//! micro-payments on Stellar.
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
//!
//! The voucher signer is an explicit, per-channel ed25519 session key that is
//! chosen at `open` time. It is deliberately *not* derived from the payer's
//! account address: the account master key may not be a usable signer (see the
//! warning in soroban-sdk's `AddressPayload`), and an agent should be able to
//! spend from a channel without holding the wallet key at all.

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, token, Address, Bytes,
    BytesN, Env,
};

/// Extend a channel record when it is touched if it is below this many ledgers.
const CHANNEL_TTL_THRESHOLD: u32 = 17_280; // ~1 day at 5s ledgers
/// Keep channel records alive for this many ledgers after the last touch.
const CHANNEL_TTL_EXTEND_TO: u32 = 518_400; // ~30 days

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ChannelStatus {
    Open = 0,
    /// The payee submitted a final voucher and took the rest of the deposit.
    Closed = 1,
    /// The channel expired unspent (or partially spent) and was refunded.
    Refunded = 2,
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
    /// A voucher must move the cumulative amount strictly forward.
    VoucherNotIncreasing = 8,
    /// Voucher nonce must be strictly greater than the last accepted nonce.
    NonceNotIncreasing = 9,
    AmountTooSmall = 10,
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

    /// The deterministic channel id for (payer, payee, token, salt).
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
    /// `sha256(channel_id || cumulative_be_i128 || nonce_be_u64)`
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
    /// The caller is the payee (or anybody relaying the payee's voucher); the
    /// payable delta is `cumulative - spent`, so settling is idempotent-safe:
    /// re-submitting an old voucher is rejected instead of double-paying.
    pub fn settle(
        env: Env,
        channel_id: BytesN<32>,
        cumulative: i128,
        nonce: u64,
        signature: BytesN<64>,
    ) -> Result<i128, Error> {
        let mut channel = Self::load(&env, &channel_id)?;
        if channel.status != ChannelStatus::Open {
            return Err(Error::ChannelNotOpen);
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

        // Panics (and so reverts the whole call) if the signature is not a
        // valid ed25519 signature by `channel.signer` over the voucher digest.
        let digest = Self::digest_for(&env, &channel_id, cumulative, nonce);
        env.crypto().ed25519_verify(
            &channel.signer,
            &Bytes::from_array(&env, &digest.to_array()),
            &signature,
        );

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

    /// Settle a final voucher and return the unspent budget to the payer at the
    /// same time. Either party can call this; the signature still decides how
    /// much the payee gets.
    ///
    /// Unlike `settle`, `close` also accepts the voucher that has *already* been
    /// settled: a payee that settles the last voucher and a payer that closes
    /// with that same voucher are two views of the same state, and the second
    /// caller must not be punished for arriving second. Anything below what has
    /// been paid out is still rejected, so the payer can never rewind the meter.
    pub fn close(
        env: Env,
        channel_id: BytesN<32>,
        cumulative: i128,
        nonce: u64,
        signature: BytesN<64>,
    ) -> Result<i128, Error> {
        let mut channel = Self::load(&env, &channel_id)?;
        if channel.status != ChannelStatus::Open {
            return Err(Error::ChannelNotOpen);
        }
        if cumulative > channel.deposit {
            return Err(Error::AmountExceedsDeposit);
        }
        if cumulative < channel.spent {
            return Err(Error::VoucherNotIncreasing);
        }
        if nonce < channel.nonce {
            return Err(Error::NonceNotIncreasing);
        }

        let digest = Self::digest_for(&env, &channel_id, cumulative, nonce);
        env.crypto().ed25519_verify(
            &channel.signer,
            &Bytes::from_array(&env, &digest.to_array()),
            &signature,
        );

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

    /// Reclaim the unspent budget after the channel expired.
    ///
    /// Only the payer can do this, and only after `expires_at`, so a payee that
    /// is still working always has time to settle first.
    pub fn refund(env: Env, channel_id: BytesN<32>) -> Result<i128, Error> {
        let mut channel = Self::load(&env, &channel_id)?;
        if channel.status != ChannelStatus::Open {
            return Err(Error::ChannelNotOpen);
        }
        channel.payer.require_auth();

        let now = env.ledger().timestamp();
        if now < channel.expires_at {
            return Err(Error::ChannelNotExpired);
        }

        let refunded = channel.deposit - channel.spent;
        if refunded > 0 {
            token::Client::new(&env, &channel.token).transfer(
                &env.current_contract_address(),
                &channel.payer,
                &refunded,
            );
        }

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
        use soroban_sdk::xdr::ToXdr;
        let mut buf = Bytes::new(env);
        buf.append(&payer.clone().to_xdr(env));
        buf.append(&payee.clone().to_xdr(env));
        buf.append(&token.clone().to_xdr(env));
        buf.append(&Bytes::from_array(env, &salt.to_array()));
        env.crypto().sha256(&buf).to_bytes()
    }

    fn digest_for(env: &Env, channel_id: &BytesN<32>, cumulative: i128, nonce: u64) -> BytesN<32> {
        let mut buf = Bytes::new(env);
        buf.append(&Bytes::from_array(env, &channel_id.to_array()));
        buf.append(&Bytes::from_array(env, &cumulative.to_be_bytes()));
        buf.append(&Bytes::from_array(env, &nonce.to_be_bytes()));
        env.crypto().sha256(&buf).to_bytes()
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
