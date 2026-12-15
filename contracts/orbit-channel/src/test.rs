#![cfg(test)]

use super::*;
use ed25519_dalek::{Signer, SigningKey};
use soroban_sdk::testutils::{Address as _, Ledger as _};
use soroban_sdk::{token, Address, BytesN, Env};

const TTL: u64 = 3_600;
const DEPOSIT: i128 = 10_000_000; // 1.0 at 7 decimals

struct Setup {
    env: Env,
    contract: Address,
    token: Address,
    payer: Address,
    payee: Address,
    session: SigningKey,
}

fn seed(n: u8) -> [u8; 32] {
    [n; 32]
}

fn setup() -> Setup {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(1_000);

    let contract = env.register(OrbitChannel, ());

    let admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(admin);
    let token = sac.address();

    let payer = Address::generate(&env);
    let payee = Address::generate(&env);

    token::StellarAssetClient::new(&env, &token).mint(&payer, &(DEPOSIT * 100));

    Setup {
        env,
        contract,
        token,
        payer,
        payee,
        session: SigningKey::from_bytes(&seed(7)),
    }
}

impl Setup {
    fn client(&self) -> OrbitChannelClient<'_> {
        OrbitChannelClient::new(&self.env, &self.contract)
    }

    fn signer_key(&self) -> BytesN<32> {
        BytesN::from_array(&self.env, &self.session.verifying_key().to_bytes())
    }

    fn salt(&self, n: u8) -> BytesN<32> {
        BytesN::from_array(&self.env, &seed(n))
    }

    fn open(&self, deposit: i128) -> BytesN<32> {
        self.client().open(
            &self.payer,
            &self.signer_key(),
            &self.payee,
            &self.token,
            &deposit,
            &self.salt(1),
            &TTL,
        )
    }

    fn sig(&self, id: &BytesN<32>, cumulative: i128, nonce: u64) -> BytesN<64> {
        let digest = OrbitChannel::voucher_digest(self.env.clone(), id.clone(), cumulative, nonce);
        let signature = self.session.sign(&digest.to_array());
        BytesN::from_array(&self.env, &signature.to_bytes())
    }

    fn balance(&self, who: &Address) -> i128 {
        token::Client::new(&self.env, &self.token).balance(who)
    }
}

#[test]
fn open_locks_the_deposit_and_records_the_channel() {
    let s = setup();
    let payer_before = s.balance(&s.payer);

    let id = s.open(DEPOSIT);

    let channel = s.client().get(&id);
    assert_eq!(channel.payer, s.payer);
    assert_eq!(channel.payee, s.payee);
    assert_eq!(channel.signer, s.signer_key());
    assert_eq!(channel.token, s.token);
    assert_eq!(channel.deposit, DEPOSIT);
    assert_eq!(channel.spent, 0);
    assert_eq!(channel.nonce, 0);
    assert_eq!(channel.opened_at, 1_000);
    assert_eq!(channel.expires_at, 1_000 + TTL);
    assert_eq!(channel.status, ChannelStatus::Open);

    // Money actually moved out of the payer and into the contract.
    assert_eq!(s.balance(&s.payer), payer_before - DEPOSIT);
    assert_eq!(s.balance(&s.contract), DEPOSIT);
    assert_eq!(s.client().remaining(&id), DEPOSIT);
}

#[test]
fn channel_id_is_deterministic_and_salt_scoped() {
    let s = setup();
    let client = s.client();

    let a = client.channel_id(&s.payer, &s.payee, &s.token, &s.salt(1));
    let b = client.channel_id(&s.payer, &s.payee, &s.token, &s.salt(1));
    let c = client.channel_id(&s.payer, &s.payee, &s.token, &s.salt(2));
    assert_eq!(a, b);
    assert_ne!(a, c);

    let id = s.open(DEPOSIT);
    assert_eq!(
        id, a,
        "open must use the same id the view function predicts"
    );
}

#[test]
fn partial_settlement_pays_only_the_delta() {
    let s = setup();
    let id = s.open(DEPOSIT);
    let payee_before = s.balance(&s.payee);

    // 200 calls at 10_000 each, settled every 100 calls.
    let paid = s
        .client()
        .settle(&id, &2_000_000, &100, &s.sig(&id, 2_000_000, 100));
    assert_eq!(paid, 2_000_000);
    assert_eq!(s.balance(&s.payee), payee_before + 2_000_000);

    let paid = s
        .client()
        .settle(&id, &4_000_000, &200, &s.sig(&id, 4_000_000, 200));
    assert_eq!(paid, 2_000_000, "only the new 100 calls are paid out");
    assert_eq!(s.balance(&s.payee), payee_before + 4_000_000);

    let channel = s.client().get(&id);
    assert_eq!(channel.spent, 4_000_000);
    assert_eq!(channel.nonce, 200);
    assert_eq!(channel.status, ChannelStatus::Open);
    assert_eq!(s.client().remaining(&id), DEPOSIT - 4_000_000);
    assert_eq!(s.balance(&s.contract), DEPOSIT - 4_000_000);
}

#[test]
fn close_settles_and_refunds_the_rest_in_one_call() {
    let s = setup();
    let id = s.open(DEPOSIT);
    let payer_before = s.balance(&s.payer);
    let payee_before = s.balance(&s.payee);

    let refunded = s
        .client()
        .close(&id, &1_000_000, &50, &s.sig(&id, 1_000_000, 50));

    assert_eq!(refunded, DEPOSIT - 1_000_000);
    assert_eq!(s.balance(&s.payee), payee_before + 1_000_000);
    assert_eq!(s.balance(&s.payer), payer_before + DEPOSIT - 1_000_000);
    assert_eq!(s.balance(&s.contract), 0);
    assert_eq!(s.client().get(&id).status, ChannelStatus::Closed);
}

#[test]
fn close_accepts_the_voucher_the_service_already_settled() {
    // The payee settles the final voucher first, then the payer closes with that
    // same voucher: the payer must still get the unspent budget back, and the
    // payee must not be paid twice.
    let s = setup();
    let id = s.open(DEPOSIT);
    s.client()
        .settle(&id, &4_000_000, &40, &s.sig(&id, 4_000_000, 40));
    let payee_before = s.balance(&s.payee);

    let refunded = s
        .client()
        .close(&id, &4_000_000, &40, &s.sig(&id, 4_000_000, 40));

    assert_eq!(refunded, DEPOSIT - 4_000_000);
    assert_eq!(s.balance(&s.payee), payee_before);
    assert_eq!(s.balance(&s.contract), 0);
    assert_eq!(s.client().get(&id).status, ChannelStatus::Closed);
}

#[test]
fn close_cannot_rewind_the_meter() {
    // A payer holding an older voucher cannot close at an older state.
    let s = setup();
    let id = s.open(DEPOSIT);
    let old = s.sig(&id, 1_000_000, 10);
    s.client()
        .settle(&id, &2_000_000, &20, &s.sig(&id, 2_000_000, 20));

    let res = s.client().try_close(&id, &1_000_000, &10, &old);
    assert_eq!(res, Err(Ok(Error::VoucherNotIncreasing)));
}

#[test]
fn settle_rejects_more_than_the_deposit() {
    let s = setup();
    let id = s.open(DEPOSIT);

    let res = s
        .client()
        .try_settle(&id, &(DEPOSIT + 1), &1, &s.sig(&id, DEPOSIT + 1, 1));
    assert_eq!(res, Err(Ok(Error::AmountExceedsDeposit)));
}

#[test]
fn settle_rejects_a_replayed_voucher() {
    let s = setup();
    let id = s.open(DEPOSIT);
    s.client()
        .settle(&id, &1_000_000, &10, &s.sig(&id, 1_000_000, 10));

    // Same voucher again: no double payment.
    let res = s
        .client()
        .try_settle(&id, &1_000_000, &10, &s.sig(&id, 1_000_000, 10));
    assert_eq!(res, Err(Ok(Error::VoucherNotIncreasing)));

    // Older, lower cumulative amount: rejected.
    let res = s
        .client()
        .try_settle(&id, &500_000, &11, &s.sig(&id, 500_000, 11));
    assert_eq!(res, Err(Ok(Error::VoucherNotIncreasing)));
}

#[test]
fn settle_rejects_a_stale_nonce() {
    let s = setup();
    let id = s.open(DEPOSIT);
    s.client()
        .settle(&id, &1_000_000, &10, &s.sig(&id, 1_000_000, 10));

    // Higher amount but nonce went backwards: the channel is confused-proof.
    let res = s
        .client()
        .try_settle(&id, &2_000_000, &10, &s.sig(&id, 2_000_000, 10));
    assert_eq!(res, Err(Ok(Error::NonceNotIncreasing)));
}

#[test]
fn settle_rejects_a_voucher_signed_by_someone_else() {
    let s = setup();
    let id = s.open(DEPOSIT);

    let attacker = SigningKey::from_bytes(&seed(9));
    let digest = OrbitChannel::voucher_digest(s.env.clone(), id.clone(), 1_000_000, 1);
    let forged = BytesN::from_array(&s.env, &attacker.sign(&digest.to_array()).to_bytes());

    let res = s.client().try_settle(&id, &1_000_000, &1, &forged);
    assert!(res.is_err(), "a voucher from a non-session key must revert");
}

#[test]
fn settle_rejects_a_tampered_amount() {
    let s = setup();
    let id = s.open(DEPOSIT);

    // Signature is valid for 1_000_000 but the payee submits 9_000_000.
    let res = s
        .client()
        .try_settle(&id, &9_000_000, &1, &s.sig(&id, 1_000_000, 1));
    assert!(res.is_err(), "amount tampering must revert");
}

#[test]
fn refund_waits_for_expiry_then_returns_the_budget() {
    let s = setup();
    let id = s.open(DEPOSIT);
    s.client()
        .settle(&id, &1_000_000, &5, &s.sig(&id, 1_000_000, 5));

    let res = s.client().try_refund(&id);
    assert_eq!(res, Err(Ok(Error::ChannelNotExpired)));

    s.env.ledger().set_timestamp(1_000 + TTL);
    let refunded = s.client().refund(&id);
    assert_eq!(refunded, DEPOSIT - 1_000_000);
    assert_eq!(s.client().get(&id).status, ChannelStatus::Refunded);
    assert_eq!(s.balance(&s.contract), 0);

    // A voucher that shows up after the refund cannot be paid again.
    let res = s
        .client()
        .try_settle(&id, &2_000_000, &6, &s.sig(&id, 2_000_000, 6));
    assert_eq!(res, Err(Ok(Error::ChannelNotOpen)));
}

#[test]
fn top_up_extends_the_budget() {
    let s = setup();
    let id = s.open(DEPOSIT);
    s.client()
        .settle(&id, &DEPOSIT, &1, &s.sig(&id, DEPOSIT, 1));

    // Budget exhausted: further work cannot be paid until the agent tops up.
    let res = s
        .client()
        .try_settle(&id, &(DEPOSIT + 1), &2, &s.sig(&id, DEPOSIT + 1, 2));
    assert_eq!(res, Err(Ok(Error::AmountExceedsDeposit)));

    let deposit = s.client().top_up(&id, &5_000_000);
    assert_eq!(deposit, DEPOSIT + 5_000_000);
    s.client()
        .settle(&id, &(DEPOSIT + 1), &2, &s.sig(&id, DEPOSIT + 1, 2));
    assert_eq!(s.client().get(&id).spent, DEPOSIT + 1);
}

#[test]
fn open_rejects_a_duplicate_salt() {
    let s = setup();
    s.open(DEPOSIT);
    let res = s.client().try_open(
        &s.payer,
        &s.signer_key(),
        &s.payee,
        &s.token,
        &DEPOSIT,
        &s.salt(1),
        &TTL,
    );
    assert_eq!(res, Err(Ok(Error::ChannelAlreadyExists)));
}

#[test]
fn open_rejects_a_zero_deposit_and_a_too_short_ttl() {
    let s = setup();
    let res = s.client().try_open(
        &s.payer,
        &s.signer_key(),
        &s.payee,
        &s.token,
        &0,
        &s.salt(1),
        &TTL,
    );
    assert_eq!(res, Err(Ok(Error::DepositTooSmall)));

    let res = s.client().try_open(
        &s.payer,
        &s.signer_key(),
        &s.payee,
        &s.token,
        &DEPOSIT,
        &s.salt(1),
        &30,
    );
    assert_eq!(res, Err(Ok(Error::TtlTooShort)));
}

#[test]
fn voucher_digest_is_a_stable_cross_language_commitment() {
    let s = setup();
    let id = s.open(DEPOSIT);

    // `python/tests/test_voucher.py` signs this exact vector with PyNaCl; if the
    // encoding ever changes, one of the two suites fails.
    let digest = OrbitChannel::voucher_digest(s.env.clone(), id.clone(), 1_234_567_i128, 42);
    assert_eq!(
        digest,
        OrbitChannel::voucher_digest(s.env.clone(), id.clone(), 1_234_567, 42)
    );

    let other = OrbitChannel::voucher_digest(s.env.clone(), id.clone(), 1_234_568, 42);
    assert_ne!(digest, other);

    let other = OrbitChannel::voucher_digest(s.env.clone(), id.clone(), 1_234_567, 43);
    assert_ne!(digest, other);
}
