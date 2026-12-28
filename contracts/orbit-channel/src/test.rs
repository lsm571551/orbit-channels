#![cfg(test)]
extern crate std;

use super::*;
use ed25519_dalek::{Signer, SigningKey};
use soroban_sdk::testutils::{Address as _, Ledger as _, MockAuth, MockAuthInvoke};
use soroban_sdk::{token, vec, Address, BytesN, Env, IntoVal};

const TTL: u64 = 3_600;
const DEPOSIT: i128 = 10_000_000; // 1.0 tUSDC at 7 decimals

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
        let digest = self.client().voucher_digest(id, &cumulative, &nonce);
        let signature = self.session.sign(&digest.to_array());
        BytesN::from_array(&self.env, &signature.to_bytes())
    }

    fn balance(&self, who: &Address) -> i128 {
        token::Client::new(&self.env, &self.token).balance(who)
    }

    /// Restrict the next invocation to the given address authorising exactly
    /// `fn_name(args)` on this contract.
    fn auth_as(&self, address: &Address, fn_name: &str, args: soroban_sdk::Vec<soroban_sdk::Val>) {
        self.env.mock_auths(&[MockAuth {
            address,
            invoke: &MockAuthInvoke {
                contract: &self.contract,
                fn_name,
                args,
                sub_invokes: &[],
            },
        }]);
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
    assert_eq!(channel.close_until, 0);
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
fn channel_id_is_scoped_to_the_contract_address() {
    // P0-3: two deployments of the same code with the same payer, payee,
    // token and salt must not share a channel id.
    let s = setup();
    let second_contract = s.env.register(OrbitChannel, ());
    let second = OrbitChannelClient::new(&s.env, &second_contract);

    let id_a = s.open(DEPOSIT);
    let id_b = second.open(
        &s.payer,
        &s.signer_key(),
        &s.payee,
        &s.token,
        &DEPOSIT,
        &s.salt(1),
        &TTL,
    );
    assert_ne!(
        id_a, id_b,
        "channel id must include the contract address"
    );
    assert_ne!(
        second.channel_id(&s.payer, &s.payee, &s.token, &s.salt(1)),
        id_a
    );
}

#[test]
fn channel_id_is_scoped_to_the_network_id() {
    let s = setup();
    let on_test = s.client().channel_id(&s.payer, &s.payee, &s.token, &s.salt(1));
    s.env.ledger().set_network_id([9u8; 32]);
    let on_other = s.client().channel_id(&s.payer, &s.payee, &s.token, &s.salt(1));
    assert_ne!(on_test, on_other, "channel id must include the network id");
}

#[test]
fn voucher_digest_is_scoped_to_the_contract_address() {
    // P0-3: a signature over (channel_id, cumulative, nonce) must not be
    // reusable on another deployment of the contract.
    let s = setup();
    let second_contract = s.env.register(OrbitChannel, ());
    let second = OrbitChannelClient::new(&s.env, &second_contract);

    let id = s.open(DEPOSIT);
    let digest_a = s.client().voucher_digest(&id, &1_000_000, &10);
    let digest_b = second.voucher_digest(&id, &1_000_000, &10);
    assert_ne!(digest_a, digest_b);

    // Signing the digest of deployment A and presenting it to deployment B
    // (opened with the same parameters) must fail.
    let sig_on_a = s.sig(&id, 1_000_000, 10);
    let id_b = second.channel_id(&s.payer, &s.payee, &s.token, &s.salt(1));
    let res = second.try_settle(&id_b, &1_000_000, &10, &sig_on_a);
    assert!(res.is_err());
    // And the channel id of A does not even exist on B.
    let res = second.try_settle(&id, &1_000_000, &10, &sig_on_a);
    assert_eq!(res, Err(Ok(Error::ChannelNotFound)));
}

#[test]
fn voucher_digest_is_scoped_to_the_network_id() {
    let s = setup();
    let id = s.open(DEPOSIT);

    // A voucher signed while the contract saw the default network id...
    let sig_on_old_network = s.sig(&id, 1_000_000, 10);
    // ...is not valid once the same contract address lives on another network.
    s.env.ledger().set_network_id([9u8; 32]);
    let res = s
        .client()
        .try_settle(&id, &1_000_000, &10, &sig_on_old_network);
    assert!(res.is_err(), "cross-network replay must fail");

    // Re-signing over the new network's digest works.
    let sig = s.sig(&id, 1_000_000, 10);
    let paid = s.client().settle(&id, &1_000_000, &10, &sig);
    assert_eq!(paid, 1_000_000);
}

#[test]
fn voucher_digest_layout_is_domain_separated() {

    let s = setup();
    let id = s.open(DEPOSIT);
    let cumulative = 1_234_567_i128;
    let nonce = 42_u64;
    let digest = s.client().voucher_digest(&id, &cumulative, &nonce);

    // Independent re-implementation of the documented layout
    // (docs/PROTOCOL.md §2, python/orbit_channels/voucher.py).
    let mut buf = Bytes::new(&s.env);
    buf.append(&Bytes::from_slice(&s.env, b"orbit-channel:voucher:v2"));
    buf.append(&Bytes::from_array(
        &s.env,
        &s.env.ledger().network_id().to_array(),
    ));
    buf.append(&s.contract.clone().to_xdr(&s.env));
    buf.append(&Bytes::from_array(&s.env, &id.to_array()));
    buf.append(&Bytes::from_array(&s.env, &cumulative.to_be_bytes()));
    buf.append(&Bytes::from_array(&s.env, &nonce.to_be_bytes()));
    assert_eq!(digest, s.env.crypto().sha256(&buf).to_bytes());

    // The domain voucher_digest must not equal a bare
    // sha256(channel_id ‖ cumulative ‖ nonce) digest (the v1 encoding).
    let mut bare = Bytes::new(&s.env);
    bare.append(&Bytes::from_array(&s.env, &id.to_array()));
    bare.append(&Bytes::from_array(&s.env, &cumulative.to_be_bytes()));
    bare.append(&Bytes::from_array(&s.env, &nonce.to_be_bytes()));
    assert_ne!(digest, s.env.crypto().sha256(&bare).to_bytes());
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
fn close_requires_the_payee_authorisation() {
    // P0-2: the payer alone must not be able to call `close`.
    let s = setup();
    let id = s.open(DEPOSIT);
    let cumulative = 1_000_000_i128;
    let nonce = 50_u64;
    let sig = s.sig(&id, cumulative, nonce);

    // Only the payer authorises this call.
    let args = vec![
        &s.env,
        id.clone().into_val(&s.env),
        cumulative.into_val(&s.env),
        nonce.into_val(&s.env),
        sig.clone().into_val(&s.env),
    ];
    s.auth_as(&s.payer, "close", args);
    let res = s.client().try_close(&id, &cumulative, &nonce, &sig);
    assert!(
        res.is_err(),
        "close must fail without the payee's authorisation"
    );
    assert_eq!(
        s.client().get(&id).status,
        ChannelStatus::Open,
        "a failed close must not change the channel"
    );

    // The payee's own authorisation is accepted.
    let args = vec![
        &s.env,
        id.clone().into_val(&s.env),
        cumulative.into_val(&s.env),
        nonce.into_val(&s.env),
        sig.clone().into_val(&s.env),
    ];
    s.auth_as(&s.payee, "close", args);
    let refunded = s.client().close(&id, &cumulative, &nonce, &sig);
    assert_eq!(refunded, DEPOSIT - cumulative);
    assert_eq!(s.client().get(&id).status, ChannelStatus::Closed);
}

#[test]
fn close_start_requires_the_payer_authorisation() {
    let s = setup();
    let id = s.open(DEPOSIT);
    let cumulative = 1_000_000_i128;
    let nonce = 50_u64;
    let sig = s.sig(&id, cumulative, nonce);

    // Only the payee authorises: close_start must refuse.
    let args = vec![
        &s.env,
        id.clone().into_val(&s.env),
        cumulative.into_val(&s.env),
        nonce.into_val(&s.env),
        sig.clone().into_val(&s.env),
    ];
    s.auth_as(&s.payee, "close_start", args);
    let res = s.client().try_close_start(&id, &cumulative, &nonce, &sig);
    assert!(res.is_err());
    assert_eq!(s.client().get(&id).status, ChannelStatus::Open);

    // The payer's authorisation works.
    let args = vec![
        &s.env,
        id.clone().into_val(&s.env),
        cumulative.into_val(&s.env),
        nonce.into_val(&s.env),
        sig.clone().into_val(&s.env),
    ];
    s.auth_as(&s.payer, "close_start", args);
    let close_until = s.client().close_start(&id, &cumulative, &nonce, &sig);
    assert_eq!(close_until, 1_000 + DISPUTE_WINDOW_SECS);
    assert_eq!(s.client().get(&id).status, ChannelStatus::Closing);
}

#[test]
fn close_accepts_the_voucher_the_service_already_settled() {
    // The payee settles the final voucher first, then closes with that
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
fn stale_voucher_close_is_neutralised_by_the_dispute_window() {
    // P0-2 regression: 200 calls (0.2 tUSDC) are signed; the service has only
    // settled the first 40 (0.04 tUSDC). The payer tries to leave with the old
    // voucher from call 40. It can only open a dispute window, within which the
    // service settles the latest voucher for the full 2_000_000.
    let s = setup();
    let id = s.open(DEPOSIT);
    assert_eq!(s.balance(&s.contract), DEPOSIT);

    s.client()
        .settle(&id, &400_000, &40, &s.sig(&id, 400_000, 40));
    assert_eq!(s.balance(&s.payee), 400_000);

    // The payer starts a unilateral close with the stale voucher (40 of 200).
    let close_until = s
        .client()
        .close_start(&id, &400_000, &40, &s.sig(&id, 400_000, 40));
    assert_eq!(close_until, 1_000 + DISPUTE_WINDOW_SECS);
    assert_eq!(s.client().get(&id).status, ChannelStatus::Closing);
    assert_eq!(
        s.balance(&s.payee),
        400_000,
        "the stale voucher pays nothing new"
    );

    // The payer cannot refund while the window is running.
    let res = s.client().try_refund(&id);
    assert_eq!(res, Err(Ok(Error::DisputeWindowActive)));

    // The service settles its latest voucher (200 calls) during the window.
    let paid = s
        .client()
        .settle(&id, &2_000_000, &200, &s.sig(&id, 2_000_000, 200));
    assert_eq!(paid, 1_600_000);
    assert_eq!(s.balance(&s.payee), 2_000_000, "the service got everything it earned");
    assert_eq!(s.client().get(&id).status, ChannelStatus::Closing);

    // Still inside the window: no refund yet.
    let res = s.client().try_refund(&id);
    assert_eq!(res, Err(Ok(Error::DisputeWindowActive)));

    // After the window, the payer gets back only what was never spent.
    s.env.ledger().set_timestamp(close_until);
    let refunded = s.client().refund(&id);
    assert_eq!(refunded, 8_000_000);
    assert_eq!(s.balance(&s.payer), DEPOSIT * 100 - 2_000_000);
    assert_eq!(s.balance(&s.contract), 0);
    assert_eq!(s.client().get(&id).status, ChannelStatus::Refunded);

    // A voucher that shows up after the refund cannot be paid again.
    let res = s
        .client()
        .try_settle(&id, &3_000_000, &300, &s.sig(&id, 3_000_000, 300));
    assert_eq!(res, Err(Ok(Error::ChannelNotOpen)));
}

#[test]
fn cooperative_close_start_and_payee_close_finalises_immediately() {
    // The honest flow: the agent starts a close with its last voucher (which
    // pays the payee at once) and the payee finalises with a payee-authorised
    // close, returning the remainder without waiting for the window.
    let s = setup();
    let id = s.open(DEPOSIT);
    let voucher = s.sig(&id, 2_000_000, 200);

    let close_until = s.client().close_start(&id, &2_000_000, &200, &voucher);
    assert_eq!(s.balance(&s.payee), 2_000_000, "close_start settles like settle");
    assert_eq!(s.client().get(&id).status, ChannelStatus::Closing);
    assert_eq!(s.client().get(&id).close_until, close_until);

    let refunded = s.client().close(&id, &2_000_000, &200, &voucher);
    assert_eq!(refunded, 8_000_000);
    assert_eq!(s.balance(&s.payee), 2_000_000);
    assert_eq!(s.balance(&s.payer), DEPOSIT * 100 - 2_000_000);
    assert_eq!(s.client().get(&id).status, ChannelStatus::Closed);
    assert_eq!(s.client().get(&id).close_until, 0);
}

#[test]
fn settle_is_rejected_after_the_dispute_window_ends() {
    let s = setup();
    let id = s.open(DEPOSIT);
    let close_until = s
        .client()
        .close_start(&id, &10_000, &1, &s.sig(&id, 10_000, 1));
    assert_eq!(s.balance(&s.payee), 10_000);

    // The payee waited too long: after the window its newer voucher is dead.
    s.env.ledger().set_timestamp(close_until);
    let res = s
        .client()
        .try_settle(&id, &2_000_000, &200, &s.sig(&id, 2_000_000, 200));
    assert_eq!(res, Err(Ok(Error::DisputeWindowEnded)));

    let refunded = s.client().refund(&id);
    assert_eq!(refunded, DEPOSIT - 10_000);
    assert_eq!(s.client().get(&id).status, ChannelStatus::Refunded);
}

#[test]
fn close_start_cannot_rewind_or_exceed_the_deposit() {
    let s = setup();
    let id = s.open(DEPOSIT);
    s.client()
        .settle(&id, &2_000_000, &20, &s.sig(&id, 2_000_000, 20));

    let res = s
        .client()
        .try_close_start(&id, &1_000_000, &10, &s.sig(&id, 1_000_000, 10));
    assert_eq!(res, Err(Ok(Error::VoucherNotIncreasing)));

    let res = s.client().try_close_start(
        &id,
        &(DEPOSIT + 1),
        &21,
        &s.sig(&id, DEPOSIT + 1, 21),
    );
    assert_eq!(res, Err(Ok(Error::AmountExceedsDeposit)));

    let res = s
        .client()
        .try_close_start(&id, &2_500_000, &19, &s.sig(&id, 2_500_000, 19));
    assert_eq!(res, Err(Ok(Error::NonceNotIncreasing)));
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
    let digest = s.client().voucher_digest(&id, &1_000_000, &1);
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

    // `python/tests/test_voucher.py` signs the same documented layout with
    // PyNaCl; if the encoding ever changes, one of the two suites fails.
    let digest = s.client().voucher_digest(&id, &1_234_567_i128, &42);
    assert_eq!(
        digest,
        s.client().voucher_digest(&id, &1_234_567, &42)
    );

    let other = s.client().voucher_digest(&id, &1_234_568, &42);
    assert_ne!(digest, other);

    let other = s.client().voucher_digest(&id, &1_234_567, &43);
    assert_ne!(digest, other);
}

#[test]
fn cross_language_vector_matches_python() {
    // python/tests/test_voucher.py::CrossLanguageVectorTest checks the same
    // vector with PyNaCl. If either side changes its encoding, one of the two
    // suites fails.
    let s = setup();
    let id = s.open(DEPOSIT);
    assert_eq!(
        hex32(&s.env.ledger().network_id()),
        "0000000000000000000000000000000000000000000000000000000000000000"
    );
    assert_eq!(
        hex32(&id),
        "4f790e6aecf601b5b195b9fa06ecdf274f61d849b90b70225dc319b85df92192"
    );
    let digest = s.client().voucher_digest(&id, &1_234_567_i128, &42);
    assert_eq!(
        hex32(&digest),
        "a7bca581b49f322195e3b2aa523c6d588a992665c088f0fadb88cdb29705158e"
    );
}

fn hex32(value: &BytesN<32>) -> std::string::String {
    value
        .to_array()
        .iter()
        .map(|b| std::format!("{:02x}", b))
        .collect()
}
