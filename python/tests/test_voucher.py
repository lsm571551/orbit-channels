"""Unit tests that need no network: pure voucher maths, domain separation and encoding."""

import hashlib
import unittest

import nacl.signing

from orbit_channels.keys import (
    address_from_seed,
    address_of,
    public_key_bytes,
    secret_seed,
    strkey_decode,
    strkey_encode,
)
from orbit_channels.protocol import HEADER, Challenge, PaywallError, Price, Voucher
from orbit_channels.voucher import (
    DOMAIN_CHANNEL_ID,
    DOMAIN_VOUCHER,
    channel_id_for,
    network_id_for,
    scval_address_xdr,
    sign_voucher,
    verify_voucher,
    voucher_digest,
)

CHANNEL_ID = bytes.fromhex("ab" * 32)
SEED = bytes.fromhex("11" * 32)
CONTRACT = strkey_encode(2 << 3, bytes.fromhex("cc" * 32))
OTHER_CONTRACT = strkey_encode(2 << 3, bytes.fromhex("dd" * 32))
TESTNET_NETWORK_ID = network_id_for("testnet")
MAINNET_NETWORK_ID = network_id_for("public")


class DomainTest(unittest.TestCase):
    def test_network_ids_match_stellar(self):
        self.assertEqual(
            network_id_for("testnet").hex(),
            "cee0302d59844d32bdca915c8203dd44b33fbb7edc19051ea37abedf28ecd472",
        )
        self.assertEqual(
            network_id_for("public").hex(),
            "7ac33997544e3175d266bd022439b22cdb16508c01163f26e5cb2a3e1045a979",
        )
        self.assertEqual(network_id_for("mainnet"), MAINNET_NETWORK_ID)
        # A raw passphrase is hashed as-is; raw 32 bytes are taken verbatim.
        self.assertEqual(
            network_id_for("Test SDF Network ; September 2015"), TESTNET_NETWORK_ID
        )
        self.assertEqual(network_id_for(b"\x00" * 32), b"\x00" * 32)
        with self.assertRaises(ValueError):
            network_id_for(b"short")

    def test_scval_address_xdr_layout(self):
        contract = scval_address_xdr(CONTRACT)
        account = scval_address_xdr(address_from_seed(SEED))
        self.assertEqual(len(contract), 40)
        self.assertEqual(contract[:8], bytes.fromhex("0000001200000001"))
        self.assertEqual(len(account), 44)
        self.assertEqual(account[:12], bytes.fromhex("000000120000000000000000"))


class DigestTest(unittest.TestCase):
    def digest(self, channel_id=CHANNEL_ID, cumulative=1_234_567, nonce=42, **kw):
        return voucher_digest(
            channel_id,
            cumulative,
            nonce,
            contract_id=kw.get("contract_id", CONTRACT),
            network_id=kw.get("network_id", TESTNET_NETWORK_ID),
        )

    def test_layout_is_domain_tag_network_contract_channel_amount_nonce(self):
        expected = hashlib.sha256(
            DOMAIN_VOUCHER
            + TESTNET_NETWORK_ID
            + scval_address_xdr(CONTRACT)
            + CHANNEL_ID
            + (1_234_567).to_bytes(16, "big", signed=True)
            + (42).to_bytes(8, "big")
        ).digest()
        self.assertEqual(self.digest(), expected)
        self.assertEqual(len(self.digest()), 32)

    def test_is_not_the_undomained_v1_digest(self):
        v1 = hashlib.sha256(
            CHANNEL_ID + (1_234_567).to_bytes(16, "big", signed=True) + (42).to_bytes(8, "big")
        ).digest()
        self.assertNotEqual(self.digest(), v1)

    def test_amount_and_nonce_both_change_the_digest(self):
        base = self.digest()
        self.assertNotEqual(base, self.digest(cumulative=1_234_568))
        self.assertNotEqual(base, self.digest(nonce=43))

    def test_contract_and_network_change_the_digest(self):
        base = self.digest()
        self.assertNotEqual(base, self.digest(contract_id=OTHER_CONTRACT))
        self.assertNotEqual(base, self.digest(network_id=MAINNET_NETWORK_ID))

    def test_rejects_bad_input(self):
        with self.assertRaises(ValueError):
            voucher_digest(
                b"too-short", 1, 1, contract_id=CONTRACT, network_id=TESTNET_NETWORK_ID
            )
        with self.assertRaises(ValueError):
            self.digest(cumulative=-1)


class CrossLanguageVectorTest(unittest.TestCase):
    """The exact vector printed by the Rust contract test `tmp_print_vector`.

    Rust (soroban-sdk test env, network id = 32 zero bytes):
      contract hash 000…001, payer 000…004, payee 000…005,
      token 692c360a04a982db02db346a106cbf008ad9e058c384bdaaf77bc0c48799b3a4,
      salt = 0x01 * 32
      -> channel_id 4f790e6aecf601b5b195b9fa06ecdf274f61d849b90b70225dc319b85df92192
      -> voucher_digest(1_234_567, 42)
         = a7bca581b49f322195e3b2aa523c6d588a992665c088f0fadb88cdb29705158e

    If either implementation changes its encoding, this test fails.
    """

    def test_matches_rust_contract_vector(self):
        contract = strkey_encode(2 << 3, (1).to_bytes(32, "big"))
        # In the soroban test environment Address::generate() yields contract
        # addresses (C...), hence 2 << 3 for payer and payee too.
        payer = strkey_encode(2 << 3, (4).to_bytes(32, "big"))
        payee = strkey_encode(2 << 3, (5).to_bytes(32, "big"))
        token = strkey_encode(
            2 << 3,
            bytes.fromhex("692c360a04a982db02db346a106cbf008ad9e058c384bdaaf77bc0c48799b3a4"),
        )
        network_id = b"\x00" * 32
        salt = b"\x01" * 32

        channel_id = channel_id_for(
            payer, payee, token, salt, contract_id=contract, network_id=network_id
        )
        self.assertEqual(
            channel_id.hex(),
            "4f790e6aecf601b5b195b9fa06ecdf274f61d849b90b70225dc319b85df92192",
        )
        digest = voucher_digest(
            channel_id, 1_234_567, 42, contract_id=contract, network_id=network_id
        )
        self.assertEqual(
            digest.hex(),
            "a7bca581b49f322195e3b2aa523c6d588a992665c088f0fadb88cdb29705158e",
        )

    def test_channel_id_is_scoped_to_contract_and_network(self):
        payer = address_from_seed(bytes.fromhex("55" * 32))
        payee = address_from_seed(bytes.fromhex("44" * 32))
        token = CONTRACT
        salt = b"\x02" * 32
        base = channel_id_for(
            payer, payee, token, salt, contract_id=CONTRACT, network_id=TESTNET_NETWORK_ID
        )
        other_contract = channel_id_for(
            payer,
            payee,
            token,
            salt,
            contract_id=OTHER_CONTRACT,
            network_id=TESTNET_NETWORK_ID,
        )
        other_network = channel_id_for(
            payer, payee, token, salt, contract_id=CONTRACT, network_id=MAINNET_NETWORK_ID
        )
        self.assertNotEqual(base, other_contract)
        self.assertNotEqual(base, other_network)
        self.assertEqual(len(base), 32)


class SignTest(unittest.TestCase):
    def setUp(self):
        self.key = nacl.signing.SigningKey(SEED)
        self.public = bytes(self.key.verify_key)

    def sign(self, **kw):
        return sign_voucher(
            kw.get("key", self.key),
            CHANNEL_ID,
            5_000,
            5,
            contract_id=kw.get("contract_id", CONTRACT),
            network_id=kw.get("network_id", TESTNET_NETWORK_ID),
        )

    def test_round_trip(self):
        signature = self.sign()
        self.assertEqual(len(signature), 64)
        self.assertTrue(
            verify_voucher(
                self.public,
                CHANNEL_ID,
                5_000,
                5,
                signature,
                contract_id=CONTRACT,
                network_id=TESTNET_NETWORK_ID,
            )
        )

    def test_tampering_is_detected(self):
        signature = self.sign()
        self.assertFalse(
            verify_voucher(
                self.public, CHANNEL_ID, 50_000, 5, signature,
                contract_id=CONTRACT, network_id=TESTNET_NETWORK_ID,
            )
        )
        self.assertFalse(
            verify_voucher(
                self.public, CHANNEL_ID, 5_000, 6, signature,
                contract_id=CONTRACT, network_id=TESTNET_NETWORK_ID,
            )
        )
        other = bytes(nacl.signing.SigningKey(bytes.fromhex("22" * 32)).verify_key)
        self.assertFalse(
            verify_voucher(
                other, CHANNEL_ID, 5_000, 5, signature,
                contract_id=CONTRACT, network_id=TESTNET_NETWORK_ID,
            )
        )

    def test_signature_does_not_transfer_to_another_contract_or_network(self):
        signature = self.sign()
        # Another contract deployment: same channel id bytes, different contract.
        self.assertFalse(
            verify_voucher(
                self.public, CHANNEL_ID, 5_000, 5, signature,
                contract_id=OTHER_CONTRACT, network_id=TESTNET_NETWORK_ID,
            )
        )
        # Another network: same contract and channel id bytes, different network.
        self.assertFalse(
            verify_voucher(
                self.public, CHANNEL_ID, 5_000, 5, signature,
                contract_id=CONTRACT, network_id=MAINNET_NETWORK_ID,
            )
        )

    def test_signatures_are_deterministic(self):
        self.assertEqual(self.sign(), self.sign())


class StrkeyTest(unittest.TestCase):
    def test_account_round_trip(self):
        key = nacl.signing.SigningKey(SEED)
        address = address_from_seed(SEED)
        self.assertTrue(address.startswith("G"))
        self.assertEqual(len(address), 56)
        version, payload = strkey_decode(address)
        self.assertEqual(version, 6 << 3)
        self.assertEqual(payload, bytes(key.verify_key))
        self.assertEqual(public_key_bytes(address), bytes(key.verify_key))

    def test_secret_round_trip(self):
        seed = bytes.fromhex("33" * 32)
        secret = strkey_encode(18 << 3, seed)
        self.assertTrue(secret.startswith("S"))
        self.assertEqual(secret_seed(secret), seed)

    def test_contract_round_trip(self):
        contract = strkey_encode(2 << 3, bytes.fromhex("44" * 32))
        self.assertTrue(contract.startswith("C"))
        self.assertEqual(strkey_decode(contract), (2 << 3, bytes.fromhex("44" * 32)))

    def test_matches_real_stellar_strkeys(self):
        # Locked against the deployed testnet addresses (deployments/testnet.json).
        payee = "GDDH42SHMTZZKQ77FQIZ4PRQJU6AZ2NFHKJ2EALOED63RI2UZVX33HQR"
        contract = "CCKY55V4QWAQWC4HPXQ77VEJGMQRUWCRNV72AGUIULL27ZRIU6J26ATJ"
        for value, version in [(payee, 6 << 3), (contract, 2 << 3)]:
            decoded_version, payload = strkey_decode(value)
            self.assertEqual(decoded_version, version)
            self.assertEqual(strkey_encode(decoded_version, payload), value)
        self.assertEqual(
            address_of(public_key_bytes(payee)),
            payee,
        )

    def test_checksum_is_enforced(self):
        address = address_from_seed(SEED)
        broken = address[:-1] + ("A" if address[-1] != "A" else "B")
        with self.assertRaises(ValueError):
            strkey_decode(broken)


class VoucherHeaderTest(unittest.TestCase):
    def test_encode_decode(self):
        key = nacl.signing.SigningKey(SEED)
        signature = sign_voucher(
            key, CHANNEL_ID, 900, 3,
            contract_id=CONTRACT, network_id=TESTNET_NETWORK_ID,
        )
        voucher = Voucher(CHANNEL_ID, 900, 3, signature)
        decoded = Voucher.decode(voucher.encode())
        self.assertEqual(decoded, voucher)
        self.assertTrue(
            verify_voucher(
                bytes(key.verify_key),
                decoded.channel_id,
                decoded.cumulative,
                decoded.nonce,
                decoded.signature,
                contract_id=CONTRACT,
                network_id=TESTNET_NETWORK_ID,
            )
        )

    def test_rejects_malformed_headers(self):
        for header in ["", "nope", "aa:1:2", CHANNEL_ID.hex() + ":1:2:3"]:
            with self.assertRaises(PaywallError):
                Voucher.decode(header)


class ChallengeTest(unittest.TestCase):
    def test_json_and_header_round_trip(self):
        challenge = Challenge(
            contract="C" * 56,
            network="testnet",
            payee=address_from_seed(SEED),
            token="C" * 56,
            amount=2_000,
            min_deposit=20_000,
            ttl_secs=86_400,
            resource="/api/summarize",
        )
        self.assertEqual(Challenge.from_dict(challenge.to_dict()), challenge)
        self.assertIn("orbit-channel", challenge.to_header())
        self.assertIn('amount="2000"', challenge.to_header())
        self.assertEqual(HEADER, "X-Orbit-Voucher")

    def test_price_validation(self):
        with self.assertRaises(ValueError):
            Price(token="C" * 56, amount=0)
        with self.assertRaises(ValueError):
            Price(token="C" * 56, amount=10, min_deposit=5)


if __name__ == "__main__":
    unittest.main()
