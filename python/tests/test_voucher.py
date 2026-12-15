"""Unit tests that need no network: pure voucher maths and encoding."""

import unittest

import nacl.signing

from orbit_channels.keys import (
    address_from_seed,
    public_key_bytes,
    secret_seed,
    strkey_decode,
    strkey_encode,
)
from orbit_channels.protocol import HEADER, Challenge, PaywallError, Price, Voucher
from orbit_channels.voucher import sign_voucher, verify_voucher, voucher_digest

CHANNEL_ID = bytes.fromhex("ab" * 32)
SEED = bytes.fromhex("11" * 32)


class DigestTest(unittest.TestCase):
    def test_layout_is_channel_id_then_big_endian_amounts(self):
        import hashlib

        expected = hashlib.sha256(
            bytes.fromhex("ab" * 32)
            + (1_234_567).to_bytes(16, "big", signed=True)
            + (42).to_bytes(8, "big")
        ).digest()
        self.assertEqual(voucher_digest(CHANNEL_ID, 1_234_567, 42), expected)
        self.assertEqual(len(voucher_digest(CHANNEL_ID, 1, 1)), 32)

    def test_amount_and_nonce_both_change_the_digest(self):
        base = voucher_digest(CHANNEL_ID, 1_000, 7)
        self.assertNotEqual(base, voucher_digest(CHANNEL_ID, 1_001, 7))
        self.assertNotEqual(base, voucher_digest(CHANNEL_ID, 1_000, 8))

    def test_rejects_bad_input(self):
        with self.assertRaises(ValueError):
            voucher_digest(b"too-short", 1, 1)
        with self.assertRaises(ValueError):
            voucher_digest(CHANNEL_ID, -1, 1)


class SignTest(unittest.TestCase):
    def setUp(self):
        self.key = nacl.signing.SigningKey(SEED)
        self.public = bytes(self.key.verify_key)

    def test_round_trip(self):
        signature = sign_voucher(self.key, CHANNEL_ID, 5_000, 5)
        self.assertEqual(len(signature), 64)
        self.assertTrue(verify_voucher(self.public, CHANNEL_ID, 5_000, 5, signature))

    def test_tampering_is_detected(self):
        signature = sign_voucher(self.key, CHANNEL_ID, 5_000, 5)
        self.assertFalse(verify_voucher(self.public, CHANNEL_ID, 50_000, 5, signature))
        self.assertFalse(verify_voucher(self.public, CHANNEL_ID, 5_000, 6, signature))
        other = bytes(nacl.signing.SigningKey(bytes.fromhex("22" * 32)).verify_key)
        self.assertFalse(verify_voucher(other, CHANNEL_ID, 5_000, 5, signature))

    def test_signatures_are_deterministic(self):
        self.assertEqual(
            sign_voucher(self.key, CHANNEL_ID, 5_000, 5),
            sign_voucher(self.key, CHANNEL_ID, 5_000, 5),
        )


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

    def test_checksum_is_enforced(self):
        address = address_from_seed(SEED)
        broken = address[:-1] + ("A" if address[-1] != "A" else "B")
        with self.assertRaises(ValueError):
            strkey_decode(broken)


class VoucherHeaderTest(unittest.TestCase):
    def test_encode_decode(self):
        key = nacl.signing.SigningKey(SEED)
        signature = sign_voucher(key, CHANNEL_ID, 900, 3)
        voucher = Voucher(CHANNEL_ID, 900, 3, signature)
        decoded = Voucher.decode(voucher.encode())
        self.assertEqual(decoded, voucher)
        self.assertTrue(
            verify_voucher(bytes(key.verify_key), decoded.channel_id, decoded.cumulative,
                           decoded.nonce, decoded.signature)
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
