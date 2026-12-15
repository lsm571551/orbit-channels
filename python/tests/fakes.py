"""An in-memory stand-in for the deployed contract.

It mirrors the Rust contract's rules closely enough that a bug in the Python
paywall or agent shows up here: vouchers are really verified, cumulative
amounts can only move forward, and the deposit is really accounted for.
"""

from __future__ import annotations

import hashlib
import time

from orbit_channels.chain import ChannelState
from orbit_channels.voucher import verify_voucher


class FakeContractError(RuntimeError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class FakeChain:
    def __init__(self, contract_id: str = "C" + "A" * 55, clock=None):
        self.contract_id = contract_id
        self.channels: dict[str, dict] = {}
        self.settle_calls: list[dict] = []
        self.close_calls: list[dict] = []
        self.refund_calls: list[str] = []
        self.clock = clock or time.time
        self.tx_hashes: list[str] = []
        self.last_tx_hash: str | None = None

    # ------------------------------------------------------------- contract

    def predict_id(self, payer, payee, token, salt) -> str:
        return hashlib.sha256(
            payer.encode() + payee.encode() + token.encode() + salt
        ).hexdigest()

    def open(self, payer, signer, payee, token, deposit, salt, ttl_secs) -> str:
        if deposit <= 0:
            raise FakeContractError("deposit_too_small")
        channel_id = self.predict_id(payer, payee, token, salt)
        if channel_id in self.channels:
            raise FakeContractError("channel_already_exists")
        self.channels[channel_id] = {
            "id": channel_id,
            "payer": payer,
            "signer": signer,
            "payee": payee,
            "token": token,
            "deposit": deposit,
            "spent": 0,
            "nonce": 0,
            "opened_at": int(self.clock()),
            "expires_at": int(self.clock()) + ttl_secs,
            "status": "Open",
        }
        return channel_id

    def get(self, channel_id: str) -> ChannelState:
        try:
            data = self.channels[channel_id]
        except KeyError as exc:
            raise FakeContractError("channel_not_found") from exc
        return ChannelState(**data)

    def settle(self, channel_id: str, cumulative: int, nonce: int, signature: bytes) -> int:
        channel = self._open_channel(channel_id)
        self._check_voucher(channel, cumulative, nonce, signature)
        paid = cumulative - channel["spent"]
        channel["spent"] = cumulative
        channel["nonce"] = nonce
        self.settle_calls.append(
            {
                "channel_id": channel_id,
                "cumulative": cumulative,
                "paid": paid,
                "tx": self._tx(),
            }
        )
        return paid

    def close(self, channel_id: str, cumulative: int, nonce: int, signature: bytes) -> int:
        channel = self._open_channel(channel_id)
        # close accepts the voucher the payee already settled (same state, no payout)
        self._check_voucher(channel, cumulative, nonce, signature, strict=False)
        refunded = channel["deposit"] - cumulative
        channel["spent"] = cumulative
        channel["nonce"] = nonce
        channel["status"] = "Closed"
        self.close_calls.append(
            {
                "channel_id": channel_id,
                "cumulative": cumulative,
                "refunded": refunded,
                "tx": self._tx(),
            }
        )
        return refunded

    def refund(self, channel_id: str) -> int:
        channel = self._open_channel(channel_id)
        if int(self.clock()) < channel["expires_at"]:
            raise FakeContractError("channel_not_expired")
        refunded = channel["deposit"] - channel["spent"]
        channel["status"] = "Refunded"
        self.refund_calls.append(channel_id)
        return refunded

    def _tx(self) -> str:
        self.last_tx_hash = f"{len(self.tx_hashes) + 1:064x}"
        self.tx_hashes.append(self.last_tx_hash)
        return self.last_tx_hash

    # ------------------------------------------------------------- helpers

    def _open_channel(self, channel_id: str) -> dict:
        channel = self.channels.get(channel_id)
        if channel is None:
            raise FakeContractError("channel_not_found")
        if channel["status"] != "Open":
            raise FakeContractError("channel_not_open")
        return channel

    def _check_voucher(self, channel: dict, cumulative, nonce, signature, *, strict: bool = True) -> None:
        if cumulative > channel["deposit"]:
            raise FakeContractError("amount_exceeds_deposit")
        if strict:
            if cumulative <= channel["spent"]:
                raise FakeContractError("voucher_not_increasing")
            if nonce <= channel["nonce"]:
                raise FakeContractError("nonce_not_increasing")
        else:
            if cumulative < channel["spent"]:
                raise FakeContractError("voucher_not_increasing")
            if nonce < channel["nonce"]:
                raise FakeContractError("nonce_not_increasing")
        if not verify_voucher(
            channel["signer"],
            bytes.fromhex(channel["id"]),
            cumulative,
            nonce,
            signature,
        ):
            raise FakeContractError("bad_signature")
