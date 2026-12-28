"""An in-memory stand-in for the protocol-v2 OrbitChannel contract.

It mirrors the Rust contract's rules closely enough that a bug in the Python
paywall or agent shows up here:

* channel ids are derived exactly as the contract derives them (domain tag,
  network id, contract address, payer, payee, token, salt);
* vouchers are really verified over the v2 digest (contract + network scoped);
* cumulative amounts and nonces can only move forward;
* a payer cannot close on its own instantly: ``close_start`` opens a dispute
  window in which the payee can still ``settle``/``close``; ``refund`` waits for
  the window (or for ``expires_at`` on an open channel).
"""

from __future__ import annotations

import time

from orbit_channels.chain import ChannelState
from orbit_channels.voucher import channel_id_for, network_id_for, verify_voucher


class FakeContractError(RuntimeError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class FakeChain:
    def __init__(
        self,
        contract_id: str = "C" + "A" * 55,
        clock=None,
        network: str = "testnet",
        dispute_window: int = 3_600,
    ):
        self.contract_id = contract_id
        self.network = network
        self.network_id = network_id_for(network)
        self.dispute_window = dispute_window
        self.channels: dict[str, dict] = {}
        self.settle_calls: list[dict] = []
        self.close_calls: list[dict] = []
        self.close_start_calls: list[dict] = []
        self.refund_calls: list[str] = []
        self.paid_to_payee = 0
        self.refunded_to_payer = 0
        self.clock = clock or time.time
        self.tx_hashes: list[str] = []
        self.last_tx_hash: str | None = None

    # ------------------------------------------------------------- contract

    def predict_id(self, payer, payee, token, salt) -> str:
        return channel_id_for(
            payer,
            payee,
            token,
            salt,
            contract_id=self.contract_id,
            network_id=self.network_id,
        ).hex()

    def open(self, payer, signer, payee, token, deposit, salt, ttl_secs) -> str:
        if deposit <= 0:
            raise FakeContractError("deposit_too_small")
        if ttl_secs < 60:
            raise FakeContractError("ttl_too_short")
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
            "close_until": 0,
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
        channel = self.channels.get(channel_id)
        if channel is None:
            raise FakeContractError("channel_not_found")
        if channel["status"] == "Closing":
            if int(self.clock()) >= channel["close_until"]:
                raise FakeContractError("dispute_window_ended")
        elif channel["status"] != "Open":
            raise FakeContractError("channel_not_open")
        self._check_voucher(channel, cumulative, nonce, signature, strict=True)
        paid = cumulative - channel["spent"]
        channel["spent"] = cumulative
        channel["nonce"] = nonce
        self.paid_to_payee += paid
        self.settle_calls.append(
            {
                "channel_id": channel_id,
                "cumulative": cumulative,
                "paid": paid,
                "tx": self._tx(),
            }
        )
        return paid

    def close_start(
        self,
        channel_id: str,
        cumulative: int,
        nonce: int,
        signature: bytes,
        *,
        caller: str = "payer",
    ) -> int:
        """Payer-only unilateral close, step 1: pays the voucher, opens the window."""
        if caller != "payer":
            raise FakeContractError("payer_auth_required")
        channel = self.channels.get(channel_id)
        if channel is None:
            raise FakeContractError("channel_not_found")
        if channel["status"] != "Open":
            raise FakeContractError("channel_not_open")
        self._check_voucher(channel, cumulative, nonce, signature, strict=False)
        paid = cumulative - channel["spent"]
        channel["spent"] = cumulative
        channel["nonce"] = nonce
        channel["close_until"] = int(self.clock()) + self.dispute_window
        channel["status"] = "Closing"
        self.paid_to_payee += paid
        self.close_start_calls.append(
            {
                "channel_id": channel_id,
                "cumulative": cumulative,
                "paid": paid,
                "close_until": channel["close_until"],
                "tx": self._tx(),
            }
        )
        return channel["close_until"]

    def close(
        self,
        channel_id: str,
        cumulative: int,
        nonce: int,
        signature: bytes,
        *,
        caller: str = "payee",
    ) -> int:
        """Payee-authorised instant close: settle + refund the rest.

        ``caller`` defaults to the payee (the Paywall's source account). A payer
        calling the contract's ``close`` fails ``payee.require_auth()``.
        """
        if caller != "payee":
            raise FakeContractError("payee_auth_required")
        channel = self.channels.get(channel_id)
        if channel is None:
            raise FakeContractError("channel_not_found")
        if channel["status"] not in ("Open", "Closing"):
            raise FakeContractError("channel_not_open")
        self._check_voucher(channel, cumulative, nonce, signature, strict=False)
        paid = cumulative - channel["spent"]
        refunded = channel["deposit"] - cumulative
        channel["spent"] = cumulative
        channel["nonce"] = nonce
        channel["close_until"] = 0
        channel["status"] = "Closed"
        self.paid_to_payee += paid
        self.refunded_to_payer += refunded
        self.close_calls.append(
            {
                "channel_id": channel_id,
                "cumulative": cumulative,
                "paid": paid,
                "refunded": refunded,
                "tx": self._tx(),
            }
        )
        return refunded

    def refund(self, channel_id: str) -> int:
        channel = self.channels.get(channel_id)
        if channel is None:
            raise FakeContractError("channel_not_found")
        if channel["status"] == "Open":
            if int(self.clock()) < channel["expires_at"]:
                raise FakeContractError("channel_not_expired")
        elif channel["status"] == "Closing":
            if int(self.clock()) < channel["close_until"]:
                raise FakeContractError("dispute_window_active")
        else:
            raise FakeContractError("channel_not_open")
        refunded = channel["deposit"] - channel["spent"]
        channel["status"] = "Refunded"
        channel["close_until"] = 0
        self.refunded_to_payer += refunded
        self.refund_calls.append(channel_id)
        return refunded

    def _tx(self) -> str:
        self.last_tx_hash = f"{len(self.tx_hashes) + 1:064x}"
        self.tx_hashes.append(self.last_tx_hash)
        return self.last_tx_hash

    # ------------------------------------------------------------- helpers

    def _check_voucher(
        self, channel: dict, cumulative, nonce, signature, *, strict: bool
    ) -> None:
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
            contract_id=self.contract_id,
            network_id=self.network_id,
        ):
            raise FakeContractError("bad_signature")
