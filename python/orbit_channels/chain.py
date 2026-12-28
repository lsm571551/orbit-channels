"""On-chain calls, driven through the `stellar` CLI.

Orbit Channels keeps the wallet outside the Python process on purpose: the
`stellar` CLI already knows how to build, simulate, sign and submit Soroban
transactions for protocol 30, so the project hands it the keys instead of
re-implementing an XDR signer. Everything here is a thin, testable wrapper.

Protocol `orbit-channel/2` contract calls:

* `settle`                — pay the delta of a newer voucher (open or closing)
* `close_start`           — payer-only unilateral close, step 1 (opens the dispute window)
* `close`                 — payee-authorised instant close (settle + refund)
* `refund`                — payer-only: after expiry, or after the dispute window
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Any

DEFAULT_NETWORK = "testnet"


class ChainError(RuntimeError):
    """A `stellar` invocation failed."""


@dataclass
class ChannelState:
    """A decoded on-chain `Channel`."""

    id: str
    payer: str
    signer: bytes
    payee: str
    token: str
    deposit: int
    spent: int
    nonce: int
    opened_at: int
    expires_at: int
    status: str
    close_until: int = 0

    @property
    def remaining(self) -> int:
        return self.deposit - self.spent

    @property
    def is_open(self) -> bool:
        return self.status == "Open"

    @property
    def is_closing(self) -> bool:
        return self.status == "Closing"

    @classmethod
    def from_json(cls, data: dict) -> "ChannelState":
        signer = data["signer"]
        if isinstance(signer, str):
            signer_bytes = bytes.fromhex(signer.removeprefix("0x"))
        else:
            signer_bytes = bytes(signer)
        return cls(
            id=_hex(data["id"]),
            payer=data["payer"],
            signer=signer_bytes,
            payee=data["payee"],
            token=data["token"],
            deposit=int(data["deposit"]),
            spent=int(data["spent"]),
            nonce=int(data["nonce"]),
            opened_at=int(data["opened_at"]),
            expires_at=int(data["expires_at"]),
            status=_status(data["status"]),
            close_until=int(data.get("close_until", 0)),
        )


def _hex(value: Any) -> str:
    if isinstance(value, str):
        return value.removeprefix("0x").lower()
    return bytes(value).hex()


def _status(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, int):
        return {0: "Open", 1: "Closed", 2: "Refunded", 3: "Closing"}.get(value, str(value))
    if isinstance(value, dict):  # {"Open": []} style enum encoding
        return next(iter(value), "Unknown")
    return str(value)


class Chain:
    """Talks to an OrbitChannel deployment on a Stellar network."""

    def __init__(
        self,
        contract_id: str,
        network: str = DEFAULT_NETWORK,
        source: str = "agent",
        stellar_bin: str | None = None,
        timeout: int = 120,
    ) -> None:
        self.contract_id = contract_id
        self.network = network
        self.source = source
        self.stellar_bin = stellar_bin or os.environ.get("STELLAR_BIN") or shutil.which("stellar")
        if not self.stellar_bin:
            raise ChainError(
                "the `stellar` CLI was not found; install it from "
                "https://github.com/stellar/stellar-cli or set STELLAR_BIN"
            )
        self.timeout = timeout
        # Every successfully submitted transaction of this Chain, newest last.
        self.tx_hashes: list[str] = []
        self.last_tx_hash: str | None = None

    # ------------------------------------------------------------------ calls

    def invoke(self, function: str, args: dict[str, Any] | None = None, *, send: bool = True) -> Any:
        """Call a contract function and return its decoded result."""
        cmd = [
            self.stellar_bin,
            "contract",
            "invoke",
            "--id",
            self.contract_id,
            "--source-account",
            self.source,
            "--network",
            self.network,
            "--send",
            "yes" if send else "no",
            "--",
            function,
        ]
        for name, value in (args or {}).items():
            cmd.extend([f"--{name}", _encode_arg(value)])

        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.timeout
            )
        except subprocess.TimeoutExpired as exc:  # pragma: no cover - network stall
            raise ChainError(f"{function}: timed out after {self.timeout}s") from exc

        if proc.returncode != 0:
            raise ChainError(_short_error(function, proc.stdout, proc.stderr))
        match = re.search(r"/tx/([0-9a-fA-F]{64})", proc.stderr or "")
        if match:
            self.last_tx_hash = match.group(1)
            self.tx_hashes.append(self.last_tx_hash)
        return _decode_result(proc.stdout)

    # --------------------------------------------------------------- helpers

    def open(
        self,
        payer: str,
        signer: bytes,
        payee: str,
        token: str,
        deposit: int,
        salt: bytes,
        ttl_secs: int,
    ) -> str:
        result = self.invoke(
            "open",
            {
                "payer": payer,
                "signer": signer,
                "payee": payee,
                "token": token,
                "deposit": deposit,
                "salt": salt,
                "ttl_secs": ttl_secs,
            },
        )
        return _hex(result)

    def settle(self, channel_id: str, cumulative: int, nonce: int, signature: bytes) -> int:
        return int(
            self.invoke(
                "settle",
                {
                    "channel_id": channel_id,
                    "cumulative": cumulative,
                    "nonce": nonce,
                    "signature": signature,
                },
            )
        )

    def close(self, channel_id: str, cumulative: int, nonce: int, signature: bytes) -> int:
        """Cooperative instant close — the source account must be the channel's payee.

        Settles ``cumulative`` and refunds the rest to the payer in one call.
        (A payer cannot call this: the contract requires the payee's auth.)
        """
        return int(
            self.invoke(
                "close",
                {
                    "channel_id": channel_id,
                    "cumulative": cumulative,
                    "nonce": nonce,
                    "signature": signature,
                },
            )
        )

    def close_start(self, channel_id: str, cumulative: int, nonce: int, signature: bytes) -> int:
        """Payer-only unilateral close (step 1 of 2). Returns ``close_until``."""
        return int(
            self.invoke(
                "close_start",
                {
                    "channel_id": channel_id,
                    "cumulative": cumulative,
                    "nonce": nonce,
                    "signature": signature,
                },
            )
        )

    def voucher_digest(self, channel_id: str, cumulative: int, nonce: int) -> bytes:
        """The digest this deployment expects the session key to sign (read-only)."""
        result = self.invoke(
            "voucher_digest",
            {"channel_id": channel_id, "cumulative": cumulative, "nonce": nonce},
            send=False,
        )
        return bytes.fromhex(_hex(result))

    def refund(self, channel_id: str) -> int:
        return int(self.invoke("refund", {"channel_id": channel_id}))

    def top_up(self, channel_id: str, amount: int) -> int:
        return int(self.invoke("top_up", {"channel_id": channel_id, "amount": amount}))

    def get(self, channel_id: str) -> ChannelState:
        return ChannelState.from_json(self.invoke("get", {"channel_id": channel_id}, send=False))

    def remaining(self, channel_id: str) -> int:
        return int(self.invoke("remaining", {"channel_id": channel_id}, send=False))

    def predict_id(self, payer: str, payee: str, token: str, salt: bytes) -> str:
        return _hex(
            self.invoke(
                "channel_id",
                {"payer": payer, "payee": payee, "token": token, "salt": salt},
                send=False,
            )
        )

    @staticmethod
    def identity_address(name: str, stellar_bin: str | None = None) -> str:
        """The G... address of a `stellar keys` identity."""
        binary = stellar_bin or os.environ.get("STELLAR_BIN") or shutil.which("stellar")
        if not binary:
            raise ChainError("the `stellar` CLI was not found")
        proc = subprocess.run(
            [binary, "keys", "public-key", name], capture_output=True, text=True, timeout=60
        )
        if proc.returncode != 0:
            raise ChainError(f"unknown identity {name!r}: {proc.stderr.strip()}")
        return proc.stdout.strip()


def _encode_arg(value: Any) -> str:
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _decode_result(stdout: str) -> Any:
    text = stdout.strip()
    if not text:
        return None
    # The CLI prints one JSON value; tolerate leading log lines defensively.
    for candidate in (text, text.splitlines()[-1]):
        try:
            return json.loads(candidate)
        except json.JSONDecodeError:
            continue
    return text


def _short_error(function: str, stdout: str, stderr: str) -> str:
    output = stderr or stdout or ""
    # The CLI puts the useful line next to an "error:"/"HostError" marker and then
    # dumps a diagnostic tree; keep the marker line and drop the tree.
    markers = [
        line.strip()
        for line in output.splitlines()
        if "error:" in line or "HostError" in line
    ]
    if markers:
        return f"{function} failed: {markers[0]}"
    tail = "\n".join(line for line in output.splitlines()[-4:] if line.strip())
    return f"{function} failed:\n{tail}"
