#!/usr/bin/env bash
# Read-only verification of the live deployment — no secret keys needed.
#
#   bash scripts/verify.sh        (or: make verify)
#
# Every call is a simulation (--send=no) with a public source account, so a
# judge (or anyone) can run it without holding a wallet key:
#   * TUSDC name / symbol / decimals    (proves 7 decimals -> 10,000,000 = 1.0 TUSDC)
#   * the demo channel record           (deposit, spent, nonce, status)
#   * live token balances of payee / agent / contract
#   * the three explorer links: open, settle, close
#
# Env overrides: NETWORK, DEPLOYMENT, EVIDENCE, CHANNEL_ID, CONTRACT, TOKEN, AGENT
set -euo pipefail
cd "$(dirname "$0")/.."

NETWORK="${NETWORK:-testnet}"
DEPLOYMENT="${DEPLOYMENT:-deployments/testnet.json}"
EVIDENCE="${EVIDENCE:-evidence/testnet-demo.log}"

if ! command -v stellar >/dev/null 2>&1; then
  echo "stellar CLI not found on PATH (install: https://github.com/stellar/stellar-cli)" >&2
  echo "expected stellar-cli v30.0.1: https://github.com/stellar/stellar-cli/releases/tag/v30.0.1" >&2
  exit 2
fi

# Everything both humans and the script need is read from the deployment file
# and the recorded evidence log (no hard-coded answers).
eval "$(python3 - "$DEPLOYMENT" "$EVIDENCE" "${CHANNEL_ID:-}" <<'PY'
import json, re, shlex, sys
deployment_path, evidence_path, channel_override = sys.argv[1:4]
d = json.load(open(deployment_path))
ev = open(evidence_path).read()
txs = re.search(r'"transactions":\s*\[(.*?)\]', ev, re.S)
tx_list = re.findall(r'/tx/([0-9a-f]{64})', txs.group(1)) if txs else []
settle = re.search(r'"settlements":\s*\[\s*\{.*?"tx":\s*"([0-9a-f]{64})"', ev, re.S)
channel = channel_override or re.search(r'"channel_id":\s*"([0-9a-f]{64})"', ev).group(1)
values = {
    "NETWORK": d["network"],
    "CONTRACT": d["contract"],
    "TOKEN": d["token"],
    "ASSET": d["asset"],
    "AGENT": d["agent"],
    "PAYEE": d["payee"],
    "CHANNEL_ID": channel,
    "TX_OPEN": tx_list[0] if tx_list else "",
    "TX_CLOSE": tx_list[1] if len(tx_list) > 1 else "",
    "TX_SETTLE": settle.group(1) if settle else "",
}
for key, value in values.items():
    print(f"{key}={shlex.quote(str(value))}")
PY
)"

SOURCE_ACCOUNT="${SOURCE_ACCOUNT:-$AGENT}"

inv() {
  local contract="$1"; shift
  stellar contract invoke --id "$contract" --network "$NETWORK" \
    --send=no --source-account "$SOURCE_ACCOUNT" -- "$@"
}

fmt() {  # base units at `decimals` -> "1.0"
  python3 - "$1" "$2" <<'PY'
import sys
units, decimals = int(sys.argv[1]), int(sys.argv[2])
value = units / (10 ** decimals)
text = f"{value:,.{decimals}f}".rstrip("0").rstrip(".")
if text in ("", "-0"):
    text = "0"
print(text)
PY
}

echo "== Orbit Channels — read-only verification (no keys, --send=no)"
echo "network   : $NETWORK"
echo "contract  : $CONTRACT"
if [ "$CONTRACT" = "CCKY55V4QWAQWC4HPXQ77VEJGMQRUWCRNV72AGUIULL27ZRIU6J26ATJ" ]; then
  echo "protocol  : orbit-channel/1 — deployed from commit ce5cf35."
  echo "            The protocol-v2 contract in this branch (see README 'Deployment status') is NOT yet deployed;"
  echo "            this reads the live v1 deployment that the evidence log and explorer links refer to."
fi
echo "token     : $TOKEN"
echo "asset     : $ASSET"
echo "payee     : $PAYEE"
echo "agent     : $AGENT"

NAME=$(inv "$TOKEN" name | tail -1 | tr -d '"')
SYMBOL=$(inv "$TOKEN" symbol | tail -1 | tr -d '"')
DECIMALS=$(inv "$TOKEN" decimals | tail -1 | tr -d '"')
echo
echo "== Token (Stellar Asset Contract)"
echo "name/symbol : $NAME ($SYMBOL)"
echo "decimals    : $DECIMALS   <- 10,000,000 base units = $(fmt 10000000 "$DECIMALS").0 $SYMBOL"
if [ "$DECIMALS" != "7" ]; then
  echo "unexpected decimals: expected 7" >&2
  exit 1
fi

CHANNEL_JSON=$(inv "$CONTRACT" get --channel_id "$CHANNEL_ID" | tail -1)
echo
echo "== Channel $CHANNEL_ID"
python3 - "$CHANNEL_JSON" "$DECIMALS" "$SYMBOL" <<'PY'
import json, sys
ch = json.loads(sys.argv[1])
decimals, symbol = int(sys.argv[2]), sys.argv[3]
def human(v):
    text = f"{int(v) / (10 ** decimals):,.{decimals}f}".rstrip("0").rstrip(".")
    return text or "0"
status = {0: "Open", 1: "Closed", 2: "Refunded", 3: "Closing"}
s = ch.get("status")
s = status.get(s, s) if isinstance(s, int) else s
deposit, spent = int(ch["deposit"]), int(ch["spent"])
print(f"payer       : {ch['payer']}")
print(f"payee       : {ch['payee']}")
print(f"signer      : {ch['signer']}")
print(f"status      : {s} ({ch.get('status')})")
print(f"deposit     : {deposit:>10,} base units = {human(deposit)} {symbol}")
print(f"spent       : {spent:>10,} base units = {human(spent)} {symbol}")
print(f"refunded    : {deposit - spent:>10,} base units = {human(deposit - spent)} {symbol}  (deposit - spent)")
print(f"nonce       : {ch['nonce']}")
print(f"opened_at   : {ch['opened_at']}")
print(f"expires_at  : {ch['expires_at']}")
if "close_until" in ch:
    print(f"close_until : {ch['close_until']}")
PY

echo
echo "== Live token balances (right now, read-only)"
for who in PAYEE AGENT CONTRACT; do
  addr="${!who}"
  bal=$(inv "$TOKEN" balance --id "$addr" | tail -1 | tr -d '"')
  printf '%-10s %s  (%s %s)\n' "${who,,}:" "$addr" "$(fmt "$bal" "$DECIMALS")" "$SYMBOL"
done

echo
echo "== Explorer links — 3 transactions (open → batched settle → close)"
echo "open    : https://stellar.expert/explorer/$NETWORK/tx/$TX_OPEN"
echo "settle  : https://stellar.expert/explorer/$NETWORK/tx/$TX_SETTLE"
echo "close   : https://stellar.expert/explorer/$NETWORK/tx/$TX_CLOSE"
echo "contract: https://stellar.expert/explorer/$NETWORK/contract/$CONTRACT"
echo
echo "OK — read-only verification finished."
