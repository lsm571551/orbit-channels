#!/usr/bin/env bash
# Create everything Orbit Channels needs on a Stellar test network:
#   deployer  - deploys the contract
#   issuer    - issues the demo token (tUSDC)
#   agent     - the agent wallet that funds channels
#   payee     - the service that gets paid
#
# Idempotent: identities, the contract and the token are reused when
# `deployments/<network>.json` already describes them. Set FORCE_DEPLOY=1 to
# deploy a fresh contract, FORCE_TOKEN=1 to issue a fresh token.
set -euo pipefail
cd "$(dirname "$0")/.."

NETWORK="${NETWORK:-testnet}"
OUT="deployments/${NETWORK}.json"
ASSET_CODE="${ASSET_CODE:-TUSDC}"
MINT="${MINT:-1000000000}"   # 100 tUSDC at 7 decimals
mkdir -p deployments

command -v stellar >/dev/null 2>&1 || { echo "missing the stellar CLI" >&2; exit 1; }
log() { printf '  %s\n' "$*"; }

reuse() {
  [ -f "$OUT" ] || return 0
  python3 -c "import json;print(json.load(open('$OUT')).get('$1',''))" 2>/dev/null || true
}

echo "== identities"
for id in deployer issuer agent payee; do
  if stellar keys public-key "$id" >/dev/null 2>&1; then
    log "$id: $(stellar keys public-key "$id") (existing)"
  else
    stellar keys generate "$id" --network "$NETWORK" >/dev/null
    log "$id: $(stellar keys public-key "$id") (created)"
  fi
  stellar keys fund "$id" --network "$NETWORK" >/dev/null 2>&1 || true
done

DEPLOYER=$(stellar keys public-key deployer)
ISSUER=$(stellar keys public-key issuer)
AGENT=$(stellar keys public-key agent)
PAYEE=$(stellar keys public-key payee)

echo "== contract"
CONTRACT=$(reuse contract)
if [ -z "$CONTRACT" ] || [ "${FORCE_DEPLOY:-0}" = "1" ]; then
  stellar contract build >/dev/null
  CONTRACT=$(stellar contract deploy \
    --wasm target/wasm32v1-none/release/orbit_channel.wasm \
    --source deployer --network "$NETWORK" 2>/dev/null | tail -1)
  log "deployed $CONTRACT"
else
  log "reusing $CONTRACT"
fi

echo "== token ($ASSET_CODE)"
ASSET="${ASSET_CODE}:${ISSUER}"
TOKEN=$(reuse token)
if [ -z "$TOKEN" ] || [ "${FORCE_TOKEN:-0}" = "1" ]; then
  # Deploying an existing SAC fails with ExistingValue, so fall back to the
  # deterministic address the CLI can compute from the asset and network.
  TOKEN=$(stellar contract asset deploy --asset "$ASSET" --source issuer \
    --network "$NETWORK" 2>/dev/null | tail -1) || true
  if [ -z "$TOKEN" ]; then
    TOKEN=$(stellar contract id asset --asset "$ASSET" --network "$NETWORK" 2>/dev/null | tail -1)
  fi
  log "deployed $TOKEN"
else
  log "reusing $TOKEN"
fi

echo "== funding the agent wallet with $ASSET_CODE"
# A classic asset needs a trustline before the SAC can hold a balance for it.
for id in agent payee; do
  stellar tx new change-trust --source-account "$id" --network "$NETWORK" \
    --line "$ASSET" >/dev/null 2>&1 || true
  log "trustline for $id"
done
stellar contract invoke --id "$TOKEN" --source-account issuer --network "$NETWORK" \
  -- mint --to "$AGENT" --amount "$MINT" >/dev/null
log "minted $MINT base units to $AGENT"

python3 - "$OUT" <<PY
import json, sys
payload = {
    "network": "$NETWORK",
    "contract": "$CONTRACT",
    "token": "$TOKEN",
    "asset": "$ASSET",
    "issuer": "$ISSUER",
    "deployer": "$DEPLOYER",
    "agent": "$AGENT",
    "payee": "$PAYEE",
}
with open(sys.argv[1], "w") as handle:
    json.dump(payload, handle, indent=2)
print(json.dumps(payload, indent=2))
PY
