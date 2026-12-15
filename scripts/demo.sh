#!/usr/bin/env bash
# One-command demo: start the paid service, buy 200 calls with an agent, show the
# settlement report. Requires a deployment (scripts/setup_testnet.sh) and the
# `stellar` CLI on PATH.
#
#   bash scripts/demo.sh                 # 200 requests, 1.0 tUSDC budget
#   REQUESTS=1000 BUDGET=20000000 bash scripts/demo.sh
set -euo pipefail
cd "$(dirname "$0")/.."

DEPLOYMENT="${DEPLOYMENT:-deployments/testnet.json}"
PORT="${PORT:-8402}"
REQUESTS="${REQUESTS:-200}"
BUDGET="${BUDGET:-10000000}"
PRICE="${PRICE:-10000}"
SETTLE_EVERY="${SETTLE_EVERY:-40}"
SETTLE_INTERVAL="${SETTLE_INTERVAL:-1}"
DELAY_MS="${DELAY_MS:-15}"
mkdir -p evidence
LOG="${LOG:-evidence/demo-$(date +%Y%m%d-%H%M%S).log}"

[ -f "$DEPLOYMENT" ] || { echo "no deployment at $DEPLOYMENT; run scripts/setup_testnet.sh" >&2; exit 1; }
for identity in agent payee; do
  stellar keys public-key "$identity" >/dev/null 2>&1 || {
    echo "no '$identity' identity in your stellar config — run scripts/setup_testnet.sh first" >&2
    exit 1
  }
done

python3 demo/service.py --deployment "$DEPLOYMENT" --port "$PORT" --price "$PRICE" \
  --settle-every "$SETTLE_EVERY" --settle-interval "$SETTLE_INTERVAL" > evidence/service.log 2>&1 &
SERVICE_PID=$!
trap 'kill -INT "$SERVICE_PID" 2>/dev/null || true' EXIT

echo "waiting for the service on :$PORT …"
for _ in $(seq 1 60); do
  if curl -sf "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then break; fi
  sleep 0.5
done
curl -sf "http://127.0.0.1:$PORT/healthz" >/dev/null || { echo "service did not start" >&2; cat evidence/service.log >&2; exit 1; }

{
  echo "# Orbit Channels demo — $(date -u +%FT%TZ)"
  echo
  echo "## deployment"
  cat "$DEPLOYMENT"
  echo
  echo "## agent run ($REQUESTS requests, budget $BUDGET)"
  python3 demo/agent.py --deployment "$DEPLOYMENT" --requests "$REQUESTS" --budget "$BUDGET" \
    --delay-ms "$DELAY_MS" --url "http://127.0.0.1:$PORT/api/summarize"
  echo
  echo "## on-chain channel state"
  CHANNEL_ID=$(python3 -c "import json;print(json.load(open('evidence/last-agent-run.json'))['channel_id'])")
  CONTRACT=$(python3 -c "import json;print(json.load(open('$DEPLOYMENT'))['contract'])")
  stellar contract invoke --id "$CONTRACT" --source-account payee --network testnet --send=no \
    -- get --channel_id "$CHANNEL_ID"
  echo
  echo "## service report (after the settler observes the closed channel)"
  sleep "${REPORT_DELAY:-4}"
  curl -s "http://127.0.0.1:$PORT/orbit/report" | python3 -m json.tool
} | tee "$LOG"

echo
echo "evidence written to $LOG"
