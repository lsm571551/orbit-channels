#!/usr/bin/env bash
# Attack demo — one command, no keys required.
#
#   bash scripts/attack.sh        (or: make attack)
#
# Two sections, kept transparently separate:
#
#   A. LOCAL SIMULATION — protocol-v2 contract rules (in-memory FakeChain, the
#      same rules as contracts/orbit-channel and cargo test). Every attack is
#      answered with REJECTED (<reason>) and the final balances are printed.
#      No network, no keys.
#
#   B. LIVE TESTNET — read-only queries (--send=no) against the deployed
#      contract (protocol v2, redeployed 2026-12-28). The v2 attack checks run
#      in section A (in-memory); section B shows the real on-chain channel
#      state, real token balances and the explorer links of the recorded run.
set -uo pipefail
cd "$(dirname "$0")/.."

echo "########################################################################"
echo "# A. LOCAL SIMULATION — protocol v2 contract rules (in-memory FakeChain)"
echo "#    same rules as contracts/orbit-channel + cargo test; no network"
echo "########################################################################"
python3 scripts/attack_demo.py || exit 1

echo
echo "########################################################################"
echo "# B. LIVE TESTNET — read-only state of the deployed contract (protocol v2)"
echo "#    no secret keys; real balances and explorer links"
echo "########################################################################"
if ! bash scripts/verify.sh; then
  echo "  (live section unavailable here: stellar CLI missing or testnet RPC unreachable)" >&2
fi
