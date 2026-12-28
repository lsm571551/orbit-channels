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
#      contract CCKY55V4…6ATJ. That deployment is protocol v1 (commit ce5cf35)
#      and is affected by P0-2/P0-3, so the v2 attack checks run in section A;
#      section B shows the real on-chain channel state, real token balances and
#      the three explorer links (open, settle, close).
set -uo pipefail
cd "$(dirname "$0")/.."

echo "########################################################################"
echo "# A. LOCAL SIMULATION — protocol v2 contract rules (in-memory FakeChain)"
echo "#    same rules as contracts/orbit-channel + cargo test; no network"
echo "########################################################################"
python3 scripts/attack_demo.py || exit 1

echo
echo "########################################################################"
echo "# B. LIVE TESTNET — read-only state of the deployed contract (v1)"
echo "#    no secret keys; real balances and explorer links"
echo "########################################################################"
if ! bash scripts/verify.sh; then
  echo "  (live section unavailable here: stellar CLI missing or testnet RPC unreachable)" >&2
fi
