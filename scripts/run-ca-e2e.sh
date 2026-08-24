#!/usr/bin/env bash
# Run confidential-assets e2e tests against a Movement localnet with the
# confidential-assets feature flag enabled and the auditors bootstrapped.
#
# confidential_asset ships in the Aptos framework, so it is already on-chain at
# 0x1 after genesis and there is no module address to configure.
#
# The localnet must be started by `scripts/start-localnet-confidential-assets.sh`
# from the `confidential-asset-prod` branch of
# https://github.com/movement-network/aptos-core
#
# Setup (one-time, in a separate directory):
#   git clone --branch confidential-asset-prod --depth 1 \
#       https://github.com/movement-network/aptos-core.git
#   cd aptos-core
#   ./scripts/start-localnet-confidential-assets.sh
#
# That script enables feature flag 87 and bootstraps the chain and asset auditors,
# then run this script from the rust-sdk root. It takes awhile because it builds
# movement cli from the local branch.
# Usage:
#   ./scripts/run-ca-e2e.sh [extra cargo test args]

set -euo pipefail

cargo test -p confidential-assets --features e2e --test e2e_lib \
  -- --ignored --test-threads=1 "$@"
