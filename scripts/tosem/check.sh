#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$repo_root"
bash -n scripts/tosem/build.sh
cargo check --locked --all-targets
cargo test --locked --lib execution::logger::driver_tracking_tests
