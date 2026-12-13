#!/usr/bin/env bash
set -euo pipefail

build_args=(--release)
case "${1:-}" in
  '') ;;
  --debug) build_args=() ;;
  -h|--help)
    echo "Usage: bash scripts/tosem/build.sh [--debug]"
    exit 0
    ;;
  *)
    echo "Usage: bash scripts/tosem/build.sh [--debug]" >&2
    exit 2
    ;;
esac
if (( $# > 1 )); then
  echo "Usage: bash scripts/tosem/build.sh [--debug]" >&2
  exit 2
fi

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$repo_root"
cargo build --locked --bins "${build_args[@]}"
