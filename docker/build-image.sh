#!/usr/bin/env bash
set -euo pipefail

if [[ $# -gt 1 ]]; then
    echo "Usage: bash docker/build-image.sh [image-tag]" >&2
    exit 2
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
docker_bin=${DOCKER_BIN:-docker}
tag=${1:-agentgen-fuzz:llvm20}

if [[ $docker_bin == *.exe ]]; then
    repo=$(wslpath -w "$repo")
fi

"$docker_bin" buildx build --load --platform linux/amd64 --tag "$tag" "$repo"
