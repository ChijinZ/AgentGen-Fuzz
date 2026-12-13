#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "Usage: bash docker/build-image.sh /path/to/libinstrument_runtime.so [image-tag]" >&2
    exit 2
fi

runtime=$1
if [[ ! -f $runtime || ! -r $runtime ]]; then
    echo "Cannot read the instrumentation runtime: $runtime" >&2
    exit 2
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
docker_bin=${DOCKER_BIN:-docker}
tag=${2:-agentgen-fuzz:llvm20}
input_dir=$(mktemp -d)
trap 'rm -rf -- "$input_dir"' EXIT
install -m 0644 -- "$runtime" "$input_dir/libinstrument_runtime.so"
read -r runtime_hash _ < <(sha256sum -- "$input_dir/libinstrument_runtime.so")

if [[ $docker_bin == *.exe ]]; then
    repo=$(wslpath -w "$repo")
    context_dir=$(wslpath -w "$input_dir")
else
    context_dir=$input_dir
fi

"$docker_bin" buildx build --load --platform linux/amd64 \
    --build-context "instrumentation-runtime=$context_dir" \
    --build-arg "AGENTGEN_RUNTIME_SHA256=$runtime_hash" \
    --tag "$tag" "$repo"
