#!/usr/bin/env bash
set -euo pipefail

source_dir=$1
output_dir=$2
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

mkdir -p "$output_dir/include" "$output_dir/lib"
install -m 0644 "$source_dir/include/lcms2.h" "$output_dir/include/"

build_lcms() {
    local variant=$1 flags=$2
    local build="$work/$variant"
    cmake -S "$source_dir" -B "$build" -G Ninja \
        -DCMAKE_BUILD_TYPE=Debug -DCMAKE_C_COMPILER=clang \
        -DCMAKE_AR=llvm-ar -DCMAKE_RANLIB=llvm-ranlib "-DCMAKE_C_FLAGS=$flags" \
        -DLCMS2_BUILD_SHARED=OFF -DLCMS2_BUILD_TOOLS=OFF -DLCMS2_BUILD_TESTS=OFF
    cmake --build "$build" --parallel
    install -m 0644 "$build/liblcms2.a" "$output_dir/lib/liblcms2_$variant.a"
}

build_lcms fuzzer ''
build_lcms custom '-flto=full'
build_lcms cov '-fprofile-instr-generate -fcoverage-mapping'
