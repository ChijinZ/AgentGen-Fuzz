#!/bin/bash

source ../common.sh

PROJECT_NAME=zstd
STALIB_NAME=libzstd.a
DYNLIB_NAME=libzstd.so
DIR=$(pwd)
ZSTD_REVISION=01b7154f1172432f8abe9b3bb9909e14a1176b7d

function download() {
    local attempt
    cd "$SRC"
    mkdir "$PROJECT_NAME"
    git -C "$SRC/$PROJECT_NAME" init
    git -C "$SRC/$PROJECT_NAME" remote add origin https://github.com/facebook/zstd.git
    for attempt in 1 2 3; do
        if git -C "$SRC/$PROJECT_NAME" -c http.version=HTTP/1.1 fetch --depth 1 origin "$ZSTD_REVISION"; then
            git -C "$SRC/$PROJECT_NAME" checkout --detach "$ZSTD_REVISION" || return 1
            return 0
        fi
        sleep "$attempt"
    done
    echo "Failed to fetch zstd revision $ZSTD_REVISION after 3 attempts" >&2
    return 1
}

function build_lib() {
    LIB_STORE_DIR=$SRC/$PROJECT_NAME/lib
    make -C "$LIB_STORE_DIR" -j"$(nproc)" lib
}

function build_oss_fuzz() {
    local fuzz_dir="$SRC/$PROJECT_NAME/tests/fuzz"
    cd "$fuzz_dir"

    make -j"$(nproc)" seedcorpora
    python3 ./fuzz.py build all

    while IFS= read -r target; do
        cp "$target" "$OUT/"
        if [ -f "$target.dict" ]; then
            cp "$target.dict" "$OUT/"
        fi
        cp "corpora/${target}_seed_corpus.zip" "$OUT/"
    done < <(python3 ./fuzz.py list)
}

function copy_include() {
    mkdir -p "$LIB_BUILD/include"
    cp "$SRC/$PROJECT_NAME/lib/zstd.h" "$LIB_BUILD/include/"
    cp "$SRC/$PROJECT_NAME/lib/zstd_errors.h" "$LIB_BUILD/include/"
}

function build_corpus() {
    local fuzz_dir="$SRC/$PROJECT_NAME/tests/fuzz"
    local target=simple_decompress
    mkdir -p "$LIB_BUILD/corpus"
    cp "$fuzz_dir/corpora/${target}_seed_corpus.zip" "$LIB_BUILD/corpus/"
    mkdir -p "$LIB_BUILD/corpus/$target"
    unzip -oq "$fuzz_dir/corpora/${target}_seed_corpus.zip" -d "$LIB_BUILD/corpus/$target"
}

function build_dict() {
    local fuzz_dir="$SRC/$PROJECT_NAME/tests/fuzz"
    : > "$LIB_BUILD/fuzzer.dict"
    find "$fuzz_dir" -maxdepth 1 -type f -name '*.dict' -exec cat {} + >> "$LIB_BUILD/fuzzer.dict"
}

build_all
