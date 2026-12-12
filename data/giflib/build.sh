#!/bin/bash

source ../common.sh

DIR=$(pwd)
PROJECT_NAME=giflib
STALIB_NAME=libgif.a
DYNLIB_NAME=libgif.so
GIFLIB_REVISION=a8e3114a81f0987a61d06a41c99fd7cc2d58232c

function download() {
    cd "$SRC"
    git_clone_retry "$SRC/giflib-code" https://git.code.sf.net/p/giflib/code
    git -C giflib-code checkout "$GIFLIB_REVISION"
}

function build_lib() {
    local sources=(dgif_lib.c egif_lib.c getarg.c gifalloc.c gif_err.c gif_font.c
        gif_hash.c openbsd-reallocarray.c qprintf.c quantize.c)
    local objects=()
    LIB_STORE_DIR=$SRC/giflib-code/.libs
    mkdir -p "$LIB_STORE_DIR"
    rm -f "$LIB_STORE_DIR"/*.o "$LIB_STORE_DIR"/libgif.a "$LIB_STORE_DIR"/libgif.so

    for file in "${sources[@]}"; do
        local object=${file%.c}.o
        "$CC" $CFLAGS -fPIC -I "$SRC/giflib-code" -c "$SRC/giflib-code/$file" \
            -o "$LIB_STORE_DIR/$object"
        objects+=("$LIB_STORE_DIR/$object")
    done

    "${AR:-ar}" rcs "$LIB_STORE_DIR/$STALIB_NAME" "${objects[@]}"
    "$CC" $CFLAGS -shared -o "$LIB_STORE_DIR/$DYNLIB_NAME" "${objects[@]}"
}

function build_oss_fuzz() {
    local fuzzer_dir="$DIR/../../examples/giflib/fuzzer_1/fuzzers"
    "$CXX" $CXXFLAGS -std=c++11 -I "$SRC/giflib-code" \
        "$fuzzer_dir/dgif_target.cc" \
        -o "$OUT/dgif_target" $LIB_FUZZING_ENGINE "$LIB_STORE_DIR/$STALIB_NAME"
}

function build_corpus() {
    local corpus="$LIB_BUILD/corpus"
    mkdir -p "$corpus"
    cd "$SRC/giflib-code"
    while IFS= read -r -d '' file; do
        cp --parents "$file" "$corpus"
    done < <(find . -type f -iname '*.gif' -print0)
}

function build_dict() {
    curl_retry -fsSL https://raw.githubusercontent.com/mirrorer/afl/master/dictionaries/gif.dict \
        -o "$LIB_BUILD/fuzzer.dict"
}

function copy_include() {
    mkdir -p "$LIB_BUILD/include"
    cp "$SRC/giflib-code/gif_lib.h" "$LIB_BUILD/include/"
}

function build_bc() {
    blue_echo "build giflib bitcode"
    local sources=(dgif_lib.c egif_lib.c getarg.c gifalloc.c gif_err.c gif_font.c
        gif_hash.c openbsd-reallocarray.c qprintf.c quantize.c)
    local bitcode_dir="$WORK/giflib-bitcode"
    local bitcode_files=()
    local file

    rm -rf "$bitcode_dir"
    mkdir -p "$bitcode_dir"
    for file in "${sources[@]}"; do
        local bitcode="$bitcode_dir/${file%.c}.bc"
        "$MY_LLVM_BIN/clang" -g -O0 -fPIC -emit-llvm \
            -I "$SRC/giflib-code" -c "$SRC/giflib-code/$file" -o "$bitcode"
        bitcode_files+=("$bitcode")
    done

    "$MY_LLVM_BIN/llvm-link" -o "$LIB_STORE_DIR/$STALIB_NAME.bc" "${bitcode_files[@]}"
    (
        cd "$WORK"
        "$MY_LLVM_BIN/opt" -passes=dot-callgraph -disable-output "$LIB_STORE_DIR/$STALIB_NAME.bc"
    )
    mv "$LIB_STORE_DIR/$STALIB_NAME.bc.callgraph.dot" "$WORK/callgraph.dot"
    sed -i '/^[[:space:]]*label="Call graph:/d' "$WORK/callgraph.dot"
}

build_all
