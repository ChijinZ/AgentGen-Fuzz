#!/bin/bash

source ../common.sh

PROJECT_NAME=libyaml
STALIB_NAME=libyaml.a
DYNLIB_NAME=libyaml.so
DIR=$(pwd)

LIBYAML_REVISION=90a56d4500aa1a1798514c5cb55c3ad4cb095f94
OSS_FUZZ_REVISION=10625fc985980685448b71c2c95b31b928dee487

function download() {
    if [[ ! -z "${DOCKER_CONTAINER:-}" ]]; then
        apt-get update && apt-get install -y make autoconf automake libtool zip
    fi

    cd "$SRC"
    git_clone_retry "$SRC/$PROJECT_NAME" https://github.com/yaml/libyaml.git
    cd "$SRC/$PROJECT_NAME"
    git checkout "$LIBYAML_REVISION"

    cp "$DIR/../../examples/libyaml/fuzzer_1/fuzzers/libyaml_loader_fuzzer.cc" \
        "$SRC/libyaml_loader_fuzzer.c"
    curl_retry -fsSL "https://raw.githubusercontent.com/google/oss-fuzz/$OSS_FUZZ_REVISION/projects/libyaml/yaml.dict" \
        -o "$SRC/yaml.dict"
}

function build_lib() {
    LIB_STORE_DIR=$SRC/$PROJECT_NAME/src/.libs
    cd "$SRC/$PROJECT_NAME"
    ./bootstrap
    ./configure --enable-static --enable-shared
    make -j"$(nproc)" clean
    make -j"$(nproc)"
}

function build_oss_fuzz() {
    cd "$SRC/$PROJECT_NAME"
    $CC -x c $CFLAGS -I"$SRC/$PROJECT_NAME" -Iinclude \
        -c "$SRC/libyaml_loader_fuzzer.c" -o "$WORK/libyaml_loader_fuzzer.o"
    $CXX $CXXFLAGS "$WORK/libyaml_loader_fuzzer.o" \
        -o "$OUT/libyaml_loader_fuzzer" \
        $LIB_FUZZING_ENGINE "$LIB_STORE_DIR/$STALIB_NAME"
}

function copy_include() {
    mkdir -p "$LIB_BUILD/include"
    cp "$SRC/$PROJECT_NAME/include/yaml.h" "$LIB_BUILD/include/yaml.h"
}

function build_corpus() {
    mkdir -p "$LIB_BUILD/corpus"
    cd "$SRC/$PROJECT_NAME"
    zip -q "$LIB_BUILD/corpus/libyaml_seed_corpus.zip" examples/*
    unzip -oq "$LIB_BUILD/corpus/libyaml_seed_corpus.zip" -d "$LIB_BUILD/corpus"
}

function build_dict() {
    cp "$SRC/yaml.dict" "$LIB_BUILD/fuzzer.dict"
}

build_all
