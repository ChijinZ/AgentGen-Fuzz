#!/bin/bash

source ../common.sh

PROJECT_NAME=libarchive
STALIB_NAME=libarchive.a
DYNLIB_NAME=libarchive.so
DIR=$(pwd)

LIBARCHIVE_REV=9dc6678ca2ab57fac75889451cd8db1e45e40120

function download() {
    if [[ ! -z "${DOCKER_CONTAINER:-}" ]]; then
        apt-get update && apt-get install -y \
            autoconf automake cmake libtool make pkg-config sharutils \
            unzip zip libbz2-dev liblzo2-dev liblzma-dev liblz4-dev libzstd-dev \
            zlib1g-dev libssl-dev libacl1-dev libattr1-dev
    fi

    cd "$SRC"
    git_clone_retry "$SRC/$PROJECT_NAME" https://github.com/libarchive/libarchive.git
    git -C "$PROJECT_NAME" checkout "$LIBARCHIVE_REV"

    git_clone_retry "$SRC/libxml2" --depth=1 https://gitlab.gnome.org/GNOME/libxml2.git
    cp "$DIR/../../examples/libarchive/fuzzer_1/fuzzers/libarchive_fuzzer.cc" \
        "$SRC/libarchive_fuzzer.cc"
}

function build_libxml2() {
    if [ -f "$WORK/xml2/lib/libxml2.a" ]; then
        return
    fi

    cd "$SRC/libxml2"
    CFLAGS="-O2 -fPIC" CXXFLAGS="-O2 -fPIC" ./autogen.sh \
        --without-debug --without-ftp --without-http --without-legacy \
        --without-python --enable-static --disable-shared --with-pic \
        --prefix="$WORK/xml2"
    make -j"$(nproc)"
    make install
    mkdir -p "$WORK/lib"
    cp "$WORK/xml2/lib/libxml2.a" "$WORK/lib/libxml2.a"
}

function build_lib() {
    LIB_STORE_DIR=$WORK/build2/libarchive
    build_libxml2
    cd "$SRC/$PROJECT_NAME"
    rm -rf "$WORK/build2" "$WORK/install"
    cmake -S "$SRC/$PROJECT_NAME" -B "$WORK/build2" \
        -DCMAKE_INSTALL_PREFIX="$WORK/install" \
        -DCMAKE_PREFIX_PATH="$WORK/xml2" \
        -DLIBXML2_INCLUDE_DIR="$WORK/xml2/include/libxml2" \
        -DLIBXML2_LIBRARY="$WORK/xml2/lib/libxml2.a" \
        -DDONT_FAIL_ON_CRC_ERROR=ON -DENABLE_WERROR=OFF -DENABLE_TEST=OFF \
        -DBUILD_TESTING=OFF \
        -DENABLE_TAR=OFF -DENABLE_CPIO=OFF -DENABLE_CAT=OFF -DENABLE_UNZIP=OFF
    cmake --build "$WORK/build2" --parallel "$(nproc)"
    cmake --install "$WORK/build2"
}

function build_oss_fuzz() {
    cd "$WORK/build2"
    "$CXX" $CXXFLAGS -I"$WORK/install/include" \
        "$SRC/libarchive_fuzzer.cc" -o "$OUT/libarchive_fuzzer" \
        $LIB_FUZZING_ENGINE "$WORK/build2/libarchive/libarchive.a" \
        -Wl,-Bstatic -llzo2 -Wl,-Bdynamic \
        -lcrypto -lacl -llzma -llz4 -lbz2 -lz -lzstd \
        "$WORK/xml2/lib/libxml2.a"
}

function copy_include() {
    mkdir -p "$LIB_BUILD/include"
    cp -a "$WORK/install/include/." "$LIB_BUILD/include/"
}

function build_corpus() {
    local corpus_dir="$LIB_BUILD/corpus"
    local decode_dir="$WORK/uudecoded"
    mkdir -p "$corpus_dir" "$decode_dir"
    if [[ -f "$SRC/$PROJECT_NAME/contrib/oss-fuzz/corpus.zip" ]]; then
        unzip -oq "$SRC/$PROJECT_NAME/contrib/oss-fuzz/corpus.zip" -d "$corpus_dir"
    else
        echo "No bundled OSS-Fuzz corpus.zip; continuing with test-extract and pocs seeds" >&2
    fi

    find "$SRC/$PROJECT_NAME" -type f -name 'test_extract.*.uu' \
        -exec cp -f {} "$decode_dir/" \;
    if compgen -G "$decode_dir/*.uu" >/dev/null; then
        (cd "$decode_dir" && for file in ./*.uu; do uudecode "$file"; done)
        find "$decode_dir" -maxdepth 1 -type f ! -name '*.uu' \
            -exec cp -n {} "$corpus_dir/" \;
    fi

    cd "$SRC"
    git_clone_retry "$SRC/pocs" --depth=1 https://github.com/corkami/pocs.git
    mkdir -p "$corpus_dir/pocs"
    cp -a "$SRC/pocs/." "$corpus_dir/pocs/"
}

function build_dict() {
    : > "$LIB_BUILD/fuzzer.dict"
}

build_all
