#!/bin/bash

source ../common.sh

PROJECT_NAME=llhttp
STALIB_NAME=libllhttp.a
DYNLIB_NAME=libllhttp.so
LLHTTP_REVISION=ee51043701d8b90ef647cf04790cbb1c55889825

function setup_node_toolchain() {
    if command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1; then
        return
    fi

    local node_bin
    node_bin=$(printf '%s\n' "$HOME"/.nvm/versions/node/*/bin | sort -V | tail -n 1)
    if [[ -x "$node_bin/node" && -x "$node_bin/npm" ]]; then
        export PATH="$node_bin:$PATH"
    fi
    command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1
}

function download() {
    if [[ ! -z "${DOCKER_CONTAINER:-}" ]]; then
        apt-get update && apt-get install -y nodejs npm
    fi

    cd "$SRC"
    git_clone_retry "$SRC/$PROJECT_NAME" https://github.com/nodejs/llhttp.git
    cd "$SRC/$PROJECT_NAME"
    git checkout --detach "$LLHTTP_REVISION"
    setup_node_toolchain || { echo "llhttp build requires Node.js and npm" >&2; return 1; }
    npm ci
}

function build_lib() {
    LIB_STORE_DIR="$WORK/build"
    mkdir -p "$LIB_STORE_DIR"
    cd "$SRC/$PROJECT_NAME"
    make clean
    make CLANG="${CC:-clang}" AR="${AR:-ar}" CFLAGS="${CFLAGS:-} -fPIC" build/libllhttp.a
    "${CC:-clang}" ${CFLAGS:-} -fPIC -shared \
        build/c/llhttp.o build/native/api.o build/native/http.o \
        -o "$LIB_STORE_DIR/$DYNLIB_NAME"
    cp build/"$STALIB_NAME" "$LIB_STORE_DIR/$STALIB_NAME"
}

function build_oss_fuzz() {
    cd "$SRC/$PROJECT_NAME"
    "$CC" $CFLAGS -Ibuild -c test/fuzzers/fuzz_parser.c -o "$WORK/fuzz_parser.o"
    "$CXX" $CXXFLAGS "$WORK/fuzz_parser.o" -o "$OUT/fuzz_parser" \
        "$LIB_STORE_DIR/$STALIB_NAME" $LIB_FUZZING_ENGINE
}

function build_corpus() {
    mkdir -p "$LIB_BUILD/corpus"
}

function build_dict() {
    :
}

function copy_include() {
    mkdir -p "$LIB_BUILD/include"
    cp "$SRC/$PROJECT_NAME/build/llhttp.h" "$LIB_BUILD/include/llhttp.h"
}

function install_monitor_clang_compat() {
    local wrapper=/root/.local/bin/clang
    mkdir -p "$(dirname "$wrapper")"
    cat > "$wrapper" <<'EOF'
#!/usr/bin/env bash
for arg in "$@"; do
    case "$arg" in
        /root/modified_prompt_fuzz/output/llhttp/misc/monitor_normal_fuzz/*/*.c)
            exec /root/llvm-17/release/INSTALL/bin/clang++ "$@"
            ;;
    esac
done
exec /root/llvm-17/release/INSTALL/bin/clang "$@"
EOF
    chmod 755 "$wrapper"
}

build_all
install_monitor_clang_compat
