#!/bin/bash

BLUE='\033[0;34m'
NC='\033[0m' # No Color
set -Eeo pipefail
set -x

# Capture before build functions change the working directory.
AGENTGEN_BUILD_REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

#export MY_LLVM_BIN="/home/jin/disk/llvm/llvm-17/release/INSTALL/bin"
#export AFLPP_PATH="/home/jin/disk/workspace/llm_fuzz/AFLplusplus-4.21c"


if [[ -z "${MY_LLVM_BIN:-}" ]]; then
    if [[ -d "/root/llvm-17/release/INSTALL/bin" ]]; then
        MY_LLVM_BIN="/root/llvm-17/release/INSTALL/bin"
    elif [[ -d "$HOME/llvm/llvm-17/release/INSTALL/bin" ]]; then
        MY_LLVM_BIN="$HOME/llvm/llvm-17/release/INSTALL/bin"
    else
        MY_LLVM_BIN="/root/llvm-17/release/INSTALL/bin"
    fi
fi
export MY_LLVM_BIN
export AFLPP_PATH=""
export PATH="$MY_LLVM_BIN:$AFLPP_PATH:$PATH"

function blue_echo() {
    echo -e "${BLUE}$1.${NC}"
}

function git_clone_retry() {
    local destination=$1
    local attempt
    shift

    for attempt in 1 2 3; do
        rm -rf "$destination"
        if git -c http.version=HTTP/1.1 clone "$@" "$destination"; then
            return 0
        fi
        echo "git clone attempt $attempt/3 failed for $destination" >&2
        sleep "$attempt"
    done

    echo "git clone failed after 3 attempts: $destination" >&2
    return 1
}

function curl_retry() {
    curl --retry 4 --retry-all-errors --retry-delay 2 \
        --connect-timeout 30 --max-time 600 "$@"
}

function init() {
    mkdir -p ../../output/build
    OUTPUT=$(realpath ../../output/build)
    LIB_BUILD=${OUTPUT}/${PROJECT_NAME}
    rm -rf $LIB_BUILD
    mkdir -p $LIB_BUILD
    SRC=${LIB_BUILD}/src
    WORK=${LIB_BUILD}/work
    OUT=${LIB_BUILD}/out
    rm -rf $SRC
    mkdir -p $SRC
    rm -rf $WORK
    mkdir -p $WORK
    rm -rf $OUT
    mkdir -p $OUT
}

#https://google.github.io/oss-fuzz/getting-started/new-project-guide/#static-and-dynamic-linking-of-libraries
function san_env() {
    blue_echo "set ASan and UBSan env"
    unset CFLAGS
    unset CXXFLAGS
    export CC=clang
    export CXX=clang++
    SANITIZER_FLAGS="-O2 -fsanitize=address,undefined -fsanitize-address-use-after-scope -g "
    export CFLAGS="${CFLAGS:-} $SANITIZER_FLAGS"
    export CXXFLAGS="${CXXFLAGS:-} $SANITIZER_FLAGS"
}

# Set libfuzzer's environment for building library
# Libfuzzer:
# https://releases.llvm.org/5.0.0/docs/LibFuzzer.html
# How fuzzbench use libfuzzer:
# https://github.com/google/fuzzbench/blob/master/fuzzers/libfuzzer/fuzzer.py
function libfuzzer_env() {
    blue_echo "set libfuzzer env"
    export CC=clang
    export CXX=clang++

    unset CFLAGS
    unset CXXFLAGS
    FUZZER_FLAGS="-fsanitize=fuzzer-no-link -fno-omit-frame-pointer -g -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION $SANITIZER_FLAGS"
    export CFLAGS="${CFLAGS:-} $FUZZER_FLAGS"
    export CXXFLAGS="${CXXFLAGS:-} $FUZZER_FLAGS"
    export CUSTOM_FLAGS=${LIBFUZZER_CUSTOM_FLAGS:-}
    export LIB_FUZZING_ENGINE="-fsanitize=fuzzer"
    # With LibFuzzer we use -fsanitize=fuzzer-no-link for build CFLAGS and then
    # /usr/lib/libFuzzer.a as the FUZZER_LIB for the main fuzzing binary. This
    # allows us to link against a version of LibFuzzer that we specify.
    # export LIB_FUZZING_ENGINE='/usr/lib/libFuzzer.a'
}

# Set source-based coverage's environment for building
# https://clang.llvm.org/docs/SourceBasedCodeCoverage.html
# https://github.com/google/fuzzing/issues/41
function coverage_env() {
    unset CFLAGS
    unset CXXFLAGS
    unset LDFLAGS
    blue_echo "set coverage env"
    export CC=clang
    export CXX=clang++
    COVERAGE_FLAGS="-g -fsanitize=fuzzer-no-link -fno-sanitize=undefined -fprofile-instr-generate -fcoverage-mapping -Wl,--no-as-needed -Wl,-ldl -Wl,-lm -Wno-unused-command-line-argument -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION "
    export CFLAGS="${CFLAGS:-} $COVERAGE_FLAGS"
    export CXXFLAGS="${CXXFLAGS:-} $COVERAGE_FLAGS"
}

function build_bc() {
    blue_echo "build bitcode"
    unset CFLAGS
    unset CXXFLAGS
    unset LDFLAGS
    unset CC
    unset CXX
    export LLVM_COMPILER=clang
    export CC=wllvm
    export CXX=wllvm++
    export CFLAGS="-g -O0 "
    export CXXFLAGS="-g -O0 "
    build_lib
    cd $WORK
    extract-bc -b $LIB_STORE_DIR/$STALIB_NAME
    opt -passes=dot-callgraph $LIB_STORE_DIR/${STALIB_NAME}.bc
    # opt --dot-callgraph $LIB_STORE_DIR/${STALIB_NAME}.bc
    mv $LIB_STORE_DIR/${STALIB_NAME}.bc.callgraph.dot callgraph.dot
    sed -i '/^[[:space:]]*label="Call graph:/d' callgraph.dot
    unset CC
    unset CXX
}

function make_include() {
    cd ${LIB_BUILD}
    mkdir -p include/$1
    cp $SRC/${PROJECT_NAME}/$1/*.h include/$1/
}

function copy_lib() {
    cd $LIB_STORE_DIR
    NEW_LIB_NAME=${STALIB_NAME%.a}_${1}.a
    cp ${STALIB_NAME} ${NEW_LIB_NAME}
    mkdir -p ${LIB_BUILD}/lib
    cp ${NEW_LIB_NAME} ${LIB_BUILD}/lib/${NEW_LIB_NAME}
    copy_share_lib $1
}

function copy_share_lib() {
    cd $LIB_STORE_DIR
    if [ ! -e ${DYNLIB_NAME} ]; then
        echo "shared lib ${DYNLIB_NAME} not found; skipping copy_share_lib"
        return 0
    fi
    NEW_DYNLIB_NAME=${DYNLIB_NAME%.so}_${1}.so
    # get real path to deal with the case that the library is a symbolic link
    REAL_DYNLIB_NAME=$(readlink -f ${DYNLIB_NAME})

    cp ${DYNLIB_NAME} ${NEW_DYNLIB_NAME}
    # if the library has branch info, copy it as well
    if [ -f ${DYNLIB_NAME}.staticinfo.json ]; then
        echo "copy branch info"
        cp ${DYNLIB_NAME}.staticinfo.json ${NEW_DYNLIB_NAME}.staticinfo.json
    elif [ -f ${REAL_DYNLIB_NAME}.staticinfo.json ]; then
        echo "copy branch info"
        cp ${REAL_DYNLIB_NAME}.staticinfo.json ${NEW_DYNLIB_NAME}.staticinfo.json
    fi


    if command -v patchelf >/dev/null 2>&1; then
        patchelf --set-soname ${NEW_DYNLIB_NAME} ${NEW_DYNLIB_NAME}
    else
        echo "patchelf not found; skipping --set-soname for ${NEW_DYNLIB_NAME}"
    fi
    mkdir -p ${LIB_BUILD}/lib
    cp ${NEW_DYNLIB_NAME} ${LIB_BUILD}/lib/${NEW_DYNLIB_NAME}
    # if the library has branch info, copy it as well
    if [ -f ${NEW_DYNLIB_NAME}.staticinfo.json ]; then
        echo "copy branch info"
        cp ${NEW_DYNLIB_NAME}.staticinfo.json ${LIB_BUILD}/lib/${NEW_DYNLIB_NAME}.staticinfo.json
    fi
}

function build_san() {
    blue_echo "build sanitizers"
    san_env
    build_lib
    copy_lib san
}

function build_fuzzer() {
    blue_echo "build with fuzzers"
    san_env
    libfuzzer_env
    build_lib
    OLD_OUT=$OUT
    OUT=$OUT/oss_fuzzer
    mkdir -p $OUT
    build_oss_fuzz
    OUT=$OLD_OUT
    copy_lib fuzzer
}

function build_debug_fuzzer() {
    blue_echo "build with fuzzers"
    export CFLAGS="-O0 -g "
    export CXXFLAGS="-O0 -g "
    build_lib
    copy_lib debug
}

function build_cov() {
    blue_echo "build with coverage"
    coverage_env
    build_lib
    copy_lib cov
    OLD_OUT=$OUT
    OUT=$OUT/oss_fuzzer_cov
    mkdir -p $OUT
    build_oss_fuzz
    OUT=$OLD_OUT
}

function build_custom_fuzzer() {
    blue_echo "build with custom fuzzer"
    # san_env
    unset SANITIZER_FLAGS
    libfuzzer_env

    local agentgen_plugin=${AGENTGEN_LLVM_PLUGIN_PATH:-${AGENTGEN_PASS_PLUGIN:-}}
    local agentgen_repo=$AGENTGEN_BUILD_REPO
    local agentgen_candidate
    if [[ -z "$agentgen_plugin" ]]; then
        for agentgen_candidate in "$agentgen_repo/llvm-plugin/build/libAgentGenInstrumentation.so" \
                                  "$agentgen_repo/build/llvm-plugin/libAgentGenInstrumentation.so"; do
            if [[ -f "$agentgen_candidate" ]]; then
                agentgen_plugin=$agentgen_candidate
                break
            fi
        done
    fi
    local agentgen_mode=${AGENTGEN_INSTRUMENTATION_MODE:-}
    if [[ -z "$agentgen_mode" ]]; then
        if [[ -n "$agentgen_plugin" ]]; then agentgen_mode=lto_plugin; else agentgen_mode=legacy_builtin; fi
    fi
    export CUSTOM_FLAGS="-g -Wno-unused-command-line-argument -flto -fuse-ld=lld"
    if [[ "$agentgen_mode" != lto_plugin ]]; then
        CUSTOM_FLAGS+=" -Wl,$INSTRUMENTATION_RUNTIME_LIB_PATH"
    fi
    case "$agentgen_mode" in
        lto_plugin)
            [[ -f "$agentgen_plugin" ]] || { echo "Missing AGENTGEN_LLVM_PLUGIN_PATH: $agentgen_plugin" >&2; return 1; }
            agentgen_plugin=$(realpath "$agentgen_plugin")
            # Wrappers supply a per-link MY_OUTPUT_FILE_NAME and disable the builtin pass.
            export AGENTGEN_LLVM_PLUGIN_PATH=$agentgen_plugin
            export CC="$agentgen_repo/tools/agentgen-clang"
            export CXX="$agentgen_repo/tools/agentgen-clang++"
            export ENABLE_MY_INSTRUMENTATION=false
            export AGENTGEN_PLUGIN_ENABLE=1
            ;;
        legacy_builtin)
            export ENABLE_MY_INSTRUMENTATION=true
            export AGENTGEN_PLUGIN_ENABLE=0
            ;;
        explicit_opt)
            # Library builds must leave uninstrumented LTO bitcode for Executor's opt pipeline.
            export ENABLE_MY_INSTRUMENTATION=false
            export AGENTGEN_PLUGIN_ENABLE=0
            ;;
        *) echo "Invalid AGENTGEN_INSTRUMENTATION_MODE: $agentgen_mode" >&2; return 1 ;;
    esac
    export AR="llvm-ar"
    export RANLIB="llvm-ranlib"

    export CFLAGS="${CFLAGS:-} $COVERAGE_FLAGS $CUSTOM_FLAGS"
    export CXXFLAGS="${CXXFLAGS:-} $COVERAGE_FLAGS $CUSTOM_FLAGS"

    echo $CFLAGS
    echo $CXXFLAGS

    export ENABLE_DEBUG_INFO="true"

    blue_echo $(which ld.lld)
    blue_echo $(which llvm-ar)

    build_lib
    OLD_OUT=$OUT
    OUT=$OUT/custom_fuzzer
    mkdir -p $OUT
    build_oss_fuzz
    OUT=$OLD_OUT
    copy_lib custom

    unset ENABLE_BRANCH_INSTRUMENTATION
    unset ENABLE_MY_INSTRUMENTATION
    unset AGENTGEN_PLUGIN_ENABLE
    unset ENABLE_DEBUG_INFO
    unset ENABLE_FUNCTION_INSTRUMENTATION
    unset AR
    unset RANLIB
    export CC=clang
    export CXX=clang++
}

function build_aflpp_fuzzer() {
    blue_echo "build with afl++"

    san_env
    libfuzzer_env
    build_lib

    export CC=afl-clang-fast
    export CXX=afl-clang-fast++
    OLD_OUT=$OUT
    OUT=$OUT/aflpp_fuzzer
    mkdir -p $OUT
    build_oss_fuzz
    OUT=$OLD_OUT
    copy_lib aflpp
}

function write_magicbytes_to_dict() {
    magic="fmagic=\"\xCA\xFE\xBA\""
    echo $magic >> ${LIB_BUILD}/fuzzer.dict
}

function append_terminate_to_corpus() {
    #find "$1" -type f -exec sh -c 'printf "\x00" >> "{}"' \;
    for FILE in $(find "$1" -type f); do
        printf "\x00" >> $FILE
    done
}

function save_flags() {
    OLD_CFLAGS=$CFLAGS
    OLD_CXXFLAGS=$CXXFLAGS
    unset CFLAGS
    unset CXXFLAGS
}

function load_flags() {
    export CFLAGS=$OLD_CFLAGS
    export CXXFLAGS=$OLD_CXXFLAGS
}

function build_all() {
    local agentgen_runtime
    agentgen_runtime=$("$AGENTGEN_BUILD_REPO/tools/agentgen-runtime-path")
    local -x INSTRUMENTATION_RUNTIME_LIB_PATH="$agentgen_runtime"
    init
    download
    build_fuzzer
    build_debug_fuzzer
    build_custom_fuzzer
    build_corpus
    build_dict
    build_cov
    copy_include
    build_bc
    write_magicbytes_to_dict
}
