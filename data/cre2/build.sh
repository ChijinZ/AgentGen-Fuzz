#!/bin/bash

source ../common.sh

PROJECT_NAME=cre2
STALIB_NAME=libcre2.a
DYNLIB_NAME=libcre2.so
DIR=$(pwd)

set -e
set -x

function download() {
    if [[ ! -z "${DOCKER_CONTAINER:-}" ]]; then
        apt-get update &&
            apt-get -y upgrade &&
            apt-get -y install pkg-config file cmake autoconf automake texinfo libtool &&
            apt-get clean
    fi

    cd $SRC
    if [ -x "$(command -v coscli)" ]; then
        coscli cp cos://sbd-testing-1251316161/bench_archive/LLM_FUZZ/archives/${PROJECT_NAME}.tar.gz ${PROJECT_NAME}.tar.gz
        tar -xvf ${PROJECT_NAME}.tar.gz && rm ${PROJECT_NAME}.tar.gz
        coscli cp cos://sbd-testing-1251316161/bench_archive/LLM_FUZZ/archives/re2.tar.gz re2.tar.gz
        tar -xvf re2.tar.gz && rm re2.tar.gz
        coscli cp cos://sbd-testing-1251316161/bench_archive/LLM_FUZZ/archives/abseil-cpp.tar.gz abseil-cpp.tar.gz
        tar -xvf abseil-cpp.tar.gz && rm abseil-cpp.tar.gz
    else
        mkdir ${PROJECT_NAME}
        git clone --depth 1 https://github.com/PromptFuzz/cre2
        git clone --depth 1 https://github.com/google/re2.git
        git clone --depth=1 https://github.com/abseil/abseil-cpp
    fi
}

function build_absl() {
    pushd $SRC/abseil-cpp
    #For ABSL, we must built it with the same flags passed to fuzzers. ABI mismatch: https://github.com/abseil/abseil-cpp/issues/1524
    rm -rf build
    mkdir -p build && cd build
    cmake -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_INSTALL_PREFIX=$INSTALLDIR -DCMAKE_INSTALL_LIBDIR=$INSTALLDIR/lib -DCMAKE_CXX_FLAGS="-DABSL_MIN_LOG_LEVEL=3 -DABSL_STRIP_LOG=1 -DNDEBUG" .. && make -j$(nproc) && make install    
    popd
}

function build_lib() {
    export INSTALLDIR=$WORK
    mkdir -p $WORK
    LIB_STORE_DIR=$INSTALLDIR/lib
    rm $INSTALLDIR/lib

    export PKG_CONFIG_PATH=$INSTALLDIR/lib/pkgconfig
    #build absl
    build_absl

    # build re2
    pushd $SRC/re2
    CXXFLAGS="$CXXFLAGS -fPIC -DABSL_MIN_LOG_LEVEL=3 -DABSL_STRIP_LOG=1 -DNDEBUG"
    make clean
    make -j$(nproc)
    make install prefix=$INSTALLDIR
    popd

    pushd $SRC/cre2
    ./autogen.sh
    # build cre2
    info "build cre2"
    rm -rf build
    mkdir build
    cd build
    CFLAGS="$CFLAGS -DABSL_MIN_LOG_LEVEL=3 -DABSL_STRIP_LOG=1 -DNDEBUG" \
    CXXFLAGS="$CXXFLAGS -DABSL_MIN_LOG_LEVEL=3 -DABSL_STRIP_LOG=1 -DNDEBUG" \
    ../configure --enable-maintainer-mode 
    make -j$(nproc)
    make install prefix=$INSTALLDIR

    # merge re2 and cre2
    cd $INSTALLDIR/lib
    ar -x libre2.a
    ar -x libcre2.a
    mkdir -p absl_obj 
    mv libabsl*.a absl_obj
    pushd absl_obj
    for FILE in $(ls libabsl*.a)
    do
        ar -x $FILE
    done
    popd
    rm libcre2.a
    ar -rcs libcre2.a *.o absl_obj/*.o
    ${CXX:-g++} ${CXXFLAGS} -fPIC --shared -o libcre2.so *.o
    rm *.o
    popd
    
    # 构建 cre2 fuzzer 库和链接脚本
    build_cre2_fuzzer
}

function build_oss_fuzz() {
    cd $SRC/re2
    $CXX $CXXFLAGS -I. \
        re2/fuzzing/re2_fuzzer.cc -o $OUT/re2_fuzzer \
        $LIB_FUZZING_ENGINE obj/libre2.a -I$INSTALLDIR/include -L$INSTALLDIR/lib/absl_obj -labsl_flags_internal -labsl_flags_marshalling -labsl_flags_reflection -labsl_flags_private_handle_accessor -labsl_flags_commandlineflag -labsl_flags_commandlineflag_internal -labsl_flags_config -labsl_flags_program_name -labsl_cord -labsl_cordz_info -labsl_cord_internal -labsl_cordz_functions -labsl_cordz_handle -labsl_crc_cord_state -labsl_crc32c -labsl_crc_internal -labsl_crc_cpu_detect -labsl_raw_hash_set -labsl_hash -labsl_city   -labsl_hashtablez_sampler -labsl_exponential_biased  -labsl_str_format_internal -labsl_synchronization -labsl_graphcycles_internal -labsl_kernel_timeout_internal -labsl_stacktrace -labsl_symbolize -labsl_debugging_internal -labsl_demangle_internal -labsl_malloc_internal -labsl_time -labsl_civil_time -labsl_strings -labsl_strings_internal -labsl_string_view -labsl_base -lrt -labsl_spinlock_wait -labsl_int128 -labsl_throw_delegate -labsl_raw_logging_internal -labsl_log_severity -labsl_log_globals -labsl_time_zone           
}

function build_cre2_fuzzer() {
    # 构建 cre2 fuzzer 库，包含所有必需的 Abseil 库
    cd $INSTALLDIR/lib
    
    # 创建 cre2_fuzzer 库
    ar -x libcre2.a
    ar -x libre2.a
    
    # 提取所有 Abseil 库的对象文件
    pushd absl_obj
    for FILE in $(ls libabsl*.a)
    do
        ar -x $FILE
    done
    popd
    
    # 创建包含所有依赖的 fuzzer 库
    # 确保使用正确的 globals.cc.o 文件
    if [ -f "absl_obj/globals.cc.o" ]; then
        rm -f globals.cc.o
        cp absl_obj/globals.cc.o .
    fi
    ar -rcs libcre2_fuzzer.a *.o absl_obj/*.o
    
    # 清理对象文件
    rm *.o absl_obj/*.o
    
    popd
    
    # 创建链接脚本
    cat > $INSTALLDIR/link_cre2_fuzzer.sh << 'EOF'
#!/bin/bash

# cre2 fuzzer 链接脚本
# 包含所有必需的 Abseil 库

WORK_DIR="$(dirname "$0")"

# 必需的 Abseil 库列表
ABSL_LIBS=(
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_message.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_globals.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_globals.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_severity.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_format.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_nullguard.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_structured_proto.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_log_sink_set.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_sink.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_entry.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_proto.a"
    "$WORK_DIR/lib/absl_obj/libabsl_strerror.a"
    "$WORK_DIR/lib/absl_obj/libabsl_vlog_config_internal.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_fnmatch.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_check_op.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_conditions.a"
    "$WORK_DIR/lib/absl_obj/libabsl_raw_logging_internal.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_initialize.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_flags.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_globals.a"
    "$WORK_DIR/lib/absl_obj/libabsl_base.a"
    "$WORK_DIR/lib/absl_obj/libabsl_strings.a"
    "$WORK_DIR/lib/absl_obj/libabsl_strings_internal.a"
    "$WORK_DIR/lib/absl_obj/libabsl_string_view.a"
    "$WORK_DIR/lib/absl_obj/libabsl_int128.a"
    "$WORK_DIR/lib/absl_obj/libabsl_throw_delegate.a"
    "$WORK_DIR/lib/absl_obj/libabsl_time.a"
    "$WORK_DIR/lib/absl_obj/libabsl_civil_time.a"
    "$WORK_DIR/lib/absl_obj/libabsl_time_zone.a"
    "$WORK_DIR/lib/absl_obj/libabsl_synchronization.a"
    "$WORK_DIR/lib/absl_obj/libabsl_graphcycles_internal.a"
    "$WORK_DIR/lib/absl_obj/libabsl_kernel_timeout_internal.a"
    "$WORK_DIR/lib/absl_obj/libabsl_stacktrace.a"
    "$WORK_DIR/lib/absl_obj/libabsl_symbolize.a"
    "$WORK_DIR/lib/absl_obj/libabsl_debugging_internal.a"
    "$WORK_DIR/lib/absl_obj/libabsl_demangle_internal.a"
    "$WORK_DIR/lib/absl_obj/libabsl_demangle_rust.a"
    "$WORK_DIR/lib/absl_obj/libabsl_decode_rust_punycode.a"
    "$WORK_DIR/lib/absl_obj/libabsl_utf8_for_code_point.a"
    "$WORK_DIR/lib/absl_obj/libabsl_malloc_internal.a"
    "$WORK_DIR/lib/absl_obj/libabsl_tracing_internal.a"
    "$WORK_DIR/lib/absl_obj/libabsl_cord.a"
    "$WORK_DIR/lib/absl_obj/libabsl_cordz_info.a"
    "$WORK_DIR/lib/absl_obj/libabsl_cord_internal.a"
    "$WORK_DIR/lib/absl_obj/libabsl_cordz_functions.a"
    "$WORK_DIR/lib/absl_obj/libabsl_cordz_handle.a"
    "$WORK_DIR/lib/absl_obj/libabsl_crc_cord_state.a"
    "$WORK_DIR/lib/absl_obj/libabsl_crc32c.a"
    "$WORK_DIR/lib/absl_obj/libabsl_crc_internal.a"
    "$WORK_DIR/lib/absl_obj/libabsl_crc_cpu_detect.a"
    "$WORK_DIR/lib/absl_obj/libabsl_hashtablez_sampler.a"
    "$WORK_DIR/lib/absl_obj/libabsl_exponential_biased.a"
    "$WORK_DIR/lib/absl_obj/libabsl_hash.a"
    "$WORK_DIR/lib/absl_obj/libabsl_city.a"
    "$WORK_DIR/lib/absl_obj/libabsl_str_format_internal.a"
    "$WORK_DIR/lib/absl_obj/libabsl_raw_hash_set.a"
    "$WORK_DIR/lib/absl_obj/libabsl_flags_internal.a"
    "$WORK_DIR/lib/absl_obj/libabsl_flags_marshalling.a"
    "$WORK_DIR/lib/absl_obj/libabsl_flags_reflection.a"
    "$WORK_DIR/lib/absl_obj/libabsl_flags_private_handle_accessor.a"
    "$WORK_DIR/lib/absl_obj/libabsl_flags_commandlineflag.a"
    "$WORK_DIR/lib/absl_obj/libabsl_flags_commandlineflag_internal.a"
    "$WORK_DIR/lib/absl_obj/libabsl_flags_config.a"
    "$WORK_DIR/lib/absl_obj/libabsl_flags_program_name.a"
    "$WORK_DIR/lib/absl_obj/libabsl_leak_check.a"
    "$WORK_DIR/lib/absl_obj/libabsl_examine_stack.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_conditions.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_check_op.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_fnmatch.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_proto.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_structured_proto.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_nullguard.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_format.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_globals.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_message.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_internal_log_sink_set.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_sink.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_entry.a"
    "$WORK_DIR/lib/absl_obj/libabsl_strerror.a"
    "$WORK_DIR/lib/absl_obj/libabsl_vlog_config_internal.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_initialize.a"
    "$WORK_DIR/lib/absl_obj/libabsl_log_flags.a"
)

# 构建链接命令
LINK_CMD="clang++ \$@ -fsanitize=fuzzer -O1 -g -fsanitize=address,undefined -ftrivial-auto-var-init=zero -enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang -I$WORK_DIR/include -I/root/modified_prompt_fuzz_new/src/extern -g -o \${@: -1}.out"

# 添加 cre2 fuzzer 库
LINK_CMD="$LINK_CMD $WORK_DIR/lib/libcre2_fuzzer.a"

# 添加所有 Abseil 库
for lib in "${ABSL_LIBS[@]}"; do
    if [ -f "$lib" ]; then
        LINK_CMD="$LINK_CMD $lib"
    else
        echo "警告：库文件不存在: $lib"
    fi
done

# 添加系统库
LINK_CMD="$LINK_CMD -pthread -lrt"

echo "执行链接命令:"
echo "$LINK_CMD"
eval "$LINK_CMD"
EOF

    # 在链接脚本中追加运行时 sanitizer 环境，抑制符号化与回溯的海量输出
    {
        echo "export ASAN_OPTIONS=abort_on_error=1,symbolize=0,log_to_syslog=0,detect_leaks=0,allocator_may_return_null=1,halt_on_error=1" >> $INSTALLDIR/link_cre2_fuzzer.sh
        echo "export UBSAN_OPTIONS=print_stacktrace=0,halt_on_error=1" >> $INSTALLDIR/link_cre2_fuzzer.sh
    }

    chmod +x $INSTALLDIR/link_cre2_fuzzer.sh
    
    info "cre2 fuzzer 库和链接脚本已创建"
}

function copy_include() {
    mkdir -p $LIB_BUILD/include
    cp $INSTALLDIR/include/cre2.h $LIB_BUILD/include/cre2.h
    # Ensure size_t is defined in headers used by drivers
    sed -i '1s/^/\#include<stddef.h>\n/' $LIB_BUILD/include/cre2.h || true
    sed -i '1s/^/\#include<stddef.h>\n/' $INSTALLDIR/include/cre2.h || true
    if [ -d "$WORK/include" ] && [ -f "$WORK/include/cre2.h" ]; then
        sed -i '1s/^/\#include<stddef.h>\n/' $WORK/include/cre2.h || true
    fi
}

function build_corpus() {
    # add seed corpus.
    cp $DIR/corpus.tar.gz $LIB_BUILD/corpus.tar.gz
    cd $LIB_BUILD
    tar -xvf corpus.tar.gz
    rm corpus.tar.gz
    pwd
}

function build_dict() {
    wget -qO ${LIB_BUILD}/fuzzer.dict \
    https://raw.githubusercontent.com/google/fuzzing/master/dictionaries/regexp.dict
}

build_all
