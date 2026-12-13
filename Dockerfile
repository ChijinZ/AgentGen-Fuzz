FROM rust:1.88.0-bookworm AS rust-build
RUN apt-get update \
    && apt-get install -y --no-install-recommends libfontconfig1-dev libfreetype6-dev libssl-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/agentgen
COPY Cargo.toml Cargo.lock ./
COPY src/ src/
RUN CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_PROFILE_RELEASE_STRIP=symbols \
    cargo build --locked --release --bin refiner --bin agentgen_tool

FROM ubuntu:24.04 AS llvm
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates clang-20 lld-20 llvm-20 libclang-rt-20-dev \
       libc6-dev libstdc++-13-dev libfontconfig1 libssl3t64 python3 \
    && rm -rf /var/lib/apt/lists/*
ENV PATH="/usr/lib/llvm-20/bin:${PATH}"

FROM llvm AS cmake-build
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake ninja-build llvm-20-dev \
    && rm -rf /var/lib/apt/lists/*
FROM cmake-build AS plugin-build
WORKDIR /build
COPY llvm-plugin/ llvm-plugin/
RUN cmake -S llvm-plugin -B pass-build -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DLLVM_DIR="$(llvm-config --cmakedir)" -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
    && cmake --build pass-build --parallel

FROM ubuntu:24.04 AS downloads
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /download
RUN curl -fsSL --retry 3 https://github.com/anomalyco/opencode/releases/download/v1.17.13/opencode-linux-x64-baseline.tar.gz -o opencode.tar.gz \
    && echo '301c245dd81ba80edfb7d6eee7557f58fe0f5174541fb89140b765e554ebc5fd  opencode.tar.gz' | sha256sum -c - \
    && tar -xzf opencode.tar.gz

RUN curl -fsSL --retry 3 https://github.com/mm2/Little-CMS/releases/download/lcms2.20/lcms2-2.20.tar.gz -o lcms.tar.gz \
    && echo '18ff5504fa9cc8a2b1f3591180d90ead16c8a2ea78e530523b46eab70e1ca6b9  lcms.tar.gz' | sha256sum -c - \
    && mkdir little-cms \
    && tar -xzf lcms.tar.gz -C little-cms --strip-components=1

FROM cmake-build AS lcms-build
COPY --from=downloads /download/little-cms/ /opt/agentgen/lcms-source/
COPY docker/lcms/build-library.sh /build-lcms.sh
RUN --network=none bash /build-lcms.sh /opt/agentgen/lcms-source /opt/agentgen/output/build/lcms

FROM llvm AS agentgen
ARG AGENTGEN_RUNTIME_SHA256
LABEL org.opencontainers.image.source="https://github.com/ChijinZ/AgentGen-Fuzz" \
      org.opencontainers.image.description="AgentGen-Fuzz with LLVM 20 and OpenCode" \
      org.agentgen.instrumentation-runtime.sha256="${AGENTGEN_RUNTIME_SHA256}"
ENV MY_LLVM_BIN=/usr/lib/llvm-20/bin \
    AGENTGEN_INSTRUMENTATION_MODE=lto_plugin \
    AGENTGEN_LLVM_PLUGIN_PATH=/opt/agentgen/lib/libAgentGenInstrumentation.so \
    INSTRUMENTATION_RUNTIME_LIB_PATH=/opt/agentgen/lib/libinstrument_runtime.so
WORKDIR /opt/agentgen
COPY --from=rust-build /opt/agentgen/target/release/refiner /opt/agentgen/target/release/agentgen_tool /usr/local/bin/
COPY --from=plugin-build /build/pass-build/libAgentGenInstrumentation.so lib/
COPY --from=instrumentation-runtime /libinstrument_runtime.so lib/
COPY --from=downloads /download/opencode /usr/local/bin/
COPY --from=lcms-build /opt/agentgen/lcms-source/src/ lcms-source/src/
COPY --from=lcms-build /opt/agentgen/lcms-source/include/ lcms-source/include/
COPY --from=lcms-build /opt/agentgen/output/build/lcms/ output/build/lcms/
COPY --chmod=0755 tools/agentgen-clang tools/agentgen-clang++ /usr/local/bin/
COPY src/extern/*.h src/extern/
COPY ban_all.txt ./
COPY data/lcms/config.yaml data/lcms/
COPY docker/lcms/check.sh docker/lcms/driver.cc docker/lcms/main.cc docker/lcms/
COPY LICENSE THIRD_PARTY_NOTICES.md ./
COPY LICENSES/ LICENSES/
RUN printf '%s  %s\n' "$AGENTGEN_RUNTIME_SHA256" lib/libinstrument_runtime.so | sha256sum -c - \
    && chmod 0755 docker/lcms/check.sh \
    && ln -s /opt/agentgen/docker/lcms/check.sh /usr/local/bin/agentgen-smoke \
    && useradd --create-home --shell /bin/bash agentgen \
    && install -d -o agentgen -g agentgen output
USER agentgen
RUN --network=none agentgen-smoke && rm -rf output/lcms
CMD ["agentgen-smoke"]
