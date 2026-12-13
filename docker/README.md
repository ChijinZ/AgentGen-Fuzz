# LLVM 20 Docker image

The Linux x86-64 image includes `refiner`, `agentgen_tool`, OpenCode,
Clang, LLD, `llvm-profdata`, `llvm-cov`, the AgentGen compiler wrappers,
the LLVM 20 pass plugin, and its instrumentation runtime.

## Build

Use Docker with Buildx and a Linux x86-64 build of
`libinstrument_runtime.so` that supports the AgentGen pass ABI and switch
records. The runtime comes from a separate project. The
[LLVM plugin guide](../llvm-plugin/README.md) describes its build and ABI
requirements.

From the repository root, run:

```sh
bash docker/build-image.sh /path/to/libinstrument_runtime.so
```

The script loads `agentgen-fuzz:llvm20` into the local Docker image store.
It copies the supplied runtime into the image and records its SHA-256 in
the image metadata. Pass a second argument to set a different image tag.

## Run the example

```sh
docker run --rm --network none agentgen-fuzz:llvm20
```

The example uses [Little CMS 2.20](https://github.com/mm2/Little-CMS/releases/tag/lcms2.20)
to convert a white sRGB pixel to CIE Lab and check the result. The test
compiles the example driver with `agentgen_tool`, runs it with the LLVM
pass and runtime, and checks that `llvm-cov` recorded execution inside
Little CMS. It also checks that `refiner` and OpenCode start. The example
runs without a model account or internet access.

To see an individual tool's options, pass its command to the container:

```sh
docker run --rm --network none agentgen-fuzz:llvm20 agentgen_tool --help
docker run --rm --network none agentgen-fuzz:llvm20 refiner --help
docker run --rm --network none agentgen-fuzz:llvm20 opencode --version
```
