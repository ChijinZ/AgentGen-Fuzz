# LLVM 20 Docker image

The Linux x86-64 image includes `refiner`, `agentgen_tool`, OpenCode,
Clang, LLD, `llvm-profdata`, `llvm-cov`, the AgentGen compiler wrappers,
the LLVM 20 pass plugin, and its instrumentation runtime.

## Build

With Docker and Buildx, run this from the repository root:

```sh
bash docker/build-image.sh
```

The Dockerfile builds the LLVM plugin and instrumentation runtime from the
checked-out source. The script loads `agentgen-fuzz:llvm20` into the local
Docker image store. Pass an image tag as the first argument to override it.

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
