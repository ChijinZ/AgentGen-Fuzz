# Refiner

Refiner takes a C or C++ library and a directory of existing fuzz drivers. It
proposes changes to those drivers so they can test more of the library. To
compile the program, follow the [build instructions](README.md#build-on-linux).

## What you need to run it

- A customized LLVM 17 installation that records which functions and branches
  run, plus its companion Linux shared library. Supply both separately. Put
  the LLVM installation's `bin` directory first in `PATH` and set
  `INSTRUMENTATION_RUNTIME_LIB_PATH` to the full path of the shared library.
- A built target library and your own input drivers. The build scripts under
  `data/` use `MY_LLVM_BIN` to find LLVM and may download dependencies or replace
  the target's existing build directory.
- An OpenAI or DMX account. For OpenAI, set `PROVIDER=openai` and provide
  `OPENAI_MODEL_NAME` and `OPENAI_API_KEY`. For DMX, set `PROVIDER=dmx` and
  provide `DMX_MODEL_NAME` and `DMX_API_KEY`.

## View the command-line options

After building, run this command from the repository root. The placeholder
model name is enough to display help without contacting a model service.

```sh
PROVIDER=openai OPENAI_MODEL_NAME=help-only ./target/release/refiner --help
```

Choose the library by its name under `data/`. Use `--refine-drivers-dir` to give
Refiner the path to your existing drivers. Keep the source directory used to
build Refiner available, since the program looks there for its library
configuration and output directory.
