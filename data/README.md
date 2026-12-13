# Build files for a library

Each library has a directory containing `build.sh` and `config.yaml`. The
[example for cJSON](cJSON/build.sh) uses [common.sh](common.sh) for the shared
build steps.

## Build script

Set `PROJECT_NAME` to the project name, `STALIB_NAME` to the static library
file name, and `DYNLIB_NAME` to the shared library file name. Set `LIB_STORE_DIR`
to the directory where the build writes these files.

The script defines how to download sources, compile the library, build its test
drivers, and copy its headers. It can also prepare sample inputs and a
dictionary of common input strings. The shared `build_all` function runs these
steps and places the result under `output/build/<project>`.

## Configuration file

Set `project_name`, `static_lib_name`, and `dyn_lib_name` in `config.yaml` to
match the three names in the build script.

Use `extra_c_flags` for additional compiler arguments. For a file created under
the project's build directory, use `${BUILD_DIR}/` followed by the relative
path. For example, `${BUILD_DIR}/work/lib/libexample.a` refers to that library
file inside `output/build/<project>`.
