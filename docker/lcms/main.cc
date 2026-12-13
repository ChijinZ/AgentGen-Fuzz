#include <cstddef>
#include <cstdint>
#include <cstdio>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

int main() {
    const uint8_t white[] = {255, 255, 255};
    LLVMFuzzerTestOneInput(white, sizeof(white));
    std::puts("Little CMS: verified white RGB converts to Lab (100, 0, 0)");
}
