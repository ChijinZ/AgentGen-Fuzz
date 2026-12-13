#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>

#include <lcms2.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 3) {
        return 0;
    }

    const std::unique_ptr<void, decltype(&cmsCloseProfile)> srgb(
        cmsCreate_sRGBProfile(), cmsCloseProfile);
    const std::unique_ptr<void, decltype(&cmsCloseProfile)> cie_lab(
        cmsCreateLab4Profile(nullptr), cmsCloseProfile);
    if (!srgb || !cie_lab) {
        std::abort();
    }

    const std::unique_ptr<void, decltype(&cmsDeleteTransform)> transform(
        cmsCreateTransform(srgb.get(), TYPE_RGB_8, cie_lab.get(), TYPE_Lab_DBL,
                           INTENT_RELATIVE_COLORIMETRIC, 0),
        cmsDeleteTransform);
    if (!transform) {
        std::abort();
    }

    cmsCIELab lab{};
    cmsDoTransform(transform.get(), data, &lab, 1);
    const bool white = data[0] == 255 && data[1] == 255 && data[2] == 255;
    if (white && !(std::abs(lab.L - 100.0) < 0.1 &&
                   std::abs(lab.a) < 0.1 && std::abs(lab.b) < 0.1)) {
        std::abort();
    }
    return 0;
}
