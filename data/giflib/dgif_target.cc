#include <stdint.h>
#include <string.h>
#include "gif_lib.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t size)
{
	struct GifInput {
		const uint8_t *data;
		size_t size;
	};
	GifInput input = {Data, size};
	auto reader = +[](GifFileType *gif, GifByteType *buffer, int requested) {
		GifInput *state = static_cast<GifInput *>(gif->UserData);
		if (requested <= 0 || state->size == 0)
			return 0;

		size_t count = static_cast<size_t>(requested);
		if (count > state->size)
			count = state->size;
		memcpy(buffer, state->data, count);
		state->data += count;
		state->size -= count;
		return static_cast<int>(count);
	};

	int error = 0;
	GifFileType *gif = DGifOpen(&input, reader, &error);
	if (gif == NULL)
		return 0;

	if (DGifSlurp(gif) == GIF_OK) {
		GraphicsControlBlock control;
		for (int i = 0; i < gif->ImageCount; ++i)
			DGifSavedExtensionToGCB(gif, i, &control);
	}

	DGifCloseFile(gif, &error);
	return 0;
}
