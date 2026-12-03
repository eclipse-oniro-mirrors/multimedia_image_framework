/*
 * Copyright (C) 2021 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#ifndef GIF_ENCODE_TYPES_H
#define GIF_ENCODE_TYPES_H

#include <array>
#include <memory>
#include <string>
#include <vector>
#include "abs_image_encoder.h"
#include "gif_encode_buffer.h"

namespace OHOS {
namespace ImagePlugin {

const int NUM_OF_RGB = 3;
const int DICTIONARY_SIZE = 8192;
constexpr size_t GIF_PALETTE_SIZE = 256;
constexpr size_t GIF_COLOR_HASH_SIZE = 512;
constexpr size_t GIF_APPLICATION_ID_SIZE = 11;
constexpr uint8_t GIF_MAX_COLOR_BITS = 8;
constexpr uint8_t GIF_MIN_COLOR_COUNT = 2;
constexpr uint8_t GIF_RED_SHIFT = 16;
constexpr uint8_t GIF_GREEN_SHIFT = 8;
constexpr uint8_t GIF_ALPHA_SHIFT = 24;
constexpr uint8_t GIF_RGBA_BYTES = 4;
constexpr uint8_t GIF_BLUE_OFFSET = 2;
constexpr uint8_t GIF_ALPHA_OFFSET = 3;

typedef struct ColorType {
    uint8_t red;
    uint8_t green;
    uint8_t blue;
} ColorType;

typedef struct ColorCoordinate {
    uint8_t rgb[NUM_OF_RGB];
    uint8_t newColorIndex;
    long pixelNum;
    uint64_t colorSum[NUM_OF_RGB];
    struct ColorCoordinate *next;
} ColorCoordinate;

typedef struct ColorSubdivMap {
    uint8_t rgbMin[NUM_OF_RGB];
    uint8_t rgbWidth[NUM_OF_RGB];
    uint32_t colorNum;
    long pixelNum;
    ColorCoordinate *coordinate;
} ColorSubdivMap;

// Internal plugin controls; these do not extend PackOption or any language binding.
enum class GifDitherMode { NONE, ORDERED };

struct GifApplicationExtension {
    std::array<uint8_t, GIF_APPLICATION_ID_SIZE> identifier {};
    std::vector<uint8_t> data;
};

struct GifEncodeOptions {
    // Opt in because merging changes the externally observable frame count.
    bool mergeIdenticalFrames = false;
    // Opt in because a global table also defines the GIF disposal-background color.
    bool useGlobalPalette = false;
    GifDitherMode dither = GifDitherMode::NONE;
    bool interlaced = false;
    // With merging enabled streaming holds one pending frame to accumulate its delay.
    bool streaming = false;
    // Streaming requires both dimensions up front. Zero means automatic canvas in buffered mode.
    uint16_t canvasWidth = 0;
    uint16_t canvasHeight = 0;
    // Optional plugin-only budgets. Zero preserves the existing unlimited policy.
    // Buffered bytes include owned queue nodes, palette storage and compressed-data capacity;
    // workspaces, options and the incoming/pending frame are outside this queue budget.
    size_t maxBufferedBytes = 0;
    // Logical LZW bytes per frame; allocation failure is handled independently of this limit.
    size_t maxFrameBytes = 0;
    // Combined extension payload and application identifiers are limited to 1 MiB.
    std::string comment;
    // A serialized UTF-8 XMP packet, without GIF sub-block lengths or the magic trailer.
    std::string xmp;
    std::vector<GifApplicationExtension> applicationExtensions;
};

struct GifFrameRect {
    uint16_t left = 0;
    uint16_t top = 0;
    uint16_t width = 0;
    uint16_t height = 0;
};

struct GifFramePalette {
    std::array<ColorType, GIF_PALETTE_SIZE> colors {};
    uint16_t colorCount = 0;
    uint8_t colorBits = 8;
    uint8_t transparentIndex = 0;
    bool hasTransparency = false;
};

struct GifEncodedFrame {
    GifFrameRect rect;
    std::unique_ptr<ColorType[]> palette;
    size_t paletteSize = 0;
    GifByteBuffer data;
    uint16_t delay = 0;
    uint8_t disposal = 1;
    uint8_t colorBits = 1;
    uint8_t transparentIndex = 0;
    bool hasTransparency = false;
    bool useGlobalPalette = false;
    bool interlaced = false;
};

// Validated, owned option snapshots. No std::string/vector allocation occurs during copying.
struct GifApplicationData {
    std::array<uint8_t, GIF_APPLICATION_ID_SIZE> identifier {};
    GifByteBuffer data;
};

struct GifSessionOptions {
    bool mergeIdenticalFrames = false;
    bool useGlobalPalette = false;
    GifDitherMode dither = GifDitherMode::NONE;
    bool interlaced = false;
    bool streaming = false;
    uint16_t canvasWidth = 0;
    uint16_t canvasHeight = 0;
    size_t maxBufferedBytes = 0;
    size_t maxFrameBytes = 0;
    GifByteBuffer comment;
    GifByteBuffer xmp;
    GifBuffer<GifApplicationData> applicationExtensions;

    bool Assign(const GifEncodeOptions &source)
    {
        if (!comment.Assign(reinterpret_cast<const uint8_t *>(source.comment.data()), source.comment.size()) ||
            !xmp.Assign(reinterpret_cast<const uint8_t *>(source.xmp.data()), source.xmp.size()) ||
            !applicationExtensions.Resize(source.applicationExtensions.size())) {
            return false;
        }
        for (size_t i = 0; i < source.applicationExtensions.size(); ++i) {
            applicationExtensions[i].identifier = source.applicationExtensions[i].identifier;
            if (!applicationExtensions[i].data.Assign(source.applicationExtensions[i].data.data(),
                source.applicationExtensions[i].data.size())) {
                return false;
            }
        }
        mergeIdenticalFrames = source.mergeIdenticalFrames;
        useGlobalPalette = source.useGlobalPalette;
        dither = source.dither;
        interlaced = source.interlaced;
        streaming = source.streaming;
        canvasWidth = source.canvasWidth;
        canvasHeight = source.canvasHeight;
        maxBufferedBytes = source.maxBufferedBytes;
        maxFrameBytes = source.maxFrameBytes;
        return true;
    }
};

struct GifFrameOptions {
    uint16_t loop = 0;
    GifBuffer<uint16_t> delayTimes;
    GifByteBuffer disposalTypes;

    bool Assign(const PlEncodeOptions &source)
    {
        if (!delayTimes.Assign(source.delayTimes.data(), source.delayTimes.size()) ||
            !disposalTypes.Assign(source.disposalTypes.data(), source.disposalTypes.size())) {
            return false;
        }
        loop = source.loop;
        return true;
    }
};

} // namespace ImagePlugin
} // namespace OHOS
#endif // GIF_ENCODE_TYPES_H
