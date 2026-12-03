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
#include "gif_quantizer.h"
#include "image_log.h"
#include "media_errors.h"
#include "securec.h"
#include <algorithm>

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_PLUGIN
#undef LOG_TAG
#define LOG_TAG "GifQuantizer"

namespace OHOS {
namespace ImagePlugin {
using namespace Media;
namespace {
const int BITS_IN_BYTE = 8;
const int BITS_PER_PRIM_COLOR = 5;
const int RED_COORDINATE = 10;
const int GREEN_COORDINATE = 5;
const int R_IN_RGB = 0;
const int G_IN_RGB = 1;
const int B_IN_RGB = 2;
const int COLOR_OF_GIF = 256;
const int COLOR_MAP_SIZE = 256;
const int COLOR_ARRAY_SIZE = 32768;
constexpr uint32_t PALETTE_HASH_MIX_SHIFT = 16;
constexpr uint32_t PALETTE_HASH_INDEX_SHIFT = 23;
static uint32_t PaletteHash(uint32_t rgb)
{
    return ((rgb ^ (rgb >> PALETTE_HASH_MIX_SHIFT)) * 0x9E3779B1U) >> PALETTE_HASH_INDEX_SHIFT;
}

static uint8_t PaletteBits(uint16_t count)
{
    uint8_t bits = 1;
    while ((1U << bits) < count) {
        bits++;
    }
    return bits;
}

class ExactColorMap {
public:
    ExactColorMap()
    {
        keys_.fill(UINT32_MAX);
    }

    uint16_t Add(uint32_t rgb, ColorType *palette)
    {
        CHECK_ERROR_RETURN_RET(size_ > COLOR_MAP_SIZE, size_);
        uint32_t slot = PaletteHash(rgb);
        while (keys_[slot] != UINT32_MAX && keys_[slot] != rgb) {
            slot = (slot + 1) & (keys_.size() - 1);
        }
        if (keys_[slot] == rgb) {
            return indices_[slot];
        }
        if (size_ == COLOR_MAP_SIZE) {
            return ++size_;
        }
        keys_[slot] = rgb;
        indices_[slot] = static_cast<uint8_t>(size_);
        palette[size_] = {static_cast<uint8_t>(rgb >> 16), static_cast<uint8_t>(rgb >> 8),
            static_cast<uint8_t>(rgb)};
        return size_++;
    }

    uint16_t Size() const
    {
        return size_;
    }

private:
    std::array<uint32_t, GIF_COLOR_HASH_SIZE> keys_;
    std::array<uint8_t, GIF_COLOR_HASH_SIZE> indices_ {};
    uint16_t size_ = 0;
};

uint16_t InitColorCube(ColorCoordinate *coordinates, size_t pixelCount, const uint32_t *input,
    uint8_t *output, ColorType *palette, bool &hasTransparency)
{
    for (int i = 0; i < COLOR_ARRAY_SIZE; i++) {
        coordinates[i] = {};
        coordinates[i].rgb[R_IN_RGB] = (static_cast<uint32_t>(i) >> RED_COORDINATE) & 0x1F;
        coordinates[i].rgb[G_IN_RGB] = (static_cast<uint32_t>(i) >> GREEN_COORDINATE) & 0x1F;
        coordinates[i].rgb[B_IN_RGB] = static_cast<uint32_t>(i) & 0x1F;
    }
    ExactColorMap exact;
    hasTransparency = false;
    for (size_t i = 0; i < pixelCount; i++) {
        if ((input[i] >> GIF_ALPHA_SHIFT) == 0) {
            hasTransparency = true;
            continue;
        }
        uint32_t red = (input[i] >> 16) & 0xFF;
        uint32_t green = (input[i] >> 8) & 0xFF;
        uint32_t blue = input[i] & 0xFF;
        uint32_t bucket = ((red >> 3) << RED_COORDINATE) | ((green >> 3) << GREEN_COORDINATE) | (blue >> 3);
        auto &coordinate = coordinates[bucket];
        coordinate.pixelNum++;
        coordinate.colorSum[R_IN_RGB] += red;
        coordinate.colorSum[G_IN_RGB] += green;
        coordinate.colorSum[B_IN_RGB] += blue;
        uint16_t index = exact.Add(input[i] & 0xFFFFFF, palette);
        if (index < COLOR_MAP_SIZE) {
            output[i] = static_cast<uint8_t>(index);
        }
    }
    return exact.Size();
}

void InitColorSubdivMap(ColorSubdivMap *colorSubdivMap, int32_t colorSubdivMapSize)
{
    for (int i = 0; i < colorSubdivMapSize; i++) {
        for (int j = 0; j < NUM_OF_RGB; j++) {
            colorSubdivMap[i].rgbWidth[j] = 0xFF;
        }
    }
}

void InitForQuantize(ColorCoordinate *colorCoordinate, ColorSubdivMap* colorSubdivMap)
{
    ColorCoordinate* coordinate = nullptr;
    for (int i = 0; i < COLOR_ARRAY_SIZE; i++) {
        if (colorCoordinate[i].pixelNum > 0) {
            colorSubdivMap[0].pixelNum += colorCoordinate[i].pixelNum;
            if (colorSubdivMap[0].colorNum == 0 || coordinate == nullptr) {
                coordinate = &colorCoordinate[i];
                colorSubdivMap[0].coordinate = &colorCoordinate[i];
                colorSubdivMap[0].colorNum++;
            } else {
                coordinate->next = &colorCoordinate[i];
                coordinate = &colorCoordinate[i];
                colorSubdivMap[0].colorNum++;
            }
        }
    }
    if (coordinate != nullptr) {
        coordinate->next = nullptr;
    }
}

void BuildOutputColorMap(ColorSubdivMap *colorSubdivMap, uint32_t colorSubdivMapSize, ColorType *outputColorMap)
{
    for (uint32_t subdivIndex = 0; subdivIndex < colorSubdivMapSize; ++subdivIndex) {
        if (colorSubdivMap[subdivIndex].colorNum == 0) {
            continue;
        }
        ColorCoordinate *coord = colorSubdivMap[subdivIndex].coordinate;
        uint64_t redWeightedSum   = 0;
        uint64_t greenWeightedSum = 0;
        uint64_t blueWeightedSum  = 0;
        uint64_t totalPixelCount  = 0;
        // Traverse all coordinates belonging to this subdivision
        while (coord != nullptr) {
            const uint64_t pixelCount = static_cast<uint64_t>(coord->pixelNum);
            redWeightedSum   += coord->colorSum[R_IN_RGB];
            greenWeightedSum += coord->colorSum[G_IN_RGB];
            blueWeightedSum  += coord->colorSum[B_IN_RGB];
            totalPixelCount  += pixelCount;
            coord->newColorIndex = static_cast<uint8_t>(subdivIndex);
            coord = coord->next;
        }
        // Safety check: no pixels accumulated (should not normally happen)
        if (totalPixelCount == 0) {
            outputColorMap[subdivIndex].red   = 0;
            outputColorMap[subdivIndex].green = 0;
            outputColorMap[subdivIndex].blue  = 0;
            continue;
        }
        // Compute rounded average values, add half of the divisor to perform integer rounding instead of truncation
        const uint32_t avgRedPrimary =
            static_cast<uint32_t>((redWeightedSum   + totalPixelCount / 2) / totalPixelCount);
        const uint32_t avgGreenPrimary =
            static_cast<uint32_t>((greenWeightedSum + totalPixelCount / 2) / totalPixelCount);
        const uint32_t avgBluePrimary =
            static_cast<uint32_t>((blueWeightedSum  + totalPixelCount / 2) / totalPixelCount);
        // Preserve the original 8-bit channel averages, including their low bits.
        outputColorMap[subdivIndex].red =
            static_cast<uint8_t>(avgRedPrimary);
        outputColorMap[subdivIndex].green =
            static_cast<uint8_t>(avgGreenPrimary);
        outputColorMap[subdivIndex].blue =
            static_cast<uint8_t>(avgBluePrimary);
    }
}

int32_t PrepareSort(ColorSubdivMap *colorSubdivMap, uint32_t colorSubdivMapSize, int &axis)
{
    int maxSize = -1;
    int index = -1;
    for (int i = 0; i < static_cast<int>(colorSubdivMapSize); i++) {
        for (int j = 0; j < NUM_OF_RGB; j++) {
            if ((static_cast<int>(colorSubdivMap[i].rgbWidth[j]) > maxSize) && (colorSubdivMap[i].colorNum > 1)) {
                maxSize = colorSubdivMap[i].rgbWidth[j];
                index = i;
                axis = j;
            }
        }
    }
    return index;
}

bool SortCoordinates(ColorCoordinate **sortArray, ColorSubdivMap *subdivisions, uint32_t index, int axis)
{
    uint32_t count = 0;
    for (ColorCoordinate *color = subdivisions[index].coordinate; color != nullptr; color = color->next) {
        CHECK_ERROR_RETURN_RET(count >= subdivisions[index].colorNum, false);
        sortArray[count++] = color;
    }
    CHECK_ERROR_RETURN_RET(count != subdivisions[index].colorNum, false);
    auto key = [axis](const ColorCoordinate *color) {
        return color->rgb[axis] * COLOR_OF_GIF * COLOR_OF_GIF +
            color->rgb[(axis + 1) % NUM_OF_RGB] * COLOR_OF_GIF + color->rgb[(axis + 2) % NUM_OF_RGB];
    };
    std::sort(sortArray, sortArray + count, [&key](const ColorCoordinate *left, const ColorCoordinate *right) {
        return key(left) < key(right);
    });
    return true;
}

void SubdivColorByPartition(ColorCoordinate *colorCoordinate, ColorSubdivMap *colorSubdivMap,
    uint32_t colorSubdivMapSize, int index, int axis)
{
    long sum =
        static_cast<long>(static_cast<uint64_t>(colorSubdivMap[index].pixelNum) >> 1) - colorCoordinate->pixelNum;
    uint32_t colorNum = 1;
    long pixelNum = colorCoordinate->pixelNum;
    while (colorCoordinate->next != nullptr && sum >= 0 && colorCoordinate->next->next != nullptr) {
        colorCoordinate = colorCoordinate->next;
        colorNum++;
        pixelNum += colorCoordinate->pixelNum;
        sum -= colorCoordinate->next->pixelNum;
    }
    if (axis >= 0 && axis < NUM_OF_RGB) {
        uint32_t maxColor = colorCoordinate->rgb[axis] << (BITS_IN_BYTE - BITS_PER_PRIM_COLOR);
        uint32_t minColor = colorCoordinate->next->rgb[axis] << (BITS_IN_BYTE - BITS_PER_PRIM_COLOR);
        colorSubdivMap[colorSubdivMapSize].coordinate = colorCoordinate->next;
        colorCoordinate->next = nullptr;
        colorSubdivMap[colorSubdivMapSize].pixelNum = colorSubdivMap[index].pixelNum - pixelNum;
        colorSubdivMap[index].pixelNum = pixelNum;
        colorSubdivMap[colorSubdivMapSize].colorNum = colorSubdivMap[index].colorNum - colorNum;
        colorSubdivMap[index].colorNum = colorNum;
        for (int i = 0; i < NUM_OF_RGB; i++) {
            colorSubdivMap[colorSubdivMapSize].rgbMin[i] = colorSubdivMap[index].rgbMin[i];
            colorSubdivMap[colorSubdivMapSize].rgbWidth[i] = colorSubdivMap[index].rgbWidth[i];
        }
        colorSubdivMap[colorSubdivMapSize].rgbWidth[axis] =
            colorSubdivMap[colorSubdivMapSize].rgbMin[axis] +
            colorSubdivMap[colorSubdivMapSize].rgbWidth[axis] - minColor;
        colorSubdivMap[colorSubdivMapSize].rgbMin[axis] = minColor;
        colorSubdivMap[index].rgbWidth[axis] = maxColor - colorSubdivMap[index].rgbMin[axis];
    }
}

void RemapTransparentPixels(const uint32_t *pixels, uint8_t *indices, size_t count, uint8_t transparentIndex)
{
    for (size_t i = 0; i < count; i++) {
        if ((pixels[i] >> GIF_ALPHA_SHIFT) == 0) {
            indices[i] = transparentIndex;
        }
    }
}

} // namespace

uint32_t GifQuantizer::Quantize(const uint32_t *pixels, uint8_t *indices, uint16_t width, uint16_t height,
    uint16_t colorLimit, GifDitherMode dither, GifFramePalette &result)
{
    CHECK_ERROR_RETURN_RET(pixels == nullptr || indices == nullptr || width == 0 || height == 0 ||
        colorLimit < GIF_MIN_COLOR_COUNT || colorLimit > COLOR_MAP_SIZE, ERR_IMAGE_ENCODE_FAILED);
    result = {};
    ColorType *palette = result.colors.data();
    size_t pixelCount = static_cast<size_t>(width) * height;
    if (coordinates_ == nullptr) {
        coordinates_.reset(new (std::nothrow) ColorCoordinate[COLOR_ARRAY_SIZE]);
    }
    CHECK_ERROR_RETURN_RET(coordinates_ == nullptr, ERR_IMAGE_ENCODE_FAILED);
    uint16_t exactCount = InitColorCube(coordinates_.get(), pixelCount, pixels, indices,
        palette, result.hasTransparency);
    uint16_t capacity = colorLimit - (result.hasTransparency ? 1 : 0);
    if (exactCount <= capacity) {
        result.transparentIndex = result.hasTransparency ? static_cast<uint8_t>(exactCount) : 0;
        result.colorCount = exactCount + (result.hasTransparency ? 1 : 0);
        if (result.hasTransparency) {
            RemapTransparentPixels(pixels, indices, pixelCount, result.transparentIndex);
        }
        result.colorBits = PaletteBits(result.colorCount);
        return SUCCESS;
    }
    uint32_t subdivisions = 1;
    ColorSubdivMap colorSubdivMap[COLOR_MAP_SIZE] = {};
    InitColorSubdivMap(colorSubdivMap, COLOR_MAP_SIZE);
    InitForQuantize(coordinates_.get(), colorSubdivMap);
    CHECK_ERROR_RETURN_RET(BuildColorSubdivMap(colorSubdivMap, &subdivisions, capacity) != SUCCESS,
        ERR_IMAGE_ENCODE_FAILED);
    CHECK_ERROR_RETURN_RET(memset_s(palette, sizeof(ColorType) * COLOR_MAP_SIZE,
        0, sizeof(ColorType) * COLOR_MAP_SIZE) != EOK, ERR_IMAGE_ENCODE_FAILED);
    BuildOutputColorMap(colorSubdivMap, subdivisions, palette);
    result.transparentIndex = result.hasTransparency ? static_cast<uint8_t>(subdivisions) : 0;
    result.colorCount = subdivisions + (result.hasTransparency ? 1 : 0);
    if (dither != GifDitherMode::NONE) {
        if (nearestColors_ == nullptr) {
            nearestColors_.reset(new (std::nothrow) int16_t[COLOR_ARRAY_SIZE]);
        }
        CHECK_ERROR_RETURN_RET(nearestColors_ == nullptr, ERR_IMAGE_ENCODE_FAILED);
        std::fill_n(nearestColors_.get(), COLOR_ARRAY_SIZE, static_cast<int16_t>(-1));
    }
    MapPixels(pixels, indices, width, height, result, dither);
    result.colorBits = PaletteBits(result.colorCount);
    return SUCCESS;
}

uint8_t GifQuantizer::FindNearestColor(uint32_t rgb, const ColorType *palette, uint16_t visibleColors)
{
    uint32_t bucket = (((rgb >> 19) & 0x1F) << RED_COORDINATE) |
        (((rgb >> 11) & 0x1F) << GREEN_COORDINATE) | ((rgb >> 3) & 0x1F);
    CHECK_ERROR_RETURN_RET(nearestColors_[bucket] >= 0, static_cast<uint8_t>(nearestColors_[bucket]));
    int red = static_cast<int>((bucket >> RED_COORDINATE) & 0x1F) * 8 + 4;
    int green = static_cast<int>((bucket >> GREEN_COORDINATE) & 0x1F) * 8 + 4;
    int blue = static_cast<int>(bucket & 0x1F) * 8 + 4;
    uint32_t bestDistance = UINT32_MAX;
    uint8_t best = 0;
    for (uint16_t i = 0; i < visibleColors; i++) {
        int dr = red - palette[i].red;
        int dg = green - palette[i].green;
        int db = blue - palette[i].blue;
        uint32_t distance = static_cast<uint32_t>(dr * dr + dg * dg + db * db);
        if (distance < bestDistance) {
            bestDistance = distance;
            best = static_cast<uint8_t>(i);
        }
    }
    nearestColors_[bucket] = best;
    return best;
}

void GifQuantizer::MapPixels(const uint32_t *pixels, uint8_t *indices, uint16_t width, uint16_t height,
    const GifFramePalette &result, GifDitherMode dither)
{
    // A fixed Bayer pattern is stable across frames and does not diffuse errors across transparent pixels.
    static constexpr uint8_t BAYER[16] = {0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5};
    for (uint16_t y = 0; y < height; y++) {
        for (uint16_t x = 0; x < width; x++) {
            size_t position = static_cast<size_t>(y) * width + x;
            uint32_t color = pixels[position];
            if ((color >> GIF_ALPHA_SHIFT) == 0) {
                indices[position] = result.transparentIndex;
                continue;
            }
            uint32_t red = (color >> 16) & 0xFF;
            uint32_t green = (color >> 8) & 0xFF;
            uint32_t blue = color & 0xFF;
            if (dither == GifDitherMode::ORDERED) {
                int offset = static_cast<int>(BAYER[(y & 3) * 4 + (x & 3)]) * 2 - 15;
                uint32_t dr = static_cast<uint32_t>(std::clamp(static_cast<int>(red) + offset, 0, 255));
                uint32_t dg = static_cast<uint32_t>(std::clamp(static_cast<int>(green) + offset, 0, 255));
                uint32_t db = static_cast<uint32_t>(std::clamp(static_cast<int>(blue) + offset, 0, 255));
                indices[position] = FindNearestColor((dr << GIF_RED_SHIFT) | (dg << GIF_GREEN_SHIFT) | db,
                    result.colors.data(),
                    result.colorCount - (result.hasTransparency ? 1 : 0));
            } else {
                uint32_t bucket = ((red >> 3) << RED_COORDINATE) | ((green >> 3) << GREEN_COORDINATE) | (blue >> 3);
                indices[position] = coordinates_[bucket].newColorIndex;
            }
        }
    }
}

uint32_t GifQuantizer::BuildColorSubdivMap(ColorSubdivMap *colorSubdivMap, uint32_t *colorSubdivMapSize, uint16_t limit)
{
    int index = 0;
    int axis = 0;

    while (*colorSubdivMapSize < limit) {
        index = PrepareSort(colorSubdivMap, *colorSubdivMapSize, axis);
        if (index < 0) {
            return SUCCESS;
        }
        size_t count = colorSubdivMap[index].colorNum;
        CHECK_ERROR_RETURN_RET(count > COLOR_ARRAY_SIZE, ERR_IMAGE_ENCODE_FAILED);
        if (sortCapacity_ < count) {
            auto *storage = new (std::nothrow) ColorCoordinate *[count];
            std::unique_ptr<ColorCoordinate *[]> scratch(storage);
            CHECK_ERROR_RETURN_RET(scratch == nullptr, ERR_IMAGE_ENCODE_FAILED);
            sortScratch_ = std::move(scratch);
            sortCapacity_ = count;
        }
        ColorCoordinate **sortArray = sortScratch_.get();
        CHECK_ERROR_RETURN_RET(!SortCoordinates(sortArray, colorSubdivMap, static_cast<uint32_t>(index), axis),
            ERR_IMAGE_ENCODE_FAILED);

        for (int i = 0; i < static_cast<int>(colorSubdivMap[index].colorNum - 1); i++) {
            sortArray[i]->next = sortArray[i + 1];
        }
        sortArray[colorSubdivMap[index].colorNum - 1]->next = nullptr;
        colorSubdivMap[index].coordinate = sortArray[0];
        ColorCoordinate *colorCoordinate = sortArray[0];
        SubdivColorByPartition(colorCoordinate, colorSubdivMap, *colorSubdivMapSize, index, axis);
        (*colorSubdivMapSize)++;
    }

    return SUCCESS;
}

void GifQuantizer::ReleaseWorkspace()
{
    coordinates_.reset();
    nearestColors_.reset();
    sortScratch_.reset();
    sortCapacity_ = 0;
}

} // namespace ImagePlugin
} // namespace OHOS
