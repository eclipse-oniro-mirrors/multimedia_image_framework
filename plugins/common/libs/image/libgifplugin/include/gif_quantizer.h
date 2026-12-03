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
#ifndef GIF_QUANTIZER_H
#define GIF_QUANTIZER_H

#include "gif_encode_types.h"

namespace OHOS {
namespace ImagePlugin {

class GifQuantizer {
public:
    uint32_t Quantize(const uint32_t *pixels, uint8_t *indices, uint16_t width, uint16_t height,
        uint16_t colorLimit, GifDitherMode dither, GifFramePalette &result);
    void ReleaseWorkspace();

private:
    void MapPixels(const uint32_t *pixels, uint8_t *indices, uint16_t width, uint16_t height,
        const GifFramePalette &result, GifDitherMode dither);
    uint8_t FindNearestColor(uint32_t rgb, const ColorType *palette, uint16_t visibleColors);
    uint32_t BuildColorSubdivMap(ColorSubdivMap *subdivisions, uint32_t *count, uint16_t limit);
    std::unique_ptr<ColorCoordinate[]> coordinates_;
    std::unique_ptr<int16_t[]> nearestColors_;
    std::unique_ptr<ColorCoordinate *[]> sortScratch_;
    size_t sortCapacity_ = 0;
};

} // namespace ImagePlugin
} // namespace OHOS
#endif // GIF_QUANTIZER_H
