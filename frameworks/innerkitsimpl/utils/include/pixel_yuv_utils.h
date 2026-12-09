/*
 * Copyright (C) 2024 Huawei Device Co., Ltd.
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

#ifndef FRAMEWORKS_INNERKITSIMPL_UTILS_INCLUDE_PIXEL_YUV_UTILS_H
#define FRAMEWORKS_INNERKITSIMPL_UTILS_INCLUDE_PIXEL_YUV_UTILS_H

#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <memory>
#include <string>
#include "image_type.h"
#include "iosfwd"

#ifdef __cplusplus
extern "C" {
#endif
#include "libavfilter/avfilter.h"
#include "libavutil/avstring.h"
#include "libavfilter/buffersrc.h"
#include "libavfilter/buffersink.h"
#include "libavutil/frame.h"
#include "libavutil/imgutils.h"
#include "libavutil/pixfmt.h"
#include "libswscale/swscale.h"
#ifdef __cplusplus
}
#endif

namespace OHOS {
namespace Media {

class AbsMemory;

// Upper bound for temporary YUV buffers, measured in bytes so uint8_t/uint16_t
// buffers share one effective limit and cannot be doubled by the element size.
// Intentionally below the 4GB decode-side source limit: a single transform may hold
// several full-size temporaries, so this bounds the aggregate peak instead.
constexpr uint64_t MAX_YUV_TEMP_BUFFER_SIZE = 512ULL * 1024 * 1024;

struct YuvBufferDeleter {
    void operator()(void *ptr) const
    {
        std::free(ptr);
    }
};

// calloc returns nullptr on failure (no exception), and the deleter keeps the
// ownership semantics of std::unique_ptr. This avoids the new->unique_ptr
// pattern checked by G.RES.09 while preserving the nothrow error path.
template <typename T>
static inline std::unique_ptr<T, YuvBufferDeleter> MakeZeroedYuvBuffer(size_t count)
{
    if (count == 0 || count > SIZE_MAX / sizeof(T)) {
        return nullptr;
    }
    // CC-OFFNXT(G.RES.09) calloc + custom deleter is the nothrow path; make_unique cannot provide it.
    return std::unique_ptr<T, YuvBufferDeleter>(static_cast<T *>(std::calloc(count, sizeof(T))));
}

struct XYaxis {
    float xAxis = 0;
    float yAxis = 0;
};

struct PixelSize {
    int32_t srcW = 0;
    int32_t srcH = 0;
    int32_t dstW = 0;
    int32_t dstH = 0;
};

struct YuvImageInfo {
    AVPixelFormat format = AVPixelFormat::AV_PIX_FMT_NONE;
    int32_t width;
    int32_t height;
    PixelFormat yuvFormat;
    YUVDataInfo yuvDataInfo;
    uint32_t pixelsSize = 0;
};

struct YuvPixelsP010Translate {
    uint16_t *srcPixels;
    uint16_t *dstPixels;
};

class PixelYuvUtils {
public:
    static int32_t YuvConvertOption(const AntiAliasingOption &option);
    static bool WriteYuvConvert(const void *srcPixels, const ImageInfo &srcInfo, void *dstPixels,
        const Position &dstPos, const YUVDataInfo &yuvDataInfo);
    static bool ReadYuvConvert(const void *srcPixels, const Position &srcPos, YuvImageInfo &srcInfo,
        void *dstPixels, const ImageInfo &dstInfo);
    /**
     * @brief Crop the region and copy it to dstPixels, which must provide at least dstCapacity bytes.
     *        The region derived size is validated against dstCapacity before any copy happens.
     */
    static bool ReadYuvConvert(const void *srcPixels, const Position &srcPos, YuvImageInfo &srcInfo,
        void *dstPixels, const ImageInfo &dstInfo, uint64_t dstCapacity);
    static void SetTranslateDataDefault(uint8_t *srcPixels, int32_t width, int32_t height, PixelFormat format,
        YUVStrideInfo &dstStrides);
    static uint8_t GetYuv420Y(uint32_t x, uint32_t y, YUVDataInfo &info, const uint8_t *in);
    static uint8_t GetYuv420U(uint32_t x, uint32_t y, YUVDataInfo &info, PixelFormat format,
        const uint8_t *in);
    static uint8_t GetYuv420V(uint32_t x, uint32_t y, YUVDataInfo &info, PixelFormat format,
        const uint8_t *in);
    static AVPixelFormat ConvertFormat(const PixelFormat &pixelFormat);
    static bool BGRAToYuv420(const uint8_t *src, YuvImageInfo &srcInfo, uint8_t *dst, YuvImageInfo &dstInfo);
    static bool Yuv420ToBGRA(const uint8_t *in, YuvImageInfo &srcInfo, uint8_t *out,
        YuvImageInfo &dstInfo);
    static bool Yuv420ToARGB(const uint8_t *in, YuvImageInfo &srcInfo, uint8_t *out, YuvImageInfo &dstInfo);
    static bool YuvTranslate(const uint8_t *srcPixels, YUVDataInfo &yuvInfo, uint8_t *dstPixels, XYaxis &xyAxis,
        ImageInfo &info, YUVStrideInfo &dstStrides);
    static bool Yuv420WritePixels(const YUVDataInfo &yuvInfo, uint8_t *srcPixels, ImageInfo &info,
        const uint32_t &color);
    static bool YuvWritePixel(uint8_t *srcPixels, const YUVDataInfo &yuvDataInfo, const PixelFormat &format,
        const Position &pos, const uint32_t &color);
    static bool YuvCrop(uint8_t *srcData, YuvImageInfo &srcInfo, uint8_t *dstData, const Rect &rect,
        YUVStrideInfo &dstStrides);
    static bool YuvRotate(uint8_t *srcData, YuvImageInfo &srcInfo,
        uint8_t *dstData, YuvImageInfo &dstInfo, int32_t degrees);
    static bool YuvFlip(uint8_t *srcData, YuvImageInfo &srcInfo, uint8_t *dstData, bool xAxis);
    static bool YuvReversal(uint8_t *srcData, YuvImageInfo &srcInfo, uint8_t *dstData, YuvImageInfo &dstInfo);
    static int32_t YuvScale(uint8_t *srcPixels, YuvImageInfo &srcInfo,
        uint8_t *dstPixels, YuvImageInfo &dstInfo, int32_t module);
    static void Yuv420SPTranslate(const uint8_t *srcPixels, YUVDataInfo &yuvInfo,
        uint8_t *dstPixels, XYaxis &xyAxis, ImageInfo &info, YUVStrideInfo &strides);
    static bool CheckWidthAndHeightMult(const int32_t &width, const int32_t &height, const int32_t &multiples);

    /**
     * @brief Check the axis is legal, about the overflow and not finite and compare with the max dimension,
     *        if the axis is legal, return true, otherwise return false
     * @param xAxis The x axis it is the offset of the width
     * @param yAxis The y axis it is the offset of the height
     * @param info The image info it is the image info of the source image
     * @return true if the axis is legal, false otherwise
     */
    static bool IsLegalAxis(float xAxis, float yAxis, ImageInfo &info);

    static uint32_t CalcScaleSize(const ImageInfo &imageInfo, float xAxis, float yAxis,
        int32_t &dstWidth, int32_t &dstHeight);

    static std::unique_ptr<AbsMemory> CreateYuvMemory(PixelFormat pixelFormat, const std::string &memoryTag,
        int32_t dstWidth, int32_t dstHeight, AllocatorType allocatorType, uint64_t usage, void *srcSurfaceBuffer,
        YUVStrideInfo &dstStrides);
};
} // namespace Media
} // namespace OHOS

#endif // FRAMEWORKS_INNERKITSIMPL_UTILS_INCLUDE_PIXEL_YUV_UTILS_H
