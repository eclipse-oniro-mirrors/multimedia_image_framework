/*
 * Copyright (C) 2021-2026 Huawei Device Co., Ltd.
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

#include "pixel_convert_adapter.h"
#include "pixel_yuv_utils.h"
#include <algorithm>
#include <map>

#include "image_log.h"
#include "include/core/SkBitmap.h"
#include "include/core/SkCanvas.h"
#include "include/core/SkColor.h"
#include "include/core/SkColorSpace.h"
#include "include/core/SkImageInfo.h"
#include "include/core/SkPaint.h"
#include "include/core/SkPixmap.h"
#include "media_errors.h"
#ifdef _WIN32
#include <iomanip>
#endif

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "PixelConvertAdapter"

namespace OHOS {
namespace Media {
using namespace std;

static const uint8_t NUM_0 = 0;
static const uint8_t NUM_1 = 1;
static const uint8_t NUM_2 = 2;
static const uint8_t NUM_3 = 3;
static const uint8_t NUM_4 = 4;

const std::map<PixelFormat, AVPixelFormat> PixelConvertAdapter::FFMPEG_PIXEL_FORMAT_MAP = {
    {PixelFormat::UNKNOWN, AV_PIX_FMT_NONE},
    {PixelFormat::NV12, AV_PIX_FMT_NV12},
    {PixelFormat::NV21, AV_PIX_FMT_NV21},
    {PixelFormat::RGB_565, AV_PIX_FMT_RGB565},
    {PixelFormat::RGBA_8888, AV_PIX_FMT_RGBA},
    {PixelFormat::BGRA_8888, AV_PIX_FMT_BGRA},
    {PixelFormat::ARGB_8888, AV_PIX_FMT_ARGB},
    {PixelFormat::RGBA_F16, AV_PIX_FMT_RGBA64},
    {PixelFormat::RGB_888, AV_PIX_FMT_RGB24},
    {PixelFormat::YCRCB_P010, AV_PIX_FMT_P010LE},
    {PixelFormat::YCBCR_P010, AV_PIX_FMT_P010LE},
    {PixelFormat::Y8, AV_PIX_FMT_GRAY8},
};

static const map<PixelFormat, SkColorType> PIXEL_FORMAT_MAP = {
    { PixelFormat::UNKNOWN, SkColorType::kUnknown_SkColorType},
    { PixelFormat::ARGB_8888, SkColorType::kRGBA_8888_SkColorType},
    { PixelFormat::ALPHA_8, SkColorType::kAlpha_8_SkColorType},
    { PixelFormat::ALPHA_U8, SkColorType::kAlpha_8_SkColorType},
    { PixelFormat::ALPHA_F16, SkColorType::kA16_float_SkColorType},
    { PixelFormat::Y8, SkColorType::kGray_8_SkColorType},
    { PixelFormat::RGB_565, SkColorType::kRGB_565_SkColorType},
    { PixelFormat::RGBA_F16, SkColorType::kRGBA_F16_SkColorType},
    { PixelFormat::RGBA_8888, SkColorType::kRGBA_8888_SkColorType},
    { PixelFormat::BGRA_8888, SkColorType::kBGRA_8888_SkColorType},
    { PixelFormat::RGB_888, SkColorType::kRGB_888x_SkColorType},
    { PixelFormat::RGBA_1010102, SkColorType::kRGBA_1010102_SkColorType},
    { PixelFormat::RGBA_U16, SkColorType::kR16G16B16A16_unorm_SkColorType},
};

static SkColorType PixelFormatConvert(const PixelFormat &pixelFormat)
{
    auto formatSearch = PIXEL_FORMAT_MAP.find(pixelFormat);
    return (formatSearch != PIXEL_FORMAT_MAP.end()) ? formatSearch->second : SkColorType::kUnknown_SkColorType;
}

void ARGBToRGBA(uint8_t* srcPixels, uint8_t* dstPixels, uint32_t byteCount)
{
    bool cond = byteCount % NUM_4 != NUM_0;
    CHECK_ERROR_RETURN_LOG(cond, "Pixel count must multiple of 4.");
    uint8_t *src = srcPixels;
    uint8_t *dst = dstPixels;
    for (uint32_t i = NUM_0 ; i < byteCount; i += NUM_4) {
        // 0-R 1-G 2-B 3-A
        dst[NUM_0] = src[NUM_1];
        dst[NUM_1] = src[NUM_2];
        dst[NUM_2] = src[NUM_3];
        dst[NUM_3] = src[NUM_0];
        src += NUM_4;
        dst += NUM_4;
    }
}

void RGBAToARGB(uint8_t* srcPixels, uint8_t* dstPixels, uint32_t byteCount)
{
    bool cond = byteCount % NUM_4 != NUM_0;
    CHECK_ERROR_RETURN_LOG(cond, "Pixel count must multiple of 4.");
    uint8_t *src = srcPixels;
    uint8_t *dst = dstPixels;
    for (uint32_t i = NUM_0 ; i < byteCount; i += NUM_4) {
        // 0-A 1-R 2-G 3-B
        dst[NUM_0] = src[NUM_3];
        dst[NUM_1] = src[NUM_0];
        dst[NUM_2] = src[NUM_1];
        dst[NUM_3] = src[NUM_2];
        src += NUM_4;
        dst += NUM_4;
    }
}

bool PixelConvertAdapter::RGBxToRGB(const uint8_t* srcPixels, uint8_t* dstPixels, uint32_t byteCount)
{
    if (byteCount % NUM_4 != NUM_0) {
        IMAGE_LOGE("Pixel count must be multiple of 4.");
        return false;
    }
    const uint8_t *src = srcPixels;
    uint8_t *dst = dstPixels;
    for (uint32_t i = NUM_0 ; i < byteCount; i += NUM_4) {
        // 0-R 1-G 2-B
        dst[NUM_0] = src[NUM_0];
        dst[NUM_1] = src[NUM_1];
        dst[NUM_2] = src[NUM_2];
        src += NUM_4;
        dst += NUM_3;
    }
    return true;
}

bool PixelConvertAdapter::RGBToRGBx(const uint8_t* srcPixels, uint8_t* dstPixels, uint32_t byteCount)
{
    if (byteCount % NUM_3 != NUM_0) {
        IMAGE_LOGE("Pixel count must be multiple of 3.");
        return false;
    }
    const uint8_t *src = srcPixels;
    uint8_t *dst = dstPixels;
    for (uint32_t i = NUM_0 ; i < byteCount; i += NUM_3) {
        // 0-R 1-G 2-B
        dst[NUM_0] = src[NUM_0];
        dst[NUM_1] = src[NUM_1];
        dst[NUM_2] = src[NUM_2];
        dst[NUM_3] = 0;
        src += NUM_3;
        dst += NUM_4;
    }
    return true;
}

static int32_t GetRGBxRowBytes(const ImageInfo &imgInfo)
{
    if (imgInfo.size.width > INT32_MAX / NUM_4) {
        IMAGE_LOGE("obtained an out of range value for rgbx row bytes, width: %{public}d", imgInfo.size.width);
        return -1;
    }
    return imgInfo.size.width * NUM_4;
}

static int32_t GetRGBxSize(const ImageInfo &imgInfo)
{
    int32_t rowBytes = GetRGBxRowBytes(imgInfo);
    if (rowBytes < 0 || (rowBytes != 0 && imgInfo.size.height > INT32_MAX / rowBytes)) {
        IMAGE_LOGE("obtained an out of range value for rgbx size, width: %{public}d, height: %{public}d",
            imgInfo.size.width, imgInfo.size.height);
        return -1;
    }
    return imgInfo.size.height * rowBytes;
}

static bool ConvertRGB888ToRGBx(const void *&srcPixels, uint32_t &srcRowBytes,
    const ImageInfo &srcInfo, std::unique_ptr<uint8_t[]> &outRGBx)
{
    int32_t srcRGBxSize = GetRGBxSize(srcInfo);
    if (srcRGBxSize <= 0) {
        IMAGE_LOGE("WritePixelsConvert get src rgbx size failed.");
        return false;
    }
    outRGBx = std::make_unique<uint8_t[]>(srcRGBxSize);
    uint32_t srcCompactRowBytes = static_cast<uint32_t>(srcInfo.size.width) * NUM_3;
    CHECK_ERROR_RETURN_RET_LOG(srcRowBytes < srcCompactRowBytes, false,
        "WritePixelsConvert src row bytes %{public}u is less than compact row bytes %{public}u.",
        srcRowBytes, srcCompactRowBytes);
    uint32_t dstRowStep = static_cast<uint32_t>(GetRGBxRowBytes(srcInfo));
    const uint8_t *src = static_cast<const uint8_t*>(srcPixels);
    uint8_t *dst = &outRGBx[0];
    for (int32_t y = 0; y < srcInfo.size.height; y++) {
        if (!PixelConvertAdapter::RGBToRGBx(src, dst, srcCompactRowBytes)) {
            IMAGE_LOGE("WritePixelsConvert RGBToRGBx failed at row %{public}d.", y);
            return false;
        }
        src += srcRowBytes;
        dst += dstRowStep;
    }
    srcPixels = outRGBx.get();
    srcRowBytes = dstRowStep;
    return true;
}

bool PixelConvertAdapter::WritePixelsConvert(const void *srcPixels, uint32_t srcRowBytes, const ImageInfo &srcInfo,
                                             void *dstPixels, const Position &dstPos, uint32_t dstRowBytes,
                                             const ImageInfo &dstInfo)
{
    // basic valid check, other parameters valid check in writePixels method
    if (srcPixels == nullptr || dstPixels == nullptr) {
        IMAGE_LOGE("src or dst pixels invalid.");
        return false;
    }

    SkAlphaType srcAlphaType = static_cast<SkAlphaType>(srcInfo.alphaType);
    SkAlphaType dstAlphaType = static_cast<SkAlphaType>(dstInfo.alphaType);
    SkColorType srcColorType = PixelFormatConvert(srcInfo.pixelFormat);
    SkColorType dstColorType = PixelFormatConvert(dstInfo.pixelFormat);
    SkImageInfo srcImageInfo = SkImageInfo::Make(srcInfo.size.width, srcInfo.size.height, srcColorType, srcAlphaType);
    SkImageInfo dstImageInfo = SkImageInfo::Make(dstInfo.size.width, dstInfo.size.height, dstColorType, dstAlphaType);

    int32_t dstRGBxSize = (dstInfo.pixelFormat == PixelFormat::RGB_888) ?
        GetRGBxSize(dstInfo) : static_cast<int32_t>(NUM_1);
    CHECK_ERROR_RETURN_RET_LOG(dstRGBxSize <= 0, false, "WritePixelsConvert get dst rgbx size failed.");
    auto dstRGBxPixels = std::make_unique<uint8_t[]>(dstRGBxSize);
    auto keepDstPixels = dstPixels;
    dstPixels = (dstInfo.pixelFormat == PixelFormat::RGB_888) ? &dstRGBxPixels[0] : dstPixels;
    dstRowBytes = (dstInfo.pixelFormat == PixelFormat::RGB_888) ?
        static_cast<uint32_t>(GetRGBxRowBytes(dstInfo)) : dstRowBytes;
    if (dstInfo.pixelFormat == PixelFormat::RGB_888 && srcInfo.pixelFormat == PixelFormat::RGB_888 &&
        (srcInfo.size.width != dstInfo.size.width || srcInfo.size.height != dstInfo.size.height)) {
            RGBToRGBx(reinterpret_cast<uint8_t*>(keepDstPixels), reinterpret_cast<uint8_t*>(dstPixels),
                dstInfo.size.width * dstInfo.size.height * NUM_3);
    }
    std::unique_ptr<uint8_t[]> srcRGBxPixels;
    if (srcInfo.pixelFormat == PixelFormat::RGB_888) {
        if (!ConvertRGB888ToRGBx(srcPixels, srcRowBytes, srcInfo, srcRGBxPixels)) {
            return false;
        }
    }
    SkPixmap srcPixmap(srcImageInfo, srcPixels, srcRowBytes);

    SkBitmap dstBitmap;
    if (!dstBitmap.installPixels(dstImageInfo, dstPixels, dstRowBytes)) {
        IMAGE_LOGE("WritePixelsConvert dst bitmap install pixels failed.");
        return false;
    }
    if (!dstBitmap.writePixels(srcPixmap, dstPos.x, dstPos.y)) {
        IMAGE_LOGE("WritePixelsConvert dst bitmap write pixels by source failed.");
        return false;
    }

    if (dstInfo.pixelFormat == PixelFormat::RGB_888) {
        RGBxToRGB(&dstRGBxPixels[0], static_cast<uint8_t*>(keepDstPixels), dstRGBxSize);
    }

    return true;
}

static bool WriteRGB888Region(const SkPixmap &srcPixmap, const ImageInfo &srcInfo, uint8_t *dstPixels,
    const Position &dstPos, uint32_t dstRowBytes, const ImageInfo &dstInfo)
{
    // Clip to the destination in the same way as SkBitmap::writePixels.
    int64_t left = std::max<int64_t>(dstPos.x, 0);
    int64_t top = std::max<int64_t>(dstPos.y, 0);
    int64_t right = std::min<int64_t>(static_cast<int64_t>(dstPos.x) + srcInfo.size.width, dstInfo.size.width);
    int64_t bottom = std::min<int64_t>(static_cast<int64_t>(dstPos.y) + srcInfo.size.height, dstInfo.size.height);
    CHECK_ERROR_RETURN_RET_LOG(right <= left || bottom <= top, false,
        "WriteRegionPixelsConvert region does not intersect the destination.");
    CHECK_ERROR_RETURN_RET_LOG(static_cast<uint64_t>(dstRowBytes) < static_cast<uint64_t>(dstInfo.size.width) * NUM_3,
        false, "WriteRegionPixelsConvert dst row bytes %{public}u is invalid.", dstRowBytes);

    ImageInfo regionInfo = dstInfo;
    regionInfo.size = { static_cast<int32_t>(right - left), static_cast<int32_t>(bottom - top) };
    int32_t regionRowBytes = GetRGBxRowBytes(regionInfo);
    int32_t regionSize = GetRGBxSize(regionInfo);
    CHECK_ERROR_RETURN_RET_LOG(regionRowBytes <= 0 || regionSize <= 0, false,
        "WriteRegionPixelsConvert get region rgbx size failed.");
    auto regionPixels = std::make_unique<uint8_t[]>(regionSize);
    SkImageInfo regionSkInfo = SkImageInfo::Make(regionInfo.size.width, regionInfo.size.height,
        SkColorType::kRGB_888x_SkColorType, static_cast<SkAlphaType>(dstInfo.alphaType));
    if (!srcPixmap.readPixels(regionSkInfo, regionPixels.get(), static_cast<size_t>(regionRowBytes),
        static_cast<int>(left - dstPos.x), static_cast<int>(top - dstPos.y))) {
        IMAGE_LOGE("WriteRegionPixelsConvert convert source pixels failed.");
        return false;
    }
    // Copy back only the written rectangle, row by row with the real destination stride.
    for (int32_t y = 0; y < regionInfo.size.height; y++) {
        uint8_t *dstRow = dstPixels + static_cast<uint64_t>(top + y) * dstRowBytes +
            static_cast<uint64_t>(left) * NUM_3;
        if (!PixelConvertAdapter::RGBxToRGB(regionPixels.get() + static_cast<uint64_t>(y) * regionRowBytes, dstRow,
            static_cast<uint32_t>(regionRowBytes))) {
            IMAGE_LOGE("WriteRegionPixelsConvert RGBxToRGB failed at row %{public}d.", y);
            return false;
        }
    }
    return true;
}

static bool IsRegionWriteTargetFormat(PixelFormat format)
{
    // ARGB_8888 is excluded: it maps to kRGBA_8888 in Skia and needs the two-step PixelMap::WritePixelsToARGB.
    return format == PixelFormat::BGRA_8888 ||
           format == PixelFormat::RGBA_8888 ||
           format == PixelFormat::RGB_888 ||
           format == PixelFormat::RGB_565 ||
           format == PixelFormat::RGBA_F16 ||
           format == PixelFormat::RGBA_1010102;
}

bool PixelConvertAdapter::WriteRegionPixelsConvert(const void *srcPixels, uint32_t srcRowBytes,
    const ImageInfo &srcInfo, void *dstPixels, const Position &dstPos, uint32_t dstRowBytes, const ImageInfo &dstInfo)
{
    CHECK_ERROR_RETURN_RET_LOG(!IsRegionWriteTargetFormat(dstInfo.pixelFormat), false,
        "WriteRegionPixelsConvert unsupported dst format: %{public}d", dstInfo.pixelFormat);
    if (dstInfo.pixelFormat != PixelFormat::RGB_888) {
        // Skia writes these destinations in place with dstRowBytes and keeps pixels outside the rectangle.
        return WritePixelsConvert(srcPixels, srcRowBytes, srcInfo, dstPixels, dstPos, dstRowBytes, dstInfo);
    }
    CHECK_ERROR_RETURN_RET_LOG(srcPixels == nullptr || dstPixels == nullptr, false,
        "WriteRegionPixelsConvert src or dst pixels invalid.");
    std::unique_ptr<uint8_t[]> srcRGBxPixels;
    if (srcInfo.pixelFormat == PixelFormat::RGB_888 && !ConvertRGB888ToRGBx(srcPixels, srcRowBytes, srcInfo,
        srcRGBxPixels)) {
        return false;
    }
    SkImageInfo srcImageInfo = SkImageInfo::Make(srcInfo.size.width, srcInfo.size.height,
        PixelFormatConvert(srcInfo.pixelFormat), static_cast<SkAlphaType>(srcInfo.alphaType));
    SkPixmap srcPixmap(srcImageInfo, srcPixels, srcRowBytes);
    return WriteRGB888Region(srcPixmap, srcInfo, static_cast<uint8_t *>(dstPixels), dstPos, dstRowBytes, dstInfo);
}

bool PixelConvertAdapter::ReadPixelsConvert(const void *srcPixels, const Position &srcPos, uint32_t srcRowBytes,
                                            const ImageInfo &srcInfo, void *dstPixels, uint32_t dstRowBytes,
                                            const ImageInfo &dstInfo)
{
    // basic valid check, other parameters valid check in readPixels method
    if (srcPixels == nullptr || dstPixels == nullptr) {
        IMAGE_LOGE("src or dst pixels invalid.");
        return false;
    }
    SkAlphaType srcAlphaType = static_cast<SkAlphaType>(srcInfo.alphaType);
    SkAlphaType dstAlphaType = static_cast<SkAlphaType>(dstInfo.alphaType);
    SkColorType srcColorType = PixelFormatConvert(srcInfo.pixelFormat);
    SkColorType dstColorType = PixelFormatConvert(dstInfo.pixelFormat);
    SkImageInfo srcImageInfo = SkImageInfo::Make(srcInfo.size.width, srcInfo.size.height, srcColorType, srcAlphaType);
    SkImageInfo dstImageInfo = SkImageInfo::Make(dstInfo.size.width, dstInfo.size.height, dstColorType, dstAlphaType);

    SkBitmap srcBitmap;
    if (!srcBitmap.installPixels(srcImageInfo, const_cast<void *>(srcPixels), srcRowBytes)) {
        IMAGE_LOGE("ReadPixelsConvert src bitmap install pixels failed.");
        return false;
    }
    if (!srcBitmap.readPixels(dstImageInfo, dstPixels, dstRowBytes, srcPos.x, srcPos.y)) {
        IMAGE_LOGE("ReadPixelsConvert read dst pixels from source failed.");
        return false;
    }
    return true;
}

bool PixelConvertAdapter::EraseBitmap(const void *srcPixels, uint32_t srcRowBytes, const ImageInfo &srcInfo,
                                      uint32_t color)
{
    if (srcPixels == nullptr) {
        IMAGE_LOGE("srcPixels is null.");
        return false;
    }
    SkAlphaType srcAlphaType = static_cast<SkAlphaType>(srcInfo.alphaType);
    SkColorType srcColorType = PixelFormatConvert(srcInfo.pixelFormat);
    SkImageInfo srcImageInfo = SkImageInfo::Make(srcInfo.size.width, srcInfo.size.height, srcColorType, srcAlphaType);
    SkBitmap srcBitmap;
    if (!srcBitmap.installPixels(srcImageInfo, const_cast<void *>(srcPixels), srcRowBytes)) {
        IMAGE_LOGE("ReadPixelsConvert src bitmap install pixels failed.");
        return false;
    }
    const SkColor4f skColor = SkColor4f::FromColor(color);
    SkPaint paint;
    paint.setColor4f(skColor, SkColorSpace::MakeSRGB().get());
    paint.setBlendMode(SkBlendMode::kSrc);
    SkCanvas canvas(srcBitmap);
    canvas.drawPaint(paint);
    return true;
}

bool PixelConvertAdapter::YUV420ToRGB888(const uint8_t *in, YuvImageInfo &srcInfo, uint8_t *out, YuvImageInfo &dstInfo)
{
    bool cond = (in == nullptr) || (out == nullptr);
    CHECK_DEBUG_RETURN_RET_LOG(cond, false, "YUV420ToRGB888 input or output buffer is nullptr");
    cond = PixelYuvUtils::YuvScale(const_cast<uint8_t *>(in), srcInfo, out, dstInfo, SWS_BICUBIC) != SUCCESS;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "YUV420ToRGB888 failed");
    return true;
}

} // namespace Media
} // namespace OHOS
