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

#include "pixel_yuv_ext_utils.h"

#include "image_log.h"
#include "image_utils.h"
#include "ios"
#include "istream"
#include "image_trace.h"
#include "image_system_properties.h"
#include "media_errors.h"
#include "securec.h"
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
#include "surface_buffer.h"
#endif

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "PixelYuvExtUtils"

namespace OHOS {
namespace Media {

static const uint8_t NUM_2 = 2;
static const uint8_t NUM_4 = 4;
static const uint32_t BYTE_PER_PIXEL = 2;
static const float ROUND_FLOAT_NUMBER = 0.5f;

static const std::map<PixelFormat, AVPixelFormat> FFMPEG_PIXEL_FORMAT_MAP = {
    {PixelFormat::UNKNOWN, AVPixelFormat::AV_PIX_FMT_NONE},
    {PixelFormat::NV21, AVPixelFormat::AV_PIX_FMT_NV21},
    {PixelFormat::NV12, AVPixelFormat::AV_PIX_FMT_NV12},
    {PixelFormat::ARGB_8888, AVPixelFormat::AV_PIX_FMT_ARGB},
    {PixelFormat::BGRA_8888, AVPixelFormat::AV_PIX_FMT_BGRA},
};

static int32_t GetYSize(int32_t width, int32_t height)
{
    return width * height;
}

static int32_t GetVOffset(int32_t width, int32_t height)
{
    return width * height + ((width + 1) / NUM_2) * ((height + 1) / NUM_2);
}

static int32_t GetUStride(int32_t width)
{
    return (width + 1) / NUM_2;
}

static int32_t GetUVHeight(int32_t height)
{
    return (height + 1) / NUM_2;
}

// Yuv420SP, u、 v blend planer
static int32_t GetUVStride(int32_t width)
{
    return (width + 1) / NUM_2 * NUM_2;
}

static uint32_t GetImageSize(int32_t width, int32_t height)
{
    return width * height + ((width + 1) / NUM_2) * ((height + 1) / NUM_2) * NUM_2;
}

// Buffer allocations below use GetImageSize() as the element count; compute it in 64 bit and reject the
// request instead of letting an int32 wrap produce a small allocation that the converter then overruns.
static bool GetImageSizeChecked(int32_t width, int32_t height, uint32_t &out)
{
    bool invalid = width <= 0 || height <= 0 || width > INT32_MAX / height;
    CHECK_ERROR_RETURN_RET(invalid, false);
    // (width + 1) must not be evaluated in int32: width == INT32_MAX would overflow it.
    int64_t total = static_cast<int64_t>(width) * height +
        (static_cast<int64_t>(width) + 1) / NUM_2 * ((static_cast<int64_t>(height) + 1) / NUM_2) * NUM_2;
    bool overflow = total <= 0 || total > INT32_MAX;
    CHECK_ERROR_RETURN_RET(overflow, false);
    out = static_cast<uint32_t>(total);
    return true;
}

bool PixelYuvExtUtils::BGRAToYuv420(const uint8_t *src, uint8_t *dst, int srcW, int srcH,
    PixelFormat pixelFormat, YUVDataInfo &info)
{
    CHECK_ERROR_RETURN_RET_LOG(!ConverterHandle::GetInstance().IsReady(), false, "libyuv converter is unavailable");
    auto converter = ConverterHandle::GetInstance().GetHandle();
    int32_t r = 0;
    if (pixelFormat == PixelFormat::NV12) {
        r = converter.ARGBToNV12(src, srcW * NUM_4,
                                 dst, info.yStride,
                                 dst + info.uvOffset,
                                 info.uvStride, srcW, srcH);
    } else if (pixelFormat == PixelFormat::NV21) {
        r = converter.ARGBToNV21(src, srcW * NUM_4,
                                 dst, info.yStride,
                                 dst + info.uvOffset,
                                 info.uvStride, srcW, srcH);
    }
    return r == 0;
}

bool PixelYuvExtUtils::Yuv420ToBGRA(const uint8_t *sample, uint8_t *dstArgb,
    Size &size, PixelFormat pixelFormat, YUVDataInfo &info)
{
    info.uvStride = (info.uvStride +1) & ~1;
    const uint8_t *srcY = sample + info.yOffset;
    const uint8_t *srcUV = sample + info.uvOffset;
    const uint32_t dstStrideARGB = static_cast<uint32_t>(size.width) * NUM_4;
    CHECK_ERROR_RETURN_RET_LOG(!ConverterHandle::GetInstance().IsReady(), false, "libyuv converter is unavailable");
    auto converter = ConverterHandle::GetInstance().GetHandle();
    if (pixelFormat == PixelFormat::NV12) {
        converter.NV12ToARGB(srcY, info.yStride, srcUV, info.uvStride,
            dstArgb, dstStrideARGB, size.width, size.height);
    } else if (pixelFormat == PixelFormat::NV21) {
        converter.NV21ToARGB(srcY, info.yStride, srcUV, info.uvStride,
            dstArgb, dstStrideARGB, size.width, size.height);
    }
    return true;
}

bool PixelYuvExtUtils::Yuv420ToARGB(const uint8_t *sample, uint8_t *dstArgb,
    Size &size, PixelFormat pixelFormat, YUVDataInfo &info)
{
    if (ImageUtils::CheckMulOverflow(size.width, size.height, NUM_4)) {
        IMAGE_LOGE("Yuv420ToARGB alloc size invalid");
        return false;
    }
    std::unique_ptr<uint8_t[]> temp = std::make_unique<uint8_t[]>(size.width * size.height * NUM_4);
    if (!Yuv420ToBGRA(sample, temp.get(), size, pixelFormat, info)) {
        IMAGE_LOGE("Yuv420ToBGRA failed");
        return false;
    }
    CHECK_ERROR_RETURN_RET_LOG(!ConverterHandle::GetInstance().IsReady(), false, "libyuv converter is unavailable");
    auto converter = ConverterHandle::GetInstance().GetHandle();
    bool cond = converter.ARGBToBGRA(temp.get(), size.width * NUM_4, dstArgb,
                                     size.width * NUM_4, size.width, size.height) != SUCCESS;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "ARGBToBGRA failed");
    return true;
}


bool PixelYuvExtUtils::NV12Rotate(uint8_t *src, PixelSize &size, YUVDataInfo &info,
    OpenSourceLibyuv::RotationMode &rotateNum, uint8_t* dst, YUVStrideInfo &dstStrides)
{
    uint32_t tmpSize = 0;
    bool validSize = GetImageSizeChecked(size.dstW, size.dstH, tmpSize);
    CHECK_ERROR_RETURN_RET_LOG(!validSize, false, "NV12Rotate invalid image size");
    std::unique_ptr<uint8_t[]> tmpPixels = std::make_unique<uint8_t[]>(tmpSize);
    uint8_t *srcY = src + info.yOffset;
    uint8_t *srcUV = src + info.uvOffset;
    uint8_t *tmpY = tmpPixels.get();
    uint8_t *tmpU = tmpPixels.get()+ GetYSize(size.dstW, size.dstH);
    uint8_t *tmpV = tmpPixels.get()+ GetVOffset(size.dstW, size.dstH);

    CHECK_ERROR_RETURN_RET_LOG(!ConverterHandle::GetInstance().IsReady(), false, "libyuv converter is unavailable");
    auto converter = ConverterHandle::GetInstance().GetHandle();

    int srcYStride = static_cast<int>(info.yStride);
    int srcUVStride = static_cast<int>(info.uvStride);
    int tmpYStride = size.dstW;
    int tmpUStride = GetUStride(size.dstW);
    int tmpVStride =  GetUStride(size.dstW);
    bool cond = converter.NV12ToI420Rotate(srcY, srcYStride, srcUV, srcUVStride,
        tmpY, tmpYStride,
        tmpU, tmpUStride,
        tmpV, tmpVStride,
        size.srcW, size.srcH, rotateNum) == -1;
    CHECK_ERROR_RETURN_RET(cond, false);

    int dstYStride = static_cast<int>(dstStrides.yStride);
    int dstUVStride = static_cast<int>(dstStrides.uvStride);
    int dstWidth = size.dstW;
    int dstHeight = size.dstH;
    auto dstY = dst + dstStrides.yOffset;
    auto dstUV = dst + dstStrides.uvOffset;
    IMAGE_LOGI("Image params: srcSizeW=%{public}d, srcSizeH=%{public}d, "
        "dstSizeW=%{public}d, dstSizeH=%{public}d, RotationMode=%{public}d",
        size.srcW, size.srcH, size.dstW, size.dstH,
        static_cast<int>(rotateNum));
    IMAGE_LOGI("Strides: srcYStride=%{public}d, srcUVStride=%{public}d, tmpYStride=%{public}d, "
        "tmpUStride=%{public}d, tmpVStride=%{public}d, dstYStride=%{public}d, dstUVStride=%{public}d",
        srcYStride, srcUVStride, tmpYStride, tmpUStride, tmpVStride, dstYStride, dstUVStride);
    cond = converter.I420ToNV12(tmpY, tmpYStride, tmpU, tmpUStride, tmpV, tmpVStride,
        dstY, dstYStride, dstUV, dstUVStride, dstWidth, dstHeight) == -1;
    CHECK_ERROR_RETURN_RET(cond, false);

    return true;
}

// Y8 is a single Y plane without UV. The libyuv NV12 rotate path reads/writes a 1.5x sized
// buffer (Y + UV) on a Y8 source and overruns it, so Y8 must take a dedicated single
// plane rotate path instead of NV12ToI420Rotate/I420ToNV12.
static bool CheckY8PlaneStride(int32_t srcYStride, int32_t dstYStride, int32_t srcW)
{
    bool cond = srcW <= 0 || srcYStride < srcW || dstYStride <= 0;
    CHECK_ERROR_RETURN_RET_LOG(cond, false,
        "invalid Y8 plane stride, srcW:%{public}d, srcYStride:%{public}d, dstYStride:%{public}d",
        srcW, srcYStride, dstYStride);
    return true;
}

// 90 degrees clockwise: dst(x, y) = src(y, srcH - 1 - x), dst width = srcH
static void RotateY8Plane90(const uint8_t *srcY, int32_t srcYStride, int32_t srcW, int32_t srcH,
    uint8_t *dstY, int32_t dstYStride)
{
    for (int32_t r = 0; r < srcH; r++) {
        for (int32_t c = 0; c < srcW; c++) {
            dstY[c * dstYStride + (srcH - 1 - r)] = srcY[r * srcYStride + c];
        }
    }
}

// 180 degrees: dst(r, c) = src(srcH - 1 - r, srcW - 1 - c)
static void RotateY8Plane180(const uint8_t *srcY, int32_t srcYStride, int32_t srcW, int32_t srcH,
    uint8_t *dstY, int32_t dstYStride)
{
    for (int32_t r = 0; r < srcH; r++) {
        const uint8_t *srcRow = srcY + (srcH - 1 - r) * srcYStride;
        uint8_t *dstRow = dstY + r * dstYStride;
        for (int32_t c = 0; c < srcW; c++) {
            dstRow[c] = srcRow[srcW - 1 - c];
        }
    }
}

// 270 degrees clockwise: dst(r', c') = src(srcW - 1 - r', c') with r' = c, c' = r
static void RotateY8Plane270(const uint8_t *srcY, int32_t srcYStride, int32_t srcW, int32_t srcH,
    uint8_t *dstY, int32_t dstYStride)
{
    for (int32_t r = 0; r < srcH; r++) {
        for (int32_t c = 0; c < srcW; c++) {
            dstY[(srcW - 1 - c) * dstYStride + r] = srcY[r * srcYStride + c];
        }
    }
}

static bool RotateY8Plane(const uint8_t *src, YUVDataInfo &info,
    uint8_t *dst, YUVStrideInfo &dstStrides, OpenSourceLibyuv::RotationMode &rotateNum)
{
    int32_t srcW = static_cast<int32_t>(info.imageSize.width);
    int32_t srcH = static_cast<int32_t>(info.imageSize.height);
    const uint8_t *srcY = src + info.yOffset;
    int32_t srcYStride = static_cast<int32_t>(info.yStride);
    uint8_t *dstY = dst + dstStrides.yOffset;
    int32_t dstYStride = static_cast<int32_t>(dstStrides.yStride);
    bool cond = !CheckY8PlaneStride(srcYStride, dstYStride, srcW);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "RotateY8Plane check stride failed");
    int32_t dstWidth = (rotateNum == OpenSourceLibyuv::RotationMode::kRotate180) ? srcW : srcH;
    cond = dstYStride < dstWidth;
    CHECK_ERROR_RETURN_RET_LOG(cond, false,
        "RotateY8Plane dst stride smaller than dst width, dstYStride:%{public}d, dstWidth:%{public}d",
        dstYStride, dstWidth);

    if (rotateNum == OpenSourceLibyuv::RotationMode::kRotate90) {
        RotateY8Plane90(srcY, srcYStride, srcW, srcH, dstY, dstYStride);
    } else if (rotateNum == OpenSourceLibyuv::RotationMode::kRotate180) {
        RotateY8Plane180(srcY, srcYStride, srcW, srcH, dstY, dstYStride);
    } else if (rotateNum == OpenSourceLibyuv::RotationMode::kRotate270) {
        RotateY8Plane270(srcY, srcYStride, srcW, srcH, dstY, dstYStride);
    }
    return true;
}

static bool NV12P010Rotate(YuvPixels yuvPixels, PixelSize& size, YUVDataInfo& info,
    OpenSourceLibyuv::RotationMode& rotateNum, YUVStrideInfo& dstStrides)
{
    uint32_t dstSize = 0;
    bool validSize = GetImageSizeChecked(info.yStride, size.srcH, dstSize);
    CHECK_ERROR_RETURN_RET_LOG(!validSize, false, "NV12P010Rotate invalid image size");
    std::unique_ptr<uint16_t[]> dstPixels = std::make_unique<uint16_t[]>(dstSize);
    uint16_t* srcbuffer = reinterpret_cast<uint16_t *>(yuvPixels.srcPixels);
    uint16_t* srcY = srcbuffer + info.yOffset;
    uint16_t* srcUV = srcbuffer + info.uvOffset;

    uint16_t* dstY = dstPixels.get();
    uint16_t* dstU = dstPixels.get() + GetYSize(info.yStride, size.srcH);
    uint16_t* dstV = dstPixels.get() + GetVOffset(info.yStride, size.srcH);
    CHECK_ERROR_RETURN_RET_LOG(!ConverterHandle::GetInstance().IsReady(), false, "libyuv converter is unavailable");
    auto converter = ConverterHandle::GetInstance().GetHandle();
    bool cond = converter.P010ToI010(srcY, info.yStride, srcUV, GetUVStride(info.yStride),
        dstY, info.yStride, dstU, GetUStride(info.yStride),
        dstV, GetUStride(info.yStride), size.srcW, size.srcH) == -1;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "NV12P010ToI010 failed");

    uint32_t rotateSize = 0;
    validSize = GetImageSizeChecked(size.srcW, size.srcH, rotateSize);
    CHECK_ERROR_RETURN_RET_LOG(!validSize, false, "NV12P010Rotate invalid rotate size");
    std::unique_ptr<uint16_t[]> rotatePixels = std::make_unique<uint16_t[]>(rotateSize);
    uint16_t* rotateY = rotatePixels.get();
    uint16_t* rotateU = rotatePixels.get() + GetYSize(size.dstW, size.dstH);
    uint16_t* rotateV = rotatePixels.get() + GetVOffset(size.dstW, size.dstH);

    cond = converter.I010Rotate(dstY, info.yStride, dstU, GetUStride(info.yStride),
        dstV, GetUStride(info.yStride), rotateY, size.dstW, rotateU, GetUStride(size.dstW),
        rotateV, GetUStride(size.dstW), size.srcW, size.srcH, rotateNum) == -1;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "I010Rotate failed");

    uint16_t* dstbuffer = reinterpret_cast<uint16_t *>(yuvPixels.dstPixels);
    int32_t dstYStride = static_cast<int32_t>(dstStrides.yStride);
    int32_t dstUVStride = static_cast<int32_t>(dstStrides.uvStride);
    uint16_t* dstbufferY = dstbuffer + dstStrides.yOffset;
    uint16_t* dstbufferUV = dstbuffer + dstStrides.uvOffset;
    cond = converter.I010ToP010(rotateY, size.dstW, rotateU, GetUStride(size.dstW), rotateV, GetUStride(size.dstW),
        dstbufferY, dstYStride, dstbufferUV, dstUVStride, size.dstW, size.dstH) == -1;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "I010ToP010 failed");

    return true;
}

bool PixelYuvExtUtils::YuvRotate(uint8_t* srcPixels, const PixelFormat& format, YUVDataInfo& info,
    Size& dstSize, uint8_t* dstPixels, YUVStrideInfo& dstStrides, OpenSourceLibyuv::RotationMode &rotateNum)
{
    int32_t dstWidth = dstSize.width;
    int32_t dstHeight = dstSize.height;
    PixelSize pixelSize = {info.imageSize.width, info.imageSize.height, dstWidth, dstHeight};
    if (format == PixelFormat::Y8) {
        IMAGE_LOGD("YuvRotate single-Y plane rotate enter");
        bool cond = !RotateY8Plane(srcPixels, info, dstPixels, dstStrides, rotateNum);
        CHECK_ERROR_RETURN_RET_LOG(cond, false, "YuvRotate RotateY8Plane fail");
        return true;
    }
    if (format == PixelFormat::YCBCR_P010 || format == PixelFormat::YCRCB_P010) {
        IMAGE_LOGD("YuvRotate P010Rotate enter");
        YuvPixels yuvPixels = {srcPixels, dstPixels, 0, 0};
        if (!NV12P010Rotate(yuvPixels, pixelSize, info, rotateNum, dstStrides)) {
            IMAGE_LOGE("YuvRotate P010Rotate fail");
            return false;
        }
        return true;
    }
    if (!NV12Rotate(srcPixels, pixelSize, info, rotateNum, dstPixels, dstStrides)) {
        return false;
    }

    return true;
}

void PixelYuvExtUtils::ConvertYuvMode(OpenSourceLibyuv::FilterMode &filterMode, const AntiAliasingOption &option)
{
    switch (option) {
        case AntiAliasingOption::NONE:
            filterMode = OpenSourceLibyuv::FilterMode::kFilterNone;
            break;
        case AntiAliasingOption::LOW:
            filterMode = OpenSourceLibyuv::FilterMode::kFilterLinear;
            break;
        case AntiAliasingOption::MEDIUM:
            filterMode = OpenSourceLibyuv::FilterMode::kFilterBilinear;
            break;
        case AntiAliasingOption::HIGH:
            filterMode = OpenSourceLibyuv::FilterMode::kFilterBox;
            break;
        default:
            break;
    }
}

static bool CopyP010Pixels(
    uint16_t *src, YUVStrideInfo &srcStrides, uint16_t *dst, YUVStrideInfo &dstStrides, YuvCopyInfo &yuvCopyInfo)
{
    uint16_t* srcY = src + srcStrides.yOffset;
    // uvOffset is absolute from the buffer base (ImageUtils::GetYuvInfoFromDmaBuffer fills it from the
    // surface plane offset), so it must not be applied on top of yOffset again.
    uint16_t* srcUV = src + srcStrides.uvOffset;
    uint16_t* dstY = dst + dstStrides.yOffset;
    uint16_t* dstUV = dst + dstStrides.uvOffset; // absolute base, same reason as the source side
    uint32_t stride = std::min(srcStrides.yStride, dstStrides.yStride);
    uint32_t uvStride = std::min(srcStrides.uvStride, dstStrides.uvStride);
    uint32_t yHeight = yuvCopyInfo.dstHeight;
    uint32_t uvHeight = static_cast<uint32_t>(GetUVHeight(yHeight));
    // Both plane reads must fit the source buffer: evaluate in 64 bit (the offsets/strides are uint32,
    // their sum wraps) and cover the Y rows actually copied, not only the UV plane tail.
    uint64_t lastRow = (yHeight > 0) ? static_cast<uint64_t>(yHeight - 1) : 0;
    uint64_t yNeedBytes = (static_cast<uint64_t>(srcStrides.yOffset) +
        static_cast<uint64_t>(srcStrides.yStride) * lastRow + stride) * BYTE_PER_PIXEL;
    uint64_t uvNeedBytes = (static_cast<uint64_t>(srcStrides.uvOffset) +
        static_cast<uint64_t>(uvStride) * uvHeight) * BYTE_PER_PIXEL;
    uint64_t srcNeedBytes = std::max(yNeedBytes, uvNeedBytes);
    bool invalidSize = yuvCopyInfo.pixelsSize == 0 || srcNeedBytes > yuvCopyInfo.pixelsSize;
    CHECK_ERROR_RETURN_RET_LOG(invalidSize, false, "CopyP010Pixels src buffer size is invalid, pixelsSize:%{public}u",
        yuvCopyInfo.pixelsSize);

    uint32_t dstPixelsSize = (dstStrides.uvOffset + dstStrides.uvStride * uvHeight) * BYTE_PER_PIXEL;
    for (uint32_t y = 0; y < yHeight; y++) {
        errno_t ret = memcpy_s(dstY, dstPixelsSize, srcY, stride * BYTE_PER_PIXEL);
        if (ret != EOK) {
            IMAGE_LOGE("CopyP010Pixels memcpy dstY failed.");
            return false;
        }
        dstY += dstStrides.yStride;
        dstPixelsSize -= dstStrides.yStride * BYTE_PER_PIXEL;
        srcY += srcStrides.yStride;
    }

    for (uint32_t y = 0; y < uvHeight; y++) {
        errno_t ret = memcpy_s(dstUV, dstPixelsSize, srcUV, uvStride * BYTE_PER_PIXEL);
        if (ret != EOK) {
            IMAGE_LOGE("CopyP010Pixels memcpy dstUV failed.");
            return false;
        }
        dstUV += dstStrides.uvStride;
        dstPixelsSize -= dstStrides.uvStride * BYTE_PER_PIXEL;
        srcUV += srcStrides.uvStride;
    }
    return true;
}

// Returns whether the destination buffer holds a complete scaled image: the caller installs the buffer
// into the PixelMap on success only, so every failed step must be reported instead of just logged.
static bool ScaleP010(YuvPixels yuvPixels, OpenSourceLibyuv::ImageYuvConverter &converter,
    OpenSourceLibyuv::FilterMode &filterMode, YuvImageInfo &yuvInfo, YUVStrideInfo &dstStrides)
{
    bool cond = yuvInfo.width <= 0 || yuvInfo.height <= 0 || yuvInfo.width > (INT32_MAX / yuvInfo.height);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "ScaleP010 invalid yuvInfo size, width:%{public}d, height:%{public}d",
        yuvInfo.width, yuvInfo.height);

    int32_t dstWidth = yuvPixels.sizeType == YuvSizeType::FLOAT ?
        yuvInfo.width * yuvPixels.xAxis + ROUND_FLOAT_NUMBER : yuvPixels.dstWidth;
    int32_t dstHeight = yuvPixels.sizeType == YuvSizeType::FLOAT ?
        yuvInfo.height * yuvPixels.yAxis + ROUND_FLOAT_NUMBER : yuvPixels.dstHeight;
    cond = dstWidth <= 0 || dstHeight <= 0 || dstWidth > (INT32_MAX / dstHeight);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "ScaleP010 invalid dst size, dstWidth:%{public}d, dstHeight:%{public}d",
        dstWidth, dstHeight);
    uint32_t srcAllocSize = 0;
    uint32_t dstAllocSize = 0;
    bool validSize = GetImageSizeChecked(yuvInfo.width, yuvInfo.height, srcAllocSize) &&
        GetImageSizeChecked(dstWidth, dstHeight, dstAllocSize);
    CHECK_ERROR_RETURN_RET_LOG(!validSize, false, "ScaleP010 image size overflow, width:%{public}d, height:%{public}d",
        yuvInfo.width, yuvInfo.height);
    std::unique_ptr<uint16_t[]> srcPixels = std::make_unique<uint16_t[]>(srcAllocSize);
    if (srcPixels == nullptr) {
        IMAGE_LOGE("ScaleP010 srcPixels make unique ptr failed");
        return false;
    }
    uint16_t *srcBuffer = reinterpret_cast<uint16_t *>(yuvPixels.srcPixels);
    YUVStrideInfo srcStrides = {yuvInfo.yuvDataInfo.yStride, yuvInfo.yuvDataInfo.uvStride,
        yuvInfo.yuvDataInfo.yOffset, yuvInfo.yuvDataInfo.uvOffset};
    YUVStrideInfo dstStride = {yuvInfo.width, GetUVStride(yuvInfo.width), 0, GetYSize(yuvInfo.width, yuvInfo.height)};
    IMAGE_LOGI("%{public}s, YuvImageInfo:width:%{public}d, height:%{public}d\n"
        "YUVDataInfo: %{public}s, pixelsSize:%{public}u", __func__, yuvInfo.width,
        yuvInfo.height, yuvInfo.yuvDataInfo.ToString().c_str(), yuvInfo.pixelsSize);
    YuvCopyInfo yuvCopyInfo = {yuvInfo.height, yuvInfo.pixelsSize};
    cond = !CopyP010Pixels(srcBuffer, srcStrides, srcPixels.get(), dstStride, yuvCopyInfo);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "ScaleP010 copy P010 pixels failed");

    uint16_t* srcY = srcPixels.get();
    uint16_t* srcUV = srcPixels.get() + GetYSize(yuvInfo.width, yuvInfo.height);
    int32_t srcWidth = yuvInfo.width;
    int32_t srcHeight = yuvInfo.height;
    uint16_t *dstBuffer = reinterpret_cast<uint16_t *>(yuvPixels.dstPixels);
    std::unique_ptr<uint16_t[]> dstPixels = std::make_unique<uint16_t[]>(srcAllocSize);
    CHECK_ERROR_RETURN_RET_LOG(dstPixels == nullptr, false, "ScaleP010 dstPixels make unique ptr failed");

    uint16_t* dstY = dstPixels.get();
    uint16_t* dstU = dstPixels.get() + GetYSize(srcWidth, srcHeight);
    uint16_t* dstV = dstPixels.get() + GetVOffset(srcWidth, srcHeight);
    if (converter.P010ToI010(srcY, srcWidth, srcUV,
        GetUVStride(srcWidth), dstY, srcWidth, dstU, GetUStride(srcWidth), dstV,
        GetUStride(srcWidth), srcWidth, srcHeight) == -1) {
        IMAGE_LOGE("NV12P010ToI010 failed");
        return false;
    }
    std::unique_ptr<uint16_t[]> scalePixels = std::make_unique<uint16_t[]>(dstAllocSize);
    if (scalePixels == nullptr) {
        IMAGE_LOGE("ScaleP010 scalePixels make unique ptr failed");
        return false;
    }
    uint16_t* scaleY = scalePixels.get();
    uint16_t* scaleU = scalePixels.get() + GetYSize(dstWidth, dstHeight);
    uint16_t* scaleV = scalePixels.get() + GetVOffset(dstWidth, dstHeight);
    if (converter.I420Scale_16(dstY, srcWidth, dstU, GetUStride(srcWidth), dstV,
        GetUStride(srcWidth), srcWidth, srcHeight, scaleY, dstWidth, scaleU,
        GetUStride(dstWidth), scaleV, GetUStride(dstWidth), dstWidth, dstHeight, filterMode) == -1) {
        IMAGE_LOGE("I420Scale_16 failed");
        return false;
    }

    std::unique_ptr<uint16_t[]> dstPixel = std::make_unique<uint16_t[]>(dstAllocSize);
    if (dstPixel == nullptr) {
        IMAGE_LOGE("ScaleP010 dstPixel make unique ptr failed");
        return false;
    }
    uint16_t* dstPixelY = dstPixel.get();
    uint16_t* dstPixelUV = dstPixel.get() + GetYSize(dstWidth, dstHeight);
    if (converter.I010ToP010(scaleY, dstWidth, scaleU, GetUStride(dstWidth),
        scaleV, GetUStride(dstWidth), dstPixelY, dstWidth, dstPixelUV, GetUVStride(dstWidth),
        dstWidth, dstHeight) == -1) {
        IMAGE_LOGE("I010ToP010 failed");
        return false;
    }
    YUVStrideInfo dstPixelStrides = {dstWidth, GetUVStride(dstWidth), 0, GetYSize(dstWidth, dstHeight)};
    yuvCopyInfo.dstHeight = static_cast<uint32_t>(dstHeight);
    yuvCopyInfo.pixelsSize = dstAllocSize * BYTE_PER_PIXEL;
    if (!CopyP010Pixels(dstPixelY, dstPixelStrides, dstBuffer, dstStrides, yuvCopyInfo)) {
        return false;
    }
    return true;
}

bool PixelYuvExtUtils::ScaleYuv420(float xAxis, float yAxis, const AntiAliasingOption &option,
    YuvImageInfo &yuvInfo, uint8_t *src, uint8_t *dst, YUVStrideInfo &dstStrides)
{
    bool ready = ConverterHandle::GetInstance().IsReady();
    CHECK_ERROR_RETURN_RET_LOG(!ready, false, "libyuv converter is unavailable");
    OpenSourceLibyuv::FilterMode filterMode = OpenSourceLibyuv ::FilterMode::kFilterLinear;
    ConvertYuvMode(filterMode, option);

    uint8_t* srcY = src + yuvInfo.yuvDataInfo.yOffset;
    int srcYStride = static_cast<int>(yuvInfo.yuvDataInfo.yStride);
    // uvOffset is absolute from the buffer base, like the other consumers of YUVDataInfo
    // (NV12Rotate/Yuv420ToBGRA/Mirror); deriving it from srcY shifts the plane by yOffset.
    uint8_t* srcUV = src + yuvInfo.yuvDataInfo.uvOffset;
    int srcUVStride = static_cast<int>(yuvInfo.yuvDataInfo.uvStride);
    int srcWidth = yuvInfo.width;
    int srcHeight = yuvInfo.height;
    bool isP010 = (yuvInfo.yuvFormat == PixelFormat::YCBCR_P010 || yuvInfo.yuvFormat == PixelFormat::YCRCB_P010);
    uint32_t bytesPerSample = isP010 ? BYTE_PER_PIXEL : 1;
    // Both planes are read by the converter: the Y rows advance by srcYStride and the UV plane starts at
    // the absolute uvOffset. An unknown size (0) cannot be validated, so it is rejected rather than
    // silently used as "no limit".
    uint64_t lastRow = (srcHeight > 0) ? static_cast<uint64_t>(srcHeight - 1) : 0;
    uint64_t yNeedBytes = (static_cast<uint64_t>(yuvInfo.yuvDataInfo.yOffset) +
        static_cast<uint64_t>(srcYStride) * lastRow + static_cast<uint64_t>(srcWidth)) * bytesPerSample;
    uint64_t uvNeedBytes = (static_cast<uint64_t>(yuvInfo.yuvDataInfo.uvOffset) +
        static_cast<uint64_t>(srcUVStride) * ((static_cast<uint64_t>(srcHeight) + 1) / NUM_2)) * bytesPerSample;
    uint64_t srcNeedBytes = std::max(yNeedBytes, uvNeedBytes);
    bool invalidSrcSize = yuvInfo.pixelsSize == 0 || srcNeedBytes > yuvInfo.pixelsSize;
    CHECK_ERROR_RETURN_RET_LOG(invalidSrcSize, false,
        "ScaleYuv420 src buffer size is invalid, pixelsSize:%{public}u", yuvInfo.pixelsSize);

    int32_t dstWidth = (yuvInfo.width * xAxis + ROUND_FLOAT_NUMBER);
    int32_t dstHeight = (yuvInfo.height * yAxis + ROUND_FLOAT_NUMBER);
    uint8_t* dstY = dst + dstStrides.yOffset;
    int dstYStride = static_cast<int>(dstStrides.yStride);
    uint8_t* dstUV = dst + dstStrides.uvOffset;
    int dstUVStride = static_cast<int>(dstStrides.uvStride);
    auto converter = ConverterHandle::GetInstance().GetHandle();
    YuvPixels yuvPixels = {src, dst, xAxis, yAxis};
    if (isP010) {
        return ScaleP010(yuvPixels, converter, filterMode, yuvInfo, dstStrides);
    }
    bool scaled = converter.NV12Scale(srcY, srcYStride, srcUV, srcUVStride, srcWidth, srcHeight,
        dstY, dstYStride, dstUV, dstUVStride, dstWidth, dstHeight, filterMode) == 0;
    CHECK_ERROR_RETURN_RET_LOG(!scaled, false, "NV12Scale failed");
    return true;
}

bool PixelYuvExtUtils::ScaleYuv420(int32_t dstWidth, int32_t dstHeight, const AntiAliasingOption &option,
    YuvImageInfo &yuvInfo, uint8_t *src, uint8_t *dst, YUVStrideInfo &dstStrides)
{
    bool ready = ConverterHandle::GetInstance().IsReady();
    CHECK_ERROR_RETURN_RET_LOG(!ready, false, "libyuv converter is unavailable");
    OpenSourceLibyuv::FilterMode filterMode = OpenSourceLibyuv ::FilterMode::kFilterLinear;
    ConvertYuvMode(filterMode, option);

    uint8_t* srcY = src + yuvInfo.yuvDataInfo.yOffset;
    int srcYStride = static_cast<int>(yuvInfo.yuvDataInfo.yStride);
    // uvOffset is absolute from the buffer base, like the other consumers of YUVDataInfo
    // (NV12Rotate/Yuv420ToBGRA/Mirror); deriving it from srcY shifts the plane by yOffset.
    uint8_t* srcUV = src + yuvInfo.yuvDataInfo.uvOffset;
    int srcUVStride = static_cast<int>(yuvInfo.yuvDataInfo.uvStride);
    int srcWidth = yuvInfo.width;
    int srcHeight = yuvInfo.height;
    bool isP010 = (yuvInfo.yuvFormat == PixelFormat::YCBCR_P010 || yuvInfo.yuvFormat == PixelFormat::YCRCB_P010);
    uint32_t bytesPerSample = isP010 ? BYTE_PER_PIXEL : 1;
    // Both planes are read by the converter: the Y rows advance by srcYStride and the UV plane starts at
    // the absolute uvOffset. An unknown size (0) cannot be validated, so it is rejected rather than
    // silently used as "no limit".
    uint64_t lastRow = (srcHeight > 0) ? static_cast<uint64_t>(srcHeight - 1) : 0;
    uint64_t yNeedBytes = (static_cast<uint64_t>(yuvInfo.yuvDataInfo.yOffset) +
        static_cast<uint64_t>(srcYStride) * lastRow + static_cast<uint64_t>(srcWidth)) * bytesPerSample;
    uint64_t uvNeedBytes = (static_cast<uint64_t>(yuvInfo.yuvDataInfo.uvOffset) +
        static_cast<uint64_t>(srcUVStride) * ((static_cast<uint64_t>(srcHeight) + 1) / NUM_2)) * bytesPerSample;
    uint64_t srcNeedBytes = std::max(yNeedBytes, uvNeedBytes);
    bool invalidSrcSize = yuvInfo.pixelsSize == 0 || srcNeedBytes > yuvInfo.pixelsSize;
    CHECK_ERROR_RETURN_RET_LOG(invalidSrcSize, false,
        "ScaleYuv420 src buffer size is invalid, pixelsSize:%{public}u", yuvInfo.pixelsSize);

    uint8_t* dstY = dst + dstStrides.yOffset;
    int dstYStride = static_cast<int>(dstStrides.yStride);
    uint8_t* dstUV = dst + dstStrides.uvOffset;
    int dstUVStride = static_cast<int>(dstStrides.uvStride);
    auto converter = ConverterHandle::GetInstance().GetHandle();

    YuvPixels yuvPixels = {src, dst, 0.0, 0.0, dstWidth, dstHeight, YuvSizeType::INT};
    if (isP010) {
        return ScaleP010(yuvPixels, converter, filterMode, yuvInfo, dstStrides);
    }
    bool scaled = converter.NV12Scale(srcY, srcYStride, srcUV, srcUVStride, srcWidth, srcHeight,
        dstY, dstYStride, dstUV, dstUVStride, dstWidth, dstHeight, filterMode) == 0;
    CHECK_ERROR_RETURN_RET_LOG(!scaled, false, "NV12Scale failed");
    return true;
}

bool PixelYuvExtUtils::FlipYaxis(uint8_t *src, uint8_t *dst, Size &size, PixelFormat format,
    YUVDataInfo &info, YUVStrideInfo &dstStrides)
{
    IMAGE_LOGE("PixelYuvExtUtils FlipYaxis");
    CHECK_ERROR_RETURN_RET_LOG(src == nullptr || dst == nullptr, false, "FlipYaxis src or dst is nullptr");
    uint8_t *srcY = src + info.yOffset;
    uint8_t *srcUV = src + info.uvOffset;
    int srcYStride = static_cast<int>(info.yStride);
    int srcUVStride = static_cast<int>(info.uvStride);
    int32_t width = size.width;
    int32_t height = size.height;

    uint8_t* dstY = dst + dstStrides.yOffset;
    uint8_t* dstUV = dst + dstStrides.uvOffset;
    int dstYStride = static_cast<int>(dstStrides.yStride);
    int dstUVStride = static_cast<int>(dstStrides.uvStride);

    CHECK_ERROR_RETURN_RET_LOG(!ConverterHandle::GetInstance().IsReady(), false, "libyuv converter is unavailable");
    auto converter = ConverterHandle::GetInstance().GetHandle();
    int iret = converter.NV12Copy(srcY, srcYStride, srcUV, srcUVStride, dstY, dstYStride,
        dstUV, dstUVStride, width, -height);
    if (iret == -1) {
        return false;
    }
    return true;
}

bool PixelYuvExtUtils::Mirror(uint8_t *src, uint8_t *dst, Size &size, PixelFormat format, YUVDataInfo &info,
    YUVStrideInfo &dstStrides, bool isReversed)
{
    CHECK_ERROR_RETURN_RET_LOG(!ConverterHandle::GetInstance().IsReady(), false, "libyuv converter is unavailable");
    auto converter = ConverterHandle::GetInstance().GetHandle();
    uint8_t *srcY = src + info.yOffset;
    uint8_t *srcUV = src + info.uvOffset;
    int32_t width = size.width;
    int32_t height = size.height;
    int srcYStride = static_cast<int>(info.yStride);
    int srcUVStride = static_cast<int>(info.uvStride);

    uint8_t *dstY = dst + dstStrides.yOffset;
    uint8_t *dstUV = dst +  dstStrides.uvOffset;
    int dstYStride = static_cast<int>(dstStrides.yStride);
    int dstUVStride = static_cast<int>(dstStrides.uvStride);
    height = isReversed? -height : height;

    int iret = converter.NV12Mirror(srcY, srcYStride, srcUV, srcUVStride, dstY, dstYStride,
        dstUV, dstUVStride, width, height);
    if (iret == -1) {
        return false;
    }
    return true;
}
} // namespace Media
} // namespace OHOS
