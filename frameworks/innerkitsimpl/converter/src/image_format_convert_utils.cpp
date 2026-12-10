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

#include "image_format_convert_utils.h"

#include <cmath>
#include <cstring>
#include <map>
#include <new>
#include "hilog/log.h"
#include "image_log.h"
#include "image_utils.h"
#include "log_tags.h"
#include "securec.h"
#include "pixel_convert_adapter.h"

#ifdef __cplusplus
extern "C" {
#endif
#include "libswscale/swscale.h"
#include "libavutil/opt.h"
#include "libavutil/imgutils.h"
#include "libavcodec/avcodec.h"
#ifdef __cplusplus
}
#endif

namespace {
    constexpr uint32_t SRCSLICEY = 0;
    constexpr uint32_t EVEN_ODD_DIVISOR = 2;
    constexpr uint32_t TWO_SLICES = 2;
    constexpr uint32_t BYTES_PER_PIXEL_RGB565 = 2;
    constexpr uint32_t BYTES_PER_PIXEL_RGB = 3;
    constexpr uint32_t BYTES_PER_PIXEL_RGBA = 4;
    constexpr uint32_t BYTES_PER_PIXEL_BGRA = 4;
    constexpr uint32_t STRIDES_PER_PLANE = 8;
    constexpr int32_t PIXEL_MAP_MAX_RAM_SIZE = 600 * 1024 * 1024;
    constexpr uint32_t EVEN_ALIGNMENT = 2;
}

#undef LOG_TAG
#define LOG_TAG "ImageFormatConvert"
namespace OHOS {
namespace Media {
static AVPixelFormat findPixelFormat(PixelFormat format)
{
    auto formatSearch = PixelConvertAdapter::FFMPEG_PIXEL_FORMAT_MAP.find(format);
    if (formatSearch != PixelConvertAdapter::FFMPEG_PIXEL_FORMAT_MAP.end()) {
        return formatSearch->second;
    } else {
        return AV_PIX_FMT_NONE;
    }
}

static bool YuvToRGBParam(const YUVDataInfo &yDInfo, SrcConvertParam &srcParam, DestConvertParam &destParam,
                          DestConvertInfo &destInfo)
{
    srcParam.slice[0] = srcParam.buffer + yDInfo.yOffset;
    srcParam.slice[1] = srcParam.buffer + yDInfo.uvOffset;
    srcParam.stride[0] = static_cast<int>(yDInfo.yStride);
    srcParam.stride[1] = static_cast<int>(yDInfo.uvStride);
    int dstStride = 0;
    if (destInfo.allocType == AllocatorType::DMA_ALLOC) {
        dstStride = static_cast<int>(destInfo.yStride);
        destParam.slice[0] = destInfo.buffer + destInfo.yOffset;
    } else {
        auto bRet = ImageUtils::CalcRGBStride(destParam.format, destParam.width, dstStride);
        if (!bRet) {
            return false;
        }
        destParam.slice[0] = destInfo.buffer;
    }
    destParam.stride[0] = dstStride;
    return true;
}

static bool RGBToYuvParam(const RGBDataInfo &rgbInfo, SrcConvertParam &srcParam, DestConvertParam &destParam,
                          DestConvertInfo &destInfo)
{
    srcParam.slice[0] = srcParam.buffer;
    srcParam.stride[0] = static_cast<int>(rgbInfo.stride);
    int destWidth = static_cast<int>(destParam.width);
    int destHeight = static_cast<int>(destParam.height);
    if (destInfo.allocType == AllocatorType::DMA_ALLOC) {
        destParam.stride[0] = static_cast<int>(destInfo.yStride);
        destParam.stride[1] = static_cast<int>(destInfo.uvStride);
        destParam.slice[0] = destInfo.buffer + destInfo.yOffset;
        destParam.slice[1] = destInfo.buffer + destInfo.uvOffset;
    } else {
        int uvStride = (destWidth % EVEN_ODD_DIVISOR == 0) ? (destWidth) : (destWidth + 1);
        destParam.stride[0] = destWidth;
        destParam.stride[1] = uvStride;
        destParam.slice[0] = destInfo.buffer;
        destParam.slice[1] = destInfo.buffer + destWidth * destHeight;
    }
    return true;
}

static void FillFrameInfo(AVFrame *frame, uint8_t *slice[], int stride[])
{
    if (frame == nullptr) {
        IMAGE_LOGE("frame is null.");
        return;
    }
    frame->data[0] = slice[0];
    frame->data[1] = slice[1];
    frame->linesize[0] = stride[0];
    frame->linesize[1] = stride[1];
}

static bool SoftDecode(const SrcConvertParam &srcParam, const DestConvertParam &destParam)
{
    auto srcformat = findPixelFormat(srcParam.format);
    auto dstformat = findPixelFormat(destParam.format);

    SwsContext *swsContext = sws_getContext(srcParam.width, srcParam.height, srcformat, destParam.width,
        destParam.height, dstformat, SWS_BILINEAR, nullptr, nullptr, nullptr);
    if (swsContext == nullptr) {
        IMAGE_LOGE("Error to create SwsContext.");
        return false;
    }
    AVFrame *srcFrame = av_frame_alloc();
    AVFrame *dstFrame = av_frame_alloc();
    if (srcFrame == nullptr || dstFrame == nullptr) {
        IMAGE_LOGE("FFMpeg: av_frame_alloc failed!");
        av_frame_free(&srcFrame);
        av_frame_free(&dstFrame);
        sws_freeContext(swsContext);
        return false;
    }
    uint8_t *srcSlice[4] = {const_cast<uint8_t *>(srcParam.slice[0]), const_cast<uint8_t *>(srcParam.slice[1]),
        const_cast<uint8_t *>(srcParam.slice[2]), const_cast<uint8_t *>(srcParam.slice[3])};
    FillFrameInfo(srcFrame, srcSlice, const_cast<int *>(srcParam.stride));
    uint8_t *destSlice[4] = {const_cast<uint8_t *>(destParam.slice[0]), const_cast<uint8_t *>(destParam.slice[1]),
        const_cast<uint8_t *>(destParam.slice[2]), const_cast<uint8_t *>(destParam.slice[3])};
    FillFrameInfo(dstFrame, destSlice, const_cast<int *>(destParam.stride));

    auto ret = sws_scale(swsContext, srcFrame->data, srcFrame->linesize, SRCSLICEY, destParam.height,
        dstFrame->data, dstFrame->linesize);
    av_frame_free(&srcFrame);
    av_frame_free(&dstFrame);
    sws_freeContext(swsContext);
    if (ret <= 0) {
        IMAGE_LOGE("Image pixel format conversion failed");
        return false;
    }
    return true;
}

static bool NV12P010ToNV21P010SoftDecode(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo, uint8_t *destBuffer)
{
    // The write loop below is bounded by uvOffset/2, while the caller sizes the buffer from
    // uvOffset + uvStride*uvHeight. Reject inconsistent metadata before writing past the allocation.
    uint64_t uvSamples = static_cast<uint64_t>(yDInfo.uvStride) * yDInfo.uvHeight;
    bool invalidUvInfo = uvSamples < static_cast<uint64_t>(yDInfo.uvOffset) / TWO_SLICES;
    CHECK_ERROR_RETURN_RET_LOG(invalidUvInfo, false,
        "uv plane size (%{public}llu) is smaller than the swap loop bound",
        static_cast<unsigned long long>(uvSamples));
    const uint16_t *src = reinterpret_cast<const uint16_t *>(srcBuffer);
    uint16_t *dst = reinterpret_cast<uint16_t *>(destBuffer);
    const uint16_t *src_uv = src + yDInfo.uvOffset;
    uint16_t *dst_vu = dst + yDInfo.uvOffset;
    uint32_t size_uv = yDInfo.uvOffset / TWO_SLICES;
    for (uint32_t i = 0; i < yDInfo.uvOffset; i++) {
        dst[i] = src[i];
    }
    for (uint32_t i = 0; i < size_uv; i += TWO_SLICES) {
        dst_vu[i] = src_uv[i + 1];
        dst_vu[i + 1] = src_uv[i];
    }
    return true;
}

static bool NV12P010ToNV21P010SoftDecode(const SrcConvertParam &srcParam, const DestConvertParam &destParam)
{
    const uint16_t *srcY = reinterpret_cast<const uint16_t *>(srcParam.slice[0]);
    uint16_t *dstY = reinterpret_cast<uint16_t *>(destParam.slice[0]);
    const uint16_t *srcUV = reinterpret_cast<const uint16_t *>(srcParam.slice[1]);
    uint16_t *dstVU = reinterpret_cast<uint16_t *>(destParam.slice[1]);

    uint32_t yStrideSrc = srcParam.stride[0] / TWO_SLICES;
    uint32_t yStrideDst = destParam.stride[0] / TWO_SLICES;
    uint32_t uvStrideSrc = srcParam.stride[1] / TWO_SLICES;
    uint32_t uvStrideDst = destParam.stride[1] / TWO_SLICES;
    for (uint32_t row = 0; row < srcParam.height; row++) {
        for (uint32_t i = 0; i < srcParam.width; i++) {
            dstY[i] = srcY[i];
        }
        srcY += yStrideSrc;
        dstY += yStrideDst;
    }

    uint32_t uvHeight = (srcParam.height + 1) / TWO_SLICES;
    uint32_t uvWidth = (srcParam.width % EVEN_ODD_DIVISOR == 0 ? srcParam.width : (srcParam.width + 1));
    for (uint32_t row = 0; row < uvHeight; row++) {
        for (uint32_t i = 0; i < uvWidth; i += TWO_SLICES) {
            dstVU[i] = srcUV[i + 1];
            dstVU[i + 1] = srcUV[i];
        }
        srcUV += uvStrideSrc;
        dstVU += uvStrideDst;
    }
    
    return true;
}

static bool RGBAConvert(const RGBDataInfo &rgbInfo, const uint8_t *srcBuffer, uint8_t *dstBuffer,
                        Convert10bitInfo convertInfo)
{
    ImageInfo srcInfo;
    ImageInfo destInfo;
    srcInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    destInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    srcInfo.pixelFormat = convertInfo.srcPixelFormat;
    destInfo.pixelFormat = convertInfo.dstPixelFormat;
    srcInfo.size.width = rgbInfo.width;
    srcInfo.size.height = rgbInfo.height;
    destInfo.size.width = rgbInfo.width;
    destInfo.size.height = rgbInfo.height;

    Position pos;
    if (!PixelConvertAdapter::WritePixelsConvert(srcBuffer, convertInfo.srcBytes, srcInfo,
        dstBuffer, pos, convertInfo.dstBytes, destInfo)) {
        IMAGE_LOGE("RGBAConvert: pixel convert in adapter failed.");
        return false;
    }
    return true;
}

static bool P010ToRGBA10101012SoftDecode(const YUVDataInfo &yDInfo, SrcConvertParam &srcParam,
                                         DestConvertParam &destParam)
{
    CHECK_ERROR_RETURN_RET_LOG(ImageUtils::CheckMulOverflow<uint32_t>(yDInfo.yWidth, yDInfo.yHeight,
        STRIDES_PER_PLANE), false, "Intermediate buffer size overflow!");
    size_t midBufferSize = static_cast<size_t>(yDInfo.yWidth) * yDInfo.yHeight * STRIDES_PER_PLANE;
    if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
        IMAGE_LOGE("Invalid destination buffer size is 0!");
        return false;
    }
    uint8_t *midBuffer = nullptr;
    midBuffer = new(std::nothrow) uint8_t[midBufferSize]();
    if (midBuffer == nullptr) {
        IMAGE_LOGE("Apply space for dest buffer failed!");
        return false;
    }
    DestConvertParam midParam = {yDInfo.yWidth, yDInfo.yHeight};
    midParam.format = PixelFormat::RGBA_F16;
    midParam.buffer = midBuffer;
    midParam.slice[0] = midParam.buffer;
    midParam.stride[0] = static_cast<int>(yDInfo.yWidth * STRIDES_PER_PLANE);
    if (!SoftDecode(srcParam, midParam)) {
        IMAGE_LOGE("RGB manual conversion to YUV failed!");
        delete[] midBuffer;
        return false;
    }
    RGBDataInfo rgbInfo;
    rgbInfo.width = yDInfo.yWidth;
    rgbInfo.height = yDInfo.yHeight;
    Convert10bitInfo convertInfo;
    convertInfo.srcBytes = static_cast<uint32_t>(midParam.stride[0]);
    convertInfo.dstPixelFormat = PixelFormat::RGBA_1010102;
    convertInfo.dstBytes = static_cast<uint32_t>(destParam.stride[0]);
    if (!RGBAConvert(rgbInfo, midParam.slice[0], destParam.slice[0], convertInfo)) {
        IMAGE_LOGE("RGB888ToRGBA1010102: pixel convert in adapter failed.");
        delete[] midBuffer;
        return false;
    }
    delete[] midBuffer;
    return true;
}

static bool YuvP010ToRGBParam(const YUVDataInfo &yDInfo, SrcConvertParam &srcParam, DestConvertParam &destParam,
                              DestConvertInfo &destInfo)
{
    constexpr uint32_t maxP010Stride = static_cast<uint32_t>(INT_MAX) / TWO_SLICES;
    if (yDInfo.yStride > maxP010Stride || yDInfo.uvStride > maxP010Stride) {
        IMAGE_LOGE("Invalid P010 stride");
        return false;
    }
    srcParam.slice[0] = srcParam.buffer + yDInfo.yOffset;
    srcParam.slice[1] = srcParam.buffer + yDInfo.uvOffset * TWO_SLICES;
    srcParam.stride[0] = static_cast<int>(yDInfo.yStride) * static_cast<int>(TWO_SLICES);
    srcParam.stride[1] = static_cast<int>(yDInfo.uvStride) * static_cast<int>(TWO_SLICES);
    int dstStride = 0;
    if (destInfo.allocType == AllocatorType::DMA_ALLOC) {
        dstStride = static_cast<int>(destInfo.yStride);
        destParam.slice[0] = destInfo.buffer + destInfo.yOffset;
    } else {
        auto bRet = ImageUtils::CalcRGBStride(destParam.format, destParam.width, dstStride);
        if (!bRet) {
            return false;
        }
        destParam.slice[0] = destInfo.buffer;
    }
    destParam.stride[0] = dstStride;
    return true;
}

static bool CheckP010IntermediateBudget(const YUVDataInfo &yDInfo)
{
    bool cond = ImageUtils::CheckMulOverflow<uint32_t>(yDInfo.yWidth, yDInfo.yHeight, STRIDES_PER_PLANE);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "P010 intermediate buffer size overflow");
    size_t nestedSize = static_cast<size_t>(yDInfo.yWidth) * yDInfo.yHeight * STRIDES_PER_PLANE;
    size_t outerSize = (static_cast<size_t>(yDInfo.uvOffset) +
        static_cast<size_t>(yDInfo.uvStride) * yDInfo.uvHeight) * TWO_SLICES;
    bool tooLarge = outerSize > PIXEL_MAP_MAX_RAM_SIZE || nestedSize > PIXEL_MAP_MAX_RAM_SIZE ||
        outerSize > PIXEL_MAP_MAX_RAM_SIZE - nestedSize;
    CHECK_ERROR_RETURN_RET_LOG(tooLarge, false,
        "P010 conversion intermediate buffers exceed the heap budget, outer:%{public}zu inner:%{public}zu",
        outerSize, nestedSize);
    return true;
}

static bool YuvP010ToRGB10(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo, PixelFormat srcFormat,
    DestConvertInfo &destInfo, PixelFormat dstFormat)
{
    if (srcBuffer == nullptr || destInfo.buffer == nullptr || yDInfo.yWidth == 0 || yDInfo.yHeight == 0 ||
        yDInfo.uvWidth == 0 || yDInfo.uvHeight == 0) {
        return false;
    }
    SrcConvertParam srcParam = {yDInfo.yWidth, yDInfo.yHeight};
    srcParam.format = srcFormat;
    srcParam.buffer = srcBuffer;
    DestConvertParam destParam = {yDInfo.yWidth, yDInfo.yHeight};
    destParam.format = dstFormat;
    if (!YuvP010ToRGBParam(yDInfo, srcParam, destParam, destInfo)) {
        IMAGE_LOGE("YuvP010 conversion to RGB failed!");
        return false;
    }
    if (srcParam.format == PixelFormat::YCRCB_P010) {
        if (!CheckP010IntermediateBudget(yDInfo)) {
            return false;
        }
        size_t midBufferSize = (static_cast<size_t>(yDInfo.uvOffset) +
            static_cast<size_t>(yDInfo.uvStride) * yDInfo.uvHeight) * TWO_SLICES;
        if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
            IMAGE_LOGE("Invalid destination buffer size is 0!");
            return false;
        }
        uint8_t *midBuffer = nullptr;
        midBuffer = new(std::nothrow) uint8_t[midBufferSize]();
        if (midBuffer == nullptr) {
            IMAGE_LOGE("Apply space for dest buffer failed!");
            return false;
        }
        if (!NV12P010ToNV21P010SoftDecode(srcParam.slice[0], yDInfo, midBuffer)) {
            IMAGE_LOGE("NV12P010 to NV21P010 swap failed");
            delete[] midBuffer;
            return false;
        }
        SrcConvertParam midParam = {yDInfo.yWidth, yDInfo.yHeight};
        midParam.format = srcFormat;
        midParam.buffer = midBuffer;
        // The swap helper copied the source Y plane (already advanced by yOffset) to midBuffer offset 0, so
        // the converted buffer has no leading yOffset prefix.
        midParam.slice[0] = midParam.buffer;
        midParam.slice[1] = midParam.buffer + yDInfo.uvOffset * TWO_SLICES;
        midParam.stride[0] = static_cast<int>(yDInfo.yStride) * TWO_SLICES;
        midParam.stride[1] = static_cast<int>(yDInfo.uvStride) * TWO_SLICES;
        if (!P010ToRGBA10101012SoftDecode(yDInfo, midParam, destParam)) {
            IMAGE_LOGE("P010ToRGBA1010102: pixel convert in adapter failed!");
            delete[] midBuffer;
            return false;
        }
        delete[] midBuffer;
        return true;
    }
    if (!P010ToRGBA10101012SoftDecode(yDInfo, srcParam, destParam)) {
        IMAGE_LOGE("P010ToRGBA1010102: pixel convert in adapter failed!");
        return false;
    }
    return true;
}

static bool RGBToYuvP010Param(const RGBDataInfo &rgbInfo, SrcConvertParam &srcParam, DestConvertParam &destParam,
                              DestConvertInfo &destInfo)
{
    bool overflow = destInfo.allocType != AllocatorType::DMA_ALLOC &&
        ImageUtils::CheckMulOverflow<uint32_t>(destParam.width, destParam.height, TWO_SLICES);
    CHECK_ERROR_RETURN_RET_LOG(overflow, false, "P010 plane offset overflow!");
    srcParam.slice[0] = srcParam.buffer;
    srcParam.stride[0] = static_cast<int>(rgbInfo.stride);

    if (destInfo.allocType == AllocatorType::DMA_ALLOC) {
        destParam.stride[0] = static_cast<int>(destInfo.yStride) * TWO_SLICES;
        destParam.stride[1] = static_cast<int>(destInfo.uvStride) * TWO_SLICES;
        destParam.slice[0] = destInfo.buffer + destInfo.yOffset;
        destParam.slice[1] = destInfo.buffer + destInfo.uvOffset * TWO_SLICES;
    } else {
        int uvStride = (destParam.width % EVEN_ODD_DIVISOR == 0) ?
            static_cast<int>(destParam.width) : static_cast<int>(destParam.width + 1);
        destParam.stride[0] = static_cast<int>(destParam.width) * TWO_SLICES;
        destParam.stride[1] = static_cast<int>(uvStride) * TWO_SLICES;
        destParam.slice[0] = destInfo.buffer;
        destParam.slice[1] = destInfo.buffer + static_cast<size_t>(destParam.width) * destParam.height * TWO_SLICES;
    }
    return true;
}

static bool SwapNV21P010(DestConvertInfo &destInfo)
{
    size_t uvPlaneHeight = (static_cast<size_t>(destInfo.height) + 1) / TWO_SLICES;
    size_t midBufferSize = (static_cast<size_t>(destInfo.yStride) * destInfo.height +
                            static_cast<size_t>(destInfo.uvStride) * uvPlaneHeight) * TWO_SLICES;
    if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
        IMAGE_LOGE("Invalid destination buffer size calculation!");
        return false;
    }
    if (destInfo.buffer == nullptr ||
        (destInfo.allocType != AllocatorType::DMA_ALLOC && destInfo.bufferSize < midBufferSize)) {
        IMAGE_LOGE("Destination buffer is too small, need:%{public}zu actual:%{public}zu",
            midBufferSize, destInfo.bufferSize);
        return false;
    }
    uint8_t *midBuffer = nullptr;
    midBuffer = new(std::nothrow) uint8_t[midBufferSize]();
    if (midBuffer == nullptr) {
        IMAGE_LOGE("apply space for dest buffer failed!");
        return false;
    }

    if (memcpy_s(midBuffer, midBufferSize, destInfo.buffer, midBufferSize) != 0) {
        IMAGE_LOGE("Failed to copy memory for YCRCB!");
        delete[] midBuffer;
        return false;
    }
    SrcConvertParam midParam = {destInfo.width, destInfo.height};
    DestConvertParam destParam = {destInfo.width, destInfo.height};

    midParam.slice[0] = midBuffer + destInfo.yOffset;
    midParam.slice[1] = midBuffer + destInfo.uvOffset * TWO_SLICES;
    midParam.stride[0] = static_cast<int>(destInfo.yStride) * TWO_SLICES;
    midParam.stride[1] = static_cast<int>(destInfo.uvStride) * TWO_SLICES;

    uint32_t dstyStride = 0;
    uint32_t dstuvStride = 0;
    if (destInfo.allocType == AllocatorType::DMA_ALLOC) {
        dstyStride = destInfo.yStride;
        dstuvStride = destInfo.uvStride;
        destParam.slice[0] = destInfo.buffer + destInfo.yOffset;
        destParam.slice[1] = destInfo.buffer + destInfo.uvOffset * TWO_SLICES;
    } else {
        dstyStride = destParam.width;
        dstuvStride = (destParam.width % EVEN_ODD_DIVISOR == 0) ? destParam.width : (destParam.width + 1);
        destParam.slice[0] = destInfo.buffer;
        destParam.slice[1] = destInfo.buffer + static_cast<size_t>(dstyStride) * destParam.height * TWO_SLICES;
    }
    destParam.stride[0] = static_cast<int>(dstyStride * TWO_SLICES);
    destParam.stride[1] = static_cast<int>(dstuvStride * TWO_SLICES);

    bool result = NV12P010ToNV21P010SoftDecode(midParam, destParam);
    if (!result) {
        IMAGE_LOGE("NV12P010ToNV21P010 failed!");
        delete[] midBuffer;
        return false;
    }
    delete[] midBuffer;
    return true;
}

static bool RGBToYuvP010(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo, PixelFormat srcFormat,
                         DestConvertInfo &destInfo, PixelFormat dstFormat)
{
    if (srcBuffer == nullptr || destInfo.buffer == nullptr || rgbInfo.width == 0 || rgbInfo.height == 0) {
        return false;
    }
    SrcConvertParam srcParam = {rgbInfo.width, rgbInfo.height};
    srcParam.format = srcFormat;
    srcParam.buffer = srcBuffer;

    std::unique_ptr<uint8_t[]> copySrcBuffer;
    if (!ImageFormatConvertUtils::AlignSrcBuffer(rgbInfo, srcFormat, srcBuffer, srcParam, copySrcBuffer)) {
        IMAGE_LOGE("Failed to prepare aligned src buffer for YuvToRGB");
        return false;
    }

    DestConvertParam destParam = {rgbInfo.width, rgbInfo.height};
    destParam.format = dstFormat;

    if (!RGBToYuvP010Param(rgbInfo, srcParam, destParam, destInfo)) {
        IMAGE_LOGE("RGB conversion to YUVP010 failed!");
        return false;
    }

    if (!SoftDecode(srcParam, destParam)) {
        IMAGE_LOGE("RGB manual conversion to YUV failed!");
        return false;
    }

    if (destInfo.format == PixelFormat::YCRCB_P010) {
        if (!SwapNV21P010(destInfo)) {
            IMAGE_LOGE("SwapNV21P010 failed!");
            return false;
        }
    }
    return true;
}

static bool RGB10ToYuv(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo, PixelFormat srcFormat,
                       DestConvertInfo &destInfo, PixelFormat dstFormat)
{
    if (srcBuffer == nullptr || destInfo.buffer == nullptr || rgbInfo.width == 0 || rgbInfo.height == 0) {
        return false;
    }
    CHECK_ERROR_RETURN_RET_LOG(ImageUtils::CheckMulOverflow(rgbInfo.width, rgbInfo.height,
        static_cast<int32_t>(STRIDES_PER_PLANE)), false, "Intermediate buffer size overflow!");
    size_t midBufferSize = static_cast<size_t>(rgbInfo.width) * rgbInfo.height * STRIDES_PER_PLANE;
    if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
        IMAGE_LOGE("Invalid destination buffer size is 0!");
        return false;
    }
    SrcConvertParam srcParam = {rgbInfo.width, rgbInfo.height};
    srcParam.format = srcFormat;
    srcParam.buffer = srcBuffer;
    DestConvertParam destParam = {rgbInfo.width, rgbInfo.height};
    destParam.format = dstFormat;
    if (!RGBToYuvParam(rgbInfo, srcParam, destParam, destInfo)) {
        IMAGE_LOGE("RGB conversion to YUV failed!");
        return false;
    }
    uint8_t *midBuffer = nullptr;
    midBuffer = new(std::nothrow) uint8_t[midBufferSize]();
    if (midBuffer == nullptr) {
        IMAGE_LOGE("Apply space for dest buffer failed!");
        return false;
    }
    Convert10bitInfo convertInfo;
    convertInfo.srcPixelFormat = PixelFormat::RGBA_1010102;
    convertInfo.srcBytes = static_cast<uint32_t>(srcParam.stride[0]);
    convertInfo.dstPixelFormat = PixelFormat::RGB_888;
    convertInfo.dstBytes = rgbInfo.width * BYTES_PER_PIXEL_RGB;
    if (!RGBAConvert(rgbInfo, srcParam.slice[0], midBuffer, convertInfo)) {
        IMAGE_LOGE("RGBA1010102ToRGB888: pixel convert in adapter failed.");
        delete[] midBuffer;
        return false;
    }
    SrcConvertParam midParam = {rgbInfo.width, rgbInfo.height};
    midParam.format = PixelFormat::RGB_888;
    midParam.buffer = midBuffer;
    midParam.slice[0] = midParam.buffer;
    midParam.stride[0] = static_cast<int>(rgbInfo.width * BYTES_PER_PIXEL_RGB);
    if (!SoftDecode(midParam, destParam)) {
        IMAGE_LOGE("RGB manual conversion to YUV failed!");
        delete[] midBuffer;
        return false;
    }
    delete[] midBuffer;
    return true;
}

static bool RGBA1010102ToP010SoftDecode(const RGBDataInfo &rgbInfo, SrcConvertParam &srcParam,
                                        DestConvertParam &destParam, DestConvertInfo &destInfo)
{
    CHECK_ERROR_RETURN_RET_LOG(ImageUtils::CheckMulOverflow(rgbInfo.width, rgbInfo.height,
        static_cast<int32_t>(STRIDES_PER_PLANE)), false, "Intermediate buffer size overflow!");
    size_t midBufferSize = static_cast<size_t>(rgbInfo.width) * rgbInfo.height * STRIDES_PER_PLANE;
    if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
        IMAGE_LOGE("Invalid destination buffer size is 0!");
        return false;
    }
    std::unique_ptr<uint8_t[]> srcBuffer(new (std::nothrow) uint8_t[midBufferSize]);
    CHECK_ERROR_RETURN_RET_LOG((srcBuffer == nullptr), false, "Apply space for dest buffer failed!");
    uint8_t* midBuffer = srcBuffer.get();

    Convert10bitInfo convertInfo;
    convertInfo.srcPixelFormat = PixelFormat::RGBA_1010102;
    convertInfo.srcBytes = static_cast<uint32_t>(srcParam.stride[0]);
    convertInfo.dstPixelFormat = PixelFormat::RGBA_U16;
    convertInfo.dstBytes = rgbInfo.width * STRIDES_PER_PLANE;
    if (!RGBAConvert(rgbInfo, srcParam.slice[0], midBuffer, convertInfo)) {
        IMAGE_LOGE("RGBA1010102ToRGB888: pixel convert in adapter failed.");
        return false;
    }
    RGBDataInfo copyRgbInfo = rgbInfo;
    if (!ImageUtils::GetAlignedNumber(copyRgbInfo.width, EVEN_ODD_DIVISOR) ||
        !ImageUtils::GetAlignedNumber(copyRgbInfo.height, EVEN_ODD_DIVISOR)) {
        return false;
    }
    size_t copySrcLen = static_cast<size_t>(copyRgbInfo.width) * copyRgbInfo.height * STRIDES_PER_PLANE;
    bool overBudget = copySrcLen > PIXEL_MAP_MAX_RAM_SIZE ||
        midBufferSize > PIXEL_MAP_MAX_RAM_SIZE - copySrcLen;
    CHECK_ERROR_RETURN_RET_LOG(overBudget, false,
        "RGBA1010102ToP010 intermediate buffers exceed the heap budget, mid:%{public}zu copy:%{public}zu",
        midBufferSize, copySrcLen);
    std::unique_ptr<uint8_t[]> copySrcBuffer(new (std::nothrow) uint8_t[copySrcLen]);
    CHECK_ERROR_RETURN_RET_LOG((copySrcBuffer == nullptr), false, "[RGBAToP010]Convert: alloc memory failed!");
    uint8_t* copySrcPixels = copySrcBuffer.get();
    memset_s(copySrcPixels, copySrcLen, 0, copySrcLen);
    bool cond = memcpy_s(copySrcPixels, copySrcLen, midBuffer, midBufferSize) != EOK;
    CHECK_ERROR_RETURN_RET(cond, false);
    SrcConvertParam midParam = {rgbInfo.width, rgbInfo.height};
    midParam.format = PixelFormat::RGBA_F16;
    midParam.buffer = copySrcPixels;
    midParam.slice[0] = midParam.buffer;
    midParam.stride[0] = static_cast<int>(rgbInfo.width * STRIDES_PER_PLANE);
    if (!SoftDecode(midParam, destParam)) {
        IMAGE_LOGE("RGB manual conversion to YUV failed!");
        return false;
    }
    if ((destInfo.format == PixelFormat::YCRCB_P010) && (!SwapNV21P010(destInfo))) {
        IMAGE_LOGE("SwapNV21P010 failed!");
        return false;
    }
    return true;
}

static bool RGB10ToYuvP010(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo, PixelFormat srcFormat,
                           DestConvertInfo &destInfo, PixelFormat dstFormat)
{
    if (srcBuffer == nullptr || destInfo.buffer == nullptr || rgbInfo.width == 0 || rgbInfo.height == 0) {
        return false;
    }
    SrcConvertParam srcParam = {rgbInfo.width, rgbInfo.height};
    srcParam.format = srcFormat;
    srcParam.buffer = srcBuffer;
    DestConvertParam destParam = {rgbInfo.width, rgbInfo.height};
    destParam.format = dstFormat;
    if (!RGBToYuvP010Param(rgbInfo, srcParam, destParam, destInfo)) {
        IMAGE_LOGE("RGB conversion to YUV failed!");
        return false;
    }
    if (!RGBA1010102ToP010SoftDecode(rgbInfo, srcParam, destParam, destInfo)) {
        IMAGE_LOGE("RGB10bit manual conversion to YUVP010 failed!");
        return false;
    }
    return true;
}

static bool YUVToRGBA1010102SoftDecode(const YUVDataInfo &yDInfo, SrcConvertParam &srcParam,
                                       DestConvertParam &destParam)
{
    CHECK_ERROR_RETURN_RET_LOG(ImageUtils::CheckMulOverflow<uint32_t>(yDInfo.yWidth, yDInfo.yHeight,
        BYTES_PER_PIXEL_RGB), false, "Intermediate buffer size overflow!");
    size_t midBufferSize = static_cast<size_t>(yDInfo.yWidth) * yDInfo.yHeight * BYTES_PER_PIXEL_RGB;
    if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
        IMAGE_LOGE("Invalid destination buffer size is 0!");
        return false;
    }
    uint8_t *midBuffer = nullptr;
    midBuffer = new(std::nothrow) uint8_t[midBufferSize]();
    if (midBuffer == nullptr) {
        IMAGE_LOGE("Apply space for dest buffer failed!");
        return false;
    }
    DestConvertParam midParam = {yDInfo.yWidth, yDInfo.yHeight};
    midParam.format = PixelFormat::RGB_888;
    midParam.buffer = midBuffer;
    midParam.slice[0] = midParam.buffer;
    midParam.stride[0] = static_cast<int>(yDInfo.yWidth * BYTES_PER_PIXEL_RGB);
    if (!SoftDecode(srcParam, midParam)) {
        IMAGE_LOGE("RGB manual conversion to YUV failed!");
        delete[] midBuffer;
        return false;
    }
    RGBDataInfo rgbInfo;
    rgbInfo.width = yDInfo.yWidth;
    rgbInfo.height = yDInfo.yHeight;
    Convert10bitInfo convertInfo;
    convertInfo.srcPixelFormat = PixelFormat::RGB_888;
    convertInfo.srcBytes = static_cast<uint32_t>(midParam.stride[0]);
    convertInfo.dstPixelFormat = PixelFormat::RGBA_1010102;
    convertInfo.dstBytes = static_cast<uint32_t>(destParam.stride[0]);
    if (!RGBAConvert(rgbInfo, midParam.slice[0], destParam.slice[0], convertInfo)) {
        IMAGE_LOGE("RGB888ToRGBA1010102: pixel convert in adapter failed.");
        delete[] midBuffer;
        return false;
    }
    delete[] midBuffer;
    return true;
}

static bool YUVToRGB10(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo, PixelFormat srcFormat,
    DestConvertInfo &destInfo, PixelFormat dstFormat)
{
    if (srcBuffer == nullptr || destInfo.buffer == nullptr || yDInfo.yWidth == 0 || yDInfo.yHeight == 0 ||
        yDInfo.uvWidth == 0 || yDInfo.uvHeight == 0) {
        return false;
    }
    SrcConvertParam srcParam = {yDInfo.yWidth, yDInfo.yHeight};
    srcParam.format = srcFormat;
    srcParam.buffer = srcBuffer;

    DestConvertParam destParam = {yDInfo.yWidth, yDInfo.yHeight};
    destParam.format = dstFormat;
    if (!YuvToRGBParam(yDInfo, srcParam, destParam, destInfo)) {
        IMAGE_LOGE("yuv conversion to RGB failed!");
        return false;
    }
    if (!YUVToRGBA1010102SoftDecode(yDInfo, srcParam, destParam)) {
        IMAGE_LOGE("YUVToRGBA1010102: pixel convert in adapter failed!");
        return false;
    }
    return true;
}

static bool YuvToYuvP010Param(const YUVDataInfo &yDInfo, SrcConvertParam &srcParam, DestConvertParam &destParam,
                              DestConvertInfo &destInfo)
{
    bool overflow = destInfo.allocType != AllocatorType::DMA_ALLOC &&
        ImageUtils::CheckMulOverflow<uint32_t>(destParam.width, destParam.height, TWO_SLICES);
    CHECK_ERROR_RETURN_RET_LOG(overflow, false, "P010 plane offset overflow!");
    srcParam.slice[0] = srcParam.buffer + yDInfo.yOffset;
    srcParam.slice[1] = srcParam.buffer + yDInfo.uvOffset;

    srcParam.stride[0] = static_cast<int>(yDInfo.yStride);
    srcParam.stride[1] = static_cast<int>(yDInfo.uvStride);

    uint32_t dstyStride = 0;
    uint32_t dstuvStride = 0;
    if (destInfo.allocType == AllocatorType::DMA_ALLOC) {
        dstyStride = destInfo.yStride;
        dstuvStride = destInfo.uvStride;
        destParam.slice[0] = destInfo.buffer + destInfo.yOffset;
        destParam.slice[1] = destInfo.buffer + destInfo.uvOffset * TWO_SLICES;
    } else {
        dstyStride = destParam.width;
        dstuvStride = (destParam.width % EVEN_ODD_DIVISOR == 0) ?
            destParam.width : (destParam.width + 1);
        destParam.slice[0] = destInfo.buffer;
        destParam.slice[1] = destInfo.buffer + static_cast<size_t>(dstyStride) * destParam.height * TWO_SLICES;
    }

    destParam.stride[0] = static_cast<int>(dstyStride * TWO_SLICES);
    destParam.stride[1] = static_cast<int>(dstuvStride * TWO_SLICES);
    return true;
}

static bool YuvToYuvP010(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo, PixelFormat srcFormat,
    DestConvertInfo &destInfo, PixelFormat dstFormat)
{
    if (srcBuffer == nullptr || destInfo.buffer == nullptr || yDInfo.yWidth == 0 || yDInfo.yHeight == 0 ||
        yDInfo.uvWidth == 0 || yDInfo.uvHeight == 0) {
        return false;
    }
    SrcConvertParam srcParam = {yDInfo.yWidth, yDInfo.yHeight};
    srcParam.format = srcFormat;
    srcParam.buffer = srcBuffer;
    DestConvertParam destParam = {yDInfo.yWidth, yDInfo.yHeight};
    destParam.format = dstFormat;
    if (!YuvToYuvP010Param(yDInfo, srcParam, destParam, destInfo)) {
        IMAGE_LOGE("yuv conversion to yuv failed!");
        return false;
    }
    if (!SoftDecode(srcParam, destParam)) {
        IMAGE_LOGE("yuv manual conversion to yuv failed!");
        return false;
    }
    if (destInfo.format == PixelFormat::YCRCB_P010) {
        if (!SwapNV21P010(destInfo)) {
            IMAGE_LOGE("SwapNV21P010 failed!");
            return false;
        }
    }
    return true;
}

static bool YuvP010ToYuvParam(const YUVDataInfo &yDInfo, SrcConvertParam &srcParam, DestConvertParam &destParam,
                              DestConvertInfo &destInfo)
{
    srcParam.slice[0] = srcParam.buffer + yDInfo.yOffset;
    srcParam.slice[1] = srcParam.buffer + yDInfo.uvOffset * TWO_SLICES;

    srcParam.stride[0] = static_cast<int>(yDInfo.yStride * TWO_SLICES);
    srcParam.stride[1] = static_cast<int>(yDInfo.uvStride * TWO_SLICES);

    uint32_t dstyStride = 0;
    uint32_t dstuvStride = 0;
    if (destInfo.allocType == AllocatorType::DMA_ALLOC) {
        dstyStride = destInfo.yStride;
        dstuvStride = destInfo.uvStride;
        destParam.slice[0] = destInfo.buffer + destInfo.yOffset;
        destParam.slice[1] = destInfo.buffer + destInfo.uvOffset;
    } else {
        dstyStride = destParam.width;
        dstuvStride = (destParam.width % EVEN_ODD_DIVISOR == 0) ?
            destParam.width : (destParam.width + 1);
        destParam.slice[0] = destInfo.buffer;
        destParam.slice[1] = destInfo.buffer + static_cast<size_t>(dstyStride) * destParam.height;
    }

    destParam.stride[0] = static_cast<int>(dstyStride);
    destParam.stride[1] = static_cast<int>(dstuvStride);
    return true;
}

static bool YuvP010ToYuv(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo, PixelFormat srcFormat,
    DestConvertInfo &destInfo, PixelFormat dstFormat)
{
    if (srcBuffer == nullptr || destInfo.buffer == nullptr || yDInfo.yWidth == 0 || yDInfo.yHeight == 0 ||
        yDInfo.uvWidth == 0 || yDInfo.uvHeight == 0) {
        return false;
    }
    SrcConvertParam srcParam = {yDInfo.yWidth, yDInfo.yHeight};
    srcParam.format = srcFormat;
    srcParam.buffer = srcBuffer;
    DestConvertParam destParam = {yDInfo.yWidth, yDInfo.yHeight};
    destParam.format = dstFormat;
    if (!YuvP010ToYuvParam(yDInfo, srcParam, destParam, destInfo)) {
        IMAGE_LOGE("yuv conversion to yuv failed!");
        return false;
    }
    if (srcParam.format == PixelFormat::YCRCB_P010) {
        if (!CheckP010IntermediateBudget(yDInfo)) {
            return false;
        }
        size_t midBufferSize = (static_cast<size_t>(yDInfo.uvOffset) +
            static_cast<size_t>(yDInfo.uvStride) * yDInfo.uvHeight) * TWO_SLICES;
        if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
            IMAGE_LOGE("Invalid destination buffer size is 0!");
            return false;
        }
        uint8_t *midBuffer = nullptr;
        midBuffer = new(std::nothrow) uint8_t[midBufferSize]();
        if (midBuffer == nullptr) {
            IMAGE_LOGE("Apply space for dest buffer failed!");
            return false;
        }
        if (!NV12P010ToNV21P010SoftDecode(srcParam.slice[0], yDInfo, midBuffer)) {
            IMAGE_LOGE("NV12P010 to NV21P010 swap failed");
            delete[] midBuffer;
            return false;
        }
        SrcConvertParam midParam = {yDInfo.yWidth, yDInfo.yHeight};
        midParam.format = srcFormat;
        midParam.buffer = midBuffer;
        // The swap helper copied the source Y plane (already advanced by yOffset) to midBuffer offset 0, so
        // the converted buffer has no leading yOffset prefix.
        midParam.slice[0] = midParam.buffer;
        midParam.slice[1] = midParam.buffer + yDInfo.uvOffset * TWO_SLICES;
        midParam.stride[0] = static_cast<int>(yDInfo.yStride) * TWO_SLICES;
        midParam.stride[1] = static_cast<int>(yDInfo.uvStride) * TWO_SLICES;
        if (!SoftDecode(midParam, destParam)) {
            IMAGE_LOGE("yuv manual conversion to yuv failed!");
            delete[] midBuffer;
            return false;
        }
        delete[] midBuffer;
        return true;
    }
    if (!SoftDecode(srcParam, destParam)) {
        IMAGE_LOGE("yuv manual conversion to yuv failed!");
        return false;
    }
    return true;
}

static bool YuvP010ToYuvP010Param(const YUVDataInfo &yDInfo, SrcConvertParam &srcParam, DestConvertParam &destParam,
                                  DestConvertInfo &destInfo)
{
    bool overflow = destInfo.allocType != AllocatorType::DMA_ALLOC &&
        ImageUtils::CheckMulOverflow<uint32_t>(destParam.width, destParam.height, TWO_SLICES);
    CHECK_ERROR_RETURN_RET_LOG(overflow, false, "P010 plane offset overflow!");
    srcParam.slice[0] = srcParam.buffer + yDInfo.yOffset;
    srcParam.slice[1] = srcParam.buffer + yDInfo.uvOffset * TWO_SLICES;

    srcParam.stride[0] = static_cast<int>(yDInfo.yStride) * TWO_SLICES;
    srcParam.stride[1] = static_cast<int>(yDInfo.uvStride) * TWO_SLICES;

    uint32_t dstyStride = 0;
    uint32_t dstuvStride = 0;
    if (destInfo.allocType == AllocatorType::DMA_ALLOC) {
        dstyStride = destInfo.yStride;
        dstuvStride = destInfo.uvStride;
        destParam.slice[0] = destInfo.buffer + destInfo.yOffset;
        destParam.slice[1] = destInfo.buffer + destInfo.uvOffset * TWO_SLICES;
    } else {
        dstyStride = destParam.width;
        dstuvStride = (destParam.width % EVEN_ODD_DIVISOR == 0) ?
            destParam.width : (destParam.width + 1);
        destParam.slice[0] = destInfo.buffer;
        destParam.slice[1] = destInfo.buffer + static_cast<size_t>(dstyStride) * destParam.height * TWO_SLICES;
    }

    destParam.stride[0] = static_cast<int>(dstyStride * TWO_SLICES);
    destParam.stride[1] = static_cast<int>(dstuvStride * TWO_SLICES);
    return true;
}

bool ImageFormatConvertUtils::NV12P010ToNV21P010(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                                 DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    if (srcBuffer == nullptr || destInfo.buffer == nullptr || yDInfo.yWidth == 0 || yDInfo.yHeight == 0 ||
        yDInfo.uvWidth == 0 || yDInfo.uvHeight == 0) {
        return false;
    }
    SrcConvertParam srcParam = {yDInfo.yWidth, yDInfo.yHeight};
    srcParam.format = PixelFormat::YCBCR_P010;
    srcParam.buffer = srcBuffer;
    DestConvertParam destParam = {yDInfo.yWidth, yDInfo.yHeight};
    destParam.format = PixelFormat::YCRCB_P010;

    if (!YuvP010ToYuvP010Param(yDInfo, srcParam, destParam, destInfo)) {
        IMAGE_LOGE("yuvP010 conversion to yuv failed!");
        return false;
    }

    bool result = false;
    result = NV12P010ToNV21P010SoftDecode(srcParam, destParam);
    if (!result) {
        IMAGE_LOGE("NV12P010ToNV21P010 failed!");
        return result;
    }
    return result;
}

static bool YuvP010ToRGB(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo, PixelFormat srcFormat,
    DestConvertInfo &destInfo, PixelFormat dstFormat)
{
    if (srcBuffer == nullptr || destInfo.buffer == nullptr || yDInfo.yWidth == 0 || yDInfo.yHeight == 0 ||
        yDInfo.uvWidth == 0 || yDInfo.uvHeight == 0) {
        return false;
    }
    SrcConvertParam srcParam = {yDInfo.yWidth, yDInfo.yHeight};
    srcParam.format = srcFormat;
    srcParam.buffer = srcBuffer;
    DestConvertParam destParam = {yDInfo.yWidth, yDInfo.yHeight};
    destParam.format = dstFormat;
    if (!YuvP010ToRGBParam(yDInfo, srcParam, destParam, destInfo)) {
        IMAGE_LOGE("YuvP010 conversion to RGB failed!");
        return false;
    }
    if (srcParam.format == PixelFormat::YCRCB_P010) {
        if (!CheckP010IntermediateBudget(yDInfo)) {
            return false;
        }
        size_t midBufferSize = (static_cast<size_t>(yDInfo.uvOffset) +
            static_cast<size_t>(yDInfo.uvStride) * yDInfo.uvHeight) * TWO_SLICES;
        if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
            IMAGE_LOGE("Invalid destination buffer size is 0!");
            return false;
        }
        uint8_t *midBuffer = nullptr;
        midBuffer = new(std::nothrow) uint8_t[midBufferSize]();
        if (midBuffer == nullptr) {
            IMAGE_LOGE("Apply space for dest buffer failed!");
            return false;
        }
        if (!NV12P010ToNV21P010SoftDecode(srcParam.slice[0], yDInfo, midBuffer)) {
            IMAGE_LOGE("NV12P010 to NV21P010 swap failed");
            delete[] midBuffer;
            return false;
        }
        SrcConvertParam midParam = {yDInfo.yWidth, yDInfo.yHeight};
        midParam.format = srcFormat;
        midParam.buffer = midBuffer;
        // The swap helper copied the source Y plane (already advanced by yOffset) to midBuffer offset 0, so
        // the converted buffer has no leading yOffset prefix.
        midParam.slice[0] = midParam.buffer;
        midParam.slice[1] = midParam.buffer + yDInfo.uvOffset * TWO_SLICES;
        midParam.stride[0] = static_cast<int>(yDInfo.yStride) * TWO_SLICES;
        midParam.stride[1] = static_cast<int>(yDInfo.uvStride) * TWO_SLICES;
        if (!SoftDecode(midParam, destParam)) {
            IMAGE_LOGE("yuv manual conversion to yuv failed!");
            delete[] midBuffer;
            return false;
        }
        delete[] midBuffer;
        return true;
    }
    if (!SoftDecode(srcParam, destParam)) {
        IMAGE_LOGE("yuv manual conversion to yuv failed!");
        return false;
    }
    return true;
}

bool ImageFormatConvertUtils::NV12P010ToRGB565(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                               DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvP010ToRGB(srcBuffer, yDInfo, PixelFormat::YCBCR_P010, destInfo, PixelFormat::RGB_565);
}

bool ImageFormatConvertUtils::NV12P010ToRGBA8888(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                                 DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvP010ToRGB(srcBuffer, yDInfo, PixelFormat::YCBCR_P010, destInfo, PixelFormat::RGBA_8888);
}

bool ImageFormatConvertUtils::NV12P010ToBGRA8888(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                                 DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvP010ToRGB(srcBuffer, yDInfo, PixelFormat::YCBCR_P010, destInfo, PixelFormat::BGRA_8888);
}

bool ImageFormatConvertUtils::NV12P010ToRGB888(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                               DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvP010ToRGB(srcBuffer, yDInfo, PixelFormat::YCBCR_P010, destInfo, PixelFormat::RGB_888);
}

bool ImageFormatConvertUtils::NV12P010ToRGBAF16(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                                DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvP010ToRGB(srcBuffer, yDInfo, PixelFormat::YCBCR_P010, destInfo, PixelFormat::RGBA_F16);
}

bool ImageFormatConvertUtils::NV21P010ToNV12(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                             DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvP010ToYuv(srcBuffer, yDInfo, PixelFormat::YCRCB_P010, destInfo, PixelFormat::NV12);
}

bool ImageFormatConvertUtils::NV21P010ToNV21(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                             DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvP010ToYuv(srcBuffer, yDInfo, PixelFormat::YCRCB_P010, destInfo, PixelFormat::NV21);
}

bool ImageFormatConvertUtils::NV21P010ToNV12P010(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                                 DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    if (srcBuffer == nullptr || destInfo.buffer == nullptr || yDInfo.yWidth == 0 || yDInfo.yHeight == 0 ||
        yDInfo.uvWidth == 0 || yDInfo.uvHeight == 0) {
        return false;
    }

    SrcConvertParam srcParam = {yDInfo.yWidth, yDInfo.yHeight};
    srcParam.format = PixelFormat::YCRCB_P010;
    srcParam.buffer = srcBuffer;
    DestConvertParam destParam = {yDInfo.yWidth, yDInfo.yHeight};
    destParam.format = PixelFormat::YCBCR_P010;

    if (!YuvP010ToYuvP010Param(yDInfo, srcParam, destParam, destInfo)) {
        IMAGE_LOGE("yuvP010 conversion to yuv failed!");
        return false;
    }

    bool result = false;
    result = NV12P010ToNV21P010SoftDecode(srcParam, destParam);
    if (!result) {
        IMAGE_LOGE("NV12P010ToNV21P010 failed!");
        return result;
    }
    return result;
}

bool ImageFormatConvertUtils::NV21P010ToRGB565(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                               DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvP010ToRGB(srcBuffer, yDInfo, PixelFormat::YCRCB_P010, destInfo, PixelFormat::RGB_565);
}

bool ImageFormatConvertUtils::NV21P010ToRGBA8888(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                                 DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvP010ToRGB(srcBuffer, yDInfo, PixelFormat::YCRCB_P010, destInfo, PixelFormat::RGBA_8888);
}

bool ImageFormatConvertUtils::NV21P010ToBGRA8888(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                                 DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvP010ToRGB(srcBuffer, yDInfo, PixelFormat::YCRCB_P010, destInfo, PixelFormat::BGRA_8888);
}

bool ImageFormatConvertUtils::NV21P010ToRGB888(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                               DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvP010ToRGB(srcBuffer, yDInfo, PixelFormat::YCRCB_P010, destInfo, PixelFormat::RGB_888);
}

bool ImageFormatConvertUtils::NV21P010ToRGBAF16(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                                DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvP010ToRGB(srcBuffer, yDInfo, PixelFormat::YCRCB_P010, destInfo, PixelFormat::RGBA_F16);
}

bool ImageFormatConvertUtils::NV12P010ToNV12(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                             DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvP010ToYuv(srcBuffer, yDInfo, PixelFormat::YCBCR_P010, destInfo, PixelFormat::NV12);
}

bool ImageFormatConvertUtils::NV12P010ToNV21(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                             DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvP010ToYuv(srcBuffer, yDInfo, PixelFormat::YCBCR_P010, destInfo, PixelFormat::NV21);
}

bool ImageFormatConvertUtils::NV12ToNV12P010(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                             DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvToYuvP010(srcBuffer, yDInfo, PixelFormat::NV12, destInfo, PixelFormat::YCBCR_P010);
}

bool ImageFormatConvertUtils::NV12ToNV21P010(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                             DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvToYuvP010(srcBuffer, yDInfo, PixelFormat::NV12, destInfo, PixelFormat::YCRCB_P010);
}
bool ImageFormatConvertUtils::NV21ToNV12P010(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                             DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvToYuvP010(srcBuffer, yDInfo, PixelFormat::NV21, destInfo, PixelFormat::YCBCR_P010);
}
bool ImageFormatConvertUtils::NV21ToNV21P010(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                             DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvToYuvP010(srcBuffer, yDInfo, PixelFormat::NV21, destInfo, PixelFormat::YCRCB_P010);
}

bool ImageFormatConvertUtils::NV12ToRGBA1010102(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                                DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YUVToRGB10(srcBuffer, yDInfo, PixelFormat::NV12, destInfo, PixelFormat::RGBA_1010102);
}

bool ImageFormatConvertUtils::NV21ToRGBA1010102(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                                DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YUVToRGB10(srcBuffer, yDInfo, PixelFormat::NV21, destInfo, PixelFormat::RGBA_1010102);
}

bool ImageFormatConvertUtils::NV12P010ToRGBA1010102(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                                    DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvP010ToRGB10(srcBuffer, yDInfo, PixelFormat::YCBCR_P010, destInfo, PixelFormat::RGBA_1010102);
}

bool ImageFormatConvertUtils::NV21P010ToRGBA1010102(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                                    DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvP010ToRGB10(srcBuffer, yDInfo, PixelFormat::YCRCB_P010, destInfo, PixelFormat::RGBA_1010102);
}

bool ImageFormatConvertUtils::RGB565ToNV12P010(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                               DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuvP010(srcBuffer, rgbInfo, PixelFormat::RGB_565, destInfo, PixelFormat::YCBCR_P010);
}

bool ImageFormatConvertUtils::RGB565ToNV21P010(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                               DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuvP010(srcBuffer, rgbInfo, PixelFormat::RGB_565, destInfo, PixelFormat::YCRCB_P010);
}

bool ImageFormatConvertUtils::RGBAToNV12P010(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                             DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuvP010(srcBuffer, rgbInfo, PixelFormat::RGBA_8888, destInfo, PixelFormat::YCBCR_P010);
}

bool ImageFormatConvertUtils::RGBAToNV21P010(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                             DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuvP010(srcBuffer, rgbInfo, PixelFormat::RGBA_8888, destInfo, PixelFormat::YCRCB_P010);
}

bool ImageFormatConvertUtils::BGRAToNV12P010(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                             DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuvP010(srcBuffer, rgbInfo, PixelFormat::BGRA_8888, destInfo, PixelFormat::YCBCR_P010);
}

bool ImageFormatConvertUtils::BGRAToNV21P010(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                             DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuvP010(srcBuffer, rgbInfo, PixelFormat::BGRA_8888, destInfo, PixelFormat::YCRCB_P010);
}

bool ImageFormatConvertUtils::RGBToNV12P010(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                            DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuvP010(srcBuffer, rgbInfo, PixelFormat::RGB_888, destInfo, PixelFormat::YCBCR_P010);
}

bool ImageFormatConvertUtils::RGBToNV21P010(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                            DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuvP010(srcBuffer, rgbInfo, PixelFormat::RGB_888, destInfo, PixelFormat::YCRCB_P010);
}

bool ImageFormatConvertUtils::RGBAF16ToNV12P010(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                                DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuvP010(srcBuffer, rgbInfo, PixelFormat::RGBA_F16, destInfo, PixelFormat::YCBCR_P010);
}

bool ImageFormatConvertUtils::RGBAF16ToNV21P010(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                                DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuvP010(srcBuffer, rgbInfo, PixelFormat::RGBA_F16, destInfo, PixelFormat::YCRCB_P010);
}

bool ImageFormatConvertUtils::RGBA1010102ToNV12(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                                DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return RGB10ToYuv(srcBuffer, rgbInfo, PixelFormat::RGBA_1010102, destInfo, PixelFormat::NV12);
}

bool ImageFormatConvertUtils::RGBA1010102ToNV21(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                                DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return RGB10ToYuv(srcBuffer, rgbInfo, PixelFormat::RGBA_1010102, destInfo, PixelFormat::NV21);
}

bool ImageFormatConvertUtils::RGBA1010102ToNV12P010(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                                    DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return RGB10ToYuvP010(srcBuffer, rgbInfo, PixelFormat::RGBA_1010102, destInfo, PixelFormat::YCBCR_P010);
}

bool ImageFormatConvertUtils::RGBA1010102ToNV21P010(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                                    DestConvertInfo &destInfo, [[maybe_unused]]ColorSpace colorSpace)
{
    return RGB10ToYuvP010(srcBuffer, rgbInfo, PixelFormat::RGBA_1010102, destInfo, PixelFormat::YCRCB_P010);
}

static bool YuvToYuvParam(const YUVDataInfo &yDInfo, SrcConvertParam &srcParam, DestConvertParam &destParam,
                          DestConvertInfo &destInfo)
{
    srcParam.slice[0] = srcParam.buffer + yDInfo.yOffset;
    srcParam.slice[1] = srcParam.buffer + yDInfo.uvOffset;

    srcParam.stride[0] = static_cast<int>(yDInfo.yStride);
    srcParam.stride[1] = static_cast<int>(yDInfo.uvStride);

    int dstyStride = 0;
    int dstuvStride = 0;
    int destWidth = static_cast<int>(destParam.width);
    int destHeight = static_cast<int>(destParam.height);
    if (destInfo.allocType == AllocatorType::DMA_ALLOC) {
        dstyStride = static_cast<int>(destInfo.yStride);
        dstuvStride = static_cast<int>(destInfo.uvStride);
        destParam.slice[0] = destInfo.buffer + destInfo.yOffset;
        destParam.slice[1] = destInfo.buffer + destInfo.uvOffset;
    } else {
        dstyStride = destWidth;
        dstuvStride = (destWidth % EVEN_ODD_DIVISOR == 0) ? (destWidth) : (destWidth + 1);
        destParam.slice[0] = destInfo.buffer;
        destParam.slice[1] = destInfo.buffer + dstyStride * destHeight;
    }

    destParam.stride[0] = dstyStride;
    destParam.stride[1] = dstuvStride;
    return true;
}

bool ImageFormatConvertUtils::AlignBufferCore(const Size& srcBufferSize, PixelFormat srcFormat,
                                              const uint8_t* srcBuffer, SrcConvertParam& srcParam,
                                              std::unique_ptr<uint8_t[]>& copySrcBuffer)
{
    if (srcBufferSize.width <= 0 || srcBufferSize.height <= 0) {
        IMAGE_LOGE("Invalid src width(%{public}d) or height(%{public}d)", srcBufferSize.width, srcBufferSize.height);
        return false;
    }
    if (srcBufferSize.width % EVEN_ALIGNMENT == 0 && srcBufferSize.height % EVEN_ALIGNMENT == 0) {
        return true;
    }
    int32_t copyWidth = srcBufferSize.width;
    int32_t copyHeight = srcBufferSize.height;
    if (!ImageUtils::GetAlignedNumber(copyWidth, EVEN_ALIGNMENT) ||
        !ImageUtils::GetAlignedNumber(copyHeight, EVEN_ALIGNMENT)) {
        IMAGE_LOGE("Failed to get aligned width/height");
        return false;
    }
    ImageInfo srcBufferInfo = {
        .size = srcBufferSize,
        .pixelFormat = srcFormat
    };
    int32_t srcBufferLen = ImageUtils::GetByteCount(srcBufferInfo);

    srcBufferInfo.size.width = copyWidth;
    srcBufferInfo.size.height = copyHeight;
    int32_t copyBufferLen = ImageUtils::GetByteCount(srcBufferInfo);
    if (srcBufferLen <= 0 || copyBufferLen <= 0 || copyBufferLen < srcBufferLen) {
        IMAGE_LOGE("Invalid buffer length: srcLen(%{public}d), copyLen(%{public}d)", srcBufferLen, copyBufferLen);
        return false;
    }

    copySrcBuffer.reset(new (std::nothrow) uint8_t[copyBufferLen]);
    if (copySrcBuffer == nullptr || EOK != memcpy_s(copySrcBuffer.get(), copyBufferLen, srcBuffer, srcBufferLen)) {
        IMAGE_LOGE("alloc memory or memcpy_s failed!");
        return false;
    }
    srcParam.buffer = copySrcBuffer.get();
    return true;
}

bool ImageFormatConvertUtils::AlignSrcBuffer(const YUVDataInfo& yDInfo, PixelFormat srcFormat,
                                             const uint8_t* srcBuffer, SrcConvertParam& srcParam,
                                             std::unique_ptr<uint8_t[]>& copySrcBuffer)
{
    // yStride is a caller-provided field (public innerkits ConvertDataInfo path); dividing by zero would
    // raise SIGFPE before AlignBufferCore can validate the derived size.
    CHECK_ERROR_RETURN_RET_LOG(yDInfo.yStride == 0, false, "invalid yStride: 0");
    int32_t yPlaneHeight = static_cast<int32_t>(yDInfo.uvOffset / yDInfo.yStride);
    Size srcBufferSize = {static_cast<int32_t>(yDInfo.yStride), yPlaneHeight};
    return AlignBufferCore(srcBufferSize, srcFormat, srcBuffer, srcParam, copySrcBuffer);
}

bool ImageFormatConvertUtils::AlignSrcBuffer(const RGBDataInfo &rgbInfo, PixelFormat srcFormat,
                                             const uint8_t* srcBuffer, SrcConvertParam& srcParam,
                                             std::unique_ptr<uint8_t[]>& copySrcBuffer)
{
    int32_t rgbStride = static_cast<int32_t>(rgbInfo.stride) / ImageUtils::GetPixelBytes(srcFormat);
    Size srcBufferSize = {rgbStride, rgbInfo.height};
    return AlignBufferCore(srcBufferSize, srcFormat, srcBuffer, srcParam, copySrcBuffer);
}

static bool YuvToYuv(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo, PixelFormat srcFormat,
                     DestConvertInfo &destInfo, PixelFormat destFormat)
{
    if (srcBuffer == nullptr || destInfo.buffer == nullptr || yDInfo.yWidth == 0 || yDInfo.yHeight == 0 ||
        yDInfo.uvWidth == 0 || yDInfo.uvHeight == 0 || destInfo.bufferSize == 0) {
        return false;
    }
    SrcConvertParam srcParam = {yDInfo.yWidth, yDInfo.yHeight};
    srcParam.format = srcFormat;
    srcParam.buffer = srcBuffer;

    DestConvertParam destParam = {destInfo.width, destInfo.height};
    destParam.format = destFormat;

    if (!YuvToYuvParam(yDInfo, srcParam, destParam, destInfo)) {
        IMAGE_LOGE("yuv conversion to yuv failed!");
        return false;
    }
    if (!SoftDecode(srcParam, destParam)) {
        IMAGE_LOGE("yuv manual conversion to yuv failed!");
        return false;
    }
    return true;
}

static bool YuvToRGB(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo, PixelFormat srcFormat,
                     DestConvertInfo &destInfo, PixelFormat destFormat)
{
    if (srcBuffer == nullptr || destInfo.buffer == nullptr || yDInfo.yWidth == 0 || yDInfo.yHeight == 0 ||
        yDInfo.uvWidth == 0 || yDInfo.uvHeight == 0 || destInfo.bufferSize == 0) {
        return false;
    }
    SrcConvertParam srcParam = {yDInfo.yWidth, yDInfo.yHeight};
    srcParam.format = srcFormat;
    srcParam.buffer = srcBuffer;

    std::unique_ptr<uint8_t[]> copySrcBuffer;
    if (!ImageFormatConvertUtils::AlignSrcBuffer(yDInfo, srcFormat, srcBuffer, srcParam, copySrcBuffer)) {
        IMAGE_LOGE("Failed to prepare aligned src buffer for YuvToRGB");
        return false;
    }

    DestConvertParam destParam = {destInfo.width, destInfo.height};
    destParam.format = destFormat;

    if (!YuvToRGBParam(yDInfo, srcParam, destParam, destInfo)) {
        IMAGE_LOGE("yuv conversion to RGB failed!");
        return false;
    }
    if (!SoftDecode(srcParam, destParam)) {
        IMAGE_LOGE("yuv manual conversion to RGB failed!");
        return false;
    }
    return true;
}

static bool RGBToYuv(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo, PixelFormat srcFormat,
                     DestConvertInfo &destInfo, PixelFormat destFormat)
{
    if (srcBuffer == nullptr || destInfo.buffer == nullptr || rgbInfo.width == 0 || rgbInfo.height == 0 ||
        destInfo.bufferSize == 0) {
        return false;
    }
    SrcConvertParam srcParam = {rgbInfo.width, rgbInfo.height};
    srcParam.format = srcFormat;
    srcParam.buffer = srcBuffer;

    std::unique_ptr<uint8_t[]> copySrcBuffer;
    if (!ImageFormatConvertUtils::AlignSrcBuffer(rgbInfo, srcFormat, srcBuffer, srcParam, copySrcBuffer)) {
        IMAGE_LOGE("Failed to prepare aligned src buffer for YuvToRGB");
        return false;
    }

    DestConvertParam destParam = {destInfo.width, destInfo.height};
    destParam.format = destFormat;

    if (!RGBToYuvParam(rgbInfo, srcParam, destParam, destInfo)) {
        IMAGE_LOGE("RGB conversion to YUV failed!");
        return false;
    }
    if (!SoftDecode(srcParam, destParam)) {
        IMAGE_LOGE("RGB manual conversion to YUV failed!");
        return false;
    }
    return true;
}

bool ImageFormatConvertUtils::NV12ToRGB565(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                           DestConvertInfo &destInfo,
                                           [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvToRGB(srcBuffer, yDInfo, PixelFormat::NV12, destInfo, PixelFormat::RGB_565);
}

bool ImageFormatConvertUtils::NV21ToRGB565(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                           DestConvertInfo &destInfo,
                                           [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvToRGB(srcBuffer, yDInfo, PixelFormat::NV21, destInfo, PixelFormat::RGB_565);
}

bool ImageFormatConvertUtils::NV21ToRGB(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                        DestConvertInfo &destInfo,
                                        [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvToRGB(srcBuffer, yDInfo, PixelFormat::NV21, destInfo, PixelFormat::RGB_888);
}

bool ImageFormatConvertUtils::NV12ToRGB(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                        DestConvertInfo &destInfo,
                                        [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvToRGB(srcBuffer, yDInfo, PixelFormat::NV12, destInfo, PixelFormat::RGB_888);
}

bool ImageFormatConvertUtils::NV21ToRGBA(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                         DestConvertInfo &destInfo,
                                         [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvToRGB(srcBuffer, yDInfo, PixelFormat::NV21, destInfo, PixelFormat::RGBA_8888);
}

bool ImageFormatConvertUtils::NV12ToRGBA(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                         DestConvertInfo &destInfo,
                                         [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvToRGB(srcBuffer, yDInfo, PixelFormat::NV12, destInfo, PixelFormat::RGBA_8888);
}

bool ImageFormatConvertUtils::NV21ToBGRA(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                         DestConvertInfo &destInfo,
                                         [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvToRGB(srcBuffer, yDInfo, PixelFormat::NV21, destInfo, PixelFormat::BGRA_8888);
}

bool ImageFormatConvertUtils::NV12ToBGRA(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                         DestConvertInfo &destInfo,
                                         [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvToRGB(srcBuffer, yDInfo, PixelFormat::NV12, destInfo, PixelFormat::BGRA_8888);
}

bool ImageFormatConvertUtils::NV21ToRGBAF16(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                            DestConvertInfo &destInfo,
                                            [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvToRGB(srcBuffer, yDInfo, PixelFormat::NV21, destInfo, PixelFormat::RGBA_F16);
}

bool ImageFormatConvertUtils::NV12ToRGBAF16(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                            DestConvertInfo &destInfo,
                                            [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvToRGB(srcBuffer, yDInfo, PixelFormat::NV12, destInfo, PixelFormat::RGBA_F16);
}

bool ImageFormatConvertUtils::NV12ToNV21(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                         DestConvertInfo &destInfo,
                                         [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvToYuv(srcBuffer, yDInfo, PixelFormat::NV12, destInfo, PixelFormat::NV21);
}

bool ImageFormatConvertUtils::NV21ToNV12(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo,
                                         DestConvertInfo &destInfo,
                                         [[maybe_unused]]ColorSpace colorSpace)
{
    return YuvToYuv(srcBuffer, yDInfo, PixelFormat::NV21, destInfo, PixelFormat::NV12);
}

bool ImageFormatConvertUtils::RGBToNV21(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                        DestConvertInfo &destInfo,
                                        [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuv(srcBuffer, rgbInfo, PixelFormat::RGB_888, destInfo, PixelFormat::NV21);
}

bool ImageFormatConvertUtils::RGBToNV12(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                        DestConvertInfo &destInfo,
                                        [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuv(srcBuffer, rgbInfo, PixelFormat::RGB_888, destInfo, PixelFormat::NV12);
}

bool ImageFormatConvertUtils::RGB565ToNV21(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                           DestConvertInfo &destInfo,
                                           [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuv(srcBuffer, rgbInfo, PixelFormat::RGB_565, destInfo, PixelFormat::NV21);
}

bool ImageFormatConvertUtils::RGB565ToNV12(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                           DestConvertInfo &destInfo,
                                           [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuv(srcBuffer, rgbInfo, PixelFormat::RGB_565, destInfo, PixelFormat::NV12);
}

bool ImageFormatConvertUtils::RGBAToNV21(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                         DestConvertInfo &destInfo,
                                         [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuv(srcBuffer, rgbInfo, PixelFormat::RGBA_8888, destInfo, PixelFormat::NV21);
}

bool ImageFormatConvertUtils::RGBAToNV12(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                         DestConvertInfo &destInfo,
                                         [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuv(srcBuffer, rgbInfo, PixelFormat::RGBA_8888, destInfo, PixelFormat::NV12);
}

bool ImageFormatConvertUtils::BGRAToNV21(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                         DestConvertInfo &destInfo,
                                         [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuv(srcBuffer, rgbInfo, PixelFormat::BGRA_8888, destInfo, PixelFormat::NV21);
}

bool ImageFormatConvertUtils::BGRAToNV12(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                         DestConvertInfo &destInfo,
                                         [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuv(srcBuffer, rgbInfo, PixelFormat::BGRA_8888, destInfo, PixelFormat::NV12);
}

bool ImageFormatConvertUtils::RGBAF16ToNV21(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                            DestConvertInfo &destInfo,
                                            [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuv(srcBuffer, rgbInfo, PixelFormat::RGBA_F16, destInfo, PixelFormat::NV21);
}

bool ImageFormatConvertUtils::RGBAF16ToNV12(const uint8_t *srcBuffer, const RGBDataInfo &rgbInfo,
                                            DestConvertInfo &destInfo,
                                            [[maybe_unused]]ColorSpace colorSpace)
{
    return RGBToYuv(srcBuffer, rgbInfo, PixelFormat::RGBA_F16, destInfo, PixelFormat::NV12);
}
} // namespace Media
} // namespace OHOS
