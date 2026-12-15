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

#include "pixel_yuv_utils.h"

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>

#include "image_log.h"
#include "ios"
#include "istream"
#include "image_trace.h"
#include "image_system_properties.h"
#include "memory_manager.h"
#include "media_errors.h"
#include "securec.h"
#include "image_utils.h"
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
#include "surface_buffer.h"
#include "vpe_utils.h"
#endif

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "PixelYuvUtils"

static const float ROUND_FLOAT_NUMBER = 0.5f;

namespace OHOS {
namespace Media {

static const uint8_t ODD = 1;
static const uint8_t EVEN = 2;
static const uint8_t NUM_2 = 2;

static const int32_t degrees360 = 360;
static const int32_t degrees90 = 90;
static const int32_t degrees180 = 180;
static const int32_t degrees270 = 270;
constexpr uint8_t Y_SHIFT = 16;
constexpr uint8_t U_SHIFT = 8;
constexpr uint8_t V_SHIFT = 0;
constexpr uint8_t YUV_MASK = 0xFF;
constexpr uint8_t Y_DEFAULT = 0xFF;
constexpr uint8_t UV_DEFAULT = 0x80;
constexpr uint8_t TRANSPOSE_CLOCK = 1;
constexpr uint8_t TRANSPOSE_CCLOCK = 2;
constexpr int32_t EXPR_SUCCESS = 0;
constexpr int32_t MAX_DIMENSION = INT32_MAX >> NUM_2;

static const std::map<PixelFormat, AVPixelFormat> FFMPEG_PIXEL_FORMAT_MAP = {
    {PixelFormat::UNKNOWN, AVPixelFormat::AV_PIX_FMT_NONE},
    {PixelFormat::NV21, AVPixelFormat::AV_PIX_FMT_NV21},
    {PixelFormat::NV12, AVPixelFormat::AV_PIX_FMT_NV12},
    {PixelFormat::ARGB_8888, AVPixelFormat::AV_PIX_FMT_ARGB},
    {PixelFormat::BGRA_8888, AVPixelFormat::AV_PIX_FMT_BGRA},
    {PixelFormat::YCRCB_P010, AVPixelFormat::AV_PIX_FMT_P010LE},
    {PixelFormat::YCBCR_P010, AVPixelFormat::AV_PIX_FMT_P010LE},
    {PixelFormat::RGBA_8888, AVPixelFormat::AV_PIX_FMT_RGBA},
};

int32_t PixelYuvUtils::YuvConvertOption(const AntiAliasingOption &option)
{
    switch (option) {
        case AntiAliasingOption::NONE:
            return SWS_POINT;
        case AntiAliasingOption::LOW:
            return SWS_BILINEAR;
        case AntiAliasingOption::MEDIUM:
            return SWS_BICUBIC;
        case AntiAliasingOption::HIGH:
            return SWS_AREA;
        case AntiAliasingOption::FAST_BILINEAER:
            return SWS_FAST_BILINEAR;
        case AntiAliasingOption::BICUBLIN:
            return SWS_BICUBLIN;
        case AntiAliasingOption::GAUSS:
            return SWS_GAUSS;
        case AntiAliasingOption::SINC:
            return SWS_SINC;
        case AntiAliasingOption::LANCZOS:
            return SWS_LANCZOS;
        case AntiAliasingOption::SPLINE:
            return SWS_SPLINE;
        default:
            return SWS_POINT;
    }
}

static int32_t GetYSize(int32_t width, int32_t height)
{
    if (width <= 0 || height <= 0) {
        return 0;
    }
    uint64_t size = static_cast<uint64_t>(width) * static_cast<uint64_t>(height);
    return (size > static_cast<uint64_t>(INT32_MAX)) ? 0 : static_cast<int32_t>(size);
}

// The stride of u and v are the same, Yuv420P u, v single planer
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
    if (width <= 0 || height <= 0) {
        return 0;
    }
    // Compute in 64-bit: the int32 expression can overflow before it is returned as uint32_t.
    uint64_t w = static_cast<uint64_t>(width);
    uint64_t h = static_cast<uint64_t>(height);
    uint64_t size = w * h + ((w + 1) / NUM_2) * ((h + 1) / NUM_2) * NUM_2;
    return (size > static_cast<uint64_t>(UINT32_MAX)) ? 0 : static_cast<uint32_t>(size);
}

static uint32_t GetImageSize(int32_t width, int32_t height, PixelFormat format)
{
    uint32_t imageSize = GetImageSize(width, height);
    if (format == PixelFormat::YCBCR_P010 || format == PixelFormat::YCRCB_P010) {
        uint64_t p010Size = static_cast<uint64_t>(imageSize) * NUM_2;
        return (p010Size > static_cast<uint64_t>(UINT32_MAX)) ? 0 : static_cast<uint32_t>(p010Size);
    }
    return imageSize;
}

std::unique_ptr<AbsMemory> PixelYuvUtils::CreateYuvMemory(PixelFormat pixelFormat, const std::string &memoryTag,
    int32_t dstWidth, int32_t dstHeight, AllocatorType allocatorType, uint64_t usage, void *srcSurfaceBuffer,
    YUVStrideInfo &dstStrides)
{
    bool cond = (ImageUtils::CheckMulOverflow(dstWidth, dstHeight, ImageUtils::GetPixelBytes(pixelFormat)));
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "CreateYuvMemory alloc size overflow");
    uint32_t pictureSize = GetImageSize(dstWidth, dstHeight, pixelFormat);
    CHECK_ERROR_RETURN_RET_LOG(pictureSize == 0, nullptr, "CreateYuvMemory invalid picture size");
    int32_t dst_yStride = dstWidth;
    int32_t dst_uvStride = (dstWidth + 1) / NUM_2 * NUM_2;
    int32_t dst_yOffset = 0;
    int32_t dst_uvOffset = dst_yStride * dstHeight;
    dstStrides = {dst_yStride, dst_uvStride, dst_yOffset, dst_uvOffset};

    MemoryData memoryData = {nullptr, pictureSize, memoryTag.c_str(), {dstWidth, dstHeight}, pixelFormat};
    memoryData.usage = usage;
    auto m = MemoryManager::CreateMemory(allocatorType, memoryData);
    if (m == nullptr) {
        IMAGE_LOGE("CreateYuvMemory failed");
        return m;
    }

#if !defined(CROSS_PLATFORM)
    if (allocatorType == AllocatorType::DMA_ALLOC) {
        if (m->extend.data == nullptr) {
            IMAGE_LOGE("CreateYuvMemory get surfacebuffer failed");
            return m;
        }
        auto sb = reinterpret_cast<SurfaceBuffer*>(m->extend.data);
        ImageUtils::GetYUVStrideInfo(sb, dstStrides);
        if (srcSurfaceBuffer != nullptr) {
            sptr<SurfaceBuffer> sourceSurfaceBuffer(reinterpret_cast<SurfaceBuffer*>(srcSurfaceBuffer));
            sptr<SurfaceBuffer> dstSurfaceBuffer(reinterpret_cast<SurfaceBuffer*>(sb));
            VpeUtils::CopySurfaceBufferInfo(sourceSurfaceBuffer, dstSurfaceBuffer);
        }
    }
#endif

    return m;
}

static void WriteDataNV12Convert(uint8_t *srcPixels, const Size &size, uint8_t *dstPixels,
    Position dstPos, const YUVDataInfo &yuvDataInfo)
{
    if (!PixelYuvUtils::CheckWidthAndHeightMult(size.width, size.height, 1)) {
        IMAGE_LOGE("WriteDataNV12Convert size overflow width(%{public}d), height(%{public}d)", size.width, size.height);
        return;
    }
    uint8_t *dstY = dstPixels + yuvDataInfo.yOffset;
    uint8_t *dstUV = dstPixels + yuvDataInfo.uvOffset;
    dstPos.y = GetUVStride(dstPos.y);
    for (int i = 0; i < size.height; i++) {
        if (memcpy_s(dstY + (dstPos.y + i) * yuvDataInfo.yStride + dstPos.x,
            size.width,
            srcPixels + i * size.width,
            size.width) != 0) {
            IMAGE_LOGE("WriteDataNV12Convert memcpy yplane failed");
            return;
        }
    }
    for (int i = 0; i < GetUVHeight(size.height); ++i) {
        if (memcpy_s(dstUV + ((dstPos.y) / NUM_2 + i) * GetUVStride(yuvDataInfo.uvStride) + dstPos.x,
            GetUVStride(size.width),
            srcPixels + GetYSize(size.width, size.height) + i * GetUVStride(size.width),
            GetUVStride(size.width)) != 0) {
            IMAGE_LOGE("WriteDataNV12Convert memcpy uplane or vplane failed");
            return;
        }
    }
}


static void WriteDataNV12P010Convert(uint16_t *srcPixels, const Size &size, uint16_t *dstPixels,
    Position dstPos, const YUVDataInfo &yuvDataInfo)
{
    if (!PixelYuvUtils::CheckWidthAndHeightMult(size.width, size.height, 1)) {
        IMAGE_LOGE("WriteDataNV12P010Convert size overflow width(%{public}d), height(%{public}d)",
            size.width, size.height);
        return;
    }
    uint16_t *dstY = dstPixels + yuvDataInfo.yOffset;
    uint16_t *dstUV = dstPixels + yuvDataInfo.uvOffset;
    dstPos.y = GetUVStride(dstPos.y);
    for (int i = 0; i < size.height; i++) {
        if (memcpy_s(dstY + (dstPos.y + i) * yuvDataInfo.yStride + dstPos.x,
            size.width,
            srcPixels + i * size.width,
            size.width) != 0) {
            IMAGE_LOGE("WriteDataNV12P010Convert memcpy yplane failed");
            return;
        }
    }
    for (int i = 0; i < GetUVHeight(size.height); ++i) {
        if (memcpy_s(dstUV + ((dstPos.y) / NUM_2 + i) * GetUVStride(yuvDataInfo.uvStride) + dstPos.x,
            GetUVStride(size.width),
            srcPixels + GetYSize(size.width, size.height) + i * GetUVStride(size.width),
            GetUVStride(size.width)) != 0) {
            IMAGE_LOGE("WriteDataNV12P010Convert memcpy uplane or vplane failed");
            return;
        }
    }
}

bool PixelYuvUtils::WriteYuvConvert(const void *srcPixels, const ImageInfo &srcInfo, void *dstPixels,
    const Position &dstPos, const YUVDataInfo &yuvDataInfo)
{
    if (srcPixels == nullptr || dstPixels == nullptr) {
        IMAGE_LOGE("src or dst pixels invalid.");
        return false;
    }
    switch (srcInfo.pixelFormat) {
        case PixelFormat::NV21:
            WriteDataNV12Convert((uint8_t *)srcPixels, srcInfo.size, static_cast<uint8_t *>(dstPixels), dstPos,
                yuvDataInfo);
            return true;
        case PixelFormat::NV12:
            WriteDataNV12Convert((uint8_t *)srcPixels, srcInfo.size, static_cast<uint8_t *>(dstPixels), dstPos,
                yuvDataInfo);
            return true;
        case PixelFormat::YCBCR_P010:
        case PixelFormat::YCRCB_P010:
            WriteDataNV12P010Convert((uint16_t *)srcPixels, srcInfo.size, static_cast<uint16_t *>(dstPixels), dstPos,
                yuvDataInfo);
            return true;
        default:
            return false;
    }
}

static void FillSrcFrameInfo(AVFrame *frame, uint8_t *pixels, YuvImageInfo &info)
{
    if (frame == nullptr) {
        IMAGE_LOGE("src frame is null.");
        return;
    }
    if (info.format == AVPixelFormat::AV_PIX_FMT_NV21 || info.format == AVPixelFormat::AV_PIX_FMT_NV12) {
        frame->data[0] = pixels + info.yuvDataInfo.yOffset;
        frame->data[1] = pixels + info.yuvDataInfo.uvOffset;
        frame->linesize[0] = static_cast<int32_t>(info.yuvDataInfo.yStride);
        frame->linesize[1] = static_cast<int32_t>(info.yuvDataInfo.uvStride);
    } else if (info.format == AVPixelFormat::AV_PIX_FMT_P010LE) {
        frame->data[0] = pixels + info.yuvDataInfo.yOffset * NUM_2;
        frame->data[1] = pixels + info.yuvDataInfo.uvOffset * NUM_2;
        frame->linesize[0] = static_cast<int32_t>(info.yuvDataInfo.yStride) * NUM_2;
        frame->linesize[1] = static_cast<int32_t>(info.yuvDataInfo.uvStride) * NUM_2;
    } else {
        av_image_fill_arrays(frame->data, frame->linesize, pixels,
            info.format, info.width, info.height, 1);
    }
}

static void FillRectFrameInfo(AVFrame *frame, uint8_t *pixels, const Rect &rect, YUVStrideInfo &info)
{
    frame->data[0] = pixels + info.yOffset;
    frame->data[1] = pixels + info.uvOffset;
    frame->linesize[0] = static_cast<int32_t>(info.yStride);
    frame->linesize[1] = static_cast<int32_t>(info.uvStride);
}

static void FillDstFrameInfo(AVFrame *frame, uint8_t *pixels, YuvImageInfo &info)
{
    if (info.format == AVPixelFormat::AV_PIX_FMT_NV21 || info.format == AVPixelFormat::AV_PIX_FMT_NV12) {
        frame->data[0] = pixels;
        frame->data[1] = pixels + info.yuvDataInfo.uvOffset;
        frame->linesize[0] = static_cast<int32_t>(info.yuvDataInfo.yStride);
        frame->linesize[1] = GetUVStride(info.yuvDataInfo.uvStride);
    } else if (info.format == AVPixelFormat::AV_PIX_FMT_P010LE) {
        av_image_fill_arrays(frame->data, frame->linesize, pixels,
            info.format, info.yuvDataInfo.yStride, info.height, 1);
    } else {
        av_image_fill_arrays(frame->data, frame->linesize, pixels,
            info.format, info.width, info.height, 1);
    }
}

static void FillRotateFrameInfo(AVFrame *frame, uint8_t *pixels, YuvImageInfo &info)
{
    frame->data[0] = pixels;
    frame->data[1] = pixels + GetYSize(info.width, info.height);
    frame->linesize[0] = info.height;
    frame->linesize[1] = GetUVStride(info.height);
}

AVPixelFormat PixelYuvUtils::ConvertFormat(const PixelFormat &pixelFormat)
{
    auto formatSearch = FFMPEG_PIXEL_FORMAT_MAP.find(pixelFormat);
    return (formatSearch != FFMPEG_PIXEL_FORMAT_MAP.end()) ? formatSearch->second : AVPixelFormat::AV_PIX_FMT_NONE;
}

static void SetAVFrameInfo(AVFrame* frame, YuvImageInfo &info)
{
    frame->width = static_cast<int32_t>(info.yuvDataInfo.yStride);
    frame->height = info.height;
    frame->format = info.format;
}

static void CleanUpFilterGraph(AVFilterGraph **filterGraph, AVFrame **srcFrame, AVFrame **dstFrame)
{
    if (dstFrame && *dstFrame) {
        av_frame_free(dstFrame);
        *dstFrame = NULL;
    }

    // Free the filter graph
    if (filterGraph && *filterGraph) {
        avfilter_graph_free(filterGraph);
        *filterGraph = NULL;
    }

    // Free the source frame
    if (srcFrame && *srcFrame) {
        av_frame_free(srcFrame);
        *srcFrame = NULL;
    }
}

static bool ProcessFilterGraph(AVFilterGraph *filterGraph, AVFilterContext *bufferSrcCtx,
    AVFilterContext *bufferSinkCtx, AVFrame *srcFrame, AVFrame *dstFrame)
{
    // Configure the filtergraph with the previously set options
    if (avfilter_graph_config(filterGraph, nullptr) < 0) {
        IMAGE_LOGE("avfilter_graph_config failed");
        return false;
    }

    // Send the source frame to the filtergraph
    if (av_buffersrc_add_frame_flags(bufferSrcCtx, srcFrame, AV_BUFFERSRC_FLAG_KEEP_REF) < 0) {
        IMAGE_LOGE("av_buffersrc_add_frame_flags failed");
        return false;
    }

    // Fetch the filtered frame from the buffersink
    if (av_buffersink_get_frame(bufferSinkCtx, dstFrame) < 0) {
        IMAGE_LOGE("av_buffersink_get_frame failed");
        return false;
    }
    return true;
}

static bool CreateBufferSource(AVFilterGraph **filterGraph, AVFilterContext **bufferSrcCtx,
    YuvImageInfo &srcInfo)
{
    const char *bufferSrcArgs = av_asprintf("video_size=%dx%d:pix_fmt=%d:time_base=1/1:pixel_aspect=1/1",
        srcInfo.width, srcInfo.height, srcInfo.format);
    if (!bufferSrcArgs) {
        IMAGE_LOGE("bufferSrcArgs is null");
        return false;
    }

    if (avfilter_graph_create_filter(bufferSrcCtx, avfilter_get_by_name("buffer"), "in",
        bufferSrcArgs, nullptr, *filterGraph) < 0) {
        IMAGE_LOGE("create bufferSrcCtx filter falied");
        av_free(reinterpret_cast<void *>(const_cast<char *>(bufferSrcArgs)));
        return false;
    }

    av_free(reinterpret_cast<void *>(const_cast<char *>(bufferSrcArgs)));
    return true;
}

static bool CreateBufferSinkFilter(AVFilterGraph **filterGraph, AVFilterContext **bufferSinkCtx)
{
    int32_t ret = avfilter_graph_create_filter(bufferSinkCtx, avfilter_get_by_name("buffersink"), "out",
        nullptr, nullptr, *filterGraph);
    if (ret < 0) {
        IMAGE_LOGE("create bufferSinkCtx filter falied");
        return false;
    }
    return true;
}

static bool CreateCropFilter(AVFilterGraph **filterGraph, AVFilterContext **cropCtx,
    const Rect &rect, YUVStrideInfo &strides)
{
    const char *cropArgs = av_asprintf("x=%d:y=%d:out_w=%d:out_h=%d",
        rect.left, rect.top, rect.width, rect.height);
    if (!cropArgs) {
        IMAGE_LOGE("YuvCrop cropArgs is null");
        return false;
    }

    int32_t ret = avfilter_graph_create_filter(cropCtx, avfilter_get_by_name("crop"), "crop",
        cropArgs, nullptr, *filterGraph);
    if (ret < 0) {
        IMAGE_LOGE("create crop filter failed, ret = %{public}d", ret);
        av_free(reinterpret_cast<void *>(const_cast<char *>(cropArgs)));
        return false;
    }
    av_free(reinterpret_cast<void *>(const_cast<char *>(cropArgs)));
    return true;
}

static bool CropUpDataDstdata(uint8_t *dstData, AVFrame *dstFrame, const Rect &rect, YUVStrideInfo &strides)
{
    dstFrame->width = static_cast<int32_t>(strides.yStride);
    dstFrame->height = rect.height;

    int32_t dstSize = av_image_get_buffer_size(static_cast<AVPixelFormat>(dstFrame->format),
        dstFrame->width, dstFrame->height, 1);
    if (dstSize < 0) {
        IMAGE_LOGE("YuvCrop get size failed");
        return false;
    }

    // Copy the output frame data to the destination buffer
    if (av_image_copy_to_buffer(dstData, dstSize, dstFrame->data, dstFrame->linesize,
        static_cast<AVPixelFormat>(dstFrame->format), dstFrame->width, dstFrame->height, 1) < 0) {
        return false;
    }

    return true;
}

bool PixelYuvUtils::YuvCrop(uint8_t *srcData, YuvImageInfo &srcInfo, uint8_t *dstData, const Rect &rect,
    YUVStrideInfo &dstStrides)
{
    AVFrame *srcFrame = av_frame_alloc();
    AVFrame *dstFrame = av_frame_alloc();
    if (srcFrame == nullptr || dstFrame == nullptr) {
        IMAGE_LOGE("YuvCrop av_frame_alloc failed!");
        return false;
    }
    SetAVFrameInfo(srcFrame, srcInfo);
    FillSrcFrameInfo(srcFrame, srcData, srcInfo);
    FillRectFrameInfo(dstFrame, dstData, rect, dstStrides);
    AVFilterGraph *filterGraph = avfilter_graph_alloc();
    if (!filterGraph) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    // Create buffer source filter
    AVFilterContext *bufferSrcCtx = nullptr;
    if (!CreateBufferSource(&filterGraph, &bufferSrcCtx, srcInfo)) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    // Create crop filter
    AVFilterContext *cropCtx = nullptr;
    if (!CreateCropFilter(&filterGraph, &cropCtx, rect, dstStrides)) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    // Create buffer sink filter
    AVFilterContext *bufferSinkCtx = nullptr;
    if (!CreateBufferSinkFilter(&filterGraph, &bufferSinkCtx)) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    // Link filters
    if (avfilter_link(bufferSrcCtx, 0, cropCtx, 0) < 0 || avfilter_link(cropCtx, 0, bufferSinkCtx, 0) < 0) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    if (!ProcessFilterGraph(filterGraph, bufferSrcCtx, bufferSinkCtx, srcFrame, dstFrame)) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    if (!CropUpDataDstdata(dstData, dstFrame, rect, dstStrides)) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    // Clean up
    CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
    return true;
}

int32_t PixelYuvUtils::YuvScale(uint8_t *srcPixels, YuvImageInfo &srcInfo,
    uint8_t *dstPixels, YuvImageInfo &dstInfo, int32_t module)
{
    struct SwsContext *ctx = nullptr;

    if (srcInfo.format == AVPixelFormat::AV_PIX_FMT_NONE || dstInfo.format == AVPixelFormat::AV_PIX_FMT_NONE) {
        IMAGE_LOGE("unsupport src/dst pixel format!");
        return -1;
    }
    if (srcInfo.width <= 0 || srcInfo.height <= 0 || dstInfo.width <= 0 || dstInfo.height <= 0) {
        IMAGE_LOGE("src/dst width/height error!");
        return -1;
    }
    ctx = sws_getContext(srcInfo.width, srcInfo.height, srcInfo.format,
                         dstInfo.width, dstInfo.height, dstInfo.format,
                         module, nullptr, nullptr, nullptr);
    if (ctx == nullptr) {
        IMAGE_LOGE("FFMpeg: sws_getContext failed!");
        return -1;
    }
    AVFrame *srcFrame = av_frame_alloc();
    AVFrame *dstFrame = av_frame_alloc();
    if (srcFrame == nullptr || dstFrame == nullptr) {
        IMAGE_LOGE("FFMpeg: av_frame_alloc failed!");
        sws_freeContext(ctx);
        return  -1;
    }
    FillSrcFrameInfo(srcFrame, srcPixels, srcInfo);
    FillDstFrameInfo(dstFrame, dstPixels, dstInfo);
    auto ret = sws_scale(ctx, srcFrame->data, srcFrame->linesize, 0, srcInfo.height,
        dstFrame->data, dstFrame->linesize);
    av_frame_free(&srcFrame);
    av_frame_free(&dstFrame);
    sws_freeContext(ctx);
    if (ret <= 0) {
        IMAGE_LOGE("FFMpeg: sws_scale failed!");
        return -1;
    }
    return EXPR_SUCCESS;
}

static bool CreateRotateFilter(AVFilterGraph **filterGraph, AVFilterContext **transposeCtx,
    int32_t rotateNum)
{
    const char *rotateArgs = av_asprintf("%d", rotateNum);
    if (!rotateArgs) {
        IMAGE_LOGE("rotateArgs is null");
        return false;
    }

    int ret = avfilter_graph_create_filter(transposeCtx, avfilter_get_by_name("transpose"),
        "rotate", rotateArgs, nullptr, *filterGraph);
    if (ret < 0) {
        IMAGE_LOGE("create transpose filter failed, ret = %{public}d", ret);
        av_free(reinterpret_cast<void *>(const_cast<char *>(rotateArgs)));
        return false;
    }
    av_free(reinterpret_cast<void *>(const_cast<char *>(rotateArgs)));
    return true;
}

static bool RoatateUpDataDstdata(YuvImageInfo &srcInfo, YuvImageInfo &dstInfo, uint8_t *dstData,
    AVFrame *srcFrame, AVFrame *dstFrame)
{
    dstFrame->width = srcFrame->height;
    dstFrame->height = srcFrame->width;
    dstInfo.width = srcInfo.height;
    dstInfo.height = srcInfo.width;

    int32_t dstSize = av_image_get_buffer_size(static_cast<AVPixelFormat>(dstFrame->format),
        dstFrame->width, dstFrame->height, 1);
    if (dstSize < 0) {
        IMAGE_LOGE("RoatateUpDataDstdata get size failed");
        return false;
    }

    // Copy the output frame data to the destination buffer
    if (av_image_copy_to_buffer(dstData, dstSize, dstFrame->data, dstFrame->linesize,
        static_cast<AVPixelFormat>(dstFrame->format), dstFrame->width, dstFrame->height, 1) < 0) {
        IMAGE_LOGE("RoatateUpDataDstdata copy data failed");
        return false;
    }

    return true;
}

static bool Rotate(uint8_t *srcData, YuvImageInfo &srcInfo, uint8_t *dstData,
    YuvImageInfo &dstInfo, int32_t rotateNum)
{
    AVFrame *srcFrame = av_frame_alloc();
    AVFrame *dstFrame = av_frame_alloc();
    if (srcFrame == nullptr || dstFrame == nullptr) {
        IMAGE_LOGE("Rotate av_frame_alloc failed");
        return false;
    }

    SetAVFrameInfo(srcFrame, srcInfo);
    FillSrcFrameInfo(srcFrame, srcData, srcInfo);
    FillRotateFrameInfo(dstFrame, dstData, srcInfo);

    AVFilterGraph *filterGraph = avfilter_graph_alloc();
    if (!filterGraph) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    // Create buffer source filter
    AVFilterContext *bufferSrcCtx = nullptr;
    if (!CreateBufferSource(&filterGraph, &bufferSrcCtx, srcInfo)) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    // Create transpose filter
    AVFilterContext *transposeCtx = nullptr;
    if (!CreateRotateFilter(&filterGraph, &transposeCtx, rotateNum)) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    // Create buffer sink filter
    AVFilterContext *bufferSinkCtx = nullptr;
    if (!CreateBufferSinkFilter(&filterGraph, &bufferSinkCtx)) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    // Link filters together
    if (avfilter_link(bufferSrcCtx, 0, transposeCtx, 0) < 0 || avfilter_link(transposeCtx, 0, bufferSinkCtx, 0) < 0) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    if (!ProcessFilterGraph(filterGraph, bufferSrcCtx, bufferSinkCtx, srcFrame, dstFrame)) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    if (!RoatateUpDataDstdata(srcInfo, dstInfo, dstData, srcFrame, dstFrame)) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    // Clean up
    CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
    return true;
}

static bool CreateFilpFilter(AVFilterGraph **filterGraph, AVFilterContext **flipCtx, bool xAxis)
{
    const char *flipType = xAxis ? "hflip" : "vflip";
    int32_t ret = avfilter_graph_create_filter(flipCtx, avfilter_get_by_name(flipType),
        flipType, NULL, NULL, *filterGraph);
    if (ret < 0) {
        IMAGE_LOGE("create flip filter failed, ret = %{public}d", ret);
        return false;
    }
    return true;
}

static bool FlipUpDataDstdata(YuvImageInfo &srcInfo, uint8_t *dstData, AVFrame *srcFrame, AVFrame *dstFrame)
{
    dstFrame->width = srcFrame->width;
    dstFrame->height = srcFrame->height;

    int32_t dstSize = av_image_get_buffer_size(static_cast<AVPixelFormat>(dstFrame->format),
        dstFrame->width, dstFrame->height, 1);
    if (dstSize < 0) {
        IMAGE_LOGE("FlipUpDataDstdata get size failed");
        return false;
    }

    // Copy the output frame data to the destination buffer
    if (av_image_copy_to_buffer(dstData, dstSize, dstFrame->data, dstFrame->linesize,
        static_cast<AVPixelFormat>(dstFrame->format), dstFrame->width, dstFrame->height, 1) < 0) {
        IMAGE_LOGE("FlipUpDataDstdata copy data failed");
        return false;
    }

    return true;
}

bool PixelYuvUtils::YuvFlip(uint8_t *srcData, YuvImageInfo &srcInfo, uint8_t *dstData, bool xAxis)
{
    AVFrame *srcFrame = av_frame_alloc();
    AVFrame *dstFrame = av_frame_alloc();
    if (srcFrame == nullptr || dstFrame == nullptr) {
        IMAGE_LOGE("FlipYuv av_frame_alloc failed");
        return false;
    }
    SetAVFrameInfo(srcFrame, srcInfo);
    FillSrcFrameInfo(srcFrame, srcData, srcInfo);
    FillDstFrameInfo(dstFrame, dstData, srcInfo);
    AVFilterGraph *filterGraph = avfilter_graph_alloc();
    if (!filterGraph) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    // Create buffer source filter
    AVFilterContext *bufferSrcCtx = nullptr;
    if (!CreateBufferSource(&filterGraph, &bufferSrcCtx, srcInfo)) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    // Create crop filter
    AVFilterContext *flipCtx = nullptr;
    if (!CreateFilpFilter(&filterGraph, &flipCtx, xAxis)) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    // Create buffer sink filter
    AVFilterContext *bufferSinkCtx = nullptr;
    if (!CreateBufferSinkFilter(&filterGraph, &bufferSinkCtx)) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    // Link filters
    if (avfilter_link(bufferSrcCtx, 0, flipCtx, 0) < 0 || avfilter_link(flipCtx, 0, bufferSinkCtx, 0) < 0) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    if (!ProcessFilterGraph(filterGraph, bufferSrcCtx, bufferSinkCtx, srcFrame, dstFrame)) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    if (!FlipUpDataDstdata(srcInfo, dstData, srcFrame, dstFrame)) {
        CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
        return false;
    }
    // Clean up
    CleanUpFilterGraph(&filterGraph, &srcFrame, &dstFrame);
    return true;
}

static bool IsYUVP010Format(PixelFormat format)
{
    return format == PixelFormat::YCBCR_P010 || format == PixelFormat::YCRCB_P010;
}

bool PixelYuvUtils::YuvReversal(uint8_t *srcData, YuvImageInfo &srcInfo, uint8_t *dstData, YuvImageInfo &dstInfo)
{
    uint32_t dataSize = GetImageSize(srcInfo.width, srcInfo.height);
    uint64_t totalSize = static_cast<uint64_t>(dataSize) * (IsYUVP010Format(srcInfo.yuvFormat) ? NUM_2 : 1);
    CHECK_ERROR_RETURN_RET_LOG(dataSize == 0 || totalSize > MAX_YUV_TEMP_BUFFER_SIZE, false,
        "YuvReversal invalid data size");
    auto tmpData = MakeZeroedYuvBuffer<uint8_t>(static_cast<size_t>(totalSize));
    CHECK_ERROR_RETURN_RET_LOG(tmpData == nullptr, false, "YuvReversal alloc temp buffer failed");
    if (!YuvFlip(srcData, srcInfo, tmpData.get(), true)) {
        IMAGE_LOGE("YuvFlip xAxis failed");
        return false;
    }
    if (!YuvFlip(tmpData.get(), srcInfo, dstData, false)) {
        IMAGE_LOGE("YuvFlip yAxis failed");
        return false;
    }
    dstInfo.width = srcInfo.width;
    dstInfo.height = srcInfo.height;
    return true;
}

bool PixelYuvUtils::YuvRotate(uint8_t *srcData, YuvImageInfo &srcInfo,
    uint8_t *dstData, YuvImageInfo &dstInfo, int32_t degrees)
{
    if (degrees < 0) {
        // Normalize without converting the quotient to int, which is undefined for values near INT32_MIN.
        int64_t reminder = static_cast<int64_t>(degrees) % degrees360;
        degrees = (reminder == 0) ? 0 : static_cast<int32_t>(degrees360 + reminder);
    }
    switch (degrees) {
        case 0:
            return true;
        case degrees90:
            if (!Rotate(srcData, srcInfo, dstData, dstInfo, TRANSPOSE_CLOCK)) {
                IMAGE_LOGE("YuvRotate 90 failed");
                return false;
            }
            return true;
        case degrees180: {
            if (!YuvReversal(srcData, srcInfo, dstData, dstInfo)) {
                IMAGE_LOGE("YuvRotate 180 failed");
                return false;
            }
            return true;
        }
        case degrees270:
            if (!Rotate(srcData, srcInfo, dstData, dstInfo, TRANSPOSE_CCLOCK)) {
                IMAGE_LOGE("YuvRotate 270 failed");
                return false;
            }
            return true;
        default:
            return false;
    }
}

// Byte count of one tightly packed YUV420 region, aligned with av_image_get_buffer_size(..., 1):
// the chroma plane is rounded up to whole 2x2 samples, and P010 doubles every sample.
static uint64_t GetYuvRegionByteCount(int32_t width, int32_t height, PixelFormat format)
{
    if (width <= 0 || height <= 0) {
        return 0;
    }
    uint64_t ySize = static_cast<uint64_t>(width) * static_cast<uint64_t>(height);
    uint64_t uvSize = static_cast<uint64_t>((static_cast<int64_t>(width) + 1) / NUM_2) *
        static_cast<uint64_t>((static_cast<int64_t>(height) + 1) / NUM_2) * NUM_2;
    uint64_t regionSize = ySize + uvSize;
    return IsYUVP010Format(format) ? regionSize * NUM_2 : regionSize;
}

bool PixelYuvUtils::ReadYuvConvert(const void *srcPixels, const Position &srcPos, YuvImageInfo &info,
    void *dstPixels, const ImageInfo &dstInfo)
{
    return ReadYuvConvert(srcPixels, srcPos, info, dstPixels, dstInfo, UINT64_MAX);
}

bool PixelYuvUtils::ReadYuvConvert(const void *srcPixels, const Position &srcPos, YuvImageInfo &info,
    void *dstPixels, const ImageInfo &dstInfo, uint64_t dstCapacity)
{
    if (srcPixels == nullptr || dstPixels == nullptr) {
        IMAGE_LOGE("src or dst pixels invalid.");
        return false;
    }
    Rect rect;
    rect.left = srcPos.x;
    rect.top = srcPos.y;
    rect.width = dstInfo.size.width;
    rect.height = dstInfo.size.height;
    uint64_t regionSize = GetYuvRegionByteCount(rect.width, rect.height, info.yuvFormat);
    if (regionSize == 0 || regionSize > dstCapacity) {
        IMAGE_LOGE("ReadYuvConvert dst buffer too small, region(%{public}dx%{public}d) needs %{public}llu bytes, "
            "capacity %{public}llu.", rect.width, rect.height, static_cast<unsigned long long>(regionSize),
            static_cast<unsigned long long>(dstCapacity));
        return false;
    }
    YUVStrideInfo dstStrides = {rect.width, rect.width, 0, rect.width * rect.height};
    if (!YuvCrop((uint8_t *)srcPixels, info, static_cast<uint8_t *>(dstPixels), rect, dstStrides)) {
        return false;
    }
    return true;
}


void PixelYuvUtils::SetTranslateDataDefault(uint8_t *srcPixels, int32_t width, int32_t height, PixelFormat format,
    YUVStrideInfo &dstStrides)
{
    if (dstStrides.yStride > UINT32_MAX || dstStrides.uvStride > UINT32_MAX) {
        IMAGE_LOGE("check yStride(%{public}d) or uvStride(%{public}d)", dstStrides.yStride, dstStrides.uvStride);
        return;
    }
    auto ySizeNormal = dstStrides.yStride * static_cast<uint32_t>(height);
    auto uvSizeNormal = dstStrides.uvStride * static_cast<uint32_t>(GetUVHeight(height));
    if (IsYUVP010Format(format)) {
        ySizeNormal *= NUM_2;
        uvSizeNormal *= NUM_2;
    }

    if (ySizeNormal > UINT32_MAX || uvSizeNormal > UINT32_MAX) {
        IMAGE_LOGE("ySizeNormal or uvSizeNormal is overflow.");
        return;
    }

    if (memset_s(srcPixels, ySizeNormal, Y_DEFAULT, ySizeNormal) != EOK ||
        memset_s(srcPixels + ySizeNormal, uvSizeNormal, UV_DEFAULT, uvSizeNormal) != EOK) {
        IMAGE_LOGW("set translate default color failed");
    }
}

uint8_t PixelYuvUtils::GetYuv420Y(uint32_t x, uint32_t y, YUVDataInfo &info, const uint8_t *in)
{
    // The callers validate the coordinates, but these getters are also reachable from the fuzz entry
    // points: keep a hard upper bound so a stale/zeroed size cannot turn them into an OOB read.
    bool invalid = in == nullptr || info.yStride == 0 || x >= info.yStride ||
        info.yHeight == 0 || y >= info.yHeight;
    CHECK_ERROR_RETURN_RET(invalid, Y_DEFAULT);
    return *(in + y * info.yStride + x);
}

uint8_t PixelYuvUtils::GetYuv420U(uint32_t x, uint32_t y, YUVDataInfo &info, PixelFormat format,
    const uint8_t *in)
{
    // uvHeight is not filled by every producer (Y8, externally set info), so fall back to the half
    // height of the image instead of rejecting the read.
    uint32_t uvHeight = (info.uvHeight != 0) ? info.uvHeight : ((info.imageSize.height + NUM_2 - 1) / NUM_2);
    bool invalid = in == nullptr || info.yStride == 0 || x >= info.yStride || y / NUM_2 >= uvHeight;
    CHECK_ERROR_RETURN_RET(invalid, UV_DEFAULT);
    uint32_t width = info.yStride;
    switch (format) {
        case PixelFormat::NV21:
            if (width & 1) {
                return *(in + y / NUM_2 * NUM_2 + info.uvOffset + (y / NUM_2) * (width - 1) + (x & ~1) + 1);
            }
            return *(in + info.uvOffset + (y / NUM_2) * width + (x & ~1) + 1);
        case PixelFormat::NV12:
            if (width & 1) {
                return *(in + y / NUM_2 * NUM_2 + info.uvOffset + (y / NUM_2) * (width - 1) + (x & ~1));
            }
            return *(in + info.uvOffset + (y / NUM_2) * width + (x & ~1));
        default:
            break;
    }
    return SUCCESS;
}

uint8_t PixelYuvUtils::GetYuv420V(uint32_t x, uint32_t y, YUVDataInfo &info, PixelFormat format,
    const uint8_t *in)
{
    // uvHeight is not filled by every producer (Y8, externally set info), so fall back to the half
    // height of the image instead of rejecting the read.
    uint32_t uvHeight = (info.uvHeight != 0) ? info.uvHeight : ((info.imageSize.height + NUM_2 - 1) / NUM_2);
    bool invalid = in == nullptr || info.yStride == 0 || x >= info.yStride || y / NUM_2 >= uvHeight;
    CHECK_ERROR_RETURN_RET(invalid, UV_DEFAULT);
    uint32_t width = info.yStride;
    switch (format) {
        case PixelFormat::NV21:
            if (width & 1) {
                return *(in + y / NUM_2 * NUM_2 + info.uvOffset + (y / NUM_2) * (width - 1) + (x & ~1));
            }
            return *(in + info.uvOffset + (y / NUM_2) * width + (x & ~1));
        case PixelFormat::NV12:
            if (width & 1) {
                return *(in + y / NUM_2 * NUM_2 + info.uvOffset + (y / NUM_2) * (width - 1) + (x & ~1) + 1);
            }
            return *(in + info.uvOffset + (y / NUM_2) * width + (x & ~1) + 1);
        default:
            break;
    }
    return SUCCESS;
}

bool PixelYuvUtils::BGRAToYuv420(const uint8_t *src, YuvImageInfo &srcInfo, uint8_t *dst, YuvImageInfo &dstInfo)
{
    if (YuvScale(const_cast<uint8_t *>(src), srcInfo, dst, dstInfo,
                 static_cast<int32_t>(SWS_BICUBIC)) != EXPR_SUCCESS) {
        IMAGE_LOGE("BGRAToYuv420 failed");
        return false;
    }
    return true;
}

bool PixelYuvUtils::Yuv420ToBGRA(const uint8_t *in, YuvImageInfo &srcInfo, uint8_t *out, YuvImageInfo &dstInfo)
{
    if (YuvScale(const_cast<uint8_t *>(in), srcInfo, out, dstInfo, static_cast<int32_t>(SWS_BICUBIC)) != EXPR_SUCCESS) {
        IMAGE_LOGE("Yuv420ToBGRA failed");
        return false;
    }
    return true;
}

bool PixelYuvUtils::Yuv420ToARGB(const uint8_t *in, YuvImageInfo &srcInfo, uint8_t *out, YuvImageInfo &dstInfo)
{
    if (YuvScale(const_cast<uint8_t *>(in), srcInfo, out, dstInfo, static_cast<int32_t>(SWS_BICUBIC)) != EXPR_SUCCESS) {
        IMAGE_LOGE("Yuv420ToARGB failed");
        return false;
    }
    return true;
}

static void Yuv420SPWritePixels(const YUVDataInfo &yuvInfo, uint8_t *srcPixels,
    const uint32_t &color, bool isNV12, ImageInfo &info)
{
    uint8_t colorY = (color >> Y_SHIFT) & YUV_MASK;
    uint8_t colorU = (color >> U_SHIFT) & YUV_MASK;
    uint8_t colorV = (color >> V_SHIFT) & YUV_MASK;

    uint8_t *srcY = srcPixels + yuvInfo.yOffset;
    uint8_t *srcUV = srcPixels + yuvInfo.uvOffset;

    for (int32_t y = 0; y < info.size.height; y++) {
        for (int32_t x = 0; x < info.size.width; x++) {
            *(srcY + y * yuvInfo.yStride + x) = colorY;
        }
    }

    for (int32_t y = 0; y < GetUVHeight(info.size.height); y++) {
        for (int32_t x = 0; x < GetUVStride(info.size.width); x += NUM_2) {
            if (isNV12) {
                *(srcUV + (y * yuvInfo.uvStride + x)) = colorU;
                *(srcUV + (y * yuvInfo.uvStride + x) + 1) = colorV;
            } else {
                *(srcUV + (y * yuvInfo.uvStride + x)) = colorV;
                *(srcUV + (y * yuvInfo.uvStride + x) + 1) = colorU;
            }
        }
    }
}

static void P010WritePixels(const YUVDataInfo &yuvInfo, uint16_t *srcPixels,
    const uint32_t &color, bool isNV12P010, ImageInfo &info)
{
    uint16_t colorY = (color >> Y_SHIFT) & YUV_MASK;
    uint16_t colorU = (color >> U_SHIFT) & YUV_MASK;
    uint16_t colorV = (color >> V_SHIFT) & YUV_MASK;

    uint16_t *srcY = srcPixels + yuvInfo.yOffset;
    uint16_t *srcUV = srcPixels + yuvInfo.uvOffset;

    for (uint32_t y = 0; y < yuvInfo.yHeight; y++) {
        for (uint32_t x = 0; x < yuvInfo.yWidth; x++) {
            *(srcY + y * yuvInfo.yStride + x) = colorY;
        }
    }

    for (int32_t y = 0; y < GetUVHeight(info.size.height); y++) {
        for (int32_t x = 0; x < GetUVStride(info.size.width); x += NUM_2) {
            if (isNV12P010) {
                *(srcUV + (y * yuvInfo.uvStride + x)) = colorU;
                *(srcUV + (y * yuvInfo.uvStride + x) + 1) = colorV;
            } else {
                *(srcUV + (y * yuvInfo.uvStride + x)) = colorV;
                *(srcUV + (y * yuvInfo.uvStride + x) + 1) = colorU;
            }
        }
    }
}

bool PixelYuvUtils::Yuv420WritePixels(const YUVDataInfo &yuvInfo, uint8_t *srcPixels, ImageInfo &info,
    const uint32_t &color)
{
    switch (info.pixelFormat) {
        case PixelFormat::NV21:
        case PixelFormat::NV12: {
            bool isNV12 = (info.pixelFormat == PixelFormat::NV12 ? true : false);
            Yuv420SPWritePixels(yuvInfo, srcPixels, color, isNV12, info);
            return true;
        }
        case PixelFormat::YCBCR_P010:
        case PixelFormat::YCRCB_P010: {
            bool isNV12P010 = (info.pixelFormat == PixelFormat::YCBCR_P010) ? true : false;
            P010WritePixels(yuvInfo, (uint16_t *)srcPixels, color, isNV12P010, info);
            return true;
        }
        default:
            return false;
    }
}

static void Yuv420SPWritePixel(uint8_t *srcPixels, const YUVDataInfo &yuvDataInfo, const Position &pos,
    const uint32_t &color, bool isNV12)
{
    uint8_t *srcY = srcPixels + yuvDataInfo.yOffset;
    uint8_t *srcUV = srcPixels + yuvDataInfo.uvOffset;
    uint8_t colorY = (color >> Y_SHIFT) & YUV_MASK;
    uint8_t colorU = (color >> U_SHIFT) & YUV_MASK;
    uint8_t colorV = (color >> V_SHIFT) & YUV_MASK;

    *(srcY + (pos.y * yuvDataInfo.yStride + pos.x)) = colorY;
    int32_t newX = pos.x / NUM_2 * NUM_2;
    if (isNV12) {
        *(srcUV + (pos.y / NUM_2) * yuvDataInfo.uvStride + newX) = colorU;
        *(srcUV + (pos.y / NUM_2) * yuvDataInfo.uvStride + newX + 1) = colorV;
    } else {
        *(srcUV + (pos.y / NUM_2) * yuvDataInfo.uvStride + newX) = colorV;
        *(srcUV + (pos.y / NUM_2) * yuvDataInfo.uvStride + newX + 1) = colorU;
    }
}

static void P010WritePixel(uint16_t *srcPixels, const YUVDataInfo &yuvDataInfo, const Position &pos,
    const uint32_t &color, bool isYCBCRP010)
{
    uint16_t *srcY = srcPixels + yuvDataInfo.yOffset;
    // uvOffset is an absolute offset from the buffer head, so it must not be applied on top of yOffset.
    // Keep consistent with P010WritePixels and Yuv420SPWritePixel below.
    uint16_t *srcUV = srcPixels + yuvDataInfo.uvOffset;
    uint16_t colorY = (color >> Y_SHIFT) & YUV_MASK << 8;
    uint16_t colorU = (color >> U_SHIFT) & YUV_MASK << 8;
    uint16_t colorV = (color >> V_SHIFT) & YUV_MASK << 8;

    *(srcY + (pos.y * yuvDataInfo.yStride + pos.x)) = colorY;

    if (isYCBCRP010) {
        *(srcUV + (pos.y / NUM_2) * yuvDataInfo.uvStride + pos.x / NUM_2) = colorU;
        *(srcUV + (pos.y / NUM_2) * yuvDataInfo.uvStride + pos.x / NUM_2 + 1) = colorV;
    } else {
        *(srcUV + (pos.y / NUM_2) * yuvDataInfo.uvStride + pos.x / NUM_2) = colorV;
        *(srcUV + (pos.y / NUM_2) * yuvDataInfo.uvStride + pos.x / NUM_2 + 1) = colorU;
    }
}

bool PixelYuvUtils::YuvWritePixel(uint8_t *srcPixels, const YUVDataInfo &yuvDataInfo, const PixelFormat &format,
    const Position &pos, const uint32_t &color)
{
    // PixelMap::WritePixel has this upper bound; this override is reached through the same virtual
    // entry point, so it must not drop the check (pos.y * yStride + pos.x would index past the buffer).
    bool hasImageSize = yuvDataInfo.imageSize.width > 0 && yuvDataInfo.imageSize.height > 0;
    bool outOfRange = hasImageSize && (pos.x >= static_cast<int32_t>(yuvDataInfo.imageSize.width) ||
        pos.y >= static_cast<int32_t>(yuvDataInfo.imageSize.height));
    bool invalidPos = srcPixels == nullptr || pos.x < 0 || pos.y < 0 || outOfRange;
    CHECK_ERROR_RETURN_RET_LOG(invalidPos, false, "invalid write pixel pos, x:%{public}d, y:%{public}d",
        pos.x, pos.y);
    switch (format) {
        case PixelFormat::NV21:
        case PixelFormat::NV12: {
            bool isNV12 = (format == PixelFormat::NV12) ? true : false;
            Yuv420SPWritePixel(srcPixels, yuvDataInfo, pos, color, isNV12);
            return true;
        }
        case PixelFormat::YCRCB_P010:
        case PixelFormat::YCBCR_P010: {
            bool isYCBCRP010 = (format == PixelFormat::YCBCR_P010) ? true : false;
            P010WritePixel((uint16_t *)srcPixels, yuvDataInfo, pos, color, isYCBCRP010);
            return true;
        }
        default:
            return false;
    }
}

// Clip one translate row segment against the destination stride and the source row: returns false when
// the whole segment falls outside (the axis may be negative, IsLegalAxis only keeps the canvas non-empty).
static bool ClipTranslateRow(int32_t &dstX, int32_t &srcX, int32_t &copySize, int32_t dstStride, int32_t srcStride)
{
    if (dstX < 0) {
        srcX = -dstX;
        copySize -= srcX;
        dstX = 0;
    }
    if (copySize > 0 && dstX + copySize > dstStride) {
        copySize = dstStride - dstX;
    }
    return copySize > 0 && srcX + copySize <= srcStride;
}

static bool TranslateYPlane(const uint8_t *srcY, int32_t srcStride, uint8_t *dstY, int32_t dstStride,
    const XYaxis &xyAxis, int32_t width, int32_t height, int32_t dstHeight)
{
    for (int32_t y = 0; y < height; y++) {
        int32_t newY = y + xyAxis.yAxis;
        if (newY < 0 || newY >= dstHeight) {
            continue;
        }
        int32_t dstX = xyAxis.xAxis;
        int32_t srcX = 0;
        int32_t copySize = width;
        if (!ClipTranslateRow(dstX, srcX, copySize, dstStride, srcStride)) {
            continue;
        }
        if (memcpy_s(dstY + newY * dstStride + dstX, copySize, srcY + y * srcStride + srcX, copySize) != EOK) {
            IMAGE_LOGE("Yuv420SPTranslate copy Y row %{public}d failed", y);
            return false;
        }
    }
    return true;
}

static bool TranslateUvPlane(const uint8_t *srcUV, int32_t srcStride, uint8_t *dstUV, int32_t dstStride,
    const XYaxis &xyAxis, int32_t uvWidth, int32_t uvHeight, int32_t dstUvHeight, int32_t xOffset)
{
    // Same arithmetic as the previous implementation: the half-row offset is added in float and only
    // then truncated, otherwise a negative odd axis maps to a different UV row.
    const float uvYOffset = xyAxis.yAxis / EVEN;
    for (int32_t y = 0; y < uvHeight; y++) {
        int32_t newY = static_cast<int32_t>(y + uvYOffset);
        if (newY < 0 || newY >= dstUvHeight) {
            continue;
        }
        int32_t dstX = xOffset;
        int32_t srcX = 0;
        int32_t copySize = uvWidth;
        if (!ClipTranslateRow(dstX, srcX, copySize, dstStride, srcStride)) {
            continue;
        }
        if (memcpy_s(dstUV + newY * dstStride + dstX, copySize, srcUV + y * srcStride + srcX, copySize) != EOK) {
            IMAGE_LOGE("Yuv420SPTranslate copy UV row %{public}d failed", y);
            return false;
        }
    }
    return true;
}

void PixelYuvUtils::Yuv420SPTranslate(const uint8_t *srcPixels, YUVDataInfo &yuvInfo,
    uint8_t *dstPixels, XYaxis &xyAxis, ImageInfo &info, YUVStrideInfo &strides)
{
    // The axis may be negative, so rows/columns outside the destination canvas are clipped instead of
    // being written at a negative index (P010Translate guards each pixel the same way).
    int32_t dstHeight = static_cast<int32_t>(info.size.height) + static_cast<int32_t>(xyAxis.yAxis);
    bool copied = TranslateYPlane(srcPixels + yuvInfo.yOffset, static_cast<int32_t>(yuvInfo.yStride), dstPixels,
        static_cast<int32_t>(strides.yStride), xyAxis, info.size.width, info.size.height, dstHeight);
    CHECK_ERROR_RETURN(!copied);

    int32_t xOffset = ((int32_t)xyAxis.xAxis % EVEN == 0) ? xyAxis.xAxis : xyAxis.xAxis - 1;
    int32_t uvWidth = (info.size.width + ODD) / EVEN * EVEN;
    int32_t uvHeight = (static_cast<int32_t>(yuvInfo.uvHeight) != 0) ? static_cast<int32_t>(yuvInfo.uvHeight) :
        ((info.size.height + ODD) / EVEN);
    int32_t dstUvHeight = (static_cast<int32_t>(info.size.height) + static_cast<int32_t>(xyAxis.yAxis) + ODD) / EVEN;
    copied = TranslateUvPlane(srcPixels + yuvInfo.uvOffset, static_cast<int32_t>(yuvInfo.uvStride),
        dstPixels + strides.uvOffset, static_cast<int32_t>(strides.uvStride), xyAxis, uvWidth, uvHeight,
        dstUvHeight, xOffset);
    CHECK_ERROR_RETURN(!copied);
}

static void P010Translate(YuvPixelsP010Translate yuvPixels, YUVDataInfo &yuvInfo,
    XYaxis &xyAxis, ImageInfo &info, YUVStrideInfo &strides)
{
    const uint16_t *srcY = yuvPixels.srcPixels + yuvInfo.yOffset;
    const uint16_t *srcUV = yuvPixels.srcPixels + yuvInfo.uvOffset;
    uint16_t *dstY = yuvPixels.dstPixels;
    uint16_t *dstUV = yuvPixels.dstPixels + strides.uvOffset;

    for (int32_t y = 0; y < info.size.height; y++) {
        for (int32_t x = 0; x < info.size.width; x++) {
            int32_t newX = x + xyAxis.xAxis;
            int32_t newY = y + xyAxis.yAxis;
            if (newX >= 0 && newY >= 0 && newX < static_cast<int32_t>(info.size.width + xyAxis.xAxis) &&
                newY < static_cast<int32_t>(info.size.height + xyAxis.yAxis)) {
                *(dstY + newY * static_cast<int32_t>(strides.yStride) + newX) =
                    *(srcY + y * static_cast<int32_t>(yuvInfo.yStride) + x);
            }
        }
    }

    int32_t xAxis = static_cast<int32_t>(xyAxis.xAxis);
    int32_t yAxis = static_cast<int32_t>(xyAxis.yAxis);
    int32_t xOffset = (xAxis % EVEN == 0) ? xAxis : xAxis - 1;
    int32_t yOffset = yAxis / EVEN;
    int32_t dstUvStride = static_cast<int32_t>(strides.uvStride);
    int32_t dstUvHeight = GetUVHeight(info.size.height + yAxis);
    for (int32_t y = 0; y < GetUVHeight(yuvInfo.yHeight); y++) {
        for (int32_t x = 0; x < GetUVStride(yuvInfo.yWidth); x += NUM_2) {
            int32_t newX = x + xOffset;
            int32_t newY = y + yOffset;
            if (newX >= 0 && newX + 1 < dstUvStride && newY >= 0 && newY < dstUvHeight) {
                *(dstUV + newY * dstUvStride + newX) =
                    *(srcUV + y * static_cast<int32_t>(yuvInfo.uvStride) + x);
                *(dstUV + newY * dstUvStride + newX + 1) =
                    *(srcUV + y * static_cast<int32_t>(yuvInfo.uvStride) + x + 1);
            }
        }
    }
}

uint32_t PixelYuvUtils::CalcScaleSize(const ImageInfo &imageInfo, float xAxis, float yAxis,
    int32_t &dstWidth, int32_t &dstHeight)
{
    double dstWidthValue = static_cast<double>(imageInfo.size.width) * xAxis + ROUND_FLOAT_NUMBER;
    double dstHeightValue = static_cast<double>(imageInfo.size.height) * yAxis + ROUND_FLOAT_NUMBER;
    bool invalidSize = !std::isfinite(dstWidthValue) || !std::isfinite(dstHeightValue) ||
        dstWidthValue < 1 || dstHeightValue < 1 ||
        dstWidthValue > static_cast<double>(INT32_MAX) || dstHeightValue > static_cast<double>(INT32_MAX);
    CHECK_ERROR_RETURN_RET_LOG(invalidSize, ERR_IMAGE_INVALID_PARAMETER,
        "Invalid scale ratio: %{public}f, %{public}f", xAxis, yAxis);
    dstWidth = static_cast<int32_t>(dstWidthValue);
    dstHeight = static_cast<int32_t>(dstHeightValue);
    return SUCCESS;
}
bool PixelYuvUtils::IsLegalAxis(float xAxis, float yAxis, ImageInfo &imageInfo_)
{
    if (abs(xAxis) > static_cast<float>(INT32_MAX) ||
        abs(yAxis) > static_cast<float>(INT32_MAX)) {
        IMAGE_LOGE("translate axis overflow xAxis(%{public}f), yAxis(%{public}f)", xAxis, yAxis);
        return false;
    }
    if (!std::isfinite(xAxis) || !std::isfinite(yAxis)) {
        IMAGE_LOGE("translate axis not finite");
        return false;
    }
    int64_t xOffset = static_cast<int64_t>(xAxis);
    int64_t yOffset = static_cast<int64_t>(yAxis);
    if (xOffset == 0 && yOffset == 0) {
        return false;
    }
    const int64_t width = static_cast<int64_t>(imageInfo_.size.width) + xOffset;
    const int64_t height = static_cast<int64_t>(imageInfo_.size.height) + yOffset;
    if (width < 1 || height < 1 || width > MAX_DIMENSION || height > MAX_DIMENSION) {
        IMAGE_LOGE("Checktranslate size overflow width:%{public}" PRId64 ", height:%{public}" PRId64, width, height);
        return false;
    }
    return true;
}

bool PixelYuvUtils::YuvTranslate(const uint8_t *srcPixels, YUVDataInfo &yuvInfo, uint8_t *dstPixels, XYaxis &xyAxis,
    ImageInfo &info, YUVStrideInfo &dstStrides)
{
    if (!IsLegalAxis(xyAxis.xAxis, xyAxis.yAxis, info)) {
        return false;
    }
    switch (info.pixelFormat) {
        case PixelFormat::NV21:
        case PixelFormat::NV12: {
            Yuv420SPTranslate(srcPixels, yuvInfo, dstPixels, xyAxis, info, dstStrides);
            return true;
        }
        case PixelFormat::YCBCR_P010:
        case PixelFormat::YCRCB_P010: {
            YuvPixelsP010Translate yuvPixels = {(uint16_t *)srcPixels, (uint16_t *)dstPixels};
            P010Translate(yuvPixels, yuvInfo, xyAxis, info, dstStrides);
            return true;
        }
        default:
            return false;
    }
}

bool PixelYuvUtils::CheckWidthAndHeightMult(const int32_t &width, const int32_t &height, const int32_t &multiples)
{
    if (width < 1 || height < 1 || multiples < 1) {
        return false;
    }
    if (width > (INT32_MAX / height) / multiples) {
        return false;
    }
    return true;
}

} // namespace Media
} // namespace OHOS
