/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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

#include "image_animation_encoder.h"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <unistd.h>
#include <utility>
#include <vector>

#include "animation_encoder_internal.h"
#include "image_log.h"
#include "image_trace.h"
#include "media_errors.h"
#include "pixel_convert_adapter.h"
#include "webp_animation_encoder.h"

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "ImageAnimationEncoder"

namespace OHOS {
namespace Media {
namespace {
constexpr uint32_t COMPONENT_NUM_RGB = 3;
constexpr uint32_t COMPONENT_NUM_RGBA = 4;
// SurfaceBuffer DMA allocations request 8-byte stride alignment.
constexpr int32_t DMA_STRIDE_ALIGNMENT = 8;

bool ResolveDirectImportFormat(PixelMap &pixelMap, AnimationFrameColorFormat &colorFormat, bool &opaque,
    uint32_t &bytesPerPixel)
{
    const PixelFormat pixelFormat = pixelMap.GetPixelFormat();
    const AlphaType alphaType = pixelMap.GetAlphaType();
    if (pixelFormat == PixelFormat::RGBA_8888) {
        if (alphaType != AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL && alphaType != AlphaType::IMAGE_ALPHA_TYPE_OPAQUE) {
            return false;
        }
        colorFormat = AnimationFrameColorFormat::RGBA;
        opaque = (alphaType == AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
        bytesPerPixel = COMPONENT_NUM_RGBA;
        return true;
    }
    if (pixelFormat == PixelFormat::BGRA_8888) {
        if (alphaType != AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL && alphaType != AlphaType::IMAGE_ALPHA_TYPE_OPAQUE) {
            return false;
        }
        colorFormat = AnimationFrameColorFormat::BGRA;
        opaque = (alphaType == AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
        bytesPerPixel = COMPONENT_NUM_RGBA;
        return true;
    }
    if (pixelFormat == PixelFormat::RGB_888) {
        colorFormat = AnimationFrameColorFormat::RGB;
        opaque = true;
        bytesPerPixel = COMPONENT_NUM_RGB;
        return true;
    }
    return false;
}

bool GetSourceRowStride(PixelMap &pixelMap, int32_t &rowStride)
{
    const int32_t rowBytes = pixelMap.GetRowBytes();
    CHECK_ERROR_RETURN_RET_LOG(rowBytes <= 0, false,
        "GetSourceRowStride failed, invalid row bytes %{public}d.", rowBytes);
    if (pixelMap.GetAllocatorType() == AllocatorType::DMA_ALLOC) {
        const int32_t dmaStride = pixelMap.GetRowStride();
        CHECK_ERROR_RETURN_RET_LOG(dmaStride < rowBytes, false,
            "GetSourceRowStride failed, DMA stride %{public}d is less than row bytes %{public}d.",
            dmaStride, rowBytes);
        if (pixelMap.GetNoPaddingUsage() == 0) {
            CHECK_ERROR_RETURN_RET_LOG((dmaStride % DMA_STRIDE_ALIGNMENT) != 0, false,
                "GetSourceRowStride failed, DMA stride %{public}d is not aligned to %{public}d.",
                dmaStride, DMA_STRIDE_ALIGNMENT);
        }
        rowStride = dmaStride;
        return true;
    }
    // Share memory and heap buffers are tightly packed; GetRowBytes() is the row stride.
    rowStride = rowBytes;
    return true;
}

struct RgbaConvertParams {
    PixelMap *pixelMap = nullptr;
    const uint8_t *srcPixels = nullptr;
    int32_t srcRowStride = 0;
    uint8_t *dst = nullptr;
    uint32_t dstStride = 0;
    int32_t width = 0;
    int32_t height = 0;
};

bool ValidateRgbaConvertParams(const RgbaConvertParams &params)
{
    CHECK_ERROR_RETURN_RET(params.pixelMap == nullptr || params.srcPixels == nullptr || params.dst == nullptr, false);
    const int32_t rowBytes = params.pixelMap->GetRowBytes();
    CHECK_ERROR_RETURN_RET_LOG(params.srcRowStride <= 0 || rowBytes <= 0 || params.srcRowStride < rowBytes, false,
        "ConvertToRgba failed, invalid source row stride %{public}d, row bytes %{public}d.",
        params.srcRowStride, rowBytes);
    return true;
}

bool ConvertToRgba(const RgbaConvertParams &params)
{
    CHECK_ERROR_RETURN_RET(!ValidateRgbaConvertParams(params), false);
    const ImageInfo srcInfo = {
        .size = {.width = params.width, .height = params.height},
        .pixelFormat = params.pixelMap->GetPixelFormat(),
        .colorSpace = params.pixelMap->GetColorSpace(),
        .alphaType = params.pixelMap->GetAlphaType(),
    };
    const ImageInfo dstInfo = {
        .size = {.width = params.width, .height = params.height},
        .pixelFormat = PixelFormat::RGBA_8888,
        .colorSpace = params.pixelMap->GetColorSpace(),
        .alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL,
    };
    Position dstPos = {0, 0};
    return PixelConvertAdapter::WritePixelsConvert(params.srcPixels, static_cast<uint32_t>(params.srcRowStride),
        srcInfo, params.dst, dstPos, params.dstStride, dstInfo);
}

using AnimationOptionsValidator = uint32_t (*)(const AnimationEncoderOptions &);
using AnimationEncoderCreator = uint32_t (*)(const AnimationEncoderOptions &,
    std::unique_ptr<AnimationEncoder> &);

struct AnimationFormatDescriptor {
    AnimationFormat format;
    const char *mimeType;
    AnimationOptionsValidator validateOptions;
    AnimationEncoderCreator createEncoder;
};

// Single extension point for animation formats: add a public AnimationFormat value, implement an
// AnimationEncoderBase subclass, and append exactly one descriptor entry here (including its MIME type).
// Binding layers use ParseAnimationEncoderFormat()/GetAnimationEncoderMimeType() and must not hardcode formats.
constexpr AnimationFormatDescriptor ANIMATION_FORMAT_DESCRIPTORS[] = {
    { AnimationFormat::WEBP, "image/webp", ValidateWebpAnimationEncoderOptions, CreateWebpAnimationEncoder },
};

const AnimationFormatDescriptor *FindAnimationFormatDescriptor(AnimationFormat format)
{
    for (const auto &descriptor : ANIMATION_FORMAT_DESCRIPTORS) {
        if (descriptor.format == format) {
            return &descriptor;
        }
    }
    return nullptr;
}

uint32_t ValidateCommonOptions(const AnimationEncoderOptions &options)
{
    CHECK_ERROR_RETURN_RET(options.frameCount == 0 || options.frameCount > MAX_ANIMATION_FRAME_COUNT,
        ERR_IMAGE_INVALID_PARAMETER);
    return SUCCESS;
}
} // namespace

bool ParseAnimationEncoderFormat(const std::string &mimeType, AnimationFormat &format)
{
    for (const auto &descriptor : ANIMATION_FORMAT_DESCRIPTORS) {
        if (descriptor.mimeType != nullptr && mimeType == descriptor.mimeType) {
            format = descriptor.format;
            return true;
        }
    }
    return false;
}

const char *GetAnimationEncoderMimeType(AnimationFormat format)
{
    const AnimationFormatDescriptor *descriptor = FindAnimationFormatDescriptor(format);
    return descriptor == nullptr ? nullptr : descriptor->mimeType;
}

AnimationEncoderBase::AnimationEncoderBase(const AnimationEncoderCommonOptions &options) : commonOptions_(options) {}

AnimationEncoderBase::~AnimationEncoderBase()
{
    rgbaBuffer_.reset();
    rgbaBufferSize_ = 0;
    assembledData_.reset();
    assembledDataSize_ = 0;
}

uint32_t AnimationEncoderBase::AddFrame(PixelMap &pixelMap, int32_t duration)
{
    ImageTrace imageTrace("AnimationEncoder::AddFrame");
    std::lock_guard<std::mutex> lock(mutex_);
    CHECK_ERROR_RETURN_RET_LOG(released_ || finished_ || assembled_ || assembleFailed_,
        ERR_MEDIA_INVALID_OPERATION,
        "AddFrame failed, encoder is released, finalized, or already assembled.");
    CHECK_ERROR_RETURN_RET_LOG(duration <= 0, ERR_IMAGE_INVALID_PARAMETER,
        "AddFrame failed, invalid duration %{public}d.", duration);
    CHECK_ERROR_RETURN_RET_LOG(frameCount_ >= commonOptions_.frameCount,
        ERR_IMAGE_ANIMATION_FRAME_LIMIT_EXCEEDED,
        "AddFrame failed, frame count reaches the limit %{public}u.", commonOptions_.frameCount);
    const uint8_t *srcPixels = pixelMap.GetPixels();
    CHECK_ERROR_RETURN_RET_LOG(srcPixels == nullptr, ERR_IMAGE_INVALID_PARAMETER,
        "AddFrame failed, pixel map pixels is null.");
    if (!initialized_) {
        width_ = pixelMap.GetWidth();
        height_ = pixelMap.GetHeight();
        CHECK_ERROR_RETURN_RET_LOG(width_ <= 0 || height_ <= 0, ERR_IMAGE_INVALID_PARAMETER,
            "AddFrame failed, invalid size %{public}d x %{public}d.", width_, height_);
        uint32_t ret = InitializeEncoder(pixelMap);
        CHECK_ERROR_RETURN_RET(ret != SUCCESS, ret);
        initialized_ = true;
    }
    CHECK_ERROR_RETURN_RET_LOG(pixelMap.GetWidth() != width_ || pixelMap.GetHeight() != height_,
        ERR_IMAGE_INVALID_PARAMETER,
        "AddFrame failed, frame size %{public}d x %{public}d mismatch canvas %{public}d x %{public}d.",
        pixelMap.GetWidth(), pixelMap.GetHeight(), width_, height_);
    if (!IsDirectImportSupported(pixelMap)) {
        uint32_t budgetRet = CheckFrameMemoryBudget(pixelMap);
        CHECK_ERROR_RETURN_RET(budgetRet != SUCCESS, budgetRet);
    }
    const int32_t effectiveDuration = NormalizeFrameDuration(duration);
    CHECK_ERROR_RETURN_RET_LOG(timestampMs_ > std::numeric_limits<int32_t>::max() - effectiveDuration,
        ERR_IMAGE_TOO_LARGE, "AddFrame failed, timestamp overflow.");
    FramePixels frame;
    uint32_t ret = PrepareFramePixels(pixelMap, srcPixels, frame);
    CHECK_ERROR_RETURN_RET(ret != SUCCESS, ret);
    ret = EncodeFrame(pixelMap, frame, timestampMs_, effectiveDuration);
    CHECK_ERROR_RETURN_RET(ret != SUCCESS, ret);
    timestampMs_ += effectiveDuration;
    frameCount_++;
    return SUCCESS;
}

int32_t AnimationEncoderBase::NormalizeFrameDuration(int32_t duration) const
{
    return duration;
}

bool AnimationEncoderBase::IsDirectImportSupported(PixelMap &pixelMap) const
{
    AnimationFrameColorFormat colorFormat = AnimationFrameColorFormat::RGBA;
    bool opaque = false;
    uint32_t bytesPerPixel = 0;
    return ResolveDirectImportFormat(pixelMap, colorFormat, opaque, bytesPerPixel);
}

uint32_t AnimationEncoderBase::CheckFrameMemoryBudget(PixelMap &pixelMap)
{
    (void)pixelMap;
    return SUCCESS;
}

uint32_t AnimationEncoderBase::Finalize(int32_t fd)
{
    ImageTrace imageTrace("AnimationEncoder::Finalize");
    std::lock_guard<std::mutex> lock(mutex_);
    CHECK_ERROR_RETURN_RET_LOG(fd < 0, ERR_IMAGE_INVALID_PARAMETER, "Finalize failed, invalid fd.");
    uint32_t ret = EnsureAssembled();
    CHECK_ERROR_RETURN_RET(ret != SUCCESS, ret);
    size_t writtenBytes = 0;
    ret = WriteToFd(fd, assembledData_.get(), assembledDataSize_, writtenBytes);
    if (ret != SUCCESS && writtenBytes > 0) {
        IMAGE_LOGE("Finalize failed after writing %{public}zu bytes, encoder becomes finished.",
            writtenBytes);
        finished_ = true;
        assembledData_.reset();
        assembledDataSize_ = 0;
        return ret;
    }
    finished_ = (ret == SUCCESS);
    if (finished_) {
        assembledData_.reset();
        assembledDataSize_ = 0;
    }
    return ret;
}

uint32_t AnimationEncoderBase::Finalize(std::vector<uint8_t> &outData)
{
    ImageTrace imageTrace("AnimationEncoder::Finalize");
    std::lock_guard<std::mutex> lock(mutex_);
    uint32_t ret = EnsureAssembled();
    CHECK_ERROR_RETURN_RET(ret != SUCCESS, ret);
    CHECK_ERROR_RETURN_RET_LOG(assembledData_ == nullptr || assembledDataSize_ == 0,
        ERR_IMAGE_ENCODE_FAILED, "Assemble failed, assembled data is empty.");
    outData.assign(assembledData_.get(), assembledData_.get() + assembledDataSize_);
    assembledData_.reset();
    assembledDataSize_ = 0;
    finished_ = true;
    return SUCCESS;
}

uint32_t AnimationEncoderBase::Finalize(std::unique_ptr<uint8_t[]> &outData, size_t &outSize)
{
    ImageTrace imageTrace("AnimationEncoder::Finalize");
    std::lock_guard<std::mutex> lock(mutex_);
    uint32_t ret = EnsureAssembled();
    CHECK_ERROR_RETURN_RET(ret != SUCCESS, ret);
    CHECK_ERROR_RETURN_RET_LOG(assembledData_ == nullptr || assembledDataSize_ == 0,
        ERR_IMAGE_ENCODE_FAILED, "Assemble failed, assembled data is empty.");
    outData = std::move(assembledData_);
    outSize = assembledDataSize_;
    assembledDataSize_ = 0;
    finished_ = true;
    return SUCCESS;
}

void AnimationEncoderBase::Release()
{
    std::lock_guard<std::mutex> lock(mutex_);
    ReleaseLocked();
}

uint32_t AnimationEncoderBase::PrepareFramePixels(PixelMap &pixelMap, const uint8_t *srcPixels, FramePixels &frame)
{
    CHECK_ERROR_RETURN_RET_LOG(srcPixels == nullptr, ERR_IMAGE_INVALID_PARAMETER,
        "PrepareFramePixels failed, source pixels is null.");
    int32_t srcRowStride = 0;
    CHECK_ERROR_RETURN_RET(!GetSourceRowStride(pixelMap, srcRowStride), ERR_IMAGE_COLOR_CONVERT);
    AnimationFrameColorFormat colorFormat = AnimationFrameColorFormat::RGBA;
    bool opaque = false;
    uint32_t bytesPerPixel = 0;
    if (ResolveDirectImportFormat(pixelMap, colorFormat, opaque, bytesPerPixel)) {
        const size_t requiredStride = static_cast<size_t>(width_) * bytesPerPixel;
        CHECK_ERROR_RETURN_RET_LOG(static_cast<size_t>(srcRowStride) < requiredStride,
            ERR_IMAGE_COLOR_CONVERT,
            "PrepareFramePixels failed, invalid source row stride %{public}d.", srcRowStride);
        frame.data = srcPixels;
        frame.stride = srcRowStride;
        frame.colorFormat = colorFormat;
        frame.opaque = opaque;
        return SUCCESS;
    }
    const size_t stride = static_cast<size_t>(width_) * COMPONENT_NUM_RGBA;
    size_t bufferSize = 0;
    CHECK_ERROR_RETURN_RET_LOG(__builtin_mul_overflow(stride, static_cast<size_t>(height_), &bufferSize) ||
        bufferSize > static_cast<size_t>(std::numeric_limits<int32_t>::max()),
        ERR_IMAGE_TOO_LARGE, "PrepareFramePixels failed, frame buffer size overflow.");
    if (rgbaBufferSize_ != bufferSize || rgbaBuffer_ == nullptr) {
        rgbaBuffer_.reset();
        rgbaBufferSize_ = 0;
        rgbaBuffer_.reset(new (std::nothrow) uint8_t[bufferSize]);
        CHECK_ERROR_RETURN_RET_LOG(rgbaBuffer_ == nullptr, ERR_IMAGE_MALLOC_ABNORMAL,
            "PrepareFramePixels failed, allocate frame buffer failed.");
        rgbaBufferSize_ = bufferSize;
    }
    RgbaConvertParams params = {
        .pixelMap = &pixelMap,
        .srcPixels = srcPixels,
        .srcRowStride = srcRowStride,
        .dst = rgbaBuffer_.get(),
        .dstStride = static_cast<uint32_t>(stride),
        .width = width_,
        .height = height_,
    };
    CHECK_ERROR_RETURN_RET_LOG(!ConvertToRgba(params), ERR_IMAGE_COLOR_CONVERT,
        "PrepareFramePixels failed, convert pixel map to rgba.");
    frame.data = rgbaBuffer_.get();
    frame.stride = static_cast<int32_t>(stride);
    frame.colorFormat = AnimationFrameColorFormat::RGBA;
    frame.opaque = false;
    return SUCCESS;
}

uint32_t AnimationEncoderBase::WriteToFd(int32_t fd, const uint8_t *data, size_t dataSize,
    size_t &writtenBytes) const
{
    writtenBytes = 0;
    if (data == nullptr || dataSize == 0) {
        IMAGE_LOGE("WriteToFd failed, invalid data.");
        return ERR_IMAGE_ENCODE_FAILED;
    }
    while (writtenBytes < dataSize) {
        ssize_t written = write(fd, data + writtenBytes, dataSize - writtenBytes);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            IMAGE_LOGE("WriteToFd failed, errno %{public}d.", errno);
            return IMAGE_RESULT_SAVE_DATA_TO_FILE_FAILED;
        }
        if (written == 0) {
            IMAGE_LOGE("WriteToFd failed, write zero bytes.");
            return IMAGE_RESULT_SAVE_DATA_TO_FILE_FAILED;
        }
        writtenBytes += static_cast<size_t>(written);
    }
    IMAGE_LOGD("WriteToFd success, size %{public}zu.", dataSize);
    return SUCCESS;
}

uint32_t AnimationEncoderBase::EnsureAssembled()
{
    CHECK_ERROR_RETURN_RET_LOG(released_ || finished_, ERR_MEDIA_INVALID_OPERATION,
        "Assemble failed, encoder is released or finalized.");
    CHECK_ERROR_RETURN_RET_LOG(assembleFailed_, ERR_IMAGE_ENCODE_FAILED,
        "Assemble failed, previous assemble has failed.");
    CHECK_ERROR_RETURN_RET_LOG(!initialized_ || frameCount_ == 0, ERR_MEDIA_INVALID_OPERATION,
        "Assemble failed, no frame has been added.");
    if (assembled_) {
        return SUCCESS;
    }
    std::unique_ptr<uint8_t[]> data = nullptr;
    size_t size = 0;
    uint32_t buildRet = BuildAssembledData(data, size);
    if (buildRet != SUCCESS || data == nullptr || size == 0) {
        assembleFailed_ = true;
        if (buildRet == SUCCESS) {
            IMAGE_LOGE("Assemble failed, assembled data is empty.");
            return ERR_IMAGE_ENCODE_FAILED;
        }
        IMAGE_LOGE("Assemble failed, build animation data failed, ret %{public}u.", buildRet);
        return buildRet;
    }
    if (size > static_cast<size_t>(PIXEL_MAP_MAX_RAM_SIZE)) {
        assembleFailed_ = true;
        IMAGE_LOGE("Assemble failed, assembled data size %{public}zu exceeds limit.", size);
        return ERR_IMAGE_TOO_LARGE;
    }
    assembledData_ = std::move(data);
    assembledDataSize_ = size;
    assembled_ = true;
    return SUCCESS;
}

void AnimationEncoderBase::ReleaseLocked()
{
    ResetFormatState();
    rgbaBuffer_.reset();
    rgbaBufferSize_ = 0;
    assembledData_.reset();
    assembledDataSize_ = 0;
    width_ = 0;
    height_ = 0;
    timestampMs_ = 0;
    frameCount_ = 0;
    initialized_ = false;
    finished_ = false;
    assembleFailed_ = false;
    assembled_ = false;
    released_ = true;
}

uint32_t AnimationEncoder::Create(const AnimationEncoderOptions &options,
                                  std::unique_ptr<AnimationEncoder> &encoder)
{
    encoder.reset();
    const AnimationFormatDescriptor *descriptor = FindAnimationFormatDescriptor(options.format);
    if (descriptor == nullptr) {
        IMAGE_LOGE("Create animation encoder failed, unsupported format %{public}u.",
            static_cast<uint32_t>(options.format));
        return ERR_IMAGE_MISMATCHED_FORMAT;
    }
    uint32_t ret = descriptor->validateOptions(options);
    if (ret == SUCCESS) {
        ret = ValidateCommonOptions(options);
    }
    if (ret != SUCCESS) {
        IMAGE_LOGE("Create animation encoder failed, invalid options, ret %{public}u.", ret);
        return ret;
    }
    ret = descriptor->createEncoder(options, encoder);
    if (ret != SUCCESS) {
        encoder.reset();
        IMAGE_LOGE("Create animation encoder failed, ret %{public}u.", ret);
    }
    return ret;
}

} // namespace Media
} // namespace OHOS
