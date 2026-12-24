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

#include "webp_animation_encoder.h"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <new>

#include "image_log.h"
#include "media_errors.h"
#include "webp/encode.h"
#include "webp/mux.h"

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "ImageAnimationEncoder"

namespace OHOS {
namespace Media {
namespace {
constexpr int32_t MAX_WEBP_DIMENSION = 16383;
// Use libwebp's balanced default method (4) for better compression quality/size than FASTEST.
constexpr int WEBP_CONFIG_METHOD_DEFAULT = 4;
// WebP ANMF frame duration is 24-bit; libwebp rejects a delta >= 0xFFFFFF.
constexpr int32_t MAX_WEBP_FRAME_DURATION = 0xFFFFFF - 1;
// Lossless encoding is not supported for WebP animation currently (quality 100 is still lossy).
// WebPAnimEncoder keeps 3 ARGB canvases plus one imported frame picture.
// Non-direct input also allocates one RGBA conversion buffer in the base encoder.
constexpr uint64_t WEBP_ANIMATION_BASE_MEMORY_FACTOR = 4;
constexpr uint64_t WEBP_ANIMATION_CONVERT_MEMORY_FACTOR = 1;
constexpr uint64_t WEBP_RGBA_BYTES_PER_PIXEL = 4;
constexpr uint64_t WEBP_ANIMATION_MAX_MEMORY_BYTES = static_cast<uint64_t>(PIXEL_MAP_MAX_RAM_SIZE);

uint32_t CheckWebpAnimationMemoryBudget(int32_t width, int32_t height, uint64_t memoryFactor)
{
    const uint64_t framePixels = static_cast<uint64_t>(width) * static_cast<uint64_t>(height);
    const uint64_t frameBytes = framePixels * WEBP_RGBA_BYTES_PER_PIXEL;
    if (memoryFactor == 0) {
        IMAGE_LOGE("Animation memory estimate exceeds limit, size %{public}d x %{public}d.", width, height);
        return ERR_IMAGE_TOO_LARGE;
    }
    if (frameBytes > WEBP_ANIMATION_MAX_MEMORY_BYTES / memoryFactor) {
        IMAGE_LOGE("Animation memory estimate exceeds limit, size %{public}d x %{public}d.", width, height);
        return ERR_IMAGE_TOO_LARGE;
    }
    return SUCCESS;
}

struct WebPPictureGuard {
    explicit WebPPictureGuard(WebPPicture &picture) : picture_(&picture) {}

    ~WebPPictureGuard()
    {
        WebPPictureFree(picture_);
    }

    WebPPicture *picture_;
};

struct WebPDataGuard {
    WebPDataGuard()
    {
        WebPDataInit(&data);
    }

    ~WebPDataGuard()
    {
        WebPDataClear(&data);
    }

    WebPData data;
};
} // namespace

WebpAnimationEncoder::WebpAnimationEncoder(const AnimationEncoderCommonOptions &commonOptions,
    const WebpAnimationEncoderOptions &webpOptions)
    : AnimationEncoderBase(commonOptions), webpOptions_(webpOptions) {}

WebpAnimationEncoder::~WebpAnimationEncoder()
{
    ReleaseLocked();
}

uint32_t WebpAnimationEncoder::InitializeEncoder(PixelMap &pixelMap)
{
    CHECK_ERROR_RETURN_RET_LOG(width_ > MAX_WEBP_DIMENSION || height_ > MAX_WEBP_DIMENSION,
        ERR_IMAGE_INVALID_PARAMETER,
        "CreateEncoder failed, invalid size %{public}d x %{public}d.", width_, height_);
    const uint64_t memoryFactor = IsDirectImportSupported(pixelMap) ?
        WEBP_ANIMATION_BASE_MEMORY_FACTOR :
        (WEBP_ANIMATION_BASE_MEMORY_FACTOR + WEBP_ANIMATION_CONVERT_MEMORY_FACTOR);
    uint32_t budgetRet = CheckWebpAnimationMemoryBudget(width_, height_, memoryFactor);
    CHECK_ERROR_RETURN_RET(budgetRet != SUCCESS, budgetRet);
    WebPAnimEncoderOptions animOptions;
    CHECK_ERROR_RETURN_RET_LOG(!WebPAnimEncoderOptionsInit(&animOptions), ERR_IMAGE_ENCODE_FAILED,
        "CreateEncoder failed, init animation options.");
    animOptions.anim_params.loop_count = static_cast<int>(commonOptions_.loopCount);
    animOptions.minimize_size = 0;
    animOptions.allow_mixed = 0;
    CHECK_ERROR_RETURN_RET_LOG(!WebPConfigInit(&config_) ||
        !WebPConfigPreset(&config_, WEBP_PRESET_DEFAULT, static_cast<float>(webpOptions_.quality)),
        ERR_IMAGE_ENCODE_FAILED, "CreateEncoder failed, init webp config.");
    // Lossless encoding is not supported for WebP animation currently; quality only controls lossy encoding.
    config_.lossless = 0;
    config_.alpha_compression = webpOptions_.alphaCompression ? 1 : 0;
    config_.alpha_quality = static_cast<int>(webpOptions_.alphaQuality);
    config_.method = WEBP_CONFIG_METHOD_DEFAULT;
    config_.exact = 1;
    CHECK_ERROR_RETURN_RET_LOG(!WebPValidateConfig(&config_), ERR_IMAGE_INVALID_PARAMETER,
        "CreateEncoder failed, validate webp config.");
    encoder_ = WebPAnimEncoderNew(width_, height_, &animOptions);
    CHECK_ERROR_RETURN_RET_LOG(encoder_ == nullptr, ERR_IMAGE_ENCODE_FAILED,
        "CreateEncoder failed, create webp animation encoder.");
    IMAGE_LOGD("CreateEncoder success, size %{public}d x %{public}d, quality %{public}u, alphaQuality %{public}u.",
        width_, height_, webpOptions_.quality, webpOptions_.alphaQuality);
    return SUCCESS;
}

uint32_t WebpAnimationEncoder::CheckFrameMemoryBudget(PixelMap &pixelMap)
{
    (void)pixelMap;
    return CheckWebpAnimationMemoryBudget(width_, height_,
        WEBP_ANIMATION_BASE_MEMORY_FACTOR + WEBP_ANIMATION_CONVERT_MEMORY_FACTOR);
}

uint32_t WebpAnimationEncoder::EncodeFrame(PixelMap &pixelMap, const FramePixels &frame, int32_t timestampMs,
    int32_t duration)
{
    (void)pixelMap;
    (void)duration;
    CHECK_ERROR_RETURN_RET_LOG(frame.data == nullptr, ERR_IMAGE_INVALID_PARAMETER,
        "EncodeFrame failed, source pixels is null.");
    WebPPicture picture;
    CHECK_ERROR_RETURN_RET_LOG(!WebPPictureInit(&picture), ERR_IMAGE_ENCODE_FAILED,
        "EncodeFrame failed, init webp picture.");
    WebPPictureGuard pictureGuard(picture);
    picture.width = width_;
    picture.height = height_;
    picture.use_argb = 1;
    bool imported = false;
    switch (frame.colorFormat) {
        case AnimationFrameColorFormat::RGBA:
            imported = frame.opaque ?
                (WebPPictureImportRGBX(&picture, frame.data, frame.stride) != 0) :
                (WebPPictureImportRGBA(&picture, frame.data, frame.stride) != 0);
            break;
        case AnimationFrameColorFormat::BGRA:
            imported = frame.opaque ?
                (WebPPictureImportBGRX(&picture, frame.data, frame.stride) != 0) :
                (WebPPictureImportBGRA(&picture, frame.data, frame.stride) != 0);
            break;
        case AnimationFrameColorFormat::RGB:
            imported = WebPPictureImportRGB(&picture, frame.data, frame.stride) != 0;
            break;
        default:
            break;
    }
    CHECK_ERROR_RETURN_RET_LOG(!imported, ERR_IMAGE_ENCODE_FAILED, "EncodeFrame failed, import pixels.");
    CHECK_ERROR_RETURN_RET_LOG(!WebPAnimEncoderAdd(encoder_, &picture, timestampMs, &config_),
        ERR_IMAGE_ENCODE_FAILED, "EncodeFrame failed, %{public}s.", WebPAnimEncoderGetError(encoder_));
    return SUCCESS;
}

int32_t WebpAnimationEncoder::NormalizeFrameDuration(int32_t duration) const
{
    if (duration > MAX_WEBP_FRAME_DURATION) {
        IMAGE_LOGW("Frame duration %{public}d clamped to %{public}d for WebP 24-bit limit.",
            duration, MAX_WEBP_FRAME_DURATION);
        return MAX_WEBP_FRAME_DURATION;
    }
    return duration;
}

uint32_t WebpAnimationEncoder::BuildAssembledData(std::unique_ptr<uint8_t[]> &data, size_t &size)
{
    // Flush the pending frame using the base encoder timestamp, which already tracks clamped durations.
    CHECK_ERROR_RETURN_RET_LOG(!WebPAnimEncoderAdd(encoder_, nullptr, timestampMs_, nullptr),
        ERR_IMAGE_ENCODE_FAILED, "Assemble failed, %{public}s.", WebPAnimEncoderGetError(encoder_));
    WebPDataGuard webpDataGuard;
    CHECK_ERROR_RETURN_RET_LOG(!WebPAnimEncoderAssemble(encoder_, &webpDataGuard.data),
        ERR_IMAGE_ENCODE_FAILED, "Assemble failed, %{public}s.", WebPAnimEncoderGetError(encoder_));
    const WebPData &webpData = webpDataGuard.data;
    bool hasData = (webpData.bytes != nullptr && webpData.size != 0);
    if (!hasData) {
        IMAGE_LOGE("Assemble failed, empty webp data.");
        return ERR_IMAGE_ENCODE_FAILED;
    }
    data.reset(new (std::nothrow) uint8_t[webpData.size]);
    if (data == nullptr) {
        IMAGE_LOGE("Assemble failed, allocate output buffer failed.");
        return ERR_IMAGE_MALLOC_ABNORMAL;
    }
    std::copy_n(webpData.bytes, webpData.size, data.get());
    size = webpData.size;
    return SUCCESS;
}

void WebpAnimationEncoder::ResetFormatState()
{
    if (encoder_ != nullptr) {
        WebPAnimEncoderDelete(encoder_);
        encoder_ = nullptr;
    }
}

uint32_t ValidateWebpAnimationEncoderOptions(const AnimationEncoderOptions &options)
{
    CHECK_ERROR_RETURN_RET(options.quality > MAX_ANIMATION_ENCODE_QUALITY ||
        options.alphaQuality > MAX_ANIMATION_ENCODE_QUALITY, ERR_IMAGE_INVALID_PARAMETER);
    return SUCCESS;
}

uint32_t CreateWebpAnimationEncoder(const AnimationEncoderOptions &options,
    std::unique_ptr<AnimationEncoder> &encoder)
{
    AnimationEncoderCommonOptions commonOptions;
    commonOptions.loopCount = options.loopCount;
    commonOptions.frameCount = options.frameCount;
    WebpAnimationEncoderOptions webpOptions;
    webpOptions.quality = options.quality;
    webpOptions.alphaCompression = options.alphaCompression;
    webpOptions.alphaQuality = options.alphaQuality;
    encoder.reset(new (std::nothrow) WebpAnimationEncoder(commonOptions, webpOptions));
    CHECK_ERROR_RETURN_RET(encoder == nullptr, ERR_IMAGE_MALLOC_ABNORMAL);
    return SUCCESS;
}
} // namespace Media
} // namespace OHOS
