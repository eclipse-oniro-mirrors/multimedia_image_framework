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

#ifndef FRAMEWORKS_INNERKITSIMPL_CODEC_INCLUDE_ANIMATION_ENCODER_INTERNAL_H
#define FRAMEWORKS_INNERKITSIMPL_CODEC_INCLUDE_ANIMATION_ENCODER_INTERNAL_H

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>

#include "image_animation_encoder.h"

namespace OHOS {
namespace Media {
struct AnimationEncoderCommonOptions {
    uint16_t loopCount = 0;
    uint32_t frameCount = 1000;
};

enum class AnimationFrameColorFormat : uint8_t {
    RGBA,
    BGRA,
    RGB,
};

/**
 * Shared state machine for animation encoders. Format implementations only need to provide encoder
 * lifecycle, frame import, assemble and format specific option validation; timestamp clamping is
 * delegated through NormalizeFrameDuration() so base overflow checks match the encoded duration.
 */
class AnimationEncoderBase : public AnimationEncoder {
public:
    explicit AnimationEncoderBase(const AnimationEncoderCommonOptions &options);
    ~AnimationEncoderBase() override;

    uint32_t AddFrame(PixelMap &pixelMap, int32_t duration) override;
    uint32_t Finalize(int32_t fd) override;
    uint32_t Finalize(std::vector<uint8_t> &outData) override;
    uint32_t Finalize(std::unique_ptr<uint8_t[]> &outData, size_t &outSize) override;
    void Release() override;

protected:
    struct FramePixels {
        const uint8_t *data = nullptr;
        int32_t stride = 0;
        AnimationFrameColorFormat colorFormat = AnimationFrameColorFormat::RGBA;
        bool opaque = false;
    };

    virtual uint32_t InitializeEncoder(PixelMap &pixelMap) = 0;
    virtual uint32_t EncodeFrame(PixelMap &pixelMap, const FramePixels &frame, int32_t timestampMs,
        int32_t duration) = 0;
    virtual uint32_t BuildAssembledData(std::unique_ptr<uint8_t[]> &data, size_t &size) = 0;
    virtual void ResetFormatState() = 0;
    virtual int32_t NormalizeFrameDuration(int32_t duration) const;

    bool IsDirectImportSupported(PixelMap &pixelMap) const;
    virtual uint32_t CheckFrameMemoryBudget(PixelMap &pixelMap);
    uint32_t PrepareFramePixels(PixelMap &pixelMap, const uint8_t *srcPixels, FramePixels &frame);
    uint32_t WriteToFd(int32_t fd, const uint8_t *data, size_t dataSize, size_t &writtenBytes) const;
    uint32_t EnsureAssembled();
    void ReleaseLocked();

    AnimationEncoderCommonOptions commonOptions_;
    std::mutex mutex_;
    int32_t width_ = 0;
    int32_t height_ = 0;
    int32_t timestampMs_ = 0;
    uint32_t frameCount_ = 0;
    bool initialized_ = false;
    bool finished_ = false;
    bool released_ = false;
    bool assembled_ = false;
    bool assembleFailed_ = false;
    std::unique_ptr<uint8_t[]> rgbaBuffer_;
    size_t rgbaBufferSize_ = 0;
    std::unique_ptr<uint8_t[]> assembledData_;
    size_t assembledDataSize_ = 0;
};
} // namespace Media
} // namespace OHOS

#endif // FRAMEWORKS_INNERKITSIMPL_CODEC_INCLUDE_ANIMATION_ENCODER_INTERNAL_H
