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

#ifndef FRAMEWORKS_INNERKITSIMPL_CODEC_INCLUDE_WEBP_ANIMATION_ENCODER_H
#define FRAMEWORKS_INNERKITSIMPL_CODEC_INCLUDE_WEBP_ANIMATION_ENCODER_H

#include <cstddef>
#include <cstdint>
#include <memory>

#include "animation_encoder_internal.h"
#include "webp/encode.h"
#include "webp/mux.h"

namespace OHOS {
namespace Media {
struct WebpAnimationEncoderOptions {
    uint32_t quality = 100;
    bool alphaCompression = true;
    uint32_t alphaQuality = 100;
};

class WebpAnimationEncoder : public AnimationEncoderBase {
public:
    WebpAnimationEncoder(const AnimationEncoderCommonOptions &commonOptions,
        const WebpAnimationEncoderOptions &webpOptions);
    ~WebpAnimationEncoder() override;

protected:
    uint32_t InitializeEncoder(PixelMap &pixelMap) override;
    uint32_t CheckFrameMemoryBudget(PixelMap &pixelMap) override;
    uint32_t EncodeFrame(PixelMap &pixelMap, const FramePixels &frame, int32_t timestampMs,
        int32_t duration) override;
    uint32_t BuildAssembledData(std::unique_ptr<uint8_t[]> &data, size_t &size) override;
    void ResetFormatState() override;
    int32_t NormalizeFrameDuration(int32_t duration) const override;

private:
    WebpAnimationEncoderOptions webpOptions_;
    WebPAnimEncoder *encoder_ = nullptr;
    WebPConfig config_ {};
};

uint32_t ValidateWebpAnimationEncoderOptions(const AnimationEncoderOptions &options);
uint32_t CreateWebpAnimationEncoder(const AnimationEncoderOptions &options,
    std::unique_ptr<AnimationEncoder> &encoder);
} // namespace Media
} // namespace OHOS

#endif // FRAMEWORKS_INNERKITSIMPL_CODEC_INCLUDE_WEBP_ANIMATION_ENCODER_H
