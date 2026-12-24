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

#ifndef INTERFACES_INNERKITS_INCLUDE_IMAGE_ANIMATION_ENCODER_H
#define INTERFACES_INNERKITS_INCLUDE_IMAGE_ANIMATION_ENCODER_H

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "nocopyable.h"
#include "pixel_map.h"

namespace OHOS {
namespace Media {

/**
 * Output format of the animation encoder. Only WebP is supported currently.
 */
enum class AnimationFormat : uint32_t {
    WEBP = 0,
};

/**
 * Upper limit of frames that can be appended to one animation encoder.
 */
constexpr uint32_t MAX_ANIMATION_FRAME_COUNT = 65535;

/**
 * Upper limit of the encoding quality and alpha quality.
 */
constexpr uint32_t MAX_ANIMATION_ENCODE_QUALITY = 100;

/**
 * Upper limit of the animation loop count.
 */
constexpr uint16_t MAX_ANIMATION_LOOP_COUNT = 65535;

/**
 * Parse an animation MIME type (for example "image/webp") into AnimationFormat.
 */
bool ParseAnimationEncoderFormat(const std::string &mimeType, AnimationFormat &format);

/**
 * Get the MIME type of an animation format, returns nullptr if the format is unsupported.
 */
const char *GetAnimationEncoderMimeType(AnimationFormat format);

/**
 * Options used to create an AnimationEncoder.
 */
struct AnimationEncoderOptions {
    /**
     * Output format. In the JS and ArkTS APIs, this parameter is mandatory and is a string; only "image/webp" is
     * supported currently. In native APIs, only AnimationFormat::WEBP is supported currently. Use
     * ParseAnimationEncoderFormat() / GetAnimationEncoderMimeType() to convert between MIME type and format.
     */
    AnimationFormat format = AnimationFormat::WEBP;
    /**
     * Number of times the animation should loop, 0 means infinite loop. Range: [0, 65535].
     */
    uint16_t loopCount = 0;
    /**
     * Encoding quality for lossy encoding, 0-100. Currently applies to WebP. The default value is 75.
     * Lossless encoding is not supported currently and will be added by future encoding options.
     */
    uint32_t quality = 75;
    /**
     * Whether to compress the alpha channel. Only effective for frames with an alpha channel (RGBA/BGRA)
     * in lossy encoding. Currently applies to WebP.
     */
    bool alphaCompression = true;
    /**
     * Quality of the alpha channel, 0-100. Only effective when alphaCompression is true in lossy encoding.
     * Currently applies to WebP.
     */
    uint32_t alphaQuality = 100;
    /**
     * Upper limit of frames, range: [1, MAX_ANIMATION_FRAME_COUNT].
     */
    uint32_t frameCount = 1000;
};

/**
 * Incremental animation encoder, frames are appended one by one and written out by Finalize.
 * Animation encoding is not available on Windows/macOS cross-platform builds.
 */
class AnimationEncoder {
public:
    /**
     * Create an animation encoder with the given options.
     */
    static uint32_t Create(const AnimationEncoderOptions &options,
                           std::unique_ptr<AnimationEncoder> &encoder);

    AnimationEncoder() = default;
    virtual ~AnimationEncoder() = default;

    /**
     * Append one frame to the animation. All frames must have the same size, and the first frame determines the
     * canvas size. Supported PixelMap formats include RGBA_8888, BGRA_8888, RGB_888, RGB_565, and RGBA_F16.
     * The pixel values are encoded as-is and no color space conversion (for example to sRGB) is performed.
     * @param pixelMap frame pixels, all frames must have the same size. Do not modify or release the PixelMap
     *     before the encoding operation finishes.
     * @param duration frame duration in milliseconds, must be positive. A value larger than the format's maximum
     *     frame duration is truncated to that maximum (16777214 milliseconds for WebP), and the truncated duration
     *     is used for timestamp accumulation.
     */
    virtual uint32_t AddFrame(PixelMap &pixelMap, int32_t duration) = 0;

    /**
     * Finish encoding and write the animation data into the given fd.
     * The fd is owned by the caller and is not closed by the encoder. The animation data is written from the
     * current file offset, and the encoder does not seek or truncate the output file.
     * If the write fails before any byte is written, the encoder can still be finalized again with another fd.
     * If the write fails after partial data has been written, the encoder becomes finished and cannot be retried
     * because retrying would append a full copy after the partial data; the caller should discard the output.
     */
    virtual uint32_t Finalize(int32_t fd) = 0;

    /**
     * Finish encoding and get the animation data.
     */
    virtual uint32_t Finalize(std::vector<uint8_t> &outData) = 0;

    /**
     * Finish encoding and take the newly allocated animation buffer without copying.
     * The caller owns outData and must release it with the matching deleter.
     */
    virtual uint32_t Finalize(std::unique_ptr<uint8_t[]> &outData, size_t &outSize) = 0;

    /**
     * Release native resources held by the encoder. The encoder becomes unusable afterwards.
     */
    virtual void Release() = 0;

private:
    DISALLOW_COPY_AND_MOVE(AnimationEncoder);
};
} // namespace Media
} // namespace OHOS

#endif // INTERFACES_INNERKITS_INCLUDE_IMAGE_ANIMATION_ENCODER_H
