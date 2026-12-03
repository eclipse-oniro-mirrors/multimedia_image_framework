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
#ifndef GIF_ENCODER_H
#define GIF_ENCODER_H

#include "abs_image_encoder.h"
#include "gif_container_writer.h"
#include "gif_lzw_encoder.h"
#include "gif_quantizer.h"
#include "plugin_class_base.h"

namespace OHOS {
namespace ImagePlugin {

// One instance represents one sequential session; callers serialize all access.
// The output stream must outlive FinalizeEncode. GIF options persist across sessions.
class GifEncoder : public AbsImageEncoder, public OHOS::MultimediaPlugin::PluginClassBase {
public:
    GifEncoder();
    ~GifEncoder() override;
    uint32_t SetGifOptions(const GifEncodeOptions &options);
    uint32_t StartEncode(OutputDataStream &outputStream, PlEncodeOptions &option) override;
    uint32_t AddImage(Media::PixelMap &pixelMap) override;
    uint32_t AddPicture(Media::Picture &picture) override;
    uint32_t FinalizeEncode() override;
    bool Write(const uint8_t *data, size_t size);

private:
    DISALLOW_COPY_AND_MOVE(GifEncoder);
    enum class EncodeState { IDLE, STARTED, FINISHED, FAILED };
    using FrameRect = GifFrameRect;
    using EncodedFrame = GifEncodedFrame;
    class FrameOutput;
    class BufferedFrameOutput;
    class StreamingFrameOutput;
    static std::unique_ptr<FrameOutput> CreateFrameOutput(const GifSessionOptions &options);
    GifFileInfo GetFileInfo() const;
    uint32_t Fail(uint32_t error);
    void ReleaseSessionBuffers();
    bool IsImageValid(Media::PixelMap &pixelMap);
    bool IsOptionsValid(const GifEncodeOptions &options) const;
    uint8_t GetDisposalType(int index) const;
    uint16_t GetDelayTime(int index) const;
    bool UpdateFrameRect(uint16_t width, uint16_t height, uint8_t disposal,
        const GifFramePalette &palette, FrameRect &rect);
    bool ReadPixels(Media::PixelMap &pixelMap);
    bool AllocateWorkspace(size_t pixelCount);
    uint32_t EncodeFrame(Media::PixelMap &pixelMap, int index);
    uint32_t SubmitFrame(EncodedFrame &&frame, bool identical);
    uint32_t FlushPendingFrame();
    int FindGlobalColor(uint32_t rgb) const;
    bool SelectGlobalPalette(GifFramePalette &palette, size_t pixelCount);

    GifFrameOptions encodeOpts_;
    GifSessionOptions gifOpts_;
    GifContainerWriter writer_;
    GifLzwEncoder lzwEncoder_;
    GifQuantizer quantizer_;
    EncodeState state_ = EncodeState::IDLE;
    uint32_t frameCount_ = 0;
    uint16_t canvasWidth_ = 0;
    uint16_t canvasHeight_ = 0;
    uint16_t colorLimit_ = 256;
    std::array<ColorType, GIF_PALETTE_SIZE> globalPalette_ {};
    std::array<uint32_t, GIF_COLOR_HASH_SIZE> globalColorKeys_ {};
    std::array<uint8_t, GIF_COLOR_HASH_SIZE> globalColorIndices_ {};
    uint16_t globalColorCount_ = 0;
    uint8_t globalColorBits_ = 1;
    uint8_t globalBackgroundIndex_ = 0;
    // The strategy is selected once per session, outside pixel and LZW hot loops.
    std::unique_ptr<FrameOutput> frameOutput_;
    EncodedFrame pendingFrame_;
    bool hasPendingFrame_ = false;
    std::unique_ptr<uint32_t[]> framePixels_;
    size_t pixelCapacity_ = 0;
    std::unique_ptr<uint8_t[]> indexBuffer_;
    size_t indexCapacity_ = 0;
    std::unique_ptr<uint32_t[]> previousFrame_;
    size_t previousCapacity_ = 0;
    uint16_t previousWidth_ = 0;
    uint16_t previousHeight_ = 0;
    bool previousComparable_ = false;
};

} // namespace ImagePlugin
} // namespace OHOS
#endif // GIF_ENCODER_H
