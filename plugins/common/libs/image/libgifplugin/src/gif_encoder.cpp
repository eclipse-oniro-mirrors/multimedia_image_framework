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
#include "gif_encoder.h"
#include "image_log.h"
#include "image_trace.h"
#include "media_errors.h"
#include <algorithm>
#include <climits>
#include <cstring>
#include <utility>

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_PLUGIN
#undef LOG_TAG
#define LOG_TAG "GifEncoder"

namespace OHOS {
namespace ImagePlugin {
using namespace Media;
namespace {
constexpr uint32_t DEFAULT_DELAY_TIME = 100;
constexpr uint32_t DEFAULT_DISPOSAL_TYPE = 1;
constexpr size_t MAX_EXTENSION_BYTES = 1024 * 1024;
constexpr int COLOR_MAP_SIZE = 256;
constexpr uint8_t UTF8_CONTINUATION_BITS = 6;
constexpr size_t APPLICATION_EXTENSION_OVERHEAD = 14;
constexpr size_t APPLICATION_NAME_SIZE = 8;
constexpr uint32_t MAX_QUALITY = 100;
constexpr size_t LZW_FRAME_OVERHEAD = 4096;
constexpr size_t LZW_BYTES_PER_PIXEL_BOUND = 2;
constexpr uint32_t PALETTE_HASH_MIX_SHIFT = 16;
constexpr uint32_t PALETTE_HASH_INDEX_SHIFT = 23;

static uint32_t PaletteHash(uint32_t rgb)
{
    return ((rgb ^ (rgb >> PALETTE_HASH_MIX_SHIFT)) * 0x9E3779B1U) >> PALETTE_HASH_INDEX_SHIFT;
}

static uint32_t PaletteRgb(const ColorType &color)
{
    return (static_cast<uint32_t>(color.red) << GIF_RED_SHIFT) |
        (static_cast<uint32_t>(color.green) << GIF_GREEN_SHIFT) | color.blue;
}

static bool IsUtf8Packet(const std::string &packet)
{
    for (size_t i = 0; i < packet.size();) {
        uint32_t value = static_cast<uint8_t>(packet[i++]);
        CHECK_ERROR_RETURN_RET(value == 0, false);
        if (value < 0x80) {
            continue;
        }
        uint32_t length = value >= 0xC2 && value <= 0xDF ? 1 :
            (value >= 0xE0 && value <= 0xEF ? 2 : (value >= 0xF0 && value <= 0xF4 ? 3 : 0));
        CHECK_ERROR_RETURN_RET(length == 0 || length > packet.size() - i, false);
        uint32_t minimum = length == 1 ? 0x80 : (length == 2 ? 0x800 : 0x10000);
        value &= (1U << (UTF8_CONTINUATION_BITS - length)) - 1;
        for (uint32_t j = 0; j < length; j++) {
            uint8_t next = static_cast<uint8_t>(packet[i++]);
            CHECK_ERROR_RETURN_RET((next & 0xC0) != 0x80, false);
            value = (value << UTF8_CONTINUATION_BITS) | (next & 0x3F);
        }
        CHECK_ERROR_RETURN_RET(value < minimum || value > 0x10FFFF || (value >= 0xD800 && value <= 0xDFFF), false);
    }
    return true;
}

} // namespace

// Strategies receive only the file writer and immutable header data, never the coordinator.
class GifEncoder::FrameOutput {
public:
    virtual ~FrameOutput() = default;
    virtual uint32_t Begin(GifContainerWriter &, const GifFileInfo &) { return SUCCESS; }
    virtual uint32_t Submit(GifContainerWriter &writer, const GifFileInfo &info, EncodedFrame &&frame) = 0;
    virtual uint32_t Finish(GifContainerWriter &writer, const GifFileInfo &info) = 0;
};

class GifEncoder::BufferedFrameOutput final : public FrameOutput {
public:
    explicit BufferedFrameOutput(size_t limit) : limit_(limit == 0 ? SIZE_MAX : limit) {}
    ~BufferedFrameOutput() override
    {
        // Detach before destroying each node: long animations must not recurse during cleanup.
        while (head_ != nullptr) {
            PopFrame();
        }
    }

    uint32_t Submit(GifContainerWriter &, const GifFileInfo &, EncodedFrame &&frame) override
    {
        size_t charge = sizeof(FrameNode);
        CHECK_ERROR_RETURN_RET(frame.paletteSize > (SIZE_MAX - charge) / sizeof(ColorType), ERR_IMAGE_ENCODE_FAILED);
        charge += frame.paletteSize * sizeof(ColorType);
        CHECK_ERROR_RETURN_RET(frame.data.capacity() > SIZE_MAX - charge, ERR_IMAGE_ENCODE_FAILED);
        charge += frame.data.capacity();
        CHECK_ERROR_RETURN_RET(charge > limit_ || bufferedBytes_ > limit_ - charge, ERR_IMAGE_ENCODE_FAILED);
        auto *storage = new (std::nothrow) FrameNode();
        std::unique_ptr<FrameNode> node(storage);
        CHECK_ERROR_RETURN_RET(node == nullptr, ERR_IMAGE_ENCODE_FAILED);
        node->frame = std::move(frame);
        node->charge = charge;
        FrameNode *last = node.get();
        if (tail_ == nullptr) {
            head_ = std::move(node);
        } else {
            tail_->next = std::move(node);
        }
        tail_ = last;
        bufferedBytes_ += charge;
        return SUCCESS;
    }

    uint32_t Finish(GifContainerWriter &writer, const GifFileInfo &info) override
    {
        uint32_t result = writer.Begin(info);
        CHECK_ERROR_RETURN_RET(result != SUCCESS, result);
        while (head_ != nullptr) {
            result = writer.WriteFrame(head_->frame);
            CHECK_ERROR_RETURN_RET(result != SUCCESS, result);
            PopFrame();
        }
        return SUCCESS;
    }

private:
    struct FrameNode {
        EncodedFrame frame;
        size_t charge = 0;
        std::unique_ptr<FrameNode> next;
    };
    void PopFrame()
    {
        bufferedBytes_ -= head_->charge;
        auto removed = std::move(head_);
        head_ = std::move(removed->next);
        if (head_ == nullptr) {
            tail_ = nullptr;
        }
    }
    size_t limit_;
    size_t bufferedBytes_ = 0;
    std::unique_ptr<FrameNode> head_;
    FrameNode *tail_ = nullptr; // Observes the last node owned by head_.
};

class GifEncoder::StreamingFrameOutput final : public FrameOutput {
public:
    uint32_t Begin(GifContainerWriter &writer, const GifFileInfo &info) override { return writer.Begin(info); }
    uint32_t Submit(GifContainerWriter &writer, const GifFileInfo &info, EncodedFrame &&frame) override
    {
        uint32_t result = writer.Begin(info);
        CHECK_ERROR_RETURN_RET(result != SUCCESS, result);
        return writer.WriteFrame(frame);
    }
    uint32_t Finish(GifContainerWriter &writer, const GifFileInfo &info) override { return writer.Begin(info); }
};

std::unique_ptr<GifEncoder::FrameOutput> GifEncoder::CreateFrameOutput(const GifSessionOptions &options)
{
    FrameOutput *output = options.streaming ? static_cast<FrameOutput *>(new (std::nothrow) StreamingFrameOutput()) :
        static_cast<FrameOutput *>(new (std::nothrow) BufferedFrameOutput(options.maxBufferedBytes));
    return std::unique_ptr<FrameOutput>(output);
}

GifEncoder::GifEncoder()
{
    globalColorKeys_.fill(UINT32_MAX);
}
GifEncoder::~GifEncoder() = default;

bool GifEncoder::IsOptionsValid(const GifEncodeOptions &options) const
{
    bool invalid = (options.canvasWidth == 0) != (options.canvasHeight == 0) ||
        (options.streaming && options.canvasWidth == 0) ||
        (options.dither != GifDitherMode::NONE && options.dither != GifDitherMode::ORDERED) ||
        options.comment.size() > MAX_EXTENSION_BYTES || options.xmp.size() > MAX_EXTENSION_BYTES ||
        options.applicationExtensions.size() > MAX_EXTENSION_BYTES / APPLICATION_EXTENSION_OVERHEAD;
    CHECK_ERROR_RETURN_RET(invalid, false);
    size_t bytes = options.comment.size();
    CHECK_ERROR_RETURN_RET(options.xmp.size() > MAX_EXTENSION_BYTES - bytes, false);
    bytes += options.xmp.size();
    for (const auto &extension : options.applicationExtensions) {
        CHECK_ERROR_RETURN_RET(extension.data.size() > MAX_EXTENSION_BYTES - bytes, false);
        bytes += extension.data.size();
        CHECK_ERROR_RETURN_RET(MAX_EXTENSION_BYTES - bytes < APPLICATION_EXTENSION_OVERHEAD, false);
        bytes += APPLICATION_EXTENSION_OVERHEAD;
        for (size_t i = 0; i < APPLICATION_NAME_SIZE; i++) {
            CHECK_ERROR_RETURN_RET(extension.identifier[i] < 0x20 || extension.identifier[i] > 0x7E, false);
        }
        bool reserved = memcmp(extension.identifier.data(), "NETSCAPE2.0", 11) == 0 ||
            memcmp(extension.identifier.data(), "ANIMEXTS1.0", 11) == 0 ||
            memcmp(extension.identifier.data(), "XMP DataXMP", 11) == 0;
        CHECK_ERROR_RETURN_RET(reserved, false);
    }
    return IsUtf8Packet(options.xmp);
}

uint32_t GifEncoder::SetGifOptions(const GifEncodeOptions &options)
{
    CHECK_ERROR_RETURN_RET(state_ == EncodeState::STARTED || !IsOptionsValid(options), ERR_IMAGE_ENCODE_FAILED);
    GifSessionOptions updated;
    CHECK_ERROR_RETURN_RET(!updated.Assign(options), ERR_IMAGE_ENCODE_FAILED);
    gifOpts_ = std::move(updated);
    return SUCCESS;
}

uint32_t GifEncoder::StartEncode(OutputDataStream &outputStream, PlEncodeOptions &option)
{
    CHECK_ERROR_RETURN_RET(option.quality > MAX_QUALITY, ERR_IMAGE_ENCODE_FAILED);
    GifFrameOptions updated;
    CHECK_ERROR_RETURN_RET(!updated.Assign(option), ERR_IMAGE_ENCODE_FAILED);
    auto output = CreateFrameOutput(gifOpts_);
    CHECK_ERROR_RETURN_RET(output == nullptr, ERR_IMAGE_ENCODE_FAILED);
    encodeOpts_ = std::move(updated);
    frameOutput_ = std::move(output);
    writer_.Reset(&outputStream);
    state_ = EncodeState::STARTED;
    frameCount_ = 0;
    pendingFrame_ = {};
    hasPendingFrame_ = false;
    canvasWidth_ = gifOpts_.canvasWidth;
    canvasHeight_ = gifOpts_.canvasHeight;
    globalColorCount_ = 0;
    globalPalette_.fill({0, 0, 0});
    globalColorKeys_.fill(UINT32_MAX);
    previousComparable_ = false;
    previousWidth_ = previousHeight_ = 0;
    // Keep the historical behavior: quality does not affect the GIF palette budget (always 256),
    // matching the pre-refactor encoder which ignored the option entirely.
    return SUCCESS;
}

GifFileInfo GifEncoder::GetFileInfo() const
{
    return {canvasWidth_, canvasHeight_, encodeOpts_.loop, globalPalette_.data(), globalColorCount_,
        globalColorBits_, globalBackgroundIndex_, &gifOpts_};
}

uint32_t GifEncoder::Fail(uint32_t error)
{
    state_ = EncodeState::FAILED;
    ReleaseSessionBuffers();
    return error;
}

uint32_t GifEncoder::AddImage(Media::PixelMap &pixelMap)
{
    bool invalid = state_ != EncodeState::STARTED || frameCount_ >= INT32_MAX || !IsImageValid(pixelMap);
    CHECK_ERROR_RETURN_RET_LOG(invalid, ERR_IMAGE_ENCODE_FAILED, "Invalid GIF input or encoder state.");
    uint16_t width = static_cast<uint16_t>(pixelMap.GetWidth());
    uint16_t height = static_cast<uint16_t>(pixelMap.GetHeight());
    if (gifOpts_.canvasWidth != 0) {
        CHECK_ERROR_RETURN_RET(width > canvasWidth_ || height > canvasHeight_, ERR_IMAGE_ENCODE_FAILED);
    } else {
        canvasWidth_ = std::max(canvasWidth_, width);
        canvasHeight_ = std::max(canvasHeight_, height);
    }
    uint32_t result = EncodeFrame(pixelMap, static_cast<int>(frameCount_));
    if (result != SUCCESS) {
        return Fail(result);
    }
    frameCount_++;
    return SUCCESS;
}

bool GifEncoder::IsImageValid(Media::PixelMap &pixelMap)
{
    int32_t width = pixelMap.GetWidth();
    int32_t height = pixelMap.GetHeight();
    bool invalid = pixelMap.GetPixels() == nullptr || width <= 0 || height <= 0 ||
        width > UINT16_MAX || height > UINT16_MAX || static_cast<uint64_t>(width) * height > INT32_MAX;
    CHECK_ERROR_RETURN_RET(invalid, false);
    uint32_t color = 0;
    return pixelMap.GetARGB32Color(0, 0, color);
}

uint32_t GifEncoder::AddPicture(Media::Picture &picture)
{
    ImageTrace imageTrace("GifEncoder::AddPicture");
    return ERR_IMAGE_ENCODE_FAILED;
}

uint32_t GifEncoder::FinalizeEncode()
{
    if (frameCount_ == 0) {
        if (state_ == EncodeState::FAILED) {
            ReleaseSessionBuffers();
        }
        return COMMON_ERR_INVALID_PARAMETER;
    }
    if (state_ != EncodeState::STARTED) {
        ReleaseSessionBuffers();
        return ERR_IMAGE_ENCODE_FAILED;
    }
    uint32_t result = FlushPendingFrame();
    if (result == SUCCESS) {
        result = frameOutput_->Finish(writer_, GetFileInfo());
    }
    if (result == SUCCESS) {
        result = writer_.End();
    }
    if (result != SUCCESS) {
        return Fail(result);
    }
    state_ = EncodeState::FINISHED;
    ReleaseSessionBuffers();
    return SUCCESS;
}

void GifEncoder::ReleaseSessionBuffers()
{
    frameOutput_.reset();
    pendingFrame_ = {};
    hasPendingFrame_ = false;
    writer_.Reset();
    encodeOpts_ = {};
    previousComparable_ = false;
    previousFrame_.reset();
    framePixels_.reset();
    indexBuffer_.reset();
    quantizer_.ReleaseWorkspace();
    previousCapacity_ = pixelCapacity_ = indexCapacity_ = 0;
}

uint8_t GifEncoder::GetDisposalType(int index) const
{
    return (index >= 0 && static_cast<size_t>(index) < encodeOpts_.disposalTypes.size() ?
        encodeOpts_.disposalTypes[index] : DEFAULT_DISPOSAL_TYPE) & 0x07;
}

uint16_t GifEncoder::GetDelayTime(int index) const
{
    return index >= 0 && static_cast<size_t>(index) < encodeOpts_.delayTimes.size() ?
        encodeOpts_.delayTimes[index] : DEFAULT_DELAY_TIME;
}

uint32_t GifEncoder::FlushPendingFrame()
{
    CHECK_ERROR_RETURN_RET(!hasPendingFrame_, SUCCESS);
    uint32_t result = frameOutput_->Submit(writer_, GetFileInfo(), std::move(pendingFrame_));
    CHECK_ERROR_RETURN_RET(result != SUCCESS, result);
    pendingFrame_ = {};
    hasPendingFrame_ = false;
    return SUCCESS;
}

uint32_t GifEncoder::SubmitFrame(EncodedFrame &&frame, bool identical)
{
    // Keep zero/one-centisecond delays separate to preserve decoder minimum-delay handling.
    // Merge only keep-disposal opaque frames; on delay overflow retain both frames.
    bool merge = gifOpts_.mergeIdenticalFrames && identical && hasPendingFrame_ &&
        !frame.hasTransparency && !pendingFrame_.hasTransparency && frame.disposal == DEFAULT_DISPOSAL_TYPE &&
        pendingFrame_.disposal == DEFAULT_DISPOSAL_TYPE && frame.delay >= 2 && pendingFrame_.delay >= 2 &&
        static_cast<uint32_t>(frame.delay) + pendingFrame_.delay <= UINT16_MAX;
    if (merge) {
        pendingFrame_.delay = static_cast<uint16_t>(pendingFrame_.delay + frame.delay);
        return SUCCESS;
    }
    uint32_t result = FlushPendingFrame();
    CHECK_ERROR_RETURN_RET(result != SUCCESS, result);
    result = frameOutput_->Begin(writer_, GetFileInfo());
    CHECK_ERROR_RETURN_RET(result != SUCCESS, result);
    pendingFrame_ = std::move(frame);
    hasPendingFrame_ = true;
    return gifOpts_.mergeIdenticalFrames ? SUCCESS : FlushPendingFrame();
}

bool GifEncoder::UpdateFrameRect(uint16_t width, uint16_t height, uint8_t disposal,
    const GifFramePalette &palette, FrameRect &rect)
{
    const ColorType *colorMap = palette.colors.data();
    bool compare = previousComparable_ && previousWidth_ == width && previousHeight_ == height &&
        !palette.hasTransparency && disposal == DEFAULT_DISPOSAL_TYPE;
    previousComparable_ = !palette.hasTransparency && disposal == DEFAULT_DISPOSAL_TYPE;
    CHECK_ERROR_RETURN_RET(!previousComparable_, false);
    uint16_t left = width;
    uint16_t top = height;
    uint16_t right = 0;
    uint16_t bottom = 0;
    for (uint16_t y = 0; y < height; y++) {
        for (uint16_t x = 0; x < width; x++) {
            size_t position = static_cast<size_t>(y) * width + x;
            uint32_t rgb = PaletteRgb(colorMap[indexBuffer_[position]]);
            if (compare && previousFrame_[position] != rgb) {
                left = std::min(left, x);
                top = std::min(top, y);
                right = std::max(right, x);
                bottom = std::max(bottom, y);
            }
            framePixels_[position] = rgb;
        }
    }
    if (compare) {
        rect = left == width ? FrameRect {0, 0, 1, 1} :
            FrameRect {left, top, static_cast<uint16_t>(right - left + 1), static_cast<uint16_t>(bottom - top + 1)};
    }
    previousWidth_ = width;
    previousHeight_ = height;
    previousFrame_.swap(framePixels_);
    std::swap(previousCapacity_, pixelCapacity_);
    return compare && left == width;
}

bool GifEncoder::AllocateWorkspace(size_t pixelCount)
{
    CHECK_ERROR_RETURN_RET(pixelCount > SIZE_MAX / sizeof(uint32_t), false);
    if (pixelCapacity_ < pixelCount) {
        framePixels_.reset(new (std::nothrow) uint32_t[pixelCount]);
        pixelCapacity_ = framePixels_ == nullptr ? 0 : pixelCount;
    }
    if (indexCapacity_ < pixelCount) {
        indexBuffer_.reset(new (std::nothrow) uint8_t[pixelCount]);
        indexCapacity_ = indexBuffer_ == nullptr ? 0 : pixelCount;
    }
    return framePixels_ != nullptr && indexBuffer_ != nullptr;
}

bool GifEncoder::ReadPixels(Media::PixelMap &pixelMap)
{
    int32_t width = pixelMap.GetWidth();
    int32_t height = pixelMap.GetHeight();
    CHECK_ERROR_RETURN_RET(!AllocateWorkspace(static_cast<size_t>(width) * height), false);
    PixelFormat format = pixelMap.GetPixelFormat();
    int32_t stride = pixelMap.GetRowStride();
    // Direct fast path only for packed layout (stride == width * 4). Padded strides such as
    // DMA-backed hardware-decoded pixelmaps may exceed pixelsSize_ (recorded as w*h*4) while the
    // real buffer still covers stride * height, so reject them here and fall through to
    // GetARGB32Color which reads via the framework's rowStride semantics instead.
    bool direct = (format == PixelFormat::RGBA_8888 || format == PixelFormat::BGRA_8888) &&
        stride == static_cast<int64_t>(width) * GIF_RGBA_BYTES;
    if (direct) {
        uint64_t required = static_cast<uint64_t>(stride) * static_cast<uint64_t>(height);
        CHECK_ERROR_RETURN_RET(required > pixelMap.GetCapacity(), false);
    }
    const uint8_t *source = pixelMap.GetPixels();
    for (int32_t y = 0; y < height; y++) {
        for (int32_t x = 0; x < width; x++) {
            uint32_t &color = framePixels_[static_cast<size_t>(y) * width + x];
            if (direct) {
                const uint8_t *pixel = source + static_cast<size_t>(y) * stride + x * GIF_RGBA_BYTES;
                uint32_t red = pixel[format == PixelFormat::RGBA_8888 ? 0 : GIF_BLUE_OFFSET];
                uint32_t blue = pixel[format == PixelFormat::RGBA_8888 ? GIF_BLUE_OFFSET : 0];
                color = (static_cast<uint32_t>(pixel[GIF_ALPHA_OFFSET]) << GIF_ALPHA_SHIFT) | (red << GIF_RED_SHIFT) |
                    (static_cast<uint32_t>(pixel[1]) << GIF_GREEN_SHIFT) | blue;
            } else {
                CHECK_ERROR_RETURN_RET(!pixelMap.GetARGB32Color(x, y, color), false);
            }
        }
    }
    return true;
}

uint32_t GifEncoder::EncodeFrame(Media::PixelMap &pixelMap, int index)
{
    CHECK_ERROR_RETURN_RET(!ReadPixels(pixelMap), ERR_IMAGE_ENCODE_FAILED);
    uint16_t width = static_cast<uint16_t>(pixelMap.GetWidth());
    uint16_t height = static_cast<uint16_t>(pixelMap.GetHeight());
    GifFramePalette palette;
    uint32_t result = quantizer_.Quantize(framePixels_.get(), indexBuffer_.get(), width, height,
        colorLimit_, gifOpts_.dither, palette);
    CHECK_ERROR_RETURN_RET(result != SUCCESS, result);
    bool global = SelectGlobalPalette(palette, static_cast<size_t>(width) * height);
    EncodedFrame frame;
    frame.rect = {0, 0, width, height};
    frame.disposal = GetDisposalType(index);
    bool identical = UpdateFrameRect(width, height, frame.disposal, palette, frame.rect);
    frame.delay = GetDelayTime(index);
    frame.colorBits = palette.colorBits;
    frame.transparentIndex = palette.transparentIndex;
    frame.hasTransparency = palette.hasTransparency;
    frame.useGlobalPalette = global;
    frame.interlaced = gifOpts_.interlaced;
    if (!global) {
        frame.paletteSize = 1U << palette.colorBits;
        frame.palette.reset(new (std::nothrow) ColorType[frame.paletteSize]);
        CHECK_ERROR_RETURN_RET(frame.palette == nullptr, ERR_IMAGE_ENCODE_FAILED);
        std::copy_n(palette.colors.data(), frame.paletteSize, frame.palette.get());
    }
    size_t area = static_cast<size_t>(frame.rect.width) * frame.rect.height;
    CHECK_ERROR_RETURN_RET(area > (SIZE_MAX - LZW_FRAME_OVERHEAD) / LZW_BYTES_PER_PIXEL_BOUND, ERR_IMAGE_ENCODE_FAILED);
    size_t limit = area * LZW_BYTES_PER_PIXEL_BOUND + LZW_FRAME_OVERHEAD;
    if (gifOpts_.maxFrameBytes != 0) {
        limit = std::min(limit, gifOpts_.maxFrameBytes);
    }
    const uint8_t *pixels = indexBuffer_.get() + static_cast<size_t>(frame.rect.top) * width + frame.rect.left;
    result = lzwEncoder_.EncodeFrame(pixels, frame.rect.width, frame.rect.height, width,
        palette.colorBits, gifOpts_.interlaced, frame.data, limit);
    CHECK_ERROR_RETURN_RET(result != SUCCESS, result);
    return SubmitFrame(std::move(frame), identical);
}

int GifEncoder::FindGlobalColor(uint32_t rgb) const
{
    uint32_t slot = PaletteHash(rgb);
    while (globalColorKeys_[slot] != UINT32_MAX) {
        if (globalColorKeys_[slot] == rgb) {
            return globalColorIndices_[slot];
        }
        slot = (slot + 1) & (globalColorKeys_.size() - 1);
    }
    return -1;
}

bool GifEncoder::SelectGlobalPalette(GifFramePalette &result, size_t pixelCount)
{
    ColorType *palette = result.colors.data();
    CHECK_ERROR_RETURN_RET(!gifOpts_.useGlobalPalette, false);
    if (globalColorCount_ == 0) {
        std::copy_n(palette, COLOR_MAP_SIZE, globalPalette_.begin());
        globalColorCount_ = result.colorCount;
        globalColorBits_ = result.colorBits;
        globalBackgroundIndex_ = result.hasTransparency ? result.transparentIndex : 0;
        for (uint16_t i = 0; i < globalColorCount_; i++) {
            uint32_t rgb = PaletteRgb(palette[i]);
            uint32_t slot = PaletteHash(rgb);
            while (globalColorKeys_[slot] != UINT32_MAX && globalColorKeys_[slot] != rgb) {
                slot = (slot + 1) & (globalColorKeys_.size() - 1);
            }
            globalColorKeys_[slot] = rgb;
            globalColorIndices_[slot] = static_cast<uint8_t>(i);
        }
        return true;
    }
    std::array<uint8_t, COLOR_MAP_SIZE> mapping {};
    std::array<bool, COLOR_MAP_SIZE> used {};
    for (uint16_t i = 0; i < result.colorCount; i++) {
        if (result.hasTransparency && i == result.transparentIndex) {
            continue;
        }
        int index = FindGlobalColor(PaletteRgb(palette[i]));
        CHECK_ERROR_RETURN_RET(index < 0, false);
        mapping[i] = static_cast<uint8_t>(index);
        used[index] = true;
    }
    if (result.hasTransparency) {
        uint16_t index = 0;
        while (index < (1U << globalColorBits_) && used[index]) {
            index++;
        }
        CHECK_ERROR_RETURN_RET(index == (1U << globalColorBits_), false);
        mapping[result.transparentIndex] = static_cast<uint8_t>(index);
    }
    for (size_t i = 0; i < pixelCount; i++) {
        indexBuffer_[i] = mapping[indexBuffer_[i]];
    }
    result.transparentIndex = result.hasTransparency ? mapping[result.transparentIndex] : 0;
    std::copy(globalPalette_.begin(), globalPalette_.end(), palette);
    result.colorBits = globalColorBits_;
    result.colorCount = static_cast<uint16_t>(1U << result.colorBits);
    return true;
}

bool GifEncoder::Write(const uint8_t *data, size_t size)
{
    CHECK_ERROR_RETURN_RET(state_ != EncodeState::STARTED || size > UINT32_MAX ||
        (data == nullptr && size != 0), false);
    if (!writer_.Write(data, size)) {
        Fail(ERR_IMAGE_ENCODE_FAILED);
        return false;
    }
    return true;
}

} // namespace ImagePlugin
} // namespace OHOS
