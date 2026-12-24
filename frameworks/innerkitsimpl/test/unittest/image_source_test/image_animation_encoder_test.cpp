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

#include <fcntl.h>
#include <gtest/gtest.h>
#include <unistd.h>

#include <cstdio>
#include <limits>
#include <memory>
#include <new>
#include <string>
#include <vector>

#include "animation_encoder_internal.h"
#include "image_animation_encoder.h"
#include "image_error_convert.h"
#include "image_packer.h"
#include "image_source.h"
#include "media_errors.h"
#include "pixel_map.h"

using namespace OHOS::Media;
using namespace testing::ext;

namespace OHOS {
namespace Multimedia {
namespace {
constexpr int32_t ANIMATION_WIDTH = 64;
constexpr int32_t ANIMATION_HEIGHT = 64;
constexpr int32_t SMALL_ANIMATION_SIZE = 32;
constexpr int32_t MIN_ANIMATION_SIZE = 1;
constexpr int32_t MAX_WEBP_ANIMATION_WIDTH = 16383;
constexpr int32_t OVERSIZED_ANIMATION_WIDTH = 16384;
constexpr int32_t LARGE_ANIMATION_SIZE = 8192;
constexpr int32_t FRAME_DURATION = 50;
constexpr int32_t METADATA_FIRST_DURATION = 120;
constexpr int32_t METADATA_SECOND_DURATION = 250;
constexpr int32_t METADATA_LOOP_COUNT = 3;
constexpr uint32_t BYTES_PER_PIXEL_RGB565 = 2;
constexpr uint32_t BYTES_PER_PIXEL_RGB888 = 3;
constexpr uint32_t RGB565_HIGH_BYTE_OFFSET = 1;
constexpr uint32_t BYTE_SHIFT = 8;
constexpr uint8_t BYTE_MASK = 0xFF;
constexpr uint8_t ALPHA_GRADIENT_RED = 0x20;
constexpr uint8_t ALPHA_GRADIENT_GREEN = 0x60;
constexpr uint8_t ALPHA_GRADIENT_BLUE = 0xA0;
constexpr uint32_t COMPONENT_NUM_RGBA = 4;
constexpr size_t CHANNEL_OFFSET_RED = 0;
constexpr size_t CHANNEL_OFFSET_GREEN = 1;
constexpr size_t CHANNEL_OFFSET_BLUE = 2;
constexpr size_t CHANNEL_OFFSET_ALPHA = 3;
constexpr uint32_t DEFAULT_TEST_QUALITY = 80;
constexpr uint32_t INVALID_QUALITY = 101;
constexpr int32_t INVALID_FD = -1;
static const std::string ANIMATION_OUT_PATH = "/data/local/tmp/image/test_animation_out.webp";
static const std::string ANIMATION_ALPHA_INPUT_PATH = "/data/local/tmp/image/test.9.png";
static const std::string RIFF_TAG = "RIFF";
static const std::string WEBP_TAG = "WEBP";
constexpr uint8_t FAKE_ROW_RED_BASE = 0x10;
constexpr uint8_t FAKE_ROW_RED_STEP = 0x20;
constexpr uint8_t FAKE_ROW_GREEN = 0x20;
constexpr uint8_t FAKE_ROW_BLUE = 0x30;
constexpr uint8_t FAKE_ROW_ALPHA = 0xFF;
constexpr size_t FAKE_ASSEMBLED_DATA_SIZE = 4;

static void RemoveTestFile(const std::string &path)
{
    if (std::remove(path.c_str()) != 0) {
        GTEST_LOG_(WARNING) << "Failed to remove temporary file: " << path;
    }
}

class ScopedFileRemover {
public:
    explicit ScopedFileRemover(const std::string &path) : path_(path)
    {
        RemoveTestFile(path_);
    }

    ~ScopedFileRemover()
    {
        RemoveTestFile(path_);
    }

    ScopedFileRemover(const ScopedFileRemover &) = delete;
    ScopedFileRemover &operator=(const ScopedFileRemover &) = delete;

private:
    std::string path_;
};

class FakeAnimationPixelMap : public PixelMap {
public:
    FakeAnimationPixelMap(int32_t width, int32_t height, int32_t rowBytesOverride = -1,
        int32_t rowStrideOverride = -1, AllocatorType allocatorType = AllocatorType::SHARE_MEM_ALLOC,
        bool fillRows = false, PixelFormat pixelFormat = PixelFormat::RGBA_8888)
        : width_(width), height_(height), rowBytesOverride_(rowBytesOverride),
          rowStrideOverride_(rowStrideOverride), allocatorType_(allocatorType), pixelFormat_(pixelFormat)
    {
        if (fillRows) {
            FillRows();
        }
    }

    int32_t GetWidth() override
    {
        return width_;
    }

    int32_t GetHeight() override
    {
        return height_;
    }

    int32_t GetRowBytes() override
    {
        if (rowBytesOverride_ >= 0) {
            return rowBytesOverride_;
        }
        return width_ > 0 ? width_ * static_cast<int32_t>(COMPONENT_NUM_RGBA) : 0;
    }

    int32_t GetRowStride() override
    {
        if (rowStrideOverride_ >= 0) {
            return rowStrideOverride_;
        }
        return GetRowBytes();
    }

    PixelFormat GetPixelFormat() override
    {
        return pixelFormat_;
    }

    AlphaType GetAlphaType() override
    {
        return AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    }

    ColorSpace GetColorSpace() override
    {
        return ColorSpace::SRGB;
    }

    AllocatorType GetAllocatorType() override
    {
        return allocatorType_;
    }

    const uint8_t *GetPixels() override
    {
        return pixels_.data();
    }

private:
    void FillRows()
    {
        const int32_t rowBytes = GetRowBytes();
        const int32_t rowStride = GetRowStride();
        if (width_ <= 0 || height_ <= 0 || rowBytes <= 0 || rowStride < rowBytes) {
            return;
        }
        pixels_.assign(static_cast<size_t>(rowStride) * static_cast<size_t>(height_), 0);
        for (int32_t y = 0; y < height_; y++) {
            FillRow(y, rowStride);
        }
    }

    void FillRow(int32_t y, int32_t rowStride)
    {
        for (int32_t x = 0; x < width_; x++) {
            size_t index = static_cast<size_t>(y) * rowStride +
                static_cast<size_t>(x) * COMPONENT_NUM_RGBA;
            pixels_[index + CHANNEL_OFFSET_RED] = static_cast<uint8_t>(FAKE_ROW_RED_BASE + y * FAKE_ROW_RED_STEP);
            pixels_[index + CHANNEL_OFFSET_GREEN] = FAKE_ROW_GREEN;
            pixels_[index + CHANNEL_OFFSET_BLUE] = FAKE_ROW_BLUE;
            pixels_[index + CHANNEL_OFFSET_ALPHA] = FAKE_ROW_ALPHA;
        }
    }

    int32_t width_;
    int32_t height_;
    int32_t rowBytesOverride_;
    int32_t rowStrideOverride_;
    AllocatorType allocatorType_;
    PixelFormat pixelFormat_;
    std::vector<uint8_t> pixels_ = {0xFF, 0xFF, 0xFF, 0xFF};
};

class FakeAnimationEncoder : public AnimationEncoderBase {
public:
    enum class BuildMode {
        SUCCESS,
        RETURN_ERROR,
        EMPTY_NULL_DATA,
        EMPTY_ZERO_SIZE,
        OVERSIZE_SIZE,
    };

    enum class FrameMode {
        SUCCESS,
        INIT_ERROR,
        ENCODE_ERROR,
    };

    explicit FakeAnimationEncoder(BuildMode buildMode = BuildMode::SUCCESS,
        FrameMode frameMode = FrameMode::SUCCESS)
        : AnimationEncoderBase(AnimationEncoderCommonOptions()),
          buildMode_(buildMode), frameMode_(frameMode) {}

    void PrepareStaleNullRgbaBuffer(size_t bufferSize)
    {
        rgbaBuffer_.reset();
        rgbaBufferSize_ = bufferSize;
    }

    bool HasRgbaBuffer() const
    {
        return rgbaBuffer_ != nullptr && rgbaBufferSize_ != 0;
    }

protected:
    uint32_t InitializeEncoder(PixelMap &pixelMap) override
    {
        (void)pixelMap;
        return frameMode_ == FrameMode::INIT_ERROR ? ERR_IMAGE_ENCODE_FAILED : SUCCESS;
    }

    uint32_t EncodeFrame(PixelMap &pixelMap, const FramePixels &frame, int32_t timestampMs,
        int32_t duration) override
    {
        (void)pixelMap;
        (void)frame;
        (void)timestampMs;
        (void)duration;
        return frameMode_ == FrameMode::ENCODE_ERROR ? ERR_IMAGE_ENCODE_FAILED : SUCCESS;
    }

    uint32_t BuildAssembledData(std::unique_ptr<uint8_t[]> &data, size_t &size) override
    {
        if (buildMode_ == BuildMode::RETURN_ERROR) {
            return ERR_IMAGE_ENCODE_FAILED;
        }
        if (buildMode_ == BuildMode::EMPTY_NULL_DATA) {
            data.reset();
            size = 0;
            return SUCCESS;
        }
        if (buildMode_ == BuildMode::EMPTY_ZERO_SIZE) {
            data.reset(new (std::nothrow) uint8_t[1]);
            size = 0;
            return SUCCESS;
        }
        if (buildMode_ == BuildMode::OVERSIZE_SIZE) {
            data.reset(new (std::nothrow) uint8_t[FAKE_ASSEMBLED_DATA_SIZE]);
            if (data == nullptr) {
                return ERR_IMAGE_MALLOC_ABNORMAL;
            }
            size = static_cast<size_t>(PIXEL_MAP_MAX_RAM_SIZE) + 1;
            return SUCCESS;
        }
        data.reset(new (std::nothrow) uint8_t[FAKE_ASSEMBLED_DATA_SIZE]);
        if (data == nullptr) {
            return ERR_IMAGE_MALLOC_ABNORMAL;
        }
        size = FAKE_ASSEMBLED_DATA_SIZE;
        return SUCCESS;
    }

    void ResetFormatState() override {}

private:
    BuildMode buildMode_;
    FrameMode frameMode_;
};

void FillFourChannelPixels(int32_t width, int32_t height, int32_t rowBytes, bool isBgra,
    std::vector<uint8_t> &pixels)
{
    const size_t redOffset = isBgra ? CHANNEL_OFFSET_BLUE : CHANNEL_OFFSET_RED;
    const size_t blueOffset = isBgra ? CHANNEL_OFFSET_RED : CHANNEL_OFFSET_BLUE;
    for (int32_t y = 0; y < height; y++) {
        for (int32_t x = 0; x < width; x++) {
            size_t index = static_cast<size_t>(y) * rowBytes + static_cast<size_t>(x) * COMPONENT_NUM_RGBA;
            uint8_t red = static_cast<uint8_t>(x * COMPONENT_NUM_RGBA);
            uint8_t green = static_cast<uint8_t>(y * COMPONENT_NUM_RGBA);
            pixels[index + redOffset] = red;
            pixels[index + CHANNEL_OFFSET_GREEN] = green;
            pixels[index + blueOffset] = 0x80;
            pixels[index + CHANNEL_OFFSET_ALPHA] = 0xFF;
        }
    }
}

void FillRgb565Pixels(int32_t width, int32_t height, int32_t rowBytes, std::vector<uint8_t> &pixels)
{
    for (int32_t y = 0; y < height; y++) {
        for (int32_t x = 0; x < width; x++) {
            uint16_t r5 = static_cast<uint16_t>((x * 31) / (width > 1 ? width - 1 : 1));
            uint16_t g6 = static_cast<uint16_t>((y * 63) / (height > 1 ? height - 1 : 1));
            uint16_t value = static_cast<uint16_t>((r5 << 11) | (g6 << 5) | 0x10);
            size_t index = static_cast<size_t>(y) * rowBytes +
                static_cast<size_t>(x) * BYTES_PER_PIXEL_RGB565;
            pixels[index] = value & BYTE_MASK;
            pixels[index + RGB565_HIGH_BYTE_OFFSET] = (value >> BYTE_SHIFT) & BYTE_MASK;
        }
    }
}

void FillRgb888Pixels(int32_t width, int32_t height, int32_t rowBytes, std::vector<uint8_t> &pixels)
{
    for (int32_t y = 0; y < height; y++) {
        for (int32_t x = 0; x < width; x++) {
            size_t index = static_cast<size_t>(y) * rowBytes +
                static_cast<size_t>(x) * BYTES_PER_PIXEL_RGB888;
            pixels[index + CHANNEL_OFFSET_RED] = static_cast<uint8_t>(x * COMPONENT_NUM_RGBA);
            pixels[index + CHANNEL_OFFSET_GREEN] = static_cast<uint8_t>(y * COMPONENT_NUM_RGBA);
            pixels[index + CHANNEL_OFFSET_BLUE] = 0x80;
        }
    }
}

bool FillAnimationPixels(PixelFormat format, int32_t width, int32_t height, int32_t rowBytes,
    std::vector<uint8_t> &pixels)
{
    if (format == PixelFormat::RGBA_8888 || format == PixelFormat::BGRA_8888) {
        FillFourChannelPixels(width, height, rowBytes, format == PixelFormat::BGRA_8888, pixels);
        return true;
    }
    if (format == PixelFormat::RGB_565) {
        FillRgb565Pixels(width, height, rowBytes, pixels);
        return true;
    }
    if (format == PixelFormat::RGB_888) {
        FillRgb888Pixels(width, height, rowBytes, pixels);
        return true;
    }
    return false;
}

void VerifyAnimationMetadata(ImageSource &imageSource)
{
    MetadataValue delay0;
    EXPECT_EQ(imageSource.GetImagePropertyByType(0, "WebPDelayTime", delay0), SUCCESS);
    ASSERT_FALSE(delay0.intArrayValue.empty());
    EXPECT_EQ(delay0.intArrayValue[0], METADATA_FIRST_DURATION);
    MetadataValue delay1;
    EXPECT_EQ(imageSource.GetImagePropertyByType(1, "WebPDelayTime", delay1), SUCCESS);
    ASSERT_FALSE(delay1.intArrayValue.empty());
    EXPECT_EQ(delay1.intArrayValue[0], METADATA_SECOND_DURATION);
    MetadataValue loopCount;
    EXPECT_EQ(imageSource.GetImagePropertyByType(0, "WebPLoopCount", loopCount), SUCCESS);
    ASSERT_FALSE(loopCount.intArrayValue.empty());
    EXPECT_EQ(loopCount.intArrayValue[0], METADATA_LOOP_COUNT);
}

void VerifyDecodedFrameOrder(ImageSource &imageSource)
{
    DecodeOptions decodeOpts;
    decodeOpts.desiredPixelFormat = PixelFormat::RGBA_8888;
    uint32_t decodeError = SUCCESS;
    auto decodedFirst = imageSource.CreatePixelMapEx(0, decodeOpts, decodeError);
    ASSERT_NE(decodedFirst, nullptr);
    EXPECT_EQ(decodeError, SUCCESS);
    auto decodedSecond = imageSource.CreatePixelMapEx(1, decodeOpts, decodeError);
    ASSERT_NE(decodedSecond, nullptr);
    EXPECT_EQ(decodeError, SUCCESS);
    const uint8_t *firstPixels = decodedFirst->GetPixels();
    const uint8_t *secondPixels = decodedSecond->GetPixels();
    ASSERT_NE(firstPixels, nullptr);
    ASSERT_NE(secondPixels, nullptr);
    EXPECT_GT(firstPixels[CHANNEL_OFFSET_RED], firstPixels[CHANNEL_OFFSET_BLUE]);
    EXPECT_GT(secondPixels[CHANNEL_OFFSET_BLUE], secondPixels[CHANNEL_OFFSET_RED]);
}
} // namespace

class ImageAnimationEncoderTest : public testing::Test {
public:
    static std::unique_ptr<PixelMap> CreateAnimationPixelMap(int32_t width, int32_t height);
    static std::unique_ptr<PixelMap> CreateAnimationPixelMapWithFormat(int32_t width, int32_t height,
        PixelFormat format);
    static std::unique_ptr<PixelMap> CreateAnimationPixelMapWithColor(int32_t width, int32_t height,
        uint8_t red, uint8_t green, uint8_t blue, uint8_t alpha,
        PixelFormat format = PixelFormat::RGBA_8888,
        AlphaType alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN);
    static std::unique_ptr<PixelMap> CreateAnimationPixelMapWithAlphaGradient(int32_t width, int32_t height);
};

std::unique_ptr<PixelMap> ImageAnimationEncoderTest::CreateAnimationPixelMap(int32_t width, int32_t height)
{
    return CreateAnimationPixelMapWithFormat(width, height, PixelFormat::RGBA_8888);
}

std::unique_ptr<PixelMap> ImageAnimationEncoderTest::CreateAnimationPixelMapWithFormat(int32_t width, int32_t height,
    PixelFormat format)
{
    InitializationOptions opts;
    opts.size = {.width = width, .height = height};
    opts.pixelFormat = format;
    opts.alphaType = (format == PixelFormat::RGBA_8888 || format == PixelFormat::BGRA_8888) ?
        AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL : AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.editable = true;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    if (pixelMap == nullptr) {
        return nullptr;
    }
    int32_t rowBytes = pixelMap->GetRowBytes();
    if (rowBytes <= 0) {
        return nullptr;
    }
    std::vector<uint8_t> pixels(static_cast<size_t>(rowBytes) * height, 0);
    if (!FillAnimationPixels(format, width, height, rowBytes, pixels)) {
        return nullptr;
    }
    if (pixelMap->WritePixels(pixels.data(), static_cast<uint64_t>(pixels.size())) != SUCCESS) {
        return nullptr;
    }
    return pixelMap;
}

std::unique_ptr<PixelMap> ImageAnimationEncoderTest::CreateAnimationPixelMapWithColor(int32_t width, int32_t height,
    uint8_t red, uint8_t green, uint8_t blue, uint8_t alpha, PixelFormat format, AlphaType alphaType)
{
    InitializationOptions opts;
    opts.size = {.width = width, .height = height};
    opts.pixelFormat = format;
    if (alphaType == AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN) {
        opts.alphaType = (format == PixelFormat::RGBA_8888 || format == PixelFormat::BGRA_8888) ?
            AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL : AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    } else {
        opts.alphaType = alphaType;
    }
    opts.editable = true;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    if (pixelMap == nullptr) {
        return nullptr;
    }
    int32_t rowBytes = pixelMap->GetRowBytes();
    if (rowBytes <= 0) {
        return nullptr;
    }
    std::vector<uint8_t> pixels(static_cast<size_t>(rowBytes) * height, 0);
    const bool isBgra = (format == PixelFormat::BGRA_8888);
    const size_t redOffset = isBgra ? CHANNEL_OFFSET_BLUE : CHANNEL_OFFSET_RED;
    const size_t blueOffset = isBgra ? CHANNEL_OFFSET_RED : CHANNEL_OFFSET_BLUE;
    for (int32_t y = 0; y < height; y++) {
        for (int32_t x = 0; x < width; x++) {
            size_t index = static_cast<size_t>(y) * rowBytes + static_cast<size_t>(x) * COMPONENT_NUM_RGBA;
            pixels[index + redOffset] = red;
            pixels[index + CHANNEL_OFFSET_GREEN] = green;
            pixels[index + blueOffset] = blue;
            pixels[index + CHANNEL_OFFSET_ALPHA] = alpha;
        }
    }
    if (pixelMap->WritePixels(pixels.data(), static_cast<uint64_t>(pixels.size())) != SUCCESS) {
        return nullptr;
    }
    return pixelMap;
}

std::unique_ptr<PixelMap> ImageAnimationEncoderTest::CreateAnimationPixelMapWithAlphaGradient(int32_t width,
    int32_t height)
{
    InitializationOptions opts;
    opts.size = {.width = width, .height = height};
    opts.pixelFormat = PixelFormat::RGBA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    opts.editable = true;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    if (pixelMap == nullptr) {
        return nullptr;
    }
    int32_t rowBytes = pixelMap->GetRowBytes();
    if (rowBytes <= 0) {
        return nullptr;
    }
    std::vector<uint8_t> pixels(static_cast<size_t>(rowBytes) * height, 0);
    for (int32_t y = 0; y < height; y++) {
        for (int32_t x = 0; x < width; x++) {
            size_t index = static_cast<size_t>(y) * rowBytes + static_cast<size_t>(x) * COMPONENT_NUM_RGBA;
            pixels[index + CHANNEL_OFFSET_RED] = ALPHA_GRADIENT_RED;
            pixels[index + CHANNEL_OFFSET_GREEN] = ALPHA_GRADIENT_GREEN;
            pixels[index + CHANNEL_OFFSET_BLUE] = ALPHA_GRADIENT_BLUE;
            pixels[index + CHANNEL_OFFSET_ALPHA] =
                static_cast<uint8_t>((x * COMPONENT_NUM_RGBA) & BYTE_MASK);
        }
    }
    if (pixelMap->WritePixels(pixels.data(), static_cast<uint64_t>(pixels.size())) != SUCCESS) {
        return nullptr;
    }
    return pixelMap;
}

/**
 * @tc.name: AnimationErrorCodeConvertTest
 * @tc.desc: animation encoder error codes and messages are mapped consistently
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, AnimationErrorCodeConvertTest, TestSize.Level1)
{
    EXPECT_EQ(ImageErrorConvert::GetAnimationEncoderErrorCode(ERR_IMAGE_TOO_LARGE),
        IMAGE_PACKER_INVALID_PARAMETER);
    EXPECT_EQ(ImageErrorConvert::GetAnimationEncoderErrorCode(ERR_IMAGE_MALLOC_ABNORMAL),
        IMAGE_ENCODE_FAILED);
    EXPECT_EQ(ImageErrorConvert::GetAnimationEncoderErrorCode(IMAGE_COPY_FAILED),
        IMAGE_ENCODE_FAILED);
    EXPECT_EQ(ImageErrorConvert::GetAnimationEncoderErrorCode(ERR_IMAGE_ANIMATION_FRAME_LIMIT_EXCEEDED),
        IMAGE_PACKER_ANIMATION_FRAME_COUNT_EXCEEDED);
    EXPECT_EQ(ImageErrorConvert::GetAnimationEncoderErrorMessage(IMAGE_ENCODE_FAILED),
        "Failed to encode the animation.");
}

/**
 * @tc.name: CreateDefaultOptionsTest
 * @tc.desc: create animation encoder with default options
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, CreateDefaultOptionsTest, TestSize.Level1)
{
    AnimationEncoderOptions options;
    EXPECT_EQ(options.quality, 75U);
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    EXPECT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    encoder->Release();
}

/**
 * @tc.name: CreateInvalidFormatTest
 * @tc.desc: create animation encoder with unsupported format
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, CreateInvalidFormatTest, TestSize.Level1)
{
    AnimationEncoderOptions options;
    options.format = static_cast<AnimationFormat>(99);
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    EXPECT_EQ(AnimationEncoder::Create(options, encoder), ERR_IMAGE_MISMATCHED_FORMAT);
    EXPECT_EQ(encoder, nullptr);
}

/**
 * @tc.name: CreateInvalidQualityTest
 * @tc.desc: create animation encoder with invalid quality or frame count
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, CreateInvalidQualityTest, TestSize.Level1)
{
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    AnimationEncoderOptions options;
    options.quality = static_cast<uint8_t>(INVALID_QUALITY);
    EXPECT_EQ(AnimationEncoder::Create(options, encoder), ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(encoder, nullptr);

    AnimationEncoderOptions alphaOptions;
    alphaOptions.alphaQuality = static_cast<uint8_t>(INVALID_QUALITY);
    EXPECT_EQ(AnimationEncoder::Create(alphaOptions, encoder), ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(encoder, nullptr);

    AnimationEncoderOptions frameOptions;
    frameOptions.frameCount = 0;
    EXPECT_EQ(AnimationEncoder::Create(frameOptions, encoder), ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(encoder, nullptr);
}

/**
 * @tc.name: EncodeAnimationToDataTest
 * @tc.desc: encode two frames and finalize to buffer
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, EncodeAnimationToDataTest, TestSize.Level1)
{
    auto frame = CreateAnimationPixelMap(ANIMATION_WIDTH, ANIMATION_HEIGHT);
    ASSERT_NE(frame, nullptr);

    AnimationEncoderOptions options;
    options.format = AnimationFormat::WEBP;
    options.loopCount = 2;
    options.quality = DEFAULT_TEST_QUALITY;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);

    auto secondFrame = CreateAnimationPixelMapWithColor(ANIMATION_WIDTH, ANIMATION_HEIGHT, 0x00, 0x00, 0xFF, 0xFF);
    ASSERT_NE(secondFrame, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);
    EXPECT_EQ(encoder->AddFrame(*secondFrame, FRAME_DURATION), SUCCESS);
    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);
    ASSERT_GT(outData.size(), static_cast<size_t>(12));
    EXPECT_EQ(std::string(reinterpret_cast<char *>(outData.data()), RIFF_TAG.size()), RIFF_TAG);
    EXPECT_EQ(std::string(reinterpret_cast<char *>(outData.data() + 8), WEBP_TAG.size()), WEBP_TAG);

    SourceOptions sourceOptions;
    uint32_t errorCode = SUCCESS;
    auto imageSource = ImageSource::CreateImageSource(outData.data(), static_cast<uint32_t>(outData.size()),
        sourceOptions, errorCode);
    ASSERT_NE(imageSource, nullptr);
    EXPECT_EQ(imageSource->GetFrameCount(errorCode), static_cast<uint32_t>(2));
    EXPECT_EQ(errorCode, SUCCESS);
}

/**
 * @tc.name: EncodeAnimationToFdTest
 * @tc.desc: encode two frames and finalize to fd
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, EncodeAnimationToFdTest, TestSize.Level1)
{
    ScopedFileRemover fileRemover(ANIMATION_OUT_PATH);
    auto frame = CreateAnimationPixelMap(ANIMATION_WIDTH, ANIMATION_HEIGHT);
    ASSERT_NE(frame, nullptr);

    AnimationEncoderOptions options;
    options.quality = DEFAULT_TEST_QUALITY;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    auto secondFrame = CreateAnimationPixelMapWithColor(ANIMATION_WIDTH, ANIMATION_HEIGHT, 0x00, 0x00, 0xFF, 0xFF);
    ASSERT_NE(secondFrame, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);
    EXPECT_EQ(encoder->AddFrame(*secondFrame, FRAME_DURATION), SUCCESS);

    int32_t fd = open(ANIMATION_OUT_PATH.c_str(), O_CREAT | O_RDWR | O_TRUNC, 0644);
    ASSERT_GE(fd, 0);
    EXPECT_EQ(encoder->Finalize(fd), SUCCESS);
    close(fd);

    SourceOptions sourceOptions;
    uint32_t errorCode = SUCCESS;
    auto imageSource = ImageSource::CreateImageSource(ANIMATION_OUT_PATH, sourceOptions, errorCode);
    ASSERT_NE(imageSource, nullptr);
    EXPECT_EQ(errorCode, SUCCESS);
    EXPECT_EQ(imageSource->GetFrameCount(errorCode), static_cast<uint32_t>(2));
    EXPECT_EQ(errorCode, SUCCESS);
}

/**
 * @tc.name: AddFrameOutOfLimitTest
 * @tc.desc: add frame out of the frameCount limit
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, AddFrameOutOfLimitTest, TestSize.Level1)
{
    auto frame = CreateAnimationPixelMap(ANIMATION_WIDTH, ANIMATION_HEIGHT);
    ASSERT_NE(frame, nullptr);

    AnimationEncoderOptions options;
    options.frameCount = 1;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), ERR_IMAGE_ANIMATION_FRAME_LIMIT_EXCEEDED);
}

/**
 * @tc.name: AddFrameSizeMismatchTest
 * @tc.desc: add frame with a different size
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, AddFrameSizeMismatchTest, TestSize.Level1)
{
    auto frame = CreateAnimationPixelMap(ANIMATION_WIDTH, ANIMATION_HEIGHT);
    ASSERT_NE(frame, nullptr);
    auto smallFrame = CreateAnimationPixelMap(SMALL_ANIMATION_SIZE, SMALL_ANIMATION_SIZE);
    ASSERT_NE(smallFrame, nullptr);
    auto narrowHeightFrame = CreateAnimationPixelMap(ANIMATION_WIDTH, SMALL_ANIMATION_SIZE);
    ASSERT_NE(narrowHeightFrame, nullptr);

    AnimationEncoderOptions options;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);
    EXPECT_EQ(encoder->AddFrame(*smallFrame, FRAME_DURATION), ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(encoder->AddFrame(*narrowHeightFrame, FRAME_DURATION), ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);
}

/**
 * @tc.name: FinalizeWithoutFrameTest
 * @tc.desc: finalize without any frame
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, FinalizeWithoutFrameTest, TestSize.Level1)
{
    AnimationEncoderOptions options;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), static_cast<uint32_t>(ERR_MEDIA_INVALID_OPERATION));
    EXPECT_EQ(encoder->Finalize(INVALID_FD), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: FinalizeRawBufferTest
 * @tc.desc: finalize directly takes the assembled buffer without copying
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, FinalizeRawBufferTest, TestSize.Level1)
{
    auto frame = CreateAnimationPixelMap(ANIMATION_WIDTH, ANIMATION_HEIGHT);
    ASSERT_NE(frame, nullptr);

    AnimationEncoderOptions options;
    options.quality = DEFAULT_TEST_QUALITY;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);

    std::unique_ptr<uint8_t[]> outData = nullptr;
    size_t outSize = 0;
    EXPECT_EQ(encoder->Finalize(outData, outSize), SUCCESS);
    ASSERT_NE(outData, nullptr);
    ASSERT_GT(outSize, static_cast<size_t>(12));
    EXPECT_EQ(std::string(reinterpret_cast<char *>(outData.get()), RIFF_TAG.size()), RIFF_TAG);
    EXPECT_EQ(std::string(reinterpret_cast<char *>(outData.get() + 8), WEBP_TAG.size()), WEBP_TAG);
}

/**
 * @tc.name: FinalizeTwiceTest
 * @tc.desc: finalize the same encoder twice
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, FinalizeTwiceTest, TestSize.Level1)
{
    auto frame = CreateAnimationPixelMap(ANIMATION_WIDTH, ANIMATION_HEIGHT);
    ASSERT_NE(frame, nullptr);

    AnimationEncoderOptions options;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);
    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);
    EXPECT_EQ(encoder->Finalize(outData), static_cast<uint32_t>(ERR_MEDIA_INVALID_OPERATION));
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), static_cast<uint32_t>(ERR_MEDIA_INVALID_OPERATION));
}

/**
 * @tc.name: AddFrameAfterReleaseTest
 * @tc.desc: add frame after the encoder is released
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, AddFrameAfterReleaseTest, TestSize.Level1)
{
    auto frame = CreateAnimationPixelMap(ANIMATION_WIDTH, ANIMATION_HEIGHT);
    ASSERT_NE(frame, nullptr);

    AnimationEncoderOptions options;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    encoder->Release();
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), static_cast<uint32_t>(ERR_MEDIA_INVALID_OPERATION));
    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), static_cast<uint32_t>(ERR_MEDIA_INVALID_OPERATION));
}

/**
 * @tc.name: CreateFrameCountTooLargeTest
 * @tc.desc: create animation encoder with frame count beyond the upper limit
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, CreateFrameCountTooLargeTest, TestSize.Level1)
{
    AnimationEncoderOptions options;
    options.frameCount = MAX_ANIMATION_FRAME_COUNT + 1;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    EXPECT_EQ(AnimationEncoder::Create(options, encoder), ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(encoder, nullptr);
}

/**
 * @tc.name: AddOversizedFrameTest
 * @tc.desc: add a frame larger than the webp dimension limit
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, AddOversizedFrameTest, TestSize.Level1)
{
    auto frame = CreateAnimationPixelMap(OVERSIZED_ANIMATION_WIDTH, 1);
    if (frame == nullptr) {
        GTEST_SKIP() << "oversized pixel map is not supported on this device";
    }

    AnimationEncoderOptions options;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: AddOversizedAreaFrameTest
 * @tc.desc: frame area whose estimated animation memory exceeds the budget is rejected
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, AddOversizedAreaFrameTest, TestSize.Level1)
{
    FakeAnimationPixelMap frame(LARGE_ANIMATION_SIZE, LARGE_ANIMATION_SIZE);
    AnimationEncoderOptions options;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(frame, FRAME_DURATION), ERR_IMAGE_TOO_LARGE);
    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), static_cast<uint32_t>(ERR_MEDIA_INVALID_OPERATION));
}

/**
 * @tc.name: AddLaterConvertFrameExceedsMemoryBudgetTest
 * @tc.desc: a later convert frame is rejected when the conversion buffer exceeds the memory budget
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, AddLaterConvertFrameExceedsMemoryBudgetTest, TestSize.Level1)
{
    constexpr int32_t convertBudgetSize = 6000;
    auto directFrame = CreateAnimationPixelMap(convertBudgetSize, convertBudgetSize);
    auto convertFrame = CreateAnimationPixelMapWithFormat(convertBudgetSize, convertBudgetSize,
        PixelFormat::RGB_565);
    if (directFrame == nullptr || convertFrame == nullptr) {
        GTEST_SKIP() << "large pixel map is not supported on this device";
    }

    AnimationEncoderOptions options;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(*directFrame, FRAME_DURATION), SUCCESS);
    EXPECT_EQ(encoder->AddFrame(*convertFrame, FRAME_DURATION), ERR_IMAGE_TOO_LARGE);
}

/**
 * @tc.name: FinalizeAssembledDataExceedsLimitTest
 * @tc.desc: assembled animation data larger than the PixelMap RAM limit is rejected
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, FinalizeAssembledDataExceedsLimitTest, TestSize.Level1)
{
    constexpr int32_t frameWidth = 4;
    constexpr int32_t frameHeight = 2;
    constexpr int32_t rowBytes = frameWidth * static_cast<int32_t>(COMPONENT_NUM_RGBA);
    FakeAnimationPixelMap directFrame(frameWidth, frameHeight, rowBytes, rowBytes,
        AllocatorType::SHARE_MEM_ALLOC, true);
    FakeAnimationEncoder encoder(FakeAnimationEncoder::BuildMode::OVERSIZE_SIZE);
    EXPECT_EQ(encoder.AddFrame(directFrame, FRAME_DURATION), SUCCESS);
    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder.Finalize(outData), ERR_IMAGE_TOO_LARGE);
}

/**
 * @tc.name: AddFrameInvalidDurationTest
 * @tc.desc: non-positive duration is rejected as invalid parameter
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, AddFrameInvalidDurationTest, TestSize.Level1)
{
    auto frame = CreateAnimationPixelMap(ANIMATION_WIDTH, ANIMATION_HEIGHT);
    ASSERT_NE(frame, nullptr);

    AnimationEncoderOptions options;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, 0), ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(encoder->AddFrame(*frame, -1), ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);
    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);
    EXPECT_GT(outData.size(), static_cast<size_t>(12));
}

/**
 * @tc.name: EncodeLosslessTest
 * @tc.desc: encode with quality 100 (lossy highest quality)
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, EncodeLosslessTest, TestSize.Level1)
{
    auto frame = CreateAnimationPixelMap(ANIMATION_WIDTH, ANIMATION_HEIGHT);
    ASSERT_NE(frame, nullptr);

    AnimationEncoderOptions options;
    options.quality = 100;
    options.alphaQuality = 100;
    options.alphaCompression = false;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    auto secondFrame = CreateAnimationPixelMapWithColor(ANIMATION_WIDTH, ANIMATION_HEIGHT, 0x00, 0x00, 0xFF, 0xFF);
    ASSERT_NE(secondFrame, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);
    EXPECT_EQ(encoder->AddFrame(*secondFrame, FRAME_DURATION), SUCCESS);
    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);

    SourceOptions sourceOptions;
    uint32_t errorCode = SUCCESS;
    auto imageSource = ImageSource::CreateImageSource(outData.data(), static_cast<uint32_t>(outData.size()),
        sourceOptions, errorCode);
    ASSERT_NE(imageSource, nullptr);
    EXPECT_EQ(imageSource->GetFrameCount(errorCode), static_cast<uint32_t>(2));
    EXPECT_EQ(errorCode, SUCCESS);
}

/**
 * @tc.name: EncodeBgraFrameTest
 * @tc.desc: encode BGRA frames
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, EncodeBgraFrameTest, TestSize.Level1)
{
    auto frame = CreateAnimationPixelMapWithFormat(ANIMATION_WIDTH, ANIMATION_HEIGHT, PixelFormat::BGRA_8888);
    ASSERT_NE(frame, nullptr);

    AnimationEncoderOptions options;
    options.quality = DEFAULT_TEST_QUALITY;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    auto secondFrame = CreateAnimationPixelMapWithColor(ANIMATION_WIDTH, ANIMATION_HEIGHT, 0x00, 0x00, 0xFF, 0xFF,
        PixelFormat::BGRA_8888);
    ASSERT_NE(secondFrame, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);
    EXPECT_EQ(encoder->AddFrame(*secondFrame, FRAME_DURATION), SUCCESS);
    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);

    SourceOptions sourceOptions;
    uint32_t errorCode = SUCCESS;
    auto imageSource = ImageSource::CreateImageSource(outData.data(), static_cast<uint32_t>(outData.size()),
        sourceOptions, errorCode);
    ASSERT_NE(imageSource, nullptr);
    EXPECT_EQ(imageSource->GetFrameCount(errorCode), static_cast<uint32_t>(2));
    EXPECT_EQ(errorCode, SUCCESS);
}

/**
 * @tc.name: EncodeLoopCountTest
 * @tc.desc: loop count is written into the animation
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, EncodeLoopCountTest, TestSize.Level1)
{
    auto frame = CreateAnimationPixelMap(ANIMATION_WIDTH, ANIMATION_HEIGHT);
    ASSERT_NE(frame, nullptr);

    AnimationEncoderOptions options;
    options.loopCount = 3;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);
    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);

    SourceOptions sourceOptions;
    uint32_t errorCode = SUCCESS;
    auto imageSource = ImageSource::CreateImageSource(outData.data(), static_cast<uint32_t>(outData.size()),
        sourceOptions, errorCode);
    ASSERT_NE(imageSource, nullptr);
    int32_t loopCount = -1;
    uint32_t ret = imageSource->GetImagePropertyInt(0, WEBP_METADATA_KEY_LOOP_COUNT, loopCount);
    ASSERT_EQ(ret, SUCCESS);
    EXPECT_EQ(loopCount, 3);
}

/**
 * @tc.name: FinalizeWriteFailureRetryTest
 * @tc.desc: a failed fd write keeps the encoder usable for a buffer finalize
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, FinalizeWriteFailureRetryTest, TestSize.Level1)
{
    ScopedFileRemover fileRemover(ANIMATION_OUT_PATH);
    auto frame = CreateAnimationPixelMap(ANIMATION_WIDTH, ANIMATION_HEIGHT);
    ASSERT_NE(frame, nullptr);

    AnimationEncoderOptions options;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);

    int32_t writeFd = open(ANIMATION_OUT_PATH.c_str(), O_CREAT | O_RDWR | O_TRUNC, 0644);
    ASSERT_GE(writeFd, 0);
    close(writeFd);

    int32_t readOnlyFd = open(ANIMATION_OUT_PATH.c_str(), O_RDONLY);
    ASSERT_GE(readOnlyFd, 0);
    EXPECT_EQ(encoder->Finalize(readOnlyFd), IMAGE_RESULT_SAVE_DATA_TO_FILE_FAILED);
    close(readOnlyFd);

    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);
    EXPECT_GT(outData.size(), static_cast<size_t>(12));
}

/**
 * @tc.name: CreateByImagePackerTest
 * @tc.desc: create animation encoder through ImagePacker entry
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, CreateByImagePackerTest, TestSize.Level1)
{
    AnimationEncoderOptions options;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    EXPECT_EQ(ImagePacker::CreateAnimationEncoder(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    encoder->Release();

    AnimationEncoderOptions invalidOptions;
    invalidOptions.format = static_cast<AnimationFormat>(99);
    std::unique_ptr<AnimationEncoder> invalidEncoder = nullptr;
    EXPECT_EQ(ImagePacker::CreateAnimationEncoder(invalidOptions, invalidEncoder), ERR_IMAGE_MISMATCHED_FORMAT);
    EXPECT_EQ(invalidEncoder, nullptr);
}

/**
 * @tc.name: AddFrameEmptyPixelMapTest
 * @tc.desc: add a frame whose pixel buffer is empty
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, AddFrameEmptyPixelMapTest, TestSize.Level1)
{
    PixelMap emptyPixelMap;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(AnimationEncoderOptions(), encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(emptyPixelMap, FRAME_DURATION), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: AddFrameTimestampOverflowTest
 * @tc.desc: accumulated frame timestamp overflow is reported as too large
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, AddFrameTimestampOverflowTest, TestSize.Level1)
{
    auto frame = CreateAnimationPixelMap(MIN_ANIMATION_SIZE, MIN_ANIMATION_SIZE);
    ASSERT_NE(frame, nullptr);

    AnimationEncoderOptions options;
    options.quality = 0;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    constexpr int32_t webpMaxFrameDuration = 0xFFFFFF - 1;
    constexpr int32_t maxFramesBeforeOverflow =
        std::numeric_limits<int32_t>::max() / webpMaxFrameDuration;
    for (int32_t i = 0; i < maxFramesBeforeOverflow; i++) {
        EXPECT_EQ(encoder->AddFrame(*frame, std::numeric_limits<int32_t>::max()), SUCCESS);
    }
    constexpr int32_t remainingTimestamp =
        std::numeric_limits<int32_t>::max() - maxFramesBeforeOverflow * webpMaxFrameDuration;
    EXPECT_EQ(encoder->AddFrame(*frame, remainingTimestamp), SUCCESS);
    EXPECT_EQ(encoder->AddFrame(*frame, 1), ERR_IMAGE_TOO_LARGE);
    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);
    EXPECT_GT(outData.size(), static_cast<size_t>(12));
}

/**
 * @tc.name: AddFrameLongDurationTest
 * @tc.desc: duration over the WebP 24-bit limit is clamped without breaking following frames
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, AddFrameLongDurationTest, TestSize.Level1)
{
    auto frame = CreateAnimationPixelMap(ANIMATION_WIDTH, ANIMATION_HEIGHT);
    ASSERT_NE(frame, nullptr);

    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(AnimationEncoderOptions(), encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, 20000000), SUCCESS);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);
    EXPECT_EQ(encoder->AddFrame(*frame, std::numeric_limits<int32_t>::max()), SUCCESS);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);
    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);
    EXPECT_GT(outData.size(), static_cast<size_t>(12));
}

/**
 * @tc.name: FinalizeFdWithoutFrameTest
 * @tc.desc: finalize to a valid fd without any frame is rejected as invalid state
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, FinalizeFdWithoutFrameTest, TestSize.Level1)
{
    ScopedFileRemover fileRemover(ANIMATION_OUT_PATH);
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(AnimationEncoderOptions(), encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);

    int32_t fd = open(ANIMATION_OUT_PATH.c_str(), O_CREAT | O_RDWR | O_TRUNC, 0644);
    ASSERT_GE(fd, 0);
    EXPECT_EQ(encoder->Finalize(fd), static_cast<uint32_t>(ERR_MEDIA_INVALID_OPERATION));
    close(fd);
}

/**
 * @tc.name: ReleaseIdempotentTest
 * @tc.desc: releasing an animation encoder multiple times is safe
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, ReleaseIdempotentTest, TestSize.Level1)
{
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(AnimationEncoderOptions(), encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    encoder->Release();
    encoder->Release();
    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), static_cast<uint32_t>(ERR_MEDIA_INVALID_OPERATION));
}

/**
 * @tc.name: AddFrameUnsupportedPixelFormatTest
 * @tc.desc: add a frame whose pixel format cannot be converted to RGBA
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, AddFrameUnsupportedPixelFormatTest, TestSize.Level1)
{
    InitializationOptions opts;
    opts.size = {.width = ANIMATION_WIDTH, .height = ANIMATION_HEIGHT};
    opts.pixelFormat = PixelFormat::NV12;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.editable = true;
    std::unique_ptr<PixelMap> nv12Frame = PixelMap::Create(opts);
    if (nv12Frame == nullptr) {
        GTEST_SKIP() << "NV12 pixel map is not supported on this device";
    }
    ASSERT_NE(nv12Frame->GetPixels(), nullptr);

    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(AnimationEncoderOptions(), encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(*nv12Frame, FRAME_DURATION), ERR_IMAGE_COLOR_CONVERT);
}

/**
 * @tc.name: CreateOptionsBoundaryTest
 * @tc.desc: create and encode with valid boundary options
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, CreateOptionsBoundaryTest, TestSize.Level1)
{
    auto frame = CreateAnimationPixelMap(ANIMATION_WIDTH, ANIMATION_HEIGHT);
    ASSERT_NE(frame, nullptr);

    AnimationEncoderOptions options;
    options.loopCount = std::numeric_limits<uint16_t>::max();
    options.quality = 0;
    options.alphaCompression = false;
    options.alphaQuality = 0;
    options.frameCount = MAX_ANIMATION_FRAME_COUNT;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);

    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);
    ASSERT_GT(outData.size(), static_cast<size_t>(12));
    EXPECT_EQ(std::string(reinterpret_cast<char *>(outData.data()), RIFF_TAG.size()), RIFF_TAG);
    EXPECT_EQ(std::string(reinterpret_cast<char *>(outData.data() + 8), WEBP_TAG.size()), WEBP_TAG);
}

/**
 * @tc.name: EncodeMinAndMaxDimensionTest
 * @tc.desc: encode 1x1 and max webp width boundary frames
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, EncodeMinAndMaxDimensionTest, TestSize.Level1)
{
    const int32_t widths[] = {MIN_ANIMATION_SIZE, MAX_WEBP_ANIMATION_WIDTH};
    const int32_t heights[] = {MIN_ANIMATION_SIZE, 1};
    for (size_t index = 0; index < sizeof(widths) / sizeof(widths[0]); index++) {
        SCOPED_TRACE(index);
        auto frame = CreateAnimationPixelMap(widths[index], heights[index]);
        ASSERT_NE(frame, nullptr);

        AnimationEncoderOptions options;
        options.quality = DEFAULT_TEST_QUALITY;
        std::unique_ptr<AnimationEncoder> encoder = nullptr;
        ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
        ASSERT_NE(encoder, nullptr);
        EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);

        std::vector<uint8_t> outData;
        EXPECT_EQ(encoder->Finalize(outData), SUCCESS);
        ASSERT_GT(outData.size(), static_cast<size_t>(12));

        SourceOptions sourceOptions;
        uint32_t errorCode = SUCCESS;
        auto imageSource = ImageSource::CreateImageSource(outData.data(), static_cast<uint32_t>(outData.size()),
            sourceOptions, errorCode);
        ASSERT_NE(imageSource, nullptr);
        ImageInfo imageInfo;
        EXPECT_EQ(imageSource->GetImageInfo(imageInfo), SUCCESS);
        EXPECT_EQ(imageInfo.size.width, widths[index]);
        EXPECT_EQ(imageInfo.size.height, heights[index]);
        EXPECT_EQ(imageSource->GetFrameCount(errorCode), static_cast<uint32_t>(1));
        EXPECT_EQ(errorCode, SUCCESS);
    }
}

/**
 * @tc.name: EncodeOutputMetadataAndDistinctFramesTest
 * @tc.desc: encode distinct frames and verify dimensions, delay and loop metadata
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, EncodeOutputMetadataAndDistinctFramesTest, TestSize.Level1)
{
    auto firstFrame = CreateAnimationPixelMapWithColor(ANIMATION_WIDTH, ANIMATION_HEIGHT, 0xE0, 0x20, 0x10, 0xFF);
    auto secondFrame = CreateAnimationPixelMapWithColor(ANIMATION_WIDTH, ANIMATION_HEIGHT, 0x10, 0x20, 0xE0, 0xFF);
    ASSERT_NE(firstFrame, nullptr);
    ASSERT_NE(secondFrame, nullptr);

    AnimationEncoderOptions options;
    options.loopCount = METADATA_LOOP_COUNT;
    options.quality = 100;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(*firstFrame, METADATA_FIRST_DURATION), SUCCESS);
    EXPECT_EQ(encoder->AddFrame(*secondFrame, METADATA_SECOND_DURATION), SUCCESS);

    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);
    ASSERT_GT(outData.size(), static_cast<size_t>(12));

    SourceOptions sourceOptions;
    uint32_t errorCode = SUCCESS;
    auto imageSource = ImageSource::CreateImageSource(outData.data(), static_cast<uint32_t>(outData.size()),
        sourceOptions, errorCode);
    ASSERT_NE(imageSource, nullptr);
    ImageInfo imageInfo;
    EXPECT_EQ(imageSource->GetImageInfo(imageInfo), SUCCESS);
    EXPECT_EQ(imageInfo.size.width, ANIMATION_WIDTH);
    EXPECT_EQ(imageInfo.size.height, ANIMATION_HEIGHT);
    EXPECT_EQ(imageSource->GetFrameCount(errorCode), static_cast<uint32_t>(2));
    EXPECT_EQ(errorCode, SUCCESS);
    VerifyAnimationMetadata(*imageSource);
    VerifyDecodedFrameOrder(*imageSource);
}

/**
 * @tc.name: EncodeLosslessAlphaTest
 * @tc.desc: encode alpha gradient with alpha compression disabled and verify alpha values
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, EncodeLosslessAlphaTest, TestSize.Level1)
{
    auto frame = CreateAnimationPixelMapWithAlphaGradient(ANIMATION_WIDTH, ANIMATION_HEIGHT);
    ASSERT_NE(frame, nullptr);

    AnimationEncoderOptions options;
    options.quality = 100;
    options.alphaCompression = false;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);

    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);
    SourceOptions sourceOptions;
    uint32_t errorCode = SUCCESS;
    auto imageSource = ImageSource::CreateImageSource(outData.data(), static_cast<uint32_t>(outData.size()),
        sourceOptions, errorCode);
    ASSERT_NE(imageSource, nullptr);
    DecodeOptions decodeOpts;
    decodeOpts.desiredPixelFormat = PixelFormat::RGBA_8888;
    auto decoded = imageSource->CreatePixelMapEx(0, decodeOpts, errorCode);
    ASSERT_NE(decoded, nullptr);
    EXPECT_EQ(errorCode, SUCCESS);
    const uint8_t *pixels = decoded->GetPixels();
    ASSERT_NE(pixels, nullptr);
    const int32_t rowBytes = decoded->GetRowBytes();
    ASSERT_GE(rowBytes, ANIMATION_WIDTH * static_cast<int32_t>(COMPONENT_NUM_RGBA));
    EXPECT_EQ(pixels[0 * COMPONENT_NUM_RGBA + CHANNEL_OFFSET_ALPHA], 0);
    EXPECT_EQ(pixels[32 * COMPONENT_NUM_RGBA + CHANNEL_OFFSET_ALPHA], 128);
    EXPECT_EQ(pixels[63 * COMPONENT_NUM_RGBA + CHANNEL_OFFSET_ALPHA], 252);
}

/**
 * @tc.name: EncodeBgraColorOrderTest
 * @tc.desc: encode BGRA frame and verify red blue channel order
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, EncodeBgraColorOrderTest, TestSize.Level1)
{
    auto frame = CreateAnimationPixelMapWithFormat(ANIMATION_WIDTH, ANIMATION_HEIGHT, PixelFormat::BGRA_8888);
    ASSERT_NE(frame, nullptr);

    AnimationEncoderOptions options;
    options.quality = 100;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);

    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);
    SourceOptions sourceOptions;
    uint32_t errorCode = SUCCESS;
    auto imageSource = ImageSource::CreateImageSource(outData.data(), static_cast<uint32_t>(outData.size()),
        sourceOptions, errorCode);
    ASSERT_NE(imageSource, nullptr);
    DecodeOptions decodeOpts;
    decodeOpts.desiredPixelFormat = PixelFormat::RGBA_8888;
    auto decoded = imageSource->CreatePixelMapEx(0, decodeOpts, errorCode);
    ASSERT_NE(decoded, nullptr);
    EXPECT_EQ(errorCode, SUCCESS);
    const uint8_t *pixels = decoded->GetPixels();
    ASSERT_NE(pixels, nullptr);
    const int32_t rowBytes = decoded->GetRowBytes();
    ASSERT_GE(rowBytes, ANIMATION_WIDTH * static_cast<int32_t>(COMPONENT_NUM_RGBA));
    const uint8_t *rightTop = pixels + 63 * COMPONENT_NUM_RGBA;
    EXPECT_GT(rightTop[CHANNEL_OFFSET_RED], 200);
    EXPECT_GT(rightTop[CHANNEL_OFFSET_BLUE], 96);
    EXPECT_LT(rightTop[CHANNEL_OFFSET_BLUE], 160);
    const uint8_t *leftBottom = pixels + 63 * rowBytes;
    EXPECT_GT(leftBottom[CHANNEL_OFFSET_GREEN], 200);
    EXPECT_LT(leftBottom[CHANNEL_OFFSET_RED], 50);
    EXPECT_GT(leftBottom[CHANNEL_OFFSET_BLUE], 96);
}

/**
 * @tc.name: EncodeOpaqueDirectImportFormatsTest
 * @tc.desc: encode opaque RGBA and BGRA frames through direct RGBX/BGRX import
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, EncodeOpaqueDirectImportFormatsTest, TestSize.Level1)
{
    const PixelFormat formats[] = { PixelFormat::RGBA_8888, PixelFormat::BGRA_8888 };
    for (PixelFormat format : formats) {
        SCOPED_TRACE(static_cast<int32_t>(format));
        auto frame = CreateAnimationPixelMapWithColor(ANIMATION_WIDTH, ANIMATION_HEIGHT, 0xE0, 0x20, 0x10, 0xFF,
            format, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
        ASSERT_NE(frame, nullptr);

        AnimationEncoderOptions options;
        options.quality = 100;
        options.alphaCompression = false;
        std::unique_ptr<AnimationEncoder> encoder = nullptr;
        ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
        ASSERT_NE(encoder, nullptr);
        EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);
        std::vector<uint8_t> outData;
        EXPECT_EQ(encoder->Finalize(outData), SUCCESS);
        ASSERT_GT(outData.size(), static_cast<size_t>(12));

        SourceOptions sourceOptions;
        uint32_t errorCode = SUCCESS;
        auto imageSource = ImageSource::CreateImageSource(outData.data(), static_cast<uint32_t>(outData.size()),
            sourceOptions, errorCode);
        ASSERT_NE(imageSource, nullptr);
        DecodeOptions decodeOpts;
        decodeOpts.desiredPixelFormat = PixelFormat::RGBA_8888;
        auto decoded = imageSource->CreatePixelMapEx(0, decodeOpts, errorCode);
        ASSERT_NE(decoded, nullptr);
        EXPECT_EQ(errorCode, SUCCESS);
        const uint8_t *pixels = decoded->GetPixels();
        ASSERT_NE(pixels, nullptr);
        EXPECT_NEAR(pixels[CHANNEL_OFFSET_RED], 0xE0, 8);
        EXPECT_NEAR(pixels[CHANNEL_OFFSET_GREEN], 0x20, 8);
        EXPECT_NEAR(pixels[CHANNEL_OFFSET_BLUE], 0x10, 8);
        EXPECT_EQ(pixels[CHANNEL_OFFSET_ALPHA], 0xFF);
    }
}

/**
 * @tc.name: EncodeMultiplePixelFormatsTest
 * @tc.desc: encode RGBA, BGRA, RGB565 and RGB888 frames
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, EncodeMultiplePixelFormatsTest, TestSize.Level1)
{
    const PixelFormat formats[] = {
        PixelFormat::RGBA_8888,
        PixelFormat::BGRA_8888,
        PixelFormat::RGB_565,
        PixelFormat::RGB_888,
    };
    for (PixelFormat format : formats) {
        SCOPED_TRACE(static_cast<int32_t>(format));
        auto frame = CreateAnimationPixelMapWithFormat(ANIMATION_WIDTH, ANIMATION_HEIGHT, format);
        ASSERT_NE(frame, nullptr);

        AnimationEncoderOptions options;
        options.quality = DEFAULT_TEST_QUALITY;
        std::unique_ptr<AnimationEncoder> encoder = nullptr;
        ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
        ASSERT_NE(encoder, nullptr);
        EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);

        std::vector<uint8_t> outData;
        EXPECT_EQ(encoder->Finalize(outData), SUCCESS);
        SourceOptions sourceOptions;
        uint32_t errorCode = SUCCESS;
        auto imageSource = ImageSource::CreateImageSource(outData.data(), static_cast<uint32_t>(outData.size()),
            sourceOptions, errorCode);
        ASSERT_NE(imageSource, nullptr);
        EXPECT_EQ(imageSource->GetFrameCount(errorCode), static_cast<uint32_t>(1));
        EXPECT_EQ(errorCode, SUCCESS);
    }
}

/**
 * @tc.name: AddFrameInvalidDimensionBranchesTest
 * @tc.desc: invalid width and height branches are rejected without large allocation
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, AddFrameInvalidDimensionBranchesTest, TestSize.Level1)
{
    const int32_t widths[] = {0, ANIMATION_WIDTH, OVERSIZED_ANIMATION_WIDTH, ANIMATION_WIDTH};
    const int32_t heights[] = {ANIMATION_HEIGHT, 0, ANIMATION_HEIGHT, OVERSIZED_ANIMATION_WIDTH};
    for (size_t index = 0; index < sizeof(widths) / sizeof(widths[0]); index++) {
        SCOPED_TRACE(index);
        FakeAnimationPixelMap frame(widths[index], heights[index]);
        std::unique_ptr<AnimationEncoder> encoder = nullptr;
        ASSERT_EQ(AnimationEncoder::Create(AnimationEncoderOptions(), encoder), SUCCESS);
        ASSERT_NE(encoder, nullptr);
        EXPECT_EQ(encoder->AddFrame(frame, FRAME_DURATION), ERR_IMAGE_INVALID_PARAMETER);
    }
}

/**
 * @tc.name: AddFrameConvertFailureRecoverTest
 * @tc.desc: conversion failure on first frame leaves encoder recoverable
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, AddFrameConvertFailureRecoverTest, TestSize.Level1)
{
    FakeAnimationPixelMap invalidFrame(ANIMATION_WIDTH, ANIMATION_HEIGHT, 0);
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(AnimationEncoderOptions(), encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(invalidFrame, FRAME_DURATION), ERR_IMAGE_COLOR_CONVERT);

    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), static_cast<uint32_t>(ERR_MEDIA_INVALID_OPERATION));

    auto validFrame = CreateAnimationPixelMap(ANIMATION_WIDTH, ANIMATION_HEIGHT);
    ASSERT_NE(validFrame, nullptr);
    EXPECT_EQ(encoder->AddFrame(*validFrame, FRAME_DURATION), SUCCESS);
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);
    EXPECT_GT(outData.size(), static_cast<size_t>(12));
}

/**
 * @tc.name: AddFrameAfterFinalizeWriteFailureTest
 * @tc.desc: addFrame is rejected after assembly even when writing the assembled data to fd failed
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, AddFrameAfterFinalizeWriteFailureTest, TestSize.Level1)
{
    ScopedFileRemover fileRemover(ANIMATION_OUT_PATH);
    auto frame = CreateAnimationPixelMap(ANIMATION_WIDTH, ANIMATION_HEIGHT);
    ASSERT_NE(frame, nullptr);
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(AnimationEncoderOptions(), encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);

    int32_t writeFd = open(ANIMATION_OUT_PATH.c_str(), O_CREAT | O_RDWR | O_TRUNC, 0644);
    ASSERT_GE(writeFd, 0);
    int32_t readOnlyFd = open(ANIMATION_OUT_PATH.c_str(), O_RDONLY);
    ASSERT_GE(readOnlyFd, 0);
    EXPECT_EQ(encoder->Finalize(readOnlyFd), IMAGE_RESULT_SAVE_DATA_TO_FILE_FAILED);
    close(readOnlyFd);
    close(writeFd);

    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), static_cast<uint32_t>(ERR_MEDIA_INVALID_OPERATION));
    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);
    EXPECT_GT(outData.size(), static_cast<size_t>(12));
}

/**
 * @tc.name: CreateInvalidOptionsClearsEncoderTest
 * @tc.desc: failed create clears a previously held encoder output
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, CreateInvalidOptionsClearsEncoderTest, TestSize.Level1)
{
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(AnimationEncoderOptions(), encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);

    AnimationEncoderOptions invalidOptions;
    invalidOptions.format = static_cast<AnimationFormat>(99);
    EXPECT_EQ(AnimationEncoder::Create(invalidOptions, encoder), ERR_IMAGE_MISMATCHED_FORMAT);
    EXPECT_EQ(encoder, nullptr);
}

/**
 * @tc.name: FinalizeFailureAndContinueTest
 * @tc.desc: failed finalize before adding frames does not finish the encoder
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, FinalizeFailureAndContinueTest, TestSize.Level1)
{
    auto frame = CreateAnimationPixelMap(ANIMATION_WIDTH, ANIMATION_HEIGHT);
    ASSERT_NE(frame, nullptr);
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(AnimationEncoderOptions(), encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);

    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), static_cast<uint32_t>(ERR_MEDIA_INVALID_OPERATION));
    EXPECT_EQ(encoder->Finalize(INVALID_FD), ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);
    EXPECT_GT(outData.size(), static_cast<size_t>(12));
}

/**
 * @tc.name: FinalizeFdRetryAndOwnershipTest
 * @tc.desc: fd write failure can retry and encoder does not close the fd
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, FinalizeFdRetryAndOwnershipTest, TestSize.Level1)
{
    ScopedFileRemover fileRemover(ANIMATION_OUT_PATH);
    auto frame = CreateAnimationPixelMap(ANIMATION_WIDTH, ANIMATION_HEIGHT);
    ASSERT_NE(frame, nullptr);
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(AnimationEncoderOptions(), encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), SUCCESS);

    int32_t writeFd = open(ANIMATION_OUT_PATH.c_str(), O_CREAT | O_RDWR | O_TRUNC, 0644);
    ASSERT_GE(writeFd, 0);
    int32_t readOnlyFd = open(ANIMATION_OUT_PATH.c_str(), O_RDONLY);
    ASSERT_GE(readOnlyFd, 0);
    EXPECT_EQ(encoder->Finalize(readOnlyFd), IMAGE_RESULT_SAVE_DATA_TO_FILE_FAILED);
    close(readOnlyFd);
    EXPECT_NE(fcntl(writeFd, F_GETFD), -1);
    ASSERT_EQ(ftruncate(writeFd, 0), 0);
    ASSERT_EQ(lseek(writeFd, 0, SEEK_SET), 0);
    EXPECT_EQ(encoder->Finalize(writeFd), SUCCESS);
    EXPECT_NE(fcntl(writeFd, F_GETFD), -1);
    close(writeFd);

    SourceOptions sourceOptions;
    uint32_t errorCode = SUCCESS;
    auto imageSource = ImageSource::CreateImageSource(ANIMATION_OUT_PATH, sourceOptions, errorCode);
    ASSERT_NE(imageSource, nullptr);
    EXPECT_EQ(errorCode, SUCCESS);
    EXPECT_EQ(imageSource->GetFrameCount(errorCode), static_cast<uint32_t>(1));
    EXPECT_EQ(errorCode, SUCCESS);

    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), static_cast<uint32_t>(ERR_MEDIA_INVALID_OPERATION));
    EXPECT_EQ(encoder->AddFrame(*frame, FRAME_DURATION), static_cast<uint32_t>(ERR_MEDIA_INVALID_OPERATION));
}

/**
 * @tc.name: EncodeExistingAlphaResourceTest
 * @tc.desc: encode an existing RGBA resource to animation
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, EncodeExistingAlphaResourceTest, TestSize.Level1)
{
    if (access(ANIMATION_ALPHA_INPUT_PATH.c_str(), R_OK) != 0) {
        GTEST_SKIP() << "test resource " << ANIMATION_ALPHA_INPUT_PATH << " is not available";
    }
    SourceOptions sourceOptions;
    uint32_t errorCode = SUCCESS;
    auto imageSource = ImageSource::CreateImageSource(ANIMATION_ALPHA_INPUT_PATH, sourceOptions, errorCode);
    ASSERT_NE(imageSource, nullptr);
    ASSERT_EQ(errorCode, SUCCESS);
    DecodeOptions decodeOpts;
    decodeOpts.desiredPixelFormat = PixelFormat::RGBA_8888;
    auto frame = imageSource->CreatePixelMapEx(0, decodeOpts, errorCode);
    ASSERT_NE(frame, nullptr);
    ASSERT_EQ(errorCode, SUCCESS);
    const int32_t width = frame->GetWidth();
    const int32_t height = frame->GetHeight();

    AnimationEncoderOptions options;
    options.quality = 100;
    options.alphaCompression = false;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(*frame, METADATA_FIRST_DURATION), SUCCESS);
    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);
    ASSERT_GT(outData.size(), static_cast<size_t>(12));

    auto outputSource = ImageSource::CreateImageSource(outData.data(), static_cast<uint32_t>(outData.size()),
        SourceOptions(), errorCode);
    ASSERT_NE(outputSource, nullptr);
    ImageInfo imageInfo;
    EXPECT_EQ(outputSource->GetImageInfo(imageInfo), SUCCESS);
    EXPECT_EQ(imageInfo.size.width, width);
    EXPECT_EQ(imageInfo.size.height, height);
    EXPECT_EQ(outputSource->GetFrameCount(errorCode), static_cast<uint32_t>(1));
    EXPECT_EQ(errorCode, SUCCESS);
}

/**
 * @tc.name: AnimationFormatHelperTest
 * @tc.desc: animation format value parsing uses the shared format table
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, AnimationFormatHelperTest, TestSize.Level1)
{
    AnimationFormat format = static_cast<AnimationFormat>(99);
    EXPECT_TRUE(ParseAnimationEncoderFormat("image/webp", format));
    EXPECT_EQ(static_cast<int32_t>(format), static_cast<int32_t>(AnimationFormat::WEBP));
    EXPECT_FALSE(ParseAnimationEncoderFormat("image/gif", format));
    EXPECT_STREQ(GetAnimationEncoderMimeType(AnimationFormat::WEBP), "image/webp");
    EXPECT_TRUE(GetAnimationEncoderMimeType(static_cast<AnimationFormat>(99)) == nullptr);
}

/**
 * @tc.name: EncodeDmaPaddedStrideTest
 * @tc.desc: DMA frame uses aligned row stride and preserves row content
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, EncodeDmaPaddedStrideTest, TestSize.Level1)
{
    constexpr int32_t frameWidth = 4;
    constexpr int32_t frameHeight = 2;
    constexpr int32_t rowBytes = frameWidth * static_cast<int32_t>(COMPONENT_NUM_RGBA);
    constexpr int32_t dmaRowStride = 32;
    FakeAnimationPixelMap frame(frameWidth, frameHeight, rowBytes, dmaRowStride,
        AllocatorType::DMA_ALLOC, true);

    AnimationEncoderOptions options;
    options.quality = 100;
    options.alphaCompression = false;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(frame, FRAME_DURATION), SUCCESS);
    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);

    SourceOptions sourceOptions;
    uint32_t errorCode = SUCCESS;
    auto imageSource = ImageSource::CreateImageSource(outData.data(), static_cast<uint32_t>(outData.size()),
        sourceOptions, errorCode);
    ASSERT_NE(imageSource, nullptr);
    DecodeOptions decodeOpts;
    decodeOpts.desiredPixelFormat = PixelFormat::RGBA_8888;
    auto decoded = imageSource->CreatePixelMapEx(0, decodeOpts, errorCode);
    ASSERT_NE(decoded, nullptr);
    EXPECT_EQ(errorCode, SUCCESS);
    const uint8_t *pixels = decoded->GetPixels();
    ASSERT_NE(pixels, nullptr);
    const int32_t rowStride = decoded->GetRowStride();
    ASSERT_GE(rowStride, rowBytes);
    EXPECT_NEAR(pixels[CHANNEL_OFFSET_RED], FAKE_ROW_RED_BASE, 24);
    EXPECT_NEAR(pixels[rowStride + CHANNEL_OFFSET_RED], FAKE_ROW_RED_BASE + FAKE_ROW_RED_STEP, 24);
    EXPECT_GT(pixels[rowStride + CHANNEL_OFFSET_RED], pixels[CHANNEL_OFFSET_RED]);
}

/**
 * @tc.name: EncodeShareMemoryStrideTest
 * @tc.desc: share memory frame uses tightly packed row bytes
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, EncodeShareMemoryStrideTest, TestSize.Level1)
{
    constexpr int32_t frameWidth = 4;
    constexpr int32_t frameHeight = 2;
    constexpr int32_t rowBytes = frameWidth * static_cast<int32_t>(COMPONENT_NUM_RGBA);
    FakeAnimationPixelMap frame(frameWidth, frameHeight, rowBytes, rowBytes,
        AllocatorType::SHARE_MEM_ALLOC, true);

    AnimationEncoderOptions options;
    options.quality = 100;
    options.alphaCompression = false;
    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(options, encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(frame, FRAME_DURATION), SUCCESS);
    std::vector<uint8_t> outData;
    EXPECT_EQ(encoder->Finalize(outData), SUCCESS);

    SourceOptions sourceOptions;
    uint32_t errorCode = SUCCESS;
    auto imageSource = ImageSource::CreateImageSource(outData.data(), static_cast<uint32_t>(outData.size()),
        sourceOptions, errorCode);
    ASSERT_NE(imageSource, nullptr);
    DecodeOptions decodeOpts;
    decodeOpts.desiredPixelFormat = PixelFormat::RGBA_8888;
    auto decoded = imageSource->CreatePixelMapEx(0, decodeOpts, errorCode);
    ASSERT_NE(decoded, nullptr);
    EXPECT_EQ(errorCode, SUCCESS);
    const uint8_t *pixels = decoded->GetPixels();
    ASSERT_NE(pixels, nullptr);
    const int32_t rowStride = decoded->GetRowStride();
    ASSERT_GE(rowStride, rowBytes);
    EXPECT_NEAR(pixels[CHANNEL_OFFSET_RED], FAKE_ROW_RED_BASE, 24);
    EXPECT_NEAR(pixels[rowStride + CHANNEL_OFFSET_RED], FAKE_ROW_RED_BASE + FAKE_ROW_RED_STEP, 24);
    EXPECT_GT(pixels[rowStride + CHANNEL_OFFSET_RED], pixels[CHANNEL_OFFSET_RED]);
}

/**
 * @tc.name: AddFrameDmaInvalidStrideTest
 * @tc.desc: DMA stride smaller than row bytes or unaligned is rejected
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, AddFrameDmaInvalidStrideTest, TestSize.Level1)
{
    constexpr int32_t frameWidth = 4;
    constexpr int32_t frameHeight = 2;
    constexpr int32_t rowBytes = frameWidth * static_cast<int32_t>(COMPONENT_NUM_RGBA);
    FakeAnimationPixelMap tooSmallStride(frameWidth, frameHeight, rowBytes, 8,
        AllocatorType::DMA_ALLOC, true);
    FakeAnimationPixelMap unalignedStride(frameWidth, frameHeight, rowBytes, 20,
        AllocatorType::DMA_ALLOC, true);

    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    ASSERT_EQ(AnimationEncoder::Create(AnimationEncoderOptions(), encoder), SUCCESS);
    ASSERT_NE(encoder, nullptr);
    EXPECT_EQ(encoder->AddFrame(tooSmallStride, FRAME_DURATION), ERR_IMAGE_COLOR_CONVERT);
    EXPECT_EQ(encoder->AddFrame(unalignedStride, FRAME_DURATION), ERR_IMAGE_COLOR_CONVERT);
}

/**
 * @tc.name: BaseAssembleFailureAndEmptyDataTest
 * @tc.desc: base encoder handles assemble build error, empty data and stale null rgba buffer
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, BaseAssembleFailureAndEmptyDataTest, TestSize.Level1)
{
    constexpr int32_t frameWidth = 4;
    constexpr int32_t frameHeight = 2;
    constexpr int32_t rowBytes = frameWidth * static_cast<int32_t>(COMPONENT_NUM_RGBA);
    FakeAnimationPixelMap directFrame(frameWidth, frameHeight, rowBytes, rowBytes,
        AllocatorType::SHARE_MEM_ALLOC, true);
    FakeAnimationPixelMap convertFrame(frameWidth, frameHeight, rowBytes, rowBytes,
        AllocatorType::SHARE_MEM_ALLOC, true, PixelFormat::RGB_565);

    {
        FakeAnimationEncoder encoder(FakeAnimationEncoder::BuildMode::RETURN_ERROR);
        EXPECT_EQ(encoder.AddFrame(directFrame, FRAME_DURATION), SUCCESS);
        std::vector<uint8_t> outData;
        EXPECT_EQ(encoder.Finalize(outData), ERR_IMAGE_ENCODE_FAILED);
        EXPECT_EQ(encoder.Finalize(outData), ERR_IMAGE_ENCODE_FAILED);
        EXPECT_EQ(encoder.AddFrame(directFrame, FRAME_DURATION),
            static_cast<uint32_t>(ERR_MEDIA_INVALID_OPERATION));
    }
    {
        FakeAnimationEncoder encoder(FakeAnimationEncoder::BuildMode::EMPTY_NULL_DATA);
        EXPECT_EQ(encoder.AddFrame(directFrame, FRAME_DURATION), SUCCESS);
        std::vector<uint8_t> outData;
        EXPECT_EQ(encoder.Finalize(outData), ERR_IMAGE_ENCODE_FAILED);
    }
    {
        FakeAnimationEncoder encoder(FakeAnimationEncoder::BuildMode::EMPTY_ZERO_SIZE);
        EXPECT_EQ(encoder.AddFrame(directFrame, FRAME_DURATION), SUCCESS);
        std::vector<uint8_t> outData;
        EXPECT_EQ(encoder.Finalize(outData), ERR_IMAGE_ENCODE_FAILED);
    }
    {
        FakeAnimationEncoder encoder(FakeAnimationEncoder::BuildMode::SUCCESS);
        encoder.PrepareStaleNullRgbaBuffer(static_cast<size_t>(rowBytes) * frameHeight);
        EXPECT_EQ(encoder.AddFrame(convertFrame, FRAME_DURATION), SUCCESS);
        EXPECT_TRUE(encoder.HasRgbaBuffer());
        std::vector<uint8_t> outData;
        EXPECT_EQ(encoder.Finalize(outData), SUCCESS);
        EXPECT_EQ(outData.size(), FAKE_ASSEMBLED_DATA_SIZE);
    }
}

/**
 * @tc.name: BaseInitializeFailureBranchTest
 * @tc.desc: base encoder propagates initialize failures
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, BaseInitializeFailureBranchTest, TestSize.Level1)
{
    constexpr int32_t frameWidth = 4;
    constexpr int32_t frameHeight = 2;
    constexpr int32_t rowBytes = frameWidth * static_cast<int32_t>(COMPONENT_NUM_RGBA);
    FakeAnimationPixelMap frame(frameWidth, frameHeight, rowBytes, rowBytes,
        AllocatorType::SHARE_MEM_ALLOC, true);

    FakeAnimationEncoder initErrorEncoder(FakeAnimationEncoder::BuildMode::SUCCESS,
        FakeAnimationEncoder::FrameMode::INIT_ERROR);
    EXPECT_EQ(initErrorEncoder.AddFrame(frame, FRAME_DURATION), ERR_IMAGE_ENCODE_FAILED);
    EXPECT_EQ(initErrorEncoder.AddFrame(frame, FRAME_DURATION), ERR_IMAGE_ENCODE_FAILED);
}

/**
 * @tc.name: BaseEncodeFailureBranchTest
 * @tc.desc: base encoder propagates encode failures
 * @tc.type: FUNC
 */
HWTEST_F(ImageAnimationEncoderTest, BaseEncodeFailureBranchTest, TestSize.Level1)
{
    constexpr int32_t frameWidth = 4;
    constexpr int32_t frameHeight = 2;
    constexpr int32_t rowBytes = frameWidth * static_cast<int32_t>(COMPONENT_NUM_RGBA);
    FakeAnimationPixelMap frame(frameWidth, frameHeight, rowBytes, rowBytes,
        AllocatorType::SHARE_MEM_ALLOC, true);

    FakeAnimationEncoder encodeErrorEncoder(FakeAnimationEncoder::BuildMode::SUCCESS,
        FakeAnimationEncoder::FrameMode::ENCODE_ERROR);
    EXPECT_EQ(encodeErrorEncoder.AddFrame(frame, FRAME_DURATION), ERR_IMAGE_ENCODE_FAILED);
    std::vector<uint8_t> outData;
    EXPECT_EQ(encodeErrorEncoder.Finalize(outData), static_cast<uint32_t>(ERR_MEDIA_INVALID_OPERATION));
}
} // namespace Multimedia
} // namespace OHOS
