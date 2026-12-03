/*
 * Copyright (C) 2022 Huawei Device Co., Ltd.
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
#include <gtest/gtest.h>
#include <algorithm>
#include <array>
#include "gif_encoder.h"
#include "image_source.h"
#include "buffer_packer_stream.h"
#include "media_errors.h"

using namespace testing::ext;
using namespace OHOS::Media;
namespace OHOS {
namespace ImagePlugin {

constexpr uint32_t MAX_SIZE = 10;
constexpr int32_t OUTPUT_DATA_LENGTH = 1000;
constexpr int32_t WIDTH = 10;
constexpr int32_t HEIGHT = 10;
constexpr int32_t LARGE_WIDTH = 100;
constexpr int32_t LARGE_HEIGHT = 100;
constexpr uint32_t SMALL_BUFFER_SIZE = 10;
constexpr uint16_t TEST_WIDTH_10X10 = 10;
constexpr uint16_t TEST_HEIGHT_10X10 = 10;
constexpr uint16_t TEST_WIDTH_50X50 = 50;
constexpr uint16_t TEST_HEIGHT_50X50 = 50;
constexpr uint16_t TEST_WIDTH_20X20 = 20;
constexpr uint16_t TEST_HEIGHT_20X20 = 20;
constexpr int32_t ENCODE_BUFFER_10 = 10;
constexpr int32_t ENCODE_BUFFER_5 = 5;
constexpr int32_t ENCODE_BUFFER_3 = 3;
constexpr int32_t ENCODE_BUFFER_1 = 1;
constexpr int32_t ENCODE_BUFFER_2 = 2;
constexpr int32_t LARGE_DATA_LENGTH = 5000;
constexpr int32_t LZWWRITEOUT_CODE_100 = 100;
constexpr int32_t LZWWRITEOUT_CODE_50 = 50;
constexpr int32_t LZWWRITEOUT_CODE_200 = 200;
constexpr int32_t FLUSH_OUTPUT_CODE = 4096;
constexpr int32_t COLOR_SUBDIVMAP_SIZE = 256;
constexpr int32_t COLOR_PIXEL_NUM = 100;
constexpr int32_t COLOR_NUM = 1;
class GifEncoderTest : public testing::Test {
public:
    GifEncoderTest() {}
    ~GifEncoderTest() {}
};

namespace {
constexpr size_t GIF_FILE_HEADER_SIZE = 13;
constexpr size_t GIF_SCREEN_FLAGS_OFFSET = 10;
constexpr size_t GIF_IMAGE_FIELDS_SIZE = 9;
constexpr size_t GIF_IMAGE_FLAGS_OFFSET = 8;
constexpr size_t GIF_CONTROL_BLOCK_SIZE = 4;
constexpr size_t GIF_CONTROL_FIELDS_SIZE = 6;
constexpr size_t GIF_WORD_SIZE = 2;
constexpr size_t GIF_HEIGHT_OFFSET = 6;
constexpr size_t GIF_WIDTH_OFFSET = 4;
constexpr size_t GIF_TEST_BUFFER_MARGIN = 1024;

struct GifFrameDescription {
    uint16_t left;
    uint16_t top;
    uint16_t width;
    uint16_t height;
    uint8_t colorBits;
    uint8_t codeBits;
    uint8_t control;
    uint16_t delay;
    uint8_t imageFlags;
};

uint16_t ReadGifWord(const std::vector<uint8_t> &data, size_t offset)
{
    return data[offset] | (static_cast<uint16_t>(data[offset + 1]) << GIF_GREEN_SHIFT);
}

bool SkipGifSubBlocks(const std::vector<uint8_t> &data, size_t &offset)
{
    while (offset < data.size()) {
        size_t size = data[offset++];
        if (size > data.size() - offset) {
            return false;
        }
        offset += size;
        if (size == 0) {
            return true;
        }
    }
    return false;
}

bool ReadGifControl(const std::vector<uint8_t> &data, size_t &offset, uint8_t &control, uint16_t &delay)
{
    uint8_t label = data[offset++];
    if (label == 0xF9 && data.size() - offset >= GIF_CONTROL_FIELDS_SIZE && data[offset] == GIF_CONTROL_BLOCK_SIZE) {
        control = data[offset + 1];
        delay = ReadGifWord(data, offset + GIF_WORD_SIZE);
    }
    return SkipGifSubBlocks(data, offset);
}

bool ReadGifImage(const std::vector<uint8_t> &data, size_t &offset, GifFrameDescription &frame)
{
    if (data.size() - offset < GIF_IMAGE_FIELDS_SIZE) {
        return false;
    }
    uint8_t packed = data[offset + GIF_IMAGE_FLAGS_OFFSET];
    frame.left = ReadGifWord(data, offset);
    frame.top = ReadGifWord(data, offset + GIF_WORD_SIZE);
    frame.width = ReadGifWord(data, offset + GIF_WIDTH_OFFSET);
    frame.height = ReadGifWord(data, offset + GIF_HEIGHT_OFFSET);
    frame.colorBits = static_cast<uint8_t>((((packed & 0x80) != 0 ? packed :
        data[GIF_SCREEN_FLAGS_OFFSET]) & 0x07) + 1);
    frame.imageFlags = packed;
    offset += GIF_IMAGE_FIELDS_SIZE;
    if ((packed & 0x80) != 0) {
        offset += static_cast<size_t>(NUM_OF_RGB) << frame.colorBits;
    }
    if (offset >= data.size()) {
        return false;
    }
    frame.codeBits = data[offset++];
    return SkipGifSubBlocks(data, offset);
}

std::vector<GifFrameDescription> ReadGifFrames(const std::vector<uint8_t> &data)
{
    std::vector<GifFrameDescription> frames;
    if (data.size() < GIF_FILE_HEADER_SIZE) {
        return frames;
    }
    size_t offset = GIF_FILE_HEADER_SIZE;
    if ((data[GIF_SCREEN_FLAGS_OFFSET] & 0x80) != 0) {
        offset += static_cast<size_t>(NUM_OF_RGB) << ((data[GIF_SCREEN_FLAGS_OFFSET] & 0x07) + 1);
    }
    uint8_t control = 0;
    uint16_t delay = 0;
    while (offset < data.size()) {
        uint8_t block = data[offset++];
        if (block == 0x3B) {
            return frames;
        }
        if (block == 0x21 && offset < data.size()) {
            if (!ReadGifControl(data, offset, control, delay)) {
                return {};
            }
            continue;
        }
        GifFrameDescription frame {};
        frame.control = control;
        frame.delay = delay;
        if (block != 0x2C || !ReadGifImage(data, offset, frame)) {
            return {};
        }
        frames.push_back(frame);
        control = 0;
        delay = 0;
    }
    return {};
}

std::unique_ptr<PixelMap> MakeGifPixels(int32_t width, int32_t height, const std::vector<uint32_t> &colors,
    PixelFormat format = PixelFormat::RGBA_8888)
{
    InitializationOptions opts;
    opts.size = {width, height};
    opts.pixelFormat = format;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    auto pixelMap = PixelMap::Create(opts);
    if (pixelMap == nullptr || colors.size() != static_cast<size_t>(width) * height) {
        return nullptr;
    }
    auto pixels = static_cast<uint8_t *>(pixelMap->GetWritablePixels());
    if (pixels == nullptr) {
        return nullptr;
    }
    for (int32_t y = 0; y < height; y++) {
        for (int32_t x = 0; x < width; x++) {
            uint32_t color = colors[static_cast<size_t>(y) * width + x];
            uint8_t *pixel = pixels + static_cast<size_t>(y) * pixelMap->GetRowStride() + x * GIF_RGBA_BYTES;
            pixel[format == PixelFormat::BGRA_8888 ? GIF_BLUE_OFFSET : 0] = static_cast<uint8_t>(color >> GIF_RED_SHIFT);
            pixel[1] = static_cast<uint8_t>(color >> GIF_GREEN_SHIFT);
            pixel[format == PixelFormat::BGRA_8888 ? 0 : GIF_BLUE_OFFSET] = static_cast<uint8_t>(color);
            pixel[GIF_ALPHA_OFFSET] = static_cast<uint8_t>(color >> GIF_ALPHA_SHIFT);
        }
    }
    return pixelMap;
}

std::vector<uint8_t> EncodeGif(const std::vector<PixelMap *> &pixels, PlEncodeOptions options = {},
    const GifEncodeOptions &gifOptions = {})
{
    size_t capacity = GIF_TEST_BUFFER_MARGIN;
    for (auto pixelMap : pixels) {
        capacity += pixelMap->GetByteCount() + GIF_TEST_BUFFER_MARGIN;
    }
    std::vector<uint8_t> output(capacity);
    BufferPackerStream stream(output.data(), output.size());
    GifEncoder encoder;
    if (encoder.SetGifOptions(gifOptions) != SUCCESS || encoder.StartEncode(stream, options) != SUCCESS) {
        return {};
    }
    for (auto pixelMap : pixels) {
        if (encoder.AddImage(*pixelMap) != SUCCESS) {
            return {};
        }
    }
    if (encoder.FinalizeEncode() != SUCCESS) {
        return {};
    }
    output.resize(stream.BytesWritten());
    return output;
}

void CheckGifPixels(const std::vector<uint8_t> &data, uint32_t frame,
    int32_t width, int32_t height, const std::vector<uint32_t> &expected)
{
    uint32_t error = SUCCESS;
    SourceOptions sourceOptions;
    auto source = ImageSource::CreateImageSource(data.data(), data.size(), sourceOptions, error);
    ASSERT_EQ(error, SUCCESS);
    ASSERT_NE(source, nullptr);
    DecodeOptions options;
    options.desiredPixelFormat = PixelFormat::RGBA_8888;
    auto pixelMap = source->CreatePixelMap(frame, options, error);
    ASSERT_EQ(error, SUCCESS);
    ASSERT_NE(pixelMap, nullptr);
    ASSERT_EQ(pixelMap->GetWidth(), width);
    ASSERT_EQ(pixelMap->GetHeight(), height);
    for (int32_t y = 0; y < height; y++) {
        for (int32_t x = 0; x < width; x++) {
            uint32_t color = 0;
            ASSERT_TRUE(pixelMap->GetARGB32Color(x, y, color));
            uint32_t wanted = expected[static_cast<size_t>(y) * width + x];
            if ((wanted >> GIF_ALPHA_SHIFT) == 0) {
                ASSERT_EQ(color >> GIF_ALPHA_SHIFT, 0U);
            } else {
                ASSERT_EQ(color, wanted | 0xFF000000U) << "frame=" << frame << " x=" << x << " y=" << y;
            }
        }
    }
}
} // namespace

/**
 * @tc.name: GifEncoderTest001
 * @tc.desc: Test of GifEncoder
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, GifEncoderTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "GifEncoderTest: GifEncoderTest001 start";
    auto gifEncoder = std::make_shared<GifEncoder>();
    ASSERT_NE(gifEncoder, nullptr);
    GTEST_LOG_(INFO) << "GifEncoderTest: GifEncoderTest001 end";
}

/**
 * @tc.name: StartEncode001
 * @tc.desc: Test of StartEncode
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, StartEncode001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "GifEncoderTest: StartEncode001 start";
    auto gifEncoder = std::make_shared<GifEncoder>();
    PlEncodeOptions plOpts;
    auto outputData = std::make_unique<uint8_t[]>(OUTPUT_DATA_LENGTH);
    auto stream = std::make_shared<BufferPackerStream>(outputData.get(), MAX_SIZE);
    auto result = gifEncoder->StartEncode(*stream.get(), plOpts);
    ASSERT_EQ(result, SUCCESS);
    GTEST_LOG_(INFO) << "GifEncoderTest: StartEncode001 end";
}

/**
 * @tc.name: AddImage001
 * @tc.desc: Test of AddImage
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, AddImage001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "GifEncoderTest: AddImage001 start";
    auto gifEncoder = std::make_shared<GifEncoder>();
    std::vector<uint8_t> output(OUTPUT_DATA_LENGTH);
    BufferPackerStream stream(output.data(), output.size());
    PlEncodeOptions options;
    ASSERT_EQ(gifEncoder->StartEncode(stream, options), SUCCESS);
    Media::InitializationOptions opts;
    opts.size.width = WIDTH;
    opts.size.height = HEIGHT;
    opts.editable = true;
    auto pixelMap = Media::PixelMap::Create(opts);
    auto result = gifEncoder->AddImage(*pixelMap.get());
    ASSERT_EQ(result, SUCCESS);
    GTEST_LOG_(INFO) << "GifEncoderTest: AddImage001 end";
}

/**
 * @tc.name: AddImage002
 * @tc.desc: Test of AddImage
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, AddImage002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "GifEncoderTest: AddImage002 start";
    auto gifEncoder = std::make_shared<GifEncoder>();
    std::vector<uint8_t> output(OUTPUT_DATA_LENGTH);
    BufferPackerStream stream(output.data(), output.size());
    PlEncodeOptions options;
    ASSERT_EQ(gifEncoder->StartEncode(stream, options), SUCCESS);
    Media::InitializationOptions opts;
    opts.size.width = WIDTH;
    opts.size.height = HEIGHT;
    opts.editable = true;
    auto pixelMap1 = Media::PixelMap::Create(opts);
    auto pixelMap2 = Media::PixelMap::Create(opts);
    auto result = gifEncoder->AddImage(*pixelMap1.get());
    ASSERT_EQ(result, SUCCESS);
    result = gifEncoder->AddImage(*pixelMap2.get());
    ASSERT_EQ(result, SUCCESS);
    GTEST_LOG_(INFO) << "GifEncoderTest: AddImage002 end";
}

/**
 * @tc.name: AddImage003
 * @tc.desc: pixelMaps_'s data is empty
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, AddImage003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "GifEncoderTest: AddImage003 start";
    auto gifEncoder = std::make_shared<GifEncoder>();
    std::vector<uint8_t> output(OUTPUT_DATA_LENGTH);
    BufferPackerStream stream(output.data(), output.size());
    PlEncodeOptions options;
    ASSERT_EQ(gifEncoder->StartEncode(stream, options), SUCCESS);
    Media::InitializationOptions opts;
    opts.size.width = WIDTH;
    opts.size.height = HEIGHT;
    opts.editable = true;
    auto pixelMap = Media::PixelMap::Create(opts);
    pixelMap->SetPixelsAddr(nullptr, nullptr, MAX_SIZE, AllocatorType::HEAP_ALLOC, nullptr);
    auto result = gifEncoder->AddImage(*pixelMap.get());
    ASSERT_EQ(result, ERR_IMAGE_ENCODE_FAILED);
    GTEST_LOG_(INFO) << "GifEncoderTest: AddImage003 end";
}

/**
 * @tc.name: FinalizeEncode001
 * @tc.desc: pixelMaps_ is empty
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, FinalizeEncode001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "GifEncoderTest: FinalizeEncode001 start";
    auto gifEncoder = std::make_shared<GifEncoder>();
    auto result = gifEncoder->FinalizeEncode();
    ASSERT_EQ(result, COMMON_ERR_INVALID_PARAMETER);
    GTEST_LOG_(INFO) << "GifEncoderTest: FinalizeEncode001 end";
}

/**
 * @tc.name: Write001
 * @tc.desc: Test of Write
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, Write001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "GifEncoderTest: Write001 start";
    auto gifEncoder = std::make_shared<GifEncoder>();
    PlEncodeOptions plOpts;
    auto outputData = std::make_unique<uint8_t[]>(OUTPUT_DATA_LENGTH);
    auto stream = std::make_shared<BufferPackerStream>(outputData.get(), MAX_SIZE);
    auto ret = gifEncoder->StartEncode(*stream.get(), plOpts);
    ASSERT_EQ(ret, SUCCESS);
    std::unique_ptr<uint8_t[]> rgb = std::make_unique<uint8_t[]>(MAX_SIZE);
    bool result = gifEncoder->Write(rgb.get(), MAX_SIZE);
    ASSERT_EQ(result, true);
    GTEST_LOG_(INFO) << "GifEncoderTest: Write001 end";
}

/**
 * @tc.name: FinalizeEncodeWithTransparentPixelTest001
 * @tc.desc: Test FinalizeEncode with transparent pixels
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, FinalizeEncodeWithTransparentPixelTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "GifEncoderTest: FinalizeEncodeWithTransparentPixelTest001 start";
    auto gifEncoder = std::make_shared<GifEncoder>();
    ASSERT_NE(gifEncoder, nullptr);
    
    PlEncodeOptions plOpts;
    auto outputData = std::make_unique<uint8_t[]>(OUTPUT_DATA_LENGTH);
    auto stream = std::make_shared<BufferPackerStream>(outputData.get(), OUTPUT_DATA_LENGTH);
    auto ret = gifEncoder->StartEncode(*stream.get(), plOpts);
    ASSERT_EQ(ret, SUCCESS);
    
    Media::InitializationOptions opts;
    opts.size.width = WIDTH;
    opts.size.height = HEIGHT;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    opts.editable = true;
    auto pixelMap = Media::PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    
    uint32_t* pixels = static_cast<uint32_t*>(pixelMap->GetWritablePixels());
    if (pixels != nullptr) {
        for (int i = 0; i < (WIDTH * HEIGHT / 2); i++) {
            pixels[i] = 0x00FF0000;
        }
        for (int i = (WIDTH * HEIGHT / 2); i < WIDTH * HEIGHT; i++) {
            pixels[i] = 0xFF00FF00;
        }
    }
    
    ret = gifEncoder->AddImage(*pixelMap.get());
    ASSERT_EQ(ret, SUCCESS);
    
    ret = gifEncoder->FinalizeEncode();
    ASSERT_EQ(ret, SUCCESS);
    GTEST_LOG_(INFO) << "GifEncoderTest: FinalizeEncodeWithTransparentPixelTest001 end";
}

/**
 * @tc.name: FinalizeEncodeErrorTest001
 * @tc.desc: Test FinalizeEncode error path when errorCode != SUCCESS
 *           This test ensures the error logging branch is covered
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, FinalizeEncodeErrorTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "GifEncoderTest: FinalizeEncodeErrorTest001 start";
    auto gifEncoder = std::make_shared<GifEncoder>();
    ASSERT_NE(gifEncoder, nullptr);
    
    PlEncodeOptions plOpts;
    auto outputData = std::make_unique<uint8_t[]>(SMALL_BUFFER_SIZE);
    auto stream = std::make_shared<BufferPackerStream>(outputData.get(), SMALL_BUFFER_SIZE);
    auto ret = gifEncoder->StartEncode(*stream.get(), plOpts);
    ASSERT_EQ(ret, SUCCESS);
    
    Media::InitializationOptions opts;
    opts.size.width = LARGE_WIDTH;
    opts.size.height = LARGE_HEIGHT;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    opts.editable = true;
    auto pixelMap = Media::PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    
    ret = gifEncoder->AddImage(*pixelMap.get());
    ASSERT_EQ(ret, SUCCESS);
    
    gifEncoder->FinalizeEncode();
    GTEST_LOG_(INFO) << "GifEncoderTest: FinalizeEncodeErrorTest001 end";
}

/**
 * @tc.name: BuildColorSubdivMapSuccessTest001
 * @tc.desc: Test BuildColorSubdivMap success path
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, BuildColorSubdivMapSuccessTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "GifEncoderTest: BuildColorSubdivMapSuccessTest001 start";
    GifQuantizer quantizer;

    ColorSubdivMap colorSubdivMap[COLOR_SUBDIVMAP_SIZE];
    uint32_t colorSubdivMapSize = 1;

    std::fill(std::begin(colorSubdivMap), std::end(colorSubdivMap), ColorSubdivMap{});
    colorSubdivMap[0].colorNum = COLOR_NUM;
    colorSubdivMap[0].pixelNum = COLOR_PIXEL_NUM;

    uint32_t ret = quantizer.BuildColorSubdivMap(colorSubdivMap, &colorSubdivMapSize, 256);
    ASSERT_EQ(ret, SUCCESS);
    GTEST_LOG_(INFO) << "GifEncoderTest: BuildColorSubdivMapSuccessTest001 end";
}

/**
 * @tc.name: LZWEncodeFailureTest001
 * @tc.desc: Test LZWEncode failure in LZWEncodeFrame
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, LZWEncodeFailureTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "GifEncoderTest: LZWEncodeFailureTest001 start";
    GifLzwEncoder lzw;


    std::unique_ptr<uint8_t[]> outputBuffer = std::make_unique<uint8_t[]>(TEST_WIDTH_10X10 * TEST_HEIGHT_10X10);

    ASSERT_EQ(lzw.Reset(8), SUCCESS);
    GifByteBuffer compressed;

    uint32_t ret = lzw.EncodeFrame(outputBuffer.get(), TEST_WIDTH_10X10, TEST_HEIGHT_10X10,
        0, 8, false, compressed, ENCODE_BUFFER_10);
    ASSERT_EQ(ret, ERR_IMAGE_ENCODE_FAILED);
    GTEST_LOG_(INFO) << "GifEncoderTest: LZWEncodeFailureTest001 end";
}

/**
 * @tc.name: LZWWriteOutEofCodeFailureTest001
 * @tc.desc: Test LZWWriteOut eofCode failure
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, LZWWriteOutEofCodeFailureTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "GifEncoderTest: LZWWriteOutEofCodeFailureTest001 start";
    GifLzwEncoder lzw;


    std::unique_ptr<uint8_t[]> outputBuffer = std::make_unique<uint8_t[]>(TEST_WIDTH_50X50 * TEST_HEIGHT_50X50);

    for (int i = 0; i < TEST_WIDTH_50X50 * TEST_HEIGHT_50X50; i++) {
        outputBuffer[i] = static_cast<uint8_t>(i % 256);
    }

    ASSERT_EQ(lzw.Reset(8), SUCCESS);
    GifByteBuffer compressed;
    uint32_t ret = lzw.EncodeFrame(outputBuffer.get(), TEST_WIDTH_50X50, TEST_HEIGHT_50X50,
        0, 8, false, compressed, ENCODE_BUFFER_5);
    ASSERT_EQ(ret, ERR_IMAGE_ENCODE_FAILED);
    GTEST_LOG_(INFO) << "GifEncoderTest: LZWWriteOutEofCodeFailureTest001 end";
}

/**
 * @tc.name: LZWWriteOutFlushCodeFailureTest001
 * @tc.desc: Test LZWWriteOut FLUSH_OUTPUT failure
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, LZWWriteOutFlushCodeFailureTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "GifEncoderTest: LZWWriteOutFlushCodeFailureTest001 start";
    GifLzwEncoder lzw;


    std::unique_ptr<uint8_t[]> outputBuffer = std::make_unique<uint8_t[]>(TEST_WIDTH_20X20 * TEST_HEIGHT_20X20);

    ASSERT_EQ(lzw.Reset(8), SUCCESS);
    GifByteBuffer compressed;
    uint32_t ret = lzw.EncodeFrame(outputBuffer.get(), TEST_WIDTH_20X20, TEST_HEIGHT_20X20,
        0, 8, false, compressed, ENCODE_BUFFER_3);
    ASSERT_EQ(ret, ERR_IMAGE_ENCODE_FAILED);
    GTEST_LOG_(INFO) << "GifEncoderTest: LZWWriteOutFlushCodeFailureTest001 end";
}

/**
 * @tc.name: LZWEncodeRunningCodeMaxTest001
 * @tc.desc: Test LZWEncode when runningCode_ >= LZ_MAX_CODE
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, LZWEncodeRunningCodeMaxTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "GifEncoderTest: LZWEncodeRunningCodeMaxTest001 start";
    GifLzwEncoder lzw;


    ASSERT_EQ(lzw.Reset(8), SUCCESS);
    GifByteBuffer compressed;

    std::unique_ptr<uint8_t[]> buffer = std::make_unique<uint8_t[]>(LARGE_DATA_LENGTH);
    for (int i = 0; i < LARGE_DATA_LENGTH; i++) {
        buffer[i] = static_cast<uint8_t>((i * 7 + 13) % 256);
    }

    uint32_t ret = lzw.Encode(buffer.get(), LARGE_DATA_LENGTH, compressed, OUTPUT_DATA_LENGTH * 10);
    ASSERT_EQ(ret, SUCCESS);
    GTEST_LOG_(INFO) << "GifEncoderTest: LZWEncodeRunningCodeMaxTest001 end";
}

/**
 * @tc.name: LZWBufferOutputFirstByteTest001
 * @tc.desc: Test LZWBufferOutput failure at first byte output
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, LZWBufferOutputFirstByteTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "GifEncoderTest: LZWBufferOutputFirstByteTest001 start";
    GifLzwEncoder lzw;


    ASSERT_EQ(lzw.Reset(8), SUCCESS);
    GifByteBuffer compressed;

    uint32_t ret = lzw.WriteCode(LZWWRITEOUT_CODE_100, compressed, ENCODE_BUFFER_1);
    ASSERT_EQ(ret, SUCCESS);
    GTEST_LOG_(INFO) << "GifEncoderTest: LZWBufferOutputFirstByteTest001 end";
}

/**
 * @tc.name: LZWBufferOutputFlushTest001
 * @tc.desc: Test LZWBufferOutput with FLUSH_OUTPUT
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, LZWBufferOutputFlushTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "GifEncoderTest: LZWBufferOutputFlushTest001 start";
    GifLzwEncoder lzw;


    ASSERT_EQ(lzw.Reset(8), SUCCESS);
    GifByteBuffer compressed;

    lzw.WriteCode(LZWWRITEOUT_CODE_50, compressed, ENCODE_BUFFER_1);
    uint32_t ret = lzw.WriteCode(FLUSH_OUTPUT_CODE, compressed, ENCODE_BUFFER_1);
    ASSERT_NE(ret, SUCCESS);
    GTEST_LOG_(INFO) << "GifEncoderTest: LZWBufferOutputFlushTest001 end";
}

/**
 * @tc.name: LZWBufferOutputSecondByteTest001
 * @tc.desc: Test LZWBufferOutput failure at second byte output
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, LZWBufferOutputSecondByteTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "GifEncoderTest: LZWBufferOutputSecondByteTest001 start";
    GifLzwEncoder lzw;


    ASSERT_EQ(lzw.Reset(8), SUCCESS);
    GifByteBuffer compressed;

    lzw.WriteCode(LZWWRITEOUT_CODE_100, compressed, ENCODE_BUFFER_2);
    uint32_t ret = lzw.WriteCode(LZWWRITEOUT_CODE_200, compressed, ENCODE_BUFFER_2);
    ASSERT_EQ(ret, SUCCESS);
    GTEST_LOG_(INFO) << "GifEncoderTest: LZWBufferOutputSecondByteTest001 end";
}

/**
 * @tc.name: ExactColorsAndAdaptiveCodeSize
 * @tc.desc: Preserve all 8-bit RGB channels and select the smallest palette and LZW code size.
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, ExactColorsAndAdaptiveCodeSize, TestSize.Level3)
{
    for (uint16_t count : {1, 2, 3, 4, 16, 128, 255, 256}) {
        std::vector<uint32_t> colors(static_cast<size_t>(count) * 8);
        for (size_t i = 0; i < colors.size(); i++) {
            colors[i] = 0xFF000000U | (((i % count) * 0x010307U + 0x123457U) & 0xFFFFFFU);
        }
        auto pixels = MakeGifPixels(count, 8, colors);
        ASSERT_NE(pixels, nullptr);
        auto data = EncodeGif({pixels.get()});
        auto frames = ReadGifFrames(data);
        ASSERT_EQ(frames.size(), 1U);
        uint8_t bits = 1;
        while ((1U << bits) < count) {
            bits++;
        }
        EXPECT_EQ(frames[0].colorBits, bits);
        EXPECT_EQ(frames[0].codeBits, std::max<uint8_t>(2, bits));
        EXPECT_EQ(frames[0].control & 1, 0);
        CheckGifPixels(data, 0, count, 8, colors);
    }
    std::vector<uint32_t> white(16, 0xFFFFFFFFU);
    auto pixels = MakeGifPixels(4, 4, white);
    ASSERT_NE(pixels, nullptr);
    CheckGifPixels(EncodeGif({pixels.get()}), 0, 4, 4, white);
}

/**
 * @tc.name: TransparentPaletteDoesNotConsumeVisibleColors
 * @tc.desc: Ignore hidden RGB values, preserve 255 visible colors and support fully transparent images.
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, TransparentPaletteDoesNotConsumeVisibleColors, TestSize.Level3)
{
    std::vector<uint32_t> colors(256);
    for (uint32_t i = 0; i < 255; i++) {
        colors[i] = 0xFF000000U | (i * 0x010307U);
    }
    colors.back() = colors.front() & 0xFFFFFFU;
    auto pixels = MakeGifPixels(256, 1, colors);
    ASSERT_NE(pixels, nullptr);
    auto data = EncodeGif({pixels.get()});
    auto frames = ReadGifFrames(data);
    ASSERT_EQ(frames.size(), 1U);
    EXPECT_EQ(frames[0].colorBits, 8);
    EXPECT_NE(frames[0].control & 1, 0);
    CheckGifPixels(data, 0, 256, 1, colors);
    for (auto &color : colors) {
        color &= 0xFFFFFFU;
    }
    pixels = MakeGifPixels(256, 1, colors);
    ASSERT_NE(pixels, nullptr);
    data = EncodeGif({pixels.get()});
    frames = ReadGifFrames(data);
    ASSERT_EQ(frames.size(), 1U);
    EXPECT_EQ(frames[0].colorBits, 1);
    CheckGifPixels(data, 0, 256, 1, colors);
}

/**
 * @tc.name: QuantizedColorsKeepOriginalChannelAverages
 * @tc.desc: More than 256 input colors retain the low bits of the histogram-bin averages.
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, QuantizedColorsKeepOriginalChannelAverages, TestSize.Level3)
{
    std::vector<uint32_t> colors(512);
    std::vector<uint32_t> expected(512);
    for (uint32_t i = 0; i < colors.size(); i++) {
        uint32_t green = (i / 256) * 8 + 3;
        colors[i] = 0xFF000000U | ((i % 256) << 16) | (green << 8) | 7;
        expected[i] = 0xFF000000U | (((i % 256 & 0xF8) + 4) << 16) | (green << 8) | 7;
    }
    auto pixels = MakeGifPixels(512, 1, colors);
    ASSERT_NE(pixels, nullptr);
    CheckGifPixels(EncodeGif({pixels.get()}), 0, 512, 1, expected);
}

/**
 * @tc.name: OpaqueAnimationUsesDifferenceRectangles
 * @tc.desc: Crop changed areas while preserving frame count, delays, loop count and composited pixels.
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, OpaqueAnimationUsesDifferenceRectangles, TestSize.Level3)
{
    std::vector<uint32_t> first(16 * 12, 0xFFFFFFFFU);
    auto second = first;
    for (int y = 3; y < 6; y++) {
        for (int x = 4; x < 8; x++) {
            second[y * 16 + x] = 0xFFFF0000U;
        }
    }
    auto third = second;
    third[8 * 16 + 10] = 0xFF0000FFU;
    auto p0 = MakeGifPixels(16, 12, first);
    auto p1 = MakeGifPixels(16, 12, second);
    auto p2 = MakeGifPixels(16, 12, third);
    ASSERT_NE(p0, nullptr);
    ASSERT_NE(p1, nullptr);
    ASSERT_NE(p2, nullptr);
    PlEncodeOptions options;
    options.loop = 5;
    options.delayTimes = {3, 7, 11};
    auto data = EncodeGif({p0.get(), p1.get(), p2.get()}, options);
    auto frames = ReadGifFrames(data);
    ASSERT_EQ(frames.size(), 3U);
    EXPECT_EQ(frames[1].left, 4);
    EXPECT_EQ(frames[1].top, 3);
    EXPECT_EQ(frames[1].width, 4);
    EXPECT_EQ(frames[1].height, 3);
    EXPECT_EQ(frames[2].left, 10);
    EXPECT_EQ(frames[2].top, 8);
    EXPECT_EQ(frames[2].width, 1);
    EXPECT_EQ(frames[2].height, 1);
    CheckGifPixels(data, 0, 16, 12, first);
    CheckGifPixels(data, 1, 16, 12, second);
    CheckGifPixels(data, 2, 16, 12, third);
    uint32_t error = SUCCESS;
    SourceOptions sourceOptions;
    auto source = ImageSource::CreateImageSource(data.data(), data.size(), sourceOptions, error);
    ASSERT_NE(source, nullptr);
    auto delays = source->GetDelayTime(error);
    ASSERT_EQ(error, SUCCESS);
    ASSERT_NE(delays, nullptr);
    EXPECT_EQ(*delays, (std::vector<int32_t> {30, 70, 110}));
    int32_t loop = source->GetLoopCount(error);
    EXPECT_EQ(error, SUCCESS);
    EXPECT_EQ(loop, 5);
}

/**
 * @tc.name: DifferenceFallbackPreservesDisposalAndTransparency
 * @tc.desc: Use full frames for non-keep disposal, transparency, or a change in input dimensions.
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, DifferenceFallbackPreservesDisposalAndTransparency, TestSize.Level3)
{
    std::vector<uint32_t> first(64, 0xFFFFFFFFU);
    auto second = first;
    second[27] = 0xFFFF0000U;
    auto p0 = MakeGifPixels(8, 8, first);
    auto p1 = MakeGifPixels(8, 8, second);
    ASSERT_NE(p0, nullptr);
    ASSERT_NE(p1, nullptr);
    for (uint8_t disposal : {0, 2, 3}) {
        PlEncodeOptions options;
        options.disposalTypes = {disposal, 1};
        auto data = EncodeGif({p0.get(), p1.get()}, options);
        auto frames = ReadGifFrames(data);
        ASSERT_EQ(frames.size(), 2U);
        EXPECT_EQ(frames[0].control >> 2 & 7, disposal);
        EXPECT_EQ(frames[1].left, 0);
        EXPECT_EQ(frames[1].top, 0);
        EXPECT_EQ(frames[1].width, 8);
        EXPECT_EQ(frames[1].height, 8);
        CheckGifPixels(data, 1, 8, 8, second);
    }
    second[0] = 0;
    p1 = MakeGifPixels(8, 8, second);
    ASSERT_NE(p1, nullptr);
    auto frames = ReadGifFrames(EncodeGif({p0.get(), p1.get()}));
    ASSERT_EQ(frames.size(), 2U);
    EXPECT_EQ(frames[1].width, 8);
    EXPECT_EQ(frames[1].height, 8);
    auto small = MakeGifPixels(4, 4, std::vector<uint32_t>(16, 0xFFFFFFFFU));
    ASSERT_NE(small, nullptr);
    frames = ReadGifFrames(EncodeGif({p0.get(), small.get()}));
    ASSERT_EQ(frames.size(), 2U);
    EXPECT_EQ(frames[1].left, 0);
    EXPECT_EQ(frames[1].top, 0);
    EXPECT_EQ(frames[1].width, 4);
    EXPECT_EQ(frames[1].height, 4);
}

/**
 * @tc.name: LzwDictionaryResetsAtEveryPaletteDepth
 * @tc.desc: Decode long non-repeating index streams across code-width growth and dictionary resets.
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, LzwDictionaryResetsAtEveryPaletteDepth, TestSize.Level3)
{
    uint32_t random = 1202;
    for (uint16_t count : {2, 4, 16, 64, 256}) {
        std::vector<uint32_t> colors(256 * 64);
        for (auto &color : colors) {
            random ^= random << 13;
            random ^= random >> 17;
            random ^= random << 5;
            color = 0xFF000000U | ((random % count) * 0x010101U);
        }
        auto pixels = MakeGifPixels(256, 64, colors);
        ASSERT_NE(pixels, nullptr);
        CheckGifPixels(EncodeGif({pixels.get()}), 0, 256, 64, colors);
    }
}

/**
 * @tc.name: QuantizedDifferenceComparesEncodedColors
 * @tc.desc: Match independently encoded full frames when a pixel change modifies palette representatives.
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, QuantizedDifferenceComparesEncodedColors, TestSize.Level3)
{
    std::vector<uint32_t> first(512);
    std::vector<uint32_t> expected(512);
    for (uint32_t i = 0; i < first.size(); i++) {
        uint32_t green = (i / 256) * 8 + 3;
        first[i] = 0xFF000000U | ((i % 256) << 16) | (green << 8) | 7;
        expected[i] = 0xFF000000U | (((i % 256 & 0xF8) + 4) << 16) | (green << 8) | 7;
    }
    auto second = first;
    // The first histogram bucket's red mean changes from 4 to 3.
    second[7] = first[0];
    auto expectedSecond = expected;
    std::fill(expectedSecond.begin(), expectedSecond.begin() + 8, 0xFF030307U);
    auto p0 = MakeGifPixels(512, 1, first);
    auto p1 = MakeGifPixels(512, 1, second);
    ASSERT_NE(p0, nullptr);
    ASSERT_NE(p1, nullptr);
    auto data = EncodeGif({p0.get(), p1.get()});
    auto frames = ReadGifFrames(data);
    ASSERT_EQ(frames.size(), 2U);
    EXPECT_EQ(frames[1].left, 0);
    EXPECT_EQ(frames[1].width, 8);
    CheckGifPixels(data, 0, 512, 1, expected);
    CheckGifPixels(data, 1, 512, 1, expectedSecond);
}

/**
 * @tc.name: EncoderStateAndFailureRecovery
 * @tc.desc: Reject invalid call order, do not append another trailer, and recover only after StartEncode.
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, EncoderStateAndFailureRecovery, TestSize.Level3)
{
    auto pixels = MakeGifPixels(2, 2, std::vector<uint32_t>(4, 0xFFFFFFFFU));
    ASSERT_NE(pixels, nullptr);
    GifEncoder encoder;
    EXPECT_EQ(encoder.AddImage(*pixels), ERR_IMAGE_ENCODE_FAILED);
    uint8_t byte = 0;
    EXPECT_FALSE(encoder.Write(&byte, 1));
    std::vector<uint8_t> output(1024);
    BufferPackerStream stream(output.data(), output.size());
    PlEncodeOptions options;
    ASSERT_EQ(encoder.StartEncode(stream, options), SUCCESS);
    ASSERT_EQ(encoder.AddImage(*pixels), SUCCESS);
    ASSERT_EQ(encoder.FinalizeEncode(), SUCCESS);
    auto written = stream.BytesWritten();
    EXPECT_EQ(encoder.FinalizeEncode(), ERR_IMAGE_ENCODE_FAILED);
    EXPECT_EQ(stream.BytesWritten(), written);
    EXPECT_EQ(encoder.AddImage(*pixels), ERR_IMAGE_ENCODE_FAILED);
    BufferPackerStream shortStream(output.data(), 10);
    ASSERT_EQ(encoder.StartEncode(shortStream, options), SUCCESS);
    ASSERT_EQ(encoder.AddImage(*pixels), SUCCESS);
    EXPECT_EQ(encoder.FinalizeEncode(), ERR_IMAGE_ENCODE_FAILED);
    written = shortStream.BytesWritten();
    EXPECT_FALSE(encoder.Write(&byte, 1));
    EXPECT_EQ(shortStream.BytesWritten(), written);
    BufferPackerStream retry(output.data(), output.size());
    ASSERT_EQ(encoder.StartEncode(retry, options), SUCCESS);
    ASSERT_EQ(encoder.AddImage(*pixels), SUCCESS);
    EXPECT_EQ(encoder.FinalizeEncode(), SUCCESS);
}


/**
 * @tc.name: IdenticalFramesMergeOnlyWithCompatibleDelays
 * @tc.desc: Opt-in merging preserves total delay and keeps short delays, overflow and disposal separate.
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, IdenticalFramesMergeOnlyWithCompatibleDelays, TestSize.Level3)
{
    std::vector<uint32_t> white(16, 0xFFFFFFFFU);
    auto pixels = MakeGifPixels(4, 4, white);
    ASSERT_NE(pixels, nullptr);
    GifEncodeOptions gifOptions;
    gifOptions.mergeIdenticalFrames = true;
    PlEncodeOptions options;
    options.delayTimes = {100, 200, 300};
    auto data = EncodeGif({pixels.get(), pixels.get(), pixels.get()}, options, gifOptions);
    auto frames = ReadGifFrames(data);
    ASSERT_EQ(frames.size(), 1U);
    EXPECT_EQ(frames[0].delay, 600);
    CheckGifPixels(data, 0, 4, 4, white);
    for (const auto &delays : std::vector<std::vector<uint16_t>> {{0, 100}, {1, 100}, {65530, 10}}) {
        options.delayTimes = delays;
        frames = ReadGifFrames(EncodeGif({pixels.get(), pixels.get()}, options, gifOptions));
        ASSERT_EQ(frames.size(), 2U);
        EXPECT_EQ(frames[0].delay, delays[0]);
        EXPECT_EQ(frames[1].delay, delays[1]);
    }
    options.delayTimes = {100, 200};
    options.disposalTypes = {2, 2};
    frames = ReadGifFrames(EncodeGif({pixels.get(), pixels.get()}, options, gifOptions));
    EXPECT_EQ(frames.size(), 2U);
    auto transparent = MakeGifPixels(4, 4, std::vector<uint32_t>(16, 0));
    ASSERT_NE(transparent, nullptr);
    options.disposalTypes = {1, 1};
    frames = ReadGifFrames(EncodeGif({transparent.get(), transparent.get()}, options, gifOptions));
    EXPECT_EQ(frames.size(), 2U);
}

/**
 * @tc.name: GlobalPaletteReuseFallsBackToLocalTable
 * @tc.desc: Reuse exact global colors but keep a local palette when a later frame introduces a new color.
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, GlobalPaletteReuseFallsBackToLocalTable, TestSize.Level3)
{
    std::vector<uint32_t> first {0xFFFFFFFFU, 0xFFFF0000U, 0xFFFF0000U, 0xFFFFFFFFU};
    auto second = first;
    std::reverse(second.begin(), second.end());
    second[0] = 0xFFFF0000U;
    auto third = second;
    third[3] = 0xFF0000FFU;
    auto p0 = MakeGifPixels(2, 2, first);
    auto p1 = MakeGifPixels(2, 2, second);
    auto p2 = MakeGifPixels(2, 2, third);
    ASSERT_NE(p0, nullptr);
    ASSERT_NE(p1, nullptr);
    ASSERT_NE(p2, nullptr);
    GifEncodeOptions options;
    options.useGlobalPalette = true;
    auto data = EncodeGif({p0.get(), p1.get(), p2.get()}, {}, options);
    ASSERT_GT(data.size(), 13U);
    EXPECT_NE(data[10] & 0x80, 0);
    auto frames = ReadGifFrames(data);
    ASSERT_EQ(frames.size(), 3U);
    EXPECT_EQ(frames[0].imageFlags & 0x80, 0);
    EXPECT_EQ(frames[1].imageFlags & 0x80, 0);
    EXPECT_NE(frames[2].imageFlags & 0x80, 0);
    CheckGifPixels(data, 0, 2, 2, first);
    CheckGifPixels(data, 1, 2, 2, second);
    CheckGifPixels(data, 2, 2, 2, third);
}

/**
 * @tc.name: BufferedEncodingDoesNotBorrowInputPixels
 * @tc.desc: Encode during AddImage and safely finalize after the input PixelMap has been released.
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, BufferedEncodingDoesNotBorrowInputPixels, TestSize.Level3)
{
    std::vector<uint32_t> colors {0xFF123457U, 0xFFFFFFFFU, 0xFFABCDEFU, 0xFF123457U};
    auto pixels = MakeGifPixels(2, 2, colors, PixelFormat::BGRA_8888);
    ASSERT_NE(pixels, nullptr);
    std::vector<uint8_t> output(1024);
    BufferPackerStream stream(output.data(), output.size());
    GifEncoder encoder;
    PlEncodeOptions options;
    ASSERT_EQ(encoder.StartEncode(stream, options), SUCCESS);
    ASSERT_EQ(encoder.AddImage(*pixels), SUCCESS);
    pixels.reset();
    EXPECT_EQ(stream.BytesWritten(), 0);
    ASSERT_EQ(encoder.FinalizeEncode(), SUCCESS);
    output.resize(stream.BytesWritten());
    CheckGifPixels(output, 0, 2, 2, colors);
}

/**
 * @tc.name: StreamingRequiresCanvasAndWritesDuringAddImage
 * @tc.desc: Stream complete frames with a fixed canvas and reject frames that exceed its dimensions.
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, StreamingRequiresCanvasAndWritesDuringAddImage, TestSize.Level3)
{
    GifEncoder encoder;
    GifEncodeOptions options;
    options.streaming = true;
    EXPECT_EQ(encoder.SetGifOptions(options), ERR_IMAGE_ENCODE_FAILED);
    options.canvasWidth = 8;
    options.canvasHeight = 8;
    options.useGlobalPalette = true;
    ASSERT_EQ(encoder.SetGifOptions(options), SUCCESS);
    std::vector<uint8_t> output(2048);
    BufferPackerStream stream(output.data(), output.size());
    PlEncodeOptions encodeOptions;
    ASSERT_EQ(encoder.StartEncode(stream, encodeOptions), SUCCESS);
    std::vector<uint32_t> white(64, 0xFFFFFFFFU);
    auto pixels = MakeGifPixels(8, 8, white);
    ASSERT_NE(pixels, nullptr);
    ASSERT_EQ(encoder.AddImage(*pixels), SUCCESS);
    pixels.reset();
    EXPECT_GT(stream.BytesWritten(), 0);
    auto oversized = MakeGifPixels(9, 8, std::vector<uint32_t>(72, 0xFFFFFFFFU));
    ASSERT_NE(oversized, nullptr);
    auto written = stream.BytesWritten();
    EXPECT_EQ(encoder.AddImage(*oversized), ERR_IMAGE_ENCODE_FAILED);
    EXPECT_EQ(stream.BytesWritten(), written);
    ASSERT_EQ(encoder.FinalizeEncode(), SUCCESS);
    output.resize(stream.BytesWritten());
    CheckGifPixels(output, 0, 8, 8, white);
}

/**
 * @tc.name: QualityAndOrderedDitherAreConfigurable
 * @tc.desc: Limit the quantized color budget and keep the default high-quality small-palette path exact.
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, QualityAndOrderedDitherAreConfigurable, TestSize.Level3)
{
    std::vector<uint32_t> colors(64 * 32);
    for (uint32_t i = 0; i < colors.size(); i++) {
        colors[i] = 0xFF000000U | ((i % 256) << 16) | (((i / 64) * 7) << 8) | ((i * 3) & 0xFF);
    }
    auto pixels = MakeGifPixels(64, 32, colors);
    ASSERT_NE(pixels, nullptr);
    PlEncodeOptions options;
    options.quality = 20;
    GifEncodeOptions gifOptions;
    gifOptions.dither = GifDitherMode::ORDERED;
    auto data = EncodeGif({pixels.get()}, options, gifOptions);
    auto frames = ReadGifFrames(data);
    ASSERT_EQ(frames.size(), 1U);
    EXPECT_LE(frames[0].colorBits, 6);
    uint32_t error = SUCCESS;
    SourceOptions sourceOptions;
    auto source = ImageSource::CreateImageSource(data.data(), data.size(), sourceOptions, error);
    ASSERT_NE(source, nullptr);
    DecodeOptions decodeOptions;
    auto decoded = source->CreatePixelMap(decodeOptions, error);
    ASSERT_EQ(error, SUCCESS);
    ASSERT_NE(decoded, nullptr);
    EXPECT_EQ(decoded->GetWidth(), 64);
    EXPECT_EQ(decoded->GetHeight(), 32);
}

/**
 * @tc.name: InterlacedFramesKeepRowOrder
 * @tc.desc: Write the four GIF interlace passes and recover the original row colors and dimensions.
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, InterlacedFramesKeepRowOrder, TestSize.Level3)
{
    std::vector<uint32_t> colors(17 * 19);
    for (uint32_t y = 0; y < 19; y++) {
        std::fill(colors.begin() + y * 17, colors.begin() + (y + 1) * 17, 0xFF000000U | (y * 0x010307U));
    }
    auto pixels = MakeGifPixels(17, 19, colors);
    ASSERT_NE(pixels, nullptr);
    GifEncodeOptions options;
    options.interlaced = true;
    auto data = EncodeGif({pixels.get()}, {}, options);
    auto frames = ReadGifFrames(data);
    ASSERT_EQ(frames.size(), 1U);
    EXPECT_NE(frames[0].imageFlags & 0x40, 0);
    CheckGifPixels(data, 0, 17, 19, colors);
}

/**
 * @tc.name: ExtensionsKeepSubBlockAndXmpFraming
 * @tc.desc: Add long comments, binary application data and a raw UTF-8 XMP packet before image data.
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, ExtensionsKeepSubBlockAndXmpFraming, TestSize.Level3)
{
    GifEncodeOptions options;
    options.comment.assign(600, 'c');
    options.xmp = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF "
        "xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\"/></x:xmpmeta>";
    GifApplicationExtension extension;
    const std::string identifier = "OHOSTEST001";
    std::copy(identifier.begin(), identifier.end(), extension.identifier.begin());
    extension.data.resize(600);
    for (size_t i = 0; i < extension.data.size(); i++) {
        extension.data[i] = static_cast<uint8_t>(i);
    }
    options.applicationExtensions.push_back(extension);
    std::vector<uint32_t> white(4, 0xFFFFFFFFU);
    auto pixels = MakeGifPixels(2, 2, white);
    ASSERT_NE(pixels, nullptr);
    auto data = EncodeGif({pixels.get()}, {}, options);
    auto packet = std::search(data.begin(), data.end(), options.xmp.begin(), options.xmp.end());
    ASSERT_NE(packet, data.end());
    ASSERT_GE(static_cast<size_t>(data.end() - packet), options.xmp.size() + 258);
    auto trailer = packet + options.xmp.size();
    EXPECT_EQ(trailer[0], 1);
    EXPECT_EQ(trailer[1], 255);
    EXPECT_EQ(trailer[256], 0);
    EXPECT_EQ(trailer[257], 0);
    auto frames = ReadGifFrames(data);
    ASSERT_EQ(frames.size(), 1U);
    CheckGifPixels(data, 0, 2, 2, white);
}

/**
 * @tc.name: InvalidExtensionOptionsDoNotStartEncoding
 * @tc.desc: Reject oversized metadata, malformed UTF-8 and reserved application identifiers.
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, InvalidExtensionOptionsDoNotStartEncoding, TestSize.Level3)
{
    GifEncoder encoder;
    GifEncodeOptions options;
    options.comment.assign(1024 * 1024 + 1, 'c');
    EXPECT_EQ(encoder.SetGifOptions(options), ERR_IMAGE_ENCODE_FAILED);
    options = {};
    options.xmp.assign("\xC0\xAF", 2);
    EXPECT_EQ(encoder.SetGifOptions(options), ERR_IMAGE_ENCODE_FAILED);
    options.xmp.assign("a\0b", 3);
    EXPECT_EQ(encoder.SetGifOptions(options), ERR_IMAGE_ENCODE_FAILED);
    options = {};
    GifApplicationExtension extension;
    const std::string identifier = "NETSCAPE2.0";
    std::copy(identifier.begin(), identifier.end(), extension.identifier.begin());
    options.applicationExtensions.push_back(extension);
    EXPECT_EQ(encoder.SetGifOptions(options), ERR_IMAGE_ENCODE_FAILED);
    options = {};
    options.dither = static_cast<GifDitherMode>(255);
    EXPECT_EQ(encoder.SetGifOptions(options), ERR_IMAGE_ENCODE_FAILED);
}

/**
 * @tc.name: BufferedFrameBudgetFailureCanRestart
 * @tc.desc: Reject a frame that exceeds the queue budget and restart with the default unlimited policy.
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, BufferedFrameBudgetFailureCanRestart, TestSize.Level3)
{
    const std::vector<uint32_t> colors(4, 0xFF123456U);
    auto pixels = MakeGifPixels(2, 2, colors);
    ASSERT_NE(pixels, nullptr);
    GifEncoder encoder;
    GifEncodeOptions options;
    options.maxBufferedBytes = 1;
    ASSERT_EQ(encoder.SetGifOptions(options), SUCCESS);
    std::vector<uint8_t> output(1024);
    BufferPackerStream stream(output.data(), output.size());
    PlEncodeOptions encodeOptions;
    ASSERT_EQ(encoder.StartEncode(stream, encodeOptions), SUCCESS);
    EXPECT_EQ(encoder.AddImage(*pixels), ERR_IMAGE_ENCODE_FAILED);
    EXPECT_EQ(encoder.AddImage(*pixels), ERR_IMAGE_ENCODE_FAILED);

    ASSERT_EQ(encoder.SetGifOptions({}), SUCCESS);
    BufferPackerStream retry(output.data(), output.size());
    ASSERT_EQ(encoder.StartEncode(retry, encodeOptions), SUCCESS);
    ASSERT_EQ(encoder.AddImage(*pixels), SUCCESS);
    ASSERT_EQ(encoder.FinalizeEncode(), SUCCESS);
    output.resize(retry.BytesWritten());
    ASSERT_EQ(ReadGifFrames(output).size(), 1U);
    CheckGifPixels(output, 0, 2, 2, colors);
}

/**
 * @tc.name: FrameByteBudgetFailureCanRestart
 * @tc.desc: Reject LZW output beyond its budget and encode correctly after selecting a sufficient budget.
 * @tc.type: FUNC
 */
HWTEST_F(GifEncoderTest, FrameByteBudgetFailureCanRestart, TestSize.Level3)
{
    const std::vector<uint32_t> colors {0xFF123456U, 0xFFABCDEFU, 0xFF654321U, 0xFFFEDCBAU};
    auto pixels = MakeGifPixels(2, 2, colors);
    ASSERT_NE(pixels, nullptr);
    GifEncoder encoder;
    GifEncodeOptions options;
    options.maxFrameBytes = 1;
    ASSERT_EQ(encoder.SetGifOptions(options), SUCCESS);
    std::vector<uint8_t> output(1024);
    BufferPackerStream stream(output.data(), output.size());
    PlEncodeOptions encodeOptions;
    ASSERT_EQ(encoder.StartEncode(stream, encodeOptions), SUCCESS);
    EXPECT_EQ(encoder.AddImage(*pixels), ERR_IMAGE_ENCODE_FAILED);

    options.maxFrameBytes = 64;
    ASSERT_EQ(encoder.SetGifOptions(options), SUCCESS);
    BufferPackerStream retry(output.data(), output.size());
    ASSERT_EQ(encoder.StartEncode(retry, encodeOptions), SUCCESS);
    ASSERT_EQ(encoder.AddImage(*pixels), SUCCESS);
    ASSERT_EQ(encoder.FinalizeEncode(), SUCCESS);
    output.resize(retry.BytesWritten());
    ASSERT_EQ(ReadGifFrames(output).size(), 1U);
    CheckGifPixels(output, 0, 2, 2, colors);
}

}
}
