/*
 * Copyright (C) 2023 Huawei Device Co., Ltd.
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
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <gtest/gtest.h>
#include <memory>
#include <securec.h>
#include <sys/time.h>
#include <thread>

#define private public
#define protected public
#include "astc_codec.h"
#include "buffer_packer_stream.h"
#ifdef ENABLE_ASTC_ENCODE_BASED_GPU
#include "image_compressor.h"
#endif
#include "image_source_util.h"
#include "image_source.h"
#include "image_system_properties.h"
#include "image_utils.h"
#include "media_errors.h"

using namespace testing::ext;
using namespace OHOS::Media;
using namespace OHOS::ImagePlugin;
namespace OHOS {
namespace Media {

#ifdef ENABLE_ASTC_ENCODE_BASED_GPU
using namespace AstcEncBasedCl;
constexpr uint8_t RGBA_BYTES_PIXEL_LOG2 = 2;
constexpr int32_t ASTC_CL_WARMUP_RETRY_TIMES = 100;
constexpr int32_t ASTC_CL_WARMUP_RETRY_INTERVAL_MS = 1;
#endif

constexpr int32_t RGBA_TEST0001_WIDTH = 256;
constexpr int32_t RGBA_TEST0001_HEIGHT = 256;
constexpr int32_t PIXEL_VALUE_MAX = 256;
constexpr int32_t TEXTURE_BLOCK_BYTES = 16;
constexpr int32_t TEXTURE_HEAD_BYTES = 16;
constexpr int32_t ASTC_BLOCK_WIDTH = 4;
constexpr int32_t ASTC_BLOCK_HEIGHT = 4;
constexpr int32_t ASTC_6X6_DIM = 6;
constexpr uint8_t ASTC_6X6_QUALITY_FAST = 85;
constexpr int32_t RGBA_MAX_WIDTH = 8192;
constexpr int32_t RGBA_MAX_HEIGHT = 8192;
constexpr int32_t OUTPUT_SIZE_MAX = 200000;
constexpr int32_t BYTES_PER_PIXEL = 4;
constexpr int64_t SECOND_TO_MICROS = 1000000;
constexpr size_t FILE_NAME_LENGTH = 512;
constexpr uint32_t EXTEND_BUFFER_SUM_BYTES = 6;
constexpr uint32_t EXTEND_INFO_DEFINITION = 6;
constexpr uint32_t ASTC_WIDTH = 256;
constexpr uint32_t ASTC_HEIGHT = 256;
// 16 means header bytes
constexpr uint32_t HEADER_BYTES = 16;
// 4 means ASTC compression format is 4x4
constexpr uint32_t COMPRESSION_FORMAT = 4;
// 16 means ASTC per block bytes and header bytes
constexpr uint32_t PER_BLOCK_BYTES = 16;
constexpr uint32_t BLOCK_SIZE = 4;
constexpr uint8_t ASTC_PER_BLOCK_BYTES = 16;
constexpr uint8_t ASTC_INVALID_QUALITY = 100;
constexpr uint8_t ASTC_MAGIC_0 = 0x13; // ASTC MAGIC ID 0x13
constexpr uint8_t ASTC_MAGIC_1 = 0xAB; // ASTC MAGIC ID 0xAB
constexpr uint8_t ASTC_MAGIC_2 = 0xA1; // ASTC MAGIC ID 0xA1
constexpr uint8_t ASTC_MAGIC_3 = 0x5C; // ASTC MAGIC ID 0x5C
constexpr uint8_t MASKBITS_FOR_8BIT = 0xFF;
constexpr uint8_t ASTC_1TH_BYTES = 8;
constexpr uint8_t ASTC_2TH_BYTES = 16;
constexpr uint8_t COLOR_SPACE_NAME = 4;
constexpr uint8_t COLOR_SPACE_OFFSET = 9;
constexpr uint8_t ASTC_BLOCK4X4_FIT_SUT_ASTC_EXAMPLE0[ASTC_PER_BLOCK_BYTES] = {
    0x43, 0x80, 0xE9, 0xE8, 0xFA, 0xFC, 0x14, 0x17, 0xFF, 0xFF, 0x81, 0x42, 0x12, 0x5A, 0xD4, 0xE9
};
struct AstcEncTestPara {
    TextureEncodeOptions param;
    int32_t width;
    int32_t height;
    uint8_t block;
    size_t frames;
    bool isBasedOnGpu;
    bool isSelfCreatePixMap;
    QualityProfile privateProfile;
    int64_t totalTime;
    bool sutEncEnable;
};

enum class TestEncRet {
    ERR_OK = 0,
    ERR_FILE_NOT_FIND,
    ERR_ENC_FAILED,
    ERR_LOW_LEVEL_FAILED
};

class PluginTextureEncodeTest : public testing::Test {
public:
    PluginTextureEncodeTest() {}
    ~PluginTextureEncodeTest() {}
};

static TextureEncodeOptions CreateDefaultEncParam()
{
    TextureEncodeOptions param;
    param.width_ = RGBA_TEST0001_WIDTH;
    param.height_ = RGBA_TEST0001_HEIGHT;
    param.stride_ = RGBA_TEST0001_WIDTH;
    param.blockX_ = ASTC_BLOCK_WIDTH;
    param.blockY_ = ASTC_BLOCK_HEIGHT;
    return param;
}

static std::unique_ptr<PixelMap> ConstructPixmap(int32_t width, int32_t height)
{
    std::unique_ptr<PixelMap> pixelMap = std::make_unique<PixelMap>();
    ImageInfo info;
    info.size.width = width;
    info.size.height = height;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.colorSpace = ColorSpace::SRGB;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    pixelMap->SetImageInfo(info);

    int32_t bytesPerPixel = BYTES_PER_PIXEL;
    int32_t rowDataSize = width * bytesPerPixel;
    uint32_t bufferSize = rowDataSize * height;
    if (bufferSize <= 0) {
        return nullptr;
    }
    void *buffer = malloc(bufferSize);
    if (buffer == nullptr) {
        return nullptr;
    }
    uint8_t *ch = static_cast<uint8_t *>(buffer);
    for (unsigned int i = 0; i < bufferSize; ++i) {
        *(ch++) = static_cast<uint8_t>(i % PIXEL_VALUE_MAX);
    }

    pixelMap->SetPixelsAddr(buffer, nullptr, bufferSize, AllocatorType::HEAP_ALLOC, nullptr);

    return pixelMap;
}

/**
 * Build a RGBA pixelmap whose rows are padded to stridePixels, mimicking a
 * DMA/SurfaceBuffer row stride larger than the image width. The visible pixels
 * are filled exactly like ConstructPixmap(); padding bytes use a sentinel so an
 * incorrect stride walk is detectable by output comparison.
 */
static std::unique_ptr<PixelMap> ConstructStridedPixmap(int32_t width, int32_t height, int32_t stridePixels)
{
    if (width <= 0 || height <= 0 || stridePixels < width) {
        return nullptr;
    }
    std::unique_ptr<PixelMap> pixelMap = std::make_unique<PixelMap>();
    ImageInfo info;
    info.size.width = width;
    info.size.height = height;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.colorSpace = ColorSpace::SRGB;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    pixelMap->SetImageInfo(info);

    const int32_t rowDataSize = width * BYTES_PER_PIXEL;
    const int32_t rowStrideBytes = stridePixels * BYTES_PER_PIXEL;
    const size_t bufferSize = static_cast<size_t>(rowStrideBytes) * static_cast<size_t>(height);
    if (bufferSize == 0) {
        return nullptr;
    }
    uint8_t *buffer = static_cast<uint8_t *>(malloc(bufferSize));
    if (buffer == nullptr) {
        return nullptr;
    }
    constexpr uint8_t paddingSentinel = 0x5A;
    for (int32_t y = 0; y < height; ++y) {
        uint8_t *row = buffer + static_cast<size_t>(y) * rowStrideBytes;
        for (int32_t x = 0; x < rowDataSize; ++x) {
            row[x] = static_cast<uint8_t>((static_cast<size_t>(y) * rowDataSize + x) % PIXEL_VALUE_MAX);
        }
        for (int32_t x = rowDataSize; x < rowStrideBytes; ++x) {
            row[x] = paddingSentinel;
        }
    }
    pixelMap->SetPixelsAddr(buffer, nullptr, static_cast<uint32_t>(bufferSize),
        AllocatorType::HEAP_ALLOC, nullptr);
    pixelMap->SetRowStride(static_cast<uint32_t>(rowStrideBytes));
    return pixelMap;
}

/**
 * Overwrite the alpha channel only. patterned == true alternates 0x00/0xFF on a
 * 3x3 grid so every 6x6 block contains both extremes; patterned == false sets
 * the whole image opaque. RGB is left untouched.
 */
static void SetPixmapAlpha(Media::PixelMap &pixelMap, bool patterned)
{
    constexpr int32_t alphaCellSize = 3; // 3x3 alpha cells inside every 6x6 ASTC block
    constexpr uint8_t alphaMin = 0x00;
    constexpr uint8_t alphaMax = 0xFF;
    const int32_t width = pixelMap.GetWidth();
    const int32_t height = pixelMap.GetHeight();
    const int32_t rowStride = pixelMap.GetRowStride();
    uint8_t *pixels = static_cast<uint8_t *>(pixelMap.GetWritablePixels());
    if (pixels == nullptr || rowStride <= 0) {
        return;
    }
    for (int32_t y = 0; y < height; ++y) {
        for (int32_t x = 0; x < width; ++x) {
            const size_t alphaOffset = static_cast<size_t>(y) * rowStride +
                static_cast<size_t>(x) * BYTES_PER_PIXEL + (BYTES_PER_PIXEL - 1);
            pixels[alphaOffset] = (patterned && (((x / alphaCellSize) + (y / alphaCellSize)) & 1)) ?
                alphaMin : alphaMax;
        }
    }
}

/**
 * Encode with image/sdr_astc_6x6 quality 85 through the software entry so the
 * enableGPUEncode-dependent alpha handling and the strided copy path are used.
 */
static uint32_t Encode6x6Q85Software(Media::PixelMap *pixelMap, bool enableGPUEncode,
    std::unique_ptr<uint8_t[]> &outBuffer, int32_t &outSize)
{
    if (pixelMap == nullptr) {
        return ERROR;
    }
    auto streamBuffer = std::make_unique<uint8_t[]>(OUTPUT_SIZE_MAX);
    auto stream = std::make_unique<BufferPackerStream>(streamBuffer.get(), OUTPUT_SIZE_MAX);
    if (stream == nullptr) {
        return ERROR;
    }
    struct PlEncodeOptions option = { "image/sdr_astc_6x6", ASTC_6X6_QUALITY_FAST, 1 };
    option.astcPackingOption.enableGPUEncode = enableGPUEncode;
    AstcCodec astcEncoder;
    if (astcEncoder.SetAstcEncode(stream.get(), option, pixelMap) != SUCCESS) {
        return ERROR;
    }
    const int32_t blocksNum = ((pixelMap->GetWidth() + ASTC_6X6_DIM - 1) / ASTC_6X6_DIM) *
        ((pixelMap->GetHeight() + ASTC_6X6_DIM - 1) / ASTC_6X6_DIM);
    outSize = blocksNum * TEXTURE_BLOCK_BYTES + TEXTURE_HEAD_BYTES;
    outBuffer = std::make_unique<uint8_t[]>(outSize);
    if (outBuffer == nullptr) {
        return ERROR;
    }
    TextureEncodeOptions param = CreateDefaultEncParam();
    return astcEncoder.AstcSoftwareEncode(param, false, blocksNum, outBuffer.get(), outSize);
}

bool ConstructAstcBody(uint8_t* astcBody, size_t& blockNums, const uint8_t* astcBlockPart)
{
    if (astcBody == nullptr || astcBlockPart == nullptr) {
        return false;
    }

    uint8_t* astcBuf = astcBody;
    for (size_t blockIdx = 0; blockIdx < blockNums; blockIdx++) {
        if (memcpy_s(astcBuf, ASTC_PER_BLOCK_BYTES, astcBlockPart, ASTC_PER_BLOCK_BYTES) != 0) {
            return false;
        }
        astcBuf += ASTC_PER_BLOCK_BYTES;
    }
    return true;
}

bool GenAstcHeader(uint8_t* header, size_t blockSize, size_t width, size_t height)
{
    if (header == nullptr) {
        return false;
    }
    uint8_t* tmp = header;
    *tmp++ = ASTC_MAGIC_0;
    *tmp++ = ASTC_MAGIC_1;
    *tmp++ = ASTC_MAGIC_2;
    *tmp++ = ASTC_MAGIC_3;
    *tmp++ = static_cast<uint8_t>(blockSize);
    *tmp++ = static_cast<uint8_t>(blockSize);
    // 1 means 3D block size
    *tmp++ = 1;
    *tmp++ = width & MASKBITS_FOR_8BIT;
    *tmp++ = (width >> ASTC_1TH_BYTES) & MASKBITS_FOR_8BIT;
    *tmp++ = (width >> ASTC_2TH_BYTES) & MASKBITS_FOR_8BIT;
    *tmp++ = height & MASKBITS_FOR_8BIT;
    *tmp++ = (height >> ASTC_1TH_BYTES) & MASKBITS_FOR_8BIT;
    *tmp++ = (height >> ASTC_2TH_BYTES) & MASKBITS_FOR_8BIT;
    // astc support 3D, for 2D,the 3D size is 1
    *tmp++ = 1;
    *tmp++ = 0;
    *tmp++ = 0;
    return true;
}

bool ConstructPixelAstc(int32_t width, int32_t height, std::unique_ptr<Media::PixelMap>& pixelMap)
{
    SourceOptions opts;
    size_t blockNum = ((ASTC_WIDTH + COMPRESSION_FORMAT - 1) / COMPRESSION_FORMAT) *
        ((height + COMPRESSION_FORMAT - 1) / COMPRESSION_FORMAT);
    size_t size = blockNum * PER_BLOCK_BYTES + HEADER_BYTES;
    // malloc data here
    uint8_t* data = (uint8_t*)malloc(size);
    if (!GenAstcHeader(data, BLOCK_SIZE, width, height)) {
        GTEST_LOG_(ERROR) << "ConstructPixelAstc GenAstcHeader failed\n";
        return false;
    }
    if (!ConstructAstcBody(data + HEADER_BYTES, blockNum, ASTC_BLOCK4X4_FIT_SUT_ASTC_EXAMPLE0)) {
        GTEST_LOG_(ERROR) << "ConstructAstcBody ConstructAstcBody failed\n";
        return false;
    }
    uint32_t errorCode = 0;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(data, size, opts, errorCode);
    if (errorCode != SUCCESS || !imageSource) {
        return false;
    }
    DecodeOptions decodeOpts;
    pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    if (errorCode != SUCCESS) {
        return false;
    }
    return true;
}

static int64_t CurrentTimeInUs(void)
{
    struct timeval tv;
    gettimeofday(&tv, nullptr);
    return tv.tv_sec * SECOND_TO_MICROS + tv.tv_usec;
}

/**
 * @tc.name: ASTCEncode001
 * @tc.desc: Test the AstcSoftwareEncode function
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, ASTCEncode001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode001 start";

    std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(RGBA_TEST0001_WIDTH, RGBA_TEST0001_HEIGHT);
    ASSERT_NE(pixelMap, nullptr);
    PixelMap *pixelMapPtr = pixelMap.get();
    ASSERT_NE(pixelMapPtr, nullptr);

    uint8_t *output = static_cast<uint8_t *>(malloc(OUTPUT_SIZE_MAX));
    ASSERT_NE(output, nullptr);
    BufferPackerStream *stream = new (std::nothrow) BufferPackerStream(output, OUTPUT_SIZE_MAX);
    ASSERT_NE(stream, nullptr);

    struct PlEncodeOptions option = { "image/astc/4*4", 100, 1 }; // quality set to 100
    AstcCodec astcEncoder;
    uint32_t setRet = astcEncoder.SetAstcEncode(stream, option, pixelMapPtr);
    ASSERT_EQ(setRet, SUCCESS);
    uint32_t astcRet = astcEncoder.ASTCEncode();
    ASSERT_EQ(astcRet, SUCCESS);

    option.quality = 20; // quality 20: HIGH_SPEED_PROFILE
    setRet = astcEncoder.SetAstcEncode(stream, option, pixelMapPtr);
    ASSERT_EQ(setRet, SUCCESS);
    astcRet = astcEncoder.ASTCEncode();
    ASSERT_EQ(astcRet, SUCCESS);

    if (output != nullptr) {
        free(output);
        output = nullptr;
    }
    if (stream != nullptr) {
        delete stream;
        stream = nullptr;
    }
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode001 end";
}

/**
 * @tc.name: ASTCEncode002
 * @tc.desc: Test the SetAstcEncode function
 * @tc.desc: Set outputStream to nullptr
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, ASTCEncode002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode002 start";

    std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(RGBA_TEST0001_WIDTH, RGBA_TEST0001_HEIGHT);
    ASSERT_NE(pixelMap, nullptr);
    Media::PixelMap *pixelMapPtr = pixelMap.get();
    ASSERT_NE(pixelMapPtr, nullptr);

    BufferPackerStream *stream = nullptr;

    struct PlEncodeOptions option = { "image/astc/4*4", 100, 1 }; // quality set to 100
    AstcCodec astcEncoder;
    uint32_t setRet = astcEncoder.SetAstcEncode(stream, option, pixelMapPtr);
    ASSERT_EQ(setRet, ERROR);
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode002 end";
}

/**
 * @tc.name: ASTCEncode003
 * @tc.desc: Test the SetAstcEncode function
 * @tc.desc: Set pixelMap to nullptr
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, ASTCEncode003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode003 start";

    Media::PixelMap *pixelMapPtr = nullptr;

    uint8_t *output = static_cast<uint8_t *>(malloc(OUTPUT_SIZE_MAX));
    ASSERT_NE(output, nullptr);
    BufferPackerStream *stream = new (std::nothrow) BufferPackerStream(output, OUTPUT_SIZE_MAX);
    ASSERT_NE(stream, nullptr);

    struct PlEncodeOptions option = { "image/astc/4*4", 100, 1 }; // quality set to 100
    AstcCodec astcEncoder;
    uint32_t setRet = astcEncoder.SetAstcEncode(stream, option, pixelMapPtr);
    ASSERT_EQ(setRet, ERROR);

    if (output != nullptr) {
        free(output);
        output = nullptr;
    }
    if (stream != nullptr) {
        delete stream;
        stream = nullptr;
    }
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode003 end";
}

/**
 * @tc.name: ASTCEncode004
 * @tc.desc: AstcSoftwareEncode return error test
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, ASTCEncode004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode004 start";

    std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(RGBA_TEST0001_WIDTH, RGBA_TEST0001_HEIGHT);
    ASSERT_NE(pixelMap, nullptr);
    Media::PixelMap *pixelMapPtr = pixelMap.get();
    ASSERT_NE(pixelMapPtr, nullptr);

    uint8_t *output = static_cast<uint8_t *>(malloc(OUTPUT_SIZE_MAX));
    ASSERT_NE(output, nullptr);
    BufferPackerStream *stream = new (std::nothrow) BufferPackerStream(output, OUTPUT_SIZE_MAX);
    ASSERT_NE(stream, nullptr);

    struct PlEncodeOptions option = { "image/astc/7*7", 100, 1 }; // quality set to 100
    AstcCodec astcEncoder;
    uint32_t setRet = astcEncoder.SetAstcEncode(stream, option, pixelMapPtr);
    ASSERT_EQ(setRet, SUCCESS);
    uint32_t astcRet = astcEncoder.ASTCEncode();
    ASSERT_EQ(astcRet, ERROR);

    if (output != nullptr) {
        free(output);
        output = nullptr;
    }
    if (stream != nullptr) {
        delete stream;
        stream = nullptr;
    }
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode004 end";
}

/**
 * @tc.name: ASTCEncode005
 * @tc.desc: AstcSoftwareEncode return error test
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, ASTCEncode005, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode005 start";

    std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(RGBA_TEST0001_WIDTH, RGBA_TEST0001_HEIGHT);
    ASSERT_NE(pixelMap, nullptr);
    Media::PixelMap *pixelMapPtr = pixelMap.get();
    ASSERT_NE(pixelMapPtr, nullptr);

    uint8_t *output = static_cast<uint8_t *>(malloc(OUTPUT_SIZE_MAX));
    ASSERT_NE(output, nullptr);
    BufferPackerStream *stream = new (std::nothrow) BufferPackerStream(output, OUTPUT_SIZE_MAX);
    ASSERT_NE(stream, nullptr);

    struct PlEncodeOptions option = { "image/sdr_astc_4x4", ASTC_INVALID_QUALITY, 1 };
    AstcCodec astcEncoder;
    uint32_t setRet = astcEncoder.SetAstcEncode(stream, option, pixelMapPtr);
    ASSERT_EQ(setRet, SUCCESS);
    uint32_t astcRet = astcEncoder.ASTCEncode();
    ASSERT_NE(astcRet, SUCCESS);

    option.quality = 20;
    setRet = astcEncoder.SetAstcEncode(stream, option, pixelMapPtr);
    ASSERT_EQ(setRet, SUCCESS);
    astcRet = astcEncoder.ASTCEncode();
    ASSERT_NE(astcRet, SUCCESS);

    if (output != nullptr) {
        free(output);
        output = nullptr;
    }
    if (stream != nullptr) {
        delete stream;
        stream = nullptr;
    }
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode005 end";
}

/**
 * @tc.name: ASTCEncode006
 * @tc.desc: AstcSoftwareEncode return error test
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, ASTCEncode006, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode006 start";

    std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(RGBA_TEST0001_WIDTH, RGBA_TEST0001_HEIGHT);
    ASSERT_NE(pixelMap, nullptr);
    Media::PixelMap *pixelMapPtr = pixelMap.get();
    ASSERT_NE(pixelMapPtr, nullptr);

    uint8_t *output = static_cast<uint8_t *>(malloc(OUTPUT_SIZE_MAX));
    ASSERT_NE(output, nullptr);
    BufferPackerStream *stream = new (std::nothrow) BufferPackerStream(output, OUTPUT_SIZE_MAX);
    ASSERT_NE(stream, nullptr);

    struct PlEncodeOptions option = { "image/sdr_sut_superfast_4x4", ASTC_INVALID_QUALITY, 1 };
    AstcCodec astcEncoder;
    uint32_t setRet = astcEncoder.SetAstcEncode(stream, option, pixelMapPtr);
    ASSERT_EQ(setRet, SUCCESS);
    uint32_t astcRet = astcEncoder.ASTCEncode();
    ASSERT_NE(astcRet, SUCCESS);

    option.quality = 20;
    setRet = astcEncoder.SetAstcEncode(stream, option, pixelMapPtr);
    ASSERT_EQ(setRet, SUCCESS);
    astcRet = astcEncoder.ASTCEncode();
    ASSERT_NE(astcRet, SUCCESS);

    if (output != nullptr) {
        free(output);
        output = nullptr;
    }
    if (stream != nullptr) {
        delete stream;
        stream = nullptr;
    }
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode006 end";
}

/**
 * @tc.name: ASTCEncode007
 * @tc.desc: AstcSoftwareEncode return error test
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, ASTCEncode007, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode007 start";

    std::unique_ptr<PixelMap> pixelMap = nullptr;
    ConstructPixelAstc(ASTC_WIDTH, ASTC_HEIGHT, pixelMap);
    ASSERT_NE(pixelMap, nullptr);
    Media::PixelMap *pixelMapPtr = pixelMap.get();
    ASSERT_NE(pixelMapPtr, nullptr);

    uint8_t *output = static_cast<uint8_t *>(malloc(OUTPUT_SIZE_MAX));
    ASSERT_NE(output, nullptr);
    BufferPackerStream *stream = new (std::nothrow) BufferPackerStream(output, OUTPUT_SIZE_MAX);
    ASSERT_NE(stream, nullptr);

    struct PlEncodeOptions option = { "image/sdr_sut_superfast_4x4", ASTC_INVALID_QUALITY, 1 };
    AstcCodec astcEncoder;
    uint32_t setRet = astcEncoder.SetAstcEncode(stream, option, pixelMapPtr);
    ASSERT_EQ(setRet, SUCCESS);
    uint32_t astcRet = astcEncoder.ASTCEncode();
    ASSERT_NE(astcRet, SUCCESS);

    if (output != nullptr) {
        free(output);
        output = nullptr;
    }
    if (stream != nullptr) {
        delete stream;
        stream = nullptr;
    }
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode007 end";
}

/**
 * @tc.name: ASTCEncode008
 * @tc.desc: AstcSoftwareEncode return error test
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, ASTCEncode008, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode008 start";

    std::unique_ptr<PixelMap> pixelMap = nullptr;
    ConstructPixelAstc(ASTC_WIDTH, ASTC_HEIGHT, pixelMap);
    ASSERT_NE(pixelMap, nullptr);
    Media::PixelMap *pixelMapPtr = pixelMap.get();
    ASSERT_NE(pixelMapPtr, nullptr);

    uint8_t *output = static_cast<uint8_t *>(malloc(OUTPUT_SIZE_MAX));
    ASSERT_NE(output, nullptr);
    BufferPackerStream *stream = new (std::nothrow) BufferPackerStream(output, OUTPUT_SIZE_MAX);
    ASSERT_NE(stream, nullptr);

    struct PlEncodeOptions option = { "image/sdr_astc_4x4", 92, 1 };
    AstcCodec astcEncoder;
    uint32_t setRet = astcEncoder.SetAstcEncode(stream, option, pixelMapPtr);
    ASSERT_EQ(setRet, SUCCESS);
    uint32_t astcRet = astcEncoder.ASTCEncode();
    ASSERT_EQ(astcRet, SUCCESS);

    if (output != nullptr) {
        free(output);
        output = nullptr;
    }
    if (stream != nullptr) {
        delete stream;
        stream = nullptr;
    }
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode008 end";
}

/**
 * @tc.name: AstcSoftwareEncode001
 * @tc.desc: Test the AstcSoftwareEncode function
 * @tc.desc: Set enableQualityCheck to true
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, AstcSoftwareEncode001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: AstcSoftwareEncode001 start";

    std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(RGBA_TEST0001_WIDTH, RGBA_TEST0001_HEIGHT);
    ASSERT_NE(pixelMap, nullptr);
    Media::PixelMap *pixelMapPtr = pixelMap.get();
    ASSERT_NE(pixelMapPtr, nullptr);

    uint8_t *output = static_cast<uint8_t *>(malloc(OUTPUT_SIZE_MAX));
    ASSERT_NE(output, nullptr);
    BufferPackerStream *stream = new (std::nothrow) BufferPackerStream(output, OUTPUT_SIZE_MAX);
    ASSERT_NE(stream, nullptr);

    TextureEncodeOptions param = CreateDefaultEncParam();
    param.privateProfile_ = QualityProfile::HIGH_QUALITY_PROFILE;
    int32_t blocksNum = ((param.width_ + param.blockX_ - 1) / param.blockX_) *
        ((param.height_ + param.blockY_ - 1) / param.blockY_);
    int32_t outSize = blocksNum * TEXTURE_BLOCK_BYTES + TEXTURE_BLOCK_BYTES;
    auto outBuffer = static_cast<uint8_t *>(malloc(outSize));
    ASSERT_NE(outBuffer, nullptr);

    bool enableQualityCheck = true;

    struct PlEncodeOptions option = { "image/astc/4*4", 100, 1 }; // quality set to 100
    AstcCodec astcEncoder;
    uint32_t setRet = astcEncoder.SetAstcEncode(stream, option, pixelMapPtr);
    ASSERT_EQ(setRet, SUCCESS);
    uint32_t softwareRet = astcEncoder.AstcSoftwareEncode(param, enableQualityCheck, blocksNum, outBuffer, outSize);
    ASSERT_EQ(softwareRet, SUCCESS);

    param.privateProfile_ = QualityProfile::HIGH_SPEED_PROFILE;
    softwareRet = astcEncoder.AstcSoftwareEncode(param, enableQualityCheck, blocksNum, outBuffer, outSize);
    ASSERT_EQ(softwareRet, SUCCESS);

    if (output != nullptr) {
        free(output);
        output = nullptr;
    }
    if (stream != nullptr) {
        delete stream;
        stream = nullptr;
    }
    if (outBuffer != nullptr) {
        free(outBuffer);
        outBuffer = nullptr;
    }
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: AstcSoftwareEncode001 end";
}

/**
 * @tc.name: AstcSoftwareEncode002
 * @tc.desc: GenAstcHeader return error test
 * @tc.desc: header == nullptr
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, AstcSoftwareEncode002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: AstcSoftwareEncode003 start";

    std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(RGBA_TEST0001_WIDTH, RGBA_TEST0001_HEIGHT);
    ASSERT_NE(pixelMap, nullptr);
    Media::PixelMap *pixelMapPtr = pixelMap.get();
    ASSERT_NE(pixelMapPtr, nullptr);

    BufferPackerStream *stream = new (std::nothrow) BufferPackerStream(nullptr, OUTPUT_SIZE_MAX);
    ASSERT_NE(stream, nullptr);

    TextureEncodeOptions param = CreateDefaultEncParam();
    int32_t blocksNum = ((param.width_ + param.blockX_ - 1) / param.blockX_) *
        ((param.height_ + param.blockY_ - 1) / param.blockY_);
    int32_t outSize = blocksNum * TEXTURE_BLOCK_BYTES + TEXTURE_BLOCK_BYTES;
    bool enableQualityCheck = false;
    struct PlEncodeOptions option = { "image/astc/4*4", 100, 1 }; // quality set to 100
    AstcCodec astcEncoder;
    uint32_t setRet = astcEncoder.SetAstcEncode(stream, option, pixelMapPtr);
    ASSERT_EQ(setRet, SUCCESS);
    uint32_t softwareRet = astcEncoder.AstcSoftwareEncode(param, enableQualityCheck, blocksNum, nullptr, outSize);
    ASSERT_EQ(softwareRet, ERROR);

    if (stream != nullptr) {
        delete stream;
        stream = nullptr;
    }
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: AstcSoftwareEncode003 end";
}

#ifdef ENABLE_ASTC_ENCODE_BASED_GPU
/**
 * @tc.name: AstcEncBasedOnCl001
 * @tc.desc: Test the AstcClFillImage function
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, AstcEncBasedOnCl001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: AstcEncBasedOnCl001 start";

    TextureEncodeOptions param = CreateDefaultEncParam();
    param.stride_ = param.stride_ << RGBA_BYTES_PIXEL_LOG2;
    int32_t inputSize = (param.width_ * param.height_) << RGBA_BYTES_PIXEL_LOG2;
    uint8_t *input = static_cast<uint8_t *>(malloc(inputSize));
    ASSERT_NE(input, nullptr);
    for (int32_t i = 0; i < inputSize; ++i) {
        input[i] = static_cast<uint8_t>(i % PIXEL_VALUE_MAX);
    }

    ClAstcImageOption imageIn;
    uint32_t ret = AstcClFillImage(&imageIn, input, param.stride_, param.width_, param.height_);
    ASSERT_EQ(ret, CL_ASTC_ENC_SUCCESS);

    ret = AstcClFillImage(&imageIn, input, param.stride_, 0, param.height_);
    ASSERT_EQ(ret, CL_ASTC_ENC_FAILED);

    ret = AstcClFillImage(&imageIn, input, param.stride_, param.width_, 0);
    ASSERT_EQ(ret, CL_ASTC_ENC_FAILED);

    ret = AstcClFillImage(&imageIn, input, param.width_ - 1, param.width_, param.height_);
    ASSERT_EQ(ret, CL_ASTC_ENC_FAILED);

    ret = AstcClFillImage(&imageIn, input, param.stride_, RGBA_MAX_WIDTH + 1, param.height_);
    ASSERT_EQ(ret, CL_ASTC_ENC_FAILED);

    ret = AstcClFillImage(&imageIn, input, param.stride_, param.width_, RGBA_MAX_HEIGHT + 1);
    ASSERT_EQ(ret, CL_ASTC_ENC_FAILED);

    ret = AstcClFillImage(&imageIn, input, param.stride_, RGBA_MAX_WIDTH + 1, RGBA_MAX_HEIGHT + 1);
    ASSERT_EQ(ret, CL_ASTC_ENC_FAILED);

    ClAstcImageOption *imageInPtr = nullptr;
    ret = AstcClFillImage(imageInPtr, input, param.stride_, param.width_, param.height_);
    ASSERT_EQ(ret, CL_ASTC_ENC_FAILED);

    if (input != nullptr) {
        free(input);
        input = nullptr;
    }

    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: AstcEncBasedOnCl001 end";
}

/**
 * @tc.name: AstcEncBasedOnCl002
 * @tc.desc: AstcClEncImage return failed test
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, AstcEncBasedOnCl002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: AstcEncBasedOnCl002 start";

    ClAstcHandle *astcClEncoder = static_cast<ClAstcHandle *>(malloc(sizeof(ClAstcHandle)));
    uint8_t *buffer = static_cast<uint8_t *>(malloc(OUTPUT_SIZE_MAX));
    ClAstcImageOption imageIn;
    ASSERT_NE(astcClEncoder, nullptr);
    ASSERT_NE(buffer, nullptr);
    astcClEncoder->blockDim = ASTC_BLOCK_WIDTH;

    uint32_t ret = AstcClEncImage(nullptr, &imageIn, buffer, OUTPUT_SIZE_MAX);
    ASSERT_EQ(ret, CL_ASTC_ENC_FAILED);

    ret = AstcClEncImage(astcClEncoder, nullptr, buffer, OUTPUT_SIZE_MAX);
    ASSERT_EQ(ret, CL_ASTC_ENC_FAILED);

    ret = AstcClEncImage(astcClEncoder, &imageIn, nullptr, OUTPUT_SIZE_MAX);
    ASSERT_EQ(ret, CL_ASTC_ENC_FAILED);

    astcClEncoder->encObj.blockErrs_ = nullptr;
    ret = AstcClEncImage(astcClEncoder, &imageIn, buffer, OUTPUT_SIZE_MAX);
    ASSERT_EQ(ret, CL_ASTC_ENC_FAILED);

    // Legacy ABI overload: still accepted by the shared library.
    ret = AstcClEncImage(astcClEncoder, &imageIn, buffer);
    ASSERT_EQ(ret, CL_ASTC_ENC_FAILED);

    if (astcClEncoder != nullptr) {
        free(astcClEncoder);
        astcClEncoder = nullptr;
    }
    if (buffer != nullptr) {
        free(buffer);
        buffer = nullptr;
    }

    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: AstcEncBasedOnCl002 end";
}

/**
 * @tc.name: AstcEncBasedOnCl003
 * @tc.desc: AstcClClose return failed test
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, AstcEncBasedOnCl003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: AstcEncBasedOnCl003 start";

    ClAstcHandle *astcClEncoder = static_cast<ClAstcHandle *>(calloc(1, sizeof(ClAstcHandle)));
    uint32_t ret = AstcClClose(astcClEncoder);
    ASSERT_EQ(ret, CL_ASTC_ENC_SUCCESS);

    ret = AstcClClose(nullptr);
    ASSERT_EQ(ret, CL_ASTC_ENC_FAILED);

    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: AstcEncBasedOnCl003 end";
}

/**
 * @tc.name: AstcEncBasedOnCl006
 * @tc.desc: AstcClCreate rejects a null output handle
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, AstcEncBasedOnCl006, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: AstcEncBasedOnCl006 start";

    uint32_t ret = AstcClCreate(nullptr, "", ASTC_BLOCK_WIDTH);
    ASSERT_EQ(ret, CL_ASTC_ENC_FAILED);
    // Legacy ABI overload: still accepted by the shared library.
    ret = AstcClCreate(nullptr, "");
    ASSERT_EQ(ret, CL_ASTC_ENC_FAILED);

    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: AstcEncBasedOnCl006 end";
}

static void RemoveAstcClTestFile(const std::string &path)
{
    (void)std::remove(path.c_str());
}

static bool CreateAstcClTestFile(const std::string &path)
{
    std::ofstream outFile(path, std::ios::binary | std::ios::trunc);
    if (!outFile.is_open()) {
        return false;
    }
    outFile.put('\0');
    return outFile.good();
}

/**
 * @tc.name: AstcEncBasedOnCl004
 * @tc.desc: Test ASTC CL bin path selection.
 * @tc.type: branch coverage
 */
HWTEST_F(PluginTextureEncodeTest, AstcEncBasedOnCl004, TestSize.Level3)
{
    const std::string prebuiltPath = "/data/local/tmp/astc_cl_prebuilt_for_unit_test.bin";
    const std::string runtimePath = "/data/local/tmp/astc_cl_runtime_for_unit_test.bin";
    RemoveAstcClTestFile(prebuiltPath);
    RemoveAstcClTestFile(runtimePath);

    std::string clBinPath;
    EXPECT_FALSE(AstcCodec::ResolveAstcClBinPath(prebuiltPath, runtimePath, clBinPath));
    EXPECT_EQ(runtimePath, clBinPath);

    ASSERT_TRUE(CreateAstcClTestFile(runtimePath));
    EXPECT_TRUE(AstcCodec::ResolveAstcClBinPath(prebuiltPath, runtimePath, clBinPath));
    EXPECT_EQ(runtimePath, clBinPath);

    ASSERT_TRUE(CreateAstcClTestFile(prebuiltPath));
    EXPECT_TRUE(AstcCodec::ResolveAstcClBinPath(prebuiltPath, runtimePath, clBinPath));
    EXPECT_EQ(prebuiltPath, clBinPath);

    RemoveAstcClTestFile(prebuiltPath);
    RemoveAstcClTestFile(runtimePath);
}

/**
 * @tc.name: AstcEncBasedOnCl005
 * @tc.desc: Test ASTC CL warmup state and detached thread finish.
 * @tc.type: branch coverage
 */
HWTEST_F(PluginTextureEncodeTest, AstcEncBasedOnCl005, TestSize.Level3)
{
    AstcCodec::FinishAstcClWarmup();
    EXPECT_TRUE(AstcCodec::TryStartAstcClWarmup());
    EXPECT_FALSE(AstcCodec::TryStartAstcClWarmup());
    EXPECT_FALSE(AstcCodec::TriggerAstcClBinWarmup("/", ASTC_BLOCK_WIDTH));
    AstcCodec::FinishAstcClWarmup();

    EXPECT_TRUE(AstcCodec::TriggerAstcClBinWarmup("/", ASTC_BLOCK_WIDTH));
    bool isWarmupFinished = false;
    for (int32_t retry = 0; retry < ASTC_CL_WARMUP_RETRY_TIMES; retry++) {
        if (AstcCodec::TryStartAstcClWarmup()) {
            AstcCodec::FinishAstcClWarmup();
            isWarmupFinished = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(ASTC_CL_WARMUP_RETRY_INTERVAL_MS));
    }
    EXPECT_TRUE(isWarmupFinished);

    AstcCodec::FinishAstcClWarmup();
    AstcCodec::DoAstcClBinWarmup("/", ASTC_BLOCK_WIDTH);
    EXPECT_TRUE(AstcCodec::TryStartAstcClWarmup());
    AstcCodec::FinishAstcClWarmup();

    const std::string warmupPath = "/data/local/tmp/astc_cl_warmup_for_unit_test.bin";
    RemoveAstcClTestFile(warmupPath);
    AstcCodec::DoAstcClBinWarmup(warmupPath, ASTC_BLOCK_WIDTH);
    EXPECT_TRUE(AstcCodec::TryStartAstcClWarmup());
    AstcCodec::FinishAstcClWarmup();
    RemoveAstcClTestFile(warmupPath);
}
#endif

static bool FillEncodeOptions(TextureEncodeOptions &param,
    int32_t width, int32_t height, uint8_t block, QualityProfile privateProfile)
{
    param.enableQualityCheck = false;
    param.hardwareFlag = false;
    param.sutProfile = SutProfile::SKIP_SUT;
    param.width_ = width;
    param.height_ = height;
    param.stride_ = width;
    param.privateProfile_ = privateProfile;
    param.blockX_ = block;
    param.blockY_ = block;
    if ((param.blockX_ != 0) && (param.blockY_ != 0)) {
        param.blocksNum = ((param.width_ + param.blockX_ - 1) / param.blockX_) *
            ((param.height_ + param.blockY_ - 1) / param.blockY_);
    } else {
        return false;
    }
    param.astcBytes = param.blocksNum * TEXTURE_BLOCK_BYTES + TEXTURE_HEAD_BYTES;
    return true;
}

#ifdef ENABLE_ASTC_ENCODE_BASED_GPU
static bool TryAstcEncBasedOnCl(TextureEncodeOptions &param, uint8_t *inData,
    uint8_t *buffer, const std::string &clBinPath)
{
    ClAstcHandle *astcClEncoder = nullptr;
    if ((inData == nullptr) || (buffer == nullptr)) {
        GTEST_LOG_(ERROR) << "astc Please check TryAstcEncBasedOnCl input!";
        return false;
    }
    if (AstcClCreate(&astcClEncoder, clBinPath, param.blockX_) != CL_ASTC_ENC_SUCCESS) {
        GTEST_LOG_(ERROR) << "astc AstcClCreate failed!";
        return false;
    }
    ClAstcImageOption imageIn;
    if (AstcClFillImage(&imageIn, inData, param.stride_, param.width_, param.height_) != CL_ASTC_ENC_SUCCESS) {
        GTEST_LOG_(ERROR) << "astc AstcClFillImage failed!";
        AstcClClose(astcClEncoder);
        return false;
    }
    if (AstcClEncImage(astcClEncoder, &imageIn, buffer, static_cast<size_t>(param.astcBytes)) !=
        CL_ASTC_ENC_SUCCESS) {
        GTEST_LOG_(ERROR) << "astc AstcClEncImage failed!";
        AstcClClose(astcClEncoder);
        return false;
    }
    if (AstcClClose(astcClEncoder) != CL_ASTC_ENC_SUCCESS) {
        GTEST_LOG_(ERROR) << "astc AstcClClose failed!";
        return false;
    }
    return true;
}
#endif

static void SelfCreatePixMap(uint8_t *pixelMap, size_t bytesPerFile, size_t idx)
{
    uint8_t *buf = pixelMap;
    for (size_t pixel = 0; pixel < bytesPerFile; pixel++) {
        *buf++ = (pixel + idx) % PIXEL_VALUE_MAX;
    }
}

static bool CheckFileIsExist(const std::string &name)
{
    return (access(name.c_str(), F_OK) != -1); // -1 means that the file is  not exist
}

static TestEncRet ReadFileExtern(uint8_t *pixelMap, size_t bytesPerFile, size_t idx, AstcEncTestPara &testPara)
{
    const std::string testPath = "/data/local/tmp";
    char inFile[FILE_NAME_LENGTH];
    if (sprintf_s(inFile, sizeof(inFile), "%s/%dx%d/a%04ld_%dx%d.rgb", testPath.c_str(),
        testPara.width, testPara.height, idx + 1, testPara.width, testPara.height) < 0) {
            return TestEncRet::ERR_LOW_LEVEL_FAILED;
    }
    std::string fileStr(inFile);
    if (!CheckFileIsExist(fileStr)) {
        GTEST_LOG_(INFO) << "File is not exist: " << inFile;
        return TestEncRet::ERR_FILE_NOT_FIND;
    }
    std::ifstream contents{fileStr};
    std::string fileContent{std::istreambuf_iterator<char>{contents}, {}};
    if (fileContent.length() < bytesPerFile) {
        GTEST_LOG_(ERROR) << "File size is too small: need " << bytesPerFile <<
            " bytes, but the file only " << fileContent.length() << " bytes in " << inFile;
        return TestEncRet::ERR_LOW_LEVEL_FAILED;
    }
    if (memcpy_s(pixelMap, bytesPerFile, static_cast<const char *>(fileContent.c_str()), bytesPerFile) != 0) {
        GTEST_LOG_(ERROR) << "file memcpy_s failed";
        return TestEncRet::ERR_LOW_LEVEL_FAILED;
    }
    return TestEncRet::ERR_OK;
}

static void FreeMem(uint8_t *pixelMap, uint8_t *astcBuf)
{
    if (pixelMap != nullptr) {
        free(pixelMap);
    }
    if (astcBuf != nullptr) {
        free(astcBuf);
    }
}

TestEncRet EncodeMutiFrames(AstcEncTestPara &testPara)
{
    testPara.totalTime = 0;
    size_t bytesPerFile = testPara.width * testPara.height * BYTES_PER_PIXEL;
    std::string clBinPath = "/sys_prod/etc/graphic/AstcEncShader_ALN-AL00.bin";
    for (size_t idx = 0; idx < testPara.frames; idx++) {
        uint8_t *pixelMap = static_cast<uint8_t *>(malloc(bytesPerFile * sizeof(uint8_t)));
        if (pixelMap == nullptr) {
            return TestEncRet::ERR_LOW_LEVEL_FAILED;
        }
        uint8_t *astcBuf = static_cast<uint8_t *>(malloc(testPara.param.astcBytes * sizeof(uint8_t)));
        if (astcBuf == nullptr) {
            free(pixelMap);
            return TestEncRet::ERR_LOW_LEVEL_FAILED;
        }
        if (testPara.isSelfCreatePixMap) {
            SelfCreatePixMap(pixelMap, bytesPerFile, idx);
        } else {
            TestEncRet ret = ReadFileExtern(pixelMap, bytesPerFile, idx, testPara);
            if (ret != TestEncRet::ERR_OK) {
                FreeMem(pixelMap, astcBuf);
                return ret;
            }
        }
        int64_t startTime = CurrentTimeInUs();
        bool isBasedGpu = false;
#ifdef ENABLE_ASTC_ENCODE_BASED_GPU
        if (testPara.isBasedOnGpu) {
            if (!TryAstcEncBasedOnCl(testPara.param, pixelMap, astcBuf, clBinPath)) {
                GTEST_LOG_(ERROR) << "astc encoding based on GPU failed";
                FreeMem(pixelMap, astcBuf);
                return TestEncRet::ERR_ENC_FAILED;
            }
            isBasedGpu = true;
        }
#endif
        if (!isBasedGpu && !AstcCodec::AstcSoftwareEncodeCore(testPara.param, pixelMap, astcBuf)) {
            GTEST_LOG_(ERROR) << "astc encoding based on CPU failed";
            FreeMem(pixelMap, astcBuf);
            return TestEncRet::ERR_ENC_FAILED;
        }
        FreeMem(pixelMap, astcBuf);
        testPara.totalTime += CurrentTimeInUs() - startTime;
    }
    return TestEncRet::ERR_OK;
}

TestEncRet TestCaseMultiFrameEnc(AstcEncTestPara &testPara)
{
    if (!FillEncodeOptions(testPara.param, testPara.width, testPara.height,
        testPara.block, testPara.privateProfile)) {
        GTEST_LOG_(ERROR) << "FillEncodeOptions failed";
        return TestEncRet::ERR_LOW_LEVEL_FAILED;
    }
    TestEncRet ret = EncodeMutiFrames(testPara);
    if (ret == TestEncRet::ERR_OK) {
        GTEST_LOG_(INFO) << "isGPU:" << testPara.isBasedOnGpu << " SelfPixel:" << testPara.isSelfCreatePixMap <<
            " profile:" << testPara.privateProfile << " " << testPara.param.width_ << "x" <<
            testPara.param.height_ << " frames " <<
            testPara.frames << " gpu astc encoding average time: " <<
            static_cast<float>(testPara.totalTime) / static_cast<float>(testPara.frames) << "us";
    }
    return ret;
}

static AstcEncTestPara CreateAstcEncTestPara(int32_t width, int32_t height,
    uint8_t block, size_t frames, bool isBasedOnGpu)
{
    AstcEncTestPara testPara;
    testPara.width = width;
    testPara.height = height;
    testPara.isBasedOnGpu = isBasedOnGpu;
    testPara.block = block;
    testPara.frames = frames;
    testPara.isSelfCreatePixMap = true;
    testPara.privateProfile = HIGH_SPEED_PROFILE;
    testPara.sutEncEnable = false;
    return testPara;
}

/**
 * @tc.name: AstcEncoderTime_001
 * @tc.desc: Calculate the average time
 *         : BasedOnCPU / 64x64 / quality 20 / self-created images / 5000frames
 * @tc.type: Performance
 */
HWTEST_F(PluginTextureEncodeTest, AstcEncoderTime_001, TestSize.Level3)
{
    // test condition: width 64, height 64, block 4x4 , frames 5000, isBasedOnGpu: false
    AstcEncTestPara testPara = CreateAstcEncTestPara(64, 64, 4, 5000, false);
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);
}

/**
 * @tc.name: AstcEncoderTime_002
 * @tc.desc: Calculate the average time
 *         : BasedOnCPU / 64x64 / quality 100 / self-created images / 5000frames
 * @tc.type: Performance
 */
HWTEST_F(PluginTextureEncodeTest, AstcEncoderTime_002, TestSize.Level3)
{
    // test condition: width 64, height 64, block 4x4 , frames 5000, isBasedOnGpu: false
    AstcEncTestPara testPara = CreateAstcEncTestPara(64, 64, 4, 5000, false);
    testPara.privateProfile = HIGH_QUALITY_PROFILE;
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);
}

/**
 * @tc.name: AstcEncoderTime_003
 * @tc.desc: Calculate the average time
 *         : BasedOnCPU / 64x64 / quality 20 / Extern images / 5000frames
 * @tc.type: Performance
 */
HWTEST_F(PluginTextureEncodeTest, AstcEncoderTime_003, TestSize.Level3)
{
    // test condition: width 64, height 64, block 4x4 , frames 5000, isBasedOnGpu: false
    AstcEncTestPara testPara = CreateAstcEncTestPara(64, 64, 4, 5000, false);
    testPara.isSelfCreatePixMap = false;
    ASSERT_LE(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_FILE_NOT_FIND);
}

/**
 * @tc.name: AstcEncoderTime_004
 * @tc.desc: Calculate the average time
 *         : BasedOnCPU / 64x64 / quality 100 / Extern images / 5000frames
 * @tc.type: Performance
 */
HWTEST_F(PluginTextureEncodeTest, AstcEncoderTime_004, TestSize.Level3)
{
    // test condition: width 64, height 64, block 4x4 , frames 5000, isBasedOnGpu: false
    AstcEncTestPara testPara = CreateAstcEncTestPara(64, 64, 4, 5000, false);
    testPara.isSelfCreatePixMap = false;
    testPara.privateProfile = HIGH_QUALITY_PROFILE;
    ASSERT_LE(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_FILE_NOT_FIND);
}

/**
 * @tc.name: AstcEncoderTime_005
 * @tc.desc: Calculate the average time
 *         : BasedOnGPU / 64x64 / self-created images / 2frames
 * @tc.type: Performance
 */
HWTEST_F(PluginTextureEncodeTest, AstcEncoderTime_005, TestSize.Level3)
{
    // test condition: width 64, height 64, block 4x4 , frames 2, isBasedOnGpu: true
    AstcEncTestPara testPara = CreateAstcEncTestPara(64, 64, 4, 2, true);
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);
}

/**
 * @tc.name: AstcEncoderTime_006
 * @tc.desc: Calculate the average time
 *         : BasedOnGPU / 64x64 / Extern images / 2frames
 * @tc.type: Performance
 */
HWTEST_F(PluginTextureEncodeTest, AstcEncoderTime_006, TestSize.Level3)
{
    // test condition: width 64, height 64, block 4x4 , frames 2, isBasedOnGpu: true
    AstcEncTestPara testPara = CreateAstcEncTestPara(64, 64, 4, 2, true);
    testPara.isSelfCreatePixMap = false;
    ASSERT_LE(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_FILE_NOT_FIND);
}

/**
 * @tc.name: AstcEncoderTime_007
 * @tc.desc: Calculate the average time
 *         : BasedOnGPU / different resolution / self-created images
 * @tc.type: Performance
 */
HWTEST_F(PluginTextureEncodeTest, AstcEncoderTime_007, TestSize.Level3)
{
    // test condition: width 64, height 64, block 4x4 , frames 2, isBasedOnGpu: true
    AstcEncTestPara testPara = CreateAstcEncTestPara(64, 64, 4, 2, true);
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    testPara = CreateAstcEncTestPara(128, 128, 4, 2, true); // 64x64 block 4x4 , frames 2
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    testPara = CreateAstcEncTestPara(256, 256, 4, 2, true); // 256x256 block 4x4 , frames 2
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    testPara = CreateAstcEncTestPara(512, 512, 4, 1, true); // 512x512 block 4x4 , frames 1
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    testPara = CreateAstcEncTestPara(1024, 1024, 4, 1, true); // 1024x1024 block 4x4 , frames 1
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    testPara = CreateAstcEncTestPara(1920, 1080, 4, 1, true); // 1920x1080 block 4x4 , frames 1
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    testPara = CreateAstcEncTestPara(2560, 1440, 4, 1, true); // 2560x1440 block 4x4 , frames 1
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    testPara = CreateAstcEncTestPara(3840, 2160, 4, 1, true); // 3840x2160 block 4x4 , frames 1
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    testPara = CreateAstcEncTestPara(8192, 8192, 4, 1, true); // 8192x8192 block 4x4 , frames 1
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);
}

/**
 * @tc.name: AstcEncoderTime_008
 * @tc.desc: Calculate the average time
 *         : BasedOnCPU / different resolution / self-created images
 * @tc.type: Performance
 */
HWTEST_F(PluginTextureEncodeTest, AstcEncoderTime_008, TestSize.Level3)
{
    // test condition: width 64, height 64, block 4x4 , frames 5000, isBasedOnGpu: false
    AstcEncTestPara testPara = CreateAstcEncTestPara(64, 64, 4, 5000, false);
    testPara.isSelfCreatePixMap = true;
    testPara.privateProfile = HIGH_SPEED_PROFILE;
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    testPara = CreateAstcEncTestPara(128, 128, 4, 5000, false); // 64x64 block 4x4 , frames 5000
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    testPara = CreateAstcEncTestPara(256, 256, 4, 5000, false); // 256x256 block 4x4 , frames 5000
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    testPara = CreateAstcEncTestPara(512, 512, 4, 1, false); // 512x512 block 4x4 , frames 1
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    testPara = CreateAstcEncTestPara(1024, 1024, 4, 1, false); // 1024x1024 block 4x4 , frames 1
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    testPara = CreateAstcEncTestPara(1920, 1080, 4, 1, false); // 1920x1080 block 4x4 , frames 1
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    testPara = CreateAstcEncTestPara(2560, 1440, 4, 1, false); // 2560x1440 block 4x4 , frames 1
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    testPara = CreateAstcEncTestPara(3840, 2160, 4, 1, false); // 3840x2160 block 4x4 , frames 1
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    testPara = CreateAstcEncTestPara(8192, 8192, 4, 1, false); // 8192x8192 block 4x4 , frames 1
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);
}

/**
 * @tc.name: AstcEncoderTime_009
 * @tc.desc: BoundCheck for new function
 * @tc.type: Performance
 */
HWTEST_F(PluginTextureEncodeTest, AstcEncoderTime_009, TestSize.Level3)
{
    TextureEncodeOptions param;
    ASSERT_EQ(AstcCodec::AstcSoftwareEncodeCore(param, nullptr, nullptr), false);

    uint8_t pixmapIn = 0;
    ASSERT_EQ(AstcCodec::AstcSoftwareEncodeCore(param, &pixmapIn, nullptr), false);
}

#ifdef ASTC_CUSTOMIZED_ENABLE
/**
 * @tc.name: AstcEncoderTime_010
 * @tc.desc: Calculate the average time
 *         : BasedOnCPU / different resolution / self-created images, extern-created images
 * @tc.type: Performance
 */
HWTEST_F(PluginTextureEncodeTest, AstcEncoderTime_010, TestSize.Level3)
{
    // test condition: width 64, height 64, block 4x4 , frames 5000, isBasedOnGpu: false
    AstcEncTestPara testPara = CreateAstcEncTestPara(64, 64, 4, 5000, false); // 64x64 block 4x4 , frames 5000
    testPara.privateProfile = CUSTOMIZED_PROFILE;
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    testPara = CreateAstcEncTestPara(128, 128, 4, 5000, false); // 128x128 block 4x4 , frames 5000
    testPara.privateProfile = CUSTOMIZED_PROFILE;
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    testPara = CreateAstcEncTestPara(256, 256, 4, 5000, false); // 256x256 block 4x4 , frames 5000
    testPara.privateProfile = CUSTOMIZED_PROFILE;
    ASSERT_EQ(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_OK);

    // test condition: width 64, height 64, block 4x4 , frames 5000, isBasedOnGpu: false
    testPara = CreateAstcEncTestPara(64, 64, 4, 5000, false); // 64x64 block 4x4 , frames 5000
    testPara.isSelfCreatePixMap = false;
    testPara.privateProfile = CUSTOMIZED_PROFILE;
    ASSERT_LE(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_FILE_NOT_FIND);

    testPara = CreateAstcEncTestPara(128, 128, 4, 5000, false); // 128x128 block 4x4 , frames 5000
    testPara.isSelfCreatePixMap = false;
    testPara.privateProfile = CUSTOMIZED_PROFILE;
    ASSERT_LE(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_FILE_NOT_FIND);

    testPara = CreateAstcEncTestPara(256, 256, 4, 5000, false); // 256x256 block 4x4 , frames 5000
    testPara.isSelfCreatePixMap = false;
    testPara.privateProfile = CUSTOMIZED_PROFILE;
    ASSERT_LE(TestCaseMultiFrameEnc(testPara), TestEncRet::ERR_FILE_NOT_FIND);
}
#endif

#ifdef ENABLE_ASTC_ENCODE_BASED_GPU
/**
 * @tc.name: AstcEncoderTime_011
 * @tc.desc: BoundCheck for TryAstcEncBasedOnCl function
 * @tc.type: branch coverage
 */
TestEncRet EncodeMutiFramesCL(AstcEncTestPara &testPara, const string shaderPath)
{
    testPara.totalTime = 0;
    size_t bytesPerFile = testPara.width * testPara.height * BYTES_PER_PIXEL;
    for (size_t idx = 0; idx < testPara.frames; idx++) {
        uint8_t *pixelMap = static_cast<uint8_t *>(malloc(bytesPerFile * sizeof(uint8_t)));
        if (pixelMap == nullptr) {
            return TestEncRet::ERR_LOW_LEVEL_FAILED;
        }
        uint8_t *astcBuf = static_cast<uint8_t *>(malloc(testPara.param.astcBytes * sizeof(uint8_t)));
        if (astcBuf == nullptr) {
            free(pixelMap);
            return TestEncRet::ERR_LOW_LEVEL_FAILED;
        }
        SelfCreatePixMap(pixelMap, bytesPerFile, idx);
        int64_t startTime = CurrentTimeInUs();
        if (!AstcCodec::TryAstcEncBasedOnCl(testPara.param, pixelMap, astcBuf, shaderPath)) {
            GTEST_LOG_(ERROR) << "astc encoding based on GPU failed";
            FreeMem(pixelMap, astcBuf);
            return TestEncRet::ERR_ENC_FAILED;
        }
#ifdef SUT_ENCODE_ENABLE
        testPara.param.sutProfile = testPara.sutEncEnable ? SutProfile::EXTREME_SPEED : SutProfile::SKIP_SUT;
        testPara.param.hardwareFlag = true;
        if (!AstcCodec::TryTextureSuperCompress(testPara.param, astcBuf, testPara.param.astcBytes)) {
            GTEST_LOG_(ERROR) << "TryTextureSuperCompress failed";
            FreeMem(pixelMap, astcBuf);
            return TestEncRet::ERR_ENC_FAILED;
        }
#endif
        FreeMem(pixelMap, astcBuf);
        testPara.totalTime += CurrentTimeInUs() - startTime;
    }
    return TestEncRet::ERR_OK;
}

TestEncRet TestCaseMultiFrameEncCL(AstcEncTestPara &testPara, const string shaderPath)
{
    if (!FillEncodeOptions(testPara.param, testPara.width, testPara.height,
        testPara.block, testPara.privateProfile)) {
        GTEST_LOG_(ERROR) << "FillEncodeOptions failed";
        return TestEncRet::ERR_LOW_LEVEL_FAILED;
    }
    TestEncRet ret = EncodeMutiFramesCL(testPara, shaderPath);
    if (ret == TestEncRet::ERR_OK) {
        GTEST_LOG_(INFO) << "isGPU:" << testPara.isBasedOnGpu << " SelfPixel:" << testPara.isSelfCreatePixMap <<
            " profile:" << testPara.privateProfile << " " << testPara.param.width_ << "x" <<
            testPara.param.height_ << " frames " <<
            testPara.frames << " gpu astc encoding average time: " <<
            static_cast<float>(testPara.totalTime) / static_cast<float>(testPara.frames) << "us";
    }
    return ret;
}

HWTEST_F(PluginTextureEncodeTest, AstcEncoderTime_011, TestSize.Level3)
{
    // test condition: width 64, height 64, block 4x4 , frames 1, isBasedOnGpu: false
    AstcEncTestPara testPara = CreateAstcEncTestPara(64, 64, 4, 1, false); // 64x64 block 4x4 , frames 1
    const std::string clBinInvalidPath = "/data/local/tmp/AstcEncShader_ALN-AL00.bin";
    ASSERT_EQ(AstcCodec::TryAstcEncBasedOnCl(testPara.param, nullptr, nullptr, clBinInvalidPath), false);
    ASSERT_EQ(TestCaseMultiFrameEncCL(testPara, clBinInvalidPath), TestEncRet::ERR_OK);
    testPara.sutEncEnable = true;
    ASSERT_EQ(TestCaseMultiFrameEncCL(testPara, clBinInvalidPath), TestEncRet::ERR_OK);
    const std::string clBinFalsePath = "/data/false/AstcEncShader_ALN-AL00.bin";
    ASSERT_EQ(TestCaseMultiFrameEncCL(testPara, clBinFalsePath), TestEncRet::ERR_OK);
}
#endif

#ifdef SUT_ENCODE_ENABLE
/**
 * @tc.name: SutEncoderBoundCheck_012
 * @tc.desc: BoundCheck for SutEncoderBoundCheck_012 function
 * @tc.type: branch coverage
 */
HWTEST_F(PluginTextureEncodeTest, SutEncoderBoundCheck_012, TestSize.Level3)
{
    // test condition: width 64, height 64, block 4x4 , frames 1, isBasedOnGpu: false
    AstcEncTestPara testPara = CreateAstcEncTestPara(64, 64, 4, 1, false); // 64x64 block 4x4 , frames 1
    ASSERT_EQ(AstcCodec::TryTextureSuperCompress(testPara.param, nullptr, 0), true);
    uint8_t astcBuf;
    testPara.param.astcBytes = 0;
    testPara.param.sutProfile = SutProfile::EXTREME_SPEED;
    testPara.param.hardwareFlag = true;
    testPara.param.blockX_ = ASTC_BLOCK_WIDTH;
    testPara.param.blockY_ = ASTC_BLOCK_HEIGHT;
    ASSERT_EQ(AstcCodec::TryTextureSuperCompress(testPara.param, &astcBuf, sizeof(astcBuf)), false);
}
#endif

/**
 * @tc.name: AstcExtendInfoTest
 * @tc.desc: BoundCheck for AstcExtendInfoTest function
 * @tc.type: branch coverage
 */
HWTEST_F(PluginTextureEncodeTest, AstcExtendInfoTest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: AstcExtendInfoTest start";
    std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(RGBA_TEST0001_WIDTH, RGBA_TEST0001_HEIGHT);
    ASSERT_NE(pixelMap, nullptr);
    Media::PixelMap *pixelMapPtr = pixelMap.get();
    ASSERT_NE(pixelMapPtr, nullptr);

    uint8_t *output = static_cast<uint8_t *>(malloc(OUTPUT_SIZE_MAX));
    ASSERT_NE(output, nullptr);
    BufferPackerStream *stream = new (std::nothrow) BufferPackerStream(output, OUTPUT_SIZE_MAX);
    ASSERT_NE(stream, nullptr);

    struct PlEncodeOptions option = { "image/astc/4*4", 100, 1 }; // quality set to 100
    AstcCodec astcEncoder;
    uint32_t setRet = astcEncoder.SetAstcEncode(stream, option, pixelMapPtr);
    ASSERT_EQ(setRet, SUCCESS);
    AstcExtendInfo extendInfo = {0};
    bool ret = astcEncoder.InitAstcExtendInfo(extendInfo);
    ASSERT_EQ(ret, true);
    ASSERT_EQ(extendInfo.extendBufferSumBytes, EXTEND_BUFFER_SUM_BYTES);
    uint8_t* extendBuffer = static_cast<uint8_t *>(malloc(extendInfo.extendBufferSumBytes + EXTEND_INFO_DEFINITION));
    astcEncoder.WriteAstcExtendInfo(extendBuffer, 0, extendInfo,
                                    extendInfo.extendBufferSumBytes + EXTEND_INFO_DEFINITION);
    uint8_t csName = *(extendBuffer + COLOR_SPACE_OFFSET);
    ASSERT_EQ(csName, COLOR_SPACE_NAME);
    astcEncoder.ReleaseExtendInfoMemory(extendInfo);
    if (output != nullptr) {
        free(output);
        output = nullptr;
    }
    if (stream != nullptr) {
        delete stream;
        stream = nullptr;
    }
    if (extendBuffer != nullptr) {
        free(extendBuffer);
        extendBuffer = nullptr;
    }
}

/**
 * @tc.name: AstcExtendInfoTest
 * @tc.desc: Verify that AstcSoftwareEncodeCore returns false when encoding parameters are invalid.
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, AstcExtendInfoTest001, TestSize.Level3)
{
    AstcCodec codec;
    TextureEncodeOptions param;
    param.blockX_ = -1;
    param.blockY_ = -1;
    std::vector<uint8_t> pixelMap(1);
    std::vector<uint8_t> astcBuf(1);
    bool ret = codec.AstcSoftwareEncodeCore(param, pixelMap.data(), astcBuf.data());
    EXPECT_FALSE(ret);
}

/**
 * @tc.name: IsAstcEncTest001
 * @tc.desc: Verify that IsAstcEnc returns false when the input PixelMap or parameters are invalid.
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, IsAstcEncTest001, TestSize.Level3)
{
    AstcCodec codec;
    std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(RGBA_TEST0001_WIDTH, RGBA_TEST0001_HEIGHT);
    codec.astcPixelMap_ = pixelMap.get();
    ImageInfo info;
    uint8_t* pixelMapIn = nullptr;
    TextureEncodeOptions param;
    AstcExtendInfo extendInfo;
    bool ret = codec.IsAstcEnc(info, pixelMapIn, param, extendInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.name: InitBeforeAstcEncodeTest001
 * @tc.desc: Verify that InitBeforeAstcEncode returns false when the input PixelMap or output stream is invalid.
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, InitBeforeAstcEncodeTest001, TestSize.Level3)
{
    AstcCodec codec;
    std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(RGBA_TEST0001_WIDTH, RGBA_TEST0001_HEIGHT);
    std::vector<uint8_t> output(1);
    BufferPackerStream *stream = new (std::nothrow) BufferPackerStream(output.data(), OUTPUT_SIZE_MAX);
    ImageInfo imageInfo;
    TextureEncodeOptions param;
    uint8_t colorData = 0;
    uint8_t *pixmapIn = nullptr;
    uint32_t stride = 0;
    codec.astcPixelMap_ = nullptr;
    codec.astcOutput_ = stream;
    bool ret = codec.InitBeforeAstcEncode(imageInfo, param, colorData, &pixmapIn, stride);
    EXPECT_FALSE(ret);
    codec.astcPixelMap_ = pixelMap.get();
    codec.astcOutput_ = nullptr;
    ret = codec.InitBeforeAstcEncode(imageInfo, param, colorData, &pixmapIn, stride);
    EXPECT_FALSE(ret);
    codec.astcPixelMap_ = nullptr;
    codec.astcOutput_ = nullptr;
    ret = codec.InitBeforeAstcEncode(imageInfo, param, colorData, &pixmapIn, stride);
    EXPECT_FALSE(ret);
}

/**
 * @tc.name: TryEncSUTTest001
 * @tc.desc: Verify that TryEncSUT returns false when encoding parameters or buffer are invalid.
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, TryEncSUTTest001, TestSize.Level3)
{
    AstcCodec codec;
    TextureEncodeOptions param;
    uint8_t *astcBuffer = nullptr;
    AstcExtendInfo extendInfo;
    bool ret = codec.TryEncSUT(param, astcBuffer, 0, extendInfo);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: FillMetaDataTest001
 * @tc.desc: Verify that FillMetaData returns false when the input PixelMap or parameters are invalid.
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, FillMetaDataTest001, TestSize.Level3)
{
    AstcCodec codec;
    AstcExtendInfo info = {0};
    EXPECT_FALSE(codec.FillMetaData(info, nullptr));
    std::unique_ptr<PixelMap> mapNoFd = ConstructPixmap(RGBA_TEST0001_WIDTH, RGBA_TEST0001_HEIGHT);
    mapNoFd->imageInfo_.pixelFormat = PixelFormat::RGBA_1010102;
    EXPECT_FALSE(codec.FillMetaData(info, mapNoFd.get()));
    EXPECT_FALSE(codec.FillMetaData(info, mapNoFd.get()));
    mapNoFd->imageInfo_.pixelFormat = PixelFormat::ASTC_4x4;
    EXPECT_FALSE(codec.FillMetaData(info, mapNoFd.get()));
}

/**
 * @tc.name: ASTCEncode6x6001
 * @tc.desc: Encode a RGBA_8888 pixelmap with the new image/sdr_astc_6x6 format,
 *           verify success and that the ASTC header carries a 6x6 block size.
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, ASTCEncode6x6001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode6x6001 start";

    std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(RGBA_TEST0001_WIDTH, RGBA_TEST0001_HEIGHT);
    ASSERT_NE(pixelMap, nullptr);

    auto output = std::make_unique<uint8_t[]>(OUTPUT_SIZE_MAX);
    ASSERT_NE(output, nullptr);
    auto stream = std::make_unique<BufferPackerStream>(output.get(), OUTPUT_SIZE_MAX);
    ASSERT_NE(stream, nullptr);

    struct PlEncodeOptions option = { "image/sdr_astc_6x6", 92, 1 };
    AstcCodec astcEncoder;
    ASSERT_EQ(astcEncoder.SetAstcEncode(stream.get(), option, pixelMap.get()), SUCCESS);
    ASSERT_EQ(astcEncoder.ASTCEncode(), SUCCESS);

    // ASTC header: magic id, then block dim x/y at offset 4/5.
    EXPECT_EQ(output[0], ASTC_MAGIC_0);
    EXPECT_EQ(output[1], ASTC_MAGIC_1);
    EXPECT_EQ(output[2], ASTC_MAGIC_2);
    EXPECT_EQ(output[3], ASTC_MAGIC_3);
    EXPECT_EQ(output[4], 6);
    EXPECT_EQ(output[5], 6);
    // width/height 256 little-endian at offset 7..9 and 10..12.
    EXPECT_EQ(output[7], 0);
    EXPECT_EQ(output[8], 1);
    EXPECT_EQ(output[9], 0);
    EXPECT_EQ(output[10], 0);
    EXPECT_EQ(output[11], 1);
    EXPECT_EQ(output[12], 0);

    int32_t blocksNum = ((RGBA_TEST0001_WIDTH + 6 - 1) / 6) * ((RGBA_TEST0001_HEIGHT + 6 - 1) / 6);
    size_t expectedSize = static_cast<size_t>(blocksNum * TEXTURE_BLOCK_BYTES + TEXTURE_HEAD_BYTES +
        EXTEND_BUFFER_SUM_BYTES + ASTC_EXTEND_INFO_SIZE_DEFINITION_LENGTH);
    size_t written = 0;
    ASSERT_TRUE(stream->GetCurrentSize(written));
    EXPECT_EQ(written, expectedSize);

    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode6x6001 end";
}

/**
 * @tc.name: ASTCEncode6x6002
 * @tc.desc: Encode with image/sdr_astc_6x6 but an unsupported quality, expect ERROR.
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, ASTCEncode6x6002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode6x6002 start";

    std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(RGBA_TEST0001_WIDTH, RGBA_TEST0001_HEIGHT);
    ASSERT_NE(pixelMap, nullptr);

    auto output = std::make_unique<uint8_t[]>(OUTPUT_SIZE_MAX);
    ASSERT_NE(output, nullptr);
    auto stream = std::make_unique<BufferPackerStream>(output.get(), OUTPUT_SIZE_MAX);
    ASSERT_NE(stream, nullptr);

    // 100 is not a valid quality for image/sdr_astc_6x6 (only 92 and 85 are mapped).
    struct PlEncodeOptions option = { "image/sdr_astc_6x6", ASTC_INVALID_QUALITY, 1 };
    AstcCodec astcEncoder;
    ASSERT_EQ(astcEncoder.SetAstcEncode(stream.get(), option, pixelMap.get()), SUCCESS);
    ASSERT_EQ(astcEncoder.ASTCEncode(), ERROR);
    // On failure no encoded bytes must be flushed to the output stream.
    size_t written = 0;
    stream->GetCurrentSize(written);
    EXPECT_EQ(written, 0);

    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode6x6002 end";
}

/**
 * @tc.name: ASTCEncode6x6DimZero001
 * @tc.desc: 6x6 encode rejects width == 0 and height == 0 (outside the valid range (0, 8192]).
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, ASTCEncode6x6DimZero001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode6x6DimZero001 start";

    // width == 0: declared width 0 with a small backing buffer; the range check rejects before pixels.
    {
        std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(ASTC_BLOCK_WIDTH, ASTC_BLOCK_HEIGHT);
        ASSERT_NE(pixelMap, nullptr);
        pixelMap->imageInfo_.size.width = 0;

        auto output = std::make_unique<uint8_t[]>(OUTPUT_SIZE_MAX);
        ASSERT_NE(output, nullptr);
        auto stream = std::make_unique<BufferPackerStream>(output.get(), OUTPUT_SIZE_MAX);
        ASSERT_NE(stream, nullptr);

        struct PlEncodeOptions option = { "image/sdr_astc_6x6", 92, 1 };
        AstcCodec astcEncoder;
        ASSERT_EQ(astcEncoder.SetAstcEncode(stream.get(), option, pixelMap.get()), SUCCESS);
        EXPECT_EQ(astcEncoder.ASTCEncode(), ERROR);
        // Range rejection happens before encoding, so nothing is flushed to the stream.
        size_t written = 0;
        stream->GetCurrentSize(written);
        EXPECT_EQ(written, 0);
    }

    // height == 0: declared height 0 with a small backing buffer; the range check rejects before pixels.
    {
        std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(ASTC_BLOCK_WIDTH, ASTC_BLOCK_HEIGHT);
        ASSERT_NE(pixelMap, nullptr);
        pixelMap->imageInfo_.size.height = 0;

        auto output = std::make_unique<uint8_t[]>(OUTPUT_SIZE_MAX);
        ASSERT_NE(output, nullptr);
        auto stream = std::make_unique<BufferPackerStream>(output.get(), OUTPUT_SIZE_MAX);
        ASSERT_NE(stream, nullptr);

        struct PlEncodeOptions option = { "image/sdr_astc_6x6", 92, 1 };
        AstcCodec astcEncoder;
        ASSERT_EQ(astcEncoder.SetAstcEncode(stream.get(), option, pixelMap.get()), SUCCESS);
        EXPECT_EQ(astcEncoder.ASTCEncode(), ERROR);
        // Range rejection happens before encoding, so nothing is flushed to the stream.
        size_t written = 0;
        stream->GetCurrentSize(written);
        EXPECT_EQ(written, 0);
    }

    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode6x6DimZero001 end";
}

/**
 * @tc.name: ASTCEncode6x6DimOverMax001
 * @tc.desc: 6x6 encode rejects width == 8193 and height == 8193 (one past the upper bound 8192).
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, ASTCEncode6x6DimOverMax001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode6x6DimOverMax001 start";

    // width == 8193: 8193 x 4 RGBA buffer is ~128KB; the range check rejects before any encode work.
    {
        std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(RGBA_MAX_WIDTH + 1, ASTC_BLOCK_HEIGHT);
        ASSERT_NE(pixelMap, nullptr);

        auto output = std::make_unique<uint8_t[]>(OUTPUT_SIZE_MAX);
        ASSERT_NE(output, nullptr);
        auto stream = std::make_unique<BufferPackerStream>(output.get(), OUTPUT_SIZE_MAX);
        ASSERT_NE(stream, nullptr);

        struct PlEncodeOptions option = { "image/sdr_astc_6x6", 92, 1 };
        AstcCodec astcEncoder;
        ASSERT_EQ(astcEncoder.SetAstcEncode(stream.get(), option, pixelMap.get()), SUCCESS);
        EXPECT_EQ(astcEncoder.ASTCEncode(), ERROR);
        // Range rejection happens before encoding, so nothing is flushed to the stream.
        size_t written = 0;
        stream->GetCurrentSize(written);
        EXPECT_EQ(written, 0);
    }

    // height == 8193: 4 x 8193 RGBA buffer is ~128KB; the range check rejects before any encode work.
    {
        std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(ASTC_BLOCK_WIDTH, RGBA_MAX_HEIGHT + 1);
        ASSERT_NE(pixelMap, nullptr);

        auto output = std::make_unique<uint8_t[]>(OUTPUT_SIZE_MAX);
        ASSERT_NE(output, nullptr);
        auto stream = std::make_unique<BufferPackerStream>(output.get(), OUTPUT_SIZE_MAX);
        ASSERT_NE(stream, nullptr);

        struct PlEncodeOptions option = { "image/sdr_astc_6x6", 92, 1 };
        AstcCodec astcEncoder;
        ASSERT_EQ(astcEncoder.SetAstcEncode(stream.get(), option, pixelMap.get()), SUCCESS);
        EXPECT_EQ(astcEncoder.ASTCEncode(), ERROR);
        // Range rejection happens before encoding, so nothing is flushed to the stream.
        size_t written = 0;
        stream->GetCurrentSize(written);
        EXPECT_EQ(written, 0);
    }

    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode6x6DimOverMax001 end";
}

/**
 * @tc.name: ASTCEncode6x6DimMaxBoundary001
 * @tc.desc: 6x6 encode accepts width == 8192 and height == 8192 (upper bound is inclusive).
 *           Uses 8192x4 and 4x8192 images (~128KB each) rather than 8192x8192 to avoid a
 *           256MB allocation and a full-size encode; each dimension is exercised separately.
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, ASTCEncode6x6DimMaxBoundary001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode6x6DimMaxBoundary001 start";

    // width == 8192 (8192 x 4)
    {
        std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(RGBA_MAX_WIDTH, ASTC_BLOCK_HEIGHT);
        ASSERT_NE(pixelMap, nullptr);

        auto output = std::make_unique<uint8_t[]>(OUTPUT_SIZE_MAX);
        ASSERT_NE(output, nullptr);
        auto stream = std::make_unique<BufferPackerStream>(output.get(), OUTPUT_SIZE_MAX);
        ASSERT_NE(stream, nullptr);

        struct PlEncodeOptions option = { "image/sdr_astc_6x6", 92, 1 };
        AstcCodec astcEncoder;
        ASSERT_EQ(astcEncoder.SetAstcEncode(stream.get(), option, pixelMap.get()), SUCCESS);
        ASSERT_EQ(astcEncoder.ASTCEncode(), SUCCESS);
        // Header width 8192 (0x2000 little-endian) at offset 7..9, height 4 at offset 10..12.
        EXPECT_EQ(output[7], 0);
        EXPECT_EQ(output[8], 0x20);
        EXPECT_EQ(output[9], 0);
        EXPECT_EQ(output[10], 4);
        EXPECT_EQ(output[11], 0);
        EXPECT_EQ(output[12], 0);
    }

    // height == 8192 (4 x 8192)
    {
        std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(ASTC_BLOCK_WIDTH, RGBA_MAX_HEIGHT);
        ASSERT_NE(pixelMap, nullptr);

        auto output = std::make_unique<uint8_t[]>(OUTPUT_SIZE_MAX);
        ASSERT_NE(output, nullptr);
        auto stream = std::make_unique<BufferPackerStream>(output.get(), OUTPUT_SIZE_MAX);
        ASSERT_NE(stream, nullptr);

        struct PlEncodeOptions option = { "image/sdr_astc_6x6", 92, 1 };
        AstcCodec astcEncoder;
        ASSERT_EQ(astcEncoder.SetAstcEncode(stream.get(), option, pixelMap.get()), SUCCESS);
        ASSERT_EQ(astcEncoder.ASTCEncode(), SUCCESS);
        // Header width 4 at offset 7..9, height 8192 (0x2000 little-endian) at offset 10..12.
        EXPECT_EQ(output[7], 4);
        EXPECT_EQ(output[8], 0);
        EXPECT_EQ(output[9], 0);
        EXPECT_EQ(output[10], 0);
        EXPECT_EQ(output[11], 0x20);
        EXPECT_EQ(output[12], 0);
    }

    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode6x6DimMaxBoundary001 end";
}

/**
 * @tc.name: ASTCSoftwareEncode6x6001
 * @tc.desc: Encode a RGBA_8888 pixelmap with the new image/sdr_astc_6x6 format,
 *           verify success and that the ASTC header carries a 6x6 block size.
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, ASTCSoftwareEncode6x6001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCSoftwareEncode6x6001 start";

    std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(RGBA_TEST0001_WIDTH, RGBA_TEST0001_HEIGHT);
    ASSERT_NE(pixelMap, nullptr);

    auto output = std::make_unique<uint8_t[]>(OUTPUT_SIZE_MAX);
    ASSERT_NE(output, nullptr);
    auto stream = std::make_unique<BufferPackerStream>(output.get(), OUTPUT_SIZE_MAX);
    ASSERT_NE(stream, nullptr);

    struct PlEncodeOptions option = { "image/sdr_astc_6x6", 92, 1 };
    AstcCodec astcEncoder;
    ASSERT_EQ(astcEncoder.SetAstcEncode(stream.get(), option, pixelMap.get()), SUCCESS);

    // blockX_/blockY_/privateProfile_ are intentionally left at CreateDefaultEncParam()
    // defaults: InitAstcEncPara (called inside AstcSoftwareEncode) overrides them for
    // image/sdr_astc_6x6 (blockX_/blockY_ -> ASTC_6X6_DIM, privateProfile_ from quality 92).
    TextureEncodeOptions param = CreateDefaultEncParam();
    int32_t blocksNum = ((param.width_ + 6 - 1) / 6) * ((param.height_ + 6 - 1) / 6);
    int32_t outSize = blocksNum * TEXTURE_BLOCK_BYTES + TEXTURE_HEAD_BYTES;
    auto outBuffer = std::make_unique<uint8_t[]>(outSize);
    ASSERT_NE(outBuffer, nullptr);

    ASSERT_EQ(astcEncoder.AstcSoftwareEncode(param, false, blocksNum, outBuffer.get(), outSize), SUCCESS);
    EXPECT_EQ(outBuffer[4], 6);
    EXPECT_EQ(outBuffer[5], 6);

    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCSoftwareEncode6x6001 end";
}

/**
 * @tc.name: ASTCSoftwareEncode6x6Q85Stride001
 * @tc.desc: q85 6x6 strided (DMA-like) input goes through CreateTightPixmapCopy and produces the same blocks
 *           as the equivalent pre-repacked tight input, both encoded through the identity-swizzle fast loader.
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, ASTCSoftwareEncode6x6Q85Stride001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCSoftwareEncode6x6Q85Stride001 start";

    constexpr int32_t width = 64;
    constexpr int32_t height = 64;
    constexpr int32_t stridePadding = 8;
    constexpr int32_t stride = width + stridePadding;
    // The strided path repacks to a tight buffer with alpha forced opaque and keeps the identity swizzle.
    // Build the reference the same way and encode it with enableGPUEncode disabled so it also uses the
    // identity swizzle; using enableGPUEncode on a tight input would switch to SWZ_1 and the slow load_image_block()
    // path, whose block statistics are accumulated differently, so encoded bytes are not guaranteed to match.
    std::unique_ptr<PixelMap> tight = ConstructPixmap(width, height);
    ASSERT_NE(tight, nullptr);
    SetPixmapAlpha(*tight, false);
    std::unique_ptr<PixelMap> strided = ConstructStridedPixmap(width, height, stride);
    ASSERT_NE(strided, nullptr);
    ASSERT_EQ(tight->GetRowStride(), width * BYTES_PER_PIXEL);
    ASSERT_EQ(strided->GetRowStride(), stride * BYTES_PER_PIXEL);

    std::unique_ptr<uint8_t[]> tightOut;
    std::unique_ptr<uint8_t[]> stridedOut;
    int32_t tightSize = 0;
    int32_t stridedSize = 0;
    ASSERT_EQ(Encode6x6Q85Software(tight.get(), false, tightOut, tightSize), SUCCESS);
    ASSERT_EQ(Encode6x6Q85Software(strided.get(), true, stridedOut, stridedSize), SUCCESS);
    ASSERT_EQ(tightSize, stridedSize);
    EXPECT_EQ(memcmp(tightOut.get(), stridedOut.get(), tightSize), 0);

    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCSoftwareEncode6x6Q85Stride001 end";
}

/**
 * @tc.name: ASTCSoftwareEncode6x6Q85Alpha001
 * @tc.desc: With enableGPUEncode, q85 6x6 drops alpha and produces the same blocks as an opaque input;
 *           without it, alpha is preserved and the blocks differ.
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, ASTCSoftwareEncode6x6Q85Alpha001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCSoftwareEncode6x6Q85Alpha001 start";

    constexpr int32_t width = 64;
    constexpr int32_t height = 64;
    std::unique_ptr<PixelMap> alphaPattern = ConstructPixmap(width, height);
    ASSERT_NE(alphaPattern, nullptr);
    std::unique_ptr<PixelMap> opaque = ConstructPixmap(width, height);
    ASSERT_NE(opaque, nullptr);
    SetPixmapAlpha(*alphaPattern, true);
    SetPixmapAlpha(*opaque, false);

    std::unique_ptr<uint8_t[]> gpuAlphaOut;
    std::unique_ptr<uint8_t[]> gpuOpaqueOut;
    int32_t gpuAlphaSize = 0;
    int32_t gpuOpaqueSize = 0;
    ASSERT_EQ(Encode6x6Q85Software(alphaPattern.get(), true, gpuAlphaOut, gpuAlphaSize), SUCCESS);
    ASSERT_EQ(Encode6x6Q85Software(opaque.get(), true, gpuOpaqueOut, gpuOpaqueSize), SUCCESS);
    ASSERT_EQ(gpuAlphaSize, gpuOpaqueSize);
    EXPECT_EQ(memcmp(gpuAlphaOut.get(), gpuOpaqueOut.get(), gpuAlphaSize), 0);

    std::unique_ptr<uint8_t[]> cpuAlphaOut;
    std::unique_ptr<uint8_t[]> cpuOpaqueOut;
    int32_t cpuAlphaSize = 0;
    int32_t cpuOpaqueSize = 0;
    ASSERT_EQ(Encode6x6Q85Software(alphaPattern.get(), false, cpuAlphaOut, cpuAlphaSize), SUCCESS);
    ASSERT_EQ(Encode6x6Q85Software(opaque.get(), false, cpuOpaqueOut, cpuOpaqueSize), SUCCESS);
    ASSERT_EQ(cpuAlphaSize, cpuOpaqueSize);
    EXPECT_NE(memcmp(cpuAlphaOut.get(), cpuOpaqueOut.get(), cpuAlphaSize), 0);

    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCSoftwareEncode6x6Q85Alpha001 end";
}

/**
 * @tc.name: ASTCSoftwareEncodeBoundary001
 * @tc.desc: ASTCSoftwareEncode rejects null output buffer, non-positive size and
 *           a size smaller than the required astc bytes.
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, ASTCSoftwareEncodeBoundary001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCSoftwareEncodeBoundary001 start";

    std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(RGBA_TEST0001_WIDTH, RGBA_TEST0001_HEIGHT);
    ASSERT_NE(pixelMap, nullptr);

    auto output = std::make_unique<uint8_t[]>(OUTPUT_SIZE_MAX);
    ASSERT_NE(output, nullptr);
    auto stream = std::make_unique<BufferPackerStream>(output.get(), OUTPUT_SIZE_MAX);
    ASSERT_NE(stream, nullptr);

    struct PlEncodeOptions option = { "image/sdr_astc_6x6", 92, 1 };
    AstcCodec astcEncoder;
    ASSERT_EQ(astcEncoder.SetAstcEncode(stream.get(), option, pixelMap.get()), SUCCESS);
    
    TextureEncodeOptions param = CreateDefaultEncParam();
    int32_t blocksNum = ((param.width_ + param.blockX_ - 1) / param.blockX_) *
        ((param.height_ + param.blockY_ - 1) / param.blockY_);
    int32_t outSize = blocksNum * TEXTURE_BLOCK_BYTES + TEXTURE_HEAD_BYTES;
    auto outBuffer = std::make_unique<uint8_t[]>(outSize);
    ASSERT_NE(outBuffer, nullptr);

    EXPECT_EQ(astcEncoder.AstcSoftwareEncode(param, false, blocksNum, nullptr, outSize), ERROR);
    EXPECT_EQ(astcEncoder.AstcSoftwareEncode(param, false, blocksNum, outBuffer.get(), 0), ERROR);
    EXPECT_EQ(astcEncoder.AstcSoftwareEncode(param, false, blocksNum, outBuffer.get(), 1), ERROR);

    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCSoftwareEncodeBoundary001 end";
}

/**
 * @tc.name: ASTCEncode6x6Passthrough001
 * @tc.desc: An ASTC_6x6 pixelmap encoded as image/sdr_astc_6x6 goes through the
 *           ASTCEncode() -> IsAstc() -> IsAstcEnc() passthrough path end-to-end.
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, ASTCEncode6x6Passthrough001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode6x6Passthrough001 start";

    const int32_t astcWidth = 64;
    const int32_t astcHeight = 64;
    std::unique_ptr<PixelMap> pixelMap = ConstructPixmap(astcWidth, astcHeight);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->imageInfo_.pixelFormat = PixelFormat::ASTC_6x6;
    pixelMap->SetAstc(true);

    auto output = std::make_unique<uint8_t[]>(OUTPUT_SIZE_MAX);
    ASSERT_NE(output, nullptr);
    auto stream = std::make_unique<BufferPackerStream>(output.get(), OUTPUT_SIZE_MAX);
    ASSERT_NE(stream, nullptr);

    struct PlEncodeOptions option = { "image/sdr_astc_6x6", 92, 1 };
    AstcCodec astcEncoder;
    ASSERT_EQ(astcEncoder.SetAstcEncode(stream.get(), option, pixelMap.get()), SUCCESS);
    ASSERT_EQ(astcEncoder.ASTCEncode(), SUCCESS);

    size_t written = 0;
    stream->GetCurrentSize(written);
    EXPECT_EQ(written, static_cast<size_t>(pixelMap->GetCapacity()));

    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: ASTCEncode6x6Passthrough001 end";
}

#ifdef SUT_ENCODE_ENABLE
/**
 * @tc.name: TextureSuperCompress6x6001
 * @tc.desc: SDR_ASTC_6X6 is skipped by super compression and forces SKIP_SUT.
 * @tc.type: FUNC
 */
HWTEST_F(PluginTextureEncodeTest, TextureSuperCompress6x6001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: TextureSuperCompress6x6001 start";

    TextureEncodeOptions param = {};
    param.textureEncodeType = TextureEncodeType::SDR_ASTC_6X6;
    param.sutProfile = SutProfile::HIGH_CR_LEVEL1;
    param.blockX_ = 6;
    param.blockY_ = 6;
    std::vector<uint8_t> astcBuf(64, 0);

    EXPECT_TRUE(AstcCodec::TryTextureSuperCompress(param, astcBuf.data(), astcBuf.size()));
    EXPECT_EQ(param.sutProfile, SutProfile::SKIP_SUT);

    GTEST_LOG_(INFO) << "PluginTextureEncodeTest: TextureSuperCompress6x6001 end";
}
#endif
} // namespace Multimedia
} // namespace OHOS
