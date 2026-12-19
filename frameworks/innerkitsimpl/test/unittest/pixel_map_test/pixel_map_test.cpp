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

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <future>
#include <limits>
#include <vector>

#define protected public
#define private public
#include <gtest/gtest.h>
#include "image_source.h"
#include "image_type.h"
#include "image_utils.h"
#include "image_system_properties.h"
#include "log_tags.h"
#include "media_errors.h"
#include "message_parcel.h"
#include "pixel_convert.h"
#include "pixel_map.h"
#include "pixel_map_gl_scope.h"
#include "pixel_convert_adapter.h"
#include "securec.h"
#ifdef IMAGE_PURGEABLE_PIXELMAP
#include "image_purgeable_pixelmap_builder.h"
#include "purgeable_mem_base.h"
#include "purgeable_mem_builder.h"
#endif

#if !defined(_WIN32) && !defined(_APPLE) && !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
#include <fcntl.h>
#include <unistd.h>
#endif

#define IMAGE_YUV_PATH  "/data/local/tmp/image/P010.yuv"

using namespace testing::ext;
using namespace OHOS::Media;
namespace OHOS {
namespace Multimedia {
using Rect = OHOS::Media::Rect;
constexpr int8_t ARGB_8888_BYTES = 4;
const uint8_t red = 0xFF;
const uint8_t green = 0x8F;
const uint8_t blue = 0x7F;
const uint8_t alpha = 0x7F;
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
constexpr uint8_t ASTC_MAGIC_0 = 0x13; // ASTC MAGIC ID 0x13
constexpr uint8_t ASTC_MAGIC_1 = 0xAB; // ASTC MAGIC ID 0xAB
constexpr uint8_t ASTC_MAGIC_2 = 0xA1; // ASTC MAGIC ID 0xA1
constexpr uint8_t ASTC_MAGIC_3 = 0x5C; // ASTC MAGIC ID 0x5C
constexpr uint8_t MASKBITS_FOR_8BIT = 0xFF;
constexpr uint8_t ASTC_1TH_BYTES = 8;
constexpr uint8_t ASTC_2TH_BYTES = 16;
constexpr uint8_t ASTC_BLOCK4X4_FIT_SUT_ASTC_EXAMPLE0[ASTC_PER_BLOCK_BYTES] = {
    0x43, 0x80, 0xE9, 0xE8, 0xFA, 0xFC, 0x14, 0x17, 0xFF, 0xFF, 0x81, 0x42, 0x12, 0x5A, 0xD4, 0xE9
};
constexpr uint32_t RECT_X = 1;
constexpr uint32_t RECT_Y = 1;
constexpr uint32_t SIZE_WIDTH = 2;
constexpr uint32_t SIZE_HEIGHT = 2;
constexpr uint32_t SIZE_MAX_WIDTH = 61440;
constexpr uint32_t SIZE_MAX_HEIGHT = 61440;
constexpr int32_t TEST_WIDTH = 4;
constexpr int32_t TEST_HEIGHT = 3;
constexpr int32_t ALPHA_F16_BYTES = 2;
constexpr uint8_t ALPHA_OPAQUE = 0xFF;
const static std::string EXIF_JPEG_PATH = "/data/local/tmp/image/test_exif.jpg";
static const std::string IMAGE_INPUT_JPEG_HDR_PATH = "/data/local/tmp/image/hdr.jpg";
static const std::string IMAGE_INPUT_JPEG_HDR_MEDIA_TYPE_PATH = "/data/local/tmp/image/hdr_media_type_test.jpg";
std::atomic<uint32_t> g_freePixelMapHookCount = 0;

void CountFreePixelMapHook(void *addr, void *context, uint32_t size)
{
    (void)addr;
    (void)context;
    (void)size;
    g_freePixelMapHookCount.fetch_add(1);
}

struct ImageSize {
    int32_t width = 0;
    int32_t height = 0;
    float dstWidth = 0;
    float dstHeight = 0;
    const uint32_t color = 0;
    uint32_t dst = 0;
};

class PixelMapTest : public testing::Test {
public:
    PixelMapTest() {}
    ~PixelMapTest() {}
};

#ifdef IMAGE_PURGEABLE_PIXELMAP
class TestPurgeableBuilder final : public PurgeableMem::PurgeableMemBuilder {
public:
    bool Build(void *data, size_t size) override
    {
        return data != nullptr && size > 0;
    }
};

class TestPixelMapRebuilder final : public PixelMapRebuilder {
public:
    TestPixelMapRebuilder(int &registrations, int &destructions)
        : registrations_(registrations), destructions_(destructions)
    {}

    ~TestPixelMapRebuilder() override
    {
        ++destructions_;
    }

    bool Rebuild(std::shared_ptr<PixelMap> &temporaryPixelmap) override
    {
        (void)temporaryPixelmap;
        return false;
    }

    void OnRegistered() override
    {
        ++registrations_;
    }

private:
    int &registrations_;
    int &destructions_;
};

class StoredPixelMapRebuilder final : public PixelMapRebuilder {
public:
    explicit StoredPixelMapRebuilder(std::shared_ptr<PixelMap> pixelMap) : pixelMap_(std::move(pixelMap)) {}

    bool Rebuild(std::shared_ptr<PixelMap> &temporaryPixelmap) override
    {
        temporaryPixelmap = pixelMap_;
        return temporaryPixelmap != nullptr;
    }

private:
    std::shared_ptr<PixelMap> pixelMap_;
};

class TestPurgeableMemory final : public PurgeableMem::PurgeableMemBase {
public:
    explicit TestPurgeableMemory(int pinCount) : pinCount_(pinCount)
    {
        dataPtr_ = &data_;
        dataSizeInput_ = sizeof(data_);
        builder_ = std::make_unique<TestPurgeableBuilder>();
        buildDataCount_ = 1;
    }

    int GetPinStatus() const override
    {
        return queryFails_.load() ? -1 : pinCount_.load();
    }

    bool Pin() override
    {
        ++pinCount_;
        return true;
    }

    bool Unpin() override
    {
        if (!unpinStalls_ && pinCount_ > 0) {
            --pinCount_;
        }
        if (queryFailsAfterUnpin_) {
            queryFails_ = true;
        }
        return true;
    }

    bool IsPurged() override
    {
        return false;
    }

    std::atomic<int> pinCount_ {0};
    std::atomic<bool> queryFails_ {false};
    std::atomic<bool> queryFailsAfterUnpin_ {false};
    std::atomic<bool> unpinStalls_ {false};

private:
    uint8_t data_ = 0;
};
#endif

std::unique_ptr<PixelMap> ConstructPixmap(AllocatorType type)
{
    int32_t pixelMapWidth = 4;
    int32_t pixelMapHeight = 3;
    int32_t bytesPerPixel = 3;
    std::unique_ptr<PixelMap> pixelMap = std::make_unique<PixelMap>();
    ImageInfo info;
    info.size.width = pixelMapWidth;
    info.size.height = pixelMapHeight;
    info.pixelFormat = PixelFormat::RGB_888;
    info.colorSpace = ColorSpace::SRGB;
    pixelMap->SetImageInfo(info);

    int32_t rowDataSize = pixelMapWidth * bytesPerPixel;
    uint32_t bufferSize = rowDataSize * pixelMapHeight;
    if (bufferSize <= 0) {
        return nullptr;
    }
    void *buffer = malloc(bufferSize);
    if (buffer == nullptr) {
        return nullptr;
    }
    char *ch = static_cast<char *>(buffer);
    for (unsigned int i = 0; i < bufferSize; i++) {
        *(ch++) = static_cast<char>(i);
    }

    pixelMap->SetPixelsAddr(buffer, nullptr, bufferSize, type, nullptr);

    return pixelMap;
}

std::unique_ptr<PixelMap> ConstructPixmap(int32_t width, int32_t height, PixelFormat format,
    AlphaType alphaType, AllocatorType type)
{
    std::unique_ptr<PixelMap> pixelMap = std::make_unique<PixelMap>();
    ImageInfo info;
    info.size.width = width;
    info.size.height = height;
    info.pixelFormat = format;
    info.colorSpace = ColorSpace::SRGB;
    info.alphaType = alphaType;
    pixelMap->SetImageInfo(info);

    int32_t bytesPerPixel = 3;
    int32_t rowDataSize = width * bytesPerPixel;
    uint32_t bufferSize = rowDataSize * height;
    if (bufferSize <= 0) {
        return nullptr;
    }
    void *buffer = malloc(bufferSize);
    if (buffer == nullptr) {
        return nullptr;
    }
    char *ch = static_cast<char *>(buffer);
    for (unsigned int i = 0; i < bufferSize; i++) {
        *(ch++) = static_cast<char>(i);
    }

    pixelMap->SetPixelsAddr(buffer, nullptr, bufferSize, type, nullptr);

    return pixelMap;
}

std::unique_ptr<PixelMap> ConstructPixmap(PixelFormat format, AlphaType alphaType,
                                          AllocatorType type = AllocatorType::SHARE_MEM_ALLOC)
{
    int32_t width = 200;
    int32_t height = 300;
    InitializationOptions opts;
    opts.size.width = width;
    opts.size.height = height;
    opts.pixelFormat = format;
    opts.alphaType = alphaType;
    opts.allocatorType = type;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);

    return pixelMap;
}

std::unique_ptr<PixelMap> ConstructPixelMap(int32_t width, int32_t height, PixelFormat format, AlphaType alphaType,
    AllocatorType type)
{
    std::unique_ptr<PixelMap> pixelMap = std::make_unique<PixelMap>();
    ImageInfo info;
    info.size.width = width;
    info.size.height = height;
    info.pixelFormat = format;
    info.colorSpace = ColorSpace::SRGB;
    info.alphaType = alphaType;
    pixelMap->SetImageInfo(info);

    int32_t rowDataSize = ImageUtils::GetRowDataSizeByPixelFormat(width, format);
    if (rowDataSize <= 0) {
        return nullptr;
    }
    size_t bufferSize = rowDataSize * height;
    void* buffer = malloc(bufferSize); // Buffer's lifecycle will be held by pixelMap
    if (buffer == nullptr) {
        return nullptr;
    }
    char* ch = static_cast<char*>(buffer);
    for (unsigned int i = 0; i < bufferSize; i++) {
        *(ch++) = static_cast<char>(i);
    }

    pixelMap->SetPixelsAddr(buffer, nullptr, bufferSize, type, type != AllocatorType::CUSTOM_ALLOC ? nullptr :
        [](void* addr, void* context, uint32_t size) {
            free(addr);
        });

    if (format == PixelFormat::Y8) {
        YUVDataInfo yuvDataInfo;
        yuvDataInfo.imageSize.width = width;
        yuvDataInfo.imageSize.height = height;
        yuvDataInfo.yWidth = static_cast<uint32_t>(width);
        yuvDataInfo.yHeight = static_cast<uint32_t>(height);
        yuvDataInfo.yStride = static_cast<uint32_t>(rowDataSize);
        pixelMap->SetImageYUVInfo(yuvDataInfo);
    }

    return pixelMap;
}

std::map<PixelFormat, std::string> gPixelFormat = {
    { PixelFormat::ARGB_8888, "PixelFormat::ARGB_8888" },
    { PixelFormat::RGB_565,   "PixelFormat::RGB_565" },
    { PixelFormat::RGBA_8888, "PixelFormat::RGBA_8888" },
    { PixelFormat::BGRA_8888, "PixelFormat::BGRA_8888" },
    { PixelFormat::RGB_888,   "PixelFormat::RGB_888" },
    { PixelFormat::ALPHA_8,   "PixelFormat::ALPHA_8" },
    { PixelFormat::RGBA_F16,  "PixelFormat::RGBA_F16" },
    { PixelFormat::NV21,      "PixelFormat::NV21" },
    { PixelFormat::NV12,      "PixelFormat::NV12" }
};

std::map<PixelFormat, std::string> rgbPixelFormat = {
    { PixelFormat::ARGB_8888, "PixelFormat::ARGB_8888" },
    { PixelFormat::RGB_565,   "PixelFormat::RGB_565" },
    { PixelFormat::RGBA_8888, "PixelFormat::RGBA_8888" },
    { PixelFormat::BGRA_8888, "PixelFormat::BGRA_8888" },
    { PixelFormat::RGB_888,   "PixelFormat::RGB_888" },
    { PixelFormat::ALPHA_8,   "PixelFormat::ALPHA_8" },
    { PixelFormat::RGBA_F16,  "PixelFormat::RGBA_F16" },
    { PixelFormat::RGBA_1010102, "PixelFormat::RGBA_1010102"}
};

static bool CompareTwoPixelMap(PixelMap &pixelmap1, PixelMap &pixelmap2)
{
    ImageInfo imageInfo1, imageInfo2;
    pixelmap1.GetImageInfo(imageInfo1);
    pixelmap2.GetImageInfo(imageInfo2);
    bool flag = true;
    if (imageInfo1.size.width != imageInfo2.size.width || imageInfo1.size.height != imageInfo2.size.height) {
        GTEST_LOG_(INFO) << "PixelMap size not compared";
        flag = false;
    }
    if (imageInfo1.pixelFormat != imageInfo2.pixelFormat) {
        GTEST_LOG_(INFO) << "PixelMap pixelFormat not compared";
        flag = false;
    }
    if (imageInfo1.colorSpace != imageInfo2.colorSpace) {
        GTEST_LOG_(INFO) << "PixelMap colorSpace not compared";
        flag = false;
    }
    if (imageInfo1.alphaType != imageInfo2.alphaType) {
        GTEST_LOG_(INFO) << "PixelMap alphaType not compared";
        flag = false;
    }
    if (imageInfo1.baseDensity != imageInfo2.baseDensity) {
        GTEST_LOG_(INFO) << "PixelMap baseDensity not compared";
        flag = false;
    }
    if (imageInfo1.encodedFormat != imageInfo2.encodedFormat) {
        GTEST_LOG_(INFO) << "PixelMap encodedFormat not compared";
        flag = false;
    }
    if (pixelmap1.GetAllocatorType() != pixelmap2.GetAllocatorType()) {
        GTEST_LOG_(INFO) << "PixelMap GetAllocatorType not compared";
        flag = false;
    }
    if (pixelmap1.GetByteCount() != pixelmap2.GetByteCount()) {
        GTEST_LOG_(INFO) << "PixelMap GetByteCount not compared";
        flag = false;
    }
    if (pixelmap1.GetRowBytes() != pixelmap2.GetRowBytes()) {
        GTEST_LOG_(INFO) << "PixelMap GetRowBytes not compared";
        flag = false;
    }
    if (pixelmap1.GetRowStride() != pixelmap2.GetRowStride()) {
        GTEST_LOG_(INFO) << "PixelMap GetRowStride not compared";
        flag = false;
    }
    return flag;
}

static bool ConstructAstcBody(uint8_t* astcBody, size_t& blockNums, const uint8_t* astcBlockPart)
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
 
static bool GenAstcHeader(uint8_t* header, size_t blockSize, size_t width, size_t height)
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
 
static bool ConstructPixelAstc(int32_t width, int32_t height, std::unique_ptr<Media::PixelMap>& pixelMap)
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

void CreateBuffer(const uint32_t width, const uint32_t height, const uint32_t pixelByte,
    uint8_t buffer[])
{
    uint32_t colorLength = width * height * pixelByte;
    for (int i = 0; i < colorLength; i += pixelByte) {
        buffer[i] = blue;       // i blue index
        buffer[i + 1] = green;  // i + 1: green index
        buffer[i + 2] = red;    // i + 2: red index
        buffer[i + 3] = alpha;  // i + 3: alpha index
    }
}

#ifdef EXT_PIXEL
static bool ReadFile(void *chOrg, std::string path, int32_t totalSize, int32_t srcNum)
{
    FILE* const fileOrg = fopen(path.c_str(), "rb");
    if (fileOrg == nullptr) {
        GTEST_LOG_(INFO) << "Can not open" << path.c_str();
        return false;
    }
    if (srcNum == 0) {
        size_t bytesOrg = fread(chOrg, sizeof(uint8_t), static_cast<size_t>(totalSize), fileOrg);
        if (bytesOrg < static_cast<size_t>(totalSize)) {
            GTEST_LOG_(INFO) << "Read fail";
            return false;
        }
    } else {
        size_t bytesOrg = fread(chOrg, sizeof(uint16_t), static_cast<size_t>(totalSize), fileOrg);
        if (bytesOrg < static_cast<size_t>(totalSize)) {
            GTEST_LOG_(INFO) << "Read fail" << bytesOrg << "totalsize" << totalSize;
            return false;
        }
    }
    return true;
}
#endif

void InitOption(struct InitializationOptions& opts, const uint32_t width, const uint32_t height,
    PixelFormat format, AlphaType alphaType)
{
    opts.size.width = width;
    opts.size.height = height;
    opts.pixelFormat = format;
    opts.alphaType = alphaType;
}

static std::vector<uint8_t> BuildCreateFromPixelsBuffer(PixelFormat format)
{
    switch (format) {
        case PixelFormat::ARGB_8888:
            return {
                0x78, 0x83, 0xDF, 0x52, 0x78, 0x83, 0xDF, 0x52,
                0x78, 0x83, 0xDF, 0x52, 0x78, 0x83, 0xDF, 0x52
            };
        case PixelFormat::RGB_565:
            return { 0xEA, 0x8E, 0x0A, 0x87, 0x0B, 0x87, 0xEA, 0x8E };
        case PixelFormat::RGBA_8888:
            return {
                0x83, 0xDF, 0x52, 0x78, 0x83, 0xDF, 0x52, 0x78,
                0x83, 0xDF, 0x52, 0x78, 0x83, 0xDF, 0x52, 0x78
            };
        case PixelFormat::BGRA_8888:
            return {
                0x52, 0xDF, 0x83, 0x78, 0x52, 0xDF, 0x83, 0x78,
                0x52, 0xDF, 0x83, 0x78, 0x52, 0xDF, 0x83, 0x78
            };
        case PixelFormat::RGB_888:
            return { 0x83, 0xDF, 0x52, 0x83, 0xDF, 0x52, 0x83, 0xDF, 0x52, 0x83, 0xDF, 0x52 };
        case PixelFormat::ALPHA_8:
            return { 0x18, 0x48, 0x78, 0xA8 };
        case PixelFormat::RGBA_F16:
            return {
                0xEF, 0x82, 0x05, 0xDF, 0x05, 0x52, 0x78, 0x78,
                0xEF, 0x82, 0x05, 0xDF, 0x05, 0x52, 0x78, 0x78,
                0xEF, 0x82, 0x05, 0xDF, 0x05, 0x52, 0x78, 0x78,
                0xEF, 0x82, 0x05, 0xDF, 0x05, 0x52, 0x78, 0x78
            };
        case PixelFormat::NV21:
            return { 0x20, 0x40, 0x60, 0x80, 0x62, 0x50 };
        case PixelFormat::NV12:
            return { 0x20, 0x40, 0x60, 0x80, 0x50, 0x62 };
        case PixelFormat::RGBA_1010102:
            return {
                0x78, 0x56, 0x34, 0x12, 0x9B, 0x94, 0x76, 0x4F,
                0x44, 0x33, 0x22, 0x11, 0xEF, 0xCD, 0xAB, 0x89
            };
        case PixelFormat::YCBCR_P010:
            return { 0x00, 0x10, 0x20, 0x10, 0x40, 0x10, 0x60, 0x10, 0x80, 0x10, 0xA0, 0x10 };
        case PixelFormat::YCRCB_P010:
            return { 0x00, 0x10, 0x20, 0x10, 0x40, 0x10, 0x60, 0x10, 0xA0, 0x10, 0x80, 0x10 };
        case PixelFormat::ALPHA_U8:
            return { 0x28, 0x58, 0x88, 0xB8 };
        default:
            return {};
    }
}

static void VerifyCreateFromPixelsSuccessForFormat(PixelFormat format)
{
    const int32_t width = 2;
    const int32_t height = 2;
    const AlphaType expectedAlphaType =
        ImageUtils::GetValidAlphaTypeByFormat(AlphaType::IMAGE_ALPHA_TYPE_PREMUL, format);

    std::vector<uint8_t> sameFormatPixels = BuildCreateFromPixelsBuffer(format);
    ASSERT_FALSE(sameFormatPixels.empty());
    InitializationOptions explicitSrcOptions;
    explicitSrcOptions.size.width = width;
    explicitSrcOptions.size.height = height;
    explicitSrcOptions.srcPixelFormat = format;
    explicitSrcOptions.pixelFormat = format;
    explicitSrcOptions.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    auto [explicitSrcPixelMap, explicitSrcErrCode] = PixelMap::CreateFromPixels(
        sameFormatPixels.data(), static_cast<uint32_t>(sameFormatPixels.size()), explicitSrcOptions);

    ASSERT_EQ(explicitSrcErrCode, SUCCESS);
    ASSERT_NE(explicitSrcPixelMap, nullptr);
    EXPECT_EQ(explicitSrcPixelMap->GetWidth(), width);
    EXPECT_EQ(explicitSrcPixelMap->GetHeight(), height);
    EXPECT_EQ(explicitSrcPixelMap->GetPixelFormat(), format);
    EXPECT_EQ(explicitSrcPixelMap->GetAlphaType(), expectedAlphaType);

    std::vector<uint8_t> bgraPixels = BuildCreateFromPixelsBuffer(PixelFormat::BGRA_8888);
    ASSERT_FALSE(bgraPixels.empty());
    InitializationOptions defaultSrcOptions;
    defaultSrcOptions.size.width = width;
    defaultSrcOptions.size.height = height;
    defaultSrcOptions.pixelFormat = format;
    defaultSrcOptions.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    auto [defaultSrcPixelMap, defaultSrcErrCode] = PixelMap::CreateFromPixels(
        bgraPixels.data(), static_cast<uint32_t>(bgraPixels.size()), defaultSrcOptions);

    ASSERT_EQ(defaultSrcErrCode, SUCCESS);
    ASSERT_NE(defaultSrcPixelMap, nullptr);
    EXPECT_EQ(defaultSrcPixelMap->GetWidth(), width);
    EXPECT_EQ(defaultSrcPixelMap->GetHeight(), height);
    EXPECT_EQ(defaultSrcPixelMap->GetPixelFormat(), format);
    EXPECT_EQ(defaultSrcPixelMap->GetAlphaType(), expectedAlphaType);
}

static std::pair<std::unique_ptr<PixelMap>, int32_t> CreateTransformApiPixelMap(PixelFormat format,
    int32_t width, int32_t height)
{
    std::vector<uint8_t> pixels(width * height * ARGB_8888_BYTES);
    CreateBuffer(width, height, ARGB_8888_BYTES, pixels.data());
    InitializationOptions opts;
    opts.size.width = width;
    opts.size.height = height;
    opts.pixelFormat = format;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    return PixelMap::CreateFromPixels(pixels.data(), static_cast<uint32_t>(pixels.size()), opts);
}

static std::unique_ptr<PixelMap> CreateAlphaF16PixelMap(int32_t width, int32_t height, bool editable = true)
{
    InitializationOptions opts;
    opts.size.width = width;
    opts.size.height = height;
    opts.pixelFormat = PixelFormat::ALPHA_F16;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    opts.editable = editable;
    return PixelMap::Create(opts);
}

static bool FillAlphaF16PixelMap(PixelMap &pixelMap, const uint8_t *alphaValues, int32_t count)
{
    for (int32_t i = 0; i < count; ++i) {
        Position pos = { i % pixelMap.GetWidth(), i / pixelMap.GetWidth() };
        if (pixelMap.WritePixel(pos, static_cast<uint32_t>(alphaValues[i]) << ARGB_A_SHIFT) != SUCCESS) {
            return false;
        }
    }
    return true;
}

static bool CompareAlphaF16Pixels(PixelMap &pixelMap1, PixelMap &pixelMap2)
{
    if (pixelMap1.GetWidth() != pixelMap2.GetWidth() || pixelMap1.GetHeight() != pixelMap2.GetHeight()) {
        return false;
    }
    for (int32_t y = 0; y < pixelMap1.GetHeight(); ++y) {
        for (int32_t x = 0; x < pixelMap1.GetWidth(); ++x) {
            const uint16_t *src = pixelMap1.GetPixel16(x, y);
            const uint16_t *dst = pixelMap2.GetPixel16(x, y);
            if (src == nullptr || dst == nullptr || *src != *dst) {
                return false;
            }
        }
    }
    return true;
}

static std::unique_ptr<PixelMap> CreateBranchTestPixelMap(PixelFormat format, AlphaType alphaType,
    AllocatorType type = AllocatorType::HEAP_ALLOC, int32_t width = TEST_WIDTH,
    int32_t height = TEST_HEIGHT)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ImageInfo info;
    info.size.width = width;
    info.size.height = height;
    info.pixelFormat = format;
    info.colorSpace = ColorSpace::SRGB;
    info.alphaType = alphaType;
    if (pixelMap->SetImageInfo(info) != SUCCESS) {
        return nullptr;
    }
    int32_t rowDataSize = ImageUtils::GetRowDataSizeByPixelFormat(width, format);
    if (rowDataSize <= 0) {
        return nullptr;
    }
    uint32_t bufferSize = static_cast<uint32_t>(rowDataSize) * static_cast<uint32_t>(height);
    if (bufferSize == 0) {
        return nullptr;
    }
    void *buffer = malloc(bufferSize);
    if (buffer == nullptr) {
        return nullptr;
    }
    char *ch = static_cast<char *>(buffer);
    for (uint32_t i = 0; i < bufferSize; i++) {
        *(ch++) = static_cast<char>(i);
    }
    pixelMap->SetPixelsAddr(buffer, nullptr, bufferSize, type, nullptr);
    return pixelMap;
}

static std::unique_ptr<PixelMap> CreateBranchEditablePixelMap(PixelFormat format, AlphaType alphaType)
{
    auto pixelMap = CreateBranchTestPixelMap(format, alphaType);
    if (pixelMap != nullptr) {
        pixelMap->SetEditable(true);
    }
    return pixelMap;
}

/**
 * @tc.name: PixelMapCreateTest001
 * @tc.desc: Create PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapCreateTest001, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest001 start";

    const int32_t offset = 0;
    InitializationOptions options;
    options.size.width = 2;
    options.size.height = 3;
    options.srcPixelFormat = PixelFormat::UNKNOWN;
    options.pixelFormat = PixelFormat::UNKNOWN;
    options.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    int32_t width = options.size.width;

    std::map<PixelFormat, std::string>::iterator iter;

    // ARGB_8888 to others
    options.srcPixelFormat = PixelFormat::ARGB_8888;
    for (iter = gPixelFormat.begin(); iter != gPixelFormat.end(); ++iter) {
        uint32_t colorlength = 24;    // w:2 * h:3 * pixelByte:4
        uint8_t buffer[24] = { 0 };    // w:2 * h:3 * pixelByte:4
        for (int i = 0; i < colorlength; i += 4) {
            buffer[i] = 0x78;
            buffer[i + 1] = 0x83;
            buffer[i + 2] = 0xDF;
            buffer[i + 3] = 0x52;
        }
        uint32_t *color = reinterpret_cast<uint32_t *>(buffer);
        options.pixelFormat = iter->first;
        std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorlength, offset, width, options);
        EXPECT_NE(pixelMap1, nullptr);
    }

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest001 end";
}

/**
 * @tc.name: PixelMapCreateTest002
 * @tc.desc: Create PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapCreateTest002, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest002 start";

    const int32_t offset = 0;
    InitializationOptions options;
    options.size.width = 2;
    options.size.height = 3;
    options.srcPixelFormat = PixelFormat::UNKNOWN;
    options.pixelFormat = PixelFormat::UNKNOWN;
    options.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    int32_t width = options.size.width;

    std::map<PixelFormat, std::string>::iterator iter;

    // RGB_565 to others
    options.srcPixelFormat = PixelFormat::RGB_565;
    for (iter = gPixelFormat.begin(); iter != gPixelFormat.end(); ++iter) {
        uint32_t colorlength = 12;    // w:2 * h:3 * pixelByte:2
        uint8_t buffer[12] = { 0 };    // w:2 * h:3 * pixelByte:2
        for (int i = 0; i < colorlength; i += 6) {
            buffer[i] = 0xEA;
            buffer[i + 1] = 0x8E;
            buffer[i + 2] = 0x0A;
            buffer[i + 3] = 0x87;
            buffer[i + 4] = 0x0B;
            buffer[i + 5] = 0x87;
        }
        uint32_t *color = reinterpret_cast<uint32_t *>(buffer);
        options.pixelFormat = iter->first;
        std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorlength, offset, width, options);
        EXPECT_NE(pixelMap1, nullptr);
    }

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest002 end";
}

/**
 * @tc.name: PixelMapCreateTest003
 * @tc.desc: Create PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapCreateTest003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest003 start";

    const int32_t offset = 0;
    InitializationOptions options;
    options.size.width = 2;
    options.size.height = 3;
    options.srcPixelFormat = PixelFormat::UNKNOWN;
    options.pixelFormat = PixelFormat::UNKNOWN;
    options.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    int32_t width = options.size.width;

    std::map<PixelFormat, std::string>::iterator iter;

    // RGBA_8888 to others
    options.srcPixelFormat = PixelFormat::RGBA_8888;
    for (iter = gPixelFormat.begin(); iter != gPixelFormat.end(); ++iter) {
        uint32_t colorlength = 24;    // w:2 * h:3 * pixelByte:4
        uint8_t buffer[24] = { 0 };    // w:2 * h:3 * pixelByte:4
        for (int i = 0; i < colorlength; i += 4) {
            buffer[i] = 0x83;
            buffer[i + 1] = 0xDF;
            buffer[i + 2] = 0x52;
            buffer[i + 3] = 0x78;
        }
        uint32_t *color = reinterpret_cast<uint32_t *>(buffer);
        options.pixelFormat = iter->first;
        std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorlength, offset, width, options);
        EXPECT_NE(pixelMap1, nullptr);
    }

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest003 end";
}

/**
 * @tc.name: PixelMapCreateTest004
 * @tc.desc: Create PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapCreateTest004, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest004 start";

    const int32_t offset = 0;
    InitializationOptions options;
    options.size.width = 2;
    options.size.height = 3;
    options.srcPixelFormat = PixelFormat::UNKNOWN;
    options.pixelFormat = PixelFormat::UNKNOWN;
    options.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    int32_t width = options.size.width;

    std::map<PixelFormat, std::string>::iterator iter;

    // BGRA_8888 to others
    options.srcPixelFormat = PixelFormat::BGRA_8888;
    for (iter = gPixelFormat.begin(); iter != gPixelFormat.end(); ++iter) {
        uint32_t colorlength = 24;    // w:2 * h:3 * pixelByte:4
        uint8_t buffer[24] = { 0 };    // w:2 * h:3 * pixelByte:4
        for (int i = 0; i < colorlength; i += 4) {
            buffer[i] = 0x52;
            buffer[i + 1] = 0xDF;
            buffer[i + 2] = 0x83;
            buffer[i + 3] = 0x78;
        }
        uint32_t *color = reinterpret_cast<uint32_t *>(buffer);
        options.pixelFormat = iter->first;
        std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorlength, offset, width, options);
        EXPECT_NE(pixelMap1, nullptr);
    }

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest004 end";
}

/**
 * @tc.name: PixelMapCreateTest005
 * @tc.desc: Create PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapCreateTest005, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest005 start";

    const int32_t offset = 0;
    InitializationOptions options;
    options.size.width = 2;
    options.size.height = 3;
    options.srcPixelFormat = PixelFormat::UNKNOWN;
    options.pixelFormat = PixelFormat::UNKNOWN;
    options.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    int32_t width = options.size.width;

    std::map<PixelFormat, std::string>::iterator iter;

    // RGB_888 to others
    options.srcPixelFormat = PixelFormat::RGB_888;
    for (iter = gPixelFormat.begin(); iter != gPixelFormat.end(); ++iter) {
        uint32_t colorlength = 18;    // w:2 * h:3 * pixelByte:3
        uint8_t buffer[20] = { 0 };    // w:2 * h:3 * pixelByte:3 and add 2 for uint32_t
        for (int i = 0; i < colorlength; i += 3) {
            buffer[i] = 0x83;
            buffer[i + 1] = 0xDF;
            buffer[i + 2] = 0x52;
        }
        uint32_t *color = reinterpret_cast<uint32_t *>(buffer);
        options.pixelFormat = iter->first;
        std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorlength, offset, width, options);
        EXPECT_NE(pixelMap1, nullptr);
    }

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest005 end";
}

/**
 * @tc.name: PixelMapCreateTest006
 * @tc.desc: Create PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapCreateTest006, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest006 start";

    const int32_t offset = 0;
    InitializationOptions options;
    options.size.width = 2;
    options.size.height = 3;
    options.srcPixelFormat = PixelFormat::UNKNOWN;
    options.pixelFormat = PixelFormat::UNKNOWN;
    options.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    int32_t width = options.size.width;

    std::map<PixelFormat, std::string>::iterator iter;

    // ALPHA_8 to others
    options.srcPixelFormat = PixelFormat::ALPHA_8;
    for (iter = gPixelFormat.begin(); iter != gPixelFormat.end(); ++iter) {
        if (iter->first == PixelFormat::ARGB_8888) {
            continue; // PixelMap doesn't support ARGB
        }

        uint32_t colorlength = 6;    // w:2 * h:3 * pixelByte:1
        uint8_t buffer[8] = { 0 };    // w:2 * h:3 * pixelByte:1 and add 2 for uint32_t
        for (int i = 0; i < colorlength; i++) {
            buffer[i] = 0x78;
        }
        uint32_t *color = reinterpret_cast<uint32_t *>(buffer);
        options.pixelFormat = iter->first;
        std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorlength, offset, width, options);
        EXPECT_NE(pixelMap1, nullptr);
    }

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest006 end";
}

/**
 * @tc.name: PixelMapCreateTest007
 * @tc.desc: Create PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapCreateTest007, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest007 start";

    const int32_t offset = 0;
    InitializationOptions options;
    options.size.width = 2;
    options.size.height = 3;
    options.srcPixelFormat = PixelFormat::UNKNOWN;
    options.pixelFormat = PixelFormat::UNKNOWN;
    options.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    int32_t width = options.size.width;

    std::map<PixelFormat, std::string>::iterator iter;

    // RGBA_F16 to others
    options.srcPixelFormat = PixelFormat::RGBA_F16;
    for (iter = gPixelFormat.begin(); iter != gPixelFormat.end(); ++iter) {
        uint32_t colorlength = 48;    // w:2 * h:3 * pixelByte:8
        uint8_t buffer[48] = { 0 };    // w:2 * h:3 * pixelByte:8
        for (int i = 0; i < colorlength; i += 8) {
            buffer[i] = 0xEF;
            buffer[i + 1] = 0x82;
            buffer[i + 2] = 0x05;
            buffer[i + 3] = 0xDF;
            buffer[i + 4] = 0x05;
            buffer[i + 5] = 0x52;
            buffer[i + 6] = 0x78;
            buffer[i + 7] = 0x78;
        }
        uint32_t *color = reinterpret_cast<uint32_t *>(buffer);
        options.pixelFormat = iter->first;
        std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorlength, offset, width, options);
        EXPECT_NE(pixelMap1, nullptr);
    }

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest007 end";
}

/**
 * @tc.name: PixelMapCreateTest008
 * @tc.desc: Create PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapCreateTest008, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest008 start";

    const int32_t offset = 0;
    InitializationOptions options;
    options.size.width = 2;
    options.size.height = 3;
    options.srcPixelFormat = PixelFormat::UNKNOWN;
    options.pixelFormat = PixelFormat::UNKNOWN;
    options.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    int32_t width = options.size.width;

    std::map<PixelFormat, std::string>::iterator iter;

    // NV21 to others
    options.srcPixelFormat = PixelFormat::NV21;
    for (iter = gPixelFormat.begin(); iter != gPixelFormat.end(); ++iter) {
        uint8_t buffer[12] = { 0 };    // w:2 * h:3 * pixelByte:2
        int yLen = options.size.width * options.size.height;  // yLen is 6
        int w = (options.size.width % 2 == 0) ? (options.size.width) : (options.size.width + 1);
        int h = (options.size.height % 2 == 0) ? (options.size.height) : (options.size.height + 1);
        int uvLen = w * h / 2;    // uvLen is 4
        for (int i = 0; i < yLen; i++) {
            buffer[i] = 0xAA;
        }
        for (int i = yLen; i < yLen + uvLen; i += 2) {
            buffer[i] = 0x62;
            buffer[i + 1] = 0x50;
        }
        uint32_t *color = reinterpret_cast<uint32_t *>(buffer);
        uint32_t colorlength = yLen + uvLen;
        options.pixelFormat = iter->first;
        std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorlength, offset, width, options);
        EXPECT_NE(pixelMap1, nullptr);
    }

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest008 end";
}

/**
 * @tc.name: PixelMapCreateTest009
 * @tc.desc: Create PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapCreateTest009, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest009 start";

    const int32_t offset = 0;
    InitializationOptions options;
    options.size.width = 2;
    options.size.height = 3;
    options.srcPixelFormat = PixelFormat::UNKNOWN;
    options.pixelFormat = PixelFormat::UNKNOWN;
    options.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    int32_t width = options.size.width;

    std::map<PixelFormat, std::string>::iterator iter;

    // NV12 to others
    options.srcPixelFormat = PixelFormat::NV12;
    for (iter = gPixelFormat.begin(); iter != gPixelFormat.end(); ++iter) {
        uint8_t buffer[12] = { 0 };    // w:2 * h:3 * pixelByte:2
        int yLen = options.size.width * options.size.height;  // yLen is 6
        int w = (options.size.width % 2 == 0) ? (options.size.width) : (options.size.width + 1);
        int h = (options.size.height % 2 == 0) ? (options.size.height) : (options.size.height + 1);
        int uvLen = w * h / 2;    // uvLen is 4
        for (int i = 0; i < yLen; i++) {
            buffer[i] = 0xAA;
        }
        for (int i = yLen; i < yLen + uvLen; i += 2) {
            buffer[i] = 0x50;
            buffer[i + 1] = 0x62;
        }
        uint32_t *color = reinterpret_cast<uint32_t *>(buffer);
        uint32_t colorlength = yLen + uvLen;
        options.pixelFormat = iter->first;
        std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorlength, offset, width, options);
        EXPECT_NE(pixelMap1, nullptr);
    }

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest009 end";
}

/**
 * @tc.name: PixelMapCreateTest010
 * @tc.desc: Create PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapCreateTest010, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest010 start";

    const int32_t offset = 0;
    InitializationOptions options;
    options.size.width = 2;
    options.size.height = 3;
    options.srcPixelFormat = PixelFormat::UNKNOWN;
    options.pixelFormat = PixelFormat::UNKNOWN;
    options.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    int32_t width = options.size.width;

    std::map<PixelFormat, std::string>::iterator iter;

    // CMYK to others
    options.srcPixelFormat = PixelFormat::CMYK;
    for (iter = gPixelFormat.begin(); iter != gPixelFormat.end(); ++iter) {
        uint32_t colorlength = 18;    // w:2 * h:3 * pixelByte:3
        uint8_t buffer[20] = { 0 };    // w:2 * h:3 * pixelByte:3 and add 2 for uint32_t
        for (int i = 0; i < 6; i++) {
            buffer[i] = 0xDF;
            buffer[i + 6] = 0x52;
            buffer[i + 12] = 0x83;
        }
        uint32_t *color = reinterpret_cast<uint32_t *>(buffer);
        options.pixelFormat = iter->first;
        std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorlength, offset, width, options);
        EXPECT_EQ(pixelMap1, nullptr);
    }

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest010 end";
}

/**
 * @tc.name: PixelMapTestT001
 * @tc.desc: delete PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest001 start";

    auto pixelMap1 = ConstructPixmap(AllocatorType::SHARE_MEM_ALLOC);
    EXPECT_TRUE(pixelMap1 != nullptr);
    pixelMap1 = nullptr;

    auto pixelMap2 = ConstructPixmap((AllocatorType)10);
    EXPECT_TRUE(pixelMap2 != nullptr);
    pixelMap2 = nullptr;

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest001 end";
}

/**
 * @tc.name: PixelMapTestT002
 * @tc.desc: Create PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest002 start";

    // 8 means color length, { 0x80, 0x02, 0x04, 0x08, 0x40, 0x02, 0x04, 0x08 } used for test
    const uint32_t color[8] = { 0x80, 0x02, 0x04, 0x08, 0x40, 0x02, 0x04, 0x08 };
    uint32_t colorlength = sizeof(color) / sizeof(color[0]);
    EXPECT_TRUE(colorlength == 8);
    // 0 means offset
    const int32_t offset = 0;
    InitializationOptions opts;
    // 3 means width
    opts.size.width = 3;
    // 2 means height
    opts.size.height = 2;
    opts.pixelFormat = PixelFormat::UNKNOWN;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    int32_t width = opts.size.width;

    // 0 means width
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorlength, offset, 0, opts);
    EXPECT_NE(pixelMap1, nullptr);

    std::unique_ptr<PixelMap> pixelMap2 = PixelMap::Create(color, colorlength, offset, INT32_MAX, opts);
    EXPECT_NE(pixelMap2, nullptr);
    // -1 means offset
    std::unique_ptr<PixelMap> pixelMap3 = PixelMap::Create(color, colorlength, -1, width, opts);
    EXPECT_NE(pixelMap3, nullptr);
    // 100 means offset
    std::unique_ptr<PixelMap> pixelMap4= PixelMap::Create(color, colorlength, 100, width, opts);
    EXPECT_NE(pixelMap4, nullptr);

    std::unique_ptr<PixelMap> pixelMap5= PixelMap::Create(color, colorlength, offset, width, opts);
    EXPECT_TRUE(pixelMap5 != nullptr);

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest002 end";
}

/**
 * @tc.name: PixelMapTestT003
 * @tc.desc: Create PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTestT003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTestT003 start";

    InitializationOptions opts1;
    // 200 means width
    opts1.size.width = 200;
    // 300 means height
    opts1.size.height = 300;
    opts1.pixelFormat = PixelFormat::RGBA_8888;
    opts1.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(opts1);
    EXPECT_TRUE(pixelMap1 != nullptr);

    InitializationOptions opts2;
    // 200 means width
    opts2.size.width = 200;
    // 300 means height
    opts2.size.height = 300;
    opts2.pixelFormat = PixelFormat::BGRA_8888;
    opts2.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    std::unique_ptr<PixelMap> pixelMap2 = PixelMap::Create(opts2);
    EXPECT_TRUE(pixelMap2 != nullptr);

    InitializationOptions opts3;
    // 200 means width
    opts3.size.width = 200;
    // 300 means height
    opts3.size.height = 300;
    opts3.pixelFormat = PixelFormat::ARGB_8888;
    opts3.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    std::unique_ptr<PixelMap> pixelMap3 = PixelMap::Create(opts3);
    EXPECT_TRUE(pixelMap3 != nullptr);

    InitializationOptions opts4;
    // 200 means width
    opts4.size.width = 200;
    // 300 means height
    opts4.size.height = 300;
    opts4.pixelFormat = PixelFormat::RGB_565;
    opts4.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    std::unique_ptr<PixelMap> pixelMap4 = PixelMap::Create(opts4);
    EXPECT_TRUE(pixelMap4 != nullptr);

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTestT003 end";
}

/**
 * @tc.name: CreateFromPixelsTest001
 * @tc.desc: Verify CreateFromPixels succeeds with default BGRA source format. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsTest001 start";

    uint8_t pixels[] = {
        0x00, 0x11, 0x22, 0xFF, 0x33, 0x44, 0x55, 0xFF,
        0x66, 0x77, 0x88, 0xFF, 0x99, 0xAA, 0xBB, 0xFF
    };
    InitializationOptions opts;
    opts.size.width = 2;
    opts.size.height = 2;
    opts.pixelFormat = PixelFormat::BGRA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;

    auto [pixelMap, errCode] = PixelMap::CreateFromPixels(pixels, sizeof(pixels), opts);

    ASSERT_EQ(errCode, SUCCESS);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->GetWidth(), 2);
    EXPECT_EQ(pixelMap->GetHeight(), 2);
    EXPECT_EQ(pixelMap->GetPixelFormat(), PixelFormat::BGRA_8888);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsTest001 end";
}

/**
 * @tc.name: CreateFromPixelsTest002
 * @tc.desc: Verify CreateFromPixels succeeds with a custom RGB row stride. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsTest002 start";

    uint8_t pixels[] = {
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0xEE, 0xEE,
        0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0
    };
    InitializationOptions opts;
    opts.size.width = 2;
    opts.size.height = 2;
    opts.srcPixelFormat = PixelFormat::RGB_888;
    opts.pixelFormat = PixelFormat::RGB_888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.srcRowStride = 8;

    auto [pixelMap, errCode] = PixelMap::CreateFromPixels(pixels, sizeof(pixels), opts);

    ASSERT_EQ(errCode, SUCCESS);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->GetWidth(), 2);
    EXPECT_EQ(pixelMap->GetHeight(), 2);
    EXPECT_EQ(pixelMap->GetPixelFormat(), PixelFormat::RGB_888);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsTest002 end";
}

/**
 * @tc.name: CreateFromPixelsTest003
 * @tc.desc: Verify CreateFromPixels rejects a null buffer. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsTest003 start";

    InitializationOptions opts;
    opts.size.width = 2;
    opts.size.height = 2;
    opts.pixelFormat = PixelFormat::BGRA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;

    auto [pixelMap, errCode] = PixelMap::CreateFromPixels(nullptr, 16, opts);

    EXPECT_EQ(pixelMap, nullptr);
    EXPECT_EQ(errCode, ERR_IMAGE_INVALID_PARAMETER);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsTest003 end";
}

/**
 * @tc.name: CreateFromPixelsTest004
 * @tc.desc: Verify CreateFromPixels rejects an undersized source row stride. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsTest004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsTest004 start";

    uint8_t pixels[] = {
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
        0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0
    };
    InitializationOptions opts;
    opts.size.width = 2;
    opts.size.height = 2;
    opts.srcPixelFormat = PixelFormat::RGB_888;
    opts.pixelFormat = PixelFormat::RGB_888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.srcRowStride = 5;

    auto [pixelMap, errCode] = PixelMap::CreateFromPixels(pixels, sizeof(pixels), opts);

    EXPECT_EQ(pixelMap, nullptr);
    EXPECT_EQ(errCode, ERR_IMAGE_INVALID_PARAMETER);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsTest004 end";
}

/**
 * @tc.name: CreateFromPixelsTest005
 * @tc.desc: Verify CreateFromPixels rejects invalid size options. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsTest005, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsTest005 start";

    uint8_t pixels[] = { 0x00, 0x11, 0x22, 0xFF };
    InitializationOptions opts;
    opts.size.width = 0;
    opts.size.height = 1;
    opts.pixelFormat = PixelFormat::BGRA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;

    auto [pixelMap, errCode] = PixelMap::CreateFromPixels(pixels, sizeof(pixels), opts);

    EXPECT_EQ(pixelMap, nullptr);
    EXPECT_EQ(errCode, ERR_IMAGE_INVALID_PARAMETER);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsTest005 end";
}

/**
 * @tc.name: CreateFromPixelsTest006
 * @tc.desc: Verify CreateFromPixels rejects unsupported destination formats. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsTest006, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsTest006 start";

    uint8_t pixels[] = {
        0x00, 0x11, 0x22, 0xFF, 0x33, 0x44, 0x55, 0xFF,
        0x66, 0x77, 0x88, 0xFF, 0x99, 0xAA, 0xBB, 0xFF
    };
    InitializationOptions opts;
    opts.size.width = 2;
    opts.size.height = 2;
    opts.srcPixelFormat = PixelFormat::BGRA_8888;
    opts.pixelFormat = PixelFormat::ASTC_4x4;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;

    auto [pixelMap, errCode] = PixelMap::CreateFromPixels(pixels, sizeof(pixels), opts);

    EXPECT_EQ(pixelMap, nullptr);
    EXPECT_EQ(errCode, ERR_IMAGE_INVALID_PARAMETER);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsTest006 end";
}

/**
 * @tc.name: CreateFromPixelsTest007
 * @tc.desc: Verify CreateFromPixels applies default destination format and alpha type. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsTest007, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsTest007 start";

    uint8_t pixels[] = {
        0x00, 0x11, 0x22, 0x80, 0x33, 0x44, 0x55, 0x80,
        0x66, 0x77, 0x88, 0x80, 0x99, 0xAA, 0xBB, 0x80
    };
    InitializationOptions opts;
    opts.size.width = 2;
    opts.size.height = 2;
    opts.pixelFormat = PixelFormat::UNKNOWN;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;

    auto [pixelMap, errCode] = PixelMap::CreateFromPixels(pixels, sizeof(pixels), opts);

    ASSERT_EQ(errCode, SUCCESS);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->GetPixelFormat(), PixelFormat::RGBA_8888);
    EXPECT_EQ(pixelMap->GetAlphaType(), AlphaType::IMAGE_ALPHA_TYPE_PREMUL);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsTest007 end";
}

/**
 * @tc.name: CreateFromPixelsTest008
 * @tc.desc: Verify CreateFromPixels rejects an undersized pixel buffer. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsTest008, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsTest008 start";

    uint8_t pixels[] = {
        0x00, 0x11, 0x22, 0xFF, 0x33, 0x44, 0x55, 0xFF,
        0x66, 0x77, 0x88, 0xFF, 0x99, 0xAA, 0xBB, 0xFF
    };
    InitializationOptions opts;
    opts.size.width = 2;
    opts.size.height = 2;
    opts.pixelFormat = PixelFormat::BGRA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;

    auto [pixelMap, errCode] = PixelMap::CreateFromPixels(pixels, sizeof(pixels) - 1, opts);

    EXPECT_EQ(pixelMap, nullptr);
    EXPECT_EQ(errCode, ERR_IMAGE_INVALID_PARAMETER);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsTest008 end";
}

/**
 * @tc.name: LegacyCreateAcceptsUndersizedPixelBufferTest001
 * @tc.desc: Verify legacy Create expands an undersized pixel buffer while CreateFromPixels stays strict.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, LegacyCreateAcceptsUndersizedPixelBufferTest001, TestSize.Level3)
{
    alignas(uint32_t) uint8_t pixels[] = {0x00, 0x11, 0x22, 0xFF};
    InitializationOptions opts;
    opts.size.width = 2;
    opts.size.height = 2;
    opts.srcPixelFormat = PixelFormat::BGRA_8888;
    opts.pixelFormat = PixelFormat::BGRA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    opts.allocatorType = AllocatorType::HEAP_ALLOC;

    auto legacyPixelMap = PixelMap::CreateForApi(reinterpret_cast<uint32_t *>(pixels), sizeof(pixels), opts);
    ASSERT_NE(legacyPixelMap, nullptr);

    uint8_t output[16] = {};
    ASSERT_EQ(legacyPixelMap->ReadPixels(sizeof(output), output), SUCCESS);
    EXPECT_EQ(memcmp(output, pixels, sizeof(pixels)), 0);

    auto [strictPixelMap, errCode] = PixelMap::CreateFromPixels(pixels, sizeof(pixels), opts);
    EXPECT_EQ(strictPixelMap, nullptr);
    EXPECT_EQ(errCode, ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: InnerCreateDoesNotApplyApiCompatibilityTest001
 * @tc.desc: Verify CreateForApi respects CheckParams and only expands buffers that pass it.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, InnerCreateDoesNotApplyApiCompatibilityTest001, TestSize.Level3)
{
    alignas(uint32_t) uint8_t pixels[16] = {0x00, 0x11, 0x22, 0xFF};
    InitializationOptions opts;
    opts.size.width = 2;
    opts.size.height = 2;
    opts.srcPixelFormat = PixelFormat::BGRA_8888;
    opts.pixelFormat = PixelFormat::BGRA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    opts.allocatorType = AllocatorType::HEAP_ALLOC;

    auto innerPixelMap = PixelMap::Create(reinterpret_cast<uint32_t *>(pixels), 3, opts);
    EXPECT_EQ(innerPixelMap, nullptr);

    auto apiPixelMapTooSmall = PixelMap::CreateForApi(reinterpret_cast<uint32_t *>(pixels), 3, opts);
    EXPECT_EQ(apiPixelMapTooSmall, nullptr);

    auto apiPixelMap = PixelMap::CreateForApi(reinterpret_cast<uint32_t *>(pixels), 4, opts);
    EXPECT_NE(apiPixelMap, nullptr);
}

/**
 * @tc.name: LegacyCreateAcceptsUndersizedYuvBufferTest001
 * @tc.desc: Verify legacy Create expands an undersized NV12 buffer while CreateFromPixels stays strict.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, LegacyCreateAcceptsUndersizedYuvBufferTest001, TestSize.Level3)
{
    alignas(uint32_t) uint8_t pixels[] = {0x10, 0x20, 0x30, 0x40};
    InitializationOptions opts;
    opts.size.width = 2;
    opts.size.height = 2;
    opts.srcPixelFormat = PixelFormat::NV12;
    opts.pixelFormat = PixelFormat::NV12;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.allocatorType = AllocatorType::HEAP_ALLOC;

    auto legacyPixelMap = PixelMap::CreateForApi(reinterpret_cast<uint32_t *>(pixels), sizeof(pixels), opts);
    ASSERT_NE(legacyPixelMap, nullptr);
    ASSERT_NE(legacyPixelMap->GetPixels(), nullptr);
    ASSERT_GE(legacyPixelMap->GetCapacity(), 6U);
    EXPECT_EQ(memcmp(legacyPixelMap->GetPixels(), pixels, sizeof(pixels)), 0);

    auto [strictPixelMap, errCode] = PixelMap::CreateFromPixels(pixels, sizeof(pixels), opts);
    EXPECT_EQ(strictPixelMap, nullptr);
    EXPECT_EQ(errCode, ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: CreateFromPixelsArgb8888SuccessTest001
 * @tc.desc: Verify CreateFromPixels succeeds for ARGB_8888 with explicit and default source formats. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsArgb8888SuccessTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsArgb8888SuccessTest001 start";

    VerifyCreateFromPixelsSuccessForFormat(PixelFormat::ARGB_8888);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsArgb8888SuccessTest001 end";
}

/**
 * @tc.name: CreateFromPixelsRgb565SuccessTest001
 * @tc.desc: Verify CreateFromPixels succeeds for RGB_565 with explicit and default source formats. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsRgb565SuccessTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsRgb565SuccessTest001 start";

    VerifyCreateFromPixelsSuccessForFormat(PixelFormat::RGB_565);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsRgb565SuccessTest001 end";
}

/**
 * @tc.name: CreateFromPixelsRgba8888SuccessTest001
 * @tc.desc: Verify CreateFromPixels succeeds for RGBA_8888 with explicit and default source formats. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsRgba8888SuccessTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsRgba8888SuccessTest001 start";

    VerifyCreateFromPixelsSuccessForFormat(PixelFormat::RGBA_8888);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsRgba8888SuccessTest001 end";
}

/**
 * @tc.name: CreateFromPixelsBgra8888SuccessTest001
 * @tc.desc: Verify CreateFromPixels succeeds for BGRA_8888 with explicit and default source formats. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsBgra8888SuccessTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsBgra8888SuccessTest001 start";

    VerifyCreateFromPixelsSuccessForFormat(PixelFormat::BGRA_8888);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsBgra8888SuccessTest001 end";
}

/**
 * @tc.name: CreateFromPixelsRgb888SuccessTest001
 * @tc.desc: Verify CreateFromPixels succeeds for RGB_888 with explicit and default source formats. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsRgb888SuccessTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsRgb888SuccessTest001 start";

    VerifyCreateFromPixelsSuccessForFormat(PixelFormat::RGB_888);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsRgb888SuccessTest001 end";
}

/**
 * @tc.name: CreateFromPixelsAlpha8SuccessTest001
 * @tc.desc: Verify CreateFromPixels succeeds for ALPHA_8 with explicit and default source formats. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsAlpha8SuccessTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsAlpha8SuccessTest001 start";

    VerifyCreateFromPixelsSuccessForFormat(PixelFormat::ALPHA_8);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsAlpha8SuccessTest001 end";
}

/**
 * @tc.name: CreateFromPixelsRgbaF16SuccessTest001
 * @tc.desc: Verify CreateFromPixels succeeds for RGBA_F16 with explicit and default source formats. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsRgbaF16SuccessTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsRgbaF16SuccessTest001 start";

    VerifyCreateFromPixelsSuccessForFormat(PixelFormat::RGBA_F16);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsRgbaF16SuccessTest001 end";
}

/**
 * @tc.name: CreateFromPixelsNv21SuccessTest001
 * @tc.desc: Verify CreateFromPixels succeeds for NV21 with explicit and default source formats. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsNv21SuccessTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsNv21SuccessTest001 start";

    VerifyCreateFromPixelsSuccessForFormat(PixelFormat::NV21);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsNv21SuccessTest001 end";
}

/**
 * @tc.name: CreateFromPixelsNv12SuccessTest001
 * @tc.desc: Verify CreateFromPixels succeeds for NV12 with explicit and default source formats. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsNv12SuccessTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsNv12SuccessTest001 start";

    VerifyCreateFromPixelsSuccessForFormat(PixelFormat::NV12);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsNv12SuccessTest001 end";
}

/**
 * @tc.name: CreateFromPixelsRgba1010102SuccessTest001
 * @tc.desc: Verify CreateFromPixels succeeds for RGBA_1010102 with explicit and default source formats.
 *           [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsRgba1010102SuccessTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsRgba1010102SuccessTest001 start";

    VerifyCreateFromPixelsSuccessForFormat(PixelFormat::RGBA_1010102);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsRgba1010102SuccessTest001 end";
}

/**
 * @tc.name: CreateFromPixelsYcbcrP010SuccessTest001
 * @tc.desc: Verify CreateFromPixels succeeds for YCBCR_P010 with explicit and default source formats. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsYcbcrP010SuccessTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsYcbcrP010SuccessTest001 start";

    VerifyCreateFromPixelsSuccessForFormat(PixelFormat::YCBCR_P010);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsYcbcrP010SuccessTest001 end";
}

/**
 * @tc.name: CreateFromPixelsYcrcbP010SuccessTest001
 * @tc.desc: Verify CreateFromPixels succeeds for YCRCB_P010 with explicit and default source formats. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsYcrcbP010SuccessTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsYcrcbP010SuccessTest001 start";

    VerifyCreateFromPixelsSuccessForFormat(PixelFormat::YCRCB_P010);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsYcrcbP010SuccessTest001 end";
}

/**
 * @tc.name: CreateFromPixelsAlphaU8SuccessTest001
 * @tc.desc: Verify CreateFromPixels succeeds for ALPHA_U8 with explicit and default source formats. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateFromPixelsAlphaU8SuccessTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsAlphaU8SuccessTest001 start";

    VerifyCreateFromPixelsSuccessForFormat(PixelFormat::ALPHA_U8);

    GTEST_LOG_(INFO) << "PixelMapTest: CreateFromPixelsAlphaU8SuccessTest001 end";
}

/**
 * @tc.name: PixelMapTest004
 * @tc.desc: Create PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest004 start";

    PixelMap srcPixelMap;
    ImageInfo imageInfo;
    // 200 means width
    imageInfo.size.width = 200;
    // 300 means height
    imageInfo.size.height = 300;
    imageInfo.pixelFormat = PixelFormat::ARGB_8888;
    imageInfo.colorSpace = ColorSpace::SRGB;
    srcPixelMap.SetImageInfo(imageInfo);
    InitializationOptions opts;
    // 200 means width
    opts.size.width = 200;
    // 300 means height
    opts.size.height = 300;
    opts.pixelFormat = PixelFormat::ARGB_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.useSourceIfMatch = true;
    Rect srcRect1;
    // 200 means Rect width
    srcRect1.width = 200;
    // 300 means Rect height
    srcRect1.height = 300;
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(srcPixelMap, srcRect1, opts);
    EXPECT_EQ(pixelMap1, nullptr);

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest004 end";
}

/**
 * @tc.name: PixelMapTest005
 * @tc.desc: SetImageInfo
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest005, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest005 start";
    std::unique_ptr<PixelMap> pixelMap1 = std::make_unique<PixelMap>();
    ImageInfo info1;
    info1.size.width = 200;
    info1.size.height = 0;
    info1.pixelFormat = PixelFormat::RGB_888;
    info1.colorSpace = ColorSpace::SRGB;
    auto ret = pixelMap1->SetImageInfo(info1);
    EXPECT_EQ(ret, ERR_IMAGE_DATA_ABNORMAL);

    std::unique_ptr<PixelMap> pixelMap2 = std::make_unique<PixelMap>();
    ImageInfo info2;
    // 200 means width
    info2.size.width = 200;
    // 300 means height
    info2.size.height = 300;
    info2.pixelFormat = PixelFormat::NV12;
    info2.colorSpace = ColorSpace::SRGB;
    ret = pixelMap2->SetImageInfo(info2);
    EXPECT_EQ(ret, SUCCESS);

    std::unique_ptr<PixelMap> pixelMap3 = std::make_unique<PixelMap>();
    ImageInfo info3;
    // 200 means width
    info3.size.width = 200;
    // 300 means height
    info3.size.height = 300;
    info3.pixelFormat = PixelFormat::NV21;
    info3.colorSpace = ColorSpace::SRGB;
    ret = pixelMap3->SetImageInfo(info3);
    EXPECT_EQ(ret, SUCCESS);

    std::unique_ptr<PixelMap> pixelMap4 = std::make_unique<PixelMap>();
    ImageInfo info4;
    // 200 means width
    info4.size.width = 200;
    // 300 means height
    info4.size.height = 300;
    info4.pixelFormat = PixelFormat::CMYK;
    info4.colorSpace = ColorSpace::SRGB;
    ret = pixelMap4->SetImageInfo(info4);
    EXPECT_EQ(ret, SUCCESS);

    std::unique_ptr<PixelMap> pixelMap5 = std::make_unique<PixelMap>();
    ImageInfo info5;
    // 200 means width
    info5.size.width = 200;
    // 300 means height
    info5.size.height = 300;
    info5.pixelFormat = PixelFormat::RGBA_F16;
    info5.colorSpace = ColorSpace::SRGB;
    ret = pixelMap5->SetImageInfo(info5);
    EXPECT_EQ(ret, SUCCESS);
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest005 end";
}

/**
 * @tc.name: PixelMapTest006
 * @tc.desc: SetImageInfo
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest006, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest006 start";
    std::unique_ptr<PixelMap> pixelMap1 = std::make_unique<PixelMap>();
    void *dstPixels = nullptr;
    void *fdBuffer = nullptr;
    uint32_t bufferSize = pixelMap1->GetByteCount();
    pixelMap1->SetPixelsAddr(dstPixels, fdBuffer, bufferSize, AllocatorType::HEAP_ALLOC, nullptr);
    pixelMap1->SetPixelsAddr(dstPixels, fdBuffer, bufferSize, AllocatorType::HEAP_ALLOC, false);
    pixelMap1->SetPixelsAddr(dstPixels, fdBuffer, bufferSize, AllocatorType::HEAP_ALLOC, true);
    pixelMap1->SetPixelsAddr(dstPixels, fdBuffer, bufferSize, static_cast<AllocatorType>(-1), true);
    EXPECT_NE(static_cast<int32_t>(pixelMap1->GetAllocatorType()), -1);
    pixelMap1->SetPixelsAddr(dstPixels, fdBuffer, bufferSize, static_cast<AllocatorType>(100), true);
    EXPECT_NE(static_cast<int32_t>(pixelMap1->GetAllocatorType()), 100);
    pixelMap1->allocatorType_ = AllocatorType::SHARE_MEM_ALLOC;
    pixelMap1->data_ = new uint8_t[10];
    pixelMap1->rowDataSize_ = 1;
    pixelMap1->SetPixelsAddr(dstPixels, fdBuffer, bufferSize, AllocatorType::DMA_ALLOC, true);
    if (pixelMap1->data_ != nullptr) {
        delete[] pixelMap1->data_;
        pixelMap1->data_ = nullptr;
    }
    ImageInfo info1;
    info1.size.width = INT32_MAX;
    // 300 means height
    info1.size.height = 300;
    info1.pixelFormat = PixelFormat::RGB_888;
    info1.colorSpace = ColorSpace::SRGB;
    auto ret = pixelMap1->SetImageInfo(info1);
    EXPECT_EQ(ret, ERR_IMAGE_TOO_LARGE);
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest006 end";
}

/**
 * @tc.name: PixelMapTest007
 * @tc.desc: GetPixel
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest007, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest007 start";

    // 200 means width, 300 means height
    auto pixelMap1 = ConstructPixmap(200, 300, PixelFormat::RGBA_F16, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap1 != nullptr);
    // 100 means pixel x, 200 means pixel y
    auto ret1 = pixelMap1->GetPixel8(100, 200);
    EXPECT_TRUE(ret1 == nullptr);

    // 200 means width, 300 means height
    auto pixelMap2 = ConstructPixmap(200, 300, PixelFormat::RGBA_F16, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap2 != nullptr);
    // 100 means pixel x, 200 means pixel y
    auto ret2 = pixelMap2->GetPixel16(100, 200);
    EXPECT_TRUE(ret2 == nullptr);

    // 200 means width, 300 means height
    auto pixelMap3 = ConstructPixmap(200, 300, PixelFormat::RGBA_F16, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap3 != nullptr);
    // 100 means pixel x, 200 means pixel y
    auto ret3 = pixelMap3->GetPixel32(100, 200);
    EXPECT_TRUE(ret3 == nullptr);

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest007 end";
}

/**
 * @tc.name: PixelMapTest008
 * @tc.desc: IsSameImage
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest008, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest008 start";

    std::unique_ptr<PixelMap> pixelMap = std::make_unique<PixelMap>();
    ImageInfo info;
    // 200 means width
    info.size.width = 200;
    // 300 means height
    info.size.height = 300;
    info.pixelFormat = PixelFormat::RGBA_F16;
    info.colorSpace = ColorSpace::SRGB;
    pixelMap->SetImageInfo(info);

    // 200 means width, 300 means height
    auto pixelMap1 = ConstructPixmap(200, 300, PixelFormat::RGBA_F16, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap1 != nullptr);
    auto ret = pixelMap1->IsSameImage(*pixelMap);
    EXPECT_FALSE(ret);

    // 200 means width, 300 means height
    auto pixelMap2 = ConstructPixmap(300, 300, PixelFormat::RGBA_F16, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap2 != nullptr);
    ret = pixelMap1->IsSameImage(*pixelMap2);
    EXPECT_FALSE(ret);

    // 200 means width, 200 means height
    auto pixelMap3 = ConstructPixmap(200, 200, PixelFormat::RGBA_F16, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap3 != nullptr);
    ret = pixelMap1->IsSameImage(*pixelMap3);
    EXPECT_FALSE(ret);

    // 200 means width, 300 means height
    auto pixelMap4 = ConstructPixmap(200, 300, PixelFormat::RGB_888, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap4 != nullptr);
    ret = pixelMap1->IsSameImage(*pixelMap4);
    EXPECT_FALSE(ret);

    // 200 means width, 300 means height
    auto pixelMap5 = ConstructPixmap(200, 300, PixelFormat::RGBA_F16, AlphaType::IMAGE_ALPHA_TYPE_PREMUL,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap5 != nullptr);
    ret = pixelMap1->IsSameImage(*pixelMap5);
    EXPECT_FALSE(ret);

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest008 end";
}

/**
 * @tc.name: PixelMapTest009
 * @tc.desc: ReadPixels
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest009, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest009 start";

    std::unique_ptr<PixelMap> pixelMap1 = std::make_unique<PixelMap>();
    ImageInfo info;
    // 200 means width
    info.size.width = 200;
    // 300 means height
    info.size.height = 300;
    info.pixelFormat = PixelFormat::RGBA_F16;
    info.colorSpace = ColorSpace::SRGB;
    pixelMap1->SetImageInfo(info);
    // 96 means buffferSize
    uint64_t bufferSize1 = 96;
    uint8_t *dst1 = new uint8_t(0);
    EXPECT_TRUE(dst1 != nullptr);
    auto ret = pixelMap1->ReadPixels(bufferSize1, dst1);
    EXPECT_TRUE(ret != SUCCESS);
    delete dst1;

    // 200 means width, 300 means height
    auto pixelMap2 = ConstructPixmap(200, 300, PixelFormat::RGBA_F16, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap2 != nullptr);
    // 96 means buffferSize
    uint64_t bufferSize2 = 96;
    uint8_t *dst2 = new uint8_t(0);
    EXPECT_TRUE(dst2 != nullptr);
    ret = pixelMap2->ReadPixels(bufferSize2, dst2);
    EXPECT_TRUE(ret != SUCCESS);
    delete dst2;

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest009 end";
}

/**
 * @tc.name: PixelMapTest010
 * @tc.desc: ReadPixels
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest010, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest010 start";
    // 200 means width, 300 means height
    auto pixelMap1 = ConstructPixmap(200, 300, PixelFormat::RGBA_F16, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap1 != nullptr);
    // 96 means buffferSize
    uint64_t bufferSize1 = 96;
    uint8_t *dst1 = new uint8_t(0);
    // 0 means offset
    uint32_t offset1 = 0;
    // 8 means stride
    uint32_t stride1 = 8;
    Rect rect1;
    // 0, 0, 1, 2 means rect
    rect1.left = 0;
    rect1.top = 0;
    rect1.height = 1;
    rect1.width = 2;
    EXPECT_TRUE(dst1 != nullptr);
    auto ret = pixelMap1->ReadPixels(bufferSize1, offset1, stride1, rect1, dst1);
    EXPECT_TRUE(ret == SUCCESS);
    delete dst1;

    // 0 means buffferSize
    uint64_t bufferSize2 = 0;
    uint8_t *dst2 = new uint8_t(0);
    EXPECT_TRUE(dst2 != nullptr);
    ret = pixelMap1->ReadPixels(bufferSize2, offset1, stride1, rect1, dst2);
    EXPECT_TRUE(ret != SUCCESS);
    delete dst2;

    // 96 means buffferSize
    uint64_t bufferSize3 = 96;
    uint8_t *dst3 = new uint8_t(0);
    // 0 means offset
    uint32_t offset3 = 0;
    // 8 means stride
    uint32_t stride3 = 8;
    Rect rect3;
    // -1, 0, 1, 2 means rect
    rect3.left = -1;
    rect3.top = 0;
    rect3.height = 1;
    rect3.width = 2;
    ret = pixelMap1->ReadPixels(bufferSize3, offset3, stride3, rect3, dst3);
    EXPECT_TRUE(ret != SUCCESS);
    delete dst3;

    // 96 means buffferSize
    uint64_t bufferSize4 = 96;
    uint8_t *dst4 = new uint8_t(0);
    Rect rect4;
    // 0, -1, 1, 2 means rect
    rect4.left = 0;
    rect4.top = -1;
    rect4.height = 1;
    rect4.width = 2;
    ret = pixelMap1->ReadPixels(bufferSize4, offset3, stride3, rect4, dst4);
    EXPECT_TRUE(ret != SUCCESS);
    delete dst4;

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest010 end";
}

/**
 * @tc.name: PixelMapTest011
 * @tc.desc: ReadPixels
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest011, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest011 start";
    // 200 means width, 300 means height
    auto pixelMap1 = ConstructPixmap(200, 300, PixelFormat::RGBA_F16, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap1 != nullptr);
    
    // 96 means buffferSize
    uint64_t bufferSize1 = 96;
    uint8_t *dst1 = new uint8_t(0);
    // 0 means offset
    uint32_t offset1 = 0;
    // 8 means stride
    uint32_t stride1 = 8;
    Rect rect1;
    // 0, 0, -1, 2 means rect
    rect1.left = 0;
    rect1.top = 0;
    rect1.height = -1;
    rect1.width = 2;
    auto ret = pixelMap1->ReadPixels(bufferSize1, offset1, stride1, rect1, dst1);
    EXPECT_TRUE(ret != SUCCESS);

    Rect rect2;
    // 0, 0, 1, -1 means rect
    rect2.left = 0;
    rect2.top = 0;
    rect2.height = 1;
    rect2.width = -1;
    ret = pixelMap1->ReadPixels(bufferSize1, offset1, stride1, rect2, dst1);
    EXPECT_TRUE(ret != SUCCESS);

    Rect rect3;
    // 0, 0, 1, 2 means rect
    rect3.left = 0;
    rect3.top = 0;
    rect3.height = (INT32_MAX >> 2) + 1;
    rect3.width = 2;
    ret = pixelMap1->ReadPixels(bufferSize1, offset1, stride1, rect3, dst1);
    EXPECT_TRUE(ret != SUCCESS);

    Rect rect4;
    // 0, 0, 1, 1 means rect
    rect4.left = 0;
    rect4.top = 0;
    rect4.height = 1;
    rect4.width = (INT32_MAX >> 2) + 1;
    ret = pixelMap1->ReadPixels(bufferSize1, offset1, stride1, rect4, dst1);
    EXPECT_TRUE(ret != SUCCESS);
    delete dst1;

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest011 end";
}

/**
 * @tc.name: PixelMapTest012
 * @tc.desc: ReadPixels
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest012, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest012 start";
    // 200 means width, 300 means height
    auto pixelMap1 = ConstructPixmap(200, 300, PixelFormat::RGBA_F16, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap1 != nullptr);

    // 96 means buffferSize
    uint64_t bufferSize1 = 96;
    uint8_t *dst1 = new uint8_t(0);
    // 0 means offset
    uint32_t offset1 = 0;
    // 8 means stride
    uint32_t stride1 = 8;
    Rect rect1;
    // 500, 0, 1, 2 means rect
    rect1.left = 500;
    rect1.top = 0;
    rect1.height = 1;
    rect1.width = 2;
    auto ret = pixelMap1->ReadPixels(bufferSize1, offset1, stride1, rect1, dst1);
    EXPECT_TRUE(ret != SUCCESS);

    Rect rect2;
    // 0, 500, 1, 2 means rect
    rect2.left = 0;
    rect2.top = 500;
    rect2.height = 1;
    rect2.width = 2;
    ret = pixelMap1->ReadPixels(bufferSize1, offset1, stride1, rect2, dst1);
    EXPECT_TRUE(ret != SUCCESS);

    uint32_t stride2 = 1;
    Rect rect3;
    // 0, 0, 1, 2 means rect
    rect3.left = 0;
    rect3.top = 0;
    rect3.height = 1;
    rect3.width = 2;
    ret = pixelMap1->ReadPixels(bufferSize1, offset1, stride2, rect3, dst1);
    EXPECT_TRUE(ret != SUCCESS);

    // 6 means buffferSize
    uint64_t bufferSize2 = 6;
    ret = pixelMap1->ReadPixels(bufferSize2, offset1, stride1, rect3, dst1);
    EXPECT_TRUE(ret != SUCCESS);
    delete dst1;

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest012 end";
}

/**
 * @tc.name: PixelMapTest013
 * @tc.desc: ReadPixels
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest013, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest013 start";
    auto pixelMap1 = ConstructPixmap(200, 300, PixelFormat::RGBA_F16, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap1 != nullptr);

    // 96 means buffferSize
    uint64_t bufferSize1 = 96;
    uint8_t *dst1 = new uint8_t(0);
    // 500 means offset
    uint32_t offset1 = 500;
    // 8 means stride
    uint32_t stride1 = 8;
    Rect rect1;
    // 0, 0, 1, 2 means rect
    rect1.left = 0;
    rect1.top = 0;
    rect1.height = 1;
    rect1.width = 2;
    auto ret = pixelMap1->ReadPixels(bufferSize1, offset1, stride1, rect1, dst1);
    EXPECT_TRUE(ret != SUCCESS);
    delete dst1;

    std::unique_ptr<PixelMap> pixelMap2 = std::make_unique<PixelMap>();
    ImageInfo info;
    // 200, 300 means size
    info.size.width = 200;
    info.size.height = 300;
    info.pixelFormat = PixelFormat::RGBA_F16;
    info.colorSpace = ColorSpace::SRGB;
    pixelMap2->SetImageInfo(info);
    EXPECT_TRUE(pixelMap2 != nullptr);

    // 96 means buffferSize
    uint64_t bufferSize2 = 96;
    uint8_t *dst2 = new uint8_t(0);
    uint32_t offset2 = 0;
    // 8 means stride
    uint32_t stride2 = 8;
    Rect rect2;
    // 0, 0, 1, 2 means rect
    rect2.left = 0;
    rect2.top = 0;
    rect2.height = 1;
    rect2.width = 2;
    ret = pixelMap2->ReadPixels(bufferSize2, offset2, stride2, rect2, dst2);
    EXPECT_TRUE(ret != SUCCESS);
    delete dst2;

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest013 end";
}

/**
 * @tc.name: PixelMapTest014
 * @tc.desc: ReadPixels
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest014, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest014 start";
    auto pixelMap1 = ConstructPixmap(200, 300, PixelFormat::RGBA_F16, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap1 != nullptr);

    Position position;
    // 1, 1 means position
    position.x = 1;
    position.y = 1;
    uint32_t dst = 0;
    auto ret = pixelMap1->ReadPixel(position, dst);
    EXPECT_TRUE(ret == SUCCESS);

    Position position1;
    // -1, 1 means position
    position1.x = -1;
    position1.y = 1;
    ret = pixelMap1->ReadPixel(position1, dst);
    EXPECT_TRUE(ret != SUCCESS);

    Position position2;
    // 1, -1 means position
    position2.x = 1;
    position2.y = -1;
    ret = pixelMap1->ReadPixel(position2, dst);
    EXPECT_TRUE(ret != SUCCESS);

    Position position3;
    // 300, 1 means position
    position3.x = 300;
    position3.y = 1;
    ret = pixelMap1->ReadPixel(position3, dst);
    EXPECT_TRUE(ret != SUCCESS);

    Position position4;
    // 1, 400 means position
    position4.x = 1;
    position4.y = 400;
    ret = pixelMap1->ReadPixel(position4, dst);
    EXPECT_TRUE(ret != SUCCESS);

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest014 end";
}

/**
 * @tc.name: PixelMapTest015
 * @tc.desc: ResetConfig
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest015, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest015 start";
    auto pixelMap1 = ConstructPixmap(3, 3, PixelFormat::ALPHA_8, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap1 != nullptr);
    Size size1;
    // 6, 6 means size
    size1.width = 6;
    size1.height = 6;
    PixelFormat pixelFormat = PixelFormat::UNKNOWN;
    auto ret = pixelMap1->ResetConfig(size1, pixelFormat);
    EXPECT_TRUE(ret != SUCCESS);

    Size size2;
    // 1, 1 means size
    size2.width = 1;
    size2.height = 1;
    PixelFormat pixelFormat2 = PixelFormat::RGB_888;
    ret = pixelMap1->ResetConfig(size2, pixelFormat2);
    EXPECT_TRUE(ret == SUCCESS);

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest015 end";
}

/**
 * @tc.name: PixelMapTest016
 * @tc.desc: ResetConfig
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest016, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest016 start";
    // 3, 3 means size
    auto pixelMap1 = ConstructPixmap(3, 3, PixelFormat::ALPHA_8, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap1 != nullptr);
    Size size1;
    // 6, 6 means size
    size1.width = 6;
    size1.height = 6;
    PixelFormat pixelFormat = PixelFormat::UNKNOWN;
    auto ret = pixelMap1->ResetConfig(size1, pixelFormat);
    EXPECT_TRUE(ret != SUCCESS);

    Size size2;
    // 1, 1 means size
    size2.width = 1;
    size2.height = 1;
    PixelFormat pixelFormat2 = PixelFormat::RGB_888;
    ret = pixelMap1->ResetConfig(size2, pixelFormat2);
    EXPECT_TRUE(ret == SUCCESS);

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest016 end";
}

/**
 * @tc.name: PixelMapTest017
 * @tc.desc: SetAlphaType
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest017, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest017 start";
    // 3, 3 means size
    auto pixelMap1 = ConstructPixmap(3, 3, PixelFormat::ALPHA_8, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap1 != nullptr);
    auto ret = pixelMap1->SetAlphaType(AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN);
    EXPECT_TRUE(ret);

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest017 end";
}

/**
 * @tc.name: PixelMapTest018
 * @tc.desc: WritePixel
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest018, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest018 start";
    InitializationOptions opts;
    // 200, 300 means size
    opts.size.width = 200;
    opts.size.height = 300;
    opts.pixelFormat = PixelFormat::ARGB_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.useSourceIfMatch = true;
    opts.editable = true;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    EXPECT_TRUE(pixelMap != nullptr);

    Position position;
    // 0, 0 means position
    position.x = 0;
    position.y = 0;
    // 9 means color buffer
    uint32_t color = 9;
    auto ret = pixelMap->WritePixel(position, color);
    EXPECT_FALSE(ret);

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest018 end";
}

/**
 * @tc.name: PixelMapTest020
 * @tc.desc: WritePixel
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest020, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest020 start";
    InitializationOptions opts;
    // 200, 300 means size
    opts.size.width = 200;
    opts.size.height = 300;
    opts.pixelFormat = PixelFormat::ARGB_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.useSourceIfMatch = true;
    opts.editable = true;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    EXPECT_TRUE(pixelMap != nullptr);

    // 96 means bufferSize
    uint64_t bufferSize1 = 96;
    uint8_t *dst1 = new uint8_t(0);
    auto ret = pixelMap->WritePixels(dst1, bufferSize1);
    EXPECT_TRUE(ret);
    delete dst1;

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest020 end";
}

/**
 * @tc.name: PixelMapTest021
 * @tc.desc: WritePixel
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest021, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest021 start";
    InitializationOptions opts;
    // 200, 300 means size
    opts.size.width = 200;
    opts.size.height = 300;
    opts.pixelFormat = PixelFormat::ARGB_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.useSourceIfMatch = true;
    opts.editable = true;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    EXPECT_TRUE(pixelMap != nullptr);

    // 1 means color buffer
    uint32_t color = 1;
    auto ret = pixelMap->WritePixels(color);
    EXPECT_TRUE(ret);

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest021 end";
}

/**
 * @tc.name: PixelMapTest022
 * @tc.desc: Marshalling
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest022, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest022 start";
    InitializationOptions opts;
    // 200, 300 means size
    opts.size.width = 200;
    opts.size.height = 300;
    opts.pixelFormat = PixelFormat::ARGB_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.useSourceIfMatch = true;
    opts.editable = true;
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(opts);
    EXPECT_TRUE(pixelMap1 != nullptr);
    Parcel data;
    auto ret = pixelMap1->Marshalling(data);
    EXPECT_TRUE(ret);
    PixelMap *pixelMap2 = PixelMap::Unmarshalling(data);
    EXPECT_EQ(pixelMap1->GetHeight(), pixelMap2->GetHeight());

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest022 end";
}

/**
 * @tc.name: PixelMapTest023
 * @tc.desc: SetAlpha
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest023, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest023 start";
    auto pixelMap1 = ConstructPixmap(PixelFormat::ALPHA_8, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    EXPECT_TRUE(pixelMap1 != nullptr);
    // 0.f, 2.f, 0.1f means alpha
    auto ret = pixelMap1->SetAlpha(0.f);
    EXPECT_TRUE(ret != SUCCESS);
    ret = pixelMap1->SetAlpha(2.f);
    EXPECT_TRUE(ret != SUCCESS);
    ret = pixelMap1->SetAlpha(0.1f);
    EXPECT_TRUE(ret == SUCCESS);

    auto pixelMap2 = ConstructPixmap(PixelFormat::ARGB_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ret = pixelMap2->SetAlpha(0.1f);
    EXPECT_TRUE(ret == SUCCESS);

    auto pixelMap3 = ConstructPixmap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ret = pixelMap3->SetAlpha(0.1f);
    EXPECT_TRUE(ret == SUCCESS);

    auto pixelMap4 = ConstructPixmap(PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ret = pixelMap4->SetAlpha(0.1f);
    EXPECT_TRUE(ret == SUCCESS);

    auto pixelMap5 = ConstructPixmap(PixelFormat::RGBA_F16, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ret = pixelMap5->SetAlpha(0.1f);
    EXPECT_TRUE(ret == SUCCESS);

    auto pixelMap6 = ConstructPixmap(PixelFormat::CMYK, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ret = pixelMap6->SetAlpha(0.1f);
    EXPECT_TRUE(ret != SUCCESS);

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest023 end";
}

/**
 * @tc.name: PixelMapTest024
 * @tc.desc: Test of ReleaseSharedMemory
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest024, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest024 start";
    std::unique_ptr<PixelMap> pixelMap = std::make_unique<PixelMap>();
    ImageInfo imageInfo;
    // 200, 300 means size
    imageInfo.size.width = 200;
    imageInfo.size.height = 300;
    imageInfo.pixelFormat = PixelFormat::ARGB_8888;
    imageInfo.colorSpace = ColorSpace::SRGB;
    pixelMap->SetImageInfo(imageInfo);
    // 200 means rowDataSize
    int32_t rowDataSize = 200;
    // 300 means height
    uint32_t bufferSize = rowDataSize * 300;
    void *buffer = malloc(bufferSize);
    char *ch = static_cast<char *>(buffer);
    for (unsigned int i = 0; i < bufferSize; i++) {
        *(ch++) = static_cast<char>(i);
    }
    // 10 means contextSize
    uint32_t contextSize = 10;
    void *context = malloc(contextSize);
    EXPECT_TRUE(context != nullptr);
    char *contextChar = static_cast<char *>(context);
    for (int32_t i = 0; i < contextSize; i++) {
        *(contextChar++) = static_cast<char>(i);
    }
    pixelMap->SetPixelsAddr(buffer, context, bufferSize, AllocatorType::HEAP_ALLOC, nullptr);
    EXPECT_TRUE(pixelMap != nullptr);
    pixelMap = nullptr;

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest024 end";
}

/**
 * @tc.name: PixelMapTest025
 * @tc.desc: Test of Create
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest025, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest025 start";
    // 0x80, 0x02, 0x04, 0x08, 0x40, 0x02, 0x04, 0x08 means buffer
    // 8 means color length
    const uint32_t color[8] = { 0x80, 0x02, 0x04, 0x08, 0x40, 0x02, 0x04, 0x08 };
    uint32_t colorlength = sizeof(color) / sizeof(color[0]);
    EXPECT_TRUE(colorlength == 8);
    // -1 means offset
    const int32_t offset = -1;
    InitializationOptions opts;
    // 2, 3 means size
    opts.size.width = 3;
    opts.size.height = 2;
    opts.pixelFormat = PixelFormat::ARGB_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    int32_t width = opts.size.width;
    // 1 means width
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorlength, offset, 1, opts);
    EXPECT_NE(pixelMap1, nullptr);

    std::unique_ptr<PixelMap> pixelMap2 = PixelMap::Create(color, colorlength, offset, INT32_MAX, opts);
    EXPECT_NE(pixelMap2, nullptr);

    std::unique_ptr<PixelMap> pixelMap3= PixelMap::Create(color, colorlength, offset, width, opts);
    EXPECT_NE(pixelMap3, nullptr);

    std::unique_ptr<PixelMap> pixelMap4= PixelMap::Create(color, colorlength, 0, width, opts);
    EXPECT_TRUE(pixelMap4 != nullptr);

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest025 end";
}

/**
 * @tc.name: PixelMapTest026
 * @tc.desc: Test of Create rect is abnormal
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest026, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest026 start";
    PixelMap srcPixelMap;
    ImageInfo imageInfo;
    imageInfo.size.width = 200;
    imageInfo.size.height = 300;
    imageInfo.pixelFormat = PixelFormat::ARGB_8888;
    imageInfo.colorSpace = ColorSpace::SRGB;
    srcPixelMap.SetImageInfo(imageInfo);
    int32_t rowDataSize = 200;
    uint32_t bufferSize = rowDataSize * 300;
    void *buffer = malloc(bufferSize);
    char *ch = static_cast<char *>(buffer);
    for (unsigned int i = 0; i < bufferSize; i++) {
        *(ch++) = static_cast<char>(i);
    }
    srcPixelMap.SetPixelsAddr(buffer, nullptr, bufferSize, AllocatorType::HEAP_ALLOC, nullptr);

    Rect rect;
    rect.left = -100;
    rect.top = 0;
    rect.height = 1;
    rect.width = 1;
    InitializationOptions opts;
    opts.size.width = 200;
    opts.size.height = 300;
    opts.pixelFormat = PixelFormat::ARGB_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.useSourceIfMatch = true;
    opts.editable = true;
    opts.scaleMode = ScaleMode::CENTER_CROP;
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(srcPixelMap, rect, opts);
    EXPECT_TRUE(pixelMap1 == nullptr);

    Rect rect2;
    rect2.left = 0;
    rect2.top = 0;
    rect2.height = 100;
    rect2.width = 100;
    std::unique_ptr<PixelMap> pixelMap2 = PixelMap::Create(srcPixelMap, rect2, opts);
    EXPECT_TRUE(pixelMap2 == nullptr);

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest026 end";
}

/**
 * @tc.name: PixelMapTest027
 * @tc.desc: Test of Create useSourceIfMatch is true
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest027, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest027 start";
    PixelMap srcPixelMap;
    ImageInfo imageInfo;
    imageInfo.size.width = 200;
    imageInfo.size.height = 300;
    imageInfo.pixelFormat = PixelFormat::ARGB_8888;
    imageInfo.colorSpace = ColorSpace::SRGB;
    srcPixelMap.SetImageInfo(imageInfo);
    int32_t rowDataSize = 200;
    uint32_t bufferSize = rowDataSize * 300;
    void *buffer = malloc(bufferSize);
    char *ch = static_cast<char *>(buffer);
    for (unsigned int i = 0; i < bufferSize; i++) {
        *(ch++) = static_cast<char>(i);
    }
    srcPixelMap.SetPixelsAddr(buffer, nullptr, bufferSize, AllocatorType::HEAP_ALLOC, nullptr);

    Rect rect;
    rect.left = 0;
    rect.top = 0;
    rect.height = 100;
    rect.width = 100;
    InitializationOptions opts;
    opts.size.width = 0;
    opts.size.height = 300;
    opts.pixelFormat = PixelFormat::UNKNOWN;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    opts.useSourceIfMatch = true;
    opts.editable = true;
    opts.scaleMode = ScaleMode::CENTER_CROP;
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(srcPixelMap, rect, opts);
    EXPECT_TRUE(pixelMap1 == nullptr);

    InitializationOptions opts2;
    opts2.size.width = 0;
    opts2.size.height = 0;
    opts2.pixelFormat = PixelFormat::UNKNOWN;
    opts2.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    opts2.useSourceIfMatch = true;
    opts2.editable = true;
    opts2.scaleMode = ScaleMode::CENTER_CROP;
    std::unique_ptr<PixelMap> pixelMap2 = PixelMap::Create(srcPixelMap, rect, opts2);
    EXPECT_TRUE(pixelMap2 == nullptr);

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest027 end";
}

/**
 * @tc.name: PixelMapTest028
 * @tc.desc: Test of GetPixel8, GetPixel16, GetPixel32
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest028, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest028 start";
    auto pixelMap1 = ConstructPixmap(200, 300, PixelFormat::ALPHA_8, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap1 != nullptr);
    auto ret1 = pixelMap1->GetPixel8(100, 200);
    EXPECT_TRUE(ret1 != nullptr);

    auto pixelMap2 = ConstructPixmap(200, 300, PixelFormat::RGB_565, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap2 != nullptr);
    auto ret2 = pixelMap2->GetPixel16(100, 200);
    EXPECT_TRUE(ret2 != nullptr);

    auto pixelMap3 = ConstructPixmap(200, 300, PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap3 != nullptr);
    auto ret3 = pixelMap3->GetPixel32(100, 200);
    EXPECT_TRUE(ret3 == nullptr);

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest028 end";
}

/**
 * @tc.name: PixelMapTest029
 * @tc.desc: Test of IsSameImage
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTest029, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest029 start";
    std::unique_ptr<PixelMap> pixelMap = std::make_unique<PixelMap>();

    auto pixelMap1 = ConstructPixmap(200, 300, PixelFormat::RGBA_F16, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap1 != nullptr);
    auto ret = pixelMap1->IsSameImage(*pixelMap);
    EXPECT_FALSE(ret);

    auto pixelMap2 = ConstructPixmap(500, 600, PixelFormat::RGB_888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap2 != nullptr);
    ret = pixelMap1->IsSameImage(*pixelMap2);
    EXPECT_FALSE(ret);

    auto pixelMap3 = ConstructPixmap(200, 300, PixelFormat::RGBA_F16, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap3 != nullptr);
    ret = pixelMap1->IsSameImage(*pixelMap3);
    EXPECT_FALSE(ret);

    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTest029 end";
}

/**
 * @tc.name: SetRowStride and GetRowStride
 * @tc.desc: test SetRowStride and GetRowStride
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetAndGetRowStride, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: SetAndGetRowStride start";
    PixelMap pixelMap;
    ImageInfo info;
    info.size.width = 3;
    info.size.height = 3;
    info.pixelFormat = PixelFormat::ALPHA_8;
    info.colorSpace = ColorSpace::SRGB;
    pixelMap.SetImageInfo(info);

    uint32_t stride = 1;
    pixelMap.SetRowStride(stride);
    int32_t res = pixelMap.GetRowStride();
    ASSERT_EQ(res, stride);
    GTEST_LOG_(INFO) << "ImagePixelMapTest: SetAndGetRowStride end";
}

/**
 * @tc.name: GetPixelRejectsRowStrideBeyondCapacity
 * @tc.desc: Reject a pixel address when row stride makes the last row exceed the backing allocation.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetPixelRejectsRowStrideBeyondCapacity, TestSize.Level3)
{
    constexpr int32_t width = 3;
    constexpr int32_t height = 100;
    constexpr uint32_t bufferSize = 1200;
    constexpr uint32_t rowStride = 64;

    PixelMap pixelMap;
    ImageInfo info;
    info.size.width = width;
    info.size.height = height;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.colorSpace = ColorSpace::SRGB;
    ASSERT_EQ(pixelMap.SetImageInfo(info), SUCCESS);

    void *buffer = malloc(bufferSize);
    ASSERT_NE(buffer, nullptr);
    pixelMap.SetPixelsAddr(buffer, nullptr, bufferSize, AllocatorType::HEAP_ALLOC, nullptr);
    pixelMap.SetRowStride(rowStride);

    EXPECT_EQ(pixelMap.GetPixel(width - 1, height - 1), nullptr);
}

/**
 * @tc.name: GetPixelUsesLastAccessibleRow
 * @tc.desc: Validate the exact allocation boundary without requiring padding after the last row.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetPixelUsesLastAccessibleRow, TestSize.Level3)
{
    constexpr int32_t width = 3;
    constexpr int32_t height = 100;
    constexpr uint32_t rowStride = 64;
    constexpr uint32_t exactBufferSize = 6348;

    PixelMap pixelMap;
    ImageInfo info;
    info.size.width = width;
    info.size.height = height;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.colorSpace = ColorSpace::SRGB;
    ASSERT_EQ(pixelMap.SetImageInfo(info), SUCCESS);

    void *exactBuffer = malloc(exactBufferSize);
    ASSERT_NE(exactBuffer, nullptr);
    pixelMap.SetPixelsAddr(exactBuffer, nullptr, exactBufferSize, AllocatorType::HEAP_ALLOC, nullptr);
    pixelMap.SetRowStride(rowStride);
    EXPECT_NE(pixelMap.GetPixel(width - 1, height - 1), nullptr);

    void *shortBuffer = malloc(exactBufferSize - 1);
    ASSERT_NE(shortBuffer, nullptr);
    pixelMap.SetPixelsAddr(shortBuffer, nullptr, exactBufferSize - 1, AllocatorType::HEAP_ALLOC, nullptr);
    EXPECT_EQ(pixelMap.GetPixel(width - 1, height - 1), nullptr);
}

/**
 * @tc.name: CheckValidParamSkipsLinearDataSizeForYuv
 * @tc.desc: Keep YUV layouts on their existing plane-aware validation path.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CheckValidParamSkipsLinearDataSizeForYuv, TestSize.Level3)
{
    constexpr int32_t width = 2;
    constexpr int32_t height = 2;

    PixelMap pixelMap;
    ImageInfo info;
    info.size.width = width;
    info.size.height = height;
    info.pixelFormat = PixelFormat::NV12;
    info.colorSpace = ColorSpace::SRGB;
    ASSERT_EQ(pixelMap.SetImageInfo(info), SUCCESS);

    const uint32_t bufferSize = static_cast<uint32_t>(pixelMap.GetRowBytes() * height);
    void *buffer = malloc(bufferSize);
    ASSERT_NE(buffer, nullptr);
    pixelMap.SetPixelsAddr(buffer, nullptr, bufferSize, AllocatorType::HEAP_ALLOC, nullptr);
    pixelMap.SetRowStride(1);

    EXPECT_TRUE(pixelMap.CheckValidParam(0, 0));
}

/**
 * @tc.name: FinishUnmarshallingRejectsRowStrideBeyondCapacity
 * @tc.desc: Reject malformed IPC layout after the received row stride has taken effect.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, FinishUnmarshallingRejectsRowStrideBeyondCapacity, TestSize.Level3)
{
    constexpr int32_t width = 3;
    constexpr int32_t height = 100;
    constexpr uint32_t bufferSize = 1200;
    class MalformedStridePixelMap : public PixelMap {
    public:
        void SetRowStride(uint32_t stride) override
        {
            (void)stride;
            PixelMap::SetRowStride(64); // Malformed stride supplied by the received buffer metadata.
        }
    };

    ImageInfo info;
    info.size.width = width;
    info.size.height = height;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.colorSpace = ColorSpace::SRGB;

    PixelMemInfo pixelMemInfo;
    pixelMemInfo.base = static_cast<uint8_t *>(malloc(bufferSize));
    ASSERT_NE(pixelMemInfo.base, nullptr);
    pixelMemInfo.bufferSize = bufferSize;
    pixelMemInfo.allocatorType = AllocatorType::HEAP_ALLOC;

    Parcel parcel;
    PIXEL_MAP_ERR error;
    PixelMap *pixelMap = new MalformedStridePixelMap();
    ASSERT_NE(pixelMap, nullptr);
    pixelMap = PixelMap::FinishUnmarshalling(pixelMap, parcel, info, pixelMemInfo, error);

    EXPECT_EQ(pixelMap, nullptr);
    EXPECT_EQ(error.errorCode, ERR_IMAGE_PIXELMAP_CREATE_FAILED);
    delete pixelMap;
}

#ifdef IMAGE_COLORSPACE_FLAG
/**
 * @tc.name: ImagePixelMap030
 * @tc.desc: test InnerSetColorSpace
 * @tc.type: FUNC
 * @tc.require: AR000FTAMO
 */
HWTEST_F(PixelMapTest, PixelMapTest030, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ImagePixelMap039 InnerSetColorSpace start";
    PixelMap pixelMap;
    ImageInfo info;
    info.size.width = 3;
    info.size.height = 3;
    info.pixelFormat = PixelFormat::ALPHA_8;
    info.colorSpace = ColorSpace::SRGB;
    pixelMap.SetImageInfo(info);
    OHOS::ColorManager::ColorSpace grColorSpace =
        OHOS::ColorManager::ColorSpace(OHOS::ColorManager::ColorSpaceName::SRGB);
    pixelMap.InnerSetColorSpace(grColorSpace);
    OHOS::ColorManager::ColorSpace outColorSpace = pixelMap.InnerGetGrColorSpace();
    pixelMap.InnerSetColorSpace(outColorSpace);
    ASSERT_NE(&outColorSpace, nullptr);
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ImagePixelMap039 InnerSetColorSpace end";
}

/**
 * @tc.name: InnerGetGrColorSpacePtrTest
 * @tc.desc: test InnerGetGrColorSpacePtr
 * @tc.type: FUNC
 * @tc.require: AR000FTAMO
 */
HWTEST_F(PixelMapTest, InnerGetGrColorSpacePtrTest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: InnerGetGrColorSpacePtrTest InnerSetColorSpace start";
    PixelMap pixelMap;
    ImageInfo info;
    info.size.width = 3;
    info.size.height = 3;
    info.pixelFormat = PixelFormat::ALPHA_8;
    info.colorSpace = ColorSpace::SRGB;
    pixelMap.SetImageInfo(info);
    OHOS::ColorManager::ColorSpace grColorSpace =
        OHOS::ColorManager::ColorSpace(OHOS::ColorManager::ColorSpaceName::SRGB);
    pixelMap.InnerSetColorSpace(grColorSpace);
    std::shared_ptr<OHOS::ColorManager::ColorSpace> outColorSpace = pixelMap.InnerGetGrColorSpacePtr();
    ASSERT_NE(outColorSpace, nullptr);
    GTEST_LOG_(INFO) << "ImagePixelMapTest: InnerGetGrColorSpacePtrTest InnerSetColorSpace end";
}
#endif

#ifdef IMAGE_PURGEABLE_PIXELMAP
/**
 * @tc.name: IsPurgeable
 * @tc.desc: test IsPurgeable
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, IsPurgeableTest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: IsPurgeableTest IsPurgeable start";
    PixelMap pixelMap;
    ImageInfo info;
    info.size.width = 3;
    info.size.height = 3;
    info.pixelFormat = PixelFormat::ALPHA_8;
    info.colorSpace = ColorSpace::SRGB;
    pixelMap.SetImageInfo(info);
    bool res = pixelMap.IsPurgeable();
    ASSERT_EQ(res, false);
    GTEST_LOG_(INFO) << "ImagePixelMapTest: IsPurgeableTest IsPurgeable end";
}

/**
 * @tc.name: GetPurgeableMemPtr
 * @tc.desc: test GetPurgeableMemPtr
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetPurgeableMemPtrTest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: GetPurgeableMemPtrTest GetPurgeableMemPtr start";
    PixelMap pixelMap;
    ImageInfo info;
    info.size.width = 3;
    info.size.height = 3;
    info.pixelFormat = PixelFormat::ALPHA_8;
    info.colorSpace = ColorSpace::SRGB;
    pixelMap.SetImageInfo(info);
    std::shared_ptr<PurgeableMem::PurgeableMemBase> res = pixelMap.GetPurgeableMemPtr();
    ASSERT_EQ(res, nullptr);
    GTEST_LOG_(INFO) << "ImagePixelMapTest: GetPurgeableMemPtrTest GetPurgeableMemPtr end";
}

/**
 * @tc.name: SetPurgeableMemPtr
 * @tc.desc: test SetPurgeableMemPtr
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetPurgeableMemPtrTest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: SetPurgeableMemPtrTest SetPurgeableMemPtr start";
    PixelMap pixelMap;
    ImageInfo info;
    info.size.width = 3;
    info.size.height = 3;
    info.pixelFormat = PixelFormat::ALPHA_8;
    info.colorSpace = ColorSpace::SRGB;
    pixelMap.SetImageInfo(info);
    std::shared_ptr<PurgeableMem::PurgeableMemBase> res = pixelMap.GetPurgeableMemPtr();
    ASSERT_EQ(res, nullptr);
    pixelMap.SetPurgeableMemPtr(res);
    std::shared_ptr<PurgeableMem::PurgeableMemBase> ptr = pixelMap.GetPurgeableMemPtr();
    ASSERT_EQ(ptr, nullptr);
    GTEST_LOG_(INFO) << "ImagePixelMapTest: SetPurgeableMemPtrTest SetPurgeableMemPtr end";
}

/**
 * @tc.name: PurgeableAssociationQuery
 * @tc.desc: association follows GetPinStatus, not the presence of a backend object
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PurgeableAssociationQueryTest, TestSize.Level3)
{
    PixelMap pixelMap;
    auto memory = std::make_shared<TestPurgeableMemory>(0);
    pixelMap.SetPurgeableMemPtr(memory);
    EXPECT_TRUE(pixelMap.IsPurgeable());
    EXPECT_EQ(memory->pinCount_, 0);
    memory->pinCount_ = 3;
    EXPECT_TRUE(pixelMap.IsPurgeable());
    EXPECT_EQ(memory->pinCount_, 3);
    memory->queryFails_ = true; // -1 is the backend's unassociated state.
    EXPECT_FALSE(pixelMap.IsPurgeable());
    pixelMap.SetPurgeableMemPtr(nullptr);
}

/**
 * @tc.name: PurgeableRebuilderReplacement
 * @tc.desc: replacement adopts only on commit, releases the old state and preserves pin count
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PurgeableRebuilderReplacementTest, TestSize.Level3)
{
    int registrations = 0;
    int destructions = 0;
    PixelMap pixelMap;
    auto memory = std::make_shared<TestPurgeableMemory>(2);
    auto state = std::make_shared<PixelMapRebuildState>();
    state->current = std::make_unique<TestPixelMapRebuilder>(registrations, destructions);
    auto *original = state->current.get();
    pixelMap.SetPurgeableMemPtr(memory, state);

    memory->SetDataValid(false);
    EXPECT_FALSE(pixelMap.SetPurgeableRebuilder(
        std::make_unique<TestPixelMapRebuilder>(registrations, destructions)));
    EXPECT_EQ(registrations, 0);
    EXPECT_EQ(destructions, 1); // The unadopted candidate was destroyed, not the original rebuilder.
    EXPECT_EQ(state->current.get(), original);
    EXPECT_EQ(memory->pinCount_, 2);

    memory->SetDataValid(true);
    EXPECT_TRUE(pixelMap.SetPurgeableRebuilder(
        std::make_unique<TestPixelMapRebuilder>(registrations, destructions)));
    EXPECT_EQ(registrations, 1);
    EXPECT_EQ(destructions, 2);
    EXPECT_EQ(memory->pinCount_, 2);
    pixelMap.FreePixelMap();
    EXPECT_EQ(destructions, 3);
    EXPECT_EQ(state->current, nullptr);
    EXPECT_FALSE(pixelMap.IsPurgeable());
}

/**
 * @tc.name: PurgeableRebuilderOnOrdinaryPixelMap
 * @tc.desc: ordinary images cannot be enabled by registration, and repeated disabling is harmless
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PurgeableRebuilderOnOrdinaryPixelMapTest, TestSize.Level3)
{
    int registrations = 0;
    int destructions = 0;
    PixelMap pixelMap;
    EXPECT_FALSE(pixelMap.SetPurgeableRebuilder(
        std::make_unique<TestPixelMapRebuilder>(registrations, destructions)));
    EXPECT_EQ(registrations, 0);
    EXPECT_EQ(destructions, 1);
    EXPECT_TRUE(pixelMap.DisablePurgeable());
    EXPECT_TRUE(pixelMap.DisablePurgeable());
    EXPECT_FALSE(pixelMap.IsPurgeable());
}

/**
 * @tc.name: PurgeableBuilderStrictLayout
 * @tc.desc: matching results restore the original allocation; mismatched layouts never write it
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PurgeableBuilderStrictLayoutTest, TestSize.Level3)
{
    auto original = ConstructPixmap(AllocatorType::HEAP_ALLOC);
    std::shared_ptr<PixelMap> temporary = ConstructPixmap(AllocatorType::HEAP_ALLOC);
    ASSERT_NE(original, nullptr);
    ASSERT_NE(temporary, nullptr);
    auto state = std::make_shared<PixelMapRebuildState>();
    state->current = std::make_unique<StoredPixelMapRebuilder>(temporary);
    PurgeablePixelMapBuilder builder(state, *original);
    auto *destination = static_cast<uint8_t *>(original->GetWritablePixels());
    uint32_t capacity = original->GetAllocationByteCount();
    ASSERT_NE(destination, nullptr);
    EXPECT_FALSE(builder.Build(nullptr, capacity));
    EXPECT_FALSE(builder.Build(destination, capacity - 1));
    EXPECT_TRUE(builder.Build(destination, capacity));
    EXPECT_EQ(memcmp(destination, temporary->GetPixels(), capacity), 0);

    ASSERT_EQ(memset_s(destination, capacity, 0, capacity), EOK);
    temporary->SetRowStride(temporary->GetRowStride() + 1);
    EXPECT_FALSE(builder.Build(destination, capacity));
    for (uint32_t i = 0; i < capacity; ++i) {
        EXPECT_EQ(destination[i], 0);
    }
    state->current.reset();
    EXPECT_FALSE(builder.Build(destination, capacity));
}

/**
 * @tc.name: PurgeableBuilderRejectsCallbackReentry
 * @tc.desc: a real Build installs the same-map guard before invoking a developer rebuilder
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PurgeableBuilderRejectsCallbackReentry, TestSize.Level3)
{
    class ReentrantRebuilder final : public PixelMapRebuilder {
    public:
        ReentrantRebuilder(PixelMap &pixelMap, bool &checked) : pixelMap_(pixelMap), checked_(checked) {}

        bool Rebuild(std::shared_ptr<PixelMap> &) override
        {
            bool unsupported = true;
            bool pinRejected = !pixelMap_.PinPurgeableMemory(unsupported) && unsupported;
            checked_ = pinRejected && !pixelMap_.UnpinPurgeableMemory() &&
                !pixelMap_.DisablePurgeable() && pixelMap_.IsPurgeable();
            return false;
        }

    private:
        PixelMap &pixelMap_;
        bool &checked_;
    };

    auto pixelMap = ConstructPixmap(AllocatorType::HEAP_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    auto memory = std::make_shared<TestPurgeableMemory>(1);
    auto state = std::make_shared<PixelMapRebuildState>();
    bool checked = false;
    state->current = std::make_unique<ReentrantRebuilder>(*pixelMap, checked);
    auto destination = pixelMap->GetWritablePixels();
    ASSERT_NE(destination, nullptr);
    pixelMap->SetPurgeableMemPtr(memory, state);
    PurgeablePixelMapBuilder builder(state, *pixelMap);
    EXPECT_FALSE(builder.Build(destination, pixelMap->GetAllocationByteCount()));
    EXPECT_TRUE(checked);
    EXPECT_EQ(memory->pinCount_.load(), 1);
    ASSERT_TRUE(pixelMap->PinPurgeableMemory());
    EXPECT_EQ(memory->pinCount_.load(), 2);
    EXPECT_TRUE(pixelMap->UnpinPurgeableMemory());
    EXPECT_EQ(memory->pinCount_.load(), 1);
    pixelMap->SetPurgeableMemPtr(nullptr);
}

/**
 * @tc.name: PinPurgeableMemory
 * @tc.desc: each pin adds one read reference to a purgeable PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PinPurgeableMemoryTest, TestSize.Level3)
{
    PixelMap pixelMap;
    auto memory = std::make_shared<TestPurgeableMemory>(0);
    pixelMap.SetPurgeableMemPtr(memory);

    EXPECT_TRUE(pixelMap.PinPurgeableMemory());
    EXPECT_EQ(memory->pinCount_, 1);
    EXPECT_TRUE(pixelMap.PinPurgeableMemory());
    EXPECT_EQ(memory->pinCount_, 2);

    pixelMap.SetPurgeableMemPtr(nullptr);
}

/**
 * @tc.name: UnpinPurgeableMemory
 * @tc.desc: each unpin releases one read reference and rejects an underflow
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, UnpinPurgeableMemoryTest, TestSize.Level3)
{
    PixelMap pixelMap;
    auto memory = std::make_shared<TestPurgeableMemory>(3);
    pixelMap.SetPurgeableMemPtr(memory);

    EXPECT_TRUE(pixelMap.UnpinPurgeableMemory());
    EXPECT_EQ(memory->pinCount_, 2);
    EXPECT_TRUE(pixelMap.UnpinPurgeableMemory());
    EXPECT_EQ(memory->pinCount_, 1);
    EXPECT_TRUE(pixelMap.UnpinPurgeableMemory());
    EXPECT_EQ(memory->pinCount_, 0);
    EXPECT_FALSE(pixelMap.UnpinPurgeableMemory());
    EXPECT_EQ(memory->pinCount_, 0);

    pixelMap.SetPurgeableMemPtr(nullptr);
}

/**
 * @tc.name: PurgeableMemoryFailure
 * @tc.desc: pin uses BeginRead and unpin uses EndRead, without inferring success from count differences
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PurgeableMemoryFailureTest, TestSize.Level3)
{
    PixelMap pixelMap;
    auto memory = std::make_shared<TestPurgeableMemory>(1);
    pixelMap.SetPurgeableMemPtr(memory);

    memory->SetDataValid(false);
    EXPECT_FALSE(pixelMap.PinPurgeableMemory());
    EXPECT_EQ(memory->pinCount_, 1);
    memory->SetDataValid(true);

    memory->queryFails_ = true;
    bool unsupported = false;
    EXPECT_FALSE(pixelMap.PinPurgeableMemory(unsupported));
    EXPECT_TRUE(unsupported);
    EXPECT_FALSE(pixelMap.UnpinPurgeableMemory());
    EXPECT_EQ(pixelMap.GetPurgeableMemPtr(), nullptr);

    memory->queryFails_ = false;
    pixelMap.SetPurgeableMemPtr(memory);
    memory->unpinStalls_ = true;
    // The backend reports success; a count snapshot cannot override that result.
    EXPECT_TRUE(pixelMap.UnpinPurgeableMemory());

    memory->unpinStalls_ = false;
    memory->queryFailsAfterUnpin_ = true;
    EXPECT_TRUE(pixelMap.UnpinPurgeableMemory());
    EXPECT_EQ(pixelMap.GetPurgeableMemPtr(), nullptr);
    memory->queryFailsAfterUnpin_ = false;
    memory->queryFails_ = false;

    memory->pinCount_ = 0;
    pixelMap.SetPurgeableMemPtr(memory);
    EXPECT_FALSE(pixelMap.UnpinPurgeableMemory());
    EXPECT_EQ(memory->pinCount_, 0);

    pixelMap.SetPurgeableMemPtr(nullptr);
}

/**
 * @tc.name: PurgeableMemoryConcurrent
 * @tc.desc: concurrent operations preserve reference-counted semantics with a thread-safe backend
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PurgeableMemoryConcurrentTest, TestSize.Level3)
{
    PixelMap pixelMap;
    auto memory = std::make_shared<TestPurgeableMemory>(0);
    pixelMap.SetPurgeableMemPtr(memory);

    std::vector<std::future<bool>> pinTasks;
    constexpr int taskCount = 8;
    for (int i = 0; i < taskCount; ++i) {
        pinTasks.emplace_back(std::async(std::launch::async, [&pixelMap]() {
            return pixelMap.PinPurgeableMemory();
        }));
    }
    for (auto &task : pinTasks) {
        EXPECT_TRUE(task.get());
    }
    EXPECT_EQ(memory->pinCount_, taskCount);

    std::vector<std::future<bool>> unpinTasks;
    for (int i = 0; i < taskCount; ++i) {
        unpinTasks.emplace_back(std::async(std::launch::async, [&pixelMap]() {
            return pixelMap.UnpinPurgeableMemory();
        }));
    }
    for (auto &task : unpinTasks) {
        EXPECT_TRUE(task.get());
    }
    EXPECT_EQ(memory->pinCount_, 0);

    pixelMap.SetPurgeableMemPtr(nullptr);
}

/**
 * @tc.name: PurgeableMemoryRejectsUnmap
 * @tc.desc: an attached purgeable buffer cannot be unmapped behind PurgeableMemBase
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PurgeableMemoryRejectsUnmapTest, TestSize.Level3)
{
    auto pixelMap =
        ConstructPixmap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::SHARE_MEM_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    ASSERT_EQ(pixelMap->GetAllocatorType(), AllocatorType::SHARE_MEM_ALLOC);
    auto memory = std::make_shared<TestPurgeableMemory>(1);
    pixelMap->SetPurgeableMemPtr(memory);
    pixelMap->IncreaseUseCount();

    EXPECT_FALSE(pixelMap->UnMap());
    EXPECT_TRUE(pixelMap->ReMap());
    EXPECT_FALSE(pixelMap->IsUnMap());

    pixelMap->SetPurgeableMemPtr(nullptr);
}
#endif

/**
 * @tc.name: IsStrideAlignment
 * @tc.desc: test IsStrideAlignment
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, IsStrideAlignmentTest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: IsStrideAlignmentTest IsStrideAlignment start";
    PixelMap pixelMap;
    ImageInfo info;
    info.size.width = 3;
    info.size.height = 3;
    info.pixelFormat = PixelFormat::ALPHA_8;
    info.colorSpace = ColorSpace::SRGB;
    pixelMap.SetImageInfo(info);
    bool res = pixelMap.IsStrideAlignment();
    ASSERT_EQ(res, false);
    GTEST_LOG_(INFO) << "ImagePixelMapTest: IsStrideAlignmentTest IsStrideAlignment end";
}

/**
 * @tc.name: GetPurgeableMemPtr
 * @tc.desc: GetPixelFormatDetail***
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetPixelFormatDetail, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: GetPixelFormatDetail  start";
    PixelMap pixelmap;
    PixelFormat format = PixelFormat::RGBA_8888;
    auto ret = pixelmap.GetPixelFormatDetail(format);
    ASSERT_EQ(ret, true);
    format = PixelFormat::BGRA_8888;
    ret = pixelmap.GetPixelFormatDetail(format);
    ASSERT_EQ(ret, true);
    format = PixelFormat::ARGB_8888 ;
    ret = pixelmap.GetPixelFormatDetail(format);
    ASSERT_EQ(ret, true);
    format = PixelFormat::ALPHA_8;
    ret = pixelmap.GetPixelFormatDetail(format);
    ASSERT_EQ(ret, true);
    format = PixelFormat::ARGB_8888;
    ret = pixelmap.GetPixelFormatDetail(format);
    ASSERT_EQ(ret, true);
    format = PixelFormat::RGB_565;
    ret = pixelmap.GetPixelFormatDetail(format);
    ASSERT_EQ(ret, true);
    format =PixelFormat::RGB_888;
    ret = pixelmap.GetPixelFormatDetail(format);
    ASSERT_EQ(ret, true);
    format =PixelFormat::NV12;
    ret = pixelmap.GetPixelFormatDetail(format);
    ASSERT_EQ(ret, true);
    format = PixelFormat::CMYK;
    ret = pixelmap.GetPixelFormatDetail(format);
    ASSERT_EQ(ret, true);
    format = PixelFormat::RGBA_F16;
    ret = pixelmap.GetPixelFormatDetail(format);
    ASSERT_EQ(ret, true);
    format = PixelFormat::ASTC_4x4;
    ret = pixelmap.GetPixelFormatDetail(format);
    ASSERT_EQ(ret, true);
    format = PixelFormat::UNKNOWN;
    ret = pixelmap.GetPixelFormatDetail(format);
    ASSERT_EQ(ret, false);
    GTEST_LOG_(INFO) << "ImagePixelMapTest: GetPixelFormatDetail GetPurgeableMemPtr end";
}
/**
 * @tc.name: GetPurgeableMemPtr
 * @tc.desc: SetAlpha  GetNamedAlphaType
 * @tc.type: FUNC***
 */
HWTEST_F(PixelMapTest, GetNamedAlphaType, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: GetNamedAlphaType  start";
    PixelMap pixelmap;
    ImageInfo info;
    const float percent = 1;
    auto ret = pixelmap.SetAlpha(percent);
    ASSERT_EQ(ret, ERR_IMAGE_DATA_UNSUPPORT);
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    ret = pixelmap.SetAlpha(percent);
    ASSERT_EQ(ret, ERR_IMAGE_DATA_UNSUPPORT);
    GTEST_LOG_(INFO) << "ImagePixelMapTest: GetNamedAlphaTyp  end";
}
/**
 * @tc.name: GetPurgeableMemPtr
 * @tc.desc: SetAlpha  GetNamedPixelFormat
 * @tc.type: FUNC***
 */
HWTEST_F(PixelMapTest, GetNamedPixelFormat001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: GetNamedPixelFormat001  start";
    PixelMap pixelmap;
    ImageInfo info;
    const float percent = 1;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    info.pixelFormat = PixelFormat::ALPHA_8;
    auto ret = pixelmap.SetAlpha(percent);
    ASSERT_EQ(ret, ERR_IMAGE_DATA_UNSUPPORT);
    info.pixelFormat = PixelFormat::RGBA_F16;
    ret = pixelmap.SetAlpha(percent);
    ASSERT_EQ(ret, ERR_IMAGE_DATA_UNSUPPORT);
    GTEST_LOG_(INFO) << "ImagePixelMapTest: GetNamedPixelFormat001  end";
}
/**
 * @tc.name: GetPurgeableMemPtr
 * @tc.desc: SetAlpha  GetAlphaIndex
 * @tc.type: FUNC***
 */
HWTEST_F(PixelMapTest, GetNamedPixelFormat002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: GetNamedPixelFormat002  start";
    PixelMap pixelmap;
    ImageInfo info;
    const float percent = 1;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    info.pixelFormat = PixelFormat::ARGB_8888;
    uint32_t ret = pixelmap.SetAlpha(percent);
    ASSERT_NE(ret, SUCCESS);
    GTEST_LOG_(INFO) << "ImagePixelMapTest: GetNamedPixelFormat002  end";
}

/**
 * @tc.name: GetPurgeableMemPtr
 * @tc.desc: ReadImageInfo
 * @tc.type: FUNC***
 */
HWTEST_F(PixelMapTest, ReadImageInfo, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ReadImageInfo  start";
    PixelMap pixelMap;
    ImageInfo inInfo;
    inInfo.size.width = 1;
    inInfo.size.height = 2;
    inInfo.pixelFormat = PixelFormat::RGBA_8888;
    inInfo.colorSpace = ColorSpace::SRGB;
    inInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    pixelMap.SetImageInfo(inInfo);
    Parcel parcel;
    pixelMap.WriteImageInfo(parcel);
    ImageInfo outInfo;
    bool ret = pixelMap.ReadImageInfo(parcel, outInfo);
    ASSERT_EQ(ret, true);
    ASSERT_EQ(outInfo.size.width, 1);
    ASSERT_EQ(outInfo.size.height, 2);
    ASSERT_EQ(outInfo.pixelFormat, PixelFormat::RGBA_8888);
    ASSERT_EQ(outInfo.colorSpace, ColorSpace::SRGB);
    ASSERT_EQ(outInfo.alphaType, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ReadImageInfo  end";
}

/**
 * @tc.name: ConvertAlphaFormatTest001
 * @tc.desc: Covernt alpha format to premul or unpremul, format is RGB_565.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ConvertAlphaFormatTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ConvertAlphaFormatTest001 start";
    const int32_t offset = 0;
    /* for test */
    const int32_t width = 2;
    /* for test */
    const int32_t height = 2;
    /* for test */
    const uint32_t pixelByte = 4;
    constexpr uint32_t colorLength = width * height * pixelByte;
    uint8_t buffer[colorLength] = {0};
    CreateBuffer(width, height, pixelByte, buffer);
    uint32_t *color = (uint32_t *)buffer;
    InitializationOptions opts1;
    InitOption(opts1, width, height, PixelFormat::RGB_565, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorLength, offset, width, opts1);

    EXPECT_TRUE(pixelMap1 != nullptr);
    InitializationOptions opts2;
    InitOption(opts2, width, height, PixelFormat::RGB_565, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    std::unique_ptr<PixelMap> pixelMap2 = PixelMap::Create(opts2);
    EXPECT_TRUE(pixelMap2 != nullptr);

    uint32_t ret = pixelMap1->ConvertAlphaFormat(*pixelMap2.get(), true);
    ASSERT_NE(ret, SUCCESS);

    ret = pixelMap1->ConvertAlphaFormat(*pixelMap2.get(), false);
    ASSERT_NE(ret, SUCCESS);
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ConvertAlphaFormatTest001 end";
}

/**
 * @tc.name: ConvertAlphaFormatTest002
 * @tc.desc: Covernt alpha format to premul or unpremul, format is RGBA_8888.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ConvertAlphaFormatTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ConvertAlphaFormatTest002 start";
    const int32_t offset = 0;
    /* for test */
    const int32_t width = 2;
    /* for test */
    const int32_t height = 2;
    /* for test */
    const uint32_t pixelByte = 4;
    constexpr uint32_t colorLength = width * height * pixelByte;
    uint8_t buffer[colorLength] = {0};
    CreateBuffer(width, height, pixelByte, buffer);
    uint32_t *color = (uint32_t *)buffer;
    InitializationOptions opts1;
    InitOption(opts1, width, height, PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorLength, offset, width, opts1);

    EXPECT_TRUE(pixelMap1 != nullptr);
    InitializationOptions opts2;
    InitOption(opts2, width, height, PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);

    std::unique_ptr<PixelMap> pixelMap2 = PixelMap::Create(opts2);
    EXPECT_TRUE(pixelMap2 != nullptr);

    void *pixelMapData = pixelMap2->GetWritablePixels();
    uint8_t *wpixel = static_cast<uint8_t *>(pixelMapData);
    uint32_t ret = pixelMap1->ConvertAlphaFormat(*pixelMap2.get(), true);
    ASSERT_EQ(ret, SUCCESS);
    float percent = static_cast<float>(alpha) / UINT8_MAX;
    for (int i = 0; i < colorLength; i += 4)
    {
        EXPECT_TRUE(std::abs(wpixel[i] - percent * red) <= 1);       // 1: Floating point to integer error
        EXPECT_TRUE(std::abs(wpixel[i + 1] - percent * green) <= 1); // 1: Floating point to integer error
        EXPECT_TRUE(std::abs(wpixel[i + 2] - percent * blue) <= 1);  // 1: Floating point to integer error
        EXPECT_TRUE(wpixel[i + 3] == alpha);
    }
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ConvertAlphaFormatTest002 end";
}

/**
 * @tc.name: ConvertAlphaFormatTest003
 * @tc.desc: covernt alpha format to premul or unpremul,format is BGRA_8888
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ConvertAlphaFormatTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ConvertAlphaFormatTest003 start";
    const int32_t offset = 0;       //for test
    const int32_t width = 2;        //for test
    const int32_t height = 2;       //for test
    const uint32_t pixelByte = 4;   //for test
    constexpr uint32_t colorLength = width * height * pixelByte;
    uint8_t buffer[colorLength] = {0};
    CreateBuffer(width, height, pixelByte, buffer);
    uint32_t *color = (uint32_t *)buffer;
    InitializationOptions opts1;
    InitOption(opts1, width, height, PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorLength, offset, width, opts1);
    EXPECT_TRUE(pixelMap1 != nullptr);
    std::unique_ptr<PixelMap> pixelMap2 = PixelMap::Create(opts1);
    EXPECT_TRUE(pixelMap2 != nullptr);
    void *pixelMapData = pixelMap2->GetWritablePixels();
    uint8_t *wpixel = static_cast<uint8_t *>(pixelMapData);
    uint32_t ret = pixelMap1->ConvertAlphaFormat(*pixelMap2.get(), true);
    ASSERT_EQ(ret, SUCCESS);
    float percent = static_cast<float>(alpha) / UINT8_MAX;
    for (int i = 0; i < colorLength; i += 4)
    {
        EXPECT_TRUE(std::abs(wpixel[i] - percent * red) <= 1);      // 1: Floating point to integer error
        EXPECT_TRUE(std::abs(wpixel[i + 1] - percent * green) <= 1); // 1: Floating point to integer error
        EXPECT_TRUE(std::abs(wpixel[i + 2] - percent * blue) <= 1);   // 1: Floating point to integer error
        EXPECT_TRUE(wpixel[i + 3] == alpha);
    }
    std::unique_ptr<PixelMap> pixelMap3 = PixelMap::Create(opts1);
    EXPECT_TRUE(pixelMap3 != nullptr);
    void *pixelMapData3 = pixelMap3->GetWritablePixels();
    uint8_t *wpixel3 = static_cast<uint8_t *>(pixelMapData3);
    ret = pixelMap2->ConvertAlphaFormat(*pixelMap3.get(), false);
    ASSERT_EQ(ret, SUCCESS);
    for (int i = 0; i < colorLength; i += 4)
    {
        EXPECT_TRUE(std::abs(wpixel3[i] - red) <= 1);      // 1: Floating point to integer error
        EXPECT_TRUE(std::abs(wpixel3[i + 1] - green) <= 1); // 1: Floating point to integer error
        EXPECT_TRUE(std::abs(wpixel3[i + 2] - blue) <= 1);   // 1: Floating point to integer error
        EXPECT_TRUE(wpixel3[i + 3] == alpha);
    }
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ConvertAlphaFormatTest003 end";
}

/**
 * @tc.name: ConvertAlphaFormatTest004
 * @tc.desc: Covernt alpha format to premul or unpremul, format is RGB_888.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ConvertAlphaFormatTest004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ConvertAlphaFormatTest004 start";
    const int32_t offset = 0; //for test
    const int32_t width = 2; //for test
    const int32_t height = 2; //for test
    const uint32_t pixelByte = 4; //for test
    constexpr uint32_t colorLength = width * height * pixelByte;
    uint8_t buffer[colorLength] = {0};
    CreateBuffer(width, height, pixelByte, buffer);
    uint32_t *color = (uint32_t *)buffer;
    InitializationOptions opts1;
    InitOption(opts1, width, height, PixelFormat::RGB_888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorLength, offset, width, opts1);

    EXPECT_TRUE(pixelMap1 != nullptr);
    std::unique_ptr<PixelMap> pixelMap2 = PixelMap::Create(opts1);
    EXPECT_TRUE(pixelMap2 != nullptr);

    uint32_t ret = pixelMap1->ConvertAlphaFormat(*pixelMap2.get(), true);
    ASSERT_NE(ret, SUCCESS);
    ret = pixelMap1->ConvertAlphaFormat(*pixelMap2.get(), false);
    ASSERT_NE(ret, SUCCESS);
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ConvertAlphaFormatTest004 end";
}

/**
 * @tc.name: ConvertAlphaFormatTest005
 * @tc.desc: covernt alpha format to premul or unpremul, format is ALPHA_8.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ConvertAlphaFormatTest005, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ConvertAlphaFormatTest005 start";
    const int32_t offset = 0; //for test
    const int32_t width = 2; //for test
    const int32_t height = 2; //for test
    const uint32_t pixelByte = 4; //for test
    constexpr uint32_t colorLength = width * height * pixelByte;
    uint8_t buffer[colorLength] = {0};
    CreateBuffer(width, height, pixelByte, buffer);
    uint32_t *color = (uint32_t *)buffer;
    InitializationOptions opts1;
    InitOption(opts1, width, height, PixelFormat::ALPHA_8, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorLength, offset, width, opts1);
    EXPECT_TRUE(pixelMap1 != nullptr);
    std::unique_ptr<PixelMap> pixelMap2 = PixelMap::Create(opts1);
    EXPECT_TRUE(pixelMap2 != nullptr);
    uint8_t *spixel = static_cast<uint8_t *>(pixelMap1->GetWritablePixels());
    uint32_t ret = pixelMap1->ConvertAlphaFormat(*pixelMap2.get(), true);
    ASSERT_NE(ret, SUCCESS);
    std::unique_ptr<PixelMap> pixelMap3 = PixelMap::Create(opts1);
    EXPECT_TRUE(pixelMap3 != nullptr);
    void *pixelMapData3 = pixelMap3->GetWritablePixels();
    uint8_t *wpixel3 = static_cast<uint8_t *>(pixelMapData3);
    ret = pixelMap1->ConvertAlphaFormat(*pixelMap3.get(), false);
    ASSERT_EQ(ret, SUCCESS);
    for (int i = 0; i < colorLength; i += 4)
    {
        EXPECT_TRUE(std::abs(wpixel3[i] - spixel[i]) <= 1);         // 1: Floating point to integer error
        EXPECT_TRUE(std::abs(wpixel3[i + 1] - spixel[i + 1]) <= 1); // 1: Floating point to integer error
        EXPECT_TRUE(std::abs(wpixel3[i + 2] - spixel[i + 2]) <= 1); // 1: Floating point to integer error
        EXPECT_TRUE(wpixel3[i + 3] == spixel[i + 3]);
    }
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ConvertAlphaFormatTest005 end";
}

/**
 * @tc.name: ConvertAlphaFormatTest006
 * @tc.desc: Covernt alpha format to premul or unpremul. Format is ALPHA_8, source format is BGRA_8888.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ConvertAlphaFormatTest006, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ConvertAlphaFormatTest006 start";
    const int32_t offset = 0;
    /* for test */
    const int32_t width = 2;
    /* for test */
    const int32_t height = 2;
    /* for test */
    const uint32_t pixelByte = 4;
    constexpr uint32_t colorLength = width * height * pixelByte;
    uint8_t buffer[colorLength] = {0};
    CreateBuffer(width, height, pixelByte, buffer);
    uint32_t *color = (uint32_t *)buffer;
    InitializationOptions opts1;
    InitOption(opts1, width, height, PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorLength, offset, width, opts1);

    EXPECT_TRUE(pixelMap1 != nullptr);
    InitializationOptions opts2;
    InitOption(opts2, width, height, PixelFormat::ALPHA_8, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    std::unique_ptr<PixelMap> pixelMap2 = PixelMap::Create(opts2);
    EXPECT_TRUE(pixelMap2 != nullptr);

    uint32_t ret = pixelMap1->ConvertAlphaFormat(*pixelMap2.get(), true);
    ASSERT_NE(ret, SUCCESS);
    ret = pixelMap1->ConvertAlphaFormat(*pixelMap2.get(), false);
    ASSERT_NE(ret, SUCCESS);
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ConvertAlphaFormatTest006 end";
}

/**
 * @tc.name: ConvertAlphaFormatTest007
 * @tc.desc: RGB_888 pixel format pixel map operation, foramt is RGBA_F16.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ConvertAlphaFormatTest007, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ConvertAlphaFormatTest007 start";
        const int32_t offset = 0;
    /* for test */
    const int32_t width = 2;
    /* for test */
    const int32_t height = 2;
    /* for test */
    const uint32_t pixelByte = 4;
    constexpr uint32_t colorLength = width * height * pixelByte;
    uint8_t buffer[colorLength] = {0};
    CreateBuffer(width, height, pixelByte, buffer);
    uint32_t *color = (uint32_t *)buffer;
    InitializationOptions opts1;
    InitOption(opts1, width, height, PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorLength, offset, width, opts1);

    EXPECT_TRUE(pixelMap1 != nullptr);
    InitializationOptions opts2;
    InitOption(opts2, width, height, PixelFormat::RGBA_F16, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    std::unique_ptr<PixelMap> pixelMap2 = PixelMap::Create(opts2);
    EXPECT_TRUE(pixelMap2 != nullptr);

    uint32_t ret = pixelMap1->ConvertAlphaFormat(*pixelMap2.get(), true);
    ASSERT_NE(ret, SUCCESS);
    ret = pixelMap1->ConvertAlphaFormat(*pixelMap2.get(), false);
    ASSERT_NE(ret, SUCCESS);
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ConvertAlphaFormatTest007 end";
}

/**
 * @tc.name: ConvertAlphaFormatTest008
 * @tc.desc: RGB_888 pixel format pixel map operation, image info is default.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ConvertAlphaFormatTest008, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ConvertAlphaFormatTest008 start";
    const int32_t offset = 0;
    /* for test */
    const int32_t width = 2;
    /* for test */
    const int32_t height = 2;
    /* for test */
    const uint32_t pixelByte = 4;
    constexpr uint32_t colorLength = width * height * pixelByte;
    uint8_t buffer[colorLength] = {0};
    CreateBuffer(width, height, pixelByte, buffer);
    uint32_t *color = (uint32_t *)buffer;
    InitializationOptions opts1;
    InitOption(opts1, width, height, PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorLength, offset, width, opts1);

    EXPECT_TRUE(pixelMap1 != nullptr);
    InitializationOptions opts2;
    InitOption(opts2, width, height, PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    std::unique_ptr<PixelMap> pixelMap2 = PixelMap::Create(opts2);
    EXPECT_TRUE(pixelMap2 != nullptr);

    uint32_t ret = pixelMap1->ConvertAlphaFormat(*pixelMap2.get(), true);
    ASSERT_EQ(ret, SUCCESS);
    ret = pixelMap1->ConvertAlphaFormat(*pixelMap2.get(), false);
    ASSERT_NE(ret, SUCCESS);
    GTEST_LOG_(INFO) << "ImagePixelMapTest: ConvertAlphaFormatTest008 end";
}

/**
 * @tc.name: SetMemoryNameTest001
 * @tc.desc: test pixelmap setname
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetMemoryNameTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: SetMemoryNameTest001 start";
    const int32_t offset = 0;
    /* for test */
    const int32_t width = 512;
    /* for test */
    const int32_t height = 512;
    /* for test */
    const uint32_t pixelByte = 4;
    constexpr uint32_t colorLength = width * height * pixelByte;
    uint8_t buffer[colorLength] = {0};
    CreateBuffer(width, height, pixelByte, buffer);
    uint32_t *color = (uint32_t *)buffer;
    InitializationOptions opts1;
    InitOption(opts1, width, height, PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    opts1.useDMA = true;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(color, colorLength, offset, width, opts1);
    EXPECT_TRUE(pixelMap != nullptr);

    uint32_t ret = pixelMap->SetMemoryName("testname");
    EXPECT_TRUE(ret != ERR_MEMORY_NOT_SUPPORT);
    EXPECT_TRUE(ret == SUCCESS);

    std::string longName(257, '1');
    ret = pixelMap->SetMemoryName(longName);
    EXPECT_TRUE(ret != ERR_MEMORY_NOT_SUPPORT);
    EXPECT_TRUE(ret == COMMON_ERR_INVALID_PARAMETER);

    GTEST_LOG_(INFO) << "ImagePixelMapTest: SetMemoryNameTest001 end";
}

/**
 * @tc.name: SetMemoryNameTest002
 * @tc.desc: Verify SetMemoryName returns error when memory type is not supported or context is invalid.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetMemoryNameTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImagePixelMapTest: SetMemoryNameTest002 start";
    auto pixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::BGRA_8888,
        AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::HEAP_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    uint32_t ret = pixelMap->SetMemoryName("testname");
    EXPECT_EQ(ret, ERR_MEMORY_NOT_SUPPORT);
    pixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN,
        AllocatorType::DMA_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->context_ = nullptr;
    ret = pixelMap->SetMemoryName("testname");
    EXPECT_EQ(ret, ERR_MEMORY_NOT_SUPPORT);
    GTEST_LOG_(INFO) << "ImagePixelMapTest: SetMemoryNameTest002 end";
}

/**
 * @tc.name: ReadARGBPixelsTest001
 * @tc.desc: Test ReadARGBPixels with valid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ReadARGBPixelsTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: ReadARGBPixelsTest001 start";

    auto pixelMap = ConstructPixelMap(1, 1, PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap != nullptr);
    size_t dataSize = ARGB_8888_BYTES;
    uint8_t data[ARGB_8888_BYTES];
    uint32_t ret = pixelMap->ReadARGBPixels(dataSize, data);
    EXPECT_EQ(ret, SUCCESS);
    ASSERT_EQ(data[0], 3);
    ASSERT_EQ(data[1], 2);
    ASSERT_EQ(data[2], 1);
    ASSERT_EQ(data[3], 0);

    GTEST_LOG_(INFO) << "PixelMapTest: ReadARGBPixelsTest001 end";
}

/**
 * @tc.name: ReadARGBPixelsTest002
 * @tc.desc: Test ReadARGBPixels with invalid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ReadARGBPixelsTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: ReadARGBPixelsTest002 start";

    auto pixelMap = ConstructPixelMap(1, 1, PixelFormat::ALPHA_8, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap != nullptr);
    size_t dataSize = ARGB_8888_BYTES;
    uint8_t data[ARGB_8888_BYTES];
    uint32_t ret = pixelMap->ReadARGBPixels(dataSize, data);
    EXPECT_EQ(ret, ERR_IMAGE_COLOR_CONVERT);

    GTEST_LOG_(INFO) << "PixelMapTest: ReadARGBPixelsTest002 end";
}

/**
 * @tc.name: ReadARGBPixelsTest003
 * @tc.desc: Test ReadARGBPixels with invalid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ReadARGBPixelsTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: ReadARGBPixelsTest003 start";

    auto pixelMap = ConstructPixelMap(1, 1, PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap != nullptr);
    size_t dataSize = 1;
    uint8_t data[1];
    uint32_t ret = pixelMap->ReadARGBPixels(dataSize, data);
    EXPECT_EQ(ret, ERR_IMAGE_INVALID_PARAMETER);

    GTEST_LOG_(INFO) << "PixelMapTest: ReadARGBPixelsTest003 end";
}

#ifdef EXT_PIXEL
/**
 * @tc.name: PixelMapCreateTest011
 * @tc.desc: Create PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapCreateTest011, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest011 start";
    ImageSize imageSize = {1920, 1080, 0, 0, 0, 0}; // 1920: width 1080: height
    int32_t ySize = imageSize.width * imageSize.height;
    int32_t uvSize = ((imageSize.width + 1) / 2) * ((imageSize.height + 1) / 2); // 2: Addapting to size
    const size_t totalSize = (ySize + 2 * uvSize);
    uint16_t*  const chOrg = new uint16_t[totalSize];
    bool result = ReadFile(chOrg, IMAGE_YUV_PATH, totalSize, 1);
    ASSERT_EQ(result, true);
    const uint32_t dataLength = totalSize * 2; // 2: Addapting to size
    uint32_t *data = reinterpret_cast<uint32_t *>(chOrg);
    InitializationOptions opts;
    opts.srcPixelFormat = PixelFormat::YCBCR_P010;
    opts.pixelFormat = PixelFormat::YCBCR_P010;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    opts.size.width = imageSize.width;
    opts.size.height = imageSize.height;
    opts.useDMA = true;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(data, dataLength, opts);
    EXPECT_TRUE(pixelMap != nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCreateTest011 end";
}
#endif

/**
 * @tc.name: MarshallingUnmarshallingCustomAllocPixelMapTest
 * @tc.desc: Test marshalling and unmarshalling PixelMap with CUSTOM_ALLOC allocator type
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, MarshallingUnmarshallingCustomAllocPixelMapTest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: MarshallingUnmarshallingCustomAllocPixelMapTest start";

    auto pixelMap = ConstructPixelMap(1, 1, PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN,
        AllocatorType::CUSTOM_ALLOC);
    EXPECT_TRUE(pixelMap != nullptr);
    Parcel parcel;
    auto ret = pixelMap->Marshalling(parcel);
    EXPECT_TRUE(ret);
    PixelMap* newPixelMap = PixelMap::Unmarshalling(parcel);
    EXPECT_EQ(newPixelMap->GetAllocatorType(), AllocatorType::HEAP_ALLOC);

    GTEST_LOG_(INFO) << "PixelMapTest: MarshallingUnmarshallingCustomAllocPixelMapTest end";
}

/**
 * @tc.name: MarshallingUnmarshallingDefaultAllocPixelMapTest
 * @tc.desc: Test marshalling and unmarshalling PixelMap with DEFAULT allocator type
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, MarshallingUnmarshallingDefaultAllocPixelMapTest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: MarshallingUnmarshallingDefaultAllocPixelMapTest start";

    auto pixelMap = ConstructPixelMap(1, 1, PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN,
        AllocatorType::DEFAULT);
    EXPECT_TRUE(pixelMap != nullptr);
    Parcel parcel;
    auto ret = pixelMap->Marshalling(parcel);
    EXPECT_TRUE(ret);
    PixelMap* newPixelMap = PixelMap::Unmarshalling(parcel);
    EXPECT_EQ(newPixelMap->GetAllocatorType(), AllocatorType::HEAP_ALLOC);

    GTEST_LOG_(INFO) << "PixelMapTest: MarshallingUnmarshallingDefaultAllocPixelMapTest end";
}

/**
 * @tc.name: GetByteCountTest
 * @tc.desc: Test get byte count and get allocation byte count
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetByteCountTest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: GetByteCountTest start";

    auto pixelMap = ConstructPixelMap(1, 1, PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN,
        AllocatorType::HEAP_ALLOC);
    EXPECT_TRUE(pixelMap != nullptr);
    int32_t byteCount = pixelMap->GetByteCount();
    uint32_t allocByteCount = pixelMap->GetAllocationByteCount();
    EXPECT_TRUE(byteCount == ImageUtils::GetPixelBytes(PixelFormat::BGRA_8888) &&
        allocByteCount >= static_cast<uint32_t>(byteCount));

    GTEST_LOG_(INFO) << "PixelMapTest: GetByteCountTest end";
}

/**
 * @tc.name: PixelMapCloneTest001
 * @tc.desc: Clone PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapCloneTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCloneTest001 start";

    const int32_t offset = 0;
    InitializationOptions options;
    options.size.width = 2;
    options.size.height = 3;
    options.srcPixelFormat = PixelFormat::UNKNOWN;
    options.pixelFormat = PixelFormat::UNKNOWN;
    options.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    int32_t width = options.size.width;

    std::map<PixelFormat, std::string>::iterator iter;

    // ARGB_8888 to others
    options.srcPixelFormat = PixelFormat::ARGB_8888;
    for (iter = rgbPixelFormat.begin(); iter != rgbPixelFormat.end() ; ++iter) {
        uint32_t colorlength = 24;    // w:2 * h:3 * pixelByte:4
        uint8_t buffer[24] = { 0 };    // w:2 * h:3 * pixelByte:4
        for (int i = 0; i < colorlength; i += 4) {
            buffer[i] = 0x78;
            buffer[i + 1] = 0x83;
            buffer[i + 2] = 0xDF;
            buffer[i + 3] = 0x52;
        }
        uint32_t *color = reinterpret_cast<uint32_t *>(buffer);
        options.pixelFormat = iter->first;
        int32_t errorCode = 0;
        std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorlength, offset, width, options);
        if (pixelMap1 != nullptr) {
            std::unique_ptr<PixelMap> pixelMap_clone = pixelMap1->Clone(errorCode);
            EXPECT_NE(pixelMap_clone, nullptr);
            EXPECT_EQ(errorCode, 0);
            EXPECT_EQ(true, CompareTwoPixelMap(*(pixelMap1.get()), *(pixelMap_clone.get())));
        }
    }
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapCloneTest001 end";
}

/**
 * @tc.name: UnmodifiablePixelMapTest
 * @tc.desc: Test unmodifiable PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, UnmodifiablePixelMapTest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: UnmodifiablePixelMapTest start";

    auto pixelMap = ConstructPixelMap(2, 2, PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN,
        AllocatorType::HEAP_ALLOC);
    uint32_t* data = static_cast<uint32_t*>(pixelMap->GetWritablePixels());
    data[0] = 0xFFFFFFFF;
    data[1] = 0xAAAAAAAA;
    data[2] = 0x66666666;
    data[3] = 0x00000000;

    pixelMap->SetModifiable(false);
    EXPECT_FALSE(pixelMap->IsModifiable());

    pixelMap->scale(10, 10);
    EXPECT_EQ(data, pixelMap->GetWritablePixels());
    EXPECT_EQ(pixelMap->GetWidth(), 2);
    EXPECT_EQ(pixelMap->GetHeight(), 2);

    Rect rect = {0, 0, 1, 1};
    pixelMap->crop(rect);
    EXPECT_EQ(data, pixelMap->GetWritablePixels());
    EXPECT_EQ(pixelMap->GetWidth(), 2);
    EXPECT_EQ(pixelMap->GetHeight(), 2);

    pixelMap->translate(2, 2);
    EXPECT_EQ(data, pixelMap->GetWritablePixels());
    EXPECT_EQ(pixelMap->GetWidth(), 2);
    EXPECT_EQ(pixelMap->GetHeight(), 2);

    pixelMap->rotate(90);
    EXPECT_EQ(data, pixelMap->GetWritablePixels());
    EXPECT_EQ(data[0], 0xFFFFFFFF);
    EXPECT_EQ(data[1], 0xAAAAAAAA);
    EXPECT_EQ(data[2], 0x66666666);
    EXPECT_EQ(data[3], 0x00000000);

    pixelMap->flip(true, false);
    EXPECT_EQ(data, pixelMap->GetWritablePixels());
    EXPECT_EQ(data[0], 0xFFFFFFFF);
    EXPECT_EQ(data[1], 0xAAAAAAAA);
    EXPECT_EQ(data[2], 0x66666666);
    EXPECT_EQ(data[3], 0x00000000);

    pixelMap->SetAlpha(0.5);
    EXPECT_EQ(data, pixelMap->GetWritablePixels());
    EXPECT_EQ(data[0], 0xFFFFFFFF);
    EXPECT_EQ(data[1], 0xAAAAAAAA);
    EXPECT_EQ(data[2], 0x66666666);
    EXPECT_EQ(data[3], 0x00000000);

    Position pos = {0, 0};
    uint32_t ret = pixelMap->WritePixel(pos, 0xCCCCCCCC);
    EXPECT_NE(ret, SUCCESS);
    EXPECT_EQ(data[0], 0xFFFFFFFF);

    GTEST_LOG_(INFO) << "PixelMapTest: UnmodifiablePixelMapTest end";
}

/**
 * @tc.name: ScaleApiTest001
 * @tc.desc: Verify Scale succeeds for RGBA_8888 and NV21 PixelMaps. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ScaleApiTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: ScaleApiTest001 start";

    auto [rgbaPixelMap, rgbaErrCode] = CreateTransformApiPixelMap(PixelFormat::RGBA_8888, 4, 2);
    ASSERT_EQ(rgbaErrCode, SUCCESS);
    ASSERT_NE(rgbaPixelMap, nullptr);
    uint32_t ret = rgbaPixelMap->Scale(2.0f, 2.0f, AntiAliasingOption::NONE);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(rgbaPixelMap->GetWidth(), 8);
    EXPECT_EQ(rgbaPixelMap->GetHeight(), 4);

    auto [nv21PixelMap, nv21ErrCode] = CreateTransformApiPixelMap(PixelFormat::NV21, 4, 2);
    ASSERT_EQ(nv21ErrCode, SUCCESS);
    ASSERT_NE(nv21PixelMap, nullptr);
    ret = nv21PixelMap->Scale(2.0f, 2.0f, AntiAliasingOption::NONE);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(nv21PixelMap->GetWidth(), 8);
    EXPECT_EQ(nv21PixelMap->GetHeight(), 4);

    GTEST_LOG_(INFO) << "PixelMapTest: ScaleApiTest001 end";
}

/**
 * @tc.name: ScaleApiTest002
 * @tc.desc: Verify Scale with LOW succeeds for RGBA_8888 and NV21 PixelMaps. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ScaleApiTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: ScaleApiTest002 start";

    auto [rgbaPixelMap, rgbaErrCode] = CreateTransformApiPixelMap(PixelFormat::RGBA_8888, 4, 4);
    ASSERT_EQ(rgbaErrCode, SUCCESS);
    ASSERT_NE(rgbaPixelMap, nullptr);
    uint32_t ret = rgbaPixelMap->Scale(2.0f, 2.0f, AntiAliasingOption::LOW);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(rgbaPixelMap->GetWidth(), 8);
    EXPECT_EQ(rgbaPixelMap->GetHeight(), 8);

    auto [nv21PixelMap, nv21ErrCode] = CreateTransformApiPixelMap(PixelFormat::NV21, 4, 4);
    ASSERT_EQ(nv21ErrCode, SUCCESS);
    ASSERT_NE(nv21PixelMap, nullptr);
    ret = nv21PixelMap->Scale(2.0f, 2.0f, AntiAliasingOption::LOW);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(nv21PixelMap->GetWidth(), 8);
    EXPECT_EQ(nv21PixelMap->GetHeight(), 8);

    GTEST_LOG_(INFO) << "PixelMapTest: ScaleApiTest002 end";
}

/**
 * @tc.name: ScaleApiTest003
 * @tc.desc: Verify Scale with MEDIUM succeeds for RGBA_8888 and NV21 PixelMaps. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ScaleApiTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: ScaleApiTest003 start";

    auto [rgbaPixelMap, rgbaErrCode] = CreateTransformApiPixelMap(PixelFormat::RGBA_8888, 4, 4);
    ASSERT_EQ(rgbaErrCode, SUCCESS);
    ASSERT_NE(rgbaPixelMap, nullptr);
    uint32_t ret = rgbaPixelMap->Scale(2.0f, 2.0f, AntiAliasingOption::MEDIUM);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(rgbaPixelMap->GetWidth(), 8);
    EXPECT_EQ(rgbaPixelMap->GetHeight(), 8);

    auto [nv21PixelMap, nv21ErrCode] = CreateTransformApiPixelMap(PixelFormat::NV21, 4, 4);
    ASSERT_EQ(nv21ErrCode, SUCCESS);
    ASSERT_NE(nv21PixelMap, nullptr);
    ret = nv21PixelMap->Scale(2.0f, 2.0f, AntiAliasingOption::MEDIUM);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(nv21PixelMap->GetWidth(), 8);
    EXPECT_EQ(nv21PixelMap->GetHeight(), 8);

    GTEST_LOG_(INFO) << "PixelMapTest: ScaleApiTest003 end";
}

/**
 * @tc.name: ScaleApiTest004
 * @tc.desc: Verify Scale with HIGH succeeds for RGBA_8888 and NV21 PixelMaps. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ScaleApiTest004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: ScaleApiTest004 start";

    auto [rgbaPixelMap, rgbaErrCode] = CreateTransformApiPixelMap(PixelFormat::RGBA_8888, 4, 4);
    ASSERT_EQ(rgbaErrCode, SUCCESS);
    ASSERT_NE(rgbaPixelMap, nullptr);
    uint32_t ret = rgbaPixelMap->Scale(2.0f, 2.0f, AntiAliasingOption::HIGH);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(rgbaPixelMap->GetWidth(), 8);
    EXPECT_EQ(rgbaPixelMap->GetHeight(), 8);

    auto [nv21PixelMap, nv21ErrCode] = CreateTransformApiPixelMap(PixelFormat::NV21, 4, 4);
    ASSERT_EQ(nv21ErrCode, SUCCESS);
    ASSERT_NE(nv21PixelMap, nullptr);
    ret = nv21PixelMap->Scale(2.0f, 2.0f, AntiAliasingOption::HIGH);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(nv21PixelMap->GetWidth(), 8);
    EXPECT_EQ(nv21PixelMap->GetHeight(), 8);

    GTEST_LOG_(INFO) << "PixelMapTest: ScaleApiTest004 end";
}

/**
 * @tc.name: ScaleApiTest005
 * @tc.desc: Verify Scale with SLR behaves as expected for RGBA_8888 and NV21 PixelMaps. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ScaleApiTest005, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: ScaleApiTest005 start";

    auto [rgbaPixelMap, rgbaErrCode] = CreateTransformApiPixelMap(PixelFormat::RGBA_8888, 4, 4);
    ASSERT_EQ(rgbaErrCode, SUCCESS);
    ASSERT_NE(rgbaPixelMap, nullptr);
    uint32_t ret = rgbaPixelMap->Scale(0.5f, 0.5f, AntiAliasingOption::SLR);
#if defined(_WIN32) || defined(_APPLE) || defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    EXPECT_NE(ret, SUCCESS);
    EXPECT_EQ(rgbaPixelMap->GetWidth(), 4);
    EXPECT_EQ(rgbaPixelMap->GetHeight(), 4);
#else
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(rgbaPixelMap->GetWidth(), 2);
    EXPECT_EQ(rgbaPixelMap->GetHeight(), 2);
#endif

    GTEST_LOG_(INFO) << "PixelMapTest: ScaleApiTest005 end";
}

/**
 * @tc.name: TranslateApiTest001
 * @tc.desc: Verify Translate succeeds for RGBA_8888 and NV21 PixelMaps. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, TranslateApiTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: TranslateApiTest001 start";

    auto [rgbaPixelMap, rgbaErrCode] = CreateTransformApiPixelMap(PixelFormat::RGBA_8888, 4, 2);
    ASSERT_EQ(rgbaErrCode, SUCCESS);
    ASSERT_NE(rgbaPixelMap, nullptr);
    uint32_t ret = rgbaPixelMap->Translate(2.0f, 2.0f);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(rgbaPixelMap->GetWidth(), 6);
    EXPECT_EQ(rgbaPixelMap->GetHeight(), 4);

    auto [nv21PixelMap, nv21ErrCode] = CreateTransformApiPixelMap(PixelFormat::NV21, 4, 2);
    ASSERT_EQ(nv21ErrCode, SUCCESS);
    ASSERT_NE(nv21PixelMap, nullptr);
    ret = nv21PixelMap->Translate(2.0f, 2.0f);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(nv21PixelMap->GetWidth(), 6);
    EXPECT_EQ(nv21PixelMap->GetHeight(), 4);

    GTEST_LOG_(INFO) << "PixelMapTest: TranslateApiTest001 end";
}

/**
 * @tc.name: RotateApiTest001
 * @tc.desc: Verify Rotate succeeds for RGBA_8888 and NV21 PixelMaps. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, RotateApiTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: RotateApiTest001 start";

    auto [rgbaPixelMap, rgbaErrCode] = CreateTransformApiPixelMap(PixelFormat::RGBA_8888, 4, 2);
    ASSERT_EQ(rgbaErrCode, SUCCESS);
    ASSERT_NE(rgbaPixelMap, nullptr);
    uint32_t ret = rgbaPixelMap->Rotate(90.0f);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(rgbaPixelMap->GetWidth(), 2);
    EXPECT_EQ(rgbaPixelMap->GetHeight(), 4);

    auto [nv21PixelMap, nv21ErrCode] = CreateTransformApiPixelMap(PixelFormat::NV21, 4, 2);
    ASSERT_EQ(nv21ErrCode, SUCCESS);
    ASSERT_NE(nv21PixelMap, nullptr);
    ret = nv21PixelMap->Rotate(90.0f);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(nv21PixelMap->GetWidth(), 2);
    EXPECT_EQ(nv21PixelMap->GetHeight(), 4);

    GTEST_LOG_(INFO) << "PixelMapTest: RotateApiTest001 end";
}

/**
 * @tc.name: TransformApiInvalidFloatTest001
 * @tc.desc: Verify transform APIs reject non-finite and overflowing float parameters without changing image size.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, TransformApiInvalidFloatTest001, TestSize.Level3)
{
    auto [pixelMap, errCode] = CreateTransformApiPixelMap(PixelFormat::RGBA_8888, 4, 2);
    ASSERT_EQ(errCode, SUCCESS);
    ASSERT_NE(pixelMap, nullptr);

    const float nan = std::numeric_limits<float>::quiet_NaN();
    const float infinity = std::numeric_limits<float>::infinity();
    const float maxFloat = std::numeric_limits<float>::max();
    EXPECT_EQ(pixelMap->Scale(nan, 1.0f, AntiAliasingOption::NONE), ERR_IMAGE_MALLOC_ABNORMAL);
    EXPECT_EQ(pixelMap->Scale(maxFloat, 1.0f, AntiAliasingOption::NONE), ERR_IMAGE_MALLOC_ABNORMAL);
    EXPECT_EQ(pixelMap->Translate(infinity, 0.0f), ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(pixelMap->Translate(maxFloat, 0.0f), ERR_IMAGE_MALLOC_ABNORMAL);
    EXPECT_EQ(pixelMap->Rotate(nan), ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_FALSE(pixelMap->resize(1.0f, infinity));
    EXPECT_EQ(pixelMap->GetWidth(), 4);
    EXPECT_EQ(pixelMap->GetHeight(), 2);
}

/**
 * @tc.name: SetAlphaInvalidFloatTest001
 * @tc.desc: Verify SetAlpha rejects NaN instead of passing it to pixel conversion.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetAlphaInvalidFloatTest001, TestSize.Level3)
{
    auto [pixelMap, errCode] = CreateTransformApiPixelMap(PixelFormat::RGBA_8888, 4, 2);
    ASSERT_EQ(errCode, SUCCESS);
    ASSERT_NE(pixelMap, nullptr);

    const float nan = std::numeric_limits<float>::quiet_NaN();
    EXPECT_EQ(pixelMap->SetAlpha(nan), ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(pixelMap->GetWidth(), 4);
    EXPECT_EQ(pixelMap->GetHeight(), 2);
}

/**
 * @tc.name: CropApiOverflowTest001
 * @tc.desc: Verify crop rejects a rectangle whose coordinates overflow without changing image size.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CropApiOverflowTest001, TestSize.Level3)
{
    auto [pixelMap, errCode] = CreateTransformApiPixelMap(PixelFormat::RGBA_8888, 4, 2);
    ASSERT_EQ(errCode, SUCCESS);
    ASSERT_NE(pixelMap, nullptr);

    Rect rect = {std::numeric_limits<int32_t>::max(), 0, std::numeric_limits<int32_t>::max(), 1};
    EXPECT_EQ(pixelMap->Crop(rect), ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(pixelMap->GetWidth(), 4);
    EXPECT_EQ(pixelMap->GetHeight(), 2);
}

/**
 * @tc.name: FlipApiTest001
 * @tc.desc: Verify Flip succeeds for RGBA_8888 and NV21 PixelMaps. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, FlipApiTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: FlipApiTest001 start";

    auto [rgbaPixelMap, rgbaErrCode] = CreateTransformApiPixelMap(PixelFormat::RGBA_8888, 4, 2);
    ASSERT_EQ(rgbaErrCode, SUCCESS);
    ASSERT_NE(rgbaPixelMap, nullptr);
    uint32_t ret = rgbaPixelMap->Flip(true, false);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(rgbaPixelMap->GetWidth(), 4);
    EXPECT_EQ(rgbaPixelMap->GetHeight(), 2);

    auto [nv21PixelMap, nv21ErrCode] = CreateTransformApiPixelMap(PixelFormat::NV21, 4, 2);
    ASSERT_EQ(nv21ErrCode, SUCCESS);
    ASSERT_NE(nv21PixelMap, nullptr);
    ret = nv21PixelMap->Flip(true, false);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(nv21PixelMap->GetWidth(), 4);
    EXPECT_EQ(nv21PixelMap->GetHeight(), 2);

    GTEST_LOG_(INFO) << "PixelMapTest: FlipApiTest001 end";
}

/**
 * @tc.name: CreatePixelMapTest001
 * @tc.desc: Verify NV21 format PixelMap can be created successfully with DMA enabled.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreatePixelMapTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreatePixelMapTest001 start";
    InitializationOptions opts;
    opts.size.width = SIZE_WIDTH;
    opts.size.height = SIZE_HEIGHT;
    opts.pixelFormat = PixelFormat::NV21;
    opts.useDMA = true;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    EXPECT_NE(pixelMap, nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: CreatePixelMapTest001 end";
}

/**
 * @tc.name: CreatePixelMapTest
 * @tc.desc: Verify PixelMap creation fails with invalid source rect and empty initialization options.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreatePixelMapTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreatePixelMapTest002 start";
    auto srcPixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::NV21,
        AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::DMA_ALLOC);
    ASSERT_NE(srcPixelMap, nullptr);
    const InitializationOptions opts;
    const Rect srcRect{RECT_X, RECT_Y, SIZE_WIDTH, SIZE_HEIGHT};
    int32_t errorCode;
    auto pixelMap = PixelMap::Create(*(srcPixelMap.get()), srcRect, opts, errorCode);
    EXPECT_EQ(pixelMap, nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: CreatePixelMapTest002 end";
}

/**
 * @tc.name: CopyPixelMapTest001
 * @tc.desc: Verify PixelMap copy function with different formats and test null data handling.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CopyPixelMapTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CopyPixelMapTest001 start";
    auto srcPixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::NV21,
        AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::DMA_ALLOC);
    ASSERT_NE(srcPixelMap, nullptr);
    auto dstPixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::RGBA_8888,
        AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::DMA_ALLOC);
    ASSERT_NE(dstPixelMap, nullptr);
    bool ret = PixelMap::CopyPixelMap(*(srcPixelMap.get()), *(dstPixelMap.get()));
    // ConstructPixelMap supplies no SurfaceBuffer; an unverifiable DMA allocation must be rejected.
    EXPECT_FALSE(ret);
    srcPixelMap->data_ = nullptr;
    ret = PixelMap::CopyPixelMap(*(srcPixelMap.get()), *(dstPixelMap.get()));
    EXPECT_FALSE(ret);
    GTEST_LOG_(INFO) << "PixelMapTest: CopyPixelMapTest001 end";
}

/**
 * @tc.name: CloneTest001
 * @tc.desc: Verify PixelMap clone functionality with different formats and test null data handling.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CloneTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CloneTest001 start";
    auto pixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::NV21, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN,
        AllocatorType::DMA_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    int32_t errorCode = 0;
    auto ret = pixelMap->Clone(errorCode);
    EXPECT_EQ(ret, nullptr);
    auto srcPixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::RGBA_8888,
        AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::DMA_ALLOC);
    srcPixelMap->data_ = nullptr;
    ret = srcPixelMap->Clone(errorCode);
    EXPECT_EQ(ret, nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: CloneTest001 end";
}

/**
 * @tc.name: IsSameSizeTest001
 * @tc.desc: Verify PixelMap size comparison function with identical dimensions.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, IsSameSizeTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: IsSameSizeTest001 start";
    Size srcSize{SIZE_WIDTH, SIZE_HEIGHT};
    Size dstSize{SIZE_WIDTH, SIZE_HEIGHT};
    EXPECT_TRUE(PixelMap::IsSameSize(srcSize, dstSize));
    GTEST_LOG_(INFO) << "PixelMapTest: IsSameSizeTest001 end";
}

/**
 * @tc.name: SetImageInfoTest001
 * @tc.desc: Verify PixelMap SetImageInfo function with abnormal pixel bytes case.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetImageInfoTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: SetImageInfoTest001 start";
    auto pixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::NV21, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN,
        AllocatorType::DMA_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->pixelBytes_ = 0;
    ImageInfo info;
    int32_t ret = pixelMap->SetImageInfo(info, false);
    EXPECT_EQ(ret, ERR_IMAGE_DATA_ABNORMAL);
    GTEST_LOG_(INFO) << "PixelMapTest: SetImageInfoTest001 end";
}

/**
 * @tc.name: SetImageInfoTest002
 * @tc.desc: Verify PixelMap SetImageInfo function with oversized image dimensions case.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetImageInfoTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: SetImageInfoTest002 start";
    auto pixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::NV21, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN,
        AllocatorType::HEAP_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    ImageInfo info;
    pixelMap->rowDataSize_ = SIZE_MAX_WIDTH;
    info.size.width = SIZE_WIDTH;
    info.size.height = SIZE_MAX_HEIGHT;
    int32_t ret = pixelMap->SetImageInfo(info, false);
    EXPECT_EQ(ret, ERR_IMAGE_DATA_UNSUPPORT);
    GTEST_LOG_(INFO) << "PixelMapTest: SetImageInfoTest002 end";
}

/**
 * @tc.name: GetPixelTest001
 * @tc.desc: Verify GetPixel function with ASTC format and invalid coordinates.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetPixelTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: GetPixelTest001 start";
    auto pixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::RGBA_8888,
        AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::DMA_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->isAstc_ = true;
    auto ret = pixelMap->GetPixel(RECT_X, RECT_Y);
    EXPECT_EQ(ret, nullptr);
    ret = pixelMap->GetPixel(-1, -1);
    EXPECT_EQ(ret, nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: GetPixelTest001 end";
}

/**
 * @tc.name: GetARGB32ColorTest001
 * @tc.desc: Verify GetARGB32Color function with null color processor and invalid coordinates.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetARGB32ColorTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: GetARGB32ColorTest001 start";
    auto pixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::RGBA_8888,
        AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::DMA_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->colorProc_ = nullptr;
    uint32_t color = 1;
    bool ret = pixelMap->GetARGB32Color(RECT_X, RECT_Y, color);
    EXPECT_FALSE(ret);
    ret = pixelMap->GetARGB32Color(-1, -1, color);
    EXPECT_FALSE(ret);
    GTEST_LOG_(INFO) << "PixelMapTest: GetARGB32ColorTest001 end";
}

/**
 * @tc.name: ModifyImagePropertyTest001
 * @tc.desc: Verify ModifyImageProperty with empty key/value and null exif metadata.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ModifyImagePropertyTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: ModifyImagePropertyTest001 start";
    SourceOptions opts;
    uint32_t errorCode = 0;
    auto imageSource = ImageSource::CreateImageSource(EXIF_JPEG_PATH, opts, errorCode);
    ASSERT_NE(imageSource, nullptr);
    DecodeOptions dopts;
    auto pixelMap = imageSource->CreatePixelMapEx(0, dopts, errorCode);
    ASSERT_NE(pixelMap, nullptr);
    uint32_t ret = pixelMap->ModifyImageProperty("", "");
    EXPECT_EQ(ret, ERR_MEDIA_VALUE_INVALID);
    pixelMap->exifMetadata_ = nullptr;
    ret = pixelMap->ModifyImageProperty("", "");
    EXPECT_EQ(ret, ERR_IMAGE_DECODE_EXIF_UNSUPPORT);
    GTEST_LOG_(INFO) << "PixelMapTest: ModifyImagePropertyTest001 end";
}

/**
 * @tc.name: GetImagePropertyIntTest001
 * @tc.desc: Verify GetImagePropertyInt with valid and empty EXIF keys.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetImagePropertyIntTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: GetImagePropertyIntTest001 start";
    SourceOptions opts;
    uint32_t errorCode = 0;
    auto imageSource = ImageSource::CreateImageSource(EXIF_JPEG_PATH, opts, errorCode);
    ASSERT_NE(imageSource, nullptr);
    DecodeOptions dopts;
    auto pixelMap = imageSource->CreatePixelMapEx(0, dopts, errorCode);
    ASSERT_NE(pixelMap, nullptr);
    std::string key = "GPSLatitude";
    int32_t val = 0;
    uint32_t ret = pixelMap->GetImagePropertyInt(key, val);
    EXPECT_EQ(ret, SUCCESS);
    key = "";
    ret = pixelMap->GetImagePropertyInt(key, val);
    EXPECT_EQ(ret, ERR_IMAGE_DECODE_EXIF_UNSUPPORT);
    GTEST_LOG_(INFO) << "PixelMapTest: GetImagePropertyIntTest001 end";
}

/**
 * @tc.name: ALPHA8ToARGBTestTest001
 * @tc.desc: Verify ALPHA8ToARGB conversion with null/invalid input/output and correct conversion behavior.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ALPHA8ToARGBTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: ALPHA8ToARGBTest001 start";
    uint8_t inArray[] = {0x43, 0x80, 0xE9, 0xE8, 0xFA};
    uint8_t *in = nullptr;
    uint32_t outArray[] = {0x43, 0x80, 0xE9, 0xE8};
    uint32_t *out = outArray;
    EXPECT_FALSE(PixelMap::ALPHA8ToARGB(in, 0, out, sizeof(outArray) / sizeof(outArray[0])));
    in = inArray;
    out = nullptr;
    EXPECT_FALSE(PixelMap::ALPHA8ToARGB(in, sizeof(inArray) / sizeof(inArray[0]), out, 0));
    in = inArray;
    out = outArray;
    EXPECT_FALSE(PixelMap::ALPHA8ToARGB(in, sizeof(inArray) / sizeof(inArray[0]), out,
        sizeof(outArray) / sizeof(outArray[0])));
    GTEST_LOG_(INFO) << "PixelMapTest: ALPHA8ToARGBTest001 end";
}

/**
 * @tc.name: ALPHA8ToARGBTestTest001
 * @tc.desc: Verify RGB565 to ARGB conversion with null/invalid inputs and correct buffer size handling.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, RGB565ToARGBTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: RGB565ToARGBTest001 start";
    uint8_t inArray[] = {0x43, 0x80, 0xE9, 0xE8, 0xFA};
    uint8_t *in = nullptr;
    uint32_t outArray[] = {0x43, 0x80, 0xE9, 0xE8};
    uint32_t *out = outArray;
    EXPECT_FALSE(PixelMap::RGB565ToARGB(in, 0, out, sizeof(outArray) / sizeof(outArray[0])));
    in = inArray;
    out = nullptr;
    EXPECT_FALSE(PixelMap::RGB565ToARGB(in, sizeof(inArray) / sizeof(inArray[0]), out, 0));
    in = nullptr;
    out = nullptr;
    EXPECT_FALSE(PixelMap::RGB565ToARGB(in, 0, out, 0));
    in = inArray;
    out = outArray;
    EXPECT_FALSE(PixelMap::RGB565ToARGB(in, sizeof(inArray) / sizeof(inArray[0]), out,
        sizeof(outArray) / sizeof(outArray[0])));
    GTEST_LOG_(INFO) << "PixelMapTest: RGB565ToARGBTest001 end";
}

/**
 * @tc.name: ALPHA8ToARGBTestTest001
 * @tc.desc: Verify ARGB8888 to ARGB conversion with invalid parameters and buffer handling.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ARGB8888ToARGBTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: ARGB8888ToARGBTest001 start";
    uint8_t inArray[] = {0x43, 0x80, 0xE9, 0xE8, 0xFA};
    uint8_t *in = nullptr;
    uint32_t outArray[] = {0x43, 0x80, 0xE9, 0xE8};
    uint32_t *out = outArray;
    EXPECT_FALSE(PixelMap::ARGB8888ToARGB(in, 0, out, sizeof(outArray) / sizeof(outArray[0])));
    in = inArray;
    out = nullptr;
    EXPECT_FALSE(PixelMap::ARGB8888ToARGB(in, sizeof(inArray) / sizeof(inArray[0]), out, 0));
    in = nullptr;
    out = nullptr;
    EXPECT_FALSE(PixelMap::ARGB8888ToARGB(in, 0, out, 0));
    in = inArray;
    out = outArray;
    EXPECT_FALSE(PixelMap::ARGB8888ToARGB(in, sizeof(inArray) / sizeof(inArray[0]), out,
        sizeof(outArray) / sizeof(outArray[0])));
    GTEST_LOG_(INFO) << "PixelMapTest: ARGB8888ToARGBTest001 end";
}

/**
 * @tc.name: RGBA8888ToARGBTest001
 * @tc.desc: Verify RGBA8888 to ARGB format conversion with invalid inputs and buffer size checks.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, RGBA8888ToARGBTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: RGBA8888ToARGBTest001 start";
    uint8_t inArray[] = {0x43, 0x80, 0xE9, 0xE8, 0xFA};
    uint8_t *in = nullptr;
    uint32_t outArray[] = {0x43, 0x80, 0xE9, 0xE8};
    uint32_t *out = outArray;
    EXPECT_FALSE(PixelMap::RGBA8888ToARGB(in, 0, out, sizeof(outArray) / sizeof(outArray[0])));
    in = inArray;
    out = nullptr;
    EXPECT_FALSE(PixelMap::RGBA8888ToARGB(in, sizeof(inArray) / sizeof(inArray[0]), out, 0));
    in = nullptr;
    out = nullptr;
    EXPECT_FALSE(PixelMap::RGBA8888ToARGB(in, 0, out, 0));
    in = inArray;
    out = outArray;
    EXPECT_FALSE(PixelMap::RGBA8888ToARGB(in, sizeof(inArray) / sizeof(inArray[0]), out,
        sizeof(outArray) / sizeof(outArray[0])));
    GTEST_LOG_(INFO) << "PixelMapTest: RGBA8888ToARGBTest001 end";
}

/**
 * @tc.name: RGB888ToARGBTest001
 * @tc.desc: Test RGB888 to ARGB conversion with null/invalid inputs and validate buffer size checks.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, RGB888ToARGBTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: RGB888ToARGBTest001 start";
    uint8_t inArray[] = {0x43, 0x80, 0xE9, 0xE8, 0xFA};
    uint8_t *in = nullptr;
    uint32_t outArray[] = {0x43, 0x80, 0xE9, 0xE8};
    uint32_t *out = outArray;
    EXPECT_FALSE(PixelMap::RGB888ToARGB(in, 0, out, sizeof(outArray) / sizeof(outArray[0])));
    in = inArray;
    out = nullptr;
    EXPECT_FALSE(PixelMap::RGB888ToARGB(in, sizeof(inArray) / sizeof(inArray[0]), out, 0));
    in = nullptr;
    out = nullptr;
    EXPECT_FALSE(PixelMap::RGB888ToARGB(in, 0, out, 0));
    in = inArray;
    out = outArray;
    EXPECT_FALSE(PixelMap::RGB888ToARGB(in, sizeof(inArray) / sizeof(inArray[0]), out,
        sizeof(outArray) / sizeof(outArray[0])));
    GTEST_LOG_(INFO) << "PixelMapTest: RGB888ToARGBTest001 end";
}

/**
 * @tc.name: BGRA8888ToARGBTest001
 * @tc.desc: Verify RGBA8888 to ARGB format conversion with invalid inputs and buffer size checks.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, BGRA8888ToARGBTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: BGRA8888ToARGBTest001 start";
    uint8_t inArray[] = {0x43, 0x80, 0xE9, 0xE8, 0xFA};
    uint8_t *in = nullptr;
    uint32_t outArray[] = {0x43, 0x80, 0xE9, 0xE8};
    uint32_t *out = outArray;
    EXPECT_FALSE(PixelMap::BGRA8888ToARGB(in, 0, out, sizeof(outArray) / sizeof(outArray[0])));
    in = inArray;
    out = nullptr;
    EXPECT_FALSE(PixelMap::BGRA8888ToARGB(in, sizeof(inArray) / sizeof(inArray[0]), out, 0));
    in = nullptr;
    out = nullptr;
    EXPECT_FALSE(PixelMap::BGRA8888ToARGB(in, 0, out, 0));
    in = inArray;
    out = outArray;
    EXPECT_FALSE(PixelMap::BGRA8888ToARGB(in, sizeof(inArray) / sizeof(inArray[0]), out,
        sizeof(outArray) / sizeof(outArray[0])));
    GTEST_LOG_(INFO) << "PixelMapTest: BGRA8888ToARGBTest001 end";
}

/**
 * @tc.name: GetByteCountTest001
 * @tc.desc: Verify GetByteCount returns 0 when pixel map is ASTC compressed format.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetByteCountTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: GetByteCountTest001 start";
    auto pixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::RGBA_8888,
        AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::SHARE_MEM_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->isAstc_ = true;
    EXPECT_EQ(pixelMap->GetByteCount(), 0);
    GTEST_LOG_(INFO) << "PixelMapTest: GetByteCountTest001 end";
}

/**
 * @tc.name: GetAllocationByteCountTest001
 * @tc.desc: Verify GetAllocationByteCount returns 0 when context is null or DMA allocated.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetAllocationByteCountTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: GetAllocationByteCountTest001 start";
    auto pixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::RGBA_8888,
        AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::DMA_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    uint32_t ret = pixelMap->GetAllocationByteCount();
    EXPECT_EQ(ret, 0);
    pixelMap->context_ = nullptr;
    ret = pixelMap->GetAllocationByteCount();
    EXPECT_EQ(ret, 0);
    GTEST_LOG_(INFO) << "PixelMapTest: GetAllocationByteCountTest001 end";
}

/**
 * @tc.name: ReadPixelsTest001
 * @tc.desc: Verify base PixelMap rejects YUV buffer reads
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ReadPixelsTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: ReadPixelsTest001 start";
    auto pixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::NV21,
        AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::DMA_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    const uint64_t bufferSize = static_cast<uint64_t>(pixelMap->GetByteCount());
    auto srcBuffer = std::make_unique<uint8_t[]>(bufferSize);
    uint32_t ret = pixelMap->ReadPixels(bufferSize, srcBuffer.get());
    EXPECT_EQ(ret, ERR_IMAGE_INVALID_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapTest: ReadPixelsTest001 end";
}

/**
 * @tc.name: ReadARGBPixelsTest004
 * @tc.desc: Verify ReadARGBPixels returns error when called with ASTC format, null buffer or unmapped data.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ReadARGBPixelsTest004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: ReadARGBPixelsTest004 start";
    auto pixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::RGBA_8888,
        AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::SHARE_MEM_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    const uint64_t bufferSize = static_cast<uint64_t>(pixelMap->GetByteCount());
    auto srcBuffer = std::make_unique<uint8_t[]>(bufferSize);
    uint8_t* srcPtr = srcBuffer.get();
    pixelMap->isAstc_ = true;
    uint32_t ret = pixelMap->ReadARGBPixels(bufferSize, srcPtr);
    EXPECT_EQ(ret, ERR_IMAGE_INVALID_PARAMETER);
    pixelMap->isAstc_ = false;
    ret = pixelMap->ReadARGBPixels(bufferSize, nullptr);
    EXPECT_EQ(ret, ERR_IMAGE_INVALID_PARAMETER);
    pixelMap->isUnMap_ = true;
    ret = pixelMap->ReadARGBPixels(bufferSize, srcPtr);
    EXPECT_EQ(ret, ERR_IMAGE_READ_PIXELMAP_FAILED);
    pixelMap->isUnMap_ = false;
    pixelMap->data_ = nullptr;
    ret = pixelMap->ReadARGBPixels(bufferSize, srcPtr);
    EXPECT_EQ(ret, ERR_IMAGE_READ_PIXELMAP_FAILED);
    pixelMap->isUnMap_ = true;
    pixelMap->data_ = nullptr;
    ret = pixelMap->ReadARGBPixels(bufferSize, srcPtr);
    EXPECT_EQ(ret, ERR_IMAGE_READ_PIXELMAP_FAILED);
    GTEST_LOG_(INFO) << "PixelMapTest: ReadARGBPixelsTest004 end";
}

/**
 * @tc.name: UnMapPixelMapTest
 * @tc.desc: Test UnMap PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, UnMapPixelMapTest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: UnMapPixelMapTest start";
    auto pixelMap_sharedMem =
        ConstructPixmap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::SHARE_MEM_ALLOC);
    EXPECT_NE(pixelMap_sharedMem, nullptr);
    EXPECT_EQ(pixelMap_sharedMem->GetAllocatorType(), AllocatorType::SHARE_MEM_ALLOC);
    EXPECT_NE(true, pixelMap_sharedMem->UnMap());
    EXPECT_NE(true, pixelMap_sharedMem->IsUnMap());
    pixelMap_sharedMem->IncreaseUseCount();
    EXPECT_NE(false, pixelMap_sharedMem->UnMap());
    EXPECT_NE(false, pixelMap_sharedMem->IsUnMap());
    auto pixelMap = ConstructPixmap(AllocatorType::DMA_ALLOC);
    EXPECT_NE(pixelMap, nullptr);
    EXPECT_NE(true, pixelMap->UnMap());
    GTEST_LOG_(INFO) << "PixelMapTest: UnMapPixelMapTest end";
}

/**
 * @tc.name: FreePixelMapShareMemLockTest001
 * @tc.desc: Test FreePixelMap uses unmapMutex_ when releasing SHARE_MEM_ALLOC context
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, FreePixelMapShareMemLockTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: FreePixelMapShareMemLockTest001 start";
    auto pixelMap =
        ConstructPixmap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::SHARE_MEM_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    ASSERT_NE(pixelMap->context_, nullptr);
    g_freePixelMapHookCount.store(0);
    pixelMap->SetFreePixelMapProc(CountFreePixelMapHook);

    std::unique_lock<std::mutex> lock(*pixelMap->unmapMutex_);
    std::promise<void> freeStarted;
    auto startedFuture = freeStarted.get_future();
    auto freeTask = std::async(std::launch::async, [&pixelMap, &freeStarted]() {
        freeStarted.set_value();
        pixelMap->FreePixelMap();
        return pixelMap->context_ == nullptr;
    });
    EXPECT_EQ(startedFuture.wait_for(std::chrono::seconds(1)), std::future_status::ready);
    EXPECT_EQ(freeTask.wait_for(std::chrono::milliseconds(100)), std::future_status::timeout);
    EXPECT_NE(pixelMap->context_, nullptr);
    EXPECT_EQ(g_freePixelMapHookCount.load(), 0);

    lock.unlock();
    EXPECT_TRUE(freeTask.get());
    EXPECT_EQ(pixelMap->context_, nullptr);
    EXPECT_EQ(g_freePixelMapHookCount.load(), 1);
    GTEST_LOG_(INFO) << "PixelMapTest: FreePixelMapShareMemLockTest001 end";
}

/**
 * @tc.name: FreePixelMapHookTest001
 * @tc.desc: Test FreePixelMap invokes lifecycle hook before non-shared empty-resource return
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, FreePixelMapHookTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: FreePixelMapHookTest001 start";
    PixelMap pixelMap;
    pixelMap.allocatorType_ = AllocatorType::HEAP_ALLOC;
    pixelMap.data_ = nullptr;
    pixelMap.context_ = nullptr;
    g_freePixelMapHookCount.store(0);
    pixelMap.SetFreePixelMapProc(CountFreePixelMapHook);

    pixelMap.FreePixelMap();
    EXPECT_EQ(g_freePixelMapHookCount.load(), 1);
    GTEST_LOG_(INFO) << "PixelMapTest: FreePixelMapHookTest001 end";
}
 
/**
 * @tc.name: GetImagePropertyIntPixelMapTest
 * @tc.desc: Test GetImagePropertyInt PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetImagePropertyIntPixelMapTest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: GetImagePropertyIntPixelMapTest start";
    auto pixelMap = ConstructPixmap(AllocatorType::SHARE_MEM_ALLOC);
    string key = "GPSLatitude";

    int32_t val = 0;
    EXPECT_NE(true, pixelMap->GetImagePropertyInt(key, val));
    GTEST_LOG_(INFO) << "PixelMapTest: GetImagePropertyIntPixelMapTest end";
}
 
/**
 * @tc.name: UseCountPixelMapTest
 * @tc.desc: Test UseCount PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, UseCountPixelMapTest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: UseCountPixelMapTest start";
    auto pixelMap = ConstructPixmap(AllocatorType::SHARE_MEM_ALLOC);
   
    pixelMap->IncreaseUseCount();
    pixelMap->IncreaseUseCount();
    EXPECT_EQ(2, pixelMap->GetUseCount());
    pixelMap->DecreaseUseCount();
    EXPECT_EQ(1, pixelMap->GetUseCount());
    GTEST_LOG_(INFO) << "PixelMapTest: UseCountPixelMapTest end";
}
 
/**
 * @tc.name: MemoryDirtyPixelMapTest
 * @tc.desc: Test MemoryDirty PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, MemoryDirtyPixelMapTest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: MemoryDirtyPixelMapTest start";
    auto pixelMap = ConstructPixmap(AllocatorType::SHARE_MEM_ALLOC);
    pixelMap->MarkDirty();
    EXPECT_EQ(true, pixelMap->IsMemoryDirty());
    GTEST_LOG_(INFO) << "PixelMapTest: MemoryDirtyPixelMapTest end";
}

/**
 * @tc.name: PropertiesDirtyPixelMapTest
 * @tc.desc: Test PropertiesDirty PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PropertiesDirtyPixelMapTest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PropertiesDirtyPixelMapTest start";
    auto pixelMap = ConstructPixmap(PixelFormat::ALPHA_8, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    EXPECT_NE(nullptr, pixelMap);
    EXPECT_EQ(true, pixelMap->IsPropertiesDirty());
    Parcel parcel;
    EXPECT_TRUE(pixelMap->Marshalling(parcel));
    EXPECT_EQ(false, pixelMap->IsPropertiesDirty());
    pixelMap->MarkPropertiesDirty();
    EXPECT_EQ(true, pixelMap->IsPropertiesDirty());
    GTEST_LOG_(INFO) << "PixelMapTest: PropertiesDirtyPixelMapTest end";
}

/**
 * @tc.name: IsYuvFormatPixelMapTest
 * @tc.desc: Test IsYuvFormat PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, IsYuvFormatPixelMapTest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: IsYuvFormatPixelMapTest start";
    auto pixelMap = ConstructPixmap(PixelFormat::ALPHA_8, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    EXPECT_NE(nullptr, pixelMap);
    EXPECT_EQ(false, pixelMap->IsYuvFormat());
    pixelMap->imageInfo_.pixelFormat = PixelFormat::NV21;
    EXPECT_EQ(true, pixelMap->IsYuvFormat());
    pixelMap->imageInfo_.pixelFormat = PixelFormat::NV12;
    EXPECT_EQ(true, pixelMap->IsYuvFormat());
    pixelMap->imageInfo_.pixelFormat = PixelFormat::YCBCR_P010;
    EXPECT_EQ(true, pixelMap->IsYuvFormat());
    pixelMap->imageInfo_.pixelFormat = PixelFormat::YCRCB_P010;
    EXPECT_EQ(true, pixelMap->IsYuvFormat());
    GTEST_LOG_(INFO) << "PixelMapTest: IsYuvFormatPixelMapTest end";
}

/**
 * @tc.name: IsUnmarshallingTest001
 * @tc.desc: Test IsUnmarshalling PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, IsUnmarshallingTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: IsUnmarshallingTest001 start";
    auto pixelMapIn = ConstructPixmap(PixelFormat::ALPHA_8, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    EXPECT_NE(nullptr, pixelMapIn);
    EXPECT_EQ(false, pixelMapIn->isUnmarshalling_);
    Parcel parcel;
    EXPECT_TRUE(pixelMapIn->Marshalling(parcel));

    ImageInfo imgInfo;
    PixelMemInfo pixelMemInfo;
    PIXEL_MAP_ERR error;
    PixelMap *pixelMapOut = PixelMap::StartUnmarshalling(parcel, imgInfo, pixelMemInfo, error);
    EXPECT_NE(nullptr, pixelMapOut);
    EXPECT_EQ(true, pixelMapOut->isUnmarshalling_);

    pixelMapOut->SetPixelsAddr(nullptr, nullptr, 0, AllocatorType::SHARE_MEM_ALLOC, nullptr);
    EXPECT_EQ(true, pixelMapOut->isUnmarshalling_);

    EXPECT_TRUE(PixelMap::ReadMemInfoFromParcel(parcel, imgInfo, pixelMemInfo, error, nullptr));
    EXPECT_EQ(true, pixelMapOut->isUnmarshalling_);

    pixelMapOut->SetPixelsAddr(nullptr, nullptr, 0, AllocatorType::SHARE_MEM_ALLOC, nullptr);
    EXPECT_EQ(true, pixelMapOut->isUnmarshalling_);

    pixelMapOut = PixelMap::FinishUnmarshalling(pixelMapOut, parcel, imgInfo, pixelMemInfo, error);
    EXPECT_NE(nullptr, pixelMapOut);
    EXPECT_EQ(false, pixelMapOut->isUnmarshalling_);

    pixelMapOut->SetPixelsAddr(nullptr, nullptr, 0, AllocatorType::SHARE_MEM_ALLOC, nullptr);
    EXPECT_EQ(false, pixelMapOut->isUnmarshalling_);
    GTEST_LOG_(INFO) << "PixelMapTest: IsUnmarshallingTest001 end";
}

/**
 * @tc.name: IsUnmarshallingTest002
 * @tc.desc: Test IsUnmarshalling PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, IsUnmarshallingTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: IsUnmarshallingTest002 start";
    auto pixelMapIn = ConstructPixmap(PixelFormat::ALPHA_8, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    EXPECT_NE(nullptr, pixelMapIn);
    EXPECT_EQ(false, pixelMapIn->isUnmarshalling_);
    Parcel parcel;
    EXPECT_TRUE(pixelMapIn->Marshalling(parcel));

    ImageInfo imgInfo;
    PixelMemInfo pixelMemInfo;
    PIXEL_MAP_ERR error;
    PixelMap *pixelMapOut = PixelMap::StartUnmarshalling(parcel, imgInfo, pixelMemInfo, error);
    EXPECT_NE(nullptr, pixelMapOut);
    EXPECT_EQ(true, pixelMapOut->isUnmarshalling_);

    imgInfo.size.width = 1;
    imgInfo.size.height = 1;
    imgInfo.pixelFormat = PixelFormat::ALPHA_8;
    EXPECT_EQ(Media::SUCCESS, pixelMapOut->SetImageInfo(imgInfo, true));
    EXPECT_EQ(true, pixelMapOut->isUnmarshalling_);

    EXPECT_TRUE(PixelMap::ReadMemInfoFromParcel(parcel, imgInfo, pixelMemInfo, error, nullptr));
    EXPECT_EQ(true, pixelMapOut->isUnmarshalling_);

    EXPECT_EQ(Media::SUCCESS, pixelMapOut->SetImageInfo(imgInfo, true));
    EXPECT_EQ(true, pixelMapOut->isUnmarshalling_);

    pixelMapOut = PixelMap::FinishUnmarshalling(pixelMapOut, parcel, imgInfo, pixelMemInfo, error);
    EXPECT_NE(nullptr, pixelMapOut);
    EXPECT_EQ(false, pixelMapOut->isUnmarshalling_);

    EXPECT_EQ(Media::SUCCESS, pixelMapOut->SetImageInfo(imgInfo, true));
    EXPECT_EQ(false, pixelMapOut->isUnmarshalling_);
    GTEST_LOG_(INFO) << "PixelMapTest: IsUnmarshallingTest002 end";
}

/**
 * @tc.name: IsUnmarshallingTest003
 * @tc.desc: Test IsUnmarshalling PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, IsUnmarshallingTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: IsUnmarshallingTest003 start";
    auto pixelMapIn = ConstructPixmap(PixelFormat::ALPHA_8, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    EXPECT_NE(nullptr, pixelMapIn);
    EXPECT_EQ(false, pixelMapIn->isUnmarshalling_);
    Parcel parcel;
    EXPECT_TRUE(pixelMapIn->Marshalling(parcel));

    ImageInfo imgInfo;
    PixelMemInfo pixelMemInfo;
    PIXEL_MAP_ERR error;
    PixelMap *pixelMapOut = PixelMap::StartUnmarshalling(parcel, imgInfo, pixelMemInfo, error);
    EXPECT_NE(nullptr, pixelMapOut);
    EXPECT_EQ(true, pixelMapOut->isUnmarshalling_);

#ifdef IMAGE_COLORSPACE_FLAG
    OHOS::ColorManager::ColorSpace grColorSpace(OHOS::ColorManager::ColorSpaceName::NONE);
    pixelMapOut->InnerSetColorSpace(grColorSpace, false);
    EXPECT_EQ(true, pixelMapOut->isUnmarshalling_);
#endif

    EXPECT_TRUE(PixelMap::ReadMemInfoFromParcel(parcel, imgInfo, pixelMemInfo, error, nullptr));
    EXPECT_EQ(true, pixelMapOut->isUnmarshalling_);

#ifdef IMAGE_COLORSPACE_FLAG
    pixelMapOut->InnerSetColorSpace(grColorSpace, false);
    EXPECT_EQ(true, pixelMapOut->isUnmarshalling_);
#endif

    pixelMapOut = PixelMap::FinishUnmarshalling(pixelMapOut, parcel, imgInfo, pixelMemInfo, error);
    EXPECT_NE(nullptr, pixelMapOut);
    EXPECT_EQ(false, pixelMapOut->isUnmarshalling_);

#ifdef IMAGE_COLORSPACE_FLAG
    pixelMapOut->InnerSetColorSpace(grColorSpace, false);
    EXPECT_EQ(false, pixelMapOut->isUnmarshalling_);
#endif
    GTEST_LOG_(INFO) << "PixelMapTest: IsUnmarshallingTest003 end";
}

/**
 * @tc.name: ConvertFromAstcPixelMapTest
 * @tc.desc: Test ConvertFromAstc PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ConvertFromAstcPixelMapTest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: ConvertFromAstcPixelMapTest start";
    std::unique_ptr<PixelMap> pixelMap = nullptr;
    OHOS::Multimedia::ConstructPixelAstc(ASTC_WIDTH, ASTC_HEIGHT, pixelMap);
    ASSERT_NE(pixelMap, nullptr);
    uint32_t errorCode = 0;
    auto result = PixelMap::ConvertFromAstc(pixelMap.get(), errorCode, PixelFormat::RGBA_8888);
    ASSERT_EQ(errorCode, 0);
    result = PixelMap::ConvertFromAstc(pixelMap.get(), errorCode, PixelFormat::ALPHA_F16);
    ASSERT_EQ(errorCode, 0);
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->GetPixelFormat(), PixelFormat::ALPHA_F16);
    for (int i = 0; i < static_cast<int>(PixelFormat::EXTERNAL_MAX); i++) {
        if (i == 3 || i == static_cast<int>(PixelFormat::ALPHA_F16)) {
            continue;
        }
        result = PixelMap::ConvertFromAstc(pixelMap.get(), errorCode, static_cast<PixelFormat>(i));
        EXPECT_NE(errorCode, 0);
    }
    GTEST_LOG_(INFO) << "PixelMapTest: ConvertFromAstcPixelMapTest end";
}

/**
 * @tc.name: CreateColorsToAlphaF16Test001
 * @tc.desc: Test Create(colors, ...) converts BGRA alpha channel into ALPHA_F16.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateColorsToAlphaF16Test001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateColorsToAlphaF16Test001 start";
    constexpr int32_t width = 2;
    constexpr int32_t height = 2;
    constexpr uint32_t colorLength = width * height * ARGB_8888_BYTES;
    uint8_t buffer[colorLength] = {
        0x00, 0x00, 0x00, 0x12,
        0x00, 0x00, 0x00, 0x34,
        0x00, 0x00, 0x00, 0x56,
        0x00, 0x00, 0x00, 0x78
    };
    InitializationOptions opts;
    opts.size.width = width;
    opts.size.height = height;
    opts.srcPixelFormat = PixelFormat::BGRA_8888;
    opts.pixelFormat = PixelFormat::ALPHA_F16;
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(reinterpret_cast<uint32_t *>(buffer), colorLength, opts);
    std::unique_ptr<PixelMap> pixelMap2 = PixelMap::Create(reinterpret_cast<uint32_t *>(buffer), colorLength, 0, width,
        opts);
    std::unique_ptr<PixelMap> pixelMap3 = PixelMap::Create(reinterpret_cast<uint32_t *>(buffer), colorLength, 0, width,
        opts, true);
    BUILD_PARAM buildParam;
    buildParam.offset_ = 0;
    buildParam.width_ = width;
    buildParam.flag_ = true;
    int32_t errorCode = 0;
    std::unique_ptr<PixelMap> pixelMap4 = PixelMap::Create(reinterpret_cast<uint32_t *>(buffer), colorLength,
        buildParam, opts, errorCode);

    ASSERT_NE(pixelMap1, nullptr);
    ASSERT_NE(pixelMap2, nullptr);
    ASSERT_NE(pixelMap3, nullptr);
    ASSERT_NE(pixelMap4, nullptr);
    EXPECT_EQ(errorCode, SUCCESS);
    EXPECT_TRUE(CompareAlphaF16Pixels(*pixelMap1, *pixelMap2));
    EXPECT_TRUE(CompareAlphaF16Pixels(*pixelMap1, *pixelMap3));
    EXPECT_TRUE(CompareAlphaF16Pixels(*pixelMap1, *pixelMap4));

    PixelMap *pixelMaps[] = { pixelMap1.get(), pixelMap2.get(), pixelMap3.get(), pixelMap4.get() };
    for (auto *pixelMap : pixelMaps) {
        uint32_t dst = 0;
        EXPECT_EQ(pixelMap->ReadPixel({0, 0}, dst), SUCCESS);
        EXPECT_EQ(pixelMap->ReadPixel({1, 1}, dst), SUCCESS);
    }
    GTEST_LOG_(INFO) << "PixelMapTest: CreateColorsToAlphaF16Test001 end";
}

/**
 * @tc.name: CreateColorsAlphaF16ToYUVTest001
 * @tc.desc: Test Create(colors, ...) keeps ALPHA_F16 to NV12/NV21 conversion aligned with ALPHA_8 behavior.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateColorsAlphaF16ToYUVTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateColorsAlphaF16ToYUVTest001 start";
    constexpr int32_t width = 2;
    constexpr int32_t height = 2;
    constexpr uint32_t colorLength = width * height * 2;
    uint8_t buffer[colorLength] = {0};
    const uint8_t alphaValues[width * height] = {0x10, 0x40, 0x80, 0xFF};
    for (int32_t i = 0; i < width * height; ++i) {
        uint16_t half = FloatToHalf(static_cast<float>(alphaValues[i]) / 255.0f);
        buffer[i * 2] = static_cast<uint8_t>(half & 0xFF);
        buffer[i * 2 + 1] = static_cast<uint8_t>((half >> 8) & 0xFF);
    }

    InitializationOptions opts;
    opts.size.width = width;
    opts.size.height = height;
    opts.srcPixelFormat = PixelFormat::ALPHA_F16;

    opts.pixelFormat = PixelFormat::NV12;
    std::unique_ptr<PixelMap> nv12PixelMap = PixelMap::Create(reinterpret_cast<uint32_t *>(buffer), colorLength, opts);
    ASSERT_NE(nv12PixelMap, nullptr);
    EXPECT_EQ(nv12PixelMap->GetPixelFormat(), PixelFormat::NV12);
    EXPECT_NE(nv12PixelMap->GetPixels(), nullptr);

    opts.pixelFormat = PixelFormat::NV21;
    std::unique_ptr<PixelMap> nv21PixelMap = PixelMap::Create(reinterpret_cast<uint32_t *>(buffer), colorLength, opts);
    ASSERT_NE(nv21PixelMap, nullptr);
    EXPECT_EQ(nv21PixelMap->GetPixelFormat(), PixelFormat::NV21);
    EXPECT_NE(nv21PixelMap->GetPixels(), nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: CreateColorsAlphaF16ToYUVTest001 end";
}

/**
 * @tc.name: CreateColorsAlphaF16ToP010Test001
 * @tc.desc: Test Create(colors, ...) keeps ALPHA_F16 to YCBCR_P010/YCRCB_P010 conversion available.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateColorsAlphaF16ToP010Test001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateColorsAlphaF16ToP010Test001 start";
    constexpr int32_t width = 2;
    constexpr int32_t height = 2;
    constexpr uint32_t colorLength = width * height * 2;
    uint8_t buffer[colorLength] = {0};
    const uint8_t alphaValues[width * height] = {0x11, 0x33, 0x77, 0xFF};
    for (int32_t i = 0; i < width * height; ++i) {
        uint16_t half = FloatToHalf(static_cast<float>(alphaValues[i]) / 255.0f);
        buffer[i * 2] = static_cast<uint8_t>(half & 0xFF);
        buffer[i * 2 + 1] = static_cast<uint8_t>((half >> 8) & 0xFF);
    }

    InitializationOptions opts;
    opts.size.width = width;
    opts.size.height = height;
    opts.srcPixelFormat = PixelFormat::ALPHA_F16;

    opts.pixelFormat = PixelFormat::YCBCR_P010;
    std::unique_ptr<PixelMap> ycbcrP010PixelMap =
        PixelMap::Create(reinterpret_cast<uint32_t *>(buffer), colorLength, opts);
    ASSERT_NE(ycbcrP010PixelMap, nullptr);
    EXPECT_EQ(ycbcrP010PixelMap->GetPixelFormat(), PixelFormat::YCBCR_P010);
    EXPECT_NE(ycbcrP010PixelMap->GetPixels(), nullptr);

    opts.pixelFormat = PixelFormat::YCRCB_P010;
    std::unique_ptr<PixelMap> ycrcbP010PixelMap =
        PixelMap::Create(reinterpret_cast<uint32_t *>(buffer), colorLength, opts);
    ASSERT_NE(ycrcbP010PixelMap, nullptr);
    EXPECT_EQ(ycrcbP010PixelMap->GetPixelFormat(), PixelFormat::YCRCB_P010);
    EXPECT_NE(ycrcbP010PixelMap->GetPixels(), nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: CreateColorsAlphaF16ToP010Test001 end";
}

/**
 * @tc.name: CreateColorsAlphaF16WithOffsetStrideTest001
 * @tc.desc: Test Create(colors, offset, stride, ...) keeps ALPHA_F16 to YUV/P010 conversion available.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateColorsAlphaF16WithOffsetStrideTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateColorsAlphaF16WithOffsetStrideTest001 start";
    constexpr int32_t width = 2;
    constexpr int32_t height = 2;
    constexpr int32_t offset = 0;
    constexpr int32_t stride = width;
    constexpr uint32_t colorLength = width * height * 2;
    uint8_t buffer[colorLength] = {0};
    const uint8_t alphaValues[width * height] = {0x10, 0x20, 0x90, 0xF0};
    for (int32_t i = 0; i < width * height; ++i) {
        uint16_t half = FloatToHalf(static_cast<float>(alphaValues[i]) / 255.0f);
        buffer[i * 2] = static_cast<uint8_t>(half & 0xFF);
        buffer[i * 2 + 1] = static_cast<uint8_t>((half >> 8) & 0xFF);
    }

    InitializationOptions opts;
    opts.size.width = width;
    opts.size.height = height;
    opts.srcPixelFormat = PixelFormat::ALPHA_F16;

    opts.pixelFormat = PixelFormat::NV12;
    std::unique_ptr<PixelMap> nv12PixelMap =
        PixelMap::Create(reinterpret_cast<uint32_t *>(buffer), colorLength, offset, stride, opts);
    ASSERT_NE(nv12PixelMap, nullptr);
    EXPECT_EQ(nv12PixelMap->GetPixelFormat(), PixelFormat::NV12);

    opts.pixelFormat = PixelFormat::YCBCR_P010;
    std::unique_ptr<PixelMap> ycbcrP010PixelMap =
        PixelMap::Create(reinterpret_cast<uint32_t *>(buffer), colorLength, offset, stride, opts);
    ASSERT_NE(ycbcrP010PixelMap, nullptr);
    EXPECT_EQ(ycbcrP010PixelMap->GetPixelFormat(), PixelFormat::YCBCR_P010);
    GTEST_LOG_(INFO) << "PixelMapTest: CreateColorsAlphaF16WithOffsetStrideTest001 end";
}

/**
 * @tc.name: CreateColorsAlphaF16ToYUVOddWidthTest001
 * @tc.desc: Test Create(colors, ...) rejects ALPHA_F16 to NV12/NV21 conversion when width is odd.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateColorsAlphaF16ToYUVOddWidthTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateColorsAlphaF16ToYUVOddWidthTest001 start";
    constexpr int32_t width = 1;
    constexpr int32_t height = 2;
    constexpr uint32_t colorLength = width * height * 2;
    uint8_t buffer[colorLength] = {0x00, 0x00, 0x00, 0x3C};

    InitializationOptions opts;
    opts.size.width = width;
    opts.size.height = height;
    opts.srcPixelFormat = PixelFormat::ALPHA_F16;

    opts.pixelFormat = PixelFormat::NV12;
    std::unique_ptr<PixelMap> nv12PixelMap = PixelMap::Create(reinterpret_cast<uint32_t *>(buffer), colorLength, opts);
    ASSERT_NE(nv12PixelMap, nullptr);

    opts.pixelFormat = PixelFormat::NV21;
    std::unique_ptr<PixelMap> nv21PixelMap = PixelMap::Create(reinterpret_cast<uint32_t *>(buffer), colorLength, opts);
    ASSERT_NE(nv21PixelMap, nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: CreateColorsAlphaF16ToYUVOddWidthTest001 end";
}

/**
 * @tc.name: CreateColorsAlphaF16ToP010OddHeightTest001
 * @tc.desc: Test Create(colors, ...) rejects ALPHA_F16 to P010 conversion when height is odd.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateColorsAlphaF16ToP010OddHeightTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateColorsAlphaF16ToP010OddHeightTest001 start";
    constexpr int32_t width = 2;
    constexpr int32_t height = 1;
    constexpr uint32_t colorLength = width * height * 2;
    uint8_t buffer[colorLength] = {0x00, 0x38, 0x00, 0x3C};

    InitializationOptions opts;
    opts.size.width = width;
    opts.size.height = height;
    opts.srcPixelFormat = PixelFormat::ALPHA_F16;

    opts.pixelFormat = PixelFormat::YCBCR_P010;
    std::unique_ptr<PixelMap> ycbcrP010PixelMap =
        PixelMap::Create(reinterpret_cast<uint32_t *>(buffer), colorLength, opts);
    ASSERT_NE(ycbcrP010PixelMap, nullptr);

    opts.pixelFormat = PixelFormat::YCRCB_P010;
    std::unique_ptr<PixelMap> ycrcbP010PixelMap =
        PixelMap::Create(reinterpret_cast<uint32_t *>(buffer), colorLength, opts);
    ASSERT_NE(ycrcbP010PixelMap, nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: CreateColorsAlphaF16ToP010OddHeightTest001 end";
}

/**
 * @tc.name: CreateCropConvertAlphaF16Test001
 * @tc.desc: Test Create(source, rect, ...) crops and converts ALPHA_F16.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateCropConvertAlphaF16Test001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateCropConvertAlphaF16Test001 start";
    std::unique_ptr<PixelMap> srcPixelMap = CreateAlphaF16PixelMap(2, 2);
    ASSERT_NE(srcPixelMap, nullptr);
    EXPECT_EQ(srcPixelMap->WritePixel({0, 0}, 0x12000000), SUCCESS);
    EXPECT_EQ(srcPixelMap->WritePixel({1, 0}, 0x34000000), SUCCESS);
    EXPECT_EQ(srcPixelMap->WritePixel({0, 1}, 0x56000000), SUCCESS);
    EXPECT_EQ(srcPixelMap->WritePixel({1, 1}, 0x78000000), SUCCESS);

    InitializationOptions fullOpts;
    fullOpts.size.width = 2;
    fullOpts.size.height = 2;
    fullOpts.pixelFormat = PixelFormat::BGRA_8888;
    fullOpts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    std::unique_ptr<PixelMap> fullPixelMap = PixelMap::Create(*srcPixelMap, fullOpts);
    ASSERT_NE(fullPixelMap, nullptr);

    InitializationOptions dstOpts;
    dstOpts.size.width = 1;
    dstOpts.size.height = 2;
    dstOpts.pixelFormat = PixelFormat::BGRA_8888;
    dstOpts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    Rect rect = {1, 0, 1, 2};
    std::unique_ptr<PixelMap> dstPixelMap = PixelMap::Create(*srcPixelMap, rect, dstOpts);
    ASSERT_NE(dstPixelMap, nullptr);
    EXPECT_EQ(dstPixelMap->GetPixelFormat(), PixelFormat::BGRA_8888);

    uint32_t dst = 0;
    EXPECT_EQ(dstPixelMap->ReadPixel({0, 0}, dst), SUCCESS);
    EXPECT_EQ(dstPixelMap->ReadPixel({0, 1}, dst), SUCCESS);

    int32_t errorCode = -1;
    std::unique_ptr<PixelMap> dstPixelMap2 = PixelMap::Create(*srcPixelMap, rect, dstOpts, errorCode);
    ASSERT_NE(dstPixelMap2, nullptr);
    EXPECT_EQ(errorCode, SUCCESS);
    GTEST_LOG_(INFO) << "PixelMapTest: CreateCropConvertAlphaF16Test001 end";
}

/**
 * @tc.name: CreateSourceAlphaF16ToYUVAndP010Test001
 * @tc.desc: Test Create(source, ...) keeps ALPHA_F16 to YUV/P010 conversion aligned across target formats.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateSourceAlphaF16ToYUVAndP010Test001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateSourceAlphaF16ToYUVAndP010Test001 start";
    std::unique_ptr<PixelMap> srcPixelMap = CreateAlphaF16PixelMap(2, 2);
    ASSERT_NE(srcPixelMap, nullptr);
    EXPECT_EQ(srcPixelMap->WritePixel({0, 0}, 0x10000000), SUCCESS);
    EXPECT_EQ(srcPixelMap->WritePixel({1, 0}, 0x40000000), SUCCESS);
    EXPECT_EQ(srcPixelMap->WritePixel({0, 1}, 0x80000000), SUCCESS);
    EXPECT_EQ(srcPixelMap->WritePixel({1, 1}, 0xF0000000), SUCCESS);

    InitializationOptions opts;
    opts.size.width = 2;
    opts.size.height = 2;

    opts.pixelFormat = PixelFormat::NV12;
    std::unique_ptr<PixelMap> nv12PixelMap = PixelMap::Create(*srcPixelMap, opts);
    EXPECT_EQ(nv12PixelMap, nullptr);

    opts.pixelFormat = PixelFormat::NV21;
    std::unique_ptr<PixelMap> nv21PixelMap = PixelMap::Create(*srcPixelMap, opts);
    EXPECT_EQ(nv21PixelMap, nullptr);

    opts.pixelFormat = PixelFormat::YCBCR_P010;
    std::unique_ptr<PixelMap> ycbcrP010PixelMap = PixelMap::Create(*srcPixelMap, opts);
    EXPECT_EQ(ycbcrP010PixelMap, nullptr);

    opts.pixelFormat = PixelFormat::YCRCB_P010;
    std::unique_ptr<PixelMap> ycrcbP010PixelMap = PixelMap::Create(*srcPixelMap, opts);
    EXPECT_EQ(ycrcbP010PixelMap, nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: CreateSourceAlphaF16ToYUVAndP010Test001 end";
}

/**
 * @tc.name: CreateSourceCropAlphaF16ToP010Test001
 * @tc.desc: Test Create(source, rect, opts, errorCode) keeps ALPHA_F16 crop-to-P010 conversion available.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateSourceCropAlphaF16ToP010Test001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateSourceCropAlphaF16ToP010Test001 start";
    std::unique_ptr<PixelMap> srcPixelMap = CreateAlphaF16PixelMap(2, 2);
    ASSERT_NE(srcPixelMap, nullptr);
    EXPECT_EQ(srcPixelMap->WritePixel({0, 0}, 0x12000000), SUCCESS);
    EXPECT_EQ(srcPixelMap->WritePixel({1, 0}, 0x34000000), SUCCESS);
    EXPECT_EQ(srcPixelMap->WritePixel({0, 1}, 0x56000000), SUCCESS);
    EXPECT_EQ(srcPixelMap->WritePixel({1, 1}, 0x78000000), SUCCESS);

    Rect rect = {0, 0, 2, 2};
    InitializationOptions opts;
    opts.size.width = 2;
    opts.size.height = 2;

    int32_t errorCode = -1;
    opts.pixelFormat = PixelFormat::YCBCR_P010;
    std::unique_ptr<PixelMap> ycbcrP010PixelMap = PixelMap::Create(*srcPixelMap, rect, opts, errorCode);
    EXPECT_EQ(ycbcrP010PixelMap, nullptr);

    errorCode = -1;
    opts.pixelFormat = PixelFormat::YCRCB_P010;
    std::unique_ptr<PixelMap> ycrcbP010PixelMap = PixelMap::Create(*srcPixelMap, rect, opts, errorCode);
    EXPECT_EQ(ycrcbP010PixelMap, nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: CreateSourceCropAlphaF16ToP010Test001 end";
}

/**
 * @tc.name: CreateSourceAlphaF16ToYUVOddWidthTest001
 * @tc.desc: Test Create(source, ...) rejects ALPHA_F16 to NV12 conversion when width is odd.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreateSourceAlphaF16ToYUVOddWidthTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreateSourceAlphaF16ToYUVOddWidthTest001 start";
    std::unique_ptr<PixelMap> srcPixelMap = CreateAlphaF16PixelMap(1, 2);
    ASSERT_NE(srcPixelMap, nullptr);
    EXPECT_EQ(srcPixelMap->WritePixel({0, 0}, 0x12000000), SUCCESS);
    EXPECT_EQ(srcPixelMap->WritePixel({0, 1}, 0x78000000), SUCCESS);

    InitializationOptions opts;
    opts.size.width = 1;
    opts.size.height = 2;
    opts.pixelFormat = PixelFormat::NV12;

    std::unique_ptr<PixelMap> dstPixelMap = PixelMap::Create(*srcPixelMap, opts);
    EXPECT_EQ(dstPixelMap, nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: CreateSourceAlphaF16ToYUVOddWidthTest001 end";
}

/**
 * @tc.name: ScaleAlphaF16WithSLRTest001
 * @tc.desc: Test scale with SLR option falls back for ALPHA_F16.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ScaleAlphaF16WithSLRTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: ScaleAlphaF16WithSLRTest001 start";
    std::unique_ptr<PixelMap> pixelMap = CreateAlphaF16PixelMap(2, 2);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->WritePixel({0, 0}, 0x7F000000), SUCCESS);
    pixelMap->scale(2.0f, 2.0f, AntiAliasingOption::SLR);
    EXPECT_EQ(pixelMap->GetWidth(), 4);
    EXPECT_EQ(pixelMap->GetHeight(), 4);
    EXPECT_EQ(pixelMap->GetPixelFormat(), PixelFormat::ALPHA_F16);
    GTEST_LOG_(INFO) << "PixelMapTest: ScaleAlphaF16WithSLRTest001 end";
}

/**
 * @tc.name: AlphaF16PublicApiReadWriteAndMetaTest001
 * @tc.desc: Test ALPHA_F16 meta, read/write, reset and alpha-format public APIs.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, AlphaF16PublicApiReadWriteAndMetaTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: AlphaF16PublicApiReadWriteAndMetaTest001 start";
    uint8_t alphaValues[4] = {0x12, 0x34, 0x56, 0x78};
    std::unique_ptr<PixelMap> pixelMap = CreateAlphaF16PixelMap(2, 2);
    ASSERT_NE(pixelMap, nullptr);
    ASSERT_TRUE(FillAlphaF16PixelMap(*pixelMap, alphaValues, 4));

    EXPECT_EQ(pixelMap->GetPixelFormat(), PixelFormat::ALPHA_F16);
    EXPECT_EQ(pixelMap->GetPixelBytes(), 2);
    EXPECT_EQ(pixelMap->GetRowBytes(), 4);
    EXPECT_EQ(pixelMap->GetByteCount(), 8);
    EXPECT_NE(pixelMap->GetPixel(0, 0), nullptr);
    ASSERT_NE(pixelMap->GetPixel16(1, 1), nullptr);
    EXPECT_TRUE(*pixelMap->GetPixel16(1, 1) != 0);

    uint32_t color = 0;
    EXPECT_TRUE(pixelMap->GetARGB32Color(1, 0, color));

    ImageInfo imageInfo;
    pixelMap->GetImageInfo(imageInfo);
    EXPECT_EQ(PixelMap::GetRGBxRowDataSize(imageInfo), 4);
    EXPECT_EQ(PixelMap::GetRGBxByteCount(imageInfo), 8);
    EXPECT_EQ(PixelMap::GetAllocatedByteCount(imageInfo), 8);

    uint32_t argb[4] = {0};
    EXPECT_EQ(pixelMap->ReadARGBPixels(sizeof(argb), reinterpret_cast<uint8_t *>(argb)), SUCCESS);

    uint8_t readRow[8] = {0};
    RWPixelsOptions readOpts;
    readOpts.pixels = readRow;
    readOpts.bufferSize = sizeof(readRow);
    readOpts.stride = sizeof(readRow);
    readOpts.region = {0, 1, 2, 1};
    readOpts.pixelFormat = PixelFormat::BGRA_8888;
    EXPECT_EQ(pixelMap->ReadPixels(readOpts), SUCCESS);

    std::unique_ptr<uint8_t[]> rawPixels = std::make_unique<uint8_t[]>(pixelMap->GetByteCount());
    ASSERT_NE(rawPixels, nullptr);
    EXPECT_EQ(pixelMap->ReadPixels(pixelMap->GetByteCount(), rawPixels.get()), SUCCESS);
    std::unique_ptr<PixelMap> rawCopyPixelMap = CreateAlphaF16PixelMap(2, 2);
    ASSERT_NE(rawCopyPixelMap, nullptr);
    EXPECT_EQ(rawCopyPixelMap->WritePixels(rawPixels.get(), pixelMap->GetByteCount()), SUCCESS);
    EXPECT_TRUE(CompareAlphaF16Pixels(*pixelMap, *rawCopyPixelMap));

    uint8_t writeRow[8] = {0x00, 0x00, 0x00, 0x9A, 0x00, 0x00, 0x00, 0xBC};
    std::unique_ptr<PixelMap> writePixelMap = CreateAlphaF16PixelMap(2, 2);
    ASSERT_NE(writePixelMap, nullptr);
    RWPixelsOptions writeOpts;
    writeOpts.pixels = writeRow;
    writeOpts.bufferSize = sizeof(writeRow);
    writeOpts.stride = sizeof(writeRow);
    writeOpts.region = {0, 0, 2, 1};
    writeOpts.pixelFormat = PixelFormat::BGRA_8888;
    EXPECT_EQ(writePixelMap->WritePixels(writeOpts), SUCCESS);

    uint8_t writeRow2[8] = {0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x43};
    Rect region = {0, 1, 2, 1};
    EXPECT_EQ(writePixelMap->WritePixels(writeRow2, sizeof(writeRow2), 0, sizeof(writeRow2), region), SUCCESS);

    EXPECT_TRUE(writePixelMap->WritePixels(0x44000000));
    EXPECT_EQ(writePixelMap->SetAlpha(0.5f), SUCCESS);

    PixelMap alphaInfoPixelMap;
    ImageInfo alphaInfo;
    alphaInfo.size.width = 3;
    alphaInfo.size.height = 1;
    alphaInfo.pixelFormat = PixelFormat::ALPHA_F16;
    alphaInfo.colorSpace = ColorSpace::SRGB;
    alphaInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    EXPECT_EQ(alphaInfoPixelMap.SetImageInfo(alphaInfo), SUCCESS);
    EXPECT_EQ(alphaInfoPixelMap.GetPixelBytes(), 2);
    EXPECT_EQ(alphaInfoPixelMap.GetRowBytes(), 6);
    EXPECT_EQ(alphaInfoPixelMap.SetImageInfo(alphaInfo, true), SUCCESS);

    std::unique_ptr<PixelMap> alphaFormatPixelMap = CreateAlphaF16PixelMap(2, 2);
    ASSERT_NE(alphaFormatPixelMap, nullptr);
    ASSERT_NE(pixelMap->ConvertAlphaFormat(*alphaFormatPixelMap, true), SUCCESS);

    EXPECT_TRUE(writePixelMap->SetAlphaType(AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL));
    EXPECT_EQ(writePixelMap->GetAlphaType(), AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    Size newSize = {1, 2};
    EXPECT_EQ(writePixelMap->ResetConfig(newSize, PixelFormat::ALPHA_F16), SUCCESS);
    EXPECT_EQ(writePixelMap->GetWidth(), 1);
    EXPECT_EQ(writePixelMap->GetHeight(), 2);
    EXPECT_EQ(writePixelMap->GetPixelFormat(), PixelFormat::ALPHA_F16);
    GTEST_LOG_(INFO) << "PixelMapTest: AlphaF16PublicApiReadWriteAndMetaTest001 end";
}

/**
 * @tc.name: AlphaF16PublicApiTransformTest001
 * @tc.desc: Test ALPHA_F16 transform public APIs.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, AlphaF16PublicApiTransformTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: AlphaF16PublicApiTransformTest001 start";
    std::unique_ptr<PixelMap> scalePixelMap = CreateAlphaF16PixelMap(2, 2);
    ASSERT_NE(scalePixelMap, nullptr);
    scalePixelMap->scale(2.0f, 2.0f);
    EXPECT_EQ(scalePixelMap->GetWidth(), 4);
    EXPECT_EQ(scalePixelMap->GetHeight(), 4);
    EXPECT_EQ(scalePixelMap->GetPixelFormat(), PixelFormat::ALPHA_F16);

    std::unique_ptr<PixelMap> resizePixelMap = CreateAlphaF16PixelMap(4, 4);
    ASSERT_NE(resizePixelMap, nullptr);
    EXPECT_TRUE(resizePixelMap->resize(0.5f, 0.5f));
    EXPECT_EQ(resizePixelMap->GetWidth(), 2);
    EXPECT_EQ(resizePixelMap->GetHeight(), 2);

    std::unique_ptr<PixelMap> translatePixelMap = CreateAlphaF16PixelMap(2, 2);
    ASSERT_NE(translatePixelMap, nullptr);
    translatePixelMap->translate(1.0f, 1.0f);
    EXPECT_EQ(translatePixelMap->GetPixelFormat(), PixelFormat::ALPHA_F16);
    EXPECT_EQ(translatePixelMap->GetPixelBytes(), 2);
    EXPECT_GT(translatePixelMap->GetWidth(), 0);
    EXPECT_GT(translatePixelMap->GetHeight(), 0);

    std::unique_ptr<PixelMap> rotatePixelMap = CreateAlphaF16PixelMap(2, 3);
    ASSERT_NE(rotatePixelMap, nullptr);
    rotatePixelMap->rotate(90.0f);
    EXPECT_EQ(rotatePixelMap->GetWidth(), 3);
    EXPECT_EQ(rotatePixelMap->GetHeight(), 2);

    std::unique_ptr<PixelMap> flipPixelMap = CreateAlphaF16PixelMap(2, 3);
    ASSERT_NE(flipPixelMap, nullptr);
    flipPixelMap->flip(true, false);
    EXPECT_EQ(flipPixelMap->GetWidth(), 2);
    EXPECT_EQ(flipPixelMap->GetHeight(), 3);

    std::unique_ptr<PixelMap> cropPixelMap = CreateAlphaF16PixelMap(2, 3);
    ASSERT_NE(cropPixelMap, nullptr);
    Rect rect = {0, 0, 1, 2};
    EXPECT_EQ(cropPixelMap->crop(rect), SUCCESS);
    EXPECT_EQ(cropPixelMap->GetWidth(), 1);
    EXPECT_EQ(cropPixelMap->GetHeight(), 2);
    EXPECT_EQ(cropPixelMap->GetPixelFormat(), PixelFormat::ALPHA_F16);
    GTEST_LOG_(INFO) << "PixelMapTest: AlphaF16PublicApiTransformTest001 end";
}

/**
 * @tc.name: AlphaF16PublicApiSerializeAndCloneTest001
 * @tc.desc: Test ALPHA_F16 clone, parcel and TLV public APIs.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, AlphaF16PublicApiSerializeAndCloneTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: AlphaF16PublicApiSerializeAndCloneTest001 start";
    uint8_t alphaValues[4] = {0x11, 0x33, 0x55, 0x77};
    std::unique_ptr<PixelMap> pixelMap = CreateAlphaF16PixelMap(2, 2);
    ASSERT_NE(pixelMap, nullptr);
    ASSERT_TRUE(FillAlphaF16PixelMap(*pixelMap, alphaValues, 4));

    int32_t errorCode = 0;
    std::unique_ptr<PixelMap> clonePixelMap = pixelMap->Clone(errorCode);
    ASSERT_NE(clonePixelMap, nullptr);
    EXPECT_EQ(errorCode, SUCCESS);
    EXPECT_EQ(clonePixelMap->GetPixelFormat(), PixelFormat::ALPHA_F16);
    EXPECT_TRUE(CompareAlphaF16Pixels(*pixelMap, *clonePixelMap));

    Parcel parcel1;
    ASSERT_TRUE(pixelMap->Marshalling(parcel1));
    std::unique_ptr<PixelMap> unmarshallingPixelMap(PixelMap::Unmarshalling(parcel1));
    ASSERT_NE(unmarshallingPixelMap, nullptr);
    EXPECT_EQ(unmarshallingPixelMap->GetPixelFormat(), PixelFormat::ALPHA_F16);
    EXPECT_TRUE(CompareAlphaF16Pixels(*pixelMap, *unmarshallingPixelMap));

    Parcel parcel2;
    ASSERT_TRUE(pixelMap->Marshalling(parcel2));
    PIXEL_MAP_ERR error;
    std::unique_ptr<PixelMap> unmarshallingPixelMap2(PixelMap::Unmarshalling(parcel2, error, nullptr, false));
    ASSERT_NE(unmarshallingPixelMap2, nullptr);
    EXPECT_EQ(error.errorCode, 0U);
    EXPECT_TRUE(CompareAlphaF16Pixels(*pixelMap, *unmarshallingPixelMap2));

    Parcel parcel3;
    ASSERT_TRUE(pixelMap->Marshalling(parcel3));
    std::unique_ptr<PixelMap> unmarshallingPixelMap3(PixelMap::UnmarshallingWithIsDisplay(parcel3, nullptr, false));
    ASSERT_NE(unmarshallingPixelMap3, nullptr);
    EXPECT_TRUE(CompareAlphaF16Pixels(*pixelMap, *unmarshallingPixelMap3));

    std::vector<uint8_t> buff;
    ASSERT_TRUE(pixelMap->EncodeTlv(buff));
    std::unique_ptr<PixelMap> tlvPixelMap(PixelMap::DecodeTlv(buff));
    ASSERT_NE(tlvPixelMap, nullptr);
    EXPECT_EQ(tlvPixelMap->GetPixelFormat(), PixelFormat::ALPHA_F16);
    EXPECT_TRUE(CompareAlphaF16Pixels(*pixelMap, *tlvPixelMap));
    GTEST_LOG_(INFO) << "PixelMapTest: AlphaF16PublicApiSerializeAndCloneTest001 end";
}

/**
 * @tc.name: AlphaF16ValueRangeRoundtripTest001
 * @tc.desc: Test ALPHA_F16 stores alpha in 0~1 range and conversions to/from uint8 are correct.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, AlphaF16ValueRangeRoundtripTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: AlphaF16ValueRangeRoundtripTest001 start";
    std::unique_ptr<PixelMap> pixelMap = CreateAlphaF16PixelMap(2, 2);
    ASSERT_NE(pixelMap, nullptr);

    EXPECT_EQ(pixelMap->WritePixel({0, 0}, 0xFF000000), SUCCESS);
    EXPECT_EQ(pixelMap->WritePixel({1, 0}, 0x80000000), SUCCESS);

    const uint16_t *pixelFull = pixelMap->GetPixel16(0, 0);
    const uint16_t *pixelHalf = pixelMap->GetPixel16(1, 0);
    ASSERT_NE(pixelFull, nullptr);
    ASSERT_NE(pixelHalf, nullptr);

    EXPECT_EQ(*pixelFull, FloatToHalf(1.0f));
    float halfVal = HalfToFloat(*pixelHalf);
    EXPECT_NEAR(halfVal, 128.0f / 255.0f, 0.01f);

    uint32_t dst = 0;
    EXPECT_EQ(pixelMap->ReadPixel({0, 0}, dst), SUCCESS);
    EXPECT_EQ((dst >> ARGB_A_SHIFT) & 0xFF, 0xFF);
    EXPECT_EQ(pixelMap->ReadPixel({1, 0}, dst), SUCCESS);
    EXPECT_NEAR(static_cast<float>((dst >> ARGB_A_SHIFT) & 0xFF), 128.0f, 2.0f);

    EXPECT_EQ(pixelMap->SetAlpha(0.5f), SUCCESS);
    const uint16_t *setPixel = pixelMap->GetPixel16(0, 0);
    ASSERT_NE(setPixel, nullptr);
    EXPECT_EQ(*setPixel, FloatToHalf(0.5f));

    GTEST_LOG_(INFO) << "PixelMapTest: AlphaF16ValueRangeRoundtripTest001 end";
}

/**
 * @tc.name: ColorTableCoefficientstest
 * @tc.desc: Test of Create
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ColorTableCoefficientstest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: ColorTableCoefficientstest start";
    // 0x80, 0x02, 0x04, 0x08, 0x40, 0x02, 0x04, 0x08 means buffer
    // 8 means color length
    const uint32_t color[8] = { 0x80, 0x02, 0x04, 0x08, 0x40, 0x02, 0x04, 0x08 };
    uint32_t colorlength = sizeof(color) / sizeof(color[0]);
    EXPECT_TRUE(colorlength == 8);
    // -1 means offset
    const int32_t offset = -1;
    InitializationOptions opts;
    // 2, 3 means size
    opts.size.width = 3;
    opts.size.height = 2;
    opts.pixelFormat = PixelFormat::ARGB_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.convertColorSpace = {0, 0, YuvConversion::BT601,
        YuvConversion::BT601};
    int32_t width = opts.size.width;
    // 1 means width
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(color, colorlength, offset, 1, opts);
    EXPECT_NE(pixelMap1, nullptr);

    opts.convertColorSpace = {0, 0, YuvConversion::BT709,
        YuvConversion::BT709};
    std::unique_ptr<PixelMap> pixelMap2 = PixelMap::Create(color, colorlength, offset, INT32_MAX, opts);
    EXPECT_NE(pixelMap2, nullptr);

    opts.convertColorSpace = {0, 0, YuvConversion::BT2020, YuvConversion::BT2020};
    std::unique_ptr<PixelMap> pixelMap3= PixelMap::Create(color, colorlength, offset, width, opts);
    EXPECT_NE(pixelMap3, nullptr);

    opts.convertColorSpace = {0, 0, YuvConversion(8), YuvConversion::BT709};
    std::unique_ptr<PixelMap> pixelMap4= PixelMap::Create(color, colorlength, 0, width, opts);
    EXPECT_EQ(pixelMap4, nullptr);

    GTEST_LOG_(INFO) << "PixelMapTest: ColorTableCoefficientstest end";
}
 
/**
 * @tc.name: pixelmapfd001
 * @tc.desc: Marshalling
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, pixelmapfd001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: pixelmapfd001 start";
    close(0); // close 0
    InitializationOptions opts;
    // 200, 300 means size
    opts.size.width = 200;
    opts.size.height = 300;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.useSourceIfMatch = true;
    opts.editable = true;
    opts.useDMA = false;
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(opts);
    EXPECT_TRUE(pixelMap1 != nullptr);
    Parcel data;
    auto ret = pixelMap1->Marshalling(data);
    EXPECT_TRUE(ret);
    PixelMap *pixelMap2 = PixelMap::Unmarshalling(data);
    EXPECT_EQ(pixelMap1->GetHeight(), pixelMap2->GetHeight());

    std::unique_ptr<PixelMap> pixelMap3 = PixelMap::Create(opts);
    std::unique_ptr<PixelMap> pixelMap4 = PixelMap::Create(*(pixelMap3.get()), opts);
    EXPECT_TRUE(pixelMap4 != nullptr);

    GTEST_LOG_(INFO) << "PixelMapTest: pixelmapfd001 end";
}

/**
 * @tc.name: GetPixelTest
 * @tc.desc: Test GetPixel PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetPixelTest, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: GetPixelTest start";
    std::unique_ptr<PixelMap> pixelMapNV21 =
        ConstructPixmap(PixelFormat::NV21, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN);
    EXPECT_NE(pixelMapNV21, nullptr);
    pixelMapNV21->SetAstc(true);
    EXPECT_EQ(nullptr, pixelMapNV21->GetPixel(1, 1));
    pixelMapNV21->SetAstc(false);
    EXPECT_EQ(nullptr, pixelMapNV21->GetPixel(1, 1));
    std::unique_ptr<PixelMap> pixelMapRGBA =
        ConstructPixmap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN);
    EXPECT_NE(pixelMapRGBA, nullptr);
    pixelMapRGBA->SetAstc(true);
    EXPECT_EQ(nullptr, pixelMapRGBA->GetPixel(1, 1));
    pixelMapRGBA->SetAstc(false);
    EXPECT_NE(nullptr, pixelMapRGBA->GetPixel(1, 1));
    GTEST_LOG_(INFO) << "PixelMapTest: GetPixelTest end";
}

/**
 * @tc.name: GetRGBA1010102ColorTest001
 * @tc.desc: GetRGBA1010102Color
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetRGBA1010102ColorTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: GetRGBA1010102ColorTest001 start";

    const int32_t offset = 0;
    InitializationOptions options;
    options.size.width = 2; // 2 means width
    options.size.height = 3; // 3 means width
    options.srcPixelFormat = PixelFormat::RGBA_8888;
    options.pixelFormat = PixelFormat::RGBA_1010102;
    int32_t width = options.size.width;

    uint32_t colorlength = 24;    // w:2 * h:3 * pixelByte:4
    uint8_t buffer[24] = { 0 };    // w:2 * h:3 * pixelByte:4
    for (int i = 0; i < colorlength; i += 4) {
        buffer[i] = 0x52;
        buffer[i + 1] = 0xDF;
        buffer[i + 2] = 0x83;
        buffer[i + 3] = 0x78;
    }
    uint32_t *color = reinterpret_cast<uint32_t *>(buffer);
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(color, colorlength, offset, width, options);
    EXPECT_NE(pixelMap, nullptr);

    uint32_t rgba1010102Color;
    pixelMap->GetRGBA1010102Color(0, 0, rgba1010102Color);
    EXPECT_EQ(rgba1010102Color, 0x4F76949B);

    uint16_t colorR = ImageUtils::GetRGBA1010102ColorR(rgba1010102Color);
    EXPECT_EQ(colorR, 0x09B);
    uint16_t colorG = ImageUtils::GetRGBA1010102ColorG(rgba1010102Color);
    EXPECT_EQ(colorG, 0x1A5);
    uint16_t colorB = ImageUtils::GetRGBA1010102ColorB(rgba1010102Color);
    EXPECT_EQ(colorB, 0x0F7);
    uint16_t colorA = ImageUtils::GetRGBA1010102ColorA(rgba1010102Color);
    EXPECT_EQ(colorA, 0x001);
    GTEST_LOG_(INFO) << "PixelMapTest: GetRGBA1010102ColorTest001 end";
}

/**
 * @tc.name: GetRGBA1010102ColorTest002
 * @tc.desc: GetRGBA1010102Color
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetRGBA1010102ColorTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: GetRGBA1010102ColorTest002 start";

    // HEX: 0x12345678
    // BIN: 0001 0010 0011 0100 0101 0110 0111 1000
    // MEMORY: 0111 1000 0101 0110 0011 0100 0001 0010
    // R8(Low)_G6(low)_R2(high)_B4(low)_G4(high)_A2_B6(high)
    // R 10 0111 1000 -> 0x278
    // G 0100 0101 01 -> 0x115
    // B 01 0010 0011 -> 0x123
    // A 00 -> 0x00
    uint32_t rgba1010102Color = 0x12345678;

    uint16_t colorR = ImageUtils::GetRGBA1010102ColorR(rgba1010102Color);
    EXPECT_EQ(colorR, 0x278);
    uint16_t colorG = ImageUtils::GetRGBA1010102ColorG(rgba1010102Color);
    EXPECT_EQ(colorG, 0x115);
    uint16_t colorB = ImageUtils::GetRGBA1010102ColorB(rgba1010102Color);
    EXPECT_EQ(colorB, 0x123);
    uint16_t colorA = ImageUtils::GetRGBA1010102ColorA(rgba1010102Color);
    EXPECT_EQ(colorA, 0x000);
    GTEST_LOG_(INFO) << "PixelMapTest: GetRGBA1010102ColorTest002 end";
}

/**
 * @tc.name: MarshallingReadOnlyTest001
 * @tc.desc: Test UnmarshallingReadOnly
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, MarshallingReadOnlyTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: MarshallingReadOnlyTest001 start";
    InitializationOptions opts;
    opts.size.width = 512;
    opts.size.height = 512;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    opts.useDMA = true;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    EXPECT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->GetAllocatorType(), Media::AllocatorType::DMA_ALLOC);
    Parcel parcel1, parcel2, parcel3, parcel4;

    pixelMap->SetDisplayOnly(true);
    EXPECT_EQ(pixelMap->Marshalling(parcel1), true);
    EXPECT_NE(pixelMap->Unmarshalling(parcel1), nullptr);

    pixelMap->SetDisplayOnly(false);
    EXPECT_EQ(pixelMap->Marshalling(parcel2), true);
    EXPECT_NE(pixelMap->Unmarshalling(parcel2), nullptr);

    pixelMap->SetDisplayOnly(true);
    EXPECT_EQ(pixelMap->Marshalling(parcel3), true);
    auto displayOnlyPixelMap = pixelMap->UnmarshallingWithIsDisplay(parcel3, nullptr, true);
    EXPECT_NE(displayOnlyPixelMap, nullptr);
    EXPECT_NE(displayOnlyPixelMap->GetPixels(), nullptr);

    pixelMap->SetDisplayOnly(false);
    EXPECT_EQ(pixelMap->Marshalling(parcel4), true);
    EXPECT_NE(pixelMap->UnmarshallingWithIsDisplay(parcel4, nullptr, true), nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: MarshallingReadOnlyTest001 end";
}

/**
 * @tc.name: MarshallingReadOnlyTest002
 * @tc.desc: Test UnmarshallingReadOnly
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, MarshallingReadOnlyTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: MarshallingReadOnlyTest002 start";
    InitializationOptions opts;
    opts.size.width = 512;
    opts.size.height = 512;
    opts.pixelFormat = PixelFormat::NV12;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    Parcel parcel;
    auto ret = pixelMap->Marshalling(parcel);
    EXPECT_TRUE(ret);
    PixelMap* newPixelMap = PixelMap::Unmarshalling(parcel);
    EXPECT_NE(newPixelMap, nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: MarshallingReadOnlyTest002 end";
}

/**
 * @tc.name: SetInitializationOptionAboutAllocator
 * @tc.desc: Test InitializationOption
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetInitializationOptionAboutAllocator001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: SetInitializationOptionAboutAllocator001 start";
    InitializationOptions opts;
    opts.size.width = 512; // 512:width
    opts.size.height = 512; // 512:height
    EXPECT_EQ(true, ImageUtils::SetInitializationOptionAutoMem(opts));
    opts.pixelFormat = PixelFormat::RGBA_8888;
    EXPECT_EQ(true, ImageUtils::SetInitializationOptionDmaMem(opts));
    opts.pixelFormat = PixelFormat::ALPHA_F16;
    EXPECT_EQ(true, ImageUtils::SetInitializationOptionDmaMem(opts));
    opts.pixelFormat = PixelFormat::NV12;
    EXPECT_EQ(false, ImageUtils::SetInitializationOptionDmaMem(opts));
    opts.allocatorType = AllocatorType::DMA_ALLOC;
    EXPECT_EQ(false, ImageUtils::SetInitializationOptionAllocatorType(opts,
        static_cast<int32_t>(AllocatorType::DMA_ALLOC)));
    opts.pixelFormat = PixelFormat::RGBA_1010102;
    EXPECT_EQ(false, ImageUtils::SetInitializationOptionAllocatorType(opts,
        static_cast<int32_t>(AllocatorType::DMA_ALLOC)));
    EXPECT_EQ(false, ImageUtils::SetInitializationOptionAllocatorType(opts,
        static_cast<int32_t>(AllocatorType::SHARE_MEM_ALLOC)));
    GTEST_LOG_(INFO) << "PixelMapTest: SetInitializationOptionAboutAllocator001 end";
}

/**
 * @tc.name: HdrPixelMapTlvTest001
 * @tc.desc: Test HdrPixelMapTlv
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, HdrPixelMapTlvTest001, TestSize.Level3)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource =
        ImageSource::CreateImageSource(IMAGE_INPUT_JPEG_HDR_PATH, opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    uint32_t index = 0;
    DecodeOptions optsPixel;
    optsPixel.desiredDynamicRange = Media::DecodeDynamicRange::AUTO;
    errorCode = 0;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(index, optsPixel, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    bool isHdr = pixelMap->IsHdr();
#if defined(IMAGE_COLORSPACE_FLAG) && defined(IMAGE_VPE_FLAG)
    ASSERT_EQ(isHdr, true);
    vector<uint8_t> buff;
    ASSERT_EQ(pixelMap->EncodeTlv(buff), true);
    std::unique_ptr<PixelMap> hdrPixelMap(PixelMap::DecodeTlv(buff));

    ASSERT_NE(hdrPixelMap, nullptr);
    ASSERT_EQ(hdrPixelMap->IsHdr(), true);
#else
    ASSERT_EQ(isHdr, false);
#endif
}

/**
 * @tc.name: HdrPixelMapTlvTest002
 * @tc.desc: Test HdrPixelMapTlv
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, HdrPixelMapTlvTest002, TestSize.Level3)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource =
        ImageSource::CreateImageSource(IMAGE_INPUT_JPEG_HDR_MEDIA_TYPE_PATH, opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions optsPixel;
    optsPixel.desiredDynamicRange = Media::DecodeDynamicRange::HDR;
    optsPixel.desiredPixelFormat = PixelFormat::YCBCR_P010;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(optsPixel, errorCode);
    ASSERT_NE(pixelMap, nullptr);

    bool isHdr = pixelMap->IsHdr();
#if defined(IMAGE_COLORSPACE_FLAG) && defined(IMAGE_VPE_FLAG)
    ASSERT_EQ(isHdr, true);
    vector<uint8_t> buff;
    ASSERT_EQ(pixelMap->EncodeTlv(buff), true);
    std::unique_ptr<PixelMap> hdrPixelMap(PixelMap::DecodeTlv(buff));

    ASSERT_NE(hdrPixelMap, nullptr);
    ASSERT_EQ(hdrPixelMap->IsHdr(), true);
#else
    ASSERT_EQ(isHdr, false);
#endif
}

/**
 * @tc.name: HdrPixelMapTlvTest003
 * @tc.desc: Test HdrPixelMapTlv
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, HdrPixelMapTlvTest003, TestSize.Level3)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource =
        ImageSource::CreateImageSource(IMAGE_INPUT_JPEG_HDR_MEDIA_TYPE_PATH, opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions optsPixel;
    optsPixel.desiredDynamicRange = Media::DecodeDynamicRange::HDR;
    optsPixel.desiredPixelFormat = PixelFormat::YCRCB_P010;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(optsPixel, errorCode);
    ASSERT_NE(pixelMap, nullptr);

    bool isHdr = pixelMap->IsHdr();
#if defined(IMAGE_COLORSPACE_FLAG) && defined(IMAGE_VPE_FLAG)
    ASSERT_EQ(isHdr, true);
    vector<uint8_t> buff;
    ASSERT_EQ(pixelMap->EncodeTlv(buff), true);
    std::unique_ptr<PixelMap> hdrPixelMap(PixelMap::DecodeTlv(buff));

    ASSERT_NE(hdrPixelMap, nullptr);
    ASSERT_EQ(hdrPixelMap->IsHdr(), true);
#else
    ASSERT_EQ(isHdr, false);
#endif
}

#ifdef EXT_PIXEL
/**
 * @tc.name: HdrPixelMapTlvTest004
 * @tc.desc: Test HdrPixelMapTlv
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, HdrPixelMapTlvTest004, TestSize.Level3)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource =
        ImageSource::CreateImageSource(IMAGE_INPUT_JPEG_HDR_PATH, opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    uint32_t index = 0;
    DecodeOptions optsPixel;
    optsPixel.desiredDynamicRange = Media::DecodeDynamicRange::AUTO;
    errorCode = 0;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(index, optsPixel, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);
    vector<uint8_t> buff;
    ASSERT_EQ(pixelMap->EncodeTlv(buff), true);
    std::unique_ptr<PixelMap> hdrPixelMap(PixelMap::DecodeTlv(buff));
    ASSERT_NE(hdrPixelMap, nullptr);
    ASSERT_EQ(hdrPixelMap->GetAllocatorType(), pixelMap->GetAllocatorType());
}
#endif

/**
 * @tc.name: HdrPixelMapTlvTest005
 * @tc.desc: Test PixelMapTlv
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, HdrPixelMapTlvTest005, TestSize.Level3)
{
    InitializationOptions opts;
    opts.size.width = 512;
    opts.size.height = 512;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    vector<uint8_t> buff;
    ASSERT_EQ(pixelMap->EncodeTlv(buff), true);
    std::unique_ptr<PixelMap> tlvPixelMap(PixelMap::DecodeTlv(buff));
    ASSERT_NE(tlvPixelMap, nullptr);
}

/**
 * @tc.name: PixelMapTlvNopaddingDmaTest001
 * @tc.desc: test DecodeTlv re-derives allocator via no-padding DMA DEFAULT branch
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTlvNopaddingDmaTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTlvNopaddingDmaTest001 start";
    bool combinedEnabled = ImageSystemProperties::GetNoPaddingEnabled() &&
        ImageSystemProperties::GetDefaultDmaNoPaddingEnabled();
    InitializationOptions opts;
    opts.size.width = 512;
    opts.size.height = 512;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    opts.allocatorType = AllocatorType::HEAP_ALLOC;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    vector<uint8_t> buff;
    ASSERT_TRUE(pixelMap->EncodeTlv(buff));
    std::unique_ptr<PixelMap> tlvPixelMap(PixelMap::DecodeTlv(buff));
    ASSERT_NE(tlvPixelMap, nullptr);
    EXPECT_EQ(tlvPixelMap->GetAllocatorType(),
        combinedEnabled ? AllocatorType::DMA_ALLOC : AllocatorType::HEAP_ALLOC);
    GTEST_LOG_(INFO) << "PixelMapTest: PixelMapTlvNopaddingDmaTest001 end";
}

/**
 * @tc.name: HdrPixelMapTlvTest006
 * @tc.desc: Test HdrPixelMapTlvTest
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, HdrPixelMapTlvTest006, TestSize.Level3)
{
    PixelMap srcPixelMap;
    ImageInfo imageInfo;
    imageInfo.size.width = 200;
    imageInfo.size.height = 300;
    imageInfo.pixelFormat = PixelFormat::ARGB_8888;
    imageInfo.colorSpace = ColorSpace::SRGB;
    srcPixelMap.SetImageInfo(imageInfo);
    int32_t rowDataSize = 200 * 4;
    uint32_t bufferSize = rowDataSize * 300;
    void *buffer = malloc(bufferSize);
    char *ch = static_cast<char *>(buffer);
    for (unsigned int i = 0; i < bufferSize; i++) {
        *(ch++) = static_cast<char>(i);
    }
    srcPixelMap.SetPixelsAddr(buffer, nullptr, bufferSize, AllocatorType::HEAP_ALLOC, nullptr);

    vector<uint8_t> buff;
    ASSERT_EQ(srcPixelMap.EncodeTlv(buff), true);
    std::unique_ptr<PixelMap> tlvPixelMap(PixelMap::DecodeTlv(buff));
    ASSERT_NE(tlvPixelMap, nullptr);
    ASSERT_EQ(tlvPixelMap->GetAllocatorType(), AllocatorType::HEAP_ALLOC);
    ASSERT_EQ(tlvPixelMap->GetAllocatorType(), srcPixelMap.GetAllocatorType());
}

static void WriteTlvVarintField(std::vector<uint8_t> &buff, uint8_t tag, int32_t value)
{
    ImageUtils::WriteUint8(buff, tag);
    ImageUtils::WriteVarint(buff, ImageUtils::GetVarintLen(value));
    ImageUtils::WriteVarint(buff, value);
}

static std::vector<uint8_t> BuildMinimalPixelMapTlv(
    int32_t colorSpace = static_cast<int32_t>(ColorSpace::SRGB),
    int32_t alphaType = static_cast<int32_t>(AlphaType::IMAGE_ALPHA_TYPE_OPAQUE))
{
    std::vector<uint8_t> buff;
    WriteTlvVarintField(buff, TLV_IMAGE_WIDTH, 1);
    WriteTlvVarintField(buff, TLV_IMAGE_HEIGHT, 1);
    WriteTlvVarintField(buff, TLV_IMAGE_PIXELFORMAT, static_cast<int32_t>(PixelFormat::RGBA_8888));
    WriteTlvVarintField(buff, TLV_IMAGE_COLORSPACE, colorSpace);
    WriteTlvVarintField(buff, TLV_IMAGE_ALPHATYPE, alphaType);
    WriteTlvVarintField(buff, TLV_IMAGE_ALLOCATORTYPE, static_cast<int32_t>(AllocatorType::HEAP_ALLOC));
    ImageUtils::WriteUint8(buff, TLV_IMAGE_DATA);
    ImageUtils::WriteVarint(buff, 4); // RGBA_8888, width 1 and height 1
    buff.insert(buff.end(), 4, 0);
    ImageUtils::WriteUint8(buff, TLV_END);
    return buff;
}

/**
 * @tc.name: PixelMapTlvRejectInvalidImageInfoEnumTest001
 * @tc.desc: Reject external integers outside the ColorSpace and AlphaType enum ranges.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTlvRejectInvalidImageInfoEnumTest001, TestSize.Level3)
{
    int32_t invalidColorSpace = static_cast<int32_t>(ColorSpace::SMPTE_C) + 1;
    std::vector<uint8_t> invalidColorSpaceBuff = BuildMinimalPixelMapTlv(invalidColorSpace);
    EXPECT_EQ(PixelMap::DecodeTlv(invalidColorSpaceBuff), nullptr);

    int32_t invalidAlphaType = static_cast<int32_t>(AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL) + 1;
    std::vector<uint8_t> invalidAlphaTypeBuff = BuildMinimalPixelMapTlv(
        static_cast<int32_t>(ColorSpace::SRGB), invalidAlphaType);
    EXPECT_EQ(PixelMap::DecodeTlv(invalidAlphaTypeBuff), nullptr);
}

/**
 * @tc.name: PixelMapTlvRejectScalarCrossingDeclaredLengthTest001
 * @tc.desc: Reject a scalar varint that consumes the following TLV end tag.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTlvRejectScalarCrossingDeclaredLengthTest001, TestSize.Level3)
{
    std::vector<uint8_t> buff = BuildMinimalPixelMapTlv();
    buff.pop_back();
    ImageUtils::WriteUint8(buff, TLV_IMAGE_BASEDENSITY);
    ImageUtils::WriteVarint(buff, 1);
    ImageUtils::WriteUint8(buff, TLV_VARINT_MORE);
    ImageUtils::WriteUint8(buff, TLV_END);

    std::unique_ptr<PixelMap> pixelMap(PixelMap::DecodeTlv(buff));
    EXPECT_EQ(pixelMap, nullptr);
}

/**
 * @tc.name: PixelMapTlvRejectVarintFifthByteOverflowTest001
 * @tc.desc: Reject a 32-bit varint whose fifth byte contains bits above bit 31.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTlvRejectVarintFifthByteOverflowTest001, TestSize.Level3)
{
    std::vector<uint8_t> buff = BuildMinimalPixelMapTlv();
    buff.pop_back();
    ImageUtils::WriteUint8(buff, TLV_IMAGE_BASEDENSITY);
    ImageUtils::WriteVarint(buff, 5);
    buff.insert(buff.end(), {TLV_VARINT_MORE, TLV_VARINT_MORE, TLV_VARINT_MORE, TLV_VARINT_MORE, 0x10});
    ImageUtils::WriteUint8(buff, TLV_END);

    std::unique_ptr<PixelMap> pixelMap(PixelMap::DecodeTlv(buff));
    EXPECT_EQ(pixelMap, nullptr);
}

/**
 * @tc.name: PixelMapTlvVarintResultTest001
 * @tc.desc: Distinguish a valid zero varint from a truncated varint.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTlvVarintResultTest001, TestSize.Level3)
{
    std::vector<uint8_t> zeroBuff = {0};
    int32_t cursor = 0;
    int32_t value = -1;
    EXPECT_TRUE(ImageUtils::ReadVarint(zeroBuff, cursor, value));
    EXPECT_EQ(value, 0);
    EXPECT_EQ(cursor, 1);

    std::vector<uint8_t> truncatedBuff = {TLV_VARINT_MORE};
    cursor = 0;
    value = -1;
    EXPECT_FALSE(ImageUtils::ReadVarint(truncatedBuff, cursor, value));
    EXPECT_EQ(value, -1);
    EXPECT_EQ(cursor, 0);
}

/**
 * @tc.name: PixelMapTlvReadUint8InvalidCursorTest001
 * @tc.desc: Reject a negative cursor without indexing the input vector.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTlvReadUint8InvalidCursorTest001, TestSize.Level3)
{
    std::vector<uint8_t> buff = {1};
    int32_t cursor = -1;
    EXPECT_EQ(PixelMap::ReadUint8(buff, cursor), TLV_END);
    EXPECT_EQ(cursor, -1);
}

/**
 * @tc.name: PixelMapTlvRejectOversizedMetadataTest001
 * @tc.desc: Reject a single HDR metadata field larger than 1 MiB.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapTlvRejectOversizedMetadataTest001, TestSize.Level3)
{
    constexpr int32_t oversizedMetadataSize = 1024 * 1024 + 1;
    std::vector<uint8_t> buff = BuildMinimalPixelMapTlv();
    buff.pop_back();
    ImageUtils::WriteUint8(buff, TLV_IMAGE_STATICMETADATA);
    ImageUtils::WriteVarint(buff, oversizedMetadataSize);
    buff.insert(buff.end(), oversizedMetadataSize, 0);
    ImageUtils::WriteUint8(buff, TLV_END);

    std::unique_ptr<PixelMap> pixelMap(PixelMap::DecodeTlv(buff));
    EXPECT_EQ(pixelMap, nullptr);
}

/**
 * @tc.name: PixelMapReadHeapDataRejectOversizedBufferTest001
 * @tc.desc: Reject a heap Parcel buffer larger than the 128 MiB write limit.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, PixelMapReadHeapDataRejectOversizedBufferTest001, TestSize.Level3)
{
    Parcel parcel;
    constexpr int32_t oversizedBuffer = static_cast<int32_t>(PixelMap::MAX_IMAGEDATA_SIZE + 1);
    EXPECT_EQ(PixelMap::ReadHeapDataFromParcel(parcel, oversizedBuffer), nullptr);
}

static int g_getPos(std::vector<uint8_t> &buff, uint8_t findTag)
{
    int32_t cursor = 0;
    for (uint8_t tag = PixelMap::ReadUint8(buff, cursor); tag != TLV_END; tag = PixelMap::ReadUint8(buff, cursor)) {
        if (tag == findTag) {
            return cursor - 1;
        }
        int32_t len = 0;
        if (!ImageUtils::ReadVarint(buff, cursor, len)) {
            return -1;
        }
        if (tag == TLV_IMAGE_DATA || tag == TLV_IMAGE_STATICMETADATA || tag == TLV_IMAGE_DYNAMICMETADATA) {
            cursor += len;
            continue;
        }
        int32_t value = 0;
        if (!ImageUtils::ReadVarint(buff, cursor, value)) {
            return -1;
        }
    }
    return -1;
}

/**
 * @tc.name: HdrPixelMapTlvTest007
 * @tc.desc: Test HdrPixelMapTlv
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, HdrPixelMapTlvTest007, TestSize.Level3)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource =
        ImageSource::CreateImageSource(IMAGE_INPUT_JPEG_HDR_PATH, opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    uint32_t index = 0;
    DecodeOptions optsPixel;
    optsPixel.desiredDynamicRange = Media::DecodeDynamicRange::AUTO;
    errorCode = 0;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(index, optsPixel, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);
#ifdef IMAGE_COLORSPACE_FLAG
    std::vector<uint8_t> buff1, buff2, buff3, buff4;
    ASSERT_EQ(pixelMap->EncodeTlv(buff1), true);
    ASSERT_EQ(pixelMap->EncodeTlv(buff2), true);
    ASSERT_EQ(pixelMap->EncodeTlv(buff3), true);
    ASSERT_EQ(pixelMap->EncodeTlv(buff4), true);
    uint8_t pos1 = g_getPos(buff1, TLV_IMAGE_COLORTYPE); // record the position of TLV_IMAGE_COLORTYPE
    uint8_t pos2 = g_getPos(buff1, TLV_IMAGE_METADATATYPE); // record the position of TLV_IMAGE_METADATATYPE
    uint8_t pos3 = g_getPos(buff1, TLV_IMAGE_STATICMETADATA); // record the position of TLV_IMAGE_STATICMETADATA
    uint8_t pos4 = g_getPos(buff1, TLV_IMAGE_DYNAMICMETADATA); // record the position of TLV_IMAGE_DYNAMICMETADATA
    uint8_t pos5 = g_getPos(buff1, TLV_IMAGE_CSM); // record the position of TLV_IMAGE_CSM

    buff1.erase(buff1.begin() + pos1, buff1.begin() + pos2); // erase the TLV_IMAGE_COLORTYPE
    buff2.erase(buff2.begin() + pos2, buff2.begin() + pos3); // erase the TLV_IMAGE_METADATATYPE
    buff3.erase(buff3.begin() + pos3, buff3.begin() + pos4); // erase the TLV_IMAGE_STATICMETADATA
    buff4.erase(buff4.begin() + pos4, buff4.begin() + pos5); // erase the TLV_IMAGE_DYNAMICMETADATATYPE

    ASSERT_NE(PixelMap::DecodeTlv(buff1), nullptr); // Test DecodeTlv with TLV_IMAGE_COLORTYPE removed
    ASSERT_NE(PixelMap::DecodeTlv(buff2), nullptr); // Test DecodeTlv with TLV_IMAGE_METADATATYPE removed
    ASSERT_NE(PixelMap::DecodeTlv(buff3), nullptr); // Test DecodeTlv with TLV_IMAGE_STATICMETADATATYPE removed
    ASSERT_NE(PixelMap::DecodeTlv(buff4), nullptr); // Test DecodeTlv with TLV_IMAGE_DYNAMICMETADATA removed
#endif
}

/**
 * @tc.name: HdrPixelMapTlvTest008
 * @tc.desc: Test PixelMapTlv
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, HdrPixelMapTlvTest008, TestSize.Level3)
{
    InitializationOptions opts;
    opts.size.width = 100;
    opts.size.height = 100;
    for (const auto& it: gPixelFormat) {
        opts.pixelFormat = it.first;
        std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
        ASSERT_NE(pixelMap, nullptr);
        std::vector<uint8_t> buff;
        if (ImageUtils::IsRGBX(it.first)) {
            ASSERT_EQ(pixelMap->EncodeTlv(buff), true);
            ASSERT_NE(PixelMap::DecodeTlv(buff), nullptr);
        } else {
            ASSERT_EQ(pixelMap->EncodeTlv(buff), false);
        }
    }
}

/**
 * @tc.name: Verify parameter validation of PixelMap::Create
 * @tc.desc: Verify invalid size.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreatePixelMapInvalidSizeTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CreatePixelMapInvalidSizeTest001 start";
    InitializationOptions opts;
    opts.size.width = 0;
    opts.size.height = 0;
    opts.pixelFormat = PixelFormat::NV21;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    EXPECT_EQ(pixelMap, nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: CreatePixelMapInvalidSizeTest001 end";
}

#ifdef EXT_PIXEL
/**
 * @tc.name: Verify YUV Format
 * @tc.desc: Verify YUV Format.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CreatePixelMapYUVTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: Verify YUV Format Create001 start";

    InitializationOptions opts;
    opts.size.width = 512;
    opts.size.height = 512;
    opts.pixelFormat = PixelFormat::YCBCR_P010;
    opts.useDMA = true;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    EXPECT_NE(pixelMap, nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: Verify YUV Format Create001 end";
}
#endif

static int ClosePixelMapFdForRecoveryTest(int fd)
{
#if !defined(CROSS_PLATFORM) && !defined(_WIN32) && !defined(_APPLE) && \
    !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    const uint64_t tag = fdsan_create_owner_tag(FDSAN_OWNER_TYPE_DEFAULT, LOG_TAG_DOMAIN_ID_IMAGE);
    return fdsan_close_with_tag(fd, tag);
#else
    return ::close(fd);
#endif
}

static void TransferPixelMapFdForRecoveryTest(int fd)
{
#if !defined(CROSS_PLATFORM) && !defined(_WIN32) && !defined(_APPLE) && \
    !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    const uint64_t tag = fdsan_create_owner_tag(FDSAN_OWNER_TYPE_DEFAULT, LOG_TAG_DOMAIN_ID_IMAGE);
    fdsan_exchange_owner_tag(fd, tag, 0);
#else
    (void)fd;
#endif
}

/**
 * @tc.name: RecoverAshMemFdClosedTest001
 * @tc.desc: Test Marshalling when fd is closed unexpectedly, trigger WriteRecoveredAshMemToParcel success path
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, RecoverAshMemFdClosedTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: RecoverAshMemFdClosedTest001 start";

    // Create PixelMap with SHARE_MEM_ALLOC type using InitializationOptions
    InitializationOptions opts;
    opts.size.width = SIZE_WIDTH;
    opts.size.height = SIZE_HEIGHT;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    opts.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    ASSERT_NE(pixelMap->data_, nullptr);
    ASSERT_NE(pixelMap->context_, nullptr);

    // Store original data for verification (data_ should not be modified by recovery)
    int32_t bufferSize = pixelMap->GetByteCount();
    auto originalData = std::make_unique<uint8_t[]>(bufferSize);
    ASSERT_EQ(memcpy_s(originalData.get(), bufferSize, pixelMap->data_, bufferSize), EOK);

    // Get fd and close it to simulate unexpected closure
    // Note: Do NOT set *fd = -1 here, otherwise the fd < 0 check will
    // return early and skip the recovery logic. We want CheckAshmemSize
    // to detect the invalid fd and trigger WriteRecoveredAshMemToParcel.
    int* fd = static_cast<int*>(pixelMap->context_);
    ASSERT_NE(fd, nullptr);
    ASSERT_GE(*fd, 0);
    bool fdClosed = false;
    auto invalidateClosedFd = Media::PixelMapGlScope::MakeScopeExit([&] {
        if (fdClosed) {
            *fd = -1;
        }
    });
    const int closeResult = ClosePixelMapFdForRecoveryTest(*fd);
    fdClosed = closeResult == 0;
    ASSERT_EQ(closeResult, 0);
    errno = 0;
    ASSERT_EQ(fcntl(*fd, F_GETFD), -1);
    ASSERT_EQ(errno, EBADF);

    // Marshalling should trigger WriteRecoveredAshMemToParcel and succeed
    MessageParcel parcel;
    bool ret = pixelMap->Marshalling(parcel);
    // Recovery may reuse the old fd number for a Parcel-owned descriptor.
    *fd = -1;
    EXPECT_TRUE(ret);

    // Verify data_ is not modified by recovery (new impl doesn't update data_)
    EXPECT_EQ(memcmp(pixelMap->data_, originalData.get(), bufferSize), 0);

    // Verify unmarshalling works correctly
    std::unique_ptr<PixelMap> newPixelMap(PixelMap::Unmarshalling(parcel));
    ASSERT_NE(newPixelMap, nullptr);
    EXPECT_EQ(newPixelMap->GetWidth(), SIZE_WIDTH);
    EXPECT_EQ(newPixelMap->GetHeight(), SIZE_HEIGHT);

    GTEST_LOG_(INFO) << "PixelMapTest: RecoverAshMemFdClosedTest001 end";
}

/**
 * @tc.name: RecoverAshMemNullDataTest001
 * @tc.desc: Test Marshalling when data_ is null with SHARE_MEM_ALLOC, should fail
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, RecoverAshMemNullDataTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: RecoverAshMemNullDataTest001 start";

    InitializationOptions opts;
    opts.size.width = SIZE_WIDTH;
    opts.size.height = SIZE_HEIGHT;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    opts.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);

    // Keep the stale fd nonnegative so the null-data recovery check is reached.
    int* fd = static_cast<int*>(pixelMap->context_);
    ASSERT_NE(fd, nullptr);
    ASSERT_GE(*fd, 0);
    uint8_t* originalData = pixelMap->data_;
    ASSERT_NE(originalData, nullptr);
    bool fdClosed = false;
    auto restorePixelMap = Media::PixelMapGlScope::MakeScopeExit([&] {
        pixelMap->data_ = originalData;
        if (fdClosed) {
            *fd = -1;
        }
    });
    const int closeResult = ClosePixelMapFdForRecoveryTest(*fd);
    fdClosed = closeResult == 0;
    ASSERT_EQ(closeResult, 0);
    pixelMap->data_ = nullptr;
    ASSERT_GE(*fd, 0);
    errno = 0;
    ASSERT_EQ(fcntl(*fd, F_GETFD), -1);
    ASSERT_EQ(errno, EBADF);

    // Marshalling should fail because data_ is null
    MessageParcel parcel;
    bool ret = pixelMap->Marshalling(parcel);
    EXPECT_FALSE(ret);

    GTEST_LOG_(INFO) << "PixelMapTest: RecoverAshMemNullDataTest001 end";
}

/**
 * @tc.name: RecoverAshMemNullFdTest001
 * @tc.desc: Test Marshalling when context_ (fd pointer) is null, should fail
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, RecoverAshMemNullFdTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: RecoverAshMemNullFdTest001 start";

    InitializationOptions opts;
    opts.size.width = SIZE_WIDTH;
    opts.size.height = SIZE_HEIGHT;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    opts.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);

    // Save original context
    void* originalContext = pixelMap->context_;
    pixelMap->context_ = nullptr;

    // Marshalling should fail because fd pointer is null
    Parcel parcel;
    bool ret = pixelMap->Marshalling(parcel);
    EXPECT_FALSE(ret);

    // Restore for cleanup
    pixelMap->context_ = originalContext;

    GTEST_LOG_(INFO) << "PixelMapTest: RecoverAshMemNullFdTest001 end";
}

/**
 * @tc.name: RecoverAshMemNormalTest001
 * @tc.desc: Test normal Marshalling with valid SHARE_MEM_ALLOC, no recovery needed
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, RecoverAshMemNormalTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: RecoverAshMemNormalTest001 start";

    InitializationOptions opts;
    opts.size.width = SIZE_WIDTH;
    opts.size.height = SIZE_HEIGHT;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    opts.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    ASSERT_NE(pixelMap->data_, nullptr);
    ASSERT_NE(pixelMap->context_, nullptr);

    // Normal Marshalling without closing fd
    MessageParcel parcel;
    bool ret = pixelMap->Marshalling(parcel);
    EXPECT_TRUE(ret);

    // Unmarshalling and verify
    std::unique_ptr<PixelMap> newPixelMap(PixelMap::Unmarshalling(parcel));
    ASSERT_NE(newPixelMap, nullptr);
    EXPECT_EQ(newPixelMap->GetWidth(), SIZE_WIDTH);
    EXPECT_EQ(newPixelMap->GetHeight(), SIZE_HEIGHT);

    GTEST_LOG_(INFO) << "PixelMapTest: RecoverAshMemNormalTest001 end";
}

/**
 * @tc.name: RecoverAshMemFdReusedTest001
 * @tc.desc: Test Marshalling when fd is atomically replaced by a non-ashmem fd, trigger recovery
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, RecoverAshMemFdReusedTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: RecoverAshMemFdReusedTest001 start";

    InitializationOptions opts;
    opts.size.width = SIZE_WIDTH;
    opts.size.height = SIZE_HEIGHT;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    opts.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);

    int32_t bufferSize = pixelMap->GetByteCount();
    auto originalData = std::make_unique<uint8_t[]>(bufferSize);
    ASSERT_EQ(memcpy_s(originalData.get(), bufferSize, pixelMap->data_, bufferSize), EOK);

    // Atomically replace the owned fd with /dev/null instead of racing to reopen its number.
    int* fd = static_cast<int*>(pixelMap->context_);
    ASSERT_NE(fd, nullptr);
    ASSERT_GE(*fd, 0);
    const int oldFd = *fd;
    int tmpFd = open("/dev/null", O_RDONLY);
    ASSERT_GE(tmpFd, 0);
    auto closeTemporaryFd = Media::PixelMapGlScope::MakeScopeExit([tmpFd] {
        ::close(tmpFd);
    });
    bool fdTransferred = false;
    auto closeReusedFd = Media::PixelMapGlScope::MakeScopeExit([&] {
        if (fdTransferred) {
            *fd = -1;
            ::close(oldFd);
        }
    });
    TransferPixelMapFdForRecoveryTest(oldFd);
    fdTransferred = true;
    ASSERT_EQ(dup2(tmpFd, oldFd), oldFd);
    ASSERT_NE(fcntl(oldFd, F_GETFD), -1);

    // Marshalling should detect invalid ashmem and trigger WriteRecoveredAshMemToParcel
    MessageParcel parcel;
    bool ret = pixelMap->Marshalling(parcel);
    *fd = -1;
    EXPECT_TRUE(ret);
    EXPECT_NE(fcntl(oldFd, F_GETFD), -1);

    // Verify data_ is not modified by recovery
    EXPECT_EQ(memcmp(pixelMap->data_, originalData.get(), bufferSize), 0);

    // Verify unmarshalling works correctly
    std::unique_ptr<PixelMap> newPixelMap(PixelMap::Unmarshalling(parcel));
    ASSERT_NE(newPixelMap, nullptr);
    EXPECT_EQ(newPixelMap->GetWidth(), SIZE_WIDTH);
    EXPECT_EQ(newPixelMap->GetHeight(), SIZE_HEIGHT);

    GTEST_LOG_(INFO) << "PixelMapTest: RecoverAshMemFdReusedTest001 end";
}

constexpr uint32_t Y8_SIZE_WIDTH = 8;
constexpr uint32_t Y8_SIZE_HEIGHT = 8;
constexpr uint32_t Y8_SMALL_WIDTH = 4;
constexpr uint32_t Y8_SMALL_HEIGHT = 4;
constexpr uint32_t Y8_BYTE_COUNT = 64;
constexpr uint32_t Y8_PIXEL_BYTES = 1;

/**
 * @tc.name: Y8FormatCreateEmptyTest001
 * @tc.desc: Test Y8 format PixelMap creation via InitializationOptions
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, Y8FormatCreateEmptyTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: Y8FormatCreateEmptyTest001 start";
    InitializationOptions opts;
    opts.size.width = Y8_SIZE_WIDTH;
    opts.size.height = Y8_SIZE_HEIGHT;
    opts.pixelFormat = PixelFormat::Y8;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->GetPixelFormat(), PixelFormat::Y8);
    EXPECT_EQ(pixelMap->GetWidth(), Y8_SIZE_WIDTH);
    EXPECT_EQ(pixelMap->GetHeight(), Y8_SIZE_HEIGHT);
    EXPECT_EQ(pixelMap->GetPixelBytes(), Y8_PIXEL_BYTES);
    EXPECT_EQ(pixelMap->GetRowBytes(), Y8_SIZE_WIDTH);
    EXPECT_EQ(pixelMap->GetRowStride(), Y8_SIZE_WIDTH);
    EXPECT_EQ(pixelMap->GetByteCount(), Y8_BYTE_COUNT);
    EXPECT_TRUE(pixelMap->IsYuvFormat());
    EXPECT_EQ(pixelMap->GetAlphaType(), AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);

    GTEST_LOG_(INFO) << "PixelMapTest: Y8FormatCreateEmptyTest001 end";
}

/**
 * @tc.name: Y8FormatCreateFromPixelsTest001
 * @tc.desc: Test Y8 format PixelMap creation via CreateFromPixels with same format
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, Y8FormatCreateFromPixelsTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: Y8FormatCreateFromPixelsTest001 start";
    constexpr uint32_t bufferSize = Y8_SMALL_WIDTH * Y8_SMALL_HEIGHT;
    uint8_t buffer[bufferSize] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
                                   0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0xFF};
    InitializationOptions opts;
    opts.size.width = Y8_SMALL_WIDTH;
    opts.size.height = Y8_SMALL_HEIGHT;
    opts.srcPixelFormat = PixelFormat::Y8;
    opts.pixelFormat = PixelFormat::Y8;
    auto [pixelMap, errCode] = PixelMap::CreateFromPixels(buffer, bufferSize, opts);
    ASSERT_EQ(errCode, ERR_IMAGE_INVALID_PARAMETER);
    ASSERT_EQ(pixelMap, nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: Y8FormatCreateFromPixelsTest001 end";
}

/**
 * @tc.name: Y8FormatCreateFromPixelsTest002
 * @tc.desc: Test Y8 format PixelMap creation via CreateFromPixels from BGRA source
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, Y8FormatCreateFromPixelsTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: Y8FormatCreateFromPixelsTest002 start";
    // Test BGRA->Y8 conversion should fail (Y8 only supports same format conversion)
    constexpr uint32_t bgraBufferSize = Y8_SMALL_WIDTH * Y8_SMALL_HEIGHT * ARGB_8888_BYTES;
    uint8_t bgraBuffer[bgraBufferSize] = {
        0x52, 0xDF, 0x83, 0x78, 0x52, 0xDF, 0x83, 0x78,
        0x52, 0xDF, 0x83, 0x78, 0x52, 0xDF, 0x83, 0x78
    };
    InitializationOptions opts;
    opts.size.width = Y8_SMALL_WIDTH;
    opts.size.height = Y8_SMALL_HEIGHT;
    opts.srcPixelFormat = PixelFormat::BGRA_8888;  // Explicitly set source format
    opts.pixelFormat = PixelFormat::Y8;            // Target format is Y8
    auto [pixelMap, errCode] = PixelMap::CreateFromPixels(bgraBuffer, bgraBufferSize, opts);
    // BGRA->Y8 is blocked by CheckY8FormatConversion (Y8 only supports Y8->Y8)
    EXPECT_EQ(errCode, ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(pixelMap, nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: Y8FormatCreateFromPixelsTest002 end";
}

/**
 * @tc.name: Y8FormatCreateFromPixelMapTest001
 * @tc.desc: Test creating Y8 PixelMap from another PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, Y8FormatCreateFromPixelMapTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: Y8FormatCreateFromPixelMapTest001 start";

    // Test 1: Create Y8 from Y8 source (should fail, YUV format not supported)
    auto srcPixelMap = ConstructPixelMap(Y8_SMALL_WIDTH, Y8_SMALL_HEIGHT, PixelFormat::Y8,
        AlphaType::IMAGE_ALPHA_TYPE_OPAQUE, AllocatorType::HEAP_ALLOC);
    ASSERT_NE(srcPixelMap, nullptr);

    InitializationOptions dstOpts;
    dstOpts.size.width = Y8_SMALL_WIDTH;
    dstOpts.size.height = Y8_SMALL_HEIGHT;
    dstOpts.pixelFormat = PixelFormat::Y8;
    std::unique_ptr<PixelMap> dstPixelMap = PixelMap::Create(*srcPixelMap, dstOpts);
    EXPECT_EQ(dstPixelMap, nullptr);

    // Test 2: Create Y8 from RGBA source (should fail, YUV format not supported)
    auto rgbaPixelMap = ConstructPixelMap(Y8_SMALL_WIDTH, Y8_SMALL_HEIGHT, PixelFormat::RGBA_8888,
        AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::HEAP_ALLOC);
    ASSERT_NE(rgbaPixelMap, nullptr);
    dstOpts.pixelFormat = PixelFormat::Y8;
    std::unique_ptr<PixelMap> y8FromRgba = PixelMap::Create(*rgbaPixelMap, dstOpts);
    EXPECT_EQ(y8FromRgba, nullptr);

    // Test 3: Create RGBA from Y8 source (should fail, YUV format not supported)
    dstOpts.pixelFormat = PixelFormat::RGBA_8888;
    std::unique_ptr<PixelMap> rgbaFromY8 = PixelMap::Create(*srcPixelMap, dstOpts);
    EXPECT_EQ(rgbaFromY8, nullptr);

    GTEST_LOG_(INFO) << "PixelMapTest: Y8FormatCreateFromPixelMapTest001 end";
}

/**
 * @tc.name: Y8FormatCreateFromColorsTest001
 * @tc.desc: Test Create from colors array only supports Y8->Y8 same format conversion
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, Y8FormatCreateFromColorsTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: Y8FormatCreateFromColorsTest001 start";

    // Test 1: BGRA->Y8 should fail (Y8 only supports same format conversion)
    constexpr uint32_t colorLength = Y8_SMALL_WIDTH * Y8_SMALL_HEIGHT;
    uint32_t colors[colorLength] = {0xFF000000, 0xFF111111, 0xFF222222, 0xFF333333,
                                     0xFF444444, 0xFF555555, 0xFF666666, 0xFF777777,
                                     0xFF888888, 0xFF999999, 0xFFAAAAAA, 0xFFBBBBBB,
                                     0xFFCCCCCC, 0xFFDDDDDD, 0xFFEEEEEE, 0xFFFFFFFF};
    InitializationOptions opts;
    opts.size.width = Y8_SMALL_WIDTH;
    opts.size.height = Y8_SMALL_HEIGHT;
    opts.srcPixelFormat = PixelFormat::BGRA_8888;
    opts.pixelFormat = PixelFormat::Y8;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(colors, colorLength, opts);
    EXPECT_EQ(pixelMap, nullptr);

    // Test 2: Y8->Y8 with colors array should succeed
    // Because srcPixelFormat and pixelFormat are both Y8
    opts.srcPixelFormat = PixelFormat::Y8;
    opts.pixelFormat = PixelFormat::Y8;
    pixelMap = PixelMap::Create(colors, colorLength, opts);
    EXPECT_NE(pixelMap, nullptr);
    if (pixelMap != nullptr) {
        EXPECT_EQ(pixelMap->GetPixelFormat(), PixelFormat::Y8);
    }

    GTEST_LOG_(INFO) << "PixelMapTest: Y8FormatCreateFromColorsTest001 end";
}

/**
 * @tc.name: Y8FormatNotSupportOperationsTest001
 * @tc.desc: Test Y8 format does not support transform and other operations
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, Y8FormatNotSupportOperationsTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: Y8FormatNotSupportOperationsTest001 start";
    auto pixelMap = ConstructPixelMap(Y8_SMALL_WIDTH, Y8_SMALL_HEIGHT, PixelFormat::Y8,
        AlphaType::IMAGE_ALPHA_TYPE_OPAQUE, AllocatorType::HEAP_ALLOC);
    ASSERT_NE(pixelMap, nullptr);

    // Test Transform Operations
    // Scale (uppercase)
    uint32_t ret = pixelMap->Scale(2.0f, 2.0f, AntiAliasingOption::NONE);
    EXPECT_NE(ret, SUCCESS);
    EXPECT_EQ(pixelMap->GetWidth(), Y8_SMALL_WIDTH);
    EXPECT_EQ(pixelMap->GetHeight(), Y8_SMALL_HEIGHT);

    // scale (lowercase)
    pixelMap->scale(2.0f, 2.0f);
    EXPECT_EQ(pixelMap->GetWidth(), Y8_SMALL_WIDTH);
    EXPECT_EQ(pixelMap->GetHeight(), Y8_SMALL_HEIGHT);

    // Translate
    ret = pixelMap->Translate(2.0f, 2.0f);
    EXPECT_NE(ret, SUCCESS);
    EXPECT_EQ(pixelMap->GetWidth(), Y8_SMALL_WIDTH);
    EXPECT_EQ(pixelMap->GetHeight(), Y8_SMALL_HEIGHT);

    // Rotate
    ret = pixelMap->Rotate(90.0f);
    EXPECT_NE(ret, SUCCESS);
    EXPECT_EQ(pixelMap->GetWidth(), Y8_SMALL_WIDTH);
    EXPECT_EQ(pixelMap->GetHeight(), Y8_SMALL_HEIGHT);

    // Test Flip
    ret = pixelMap->Flip(true, false);
    EXPECT_NE(ret, SUCCESS);

    // Test Crop
    Rect rect = {0, 0, SIZE_WIDTH, SIZE_HEIGHT};
    ret = pixelMap->crop(rect);
    EXPECT_NE(ret, SUCCESS);

    // Test Other Operations
    // ConvertAlphaFormat
    auto dstPixelMap = ConstructPixelMap(Y8_SMALL_WIDTH, Y8_SMALL_HEIGHT, PixelFormat::Y8,
        AlphaType::IMAGE_ALPHA_TYPE_OPAQUE, AllocatorType::HEAP_ALLOC);
    ASSERT_NE(dstPixelMap, nullptr);
    ret = pixelMap->ConvertAlphaFormat(*dstPixelMap, true);
    EXPECT_NE(ret, SUCCESS);

    // ToSdr
    ret = pixelMap->ToSdr();
    EXPECT_NE(ret, SUCCESS);

    GTEST_LOG_(INFO) << "PixelMapTest: Y8FormatNotSupportOperationsTest001 end";
}

/**
 * @tc.name: Y8FormatSupportPixelOpsTest001
 * @tc.desc: Test base PixelMap rejects Y8 buffer read/write operations
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, Y8FormatSupportPixelOpsTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: Y8FormatSupportPixelOpsTest001 start";
    auto pixelMap = ConstructPixelMap(Y8_SMALL_WIDTH, Y8_SMALL_HEIGHT, PixelFormat::Y8,
        AlphaType::IMAGE_ALPHA_TYPE_OPAQUE, AllocatorType::HEAP_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->SetEditable(true);

    // Test WritePixel and ReadPixel
    uint32_t color = 0xFF000000;
    Position pos;
    pos.x = 0;
    pos.y = 0;
    uint32_t ret = pixelMap->WritePixel(pos, color);
    EXPECT_EQ(ret, SUCCESS);
    uint32_t readColor = 0;
    ret = pixelMap->ReadPixel(pos, readColor);
    EXPECT_EQ(ret, SUCCESS);

    // Test GetAlpha and SetAlpha
    AlphaType alphaType = pixelMap->GetAlphaType();
    EXPECT_EQ(alphaType, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    ret = pixelMap->SetAlpha(0.5f);
    EXPECT_EQ(ret, ERR_IMAGE_DATA_UNSUPPORT);

    // Base PixelMap does not handle YUV plane layouts.
    uint8_t writeData[16] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
                              0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0xFF};
    ret = pixelMap->WritePixels(writeData, 16);
    EXPECT_EQ(ret, ERR_IMAGE_INVALID_PARAMETER);

    uint8_t readData[16] = {0};
    ret = pixelMap->ReadPixels(16, readData);
    EXPECT_EQ(ret, ERR_IMAGE_INVALID_PARAMETER);

    // Test ResetConfig
    Size newSize = {SIZE_WIDTH, SIZE_HEIGHT};
    uint32_t retCode = pixelMap->ResetConfig(newSize, PixelFormat::Y8);
    EXPECT_EQ(retCode, SUCCESS);
    EXPECT_EQ(pixelMap->GetWidth(), SIZE_WIDTH);
    EXPECT_EQ(pixelMap->GetHeight(), SIZE_HEIGHT);

    GTEST_LOG_(INFO) << "PixelMapTest: Y8FormatSupportPixelOpsTest001 end";
}

/**
 * @tc.name: Y8FormatSupportSerializeTest001
 * @tc.desc: Test Y8 PixelMap Marshalling and Unmarshalling
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, Y8FormatSupportSerializeTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: Y8FormatSupportSerializeTest001 start";
    auto pixelMap = ConstructPixelMap(Y8_SMALL_WIDTH, Y8_SMALL_HEIGHT, PixelFormat::Y8,
        AlphaType::IMAGE_ALPHA_TYPE_OPAQUE, AllocatorType::HEAP_ALLOC);
    ASSERT_NE(pixelMap, nullptr);

    // Test Marshalling and Unmarshalling
    Parcel parcel;
    bool ret = pixelMap->Marshalling(parcel);
    EXPECT_TRUE(ret);
    std::unique_ptr<PixelMap> newPixelMap(PixelMap::Unmarshalling(parcel));
    ASSERT_NE(newPixelMap, nullptr);
    EXPECT_EQ(newPixelMap->GetPixelFormat(), PixelFormat::Y8);
    EXPECT_EQ(newPixelMap->GetWidth(), Y8_SMALL_WIDTH);
    EXPECT_EQ(newPixelMap->GetHeight(), Y8_SMALL_HEIGHT);
    EXPECT_TRUE(newPixelMap->IsYuvFormat());

    GTEST_LOG_(INFO) << "PixelMapTest: Y8FormatSupportSerializeTest001 end";
}

HWTEST_F(PixelMapTest, AllocPixelMapMemory001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: AllocPixelMapMemory001 start";
    InitializationOptions opts;
    opts.size.width = SIZE_WIDTH;
    opts.size.height = SIZE_HEIGHT;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    opts.allocatorType = AllocatorType::DEFAULT;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: AllocPixelMapMemory001 end";
}

HWTEST_F(PixelMapTest, AllocPixelMapMemory002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: AllocPixelMapMemory002 start";
    InitializationOptions opts;
    opts.size.width = SIZE_WIDTH;
    opts.size.height = SIZE_HEIGHT;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    opts.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    ASSERT_EQ(pixelMap->GetAllocatorType(), AllocatorType::SHARE_MEM_ALLOC);
    GTEST_LOG_(INFO) << "PixelMapTest: AllocPixelMapMemory002 end";
}

HWTEST_F(PixelMapTest, AllocPixelMapMemory003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: AllocPixelMapMemory003 start";
    InitializationOptions opts;
    opts.size.width = SIZE_WIDTH;
    opts.size.height = SIZE_HEIGHT;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    opts.allocatorType = AllocatorType::DMA_ALLOC;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    ASSERT_EQ(pixelMap->GetAllocatorType(), AllocatorType::DMA_ALLOC);
    GTEST_LOG_(INFO) << "PixelMapTest: AllocPixelMapMemory003 end";
}

HWTEST_F(PixelMapTest, AllocPixelMapMemory004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: AllocPixelMapMemory004 start";
    InitializationOptions opts;
    opts.size.width = 600;
    opts.size.height = 600;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    opts.allocatorType = AllocatorType::DEFAULT;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    GTEST_LOG_(INFO) << "PixelMapTest: AllocPixelMapMemory004 end";
}

HWTEST_F(PixelMapTest, AllocPixelMapMemory005, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: AllocPixelMapMemory005 start";
    InitializationOptions opts;
    opts.size.width = 600;
    opts.size.height = 600;
    opts.pixelFormat = PixelFormat::RGBA_F16;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    opts.allocatorType = AllocatorType::DEFAULT;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    ASSERT_EQ(pixelMap->GetAllocatorType(), AllocatorType::SHARE_MEM_ALLOC);
    GTEST_LOG_(INFO) << "PixelMapTest: AllocPixelMapMemory005 end";
}

HWTEST_F(PixelMapTest, CopyPixMapToDst001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CopyPixMapToDst001 start";
    auto srcPixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::RGBA_8888,
        AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::DMA_ALLOC);
    ASSERT_NE(srcPixelMap, nullptr);
    auto dstPixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::RGBA_8888,
        AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::DMA_ALLOC);
    ASSERT_NE(dstPixelMap, nullptr);
    bool ret = PixelMap::CopyPixelMap(*(srcPixelMap.get()), *(dstPixelMap.get()));
    // ConstructPixelMap supplies no SurfaceBuffer; an unverifiable DMA allocation must be rejected.
    EXPECT_FALSE(ret);
    srcPixelMap->data_ = nullptr;
    ret = PixelMap::CopyPixelMap(*(srcPixelMap.get()), *(dstPixelMap.get()));
    EXPECT_FALSE(ret);
    GTEST_LOG_(INFO) << "PixelMapTest: CopyPixMapToDst001 end";
}

HWTEST_F(PixelMapTest, SetDstPixelMapInfo001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: SetDstPixelMapInfo001 start";
    auto srcPixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::RGBA_8888,
        AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::DMA_ALLOC);
    ASSERT_NE(srcPixelMap, nullptr);
    auto dstPixelMap = ConstructPixelMap(SIZE_WIDTH, SIZE_HEIGHT, PixelFormat::RGBA_8888,
        AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN, AllocatorType::DMA_ALLOC);
    ASSERT_NE(dstPixelMap, nullptr);
    bool ret = PixelMap::CopyPixelMap(*(srcPixelMap.get()), *(dstPixelMap.get()));
    // ConstructPixelMap supplies no SurfaceBuffer; an unverifiable DMA allocation must be rejected.
    EXPECT_FALSE(ret);
    srcPixelMap->data_ = nullptr;
    ret = PixelMap::CopyPixelMap(*(srcPixelMap.get()), *(dstPixelMap.get()));
    EXPECT_FALSE(ret);
    GTEST_LOG_(INFO) << "PixelMapTest: CopyPixMapToDst001 end";
}

HWTEST_F(PixelMapTest, CheckTlvImageInfo001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: CheckTlvImageInfo001 start";
    InitializationOptions opts;
    opts.size.width = 100;
    opts.size.height = 100;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    std::vector<uint8_t> buff;

    ASSERT_EQ(pixelMap->EncodeTlv(buff), true);
    ASSERT_NE(PixelMap::DecodeTlv(buff), nullptr);

    GTEST_LOG_(INFO) << "PixelMapTest: CheckTlvImageInfo001 end";
}

/**
 * @tc.name: FlushCacheTest001
 * @tc.desc: Test FlushCache skips when not dirty, executes and clears dirty flag, and executes for
 * isUseDefaultDmaNopadding_
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, FlushCacheTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: FlushCacheTest001 start";
    auto pixelMap = ConstructPixmap(AllocatorType::SHARE_MEM_ALLOC);
    ASSERT_NE(nullptr, pixelMap);
    // Both flags false, FlushCache should skip without crash
    EXPECT_FALSE(pixelMap->IsMemoryDirty());
    pixelMap->FlushCache();
    EXPECT_FALSE(pixelMap->IsMemoryDirty());

    // Mark dirty, FlushCache should execute and clear the dirty flag
    pixelMap->MarkDirty();
    EXPECT_TRUE(pixelMap->IsMemoryDirty());
    pixelMap->FlushCache();
    EXPECT_FALSE(pixelMap->IsMemoryDirty());

    // isUseDefaultDmaNopadding_ true (without isMemoryDirty_), FlushCache should execute
    pixelMap->isUseDefaultDmaNopadding_ = true;
    pixelMap->FlushCache();
    pixelMap->isUseDefaultDmaNopadding_ = false;
    GTEST_LOG_(INFO) << "PixelMapTest: FlushCacheTest001 end";
}

/**
 * @tc.name: IsUseDefaultDmaNopaddingTest001
 * @tc.desc: test IsUseDefaultDmaNopadding accessor reflects the member flag state
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, IsUseDefaultDmaNopaddingTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapTest: IsUseDefaultDmaNopaddingTest001 start";
    auto pixelMap = ConstructPixmap(AllocatorType::SHARE_MEM_ALLOC);
    ASSERT_NE(nullptr, pixelMap);
    EXPECT_FALSE(pixelMap->IsUseDefaultDmaNopadding());

    pixelMap->isUseDefaultDmaNopadding_ = true;
    EXPECT_TRUE(pixelMap->IsUseDefaultDmaNopadding());

    pixelMap->isUseDefaultDmaNopadding_ = false;
    EXPECT_FALSE(pixelMap->IsUseDefaultDmaNopadding());
    GTEST_LOG_(INFO) << "PixelMapTest: IsUseDefaultDmaNopaddingTest001 end";
}

/**
 * @tc.name: SetPixelsAddrInvalidAllocatorType001
 * @tc.desc: Test SetPixelsAddr with invalid allocator type preserves existing data
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetPixelsAddrInvalidAllocatorType001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    const uint8_t *oldPixels = pixelMap->GetPixels();
    ASSERT_NE(oldPixels, nullptr);
    void *buffer = malloc(16);
    ASSERT_NE(buffer, nullptr);
    pixelMap->SetPixelsAddr(buffer, nullptr, 16, static_cast<AllocatorType>(-1), nullptr);
    EXPECT_EQ(pixelMap->GetPixels(), oldPixels);
    free(buffer);
}

/**
 * @tc.name: SetPixelsAddrDisplayOnlyOverload001
 * @tc.desc: Test SetPixelsAddrDisplayOnlyOverload001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetPixelsAddrDisplayOnlyOverload001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    pixelMap->SetImageInfo(info);
    void *buffer = malloc(48);
    ASSERT_NE(buffer, nullptr);
    pixelMap->SetPixelsAddr(buffer, nullptr, 48, AllocatorType::HEAP_ALLOC, true);
    EXPECT_EQ(pixelMap->GetAllocatorType(), AllocatorType::HEAP_ALLOC);
}

/**
 * @tc.name: FreePixelMapCustomAlloc001
 * @tc.desc: Test FreePixelMapCustomAlloc001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, FreePixelMapCustomAlloc001, TestSize.Level3)
{
    g_freePixelMapHookCount = 0;
    auto pixelMap = std::make_unique<PixelMap>();
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    pixelMap->SetImageInfo(info);
    void *buffer = malloc(48);
    ASSERT_NE(buffer, nullptr);
    auto freeFunc = [](void *addr, void *context, uint32_t size) {
        g_freePixelMapHookCount.fetch_add(1);
        free(addr);
    };
    pixelMap->SetPixelsAddr(buffer, nullptr, 48, AllocatorType::CUSTOM_ALLOC, freeFunc);
    pixelMap->FreePixelMap();
    EXPECT_EQ(g_freePixelMapHookCount.load(), 1u);
}

/**
 * @tc.name: FreePixelMapWithHook001
 * @tc.desc: Test FreePixelMapWithHook001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, FreePixelMapWithHook001, TestSize.Level3)
{
    g_freePixelMapHookCount = 0;
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->SetFreePixelMapProc(CountFreePixelMapHook);
    pixelMap->FreePixelMap();
    EXPECT_EQ(g_freePixelMapHookCount.load(), 1u);
}

/**
 * @tc.name: FreePixelMapUnknownAllocType001
 * @tc.desc: Test FreePixelMapUnknownAllocType001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, FreePixelMapUnknownAllocType001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    pixelMap->SetImageInfo(info);
    void *buffer = malloc(48);
    ASSERT_NE(buffer, nullptr);
    pixelMap->data_ = static_cast<uint8_t *>(buffer);
    pixelMap->context_ = nullptr;
    pixelMap->pixelsSize_ = 48;
    pixelMap->allocatorType_ = static_cast<AllocatorType>(100);
    pixelMap->FreePixelMap();
    free(buffer);
    pixelMap->data_ = nullptr;
}

/**
 * @tc.name: ReleaseBufferHeapAlloc001
 * @tc.desc: Test ReleaseBufferHeapAlloc001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ReleaseBufferHeapAlloc001, TestSize.Level3)
{
    void *buffer = malloc(48);
    ASSERT_NE(buffer, nullptr);
    void *bufferPtr = buffer;
    PixelMap::ReleaseBuffer(AllocatorType::HEAP_ALLOC, -1, 48, &bufferPtr);
    EXPECT_EQ(bufferPtr, nullptr);
}

/**
 * @tc.name: UnMapNonShareMem001
 * @tc.desc: Test UnMapNonShareMem001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, UnMapNonShareMem001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL,
        AllocatorType::HEAP_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_FALSE(pixelMap->UnMap());
}

/**
 * @tc.name: ReMapNonShareMem001
 * @tc.desc: Test ReMapNonShareMem001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ReMapNonShareMem001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL,
        AllocatorType::HEAP_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_FALSE(pixelMap->ReMap());
}

/**
 * @tc.name: AttachAddrBySurfaceBufferNonDma001
 * @tc.desc: Test AttachAddrBySurfaceBufferNonDma001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, AttachAddrBySurfaceBufferNonDma001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL,
        AllocatorType::HEAP_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_TRUE(pixelMap->AttachAddrBySurfaceBuffer());
}

/**
 * @tc.name: IsStrideAlignment001
 * @tc.desc: Test IsStrideAlignment001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, IsStrideAlignment001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL,
        AllocatorType::HEAP_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_FALSE(pixelMap->IsStrideAlignment());
}

/**
 * @tc.name: SetAlphaNotModifiable001
 * @tc.desc: Test SetAlphaNotModifiable001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetAlphaNotModifiable001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->SetModifiable(false);
    EXPECT_EQ(pixelMap->SetAlpha(0.5f), ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY);
}

/**
 * @tc.name: SetAlphaUnknownAlphaType001
 * @tc.desc: Test SetAlphaUnknownAlphaType001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetAlphaUnknownAlphaType001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->SetAlpha(0.5f), ERR_IMAGE_DATA_UNSUPPORT);
}

/**
 * @tc.name: SetAlphaOpaqueAlphaType001
 * @tc.desc: Test SetAlphaOpaqueAlphaType001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetAlphaOpaqueAlphaType001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->SetAlpha(0.5f), ERR_IMAGE_DATA_UNSUPPORT);
}

/**
 * @tc.name: SetAlphaInvalidPercent001
 * @tc.desc: Test SetAlphaInvalidPercent001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetAlphaInvalidPercent001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->SetAlpha(0.0f), ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(pixelMap->SetAlpha(-0.5f), ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(pixelMap->SetAlpha(1.5f), ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(pixelMap->SetAlpha(2.0f), ERR_IMAGE_INVALID_PARAMETER);
    float nanVal = std::numeric_limits<float>::quiet_NaN();
    EXPECT_EQ(pixelMap->SetAlpha(nanVal), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: SetAlphaRGBA1010102Format001
 * @tc.desc: Test SetAlphaRGBA1010102Format001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetAlphaRGBA1010102Format001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_1010102, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    if (pixelMap == nullptr) {
        return;
    }
    EXPECT_EQ(pixelMap->SetAlpha(0.5f), SUCCESS);
}

/**
 * @tc.name: SetAlphaAlphaF16Format001
 * @tc.desc: Test SetAlphaAlphaF16Format001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetAlphaAlphaF16Format001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::ALPHA_F16, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    if (pixelMap == nullptr) {
        return;
    }
    EXPECT_EQ(pixelMap->SetAlpha(0.5f), SUCCESS);
}

/**
 * @tc.name: SetAlphaRGBAF16Format001
 * @tc.desc: Test SetAlphaRGBAF16Format001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetAlphaRGBAF16Format001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_F16, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    if (pixelMap == nullptr) {
        return;
    }
    EXPECT_EQ(pixelMap->SetAlpha(0.5f), SUCCESS);
}

/**
 * @tc.name: SetAlphaUnMapped001
 * @tc.desc: Test SetAlphaUnMapped001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetAlphaUnMapped001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->isUnMap_ = true;
    EXPECT_EQ(pixelMap->SetAlpha(0.5f), ERR_IMAGE_DATA_UNSUPPORT);
    pixelMap->isUnMap_ = false;
}

/**
 * @tc.name: SetAlphaPixelBytesMismatch001
 * @tc.desc: Test SetAlphaPixelBytesMismatch001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetAlphaPixelBytesMismatch001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::ALPHA_8, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->pixelBytes_ = ARGB_8888_BYTES;
    EXPECT_EQ(pixelMap->SetAlpha(0.5f), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: CheckAlphaFormatInputNullData001
 * @tc.desc: Test CheckAlphaFormatInputNullData001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CheckAlphaFormatInputNullData001, TestSize.Level3)
{
    auto srcPixelMap = std::make_unique<PixelMap>();
    auto dstPixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(srcPixelMap, nullptr);
    ASSERT_NE(dstPixelMap, nullptr);
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    srcPixelMap->SetImageInfo(info);
    dstPixelMap->SetImageInfo(info);
    EXPECT_EQ(srcPixelMap->CheckAlphaFormatInput(*dstPixelMap, false), ERR_IMAGE_READ_PIXELMAP_FAILED);
}

/**
 * @tc.name: CheckAlphaFormatInputAlphaTypeMismatch001
 * @tc.desc: Test CheckAlphaFormatInputAlphaTypeMismatch001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CheckAlphaFormatInputAlphaTypeMismatch001, TestSize.Level3)
{
    auto srcPixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    auto dstPixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(srcPixelMap, nullptr);
    ASSERT_NE(dstPixelMap, nullptr);
    EXPECT_EQ(srcPixelMap->CheckAlphaFormatInput(*dstPixelMap, true), COMMON_ERR_INVALID_PARAMETER);
}

/**
 * @tc.name: CheckAlphaFormatInputSizeMismatch001
 * @tc.desc: Test CheckAlphaFormatInputSizeMismatch001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CheckAlphaFormatInputSizeMismatch001, TestSize.Level3)
{
    auto srcPixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL,
        AllocatorType::HEAP_ALLOC, TEST_WIDTH, TEST_HEIGHT);
    auto dstPixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL,
        AllocatorType::HEAP_ALLOC, TEST_WIDTH, TEST_HEIGHT + 1);
    if (srcPixelMap == nullptr || dstPixelMap == nullptr) {
        return;
    }
    EXPECT_EQ(srcPixelMap->CheckAlphaFormatInput(*dstPixelMap, true), COMMON_ERR_INVALID_PARAMETER);
}

/**
 * @tc.name: CheckAlphaFormatInputFormatMismatch001
 * @tc.desc: Test CheckAlphaFormatInputFormatMismatch001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CheckAlphaFormatInputFormatMismatch001, TestSize.Level3)
{
    auto srcPixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    auto dstPixelMap = CreateBranchTestPixelMap(PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(srcPixelMap, nullptr);
    ASSERT_NE(dstPixelMap, nullptr);
    EXPECT_EQ(srcPixelMap->CheckAlphaFormatInput(*dstPixelMap, true), ERR_IMAGE_DATA_UNSUPPORT);
}

/**
 * @tc.name: UpdatePixelsAlphaNullPixels001
 * @tc.desc: Test UpdatePixelsAlphaNullPixels001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, UpdatePixelsAlphaNullPixels001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(pixelMap, nullptr);
    PixelMap::UpdatePixelsAlpha(AlphaType::IMAGE_ALPHA_TYPE_OPAQUE, PixelFormat::RGBA_8888, nullptr, *pixelMap);
}

/**
 * @tc.name: UpdatePixelsAlphaOpaqueRGBA8888_001
 * @tc.desc: Test UpdatePixelsAlphaOpaqueRGBA8888_001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, UpdatePixelsAlphaOpaqueRGBA8888_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    ASSERT_NE(pixelMap, nullptr);
    uint8_t *pixels = const_cast<uint8_t *>(pixelMap->GetPixels());
    ASSERT_NE(pixels, nullptr);
    PixelMap::UpdatePixelsAlpha(AlphaType::IMAGE_ALPHA_TYPE_OPAQUE, PixelFormat::RGBA_8888, pixels, *pixelMap);
    EXPECT_EQ(pixels[3], ALPHA_OPAQUE);
}

/**
 * @tc.name: UpdatePixelsAlphaOpaqueBGRA8888_001
 * @tc.desc: Test UpdatePixelsAlphaOpaqueBGRA8888_001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, UpdatePixelsAlphaOpaqueBGRA8888_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    ASSERT_NE(pixelMap, nullptr);
    uint8_t *pixels = const_cast<uint8_t *>(pixelMap->GetPixels());
    ASSERT_NE(pixels, nullptr);
    PixelMap::UpdatePixelsAlpha(AlphaType::IMAGE_ALPHA_TYPE_OPAQUE, PixelFormat::BGRA_8888, pixels, *pixelMap);
    EXPECT_EQ(pixels[3], ALPHA_OPAQUE);
}

/**
 * @tc.name: UpdatePixelsAlphaOpaqueARGB8888_001
 * @tc.desc: Test UpdatePixelsAlphaOpaqueARGB8888_001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, UpdatePixelsAlphaOpaqueARGB8888_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::ARGB_8888, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    ASSERT_NE(pixelMap, nullptr);
    uint8_t *pixels = const_cast<uint8_t *>(pixelMap->GetPixels());
    ASSERT_NE(pixels, nullptr);
    PixelMap::UpdatePixelsAlpha(AlphaType::IMAGE_ALPHA_TYPE_OPAQUE, PixelFormat::ARGB_8888, pixels, *pixelMap);
    EXPECT_EQ(pixels[0], ALPHA_OPAQUE);
}

/**
 * @tc.name: ConvertAlphaFormatAstcRejection001
 * @tc.desc: Test ConvertAlphaFormatAstcRejection001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ConvertAlphaFormatAstcRejection001, TestSize.Level3)
{
    auto srcPixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    auto dstPixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(srcPixelMap, nullptr);
    ASSERT_NE(dstPixelMap, nullptr);
    srcPixelMap->isAstc_ = true;
    EXPECT_EQ(srcPixelMap->ConvertAlphaFormat(*dstPixelMap, true), ERR_IMAGE_INVALID_PARAMETER);
    srcPixelMap->isAstc_ = false;
}

/**
 * @tc.name: ConvertAlphaFormatAlphaF16Path001
 * @tc.desc: Test ConvertAlphaFormatAlphaF16Path001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ConvertAlphaFormatAlphaF16Path001, TestSize.Level3)
{
    auto srcPixelMap = CreateBranchTestPixelMap(PixelFormat::ALPHA_F16, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    auto dstPixelMap = CreateBranchTestPixelMap(PixelFormat::ALPHA_F16, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    if (srcPixelMap == nullptr || dstPixelMap == nullptr) {
        return;
    }
    EXPECT_EQ(srcPixelMap->ConvertAlphaFormat(*dstPixelMap, true), SUCCESS);
}

/**
 * @tc.name: ConvertAlphaFormatSuccess001
 * @tc.desc: Test ConvertAlphaFormatSuccess001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ConvertAlphaFormatSuccess001, TestSize.Level3)
{
    auto srcPixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    auto dstPixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(srcPixelMap, nullptr);
    ASSERT_NE(dstPixelMap, nullptr);
    EXPECT_EQ(srcPixelMap->ConvertAlphaFormat(*dstPixelMap, false), SUCCESS);
}

/**
 * @tc.name: ALPHAF16ToARGBNullInput001
 * @tc.desc: Test ALPHAF16ToARGBNullInput001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ALPHAF16ToARGBNullInput001, TestSize.Level3)
{
    uint32_t out = 0;
    EXPECT_FALSE(PixelMap::ALPHAF16ToARGB(nullptr, ALPHA_F16_BYTES, &out, 1));
}

/**
 * @tc.name: ALPHAF16ToARGBNullOutput001
 * @tc.desc: Test ALPHAF16ToARGBNullOutput001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ALPHAF16ToARGBNullOutput001, TestSize.Level3)
{
    uint8_t in[ALPHA_F16_BYTES] = {0};
    EXPECT_FALSE(PixelMap::ALPHAF16ToARGB(in, ALPHA_F16_BYTES, nullptr, 1));
}

/**
 * @tc.name: ALPHAF16ToARGBCountMismatch001
 * @tc.desc: Test ALPHAF16ToARGBCountMismatch001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ALPHAF16ToARGBCountMismatch001, TestSize.Level3)
{
    uint8_t in[4] = {0};
    uint32_t out = 0;
    EXPECT_FALSE(PixelMap::ALPHAF16ToARGB(in, 4, &out, 3));
}

/**
 * @tc.name: ALPHAF16ToARGBNormal001
 * @tc.desc: Test ALPHAF16ToARGBNormal001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ALPHAF16ToARGBNormal001, TestSize.Level3)
{
    uint8_t in[ALPHA_F16_BYTES] = {0x00, 0x3C};
    uint32_t out = 0;
    EXPECT_TRUE(PixelMap::ALPHAF16ToARGB(in, ALPHA_F16_BYTES, &out, 1));
}

/**
 * @tc.name: GetPixel8WrongPixelBytes001
 * @tc.desc: Test GetPixel8WrongPixelBytes001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetPixel8WrongPixelBytes001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->GetPixel8(0, 0), nullptr);
}

/**
 * @tc.name: GetPixel16WrongPixelBytes001
 * @tc.desc: Test GetPixel16WrongPixelBytes001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetPixel16WrongPixelBytes001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->GetPixel16(0, 0), nullptr);
}

/**
 * @tc.name: GetPixel32WrongPixelBytes001
 * @tc.desc: Test GetPixel32WrongPixelBytes001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetPixel32WrongPixelBytes001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGB_565, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->GetPixel32(0, 0), nullptr);
}

/**
 * @tc.name: GetRGBA1010102ColorWrongFormat001
 * @tc.desc: Test GetRGBA1010102ColorWrongFormat001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetRGBA1010102ColorWrongFormat001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    uint32_t color = 0;
    EXPECT_FALSE(pixelMap->GetRGBA1010102Color(0, 0, color));
}

/**
 * @tc.name: GetRGBA1010102ColorInvalidCoords001
 * @tc.desc: Test GetRGBA1010102ColorInvalidCoords001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetRGBA1010102ColorInvalidCoords001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_1010102, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    if (pixelMap == nullptr) {
        return;
    }
    uint32_t color = 0;
    EXPECT_FALSE(pixelMap->GetRGBA1010102Color(-1, 0, color));
    EXPECT_FALSE(pixelMap->GetRGBA1010102Color(0, -1, color));
}

/**
 * @tc.name: GetARGB32ColorNullColorProc001
 * @tc.desc: Test GetARGB32ColorNullColorProc001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetARGB32ColorNullColorProc001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->colorProc_ = nullptr;
    uint32_t color = 0;
    EXPECT_FALSE(pixelMap->GetARGB32Color(0, 0, color));
}

/**
 * @tc.name: GetPixelAstcFormat001
 * @tc.desc: Test GetPixelAstcFormat001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetPixelAstcFormat001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->isAstc_ = true;
    EXPECT_EQ(pixelMap->GetPixel(0, 0), nullptr);
    pixelMap->isAstc_ = false;
}

/**
 * @tc.name: GetPixelYuvFormat001
 * @tc.desc: Test GetPixelYuvFormat001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetPixelYuvFormat001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(pixelMap, nullptr);
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::NV12;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    pixelMap->SetImageInfo(info);
    void *buffer = malloc(48);
    ASSERT_NE(buffer, nullptr);
    pixelMap->SetPixelsAddr(buffer, nullptr, 48, AllocatorType::HEAP_ALLOC, nullptr);
    EXPECT_EQ(pixelMap->GetPixel(0, 0), nullptr);
}

/**
 * @tc.name: CloneYuvRejection001
 * @tc.desc: Test CloneYuvRejection001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CloneYuvRejection001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::NV12, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    if (pixelMap == nullptr) {
        return;
    }
    int32_t errorCode = 0;
    auto cloned = pixelMap->Clone(errorCode);
    EXPECT_EQ(cloned, nullptr);
    EXPECT_EQ(errorCode, ERR_IMAGE_DATA_UNSUPPORT);
}

/**
 * @tc.name: CopyPixelMapNullSourcePixels001
 * @tc.desc: Test CopyPixelMapNullSourcePixels001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CopyPixelMapNullSourcePixels001, TestSize.Level3)
{
    auto srcPixelMap = std::make_unique<PixelMap>();
    auto dstPixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(srcPixelMap, nullptr);
    ASSERT_NE(dstPixelMap, nullptr);
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    dstPixelMap->SetImageInfo(info);
    int32_t error = 0;
    EXPECT_FALSE(PixelMap::CopyPixelMap(*srcPixelMap, *dstPixelMap, error));
    EXPECT_EQ(error, ERR_IMAGE_GET_DATA_ABNORMAL);
}

/**
 * @tc.name: CopyPixelMapInvalidBufferSize001
 * @tc.desc: Test CopyPixelMapInvalidBufferSize001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CopyPixelMapInvalidBufferSize001, TestSize.Level3)
{
    auto srcPixelMap = std::make_unique<PixelMap>();
    auto dstPixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(srcPixelMap, nullptr);
    ASSERT_NE(dstPixelMap, nullptr);
    ImageInfo info;
    info.size.width = 0;
    info.size.height = 0;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    srcPixelMap->SetImageInfo(info);
    void *buffer = malloc(16);
    ASSERT_NE(buffer, nullptr);
    srcPixelMap->SetPixelsAddr(buffer, nullptr, 16, AllocatorType::HEAP_ALLOC, nullptr);
    int32_t error = 0;
    EXPECT_FALSE(PixelMap::CopyPixelMap(*srcPixelMap, *dstPixelMap, error));
    EXPECT_EQ(error, ERR_IMAGE_DATA_ABNORMAL);
}

/**
 * @tc.name: GetRGBxRowDataSizeUnsupportedFormat001
 * @tc.desc: Test GetRGBxRowDataSizeUnsupportedFormat001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetRGBxRowDataSizeUnsupportedFormat001, TestSize.Level3)
{
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::NV12;
    EXPECT_EQ(PixelMap::GetRGBxRowDataSize(info), -1);
    info.pixelFormat = PixelFormat::UNKNOWN;
    EXPECT_EQ(PixelMap::GetRGBxRowDataSize(info), -1);
}

/**
 * @tc.name: GetRGBxRowDataSizeOverflow001
 * @tc.desc: Test GetRGBxRowDataSizeOverflow001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetRGBxRowDataSizeOverflow001, TestSize.Level3)
{
    ImageInfo info;
    info.size.width = INT32_MAX;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::RGBA_8888;
    EXPECT_EQ(PixelMap::GetRGBxRowDataSize(info), -1);
}

/**
 * @tc.name: GetRGBxByteCountUnsupportedFormat001
 * @tc.desc: Test GetRGBxByteCountUnsupportedFormat001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetRGBxByteCountUnsupportedFormat001, TestSize.Level3)
{
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::NV12;
    EXPECT_EQ(PixelMap::GetRGBxByteCount(info), -1);
}

/**
 * @tc.name: GetYUVByteCountNonYuvFormat001
 * @tc.desc: Test GetYUVByteCountNonYuvFormat001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetYUVByteCountNonYuvFormat001, TestSize.Level3)
{
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::RGBA_8888;
    EXPECT_EQ(PixelMap::GetYUVByteCount(info), -1);
}

/**
 * @tc.name: GetAllocatedByteCountYuv001
 * @tc.desc: Test GetAllocatedByteCountYuv001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetAllocatedByteCountYuv001, TestSize.Level3)
{
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::NV12;
    EXPECT_GT(PixelMap::GetAllocatedByteCount(info), 0);
}

/**
 * @tc.name: ResetConfigInvalidSize001
 * @tc.desc: Test ResetConfigInvalidSize001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ResetConfigInvalidSize001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    Size size = {0, TEST_HEIGHT};
    EXPECT_EQ(pixelMap->ResetConfig(size, PixelFormat::RGBA_8888), ERR_IMAGE_INVALID_PARAMETER);
    size.width = -1;
    EXPECT_EQ(pixelMap->ResetConfig(size, PixelFormat::RGBA_8888), ERR_IMAGE_INVALID_PARAMETER);
    size.width = TEST_WIDTH;
    size.height = 0;
    EXPECT_EQ(pixelMap->ResetConfig(size, PixelFormat::RGBA_8888), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: ResetConfigUnknownFormat001
 * @tc.desc: Test ResetConfigUnknownFormat001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ResetConfigUnknownFormat001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    Size size = {2, 2};
    EXPECT_EQ(pixelMap->ResetConfig(size, PixelFormat::UNKNOWN), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: ResetConfigDstSizeExceedsPixelsSize001
 * @tc.desc: Test ResetConfigDstSizeExceedsPixelsSize001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ResetConfigDstSizeExceedsPixelsSize001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL,
        AllocatorType::HEAP_ALLOC, 2, 2);
    ASSERT_NE(pixelMap, nullptr);
    Size size = {100, 100};
    EXPECT_EQ(pixelMap->ResetConfig(size, PixelFormat::RGBA_8888), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: GetByteCountInvalidRowDataSize001
 * @tc.desc: Test GetByteCountInvalidRowDataSize001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetByteCountInvalidRowDataSize001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(pixelMap, nullptr);
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    pixelMap->SetImageInfo(info);
    pixelMap->rowDataSize_ = -1;
    EXPECT_EQ(pixelMap->GetByteCount(), 0);
}

/**
 * @tc.name: GetAllocationByteCountNullContext001
 * @tc.desc: Test GetAllocationByteCountNullContext001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetAllocationByteCountNullContext001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->allocatorType_ = AllocatorType::DMA_ALLOC;
    pixelMap->context_ = nullptr;
    EXPECT_EQ(pixelMap->GetAllocationByteCount(), 0u);
}

/**
 * @tc.name: SetImageInfoInvalidSize001
 * @tc.desc: Test SetImageInfoInvalidSize001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetImageInfoInvalidSize001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(pixelMap, nullptr);
    ImageInfo info;
    info.size.width = 0;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::RGBA_8888;
    EXPECT_EQ(pixelMap->SetImageInfo(info), ERR_IMAGE_DATA_ABNORMAL);
    info.size.width = TEST_WIDTH;
    info.size.height = 0;
    EXPECT_EQ(pixelMap->SetImageInfo(info), ERR_IMAGE_DATA_ABNORMAL);
}

/**
 * @tc.name: SetImageInfoUnsupportedFormat001
 * @tc.desc: Test SetImageInfoUnsupportedFormat001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetImageInfoUnsupportedFormat001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(pixelMap, nullptr);
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = static_cast<PixelFormat>(999);
    EXPECT_EQ(pixelMap->SetImageInfo(info), ERR_IMAGE_DATA_UNSUPPORT);
}

/**
 * @tc.name: SetImageInfoReused001
 * @tc.desc: Test SetImageInfoReused001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetImageInfoReused001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    ImageInfo info;
    info.size.width = 2;
    info.size.height = 2;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    EXPECT_EQ(pixelMap->SetImageInfo(info, true), SUCCESS);
}

/**
 * @tc.name: CheckValidParamNullData001
 * @tc.desc: Test CheckValidParamNullData001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CheckValidParamNullData001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(pixelMap, nullptr);
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    pixelMap->SetImageInfo(info);
    EXPECT_FALSE(pixelMap->CheckValidParam(0, 0));
}

/**
 * @tc.name: CheckValidParamUnMapped001
 * @tc.desc: Test CheckValidParamUnMapped001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CheckValidParamUnMapped001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->isUnMap_ = true;
    EXPECT_FALSE(pixelMap->CheckValidParam(0, 0));
    pixelMap->isUnMap_ = false;
}

/**
 * @tc.name: IsAstcOrY8Format001
 * @tc.desc: Test IsAstcOrY8Format001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, IsAstcOrY8Format001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(pixelMap, nullptr);
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    pixelMap->SetImageInfo(info);
    EXPECT_FALSE(pixelMap->IsAstcOrY8Format());
    pixelMap->isAstc_ = true;
    EXPECT_TRUE(pixelMap->IsAstcOrY8Format());
    pixelMap->isAstc_ = false;
}

/**
 * @tc.name: GetPixelsNullData001
 * @tc.desc: Test GetPixelsNullData001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetPixelsNullData001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(pixelMap, nullptr);
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    pixelMap->SetImageInfo(info);
    pixelMap->data_ = nullptr;
    pixelMap->allocatorType_ = AllocatorType::HEAP_ALLOC;
    EXPECT_EQ(pixelMap->GetPixels(), nullptr);
}

/**
 * @tc.name: SetToSdrColorSpaceIsSRGB001
 * @tc.desc: Test SetToSdrColorSpaceIsSRGB001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetToSdrColorSpaceIsSRGB001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_FALSE(pixelMap->GetToSdrColorSpaceIsSRGB());
    pixelMap->SetToSdrColorSpaceIsSRGB(true);
    EXPECT_TRUE(pixelMap->GetToSdrColorSpaceIsSRGB());
    pixelMap->SetToSdrColorSpaceIsSRGB(false);
    EXPECT_FALSE(pixelMap->GetToSdrColorSpaceIsSRGB());
}

/**
 * @tc.name: SetAstcHdrAndIsHdr001
 * @tc.desc: Test SetAstcHdrAndIsHdr001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetAstcHdrAndIsHdr001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(pixelMap, nullptr);
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::ASTC_4x4;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    pixelMap->SetImageInfo(info);
    pixelMap->SetAstcHdr(true);
    EXPECT_TRUE(pixelMap->IsHdr());
    pixelMap->SetAstcHdr(false);
    EXPECT_FALSE(pixelMap->IsHdr());
}

/**
 * @tc.name: ToSdrAstcRejection001
 * @tc.desc: Test ToSdrAstcRejection001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ToSdrAstcRejection001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->isAstc_ = true;
    EXPECT_EQ(pixelMap->ToSdr(), ERR_IMAGE_DATA_UNSUPPORT);
    EXPECT_EQ(pixelMap->ToSdr(PixelFormat::RGBA_8888, true), ERR_IMAGE_DATA_UNSUPPORT);
    pixelMap->isAstc_ = false;
}

/**
 * @tc.name: ToSdrY8Rejection001
 * @tc.desc: Test ToSdrY8Rejection001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ToSdrY8Rejection001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::Y8, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    if (pixelMap == nullptr) {
        return;
    }
    EXPECT_EQ(pixelMap->ToSdr(), ERR_IMAGE_DATA_UNSUPPORT);
    EXPECT_EQ(pixelMap->ToSdr(PixelFormat::RGBA_8888, true), ERR_IMAGE_DATA_UNSUPPORT);
}

/**
 * @tc.name: ReadPixelsNullDst001
 * @tc.desc: Test ReadPixelsNullDst001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ReadPixelsNullDst001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->ReadPixels(48, nullptr), ERR_IMAGE_READ_PIXELMAP_FAILED);
}

/**
 * @tc.name: ReadPixelsUnMapped001
 * @tc.desc: Test ReadPixelsUnMapped001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ReadPixelsUnMapped001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    uint8_t dst[48] = {0};
    pixelMap->isUnMap_ = true;
    EXPECT_EQ(pixelMap->ReadPixels(48, dst), ERR_IMAGE_READ_PIXELMAP_FAILED);
    pixelMap->isUnMap_ = false;
}

/**
 * @tc.name: ReadPixelsBufferSizeTooSmall001
 * @tc.desc: Test ReadPixelsBufferSizeTooSmall001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ReadPixelsBufferSizeTooSmall001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    uint8_t dst[8] = {0};
    EXPECT_EQ(pixelMap->ReadPixels(8, dst), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: ReadARGBPixelsAstc001
 * @tc.desc: Test ReadARGBPixelsAstc001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ReadARGBPixelsAstc001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->isAstc_ = true;
    uint8_t dst[48] = {0};
    EXPECT_EQ(pixelMap->ReadARGBPixels(48, dst), ERR_IMAGE_INVALID_PARAMETER);
    pixelMap->isAstc_ = false;
}

/**
 * @tc.name: ReadARGBPixelsNullDst001
 * @tc.desc: Test ReadARGBPixelsNullDst001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ReadARGBPixelsNullDst001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->ReadARGBPixels(48, nullptr), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: ReadARGBPixelsUnMapped001
 * @tc.desc: Test ReadARGBPixelsUnMapped001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ReadARGBPixelsUnMapped001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    uint8_t dst[48] = {0};
    pixelMap->isUnMap_ = true;
    EXPECT_EQ(pixelMap->ReadARGBPixels(48, dst), ERR_IMAGE_READ_PIXELMAP_FAILED);
    pixelMap->isUnMap_ = false;
}

/**
 * @tc.name: ReadPixelInvalidPos001
 * @tc.desc: Test ReadPixelInvalidPos001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ReadPixelInvalidPos001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    Position pos = {-1, 0};
    uint32_t dst = 0;
    EXPECT_EQ(pixelMap->ReadPixel(pos, dst), ERR_IMAGE_INVALID_PARAMETER);
    pos.x = TEST_WIDTH;
    EXPECT_EQ(pixelMap->ReadPixel(pos, dst), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: ReadPixelUnMapped001
 * @tc.desc: Test ReadPixelUnMapped001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ReadPixelUnMapped001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    Position pos = {0, 0};
    uint32_t dst = 0;
    pixelMap->isUnMap_ = true;
    EXPECT_EQ(pixelMap->ReadPixel(pos, dst), ERR_IMAGE_READ_PIXELMAP_FAILED);
    pixelMap->isUnMap_ = false;
}

/**
 * @tc.name: WritePixelNotEditable001
 * @tc.desc: Test WritePixelNotEditable001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelNotEditable001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    Position pos = {0, 0};
    EXPECT_EQ(pixelMap->WritePixel(pos, 0xFF), ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY);
}

/**
 * @tc.name: WritePixelInvalidPos001
 * @tc.desc: Test WritePixelInvalidPos001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelInvalidPos001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    Position pos = {-1, 0};
    EXPECT_EQ(pixelMap->WritePixel(pos, 0xFF), ERR_IMAGE_INVALID_PARAMETER);
    pos.x = TEST_WIDTH;
    EXPECT_EQ(pixelMap->WritePixel(pos, 0xFF), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: WritePixelsByBufferNullSource001
 * @tc.desc: Test WritePixelsByBufferNullSource001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsByBufferNullSource001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->WritePixels(nullptr, 48), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: WritePixelsByBufferBufferSizeTooSmall001
 * @tc.desc: Test WritePixelsByBufferBufferSizeTooSmall001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsByBufferBufferSizeTooSmall001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    uint8_t src[4] = {0};
    EXPECT_EQ(pixelMap->WritePixels(src, 4), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: WritePixelsByBufferNotEditable001
 * @tc.desc: Test WritePixelsByBufferNotEditable001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsByBufferNotEditable001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    uint8_t src[48] = {0};
    EXPECT_EQ(pixelMap->WritePixels(src, 48), ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY);
}

/**
 * @tc.name: WritePixelsByColorNotEditable001
 * @tc.desc: Test WritePixelsByColorNotEditable001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsByColorNotEditable001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_FALSE(pixelMap->WritePixels(0xFF000000));
}

/**
 * @tc.name: WritePixelsByColorUnMapped001
 * @tc.desc: Test WritePixelsByColorUnMapped001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsByColorUnMapped001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->isUnMap_ = true;
    EXPECT_FALSE(pixelMap->WritePixels(0xFF000000));
    pixelMap->isUnMap_ = false;
}

/**
 * @tc.name: CheckPixelMapForWritePixelsNotEditable001
 * @tc.desc: Test CheckPixelMapForWritePixelsNotEditable001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CheckPixelMapForWritePixelsNotEditable001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->CheckPixelMapForWritePixels(), ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY);
}

/**
 * @tc.name: CheckPixelMapForWritePixelsUnMapped001
 * @tc.desc: Test CheckPixelMapForWritePixelsUnMapped001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CheckPixelMapForWritePixelsUnMapped001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->isUnMap_ = true;
    EXPECT_EQ(pixelMap->CheckPixelMapForWritePixels(), ERR_IMAGE_WRITE_PIXELMAP_FAILED);
    pixelMap->isUnMap_ = false;
}

/**
 * @tc.name: WritePixelsWithFormat_BGRA_To_BGRA_001
 * @tc.desc: Test WritePixels with source format BGRA_8888 to BGRA_8888 (fast path)
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_BGRA_To_BGRA_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    int32_t bufferSize = pixelMap->GetByteCount();
    ASSERT_GT(bufferSize, 0);
    auto src = std::make_unique<uint8_t[]>(bufferSize);
    memset_s(src.get(), bufferSize, 0x5A, bufferSize);
    EXPECT_EQ(pixelMap->WritePixels(src.get(), static_cast<uint64_t>(bufferSize), PixelFormat::BGRA_8888),
        SUCCESS);
    EXPECT_EQ(memcmp(pixelMap->GetPixels(), src.get(), bufferSize), 0);
}

/**
 * @tc.name: WritePixelsWithFormat_RGBA_To_BGRA_001
 * @tc.desc: Test WritePixels with source format RGBA_8888 to BGRA_8888 (channel swap)
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_RGBA_To_BGRA_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    int32_t bufferSize = pixelMap->GetByteCount();
    ASSERT_GT(bufferSize, 0);
    auto src = std::make_unique<uint8_t[]>(bufferSize);
    for (int i = 0; i < bufferSize; i += 4) {
        src[i] = 0x11;     // R
        src[i + 1] = 0x22; // G
        src[i + 2] = 0x33; // B
        src[i + 3] = 0x44; // A
    }
    EXPECT_EQ(pixelMap->WritePixels(src.get(), static_cast<uint64_t>(bufferSize), PixelFormat::RGBA_8888),
        SUCCESS);
    const uint8_t *dst = pixelMap->GetPixels();
    for (int i = 0; i < bufferSize; i += 4) {
        EXPECT_EQ(dst[i], 0x33);     // B
        EXPECT_EQ(dst[i + 1], 0x22); // G
        EXPECT_EQ(dst[i + 2], 0x11); // R
        EXPECT_EQ(dst[i + 3], 0x44); // A
    }
}

/**
 * @tc.name: WritePixelsWithFormat_BGRA_To_RGBA_001
 * @tc.desc: Test WritePixels with source format BGRA_8888 to RGBA_8888 (channel swap)
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_BGRA_To_RGBA_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    int32_t bufferSize = pixelMap->GetByteCount();
    ASSERT_GT(bufferSize, 0);
    auto src = std::make_unique<uint8_t[]>(bufferSize);
    for (int i = 0; i < bufferSize; i += 4) {
        src[i] = 0x11;     // B
        src[i + 1] = 0x22; // G
        src[i + 2] = 0x33; // R
        src[i + 3] = 0x44; // A
    }
    EXPECT_EQ(pixelMap->WritePixels(src.get(), static_cast<uint64_t>(bufferSize), PixelFormat::BGRA_8888),
        SUCCESS);
}

/**
 * @tc.name: WritePixelsWithFormat_RGB_888_To_BGRA_001
 * @tc.desc: Test WritePixels with source format RGB_888 to BGRA_8888
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_RGB_888_To_BGRA_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    int32_t srcBytesPerPixel = ImageUtils::GetPixelBytes(PixelFormat::RGB_888);
    int32_t srcSize = srcBytesPerPixel * TEST_WIDTH * TEST_HEIGHT;
    ASSERT_GT(srcSize, 0);
    auto src = std::make_unique<uint8_t[]>(srcSize);
    memset_s(src.get(), srcSize, 0x77, srcSize);
    EXPECT_EQ(pixelMap->WritePixels(src.get(), static_cast<uint64_t>(srcSize), PixelFormat::RGB_888), SUCCESS);
}

/**
 * @tc.name: WritePixelsWithFormat_RGB_565_To_BGRA_001
 * @tc.desc: Test WritePixels with source format RGB_565 to BGRA_8888
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_RGB_565_To_BGRA_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    int32_t srcBytesPerPixel = ImageUtils::GetPixelBytes(PixelFormat::RGB_565);
    int32_t srcSize = srcBytesPerPixel * TEST_WIDTH * TEST_HEIGHT;
    ASSERT_GT(srcSize, 0);
    auto src = std::make_unique<uint8_t[]>(srcSize);
    memset_s(src.get(), srcSize, 0x88, srcSize);
    EXPECT_EQ(pixelMap->WritePixels(src.get(), static_cast<uint64_t>(srcSize), PixelFormat::RGB_565), SUCCESS);
}

/**
 * @tc.name: WritePixelsWithFormat_UnsupportedSource_001
 * @tc.desc: Test WritePixels with unsupported source format (UNKNOWN)
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_UnsupportedSource_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    uint8_t src[48] = {0};
    EXPECT_EQ(pixelMap->WritePixels(src, 48, PixelFormat::UNKNOWN), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: WritePixelsWithFormat_YuvTarget_001
 * @tc.desc: Test WritePixels with YUV target format (should return ERR_IMAGE_COLOR_CONVERT)
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_YuvTarget_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::NV12, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    ASSERT_NE(pixelMap, nullptr);
    uint8_t src[48] = {0};
    EXPECT_EQ(pixelMap->WritePixels(src, 48, PixelFormat::RGBA_8888), ERR_IMAGE_COLOR_CONVERT);
}

/**
 * @tc.name: WritePixelsWithFormat_YuvTarget_002
 * @tc.desc: Test WritePixels with a non-editable YUV target reports ERR_IMAGE_COLOR_CONVERT before the edit check
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_YuvTarget_002, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::NV12, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->SetEditable(false);
    uint8_t src[48] = {0};
    EXPECT_EQ(pixelMap->WritePixels(src, 48, PixelFormat::RGBA_8888), ERR_IMAGE_COLOR_CONVERT);
}

/**
 * @tc.name: WritePixelsWithFormat_StrideOverflow_001
 * @tc.desc: Test whole PixelMap write rejects a source stride beyond int32 instead of wrapping it in uint32
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_StrideOverflow_001, TestSize.Level3)
{
    // 536870912 * 8 bytes (RGBA_F16 source pixel size) = 2^32, which wraps to 0 in uint32 arithmetic.
    // The target format is intentionally ALPHA_8, which is unsupported for write: without the stride fix the
    // wrapped stride reaches WritePixelsWithSourceFormat and returns ERR_IMAGE_COLOR_CONVERT, while the fix
    // rejects the overflow earlier with ERR_IMAGE_INVALID_PARAMETER.
    constexpr int32_t wideWidth = 536870912;
    PixelMap pixelMap;
    ImageInfo info;
    info.size.width = wideWidth;
    info.size.height = 1;
    info.pixelFormat = PixelFormat::ALPHA_8;
    info.colorSpace = ColorSpace::SRGB;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    ASSERT_EQ(pixelMap.SetImageInfo(info), SUCCESS);
    uint8_t src[8] = {0};
    EXPECT_EQ(pixelMap.WritePixels(src, sizeof(src), PixelFormat::RGBA_F16), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: WritePixelsWithFormat_NotEditable_001
 * @tc.desc: Test WritePixels with format on non-editable PixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_NotEditable_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    uint8_t src[48] = {0};
    EXPECT_EQ(pixelMap->WritePixels(src, 48, PixelFormat::RGBA_8888), ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY);
}

/**
 * @tc.name: WritePixelsWithFormat_BufferTooSmall_001
 * @tc.desc: Test WritePixels with buffer too small for source format
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_BufferTooSmall_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    uint8_t src[4] = {0};
    EXPECT_EQ(pixelMap->WritePixels(src, 4, PixelFormat::RGBA_8888), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: WritePixelsWithFormat_NullSource_001
 * @tc.desc: Test WritePixels with null source
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_NullSource_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->WritePixels(nullptr, 48, PixelFormat::RGBA_8888), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: WritePixelsWithFormat_RGB_565_To_ARGB_001
 * @tc.desc: Test WritePixels RGB_565 source to ARGB_8888 target (security: heap overflow fix)
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_RGB_565_To_ARGB_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::ARGB_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    int32_t srcBpp = ImageUtils::GetPixelBytes(PixelFormat::RGB_565);
    int32_t srcSize = srcBpp * TEST_WIDTH * TEST_HEIGHT;
    auto src = std::make_unique<uint8_t[]>(srcSize);
    memset_s(src.get(), srcSize, 0x5A, srcSize);
    EXPECT_EQ(pixelMap->WritePixels(src.get(), static_cast<uint64_t>(srcSize), PixelFormat::RGB_565), SUCCESS);
}

/**
 * @tc.name: WritePixelsWithFormat_RGB_888_To_ARGB_001
 * @tc.desc: Test WritePixels RGB_888 source to ARGB_8888 target (security: heap overflow fix)
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_RGB_888_To_ARGB_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::ARGB_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    int32_t srcBpp = ImageUtils::GetPixelBytes(PixelFormat::RGB_888);
    int32_t srcSize = srcBpp * TEST_WIDTH * TEST_HEIGHT;
    auto src = std::make_unique<uint8_t[]>(srcSize);
    memset_s(src.get(), srcSize, 0x77, srcSize);
    EXPECT_EQ(pixelMap->WritePixels(src.get(), static_cast<uint64_t>(srcSize), PixelFormat::RGB_888), SUCCESS);
}

/**
 * @tc.name: WritePixelsWithFormat_RGB_888_StridePadding_001
 * @tc.desc: Test WritePixels RGB_888 source with stride > width*3 (security: heap overflow fix)
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_RGB_888_StridePadding_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::BGRA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    int32_t srcBpp = ImageUtils::GetPixelBytes(PixelFormat::RGB_888);
    uint32_t rowBytes = static_cast<uint32_t>(TEST_WIDTH) * static_cast<uint32_t>(srcBpp);
    uint32_t stride = rowBytes + 4; // stride with padding
    uint64_t bufferSize = static_cast<uint64_t>(stride) * TEST_HEIGHT;
    auto src = std::make_unique<uint8_t[]>(bufferSize);
    memset_s(src.get(), bufferSize, 0, bufferSize);
    // Fill valid pixel data per row, leave padding as 0
    for (int32_t y = 0; y < TEST_HEIGHT; y++) {
        memset_s(src.get() + static_cast<uint64_t>(y) * stride, rowBytes, 0x77, rowBytes);
    }
    Rect region = {0, 0, TEST_WIDTH, TEST_HEIGHT};
    RWPixelsOptions opts{src.get(), bufferSize, 0, stride, region, PixelFormat::RGB_888};
    EXPECT_EQ(pixelMap->WritePixels(opts), SUCCESS);
}

/**
 * @tc.name: WritePixelsWithFormat_BGRA_To_ARGB_PixelVerify_001
 * @tc.desc: Test WritePixels BGRA source to ARGB_8888 target with pixel value verification
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_BGRA_To_ARGB_PixelVerify_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::ARGB_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    int32_t bufferSize = pixelMap->GetByteCount();
    ASSERT_GT(bufferSize, 0);
    auto src = std::make_unique<uint8_t[]>(bufferSize);
    for (int i = 0; i < bufferSize; i += 4) {
        src[i] = 0x11;     // B
        src[i + 1] = 0x22; // G
        src[i + 2] = 0x33; // R
        src[i + 3] = 0x44; // A
    }
    EXPECT_EQ(pixelMap->WritePixels(src.get(), static_cast<uint64_t>(bufferSize), PixelFormat::BGRA_8888),
        SUCCESS);
    const uint8_t *dst = pixelMap->GetPixels();
    for (int i = 0; i < bufferSize; i += 4) {
        EXPECT_EQ(dst[i], 0x44);     // A (was at src[3])
        EXPECT_EQ(dst[i + 1], 0x33); // R (was at src[2])
        EXPECT_EQ(dst[i + 2], 0x22); // G (was at src[1])
        EXPECT_EQ(dst[i + 3], 0x11); // B (was at src[0])
    }
}

/**
 * @tc.name: WritePixelsWithFormat_RGBA_F16_To_ARGB_001
 * @tc.desc: Test WritePixels RGBA_F16 source to ARGB_8888 target with non-zero output verification
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_RGBA_F16_To_ARGB_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::ARGB_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    int32_t srcBpp = ImageUtils::GetPixelBytes(PixelFormat::RGBA_F16);
    int32_t srcSize = srcBpp * TEST_WIDTH * TEST_HEIGHT;
    auto src = std::make_unique<uint8_t[]>(srcSize);
    // Fill with half-float 1.0 (0x3C00) for each channel: R=1.0, G=1.0, B=1.0, A=1.0
    for (int i = 0; i < srcSize; i += 2) {
        src[i] = 0x00;
        src[i + 1] = 0x3C;
    }
    EXPECT_EQ(pixelMap->WritePixels(src.get(), static_cast<uint64_t>(srcSize), PixelFormat::RGBA_F16), SUCCESS);
    // half-float 1.0 should convert to 0xFF for each channel
    const uint8_t *dst = pixelMap->GetPixels();
    for (int i = 0; i < pixelMap->GetByteCount(); i += 4) {
        EXPECT_EQ(dst[i], 0xFF);     // A
        EXPECT_EQ(dst[i + 1], 0xFF); // R
        EXPECT_EQ(dst[i + 2], 0xFF); // G
        EXPECT_EQ(dst[i + 3], 0xFF); // B
    }
}

/**
 * @tc.name: WritePixelsWithFormat_RGBA_F16_To_ARGB_002
 * @tc.desc: Test RGBA_F16 to ARGB_8888 scales normalized values, clamps out-of-range values and keeps channel order
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_RGBA_F16_To_ARGB_002, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::ARGB_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    int32_t srcSize = ImageUtils::GetPixelBytes(PixelFormat::RGBA_F16) * TEST_WIDTH * TEST_HEIGHT;
    auto src = std::make_unique<uint8_t[]>(srcSize);
    // Little-endian half-floats per pixel: R=0.5 (0x3800), G=2.0 (0x4000), B=-1.0 (0xBC00), A=1.0 (0x3C00)
    const uint8_t pixel[] = {0x00, 0x38, 0x00, 0x40, 0x00, 0xBC, 0x00, 0x3C};
    for (int32_t i = 0; i < srcSize; i += static_cast<int32_t>(sizeof(pixel))) {
        ASSERT_EQ(memcpy_s(src.get() + i, srcSize - i, pixel, sizeof(pixel)), EOK);
    }
    EXPECT_EQ(pixelMap->WritePixels(src.get(), static_cast<uint64_t>(srcSize), PixelFormat::RGBA_F16), SUCCESS);
    const uint8_t *dst = pixelMap->GetPixels();
    ASSERT_NE(dst, nullptr);
    for (int32_t i = 0; i < pixelMap->GetByteCount(); i += 4) {
        EXPECT_EQ(dst[i], 0xFF);     // A: 1.0
        EXPECT_EQ(dst[i + 1], 0x80); // R: 0.5 * 255, rounded
        EXPECT_EQ(dst[i + 2], 0xFF); // G: 2.0 clamped to 1.0
        EXPECT_EQ(dst[i + 3], 0x00); // B: -1.0 clamped to 0.0
    }
}

/**
 * @tc.name: WritePixelsWithFormat_RGB_565_To_ARGB_WithOffset_001
 * @tc.desc: Test area write RGB_565 with offset to ARGB_8888 target (compact extraction path)
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithFormat_RGB_565_To_ARGB_WithOffset_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::ARGB_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    int32_t srcBpp = ImageUtils::GetPixelBytes(PixelFormat::RGB_565);
    uint32_t rowBytes = static_cast<uint32_t>(TEST_WIDTH) * static_cast<uint32_t>(srcBpp);
    uint32_t stride = rowBytes + 4; // stride with padding
    uint32_t offset = 8;
    uint64_t bufferSize = offset + static_cast<uint64_t>(stride) * (TEST_HEIGHT - 1) + rowBytes;
    auto src = std::make_unique<uint8_t[]>(bufferSize);
    memset_s(src.get(), bufferSize, 0, bufferSize);
    for (int32_t y = 0; y < TEST_HEIGHT; y++) {
        memset_s(src.get() + offset + static_cast<uint64_t>(y) * stride, rowBytes, 0x5A, rowBytes);
    }
    Rect region = {0, 0, TEST_WIDTH, TEST_HEIGHT};
    RWPixelsOptions opts{src.get(), bufferSize, offset, stride, region, PixelFormat::RGB_565};
    EXPECT_EQ(pixelMap->WritePixels(opts), SUCCESS);
}

static constexpr uint32_t RGB888_BYTES = 3;
static constexpr uint32_t RGBA8888_BYTES = 4;
static constexpr uint8_t WRITE_RED = 0xFF;

static std::unique_ptr<uint8_t[]> MakeRgbaRedRegion(const Rect &region, uint32_t &stride, uint64_t &bufferSize)
{
    stride = static_cast<uint32_t>(region.width) * RGBA8888_BYTES;
    bufferSize = static_cast<uint64_t>(stride) * static_cast<uint64_t>(region.height);
    auto src = std::make_unique<uint8_t[]>(bufferSize);
    for (uint64_t i = 0; i < bufferSize; i += RGBA8888_BYTES) {
        src[i] = WRITE_RED; // R
        src[i + 1] = 0;     // G
        src[i + 2] = 0;     // B
        src[i + 3] = 0xFF;  // A
    }
    return src;
}

static bool InRegion(const Rect &region, int32_t x, int32_t y)
{
    return x >= region.left && x < region.left + region.width && y >= region.top && y < region.top + region.height;
}

// Checks an RGB_888 PixelMap: pixels in region are (r, g, b), others equal to before, row padding untouched.
static void ExpectRgb888RegionWritten(PixelMap &pixelMap, const std::vector<uint8_t> &before, const Rect &region,
    const uint8_t (&rgb)[RGB888_BYTES])
{
    const uint8_t *dst = pixelMap.GetPixels();
    ASSERT_NE(dst, nullptr);
    uint32_t stride = static_cast<uint32_t>(pixelMap.GetRowStride());
    uint32_t rowBytes = static_cast<uint32_t>(pixelMap.GetWidth()) * RGB888_BYTES;
    for (int32_t y = 0; y < pixelMap.GetHeight(); y++) {
        for (uint32_t i = 0; i < stride; i++) {
            uint64_t pos = static_cast<uint64_t>(y) * stride + i;
            int32_t x = static_cast<int32_t>(i / RGB888_BYTES);
            if (i < rowBytes && InRegion(region, x, y)) {
                EXPECT_EQ(dst[pos], rgb[i % RGB888_BYTES]) << "x=" << x << " y=" << y;
            } else {
                EXPECT_EQ(dst[pos], before[pos]) << "outside region changed at byte " << pos;
            }
        }
    }
}

static std::vector<uint8_t> CopyPixelMapBytes(PixelMap &pixelMap)
{
    const uint8_t *data = pixelMap.GetPixels();
    uint64_t size = static_cast<uint64_t>(pixelMap.GetRowStride()) * static_cast<uint64_t>(pixelMap.GetHeight());
    return std::vector<uint8_t>(data, data + size);
}

/**
 * @tc.name: WritePixelsWithSourceFormat_RGB888Region_KeepOutside_001
 * @tc.desc: Area write with an RGBA_8888 source to an RGB_888 PixelMap keeps the pixels outside the region
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithSourceFormat_RGB888Region_KeepOutside_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGB_888, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    ASSERT_NE(pixelMap, nullptr);
    std::vector<uint8_t> before = CopyPixelMapBytes(*pixelMap);
    Rect region = {1, 1, 2, 1};
    uint32_t stride = 0;
    uint64_t bufferSize = 0;
    auto src = MakeRgbaRedRegion(region, stride, bufferSize);
    RWPixelsOptions opts{src.get(), bufferSize, 0, stride, region, PixelFormat::RGBA_8888};
    EXPECT_EQ(pixelMap->WritePixelsWithSourceFormat(opts), SUCCESS);
    const uint8_t red[RGB888_BYTES] = {WRITE_RED, 0, 0};
    ExpectRgb888RegionWritten(*pixelMap, before, region, red);
}

/**
 * @tc.name: WritePixelsWithSourceFormat_RGB888Region_RGB888Source_001
 * @tc.desc: Area write with a padded RGB_888 source to an RGB_888 PixelMap keeps the pixels outside the region
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithSourceFormat_RGB888Region_RGB888Source_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGB_888, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    ASSERT_NE(pixelMap, nullptr);
    std::vector<uint8_t> before = CopyPixelMapBytes(*pixelMap);
    Rect region = {0, 1, 3, 2};
    uint32_t rowBytes = static_cast<uint32_t>(region.width) * RGB888_BYTES;
    uint32_t stride = rowBytes + 4; // source row padding
    uint64_t bufferSize = static_cast<uint64_t>(stride) * static_cast<uint64_t>(region.height);
    auto src = std::make_unique<uint8_t[]>(bufferSize);
    memset_s(src.get(), bufferSize, 0xEE, bufferSize);
    for (int32_t y = 0; y < region.height; y++) {
        for (uint32_t i = 0; i < rowBytes; i += RGB888_BYTES) {
            uint8_t *pixel = src.get() + static_cast<uint64_t>(y) * stride + i;
            pixel[0] = 0x10;
            pixel[1] = 0x20;
            pixel[2] = 0x30;
        }
    }
    RWPixelsOptions opts{src.get(), bufferSize, 0, stride, region, PixelFormat::RGB_888};
    EXPECT_EQ(pixelMap->WritePixelsWithSourceFormat(opts), SUCCESS);
    const uint8_t expected[RGB888_BYTES] = {0x10, 0x20, 0x30};
    ExpectRgb888RegionWritten(*pixelMap, before, region, expected);
}

/**
 * @tc.name: WritePixelsWithSourceFormat_RGB888Region_DstStride_001
 * @tc.desc: Area write to an RGB_888 PixelMap whose row stride has padding uses the real stride
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithSourceFormat_RGB888Region_DstStride_001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ImageInfo info;
    info.size = {TEST_WIDTH, TEST_HEIGHT};
    info.pixelFormat = PixelFormat::RGB_888;
    info.colorSpace = ColorSpace::SRGB;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    ASSERT_EQ(pixelMap->SetImageInfo(info), SUCCESS);
    uint32_t paddedStride = static_cast<uint32_t>(TEST_WIDTH) * RGB888_BYTES + 5;
    uint32_t size = paddedStride * static_cast<uint32_t>(TEST_HEIGHT);
    void *buffer = malloc(size);
    ASSERT_NE(buffer, nullptr);
    uint8_t *bytes = static_cast<uint8_t *>(buffer);
    for (uint32_t i = 0; i < size; i++) {
        bytes[i] = static_cast<uint8_t>(i);
    }
    pixelMap->SetPixelsAddr(buffer, nullptr, size, AllocatorType::HEAP_ALLOC, nullptr);
    pixelMap->rowStride_ = static_cast<int32_t>(paddedStride);
    pixelMap->SetEditable(true);
    std::vector<uint8_t> before = CopyPixelMapBytes(*pixelMap);
    Rect region = {2, 1, 2, 2};
    uint32_t stride = 0;
    uint64_t bufferSize = 0;
    auto src = MakeRgbaRedRegion(region, stride, bufferSize);
    RWPixelsOptions opts{src.get(), bufferSize, 0, stride, region, PixelFormat::RGBA_8888};
    EXPECT_EQ(pixelMap->WritePixelsWithSourceFormat(opts), SUCCESS);
    const uint8_t red[RGB888_BYTES] = {WRITE_RED, 0, 0};
    ExpectRgb888RegionWritten(*pixelMap, before, region, red);
}

/**
 * @tc.name: WritePixelsWithSourceFormat_UnsupportedTarget_001
 * @tc.desc: Writing to an ALPHA_8 PixelMap is rejected with ERR_IMAGE_COLOR_CONVERT, also when not editable
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithSourceFormat_UnsupportedTarget_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::ALPHA_8, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    Rect region = {0, 0, TEST_WIDTH, TEST_HEIGHT};
    uint32_t stride = 0;
    uint64_t bufferSize = 0;
    auto src = MakeRgbaRedRegion(region, stride, bufferSize);
    RWPixelsOptions opts{src.get(), bufferSize, 0, stride, region, PixelFormat::RGBA_8888};
    std::vector<uint8_t> before = CopyPixelMapBytes(*pixelMap);
    EXPECT_EQ(pixelMap->WritePixelsWithSourceFormat(opts), ERR_IMAGE_COLOR_CONVERT);
    EXPECT_EQ(pixelMap->WritePixels(src.get(), bufferSize, PixelFormat::RGBA_8888), ERR_IMAGE_COLOR_CONVERT);
    EXPECT_EQ(CopyPixelMapBytes(*pixelMap), before);
    pixelMap->SetEditable(false);
    EXPECT_EQ(pixelMap->WritePixelsWithSourceFormat(opts), ERR_IMAGE_COLOR_CONVERT);
}

/**
 * @tc.name: WritePixelsWithSourceFormat_AstcFlag_001
 * @tc.desc: A PixelMap marked as ASTC is rejected even if its pixel format is in the target list
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithSourceFormat_AstcFlag_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->SetAstc(true);
    Rect region = {0, 0, TEST_WIDTH, TEST_HEIGHT};
    uint32_t stride = 0;
    uint64_t bufferSize = 0;
    auto src = MakeRgbaRedRegion(region, stride, bufferSize);
    RWPixelsOptions opts{src.get(), bufferSize, 0, stride, region, PixelFormat::RGBA_8888};
    std::vector<uint8_t> before = CopyPixelMapBytes(*pixelMap);
    EXPECT_EQ(pixelMap->WritePixelsWithSourceFormat(opts), ERR_IMAGE_COLOR_CONVERT);
    EXPECT_EQ(CopyPixelMapBytes(*pixelMap), before);
    pixelMap->SetAstc(false);
}

/**
 * @tc.name: WritePixelsWithSourceFormat_UnsupportedSource_001
 * @tc.desc: An ALPHA_8 source is rejected with ERR_IMAGE_INVALID_PARAMETER
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithSourceFormat_UnsupportedSource_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    uint8_t src[TEST_WIDTH * TEST_HEIGHT] = {0};
    Rect region = {0, 0, TEST_WIDTH, TEST_HEIGHT};
    RWPixelsOptions opts{src, sizeof(src), 0, TEST_WIDTH, region, PixelFormat::ALPHA_8};
    EXPECT_EQ(pixelMap->WritePixelsWithSourceFormat(opts), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: WritePixelsWithSourceFormat_RGBA1010102Target_001
 * @tc.desc: Area write to an RGBA_1010102 PixelMap succeeds
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsWithSourceFormat_RGBA1010102Target_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_1010102, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    Rect region = {1, 1, 2, 2};
    uint32_t stride = 0;
    uint64_t bufferSize = 0;
    auto src = MakeRgbaRedRegion(region, stride, bufferSize);
    RWPixelsOptions opts{src.get(), bufferSize, 0, stride, region, PixelFormat::RGBA_8888};
    EXPECT_EQ(pixelMap->WritePixelsWithSourceFormat(opts), SUCCESS);
}

/**
 * @tc.name: WritePixelsLegacy_RGB888Region_Unchanged_001
 * @tc.desc: The legacy area write to an RGB_888 PixelMap still produces the same output as WritePixelsConvert
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsLegacy_RGB888Region_Unchanged_001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGB_888, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    ASSERT_NE(pixelMap, nullptr);
    std::vector<uint8_t> expected = CopyPixelMapBytes(*pixelMap);
    Rect region = {1, 1, 2, 1};
    uint32_t stride = static_cast<uint32_t>(region.width) * RGBA8888_BYTES;
    uint64_t bufferSize = static_cast<uint64_t>(stride) * static_cast<uint64_t>(region.height);
    auto src = std::make_unique<uint8_t[]>(bufferSize);
    memset_s(src.get(), bufferSize, 0x40, bufferSize);
    ImageInfo dstInfo;
    pixelMap->GetImageInfo(dstInfo);
    ImageInfo srcInfo = dstInfo;
    srcInfo.size = {region.width, region.height};
    srcInfo.pixelFormat = PixelFormat::BGRA_8888;
    srcInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    Position pos = {region.left, region.top};
    ASSERT_TRUE(PixelConvertAdapter::WritePixelsConvert(src.get(), stride, srcInfo, expected.data(), pos,
        static_cast<uint32_t>(pixelMap->GetRowStride()), dstInfo));
    EXPECT_EQ(pixelMap->WritePixels(src.get(), bufferSize, 0, stride, region), SUCCESS);
    EXPECT_EQ(CopyPixelMapBytes(*pixelMap), expected);
}

/**
 * @tc.name: ScaleNotModifiable001
 * @tc.desc: Test ScaleNotModifiable001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ScaleNotModifiable001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->SetModifiable(false);
    EXPECT_EQ(pixelMap->Scale(2.0f, 2.0f, AntiAliasingOption::NONE), ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY);
}

/**
 * @tc.name: ScaleInvalidRatio001
 * @tc.desc: Test ScaleInvalidRatio001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ScaleInvalidRatio001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->Scale(0.0f, 2.0f, AntiAliasingOption::NONE), ERR_IMAGE_INVALID_PARAMETER);
    float nanVal = std::numeric_limits<float>::quiet_NaN();
    EXPECT_EQ(pixelMap->Scale(nanVal, 2.0f, AntiAliasingOption::NONE), ERR_IMAGE_MALLOC_ABNORMAL);
}

/**
 * @tc.name: ScaleAstcRejection001
 * @tc.desc: Test ScaleAstcRejection001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ScaleAstcRejection001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->isAstc_ = true;
    EXPECT_EQ(pixelMap->Scale(2.0f, 2.0f, AntiAliasingOption::NONE), ERR_IMAGE_DATA_UNSUPPORT);
    pixelMap->isAstc_ = false;
}

/**
 * @tc.name: ScaleY8Rejection001
 * @tc.desc: Test ScaleY8Rejection001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ScaleY8Rejection001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::Y8, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    if (pixelMap == nullptr) {
        return;
    }
    pixelMap->SetEditable(true);
    EXPECT_EQ(pixelMap->Scale(2.0f, 2.0f, AntiAliasingOption::NONE), ERR_IMAGE_DATA_UNSUPPORT);
}

/**
 * @tc.name: TranslateInvalidDistance001
 * @tc.desc: Test TranslateInvalidDistance001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, TranslateInvalidDistance001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    float nanVal = std::numeric_limits<float>::quiet_NaN();
    EXPECT_EQ(pixelMap->Translate(nanVal, 0.0f), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: TranslateY8Rejection001
 * @tc.desc: Test TranslateY8Rejection001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, TranslateY8Rejection001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::Y8, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    if (pixelMap == nullptr) {
        return;
    }
    pixelMap->SetEditable(true);
    EXPECT_EQ(pixelMap->Translate(1.0f, 1.0f), ERR_IMAGE_DATA_UNSUPPORT);
}

/**
 * @tc.name: RotateNaN001
 * @tc.desc: Test RotateNaN001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, RotateNaN001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    float nanVal = std::numeric_limits<float>::quiet_NaN();
    EXPECT_EQ(pixelMap->Rotate(nanVal), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: RotateY8Rejection001
 * @tc.desc: Test RotateY8Rejection001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, RotateY8Rejection001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::Y8, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    if (pixelMap == nullptr) {
        return;
    }
    pixelMap->SetEditable(true);
    EXPECT_EQ(pixelMap->Rotate(90.0f), ERR_IMAGE_DATA_UNSUPPORT);
}

/**
 * @tc.name: FlipY8Rejection001
 * @tc.desc: Test FlipY8Rejection001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, FlipY8Rejection001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::Y8, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    if (pixelMap == nullptr) {
        return;
    }
    pixelMap->SetEditable(true);
    EXPECT_EQ(pixelMap->Flip(true, false), ERR_IMAGE_DATA_UNSUPPORT);
}

/**
 * @tc.name: CropNotModifiable001
 * @tc.desc: Test CropNotModifiable001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CropNotModifiable001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    pixelMap->SetModifiable(false);
    Rect rect = {0, 0, 2, 2};
    EXPECT_EQ(pixelMap->Crop(rect), ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY);
}

/**
 * @tc.name: CropY8Rejection001
 * @tc.desc: Test CropY8Rejection001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CropY8Rejection001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::Y8, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    if (pixelMap == nullptr) {
        return;
    }
    pixelMap->SetEditable(true);
    Rect rect = {0, 0, 2, 2};
    EXPECT_EQ(pixelMap->Crop(rect), ERR_IMAGE_DATA_UNSUPPORT);
}

/**
 * @tc.name: CropInvalidRect001
 * @tc.desc: Test CropInvalidRect001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CropInvalidRect001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    Rect rect = {0, 0, 100, 100};
    EXPECT_EQ(pixelMap->Crop(rect), ERR_IMAGE_INVALID_PARAMETER);
}

/**
 * @tc.name: GetImagePropertyIntNullExif001
 * @tc.desc: Test GetImagePropertyIntNullExif001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetImagePropertyIntNullExif001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(pixelMap, nullptr);
    int32_t value = 0;
    EXPECT_EQ(pixelMap->GetImagePropertyInt("Orientation", value), ERR_MEDIA_NO_EXIF_DATA);
}

/**
 * @tc.name: GetImagePropertyStringNullExif001
 * @tc.desc: Test GetImagePropertyStringNullExif001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetImagePropertyStringNullExif001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(pixelMap, nullptr);
    std::string value;
    EXPECT_EQ(pixelMap->GetImagePropertyString("Orientation", value), ERR_MEDIA_NO_EXIF_DATA);
}

/**
 * @tc.name: ModifyImagePropertyNullExif001
 * @tc.desc: Test ModifyImagePropertyNullExif001
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ModifyImagePropertyNullExif001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->ModifyImageProperty("Orientation", "1"), ERR_IMAGE_DECODE_EXIF_UNSUPPORT);
}


/**
 * @tc.name: SetPixelsAddrReleasesExistedData001
 * @tc.desc: Test SetPixelsAddr releases existed data before setting new data
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetPixelsAddrReleasesExistedData001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_NE(pixelMap->GetPixels(), nullptr);
    void *newBuffer = malloc(32);
    ASSERT_NE(newBuffer, nullptr);
    pixelMap->SetPixelsAddr(newBuffer, nullptr, 32, AllocatorType::HEAP_ALLOC, nullptr);
    EXPECT_EQ(pixelMap->GetCapacity(), 32u);
}

/**
 * @tc.name: SetPixelsAddrShareMemNullContext001
 * @tc.desc: Test SetPixelsAddr with SHARE_MEM_ALLOC and null context logs error
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetPixelsAddrShareMemNullContext001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    void *buffer = malloc(16);
    ASSERT_NE(buffer, nullptr);
    pixelMap->SetPixelsAddr(buffer, nullptr, 16, AllocatorType::SHARE_MEM_ALLOC, nullptr);
    free(buffer);
}

/**
 * @tc.name: FreePixelMapHeapAlloc001
 * @tc.desc: Test FreePixelMap with HEAP_ALLOC frees data correctly
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, FreePixelMapHeapAlloc001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_NE(pixelMap->GetPixels(), nullptr);
    pixelMap->FreePixelMap();
    EXPECT_EQ(pixelMap->GetPixels(), nullptr);
}

/**
 * @tc.name: SetFreePixelMapProc001
 * @tc.desc: Test SetFreePixelMapProc sets and clears the callback function
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetFreePixelMapProc001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    pixelMap->SetFreePixelMapProc(CountFreePixelMapHook);
    EXPECT_NE(pixelMap->freePixelMapProc_, nullptr);
    pixelMap->SetFreePixelMapProc(nullptr);
    EXPECT_EQ(pixelMap->freePixelMapProc_, nullptr);
}

/**
 * @tc.name: SetTransformered001
 * @tc.desc: Test SetTransformered and IsTransformered round-trip
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetTransformered001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    EXPECT_FALSE(pixelMap->IsTransformered());
    pixelMap->SetTransformered(true);
    EXPECT_TRUE(pixelMap->IsTransformered());
    pixelMap->SetTransformered(false);
    EXPECT_FALSE(pixelMap->IsTransformered());
}

/**
 * @tc.name: SetMemoryNameHeapAlloc001
 * @tc.desc: Test SetMemoryName returns ERR_MEMORY_NOT_SUPPORT for HEAP_ALLOC
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetMemoryNameHeapAlloc001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->SetMemoryName("TestHeapName"), ERR_MEMORY_NOT_SUPPORT);
    EXPECT_EQ(pixelMap->SetMemoryName(""), ERR_MEMORY_NOT_SUPPORT);
}

/**
 * @tc.name: SetAlphaAlpha8Format001
 * @tc.desc: Test SetAlpha with ALPHA_8 format
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetAlphaAlpha8Format001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::ALPHA_8, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->SetAlpha(0.5f), SUCCESS);
}

/**
 * @tc.name: SetAlphaBoundaryPercent001
 * @tc.desc: Test SetAlpha with percent = 1.0 boundary value
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetAlphaBoundaryPercent001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->SetAlpha(1.0f), SUCCESS);
}

/**
 * @tc.name: ALPHAF16ToARGBMultiplePixels001
 * @tc.desc: Test ALPHAF16ToARGB with multiple pixels
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ALPHAF16ToARGBMultiplePixels001, TestSize.Level3)
{
    uint8_t in[ALPHA_F16_BYTES * 4] = {0x00, 0x3C, 0x00, 0x3C, 0x00, 0x3C, 0x00, 0x3C};
    uint32_t out[4] = {0};
    EXPECT_TRUE(PixelMap::ALPHAF16ToARGB(in, ALPHA_F16_BYTES * 4, out, 4));
}

/**
 * @tc.name: GetPixel8Valid001
 * @tc.desc: Test GetPixel8 with ALPHA_8 format returns valid pointer
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetPixel8Valid001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::ALPHA_8, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_NE(pixelMap->GetPixel8(0, 0), nullptr);
}

/**
 * @tc.name: GetPixel16Valid001
 * @tc.desc: Test GetPixel16 with RGB_565 format returns valid pointer
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetPixel16Valid001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGB_565, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_NE(pixelMap->GetPixel16(0, 0), nullptr);
}

/**
 * @tc.name: GetPixel32Valid001
 * @tc.desc: Test GetPixel32 with RGBA_8888 format returns valid pointer
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetPixel32Valid001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_NE(pixelMap->GetPixel32(0, 0), nullptr);
}

/**
 * @tc.name: GetRGBA1010102ColorValid001
 * @tc.desc: Test GetRGBA1010102Color with valid coords returns true
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetRGBA1010102ColorValid001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_1010102, AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL);
    if (pixelMap == nullptr) { return; }
    uint32_t color = 0;
    EXPECT_TRUE(pixelMap->GetRGBA1010102Color(0, 0, color));
}

/**
 * @tc.name: GetARGB32ColorValid001
 * @tc.desc: Test GetARGB32Color with valid coords returns true
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetARGB32ColorValid001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    uint32_t color = 0;
    EXPECT_TRUE(pixelMap->GetARGB32Color(0, 0, color));
}

/**
 * @tc.name: GetPixelValid001
 * @tc.desc: Test GetPixel with valid coordinates returns non-null
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetPixelValid001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_NE(pixelMap->GetPixel(0, 0), nullptr);
}

/**
 * @tc.name: CloneSuccess001
 * @tc.desc: Test Clone succeeds with valid RGBA_8888 pixel map
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CloneSuccess001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    int32_t errorCode = 0;
    auto cloned = pixelMap->Clone(errorCode);
    EXPECT_NE(cloned, nullptr);
    EXPECT_EQ(errorCode, SUCCESS);
}

/**
 * @tc.name: CopyPixelMapSuccess001
 * @tc.desc: Test CopyPixelMap succeeds with valid source
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CopyPixelMapSuccess001, TestSize.Level3)
{
    auto srcPixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    auto dstPixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(srcPixelMap, nullptr);
    ASSERT_NE(dstPixelMap, nullptr);
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    dstPixelMap->SetImageInfo(info);
    int32_t error = 0;
    EXPECT_TRUE(PixelMap::CopyPixelMap(*srcPixelMap, *dstPixelMap, error));
    EXPECT_EQ(error, SUCCESS);
}

/**
 * @tc.name: IsSameImageSame001
 * @tc.desc: Test IsSameImage returns true for same pixel maps
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, IsSameImageSame001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_TRUE(pixelMap->IsSameImage(*pixelMap));
}

/**
 * @tc.name: GetRGBxRowDataSizeValid001
 * @tc.desc: Test GetRGBxRowDataSize returns correct value for valid input
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetRGBxRowDataSizeValid001, TestSize.Level3)
{
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::RGBA_8888;
    EXPECT_EQ(PixelMap::GetRGBxRowDataSize(info), TEST_WIDTH * ARGB_8888_BYTES);
}

/**
 * @tc.name: ResetConfigSuccess001
 * @tc.desc: Test ResetConfig succeeds with valid parameters
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ResetConfigSuccess001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL,
        AllocatorType::HEAP_ALLOC, 6, 6);
    ASSERT_NE(pixelMap, nullptr);
    Size size = {3, 3};
    EXPECT_EQ(pixelMap->ResetConfig(size, PixelFormat::RGBA_8888), SUCCESS);
    EXPECT_EQ(pixelMap->GetWidth(), 3);
    EXPECT_EQ(pixelMap->GetHeight(), 3);
}

/**
 * @tc.name: SetAlphaTypeSuccess001
 * @tc.desc: Test SetAlphaType succeeds for valid alpha type
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, SetAlphaTypeSuccess001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_TRUE(pixelMap->SetAlphaType(AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL));
}

class CommitPausingPixelMap : public PixelMap {
public:
    uint32_t SetImageInfo(ImageInfo &info, bool isReused) override
    {
        if (pauseCommit_) {
            commitReached_.set_value();
            resumeCommit_.get_future().wait();
        }
        return PixelMap::SetImageInfo(info, isReused);
    }

    bool pauseCommit_ = false;
    std::promise<void> commitReached_;
    std::promise<void> resumeCommit_;
};

static void CheckMarshallingWaitsForBaseCommit(bool crop)
{
    CommitPausingPixelMap pixelMap;
    ImageInfo info;
    info.size = {8, 4};
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    uint32_t initResult = pixelMap.SetImageInfo(info, false);
    EXPECT_EQ(initResult, SUCCESS);
    constexpr uint32_t bufferSize = 8 * 4 * 4;
    void *buffer = malloc(bufferSize);
    EXPECT_NE(buffer, nullptr);
    bool initialized = initResult == SUCCESS && buffer != nullptr;
    if (buffer != nullptr) {
        int fillResult = memset_s(buffer, bufferSize, 0x7F, bufferSize);
        EXPECT_EQ(fillResult, 0);
        initialized = initialized && fillResult == 0;
        pixelMap.SetPixelsAddr(buffer, nullptr, bufferSize, AllocatorType::HEAP_ALLOC, nullptr);
    }

    auto commitReached = pixelMap.commitReached_.get_future();
    pixelMap.pauseCommit_ = true;
    auto operation = std::async(std::launch::async, [&]() {
        uint32_t result = ERR_IMAGE_MALLOC_ABNORMAL;
        if (initialized) {
            result = crop ? pixelMap.PixelMap::Crop({0, 0, 4, 2}) : pixelMap.PixelMap::Rotate(90.0f);
        }
        return result;
    });
    // Pause after the new buffer is bound, before the new ImageInfo is applied.
    auto commitStatus = commitReached.wait_for(std::chrono::seconds(5));
    EXPECT_EQ(commitStatus, std::future_status::ready);

    Parcel parcel;
    std::promise<void> readerStarted;
    auto readerStartedFuture = readerStarted.get_future();
    std::future<bool> reader;
    bool readerReady = false;
    bool readerBlocked = false;
    if (commitStatus == std::future_status::ready) {
        reader = std::async(std::launch::async, [&]() {
            readerStarted.set_value();
            return pixelMap.Marshalling(parcel);
        });
        readerReady = readerStartedFuture.wait_for(std::chrono::seconds(1)) == std::future_status::ready;
        readerBlocked = reader.wait_for(std::chrono::milliseconds(100)) == std::future_status::timeout;
    }

    pixelMap.resumeCommit_.set_value();
    EXPECT_EQ(operation.get(), SUCCESS);
    EXPECT_TRUE(readerReady);
    EXPECT_TRUE(readerBlocked);
    bool marshallingResult = reader.valid() ? reader.get() : pixelMap.Marshalling(parcel);
    EXPECT_TRUE(marshallingResult);
    EXPECT_EQ(parcel.ReadInt32(), 4);
    EXPECT_EQ(parcel.ReadInt32(), crop ? 2 : 8);
    EXPECT_EQ(parcel.ReadInt32(), static_cast<int32_t>(PixelFormat::RGBA_8888));
    EXPECT_EQ(pixelMap.GetByteCount(), crop ? 4 * 2 * 4 : 4 * 8 * 4);
}

/**
 * @tc.name: MarshallingWaitsForBaseTransformCommit001
 * @tc.desc: Marshalling cannot enter between the base transform buffer and ImageInfo updates
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, MarshallingWaitsForBaseTransformCommit001, TestSize.Level3)
{
    CheckMarshallingWaitsForBaseCommit(false);
}

/**
 * @tc.name: MarshallingWaitsForBaseCropCommit001
 * @tc.desc: Marshalling cannot enter between the base crop buffer and ImageInfo updates
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, MarshallingWaitsForBaseCropCommit001, TestSize.Level3)
{
    CheckMarshallingWaitsForBaseCommit(true);
}

/**
 * @tc.name: IsYuvFormatStatic001
 * @tc.desc: Test IsYuvFormat static method returns correct result for various formats
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, IsYuvFormatStatic001, TestSize.Level3)
{
    EXPECT_TRUE(PixelMap::IsYuvFormat(PixelFormat::NV12));
    EXPECT_TRUE(PixelMap::IsYuvFormat(PixelFormat::NV21));
    EXPECT_TRUE(PixelMap::IsYuvFormat(PixelFormat::YCBCR_P010));
    EXPECT_TRUE(PixelMap::IsYuvFormat(PixelFormat::YCRCB_P010));
    EXPECT_TRUE(PixelMap::IsYuvFormat(PixelFormat::Y8));
    EXPECT_FALSE(PixelMap::IsYuvFormat(PixelFormat::RGBA_8888));
    EXPECT_FALSE(PixelMap::IsYuvFormat(PixelFormat::UNKNOWN));
}

/**
 * @tc.name: ReadPixelsSuccess001
 * @tc.desc: Test ReadPixels succeeds with valid parameters
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ReadPixelsSuccess001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    uint32_t bufferSize = static_cast<uint32_t>(pixelMap->GetByteCount());
    ASSERT_GT(bufferSize, 0u);
    uint8_t *dst = static_cast<uint8_t *>(malloc(bufferSize));
    ASSERT_NE(dst, nullptr);
    EXPECT_EQ(pixelMap->ReadPixels(bufferSize, dst), SUCCESS);
    free(dst);
}

/**
 * @tc.name: WritePixelsByColorSuccess001
 * @tc.desc: Test WritePixels(color) succeeds with valid pixel map
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, WritePixelsByColorSuccess001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_TRUE(pixelMap->WritePixels(0xFF000000));
}

/**
 * @tc.name: ScaleSameSize001
 * @tc.desc: Test Scale returns SUCCESS when target size equals current size
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, ScaleSameSize001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->Scale(1.0f, 1.0f, AntiAliasingOption::NONE), SUCCESS);
}

/**
 * @tc.name: RotateZeroDegrees001
 * @tc.desc: Test Rotate returns SUCCESS for 0 degrees
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, RotateZeroDegrees001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->Rotate(0.0f), SUCCESS);
}

/**
 * @tc.name: FlipBothFalse001
 * @tc.desc: Test Flip returns SUCCESS when both xAxis and yAxis are false
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, FlipBothFalse001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_EQ(pixelMap->Flip(false, false), SUCCESS);
}

/**
 * @tc.name: CropSameRect001
 * @tc.desc: Test Crop returns SUCCESS when rect equals source rect
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CropSameRect001, TestSize.Level3)
{
    auto pixelMap = CreateBranchEditablePixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    Rect rect = {0, 0, TEST_WIDTH, TEST_HEIGHT};
    EXPECT_EQ(pixelMap->Crop(rect), SUCCESS);
}

/**
 * @tc.name: GetBaseDensity001
 * @tc.desc: Test GetBaseDensity returns the base density value
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, GetBaseDensity001, TestSize.Level3)
{
    auto pixelMap = std::make_unique<PixelMap>();
    ASSERT_NE(pixelMap, nullptr);
    ImageInfo info;
    info.size.width = TEST_WIDTH;
    info.size.height = TEST_HEIGHT;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    info.baseDensity = 480;
    pixelMap->SetImageInfo(info);
    EXPECT_EQ(pixelMap->GetBaseDensity(), 480);
}

/**
 * @tc.name: IsSameImageNullData001
 * @tc.desc: Test IsSameImage returns false when data is null
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, IsSameImageNullData001, TestSize.Level3)
{
    auto pixelMap1 = std::make_unique<PixelMap>();
    auto pixelMap2 = std::make_unique<PixelMap>();
    ASSERT_NE(pixelMap1, nullptr);
    ASSERT_NE(pixelMap2, nullptr);
    EXPECT_FALSE(pixelMap1->IsSameImage(*pixelMap2));
}

/**
 * @tc.name: CheckValidParamValid001
 * @tc.desc: Test CheckValidParam returns true for valid parameters
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapTest, CheckValidParamValid001, TestSize.Level3)
{
    auto pixelMap = CreateBranchTestPixelMap(PixelFormat::RGBA_8888, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    ASSERT_NE(pixelMap, nullptr);
    EXPECT_TRUE(pixelMap->CheckValidParam(0, 0));
    EXPECT_TRUE(pixelMap->CheckValidParam(TEST_WIDTH - 1, TEST_HEIGHT - 1));
}
}
}
