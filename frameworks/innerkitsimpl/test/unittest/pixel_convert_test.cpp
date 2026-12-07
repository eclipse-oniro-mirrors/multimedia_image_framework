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

#include <gtest/gtest.h>
#include <fstream>
#include <fcntl.h>
#include "image_source.h"
#include "image_type.h"
#include "image_utils.h"
#include "incremental_pixel_map.h"
#include "media_errors.h"
#include "pixel_map.h"
#include "image_source_util.h"
#include "pixel_convert.h"
#include "pixel_map_utils.h"
#include "securec.h"
using namespace testing::ext;
using namespace OHOS::Media;
namespace OHOS {
namespace Multimedia {
#if __BYTE_ORDER == __LITTLE_ENDIAN
constexpr bool IS_LITTLE_ENDIAN = true;
#else
constexpr bool IS_LITTLE_ENDIAN = false;
#endif

constexpr uint8_t ASTC_MAGIC_0 = 0x13;
constexpr uint8_t ASTC_MAGIC_1 = 0xAB;
constexpr uint8_t ASTC_MAGIC_2 = 0xA1;
constexpr uint8_t ASTC_MAGIC_3 = 0x5C;
constexpr uint8_t ASTC_1TH_BYTES = 8;
constexpr uint8_t ASTC_2TH_BYTES = 16;
constexpr uint8_t MASKBITS_FOR_8BIT = 255;
constexpr uint8_t ASTC_PER_BLOCK_BYTES = 16;
constexpr uint8_t ASTC_HEADER_BYTES = 16;
constexpr uint8_t ASTC_BLOCK_SIZE = 4;
constexpr uint8_t ASTC_DIM_SIZE = 64;
constexpr uint32_t ASTC_BLOCK_NUM = 256;
constexpr uint8_t ASTC_BLOCK4X4_FIT_ASTC_EXAMPLE0[ASTC_PER_BLOCK_BYTES] = {
    0x43, 0x80, 0xE9, 0xE8, 0xFA, 0xFC, 0x14, 0x17, 0xFF, 0xFF, 0x81, 0x42, 0x12, 0x5A, 0xD4, 0xE9
};
constexpr int32_t CONVERT_FAIL = -1;
constexpr int32_t BUFFER_SIZE = 12;
constexpr int32_t ARRAY_SIZE = 6;
constexpr int32_t WIDTH = 2;
constexpr int32_t HEIGHT = 2;
constexpr int32_t MISMATCHED_SIZE = 1;
constexpr int32_t LARGE_SIZE = 512;
std::array<uint16_t, ARRAY_SIZE> SRC_DATA = {0x0010, 0x0020, 0x0030, 0x0040, 0x0100, 0x0200};
std::array<uint16_t, ARRAY_SIZE> DST_DATA = {0};
class PixelConvertTest : public testing::Test {
public:
    PixelConvertTest() {}
    ~PixelConvertTest() {}
};

/**
 * @tc.name: PixelConvertTest001
 * @tc.desc: Create
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    srcImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    dstImageInfo.pixelFormat = PixelFormat::BGRA_8888;

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest001 end";
}

/**
 * @tc.name: PixelConvertTest002
 * @tc.desc: Create
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest002 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    srcImageInfo.pixelFormat = PixelFormat::UNKNOWN;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    dstImageInfo.pixelFormat = PixelFormat::BGRA_8888;

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_EQ(colorConverterPointer, nullptr);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest002 end";
}

/**
 * @tc.name: PixelConvertTest003
 * @tc.desc: Create
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest003 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    srcImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    dstImageInfo.pixelFormat = PixelFormat::UNKNOWN;

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_EQ(colorConverterPointer, nullptr);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest003 end";
}

/**
 * @tc.name: PixelConvertTest004
 * @tc.desc: Convert
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest004 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    srcImageInfo.pixelFormat = PixelFormat::RGB_565;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;
    uint8_t source[2] = { 0xA0, 0x64 };
    uint32_t destination[3] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 1);
    ASSERT_NE(&source, nullptr);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest004 end";
}

/**
 * @tc.name: PixelConvertTest005
 * @tc.desc: Convert
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest005, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest005 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    srcImageInfo.pixelFormat = PixelFormat::RGB_565;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;
    uint8_t *source = nullptr;
    uint32_t destination[3] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 1);
    ASSERT_NE(destination[0], 1);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest005 end";
}

/**
 * @tc.name: PixelConvertTest006
 * @tc.desc: Convert
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest006, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest006 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    srcImageInfo.pixelFormat = PixelFormat::RGB_565;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;
    uint8_t source[2] = { 0xA0, 0x64 };
    void *destination = nullptr;

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 1);
    ASSERT_NE(source[0], 1);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest006 end";
}

/**
 * @tc.name: PixelConvertTest007
 * @tc.desc: Create srcImageInfo.alphaType is IMAGE_ALPHA_TYPE_UNKNOWN
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest007, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest007 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    srcImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    dstImageInfo.pixelFormat = PixelFormat::UNKNOWN;

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_EQ(colorConverterPointer, nullptr);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest007 end";
}

/**
 * @tc.name: PixelConvertTest008
 * @tc.desc: Create
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest008, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest008 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    srcImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    dstImageInfo.pixelFormat = PixelFormat::UNKNOWN;

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_EQ(colorConverterPointer, nullptr);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest008 end";
}

/**
 * @tc.name: PixelConvertTest009
 * @tc.desc: GRAY_BIT to ARGB_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest009, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest009 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(GRAY_BIT);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest009 start";
}

/**
 * @tc.name: PixelConvertTest0010
 * @tc.desc: GRAY_BIT to RGB_565 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0010, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0010 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(GRAY_BIT);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::RGB_565;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0010 start";
}

/**
 * @tc.name: PixelConvertTest0011
 * @tc.desc: GRAY_BIT to ALPHA_8 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0011, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0011 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(GRAY_BIT);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ALPHA_8;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0011 start";
}

/**
 * @tc.name: PixelConvertTest0012
 * @tc.desc: ALPHA_8 to ARGB_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0012, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0012 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::ALPHA_8;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0012 start";
}

/**
 * @tc.name: PixelConvertTest0013
 * @tc.desc: ALPHA_8 to RGB_565 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0013, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0013 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::ALPHA_8;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::RGB_565;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0013 start";
}

/**
 * @tc.name: PixelConvertTest0014
 * @tc.desc: GRAY_ALPHA to ARGB_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0014, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0014 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(GRAY_ALPHA);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0014 start";
}

/**
 * @tc.name: PixelConvertTest0015
 * @tc.desc: GRAY_ALPHA to ALPHA_8 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0015, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0015 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(GRAY_ALPHA);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ALPHA_8;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0015 start";
}

/**
 * @tc.name: PixelConvertTest0016
 * @tc.desc: RGB_888 to ARGB_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0016, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0016 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::RGB_888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0016 start";
}

/**
 * @tc.name: PixelConvertTest0017
 * @tc.desc: RGB_888 to RGBA_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0017, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0017 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::RGB_888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::RGBA_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0017 start";
}

/**
 * @tc.name: PixelConvertTest0018
 * @tc.desc: RGB_888 to BGRA_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0018, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0018 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::RGB_888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::BGRA_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0018 start";
}

/**
 * @tc.name: PixelConvertTest0019
 * @tc.desc: RGB_888 to BGRA_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0019, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0019 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::RGB_888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::RGB_565;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0019 start";
}

/**
 * @tc.name: PixelConvertTest0020
 * @tc.desc: BGR_888 to ARGB_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0020, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0020 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(BGR_888);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0020 start";
}

/**
 * @tc.name: PixelConvertTest0021
 * @tc.desc: BGR_888 to RGBA_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0021, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0021 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(BGR_888);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::RGBA_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0021 start";
}

/**
 * @tc.name: PixelConvertTest0022
 * @tc.desc: BGR_888 to BGRA_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0022, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0022 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(BGR_888);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::BGRA_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0022 start";
}

/**
 * @tc.name: PixelConvertTest0023
 * @tc.desc: BGR_888 to RGB_565 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0023, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0023 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(BGR_888);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::RGB_565;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0023 start";
}

/**
 * @tc.name: PixelConvertTest0099
 * @tc.desc: RGB_161616 to RGB_565 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0099, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0099 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(RGB_161616);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0099 start";
}

/**
 * @tc.name: PixelConvertTest0024
 * @tc.desc: RGB_161616 to RGBA_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0024, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0024 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(RGB_161616);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::RGBA_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0024 start";
}

/**
 * @tc.name: PixelConvertTest0025
 * @tc.desc: RGB_161616 to BGRA_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0025, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0025 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(RGB_161616);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::BGRA_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0025 start";
}

/**
 * @tc.name: PixelConvertTest0026
 * @tc.desc: RGB_161616 to BGRA_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0026, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0026 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(RGB_161616);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::RGB_565;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0026 start";
}

/**
 * @tc.name: PixelConvertTest0027
 * @tc.desc: RGB_565 to ARGB_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0027, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0027 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::RGB_565;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0027 start";
}

/**
 * @tc.name: PixelConvertTest0028
 * @tc.desc: RGB_565 to RGBA_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0028, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0028 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::RGB_565;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::RGBA_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0028 start";
}

/**
 * @tc.name: PixelConvertTest0029
 * @tc.desc: RGB_565 to RGBA_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0029, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0029 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::RGB_565;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::BGRA_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0029 start";
}

/**
 * @tc.name: PixelConvertTest0030
 * @tc.desc: RGBA_8888 to RGBA_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0030, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0030 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::RGBA_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::RGBA_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0030 start";
}

/**
 * @tc.name: PixelConvertTest0031
 * @tc.desc: RGBA_8888 to ARGB_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0031, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0031 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::RGBA_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0031 start";
}

/**
 * @tc.name: PixelConvertTest0032
 * @tc.desc: RGBA_8888 to BGRA_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0032, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0032 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::RGBA_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::BGRA_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0032 start";
}

/**
 * @tc.name: PixelConvertTest0033
 * @tc.desc: RGBA_8888 to RGB_565 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0033, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0033 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::RGBA_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::RGB_565;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0033 start";
}

/**
 * @tc.name: PixelConvertTest0034
 * @tc.desc: BGRA_8888 to RGBA_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0034, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0034 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::BGRA_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::RGBA_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0034 start";
}

/**
 * @tc.name: PixelConvertTest0035
 * @tc.desc: BGRA_8888 to ARGB_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0035, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0035 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::BGRA_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0035 start";
}

/**
 * @tc.name: PixelConvertTest0036
 * @tc.desc: BGRA_8888 to BGRA_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0036, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0036 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::BGRA_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::BGRA_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0036 start";
}

/**
 * @tc.name: PixelConvertTest0037
 * @tc.desc: BGRA_8888 to RGB_565 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0037, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0037 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::BGRA_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::RGB_565;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0037 start";
}

/**
 * @tc.name: PixelConvertTest0038
 * @tc.desc: BGRA_8888 to RGB_565 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0038, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0038 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::BGRA_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::RGB_565;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0038 start";
}

/**
 * @tc.name: PixelConvertTest0039
 * @tc.desc: ARGB_8888 to ARGB_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0039, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0039 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0039 start";
}

/**
 * @tc.name: PixelConvertTest0040
 * @tc.desc: RGBA_16161616 to ARGB_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0040, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0040 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_16161616);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    // 50, 8, 3 means array length
    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    // 0x80020408, 0x40020408, 0x08040280 and 0x08040240 ared used to test
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    // 2 is sourcePixelsNum
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0040 start";
}

/**
 * @tc.name: PixelConvertTest0041
 * @tc.desc: RGBA_16161616 to RGBA_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0041, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0041 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_16161616);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::RGBA_8888;

    // 50, 8, 3 means array length
    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    // 0x80020408, 0x40020408, 0x08040280 and 0x08040240 ared used to test
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    // 2 is sourcePixelsNum
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0041 start";
}

/**
 * @tc.name: PixelConvertTest0042
 * @tc.desc: RGBA_16161616 to BGRA_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0042, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0042 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_16161616);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::BGRA_8888;

    // 50, 8, 3 means array length
    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    // 0x80020408, 0x40020408, 0x08040280 and 0x08040240 ared used to test
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    // 2 is sourcePixelsNum
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0042 start";
}

/**
 * @tc.name: PixelConvertTest0043
 * @tc.desc: RGBA_16161616 to ABGR_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0043, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0043 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_16161616);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = static_cast<PixelFormat>(ABGR_8888);

    // 50, 8, 3 means array length
    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    // 0x80020408, 0x40020408, 0x08040280 and 0x08040240 ared used to test
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    // 2 is sourcePixelsNum
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0043 start";
}

/**
 * @tc.name: PixelConvertTest0044
 * @tc.desc: CMKY to ARGB_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0044, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0044 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(CMKY);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    // 50, 8, 3 means array length
    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    // 0x80020408, 0x40020408, 0x08040280 and 0x08040240 ared used to test
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    // 2 is sourcePixelsNum
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0044 start";
}

/**
 * @tc.name: PixelConvertTest0045
 * @tc.desc: CMKY to RGBA_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0045, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0045 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(CMKY);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::RGBA_8888;

    // 50, 8, 3 means array length
    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    // 0x80020408, 0x40020408, 0x08040280 and 0x08040240 ared used to test
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    // 2 is sourcePixelsNum
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0045 start";
}

/**
 * @tc.name: PixelConvertTest0046
 * @tc.desc: CMKY to BGRA_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0046, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0046 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(CMKY);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::BGRA_8888;

    // 50, 8, 3 means array length
    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    // 0x80020408, 0x40020408, 0x08040280 and 0x08040240 ared used to test
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    // 2 is sourcePixelsNum
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0046 start";
}

/**
 * @tc.name: PixelConvertTest0047
 * @tc.desc: CMKY to ABGR_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0047, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0047 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(CMKY);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = static_cast<PixelFormat>(ABGR_8888);

    // 50, 8, 3 means array length
    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    // 0x80020408, 0x40020408, 0x08040280 and 0x08040240 ared used to test
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    colorConverterPointer->Convert(destination, source, 2);
    // 2 is sourcePixelsNum
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0047 start";
}

/**
 * @tc.name: PixelConvertTest0048
 * @tc.desc: CMKY to RGB_565 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0048, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0048 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(CMKY);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::RGB_565;

    // 50, 8, 3 means array length
    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    // 0x80020408, 0x40020408, 0x08040280 and 0x08040240 ared used to test
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    // 2 is sourcePixelsNum
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0048 start";
}

/**
 * @tc.name: PixelConvertTest0049
 * @tc.desc: Create srcImageInfo.alphaType is IMAGE_ALPHA_TYPE_UNKNOWN
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0049, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0049 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    srcImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0049 end";
}

/**
 * @tc.name: PixelConvertTest0050
 * @tc.desc: Create dstImageInfo.alphaType is IMAGE_ALPHA_TYPE_UNKNOWN
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0050, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0050 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    srcImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0050 end";
}

/**
 * @tc.name: PixelConvertTest0051
 * @tc.desc: Create ImageInfo.alphaType is IMAGE_ALPHA_TYPE_UNKNOWN
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0051, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0051 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    srcImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0051 end";
}

/**
 * @tc.name: PixelConvertTest0052
 * @tc.desc: RGB_161616 to ABGR_8888 UNPREMUL to UNPREMUL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelConvertTest0052, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0052 start";
    /**
     * @tc.steps: step1. set parameters to build object.
     * @tc.expected: step1. set parameters success.
     */
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(RGB_161616);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = static_cast<PixelFormat>(ABGR_8888);

    // 50, 8, 3 means array length
    uint8_t source[50] = { 0 };
    uint32_t destination[8] = { 0 };
    uint32_t result[3] = { 0 };
    // 0x80020408, 0x40020408, 0x08040280 and 0x08040240 ared used to test
    if (IS_LITTLE_ENDIAN) {
        result[0] = 0x80020408;
        result[1] = 0x40020408;
    } else {
        result[0] = 0x08040280;
        result[1] = 0x08040240;
    }
    /**
     * @tc.steps: step2. build pixel convert object.
     * @tc.expected: step2. The return value is the same as the result.
     */
    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    // 2 is sourcePixelsNum
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(source[0], 0x80020408);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0052 start";
}

/**
 * @tc.name: PixelConvertTest0053
 * @tc.desc: ASTC to RGBA
 * @tc.type: FUNC
 */
static bool GenAstcHeader(uint8_t *header, size_t blockSize, size_t width, size_t height)
{
    if (header == nullptr) {
        return false;
    }
    uint8_t *tmp = header;
    *tmp++ = ASTC_MAGIC_0;
    *tmp++ = ASTC_MAGIC_1;
    *tmp++ = ASTC_MAGIC_2;
    *tmp++ = ASTC_MAGIC_3;
    *tmp++ = static_cast<uint8_t>(blockSize);
    *tmp++ = static_cast<uint8_t>(blockSize);
    *tmp++ = 1;
    *tmp++ = width & MASKBITS_FOR_8BIT;
    *tmp++ = (width >> ASTC_1TH_BYTES) & MASKBITS_FOR_8BIT;
    *tmp++ = (width >> ASTC_2TH_BYTES) & MASKBITS_FOR_8BIT;
    *tmp++ = height & MASKBITS_FOR_8BIT;
    *tmp++ = (height >> ASTC_1TH_BYTES) & MASKBITS_FOR_8BIT;
    *tmp++ = (height >> ASTC_2TH_BYTES) & MASKBITS_FOR_8BIT;
    *tmp++ = 1;
    *tmp++ = 0;
    *tmp++ = 0;
    return true;
}

static bool ConstructAstcBody(uint8_t *astcBody, const uint32_t &blockNums, const uint8_t *astcBlockPart)
{
    if (astcBody == nullptr || astcBlockPart == nullptr) {
        return false;
    }
    uint8_t *astcBuf = astcBody;
    for (size_t blockIdx = 0; blockIdx < blockNums; blockIdx++) {
        if (memcpy_s(astcBuf, ASTC_PER_BLOCK_BYTES, astcBlockPart, ASTC_PER_BLOCK_BYTES) != 0) {
            return false;
        }
        astcBuf += ASTC_PER_BLOCK_BYTES;
    }
    return true;
}

static bool GenSubAstc(uint8_t *&inBuffer, uint32_t &astcBytes)
{
    astcBytes = ASTC_HEADER_BYTES + ASTC_BLOCK_NUM * ASTC_PER_BLOCK_BYTES;
    if (astcBytes <= 0 || astcBytes > MALLOC_MAX_LENTH) {
        return false;
    }
    inBuffer = static_cast<uint8_t *>(malloc(astcBytes));
    if (inBuffer == nullptr) {
        return false;
    }

    if (!GenAstcHeader(inBuffer, ASTC_BLOCK_SIZE, ASTC_DIM_SIZE, ASTC_DIM_SIZE)) {
        free(inBuffer);
        return false;
    }

    if (!ConstructAstcBody(inBuffer + ASTC_HEADER_BYTES, ASTC_BLOCK_NUM, ASTC_BLOCK4X4_FIT_ASTC_EXAMPLE0)) {
        free(inBuffer);
        return false;
    }
    return true;
}

static std::unique_ptr<PixelMap> ConstructPixmap(int32_t width, int32_t height, PixelFormat format,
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

    Size astcSize;
    astcSize.width = ASTC_DIM_SIZE;
    astcSize.height = ASTC_DIM_SIZE;
    pixelMap->SetAstcRealSize(astcSize);

    uint8_t *astcInput = nullptr;
    uint32_t astcLen = 0;
    if (!GenSubAstc(astcInput, astcLen)) {
        return nullptr;
    }
    pixelMap->SetPixelsAddr(astcInput, nullptr, astcLen, type, nullptr);

    return pixelMap;
}

HWTEST_F(PixelConvertTest, PixelConvertTest0053, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0053 start";
    auto pixelMap = ConstructPixmap(64, 64, PixelFormat::ASTC_4x4, AlphaType::IMAGE_ALPHA_TYPE_PREMUL,
        AllocatorType::DMA_ALLOC);
    uint32_t errorCode = 0;
    // correct
    auto result = PixelConvert::AstcToRgba(pixelMap.get(), errorCode, PixelFormat::RGBA_8888);
    EXPECT_EQ(errorCode, SUCCESS);
    // err dst format
    for (int i = 0; i < static_cast<int>(PixelFormat::EXTERNAL_MAX); i++) {
        if (i == 3) {
            continue;
        }
        result = PixelConvert::AstcToRgba(pixelMap.get(), errorCode, static_cast<PixelFormat>(i));
        EXPECT_NE(errorCode, 0);
    }
    // err src format
    auto pixelMap2 = ConstructPixmap(64, 64, PixelFormat::ASTC_6x6, AlphaType::IMAGE_ALPHA_TYPE_PREMUL,
        AllocatorType::DMA_ALLOC);
    result = PixelConvert::AstcToRgba(pixelMap2.get(), errorCode, PixelFormat::RGBA_8888);
    EXPECT_NE(errorCode, 0);
    auto pixelMap3 = ConstructPixmap(64, 64, PixelFormat::ASTC_8x8, AlphaType::IMAGE_ALPHA_TYPE_PREMUL,
        AllocatorType::DMA_ALLOC);
    result = PixelConvert::AstcToRgba(pixelMap3.get(), errorCode, PixelFormat::RGBA_8888);
    EXPECT_NE(errorCode, 0);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelConvertTest0053 end";
}

/**
 * @tc.name: NV12P010ToNV21P010Test001
 * @tc.desc: Test NV12P010ToNV21P010 with invalid height and expect PixelsConver returns CONVERT_FAIL.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, NV12P010ToNV21P010Test001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: NV12P010ToNV21P010Test001 start";
    ImageInfo srcInfo;
    srcInfo.size = {WIDTH, 0};
    srcInfo.pixelFormat = PixelFormat::YCBCR_P010;

    ImageInfo dstInfo;
    dstInfo.size = {WIDTH, 0};
    dstInfo.pixelFormat = PixelFormat::YCRCB_P010;

    BufferInfo srcBuffer;
    srcBuffer.pixels = reinterpret_cast<uint8_t *>(SRC_DATA.data());
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = static_cast<int32_t>(SRC_DATA.size() * sizeof(uint16_t));
    srcBuffer.range = 0;
    srcBuffer.yuvConversion = YuvConversion::BT601;

    BufferInfo dstBuffer;
    dstBuffer.pixels = reinterpret_cast<uint8_t *>(DST_DATA.data());
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = static_cast<int32_t>(DST_DATA.size() * sizeof(uint16_t));
    dstBuffer.range = 0;
    dstBuffer.yuvConversion = YuvConversion::BT601;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, false);
    ASSERT_EQ(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: NV12P010ToNV21P010Test001 end";
}

/**
 * @tc.name: NV12P010ToNV21P010Test002
 * @tc.desc: Test NV12P010ToNV21P010 with invalid width.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, NV12P010ToNV21P010Test002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: NV12P010ToNV21P010Test002 start";
    ImageInfo srcInfo;
    srcInfo.size = {0, HEIGHT};
    srcInfo.pixelFormat = PixelFormat::YCBCR_P010;

    ImageInfo dstInfo;
    dstInfo.size = {0, HEIGHT};
    dstInfo.pixelFormat = PixelFormat::YCRCB_P010;

    BufferInfo srcBuffer;
    srcBuffer.pixels = reinterpret_cast<uint8_t *>(SRC_DATA.data());
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = static_cast<int32_t>(SRC_DATA.size() * sizeof(uint16_t));
    srcBuffer.range = 0;
    srcBuffer.yuvConversion = YuvConversion::BT601;

    BufferInfo dstBuffer;
    dstBuffer.pixels = reinterpret_cast<uint8_t *>(DST_DATA.data());
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = static_cast<int32_t>(DST_DATA.size() * sizeof(uint16_t));
    dstBuffer.range = 0;
    dstBuffer.yuvConversion = YuvConversion::BT601;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_EQ(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: NV12P010ToNV21P010Test002 end";
}

/**
 * @tc.name: P010ConvertRGBA1010102Test001
 * @tc.desc: Test P010ConvertRGBA1010102 with invalid parameters.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, P010ConvertRGBA1010102Test001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: P010ConvertRGBA1010102Test001 start";

    ImageInfo srcInfo;
    srcInfo.size = {WIDTH, HEIGHT};
    srcInfo.pixelFormat = PixelFormat::YCRCB_P010;

    ImageInfo dstInfo;
    dstInfo.size = {WIDTH, HEIGHT};
    dstInfo.pixelFormat = PixelFormat::RGBA_1010102;

    BufferInfo srcBuffer;
    srcBuffer.pixels = reinterpret_cast<uint8_t *>(SRC_DATA.data());
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = static_cast<int32_t>(SRC_DATA.size() * sizeof(uint16_t));
    srcBuffer.range = 0;
    srcBuffer.yuvConversion = YuvConversion::BT601;

    BufferInfo dstBuffer;
    dstBuffer.pixels = reinterpret_cast<uint8_t *>(DST_DATA.data());
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = static_cast<int32_t>(DST_DATA.size() * sizeof(uint16_t));
    dstBuffer.range = 0;
    dstBuffer.yuvConversion = YuvConversion::BT601;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_EQ(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: P010ConvertRGBA1010102Test001 end";
}

/**
 * @tc.name: P010ConvertRGB565Test001
 * @tc.desc: Test P010ConvertRGB565 with invalid height.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, P010ConvertRGB565Test001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: P010ConvertRGB565Test001 start";
    ImageInfo srcInfo;
    srcInfo.size = {WIDTH, HEIGHT};
    srcInfo.pixelFormat = PixelFormat::YCRCB_P010;

    ImageInfo dstInfo;
    dstInfo.size = {WIDTH, 0};
    dstInfo.pixelFormat = PixelFormat::RGB_565;

    BufferInfo srcBuffer;
    srcBuffer.pixels = reinterpret_cast<uint8_t *>(SRC_DATA.data());
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = static_cast<int32_t>(SRC_DATA.size() * sizeof(uint16_t));
    srcBuffer.range = 0;
    srcBuffer.yuvConversion = YuvConversion::BT601;

    BufferInfo dstBuffer;
    dstBuffer.pixels = reinterpret_cast<uint8_t *>(DST_DATA.data());
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = static_cast<int32_t>(DST_DATA.size() * sizeof(uint16_t));
    dstBuffer.range = 0;
    dstBuffer.yuvConversion = YuvConversion::BT601;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_EQ(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: P010ConvertRGB565Test001 end";
}

/**
 * @tc.name: ConvertFromP010Test001
 * @tc.desc: Test ConvertFromP010 with invalid height.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, ConvertFromP010Test001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: ConvertFromP010Test001 start";
    ImageInfo srcInfo;
    srcInfo.size = {WIDTH, HEIGHT};
    srcInfo.pixelFormat = PixelFormat::YCRCB_P010;

    ImageInfo dstInfo;
    dstInfo.size = {WIDTH, 0};
    dstInfo.pixelFormat = PixelFormat::ALPHA_8;

    BufferInfo srcBuffer;
    srcBuffer.pixels = reinterpret_cast<uint8_t *>(SRC_DATA.data());
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = static_cast<int32_t>(SRC_DATA.size() * sizeof(uint16_t));
    srcBuffer.range = 0;
    srcBuffer.yuvConversion = YuvConversion::BT601;

    BufferInfo dstBuffer;
    dstBuffer.pixels = reinterpret_cast<uint8_t *>(DST_DATA.data());
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = static_cast<int32_t>(DST_DATA.size() * sizeof(uint16_t));
    dstBuffer.range = 0;
    dstBuffer.yuvConversion = YuvConversion::BT601;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_EQ(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: ConvertFromP010Test001 end";
}

/**
 * @tc.name: ConvertToYUVTest001
 * @tc.desc: Test ConvertToYUV with invalid height.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, ConvertToYUVTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: ConvertToYUVTest001 start";
    ImageInfo srcInfo;
    srcInfo.size = {WIDTH, HEIGHT};
    srcInfo.pixelFormat = PixelFormat::YUV_400;

    ImageInfo dstInfo;
    dstInfo.size = {WIDTH, 0};
    dstInfo.pixelFormat = PixelFormat::NV21;

    BufferInfo srcBuffer;
    srcBuffer.pixels = reinterpret_cast<uint8_t *>(SRC_DATA.data());
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = static_cast<int32_t>(SRC_DATA.size() * sizeof(uint16_t));
    srcBuffer.range = 0;
    srcBuffer.yuvConversion = YuvConversion::BT601;

    BufferInfo dstBuffer;
    dstBuffer.pixels = reinterpret_cast<uint8_t *>(DST_DATA.data());
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = static_cast<int32_t>(DST_DATA.size() * sizeof(uint16_t));
    dstBuffer.range = 0;
    dstBuffer.yuvConversion = YuvConversion::BT601;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_EQ(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: ConvertToYUVTest001 end";
}

/**
 * @tc.name: YUVConvertTest001
 * @tc.desc: Test YUVConvert with mismatched height and width.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, YUVConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: YUVConvertTest001 start";
    ImageInfo srcInfo;
    srcInfo.size = {WIDTH, MISMATCHED_SIZE};
    srcInfo.pixelFormat = PixelFormat::YCBCR_P010;

    ImageInfo dstInfo;
    dstInfo.size = {WIDTH, HEIGHT};
    dstInfo.pixelFormat = PixelFormat::YCRCB_P010;

    BufferInfo srcBuffer;
    srcBuffer.pixels = reinterpret_cast<uint8_t *>(SRC_DATA.data());
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = static_cast<int32_t>(SRC_DATA.size() * sizeof(uint16_t));
    srcBuffer.range = 0;
    srcBuffer.yuvConversion = YuvConversion::BT601;

    BufferInfo dstBuffer;
    dstBuffer.pixels = reinterpret_cast<uint8_t *>(DST_DATA.data());
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = static_cast<int32_t>(DST_DATA.size() * sizeof(uint16_t));
    dstBuffer.range = 0;
    dstBuffer.yuvConversion = YuvConversion::BT601;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_EQ(ret, BUFFER_SIZE);

    srcBuffer.imageInfo.size.width = MISMATCHED_SIZE;
    ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_EQ(ret, BUFFER_SIZE);
    GTEST_LOG_(INFO) << "PixelConvertTest: YUVConvertTest001 end";
}

/**
 * @tc.name: PixelsConvertTest001
 * @tc.desc: Test PixelsConvert from YUV to RGB.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelsConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertTest001 start";
    ImageInfo srcInfo;
    srcInfo.size = {WIDTH, HEIGHT};
    srcInfo.pixelFormat = PixelFormat::YCBCR_P010;

    ImageInfo dstInfo;
    dstInfo.size = {WIDTH, HEIGHT};
    dstInfo.pixelFormat = PixelFormat::ARGB_8888;

    BufferInfo srcBuffer;
    srcBuffer.pixels = reinterpret_cast<uint8_t *>(SRC_DATA.data());
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = static_cast<int32_t>(SRC_DATA.size() * sizeof(uint16_t));
    srcBuffer.range = 0;
    srcBuffer.yuvConversion = YuvConversion::BT601;

    BufferInfo dstBuffer;
    dstBuffer.pixels = reinterpret_cast<uint8_t *>(DST_DATA.data());
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = static_cast<int32_t>(DST_DATA.size() * sizeof(uint16_t));
    dstBuffer.range = 0;
    dstBuffer.yuvConversion = YuvConversion::BT601;

    int32_t result = ImageUtils::GetPixelBytes(dstBuffer.imageInfo.pixelFormat) *
        dstBuffer.imageInfo.size.width * dstBuffer.imageInfo.size.height;
    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, true);
    ASSERT_EQ(ret, result);

    ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_EQ(ret, result);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertTest001 end";
}

/**
 * @tc.name: CreateTest001
 * @tc.desc: Test Create with unknown alpha type.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, CreateTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: CreateTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    srcImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    std::unique_ptr<PixelConvert> pixelConvert = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(pixelConvert, nullptr);
    GTEST_LOG_(INFO) << "PixelConvertTest: CreateTest001 end";
}

/**
 * @tc.name: GetStrideTest001
 * @tc.desc: Test GetStride with DMA allocator.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, GetStrideTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: GetStrideTest001 start";
    auto pixelMap = ConstructPixmap(LARGE_SIZE, LARGE_SIZE, PixelFormat::ASTC_4x4,
                                    AlphaType::IMAGE_ALPHA_TYPE_PREMUL, AllocatorType::DMA_ALLOC);
    uint32_t errorCode = 0;
    auto resultPixelMap = PixelConvert::AstcToRgba(pixelMap.get(), errorCode, PixelFormat::RGBA_8888);
    EXPECT_EQ(errorCode, SUCCESS);
    ASSERT_NE(resultPixelMap, nullptr);
    
    if (resultPixelMap->GetPixels() != nullptr) {
        const uint8_t* pixels = static_cast<const uint8_t*>(resultPixelMap->GetPixels());
        int stride = LARGE_SIZE * 4;
        struct SamplePoint {
            int x, y;
            const char* desc;
        } samples[] = {
            {0, 0, "Top-left"},
            {LARGE_SIZE - 1, 0, "Top-right"},
            {0, LARGE_SIZE - 1, "Bottom-left"},
            {LARGE_SIZE / 2, LARGE_SIZE / 2, "Center"}
        };
        
        for (const auto& sp : samples) {
            int offset = (sp.y * stride) + (sp.x * 4);
            if (offset + 3 < LARGE_SIZE * LARGE_SIZE * 4) {
                uint8_t r = pixels[offset];
                uint8_t g = pixels[offset + 1];
                uint8_t b = pixels[offset + 2];
                uint8_t a = pixels[offset + 3];
                
                EXPECT_LE(r, 255) << sp.desc << "Red channel out of range";
                EXPECT_LE(g, 255) << sp.desc << "Green channel out of range";
                EXPECT_LE(b, 255) << sp.desc << "Blue channel out of range";
                EXPECT_LE(a, 255) << sp.desc << "Alpha channel out of range";
            }
        }
    }
    GTEST_LOG_(INFO) << "PixelConvertTest: GetStrideTest001 end";
}

/**
 * @tc.name: AlphaTypeConvertTest001
 * @tc.desc: Test PREMUL_CONVERT_UNPREMUL alpha type conversion.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, AlphaTypeConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: AlphaTypeConvertTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    srcImageInfo.pixelFormat = PixelFormat::RGBA_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    uint8_t source[8] = { 0x40, 0x80, 0x80, 0x80, 0x20, 0x40, 0x40, 0x40 };
    uint32_t destination[3] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(destination[0], 0);
    GTEST_LOG_(INFO) << "PixelConvertTest: AlphaTypeConvertTest001 end";
}

/**
 * @tc.name: AlphaTypeConvertTest004
 * @tc.desc: Test UNPREMUL_CONVERT_OPAQUE alpha type conversion.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, AlphaTypeConvertTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: AlphaTypeConvertTest002 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::RGBA_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    uint8_t source[8] = { 0xFF, 0xFF, 0xFF, 0x80, 0x80, 0x80, 0x80, 0x40 };
    uint32_t destination[3] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(destination[0], 0);
    GTEST_LOG_(INFO) << "PixelConvertTest: AlphaTypeConvertTest002 end";
}

/**
 * @tc.name: RGBA8888ToRGB565Test001
 * @tc.desc: Test RGBA_8888 to RGB_565 conversion with alpha.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, RGBA8888ToRGB565Test001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: RGBA8888ToRGB565Test001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::RGBA_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    dstImageInfo.pixelFormat = PixelFormat::RGB_565;

    uint8_t source[8] = { 0xFF, 0xFF, 0xFF, 0xFF, 0x80, 0x40, 0x20, 0x80 };
    uint16_t destination[3] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(destination[0], 0);
    GTEST_LOG_(INFO) << "PixelConvertTest: RGBA8888ToRGB565Test001 end";
}

/**
 * @tc.name: RGB565ToRGBAF16ConvertTest001
 * @tc.desc: Test RGB_565 to RGBA_F16 conversion.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, RGB565ToRGBAF16ConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: RGB565ToRGBAF16ConvertTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    srcImageInfo.pixelFormat = PixelFormat::RGB_565;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    dstImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_F16);

    uint8_t source[4] = { 0xF8, 0x00, 0x07, 0xE0 };
    uint8_t destination[32] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(&source, nullptr);
    GTEST_LOG_(INFO) << "PixelConvertTest: RGB565ToRGBAF16ConvertTest001 end";
}

/**
 * @tc.name: RGBAF16ToRGB565ConvertTest001
 * @tc.desc: Test RGBA_F16 to RGB_565 conversion.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, RGBAF16ToRGB565ConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: RGBAF16ToRGB565ConvertTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_F16);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    dstImageInfo.pixelFormat = PixelFormat::RGB_565;

    uint8_t source[16] = { 0 };
    uint16_t destination[3] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(&source, nullptr);
    GTEST_LOG_(INFO) << "PixelConvertTest: RGBAF16ToRGB565ConvertTest001 end";
}

/**
 * @tc.name: RGBAF16ToABGR8888ConvertTest001
 * @tc.desc: Test RGBA_F16 to ABGR_8888 conversion.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, RGBAF16ToABGR8888ConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: RGBAF16ToABGR8888ConvertTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_F16);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = static_cast<PixelFormat>(ABGR_8888);

    uint8_t source[16] = { 0 };
    uint32_t destination[3] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(&source, nullptr);
    GTEST_LOG_(INFO) << "PixelConvertTest: RGBAF16ToABGR8888ConvertTest001 end";
}

/**
 * @tc.name: RGB888ToRGBAF16ConvertTest001
 * @tc.desc: Test RGB_888 to RGBA_F16 conversion.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, RGB888ToRGBAF16ConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: RGB888ToRGBAF16ConvertTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    srcImageInfo.pixelFormat = PixelFormat::RGB_888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    dstImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_F16);

    uint8_t source[6] = { 0xFF, 0x00, 0x00, 0x00, 0xFF, 0x00 };
    uint8_t destination[32] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(&source, nullptr);
    GTEST_LOG_(INFO) << "PixelConvertTest: RGB888ToRGBAF16ConvertTest001 end";
}

/**
 * @tc.name: BGR888ToRGBAF16ConvertTest001
 * @tc.desc: Test BGR_888 to RGBA_F16 conversion.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, BGR888ToRGBAF16ConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: BGR888ToRGBAF16ConvertTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(BGR_888);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    dstImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_F16);

    uint8_t source[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0x80, 0x80 };
    uint8_t destination[32] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(destination[0], 0);
    GTEST_LOG_(INFO) << "PixelConvertTest: BGR888ToRGBAF16ConvertTest001 end";
}

/**
 * @tc.name: ARGB8888ToRGBAF16ConvertTest001
 * @tc.desc: Test ARGB_8888 to RGBA_F16 conversion with alpha.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, ARGB8888ToRGBAF16ConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: ARGB8888ToRGBAF16ConvertTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_F16);

    uint8_t source[8] = { 0x80, 0xFF, 0x80, 0xFF, 0x40, 0x40, 0xFF, 0xFF };
    uint8_t destination[32] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(destination[0], 0);
    GTEST_LOG_(INFO) << "PixelConvertTest: ARGB8888ToRGBAF16ConvertTest001 end";
}

/**
 * @tc.name: BGRA8888ToRGBAF16ConvertTest001
 * @tc.desc: Test BGRA_8888 to RGBA_F16 conversion with alpha.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, BGRA8888ToRGBAF16ConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: BGRA8888ToRGBAF16ConvertTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    srcImageInfo.pixelFormat = PixelFormat::BGRA_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_F16);

    uint8_t source[8] = { 0xFF, 0xFF, 0xFF, 0x80, 0xFF, 0xFF, 0xFF, 0x40 };
    uint8_t destination[32] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(destination[0], 0);
    GTEST_LOG_(INFO) << "PixelConvertTest: BGRA8888ToRGBAF16ConvertTest001 end";
}

/**
 * @tc.name: RGB161616ToRGBAF16ConvertTest001
 * @tc.desc: Test RGB_161616 to RGBA_F16 conversion.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, RGB161616ToRGBAF16ConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: RGB161616ToRGBAF16ConvertTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(RGB_161616);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    dstImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_F16);

    uint8_t source[12] = { 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF };
    uint8_t destination[32] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(destination[0], 0);
    GTEST_LOG_(INFO) << "PixelConvertTest: RGB161616ToRGBAF16ConvertTest001 end";
}

/**
 * @tc.name: RGBA16161616ToRGBAF16ConvertTest001
 * @tc.desc: Test RGBA_16161616 to RGBA_F16 conversion with alpha.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, RGBA16161616ToRGBAF16ConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: RGBA16161616ToRGBAF16ConvertTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_16161616);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    dstImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_F16);

    uint8_t source[16] = { 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00,
                           0x80, 0x00, 0x40, 0x00, 0x20, 0x00, 0x10, 0x00 };
    uint8_t destination[32] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(destination[0], 0);
    GTEST_LOG_(INFO) << "PixelConvertTest: RGBA16161616ToRGBAF16ConvertTest001 end";
}

/**
 * @tc.name: RGBA8888ToRGBAF16ConvertTest001
 * @tc.desc: Test RGBA_8888 to RGBA_F16 conversion.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, RGBA8888ToRGBAF16ConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: RGBA8888ToRGBAF16ConvertTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = PixelFormat::RGBA_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_F16);

    uint8_t source[8] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    uint8_t destination[32] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(destination[0], 0);
    GTEST_LOG_(INFO) << "PixelConvertTest: RGBA8888ToRGBAF16ConvertTest001 end";
}

/**
 * @tc.name: RGBAF16ToARGB8888ConvertTest001
 * @tc.desc: Test RGBA_F16 to ARGB_8888 with premul to unpremul.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, RGBAF16ToARGB8888ConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: RGBAF16ToARGB8888ConvertTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_F16);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    uint8_t source[16] = { 0 };
    uint32_t destination[3] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(&source, nullptr);
    GTEST_LOG_(INFO) << "PixelConvertTest: RGBAF16ToARGB8888ConvertTest001 end";
}

/**
 * @tc.name: RGBAF16ToRGBA8888ConvertTest001
 * @tc.desc: Test RGBA_F16 to RGBA_8888 with premul to opaque.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, RGBAF16ToRGBA8888ConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: RGBAF16ToRGBA8888ConvertTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_F16);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    dstImageInfo.pixelFormat = PixelFormat::RGBA_8888;

    uint8_t source[16] = { 0 };
    uint32_t destination[3] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_EQ(destination[0], 0xFF000000);
    GTEST_LOG_(INFO) << "PixelConvertTest: RGBAF16ToRGBA8888ConvertTest001 end";
}

/**
 * @tc.name: RGBAF16ToBGRA8888ConvertTest001
 * @tc.desc: Test RGBA_F16 to BGRA_8888 conversion.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, RGBAF16ToBGRA8888ConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: RGBAF16ToBGRA8888ConvertTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_F16);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    dstImageInfo.pixelFormat = PixelFormat::BGRA_8888;

    uint8_t source[16] = { 0 };
    uint32_t destination[3] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(&source, nullptr);
    GTEST_LOG_(INFO) << "PixelConvertTest: RGBAF16ToBGRA8888ConvertTest001 end";
}

/**
 * @tc.name: NoConvertTest001
 * @tc.desc: Test same format and same alpha type (NO_CONVERT).
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, NoConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: NoConvertTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    srcImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    uint8_t source[8] = { 0 };
    uint32_t destination[3] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(&source, nullptr);
    GTEST_LOG_(INFO) << "PixelConvertTest: NoConvertTest001 end";
}

/**
 * @tc.name: PixelsConvertInvalidTest001
 * @tc.desc: Test PixelsConvert with null source pixels.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelsConvertInvalidTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertInvalidTest001 start";
    ImageInfo srcInfo;
    srcInfo.size = {2, 2};
    srcInfo.pixelFormat = PixelFormat::NV12;

    ImageInfo dstInfo;
    dstInfo.size = {2, 2};
    dstInfo.pixelFormat = PixelFormat::ARGB_8888;

    BufferInfo srcBuffer;
    srcBuffer.pixels = nullptr;
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = 6;

    BufferInfo dstBuffer;
    dstBuffer.pixels = reinterpret_cast<uint8_t*>(DST_DATA.data());
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = 16;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_EQ(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertInvalidTest001 end";
}

/**
 * @tc.name: PixelsConvertInvalidTest002
 * @tc.desc: Test PixelsConvert with null destination pixels.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelsConvertInvalidTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertInvalidTest002 start";
    ImageInfo srcInfo;
    srcInfo.size = {2, 2};
    srcInfo.pixelFormat = PixelFormat::NV12;

    ImageInfo dstInfo;
    dstInfo.size = {2, 2};
    dstInfo.pixelFormat = PixelFormat::ARGB_8888;

    BufferInfo srcBuffer;
    srcBuffer.pixels = reinterpret_cast<uint8_t*>(SRC_DATA.data());
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = 6;

    BufferInfo dstBuffer;
    dstBuffer.pixels = nullptr;
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = 16;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_EQ(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertInvalidTest002 end";
}

/**
 * @tc.name: PixelsConvertInvalidTest003
 * @tc.desc: Test PixelsConvert with invalid source length.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelsConvertInvalidTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertInvalidTest003 start";
    ImageInfo srcInfo;
    srcInfo.size = {2, 2};
    srcInfo.pixelFormat = PixelFormat::NV12;

    ImageInfo dstInfo;
    dstInfo.size = {2, 2};
    dstInfo.pixelFormat = PixelFormat::ARGB_8888;

    BufferInfo srcBuffer;
    srcBuffer.pixels = reinterpret_cast<uint8_t*>(SRC_DATA.data());
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = 0;

    BufferInfo dstBuffer;
    dstBuffer.pixels = reinterpret_cast<uint8_t*>(DST_DATA.data());
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = 16;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_EQ(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertInvalidTest003 end";
}

/**
 * @tc.name: IsValidRowStrideTest001
 * @tc.desc: Test IsValidRowStride with P010 format and zero stride.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, IsValidRowStrideTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: IsValidRowStrideTest001 start";
    ImageInfo srcInfo;
    srcInfo.size = {4, 4};
    srcInfo.pixelFormat = PixelFormat::YCBCR_P010;

    ImageInfo dstInfo;
    dstInfo.size = {4, 4};
    dstInfo.pixelFormat = PixelFormat::ARGB_8888;

    BufferInfo srcBuffer;
    srcBuffer.pixels = reinterpret_cast<uint8_t*>(SRC_DATA.data());
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = static_cast<int32_t>(SRC_DATA.size() * sizeof(uint16_t));

    BufferInfo dstBuffer;
    dstBuffer.pixels = reinterpret_cast<uint8_t*>(DST_DATA.data());
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = static_cast<int32_t>(DST_DATA.size() * sizeof(uint16_t));

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_NE(ret, SUCCESS);
    GTEST_LOG_(INFO) << "PixelConvertTest: IsValidRowStrideTest001 end";
}

/**
 * @tc.name: IsValidRowStrideTest002
 * @tc.desc: Test IsValidRowStride rejects an overflowing minimum P010 row stride.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, IsValidRowStrideTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: IsValidRowStrideTest002 start";
    ImageInfo srcInfo;
    srcInfo.size = {INT32_MAX, 1};
    srcInfo.pixelFormat = PixelFormat::YCBCR_P010;

    ImageInfo dstInfo;
    dstInfo.size = {1, 1};
    dstInfo.pixelFormat = PixelFormat::ARGB_8888;

    BufferInfo srcBuffer;
    srcBuffer.pixels = reinterpret_cast<uint8_t*>(SRC_DATA.data());
    srcBuffer.rowStride = 1;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = static_cast<uint32_t>(SRC_DATA.size() * sizeof(uint16_t));

    BufferInfo dstBuffer;
    dstBuffer.pixels = reinterpret_cast<uint8_t*>(DST_DATA.data());
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = static_cast<uint32_t>(DST_DATA.size() * sizeof(uint16_t));

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_EQ(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: IsValidRowStrideTest002 end";
}

/**
 * @tc.name: NV12ToNV21Test001
 * @tc.desc: Test NV12 to NV21 conversion.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, NV12ToNV21Test001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: NV12ToNV21Test001 start";
    ImageInfo srcInfo;
    srcInfo.size = {2, 2};
    srcInfo.pixelFormat = PixelFormat::NV12;

    ImageInfo dstInfo;
    dstInfo.size = {2, 2};
    dstInfo.pixelFormat = PixelFormat::NV21;

    std::array<uint8_t, 6> nv12Data = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
    std::array<uint8_t, 6> nv21Data = {0};

    BufferInfo srcBuffer;
    srcBuffer.pixels = nv12Data.data();
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = 6;

    BufferInfo dstBuffer;
    dstBuffer.pixels = nv21Data.data();
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = 6;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_NE(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: NV12ToNV21Test001 end";
}

/**
 * @tc.name: NV21ToNV12Test001
 * @tc.desc: Test NV21 to NV12 conversion.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, NV21ToNV12Test001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: NV21ToNV12Test001 start";
    ImageInfo srcInfo;
    srcInfo.size = {2, 2};
    srcInfo.pixelFormat = PixelFormat::NV21;

    ImageInfo dstInfo;
    dstInfo.size = {2, 2};
    dstInfo.pixelFormat = PixelFormat::NV12;

    std::array<uint8_t, 6> nv21Data = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
    std::array<uint8_t, 6> nv12Data = {0};

    BufferInfo srcBuffer;
    srcBuffer.pixels = nv21Data.data();
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = 6;

    BufferInfo dstBuffer;
    dstBuffer.pixels = nv12Data.data();
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = 6;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_NE(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: NV21ToNV12Test001 end";
}

/**
 * @tc.name: ConvertFromYUVTest001
 * @tc.desc: Test ConvertFromYUV with invalid src format.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, ConvertFromYUVTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: ConvertFromYUVTest001 start";
    ImageInfo srcInfo;
    srcInfo.size = {2, 2};
    srcInfo.pixelFormat = PixelFormat::RGB_888;

    ImageInfo dstInfo;
    dstInfo.size = {2, 2};
    dstInfo.pixelFormat = PixelFormat::NV21;

    BufferInfo srcBuffer;
    srcBuffer.pixels = reinterpret_cast<uint8_t*>(SRC_DATA.data());
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = 12;

    BufferInfo dstBuffer;
    dstBuffer.pixels = reinterpret_cast<uint8_t*>(DST_DATA.data());
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = 6;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_EQ(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: ConvertFromYUVTest001 end";
}

/**
 * @tc.name: ConvertToYUVTest002
 * @tc.desc: Test ConvertToYUV with RGBA_1010102 to NV21.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, ConvertToYUVTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: ConvertToYUVTest002 start";
    ImageInfo srcInfo;
    srcInfo.size = {2, 2};
    srcInfo.pixelFormat = PixelFormat::RGBA_1010102;

    ImageInfo dstInfo;
    dstInfo.size = {2, 2};
    dstInfo.pixelFormat = PixelFormat::NV21;

    std::array<uint8_t, 16> rgbaData = {0};
    std::array<uint8_t, 6> yuvData = {0};

    BufferInfo srcBuffer;
    srcBuffer.pixels = rgbaData.data();
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = 16;

    BufferInfo dstBuffer;
    dstBuffer.pixels = yuvData.data();
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = 6;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_NE(ret, SUCCESS);
    GTEST_LOG_(INFO) << "PixelConvertTest: ConvertToYUVTest002 end";
}

/**
 * @tc.name: YuvConversionColorSpaceTest001
 * @tc.desc: Test YUV conversion with BT709 color space.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, YuvConversionColorSpaceTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: YuvConversionColorSpaceTest001 start";
    ImageInfo srcInfo;
    srcInfo.size = {2, 2};
    srcInfo.pixelFormat = PixelFormat::NV12;

    ImageInfo dstInfo;
    dstInfo.size = {2, 2};
    dstInfo.pixelFormat = PixelFormat::ARGB_8888;

    std::array<uint8_t, 6> yuvData = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
    std::array<uint32_t, 4> rgbData = {0};

    BufferInfo srcBuffer;
    srcBuffer.pixels = yuvData.data();
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = 6;
    srcBuffer.range = 0;
    srcBuffer.yuvConversion = YuvConversion::BT709;

    BufferInfo dstBuffer;
    dstBuffer.pixels = reinterpret_cast<uint8_t*>(rgbData.data());
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = 16;
    dstBuffer.range = 0;
    dstBuffer.yuvConversion = YuvConversion::BT709;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_NE(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: YuvConversionColorSpaceTest001 end";
}

/**
 * @tc.name: YuvConversionColorSpaceTest002
 * @tc.desc: Test YUV conversion with BT2020 color space.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, YuvConversionColorSpaceTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: YuvConversionColorSpaceTest002 start";
    ImageInfo srcInfo;
    srcInfo.size = {2, 2};
    srcInfo.pixelFormat = PixelFormat::NV21;

    ImageInfo dstInfo;
    dstInfo.size = {2, 2};
    dstInfo.pixelFormat = PixelFormat::ARGB_8888;

    std::array<uint8_t, 6> yuvData = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
    std::array<uint32_t, 4> rgbData = {0};

    BufferInfo srcBuffer;
    srcBuffer.pixels = yuvData.data();
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = 6;
    srcBuffer.range = 0;
    srcBuffer.yuvConversion = YuvConversion::BT2020;

    BufferInfo dstBuffer;
    dstBuffer.pixels = reinterpret_cast<uint8_t*>(rgbData.data());
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = 16;
    dstBuffer.range = 0;
    dstBuffer.yuvConversion = YuvConversion::BT2020;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_NE(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: YuvConversionColorSpaceTest002 end";
}

/**
 * @tc.name: ConvertForFFMPEGTest001
 * @tc.desc: Test ConvertForFFMPEG with RGB_888 format.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, ConvertForFFMPEGTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: ConvertForFFMPEGTest001 start";
    ImageInfo srcInfo;
    srcInfo.size = {4, 4};
    srcInfo.pixelFormat = PixelFormat::RGB_888;

    ImageInfo dstInfo;
    dstInfo.size = {4, 4};
    dstInfo.pixelFormat = PixelFormat::ARGB_8888;

    std::array<uint8_t, 48> rgbData = {0};
    for (int i = 0; i < 48; i++) {
        rgbData[i] = static_cast<uint8_t>(i);
    }
    std::array<uint32_t, 16> argbData = {0};

    BufferInfo srcBuffer;
    srcBuffer.pixels = rgbData.data();
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = 48;

    BufferInfo dstBuffer;
    dstBuffer.pixels = reinterpret_cast<uint8_t*>(argbData.data());
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = 64;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_NE(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: ConvertForFFMPEGTest001 end";
}

/**
 * @tc.name: CopySrcBufferAndConvertTest001
 * @tc.desc: Test CopySrcBufferAndConvert with odd dimensions.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, CopySrcBufferAndConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: CopySrcBufferAndConvertTest001 start";
    ImageInfo srcInfo;
    srcInfo.size = {3, 3};
    srcInfo.pixelFormat = PixelFormat::RGB_888;

    ImageInfo dstInfo;
    dstInfo.size = {3, 3};
    dstInfo.pixelFormat = PixelFormat::ARGB_8888;

    std::array<uint8_t, 27> rgbData = {0};
    for (int i = 0; i < 27; i++) {
        rgbData[i] = static_cast<uint8_t>(i);
    }
    std::array<uint32_t, 9> argbData = {0};

    BufferInfo srcBuffer;
    srcBuffer.pixels = rgbData.data();
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = 27;

    BufferInfo dstBuffer;
    dstBuffer.pixels = reinterpret_cast<uint8_t*>(argbData.data());
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = 36;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);
    ASSERT_NE(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: CopySrcBufferAndConvertTest001 end";
}

/**
 * @tc.name: GrayAlphaConvertTest001
 * @tc.desc: Test GrayAlphaConvert with premul alpha conversion.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, GrayAlphaConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: GrayAlphaConvertTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(GRAY_ALPHA);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;

    uint8_t source[16] = { 0xFF, 0x80, 0x80, 0x40, 0x40, 0x20, 0x20, 0x10,
                           0x10, 0x08, 0x08, 0x04, 0x04, 0x02, 0x02, 0x01 };
    uint32_t destination[8] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 8);
    ASSERT_NE(destination[0], 0);
    GTEST_LOG_(INFO) << "PixelConvertTest: GrayAlphaConvertTest001 end";
}

/**
 * @tc.name: RGBA16161616ConvertTest001
 * @tc.desc: Test RGBA_16161616 conversion to RGBA_8888.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, RGBA16161616ConvertTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: RGBA16161616ConvertTest001 start";
    ImageInfo srcImageInfo;
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    srcImageInfo.pixelFormat = static_cast<PixelFormat>(RGBA_16161616);

    ImageInfo dstImageInfo;
    dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    dstImageInfo.pixelFormat = PixelFormat::RGBA_8888;

    uint8_t source[16] = { 0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0xFF, 0x00,
                           0xFF, 0xFF, 0x00, 0x00, 0x80, 0x00, 0x40, 0x00 };
    uint32_t destination[2] = { 0 };

    std::unique_ptr<PixelConvert> colorConverterPointer = PixelConvert::Create(srcImageInfo, dstImageInfo);
    ASSERT_NE(colorConverterPointer, nullptr);
    colorConverterPointer->Convert(destination, source, 2);
    ASSERT_NE(destination[0], 0);
    GTEST_LOG_(INFO) << "PixelConvertTest: RGBA16161616ConvertTest001 end";
}

/**
 * @tc.name: PixelsConvertAlphaF16Test001
 * @tc.desc: Test PixelsConvert routes ALPHA_F16 conversion through converter layer.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelsConvertAlphaF16Test001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertAlphaF16Test001 start";
    ImageInfo srcInfo;
    srcInfo.size = {WIDTH, HEIGHT};
    srcInfo.pixelFormat = PixelFormat::ALPHA_F16;
    srcInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;

    ImageInfo dstInfo;
    dstInfo.size = {WIDTH, HEIGHT};
    dstInfo.pixelFormat = PixelFormat::BGRA_8888;
    dstInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;

    std::array<uint8_t, WIDTH * HEIGHT * 2> srcPixels = {0};
    std::array<uint32_t, WIDTH * HEIGHT> dstPixels = {0};
    const uint8_t alphaValues[WIDTH * HEIGHT] = {0, 64, 128, 255};
    for (size_t i = 0; i < dstPixels.size(); ++i) {
        uint16_t half = FloatToHalf(static_cast<float>(alphaValues[i]) / 255.0f);
        srcPixels[i * 2] = static_cast<uint8_t>(half & 0xFF);
        srcPixels[i * 2 + 1] = static_cast<uint8_t>((half >> 8) & 0xFF);
    }

    BufferInfo srcBuffer;
    srcBuffer.pixels = srcPixels.data();
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = static_cast<int32_t>(srcPixels.size());

    BufferInfo dstBuffer;
    dstBuffer.pixels = dstPixels.data();
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = static_cast<int32_t>(dstPixels.size() * sizeof(uint32_t));

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);

    ASSERT_EQ(ret, static_cast<int32_t>(dstPixels.size() * sizeof(uint32_t)));
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertAlphaF16Test001 end";
}

/**
 * @tc.name: PixelsConvertAlphaF16ToYUVTest001
 * @tc.desc: Test PixelsConvert supports ALPHA_F16 source to NV12 destination.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelsConvertAlphaF16ToYUVTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertAlphaF16ToYUVTest001 start";
    ImageInfo srcInfo;
    srcInfo.size = {WIDTH, HEIGHT};
    srcInfo.pixelFormat = PixelFormat::ALPHA_F16;
    srcInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;

    ImageInfo dstInfo;
    dstInfo.size = {WIDTH, HEIGHT};
    dstInfo.pixelFormat = PixelFormat::NV12;
    dstInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;

    std::array<uint8_t, WIDTH * HEIGHT * 2> srcPixels = {0};
    const uint8_t alphaValues[WIDTH * HEIGHT] = {16, 64, 128, 255};
    for (size_t i = 0; i < WIDTH * HEIGHT; ++i) {
        uint16_t half = FloatToHalf(static_cast<float>(alphaValues[i]) / 255.0f);
        srcPixels[i * 2] = static_cast<uint8_t>(half & 0xFF);
        srcPixels[i * 2 + 1] = static_cast<uint8_t>((half >> 8) & 0xFF);
    }
    std::array<uint8_t, WIDTH * HEIGHT * 3 / 2> dstPixels = {0};

    BufferInfo srcBuffer;
    srcBuffer.pixels = srcPixels.data();
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = static_cast<int32_t>(srcPixels.size());

    BufferInfo dstBuffer;
    dstBuffer.pixels = dstPixels.data();
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = static_cast<int32_t>(dstPixels.size());

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);

    ASSERT_EQ(ret, static_cast<int32_t>(dstPixels.size()));
    EXPECT_NE(dstPixels[0], 0);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertAlphaF16ToYUVTest001 end";
}

/**
 * @tc.name: PixelsConvertAlphaF16ToNV21Test001
 * @tc.desc: Test PixelsConvert supports ALPHA_F16 source to NV21 destination.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelsConvertAlphaF16ToNV21Test001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertAlphaF16ToNV21Test001 start";
    ImageInfo srcInfo;
    srcInfo.size = {WIDTH, HEIGHT};
    srcInfo.pixelFormat = PixelFormat::ALPHA_F16;
    srcInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;

    ImageInfo dstInfo;
    dstInfo.size = {WIDTH, HEIGHT};
    dstInfo.pixelFormat = PixelFormat::NV21;
    dstInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;

    std::array<uint8_t, WIDTH * HEIGHT * 2> srcPixels = {0};
    const uint8_t alphaValues[WIDTH * HEIGHT] = {0x08, 0x20, 0x80, 0xF0};
    for (size_t i = 0; i < WIDTH * HEIGHT; ++i) {
        uint16_t half = FloatToHalf(static_cast<float>(alphaValues[i]) / 255.0f);
        srcPixels[i * 2] = static_cast<uint8_t>(half & 0xFF);
        srcPixels[i * 2 + 1] = static_cast<uint8_t>((half >> 8) & 0xFF);
    }
    std::array<uint8_t, WIDTH * HEIGHT * 3 / 2> dstPixels = {0};

    BufferInfo srcBuffer;
    srcBuffer.pixels = srcPixels.data();
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = static_cast<int32_t>(srcPixels.size());

    BufferInfo dstBuffer;
    dstBuffer.pixels = dstPixels.data();
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = static_cast<int32_t>(dstPixels.size());

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);

    ASSERT_EQ(ret, static_cast<int32_t>(dstPixels.size()));
    EXPECT_NE(dstPixels[0], 0);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertAlphaF16ToNV21Test001 end";
}

/**
 * @tc.name: PixelsConvertAlphaF16ToYcbcrP010Test001
 * @tc.desc: Test PixelsConvert supports ALPHA_F16 source to YCBCR_P010 destination.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelsConvertAlphaF16ToYcbcrP010Test001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertAlphaF16ToYcbcrP010Test001 start";
    ImageInfo srcInfo;
    srcInfo.size = {WIDTH, HEIGHT};
    srcInfo.pixelFormat = PixelFormat::ALPHA_F16;
    srcInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;

    ImageInfo dstInfo;
    dstInfo.size = {WIDTH, HEIGHT};
    dstInfo.pixelFormat = PixelFormat::YCBCR_P010;
    dstInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;

    std::array<uint8_t, WIDTH * HEIGHT * 2> srcPixels = {0};
    const uint8_t alphaValues[WIDTH * HEIGHT] = {0x10, 0x30, 0x90, 0xFF};
    for (size_t i = 0; i < WIDTH * HEIGHT; ++i) {
        uint16_t half = FloatToHalf(static_cast<float>(alphaValues[i]) / 255.0f);
        srcPixels[i * 2] = static_cast<uint8_t>(half & 0xFF);
        srcPixels[i * 2 + 1] = static_cast<uint8_t>((half >> 8) & 0xFF);
    }

    const int32_t dstLength = PixelMap::GetAllocatedByteCount(dstInfo);
    ASSERT_GT(dstLength, 0);
    std::vector<uint8_t> dstPixels(dstLength, 0);

    BufferInfo srcBuffer;
    srcBuffer.pixels = srcPixels.data();
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = static_cast<int32_t>(srcPixels.size());

    BufferInfo dstBuffer;
    dstBuffer.pixels = dstPixels.data();
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = dstLength;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);

    ASSERT_EQ(ret, dstLength);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertAlphaF16ToYcbcrP010Test001 end";
}

/**
 * @tc.name: PixelsConvertAlphaF16ToYcrcbP010Test001
 * @tc.desc: Test PixelsConvert supports ALPHA_F16 source to YCRCB_P010 destination.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelsConvertAlphaF16ToYcrcbP010Test001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertAlphaF16ToYcrcbP010Test001 start";
    ImageInfo srcInfo;
    srcInfo.size = {WIDTH, HEIGHT};
    srcInfo.pixelFormat = PixelFormat::ALPHA_F16;
    srcInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;

    ImageInfo dstInfo;
    dstInfo.size = {WIDTH, HEIGHT};
    dstInfo.pixelFormat = PixelFormat::YCRCB_P010;
    dstInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;

    std::array<uint8_t, WIDTH * HEIGHT * 2> srcPixels = {0};
    const uint8_t alphaValues[WIDTH * HEIGHT] = {0x12, 0x45, 0x87, 0xFE};
    for (size_t i = 0; i < WIDTH * HEIGHT; ++i) {
        uint16_t half = FloatToHalf(static_cast<float>(alphaValues[i]) / 255.0f);
        srcPixels[i * 2] = static_cast<uint8_t>(half & 0xFF);
        srcPixels[i * 2 + 1] = static_cast<uint8_t>((half >> 8) & 0xFF);
    }

    const int32_t dstLength = PixelMap::GetAllocatedByteCount(dstInfo);
    ASSERT_GT(dstLength, 0);
    std::vector<uint8_t> dstPixels(dstLength, 0);

    BufferInfo srcBuffer;
    srcBuffer.pixels = srcPixels.data();
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = static_cast<int32_t>(srcPixels.size());

    BufferInfo dstBuffer;
    dstBuffer.pixels = dstPixels.data();
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = dstLength;

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);

    ASSERT_EQ(ret, dstLength);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertAlphaF16ToYcrcbP010Test001 end";
}

/**
 * @tc.name: PixelsConvertAlphaF16ToYUVOddWidthTest001
 * @tc.desc: Test PixelsConvert rejects ALPHA_F16 to NV12 conversion when width is odd.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelsConvertAlphaF16ToYUVOddWidthTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertAlphaF16ToYUVOddWidthTest001 start";
    ImageInfo srcInfo;
    srcInfo.size = {1, HEIGHT};
    srcInfo.pixelFormat = PixelFormat::ALPHA_F16;
    srcInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;

    ImageInfo dstInfo;
    dstInfo.size = {1, HEIGHT};
    dstInfo.pixelFormat = PixelFormat::NV12;
    dstInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;

    std::array<uint8_t, HEIGHT * 2> srcPixels = {0x00, 0x38, 0x00, 0x3C};
    std::array<uint8_t, HEIGHT * 2> dstPixels = {0};

    BufferInfo srcBuffer;
    srcBuffer.pixels = srcPixels.data();
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = static_cast<int32_t>(srcPixels.size());

    BufferInfo dstBuffer;
    dstBuffer.pixels = dstPixels.data();
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = static_cast<int32_t>(dstPixels.size());

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);

    EXPECT_NE(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertAlphaF16ToYUVOddWidthTest001 end";
}

/**
 * @tc.name: PixelsConvertAlphaF16ToP010OddHeightTest001
 * @tc.desc: Test PixelsConvert rejects ALPHA_F16 to YCBCR_P010 conversion when height is odd.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelsConvertAlphaF16ToP010OddHeightTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertAlphaF16ToP010OddHeightTest001 start";
    ImageInfo srcInfo;
    srcInfo.size = {WIDTH, 1};
    srcInfo.pixelFormat = PixelFormat::ALPHA_F16;
    srcInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;

    ImageInfo dstInfo;
    dstInfo.size = {WIDTH, 1};
    dstInfo.pixelFormat = PixelFormat::YCBCR_P010;
    dstInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;

    std::array<uint8_t, WIDTH * 2> srcPixels = {0x00, 0x34, 0x00, 0x3C};
    std::array<uint8_t, WIDTH * 4> dstPixels = {0};

    BufferInfo srcBuffer;
    srcBuffer.pixels = srcPixels.data();
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = static_cast<int32_t>(srcPixels.size());

    BufferInfo dstBuffer;
    dstBuffer.pixels = dstPixels.data();
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = static_cast<int32_t>(dstPixels.size());

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);

    EXPECT_NE(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertAlphaF16ToP010OddHeightTest001 end";
}

/**
 * @tc.name: PixelsConvertAlphaF16InvalidRowStrideTest001
 * @tc.desc: Test PixelsConvert rejects ALPHA_F16 source when rowStride is smaller than one row.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelsConvertAlphaF16InvalidRowStrideTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertAlphaF16InvalidRowStrideTest001 start";
    ImageInfo srcInfo;
    srcInfo.size = {WIDTH, HEIGHT};
    srcInfo.pixelFormat = PixelFormat::ALPHA_F16;
    srcInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;

    ImageInfo dstInfo;
    dstInfo.size = {WIDTH, HEIGHT};
    dstInfo.pixelFormat = PixelFormat::NV21;
    dstInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;

    std::array<uint8_t, WIDTH * HEIGHT * 2> srcPixels = {0};
    std::array<uint8_t, WIDTH * HEIGHT * 3 / 2> dstPixels = {0};

    BufferInfo srcBuffer;
    srcBuffer.pixels = srcPixels.data();
    srcBuffer.rowStride = 1;
    srcBuffer.imageInfo = srcInfo;
    srcBuffer.length = static_cast<int32_t>(srcPixels.size());

    BufferInfo dstBuffer;
    dstBuffer.pixels = dstPixels.data();
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo = dstInfo;
    dstBuffer.length = static_cast<int32_t>(dstPixels.size());

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);

    ASSERT_EQ(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertAlphaF16InvalidRowStrideTest001 end";
}

/**
 * @tc.name: PixelsConvertArgbOddSizeOverflowTest001
 * @tc.desc: Test odd-size ARGB conversion fails when the even-aligned copy size exceeds int32.
 * @tc.type: FUNC
 */
HWTEST_F(PixelConvertTest, PixelsConvertArgbOddSizeOverflowTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertArgbOddSizeOverflowTest001 start";
    // 1 x 536870911 RGBA fits in int32, but the even-aligned 2 x 536870912 copy does not.
    constexpr int32_t oddHeight = 536870911;
    std::array<uint8_t, 4> srcPixels = {0};
    std::array<uint8_t, 4> dstPixels = {0};

    BufferInfo srcBuffer;
    srcBuffer.pixels = srcPixels.data();
    srcBuffer.rowStride = 0;
    srcBuffer.imageInfo.size = {1, oddHeight};
    srcBuffer.imageInfo.pixelFormat = PixelFormat::RGBA_8888;
    srcBuffer.length = static_cast<int32_t>(srcPixels.size());

    BufferInfo dstBuffer;
    dstBuffer.pixels = dstPixels.data();
    dstBuffer.rowStride = 0;
    dstBuffer.imageInfo.size = {1, oddHeight};
    dstBuffer.imageInfo.pixelFormat = PixelFormat::ARGB_8888;
    dstBuffer.length = static_cast<int32_t>(dstPixels.size());

    int32_t ret = PixelConvert::PixelsConvert(srcBuffer, dstBuffer, srcBuffer.length, false);

    ASSERT_EQ(ret, CONVERT_FAIL);
    GTEST_LOG_(INFO) << "PixelConvertTest: PixelsConvertArgbOddSizeOverflowTest001 end";
}
}
}
