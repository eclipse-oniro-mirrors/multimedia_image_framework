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
#define private public
#define protected public
#include <gtest/gtest.h>
#include <fstream>
#include <limits>

#if !defined(CROSS_PLATFORM)
#include "surface_type.h"
#include "surface_buffer.h"
#endif
#include "image_source.h"
#include "image_source_util.h"
#include "image_type.h"
#include "image_utils.h"
#include "media_errors.h"
#include "memory_manager.h"
#include "pixel_map.h"
#include "post_proc.h"
#include "post_proc_slr.h"
#include "image_format_convert_utils.h"
#include "basic_transformer.h"

using namespace testing::ext;
using namespace OHOS::Media;

namespace OHOS {
namespace Multimedia {
using Rect = OHOS::Media::Rect;
static const std::string IMAGE_INPUT_JPEG_PATH = "/data/local/tmp/image/test.jpg";
static const std::string IMAGE_INPUT_JPG_PATH_EXACTSIZE = "/data/local/tmp/image/800-500.jpg";
static constexpr int32_t IMAGE_INPUT_JPG_WIDTH = 800;
static constexpr int32_t IMAGE_INPUT_JPG_HEIGHT = 500;
static constexpr int32_t INIT_SIZE = 500;
static constexpr int32_t LARGE_SIZE = 800;
static constexpr int32_t VALID_SIZE = 256;
static constexpr int32_t INVALID_SIZE = 100000;
static constexpr int32_t LARGE_IMAGEINFO_SIZE = 10000;
static constexpr float VALID_DEGREE = 90.f;
static constexpr float INVALID_DEGREE = 100.f;
static const int32_t NUM_1 = 1;
static const int32_t NUM_2 = 2;
static const int32_t NUM_NEGATIVE_1 = -1;
static const int32_t INFO_OVER_SIZE = 2048;
static const int32_t BYTES_OVER_SIZE = 1024;
static const int32_t INFO_SIZE = 32;
static const int32_t BYTES_SIZE = 4;
static const int32_t INVALID_RECT_SIZE = -100;
static const int32_t RECT_WIDTH = 100;
static const int32_t RECT_HEIGHT = 200;
static constexpr uint32_t MATRIX_OPER_TYPE = 0x02;

class PostProcTest : public testing::Test {
public:
    PostProcTest() {}
    ~PostProcTest() {}
};

/**
 * @tc.name: SLRWeightsRejectNaNAndExcessiveBudget
 * @tc.desc: Cover the added guard and its valid counterpart.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, SLRWeightsRejectNaNAndExcessiveBudget, TestSize.Level3)
{
    EXPECT_EQ(SLRProc::GetWeights(std::numeric_limits<float>::quiet_NaN(), 1), nullptr);
    EXPECT_EQ(SLRProc::GetWeights(0.0f, 1), nullptr);
    EXPECT_EQ(SLRProc::GetWeights(1.0f, 4 * 1024 * 1024 + 1), nullptr);
    auto weights = SLRProc::GetWeights(1.0f / 128.0f, 1);
    ASSERT_NE(weights, nullptr);
    ASSERT_EQ(weights->size(), 1);
    EXPECT_EQ(weights->front().size(), 128);
    weights = SLRProc::GetWeights(1.0f / 64.0f, 1);
    ASSERT_NE(weights, nullptr);
    EXPECT_EQ(weights->front().size(), 128);
    weights = SLRProc::GetWeights(1.0f / 32.0f, 1);
    ASSERT_NE(weights, nullptr);
    EXPECT_EQ(weights->front().size(), 64);
}

/**
 * @tc.name: P010IntermediateBudgetRejectsWrappingPlaneSize
 * @tc.desc: Reject a plane whose byte count wraps to two bytes before allocating or converting.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, P010IntermediateBudgetRejectsWrappingPlaneSize, TestSize.Level3)
{
    uint8_t input[16] = {};
    uint8_t output[16] = {};
    YUVDataInfo info;
    info.yWidth = 2;
    info.yHeight = 2;
    info.yStride = 2;
    info.uvWidth = 1;
    info.uvStride = (UINT32_MAX / 2) + 2;
    info.uvHeight = UINT32_MAX - 1;
    constexpr uint32_t planeOffset = 3;
    info.uvOffset = planeOffset;
    DestConvertInfo dest;
    dest.width = 2;
    dest.height = 2;
    dest.format = PixelFormat::NV12;
    dest.buffer = output;
    dest.bufferSize = sizeof(output);
    EXPECT_FALSE(ImageFormatConvertUtils::NV21P010ToNV12(input, info, dest, ColorSpace::SRGB));
}

/**
 * @tc.name: SLRMatRejectsInvalidBufferLayout
 * @tc.desc: Reject row strides and buffer capacities that cannot cover the last pixel.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, SLRMatRejectsInvalidBufferLayout, TestSize.Level3)
{
    constexpr Size size = { 4, 3 };
    uint32_t pixels[12] = {};

    SLRMat valid(size, PixelFormat::RGBA_8888, pixels, 4, sizeof(pixels));
    EXPECT_TRUE(valid.IsValid());

    SLRMat shortStride(size, PixelFormat::RGBA_8888, pixels, 3, sizeof(pixels));
    EXPECT_FALSE(shortStride.IsValid());

    SLRMat shortBuffer(size, PixelFormat::RGBA_8888, pixels, 4, sizeof(pixels) - sizeof(uint32_t));
    EXPECT_FALSE(shortBuffer.IsValid());

    SLRMat hugeStride(size, PixelFormat::RGBA_8888, pixels, std::numeric_limits<int32_t>::max(), sizeof(pixels));
    EXPECT_FALSE(hugeStride.IsValid());
}

/**
 * @tc.name: SLRProcRejectsInvalidDestinationCapacity
 * @tc.desc: Do not run SLR when the destination buffer cannot cover its declared layout.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, SLRProcRejectsInvalidDestinationCapacity, TestSize.Level3)
{
    constexpr Size srcSize = { 4, 4 };
    constexpr Size dstSize = { 2, 2 };
    uint32_t srcPixels[16] = {};
    uint32_t dstPixels[3] = {};
    SLRMat src(srcSize, PixelFormat::RGBA_8888, srcPixels, 4, sizeof(srcPixels));
    SLRMat dst(dstSize, PixelFormat::RGBA_8888, dstPixels, 2, sizeof(dstPixels));
    auto weightX = SLRProc::GetWeights(0.5f, dstSize.width);
    auto weightY = SLRProc::GetWeights(0.5f, dstSize.height);

    EXPECT_FALSE(SLRProc::Serial(src, dst, weightX, weightY));
}

/**
 * @tc.name: SLRProcScalesWithBoundedRadius
 * @tc.desc: Keep weight validation and sampling consistent at and beyond the radius limit.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, SLRProcScalesWithBoundedRadius, TestSize.Level3)
{
    const Size srcSizes[] = {{128, 2}, {130, 2}, {256, 2}, {2, 256}, {260, 130}};
    constexpr Size dstSize = {2, 2};
    constexpr int32_t dstStride = 3;
    constexpr uint32_t color = 0x80808080;
    constexpr uint32_t sentinel = 0x12345678;
    for (const auto &srcSize : srcSizes) {
        std::vector<uint32_t> srcPixels(srcSize.width * srcSize.height, color);
        SLRMat src(srcSize, PixelFormat::RGBA_8888, srcPixels.data(), srcSize.width,
            srcPixels.size() * sizeof(uint32_t));
        auto weightX = SLRProc::GetWeights(static_cast<float>(dstSize.width) / srcSize.width, dstSize.width);
        auto weightY = SLRProc::GetWeights(static_cast<float>(dstSize.height) / srcSize.height, dstSize.height);
        ASSERT_NE(weightX, nullptr);
        ASSERT_NE(weightY, nullptr);
        for (bool parallel : {false, true}) {
            std::vector<uint32_t> dstPixels(dstStride * dstSize.height + 1, sentinel);
            SLRMat dst(dstSize, PixelFormat::RGBA_8888, dstPixels.data(), dstStride,
                dstPixels.size() * sizeof(uint32_t));
            bool success = parallel ? SLRProc::Parallel(src, dst, weightX, weightY) :
                SLRProc::Serial(src, dst, weightX, weightY);
            ASSERT_TRUE(success);
            for (int32_t row = 0; row < dstSize.height; ++row) {
                for (int32_t column = 0; column < dstSize.width; ++column) {
                    EXPECT_EQ(dstPixels[row * dstStride + column], color);
                }
                EXPECT_EQ(dstPixels[row * dstStride + dstSize.width], sentinel);
            }
            EXPECT_EQ(dstPixels.back(), sentinel);
        }
    }
}

/**
 * @tc.name: PostProcTest001
 * @tc.desc: test DecodePostProc
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest001 start";
    std::unique_ptr<std::fstream> fs = std::make_unique<std::fstream>();
    fs->open("/data/local/tmp/image/test.jpg", std::fstream::binary | std::fstream::in);
    bool isOpen = fs->is_open();
    ASSERT_EQ(isOpen, true);
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(std::move(fs), opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.CropRect.top = 3;
    decodeOpts.CropRect.width = 100;
    decodeOpts.CropRect.left = 3;
    decodeOpts.CropRect.height = 200;
    decodeOpts.desiredSize.width = 200;
    decodeOpts.desiredSize.height = 400;
    decodeOpts.rotateDegrees = 90;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    FinalOutputStep finalOutputStep = FinalOutputStep::NO_CHANGE;
    errorCode = postProc.DecodePostProc(decodeOpts, *(pixelMap.get()), finalOutputStep);
    ASSERT_EQ(errorCode, SUCCESS);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest001 end";
}

/**
 * @tc.name: PostProcTest003
 * @tc.desc: test DecodePostProc ROTATE_CHANGE
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest003 start";
    std::unique_ptr<std::fstream> fs = std::make_unique<std::fstream>();
    fs->open("/data/local/tmp/image/test.jpg", std::fstream::binary | std::fstream::in);
    bool isOpen = fs->is_open();
    ASSERT_EQ(isOpen, true);
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(std::move(fs), opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.CropRect.top = 3;
    decodeOpts.CropRect.width = 100;
    decodeOpts.CropRect.left = 3;
    decodeOpts.CropRect.height = 200;
    decodeOpts.desiredSize.width = 200;
    decodeOpts.desiredSize.height = 400;
    decodeOpts.rotateDegrees = 90;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    FinalOutputStep finalOutputStep = FinalOutputStep::ROTATE_CHANGE;
    errorCode = postProc.DecodePostProc(decodeOpts, *(pixelMap.get()), finalOutputStep);
    ASSERT_EQ(errorCode, SUCCESS);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest003 end";
}

/**
 * @tc.name: PostProcTest004
 * @tc.desc: test DecodePostProc SIZE_CHANGE
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest004 start";

    std::unique_ptr<std::fstream> fs = std::make_unique<std::fstream>();
    fs->open("/data/local/tmp/image/test.jpg", std::fstream::binary | std::fstream::in);
    bool isOpen = fs->is_open();
    ASSERT_EQ(isOpen, true);
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(std::move(fs), opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.CropRect.top = 3;
    decodeOpts.CropRect.width = 100;
    decodeOpts.CropRect.left = 3;
    decodeOpts.CropRect.height = 200;
    decodeOpts.desiredSize.width = 200;
    decodeOpts.desiredSize.height = 400;
    decodeOpts.rotateDegrees = 90;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    FinalOutputStep finalOutputStep = FinalOutputStep::SIZE_CHANGE;
    errorCode = postProc.DecodePostProc(decodeOpts, *(pixelMap.get()), finalOutputStep);
    ASSERT_EQ(errorCode, SUCCESS);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest004 end";
}

/**
 * @tc.name: PostProcTest005
 * @tc.desc: test DecodePostProc DENSITY_CHANGE
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest005, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest005 start";

    std::unique_ptr<std::fstream> fs = std::make_unique<std::fstream>();
    fs->open("/data/local/tmp/image/test.jpg", std::fstream::binary | std::fstream::in);
    bool isOpen = fs->is_open();
    ASSERT_EQ(isOpen, true);
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(std::move(fs), opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.CropRect.top = 3;
    decodeOpts.CropRect.width = 100;
    decodeOpts.CropRect.left = 3;
    decodeOpts.CropRect.height = 200;
    decodeOpts.desiredSize.width = 200;
    decodeOpts.desiredSize.height = 400;
    decodeOpts.rotateDegrees = 90;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    FinalOutputStep finalOutputStep = FinalOutputStep::DENSITY_CHANGE;
    errorCode = postProc.DecodePostProc(decodeOpts, *(pixelMap.get()), finalOutputStep);
    ASSERT_EQ(errorCode, SUCCESS);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest005 end";
}

/**
 * @tc.name: PostProcTest08
 * @tc.desc: test CenterScale
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest008, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest008 start";
    std::unique_ptr<std::fstream> fs = std::make_unique<std::fstream>();
    fs->open("/data/local/tmp/image/test.jpg", std::fstream::binary | std::fstream::in);
    bool isOpen = fs->is_open();
    ASSERT_EQ(isOpen, true);
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(std::move(fs), opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.CropRect.top = 3;
    decodeOpts.CropRect.width = 100;
    decodeOpts.CropRect.left = 3;
    decodeOpts.CropRect.height = 200;
    decodeOpts.desiredSize.width = 200;
    decodeOpts.desiredSize.height = 400;
    decodeOpts.rotateDegrees = 90;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    Size targetSize;
    targetSize.width = 100;
    targetSize.height = 200;
    bool ret = postProc.CenterScale(targetSize, *pixelMap);
    ASSERT_EQ(ret, true);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest008 end";
}

/**
 * @tc.name: PostProcTest009
 * @tc.desc: test CenterScale size is 0 or -1
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest009, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest009 start";
    std::unique_ptr<std::fstream> fs = std::make_unique<std::fstream>();
    fs->open("/data/local/tmp/image/test.jpg", std::fstream::binary | std::fstream::in);
    bool isOpen = fs->is_open();
    ASSERT_EQ(isOpen, true);
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(std::move(fs), opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.CropRect.top = 3;
    decodeOpts.CropRect.width = 100;
    decodeOpts.CropRect.left = 3;
    decodeOpts.CropRect.height = 200;
    decodeOpts.desiredSize.width = 200;
    decodeOpts.desiredSize.height = 400;
    decodeOpts.rotateDegrees = 90;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    Size targetSize;
    targetSize.width = 0;
    targetSize.height = -1;
    bool ret = postProc.CenterScale(targetSize, *pixelMap);
    ASSERT_NE(ret, true);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest009 end";
}

/**
 * @tc.name: PostProcTest0010
 * @tc.desc: test CenterScale
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0010, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0010 start";
    std::unique_ptr<std::fstream> fs = std::make_unique<std::fstream>();
    fs->open("/data/local/tmp/image/test.jpg", std::fstream::binary | std::fstream::in);
    bool isOpen = fs->is_open();
    ASSERT_EQ(isOpen, true);
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(std::move(fs), opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.CropRect.top = 3;
    decodeOpts.CropRect.width = 100;
    decodeOpts.CropRect.left = 3;
    decodeOpts.CropRect.height = 200;
    decodeOpts.desiredSize.width = 200;
    decodeOpts.desiredSize.height = 400;
    decodeOpts.rotateDegrees = 90;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    Size targetSize;
    targetSize.width = 200;
    targetSize.height = 400;
    bool ret = postProc.CenterScale(targetSize, *pixelMap);
    ASSERT_EQ(ret, true);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0010 end";
}

/**
 * @tc.name: PostProcTest0011
 * @tc.desc: test CenterScale
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0011, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0011 start";
    std::unique_ptr<std::fstream> fs = std::make_unique<std::fstream>();
    fs->open("/data/local/tmp/image/test.jpg", std::fstream::binary | std::fstream::in);
    bool isOpen = fs->is_open();
    ASSERT_EQ(isOpen, true);
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(std::move(fs), opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.CropRect.top = 3;
    decodeOpts.CropRect.width = 100;
    decodeOpts.CropRect.left = 3;
    decodeOpts.CropRect.height = 200;
    decodeOpts.desiredSize.width = 200;
    decodeOpts.desiredSize.height = 400;
    decodeOpts.rotateDegrees = 90;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    Size targetSize;
    targetSize.width = 600;
    targetSize.height = 900;
    bool ret = postProc.CenterScale(targetSize, *pixelMap);
    ASSERT_EQ(ret, true);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0011 end";
}

/**
 * @tc.name: PostProcTest0012
 * @tc.desc: test CenterScale
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0012, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0012 start";
    int32_t width = 200;
    int32_t height = 300;
    InitializationOptions opts;
    opts.size.width = width;
    opts.size.height = height;
    opts.pixelFormat = PixelFormat::ARGB_8888;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    Size targetSize;
    targetSize.width = 400;
    targetSize.height = 600;
    bool ret = postProc.CenterScale(targetSize, *pixelMap);
    ASSERT_EQ(ret, true);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0012 end";
}

/**
 * @tc.name: PostProcTest0013
 * @tc.desc: test CenterScale
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0013, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0013 start";
    int32_t width = 200;
    int32_t height = 300;
    InitializationOptions opts;
    opts.size.width = width;
    opts.size.height = height;
    opts.pixelFormat = PixelFormat::ARGB_8888;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    Size targetSize;
    targetSize.width = 100;
    targetSize.height = 600;
    bool ret = postProc.CenterScale(targetSize, *pixelMap);
    ASSERT_EQ(ret, true);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0013 end";
}

/**
 * @tc.name: PostProcTest0014
 * @tc.desc: test CenterScale
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0014, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0014 start";
    int32_t width = 200;
    int32_t height = 300;
    InitializationOptions opts;
    opts.size.width = width;
    opts.size.height = height;
    opts.pixelFormat = PixelFormat::ARGB_8888;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    Size targetSize;
    targetSize.width = 400;
    targetSize.height = 200;
    bool ret = postProc.CenterScale(targetSize, *pixelMap);
    ASSERT_EQ(ret, true);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0014 end";
}

/**
 * @tc.name: PostProcTest0016
 * @tc.desc: test ConvertProc
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0016, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0016 start";
    Rect cropRect;
    cropRect.top = 3;
    cropRect.width = 100;
    cropRect.left = 3;
    cropRect.height = 200;
    std::unique_ptr<std::fstream> fs = std::make_unique<std::fstream>();
    fs->open("/data/local/tmp/image/test.jpg", std::fstream::binary | std::fstream::in);
    bool isOpen = fs->is_open();
    ASSERT_EQ(isOpen, true);
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(std::move(fs), opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.CropRect.top = 3;
    decodeOpts.CropRect.width = 100;
    decodeOpts.CropRect.left = 3;
    decodeOpts.CropRect.height = 200;
    decodeOpts.desiredSize.width = 200;
    decodeOpts.desiredSize.height = 400;
    decodeOpts.rotateDegrees = 90;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    ImageInfo srcImageInfo;
    ImageInfo dstImageInfo;
    pixelMap->GetImageInfo(srcImageInfo);
    uint32_t ret = postProc.ConvertProc(cropRect, dstImageInfo, *pixelMap, srcImageInfo);
    ASSERT_NE(ret, -1);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0016 end";
}

/**
 * @tc.name: PostProcTest0017
 * @tc.desc: test ConvertProc
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0017, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0016 start";
    Rect cropRect;
    cropRect.top = 0;
    cropRect.width = 100;
    cropRect.left = 0;
    cropRect.height = 200;
    std::unique_ptr<std::fstream> fs = std::make_unique<std::fstream>();
    fs->open("/data/local/tmp/image/test.jpg", std::fstream::binary | std::fstream::in);
    bool isOpen = fs->is_open();
    ASSERT_EQ(isOpen, true);
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(std::move(fs), opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.CropRect.top = 0;
    decodeOpts.CropRect.width = 100;
    decodeOpts.CropRect.left = 0;
    decodeOpts.CropRect.height = 200;
    decodeOpts.desiredSize.width = 100;
    decodeOpts.desiredSize.height = 200;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    ImageInfo srcImageInfo;
    ImageInfo dstImageInfo;
    pixelMap->GetImageInfo(srcImageInfo);
    srcImageInfo.pixelFormat = PixelFormat::ARGB_8888;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;
    uint32_t ret = postProc.ConvertProc(cropRect, dstImageInfo, *pixelMap, srcImageInfo);
    ASSERT_EQ(ret, SUCCESS);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0016 end";
}

/**
 * @tc.name: PostProcTest0018
 * @tc.desc: test ConvertProc
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0018, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0018 start";
    Rect cropRect;
    cropRect.top = 0;
    cropRect.width = 100;
    cropRect.left = 0;
    cropRect.height = 200;
    std::unique_ptr<std::fstream> fs = std::make_unique<std::fstream>();
    fs->open("/data/local/tmp/image/test.jpg", std::fstream::binary | std::fstream::in);
    bool isOpen = fs->is_open();
    ASSERT_EQ(isOpen, true);
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(std::move(fs), opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.CropRect.top = 3;
    decodeOpts.CropRect.width = 100;
    decodeOpts.CropRect.left = 3;
    decodeOpts.CropRect.height = 200;
    decodeOpts.desiredSize.width = 100;
    decodeOpts.desiredSize.height = 200;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    ImageInfo srcImageInfo;
    ImageInfo dstImageInfo;
    pixelMap->GetImageInfo(srcImageInfo);
    srcImageInfo.pixelFormat = PixelFormat::RGB_888;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;
    uint32_t ret = postProc.ConvertProc(cropRect, dstImageInfo, *pixelMap, srcImageInfo);
    ASSERT_EQ(ret, SUCCESS);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0018 end";
}

/**
 * @tc.name: PostProcTest0027
 * @tc.desc:RotatePixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0027, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0027 start";
    std::unique_ptr<std::fstream> fs = std::make_unique<std::fstream>();
    fs->open("/data/local/tmp/image/test.jpg", std::fstream::binary | std::fstream::in);
    bool isOpen = fs->is_open();
    ASSERT_EQ(isOpen, true);
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(std::move(fs), opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.CropRect.top = 3;
    decodeOpts.CropRect.width = 100;
    decodeOpts.CropRect.left = 3;
    decodeOpts.CropRect.height = 200;
    decodeOpts.desiredSize.width = 200;
    decodeOpts.desiredSize.height = 400;
    decodeOpts.rotateDegrees = 90;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    bool ret = postProc.RotatePixelMap(decodeOpts.rotateDegrees, *pixelMap);
    ASSERT_EQ(ret, true);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0027 end";
}

/**
 * @tc.name: PostProcTest0028
 * @tc.desc:ScalePixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0028, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0028 start";
    std::unique_ptr<std::fstream> fs = std::make_unique<std::fstream>();
    fs->open("/data/local/tmp/image/test.jpg", std::fstream::binary | std::fstream::in);
    bool isOpen = fs->is_open();
    ASSERT_EQ(isOpen, true);
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(std::move(fs), opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.CropRect.top = 3;
    decodeOpts.CropRect.width = 100;
    decodeOpts.CropRect.left = 3;
    decodeOpts.CropRect.height = 200;
    decodeOpts.desiredSize.width = 200;
    decodeOpts.desiredSize.height = 400;
    decodeOpts.rotateDegrees = 90;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    bool ret = postProc.ScalePixelMap(decodeOpts.desiredSize, *pixelMap);
    ASSERT_EQ(ret, true);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0028 end";
}

HWTEST_F(PostProcTest, PostProcTest0030, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0030 start";
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_JPEG_PATH, opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    uint32_t index = 0;
    DecodeOptions optsPixel;
    errorCode = 0;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(index, optsPixel, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    float scaleX = 1.0;
    float scaleY = 1.0;
    bool ret = postProc.ScalePixelMap(scaleX, scaleY, *pixelMap);
    ASSERT_EQ(ret, true);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0030 end";
}

/**
 * @tc.name: PostProcTest0031
 * @tc.desc: test ScalePixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0031, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0031 start";
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_JPEG_PATH, opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    uint32_t index = 0;
    DecodeOptions optsPixel;
    errorCode = 0;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(index, optsPixel, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    float scaleX = 0.1;
    float scaleY = 0.1;
    bool ret = postProc.ScalePixelMap(scaleX, scaleY, *pixelMap);
    ASSERT_EQ(ret, true);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0031 end";
}

/**
 * @tc.name: PostProcTest0032
 * @tc.desc: test TranslatePixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0032, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0032start";
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_JPEG_PATH, opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    uint32_t index = 0;
    DecodeOptions optsPixel;
    errorCode = 0;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(index, optsPixel, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    PostProc postProc;
    float tX = 3.0;
    float tY = 1.0;
    bool ret = postProc.TranslatePixelMap(tX, tY, *pixelMap);
    ASSERT_EQ(ret, true);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0032 end";
}

/**
 * @tc.name: PostProcTest0033
 * @tc.desc: test DecodePostProc
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0033, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0033 start";
    DecodeOptions decodeOpts;
    PixelMap pixelMap;
    PostProc postProc;
    FinalOutputStep finalOutputStep = FinalOutputStep::NO_CHANGE;
    uint32_t errorCode = postProc.DecodePostProc(decodeOpts, pixelMap, finalOutputStep);
    ASSERT_NE(errorCode, SUCCESS);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0033 end";
}

/**
 * @tc.name: PostProcTest0034
 * @tc.desc: test DecodePostProc MemoryUsagePreference is LOW_RAM
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0034, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0034 start";
    std::unique_ptr<std::fstream> fs = std::make_unique<std::fstream>();
    fs->open("/data/local/tmp/image/test.jpg", std::fstream::binary | std::fstream::in);
    bool isOpen = fs->is_open();
    ASSERT_EQ(isOpen, true);
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(std::move(fs), opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.CropRect.top = 3;
    decodeOpts.CropRect.width = 100;
    decodeOpts.CropRect.left = 3;
    decodeOpts.CropRect.height = 200;
    decodeOpts.desiredSize.width = 200;
    decodeOpts.desiredSize.height = 400;
    decodeOpts.preference = MemoryUsagePreference::LOW_RAM;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    ImageInfo imageInfo;
    imageInfo.baseDensity = 1;
    imageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    pixelMap->SetImageInfo(imageInfo);

    PostProc postProc;
    FinalOutputStep finalOutputStep = FinalOutputStep::DENSITY_CHANGE;
    errorCode = postProc.DecodePostProc(decodeOpts, *(pixelMap.get()), finalOutputStep);
    ASSERT_EQ(errorCode, SUCCESS);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0034 end";
}

/**
 * @tc.name: PostProcTest0035
 * @tc.desc: test DecodePostProc MemoryUsagePreference is DEFAULT
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0035, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0035 start";
    std::unique_ptr<std::fstream> fs = std::make_unique<std::fstream>();
    fs->open("/data/local/tmp/image/test.jpg", std::fstream::binary | std::fstream::in);
    bool isOpen = fs->is_open();
    ASSERT_EQ(isOpen, true);
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(std::move(fs), opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.CropRect.top = 3;
    decodeOpts.CropRect.width = 100;
    decodeOpts.CropRect.left = 3;
    decodeOpts.CropRect.height = 200;
    decodeOpts.desiredSize.width = 200;
    decodeOpts.desiredSize.height = 400;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    ImageInfo imageInfo;
    imageInfo.baseDensity = 1;
    imageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    pixelMap->SetImageInfo(imageInfo);

    PostProc postProc;
    FinalOutputStep finalOutputStep = FinalOutputStep::DENSITY_CHANGE;
    errorCode = postProc.DecodePostProc(decodeOpts, *(pixelMap.get()), finalOutputStep);
    ASSERT_EQ(errorCode, SUCCESS);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0035 end";
}

/**
 * @tc.name: PostProcTest0036
 * @tc.desc: test DecodePostProc AlphaType is IMAGE_ALPHA_TYPE_UNPREMUL
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0036, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0036 start";
    std::unique_ptr<std::fstream> fs = std::make_unique<std::fstream>();
    fs->open("/data/local/tmp/image/test.jpg", std::fstream::binary | std::fstream::in);
    bool isOpen = fs->is_open();
    ASSERT_EQ(isOpen, true);
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(std::move(fs), opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.CropRect.top = 3;
    decodeOpts.CropRect.width = 100;
    decodeOpts.CropRect.left = 3;
    decodeOpts.CropRect.height = 200;
    decodeOpts.desiredSize.width = 200;
    decodeOpts.desiredSize.height = 400;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);

    ImageInfo imageInfo;
    imageInfo.baseDensity = 1;
    imageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    pixelMap->SetImageInfo(imageInfo);

    PostProc postProc;
    FinalOutputStep finalOutputStep = FinalOutputStep::DENSITY_CHANGE;
    errorCode = postProc.DecodePostProc(decodeOpts, *(pixelMap.get()), finalOutputStep);
    ASSERT_EQ(errorCode, SUCCESS);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0036 end";
}

/**
 * @tc.name: PostProcTest0037
 * @tc.desc: test CenterScale
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0037, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0037 start";
    std::unique_ptr<std::fstream> fs = std::make_unique<std::fstream>();
    fs->open("/data/local/tmp/image/test.jpg", std::fstream::binary | std::fstream::in);
    bool isOpen = fs->is_open();
    ASSERT_EQ(isOpen, true);
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(std::move(fs), opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.CropRect.top = 3;
    decodeOpts.CropRect.width = 100;
    decodeOpts.CropRect.left = 3;
    decodeOpts.CropRect.height = 200;
    decodeOpts.desiredSize.width = 200;
    decodeOpts.desiredSize.height = 400;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);
    pixelMap->imageInfo_.size.width = 1;
    pixelMap->imageInfo_.size.height = 1;
    pixelMap->isAstc_ = true;

    PostProc postProc;
    Size size;
    size.width = 2;
    size.height = 2;
    bool ret = postProc.CenterScale(size, *(pixelMap.get()));
    ASSERT_EQ(ret, true);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0037 end";
}

/**
 * @tc.name: PostProcTest0038
 * @tc.desc: test CheckScanlineFilter
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0038, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0038 start";
    Rect cropRect;
    ImageInfo dstImageInfo;
    PixelMap pixelMap;
    int32_t pixelBytes = 0;
    ScanlineFilter scanlineFilter;
    PostProc postProc;
    postProc.decodeOpts_.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    uint32_t ret = postProc.CheckScanlineFilter(cropRect, dstImageInfo, pixelMap, pixelBytes, scanlineFilter);
    ASSERT_EQ(ret, ERR_IMAGE_CROP);
    postProc.decodeOpts_.allocatorType = AllocatorType::DEFAULT;
    dstImageInfo.size.width = 0;
    ret = postProc.CheckScanlineFilter(cropRect, dstImageInfo, pixelMap, pixelBytes, scanlineFilter);
    ASSERT_EQ(ret, ERR_IMAGE_CROP);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0038 end";
}

/**
 * @tc.name: PostProcTest0039
 * @tc.desc: test PixelConvertProc
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PostProcTest0039, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0039 start";
    ImageInfo dstImageInfo;
    PixelMap pixelMap;
    ImageInfo srcImageInfo;
    PostProc postProc;
    dstImageInfo.pixelFormat = PixelFormat::UNKNOWN;
    uint32_t ret = postProc.PixelConvertProc(dstImageInfo, pixelMap, srcImageInfo);
    ASSERT_EQ(ret, ERR_IMAGE_CROP);
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;
    dstImageInfo.size.width = 1;
    dstImageInfo.size.height = 1;
    srcImageInfo.pixelFormat = PixelFormat::UNKNOWN;
    postProc.decodeOpts_.allocatorType = AllocatorType::HEAP_ALLOC;
    ret = postProc.PixelConvertProc(dstImageInfo, pixelMap, srcImageInfo);
    ASSERT_EQ(ret, ERR_IMAGE_CROP);
    GTEST_LOG_(INFO) << "PostProcTest: PostProcTest0039 end";
}

/**
 * @tc.name: CenterDisplayTest001
 * @tc.desc: test CenterDisplay
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, CenterDisplayTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: CenterDisplayTest001 start";
    PostProc postProc;
    PixelMap tmpPixelMap;
    int32_t srcWidth = 0;
    int32_t srcHeight = 0;
    int32_t targetWidth = 0;
    int32_t targetHeight = 0;
    bool ret = postProc.CenterDisplay(tmpPixelMap, srcWidth, srcHeight, targetWidth, targetHeight);
    ASSERT_EQ(ret, false);

    srcWidth = 500;
    srcHeight = 500;
    targetWidth = 100;
    targetHeight = 100;
    InitializationOptions opts;
    opts.size.width = srcWidth;
    opts.size.height = srcHeight;
    opts.pixelFormat = PixelFormat::ARGB_8888;
    opts.allocatorType = AllocatorType::HEAP_ALLOC;
    std::unique_ptr<PixelMap> pixelMap1 = PixelMap::Create(opts);
    ASSERT_NE(pixelMap1.get(), nullptr);
    ret = postProc.CenterDisplay(*(pixelMap1.get()), srcWidth, srcHeight, targetWidth, targetHeight);
    ASSERT_EQ(ret, true);

    opts.allocatorType = AllocatorType::DMA_ALLOC;
    std::unique_ptr<PixelMap> pixelMap2 = PixelMap::Create(opts);
    ASSERT_NE(pixelMap2.get(), nullptr);
    ret = postProc.CenterDisplay(*(pixelMap2.get()), srcWidth, srcHeight, targetWidth, targetHeight);
    ASSERT_EQ(ret, true);

    opts.allocatorType = AllocatorType::DEFAULT;
    std::unique_ptr<PixelMap> pixelMap3 = PixelMap::Create(opts);
    ASSERT_NE(pixelMap3.get(), nullptr);
    ret = postProc.CenterDisplay(*(pixelMap3.get()), srcWidth, srcHeight, targetWidth, targetHeight);
    ASSERT_EQ(ret, true);
    GTEST_LOG_(INFO) << "PostProcTest: CenterDisplayTest001 end";
}

/**
 * @tc.name: TransformTest001
 * @tc.desc: test Transform
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, TransformTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: TransformTest001 start";
    PostProc postProc;
    BasicTransformer trans;
    PixmapInfo input;
    PixelMap pixelMap;
    pixelMap.isTransformered_ = true;
    bool ret = postProc.Transform(trans, input, pixelMap);
    ASSERT_EQ(ret, false);
    pixelMap.isTransformered_ = false;
    postProc.decodeOpts_.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    ret = postProc.Transform(trans, input, pixelMap);
    ASSERT_EQ(ret, false);
    postProc.decodeOpts_.allocatorType = AllocatorType::HEAP_ALLOC;
    ret = postProc.Transform(trans, input, pixelMap);
    ASSERT_EQ(ret, false);
    GTEST_LOG_(INFO) << "PostProcTest: TransformTest001 end";
}

/**
 * @tc.name: ScalePixelMapExTest001
 * @tc.desc: test ScalePixelMapEx
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, ScalePixelMapExTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: ScalePixelMapExTest001 start";
    PostProc postProc;
    Size desiredSize;
    PixelMap pixelMap;
    AntiAliasingOption option = AntiAliasingOption::NONE;
    pixelMap.imageInfo_.size.width = 0;
    pixelMap.imageInfo_.size.height = 0;
    bool ret = postProc.ScalePixelMapEx(desiredSize, pixelMap, option);
    ASSERT_EQ(ret, false);
    pixelMap.imageInfo_.size.width = 1;
    pixelMap.imageInfo_.size.height = 1;
    pixelMap.data_ = new uint8_t;
    ret = postProc.ScalePixelMapEx(desiredSize, pixelMap, option);
    ASSERT_EQ(ret, false);
    pixelMap.imageInfo_.pixelFormat = PixelFormat::ALPHA_8;
    pixelMap.allocatorType_ = AllocatorType::CUSTOM_ALLOC;
    ret = postProc.ScalePixelMapEx(desiredSize, pixelMap, option);
    ASSERT_EQ(ret, false);
    pixelMap.allocatorType_ = AllocatorType::SHARE_MEM_ALLOC;
    AbsMemory absMemory;
    absMemory.data.data = new uint8_t;
    ret = postProc.ScalePixelMapEx(desiredSize, pixelMap, option);
    ASSERT_EQ(ret, false);
    delete pixelMap.data_;
    GTEST_LOG_(INFO) << "PostProcTest: ScalePixelMapExTest001 end";
}

/**
 * @tc.name: ScalePixelMapExOddWidthTest001
 * @tc.desc: Test ScalePixelMapEx with odd number PixelMap width
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, ScalePixelMapExOddWidthTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: ScalePixelMapExOddWidthTest001 start";

    InitializationOptions opts;
    opts.size = {1, 1};
    opts.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    PostProc postProc;
    Size desiredSize = {10, 10};
    bool ret = postProc.ScalePixelMapEx(desiredSize, *(pixelMap.get()));
    ASSERT_EQ(ret, true);

    GTEST_LOG_(INFO) << "PostProcTest: ScalePixelMapExOddWidthTest001 end";
}

/**
 * @tc.name: ScalePixelMapExOddWidthTest002
 * @tc.desc: Test ScalePixelMapEx with odd number PixelMap width
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, ScalePixelMapExOddWidthTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: ScalePixelMapExOddWidthTest002 start";

    InitializationOptions opts;
    opts.size = {513, 512};
    opts.pixelFormat = PixelFormat::RGBA_8888;
    opts.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    opts.useDMA = true;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    PostProc postProc;
    Size desiredSize = {11, 10};
    bool ret = postProc.ScalePixelMapEx(desiredSize, *(pixelMap.get()));
    ASSERT_EQ(ret, true);

    GTEST_LOG_(INFO) << "PostProcTest: ScalePixelMapExOddWidthTest002 end";
}

/**
 * @tc.name: DecodePostProc001
 * @tc.desc: Vertify that DecodePostProc when cropAndScaleStrategy is scale first.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, DecodePostProc001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: DecodePostProc001 start";
    uint32_t errorCode = 0;
    SourceOptions opts;
    opts.formatHint = "image/jpeg";
    std::unique_ptr<ImageSource> imageSource =
        ImageSource::CreateImageSource(IMAGE_INPUT_JPG_PATH_EXACTSIZE, opts, errorCode);
    ASSERT_NE(imageSource, nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.desiredSize = Size{.width = IMAGE_INPUT_JPG_WIDTH, .height = IMAGE_INPUT_JPG_HEIGHT};
    decodeOpts.desiredPixelFormat = PixelFormat::RGBA_8888;

    auto pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_NE(pixelMap, nullptr);
    decodeOpts.cropAndScaleStrategy = CropAndScaleStrategy::SCALE_FIRST;

    PostProc postProc;
    errorCode = postProc.DecodePostProc(decodeOpts, *(pixelMap.get()), FinalOutputStep::NO_CHANGE);
    ASSERT_EQ(errorCode, ERR_IMAGE_TRANSFORM);
    GTEST_LOG_(INFO) << "PostProcTest: DecodePostProc001 end";
}

/**
 * @tc.name: DecodePostProc002
 * @tc.desc: Vertify that DecodePostProc when finalOutputStep is DENSITY_CHANGE.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, DecodePostProc002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: DecodePostProc002 start";
    uint32_t errorCode = 0;
    SourceOptions opts;
    opts.formatHint = "image/jpeg";
    std::unique_ptr<ImageSource> imageSource =
        ImageSource::CreateImageSource(IMAGE_INPUT_JPG_PATH_EXACTSIZE, opts, errorCode);
    ASSERT_NE(imageSource, nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.desiredSize = Size{.width = IMAGE_INPUT_JPG_WIDTH, .height = IMAGE_INPUT_JPG_HEIGHT};
    decodeOpts.desiredPixelFormat = PixelFormat::RGBA_8888;

    auto pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_NE(pixelMap, nullptr);
    decodeOpts.desiredSize = Size{};
    decodeOpts.cropAndScaleStrategy = CropAndScaleStrategy::CROP_FIRST;
    pixelMap->imageInfo_.baseDensity = NUM_2;

    PostProc postProc;
    errorCode = postProc.DecodePostProc(decodeOpts, *(pixelMap.get()), FinalOutputStep::DENSITY_CHANGE);
    ASSERT_EQ(errorCode, ERR_IMAGE_TRANSFORM);
    GTEST_LOG_(INFO) << "PostProcTest: DecodePostProc002 end";
}

/**
 * @tc.name: ScalePixelMapWithGPUTest001
 * @tc.desc: Test CheckPixelMapSLR when the source pixel format is UNKNOWN and desired size remains zero.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, ScalePixelMapWithGPUTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: ScalePixelMapWithGPUTest001 start";
    PostProc postProc;
    PixelMap pixelMap;
    pixelMap.imageInfo_.pixelFormat = PixelFormat::UNKNOWN;
    Size desiredSize;
    AntiAliasingOption option = AntiAliasingOption::HIGH;
    bool useGpu = true;
    bool ret = postProc.ScalePixelMapWithGPU(pixelMap, desiredSize, option, useGpu);
    ASSERT_EQ(ret, false);

    option = AntiAliasingOption::NONE;
    ret = postProc.ScalePixelMapWithGPU(pixelMap, desiredSize, option, useGpu);
    ASSERT_EQ(ret, false);
    GTEST_LOG_(INFO) << "PostProcTest: ScalePixelMapWithGPUTest001 end";
}

/**
 * @tc.name: CheckPixelMapSLRTest002
 * @tc.desc: Test CheckPixelMapSLR verify GPU scaling succeeds for several typical downscale targets.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, CheckPixelMapSLRTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: CheckPixelMapSLRTest002 start";
    PostProc postProc;
    InitializationOptions initOpts;
    initOpts.size = {INIT_SIZE, INIT_SIZE};
    initOpts.pixelFormat = PixelFormat::RGBA_8888;
    initOpts.allocatorType = AllocatorType::HEAP_ALLOC;
    auto pixelMapPtr = PixelMap::Create(initOpts);
    ASSERT_NE(pixelMapPtr, nullptr);
    pixelMapPtr->GetPixelFormatDetail(initOpts.pixelFormat);
    AntiAliasingOption option = AntiAliasingOption::HIGH;
    bool useGpu = true;

    Size desiredSize {VALID_SIZE, VALID_SIZE};
    bool ret = postProc.ScalePixelMapWithGPU(*pixelMapPtr, desiredSize, option, useGpu);
    ASSERT_EQ(ret, true);

    desiredSize = {LARGE_SIZE, VALID_SIZE};
    ret = postProc.ScalePixelMapWithGPU(*pixelMapPtr, desiredSize, option, useGpu);
    ASSERT_EQ(ret, true);

    desiredSize = {VALID_SIZE, LARGE_SIZE};
    ret = postProc.ScalePixelMapWithGPU(*pixelMapPtr, desiredSize, option, useGpu);
    ASSERT_EQ(ret, true);

    desiredSize = {LARGE_SIZE, LARGE_SIZE};
    ret = postProc.ScalePixelMapWithGPU(*pixelMapPtr, desiredSize, option, useGpu);
    ASSERT_EQ(ret, true);

    desiredSize = {INVALID_SIZE, INVALID_SIZE};
    ret = postProc.ScalePixelMapWithGPU(*pixelMapPtr, desiredSize, option, useGpu);
    ASSERT_EQ(ret, false);
    GTEST_LOG_(INFO) << "PostProcTest: CheckPixelMapSLRTest002 end";
}

/**
 * @tc.name: CheckPixelMapSLRTest003
 * @tc.desc: Test CheckPixelMapSLR when GPU scaling handles a 10000×500 source and downsamples it to 256×256.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, CheckPixelMapSLRTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: CheckPixelMapSLRTest003 start";
    PostProc postProc;
    InitializationOptions initOpts;
    initOpts.size = {LARGE_IMAGEINFO_SIZE, INIT_SIZE};
    initOpts.pixelFormat = PixelFormat::RGBA_8888;
    initOpts.allocatorType = AllocatorType::HEAP_ALLOC;
    auto pixelMapPtr = PixelMap::Create(initOpts);
    ASSERT_NE(pixelMapPtr, nullptr);
    pixelMapPtr->GetPixelFormatDetail(initOpts.pixelFormat);
    AntiAliasingOption option = AntiAliasingOption::HIGH;
    bool useGpu = true;
    Size desiredSize {VALID_SIZE, VALID_SIZE};

    bool ret = postProc.ScalePixelMapWithGPU(*pixelMapPtr, desiredSize, option, useGpu);
    ASSERT_EQ(ret, true);
    GTEST_LOG_(INFO) << "PostProcTest: CheckPixelMapSLRTest003 end";
}

/**
 * @tc.name: CheckPixelMapSLRTest006
 * @tc.desc: Test CheckPixelMapSLR when GPU scaling processes a very large 10000×10000 square image down to 256×256.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, CheckPixelMapSLRTest006, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: CheckPixelMapSLRTest006 start";
    PostProc postProc;
    InitializationOptions initOpts;
    initOpts.size = {LARGE_IMAGEINFO_SIZE, LARGE_IMAGEINFO_SIZE};
    initOpts.pixelFormat = PixelFormat::RGBA_8888;
    initOpts.allocatorType = AllocatorType::HEAP_ALLOC;
    auto pixelMapPtr = PixelMap::Create(initOpts);
    ASSERT_NE(pixelMapPtr, nullptr);
    pixelMapPtr->GetPixelFormatDetail(initOpts.pixelFormat);
    AntiAliasingOption option = AntiAliasingOption::HIGH;
    bool useGpu = true;
    Size desiredSize {VALID_SIZE, VALID_SIZE};

    bool ret = postProc.ScalePixelMapWithGPU(*pixelMapPtr, desiredSize, option, useGpu);
    ASSERT_EQ(ret, true);
    GTEST_LOG_(INFO) << "PostProcTest: CheckPixelMapSLRTest006 end";
}

/**
 * @tc.name: CheckPixelMapSLRTest007
 * @tc.desc: Test CheckPixelMapSLR when GPU scaling succeeds for a 500×10000 source and fails once width or height is 0.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, CheckPixelMapSLRTest007, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: CheckPixelMapSLRTest007 start";
    PostProc postProc;
    InitializationOptions initOpts;
    initOpts.size = {INIT_SIZE, LARGE_IMAGEINFO_SIZE};
    initOpts.pixelFormat = PixelFormat::RGBA_8888;
    initOpts.allocatorType = AllocatorType::HEAP_ALLOC;
    auto pixelMapPtr = PixelMap::Create(initOpts);
    ASSERT_NE(pixelMapPtr, nullptr);
    pixelMapPtr->GetPixelFormatDetail(initOpts.pixelFormat);
    AntiAliasingOption option = AntiAliasingOption::HIGH;
    bool useGpu = true;
    Size desiredSize {VALID_SIZE, VALID_SIZE};

    bool ret = postProc.ScalePixelMapWithGPU(*pixelMapPtr, desiredSize, option, useGpu);
    ASSERT_EQ(ret, true);

    pixelMapPtr->imageInfo_.size.width = 0;
    ret = postProc.ScalePixelMapWithGPU(*pixelMapPtr, desiredSize, option, useGpu);
    ASSERT_EQ(ret, false);

    pixelMapPtr->imageInfo_.size.height = 0;
    ret = postProc.ScalePixelMapWithGPU(*pixelMapPtr, desiredSize, option, useGpu);
    ASSERT_EQ(ret, false);

    pixelMapPtr->imageInfo_.size.width = INIT_SIZE;
    ret = postProc.ScalePixelMapWithGPU(*pixelMapPtr, desiredSize, option, useGpu);
    ASSERT_EQ(ret, false);
    GTEST_LOG_(INFO) << "PostProcTest: CheckPixelMapSLRTest007 end";
}

/**
 * @tc.name: CheckPixelMapSLRTest004
 * @tc.desc: Test CheckPixelMapSLR when GPU scaling can still succeed when pixelBytes is cleared but metadata remains.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, CheckPixelMapSLRTest004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: CheckPixelMapSLRTest004 start";
    PostProc postProc;
    InitializationOptions initOpts;
    initOpts.size = {LARGE_IMAGEINFO_SIZE, INIT_SIZE};
    initOpts.pixelFormat = PixelFormat::RGBA_8888;
    initOpts.allocatorType = AllocatorType::HEAP_ALLOC;
    auto pixelMapPtr = PixelMap::Create(initOpts);
    ASSERT_NE(pixelMapPtr, nullptr);
    pixelMapPtr->pixelBytes_ = 0;
    AntiAliasingOption option = AntiAliasingOption::HIGH;
    bool useGpu = true;
    Size desiredSize {VALID_SIZE, VALID_SIZE};
    bool ret = postProc.ScalePixelMapWithGPU(*pixelMapPtr, desiredSize, option, useGpu);
    ASSERT_EQ(ret, true);
    GTEST_LOG_(INFO) << "PostProcTest: CheckPixelMapSLRTest004 end";
}

/**
 * @tc.name: CheckPixelMapSLRTest005
 * @tc.desc: Test CheckPixelMapSLR when GPU scaling gracefully rejects targets whose width or height is 0.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, CheckPixelMapSLRTest005, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: CheckPixelMapSLRTest005 start";
    PostProc postProc;
    InitializationOptions initOpts;
    initOpts.size = {INIT_SIZE, INIT_SIZE};
    initOpts.pixelFormat = PixelFormat::RGBA_8888;
    initOpts.allocatorType = AllocatorType::HEAP_ALLOC;
    auto pixelMapPtr = PixelMap::Create(initOpts);
    ASSERT_NE(pixelMapPtr, nullptr);
    pixelMapPtr->GetPixelFormatDetail(initOpts.pixelFormat);
    AntiAliasingOption option = AntiAliasingOption::HIGH;
    bool useGpu = true;

    Size desiredSize {0, VALID_SIZE};
    bool ret = postProc.ScalePixelMapWithGPU(*pixelMapPtr, desiredSize, option, useGpu);
    ASSERT_EQ(ret, false);

    desiredSize = {VALID_SIZE, 0};
    ret = postProc.ScalePixelMapWithGPU(*pixelMapPtr, desiredSize, option, useGpu);
    ASSERT_EQ(ret, false);

    desiredSize = {0, 0};
    ret = postProc.ScalePixelMapWithGPU(*pixelMapPtr, desiredSize, option, useGpu);
    ASSERT_EQ(ret, false);
    GTEST_LOG_(INFO) << "PostProcTest: CheckPixelMapSLRTest005 end";
}

/**
 * @tc.name: RotateInRectangularStepsTest001
 * @tc.desc: Test RotateInRectangularSteps fallback CPU rotation still reports success for non-right-angle input.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, RotateInRectangularStepsTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: RotateInRectangularStepsTest001 start";
    PostProc postProc;
    InitializationOptions initOpts;
    initOpts.size = {INIT_SIZE, INIT_SIZE};
    initOpts.pixelFormat = PixelFormat::UNKNOWN;
    initOpts.allocatorType = AllocatorType::HEAP_ALLOC;
    auto pixelMapPtr = PixelMap::Create(initOpts);
    ASSERT_NE(pixelMapPtr, nullptr);
    pixelMapPtr->GetPixelFormatDetail(initOpts.pixelFormat);
    bool useGpu = true;
    float rotateDegrees = VALID_DEGREE;
    Size desiredSize {VALID_SIZE, VALID_SIZE};

    bool ret = postProc.RotateInRectangularSteps(*pixelMapPtr, rotateDegrees, useGpu);
    ASSERT_EQ(ret, true);

    rotateDegrees = INVALID_DEGREE;
    ret = postProc.RotateInRectangularSteps(*pixelMapPtr, rotateDegrees, useGpu);
    ASSERT_EQ(ret, true);
    GTEST_LOG_(INFO) << "PostProcTest: RotateInRectangularStepsTest001 end";
}

/**
 * @tc.name: GetDstImageInfo001
 * @tc.desc: Vertify that GetDstImageInfo when preference is LOW_RAW and alphaType is IMAGE_ALPHA_TYPE_OPAQUE.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, GetDstImageInfo001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: GetDstImageInfo001 start";
    uint32_t errorCode = 0;
    SourceOptions opts;
    opts.formatHint = "image/jpeg";
    std::unique_ptr<ImageSource> imageSource =
        ImageSource::CreateImageSource(IMAGE_INPUT_JPG_PATH_EXACTSIZE, opts, errorCode);
    ASSERT_NE(imageSource, nullptr);

    DecodeOptions decodeOpts;
    decodeOpts.desiredSize = Size{.width = IMAGE_INPUT_JPG_WIDTH, .height = IMAGE_INPUT_JPG_HEIGHT};
    decodeOpts.desiredPixelFormat = PixelFormat::RGBA_8888;

    auto pixelMap = imageSource->CreatePixelMap(decodeOpts, errorCode);
    ASSERT_NE(pixelMap, nullptr);

    decodeOpts.desiredPixelFormat = PixelFormat::UNKNOWN;
    decodeOpts.preference = MemoryUsagePreference::LOW_RAM;

    ImageInfo srcImageInfo, dstImageInfo;
    pixelMap->GetImageInfo(srcImageInfo);
    srcImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    pixelMap->imageInfo_.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;

    PostProc postProc;
    postProc.GetDstImageInfo(decodeOpts, *(pixelMap.get()), srcImageInfo, dstImageInfo);
    ASSERT_EQ(dstImageInfo.pixelFormat, PixelFormat::RGB_565);
    ASSERT_EQ(dstImageInfo.alphaType, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    GTEST_LOG_(INFO) << "PostProcTest: GetDstImageInfo001 end";
}

/**
 * @tc.name: CenterScaleTest001
 * @tc.desc: Test CenterScale when targetWidth and targetHeight are valid or not.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, CenterScaleTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: CenterScaleTest001 start";
    Size size;
    PixelMap pixelMap;
    pixelMap.imageInfo_.size.height = NUM_1;
    pixelMap.imageInfo_.size.width = NUM_1;
    size.width = 0;
    size.height = 0;
    PostProc postProc;

    bool ret = postProc.CenterScale(size, pixelMap);
    EXPECT_FALSE(ret);

    size.width = NUM_1;
    size.height = 0;
    ret = postProc.CenterScale(size, pixelMap);
    EXPECT_FALSE(ret);
    GTEST_LOG_(INFO) << "PostProcTest: CenterScaleTest001 end";
}

/**
 * @tc.name: PixelConvertProcTest001
 * @tc.desc: Test PixelConvertProc when pixelBytes is 0.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PixelConvertProcTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PixelConvertProcTest001 start";
    ImageInfo dstImageInfo;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;
    ImageInfo srcImageInfo;
    srcImageInfo.size.height = NUM_1;
    srcImageInfo.size.width = NUM_1;
    srcImageInfo.pixelFormat = PixelFormat::UNKNOWN;
    PixelMap pixelMap;
    PostProc postProc;
    postProc.decodeOpts_.allocatorType = AllocatorType::SHARE_MEM_ALLOC;

    uint32_t ret = postProc.PixelConvertProc(dstImageInfo, pixelMap, srcImageInfo);
    EXPECT_EQ(ret, ERR_IMAGE_CROP);
    GTEST_LOG_(INFO) << "PostProcTest: PixelConvertProcTest001 end";
}

/**
 * @tc.name: PixelConvertProcTest002
 * @tc.desc: Test PixelConvertProc when pixelMap SetImageInfo failed.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PixelConvertProcTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PixelConvertProcTest002 start";
    ImageInfo dstImageInfo;
    dstImageInfo.pixelFormat = PixelFormat::ARGB_8888;
    ImageInfo srcImageInfo;
    srcImageInfo.size.height = NUM_1;
    srcImageInfo.size.width = NUM_1;
    srcImageInfo.pixelFormat = PixelFormat::ARGB_8888;
    PixelMap pixelMap;
    pixelMap.pixelBytes_ = 0;
    PostProc postProc;
    postProc.decodeOpts_.allocatorType = AllocatorType::SHARE_MEM_ALLOC;

    uint32_t ret = postProc.PixelConvertProc(dstImageInfo, pixelMap, srcImageInfo);
    EXPECT_EQ(ret, SUCCESS);
    GTEST_LOG_(INFO) << "PostProcTest: PixelConvertProcTest002 end";
}

/**
 * @tc.name: ValidCropValueTest001
 * @tc.desc: Test ValidCropValue when reset the width and height of rect success or not.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, ValidCropValueTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: ValidCropValueTest001 start";
    Size size;
    size.height = NUM_NEGATIVE_1;
    size.width = NUM_NEGATIVE_1;
    Rect rect;
    rect.top = NUM_1;
    rect.left = NUM_1;

    PostProc postProc;
    CropValue ret = postProc.ValidCropValue(rect, size);
    EXPECT_EQ(ret, CropValue::INVALID);

    size.height = NUM_1;
    size.width = NUM_1;
    rect.height = NUM_NEGATIVE_1;
    rect.width = NUM_NEGATIVE_1;
    ret = postProc.ValidCropValue(rect, size);
    EXPECT_EQ(ret, CropValue::INVALID);
    GTEST_LOG_(INFO) << "PostProcTest: ValidCropValueTest001 end";
}

/**
 * @tc.name: GetScaleFormatTest001
 * @tc.desc: Test GetScaleFormat when didn't find formatPair in PIXEL_FORMAT_MAP.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, GetScaleFormatTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: GetScaleFormatTest001 start";
    PostProc postProc;
    Size desiredSize;
    PixelMap pixelMap;
    pixelMap.imageInfo_.size.height = NUM_1;
    pixelMap.imageInfo_.size.width = NUM_1;
    pixelMap.data_ = new uint8_t;
    pixelMap.imageInfo_.pixelFormat = PixelFormat::EXTERNAL_MAX;
    AntiAliasingOption option = AntiAliasingOption::NONE;
    bool ret  = postProc.ScalePixelMapEx(desiredSize, pixelMap, option);
    ASSERT_EQ(ret, false);
    delete pixelMap.data_;
    GTEST_LOG_(INFO) << "PostProcTest: GetScaleFormatTest001 end";
}

/**
 * @tc.name: CheckPixelMapSLRTest001
 * @tc.desc: Test CheckPixelMapSLR when pixelFormat is not RGBA_8888 or desiredSize is same as srcSize or not.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, CheckPixelMapSLRTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: CheckPixelMapSLRTest001 start";
    Size desiredSize;
    PixelMap pixelMap;
    pixelMap.imageInfo_.pixelFormat = PixelFormat::ALPHA_8;
    pixelMap.pixelBytes_ = 0;
    PostProc postProc;

    bool ret = postProc.ScalePixelMapWithSLR(desiredSize, pixelMap, false);
    EXPECT_FALSE(ret);

    pixelMap.imageInfo_.size.width = NUM_1;
    pixelMap.imageInfo_.size.height = NUM_1;
    desiredSize.width = NUM_1;
    desiredSize.height = NUM_1;
    ret = postProc.ScalePixelMapWithSLR(desiredSize, pixelMap, false);
    EXPECT_FALSE(ret);

    desiredSize.width = NUM_2;
    desiredSize.height = NUM_1;
    ret = postProc.ScalePixelMapWithSLR(desiredSize, pixelMap, false);
    EXPECT_FALSE(ret);

    desiredSize.width = NUM_1;
    desiredSize.height = NUM_2;
    ret = postProc.ScalePixelMapWithSLR(desiredSize, pixelMap, false);
    EXPECT_FALSE(ret);

    desiredSize.width = NUM_2;
    desiredSize.height = NUM_2;
    ret = postProc.ScalePixelMapWithSLR(desiredSize, pixelMap, false);
    EXPECT_FALSE(ret);
    GTEST_LOG_(INFO) << "PostProcTest: CheckPixelMapSLRTest001 end";
}

/**
 * @tc.name: CenterDisplayTest002
 * @tc.desc: Test CenterDisplay returns false when source/target dimensions are non-positive (negative width case).
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, CenterDisplayTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: CenterDisplayTest002 start";
    PostProc postProc;
    PixelMap pixelMap;
    int32_t srcWidth = NUM_NEGATIVE_1;
    int32_t srcHeight = 0;
    int32_t targetWidth = 0;
    int32_t targetHeight = 0;
    bool ret = postProc.CenterDisplay(pixelMap, srcWidth, srcHeight, targetWidth, targetHeight);
    ASSERT_EQ(ret, false);
    GTEST_LOG_(INFO) << "PostProcTest: CenterDisplayTest002 end";
}

/**
 * @tc.name: CheckScanlineFilterTest001
 * @tc.desc: Test CheckScanlineFilter error paths for oversize targets, unsupported pixel format, then success path.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, CheckScanlineFilterTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: CheckScanlineFilterTest001 start";
    Rect cropRect;
    ImageInfo dstImageInfo;
    dstImageInfo.size.width = INFO_OVER_SIZE;
    dstImageInfo.size.height = INFO_OVER_SIZE;
    PixelMap pixelMap;
    int32_t pixelBytes = BYTES_OVER_SIZE;
    ScanlineFilter scanlineFilter;
    PostProc postProc;
    postProc.decodeOpts_.allocatorType = AllocatorType::HEAP_ALLOC;
    uint32_t ret = postProc.CheckScanlineFilter(cropRect, dstImageInfo, pixelMap, pixelBytes, scanlineFilter);
    ASSERT_EQ(ret, ERR_IMAGE_CROP);

    dstImageInfo.size.width = INFO_SIZE;
    dstImageInfo.size.height = INFO_SIZE;
    pixelBytes = BYTES_SIZE;
    dstImageInfo.pixelFormat = PixelFormat::UNKNOWN;
    ret = postProc.CheckScanlineFilter(cropRect, dstImageInfo, pixelMap, pixelBytes, scanlineFilter);
    ASSERT_EQ(ret, ERR_IMAGE_DATA_UNSUPPORT);

    dstImageInfo.pixelFormat = PixelFormat::RGBA_8888;
    ret = postProc.CheckScanlineFilter(cropRect, dstImageInfo, pixelMap, pixelBytes, scanlineFilter);
    ASSERT_EQ(ret, 0);
    GTEST_LOG_(INFO) << "PostProcTest: CheckScanlineFilterTest001 end";
}

/**
 * @tc.name: PixelConvertProcTest003
 * @tc.desc: Test PixelConvertProc succeeds when src/dst info and allocator are valid RGBA_8888.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, PixelConvertProcTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: PixelConvertProcTest003 start";
    ImageInfo dstImageInfo;
    dstImageInfo.size.width = INFO_SIZE;
    dstImageInfo.size.height = INFO_SIZE;
    dstImageInfo.pixelFormat = PixelFormat::RGBA_8888;
    PixelMap pixelMap;
    ImageInfo srcImageInfo;
    srcImageInfo.size.width = INFO_SIZE;
    srcImageInfo.size.height = INFO_SIZE;
    srcImageInfo.pixelFormat = PixelFormat::RGBA_8888;
    PostProc postProc;
    postProc.decodeOpts_.allocatorType = AllocatorType::HEAP_ALLOC;
    uint32_t ret = postProc.PixelConvertProc(dstImageInfo, pixelMap, srcImageInfo);
    ASSERT_EQ(ret, 0);
    GTEST_LOG_(INFO) << "PostProcTest: PixelConvertProcTest003 end";
}

/**
 * @tc.name: ReleaseBufferTest001
 * @tc.desc: Test ReleaseBuffer frees DMA buffers, handles null native buffer, and clears heap allocations.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, ReleaseBufferTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: ReleaseBufferTest001 start";
    PostProc postProc;
    AllocatorType allocatorType = AllocatorType::DMA_ALLOC;
    int fd = NUM_NEGATIVE_1;
    uint64_t dataSize = 0;
    uint8_t* buffer = new uint8_t[dataSize];
    uint8_t** bufferPtr = &buffer;
    sptr<SurfaceBuffer> surfaceBuffer = SurfaceBuffer::Create();
    ASSERT_NE(surfaceBuffer, nullptr);
    void* nativeBuffer = surfaceBuffer.GetRefPtr();
    ImageUtils::SurfaceBuffer_Reference(nativeBuffer);
    postProc.ReleaseBuffer(allocatorType, fd, dataSize, bufferPtr, nativeBuffer);
    nativeBuffer = nullptr;
    postProc.ReleaseBuffer(allocatorType, fd, dataSize, bufferPtr, nativeBuffer);
    ASSERT_EQ(nativeBuffer, nullptr);

    allocatorType = AllocatorType::HEAP_ALLOC;
    postProc.ReleaseBuffer(allocatorType, fd, dataSize, bufferPtr, nativeBuffer);
    ASSERT_EQ(*bufferPtr, nullptr);
    GTEST_LOG_(INFO) << "PostProcTest: ReleaseBufferTest001 end";
}

/**
 * @tc.name: NeedScanlineFilterTest001
 * @tc.desc: Test NeedScanlineFilter flags invalid crop rectangle with negative top.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, NeedScanlineFilterTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: NeedScanlineFilterTest001 start";
    PostProc postProc;
    Rect cropRect;
    cropRect.top = INVALID_RECT_SIZE;
    cropRect.width = RECT_WIDTH;
    cropRect.left = 0;
    cropRect.height = RECT_HEIGHT;
    Size srcSize;
    srcSize.width = RECT_WIDTH;
    srcSize.height = RECT_HEIGHT;
    bool hasPixelConvert = false;
    uint32_t ret = postProc.NeedScanlineFilter(cropRect, srcSize, hasPixelConvert);
    ASSERT_EQ(ret, ERR_IMAGE_CROP);
    GTEST_LOG_(INFO) << "PostProcTest: NeedScanlineFilterTest001 end";
}

/**
 * @tc.name: TransformTest002
 * @tc.desc: Test Transform returns false for zero-sized pixmap even when transformer matrix is set.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, TransformTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: TransformTest002 start";
    PostProc postProc;
    BasicTransformer basicTransformer;
    basicTransformer.matrix_.operType_ = MATRIX_OPER_TYPE;
    basicTransformer.matrix_.fMat_[IMAGE_SCALEX] = NUM_1;
    basicTransformer.matrix_.fMat_[IMAGE_SCALEY] = NUM_1;
    PixmapInfo inPixmap;
    inPixmap.data = new uint8_t;
    inPixmap.imageInfo.pixelFormat = PixelFormat::ARGB_8888;
    inPixmap.imageInfo.size.width = 0;
    inPixmap.imageInfo.size.height = 0;
    PixelMap pixelMap;
    pixelMap.isTransformered_ = false;
    postProc.decodeOpts_.allocatorType = AllocatorType::HEAP_ALLOC;
    bool ret = postProc.Transform(basicTransformer, inPixmap, pixelMap);
    ASSERT_EQ(ret, false);
    GTEST_LOG_(INFO) << "PostProcTest: TransformTest002 end";
}

/**
 * @tc.name: CenterDisplayTest003
 * @tc.desc: Test CenterDisplay YUV branch with NV12 format when srcWidth > targetWidth.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, CenterDisplayTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: CenterDisplayTest003 start";
    PostProc postProc;
    int32_t srcWidth = 100;
    int32_t srcHeight = 100;
    int32_t targetWidth = 50;
    int32_t targetHeight = 50;

    InitializationOptions opts;
    opts.size.width = srcWidth;
    opts.size.height = srcHeight;
    opts.pixelFormat = PixelFormat::NV12;
    opts.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap.get(), nullptr);

    bool ret = postProc.CenterDisplay(*(pixelMap.get()), srcWidth, srcHeight, targetWidth, targetHeight);
    ASSERT_EQ(ret, true);
    ASSERT_EQ(pixelMap->GetWidth(), 50);
    ASSERT_EQ(pixelMap->GetHeight(), 50);
    GTEST_LOG_(INFO) << "PostProcTest: CenterDisplayTest003 end";
}

/**
 * @tc.name: CenterDisplayTest004
 * @tc.desc: Test CenterDisplay YUV branch with NV12 format when srcWidth == targetWidth (left=0, top=0).
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, CenterDisplayTest004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: CenterDisplayTest004 start";
    PostProc postProc;
    int32_t srcWidth = 100;
    int32_t srcHeight = 100;
    int32_t targetWidth = 100;
    int32_t targetHeight = 100;

    InitializationOptions opts;
    opts.size.width = srcWidth;
    opts.size.height = srcHeight;
    opts.pixelFormat = PixelFormat::NV12;
    opts.allocatorType = AllocatorType::DMA_ALLOC;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap.get(), nullptr);

    bool ret = postProc.CenterDisplay(*(pixelMap.get()), srcWidth, srcHeight, targetWidth, targetHeight);
    ASSERT_EQ(ret, true);
    ASSERT_EQ(pixelMap->GetWidth(), 100);
    ASSERT_EQ(pixelMap->GetHeight(), 100);
    GTEST_LOG_(INFO) << "PostProcTest: CenterDisplayTest004 end";
}

/**
 * @tc.name: ScalePixelMapExYuvTest001
 * @tc.desc: Test ScalePixelMapEx YUV branch with NV12 DMA_ALLOC, scale down.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, ScalePixelMapExYuvTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: ScalePixelMapExYuvTest001 start";
    PostProc postProc;
    InitializationOptions opts;
    opts.size = {100, 100};
    opts.pixelFormat = PixelFormat::NV12;
    opts.allocatorType = AllocatorType::DMA_ALLOC;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);

    Size desiredSize = {50, 50};
    AntiAliasingOption option = AntiAliasingOption::NONE;
    bool ret = postProc.ScalePixelMapEx(desiredSize, *(pixelMap.get()), option);
    ASSERT_EQ(ret, true);
    ASSERT_EQ(pixelMap->GetWidth(), 50);
    ASSERT_EQ(pixelMap->GetHeight(), 50);
    GTEST_LOG_(INFO) << "PostProcTest: ScalePixelMapExYuvTest001 end";
}

/**
 * @tc.name: ScalePixelMapExYuvTest002
 * @tc.desc: Test ScalePixelMapEx YUV branch with NV12 zero desiredSize, expect false.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, ScalePixelMapExYuvTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: ScalePixelMapExYuvTest002 start";
    PostProc postProc;
    InitializationOptions opts;
    opts.size = {100, 100};
    opts.pixelFormat = PixelFormat::NV12;
    opts.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);

    Size desiredSize = {0, 0};
    AntiAliasingOption option = AntiAliasingOption::NONE;
    bool ret = postProc.ScalePixelMapEx(desiredSize, *(pixelMap.get()), option);
    ASSERT_EQ(ret, false);
    GTEST_LOG_(INFO) << "PostProcTest: ScalePixelMapExYuvTest002 end";
}

/**
 * @tc.name: ScalePixelMapExYuvTest003
 * @tc.desc: Test ScalePixelMapEx YUV branch with NV12 SHARE_MEM_ALLOC, scale down.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, ScalePixelMapExYuvTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: ScalePixelMapExYuvTest003 start";
    PostProc postProc;
    InitializationOptions opts;
    opts.size = {100, 100};
    opts.pixelFormat = PixelFormat::NV12;
    opts.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);

    Size desiredSize = {50, 50};
    AntiAliasingOption option = AntiAliasingOption::NONE;
    bool ret = postProc.ScalePixelMapEx(desiredSize, *(pixelMap.get()), option);
    ASSERT_EQ(ret, true);
    ASSERT_EQ(pixelMap->GetWidth(), 50);
    ASSERT_EQ(pixelMap->GetHeight(), 50);
    GTEST_LOG_(INFO) << "PostProcTest: ScalePixelMapExYuvTest003 end";
}

/**
 * @tc.name: ScalePixelMapExYuvTest004
 * @tc.desc: Test ScalePixelMapEx YUV branch with NV12, scale down with HIGH anti-aliasing option.
 * @tc.type: FUNC
 */
HWTEST_F(PostProcTest, ScalePixelMapExYuvTest004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PostProcTest: ScalePixelMapExYuvTest004 start";
    PostProc postProc;
    InitializationOptions opts;
    opts.size = {100, 100};
    opts.pixelFormat = PixelFormat::NV12;
    opts.allocatorType = AllocatorType::DMA_ALLOC;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);

    Size desiredSize = {50, 50};
    AntiAliasingOption option = AntiAliasingOption::HIGH;
    bool ret = postProc.ScalePixelMapEx(desiredSize, *(pixelMap.get()), option);
    ASSERT_EQ(ret, true);
    ASSERT_EQ(pixelMap->GetWidth(), 50);
    ASSERT_EQ(pixelMap->GetHeight(), 50);
    GTEST_LOG_(INFO) << "PostProcTest: ScalePixelMapExYuvTest004 end";
}
}
}
