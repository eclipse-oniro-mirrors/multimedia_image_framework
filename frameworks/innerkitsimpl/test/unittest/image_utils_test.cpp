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
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <limits>
#include <unistd.h>
#include <vector>

#if !defined(CROSS_PLATFORM)
#include "surface_type.h"
#include "surface_buffer.h"
#endif
#include "color_utils.h"
#include "image_utils.h"
#include "image_trace.h"
#include "source_stream.h"
#include "istream_source_stream.h"
#include "image_type.h"
#include "image_system_properties.h"
#include "pixel_map.h"
#include "image_source.h"
#include "abs_image_decoder.h"

static const uint8_t NUM_0 = 0;
static const uint8_t NUM_2 = 2;
static const uint8_t NUM_4 = 4;
constexpr int32_t INVALID_RESULT = -1;
constexpr int32_t VALID_DIMENSION = 1;
constexpr int32_t ASTC_4X4_BLOCK_SIZE = 13;
constexpr int32_t ASTC_4X4_BYTE_COUNT = 272;
constexpr int32_t TEST_HEIGHT_LARGE = 30000;
constexpr int32_t TEST_WIDTH_LARGE = 10000;
constexpr int32_t INVALID_PARAM_RESULT = -2;
constexpr int32_t TEST_BYTE_COUNT_MEDIUM = 200;
constexpr int32_t ALPHA8_BYTES = 1;
constexpr int32_t RGB565_BYTES = 2;
constexpr int32_t RGB888_BYTES = 3;
constexpr int32_t ARGB8888_BYTES = 4;
constexpr int32_t RGBA_F16_BYTES = 8;
constexpr int32_t NV21_BYTES = 2;  // Each pixel is sorted on 3/2 bytes.
constexpr int32_t ASTC_4X4_BYTES = 1;
constexpr int32_t TEST_HEIGHT_MEDIUM = 15000;
constexpr int32_t TEST_BYTE_COUNT_LARGE = 200000;
constexpr uint32_t MAX_BYTE_NUM = 8;
constexpr int MAX_DIMENSION = INT32_MAX >> 2;


using namespace testing::ext;
using namespace OHOS::Media;
using namespace OHOS::MultimediaPlugin;
using namespace OHOS::ImagePlugin;
namespace OHOS {
namespace Multimedia {
static const std::string IMAGE_INPUT_JPEG_PATH = "/data/local/tmp/image/test.jpg";
static const std::string IMAGE_JPEG_PATH = "/data/local/tmp/image/test_jpeg.jpg";
static const std::string SANDBOX_PATH = "/data/local/tmp/";
static constexpr int32_t LENGTH = 8;
constexpr int32_t RGB_888_PIXEL_BYTES = 3;
constexpr int32_t RGBA_F16_PIXEL_BYTES = 8;
constexpr int32_t NV12_PIXEL_BYTES = 2;

class MockPixelMap : public PixelMap {
public:
    MockPixelMap() = default;
    ~MockPixelMap() = default;
    bool isNeedEmptyFd_ = false;
    void *GetFd() const override { return nullptr; }
    AllocatorType GetAllocatorType() override { return AllocatorType::DMA_ALLOC; }
};

class ImageUtilsTest : public testing::Test {
public:
    ImageUtilsTest() {}
    ~ImageUtilsTest() {}

    static std::unique_ptr<PixelMap> CreateRgba8888PixelMap(const Size& size)
    {
        InitializationOptions opts;
        opts.size = size;
        opts.pixelFormat = PixelFormat::RGBA_8888;
        opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
        opts.allocatorType = AllocatorType::HEAP_ALLOC;
        return PixelMap::Create(opts);
    }
};

/**
 * @tc.name: ImageTraceTest001
 * @tc.desc: test SetData and ClearData data type is bool
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, ImageTraceTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: ImageTraceTest001 start";
    const std::string title = "title";
    ImageTrace imagetrace(title);
    ASSERT_NE(&imagetrace, nullptr);
    GTEST_LOG_(INFO) << "ImageUtilsTest: ImageTraceTest001 end";
}

/**
 * @tc.name: ImageTraceTest002
 * @tc.desc: test SetData and ClearData data type is bool
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, ImageTraceTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: ImageTraceTest002 start";
    const char *fmt = nullptr;
    ImageTrace imagetrace(fmt);
    ASSERT_NE(&imagetrace, nullptr);
    GTEST_LOG_(INFO) << "ImageUtilsTest: ImageTraceTest002 end";
}

/**
 * @tc.name: ImageTraceTest003
 * @tc.desc: test SetData and ClearData data type is bool
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, ImageTraceTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: ImageTraceTest003 start";
    const char *fmt = "mytrace";
    ImageTrace imagetrace(fmt);
    ASSERT_NE(&imagetrace, nullptr);
    GTEST_LOG_(INFO) << "ImageUtilsTest: ImageTraceTest003 end";
}

/**
 * @tc.name: GetFileSize001
 * @tc.desc: ImageUtils::GetFileSize(const string &pathName, size_t &size)
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetFileSize001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetFileSize001 start";
    ImageUtils imageUtils;
    size_t size;
    bool res = imageUtils.GetFileSize(IMAGE_INPUT_JPEG_PATH, size);
    ASSERT_EQ(res, true);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetFileSize001 end";
}

/**
 * @tc.name: GetFileSize002
 * @tc.desc: ImageUtils::GetFileSize(const string &pathName, size_t &size)
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetFileSize002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetFileSize002 start";
    ImageUtils imageUtils;
    size_t size;
    const std::string path = "";
    bool res = imageUtils.GetFileSize(path, size);
    ASSERT_EQ(res, false);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetFileSize002 end";
}

/**
 * @tc.name: GetFileSize003
 * @tc.desc: ImageUtils::GetFileSize(const string &pathName, size_t &size)
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetFileSize003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetFileSize003 start";
    ImageUtils imageUtils;
    size_t size;
    const std::string path = "test/aaa";
    bool res = imageUtils.GetFileSize(path, size);
    ASSERT_EQ(res, false);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetFileSize003 end";
}

/**
 * @tc.name: GetFileSize004
 * @tc.desc: bool ImageUtils::GetFileSize(const int fd, size_t &size)
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetFileSize004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetFileSize004 start";
    const int fd = open("/data/local/tmp/image/test.jpg", O_RDWR | O_CREAT, S_IRUSR | S_IWUSR);
    ImageUtils imageUtils;
    size_t size;
    bool res = imageUtils.GetFileSize(fd, size);
    ASSERT_EQ(res, true);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetFileSize004 end";
}

/**
 * @tc.name: GetFileSize005
 * @tc.desc: bool ImageUtils::GetFileSize(const int fd, size_t &size)
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetFileSize005, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetFileSize005 start";
    const int fd = -1;
    ImageUtils imageUtils;
    size_t size;
    bool res = imageUtils.GetFileSize(fd, size);
    ASSERT_EQ(res, false);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetFileSize005 end";
}

/**
 * @tc.name: GetFileSize006
 * @tc.desc: bool ImageUtils::GetFileSize(const int fd, size_t &size)
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetFileSize006, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetFileSize006 start";
    const int fd = 100;
    ImageUtils imageUtils;
    size_t size;
    bool res = imageUtils.GetFileSize(fd, size);
    ASSERT_EQ(res, false);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetFileSize006 end";
}

/**
 * @tc.name: GetPixelBytes001
 * @tc.desc: bool ImageUtils::GetInputStreamSize(istream &inputStream, size_t &size)
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetPixelBytes001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetPixelBytes001 start";
    int32_t res1 = ImageUtils::GetPixelBytes(PixelFormat::RGB_888);
    ASSERT_EQ(res1, RGB_888_PIXEL_BYTES);
    int32_t res2 = ImageUtils::GetPixelBytes(PixelFormat::RGBA_F16);
    ASSERT_EQ(res2, RGBA_F16_PIXEL_BYTES);
    int32_t res3 = ImageUtils::GetPixelBytes(PixelFormat::NV12);
    ASSERT_EQ(res3, NV12_PIXEL_BYTES);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetPixelBytes001 end";
}

/**
 * @tc.name: PathToRealPath001
 * @tc.desc: PathToRealPath
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, PathToRealPath001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: PathToRealPath001 start";
    const string path = "";
    string realPath;
    bool res = ImageUtils::PathToRealPath(path, realPath);
    ASSERT_EQ(res, false);
    GTEST_LOG_(INFO) << "ImageUtilsTest: PathToRealPath001 end";
}

/**
 * @tc.name: PathToRealPath002
 * @tc.desc: PathToRealPath
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, PathToRealPath002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: PathToRealPath002 start";
    char buffer[PATH_MAX+1] = {'\0'};
    for (int i = 0; i <= PATH_MAX; i++) {
        buffer[i] = i;
    }
    const string path = buffer;
    string realPath;
    bool res = ImageUtils::PathToRealPath(path, realPath);
    ASSERT_EQ(res, false);
    GTEST_LOG_(INFO) << "ImageUtilsTest: PathToRealPath002 end";
}

/**
 * @tc.name: PathToRealPath003
 * @tc.desc: PathToRealPath
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, PathToRealPath003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: PathToRealPath003 start";
    std::string buffer = "head";
    buffer.append(PATH_MAX, '1');
    const string path = buffer;
    string realPath;
    bool res = ImageUtils::PathToRealPath(path, realPath);
    ASSERT_EQ(res, false);
    GTEST_LOG_(INFO) << "ImageUtilsTest: PathToRealPath003 end";
}

/**
 * @tc.name: IsValidImageInfo001
 * @tc.desc: IsValidImageInfo
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, IsValidImageInfo001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: IsValidImageInfo001 start";
    ImageInfo info;
    bool res1 = ImageUtils::IsValidImageInfo(info);
    ASSERT_EQ(res1, false);
    info.size.width = 0;
    info.size.height = 0;
    bool res2 = ImageUtils::IsValidImageInfo(info);
    ASSERT_EQ(res2, false);
    info.size.width = 100;
    info.size.height = 10;
    bool res3 = ImageUtils::IsValidImageInfo(info);
    ASSERT_EQ(res3, false);
    GTEST_LOG_(INFO) << "ImageUtilsTest: IsValidImageInfo001 end";
}

/**
 * @tc.name: CheckMulOverflow001
 * @tc.desc: CheckMulOverflow
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, CheckMulOverflow001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: CheckMulOverflow001 start";
    int32_t width = 0;
    int32_t height = 0;
    int32_t bytesPerPixel = 0;
    bool res = ImageUtils::CheckMulOverflow(width, height, bytesPerPixel);
    ASSERT_EQ(res, true);
    GTEST_LOG_(INFO) << "ImageUtilsTest: CheckMulOverflow001 end";
}

/**
 * @tc.name: BGRAToARGB001
 * @tc.desc: BGRAToARGB
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, BGRAToARGB001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: BGRAToARGB001 start";
    uint8_t src[LENGTH] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
    uint8_t dst[LENGTH] = {0};
    ImageUtils::BGRAToARGB(src, dst, LENGTH);
    for (int i = 0; i < LENGTH; i++) {
        GTEST_LOG_(INFO) << "BGRAToARGB" << "i:" << i << " " \
            << static_cast<int>(src[i]) << "," << static_cast<int>(dst[i]);
    }

    uint8_t src2[LENGTH] = {0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x00};
    uint8_t dst2[LENGTH] = {0};
    ImageUtils::ARGBToBGRA(src2, dst2, LENGTH);
    for (int i = 0; i < LENGTH; i++) {
        GTEST_LOG_(INFO) << "ARGBToBGRA" << "i:" << i << " " \
            << static_cast<int>(src2[i]) << "," << static_cast<int>(dst2[i]);
    }
    EXPECT_NE(dst2, nullptr);
    uint8_t src3[] = {0x01, 0x02};
    ImageUtils::ARGBToBGRA(src3, dst2, LENGTH);
    ImageUtils::BGRAToARGB(src3, dst, LENGTH);
    GTEST_LOG_(INFO) << "ImageUtilsTest: BGRAToARGB001 end";
}

/**
 * @tc.name: SurfaceBuffer_Reference001
 * @tc.desc: SurfaceBuffer_Reference
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SurfaceBuffer_Reference001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: SurfaceBuffer_Reference001 start";
    void* buffer = nullptr;
    uint32_t res = ImageUtils::SurfaceBuffer_Reference(buffer);
    ASSERT_NE(res, SUCCESS);

    uint32_t ret = ImageUtils::SurfaceBuffer_Unreference(buffer);
    ASSERT_NE(ret, SUCCESS);

    GTEST_LOG_(INFO) << "ImageUtilsTest: SurfaceBuffer_Reference001 end";
}
/**
 * @tc.name: SurfaceBuffer_Reference001
 * @tc.desc: int32_t ImageUtils::GetPixelBytes(const PixelFormat &pixelFormat)
 * @tc.type: FUNC***
 */
HWTEST_F(ImageUtilsTest, GetPixelBytes, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetPixelBytes start";
    PixelFormat pixelFormat = PixelFormat::ARGB_8888;
    ImageUtils imageutils;
    auto ret = imageutils.GetPixelBytes(pixelFormat);
    ASSERT_EQ(ret, ARGB8888_BYTES);

    pixelFormat = PixelFormat::ALPHA_8;
    ret = imageutils.GetPixelBytes(pixelFormat);
    ASSERT_EQ(ret, ALPHA8_BYTES);

    pixelFormat = PixelFormat::RGB_888;
    ret = imageutils.GetPixelBytes(pixelFormat);
    ASSERT_EQ(ret, RGB888_BYTES);

    pixelFormat = PixelFormat::RGB_565;
    ret = imageutils.GetPixelBytes(pixelFormat);
    ASSERT_EQ(ret, RGB565_BYTES);

    pixelFormat = PixelFormat::RGBA_F16;
    ret = imageutils.GetPixelBytes(pixelFormat);
    ASSERT_EQ(ret, RGBA_F16_BYTES);

    pixelFormat = PixelFormat::NV21;
    ret = imageutils.GetPixelBytes(pixelFormat);
    ASSERT_EQ(ret, NV21_BYTES);

    pixelFormat = PixelFormat::ASTC_4x4;
    ret = imageutils.GetPixelBytes(pixelFormat);
    ASSERT_EQ(ret, ASTC_4X4_BYTES);

    pixelFormat = PixelFormat::UNKNOWN;
    ret = imageutils.GetPixelBytes(pixelFormat);
    ASSERT_EQ(ret, 0);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetPixelBytes end";
}

/**
 * @tc.name: SurfaceBuffer_Reference001
 * @tc.desc: ImageUtils::GetValidAlphaTypeByFormat
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetValidAlphaTypeByFormat, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetValidAlphaTypeByFormat start";
    ImageUtils imageutils;
    AlphaType dsType = AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
    PixelFormat format = PixelFormat::RGBA_8888;
    auto ret = imageutils.GetValidAlphaTypeByFormat(dsType, format);
    ASSERT_EQ(ret, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN);
    
    format = PixelFormat::ALPHA_8;
    ret = imageutils.GetValidAlphaTypeByFormat(dsType, format);
    ASSERT_EQ(ret, AlphaType::IMAGE_ALPHA_TYPE_PREMUL);

    format = PixelFormat::RGB_888;
    ret = imageutils.GetValidAlphaTypeByFormat(dsType, format);
    ASSERT_EQ(ret, AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);

    format = PixelFormat::UNKNOWN;
    ret = imageutils.GetValidAlphaTypeByFormat(dsType, format);
    ASSERT_EQ(ret, AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetValidAlphaTypeByFormat end";
}

/**
 * @tc.name: SaveDataToFile001
 * @tc.desc: ImageUtils::SaveDataToFile
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SaveDataToFile001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: SaveDataToFile001 start";
    std::string fileName;
    char *data;
    size_t totalSize = 0;
    uint32_t res = ImageUtils::SaveDataToFile(fileName, data, totalSize);
    ASSERT_EQ(res, IMAGE_RESULT_SAVE_DATA_TO_FILE_FAILED);
    fileName = "file.txt";
    res = ImageUtils::SaveDataToFile(fileName, data, totalSize);
    ASSERT_EQ(res, IMAGE_RESULT_SAVE_DATA_TO_FILE_FAILED);
    GTEST_LOG_(INFO) << "ImageUtilsTest: SaveDataToFile001 end";
}

/**
 * @tc.name: SaveDataToFile002
 * @tc.desc: ImageUtils::SaveDataToFile
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SaveDataToFile002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: SaveDataToFile002 start";
    std::string fileName = IMAGE_INPUT_JPEG_PATH;
    const char *data = "test data";
    size_t totalSize = strlen(data);
    uint32_t res = ImageUtils::SaveDataToFile(fileName, data, totalSize);
    ASSERT_EQ(res, SUCCESS);
    GTEST_LOG_(INFO) << "ImageUtilsTest: SaveDataToFile002 end";
}

/**
 * @tc.name: GetPixelMapName001
 * @tc.desc: ImageUtils::GetPixelMapName
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetPixelMapName001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetPixelMapName001 start";
    PixelMap *pixelMap = nullptr;
    auto res = ImageUtils::GetPixelMapName(pixelMap);
    ASSERT_EQ(res, "");
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetPixelMapName001 end";
}

/**
 * @tc.name: GetPixelMapName002
 * @tc.desc: test GetPixelMapName when pixelformat is NV12 or NV21.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetPixelMapName002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetPixelMapName002 start";
    InitializationOptions opts;
    opts.size.width = NUM_4;
    opts.size.height = NUM_4;
    opts.pixelFormat = PixelFormat::NV12;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    auto res = ImageUtils::GetPixelMapName(pixelMap.get());
    ASSERT_NE(res, "");

    opts.pixelFormat = PixelFormat::NV21;
    pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    res = ImageUtils::GetPixelMapName(pixelMap.get());
    ASSERT_NE(res, "");
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetPixelMapName002 end";
}

/**
 * @tc.name: CheckMulOverflowTest002
 * @tc.desc: CheckMulOverflow
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, CheckMulOverflowTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: CheckMulOverflowTest002 start";
    int32_t width = 0;
    int32_t bytesPerPixel = 0;
    bool ret = ImageUtils::CheckMulOverflow(width, bytesPerPixel);
    ASSERT_EQ(ret, true);
    width = 1;
    bytesPerPixel = 1;
    ret = ImageUtils::CheckMulOverflow(width, bytesPerPixel);
    ASSERT_EQ(ret, false);
    GTEST_LOG_(INFO) << "ImageUtilsTest: CheckMulOverflowTest002 end";
}

/**
 * @tc.name: ReversePixelsTest001
 * @tc.desc: ReversePixels
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, ReversePixelsTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: ReversePixelsTest001 start";
    uint8_t* srcPixels = nullptr;
    uint8_t* destPixels = nullptr;
    uint32_t byteCount = 5;
    ImageUtils::BGRAToARGB(srcPixels, destPixels, byteCount);
    ASSERT_EQ(byteCount % NUM_4, 1);
    ASSERT_NE(byteCount % NUM_4, NUM_0);
    GTEST_LOG_(INFO) << "ImageUtilsTest: ReversePixelsTest001 end";
}

/**
 * @tc.name: CheckFloatMulOverflowTest001
 * @tc.desc: CheckFloatMulOverflow
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, CheckFloatMulOverflowTest001, TestSize.Level3)
{
    EXPECT_FALSE(ImageUtils::CheckFloatMulOverflow(1.0f, 2.0f));
    EXPECT_FALSE(ImageUtils::CheckFloatMulOverflow(2.0f, 1.0f));
    EXPECT_FALSE(ImageUtils::CheckFloatMulOverflow(1000.0f, 2.0f));
    EXPECT_TRUE(ImageUtils::CheckFloatMulOverflow(std::numeric_limits<float>::max(), 2.0f));
}

/**
 * @tc.name: CheckFloatToInt32OverflowTest001
 * @tc.desc: CheckFloatToInt32Overflow
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, CheckFloatToInt32OverflowTest001, TestSize.Level3)
{
    EXPECT_FALSE(ImageUtils::CheckFloatToInt32Overflow(0.0f));
    EXPECT_FALSE(ImageUtils::CheckFloatToInt32Overflow(static_cast<float>(INT32_MAX)));
    EXPECT_FALSE(ImageUtils::CheckFloatToInt32Overflow(static_cast<float>(INT32_MIN)));
    EXPECT_TRUE(ImageUtils::CheckFloatToInt32Overflow(static_cast<float>(INT32_MAX) + 1024.0f));
    EXPECT_TRUE(ImageUtils::CheckFloatToInt32Overflow(static_cast<float>(INT32_MIN) - 1024.0f));
}

#if !defined(CROSS_PLATFORM)
/**
 * @tc.name: SbCMColorSpaceType2ColorSpaceNameTest001
 * @tc.desc: SbCMColorSpaceType2ColorSpaceName
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SbCMColorSpaceType2ColorSpaceNameTest001, TestSize.Level3)
{
    auto name = ImageUtils::SbCMColorSpaceType2ColorSpaceName(CM_SRGB_FULL);
    EXPECT_EQ(name, ColorManager::SRGB);

    name = ImageUtils::SbCMColorSpaceType2ColorSpaceName(static_cast<CM_ColorSpaceType>(-1));
    EXPECT_EQ(name, ColorManager::NONE);
}
#endif

/**
 * @tc.name: GetThumbnailScaleTargetSizeTest001
 * @tc.desc: GetThumbnailScaleTargetSize
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetThumbnailScaleTargetSizeTest001, TestSize.Level3)
{
    Size dstSize;
    float scale = 1.0f;
    Size sourceSize { 100, 100 };

    uint32_t ret = ImageUtils::GetThumbnailScaleTargetSize(sourceSize, 0, dstSize, scale);
    EXPECT_EQ(ret, ERR_IMAGE_INVALID_PARAMETER);

    Size invalidSize { 0, 10 };
    ret = ImageUtils::GetThumbnailScaleTargetSize(invalidSize, 100, dstSize, scale);
    EXPECT_EQ(ret, ERR_IMAGE_DATA_ABNORMAL);

    Size noScaleSize { 50, 40 };
    scale = 0.0f;
    ret = ImageUtils::GetThumbnailScaleTargetSize(noScaleSize, 100, dstSize, scale);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(dstSize.width, noScaleSize.width);
    EXPECT_EQ(dstSize.height, noScaleSize.height);
    EXPECT_FLOAT_EQ(scale, 1.0f);

    Size scaleDownSize { 200, 100 };
    ret = ImageUtils::GetThumbnailScaleTargetSize(scaleDownSize, 100, dstSize, scale);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(dstSize.width, 100);
    EXPECT_EQ(dstSize.height, 50);
    EXPECT_GT(1.0f, scale);
}

/**
 * @tc.name: ScaleThumbnailWithAspectRatioTest001
 * @tc.desc: ScaleThumbnailWithAspectRatio when pixelMap is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, ScaleThumbnailWithAspectRatioTest001, TestSize.Level3)
{
    std::unique_ptr<PixelMap> pixelMap = nullptr;
    uint32_t ret = ImageUtils::ScaleThumbnailWithAspectRatio(pixelMap, 100);
    EXPECT_EQ(ret, ERR_IMAGE_DATA_ABNORMAL);
}

/**
 * @tc.name: ScaleThumbnailWithAspectRatioTest002
 * @tc.desc: test ScaleThumbnailWithAspectRatio when pixelMap is not nullptr and width is smaller than height.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, ScaleThumbnailWithAspectRatioTest002, TestSize.Level3)
{
    InitializationOptions opts;
    opts.size.width = 50;
    opts.size.height = 40;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);

    uint32_t ret = ImageUtils::ScaleThumbnailWithAspectRatio(pixelMap, 100);
    EXPECT_EQ(ret, SUCCESS);

    ImageInfo imageInfo;
    pixelMap->GetImageInfo(imageInfo);
    EXPECT_EQ(imageInfo.size.width, 50);
    EXPECT_EQ(imageInfo.size.height, 40);
}

/**
 * @tc.name: ScaleThumbnailWithAspectRatioTest003
 * @tc.desc: test ScaleThumbnailWithAspectRatio when pixelMap is not nullptr and width is larger than height.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, ScaleThumbnailWithAspectRatioTest003, TestSize.Level3)
{
    InitializationOptions opts;
    opts.size.width = 200;
    opts.size.height = 100;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);

    uint32_t ret = ImageUtils::ScaleThumbnailWithAspectRatio(pixelMap, 100);
    EXPECT_EQ(ret, SUCCESS);

    ImageInfo imageInfo;
    pixelMap->GetImageInfo(imageInfo);
    EXPECT_GT(imageInfo.size.width, 0);
    EXPECT_GT(imageInfo.size.height, 0);
    EXPECT_LE(imageInfo.size.width, 100);
    EXPECT_LE(imageInfo.size.height, 100);
}

/**
 * @tc.name: DumpDataIfDumpEnabledTest001
 * @tc.desc: DumpDataIfDumpEnabled
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, DumpDataIfDumpEnabledTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: DumpDataIfDumpEnabledTest001 start";
    const char* data = nullptr;
    const size_t totalSize = 0;
    const std::string fileSuffix;
    uint64_t imageId = 0;
    ImageUtils::DumpDataIfDumpEnabled(data, totalSize, fileSuffix, imageId);
    ASSERT_EQ(ImageSystemProperties::GetDumpImageEnabled(), false);
    GTEST_LOG_(INFO) << "ImageUtilsTest: DumpDataIfDumpEnabledTest001 end";
}

/**
 * @tc.name: GetLocalTimeTest001
 * @tc.desc: GetLocalTime
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetLocalTimeTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetLocalTimeTest001 start";
    auto now = std::chrono::system_clock::now();
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()) % 1000;
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm = *std::localtime(&t);

    std::stringstream ss;
    int millSecondWidth = 3;
    ss << std::put_time(&tm, "%Y-%m-%d %H_%M_%S.") << std::setfill('0') << std::setw(millSecondWidth) << ms.count();
    std::string ret = ImageUtils::GetLocalTime();
    ASSERT_NE(ret, "");
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetLocalTimeTest001 end";
}

/**
 * @tc.name: ImageUtilsTest001
 * @tc.desc: test ImageUtils
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, ImageUtilsTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: ImageUtilsTest001 start";
    uint32_t offset = 0;
    uint32_t size = MAX_BYTE_NUM;
    uint8_t* nullBytes = nullptr;
    uint8_t bytes[NUM_2] = {0x01, 0x02};
    std::vector<uint8_t> byte(128);
    std::vector<uint8_t> byte_uint32(128);
    bool isBigEndian = true;
    ImageUtils::BytesToUint16(nullBytes, offset, size, isBigEndian);
    ImageUtils::BytesToUint32(nullBytes, offset, size, isBigEndian);
    ImageUtils::BytesToInt32(nullBytes, offset, size, isBigEndian);
    ImageUtils::BytesToUint16(bytes, offset, size, isBigEndian);
    ImageUtils::BytesToUint32(bytes, offset, size, isBigEndian);
    ImageUtils::BytesToInt32(bytes, offset, size, isBigEndian);
    ImageUtils::Uint16ToBytes(0, byte, offset, isBigEndian);
    ImageUtils::Uint32ToBytes(0, byte, offset, isBigEndian);
    ImageUtils::FloatToBytes(0, byte, offset, isBigEndian);
    ImageUtils::Int32ToBytes(0, byte, offset, isBigEndian);
    ImageUtils::ArrayToBytes(bytes, 2, byte, offset);
    isBigEndian = false;
    ImageUtils::BytesToUint16(bytes, offset, size, isBigEndian);
    ImageUtils::BytesToUint32(bytes, offset, size, isBigEndian);
    ImageUtils::BytesToInt32(bytes, offset, size, isBigEndian);
    ImageUtils::BytesToFloat(bytes, offset, size, isBigEndian);
    ImageUtils::Uint16ToBytes(0, byte, offset, isBigEndian);
    ImageUtils::Uint32ToBytes(1, byte, offset, isBigEndian);
    ASSERT_NE(byte_uint32[0], 1);
    GTEST_LOG_(INFO) << "ImageUtilsTest: ImageUtilsTest001 end";
}

/**
 * @tc.name: UpdateSdrYuvStridesTest001
 * @tc.desc: test UpdateSdrYuvStrides when context is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, UpdateSdrYuvStridesTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: UpdateSdrYuvStridesTest001 start";
    ImageInfo imageInfo = {};
    imageInfo.size.width = NUM_4;
    imageInfo.size.height = NUM_4;
    YUVStrideInfo dstStrides = {};
    void* context = nullptr;
    AllocatorType dstType = AllocatorType::HEAP_ALLOC;
    ImageUtils::UpdateSdrYuvStrides(imageInfo, dstStrides, context, dstType);
    ASSERT_EQ(dstStrides.yStride, NUM_4);
    ASSERT_EQ(dstStrides.uvStride, NUM_4);
    GTEST_LOG_(INFO) << "ImageUtilsTest: UpdateSdrYuvStridesTest001 end";
}

/**
 * @tc.name: UpdateSdrYuvStridesTest002
 * @tc.desc: test UpdateSdrYuvStrides when context is not nullptr and AllocatorType is HEAP_ALLOC.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, UpdateSdrYuvStridesTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: UpdateSdrYuvStridesTest002 start";
    ImageInfo imageInfo = {};
    imageInfo.size.width = NUM_4;
    imageInfo.size.height = NUM_4;
    YUVStrideInfo dstStrides = {};
    int dummy = 0;
    void* context = &dummy;
    AllocatorType dstType = AllocatorType::HEAP_ALLOC;
    ImageUtils::UpdateSdrYuvStrides(imageInfo, dstStrides, context, dstType);
    ASSERT_EQ(dstStrides.yStride, NUM_4);
    ASSERT_EQ(dstStrides.uvStride, NUM_4);
    GTEST_LOG_(INFO) << "ImageUtilsTest: UpdateSdrYuvStridesTest002 end";
}

/**
 * @tc.name: GetYUVStrideInfoTest001
 * @tc.desc: test GetYUVStrideInfo by calling UpdateSdrYuvStrides when format is GRAPHIC_PIXEL_FMT_YCRCB_420_SP.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetYUVStrideInfoTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetYUVStrideInfoTest001 start";
    sptr<SurfaceBuffer> sb = SurfaceBuffer::Create();
    BufferRequestConfig cfg = {
        .width = NUM_4,
        .height = NUM_4,
        .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_YCRCB_420_SP,
        .usage = BUFFER_USAGE_CPU_READ,
        .timeout = 0,
        .colorGamut = GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB,
        .transform = GraphicTransformType::GRAPHIC_ROTATE_NONE,
    };
    ASSERT_EQ(sb->Alloc(cfg), GSERROR_OK);
    ImageInfo imageInfo = {};
    imageInfo.size.width = cfg.width;
    imageInfo.size.height = cfg.height;
    YUVStrideInfo dstStrides = {};
    void* context = sb.GetRefPtr();
    AllocatorType dstType = AllocatorType::DMA_ALLOC;
    ImageUtils::UpdateSdrYuvStrides(imageInfo, dstStrides, context, dstType);
    ASSERT_GT(dstStrides.yStride, 0);
    ASSERT_GT(dstStrides.uvStride, 0);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetYUVStrideInfoTest001 end";
}

/**
 * @tc.name: GetYUVStrideInfoTest002
 * @tc.desc: test GetYUVStrideInfo by calling UpdateSdrYuvStrides when format is GRAPHIC_PIXEL_FMT_RGBA_8888.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetYUVStrideInfoTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetYUVStrideInfoTest002 start";
    sptr<SurfaceBuffer> sb = SurfaceBuffer::Create();
    BufferRequestConfig cfg = {
        .width = NUM_4,
        .height = NUM_4,
        .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ,
        .timeout = 0,
        .colorGamut = GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB,
        .transform = GraphicTransformType::GRAPHIC_ROTATE_NONE,
    };
    ASSERT_EQ(sb->Alloc(cfg), GSERROR_OK);
    ImageInfo imageInfo = {};
    imageInfo.size.width = cfg.width;
    imageInfo.size.height = cfg.height;
    YUVStrideInfo dstStrides = {};
    void* context = sb.GetRefPtr();
    AllocatorType dstType = AllocatorType::DMA_ALLOC;
    ImageUtils::UpdateSdrYuvStrides(imageInfo, dstStrides, context, dstType);
    ASSERT_GT(dstStrides.yStride, 0);
    ASSERT_GT(dstStrides.uvStride, 0);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetYUVStrideInfoTest002 end";
}

/**
 * @tc.name: GetReusePixelRefCountTest001
 * @tc.desc: test GetReusePixelRefCount when allocatortype is not DMA_ALLOC.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetReusePixelRefCountTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetReusePixelRefCountTest001 start";
    InitializationOptions opts;
    opts.size.width = NUM_4;
    opts.size.height = NUM_4;
    opts.pixelFormat = PixelFormat::NV12;
    opts.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    std::shared_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    uint16_t res = ImageUtils::GetReusePixelRefCount(pixelMap);
    ASSERT_EQ(res, 0);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetReusePixelRefCountTest001 end";
}

/**
 * @tc.name: GetReusePixelRefCountTest002
 * @tc.desc: test GetReusePixelRefCount when allocatortype is DMA_ALLOC and GetFd returns nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetReusePixelRefCountTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetReusePixelRefCountTest002 start";
    std::shared_ptr<PixelMap> pixelMap = std::make_shared<MockPixelMap>();
    ASSERT_NE(pixelMap, nullptr);
    uint16_t res = ImageUtils::GetReusePixelRefCount(pixelMap);
    ASSERT_EQ(res, 0);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetReusePixelRefCountTest002 end";
}

/**
 * @tc.name: SetContextHdrTest001
 * @tc.desc: test SetContextHdr when format is GRAPHIC_PIXEL_FMT_YCBCR_P010.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SetContextHdrTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: SetContextHdrTest001 start";
    DecodeContext context;
    uint32_t format = GRAPHIC_PIXEL_FMT_YCBCR_P010;
    ImageUtils::SetContextHdr(context, format);
    ASSERT_EQ(context.pixelFormat, PixelFormat::YCBCR_P010);
    GTEST_LOG_(INFO) << "ImageUtilsTest: SetContextHdrTest001 end";
}

/**
 * @tc.name: SetContextHdrTest002
 * @tc.desc: test SetContextHdr when format is GRAPHIC_PIXEL_FMT_YCRCB_P010. Format is not
 * GRAPHIC_PIXEL_FMT_RGBA_1010102 and GRAPHIC_PIXEL_FMT_YCBCR_P010 so context.info.pixelFormat remains unchanged.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SetContextHdrTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: SetContextHdrTest002 start";
    DecodeContext context;
    context.pixelFormat = PixelFormat::UNKNOWN;
    uint32_t format = GRAPHIC_PIXEL_FMT_YCRCB_P010;
    ImageUtils::SetContextHdr(context, format);
    ASSERT_NE(context.info.pixelFormat, PixelFormat::YCBCR_P010);
    GTEST_LOG_(INFO) << "ImageUtilsTest: SetContextHdrTest002 end";
}

/**
 * @tc.name: CheckRowDataSizeIsVaildTest001
 * @tc.desc: test CheckRowDataSizeIsVaild when PixelFormat is UNKNOWN.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, CheckRowDataSizeIsVaildTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: CheckRowDataSizeIsVaildTest001 start";
    ImageInfo imgInfo;
    imgInfo.size.width = NUM_4;
    imgInfo.size.height = NUM_4;
    imgInfo.pixelFormat = PixelFormat::UNKNOWN;
    int32_t rowDataSize = NUM_4;
    bool res = ImageUtils::CheckRowDataSizeIsVaild(rowDataSize, imgInfo);
    ASSERT_EQ(res, false);
    GTEST_LOG_(INFO) << "ImageUtilsTest: CheckRowDataSizeIsVaildTest001 end";
}

/**
 * @tc.name: CheckRowDataSizeIsVaildTest002
 * @tc.desc: test CheckRowDataSizeIsVaild when rowDataSize is zero.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, CheckRowDataSizeIsVaildTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: CheckRowDataSizeIsVaildTest002 start";
    ImageInfo imgInfo;
    imgInfo.size.width = 0;
    imgInfo.size.height = NUM_4;
    imgInfo.pixelFormat = PixelFormat::ARGB_8888;
    int32_t rowDataSize = 0;
    bool res = ImageUtils::CheckRowDataSizeIsVaild(rowDataSize, imgInfo);
    ASSERT_EQ(res, false);
    GTEST_LOG_(INFO) << "ImageUtilsTest: CheckRowDataSizeIsVaildTest002 end";
}

/**
 * @tc.name: CheckRowDataSizeIsVaildTest003
 * @tc.desc: test CheckRowDataSizeIsVaild when rowDataSize is not equal.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, CheckRowDataSizeIsVaildTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: CheckRowDataSizeIsVaildTest003 start";
    ImageInfo imgInfo;
    imgInfo.size.width = NUM_4;
    imgInfo.size.height = NUM_4;
    imgInfo.pixelFormat = PixelFormat::RGB_565;
    int32_t rowDataSize = NUM_4;
    bool res = ImageUtils::CheckRowDataSizeIsVaild(rowDataSize, imgInfo);
    ASSERT_EQ(res, false);
    GTEST_LOG_(INFO) << "ImageUtilsTest: CheckRowDataSizeIsVaildTest003 end";
}

/**
 * @tc.name: GetAlignedNumberTest001
 * @tc.desc: test GetAlignedNumber when number or align is less than zero.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetAlignedNumberTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetAlignedNumberTest001 start";
    int32_t number = INVALID_PARAM_RESULT;
    int32_t align = NUM_4;
    bool res = ImageUtils::GetAlignedNumber(number, align);
    ASSERT_EQ(res, false);

    number = NUM_4;
    align = INVALID_PARAM_RESULT;
    res = ImageUtils::GetAlignedNumber(number, align);
    ASSERT_EQ(res, false);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetAlignedNumberTest001 end";
}

/**
 * @tc.name: GetAlignedNumberTest002
 * @tc.desc: test GetAlignedNumber when res is more than INT32_MAX.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetAlignedNumberTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetAlignedNumberTest002 start";
    int32_t number = INT32_MAX - NUM_4;
    int32_t align = TEST_BYTE_COUNT_MEDIUM;
    bool res = ImageUtils::GetAlignedNumber(number, align);
    ASSERT_EQ(res, false);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetAlignedNumberTest002 end";
}

/**
 * @tc.name: SurfaceBuffer2PixelMapTest002
 * @tc.desc: test DumpPixelMap when pixelMap is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SurfaceBuffer2PixelMapTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: SurfaceBuffer2PixelMapTest002 start";
    sptr<OHOS::SurfaceBuffer> surfaceBuffer = SurfaceBuffer::Create();
    std::unique_ptr<PixelMap> pixelMap = nullptr;
    bool res = ImageUtils::SurfaceBuffer2PixelMap(surfaceBuffer, pixelMap);
    ASSERT_FALSE(res);
    GTEST_LOG_(INFO) << "ImageUtilsTest: SurfaceBuffer2PixelMapTest002 end";
}

/**
 * @tc.name: SurfaceBuffer2PixelMapTest003
 * @tc.desc: test SurfaceBuffer2PixelMap when pixel format is yuv format.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SurfaceBuffer2PixelMapTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: SurfaceBuffer2PixelMapTest003 start";
    sptr<OHOS::SurfaceBuffer> surfaceBuffer = SurfaceBuffer::Create();
    BufferRequestConfig cfg = {
        .width = NUM_4,
        .height = NUM_4,
        .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ,
        .timeout = 0,
        .colorGamut = GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB,
        .transform = GraphicTransformType::GRAPHIC_ROTATE_NONE,
    };
    ASSERT_EQ(surfaceBuffer->Alloc(cfg), GSERROR_OK);

    InitializationOptions opts;
    opts.size.width = NUM_4;
    opts.size.height = NUM_4;
    opts.pixelFormat = PixelFormat::NV12;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    bool res = ImageUtils::SurfaceBuffer2PixelMap(surfaceBuffer, pixelMap);
    ASSERT_TRUE(res);
    GTEST_LOG_(INFO) << "ImageUtilsTest: SurfaceBuffer2PixelMapTest003 end";
}

/**
 * @tc.name: SurfaceBuffer2PixelMapTest004
 * @tc.desc: test SurfaceBuffer2PixelMap when pixel format is not yuv format.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SurfaceBuffer2PixelMapTest004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: SurfaceBuffer2PixelMapTest004 start";
    sptr<OHOS::SurfaceBuffer> surfaceBuffer = SurfaceBuffer::Create();
    BufferRequestConfig cfg = {
        .width = NUM_4,
        .height = NUM_4,
        .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ,
        .timeout = 0,
        .colorGamut = GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB,
        .transform = GraphicTransformType::GRAPHIC_ROTATE_NONE,
    };
    ASSERT_EQ(surfaceBuffer->Alloc(cfg), GSERROR_OK);

    InitializationOptions opts;
    opts.size.width = NUM_4;
    opts.size.height = NUM_4;
    opts.pixelFormat = PixelFormat::ARGB_8888;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    bool res = ImageUtils::SurfaceBuffer2PixelMap(surfaceBuffer, pixelMap);
    ASSERT_TRUE(res);
    GTEST_LOG_(INFO) << "ImageUtilsTest: SurfaceBuffer2PixelMapTest004 end";
}

/**
 * @tc.name: FlushSurfaceBufferTest001
 * @tc.desc: test FlushSurfaceBuffert when surfaceBuffer is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, FlushSurfaceBufferTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: FlushSurfaceBufferTest001 start";
    sptr<OHOS::SurfaceBuffer> surfaceBuffer = nullptr;
    ImageUtils::FlushSurfaceBuffer(surfaceBuffer);
    sptr<OHOS::SurfaceBuffer> expectBuffer = nullptr;
    ASSERT_EQ(surfaceBuffer, expectBuffer);
    GTEST_LOG_(INFO) << "ImageUtilsTest: FlushSurfaceBufferTest001 end";
}

/**
 * @tc.name: GetAstcBytesCount001
 * @tc.desc: test ImageUtils GetAstcBytesCount001
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetAstcBytesCount001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetAstcBytesCount001 start";
    ImageInfo imgInfo;
    // 16 used to set imageInfo size
    imgInfo.size.width = 16;
    imgInfo.size.height = 16;
    imgInfo.pixelFormat = PixelFormat::ASTC_4x4;
    uint32_t ret = ImageUtils::GetAstcBytesCount(imgInfo);
    // 272 is the bytescount for astc_4x4 with width and height of 16
    ASSERT_EQ(ret, 272);
    imgInfo.pixelFormat = PixelFormat::ASTC_6x6;
    ret = ImageUtils::GetAstcBytesCount(imgInfo);
    // 160 is the bytescount for astc_6x6 with width and height of 16
    ASSERT_EQ(ret, 160);
    imgInfo.pixelFormat = PixelFormat::ASTC_8x8;
    ret = ImageUtils::GetAstcBytesCount(imgInfo);
    // 80 is the bytescount for astc_8x8 with width and height of 16
    ASSERT_EQ(ret, 80);
    imgInfo.pixelFormat = PixelFormat::RGBA_8888;
    ret = ImageUtils::GetAstcBytesCount(imgInfo);
    // 0 is the bytescount for non-astc format with width and height of 16
    ASSERT_EQ(ret, 0);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetAstcBytesCount001 end";
}

/**
 * @tc.name: GetAstcBytesCount002
 * @tc.desc: test ImageUtils GetAstcBytesCount with large dimensions causing overflow
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetAstcBytesCount002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetAstcBytesCount002 start";
    ImageInfo imgInfo;
    imgInfo.pixelFormat = PixelFormat::ASTC_4x4;
    imgInfo.size.width = 50000;
    imgInfo.size.height = 50000;
    uint32_t ret = ImageUtils::GetAstcBytesCount(imgInfo);
    ASSERT_EQ(ret, 0);
    imgInfo.size.width = 60000;
    imgInfo.size.height = 60000;
    ret = ImageUtils::GetAstcBytesCount(imgInfo);
    ASSERT_EQ(ret, 0);
    imgInfo.size.width = 46341;
    imgInfo.size.height = 46341;
    ret = ImageUtils::GetAstcBytesCount(imgInfo);
    ASSERT_EQ(ret, 0);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetAstcBytesCount002 end";
}

/**
 * @tc.name: GetAstcBytesCount003
 * @tc.desc: test ImageUtils GetAstcBytesCount with boundary dimensions
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetAstcBytesCount003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetAstcBytesCount003 start";
    ImageInfo imgInfo;
    imgInfo.pixelFormat = PixelFormat::ASTC_4x4;
    imgInfo.size.width = 4096;
    imgInfo.size.height = 4096;
    uint32_t ret = ImageUtils::GetAstcBytesCount(imgInfo);
    ASSERT_GT(ret, 0);
    imgInfo.size.width = 8192;
    imgInfo.size.height = 8192;
    ret = ImageUtils::GetAstcBytesCount(imgInfo);
    ASSERT_GT(ret, 0);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetAstcBytesCount003 end";
}

/**
 * @tc.name: GetInputStreamSizeTest001
 * @tc.desc: GetInputStreamSize
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetInputStreamSizeTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetInputStreamSizeTest001 start";
    std::filebuf* buf = nullptr;
    std::istream inputStream(buf);
    size_t size = 0;
    bool res = ImageUtils::GetInputStreamSize(inputStream, size);
    ASSERT_EQ(res, false);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetInputStreamSize001 end";
}

/**
 * @tc.name: GetRowDataSizeByPixelFormatTest001
 * @tc.desc: GetRowDataSizeByPixelFormat
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetRowDataSizeByPixelFormatTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetRowDataSizeByPixelFormatTest001 start";
    const int32_t width = 1;
    int32_t ret = 0;
    const PixelFormat format1 = PixelFormat::ASTC_6x6;
    ret = ImageUtils::GetRowDataSizeByPixelFormat(width, format1);
    ASSERT_EQ(ret, 6);
    const PixelFormat format2 = PixelFormat::ASTC_8x8;
    ret = ImageUtils::GetRowDataSizeByPixelFormat(width, format2);
    ASSERT_EQ(ret, 8);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetRowDataSizeByPixelFormatTest001 end";
}

/**
 * @tc.name: IsValidImageInfoTest001
 * @tc.desc: test IsValidImageInfo method when the size of height error
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, IsValidImageInfoTest001, TestSize.Level3)
{
    ImageInfo info;
    info.size.width = MAX_DIMENSION;
    info.size.height = 0;

    bool res = ImageUtils::IsValidImageInfo(info);
    EXPECT_FALSE(res);

    info.size.width = MAX_DIMENSION;
    info.size.height = MAX_DIMENSION;
    res = ImageUtils::IsValidImageInfo(info);
    EXPECT_FALSE(res);

    info.size.width = MAX_DIMENSION;
    info.size.height = MAX_DIMENSION + 1;
    info.pixelFormat = PixelFormat::UNKNOWN;
    res = ImageUtils::IsValidImageInfo(info);
    EXPECT_FALSE(res);
}

/**
 * @tc.name: CheckTlvSupportedFormatTest001
 * @tc.desc: test CheckTlvSupportedFormat method when format is not tlv supported or is tlv supported
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, CheckTlvSupportedFormatTest001, TestSize.Level3)
{
    bool res = ImageUtils::CheckTlvSupportedFormat(PixelFormat::UNKNOWN);
    EXPECT_FALSE(res);

    res = ImageUtils::CheckTlvSupportedFormat(PixelFormat::RGBA_U16);
    EXPECT_FALSE(res);

    res = ImageUtils::CheckTlvSupportedFormat(PixelFormat::NV12);
    EXPECT_FALSE(res);

    res = ImageUtils::CheckTlvSupportedFormat(PixelFormat::YCBCR_P010);
    EXPECT_TRUE(res);

    res = ImageUtils::CheckTlvSupportedFormat(PixelFormat::EXTERNAL_MAX);
    EXPECT_FALSE(res);
}

/**
 * @tc.name: IsSizeSupportDmaTest001
 * @tc.desc: test IsSizeSupportDma method when the size is normal or overflow
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, IsSizeSupportDmaTest001, TestSize.Level3)
{
    Size size;
    size.width = 0;
    size.height = 0;
    bool res = ImageUtils::IsSizeSupportDma(size);
    EXPECT_FALSE(res);

    size.width = 1;
    size.height = INT32_MAX / size.width + 1;
    res = ImageUtils::IsSizeSupportDma(size);
    EXPECT_FALSE(res);

    size.width = 1;
    size.height = INT32_MAX / size.width;
    res = ImageUtils::IsSizeSupportDma(size);
    EXPECT_TRUE(res);
}

/**
 * @tc.name: IsSizeSupportDmaTest002
 * @tc.desc: test IsSizeSupportDma method when the width is more than zero and height is too large.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, IsSizeSupportDmaTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: IsSizeSupportDmaTest002 start";
    Size size;
    size.width = TEST_HEIGHT_MEDIUM;
    size.height = TEST_BYTE_COUNT_LARGE;
    bool res = ImageUtils::IsSizeSupportDma(size);
    EXPECT_FALSE(res);
    GTEST_LOG_(INFO) << "ImageUtilsTest: IsSizeSupportDmaTest002 end";
}

/**
 * @tc.name: IsSizeSupportDmaTest003
 * @tc.desc: test IsSizeSupportDma method with isUseDefaultDmaNopadding when size is below the 256x256 threshold
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, IsSizeSupportDmaTest003, TestSize.Level3)
{
    Size size;
    size.width = 0;
    size.height = 0;
    EXPECT_FALSE(ImageUtils::IsSizeSupportDma(size, true));

    size.width = 0;
    size.height = 100;
    EXPECT_FALSE(ImageUtils::IsSizeSupportDma(size, true));

    size.width = 1;
    size.height = 1;
    EXPECT_FALSE(ImageUtils::IsSizeSupportDma(size, true));

    size.width = 256;
    size.height = 255;
    EXPECT_FALSE(ImageUtils::IsSizeSupportDma(size, true));
}

/**
 * @tc.name: IsSizeSupportDmaTest004
 * @tc.desc: test IsSizeSupportDma method with isUseDefaultDmaNopadding at and above the 256x256 threshold boundary
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, IsSizeSupportDmaTest004, TestSize.Level3)
{
    Size size;
    size.width = 256;
    size.height = 256;
    EXPECT_TRUE(ImageUtils::IsSizeSupportDma(size, true));

    size.width = 255;
    size.height = 256;
    EXPECT_FALSE(ImageUtils::IsSizeSupportDma(size, true));

    size.width = 1;
    size.height = 65535;
    EXPECT_FALSE(ImageUtils::IsSizeSupportDma(size, true));

    size.width = 1;
    size.height = 65536;
    EXPECT_TRUE(ImageUtils::IsSizeSupportDma(size, true));

    size.width = 512;
    size.height = 512;
    EXPECT_TRUE(ImageUtils::IsSizeSupportDma(size, true));
}

/**
 * @tc.name: IsSizeSupportDmaTest005
 * @tc.desc: test IsSizeSupportDma method with isUseDefaultDmaNopadding when width is positive and height overflows
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, IsSizeSupportDmaTest005, TestSize.Level3)
{
    Size size;
    size.width = TEST_HEIGHT_MEDIUM;
    size.height = TEST_BYTE_COUNT_LARGE;
    EXPECT_FALSE(ImageUtils::IsSizeSupportDma(size, true));

    size.width = 50000;
    size.height = 50000;
    EXPECT_FALSE(ImageUtils::IsSizeSupportDma(size, true));
}

/**
 * @tc.name: IsSupportDefaultDmaNopaddingTest001
 * @tc.desc: test IsSupportDefaultDmaNopadding adapts to no-padding system property on different devices
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, IsSupportDefaultDmaNopaddingTest001, TestSize.Level3)
{
    bool combinedEnabled = ImageSystemProperties::GetNoPaddingEnabled() &&
        ImageSystemProperties::GetDefaultDmaNoPaddingEnabled();
    Size size;
    size.width = 256;
    size.height = 256;
    EXPECT_EQ(ImageUtils::IsSupportDefaultDmaNopadding(size, PixelFormat::RGBA_8888), combinedEnabled);
    EXPECT_EQ(ImageUtils::IsSupportDefaultDmaNopadding(size, PixelFormat::BGRA_8888), combinedEnabled);
    EXPECT_FALSE(ImageUtils::IsSupportDefaultDmaNopadding(size, PixelFormat::RGB_565));

    size.width = 100;
    size.height = 100;
    EXPECT_FALSE(ImageUtils::IsSupportDefaultDmaNopadding(size, PixelFormat::RGBA_8888));
}

/**
 * @tc.name: GetPixelMapAllocatorTypeTest001
 * @tc.desc: test GetPixelMapAllocatorType covers main DMA, no-padding DMA and SHARE_MEM branches
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetPixelMapAllocatorTypeTest001, TestSize.Level3)
{
    bool combinedEnabled = ImageSystemProperties::GetNoPaddingEnabled() &&
        ImageSystemProperties::GetDefaultDmaNoPaddingEnabled();
    uint64_t usage = 0;
    bool isUseDefaultDmaNopadding = false;

    Size dmaSize;
    dmaSize.width = 512;
    dmaSize.height = 512;
    usage = 0;
    AllocatorType type = ImageUtils::GetPixelMapAllocatorType(dmaSize, PixelFormat::RGBA_8888, false, usage);
    EXPECT_EQ(type, AllocatorType::DMA_ALLOC);

    Size nopadSize;
    nopadSize.width = 256;
    nopadSize.height = 256;
    usage = 0;
    isUseDefaultDmaNopadding = false;
    type = ImageUtils::GetPixelMapAllocatorType(nopadSize, PixelFormat::BGRA_8888, false, usage,
        isUseDefaultDmaNopadding);
    if (combinedEnabled) {
        EXPECT_EQ(type, AllocatorType::DMA_ALLOC);
        EXPECT_TRUE(isUseDefaultDmaNopadding);
    } else {
        EXPECT_EQ(type, AllocatorType::SHARE_MEM_ALLOC);
        EXPECT_FALSE(isUseDefaultDmaNopadding);
    }

    Size smallSize;
    smallSize.width = 100;
    smallSize.height = 100;
    usage = 0;
    type = ImageUtils::GetPixelMapAllocatorType(smallSize, PixelFormat::RGBA_8888, false, usage);
    EXPECT_EQ(type, AllocatorType::SHARE_MEM_ALLOC);
}

/**
 * @tc.name: CheckMulOverflowTest011
 * @tc.desc: test CheckMulOverflow witdh only method when size overflow
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, CheckMulOverflowTest011, TestSize.Level3)
{
    bool res = ImageUtils::CheckMulOverflow(INT32_MAX, 0);
    EXPECT_TRUE(res);

    res = ImageUtils::CheckMulOverflow(INT32_MAX, INT32_MAX);
    EXPECT_TRUE(res);
}

/**
 * @tc.name: CheckMulOverflowTest012
 * @tc.desc: test CheckMulOverflow both width and height method when size overflow
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, CheckMulOverflowTest012, TestSize.Level3)
{
    bool res = ImageUtils::CheckMulOverflow(INT32_MAX, INT32_MAX, INT32_MAX);
    EXPECT_TRUE(res);

    int32_t mockWidth = 1;
    int32_t mockHeight = 1;
    res = ImageUtils::CheckMulOverflow(mockWidth, INT32_MAX, INT32_MAX);
    EXPECT_TRUE(res);

    res = ImageUtils::CheckMulOverflow(INT32_MAX, mockHeight, INT32_MAX);
    EXPECT_TRUE(res);
}

/**
 * @tc.name: SampleAndPrintPixelMapTest001
 * @tc.desc: Reject a null PixelMap.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SampleAndPrintPixelMapTest001, TestSize.Level3)
{
    std::unique_ptr<PixelMap> pixelMap;
    EXPECT_FALSE(ImageUtils::SampleAndPrintPixelMap(pixelMap));
}

/**
 * @tc.name: SampleAndPrintPixelMapTest002
 * @tc.desc: Reject pixel formats other than RGBA_8888.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SampleAndPrintPixelMapTest002, TestSize.Level3)
{
    auto pixelMap = CreateRgba8888PixelMap({1, 1});
    ASSERT_NE(pixelMap, nullptr);
    const PixelFormat formats[] = {
        PixelFormat::UNKNOWN, PixelFormat::BGRA_8888, PixelFormat::ARGB_8888, PixelFormat::RGB_888,
        PixelFormat::RGB_565, PixelFormat::ALPHA_8, PixelFormat::RGBA_F16, PixelFormat::RGBA_1010102,
        PixelFormat::NV12, PixelFormat::NV21, PixelFormat::YCBCR_P010, PixelFormat::YCRCB_P010,
        PixelFormat::ASTC_4x4,
    };
    for (const auto format : formats) {
        SCOPED_TRACE(static_cast<int32_t>(format));
        ScopeRestorer<PixelFormat> restorer(pixelMap->imageInfo_.pixelFormat, format);
        EXPECT_FALSE(ImageUtils::SampleAndPrintPixelMap(pixelMap));
    }
}

/**
 * @tc.name: SampleAndPrintPixelMapTest003
 * @tc.desc: Reject null pixel data even when the allocation size is nonzero.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SampleAndPrintPixelMapTest003, TestSize.Level3)
{
    auto pixelMap = CreateRgba8888PixelMap({1, 1});
    ASSERT_NE(pixelMap, nullptr);
    ASSERT_GT(pixelMap->GetAllocationByteCount(), 0U);
    ScopeRestorer<uint8_t*> restorer(pixelMap->data_, nullptr);
    EXPECT_FALSE(ImageUtils::SampleAndPrintPixelMap(pixelMap));
}

/**
 * @tc.name: SampleAndPrintPixelMapTest004
 * @tc.desc: Reject a zero allocation size even when pixel data is nonnull.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SampleAndPrintPixelMapTest004, TestSize.Level3)
{
    auto pixelMap = CreateRgba8888PixelMap({1, 1});
    ASSERT_NE(pixelMap, nullptr);
    ASSERT_NE(pixelMap->GetPixels(), nullptr);
    ScopeRestorer<uint32_t> restorer(pixelMap->pixelsSize_, 0);
    EXPECT_FALSE(ImageUtils::SampleAndPrintPixelMap(pixelMap));
}

/**
 * @tc.name: SampleAndPrintPixelMapTest005
 * @tc.desc: Reject zero or negative width and height independently.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SampleAndPrintPixelMapTest005, TestSize.Level3)
{
    auto pixelMap = CreateRgba8888PixelMap({1, 1});
    ASSERT_NE(pixelMap, nullptr);
    const Size sizes[] = {{0, 1}, {-1, 1}, {1, 0}, {1, -1}};
    for (const auto& size : sizes) {
        SCOPED_TRACE(testing::Message() << "width=" << size.width << ", height=" << size.height);
        ScopeRestorer<Size> restorer(pixelMap->imageInfo_.size, size);
        EXPECT_FALSE(ImageUtils::SampleAndPrintPixelMap(pixelMap));
    }
}

/**
 * @tc.name: SampleAndPrintPixelMapTest006
 * @tc.desc: Reject nonpositive row strides and a stride smaller than one RGBA row.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SampleAndPrintPixelMapTest006, TestSize.Level3)
{
    auto pixelMap = CreateRgba8888PixelMap({3, 10});
    ASSERT_NE(pixelMap, nullptr);
    const int32_t strides[] = {0, -1, pixelMap->GetRowBytes() - 1};
    for (const auto stride : strides) {
        SCOPED_TRACE(stride);
        ScopeRestorer<int32_t> restorer(pixelMap->rowStride_, stride);
        EXPECT_FALSE(ImageUtils::SampleAndPrintPixelMap(pixelMap));
    }
}

/**
 * @tc.name: SampleAndPrintPixelMapTest007
 * @tc.desc: Reject samples beyond the allocation or with fewer than four bytes remaining.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SampleAndPrintPixelMapTest007, TestSize.Level3)
{
    auto pixelMap = CreateRgba8888PixelMap({3, 10});
    ASSERT_NE(pixelMap, nullptr);
    ASSERT_EQ(pixelMap->GetRowStride(), 12);
    ASSERT_EQ(pixelMap->GetAllocationByteCount(), 120U);
    // The middle sample in the left column starts at byte 60; the last pixel starts at byte 116.
    const uint32_t sizes[] = {1, 3, 59, 60, 61, 62, 63, 119};
    for (const auto size : sizes) {
        SCOPED_TRACE(size);
        ScopeRestorer<uint32_t> restorer(pixelMap->pixelsSize_, size);
        EXPECT_FALSE(ImageUtils::SampleAndPrintPixelMap(pixelMap));
    }
    EXPECT_TRUE(ImageUtils::SampleAndPrintPixelMap(pixelMap));
}

/**
 * @tc.name: SampleAndPrintPixelMapTest008
 * @tc.desc: Sample small and regular RGBA images without changing their pixel data.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SampleAndPrintPixelMapTest008, TestSize.Level3)
{
    const Size sizes[] = {{1, 1}, {1, 10}, {3, 1}, {2, 2}, {3, 10}, {7, 13}};
    for (const auto& size : sizes) {
        SCOPED_TRACE(testing::Message() << "width=" << size.width << ", height=" << size.height);
        auto pixelMap = CreateRgba8888PixelMap(size);
        ASSERT_NE(pixelMap, nullptr);
        auto* pixels = static_cast<uint8_t*>(pixelMap->GetWritablePixels());
        ASSERT_NE(pixels, nullptr);
        const uint32_t byteCount = pixelMap->GetAllocationByteCount();
        for (uint32_t i = 0; i < byteCount; i++) {
            pixels[i] = static_cast<uint8_t>(i);
        }
        const std::vector<uint8_t> original(pixels, pixels + byteCount);
        EXPECT_TRUE(ImageUtils::SampleAndPrintPixelMap(pixelMap));
        EXPECT_EQ(std::vector<uint8_t>(pixels, pixels + byteCount), original);
    }
}

/**
 * @tc.name: SampleAndPrintPixelMapTest009
 * @tc.desc: Use the padded row stride and require the last pixel but not trailing row padding.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SampleAndPrintPixelMapTest009, TestSize.Level3)
{
    auto pixelMap = CreateRgba8888PixelMap({4, 10});
    ASSERT_NE(pixelMap, nullptr);
    const int32_t rowStride = pixelMap->GetRowStride();
    ImageInfo info;
    pixelMap->GetImageInfo(info);
    info.size.width = 3;
    ASSERT_EQ(pixelMap->SetImageInfo(info, true), SUCCESS);
    pixelMap->SetRowStride(rowStride);
    ASSERT_EQ(pixelMap->GetRowStride(), 16);
    ASSERT_EQ(pixelMap->GetByteCount(), 120);
    ASSERT_EQ(pixelMap->GetAllocationByteCount(), 160U);
    EXPECT_TRUE(ImageUtils::SampleAndPrintPixelMap(pixelMap));

    // Nine padded rows and the last row's three pixels require exactly 156 bytes.
    {
        ScopeRestorer<uint32_t> restorer(pixelMap->pixelsSize_, 156);
        EXPECT_TRUE(ImageUtils::SampleAndPrintPixelMap(pixelMap));
    }
    {
        ScopeRestorer<uint32_t> restorer(pixelMap->pixelsSize_, 155);
        EXPECT_FALSE(ImageUtils::SampleAndPrintPixelMap(pixelMap));
    }
}

/**
 * @tc.name: SampleAndPrintPixelMapTest010
 * @tc.desc: Reject widths whose RGBA row size exceeds the int32_t stride range without overflow.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SampleAndPrintPixelMapTest010, TestSize.Level3)
{
    auto pixelMap = CreateRgba8888PixelMap({1, 1});
    ASSERT_NE(pixelMap, nullptr);
    ScopeRestorer<int32_t> strideRestorer(pixelMap->rowStride_, INT32_MAX);
    const int32_t widths[] = {INT32_MAX / ARGB8888_BYTES + 1, INT32_MAX};
    for (const auto width : widths) {
        SCOPED_TRACE(width);
        ScopeRestorer<int32_t> restorer(pixelMap->imageInfo_.size.width, width);
        EXPECT_FALSE(ImageUtils::SampleAndPrintPixelMap(pixelMap));
    }
}

/**
 * @tc.name: SampleAndPrintPixelMapTest011
 * @tc.desc: Reject a sample offset exceeding uint32_t without wrapping into the pixel buffer.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SampleAndPrintPixelMapTest011, TestSize.Level3)
{
    auto pixelMap = CreateRgba8888PixelMap({1, 1});
    ASSERT_NE(pixelMap, nullptr);
    // Every sampled row is divisible by four; a 32-bit row offset would wrap to zero.
    ScopeRestorer<int32_t> heightRestorer(pixelMap->imageInfo_.size.height, 73);
    ScopeRestorer<int32_t> strideRestorer(pixelMap->rowStride_, 1 << 30);
    EXPECT_FALSE(ImageUtils::SampleAndPrintPixelMap(pixelMap));
}

/**
 * @tc.name: DumpPixelMapTest002
 * @tc.desc: test DumpPixelMap with a YUV pixel format.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, DumpPixelMapTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: DumpPixelMapTest002 start";
    InitializationOptions opts;
    opts.size.width = NUM_4;
    opts.size.height = NUM_4;
    opts.pixelFormat = PixelFormat::NV12;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    std::string dumpFile = SANDBOX_PATH + "_test_yuv_dump_0_NV12.yuv";
    ImageUtils::DumpPixelMap(pixelMap.get(), (SANDBOX_PATH + "_test_yuv_dump").c_str(), 0);
    ASSERT_NE(access(dumpFile.c_str(), F_OK), 0);
    remove(dumpFile.c_str());

    opts.pixelFormat = PixelFormat::NV21;
    pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    dumpFile = SANDBOX_PATH + "_test_yuv_dump_0_NV21.yuv";
    ImageUtils::DumpPixelMap(pixelMap.get(), (SANDBOX_PATH + "_test_yuv_dump").c_str(), 0);
    ASSERT_NE(access(dumpFile.c_str(), F_OK), 0);
    remove(dumpFile.c_str());

    opts.pixelFormat = PixelFormat::YCBCR_P010;
    pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    dumpFile = SANDBOX_PATH + "_test_yuv_dump_0_YCBCR_P010.yuv";
    ImageUtils::DumpPixelMap(pixelMap.get(), (SANDBOX_PATH + "_test_yuv_dump").c_str(), 0);
    ASSERT_NE(access(dumpFile.c_str(), F_OK), 0);
    remove(dumpFile.c_str());

    opts.pixelFormat = PixelFormat::YCRCB_P010;
    pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    dumpFile = SANDBOX_PATH + "_test_yuv_dump_0_YCRCB_P010.yuv";
    ImageUtils::DumpPixelMap(pixelMap.get(), (SANDBOX_PATH + "_test_yuv_dump").c_str(), 0);
    ASSERT_NE(access(dumpFile.c_str(), F_OK), 0);
    remove(dumpFile.c_str());
    GTEST_LOG_(INFO) << "ImageUtilsTest: DumpPixelMapTest002 end";
}

/**
 * @tc.name: DumpPixelMapTest003
 * @tc.desc: test DumpPixelMap when allocatorType is not DMA_ALLOC.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, DumpPixelMapTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: DumpPixelMapTest003 start";
    InitializationOptions opts;
    opts.size.width = NUM_4;
    opts.size.height = NUM_4;
    opts.pixelFormat = PixelFormat::NV12;
    opts.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    std::string dumpFile = SANDBOX_PATH + "_test_yuv_dump_0_NV12.yuv";
    ImageUtils::DumpPixelMap(pixelMap.get(), (SANDBOX_PATH + "_test_yuv_dump").c_str(), 0);
    ASSERT_NE(access(dumpFile.c_str(), F_OK), 0);
    remove(dumpFile.c_str());
    GTEST_LOG_(INFO) << "ImageUtilsTest: DumpPixelMapTest003 end";
}

/**
 * @tc.name: DumpPixelMapTest004
 * @tc.desc: test DumpPixelMap when pixelMap is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, DumpPixelMapTest004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: DumpPixelMapTest004 start";
    std::string dumpFile = "/data/_test_yuv_dump_0_NV12.yuv";
    InitializationOptions opts;
    opts.size.width = NUM_4;
    opts.size.height = NUM_4;
    opts.pixelFormat = PixelFormat::NV12;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    ImageUtils::DumpPixelMap(pixelMap.get(), "/data/", 0);
    ASSERT_NE(access(dumpFile.c_str(), F_OK), 0);
    GTEST_LOG_(INFO) << "ImageUtilsTest: DumpPixelMapTest004 end";
}

/**
 * @tc.name: SbFormat2PixelFormatTest001
 * @tc.desc: test DumpPixelMap when sbFormat is not equal.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SbFormat2PixelFormatTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: SbFormat2PixelFormatTest001 start";
    auto res = ImageUtils::SbFormat2PixelFormat(0);
    ASSERT_EQ(res, PixelFormat::UNKNOWN);
    GTEST_LOG_(INFO) << "ImageUtilsTest: SbFormat2PixelFormatTest001 end";
}

/**
 * @tc.name: SbFormat2PixelFormatTest002
 * @tc.desc: test SbFormat2PixelFormat when format is GRAPHIC_PIXEL_FMT_RGBA_8888 and exists in PIXEL_FORMAT_MAP.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SbFormat2PixelFormatTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: SbFormat2PixelFormatTest002 start";
    int32_t sbFormat = GRAPHIC_PIXEL_FMT_RGBA_8888;
    auto res = ImageUtils::SbFormat2PixelFormat(sbFormat);
    ASSERT_EQ(res, PixelFormat::RGBA_8888);
    GTEST_LOG_(INFO) << "ImageUtilsTest: SbFormat2PixelFormatTest002 end";
}

/**
 * @tc.name: SurfaceBuffer2PixelMapTest001
 * @tc.desc: test DumpPixelMap when surfaceBuffer is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SurfaceBuffer2PixelMapTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: SurfaceBuffer2PixelMapTest001 start";
    sptr<OHOS::SurfaceBuffer> surfaceBuffer = nullptr;
    InitializationOptions opts;
    opts.size.width = NUM_4;
    opts.size.height = NUM_4;
    opts.pixelFormat = PixelFormat::RGBA_8888;
    std::unique_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    bool res = ImageUtils::SurfaceBuffer2PixelMap(surfaceBuffer, pixelMap);
    ASSERT_FALSE(res);
    GTEST_LOG_(INFO) << "ImageUtilsTest: SurfaceBuffer2PixelMapTest001 end";
}

/**
 * @tc.name: InvalidateContextSurfaceBufferTest001
 * @tc.desc: test ImageUtils::InvalidateContextSurfaceBufferTest001
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, InvalidateContextSurfaceBufferTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: InvalidateContextSurfaceBufferTest001 start";
    DecodeContext context;
    ImageUtils::InvalidateContextSurfaceBuffer(context);
    EXPECT_EQ(context.pixelsBuffer.context, nullptr);
    GTEST_LOG_(INFO) << "ImageUtilsTest: InvalidateContextSurfaceBufferTest001 end";
}


/**
 * @tc.name: InvalidateContextSurfaceBufferTest002
 * @tc.desc: test InvalidateContextSurfaceBuffer when surfaceBuffer is not nullptr and
 *           usage is BUFFER_USAGE_MEM_MMZ_CACHE.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, InvalidateContextSurfaceBufferTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: InvalidateContextSurfaceBufferTest002 start";
    sptr<SurfaceBuffer> sb = SurfaceBuffer::Create();
    BufferRequestConfig cfg = {
        .width = NUM_4,
        .height = NUM_4,
        .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_MEM_MMZ_CACHE,
        .timeout = 0,
        .colorGamut = GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB,
        .transform = GraphicTransformType::GRAPHIC_ROTATE_NONE,
    };
    ASSERT_EQ(sb->Alloc(cfg), GSERROR_OK);
    DecodeContext context;
    context.allocatorType = AllocatorType::DMA_ALLOC;
    context.pixelsBuffer.context = sb.GetRefPtr();
    ImageUtils::InvalidateContextSurfaceBuffer(context);
    ASSERT_NE(context.pixelsBuffer.context, nullptr);
    GTEST_LOG_(INFO) << "ImageUtilsTest: InvalidateContextSurfaceBufferTest002 end";
}

/**
 * @tc.name: InvalidateContextSurfaceBufferTest003
 * @tc.desc: test InvalidateContextSurfaceBuffer when surfaceBuffer is not nullptr and usage is BUFFER_USAGE_CPU_READ.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, InvalidateContextSurfaceBufferTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: InvalidateContextSurfaceBufferTest003 start";
    sptr<SurfaceBuffer> sb = SurfaceBuffer::Create();
    BufferRequestConfig cfg = {
        .width = NUM_4,
        .height = NUM_4,
        .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ,
        .timeout = 0,
        .colorGamut = GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB,
        .transform = GraphicTransformType::GRAPHIC_ROTATE_NONE,
    };
    ASSERT_EQ(sb->Alloc(cfg), GSERROR_OK);
    DecodeContext context;
    context.allocatorType = AllocatorType::DMA_ALLOC;
    context.pixelsBuffer.context = sb.GetRefPtr();
    ImageUtils::InvalidateContextSurfaceBuffer(context);
    ASSERT_NE(context.pixelsBuffer.context, nullptr);
    GTEST_LOG_(INFO) << "ImageUtilsTest: InvalidateContextSurfaceBufferTest003 end";
}

/**
 * @tc.name: CheckPixelsInputTest001
 * @tc.desc: test CheckPixelsInput when pixel format is RGB_888.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, CheckPixelsInputTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: CheckPixelsInputTest001 start";
    InitializationOptions initOpts;
    initOpts.size.width = NUM_4;
    initOpts.size.height = NUM_4;
    initOpts.pixelFormat = PixelFormat::RGB_888;
    initOpts.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    std::shared_ptr<PixelMap> pixelMap = PixelMap::Create(initOpts);
    ASSERT_NE(pixelMap, nullptr);
    RWPixelsOptions opts;
    opts.bufferSize = NUM_4;
    auto pixelBufHolder = std::make_unique<uint8_t[]>(NUM_4);
    opts.pixels = pixelBufHolder.get();
    opts.region.left = 0;
    opts.region.top = 0;
    opts.stride = NUM_4;
    opts.region.width = NUM_4;
    opts.region.height = NUM_2;
    PixelMap* pm = pixelMap.get();
    bool ret = ImageUtils::CheckPixelsInput(pm, opts);
    ASSERT_FALSE(ret);
    GTEST_LOG_(INFO) << "ImageUtilsTest: CheckPixelsInputTest001 end";
}

/**
 * @tc.name: GetYUVByteCountTest001
 * @tc.desc: test GetYUVByteCount when pixelFormat is not YUV format.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetYUVByteCountTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetYUVByteCountTest001 start";
    ImageInfo info;
    info.pixelFormat = PixelFormat::ARGB_8888;
    int32_t res = ImageUtils::GetYUVByteCount(info);
    EXPECT_EQ(res, INVALID_RESULT);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetYUVByteCountTest001 end";
}

/**
 * @tc.name: GetYUVByteCountTest002
 * @tc.desc: test GetYUVByteCount when width or height is zero.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetYUVByteCountTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetYUVByteCountTest002 start";
    ImageInfo info;
    info.pixelFormat = PixelFormat::NV12;
    info.size.width = NUM_0;
    info.size.height = VALID_DIMENSION;
    int32_t res = ImageUtils::GetYUVByteCount(info);
    EXPECT_EQ(res, INVALID_RESULT);

    info.size.width = VALID_DIMENSION;
    info.size.height = NUM_0;
    res = ImageUtils::GetYUVByteCount(info);
    EXPECT_EQ(res, INVALID_RESULT);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetYUVByteCountTest002 end";
}

/**
 * @tc.name: GetYUVByteCountTest003
 * @tc.desc: test GetYUVByteCount when PixelFormatToAVPixelFormat returns AV_PIX_FMT_NONE.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetYUVByteCountTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetYUVByteCountTest003 start";
    ImageInfo info;
    info.pixelFormat = PixelFormat::UNKNOWN;
    info.size.width = VALID_DIMENSION;
    info.size.height = VALID_DIMENSION;
    int32_t res = ImageUtils::GetYUVByteCount(info);
    EXPECT_EQ(res, INVALID_RESULT);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetYUVByteCountTest003 end";
}

/**
 * @tc.name: IsInRangeTest001
 * @tc.desc: test IsInRange returns true when in range
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, IsInRangeTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: IsInRangeTest001 start";
    bool ret = ImageUtils::IsInRange(5, 1, 10);
    ASSERT_TRUE(ret);
    GTEST_LOG_(INFO) << "ImageUtilsTest: IsInRangeTest001 end";
}

/**
 * @tc.name: IsInRangeTest002
 * @tc.desc: test IsInRange returns false when out of range
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, IsInRangeTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: IsInRangeTest002 start";
    bool ret = ImageUtils::IsInRange(0, 1, 10);
    ASSERT_FALSE(ret);
    GTEST_LOG_(INFO) << "ImageUtilsTest: IsInRangeTest002 end";
}

/**
 * @tc.name: GetByteCountTest001
 * @tc.desc: test GetByteCount when pixelFormat is ASTC_4x4.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetByteCountTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetByteCountTest001 start";
    ImageInfo info;
    info.pixelFormat = PixelFormat::ASTC_4x4;
    info.size.width = ASTC_4X4_BLOCK_SIZE;
    info.size.height = ASTC_4X4_BLOCK_SIZE;
    int32_t res = ImageUtils::GetByteCount(info);
    EXPECT_EQ(res, ASTC_4X4_BYTE_COUNT);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetByteCountTest001 end";
}

/**
 * @tc.name: GetByteCountTest002
 * @tc.desc: test GetByteCount when rowDataSize is zero.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetByteCountTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetByteCountTest002 start";
    ImageInfo info;
    info.pixelFormat = PixelFormat::ARGB_8888;
    info.size.width = NUM_0;
    int32_t res = ImageUtils::GetByteCount(info);
    EXPECT_EQ(res, NUM_0);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetByteCountTest002 end";
}

/**
 * @tc.name: GetByteCountTest003
 * @tc.desc: test GetByteCount when byteCount is more than INT32_MAX.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, GetByteCountTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetByteCountTest003 start";
    ImageInfo info;
    info.pixelFormat = PixelFormat::RGBA_F16;
    info.size.width = TEST_HEIGHT_LARGE;
    info.size.height = TEST_WIDTH_LARGE;
    int32_t res = ImageUtils::GetByteCount(info);
    EXPECT_EQ(res, NUM_0);
    GTEST_LOG_(INFO) << "ImageUtilsTest: GetByteCountTest003 end";
}

/**
 * @tc.name:SetReuseContextBufferTest001
 * @tc.desc: test SetReuseContextBuffer when allocatorType is SHARE_MEM_ALLOC.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, SetReuseContextBufferTest001, TestSize.Level3)
{
    DecodeContext context;
    ImageUtils::SetReuseContextBuffer(context, AllocatorType::SHARE_MEM_ALLOC, nullptr, 0, nullptr);
    EXPECT_EQ(context.allocatorType, AllocatorType::SHARE_MEM_ALLOC);
}
/**
 * @tc.name: ScopeRestorerTest001
 * @tc.desc: test ScopeRestorer to set new value immediately when constructed
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, ScopeRestorerTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: ScopeRestorerTest001 start";
    int32_t value = 0;
    {
        ScopeRestorer<int32_t> restorer(value, 1);
        EXPECT_EQ(value, 1);
    }
    EXPECT_EQ(value, 0);
    GTEST_LOG_(INFO) << "ImageUtilsTest: ScopeRestorerTest001 end";
}

/**
 * @tc.name: ScopeRestorerTest002
 * @tc.desc: test ScopeRestorer defer to set new value after constructed
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, ScopeRestorerTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: ScopeRestorerTest002 start";
    int32_t value = 0;
    {
        ScopeRestorer<int32_t> restorer(value);
        EXPECT_EQ(value, 0);
        restorer.SetValue(1);
        EXPECT_EQ(value, 1);
    }
    EXPECT_EQ(value, 0);
    GTEST_LOG_(INFO) << "ImageUtilsTest: ScopeRestorerTest002 end";
}

/**
 * @tc.name: ScopeRestorerTest003
 * @tc.desc: test ScopeRestorer keep new value
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, ScopeRestorerTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: ScopeRestorerTest003 start";
    int32_t value = 0;
    {
        ScopeRestorer<int32_t> restorer(value, 1);
        restorer.Keep();
    }
    EXPECT_EQ(value, 1);
    GTEST_LOG_(INFO) << "ImageUtilsTest: ScopeRestorerTest003 end";
}

/**
 * @tc.name: ScopeRestorerTest004
 * @tc.desc: test ScopeRestorer restore old value
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, ScopeRestorerTest004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: ScopeRestorerTest004 start";
    int32_t value = 0;
    ScopeRestorer<int32_t> restorer(value, 1);
    restorer.Restore();
    EXPECT_EQ(value, 0);
    GTEST_LOG_(INFO) << "ImageUtilsTest: ScopeRestorerTest004 end";
}

/**
 * @tc.name: ConvertTo10BitPixelFormatTest001
 * @tc.desc: test ConvertTo10BitPixelFormat
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, ConvertTo10BitPixelFormatTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: ConvertTo10BitPixelFormatTest001 start";
    PixelFormat result = ImageUtils::ConvertTo10BitPixelFormat(PixelFormat::RGBA_8888);
    EXPECT_EQ(result, PixelFormat::RGBA_1010102);

    result = ImageUtils::ConvertTo10BitPixelFormat(PixelFormat::RGBA_8888);
    EXPECT_EQ(result, PixelFormat::RGBA_1010102);

    result = ImageUtils::ConvertTo10BitPixelFormat(PixelFormat::NV21);
    EXPECT_EQ(result, PixelFormat::YCRCB_P010);

    result = ImageUtils::ConvertTo10BitPixelFormat(PixelFormat::NV12);
    EXPECT_EQ(result, PixelFormat::YCBCR_P010);

    result = ImageUtils::ConvertTo10BitPixelFormat(PixelFormat::RGBA_1010102);
    EXPECT_EQ(result, PixelFormat::RGBA_1010102);

    result = ImageUtils::ConvertTo10BitPixelFormat(PixelFormat::YCRCB_P010);
    EXPECT_EQ(result, PixelFormat::YCRCB_P010);

    result = ImageUtils::ConvertTo10BitPixelFormat(PixelFormat::YCBCR_P010);
    EXPECT_EQ(result, PixelFormat::YCBCR_P010);

    result = ImageUtils::ConvertTo10BitPixelFormat(PixelFormat::RGB_565);
    EXPECT_EQ(result, PixelFormat::UNKNOWN);

    GTEST_LOG_(INFO) << "ImageUtilsTest: ConvertTo10BitPixelFormatTest001 end";
}

/**
 * @tc.name: ConvertRGBAF16ToRGBA1010102Test001
 * @tc.desc: Test ConvertRGBAF16ToRGBA1010102 with invalid inputs.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, ConvertRGBAF16ToRGBA1010102Test001, TestSize.Level1)
{
    std::unique_ptr<PixelMap> dstPixelMap = std::make_unique<PixelMap>();
    bool ret = ImageUtils::ConvertRGBAF16ToRGBA1010102(nullptr, dstPixelMap);
    EXPECT_FALSE(ret);

    InitializationOptions options;
    options.size.width = 100;
    options.size.height = 100;
    options.pixelFormat = PixelFormat::RGBA_8888;
    options.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    std::unique_ptr<PixelMap> srcPixelMap = PixelMap::Create(options);
    ASSERT_NE(srcPixelMap, nullptr);
    std::shared_ptr<PixelMap> srcShared = std::move(srcPixelMap);
    dstPixelMap = std::make_unique<PixelMap>();
    ret = ImageUtils::ConvertRGBAF16ToRGBA1010102(srcShared, dstPixelMap);
    EXPECT_FALSE(ret);
}

/**
 * @tc.name: PixelFormat2GraphicFormatTest001
 * @tc.desc: Test PixelFormat2GraphicFormat mapping and fallback.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, PixelFormat2GraphicFormatTest001, TestSize.Level1)
{
    EXPECT_EQ(ImageUtils::PixelFormat2GraphicFormat(PixelFormat::UNKNOWN),
        static_cast<int32_t>(GRAPHIC_PIXEL_FMT_RGBA_8888));
    EXPECT_EQ(ImageUtils::PixelFormat2GraphicFormat(PixelFormat::ARGB_8888),
        static_cast<int32_t>(GRAPHIC_PIXEL_FMT_RGBA_8888));
    EXPECT_EQ(ImageUtils::PixelFormat2GraphicFormat(PixelFormat::RGBA_8888),
        static_cast<int32_t>(GRAPHIC_PIXEL_FMT_RGBA_8888));
    EXPECT_EQ(ImageUtils::PixelFormat2GraphicFormat(PixelFormat::NV12),
        static_cast<int32_t>(GRAPHIC_PIXEL_FMT_YCBCR_420_SP));
    EXPECT_EQ(ImageUtils::PixelFormat2GraphicFormat(PixelFormat::NV21),
        static_cast<int32_t>(GRAPHIC_PIXEL_FMT_YCRCB_420_SP));
    EXPECT_EQ(ImageUtils::PixelFormat2GraphicFormat(PixelFormat::RGBA_1010102),
        static_cast<int32_t>(GRAPHIC_PIXEL_FMT_RGBA_1010102));
    EXPECT_EQ(ImageUtils::PixelFormat2GraphicFormat(PixelFormat::BGRA_8888),
        static_cast<int32_t>(GRAPHIC_PIXEL_FMT_BGRA_8888));
    EXPECT_EQ(ImageUtils::PixelFormat2GraphicFormat(PixelFormat::RGBA_F16),
        static_cast<int32_t>(GRAPHIC_PIXEL_FMT_RGBA16_FLOAT));
}

/**
 * @tc.name: AuxiliaryPictureCarrierTypesAreExcludedFromCodecSet
 * @tc.desc: Verify OXY/MEL are valid Picture types without becoming codec-supported types.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, AuxiliaryPictureCarrierTypesAreExcludedFromCodecSet, TestSize.Level1)
{
    EXPECT_EQ(static_cast<int32_t>(AuxiliaryPictureType::OXY_MAP), 11);
    EXPECT_EQ(static_cast<int32_t>(AuxiliaryPictureType::MEL_MAP), 12);
    EXPECT_FALSE(ImageUtils::IsAuxiliaryPictureTypeSupported(AuxiliaryPictureType::OXY_MAP));
    EXPECT_FALSE(ImageUtils::IsAuxiliaryPictureTypeSupported(AuxiliaryPictureType::MEL_MAP));
    EXPECT_TRUE(ImageUtils::IsAuxiliaryPictureTypeSupportedForPicture(AuxiliaryPictureType::OXY_MAP));
    EXPECT_TRUE(ImageUtils::IsAuxiliaryPictureTypeSupportedForPicture(AuxiliaryPictureType::MEL_MAP));

    const auto &codecTypes = ImageUtils::GetAllAuxiliaryPictureType();
    EXPECT_EQ(codecTypes.size(), 10);
    EXPECT_EQ(codecTypes.count(AuxiliaryPictureType::OXY_MAP), 0);
    EXPECT_EQ(codecTypes.count(AuxiliaryPictureType::MEL_MAP), 0);
    EXPECT_FALSE(ImageUtils::IsAuxiliaryPictureEncoded(AuxiliaryPictureType::OXY_MAP));
    EXPECT_FALSE(ImageUtils::IsAuxiliaryPictureEncoded(AuxiliaryPictureType::MEL_MAP));
}

#if !defined(CROSS_PLATFORM)
// Reports a payload size that is larger than what a buffer allocated from the same geometry can hold.
class MockOversizeSurfaceBuffer : public SurfaceBuffer {
public:
    explicit MockOversizeSurfaceBuffer(uint32_t bufferSize) : bufferSize_(bufferSize) {}
    ~MockOversizeSurfaceBuffer() override = default;

    int32_t GetWidth() const override { return 64; }
    int32_t GetHeight() const override { return 64; }
    int32_t GetStride() const override { return 64; }
    int32_t GetFormat() const override { return GRAPHIC_PIXEL_FMT_YCBCR_420_SP; }
    uint64_t GetUsage() const override
    {
        return BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA | BUFFER_USAGE_MEM_MMZ_CACHE;
    }
    uint32_t GetSize() const override { return bufferSize_; }
    void *GetVirAddr() override { return data_; }
    BufferHandle *GetBufferHandle() const override { return nullptr; }
    uint64_t GetPhyAddr() const override { return 0; }
    int32_t GetFileDescriptor() const override { return -1; }
    GraphicColorGamut GetSurfaceBufferColorGamut() const override { return GRAPHIC_COLOR_GAMUT_SRGB; }
    GraphicTransformType GetSurfaceBufferTransform() const override { return GRAPHIC_ROTATE_NONE; }
    void SetSurfaceBufferColorGamut(const GraphicColorGamut &colorGamut) override {}
    void SetSurfaceBufferTransform(const GraphicTransformType &transform) override {}
    int32_t GetSurfaceBufferWidth() const override { return 64; }
    int32_t GetSurfaceBufferHeight() const override { return 64; }
    void SetSurfaceBufferWidth(int32_t width) override {}
    void SetSurfaceBufferHeight(int32_t height) override {}
    uint32_t GetSeqNum() const override { return 0; }
    void SetExtraData(sptr<BufferExtraData> bedata) override {}
    sptr<BufferExtraData> GetExtraData() const override { return nullptr; }
    GSError WriteToMessageParcel(MessageParcel &parcel) override { return GSERROR_NOT_SUPPORT; }
    GSError ReadFromMessageParcel(MessageParcel &parcel, std::function<int(MessageParcel &parcel,
        std::function<int(Parcel &)>readFdDefaultFunc)> readSafeFdFunc = nullptr) override
    {
        return GSERROR_NOT_SUPPORT;
    }
    void SetBufferHandle(BufferHandle *handle) override {}
    GSError Alloc(const BufferRequestConfig &config, const sptr<SurfaceBuffer> &previousBuffer = nullptr) override
    {
        return GSERROR_NOT_SUPPORT;
    }
    GSError Map() override { return GSERROR_OK; }
    GSError Unmap() override { return GSERROR_OK; }
    GSError FlushCache() override { return GSERROR_OK; }
    GSError InvalidateCache() override { return GSERROR_OK; }
    GSError SetMetadata(uint32_t key, const std::vector<uint8_t> &value, bool enableCache = true) override
    {
        return GSERROR_OK;
    }
    GSError GetMetadata(uint32_t key, std::vector<uint8_t> &value) override { return GSERROR_OK; }
    GSError ListMetadataKeys(std::vector<uint32_t> &keys) override { return GSERROR_NOT_SUPPORT; }
    GSError EraseMetadataKey(uint32_t key) override { return GSERROR_NOT_SUPPORT; }
    GSError GetPlanesInfo(void **planesInfo) override { return GSERROR_NOT_SUPPORT; }
    OH_NativeBuffer *SurfaceBufferToNativeBuffer() override { return nullptr; }
    void SetAndMergeSyncFence(const sptr<OHOS::SyncFence> &syncFence) override {}
    sptr<OHOS::SyncFence> GetSyncFence() const override { return nullptr; }

private:
    uint32_t bufferSize_;
    uint8_t data_[64] = {};
};
#endif

/**
 * @tc.name: DeepCopySurfaceBufferTest001
 * @tc.desc: test DeepCopySurfaceBuffer when the source buffer is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, DeepCopySurfaceBufferTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: DeepCopySurfaceBufferTest001 start";
    sptr<SurfaceBuffer> srcBuffer = nullptr;
    sptr<SurfaceBuffer> dstBuffer = ImageUtils::DeepCopySurfaceBuffer(srcBuffer);
    EXPECT_EQ(dstBuffer, nullptr);
    GTEST_LOG_(INFO) << "ImageUtilsTest: DeepCopySurfaceBufferTest001 end";
}

/**
 * @tc.name: DeepCopySurfaceBufferTest002
 * @tc.desc: test DeepCopySurfaceBuffer copies the content into an independent buffer with the same geometry.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, DeepCopySurfaceBufferTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: DeepCopySurfaceBufferTest002 start";
    sptr<SurfaceBuffer> srcBuffer = SurfaceBuffer::Create();
    ASSERT_NE(srcBuffer, nullptr);
    BufferRequestConfig cfg = {
        .width = NUM_4,
        .height = NUM_4,
        .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE,
        .timeout = 0,
        .colorGamut = GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB,
        .transform = GraphicTransformType::GRAPHIC_ROTATE_NONE,
    };
    ASSERT_EQ(srcBuffer->Alloc(cfg), GSERROR_OK);
    uint32_t bufferSize = srcBuffer->GetSize();
    ASSERT_NE(bufferSize, 0u);
    uint8_t *srcAddr = static_cast<uint8_t*>(srcBuffer->GetVirAddr());
    ASSERT_NE(srcAddr, nullptr);
    for (uint32_t i = 0; i < bufferSize; i++) {
        srcAddr[i] = static_cast<uint8_t>(i & 0xFF);
    }

    sptr<SurfaceBuffer> dstBuffer = ImageUtils::DeepCopySurfaceBuffer(srcBuffer);
    ASSERT_NE(dstBuffer, nullptr);
    EXPECT_NE(dstBuffer.GetRefPtr(), srcBuffer.GetRefPtr());
    EXPECT_EQ(dstBuffer->GetWidth(), srcBuffer->GetWidth());
    EXPECT_EQ(dstBuffer->GetHeight(), srcBuffer->GetHeight());
    EXPECT_EQ(dstBuffer->GetFormat(), srcBuffer->GetFormat());
    int32_t srcStride = srcBuffer->GetStride();
    int32_t dstStride = dstBuffer->GetStride();
    int32_t height = srcBuffer->GetHeight();
    ASSERT_GE(dstStride, srcStride);
    ASSERT_LE(static_cast<uint64_t>(dstStride) * static_cast<uint64_t>(height), dstBuffer->GetSize());
    uint8_t *dstAddr = static_cast<uint8_t*>(dstBuffer->GetVirAddr());
    ASSERT_NE(dstAddr, nullptr);
    bool contentSame = true;
    for (int32_t row = 0; row < height && contentSame; row++) {
        contentSame = memcmp(dstAddr + static_cast<uint64_t>(row) * dstStride,
            srcAddr + static_cast<uint64_t>(row) * srcStride, static_cast<size_t>(srcStride)) == 0;
    }
    EXPECT_TRUE(contentSame);
    GTEST_LOG_(INFO) << "ImageUtilsTest: DeepCopySurfaceBufferTest002 end";
}

/**
 * @tc.name: DeepCopySurfaceBufferTest003
 * @tc.desc: test DeepCopySurfaceBuffer copies the UV planes of a YUV buffer, not only the Y plane.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, DeepCopySurfaceBufferTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: DeepCopySurfaceBufferTest003 start";
    constexpr int32_t yuvSize = 64;
    sptr<SurfaceBuffer> srcBuffer = SurfaceBuffer::Create();
    ASSERT_NE(srcBuffer, nullptr);
    BufferRequestConfig cfg = {
        .width = yuvSize,
        .height = yuvSize,
        .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_YCBCR_420_SP,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA |
            BUFFER_USAGE_MEM_MMZ_CACHE,
        .timeout = 0,
        .colorGamut = GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB,
        .transform = GraphicTransformType::GRAPHIC_ROTATE_NONE,
    };
    ASSERT_EQ(srcBuffer->Alloc(cfg), GSERROR_OK);
    uint32_t bufferSize = srcBuffer->GetSize();
    ASSERT_NE(bufferSize, 0u);
    uint8_t *srcAddr = static_cast<uint8_t*>(srcBuffer->GetVirAddr());
    ASSERT_NE(srcAddr, nullptr);
    for (uint32_t i = 0; i < bufferSize; i++) {
        srcAddr[i] = static_cast<uint8_t>((i % 251) + 1);
    }

    sptr<SurfaceBuffer> dstBuffer = ImageUtils::DeepCopySurfaceBuffer(srcBuffer);
    ASSERT_NE(dstBuffer, nullptr);
    EXPECT_EQ(dstBuffer->GetStride(), srcBuffer->GetStride());
    uint8_t *dstAddr = static_cast<uint8_t*>(dstBuffer->GetVirAddr());
    ASSERT_NE(dstAddr, nullptr);
    uint32_t dstSize = dstBuffer->GetSize();
    uint32_t compareSize = bufferSize < dstSize ? bufferSize : dstSize;
    EXPECT_EQ(memcmp(dstAddr, srcAddr, compareSize), 0);
    uint32_t yPlaneSize = static_cast<uint32_t>(srcBuffer->GetStride()) *
        static_cast<uint32_t>(srcBuffer->GetHeight());
    ASSERT_LT(yPlaneSize, compareSize);
    EXPECT_EQ(memcmp(dstAddr + yPlaneSize, srcAddr + yPlaneSize, compareSize - yPlaneSize), 0);
    GTEST_LOG_(INFO) << "ImageUtilsTest: DeepCopySurfaceBufferTest003 end";
}

/**
 * @tc.name: DeepCopySurfaceBufferTest004
 * @tc.desc: test DeepCopySurfaceBuffer returns nullptr when the destination cannot hold the source payload.
 * @tc.type: FUNC
 */
HWTEST_F(ImageUtilsTest, DeepCopySurfaceBufferTest004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "ImageUtilsTest: DeepCopySurfaceBufferTest004 start";
    sptr<SurfaceBuffer> srcBuffer = new MockOversizeSurfaceBuffer(1 << 20);
    ASSERT_NE(srcBuffer, nullptr);
    sptr<SurfaceBuffer> dstBuffer = ImageUtils::DeepCopySurfaceBuffer(srcBuffer);
    EXPECT_EQ(dstBuffer, nullptr);
    GTEST_LOG_(INFO) << "ImageUtilsTest: DeepCopySurfaceBufferTest004 end";
}
} // namespace Multimedia
} // namespace OHOS
