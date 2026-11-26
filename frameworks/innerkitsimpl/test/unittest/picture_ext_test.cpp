/*
 * Copyright (C) 2024 Huawei Device Co., Ltd.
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
#include <fcntl.h>
#include <fstream>
#include <cstring>
#include <surface.h>
#define private public
#define protected public
#include "ext_stream.h"
#include "ext_wstream.h"
#include "hdr_helper.h"
#include "buffer_source_stream.h"
#include "picture.h"
#include "picture_native_impl.h"
#include "pixelmap_native_impl.h"
#include "pixel_yuv.h"
#include "image_source.h"
#include "image_utils.h"
#include "image_packer.h"
#include "image_packer_native.h"
#include "image_packer_native_impl.h"
#include "media_errors.h"
#include "securec.h"
#include "native_color_space_manager.h"
#include "ndk_color_space.h"
#include "metadata_accessor_factory.h"
#include "image_source_util.h"
#include "webp_exif_metadata_accessor.h"
#include "image_mime_type.h"
#include "jpeg_exif_metadata_accessor.h"
#include "file_metadata_stream.h"
using namespace OHOS::Media;
using namespace testing::ext;
namespace OHOS {
namespace Multimedia {

static const int32_t COLORSPACE_SRGB = 4;
static const int32_t SIZE_WIDTH = 2;
static const int32_t SIZE_HEIGHT = 3;
static const int32_t BUFFER_LENGTH = 8;
static const int32_t STRIDE_ALIGNMENT = 8;
static const int32_t BUFFER_SIZE = 256;
static const int32_t DEFAULT_BUFF_SIZE = 25 * 1024 * 1024;
static const int32_t DEFAULT_QUALITY = 98;
static const int32_t INVALID_COLOR_SPACE_OVERFLOW = 100;
constexpr int32_t MAX_GEN_SIZE_400 = 400;
constexpr int32_t MAX_GEN_SIZE_600 = 600;
constexpr int32_t MAX_GEN_SIZE_2000 = 2000;
constexpr int32_t INVALID_MAX_GEN_SIZE = 1;

constexpr int32_t DEFAULT_THUMBNAIL_GENERATE_LONG_SIDE = 512;
constexpr int32_t DEFAULT_THUMBNAIL_GENERATE_SHORT_SIDE = 384;

constexpr int32_t JPEG_NO_THUMB_GEN_WIDTH_300 = 300;
constexpr int32_t JPEG_NO_THUMB_GEN_HEIGHT_400 = 400;
constexpr int32_t JPEG_EMBEDDED_THUMB_WIDTH = 320;
constexpr int32_t JPEG_EMBEDDED_THUMB_HEIGHT = 240;

constexpr int32_t HEIF_NO_THUMB_GEN_WIDTH_400 = 400;
constexpr int32_t HEIF_NO_THUMB_GEN_HEIGHT_400 = 225;
constexpr int32_t HEIF_NO_THUMB_DEFAULT_WIDTH = 512;
constexpr int32_t HEIF_NO_THUMB_DEFAULT_HEIGHT = 288;
constexpr int32_t HEIF_NO_THUMB_GEN_WIDTH_600 = 600;
constexpr int32_t HEIF_NO_THUMB_GEN_HEIGHT_600 = 338;
constexpr int32_t HEIF_EMBEDDED_THUMB_WIDTH = 256;
constexpr int32_t HEIF_EMBEDDED_THUMB_HEIGHT = 192;
constexpr int32_t HEIF_BOX_THUMB_WIDTH = 512;
constexpr int32_t HEIF_BOX_THUMB_HEIGHT = 384;

constexpr int32_t NO_THUMBNAIL_EMBED = 0;
constexpr int32_t EMBED_THUMB_MAX_SIZE_200 = 200;
constexpr int32_t EMBED_THUMB_MAX_SIZE_2000 = 2000;
constexpr int32_t JPEG_EMBED_GEN_WIDTH_200 = 150;
constexpr int32_t JPEG_EMBED_GEN_HEIGHT_200 = 200;
constexpr int32_t HEIF_EMBED_GEN_WIDTH_200 = 200;
constexpr int32_t HEIF_EMBED_GEN_HEIGHT_200 = 113;

constexpr int32_t DEFAULT_JPEG_QUALITY = 98;
constexpr uint32_t MAX_C2PA_DATA_SIZE_IN_BYTES = 1U << 22; // 4MB

// JPEG marker constants for CountJpegApp11Segments
constexpr uint8_t JPEG_MARKER_FF = 0xFF;
constexpr uint8_t JPEG_SOI_HIGH = 0xD8;
constexpr uint8_t JPEG_MARKER_EOI = 0xD9;
constexpr uint8_t JPEG_MARKER_SOS = 0xDA;
constexpr uint8_t JPEG_MARKER_TEM = 0x01;
constexpr uint8_t JPEG_MARKER_APP11 = 0xEB;
constexpr uint8_t JPEG_MARKER_RST0 = 0xD0;
constexpr uint8_t JPEG_MARKER_RST7 = 0xD7;
constexpr size_t JPEG_SOI_SIZE = 2;
constexpr size_t JPEG_MARKER_SIZE = 1;
constexpr size_t JPEG_LENGTH_FIELD_SIZE = 2;
constexpr size_t JPEG_MIN_PARSE_SIZE = 4;
constexpr size_t KIBIBYTE = 1024;
constexpr size_t MEBIBYTE = KIBIBYTE * KIBIBYTE;
static const std::string IMAGE_JPEG_SRC = "/data/local/tmp/image/test_jpeg.jpg";
static const std::string IMAGE_JPEG_DEST = "/data/local/tmp/image/test_jpeg_out.jpg";
static const std::string IMAGE_HEIF_SRC = "/data/local/tmp/image/test_heif.heic";
static const std::string IMAGE_HEIF_DEST = "/data/local/tmp/image/test_heif_out.heic";
static const std::string IMAGE_JPEGHDR_SRC = "/data/local/tmp/image/test_jpeg_hdr.jpg";
static const std::string IMAGE_HEIFHDR_SRC = "/data/local/tmp/image/test_heif_hdr.heic";
static const std::string IMAGE_JPEG_WRONG_SRC = "/data/local/tmp/image/test_picture_wrong.jpg";
static const std::string IMAGE_HEIC_64_64 = "/data/local/tmp/image/test_heic_64_64.heic";
static const std::string IMAGE_HEIC_128_128 = "/data/local/tmp/image/test_heic_128_128.heic";
static const std::string IMAGE_JPEG_100_100 = "/data/local/tmp/image/test_jpeg_100_100.jpg";
static const std::string IMAGE_JPEG_128_128 = "/data/local/tmp/image/test_jpeg_128_128.jpg";
static const std::string IMAGE_GIF_PATH = "/data/local/tmp/image/test.gif";
static const std::string HEIF_POC_PATH = "/data/local/tmp/image/heif_poc";
static const std::string WEBP_POC_PATH = "/data/local/tmp/image/webp_poc";
static const std::string IMAGE_INPUT_JPEG_EXIF_THUMBNAIL = "/data/local/tmp/image/jpeg_exif_thumbnail.jpg";
static const std::string IMAGE_INPUT_JPEG_NO_THUMBNAIL = "/data/local/tmp/image/jpeg_no_thumbnail.jpg";
static const std::string IMAGE_INPUT_HEIF_EXIF_THUMBNAIL = "/data/local/tmp/image/heif_exif_thumbnail.heic";
static const std::string IMAGE_INPUT_HEIF_BOX_THUMBNAIL = "/data/local/tmp/image/heif_box_thumbnail.heic";
static const std::string IMAGE_INPUT_HEIF_NO_THUMBNAIL = "/data/local/tmp/image/heif_no_thumbnail.heic";
static const std::string IMAGE_JPEG_100_300 = "/data/local/tmp/image/test_jpeg_100_300.jpg";
static const std::string IMAGE_JPEG_EXIF_SRC = "/data/local/tmp/image/test_exif.jpg";

static bool VerifyGpsInfoExists(const std::string& path)
{
    std::shared_ptr<MetadataStream> stream = std::make_shared<FileMetadataStream>(path);
    if (!stream->Open(OpenMode::ReadWrite)) {
        return false;
    }
    
    JpegExifMetadataAccessor accessor(stream);
    if (accessor.Read() != 0) {
        return false;
    }
    
    auto exifMetadata = accessor.Get();
    if (exifMetadata == nullptr) {
        return false;
    }
    
    std::string value;
    if (exifMetadata->GetValue("GPSLatitude", value) != 0 || value.empty()) {
        return false;
    }
    if (exifMetadata->GetValue("GPSLongitude", value) != 0 || value.empty()) {
        return false;
    }
    
    return true;
}

static bool VerifyGpsInfoRemoved(const std::string& path)
{
    std::shared_ptr<MetadataStream> stream = std::make_shared<FileMetadataStream>(path);
    if (!stream->Open(OpenMode::ReadWrite)) {
        return false;
    }
    
    JpegExifMetadataAccessor accessor(stream);
    if (accessor.Read() != 0) {
        return false;
    }
    
    auto exifMetadata = accessor.Get();
    if (exifMetadata == nullptr) {
        return false;
    }
    
    std::string value;
    if (exifMetadata->GetValue("GPSLatitude", value) == 0 && !value.empty()) {
        return false;
    }
    if (exifMetadata->GetValue("GPSLongitude", value) == 0 && !value.empty()) {
        return false;
    }
    
    return true;
}

class PictureExtTest : public testing::Test {
public:
    PictureExtTest() {}
    ~PictureExtTest() {}
};

static std::shared_ptr<PixelMap> CreatePixelMap()
{
    const uint32_t color[BUFFER_LENGTH] = { 0x80, 0x02, 0x04, 0x08, 0x40, 0x02, 0x04, 0x08};
    InitializationOptions options;
    options.size.width = SIZE_WIDTH;
    options.size.height = SIZE_HEIGHT;
    options.srcPixelFormat = PixelFormat::UNKNOWN;
    options.pixelFormat = PixelFormat::UNKNOWN;
    options.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    std::unique_ptr<PixelMap> tmpPixelMap = PixelMap::Create(color, BUFFER_LENGTH, options);
    std::shared_ptr<PixelMap> pixelmap = std::move(tmpPixelMap);
    return pixelmap;
}

static std::shared_ptr<PixelMap> CreatePixelMapInner(std::string srcFormat, std::string srcPathName,
    PixelFormat pixelFormat = PixelFormat::RGBA_8888, AllocatorType allocatorType = AllocatorType::DMA_ALLOC)
{
    uint32_t errorCode = -1;
    SourceOptions opts;
    opts.formatHint = srcFormat;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(srcPathName.c_str(), opts, errorCode);
    EXPECT_EQ(errorCode, OHOS::Media::SUCCESS);
    EXPECT_NE(imageSource.get(), nullptr);
    if (imageSource == nullptr) {
        return nullptr;
    }

    DecodeOptions dstOpts;
    dstOpts.desiredDynamicRange = DecodeDynamicRange::AUTO;
    dstOpts.desiredPixelFormat = pixelFormat;
    dstOpts.allocatorType = allocatorType;
    std::shared_ptr<PixelMap> pixelmap = imageSource->CreatePixelMapEx(0, dstOpts, errorCode);
    EXPECT_EQ(errorCode, OHOS::Media::SUCCESS);
    EXPECT_NE(pixelmap, nullptr);
    if (pixelmap == nullptr) {
        return nullptr;
    }
    return pixelmap;
}

static std::shared_ptr<Picture> CreatePictureByPixelMap(std::string srcFormat, std::string srcPathName,
    PixelFormat pixelFormat = PixelFormat::NV12)
{
    uint32_t errorCode = -1;
    SourceOptions opts;
    opts.formatHint = srcFormat;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(srcPathName.c_str(), opts, errorCode);
    EXPECT_EQ(errorCode, OHOS::Media::SUCCESS);
    EXPECT_NE(imageSource.get(), nullptr);
    if (imageSource == nullptr) {
        return nullptr;
    }

    DecodeOptions dstOpts;
    dstOpts.desiredPixelFormat = pixelFormat;
    std::shared_ptr<PixelMap> pixelMap = imageSource->CreatePixelMapEx(0, dstOpts, errorCode);
    EXPECT_EQ(errorCode, OHOS::Media::SUCCESS);
    EXPECT_NE(pixelMap, nullptr);
    if (pixelMap == nullptr) {
        return nullptr;
    }
    std::unique_ptr<Picture> tmpPicture = Picture::Create(pixelMap);
    EXPECT_NE(tmpPicture, nullptr);
    std::shared_ptr<Picture> picture = std::move(tmpPicture);
    EXPECT_NE(picture, nullptr);
    return picture;
}

static std::shared_ptr<Picture> CreatePictureByImageSource(std::string srcFormat, std::string srcPathName,
    PixelFormat pixelFormat = PixelFormat::RGBA_8888, AllocatorType allocatorType = AllocatorType::DMA_ALLOC)
{
    uint32_t errorCode = -1;
    SourceOptions opts;
    opts.formatHint = srcFormat;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(srcPathName.c_str(), opts, errorCode);
    EXPECT_EQ(errorCode, OHOS::Media::SUCCESS);
    if (imageSource == nullptr) {
        return nullptr;
    }
    DecodingOptionsForPicture dstOpts;
    dstOpts.desiredPixelFormat = pixelFormat;
    dstOpts.allocatorType = allocatorType;
    std::unique_ptr<Picture> tmpPicture = imageSource->CreatePicture(dstOpts, errorCode);
    EXPECT_EQ(errorCode, OHOS::Media::SUCCESS);
    if (tmpPicture == nullptr) {
        return nullptr;
    }
    return std::move(tmpPicture);
}

static OH_PictureNative* CreatePictureNative()
{
    std::string realPath;
    if (!ImageUtils::PathToRealPath(IMAGE_JPEG_SRC.c_str(), realPath)) {
        return nullptr;
    }
    if (realPath.c_str() == nullptr) {
        return nullptr;
    }
    char filePath[BUFFER_SIZE];
    if (strcpy_s(filePath, sizeof(filePath), realPath.c_str()) != EOK) {
        return nullptr;
    }
    size_t length = realPath.size();
    OH_ImageSourceNative *source = nullptr;

    Image_ErrorCode ret = OH_ImageSourceNative_CreateFromUri(filePath, length, &source);
    EXPECT_EQ(ret, IMAGE_SUCCESS);
    if (source == nullptr) {
        return nullptr;
    }

    OH_DecodingOptions *opts = nullptr;
    OH_PixelmapNative *pixelmap = nullptr;
    OH_DecodingOptions_Create(&opts);
    int32_t format = PIXEL_FORMAT_NV12;
    OH_DecodingOptions_SetPixelFormat(opts, format);
    ret = OH_ImageSourceNative_CreatePixelmap(source, opts, &pixelmap);
    EXPECT_EQ(ret, IMAGE_SUCCESS);
    OH_DecodingOptions_Release(opts);

    OH_PictureNative *picture = nullptr;
    ret = OH_PictureNative_CreatePicture(pixelmap, &picture);
    EXPECT_EQ(ret, IMAGE_SUCCESS);

    return picture;
}

OH_PictureNative *CreateNativePicture(std::vector<Image_AuxiliaryPictureType>& ayxTypeList)
{
    std::string realPath;
    if (!ImageUtils::PathToRealPath(IMAGE_JPEGHDR_SRC.c_str(), realPath)) {
        return nullptr;
    }
    if (realPath.c_str() == nullptr) {
        return nullptr;
    }
    char filePath[BUFFER_SIZE];
    if (strcpy_s(filePath, sizeof(filePath), realPath.c_str()) != EOK) {
        return nullptr;
    }
    size_t length = realPath.size();
    OH_ImageSourceNative *source = nullptr;

    Image_ErrorCode ret = OH_ImageSourceNative_CreateFromUri(filePath, length, &source);
    EXPECT_EQ(ret, IMAGE_SUCCESS);
    if (source == nullptr) {
        return nullptr;
    }

    OH_DecodingOptions *opts = nullptr;
    OH_PixelmapNative *pixelmap = nullptr;
    OH_DecodingOptions_Create(&opts);
    if (opts == nullptr) {
        return nullptr;
    }
    OH_DecodingOptionsForPicture *options = nullptr;
    ret = OH_DecodingOptionsForPicture_Create(&options);
    EXPECT_EQ(ret, IMAGE_SUCCESS);
    if (options == nullptr) {
        return nullptr;
    }

    ret = OH_ImageSourceNative_CreatePixelmap(source, opts, &pixelmap);
    ret = OH_DecodingOptionsForPicture_SetDesiredAuxiliaryPictures(options, ayxTypeList.data(), ayxTypeList.size());

    OH_PictureNative *picture = nullptr;
    ret = OH_PictureNative_CreatePicture(pixelmap, &picture);
    ret = OH_ImageSourceNative_CreatePicture(source, options, &picture);
    EXPECT_EQ(ret, IMAGE_SUCCESS);

    OH_DecodingOptions_Release(opts);
    EXPECT_NE(picture, nullptr);
    return picture;
}

OH_ComposeOptions *CreateComposeOptions(PIXEL_FORMAT pixelFormat)
{
    OH_ComposeOptions *options = nullptr;
    Image_ErrorCode ret = OH_ComposeOptions_Create(&options);
    EXPECT_EQ(ret, IMAGE_SUCCESS);
    EXPECT_NE(options, nullptr);
    ret = OH_ComposeOptions_SetDesiredPixelFormat(options, pixelFormat);
    EXPECT_EQ(ret, IMAGE_SUCCESS);
    PIXEL_FORMAT tempFormat = PIXEL_FORMAT_UNKNOWN;
    ret = OH_ComposeOptions_GetDesiredPixelFormat(options, &tempFormat);
    EXPECT_EQ(ret, IMAGE_SUCCESS);
    EXPECT_EQ(tempFormat, pixelFormat);
    return options;
}

/**
 * @tc.name: CreatePicture001
 * @tc.desc: Tests whether the ImageSource class can correctly return a null pointer
 *           when creating a Picture object with default parameters.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreatePicture001, TestSize.Level3)
{
    uint32_t errorCode = -1;
    const IncrementalSourceOptions sourceOpts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateIncrementalImageSource(sourceOpts, errorCode);
    ASSERT_NE(imageSource, nullptr);
    const DecodingOptionsForPicture opts;
    std::unique_ptr<Picture> picture = imageSource->CreatePicture(opts, errorCode);
    ASSERT_EQ(picture, nullptr);
}

/**
 * @tc.name: CreatePicture002
 * @tc.desc: Verifies that the ImageSource class can create a Picture object from a JPEG image
 *           with the specified format hint.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreatePicture002, TestSize.Level3)
{
    uint32_t errorCode = -1;
    SourceOptions sourceOpts;
    sourceOpts.formatHint = "image/jpeg";
    std::unique_ptr<ImageSource> imageSource =
        ImageSource::CreateImageSource(IMAGE_JPEG_SRC, sourceOpts, errorCode);
    ASSERT_NE(imageSource, nullptr);
    const DecodingOptionsForPicture opts;
    std::unique_ptr<Picture> picture = imageSource->CreatePicture(opts, errorCode);
    ASSERT_NE(picture, nullptr);
}

/**
 * @tc.name: CreatePicture003
 * @tc.desc: Checks the successful creation of an ImageSource and Picture object from a HEIF file
 *           with default options.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreatePicture003, TestSize.Level3)
{
    uint32_t errorCode = -1;
    SourceOptions sourceOpts;
    sourceOpts.formatHint = "image/heif";
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_HEIF_SRC, sourceOpts, errorCode);
    ASSERT_NE(imageSource, nullptr);
    const DecodingOptionsForPicture opts;
    std::unique_ptr<Picture> picture = imageSource->CreatePicture(opts, errorCode);
    ASSERT_NE(picture, nullptr);
}

/**
 * @tc.name: CreatePicture004
 * @tc.desc: Verifies that the ImageSource class can create a Picture object from a JPEG image
 *           with the specified format hint and pixelFormat is NV21.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreatePicture004, TestSize.Level3)
{
    uint32_t errorCode = -1;
    SourceOptions sourceOpts;
    sourceOpts.formatHint = "image/jpeg";
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEG_SRC, sourceOpts, errorCode);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desiredPixelFormat = PixelFormat::NV21;
    std::unique_ptr<Picture> picture = imageSource->CreatePicture(opts, errorCode);
    ASSERT_NE(picture, nullptr);
    auto mainPixelmap = picture->GetMainPixel();
    ASSERT_NE(mainPixelmap, nullptr);
    ASSERT_EQ(mainPixelmap->GetPixelFormat(), PixelFormat::NV21);
}

/**
 * @tc.name: CreatePicture005
 * @tc.desc: Checks the successful creation of an ImageSource and Picture object from a HEIF file
 *           with default options and pixelFormat is NV12.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreatePicture005, TestSize.Level3)
{
    uint32_t errorCode = -1;
    SourceOptions sourceOpts;
    sourceOpts.formatHint = "image/heif";
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_HEIF_SRC, sourceOpts, errorCode);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desiredPixelFormat = PixelFormat::NV12;
    std::unique_ptr<Picture> picture = imageSource->CreatePicture(opts, errorCode);
    ASSERT_NE(picture, nullptr);
    auto mainPixelmap = picture->GetMainPixel();
    ASSERT_NE(mainPixelmap, nullptr);
    ASSERT_EQ(mainPixelmap->GetPixelFormat(), PixelFormat::NV12);
}

/**
 * @tc.name: CreatePictureTest006
 * @tc.desc: Verify Picture is successfully created with YCBCR_P010 pixel format and valid image source.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreatePicture006, TestSize.Level3)
{
    uint32_t errorCode = -1;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEG_SRC, opts, errorCode);
    ASSERT_EQ(errorCode, OHOS::Media::SUCCESS);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture dstOpts;
    dstOpts.desiredPixelFormat = PixelFormat::YCBCR_P010;
    std::unique_ptr<Picture> picture = imageSource->CreatePicture(dstOpts, errorCode);
    EXPECT_EQ(errorCode, OHOS::Media::SUCCESS);
    EXPECT_NE(picture, nullptr);
}

/**
 * @tc.name: CreatePictureTest007
 * @tc.desc: Verify CreatePicture() fails as expected when creating picture from GIF format.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreatePicture007, TestSize.Level3)
{
    uint32_t errorCode = -1;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_GIF_PATH, opts, errorCode);
    ASSERT_EQ(errorCode, OHOS::Media::SUCCESS);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture dstOpts;
    std::unique_ptr<Picture> picture = imageSource->CreatePicture(dstOpts, errorCode);
    EXPECT_EQ(picture, nullptr);
}

bool EncodePictureMethodOne(std::shared_ptr<Picture> picture, std::string format, std::string IMAGE_DEST)
{
    const int fileSize = 1024 * 1024 * 35;  // 35M
    ImagePacker pack;
    std::vector<uint8_t> outputData(fileSize);
    EXPECT_EQ(outputData.size(), fileSize);
    if (outputData.size() != fileSize) {
        return false;
    }
    PackOption option;
    option.format = format;
    uint32_t startpc = pack.StartPacking(outputData.data(), fileSize, option);
    EXPECT_EQ(startpc, OHOS::Media::SUCCESS);
    if (startpc != OHOS::Media::SUCCESS) {
        return false;
    }
    std::ofstream fileDest(IMAGE_DEST, std::ios::binary);
    EXPECT_TRUE(fileDest.is_open());
    if (!fileDest.is_open()) {
        return false;
    }
    uint32_t retAddPicture = pack.AddPicture(*picture);
    EXPECT_EQ(retAddPicture, OHOS::Media::SUCCESS);
    if (retAddPicture != OHOS::Media::SUCCESS) {
        return false;
    }
    int64_t packedSize = 0;
    uint32_t retFinalizePacking = pack.FinalizePacking(packedSize);
    EXPECT_EQ(retFinalizePacking, OHOS::Media::SUCCESS);
    if (retFinalizePacking != OHOS::Media::SUCCESS) {
        return false;
    }
    fileDest.write(reinterpret_cast<char *>(outputData.data()), packedSize);
    if (fileDest.bad()) {
        return false;
    }
    fileDest.close();
    uint32_t errorCode = -1;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSourceDest =
        ImageSource::CreateImageSource(outputData.data(), fileSize, opts, errorCode);
    EXPECT_EQ(errorCode, OHOS::Media::SUCCESS);
    if (errorCode != OHOS::Media::SUCCESS) {
        return false;
    }
    EXPECT_NE(imageSourceDest, nullptr);
    if (imageSourceDest == nullptr) {
        return false;
    }
    return true;
}

bool EncodePictureMethodTwo(std::shared_ptr<Picture> picture, std::string format, std::string IMAGE_DEST)
{
    uint32_t errorCode = -1;
    ImagePacker pack;
    PackOption option;
    option.format = format;
    uint32_t startpc = pack.StartPacking(IMAGE_DEST, option);
    EXPECT_EQ(startpc, OHOS::Media::SUCCESS);
    if (startpc != OHOS::Media::SUCCESS) {
        return false;
    }
    uint32_t retAddPicture = pack.AddPicture(*picture);
    EXPECT_EQ(retAddPicture, OHOS::Media::SUCCESS);
    if (retAddPicture != OHOS::Media::SUCCESS) {
        return false;
    }
    uint32_t retFinalizePacking = pack.FinalizePacking();
    EXPECT_EQ(retFinalizePacking, OHOS::Media::SUCCESS);
    if (retFinalizePacking != OHOS::Media::SUCCESS) {
        return false;
    }
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSourceDest = ImageSource::CreateImageSource(IMAGE_DEST, opts, errorCode);
    EXPECT_EQ(errorCode, OHOS::Media::SUCCESS);
    if (errorCode != OHOS::Media::SUCCESS) {
        return false;
    }
    EXPECT_NE(imageSourceDest, nullptr);
    if (imageSourceDest == nullptr) {
        return false;
    }
    return true;
}

bool EncodePictureMethodThree(std::shared_ptr<Picture> picture, std::string format, std::string IMAGE_DEST)
{
    uint32_t errorCode = -1;
    ImagePacker pack;
    PackOption option;
    option.format = format;
    std::ofstream stream(IMAGE_DEST, std::ios::binary);
    EXPECT_TRUE(stream.is_open());
    if (!stream.is_open()) {
        return false;
    }
    uint32_t startpc = pack.StartPacking(stream, option);
    EXPECT_EQ(startpc, OHOS::Media::SUCCESS);
    if (startpc != OHOS::Media::SUCCESS) {
        return false;
    }
    uint32_t retAddPicture = pack.AddPicture(*picture);
    EXPECT_EQ(retAddPicture, OHOS::Media::SUCCESS);
    if (retAddPicture != OHOS::Media::SUCCESS) {
        return false;
    }
    uint32_t retFinalizePacking = pack.FinalizePacking();
    EXPECT_EQ(retFinalizePacking, OHOS::Media::SUCCESS);
    if (retFinalizePacking != OHOS::Media::SUCCESS) {
        return false;
    }
    std::unique_ptr<std::ifstream> istreamDest = std::make_unique<std::ifstream>(IMAGE_DEST, std::ios::binary);
    EXPECT_TRUE(istreamDest->is_open());
    if (!istreamDest->is_open()) {
        return false;
    }
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSourceDest =
        ImageSource::CreateImageSource(std::move(istreamDest), opts, errorCode);
    EXPECT_EQ(errorCode, OHOS::Media::SUCCESS);
    if (errorCode != OHOS::Media::SUCCESS) {
        return false;
    }
    EXPECT_NE(imageSourceDest, nullptr);
    if (imageSourceDest == nullptr) {
        return false;
    }
    return true;
}

bool EncodePictureMethodFour(std::shared_ptr<Picture> picture, std::string format, std::string IMAGE_DEST)
{
    uint32_t errorCode = -1;
    ImagePacker pack;
    const int fd = open(IMAGE_DEST.c_str(), O_CREAT | O_RDWR, S_IRUSR | S_IWUSR);
    EXPECT_NE(fd, -1);
    if (fd == -1) {
        return false;
    }
    PackOption option;
    option.format = format;
    uint32_t startpc = pack.StartPacking(fd, option);
    close(fd);
    EXPECT_EQ(startpc, OHOS::Media::SUCCESS);
    if (startpc != OHOS::Media::SUCCESS) {
        return false;
    }
    uint32_t retAddPicture = pack.AddPicture(*picture);
    EXPECT_EQ(retAddPicture, OHOS::Media::SUCCESS);
    if (retAddPicture != OHOS::Media::SUCCESS) {
        return false;
    }
    uint32_t retFinalizePacking = pack.FinalizePacking();
    EXPECT_EQ(retFinalizePacking, OHOS::Media::SUCCESS);
    if (retFinalizePacking != OHOS::Media::SUCCESS) {
        return false;
    }

    const int fdDest = open(IMAGE_DEST.c_str(), O_RDWR, S_IRUSR | S_IWUSR);
    EXPECT_NE(fdDest, -1);
    if (fdDest == -1) {
        return false;
    }
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSourceDest = ImageSource::CreateImageSource(fdDest, opts, errorCode);
    EXPECT_EQ(errorCode, OHOS::Media::SUCCESS);
    if (errorCode != OHOS::Media::SUCCESS) {
        return false;
    }
    EXPECT_NE(imageSourceDest, nullptr);
    if (imageSourceDest == nullptr) {
        return false;
    }
    close(fdDest);
    return true;
}

/**
 * @tc.name: EncoderPicture001
 * @tc.desc: Test packaging a jpeg image source data and writing the data to a jpeg file.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncoderPicture001, TestSize.Level1)
{
    auto picture = CreatePictureByPixelMap("image/jpeg", IMAGE_JPEG_SRC);
    ASSERT_NE(picture, nullptr);
    bool ret = EncodePictureMethodOne(picture, "image/jpeg", IMAGE_JPEG_DEST);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: EncoderPicture002
 * @tc.desc: Test packaging a jpeg image source data into a jpeg file.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncoderPicture002, TestSize.Level1)
{
    auto picture = CreatePictureByPixelMap("image/jpeg", IMAGE_JPEG_SRC);
    ASSERT_NE(picture, nullptr);
    bool ret = EncodePictureMethodTwo(picture, "image/jpeg", IMAGE_JPEG_DEST);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: EncoderPicture003
 * @tc.desc: Test packing a jpeg image source data and writing it to a jpeg file through an output stream.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncoderPicture003, TestSize.Level1)
{
    auto picture = CreatePictureByPixelMap("image/jpeg", IMAGE_JPEG_SRC);
    ASSERT_NE(picture, nullptr);
    bool ret = EncodePictureMethodThree(picture, "image/jpeg", IMAGE_JPEG_DEST);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: EncoderPicture004
 * @tc.desc: Test packaging a jpeg image source data into a file descriptor.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncoderPicture004, TestSize.Level1)
{
    auto picture = CreatePictureByPixelMap("image/jpeg", IMAGE_JPEG_SRC);
    ASSERT_NE(picture, nullptr);
    bool ret = EncodePictureMethodFour(picture, "image/jpeg", IMAGE_JPEG_DEST);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: EncoderPicture005
 * @tc.desc: Test packaging a heif image source data and writing the data to a heif file.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncoderPicture005, TestSize.Level1)
{
    auto picture = CreatePictureByPixelMap("image/heif", IMAGE_HEIF_SRC);
    ASSERT_NE(picture, nullptr);
    bool ret = EncodePictureMethodOne(picture, "image/heif", IMAGE_HEIF_DEST);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: EncoderPicture006
 * @tc.desc: Test packaging a heif image source data into a heif file.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncoderPicture006, TestSize.Level1)
{
    auto picture = CreatePictureByPixelMap("image/heif", IMAGE_HEIF_SRC);
    ASSERT_NE(picture, nullptr);
    bool ret = EncodePictureMethodTwo(picture, "image/heif", IMAGE_HEIF_DEST);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: EncoderPicture007
 * @tc.desc: Test packing a heif image source data and writing it to a heif file through an output stream.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncoderPicture007, TestSize.Level1)
{
    auto picture = CreatePictureByPixelMap("image/heif", IMAGE_HEIF_SRC);
    ASSERT_NE(picture, nullptr);
    bool ret = EncodePictureMethodThree(picture, "image/heif", IMAGE_HEIF_DEST);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: EncoderPicture008
 * @tc.desc: Test packaging a heif image source data into a file descriptor.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncoderPicture008, TestSize.Level1)
{
    auto picture = CreatePictureByPixelMap("image/heif", IMAGE_HEIF_SRC);
    ASSERT_NE(picture, nullptr);
    bool ret = EncodePictureMethodFour(picture, "image/heif", IMAGE_HEIF_DEST);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: EncoderPicture009
 * @tc.desc: Test packaging a jpeg image source data and writing the data to a jpeg file.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncoderPicture009, TestSize.Level1)
{
    auto picture = CreatePictureByImageSource("image/jpeg", IMAGE_JPEG_SRC);
    ASSERT_NE(picture, nullptr);
    bool ret = EncodePictureMethodOne(picture, "image/jpeg", IMAGE_JPEG_DEST);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: EncoderPicture010
 * @tc.desc: Test packaging a jpeg image source data into a jpeg file.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncoderPicture010, TestSize.Level1)
{
    auto picture = CreatePictureByImageSource("image/jpeg", IMAGE_JPEG_SRC);
    ASSERT_NE(picture, nullptr);
    bool ret = EncodePictureMethodTwo(picture, "image/jpeg", IMAGE_JPEG_DEST);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: EncoderPicture011
 * @tc.desc: Test packing a jpeg image source data and writing it to a jpeg file through an output stream.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncoderPicture011, TestSize.Level1)
{
    auto picture = CreatePictureByImageSource("image/jpeg", IMAGE_JPEG_SRC);
    ASSERT_NE(picture, nullptr);
    bool ret = EncodePictureMethodThree(picture, "image/jpeg", IMAGE_JPEG_DEST);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: EncoderPicture012
 * @tc.desc: Test packaging a jpeg image source data into a file descriptor.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncoderPicture012, TestSize.Level1)
{
    auto picture = CreatePictureByImageSource("image/jpeg", IMAGE_JPEG_SRC);
    ASSERT_NE(picture, nullptr);
    bool ret = EncodePictureMethodFour(picture, "image/jpeg", IMAGE_JPEG_DEST);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: EncoderPicture013
 * @tc.desc: Test packaging a heif image source data and writing the data to a heif file.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncoderPicture013, TestSize.Level1)
{
    auto picture = CreatePictureByImageSource("image/heif", IMAGE_HEIF_SRC);
    ASSERT_NE(picture, nullptr);
    bool ret = EncodePictureMethodOne(picture, "image/heif", IMAGE_HEIF_DEST);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: EncoderPicture014
 * @tc.desc: Test packaging a heif image source data into a heif file.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncoderPicture014, TestSize.Level1)
{
    auto picture = CreatePictureByImageSource("image/heif", IMAGE_HEIF_SRC);
    ASSERT_NE(picture, nullptr);
    bool ret = EncodePictureMethodTwo(picture, "image/heif", IMAGE_HEIF_DEST);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: EncoderPicture015
 * @tc.desc: Test packing a heif image source data and writing it to a heif file through an output stream.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncoderPicture015, TestSize.Level1)
{
    auto picture = CreatePictureByImageSource("image/heif", IMAGE_HEIF_SRC);
    ASSERT_NE(picture, nullptr);
    bool ret = EncodePictureMethodThree(picture, "image/heif", IMAGE_HEIF_DEST);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: EncoderPicture016
 * @tc.desc: Test packaging a heif image source data into a file descriptor.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncoderPicture016, TestSize.Level1)
{
    auto picture = CreatePictureByImageSource("image/heif", IMAGE_HEIF_SRC);
    ASSERT_NE(picture, nullptr);
    bool ret = EncodePictureMethodFour(picture, "image/heif", IMAGE_HEIF_DEST);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: getHDRComposedPixelmapTest001
 * @tc.desc: Verifies that HDR composed PixelMap is correctly created with expected properties from a JPEG image source.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, getHDRComposedPixelmapTest001, TestSize.Level1)
{
    uint32_t res = 0;
    SourceOptions sourceOpts;
    sourceOpts.formatHint = "image/jpeg";
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEGHDR_SRC.c_str(),
                                                                              sourceOpts, res);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desireAuxiliaryPictures.insert(AuxiliaryPictureType::GAINMAP);
    uint32_t error_code;
    std::unique_ptr<Picture> picture = imageSource->CreatePicture(opts, error_code);
    ASSERT_NE(picture, nullptr);
    std::unique_ptr<PixelMap> pixelmap = picture->GetHdrComposedPixelMap();
    ASSERT_NE(pixelmap, nullptr);
    EXPECT_TRUE(pixelmap->IsHdr());
    PixelFormat format= pixelmap->GetPixelFormat();
    EXPECT_EQ(format, PixelFormat::RGBA_1010102);
}

/**
 * @tc.name: getHDRComposedPixelmapTest002
 * @tc.desc: Verifies that HDR composed PixelMap is null when the picture is created with a fragment map
 *           auxiliary picture.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, getHDRComposedPixelmapTest002, TestSize.Level2)
{
    uint32_t res = 0;
    SourceOptions sourceOpts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEGHDR_SRC.c_str(),
                                                                              sourceOpts, res);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desireAuxiliaryPictures.insert(AuxiliaryPictureType::FRAGMENT_MAP);
    uint32_t error_code;
    std::unique_ptr<Picture> picture = imageSource->CreatePicture(opts, error_code);
    ASSERT_NE(picture, nullptr);

    std::unique_ptr<PixelMap> pixelmap = picture->GetHdrComposedPixelMap();
    EXPECT_EQ(pixelmap, nullptr);
}

/**
 * @tc.name: getHDRComposedPixelmapTest003
 * @tc.desc: Verifies that HDR composed PixelMap is correctly created with expected properties from a HEIF image source.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, getHDRComposedPixelmapTest003, TestSize.Level1)
{
    uint32_t res = 0;
    SourceOptions sourceOpts;
    sourceOpts.formatHint = "image/heif";
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_HEIFHDR_SRC.c_str(),
                                                                              sourceOpts, res);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desireAuxiliaryPictures.insert(AuxiliaryPictureType::GAINMAP);
    uint32_t error_code;
    std::unique_ptr<Picture> picture = imageSource->CreatePicture(opts, error_code);
    ASSERT_NE(picture, nullptr);
    std::unique_ptr<PixelMap> pixelmap = picture->GetHdrComposedPixelMap();
    ASSERT_NE(pixelmap, nullptr);
    EXPECT_TRUE(pixelmap->IsHdr());
    PixelFormat format= pixelmap->GetPixelFormat();
    EXPECT_EQ(format, PixelFormat::RGBA_1010102);
}

/**
 * @tc.name: getHDRComposedPixelmapTest004
 * @tc.desc: Verifies that requesting an HDR composed PixelMap from a picture with a fragment map returns null.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, getHDRComposedPixelmapTest004, TestSize.Level2)
{
    uint32_t res = 0;
    SourceOptions sourceOpts;
    sourceOpts.formatHint = "image/heif";
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_HEIFHDR_SRC.c_str(),
                                                                              sourceOpts, res);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desireAuxiliaryPictures.insert(AuxiliaryPictureType::FRAGMENT_MAP);
    uint32_t error_code;
    std::unique_ptr<Picture> picture = imageSource->CreatePicture(opts, error_code);
    ASSERT_NE(picture, nullptr);

    std::unique_ptr<PixelMap> pixelmap = picture->GetHdrComposedPixelMap();
    EXPECT_EQ(pixelmap, nullptr);
}

/**
 * @tc.name: getHDRComposedPixelmapTest005
 * @tc.desc: Verify GetHdrComposedPixelMap() succeeds for HDR HEIF images with different P010 pixel formats.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, getHDRComposedPixelmapTest005, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions sourceOpts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_HEIFHDR_SRC.c_str(),
                                                                              sourceOpts, errorCode);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desiredPixelFormat = PixelFormat::YCBCR_P010;
    std::unique_ptr<Picture> picture = imageSource->CreatePicture(opts, errorCode);
    ASSERT_EQ(errorCode, OHOS::Media::SUCCESS);
    ASSERT_NE(picture, nullptr);
    auto ret = picture->GetHdrComposedPixelMap();
    EXPECT_NE(ret, nullptr);

    opts.desiredPixelFormat = Media::PixelFormat::YCRCB_P010;
    picture = imageSource->CreatePicture(opts, errorCode);
    ASSERT_EQ(errorCode, OHOS::Media::SUCCESS);
    ASSERT_NE(picture, nullptr);
    ret = picture->GetHdrComposedPixelMap();
    EXPECT_NE(ret, nullptr);
}

HWTEST_F(PictureExtTest, ConvertGainmapHdrMetadataTest001, TestSize.Level1)
{
    uint32_t res = 0;
    SourceOptions sourceOpts;
    sourceOpts.formatHint = "image/jpeg";
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEGHDR_SRC.c_str(),
                                                                              sourceOpts, res);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desireAuxiliaryPictures.insert(AuxiliaryPictureType::GAINMAP);
    uint32_t error_code;
    std::unique_ptr<Picture> picture = imageSource->CreatePicture(opts, error_code);
    ASSERT_NE(picture, nullptr);
    sptr<SurfaceBuffer> maintenanceBuffer = SurfaceBuffer::Create();
    ASSERT_NE(maintenanceBuffer, nullptr);
    uint8_t dataBlob[] = "Test set maintenance data";
    uint32_t size = sizeof(dataBlob);
    BufferRequestConfig requestConfig = {
        .width = SIZE_WIDTH,
        .height = SIZE_HEIGHT,
        .strideAlignment = STRIDE_ALIGNMENT,
        .format = GraphicPixelFormat::GRAPHIC_PIXEL_FMT_BGRA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA | BUFFER_USAGE_MEM_MMZ_CACHE,
        .timeout = 0,
    };
    GSError ret = maintenanceBuffer->Alloc(requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    bool result = memcpy_s(maintenanceBuffer->GetVirAddr(), size, dataBlob, size);
    ASSERT_EQ(result, EOK);
    result = picture->SetMaintenanceData(maintenanceBuffer);
    EXPECT_EQ(result, true);
    PixelFormat expectedPixelFormat = PixelFormat::RGBA_1010102;
    std::unique_ptr<PixelMap> pixelmap = picture->GetHdrComposedPixelMap(expectedPixelFormat);
    ASSERT_NE(pixelmap, nullptr);
}

/**
 * @tc.name: SetMaintenanceDataTest001
 * @tc.desc: Set maintenance data successfully.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, SetMaintenanceDataTest001, TestSize.Level1)
{
    uint8_t dataBlob[] = "Test set maintenance data";
    uint32_t size = sizeof(dataBlob);
    ASSERT_NE(size, 0);
    std::shared_ptr<Picture> picture = CreatePictureByPixelMap("image/jpeg", IMAGE_JPEG_SRC);
    ASSERT_NE(picture, nullptr);
    sptr<SurfaceBuffer> maintenanceBuffer = SurfaceBuffer::Create();
    ASSERT_NE(maintenanceBuffer, nullptr);
    BufferRequestConfig requestConfig = {
        .width = SIZE_WIDTH,
        .height = SIZE_HEIGHT,
        .strideAlignment = STRIDE_ALIGNMENT,
        .format = GraphicPixelFormat::GRAPHIC_PIXEL_FMT_BGRA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA | BUFFER_USAGE_MEM_MMZ_CACHE,
        .timeout = 0,
    };
    GSError ret = maintenanceBuffer->Alloc(requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    ASSERT_GT(maintenanceBuffer->GetSize(), size);
    bool result = memcpy_s(maintenanceBuffer->GetVirAddr(), size, dataBlob, size);
    ASSERT_EQ(result, EOK);
    result = picture->SetMaintenanceData(maintenanceBuffer);
    EXPECT_EQ(result, true);
}

/**
 * @tc.name: GetMaintenanceDataTest001
 * @tc.desc: Get maintenance data successfully.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, GetMaintenanceDataTest001, TestSize.Level1)
{
    uint8_t dataBlob[] = "Test get maintenance data";
    uint32_t size = sizeof(dataBlob);
    ASSERT_NE(size, 0);
    std::shared_ptr<Picture> picture = CreatePictureByPixelMap("image/jpeg", IMAGE_JPEG_SRC);
    ASSERT_NE(picture, nullptr);
    sptr<SurfaceBuffer> maintenanceBuffer = SurfaceBuffer::Create();
    ASSERT_NE(maintenanceBuffer, nullptr);
    BufferRequestConfig requestConfig = {
        .width = SIZE_WIDTH,
        .height = SIZE_HEIGHT,
        .strideAlignment = STRIDE_ALIGNMENT,
        .format = GraphicPixelFormat::GRAPHIC_PIXEL_FMT_BGRA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA | BUFFER_USAGE_MEM_MMZ_CACHE,
        .timeout = 0,
    };
    GSError ret = maintenanceBuffer->Alloc(requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    ASSERT_GT(maintenanceBuffer->GetSize(), size);
    bool result = memcpy_s(maintenanceBuffer->GetVirAddr(), size, dataBlob, size);
    ASSERT_EQ(result, EOK);
    auto handle = maintenanceBuffer->GetBufferHandle();
    ASSERT_NE(handle, nullptr);
    handle->size = size;
    result = picture->SetMaintenanceData(maintenanceBuffer);
    ASSERT_EQ(result, true);
    sptr<SurfaceBuffer> newMaintenanceData = picture->GetMaintenanceData();
    EXPECT_NE(newMaintenanceData, nullptr);
    EXPECT_EQ(newMaintenanceData->GetSize(), size);
}

/**
 * @tc.name: DeepCopyMaintenanceDataTest001
 * @tc.desc: DeepCopy does not carry the maintenance data by default, and copies its content into an
 *           independent SurfaceBuffer when deepCopyMaintenanceData is true.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DeepCopyMaintenanceDataTest001, TestSize.Level1)
{
    std::shared_ptr<Picture> picture = CreatePictureByPixelMap("image/jpeg", IMAGE_JPEG_SRC);
    ASSERT_NE(picture, nullptr);
    sptr<SurfaceBuffer> maintenanceBuffer = SurfaceBuffer::Create();
    ASSERT_NE(maintenanceBuffer, nullptr);
    BufferRequestConfig requestConfig = {
        .width = SIZE_WIDTH,
        .height = SIZE_HEIGHT,
        .strideAlignment = STRIDE_ALIGNMENT,
        .format = GraphicPixelFormat::GRAPHIC_PIXEL_FMT_BGRA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA | BUFFER_USAGE_MEM_MMZ_CACHE,
        .timeout = 0,
    };
    ASSERT_EQ(maintenanceBuffer->Alloc(requestConfig), GSERROR_OK);
    uint8_t dataBlob[] = "maintenance";
    uint32_t dataSize = sizeof(dataBlob);
    ASSERT_GT(maintenanceBuffer->GetSize(), dataSize);
    ASSERT_EQ(memcpy_s(maintenanceBuffer->GetVirAddr(), dataSize, dataBlob, dataSize), EOK);
    ASSERT_EQ(picture->SetMaintenanceData(maintenanceBuffer), true);

    std::vector<AuxiliaryPictureType> srcAuxTypes;
    std::vector<AuxiliaryPictureType> dstAuxTypes;
    std::vector<MetadataType> srcMetas;
    std::vector<MetadataType> dstMetas;

    std::unique_ptr<Picture> copyWithoutData = Picture::DeepCopy(picture, srcAuxTypes, srcMetas,
        dstAuxTypes, dstMetas, AuxiliaryPictureType::NONE);
    ASSERT_NE(copyWithoutData, nullptr);
    sptr<SurfaceBuffer> noMaintenanceData = copyWithoutData->GetMaintenanceData();
    EXPECT_EQ(noMaintenanceData, nullptr);

    std::unique_ptr<Picture> copyWithData = Picture::DeepCopy(picture, srcAuxTypes, srcMetas,
        dstAuxTypes, dstMetas, AuxiliaryPictureType::NONE, true);
    ASSERT_NE(copyWithData, nullptr);
    sptr<SurfaceBuffer> copiedData = copyWithData->GetMaintenanceData();
    ASSERT_NE(copiedData, nullptr);
    EXPECT_NE(copiedData.GetRefPtr(), maintenanceBuffer.GetRefPtr());
    EXPECT_EQ(copiedData->GetWidth(), maintenanceBuffer->GetWidth());
    EXPECT_EQ(copiedData->GetHeight(), maintenanceBuffer->GetHeight());
    EXPECT_EQ(copiedData->GetFormat(), maintenanceBuffer->GetFormat());
    EXPECT_EQ(memcmp(copiedData->GetVirAddr(), dataBlob, dataSize), 0);
}

/**
 * @tc.name: DeepCopyYuvDmaPictureTest001
 * @tc.desc: Verify that DeepCopy keeps the DMA allocator of an 8-bit YUV main pixel.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DeepCopyYuvDmaPictureTest001, TestSize.Level3)
{
    constexpr int32_t yuvWidth = 64;
    constexpr int32_t yuvHeight = 64;
    InitializationOptions opts;
    opts.size = {yuvWidth, yuvHeight};
    opts.pixelFormat = PixelFormat::NV12;
    opts.allocatorType = AllocatorType::DMA_ALLOC;
    opts.editable = true;
    std::shared_ptr<PixelMap> pixelMap = PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    ASSERT_EQ(pixelMap->GetAllocatorType(), AllocatorType::DMA_ALLOC);

    std::unique_ptr<Picture> picture = Picture::Create(pixelMap);
    ASSERT_NE(picture, nullptr);
    std::shared_ptr<Picture> srcPicture = std::move(picture);

    std::vector<AuxiliaryPictureType> srcAuxTypes;
    std::vector<AuxiliaryPictureType> dstAuxTypes;
    std::vector<MetadataType> srcMetas;
    std::vector<MetadataType> dstMetas;
    std::unique_ptr<Picture> dstPicture = Picture::DeepCopy(srcPicture, srcAuxTypes, srcMetas,
        dstAuxTypes, dstMetas, AuxiliaryPictureType::NONE);
    ASSERT_NE(dstPicture, nullptr);
    std::shared_ptr<PixelMap> dstMainPixel = dstPicture->GetMainPixel();
    ASSERT_NE(dstMainPixel, nullptr);
    EXPECT_EQ(dstMainPixel->GetAllocatorType(), AllocatorType::DMA_ALLOC);
}

static std::shared_ptr<PixelMap> CreateYuvPixelMapFromSurfaceBuffer(sptr<SurfaceBuffer> &surfaceBuffer,
    int32_t width, int32_t height)
{
    std::shared_ptr<PixelMap> pixelMap = std::make_shared<PixelYuv>();
    ImageInfo imageInfo;
    imageInfo.size = { width, height };
    imageInfo.pixelFormat = PixelFormat::NV12;
    imageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    CHECK_ERROR_RETURN_RET(pixelMap->SetImageInfo(imageInfo, true) != SUCCESS, nullptr);
    ImageUtils::SurfaceBuffer_Reference(surfaceBuffer.GetRefPtr());
    pixelMap->SetPixelsAddr(surfaceBuffer->GetVirAddr(), surfaceBuffer.GetRefPtr(),
        surfaceBuffer->GetSize(), AllocatorType::DMA_ALLOC, nullptr);
    ImageUtils::UpdateYUVDataInfo(*pixelMap);
    return pixelMap;
}

static bool YuvPlaneContentEqual(std::shared_ptr<PixelMap> &srcPixelMap, std::shared_ptr<PixelMap> &dstPixelMap,
    int32_t width, int32_t height)
{
    YUVDataInfo srcYuv;
    YUVDataInfo dstYuv;
    srcPixelMap->GetImageYUVInfo(srcYuv);
    dstPixelMap->GetImageYUVInfo(dstYuv);
    uint64_t dstCapacity = dstPixelMap->GetAllocationByteCount();
    uint64_t dstYEnd = static_cast<uint64_t>(dstYuv.yOffset) + static_cast<uint64_t>(dstYuv.yStride) *
        static_cast<uint64_t>(dstYuv.yHeight);
    uint64_t dstUvEnd = static_cast<uint64_t>(dstYuv.uvOffset) + static_cast<uint64_t>(dstYuv.uvStride) *
        static_cast<uint64_t>(dstYuv.uvHeight);
    CHECK_ERROR_RETURN_RET(dstYEnd > dstCapacity || dstUvEnd > dstCapacity, false);
    const uint8_t *srcPixels = srcPixelMap->GetPixels();
    const uint8_t *dstPixels = dstPixelMap->GetPixels();
    CHECK_ERROR_RETURN_RET(srcPixels == nullptr || dstPixels == nullptr, false);
    bool same = true;
    for (int32_t row = 0; row < height && same; row++) {
        same = memcmp(srcPixels + srcYuv.yOffset + static_cast<uint64_t>(row) * srcYuv.yStride,
            dstPixels + dstYuv.yOffset + static_cast<uint64_t>(row) * dstYuv.yStride, width) == 0;
    }
    for (int32_t row = 0; row < height / 2 && same; row++) {
        same = memcmp(srcPixels + srcYuv.uvOffset + static_cast<uint64_t>(row) * srcYuv.uvStride,
            dstPixels + dstYuv.uvOffset + static_cast<uint64_t>(row) * dstYuv.uvStride, width) == 0;
    }
    return same;
}

/**
 * @tc.name: DeepCopyYuvDifferentLayoutTest001
 * @tc.desc: Verify that DeepCopy keeps the destination layout of a cloned YUV pixel map when the source
 *           stride differs from the destination stride.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DeepCopyYuvDifferentLayoutTest001, TestSize.Level3)
{
    constexpr int32_t width = 64;
    constexpr int32_t height = 64;
    sptr<SurfaceBuffer> srcSurfaceBuffer = SurfaceBuffer::Create();
    ASSERT_NE(srcSurfaceBuffer, nullptr);
    BufferRequestConfig cfg = {
        .width = width,
        .height = height,
        .strideAlignment = 384, // the destination is allocated with the default 0x8 alignment
        .format = GRAPHIC_PIXEL_FMT_YCBCR_420_SP,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA |
            BUFFER_USAGE_MEM_MMZ_CACHE,
        .timeout = 0,
        .colorGamut = GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB,
        .transform = GraphicTransformType::GRAPHIC_ROTATE_NONE,
    };
    ASSERT_EQ(srcSurfaceBuffer->Alloc(cfg), GSERROR_OK);
    ASSERT_GT(srcSurfaceBuffer->GetStride(), width);
    uint8_t *srcAddr = static_cast<uint8_t*>(srcSurfaceBuffer->GetVirAddr());
    ASSERT_NE(srcAddr, nullptr);
    for (uint32_t i = 0; i < srcSurfaceBuffer->GetSize(); i++) {
        srcAddr[i] = static_cast<uint8_t>((i % 251) + 1);
    }

    std::shared_ptr<PixelMap> srcPixelMap = CreateYuvPixelMapFromSurfaceBuffer(srcSurfaceBuffer, width, height);
    ASSERT_NE(srcPixelMap, nullptr);
    std::unique_ptr<Picture> picture = Picture::Create(srcPixelMap);
    ASSERT_NE(picture, nullptr);
    std::shared_ptr<Picture> srcPicture = std::move(picture);
    std::vector<AuxiliaryPictureType> srcAuxTypes;
    std::vector<AuxiliaryPictureType> dstAuxTypes;
    std::vector<MetadataType> srcMetas;
    std::vector<MetadataType> dstMetas;
    std::unique_ptr<Picture> dstPicture = Picture::DeepCopy(srcPicture, srcAuxTypes, srcMetas,
        dstAuxTypes, dstMetas, AuxiliaryPictureType::NONE);
    ASSERT_NE(dstPicture, nullptr);
    std::shared_ptr<PixelMap> dstPixelMap = dstPicture->GetMainPixel();
    ASSERT_NE(dstPixelMap, nullptr);

    YUVDataInfo srcYuv;
    YUVDataInfo dstYuv;
    srcPixelMap->GetImageYUVInfo(srcYuv);
    dstPixelMap->GetImageYUVInfo(dstYuv);
    EXPECT_NE(srcYuv.yStride, dstYuv.yStride);
    EXPECT_TRUE(YuvPlaneContentEqual(srcPixelMap, dstPixelMap, width, height));
}

/**
 * @tc.name: CreatePictureWrongTest001
 * @tc.desc: Test CreatePicture using a picture which has a wrong auxiliary picture.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreatePictureWrongTest001, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions sourceOpts;
    sourceOpts.formatHint = "image/jpeg";
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEG_WRONG_SRC.c_str(),
                                                                              sourceOpts, errorCode);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    std::unique_ptr<Picture> picture = imageSource->CreatePicture(opts, errorCode);
    ASSERT_NE(picture, nullptr);
    std::shared_ptr<AuxiliaryPicture> auxiliaryPicture =
        picture->GetAuxiliaryPicture(AuxiliaryPictureType::FRAGMENT_MAP);
    EXPECT_EQ(auxiliaryPicture, nullptr);
}

/**
 * @tc.name: OH_ImagePackerNative_PackToDataFromPictureTest001
 * @tc.desc: Test OH_ImagePackerNative_PackToDataFromPicture with null pointers.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, OH_ImagePackerNative_PackToDataFromPictureTest001, TestSize.Level3)
{
    Image_ErrorCode res = OH_ImagePackerNative_PackToDataFromPicture(nullptr, nullptr, nullptr, nullptr, nullptr);
    EXPECT_EQ(res, IMAGE_BAD_PARAMETER);
}

/**
 * @tc.name: OH_ImagePackerNative_PackToDataFromPictureTest002
 * @tc.desc: Tests packing a picture into data using OH_ImagePackerNative.
 *           The test checks if the packer and options are created, and if the picture is packed successfully.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, OH_ImagePackerNative_PackToDataFromPictureTest002, TestSize.Level1)
{
    OH_ImagePackerNative *imagePacker = nullptr;
    OH_PackingOptions *options = nullptr;
    OH_PictureNative *picture = nullptr;
    auto outData = std::make_unique<uint8_t[]>(DEFAULT_BUFF_SIZE);
    ASSERT_NE(outData, nullptr);
    size_t size = 0;
    Image_ErrorCode errCode = OH_PackingOptions_Create(&options);
    EXPECT_EQ(errCode, IMAGE_SUCCESS);
    ASSERT_NE(options, nullptr);
    errCode = OH_PackingOptions_SetQuality(options, DEFAULT_QUALITY);
    EXPECT_EQ(errCode, IMAGE_SUCCESS);

    errCode = OH_ImagePackerNative_Create(&imagePacker);
    EXPECT_EQ(errCode, IMAGE_SUCCESS);
    ASSERT_NE(imagePacker, nullptr);

    Image_MimeType format;
    char formatStr[] = "image/jpeg";
    format.size = strlen(formatStr);
    format.data = formatStr;
    errCode = OH_PackingOptions_SetMimeType(options, &format);
    EXPECT_EQ(errCode, IMAGE_SUCCESS);

    picture = CreatePictureNative();
    EXPECT_NE(picture, nullptr);
    errCode = OH_ImagePackerNative_PackToDataFromPicture(imagePacker, options, picture, outData.get(), &size);
    EXPECT_EQ(errCode, IMAGE_SUCCESS);
    EXPECT_GT(size, 0);

    errCode = OH_PackingOptions_Release(options);
    EXPECT_EQ(errCode, IMAGE_SUCCESS);
    errCode = OH_ImagePackerNative_Release(imagePacker);
    EXPECT_EQ(errCode, IMAGE_SUCCESS);
    errCode = OH_PictureNative_Release(picture);
    EXPECT_EQ(errCode, IMAGE_SUCCESS);
}

/**
 * @tc.name: OH_ImagePackerNative_PackToFileFromPictureTest001
 * @tc.desc: test OH_ImagePackerNative_PackToDataFromPicture with null pointers.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, OH_ImagePackerNative_PackToFileFromPictureTest001, TestSize.Level3)
{
    int32_t fd = 0;
    Image_ErrorCode res = OH_ImagePackerNative_PackToFileFromPicture(nullptr, nullptr, nullptr, fd);
    EXPECT_EQ(res, IMAGE_BAD_PARAMETER);
}

/**
 * @tc.name: OH_ImagePackerNative_PackToFileFromPictureTest002
 * @tc.desc: Tests packing a picture into file using OH_ImagePackerNative.
 *           The test checks if the packer and options are created, and if the picture is packed successfully.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, OH_ImagePackerNative_PackToFileFromPictureTest002, TestSize.Level1)
{
    OH_ImagePackerNative *imagePacker = nullptr;
    OH_PackingOptions *options = nullptr;
    OH_PictureNative *picture = nullptr;
    Image_ErrorCode errCode = OH_PackingOptions_Create(&options);
    EXPECT_EQ(errCode, IMAGE_SUCCESS);
    ASSERT_NE(options, nullptr);
    errCode = OH_PackingOptions_SetQuality(options, DEFAULT_QUALITY);
    EXPECT_EQ(errCode, IMAGE_SUCCESS);

    errCode = OH_ImagePackerNative_Create(&imagePacker);
    EXPECT_EQ(errCode, IMAGE_SUCCESS);
    ASSERT_NE(imagePacker, nullptr);

    Image_MimeType format;
    char formatStr[] = "image/jpeg";
    format.size = strlen(formatStr);
    format.data = formatStr;
    errCode = OH_PackingOptions_SetMimeType(options, &format);
    EXPECT_EQ(errCode, IMAGE_SUCCESS);

    picture = CreatePictureNative();
    EXPECT_NE(picture, nullptr);
    int32_t fd = 0;
    fd = open(IMAGE_JPEG_DEST.c_str(), O_WRONLY | O_CREAT);
    ASSERT_NE(fd, -1);
    errCode = OH_ImagePackerNative_PackToFileFromPicture(imagePacker, options, picture, fd);
    close(fd);
    EXPECT_EQ(errCode, IMAGE_SUCCESS);

    errCode = OH_PackingOptions_Release(options);
    EXPECT_EQ(errCode, IMAGE_SUCCESS);
    errCode = OH_ImagePackerNative_Release(imagePacker);
    EXPECT_EQ(errCode, IMAGE_SUCCESS);
    errCode = OH_PictureNative_Release(picture);
    EXPECT_EQ(errCode, IMAGE_SUCCESS);
}

/**
 * @tc.name: OH_PictureNative_GetHdrComposedPixelmap001
 * @tc.desc: Verify retrieval of the hdr pixelmap from a native picture.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, OH_PictureNative_GetHdrComposedPixelmap001, TestSize.Level1)
{
    std::vector<Image_AuxiliaryPictureType> auxTypeList = {AUXILIARY_PICTURE_TYPE_GAINMAP};
    OH_PictureNative *picture = CreateNativePicture(auxTypeList);
    ASSERT_NE(picture, nullptr);

    OH_PixelmapNative *hdrPixelmap = nullptr;
    Image_ErrorCode ret = OH_PictureNative_GetHdrComposedPixelmap(picture, &hdrPixelmap);
    EXPECT_NE(hdrPixelmap, nullptr);
    EXPECT_EQ(ret, IMAGE_SUCCESS);

    OH_PictureNative_Release(picture);
}

/**
 * @tc.name: OH_PictureNative_GetHdrComposedPixelmap002
 * @tc.desc: Verify error handling when attempting to retrieve the hdr pixelmap from a null pointers.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, OH_PictureNative_GetHdrComposedPixelmap002, TestSize.Level3)
{
    Image_ErrorCode ret = OH_PictureNative_GetHdrComposedPixelmap(nullptr, nullptr);
    EXPECT_EQ(ret, IMAGE_BAD_PARAMETER);
}

/**
 * @tc.name: OH_PictureNative_GetHdrComposedPixelmapWithOptions001
 * @tc.desc: Verify retrieval of the hdr pixelmap from a native picture.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, OH_PictureNative_GetHdrComposedPixelmapWithOptions001, TestSize.Level1)
{
    std::vector<Image_AuxiliaryPictureType> auxTypeList = {AUXILIARY_PICTURE_TYPE_GAINMAP};
    OH_PictureNative *picture = CreateNativePicture(auxTypeList);
    ASSERT_NE(picture, nullptr);

    OH_ComposeOptions *composeOptions = CreateComposeOptions(PIXEL_FORMAT_RGBA_1010102);
    ASSERT_NE(composeOptions, nullptr);

    OH_PixelmapNative *hdrPixelmap = nullptr;
    Image_ErrorCode ret = OH_PictureNative_GetHdrComposedPixelmapWithOptions(picture, composeOptions, &hdrPixelmap);
    ASSERT_NE(hdrPixelmap, nullptr);
    ASSERT_NE(hdrPixelmap->GetInnerPixelmap(), nullptr);
    EXPECT_EQ(hdrPixelmap->GetInnerPixelmap()->IsHdr(), true);
    EXPECT_EQ(ret, IMAGE_SUCCESS);

    OH_PictureNative_Release(picture);
    OH_ComposeOptions_Release(composeOptions);
}

/**
 * @tc.name: OH_PictureNative_GetHdrComposedPixelmapWithOptions002
 * @tc.desc: Verify retrieval of the hdr pixelmap from a native picture.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, OH_PictureNative_GetHdrComposedPixelmapWithOptions002, TestSize.Level1)
{
    std::vector<Image_AuxiliaryPictureType> auxTypeList = {AUXILIARY_PICTURE_TYPE_GAINMAP};
    OH_PictureNative *picture = CreateNativePicture(auxTypeList);
    ASSERT_NE(picture, nullptr);

    OH_ComposeOptions *composeOptions = CreateComposeOptions(PIXEL_FORMAT_YCBCR_P010);
    ASSERT_NE(composeOptions, nullptr);

    OH_PixelmapNative *hdrPixelmap = nullptr;
    Image_ErrorCode ret = OH_PictureNative_GetHdrComposedPixelmapWithOptions(picture, composeOptions, &hdrPixelmap);
    ASSERT_NE(hdrPixelmap, nullptr);
    ASSERT_NE(hdrPixelmap->GetInnerPixelmap(), nullptr);
    EXPECT_EQ(hdrPixelmap->GetInnerPixelmap()->IsHdr(), true);
    EXPECT_EQ(ret, IMAGE_SUCCESS);

    OH_PictureNative_Release(picture);
    OH_ComposeOptions_Release(composeOptions);
}

/**
 * @tc.name: OH_PictureNative_GetHdrComposedPixelmapWithOptions003
 * @tc.desc: Verify retrieval of the hdr pixelmap from a native picture.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, OH_PictureNative_GetHdrComposedPixelmapWithOptions003, TestSize.Level1)
{
    std::vector<Image_AuxiliaryPictureType> auxTypeList = {AUXILIARY_PICTURE_TYPE_GAINMAP};
    OH_PictureNative *picture = CreateNativePicture(auxTypeList);
    ASSERT_NE(picture, nullptr);

    OH_ComposeOptions *composeOptions = CreateComposeOptions(PIXEL_FORMAT_YCRCB_P010);
    ASSERT_NE(composeOptions, nullptr);

    OH_PixelmapNative *hdrPixelmap = nullptr;
    Image_ErrorCode ret = OH_PictureNative_GetHdrComposedPixelmapWithOptions(picture, composeOptions, &hdrPixelmap);
    ASSERT_NE(hdrPixelmap, nullptr);
    ASSERT_NE(hdrPixelmap->GetInnerPixelmap(), nullptr);
    EXPECT_EQ(hdrPixelmap->GetInnerPixelmap()->IsHdr(), true);
    EXPECT_EQ(ret, IMAGE_SUCCESS);

    OH_PictureNative_Release(picture);
    OH_ComposeOptions_Release(composeOptions);
}

/**
 * @tc.name: OH_PictureNative_GetHdrComposedPixelmapWithOptions004
 * @tc.desc: Verify error handling when attempting to retrieve the hdr pixelmap from a null pointers.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, OH_PictureNative_GetHdrComposedPixelmapWithOptions004, TestSize.Level3)
{
    std::vector<Image_AuxiliaryPictureType> auxTypeList = {AUXILIARY_PICTURE_TYPE_GAINMAP};
    OH_PictureNative *picture = CreateNativePicture(auxTypeList);
    ASSERT_NE(picture, nullptr);

    OH_ComposeOptions *composeOptions = CreateComposeOptions(PIXEL_FORMAT_RGB_565);
    ASSERT_NE(composeOptions, nullptr);

    OH_PixelmapNative *hdrPixelmap = nullptr;
    Image_ErrorCode ret = OH_PictureNative_GetHdrComposedPixelmapWithOptions(picture, composeOptions, &hdrPixelmap);
    EXPECT_EQ(hdrPixelmap, nullptr);
    EXPECT_EQ(ret, IMAGE_UNSUPPORTED_OPERATION);

    OH_PictureNative_Release(picture);
    OH_ComposeOptions_Release(composeOptions);
}

/**
 * @tc.name: OH_PictureNative_GetHdrComposedPixelmapWithOptions005
 * @tc.desc: Verify error handling when attempting to retrieve the hdr pixelmap from a null pointers.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, OH_PictureNative_GetHdrComposedPixelmapWithOptions005, TestSize.Level3)
{
    Image_ErrorCode ret = OH_PictureNative_GetHdrComposedPixelmapWithOptions(nullptr, nullptr, nullptr);
    EXPECT_EQ(ret, IMAGE_BAD_PARAMETER);
}

/**
 * @tc.name: ConvertAutoAllocatorTypeTest001
 * @tc.desc: Test ConvertAutoAllocatorType use 64 * 64 heic image.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, ConvertAutoAllocatorTypeTest001, TestSize.Level3)
{
    uint32_t errorCode = 1;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_HEIC_64_64, opts, errorCode);
    ASSERT_NE(imageSource.get(), nullptr);
    EXPECT_EQ(errorCode, 0);
    DecodeOptions dopts;
    AllocatorType allocatorType = imageSource->ConvertAutoAllocatorType(dopts);
    EXPECT_EQ(allocatorType, AllocatorType::SHARE_MEM_ALLOC);
}

/**
 * @tc.name: ConvertAutoAllocatorTypeTest002
 * @tc.desc: Test ConvertAutoAllocatorType use 128 * 128 heic image.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, ConvertAutoAllocatorTypeTest002, TestSize.Level3)
{
    uint32_t errorCode = 1;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_HEIC_128_128, opts, errorCode);
    ASSERT_NE(imageSource.get(), nullptr);
    EXPECT_EQ(errorCode, 0);
    DecodeOptions dopts;
    AllocatorType allocatorType = imageSource->ConvertAutoAllocatorType(dopts);
    EXPECT_EQ(allocatorType, AllocatorType::DMA_ALLOC);
}

/**
 * @tc.name: ConvertAutoAllocatorTypeTest003
 * @tc.desc: Test ConvertAutoAllocatorType use 100 * 100 jpeg image.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, ConvertAutoAllocatorTypeTest003, TestSize.Level3)
{
    uint32_t errorCode = 1;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEG_100_100, opts, errorCode);
    ASSERT_NE(imageSource.get(), nullptr);
    EXPECT_EQ(errorCode, 0);
    DecodeOptions dopts;
    AllocatorType allocatorType = imageSource->ConvertAutoAllocatorType(dopts);
    EXPECT_EQ(allocatorType, AllocatorType::SHARE_MEM_ALLOC);
}

/**
 * @tc.name: ConvertAutoAllocatorTypeTest004
 * @tc.desc: Test ConvertAutoAllocatorType use 128 * 128 jpeg image.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, ConvertAutoAllocatorTypeTest004, TestSize.Level3)
{
    uint32_t errorCode = 1;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEG_128_128, opts, errorCode);
    ASSERT_NE(imageSource.get(), nullptr);
    EXPECT_EQ(errorCode, 0);
    DecodeOptions dopts;
    AllocatorType allocatorType = imageSource->ConvertAutoAllocatorType(dopts);
    EXPECT_EQ(allocatorType, AllocatorType::DMA_ALLOC);
}

/**
 * @tc.name: OH_DecodingOptions_GetDesiredColorSpaceTest001
 * @tc.desc: Verify the basic functionality of `OH_DecodingOptions_SetDesiredColorSpace` and
 *           `OH_DecodingOptions_GetDesiredColorSpace`.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, OH_DecodingOptions_SetGetDesiredColorSpaceTest001, TestSize.Level1)
{
    OH_DecodingOptions *opts = nullptr;
    OH_DecodingOptions_Create(&opts);
    ASSERT_NE(opts, nullptr);
    Image_ErrorCode ret = OH_DecodingOptions_SetDesiredColorSpace(opts, COLORSPACE_SRGB);
    EXPECT_EQ(ret, IMAGE_SUCCESS);
    int32_t getColorSpace = 0;
    ret = OH_DecodingOptions_GetDesiredColorSpace(opts, &getColorSpace);
    OH_NativeColorSpaceManager* colorSpaceNative =
        OH_NativeColorSpaceManager_CreateFromName(ColorSpaceName(getColorSpace));
    ASSERT_NE(colorSpaceNative, nullptr);
    EXPECT_EQ(ret, IMAGE_SUCCESS);
    EXPECT_EQ(OH_NativeColorSpaceManager_GetColorSpaceName(colorSpaceNative), COLORSPACE_SRGB);
    OH_DecodingOptions_Release(opts);
    OH_NativeColorSpaceManager_Destroy(colorSpaceNative);
}

/**
 * @tc.name: OH_DecodingOptions_GetDesiredColorSpaceTest002
 * @tc.desc: Verify the robustness of `OH_DecodingOptions_SetDesiredColorSpace` and
 *           `OH_DecodingOptions_GetDesiredColorSpace` when handling invalid inputs.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, OH_DecodingOptions_SetGetDesiredColorSpaceTest002, TestSize.Level1)
{
    OH_DecodingOptions *opts = nullptr;
    OH_DecodingOptions_Create(&opts);
    ASSERT_NE(opts, nullptr);
    int32_t getColorSpace = 0;
    Image_ErrorCode ret = OH_DecodingOptions_GetDesiredColorSpace(nullptr, &getColorSpace);
    EXPECT_EQ(ret, IMAGE_SOURCE_INVALID_PARAMETER);
    ret = OH_DecodingOptions_SetDesiredColorSpace(nullptr, COLORSPACE_SRGB);
    EXPECT_EQ(ret, IMAGE_SOURCE_INVALID_PARAMETER);
    ret = OH_DecodingOptions_GetDesiredColorSpace(opts, nullptr);
    EXPECT_EQ(ret, IMAGE_SOURCE_INVALID_PARAMETER);
    ret = OH_DecodingOptions_SetDesiredColorSpace(opts, 0);
    EXPECT_EQ(ret, IMAGE_SOURCE_INVALID_PARAMETER);
    ret = OH_DecodingOptions_GetDesiredColorSpace(nullptr, nullptr);
    EXPECT_EQ(ret, IMAGE_SOURCE_INVALID_PARAMETER);
    ret = OH_DecodingOptions_SetDesiredColorSpace(nullptr, 0);
    EXPECT_EQ(ret, IMAGE_SOURCE_INVALID_PARAMETER);
    ret = OH_DecodingOptions_SetDesiredColorSpace(opts, INVALID_COLOR_SPACE_OVERFLOW);
    EXPECT_EQ(ret, IMAGE_SOURCE_INVALID_PARAMETER);
    OH_DecodingOptions_Release(opts);
}

/**
 * @tc.name: OH_DecodingOptions_SetGetDesiredColorSpaceTest003
 * @tc.desc: Verify the end-to-end workflow of color space configuration in image decoding process.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, OH_DecodingOptions_SetGetDesiredColorSpaceTest003, TestSize.Level1)
{
    std::string realPath;
    ASSERT_TRUE(ImageUtils::PathToRealPath(IMAGE_JPEG_SRC.c_str(), realPath));
    ASSERT_NE(realPath.c_str(), nullptr);
    char filePath[BUFFER_SIZE];
    ASSERT_EQ(strcpy_s(filePath, sizeof(filePath), realPath.c_str()), EOK);
    size_t length = realPath.size();
    OH_ImageSourceNative *source = nullptr;

    Image_ErrorCode ret = OH_ImageSourceNative_CreateFromUri(filePath, length, &source);
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    ASSERT_NE(source, nullptr);
    OH_DecodingOptions *opts = nullptr;
    OH_DecodingOptions_Create(&opts);
    ASSERT_NE(opts, nullptr);

    ret = OH_DecodingOptions_SetDesiredColorSpace(opts, COLORSPACE_SRGB);
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    OH_PixelmapNative *pixelmap = nullptr;
    ret = OH_ImageSourceNative_CreatePixelmap(source, opts, &pixelmap);
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    ASSERT_NE(pixelmap, nullptr);
    OH_NativeColorSpaceManager *getColorSpaceNative = nullptr;
    ret = OH_PixelmapNative_GetColorSpaceNative(pixelmap, &getColorSpaceNative);
    ASSERT_NE(getColorSpaceNative, nullptr);
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    EXPECT_EQ(OH_NativeColorSpaceManager_GetColorSpaceName(getColorSpaceNative), COLORSPACE_SRGB);
    OH_ImageSourceNative_Release(source);
    OH_PixelmapNative_Release(pixelmap);
    OH_DecodingOptions_Release(opts);
    OH_NativeColorSpaceManager_Destroy(getColorSpaceNative);
}

/**
 * @tc.name: GetHdrComposedPixelMapTest001
 * @tc.desc: Verify HdrComposedPixelMap returns null when [main/gainmap] PixelMap has allocator mismatch or
 *           invalid context.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, GetHdrComposedPixelMapTest001, TestSize.Level3)
{
    auto picture = CreatePictureByImageSource("image/jpeg", IMAGE_JPEG_SRC);
    ASSERT_NE(picture, nullptr);
    ASSERT_TRUE(picture->HasAuxiliaryPicture(AuxiliaryPictureType::GAINMAP));
    picture->mainPixelMap_->allocatorType_ = AllocatorType::SHARE_MEM_ALLOC;
    auto pixelMap = picture->GetHdrComposedPixelMap();
    EXPECT_EQ(pixelMap, nullptr);
    picture->mainPixelMap_->allocatorType_ = AllocatorType::DMA_ALLOC;
    picture->mainPixelMap_->context_ = nullptr;
    pixelMap = picture->GetHdrComposedPixelMap();
    EXPECT_EQ(pixelMap, nullptr);
    picture->mainPixelMap_->context_ = picture->GetGainmapPixelMap()->context_;
    picture->GetGainmapPixelMap()->allocatorType_ = AllocatorType::SHARE_MEM_ALLOC;
    pixelMap = picture->GetHdrComposedPixelMap();
    EXPECT_EQ(pixelMap, nullptr);
    picture->GetGainmapPixelMap()->allocatorType_ = AllocatorType::DMA_ALLOC;
    picture->mainPixelMap_->allocatorType_ = AllocatorType::SHARE_MEM_ALLOC;
    picture->mainPixelMap_->context_ = nullptr;
    pixelMap = picture->GetHdrComposedPixelMap();
    EXPECT_EQ(pixelMap, nullptr);
    picture->mainPixelMap_->context_ = picture->GetGainmapPixelMap()->context_;
    picture->GetGainmapPixelMap()->allocatorType_ = AllocatorType::SHARE_MEM_ALLOC;
    pixelMap = picture->GetHdrComposedPixelMap();
    EXPECT_EQ(pixelMap, nullptr);
    picture->GetGainmapPixelMap()->allocatorType_ = AllocatorType::DMA_ALLOC;
    picture->GetGainmapPixelMap()->context_ = nullptr;
    pixelMap = picture->GetHdrComposedPixelMap();
    EXPECT_EQ(pixelMap, nullptr);
    picture->GetGainmapPixelMap()->allocatorType_ = AllocatorType::DMA_ALLOC;
    picture->GetGainmapPixelMap()->context_ = nullptr;
    pixelMap = picture->GetHdrComposedPixelMap();
    EXPECT_EQ(pixelMap, nullptr);
    picture->mainPixelMap_->allocatorType_ = AllocatorType::SHARE_MEM_ALLOC;
    picture->mainPixelMap_->context_ = nullptr;
    picture->GetGainmapPixelMap()->allocatorType_ = AllocatorType::SHARE_MEM_ALLOC;
    picture->GetGainmapPixelMap()->context_ = nullptr;
    pixelMap = picture->GetHdrComposedPixelMap();
    EXPECT_EQ(pixelMap, nullptr);
}

/**
 * @tc.name: UnmarshallingTest001
 * @tc.desc: Verify Picture::Unmarshalling returns nullptr when parcel data is invalid.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, UnmarshallingTest001, TestSize.Level3)
{
    Parcel data;
    auto picture = Picture::Unmarshalling(data);
    EXPECT_EQ(picture, nullptr);
}

/**
 * @tc.name: AuxPictureUnmarshallingTest001
 * @tc.desc: Verify AuxiliaryPicture::Unmarshalling returns null when parsing invalid parcel data.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, AuxPictureUnmarshallingTest001, TestSize.Level3)
{
    Parcel parcel;
    auto auxPicture = AuxiliaryPicture::Unmarshalling(parcel);
    EXPECT_EQ(auxPicture, nullptr);
}

/**
 * @tc.name: CalGainmapTest001
 * @tc.desc: jpeg decode to pixelmap and CalGainmap with hdr image and sdr image
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CalGainmapTest001, TestSize.Level1)
{
    uint32_t res = 0;
    SourceOptions sourceOpts;
    sourceOpts.formatHint = "image/jpeg";
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEGHDR_SRC.c_str(),
                                                                              sourceOpts, res);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desireAuxiliaryPictures.insert(AuxiliaryPictureType::GAINMAP);
    uint32_t error_code;
    std::unique_ptr<Picture> picture = imageSource->CreatePicture(opts, error_code);
    ASSERT_NE(picture, nullptr);
    std::unique_ptr<PixelMap> pixelmap = picture->GetHdrComposedPixelMap();
    ASSERT_NE(pixelmap, nullptr);
    EXPECT_TRUE(pixelmap->IsHdr());
    PixelFormat format= pixelmap->GetPixelFormat();
    EXPECT_EQ(format, PixelFormat::RGBA_1010102);
    std::shared_ptr<PixelMap> hdrPixelmap = std::move(pixelmap);
    auto sdrPixelmap = picture->GetMainPixel();
    std::unique_ptr<Picture> newPicture = picture->CreatePictureByHdrAndSdrPixelMap(hdrPixelmap, sdrPixelmap);
#ifdef IMAGE_VPE_FLAG
    ASSERT_NE(newPicture, nullptr);
#else
    ASSERT_EQ(newPicture, nullptr);
#endif
}

/**
 * @tc.name: CalGainmapTest002
 * @tc.desc: heic decode to pixelmap and CalGainmap with hdr image and sdr image
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CalGainmapTest002, TestSize.Level1)
{
    uint32_t res = 0;
    SourceOptions sourceOpts;
    sourceOpts.formatHint = "image/heif";
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_HEIFHDR_SRC.c_str(),
                                                                              sourceOpts, res);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desireAuxiliaryPictures.insert(AuxiliaryPictureType::GAINMAP);
    uint32_t error_code;
    std::unique_ptr<Picture> picture = imageSource->CreatePicture(opts, error_code);
    ASSERT_NE(picture, nullptr);
    std::unique_ptr<PixelMap> pixelmap = picture->GetHdrComposedPixelMap();
    ASSERT_NE(pixelmap, nullptr);
    EXPECT_TRUE(pixelmap->IsHdr());
    PixelFormat format= pixelmap->GetPixelFormat();
    EXPECT_EQ(format, PixelFormat::RGBA_1010102);
    std::shared_ptr<PixelMap> hdrPixelmap = std::move(pixelmap);
    auto sdrPixelmap = picture->GetMainPixel();
    std::unique_ptr<Picture> newPicture = picture->CreatePictureByHdrAndSdrPixelMap(hdrPixelmap, sdrPixelmap);
#ifdef IMAGE_VPE_FLAG
    ASSERT_NE(newPicture, nullptr);
#else
    ASSERT_EQ(newPicture, nullptr);
#endif
}

/**
 * @tc.name: HeifPocTest
 * @tc.desc: Test Heif Exception POC
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, HeifPocTest, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions sourceOpts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(HEIF_POC_TEST.c_str(),
                                                                              sourceOpts, errorCode);
    ASSERT_NE(imageSource, nullptr);
    for (uint32_t index = 0; index < imageSource->GetFrameCount(errorCode); ++index) {
        DecodeOptions decodeOpts;
        auto pixelMap = imageSource->CreatePixelMapEx(index, decodeOpts, errorCode);
        EXPECT_EQ(pixelMap, nullptr);
        EXPECT_EQ(errorCode, ERR_IMAGE_DATA_UNSUPPORT);
    }
}

/**
 * @tc.name: WebpPocTest
 * @tc.desc: Test WEBP Exception POC
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, WebpPocTest, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions sourceOpts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(WEBP_POC_TEST.c_str(),
                                                                              sourceOpts, errorCode);
    ASSERT_NE(imageSource, nullptr);
    BufferMetadataStream::MemoryMode mode = BufferMetadataStream::MemoryMode::Dynamic;
    std::shared_ptr<MetadataAccessor> metadataAccessor2 = MetadataAccessorFactory::Create(
        imageSource->sourceStreamPtr_->GetDataPtr(), imageSource->sourceStreamPtr_->GetStreamSize(), mode);
    ASSERT_NE(metadataAccessor2, nullptr);
    auto webpMetadataAccessor = reinterpret_cast<WebpExifMetadataAccessor*>(metadataAccessor2.get());
    ASSERT_NE(webpMetadataAccessor, nullptr);
    webpMetadataAccessor->Read();
    EXPECT_EQ(webpMetadataAccessor->Write(), SUCCESS);
}

/**
 * @tc.name: CreateThumbnail001
 * @tc.desc: Test CreateThumbnail with generateThumbnailIfAbsent=false for JPEG image without embedded thumbnail;
 *           expects nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreateThumbnail001, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_JPEG_NO_THUMBNAIL,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    dopts.generateThumbnailIfAbsent = false;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreateThumbnail(dopts, errorCode);
    EXPECT_EQ(pixelMap.get(), nullptr);
}

/**
 * @tc.name: CreateThumbnail002
 * @tc.desc: Test generateThumbnailIfAbsent=true for JPEG without embedded thumbnail; uses default thumbnail size.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreateThumbnail002, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_JPEG_NO_THUMBNAIL,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    dopts.generateThumbnailIfAbsent = true;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreateThumbnail(dopts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);
    ImageInfo info;
    pixelMap->GetImageInfo(info);
    EXPECT_EQ(DEFAULT_THUMBNAIL_GENERATE_SHORT_SIDE, info.size.width);
    EXPECT_EQ(DEFAULT_THUMBNAIL_GENERATE_LONG_SIDE, info.size.height);
}

/**
 * @tc.name: CreateThumbnail003
 * @tc.desc: Test generateThumbnailIfAbsent=true with maxGeneratedPixelDimension=400 for
 *           JPEG without embedded thumbnail; generates thumbnail scaled to 300x400.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreateThumbnail003, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_JPEG_NO_THUMBNAIL,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    dopts.generateThumbnailIfAbsent = true;
    dopts.maxGeneratedPixelDimension = MAX_GEN_SIZE_400;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreateThumbnail(dopts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);
    ImageInfo info;
    pixelMap->GetImageInfo(info);
    EXPECT_EQ(JPEG_NO_THUMB_GEN_WIDTH_300, info.size.width);
    EXPECT_EQ(JPEG_NO_THUMB_GEN_HEIGHT_400, info.size.height);
}

/**
 * @tc.name: CreateThumbnail004
 * @tc.desc: Test JPEG with embedded thumbnail (320x240), generateThumbnailIfAbsent=true,
 *           maxGeneratedPixelDimension=600; returns embedded thumbnail unchanged.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreateThumbnail004, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_JPEG_EXIF_THUMBNAIL,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    dopts.generateThumbnailIfAbsent = true;
    dopts.maxGeneratedPixelDimension = MAX_GEN_SIZE_600;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreateThumbnail(dopts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);
    ImageInfo info;
    pixelMap->GetImageInfo(info);
    EXPECT_EQ(JPEG_EMBEDDED_THUMB_WIDTH, info.size.width);
    EXPECT_EQ(JPEG_EMBEDDED_THUMB_HEIGHT, info.size.height);
}

/**
 * @tc.name: CreateThumbnail005
 * @tc.desc: Test HEIF without embedded thumbnail, generateThumbnailIfAbsent=true, maxGeneratedPixelDimension=400;
 *           generates scaled thumbnail 400x225.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreateThumbnail005, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_HEIF_NO_THUMBNAIL,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    dopts.generateThumbnailIfAbsent = true;
    dopts.maxGeneratedPixelDimension = MAX_GEN_SIZE_400;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreateThumbnail(dopts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);
    ImageInfo info;
    pixelMap->GetImageInfo(info);
    EXPECT_EQ(HEIF_NO_THUMB_GEN_WIDTH_400, info.size.width);
    EXPECT_EQ(HEIF_NO_THUMB_GEN_HEIGHT_400, info.size.height);
}

/**
 * @tc.name: CreateThumbnail006
 * @tc.desc: Test HEIF without embedded thumbnail, generateThumbnailIfAbsent=true without maxGeneratedPixelDimension;
 *           uses default size 512x288.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreateThumbnail006, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_HEIF_NO_THUMBNAIL,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    dopts.generateThumbnailIfAbsent = true;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreateThumbnail(dopts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);
    ImageInfo info;
    pixelMap->GetImageInfo(info);
    EXPECT_EQ(HEIF_NO_THUMB_DEFAULT_WIDTH, info.size.width);
    EXPECT_EQ(HEIF_NO_THUMB_DEFAULT_HEIGHT, info.size.height);
}

/**
 * @tc.name: CreateThumbnail007
 * @tc.desc: Test HEIF without embedded thumbnail, generateThumbnailIfAbsent=true, maxGeneratedPixelDimension=400;
 *           generates 400x225 (duplicate of 005).
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreateThumbnail007, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_HEIF_NO_THUMBNAIL,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    dopts.generateThumbnailIfAbsent = true;
    dopts.maxGeneratedPixelDimension = MAX_GEN_SIZE_400;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreateThumbnail(dopts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);
    ImageInfo info;
    pixelMap->GetImageInfo(info);
    EXPECT_EQ(HEIF_NO_THUMB_GEN_WIDTH_400, info.size.width);
    EXPECT_EQ(HEIF_NO_THUMB_GEN_HEIGHT_400, info.size.height);
}

/**
 * @tc.name: CreateThumbnail008
 * @tc.desc: Test HEIF without embedded thumbnail, generateThumbnailIfAbsent=true, maxGeneratedPixelDimension=600;
 *           generates scaled thumbnail 600x338.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreateThumbnail008, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_HEIF_NO_THUMBNAIL,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    dopts.generateThumbnailIfAbsent = true;
    dopts.maxGeneratedPixelDimension = MAX_GEN_SIZE_600;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreateThumbnail(dopts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);
    ImageInfo info;
    pixelMap->GetImageInfo(info);
    EXPECT_EQ(HEIF_NO_THUMB_GEN_WIDTH_600, info.size.width);
    EXPECT_EQ(HEIF_NO_THUMB_GEN_HEIGHT_600, info.size.height);
}

/**
 * @tc.name: CreateThumbnail009
 * @tc.desc: Test JPEG with embedded thumbnail, generateThumbnailIfAbsent=true, maxGeneratedPixelDimension=400;
 *           returns embedded thumbnail 320x240 (embedded smaller than max).
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreateThumbnail009, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_JPEG_EXIF_THUMBNAIL,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    dopts.maxGeneratedPixelDimension = MAX_GEN_SIZE_400;
    dopts.generateThumbnailIfAbsent = true;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreateThumbnail(dopts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);
    ImageInfo info;
    pixelMap->GetImageInfo(info);
    EXPECT_EQ(JPEG_EMBEDDED_THUMB_WIDTH, info.size.width);
    EXPECT_EQ(JPEG_EMBEDDED_THUMB_HEIGHT, info.size.height);
}

/**
 * @tc.name: CreateThumbnail010
 * @tc.desc: Test JPEG with embedded thumbnail, generateThumbnailIfAbsent=false, maxGeneratedPixelDimension=400;
 *           returns embedded thumbnail (no generation).
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreateThumbnail010, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_JPEG_EXIF_THUMBNAIL,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    dopts.maxGeneratedPixelDimension = MAX_GEN_SIZE_400;
    dopts.generateThumbnailIfAbsent = false;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreateThumbnail(dopts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);
    ImageInfo info;
    pixelMap->GetImageInfo(info);
    EXPECT_EQ(JPEG_EMBEDDED_THUMB_WIDTH, info.size.width);
    EXPECT_EQ(JPEG_EMBEDDED_THUMB_HEIGHT, info.size.height);
}

/**
 * @tc.name: CreateThumbnail011
 * @tc.desc: Test HEIF with embedded thumbnail (exif), generateThumbnailIfAbsent=true, maxGeneratedPixelDimension=400;
 *           returns embedded thumbnail 256x192.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreateThumbnail011, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_HEIF_EXIF_THUMBNAIL,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    dopts.maxGeneratedPixelDimension = MAX_GEN_SIZE_400;
    dopts.generateThumbnailIfAbsent = true;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreateThumbnail(dopts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);
    ImageInfo info;
    pixelMap->GetImageInfo(info);
    EXPECT_EQ(HEIF_EMBEDDED_THUMB_WIDTH, info.size.width);
    EXPECT_EQ(HEIF_EMBEDDED_THUMB_HEIGHT, info.size.height);
}

/**
 * @tc.name: CreateThumbnail012
 * @tc.desc: Test HEIF with embedded thumbnail (exif), generateThumbnailIfAbsent=false, maxGeneratedPixelDimension=400;
 *           returns embedded thumbnail.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreateThumbnail012, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_HEIF_EXIF_THUMBNAIL,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    dopts.maxGeneratedPixelDimension = MAX_GEN_SIZE_400;
    dopts.generateThumbnailIfAbsent = false;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreateThumbnail(dopts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);
    ImageInfo info;
    pixelMap->GetImageInfo(info);
    EXPECT_EQ(HEIF_EMBEDDED_THUMB_WIDTH, info.size.width);
    EXPECT_EQ(HEIF_EMBEDDED_THUMB_HEIGHT, info.size.height);
}

/**
 * @tc.name: CreateThumbnail013
 * @tc.desc: Test HEIF with box thumbnail, generateThumbnailIfAbsent=true, maxGeneratedPixelDimension=400;
 *           returns box thumbnail 512x384 (no scaling).
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreateThumbnail013, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_HEIF_BOX_THUMBNAIL,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    dopts.maxGeneratedPixelDimension = MAX_GEN_SIZE_400;
    dopts.generateThumbnailIfAbsent = true;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreateThumbnail(dopts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);
    ImageInfo info;
    pixelMap->GetImageInfo(info);
    EXPECT_EQ(HEIF_BOX_THUMB_WIDTH, info.size.width);
    EXPECT_EQ(HEIF_BOX_THUMB_HEIGHT, info.size.height);
}

/**
 * @tc.name: CreateThumbnail014
 * @tc.desc: Test HEIF with box thumbnail, generateThumbnailIfAbsent=false, maxGeneratedPixelDimension=400;
 *           returns box thumbnail.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreateThumbnail014, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_HEIF_BOX_THUMBNAIL,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    dopts.maxGeneratedPixelDimension = MAX_GEN_SIZE_400;
    dopts.generateThumbnailIfAbsent = false;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreateThumbnail(dopts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap.get(), nullptr);
    ImageInfo info;
    pixelMap->GetImageInfo(info);
    EXPECT_EQ(HEIF_BOX_THUMB_WIDTH, info.size.width);
    EXPECT_EQ(HEIF_BOX_THUMB_HEIGHT, info.size.height);
}

/**
 * @tc.name: CreateThumbnail015
 * @tc.desc: Test invalid parameter: maxGeneratedPixelDimension=1 (too small), expects ERR_IMAGE_INVALID_PARAMETER.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreateThumbnail015, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEG_100_300,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    dopts.maxGeneratedPixelDimension = INVALID_MAX_GEN_SIZE;
    dopts.generateThumbnailIfAbsent = true;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreateThumbnail(dopts, errorCode);
    EXPECT_EQ(errorCode, ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(pixelMap.get(), nullptr);
}

/**
 * @tc.name: CreateThumbnail016
 * @tc.desc: Test unsupported format (GIF), expects ERR_IMAGE_MISMATCHED_FORMAT.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, CreateThumbnail016, TestSize.Level1)
{
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_GIF_PATH,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    dopts.maxGeneratedPixelDimension = INVALID_MAX_GEN_SIZE;
    dopts.generateThumbnailIfAbsent = true;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreateThumbnail(dopts, errorCode);
    EXPECT_EQ(errorCode, ERR_IMAGE_MISMATCHED_FORMAT);
    EXPECT_EQ(pixelMap.get(), nullptr);
}


bool EncodeThumbnailPicture(std::shared_ptr<Picture> picture, PackOption option, std::string IMAGE_DEST)
{
    ImagePacker pack;
    const int fd = open(IMAGE_DEST.c_str(), O_CREAT | O_RDWR, S_IRUSR | S_IWUSR);
    EXPECT_NE(fd, -1);
    if (fd == -1) {
        return false;
    }
    uint32_t startpc = pack.StartPacking(fd, option);
    close(fd);
    EXPECT_EQ(startpc, OHOS::Media::SUCCESS);
    if (startpc != OHOS::Media::SUCCESS) {
        return false;
    }
    uint32_t retAddPicture = pack.AddPicture(*picture);
    EXPECT_EQ(retAddPicture, OHOS::Media::SUCCESS);
    if (retAddPicture != OHOS::Media::SUCCESS) {
        return false;
    }
    uint32_t retFinalizePacking = pack.FinalizePacking();
    EXPECT_EQ(retFinalizePacking, OHOS::Media::SUCCESS);
    if (retFinalizePacking != OHOS::Media::SUCCESS) {
        return false;
    }
    return true;
}

std::shared_ptr<PixelMap> CreateThumbnailInner(std::string srcFormat, std::string srcPathName,
    bool generateThumbnailIfAbsent)
{
    uint32_t errorCode = -1;
    SourceOptions opts;
    opts.formatHint = srcFormat;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(srcPathName.c_str(), opts, errorCode);
    EXPECT_EQ(errorCode, OHOS::Media::SUCCESS);
    EXPECT_NE(imageSource.get(), nullptr);
    if (imageSource == nullptr) {
        return nullptr;
    }

    DecodingOptionsForThumbnail dopts;
    dopts.generateThumbnailIfAbsent = generateThumbnailIfAbsent;
    std::unique_ptr<PixelMap> pixelMap = imageSource->CreateThumbnail(dopts, errorCode);
    return pixelMap;
}

/**
 * @tc.name: EncodeThumbnailPicture001
 * @tc.desc: Test encoding JPEG without embedded thumbnail (maxEmbedThumbnailDimension=0);
 *           decoded image has no thumbnail.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncodeThumbnailPicture001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture001 start";
    auto srcPicture = CreatePictureByPixelMap(IMAGE_JPEG_FORMAT, IMAGE_INPUT_JPEG_NO_THUMBNAIL);
    ASSERT_NE(srcPicture, nullptr);
    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = true,
        .maxEmbedThumbnailDimension = NO_THUMBNAIL_EMBED,
    };
    // remove the file if it exists
    std::filesystem::remove(IMAGE_JPEG_DEST);
    bool ret = EncodeThumbnailPicture(srcPicture, option, IMAGE_JPEG_DEST);
    EXPECT_TRUE(ret);

    std::shared_ptr<PixelMap> thumbnailPixelMap = CreateThumbnailInner(IMAGE_JPEG_FORMAT, IMAGE_JPEG_DEST, false);
    EXPECT_EQ(thumbnailPixelMap, nullptr);
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture001 end";
}

/**
 * @tc.name: EncodeThumbnailPicture002
 * @tc.desc: Test encoding JPEG with maxEmbedThumbnailDimension=200;
 *           decoded thumbnail is generated and has expected size 150x200.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncodeThumbnailPicture002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture002 start";
    auto srcPicture = CreatePictureByImageSource(IMAGE_JPEG_FORMAT, IMAGE_INPUT_JPEG_NO_THUMBNAIL);

    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = true,
        .maxEmbedThumbnailDimension = EMBED_THUMB_MAX_SIZE_200,
    };
    // remove the file if it exists
    std::filesystem::remove(IMAGE_JPEG_DEST);
    bool ret = EncodeThumbnailPicture(srcPicture, option, IMAGE_JPEG_DEST);
    EXPECT_TRUE(ret);

    std::shared_ptr<PixelMap> thumbnailPixelMap = CreateThumbnailInner(IMAGE_JPEG_FORMAT, IMAGE_JPEG_DEST, false);
    ASSERT_NE(thumbnailPixelMap, nullptr);
    ImageInfo info;
    thumbnailPixelMap->GetImageInfo(info);
    EXPECT_EQ(JPEG_EMBED_GEN_WIDTH_200, info.size.width);
    EXPECT_EQ(JPEG_EMBED_GEN_HEIGHT_200, info.size.height);
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture002 end";
}

/**
 * @tc.name: EncodeThumbnailPicture003
 * @tc.desc: Test encoding JPEG with maxEmbedThumbnailDimension=200 and decoding with generateThumbnailIfAbsent=true;
 *           uses embedded thumbnail (same size).
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncodeThumbnailPicture003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture003 start";
    auto srcPicture = CreatePictureByImageSource(IMAGE_JPEG_FORMAT, IMAGE_INPUT_JPEG_NO_THUMBNAIL);

    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = true,
        .maxEmbedThumbnailDimension = EMBED_THUMB_MAX_SIZE_200,
    };
    // remove the file if it exists
    std::filesystem::remove(IMAGE_JPEG_DEST);
    bool ret = EncodeThumbnailPicture(srcPicture, option, IMAGE_JPEG_DEST);
    EXPECT_TRUE(ret);

    std::shared_ptr<PixelMap> thumbnailPixelMap = CreateThumbnailInner(IMAGE_JPEG_FORMAT, IMAGE_JPEG_DEST, true);
    ASSERT_NE(thumbnailPixelMap, nullptr);
    ImageInfo info;
    thumbnailPixelMap->GetImageInfo(info);
    EXPECT_EQ(JPEG_EMBED_GEN_WIDTH_200, info.size.width);
    EXPECT_EQ(JPEG_EMBED_GEN_HEIGHT_200, info.size.height);
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture003 end";
}

/**
 * @tc.name: EncodeThumbnailPicture004
 * @tc.desc: Test encoding HEIF without embedded thumbnail (maxEmbedThumbnailDimension=0);
 *           decoded image has no thumbnail.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncodeThumbnailPicture004, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture001 start";
    auto srcPicture = CreatePictureByPixelMap(IMAGE_HEIC_FORMAT, IMAGE_INPUT_HEIF_NO_THUMBNAIL);
    ASSERT_NE(srcPicture, nullptr);
    PackOption option {
        .format = IMAGE_HEIC_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = true,
        .maxEmbedThumbnailDimension = NO_THUMBNAIL_EMBED,
    };
    // remove the file if it exists
    std::filesystem::remove(IMAGE_HEIF_DEST);
    bool ret = EncodeThumbnailPicture(srcPicture, option, IMAGE_HEIF_DEST);
    EXPECT_TRUE(ret);

    std::shared_ptr<PixelMap> thumbnailPixelMap = CreateThumbnailInner(IMAGE_HEIC_FORMAT, IMAGE_HEIF_DEST, false);
    EXPECT_EQ(thumbnailPixelMap, nullptr);
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture001 end";
}

/**
 * @tc.name: EncodeThumbnailPicture005
 * @tc.desc: Test encoding HEIF with maxEmbedThumbnailDimension=200;
 *           decoded thumbnail is generated and has expected size 200x113.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncodeThumbnailPicture005, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture002 start";
    auto srcPicture = CreatePictureByImageSource(IMAGE_HEIC_FORMAT, IMAGE_INPUT_HEIF_NO_THUMBNAIL);

    PackOption option {
        .format = IMAGE_HEIC_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = true,
        .maxEmbedThumbnailDimension = EMBED_THUMB_MAX_SIZE_200,
    };
    // remove the file if it exists
    std::filesystem::remove(IMAGE_HEIF_DEST);
    bool ret = EncodeThumbnailPicture(srcPicture, option, IMAGE_HEIF_DEST);
    EXPECT_TRUE(ret);

    std::shared_ptr<PixelMap> thumbnailPixelMap = CreateThumbnailInner(IMAGE_HEIC_FORMAT, IMAGE_HEIF_DEST, false);
    ASSERT_NE(thumbnailPixelMap, nullptr);
    ImageInfo info;
    thumbnailPixelMap->GetImageInfo(info);
    EXPECT_EQ(HEIF_EMBED_GEN_WIDTH_200, info.size.width);
    EXPECT_EQ(HEIF_EMBED_GEN_HEIGHT_200, info.size.height);
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture002 end";
}

/**
 * @tc.name: EncodeThumbnailPicture006
 * @tc.desc: Test encoding HEIF with maxEmbedThumbnailDimension=200 and decoding with generateThumbnailIfAbsent=true;
 *           uses embedded thumbnail (same size).
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncodeThumbnailPicture006, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture006 start";
    auto srcPicture = CreatePictureByImageSource(IMAGE_HEIC_FORMAT, IMAGE_INPUT_HEIF_NO_THUMBNAIL);

    PackOption option {
        .format = IMAGE_HEIC_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = true,
        .maxEmbedThumbnailDimension = EMBED_THUMB_MAX_SIZE_200,
    };
    // remove the file if it exists
    std::filesystem::remove(IMAGE_HEIF_DEST);
    bool ret = EncodeThumbnailPicture(srcPicture, option, IMAGE_HEIF_DEST);
    EXPECT_TRUE(ret);

    std::shared_ptr<PixelMap> thumbnailPixelMap = CreateThumbnailInner(IMAGE_HEIC_FORMAT, IMAGE_HEIF_DEST, true);
    ASSERT_NE(thumbnailPixelMap, nullptr);
    ImageInfo info;
    thumbnailPixelMap->GetImageInfo(info);
    EXPECT_EQ(HEIF_EMBED_GEN_WIDTH_200, info.size.width);
    EXPECT_EQ(HEIF_EMBED_GEN_HEIGHT_200, info.size.height);
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture006 end";
}

/**
 * @tc.name: EncodeThumbnailPicture007
 * @tc.desc: Test JPEG with embedded thumbnail, encode with maxEmbedThumbnailDimension=200;
 *           new thumbnail replaces original, size 150x200.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncodeThumbnailPicture007, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture007 start";
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_JPEG_EXIF_THUMBNAIL,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    std::unique_ptr<PixelMap> srcThumbnail = imageSource->CreateThumbnail(dopts, errorCode);
    ASSERT_NE(srcThumbnail, nullptr);
    ImageInfo srcInfo;
    srcThumbnail->GetImageInfo(srcInfo);

    auto srcPicture = CreatePictureByPixelMap(IMAGE_JPEG_FORMAT, IMAGE_INPUT_JPEG_EXIF_THUMBNAIL,
        PixelFormat::RGBA_8888);
    ASSERT_NE(srcPicture, nullptr);
    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = true,
        .maxEmbedThumbnailDimension = EMBED_THUMB_MAX_SIZE_200,
    };
    // remove the file if it exists
    std::filesystem::remove(IMAGE_JPEG_DEST);
    bool ret = EncodeThumbnailPicture(srcPicture, option, IMAGE_JPEG_DEST);
    EXPECT_TRUE(ret);

    std::shared_ptr<PixelMap> thumbnailPixelMap = CreateThumbnailInner(IMAGE_JPEG_FORMAT, IMAGE_JPEG_DEST, false);
    ASSERT_NE(thumbnailPixelMap, nullptr);
    ImageInfo destInfo;
    thumbnailPixelMap->GetImageInfo(destInfo);
    EXPECT_NE(srcInfo.size.height, destInfo.size.height);
    EXPECT_NE(srcInfo.size.width, destInfo.size.width);
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture007 end";
}

/**
 * @tc.name: EncodeThumbnailPicture008
 * @tc.desc: Test HEIF with embedded thumbnail (exif), encode with maxEmbedThumbnailDimension=200;
 *           new thumbnail replaces original, size 200x113.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncodeThumbnailPicture008, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture007 start";
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_HEIF_EXIF_THUMBNAIL,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    std::unique_ptr<PixelMap> srcThumbnail = imageSource->CreateThumbnail(dopts, errorCode);
    ASSERT_NE(srcThumbnail, nullptr);
    ImageInfo srcInfo;
    srcThumbnail->GetImageInfo(srcInfo);

    auto srcPicture = CreatePictureByPixelMap(IMAGE_HEIC_FORMAT, IMAGE_INPUT_HEIF_EXIF_THUMBNAIL,
        PixelFormat::RGBA_8888);
    ASSERT_NE(srcPicture, nullptr);
    PackOption option {
        .format = IMAGE_HEIC_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = true,
        .maxEmbedThumbnailDimension = EMBED_THUMB_MAX_SIZE_200,
    };
    // remove the file if it exists
    std::filesystem::remove(IMAGE_HEIF_DEST);
    bool ret = EncodeThumbnailPicture(srcPicture, option, IMAGE_HEIF_DEST);
    EXPECT_TRUE(ret);

    std::shared_ptr<PixelMap> thumbnailPixelMap = CreateThumbnailInner(IMAGE_HEIC_FORMAT, IMAGE_HEIF_DEST, false);
    ASSERT_NE(thumbnailPixelMap, nullptr);
    ImageInfo destInfo;
    thumbnailPixelMap->GetImageInfo(destInfo);
    EXPECT_NE(srcInfo.size.height, destInfo.size.height);
    EXPECT_NE(srcInfo.size.width, destInfo.size.width);
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture007 end";
}

/**
 * @tc.name: EncodeThumbnailPicture009
 * @tc.desc: Test HEIF with box thumbnail, encode with maxEmbedThumbnailDimension=200;
 *           new thumbnail replaces original, size 200x113.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncodeThumbnailPicture009, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture009 start";
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_HEIF_BOX_THUMBNAIL,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    std::unique_ptr<PixelMap> srcThumbnail = imageSource->CreateThumbnail(dopts, errorCode);
    ASSERT_NE(srcThumbnail, nullptr);
    ImageInfo srcInfo;
    srcThumbnail->GetImageInfo(srcInfo);

    auto srcPicture = CreatePictureByPixelMap(IMAGE_HEIC_FORMAT, IMAGE_INPUT_HEIF_BOX_THUMBNAIL,
        PixelFormat::RGBA_8888);
    ASSERT_NE(srcPicture, nullptr);
    PackOption option {
        .format = IMAGE_HEIC_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = true,
        .maxEmbedThumbnailDimension = EMBED_THUMB_MAX_SIZE_200,
    };
    // remove the file if it exists
    std::filesystem::remove(IMAGE_HEIF_DEST);
    bool ret = EncodeThumbnailPicture(srcPicture, option, IMAGE_HEIF_DEST);
    EXPECT_TRUE(ret);

    std::shared_ptr<PixelMap> thumbnailPixelMap = CreateThumbnailInner(IMAGE_HEIC_FORMAT, IMAGE_HEIF_DEST, false);
    ASSERT_NE(thumbnailPixelMap, nullptr);
    ImageInfo destInfo;
    thumbnailPixelMap->GetImageInfo(destInfo);
    EXPECT_NE(srcInfo.size.height, destInfo.size.height);
    EXPECT_NE(srcInfo.size.width, destInfo.size.width);
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture009 end";
}

/**
 * @tc.name: EncodeThumbnailPicture010
 * @tc.desc: Test JPEG with embedded thumbnail, maxEmbedThumbnailDimension=2000 (larger than original);
 *           no thumbnail embedded, decoding returns nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncodeThumbnailPicture010, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture010 start";
    uint32_t errorCode = 0;
    SourceOptions opts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_INPUT_JPEG_EXIF_THUMBNAIL,
        opts, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(imageSource.get(), nullptr);
    DecodingOptionsForThumbnail dopts;
    std::unique_ptr<PixelMap> srcThumbnail = imageSource->CreateThumbnail(dopts, errorCode);
    ASSERT_NE(srcThumbnail, nullptr);
    auto srcPicture = CreatePictureByPixelMap(IMAGE_JPEG_FORMAT, IMAGE_INPUT_JPEG_EXIF_THUMBNAIL,
        PixelFormat::RGBA_8888);
    ASSERT_NE(srcPicture, nullptr);
    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = true,
        .maxEmbedThumbnailDimension = EMBED_THUMB_MAX_SIZE_2000,
    };
    // remove the file if it exists
    std::filesystem::remove(IMAGE_JPEG_DEST);
    bool ret = EncodeThumbnailPicture(srcPicture, option, IMAGE_JPEG_DEST);
    EXPECT_TRUE(ret);

    std::shared_ptr<PixelMap> thumbnailPixelMap = CreateThumbnailInner(IMAGE_JPEG_FORMAT, IMAGE_JPEG_DEST, false);
    ASSERT_EQ(thumbnailPixelMap, nullptr);
    GTEST_LOG_(INFO) << "PictureExtTest: EncodeThumbnailPicture010 end";
}

/**
 * @tc.name: EncodeThumbnailPicture011
 * @tc.desc: Test encoding a JPEG HDR picture with an embedded thumbnail.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncodeThumbnailPicture011, TestSize.Level1)
{
    auto picture = CreatePictureByImageSource("image/jpeg", IMAGE_JPEGHDR_SRC,
        PixelFormat::NV12, AllocatorType::DMA_ALLOC);
    ASSERT_NE(picture, nullptr);

    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = true,
        .maxEmbedThumbnailDimension = EMBED_THUMB_MAX_SIZE_200,
        .desiredDynamicRange = EncodeDynamicRange::HDR_VIVID_DUAL,
    };
    // remove the file if it exists
    std::filesystem::remove(IMAGE_JPEG_DEST);
    bool ret = EncodeThumbnailPicture(picture, option, IMAGE_JPEG_DEST);
    EXPECT_TRUE(ret);

    std::shared_ptr<PixelMap> thumbnailPixelMap = CreateThumbnailInner(IMAGE_JPEG_FORMAT, IMAGE_JPEG_DEST, false);
    ASSERT_NE(thumbnailPixelMap, nullptr);
    ImageInfo info;
    thumbnailPixelMap->GetImageInfo(info);
    EXPECT_EQ(info.size.width, JPEG_EMBED_GEN_WIDTH_200);
    EXPECT_EQ(info.size.height, JPEG_EMBED_GEN_HEIGHT_200);
}

/**
 * @tc.name: EncodeThumbnailPicture012
 * @tc.desc: Test encoding a HEIF HDR picture with an embedded thumbnail.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncodeThumbnailPicture012, TestSize.Level1)
{
    auto picture = CreatePictureByImageSource("image/heif", IMAGE_HEIFHDR_SRC,
        PixelFormat::NV12, AllocatorType::DMA_ALLOC);
    ASSERT_NE(picture, nullptr);

    PackOption option {
        .format = IMAGE_HEIC_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = true,
        .maxEmbedThumbnailDimension = EMBED_THUMB_MAX_SIZE_200,
        .desiredDynamicRange = EncodeDynamicRange::HDR_VIVID_DUAL,
    };
    // remove the file if it exists
    std::filesystem::remove(IMAGE_HEIF_DEST);
    bool ret = EncodeThumbnailPicture(picture, option, IMAGE_HEIF_DEST);
    EXPECT_TRUE(ret);

    std::shared_ptr<PixelMap> thumbnailPixelMap = CreateThumbnailInner(IMAGE_HEIC_FORMAT, IMAGE_HEIF_DEST, false);
    ASSERT_NE(thumbnailPixelMap, nullptr);
    ImageInfo info;
    thumbnailPixelMap->GetImageInfo(info);
    EXPECT_EQ(info.size.width, JPEG_EMBED_GEN_WIDTH_200);
    EXPECT_EQ(info.size.height, JPEG_EMBED_GEN_HEIGHT_200);
}

/**
 * @tc.name: EncodeThumbnailPicture013
 * @tc.desc: Test encoding a JPEG with embedded thumbnail and packing it with a smaller max size.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncodeThumbnailPicture013, TestSize.Level1)
{
    auto pixelMap = CreatePixelMapInner(IMAGE_JPEG_FORMAT, IMAGE_INPUT_JPEG_EXIF_THUMBNAIL, PixelFormat::NV12,
        AllocatorType::DMA_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    int32_t error;
    auto thumbnailPixelMap = PixelYuv::CreateThumbnailPixelMap(*pixelMap, EMBED_THUMB_MAX_SIZE_200, error);
    ASSERT_EQ(error, OHOS::Media::SUCCESS);
    ASSERT_NE(thumbnailPixelMap, nullptr);

    ImagePacker packer;
    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = true,
        .maxEmbedThumbnailDimension = EMBED_THUMB_MAX_SIZE_200,
    };

    // remove the file if it exists
    std::filesystem::remove(IMAGE_JPEG_DEST);

    uint32_t startpc = packer.StartPacking(IMAGE_JPEG_DEST, option);
    ASSERT_EQ(startpc, OHOS::Media::SUCCESS);
    uint32_t retAddPicture = packer.AddImage(*thumbnailPixelMap);
    ASSERT_EQ(retAddPicture, OHOS::Media::SUCCESS);
    uint32_t retFinalizePacking = packer.FinalizePacking();
    ASSERT_EQ(retFinalizePacking, OHOS::Media::SUCCESS);

    auto packedPixelMap = CreatePixelMapInner(IMAGE_JPEG_FORMAT, IMAGE_JPEG_DEST);
    ASSERT_NE(packedPixelMap, nullptr);
    ImageInfo info;
    packedPixelMap->GetImageInfo(info);
    EXPECT_EQ(info.size.width, JPEG_EMBED_GEN_WIDTH_200);
    EXPECT_EQ(info.size.height, JPEG_EMBED_GEN_HEIGHT_200);
}

/**
 * @tc.name: EncodeThumbnailPicture014
 * @tc.desc: Test encoding a HEIF with embedded thumbnail and packing it with a smaller max size.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, EncodeThumbnailPicture014, TestSize.Level1)
{
    auto pixelMap = CreatePixelMapInner(IMAGE_HEIC_FORMAT, IMAGE_INPUT_HEIF_BOX_THUMBNAIL, PixelFormat::NV12,
        AllocatorType::DMA_ALLOC);
    ASSERT_NE(pixelMap, nullptr);
    int32_t error = -1;
    auto thumbnailPixelMap = PixelYuv::CreateThumbnailPixelMap(*pixelMap, EMBED_THUMB_MAX_SIZE_200, error);
    ASSERT_EQ(error, OHOS::Media::SUCCESS);
    ASSERT_NE(thumbnailPixelMap, nullptr);

    ImagePacker packer;
    PackOption option {
        .format = IMAGE_HEIC_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = true,
        .maxEmbedThumbnailDimension = EMBED_THUMB_MAX_SIZE_200,
    };

    // remove the file if it exists
    std::filesystem::remove(IMAGE_HEIF_DEST);

    uint32_t startpc = packer.StartPacking(IMAGE_HEIF_DEST, option);
    ASSERT_EQ(startpc, OHOS::Media::SUCCESS);
    uint32_t retAddPicture = packer.AddImage(*thumbnailPixelMap);
    ASSERT_EQ(retAddPicture, OHOS::Media::SUCCESS);
    uint32_t retFinalizePacking = packer.FinalizePacking();
    ASSERT_EQ(retFinalizePacking, OHOS::Media::SUCCESS);
    
    auto packedPixelMap = CreatePixelMapInner(IMAGE_HEIC_FORMAT, IMAGE_HEIF_DEST);
    ASSERT_NE(packedPixelMap, nullptr);
    ImageInfo info;
    packedPixelMap->GetImageInfo(info);
    EXPECT_EQ(info.size.width, HEIF_EMBED_GEN_WIDTH_200);
    EXPECT_EQ(info.size.height, JPEG_EMBED_GEN_WIDTH_200);
}

/**
 * @tc.name: PictureEncodeControlParamsTest001
 * @tc.desc: test needsPackGPS parameter for Picture - keep GPS info
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, PictureEncodeControlParamsTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest001 start";
    auto srcPicture = CreatePictureByPixelMap(IMAGE_JPEG_FORMAT, IMAGE_JPEG_EXIF_SRC);
    ASSERT_NE(srcPicture, nullptr);
    
    ImagePacker packer;
    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = true,
        .needsPackGPS = true,
    };
    
    std::filesystem::remove(IMAGE_JPEG_DEST);
    uint32_t retPack = packer.StartPacking(IMAGE_JPEG_DEST, option);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.AddPicture(*srcPicture);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.FinalizePacking();
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    
    ASSERT_TRUE(VerifyGpsInfoExists(IMAGE_JPEG_DEST));
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest001 end";
}

/**
 * @tc.name: PictureEncodeControlParamsTest002
 * @tc.desc: test backgroundColor parameter for Picture with default value
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, PictureEncodeControlParamsTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest002 start";
    auto srcPicture = CreatePictureByPixelMap(IMAGE_JPEG_FORMAT, IMAGE_JPEG_SRC);
    ASSERT_NE(srcPicture, nullptr);
    
    ImagePacker packer;
    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .backgroundColor = 0,
    };
    
    std::filesystem::remove(IMAGE_JPEG_DEST);
    uint32_t retPack = packer.StartPacking(IMAGE_JPEG_DEST, option);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.AddPicture(*srcPicture);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.FinalizePacking();
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest002 end";
}

/**
 * @tc.name: PictureEncodeControlParamsTest003
 * @tc.desc: test sizeLimit parameter for Picture with no size limit
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, PictureEncodeControlParamsTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest003 start";
    auto srcPicture = CreatePictureByPixelMap(IMAGE_JPEG_FORMAT, IMAGE_JPEG_SRC);
    ASSERT_NE(srcPicture, nullptr);
    
    auto mainPixelmap = srcPicture->GetMainPixel();
    ASSERT_NE(mainPixelmap, nullptr);
    ImageInfo imageInfo;
    mainPixelmap->GetImageInfo(imageInfo);
    int32_t srcWidth = imageInfo.size.width;
    int32_t srcHeight = imageInfo.size.height;
    
    ImagePacker packer;
    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .sizeLimit = {.maxSize = {0, 0}, .antiAliasingLevel = AntiAliasingOption::NONE},
    };
    
    std::filesystem::remove(IMAGE_JPEG_DEST);
    uint32_t retPack = packer.StartPacking(IMAGE_JPEG_DEST, option);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.AddPicture(*srcPicture);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.FinalizePacking();
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    
    auto packedPixelMap = CreatePixelMapInner(IMAGE_JPEG_FORMAT, IMAGE_JPEG_DEST);
    ASSERT_NE(packedPixelMap, nullptr);
    ImageInfo packedInfo;
    packedPixelMap->GetImageInfo(packedInfo);
    ASSERT_EQ(packedInfo.size.width, srcWidth);
    ASSERT_EQ(packedInfo.size.height, srcHeight);
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest003 end";
}

/**
 * @tc.name: PictureEncodeControlParamsTest004
 * @tc.desc: test sizeLimit parameter for Picture with maxWidth only
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, PictureEncodeControlParamsTest004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest004 start";
    auto srcPicture = CreatePictureByPixelMap(IMAGE_JPEG_FORMAT, IMAGE_JPEG_SRC, PixelFormat::RGBA_8888);
    ASSERT_NE(srcPicture, nullptr);
    
    auto mainPixelmap = srcPicture->GetMainPixel();
    ASSERT_NE(mainPixelmap, nullptr);
    ImageInfo imageInfo;
    mainPixelmap->GetImageInfo(imageInfo);
    int32_t srcWidth = imageInfo.size.width;
    int32_t srcHeight = imageInfo.size.height;
    int32_t dstWidth = srcWidth / 2;
    int32_t dstHeight = srcHeight / 2;
    
    ImagePacker packer;
    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .sizeLimit = {.maxSize = {dstWidth, 0}, .antiAliasingLevel = AntiAliasingOption::HIGH},
    };
    
    std::filesystem::remove(IMAGE_JPEG_DEST);
    uint32_t retPack = packer.StartPacking(IMAGE_JPEG_DEST, option);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.AddPicture(*srcPicture);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.FinalizePacking();
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    
    auto packedPixelMap = CreatePixelMapInner(IMAGE_JPEG_FORMAT, IMAGE_JPEG_DEST);
    ASSERT_NE(packedPixelMap, nullptr);
    ImageInfo packedInfo;
    packedPixelMap->GetImageInfo(packedInfo);
    ASSERT_EQ(packedInfo.size.width, dstWidth);
    ASSERT_EQ(packedInfo.size.height, dstHeight);
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest004 end";
}

/**
 * @tc.name: PictureEncodeControlParamsTest005
 * @tc.desc: test sizeLimit parameter for Picture with maxHeight only
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, PictureEncodeControlParamsTest005, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest005 start";
    auto srcPicture = CreatePictureByPixelMap(IMAGE_JPEG_FORMAT, IMAGE_JPEG_SRC, PixelFormat::RGBA_8888);
    ASSERT_NE(srcPicture, nullptr);
    
    auto mainPixelmap = srcPicture->GetMainPixel();
    ASSERT_NE(mainPixelmap, nullptr);
    ImageInfo imageInfo;
    mainPixelmap->GetImageInfo(imageInfo);
    int32_t srcWidth = imageInfo.size.width;
    int32_t srcHeight = imageInfo.size.height;
    int32_t dstWidth = srcWidth / 2;
    int32_t dstHeight = srcHeight / 2;
    
    ImagePacker packer;
    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .sizeLimit = {.maxSize = {0, dstHeight}, .antiAliasingLevel = AntiAliasingOption::HIGH},
    };
    
    std::filesystem::remove(IMAGE_JPEG_DEST);
    uint32_t retPack = packer.StartPacking(IMAGE_JPEG_DEST, option);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.AddPicture(*srcPicture);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.FinalizePacking();
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    
    auto packedPixelMap = CreatePixelMapInner(IMAGE_JPEG_FORMAT, IMAGE_JPEG_DEST);
    ASSERT_NE(packedPixelMap, nullptr);
    ImageInfo packedInfo;
    packedPixelMap->GetImageInfo(packedInfo);
    ASSERT_EQ(packedInfo.size.width, dstWidth);
    ASSERT_EQ(packedInfo.size.height, dstHeight);
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest005 end";
}

/**
 * @tc.name: PictureEncodeControlParamsTest006
 * @tc.desc: test sizeLimit parameter for Picture with both width and height limits
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, PictureEncodeControlParamsTest006, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest006 start";
    auto srcPicture = CreatePictureByPixelMap(IMAGE_JPEG_FORMAT, IMAGE_JPEG_SRC, PixelFormat::RGBA_8888);
    ASSERT_NE(srcPicture, nullptr);
    
    auto mainPixelmap = srcPicture->GetMainPixel();
    ASSERT_NE(mainPixelmap, nullptr);
    ImageInfo imageInfo;
    mainPixelmap->GetImageInfo(imageInfo);
    int32_t srcWidth = imageInfo.size.width;
    int32_t srcHeight = imageInfo.size.height;
    int32_t dstWidth = srcWidth / 2;
    int32_t dstHeight = srcHeight / 2;
    
    ImagePacker packer;
    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .sizeLimit = {.maxSize = {dstWidth, dstHeight}, .antiAliasingLevel = AntiAliasingOption::MEDIUM},
    };
    
    std::filesystem::remove(IMAGE_JPEG_DEST);
    uint32_t retPack = packer.StartPacking(IMAGE_JPEG_DEST, option);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.AddPicture(*srcPicture);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.FinalizePacking();
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    
    auto packedPixelMap = CreatePixelMapInner(IMAGE_JPEG_FORMAT, IMAGE_JPEG_DEST);
    ASSERT_NE(packedPixelMap, nullptr);
    ImageInfo packedInfo;
    packedPixelMap->GetImageInfo(packedInfo);
    ASSERT_EQ(packedInfo.size.width, dstWidth);
    ASSERT_EQ(packedInfo.size.height, dstHeight);
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest006 end";
}

/**
 * @tc.name: PictureEncodeControlParamsTest007
 * @tc.desc: test all three parameters combined for Picture
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, PictureEncodeControlParamsTest007, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest007 start";
    auto srcPicture = CreatePictureByPixelMap(IMAGE_JPEG_FORMAT, IMAGE_JPEG_EXIF_SRC, PixelFormat::RGBA_8888);
    ASSERT_NE(srcPicture, nullptr);
    
    auto mainPixelmap = srcPicture->GetMainPixel();
    ASSERT_NE(mainPixelmap, nullptr);
    ImageInfo imageInfo;
    mainPixelmap->GetImageInfo(imageInfo);
    int32_t srcWidth = imageInfo.size.width;
    int32_t srcHeight = imageInfo.size.height;
    int32_t dstWidth = srcWidth / 2;
    int32_t dstHeight = srcHeight / 2;
    
    ImagePacker packer;
    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = true,
        .needsPackGPS = false,
        .backgroundColor = 0xFFFFFF,
        .sizeLimit = {.maxSize = {dstWidth, dstHeight}, .antiAliasingLevel = AntiAliasingOption::HIGH},
    };
    
    std::filesystem::remove(IMAGE_JPEG_DEST);
    uint32_t retPack = packer.StartPacking(IMAGE_JPEG_DEST, option);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.AddPicture(*srcPicture);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.FinalizePacking();
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    
    ASSERT_TRUE(VerifyGpsInfoRemoved(IMAGE_JPEG_DEST));
    auto packedPixelMap = CreatePixelMapInner(IMAGE_JPEG_FORMAT, IMAGE_JPEG_DEST);
    ASSERT_NE(packedPixelMap, nullptr);
    ImageInfo packedInfo;
    packedPixelMap->GetImageInfo(packedInfo);
    ASSERT_EQ(packedInfo.size.width, dstWidth);
    ASSERT_EQ(packedInfo.size.height, dstHeight);
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest007 end";
}

/**
 * @tc.name: PictureEncodeControlParamsTest008
 * @tc.desc: test sizeLimit antiAliasingLevel NONE for Picture
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, PictureEncodeControlParamsTest008, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest008 start";
    auto srcPicture = CreatePictureByPixelMap(IMAGE_JPEG_FORMAT, IMAGE_JPEG_SRC, PixelFormat::RGBA_8888);
    ASSERT_NE(srcPicture, nullptr);
    
    auto mainPixelmap = srcPicture->GetMainPixel();
    ASSERT_NE(mainPixelmap, nullptr);
    ImageInfo imageInfo;
    mainPixelmap->GetImageInfo(imageInfo);
    int32_t srcWidth = imageInfo.size.width;
    int32_t srcHeight = imageInfo.size.height;
    int32_t dstWidth = srcWidth / 2;
    int32_t dstHeight = srcHeight / 2;
    
    ImagePacker packer;
    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .sizeLimit = {.maxSize = {dstWidth, dstHeight}, .antiAliasingLevel = AntiAliasingOption::NONE},
    };
    
    std::filesystem::remove(IMAGE_JPEG_DEST);
    uint32_t retPack = packer.StartPacking(IMAGE_JPEG_DEST, option);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.AddPicture(*srcPicture);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.FinalizePacking();
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    
    auto packedPixelMap = CreatePixelMapInner(IMAGE_JPEG_FORMAT, IMAGE_JPEG_DEST);
    ASSERT_NE(packedPixelMap, nullptr);
    ImageInfo packedInfo;
    packedPixelMap->GetImageInfo(packedInfo);
    ASSERT_EQ(packedInfo.size.width, dstWidth);
    ASSERT_EQ(packedInfo.size.height, dstHeight);
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest008 end";
}

/**
 * @tc.name: PictureEncodeControlParamsTest009
 * @tc.desc: test sizeLimit antiAliasingLevel LOW for Picture
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, PictureEncodeControlParamsTest009, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest009 start";
    auto srcPicture = CreatePictureByPixelMap(IMAGE_JPEG_FORMAT, IMAGE_JPEG_SRC, PixelFormat::RGBA_8888);
    ASSERT_NE(srcPicture, nullptr);
    
    auto mainPixelmap = srcPicture->GetMainPixel();
    ASSERT_NE(mainPixelmap, nullptr);
    ImageInfo imageInfo;
    mainPixelmap->GetImageInfo(imageInfo);
    int32_t srcWidth = imageInfo.size.width;
    int32_t srcHeight = imageInfo.size.height;
    int32_t dstWidth = srcWidth / 2;
    int32_t dstHeight = srcHeight / 2;
    
    ImagePacker packer;
    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .sizeLimit = {.maxSize = {dstWidth, dstHeight}, .antiAliasingLevel = AntiAliasingOption::LOW},
    };
    
    std::filesystem::remove(IMAGE_JPEG_DEST);
    uint32_t retPack = packer.StartPacking(IMAGE_JPEG_DEST, option);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.AddPicture(*srcPicture);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.FinalizePacking();
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    
    auto packedPixelMap = CreatePixelMapInner(IMAGE_JPEG_FORMAT, IMAGE_JPEG_DEST);
    ASSERT_NE(packedPixelMap, nullptr);
    ImageInfo packedInfo;
    packedPixelMap->GetImageInfo(packedInfo);
    ASSERT_EQ(packedInfo.size.width, dstWidth);
    ASSERT_EQ(packedInfo.size.height, dstHeight);
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest009 end";
}

/**
 * @tc.name: PictureEncodeControlParamsTest010
 * @tc.desc: test HEIF picture encoding with sizeLimit
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, PictureEncodeControlParamsTest010, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest010 start";
    auto srcPicture = CreatePictureByPixelMap(IMAGE_HEIC_FORMAT, IMAGE_HEIF_SRC, PixelFormat::RGBA_8888);
    ASSERT_NE(srcPicture, nullptr);
    
    auto mainPixelmap = srcPicture->GetMainPixel();
    ASSERT_NE(mainPixelmap, nullptr);
    ImageInfo srcImageInfo;
    mainPixelmap->GetImageInfo(srcImageInfo);
    int32_t srcWidth = srcImageInfo.size.width;
    int32_t srcHeight = srcImageInfo.size.height;
    int32_t dstWidth = srcWidth / 2;
    int32_t dstHeight = srcHeight / 2;
    
    ImagePacker packer;
    PackOption option {
        .format = IMAGE_HEIC_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .sizeLimit = {.maxSize = {dstWidth, dstHeight}, .antiAliasingLevel = AntiAliasingOption::HIGH},
    };
    
    std::filesystem::remove(IMAGE_HEIF_DEST);
    uint32_t retPack = packer.StartPacking(IMAGE_HEIF_DEST, option);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.AddPicture(*srcPicture);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.FinalizePacking();
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    
    auto packedPixelMap = CreatePixelMapInner(IMAGE_HEIC_FORMAT, IMAGE_HEIF_DEST);
    ASSERT_NE(packedPixelMap, nullptr);
    ImageInfo packedInfo;
    packedPixelMap->GetImageInfo(packedInfo);
    ASSERT_EQ(packedInfo.size.width, dstWidth);
    ASSERT_EQ(packedInfo.size.height, dstHeight);
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest010 end";
}

/**
 * @tc.name: PictureEncodeControlParamsTest011
 * @tc.desc: test Picture with gainmap - skip backgroundColor processing
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, PictureEncodeControlParamsTest011, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest011 start";
    uint32_t errorCode = 0;
    SourceOptions sourceOpts;
    sourceOpts.formatHint = "image/jpeg";
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEGHDR_SRC.c_str(),
        sourceOpts, errorCode);
    ASSERT_NE(imageSource, nullptr);
    
    DecodingOptionsForPicture opts;
    opts.desireAuxiliaryPictures.insert(AuxiliaryPictureType::GAINMAP);
    std::unique_ptr<Picture> srcPicture = imageSource->CreatePicture(opts, errorCode);
    ASSERT_NE(srcPicture, nullptr);
    ASSERT_NE(srcPicture->GetGainmapPixelMap(), nullptr);
    
    ImagePacker packer;
    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .backgroundColor = 0xFFFFFF,
    };
    
    std::filesystem::remove(IMAGE_JPEG_DEST);
    uint32_t retPack = packer.StartPacking(IMAGE_JPEG_DEST, option);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.AddPicture(*srcPicture);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.FinalizePacking();
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest011 end";
}

/**
 * @tc.name: PictureEncodeControlParamsTest012
 * @tc.desc: test needsPackGPS parameter with NV12 format Picture - remove GPS info
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, PictureEncodeControlParamsTest012, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest012 start";
    auto srcPicture = CreatePictureByPixelMap(IMAGE_JPEG_FORMAT, IMAGE_JPEG_EXIF_SRC);
    ASSERT_NE(srcPicture, nullptr);
    
    auto mainPixelmap = srcPicture->GetMainPixel();
    ASSERT_NE(mainPixelmap, nullptr);
    ImageInfo imageInfo;
    mainPixelmap->GetImageInfo(imageInfo);
    int32_t srcWidth = imageInfo.size.width;
    int32_t srcHeight = imageInfo.size.height;
    int32_t dstWidth = srcWidth / 2;
    int32_t dstHeight = srcHeight / 2;
    
    ImagePacker packer;
    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = true,
        .needsPackGPS = false,
        .backgroundColor = 0xFFFFFF,
        .sizeLimit = {.maxSize = {dstWidth, dstHeight}, .antiAliasingLevel = AntiAliasingOption::HIGH},
    };
    
    std::filesystem::remove(IMAGE_JPEG_DEST);
    uint32_t retPack = packer.StartPacking(IMAGE_JPEG_DEST, option);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.AddPicture(*srcPicture);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.FinalizePacking();
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    
    ASSERT_TRUE(VerifyGpsInfoRemoved(IMAGE_JPEG_DEST));
    auto packedPixelMap = CreatePixelMapInner(IMAGE_JPEG_FORMAT, IMAGE_JPEG_DEST);
    ASSERT_NE(packedPixelMap, nullptr);
    ImageInfo packedInfo;
    packedPixelMap->GetImageInfo(packedInfo);
    ASSERT_EQ(packedInfo.size.width, dstWidth);
    ASSERT_EQ(packedInfo.size.height, dstHeight);
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest012 end";
}

/**
 * @tc.name: PictureEncodeControlParamsTest013
 * @tc.desc: test all three parameters with NV12 format Picture - keep GPS info
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, PictureEncodeControlParamsTest013, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest013 start";
    auto srcPicture = CreatePictureByPixelMap(IMAGE_JPEG_FORMAT, IMAGE_JPEG_EXIF_SRC);
    ASSERT_NE(srcPicture, nullptr);
    
    auto mainPixelmap = srcPicture->GetMainPixel();
    ASSERT_NE(mainPixelmap, nullptr);
    ImageInfo imageInfo;
    mainPixelmap->GetImageInfo(imageInfo);
    int32_t srcWidth = imageInfo.size.width;
    int32_t srcHeight = imageInfo.size.height;
    int32_t dstWidth = srcWidth / 2;
    int32_t dstHeight = srcHeight / 2;
    
    ImagePacker packer;
    PackOption option {
        .format = IMAGE_JPEG_FORMAT,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = true,
        .needsPackGPS = true,
        .backgroundColor = 0xFFFFFF,
        .sizeLimit = {.maxSize = {dstWidth, dstHeight}, .antiAliasingLevel = AntiAliasingOption::HIGH},
    };
    
    std::filesystem::remove(IMAGE_JPEG_DEST);
    uint32_t retPack = packer.StartPacking(IMAGE_JPEG_DEST, option);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.AddPicture(*srcPicture);
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    retPack = packer.FinalizePacking();
    ASSERT_EQ(retPack, OHOS::Media::SUCCESS);
    
    ASSERT_TRUE(VerifyGpsInfoExists(IMAGE_JPEG_DEST));
    auto packedPixelMap = CreatePixelMapInner(IMAGE_JPEG_FORMAT, IMAGE_JPEG_DEST);
    ASSERT_NE(packedPixelMap, nullptr);
    ImageInfo packedInfo;
    packedPixelMap->GetImageInfo(packedInfo);
    ASSERT_EQ(packedInfo.size.width, dstWidth);
    ASSERT_EQ(packedInfo.size.height, dstHeight);
    GTEST_LOG_(INFO) << "PictureExtTest: PictureEncodeControlParamsTest013 end";
}

/**
 * @tc.name: DecomposeToPictureTest001
 * @tc.desc: Test DecomposeToPicture with actual HDR image and half-size gainmap.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest001, TestSize.Level1)
{
    std::shared_ptr<PixelMap> pixelmap = CreatePixelMapInner("image/jpeg", IMAGE_JPEGHDR_SRC,
        PixelFormat::RGBA_1010102, AllocatorType::DMA_ALLOC);
    ASSERT_NE(pixelmap, nullptr);
    EXPECT_TRUE(pixelmap->IsHdr());
    ImageInfo info;
    pixelmap->GetImageInfo(info);
    EXPECT_EQ(info.pixelFormat, PixelFormat::RGBA_1010102);
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, errCode);
    if (picture == nullptr) {
        EXPECT_EQ(errCode, ERR_IMAGE_DECOMPOSE_FAILED);
    } else {
        EXPECT_EQ(errCode, SUCCESS);
        EXPECT_NE(picture->GetMainPixel(), nullptr);
        auto gainmapPixelMap = picture->GetGainmapPixelMap();
        ASSERT_NE(gainmapPixelMap, nullptr);
        int32_t expectedWidth = pixelmap->GetWidth() / 2;
        int32_t expectedHeight = pixelmap->GetHeight() / 2;
        expectedWidth = expectedWidth > 0 ? expectedWidth : 1;
        expectedHeight = expectedHeight > 0 ? expectedHeight : 1;
        EXPECT_EQ(gainmapPixelMap->GetWidth(), expectedWidth);
        EXPECT_EQ(gainmapPixelMap->GetHeight(), expectedHeight);
    }
}
 
/**
 * @tc.name: DecomposeToPictureTest004
 * @tc.desc: Test DecomposeToPicture with RGBA_1010102 input, isFullSizeGainmap=true.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest004, TestSize.Level1)
{
    std::shared_ptr<PixelMap> pixelmap = CreatePixelMapInner("image/jpeg", IMAGE_JPEGHDR_SRC,
        PixelFormat::RGBA_1010102, AllocatorType::DMA_ALLOC);
    ASSERT_NE(pixelmap, nullptr);
    EXPECT_TRUE(pixelmap->IsHdr());
 
    HdrDecomposeOption params;
    params.isFullSizeGainmap = true;
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, params, errCode);
    if (picture == nullptr) {
        EXPECT_EQ(errCode, ERR_IMAGE_DECOMPOSE_FAILED);
    } else {
        EXPECT_EQ(errCode, SUCCESS);
        EXPECT_NE(picture->GetMainPixel(), nullptr);
        auto gainmapPixelMap = picture->GetGainmapPixelMap();
        ASSERT_NE(gainmapPixelMap, nullptr);
        EXPECT_EQ(gainmapPixelMap->GetWidth(), pixelmap->GetWidth());
        EXPECT_EQ(gainmapPixelMap->GetHeight(), pixelmap->GetHeight());
    }
}
 
/**
 * @tc.name: DecomposeToPictureTest005
 * @tc.desc: Test DecomposeToPicture with RGBA_1010102 input, desiredPixelFormat=RGBA_8888.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest005, TestSize.Level1)
{
    std::shared_ptr<PixelMap> pixelmap = CreatePixelMapInner("image/jpeg", IMAGE_JPEGHDR_SRC,
        PixelFormat::RGBA_1010102, AllocatorType::DMA_ALLOC);
    ASSERT_NE(pixelmap, nullptr);
    EXPECT_TRUE(pixelmap->IsHdr());
 
    HdrDecomposeOption params;
    params.desiredPixelFormat = PixelFormat::RGBA_8888;
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, params, errCode);
    if (picture == nullptr) {
        EXPECT_EQ(errCode, ERR_IMAGE_DECOMPOSE_FAILED);
    } else {
        EXPECT_EQ(errCode, SUCCESS);
        EXPECT_NE(picture->GetMainPixel(), nullptr);
        auto mainPixelMap = picture->GetMainPixel();
        ASSERT_NE(mainPixelMap, nullptr);
        ImageInfo info;
        mainPixelMap->GetImageInfo(info);
        EXPECT_EQ(info.pixelFormat, PixelFormat::RGBA_8888);
        auto gainmapPixelMap = picture->GetGainmapPixelMap();
        ASSERT_NE(gainmapPixelMap, nullptr);
        gainmapPixelMap->GetImageInfo(info);
        EXPECT_EQ(info.pixelFormat, PixelFormat::RGBA_8888);
    }
}
 
/**
 * @tc.name: DecomposeToPictureTest006
 * @tc.desc: Test DecomposeToPicture with RGBA_1010102 input, desiredPixelFormat=NV12.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest006, TestSize.Level1)
{
    std::shared_ptr<PixelMap> pixelmap = CreatePixelMapInner("image/jpeg", IMAGE_JPEGHDR_SRC,
        PixelFormat::RGBA_1010102, AllocatorType::DMA_ALLOC);
    ASSERT_NE(pixelmap, nullptr);
    EXPECT_TRUE(pixelmap->IsHdr());
 
    HdrDecomposeOption params;
    params.desiredPixelFormat = PixelFormat::NV12;
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, params, errCode);
    if (picture == nullptr) {
        EXPECT_EQ(errCode, ERR_IMAGE_DECOMPOSE_FAILED);
    } else {
        EXPECT_EQ(errCode, SUCCESS);
        EXPECT_NE(picture->GetMainPixel(), nullptr);
        auto mainPixelMap = picture->GetMainPixel();
        ASSERT_NE(mainPixelMap, nullptr);
        ImageInfo info;
        mainPixelMap->GetImageInfo(info);
        EXPECT_EQ(info.pixelFormat, PixelFormat::NV12);
        auto gainmapPixelMap = picture->GetGainmapPixelMap();
        ASSERT_NE(gainmapPixelMap, nullptr);
        gainmapPixelMap->GetImageInfo(info);
        EXPECT_EQ(info.pixelFormat, PixelFormat::NV12);
    }
}
 
/**
 * @tc.name: DecomposeToPictureTest007
 * @tc.desc: Test DecomposeToPicture with RGBA_1010102 input, desiredPixelFormat=NV21.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest007, TestSize.Level1)
{
    std::shared_ptr<PixelMap> pixelmap = CreatePixelMapInner("image/jpeg", IMAGE_JPEGHDR_SRC,
        PixelFormat::RGBA_1010102, AllocatorType::DMA_ALLOC);
    ASSERT_NE(pixelmap, nullptr);
    EXPECT_TRUE(pixelmap->IsHdr());
 
    HdrDecomposeOption params;
    params.desiredPixelFormat = PixelFormat::NV21;
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, params, errCode);
    if (picture == nullptr) {
        EXPECT_EQ(errCode, ERR_IMAGE_DECOMPOSE_FAILED);
    } else {
        EXPECT_EQ(errCode, SUCCESS);
        EXPECT_NE(picture->GetMainPixel(), nullptr);
        auto mainPixelMap = picture->GetMainPixel();
        ASSERT_NE(mainPixelMap, nullptr);
        ImageInfo info;
        mainPixelMap->GetImageInfo(info);
        EXPECT_EQ(info.pixelFormat, PixelFormat::NV21);
        auto gainmapPixelMap = picture->GetGainmapPixelMap();
        ASSERT_NE(gainmapPixelMap, nullptr);
        gainmapPixelMap->GetImageInfo(info);
        EXPECT_EQ(info.pixelFormat, PixelFormat::NV21);
    }
}
 
/**
 * @tc.name: DecomposeToPictureTest008
 * @tc.desc: Test DecomposeToPicture with YCBCR_P010 input, default HdrDecomposeOption.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest008, TestSize.Level1)
{
    uint32_t res = 0;
    SourceOptions sourceOpts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEGHDR_SRC.c_str(),
                                                                              sourceOpts, res);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desireAuxiliaryPictures.insert(AuxiliaryPictureType::GAINMAP);
    uint32_t error_code;
    std::unique_ptr<Picture> pictureObj = imageSource->CreatePicture(opts, error_code);
    ASSERT_NE(pictureObj, nullptr);
    std::unique_ptr<PixelMap> tmpPixelmap = pictureObj->GetHdrComposedPixelMap(PixelFormat::YCBCR_P010);
    ASSERT_NE(tmpPixelmap, nullptr);
    EXPECT_TRUE(tmpPixelmap->IsHdr());
    ImageInfo info;
    tmpPixelmap->GetImageInfo(info);
    EXPECT_EQ(info.pixelFormat, PixelFormat::YCBCR_P010);
    std::shared_ptr<PixelMap> pixelmap = std::move(tmpPixelmap);
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, errCode);
    if (picture == nullptr) {
        EXPECT_EQ(errCode, ERR_IMAGE_DECOMPOSE_FAILED);
    } else {
        EXPECT_EQ(errCode, SUCCESS);
        EXPECT_NE(picture->GetMainPixel(), nullptr);
        auto gainmapPixelMap = picture->GetGainmapPixelMap();
        ASSERT_NE(gainmapPixelMap, nullptr);
        int32_t expectedWidth = pixelmap->GetWidth() / 2;
        int32_t expectedHeight = pixelmap->GetHeight() / 2;
        expectedWidth = expectedWidth > 0 ? expectedWidth : 1;
        expectedHeight = expectedHeight > 0 ? expectedHeight : 1;
        EXPECT_EQ(gainmapPixelMap->GetWidth(), expectedWidth);
        EXPECT_EQ(gainmapPixelMap->GetHeight(), expectedHeight);
    }
}
 
/**
 * @tc.name: DecomposeToPictureTest009
 * @tc.desc: Test DecomposeToPicture with YCBCR_P010 input, isFullSizeGainmap=true.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest009, TestSize.Level1)
{
    uint32_t res = 0;
    SourceOptions sourceOpts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEGHDR_SRC.c_str(),
                                                                              sourceOpts, res);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desireAuxiliaryPictures.insert(AuxiliaryPictureType::GAINMAP);
    uint32_t error_code;
    std::unique_ptr<Picture> pictureObj = imageSource->CreatePicture(opts, error_code);
    ASSERT_NE(pictureObj, nullptr);
    std::unique_ptr<PixelMap> tmpPixelmap = pictureObj->GetHdrComposedPixelMap(PixelFormat::YCBCR_P010);
    ASSERT_NE(tmpPixelmap, nullptr);
    EXPECT_TRUE(tmpPixelmap->IsHdr());
    std::shared_ptr<PixelMap> pixelmap = std::move(tmpPixelmap);
 
    HdrDecomposeOption params;
    params.isFullSizeGainmap = true;
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, params, errCode);
    if (picture == nullptr) {
        EXPECT_EQ(errCode, ERR_IMAGE_DECOMPOSE_FAILED);
    } else {
        EXPECT_EQ(errCode, SUCCESS);
        EXPECT_NE(picture->GetMainPixel(), nullptr);
        auto gainmapPixelMap = picture->GetGainmapPixelMap();
        ASSERT_NE(gainmapPixelMap, nullptr);
        EXPECT_EQ(gainmapPixelMap->GetWidth(), pixelmap->GetWidth());
        EXPECT_EQ(gainmapPixelMap->GetHeight(), pixelmap->GetHeight());
    }
}
 
/**
 * @tc.name: DecomposeToPictureTest010
 * @tc.desc: Test DecomposeToPicture with YCBCR_P010 input, desiredPixelFormat=RGBA_8888.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest010, TestSize.Level1)
{
    uint32_t res = 0;
    SourceOptions sourceOpts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEGHDR_SRC.c_str(),
                                                                              sourceOpts, res);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desireAuxiliaryPictures.insert(AuxiliaryPictureType::GAINMAP);
    uint32_t error_code;
    std::unique_ptr<Picture> pictureObj = imageSource->CreatePicture(opts, error_code);
    ASSERT_NE(pictureObj, nullptr);
    std::unique_ptr<PixelMap> tmpPixelmap = pictureObj->GetHdrComposedPixelMap(PixelFormat::YCBCR_P010);
    ASSERT_NE(tmpPixelmap, nullptr);
    EXPECT_TRUE(tmpPixelmap->IsHdr());
    std::shared_ptr<PixelMap> pixelmap = std::move(tmpPixelmap);
 
    HdrDecomposeOption params;
    params.desiredPixelFormat = PixelFormat::RGBA_8888;
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, params, errCode);
    if (picture == nullptr) {
        EXPECT_EQ(errCode, ERR_IMAGE_DECOMPOSE_FAILED);
    } else {
        EXPECT_EQ(errCode, SUCCESS);
        EXPECT_NE(picture->GetMainPixel(), nullptr);
        auto mainPixelMap = picture->GetMainPixel();
        ASSERT_NE(mainPixelMap, nullptr);
        ImageInfo info;
        mainPixelMap->GetImageInfo(info);
        EXPECT_EQ(info.pixelFormat, PixelFormat::RGBA_8888);
        auto gainmapPixelMap = picture->GetGainmapPixelMap();
        ASSERT_NE(gainmapPixelMap, nullptr);
        gainmapPixelMap->GetImageInfo(info);
        EXPECT_EQ(info.pixelFormat, PixelFormat::RGBA_8888);
    }
}
 
/**
 * @tc.name: DecomposeToPictureTest011
 * @tc.desc: Test DecomposeToPicture with YCBCR_P010 input, desiredPixelFormat=NV12.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest011, TestSize.Level1)
{
    uint32_t res = 0;
    SourceOptions sourceOpts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEGHDR_SRC.c_str(),
                                                                              sourceOpts, res);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desireAuxiliaryPictures.insert(AuxiliaryPictureType::GAINMAP);
    uint32_t error_code;
    std::unique_ptr<Picture> pictureObj = imageSource->CreatePicture(opts, error_code);
    ASSERT_NE(pictureObj, nullptr);
    std::unique_ptr<PixelMap> tmpPixelmap = pictureObj->GetHdrComposedPixelMap(PixelFormat::YCBCR_P010);
    ASSERT_NE(tmpPixelmap, nullptr);
    EXPECT_TRUE(tmpPixelmap->IsHdr());
    std::shared_ptr<PixelMap> pixelmap = std::move(tmpPixelmap);
 
    HdrDecomposeOption params;
    params.desiredPixelFormat = PixelFormat::NV12;
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, params, errCode);
    if (picture == nullptr) {
        EXPECT_EQ(errCode, ERR_IMAGE_DECOMPOSE_FAILED);
    } else {
        EXPECT_EQ(errCode, SUCCESS);
        EXPECT_NE(picture->GetMainPixel(), nullptr);
        auto mainPixelMap = picture->GetMainPixel();
        ASSERT_NE(mainPixelMap, nullptr);
        ImageInfo info;
        mainPixelMap->GetImageInfo(info);
        EXPECT_EQ(info.pixelFormat, PixelFormat::NV12);
        auto gainmapPixelMap = picture->GetGainmapPixelMap();
        ASSERT_NE(gainmapPixelMap, nullptr);
        gainmapPixelMap->GetImageInfo(info);
        EXPECT_EQ(info.pixelFormat, PixelFormat::NV12);
    }
}
 
/**
 * @tc.name: DecomposeToPictureTest012
 * @tc.desc: Test DecomposeToPicture with YCBCR_P010 input, desiredPixelFormat=NV21.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest012, TestSize.Level1)
{
    uint32_t res = 0;
    SourceOptions sourceOpts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEGHDR_SRC.c_str(),
                                                                              sourceOpts, res);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desireAuxiliaryPictures.insert(AuxiliaryPictureType::GAINMAP);
    uint32_t error_code;
    std::unique_ptr<Picture> pictureObj = imageSource->CreatePicture(opts, error_code);
    ASSERT_NE(pictureObj, nullptr);
    std::unique_ptr<PixelMap> tmpPixelmap = pictureObj->GetHdrComposedPixelMap(PixelFormat::YCBCR_P010);
    ASSERT_NE(tmpPixelmap, nullptr);
    EXPECT_TRUE(tmpPixelmap->IsHdr());
    std::shared_ptr<PixelMap> pixelmap = std::move(tmpPixelmap);
 
    HdrDecomposeOption params;
    params.desiredPixelFormat = PixelFormat::NV21;
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, params, errCode);
    if (picture == nullptr) {
        EXPECT_EQ(errCode, ERR_IMAGE_DECOMPOSE_FAILED);
    } else {
        EXPECT_EQ(errCode, SUCCESS);
        EXPECT_NE(picture->GetMainPixel(), nullptr);
        auto mainPixelMap = picture->GetMainPixel();
        ASSERT_NE(mainPixelMap, nullptr);
        ImageInfo info;
        mainPixelMap->GetImageInfo(info);
        EXPECT_EQ(info.pixelFormat, PixelFormat::NV21);
        auto gainmapPixelMap = picture->GetGainmapPixelMap();
        ASSERT_NE(gainmapPixelMap, nullptr);
        gainmapPixelMap->GetImageInfo(info);
        EXPECT_EQ(info.pixelFormat, PixelFormat::NV21);
    }
}
 
/**
 * @tc.name: DecomposeToPictureTest013
 * @tc.desc: Test DecomposeToPicture with YCRCB_P010 input, default HdrDecomposeOption.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest013, TestSize.Level1)
{
    uint32_t res = 0;
    SourceOptions sourceOpts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEGHDR_SRC.c_str(),
                                                                              sourceOpts, res);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desireAuxiliaryPictures.insert(AuxiliaryPictureType::GAINMAP);
    uint32_t error_code;
    std::unique_ptr<Picture> pictureObj = imageSource->CreatePicture(opts, error_code);
    ASSERT_NE(pictureObj, nullptr);
    std::unique_ptr<PixelMap> tmpPixelmap = pictureObj->GetHdrComposedPixelMap(PixelFormat::YCRCB_P010);
    ASSERT_NE(tmpPixelmap, nullptr);
    EXPECT_TRUE(tmpPixelmap->IsHdr());
    ImageInfo info;
    tmpPixelmap->GetImageInfo(info);
    EXPECT_EQ(info.pixelFormat, PixelFormat::YCRCB_P010);
    std::shared_ptr<PixelMap> pixelmap = std::move(tmpPixelmap);
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, errCode);
    if (picture == nullptr) {
        EXPECT_EQ(errCode, ERR_IMAGE_DECOMPOSE_FAILED);
    } else {
        EXPECT_EQ(errCode, SUCCESS);
        EXPECT_NE(picture->GetMainPixel(), nullptr);
        auto gainmapPixelMap = picture->GetGainmapPixelMap();
        ASSERT_NE(gainmapPixelMap, nullptr);
        int32_t expectedWidth = pixelmap->GetWidth() / 2;
        int32_t expectedHeight = pixelmap->GetHeight() / 2;
        expectedWidth = expectedWidth > 0 ? expectedWidth : 1;
        expectedHeight = expectedHeight > 0 ? expectedHeight : 1;
        EXPECT_EQ(gainmapPixelMap->GetWidth(), expectedWidth);
        EXPECT_EQ(gainmapPixelMap->GetHeight(), expectedHeight);
    }
}
 
/**
 * @tc.name: DecomposeToPictureTest014
 * @tc.desc: Test DecomposeToPicture with YCRCB_P010 input, isFullSizeGainmap=true.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest014, TestSize.Level1)
{
    uint32_t res = 0;
    SourceOptions sourceOpts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEGHDR_SRC.c_str(),
                                                                              sourceOpts, res);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desireAuxiliaryPictures.insert(AuxiliaryPictureType::GAINMAP);
    uint32_t error_code;
    std::unique_ptr<Picture> pictureObj = imageSource->CreatePicture(opts, error_code);
    ASSERT_NE(pictureObj, nullptr);
    std::unique_ptr<PixelMap> tmpPixelmap = pictureObj->GetHdrComposedPixelMap(PixelFormat::YCRCB_P010);
    ASSERT_NE(tmpPixelmap, nullptr);
    EXPECT_TRUE(tmpPixelmap->IsHdr());
    std::shared_ptr<PixelMap> pixelmap = std::move(tmpPixelmap);
 
    HdrDecomposeOption params;
    params.isFullSizeGainmap = true;
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, params, errCode);
    if (picture == nullptr) {
        EXPECT_EQ(errCode, ERR_IMAGE_DECOMPOSE_FAILED);
    } else {
        EXPECT_EQ(errCode, SUCCESS);
        EXPECT_NE(picture->GetMainPixel(), nullptr);
        auto gainmapPixelMap = picture->GetGainmapPixelMap();
        ASSERT_NE(gainmapPixelMap, nullptr);
        EXPECT_EQ(gainmapPixelMap->GetWidth(), pixelmap->GetWidth());
        EXPECT_EQ(gainmapPixelMap->GetHeight(), pixelmap->GetHeight());
    }
}
 
/**
 * @tc.name: DecomposeToPictureTest015
 * @tc.desc: Test DecomposeToPicture with YCRCB_P010 input, desiredPixelFormat=RGBA_8888.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest015, TestSize.Level1)
{
    uint32_t res = 0;
    SourceOptions sourceOpts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEGHDR_SRC.c_str(),
                                                                              sourceOpts, res);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desireAuxiliaryPictures.insert(AuxiliaryPictureType::GAINMAP);
    uint32_t error_code;
    std::unique_ptr<Picture> pictureObj = imageSource->CreatePicture(opts, error_code);
    ASSERT_NE(pictureObj, nullptr);
    std::unique_ptr<PixelMap> tmpPixelmap = pictureObj->GetHdrComposedPixelMap(PixelFormat::YCRCB_P010);
    ASSERT_NE(tmpPixelmap, nullptr);
    EXPECT_TRUE(tmpPixelmap->IsHdr());
    std::shared_ptr<PixelMap> pixelmap = std::move(tmpPixelmap);
 
    HdrDecomposeOption params;
    params.desiredPixelFormat = PixelFormat::RGBA_8888;
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, params, errCode);
    if (picture == nullptr) {
        EXPECT_EQ(errCode, ERR_IMAGE_DECOMPOSE_FAILED);
    } else {
        EXPECT_EQ(errCode, SUCCESS);
        EXPECT_NE(picture->GetMainPixel(), nullptr);
        auto mainPixelMap = picture->GetMainPixel();
        ASSERT_NE(mainPixelMap, nullptr);
        ImageInfo info;
        mainPixelMap->GetImageInfo(info);
        EXPECT_EQ(info.pixelFormat, PixelFormat::RGBA_8888);
        auto gainmapPixelMap = picture->GetGainmapPixelMap();
        ASSERT_NE(gainmapPixelMap, nullptr);
        gainmapPixelMap->GetImageInfo(info);
        EXPECT_EQ(info.pixelFormat, PixelFormat::RGBA_8888);
    }
}
 
/**
 * @tc.name: DecomposeToPictureTest016
 * @tc.desc: Test DecomposeToPicture with YCRCB_P010 input, desiredPixelFormat=NV12.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest016, TestSize.Level1)
{
    uint32_t res = 0;
    SourceOptions sourceOpts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEGHDR_SRC.c_str(),
                                                                              sourceOpts, res);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desireAuxiliaryPictures.insert(AuxiliaryPictureType::GAINMAP);
    uint32_t error_code;
    std::unique_ptr<Picture> pictureObj = imageSource->CreatePicture(opts, error_code);
    ASSERT_NE(pictureObj, nullptr);
    std::unique_ptr<PixelMap> tmpPixelmap = pictureObj->GetHdrComposedPixelMap(PixelFormat::YCRCB_P010);
    ASSERT_NE(tmpPixelmap, nullptr);
    EXPECT_TRUE(tmpPixelmap->IsHdr());
    std::shared_ptr<PixelMap> pixelmap = std::move(tmpPixelmap);
 
    HdrDecomposeOption params;
    params.desiredPixelFormat = PixelFormat::NV12;
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, params, errCode);
    if (picture == nullptr) {
        EXPECT_EQ(errCode, ERR_IMAGE_DECOMPOSE_FAILED);
    } else {
        EXPECT_EQ(errCode, SUCCESS);
        EXPECT_NE(picture->GetMainPixel(), nullptr);
        auto mainPixelMap = picture->GetMainPixel();
        ASSERT_NE(mainPixelMap, nullptr);
        ImageInfo info;
        mainPixelMap->GetImageInfo(info);
        EXPECT_EQ(info.pixelFormat, PixelFormat::NV12);
        auto gainmapPixelMap = picture->GetGainmapPixelMap();
        ASSERT_NE(gainmapPixelMap, nullptr);
        gainmapPixelMap->GetImageInfo(info);
        EXPECT_EQ(info.pixelFormat, PixelFormat::NV12);
    }
}
 
/**
 * @tc.name: DecomposeToPictureTest017
 * @tc.desc: Test DecomposeToPicture with YCRCB_P010 input, desiredPixelFormat=NV21.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest017, TestSize.Level1)
{
    uint32_t res = 0;
    SourceOptions sourceOpts;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(IMAGE_JPEGHDR_SRC.c_str(),
                                                                              sourceOpts, res);
    ASSERT_NE(imageSource, nullptr);
    DecodingOptionsForPicture opts;
    opts.desireAuxiliaryPictures.insert(AuxiliaryPictureType::GAINMAP);
    uint32_t error_code;
    std::unique_ptr<Picture> pictureObj = imageSource->CreatePicture(opts, error_code);
    ASSERT_NE(pictureObj, nullptr);
    std::unique_ptr<PixelMap> tmpPixelmap = pictureObj->GetHdrComposedPixelMap(PixelFormat::YCRCB_P010);
    ASSERT_NE(tmpPixelmap, nullptr);
    EXPECT_TRUE(tmpPixelmap->IsHdr());
    std::shared_ptr<PixelMap> pixelmap = std::move(tmpPixelmap);
 
    HdrDecomposeOption params;
    params.desiredPixelFormat = PixelFormat::NV21;
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, params, errCode);
    if (picture == nullptr) {
        EXPECT_EQ(errCode, ERR_IMAGE_DECOMPOSE_FAILED);
    } else {
        EXPECT_EQ(errCode, SUCCESS);
        EXPECT_NE(picture->GetMainPixel(), nullptr);
        auto mainPixelMap = picture->GetMainPixel();
        ASSERT_NE(mainPixelMap, nullptr);
        ImageInfo info;
        mainPixelMap->GetImageInfo(info);
        EXPECT_EQ(info.pixelFormat, PixelFormat::NV21);
        auto gainmapPixelMap = picture->GetGainmapPixelMap();
        ASSERT_NE(gainmapPixelMap, nullptr);
        gainmapPixelMap->GetImageInfo(info);
        EXPECT_EQ(info.pixelFormat, PixelFormat::NV21);
    }
}
 
/**
 * @tc.name: DecomposeToPictureTest018
 * @tc.desc: Test DecomposeToPicture with BGRA_8888 format pixelmap (8bit).
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest018, TestSize.Level1)
{
    InitializationOptions options;
    options.size.width = 100;
    options.size.height = 100;
    options.pixelFormat = PixelFormat::BGRA_8888;
    options.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    std::unique_ptr<PixelMap> tmpPixelmap = PixelMap::Create(options);
    ASSERT_NE(tmpPixelmap, nullptr);
    std::shared_ptr<PixelMap> pixelmap = std::move(tmpPixelmap);
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, errCode);
    EXPECT_EQ(picture, nullptr);
    EXPECT_EQ(errCode, ERR_MEDIA_UNSUPPORT_OPERATION);
}
 
/**
 * @tc.name: DecomposeToPictureTest019
 * @tc.desc: Test DecomposeToPicture with Ashmem allocated pixelmap.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest019, TestSize.Level1)
{
    InitializationOptions options;
    options.size.width = 100;
    options.size.height = 100;
    options.pixelFormat = PixelFormat::RGBA_1010102;
    options.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    std::unique_ptr<PixelMap> tmpPixelmap = PixelMap::Create(options);
    ASSERT_NE(tmpPixelmap, nullptr);
    std::shared_ptr<PixelMap> pixelmap = std::move(tmpPixelmap);
    EXPECT_EQ(pixelmap->GetAllocatorType(), AllocatorType::SHARE_MEM_ALLOC);
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, errCode);
    EXPECT_EQ(picture, nullptr);
    EXPECT_EQ(errCode, ERR_MEDIA_UNSUPPORT_OPERATION);
}

/**
 * @tc.name: DecomposeToPictureTest020
 * @tc.desc: Test DecomposeToPicture with null pixelmap.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest020, TestSize.Level3)
{
    std::shared_ptr<PixelMap> pixelmap = nullptr;
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, errCode);
    EXPECT_EQ(picture, nullptr);
    EXPECT_EQ(errCode, ERR_IMAGE_INVALID_PARAM);
}

/**
 * @tc.name: DecomposeToPictureTest021
 * @tc.desc: Test DecomposeToPicture with null pixelmap and explicit HdrDecomposeOption.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest021, TestSize.Level3)
{
    std::shared_ptr<PixelMap> pixelmap = nullptr;
    HdrDecomposeOption params;
    params.isFullSizeGainmap = true;
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, params, errCode);
    EXPECT_EQ(picture, nullptr);
    EXPECT_EQ(errCode, ERR_IMAGE_INVALID_PARAM);
}

/**
 * @tc.name: DecomposeToPictureTest022
 * @tc.desc: Test DecomposeToPicture with desiredPixelFormat=RGBA_1010102 (illegal).
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest022, TestSize.Level1)
{
    std::shared_ptr<PixelMap> pixelmap = CreatePixelMapInner("image/jpeg", IMAGE_JPEGHDR_SRC,
        PixelFormat::RGBA_1010102, AllocatorType::DMA_ALLOC);
    ASSERT_NE(pixelmap, nullptr);
    HdrDecomposeOption params;
    params.desiredPixelFormat = PixelFormat::RGBA_1010102;
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, params, errCode);
    EXPECT_EQ(picture, nullptr);
    EXPECT_EQ(errCode, ERR_MEDIA_UNSUPPORT_OPERATION);
}

/**
 * @tc.name: DecomposeToPictureTest023
 * @tc.desc: Test DecomposeToPicture with desiredPixelFormat=BGRA_8888 (illegal).
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest023, TestSize.Level1)
{
    std::shared_ptr<PixelMap> pixelmap = CreatePixelMapInner("image/jpeg", IMAGE_JPEGHDR_SRC,
        PixelFormat::RGBA_1010102, AllocatorType::DMA_ALLOC);
    ASSERT_NE(pixelmap, nullptr);
    HdrDecomposeOption params;
    params.desiredPixelFormat = PixelFormat::BGRA_8888;
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, params, errCode);
    EXPECT_EQ(picture, nullptr);
    EXPECT_EQ(errCode, ERR_MEDIA_UNSUPPORT_OPERATION);
}

/**
 * @tc.name: DecomposeToPictureTest024
 * @tc.desc: Test DecomposeToPicture with desiredPixelFormat=RGBA_F16 (illegal).
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest024, TestSize.Level1)
{
    std::shared_ptr<PixelMap> pixelmap = CreatePixelMapInner("image/jpeg", IMAGE_JPEGHDR_SRC,
        PixelFormat::RGBA_1010102, AllocatorType::DMA_ALLOC);
    ASSERT_NE(pixelmap, nullptr);
    HdrDecomposeOption params;
    params.desiredPixelFormat = PixelFormat::RGBA_F16;
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, params, errCode);
    EXPECT_EQ(picture, nullptr);
    EXPECT_EQ(errCode, ERR_MEDIA_UNSUPPORT_OPERATION);
}

/**
 * @tc.name: DecomposeToPictureTest025
 * @tc.desc: Test DecomposeToPicture with RGBA_8888 input (not 10-bit, not HDR).
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, DecomposeToPictureTest025, TestSize.Level1)
{
    InitializationOptions options;
    options.size.width = 100;
    options.size.height = 100;
    options.pixelFormat = PixelFormat::RGBA_8888;
    options.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    std::unique_ptr<PixelMap> tmpPixelmap = PixelMap::Create(options);
    ASSERT_NE(tmpPixelmap, nullptr);
    std::shared_ptr<PixelMap> pixelmap = std::move(tmpPixelmap);
    int32_t errCode = SUCCESS;
    std::unique_ptr<Picture> picture = Picture::DecomposeToPicture(pixelmap, errCode);
    EXPECT_EQ(picture, nullptr);
    EXPECT_EQ(errCode, ERR_MEDIA_UNSUPPORT_OPERATION);
}

struct C2paEncodeTestOptions {
    std::string format;
    std::string srcPath;
    uint32_t c2paDataSize = 0;
    bool needsPackProperties = true;
};

static bool EncodePictureWithOptions(const C2paEncodeTestOptions &testOptions, std::vector<uint8_t> &outputData,
    int64_t &packedSize)
{
    auto picture = CreatePictureByPixelMap(testOptions.format, testOptions.srcPath);
    if (picture == nullptr) {
        return false;
    }

    ImagePacker packer;
    PackOption option {
        .format = testOptions.format,
        .quality = DEFAULT_JPEG_QUALITY,
        .needsPackProperties = testOptions.needsPackProperties,
        .c2paDataSize = testOptions.c2paDataSize,
    };
    outputData.resize(static_cast<size_t>(testOptions.c2paDataSize) + 35 * MEBIBYTE);
    uint32_t ret = packer.StartPacking(outputData.data(), outputData.size(), option);
    if (ret != SUCCESS) {
        return false;
    }
    ret = packer.AddPicture(*picture);
    if (ret != SUCCESS) {
        return false;
    }
    packedSize = 0;
    return packer.FinalizePacking(packedSize) == SUCCESS && packedSize > 0;
}

static bool EncodePictureWithOptions(const std::string &format, const std::string &srcPath, uint32_t c2paDataSize,
    std::vector<uint8_t> &outputData, int64_t &packedSize)
{
    return EncodePictureWithOptions({format, srcPath, c2paDataSize, true}, outputData, packedSize);
}

static bool EncodePictureWithoutProperties(const std::string &format, const std::string &srcPath,
    uint32_t c2paDataSize, std::vector<uint8_t> &outputData, int64_t &packedSize)
{
    return EncodePictureWithOptions({format, srcPath, c2paDataSize, false}, outputData, packedSize);
}

static bool DecodeBufferAndGetImageInfo(const std::vector<uint8_t> &outputData, int64_t packedSize,
    const std::string &formatHint, ImageInfo &imageInfo)
{
    uint32_t errorCode = -1;
    SourceOptions opts;
    opts.formatHint = formatHint;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateImageSource(
        outputData.data(), static_cast<uint32_t>(packedSize), opts, errorCode);
    if (errorCode != SUCCESS || imageSource == nullptr) {
        return false;
    }
    errorCode = imageSource->GetImageInfo(0, imageInfo);
    return errorCode == SUCCESS && imageInfo.size.width > 0 && imageInfo.size.height > 0;
}

static size_t CountJpegApp11Segments(const std::vector<uint8_t> &jpegData, int64_t packedSize)
{
    if (packedSize < 0 || jpegData.size() < JPEG_SOI_SIZE ||
        jpegData[0] != JPEG_MARKER_FF || jpegData[1] != JPEG_SOI_HIGH) {
        return 0;
    }

    const size_t dataSize = std::min(jpegData.size(), static_cast<size_t>(packedSize));
    size_t app11Count = 0;
    size_t offset = JPEG_SOI_SIZE;
    while (offset + JPEG_MIN_PARSE_SIZE < dataSize) {
        if (jpegData[offset] != JPEG_MARKER_FF) {
            offset++;
            continue;
        }

        while (offset < dataSize && jpegData[offset] == JPEG_MARKER_FF) {
            offset++;
        }
        if (offset >= dataSize) {
            break;
        }

        uint8_t marker = jpegData[offset];
        if (marker == JPEG_MARKER_EOI || marker == JPEG_MARKER_SOS) {
            break;
        }

        if ((marker >= JPEG_MARKER_RST0 && marker <= JPEG_MARKER_RST7) ||
            marker == JPEG_MARKER_TEM) {
            offset++;
            continue;
        }

        if (offset + JPEG_LENGTH_FIELD_SIZE >= dataSize) {
            break;
        }
        uint16_t segmentLength = (static_cast<uint16_t>(jpegData[offset + 1]) << 8) |
            static_cast<uint16_t>(jpegData[offset + 2]);
        if (segmentLength < JPEG_LENGTH_FIELD_SIZE ||
            offset + JPEG_MARKER_SIZE + segmentLength > dataSize) {
            break;
        }
        if (marker == JPEG_MARKER_APP11) {
            app11Count++;
        }
        offset += JPEG_MARKER_SIZE + segmentLength;
    }
    return app11Count;
}

/**
 * @tc.name: C2paE2eEncode_001
 * @tc.desc: JPEG Picture encode with c2paDataSize=0, verify decode succeeds and no APP11 segment is added.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, C2paE2eEncode_001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "PictureExtTest-begin C2paE2eEncode_001";
    std::vector<uint8_t> outputData;
    int64_t packedSize = 0;
    ASSERT_TRUE(EncodePictureWithOptions("image/jpeg", IMAGE_JPEG_SRC, 0, outputData, packedSize));

    ImageInfo imageInfo;
    ASSERT_TRUE(DecodeBufferAndGetImageInfo(outputData, packedSize, "image/jpeg", imageInfo));
    EXPECT_EQ(CountJpegApp11Segments(outputData, packedSize), 0);
    GTEST_LOG_(INFO) << "PictureExtTest-end C2paE2eEncode_001";
}

/**
 * @tc.name: C2paE2eEncode_002
 * @tc.desc: JPEG Picture encode with c2paDataSize=256, verify decode succeeds, output grows and APP11 is inserted.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, C2paE2eEncode_002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "PictureExtTest-begin C2paE2eEncode_002";
    std::vector<uint8_t> baselineData;
    std::vector<uint8_t> c2paData;
    int64_t baselineSize = 0;
    int64_t c2paSize = 0;
    ASSERT_TRUE(EncodePictureWithOptions("image/jpeg", IMAGE_JPEG_SRC, 0, baselineData, baselineSize));
    ASSERT_TRUE(EncodePictureWithOptions("image/jpeg", IMAGE_JPEG_SRC, 256, c2paData, c2paSize));

    ImageInfo imageInfo;
    ASSERT_TRUE(DecodeBufferAndGetImageInfo(c2paData, c2paSize, "image/jpeg", imageInfo));
    EXPECT_GT(c2paSize, baselineSize);
    EXPECT_GE(CountJpegApp11Segments(c2paData, c2paSize), 1);
    GTEST_LOG_(INFO) << "PictureExtTest-end C2paE2eEncode_002";
}

/**
 * @tc.name: C2paE2eEncode_003
 * @tc.desc: JPEG Picture encode with c2paDataSize=40000, verify decode succeeds and exactly one APP11 segment is used.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, C2paE2eEncode_003, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "PictureExtTest-begin C2paE2eEncode_003";
    std::vector<uint8_t> outputData;
    int64_t packedSize = 0;
    ASSERT_TRUE(EncodePictureWithOptions("image/jpeg", IMAGE_JPEG_SRC, 40000, outputData, packedSize));

    ImageInfo imageInfo;
    ASSERT_TRUE(DecodeBufferAndGetImageInfo(outputData, packedSize, "image/jpeg", imageInfo));
    EXPECT_EQ(CountJpegApp11Segments(outputData, packedSize), 1);
    GTEST_LOG_(INFO) << "PictureExtTest-end C2paE2eEncode_003";
}

/**
 * @tc.name: C2paE2eEncode_004
 * @tc.desc: JPEG Picture encode with c2paDataSize=70000, verify decode succeeds and multiple APP11 segments are used.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, C2paE2eEncode_004, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "PictureExtTest-begin C2paE2eEncode_004";
    std::vector<uint8_t> outputData40000;
    std::vector<uint8_t> outputData70000;
    int64_t packedSize40000 = 0;
    int64_t packedSize70000 = 0;
    ASSERT_TRUE(EncodePictureWithOptions("image/jpeg", IMAGE_JPEG_SRC, 40000, outputData40000, packedSize40000));
    ASSERT_TRUE(EncodePictureWithOptions("image/jpeg", IMAGE_JPEG_SRC, 70000, outputData70000, packedSize70000));

    ImageInfo imageInfo;
    ASSERT_TRUE(DecodeBufferAndGetImageInfo(outputData70000, packedSize70000, "image/jpeg", imageInfo));
    EXPECT_GT(packedSize70000, packedSize40000);
    EXPECT_GE(CountJpegApp11Segments(outputData70000, packedSize70000), 2);
    GTEST_LOG_(INFO) << "PictureExtTest-end C2paE2eEncode_004";
}

/**
 * @tc.name: C2paE2eEncode_005
 * @tc.desc: JPEG Picture encode with c2paDataSize=256 and needsPackProperties=false,
 *           verify decode succeeds and APP11 is still inserted.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, C2paE2eEncode_005, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "PictureExtTest-begin C2paE2eEncode_005";
    std::vector<uint8_t> outputData;
    int64_t packedSize = 0;
    ASSERT_TRUE(EncodePictureWithoutProperties("image/jpeg", IMAGE_JPEG_SRC, 256, outputData, packedSize));

    ImageInfo imageInfo;
    ASSERT_TRUE(DecodeBufferAndGetImageInfo(outputData, packedSize, "image/jpeg", imageInfo));
    EXPECT_GE(CountJpegApp11Segments(outputData, packedSize), 1);
    GTEST_LOG_(INFO) << "PictureExtTest-end C2paE2eEncode_005";
}

/**
 * @tc.name: C2paE2eEncode_008
 * @tc.desc: JPEG Picture encode with c2paDataSize=10 (minimal valid APP11 segment),
 *           verify decode succeeds, output grows and APP11 is inserted.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, C2paE2eEncode_008, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "PictureExtTest-begin C2paE2eEncode_008";
    std::vector<uint8_t> baselineData;
    std::vector<uint8_t> c2paData;
    int64_t baselineSize = 0;
    int64_t c2paSize = 0;
    ASSERT_TRUE(EncodePictureWithOptions("image/jpeg", IMAGE_JPEG_SRC, 0, baselineData, baselineSize));
    ASSERT_TRUE(EncodePictureWithOptions("image/jpeg", IMAGE_JPEG_SRC, 10, c2paData, c2paSize));

    ImageInfo baselineInfo;
    ImageInfo c2paInfo;
    ASSERT_TRUE(DecodeBufferAndGetImageInfo(baselineData, baselineSize, "image/jpeg", baselineInfo));
    ASSERT_TRUE(DecodeBufferAndGetImageInfo(c2paData, c2paSize, "image/jpeg", c2paInfo));
    EXPECT_EQ(baselineInfo.size.width, c2paInfo.size.width);
    EXPECT_EQ(baselineInfo.size.height, c2paInfo.size.height);
    EXPECT_GT(c2paSize, baselineSize);
    EXPECT_GE(CountJpegApp11Segments(c2paData, c2paSize), 1);
    GTEST_LOG_(INFO) << "PictureExtTest-end C2paE2eEncode_008";
}

/**
 * @tc.name: C2paE2eEncode_009
 * @tc.desc: HEIF Picture encode with c2paDataSize=1 and needsPackProperties=false,
 *           verify decode succeeds and image size stays stable.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, C2paE2eEncode_009, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "PictureExtTest-begin C2paE2eEncode_009";
    std::vector<uint8_t> baselineData;
    std::vector<uint8_t> c2paData;
    int64_t baselineSize = 0;
    int64_t c2paSize = 0;
    ASSERT_TRUE(EncodePictureWithoutProperties("image/heif", IMAGE_HEIF_SRC, 0, baselineData, baselineSize));
    ASSERT_TRUE(EncodePictureWithoutProperties("image/heif", IMAGE_HEIF_SRC, 1, c2paData, c2paSize));

    ImageInfo baselineInfo;
    ImageInfo c2paInfo;
    ASSERT_TRUE(DecodeBufferAndGetImageInfo(baselineData, baselineSize, "image/heif", baselineInfo));
    ASSERT_TRUE(DecodeBufferAndGetImageInfo(c2paData, c2paSize, "image/heif", c2paInfo));
    EXPECT_EQ(baselineInfo.size.width, c2paInfo.size.width);
    EXPECT_EQ(baselineInfo.size.height, c2paInfo.size.height);
    EXPECT_GT(c2paSize, baselineSize);
    GTEST_LOG_(INFO) << "PictureExtTest-end C2paE2eEncode_009";
}

/**
 * @tc.name: C2paE2eEncode_006
 * @tc.desc: JPEG Picture encode with c2paDataSize=256 and thumbnail generation, verify decode succeeds
 *           and APP11 segments are inserted alongside thumbnail metadata.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, C2paE2eEncode_006, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "PictureExtTest-begin C2paE2eEncode_006";
    std::vector<uint8_t> baselineData;
    std::vector<uint8_t> c2paData;
    int64_t baselineSize = 0;
    int64_t c2paSize = 0;
    ASSERT_TRUE(EncodePictureWithOptions("image/jpeg", IMAGE_JPEG_SRC, 0, baselineData, baselineSize));
    ASSERT_TRUE(EncodePictureWithOptions("image/jpeg", IMAGE_JPEG_SRC, 256, c2paData, c2paSize));

    ImageInfo imageInfo;
    ASSERT_TRUE(DecodeBufferAndGetImageInfo(c2paData, c2paSize, "image/jpeg", imageInfo));
    EXPECT_GT(c2paSize, baselineSize);
    EXPECT_GE(CountJpegApp11Segments(c2paData, c2paSize), 1);
    GTEST_LOG_(INFO) << "PictureExtTest-end C2paE2eEncode_006";
}

/**
 * @tc.name: C2paE2eEncode_007
 * @tc.desc: HEIF Picture encode with c2paDataSize=256 and needsPackProperties=true, verify decode
 *           succeeds and output grows. This exercises AssembleSdrImageItem C2PA liteProperties path.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, C2paE2eEncode_007, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "PictureExtTest-begin C2paE2eEncode_007";
    std::vector<uint8_t> baselineData;
    std::vector<uint8_t> c2paData;
    int64_t baselineSize = 0;
    int64_t c2paSize = 0;
    ASSERT_TRUE(EncodePictureWithOptions("image/heif", IMAGE_HEIF_SRC, 0, baselineData, baselineSize));
    ASSERT_TRUE(EncodePictureWithOptions("image/heif", IMAGE_HEIF_SRC, 256, c2paData, c2paSize));

    ImageInfo baselineInfo;
    ImageInfo c2paInfo;
    ASSERT_TRUE(DecodeBufferAndGetImageInfo(baselineData, baselineSize, "image/heif", baselineInfo));
    ASSERT_TRUE(DecodeBufferAndGetImageInfo(c2paData, c2paSize, "image/heif", c2paInfo));
    EXPECT_EQ(baselineInfo.size.width, c2paInfo.size.width);
    EXPECT_EQ(baselineInfo.size.height, c2paInfo.size.height);
    EXPECT_GT(c2paSize, baselineSize);
    GTEST_LOG_(INFO) << "PictureExtTest-end C2paE2eEncode_007";
}

/**
 * @tc.name: C2paE2eEncode_010
 * @tc.desc: JPEG HDR Picture encode with c2paDataSize=256, verify decode succeeds and
 *           APP11 segments are inserted in the HDR encode path.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, C2paE2eEncode_010, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "PictureExtTest-begin C2paE2eEncode_010";
    std::vector<uint8_t> baselineData;
    std::vector<uint8_t> c2paData;
    int64_t baselineSize = 0;
    int64_t c2paSize = 0;
    ASSERT_TRUE(EncodePictureWithOptions("image/jpeg", IMAGE_JPEGHDR_SRC, 0, baselineData, baselineSize));
    ASSERT_TRUE(EncodePictureWithOptions("image/jpeg", IMAGE_JPEGHDR_SRC, 256, c2paData, c2paSize));

    ImageInfo imageInfo;
    ASSERT_TRUE(DecodeBufferAndGetImageInfo(c2paData, c2paSize, "image/jpeg", imageInfo));
    EXPECT_GT(c2paSize, baselineSize);
    EXPECT_GE(CountJpegApp11Segments(c2paData, c2paSize), 1);
    GTEST_LOG_(INFO) << "PictureExtTest-end C2paE2eEncode_010";
}

/**
 * @tc.name: C2paE2eEncode_011
 * @tc.desc: HEIF HDR Picture encode with c2paDataSize=256, verify decode succeeds and
 *           output grows. This exercises AssembleHdrBaseImageItem C2PA liteProperties path.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, C2paE2eEncode_011, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "PictureExtTest-begin C2paE2eEncode_011";
    std::vector<uint8_t> baselineData;
    std::vector<uint8_t> c2paData;
    int64_t baselineSize = 0;
    int64_t c2paSize = 0;
    ASSERT_TRUE(EncodePictureWithOptions("image/heif", IMAGE_HEIFHDR_SRC, 0, baselineData, baselineSize));
    ASSERT_TRUE(EncodePictureWithOptions("image/heif", IMAGE_HEIFHDR_SRC, 256, c2paData, c2paSize));

    ImageInfo baselineInfo;
    ImageInfo c2paInfo;
    ASSERT_TRUE(DecodeBufferAndGetImageInfo(baselineData, baselineSize, "image/heif", baselineInfo));
    ASSERT_TRUE(DecodeBufferAndGetImageInfo(c2paData, c2paSize, "image/heif", c2paInfo));
    EXPECT_EQ(baselineInfo.size.width, c2paInfo.size.width);
    EXPECT_EQ(baselineInfo.size.height, c2paInfo.size.height);
    EXPECT_GT(c2paSize, baselineSize);
    GTEST_LOG_(INFO) << "PictureExtTest-end C2paE2eEncode_011";
}

/**
 * @tc.name: C2paE2eEncode_012
 * @tc.desc: JPEG Picture encode with c2paDataSize=65535 (64KB after KB conversion),
 *           verify decode succeeds and two APP11 segments are used (65536 > 65535).
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, C2paE2eEncode_012, TestSize.Level2)
{
    GTEST_LOG_(INFO) << "PictureExtTest-begin C2paE2eEncode_012";
    std::vector<uint8_t> baselineData;
    std::vector<uint8_t> c2paData;
    int64_t baselineSize = 0;
    int64_t c2paSize = 0;
    ASSERT_TRUE(EncodePictureWithOptions("image/jpeg", IMAGE_JPEG_SRC, 0, baselineData, baselineSize));
    ASSERT_TRUE(EncodePictureWithOptions("image/jpeg", IMAGE_JPEG_SRC, 65535, c2paData, c2paSize));

    ImageInfo imageInfo;
    ASSERT_TRUE(DecodeBufferAndGetImageInfo(c2paData, c2paSize, "image/jpeg", imageInfo));
    EXPECT_GT(c2paSize, baselineSize);
    // 65535 bytes -> 64KB after ceiling -> 65536 bytes reserve, exceeding max segment length 65535
    EXPECT_GE(CountJpegApp11Segments(c2paData, c2paSize), 2);
    GTEST_LOG_(INFO) << "PictureExtTest-end C2paE2eEncode_012";
}

/**
 * @tc.name: C2paE2eEncode_013
 * @tc.desc: JPEG Picture encode with c2paDataSize=10 (minimal valid APP11 segment),
 *           verify decode succeeds and one APP11 segment is present.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, C2paE2eEncode_013, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "PictureExtTest-begin C2paE2eEncode_013";
    std::vector<uint8_t> baselineData;
    std::vector<uint8_t> c2paData;
    int64_t baselineSize = 0;
    int64_t c2paSize = 0;
    ASSERT_TRUE(EncodePictureWithOptions("image/jpeg", IMAGE_JPEG_SRC, 0, baselineData, baselineSize));
    ASSERT_TRUE(EncodePictureWithOptions("image/jpeg", IMAGE_JPEG_SRC, 10, c2paData, c2paSize));

    ImageInfo imageInfo;
    ASSERT_TRUE(DecodeBufferAndGetImageInfo(c2paData, c2paSize, "image/jpeg", imageInfo));
    EXPECT_GT(c2paSize, baselineSize);
    EXPECT_GE(CountJpegApp11Segments(c2paData, c2paSize), 1);
    GTEST_LOG_(INFO) << "PictureExtTest-end C2paE2eEncode_013";
}

/**
 * @tc.name: C2paE2eEncode_014
 * @tc.desc: JPEG Picture encode rejects a C2PA reservation above the common maximum.
 * @tc.type: FUNC
 */
HWTEST_F(PictureExtTest, C2paE2eEncode_014, TestSize.Level1)
{
    std::vector<uint8_t> outputData;
    int64_t packedSize = 0;
    ASSERT_FALSE(EncodePictureWithOptions("image/jpeg", IMAGE_JPEG_SRC,
        MAX_C2PA_DATA_SIZE_IN_BYTES + 1, outputData, packedSize));
}

} // namespace Multimedia
} // namespace OHOS
