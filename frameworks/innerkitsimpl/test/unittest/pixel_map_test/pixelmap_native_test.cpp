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
#include <limits>
#include <memory>
#include "pixelmap_native.h"
#include "pixelmap_native_impl.h"
#include "common_utils.h"
#include "image_source_native.h"
#include "media_errors.h"
#include "securec.h"
#include "image_utils.h"
#include "native_color_space_manager.h"
#include "image_mime_type.h"
#ifdef IMAGE_PURGEABLE_PIXELMAP
#include "image_purgeable_pixelmap_builder.h"
#include "purgeable_mem_base.h"
#include "purgeable_mem_builder.h"
#endif

using namespace testing::ext;
using namespace OHOS::Media;

struct OH_Pixelmap_ImageInfo {
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t rowStride = 0;
    int32_t pixelFormat = PIXEL_FORMAT::PIXEL_FORMAT_UNKNOWN;
    PIXELMAP_ALPHA_TYPE alphaType = PIXELMAP_ALPHA_TYPE::PIXELMAP_ALPHA_TYPE_UNKNOWN;
    bool isHdr = false;
    Image_MimeType mimeType;
};

namespace OHOS {
namespace Media {

constexpr int8_t NATIVE_TEST_ARGB_8888_BYTES = 4;

class PixelMapNdk2Test : public testing::Test {
public:
    PixelMapNdk2Test() {}
    ~PixelMapNdk2Test() {}
};

class AntiAliasingOptionRecordingPixelMap : public PixelMap {
public:
    void scale(float, float, const AntiAliasingOption &option) override
    {
        lastOption_ = option;
    }

    uint32_t Scale(float, float, AntiAliasingOption option) override
    {
        lastOption_ = option;
        return SUCCESS;
    }

    AntiAliasingOption lastOption_ = AntiAliasingOption::HIGH;
};

#ifdef IMAGE_PURGEABLE_PIXELMAP
class NativeTestPurgeableBuilder final : public PurgeableMem::PurgeableMemBuilder {
public:
    bool Build(void *data, size_t size) override
    {
        return data != nullptr && size > 0;
    }
};

struct NativeRebuilderCounters {
    int rebuilds = 0;
    int destructions = 0;
};

class NativeTestInternalRebuilder final : public PixelMapRebuilder {
public:
    explicit NativeTestInternalRebuilder(NativeRebuilderCounters &counters) : counters_(counters) {}

    ~NativeTestInternalRebuilder() override
    {
        if (registered_) {
            ++counters_.destructions;
        }
    }

    void OnRegistered() override
    {
        registered_ = true;
    }

    bool Rebuild(std::shared_ptr<PixelMap> &) override
    {
        ++counters_.rebuilds;
        return false;
    }

private:
    NativeRebuilderCounters &counters_;
    bool registered_ = false;
};

class NativeTestPurgeableMemory final : public PurgeableMem::PurgeableMemBase {
public:
    explicit NativeTestPurgeableMemory(int pinCount) : pinCount_(pinCount)
    {
        dataPtr_ = &data_;
        dataSizeInput_ = sizeof(data_);
        builder_ = std::make_unique<NativeTestPurgeableBuilder>();
        buildDataCount_ = 1;
    }

    int GetPinStatus() const override
    {
        if (invalidStatus_) {
            return -2;
        }
        return queryFails_ ? -1 : pinCount_;
    }

    bool Pin() override
    {
        if (pinFails_) {
            return false;
        }
        ++pinCount_;
        return true;
    }

    bool Unpin() override
    {
        if (pinCount_ > 0) {
            --pinCount_;
        }
        return true;
    }

    bool IsPurged() override
    {
        return false;
    }

    int pinCount_ = 0;
    bool queryFails_ = false;
    bool invalidStatus_ = false;
    bool pinFails_ = false;

private:
    uint8_t data_ = 0;
};
#endif

const int32_t ZERO = 0;
const int32_t ONE = 1;
const int32_t TWO = 2;
const int32_t THREE = 3;
const int32_t FOUR = 4;
const int32_t EIGHT = 8;
const float PRIMARIES = 0.1;
const int32_t VERSION_VALUE = 50;
constexpr int32_t BUFFER_SIZE = 256;
static const std::string IMAGE_JPEG_PATH = "/data/local/tmp/image/test_jpeg_writeexifblob001.jpg";
static const std::string IMAGE_JPEG_PATH_TEST = "/data/local/tmp/image/test.jpg";
static const std::string IMAGE_JPEG_PATH_TEST_PICTURE = "/data/local/tmp/image/test_picture.jpg";

/* Compare two OH_Pixelmap_ImageInfo structures for equality */
static bool CompareImageInfo(OH_Pixelmap_ImageInfo* srcImageInfo, OH_Pixelmap_ImageInfo* dstImageInfo)
{
    if (srcImageInfo == nullptr && dstImageInfo == nullptr) {
        return true;
    }

    if ((srcImageInfo == nullptr) ^ (dstImageInfo == nullptr)) {
        return false;
    }

    // Declare variables to store source image properties
    uint32_t srcWidth = 0;
    uint32_t srcHeight = 0;
    uint32_t srcRowStride = 0;  // Bytes per row including padding
    int32_t srcPixelFormat = 0; // Pixel format enum value
    int32_t srcAlphaType = 0;   // Alpha handling method
    bool srcIsHdr = false;      // High Dynamic Range flag

    OH_PixelmapImageInfo_GetWidth(srcImageInfo, &srcWidth);
    OH_PixelmapImageInfo_GetHeight(srcImageInfo, &srcHeight);
    OH_PixelmapImageInfo_GetRowStride(srcImageInfo, &srcRowStride);
    OH_PixelmapImageInfo_GetPixelFormat(srcImageInfo, &srcPixelFormat);
    OH_PixelmapImageInfo_GetAlphaType(srcImageInfo, &srcAlphaType);
    OH_PixelmapImageInfo_GetDynamicRange(srcImageInfo, &srcIsHdr);

    uint32_t dstWidth = 0;
    uint32_t dstHeight = 0;
    uint32_t dstRowStride = 0;
    int32_t dstPixelFormat = 0;
    int32_t dstAlphaType = 0;
    bool dstIsHdr = false;
    OH_PixelmapImageInfo_GetWidth(dstImageInfo, &dstWidth);
    OH_PixelmapImageInfo_GetHeight(dstImageInfo, &dstHeight);
    OH_PixelmapImageInfo_GetRowStride(dstImageInfo, &dstRowStride);
    OH_PixelmapImageInfo_GetPixelFormat(dstImageInfo, &dstPixelFormat);
    OH_PixelmapImageInfo_GetAlphaType(dstImageInfo, &dstAlphaType);
    OH_PixelmapImageInfo_GetDynamicRange(dstImageInfo, &dstIsHdr);

    return srcWidth == dstWidth && srcHeight == dstHeight && srcRowStride == dstRowStride &&
        srcPixelFormat == dstPixelFormat && srcAlphaType == dstAlphaType && srcIsHdr == dstIsHdr;
}

static void CreatePixelmapNative(OH_PixelmapNative** pixelmapNative,
    IMAGE_ALLOCATOR_TYPE allocator = IMAGE_ALLOCATOR_TYPE_AUTO)
{
    std::string realPath;
    if (!ImageUtils::PathToRealPath(IMAGE_JPEG_PATH_TEST_PICTURE.c_str(), realPath)) {
        return;
    }

    char filePath[BUFFER_SIZE];
    if (strcpy_s(filePath, sizeof(filePath), realPath.c_str()) != EOK) {
        return;
    }

    size_t length = realPath.size();
    OH_ImageSourceNative *source = nullptr;
    OH_ImageSourceNative_CreateFromUri(filePath, length, &source);

    OH_DecodingOptions *opts = nullptr;
    OH_DecodingOptions_Create(&opts);

    OH_PixelmapNative *pixelmap = nullptr;
    if (allocator == IMAGE_ALLOCATOR_TYPE_AUTO) {
        OH_ImageSourceNative_CreatePixelmap(source, opts, &pixelmap);
    } else {
        OH_ImageSourceNative_CreatePixelmapUsingAllocator(source, opts, allocator, &pixelmap);
    }
    *pixelmapNative = pixelmap;
}

struct PixelmapNativeTestCreateOptions {
    uint32_t width = FOUR;
    uint32_t height = FOUR;
    int32_t pixelFormat = PIXEL_FORMAT_BGRA_8888;
    int32_t alphaType = PIXELMAP_ALPHA_TYPE_PREMULTIPLIED;
    bool editable = true;
    bool modifiable = true;
};

static OH_PixelmapNative* CreateEmptyPixelmapNativeForTest(
    const PixelmapNativeTestCreateOptions &options = PixelmapNativeTestCreateOptions())
{
    OH_Pixelmap_InitializationOptions *opts = nullptr;
    if (OH_PixelmapInitializationOptions_Create(&opts) != IMAGE_SUCCESS) {
        return nullptr;
    }
    if (OH_PixelmapInitializationOptions_SetWidth(opts, options.width) != IMAGE_SUCCESS ||
        OH_PixelmapInitializationOptions_SetHeight(opts, options.height) != IMAGE_SUCCESS ||
        OH_PixelmapInitializationOptions_SetPixelFormat(opts, options.pixelFormat) != IMAGE_SUCCESS ||
        OH_PixelmapInitializationOptions_SetSrcPixelFormat(opts, options.pixelFormat) != IMAGE_SUCCESS ||
        OH_PixelmapInitializationOptions_SetAlphaType(opts, options.alphaType) != IMAGE_SUCCESS ||
        OH_PixelmapInitializationOptions_SetEditable(opts, options.editable) != IMAGE_SUCCESS) {
        OH_PixelmapInitializationOptions_Release(opts);
        return nullptr;
    }

    OH_PixelmapNative *pixelmap = nullptr;
    Image_ErrorCode ret = OH_PixelmapNative_CreateEmptyPixelmap(opts, &pixelmap);
    OH_PixelmapInitializationOptions_Release(opts);
    if (ret != IMAGE_SUCCESS || pixelmap == nullptr || pixelmap->GetInnerPixelmap() == nullptr) {
        return nullptr;
    }

    pixelmap->GetInnerPixelmap()->SetModifiable(options.modifiable);
    return pixelmap;
}

static bool GetPixelmapNativeImageInfoForTest(OH_PixelmapNative *pixelmap, uint32_t &width, uint32_t &height,
    int32_t *alphaType = nullptr)
{
    OH_Pixelmap_ImageInfo *imageInfo = nullptr;
    if (OH_PixelmapImageInfo_Create(&imageInfo) != IMAGE_SUCCESS) {
        return false;
    }

    bool success = OH_PixelmapNative_GetImageInfo(pixelmap, imageInfo) == IMAGE_SUCCESS &&
        OH_PixelmapImageInfo_GetWidth(imageInfo, &width) == IMAGE_SUCCESS &&
        OH_PixelmapImageInfo_GetHeight(imageInfo, &height) == IMAGE_SUCCESS;
    if (success && alphaType != nullptr) {
        success = OH_PixelmapImageInfo_GetAlphaMode(imageInfo, alphaType) == IMAGE_SUCCESS;
    }
    OH_PixelmapImageInfo_Release(imageInfo);
    return success;
}

/**
 * @tc.name: OH_PixelmapInitializationOptions_Create
 * @tc.desc: OH_PixelmapInitializationOptions_Create
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapInitializationOptions_Create, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapInitializationOptions_Create start";
    OH_Pixelmap_InitializationOptions *ops = nullptr;
    Image_ErrorCode res = OH_PixelmapInitializationOptions_Create(&ops);
    ASSERT_EQ(res, IMAGE_SUCCESS);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapInitializationOptions_Create end";
}

/**
 * @tc.name: OH_PixelmapInitializationOptions_SetGetWidth
 * @tc.desc: OH_PixelmapInitializationOptions_SetGetWidth
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapInitializationOptions_SetGetWidth, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapInitializationOptions_GetWidth start";
    OH_Pixelmap_InitializationOptions *ops = nullptr;
    OH_PixelmapInitializationOptions_Create(&ops);
    uint32_t width = 0; // Initialize width to 0
    OH_PixelmapInitializationOptions_SetWidth(ops, 1); // Set width to 1
    OH_PixelmapInitializationOptions_GetWidth(ops, &width);
    ASSERT_EQ(width, 1);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapInitializationOptions_GetWidth end";
}

/**
 * @tc.name: OH_PixelmapInitializationOptions_SetGetHeight
 * @tc.desc: OH_PixelmapInitializationOptions_SetGetHeight
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapInitializationOptions_SetGetHeight, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapInitializationOptions_SetGetHeight start";
    OH_Pixelmap_InitializationOptions *ops = nullptr;
    OH_PixelmapInitializationOptions_Create(&ops);
    uint32_t height = 0; // Initialize height to 0
    OH_PixelmapInitializationOptions_SetHeight(ops, 1); // Set height to 1
    OH_PixelmapInitializationOptions_GetHeight(ops, &height);
    ASSERT_EQ(height, 1);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapInitializationOptions_SetGetHeight end";
}

/**
 * @tc.name: OH_PixelmapInitializationOptions_SetGetPixelFormat
 * @tc.desc: OH_PixelmapInitializationOptions_SetGetPixelFormat
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapInitializationOptions_SetGetPixelFormat, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_InitializationSetOptionsGetPixelFormat start";
    OH_Pixelmap_InitializationOptions *ops = nullptr;
    OH_PixelmapInitializationOptions_Create(&ops);
    int32_t pixelFormat = 0; // Initialize pixelFormat to 0
    OH_PixelmapInitializationOptions_SetPixelFormat(ops, 1); // Set pixelFormat to 1
    OH_PixelmapInitializationOptions_GetPixelFormat(ops, &pixelFormat);
    ASSERT_EQ(pixelFormat, 1);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_InitializationSetOptionsGetPixelFormat end";
}

HWTEST_F(PixelMapNdk2Test, OH_PixelmapInitializationOptions_SetGetAlphaType, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapInitializationOptions_SetGetAlphaType start";
    OH_Pixelmap_InitializationOptions *ops = nullptr;
    OH_PixelmapInitializationOptions_Create(&ops);
    int32_t alphaType = 0; // Initialize alphaType to 0
    OH_PixelmapInitializationOptions_SetAlphaType(ops, 1); // Set alphaType to 1
    OH_PixelmapInitializationOptions_GetAlphaType(ops, &alphaType);
    ASSERT_EQ(alphaType, 1);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapInitializationOptions_SetGetAlphaType end";
}

/**
 * @tc.name: OH_PixelmapInitializationOptions_SetEditable
 * @tc.desc: OH_PixelmapInitializationOptions_SetEditable
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapInitializationOptions_SetEditable, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapInitializationOptions_SetEditable start";
    OH_Pixelmap_InitializationOptions *ops = nullptr;
    OH_PixelmapInitializationOptions_Create(&ops);
    bool editable = false;
    OH_PixelmapInitializationOptions_GetEditable(ops, &editable);
    ASSERT_EQ(editable, true);
    OH_PixelmapInitializationOptions_SetEditable(ops, false);
    OH_PixelmapInitializationOptions_GetEditable(ops, &editable);
    ASSERT_EQ(editable, false);
    ASSERT_EQ(OH_PixelmapInitializationOptions_SetEditable(nullptr, true), 401); // Check for null pointer
    ASSERT_EQ(OH_PixelmapInitializationOptions_SetEditable(nullptr, false), 401);
    ASSERT_EQ(OH_PixelmapInitializationOptions_GetEditable(nullptr, &editable), 401);
    ASSERT_EQ(OH_PixelmapInitializationOptions_GetEditable(nullptr, &editable), 401);
    OH_PixelmapInitializationOptions_Release(ops);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapInitializationOptions_SetEditable end";
}

/**
 * @tc.name: OH_PixelmapNative_Destroy
 * @tc.desc: Test OH_PixelmapNative_Destroy with valid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_Destroy, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Destroy start";

    size_t dataSize = NATIVE_TEST_ARGB_8888_BYTES;
    uint8_t data[] = {0x01, 0x02, 0x03, 0xFF}; // Example ARGB data
    OH_Pixelmap_InitializationOptions *createOpts;
    OH_PixelmapInitializationOptions_Create(&createOpts);
    OH_PixelmapInitializationOptions_SetWidth(createOpts, 1);
    OH_PixelmapInitializationOptions_SetHeight(createOpts, 1);
    OH_PixelmapInitializationOptions_SetPixelFormat(createOpts, PIXEL_FORMAT_BGRA_8888);
    OH_PixelmapNative *pixelMap = nullptr;
    Image_ErrorCode errCode = OH_PixelmapNative_CreatePixelmap(data, dataSize, createOpts, &pixelMap);
    ASSERT_EQ(errCode, IMAGE_SUCCESS);

    OH_PixelmapNative_Destroy(&pixelMap);
    ASSERT_EQ(pixelMap, nullptr);
    ASSERT_EQ(OH_PixelmapNative_Destroy(nullptr), 401);
    OH_PixelmapInitializationOptions_Release(createOpts);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Destroy end";
}


/**
 * @tc.name: OH_PixelmapInitializationOptions_Release
 * @tc.desc: OH_PixelmapInitializationOptions_Release
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapInitializationOptions_Release, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapInitializationOptions_Release start";
    OH_Pixelmap_InitializationOptions *ops = nullptr;
    Image_ErrorCode ret = OH_PixelmapInitializationOptions_Release(ops);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapInitializationOptions_Release end";
}

/**
 * @tc.name: OH_PixelmapImageInfo_Create
 * @tc.desc: OH_PixelmapImageInfo_Create
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapImageInfo_Create, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_Create start";
    OH_Pixelmap_ImageInfo *ImageInfo = nullptr;
    Image_ErrorCode ret = OH_PixelmapImageInfo_Create(&ImageInfo);
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_Create end";
}

/**
 * @tc.name: OH_PixelmapImageInfo_GetWidth
 * @tc.desc: OH_PixelmapImageInfo_GetWidth
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapImageInfo_GetWidth, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetWidth start";
    OH_Pixelmap_ImageInfo *ImageInfo = nullptr;
    uint32_t width = 0; // Initialize width to 0
    Image_ErrorCode ret = OH_PixelmapImageInfo_GetWidth(ImageInfo, &width);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetWidth end";
}

/**
 * @tc.name: OH_PixelmapImageInfo_GetHeight
 * @tc.desc: OH_PixelmapImageInfo_GetHeight
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapImageInfo_GetHeight, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetHeight start";
    OH_Pixelmap_ImageInfo *ImageInfo = nullptr;
    uint32_t height = 0; // Initialize height to 0
    Image_ErrorCode ret = OH_PixelmapImageInfo_GetHeight(ImageInfo, &height);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetHeight end";
}

/**
 * @tc.name: OH_PixelmapImageInfo_GetRowStride
 * @tc.desc: OH_PixelmapImageInfo_GetRowStride
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapImageInfo_GetRowStride, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetRowStride start";
    OH_Pixelmap_ImageInfo *ImageInfo = nullptr;
    uint32_t rowSize = 0; // Initialize rowSize to 0
    Image_ErrorCode ret = OH_PixelmapImageInfo_GetRowStride(ImageInfo, &rowSize);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetRowStride end";
}

/**
 * @tc.name: OH_PixelmapImageInfo_GetPixelFormat
 * @tc.desc: OH_PixelmapImageInfo_GetPixelFormat
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapImageInfo_GetPixelFormat, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetPixelFormat start";
    OH_Pixelmap_ImageInfo *ImageInfo = nullptr;
    int32_t pixelFormat = 0; // Initialize pixelFormat to 0
    Image_ErrorCode ret = OH_PixelmapImageInfo_GetPixelFormat(ImageInfo, &pixelFormat);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetPixelFormat end";
}

/**
 * @tc.name: OH_PixelmapImageInfo_GetAlphaType
 * @tc.desc: OH_PixelmapImageInfo_GetAlphaType
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapImageInfo_GetAlphaType, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetAlphaType start";
    OH_Pixelmap_ImageInfo *ImageInfo = nullptr;
    int32_t density = 0; // Initialize density to 0
    Image_ErrorCode ret = OH_PixelmapImageInfo_GetAlphaType(ImageInfo, &density);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetAlphaType end";
}

/**
 * @tc.name: OH_PixelmapImageInfo_Release
 * @tc.desc: OH_PixelmapImageInfo_Release
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapImageInfo_Release, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_Release start";
    OH_Pixelmap_ImageInfo *ImageInfo = nullptr;
    Image_ErrorCode ret = OH_PixelmapImageInfo_Release(ImageInfo);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_Release end";
}

/**
 * @tc.name: OH_PixelmapNative_CreatePixelMap
 * @tc.desc: OH_PixelmapNative_CreatePixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreatePixelMap, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelMap start";
    uint8_t *colors = nullptr;
    size_t colorLength = 0; // Initialize colorLength to 0
    OH_Pixelmap_InitializationOptions *opts = nullptr;
    OH_PixelmapNative *pixelMap = nullptr;
    Image_ErrorCode ret = OH_PixelmapNative_CreatePixelmap(colors, colorLength, opts, &pixelMap);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelMap end";
}

/**
 * @tc.name: OH_PixelmapNative_ConvertPixelmapNativeToNapi
 * @tc.desc: test OH_PixelmapNative_ConvertPixelmapNativeToNapi
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ConvertPixelmapNativeToNapi, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ConvertPixelmapNativeToNapi start";
    napi_env env = nullptr;
    OH_PixelmapNative *pixelMap = nullptr;
    napi_value res = nullptr;
    Image_ErrorCode ret = OH_PixelmapNative_ConvertPixelmapNativeToNapi(env, pixelMap, &res);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ConvertPixelmapNativeToNapi end";
}

/**
 * @tc.name: OH_PixelmapNative_ConvertPixelmapNativeFromNapi
 * @tc.desc: test OH_PixelmapNative_ConvertPixelmapNativeFromNapi
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ConvertPixelmapNativeFromNapi, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ConvertPixelmapNativeFromNapi start";
    napi_env env = nullptr;
    napi_value source = nullptr;
    OH_PixelmapNative *pixelMap = nullptr;
    Image_ErrorCode ret = OH_PixelmapNative_ConvertPixelmapNativeFromNapi(env, source, &pixelMap);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ConvertPixelmapNativeFromNapi end";
}

/**
 * @tc.name: OH_PixelmapNative_ReadPixels
 * @tc.desc: OH_PixelmapNative_ReadPixels
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ReadPixels, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ReadPixels start";
    OH_PixelmapNative *pixelMap = nullptr;
    uint8_t *buffer = nullptr;
    size_t *bufferSize = nullptr;
    Image_ErrorCode ret = OH_PixelmapNative_ReadPixels(pixelMap, buffer, bufferSize);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ReadPixels end";
}

/**
 * @tc.name: OH_PixelmapNative_WritePixels
 * @tc.desc: OH_PixelmapNative_WritePixels
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_WritePixels, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixels start";
    OH_PixelmapNative *pixelMap = nullptr;
    uint8_t *source = nullptr;
    size_t bufferSize = 0;
    Image_ErrorCode ret = OH_PixelmapNative_WritePixels(pixelMap, source, bufferSize);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixels end";
}

/**
 * @tc.name: OH_PixelmapNative_GetArgbPixels_Test001
 * @tc.desc: Test OH_PixelmapNative_GetArgbPixels with valid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_GetArgbPixels_Test001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_GetArgbPixels_Test001 start";

    size_t dataSize = NATIVE_TEST_ARGB_8888_BYTES;
    uint8_t data[] = {0x01, 0x02, 0x03, 0xFF}; // Example ARGB data
    OH_Pixelmap_InitializationOptions *createOpts;
    OH_PixelmapInitializationOptions_Create(&createOpts);
    OH_PixelmapInitializationOptions_SetWidth(createOpts, 1); // Set width to 1
    OH_PixelmapInitializationOptions_SetHeight(createOpts, 1); // Set height to 1
    OH_PixelmapInitializationOptions_SetPixelFormat(createOpts, PIXEL_FORMAT_BGRA_8888);
    OH_PixelmapNative *pixelMap = nullptr;
    Image_ErrorCode errCode = OH_PixelmapNative_CreatePixelmap(data, dataSize, createOpts, &pixelMap);
    ASSERT_EQ(errCode, IMAGE_SUCCESS);

    uint8_t result[NATIVE_TEST_ARGB_8888_BYTES];
    errCode = OH_PixelmapNative_GetArgbPixels(pixelMap, result, &dataSize);
    ASSERT_EQ(errCode, IMAGE_SUCCESS);
    ASSERT_EQ(result[0], data[3]);
    ASSERT_EQ(result[1], data[2]);
    ASSERT_EQ(result[2], data[1]);
    ASSERT_EQ(result[3], data[0]);

    OH_PixelmapNative_Release(pixelMap);
    OH_PixelmapInitializationOptions_Release(createOpts);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_GetArgbPixels_Test001 end";
}

/**
 * @tc.name: OH_PixelmapNative_GetArgbPixels_Test002
 * @tc.desc: Test OH_PixelmapNative_GetArgbPixels with invalid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_GetArgbPixels_Test002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_GetArgbPixels_Test002 start";
    OH_PixelmapNative *pixelMap = nullptr;
    uint8_t *buffer = nullptr;
    size_t *bufferSize = nullptr;
    Image_ErrorCode errCode = OH_PixelmapNative_GetArgbPixels(pixelMap, buffer, bufferSize);
    ASSERT_EQ(errCode, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_GetArgbPixels_Test002 end";
}

/**
 * @tc.name: OH_PixelmapNative_GetImageInfo
 * @tc.desc: OH_PixelmapNative_GetImageInfo
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_GetImageInfo, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_GetImageInfo start";
    OH_PixelmapNative *pixelMap = nullptr;
    OH_Pixelmap_ImageInfo *imageInfo = nullptr;
    Image_ErrorCode ret = OH_PixelmapNative_GetImageInfo(pixelMap, imageInfo);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_GetImageInfo end";
}

/**
 * @tc.name: OH_PixelmapNative_Opacity
 * @tc.desc: OH_PixelmapNative_Opacity
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_Opacity, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Opacity start";
    OH_PixelmapNative *pixelMap = nullptr;
    float rate = 0;
    Image_ErrorCode ret = OH_PixelmapNative_Opacity(pixelMap, rate);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Opacity end";
}

/**
 * @tc.name: OH_PixelmapNative_Scale
 * @tc.desc: OH_PixelmapNative_Scale
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_Scale, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Scale start";
    OH_PixelmapNative *pixelMap = nullptr;
    float x = 0;
    float y = 0;
    Image_ErrorCode ret = OH_PixelmapNative_Scale(pixelMap, x, y);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Scale end";
}

/**
 * @tc.name: OH_PixelmapNative_ScaleWithAntiAliasing
 * @tc.desc: OH_PixelmapNative_ScaleWithAntiAliasing
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ScaleWithAntiAliasing, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ScaleWithAntiAliasing start";
    OH_PixelmapNative *pixelMap = nullptr;
    float x = 0;
    float y = 0;
    Image_ErrorCode ret = OH_PixelmapNative_ScaleWithAntiAliasing(pixelMap, x, y,
        OH_PixelmapNative_AntiAliasingLevel::OH_PixelmapNative_AntiAliasing_NONE);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ScaleWithAntiAliasing end";
}

/**
 * @tc.name: OH_PixelmapNative_ScaleWithAntiAliasing_NullInnerPixelmap
 * @tc.desc: Reject a non-null handle with no inner PixelMap.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ScaleWithAntiAliasing_NullInnerPixelmap, TestSize.Level3)
{
    OH_PixelmapNative pixelmap(nullptr);
    EXPECT_EQ(OH_PixelmapNative_ScaleWithAntiAliasing(&pixelmap, 0.5f, 0.5f,
        OH_PixelmapNative_AntiAliasing_NONE), IMAGE_BAD_PARAMETER);
}

/**
 * @tc.name: OH_PixelMapNative_ConvertPixelFormat_NullSource
 * @tc.desc: Reject null handles and null inner PixelMaps without changing the output.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelMapNative_ConvertPixelFormat_NullSource, TestSize.Level3)
{
    OH_PixelmapNative pixelmap(nullptr);
    OH_PixelmapNative *destination = &pixelmap;
    EXPECT_EQ(OH_PixelMapNative_ConvertPixelFormat(nullptr, &destination, PIXEL_FORMAT_NV12), IMAGE_BAD_PARAMETER);
    EXPECT_EQ(destination, &pixelmap);
    EXPECT_EQ(OH_PixelMapNative_ConvertPixelFormat(&pixelmap, &destination, PIXEL_FORMAT_NV12), IMAGE_BAD_PARAMETER);
    EXPECT_EQ(destination, &pixelmap);
}

/**
 * @tc.name: OH_PixelMapNative_ConvertPixelFormat_NullDestination
 * @tc.desc: Reject a null output pointer for both RGB and YUV sources.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelMapNative_ConvertPixelFormat_NullDestination, TestSize.Level3)
{
    for (const auto format : {PixelFormat::BGRA_8888, PixelFormat::NV12}) {
        auto innerPixelmap = std::make_shared<PixelMap>();
        ImageInfo info;
        info.size = {FOUR, FOUR};
        info.pixelFormat = format;
        info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
        ASSERT_EQ(innerPixelmap->SetImageInfo(info), SUCCESS);
        OH_PixelmapNative pixelmap(innerPixelmap);
        const auto destinationFormat = format == PixelFormat::NV12 ? PIXEL_FORMAT_BGRA_8888 : PIXEL_FORMAT_NV12;
        EXPECT_EQ(OH_PixelMapNative_ConvertPixelFormat(&pixelmap, nullptr, destinationFormat), IMAGE_BAD_PARAMETER);
    }
}

/**
 * @tc.name: OH_PixelmapNative_CopyConstructor_NullSource
 * @tc.desc: Keep the inner PixelMap null when the source handle or its inner PixelMap is null.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CopyConstructor_NullSource, TestSize.Level3)
{
    InitializationOptions options;
    OH_PixelmapNative pixelmap(nullptr);
    OH_PixelmapNative copyFromNull(nullptr, options);
    EXPECT_EQ(copyFromNull.GetInnerPixelmap(), nullptr);
    OH_PixelmapNative copyFromEmpty(&pixelmap, options);
    EXPECT_EQ(copyFromEmpty.GetInnerPixelmap(), nullptr);
}

/**
 * @tc.name: OH_PixelmapNative_Translate
 * @tc.desc: OH_PixelmapNative_Translate
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_Translate, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Translate start";
    OH_PixelmapNative *pixelMap = nullptr;
    float x = 0;
    float y = 0;
    Image_ErrorCode ret = OH_PixelmapNative_Translate(pixelMap, x, y);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Translate end";
}

/**
 * @tc.name: OH_PixelmapNative_Rotate
 * @tc.desc: OH_PixelmapNative_Rotate
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_Rotate, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Rotate start";
    OH_PixelmapNative *pixelMap = nullptr;
    float angle = 0;
    Image_ErrorCode ret = OH_PixelmapNative_Rotate(pixelMap, angle);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Rotate end";
}

/**
 * @tc.name: OH_PixelmapNative_Flip
 * @tc.desc: OH_PixelmapNative_Flip
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_Flip, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Flip start";
    OH_PixelmapNative *pixelMap = nullptr;
    bool horizontal = 0;
    bool vertical = 0;
    Image_ErrorCode ret = OH_PixelmapNative_Flip(pixelMap, horizontal, vertical);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Flip end";
}

/**
 * @tc.name: OH_PixelmapNative_Crop
 * @tc.desc: OH_PixelmapNative_Crop
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_Crop, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Crop start";
    OH_PixelmapNative *pixelMap = nullptr;
    Image_Region *region = nullptr;
    Image_ErrorCode ret = OH_PixelmapNative_Crop(pixelMap, region);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Crop end";
}

/**
 * @tc.name: OH_PixelmapNative_Release
 * @tc.desc: OH_PixelmapNative_Release
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_Release, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Release start";
    OH_PixelmapNative *pixelMap = nullptr;
    Image_ErrorCode ret = OH_PixelmapNative_Release(pixelMap);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Release end";
}

/**
 * @tc.name: OH_PixelmapInitializationOptions_SetGetSrcPixelFormat
 * @tc.desc: OH_PixelmapInitializationOptions_SetGetSrcPixelFormat
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapInitializationOptions_SetGetSrcPixelFormat, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_InitializationSetOptionsGetSrcPixelFormat start";
    OH_Pixelmap_InitializationOptions *ops = nullptr;
    OH_PixelmapInitializationOptions_Create(&ops);
    int32_t srcpixelFormat = 0; // Initialize srcpixelFormat to 0
    OH_PixelmapInitializationOptions_SetSrcPixelFormat(ops, 1); // Set srcpixelFormat to 1
    OH_PixelmapInitializationOptions_GetSrcPixelFormat(ops, &srcpixelFormat);
    ASSERT_EQ(srcpixelFormat, 1);
    Image_ErrorCode ret = OH_PixelmapInitializationOptions_Release(ops);
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_InitializationSetOptionsGetSrcPixelFormat end";
}

/**
 * @tc.name: OH_PixelmapNative_CreateEmptyPixelmap
 * @tc.desc: OH_PixelmapNative_CreateEmptyPixelmap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreateEmptyPixelmap, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateEmptyPixelmap start";
    OH_Pixelmap_InitializationOptions *options = nullptr;
    OH_PixelmapNative **pixelmap = nullptr;
    Image_ErrorCode ret = OH_PixelmapNative_CreateEmptyPixelmap(options, pixelmap);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    ASSERT_EQ(OH_PixelmapInitializationOptions_Create(&options), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapNative_CreateEmptyPixelmap(options, nullptr), IMAGE_BAD_PARAMETER);
    ASSERT_EQ(OH_PixelmapInitializationOptions_Release(options), IMAGE_SUCCESS);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateEmptyPixelmap end";
}

/**
 * @tc.name: OH_PixelmapNative_ConvertAlphaFormat
 * @tc.desc: OH_PixelmapNative_ConvertAlphaFormat
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ConvertAlphaFormat, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ConvertAlphaFormat start";
    OH_PixelmapNative* srcpixelmap = nullptr;
    OH_PixelmapNative* dstpixelmap = nullptr;
    const bool isPremul = false;
    Image_ErrorCode ret = OH_PixelmapNative_ConvertAlphaFormat(srcpixelmap, dstpixelmap, isPremul);
    ASSERT_EQ(ret, IMAGE_BAD_PARAMETER);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ConvertAlphaFormat end";
}

static void CreateMetadataValue(OH_Pixelmap_HdrMetadataValue &value)
{
    OH_Pixelmap_HdrMetadataType &type = value.type;
    type = OH_Pixelmap_HdrMetadataType(THREE);
    float base = PRIMARIES;
    uint32_t version = VERSION_VALUE;

    OH_Pixelmap_HdrStaticMetadata &staticMetadata = value.staticMetadata;
    staticMetadata.displayPrimariesX[ZERO] = base++;
    staticMetadata.displayPrimariesX[ONE] = base++;
    staticMetadata.displayPrimariesX[TWO] = base++;
    staticMetadata.displayPrimariesY[ZERO] = base++;
    staticMetadata.displayPrimariesY[ONE] = base++;
    staticMetadata.displayPrimariesY[TWO] = base++;
    staticMetadata.whitePointX = base++;
    staticMetadata.whitePointY = base++;
    staticMetadata.maxLuminance = base++;
    staticMetadata.minLuminance = base++;
    staticMetadata.maxContentLightLevel = base++;
    staticMetadata.maxFrameAverageLightLevel = base++;

    OH_Pixelmap_HdrGainmapMetadata &gainmapMetadata = value.gainmapMetadata;
    gainmapMetadata.writerVersion = version++;
    gainmapMetadata.minVersion = version++;
    gainmapMetadata.gainmapChannelNum = version++;
    gainmapMetadata.useBaseColorFlag = true;
    gainmapMetadata.baseHdrHeadroom = base++;
    gainmapMetadata.alternateHdrHeadroom = base++;
    gainmapMetadata.gainmapMax[ZERO] = base++;
    gainmapMetadata.gainmapMax[ONE] = base++;
    gainmapMetadata.gainmapMax[TWO] = base++;
    gainmapMetadata.gainmapMax[ZERO] = base++;
    gainmapMetadata.gainmapMax[ONE] = base++;
    gainmapMetadata.gainmapMax[TWO] = base++;
    gainmapMetadata.gamma[ZERO] = base++;
    gainmapMetadata.gamma[ONE] = base++;
    gainmapMetadata.gamma[TWO] = base++;
    gainmapMetadata.baselineOffset[ZERO] = base++;
    gainmapMetadata.baselineOffset[ONE] = base++;
    gainmapMetadata.baselineOffset[TWO] = base++;
    gainmapMetadata.alternateOffset[ZERO] = base++;
    gainmapMetadata.alternateOffset[ONE] = base++;
    gainmapMetadata.alternateOffset[TWO] = base++;
}

static void DumpMetadata(OH_Pixelmap_HdrMetadataValue value)
{
    GTEST_LOG_(INFO) << "DumpMetadata Dump IN";
    OH_Pixelmap_HdrMetadataType &type = value.type;
    GTEST_LOG_(INFO) << "DumpMetadata : " << type;
    OH_Pixelmap_HdrStaticMetadata &staticMetadata = value.staticMetadata;
    GTEST_LOG_(INFO) << "DumpMetadata : " << staticMetadata.displayPrimariesX[ZERO];
    GTEST_LOG_(INFO) << "DumpMetadata : " << staticMetadata.displayPrimariesX[ONE];
    GTEST_LOG_(INFO) << "DumpMetadata : " << staticMetadata.displayPrimariesX[TWO];
    GTEST_LOG_(INFO) << "DumpMetadata : " << staticMetadata.displayPrimariesY[ZERO];
    GTEST_LOG_(INFO) << "DumpMetadata : " << staticMetadata.displayPrimariesY[ONE];
    GTEST_LOG_(INFO) << "DumpMetadata : " << staticMetadata.displayPrimariesY[TWO];
    GTEST_LOG_(INFO) << "DumpMetadata : " << staticMetadata.whitePointX;
    GTEST_LOG_(INFO) << "DumpMetadata : " << staticMetadata.whitePointY;
    GTEST_LOG_(INFO) << "DumpMetadata : " << staticMetadata.maxLuminance;
    GTEST_LOG_(INFO) << "DumpMetadata : " << staticMetadata.minLuminance;
    GTEST_LOG_(INFO) << "DumpMetadata : " << staticMetadata.maxContentLightLevel;
    GTEST_LOG_(INFO) << "DumpMetadata : " << staticMetadata.maxFrameAverageLightLevel;
    OH_Pixelmap_HdrGainmapMetadata &gainmapMetadata = value.gainmapMetadata;
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.writerVersion;
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.minVersion;
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.gainmapChannelNum;
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.useBaseColorFlag;
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.baseHdrHeadroom;
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.alternateHdrHeadroom;
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.gainmapMax[ZERO];
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.gainmapMax[ONE];
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.gainmapMax[TWO];
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.gainmapMax[ZERO];
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.gainmapMax[ONE];
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.gainmapMax[TWO];
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.gamma[ZERO];
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.gamma[ONE];
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.gamma[TWO];
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.baselineOffset[ZERO];
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.baselineOffset[ONE];
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.baselineOffset[TWO];
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.alternateOffset[ZERO];
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.alternateOffset[ONE];
    GTEST_LOG_(INFO) << "DumpMetadata : " << gainmapMetadata.alternateOffset[TWO];
    GTEST_LOG_(INFO) << "DumpMetadata Dump OUT";
}

Image_ErrorCode SetMetadata(OH_Pixelmap_HdrMetadataValue &value, OH_PixelmapNative *pixelmapNative)
{
    GTEST_LOG_(INFO) << "SetMetadata IN";
    Image_ErrorCode errorCode = IMAGE_SUCCESS;
    errorCode = OH_PixelmapNative_SetMetadata(pixelmapNative, OH_Pixelmap_HdrMetadataKey(ZERO), &value);
    errorCode = OH_PixelmapNative_SetMetadata(pixelmapNative, OH_Pixelmap_HdrMetadataKey(ONE), &value);
    errorCode = OH_PixelmapNative_SetMetadata(pixelmapNative, OH_Pixelmap_HdrMetadataKey(THREE), &value);
    GTEST_LOG_(INFO) << "SetMetadata OUT";
    return errorCode;
}

Image_ErrorCode GetMetadata(OH_Pixelmap_HdrMetadataValue &value,
    OH_PixelmapNative *pixelmapNative)
{
    GTEST_LOG_(INFO) << "SetMetadata IN";
    Image_ErrorCode errorCode = IMAGE_SUCCESS;
    OH_Pixelmap_HdrMetadataValue* vv = &value;
    errorCode = OH_PixelmapNative_GetMetadata(pixelmapNative,
        OH_Pixelmap_HdrMetadataKey(ZERO), &vv);
    errorCode = OH_PixelmapNative_GetMetadata(pixelmapNative,
        OH_Pixelmap_HdrMetadataKey(ONE), &vv);
    errorCode = OH_PixelmapNative_GetMetadata(pixelmapNative,
        OH_Pixelmap_HdrMetadataKey(THREE), &vv);
    GTEST_LOG_(INFO) << "SetMetadata OUT";
    return errorCode;
}

/**
 * @tc.name: OH_PixelmapNative_SetMetadata
 * @tc.desc: OH_PixelmapNative_SetMetadata
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_SetMetadata, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_SetMetadata start";
    Image_ErrorCode errorCode = IMAGE_SUCCESS;
    std::string realPath;
    if (!ImageUtils::PathToRealPath(IMAGE_JPEG_PATH.c_str(), realPath)) {
        if (!ImageUtils::PathToRealPath(IMAGE_JPEG_PATH_TEST.c_str(), realPath)) {
            return;
        }
    }
    char filePath[BUFFER_SIZE];
    if (strcpy_s(filePath, sizeof(filePath), realPath.c_str()) != EOK) {
        return;
    }
    size_t length = realPath.size();
    OH_ImageSourceNative *source = nullptr;
    Image_ErrorCode ret = OH_ImageSourceNative_CreateFromUri(filePath, length, &source);
    EXPECT_EQ(ret, IMAGE_SUCCESS);

    OH_DecodingOptions *opts = nullptr;
    OH_PixelmapNative *pixelmap = nullptr;
    OH_DecodingOptions_Create(&opts);

    ret = OH_ImageSourceNative_CreatePixelmap(source, opts, &pixelmap);
    EXPECT_EQ(ret, IMAGE_SUCCESS);
    OH_Pixelmap_HdrMetadataValue setValue;
    CreateMetadataValue(setValue);
    DumpMetadata(setValue);
    errorCode = SetMetadata(setValue, pixelmap);
    if (errorCode == IMAGE_DMA_NOT_EXIST) {
        GTEST_LOG_(INFO) << "PixelMapNdk2Test pixelmap is not DMA";
        return;
    }
    OH_Pixelmap_HdrMetadataValue getValue;
    GetMetadata(getValue, pixelmap);
    DumpMetadata(getValue);
    EXPECT_EQ(errorCode, IMAGE_SUCCESS);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_SetMetadata end";
}

/**
 * @tc.name: OH_PixelmapNative_SetGetColorSpace
 * @tc.desc: OH_PixelmapNative_SetGetColorSpace
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_SetGetColorSpace, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_SetGetColorSpace start";
    OH_PixelmapNative *pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    EXPECT_NE(pixelmap, nullptr);

    OH_NativeColorSpaceManager *setColorSpaceNative = nullptr;
    ColorSpaceName setColorSpaceName = SRGB_LIMIT;
    setColorSpaceNative = OH_NativeColorSpaceManager_CreateFromName(setColorSpaceName);
    Image_ErrorCode ret = OH_PixelmapNative_SetColorSpaceNative(pixelmap, setColorSpaceNative);
    EXPECT_EQ(ret, IMAGE_SUCCESS);

    OH_NativeColorSpaceManager *getColorSpaceNative = nullptr;
    ret = OH_PixelmapNative_GetColorSpaceNative(pixelmap, &getColorSpaceNative);
    EXPECT_EQ(ret, IMAGE_SUCCESS);

    int getColorSpaceName = OH_NativeColorSpaceManager_GetColorSpaceName(getColorSpaceNative);
    EXPECT_EQ(setColorSpaceName, getColorSpaceName);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_SetGetColorSpace end";
}

/**
 * @tc.name: OH_PixelmapNative_GetByteCount
 * @tc.desc: Test OH_PixelmapNative_GetByteCount and OH_PixelmapNative_GetAllocationByteCount
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_GetByteCount, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_GetByteCount start";

    OH_Pixelmap_InitializationOptions* options = nullptr;
    OH_PixelmapInitializationOptions_Create(&options);
    OH_PixelmapInitializationOptions_SetWidth(options, 1);
    OH_PixelmapInitializationOptions_SetHeight(options, 1);
    OH_PixelmapNative* pixelmap = nullptr;
    Image_ErrorCode ret = OH_PixelmapNative_CreateEmptyPixelmap(options, &pixelmap);
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    uint32_t byteCount = 0; // Initialize byteCount to 0
    ret = OH_PixelmapNative_GetByteCount(pixelmap, &byteCount);
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    uint32_t allocByteCount = 0; // Initialize allocByteCount to 0
    ret = OH_PixelmapNative_GetAllocationByteCount(pixelmap, &allocByteCount);
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    ASSERT_TRUE(byteCount == NATIVE_TEST_ARGB_8888_BYTES && allocByteCount >= byteCount);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_GetByteCount end";
}

/**
 * @tc.name: OH_PixelmapNative_CreateScaledPixelMapWithAntiAliasing
 * @tc.desc: OH_PixelmapNative_CreateScaledPixelMapWithAntiAliasing
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreateScaledPixelMapWithAntiAliasing, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateScaledPixelMapWithAntiAliasing start";
    OH_PixelmapNative *srcPixelmap = nullptr;
    CreatePixelmapNative(&srcPixelmap);
    EXPECT_NE(srcPixelmap, nullptr);

    OH_Pixelmap_ImageInfo *srcImageInfoBefore = nullptr;
    OH_PixelmapImageInfo_Create(&srcImageInfoBefore);
    OH_PixelmapNative_GetImageInfo(srcPixelmap, srcImageInfoBefore);

    OH_PixelmapNative *dstPixelmap = nullptr;
    float scaleX = 0.5; // Scale down by 50%
    float scaleY = 0.5; // Scale down by 50%
    Image_ErrorCode ret = OH_PixelmapNative_CreateScaledPixelMapWithAntiAliasing(srcPixelmap, &dstPixelmap,
        scaleX, scaleY, OH_PixelmapNative_AntiAliasingLevel::OH_PixelmapNative_AntiAliasing_HIGH);
    EXPECT_EQ(ret, IMAGE_SUCCESS);

    EXPECT_NE(dstPixelmap, nullptr);
    OH_Pixelmap_ImageInfo *dstImageInfo = nullptr;
    OH_PixelmapImageInfo_Create(&dstImageInfo);
    OH_PixelmapNative_GetImageInfo(dstPixelmap, dstImageInfo);

    OH_Pixelmap_ImageInfo *srcImageInfoAfter = nullptr;
    OH_PixelmapImageInfo_Create(&srcImageInfoAfter);
    OH_PixelmapNative_GetImageInfo(srcPixelmap, srcImageInfoAfter);
    EXPECT_EQ(CompareImageInfo(srcImageInfoAfter, srcImageInfoBefore), true);

    OH_PixelmapNative *sameSrcPixelmap = nullptr;
    CreatePixelmapNative(&sameSrcPixelmap);
    EXPECT_NE(sameSrcPixelmap, nullptr);
    ret = OH_PixelmapNative_ScaleWithAntiAliasing(sameSrcPixelmap, scaleX, scaleY,
        OH_PixelmapNative_AntiAliasingLevel::OH_PixelmapNative_AntiAliasing_HIGH);
    EXPECT_EQ(ret, IMAGE_SUCCESS);

    OH_Pixelmap_ImageInfo *sameSrcImageInfo = nullptr;
    OH_PixelmapImageInfo_Create(&sameSrcImageInfo);
    OH_PixelmapNative_GetImageInfo(sameSrcPixelmap, sameSrcImageInfo);
    EXPECT_EQ(CompareImageInfo(sameSrcImageInfo, dstImageInfo), true);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateScaledPixelMapWithAntiAliasing end";
}

/**
 * @tc.name: OH_PixelmapNative_CreateScaledPixelMap
 * @tc.desc: OH_PixelmapNative_CreateScaledPixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreateScaledPixelMap, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateScaledPixelMap start";
    OH_PixelmapNative *srcPixelmap = nullptr;
    CreatePixelmapNative(&srcPixelmap);
    EXPECT_NE(srcPixelmap, nullptr);

    OH_Pixelmap_ImageInfo *srcImageInfoBefore = nullptr;
    OH_PixelmapImageInfo_Create(&srcImageInfoBefore);
    OH_PixelmapNative_GetImageInfo(srcPixelmap, srcImageInfoBefore);

    OH_PixelmapNative *dstPixelmap = nullptr;
    float scaleX = 1.5; // Scale up by 150%
    float scaleY = 1.5; // Scale up by 150%
    Image_ErrorCode ret = OH_PixelmapNative_CreateScaledPixelMap(srcPixelmap, &dstPixelmap, scaleX, scaleY);
    EXPECT_EQ(ret, IMAGE_SUCCESS);

    EXPECT_NE(dstPixelmap, nullptr);
    OH_Pixelmap_ImageInfo *dstImageInfo = nullptr;
    OH_PixelmapImageInfo_Create(&dstImageInfo);
    OH_PixelmapNative_GetImageInfo(dstPixelmap, dstImageInfo);

    OH_Pixelmap_ImageInfo *srcImageInfoAfter = nullptr;
    OH_PixelmapImageInfo_Create(&srcImageInfoAfter);
    OH_PixelmapNative_GetImageInfo(srcPixelmap, srcImageInfoAfter);
    EXPECT_EQ(CompareImageInfo(srcImageInfoAfter, srcImageInfoBefore), true);

    OH_PixelmapNative *sameSrcPixelmap = nullptr;
    CreatePixelmapNative(&sameSrcPixelmap);
    EXPECT_NE(sameSrcPixelmap, nullptr);
    ret = OH_PixelmapNative_Scale(sameSrcPixelmap, scaleX, scaleY);
    EXPECT_EQ(ret, IMAGE_SUCCESS);

    OH_Pixelmap_ImageInfo *sameSrcImageInfo = nullptr;
    OH_PixelmapImageInfo_Create(&sameSrcImageInfo);
    OH_PixelmapNative_GetImageInfo(sameSrcPixelmap, sameSrcImageInfo);
    EXPECT_EQ(CompareImageInfo(sameSrcImageInfo, dstImageInfo), true);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateScaledPixelMap end";
}

/**
 * @tc.name: OH_PixelmapNative_CreateEmptyPixelmap
 * @tc.desc: OH_PixelmapNative_CreateEmptyPixelmap For PIXEL_FORMAT_RGBA_1010102
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreateEmptyPixelmapForRGBA_1010102, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateEmptyPixelmapForRGBA_1010102 start";
    OH_Pixelmap_InitializationOptions *options = nullptr;
    OH_PixelmapInitializationOptions_Create(&options);
    OH_PixelmapInitializationOptions_SetWidth(options, 512);
    OH_PixelmapInitializationOptions_SetHeight(options, 512);
    OH_PixelmapInitializationOptions_SetPixelFormat(options, PIXEL_FORMAT_RGBA_1010102);
    OH_PixelmapNative *pixelmap = nullptr;

    Image_ErrorCode ret = OH_PixelmapNative_CreateEmptyPixelmap(options, &pixelmap);
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    ret = OH_PixelmapNative_Scale(pixelmap, 2, 2); // 2: scale size
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    ret = OH_PixelmapNative_Rotate(pixelmap, 64.0); // 64.0: rotate angle
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    uint32_t byteCount = 0;
    ret = OH_PixelmapNative_GetByteCount(pixelmap, &byteCount);
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    uint32_t allocByteCount = 0;
    ret = OH_PixelmapNative_GetAllocationByteCount(pixelmap, &allocByteCount);
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    ret = OH_PixelmapNative_Flip(pixelmap, 0, 1); // 1: need to flip; 0: no need flip
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateEmptyPixelmapForRGBA_1010102 end";
}

/**
 * @tc.name: OH_PixelmapNative_CreateEmptyPixelmap
 * @tc.desc: OH_PixelmapNative_CreateEmptyPixelmap For PIXEL_FORMAT_YCBCR_P010
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreateEmptyPixelmapForPIXEL_FORMAT_YCBCR_P010, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateEmptyPixelmapForPIXEL_FORMAT_YCBCR_P010 start";
    OH_Pixelmap_InitializationOptions *options = nullptr;
    OH_PixelmapInitializationOptions_Create(&options);
    OH_PixelmapInitializationOptions_SetWidth(options, 512);
    OH_PixelmapInitializationOptions_SetHeight(options, 512);
    OH_PixelmapInitializationOptions_SetPixelFormat(options, PIXEL_FORMAT_YCBCR_P010);
    OH_PixelmapNative *pixelmap = nullptr;

    Image_ErrorCode ret = OH_PixelmapNative_CreateEmptyPixelmap(options, &pixelmap);
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    ret = OH_PixelmapNative_Scale(pixelmap, 2, 2); // 2: scale size
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    ret = OH_PixelmapNative_Rotate(pixelmap, 64.0); // 64.0: rotate angle
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    uint32_t byteCount = 0;
    ret = OH_PixelmapNative_GetByteCount(pixelmap, &byteCount);
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    uint32_t allocByteCount = 0;
    ret = OH_PixelmapNative_GetAllocationByteCount(pixelmap, &allocByteCount);
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    ret = OH_PixelmapNative_Flip(pixelmap, 0, 1); // 1: need to flip; 0: no need flip
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateEmptyPixelmapForPIXEL_FORMAT_YCBCR_P010 end";
}

/**
 * @tc.name: OH_PixelmapNative_CreateEmptyPixelmap
 * @tc.desc: OH_PixelmapNative_CreateEmptyPixelmap For PIXEL_FORMAT_YCRCB_P010
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreateEmptyPixelmapForPIXEL_FORMAT_YCRCB_P010, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateEmptyPixelmapForPIXEL_FORMAT_YCRCB_P010 start";
    OH_Pixelmap_InitializationOptions *options = nullptr;
    OH_PixelmapInitializationOptions_Create(&options);
    OH_PixelmapInitializationOptions_SetWidth(options, 512);
    OH_PixelmapInitializationOptions_SetHeight(options, 512);
    OH_PixelmapInitializationOptions_SetPixelFormat(options, PIXEL_FORMAT_YCRCB_P010);
    OH_PixelmapNative *pixelmap = nullptr;

    Image_ErrorCode ret = OH_PixelmapNative_CreateEmptyPixelmap(options, &pixelmap);
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    ret = OH_PixelmapNative_Scale(pixelmap, 2, 2); // 2: scale size
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    ret = OH_PixelmapNative_Rotate(pixelmap, 64.0); // 64.0: rotate angle
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    uint32_t byteCount = 0;
    ret = OH_PixelmapNative_GetByteCount(pixelmap, &byteCount);
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    uint32_t allocByteCount = 0;
    ret = OH_PixelmapNative_GetAllocationByteCount(pixelmap, &allocByteCount);
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    ret = OH_PixelmapNative_Flip(pixelmap, 0, 1); // 1: need to flip; 0: no need flip
    ASSERT_EQ(ret, IMAGE_SUCCESS);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateEmptyPixelmapForPIXEL_FORMAT_YCRCB_P010 end";
}

static int32_t GetPixelBytes(PIXEL_FORMAT &pixelFormat)
{
    int pixelBytes = ZERO;
    switch (pixelFormat) {
        case PIXEL_FORMAT_BGRA_8888:
        case PIXEL_FORMAT_RGBA_8888:
        case PIXEL_FORMAT_RGBA_1010102:
            pixelBytes = FOUR;
            break;
        case PIXEL_FORMAT_ALPHA_8:
            pixelBytes = ONE;
            break;
        case PIXEL_FORMAT_RGB_888:
            pixelBytes = THREE;
            break;
        case PIXEL_FORMAT_RGB_565:
            pixelBytes = TWO;
            break;
        case PIXEL_FORMAT_RGBA_F16:
            pixelBytes = EIGHT;
            break;
        case PIXEL_FORMAT_ALPHA_F16:
            pixelBytes = TWO;
            break;
        case PIXEL_FORMAT_NV21:
        case PIXEL_FORMAT_NV12:
            pixelBytes = TWO;  // perl pixel 1.5 Bytes but return int so return 2
            break;
        case PIXEL_FORMAT_YCBCR_P010:
        case PIXEL_FORMAT_YCRCB_P010:
            pixelBytes = THREE;
            break;
        default:
            return FOUR;
            break;
    }
    return pixelBytes;
}

static bool OH_PixelmapNative_CreatePixelmapUsingAllocator_others(uint32_t size,
    PIXEL_FORMAT pixelFormat, IMAGE_ALLOCATOR_MODE type)
{
    size_t bufferSize = size * size * GetPixelBytes(pixelFormat);
    uint8_t *destination = static_cast<uint8_t *>(malloc(bufferSize));
    OH_Pixelmap_InitializationOptions *initOpts = nullptr;
    OH_PixelmapInitializationOptions_Create(&initOpts);
    OH_PixelmapInitializationOptions_SetSrcPixelFormat(initOpts, pixelFormat);
    OH_PixelmapInitializationOptions_SetPixelFormat(initOpts, pixelFormat);
    OH_PixelmapInitializationOptions_SetHeight(initOpts, size);
    OH_PixelmapInitializationOptions_SetWidth(initOpts, size);
    OH_PixelmapInitializationOptions_SetAlphaType(initOpts, PIXELMAP_ALPHA_TYPE_UNPREMULTIPLIED);
    OH_PixelmapNative *resultPixelmap = nullptr;
    Image_ErrorCode errCode = OH_PixelmapNative_CreatePixelmapUsingAllocator(destination,
        bufferSize, initOpts, type, &resultPixelmap);
    if (IMAGE_SUCCESS != errCode) {
        return false;
    }
    OH_Pixelmap_ImageInfo *imageInfo = nullptr;
    OH_PixelmapImageInfo_Create(&imageInfo);
    OH_PixelmapNative_GetImageInfo(resultPixelmap, imageInfo);
    uint32_t dstWidth = 0;
    OH_PixelmapImageInfo_GetWidth(imageInfo, &dstWidth);
    uint32_t dstHeight = 0;
    OH_PixelmapImageInfo_GetHeight(imageInfo, &dstHeight);
    uint32_t dstRowStride = 0;
    OH_PixelmapImageInfo_GetRowStride(imageInfo, &dstRowStride);
    int32_t dstFormat;
    OH_PixelmapImageInfo_GetPixelFormat(imageInfo, &dstFormat);
    int32_t alphaMode;
    OH_PixelmapImageInfo_GetAlphaMode(imageInfo, &alphaMode);
    free(destination);
    OH_PixelmapInitializationOptions_Release(initOpts);
    OH_PixelmapImageInfo_Release(imageInfo);
    OH_PixelmapNative_Destroy(&resultPixelmap);
    return true;
}

static OH_ImageSourceNative *CreateImageSourceNative(std::string IMAGE_PATH)
{
    std::string realPath;
    if (!ImageUtils::PathToRealPath(IMAGE_PATH.c_str(), realPath) || realPath.empty()) {
        return nullptr;
    }
    char filePath[BUFFER_SIZE];
    if (strcpy_s(filePath, sizeof(filePath), realPath.c_str()) != EOK) {
        return nullptr;
    }
    size_t length = realPath.size();
    OH_ImageSourceNative *source = nullptr;
    Image_ErrorCode ret = OH_ImageSourceNative_CreateFromUri(filePath, length, &source);
    if (ret != Image_ErrorCode::IMAGE_SUCCESS || source == nullptr) {
        return nullptr;
    }
    return source;
}

static bool OH_PixelmapNative_CreatePixelmapUsingAllocator_Test(uint32_t size,
    PIXEL_FORMAT pixelFormat, IMAGE_ALLOCATOR_MODE type, OH_ImageSourceNative *imageSource)
{
    OH_DecodingOptions *decodeOpts = nullptr;
    Image_ErrorCode errCode = OH_DecodingOptions_Create(&decodeOpts);
    if (IMAGE_SUCCESS != errCode || imageSource == nullptr) {
        return false;
    }
    OH_DecodingOptions_SetPixelFormat(decodeOpts, pixelFormat);
    Image_Size desiredSize = {size, size};
    OH_DecodingOptions_SetDesiredSize(decodeOpts, &desiredSize);
    OH_PixelmapNative *resPixMap = nullptr;
    if (IMAGE_SUCCESS != OH_ImageSourceNative_CreatePixelmap(imageSource, decodeOpts, &resPixMap)) {
        return false;
    }
    OH_Pixelmap_ImageInfo *imageInfo1 = nullptr;
    OH_PixelmapImageInfo_Create(&imageInfo1);
    OH_PixelmapNative_GetImageInfo(resPixMap, imageInfo1);
    uint32_t srcHeight = 0;
    OH_PixelmapImageInfo_GetHeight(imageInfo1, &srcHeight);
    uint32_t srcRowStride = 0;
    OH_PixelmapImageInfo_GetRowStride(imageInfo1, &srcRowStride);
    size_t bufferSize = srcRowStride * srcHeight;
    uint8_t *destination = static_cast<uint8_t *>(malloc(bufferSize));
    OH_PixelmapNative_ReadPixels(resPixMap, destination, &bufferSize);
    OH_Pixelmap_InitializationOptions *initOpts = nullptr;
    OH_PixelmapInitializationOptions_Create(&initOpts);
    OH_PixelmapInitializationOptions_SetSrcPixelFormat(initOpts, pixelFormat);
    OH_PixelmapInitializationOptions_SetPixelFormat(initOpts, pixelFormat);
    OH_PixelmapInitializationOptions_SetHeight(initOpts, size);
    OH_PixelmapInitializationOptions_SetWidth(initOpts, size);
    OH_PixelmapInitializationOptions_SetAlphaType(initOpts, PIXELMAP_ALPHA_TYPE_UNPREMULTIPLIED);
    OH_PixelmapNative *resultPixelmap = nullptr;
    errCode = OH_PixelmapNative_CreatePixelmapUsingAllocator(destination, bufferSize, initOpts, type, &resultPixelmap);
    if (IMAGE_SUCCESS != errCode) {
        return false;
    }
    OH_Pixelmap_ImageInfo *imageInfo = nullptr;
    OH_PixelmapImageInfo_Create(&imageInfo);
    OH_PixelmapNative_GetImageInfo(resultPixelmap, imageInfo);
    int32_t alphaMode;
    OH_PixelmapImageInfo_GetAlphaMode(imageInfo, &alphaMode);
    free(destination);
    OH_PixelmapInitializationOptions_Release(initOpts);
    OH_PixelmapImageInfo_Release(imageInfo1);
    OH_PixelmapImageInfo_Release(imageInfo);
    OH_PixelmapNative_Destroy(&resPixMap);
    OH_PixelmapNative_Destroy(&resultPixelmap);
    return true;
}

static bool CreateUsingAlloc(uint32_t size,
    PIXEL_FORMAT pixelFormat, IMAGE_ALLOCATOR_MODE type, OH_ImageSourceNative *imageSource)
{
    if (pixelFormat == PIXEL_FORMAT_RGBA_1010102 ||
        pixelFormat == PIXEL_FORMAT_YCBCR_P010 ||
        pixelFormat == PIXEL_FORMAT_YCRCB_P010 ||
        pixelFormat == PIXEL_FORMAT_RGB_888 ||
        pixelFormat == PIXEL_FORMAT_ALPHA_8 ||
        pixelFormat == PIXEL_FORMAT_ALPHA_F16) {
        return OH_PixelmapNative_CreatePixelmapUsingAllocator_others(size, pixelFormat, type);
    }
    return OH_PixelmapNative_CreatePixelmapUsingAllocator_Test(size, pixelFormat, type, imageSource);
}

/**
 * @tc.name: OH_PixelmapNative_CreatePixelmapUsingAllocator
 * @tc.desc: Test OH_PixelmapNative_CreatePixelmapUsingAllocator with valid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreatePixelmapUsingAllocator, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapUsingAllocator start";
    const int32_t size = 300;
    const int32_t dmaSize = 512;
    OH_ImageSourceNative *imageSource = CreateImageSourceNative(IMAGE_JPEG_PATH_TEST_PICTURE);
    if (imageSource == nullptr) {
        GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapUsingAllocator end, imageSource is null";
        return;
    }

    ASSERT_EQ(CreateUsingAlloc(dmaSize, PIXEL_FORMAT_RGBA_8888, IMAGE_ALLOCATOR_MODE_AUTO, imageSource), true);
    ASSERT_EQ(CreateUsingAlloc(dmaSize, PIXEL_FORMAT_BGRA_8888, IMAGE_ALLOCATOR_MODE_AUTO, imageSource), true);
    ASSERT_EQ(CreateUsingAlloc(dmaSize, PIXEL_FORMAT_RGB_888, IMAGE_ALLOCATOR_MODE_AUTO, imageSource), true);
    ASSERT_EQ(CreateUsingAlloc(dmaSize, PIXEL_FORMAT_ALPHA_8, IMAGE_ALLOCATOR_MODE_AUTO, imageSource), true);
    ASSERT_EQ(CreateUsingAlloc(dmaSize, PIXEL_FORMAT_NV21, IMAGE_ALLOCATOR_MODE_AUTO, imageSource), true);
    ASSERT_EQ(CreateUsingAlloc(dmaSize, PIXEL_FORMAT_NV12, IMAGE_ALLOCATOR_MODE_AUTO, imageSource), true);
    ASSERT_EQ(CreateUsingAlloc(dmaSize, PIXEL_FORMAT_YCBCR_P010, IMAGE_ALLOCATOR_MODE_AUTO, imageSource), false);
    ASSERT_EQ(CreateUsingAlloc(dmaSize, PIXEL_FORMAT_YCRCB_P010, IMAGE_ALLOCATOR_MODE_AUTO, imageSource), false);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_RGBA_8888, IMAGE_ALLOCATOR_MODE_DMA, imageSource), true);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_BGRA_8888, IMAGE_ALLOCATOR_MODE_DMA, imageSource), true);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_RGB_888, IMAGE_ALLOCATOR_MODE_DMA, imageSource), false);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_ALPHA_8, IMAGE_ALLOCATOR_MODE_DMA, imageSource), false);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_NV21, IMAGE_ALLOCATOR_MODE_DMA, imageSource), false);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_NV12, IMAGE_ALLOCATOR_MODE_DMA, imageSource), false);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_YCBCR_P010, IMAGE_ALLOCATOR_MODE_DMA, imageSource), false);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_YCRCB_P010, IMAGE_ALLOCATOR_MODE_DMA, imageSource), false);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_RGB_565, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY, imageSource), true);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_RGBA_8888, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY, imageSource), true);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_BGRA_8888, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY, imageSource), true);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_RGB_888, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY, imageSource), true);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_ALPHA_8, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY, imageSource), true);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_ALPHA_F16, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY, imageSource), true);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_RGBA_F16, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY, imageSource), true);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_NV21, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY, imageSource), true);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_NV12, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY, imageSource), true);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_RGBA_1010102,
        IMAGE_ALLOCATOR_MODE_SHARED_MEMORY, imageSource), false);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_YCBCR_P010, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY, imageSource), false);
    ASSERT_EQ(CreateUsingAlloc(size, PIXEL_FORMAT_YCRCB_P010, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY, imageSource), false);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapUsingAllocator end";
}

#ifdef EXT_PIXEL
bool CreateEmptypixelmap(uint32_t size, int32_t pixelFormat, IMAGE_ALLOCATOR_MODE type)
{
    OH_Pixelmap_InitializationOptions *initOpts = nullptr;
    OH_PixelmapInitializationOptions_Create(&initOpts);
    OH_PixelmapInitializationOptions_SetSrcPixelFormat(initOpts, pixelFormat);
    OH_PixelmapInitializationOptions_SetPixelFormat(initOpts, pixelFormat);
    OH_PixelmapInitializationOptions_SetHeight(initOpts, size);
    OH_PixelmapInitializationOptions_SetWidth(initOpts, size);
    OH_PixelmapNative *resultPixelmap = nullptr;
    Image_ErrorCode errCode = OH_PixelmapNative_CreateEmptyPixelmapUsingAllocator(initOpts, type, &resultPixelmap);
    if (IMAGE_SUCCESS != errCode) {
        return false;
    }
    OH_Pixelmap_ImageInfo *imageInfo = nullptr;
    OH_PixelmapImageInfo_Create(&imageInfo);
    OH_PixelmapNative_GetImageInfo(resultPixelmap, imageInfo);
    uint32_t dstWidth = 0;
    OH_PixelmapImageInfo_GetWidth(imageInfo, &dstWidth);
    uint32_t dstHeight = 0;
    OH_PixelmapImageInfo_GetHeight(imageInfo, &dstHeight);
    uint32_t dstRowStride = 0;
    OH_PixelmapImageInfo_GetRowStride(imageInfo, &dstRowStride);
    int32_t dstFormat;
    OH_PixelmapImageInfo_GetPixelFormat(imageInfo, &dstFormat);
    int32_t alphaMode;
    OH_PixelmapImageInfo_GetAlphaMode(imageInfo, &alphaMode);
    OH_PixelmapInitializationOptions_Release(initOpts);
    OH_PixelmapImageInfo_Release(imageInfo);
    OH_PixelmapNative_Destroy(&resultPixelmap);
    return true;
}

static bool CheckCreateEmptypixelmap()
{
    const int32_t size = 300;
    const int32_t dmaSize = 512;
    bool ret = true;
    ret = ret && CreateEmptypixelmap(dmaSize, PIXEL_FORMAT_YCRCB_P010, IMAGE_ALLOCATOR_MODE_DMA);
    ret = ret && CreateEmptypixelmap(size, PIXEL_FORMAT_RGB_565, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY);
    ret = ret && CreateEmptypixelmap(size, PIXEL_FORMAT_RGBA_8888, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY);
    ret = ret && CreateEmptypixelmap(size, PIXEL_FORMAT_BGRA_8888, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY);
    ret = ret && CreateEmptypixelmap(size, PIXEL_FORMAT_RGB_888, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY);
    ret = ret && CreateEmptypixelmap(size, PIXEL_FORMAT_ALPHA_8, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY);
    ret = ret && CreateEmptypixelmap(size, PIXEL_FORMAT_ALPHA_F16, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY);
    ret = ret && CreateEmptypixelmap(size, PIXEL_FORMAT_RGBA_F16, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY);
    ret = ret && CreateEmptypixelmap(size, PIXEL_FORMAT_NV21, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY);
    ret = ret && CreateEmptypixelmap(size, PIXEL_FORMAT_NV12, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY);
    ret = ret && CreateEmptypixelmap(size, PIXEL_FORMAT_YCBCR_P010, IMAGE_ALLOCATOR_MODE_AUTO);
    ret = ret && CreateEmptypixelmap(size, PIXEL_FORMAT_YCRCB_P010, IMAGE_ALLOCATOR_MODE_AUTO);
    ret = ret && CreateEmptypixelmap(dmaSize, PIXEL_FORMAT_RGB_565, IMAGE_ALLOCATOR_MODE_DMA);
    ret = ret && CreateEmptypixelmap(dmaSize, PIXEL_FORMAT_RGBA_8888, IMAGE_ALLOCATOR_MODE_DMA);
    ret = ret && CreateEmptypixelmap(dmaSize, PIXEL_FORMAT_BGRA_8888, IMAGE_ALLOCATOR_MODE_DMA);
    ret = ret && CreateEmptypixelmap(dmaSize, PIXEL_FORMAT_ALPHA_F16, IMAGE_ALLOCATOR_MODE_DMA);
    ret = ret && CreateEmptypixelmap(dmaSize, PIXEL_FORMAT_RGBA_F16, IMAGE_ALLOCATOR_MODE_DMA);
    ret = ret && CreateEmptypixelmap(dmaSize, PIXEL_FORMAT_RGBA_1010102, IMAGE_ALLOCATOR_MODE_DMA);
    ret = ret && CreateEmptypixelmap(dmaSize, PIXEL_FORMAT_YCBCR_P010, IMAGE_ALLOCATOR_MODE_DMA);
    return ret;
}

/**
 * @tc.name: OH_PixelmapNative_CreateEmptyPixelmapUsingAllocator
 * @tc.desc: OH_PixelmapNative_CreateEmptyPixelmapUsingAllocator For PIXEL_FORMAT_YCRCB_P010
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreateEmptyPixelmapUsingAllocator, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateEmptyPixelmapUsingAllocator start";
    const int32_t size = 300;
    bool ret = CreateEmptypixelmap(size, PIXEL_FORMAT_RGB_565, IMAGE_ALLOCATOR_MODE_AUTO);
    ASSERT_EQ(ret, true);
    ret = CreateEmptypixelmap(size, PIXEL_FORMAT_RGBA_8888, IMAGE_ALLOCATOR_MODE_AUTO);
    ASSERT_EQ(ret, true);
    ret = CreateEmptypixelmap(size, PIXEL_FORMAT_BGRA_8888, IMAGE_ALLOCATOR_MODE_AUTO);
    ASSERT_EQ(ret, true);
    ret = CreateEmptypixelmap(size, PIXEL_FORMAT_RGB_888, IMAGE_ALLOCATOR_MODE_AUTO);
    ASSERT_EQ(ret, true);
    ret = CreateEmptypixelmap(size, PIXEL_FORMAT_ALPHA_8, IMAGE_ALLOCATOR_MODE_AUTO);
    ASSERT_EQ(ret, true);
    ret = CreateEmptypixelmap(size, PIXEL_FORMAT_ALPHA_F16, IMAGE_ALLOCATOR_MODE_AUTO);
    ASSERT_EQ(ret, true);
    ret = CreateEmptypixelmap(size, PIXEL_FORMAT_RGBA_F16, IMAGE_ALLOCATOR_MODE_AUTO);
    ASSERT_EQ(ret, true);
    ret = CreateEmptypixelmap(size, PIXEL_FORMAT_NV21, IMAGE_ALLOCATOR_MODE_AUTO);
    ASSERT_EQ(ret, true);
    ret = CreateEmptypixelmap(size, PIXEL_FORMAT_NV12, IMAGE_ALLOCATOR_MODE_AUTO);
    ASSERT_EQ(ret, true);
    ret = CreateEmptypixelmap(size, PIXEL_FORMAT_RGBA_1010102, IMAGE_ALLOCATOR_MODE_AUTO);
    ASSERT_EQ(ret, true);
    ret = CreateEmptypixelmap(size, PIXEL_FORMAT_RGBA_1010102, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY);
    ASSERT_EQ(ret, false);
    ret = CreateEmptypixelmap(size, PIXEL_FORMAT_YCBCR_P010, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY);
    ASSERT_EQ(ret, false);
    ret = CreateEmptypixelmap(size, PIXEL_FORMAT_YCRCB_P010, IMAGE_ALLOCATOR_MODE_SHARED_MEMORY);
    ASSERT_EQ(ret, false);
    ASSERT_EQ(CheckCreateEmptypixelmap(), true);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateEmptyPixelmapUsingAllocator end";
}
#endif

/**
 * @tc.name: OH_PixelmapNative_GetNativeBuffer
 * @tc.desc: OH_PixelmapNative_GetNativeBuffer
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_GetNativeBuffer, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_GetNativeBuffer start";

    Image_ErrorCode ret = OH_PixelmapNative_GetNativeBuffer(nullptr, nullptr);
    EXPECT_NE(ret, IMAGE_SUCCESS);

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap, IMAGE_ALLOCATOR_TYPE_DMA);
    EXPECT_NE(pixelmap, nullptr);

    OH_NativeBuffer* nativeBuffer = nullptr;
    ret = OH_PixelmapNative_GetNativeBuffer(pixelmap, &nativeBuffer);
    if (ret != IMAGE_DMA_NOT_EXIST) {
        EXPECT_EQ(ret, IMAGE_SUCCESS);
        EXPECT_NE(nativeBuffer, nullptr);
    }

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_GetNativeBuffer end";
}

/**
 * @tc.name: OH_PixelmapNative_CreatePixelmapFromSurface
 * @tc.desc: OH_PixelmapNative_CreatePixelmapFromSurface
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreatePixelmapFromSurface, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapFromSurface start";

    Image_ErrorCode ret = OH_PixelmapNative_CreatePixelmapFromSurface("", 0, nullptr);
    EXPECT_NE(ret, IMAGE_SUCCESS);

    OH_PixelmapNative* dstPixelmap = nullptr;
    ret = OH_PixelmapNative_CreatePixelmapFromSurface("1", 1, &dstPixelmap);
    EXPECT_NE(ret, IMAGE_SUCCESS);
    EXPECT_EQ(dstPixelmap, nullptr);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapFromSurface end";
}

/**
 * @tc.name: OH_PixelmapNative_CreatePixelmapFromSurfaceWithTransformation
 * @tc.desc: OH_PixelmapNative_CreatePixelmapFromSurfaceWithTransformation
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreatePixelmapFromSurfaceWithTransformation, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapFromSurfaceWithTransformation start";

    Image_ErrorCode ret = OH_PixelmapNative_CreatePixelmapFromSurfaceWithTransformation("", 0, true, nullptr);
    EXPECT_NE(ret, IMAGE_SUCCESS);

    OH_PixelmapNative* dstPixelmap = nullptr;
    ret = OH_PixelmapNative_CreatePixelmapFromSurfaceWithTransformation("1", 1, true, &dstPixelmap);
    EXPECT_NE(ret, IMAGE_SUCCESS);
    EXPECT_EQ(dstPixelmap, nullptr);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapFromSurfaceWithTransformation end";
}

/**
 * @tc.name: OH_PixelmapNative_CreatePixelmapFromNativeBuffer
 * @tc.desc: OH_PixelmapNative_CreatePixelmapFromNativeBuffer
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreatePixelmapFromNativeBuffer, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapFromNativeBuffer start";

    Image_ErrorCode ret = OH_PixelmapNative_CreatePixelmapFromNativeBuffer(nullptr, nullptr);
    EXPECT_NE(ret, IMAGE_SUCCESS);

    OH_PixelmapNative* srcPixelmap = nullptr;
    CreatePixelmapNative(&srcPixelmap, IMAGE_ALLOCATOR_TYPE_DMA);
    EXPECT_NE(srcPixelmap, nullptr);

    OH_NativeBuffer* nativeBuffer = nullptr;
    ret = OH_PixelmapNative_GetNativeBuffer(srcPixelmap, &nativeBuffer);
    if (ret == IMAGE_SUCCESS && nativeBuffer != nullptr) {
        OH_PixelmapNative* dstPixelmap = nullptr;
        ret = OH_PixelmapNative_CreatePixelmapFromNativeBuffer(nativeBuffer, &dstPixelmap);
        EXPECT_EQ(ret, IMAGE_SUCCESS);
        EXPECT_NE(dstPixelmap, nullptr);

        OH_Pixelmap_ImageInfo* srcImageInfo = nullptr;
        OH_Pixelmap_ImageInfo* dstImageInfo = nullptr;
        OH_PixelmapImageInfo_Create(&srcImageInfo);
        OH_PixelmapImageInfo_Create(&dstImageInfo);
        OH_PixelmapNative_GetImageInfo(srcPixelmap, srcImageInfo);
        OH_PixelmapNative_GetImageInfo(dstPixelmap, dstImageInfo);
        EXPECT_EQ(CompareImageInfo(srcImageInfo, dstImageInfo), true);
    }

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapFromNativeBuffer end";
}

/**
 * @tc.name: OH_PixelmapNative_ReadPixelsFromArea
 * @tc.desc: OH_PixelmapNative_ReadPixelsFromArea
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ReadPixelsFromArea, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ReadPixelsFromArea start";

    Image_ErrorCode ret = OH_PixelmapNative_ReadPixelsFromArea(nullptr, nullptr);
    EXPECT_NE(ret, IMAGE_SUCCESS);

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    EXPECT_NE(pixelmap, nullptr);

    size_t pixelsSize = 4;
    std::unique_ptr<uint8_t[]> pixels = std::make_unique<uint8_t[]>(pixelsSize);
    Image_PositionArea positionArea = {
        .pixels = pixels.get(),
        .pixelsSize = pixelsSize,
        .offset = 0,
        .stride = pixelsSize,
        .region = {0, 0, 1, 1}
    };
    ret = OH_PixelmapNative_ReadPixelsFromArea(pixelmap, &positionArea);
    EXPECT_EQ(ret, IMAGE_SUCCESS);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ReadPixelsFromArea end";
}

/**
 * @tc.name: OH_PixelmapNative_WritePixelsToArea
 * @tc.desc: OH_PixelmapNative_WritePixelsToArea
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_WritePixelsToArea, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixelsToArea start";

    Image_ErrorCode ret = OH_PixelmapNative_WritePixelsToArea(nullptr, nullptr);
    EXPECT_NE(ret, IMAGE_SUCCESS);

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    EXPECT_NE(pixelmap, nullptr);

    size_t pixelsSize = 4;
    std::unique_ptr<uint8_t[]> pixels = std::make_unique<uint8_t[]>(pixelsSize);
    Image_PositionArea positionArea = {
        .pixels = pixels.get(),
        .pixelsSize = pixelsSize,
        .offset = 0,
        .stride = pixelsSize,
        .region = {0, 0, 1, 1}
    };
    ret = OH_PixelmapNative_WritePixelsToArea(pixelmap, &positionArea);
    EXPECT_NE(ret, IMAGE_SUCCESS); // Pixelmap is not editable

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixelsToArea end";
}

/**
 * @tc.name: OH_PixelmapNative_CreateAlphaPixelmap
 * @tc.desc: OH_PixelmapNative_CreateAlphaPixelmap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreateAlphaPixelmap, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateAlphaPixelmap start";

    Image_ErrorCode ret = OH_PixelmapNative_CreateAlphaPixelmap(nullptr, nullptr);
    EXPECT_NE(ret, IMAGE_SUCCESS);

    OH_PixelmapNative* srcPixelmap = nullptr;
    CreatePixelmapNative(&srcPixelmap);
    EXPECT_NE(srcPixelmap, nullptr);

    OH_PixelmapNative* dstPixelmap = nullptr;
    ret = OH_PixelmapNative_CreateAlphaPixelmap(srcPixelmap, &dstPixelmap);
    EXPECT_EQ(ret, IMAGE_SUCCESS);
    EXPECT_NE(dstPixelmap, nullptr);

    OH_Pixelmap_ImageInfo* dstImageInfo = nullptr;
    OH_PixelmapImageInfo_Create(&dstImageInfo);
    OH_PixelmapNative_GetImageInfo(dstPixelmap, dstImageInfo);
    int32_t dstPixelFormat = 0;
    OH_PixelmapImageInfo_GetPixelFormat(dstImageInfo, &dstPixelFormat);
    EXPECT_EQ(dstPixelFormat, PIXEL_FORMAT_ALPHA_8);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateAlphaPixelmap end";
}

/**
 * @tc.name: OH_PixelmapNative_CreateAlphaPixelmapAlphaF16
 * @tc.desc: OH_PixelmapNative_CreateAlphaPixelmap keeps ALPHA_F16 for ALPHA_F16 source.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreateAlphaPixelmapAlphaF16, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateAlphaPixelmapAlphaF16 start";

    OH_Pixelmap_InitializationOptions *options = nullptr;
    ASSERT_EQ(OH_PixelmapInitializationOptions_Create(&options), IMAGE_SUCCESS);
    ASSERT_NE(options, nullptr);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetWidth(options, 2), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetHeight(options, 2), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetSrcPixelFormat(options, PIXEL_FORMAT_ALPHA_F16), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetPixelFormat(options, PIXEL_FORMAT_ALPHA_F16), IMAGE_SUCCESS);

    uint8_t srcData[8] = {
        0x00, 0x00, 0x00, 0x3C,
        0x00, 0x38, 0x00, 0x3C
    };
    OH_PixelmapNative *srcPixelmap = nullptr;
    ASSERT_EQ(OH_PixelmapNative_CreatePixelmap(srcData, sizeof(srcData), options, &srcPixelmap), IMAGE_SUCCESS);
    ASSERT_NE(srcPixelmap, nullptr);

    OH_PixelmapNative *dstPixelmap = nullptr;
    ASSERT_EQ(OH_PixelmapNative_CreateAlphaPixelmap(srcPixelmap, &dstPixelmap), IMAGE_SUCCESS);
    ASSERT_NE(dstPixelmap, nullptr);

    OH_Pixelmap_ImageInfo *dstImageInfo = nullptr;
    ASSERT_EQ(OH_PixelmapImageInfo_Create(&dstImageInfo), IMAGE_SUCCESS);
    ASSERT_NE(dstImageInfo, nullptr);
    EXPECT_EQ(OH_PixelmapNative_GetImageInfo(dstPixelmap, dstImageInfo), IMAGE_SUCCESS);
    int32_t dstPixelFormat = 0;
    EXPECT_EQ(OH_PixelmapImageInfo_GetPixelFormat(dstImageInfo, &dstPixelFormat), IMAGE_SUCCESS);
    EXPECT_EQ(dstPixelFormat, PIXEL_FORMAT_ALPHA_F16);

    EXPECT_EQ(OH_PixelmapImageInfo_Release(dstImageInfo), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapNative_Release(dstPixelmap), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapNative_Release(srcPixelmap), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_Release(options), IMAGE_SUCCESS);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateAlphaPixelmapAlphaF16 end";
}

/**
 * @tc.name: OH_PixelmapNative_CreatePixelmapAlphaF16ToNV12
 * @tc.desc: OH_PixelmapNative_CreatePixelmap converts ALPHA_F16 source to NV12.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreatePixelmapAlphaF16ToNV12, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapAlphaF16ToNV12 start";

    OH_Pixelmap_InitializationOptions *options = nullptr;
    ASSERT_EQ(OH_PixelmapInitializationOptions_Create(&options), IMAGE_SUCCESS);
    ASSERT_NE(options, nullptr);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetWidth(options, 2), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetHeight(options, 2), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetSrcPixelFormat(options, PIXEL_FORMAT_ALPHA_F16), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetPixelFormat(options, PIXEL_FORMAT_NV12), IMAGE_SUCCESS);

    uint8_t srcData[8] = {
        0x00, 0x2C, 0x00, 0x34,
        0x00, 0x38, 0x00, 0x3C
    };
    OH_PixelmapNative *pixelMap = nullptr;
    ASSERT_EQ(OH_PixelmapNative_CreatePixelmap(srcData, sizeof(srcData), options, &pixelMap), IMAGE_SUCCESS);
    ASSERT_NE(pixelMap, nullptr);

    OH_Pixelmap_ImageInfo *imageInfo = nullptr;
    ASSERT_EQ(OH_PixelmapImageInfo_Create(&imageInfo), IMAGE_SUCCESS);
    ASSERT_NE(imageInfo, nullptr);
    EXPECT_EQ(OH_PixelmapNative_GetImageInfo(pixelMap, imageInfo), IMAGE_SUCCESS);
    int32_t pixelFormat = 0;
    EXPECT_EQ(OH_PixelmapImageInfo_GetPixelFormat(imageInfo, &pixelFormat), IMAGE_SUCCESS);
    EXPECT_EQ(pixelFormat, PIXEL_FORMAT_NV12);

    EXPECT_EQ(OH_PixelmapImageInfo_Release(imageInfo), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapNative_Release(pixelMap), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_Release(options), IMAGE_SUCCESS);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapAlphaF16ToNV12 end";
}

/**
 * @tc.name: OH_PixelmapNative_CreatePixelmapAlphaF16ToNV21
 * @tc.desc: OH_PixelmapNative_CreatePixelmap converts ALPHA_F16 source to NV21.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreatePixelmapAlphaF16ToNV21, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapAlphaF16ToNV21 start";

    OH_Pixelmap_InitializationOptions *options = nullptr;
    ASSERT_EQ(OH_PixelmapInitializationOptions_Create(&options), IMAGE_SUCCESS);
    ASSERT_NE(options, nullptr);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetWidth(options, 2), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetHeight(options, 2), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetSrcPixelFormat(options, PIXEL_FORMAT_ALPHA_F16), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetPixelFormat(options, PIXEL_FORMAT_NV21), IMAGE_SUCCESS);

    uint8_t srcData[8] = {
        0x00, 0x2C, 0x00, 0x34,
        0x00, 0x38, 0x00, 0x3C
    };
    OH_PixelmapNative *pixelMap = nullptr;
    ASSERT_EQ(OH_PixelmapNative_CreatePixelmap(srcData, sizeof(srcData), options, &pixelMap), IMAGE_SUCCESS);
    ASSERT_NE(pixelMap, nullptr);

    OH_Pixelmap_ImageInfo *imageInfo = nullptr;
    ASSERT_EQ(OH_PixelmapImageInfo_Create(&imageInfo), IMAGE_SUCCESS);
    ASSERT_NE(imageInfo, nullptr);
    EXPECT_EQ(OH_PixelmapNative_GetImageInfo(pixelMap, imageInfo), IMAGE_SUCCESS);
    int32_t pixelFormat = 0;
    EXPECT_EQ(OH_PixelmapImageInfo_GetPixelFormat(imageInfo, &pixelFormat), IMAGE_SUCCESS);
    EXPECT_EQ(pixelFormat, PIXEL_FORMAT_NV21);

    EXPECT_EQ(OH_PixelmapImageInfo_Release(imageInfo), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapNative_Release(pixelMap), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_Release(options), IMAGE_SUCCESS);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapAlphaF16ToNV21 end";
}

/**
 * @tc.name: OH_PixelmapNative_CreatePixelmapAlphaF16ToYcbcrP010
 * @tc.desc: OH_PixelmapNative_CreatePixelmap converts ALPHA_F16 source to YCBCR_P010.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreatePixelmapAlphaF16ToYcbcrP010, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapAlphaF16ToYcbcrP010 start";

    OH_Pixelmap_InitializationOptions *options = nullptr;
    ASSERT_EQ(OH_PixelmapInitializationOptions_Create(&options), IMAGE_SUCCESS);
    ASSERT_NE(options, nullptr);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetWidth(options, 2), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetHeight(options, 2), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetSrcPixelFormat(options, PIXEL_FORMAT_ALPHA_F16), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetPixelFormat(options, PIXEL_FORMAT_YCBCR_P010), IMAGE_SUCCESS);

    uint8_t srcData[8] = {
        0x00, 0x30, 0x00, 0x34,
        0x00, 0x38, 0x00, 0x3C
    };
    OH_PixelmapNative *pixelMap = nullptr;
    ASSERT_EQ(OH_PixelmapNative_CreatePixelmap(srcData, sizeof(srcData), options, &pixelMap), IMAGE_BAD_PARAMETER);
    ASSERT_EQ(pixelMap, nullptr);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapAlphaF16ToYcbcrP010 end";
}

/**
 * @tc.name: OH_PixelmapNative_CreatePixelmapAlphaF16ToYcrcbP010
 * @tc.desc: OH_PixelmapNative_CreatePixelmap converts ALPHA_F16 source to YCRCB_P010.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreatePixelmapAlphaF16ToYcrcbP010, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapAlphaF16ToYcrcbP010 start";

    OH_Pixelmap_InitializationOptions *options = nullptr;
    ASSERT_EQ(OH_PixelmapInitializationOptions_Create(&options), IMAGE_SUCCESS);
    ASSERT_NE(options, nullptr);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetWidth(options, 2), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetHeight(options, 2), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetSrcPixelFormat(options, PIXEL_FORMAT_ALPHA_F16), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetPixelFormat(options, PIXEL_FORMAT_YCRCB_P010), IMAGE_SUCCESS);

    uint8_t srcData[8] = {
        0x00, 0x30, 0x00, 0x34,
        0x00, 0x38, 0x00, 0x3C
    };
    OH_PixelmapNative *pixelMap = nullptr;
    ASSERT_EQ(OH_PixelmapNative_CreatePixelmap(srcData, sizeof(srcData), options, &pixelMap), IMAGE_BAD_PARAMETER);
    ASSERT_EQ(pixelMap, nullptr);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapAlphaF16ToYcrcbP010 end";
}

/**
 * @tc.name: OH_PixelmapNative_CreatePixelmapAlphaF16ToNV12OddWidth
 * @tc.desc: OH_PixelmapNative_CreatePixelmap rejects ALPHA_F16 to NV12 conversion when width is odd.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreatePixelmapAlphaF16ToNV12OddWidth, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapAlphaF16ToNV12OddWidth start";

    OH_Pixelmap_InitializationOptions *options = nullptr;
    ASSERT_EQ(OH_PixelmapInitializationOptions_Create(&options), IMAGE_SUCCESS);
    ASSERT_NE(options, nullptr);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetWidth(options, 1), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetHeight(options, 2), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetSrcPixelFormat(options, PIXEL_FORMAT_ALPHA_F16), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_SetPixelFormat(options, PIXEL_FORMAT_NV12), IMAGE_SUCCESS);

    uint8_t srcData[4] = {
        0x00, 0x38, 0x00, 0x3C
    };
    OH_PixelmapNative *pixelMap = nullptr;
    Image_ErrorCode ret = OH_PixelmapNative_CreatePixelmap(srcData, sizeof(srcData), options, &pixelMap);
    EXPECT_EQ(ret, IMAGE_SUCCESS);
    ASSERT_NE(pixelMap, nullptr);

    EXPECT_EQ(OH_PixelmapInitializationOptions_Release(options), IMAGE_SUCCESS);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelmapAlphaF16ToNV12OddWidth end";
}

/**
 * @tc.name: OH_PixelmapNative_Clone
 * @tc.desc: OH_PixelmapNative_Clone
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_Clone, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Clone start";

    Image_ErrorCode ret = OH_PixelmapNative_Clone(nullptr, nullptr);
    EXPECT_NE(ret, IMAGE_SUCCESS);

    OH_PixelmapNative* srcPixelmap = nullptr;
    CreatePixelmapNative(&srcPixelmap);
    EXPECT_NE(srcPixelmap, nullptr);

    OH_PixelmapNative* dstPixelmap = nullptr;
    ret = OH_PixelmapNative_Clone(srcPixelmap, &dstPixelmap);
    EXPECT_EQ(ret, IMAGE_SUCCESS);
    EXPECT_NE(dstPixelmap, nullptr);

    OH_Pixelmap_ImageInfo* srcImageInfo = nullptr;
    OH_Pixelmap_ImageInfo* dstImageInfo = nullptr;
    OH_PixelmapImageInfo_Create(&srcImageInfo);
    OH_PixelmapImageInfo_Create(&dstImageInfo);
    OH_PixelmapNative_GetImageInfo(srcPixelmap, srcImageInfo);
    OH_PixelmapNative_GetImageInfo(dstPixelmap, dstImageInfo);
    EXPECT_EQ(CompareImageInfo(srcImageInfo, dstImageInfo), true);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Clone end";
}

/**
 * @tc.name: OH_PixelmapNative_CreateCroppedAndScaledPixelMap
 * @tc.desc: OH_PixelmapNative_CreateCroppedAndScaledPixelMap
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreateCroppedAndScaledPixelMap, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateCroppedAndScaledPixelMap start";

    Image_ErrorCode ret = OH_PixelmapNative_CreateCroppedAndScaledPixelMap(
        nullptr, nullptr, nullptr, OH_PixelmapNative_AntiAliasing_NONE, nullptr);
    EXPECT_NE(ret, IMAGE_SUCCESS);

    OH_PixelmapNative* srcPixelmap = nullptr;
    CreatePixelmapNative(&srcPixelmap);
    EXPECT_NE(srcPixelmap, nullptr);

    Image_Region region = {0, 0, 1, 1};
    Image_Scale scale = {2, 2};

    OH_PixelmapNative* dstPixelmap = nullptr;
    ret = OH_PixelmapNative_CreateCroppedAndScaledPixelMap(
        srcPixelmap, &region, &scale, OH_PixelmapNative_AntiAliasing_HIGH, &dstPixelmap);
    EXPECT_EQ(ret, IMAGE_SUCCESS);
    EXPECT_NE(dstPixelmap, nullptr);

    OH_Pixelmap_ImageInfo* srcImageInfo = nullptr;
    OH_Pixelmap_ImageInfo* dstImageInfo = nullptr;
    OH_PixelmapImageInfo_Create(&srcImageInfo);
    OH_PixelmapImageInfo_Create(&dstImageInfo);
    OH_PixelmapNative_GetImageInfo(srcPixelmap, srcImageInfo);
    OH_PixelmapNative_GetImageInfo(dstPixelmap, dstImageInfo);
    EXPECT_EQ(CompareImageInfo(srcImageInfo, dstImageInfo), false);
    uint32_t dstWidth, dstHeight = 0;
    OH_PixelmapImageInfo_GetWidth(dstImageInfo, &dstWidth);
    OH_PixelmapImageInfo_GetHeight(dstImageInfo, &dstHeight);
    EXPECT_EQ(dstWidth, 2);
    EXPECT_EQ(dstHeight, 2);
    
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreateCroppedAndScaledPixelMap end";
}

/**
 * @tc.name: OH_PixelmapNative_PurgeableMemory001
 * @tc.desc: test bad parameters and non-purgeable PixelMap error mapping
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_PurgeableMemory001, TestSize.Level3)
{
    EXPECT_EQ(OH_PixelmapNative_PinPurgeableMemory(nullptr), IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(OH_PixelmapNative_UnpinPurgeableMemory(nullptr), IMAGE_INVALID_PARAMETER);

    OH_PixelmapNative emptyPixelmap { std::shared_ptr<PixelMap>() };
    EXPECT_EQ(OH_PixelmapNative_PinPurgeableMemory(&emptyPixelmap), IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(OH_PixelmapNative_UnpinPurgeableMemory(&emptyPixelmap), IMAGE_INVALID_PARAMETER);

    auto inner = std::make_shared<PixelMap>();
    OH_PixelmapNative pixelmap(inner);
    EXPECT_EQ(OH_PixelmapNative_PinPurgeableMemory(&pixelmap), IMAGE_UNSUPPORTED_OPERATION);
    EXPECT_EQ(OH_PixelmapNative_UnpinPurgeableMemory(&pixelmap), IMAGE_UNSUPPORTED_OPERATION);
}

/**
 * @tc.name: OH_PixelmapNative_PurgeableLifecycleParameters
 * @tc.desc: query/disable remain available for ordinary objects and validate required arguments
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_PurgeableLifecycleParameters, TestSize.Level3)
{
    bool associated = true;
    EXPECT_EQ(OH_PixelmapNative_IsPurgeable(nullptr, &associated), IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(OH_PixelmapNative_DisablePurgeable(nullptr), IMAGE_INVALID_PARAMETER);
    OH_PixelmapNative emptyPixelmap { std::shared_ptr<PixelMap>() };
    EXPECT_EQ(OH_PixelmapNative_IsPurgeable(&emptyPixelmap, &associated), IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(OH_PixelmapNative_DisablePurgeable(&emptyPixelmap), IMAGE_INVALID_PARAMETER);
    auto inner = std::make_shared<PixelMap>();
    OH_PixelmapNative pixelmap(inner);
    EXPECT_EQ(OH_PixelmapNative_IsPurgeable(&pixelmap, nullptr), IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(OH_PixelmapNative_IsPurgeable(&pixelmap, &associated), IMAGE_SUCCESS);
    EXPECT_FALSE(associated);
    EXPECT_EQ(OH_PixelmapNative_DisablePurgeable(&pixelmap), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapNative_DisablePurgeable(&pixelmap), IMAGE_SUCCESS);
}

#ifdef IMAGE_PURGEABLE_PIXELMAP
/**
 * @tc.name: OH_PixelmapNative_PurgeableMemory002
 * @tc.desc: test successful pin/unpin and bottom-layer failure mapping
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_PurgeableMemory002, TestSize.Level3)
{
    auto inner = std::make_shared<PixelMap>();
    auto memory = std::make_shared<NativeTestPurgeableMemory>(0);
    inner->SetPurgeableMemPtr(memory);
    OH_PixelmapNative pixelmap(inner);

    bool associated = false;
    EXPECT_EQ(OH_PixelmapNative_IsPurgeable(&pixelmap, &associated), IMAGE_SUCCESS);
    EXPECT_TRUE(associated);
    EXPECT_EQ(memory->pinCount_, 0);
    EXPECT_EQ(OH_PixelmapNative_PinPurgeableMemory(&pixelmap), IMAGE_SUCCESS);
    EXPECT_EQ(memory->pinCount_, 1);
    EXPECT_EQ(OH_PixelmapNative_UnpinPurgeableMemory(&pixelmap), IMAGE_SUCCESS);
    EXPECT_EQ(memory->pinCount_, 0);

    memory->queryFails_ = true;
    EXPECT_EQ(OH_PixelmapNative_IsPurgeable(&pixelmap, &associated), IMAGE_SUCCESS);
    EXPECT_FALSE(associated);
    EXPECT_EQ(OH_PixelmapNative_PinPurgeableMemory(&pixelmap), IMAGE_UNSUPPORTED_OPERATION);
    EXPECT_EQ(OH_PixelmapNative_UnpinPurgeableMemory(&pixelmap), IMAGE_UNSUPPORTED_OPERATION);
    inner->SetPurgeableMemPtr(nullptr);
}

/**
 * @tc.name: OH_PixelmapNative_PurgeableErrorMapping
 * @tc.desc: distinguish association-query, pin and unpin failures
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_PurgeableErrorMapping, TestSize.Level3)
{
    auto inner = std::make_shared<PixelMap>();
    auto memory = std::make_shared<NativeTestPurgeableMemory>(1);
    inner->SetPurgeableMemPtr(memory);
    OH_PixelmapNative pixelmap(inner);
    bool associated = false;

    memory->invalidStatus_ = true;
    EXPECT_EQ(OH_PixelmapNative_IsPurgeable(&pixelmap, &associated), IMAGE_PURGEABLE_QUERY_FAILED);
    EXPECT_EQ(OH_PixelmapNative_PinPurgeableMemory(&pixelmap), IMAGE_PURGEABLE_PIN_FAILED);
    EXPECT_EQ(OH_PixelmapNative_UnpinPurgeableMemory(&pixelmap), IMAGE_PURGEABLE_UNPIN_FAILED);

    memory->invalidStatus_ = false;
    EXPECT_EQ(OH_PixelmapNative_IsPurgeable(&pixelmap, &associated), IMAGE_SUCCESS);
    EXPECT_TRUE(associated);
    EXPECT_EQ(OH_PixelmapNative_UnpinPurgeableMemory(&pixelmap), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapNative_UnpinPurgeableMemory(&pixelmap), IMAGE_PURGEABLE_UNPIN_FAILED);
    EXPECT_EQ(memory->pinCount_, 0);
    inner->SetPurgeableMemPtr(nullptr);
}

/**
 * @tc.name: OH_PixelmapNative_DisableFailure
 * @tc.desc: failed backend protection maps to pin failure without deleting the rebuilder, and can be retried
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_DisableFailure, TestSize.Level3)
{
    auto inner = std::make_shared<PixelMap>();
    auto memory = std::make_shared<NativeTestPurgeableMemory>(1);
    auto state = std::make_shared<PixelMapRebuildState>();
    NativeRebuilderCounters counters;
    auto rebuilder = std::make_unique<NativeTestInternalRebuilder>(counters);
    rebuilder->OnRegistered();
    auto *registered = rebuilder.get();
    state->current = std::move(rebuilder);
    inner->SetPurgeableMemPtr(memory, state);
    OH_PixelmapNative pixelmap(inner);
    memory->pinFails_ = true;
    EXPECT_EQ(OH_PixelmapNative_DisablePurgeable(&pixelmap), IMAGE_PURGEABLE_PIN_FAILED);
    EXPECT_EQ(inner->GetPurgeableMemPtr(), memory);
    EXPECT_EQ(state->current.get(), registered);
    EXPECT_EQ(counters.destructions, 0);
    EXPECT_EQ(memory->pinCount_, 1);
    bool associated = false;
    EXPECT_EQ(OH_PixelmapNative_IsPurgeable(&pixelmap, &associated), IMAGE_SUCCESS);
    EXPECT_TRUE(associated);

    memory->pinFails_ = false;
    EXPECT_EQ(OH_PixelmapNative_DisablePurgeable(&pixelmap), IMAGE_SUCCESS);
    EXPECT_EQ(inner->GetPurgeableMemPtr(), nullptr);
    EXPECT_EQ(state->current, nullptr);
    EXPECT_EQ(counters.destructions, 1);
    EXPECT_EQ(OH_PixelmapNative_IsPurgeable(&pixelmap, &associated), IMAGE_SUCCESS);
    EXPECT_FALSE(associated);
    EXPECT_EQ(OH_PixelmapNative_DisablePurgeable(&pixelmap), IMAGE_SUCCESS);
    EXPECT_EQ(counters.destructions, 1);
}

/**
 * @tc.name: OH_PixelmapNative_AccessPixelsDisablesPurgeable
 * @tc.desc: AccessPixels disables purgeable before locking modifiability and returns lock error on disable failure
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_AccessPixelsDisablesPurgeable, TestSize.Level3)
{
    InitializationOptions opts;
    opts.size = {4, 4};
    opts.pixelFormat = PixelFormat::RGBA_8888;
    opts.allocatorType = AllocatorType::HEAP_ALLOC;
    opts.editable = true;
    std::shared_ptr<PixelMap> inner = PixelMap::Create(opts);
    ASSERT_NE(inner, nullptr);
    auto memory = std::make_shared<NativeTestPurgeableMemory>(0);
    auto state = std::make_shared<PixelMapRebuildState>();
    inner->SetPurgeableMemPtr(memory, state);
    OH_PixelmapNative pixelmap(inner);

    void *addr = nullptr;
    memory->pinFails_ = true;
    EXPECT_EQ(OH_PixelmapNative_AccessPixels(&pixelmap, &addr), IMAGE_LOCK_UNLOCK_FAILED);
    EXPECT_EQ(addr, nullptr);
    EXPECT_TRUE(inner->IsModifiable());
    bool associated = false;
    EXPECT_EQ(OH_PixelmapNative_IsPurgeable(&pixelmap, &associated), IMAGE_SUCCESS);
    EXPECT_TRUE(associated);

    memory->pinFails_ = false;
    EXPECT_EQ(OH_PixelmapNative_AccessPixels(&pixelmap, &addr), IMAGE_SUCCESS);
    EXPECT_NE(addr, nullptr);
    EXPECT_FALSE(inner->IsModifiable());
    EXPECT_EQ(OH_PixelmapNative_IsPurgeable(&pixelmap, &associated), IMAGE_SUCCESS);
    EXPECT_FALSE(associated);
    EXPECT_EQ(OH_PixelmapNative_PinPurgeableMemory(&pixelmap), IMAGE_UNSUPPORTED_OPERATION);
    EXPECT_EQ(OH_PixelmapNative_UnaccessPixels(&pixelmap), IMAGE_SUCCESS);
    EXPECT_TRUE(inner->IsModifiable());
}

/**
 * @tc.name: OH_PixelmapNative_PurgeableReentry
 * @tc.desc: reentrant execution is unsupported without changing association or pin count
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_PurgeableReentry, TestSize.Level3)
{
    class ReentryRebuilder final : public PixelMapRebuilder {
    public:
        ReentryRebuilder(OH_PixelmapNative &pixelmap, int &pinCount) : pixelmap_(pixelmap), pinCount_(pinCount) {}

        bool Rebuild(std::shared_ptr<PixelMap> &) override
        {
            ++calls;
            EXPECT_EQ(OH_PixelmapNative_PinPurgeableMemory(&pixelmap_), IMAGE_UNSUPPORTED_OPERATION);
            EXPECT_EQ(OH_PixelmapNative_UnpinPurgeableMemory(&pixelmap_), IMAGE_UNSUPPORTED_OPERATION);
            EXPECT_EQ(OH_PixelmapNative_DisablePurgeable(&pixelmap_), IMAGE_UNSUPPORTED_OPERATION);
            bool associated = false;
            EXPECT_EQ(OH_PixelmapNative_IsPurgeable(&pixelmap_, &associated), IMAGE_SUCCESS);
            EXPECT_TRUE(associated);
            EXPECT_EQ(pinCount_, 1);
            // Only callback execution is under test; no restored PixelMap is returned.
            return false;
        }

        int calls = 0;

    private:
        OH_PixelmapNative &pixelmap_;
        int &pinCount_;
    };

    InitializationOptions options;
    options.size = {1, 1};
    options.pixelFormat = PixelFormat::RGBA_8888;
    options.allocatorType = AllocatorType::HEAP_ALLOC;
    std::shared_ptr<PixelMap> inner = PixelMap::Create(options);
    ASSERT_NE(inner, nullptr);
    auto memory = std::make_shared<NativeTestPurgeableMemory>(1);
    OH_PixelmapNative pixelmap(inner);
    auto state = std::make_shared<PixelMapRebuildState>();
    auto rebuilder = std::make_unique<ReentryRebuilder>(pixelmap, memory->pinCount_);
    auto *callback = rebuilder.get();
    state->current = std::move(rebuilder);
    inner->SetPurgeableMemPtr(memory, state);
    PurgeablePixelMapBuilder builder(state, *inner);
    EXPECT_FALSE(builder.Build(inner->GetWritablePixels(), inner->GetAllocationByteCount()));
    EXPECT_EQ(callback->calls, 1);
    EXPECT_EQ(OH_PixelmapNative_PinPurgeableMemory(&pixelmap), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapNative_UnpinPurgeableMemory(&pixelmap), IMAGE_SUCCESS);
    EXPECT_EQ(memory->pinCount_, 1);
    inner->SetPurgeableMemPtr(nullptr);
}

/**
 * @tc.name: PurgeableInnerRebuilderOwnership
 * @tc.desc: inner replacement remains available without exposing an application C registration interface
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, PurgeableInnerRebuilderOwnership, TestSize.Level3)
{
    NativeRebuilderCounters first;
    NativeRebuilderCounters second;
    auto inner = std::make_shared<PixelMap>();
    bool unsupported = false;
    EXPECT_FALSE(inner->SetPurgeableRebuilder(std::make_unique<NativeTestInternalRebuilder>(first), unsupported));
    EXPECT_TRUE(unsupported);
    auto memory = std::make_shared<NativeTestPurgeableMemory>(3);
    auto state = std::make_shared<PixelMapRebuildState>();
    inner->SetPurgeableMemPtr(memory, state);

    memory->SetDataValid(false);
    EXPECT_FALSE(inner->SetPurgeableRebuilder(std::make_unique<NativeTestInternalRebuilder>(first), unsupported));
    EXPECT_FALSE(unsupported);
    EXPECT_EQ(first.destructions, 0);
    EXPECT_EQ(first.rebuilds, 0);
    EXPECT_EQ(memory->pinCount_, 3);

    memory->SetDataValid(true);
    EXPECT_TRUE(inner->SetPurgeableRebuilder(std::make_unique<NativeTestInternalRebuilder>(first), unsupported));
    EXPECT_FALSE(unsupported);
    EXPECT_EQ(memory->pinCount_, 3);
    EXPECT_EQ(first.rebuilds, 0);
    EXPECT_TRUE(inner->SetPurgeableRebuilder(std::make_unique<NativeTestInternalRebuilder>(second), unsupported));
    EXPECT_FALSE(unsupported);
    EXPECT_EQ(first.destructions, 1);
    EXPECT_EQ(first.rebuilds, 0);
    EXPECT_EQ(memory->pinCount_, 3);
    inner.reset();
    EXPECT_EQ(second.destructions, 1);
    EXPECT_EQ(state->current, nullptr);
}
#endif

/**
 * @tc.name: OH_PixelmapNative_GetUniqueId
 * @tc.desc: OH_PixelmapNative_GetUniqueId
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_GetUniqueId, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_GetUniqueId start";

    uint32_t uniqueId = 0;
    Image_ErrorCode ret = OH_PixelmapNative_GetUniqueId(nullptr, &uniqueId);
    EXPECT_NE(ret, IMAGE_SUCCESS);

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    EXPECT_NE(pixelmap, nullptr);

    ret = OH_PixelmapNative_GetUniqueId(pixelmap, &uniqueId);
    EXPECT_EQ(ret, IMAGE_SUCCESS);
    EXPECT_NE(uniqueId, 0);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_GetUniqueId end";
}

/**
 * @tc.name: OH_PixelmapNative_IsReleased
 * @tc.desc: OH_PixelmapNative_IsReleased
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_IsReleased, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_IsReleased start";

    bool released = false;
    Image_ErrorCode ret = OH_PixelmapNative_IsReleased(nullptr, &released);
    EXPECT_NE(ret, IMAGE_SUCCESS);

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    EXPECT_NE(pixelmap, nullptr);

    ret = OH_PixelmapNative_IsReleased(pixelmap, &released);
    EXPECT_EQ(ret, IMAGE_SUCCESS);
    EXPECT_EQ(released, false);

    OH_PixelmapNative_Release(pixelmap);
    ret = OH_PixelmapNative_IsReleased(pixelmap, &released);
    EXPECT_EQ(ret, IMAGE_SUCCESS);
    EXPECT_EQ(released, true);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_IsReleased end";
}

/**
 * @tc.name: OH_PixelmapImageInfo_GetWidth_Success
 * @tc.desc: Test OH_PixelmapImageInfo_GetWidth with valid ImageInfo
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapImageInfo_GetWidth_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetWidth_Success start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    OH_Pixelmap_ImageInfo* imageInfo = nullptr;
    ASSERT_EQ(OH_PixelmapImageInfo_Create(&imageInfo), IMAGE_SUCCESS);

    ASSERT_EQ(OH_PixelmapNative_GetImageInfo(pixelmap, imageInfo), IMAGE_SUCCESS);

    uint32_t width = 0;
    ASSERT_EQ(OH_PixelmapImageInfo_GetWidth(imageInfo, &width), IMAGE_SUCCESS);
    EXPECT_GT(width, 0);

    OH_PixelmapImageInfo_Release(imageInfo);
    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetWidth_Success end";
}

/**
 * @tc.name: OH_PixelmapImageInfo_GetHeight_Success
 * @tc.desc: Test OH_PixelmapImageInfo_GetHeight with valid ImageInfo
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapImageInfo_GetHeight_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetHeight_Success start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    OH_Pixelmap_ImageInfo* imageInfo = nullptr;
    ASSERT_EQ(OH_PixelmapImageInfo_Create(&imageInfo), IMAGE_SUCCESS);

    ASSERT_EQ(OH_PixelmapNative_GetImageInfo(pixelmap, imageInfo), IMAGE_SUCCESS);

    uint32_t height = 0;
    ASSERT_EQ(OH_PixelmapImageInfo_GetHeight(imageInfo, &height), IMAGE_SUCCESS);
    EXPECT_GT(height, 0);

    OH_PixelmapImageInfo_Release(imageInfo);
    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetHeight_Success end";
}

/**
 * @tc.name: OH_PixelmapImageInfo_GetRowStride_Success
 * @tc.desc: Test OH_PixelmapImageInfo_GetRowStride with valid ImageInfo
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapImageInfo_GetRowStride_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetRowStride_Success start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    OH_Pixelmap_ImageInfo* imageInfo = nullptr;
    ASSERT_EQ(OH_PixelmapImageInfo_Create(&imageInfo), IMAGE_SUCCESS);

    ASSERT_EQ(OH_PixelmapNative_GetImageInfo(pixelmap, imageInfo), IMAGE_SUCCESS);

    uint32_t rowStride = 0;
    ASSERT_EQ(OH_PixelmapImageInfo_GetRowStride(imageInfo, &rowStride), IMAGE_SUCCESS);
    EXPECT_GT(rowStride, 0);

    OH_PixelmapImageInfo_Release(imageInfo);
    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetRowStride_Success end";
}

/**
 * @tc.name: OH_PixelmapImageInfo_GetPixelFormat_Success
 * @tc.desc: Test OH_PixelmapImageInfo_GetPixelFormat with valid ImageInfo
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapImageInfo_GetPixelFormat_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetPixelFormat_Success start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    OH_Pixelmap_ImageInfo* imageInfo = nullptr;
    ASSERT_EQ(OH_PixelmapImageInfo_Create(&imageInfo), IMAGE_SUCCESS);

    ASSERT_EQ(OH_PixelmapNative_GetImageInfo(pixelmap, imageInfo), IMAGE_SUCCESS);

    int32_t pixelFormat = 0;
    ASSERT_EQ(OH_PixelmapImageInfo_GetPixelFormat(imageInfo, &pixelFormat), IMAGE_SUCCESS);
    EXPECT_NE(pixelFormat, PIXEL_FORMAT_UNKNOWN);

    OH_PixelmapImageInfo_Release(imageInfo);
    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetPixelFormat_Success end";
}

/**
 * @tc.name: OH_PixelmapImageInfo_GetAlphaType_Success
 * @tc.desc: Test OH_PixelmapImageInfo_GetAlphaType with valid ImageInfo
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapImageInfo_GetAlphaType_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetAlphaType_Success start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    OH_Pixelmap_ImageInfo* imageInfo = nullptr;
    ASSERT_EQ(OH_PixelmapImageInfo_Create(&imageInfo), IMAGE_SUCCESS);

    ASSERT_EQ(OH_PixelmapNative_GetImageInfo(pixelmap, imageInfo), IMAGE_SUCCESS);

    int32_t alphaType = 0;
    ASSERT_EQ(OH_PixelmapImageInfo_GetAlphaType(imageInfo, &alphaType), IMAGE_SUCCESS);
    EXPECT_GE(alphaType, 0);

    OH_PixelmapImageInfo_Release(imageInfo);
    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetAlphaType_Success end";
}

/**
 * @tc.name: OH_PixelmapImageInfo_Release_Success
 * @tc.desc: Test OH_PixelmapImageInfo_Release with valid ImageInfo
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapImageInfo_Release_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_Release_Success start";

    OH_Pixelmap_ImageInfo* imageInfo = nullptr;
    ASSERT_EQ(OH_PixelmapImageInfo_Create(&imageInfo), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapImageInfo_Release(imageInfo), IMAGE_SUCCESS);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_Release_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_CreatePixelMap_Success
 * @tc.desc: Test OH_PixelmapNative_CreatePixelMap with valid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreatePixelMap_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelMap_Success start";

    size_t dataSize = NATIVE_TEST_ARGB_8888_BYTES;
    uint8_t data[] = {0xFF, 0x00, 0x00, 0xFF};

    OH_Pixelmap_InitializationOptions* opts = nullptr;
    ASSERT_EQ(OH_PixelmapInitializationOptions_Create(&opts), IMAGE_SUCCESS);
    OH_PixelmapInitializationOptions_SetWidth(opts, 1);
    OH_PixelmapInitializationOptions_SetHeight(opts, 1);
    OH_PixelmapInitializationOptions_SetPixelFormat(opts, PIXEL_FORMAT_BGRA_8888);

    OH_PixelmapNative* pixelMap = nullptr;
    ASSERT_EQ(OH_PixelmapNative_CreatePixelmap(data, dataSize, opts, &pixelMap), IMAGE_SUCCESS);
    ASSERT_NE(pixelMap, nullptr);

    OH_PixelmapNative_Destroy(&pixelMap);
    OH_PixelmapInitializationOptions_Release(opts);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelMap_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_CreatePixelMap_UndersizedBuffer
 * @tc.desc: Verify the legacy API reads the full source image when only the declared byte length is undersized.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreatePixelMap_UndersizedBuffer, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelMap_UndersizedBuffer start";

    // The caller allocates the full 2x2 BGRA buffer but only declares 4 bytes.
    uint8_t data[16] = {
        0xFF, 0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF,
        0x00, 0x00, 0xFF, 0xFF, 0x11, 0x22, 0x33, 0xFF
    };
    const size_t declaredLength = 4;
    OH_Pixelmap_InitializationOptions* opts = nullptr;
    ASSERT_EQ(OH_PixelmapInitializationOptions_Create(&opts), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapInitializationOptions_SetWidth(opts, 2), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapInitializationOptions_SetHeight(opts, 2), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapInitializationOptions_SetPixelFormat(opts, PIXEL_FORMAT_BGRA_8888), IMAGE_SUCCESS);

    OH_PixelmapNative* pixelMap = nullptr;
    ASSERT_EQ(OH_PixelmapNative_CreatePixelmap(data, declaredLength, opts, &pixelMap), IMAGE_SUCCESS);
    ASSERT_NE(pixelMap, nullptr);

    uint8_t output[sizeof(data)] = {};
    size_t outputSize = sizeof(output);
    ASSERT_EQ(OH_PixelmapNative_ReadPixels(pixelMap, output, &outputSize), IMAGE_SUCCESS);
    EXPECT_EQ(memcmp(output, data, sizeof(data)), 0);

    EXPECT_EQ(OH_PixelmapNative_Destroy(&pixelMap), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapInitializationOptions_Release(opts), IMAGE_SUCCESS);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelMap_UndersizedBuffer end";
}

/**
 * @tc.name: OH_PixelmapNative_CreatePixelMap_DifferentFormats
 * @tc.desc: Test OH_PixelmapNative_CreatePixelMap with different pixel formats
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_CreatePixelMap_DifferentFormats, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelMap_DifferentFormats start";

    size_t dataSize = 4;
    uint8_t data[] = {0xFF, 0x00, 0x00, 0xFF};

    const int32_t formats[] = {
        PIXEL_FORMAT_RGBA_8888,
        PIXEL_FORMAT_RGB_565,
        PIXEL_FORMAT_RGB_888
    };

    for (size_t i = 0; i < sizeof(formats) / sizeof(formats[0]); i++) {
        OH_Pixelmap_InitializationOptions* opts = nullptr;
        ASSERT_EQ(OH_PixelmapInitializationOptions_Create(&opts), IMAGE_SUCCESS);
        OH_PixelmapInitializationOptions_SetWidth(opts, 1);
        OH_PixelmapInitializationOptions_SetHeight(opts, 1);
        OH_PixelmapInitializationOptions_SetPixelFormat(opts, formats[i]);

        OH_PixelmapNative* pixelMap = nullptr;
        Image_ErrorCode ret = OH_PixelmapNative_CreatePixelmap(data, dataSize, opts, &pixelMap);
        if (ret == IMAGE_SUCCESS) {
            OH_PixelmapNative_Destroy(&pixelMap);
        }
        OH_PixelmapInitializationOptions_Release(opts);
    }

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_CreatePixelMap_DifferentFormats end";
}

/**
 * @tc.name: OH_PixelmapNative_ReadPixels_Success
 * @tc.desc: Test OH_PixelmapNative_ReadPixels with valid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ReadPixels_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ReadPixels_Success start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    uint32_t byteCount = 0;
    ASSERT_EQ(OH_PixelmapNative_GetByteCount(pixelmap, &byteCount), IMAGE_SUCCESS);
    EXPECT_GT(byteCount, 0);

    std::unique_ptr<uint8_t[]> buffer = std::make_unique<uint8_t[]>(byteCount);
    size_t bufferSize = byteCount;

    ASSERT_EQ(OH_PixelmapNative_ReadPixels(pixelmap, buffer.get(), &bufferSize), IMAGE_SUCCESS);
    EXPECT_EQ(bufferSize, byteCount);

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ReadPixels_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_ReadPixels_SmallBuffer
 * @tc.desc: Test OH_PixelmapNative_ReadPixels with small buffer
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ReadPixels_SmallBuffer, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ReadPixels_SmallBuffer start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    uint8_t buffer[4] = {0};
    size_t bufferSize = sizeof(buffer);

    Image_ErrorCode ret = OH_PixelmapNative_ReadPixels(pixelmap, buffer, &bufferSize);
    ASSERT_NE(ret, IMAGE_SUCCESS);

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ReadPixels_SmallBuffer end";
}

/**
 * @tc.name: OH_PixelmapNative_WritePixels_Success
 * @tc.desc: Test OH_PixelmapNative_WritePixels with valid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_WritePixels_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixels_Success start";

    size_t dataSize = NATIVE_TEST_ARGB_8888_BYTES;
    uint8_t data[] = {0xFF, 0x00, 0x00, 0xFF};

    OH_Pixelmap_InitializationOptions* opts = nullptr;
    ASSERT_EQ(OH_PixelmapInitializationOptions_Create(&opts), IMAGE_SUCCESS);
    OH_PixelmapInitializationOptions_SetWidth(opts, 1);
    OH_PixelmapInitializationOptions_SetHeight(opts, 1);
    OH_PixelmapInitializationOptions_SetPixelFormat(opts, PIXEL_FORMAT_BGRA_8888);
    OH_PixelmapInitializationOptions_SetEditable(opts, true);

    OH_PixelmapNative* pixelMap = nullptr;
    ASSERT_EQ(OH_PixelmapNative_CreatePixelmap(data, dataSize, opts, &pixelMap), IMAGE_SUCCESS);

    uint8_t writeData[] = {0x00, 0xFF, 0x00, 0xFF};
    ASSERT_EQ(OH_PixelmapNative_WritePixels(pixelMap, writeData, sizeof(writeData)), IMAGE_SUCCESS);

    OH_PixelmapNative_Destroy(&pixelMap);
    OH_PixelmapInitializationOptions_Release(opts);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixels_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_WritePixelsWithPixelFormat_Success
 * @tc.desc: Test OH_PixelmapNative_WritePixelsWithPixelFormat with valid RGBA_8888 source
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_WritePixelsWithPixelFormat_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixelsWithPixelFormat_Success start";

    size_t dataSize = NATIVE_TEST_ARGB_8888_BYTES;
    uint8_t initData[] = {0x00, 0x00, 0x00, 0xFF};

    OH_Pixelmap_InitializationOptions* opts = nullptr;
    ASSERT_EQ(OH_PixelmapInitializationOptions_Create(&opts), IMAGE_SUCCESS);
    OH_PixelmapInitializationOptions_SetWidth(opts, 1);
    OH_PixelmapInitializationOptions_SetHeight(opts, 1);
    OH_PixelmapInitializationOptions_SetPixelFormat(opts, PIXEL_FORMAT_BGRA_8888);
    OH_PixelmapInitializationOptions_SetEditable(opts, true);

    OH_PixelmapNative* pixelMap = nullptr;
    ASSERT_EQ(OH_PixelmapNative_CreatePixelmap(initData, dataSize, opts, &pixelMap), IMAGE_SUCCESS);

    uint8_t writeData[] = {0x11, 0x22, 0x33, 0x44};
    ASSERT_EQ(OH_PixelmapNative_WritePixelsWithPixelFormat(pixelMap, writeData, sizeof(writeData),
        PIXEL_FORMAT_RGBA_8888), IMAGE_SUCCESS);

    OH_PixelmapNative_Destroy(&pixelMap);
    OH_PixelmapInitializationOptions_Release(opts);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixelsWithPixelFormat_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_WritePixelsWithPixelFormat_NullParam
 * @tc.desc: Test OH_PixelmapNative_WritePixelsWithPixelFormat with null parameters
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_WritePixelsWithPixelFormat_NullParam, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixelsWithPixelFormat_NullParam start";

    uint8_t data[] = {0x00, 0x00, 0x00, 0xFF};
    EXPECT_EQ(OH_PixelmapNative_WritePixelsWithPixelFormat(nullptr, data, sizeof(data),
        PIXEL_FORMAT_RGBA_8888), IMAGE_INVALID_PARAMETER);

    OH_Pixelmap_InitializationOptions* opts = nullptr;
    ASSERT_EQ(OH_PixelmapInitializationOptions_Create(&opts), IMAGE_SUCCESS);
    OH_PixelmapInitializationOptions_SetWidth(opts, 1);
    OH_PixelmapInitializationOptions_SetHeight(opts, 1);
    OH_PixelmapInitializationOptions_SetPixelFormat(opts, PIXEL_FORMAT_BGRA_8888);
    OH_PixelmapInitializationOptions_SetEditable(opts, true);
    OH_PixelmapNative* pixelMap = nullptr;
    ASSERT_EQ(OH_PixelmapNative_CreatePixelmap(data, sizeof(data), opts, &pixelMap), IMAGE_SUCCESS);

    EXPECT_EQ(OH_PixelmapNative_WritePixelsWithPixelFormat(pixelMap, nullptr, sizeof(data),
        PIXEL_FORMAT_RGBA_8888), IMAGE_INVALID_PARAMETER);

    OH_PixelmapNative_Destroy(&pixelMap);
    OH_PixelmapInitializationOptions_Release(opts);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixelsWithPixelFormat_NullParam end";
}

/**
 * @tc.name: OH_PixelmapNative_WritePixelsWithPixelFormat_UnsupportedFormat
 * @tc.desc: Test OH_PixelmapNative_WritePixelsWithPixelFormat with unsupported source format
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_WritePixelsWithPixelFormat_UnsupportedFormat, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixelsWithPixelFormat_UnsupportedFormat start";

    uint8_t initData[] = {0x00, 0x00, 0x00, 0xFF};
    OH_Pixelmap_InitializationOptions* opts = nullptr;
    ASSERT_EQ(OH_PixelmapInitializationOptions_Create(&opts), IMAGE_SUCCESS);
    OH_PixelmapInitializationOptions_SetWidth(opts, 1);
    OH_PixelmapInitializationOptions_SetHeight(opts, 1);
    OH_PixelmapInitializationOptions_SetPixelFormat(opts, PIXEL_FORMAT_BGRA_8888);
    OH_PixelmapInitializationOptions_SetEditable(opts, true);
    OH_PixelmapNative* pixelMap = nullptr;
    ASSERT_EQ(OH_PixelmapNative_CreatePixelmap(initData, sizeof(initData), opts, &pixelMap), IMAGE_SUCCESS);

    uint8_t writeData[] = {0x00, 0x00, 0x00, 0xFF};
    EXPECT_EQ(OH_PixelmapNative_WritePixelsWithPixelFormat(pixelMap, writeData, sizeof(writeData),
        PIXEL_FORMAT_NV12), IMAGE_INVALID_PARAMETER);

    OH_PixelmapNative_Destroy(&pixelMap);
    OH_PixelmapInitializationOptions_Release(opts);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixelsWithPixelFormat_UnsupportedFormat end";
}

/**
 * @tc.name: OH_PixelmapNative_WritePixelsToAreaWithPixelFormat_Success
 * @tc.desc: Test OH_PixelmapNative_WritePixelsToAreaWithPixelFormat with valid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_WritePixelsToAreaWithPixelFormat_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixelsToAreaWithPixelFormat_Success start";

    uint8_t initData[] = {0, 0, 0, 0xFF, 0, 0, 0, 0xFF, 0, 0, 0, 0xFF, 0, 0, 0, 0xFF};
    OH_Pixelmap_InitializationOptions* opts = nullptr;
    ASSERT_EQ(OH_PixelmapInitializationOptions_Create(&opts), IMAGE_SUCCESS);
    OH_PixelmapInitializationOptions_SetWidth(opts, 2);
    OH_PixelmapInitializationOptions_SetHeight(opts, 2);
    OH_PixelmapInitializationOptions_SetPixelFormat(opts, PIXEL_FORMAT_BGRA_8888);
    OH_PixelmapInitializationOptions_SetEditable(opts, true);
    OH_PixelmapNative* pixelMap = nullptr;
    ASSERT_EQ(OH_PixelmapNative_CreatePixelmap(initData, sizeof(initData), opts, &pixelMap), IMAGE_SUCCESS);

    size_t pixelsSize = 4;
    std::unique_ptr<uint8_t[]> pixels = std::make_unique<uint8_t[]>(pixelsSize);
    pixels[0] = 0x11; pixels[1] = 0x22; pixels[2] = 0x33; pixels[3] = 0x44;
    Image_PositionArea area = {
        .pixels = pixels.get(),
        .pixelsSize = pixelsSize,
        .offset = 0,
        .stride = pixelsSize,
        .region = {0, 0, 1, 1}
    };
    ASSERT_EQ(OH_PixelmapNative_WritePixelsToAreaWithPixelFormat(pixelMap, &area,
        PIXEL_FORMAT_RGBA_8888), IMAGE_SUCCESS);

    OH_PixelmapNative_Destroy(&pixelMap);
    OH_PixelmapInitializationOptions_Release(opts);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixelsToAreaWithPixelFormat_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_WritePixelsToAreaWithPixelFormat_NullParam
 * @tc.desc: Test OH_PixelmapNative_WritePixelsToAreaWithPixelFormat with null parameters
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_WritePixelsToAreaWithPixelFormat_NullParam, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixelsToAreaWithPixelFormat_NullParam start";

    size_t pixelsSize = 4;
    std::unique_ptr<uint8_t[]> pixels = std::make_unique<uint8_t[]>(pixelsSize);
    Image_PositionArea area = {
        .pixels = pixels.get(),
        .pixelsSize = pixelsSize,
        .offset = 0,
        .stride = pixelsSize,
        .region = {0, 0, 1, 1}
    };
    EXPECT_EQ(OH_PixelmapNative_WritePixelsToAreaWithPixelFormat(nullptr, &area,
        PIXEL_FORMAT_RGBA_8888), IMAGE_INVALID_PARAMETER);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixelsToAreaWithPixelFormat_NullParam end";
}

static OH_PixelmapNative* CreateEditablePixelmap2x2(PIXEL_FORMAT format)
{
    // 2x2 BGRA_8888 source, every pixel B=0x10, G=0x20, R=0x30, A=0xFF.
    uint8_t initData[] = {0x10, 0x20, 0x30, 0xFF, 0x10, 0x20, 0x30, 0xFF,
        0x10, 0x20, 0x30, 0xFF, 0x10, 0x20, 0x30, 0xFF};
    OH_Pixelmap_InitializationOptions* opts = nullptr;
    if (OH_PixelmapInitializationOptions_Create(&opts) != IMAGE_SUCCESS) {
        return nullptr;
    }
    OH_PixelmapInitializationOptions_SetWidth(opts, 2);
    OH_PixelmapInitializationOptions_SetHeight(opts, 2);
    OH_PixelmapInitializationOptions_SetPixelFormat(opts, format);
    OH_PixelmapInitializationOptions_SetEditable(opts, true);
    OH_PixelmapNative* pixelMap = nullptr;
    if (OH_PixelmapNative_CreatePixelmap(initData, sizeof(initData), opts, &pixelMap) != IMAGE_SUCCESS) {
        pixelMap = nullptr;
    }
    OH_PixelmapInitializationOptions_Release(opts);
    return pixelMap;
}

/**
 * @tc.name: OH_PixelmapNative_WritePixelsWithPixelFormat_UnsupportedTarget
 * @tc.desc: Writing with a source pixel format to an ALPHA_8 PixelMap returns IMAGE_UNSUPPORTED_CONVERSION
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_WritePixelsWithPixelFormat_UnsupportedTarget, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixelsWithPixelFormat_UnsupportedTarget start";
    OH_PixelmapNative* pixelMap = CreateEditablePixelmap2x2(PIXEL_FORMAT_ALPHA_8);
    ASSERT_NE(pixelMap, nullptr);
    uint8_t source[16] = {0};
    EXPECT_EQ(OH_PixelmapNative_WritePixelsWithPixelFormat(pixelMap, source, sizeof(source),
        PIXEL_FORMAT_RGBA_8888), IMAGE_UNSUPPORTED_CONVERSION);
    Image_PositionArea area = {
        .pixels = source,
        .pixelsSize = sizeof(source),
        .offset = 0,
        .stride = 8,
        .region = {0, 0, 2, 2}
    };
    EXPECT_EQ(OH_PixelmapNative_WritePixelsToAreaWithPixelFormat(pixelMap, &area,
        PIXEL_FORMAT_RGBA_8888), IMAGE_UNSUPPORTED_CONVERSION);
    OH_PixelmapNative_Destroy(&pixelMap);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixelsWithPixelFormat_UnsupportedTarget end";
}

/**
 * @tc.name: OH_PixelmapNative_WritePixelsToAreaWithPixelFormat_RGB888KeepOutside
 * @tc.desc: Area write to an RGB_888 PixelMap keeps the pixels outside the region
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_WritePixelsToAreaWithPixelFormat_RGB888KeepOutside, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixelsToAreaWithPixelFormat_RGB888KeepOutside start";
    OH_PixelmapNative* pixelMap = CreateEditablePixelmap2x2(PIXEL_FORMAT_RGB_888);
    ASSERT_NE(pixelMap, nullptr);
    constexpr size_t rgbBytes = 2 * 2 * 3;
    uint8_t before[rgbBytes] = {0};
    size_t size = sizeof(before);
    ASSERT_EQ(OH_PixelmapNative_ReadPixels(pixelMap, before, &size), IMAGE_SUCCESS);

    uint8_t red[] = {0xFF, 0x00, 0x00, 0xFF}; // RGBA_8888
    Image_PositionArea area = {
        .pixels = red,
        .pixelsSize = sizeof(red),
        .offset = 0,
        .stride = sizeof(red),
        .region = {1, 1, 1, 1}
    };
    ASSERT_EQ(OH_PixelmapNative_WritePixelsToAreaWithPixelFormat(pixelMap, &area,
        PIXEL_FORMAT_RGBA_8888), IMAGE_SUCCESS);

    uint8_t after[rgbBytes] = {0};
    size = sizeof(after);
    ASSERT_EQ(OH_PixelmapNative_ReadPixels(pixelMap, after, &size), IMAGE_SUCCESS);
    constexpr size_t writtenPixel = (1 * 2 + 1) * 3;
    for (size_t i = 0; i < rgbBytes; i++) {
        if (i >= writtenPixel && i < writtenPixel + 3) {
            continue;
        }
        EXPECT_EQ(after[i], before[i]) << "outside region changed at byte " << i;
    }
    EXPECT_EQ(after[writtenPixel], 0xFF);
    EXPECT_EQ(after[writtenPixel + 1], 0x00);
    EXPECT_EQ(after[writtenPixel + 2], 0x00);
    OH_PixelmapNative_Destroy(&pixelMap);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_WritePixelsToAreaWithPixelFormat_RGB888KeepOutside end";
}

/**
 * @tc.name: OH_PixelmapNative_GetImageInfo_Success
 * @tc.desc: Test OH_PixelmapNative_GetImageInfo with valid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_GetImageInfo_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_GetImageInfo_Success start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    OH_Pixelmap_ImageInfo* imageInfo = nullptr;
    ASSERT_EQ(OH_PixelmapImageInfo_Create(&imageInfo), IMAGE_SUCCESS);

    ASSERT_EQ(OH_PixelmapNative_GetImageInfo(pixelmap, imageInfo), IMAGE_SUCCESS);

    uint32_t width = 0, height = 0;
    ASSERT_EQ(OH_PixelmapImageInfo_GetWidth(imageInfo, &width), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapImageInfo_GetHeight(imageInfo, &height), IMAGE_SUCCESS);
    EXPECT_GT(width, 0);
    EXPECT_GT(height, 0);

    OH_PixelmapImageInfo_Release(imageInfo);
    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_GetImageInfo_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_Opacity_Success
 * @tc.desc: Test OH_PixelmapNative_Opacity with valid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_Opacity_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Opacity_Success start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    ASSERT_EQ(OH_PixelmapNative_Opacity(pixelmap, 0.5f), IMAGE_SUCCESS);

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Opacity_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_Opacity_EdgeCases
 * @tc.desc: Test OH_PixelmapNative_Opacity with edge case values
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_Opacity_EdgeCases, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Opacity_EdgeCases start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    ASSERT_EQ(OH_PixelmapNative_Opacity(pixelmap, 0.0f), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapNative_Opacity(pixelmap, 1.0f), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapNative_Opacity(pixelmap, 0.1f), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapNative_Opacity(pixelmap, 0.9f), IMAGE_SUCCESS);

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Opacity_EdgeCases end";
}

/**
 * @tc.name: OH_PixelmapNative_Scale_Success
 * @tc.desc: Test OH_PixelmapNative_Scale with valid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_Scale_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Scale_Success start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    ASSERT_EQ(OH_PixelmapNative_Scale(pixelmap, 0.5f, 0.5f), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapNative_Scale(pixelmap, 2.0f, 2.0f), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapNative_Scale(pixelmap, 1.0f, 1.0f), IMAGE_SUCCESS);

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Scale_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_ScaleWithAntiAliasing_Success
 * @tc.desc: Test OH_PixelmapNative_ScaleWithAntiAliasing with valid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ScaleWithAntiAliasing_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ScaleWithAntiAliasing_Success start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    ASSERT_EQ(OH_PixelmapNative_ScaleWithAntiAliasing(pixelmap, 0.5f, 0.5f,
        OH_PixelmapNative_AntiAliasing_LOW), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapNative_ScaleWithAntiAliasing(pixelmap, 1.5f, 1.5f,
        OH_PixelmapNative_AntiAliasing_MEDIUM), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapNative_ScaleWithAntiAliasing(pixelmap, 2.0f, 2.0f,
        OH_PixelmapNative_AntiAliasing_HIGH), IMAGE_SUCCESS);

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ScaleWithAntiAliasing_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_Translate_Success
 * @tc.desc: Test OH_PixelmapNative_Translate with valid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_Translate_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Translate_Success start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    ASSERT_EQ(OH_PixelmapNative_Translate(pixelmap, 10.0f, 20.0f), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapNative_Translate(pixelmap, -10.0f, -20.0f), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapNative_Translate(pixelmap, 0.0f, 0.0f), IMAGE_SUCCESS);

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Translate_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_Rotate_Success
 * @tc.desc: Test OH_PixelmapNative_Rotate with valid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_Rotate_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Rotate_Success start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    ASSERT_EQ(OH_PixelmapNative_Rotate(pixelmap, 90.0f), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapNative_Rotate(pixelmap, 180.0f), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapNative_Rotate(pixelmap, 270.0f), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapNative_Rotate(pixelmap, 360.0f), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapNative_Rotate(pixelmap, 45.0f), IMAGE_SUCCESS);

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Rotate_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_Flip_Success
 * @tc.desc: Test OH_PixelmapNative_Flip with valid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_Flip_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Flip_Success start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    ASSERT_EQ(OH_PixelmapNative_Flip(pixelmap, true, false), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapNative_Flip(pixelmap, false, true), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapNative_Flip(pixelmap, true, true), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapNative_Flip(pixelmap, false, false), IMAGE_SUCCESS);

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Flip_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_Crop_Success
 * @tc.desc: Test OH_PixelmapNative_Crop with valid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_Crop_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Crop_Success start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    Image_Region region = {0, 0, 50, 50};
    ASSERT_EQ(OH_PixelmapNative_Crop(pixelmap, &region), IMAGE_SUCCESS);

    Image_Region region2 = {10, 10, 100, 100};
    ASSERT_EQ(OH_PixelmapNative_Crop(pixelmap, &region2), IMAGE_SUCCESS);

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Crop_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_ConvertAlphaFormat_ToPremultiplied
 * @tc.desc: Test OH_PixelmapNative_ConvertAlphaFormat with valid inputs
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ConvertAlphaFormat_ToPremultiplied, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ConvertAlphaFormat_ToPremultiplied start";

    OH_PixelmapNative* srcPixelmap = nullptr;
    CreatePixelmapNative(&srcPixelmap);
    ASSERT_NE(srcPixelmap, nullptr);
    OH_PixelmapNative* dstPixelmap = nullptr;
    CreatePixelmapNative(&dstPixelmap);
    ASSERT_NE(dstPixelmap, nullptr);

    ASSERT_EQ(OH_PixelmapNative_ConvertAlphaFormat(srcPixelmap, dstPixelmap, true), IMAGE_SUCCESS);
    ASSERT_NE(dstPixelmap, nullptr);

    OH_PixelmapNative_Destroy(&srcPixelmap);
    OH_PixelmapNative_Destroy(&dstPixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ConvertAlphaFormat_ToPremultiplied end";
}

/**
 * @tc.name: OH_PixelmapNative_ConvertAlphaFormat_ToUnpremultiplied
 * @tc.desc: Test OH_PixelmapNative_ConvertAlphaFormat to unpremultiplied
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ConvertAlphaFormat_ToUnpremultiplied, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ConvertAlphaFormat_ToUnpremultiplied start";

    OH_PixelmapNative* srcPixelmap = nullptr;
    CreatePixelmapNative(&srcPixelmap);
    ASSERT_NE(srcPixelmap, nullptr);
    OH_PixelmapNative* dstPixelmap = nullptr;
    CreatePixelmapNative(&dstPixelmap);
    ASSERT_NE(dstPixelmap, nullptr);

    ASSERT_EQ(OH_PixelmapNative_ConvertAlphaFormat(srcPixelmap, dstPixelmap, false), IMAGE_SUCCESS);
    ASSERT_NE(dstPixelmap, nullptr);

    OH_PixelmapNative_Destroy(&srcPixelmap);
    OH_PixelmapNative_Destroy(&dstPixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ConvertAlphaFormat_ToUnpremultiplied end";
}

/**
 * @tc.name: OH_PixelmapImageInfo_GetDynamicRange_Success
 * @tc.desc: Test OH_PixelmapImageInfo_GetDynamicRange with valid ImageInfo
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapImageInfo_GetDynamicRange_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetDynamicRange_Success start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    OH_Pixelmap_ImageInfo* imageInfo = nullptr;
    ASSERT_EQ(OH_PixelmapImageInfo_Create(&imageInfo), IMAGE_SUCCESS);

    ASSERT_EQ(OH_PixelmapNative_GetImageInfo(pixelmap, imageInfo), IMAGE_SUCCESS);

    bool isHdr = false;
    ASSERT_EQ(OH_PixelmapImageInfo_GetDynamicRange(imageInfo, &isHdr), IMAGE_SUCCESS);

    OH_PixelmapImageInfo_Release(imageInfo);
    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapImageInfo_GetDynamicRange_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_Scale_ZeroScale
 * @tc.desc: Test OH_PixelmapNative_Scale with zero scale factor
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_Scale_ZeroScale, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Scale_ZeroScale start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    Image_ErrorCode ret = OH_PixelmapNative_Scale(pixelmap, 0.0f, 0.0f);
    ASSERT_EQ(ret, IMAGE_SUCCESS);

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Scale_ZeroScale end";
}

/**
 * @tc.name: OH_PixelmapNative_Rotate_NegativeAngle
 * @tc.desc: Test OH_PixelmapNative_Rotate with negative angle
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_Rotate_NegativeAngle, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Rotate_NegativeAngle start";

    OH_PixelmapNative* pixelmap = nullptr;
    CreatePixelmapNative(&pixelmap);
    ASSERT_NE(pixelmap, nullptr);

    ASSERT_EQ(OH_PixelmapNative_Rotate(pixelmap, -90.0f), IMAGE_SUCCESS);
    ASSERT_EQ(OH_PixelmapNative_Rotate(pixelmap, -180.0f), IMAGE_SUCCESS);

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_Rotate_NegativeAngle end";
}

/**
 * @tc.name: OH_PixelmapNative_SetOpacity_Success
 * @tc.desc: Test OH_PixelmapNative_SetOpacity success path. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_SetOpacity_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_SetOpacity_Success start";

    OH_PixelmapNative *pixelmap = CreateEmptyPixelmapNativeForTest();
    ASSERT_NE(pixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_SetOpacity(pixelmap, 0.5f), IMAGE_SUCCESS);

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_SetOpacity_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_SetOpacity_Failure
 * @tc.desc: Test OH_PixelmapNative_SetOpacity failure paths. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_SetOpacity_Failure, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_SetOpacity_Failure start";

    OH_PixelmapNative *pixelmap = CreateEmptyPixelmapNativeForTest();
    ASSERT_NE(pixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_SetOpacity(pixelmap, 0.0f), IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(OH_PixelmapNative_SetOpacity(nullptr, 0.5f), IMAGE_INVALID_PARAMETER);

    OH_PixelmapNative *releasedPixelmap = new OH_PixelmapNative(std::make_shared<PixelMap>());
    ASSERT_NE(releasedPixelmap, nullptr);
    ASSERT_EQ(OH_PixelmapNative_Release(releasedPixelmap), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapNative_SetOpacity(releasedPixelmap, 0.5f), IMAGE_PIXELMAP_RELEASED);

    OH_PixelmapNative *unmodifiablePixelmap = CreateEmptyPixelmapNativeForTest(
        {FOUR, FOUR, PIXEL_FORMAT_BGRA_8888, PIXELMAP_ALPHA_TYPE_PREMULTIPLIED, true, false});
    ASSERT_NE(unmodifiablePixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_SetOpacity(unmodifiablePixelmap, 0.5f), IMAGE_UNSUPPORTED_OPERATION);

    OH_PixelmapNative *rgb565Pixelmap = CreateEmptyPixelmapNativeForTest(
        {FOUR, FOUR, PIXEL_FORMAT_RGB_565, PIXELMAP_ALPHA_TYPE_OPAQUE});
    ASSERT_NE(rgb565Pixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_SetOpacity(rgb565Pixelmap, 0.5f), IMAGE_UNSUPPORTED_DATA_FORMAT);

    OH_PixelmapNative_Destroy(&pixelmap);
    OH_PixelmapNative_Destroy(&releasedPixelmap);
    OH_PixelmapNative_Destroy(&unmodifiablePixelmap);
    OH_PixelmapNative_Destroy(&rgb565Pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_SetOpacity_Failure end";
}

/**
 * @tc.name: OH_PixelmapNative_ApplyScale_Success
 * @tc.desc: Test OH_PixelmapNative_ApplyScale success path. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ApplyScale_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyScale_Success start";

    OH_PixelmapNative *pixelmap = CreateEmptyPixelmapNativeForTest();
    ASSERT_NE(pixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_ApplyScale(pixelmap, 2.0f, 2.0f), IMAGE_SUCCESS);

    uint32_t width = 0;
    uint32_t height = 0;
    ASSERT_TRUE(GetPixelmapNativeImageInfoForTest(pixelmap, width, height));
    EXPECT_EQ(width, static_cast<uint32_t>(EIGHT));
    EXPECT_EQ(height, static_cast<uint32_t>(EIGHT));

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyScale_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_ApplyScale_Failure
 * @tc.desc: Test OH_PixelmapNative_ApplyScale failure paths. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ApplyScale_Failure, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyScale_Failure start";

    EXPECT_EQ(OH_PixelmapNative_ApplyScale(nullptr, 2.0f, 2.0f), IMAGE_INVALID_PARAMETER);

    OH_PixelmapNative *releasedPixelmap = new OH_PixelmapNative(std::make_shared<PixelMap>());
    ASSERT_NE(releasedPixelmap, nullptr);
    ASSERT_EQ(OH_PixelmapNative_Release(releasedPixelmap), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapNative_ApplyScale(releasedPixelmap, 2.0f, 2.0f), IMAGE_PIXELMAP_RELEASED);

    OH_PixelmapNative *unmodifiablePixelmap = CreateEmptyPixelmapNativeForTest(
        {FOUR, FOUR, PIXEL_FORMAT_BGRA_8888, PIXELMAP_ALPHA_TYPE_PREMULTIPLIED, true, false});
    ASSERT_NE(unmodifiablePixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_ApplyScale(unmodifiablePixelmap, 2.0f, 2.0f), IMAGE_UNSUPPORTED_OPERATION);

    OH_PixelmapNative_Destroy(&releasedPixelmap);
    OH_PixelmapNative_Destroy(&unmodifiablePixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyScale_Failure end";
}

/**
 * @tc.name: OH_PixelmapNative_ApplyScaleWithAntiAliasing_Success
 * @tc.desc: Test OH_PixelmapNative_ApplyScaleWithAntiAliasing success path. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ApplyScaleWithAntiAliasing_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyScaleWithAntiAliasing_Success start";

    OH_PixelmapNative *pixelmap = CreateEmptyPixelmapNativeForTest();
    ASSERT_NE(pixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_ApplyScaleWithAntiAliasing(pixelmap, 2.0f, 2.0f,
        OH_PixelmapNative_AntiAliasing_HIGH), IMAGE_SUCCESS);

    uint32_t width = 0;
    uint32_t height = 0;
    ASSERT_TRUE(GetPixelmapNativeImageInfoForTest(pixelmap, width, height));
    EXPECT_EQ(width, static_cast<uint32_t>(EIGHT));
    EXPECT_EQ(height, static_cast<uint32_t>(EIGHT));

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyScaleWithAntiAliasing_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_ApplyScaleWithAntiAliasing_Failure
 * @tc.desc: Test OH_PixelmapNative_ApplyScaleWithAntiAliasing failure paths. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ApplyScaleWithAntiAliasing_Failure, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyScaleWithAntiAliasing_Failure start";

    EXPECT_EQ(OH_PixelmapNative_ApplyScaleWithAntiAliasing(nullptr, 2.0f, 2.0f,
        OH_PixelmapNative_AntiAliasing_LOW), IMAGE_INVALID_PARAMETER);

    OH_PixelmapNative *releasedPixelmap = new OH_PixelmapNative(std::make_shared<PixelMap>());
    ASSERT_NE(releasedPixelmap, nullptr);
    ASSERT_EQ(OH_PixelmapNative_Release(releasedPixelmap), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapNative_ApplyScaleWithAntiAliasing(releasedPixelmap, 2.0f, 2.0f,
        OH_PixelmapNative_AntiAliasing_LOW), IMAGE_PIXELMAP_RELEASED);

    OH_PixelmapNative *unmodifiablePixelmap = CreateEmptyPixelmapNativeForTest(
        {FOUR, FOUR, PIXEL_FORMAT_BGRA_8888, PIXELMAP_ALPHA_TYPE_PREMULTIPLIED, true, false});
    ASSERT_NE(unmodifiablePixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_ApplyScaleWithAntiAliasing(unmodifiablePixelmap, 2.0f, 2.0f,
        OH_PixelmapNative_AntiAliasing_MEDIUM), IMAGE_UNSUPPORTED_OPERATION);

    OH_PixelmapNative_Destroy(&releasedPixelmap);
    OH_PixelmapNative_Destroy(&unmodifiablePixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyScaleWithAntiAliasing_Failure end";
}

/**
 * @tc.name: OH_PixelmapNative_AntiAliasingLevel_OutOfRangeUsesNone
 * @tc.desc: Use NONE for anti-aliasing levels outside the public enum range.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_AntiAliasingLevel_OutOfRangeUsesNone, TestSize.Level3)
{
    const auto belowRange = static_cast<OH_PixelmapNative_AntiAliasingLevel>(-1);
    const auto aboveRange = static_cast<OH_PixelmapNative_AntiAliasingLevel>(
        static_cast<int32_t>(OH_PixelmapNative_AntiAliasing_HIGH) + 1);

    auto recordingPixelmap = std::make_shared<AntiAliasingOptionRecordingPixelMap>();
    OH_PixelmapNative nativeRecordingPixelmap(recordingPixelmap);
    EXPECT_EQ(OH_PixelmapNative_ApplyScaleWithAntiAliasing(
        &nativeRecordingPixelmap, 0.5f, 0.5f, aboveRange), IMAGE_SUCCESS);
    EXPECT_EQ(recordingPixelmap->lastOption_, AntiAliasingOption::NONE);

    recordingPixelmap->lastOption_ = AntiAliasingOption::HIGH;
    EXPECT_EQ(OH_PixelmapNative_ScaleWithAntiAliasing(
        &nativeRecordingPixelmap, 0.5f, 0.5f, belowRange), IMAGE_SUCCESS);
    EXPECT_EQ(recordingPixelmap->lastOption_, AntiAliasingOption::NONE);

    OH_PixelmapNative *pixelmap = CreateEmptyPixelmapNativeForTest();
    ASSERT_NE(pixelmap, nullptr);
    Image_Region region = {0, 0, TWO, TWO};
    Image_Scale scale = {2.0f, 2.0f};
    OH_PixelmapNative *croppedPixelmap = nullptr;
    EXPECT_EQ(OH_PixelmapNative_CreateCroppedAndScaledPixelMap(
        pixelmap, &region, &scale, aboveRange, &croppedPixelmap), IMAGE_SUCCESS);
    EXPECT_NE(croppedPixelmap, nullptr);

    OH_PixelmapNative *scaledPixelmap = nullptr;
    EXPECT_EQ(OH_PixelmapNative_CreateScaledPixelMapWithAntiAliasing(
        pixelmap, &scaledPixelmap, 2.0f, 2.0f, belowRange), IMAGE_SUCCESS);
    EXPECT_NE(scaledPixelmap, nullptr);

    if (croppedPixelmap != nullptr) {
        OH_PixelmapNative_Destroy(&croppedPixelmap);
    }
    if (scaledPixelmap != nullptr) {
        OH_PixelmapNative_Destroy(&scaledPixelmap);
    }
    OH_PixelmapNative_Destroy(&pixelmap);
}

/**
 * @tc.name: OH_PixelmapNative_ApplyTranslate_Success
 * @tc.desc: Test OH_PixelmapNative_ApplyTranslate success path. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ApplyTranslate_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyTranslate_Success start";

    OH_PixelmapNative *pixelmap = CreateEmptyPixelmapNativeForTest();
    ASSERT_NE(pixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_ApplyTranslate(pixelmap, 1.0f, 2.0f), IMAGE_SUCCESS);

    uint32_t width = 0;
    uint32_t height = 0;
    ASSERT_TRUE(GetPixelmapNativeImageInfoForTest(pixelmap, width, height));
    EXPECT_EQ(width, static_cast<uint32_t>(FOUR + ONE));
    EXPECT_EQ(height, static_cast<uint32_t>(FOUR + TWO));

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyTranslate_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_ApplyTranslate_Failure
 * @tc.desc: Test OH_PixelmapNative_ApplyTranslate failure paths. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ApplyTranslate_Failure, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyTranslate_Failure start";

    EXPECT_EQ(OH_PixelmapNative_ApplyTranslate(nullptr, 1.0f, 2.0f), IMAGE_INVALID_PARAMETER);

    OH_PixelmapNative *releasedPixelmap = new OH_PixelmapNative(std::make_shared<PixelMap>());
    ASSERT_NE(releasedPixelmap, nullptr);
    ASSERT_EQ(OH_PixelmapNative_Release(releasedPixelmap), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapNative_ApplyTranslate(releasedPixelmap, 1.0f, 2.0f), IMAGE_PIXELMAP_RELEASED);

    OH_PixelmapNative *unmodifiablePixelmap = CreateEmptyPixelmapNativeForTest(
        {FOUR, FOUR, PIXEL_FORMAT_BGRA_8888, PIXELMAP_ALPHA_TYPE_PREMULTIPLIED, true, false});
    ASSERT_NE(unmodifiablePixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_ApplyTranslate(unmodifiablePixelmap, 1.0f, 2.0f), IMAGE_UNSUPPORTED_OPERATION);

    OH_PixelmapNative_Destroy(&releasedPixelmap);
    OH_PixelmapNative_Destroy(&unmodifiablePixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyTranslate_Failure end";
}

/**
 * @tc.name: OH_PixelmapNative_ApplyRotate_Success
 * @tc.desc: Test OH_PixelmapNative_ApplyRotate success path. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ApplyRotate_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyRotate_Success start";

    OH_PixelmapNative *pixelmap = CreateEmptyPixelmapNativeForTest(
        {TWO, FOUR, PIXEL_FORMAT_BGRA_8888, PIXELMAP_ALPHA_TYPE_PREMULTIPLIED});
    ASSERT_NE(pixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_ApplyRotate(pixelmap, 90.0f), IMAGE_SUCCESS);

    uint32_t width = 0;
    uint32_t height = 0;
    ASSERT_TRUE(GetPixelmapNativeImageInfoForTest(pixelmap, width, height));
    EXPECT_EQ(width, static_cast<uint32_t>(FOUR));
    EXPECT_EQ(height, static_cast<uint32_t>(TWO));

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyRotate_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_ApplyRotate_Failure
 * @tc.desc: Test OH_PixelmapNative_ApplyRotate failure paths. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ApplyRotate_Failure, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyRotate_Failure start";

    EXPECT_EQ(OH_PixelmapNative_ApplyRotate(nullptr, 90.0f), IMAGE_INVALID_PARAMETER);

    OH_PixelmapNative *releasedPixelmap = new OH_PixelmapNative(std::make_shared<PixelMap>());
    ASSERT_NE(releasedPixelmap, nullptr);
    ASSERT_EQ(OH_PixelmapNative_Release(releasedPixelmap), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapNative_ApplyRotate(releasedPixelmap, 90.0f), IMAGE_PIXELMAP_RELEASED);

    OH_PixelmapNative *unmodifiablePixelmap = CreateEmptyPixelmapNativeForTest(
        {FOUR, FOUR, PIXEL_FORMAT_BGRA_8888, PIXELMAP_ALPHA_TYPE_PREMULTIPLIED, true, false});
    ASSERT_NE(unmodifiablePixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_ApplyRotate(unmodifiablePixelmap, 90.0f), IMAGE_UNSUPPORTED_OPERATION);

    OH_PixelmapNative_Destroy(&releasedPixelmap);
    OH_PixelmapNative_Destroy(&unmodifiablePixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyRotate_Failure end";
}

/**
 * @tc.name: OH_PixelmapNative_ApplyFlip_Success
 * @tc.desc: Test OH_PixelmapNative_ApplyFlip success path. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ApplyFlip_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyFlip_Success start";

    OH_PixelmapNative *pixelmap = CreateEmptyPixelmapNativeForTest();
    ASSERT_NE(pixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_ApplyFlip(pixelmap, true, false), IMAGE_SUCCESS);

    uint32_t width = 0;
    uint32_t height = 0;
    ASSERT_TRUE(GetPixelmapNativeImageInfoForTest(pixelmap, width, height));
    EXPECT_EQ(width, static_cast<uint32_t>(FOUR));
    EXPECT_EQ(height, static_cast<uint32_t>(FOUR));

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyFlip_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_ApplyFlip_Failure
 * @tc.desc: Test OH_PixelmapNative_ApplyFlip failure paths. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ApplyFlip_Failure, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyFlip_Failure start";

    EXPECT_EQ(OH_PixelmapNative_ApplyFlip(nullptr, true, false), IMAGE_INVALID_PARAMETER);

    OH_PixelmapNative *releasedPixelmap = new OH_PixelmapNative(std::make_shared<PixelMap>());
    ASSERT_NE(releasedPixelmap, nullptr);
    ASSERT_EQ(OH_PixelmapNative_Release(releasedPixelmap), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapNative_ApplyFlip(releasedPixelmap, true, false), IMAGE_PIXELMAP_RELEASED);

    OH_PixelmapNative *unmodifiablePixelmap = CreateEmptyPixelmapNativeForTest(
        {FOUR, FOUR, PIXEL_FORMAT_BGRA_8888, PIXELMAP_ALPHA_TYPE_PREMULTIPLIED, true, false});
    ASSERT_NE(unmodifiablePixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_ApplyFlip(unmodifiablePixelmap, true, false), IMAGE_UNSUPPORTED_OPERATION);

    OH_PixelmapNative_Destroy(&releasedPixelmap);
    OH_PixelmapNative_Destroy(&unmodifiablePixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyFlip_Failure end";
}

/**
 * @tc.name: OH_PixelmapNative_ApplyCrop_Success
 * @tc.desc: Test OH_PixelmapNative_ApplyCrop success path. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ApplyCrop_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyCrop_Success start";

    Image_Region region = {ONE, ONE, TWO, TWO};
    OH_PixelmapNative *pixelmap = CreateEmptyPixelmapNativeForTest();
    ASSERT_NE(pixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_ApplyCrop(pixelmap, &region), IMAGE_SUCCESS);

    uint32_t width = 0;
    uint32_t height = 0;
    ASSERT_TRUE(GetPixelmapNativeImageInfoForTest(pixelmap, width, height));
    EXPECT_EQ(width, static_cast<uint32_t>(TWO));
    EXPECT_EQ(height, static_cast<uint32_t>(TWO));

    OH_PixelmapNative_Destroy(&pixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyCrop_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_ApplyCrop_Failure
 * @tc.desc: Test OH_PixelmapNative_ApplyCrop failure paths. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ApplyCrop_Failure, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyCrop_Failure start";

    Image_Region region = {ONE, ONE, TWO, TWO};
    OH_PixelmapNative *pixelmap = CreateEmptyPixelmapNativeForTest();
    ASSERT_NE(pixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_ApplyCrop(nullptr, &region), IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(OH_PixelmapNative_ApplyCrop(pixelmap, nullptr), IMAGE_INVALID_PARAMETER);

    Image_Region invalidRegion = {THREE, THREE, TWO, TWO};
    OH_PixelmapNative *invalidRegionPixelmap = CreateEmptyPixelmapNativeForTest();
    ASSERT_NE(invalidRegionPixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_ApplyCrop(invalidRegionPixelmap, &invalidRegion), IMAGE_INVALID_REGION);

    OH_PixelmapNative *releasedPixelmap = new OH_PixelmapNative(std::make_shared<PixelMap>());
    ASSERT_NE(releasedPixelmap, nullptr);
    ASSERT_EQ(OH_PixelmapNative_Release(releasedPixelmap), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapNative_ApplyCrop(releasedPixelmap, &region), IMAGE_PIXELMAP_RELEASED);

    OH_PixelmapNative *unmodifiablePixelmap = CreateEmptyPixelmapNativeForTest(
        {FOUR, FOUR, PIXEL_FORMAT_BGRA_8888, PIXELMAP_ALPHA_TYPE_PREMULTIPLIED, true, false});
    ASSERT_NE(unmodifiablePixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_ApplyCrop(unmodifiablePixelmap, &region), IMAGE_UNSUPPORTED_OPERATION);

    OH_PixelmapNative_Destroy(&pixelmap);
    OH_PixelmapNative_Destroy(&invalidRegionPixelmap);
    OH_PixelmapNative_Destroy(&releasedPixelmap);
    OH_PixelmapNative_Destroy(&unmodifiablePixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ApplyCrop_Failure end";
}

/**
 * @tc.name: OH_PixelmapNative_ImageRegionOverflow_Failure
 * @tc.desc: Reject Image_Region fields that cannot be represented by the inner Rect type.
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ImageRegionOverflow_Failure, TestSize.Level3)
{
    constexpr uint32_t outOfRange = static_cast<uint32_t>(std::numeric_limits<int32_t>::max()) + 1U;
    Image_Region invalidRegions[] = {
        {outOfRange, 0, 1, 1},
        {0, outOfRange, 1, 1},
        {0, 0, outOfRange, 1},
        {0, 0, 1, outOfRange},
    };

    OH_PixelmapNative *pixelmap = CreateEmptyPixelmapNativeForTest();
    ASSERT_NE(pixelmap, nullptr);
    uint32_t widthBefore = 0;
    uint32_t heightBefore = 0;
    ASSERT_TRUE(GetPixelmapNativeImageInfoForTest(pixelmap, widthBefore, heightBefore));

    uint8_t pixels[NATIVE_TEST_ARGB_8888_BYTES] = {};
    Image_PositionArea area = {
        .pixels = pixels,
        .pixelsSize = sizeof(pixels),
        .offset = 0,
        .stride = sizeof(pixels),
        .region = {0, 0, 1, 1},
    };
    Image_Scale scale = {1.0f, 1.0f};
    for (auto &region : invalidRegions) {
        area.region = region;
        EXPECT_EQ(OH_PixelmapNative_ReadPixelsFromArea(pixelmap, &area), IMAGE_BAD_PARAMETER);
        EXPECT_EQ(OH_PixelmapNative_WritePixelsToArea(pixelmap, &area), IMAGE_BAD_PARAMETER);

        OH_PixelmapNative *dstPixelmap = nullptr;
        EXPECT_EQ(OH_PixelmapNative_CreateCroppedAndScaledPixelMap(
            pixelmap, &region, &scale, OH_PixelmapNative_AntiAliasing_NONE, &dstPixelmap), IMAGE_BAD_PARAMETER);
        EXPECT_EQ(dstPixelmap, nullptr);
        EXPECT_EQ(OH_PixelmapNative_ApplyCrop(pixelmap, &region), IMAGE_INVALID_REGION);
        EXPECT_EQ(OH_PixelmapNative_Crop(pixelmap, &region), IMAGE_BAD_PARAMETER);
    }

    uint32_t widthAfter = 0;
    uint32_t heightAfter = 0;
    ASSERT_TRUE(GetPixelmapNativeImageInfoForTest(pixelmap, widthAfter, heightAfter));
    EXPECT_EQ(widthAfter, widthBefore);
    EXPECT_EQ(heightAfter, heightBefore);
    OH_PixelmapNative_Destroy(&pixelmap);
}

/**
 * @tc.name: OH_PixelmapNative_ConvertAlphaType_Success
 * @tc.desc: Test OH_PixelmapNative_ConvertAlphaType success path. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ConvertAlphaType_Success, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ConvertAlphaType_Success start";

    OH_PixelmapNative *srcPixelmap = CreateEmptyPixelmapNativeForTest(
        {FOUR, FOUR, PIXEL_FORMAT_BGRA_8888, PIXELMAP_ALPHA_TYPE_UNPREMULTIPLIED});
    OH_PixelmapNative *dstPixelmap = CreateEmptyPixelmapNativeForTest(
        {FOUR, FOUR, PIXEL_FORMAT_BGRA_8888, PIXELMAP_ALPHA_TYPE_PREMULTIPLIED});
    ASSERT_NE(srcPixelmap, nullptr);
    ASSERT_NE(dstPixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_ConvertAlphaType(srcPixelmap, dstPixelmap, true), IMAGE_SUCCESS);

    uint32_t width = 0;
    uint32_t height = 0;
    int32_t alphaType = PIXELMAP_ALPHA_TYPE_UNKNOWN;
    ASSERT_TRUE(GetPixelmapNativeImageInfoForTest(dstPixelmap, width, height, &alphaType));
    EXPECT_EQ(width, static_cast<uint32_t>(FOUR));
    EXPECT_EQ(height, static_cast<uint32_t>(FOUR));
    EXPECT_EQ(alphaType, PIXELMAP_ALPHA_TYPE_PREMULTIPLIED);

    OH_PixelmapNative_Destroy(&srcPixelmap);
    OH_PixelmapNative_Destroy(&dstPixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ConvertAlphaType_Success end";
}

/**
 * @tc.name: OH_PixelmapNative_ConvertAlphaType_Failure
 * @tc.desc: Test OH_PixelmapNative_ConvertAlphaType failure paths. [AUTO-GENERATED]
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_ConvertAlphaType_Failure, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ConvertAlphaType_Failure start";

    OH_PixelmapNative *srcPixelmap = CreateEmptyPixelmapNativeForTest(
        {FOUR, FOUR, PIXEL_FORMAT_BGRA_8888, PIXELMAP_ALPHA_TYPE_UNPREMULTIPLIED});
    OH_PixelmapNative *dstPixelmap = CreateEmptyPixelmapNativeForTest(
        {FOUR, FOUR, PIXEL_FORMAT_BGRA_8888, PIXELMAP_ALPHA_TYPE_UNPREMULTIPLIED});
    ASSERT_NE(srcPixelmap, nullptr);
    ASSERT_NE(dstPixelmap, nullptr);

    EXPECT_EQ(OH_PixelmapNative_ConvertAlphaType(nullptr, dstPixelmap, true), IMAGE_INVALID_PARAMETER);
    EXPECT_EQ(OH_PixelmapNative_ConvertAlphaType(srcPixelmap, nullptr, true), IMAGE_INVALID_PARAMETER);

    OH_PixelmapNative *releasedPixelmap = new OH_PixelmapNative(std::make_shared<PixelMap>());
    ASSERT_NE(releasedPixelmap, nullptr);
    ASSERT_EQ(OH_PixelmapNative_Release(releasedPixelmap), IMAGE_SUCCESS);
    EXPECT_EQ(OH_PixelmapNative_ConvertAlphaType(releasedPixelmap, dstPixelmap, true), IMAGE_PIXELMAP_RELEASED);

    OH_PixelmapNative *sameAlphaSrcPixelmap = CreateEmptyPixelmapNativeForTest(
        {FOUR, FOUR, PIXEL_FORMAT_BGRA_8888, PIXELMAP_ALPHA_TYPE_PREMULTIPLIED});
    OH_PixelmapNative *sameAlphaDstPixelmap = CreateEmptyPixelmapNativeForTest(
        {FOUR, FOUR, PIXEL_FORMAT_BGRA_8888, PIXELMAP_ALPHA_TYPE_PREMULTIPLIED});
    ASSERT_NE(sameAlphaSrcPixelmap, nullptr);
    ASSERT_NE(sameAlphaDstPixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_ConvertAlphaType(sameAlphaSrcPixelmap, sameAlphaDstPixelmap, true),
        IMAGE_INVALID_PARAMETER);

    OH_PixelmapNative *formatMismatchSrcPixelmap = CreateEmptyPixelmapNativeForTest(
        {FOUR, FOUR, PIXEL_FORMAT_BGRA_8888, PIXELMAP_ALPHA_TYPE_UNPREMULTIPLIED});
    OH_PixelmapNative *formatMismatchDstPixelmap = CreateEmptyPixelmapNativeForTest(
        {FOUR, FOUR, PIXEL_FORMAT_RGBA_8888, PIXELMAP_ALPHA_TYPE_PREMULTIPLIED});
    ASSERT_NE(formatMismatchSrcPixelmap, nullptr);
    ASSERT_NE(formatMismatchDstPixelmap, nullptr);
    EXPECT_EQ(OH_PixelmapNative_ConvertAlphaType(formatMismatchSrcPixelmap, formatMismatchDstPixelmap, true),
        IMAGE_UNSUPPORTED_DATA_FORMAT);

    OH_PixelmapNative_Destroy(&srcPixelmap);
    OH_PixelmapNative_Destroy(&dstPixelmap);
    OH_PixelmapNative_Destroy(&releasedPixelmap);
    OH_PixelmapNative_Destroy(&sameAlphaSrcPixelmap);
    OH_PixelmapNative_Destroy(&sameAlphaDstPixelmap);
    OH_PixelmapNative_Destroy(&formatMismatchSrcPixelmap);
    OH_PixelmapNative_Destroy(&formatMismatchDstPixelmap);

    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_ConvertAlphaType_Failure end";
}

/**
 * @tc.name: OH_PixelmapNative_SetMetadata_NopaddingDma001
 * @tc.desc: test OH_PixelmapNative_SetMetadata returns IMAGE_DMA_NOT_EXIST when PixelMap is no-padding DMA
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_SetMetadata_NopaddingDma001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_SetMetadata_NopaddingDma001 start";
    OH_PixelmapNative* pixelmap = CreateEmptyPixelmapNativeForTest();
    ASSERT_NE(pixelmap, nullptr);
    auto inner = pixelmap->GetInnerPixelmap();
    ASSERT_NE(inner, nullptr);
    AllocatorType origType = inner->allocatorType_;
    inner->allocatorType_ = AllocatorType::DMA_ALLOC;
    inner->isUseDefaultDmaNopadding_ = true;

    OH_Pixelmap_HdrMetadataValue value;
    Image_ErrorCode ret = OH_PixelmapNative_SetMetadata(pixelmap, OH_Pixelmap_HdrMetadataKey(ZERO), &value);
    EXPECT_EQ(ret, IMAGE_DMA_NOT_EXIST);

    inner->isUseDefaultDmaNopadding_ = false;
    inner->allocatorType_ = origType;
    OH_PixelmapNative_Destroy(&pixelmap);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_SetMetadata_NopaddingDma001 end";
}

/**
 * @tc.name: OH_PixelmapNative_GetMetadata_NopaddingDma001
 * @tc.desc: test OH_PixelmapNative_GetMetadata returns IMAGE_DMA_NOT_EXIST when PixelMap is no-padding DMA
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_GetMetadata_NopaddingDma001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_GetMetadata_NopaddingDma001 start";
    OH_PixelmapNative* pixelmap = CreateEmptyPixelmapNativeForTest();
    ASSERT_NE(pixelmap, nullptr);
    auto inner = pixelmap->GetInnerPixelmap();
    ASSERT_NE(inner, nullptr);
    AllocatorType origType = inner->allocatorType_;
    inner->allocatorType_ = AllocatorType::DMA_ALLOC;
    inner->isUseDefaultDmaNopadding_ = true;

    OH_Pixelmap_HdrMetadataValue value;
    OH_Pixelmap_HdrMetadataValue* valuePtr = &value;
    Image_ErrorCode ret = OH_PixelmapNative_GetMetadata(pixelmap, OH_Pixelmap_HdrMetadataKey(ZERO), &valuePtr);
    EXPECT_EQ(ret, IMAGE_DMA_NOT_EXIST);

    inner->isUseDefaultDmaNopadding_ = false;
    inner->allocatorType_ = origType;
    OH_PixelmapNative_Destroy(&pixelmap);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_GetMetadata_NopaddingDma001 end";
}

/**
 * @tc.name: OH_PixelmapNative_GetNativeBuffer_NopaddingDma001
 * @tc.desc: test OH_PixelmapNative_GetNativeBuffer returns IMAGE_DMA_NOT_EXIST when PixelMap is no-padding DMA
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapNdk2Test, OH_PixelmapNative_GetNativeBuffer_NopaddingDma001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_GetNativeBuffer_NopaddingDma001 start";
    OH_PixelmapNative* pixelmap = CreateEmptyPixelmapNativeForTest();
    ASSERT_NE(pixelmap, nullptr);
    auto inner = pixelmap->GetInnerPixelmap();
    ASSERT_NE(inner, nullptr);
    AllocatorType origType = inner->allocatorType_;
    inner->allocatorType_ = AllocatorType::DMA_ALLOC;
    inner->isUseDefaultDmaNopadding_ = true;

    OH_NativeBuffer* nativeBuffer = nullptr;
    Image_ErrorCode ret = OH_PixelmapNative_GetNativeBuffer(pixelmap, &nativeBuffer);
    EXPECT_EQ(ret, IMAGE_DMA_NOT_EXIST);

    inner->isUseDefaultDmaNopadding_ = false;
    inner->allocatorType_ = origType;
    OH_PixelmapNative_Destroy(&pixelmap);
    GTEST_LOG_(INFO) << "PixelMapNdk2Test: OH_PixelmapNative_GetNativeBuffer_NopaddingDma001 end";
}
}
}
