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
#include <cmath>
#include <cstdio>
#include <cstdint>
#include <new>
#include "pixel_yuv.h"

#include "image_utils.h"
#include "image_trace.h"
#include "image_type_converter.h"
#include "memory_manager.h"
#include "hitrace_meter.h"
#include "media_errors.h"
#include "pubdef.h"
#include "pixel_yuv_utils.h"
#include "securec.h"
#include "vpe_utils.h"
#include "image_log.h"
#include "image_mdk_common.h"
#include "image_system_properties.h"
#include "pixel_map_purgeable_guard.h"
#ifdef IMAGE_PURGEABLE_PIXELMAP
#include "pixel_map_utils.h"
#endif
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
#include "surface_buffer.h"
#endif

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "PixelYuv"

namespace OHOS {
namespace Media {
using namespace std;

static const uint8_t NUM_2 = 2;
static const uint8_t NUM_3 = 3;
static const uint8_t NUM_4 = 4;
static const uint8_t RGBA_BIT_DEPTH = 4;
static const uint32_t TWO_SLICES = 2;
static const int32_t DEGREES90 = 90;
static const int32_t DEGREES180 = 180;
static const int32_t DEGREES270 = 270;
static const int32_t DEGREES360 = 360;
// YuvRotateConvert and PixelYuvUtils::YuvRotate take int32_t: converting a float at or above 2^31 is
// undefined, so such angles are folded by one period before the conversion instead of being rejected.
static const float DEGREES_INT32_LIMIT = 2147483648.0f;
constexpr uint8_t Y_SHIFT = 16;
constexpr uint8_t U_SHIFT = 8;
constexpr uint8_t V_SHIFT = 0;
constexpr int32_t MAX_DIMENSION = INT32_MAX >> NUM_2;

#if !defined(CROSS_PLATFORM) && !defined(_WIN32) && !defined(_APPLE) && \
    !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
const uint64_t PIXEL_YUV_FDSAN_TAG =
    fdsan_create_owner_tag(FDSAN_OWNER_TYPE_DEFAULT, LOG_TAG_DOMAIN_ID_IMAGE);

static void TagPixelYuvFd(int fd)
{
    if (fd >= 0) {
        fdsan_exchange_owner_tag(fd, 0, PIXEL_YUV_FDSAN_TAG);
    }
}
#else
static void TagPixelYuvFd(int fd)
{
    (void)fd;
}
#endif

struct TransInfos {
    SkMatrix matrix;
};

struct TransMemoryInfo {
    AllocatorType allocType;
    std::unique_ptr<AbsMemory> memory = nullptr;
};

static SkImageInfo ToSkImageInfo(ImageInfo &info, sk_sp<SkColorSpace> colorSpace)
{
    SkColorType colorType = ImageTypeConverter::ToSkColorType(info.pixelFormat);
    SkAlphaType alphaType = ImageTypeConverter::ToSkAlphaType(info.alphaType);
    IMAGE_LOGD("ToSkImageInfo w %{public}d, h %{public}d\n" \
        "ToSkImageInfo pf %{public}s, at %{public}s, skpf %{public}s, skat %{public}s",
        info.size.width, info.size.height,
        ImageTypeConverter::ToName(info.pixelFormat).c_str(),
        ImageTypeConverter::ToName(info.alphaType).c_str(),
        ImageTypeConverter::ToName(colorType).c_str(),
        ImageTypeConverter::ToName(alphaType).c_str());
    return SkImageInfo::Make(info.size.width, info.size.height, colorType, alphaType, colorSpace);
}

static sk_sp<SkColorSpace> ToSkColorSpace(PixelMap *pixelmap)
{
#ifdef IMAGE_COLORSPACE_FLAG
    if (pixelmap->InnerGetGrColorSpacePtr() == nullptr) {
        return nullptr;
    }
    return pixelmap->InnerGetGrColorSpacePtr()->ToSkColorSpace();
#else
    return nullptr;
#endif
}

static bool isSameColorSpace(const OHOS::ColorManager::ColorSpace &src,
    const OHOS::ColorManager::ColorSpace &dst)
{
    auto skSrc = src.ToSkColorSpace();
    auto skDst = dst.ToSkColorSpace();
    return SkColorSpace::Equals(skSrc.get(), skDst.get());
}

PixelYuv::~PixelYuv()
{
    FreePixelMap();
}

const uint8_t *PixelYuv::GetPixel8(int32_t x, int32_t y)
{
    IMAGE_LOGE("GetPixel8 is not support on PixelYuv");
    return nullptr;
}

const uint16_t *PixelYuv::GetPixel16(int32_t x, int32_t y)
{
    IMAGE_LOGE("GetPixel16 is not support on PixelYuv");
    return nullptr;
}

const uint32_t *PixelYuv::GetPixel32(int32_t x, int32_t y)
{
    IMAGE_LOGE("GetPixel32 is not support on PixelYuv");
    return nullptr;
}

bool PixelYuv::GetARGB32Color(int32_t x, int32_t y, uint32_t &color)
{
    IMAGE_LOGE("GetARGB32Color is not support on PixelYuv");
    return false;
}

uint8_t PixelYuv::GetARGB32ColorA(uint32_t color)
{
    IMAGE_LOGE("GetARGB32ColorA is not support on PixelYuv");
    return 0;
}

uint8_t PixelYuv::GetARGB32ColorR(uint32_t color)
{
    IMAGE_LOGE("GetARGB32ColorR is not support on PixelYuv");
    return 0;
}

uint8_t PixelYuv::GetARGB32ColorG(uint32_t color)
{
    IMAGE_LOGE("GetARGB32ColorG is not support on PixelYuv");
    return 0;
}

uint8_t PixelYuv::GetARGB32ColorB(uint32_t color)
{
    IMAGE_LOGE("GetARGB32ColorB is not support on PixelYuv");
    return 0;
}

uint32_t PixelYuv::SetAlpha(const float percent)
{
    IMAGE_LOGE("SetAlpha is not support on PixelYuv");
    return ERR_IMAGE_DATA_UNSUPPORT;
}

uint32_t PixelYuv::getPixelBytesNumber()
{
    IMAGE_LOGE("getPixelBytesNumber is not support on PixelYuv");
    return ERR_IMAGE_DATA_UNSUPPORT;
}

int32_t PixelYuv::GetByteCount()
{
    return PixelMap::GetByteCount();
}

static int32_t GetYSize(int32_t width, int32_t height)
{
    int64_t ySize = static_cast<int64_t>(width) * height;
    bool cond = width <= 0 || height <= 0 || ySize > INT32_MAX;
    CHECK_ERROR_RETURN_RET_LOG(cond, 0, "GetYSize overflow, width:%{public}d height:%{public}d", width, height);
    return width * height;
}

static int32_t GetUVHeight(int32_t height)
{
    return (height + 1) / NUM_2;
}

// Byte count of one tightly packed YUV420 region, aligned with av_image_get_buffer_size(..., 1):
// the chroma plane is rounded up to whole 2x2 samples, and P010 doubles every sample.
static uint64_t GetYuvRegionByteCount(int32_t width, int32_t height, bool isP010)
{
    if (width <= 0 || height <= 0) {
        return 0;
    }
    uint64_t ySize = static_cast<uint64_t>(width) * static_cast<uint64_t>(height);
    uint64_t uvSize = static_cast<uint64_t>((static_cast<int64_t>(width) + 1) / NUM_2) *
        static_cast<uint64_t>((static_cast<int64_t>(height) + 1) / NUM_2) * NUM_2;
    uint64_t regionSize = ySize + uvSize;
    return isP010 ? regionSize * NUM_2 : regionSize;
}

bool PixelYuv::YuvRotateConvert(Size &size, int32_t degrees, int32_t &dstWidth, int32_t &dstHeight,
    OpenSourceLibyuv::RotationMode &rotateNum)
{
    switch (degrees) {
        case DEGREES90:
            dstWidth = size.height;
            dstHeight = size.width;
            rotateNum = OpenSourceLibyuv::RotationMode::kRotate90;
            return true;
        case DEGREES180:
            rotateNum = OpenSourceLibyuv::RotationMode::kRotate180;
            return true;
        case DEGREES270:
            dstWidth = size.height;
            dstHeight = size.width;
            rotateNum = OpenSourceLibyuv::RotationMode::kRotate270;
            return true;
        default:
            return false;
    }
}

bool PixelYuv::YuvRotateConvert(Size &srcSize, int32_t degrees, Size &dstSize,
                                OpenSourceLibyuv::RotationMode &rotateNum, YUVDataInfo yuvDataInfo)
{
    switch (degrees) {
        case DEGREES90:
            dstSize.width = srcSize.height;
            dstSize.height = std::max(static_cast<uint32_t>(srcSize.width), yuvDataInfo.yStride);
            rotateNum = OpenSourceLibyuv::RotationMode::kRotate90;
            return true;
        case DEGREES180:
            rotateNum = OpenSourceLibyuv::RotationMode::kRotate180;
            return true;
        case DEGREES270:
            dstSize.width = srcSize.height;
            dstSize.height = std::max(static_cast<uint32_t>(srcSize.width), yuvDataInfo.yStride);
            rotateNum = OpenSourceLibyuv::RotationMode::kRotate270;
            return true;
        default:
            return false;
    }
}

std::unique_ptr<AbsMemory> PixelYuv::CreateMemory(PixelFormat pixelFormat, std::string memoryTag, int32_t dstWidth,
    int32_t dstHeight, YUVStrideInfo &dstStrides)
{
    if (dstWidth <= 0 || dstHeight <= 0) {
        IMAGE_LOGE("CreateMemory invalid param, width:%{public}d, height:%{public}d", dstWidth, dstHeight);
        return nullptr;
    }
    if (dstHeight != 0 && dstWidth > (INT32_MAX / dstHeight)) {
        IMAGE_LOGE("CreateMemory invalid size (byte count) overflow");
        return nullptr;
    }
    uint32_t pictureSize = GetImageSize(dstWidth, dstHeight, pixelFormat);
    bool invalidPictureSize = pictureSize == 0;
    CHECK_ERROR_RETURN_RET_LOG(invalidPictureSize, nullptr,
        "CreateMemory invalid picture size, width:%{public}d height:%{public}d", dstWidth, dstHeight);
    int32_t dst_yStride = dstWidth;
    int32_t dst_uvStride = (dstWidth + 1) / NUM_2 * NUM_2;
    int32_t dst_yOffset = 0;
    int32_t dst_uvOffset = dst_yStride * dstHeight;
    if (pixelFormat == PixelFormat::Y8) {
        // Y8 is single-plane: keep uvStride 0 consistent with ImageUtils::GetYUVStrideInfo Y8 branch.
        dst_uvStride = 0;
    }

    dstStrides = {dst_yStride, dst_uvStride, dst_yOffset, dst_uvOffset};
    MemoryData memoryData = {nullptr, pictureSize, memoryTag.c_str(), {dstWidth, dstHeight}, pixelFormat};
    memoryData.usage = GetNoPaddingUsage();
    auto m = MemoryManager::CreateMemory(allocatorType_, memoryData);
    if (m == nullptr) {
        IMAGE_LOGE("CreateMemory failed");
        return m;
    }
    IMAGE_LOGD("CreateMemory allocatorType: %{public}d", allocatorType_);
    #if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    if (allocatorType_ == AllocatorType::DMA_ALLOC) {
        if (m->extend.data == nullptr) {
            IMAGE_LOGE("CreateMemory get surfacebuffer failed");
            return m;
        }
        auto sb = reinterpret_cast<SurfaceBuffer*>(m->extend.data);
        ImageUtils::GetYUVStrideInfo(sb, dstStrides);
        sptr<SurfaceBuffer> sourceSurfaceBuffer(reinterpret_cast<SurfaceBuffer*>(GetFd()));
        sptr<SurfaceBuffer> dstSurfaceBuffer(reinterpret_cast<SurfaceBuffer*>(sb));
        VpeUtils::CopySurfaceBufferInfo(sourceSurfaceBuffer, dstSurfaceBuffer);
    }
    #endif
    return m;
}

void PixelYuv::rotate(float degrees)
{
    uint32_t errCode = Rotate(degrees);
    if (errCode != SUCCESS) {
        IMAGE_LOGE("PixelYuv::rotate failed, degrees: %{public}f, ret: %{public}u", degrees, errCode);
    }
}

uint32_t PixelYuv::Rotate(float degrees)
{
    if (degrees == 0) {
        return SUCCESS;
    }
    if (!std::isfinite(degrees)) {
        IMAGE_LOGE("Invalid rotate degrees: %{public}f", degrees);
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    if (!IsYuvFormat()) {
        return ERR_IMAGE_DATA_UNSUPPORT;
    }
    // Y8 is a single Y plane; the ffmpeg YUV420 path below assumes an NV12-style layout.
    // The safe single-plane rotate lives in PixelYuvExt (EXT_PIXEL builds). Reject here
    // instead of relying on ffmpeg failing on AV_PIX_FMT_NONE.
    if (imageInfo_.pixelFormat == PixelFormat::Y8) {
        return ERR_IMAGE_DATA_UNSUPPORT;
    }
    if (degrees < 0) {
        // Normalize with fmod instead of converting abs(degrees / 360) to int: the old conversion is undefined
        // for large negative values such as -1e20f.
        double reminder = std::fmod(static_cast<double>(-degrees), static_cast<double>(DEGREES360));
        degrees = (reminder == 0) ? 0.0f : static_cast<float>(DEGREES360 - reminder);
    } else if (degrees >= DEGREES_INT32_LIMIT) {
        // Positive angles below the limit keep their original truncated conversion result; only the
        // out-of-int32 range is folded by period to avoid the undefined float to int32 conversion.
        degrees = static_cast<float>(std::fmod(static_cast<double>(degrees), static_cast<double>(DEGREES360)));
    }
    OpenSourceLibyuv::RotationMode rotateNum = OpenSourceLibyuv::RotationMode::kRotate0;
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    YUVDataInfo yuvDataInfo;
    GetImageYUVInfo(yuvDataInfo);
    Size dstSize;
    dstSize.width = imageInfo_.size.width;
    dstSize.height = imageInfo_.size.height;
    if (!YuvRotateConvert(imageInfo_.size, degrees, dstSize, rotateNum, yuvDataInfo)) {
        IMAGE_LOGI("rotate degress is invalid, don't need rotate");
        return SUCCESS;
    }
    EnsurePixelMapWritableForPurgeable(this, __func__);
    YUVStrideInfo dstStrides;
    auto dstMemory = CreateMemory(imageInfo_.pixelFormat, "Rotate ImageData",
                                  dstSize.width, dstSize.height, dstStrides);
    if (dstMemory == nullptr) {
        IMAGE_LOGE("rotate CreateMemory failed");
        return ERR_IMAGE_MALLOC_ABNORMAL;
    }

    uint8_t *dst = reinterpret_cast<uint8_t *>(dstMemory->data.data);
    YuvImageInfo srcInfo = {PixelYuvUtils::ConvertFormat(imageInfo_.pixelFormat),
        imageInfo_.size.width, imageInfo_.size.height, imageInfo_.pixelFormat, yuvDataInfo};
    YuvImageInfo dstInfo;
    if (!PixelYuvUtils::YuvRotate(data_, srcInfo, dst, dstInfo, degrees)) {
        IMAGE_LOGE("rotate failed");
        dstMemory->Release();
        return ERR_IMAGE_TRANSFORM;
    }
    imageInfo_.size.width = dstInfo.width;
    imageInfo_.size.height = dstInfo.height;
    SetPixelsAddr(dstMemory->data.data, dstMemory->extend.data, dstMemory->data.size, dstMemory->GetType(), nullptr);
    SetImageInfo(imageInfo_, true);
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    ImageUtils::FlushSurfaceBuffer(this);
    return SUCCESS;
}

uint32_t PixelYuv::crop(const Rect &rect)
{
    uint32_t errCode = Crop(rect);
    if (errCode == ERR_IMAGE_MALLOC_ABNORMAL) {
        return ERR_IMAGE_CROP;
    }
    return errCode;
}

uint32_t PixelYuv::Crop(const Rect &rect)
{
    int32_t rectSize = GetYSize(rect.width, rect.height);
    int32_t pixelSize = GetYSize(imageInfo_.size.width, imageInfo_.size.height);
    if (rect.top < 0 || rect.left < 0 || rectSize > pixelSize || rect.width <= 1 || rect.height <= 1 ||
        !IsYuvFormat()) {
        IMAGE_LOGE("crop invalid param");
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    EnsurePixelMapWritableForPurgeable(this, __func__);
    YUVStrideInfo dstStrides;
    auto dstMemory = CreateMemory(imageInfo_.pixelFormat, "crop ImageData", rect.width, rect.height, dstStrides);
    if (dstMemory == nullptr) {
        IMAGE_LOGE("crop CreateMemory failed");
        return ERR_IMAGE_MALLOC_ABNORMAL;
    }
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    YUVDataInfo yuvDataInfo;
    GetImageYUVInfo(yuvDataInfo);
    YuvImageInfo srcInfo = {PixelYuvUtils::ConvertFormat(imageInfo_.pixelFormat),
        imageInfo_.size.width, imageInfo_.size.height, imageInfo_.pixelFormat, yuvDataInfo};
    if (!PixelYuvUtils::YuvCrop(data_, srcInfo, (uint8_t *)dstMemory->data.data, rect, dstStrides)) {
        dstMemory->Release();
        return ERR_IMAGE_CROP;
    }
    SetPixelsAddr(dstMemory->data.data, dstMemory->extend.data,
        GetImageSize(rect.width, rect.height, imageInfo_.pixelFormat), dstMemory->GetType(), nullptr);
    imageInfo_.size.height = rect.height;
    imageInfo_.size.width = rect.width;
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    SetImageInfo(imageInfo_, true);
    return SUCCESS;
}

void PixelYuv::scale(float xAxis, float yAxis)
{
    ImageTrace imageTrace("PixelMap scale");
    scale(xAxis, yAxis, AntiAliasingOption::NONE);
}

void PixelYuv::scale(int32_t dstW, int32_t dstH)
{
    ImageTrace imageTrace("PixelMap scale");
    scale(dstW, dstH, AntiAliasingOption::NONE);
}

bool PixelYuv::resize(int32_t dstW, int32_t dstH)
{
    ImageTrace imageTrace("PixelMap resize");
    uint32_t errCode = Scale(dstW, dstH, AntiAliasingOption::NONE);
    CHECK_ERROR_RETURN_RET_LOG(errCode != SUCCESS, false, "%{public}s scale failed ret:%{public}u", __func__, errCode);
    return true;
}

bool PixelYuv::resize(float xAxis, float yAxis)
{
    ImageTrace imageTrace("PixelMap resize");
    uint32_t errCode = Scale(xAxis, yAxis, AntiAliasingOption::NONE);
    CHECK_ERROR_RETURN_RET_LOG(errCode != SUCCESS, false, "%{public}s scale failed ret:%{public}u", __func__, errCode);
    return true;
}

bool PixelYuv::resizeForPicture(int32_t dstW, int32_t dstH)
{
    ImageTrace imageTrace("PixelMap resizeForPicture");
    int32_t rowSize = ImageUtils::GetRowDataSizeByPixelFormat(dstW, PixelFormat::NV21);
    if (dstH == 0) {
        return false;
    }
    bool cond = rowSize <= 0 || dstH <= 0 || rowSize > std::numeric_limits<int32_t>::max() / dstH;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s rowSize: %{public}d, height: %{public}d may overflowed",
        __func__, rowSize, dstH);
    uint32_t pictureSize = static_cast<uint32_t>(rowSize * dstH);
    CHECK_ERROR_RETURN_RET_LOG(SkImageInfo::ByteSizeOverflowed(pictureSize), false,
        "%{public}s too large byteCount: %{public}llu", __func__, static_cast<unsigned long long>(pictureSize));
    uint32_t errCode = Scale(dstW, dstH, AntiAliasingOption::NONE);
    CHECK_ERROR_RETURN_RET_LOG(errCode != SUCCESS, false, "%{public}s scale failed ret:%{public}u", __func__, errCode);
    return true;
}

void PixelYuv::scale(float xAxis, float yAxis, const AntiAliasingOption &option)
{
    uint32_t errCode = Scale(xAxis, yAxis, option);
    if (errCode != SUCCESS) {
        IMAGE_LOGE("PixelYuv::scale failed, xAxis: %{public}f, yAxis: %{public}f, ret: %{public}u",
            xAxis, yAxis, errCode);
    }
}

static void SetDstYuvDataInfo(Size size, YUVStrideInfo dstStrides, YUVDataInfo &dstYuvDataInfo)
{
    dstYuvDataInfo.imageSize = {size.width, size.height};
    dstYuvDataInfo.yWidth = static_cast<uint32_t>(size.width);
    dstYuvDataInfo.yHeight = static_cast<uint32_t>(size.height);
    dstYuvDataInfo.uvWidth = static_cast<uint32_t>((size.width + 1) / NUM_2);
    dstYuvDataInfo.uvHeight = static_cast<uint32_t>(GetUVHeight(size.height));
    dstYuvDataInfo.yStride = dstStrides.yStride;
    dstYuvDataInfo.uvStride = dstStrides.uvStride;
    dstYuvDataInfo.yOffset = dstStrides.yOffset;
    dstYuvDataInfo.uvOffset = dstStrides.uvOffset;
}

uint32_t PixelYuv::Scale(float xAxis, float yAxis, AntiAliasingOption option)
{
    if (!IsYuvFormat()) {
        return ERR_IMAGE_DATA_UNSUPPORT;
    }
    // Y8 is a single Y plane and has no safe scale implementation; aligned with PixelYuvExt.
    if (imageInfo_.pixelFormat == PixelFormat::Y8) {
        return ERR_IMAGE_DATA_UNSUPPORT;
    }
    if (xAxis == 0 || yAxis == 0) {
        IMAGE_LOGE("Invalid scale ratio: 0");
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    
    ImageTrace imageTrace("PixelMap scale");
    if (xAxis == 1 && yAxis == 1 && option == AntiAliasingOption::NONE) {
        return SUCCESS;
    }
    ImageInfo imageInfo;
    GetImageInfo(imageInfo);
    int32_t dstW = 0;
    int32_t dstH = 0;
    // xAxis/yAxis come from the application; validate the scaled size before narrowing it to int32_t.
    uint32_t sizeRet = PixelYuvUtils::CalcScaleSize(imageInfo, xAxis, yAxis, dstW, dstH);
    CHECK_ERROR_RETURN_RET_LOG(sizeRet != SUCCESS, sizeRet, "Invalid scale ratio");
    EnsurePixelMapWritableForPurgeable(this, __func__);
    YUVStrideInfo dstStrides;
    auto dstMemory = CreateMemory(imageInfo.pixelFormat, "scale ImageData", dstW, dstH, dstStrides);
    CHECK_ERROR_RETURN_RET_LOG(dstMemory == nullptr, ERR_IMAGE_MALLOC_ABNORMAL, "scale CreateMemory failed");
    uint8_t *yuvData = reinterpret_cast<uint8_t *>(dstMemory->data.data);
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    YUVDataInfo yuvDataInfo;
    GetImageYUVInfo(yuvDataInfo);
    YuvImageInfo srcInfo = {PixelYuvUtils::ConvertFormat(imageInfo.pixelFormat),
        imageInfo.size.width, imageInfo.size.height, imageInfo_.pixelFormat, yuvDataInfo};
    YUVDataInfo dstYuvDataInfo;
    SetDstYuvDataInfo({dstW, dstH}, dstStrides, dstYuvDataInfo);
    YuvImageInfo dstInfo = {PixelYuvUtils::ConvertFormat(imageInfo.pixelFormat),
        dstW, dstH, imageInfo_.pixelFormat, dstYuvDataInfo};
    if (PixelYuvUtils::YuvScale(data_, srcInfo, yuvData, dstInfo, PixelYuvUtils::YuvConvertOption(option)) != SUCCESS) {
        IMAGE_LOGE("ScaleYuv failed");
        dstMemory->Release();
        return ERR_IMAGE_TRANSFORM;
    }
    imageInfo.size.height = dstH;
    imageInfo.size.width = dstW;

    SetPixelsAddr(dstMemory->data.data, dstMemory->extend.data, dstMemory->data.size, dstMemory->GetType(), nullptr);
    SetImageInfo(imageInfo, true);
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    ImageUtils::FlushSurfaceBuffer(this);
    return SUCCESS;
}

void PixelYuv::scale(int32_t dstW, int32_t dstH, const AntiAliasingOption &option)
{
    uint32_t errCode = Scale(dstW, dstH, option);
    if (errCode != SUCCESS) {
        IMAGE_LOGE("PixelYuv::scale failed, dstW: %{public}d, dstH: %{public}d, ret: %{public}u", dstW, dstH, errCode);
    }
}

uint32_t PixelYuv::Scale(int32_t dstW, int32_t dstH, AntiAliasingOption option)
{
    if (!IsYuvFormat()) {
        return ERR_IMAGE_DATA_UNSUPPORT;
    }
    // Y8 is a single Y plane and has no safe scale implementation; aligned with PixelYuvExt.
    if (imageInfo_.pixelFormat == PixelFormat::Y8) {
        return ERR_IMAGE_DATA_UNSUPPORT;
    }
    ImageInfo imageInfo;
    GetImageInfo(imageInfo);
    ImageTrace imageTrace("PixelMap scale");
    if (imageInfo.size.width == dstW && imageInfo.size.height == dstH && option == AntiAliasingOption::NONE) {
        return SUCCESS;
    }
    EnsurePixelMapWritableForPurgeable(this, __func__);
    YUVStrideInfo dstStrides;
    auto dstMemory = CreateMemory(imageInfo.pixelFormat, "scale ImageData", dstW, dstH, dstStrides);
    CHECK_ERROR_RETURN_RET_LOG(dstMemory == nullptr, ERR_IMAGE_MALLOC_ABNORMAL, "scale CreateMemory failed");
    uint8_t *yuvData = reinterpret_cast<uint8_t *>(dstMemory->data.data);
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    YUVDataInfo yuvDataInfo;
    GetImageYUVInfo(yuvDataInfo);
    YuvImageInfo srcInfo = {PixelYuvUtils::ConvertFormat(imageInfo.pixelFormat),
        imageInfo.size.width, imageInfo.size.height, imageInfo_.pixelFormat, yuvDataInfo};
    YUVDataInfo dstYuvDataInfo;
    SetDstYuvDataInfo({dstW, dstH}, dstStrides, dstYuvDataInfo);
    YuvImageInfo dstInfo = {PixelYuvUtils::ConvertFormat(imageInfo.pixelFormat),
        dstW, dstH, imageInfo_.pixelFormat, dstYuvDataInfo};
    if (PixelYuvUtils::YuvScale(data_, srcInfo, yuvData, dstInfo, PixelYuvUtils::YuvConvertOption(option)) != SUCCESS) {
        IMAGE_LOGE("ScaleYuv failed");
        dstMemory->Release();
        return ERR_IMAGE_TRANSFORM;
    }
    imageInfo.size.height = dstH;
    imageInfo.size.width = dstW;
    SetPixelsAddr(dstMemory->data.data, dstMemory->extend.data, dstMemory->data.size, dstMemory->GetType(), nullptr);
    SetImageInfo(imageInfo, true);
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    ImageUtils::FlushSurfaceBuffer(this);
    return SUCCESS;
}

void PixelYuv::flip(bool xAxis, bool yAxis)
{
    uint32_t errCode = Flip(xAxis, yAxis);
    if (errCode != SUCCESS) {
        IMAGE_LOGE("PixelYuv::flip failed, xAxis: %{public}d, yAxis: %{public}d, ret: %{public}u",
            xAxis, yAxis, errCode);
    }
}

uint32_t PixelYuv::Flip(bool xAxis, bool yAxis)
{
    if (!IsYuvFormat()) {
        return ERR_IMAGE_DATA_UNSUPPORT;
    }
    // Y8 is a single Y plane and has no safe flip implementation; aligned with PixelYuvExt.
    if (imageInfo_.pixelFormat == PixelFormat::Y8) {
        return ERR_IMAGE_DATA_UNSUPPORT;
    }
    if (xAxis == false && yAxis == false) {
        return SUCCESS;
    }
    EnsurePixelMapWritableForPurgeable(this, __func__);
    int32_t srcW = imageInfo_.size.width;
    int32_t srcH = imageInfo_.size.height;
    PixelFormat format = imageInfo_.pixelFormat;
    const uint8_t *src = data_;
    YUVStrideInfo dstStrides;
    auto dstMemory = CreateMemory(imageInfo_.pixelFormat, "flip ImageData", srcW, srcH, dstStrides);
    if (dstMemory == nullptr) {
        IMAGE_LOGE("flip CreateMemory failed");
        return ERR_IMAGE_MALLOC_ABNORMAL;
    }
    uint8_t *dst = reinterpret_cast<uint8_t *>(dstMemory->data.data);
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    YUVDataInfo yuvDataInfo;
    GetImageYUVInfo(yuvDataInfo);
    YuvImageInfo srcInfo = {PixelYuvUtils::ConvertFormat(format), srcW, srcH, imageInfo_.pixelFormat, yuvDataInfo};
    YuvImageInfo dstInfo = {PixelYuvUtils::ConvertFormat(format), srcW, srcH, imageInfo_.pixelFormat, yuvDataInfo};
    if (xAxis && yAxis) {
        if (!PixelYuvUtils::YuvReversal(const_cast<uint8_t *>(src), srcInfo, dst, dstInfo)) {
            IMAGE_LOGE("flip yuv xAxis and yAxis failed");
            dstMemory->Release();
            return ERR_IMAGE_TRANSFORM;
        }
    } else {
        bool isXaxis = ((xAxis | yAxis) && xAxis) ? true : false;
        if (!PixelYuvUtils::YuvFlip(const_cast<uint8_t *>(src), srcInfo, dst, isXaxis)) {
            IMAGE_LOGE("flip yuv xAxis or yAxis failed");
            dstMemory->Release();
            return ERR_IMAGE_TRANSFORM;
        }
    }
    SetPixelsAddr(dst, dstMemory->extend.data, dstMemory->data.size, dstMemory->GetType(), nullptr);
    return SUCCESS;
}

uint32_t PixelYuv::WritePixels(const uint8_t *source, const uint64_t &bufferSize, const uint32_t &offset,
    const uint32_t &stride, const Rect &region)
{
    if (!CheckPixelsInput(source, bufferSize, offset, region)) {
        IMAGE_LOGE("write pixel by rect input parameter fail.");
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    if (!IsEditable()) {
        IMAGE_LOGE("write pixel by rect PixelYuv data is not editable.");
        return ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY;
    }
    if (!ImageUtils::IsValidImageInfo(imageInfo_)) {
        IMAGE_LOGE("write pixel by rect current PixelYuv image info is invalid.");
        return ERR_IMAGE_WRITE_PIXELMAP_FAILED;
    }
    if (data_ == nullptr) {
        IMAGE_LOGE("write pixel by rect current pixel map data is null.");
        return ERR_IMAGE_WRITE_PIXELMAP_FAILED;
    }
    int32_t bytesPerPixel = ImageUtils::GetPixelBytes(imageInfo_.pixelFormat);
    if (bytesPerPixel == 0) {
        IMAGE_LOGE("write pixel by rect get bytes by per pixel fail.");
        return ERR_IMAGE_WRITE_PIXELMAP_FAILED;
    }
    EnsurePixelMapWritableForPurgeable(this, __func__);
#if !defined(CROSS_PLATFORM)
    // Keep yuvDataInfo_ in sync with the current PixelMap layout, like the other YUV consumers in this file.
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    Position dstPosition{region.left, region.top};
    ImageInfo srcInfo;
    srcInfo.size.height = region.height;
    srcInfo.size.width = region.width;
    srcInfo.pixelFormat = imageInfo_.pixelFormat;
    if (!PixelYuvUtils::WriteYuvConvert(source + offset, srcInfo, data_, dstPosition, yuvDataInfo_)) {
        IMAGE_LOGE("write pixel by rect call WriteYuvConvert fail.");
        return ERR_IMAGE_WRITE_PIXELMAP_FAILED;
    }
    return SUCCESS;
}

void PixelYuv::GetYUVInfoForCopyPixels(YUVDataInfo &yuvDataInfo)
{
    GetImageYUVInfo(yuvDataInfo);
    yuvDataInfo.imageSize = imageInfo_.size;
    yuvDataInfo.yWidth = static_cast<uint32_t>(imageInfo_.size.width);
    yuvDataInfo.yHeight = static_cast<uint32_t>(imageInfo_.size.height);
    yuvDataInfo.uvWidth = yuvDataInfo.uvWidth * NUM_2;
    if (IsP010Yuv()) {
        yuvDataInfo.yWidth = static_cast<uint32_t>(imageInfo_.size.width) * NUM_2;
        yuvDataInfo.uvWidth = yuvDataInfo.yWidth;
        yuvDataInfo.yOffset = yuvDataInfo.yOffset * NUM_2;
        yuvDataInfo.yStride = yuvDataInfo.yStride * NUM_2;
        yuvDataInfo.uvOffset = yuvDataInfo.uvOffset * NUM_2;
        yuvDataInfo.uvStride = yuvDataInfo.uvStride * NUM_2;
    }
}

uint32_t PixelYuv::WritePixels(const uint8_t *source, const uint64_t &bufferSize)
{
    if (!IsYuvFormat()) {
        IMAGE_LOGE("PixelYuv WritePixels Not YUV format");
        return ERR_IMAGE_READ_PIXELMAP_FAILED;
    }
    if (source == nullptr || data_ == nullptr) {
        IMAGE_LOGE("PixelYuv write pixels by buffer source or current pixelmap data is nullptr");
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    auto requiredBufferSize = GetByteCount();
    if (bufferSize < requiredBufferSize) {
        IMAGE_LOGE("PixelYuv write pixels by buffer bufferSize error.");
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    if (!IsEditable()) {
        IMAGE_LOGE("PixelYuv write pixels by buffer pixelmap data is not editable.");
        return ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY;
    }
    if (!ImageUtils::IsValidImageInfo(imageInfo_)) {
        IMAGE_LOGE("PixelYuv write pixels by buffer current pixelmap image info is invalid.");
        return ERR_IMAGE_WRITE_PIXELMAP_FAILED;
    }
    EnsurePixelMapWritableForPurgeable(this, __func__);
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    YUVDataInfo yuvDataInfo;
    GetYUVInfoForCopyPixels(yuvDataInfo);
    auto srcY = source;
    auto srcUV = source + yuvDataInfo.yWidth * yuvDataInfo.yHeight;
    auto dstY = data_ + yuvDataInfo.yOffset;
    auto dstUV = data_ + yuvDataInfo.uvOffset;
    /* copy Y plane*/
    for (int32_t y = 0; y < static_cast<int32_t>(yuvDataInfo.yHeight); y++) {
        if (memcpy_s(dstY, yuvDataInfo.yWidth, srcY, yuvDataInfo.yWidth) != EOK) {
            IMAGE_LOGE("PixelYuv write pixels yInfo failed.");
            return ERR_IMAGE_WRITE_PIXELMAP_FAILED;
        }
        dstY += yuvDataInfo.yStride;
        srcY += yuvDataInfo.yWidth;
    }
    /* copy UV plane*/
    for (int32_t y = 0; y < static_cast<int32_t>(yuvDataInfo.uvHeight); y++) {
        if (memcpy_s(dstUV, yuvDataInfo.uvWidth, srcUV, yuvDataInfo.uvWidth) != EOK) {
            IMAGE_LOGE("PixelYuv write pixels uvInfo failed.");
            return ERR_IMAGE_WRITE_PIXELMAP_FAILED;
        }
        dstUV += yuvDataInfo.uvStride;
        srcUV += yuvDataInfo.uvWidth;
    }
    return SUCCESS;
}

uint32_t PixelYuv::ReadPixels(const uint64_t &bufferSize, const uint32_t &offset, const uint32_t &stride,
    const Rect &region, uint8_t *dst)
{
    if (!CheckPixelsInput(dst, bufferSize, offset, region)) {
        IMAGE_LOGE("read pixels by rect input parameter fail.");
        return ERR_IMAGE_INVALID_PARAMETER;
    }

    if (data_ == nullptr) {
        IMAGE_LOGE("read pixels by rect this pixel data is null.");
        return ERR_IMAGE_READ_PIXELMAP_FAILED;
    }
    ScopedPurgeableReadPin readPin(this, __func__);
    ImageInfo dstImageInfo;
    dstImageInfo.size.width = region.width;
    dstImageInfo.size.height = region.height;
    dstImageInfo.pixelFormat = imageInfo_.pixelFormat;

    Position srcPosition{region.left, region.top};
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    YUVDataInfo yuvDataInfo;
    GetImageYUVInfo(yuvDataInfo);
    YuvImageInfo imageInfo = {PixelYuvUtils::ConvertFormat(imageInfo_.pixelFormat),
        imageInfo_.size.width, imageInfo_.size.height, imageInfo_.pixelFormat, yuvDataInfo};
    if (!PixelYuvUtils::ReadYuvConvert((void *)data_, srcPosition, imageInfo, dst + offset, dstImageInfo,
        bufferSize - static_cast<uint64_t>(offset))) {
        IMAGE_LOGE("read pixels by rect call ReadPixelsConvert fail.");
        return ERR_IMAGE_READ_PIXELMAP_FAILED;
    }
    return SUCCESS;
}

bool PixelYuv::IsP010Yuv()
{
    if (imageInfo_.pixelFormat == PixelFormat::YCBCR_P010 || imageInfo_.pixelFormat == PixelFormat::YCRCB_P010) {
        return true;
    }
    return false;
}

uint32_t PixelYuv::ReadPixels(const uint64_t &bufferSize, uint8_t *dst)
{
    if (!IsYuvFormat()) {
        IMAGE_LOGE("PixelYuv ReadPixels Not YUV format");
        return ERR_IMAGE_READ_PIXELMAP_FAILED;
    }
    IMAGE_LOGD("PixelYuv ReadPixels by bufferSize");
    if (dst == nullptr) {
        IMAGE_LOGE("PixelYuv read pixels by buffer input dst address is null.");
        return ERR_IMAGE_READ_PIXELMAP_FAILED;
    }
    if (data_ == nullptr) {
        IMAGE_LOGE("PixelYuv read pixels by buffer current PixelMap data is null.");
        return ERR_IMAGE_READ_PIXELMAP_FAILED;
    }
    auto requiredBufferSize = GetByteCount();
    IMAGE_LOGD("PixelYuv requiredBufferSize: %{public}d", requiredBufferSize);

    if (bufferSize < static_cast<uint64_t>(requiredBufferSize)) {
        IMAGE_LOGE("PixelYuv read pixels dst buffer(%{public}llu) < current pixelmap size(%{public}u).",
            static_cast<unsigned long long>(bufferSize), requiredBufferSize);
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    ScopedPurgeableReadPin readPin(this, __func__);
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    YUVDataInfo yuvDataInfo;
    GetYUVInfoForCopyPixels(yuvDataInfo);
    uint8_t *srcUVPixels = data_ + yuvDataInfo.uvOffset;
    uint8_t *srcYPixels = data_ + yuvDataInfo.yOffset;
    /* copy Y plane*/
    for (int32_t y = 0; y<static_cast<int32_t>(yuvDataInfo.yHeight); y++) {
        if (memcpy_s(dst, yuvDataInfo.yWidth, srcYPixels, yuvDataInfo.yWidth) != EOK) {
            IMAGE_LOGE("PixelYuv read pixels yInfo failed.");
            return ERR_IMAGE_INVALID_PARAMETER;
        }
        dst += yuvDataInfo.yWidth;
        srcYPixels += yuvDataInfo.yStride;
    }
    /* copy UV plane*/
    for (int32_t y = 0; y<static_cast<int32_t>(yuvDataInfo.uvHeight); y++) {
        if (memcpy_s(dst, yuvDataInfo.uvWidth, srcUVPixels, yuvDataInfo.uvWidth) != EOK) {
            IMAGE_LOGE("PixelYuv read pixels uvInfo failed.");
            return ERR_IMAGE_INVALID_PARAMETER;
        }
        dst += yuvDataInfo.uvWidth;
        srcUVPixels += yuvDataInfo.uvStride;
    }
    return SUCCESS;
}

void PixelYuv::translate(float xAxis, float yAxis)
{
    uint32_t errCode = Translate(xAxis, yAxis);
    if (errCode != SUCCESS) {
        IMAGE_LOGE("PixelYuv::translate failed, xAxis: %{public}f, yAxis: %{public}f, ret: %{public}u",
            xAxis, yAxis, errCode);
    }
}

uint32_t PixelYuv::Translate(float xAxis, float yAxis)
{
    if (!IsYuvFormat()) {
        IMAGE_LOGE("translate not yuv format");
        return ERR_IMAGE_DATA_UNSUPPORT;
    }
    if (!PixelYuvUtils::IsLegalAxis(xAxis, yAxis, imageInfo_)) {
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    EnsurePixelMapWritableForPurgeable(this, __func__);
    int32_t width = imageInfo_.size.width + xAxis;
    int32_t height = imageInfo_.size.height + yAxis;
    PixelFormat format = imageInfo_.pixelFormat;
    YUVStrideInfo dstStrides;
    auto dstMemory = CreateMemory(imageInfo_.pixelFormat, "translate ImageData", width, height, dstStrides);
    if (dstMemory == nullptr) {
        IMAGE_LOGE("translate CreateMemory failed");
        return ERR_IMAGE_MALLOC_ABNORMAL;
    }
#if !defined(CROSS_PLATFORM)
    if (GetAllocatorType() == AllocatorType::DMA_ALLOC) {
        ImageUtils::UpdateYUVDataInfo(*this);
    }
#endif
    YUVDataInfo yuvDataInfo;
    GetImageYUVInfo(yuvDataInfo);
    XYaxis xyAxis = {xAxis, yAxis};
    uint8_t *dst = reinterpret_cast<uint8_t *>(dstMemory->data.data);
    PixelYuvUtils::SetTranslateDataDefault(dst, width, height, format, dstStrides);

    if (!PixelYuvUtils::YuvTranslate(data_, yuvDataInfo, dst, xyAxis, imageInfo_, dstStrides)) {
        dstMemory->Release();
        return ERR_IMAGE_TRANSFORM;
    }
    imageInfo_.size.width = width;
    imageInfo_.size.height = height;

    uint32_t dstSize = GetImageSize(width, height, format);
    SetPixelsAddr(dst, dstMemory->extend.data, dstSize, dstMemory->GetType(), nullptr);
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    return SUCCESS;
}

uint32_t PixelYuv::ReadPixel(const Position &pos, uint32_t &dst)
{
    // The YUV pixel helpers do raw pointer arithmetic, so the upper bounds must be checked here (the base
    // class implementation checks x < width and y < height as well).
    if (pos.x < 0 || pos.y < 0 || pos.x >= imageInfo_.size.width || pos.y >= imageInfo_.size.height) {
        IMAGE_LOGE("read pixel by pos input invalid exception. [x(%{public}d), y(%{public}d)]", pos.x, pos.y);
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    if (data_ == nullptr) {
        IMAGE_LOGE("read pixel by pos source data is null.");
        return ERR_IMAGE_READ_PIXELMAP_FAILED;
    }
    ScopedPurgeableReadPin readPin(this, __func__);
    ColorYuv420 colorYuv = GetYuv420Color(abs(pos.x), abs(pos.y));
    dst = (colorYuv.colorY << Y_SHIFT) | (colorYuv.colorU << U_SHIFT) | (colorYuv.colorV << V_SHIFT);
    return SUCCESS;
}

bool PixelYuv::WritePixels(const uint32_t &color)
{
    if (!IsYuvFormat() || data_ == nullptr) {
        IMAGE_LOGE("erase pixels by color current pixel map data is null.");
        return false;
    }
    EnsurePixelMapWritableForPurgeable(this, __func__);
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    return PixelYuvUtils::Yuv420WritePixels(yuvDataInfo_, data_, imageInfo_, color);
}

uint32_t PixelYuv::WritePixel(const Position &pos, const uint32_t &color)
{
    bool invalidPos = pos.x < 0 || pos.y < 0 || pos.x >= imageInfo_.size.width || pos.y >= imageInfo_.size.height;
    if (!IsYuvFormat() || invalidPos) {
        IMAGE_LOGE("write pixel by pos but input position is invalid. [x(%{public}d), y(%{public}d)]", pos.x, pos.y);
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    if (!IsEditable() || !IsModifiable()) {
        IMAGE_LOGE("write pixel by pos but current pixelmap is not editable or modifiable.");
        return ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY;
    }
    if (data_ == nullptr) {
        IMAGE_LOGE("write pixel by pos but current pixelmap data is nullptr.");
        return ERR_IMAGE_WRITE_PIXELMAP_FAILED;
    }
    EnsurePixelMapWritableForPurgeable(this, __func__);
#if !defined(CROSS_PLATFORM)
    if (GetAllocatorType() == AllocatorType::DMA_ALLOC) {
        ImageUtils::UpdateYUVDataInfo(*this);
    }
#endif
    return PixelYuvUtils::YuvWritePixel(data_, yuvDataInfo_, imageInfo_.pixelFormat, pos, color);
}

ColorYuv420 PixelYuv::GetYuv420Color(uint32_t x, uint32_t y)
{
    ScopedPurgeableReadPin readPin(this, __func__);
    ColorYuv420 colorYuv;
    ImageInfo imageInfo;
    GetImageInfo(imageInfo);
    PixelFormat format = imageInfo.pixelFormat;
#if !defined(CROSS_PLATFORM)
    if (GetAllocatorType() == AllocatorType::DMA_ALLOC) {
        ImageUtils::UpdateYUVDataInfo(*this);
    }
#endif
    YUVDataInfo yuvDataInfo;
    GetImageYUVInfo(yuvDataInfo);
    colorYuv.colorY = PixelYuvUtils::GetYuv420Y(x, y, yuvDataInfo, data_);
    colorYuv.colorU = PixelYuvUtils::GetYuv420U(x, y, yuvDataInfo, format, data_);
    colorYuv.colorV = PixelYuvUtils::GetYuv420V(x, y, yuvDataInfo, format, data_);
    return colorYuv;
}

void PixelYuv::SetPixelsAddr(void *addr, void *context, uint32_t size, AllocatorType type, CustomFreePixelMap func)
{
#ifdef IMAGE_PURGEABLE_PIXELMAP
    if (PixelMapRebuildScope::IsRebuilding(this)) {
        IMAGE_LOGE("SetPixelsAddr rejected during rebuild of the same YUV PixelMap");
        return;
    }
#endif
    if (data_ != nullptr) {
        IMAGE_LOGD("SetPixelsAddr release the existed data first");
        FreePixelMap();
    }
    if (type == AllocatorType::SHARE_MEM_ALLOC && context == nullptr) {
        IMAGE_LOGE("SetPixelsAddr error type %{public}d ", type);
    }
    if (type == AllocatorType::SHARE_MEM_ALLOC && context != nullptr) {
        TagPixelYuvFd(*static_cast<int *>(context));
    }
    data_ = static_cast<uint8_t *>(addr);
    context_ = context;
    pixelsSize_ = size;
    allocatorType_ = type;
    custFreePixelMap_ = func;
    if (type == AllocatorType::DMA_ALLOC && rowDataSize_ != 0) {
        SetImageInfo(imageInfo_, true);
    }
    ImageUtils::FlushSurfaceBuffer(this);
}

static bool IsYUVP010Format(PixelFormat format)
{
    return format == PixelFormat::YCBCR_P010 || format == PixelFormat::YCRCB_P010;
}

bool PixelYuv::CheckPixelsInput(const uint8_t *dst, const uint64_t &bufferSize, const uint32_t &offset,
    const Rect &region)
{
    if (dst == nullptr) {
        IMAGE_LOGE("CheckPixelsInput input dst address is null.");
        return false;
    }

    if (bufferSize == 0) {
        IMAGE_LOGE("CheckPixelsInput input buffer size is 0.");
        return false;
    }

    if (region.left < 0 || region.top < 0 || static_cast<uint64_t>(offset) > bufferSize) {
        IMAGE_LOGE("CheckPixelsInput left(%{public}d) or top(%{public}d) or offset(%{public}u) < 0.",
            region.left, region.top, offset);
        return false;
    }
    if (region.width <= 1 || region.height <= 1 || region.width > MAX_DIMENSION || region.height > MAX_DIMENSION) {
        IMAGE_LOGE("CheckPixelsInput width(%{public}d) or height(%{public}d) is < 0.", region.width,
            region.height);
        return false;
    }
    if (region.left > GetWidth() - region.width) {
        IMAGE_LOGE("CheckPixelsInput left(%{public}d) + width(%{public}d) is > PixelYuv width(%{public}d).",
            region.left, region.width, GetWidth());
        return false;
    }
    if (region.top > GetHeight() - region.height) {
        IMAGE_LOGE("CheckPixelsInput top(%{public}d) + height(%{public}d) is > PixelYuv height(%{public}d).",
            region.top, region.height, GetHeight());
        return false;
    }

    // The destination must hold the whole cropped region starting at offset. The previous check only
    // verified that a few bytes at offset fit into bufferSize, so a small buffer with a large region
    // passed the check and av_image_copy_to_buffer() then wrote width * height * 3 / 2 bytes (P010:
    // twice as many) past the end of the caller's buffer.
    uint64_t regionSize = GetYuvRegionByteCount(region.width, region.height,
        IsYUVP010Format(imageInfo_.pixelFormat));
    if (regionSize == 0 || static_cast<uint64_t>(offset) > bufferSize ||
        regionSize > bufferSize - static_cast<uint64_t>(offset)) {
        IMAGE_LOGE(
            "CheckPixelsInput fail, region(%{public}dx%{public}d) needs %{public}llu bytes, "
            "offset(%{public}u), bufferSize:%{public}llu.",
            region.width, region.height, static_cast<unsigned long long>(regionSize), offset,
            static_cast<unsigned long long>(bufferSize));
        return false;
    }
    return true;
}

void PixelYuv::SetRowDataSizeForImageInfo(ImageInfo info)
{
    rowDataSize_ = info.size.width * NUM_3 / NUM_2;
    if (info.pixelFormat == PixelFormat::Y8) {
        // Y8 is a single Y plane: 1 byte per pixel without a UV plane, aligned with the Y8
        // branch of GetImageSize (GetYSize), so GetRowBytes() * height == width * height.
        rowDataSize_ = info.size.width;
        return;
    }
    if (IsYUVP010Format(info.pixelFormat)) {
        rowDataSize_ *= NUM_2;
    }
    return;
}

uint32_t PixelYuv::GetImageSize(int32_t width, int32_t height, PixelFormat format)
{
    if (width <= 0 || height <= 0) {
        return 0;
    }
    uint64_t size = 0;
    if (format == PixelFormat::Y8) {
        // Y8 is a single Y plane without a UV plane. The YUV420 formula below would add a
        // phantom UV plane (1.5 bytes/pixel), while DMA still allocates by the Y8 format.
        // The mismatch between the declared size and the real allocation breaks
        // Marshalling/Unmarshalling size validation for auxiliary pictures (e.g. DEPTH_IMAGE).
        size = static_cast<uint64_t>(width) * static_cast<uint64_t>(height);
    } else {
        // Compute in 64 bits: the YUV420 expansion (1.5x) and P010 doubling (3x) can exceed INT32_MAX even
        // when width*height itself fits. Truncating here used to hand a too-small allocation to sws_scale.
        size = GetYuvRegionByteCount(width, height, IsYUVP010Format(format));
    }
    bool invalidSize = size == 0 || size > UINT32_MAX;
    CHECK_ERROR_RETURN_RET_LOG(invalidSize, 0,
        "GetImageSize out of range, width:%{public}d height:%{public}d", width, height);
    return static_cast<uint32_t>(size);
}


#ifdef IMAGE_COLORSPACE_FLAG
uint32_t PixelYuv::SetColorSpace(const OHOS::ColorManager::ColorSpace &grColorSpace, SkTransYuvInfo &src,
    PixelFormat &format, uint64_t rowStride)
{
    int32_t width = static_cast<int32_t>(yuvDataInfo_.yStride);
    int32_t height = static_cast<int32_t>(yuvDataInfo_.yHeight);
    if (!PixelYuvUtils::CheckWidthAndHeightMult(width, height, RGBA_BIT_DEPTH)) {
        IMAGE_LOGE("SetColorSpace size overflow width(%{public}d), height(%{public}d)", width, height);
        return ERR_IMAGE_COLOR_CONVERT;
    }
    // Build sk target infomation
    SkTransYuvInfo dst;
    dst.info = ToSkImageInfo(imageInfo_, grColorSpace.ToSkColorSpace());
    MemoryData memoryData = {nullptr, width * height * NUM_4, "ApplyColorSpace ImageData",
        {dst.info.width(), dst.info.height()}};
    memoryData.usage = GetNoPaddingUsage();
    auto dstMemory = MemoryManager::CreateMemory(allocatorType_, memoryData);
    if (dstMemory == nullptr) {
        IMAGE_LOGE("applyColorSpace CreateMemory failed");
        return ERR_IMAGE_COLOR_CONVERT;
    }
    // Transfor pixels by readPixels
    if (!src.bitmap.readPixels(dst.info, dstMemory->data.data, rowStride, 0, 0)) {
        dstMemory->Release();
        IMAGE_LOGE("ReadPixels failed");
        return ERR_IMAGE_COLOR_CONVERT;
    }

    uint8_t *bgraData = reinterpret_cast<uint8_t *>(dstMemory->data.data);
    if (ColorSpaceBGRAToYuv(bgraData, dst, imageInfo_, format, grColorSpace) != SUCCESS) {
        dstMemory->Release();
        IMAGE_LOGE("ColorSpaceBGRAToYuv failed");
        return ERR_IMAGE_COLOR_CONVERT;
    }
    SetImageInfo(imageInfo_, true);
    // The BGRA intermediate buffer has been consumed by ColorSpaceBGRAToYuv and is not transferred to the
    // PixelMap; AbsMemory's destructor is a no-op, so it must be released explicitly.
    dstMemory->Release();
    return SUCCESS;
}

static void ToImageInfo(ImageInfo &info, SkImageInfo &skInfo, bool sizeOnly = true)
{
    info.size.width = skInfo.width();
    info.size.height = skInfo.height();
    if (!sizeOnly) {
        info.alphaType = ImageTypeConverter::ToAlphaType(skInfo.alphaType());
        info.pixelFormat = ImageTypeConverter::ToPixelFormat(skInfo.colorType());
    }
}

bool PixelYuv::CheckColorSpace(const OHOS::ColorManager::ColorSpace &grColorSpace)
{
    auto grName = grColorSpace.GetColorSpaceName();
    if (grColorSpace_ != nullptr && isSameColorSpace(*grColorSpace_, grColorSpace)) {
        if (grColorSpace_->GetColorSpaceName() != grName) {
            InnerSetColorSpace(grColorSpace);
            IMAGE_LOGI("applyColorSpace inner set");
        }
        return true;
    }
    return false;
}

int32_t PixelYuv::ColorSpaceBGRAToYuv(uint8_t *bgraData, SkTransYuvInfo &dst, ImageInfo &imageInfo,
    PixelFormat &format, const OHOS::ColorManager::ColorSpace &grColorSpace)
{
    int32_t dstWidth = dst.info.width();
    int32_t dstHeight = dst.info.height();
    uint32_t pictureSize = GetImageSize(dstWidth, dstHeight, format);
    MemoryData memoryYuvData = {nullptr, pictureSize, "Trans ImageData", {dstWidth, dstHeight}};
    memoryYuvData.usage = GetNoPaddingUsage();
    auto yuvMemory = MemoryManager::CreateMemory(allocatorType_, memoryYuvData);
    if (yuvMemory == nullptr) {
        IMAGE_LOGE("applyColorSpace CreateYuvMemory failed");
        return ERR_IMAGE_COLOR_CONVERT;
    }
    YuvImageInfo srcInfo = {PixelYuvUtils::ConvertFormat(PixelFormat::BGRA_8888),
        imageInfo_.size.width, imageInfo_.size.height, imageInfo_.pixelFormat, yuvDataInfo_};
    YuvImageInfo dstInfo = {PixelYuvUtils::ConvertFormat(format),
        imageInfo_.size.width, imageInfo_.size.height, imageInfo_.pixelFormat, yuvDataInfo_};
    if (!PixelYuvUtils::BGRAToYuv420(bgraData, srcInfo, reinterpret_cast<uint8_t *>(yuvMemory->data.data), dstInfo)) {
        IMAGE_LOGE("applyColorSpace BGRAToYuv420 failed");
        yuvMemory->Release();
        return ERR_IMAGE_COLOR_CONVERT;
    }
    imageInfo.pixelFormat = format;
    dst.info = ToSkImageInfo(imageInfo, grColorSpace.ToSkColorSpace());
    ToImageInfo(imageInfo, dst.info);
    auto grName = grColorSpace.GetColorSpaceName();
    grColorSpace_ = std::make_shared<OHOS::ColorManager::ColorSpace>(dst.info.refColorSpace(), grName);
    SetPixelsAddr(reinterpret_cast<void *>(yuvMemory->data.data), yuvMemory->extend.data, pictureSize,
        yuvMemory->GetType(), nullptr);
    return SUCCESS;
}

uint32_t PixelYuv::ApplyColorSpace(const OHOS::ColorManager::ColorSpace &grColorSpace)
{
    CHECK_ERROR_RETURN_RET(CheckColorSpace(grColorSpace), SUCCESS);
    EnsurePixelMapWritableForPurgeable(this, "ApplyColorSpace");
    PixelFormat format = imageInfo_.pixelFormat;
    imageInfo_.pixelFormat = PixelFormat::BGRA_8888;
    SkTransYuvInfo src;
    src.info = ToSkImageInfo(imageInfo_, ToSkColorSpace(this));
    uint64_t rowStride = src.info.minRowBytes();
    uint8_t *srcData = data_;
#if !defined(_WIN32) && !defined(_APPLE) && !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    if (GetAllocatorType() == AllocatorType::DMA_ALLOC && GetFd() != nullptr) {
        SurfaceBuffer *sbBuffer = reinterpret_cast<SurfaceBuffer *>(GetFd());
        rowStride = static_cast<uint64_t>(sbBuffer->GetStride());
    }
    srcData = static_cast<uint8_t *>(GetWritablePixels());
#endif
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    YUVDataInfo yuvDataInfo;
    GetImageYUVInfo(yuvDataInfo);
    int32_t width = static_cast<int32_t>(yuvDataInfo.yStride);
    int32_t height = static_cast<int32_t>(yuvDataInfo.yHeight);
    if (!PixelYuvUtils::CheckWidthAndHeightMult(width, height, RGBA_BIT_DEPTH)) {
        IMAGE_LOGE("ApplyColorSpace size overflow width(%{public}d), height(%{public}d)", width, height);
        imageInfo_.pixelFormat = format;
        return ERR_IMAGE_COLOR_CONVERT;
    }
    YuvImageInfo srcInfo = {PixelYuvUtils::ConvertFormat(format),
        imageInfo_.size.width, imageInfo_.size.height, imageInfo_.pixelFormat, yuvDataInfo};
    YuvImageInfo dstInfo = {PixelYuvUtils::ConvertFormat(PixelFormat::BGRA_8888),
        imageInfo_.size.width, imageInfo_.size.height, imageInfo_.pixelFormat, yuvDataInfo};
    std::unique_ptr<uint8_t[]> rgbaData;
    rgbaData.reset(new (std::nothrow) uint8_t[static_cast<size_t>(width) * height * NUM_4]);
    if (rgbaData == nullptr) {
        IMAGE_LOGE("applyColorSpace alloc intermediate buffer failed");
        imageInfo_.pixelFormat = format;
        return ERR_IMAGE_COLOR_CONVERT;
    }
    if (!PixelYuvUtils::Yuv420ToBGRA(srcData, srcInfo, rgbaData.get(), dstInfo)) {
        IMAGE_LOGE("applyColorSpace Yuv420ToBGRA failed");
        imageInfo_.pixelFormat = format;
        return ERR_IMAGE_COLOR_CONVERT;
    }
    src.bitmap.installPixels(src.info, rgbaData.get(), rowStride);
    uint32_t ret = SetColorSpace(grColorSpace, src, format, rowStride);
    if (ret != SUCCESS) {
        // SetColorSpace may fail after imageInfo_ was switched to BGRA for the intermediate SkImageInfo.
        imageInfo_.pixelFormat = format;
    }
    return ret;
}
#endif

struct YUVPlaneCopyInfo {
    const uint8_t *srcBase = nullptr;
    uint8_t *dstBase = nullptr;
    uint64_t srcOffset = 0;
    uint64_t dstOffset = 0;
    uint64_t srcStride = 0;
    uint64_t dstStride = 0;
    uint64_t rowBytes = 0;
    uint32_t height = 0;
    const char* planeName = nullptr;
};
 
static bool CopyYuvPlaneRows(const YUVPlaneCopyInfo &copyInfo)
{
    for (uint32_t row = 0; row < copyInfo.height; ++row) {
        const uint8_t *srcRow = copyInfo.srcBase + copyInfo.srcOffset + row * copyInfo.srcStride;
        uint8_t *dstRow = copyInfo.dstBase + copyInfo.dstOffset + row * copyInfo.dstStride;
        if (memcpy_s(dstRow, static_cast<size_t>(copyInfo.dstStride),
            srcRow, static_cast<size_t>(copyInfo.rowBytes)) != EOK) {
            IMAGE_LOGE("CopyYuvPlanes %{public}s plane copy failed", copyInfo.planeName);
            return false;
        }
    }
    return true;
}

static bool CopyYuvPlanes(PixelMap &source, PixelMap &dstPixelMap)
{
    ScopedPurgeableReadPin srcPin(&source, __func__);
    ImageInfo srcInfo;
    ImageInfo dstInfo;
    source.GetImageInfo(srcInfo);
    dstPixelMap.GetImageInfo(dstInfo);
    bool cond = !ImageUtils::IsYuvFormat(srcInfo.pixelFormat) || srcInfo.pixelFormat != dstInfo.pixelFormat;
    CHECK_ERROR_RETURN_RET(cond, false);
    cond = (source.GetPixels() == nullptr || dstPixelMap.GetPixels() == nullptr);
    CHECK_ERROR_RETURN_RET(cond, false);
    cond = (srcInfo.size.width != dstInfo.size.width || srcInfo.size.height != dstInfo.size.height);
    CHECK_ERROR_RETURN_RET(cond, false);

    YUVDataInfo srcYuv {};
    YUVDataInfo dstYuv {};
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(source);
    ImageUtils::UpdateYUVDataInfo(dstPixelMap);
#endif
    source.GetImageYUVInfo(srcYuv);
    dstPixelMap.GetImageYUVInfo(dstYuv);

    const bool isP010 = (srcInfo.pixelFormat == PixelFormat::YCBCR_P010 ||
        srcInfo.pixelFormat == PixelFormat::YCRCB_P010);
    const uint32_t bytesPerSample = isP010 ? 2 : 1;

    auto srcBase = const_cast<uint8_t *>(source.GetPixels());
    auto dstBase = const_cast<uint8_t *>(dstPixelMap.GetPixels());
    const uint32_t srcCapacity = source.GetAllocationByteCount();
    const uint32_t dstCapacity = dstPixelMap.GetAllocationByteCount();

    const uint64_t srcYStrideBytes = static_cast<uint64_t>(srcYuv.yStride) * bytesPerSample;
    const uint64_t srcUvStrideBytes = static_cast<uint64_t>(srcYuv.uvStride) * bytesPerSample;
    const uint64_t dstYStrideBytes = static_cast<uint64_t>(dstYuv.yStride) * bytesPerSample;
    const uint64_t dstUvStrideBytes = static_cast<uint64_t>(dstYuv.uvStride) * bytesPerSample;
    const uint64_t srcYOffsetBytes = static_cast<uint64_t>(srcYuv.yOffset) * bytesPerSample;
    const uint64_t srcUvOffsetBytes = static_cast<uint64_t>(srcYuv.uvOffset) * bytesPerSample;
    const uint64_t dstYOffsetBytes = static_cast<uint64_t>(dstYuv.yOffset) * bytesPerSample;
    const uint64_t dstUvOffsetBytes = static_cast<uint64_t>(dstYuv.uvOffset) * bytesPerSample;

    const uint64_t yRowBytes = static_cast<uint64_t>(srcInfo.size.width) * bytesPerSample;
    const uint64_t uvRowBytes = static_cast<uint64_t>(srcYuv.uvWidth) * 2ULL * bytesPerSample;
    const uint64_t yPlaneBytes = srcYStrideBytes * static_cast<uint64_t>(srcYuv.yHeight);
    const uint64_t uvPlaneBytes = srcUvStrideBytes * static_cast<uint64_t>(srcYuv.uvHeight);

    cond = (srcYOffsetBytes + yPlaneBytes > srcCapacity || srcUvOffsetBytes + uvPlaneBytes > srcCapacity);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "CopyYuvPlanes source out of range, capacity=%{public}u", srcCapacity);

    cond = (dstYOffsetBytes + dstYStrideBytes * static_cast<uint64_t>(dstYuv.yHeight) > dstCapacity ||
        dstUvOffsetBytes + dstUvStrideBytes * static_cast<uint64_t>(dstYuv.uvHeight) > dstCapacity);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "CopyYuvPlanes destination out of range, capacity=%{public}u", dstCapacity);

    cond = (yRowBytes > srcYStrideBytes || yRowBytes > dstYStrideBytes || uvRowBytes > srcUvStrideBytes ||
        uvRowBytes > dstUvStrideBytes);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "CopyYuvPlanes invalid stride for yuv copy");

    YUVPlaneCopyInfo yCopyInfo = {srcBase, dstBase, srcYOffsetBytes, dstYOffsetBytes,
        srcYStrideBytes, dstYStrideBytes, yRowBytes, srcYuv.yHeight, "y"};
    YUVPlaneCopyInfo uvCopyInfo = {srcBase, dstBase, srcUvOffsetBytes, dstUvOffsetBytes,
        srcUvStrideBytes, dstUvStrideBytes, uvRowBytes, srcYuv.uvHeight, "uv"};
    if (!CopyYuvPlaneRows(yCopyInfo) || !CopyYuvPlaneRows(uvCopyInfo)) {
        return false;
    }

    ImageUtils::FlushSurfaceBuffer(&dstPixelMap);
    return true;
}

static bool IsDmaCloneSupported(const PixelFormat format)
{
    // GetRequestBufferFormatWithPixelFormat has no DMA mapping for Y8, only these YUV formats can be
    // allocated in DMA memory for cloning.
    return format == PixelFormat::NV12 || format == PixelFormat::NV21 ||
        format == PixelFormat::YCBCR_P010 || format == PixelFormat::YCRCB_P010;
}

static std::unique_ptr<PixelMap> CreateClonePixelMap(const InitializationOptions &opts, bool useDma)
{
    if (!useDma || !IsDmaCloneSupported(opts.pixelFormat)) {
        return PixelMap::Create(opts);
    }
    // GetPixelMapAllocatorType only selects DMA for RGBA/ALPHA_F16/10-bit formats, so an 8-bit YUV clone
    // would silently fall back to shared memory. Request DMA explicitly to keep the same memory type as
    // the source. This also keeps pictures below the allocator DMA size threshold in DMA memory, which is
    // intended: the clone must match the source allocator.
    InitializationOptions dmaOpts = opts;
    dmaOpts.allocatorType = AllocatorType::DMA_ALLOC;
    auto dstPixelMap = PixelMap::Create(dmaOpts);
    if (dstPixelMap == nullptr) {
        IMAGE_LOGW("[PixelYuv] DMA clone allocation failed (format:%{public}d, size:%{public}dx%{public}d), "
            "fallback to shared memory", opts.pixelFormat, opts.size.width, opts.size.height);
        InitializationOptions fallbackOpts = opts;
        fallbackOpts.useDMA = false;
        fallbackOpts.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
        return PixelMap::Create(fallbackOpts);
    }
    return dstPixelMap;
}

std::unique_ptr<PixelMap> PixelYuv::clone(int32_t &errorCode)
{
    if (!IsYuvFormat()) {
        errorCode = ERR_IMAGE_READ_PIXELMAP_FAILED;
        return nullptr;
    }
    if (imageInfo_.size.width <= 0 || imageInfo_.size.height <= 0) {
        errorCode = ERR_IMAGE_INVALID_PARAMETER;
        return nullptr;
    }

    InitializationOptions opts;
    opts.srcPixelFormat = imageInfo_.pixelFormat;
    opts.pixelFormat = imageInfo_.pixelFormat;
    opts.alphaType = imageInfo_.alphaType;
    opts.size = imageInfo_.size;
    opts.srcRowStride = rowStride_;
    opts.editable = IsEditable();
    // NV12/NV21 are not in the GetPixelMapAllocatorType DMA whitelist, so useDMA alone
    // would silently degrade the clone of a DMA pixel map to SHARED. Propagate the
    // source allocator explicitly; AllocPixelMapMemory honors a non-DEFAULT allocatorType.
    AllocatorType srcAllocatorType = GetAllocatorType();
    opts.allocatorType = srcAllocatorType;
    opts.useDMA = (srcAllocatorType == AllocatorType::DMA_ALLOC);
    auto dstPixelMap = CreateClonePixelMap(opts, opts.useDMA);
    if (dstPixelMap == nullptr) {
        errorCode = ERR_IMAGE_INVALID_PARAMETER;
        return nullptr;
    }

    if (!CopyYuvPlanes(*this, *dstPixelMap.get())) {
        errorCode = ERR_IMAGE_MALLOC_ABNORMAL;
        return nullptr;
    }

    dstPixelMap->SetTransformered(IsTransformered());
    TransformData transformData;
    GetTransformData(transformData);
    dstPixelMap->SetTransformData(transformData);
    dstPixelMap->SetHdrType(GetHdrType());
    dstPixelMap->SetHdrMetadata(GetHdrMetadata());

#ifdef IMAGE_COLORSPACE_FLAG
    OHOS::ColorManager::ColorSpace colorspace = InnerGetGrColorSpace();
    dstPixelMap->InnerSetColorSpace(colorspace);
#endif

    errorCode = SUCCESS;
    return dstPixelMap;
}

static void GetYuvDataInfo(PixelMap &source, YUVDataInfo &yuvDataInfo)
{
#if !defined(CROSS_PLATFORM)
    // For DMA allocator, retrieve correct stride/offset from SurfaceBuffer planes.
    // The stride/offset returned by GetImageYUVInfo may be incomplete or incorrect for DMA buffers in some scenes.
    CHECK_ERROR_RETURN_LOG(source.GetAllocatorType() != AllocatorType::DMA_ALLOC,
        "GetYuvDataInfo source is not DMA allocator");

    SurfaceBuffer *sb = reinterpret_cast<SurfaceBuffer *>(source.GetFd());
    CHECK_ERROR_RETURN_LOG(sb == nullptr, "GetYuvDataInfo source pixelMap etFd failed");

    YUVStrideInfo strideInfo;
    ImageUtils::GetYUVStrideInfo(sb, strideInfo);
    if (strideInfo.yStride > 0 && strideInfo.uvStride > 0) {
        yuvDataInfo.yStride = strideInfo.yStride;
        yuvDataInfo.uvStride = strideInfo.uvStride;
        yuvDataInfo.yOffset = strideInfo.yOffset;
        yuvDataInfo.uvOffset = strideInfo.uvOffset;
        IMAGE_LOGD("GetYuvDataInfo use DMA stride: yStride=%{public}d, uvStride=%{public}d",
            yuvDataInfo.yStride, yuvDataInfo.uvStride);
    }
#endif
}

std::unique_ptr<PixelMap> CreateDstPixelMap(PixelMap &source, Size targetSize, std::unique_ptr<AbsMemory> dstMemory,
    YUVStrideInfo dstStrides, int32_t &errorCode)
{
    if (targetSize.width <= 0 || targetSize.height <= 0) {
        errorCode = ERR_IMAGE_INVALID_PARAMETER;
        return nullptr;
    }
    ImageInfo imageInfo;
    source.GetImageInfo(imageInfo);
    InitializationOptions opts;
    opts.srcPixelFormat = imageInfo.pixelFormat;
    opts.pixelFormat = imageInfo.pixelFormat;
    opts.alphaType = imageInfo.alphaType;
    opts.size = {targetSize.width, targetSize.height};
    opts.editable = source.IsEditable();
    opts.useDMA = (source.GetAllocatorType() == AllocatorType::DMA_ALLOC);
    auto dstPixelMap = PixelMap::Create(opts);
    if (dstPixelMap == nullptr) {
        dstMemory->Release();
        errorCode = ERR_IMAGE_INVALID_PARAMETER;
        return nullptr;
    }
 
    dstPixelMap->SetPixelsAddr(dstMemory->data.data, dstMemory->extend.data, dstMemory->data.size,
        dstMemory->GetType(), nullptr);
    imageInfo.size.width = targetSize.width;
    imageInfo.size.height = targetSize.height;
    if (dstPixelMap->SetImageInfo(imageInfo, true) != SUCCESS) {
        // Ownership of dstMemory's buffer has already been transferred to dstPixelMap by SetPixelsAddr;
        // releasing it here would double free when dstPixelMap is destroyed.
        errorCode = ERR_IMAGE_DATA_ABNORMAL;
        return nullptr;
    }
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(dstPixelMap);
#endif
    ImageUtils::FlushSurfaceBuffer(dstPixelMap.get());
 
    dstPixelMap->SetTransformered(source.IsTransformered());
    TransformData transformData;
    source.GetTransformData(transformData);
    dstPixelMap->SetTransformData(transformData);
    dstPixelMap->SetHdrType(ImageHdrType::SDR);
    dstPixelMap->SetHdrMetadata(nullptr);
#ifdef IMAGE_COLORSPACE_FLAG
    OHOS::ColorManager::ColorSpace colorspace = source.InnerGetGrColorSpace();
    dstPixelMap->InnerSetColorSpace(colorspace);
#endif
 
    errorCode = SUCCESS;
    return dstPixelMap;
}

std::unique_ptr<PixelMap> PixelYuv::CreateThumbnailPixelMap(PixelMap &source, int32_t maxPixelSize, int32_t &errorCode)
{
    ImageInfo imageInfo;
    source.GetImageInfo(imageInfo);
    if (!ImageUtils::IsYuvFormat(imageInfo.pixelFormat) || imageInfo.size.width <= 0 || imageInfo.size.height <= 0) {
        errorCode = ERR_IMAGE_INVALID_PARAMETER;
        return nullptr;
    }
    Size targetSize;
    float scale = 1.0f;
    uint32_t err = ImageUtils::GetThumbnailScaleTargetSize(imageInfo.size, maxPixelSize, targetSize, scale);
    errorCode = static_cast<int32_t>(err);
    CHECK_ERROR_RETURN_RET(errorCode != SUCCESS, nullptr);
    if (ImageUtils::FloatEqual(scale, 1.0f)) {
        return source.clone(errorCode);
    }
    targetSize.width = targetSize.width - (targetSize.width % NUM_2);
    targetSize.height = targetSize.height - (targetSize.height % NUM_2);
    YUVStrideInfo dstStrides;
    void *srcSurfaceBuffer = nullptr;
#if !defined(CROSS_PLATFORM)
    if (source.GetAllocatorType() == AllocatorType::DMA_ALLOC) {
        srcSurfaceBuffer = reinterpret_cast<void *>(source.GetFd());
    }
#endif
    auto dstMemory = PixelYuvUtils::CreateYuvMemory(imageInfo.pixelFormat, "thumbnail ImageData", targetSize.width,
        targetSize.height, source.GetAllocatorType(), source.GetNoPaddingUsage(), srcSurfaceBuffer, dstStrides);
    if (dstMemory == nullptr || dstMemory->data.data == nullptr) {
        errorCode = ERR_IMAGE_MALLOC_ABNORMAL;
        return nullptr;
    }
    YUVDataInfo yuvDataInfo;
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(source);
#endif
    source.GetImageYUVInfo(yuvDataInfo);
    GetYuvDataInfo(source, yuvDataInfo);

    YUVDataInfo dstYuvDataInfo = yuvDataInfo;
    SetDstYuvDataInfo(targetSize, dstStrides, dstYuvDataInfo);

    YuvImageInfo srcInfo = {PixelYuvUtils::ConvertFormat(imageInfo.pixelFormat),
        imageInfo.size.width, imageInfo.size.height, imageInfo.pixelFormat, yuvDataInfo};
    YuvImageInfo dstInfo = {PixelYuvUtils::ConvertFormat(imageInfo.pixelFormat),
        targetSize.width, targetSize.height, imageInfo.pixelFormat, dstYuvDataInfo};

    uint8_t *dstData = reinterpret_cast<uint8_t *>(dstMemory->data.data);
    ScopedPurgeableReadPin srcPin(&source, "CreateThumbnailPixelMap");
    int32_t ret = PixelYuvUtils::YuvScale(const_cast<uint8_t *>(source.GetPixels()), srcInfo, dstData, dstInfo,
        PixelYuvUtils::YuvConvertOption(AntiAliasingOption::HIGH));
    if (ret != SUCCESS) {
        dstMemory->Release();
        errorCode = ERR_IMAGE_DATA_ABNORMAL;
        return nullptr;
    }
    return CreateDstPixelMap(source, targetSize, std::move(dstMemory), dstStrides, errorCode);
}
} // namespace Media
} // namespace OHOS
