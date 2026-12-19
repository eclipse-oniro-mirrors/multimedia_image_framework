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

#include "pixel_yuv_ext.h"
#include "pixel_yuv_ext_utils.h"

#include <cmath>
#include <cstdint>

#include "image_utils.h"
#include "image_trace.h"
#include "image_type_converter.h"
#include "memory_manager.h"
#include "hilog/log.h"
#include "hitrace_meter.h"
#include "log_tags.h"
#include "media_errors.h"
#include "pubdef.h"
#include "pixel_yuv_utils.h"
#include "securec.h"
#include "image_log.h"
#include "image_mdk_common.h"
#include "image_system_properties.h"
#include "pixel_map_purgeable_guard.h"
#if !(defined CROSS_PLATFORM || defined _WIN32 || defined _APPLE || defined IOS_PLATFORM || defined ANDROID_PLATFORM)
#include "surface_buffer.h"
#endif

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "PixelYuvExt"

namespace OHOS {
namespace Media {
using namespace std;

static const uint8_t NUM_2 = 2;
static const uint8_t NUM_4 = 4;
static const uint8_t RGBA_BIT_DEPTH = 4;
static const int32_t DEGREES360 = 360;
// YuvRotateConvert takes int32_t: converting a float at or above 2^31 is undefined, so such angles are
// folded by one period before the conversion instead of being rejected.
static const float DEGREES_INT32_LIMIT = 2147483648.0f;

static SkImageInfo ToSkImageInfo(ImageInfo &info, sk_sp<SkColorSpace> colorSpace)
{
    SkColorType colorType = ImageTypeConverter::ToSkColorType(info.pixelFormat);
    SkAlphaType alphaType = ImageTypeConverter::ToSkAlphaType(info.alphaType);
    IMAGE_LOGD("ToSkImageInfo w %{public}d,h %{public}d", info.size.width, info.size.height);
    IMAGE_LOGD("ToSkImageInfo pf %{public}s, at %{public}s, skpf %{public}s, "
               "skat %{public}s",
               ImageTypeConverter::ToName(info.pixelFormat).c_str(),
               ImageTypeConverter::ToName(info.alphaType).c_str(),
               ImageTypeConverter::ToName(colorType).c_str(),
               ImageTypeConverter::ToName(alphaType).c_str());
    return SkImageInfo::Make(info.size.width, info.size.height, colorType, alphaType, colorSpace);
}

static sk_sp<SkColorSpace> ToSkColorSpace(PixelMap *pixelmap)
{
#ifdef IMAGE_COLORSPACE_FLAG
    CHECK_ERROR_RETURN_RET(pixelmap->InnerGetGrColorSpacePtr() == nullptr, nullptr);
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

bool PixelYuvExt::resize(float xAxis, float yAxis)
{
    if (!IsYuvFormat()) {
        return true;
    }
    uint32_t errCode = Scale(xAxis, yAxis, AntiAliasingOption::NONE);
    CHECK_ERROR_RETURN_RET_LOG(errCode != SUCCESS, false, "%{public}s scale failed ret:%{public}u", __func__, errCode);
    return true;
}

bool PixelYuvExt::resize(int32_t dstW, int32_t dstH)
{
    if (!IsYuvFormat()) {
        return true;
    }
    uint32_t errCode = Scale(dstW, dstH, AntiAliasingOption::NONE);
    CHECK_ERROR_RETURN_RET_LOG(errCode != SUCCESS, false, "%{public}s scale failed ret:%{public}u", __func__, errCode);
    return true;
}

bool PixelYuvExt::resizeForPicture(int32_t dstW, int32_t dstH)
{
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

constexpr int32_t ANTIALIASING_SIZE = 350;

static bool IsSupportAntiAliasing(const ImageInfo &imageInfo, const AntiAliasingOption &option)
{
    bool ret = (option != AntiAliasingOption::NONE &&
                imageInfo.size.width <= ANTIALIASING_SIZE &&
                imageInfo.size.height <= ANTIALIASING_SIZE);
    return ret;
}

void PixelYuvExt::scale(int32_t dstW, int32_t dstH)
{
    CHECK_ERROR_RETURN(!IsYuvFormat());
    ImageInfo imageInfo;
    GetImageInfo(imageInfo);
    AntiAliasingOption operation = AntiAliasingOption::NONE;
    AntiAliasingOption option = AntiAliasingOption::NONE;
    operation = (ImageSystemProperties::GetAntiAliasingEnabled() && IsSupportAntiAliasing(imageInfo, option))
                ? AntiAliasingOption::MEDIUM
                : static_cast<decltype(operation)>(option);
    scale(dstW, dstH, operation);
}

PixelYuvExt::~PixelYuvExt()
{
}

void PixelYuvExt::scale(float xAxis, float yAxis)
{
    CHECK_ERROR_RETURN(!IsYuvFormat());
    ImageInfo imageInfo;
    GetImageInfo(imageInfo);
    AntiAliasingOption operation = AntiAliasingOption::NONE;
    AntiAliasingOption option = AntiAliasingOption::NONE;
    operation = (ImageSystemProperties::GetAntiAliasingEnabled() && IsSupportAntiAliasing(imageInfo, option))
                ? AntiAliasingOption::MEDIUM
                : static_cast<decltype(operation)>(option);
    scale(xAxis, yAxis, operation);
}

void PixelYuvExt::scale(float xAxis, float yAxis, const AntiAliasingOption &option)
{
    uint32_t errCode = Scale(xAxis, yAxis, option);
    CHECK_ERROR_RETURN_LOG(errCode != SUCCESS,
        "PixelYuvExt::scale failed, xAxis: %{public}f, yAxis: %{public}f, ret: %{public}u", xAxis, yAxis, errCode);
}

static uint32_t GetScalePixelsSize(PixelYuvExt &pixelMap, uint32_t pixelsSize)
{
#if !(defined CROSS_PLATFORM || defined _WIN32 || defined _APPLE || defined IOS_PLATFORM || defined ANDROID_PLATFORM)
    if (pixelMap.GetAllocatorType() == AllocatorType::DMA_ALLOC) {
        SurfaceBuffer *sbBuffer = static_cast<SurfaceBuffer *>(pixelMap.GetFd());
        CHECK_ERROR_PRINT_LOG(sbBuffer == nullptr, "PixelYuvExt scale get SurfaceBuffer failed");
        if (sbBuffer != nullptr) {
            return sbBuffer->GetSize();
        }
    }
#else
    (void)pixelMap;
#endif
    return pixelsSize;
}

uint32_t PixelYuvExt::Scale(float xAxis, float yAxis, AntiAliasingOption option)
{
    CHECK_ERROR_RETURN_RET_LOG(xAxis == 0 || yAxis == 0, ERR_IMAGE_INVALID_PARAMETER, "Invalid scale ratio: 0");
    CHECK_ERROR_RETURN_RET_LOG(imageInfo_.pixelFormat == PixelFormat::Y8, ERR_IMAGE_DATA_UNSUPPORT,
        "scale is not supported for Y8");
    if (xAxis == 1 && yAxis == 1) {
        IMAGE_LOGI("No need to scale.");
        return SUCCESS;
    }
    ImageUtils::DumpPixelMapIfDumpEnabled(*this, std::string("before_") + __func__);
    ImageTrace imageTrace("PixelMap scale");
    ImageInfo imageInfo;
    GetImageInfo(imageInfo);
    int32_t dstW = 0;
    int32_t dstH = 0;
    // xAxis/yAxis come from the application; validate the scaled size before narrowing it to int32_t.
    uint32_t sizeRet = PixelYuvUtils::CalcScaleSize(imageInfo, xAxis, yAxis, dstW, dstH);
    CHECK_ERROR_RETURN_RET_LOG(sizeRet != SUCCESS, sizeRet, "Invalid scale ratio");
    EnsurePixelMapWritableForPurgeable(this, __func__);
    YUVStrideInfo dstStrides;
    auto m = CreateMemory(imageInfo.pixelFormat, "Trans ImageData", dstW, dstH, dstStrides);
    CHECK_ERROR_RETURN_RET_LOG(m == nullptr, ERR_IMAGE_MALLOC_ABNORMAL, "scale CreateMemory failed");

    uint8_t *dst = reinterpret_cast<uint8_t *>(m->data.data);
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    YUVDataInfo yuvDataInfo;
    GetImageYUVInfo(yuvDataInfo);
    uint32_t pixelsSize = GetScalePixelsSize(*this, pixelsSize_);
    YuvImageInfo yuvInfo = {PixelYuvUtils::ConvertFormat(imageInfo.pixelFormat),
                            imageInfo.size.width, imageInfo.size.height,
                            imageInfo.pixelFormat, yuvDataInfo, pixelsSize};

    // Use the validated integer size; passing xAxis/yAxis can recompute with a different rounding.
    bool scaleRet = PixelYuvExtUtils::ScaleYuv420(dstW, dstH, option, yuvInfo, data_, dst, dstStrides);
    if (!scaleRet) {
        IMAGE_LOGE("PixelYuvExt scale failed");
        m->Release();
        return ERR_IMAGE_TRANSFORM;
    }
    SetPixelsAddr(reinterpret_cast<void *>(dst), m->extend.data, m->data.size, m->GetType(), nullptr);
    imageInfo.size.width = dstW;
    imageInfo.size.height = dstH;
    SetImageInfo(imageInfo, true);
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    ImageUtils::FlushSurfaceBuffer(this);
    ImageUtils::DumpPixelMapIfDumpEnabled(*this, std::string("after_") + __func__);
    return SUCCESS;
}

void PixelYuvExt::scale(int32_t dstW, int32_t dstH, const AntiAliasingOption &option)
{
    uint32_t errCode = Scale(dstW, dstH, option);
    CHECK_ERROR_PRINT_LOG(errCode != SUCCESS,
        "PixelYuvExt::scale failed, dstW: %{public}d, dstH: %{public}d, ret: %{public}u", dstW, dstH, errCode);
}

uint32_t PixelYuvExt::Scale(int32_t dstW, int32_t dstH, AntiAliasingOption option)
{
    ImageTrace imageTrace("PixelMap scale");
    CHECK_ERROR_RETURN_RET_LOG(imageInfo_.pixelFormat == PixelFormat::Y8, ERR_IMAGE_DATA_UNSUPPORT,
        "scale is not supported for Y8");
    IMAGE_LOGI("%{public}s (%{public}d, %{public}d)", __func__, dstW, dstH);
    ImageUtils::DumpPixelMapIfDumpEnabled(*this, std::string("before_") + __func__);
    ImageInfo imageInfo;
    GetImageInfo(imageInfo);
    if (dstW == imageInfo.size.width && dstH == imageInfo.size.height) {
        IMAGE_LOGI("No need to scale.");
        return SUCCESS;
    }
    EnsurePixelMapWritableForPurgeable(this, __func__);

    YUVStrideInfo dstStrides;
    auto m = CreateMemory(imageInfo.pixelFormat, "Trans ImageData", dstW, dstH, dstStrides);
    CHECK_ERROR_RETURN_RET_LOG(m == nullptr, ERR_IMAGE_MALLOC_ABNORMAL, "scale CreateMemory failed");
    uint8_t *dst = reinterpret_cast<uint8_t *>(m->data.data);
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    YUVDataInfo yuvDataInfo;
    GetImageYUVInfo(yuvDataInfo);
    uint32_t pixelsSize = GetScalePixelsSize(*this, pixelsSize_);
    YuvImageInfo yuvInfo = {PixelYuvUtils::ConvertFormat(imageInfo.pixelFormat),
                            imageInfo.size.width, imageInfo.size.height,
                            imageInfo.pixelFormat, yuvDataInfo, pixelsSize};
    bool scaleRet = PixelYuvExtUtils::ScaleYuv420(dstW, dstH, option, yuvInfo, data_, dst, dstStrides);
    if (!scaleRet) {
        IMAGE_LOGE("PixelYuvExt scale failed");
        m->Release();
        return ERR_IMAGE_TRANSFORM;
    }
    SetPixelsAddr(reinterpret_cast<void *>(dst), m->extend.data, m->data.size, m->GetType(), nullptr);
    imageInfo.size.width = dstW;
    imageInfo.size.height = dstH;
    SetImageInfo(imageInfo, true);
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    ImageUtils::DumpPixelMapIfDumpEnabled(*this, std::string("after_") + __func__);
    return SUCCESS;
}

void PixelYuvExt::rotate(float degrees)
{
    uint32_t errCode = Rotate(degrees);
    CHECK_ERROR_PRINT_LOG(errCode != SUCCESS,
        "PixelYuvExt::rotate failed, degrees: %{public}f, ret: %{public}u", degrees, errCode);
}

uint32_t PixelYuvExt::Rotate(float degrees)
{
    if (degrees == 0) {
        return SUCCESS;
    }
    if (!std::isfinite(degrees)) {
        IMAGE_LOGE("Invalid rotate degrees: %{public}f", degrees);
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    CHECK_ERROR_RETURN_RET(!IsYuvFormat(), ERR_IMAGE_DATA_UNSUPPORT);
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    ImageUtils::DumpPixelMapIfDumpEnabled(*this, std::string("before_") + __func__);
    YUVDataInfo yuvDataInfo;
    GetImageYUVInfo(yuvDataInfo);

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
    int32_t dstWidth = imageInfo_.size.width;
    int32_t dstHeight = imageInfo_.size.height;
    if (!YuvRotateConvert(imageInfo_.size, degrees, dstWidth, dstHeight, rotateNum)) {
        IMAGE_LOGI("Rotate degress is invalid, don't need rotate");
        return SUCCESS;
    }
    EnsurePixelMapWritableForPurgeable(this, __func__);

    IMAGE_LOGD("PixelYuvExt::rotate dstWidth=%{public}d dstHeight=%{public}d", dstWidth, dstHeight);
    YUVStrideInfo dstStrides;
    auto m = CreateMemory(imageInfo_.pixelFormat, "rotate ImageData", dstWidth, dstHeight, dstStrides);
    CHECK_ERROR_RETURN_RET_LOG(m == nullptr, ERR_IMAGE_MALLOC_ABNORMAL, "rotate CreateMemory failed");
    uint8_t *dst = reinterpret_cast<uint8_t *>(m->data.data);

    yuvDataInfo.imageSize = imageInfo_.size;
    Size dstSize = {dstWidth, dstHeight};
    if (!PixelYuvExtUtils::YuvRotate(data_, imageInfo_.pixelFormat, yuvDataInfo, dstSize, dst, dstStrides,
                                     rotateNum)) {
        m->Release();
        return ERR_IMAGE_TRANSFORM;
    }
    imageInfo_.size = dstSize;
    SetImageInfo(imageInfo_, true);
    SetPixelsAddr(dst, m->extend.data, m->data.size, m->GetType(), nullptr);
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    ImageUtils::FlushSurfaceBuffer(this);
    ImageUtils::DumpPixelMapIfDumpEnabled(*this, std::string("after_") + __func__);
    return SUCCESS;
}

void PixelYuvExt::flip(bool xAxis, bool yAxis)
{
    uint32_t errCode = Flip(xAxis, yAxis);
    CHECK_ERROR_PRINT_LOG(errCode != SUCCESS,
        "PixelYuvExt::flip failed, xAxis: %{public}d, yAxis: %{public}d, ret: %{public}u",
        xAxis, yAxis, errCode);
}

uint32_t PixelYuvExt::Flip(bool xAxis, bool yAxis)
{
    if (xAxis == false && yAxis == false) {
        return SUCCESS;
    }
    CHECK_ERROR_RETURN_RET(!IsYuvFormat(), ERR_IMAGE_DATA_UNSUPPORT);
    CHECK_ERROR_RETURN_RET_LOG(imageInfo_.pixelFormat == PixelFormat::Y8, ERR_IMAGE_DATA_UNSUPPORT,
        "flip is not supported for Y8");
    ImageInfo imageInfo;
    GetImageInfo(imageInfo);

    if (imageInfo.pixelFormat == PixelFormat::YCBCR_P010 ||
        imageInfo.pixelFormat == PixelFormat::YCRCB_P010) {
        IMAGE_LOGD("P010 use PixelYuv flip");
        return PixelYuv::Flip(xAxis, yAxis);
    }
    EnsurePixelMapWritableForPurgeable(this, __func__);
    ImageUtils::DumpPixelMapIfDumpEnabled(*this, std::string("before_") + __func__);
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    YUVDataInfo yuvDataInfo;
    GetImageYUVInfo(yuvDataInfo);

    uint8_t *dst = nullptr;
    int32_t width = imageInfo.size.width;
    int32_t height = imageInfo.size.height;
    YUVStrideInfo dstStrides;
    auto m = CreateMemory(imageInfo.pixelFormat, "flip ImageData", width, height, dstStrides);
    CHECK_ERROR_RETURN_RET_LOG(m == nullptr, ERR_IMAGE_MALLOC_ABNORMAL, "flip CreateMemory failed");
    dst = reinterpret_cast<uint8_t *>(m->data.data);
    bool bRet = false;
    if (xAxis && yAxis) {
        bRet = PixelYuvExtUtils::Mirror(data_, dst, imageInfo.size, imageInfo.pixelFormat,
                                        yuvDataInfo, dstStrides, true);
    } else if (xAxis) {
        bRet = PixelYuvExtUtils::Mirror(data_, dst, imageInfo.size, imageInfo.pixelFormat,
                                        yuvDataInfo, dstStrides, false);
    } else if (yAxis) {
        bRet = PixelYuvExtUtils::FlipYaxis(data_, dst, imageInfo.size, imageInfo.pixelFormat, yuvDataInfo,
                                           dstStrides);
    }
    if (!bRet) {
        IMAGE_LOGE("flip failed xAxis=%{public}d, yAxis=%{public}d", xAxis, yAxis);
        m->Release();
        return ERR_IMAGE_TRANSFORM;
    }
    SetPixelsAddr(dst, m->extend.data, m->data.size, m->GetType(), nullptr);
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    ImageUtils::DumpPixelMapIfDumpEnabled(*this, std::string("after_") + __func__);
    return SUCCESS;
}

int32_t PixelYuvExt::GetByteCount()
{
    return PixelYuv::GetByteCount();
}

void PixelYuvExt::SetPixelsAddr(void *addr, void *context, uint32_t size, AllocatorType type, CustomFreePixelMap func)
{
    PixelYuv::SetPixelsAddr(addr, context, size, type, func);
}

#ifdef IMAGE_COLORSPACE_FLAG
bool PixelYuvExt::CheckColorSpace(const OHOS::ColorManager::ColorSpace &grColorSpace)
{
    auto grName = grColorSpace.GetColorSpaceName();
    if (grColorSpace_ != nullptr &&
        isSameColorSpace(*grColorSpace_, grColorSpace)) {
        if (grColorSpace_->GetColorSpaceName() != grName) {
            InnerSetColorSpace(grColorSpace);
            IMAGE_LOGE("applyColorSpace inner set");
        }
        return true;
    }
    return false;
}

int32_t PixelYuvExt::ColorSpaceBGRAToYuv(
    uint8_t *bgraData, SkTransYuvInfo &dst, ImageInfo &imageInfo,
    PixelFormat &format, const OHOS ::ColorManager::ColorSpace &grColorSpace)
{
    int32_t dstWidth = dst.info.width();
    int32_t dstHeight = dst.info.height();
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    YUVDataInfo yuvDataInfo;
    GetImageYUVInfo(yuvDataInfo);
    bool cond = !PixelYuvExtUtils::BGRAToYuv420(bgraData, data_, dstWidth, dstHeight, format, yuvDataInfo);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_COLOR_CONVERT, "BGRAToYuv420 failed");
    auto grName = grColorSpace.GetColorSpaceName();
    grColorSpace_ = std::make_shared<OHOS ::ColorManager::ColorSpace>(
        dst.info.refColorSpace(), grName);
    return SUCCESS;
}

uint32_t PixelYuvExt::ApplyColorSpace(const OHOS::ColorManager::ColorSpace &grColorSpace)
{
    bool cond = !IsYuvFormat();
    CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_COLOR_CONVERT);
    cond = CheckColorSpace(grColorSpace);
    CHECK_ERROR_RETURN_RET(cond, SUCCESS);
    EnsurePixelMapWritableForPurgeable(this, __func__);
    ImageUtils::DumpPixelMapIfDumpEnabled(*this, std::string("before_") + __func__);
    /*convert yuV420 to·BRGA */
    PixelFormat format = imageInfo_.pixelFormat;
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*this);
#endif
    YUVDataInfo yuvDataInfo;
    GetImageYUVInfo(yuvDataInfo);

    int32_t width = imageInfo_.size.width;
    int32_t height = imageInfo_.size.height;
    cond = !PixelYuvUtils::CheckWidthAndHeightMult(width, height, RGBA_BIT_DEPTH);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_COLOR_CONVERT,
        "ApplyColorSpace size overflow width(%{public}d), height(%{public}d)", width, height);
    uint8_t *srcData = data_;
    uint64_t rgbaSize = static_cast<uint64_t>(width) * static_cast<uint64_t>(height) * NUM_4;
    CHECK_ERROR_RETURN_RET_LOG(rgbaSize > MAX_YUV_TEMP_BUFFER_SIZE, ERR_IMAGE_COLOR_CONVERT,
        "ApplyColorSpace buffer size exceeds limit");
    auto RGBAdata = MakeZeroedYuvBuffer<uint8_t>(static_cast<size_t>(rgbaSize));
    CHECK_ERROR_RETURN_RET_LOG(RGBAdata == nullptr, ERR_IMAGE_MALLOC_ABNORMAL,
        "ApplyColorSpace alloc BGRA buffer failed");
    if (!PixelYuvExtUtils::Yuv420ToBGRA(srcData, RGBAdata.get(), imageInfo_.size, format, yuvDataInfo)) {
        IMAGE_LOGE("Yuv420ToBGRA failed");
        return ERR_IMAGE_COLOR_CONVERT;
    }
    IMAGE_LOGI("applyColorSpace Yuv420ToBGRA sucess");
    ImageInfo bgraImageInfo = imageInfo_;
    bgraImageInfo.pixelFormat = PixelFormat::BGRA_8888;

    SkTransYuvInfo src;
    src.info = ToSkImageInfo(bgraImageInfo, ToSkColorSpace(this));
    uint64_t rowStride = src.info.minRowBytes();
    IMAGE_LOGI("applyColorSpace rowStride:%{public}ld sucess", rowStride);

    auto bret = src.bitmap.installPixels(src.info, RGBAdata.get(), rowStride);
    CHECK_ERROR_RETURN_RET_LOG(bret == false, -1, "src.bitmap.installPixels failed");
    // Build sk target infomation
    SkTransYuvInfo dst;

    dst.info = ToSkImageInfo(bgraImageInfo, grColorSpace.ToSkColorSpace());
    auto RGBAdataC = MakeZeroedYuvBuffer<uint8_t>(static_cast<size_t>(rgbaSize));
    CHECK_ERROR_RETURN_RET_LOG(RGBAdataC == nullptr, ERR_IMAGE_MALLOC_ABNORMAL,
        "ApplyColorSpace alloc transformed buffer failed");
    // Transfor pixels*by readPixels
    cond = !src.bitmap.readPixels(dst.info, RGBAdataC.get(), rowStride, 0, 0);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_COLOR_CONVERT, "ReadPixels failed");
    // convert bgra back to·yuv
    cond = ColorSpaceBGRAToYuv(RGBAdataC.get(), dst, imageInfo_, format, grColorSpace) != SUCCESS;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_COLOR_CONVERT, "ColorSpaceBGRAToYuv failed");
    ImageUtils::DumpPixelMapIfDumpEnabled(*this, std::string("after_") + __func__);
    return SUCCESS;
}
#endif
} // namespace Media
} // namespace OHOS
