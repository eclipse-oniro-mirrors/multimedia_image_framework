/*
 * Copyright (C) 2025 Huawei Device Co., Ltd.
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

#include "pixel_map_taihe.h"

#include <climits>
#include <cstdint>
#include "ani_color_space_object_convertor.h"
#include "image_error_convert.h"
#include "image_format_convert.h"
#include "image_log.h"
#include "image_taihe_utils.h"
#include "image_utils.h"
#include "media_errors.h"
#include "message_parcel.h"
#include "pixel_map_taihe_ani.h"
#include "taihe/runtime.hpp"
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
#include <charconv>
#include "color_utils.h"
#include "pixel_map_from_surface.h"
#include "image_surface_utils.h"
#include "transaction/rs_interfaces.h"
#include "vpe_utils.h"
#endif

namespace ANI::Image {

#if defined(IS_EMULATOR)
// Capabilities that depend on HDR DMA buffers or VPE are unavailable on emulator.
static void ThrowEmulatorUnsupport(const char *apiName)
{
    IMAGE_LOGE("%{public}s is unsupported on emulator.", apiName);
    ImageTaiheUtils::ThrowExceptionError(static_cast<int32_t>(Media::ERR_IMAGE_EMULATOR_UNSUPPORT),
        "Capability not supported on emulator.");
}

// 10-bit formats and Y8 support DMA on real devices, but emulator cannot allocate them.
static bool IsEmulatorUnsupportedDmaOptions(const Media::InitializationOptions &options)
{
    return options.allocatorType == Media::AllocatorType::DMA_ALLOC &&
        (Media::ImageUtils::Is10Bit(options.pixelFormat) || options.pixelFormat == Media::PixelFormat::Y8);
}
#endif

constexpr uint32_t METADATA_RED_INDEX = 0;
constexpr uint32_t METADATA_GREEN_INDEX = 1;
constexpr uint32_t METADATA_BLUE_INDEX = 2;
constexpr uint32_t METADATA_CHANNEL_COUNT = 3;

enum class FormatType : int8_t {
    UNKNOWN,
    RGB,
    YUV,
    ASTC
};

static Size MakeEmptySize()
{
    return {0, 0};
}

static ImageInfo MakeEmptyImageInfo()
{
    return {MakeEmptySize(), 0, 0, PixelMapFormat(PixelMapFormat::key_t::UNKNOWN),
        AlphaType(AlphaType::key_t::UNKNOWN), "", false};
}

static Media::PixelFormat ParsePixelFormat(PixelMapFormat const& etsFormat)
{
    Media::PixelFormat format = Media::PixelFormat(etsFormat.get_value());
    if (format >= Media::PixelFormat::EXTERNAL_MAX) {
        format = Media::PixelFormat::UNKNOWN;
    }
    return format;
}

static bool IsSupportedWriteSourceFormat(Media::PixelFormat format)
{
    return format == Media::PixelFormat::BGRA_8888 ||
           format == Media::PixelFormat::RGBA_8888 ||
           format == Media::PixelFormat::RGB_888 ||
           format == Media::PixelFormat::RGB_565 ||
           format == Media::PixelFormat::RGBA_F16;
}

static void ParseInitializationOptions(InitializationOptions const& etsOptions,
    Media::InitializationOptions &options)
{
    options.size = {etsOptions.size.width, etsOptions.size.height};
    if (etsOptions.srcPixelFormat) {
        options.srcPixelFormat = ParsePixelFormat(etsOptions.srcPixelFormat.value());
    }
    if (etsOptions.pixelFormat) {
        options.pixelFormat = ParsePixelFormat(etsOptions.pixelFormat.value());
    }
    if (etsOptions.editable) {
        options.editable = *etsOptions.editable;
    }
    if (etsOptions.alphaType) {
        options.alphaType = Media::AlphaType(etsOptions.alphaType->get_value());
    }
    if (etsOptions.scaleMode) {
        options.scaleMode = Media::ScaleMode(etsOptions.scaleMode->get_value());
    }
}

PixelMap CreatePixelMapFromPixels(array_view<uint8_t> pixels, InitializationOptions const& options)
{
    return make_holder<PixelMapImpl, PixelMap>(pixels, options);
}

PixelMap CreateEmptyPixelMap(InitializationOptions const& options)
{
    return make_holder<PixelMapImpl, PixelMap>(options);
}

PixelMap CreatePixelMapSync(array_view<uint8_t> colors, InitializationOptions const& options)
{
    Media::InitializationOptions nativeOptions;
    ParseInitializationOptions(options, nativeOptions);
    if (Media::ImageUtils::Is10Bit(nativeOptions.pixelFormat)) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERROR, "10-bit pixel formats are not supported.");
        return make_holder<PixelMapImpl, PixelMap>();
    }
    if (colors.size() > static_cast<size_t>(INT32_MAX)) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERROR, "Pixel buffer is too large.");
        return make_holder<PixelMapImpl, PixelMap>();
    }
    auto nativePixelMap = Media::PixelMap::CreateForApi(reinterpret_cast<uint32_t*>(colors.data()),
        static_cast<uint32_t>(colors.size()), nativeOptions);
    if (nativePixelMap == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERROR, "Failed to create PixelMap from buffer.");
        return make_holder<PixelMapImpl, PixelMap>();
    }
    return make_holder<PixelMapImpl, PixelMap>(std::move(nativePixelMap));
}

PixelMap CreateEmptyPixelMapSync(InitializationOptions const& options)
{
    Media::InitializationOptions nativeOptions;
    ParseInitializationOptions(options, nativeOptions);
    if (Media::ImageUtils::Is10Bit(nativeOptions.pixelFormat)) {
        nativeOptions.useDMA = true;
    }
    auto nativePixelMap = Media::PixelMap::Create(nativeOptions);
    if (nativePixelMap == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERROR, "Failed to create empty PixelMap.");
        return make_holder<PixelMapImpl, PixelMap>();
    }
    return make_holder<PixelMapImpl, PixelMap>(std::move(nativePixelMap));
}

PixelMap CreatePixelMapUsingAllocatorSync(array_view<uint8_t> colors, InitializationOptions const& options,
    optional_view<AllocatorType> allocatorType)
{
    return make_holder<PixelMapImpl, PixelMap>(colors, options, allocatorType.value_or(AllocatorType::key_t::AUTO));
}

PixelMap CreateEmptyPixelMapUsingAllocatorSync(InitializationOptions const& options,
    optional_view<AllocatorType> allocatorType)
{
    return make_holder<PixelMapImpl, PixelMap>(options, allocatorType.value_or(AllocatorType::key_t::AUTO));
}

PixelMap CreatePixelMapByPtr(int64_t aniPtr)
{
    return make_holder<PixelMapImpl, PixelMap>(aniPtr);
}

#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
// Lets RS copy the last flushed buffer of the surface. An empty region is set to the buffer size.
// Returns false when no buffer can be taken.
static bool CreatePixelMapFromLastFlushedBuffer(uint64_t surfaceId, Media::Rect &region, bool transformEnabled,
    std::shared_ptr<Media::PixelMap> &pixelMap)
{
    Media::SurfaceLastFlushedBuffer lastFlushed;
    if (!Media::AcquireSurfaceLastFlushedBuffer(surfaceId, lastFlushed)) {
        return false;
    }
    if (region.width <= 0 || region.height <= 0) {
        region.width = lastFlushed.buffer->GetWidth();
        region.height = lastFlushed.buffer->GetHeight();
    }
    OHOS::Rect rect = { .x = region.left, .y = region.top, .w = region.width, .h = region.height };
    pixelMap = Rosen::RSInterfaces::GetInstance().CreatePixelMapFromSurfaceBuffer(lastFlushed.buffer, rect,
        lastFlushed.transform, transformEnabled);
    Media::ReleaseSurfaceLastFlushedBuffer(lastFlushed);
    return true;
}

static PixelMap CreatePixelMapFromSurface(std::string const& surfaceId, Media::Rect& region, bool transformEnabled,
    bool useLegacyErrCode = false)
{
    uint64_t surfaceIdInt = 0;
    auto res = std::from_chars(surfaceId.data(), surfaceId.data() + surfaceId.size(), surfaceIdInt);
    if (res.ec != std::errc() || res.ptr != surfaceId.data() + surfaceId.size()) {
        ImageTaiheUtils::ThrowExceptionError(
            useLegacyErrCode ? Media::ERR_IMAGE_PIXELMAP_CREATE_FAILED : Media::ERR_IMAGE_INVALID_PARAM,
            "Empty or invalid Surface ID.");
        return make_holder<PixelMapImpl, PixelMap>();
    }
    bool useBufferSize = region.width <= 0 || region.height <= 0;
    std::shared_ptr<Media::PixelMap> pixelMap = nullptr;
    if (!CreatePixelMapFromLastFlushedBuffer(surfaceIdInt, region, transformEnabled, pixelMap) && useBufferSize) {
        ImageTaiheUtils::ThrowExceptionError(
            useLegacyErrCode ? Media::ERR_IMAGE_PIXELMAP_CREATE_FAILED : Media::ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Failed to get Surface size, possibly because the Surface was not found or had other internal error.");
        return make_holder<PixelMapImpl, PixelMap>();
    }
#ifndef EXT_PIXEL
    if (pixelMap == nullptr) {
        pixelMap = CreatePixelMapFromSurfaceId(surfaceIdInt, region);
    }
#endif
    if (pixelMap == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(
            useLegacyErrCode ? Media::ERR_IMAGE_PIXELMAP_CREATE_FAILED : Media::ERR_IMAGE_CREATE_PIXELMAP_FAILED,
            "Failed to create PixelMap from Surface, "
            "possibly because the Surface was not found or had other internal error.");
        return make_holder<PixelMapImpl, PixelMap>();
    }
    return make_holder<PixelMapImpl, PixelMap>(std::move(pixelMap));
}
#endif

PixelMap CreatePixelMapFromSurfaceByIdSync(string_view etsSurfaceId)
{
#if defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    return make_holder<PixelMapImpl, PixelMap>();
#else
    std::string surfaceId(etsSurfaceId);
    Media::Rect region;
    IMAGE_LOGD("[%{public}s] surfaceId=%{public}s", __func__, surfaceId.c_str());
    return CreatePixelMapFromSurface(surfaceId, region, false, true);
#endif
}

PixelMap CreatePixelMapFromSurfaceWithTransformationSync(string_view etsSurfaceId, bool transformEnabled)
{
#if defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORT_OPERATION,
        "Unsupported operation on cross-platform.");
    return make_holder<PixelMapImpl, PixelMap>();
#else
    std::string surfaceId(etsSurfaceId);
    Media::Rect region;
    IMAGE_LOGD("[%{public}s] surfaceId=%{public}s", __func__, surfaceId.c_str());
    return CreatePixelMapFromSurface(surfaceId, region, transformEnabled);
#endif
}

PixelMap CreatePixelMapFromSurfaceByIdAndRegionSync(string_view etsSurfaceId,
    ohos::multimedia::image::image::Region const& etsRegion)
{
#if defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    return make_holder<PixelMapImpl, PixelMap>();
#else
    std::string surfaceId(etsSurfaceId);
    Media::Rect region = {etsRegion.x, etsRegion.y, etsRegion.size.width, etsRegion.size.height};
    IMAGE_LOGD("[%{public}s] surfaceId=%{public}s, region=%{public}d,%{public}d,%{public}d,%{public}d",
        __func__, surfaceId.c_str(), region.left, region.top, region.width, region.height);
    if (region.width <= 0 || region.height <= 0) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAMETER, "Invalid region.");
        return make_holder<PixelMapImpl, PixelMap>();
    }
    return CreatePixelMapFromSurface(surfaceId, region, false, true);
#endif
}

static PixelMap Unmarshalling(uintptr_t sequence, bool useBaseErrCode = false)
{
#if defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    return make_holder<PixelMapImpl, PixelMap>();
#else
    MessageParcel* messageParcel = ImageTaiheUtils::UnwrapMessageParcel(sequence);
    if (messageParcel == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(useBaseErrCode ? Media::ERROR : Media::ERR_IPC,
            "Failed to retrieve parcel.");
        return make_holder<PixelMapImpl, PixelMap>();
    }

    Media::PIXEL_MAP_ERR error;
    auto pixelMap = Media::PixelMap::Unmarshalling(*messageParcel, error);
    if (pixelMap == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(useBaseErrCode ? Media::ERROR : error.errorCode,
            "Failed to unmarshal PixelMap: " + error.errorInfo);
        return make_holder<PixelMapImpl, PixelMap>();
    }
    std::shared_ptr<Media::PixelMap> pixelMapPtr(pixelMap);
    return make_holder<PixelMapImpl, PixelMap>(std::move(pixelMapPtr));
#endif
}

PixelMap CreatePixelMapFromParcel(uintptr_t sequence)
{
    return Unmarshalling(sequence);
}

static void ConvertPixelMapAlphaFormat(weak::PixelMap const& src, weak::PixelMap const& dst, bool isPremul)
{
    if (!ImageTaiheUtils::IsValidPtr(src) || !ImageTaiheUtils::IsValidPtr(dst)) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_READ_PIXELMAP_FAILED, "Failed to unwrap PixelMap.");
        return;
    }

    PixelMapImpl* rPixelMapImpl = reinterpret_cast<PixelMapImpl*>(src->GetImplPtr());
    PixelMapImpl* wPixelMapImpl = reinterpret_cast<PixelMapImpl*>(dst->GetImplPtr());
    if (rPixelMapImpl == nullptr || wPixelMapImpl == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_READ_PIXELMAP_FAILED, "Failed to unwrap PixelMap.");
        return;
    }
    auto rPixelMap = rPixelMapImpl->GetNativePtr();
    auto wPixelMap = wPixelMapImpl->GetNativePtr();
    if (rPixelMap == nullptr || wPixelMap == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_READ_PIXELMAP_FAILED,
            "Native PixelMap has been released.");
        return;
    }

    if (wPixelMap->IsEditable()) {
        uint32_t status = rPixelMap->ConvertAlphaFormat(*wPixelMap, isPremul);
        if (status == Media::COMMON_ERR_INVALID_PARAMETER) {
            ImageTaiheUtils::ThrowExceptionError(status, "Invalid source or target PixelMap.");
        } else if (status == Media::ERR_IMAGE_INVALID_PARAMETER) {
            ImageTaiheUtils::ThrowExceptionError(status, "Unsupported PixelMap format.");
        } else if (status == Media::ERR_IMAGE_READ_PIXELMAP_FAILED) {
            ImageTaiheUtils::ThrowExceptionError(status, "Failed to read source or target PixelMap data.");
        } else if (status == Media::ERR_IMAGE_DATA_UNSUPPORT) {
            ImageTaiheUtils::ThrowExceptionError(status, "Unsupported pixel format of source or target PixelMap.");
        } else if (status != Media::SUCCESS) {
            ImageTaiheUtils::ThrowExceptionError(status, "Failed to convert alpha format.");
        }
    } else {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY,
            "Target PixelMap is not editable.");
    }
}

void CreatePremultipliedPixelMapSync(weak::PixelMap src, weak::PixelMap dst)
{
    ConvertPixelMapAlphaFormat(src, dst, true);
}

void CreateUnpremultipliedPixelMapSync(weak::PixelMap src, weak::PixelMap dst)
{
    ConvertPixelMapAlphaFormat(src, dst, false);
}

PixelMapImpl::PixelMapImpl() {}

PixelMapImpl::PixelMapImpl(array_view<uint8_t> const& pixels, InitializationOptions const& etsOptions)
{
    Media::InitializationOptions options;
    ParseInitializationOptions(etsOptions, options);
    if (Media::ImageUtils::Is10Bit(options.pixelFormat)) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_UNSUPPORTED_DATA_FORMAT,
            "10-bit pixel formats are not supported.");
        return;
    }

    auto [pixelMap, errCode] = Media::PixelMap::CreateFromPixels(pixels.data(), pixels.size(), options);
    nativePixelMap_ = std::move(pixelMap);

    if (errCode == Media::ERR_IMAGE_INVALID_PARAMETER) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: Invalid input values, "
            "or buffer size not matching the expected size for the given dimensions and pixel format.");
    } else if (errCode == Media::ERR_IMAGE_DATA_ABNORMAL) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: Input values are invalid or out of range causing internal configuration error.");
    } else if (errCode == Media::ERR_IMAGE_MALLOC_ABNORMAL) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_MEMORY_ALLOC_FAILED,
            "Failed to allocate memory. Image size may be too large or the system may be out of memory.");
    } else if (errCode != Media::SUCCESS || nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_CREATE_PIXELMAP_FAILED,
            "Failed to create PixelMap from pixels data.");
    }
}

PixelMapImpl::PixelMapImpl(array_view<uint8_t> const& colors, InitializationOptions const& etsOptions,
    AllocatorType const& allocatorType)
{
    Media::InitializationOptions options;
    ParseInitializationOptions(etsOptions, options);
    if (Is10BitYuvFormat(options.pixelFormat) || Is10BitYuvFormat(options.srcPixelFormat)) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORT_OPERATION,
            "10-bit YUV formats are not supported.");
        return;
    }
    if (!Media::ImageUtils::SetInitializationOptionAllocatorType(options, allocatorType.get_value())) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORT_OPERATION, "Unsupported allocator type.");
        return;
    }
#if defined(IS_EMULATOR)
    if (IsEmulatorUnsupportedDmaOptions(options)) {
        ThrowEmulatorUnsupport("createPixelMapUsingAllocatorSync");
        return;
    }
#endif

    Media::ImageInfo imageInfo;
    imageInfo.size = options.size;
    imageInfo.pixelFormat = options.srcPixelFormat;
    int32_t requiredBufferSize = Media::ImageUtils::GetByteCount(imageInfo);
    if (requiredBufferSize <= 0 || colors.size() < static_cast<size_t>(requiredBufferSize)) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORT_OPERATION,
            "Buffer size " + std::to_string(colors.size()) +
            " is less than required buffer size " + std::to_string(requiredBufferSize) + ".");
        return;
    }

    if (colors.size() > static_cast<size_t>(INT32_MAX)) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORT_OPERATION, "Pixel buffer is too large.");
        return;
    }
    nativePixelMap_ = Media::PixelMap::CreateForApi(reinterpret_cast<uint32_t*>(colors.data()),
        static_cast<uint32_t>(colors.size()), options);
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORT_OPERATION,
            "Failed to create PixelMap from buffer using allocator.");
    }
}

PixelMapImpl::PixelMapImpl(InitializationOptions const& etsOptions)
{
    Media::InitializationOptions options;
    ParseInitializationOptions(etsOptions, options);
    if (options.size.width <= 0 || options.size.height <= 0) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAM,
            "Invalid image size: Width and height must be positive.");
        return;
    }

    if (Media::ImageUtils::Is10Bit(options.pixelFormat)) {
        options.useDMA = true;
    }
    nativePixelMap_ = Media::PixelMap::Create(options);
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_MEMORY_ALLOC_FAILED,
            "Failed to allocate memory. Image size may be too large or the system may be out of memory.");
    }
}

PixelMapImpl::PixelMapImpl(InitializationOptions const& etsOptions, AllocatorType const& allocatorType)
{
    Media::InitializationOptions options;
    ParseInitializationOptions(etsOptions, options);
    if (!Media::ImageUtils::SetInitializationOptionAllocatorType(options, allocatorType.get_value())) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORT_OPERATION, "Unsupported allocator type.");
        return;
    }
#if defined(IS_EMULATOR)
    if (IsEmulatorUnsupportedDmaOptions(options)) {
        ThrowEmulatorUnsupport("createEmptyPixelMapUsingAllocatorSync");
        return;
    }
#endif

    nativePixelMap_ = Media::PixelMap::Create(options);
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORT_OPERATION,
            "Failed to create empty PixelMap using allocator.");
    }
}

PixelMapImpl::PixelMapImpl(std::shared_ptr<Media::PixelMap> pixelMap)
{
    nativePixelMap_ = std::move(pixelMap);
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::COMMON_ERR_INVALID_PARAMETER,
            "Failed to construct PixelMapImpl: The native PixelMap argument is null.");
    }
}

PixelMapImpl::PixelMapImpl(int64_t aniPtr)
{
    // The wrapper is owned by PixelMapTaiheAni::CreateEtsPixelMap; only copy the PixelMap reference here.
    Media::PixelMapTaiheAni* pixelMapAni = reinterpret_cast<Media::PixelMapTaiheAni*>(aniPtr);
    if (pixelMapAni == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::COMMON_ERR_INVALID_PARAMETER,
            "Failed to construct PixelMapImpl: The argument is null.");
        return;
    }

    nativePixelMap_ = pixelMapAni->nativePixelMap_;
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::COMMON_ERR_INVALID_PARAMETER,
            "Failed to construct PixelMapImpl: Native PixelMap from the argument is null.");
    }
}

PixelMapImpl::~PixelMapImpl()
{
    Release();
}

int64_t PixelMapImpl::GetImplPtr()
{
    return static_cast<int64_t>(reinterpret_cast<uintptr_t>(this));
}

std::shared_ptr<Media::PixelMap> PixelMapImpl::GetNativePtr()
{
    return nativePixelMap_;
}

std::shared_ptr<Media::PixelMap> PixelMapImpl::GetPixelMap(PixelMap etsPixelMap)
{
    if (!ImageTaiheUtils::IsValidPtr(etsPixelMap)) {
        IMAGE_LOGE("[%{public}s] etsPixelMap is invalid", __func__);
        return nullptr;
    }
    PixelMapImpl *pixelMapImpl = reinterpret_cast<PixelMapImpl *>(etsPixelMap->GetImplPtr());
    if (pixelMapImpl == nullptr) {
        IMAGE_LOGE("[%{public}s] pixelMapImpl is nullptr", __func__);
        return nullptr;
    }
    return pixelMapImpl->GetNativePtr();
}

PixelMap PixelMapImpl::CreatePixelMap(std::shared_ptr<Media::PixelMap> pixelMap)
{
    return make_holder<PixelMapImpl, PixelMap>(pixelMap);
}

ImageInfo PixelMapImpl::GetImageInfoAsync()
{
    return GetImageInfoSync();
}

ImageInfo PixelMapImpl::GetImageInfoPromise()
{
    return GetImageInfoSync();
}

ImageInfo PixelMapImpl::GetImageInfoSync()
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return MakeEmptyImageInfo();
    }

    Media::ImageInfo imageInfo;
    nativePixelMap_->GetImageInfo(imageInfo);
    ImageInfo result = ImageTaiheUtils::ToTaiheImageInfo(imageInfo, nativePixelMap_->IsHdr());
    result.density = imageInfo.baseDensity;
    result.stride = nativePixelMap_->GetRowStride();
    return result;
}

void PixelMapImpl::ReadAllPixelsToBuffer(array_view<uint8_t> dst)
{
    ReadAllPixelsToBufferImpl(dst);
}

void PixelMapImpl::ReadAllPixelsToBufferSync(array_view<uint8_t> dst)
{
    ReadAllPixelsToBufferImpl(dst);
}

void PixelMapImpl::ReadAllPixelsToBufferImpl(array_view<uint8_t> const& dst)
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_PIXELMAP_RELEASED, "The PixelMap has been released.");
        return;
    }

    uint32_t status = nativePixelMap_->ReadPixels(dst.size(), dst.data());
    if (status == Media::ERR_IMAGE_INVALID_PARAMETER) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: Buffer size is too small. It must match the PixelMap's total byte count.");
    } else if (status == Media::ERR_IMAGE_READ_PIXELMAP_FAILED) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_MEMORY_COPY_FAILED, "Failed to copy the pixel data.");
    } else if (status != Media::SUCCESS) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Failed to read the pixel data. (" + std::to_string(status) + ")");
    }
}

void PixelMapImpl::ReadPixelsToAreaWrapper(weak::PositionArea area, array_view<uint8_t> pixels)
{
    ReadPixelsToAreaWrapperImpl(area, pixels);
}

void PixelMapImpl::ReadPixelsToAreaSyncWrapper(weak::PositionArea area, array_view<uint8_t> pixels)
{
    ReadPixelsToAreaWrapperImpl(area, pixels);
}

// Parameter "pixels" is a reference of "area.pixels" from ArkTS
void PixelMapImpl::ReadPixelsToAreaWrapperImpl(weak::PositionArea const& area, array_view<uint8_t> const& pixels)
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_PIXELMAP_RELEASED, "The PixelMap has been released.");
        return;
    }
    if (!ImageTaiheUtils::IsValidPtr(area)) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAM, "Invalid PositionArea.");
        return;
    }

    ohos::multimedia::image::image::Region etsRegion = area->GetRegion();
    Media::Rect region = {etsRegion.x, etsRegion.y, etsRegion.size.width, etsRegion.size.height};

    uint32_t status = nativePixelMap_->ReadPixels(pixels.size(), area->GetOffset(), area->GetStride(), region,
        pixels.data());
    if (status == Media::ERR_IMAGE_INVALID_PARAMETER) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter. Ensure the offset, stride, and region are within range.");
    } else if (status == Media::ERR_IMAGE_READ_PIXELMAP_FAILED) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_MEMORY_COPY_FAILED,
            "Failed to copy the area pixel data.");
    } else if (status != Media::SUCCESS) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Failed to read the area pixel data. (" + std::to_string(status) + ")");
    }
}

void PixelMapImpl::WriteAllPixelsFromBuffer(array_view<uint8_t> src)
{
    WriteAllPixelsFromBufferImpl(src);
}

void PixelMapImpl::WriteAllPixelsFromBufferSync(array_view<uint8_t> src)
{
    WriteAllPixelsFromBufferImpl(src);
}

void PixelMapImpl::WriteAllPixelsFromBufferImpl(array_view<uint8_t> const& src)
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_PIXELMAP_RELEASED, "The PixelMap has been released.");
        return;
    }

    uint32_t status = nativePixelMap_->WritePixels(src.data(), src.size());
    if (status == Media::ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORT_OPERATION,
            "The PixelMap is not editable or is locked.");
    } else if (status == Media::ERR_IMAGE_INVALID_PARAMETER) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: Buffer size is too small. It must match the PixelMap's total byte count.");
    } else if (status == Media::ERR_IMAGE_WRITE_PIXELMAP_FAILED) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_MEMORY_COPY_FAILED, "Failed to copy the pixel data.");
    } else if (status != Media::SUCCESS) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Failed to write the pixel data. (" + std::to_string(status) + ")");
    }
}

void PixelMapImpl::WriteAllPixelsFromBufferWithSourcePixelFormat(array_view<uint8_t> src,
    PixelMapFormat sourcePixelFormat)
{
    WriteAllPixelsFromBufferWithSourcePixelFormatImpl(src, sourcePixelFormat);
}

void PixelMapImpl::WriteAllPixelsFromBufferSyncWithSourcePixelFormat(array_view<uint8_t> src,
    PixelMapFormat sourcePixelFormat)
{
    WriteAllPixelsFromBufferWithSourcePixelFormatImpl(src, sourcePixelFormat);
}

void PixelMapImpl::WriteAllPixelsFromBufferWithSourcePixelFormatImpl(array_view<uint8_t> const& src,
    PixelMapFormat const& sourcePixelFormat)
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_PIXELMAP_RELEASED, Media::WHY_PIXELMAP_RELEASED, true);
        return;
    }

    Media::PixelFormat srcFormat = ParsePixelFormat(sourcePixelFormat);
    if (!IsSupportedWriteSourceFormat(srcFormat)) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAM,
            "The source pixel format is not supported.", true);
        return;
    }
    uint32_t status = nativePixelMap_->WritePixels(src.data(), src.size(), srcFormat);
    if (status == Media::ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORT_OPERATION,
            "The PixelMap is not editable or is locked by the C API OH_PixelmapNative_AccessPixels().", true);
    } else if (status == Media::ERR_IMAGE_INVALID_PARAMETER) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAM,
            "Buffer size is too small or sourcePixelFormat is not supported.", true);
    } else if (status == Media::ERR_IMAGE_COLOR_CONVERT) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_UNSUPPORTED_CONVERSION,
            "Conversion from the source pixel format " + std::to_string(static_cast<int32_t>(srcFormat)) +
            " to the PixelMap pixel format " +
            std::to_string(static_cast<int32_t>(nativePixelMap_->GetPixelFormat())) + " is not supported.", true);
    } else if (status == Media::ERR_IMAGE_WRITE_PIXELMAP_FAILED) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_MEMORY_COPY_FAILED,
            "Failed to copy or convert the pixel data.", true);
    } else if (status != Media::SUCCESS) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Failed to write the pixel data. (" + std::to_string(status) + ")", true);
    }
}

void PixelMapImpl::WritePixelsFromArea(weak::PositionArea area)
{
    WritePixelsFromAreaImpl(area);
}

void PixelMapImpl::WritePixelsFromAreaSync(weak::PositionArea area)
{
    WritePixelsFromAreaImpl(area);
}

void PixelMapImpl::WritePixelsFromAreaImpl(weak::PositionArea const& area)
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_PIXELMAP_RELEASED, "The PixelMap has been released.");
        return;
    }
    if (!ImageTaiheUtils::IsValidPtr(area)) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAM, "Invalid PositionArea.");
        return;
    }

    ohos::multimedia::image::image::Region etsRegion = area->GetRegion();
    Media::Rect region = {etsRegion.x, etsRegion.y, etsRegion.size.width, etsRegion.size.height};
    array<uint8_t> etsPixels = area->GetPixels();

    uint32_t status = nativePixelMap_->WritePixels(etsPixels.data(), etsPixels.size(), area->GetOffset(),
        area->GetStride(), region);
    if (status == Media::ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORT_OPERATION,
            "The PixelMap is not editable or is locked.");
    } else if (status == Media::ERR_IMAGE_INVALID_PARAMETER) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter. Ensure the offset, stride, and region are within range.");
    } else if (status == Media::ERR_IMAGE_WRITE_PIXELMAP_FAILED) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_MEMORY_COPY_FAILED,
            "Failed to copy the area pixel data.");
    } else if (status != Media::SUCCESS) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Failed to write the area pixel data. (" + std::to_string(status) + ")");
    }
}

void PixelMapImpl::WritePixelsFromAreaWithSourcePixelFormat(weak::PositionArea area,
    PixelMapFormat sourcePixelFormat)
{
    WritePixelsFromAreaWithSourcePixelFormatImpl(area, sourcePixelFormat);
}

void PixelMapImpl::WritePixelsFromAreaSyncWithSourcePixelFormat(weak::PositionArea area,
    PixelMapFormat sourcePixelFormat)
{
    WritePixelsFromAreaWithSourcePixelFormatImpl(area, sourcePixelFormat);
}

void PixelMapImpl::WritePixelsFromAreaWithSourcePixelFormatImpl(weak::PositionArea const& area,
    PixelMapFormat const& sourcePixelFormat)
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_PIXELMAP_RELEASED, Media::WHY_PIXELMAP_RELEASED, true);
        return;
    }
    if (!ImageTaiheUtils::IsValidPtr(area)) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAM, "Invalid PositionArea.", true);
        return;
    }

    ohos::multimedia::image::image::Region etsRegion = area->GetRegion();
    Media::Rect region = {etsRegion.x, etsRegion.y, etsRegion.size.width, etsRegion.size.height};
    array<uint8_t> etsPixels = area->GetPixels();
    Media::PixelFormat srcFormat = ParsePixelFormat(sourcePixelFormat);
    if (!IsSupportedWriteSourceFormat(srcFormat)) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAM,
            "The source pixel format is not supported.", true);
        return;
    }
    Media::RWPixelsOptions opts{etsPixels.data(), static_cast<uint64_t>(etsPixels.size()),
        area->GetOffset(), area->GetStride(), region, srcFormat};
    uint32_t status = nativePixelMap_->WritePixelsWithSourceFormat(opts);
    if (status == Media::ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORT_OPERATION,
            "The PixelMap is not editable or is locked by the C API OH_PixelmapNative_AccessPixels().", true);
    } else if (status == Media::ERR_IMAGE_INVALID_PARAMETER) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAM,
            "Ensure the offset, stride, region, and sourcePixelFormat are valid.", true);
    } else if (status == Media::ERR_IMAGE_COLOR_CONVERT) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_UNSUPPORTED_CONVERSION,
            "Conversion from the source pixel format " + std::to_string(static_cast<int32_t>(srcFormat)) +
            " to the PixelMap pixel format " +
            std::to_string(static_cast<int32_t>(nativePixelMap_->GetPixelFormat())) + " is not supported.", true);
    } else if (status == Media::ERR_IMAGE_WRITE_PIXELMAP_FAILED) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_MEMORY_COPY_FAILED,
            "Failed to copy or convert the pixel data.", true);
    } else if (status != Media::SUCCESS) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Failed to write the area pixel data. (" + std::to_string(status) + ")", true);
    }
}

void PixelMapImpl::ReadPixelsToBufferAsync(array_view<uint8_t> dst)
{
    ReadPixelsToBufferSync(dst);
}

void PixelMapImpl::ReadPixelsToBufferPromise(array_view<uint8_t> dst)
{
    ReadPixelsToBufferSync(dst);
}

void PixelMapImpl::ReadPixelsToBufferSync(array_view<uint8_t> dst)
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return;
    }

    uint32_t status = nativePixelMap_->ReadPixels(dst.size(), dst.data());
    if (status != Media::SUCCESS) {
        IMAGE_LOGE("[%{public}s] Failed to read pixels (%{public}d)", __func__, status);
    }
}

void PixelMapImpl::ReadPixelsAsync(weak::PositionArea area)
{
    ReadPixelsSync(area);
}

void PixelMapImpl::ReadPixelsPromise(weak::PositionArea area)
{
    ReadPixelsSync(area);
}

void PixelMapImpl::ReadPixelsSync(weak::PositionArea area)
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return;
    }
    if (!ImageTaiheUtils::IsValidPtr(area)) {
        IMAGE_LOGE("[%{public}s] Invalid PositionArea", __func__);
        return;
    }

    ohos::multimedia::image::image::Region etsRegion = area->GetRegion();
    Media::Rect region = {etsRegion.x, etsRegion.y, etsRegion.size.width, etsRegion.size.height};
    array<uint8_t> etsPixels = area->GetPixels();
    uint32_t status = nativePixelMap_->ReadPixels(etsPixels.size(), area->GetOffset(), area->GetStride(), region,
        etsPixels.data());
    if (status == Media::SUCCESS) {
        area->SetPixels(etsPixels);
    } else {
        IMAGE_LOGE("[%{public}s] Failed to read pixels by region (%{public}d)", __func__, status);
    }
}

void PixelMapImpl::WriteBufferToPixelsAsync(array_view<uint8_t> src)
{
    WriteBufferToPixelsSync(src);
}

void PixelMapImpl::WriteBufferToPixelsPromise(array_view<uint8_t> src)
{
    WriteBufferToPixelsSync(src);
}

void PixelMapImpl::WriteBufferToPixelsSync(array_view<uint8_t> src)
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return;
    }

    uint32_t status = nativePixelMap_->WritePixels(src.data(), src.size());
    if (status != Media::SUCCESS) {
        IMAGE_LOGE("[%{public}s] Failed to write pixels (%{public}d)", __func__, status);
    }
}

void PixelMapImpl::WritePixelsAsync(weak::PositionArea area)
{
    WritePixelsSync(area);
}

void PixelMapImpl::WritePixelsPromise(weak::PositionArea area)
{
    WritePixelsSync(area);
}

void PixelMapImpl::WritePixelsSync(weak::PositionArea area)
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return;
    }
    if (!ImageTaiheUtils::IsValidPtr(area)) {
        IMAGE_LOGE("[%{public}s] Invalid PositionArea", __func__);
        return;
    }

    ohos::multimedia::image::image::Region etsRegion = area->GetRegion();
    Media::Rect region = {etsRegion.x, etsRegion.y, etsRegion.size.width, etsRegion.size.height};
    array<uint8_t> etsPixels = area->GetPixels();
    uint32_t status = nativePixelMap_->WritePixels(etsPixels.data(), etsPixels.size(), area->GetOffset(),
        area->GetStride(), region);
    if (status != Media::SUCCESS) {
        IMAGE_LOGE("[%{public}s] Failed to write pixels by region (%{public}d)", __func__, status);
    }
}

PixelMap PixelMapImpl::ExtractAlphaPixelMap()
{
    return ExtractAlphaPixelMapSync();
}

PixelMap PixelMapImpl::ExtractAlphaPixelMapSync()
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_PIXELMAP_RELEASED, "The PixelMap has been released.");
        return make_holder<PixelMapImpl, PixelMap>();
    }

    Media::InitializationOptions options;
    options.pixelFormat = nativePixelMap_->GetPixelFormat() == Media::PixelFormat::ALPHA_F16 ?
        Media::PixelFormat::ALPHA_F16 : Media::PixelFormat::ALPHA_U8;
    Media::Rect region;
    int32_t errCode = Media::SUCCESS;
    auto alphaPixelMap = Media::PixelMap::Create(*nativePixelMap_, region, options, errCode);
    if (errCode == Media::IMAGE_RESULT_FORMAT_CONVERT_FAILED) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_DATA_CONVERSION_FAILED,
            "Failed to convert the pixels: Pixel data may be corrupted.");
        return make_holder<PixelMapImpl, PixelMap>();
    } else if (errCode == Media::ERR_IMAGE_DECODE_FAILED) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_DATA_CONVERSION_FAILED,
            "Failed to convert the pixels: YUV formats are not supported.");
        return make_holder<PixelMapImpl, PixelMap>();
    } else if (errCode != Media::SUCCESS || alphaPixelMap == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_CREATE_PIXELMAP_FAILED,
            "Failed to extract the alpha channel. (" + std::to_string(errCode) + ")");
        return make_holder<PixelMapImpl, PixelMap>();
    }
    
    return make_holder<PixelMapImpl, PixelMap>(std::move(alphaPixelMap));
}

PixelMap PixelMapImpl::CreateAlphaPixelmapAsync()
{
    return CreateAlphaPixelmapSync();
}

PixelMap PixelMapImpl::CreateAlphaPixelmapPromise()
{
    return CreateAlphaPixelmapSync();
}

PixelMap PixelMapImpl::CreateAlphaPixelmapSync()
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERROR, "Native PixelMap has been released.");
        return make_holder<PixelMapImpl, PixelMap>();
    }

    Media::InitializationOptions options;
    options.pixelFormat = nativePixelMap_->GetPixelFormat() == Media::PixelFormat::ALPHA_F16 ?
        Media::PixelFormat::ALPHA_F16 : Media::PixelFormat::ALPHA_8;
    auto alphaPixelMap = Media::PixelMap::Create(*nativePixelMap_, options);
    return make_holder<PixelMapImpl, PixelMap>(std::move(alphaPixelMap));
}

int32_t PixelMapImpl::GetBytesNumberPerRow()
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return 0;
    }

    return nativePixelMap_->GetRowBytes();
}

int32_t PixelMapImpl::GetPixelBytesNumber()
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return 0;
    }

    return nativePixelMap_->GetByteCount();
}

int32_t PixelMapImpl::GetDensity()
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return 0;
    }

    return nativePixelMap_->GetBaseDensity();
}

static void HandleAffineTransformReturnStatus(uint32_t status, std::string transformType)
{
    if (status == Media::ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORT_OPERATION,
            "The PixelMap is locked. Release the lock before modifying the PixelMap.");
    } else if (status == Media::ERR_IMAGE_MALLOC_ABNORMAL) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_MEMORY_ALLOC_FAILED,
            "Failed to allocate memory. The resulting image size may be too large or the system may be out of memory.");
    } else if (status == Media::ERR_IMAGE_INVALID_PARAMETER) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter. Ensure the input values are within valid range.");
    } else if (status != Media::SUCCESS) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Failed to " + transformType + " the PixelMap. (" + std::to_string(status) + ")");
    }
}

void PixelMapImpl::ApplyScale(double x, double y, optional_view<AntiAliasingLevel> level)
{
    ApplyScaleSync(x, y, level);
}

void PixelMapImpl::ApplyScaleSync(double x, double y, optional_view<AntiAliasingLevel> level)
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_PIXELMAP_RELEASED, "The PixelMap has been released.");
        return;
    }

    uint32_t status = nativePixelMap_->Scale(static_cast<float>(x), static_cast<float>(y),
        level.has_value() ? Media::AntiAliasingOption(level->get_value()) : Media::AntiAliasingOption::NONE);
    HandleAffineTransformReturnStatus(status, "scale");
}

void PixelMapImpl::ScaleAsync(double x, double y)
{
    ScaleSync(x, y);
}

void PixelMapImpl::ScalePromise(double x, double y)
{
    ScaleSync(x, y);
}

void PixelMapImpl::ScaleSync(double x, double y)
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return;
    }

    nativePixelMap_->scale(static_cast<float>(x), static_cast<float>(y));
}

void PixelMapImpl::ScaleWithAntiAliasingPromise(double x, double y, AntiAliasingLevel level)
{
    ScaleWithAntiAliasingSync(x, y, level);
}

void PixelMapImpl::ScaleWithAntiAliasingSync(double x, double y, AntiAliasingLevel level)
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return;
    }

    nativePixelMap_->scale(static_cast<float>(x), static_cast<float>(y), Media::AntiAliasingOption(level.get_value()));
}

PixelMap PixelMapImpl::CreateScaledPixelMapPromise(double x, double y, optional_view<AntiAliasingLevel> level)
{
    return CreateScaledPixelMapSync(x, y, level);
}

PixelMap PixelMapImpl::CreateScaledPixelMapSync(double x, double y, optional_view<AntiAliasingLevel> level)
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_RESOURCE_UNAVAILABLE, "Native PixelMap has been released.");
        return make_holder<PixelMapImpl, PixelMap>();
    }

    Media::InitializationOptions opts;
    std::unique_ptr<Media::PixelMap> clonedPixelMap = Media::PixelMap::Create(*nativePixelMap_, opts);
    if (clonedPixelMap == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::COMMON_ERR_INVALID_PARAMETER, "Failed to clone PixelMap.");
        return make_holder<PixelMapImpl, PixelMap>();
    }

    if (level.has_value()) {
        clonedPixelMap->scale(static_cast<float>(x), static_cast<float>(y),
            Media::AntiAliasingOption(level->get_value()));
    } else {
        clonedPixelMap->scale(static_cast<float>(x), static_cast<float>(y));
    }
    return make_holder<PixelMapImpl, PixelMap>(std::move(clonedPixelMap));
}

PixelMap PixelMapImpl::ClonePromise()
{
    return CloneSync();
}

PixelMap PixelMapImpl::CloneSync()
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INIT_ABNORMAL, "Native PixelMap has been released.");
        return make_holder<PixelMapImpl, PixelMap>();
    }

    int32_t errorCode = Media::SUCCESS;
    auto clonedPixelMap = nativePixelMap_->Clone(errorCode);
    if (clonedPixelMap == nullptr) {
        if (errorCode == Media::ERR_IMAGE_INIT_ABNORMAL) {
            ImageTaiheUtils::ThrowExceptionError(errorCode, "Failed to initialize empty PixelMap.");
        } else if (errorCode == Media::ERR_IMAGE_MALLOC_ABNORMAL) {
            ImageTaiheUtils::ThrowExceptionError(errorCode, "Failed to copy PixelMap data.");
        } else if (errorCode == Media::ERR_IMAGE_DATA_UNSUPPORT) {
            ImageTaiheUtils::ThrowExceptionError(errorCode, "PixelMap type does not support clone.");
        } else if (errorCode == Media::ERR_IMAGE_TOO_LARGE) {
            ImageTaiheUtils::ThrowExceptionError(errorCode, "PixelMap size (bytes) out of range.");
        } else {
            ImageTaiheUtils::ThrowExceptionError(errorCode,
                "Failed to clone PixelMap. (" + std::to_string(errorCode) + ")");
        }
        return make_holder<PixelMapImpl, PixelMap>();
    }
    return make_holder<PixelMapImpl, PixelMap>(std::move(clonedPixelMap));
}

void PixelMapImpl::ApplyTranslate(double x, double y)
{
    ApplyTranslateSync(x, y);
}

void PixelMapImpl::ApplyTranslateSync(double x, double y)
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_PIXELMAP_RELEASED, "The PixelMap has been released.");
        return;
    }

    uint32_t status = nativePixelMap_->Translate(static_cast<float>(x), static_cast<float>(y));
    HandleAffineTransformReturnStatus(status, "translate");
}

void PixelMapImpl::TranslateAsync(double x, double y)
{
    TranslateSync(x, y);
}

void PixelMapImpl::TranslatePromise(double x, double y)
{
    TranslateSync(x, y);
}

void PixelMapImpl::TranslateSync(double x, double y)
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return;
    }

    nativePixelMap_->translate(static_cast<float>(x), static_cast<float>(y));
}

PixelMap PixelMapImpl::CreateCroppedAndScaledPixelMapPromise(ohos::multimedia::image::image::Region const& region,
    double x, double y, optional_view<AntiAliasingLevel> level)
{
    return CreateCroppedAndScaledPixelMapSync(region, x, y, level);
}

PixelMap PixelMapImpl::CreateCroppedAndScaledPixelMapSync(ohos::multimedia::image::image::Region const& region,
    double x, double y, optional_view<AntiAliasingLevel> level)
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORT_OPERATION,
            "Native PixelMap has been released.");
        return make_holder<PixelMapImpl, PixelMap>();
    }

    int32_t errorCode = Media::SUCCESS;
    auto clonedPixelMap = nativePixelMap_->Clone(errorCode);
    if (clonedPixelMap == nullptr) {
        if (errorCode == Media::ERR_IMAGE_INIT_ABNORMAL) {
            ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_MEMORY_ALLOC_FAILED,
                "Failed to initialize empty PixelMap.");
        } else if (errorCode == Media::ERR_IMAGE_MALLOC_ABNORMAL) {
            ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_MEMORY_ALLOC_FAILED, "Failed to copy PixelMap data.");
        } else if (errorCode == Media::ERR_IMAGE_DATA_UNSUPPORT) {
            ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORTED_MEMORY_FORMAT,
                "PixelMap type does not support clone.");
        } else if (errorCode == Media::ERR_IMAGE_TOO_LARGE) {
            ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_MEMORY_ALLOC_FAILED,
                "PixelMap size (bytes) out of range.");
        } else {
            ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_MEMORY_ALLOC_FAILED,
                "Failed to clone PixelMap. (" + std::to_string(errorCode) + ")");
        }
        return make_holder<PixelMapImpl, PixelMap>();
    }

    Media::Rect rect = {region.x, region.y, region.size.width, region.size.height};
    uint32_t status = clonedPixelMap->crop(rect);
    if (status != Media::SUCCESS) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_INVALID_REGION,
            "Failed to crop due to invalid region or properties. (" + std::to_string(status) + ")");
        return make_holder<PixelMapImpl, PixelMap>();
    }

    if (level.has_value()) {
        clonedPixelMap->scale(static_cast<float>(x), static_cast<float>(y),
            Media::AntiAliasingOption(level->get_value()));
    } else {
        clonedPixelMap->scale(static_cast<float>(x), static_cast<float>(y));
    }
    return make_holder<PixelMapImpl, PixelMap>(std::move(clonedPixelMap));
}

void PixelMapImpl::ApplyCrop(::ohos::multimedia::image::image::Region const& region)
{
    ApplyCropSync(region);
}

void PixelMapImpl::ApplyCropSync(::ohos::multimedia::image::image::Region const& region)
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_PIXELMAP_RELEASED, "The PixelMap has been released.");
        return;
    }

    Media::Rect rect = {region.x, region.y, region.size.width, region.size.height};

    uint32_t status = nativePixelMap_->Crop(rect);
    if (status == Media::ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORT_OPERATION,
            "The PixelMap is locked. Release the lock before modifying the PixelMap.");
    } else if (status == Media::ERR_IMAGE_INVALID_PARAMETER) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_INVALID_REGION,
            "The specified region is invalid or out of range.");
    } else if (status == Media::ERR_IMAGE_MALLOC_ABNORMAL) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_MEMORY_ALLOC_FAILED,
            "Failed to allocate memory. The system may be out of memory.");
    } else if (status != Media::SUCCESS) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Failed to crop the PixelMap. (" + std::to_string(status) + ")");
    }
}

void PixelMapImpl::CropAsync(ohos::multimedia::image::image::Region const& region)
{
    CropSync(region);
}

void PixelMapImpl::CropPromise(ohos::multimedia::image::image::Region const& region)
{
    CropSync(region);
}

void PixelMapImpl::CropSync(ohos::multimedia::image::image::Region const& region)
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return;
    }

    Media::Rect rect = {region.x, region.y, region.size.width, region.size.height};
    uint32_t status = nativePixelMap_->crop(rect);
    if (status != Media::SUCCESS) {
        ImageTaiheUtils::ThrowExceptionError(status,
            "Failed to crop due to invalid region or properties. (" + std::to_string(status) + ")");
    }
}

void PixelMapImpl::ApplyRotate(double angle)
{
    ApplyRotateSync(angle);
}

void PixelMapImpl::ApplyRotateSync(double angle)
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_PIXELMAP_RELEASED, "The PixelMap has been released.");
        return;
    }

    uint32_t status = nativePixelMap_->Rotate(static_cast<float>(angle));
    HandleAffineTransformReturnStatus(status, "rotate");
}

void PixelMapImpl::RotateAsync(double angle)
{
    RotateSync(angle);
}

void PixelMapImpl::RotatePromise(double angle)
{
    RotateSync(angle);
}

void PixelMapImpl::RotateSync(double angle)
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return;
    }

    nativePixelMap_->rotate(static_cast<float>(angle));
}

void PixelMapImpl::ApplyFlip(bool horizontal, bool vertical)
{
    ApplyFlipSync(horizontal, vertical);
}

void PixelMapImpl::ApplyFlipSync(bool horizontal, bool vertical)
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_PIXELMAP_RELEASED, "The PixelMap has been released.");
        return;
    }

    uint32_t status = nativePixelMap_->Flip(horizontal, vertical);
    HandleAffineTransformReturnStatus(status, "flip");
}

void PixelMapImpl::FlipAsync(bool horizontal, bool vertical)
{
    FlipSync(horizontal, vertical);
}

void PixelMapImpl::FlipPromise(bool horizontal, bool vertical)
{
    FlipSync(horizontal, vertical);
}

void PixelMapImpl::FlipSync(bool horizontal, bool vertical)
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return;
    }

    nativePixelMap_->flip(horizontal, vertical);
}

void PixelMapImpl::SetOpacity(double value)
{
    SetOpacitySync(value);
}

void PixelMapImpl::SetOpacitySync(double value)
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_PIXELMAP_RELEASED, "The PixelMap has been released.");
        return;
    }

    uint32_t status = nativePixelMap_->SetAlpha(static_cast<float>(value));
    if (status == Media::ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORT_OPERATION,
            "The PixelMap is locked. Release the lock before modifying the PixelMap.");
    } else if (status == Media::ERR_IMAGE_INVALID_PARAMETER) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAM,
            "The specified opacity value is out of range.");
    } else if (status == Media::ERR_IMAGE_DATA_UNSUPPORT) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_UNSUPPORTED_DATA_FORMAT,
            "The current alpha type is not supported.");
    } else if (status != Media::SUCCESS) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Failed to set the opacity. (" + std::to_string(status) + ")");
    }
}

void PixelMapImpl::OpacityAsync(double rate)
{
    OpacitySync(rate);
}

void PixelMapImpl::OpacityPromise(double rate)
{
    OpacitySync(rate);
}

void PixelMapImpl::OpacitySync(double rate)
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return;
    }

    uint32_t status = nativePixelMap_->SetAlpha(static_cast<float>(rate));
    if (status != Media::SUCCESS) {
        IMAGE_LOGE("[%{public}s] SetAlpha failed (%{public}d)", __func__, status);
    }
}

void PixelMapImpl::SetMemoryNameSync(string_view name)
{
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return;
    }

    uint32_t status = nativePixelMap_->SetMemoryName(std::string(name));
    if (status == Media::ERR_MEMORY_NOT_SUPPORT) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEMORY_NOT_SUPPORT, "Set memory name is not supported.");
    } else if (status == Media::COMMON_ERR_INVALID_PARAMETER) {
        ImageTaiheUtils::ThrowExceptionError(Media::COMMON_ERR_INVALID_PARAMETER,
            "Length of the memory name is out of range.");
    } else if (status != Media::SUCCESS) {
        ImageTaiheUtils::ThrowExceptionError(Media::COMMON_ERR_INVALID_PARAMETER, "Failed to set memory name. (" +
            std::to_string(status) + ")");
    }
#endif
}

void PixelMapImpl::SetTransferDetached(bool detached)
{
    IMAGE_LOGD("[%{public}s] This method is no longer useful or necessary", __func__);
}

static FormatType FormatTypeOf(Media::PixelFormat pixelForamt)
{
    switch (pixelForamt) {
        case Media::PixelFormat::ARGB_8888:
        case Media::PixelFormat::RGB_565:
        case Media::PixelFormat::RGBA_8888:
        case Media::PixelFormat::BGRA_8888:
        case Media::PixelFormat::RGB_888:
        case Media::PixelFormat::RGBA_F16:
        case Media::PixelFormat::RGBA_1010102:
            return FormatType::RGB;
        case Media::PixelFormat::NV21:
        case Media::PixelFormat::NV12:
        case Media::PixelFormat::YCBCR_P010:
        case Media::PixelFormat::YCRCB_P010:
            return FormatType::YUV;
        case Media::PixelFormat::ASTC_4x4:
            return FormatType::ASTC;
        default:
            return FormatType::UNKNOWN;
    }
}

void PixelMapImpl::ConvertPixelFormatPromise(PixelMapFormat targetPixelFormat)
{
    ConvertPixelFormatSync(targetPixelFormat);
}

void PixelMapImpl::ConvertPixelFormatSync(PixelMapFormat targetPixelFormat)
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return;
    }

    Media::PixelFormat srcFormat = nativePixelMap_->GetPixelFormat();
    Media::PixelFormat dstFormat = Media::PixelFormat(targetPixelFormat.get_value());
    if (FormatTypeOf(srcFormat) == FormatType::UNKNOWN || FormatTypeOf(dstFormat) == FormatType::UNKNOWN) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAMETER,
            "Source or target pixel format is not supported or invalid.");
        return;
    }

    uint32_t status = Media::ImageFormatConvert::ConvertImageFormat(nativePixelMap_, dstFormat);
    if (status == Media::SUCCESS) {
        Media::ImageUtils::FlushSurfaceBuffer(nativePixelMap_.get());
    } else if (status == Media::ERR_IMAGE_INVALID_PARAMETER) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAMETER, "Invalid input parameter or format.");
    } else if (status == Media::ERR_MEDIA_FORMAT_UNSUPPORT) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_FORMAT_UNSUPPORT, "Unsupported target pixel format.");
    } else if (status == Media::ERR_IMAGE_PIXELMAP_CREATE_FAILED) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_PIXELMAP_CREATE_FAILED, "Failed to create new PixelMap.");
    } else {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_EXIF_DECODE_FAILED, "Failed to convert pixel format. (" +
            std::to_string(status) + ")");
    }
}

uintptr_t PixelMapImpl::GetColorSpace()
{
#ifdef IMAGE_COLORSPACE_FLAG
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAMETER, "Native PixelMap has been released.");
        return 0;
    }

    auto grColorSpace = nativePixelMap_->InnerGetGrColorSpacePtr();
    if (grColorSpace == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_DATA_UNSUPPORT, "No color space in PixelMap.");
        return 0;
    }
    return reinterpret_cast<uintptr_t>(ColorManager::CreateAniColorSpaceObject(get_env(), grColorSpace));
#else
    ImageTaiheUtils::ThrowExceptionError(Media::ERR_INVALID_OPERATION, "Unsupported operation.");
    return 0;
#endif
}

void PixelMapImpl::SetColorSpace(uintptr_t colorSpace)
{
#ifdef IMAGE_COLORSPACE_FLAG
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAMETER, "Native PixelMap has been released.");
        return;
    }

    auto grColorSpace = ColorManager::GetColorSpaceByAniObject(get_env(), reinterpret_cast<ani_object>(colorSpace));
    if (grColorSpace == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAMETER, "Color space mismatch.");
        return;
    }
    nativePixelMap_->InnerSetColorSpace(*grColorSpace);
#else
    ImageTaiheUtils::ThrowExceptionError(Media::ERR_INVALID_OPERATION, "Unsupported operation.");
#endif
}

void PixelMapImpl::Marshalling(uintptr_t sequence)
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAMETER, "Native PixelMap has been released.");
        return;
    }

    MessageParcel* messageParcel = ImageTaiheUtils::UnwrapMessageParcel(sequence);
    if (messageParcel == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IPC,
            "Failed to marshal PixelMap to parcel. Native MessageParcel is nullptr.");
        return;
    }
    bool st = nativePixelMap_->Marshalling(*messageParcel);
    if (!st) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IPC, "Failed to marshal PixelMap to parcel.");
    }
}

PixelMap PixelMapImpl::UnmarshallingPromise(uintptr_t sequence)
{
    return UnmarshallingSync(sequence);
}

PixelMap PixelMapImpl::UnmarshallingSync(uintptr_t sequence)
{
    return Unmarshalling(sequence, true);
}

void PixelMapImpl::ToSdrPromise()
{
    ToSdrSync();
}

void PixelMapImpl::ToSdrSync()
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return;
    }
#if defined(IS_EMULATOR)
    // HDR to SDR conversion depends on VPE, which is not supported on emulator.
    ThrowEmulatorUnsupport("ToSdr");
    return;
#endif

    uint32_t status = nativePixelMap_->ToSdr();
    if (status != Media::SUCCESS) {
        if (status == Media::ERR_MEDIA_INVALID_OPERATION) {
            ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_INVALID_OPERATION, "The PixelMap is not HDR.");
        } else if (status == Media::IMAGE_RESULT_GET_SURFAC_FAILED) {
            ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_INVALID_OPERATION, "Failed to allocate new memory.");
        } else if (status == Media::ERR_RESOURCE_UNAVAILABLE) {
            ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_INVALID_OPERATION, "The PixelMap is not editable.");
        } else {
            ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_INVALID_OPERATION, "Internal error. (" +
                std::to_string(status) + ")");
        }
    }
}

static uint32_t ParseColorSpace(std::shared_ptr<OHOS::ColorManager::ColorSpace> &colorSpace,
    uintptr_t targetColorSpace)
{
#ifdef IMAGE_COLORSPACE_FLAG
    ani_object obj = reinterpret_cast<ani_object>(targetColorSpace);
    colorSpace = OHOS::ColorManager::GetColorSpaceByAniObject(get_env(), obj);
    if (colorSpace == nullptr) {
        return Media::ERR_IMAGE_INVALID_PARAMETER;
    }
    return Media::SUCCESS;
#else
    return Media::ERR_IMAGE_DATA_UNSUPPORT;
#endif
}

void PixelMapImpl::ApplyColorSpaceAsync(uintptr_t targetColorSpace)
{
    ApplyColorSpaceSync(targetColorSpace);
}

void PixelMapImpl::ApplyColorSpacePromise(uintptr_t targetColorSpace)
{
    ApplyColorSpaceSync(targetColorSpace);
}

void PixelMapImpl::ApplyColorSpaceSync(uintptr_t targetColorSpace)
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return;
    }

    std::shared_ptr<OHOS::ColorManager::ColorSpace> colorSpace;
    uint32_t status = ParseColorSpace(colorSpace, targetColorSpace);
    if (status != Media::SUCCESS) {
        ImageTaiheUtils::ThrowExceptionError(status, "Failed to parse the color space.");
        return;
    }
    if (colorSpace == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INIT_ABNORMAL, "Native ColorSpace is nullptr.");
        return;
    }

    status = nativePixelMap_->ApplyColorSpace(*colorSpace);
    if (status != Media::SUCCESS) {
        ImageTaiheUtils::ThrowExceptionError(status, "Failed to apply color space.");
        return;
    }
}

#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
static std::map<HdrMetadataType::key_t, HDI::Display::Graphic::Common::V1_0::CM_HDR_Metadata_Type> EtsMetadataMap = {
    {HdrMetadataType::key_t::NONE, HDI::Display::Graphic::Common::V1_0::CM_METADATA_NONE},
    {HdrMetadataType::key_t::BASE, HDI::Display::Graphic::Common::V1_0::CM_IMAGE_HDR_VIVID_DUAL},
    {HdrMetadataType::key_t::GAINMAP, HDI::Display::Graphic::Common::V1_0::CM_METADATA_NONE},
    {HdrMetadataType::key_t::ALTERNATE, HDI::Display::Graphic::Common::V1_0::CM_IMAGE_HDR_VIVID_SINGLE},
};

static std::map<HDI::Display::Graphic::Common::V1_0::CM_HDR_Metadata_Type, HdrMetadataType::key_t> MetadataEtsMap = {
    {HDI::Display::Graphic::Common::V1_0::CM_METADATA_NONE, HdrMetadataType::key_t::NONE},
    {HDI::Display::Graphic::Common::V1_0::CM_IMAGE_HDR_VIVID_DUAL, HdrMetadataType::key_t::BASE},
    {HDI::Display::Graphic::Common::V1_0::CM_IMAGE_HDR_VIVID_SINGLE, HdrMetadataType::key_t::ALTERNATE},
};

static HdrStaticMetadata BuildHdrStaticMetadata(
    HDI::Display::Graphic::Common::V1_0::HdrStaticMetadata const& srcStaticMetadata)
{
    HdrStaticMetadata dstMetadata{};
    dstMetadata.displayPrimariesX = {
        srcStaticMetadata.smpte2086.displayPrimaryRed.x,
        srcStaticMetadata.smpte2086.displayPrimaryGreen.x,
        srcStaticMetadata.smpte2086.displayPrimaryBlue.x
    };
    dstMetadata.displayPrimariesY = {
        srcStaticMetadata.smpte2086.displayPrimaryRed.y,
        srcStaticMetadata.smpte2086.displayPrimaryGreen.y,
        srcStaticMetadata.smpte2086.displayPrimaryBlue.y
    };
    dstMetadata.whitePointX = srcStaticMetadata.smpte2086.whitePoint.x;
    dstMetadata.whitePointY = srcStaticMetadata.smpte2086.whitePoint.y;
    dstMetadata.maxLuminance = srcStaticMetadata.smpte2086.maxLuminance;
    dstMetadata.minLuminance = srcStaticMetadata.smpte2086.minLuminance;
    dstMetadata.maxContentLightLevel = srcStaticMetadata.cta861.maxContentLightLevel;
    dstMetadata.maxFrameAverageLightLevel = srcStaticMetadata.cta861.maxFrameAverageLightLevel;
    return dstMetadata;
}

static bool ParseHdrStaticMetadata(HdrStaticMetadata const& srcStaticMetadata,
    HDI::Display::Graphic::Common::V1_0::HdrStaticMetadata &dstMetadata)
{
    if (srcStaticMetadata.displayPrimariesX.size() < METADATA_CHANNEL_COUNT ||
        srcStaticMetadata.displayPrimariesY.size() < METADATA_CHANNEL_COUNT) {
        IMAGE_LOGE("[%{public}s] Invalid HDR primary metadata array length, displayPrimariesX: %{public}zu, "
            "displayPrimariesY: %{public}zu, expected at least 3",
            __func__, srcStaticMetadata.displayPrimariesX.size(), srcStaticMetadata.displayPrimariesY.size());
        return false;
    }

    dstMetadata.smpte2086.displayPrimaryRed.x = srcStaticMetadata.displayPrimariesX[METADATA_RED_INDEX];
    dstMetadata.smpte2086.displayPrimaryGreen.x = srcStaticMetadata.displayPrimariesX[METADATA_GREEN_INDEX];
    dstMetadata.smpte2086.displayPrimaryBlue.x = srcStaticMetadata.displayPrimariesX[METADATA_BLUE_INDEX];
    dstMetadata.smpte2086.displayPrimaryRed.y = srcStaticMetadata.displayPrimariesY[METADATA_RED_INDEX];
    dstMetadata.smpte2086.displayPrimaryGreen.y = srcStaticMetadata.displayPrimariesY[METADATA_GREEN_INDEX];
    dstMetadata.smpte2086.displayPrimaryBlue.y = srcStaticMetadata.displayPrimariesY[METADATA_BLUE_INDEX];
    dstMetadata.smpte2086.whitePoint.x = srcStaticMetadata.whitePointX;
    dstMetadata.smpte2086.whitePoint.y = srcStaticMetadata.whitePointY;
    dstMetadata.smpte2086.maxLuminance = srcStaticMetadata.maxLuminance;
    dstMetadata.smpte2086.minLuminance = srcStaticMetadata.minLuminance;
    dstMetadata.cta861.maxContentLightLevel = srcStaticMetadata.maxContentLightLevel;
    dstMetadata.cta861.maxFrameAverageLightLevel = srcStaticMetadata.maxFrameAverageLightLevel;
    return true;
}

static HdrGainmapMetadata BuildHdrGainmapMetadata(Media::HDRVividExtendMetadata const& srcGainmapMetadata)
{
    HdrGainmapMetadata dstMetadata{};
    dstMetadata.writerVersion = static_cast<int32_t>(srcGainmapMetadata.metaISO.writeVersion);
    dstMetadata.miniVersion = static_cast<int32_t>(srcGainmapMetadata.metaISO.miniVersion);
    dstMetadata.gainmapChannelCount = static_cast<int32_t>(srcGainmapMetadata.metaISO.gainmapChannelNum);
    dstMetadata.useBaseColorFlag = static_cast<bool>(srcGainmapMetadata.metaISO.useBaseColorFlag);
    dstMetadata.baseHeadroom = srcGainmapMetadata.metaISO.baseHeadroom;
    dstMetadata.alternateHeadroom = srcGainmapMetadata.metaISO.alternateHeadroom;
    dstMetadata.channels = array<GainmapChannel>::make(METADATA_CHANNEL_COUNT);
    for (uint32_t i = 0; i < METADATA_CHANNEL_COUNT; ++i) {
        dstMetadata.channels[i] = {
            srcGainmapMetadata.metaISO.enhanceClippedThreholdMaxGainmap[i],
            srcGainmapMetadata.metaISO.enhanceClippedThreholdMinGainmap[i],
            srcGainmapMetadata.metaISO.enhanceMappingGamma[i],
            srcGainmapMetadata.metaISO.enhanceMappingBaselineOffset[i],
            srcGainmapMetadata.metaISO.enhanceMappingAlternateOffset[i]
        };
    }
    return dstMetadata;
}

static bool ParseHdrGainmapMetadata(HdrGainmapMetadata const& srcGainmapMetadata,
    Media::HDRVividExtendMetadata &dstMetadata)
{
    if (srcGainmapMetadata.channels.size() < METADATA_CHANNEL_COUNT) {
        IMAGE_LOGE("[%{public}s] Invalid gainmap channel count: %{public}zu, expected at least 3",
            __func__, srcGainmapMetadata.channels.size());
        return false;
    }

    dstMetadata.metaISO.writeVersion = static_cast<unsigned short>(srcGainmapMetadata.writerVersion);
    dstMetadata.metaISO.miniVersion = static_cast<unsigned short>(srcGainmapMetadata.miniVersion);
    dstMetadata.metaISO.gainmapChannelNum = static_cast<unsigned char>(srcGainmapMetadata.gainmapChannelCount);
    dstMetadata.metaISO.useBaseColorFlag = static_cast<unsigned char>(srcGainmapMetadata.useBaseColorFlag);
    dstMetadata.metaISO.baseHeadroom = srcGainmapMetadata.baseHeadroom;
    dstMetadata.metaISO.alternateHeadroom = srcGainmapMetadata.alternateHeadroom;
    for (uint32_t i = 0; i < METADATA_CHANNEL_COUNT; ++i) {
        dstMetadata.metaISO.enhanceClippedThreholdMaxGainmap[i] = srcGainmapMetadata.channels[i].gainmapMax;
        dstMetadata.metaISO.enhanceClippedThreholdMinGainmap[i] = srcGainmapMetadata.channels[i].gainmapMin;
        dstMetadata.metaISO.enhanceMappingGamma[i] = srcGainmapMetadata.channels[i].gamma;
        dstMetadata.metaISO.enhanceMappingBaselineOffset[i] = srcGainmapMetadata.channels[i].baseOffset;
        dstMetadata.metaISO.enhanceMappingAlternateOffset[i] = srcGainmapMetadata.channels[i].alternateOffset;
    }
    return true;
}

static bool GetMetadataType(sptr<SurfaceBuffer> const& surfaceBuffer, HdrMetadataValue &metadataValue)
{
    HDI::Display::Graphic::Common::V1_0::CM_HDR_Metadata_Type type;
    Media::VpeUtils::GetSbMetadataType(surfaceBuffer, type);
    if (MetadataEtsMap.find(type) != MetadataEtsMap.end()) {
        std::vector<uint8_t> gainmapDataVec;
        if (type == HDI::Display::Graphic::Common::V1_0::CM_HDR_Metadata_Type::CM_METADATA_NONE &&
            Media::VpeUtils::GetSbDynamicMetadata(surfaceBuffer, gainmapDataVec) &&
            gainmapDataVec.size() == sizeof(Media::HDRVividExtendMetadata)) {
            metadataValue = HdrMetadataValue::make_hdrMetadataType(HdrMetadataType::key_t::GAINMAP);
        } else {
            metadataValue = HdrMetadataValue::make_hdrMetadataType(MetadataEtsMap[type]);
        }
        return true;
    } else {
        IMAGE_LOGE("[%{public}s] GetMetadataType failed", __func__);
        return false;
    }
}

static bool SetMetadataType(sptr<SurfaceBuffer> &surfaceBuffer, HdrMetadataValue const& metadataValue)
{
    if (!metadataValue.holds_hdrMetadataType()) {
        IMAGE_LOGE("[%{public}s] Key and value types are inconsistent", __func__);
        return false;
    }

    HdrMetadataType metadataType = metadataValue.get_hdrMetadataType_ref();
    if (EtsMetadataMap.find(metadataType.get_key()) != EtsMetadataMap.end()) {
        Media::VpeUtils::SetSbMetadataType(surfaceBuffer, EtsMetadataMap[metadataType.get_key()]);
        return true;
    } else {
        IMAGE_LOGE("[%{public}s] SetMetadataType failed", __func__);
        return false;
    }
}

static bool GetStaticMetadata(sptr<SurfaceBuffer> const& surfaceBuffer, HdrMetadataValue &metadataValue)
{
    HDI::Display::Graphic::Common::V1_0::HdrStaticMetadata staticMetadata;
    uint32_t vecSize = sizeof(HDI::Display::Graphic::Common::V1_0::HdrStaticMetadata);
    std::vector<uint8_t> staticDataVec;
    if (!Media::VpeUtils::GetSbStaticMetadata(surfaceBuffer, staticDataVec) || staticDataVec.size() != vecSize) {
        IMAGE_LOGE("[%{public}s] GetSbStaticMetadata failed", __func__);
        return false;
    }
    if (memcpy_s(&staticMetadata, vecSize, staticDataVec.data(), staticDataVec.size()) != EOK) {
        IMAGE_LOGE("[%{public}s] memcpy failed", __func__);
        return false;
    }
    metadataValue = HdrMetadataValue::make_hdrStaticMetadata(BuildHdrStaticMetadata(staticMetadata));
    return true;
}

static bool SetStaticMetadata(sptr<SurfaceBuffer> &surfaceBuffer, HdrMetadataValue const& metadataValue)
{
    if (!metadataValue.holds_hdrStaticMetadata()) {
        IMAGE_LOGE("[%{public}s] Key and value types are inconsistent", __func__);
        return false;
    }

    HDI::Display::Graphic::Common::V1_0::HdrStaticMetadata staticMetadata{};
    if (!ParseHdrStaticMetadata(metadataValue.get_hdrStaticMetadata_ref(), staticMetadata)) {
        return false;
    }
    uint32_t vecSize = sizeof(HDI::Display::Graphic::Common::V1_0::HdrStaticMetadata);
    std::vector<uint8_t> staticDataVec(vecSize);
    if (memcpy_s(staticDataVec.data(), vecSize, &staticMetadata, vecSize) != EOK) {
        IMAGE_LOGE("[%{public}s] memcpy failed", __func__);
        return false;
    }
    if (!Media::VpeUtils::SetSbStaticMetadata(surfaceBuffer, staticDataVec)) {
        IMAGE_LOGE("[%{public}s] SetSbStaticMetadata failed", __func__);
        return false;
    }
    return true;
}

static bool GetDynamicMetadata(sptr<SurfaceBuffer> const& surfaceBuffer, HdrMetadataValue &metadataValue)
{
    std::vector<uint8_t> dynamicDataVec;
    if (Media::VpeUtils::GetSbDynamicMetadata(surfaceBuffer, dynamicDataVec) && dynamicDataVec.size() > 0) {
        array<uint8_t> dataArr(dynamicDataVec);
        metadataValue = HdrMetadataValue::make_arrayBuffer(dataArr);
        return true;
    } else {
        IMAGE_LOGE("[%{public}s] GetSbDynamicMetadata failed", __func__);
        return false;
    }
}

static bool SetDynamicMetadata(sptr<SurfaceBuffer> &surfaceBuffer, HdrMetadataValue const& metadataValue)
{
    if (!metadataValue.holds_arrayBuffer()) {
        IMAGE_LOGE("[%{public}s] Key and value types are inconsistent", __func__);
        return false;
    }

    std::vector<uint8_t> dynamicDataVec;
    array<uint8_t> metadataArr = metadataValue.get_arrayBuffer_ref();
    dynamicDataVec.resize(metadataArr.size());
    if (memcpy_s(dynamicDataVec.data(), dynamicDataVec.size(), metadataArr.data(), metadataArr.size()) != EOK) {
        IMAGE_LOGE("[%{public}s] memcpy failed", __func__);
        return false;
    }
    if (!Media::VpeUtils::SetSbDynamicMetadata(surfaceBuffer, dynamicDataVec)) {
        IMAGE_LOGE("[%{public}s] SetSbDynamicMetadata failed", __func__);
        return false;
    }
    return true;
}

static bool GetGainmapMetadata(sptr<SurfaceBuffer> const& surfaceBuffer, HdrMetadataValue &metadataValue)
{
    std::vector<uint8_t> gainmapDataVec;
    if (Media::VpeUtils::GetSbDynamicMetadata(surfaceBuffer, gainmapDataVec) &&
        gainmapDataVec.size() == sizeof(Media::HDRVividExtendMetadata)) {
        Media::HDRVividExtendMetadata &gainmapMetadata =
            *(reinterpret_cast<Media::HDRVividExtendMetadata*>(gainmapDataVec.data()));
        metadataValue = HdrMetadataValue::make_hdrGainmapMetadata(BuildHdrGainmapMetadata(gainmapMetadata));
        return true;
    } else {
        IMAGE_LOGE("[%{public}s] GetSbDynamicMetadata failed", __func__);
        return false;
    }
}

static bool SetGainmapMetadata(sptr<SurfaceBuffer> &surfaceBuffer, Media::PixelMap &pixelMap,
    HdrMetadataValue const& metadataValue)
{
    if (!metadataValue.holds_hdrGainmapMetadata()) {
        IMAGE_LOGE("[%{public}s] Key and value types are inconsistent", __func__);
        return false;
    }

    uint32_t vecSize = sizeof(Media::HDRVividExtendMetadata);
    std::vector<uint8_t> gainmapDataVec(vecSize);
    Media::HDRVividExtendMetadata extendMetadata;
#ifdef IMAGE_COLORSPACE_FLAG
    ColorManager::ColorSpace colorSpace = pixelMap.InnerGetGrColorSpace();
    uint16_t primary = Media::ColorUtils::ConvertToCMColor(colorSpace.GetColorSpaceName());
#else
    uint16_t primary = 0;
#endif
    extendMetadata.baseColorMeta.baseColorPrimary = primary;

    HdrGainmapMetadata gainmapMetadata = metadataValue.get_hdrGainmapMetadata_ref();
    extendMetadata.gainmapColorMeta.combineColorPrimary =
        gainmapMetadata.useBaseColorFlag ? primary : static_cast<uint8_t>(Media::CM_BT2020_HLG_FULL);
    extendMetadata.gainmapColorMeta.enhanceDataColorModel =
        gainmapMetadata.useBaseColorFlag ? primary : static_cast<uint8_t>(Media::CM_BT2020_HLG_FULL);
    extendMetadata.gainmapColorMeta.alternateColorPrimary = static_cast<uint8_t>(Media::CM_BT2020_HLG_FULL);

    if (!ParseHdrGainmapMetadata(gainmapMetadata, extendMetadata)) {
        return false;
    }
    
    if (memcpy_s(gainmapDataVec.data(), vecSize, &extendMetadata, vecSize) != EOK) {
        IMAGE_LOGE("[%{public}s] memcpy failed", __func__);
        return false;
    }
    if (!Media::VpeUtils::SetSbDynamicMetadata(surfaceBuffer, gainmapDataVec)) {
        IMAGE_LOGE("[%{public}s] SetSbDynamicMetadata failed", __func__);
        return false;
    }
    return true;
}

HdrMetadataValue PixelMapImpl::GetMetadata(HdrMetadataKey key)
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::COMMON_ERR_INVALID_PARAMETER, "Native PixelMap has been released.");
        return HdrMetadataValue::make_hdrMetadataType(HdrMetadataType::key_t::NONE);
    }
#if defined(IS_EMULATOR)
    // HDR metadata is carried by the DMA buffer through VPE, which is not supported on emulator.
    ThrowEmulatorUnsupport("GetMetadata");
    return HdrMetadataValue::make_hdrMetadataType(HdrMetadataType::key_t::NONE);
#endif
    if (nativePixelMap_->GetAllocatorType() != Media::AllocatorType::DMA_ALLOC ||
        nativePixelMap_->IsUseDefaultDmaNopadding()) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_DMA_NOT_EXIST, "PixelMap memory type is not DMA memory.");
        return HdrMetadataValue::make_hdrMetadataType(HdrMetadataType::key_t::NONE);
    }

    bool success = false;
    HdrMetadataValue metadataValue = HdrMetadataValue::make_hdrMetadataType(HdrMetadataType::key_t::NONE);
    sptr<SurfaceBuffer> surfaceBuffer(reinterpret_cast<SurfaceBuffer*>(nativePixelMap_->GetFd()));
    if (surfaceBuffer == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::COMMON_ERR_INVALID_PARAMETER,
            "Surface buffer of the PixelMap is missing.");
        return HdrMetadataValue::make_hdrMetadataType(HdrMetadataType::key_t::NONE);
    }
    switch (key.get_key()) {
        case HdrMetadataKey::key_t::HDR_METADATA_TYPE:
            success = GetMetadataType(surfaceBuffer, metadataValue);
            break;
        case HdrMetadataKey::key_t::HDR_STATIC_METADATA:
            success = GetStaticMetadata(surfaceBuffer, metadataValue);
            break;
        case HdrMetadataKey::key_t::HDR_DYNAMIC_METADATA:
            success = GetDynamicMetadata(surfaceBuffer, metadataValue);
            break;
        case HdrMetadataKey::key_t::HDR_GAINMAP_METADATA:
            success = GetGainmapMetadata(surfaceBuffer, metadataValue);
            break;
        default:
            success = false;
    }

    if (!success) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEMORY_COPY_FAILED, "Failed to get metadata.");
        return HdrMetadataValue::make_hdrMetadataType(HdrMetadataType::key_t::NONE);
    }
    return metadataValue;
}

void PixelMapImpl::SetMetadataPromise(HdrMetadataKey key, HdrMetadataValue const& value)
{
    SetMetadataSync(key, value);
}

void PixelMapImpl::SetMetadataSync(HdrMetadataKey key, HdrMetadataValue const& value)
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAMETER, "Native PixelMap has been released.");
        return;
    }
#if defined(IS_EMULATOR)
    // HDR metadata is carried by the DMA buffer through VPE, which is not supported on emulator.
    ThrowEmulatorUnsupport("SetMetadata");
    return;
#endif
    if (nativePixelMap_->GetAllocatorType() != Media::AllocatorType::DMA_ALLOC ||
        nativePixelMap_->IsUseDefaultDmaNopadding()) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_DMA_NOT_EXIST, "PixelMap memory type is not DMA memory.");
        return;
    }

    bool success = false;
    sptr<SurfaceBuffer> surfaceBuffer(reinterpret_cast<SurfaceBuffer*>(nativePixelMap_->GetFd()));
    if (surfaceBuffer == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_INVALID_PARAMETER,
            "Surface buffer of the PixelMap is missing.");
        return;
    }
    switch (key.get_key()) {
        case HdrMetadataKey::key_t::HDR_METADATA_TYPE:
            success = SetMetadataType(surfaceBuffer, value);
            break;
        case HdrMetadataKey::key_t::HDR_STATIC_METADATA:
            success = SetStaticMetadata(surfaceBuffer, value);
            break;
        case HdrMetadataKey::key_t::HDR_DYNAMIC_METADATA:
            success = SetDynamicMetadata(surfaceBuffer, value);
            break;
        case HdrMetadataKey::key_t::HDR_GAINMAP_METADATA:
            success = SetGainmapMetadata(surfaceBuffer, *nativePixelMap_, value);
            break;
        default:
            success = false;
    }

    if (!success) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEMORY_COPY_FAILED, "Failed to set metadata.");
    }
}
#else
HdrMetadataValue PixelMapImpl::GetMetadata(HdrMetadataKey key)
{
    return HdrMetadataValue::make_hdrMetadataType(HdrMetadataType::key_t::NONE);
}

void PixelMapImpl::SetMetadataSync(HdrMetadataKey key, HdrMetadataValue const& value)
{
    return;
}
#endif

void PixelMapImpl::ReleaseAsync()
{
    ReleaseSync();
}

void PixelMapImpl::ReleasePromise()
{
    ReleaseSync();
}

void PixelMapImpl::ReleaseSync()
{
    if (nativePixelMap_ != nullptr) {
        if (!nativePixelMap_->IsModifiable()) {
            ImageTaiheUtils::ThrowExceptionError(Media::ERROR, "Unable to release the PixelMap "
                "because it's locked or unmodifiable.");
        } else {
            IMAGE_LOGD("[%{public}s] Releasing PixelMap with ID: %{public}d", __func__, nativePixelMap_->GetUniqueId());
            nativePixelMap_.reset();
        }
    }
}

bool PixelMapImpl::IsReleased()
{
    return nativePixelMap_ == nullptr;
}

int32_t PixelMapImpl::GetUniqueId()
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORT_OPERATION,
            "Native PixelMap has been released.");
        return 0;
    }

    return static_cast<int32_t>(nativePixelMap_->GetUniqueId());
}

bool PixelMapImpl::GetIsEditable()
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return false;
    }

    return nativePixelMap_->IsEditable();
}

bool PixelMapImpl::GetIsStrideAlignment()
{
    if (nativePixelMap_ == nullptr) {
        IMAGE_LOGE("[%{public}s] Native PixelMap is nullptr", __func__);
        return false;
    }

    return nativePixelMap_->IsStrideAlignment();
}

void PixelMapImpl::SetCaptureId(int32_t captureId)
{
    captureId_ = captureId;
}

int32_t PixelMapImpl::GetCaptureId()
{
    return captureId_;
}

void PixelMapImpl::SetTimestamp(int64_t timestamp)
{
    timestamp_ = timestamp;
}

int64_t PixelMapImpl::GetTimestamp()
{
    return timestamp_;
}

bool PixelMapImpl::Is10BitYuvFormat(Media::PixelFormat format)
{
    return format == Media::PixelFormat::YCBCR_P010 || format == Media::PixelFormat::YCRCB_P010;
}

void PixelMapImpl::Release()
{
    if (nativePixelMap_ != nullptr) {
        IMAGE_LOGD("[%{public}s] Releasing PixelMap with ID: %{public}d", __func__, nativePixelMap_->GetUniqueId());
        nativePixelMap_.reset();
    }
}

namespace {
enum class PurgeableOperation { PIN, UNPIN, DISABLE };

// Shared entry of Pin/Unpin/Disable. Reports the same BusinessError codes as the NAPI binding:
// unsupported (ordinary or disabled PixelMap, feature off, rebuild reentry) -> 7600201,
// otherwise 7600307 for Pin/Disable and 7600308 for Unpin. Disable succeeds on ordinary PixelMaps.
void ExecutePurgeableOperation(std::shared_ptr<OHOS::Media::PixelMap> const& nativePixelMap, PurgeableOperation operation)
{
    if (nativePixelMap == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_PIXELMAP_RELEASED, "The PixelMap has been released.");
        return;
    }
#ifdef IMAGE_PURGEABLE_PIXELMAP
    bool unsupported = false;
    bool success = false;
    int32_t failedCode = Media::ERR_IMAGE_PURGEABLE_PIN_FAILED;
    switch (operation) {
        case PurgeableOperation::DISABLE:
            success = nativePixelMap->DisablePurgeable(unsupported);
            break;
        case PurgeableOperation::PIN:
            success = nativePixelMap->PinPurgeableMemory(unsupported);
            break;
        case PurgeableOperation::UNPIN:
        default:
            success = nativePixelMap->UnpinPurgeableMemory(unsupported);
            failedCode = Media::ERR_IMAGE_PURGEABLE_UNPIN_FAILED;
            break;
    }
    if (!success) {
        int32_t errCode = unsupported ? Media::ERR_MEDIA_UNSUPPORT_OPERATION : failedCode;
        IMAGE_LOGE("[%{public}s] Purgeable operation failed, operation:%{public}d, unsupported:%{public}d", __func__,
            static_cast<int32_t>(operation), static_cast<int32_t>(unsupported));
        ImageTaiheUtils::ThrowExceptionError(errCode, Media::ImageErrorConvert::GetPurgeableErrorMessage(errCode));
    }
#else
    if (operation != PurgeableOperation::DISABLE) {
        IMAGE_LOGE("[%{public}s] Purgeable PixelMap feature is disabled, operation:%{public}d", __func__,
            static_cast<int32_t>(operation));
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_MEDIA_UNSUPPORT_OPERATION,
            Media::ImageErrorConvert::GetPurgeableErrorMessage(Media::ERR_MEDIA_UNSUPPORT_OPERATION));
    }
#endif
}
} // namespace

bool PixelMapImpl::IsPurgeable()
{
    if (nativePixelMap_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_PIXELMAP_RELEASED, "The PixelMap has been released.");
        return false;
    }
    bool associated = false;
#ifdef IMAGE_PURGEABLE_PIXELMAP
    if (!nativePixelMap_->GetPurgeableStatus(associated)) {
        IMAGE_LOGE("[%{public}s] Failed to query purgeable status of PixelMap %{public}u", __func__,
            nativePixelMap_->GetUniqueId());
        ImageTaiheUtils::ThrowExceptionError(Media::ERR_IMAGE_PURGEABLE_QUERY_FAILED,
            Media::ImageErrorConvert::GetPurgeableErrorMessage(Media::ERR_IMAGE_PURGEABLE_QUERY_FAILED));
        return false;
    }
#endif
    return associated;
}

void PixelMapImpl::PinPurgeableMemory()
{
    ExecutePurgeableOperation(nativePixelMap_, PurgeableOperation::PIN);
}

void PixelMapImpl::UnpinPurgeableMemory()
{
    ExecutePurgeableOperation(nativePixelMap_, PurgeableOperation::UNPIN);
}

void PixelMapImpl::DisablePurgeable()
{
    ExecutePurgeableOperation(nativePixelMap_, PurgeableOperation::DISABLE);
}

} // namespace ANI::Image

TH_EXPORT_CPP_API_CreatePixelMapFromPixels(ANI::Image::CreatePixelMapFromPixels);
TH_EXPORT_CPP_API_CreatePixelMapFromPixelsSync(ANI::Image::CreatePixelMapFromPixels);
TH_EXPORT_CPP_API_CreateEmptyPixelMap(ANI::Image::CreateEmptyPixelMap);
TH_EXPORT_CPP_API_CreatePixelMapAsync(ANI::Image::CreatePixelMapSync);
TH_EXPORT_CPP_API_CreatePixelMapPromise(ANI::Image::CreatePixelMapSync);
TH_EXPORT_CPP_API_CreatePixelMapSync(ANI::Image::CreatePixelMapSync);
TH_EXPORT_CPP_API_CreateEmptyPixelMapSync(ANI::Image::CreateEmptyPixelMapSync);
TH_EXPORT_CPP_API_CreatePixelMapUsingAllocatorPromise(ANI::Image::CreatePixelMapUsingAllocatorSync);
TH_EXPORT_CPP_API_CreatePixelMapUsingAllocatorSync(ANI::Image::CreatePixelMapUsingAllocatorSync);
TH_EXPORT_CPP_API_CreateEmptyPixelMapUsingAllocatorSync(ANI::Image::CreateEmptyPixelMapUsingAllocatorSync);
TH_EXPORT_CPP_API_CreatePixelMapByPtr(ANI::Image::CreatePixelMapByPtr);
TH_EXPORT_CPP_API_CreatePixelMapFromSurfaceByIdPromise(ANI::Image::CreatePixelMapFromSurfaceByIdSync);
TH_EXPORT_CPP_API_CreatePixelMapFromSurfaceByIdSync(ANI::Image::CreatePixelMapFromSurfaceByIdSync);
TH_EXPORT_CPP_API_CreatePixelMapFromSurfaceByIdAndRegionPromise(ANI::Image::CreatePixelMapFromSurfaceByIdAndRegionSync);
TH_EXPORT_CPP_API_CreatePixelMapFromSurfaceByIdAndRegionSync(ANI::Image::CreatePixelMapFromSurfaceByIdAndRegionSync);
TH_EXPORT_CPP_API_CreatePixelMapFromSurfaceWithTransformationPromise(
    ANI::Image::CreatePixelMapFromSurfaceWithTransformationSync);
TH_EXPORT_CPP_API_CreatePixelMapFromSurfaceWithTransformationSync(
    ANI::Image::CreatePixelMapFromSurfaceWithTransformationSync);
TH_EXPORT_CPP_API_CreatePixelMapFromParcel(ANI::Image::CreatePixelMapFromParcel);
TH_EXPORT_CPP_API_CreatePremultipliedPixelMapAsync(ANI::Image::CreatePremultipliedPixelMapSync);
TH_EXPORT_CPP_API_CreatePremultipliedPixelMapPromise(ANI::Image::CreatePremultipliedPixelMapSync);
TH_EXPORT_CPP_API_CreatePremultipliedPixelMapSync(ANI::Image::CreatePremultipliedPixelMapSync);
TH_EXPORT_CPP_API_CreateUnpremultipliedPixelMapAsync(ANI::Image::CreateUnpremultipliedPixelMapSync);
TH_EXPORT_CPP_API_CreateUnpremultipliedPixelMapPromise(ANI::Image::CreateUnpremultipliedPixelMapSync);
TH_EXPORT_CPP_API_CreateUnpremultipliedPixelMapSync(ANI::Image::CreateUnpremultipliedPixelMapSync);
