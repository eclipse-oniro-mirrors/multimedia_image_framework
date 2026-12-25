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

#include "image_common.h"
#include "image_animation_encoder.h"
#include "image_error_convert.h"
#include "image_log.h"
#include "image_packer.h"
#include "image_packer_taihe.h"

#include <new>
#include "image_source_taihe.h"
#include "image_taihe_utils.h"
#include "image_trace.h"
#include "image_utils.h"
#include "picture_taihe.h"
#include "pixel_map_taihe.h"
#include "media_errors.h"
#include "securec.h"

using namespace ANI::Image;

namespace {
    constexpr int32_t INVALID_FD = -1;
    constexpr int32_t SIZE_256 = 256;
    constexpr int32_t SIZE_512 = 512;
    constexpr int32_t SIZE_1024 = 1024;
    constexpr int32_t SIZE_1440 = 1440;
    constexpr int32_t SIZE_1920 = 1920;
    constexpr int64_t FILE_SIZE_300K = 300 * 1024;
    constexpr int64_t FILE_SIZE_1M = 1 * 1024 * 1024;
    constexpr int64_t FILE_SIZE_4M = 4 * 1024 * 1024;
    constexpr int64_t FILE_SIZE_10M = 10 * 1024 * 1024;
}

namespace ANI::Image {
const uint8_t BYTE_FULL = 0xFF;
const int32_t SIZE = 100;
const int32_t DEFAULT_ANIMATION_FRAME_DURATION = 100;
const int32_t TYPE_IMAGE_SOURCE = 1;
const int32_t TYPE_PIXEL_MAP = 2;
const int32_t TYPE_PICTURE = 3;
const int32_t TYPE_ARRAY = 4;
const int64_t DEFAULT_BUFFER_SIZE = 25 * 1024 * 1024; // 25M is the maximum default packedSize
const int MASK_3 = 0x3;
const int MASK_16 = 0xffff;

struct ImagePackerTaiheContext {
    OHOS::Media::PackOption packOption;
    std::shared_ptr<OHOS::Media::ImagePacker> rImagePacker;
    std::shared_ptr<OHOS::Media::ImageSource> rImageSource;
    std::shared_ptr<OHOS::Media::PixelMap> rPixelMap;
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    std::shared_ptr<OHOS::Media::Picture> rPicture;
#endif
    std::shared_ptr<std::vector<std::shared_ptr<OHOS::Media::PixelMap>>> rPixelMaps;
    std::unique_ptr<uint8_t[]> resultBuffer;
    std::unique_ptr<uint8_t[]> inputBuffer;
    OHOS::Media::PixelBufferInfo pixelBufferInfo;
    OHOS::Media::PackingOptionsForTiff tiffOptions;
    int32_t packType = TYPE_IMAGE_SOURCE;
    int64_t resultBufferSize = 0;
    int64_t packedSize = 0;
    int fd = INVALID_FD;
    bool needReturnErrorCode = true;
    uint32_t frameCount;
};

ImagePackerImpl::ImagePackerImpl() : nativeImagePacker_(nullptr) {}

ImagePackerImpl::ImagePackerImpl(std::shared_ptr<OHOS::Media::ImagePacker> imagePacker)
{
    nativeImagePacker_ = imagePacker;
}

ImagePackerImpl::~ImagePackerImpl()
{
    ReleaseSync();
}

int64_t ImagePackerImpl::GetImplPtr()
{
    return static_cast<int64_t>(reinterpret_cast<uintptr_t>(this));
}

std::shared_ptr<OHOS::Media::ImagePacker> ImagePackerImpl::GetNativeImagePacker()
{
    return nativeImagePacker_;
}

static int64_t GetDefaultBufferSize(int32_t width, int32_t height)
{
    if (width <= SIZE_256 && height <= SIZE_256) {
        return FILE_SIZE_300K;
    }
    if (width <= SIZE_512 && height <= SIZE_512) {
        return FILE_SIZE_1M;
    }
    if (width <= SIZE_1024 && height <= SIZE_1024) {
        return FILE_SIZE_4M;
    }
    if (width <= SIZE_1440 && height <= SIZE_1920) {
        return FILE_SIZE_10M;
    }
    return DEFAULT_BUFFER_SIZE;
}

static int64_t GetDefaultBufferSize(std::unique_ptr<ImagePackerTaiheContext> &context)
{
    if (context == nullptr) {
        return DEFAULT_BUFFER_SIZE;
    }
    OHOS::Media::ImageInfo imageInfo {};
    if (context->packType == TYPE_IMAGE_SOURCE) {
        if (context->rImageSource == nullptr) {
            return DEFAULT_BUFFER_SIZE;
        }
        context->rImageSource->GetImageInfo(imageInfo);
    } else if (context->packType == TYPE_PIXEL_MAP) {
        if (context->rPixelMap == nullptr) {
            return DEFAULT_BUFFER_SIZE;
        }
        context->rPixelMap->GetImageInfo(imageInfo);
    }
    if (imageInfo.size.width <= 0 || imageInfo.size.height <= 0) {
        return DEFAULT_BUFFER_SIZE;
    }
    return GetDefaultBufferSize(imageInfo.size.width, imageInfo.size.height);
}

static OHOS::Media::EncodeDynamicRange ParseDynamicRange(PackingOption const& options)
{
    uint32_t tmpNumber = 0;
    if (!options.desiredDynamicRange.has_value()) {
        return OHOS::Media::EncodeDynamicRange::SDR;
    } else {
        tmpNumber = static_cast<uint32_t>(options.desiredDynamicRange->get_value());
    }
    if (tmpNumber <= static_cast<uint32_t>(OHOS::Media::EncodeDynamicRange::SDR)) {
        return OHOS::Media::EncodeDynamicRange(tmpNumber);
    }
    return OHOS::Media::EncodeDynamicRange::SDR;
}

static bool ParseNeedsPackProperties(PackingOption const& options)
{
    if (!options.needsPackProperties.has_value()) {
        IMAGE_LOGD("No needsPackProperties in pack option");
        return false;
    }
    return options.needsPackProperties.value();
}

static int64_t ParseBufferSize(std::unique_ptr<ImagePackerTaiheContext> &context, PackingOption const& options)
{
    int64_t defaultSize = GetDefaultBufferSize(context);
    if (!options.bufferSize.has_value()) {
        IMAGE_LOGI("No bufferSize, Using default");
        return defaultSize;
    }
    int64_t tmpNumber = options.bufferSize.value();
    IMAGE_LOGD("BufferSize is %{public}" PRId64, tmpNumber);
    if (tmpNumber < 0 || tmpNumber > INT32_MAX) {
        IMAGE_LOGE("BufferSize %{public}" PRId64 " out of range, using default", tmpNumber);
        return defaultSize;
    }
    return tmpNumber;
}

static bool HandlePixelMapList(std::unique_ptr<ImagePackerTaiheContext>& context)
{
    if (context->frameCount == 0) {
        IMAGE_LOGE("Parameter input error, invalid frameCount");
        return false;
    }
    if (context->rPixelMaps == nullptr || context->rPixelMaps->empty()) {
        IMAGE_LOGE("Parameter input error, pixelmaplist is empty");
        return false;
    }
    uint32_t pixelMapListLength = context->rPixelMaps->size();
    if (pixelMapListLength > context->frameCount) {
        for (uint32_t i = pixelMapListLength; i > context->frameCount; i--) {
            context->rPixelMaps->pop_back();
        }
    } else if (pixelMapListLength < context->frameCount) {
        for (uint32_t i = pixelMapListLength; i < context->frameCount; i++) {
            context->rPixelMaps->push_back((*context->rPixelMaps)[pixelMapListLength - 1]);
        }
    }
    return true;
}

static bool ParsePackOptionOfDelayTimes(std::unique_ptr<ImagePackerTaiheContext>& context,
    PackingOptionsForSequence const& options)
{
    int32_t num = 0;
    uint32_t len = options.delayTimeList.size();
    if (len == 0 && context->frameCount > 0) {
        IMAGE_LOGE("Invalid delayTimeList, empty");
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        num = options.delayTimeList[i];
        if (num <= 0 || num > MASK_16) {
            IMAGE_LOGE("Invalid delayTime, out of range");
            return false;
        }
        context->packOption.delayTimes.push_back(static_cast<uint16_t>(num) & static_cast<uint16_t>(MASK_16));
    }
    if (len < context->frameCount) {
        for (uint32_t i = len; i < context->frameCount; i++) {
            context->packOption.delayTimes.push_back(static_cast<uint16_t>(num) & static_cast<uint16_t>(MASK_16));
        }
    }
    return true;
}

static bool ParsePackOptionOfFrameCount(std::unique_ptr<ImagePackerTaiheContext>& context,
    PackingOptionsForSequence const& options)
{
    constexpr uint32_t MAX_FRAME_COUNT = 10000;
    if (options.frameCount == 0 || options.frameCount > MAX_FRAME_COUNT) {
        IMAGE_LOGE("Invalid frameCount: %{public}u", options.frameCount);
        return false;
    }
    context->frameCount = options.frameCount;
    if (!HandlePixelMapList(context)) {
        return false;
    }
    return ParsePackOptionOfDelayTimes(context, options);
}

static bool ParsePackOptionOfDisposalTypes(std::unique_ptr<ImagePackerTaiheContext>& context,
    PackingOptionsForSequence const& options, OHOS::Media::PackOption* opts)
{
    if (options.disposalTypes.has_value()) {
        int32_t num;
        uint32_t len = options.disposalTypes.value().size();
        for (size_t i = 0; i < len; i++) {
            num = options.disposalTypes.value()[i];
            if (num < 0 || num > MASK_3) {
                IMAGE_LOGE("Invalid disposalTypes, out of range");
                return false;
            }
            opts->disposalTypes.push_back(static_cast<uint8_t>(num) & static_cast<uint8_t>(MASK_3));
        }
    }
    return true;
}

static bool ParsePackOptionOfLoop(std::unique_ptr<ImagePackerTaiheContext>& context,
    PackingOptionsForSequence const& options)
{
    context->packOption.format = "image/gif";
    int32_t tmpNumber = 0;
    if (options.loopCount.has_value()) {
        tmpNumber = options.loopCount.value();
    } else {
        tmpNumber = 1;
    }
    if (tmpNumber < 0 || tmpNumber > MASK_16) {
        IMAGE_LOGE("Invalid loopCount");
        return false;
    }
    context->packOption.loop = static_cast<uint16_t>(tmpNumber) & static_cast<uint16_t>(MASK_16);
    return ParsePackOptionOfFrameCount(context, options);
}

static uint8_t ParsePackOptionOfQuality(PackingOption const& options)
{
    uint32_t tmpNumber = options.quality;
    if (tmpNumber > SIZE) {
        IMAGE_LOGE("Invalid quality");
        return BYTE_FULL;
    } else {
        return static_cast<uint8_t>(tmpNumber & 0xff);
    }
}

static void ParsePackOptionOfSizeLimit(PackingOption const& options, OHOS::Media::PackOption& packOption)
{
    if (options.sizeLimit.has_value()) {
        packOption.sizeLimit.maxSize.width = options.sizeLimit.value().maxSize.width;
        packOption.sizeLimit.maxSize.height = options.sizeLimit.value().maxSize.height;
        int32_t level = static_cast<int32_t>(options.sizeLimit.value().level);
        packOption.sizeLimit.antiAliasingLevel = OHOS::Media::AntiAliasingOption(level);
    }
}

static OHOS::Media::PackingOptionsForTiff ParseTiffOptions(optional_view<PackingOptionsForTiff> options)
{
    OHOS::Media::PackingOptionsForTiff tiffOptions;
    if (options.has_value()) {
        const auto& opts = options.value();
        tiffOptions.compression = opts.compression.value_or(-1);
        tiffOptions.orientation = opts.orientation.value_or(Orientation::from_value(1)).get_value();
        tiffOptions.xResolution = static_cast<float>(opts.xResolution.value_or(0.0));
        tiffOptions.yResolution = static_cast<float>(opts.yResolution.value_or(0.0));
        tiffOptions.resolutionUnit = opts.resolutionUnit.value_or(0);
    }
    return tiffOptions;
}
static bool ParsePackOptions(PackingOption const& options, OHOS::Media::PackOption &packOption)
{
    packOption.format = std::string(options.format);
    packOption.quality = ParsePackOptionOfQuality(options);
    packOption.desiredDynamicRange = ParseDynamicRange(options);
    IMAGE_LOGI("ParsePackOptions format:[%{public}s]", packOption.format.c_str());
    packOption.needsPackProperties = ParseNeedsPackProperties(options);
    packOption.maxEmbedThumbnailDimension = options.maxEmbedThumbnailDimension.value_or(0);
    packOption.backgroundColor = options.backgroundColor.value_or(0);
    ParsePackOptionOfSizeLimit(options, packOption);
    packOption.needsPackGPS = options.needsPackGPS.value_or(true);
    packOption.needsPackXMP = options.needsPackXMP.value_or(false);
    if (options.auxiliaryPictureQualityMap.has_value()) {
        const auto& validAuxTypes = OHOS::Media::ImageUtils::GetAllAuxiliaryPictureType();
        for (const auto& [auxType, quality] : options.auxiliaryPictureQualityMap.value()) {
            auto innerType = static_cast<OHOS::Media::AuxiliaryPictureType>(static_cast<int32_t>(auxType));
            if (validAuxTypes.find(innerType) == validAuxTypes.end()) {
                IMAGE_LOGE("Unknown auxiliary picture type: %{public}d", static_cast<int32_t>(auxType));
                continue;
            }
            if (quality < 0 || quality > SIZE) {
                IMAGE_LOGE("Invalid auxiliaryPictureQualityMap for type %{public}d, quality %{public}d",
                    static_cast<int32_t>(auxType), quality);
                return false;
            }
            packOption.auxiliaryPictureQuality[innerType] = static_cast<uint8_t>(quality);
        }
    }
    if (OHOS::Media::ImageSystemProperties::IsSystemApp()) {
        packOption.c2paDataSize = options.c2paDataSize.value_or(0);
    }
    packOption.tiffPackingOption = ParseTiffOptions(options.tiffPackingOptions);
    return true;
}

static std::shared_ptr<OHOS::Media::ImageSource> GetImageSourceFromTaihe(int64_t source)
{
    ImageSourceImpl* imageSourceImpl = reinterpret_cast<ImageSourceImpl*>(source);
    if (imageSourceImpl == nullptr) {
        IMAGE_LOGE("GetImageSourceFromTaihe imageSourceImpl is nullptr");
        ImageTaiheUtils::ThrowExceptionError("Fail to unwrap imageSourceImpl.");
        return nullptr;
    }
    return imageSourceImpl->nativeImgSrc;
}

static std::shared_ptr<OHOS::Media::PixelMap> GetPixelMap(int64_t source)
{
    PixelMapImpl* pixelMapImpl = reinterpret_cast<PixelMapImpl*>(source);
    if (pixelMapImpl == nullptr) {
        IMAGE_LOGE("GetPixelMap pixelMapImpl is nullptr");
        ImageTaiheUtils::ThrowExceptionError("Fail to unwrap pixelMapImpl.");
        return nullptr;
    }
    return pixelMapImpl->GetNativePtr();
}

static std::shared_ptr<OHOS::Media::Picture> GetPicture(int64_t source)
{
    PictureImpl* pictureImpl = reinterpret_cast<PictureImpl*>(source);
    if (pictureImpl == nullptr) {
        IMAGE_LOGE("GetPicture pictureImpl is nullptr");
        ImageTaiheUtils::ThrowExceptionError("Fail to unwrap pictureImpl.");
        return nullptr;
    }
    return pictureImpl->GetNativePtr();
}

static std::shared_ptr<std::vector<std::shared_ptr<OHOS::Media::PixelMap>>> GetPixelMaps(
    array_view<PixelMap> pixelmapSequence)
{
    auto PixelMaps = std::make_shared<std::vector<std::shared_ptr<OHOS::Media::PixelMap>>>();
    for (uint32_t i = 0; i < pixelmapSequence.size(); ++i) {
        std::shared_ptr<OHOS::Media::PixelMap> pixelMap;
        if (ImageTaiheUtils::IsValidPtr<weak::PixelMap>(pixelmapSequence[i])) {
            pixelMap = GetPixelMap(pixelmapSequence[i]->GetImplPtr());
        }
        if (pixelMap == nullptr) {
            return nullptr;
        }
        PixelMaps->push_back(pixelMap);
    }
    return PixelMaps;
}

#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
bool SetPicture(std::unique_ptr<ImagePackerTaiheContext> &context)
{
    IMAGE_LOGD("ImagePacker set picture");
    if (context->rPicture == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(IMAGE_BAD_PARAMETER, "Picture is nullptr");
        return false;
    }
    context->rImagePacker->AddPicture(*(context->rPicture));
    return true;
}
#endif

bool SetArrayPixel(std::unique_ptr<ImagePackerTaiheContext> &context)
{
    IMAGE_LOGD("ImagePacker set pixelmap array");
    if (!context->rPixelMaps) {
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "PixelmapList is nullptr");
        return false;
    }
    for (auto &pixelMap : *context->rPixelMaps.get()) {
        context->rImagePacker->AddImage(*(pixelMap.get()));
    }
    return true;
}

// Keep the emulator-unsupported public error code, otherwise report the mapped code.
static int32_t MapPackingErrorCode(uint32_t innerCode, int32_t mappedCode)
{
    return innerCode == OHOS::Media::ERR_IMAGE_EMULATOR_UNSUPPORT ?
        static_cast<int32_t>(OHOS::Media::ERR_IMAGE_EMULATOR_UNSUPPORT) : mappedCode;
}

// Adds the ImageSource to the packer for TYPE_IMAGE_SOURCE. Returns false when the packing has to stop:
// on the emulator the source would need VPE compose to decode, which is reported with its own code.
// The packing session started by StartPacking() is then left as it is, like on the other early returns after
// it: no image reached the encoders, and they are released by the next StartPacking() or with the packer.
// FinalizePacking() would not release anything here, and ExtEncoder would even report it as an encode fault.
static bool AddImageSourceToPacker(std::unique_ptr<ImagePackerTaiheContext> &context)
{
    auto addRes = context->rImagePacker->AddImage(*(context->rImageSource));
    if (addRes != OHOS::Media::ERR_IMAGE_EMULATOR_UNSUPPORT) {
        return true;
    }
    // Decoding this HDR source needs VPE compose, which is unsupported on emulator.
    IMAGE_LOGE("AddImage is unsupported on emulator: ret=%{public}u.", addRes);
    ImageTaiheUtils::ThrowExceptionError(MapPackingErrorCode(addRes, addRes), "Capability not supported on emulator.");
    return false;
}

static bool FinalizePackToFile(std::unique_ptr<ImagePackerTaiheContext> &context)
{
    int64_t packedSize = 0;
    auto packRes = context->rImagePacker->FinalizePacking(packedSize);
    IMAGE_LOGD("packRes=%{public}d packedSize=%{public}" PRId64, packRes, packedSize);
    if (packRes == OHOS::Media::SUCCESS && packedSize > 0) {
        context->packedSize = packedSize;
        return true;
    } else {
        if (context->packType == TYPE_PICTURE) {
            int32_t pictureErrorCode = packRes == OHOS::Media::ERR_IMAGE_INVALID_PARAMETER ?
                IMAGE_BAD_PARAMETER : IMAGE_ENCODE_FAILED;
            ImageTaiheUtils::ThrowExceptionError(MapPackingErrorCode(packRes, pictureErrorCode),
                "PackToFile picture failed");
            IMAGE_LOGE("Packing picture failed.");
            // Return before the generic error below, otherwise it overwrites the TYPE_PICTURE specific code.
            return false;
        }
        ImageTaiheUtils::ThrowExceptionError(packRes, "PackedSize outside size");
        IMAGE_LOGE("Packing failed, packedSize outside size.");
        return false;
    }
}

static bool PackToFileExec(std::unique_ptr<ImagePackerTaiheContext> &context)
{
    if (context->rImagePacker == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::ERR_IMAGE_INVALID_PARAMETER, "ImagePacker is released");
        return false;
    }
    auto startRes = context->rImagePacker->StartPacking(context->fd, context->packOption);
    if (startRes != OHOS::Media::SUCCESS) {
        if (context->packType == TYPE_PICTURE) {
            ImageTaiheUtils::ThrowExceptionError(MapPackingErrorCode(startRes,
                startRes == OHOS::Media::ERR_IMAGE_INVALID_PARAMETER ? IMAGE_BAD_PARAMETER : IMAGE_ENCODE_FAILED),
                "PackToFile start packing failed");
            return false;
        }
        ImageTaiheUtils::ThrowExceptionError(startRes, "Start packing failed");
        return false;
    }
    if (context->packType == TYPE_IMAGE_SOURCE) {
        IMAGE_LOGI("ImagePacker set image source");
        if (!context->rImageSource) {
            ImageTaiheUtils::ThrowExceptionError(OHOS::Media::ERR_IMAGE_INVALID_PARAMETER, "ImageSource is nullptr");
            return false;
        }
        if (!AddImageSourceToPacker(context)) {
            return false;
        }
    } else if (context->packType == TYPE_PIXEL_MAP) {
        IMAGE_LOGD("ImagePacker set pixelmap");
        if (!context->rPixelMap) {
            ImageTaiheUtils::ThrowExceptionError(OHOS::Media::ERR_IMAGE_INVALID_PARAMETER, "Pixelmap is nullptr");
            return false;
        }
        context->rImagePacker->AddImage(*(context->rPixelMap));
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    } else if (context->packType == TYPE_PICTURE) {
        if (!SetPicture(context)) {
            return false;
        }
#endif
    } else if (context->packType == TYPE_ARRAY) {
        if (!SetArrayPixel(context)) {
            return false;
        }
    }
    return FinalizePackToFile(context);
}

static bool ParserPackToFileArguments(int32_t packType, int64_t source, int32_t fd, PackingOption const& options,
    std::unique_ptr<ImagePackerTaiheContext>& context)
{
    context->packType = packType;
    if (context->packType == TYPE_IMAGE_SOURCE) {
        context->rImageSource = GetImageSourceFromTaihe(source);
        if (context->rImageSource == nullptr) {
            ImageTaiheUtils::ThrowExceptionError(OHOS::Media::ERR_IMAGE_INVALID_PARAMETER, "ImageSource mismatch");
            return false;
        }
    } else if (context->packType == TYPE_PIXEL_MAP) {
        context->rPixelMap = GetPixelMap(source);
        if (context->rPixelMap == nullptr) {
            ImageTaiheUtils::ThrowExceptionError(OHOS::Media::ERR_IMAGE_INVALID_PARAMETER, "Pixelmap is released");
            return false;
        }
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    } else if (context->packType == TYPE_PICTURE) {
        context->rPicture = GetPicture(source);
        if (context->rPicture == nullptr) {
            ImageTaiheUtils::ThrowExceptionError(OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "Picture mismatch");
            return false;
        }
#endif
    }

    uint32_t errorCode = context->packType == TYPE_PICTURE ?
        IMAGE_BAD_PARAMETER : OHOS::Media::ERR_IMAGE_INVALID_PARAMETER;
    context->fd = fd;
    if (context->fd <= INVALID_FD) {
        ImageTaiheUtils::ThrowExceptionError(errorCode, "fd mismatch");
        return false;
    }
    if (!ParsePackOptions(options, context->packOption)) {
        ImageTaiheUtils::ThrowExceptionError(errorCode, "PackingOptions mismatch");
        return false;
    }
    return true;
}

static bool ParserPackToFileArgumentsArray(array_view<PixelMap> pixelmapSequence, int32_t fd,
    PackingOptionsForSequence const& options, std::unique_ptr<ImagePackerTaiheContext>& context)
{
    context->rPixelMaps = GetPixelMaps(pixelmapSequence);
    if (context->rPixelMaps == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "PixelMap mismatch");
        return false;
    }
    uint32_t errorCode = IMAGE_BAD_PARAMETER;
    context->fd = fd;
    if (context->fd <= INVALID_FD) {
        ImageTaiheUtils::ThrowExceptionError(errorCode, "fd mismatch");
        return false;
    }
    if (!ParsePackOptionOfLoop(context, options)) {
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "PackOptions mismatch");
        return false;
    }
    if (!ParsePackOptionOfDisposalTypes(context, options, &(context->packOption))) {
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "PackOptions mismatch");
        return false;
    }
    return true;
}

void ImagePackerImpl::PackToFile(int32_t packType, int64_t source, int32_t fd, PackingOption const& options)
{
    OHOS::Media::ImageTrace imageTrace("ImagePackerTaihe::PackToFile");

    std::unique_ptr<ImagePackerTaiheContext> context = std::make_unique<ImagePackerTaiheContext>();
    context->rImagePacker = nativeImagePacker_;
    if (!ParserPackToFileArguments(packType, source, fd, options, context)) {
        IMAGE_LOGE("ParserPackToFileArguments Failed");
        return;
    }

    ImageTaiheUtils::HicheckerReport();

    if (!PackToFileExec(context)) {
        IMAGE_LOGE("PackToFileExec Failed");
    }
}

void ImagePackerImpl::PackImageSourceToFileAsync(weak::ImageSource source, int32_t fd, PackingOption const& options)
{
    PackImageSourceToFileSync(source, fd, options);
}

void ImagePackerImpl::PackImageSourceToFilePromise(weak::ImageSource source, int32_t fd, PackingOption const& options)
{
    PackImageSourceToFileSync(source, fd, options);
}

void ImagePackerImpl::PackImageSourceToFileSync(weak::ImageSource source, int32_t fd, PackingOption const& options)
{
    if (!ImageTaiheUtils::IsValidPtr(source)) {
        ImageTaiheUtils::ThrowExceptionError("fail to unwrap taihe ImageSource");
        return;
    }
    PackToFile(TYPE_IMAGE_SOURCE, source->GetImplPtr(), fd, options);
}

void ImagePackerImpl::PackPixelMapToFileAsync(weak::PixelMap source, int32_t fd, PackingOption const& options)
{
    PackPixelMapToFileSync(source, fd, options);
}

void ImagePackerImpl::PackPixelMapToFilePromise(weak::PixelMap source, int32_t fd, PackingOption const& options)
{
    PackPixelMapToFileSync(source, fd, options);
}

void ImagePackerImpl::PackPixelMapToFileSync(weak::PixelMap source, int32_t fd, PackingOption const& options)
{
    if (!ImageTaiheUtils::IsValidPtr(source)) {
        ImageTaiheUtils::ThrowExceptionError("fail to unwrap taihe PixelMap");
        return;
    }
    PackToFile(TYPE_PIXEL_MAP, source->GetImplPtr(), fd, options);
}

void ImagePackerImpl::PackToFileFromPixelmapSequenceSync(array_view<PixelMap> pixelmapSequence, int32_t fd,
    PackingOptionsForSequence const& options)
{
    OHOS::Media::ImageTrace imageTrace("ImagePackerTaihe::PackImageSourceToFile");

    std::unique_ptr<ImagePackerTaiheContext> context = std::make_unique<ImagePackerTaiheContext>();
    context->rImagePacker = nativeImagePacker_;
    context->packType = TYPE_ARRAY;
    if (!ParserPackToFileArgumentsArray(pixelmapSequence, fd, options, context)) {
        IMAGE_LOGE("ParserPackToFileArguments Failed");
        return;
    }

    ImageTaiheUtils::HicheckerReport();

    if (!PackToFileExec(context)) {
        IMAGE_LOGE("PackToFileExec Failed");
    }
}

void ImagePackerImpl::PackPictureToFileSync(weak::Picture picture, int32_t fd, PackingOption const& options)
{
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    if (!ImageTaiheUtils::IsValidPtr(picture)) {
        ImageTaiheUtils::ThrowExceptionError("fail to unwrap taihe Picture");
        return;
    }
    PackToFile(TYPE_PICTURE, picture->GetImplPtr(), fd, options);
#endif
}

static bool CopyBufferForTaihe(void *srcData, size_t dataLength,
    std::unique_ptr<uint8_t[]> &destBuffer, uint8_t *&destData)
{
    if (dataLength == 0) {
        destData = nullptr;
        return true;
    }
    if (dataLength > SECUREC_MEM_MAX_LEN) {
        ImageTaiheUtils::ThrowExceptionError(IMAGE_PACKER_INVALID_PARAMETER, "fail to copy input data");
        return false;
    }

    destBuffer.reset(new (std::nothrow) uint8_t[dataLength]);
    if (destBuffer == nullptr) {
        IMAGE_LOGE("CopyBufferForTaihe: fail to allocate input buffer");
        ImageTaiheUtils::ThrowExceptionError(IMAGE_PACKER_INVALID_PARAMETER, "fail to allocate input buffer");
        return false;
    }

    if (memcpy_s(destBuffer.get(), dataLength, srcData, dataLength) != OHOS::Media::SUCCESS) {
        IMAGE_LOGE("CopyBufferForTaihe: fail to copy input data");
        ImageTaiheUtils::ThrowExceptionError(IMAGE_PACKER_INVALID_PARAMETER, "fail to copy input data");
        return false;
    }

    destData = destBuffer.get();
    return true;
}

static bool ParseTiffBufferInfo(BinaryBufferInfo const& bufferInfo,
    std::unique_ptr<ImagePackerTaiheContext> &context)
{
    context->pixelBufferInfo.width = bufferInfo.size.width;
    context->pixelBufferInfo.height = bufferInfo.size.height;
    context->pixelBufferInfo.dataSize = bufferInfo.data.size();
    if (!CopyBufferForTaihe(bufferInfo.data.data(), bufferInfo.data.size(),
        context->inputBuffer, context->pixelBufferInfo.data)) {
        return false;
    }
    if (bufferInfo.bytesPerRow.has_value()) {
        if (bufferInfo.bytesPerRow.value() < 0) {
            ImageTaiheUtils::ThrowExceptionError(IMAGE_PACKER_INVALID_PARAMETER, "bytesPerRow is negative");
            return false;
        }
        context->pixelBufferInfo.bytesPerRow = static_cast<uint32_t>(bufferInfo.bytesPerRow.value());
    }
    return true;
}

void ImagePackerImpl::PackBinaryImageToTiffFileSync(BinaryBufferInfo const& bufferInfo, int32_t fd,
    optional_view<PackingOptionsForTiff> options)
{
    OHOS::Media::ImageTrace imageTrace("ImagePackerTaihe::PackBinaryImageToTiffFile");

    // fd 0 is a valid descriptor (stdin, or a dup of a regular file); only negative values are invalid.
    if (fd < 0) {
        ImageTaiheUtils::ThrowExceptionError(IMAGE_PACKER_INVALID_PARAMETER, "invalid fd");
        return;
    }

    std::unique_ptr<ImagePackerTaiheContext> context = std::make_unique<ImagePackerTaiheContext>();
    context->rImagePacker = nativeImagePacker_;
    context->fd = fd;
    context->tiffOptions = ParseTiffOptions(options);
    if (!ParseTiffBufferInfo(bufferInfo, context)) {
        ImageTaiheUtils::ThrowExceptionError(IMAGE_PACKER_INVALID_PARAMETER, "Parse BinaryBufferInfo failed.");
        return;
    }

    ImageTaiheUtils::HicheckerReport();

    if (context->rImagePacker == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(IMAGE_PACKER_INVALID_PARAMETER, "ImagePacker is released");
        return;
    }
    uint32_t ret = context->rImagePacker->PackBinaryImageToTiffFile(context->pixelBufferInfo,
        context->fd, context->tiffOptions);
    if (ret != OHOS::Media::SUCCESS) {
        uint32_t errorCode = (ret == OHOS::Media::ERR_IMAGE_INVALID_PARAMETER) ?
            IMAGE_PACKER_INVALID_PARAMETER : IMAGE_ENCODE_FAILED;
        ImageTaiheUtils::ThrowExceptionError(errorCode, "PackBinaryImageToTiffFile failed");
        return;
    }
}

array<uint8_t> ImagePackerImpl::PackBinaryImageToTiffDataSync(BinaryBufferInfo const& bufferInfo,
    optional_view<PackingOptionsForTiff> options)
{
    OHOS::Media::ImageTrace imageTrace("ImagePackerTaihe::PackBinaryImageToTiffData");
    std::unique_ptr<ImagePackerTaiheContext> context = std::make_unique<ImagePackerTaiheContext>();
    context->rImagePacker = nativeImagePacker_;
    context->tiffOptions = ParseTiffOptions(options);
    if (!ParseTiffBufferInfo(bufferInfo, context)) {
        ImageTaiheUtils::ThrowExceptionError(IMAGE_PACKER_INVALID_PARAMETER, "Parse BinaryBufferInfo failed.");
        return array<uint8_t>(0);
    }
    uint32_t rowBytes = (context->pixelBufferInfo.bytesPerRow > 0) ?
                        context->pixelBufferInfo.bytesPerRow :
                        (context->pixelBufferInfo.width + 7) / 8;
    uint64_t imageDataSize = static_cast<uint64_t>(rowBytes) * context->pixelBufferInfo.height;
    constexpr uint32_t TIFF_METADATA_MARGIN = 4096;  // Margin for TIFF header/IFD/metadata
    if (imageDataSize > std::numeric_limits<uint32_t>::max() - TIFF_METADATA_MARGIN) {
        ImageTaiheUtils::ThrowExceptionError(IMAGE_PACKER_INVALID_PARAMETER, "Image size too large.");
        return array<uint8_t>(0);
    }
    uint32_t estimatedSize = static_cast<uint32_t>(imageDataSize) + TIFF_METADATA_MARGIN;
    context->resultBuffer.reset(new (std::nothrow) uint8_t[estimatedSize]);
    if (context->resultBuffer == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(IMAGE_PACKER_INVALID_PARAMETER, "Alloc TIFF buffer failed");
        return array<uint8_t>(0);
    }
    uint32_t outputSize = static_cast<uint32_t>(estimatedSize);
    ImageTaiheUtils::HicheckerReport();

    if (context->rImagePacker == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(IMAGE_PACKER_INVALID_PARAMETER, "ImagePacker is released");
        return array<uint8_t>(0);
    }
    uint32_t ret = context->rImagePacker->PackBinaryImageToTiffData(
        context->pixelBufferInfo, context->tiffOptions, context->resultBuffer.get(), outputSize);
    if (ret != OHOS::Media::SUCCESS) {
        uint32_t errorCode = (ret == OHOS::Media::ERR_IMAGE_INVALID_PARAMETER) ?
            IMAGE_PACKER_INVALID_PARAMETER : IMAGE_ENCODE_FAILED;
        ImageTaiheUtils::ThrowExceptionError(errorCode, "PackBinaryImageToTiffData failed.");
        return array<uint8_t>(0);
    }

    array<uint8_t> result(outputSize);
    std::copy(context->resultBuffer.get(), context->resultBuffer.get() + outputSize, result.data());
    return result;
}

static void ThrowPackingError(std::unique_ptr<ImagePackerTaiheContext> &ctx, int32_t errorCode, const std::string msg)
{
    if (ctx == nullptr) {
        ImageTaiheUtils::ThrowExceptionError("ImagePacker taihe context is nullptr");
        return;
    }
    if (ctx->needReturnErrorCode || errorCode == OHOS::Media::ERR_IMAGE_EMULATOR_UNSUPPORT) {
        ImageTaiheUtils::ThrowExceptionError(errorCode, msg);
    } else {
        ImageTaiheUtils::ThrowExceptionError(msg);
    }
}

static bool FinalizePacking(std::unique_ptr<ImagePackerTaiheContext> &context, int32_t innerEncodeErrorCode)
{
    int64_t packedSize = 0;
    auto packRes = context->rImagePacker->FinalizePacking(packedSize);
    IMAGE_LOGD("packedSize=%{public}" PRId64, packedSize);
    if (packRes == OHOS::Media::SUCCESS) {
        context->packedSize = packedSize;
        return true;
    } else if (packRes == OHOS::Media::ERR_IMAGE_EMULATOR_UNSUPPORT) {
        IMAGE_LOGE("Packing is unsupported on emulator: ret=%{public}u.", packRes);
        ThrowPackingError(context, MapPackingErrorCode(packRes, innerEncodeErrorCode),
            "Capability not supported on emulator.");
        return false;
    } else if (packedSize == context->resultBufferSize) {
        const std::string errorMsg = "The effective packingOptions.bufferSize (" +
            std::to_string(context->resultBufferSize) +
            " bytes) is insufficient. Set bufferSize to a value greater than the encoded image size.";
        if (context->packType == TYPE_PICTURE) {
            ThrowPackingError(context, IMAGE_ENCODE_FAILED, errorMsg);
        } else {
            ThrowPackingError(context, OHOS::Media::ERR_IMAGE_TOO_LARGE, errorMsg);
        }
        IMAGE_LOGE("packingOptions.bufferSize is insufficient: bufferSize=%{public}" PRId64
            " bytes; encoded output exceeds the buffer. Set bufferSize greater than the encoded image size.",
            context->resultBufferSize);
        return false;
    } else {
        IMAGE_LOGE("Packing failed: ret=%{public}u, packedSize=%{public}" PRId64 ", bufferSize=%{public}" PRId64 ".",
            packRes, packedSize, context->resultBufferSize);
        ThrowPackingError(context, packRes == OHOS::Media::ERR_IMAGE_INVALID_PARAMETER ?
            OHOS::Media::COMMON_ERR_INVALID_PARAMETER : innerEncodeErrorCode, "Packing failed");
        return false;
    }
}

static bool AllocatePackingBuffer(std::unique_ptr<ImagePackerTaiheContext> &context)
{
    IMAGE_LOGD("ImagePacker BufferSize %{public}" PRId64, context->resultBufferSize);
    constexpr int64_t MAX_PACK_BUFFER_SIZE = 1LL * 1024 * 1024 * 1024;
    int64_t allocSize = (context->resultBufferSize <= 0) ? GetDefaultBufferSize(context) : context->resultBufferSize;
    if (allocSize <= 0 || allocSize > MAX_PACK_BUFFER_SIZE) {
        ThrowPackingError(context, OHOS::Media::ERR_IMAGE_INVALID_PARAMETER,
            "ImagePacker bufferSize exceeds the allowed maximum");
        return false;
    }
    context->resultBuffer.reset(new (std::nothrow) uint8_t[static_cast<size_t>(allocSize)]);
    context->resultBufferSize = allocSize;
    if (context->resultBuffer == nullptr) {
        int32_t innerEncodeErrorCode = static_cast<int32_t>(
            context->packType == TYPE_PICTURE ? IMAGE_ENCODE_FAILED : OHOS::Media::ERR_IMAGE_ENCODE_FAILED);
        ThrowPackingError(context, innerEncodeErrorCode, "ImagePacker buffer alloc error");
        return false;
    }
    return true;
}

// The encode error reported when the framework gives no finer code.
static int32_t GetInnerEncodeErrorCode(const std::unique_ptr<ImagePackerTaiheContext> &context)
{
    return static_cast<int32_t>(
        context->packType == TYPE_PICTURE ? IMAGE_ENCODE_FAILED : OHOS::Media::ERR_IMAGE_ENCODE_FAILED);
}

static bool PackingExec(std::unique_ptr<ImagePackerTaiheContext> &context)
{
    if (context->rImagePacker == nullptr) {
        ThrowPackingError(context, OHOS::Media::ERR_IMAGE_INVALID_PARAMETER, "ImagePacker is released");
        return false;
    }
    if (!AllocatePackingBuffer(context)) {
        return false;
    }
    int32_t innerEncodeErrorCode = GetInnerEncodeErrorCode(context);
    auto startRes = context->rImagePacker->StartPacking(context->resultBuffer.get(),
    context->resultBufferSize, context->packOption);
    if (startRes != OHOS::Media::SUCCESS) {
        ThrowPackingError(context, MapPackingErrorCode(startRes, startRes == OHOS::Media::ERR_IMAGE_INVALID_PARAMETER ?
            OHOS::Media::COMMON_ERR_INVALID_PARAMETER : innerEncodeErrorCode), "Packing start packing failed");
        return false;
    }
    if (context->packType == TYPE_IMAGE_SOURCE) {
        IMAGE_LOGI("ImagePacker set image source");
        if (context->rImageSource == nullptr) {
            ThrowPackingError(context, OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "ImageSource is nullptr");
            return false;
        }
        if (!AddImageSourceToPacker(context)) {
            return false;
        }
    } else if (context->packType == TYPE_PIXEL_MAP) {
        IMAGE_LOGD("ImagePacker set pixelmap");
        if (context->rPixelMap == nullptr) {
            ThrowPackingError(context, OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "Pixelmap is nullptr");
            return false;
        }
        context->rImagePacker->AddImage(*(context->rPixelMap));
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    } else if (context->packType == TYPE_PICTURE) {
        if (!SetPicture(context)) {
            return false;
        }
#endif
    } else if (context->packType == TYPE_ARRAY) {
        if (!SetArrayPixel(context)) {
            return false;
        }
    }
    return FinalizePacking(context, innerEncodeErrorCode);
}

static array<uint8_t> PackingComplete(std::unique_ptr<ImagePackerTaiheContext> &context)
{
    if (context == nullptr) {
        ImageTaiheUtils::ThrowExceptionError("PackingComplete context is nullptr!");
        return array<uint8_t>(0);
    }

    array<uint8_t> arrayBuffer = ImageTaiheUtils::CreateTaiheArrayBuffer(context->resultBuffer.get(),
        context->packedSize);
    if (arrayBuffer.empty()) {
        ImageTaiheUtils::ThrowExceptionError("CreateTaiheArrayBuffer failed!");
    }

    context->resultBuffer = nullptr;
    context->resultBufferSize = 0;
    return arrayBuffer;
}

static bool ParserPackingArguments(int32_t packType, int64_t source, PackingOption const& options,
    std::unique_ptr<ImagePackerTaiheContext>& context)
{
    context->packType = packType;
    if (context->packType == TYPE_PICTURE) {
        context->needReturnErrorCode = true;
    }
    if (context->packType == TYPE_IMAGE_SOURCE) {
        context->rImageSource = GetImageSourceFromTaihe(source);
        if (context->rImageSource == nullptr) {
            ThrowPackingError(context, OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "ImageSource mismatch");
            return false;
        }
    } else if (context->packType == TYPE_PIXEL_MAP) {
        context->rPixelMap = GetPixelMap(source);
        if (context->rPixelMap == nullptr) {
            ThrowPackingError(context, OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "Pixelmap is released");
            return false;
        }
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    } else if (context->packType == TYPE_PICTURE) {
        context->rPicture = GetPicture(source);
        if (context->rPicture == nullptr) {
            ThrowPackingError(context, OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "Picture mismatch");
            return false;
        }
    }
#endif
    if (!ParsePackOptions(options, context->packOption)) {
        ThrowPackingError(context, OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "PackingOptions mismatch");
        return false;
    }
    context->resultBufferSize = ParseBufferSize(context, options);
    return true;
}

static bool ParserPackingArgumentsArray(array_view<PixelMap> pixelmapSequence,
    PackingOptionsForSequence const& options, std::unique_ptr<ImagePackerTaiheContext>& context)
{
    context->rPixelMaps = GetPixelMaps(pixelmapSequence);
    if (context->rPixelMaps == nullptr) {
        ThrowPackingError(context, OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "PixelMaps mismatch");
        return false;
    }

    if (!ParsePackOptionOfLoop(context, options)) {
        ThrowPackingError(context, OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "PackOptions mismatch");
        return false;
    }
    context->resultBufferSize = DEFAULT_BUFFER_SIZE;
    if (!ParsePackOptionOfDisposalTypes(context, options, &(context->packOption))) {
        ThrowPackingError(context, OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "PackOptions mismatch");
        return false;
    }
    return true;
}

array<uint8_t> ImagePackerImpl::Packing(int32_t packType, int64_t source, PackingOption const& options,
    bool needReturnError)
{
    OHOS::Media::ImageTrace imageTrace("ImagePackerTaihe::Packing");
    IMAGE_LOGI("PackingFromTaihe IN");

    std::unique_ptr<ImagePackerTaiheContext> context = std::make_unique<ImagePackerTaiheContext>();
    context->needReturnErrorCode = needReturnError;
    context->rImagePacker = nativeImagePacker_;
    if (!ParserPackingArguments(packType, source, options, context)) {
        IMAGE_LOGE("ParserPackingArguments Failed");
        return array<uint8_t>(0);
    }

    ImageTaiheUtils::HicheckerReport();

    if (!PackingExec(context)) {
        IMAGE_LOGE("PackingExec Failed");
        return array<uint8_t>(0);
    }
    return PackingComplete(context);
}

array<uint8_t> ImagePackerImpl::PackingPictureSync(weak::Picture picture, PackingOption const& options)
{
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    if (!ImageTaiheUtils::IsValidPtr(picture)) {
        ImageTaiheUtils::ThrowExceptionError("fail to unwrap taihe Picture");
        return array<uint8_t>(0);
    }
    return Packing(TYPE_PICTURE, picture->GetImplPtr(), options, true);
#else
    ImageTaiheUtils::ThrowExceptionError("Invalid type!");
#endif
}

array<uint8_t> ImagePackerImpl::PackImageSourceToDataSync(weak::ImageSource source, PackingOption const& options)
{
    if (!ImageTaiheUtils::IsValidPtr(source)) {
        ImageTaiheUtils::ThrowExceptionError("fail to unwrap taihe ImageSource");
        return array<uint8_t>(0);
    }
    return Packing(TYPE_IMAGE_SOURCE, source->GetImplPtr(), options, true);
}

array<uint8_t> ImagePackerImpl::PackPixelMapToDataSync(weak::PixelMap source, PackingOption const& options)
{
    if (!ImageTaiheUtils::IsValidPtr(source)) {
        ImageTaiheUtils::ThrowExceptionError("fail to unwrap taihe PixelMap");
        return array<uint8_t>(0);
    }
    return Packing(TYPE_PIXEL_MAP, source->GetImplPtr(), options, true);
}

array<uint8_t> ImagePackerImpl::PackToDataFromPixelmapSequenceSync(array_view<PixelMap> pixelmapSequence,
    PackingOptionsForSequence const& options)
{
    OHOS::Media::ImageTrace imageTrace("ImagePackerTaihe::PackToDataFromPixelmapSequenceSync");
    IMAGE_LOGI("PackToDataFromPixelmapSequenceSync IN");

    std::unique_ptr<ImagePackerTaiheContext> context = std::make_unique<ImagePackerTaiheContext>();
    context->needReturnErrorCode = true;
    context->rImagePacker = nativeImagePacker_;
    context->packType = TYPE_ARRAY;
    if (!ParserPackingArgumentsArray(pixelmapSequence, options, context)) {
        IMAGE_LOGE("ParserPackingArguments Failed");
        return array<uint8_t>(0);
    }

    ImageTaiheUtils::HicheckerReport();

    if (!PackingExec(context)) {
        IMAGE_LOGE("PackingExec Failed");
        return array<uint8_t>(0);
    }
    return PackingComplete(context);
}

void ImagePackerImpl::ReleaseAsync()
{
    ReleaseSync();
}

void ImagePackerImpl::ReleasePromise()
{
    ReleaseSync();
}

void ImagePackerImpl::ReleaseSync()
{
    if (!isRelease) {
        nativeImagePacker_ = nullptr;
        isRelease = true;
    }
}

array<string> ImagePackerImpl::GetSupportedFormats()
{
    if (nativeImagePacker_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(IMAGE_PACKER_INVALID_PARAMETER, "ImagePacker is released");
        return array<string>(0);
    }
    std::set<std::string> formats;
    nativeImagePacker_->GetSupportedFormats(formats);
    std::vector<std::string> vec(formats.begin(), formats.end());
    return ImageTaiheUtils::ToTaiheArrayString(vec);
}

static void ThrowAnimationError(uint32_t innerErrorCode, const std::string &errMsg = "")
{
    if (innerErrorCode == OHOS::Media::SUCCESS) {
        return;
    }
    int32_t code = static_cast<int32_t>(
        OHOS::Media::ImageErrorConvert::GetAnimationEncoderErrorCode(innerErrorCode));
    ImageTaiheUtils::ThrowExceptionError(code,
        errMsg.empty() ? OHOS::Media::ImageErrorConvert::GetAnimationEncoderErrorMessage(code) : errMsg);
}

static uint32_t ParseAnimationEncoderOptions(AnimationEncoderOptions const& options,
    OHOS::Media::AnimationEncoderOptions &nativeOptions)
{
    const std::string formatStr = std::string(options.format);
    if (!OHOS::Media::ParseAnimationEncoderFormat(formatStr, nativeOptions.format)) {
        IMAGE_LOGE("ParseAnimationEncoderOptions, unsupported format %{public}s.", formatStr.c_str());
        return OHOS::Media::ERR_IMAGE_MISMATCHED_FORMAT;
    }
    if (options.loopCount.has_value()) {
        int32_t value = options.loopCount.value();
        if (value < 0 || value > static_cast<int32_t>(OHOS::Media::MAX_ANIMATION_LOOP_COUNT)) {
            IMAGE_LOGE("ParseAnimationEncoderOptions, invalid loopCount %{public}d.", value);
            return OHOS::Media::ERR_IMAGE_INVALID_PARAMETER;
        }
        nativeOptions.loopCount = static_cast<uint16_t>(value);
    }
    if (options.quality.has_value()) {
        int32_t value = options.quality.value();
        if (value < 0) {
            IMAGE_LOGE("ParseAnimationEncoderOptions, invalid quality %{public}d.", value);
            return OHOS::Media::ERR_IMAGE_INVALID_PARAMETER;
        }
        nativeOptions.quality = static_cast<uint32_t>(value);
    }
    if (options.alphaCompression.has_value()) {
        nativeOptions.alphaCompression = options.alphaCompression.value();
    }
    if (options.alphaQuality.has_value()) {
        int32_t value = options.alphaQuality.value();
        if (value < 0) {
            IMAGE_LOGE("ParseAnimationEncoderOptions, invalid alphaQuality %{public}d.", value);
            return OHOS::Media::ERR_IMAGE_INVALID_PARAMETER;
        }
        nativeOptions.alphaQuality = static_cast<uint32_t>(value);
    }
    if (options.frameCount.has_value()) {
        int32_t value = options.frameCount.value();
        if (value < 0) {
            IMAGE_LOGE("ParseAnimationEncoderOptions, invalid frameCount %{public}d.", value);
            return OHOS::Media::ERR_IMAGE_INVALID_PARAMETER;
        }
        nativeOptions.frameCount = static_cast<uint32_t>(value);
    }
    return OHOS::Media::SUCCESS;
}

AnimationEncoderImpl::AnimationEncoderImpl() : nativeEncoder_(nullptr) {}

AnimationEncoderImpl::AnimationEncoderImpl(std::unique_ptr<OHOS::Media::AnimationEncoder> encoder)
    : nativeEncoder_(encoder != nullptr ?
          std::shared_ptr<OHOS::Media::AnimationEncoder>(encoder.release()) : nullptr)
{
}

AnimationEncoderImpl::~AnimationEncoderImpl() {}

int64_t AnimationEncoderImpl::GetImplPtr()
{
    return static_cast<int64_t>(reinterpret_cast<uintptr_t>(this));
}

void AnimationEncoderImpl::AddFramePromise(weak::PixelMap pixelMap, optional_view<int32_t> duration)
{
    if (!OHOS::Media::ImageSystemProperties::IsSystemApp()) {
        IMAGE_LOGE("This interface can be called only by system apps");
        ImageTaiheUtils::ThrowExceptionError(IMAGE_PERMISSIONS_FAILED,
            "This interface can be called only by system apps.");
        return;
    }
    if (!ImageTaiheUtils::IsValidPtr(pixelMap)) {
        ImageTaiheUtils::ThrowExceptionError(static_cast<int32_t>(IMAGE_PACKER_INVALID_PARAMETER),
            "Invalid pixel map.");
        return;
    }
    auto nativePixelMap = GetPixelMap(pixelMap->GetImplPtr());
    if (nativePixelMap == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(static_cast<int32_t>(IMAGE_PACKER_INVALID_PARAMETER),
            "Invalid pixel map.");
        return;
    }
    int32_t durationMs = duration.has_value() ? duration.value() : DEFAULT_ANIMATION_FRAME_DURATION;
    if (durationMs <= 0) {
        ImageTaiheUtils::ThrowExceptionError(static_cast<int32_t>(IMAGE_PACKER_INVALID_PARAMETER),
            "Invalid duration.");
        return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (nativeEncoder_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(static_cast<int32_t>(IMAGE_PACKER_INVALID_STATE),
            "The animation encoder has been released.");
        return;
    }
    uint32_t ret = nativeEncoder_->AddFrame(*nativePixelMap, durationMs);
    if (ret != OHOS::Media::SUCCESS) {
        IMAGE_LOGE("AnimationEncoder AddFrame failed, ret=%{public}u.", ret);
        ThrowAnimationError(ret);
    }
}

void AnimationEncoderImpl::FinalizeToFdPromise(int32_t fd)
{
    if (!OHOS::Media::ImageSystemProperties::IsSystemApp()) {
        IMAGE_LOGE("This interface can be called only by system apps");
        ImageTaiheUtils::ThrowExceptionError(IMAGE_PERMISSIONS_FAILED,
            "This interface can be called only by system apps.");
        return;
    }
    if (fd < 0) {
        ImageTaiheUtils::ThrowExceptionError(static_cast<int32_t>(IMAGE_PACKER_INVALID_PARAMETER),
            "Invalid fd.");
        return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (nativeEncoder_ == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(static_cast<int32_t>(IMAGE_PACKER_INVALID_STATE),
            "The animation encoder has been released.");
        return;
    }
    uint32_t ret = nativeEncoder_->Finalize(fd);
    if (ret != OHOS::Media::SUCCESS) {
        IMAGE_LOGE("AnimationEncoder FinalizeToFd failed, ret=%{public}u.", ret);
        ThrowAnimationError(ret);
    }
}

array<uint8_t> AnimationEncoderImpl::FinalizeToDataPromise()
{
    if (!OHOS::Media::ImageSystemProperties::IsSystemApp()) {
        IMAGE_LOGE("This interface can be called only by system apps");
        ImageTaiheUtils::ThrowExceptionError(IMAGE_PERMISSIONS_FAILED,
            "This interface can be called only by system apps.");
        return array<uint8_t>(0);
    }
    std::unique_ptr<uint8_t[]> outData;
    size_t outDataSize = 0;
    uint32_t ret = OHOS::Media::SUCCESS;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (nativeEncoder_ == nullptr) {
            ImageTaiheUtils::ThrowExceptionError(static_cast<int32_t>(IMAGE_PACKER_INVALID_STATE),
                "The animation encoder has been released.");
            return array<uint8_t>(0);
        }
        ret = nativeEncoder_->Finalize(outData, outDataSize);
    }
    if (ret != OHOS::Media::SUCCESS) {
        IMAGE_LOGE("AnimationEncoder FinalizeToData failed, ret=%{public}u.", ret);
        ThrowAnimationError(ret);
        return array<uint8_t>(0);
    }
    array<uint8_t> result = ImageTaiheUtils::CreateTaiheArrayBuffer(outData.get(), outDataSize);
    if (result.empty()) {
        ThrowAnimationError(static_cast<uint32_t>(IMAGE_COPY_FAILED));
        return array<uint8_t>(0);
    }
    return result;
}

void AnimationEncoderImpl::Release()
{
    if (!OHOS::Media::ImageSystemProperties::IsSystemApp()) {
        IMAGE_LOGE("This interface can be called only by system apps");
        ImageTaiheUtils::ThrowExceptionError(IMAGE_PERMISSIONS_FAILED,
            "This interface can be called only by system apps.");
        return;
    }
    std::shared_ptr<OHOS::Media::AnimationEncoder> encoder;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        encoder = std::move(nativeEncoder_);
    }
    if (encoder != nullptr) {
        encoder->Release();
    }
}

AnimationEncoder ImagePackerImpl::CreateAnimationEncoderPromise(AnimationEncoderOptions const& options)
{
    OHOS::Media::ImageTrace imageTrace("ImagePackerTaihe::CreateAnimationEncoderPromise");
    if (!OHOS::Media::ImageSystemProperties::IsSystemApp()) {
        IMAGE_LOGE("This interface can be called only by system apps");
        ImageTaiheUtils::ThrowExceptionError(IMAGE_PERMISSIONS_FAILED,
            "This interface can be called only by system apps.");
        return make_holder<AnimationEncoderImpl, AnimationEncoder>();
    }
    if (nativeImagePacker_ == nullptr || isRelease) {
        ImageTaiheUtils::ThrowExceptionError(static_cast<int32_t>(IMAGE_PACKER_INVALID_STATE),
            "The image packer has been released.");
        return make_holder<AnimationEncoderImpl, AnimationEncoder>();
    }
    OHOS::Media::AnimationEncoderOptions nativeOptions;
    uint32_t parseRet = ParseAnimationEncoderOptions(options, nativeOptions);
    if (parseRet != OHOS::Media::SUCCESS) {
        IMAGE_LOGE("invalid animation encoder options, ret=%{public}u.", parseRet);
        int32_t code = static_cast<int32_t>(
            OHOS::Media::ImageErrorConvert::GetAnimationEncoderErrorCode(parseRet));
        ImageTaiheUtils::ThrowExceptionError(code,
            parseRet == OHOS::Media::ERR_IMAGE_MISMATCHED_FORMAT ? "Unsupported animation format." :
                                                                   "Invalid animation encoder options.");
        return make_holder<AnimationEncoderImpl, AnimationEncoder>();
    }
    std::unique_ptr<OHOS::Media::AnimationEncoder> nativeEncoder = nullptr;
    uint32_t ret = OHOS::Media::ImagePacker::CreateAnimationEncoder(nativeOptions, nativeEncoder);
    if (ret != OHOS::Media::SUCCESS || nativeEncoder == nullptr) {
        IMAGE_LOGE("CreateAnimationEncoder failed, ret=%{public}u.", ret);
        uint32_t errorCode = ret == OHOS::Media::SUCCESS ? OHOS::Media::ERR_IMAGE_ENCODE_FAILED : ret;
        ThrowAnimationError(errorCode,
            errorCode == OHOS::Media::ERR_IMAGE_INVALID_PARAMETER ? "Invalid animation encoder options." : "");
        return make_holder<AnimationEncoderImpl, AnimationEncoder>();
    }
    return make_holder<AnimationEncoderImpl, AnimationEncoder>(std::move(nativeEncoder));
}

ImagePacker CreateImagePacker()
{
    OHOS::Media::ImageTrace imageTrace("ImagePackerTaihe::CreateImagePacker");
    std::shared_ptr<OHOS::Media::ImagePacker> imagePacker = std::make_shared<OHOS::Media::ImagePacker>();
    return make_holder<ImagePackerImpl, ImagePacker>(imagePacker);
}

array<string> GetImagePackerSupportedFormats()
{
    std::set<std::string> formats;
    uint32_t ret = OHOS::Media::ImagePacker::GetSupportedFormats(formats);
    if (ret != OHOS::Media::SUCCESS) {
        IMAGE_LOGE("Fail to get decode supported formats");
    }
    return ImageTaiheUtils::ToTaiheArrayString(std::vector(formats.begin(), formats.end()));
}
} // namespace ANI::Image

TH_EXPORT_CPP_API_CreateImagePacker(CreateImagePacker);
TH_EXPORT_CPP_API_GetImagePackerSupportedFormats(GetImagePackerSupportedFormats);
