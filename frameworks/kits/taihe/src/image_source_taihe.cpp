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

#include "image_source_taihe.h"

#include "ani_color_space_object_convertor.h"
#include "image_common.h"
#include "image_dfx.h"
#include "image_error_convert.h"
#include "image_log.h"
#include "image_source_taihe_ani.h"
#include "image_taihe_utils.h"
#include "image_trace.h"
#include "image_type.h"
#include "image_utils.h"
#include "media_errors.h"
#include "metadata_taihe.h"
#include "picture_taihe.h"
#include "pixel_map_taihe.h"
#include "exif_metadata_formatter.h"
#include "xmp_metadata_taihe.h"

#include <climits>
#include <cmath>
#include <iomanip>
#include <sstream>

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "ImageSourceTaihe"

using namespace ANI::Image;
using JpegYuvDecodeError = OHOS::ImagePlugin::JpegYuvDecodeError;

namespace {
    constexpr int INVALID_FD = -1;
    constexpr uint32_t NUM_0 = 0;
    constexpr uint32_t NUM_2 = 2;
    constexpr uint32_t NUM_3 = 3;
}

namespace ANI::Image {
static const std::string FILE_URL_PREFIX = "file://";
thread_local std::string ImageSourceImpl::filePath_ = "";
thread_local int ImageSourceImpl::fileDescriptor_ = -1;
thread_local void* ImageSourceImpl::fileBuffer_ = nullptr;
thread_local size_t ImageSourceImpl::fileBufferSize_ = 0;

static std::mutex imageSourceCrossThreadMutex_;

using IntConverter = std::function<MetadataValueType(int32_t)>;

struct ImageSourceTaiheContext {
    ImageSourceImpl *thisPtr;
    uint32_t status;
    std::string pathName = "";
    int fdIndex = INVALID_FD;
    void* sourceBuffer = nullptr;
    size_t sourceBufferSize = NUM_0;
    std::string keyStr;
    std::string valueStr;
    std::vector<std::string> keyStrArray;
    std::vector<std::pair<std::string, std::string>> kVStrArray;
    std::string defaultValueStr;
    void *updataBuffer = nullptr;
    size_t updataBufferSize = NUM_0;
    uint32_t updataBufferOffset = NUM_0;
    uint32_t updataLength = NUM_0;
    bool isCompleted = false;
    bool isSuccess = false;
    uint32_t index = 0;
    bool isBatch = false;
    OHOS::Media::DecodeOptions decodeOpts;
    std::shared_ptr<OHOS::Media::ImageSource> rImageSource;
    std::shared_ptr<OHOS::Media::PixelMap> rPixelMap;
    std::string errMsg;
    std::multimap<std::int32_t, std::string> errMsgArray;
    std::unique_ptr<std::vector<std::unique_ptr<OHOS::Media::PixelMap>>> pixelMaps;
    std::unique_ptr<std::vector<int32_t>> delayTimes;
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    OHOS::Media::DecodingOptionsForPicture decodingOptsForPicture;
    std::shared_ptr<OHOS::Media::Picture> rPicture;
#endif
    std::vector<OHOS::Media::MetadataValue> kValueTypeArray;
    std::shared_ptr<OHOS::Media::ExifMetadata> rExifMetadata;
    std::shared_ptr<OHOS::Media::HeifsMetadata> rHeifsMetadata;
    std::shared_ptr<OHOS::Media::WebPMetadata> rWebPMetadata;
    std::shared_ptr<OHOS::Media::PngMetadata> rPngMetadata;
    std::shared_ptr<OHOS::Media::JfifMetadata> rJfifMetadata;
    std::shared_ptr<OHOS::Media::GifMetadata> rGifMetadata;
    std::shared_ptr<OHOS::Media::XMPMetadata> rXMPMetadata;
    std::shared_ptr<OHOS::Media::AvisMetadata> rAvisMetadata;
    OHOS::Media::DecodingOptionsForThumbnail decodingOptsForThumbnail;
};

static const std::map<int32_t, Image_ErrorCode> ERROR_CODE_MAP = {
    {OHOS::Media::ERR_IMAGE_INVALID_PARAMETER, Image_ErrorCode::IMAGE_BAD_PARAMETER},
    {OHOS::Media::COMMON_ERR_INVALID_PARAMETER, Image_ErrorCode::IMAGE_BAD_PARAMETER},
    {JpegYuvDecodeError::JpegYuvDecodeError_InvalidParameter, Image_ErrorCode::IMAGE_BAD_PARAMETER},
    {OHOS::Media::ERR_IMAGE_SOURCE_DATA, Image_ErrorCode::IMAGE_BAD_SOURCE},
    {OHOS::Media::ERR_IMAGE_SOURCE_DATA_INCOMPLETE, Image_ErrorCode::IMAGE_BAD_SOURCE},
    {OHOS::Media::ERR_IMAGE_GET_DATA_ABNORMAL, Image_ErrorCode::IMAGE_BAD_SOURCE},
    {OHOS::Media::ERR_IMAGE_DATA_ABNORMAL, Image_ErrorCode::IMAGE_BAD_SOURCE},
    {OHOS::Media::ERROR, Image_ErrorCode::IMAGE_BAD_SOURCE},
    {JpegYuvDecodeError::JpegYuvDecodeError_BadImage, Image_ErrorCode::IMAGE_BAD_SOURCE},
    {OHOS::Media::ERR_IMAGE_MISMATCHED_FORMAT, Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_MIMETYPE},
    {OHOS::Media::ERR_IMAGE_UNKNOWN_FORMAT, Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_MIMETYPE},
    {OHOS::Media::ERR_IMAGE_DECODE_HEAD_ABNORMAL, Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_MIMETYPE},
    {OHOS::Media::ERR_IMAGE_TOO_LARGE, Image_ErrorCode::IMAGE_SOURCE_TOO_LARGE},
    {OHOS::Media::ERR_MEDIA_INVALID_OPERATION, Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_ALLOCATOR_TYPE},
    {OHOS::Media::IMAGE_RESULT_FORMAT_CONVERT_FAILED, Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_OPTIONS},
    {OHOS::Media::ERR_MEDIA_FORMAT_UNSUPPORT, Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_OPTIONS},
    {OHOS::Media::ERR_IMAGE_PIXELMAP_CREATE_FAILED, Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_OPTIONS},
    {JpegYuvDecodeError::JpegYuvDecodeError_ConvertError, Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_OPTIONS},
    {OHOS::Media::ERR_IMAGE_CROP, Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_OPTIONS},
    {OHOS::Media::ERR_IMAGE_DECODE_FAILED, Image_ErrorCode::IMAGE_DECODE_FAILED},
    {OHOS::Media::ERR_IMAGE_DECODE_ABNORMAL, Image_ErrorCode::IMAGE_DECODE_FAILED},
    {OHOS::Media::ERR_IMAGE_PLUGIN_CREATE_FAILED, Image_ErrorCode::IMAGE_DECODE_FAILED},
    {JpegYuvDecodeError::JpegYuvDecodeError_DecodeFailed, Image_ErrorCode::IMAGE_DECODE_FAILED},
    {JpegYuvDecodeError::JpegYuvDecodeError_MemoryNotEnoughToSaveResult, Image_ErrorCode::IMAGE_DECODE_FAILED},
    {OHOS::Media::ERR_IMAGE_MALLOC_ABNORMAL, Image_ErrorCode::IMAGE_SOURCE_ALLOC_FAILED},
    {OHOS::Media::ERR_IMAGE_DATA_UNSUPPORT, Image_ErrorCode::IMAGE_SOURCE_ALLOC_FAILED},
    {OHOS::Media::ERR_DMA_NOT_EXIST, Image_ErrorCode::IMAGE_SOURCE_ALLOC_FAILED},
    {OHOS::Media::ERR_DMA_DATA_ABNORMAL, Image_ErrorCode::IMAGE_SOURCE_ALLOC_FAILED},
    {OHOS::Media::ERR_SHAMEM_DATA_ABNORMAL, Image_ErrorCode::IMAGE_SOURCE_ALLOC_FAILED},
    {OHOS::Media::ERR_IMAGE_EMULATOR_UNSUPPORT, static_cast<Image_ErrorCode>(OHOS::Media::ERR_IMAGE_EMULATOR_UNSUPPORT)}
};

static const std::map<Image_ErrorCode, std::string> ERROR_CODE_MESSAGE_MAP = {
    {static_cast<Image_ErrorCode>(OHOS::Media::ERR_IMAGE_EMULATOR_UNSUPPORT),
        "Capability not supported on emulator."},
    {Image_ErrorCode::IMAGE_BAD_PARAMETER, "Parameter error. Possible causes:"
        "1.Mandatory parameters are left unspecified. 2.Incorrect parameter types. 3.Parameter verification failed."},
    {Image_ErrorCode::IMAGE_BAD_SOURCE, "Bad source. e.g.,1.Image has invalid width or height."
        "2.Image source incomplete. 3.Read image data failed. 4. Codec create failed."
        "5.The sourceOption specifies an odd width, causing the YUV420 PixelMap conversion to RGBA failed."},
    {Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_MIMETYPE, "Unsupported mimetype."},
    {Image_ErrorCode::IMAGE_SOURCE_TOO_LARGE, "Image too large."},
    {Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_ALLOCATOR_TYPE, "Unsupported allocator type. e.g.,"
        "use share memory to decode a HDR image as only DMA supported hdr metadata."},
    {Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_OPTIONS, "Unsupported options. e.g.,"
        "1.Convert image into desired pixelFormat failed. 2.Crop pixelMap failed."},
    {Image_ErrorCode::IMAGE_DECODE_FAILED, "Decode failed. e.g.,Decode image header failed."},
    {Image_ErrorCode::IMAGE_SOURCE_ALLOC_FAILED, "Memory allocation failed."}
};

static Image_ErrorCode ConvertToErrorCode(int32_t errorCode)
{
    Image_ErrorCode apiErrorCode = Image_ErrorCode::IMAGE_DECODE_FAILED;
    auto iter = ERROR_CODE_MAP.find(errorCode);
    if (iter != ERROR_CODE_MAP.end()) {
        apiErrorCode = iter->second;
    }
    return apiErrorCode;
}

static std::string GetErrorCodeMsg(Image_ErrorCode apiErrorCode)
{
    std::string errMsg = "Decode failed.";
    auto iter = ERROR_CODE_MESSAGE_MAP.find(apiErrorCode);
    if (iter != ERROR_CODE_MESSAGE_MAP.end()) {
        errMsg = iter->second;
    }
    return errMsg;
}

static std::unordered_map<std::string, std::string> CreateReverseMap(
    const std::unordered_map<std::string, std::string> &map)
{
    std::unordered_map<std::string, std::string> reverse;
    for (const auto &pair : map) {
        reverse[pair.second] = pair.first;
    }
    return reverse;
}

static const auto PROPERTY_KEY_MAP_REVERSE = CreateReverseMap(OHOS::Media::ExifMetadata::GetPropertyKeyMap());

static std::string MetadataToPropertyKey(const std::string &metadataKey)
{
    auto it = OHOS::Media::ExifMetadata::GetPropertyKeyMap().find(metadataKey);
    if (it != OHOS::Media::ExifMetadata::GetPropertyKeyMap().end()) {
        return it->second;
    }
    return "";
}

using PropertyKeyMap = std::unordered_map<std::string, std::string>;
using MetadataMap = std::pair<PropertyKeyMap, PropertyKeyMap>;
using MetadataMaps = std::unordered_map<OHOS::Media::MetadataType, MetadataMap>;

static MetadataMaps InitMetadataMap()
{
    MetadataMaps metadataMaps;
    std::unordered_map<std::string, std::string> exifPropertyKeyMap = OHOS::Media::ExifMetadata::GetPropertyKeyMap();
    metadataMaps[OHOS::Media::MetadataType::EXIF] = {exifPropertyKeyMap, CreateReverseMap(exifPropertyKeyMap)};
    metadataMaps[OHOS::Media::MetadataType::HW_MAKER_NOTE] = {exifPropertyKeyMap,
        CreateReverseMap(exifPropertyKeyMap)};
    metadataMaps[OHOS::Media::MetadataType::HEIFS] = {OHOS::Media::ExifMetadata::GetHeifsPropertyKeyMap(),
        CreateReverseMap(OHOS::Media::ExifMetadata::GetHeifsPropertyKeyMap())};
    metadataMaps[OHOS::Media::MetadataType::FRAGMENT] = {exifPropertyKeyMap,
        CreateReverseMap(exifPropertyKeyMap)};
    metadataMaps[OHOS::Media::MetadataType::GIF] = {OHOS::Media::ExifMetadata::GetGifPropertyKeyMap(),
        CreateReverseMap(OHOS::Media::ExifMetadata::GetGifPropertyKeyMap())};
    metadataMaps[OHOS::Media::MetadataType::DNG] = {exifPropertyKeyMap, CreateReverseMap(exifPropertyKeyMap)};
    metadataMaps[OHOS::Media::MetadataType::WEBP] = {exifPropertyKeyMap, CreateReverseMap(exifPropertyKeyMap)};
    metadataMaps[OHOS::Media::MetadataType::TIFF] = {OHOS::Media::ExifMetadata::GetTiffPropertyKeyMap(),
        CreateReverseMap(OHOS::Media::ExifMetadata::GetTiffPropertyKeyMap())};
    metadataMaps[OHOS::Media::MetadataType::JFIF] = {OHOS::Media::ExifMetadata::GetJfifPropertyKeyMap(),
        CreateReverseMap(OHOS::Media::ExifMetadata::GetJfifPropertyKeyMap())};
    metadataMaps[OHOS::Media::MetadataType::PNG] = {OHOS::Media::ExifMetadata::GetPngPropertyKeyMap(),
        CreateReverseMap(OHOS::Media::ExifMetadata::GetPngPropertyKeyMap())};
    metadataMaps[OHOS::Media::MetadataType::AVIS] = {OHOS::Media::ExifMetadata::GetAvisPropertyKeyMap(),
        CreateReverseMap(OHOS::Media::ExifMetadata::GetAvisPropertyKeyMap())};

    return metadataMaps;
}

std::string PropertyKeyToMetadata(const std::string &propertyKey, const OHOS::Media::MetadataType &type)
{
    static MetadataMaps metadataMaps = InitMetadataMap();
    auto it = metadataMaps.find(type);
    if (it != metadataMaps.end()) {
        auto reverseMap = it->second.second;
        auto reverseIt = reverseMap.find(propertyKey);
        if (reverseIt != reverseMap.end()) {
            return reverseIt->second;
        }
    }
    return "";
}

ImageSourceImpl::ImageSourceImpl() {}

ImageSourceImpl::ImageSourceImpl(std::shared_ptr<OHOS::Media::ImageSource> imageSource)
{
    nativeImgSrc = imageSource;
}

ImageSourceImpl::ImageSourceImpl(std::shared_ptr<OHOS::Media::ImageSource> imageSource,
    std::shared_ptr<OHOS::Media::IncrementalPixelMap> incPixelMap)
{
    nativeImgSrc = imageSource;
    navIncPixelMap_ = incPixelMap;
}

ImageSourceImpl::ImageSourceImpl(int64_t aniPtr)
{
    OHOS::Media::ImageSourceTaiheAni *imageSourceAni = reinterpret_cast<OHOS::Media::ImageSourceTaiheAni *>(aniPtr);
    if (imageSourceAni != nullptr && imageSourceAni->nativeImgSrc != nullptr) {
        nativeImgSrc = imageSourceAni->nativeImgSrc;
    } else {
        ImageTaiheUtils::ThrowExceptionError("aniPtr is invalid or nativeImgSrc is nullptr");
    }
}

ImageSourceImpl::~ImageSourceImpl()
{
    ReleaseSync();
}

int64_t ImageSourceImpl::GetImplPtr()
{
    return static_cast<int64_t>(reinterpret_cast<uintptr_t>(this));
}

optional<ImageInfo> ImageSourceImpl::GetImageInfoWithIndexCallback(int32_t index)
{
    return GetImageInfoInner(::taihe::optional<int32_t>::make(index), false);
}

optional<ImageInfo> ImageSourceImpl::GetImageInfoWithCallback()
{
    return GetImageInfoInner(::taihe::optional<int32_t>::make(), false);
}

optional<ImageInfo> ImageSourceImpl::GetImageInfoReturnsPromise(optional_view<int32_t> index)
{
    return GetImageInfoInner(index, false);
}

optional<ImageInfo> ImageSourceImpl::GetImageInfoSync(optional_view<int32_t> index)
{
    return GetImageInfoInner(index, true);
}

optional<ImageInfo> ImageSourceImpl::GetImageInfoInner(optional_view<int32_t> index, bool isSync)
{
    optional<ImageInfo> res = optional<ImageInfo>(std::nullopt);

    if (nativeImgSrc == nullptr) {
        IMAGE_LOGE("nativeImgSrc is nullptr");
        return res;
    }

    int32_t indexValue = NUM_0;
    if (index.has_value()) {
        indexValue = index.value() >= NUM_0 ? index.value() : NUM_0;
    }

    OHOS::Media::ImageInfo imageinfo;
    uint32_t ret = nativeImgSrc->GetImageInfo(indexValue, imageinfo);
    if (ret != OHOS::Media::SUCCESS) {
        if (isSync) {
            IMAGE_LOGE("Inner GetImageInfo failed");
        } else {
            ImageTaiheUtils::ThrowExceptionError("Inner GetImageInfo failed");
        }
    } else {
        bool isHdr = nativeImgSrc->IsHdrImage();
        auto taiheImageInfo = ImageTaiheUtils::ToTaiheImageInfo(imageinfo, isHdr);
        res = optional<ImageInfo>(std::in_place, taiheImageInfo);
    }

    return res;
}

static bool ParseRotate(DecodingOptions const& options, OHOS::Media::DecodeOptions &dst, std::string &errMsg)
{
    if (options.rotate.has_value()) {
        dst.rotateNewDegrees = options.rotate.value();
        if (dst.rotateNewDegrees >= 0 && dst.rotateNewDegrees <= 360) { // 360 is the maximum rotation angle.
            dst.rotateDegrees = static_cast<float>(dst.rotateNewDegrees);
            IMAGE_LOGD("rotateDegrees: %{public}f", dst.rotateDegrees);
        } else {
            IMAGE_LOGD("Invalid rotate %{public}d", dst.rotateNewDegrees);
            errMsg = "DecodeOptions mismatch";
            return false;
        }
    }
    return true;
}

static OHOS::Media::Rect ParseDesiredRegion(DecodingOptions const& options)
{
    OHOS::Media::Rect rect {};
    if (options.desiredRegion.has_value()) {
        auto &region = options.desiredRegion.value();
        rect.left = region.x;
        rect.top = region.y;
        rect.width = region.size.width;
        rect.height = region.size.height;
        IMAGE_LOGD("desiredRegion: %{public}d, %{public}d, %{public}d, %{public}d",
            rect.left, rect.top, rect.width, rect.height);
    }
    return rect;
}

static bool IsAstc(int32_t val)
{
    if (val >= static_cast<int32_t>(OHOS::Media::PixelFormat::ASTC_4x4) &&
        val <= static_cast<int32_t>(OHOS::Media::PixelFormat::ASTC_8x8)) {
        return true;
    }
    return false;
}

static bool IsSupportPixelFormat(int32_t val)
{
    if (IsAstc(val)) {
        return true;
    }
    if (val >= static_cast<int32_t>(OHOS::Media::PixelFormat::UNKNOWN) &&
        val < static_cast<int32_t>(OHOS::Media::PixelFormat::EXTERNAL_MAX)) {
        return true;
    }

    return false;
}

static OHOS::Media::PixelFormat ParsePixelFormat(int32_t val)
{
    if (IsAstc(val)) {
        return OHOS::Media::PixelFormat(val);
    }
    if (val < static_cast<int32_t>(OHOS::Media::PixelFormat::EXTERNAL_MAX)) {
        return OHOS::Media::PixelFormat(val);
    }

    return OHOS::Media::PixelFormat::UNKNOWN;
}

static bool ParsePixelFormat(optional<PixelMapFormat> val, OHOS::Media::PixelFormat &dst, const std::string &name,
    std::string &errMsg)
{
    if (!val.has_value()) {
        IMAGE_LOGD("no %{public}s", name.c_str());
    } else {
        int32_t pixelFormat = val->get_value();
        if (IsSupportPixelFormat(pixelFormat)) {
            dst = ParsePixelFormat(pixelFormat);
            IMAGE_LOGD("PixelFormat: %{public}d", dst);
        } else {
            IMAGE_LOGD("Invalid %{public}s %{public}d", name.c_str(), pixelFormat);
            errMsg = "DecodeOptions mismatch";
            return false;
        }
    }
    return true;
}

static void ParseDesiredColorSpace(DecodingOptions const& options, OHOS::Media::DecodeOptions &dst)
{
    if (options.desiredColorSpace.has_value()) {
        ani_object desiredColorSpaceObj = reinterpret_cast<ani_object>(options.desiredColorSpace.value());
        dst.desiredColorSpaceInfo = OHOS::ColorManager::GetColorSpaceByAniObject(get_env(), desiredColorSpaceObj);
        IMAGE_LOGD("desiredColorSpace parse finished");
    }
    if (dst.desiredColorSpaceInfo == nullptr) {
        IMAGE_LOGD("no desiredColorSpace");
    }
}

static OHOS::Media::DecodeDynamicRange ParseDynamicRange(DecodingOptions const& options)
{
    if (options.desiredDynamicRange.has_value()) {
        int32_t desiredDynamicRange = options.desiredDynamicRange->get_value();
        if (desiredDynamicRange <= static_cast<int32_t>(OHOS::Media::DecodeDynamicRange::HDR)) {
            IMAGE_LOGD("desiredDynamicRange: %{public}d", desiredDynamicRange);
            return OHOS::Media::DecodeDynamicRange(desiredDynamicRange);
        }
    }
    return OHOS::Media::DecodeDynamicRange::SDR;
}

static OHOS::Media::ResolutionQuality ParseResolutionQuality(DecodingOptions const& options)
{
    if (options.resolutionQuality.has_value()) {
        int32_t resolutionQuality = options.resolutionQuality->get_value();
        if (resolutionQuality <= static_cast<int32_t>(OHOS::Media::ResolutionQuality::HIGH) &&
            (resolutionQuality >= static_cast<int32_t>(OHOS::Media::ResolutionQuality::UNKNOWN))) {
            IMAGE_LOGD("resolutionQuality: %{public}d", resolutionQuality);
            return OHOS::Media::ResolutionQuality(resolutionQuality);
        }
    }
    return OHOS::Media::ResolutionQuality::UNKNOWN;
}

static inline bool IsCropStrategyVaild(int32_t strategy)
{
    return strategy >= static_cast<int32_t>(OHOS::Media::CropAndScaleStrategy::SCALE_FIRST) &&
        strategy <= static_cast<int32_t>(OHOS::Media::CropAndScaleStrategy::CROP_FIRST);
}

static void ParseCropAndScaleStrategy(DecodingOptions const& options, OHOS::Media::DecodeOptions &dst)
{
    if (options.cropAndScaleStrategy.has_value() && IsCropStrategyVaild(options.cropAndScaleStrategy->get_value())) {
        IMAGE_LOGI("The strategy has taken effect");
        dst.cropAndScaleStrategy = OHOS::Media::CropAndScaleStrategy(options.cropAndScaleStrategy->get_value());
        IMAGE_LOGD("cropAndScaleStrategy: %{public}d", dst.cropAndScaleStrategy);
        return;
    }
    IMAGE_LOGI("default cropAndScaleStrategy");
}

static void ParseReusePixelMap(DecodingOptions const& options, OHOS::Media::DecodeOptions &dst)
{
    if (options.reusePixelmap.has_value()) {
        PixelMap etsPixelMap = options.reusePixelmap.value();
        std::shared_ptr<OHOS::Media::PixelMap> rPixelMap = PixelMapImpl::GetPixelMap(etsPixelMap);
        if (rPixelMap != nullptr) {
            dst.reusePixelmap = rPixelMap;
            IMAGE_LOGD("reusePixelmap parse finished");
        }
    }
}

static bool ParsePurgeableMode(DecodingOptions const& options, OHOS::Media::DecodeOptions &dst, std::string &errMsg)
{
    if (!options.purgeableMode.has_value()) {
        return true;
    }
    int32_t purgeableMode = options.purgeableMode->get_value();
    if (purgeableMode != static_cast<int32_t>(OHOS::Media::PurgeableMode::NONE) &&
        purgeableMode != static_cast<int32_t>(OHOS::Media::PurgeableMode::REBUILD)) {
        IMAGE_LOGE("Invalid purgeableMode %{public}d", purgeableMode);
        errMsg = "DecodeOptions mismatch";
        return false;
    }
    dst.purgeableMode = static_cast<OHOS::Media::PurgeableMode>(purgeableMode);
    IMAGE_LOGD("purgeableMode: %{public}d", purgeableMode);
    return true;
}

static bool ParseDecodeOptions2(DecodingOptions const& options, OHOS::Media::DecodeOptions &dst, std::string &errMsg)
{
    if (!ParsePixelFormat(options.desiredPixelFormat, dst.desiredPixelFormat, "desiredPixelFormat", errMsg) ||
        !ParsePixelFormat(options.photoDesiredPixelFormat, dst.photoDesiredPixelFormat,
        "photoDesiredPixelFormat", errMsg)) {
        return false;
    }

    if (options.fitDensity.has_value()) {
        dst.fitDensity = options.fitDensity.value();
        IMAGE_LOGD("fitDensity: %{public}d", dst.fitDensity);
    }

    if (options.fillColor.has_value()) {
        dst.SVGOpts.fillColor.isValidColor = true;
        dst.SVGOpts.fillColor.color = options.fillColor.value();
        IMAGE_LOGD("fillColor: %{public}d", dst.SVGOpts.fillColor.color);
    }

    if (options.SVGResize.has_value()) {
        dst.SVGOpts.SVGResize.isValidPercentage = true;
        dst.SVGOpts.SVGResize.resizePercentage = options.SVGResize.value();
        IMAGE_LOGD("SVGResize: %{public}d", dst.SVGOpts.SVGResize.resizePercentage);
    }

    ParseDesiredColorSpace(options, dst);
    if (dst.desiredColorSpaceInfo == nullptr) {
        IMAGE_LOGD("no desiredColorSpace");
    }

    dst.desiredDynamicRange = ParseDynamicRange(options);
    dst.resolutionQuality = ParseResolutionQuality(options);
    ParseCropAndScaleStrategy(options, dst);
    ParseReusePixelMap(options, dst);
    return ParsePurgeableMode(options, dst, errMsg);
}

static bool ParseDecodeOptions(DecodingOptions const& options, OHOS::Media::DecodeOptions &dst, uint32_t &index,
    std::string &errMsg)
{
    if (options.index.has_value()) {
        index = options.index.value();
        IMAGE_LOGD("index: %{public}d", index);
    }

    if (options.sampleSize.has_value()) {
        dst.sampleSize = options.sampleSize.value();
        IMAGE_LOGD("sampleSize: %{public}d", dst.sampleSize);
    }

    CHECK_ERROR_RETURN_RET_LOG(!ParseRotate(options, dst, errMsg), false, "%{public}s ParseRotate failed", __func__);

    if (options.editable.has_value()) {
        dst.editable = options.editable.value();
        IMAGE_LOGD("editable: %{public}d", dst.editable);
    }

    if (options.desiredSize.has_value()) {
        dst.desiredSize.width = options.desiredSize.value().width;
        dst.desiredSize.height = options.desiredSize.value().height;
        IMAGE_LOGD("desiredSize: %{public}d, %{public}d", dst.desiredSize.width, dst.desiredSize.height);
    }

    dst.CropRect = ParseDesiredRegion(options);
    return ParseDecodeOptions2(options, dst, errMsg);
}

static std::shared_ptr<OHOS::Media::PixelMap> CreatePixelMapInner(ImageSourceImpl *const thisPtr,
    std::shared_ptr<OHOS::Media::ImageSource> imageSource, uint32_t index, OHOS::Media::DecodeOptions decodeOpts,
    uint32_t &status)
{
    if (thisPtr == nullptr || imageSource == nullptr) {
        IMAGE_LOGE("Invailed args");
        status = OHOS::Media::ERROR;
    }

    std::shared_ptr<OHOS::Media::PixelMap> pixelMap;
#if defined(_WIN32) || defined(_APPLE) || defined(ANDROID_PLATFORM) || defined(IOS_PLATFORM)
    auto incPixelMap = (thisPtr == nullptr) ? nullptr : thisPtr->GetIncrementalPixelMap();
    if (incPixelMap != nullptr) {
        IMAGE_LOGD("Get Incremental PixelMap!!!");
        pixelMap = incPixelMap;
    } else
#endif
    {
        decodeOpts.invokeType = OHOS::Media::JS_INTERFACE;
        pixelMap = (imageSource == nullptr) ? nullptr : imageSource->CreatePixelMapEx((index >= NUM_0) ? index : NUM_0,
            decodeOpts, status);
    }

    if (status != OHOS::Media::SUCCESS || pixelMap == nullptr) {
        IMAGE_LOGE("Create PixelMap error");
    }

    return pixelMap;
}

static void CreatePixelMapExecute(std::unique_ptr<ImageSourceTaiheContext> &taiheContext)
{
    IMAGE_LOGD("CreatePixelMapExecute IN");
    if (taiheContext == nullptr) {
        IMAGE_LOGE("%{public}s taiheContext is nullptr", __func__);
        return;
    }

    if (taiheContext->errMsg.size() > 0) {
        IMAGE_LOGE("%{public}s errMsg: %{public}s", __func__, taiheContext->errMsg.c_str());
        taiheContext->status = OHOS::Media::ERROR;
        return;
    }

    taiheContext->rPixelMap = CreatePixelMapInner(taiheContext->thisPtr, taiheContext->rImageSource,
        taiheContext->index, taiheContext->decodeOpts, taiheContext->status);

    if (taiheContext->status != OHOS::Media::SUCCESS) {
        taiheContext->errMsg = "Create PixelMap error";
        IMAGE_LOGE("Create PixelMap error");
    }
    IMAGE_LOGD("CreatePixelMapExecute OUT");
}

static optional<PixelMap> CreatePixelMapComplete(std::unique_ptr<ImageSourceTaiheContext> &taiheContext, bool isSync)
{
    IMAGE_LOGD("CreatePixelMapComplete IN");
    if (taiheContext->status == OHOS::Media::SUCCESS && taiheContext->rPixelMap != nullptr) {
        auto pixelMap = PixelMapImpl::CreatePixelMap(taiheContext->rPixelMap);
        return optional<PixelMap>(std::in_place, pixelMap);
    }
    if (taiheContext->status == OHOS::Media::ERR_IMAGE_EMULATOR_UNSUPPORT) {
        // Emulator unsupported: throw with the public error code instead of a message-only error.
        auto emulatorErrorCode = ConvertToErrorCode(taiheContext->status);
        ImageTaiheUtils::ThrowExceptionError(emulatorErrorCode, GetErrorCodeMsg(emulatorErrorCode));
    } else if (!isSync) {
        ImageTaiheUtils::ThrowExceptionError(taiheContext->errMsg);
    }
    IMAGE_LOGD("CreatePixelMapComplete OUT");
    return optional<PixelMap>(std::nullopt);
}

optional<PixelMap> ImageSourceImpl::CreatePixelMapSyncWithOptions(optional_view<DecodingOptions> options, bool isSync)
{
    std::unique_ptr<ImageSourceTaiheContext> taiheContext = std::make_unique<ImageSourceTaiheContext>();
    taiheContext->rImageSource = nativeImgSrc;
    if (taiheContext->rImageSource == nullptr) {
        IMAGE_LOGE("%{public}s nativeImgSrc is nullptr", __func__);
        return optional<PixelMap>(std::nullopt);
    }

    taiheContext->thisPtr = this;
    if (taiheContext->thisPtr == nullptr) {
        IMAGE_LOGE("%{public}s thisPtr is nullptr", __func__);
        return optional<PixelMap>(std::nullopt);
    }

    DecodingOptions decodingOptions = options.value_or(DecodingOptions {});
    if (!ParseDecodeOptions(decodingOptions, taiheContext->decodeOpts, taiheContext->index,
        taiheContext->errMsg)) {
        IMAGE_LOGE("%{public}s ParseDecodeOptions failed", __func__);
    }

    ImageTaiheUtils::HicheckerReport();
    CreatePixelMapExecute(taiheContext);
    return CreatePixelMapComplete(taiheContext, isSync);
}

optional<PixelMap> ImageSourceImpl::CreatePixelMapWithOptionsCallback(DecodingOptions const& options)
{
    return CreatePixelMapSyncWithOptions(optional<DecodingOptions>(std::in_place, options), false);
}

optional<PixelMap> ImageSourceImpl::CreatePixelMapWithCallback()
{
    return CreatePixelMapSyncWithOptions(optional<DecodingOptions>(std::nullopt), false);
}

optional<PixelMap> ImageSourceImpl::CreatePixelMapReturnsPromise(optional_view<DecodingOptions> options)
{
    return CreatePixelMapSyncWithOptions(options, false);
}

optional<PixelMap> ImageSourceImpl::CreatePixelMapSync(optional_view<DecodingOptions> options)
{
    return CreatePixelMapSyncWithOptions(options, true);
}

static void CreatePixelMapUsingAllocatorSyncExecute(std::unique_ptr<ImageSourceTaiheContext> &taiheContext)
{
    if (taiheContext == nullptr) {
        IMAGE_LOGE("%{public}s taiheContext is nullptr", __func__);
        return;
    }

    taiheContext->rPixelMap = CreatePixelMapInner(taiheContext->thisPtr, taiheContext->rImageSource,
        taiheContext->index, taiheContext->decodeOpts, taiheContext->status);
    if (taiheContext->status != OHOS::Media::SUCCESS) {
        Image_ErrorCode apiErrorCode = ConvertToErrorCode(taiheContext->status);
        std::string apiErrorMsg = GetErrorCodeMsg(apiErrorCode);
        taiheContext->errMsgArray.emplace(apiErrorCode, apiErrorMsg);
    }
}

static optional<PixelMap> CreatePixelMapUsingAllocatorSyncComplete(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    if (context->status == OHOS::Media::SUCCESS && context->rPixelMap != nullptr) {
        auto res = PixelMapImpl::CreatePixelMap(context->rPixelMap);
        return optional<PixelMap>(std::in_place, res);
    }
    for (const auto &[errorCode, errMsg] : context->errMsgArray) {
        ImageTaiheUtils::ThrowExceptionError(errorCode, errMsg);
    }
    return optional<PixelMap>(std::nullopt);
}

optional<PixelMap> ImageSourceImpl::CreatePixelMapUsingAllocatorPromise(optional_view<DecodingOptions> options,
    optional_view<AllocatorType> allocatorType)
{
    return CreatePixelMapUsingAllocatorSync(options, allocatorType);
}

optional<PixelMap> ImageSourceImpl::CreatePixelMapUsingAllocatorSync(optional_view<DecodingOptions> options,
    optional_view<AllocatorType> allocatorType)
{
    std::unique_ptr<ImageSourceTaiheContext> taiheContext = std::make_unique<ImageSourceTaiheContext>();
    taiheContext->rImageSource = nativeImgSrc;
    if (taiheContext->rImageSource == nullptr) {
        IMAGE_LOGE("%{public}s nativeImgSrc is nullptr", __func__);
        return optional<PixelMap>(std::nullopt);
    }

    taiheContext->thisPtr = this;
    if (taiheContext->thisPtr == nullptr) {
        IMAGE_LOGE("%{public}s thisPtr is nullptr", __func__);
        return optional<PixelMap>(std::nullopt);
    }

    DecodingOptions opts = options.value_or(DecodingOptions {});
    if (!ParseDecodeOptions(opts, taiheContext->decodeOpts, taiheContext->index,
        taiheContext->errMsg)) {
        IMAGE_LOGE("DecodeOptions mismatch.");
        ImageTaiheUtils::ThrowExceptionError(IMAGE_BAD_PARAMETER, "DecodeOptions mismatch.");
        return optional<PixelMap>(std::nullopt);
    }

    int32_t allocatorTypeInner = allocatorType.value_or(AllocatorType::key_t::AUTO);
    if (!taiheContext->rImageSource->IsSupportAllocatorType(taiheContext->decodeOpts, allocatorTypeInner)) {
        IMAGE_LOGE("Unsupported allocator type.");
        ImageTaiheUtils::ThrowExceptionError(IMAGE_SOURCE_UNSUPPORTED_ALLOCATOR_TYPE, "Unsupported allocator type.");
        return optional<PixelMap>(std::nullopt);
    }

    CreatePixelMapUsingAllocatorSyncExecute(taiheContext);
    return CreatePixelMapUsingAllocatorSyncComplete(taiheContext);
}

optional<PixelMap> ImageSourceImpl::CreateWideGamutSdrPixelMapSync()
{
    ImageTaiheUtils::HicheckerReport();
    std::unique_ptr<ImageSourceTaiheContext> context = std::make_unique<ImageSourceTaiheContext>();
    context->decodeOpts.isCreateWideGamutSdrPixelMap = true;
    context->decodeOpts.desiredDynamicRange = OHOS::Media::DecodeDynamicRange::AUTO;
    context->rPixelMap = CreatePixelMapInner(this, nativeImgSrc, context->index, context->decodeOpts, context->status);
    return CreatePixelMapComplete(context, false);
}

static bool CheckAsyncContext(std::unique_ptr<ImageSourceTaiheContext> &taiheContext, bool check)
{
    if (taiheContext == nullptr) {
        IMAGE_LOGE("context is nullptr");
        return false;
    }

    if (check) {
        if (taiheContext->errMsg.size() > 0) {
            IMAGE_LOGE("mismatch args");
            taiheContext->status = OHOS::Media::ERROR;
            return false;
        }

        if (taiheContext->rImageSource == nullptr) {
            IMAGE_LOGE("empty context rImageSource");
            taiheContext->status = OHOS::Media::ERROR;
            return false;
        }
    }

    return true;
}

static void CreatePixelMapListSyncWithOptionsExecute(std::unique_ptr<ImageSourceTaiheContext> &taiheContext)
{
    if (!CheckAsyncContext(taiheContext, true)) {
        IMAGE_LOGE("check taiheContext fail");
        return;
    }

    taiheContext->pixelMaps = nullptr;
    uint32_t errorCode = 0;
    uint32_t frameCount = taiheContext->rImageSource->GetFrameCount(errorCode);
    if ((errorCode == OHOS::Media::SUCCESS) && (taiheContext->index >= NUM_0) && (taiheContext->index < frameCount)) {
        taiheContext->decodeOpts.invokeType = OHOS::Media::JS_INTERFACE;
        taiheContext->pixelMaps = taiheContext->rImageSource->CreatePixelMapList(taiheContext->decodeOpts, errorCode);
    }

    if ((errorCode == OHOS::Media::SUCCESS) && taiheContext->pixelMaps != nullptr) {
        taiheContext->status = OHOS::Media::SUCCESS;
    } else {
        IMAGE_LOGE("Create PixelMap List error, error=%{public}u", errorCode);
        taiheContext->errMsg = "Create PixelMap List error";
        taiheContext->status = (errorCode != OHOS::Media::SUCCESS) ? errorCode : OHOS::Media::ERROR;
    }
}

static array<PixelMap> CreatePixelMapListSyncWithOptionsComplete(std::unique_ptr<ImageSourceTaiheContext> &taiheContext)
{
    if (!CheckAsyncContext(taiheContext, false)) {
        IMAGE_LOGE("check taiheContext fail");
        return array<PixelMap>(nullptr, 0);
    }

    std::vector<PixelMap> result;
    if (taiheContext->status == OHOS::Media::SUCCESS && taiheContext->pixelMaps != nullptr) {
        IMAGE_LOGD("CreatePixelMapListSyncWithOptionsComplete array");
        for (auto &pixelMap : *taiheContext->pixelMaps.get()) {
            result.emplace_back(PixelMapImpl::CreatePixelMap(std::move(pixelMap)));
        }
    } else {
        std::string errMsg = (taiheContext->errMsg.size() > 0) ? taiheContext->errMsg : "error status, no message";
        IMAGE_LOGD("Operation failed code:%{public}d, msg:%{public}s", taiheContext->status, errMsg.c_str());
        ImageTaiheUtils::ThrowExceptionError(taiheContext->status, errMsg);
    }
    return array<PixelMap>(result);
}

array<PixelMap> ImageSourceImpl::CreatePixelMapListSyncWithOptions(DecodingOptions const& options)
{
    OHOS::Media::ImageTrace imageTrace("ImageSourceImpl::CreatePixelMapListSyncWithOptions");
    std::unique_ptr<ImageSourceTaiheContext> taiheContext = std::make_unique<ImageSourceTaiheContext>();
    taiheContext->rImageSource = nativeImgSrc;
    if (taiheContext->rImageSource == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::ERR_IMAGE_DATA_ABNORMAL, "nativeImgSrc is nullptr");
        return array<PixelMap>(nullptr, 0);
    }

    taiheContext->thisPtr = this;
    if (taiheContext->thisPtr == nullptr) {
        taiheContext->errMsg = "thisPtr is nullptr";
        IMAGE_LOGE("%{public}s thisPtr is nullptr", __func__);
    }

    if (!ParseDecodeOptions(options, taiheContext->decodeOpts, taiheContext->index,
        taiheContext->errMsg)) {
        IMAGE_LOGE("%{public}s DecodeOptions mismatch.", __func__);
    }

    ImageTaiheUtils::HicheckerReport();
    CreatePixelMapListSyncWithOptionsExecute(taiheContext);
    return CreatePixelMapListSyncWithOptionsComplete(taiheContext);
}

array<PixelMap> ImageSourceImpl::CreatePixelMapListSync()
{
    return CreatePixelMapListSyncWithOptions({});
}

array<PixelMap> ImageSourceImpl::CreatePixelMapListSyncWithOptionalOptions(optional_view<DecodingOptions> options)
{
    return CreatePixelMapListSyncWithOptions(options.value_or(DecodingOptions {}));
}

array<int32_t> ImageSourceImpl::GetDelayTimeListAsync()
{
    return GetDelayTimeListSync();
}

array<int32_t> ImageSourceImpl::GetDelayTimeListPromise()
{
    return GetDelayTimeListSync();
}

array<int32_t> ImageSourceImpl::GetDelayTimeListSync()
{
    OHOS::Media::ImageTrace imageTrace("ImageSourceImpl::GetDelayTimeListSync");

    if (nativeImgSrc == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::ERR_IMAGE_DATA_ABNORMAL, "nativeImgSrc is nullptr.");
        return array<int32_t>(0);
    }

    uint32_t errorCode = 0;
    auto delayTimes = nativeImgSrc->GetDelayTime(errorCode);
    if ((errorCode != OHOS::Media::SUCCESS) || (delayTimes == nullptr)) {
        IMAGE_LOGE("Get DelayTime error, error=%{public}u", errorCode);
        ImageTaiheUtils::ThrowExceptionError((errorCode != OHOS::Media::SUCCESS) ? errorCode : OHOS::Media::ERROR,
            "Get DelayTime error");
        return array<int32_t>(0);
    }

    return array<int32_t>(taihe::copy_data_t{}, delayTimes->data(), delayTimes->size());
}

array<int32_t> ImageSourceImpl::GetDisposalTypeListSync()
{
    OHOS::Media::ImageTrace imageTrace("ImageSourceImpl::GetDisposalTypeListSync");

    if (nativeImgSrc == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::ERR_IMAGE_DATA_ABNORMAL, "nativeImgSrc is nullptr.");
        return array<int32_t>(0);
    }

    uint32_t errorCode = 0;
    auto disposalTypeList = nativeImgSrc->GetDisposalType(errorCode);
    if ((errorCode != OHOS::Media::SUCCESS) || (disposalTypeList == nullptr)) {
        IMAGE_LOGE("Get DisposalType error, error=%{public}u", errorCode);
        ImageTaiheUtils::ThrowExceptionError((errorCode != OHOS::Media::SUCCESS) ? errorCode : OHOS::Media::ERROR,
            "Get DisposalType error");
        return array<int32_t>(0);
    }

    return array<int32_t>(taihe::copy_data_t{}, disposalTypeList->data(), disposalTypeList->size());
}

int32_t ImageSourceImpl::GetFrameCountAsync()
{
    return GetFrameCountSync();
}

int32_t ImageSourceImpl::GetFrameCountPromise()
{
    return GetFrameCountSync();
}

int32_t ImageSourceImpl::GetFrameCountSync()
{
    OHOS::Media::ImageTrace imageTrace("ImageSourceImpl::GetFrameCountSync");

    if (nativeImgSrc == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::ERR_IMAGE_DATA_ABNORMAL, "nativeImgSrc is nullptr.");
        return 0;
    }

    uint32_t errorCode = 0;
    auto frameCount = nativeImgSrc->GetFrameCount(errorCode);
    if (errorCode != OHOS::Media::SUCCESS) {
        IMAGE_LOGE("Get FrameCount error, error=%{public}u", errorCode);
        ImageTaiheUtils::ThrowExceptionError(errorCode, "Get FrameCount error");
        return 0;
    }

    return frameCount;
}

static bool ParsePropertyOptions(std::unique_ptr<ImageSourceTaiheContext> &context,
    optional_view<ImagePropertyOptions> &options)
{
    if (!options->index.has_value()) {
        IMAGE_LOGD("no index");
        return false;
    }
    context->index = options->index.value();
    if (!options->defaultValue.has_value()) {
        IMAGE_LOGD("no defaultValue");
    } else {
        context->defaultValueStr = options->defaultValue.value();
    }
    return true;
}

static void GenerateErrMsg(std::unique_ptr<ImageSourceTaiheContext> &context, std::string &errMsg)
{
    if (context == nullptr) {
        return;
    }
    switch (context->status) {
        case OHOS::Media::ERR_IMAGE_DECODE_EXIF_UNSUPPORT:
            errMsg = "The image does not support EXIF decoding.";
            break;
        case OHOS::Media::ERROR:
            errMsg = "The operation failed.";
            break;
        case OHOS::Media::ERR_IMAGE_DATA_ABNORMAL:
            errMsg = "The image data is abnormal.";
            break;
        case OHOS::Media::ERR_IMAGE_DATA_UNSUPPORT:
            errMsg = "The image data is not supported.";
            break;
        case OHOS::Media::ERR_IMAGE_TOO_LARGE:
            errMsg = "The image data is too large. This status code is thrown when an error occurs during "
                "the process of checking size.";
            break;
        case OHOS::Media::ERR_IMAGE_SOURCE_DATA:
            errMsg = "The image source data is incorrect.";
            break;
        case OHOS::Media::ERR_IMAGE_SOURCE_DATA_INCOMPLETE:
            errMsg = "The image source data is incomplete.";
            break;
        case OHOS::Media::ERR_IMAGE_MISMATCHED_FORMAT:
            errMsg = "The image format does not match.";
            break;
        case OHOS::Media::ERR_IMAGE_UNKNOWN_FORMAT:
            errMsg = "Unknown image format.";
            break;
        case OHOS::Media::ERR_MEDIA_FORMAT_UNSUPPORT:
            errMsg = "The media format is not supported.";
            break;
        case OHOS::Media::ERR_IMAGE_INVALID_PARAMETER:
            errMsg = "Invalid image parameter.";
            break;
        case OHOS::Media::ERR_IMAGE_DECODE_FAILED:
            errMsg = "Failed to decode the image.";
            break;
        case OHOS::Media::ERR_IMAGE_PLUGIN_CREATE_FAILED:
            errMsg = "Failed to create the image plugin.";
            break;
        case OHOS::Media::ERR_IMAGE_DECODE_HEAD_ABNORMAL:
            errMsg = "Failed to decode the image header.";
            break;
        case OHOS::Media::ERR_MEDIA_VALUE_INVALID:
            errMsg = "The EXIF value is invalid.";
            break;
        default:
            errMsg = "There is unknown error happened.";
    }
}

string ImageSourceImpl::GetImagePropertyReturnsPromise(PropertyKey key, optional_view<ImagePropertyOptions> options)
{
    OHOS::Media::ImageTrace imageTrace("ImageSourceImpl::GetImagePropertyReturnsPromise");

    std::unique_ptr<ImageSourceTaiheContext> context = std::make_unique<ImageSourceTaiheContext>();
    if (nativeImgSrc == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "empty native rImageSource");
        return context->valueStr;
    }

    if (options.has_value() && !ParsePropertyOptions(context, options)) {
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "PropertyOptions mismatch");
        return context->valueStr;
    }

    context->keyStr = std::string(key.get_value());
    context->status = nativeImgSrc->GetImagePropertyString(context->index, context->keyStr, context->valueStr);
    if (context->status != OHOS::Media::SUCCESS) {
        if (!context->defaultValueStr.empty()) {
            return context->defaultValueStr;
        }
        std::string errMsg;
        GenerateErrMsg(context, errMsg);
        ImageTaiheUtils::ThrowExceptionError(context->status, errMsg);
    }
    return context->valueStr;
}

optional<string> ImageSourceImpl::GetImagePropertySync(PropertyKey key)
{
    OHOS::Media::ImageTrace imageTrace("ImageSourceImpl::GetImagePropertySync");
    IMAGE_LOGD("GetImagePropertySync IN");

    std::string propertyKey = key.get_value();
    std::string value = "";

    if (nativeImgSrc != nullptr) {
        uint32_t ret = nativeImgSrc->GetImagePropertyStringBySync(NUM_0, propertyKey, value);
        if (ret == OHOS::Media::SUCCESS) {
            IMAGE_LOGD("GetImagePropertySync success");
            return optional<string>(std::in_place, value);
        } else if (ret == OHOS::Media::ERR_IMAGE_PROPERTY_NOT_EXIST) {
            IMAGE_LOGE("%{public}s: Unsupported metadata, errorCode=%{public}u", __func__, ret);
            ImageTaiheUtils::ThrowExceptionError(IMAGE_SOURCE_UNSUPPORTED_METADATA, "Unsupported metadata");
        } else if (ret == OHOS::Media::ERR_IMAGE_SOURCE_DATA) {
            IMAGE_LOGE("%{public}s: Unsupported MIME type, errorCode=%{public}u", __func__, ret);
            ImageTaiheUtils::ThrowExceptionError(IMAGE_SOURCE_UNSUPPORTED_MIMETYPE, "Unsupported MIME type");
        } else if (ret == OHOS::Media::ERR_IMAGE_DECODE_EXIF_UNSUPPORT) {
            IMAGE_LOGE("%{public}s: Bad source, errorCode=%{public}u", __func__, ret);
            ImageTaiheUtils::ThrowExceptionError(IMAGE_BAD_SOURCE, "Bad source");
        } else {
            ImageTaiheUtils::ThrowExceptionError(OHOS::Media::ERROR, "There is a generic taihe failure!");
        }
        return optional<string>(std::nullopt);
    } else {
        ImageTaiheUtils::ThrowExceptionError("empty native image source");
        return optional<string>(std::nullopt);
    }
}

static void GetImagePropertiesExecute(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    if (context == nullptr) {
        IMAGE_LOGE("empty context");
        return;
    }
    uint32_t status = OHOS::Media::SUCCESS;
    for (auto keyStrIt = context->keyStrArray.begin(); keyStrIt != context->keyStrArray.end(); ++keyStrIt) {
        std::string valueStr = "";
        status = context->rImageSource->GetImagePropertyString(0, *keyStrIt, valueStr);
        if (status == OHOS::Media::SUCCESS) {
            context->kVStrArray.emplace_back(std::make_pair(*keyStrIt, valueStr));
        } else {
            context->kVStrArray.emplace_back(std::make_pair(*keyStrIt, ""));
            context->errMsgArray.insert(std::make_pair(status, *keyStrIt));
            IMAGE_LOGE("errCode: %{public}u , exif key: %{public}s", status, keyStrIt->c_str());
        }
    }
    context->status = context->kVStrArray.size() == context->errMsgArray.size() ?
        OHOS::Media::ERROR : OHOS::Media::SUCCESS;
}

static PropertyValue CreatePropertyValue(const std::string& valueStr)
{
    if (!valueStr.empty()) {
        return PropertyValue::make_type_string(valueStr);
    } else {
        return PropertyValue::make_type_null();
    }
}

map<string, PropertyValue> CreatePropertiesRecord(
    std::vector<std::pair<std::string, std::string>> recordParameters)
{
    map<string, PropertyValue> result;
    for (size_t index = 0; index < recordParameters.size(); ++index) {
        PropertyValue value = CreatePropertyValue(recordParameters[index].second);
        result.emplace(recordParameters[index].first, value);
    }

    IMAGE_LOGD("Get record parameters info success.");
    return result;
}

void CreateObtainErrorArray(std::multimap<std::int32_t, std::string> errMsgArray)
{
    for (auto it = errMsgArray.begin(); it != errMsgArray.end(); ++it) {
        std::string errMsg;
        int32_t errCode = it->first;
        if (errCode == OHOS::Media::ERR_IMAGE_DECODE_ABNORMAL) {
            errMsg = "The image source data is incorrect! exif key: " + it->second;
        } else if (errCode == OHOS::Media::ERR_IMAGE_UNKNOWN_FORMAT) {
            errMsg = "Unknown image format! exif key: " + it->second;
        } else if (errCode == OHOS::Media::ERR_IMAGE_DECODE_FAILED) {
            errMsg = "Failed to decode the image! exif key: " + it->second;
        } else {
            errCode = OHOS::Media::ERROR;
            errMsg = "There is generic taihe failure! exif key: " + it->second;
        }
        ImageTaiheUtils::ThrowExceptionError(errCode, errMsg);
    }

    IMAGE_LOGD("Create obtain error array success.");
}

std::vector<std::string> GetStringArrayArgument(array_view<PropertyKey> key)
{
    std::vector<std::string> keyStrArray;

    for (uint32_t i = 0; i < key.size(); i++) {
        keyStrArray.emplace_back(key[i].get_value());
    }

    IMAGE_LOGD("Get string argument success.");
    return keyStrArray;
}

map<string, PropertyValue> ImageSourceImpl::GetImagePropertiesSync(array_view<PropertyKey> key)
{
    OHOS::Media::ImageTrace imageTrace("ImageSourceImpl::GetImagePropertiesSync");

    map<string, PropertyValue> result;
    std::unique_ptr<ImageSourceTaiheContext> context = std::make_unique<ImageSourceTaiheContext>();
    if (nativeImgSrc == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "empty native rImageSource");
        return result;
    }
    context->rImageSource = nativeImgSrc;
    context->keyStrArray = GetStringArrayArgument(key);
    if (context->keyStrArray.size() == 0) return result;

    GetImagePropertiesExecute(context);

    if (context->status == OHOS::Media::SUCCESS) {
        result = CreatePropertiesRecord(context->kVStrArray);
    } else {
        CreateObtainErrorArray(context->errMsgArray);
    }
    return result;
}

void CreateModifyErrorArray(const std::unique_ptr<ImageSourceTaiheContext> &context)
{
    for (auto it = context->errMsgArray.rbegin(); it != context->errMsgArray.rend(); ++it) {
        if (it->first == OHOS::Media::ERR_MEDIA_WRITE_PARCEL_FAIL) {
            if (context->fdIndex != INVALID_FD) {
                ImageTaiheUtils::ThrowExceptionError(it->first,
                    "Failed to write EXIF data to the file. The file may be read-only or inaccessible. exif key: " +
                    it->second);
            } else if (context->sourceBuffer != nullptr && context->sourceBufferSize != 0) {
                ImageTaiheUtils::ThrowExceptionError(it->first,
                    "Failed to write EXIF data because in-memory image sources do not support metadata modification. "
                    "exif key: " + it->second);
            } else {
                ImageTaiheUtils::ThrowExceptionError(it->first,
                    "Failed to write EXIF data to the image source. exif key: " + it->second);
            }
        } else if (it->first == OHOS::Media::ERR_MEDIA_OUT_OF_RANGE) {
            ImageTaiheUtils::ThrowExceptionError(it->first,
                "The EXIF value is out of the supported range. exif key: " + it->second);
        } else if (it->first == OHOS::Media::ERR_IMAGE_DECODE_EXIF_UNSUPPORT) {
            ImageTaiheUtils::ThrowExceptionError(it->first,
                "Failed to modify the EXIF property because the EXIF data or requested EXIF key is not supported. "
                "exif key: " + it->second);
        } else if (it->first == OHOS::Media::ERR_MEDIA_VALUE_INVALID) {
            ImageTaiheUtils::ThrowExceptionError(it->first, it->second);
        } else {
            ImageTaiheUtils::ThrowExceptionError(OHOS::Media::ERROR,
                "There is generic taihe failure! exif key: " + it->second);
        }
    }

    IMAGE_LOGD("Create modify error array success.");
}

static void ModifyImagePropertyComplete(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    if (context == nullptr) {
        IMAGE_LOGE("context is nullptr");
        return;
    }

    if (context->status == OHOS::Media::SUCCESS) {
        IMAGE_LOGI("ModifyImageProperty success.");
        return;
    }

    if (context->isBatch) {
        CreateModifyErrorArray(context);
    } else {
        if (context->status == OHOS::Media::ERR_MEDIA_WRITE_PARCEL_FAIL) {
            if (context->fdIndex != INVALID_FD) {
                ImageTaiheUtils::ThrowExceptionError(context->status,
                    "Failed to write EXIF data to the file. The file may be read-only or inaccessible.");
            } else if (context->sourceBuffer != nullptr && context->sourceBufferSize != 0) {
                ImageTaiheUtils::ThrowExceptionError(context->status,
                    "Failed to write EXIF data because in-memory image sources do not support metadata modification.");
            } else {
                ImageTaiheUtils::ThrowExceptionError(context->status,
                    "Failed to write EXIF data to the image source.");
            }
        } else if (context->status == OHOS::Media::ERR_MEDIA_OUT_OF_RANGE) {
            const std::string errMsg = context->errMsg.empty() ?
                "The EXIF value is out of the supported range." : context->errMsg;
            ImageTaiheUtils::ThrowExceptionError(context->status, errMsg);
        } else if (context->status == OHOS::Media::ERR_IMAGE_DECODE_EXIF_UNSUPPORT) {
            ImageTaiheUtils::ThrowExceptionError(context->status,
                "Failed to modify the image property because the EXIF data or requested EXIF key is not supported.");
        } else if (context->status == OHOS::Media::ERR_MEDIA_VALUE_INVALID) {
            ImageTaiheUtils::ThrowExceptionError(context->status, context->errMsg);
        } else {
            ImageTaiheUtils::ThrowExceptionError(context->status,
                "There is generic taihe failure!");
        }
    }
}

static uint32_t CheckExifDataValue(const std::string &key, const std::string &value, std::string &errorInfo)
{
    auto status = static_cast<uint32_t>(OHOS::Media::ExifMetadatFormatter::Validate(key, value));
    if (status != OHOS::Media::SUCCESS) {
        errorInfo = key + " has invalid exif value: ";
        errorInfo.append(value);
    }
    return status;
}

static void ModifyImagePropertyExecute(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    if (context == nullptr) {
        IMAGE_LOGE("empty context");
        return;
    }
    if (context->rImageSource == nullptr) {
        IMAGE_LOGE("rImageSource is nullptr");
        return;
    }
    IMAGE_LOGD("ModifyImagePropertyExecute CheckExifDataValue");
    uint32_t status = CheckExifDataValue(context->keyStr, context->valueStr, context->errMsg);
    IMAGE_LOGD("ModifyImagePropertyExecute Check ret status: %{public}d", status);
    if (status != OHOS::Media::SUCCESS) {
        IMAGE_LOGE("There is invalid exif data parameter");
        context->status = status;
        return;
    }
    context->status = context->rImageSource->ModifyImagePropertyEx(context->index, context->keyStr, context->valueStr);
}

void ImageSourceImpl::ModifyImagePropertySync(PropertyKey key, string_view value)
{
    OHOS::Media::ImageTrace imageTrace("ImageSourceImpl::ModifyImagePropertySync");

    std::unique_ptr<ImageSourceTaiheContext> context = std::make_unique<ImageSourceTaiheContext>();
    if (nativeImgSrc == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "empty native rImageSource");
        return;
    }
    context->rImageSource = nativeImgSrc;

    context->keyStr = std::string(key.get_value());
    context->valueStr = std::string(value);

    context->pathName = ImageSourceImpl::filePath_;
    context->fdIndex = ImageSourceImpl::fileDescriptor_;
    context->sourceBuffer = ImageSourceImpl::fileBuffer_;
    context->sourceBufferSize = ImageSourceImpl::fileBufferSize_;

    ModifyImagePropertyExecute(context);
    ModifyImagePropertyComplete(context);
}

static void ModifyImagePropertiesExecute(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    if (context == nullptr) {
        IMAGE_LOGE("empty context");
        return;
    }
    uint32_t status = OHOS::Media::SUCCESS;
    for (auto recordIterator = context->kVStrArray.begin(); recordIterator != context->kVStrArray.end();
        ++recordIterator) {
        IMAGE_LOGD("CheckExifDataValue");
        status = CheckExifDataValue(recordIterator->first, recordIterator->second, context->errMsg);
        IMAGE_LOGD("Check ret status: %{public}d", status);
        if (status != OHOS::Media::SUCCESS) {
            IMAGE_LOGE("There is invalid exif data parameter");
            context->errMsgArray.insert(std::make_pair(status, context->errMsg));
            continue;
        }
        status = context->rImageSource->ModifyImagePropertyEx(0, recordIterator->first, recordIterator->second);
        if (status != OHOS::Media::SUCCESS) {
            context->errMsgArray.insert(std::make_pair(status, recordIterator->first));
        }
    }
    context->status = context->errMsgArray.size() > 0 ? OHOS::Media::ERROR : OHOS::Media::SUCCESS;
}

std::vector<std::pair<std::string, std::string>> GetRecordArgument(map_view<string, PropertyValue> records)
{
    std::vector<std::pair<std::string, std::string>> kVStrArray;

    for (const auto& [key, value] : records) {
        std::string valueStr;
        if (value.holds_type_string()) {
            valueStr = std::string(value.get_type_string_ref());
        } else if (value.holds_type_null()) {
            valueStr = "";
        }
        kVStrArray.push_back(std::make_pair(std::string(key), valueStr));
    }

    IMAGE_LOGD("Get record argument success.");
    return kVStrArray;
}

void ImageSourceImpl::ModifyImagePropertiesSync(map_view<string, PropertyValue> records)
{
    OHOS::Media::ImageTrace imageTrace("ImageSourceImpl::ModifyImagePropertiesSync");

    std::unique_ptr<ImageSourceTaiheContext> context = std::make_unique<ImageSourceTaiheContext>();
    if (nativeImgSrc == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "empty native rImageSource");
        return;
    }
    context->rImageSource = nativeImgSrc;

    context->kVStrArray = GetRecordArgument(records);
    if (context->kVStrArray.size() == 0) return;
    context->isBatch = true;

    context->pathName = ImageSourceImpl::filePath_;
    context->fdIndex = ImageSourceImpl::fileDescriptor_;
    context->sourceBuffer = ImageSourceImpl::fileBuffer_;
    context->sourceBufferSize = ImageSourceImpl::fileBufferSize_;

    ModifyImagePropertiesExecute(context);
    ModifyImagePropertyComplete(context);
}

static void UpdateDataExecute(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    if (context == nullptr) {
        IMAGE_LOGE("empty context");
        return;
    }

    uint8_t *buffer = static_cast<uint8_t*>(context->updataBuffer);
    if (context->updataBufferOffset < context->updataBufferSize) {
        buffer = buffer + context->updataBufferOffset;
    }

    uint32_t lastSize = context->updataBufferSize - context->updataBufferOffset;
    uint32_t size = context->updataLength < lastSize ? context->updataLength : lastSize;

    uint32_t res = context->rImageSource->UpdateData(buffer, size,
                                                     context->isCompleted);
    context->isSuccess = res == 0;
#if defined(_WIN32) || defined(_APPLE) || defined(ANDROID_PLATFORM) || defined(IOS_PLATFORM)
    if (context->isSuccess && context->thisPtr != nullptr) {
        auto incPixelMap = context->thisPtr->GetIncrementalPixelMap();
        if (incPixelMap != nullptr) {
            uint8_t decodeProgress = 0;
            uint32_t err = incPixelMap->PromoteDecoding(decodeProgress);
            if (!(err == OHOS::Media::SUCCESS ||
                (err == OHOS::Media::ERR_IMAGE_SOURCE_DATA_INCOMPLETE && !context->isCompleted))) {
                IMAGE_LOGE("UpdateData PromoteDecoding error");
                context->isSuccess = false;
            }
            if (context->isCompleted) {
                incPixelMap->DetachFromDecoding();
            }
        }
    }
#endif
}

static void ModifyImagePropertiesEnhancedExecute(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    IMAGE_LOGI("ModifyImagePropertiesEnhanced start.");
    auto start = std::chrono::high_resolution_clock::now();
    if (context == nullptr || context->rImageSource == nullptr) {
        IMAGE_LOGE("empty context");
        return;
    }

    context->status = context->rImageSource->ModifyImagePropertiesEx(0, context->kVStrArray);
    if (context->status != OHOS::Media::SUCCESS) {
        auto unsupportedKeys = context->rImageSource->GetModifyExifUnsupportedKeys();
        if (!unsupportedKeys.empty()) {
            context->errMsg = "Failed to modify unsupported keys:";
            for (auto &key : unsupportedKeys) {
                context->errMsg.append(" ").append(key);
            }
        }
    }

    auto end = std::chrono::high_resolution_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
    IMAGE_LOGI("ModifyImagePropertiesEnhanced end, cost: %{public}llu ms", duration.count());
}

void ImageSourceImpl::ModifyImagePropertiesEnhancedSync(map_view<string, PropertyValue> records)
{
    OHOS::Media::ImageTrace imageTrace("ImageSourceImpl::ModifyImagePropertiesEnhancedSync");

    std::unique_ptr<ImageSourceTaiheContext> context = std::make_unique<ImageSourceTaiheContext>();
    if (nativeImgSrc == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::ERR_IMAGE_WRITE_PROPERTY_FAILED, "empty native rImageSource");
        return;
    }
    context->rImageSource = nativeImgSrc;

    context->kVStrArray = GetRecordArgument(records);
    if (context->kVStrArray.size() == 0) return;

    context->pathName = ImageSourceImpl::filePath_;
    context->fdIndex = ImageSourceImpl::fileDescriptor_;
    context->sourceBuffer = ImageSourceImpl::fileBuffer_;
    context->sourceBufferSize = ImageSourceImpl::fileBufferSize_;

    ModifyImagePropertiesEnhancedExecute(context);

    if (context->status != OHOS::Media::SUCCESS) {
        const auto &[errCode, errMsg] = OHOS::Media::ImageErrorConvert::ModifyImagePropertiesEnhancedMakeErrMsg(
            context->status, context->errMsg);
        ImageTaiheUtils::ThrowExceptionError(errCode, errMsg);
    }
}

static void modifyImageAllPropertiesExecute(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    IMAGE_LOGI("modifyImageAllPropertiesExecute start.");
    auto start = std::chrono::high_resolution_clock::now();
    if (context == nullptr || context->rImageSource == nullptr) {
        IMAGE_LOGE("empty context");
        return;
    }
    context->rImageSource->SetSystemApi(true);
    context->status = context->rImageSource->ModifyImagePropertiesEx(0, context->kVStrArray);
    if (context->status != OHOS::Media::SUCCESS) {
        auto unsupportedKeys = context->rImageSource->GetModifyExifUnsupportedKeys();
        if (!unsupportedKeys.empty()) {
            context->errMsg = "Failed to modify unsupported keys:";
            for (auto &key : unsupportedKeys) {
                context->errMsg.append(" ").append(key);
            }
        }
    }

    auto end = std::chrono::high_resolution_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
    IMAGE_LOGI("ModifyImagePropertiesEnhanced end, cost: %{public}llu ms", duration.count());
}

void ImageSourceImpl::modifyImageAllPropertiesSync(map_view<string, PropertyValue> records)
{
    OHOS::Media::ImageTrace imageTrace("ImageSourceImpl::modifyImageAllPropertiesSync");

    if (!OHOS::Media::ImageSystemProperties::IsSystemApp()) {
        IMAGE_LOGE("This interface can be called only by system apps");
        ImageTaiheUtils::ThrowExceptionError(IMAGE_PERMISSIONS_FAILED,
            "This interface can be called only by system apps");
        return;
    }

    std::unique_ptr<ImageSourceTaiheContext> context = std::make_unique<ImageSourceTaiheContext>();
    if (nativeImgSrc == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::ERR_IMAGE_WRITE_PROPERTY_FAILED, "empty native rImageSource");
        return;
    }
    context->rImageSource = nativeImgSrc;

    context->kVStrArray = GetRecordArgument(records);
    if (context->kVStrArray.size() == 0) return;

    context->pathName = ImageSourceImpl::filePath_;
    context->fdIndex = ImageSourceImpl::fileDescriptor_;
    context->sourceBuffer = ImageSourceImpl::fileBuffer_;
    context->sourceBufferSize = ImageSourceImpl::fileBufferSize_;

    modifyImageAllPropertiesExecute(context);

    if (context->status != OHOS::Media::SUCCESS) {
        const auto &[errCode, errMsg] = OHOS::Media::ImageErrorConvert::ModifyImagePropertiesEnhancedMakeErrMsg(
            context->status, context->errMsg);
        ImageTaiheUtils::ThrowExceptionError(errCode, errMsg);
    }
}

void ImageSourceImpl::UpdateDataAsync(array_view<uint8_t> buf, bool isFinished, int32_t offset, int32_t length)
{
    UpdateDataSync(buf, isFinished, offset, length);
}

void ImageSourceImpl::UpdateDataPromise(array_view<uint8_t> buf, bool isFinished, int32_t offset, int32_t length)
{
    UpdateDataSync(buf, isFinished, offset, length);
}

void ImageSourceImpl::UpdateDataSync(array_view<uint8_t> buf, bool isFinished, int32_t offset, int32_t length)
{
    std::unique_ptr<ImageSourceTaiheContext> taiheContext = std::make_unique<ImageSourceTaiheContext>();
    taiheContext->thisPtr = this;
    if (nativeImgSrc == nullptr) {
        ImageTaiheUtils::ThrowExceptionError("empty native rImageSource");
        return;
    }
    taiheContext->rImageSource = nativeImgSrc;
    if (buf.empty()) {
        ImageTaiheUtils::ThrowExceptionError("empty buf");
        return;
    }
    if (offset < 0 || length < 0 || static_cast<size_t>(offset) > buf.size() ||
        static_cast<size_t>(length) > buf.size() - static_cast<size_t>(offset)) {
        ImageTaiheUtils::ThrowExceptionError("offset or length out of range");
        return;
    }
    taiheContext->updataBuffer = buf.data();
    taiheContext->updataBufferSize = buf.size();

    taiheContext->isCompleted = isFinished;
    taiheContext->updataBufferOffset = static_cast<uint32_t>(offset);
    taiheContext->updataLength = static_cast<uint32_t>(length);

    UpdateDataExecute(taiheContext);
    if (!taiheContext->isSuccess) {
        ImageTaiheUtils::ThrowExceptionError("UpdateDataExecute error");
    }
}

void ImageSourceImpl::ReleaseAsync()
{
    ReleaseSync();
}

void ImageSourceImpl::ReleasePromise()
{
    ReleaseSync();
}

void ImageSourceImpl::ReleaseSync()
{
    if (!isRelease) {
        if (nativeImgSrc != nullptr) {
            nativeImgSrc = nullptr;
        }
        isRelease = true;
    }
}

#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
static bool ParseDecodingOptionsForPicture(DecodingOptionsForPicture const& options,
    OHOS::Media::DecodingOptionsForPicture &dst, std::string &errMsg)
{
    constexpr size_t maxAuxTypeCnt = 32U;
    size_t auxPicTypeCount = std::min(options.desiredAuxiliaryPictures.size(), maxAuxTypeCnt);
    for (size_t i = 0; i < auxPicTypeCount; i++) {
        int32_t type = options.desiredAuxiliaryPictures[i];
        if (ImageTaiheUtils::GetTaiheSupportedAuxTypes().count(static_cast<OHOS::Media::AuxiliaryPictureType>(type))) {
            dst.desireAuxiliaryPictures.emplace(OHOS::Media::AuxiliaryPictureType(type));
            IMAGE_LOGD("desireAuxiliaryPictures[%{public}zu]: %{public}d", i, type);
        } else {
            IMAGE_LOGE("unknown auxiliary picture type: %{public}d", type);
            return false;
        }
    }

    if (!ParsePixelFormat(options.desiredPixelFormat, dst.desiredPixelFormat, "desiredPixelFormat", errMsg)) {
        return false;
    }

    if (options.desiredSize.has_value()) {
        dst.desiredSizeForMainPixelMap.width = options.desiredSize.value().width;
        dst.desiredSizeForMainPixelMap.height = options.desiredSize.value().height;
        IMAGE_LOGD("desiredSize: %{public}d, %{public}d",
            dst.desiredSizeForMainPixelMap.width, dst.desiredSizeForMainPixelMap.height);
    }

    return true;
}

static void CreatePictureExecute(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    IMAGE_LOGD("CreatePictureExecute IN");
    uint32_t errorCode;
    context->rPicture = context->rImageSource->CreatePicture(context->decodingOptsForPicture, errorCode);
    if (context->rPicture != nullptr) {
        context->status = OHOS::Media::SUCCESS;
    } else {
        context->status = errorCode;
    }
    IMAGE_LOGD("CreatePictureExecute OUT");
}

static optional<Picture> CreatePictureComplete(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    IMAGE_LOGD("CreatePictureComplete IN");
    if (context->status != OHOS::Media::SUCCESS || context->rPicture == nullptr) {
        std::pair<int32_t, std::string> errorMsg(static_cast<int32_t>(IMAGE_DECODE_FAILED), "Create Picture error");
        context->errMsgArray.insert(errorMsg);
        for (const auto &[errorCode, errMsg] : context->errMsgArray) {
            ImageTaiheUtils::ThrowExceptionError(errorCode, errMsg);
        }
        return optional<Picture>(std::nullopt);
    }
    IMAGE_LOGD("CreatePictureComplete OUT");
    auto res = PictureImpl::CreatePicture(context->rPicture);
    return optional<Picture>(std::in_place, res);
}

optional<Picture> ImageSourceImpl::CreatePictureSync(optional_view<DecodingOptionsForPicture> options)
{
    std::unique_ptr<ImageSourceTaiheContext> taiheContext = std::make_unique<ImageSourceTaiheContext>();
    taiheContext->thisPtr = this;
    if (nativeImgSrc == nullptr) {
        IMAGE_LOGE("empty native rImageSource");
        return optional<Picture>(std::nullopt);
    }
    taiheContext->rImageSource = nativeImgSrc;

    if (!options.has_value()) {
        taiheContext->decodingOptsForPicture.desireAuxiliaryPictures = {
            ImageTaiheUtils::GetTaiheSupportedAuxTypes().begin(),
            ImageTaiheUtils::GetTaiheSupportedAuxTypes().end()
        };
    } else {
        if (!ParseDecodingOptionsForPicture(options.value(), taiheContext->decodingOptsForPicture,
            taiheContext->errMsg)) {
            ImageTaiheUtils::ThrowExceptionError(IMAGE_BAD_PARAMETER, "DecodingOptionsForPicture mismatch");
            return optional<Picture>(std::nullopt);
        }
    }

    CreatePictureExecute(taiheContext);
    return CreatePictureComplete(taiheContext);
}

optional<Picture> ImageSourceImpl::CreatePictureAtIndexSync(int32_t index)
{
    if (nativeImgSrc == nullptr) {
        ImageTaiheUtils::ThrowExceptionError("empty native rImageSource");
        return optional<Picture>(std::nullopt);
    }

    uint32_t errCode = OHOS::Media::ERR_MEDIA_INVALID_VALUE;
    auto picture = nativeImgSrc->CreatePictureAtIndex(index, errCode);
    if (errCode != OHOS::Media::SUCCESS || picture == nullptr) {
        auto errMsg = OHOS::Media::ImageErrorConvert::CreatePictureAtIndexMakeErrMsg(errCode);
        ImageTaiheUtils::ThrowExceptionError(errMsg.first, errMsg.second);
        return optional<Picture>(std::nullopt);
    }
    auto res = make_holder<PictureImpl, Picture>(std::move(picture));
    return optional<Picture>(std::in_place, res);
}

static void ParseDecodeOptionsForThumbnail(optional_view<DecodingOptionsForThumbnail> options,
    OHOS::Media::DecodingOptionsForThumbnail &dOpts)
{
    if (!options.has_value()) {
        IMAGE_LOGD("no options");
        return;
    }

    if (options.value().generateThumbnailIfAbsent.has_value()) {
        dOpts.generateThumbnailIfAbsent = options.value().generateThumbnailIfAbsent.value();
    }
    if (options.value().maxGeneratedPixelDimension.has_value()) {
        dOpts.maxGeneratedPixelDimension = options.value().maxGeneratedPixelDimension.value();
    }
}

static void CreateThumbnailExecute(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    IMAGE_LOGD("CreateThumbnailExecute IN");
    context->rPixelMap = context->rImageSource->CreateThumbnail(context->decodingOptsForThumbnail, context->status);
    if (context->status != OHOS::Media::SUCCESS) {
        context->errMsgArray.emplace(OHOS::Media::ImageErrorConvert::CreateThumbnailMakeErrMsg(context->status));
    }
    IMAGE_LOGD("CreateThumbnailExecute OUT");
}

static optional<PixelMap> CreateThumbnailComplete(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    IMAGE_LOGD("CreateThumbnailComplete IN");
    CHECK_ERROR_RETURN_RET_LOG(context == nullptr, optional<PixelMap>(std::nullopt), "context is nullptr");
    if (context->status == OHOS::Media::SUCCESS && context->rPixelMap != nullptr) {
        auto res = PixelMapImpl::CreatePixelMap(context->rPixelMap);
        return optional<PixelMap>(std::in_place, res);
    }
    for (const auto &[errorCode, errMsg] : context->errMsgArray) {
        ImageTaiheUtils::ThrowExceptionError(errorCode, errMsg);
    }
    IMAGE_LOGD("CreateThumbnailComplete OUT");
    return optional<PixelMap>(std::nullopt);
}

optional<PixelMap> ImageSourceImpl::CreateThumbnailSync(optional_view<DecodingOptionsForThumbnail> options)
{
    if (nativeImgSrc == nullptr) {
        IMAGE_LOGE("%{public}s: nativeImgSrc is nullptr", __func__);
        return optional<PixelMap>(std::nullopt);
    }

    std::unique_ptr<ImageSourceTaiheContext> taiheContext = std::make_unique<ImageSourceTaiheContext>();
    taiheContext->rImageSource = nativeImgSrc;
    ParseDecodeOptionsForThumbnail(options, taiheContext->decodingOptsForThumbnail);

    CreateThumbnailExecute(taiheContext);
    return CreateThumbnailComplete(taiheContext);
}

optional<PixelMap> ImageSourceImpl::CreateThumbnailPromise(optional_view<DecodingOptionsForThumbnail> options)
{
    return CreateThumbnailSync(options);
}
#endif

array<string> ImageSourceImpl::GetSupportedFormats()
{
    if (nativeImgSrc == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::ERR_IMAGE_DATA_ABNORMAL, "nativeImgSrc is nullptr.");
        return array<string>(0);
    }
    std::set<std::string> formats;
    nativeImgSrc->GetSupportedFormats(formats);
    std::vector<std::string> vec(formats.begin(), formats.end());
    return ImageTaiheUtils::ToTaiheArrayString(vec);
}

ImageRawData ImageSourceImpl::CreateImageRawData()
{
    if (nativeImgSrc == nullptr) {
        ImageTaiheUtils::ThrowExceptionError("nativeImgSrc is nullptr");
        return ImageRawData{};
    }

    std::vector<uint8_t> data;
    uint32_t bitsPerSample = 0;
    uint32_t errorCode = nativeImgSrc->GetImageRawData(data, bitsPerSample);
    if (errorCode != OHOS::Media::SUCCESS) {
        const auto &[errCode, errMsg] = OHOS::Media::ImageErrorConvert::CreateImageRawDataMakeErrMsg(errorCode);
        ImageTaiheUtils::ThrowExceptionError(errCode, errMsg);
        return ImageRawData{};
    }
    ImageRawData res = {
        .buffer = ImageTaiheUtils::CreateTaiheArrayBuffer(data.data(), data.size()),
        .bitsPerPixel = static_cast<int32_t>(bitsPerSample),
    };
    return res;
}

OHOS::Media::MetadataType GetMetadataTypeByKey(const std::string &key)
{
    static const std::unordered_map<std::string, OHOS::Media::MetadataType> KEY_TYPE_MAP = [] {
        std::unordered_map<std::string, OHOS::Media::MetadataType> mapping;
        for (const auto &[type, _] : OHOS::Media::ExifMetadata::GetExifMetadataMap()) {
            mapping[type] = OHOS::Media::MetadataType::EXIF;
        }
        for (const auto &[type, _] : OHOS::Media::ExifMetadata::GetHwMetadataMap()) {
            mapping[type] = OHOS::Media::MetadataType::HW_MAKER_NOTE;
        }
        for (const auto &[type, _] : OHOS::Media::ExifMetadata::GetHeifsMetadataMap()) {
            mapping[type] = OHOS::Media::MetadataType::HEIFS;
        }
        for (const auto &[type, _] : OHOS::Media::ExifMetadata::GetFragmentMetadataMap()) {
            mapping[type] = OHOS::Media::MetadataType::FRAGMENT;
        }
        for (const auto &[type, _] : OHOS::Media::ExifMetadata::GetGifMetadataMap()) {
            mapping[type] = OHOS::Media::MetadataType::GIF;
        }
        for (const auto &[type, _] : OHOS::Media::ExifMetadata::GetDngMetadataMap()) {
            mapping[type] = OHOS::Media::MetadataType::DNG;
        }
        for (const auto &[type, _] : OHOS::Media::ExifMetadata::GetWebPMetadataMap()) {
            mapping[type] = OHOS::Media::MetadataType::WEBP;
        }
        for (const auto &[type, _] : OHOS::Media::ExifMetadata::GetPngMetadataMap()) {
            mapping[type] = OHOS::Media::MetadataType::PNG;
        }
        for (const auto &[type, _] : OHOS::Media::ExifMetadata::GetJfifMetadataMap()) {
            mapping[type] = OHOS::Media::MetadataType::JFIF;
        }
        for (const auto &[type, _] : OHOS::Media::ExifMetadata::GetTiffMetadataMap()) {
            mapping[type] = OHOS::Media::MetadataType::TIFF;
        }
        for (const auto &[type, _] : OHOS::Media::ExifMetadata::GetAvisMetadataMap()) {
            mapping[type] = OHOS::Media::MetadataType::AVIS;
        }
        return mapping;
    }();
    auto it = KEY_TYPE_MAP.find(key);
    return it != KEY_TYPE_MAP.end() ? it->second : OHOS::Media::MetadataType::UNKNOWN;
}

static auto GetMetadataTypesFromKeys(std::vector<std::string> &keyStrArray)
{
    std::set<OHOS::Media::MetadataType> metadataTypesSet;
    for (const auto &keyStr : keyStrArray) {
        metadataTypesSet.emplace(GetMetadataTypeByKey(keyStr));
    }
    return metadataTypesSet;
}

static void ReadImageMetadataObjects(std::unique_ptr<ImageSourceTaiheContext> &context,
    const std::set<OHOS::Media::MetadataType> &metadataTypesSet)
{
    CHECK_ERROR_RETURN(context == nullptr);

    const auto shouldReadType = [&metadataTypesSet](OHOS::Media::MetadataType type) -> bool {
        return metadataTypesSet.count(type);
    };

    uint32_t errorCode = OHOS::Media::ERROR;
    if (shouldReadType(OHOS::Media::MetadataType::EXIF) ||
        shouldReadType(OHOS::Media::MetadataType::HW_MAKER_NOTE)) {
        context->rExifMetadata = context->rImageSource->GetExifMetadata();
    }
    if (shouldReadType(OHOS::Media::MetadataType::HEIFS)) {
        context->rHeifsMetadata = context->rImageSource->GetHeifsMetadata(context->index, errorCode);
    }
    if (shouldReadType(OHOS::Media::MetadataType::WEBP)) {
        context->rWebPMetadata = context->rImageSource->GetWebPMetadata(context->index, errorCode);
    }
    if (shouldReadType(OHOS::Media::MetadataType::PNG)) {
        (void)context->rImageSource->GetPngMetadata(context->rPngMetadata);
    }
    if (shouldReadType(OHOS::Media::MetadataType::JFIF)) {
        (void)context->rImageSource->GetJfifMetadata(context->rJfifMetadata);
    }
    if (shouldReadType(OHOS::Media::MetadataType::GIF)) {
        context->rGifMetadata = context->rImageSource->GetGifMetadata(context->index, errorCode);
    }
    if (shouldReadType(OHOS::Media::MetadataType::XMP)) {
        context->rXMPMetadata = context->rImageSource->ReadXMPMetadata(errorCode);
    }
    if (shouldReadType(OHOS::Media::MetadataType::AVIS)) {
        context->rAvisMetadata = context->rImageSource->GetAvisMetadata(context->index, errorCode);
    }
}

static void GetAllMetadataProperties(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    CHECK_ERROR_RETURN(context == nullptr);
    auto allProperties = context->rImageSource->GetAllPropertiesWithType(context->index);

    // Handle errorCode (As long as 1 Metadata object exists, status is considered as SUCCESS)
    const bool hasXMP = (context->rXMPMetadata != nullptr);
    const uint32_t status = (hasXMP || !allProperties.empty()) ? OHOS::Media::SUCCESS : OHOS::Media::ERROR;
    context->status = status;

    if (context->status != OHOS::Media::SUCCESS) {
        IMAGE_LOGE("%{public}s Failed to get any properties, index: %{public}u", __func__, context->index);
        context->errMsgArray.emplace(OHOS::Media::ERROR, "AllProperties");
    }

    context->kValueTypeArray = std::move(allProperties);
}

static void ReadImageMetadataProperties(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    CHECK_ERROR_RETURN(context == nullptr);

    if (context->keyStrArray.empty()) {
        GetAllMetadataProperties(context);
    } else {
        uint32_t status = OHOS::Media::SUCCESS;
        for (const auto &keyStr : context->keyStrArray) {
            OHOS::Media::MetadataValue metadataValue;
            status = context->rImageSource->GetImagePropertyByType(context->index, keyStr, metadataValue);
            if (status == OHOS::Media::SUCCESS) {
                metadataValue.key = keyStr;
                metadataValue.type = OHOS::Media::ExifMetadata::GetPropertyValueType(metadataValue.key);
                context->kValueTypeArray.emplace_back(metadataValue);
            } else {
                context->errMsgArray.emplace(status, keyStr);
                IMAGE_LOGE("%{public}s: errCode: %{public}u, exif key: %{public}s", __func__, status, keyStr.c_str());
            }
        }
        context->status = (context->keyStrArray.size() == context->errMsgArray.size()) ?
            OHOS::Media::ERROR : OHOS::Media::SUCCESS;
    }
}

static void InitMetadataObjects(std::unique_ptr<ImageSourceTaiheContext> &context, ImageMetadata &imageMetadata,
    const std::set<OHOS::Media::MetadataType> &ownedTypes)
{
    CHECK_ERROR_RETURN_LOG(context == nullptr, "%{public}s: context is null", __func__);
    if (context->rExifMetadata != nullptr && ownedTypes.count(OHOS::Media::MetadataType::EXIF)) {
        imageMetadata.exifMetadata.emplace(make_holder<ExifMetadataImpl, ExifMetadata>(context->rExifMetadata));
    }
    if (context->rExifMetadata != nullptr && ownedTypes.count(OHOS::Media::MetadataType::HW_MAKER_NOTE)) {
        imageMetadata.makerNoteHuaweiMetadata.emplace(
            make_holder<MakerNoteHuaweiMetadataImpl, MakerNoteHuaweiMetadata>(context->rExifMetadata));
    }
    if (context->rHeifsMetadata != nullptr && ownedTypes.count(OHOS::Media::MetadataType::HEIFS)) {
        imageMetadata.heifsMetadata.emplace(make_holder<HeifsMetadataImpl, HeifsMetadata>(context->rHeifsMetadata));
    }
    if (ownedTypes.count(OHOS::Media::MetadataType::DNG)) {
        imageMetadata.dngMetadata.emplace(make_holder<DngMetadataImpl, DngMetadata>());
    }
    if (context->rWebPMetadata != nullptr && ownedTypes.count(OHOS::Media::MetadataType::WEBP)) {
        imageMetadata.webPMetadata.emplace(make_holder<WebPMetadataImpl, WebPMetadata>(context->rWebPMetadata));
    }
    if (context->rPngMetadata != nullptr && ownedTypes.count(OHOS::Media::MetadataType::PNG)) {
        imageMetadata.pngMetadata.emplace(make_holder<PngMetadataImpl, PngMetadata>(context->rPngMetadata));
    }
    if (context->rJfifMetadata != nullptr && ownedTypes.count(OHOS::Media::MetadataType::JFIF)) {
        imageMetadata.jfifMetadata.emplace(make_holder<JfifMetadataImpl, JfifMetadata>(context->rJfifMetadata));
    }
    if (ownedTypes.count(OHOS::Media::MetadataType::TIFF)) {
        imageMetadata.tiffMetadata.emplace(make_holder<TiffMetadataImpl, TiffMetadata>());
    }
    if (context->rGifMetadata != nullptr && ownedTypes.count(OHOS::Media::MetadataType::GIF))  {
        imageMetadata.gifMetadata.emplace(make_holder<GifMetadataImpl, GifMetadata>(context->rGifMetadata));
    }
    if (context->rXMPMetadata != nullptr) {
        imageMetadata.xmpMetadata.emplace(make_holder<XMPMetadataImpl, XMPMetadata>(context->rXMPMetadata));
    }
    if (context->rAvisMetadata != nullptr && ownedTypes.count(OHOS::Media::MetadataType::AVIS)) {
        imageMetadata.avisMetadata.emplace(make_holder<AvisMetadataImpl, AvisMetadata>(context->rAvisMetadata));
    }
}

static bool IsValidMetadataValue(const OHOS::Media::MetadataValue &metadataValue)
{
    return !metadataValue.stringValue.empty() ||
           !metadataValue.intArrayValue.empty() ||
           !metadataValue.doubleArrayValue.empty() ||
           !metadataValue.bufferValue.empty();
}

static void CreateIntPropertyValue(const OHOS::Media::MetadataValue &metadataValue, MetadataValueType &propValue)
{
    if (!metadataValue.intArrayValue.empty()) {
        int64_t value = metadataValue.intArrayValue.front();
        if (value > std::numeric_limits<int32_t>::max() || value < std::numeric_limits<int32_t>::min()) {
            IMAGE_LOGE("%{public}s: int value %{public}" PRId64 " is out of range", __func__, value);
            return;
        }
        propValue.emplace_type_int(static_cast<int32_t>(value));
    }
}

static void CreateDoublePropertyValue(const OHOS::Media::MetadataValue &metadataValue, MetadataValueType &propValue)
{
    if (!metadataValue.doubleArrayValue.empty()) {
        propValue.emplace_type_double(metadataValue.doubleArrayValue.front());
    }
}

static void CreateStringPropertyValue(const OHOS::Media::MetadataValue &metadataValue, MetadataValueType &propValue)
{
    if (!metadataValue.stringValue.empty()) {
        propValue.emplace_type_string(metadataValue.stringValue);
    }
}

static void CreateIntArrayPropertyValue(const OHOS::Media::MetadataValue &metadataValue, MetadataValueType &propValue)
{
    if (!metadataValue.intArrayValue.empty()) {
        propValue.emplace_type_int_array(taihe::array<int32_t>(taihe::move_data,
            metadataValue.intArrayValue.data(), metadataValue.intArrayValue.size()));
    }
}

static void CreateDoubleArrayPropertyValue(const OHOS::Media::MetadataValue &metadataValue,
    MetadataValueType &propValue)
{
    if (!metadataValue.doubleArrayValue.empty()) {
        propValue.emplace_type_double_array(taihe::array<double>(taihe::move_data,
            metadataValue.doubleArrayValue.data(), metadataValue.doubleArrayValue.size()));
    }
}

static void CreateBlobPropertyValue(const OHOS::Media::MetadataValue &metadataValue, MetadataValueType &propValue)
{
    if (!metadataValue.bufferValue.empty()) {
        propValue.emplace_type_blob(taihe::array<uint8_t>(taihe::move_data,
            metadataValue.bufferValue.data(), metadataValue.bufferValue.size()));
    }
}

static MetadataType ToTaiheMetadataType(OHOS::Media::MetadataType type)
{
    switch (type) {
        case OHOS::Media::MetadataType::EXIF:
            return MetadataType::from_value(static_cast<int32_t>(OHOS::Media::MetadataType::EXIF));
        case OHOS::Media::MetadataType::FRAGMENT:
            return MetadataType::from_value(static_cast<int32_t>(OHOS::Media::MetadataType::FRAGMENT));
        case OHOS::Media::MetadataType::GIF:
            return MetadataType::from_value(static_cast<int32_t>(OHOS::Media::MetadataType::GIF));
        case OHOS::Media::MetadataType::HEIFS:
            return MetadataType::from_value(static_cast<int32_t>(OHOS::Media::MetadataType::HEIFS));
        case OHOS::Media::MetadataType::DNG:
            return MetadataType::from_value(static_cast<int32_t>(OHOS::Media::MetadataType::DNG));
        case OHOS::Media::MetadataType::WEBP:
            return MetadataType::from_value(static_cast<int32_t>(OHOS::Media::MetadataType::WEBP));
        case OHOS::Media::MetadataType::HW_MAKER_NOTE:
            return MetadataType::from_value(static_cast<int32_t>(OHOS::Media::MetadataType::HW_MAKER_NOTE));
        case OHOS::Media::MetadataType::JFIF:
            return MetadataType::from_value(static_cast<int32_t>(OHOS::Media::MetadataType::JFIF));
        case OHOS::Media::MetadataType::TIFF:
            return MetadataType::from_value(static_cast<int32_t>(OHOS::Media::MetadataType::TIFF));
        case OHOS::Media::MetadataType::PNG:
            return MetadataType::from_value(static_cast<int32_t>(OHOS::Media::MetadataType::PNG));
        case OHOS::Media::MetadataType::AVIS:
            return MetadataType::from_value(static_cast<int32_t>(OHOS::Media::MetadataType::AVIS));
        default:
            return MetadataType::from_value(static_cast<int32_t>(OHOS::Media::MetadataType::UNKNOWN));
    }
}

static const std::unordered_map<std::string_view, IntConverter> &GetIntConverterMap()
{
    static const std::unordered_map<std::string_view, IntConverter> converterMap = {
        // Bool values
        {"HwMnoteIsXmageSupported",         [](int32_t v) { return MetadataValueType::make_type_bool(v != 0); }},
        {"HwMnoteFrontCamera",              [](int32_t v) { return MetadataValueType::make_type_bool(v != 0); }},
        {"HwMnoteCloudEnhancementMode",     [](int32_t v) { return MetadataValueType::make_type_bool(v != 0); }},
        {"HwMnoteWindSnapshotMode",         [](int32_t v) { return MetadataValueType::make_type_bool(v != 0); }},
        {"MakerNoteSafety",                 [](int32_t v) { return MetadataValueType::make_type_bool(v != 0); }},
        {"JfifIsProgressive",               [](int32_t v) { return MetadataValueType::make_type_bool(v != 0); }},
        {"GifHasGlobalColorMap",            [](int32_t v) { return MetadataValueType::make_type_bool(v != 0); }},

        // Enum values
        {"Orientation",                  [](int32_t v) {
            return MetadataValueType::make_type_enum_orientation(Orientation::from_value(v));
        }},
        {"HwMnoteXmageColorMode",               [](int32_t v) {
            return MetadataValueType::make_type_enum_xmageColorMode(XmageColorMode::from_value(v));
        }},
        {"HwMnoteFocusMode",                    [](int32_t v) {
            return MetadataValueType::make_type_enum_focusMode(FocusMode::from_value(v));
        }},
        {"TiffOrientation",                  [](int32_t v) {
            return MetadataValueType::make_type_enum_orientation(Orientation::from_value(v));
        }},
    };
    return converterMap;
}

static void AppendMetadataValue(std::vector<MetadataValue> &result, const OHOS::Media::MetadataValue &metadataValue)
{
    if (!IsValidMetadataValue(metadataValue)) {
        return;
    }
    const OHOS::Media::MetadataType nativeMetadataType = GetMetadataTypeByKey(metadataValue.key);
    const MetadataType metadataType = ToTaiheMetadataType(nativeMetadataType);
    const std::string fieldName = PropertyKeyToMetadata(metadataValue.key, nativeMetadataType);

    MetadataValueType propValue = MetadataValueType::make_type_undefined();
    switch (metadataValue.type) {
        case OHOS::Media::PropertyValueType::INT: {
            if (metadataValue.intArrayValue.empty()) {
                break;
            }
            auto &converterMap = GetIntConverterMap();
            auto it = converterMap.find(metadataValue.key);
            if (it != converterMap.end()) {
                propValue = it->second(metadataValue.intArrayValue.front());
            } else {
                CreateIntPropertyValue(metadataValue, propValue);
            }
            break;
        }
        case OHOS::Media::PropertyValueType::DOUBLE:
            CreateDoublePropertyValue(metadataValue, propValue);
            break;
        case OHOS::Media::PropertyValueType::STRING:
            CreateStringPropertyValue(metadataValue, propValue);
            break;
        case OHOS::Media::PropertyValueType::INT_ARRAY:
            CreateIntArrayPropertyValue(metadataValue, propValue);
            break;
        case OHOS::Media::PropertyValueType::DOUBLE_ARRAY:
            CreateDoubleArrayPropertyValue(metadataValue, propValue);
            break;
        case OHOS::Media::PropertyValueType::BLOB:
            CreateBlobPropertyValue(metadataValue, propValue);
            break;
        default:
            break;
    }
    result.emplace_back(MetadataValue{metadataType, fieldName, std::move(propValue)});
}

static array<MetadataValue> ToTaiheMetadataValue(std::vector<OHOS::Media::MetadataValue> &metadataValueArray)
{
    std::vector<MetadataValue> result;
    result.reserve(metadataValueArray.size());
    for (auto &metadataValue : metadataValueArray) {
        AppendMetadataValue(result, metadataValue);
    }
    return array<MetadataValue>(taihe::move_data, std::make_move_iterator(result.begin()), result.size());
}

static void ThrowMetadataErrorArray(std::multimap<std::int32_t, std::string> &errMsgArray)
{
    for (const auto &[errorCode, errorMsg] : errMsgArray) {
        if (errorCode == OHOS::Media::ERR_IMAGE_SOURCE_DATA) {
            ImageTaiheUtils::ThrowExceptionError(IMAGE_SOURCE_UNSUPPORTED_MIMETYPE,
                "The image source data is incorrect!");
        } else {
            std::string errMsg = "unsupported metadata! exif key: " + errorMsg;
            ImageTaiheUtils::ThrowExceptionError(IMAGE_SOURCE_UNSUPPORTED_METADATA, errMsg);
        }
    }
}

static auto CollectMetadataTypes(const std::vector<OHOS::Media::MetadataValue> &values)
{
    std::set<OHOS::Media::MetadataType> types;
    for (const auto &v : values) {
        types.emplace(GetMetadataTypeByKey(v.key));
    }
    return types;
}

static ImageMetadataPackage HandleImageMetadataPackage(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    CHECK_ERROR_RETURN_RET_LOG(context == nullptr, {}, "context is null");

    ImageMetadataPackage package;
    if (context->status == OHOS::Media::SUCCESS) {
        InitMetadataObjects(context, package.metadata, CollectMetadataTypes(context->kValueTypeArray));
        package.properties.emplace(ToTaiheMetadataValue(context->kValueTypeArray));
    } else {
        ThrowMetadataErrorArray(context->errMsgArray);
    }
    return package;
}

ImageMetadataPackage ImageSourceImpl::ReadImageMetadataPackage(optional_view<array<string>> propertyKeys,
    optional_view<int32_t> index)
{
    if (nativeImgSrc == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(IMAGE_SOURCE_INVALID_PARAMETER, "empty native rImageSource");
        return {};
    }
    std::unique_ptr<ImageSourceTaiheContext> context = std::make_unique<ImageSourceTaiheContext>();
    context->rImageSource = nativeImgSrc;

    if (propertyKeys.has_value()) {
        context->keyStrArray = ImageTaiheUtils::GetArrayString(propertyKeys.value());
    }

    int32_t idx = index.value_or(0);
    uint32_t errorCode = 0;
    uint32_t frameCount = context->rImageSource->GetFrameCount(errorCode);
    if (idx < 0 || errorCode != OHOS::Media::SUCCESS || static_cast<uint32_t>(idx) >= frameCount) {
        ImageTaiheUtils::ThrowExceptionError(IMAGE_SOURCE_INVALID_PARAMETER, "Invalid readImageMetadata index");
        return {};
    }
    context->index = static_cast<uint32_t>(idx);
    IMAGE_LOGD("%{public}s: index is %{public}u", __func__, context->index);

    std::set<OHOS::Media::MetadataType> metadataTypesSet;
    if (context->keyStrArray.empty()) {
        metadataTypesSet = OHOS::Media::ImageUtils::GetAllMetadataType();
    } else {
        metadataTypesSet = GetMetadataTypesFromKeys(context->keyStrArray);
    }
    ReadImageMetadataObjects(context, metadataTypesSet);
    ReadImageMetadataProperties(context);
    return HandleImageMetadataPackage(context);
}

static void ParseMetadataTypes(optional_view<array<MetadataType>> src, std::set<OHOS::Media::MetadataType> &dst)
{
    if (!src.has_value()) {
        return;
    }
    auto &typeArray = src.value();
    for (size_t i = 0; i < typeArray.size(); i++) {
        if (!typeArray[i].is_valid()) {
            IMAGE_LOGW("Invalid metadata type at index %{public}zu", i);
            continue;
        }
        auto type = static_cast<OHOS::Media::MetadataType>(typeArray[i].get_value());
        dst.insert(type);
    }
}

static const std::map<std::string, OHOS::Media::PropertyValueType> &GetMetadataKeyMapByType(
    OHOS::Media::MetadataType type)
{
    static const std::map<std::string, OHOS::Media::PropertyValueType> emptyMap{};
    switch (type) {
        case OHOS::Media::MetadataType::EXIF:
            return OHOS::Media::ExifMetadata::GetExifMetadataMap();
        case OHOS::Media::MetadataType::FRAGMENT:
            return OHOS::Media::ExifMetadata::GetFragmentMetadataMap();
        case OHOS::Media::MetadataType::GIF:
            return OHOS::Media::ExifMetadata::GetGifMetadataMap();
        case OHOS::Media::MetadataType::HEIFS:
            return OHOS::Media::ExifMetadata::GetHeifsMetadataMap();
        case OHOS::Media::MetadataType::DNG:
            return OHOS::Media::ExifMetadata::GetDngMetadataMap();
        case OHOS::Media::MetadataType::WEBP:
            return OHOS::Media::ExifMetadata::GetWebPMetadataMap();
        case OHOS::Media::MetadataType::PNG:
            return OHOS::Media::ExifMetadata::GetPngMetadataMap();
        case OHOS::Media::MetadataType::JFIF:
            return OHOS::Media::ExifMetadata::GetJfifMetadataMap();
        case OHOS::Media::MetadataType::TIFF:
            return OHOS::Media::ExifMetadata::GetTiffMetadataMap();
        case OHOS::Media::MetadataType::AVIS:
            return OHOS::Media::ExifMetadata::GetAvisMetadataMap();
        default:
            return emptyMap;
    }
}

static std::vector<std::string> GetKeysByTypeSet(const std::set<OHOS::Media::MetadataType> &typeSet)
{
    std::vector<std::string> result;

    // calculate total size to avoid multiple allocations
    size_t totalSize = 0;
    for (const auto &metaType : typeSet) {
        totalSize += GetMetadataKeyMapByType(metaType).size();
    }
    result.reserve(totalSize);

    // collect all keys
    for (const auto &metaType : typeSet) {
        const auto &metaMap = GetMetadataKeyMapByType(metaType);
        for (const auto &[key, _] : metaMap) {
            result.emplace_back(key);
        }
    }
    return result;
}

static bool NeedReadMetadataProperties(const std::set<OHOS::Media::MetadataType> &typeSet)
{
    if (typeSet.size() == 0) {
        return true;
    }

    size_t nonPropertiesNum = 0;
    for (const auto &[blobType, _] : OHOS::Media::BLOB_METADATA_TAG_MAP) {
        if (typeSet.count(blobType) > 0) {
            ++nonPropertiesNum;
        }
    }
    if (typeSet.count(OHOS::Media::MetadataType::XMP)) {
        ++nonPropertiesNum;
    }

    return typeSet.size() > nonPropertiesNum;
}

ImageMetadataPackage ImageSourceImpl::ReadImageMetadataPackageByType(optional_view<array<MetadataType>> metadataTypes,
    optional_view<int32_t> index)
{
    if (nativeImgSrc == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(IMAGE_SOURCE_INVALID_PARAMETER, "empty native rImageSource");
        return {};
    }
    std::unique_ptr<ImageSourceTaiheContext> context = std::make_unique<ImageSourceTaiheContext>();
    context->rImageSource = nativeImgSrc;

    std::set<OHOS::Media::MetadataType> metadataTypesSet;
    ParseMetadataTypes(metadataTypes, metadataTypesSet);

    int32_t idx = index.value_or(0);
    uint32_t errorCode = 0;
    uint32_t frameCount = context->rImageSource->GetFrameCount(errorCode);
    if (idx < 0 || errorCode != OHOS::Media::SUCCESS || static_cast<uint32_t>(idx) >= frameCount) {
        ImageTaiheUtils::ThrowExceptionError(IMAGE_SOURCE_INVALID_PARAMETER, "Invalid readImageMetadataByType index");
        return {};
    }
    context->index = static_cast<uint32_t>(idx);
    IMAGE_LOGD("%{public}s: index is %{public}u", __func__, context->index);

    if (NeedReadMetadataProperties(metadataTypesSet)) {
        context->keyStrArray = GetKeysByTypeSet(metadataTypesSet);
        ReadImageMetadataProperties(context);
    }

    if (metadataTypesSet.empty()) {
        metadataTypesSet = OHOS::Media::ImageUtils::GetAllMetadataType();
    }
    ReadImageMetadataObjects(context, metadataTypesSet);
    return HandleImageMetadataPackage(context);
}

static void UnwrapImageMetadataObjects(std::unique_ptr<ImageSourceTaiheContext> &context,
    ImageMetadata const &imageMetadata)
{
    CHECK_ERROR_RETURN(context == nullptr);
    // Handle Metadata Objects
    if (imageMetadata.xmpMetadata.has_value()) {
        XMPMetadataImpl *impl = reinterpret_cast<XMPMetadataImpl *>(imageMetadata.xmpMetadata.value()->GetImplPtr());
        if (impl != nullptr) {
            context->rXMPMetadata = impl->GetNativeXMPMetadata();
        }
    }
}

static std::string HandleIntArrayCase(const std::vector<int64_t> &intArray, const std::string &keyStr)
{
    if (keyStr != "GPSVersionID") {
        return OHOS::Media::ImageUtils::ArrayToString(intArray);
    }
    std::ostringstream oss;
    for (size_t i = 0; i < intArray.size(); ++i) {
        oss << (i ? "." : "") << intArray[i];
    }
    return oss.str();
}

static bool FormatTimePart(double value, std::string &result)
{
    double intPart;
    double fracPart = std::modf(value, &intPart);
    if (!std::isfinite(value) || intPart < INT_MIN || intPart > INT_MAX) {
        return false;
    }
    std::ostringstream oss;
    oss << std::setfill('0') << std::setw(NUM_2) << static_cast<int>(intPart);
    if (std::abs(fracPart) > 1e-6) {
        std::ostringstream fracStream;
        fracStream << std::fixed << fracPart;
        std::string fracStr = fracStream.str();
        size_t dotPos = fracStr.find('.');
        if (dotPos != std::string::npos) {
            std::string digits = fracStr.substr(dotPos + 1);
            size_t lastNonZero = digits.find_last_not_of('0');
            if (lastNonZero != std::string::npos) {
                digits = digits.substr(0, lastNonZero + 1);
            } else {
                digits.clear();
            }
            if (!digits.empty()) {
                oss << "." << digits;
            }
        }
    }
    result = oss.str();
    return true;
}

static bool HandleDoubleArrayCase(const std::vector<double> &doubleArray, const std::string &keyStr,
    std::string &result)
{
    if (keyStr != "GPSTimeStamp" || doubleArray.size() < NUM_3) {
        result = OHOS::Media::ImageUtils::ArrayToString(doubleArray);
        return true;
    }
    std::string hour;
    std::string minute;
    std::string second;
    if (!FormatTimePart(doubleArray[0], hour) || !FormatTimePart(doubleArray[1], minute) ||
        !FormatTimePart(doubleArray[NUM_2], second)) {
        return false;
    }
    result = hour + ":" + minute + ":" + second;
    return true;
}

template<typename T>
static bool UnwrapMetadataValue(const T &storedValue, OHOS::Media::MetadataValue &dest)
{
    using U = std::decay_t<T>;

    if constexpr (std::is_same_v<U, taihe::array<uint8_t>>) {
        dest.type = OHOS::Media::PropertyValueType::BLOB;
        dest.bufferValue.assign(storedValue.begin(), storedValue.end());
    } else {
        std::string stringValue;
        if constexpr (std::is_same_v<U, taihe::string>) {
            stringValue = std::string(storedValue);
        } else if constexpr (std::is_same_v<U, int32_t> || std::is_same_v<U, double>) {
            stringValue = std::to_string(storedValue);
        } else if constexpr (std::is_same_v<U, taihe::array<int32_t>>) {
            std::vector<int64_t> intValueArray(storedValue.begin(), storedValue.end());
            stringValue = HandleIntArrayCase(intValueArray, dest.key);
        } else if constexpr (std::is_same_v<U, taihe::array<double>>) {
            std::vector<double> doubleValueArray(storedValue.begin(), storedValue.end());
            if (!HandleDoubleArrayCase(doubleValueArray, dest.key, stringValue)) {
                return false;
            }
        } else if constexpr (std::is_same_v<U, bool>) {
            stringValue = storedValue ? "1" : "0";
        } else if constexpr (std::is_same_v<U, Orientation> || std::is_same_v<U, XmageColorMode> ||
            std::is_same_v<U, FocusMode>) {
            stringValue = std::to_string(static_cast<int32_t>(storedValue));
        } else {
            IMAGE_LOGD("%{public}s: Unsupported metadataValue type, unwrap metadataValue failed", __func__);
            return false;
        }
        dest.type = OHOS::Media::PropertyValueType::STRING;
        dest.stringValue = std::move(stringValue);
    }
    return true;
}

static void UnwrapImageMetadataProperties(std::unique_ptr<ImageSourceTaiheContext> &context,
    array<MetadataValue> const &properties)
{
    CHECK_ERROR_RETURN(context == nullptr);
    for (auto &item : properties) {
        OHOS::Media::MetadataValue dest;
        dest.key = MetadataToPropertyKey(std::string{item.key});

        bool status = true;
        item.value.visit<void>([&dest, &status](auto tag, const auto &storedValue) {
            if (!UnwrapMetadataValue(storedValue, dest)) {
                status = false;
            }
        });

        if (!status) {
            context->status = OHOS::Media::ERR_MEDIA_VALUE_INVALID;
            context->errMsg = "Invalid metadata value";
            return;
        }
        context->kValueTypeArray.emplace_back(std::move(dest));
    }
}

static void UnwrapImageMetadataPackage(std::unique_ptr<ImageSourceTaiheContext> &context,
    ImageMetadataPackage const &package)
{
    CHECK_ERROR_RETURN_LOG(context == nullptr, "context is nullptr");
    UnwrapImageMetadataObjects(context, package.metadata);
    if (package.properties.has_value()) {
        UnwrapImageMetadataProperties(context, package.properties.value());
    }
}

static void ApplyImagePropertiesUpdates(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    CHECK_ERROR_RETURN(context == nullptr);
    auto partition_end = std::partition(
        context->kValueTypeArray.begin(),
        context->kValueTypeArray.end(),
        [](const auto& item) {
            return OHOS::Media::ExifMetadata::GetPropertyValueType(item.key) != OHOS::Media::PropertyValueType::BLOB;
        });

    for (auto it = context->kValueTypeArray.begin(); it != partition_end; ++it) {
        context->kVStrArray.emplace_back(std::move(it->key), std::move(it->stringValue));
    }
    context->kValueTypeArray.erase(context->kValueTypeArray.begin(), partition_end);
    if (!context->kVStrArray.empty()) {
        context->status = context->rImageSource->ModifyImagePropertiesEx(0, context->kVStrArray);
    }
    if (!context->kValueTypeArray.empty()) {
        context->status = context->rImageSource->WriteImageMetadataBlob(context->kValueTypeArray);
    }
}

// If all properties in ImageMetadata are undefined, perform the REMOVE operation
static void RemoveAllPropertiesIfNeeded(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    CHECK_ERROR_RETURN(context == nullptr || context->status != OHOS::Media::SUCCESS ||
        context->rImageSource == nullptr);
    if (context->kVStrArray.empty() && context->kValueTypeArray.empty() && context->rXMPMetadata == nullptr) {
        context->status = context->rImageSource->RemoveAllProperties();
    }
}

static void ApplyImageMetadataWithoutProperties(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    CHECK_ERROR_RETURN(context == nullptr || context->status != OHOS::Media::SUCCESS ||
        context->rImageSource == nullptr);
    // Handle metadata without properties
    if (context->rXMPMetadata != nullptr) {
        context->status = context->rImageSource->WriteXMPMetadata(context->rXMPMetadata);
        if (context->status != OHOS::Media::SUCCESS) {
            context->errMsg = OHOS::Media::ImageErrorConvert::WriteXMPMetadataMakeMsg(context->status);
        }
    }
}

static void WriteImageMetadataPackageExecute(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    IMAGE_LOGI("%{public}s start.", __func__);
    CHECK_ERROR_RETURN_LOG(context == nullptr || context->rImageSource == nullptr,
        "context or native imageSource is nullptr");

    CHECK_ERROR_RETURN(context->status != OHOS::Media::SUCCESS);

    auto start = std::chrono::high_resolution_clock::now();
    RemoveAllPropertiesIfNeeded(context);
    ApplyImagePropertiesUpdates(context);
    ApplyImageMetadataWithoutProperties(context);

    if (context->status != OHOS::Media::SUCCESS) {
        auto unsupportedKeys = context->rImageSource->GetModifyExifUnsupportedKeys();
        if (!unsupportedKeys.empty()) {
            context->errMsg = "Failed to modify unsupported keys:";
            for (auto &key : unsupportedKeys) {
                context->errMsg.append(" ").append(key);
            }
        }
    }

    auto end = std::chrono::high_resolution_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
    IMAGE_LOGI("%{public}s end, cost: %{public}llu ms", __func__, duration.count());
}

static void WriteImageMetadataPackageComplete(std::unique_ptr<ImageSourceTaiheContext> &context)
{
    CHECK_ERROR_RETURN_LOG(context == nullptr, "context is nullptr");
    if (context->status != OHOS::Media::SUCCESS) {
        const auto &[errCode, errMsg] = OHOS::Media::ImageErrorConvert::ModifyImagePropertyArrayMakeErrMsg(
            context->status, context->errMsg);
        ImageTaiheUtils::ThrowExceptionError(errCode, errMsg);
    }
    IMAGE_LOGD("%{public}s end.", __func__);
}

void ImageSourceImpl::WriteImageMetadataPackage(ImageMetadataPackage const &imageMetadataPackage)
{
    if (nativeImgSrc == nullptr) {
        ImageTaiheUtils::ThrowExceptionError(IMAGE_SOURCE_INVALID_PARAMETER, "empty native rImageSource");
        return;
    }
    std::unique_ptr<ImageSourceTaiheContext> context = std::make_unique<ImageSourceTaiheContext>();
    context->rImageSource = nativeImgSrc;

    UnwrapImageMetadataPackage(context, imageMetadataPackage);
    WriteImageMetadataPackageExecute(context);
    WriteImageMetadataPackageComplete(context);
}

static std::string FileUrlToRawPath(const std::string &path)
{
    if (path.size() > FILE_URL_PREFIX.size() &&
        (path.compare(0, FILE_URL_PREFIX.size(), FILE_URL_PREFIX) == 0)) {
        return path.substr(FILE_URL_PREFIX.size());
    }
    return path;
}

optional<ImageSource> CreateImageSourceByUriOption(string_view uri, SourceOptions const& options)
{
    OHOS::Media::SourceOptions opts = ImageTaiheUtils::ParseSourceOptions(options);
    uint32_t errorCode = OHOS::Media::ERR_MEDIA_INVALID_VALUE;
    std::string rawPath = FileUrlToRawPath(std::string(uri));

    std::shared_ptr<OHOS::Media::ImageSource> imageSource =
        OHOS::Media::ImageSource::CreateImageSource(rawPath, opts, errorCode);
    if (imageSource == nullptr) {
        IMAGE_LOGE("CreateImageSourceExec error, errorCode: %{public}d", errorCode);
        return optional<ImageSource>(std::nullopt);
    }
    {
        std::lock_guard<std::mutex> lock(imageSourceCrossThreadMutex_);
        ImageSourceImpl::filePath_ = rawPath;
        ImageSourceImpl::fileDescriptor_ = INVALID_FD;
        ImageSourceImpl::fileBuffer_ = nullptr;
        ImageSourceImpl::fileBufferSize_ = NUM_0;
    }
    auto res = make_holder<ImageSourceImpl, ImageSource>(imageSource);
    return optional<ImageSource>(std::in_place, res);
}

optional<ImageSource> CreateImageSourceByUri(string_view uri)
{
    SourceOptions opts {};
    return CreateImageSourceByUriOption(uri, opts);
}

optional<ImageSource> CreateImageSourceByFdOption(double fd, SourceOptions const& options)
{
    if (!std::isfinite(fd) || std::trunc(fd) != fd || fd < 0 || fd > INT32_MAX) {
        IMAGE_LOGE("Invalid file descriptor");
        return optional<ImageSource>(std::nullopt);
    }
    int32_t fdInt = static_cast<int32_t>(fd);
    OHOS::Media::SourceOptions opts = ImageTaiheUtils::ParseSourceOptions(options);
    uint32_t errorCode = OHOS::Media::ERR_MEDIA_INVALID_VALUE;
    std::shared_ptr<OHOS::Media::ImageSource> imageSource =
        OHOS::Media::ImageSource::CreateImageSource(fdInt, opts, errorCode);
    if (imageSource == nullptr) {
        IMAGE_LOGE("CreateImageSourceExec error, errorCode: %{public}d", errorCode);
        return optional<ImageSource>(std::nullopt);
    }
    {
        std::lock_guard<std::mutex> lock(imageSourceCrossThreadMutex_);
        ImageSourceImpl::filePath_ = "";
        ImageSourceImpl::fileDescriptor_ = fdInt;
        ImageSourceImpl::fileBuffer_ = nullptr;
        ImageSourceImpl::fileBufferSize_ = NUM_0;
    }
    auto res = make_holder<ImageSourceImpl, ImageSource>(imageSource);
    return optional<ImageSource>(std::in_place, res);
}

optional<ImageSource> CreateImageSourceByFd(int32_t fd)
{
    SourceOptions opts {};
    return CreateImageSourceByFdOption(fd, opts);
}

optional<ImageSource> CreateImageSourceByArrayBufferOption(array_view<uint8_t> buf, SourceOptions const& options)
{
    OHOS::Media::SourceOptions opts = ImageTaiheUtils::ParseSourceOptions(options);
    uint32_t errorCode = OHOS::Media::ERR_MEDIA_INVALID_VALUE;
    uint8_t *bufPtr = const_cast<uint8_t *>(buf.data());
    std::shared_ptr<OHOS::Media::ImageSource> imageSource =
        OHOS::Media::ImageSource::CreateImageSource(bufPtr, buf.size(), opts, errorCode);
    if (imageSource == nullptr) {
        IMAGE_LOGE("CreateImageSourceExec error, errorCode: %{public}d", errorCode);
        return optional<ImageSource>(std::nullopt);
    }
    {
        std::lock_guard<std::mutex> lock(imageSourceCrossThreadMutex_);
        ImageSourceImpl::filePath_ = "";
        ImageSourceImpl::fileDescriptor_ = INVALID_FD;
        ImageSourceImpl::fileBuffer_ = bufPtr;
        ImageSourceImpl::fileBufferSize_ = buf.size();
    }
    auto res = make_holder<ImageSourceImpl, ImageSource>(imageSource);
    return optional<ImageSource>(std::in_place, res);
}

optional<ImageSource> CreateImageSourceByArrayBuffer(array_view<uint8_t> buf)
{
    SourceOptions opts {};
    return CreateImageSourceByArrayBufferOption(buf, opts);
}

optional<ImageSource> CreateIncrementalSourceByArrayBufferOption(
    array_view<uint8_t> buf, optional_view<SourceOptions> options)
{
    OHOS::Media::IncrementalSourceOptions incOpts;
    SourceOptions etsOpts = options.value_or(SourceOptions {});
    incOpts.sourceOptions = ImageTaiheUtils::ParseSourceOptions(etsOpts);

    incOpts.incrementalMode = OHOS::Media::IncrementalMode::INCREMENTAL_DATA;
    uint32_t errorCode = 0;
    std::shared_ptr<OHOS::Media::ImageSource> imageSource =
        OHOS::Media::ImageSource::CreateIncrementalImageSource(incOpts, errorCode);
    if (imageSource == nullptr) {
        IMAGE_LOGE("%{public}s error, errorCode: %{public}d", __func__, errorCode);
        return optional<ImageSource>(std::nullopt);
    }

    OHOS::Media::DecodeOptions decodeOpts;
    std::shared_ptr<OHOS::Media::IncrementalPixelMap> navIncPixelMap =
        imageSource->CreateIncrementalPixelMap(0, decodeOpts, errorCode);

    if (errorCode != OHOS::Media::SUCCESS) {
        IMAGE_LOGE("CreateIncrementalImageSource error, errorCode: %{public}d", errorCode);
        return optional<ImageSource>(std::nullopt);
    }

    auto res = make_holder<ImageSourceImpl, ImageSource>(imageSource, navIncPixelMap);
    return optional<ImageSource>(std::in_place, res);
}

optional<ImageSource> CreateIncrementalSourceByArrayBuffer(array_view<uint8_t> buf)
{
    optional_view<SourceOptions> optionalView;
    return CreateIncrementalSourceByArrayBufferOption(buf, optionalView);
}

optional<ImageSource> CreateImageSourceByRawFileDescriptorOption(
    uintptr_t rawfile, optional_view<SourceOptions> options)
{
    int32_t fd;
    int64_t offset;
    int64_t length;
    ani_env *env = ::taihe::get_env();
    ani_object rawfileObj = reinterpret_cast<ani_object>(rawfile);
    if (!ImageTaiheUtils::GetPropertyInt(env, rawfileObj, "fd", fd) ||
        !ImageTaiheUtils::GetPropertyLong(env, rawfileObj, "offset", offset) ||
        !ImageTaiheUtils::GetPropertyLong(env, rawfileObj, "length", length)) {
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::COMMON_ERR_INVALID_PARAMETER, "GetProperty failed");
        IMAGE_LOGD("RawFileDescriptor mismatch");
        return optional<ImageSource>(std::nullopt);
    }
    SourceOptions etsOpts = options.value_or(SourceOptions {});
    OHOS::Media::SourceOptions opts = ImageTaiheUtils::ParseSourceOptions(etsOpts);

    uint32_t errorCode = OHOS::Media::ERR_MEDIA_INVALID_VALUE;
    if (offset < 0 || length <= 0) {
        IMAGE_LOGE("CreateImageSource invalid offset: %{public}" PRId64 " or length: %{public}" PRId64,
            offset, length);
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::COMMON_ERR_INVALID_PARAMETER,
            "invalid offset or length");
        return optional<ImageSource>(std::nullopt);
    }
    if (offset > INT32_MAX || length > INT32_MAX || offset > INT32_MAX - length) {
        IMAGE_LOGE("CreateImageSource fileSize overflow, offset: %{public}" PRId64 ", length: %{public}" PRId64,
            offset, length);
        ImageTaiheUtils::ThrowExceptionError(OHOS::Media::COMMON_ERR_INVALID_PARAMETER,
            "fileSize overflow");
        return optional<ImageSource>(std::nullopt);
    }
    std::shared_ptr<OHOS::Media::ImageSource> imageSource = OHOS::Media::ImageSource::CreateImageSource(
        fd, static_cast<int32_t>(offset), static_cast<int32_t>(offset + length), opts, errorCode);
    if (imageSource == nullptr) {
        IMAGE_LOGE("CreateImageSourceExec error, errorCode: %{public}d", errorCode);
        return optional<ImageSource>(std::nullopt);
    }
    {
        std::lock_guard<std::mutex> lock(imageSourceCrossThreadMutex_);
        ImageSourceImpl::filePath_ = "";
        ImageSourceImpl::fileDescriptor_ = INVALID_FD;
        ImageSourceImpl::fileBuffer_ = nullptr;
        ImageSourceImpl::fileBufferSize_ = NUM_0;
    }
    auto res = make_holder<ImageSourceImpl, ImageSource>(imageSource);
    return optional<ImageSource>(std::in_place, res);
}

ImageSource CreateImageSourceByPtr(int64_t ptr)
{
    return taihe::make_holder<ImageSourceImpl, ImageSource>(ptr);
}

array<string> GetImageSourceSupportedFormats()
{
    std::set<std::string> formats;
    uint32_t ret = OHOS::Media::ImageSource::GetSupportedFormats(formats);
    if (ret != OHOS::Media::SUCCESS) {
        IMAGE_LOGE("Fail to get decode supported formats");
    }
    return ImageTaiheUtils::ToTaiheArrayString(std::vector(formats.begin(), formats.end()));
}
} // namespace ANI::Image

TH_EXPORT_CPP_API_CreateImageSourceByUri(CreateImageSourceByUri);
TH_EXPORT_CPP_API_CreateImageSourceByUriOption(CreateImageSourceByUriOption);
TH_EXPORT_CPP_API_CreateImageSourceByFd(CreateImageSourceByFd);
TH_EXPORT_CPP_API_CreateImageSourceByFdOption(CreateImageSourceByFdOption);
TH_EXPORT_CPP_API_CreateImageSourceByArrayBuffer(CreateImageSourceByArrayBuffer);
TH_EXPORT_CPP_API_CreateImageSourceByArrayBufferOption(CreateImageSourceByArrayBufferOption);
TH_EXPORT_CPP_API_CreateImageSourceByRawFileDescriptorOption(CreateImageSourceByRawFileDescriptorOption);
TH_EXPORT_CPP_API_CreateIncrementalSourceByArrayBuffer(CreateIncrementalSourceByArrayBuffer);
TH_EXPORT_CPP_API_CreateIncrementalSourceByArrayBufferOption(CreateIncrementalSourceByArrayBufferOption);
TH_EXPORT_CPP_API_CreateImageSourceByPtr(CreateImageSourceByPtr);
TH_EXPORT_CPP_API_GetImageSourceSupportedFormats(GetImageSourceSupportedFormats);
