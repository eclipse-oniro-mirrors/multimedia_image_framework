/*
 * Copyright (C) 2022-2026 Huawei Device Co., Ltd.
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

#include "image_packer_native.h"

#include <map>
#include "common_utils.h"
#include "image_log.h"
#include "image_packer.h"
#ifndef CROSS_PLATFORM
#include "image_utils.h"
#endif
#include "image_packer_native_impl.h"
#ifndef CROSS_PLATFORM
#include "image_source_native_impl.h"
#endif
#include "media_errors.h"
#include "picture_native.h"
#include "pixelmap_native_impl.h"
#ifndef _WIN32
#include "securec.h"
#else
#include "memory.h"
#endif

using namespace OHOS;
using namespace Media;
#ifdef __cplusplus
extern "C" {
#endif

constexpr int32_t IMAGE_BASE = 62980096;
#ifndef CROSS_PLATFORM
constexpr size_t SIZE_ZERO = 0;
constexpr int32_t MASK_2 = 0x3;
constexpr int32_t MASK_16 = 0xffff;
// GIF frame count is bounded by the 16-bit delay/disposal fields and keeps the
// fill loop from expanding an application-provided value without limit.
constexpr uint32_t MAX_SEQUENCE_FRAME_COUNT = 65535;
#endif
static constexpr int32_t IMAGE_BASE_19 = 19;
static constexpr int32_t IMAGE_BASE_16 = 16;
static constexpr int32_t IMAGE_BASE_17 = 17;
static constexpr int32_t IMAGE_BASE_26 = 26;
static constexpr int32_t IMAGE_BASE_31 = 31;
static constexpr int32_t IMAGE_BASE_152 = 152;
static constexpr int32_t IMAGE_BASE_27 = 27;
static constexpr int32_t IMAGE_BASE_12 = 12;
static constexpr int32_t IMAGE_BASE_13 = 13;
static constexpr int32_t IMAGE_BASE_6 = 6;
static constexpr int32_t IMAGE_BASE_14 = 14;
static constexpr int32_t IMAGE_BASE_4 = 4;
static constexpr int32_t IMAGE_BASE_9 = 9;
static constexpr int32_t IMAGE_BASE_20 = 20;
static constexpr int32_t IMAGE_BASE_22 = 22;
static constexpr int32_t IMAGE_BASE_23 = 23;
#ifndef CROSS_PLATFORM
static std::atomic<size_t> g_supportedFormatSize{0};
static constexpr int32_t QUALITY_MAX = 100;
struct FreeDeleter {
    size_t count = 0;
    explicit FreeDeleter(size_t n = 0) : count(n) {}
    void operator()(Image_MimeType* ptr) const
    {
        if (ptr) {
            for (size_t i = 0; i < count; ++i) {
                if (ptr[i].data != nullptr) {
                    free(ptr[i].data);
                    ptr[i].data = nullptr;
                }
            }
            delete[] ptr;
        }
    }
};
static std::unique_ptr<Image_MimeType[], FreeDeleter> IMAGE_PACKER_SUPPORTED_FORMATS = nullptr;
#endif

struct OH_PackingOptions {
    Image_MimeType mimeType;
    int quality;
    int32_t desiredDynamicRange = IMAGE_PACKER_DYNAMIC_RANGE_SDR;
    bool needsPackProperties = false;
    bool needsPackDfxData = false;
    bool needsPackXMP = false;
    uint32_t c2paDataSize = 0;
#ifndef CROSS_PLATFORM
    uint16_t loop;
    uint16_t* delayTimes;
    uint32_t delayTimesSize;
    uint16_t* disposalTypes;
    uint32_t disposalTypesSize;
    std::map<Image_AuxiliaryPictureType, uint32_t> auxiliaryPictureQuality;
#endif
};

#ifndef CROSS_PLATFORM
struct OH_PackingOptionsForSequence {
    int32_t frameCount;
    int32_t* delayTimeList;
    size_t delayTimeListLength;
    uint32_t* disposalTypes;
    size_t disposalTypesLength;
    uint32_t loopCount = 1;
};
#endif

static Image_ErrorCode ToNewErrorCode(int code)
{
    switch (code) {
        case 0:
            return IMAGE_SUCCESS;
        case IMAGE_BASE + IMAGE_BASE_19:
            return IMAGE_BAD_PARAMETER;
        case IMAGE_BASE + IMAGE_BASE_16:
        case IMAGE_BASE + IMAGE_BASE_17:
        case IMAGE_BASE + IMAGE_BASE_26:
            return IMAGE_UNKNOWN_MIME_TYPE;
        case IMAGE_BASE + IMAGE_BASE_31:
            return IMAGE_TOO_LARGE;
        case IMAGE_BASE + IMAGE_BASE_152:
            return IMAGE_UNSUPPORTED_OPERATION;
        case IMAGE_BASE + IMAGE_BASE_27:
            return IMAGE_UNSUPPORTED_METADATA;
        case IMAGE_BASE + IMAGE_BASE_12:
            return IMAGE_UNSUPPORTED_CONVERSION;
        case IMAGE_BASE + IMAGE_BASE_13:
            return IMAGE_INVALID_REGION;
        case IMAGE_BASE + IMAGE_BASE_6:
            return IMAGE_ALLOC_FAILED;
        case IMAGE_BASE + IMAGE_BASE_14:
            return IMAGE_BAD_SOURCE;
        case IMAGE_BASE + IMAGE_BASE_4:
        case IMAGE_BASE + IMAGE_BASE_9:
        case IMAGE_BASE + IMAGE_BASE_20:
        case IMAGE_BASE + IMAGE_BASE_22:
            return IMAGE_DECODE_FAILED;
        case IMAGE_BASE + IMAGE_BASE_23:
            return IMAGE_ENCODE_FAILED;
        default:
            return IMAGE_UNKNOWN_ERROR;
    }
};

static EncodeDynamicRange ParseDynamicRange(int32_t val)
{
    if (val <= static_cast<int32_t>(EncodeDynamicRange::SDR)) {
        return EncodeDynamicRange(val);
    }

    return EncodeDynamicRange::SDR;
}

static Image_ErrorCode CopyPackingOptions(const OH_PackingOptions *options, PackOption &packOption)
{
    if (options == nullptr || options->mimeType.data == nullptr || options->mimeType.size == 0) {
        return IMAGE_BAD_PARAMETER;
    }

    CHECK_ERROR_RETURN_RET(options->mimeType.data == nullptr || options->mimeType.size == 0, IMAGE_BAD_PARAMETER);
    std::string format(options->mimeType.data, options->mimeType.size);
    if (format == "image/tiff") {
        IMAGE_LOGE("Native layer does not support format: %{public}s", format.c_str());
        return IMAGE_BAD_PARAMETER;
    }

    packOption.format = format;
    packOption.quality = options->quality;
    packOption.needsPackProperties = options->needsPackProperties;
    packOption.needsPackDfxData = options->needsPackDfxData;
    packOption.needsPackXMP = options->needsPackXMP;
    packOption.c2paDataSize = options->c2paDataSize;
    packOption.desiredDynamicRange = ParseDynamicRange(options->desiredDynamicRange);
#if !defined(CROSS_PLATFORM)
    for (const auto &item : options->auxiliaryPictureQuality) {
        packOption.auxiliaryPictureQuality[static_cast<OHOS::Media::AuxiliaryPictureType>(item.first)] =
            static_cast<uint8_t>(item.second);
    }
#endif
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_Create(OH_PackingOptions **options)
{
    if (options == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    *options = new OH_PackingOptions();
    if (*options == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    return IMAGE_SUCCESS;
}

#ifndef CROSS_PLATFORM
MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_GetMimeType(OH_PackingOptions *options,
    Image_MimeType *format)
{
    if (options == nullptr || format == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }

    if (format->size != SIZE_ZERO && format->size < options->mimeType.size) {
        return IMAGE_BAD_PARAMETER;
    }

    format->size = (format->size == SIZE_ZERO) ? options->mimeType.size : format->size;
    format->data = static_cast<char *>(malloc(format->size));
    if (format->data == nullptr) {
        return IMAGE_ALLOC_FAILED;
    }

    if (memcpy_s(format->data, format->size, options->mimeType.data, options->mimeType.size) != 0) {
        free(format->data);
        format->data = nullptr;
        format->size = 0;
        return IMAGE_COPY_FAILED;
    }
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_GetMimeTypeWithNull(OH_PackingOptions *options,
    Image_MimeType *format)
{
    if (options == nullptr || format == nullptr) {
        return IMAGE_PACKER_INVALID_PARAMETER;
    }

    if (format->size != SIZE_ZERO && format->size < options->mimeType.size) {
        return IMAGE_PACKER_INVALID_PARAMETER;
    }
    
    char* buffer = static_cast<char*>(malloc(options->mimeType.size + 1));
    if (buffer == nullptr) {
        return IMAGE_PACKER_INVALID_PARAMETER;
    }

    if (memcpy_s(buffer, options->mimeType.size + 1, options->mimeType.data, options->mimeType.size) != EOK) {
        free(buffer);
        return IMAGE_PACKER_INVALID_PARAMETER;
    }

    buffer[options->mimeType.size] = '\0';

    format->data = buffer;
    format->size = options->mimeType.size;

    return IMAGE_SUCCESS;
}
#endif

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_SetMimeType(OH_PackingOptions *options,
    Image_MimeType *format)
{
    if (options == nullptr || format == nullptr || format->data == nullptr || format->size == 0) {
        return IMAGE_BAD_PARAMETER;
    }
    if (options->mimeType.data != nullptr) {
        free(options->mimeType.data);
        options->mimeType.data = nullptr;
    }
    options->mimeType.size = format->size;
    options->mimeType.data = static_cast<char *>(malloc(options->mimeType.size));
    if (options->mimeType.data == nullptr) {
        return IMAGE_ALLOC_FAILED;
    }
    if (memcpy_s(options->mimeType.data, options->mimeType.size, format->data, format->size) != 0) {
        free(options->mimeType.data);
        options->mimeType.data = nullptr;
        options->mimeType.size = 0;
        return IMAGE_COPY_FAILED;
    }
    return IMAGE_SUCCESS;
}

#ifndef CROSS_PLATFORM
MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_GetQuality(OH_PackingOptions *options, uint32_t *quality)
{
    if (options == nullptr || quality == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    *quality = options->quality;
    return IMAGE_SUCCESS;
}
#endif

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_SetQuality(OH_PackingOptions *options, uint32_t quality)
{
    if (options == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    options->quality = static_cast<int>(quality);
    return IMAGE_SUCCESS;
}

#ifndef CROSS_PLATFORM
MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_GetNeedsPackProperties(OH_PackingOptions *options, bool *needsPackProperties)
{
    if (options == nullptr || needsPackProperties == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    *needsPackProperties = options->needsPackProperties;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_SetNeedsPackProperties(OH_PackingOptions *options, bool needsPackProperties)
{
    if (options == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    options->needsPackProperties = needsPackProperties;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_GetNeedsPackDfxData(OH_PackingOptions *options, bool *needsPackDfxData)
{
    if (!OHOS::Media::ImageUtils::IsSystemApp()) {
        IMAGE_LOGE("This interface can be called only by system apps.");
        return IMAGE_PERMISSIONS_FAILED;
    }
    if (options == nullptr || needsPackDfxData == nullptr) {
        return IMAGE_PACKER_INVALID_PARAMETER;
    }
    *needsPackDfxData = options->needsPackDfxData;
    return IMAGE_SUCCESS;
}
 
MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_SetNeedsPackDfxData(OH_PackingOptions *options, bool needsPackDfxData)
{
    if (!OHOS::Media::ImageUtils::IsSystemApp()) {
        IMAGE_LOGE("This interface can be called only by system apps.");
        return IMAGE_PERMISSIONS_FAILED;
    }
    if (options == nullptr) {
        return IMAGE_PACKER_INVALID_PARAMETER;
    }
    options->needsPackDfxData = needsPackDfxData;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_GetNeedsPackXMP(OH_PackingOptions *options, bool *needsPackXMP)
{
    if (options == nullptr || needsPackXMP == nullptr) {
        return IMAGE_PACKER_INVALID_PARAMETER;
    }
    *needsPackXMP = options->needsPackXMP;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_SetNeedsPackXMP(OH_PackingOptions *options, bool needsPackXMP)
{
    if (options == nullptr) {
        return IMAGE_PACKER_INVALID_PARAMETER;
    }
    options->needsPackXMP = needsPackXMP;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_GetC2paDataSize(OH_PackingOptions *options, uint32_t *c2paDataSize)
{
    if (!OHOS::Media::ImageUtils::IsSystemApp()) {
        IMAGE_LOGE("This interface can be called only by system apps.");
        return IMAGE_PERMISSIONS_FAILED;
    }
    if (options == nullptr || c2paDataSize == nullptr) {
        return IMAGE_PACKER_INVALID_PARAMETER;
    }
    *c2paDataSize = options->c2paDataSize;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_SetC2paDataSize(OH_PackingOptions *options, uint32_t c2paDataSize)
{
    if (!OHOS::Media::ImageUtils::IsSystemApp()) {
        IMAGE_LOGE("This interface can be called only by system apps.");
        return IMAGE_PERMISSIONS_FAILED;
    }
    if (options == nullptr) {
        return IMAGE_PACKER_INVALID_PARAMETER;
    }
    // Consistent with ImagePacker::IsPackOptionValid, the reserved C2PA space is limited to 4MB. 
    static constexpr uint32_t MAX_C2PA_DATA_SIZE_IN_BYTES = 1U << 22; 
    if (c2paDataSize > MAX_C2PA_DATA_SIZE_IN_BYTES) {	 
        IMAGE_LOGE("Invalid c2paDataSize, exceeds the maximum %{public}u bytes.", MAX_C2PA_DATA_SIZE_IN_BYTES);
        return IMAGE_PACKER_INVALID_PARAMETER;
    }
    options->c2paDataSize = c2paDataSize;
    return IMAGE_SUCCESS;
}

static bool IsAuxiliaryPictureTypeValid(Image_AuxiliaryPictureType auxiliaryPictureType)
{
    return auxiliaryPictureType >= AUXILIARY_PICTURE_TYPE_GAINMAP &&
        auxiliaryPictureType <= OH_IMAGE_NATIVEMODULE_AUXILIARY_PICTURE_TYPE_DISPARITY_MAP;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_SetAuxiliaryPictureQuality(OH_PackingOptions *options,
    Image_AuxiliaryPictureType auxiliaryPictureType, uint32_t quality)
{
    if (options == nullptr) {
        return IMAGE_PACKER_INVALID_PARAMETER;
    }
    if (quality > QUALITY_MAX) {
        IMAGE_LOGE("SetAuxiliaryPictureQuality failed: quality %{public}u exceeds maximum 100", quality);
        return IMAGE_PACKER_INVALID_PARAMETER;
    }
    if (!IsAuxiliaryPictureTypeValid(auxiliaryPictureType)) {
        IMAGE_LOGE("SetAuxiliaryPictureQuality failed: invalid auxiliaryPictureType %{public}d",
            static_cast<int32_t>(auxiliaryPictureType));
        return IMAGE_PACKER_INVALID_PARAMETER;
    }
    options->auxiliaryPictureQuality[auxiliaryPictureType] = quality;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_GetAuxiliaryPictureQuality(OH_PackingOptions *options,
    Image_AuxiliaryPictureType auxiliaryPictureType, uint32_t *quality)
{
    if (options == nullptr || quality == nullptr) {
        return IMAGE_PACKER_INVALID_PARAMETER;
    }
    if (!IsAuxiliaryPictureTypeValid(auxiliaryPictureType)) {
        IMAGE_LOGE("GetAuxiliaryPictureQuality failed: invalid auxiliaryPictureType %{public}d",
            static_cast<int32_t>(auxiliaryPictureType));
        return IMAGE_PACKER_INVALID_PARAMETER;
    }
    auto iter = options->auxiliaryPictureQuality.find(auxiliaryPictureType);
    if (iter == options->auxiliaryPictureQuality.end()) {
        return IMAGE_PACKER_INVALID_PARAMETER;
    }
    *quality = iter->second;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_GetDesiredDynamicRange(OH_PackingOptions *options, int32_t* desiredDynamicRange)
{
    if (options == nullptr || desiredDynamicRange == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    *desiredDynamicRange = options->desiredDynamicRange;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_SetDesiredDynamicRange(OH_PackingOptions *options, int32_t desiredDynamicRange)
{
    if (options == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    options->desiredDynamicRange = desiredDynamicRange;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_SetLoop(OH_PackingOptions *options, uint16_t loop)
{
    if (options == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    options->loop = loop;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_GetLoop(OH_PackingOptions *options, uint16_t* loop)
{
    if (options == nullptr || loop == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    *loop = options->loop;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_SetDelayTimes(OH_PackingOptions *options, uint16_t* delayTimes,
    uint32_t delayTimesSize)
{
    if (options == nullptr || delayTimes == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    options->delayTimes = delayTimes;
    options->delayTimesSize = delayTimesSize;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_GetDelayTimes(OH_PackingOptions *options, uint16_t* delayTimes,
    uint32_t* delayTimesSize)
{
    if (options == nullptr || delayTimes == nullptr || delayTimesSize == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    if (options->delayTimes == nullptr || options->delayTimesSize == 0) {
        *delayTimesSize = 0;
        return IMAGE_SUCCESS;
    }
    // A zero size is a query: report how many elements are stored, as the previous implementation did.
    if (*delayTimesSize == 0) {
        *delayTimesSize = options->delayTimesSize;
        return IMAGE_SUCCESS;
    }
    // This is a getter: copy the stored values into the caller buffer instead of reassigning the local pointer.
    uint32_t copyCount = std::min(*delayTimesSize, options->delayTimesSize);
    if (memcpy_s(delayTimes, static_cast<size_t>(*delayTimesSize) * sizeof(uint16_t),
        options->delayTimes, static_cast<size_t>(copyCount) * sizeof(uint16_t)) != 0) {
        return IMAGE_COPY_FAILED;
    }
    *delayTimesSize = copyCount;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_SetDisposalTypes(OH_PackingOptions *options, uint16_t* disposalTypes,
    uint32_t disposalTypesSize)
{
    if (options == nullptr || disposalTypes == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    options->disposalTypes = disposalTypes;
    options->disposalTypesSize = disposalTypesSize;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_GetDisposalTypes(OH_PackingOptions *options, uint16_t* disposalTypes,
    uint32_t* disposalTypesSize)
{
    if (options == nullptr || disposalTypes == nullptr || disposalTypesSize == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    if (options->disposalTypes == nullptr || options->disposalTypesSize == 0) {
        *disposalTypesSize = 0;
        return IMAGE_SUCCESS;
    }
    // A zero size is a query: report how many elements are stored, as the previous implementation did.
    if (*disposalTypesSize == 0) {
        *disposalTypesSize = options->disposalTypesSize;
        return IMAGE_SUCCESS;
    }
    // This is a getter: copy the stored values into the caller buffer instead of reassigning the local pointer.
    uint32_t copyCount = std::min(*disposalTypesSize, options->disposalTypesSize);
    if (memcpy_s(disposalTypes, static_cast<size_t>(*disposalTypesSize) * sizeof(uint16_t),
        options->disposalTypes, static_cast<size_t>(copyCount) * sizeof(uint16_t)) != 0) {
        return IMAGE_COPY_FAILED;
    }
    *disposalTypesSize = copyCount;
    return IMAGE_SUCCESS;
}
#endif

MIDK_EXPORT
Image_ErrorCode OH_PackingOptions_Release(OH_PackingOptions *options)
{
    if (options == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    if (options->mimeType.data) {
        free(options->mimeType.data);
        options->mimeType.data = nullptr;
    }
    delete options;
    options = nullptr;
    return IMAGE_SUCCESS;
}

#ifndef CROSS_PLATFORM
MIDK_EXPORT
Image_ErrorCode OH_PackingOptionsForSequence_Create(OH_PackingOptionsForSequence **options)
{
    if (options == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    *options = new OH_PackingOptionsForSequence();
    if (*options == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptionsForSequence_SetFrameCount(OH_PackingOptionsForSequence *options,
    uint32_t frameCount)
{
    if (options == nullptr || frameCount > MAX_SEQUENCE_FRAME_COUNT) {
        return IMAGE_BAD_PARAMETER;
    }
    options->frameCount = static_cast<int32_t>(frameCount);
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptionsForSequence_GetFrameCount(OH_PackingOptionsForSequence *options,
    uint32_t *frameCount)
{
    if (options == nullptr || frameCount == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    *frameCount = static_cast<uint32_t>(options->frameCount);
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptionsForSequence_SetDelayTimeList(OH_PackingOptionsForSequence *options,
    int32_t *delayTimeList, size_t delayTimeListLength)
{
    // A null list with a non-zero length would be dereferenced later by HandlePackingOptionsForSequence.
    if (options == nullptr || (delayTimeList == nullptr && delayTimeListLength > 0)) {
        return IMAGE_BAD_PARAMETER;
    }
    options->delayTimeList = delayTimeList;
    options->delayTimeListLength = delayTimeListLength;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptionsForSequence_GetDelayTimeList(OH_PackingOptionsForSequence *options,
    int32_t *delayTimeList, size_t delayTimeListLength)
{
    if (options == nullptr || delayTimeList == nullptr || delayTimeListLength == 0) {
        return IMAGE_BAD_PARAMETER;
    }
    size_t minDelayTimeListLength = std::min(delayTimeListLength, options->delayTimeListLength);
    if (memcpy_s(delayTimeList, delayTimeListLength * sizeof(int32_t),
        options->delayTimeList, minDelayTimeListLength * sizeof(int32_t)) != 0) {
        return IMAGE_COPY_FAILED;
    }
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptionsForSequence_SetDisposalTypes(OH_PackingOptionsForSequence *options,
    uint32_t *disposalTypes, size_t disposalTypesLength)
{
    // A null list with a non-zero length would be dereferenced later by HandlePackingOptionsForSequence.
    if (options == nullptr || (disposalTypes == nullptr && disposalTypesLength > 0)) {
        return IMAGE_BAD_PARAMETER;
    }
    options->disposalTypes = disposalTypes;
    options->disposalTypesLength = disposalTypesLength;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptionsForSequence_GetDisposalTypes(OH_PackingOptionsForSequence *options,
    uint32_t *disposalTypes, size_t disposalTypesLength)
{
    if (options == nullptr || disposalTypes == nullptr || disposalTypesLength == 0) {
        return IMAGE_BAD_PARAMETER;
    }
    size_t minDisposalTypesLength = std::min(disposalTypesLength, options->disposalTypesLength);
    if (memcpy_s(disposalTypes, disposalTypesLength * sizeof(uint32_t),
        options->disposalTypes, minDisposalTypesLength * sizeof(uint32_t)) != 0) {
        return IMAGE_COPY_FAILED;
    }
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptionsForSequence_SetLoopCount(OH_PackingOptionsForSequence *options, uint32_t loopCount)
{
    if (options == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    options->loopCount = loopCount;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptionsForSequence_GetLoopCount(OH_PackingOptionsForSequence *options, uint32_t *loopCount)
{
    if (options == nullptr || loopCount == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    *loopCount = options->loopCount;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PackingOptionsForSequence_Release(OH_PackingOptionsForSequence *options)
{
    if (options == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    delete options;
    options = nullptr;
    return IMAGE_SUCCESS;
}
#endif

MIDK_EXPORT
Image_ErrorCode OH_ImagePackerNative_Create(OH_ImagePackerNative **imagePacker)
{
    if (imagePacker == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    auto imagePacker2 = new (std::nothrow) OH_ImagePackerNative();
    if (imagePacker2 == nullptr || imagePacker2->GetInnerImagePacker() == nullptr) {
        if (imagePacker2) {
            delete imagePacker2;
            imagePacker2 = nullptr;
        }
        return IMAGE_BAD_PARAMETER;
    }
    *imagePacker = imagePacker2;
    return IMAGE_SUCCESS;
}

#ifndef CROSS_PLATFORM
MIDK_EXPORT
Image_ErrorCode OH_ImagePackerNative_PackToDataFromImageSource(OH_ImagePackerNative *imagePacker,
    OH_PackingOptions *options, OH_ImageSourceNative *imageSource, uint8_t *outData, size_t *size)
{
    if (imagePacker == nullptr || options == nullptr || imageSource == nullptr ||
        outData == nullptr || size == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }

    PackOption packOption;
    Image_ErrorCode errorCode = CopyPackingOptions(options, packOption);
    if (errorCode != IMAGE_SUCCESS) {
        return errorCode;
    }
    int64_t sizeValue = static_cast<int64_t>(*size);
    Image_ErrorCode result = ToNewErrorCode(imagePacker->PackingFromImageSource(&packOption, imageSource,
        outData, &sizeValue));
    if (result == IMAGE_SUCCESS) {
        *size = static_cast<size_t>(sizeValue);
    }
    return result;
}

MIDK_EXPORT
Image_ErrorCode OH_ImagePackerNative_PackToDataFromPixelmap(OH_ImagePackerNative *imagePacker,
    OH_PackingOptions *options, OH_PixelmapNative *pixelmap, uint8_t *outData, size_t *size)
{
    if (imagePacker == nullptr || options == nullptr || pixelmap == nullptr ||
        outData == nullptr || size == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }

    PackOption packOption;
    Image_ErrorCode errorCode = CopyPackingOptions(options, packOption);
    if (errorCode != IMAGE_SUCCESS) {
        return errorCode;
    }
    int64_t sizeValue = static_cast<int64_t>(*size);
    Image_ErrorCode result = ToNewErrorCode(imagePacker->PackingFromPixelmap(&packOption, pixelmap, outData,
        &sizeValue));
    if (result == IMAGE_SUCCESS) {
        *size = static_cast<size_t>(sizeValue);
    }
    return result;
}

MIDK_EXPORT
Image_ErrorCode OH_ImagePackerNative_PackToDataFromPicture(OH_ImagePackerNative *imagePacker,
    OH_PackingOptions *options, OH_PictureNative *picture, uint8_t *outData, size_t *size)
{
    if (imagePacker == nullptr || options == nullptr || picture == nullptr ||
        outData == nullptr || size == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }

    PackOption packOption;
    Image_ErrorCode errorCode = CopyPackingOptions(options, packOption);
    if (errorCode != IMAGE_SUCCESS) {
        return errorCode;
    }
    int64_t sizeValue = static_cast<int64_t>(*size);
    Image_ErrorCode result = ToNewErrorCode(imagePacker->PackToDataFromPicture(&packOption, picture, outData,
        &sizeValue));
    if (result == IMAGE_SUCCESS) {
        *size = static_cast<size_t>(sizeValue);
    }
    return result;
}

MIDK_EXPORT
Image_ErrorCode OH_ImagePackerNative_PackToFileFromImageSource(OH_ImagePackerNative *imagePacker,
    OH_PackingOptions *options, OH_ImageSourceNative *imageSource, int32_t fd)
{
    if (imagePacker == nullptr || options == nullptr || imageSource == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }

    PackOption packOption;
    Image_ErrorCode errorCode = CopyPackingOptions(options, packOption);
    if (errorCode != IMAGE_SUCCESS) {
        return errorCode;
    }
    return ToNewErrorCode(imagePacker->PackToFileFromImageSource(&packOption, imageSource, fd));
}
#endif

MIDK_EXPORT
Image_ErrorCode OH_ImagePackerNative_PackToFileFromPixelmap(OH_ImagePackerNative *imagePacker,
    OH_PackingOptions *options, OH_PixelmapNative *pixelmap, int32_t fd)
{
    if (imagePacker == nullptr || options == nullptr || pixelmap == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }

    PackOption packOption;
    Image_ErrorCode errorCode = CopyPackingOptions(options, packOption);
    if (errorCode != IMAGE_SUCCESS) {
        return errorCode;
    }
    return ToNewErrorCode(imagePacker->PackToFileFromPixelmap(&packOption, pixelmap, fd));
}

#ifndef CROSS_PLATFORM
MIDK_EXPORT
Image_ErrorCode OH_ImagePackerNative_PackToFileFromPicture(OH_ImagePackerNative *imagePacker,
    OH_PackingOptions *options, OH_PictureNative *picture, int32_t fd)
{
    if (imagePacker == nullptr || options == nullptr || picture == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }

    PackOption packOption;
    Image_ErrorCode errorCode = CopyPackingOptions(options, packOption);
    if (errorCode != IMAGE_SUCCESS) {
        return errorCode;
    }
    return ToNewErrorCode(imagePacker->PackToFileFromPicture(&packOption, picture, fd));
}

static bool HandlePackingOptionsForSequence(OH_PackingOptionsForSequence *options, PackOption *packOption)
{
    if (options == nullptr || packOption == nullptr || options->frameCount < 0 ||
        static_cast<uint32_t>(options->frameCount) > MAX_SEQUENCE_FRAME_COUNT) {
        return false;
    }
    // The lists and lengths are stored as-is by the Set interfaces, so validate them before indexing.
    bool invalidDelayTimeList = options->delayTimeListLength > MAX_SEQUENCE_FRAME_COUNT ||
        (options->delayTimeListLength > 0 && options->delayTimeList == nullptr);
    bool invalidDisposalTypes = options->disposalTypesLength > MAX_SEQUENCE_FRAME_COUNT ||
        (options->disposalTypesLength > 0 && options->disposalTypes == nullptr);
    if (invalidDelayTimeList || invalidDisposalTypes) {
        return false;
    }
    packOption->format = "image/gif";
    packOption->loop = static_cast<uint16_t>(options->loopCount & MASK_16);
    for (uint32_t i = 0; i < options->delayTimeListLength; i++) {
        if (options->delayTimeList[i] <= 0 || options->delayTimeList[i] > MASK_16) {
            return false;
        }
        packOption->delayTimes.push_back(
            static_cast<uint16_t>(options->delayTimeList[i]) & static_cast<uint16_t>(MASK_16));
    }
    if (options->delayTimeListLength > 0 &&
        options->delayTimeListLength < static_cast<size_t>(options->frameCount)) {
        for (size_t i = options->delayTimeListLength; i < static_cast<size_t>(options->frameCount); i++) {
            packOption->delayTimes.push_back(
                static_cast<uint16_t>(options->delayTimeList[options->delayTimeListLength - 1]) &
                static_cast<uint16_t>(MASK_16));
        }
    }
    for (uint32_t i = 0; i < options->disposalTypesLength; i++) {
        if (options->disposalTypes[i] > MASK_2) {
            return false;
        }
        packOption->disposalTypes.push_back(options->disposalTypes[i] & MASK_2);
    }
    return true;
}

MIDK_EXPORT
Image_ErrorCode OH_ImagePackerNative_PackToDataFromPixelmapSequence(OH_ImagePackerNative *imagePacker,
    OH_PackingOptionsForSequence *options, OH_PixelmapNative **pixelmapSequence,
    size_t sequenceLength, uint8_t *outData, size_t *outDataSize)
{
    if (imagePacker == nullptr || options == nullptr || pixelmapSequence == nullptr || outData == nullptr ||
        outDataSize == nullptr || options->delayTimeListLength == 0 || sequenceLength == 0 ||
        options->loopCount > MASK_16 || options->frameCount <= 0) {
        return IMAGE_BAD_PARAMETER;
    }
    std::vector<OH_PixelmapNative*> pixelmaps;
    PackOption packOption;
    if (!HandlePackingOptionsForSequence(options, &packOption)) {
        return IMAGE_BAD_PARAMETER;
    }
    if (sequenceLength >= static_cast<size_t>(options->frameCount)) {
        for (int i = 0; i < options->frameCount; i++) {
            pixelmaps.push_back(pixelmapSequence[i]);
        }
    } else {
        for (size_t i = 0; i < sequenceLength; i++) {
            pixelmaps.push_back(pixelmapSequence[i]);
        }
        for (size_t i = sequenceLength; i < static_cast<size_t>(options->frameCount); i++) {
            pixelmaps.push_back(pixelmapSequence[sequenceLength - 1]);
        }
    }
    int64_t sizeValue = static_cast<int64_t>(*outDataSize);
    Image_ErrorCode result = ToNewErrorCode(imagePacker->PackToDataMultiFrames(&packOption, pixelmaps, outData,
        &sizeValue));
    if (result == IMAGE_SUCCESS) {
        *outDataSize = static_cast<size_t>(sizeValue);
    }
    return result;
}

MIDK_EXPORT
Image_ErrorCode OH_ImagePackerNative_PackToFileFromPixelmapSequence(OH_ImagePackerNative *imagePacker,
    OH_PackingOptionsForSequence *options, OH_PixelmapNative **pixelmapSequence, size_t sequenceLength, int32_t fd)
{
    if (imagePacker == nullptr || options == nullptr || pixelmapSequence == nullptr ||
        options->delayTimeListLength == 0 || sequenceLength == 0 || options->loopCount > MASK_16 ||
        options->frameCount <= 0) {
        return IMAGE_BAD_PARAMETER;
    }
    std::vector<OH_PixelmapNative*> pixelmaps;
    PackOption packOption;
    if (!HandlePackingOptionsForSequence(options, &packOption)) {
        return IMAGE_BAD_PARAMETER;
    }
    if (sequenceLength >= static_cast<size_t>(options->frameCount)) {
        for (int i = 0; i < options->frameCount; i++) {
            pixelmaps.push_back(pixelmapSequence[i]);
        }
    } else {
        for (size_t i = 0; i < sequenceLength; i++) {
            pixelmaps.push_back(pixelmapSequence[i]);
        }
        for (size_t i = sequenceLength; i < static_cast<size_t>(options->frameCount); i++) {
            pixelmaps.push_back(pixelmapSequence[sequenceLength - 1]);
        }
    }
    return ToNewErrorCode(imagePacker->PackToFileMultiFrames(&packOption, pixelmaps, fd));
}
#endif

MIDK_EXPORT
Image_ErrorCode OH_ImagePackerNative_Release(OH_ImagePackerNative *imagePacker)
{
    if (imagePacker == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    delete imagePacker;
    imagePacker = nullptr;
    return IMAGE_SUCCESS;
}

#ifndef CROSS_PLATFORM
MIDK_EXPORT
Image_ErrorCode OH_ImagePackerNative_GetSupportedFormats(Image_MimeType** supportedFormat, size_t* length)
{
    if (supportedFormat == nullptr || length == nullptr) {
        return IMAGE_PACKER_INVALID_PARAMETER;
    }
    if (IMAGE_PACKER_SUPPORTED_FORMATS != nullptr || g_supportedFormatSize != 0) {
        *supportedFormat = IMAGE_PACKER_SUPPORTED_FORMATS.get();
        *length = g_supportedFormatSize;
        return IMAGE_SUCCESS;
    }
    std::set<std::string> formats;
    ImagePacker::GetSupportedFormats(formats);
    auto it = formats.find("image/tiff");
    if (it != formats.end()) {
        formats.erase(it);
    }

    auto newFormats = std::unique_ptr<Image_MimeType[], FreeDeleter>(
        new Image_MimeType[formats.size()]{},
        FreeDeleter(formats.size()));
    size_t count = 0;
    for (const auto& str : formats) {
        newFormats[count].data = strdup(str.c_str());
        if (newFormats[count].data == nullptr) {
            IMAGE_LOGE("ImagePacker strdup failed");
            for (size_t i = 0; i < count; ++i) {
                free(newFormats[i].data);
                newFormats[i].data = nullptr;
            }
            newFormats.reset();
            g_supportedFormatSize = 0;
            return IMAGE_PACKER_INVALID_PARAMETER;
        }
        newFormats[count].size = str.size();
        count++;
    }
    IMAGE_PACKER_SUPPORTED_FORMATS = std::move(newFormats);
    g_supportedFormatSize = formats.size();

    *supportedFormat = IMAGE_PACKER_SUPPORTED_FORMATS.get();
    *length = g_supportedFormatSize;
    return IMAGE_SUCCESS;
}
#endif

#ifdef __cplusplus
};
#endif
