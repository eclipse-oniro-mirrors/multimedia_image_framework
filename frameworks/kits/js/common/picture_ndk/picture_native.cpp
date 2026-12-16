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
#include "common_utils.h"
#include "exif_metadata.h"
#include "image_common.h"
#include "image_common_impl.h"
#include "image_log.h"
#include "image_type.h"
#include "image_system_properties.h"
#include "image_utils.h"
#include "media_errors.h"
#include "picture_native.h"
#include "picture_native_impl.h"
#include "picture_napi.h"
#include "pixelmap_native_impl.h"
#ifdef __cplusplus
extern "C" {
#endif

struct OH_ComposeOptions {
    PIXEL_FORMAT desiredPixelFormat = PIXEL_FORMAT::PIXEL_FORMAT_UNKNOWN;
};

struct OH_DecomposeOptions {
    bool isFullSizeGainmap = false;
    PIXEL_FORMAT desiredPixelFormat = PIXEL_FORMAT::PIXEL_FORMAT_RGBA_8888;
};

static Image_AuxiliaryPictureType AuxTypeInnerToNative(OHOS::Media::AuxiliaryPictureType type)
{
    return static_cast<Image_AuxiliaryPictureType>(static_cast<int>(type));
}

static OHOS::Media::AuxiliaryPictureType AuxTypeNativeToInner(Image_AuxiliaryPictureType type)
{
    return static_cast<OHOS::Media::AuxiliaryPictureType>(static_cast<int>(type));
}

static Image_MetadataType MetaDataTypeInnerToNative(OHOS::Media::MetadataType metadataType)
{
    if (metadataType == OHOS::Media::MetadataType::XMP) {
        return IMAGE_XMP_METADATA;
    }
    if (metadataType == OHOS::Media::MetadataType::RFDATAC) {
        return IMAGE_RFDATAC_METADATA;
    }
    return static_cast<Image_MetadataType>(static_cast<int>(metadataType));
}

static OHOS::Media::MetadataType MetaDataTypeNativeToInner(Image_MetadataType metadataType)
{
    if (metadataType == IMAGE_XMP_METADATA) {
        return OHOS::Media::MetadataType::XMP;
    }
    if (metadataType == IMAGE_RFDATAC_METADATA) {
        return OHOS::Media::MetadataType::RFDATAC;
    }
    return static_cast<OHOS::Media::MetadataType>(static_cast<int>(metadataType));
}

MIDK_EXPORT
Image_ErrorCode OH_ComposeOptions_Create(OH_ComposeOptions **options)
{
    if (options == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    *options = new OH_ComposeOptions();
    if (*options == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_ComposeOptions_SetDesiredPixelFormat(OH_ComposeOptions *options,
    PIXEL_FORMAT desiredPixelFormat)
{
    if (options == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    options->desiredPixelFormat = desiredPixelFormat;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_ComposeOptions_GetDesiredPixelFormat(OH_ComposeOptions *options,
    PIXEL_FORMAT *desiredPixelFormat)
{
    if (options == nullptr || desiredPixelFormat == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    *desiredPixelFormat = options->desiredPixelFormat;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_ComposeOptions_Release(OH_ComposeOptions *options)
{
    if (options == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    delete options;
    options = nullptr;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureNative_CreatePicture(OH_PixelmapNative *mainPixelmap, OH_PictureNative **picture)
{
    if (mainPixelmap == nullptr || picture == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    auto innerPixelMap = mainPixelmap->GetInnerPixelmap();
    auto pictureTmp = std::make_unique<OH_PictureNative>(innerPixelMap);
    if (!pictureTmp || !pictureTmp->GetInnerPicture()) {
        return IMAGE_ALLOC_FAILED;
    }
    *picture = pictureTmp.release();
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureNative_GetAuxiliaryPictureCount(OH_PictureNative *picture, uint32_t *count)
{
    if (picture == nullptr || count == nullptr || !picture->GetInnerPicture()) {
        return IMAGE_INVALID_PARAMETER;
    }
    *count = picture->GetInnerPicture()->GetAuxiliaryPictureCount();
    return IMAGE_SUCCESS;
}
 
MIDK_EXPORT
Image_ErrorCode OH_PictureNative_GetAuxiliaryPictureTypes(OH_PictureNative *picture,
    Image_AuxiliaryPictureType *auxiliaryPictureTypes, uint32_t *count)
{
    if (picture == nullptr || auxiliaryPictureTypes == nullptr || count == nullptr || !picture->GetInnerPicture()) {
        return IMAGE_INVALID_PARAMETER;
    }
    std::vector<OHOS::Media::AuxiliaryPictureType> innerTypes = picture->GetInnerPicture()->GetAuxiliaryPictureTypes();
    uint32_t needed = static_cast<uint32_t>(innerTypes.size());
    if (*count < needed) {
        *count = needed;
        return IMAGE_INVALID_PARAMETER;
    }
    for (uint32_t i = 0; i < needed; ++i) {
        auxiliaryPictureTypes[i] = AuxTypeInnerToNative(innerTypes[i]);
    }
    *count = needed;
    return IMAGE_SUCCESS;
}
 
MIDK_EXPORT
Image_ErrorCode OH_PictureNative_GetMetadataCount(OH_PictureNative *picture, uint32_t *count)
{
    if (picture == nullptr || count == nullptr || !picture->GetInnerPicture()) {
        return IMAGE_INVALID_PARAMETER;
    }
    *count = picture->GetInnerPicture()->GetMetadataCount();
    return IMAGE_SUCCESS;
}
 
MIDK_EXPORT
Image_ErrorCode OH_PictureNative_GetMetadataTypes(OH_PictureNative *picture,
    Image_MetadataType *metadataTypes, uint32_t *count)
{
    if (picture == nullptr || metadataTypes == nullptr || count == nullptr || !picture->GetInnerPicture()) {
        return IMAGE_INVALID_PARAMETER;
    }
    std::vector<OHOS::Media::MetadataType> innerTypes = picture->GetInnerPicture()->GetMetadataTypes();
    uint32_t needed = static_cast<uint32_t>(innerTypes.size());
    if (*count < needed) {
        *count = needed;
        return IMAGE_INVALID_PARAMETER;
    }
    for (uint32_t i = 0; i < needed; ++i) {
        metadataTypes[i] = MetaDataTypeInnerToNative(innerTypes[i]);
    }
    *count = needed;
    return IMAGE_SUCCESS;
}
 
MIDK_EXPORT
Image_ErrorCode OH_PictureNative_DeepCopy(OH_PictureNative *source,
    const Image_AuxiliaryPictureType* srcAuxiliaryPictures, uint32_t srcAuxiliaryPictureCount,
    const Image_MetadataType* srcMetadatas, uint32_t srcMetadataCount,
    const Image_AuxiliaryPictureType* dstAuxiliaryPictures, uint32_t dstAuxiliaryPictureCount,
    const Image_MetadataType* dstMetadatas, uint32_t dstMetadataCount,
    Image_AuxiliaryPictureType *mainPixelMapKeyFromSrc,
    OH_PictureNative **picture)
{
    if (source == nullptr || picture == nullptr || !source->GetInnerPicture() ||
        srcAuxiliaryPictureCount != dstAuxiliaryPictureCount || srcMetadataCount != dstMetadataCount ||
        (srcAuxiliaryPictureCount > 0 && (srcAuxiliaryPictures == nullptr || dstAuxiliaryPictures == nullptr)) ||
        (srcMetadataCount > 0 && (srcMetadatas == nullptr || dstMetadatas == nullptr))) {
        return IMAGE_INVALID_PARAMETER;
    }
 
    auto srcPicture = source->GetInnerPicture();
 
    std::vector<OHOS::Media::AuxiliaryPictureType> srcAuxPics;
    std::vector<OHOS::Media::MetadataType> srcMetas;
    std::vector<OHOS::Media::AuxiliaryPictureType> dstAuxPics;
    std::vector<OHOS::Media::MetadataType> dstMetas;
 
    srcAuxPics.reserve(srcAuxiliaryPictureCount);
    dstAuxPics.reserve(dstAuxiliaryPictureCount);
    for (uint32_t i = 0; i < srcAuxiliaryPictureCount; ++i) {
        srcAuxPics.push_back(AuxTypeNativeToInner(srcAuxiliaryPictures[i]));
        dstAuxPics.push_back(AuxTypeNativeToInner(dstAuxiliaryPictures[i]));
    }
 
    srcMetas.reserve(srcMetadataCount);
    dstMetas.reserve(dstMetadataCount);
    for (uint32_t i = 0; i < srcMetadataCount; ++i) {
        srcMetas.push_back(MetaDataTypeNativeToInner(srcMetadatas[i]));
        dstMetas.push_back(MetaDataTypeNativeToInner(dstMetadatas[i]));
    }
 
    OHOS::Media::AuxiliaryPictureType mainType = OHOS::Media::AuxiliaryPictureType::NONE;
    if (mainPixelMapKeyFromSrc != nullptr) {
        mainType = AuxTypeNativeToInner(*mainPixelMapKeyFromSrc);
    }
 
    std::unique_ptr<OHOS::Media::Picture> newPicture = OHOS::Media::Picture::DeepCopy(
        srcPicture, srcAuxPics, srcMetas, dstAuxPics, dstMetas, mainType);
    if (!newPicture) {
        return IMAGE_ALLOC_FAILED;
    }
    std::shared_ptr<OHOS::Media::Picture> pictureShared = std::move(newPicture);
    *picture = new OH_PictureNative(pictureShared);
    return IMAGE_SUCCESS;
}
 
MIDK_EXPORT
Image_ErrorCode OH_PictureNative_DeepCopyWithItems(OH_PictureNative *source,
    const OH_PictureNative_AuxiliaryPictureCopyItem *auxiliaryPictureCopyItems, uint32_t auxiliaryPictureCopyCount,
    const OH_PictureNative_MetadataCopyItem *metadataCopyItems, uint32_t metadataCopyCount,
    Image_AuxiliaryPictureType *sourceAuxPictureAsMainPixelMap,
    OH_PictureNative **picture)
{
    if (source == nullptr || picture == nullptr || !source->GetInnerPicture() ||
        (auxiliaryPictureCopyCount > 0 && auxiliaryPictureCopyItems == nullptr) ||
        (metadataCopyCount > 0 && metadataCopyItems == nullptr)) {
        return IMAGE_INVALID_PARAMETER;
    }
 
    auto srcPicture = source->GetInnerPicture();
 
    std::vector<OHOS::Media::AuxiliaryPictureType> srcAuxPics;
    std::vector<OHOS::Media::MetadataType> srcMetas;
    std::vector<OHOS::Media::AuxiliaryPictureType> dstAuxPics;
    std::vector<OHOS::Media::MetadataType> dstMetas;
 
    srcAuxPics.reserve(auxiliaryPictureCopyCount);
    dstAuxPics.reserve(auxiliaryPictureCopyCount);
    for (uint32_t i = 0; i < auxiliaryPictureCopyCount; ++i) {
        srcAuxPics.push_back(AuxTypeNativeToInner(auxiliaryPictureCopyItems[i].srcType));
        dstAuxPics.push_back(AuxTypeNativeToInner(auxiliaryPictureCopyItems[i].dstType));
    }
 
    srcMetas.reserve(metadataCopyCount);
    dstMetas.reserve(metadataCopyCount);
    for (uint32_t i = 0; i < metadataCopyCount; ++i) {
        srcMetas.push_back(MetaDataTypeNativeToInner(metadataCopyItems[i].srcType));
        dstMetas.push_back(MetaDataTypeNativeToInner(metadataCopyItems[i].dstType));
    }
 
    OHOS::Media::AuxiliaryPictureType mainType = OHOS::Media::AuxiliaryPictureType::NONE;
    if (sourceAuxPictureAsMainPixelMap != nullptr) {
        mainType = AuxTypeNativeToInner(*sourceAuxPictureAsMainPixelMap);
    }
 
    std::unique_ptr<OHOS::Media::Picture> newPicture = OHOS::Media::Picture::DeepCopy(
        srcPicture, srcAuxPics, srcMetas, dstAuxPics, dstMetas, mainType);
    if (!newPicture) {
        return IMAGE_ALLOC_FAILED;
    }
    std::shared_ptr<OHOS::Media::Picture> pictureShared = std::move(newPicture);
    *picture = new OH_PictureNative(pictureShared);
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureNative_RemoveAuxiliaryPicture(OH_PictureNative *picture, Image_AuxiliaryPictureType type)
{
    if (picture == nullptr || !picture->GetInnerPicture()) {
        return IMAGE_INVALID_PARAMETER;
    }
    auto auxPicType = AuxTypeNativeToInner(type);
    if (!OHOS::Media::ImageUtils::IsAuxiliaryPictureTypeSupportedForPicture(auxPicType)) {
        return IMAGE_INVALID_PARAMETER;
    }
    picture->GetInnerPicture()->DropAuxiliaryPicture(auxPicType);
    return IMAGE_SUCCESS;
}
 
MIDK_EXPORT
Image_ErrorCode OH_PictureNative_RemoveMetadata(OH_PictureNative *picture, Image_MetadataType type)
{
    if (picture == nullptr || !picture->GetInnerPicture()) {
        return IMAGE_INVALID_PARAMETER;
    }
    auto metadataType = MetaDataTypeNativeToInner(type);
    if (!OHOS::Media::ImageUtils::IsMetadataTypeSupported(metadataType)) {
        return IMAGE_UNSUPPORTED_METADATA;
    }
    picture->GetInnerPicture()->DropMetadata(metadataType);
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureNative_GetMainPixelmap(OH_PictureNative *picture, OH_PixelmapNative **mainPixelmap)
{
    if (mainPixelmap == nullptr || picture == nullptr ||
        !picture->GetInnerPicture() || !picture->GetInnerPicture()->GetMainPixel()) {
        return IMAGE_BAD_PARAMETER;
    }
    auto mainPixelmapTmp = std::make_unique<OH_PixelmapNative>(picture->GetInnerPicture()->GetMainPixel());
    if (!mainPixelmapTmp || !mainPixelmapTmp->GetInnerPixelmap()) {
        return IMAGE_ALLOC_FAILED;
    }
    *mainPixelmap = mainPixelmapTmp.release();
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureNative_GetHdrComposedPixelmap(OH_PictureNative *picture, OH_PixelmapNative **mainPixelmap)
{
    if (mainPixelmap == nullptr || picture == nullptr || !picture->GetInnerPicture()) {
        return IMAGE_BAD_PARAMETER;
    }

    auto pixelPtrTmp = picture->GetInnerPicture()->GetHdrComposedPixelMap();
    if (pixelPtrTmp == nullptr) {
        return IMAGE_UNSUPPORTED_OPERATION;
    }
    auto mainPixelmapNative = std::make_unique<OH_PixelmapNative>(std::move(pixelPtrTmp));
    if (mainPixelmapNative.get() == nullptr || !mainPixelmapNative->GetInnerPixelmap()) {
        return IMAGE_ALLOC_FAILED;
    }
    *mainPixelmap = mainPixelmapNative.release();
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureNative_GetHdrComposedPixelmapWithOptions(OH_PictureNative *picture,
    OH_ComposeOptions *options, OH_PixelmapNative **hdrPixelmap)
{
    if (hdrPixelmap == nullptr || picture == nullptr || !picture->GetInnerPicture() || options == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }

    OHOS::Media::PixelFormat pixelFormat = static_cast<OHOS::Media::PixelFormat>(options->desiredPixelFormat);
    auto pixelPtrTmp = picture->GetInnerPicture()->GetHdrComposedPixelMap(pixelFormat);
    if (pixelPtrTmp == nullptr) {
        return IMAGE_UNSUPPORTED_OPERATION;
    }
    auto hdrPixelmapNative = std::make_unique<OH_PixelmapNative>(std::move(pixelPtrTmp));
    if (hdrPixelmapNative.get() == nullptr || !hdrPixelmapNative->GetInnerPixelmap()) {
        return IMAGE_ALLOC_FAILED;
    }
    *hdrPixelmap = hdrPixelmapNative.release();
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureNative_GetGainmapPixelmap(OH_PictureNative *picture, OH_PixelmapNative **gainmapPixelmap)
{
    if (gainmapPixelmap == nullptr || picture == nullptr || !picture->GetInnerPicture()) {
        return IMAGE_BAD_PARAMETER;
    }

    auto gainMainPixelmapTmp = std::make_unique<OH_PixelmapNative>(picture->GetInnerPicture()->GetGainmapPixelMap());
    if (!gainMainPixelmapTmp || !gainMainPixelmapTmp->GetInnerPixelmap()) {
        return IMAGE_ALLOC_FAILED;
    }
    *gainmapPixelmap = gainMainPixelmapTmp.release();
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureNative_SetAuxiliaryPicture(OH_PictureNative *picture, Image_AuxiliaryPictureType type,
    OH_AuxiliaryPictureNative *auxiliaryPicture)
{
    if (picture == nullptr || auxiliaryPicture == nullptr || !picture->GetInnerPicture() ||
        !auxiliaryPicture->GetInnerAuxiliaryPicture()) {
        return IMAGE_BAD_PARAMETER;
    }

    auto auxPicTypeUser = AuxTypeNativeToInner(type);
    if (!OHOS::Media::ImageUtils::IsAuxiliaryPictureTypeSupportedForPicture(auxPicTypeUser)) {
        return IMAGE_BAD_PARAMETER;
    }

    auto innerAuxiliaryPicture = auxiliaryPicture->GetInnerAuxiliaryPicture();
    OHOS::Media::AuxiliaryPictureType auxPicTypeInner = innerAuxiliaryPicture->GetType();
    if (auxPicTypeUser != auxPicTypeInner) {
        return IMAGE_BAD_PARAMETER;
    }
    picture->GetInnerPicture()->SetAuxiliaryPicture(innerAuxiliaryPicture);
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureNative_GetAuxiliaryPicture(OH_PictureNative *picture, Image_AuxiliaryPictureType type,
    OH_AuxiliaryPictureNative **auxiliaryPicture)
{
    if (picture == nullptr || auxiliaryPicture == nullptr || !picture->GetInnerPicture()) {
        return IMAGE_BAD_PARAMETER;
    }

    auto auxPicTypeInner = AuxTypeNativeToInner(type);
    if (!OHOS::Media::ImageUtils::IsAuxiliaryPictureTypeSupportedForPicture(auxPicTypeInner)) {
        return IMAGE_BAD_PARAMETER;
    }

    auto auxiliaryPictureTmp = picture->GetInnerPicture()->GetAuxiliaryPicture(auxPicTypeInner);
    if (!auxiliaryPictureTmp) {
        return IMAGE_BAD_PARAMETER;
    }
    auto auxNativeTmp =  std::make_unique<OH_AuxiliaryPictureNative>(auxiliaryPictureTmp);
    if (!auxNativeTmp || !auxNativeTmp->GetInnerAuxiliaryPicture()) {
        return IMAGE_ALLOC_FAILED;
    }
    *auxiliaryPicture = auxNativeTmp.release();
    return IMAGE_SUCCESS;
}

Image_ErrorCode OH_PictureNative_GetMetadata(OH_PictureNative *picture, Image_MetadataType metadataType,
    OH_PictureMetadata **metadata)
{
    if (picture == nullptr || metadata == nullptr || !picture->GetInnerPicture()) {
        return IMAGE_BAD_PARAMETER;
    }
    auto metaTypeInner = MetaDataTypeNativeToInner(metadataType);
    std::shared_ptr<OHOS::Media::ImageMetadata> metadataTmp = nullptr;
    if (OHOS::Media::Picture::IsValidPictureMetadataType(metaTypeInner)) {
        metadataTmp = picture->GetInnerPicture()->GetMetadata(metaTypeInner);
    }
    if (metadataTmp == nullptr) {
        return IMAGE_UNSUPPORTED_METADATA;
    }
    auto matadataNativeTmp = std::make_unique<OH_PictureMetadata>(metadataTmp);
    if (!matadataNativeTmp || !matadataNativeTmp->GetInnerAuxiliaryMetadata()) {
        return IMAGE_UNSUPPORTED_METADATA;
    }
    *metadata = matadataNativeTmp.release();
    return IMAGE_SUCCESS;
}

Image_ErrorCode OH_PictureNative_SetMetadata(OH_PictureNative *picture, Image_MetadataType metadataType,
    OH_PictureMetadata *metadata)
{
    if (picture == nullptr || metadata == nullptr || !picture->GetInnerPicture() ||
        !metadata->GetInnerAuxiliaryMetadata()) {
        return IMAGE_BAD_PARAMETER;
    }
    auto metaTypeInner = MetaDataTypeNativeToInner(metadataType);
    uint32_t errorCode = OHOS::Media::ERROR;
    if (OHOS::Media::Picture::IsValidPictureMetadataType(metaTypeInner)) {
        auto metadataInner = metadata->GetInnerAuxiliaryMetadata();
        errorCode = picture->GetInnerPicture()->SetMetadata(metaTypeInner, metadataInner);
    }
    if (errorCode != OHOS::Media::SUCCESS) {
        return IMAGE_UNSUPPORTED_METADATA;
    }
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureNative_Release(OH_PictureNative *picture)
{
    if (picture == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    delete picture;
    picture = nullptr;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureNative_Create(uint8_t *data, size_t dataLength, Image_Size *size,
    Image_AuxiliaryPictureType type, OH_AuxiliaryPictureNative **auxiliaryPicture)
{
    if (data == nullptr || dataLength <= 0 || auxiliaryPicture == nullptr || size == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    // PixelMap::CreateForApi takes the buffer length as uint32_t: reject the values that would be truncated
    // instead of silently creating a picture from a part of the buffer.
    if (dataLength > static_cast<size_t>(UINT32_MAX)) {
        IMAGE_LOGE("dataLength exceeds UINT32_MAX");
        return IMAGE_BAD_PARAMETER;
    }

    auto auxPicTypeInner = AuxTypeNativeToInner(type);
    if (!OHOS::Media::ImageUtils::IsAuxiliaryPictureTypeSupportedForPicture(auxPicTypeInner)) {
        return IMAGE_BAD_PARAMETER;
    }

    OHOS::Media::InitializationOptions initializationOptions;
    initializationOptions.size.width = static_cast<int32_t>(size->width);
    initializationOptions.size.height = static_cast<int32_t>(size->height);
    initializationOptions.editable = true;
    initializationOptions.useDMA = true;
    auto dataTmp = reinterpret_cast<uint32_t*>(data);
    auto dataLengthTmp = static_cast<uint32_t>(dataLength);

    // Match the JS entry and OH_AuxiliaryPictureNative_CreateUsingAllocator: an undersized pixel buffer is
    // expanded (zero padded) instead of rejected.
    auto pixelMap = OHOS::Media::PixelMap::CreateForApi(dataTmp, dataLengthTmp, initializationOptions);
    std::shared_ptr<OHOS::Media::PixelMap> pixelMapPtr = std::move(pixelMap);
    if (!pixelMapPtr) {
        return IMAGE_BAD_PARAMETER;
    }
    auto auxiliaryPictureTmp = std::make_unique<OH_AuxiliaryPictureNative>(pixelMapPtr, auxPicTypeInner,
                                                                           initializationOptions.size);
    if (!auxiliaryPictureTmp || !auxiliaryPictureTmp->GetInnerAuxiliaryPicture()) {
        return IMAGE_ALLOC_FAILED;
    }
    *auxiliaryPicture = auxiliaryPictureTmp.release();
    return IMAGE_SUCCESS;
}

void InitOptionsForAuxiliaryPicture(OHOS::Media::AuxiliaryPictureInfo info,
    OHOS::Media::InitializationOptions &initializationOptions, IMAGE_ALLOCATOR_MODE allocator)
{
    initializationOptions.size.width = static_cast<int32_t>(info.size.width);
    initializationOptions.size.height = static_cast<int32_t>(info.size.height);
    initializationOptions.editable = true;
    initializationOptions.useDMA = true;
    initializationOptions.srcPixelFormat = info.pixelFormat;
    initializationOptions.pixelFormat = info.pixelFormat;
    initializationOptions.allocatorType = (allocator == IMAGE_ALLOCATOR_MODE_SHARED_MEMORY) ?
        OHOS::Media::AllocatorType::SHARE_MEM_ALLOC : OHOS::Media::AllocatorType::DMA_ALLOC;
    initializationOptions.srcRowStride = info.rowStride;
}

static std::unique_ptr<OHOS::Media::PixelMap> CreateAuxiliaryPixelMapFromPixels(
    uint8_t *data, uint32_t dataLength, const OHOS::Media::InitializationOptions &opt)
{
    auto dataTmp = reinterpret_cast<uint32_t*>(data);
    auto dataLengthTmp = static_cast<uint32_t>(dataLength);
    // Match the JS entry: an undersized pixel buffer is expanded (zero padded) instead of rejected.
    return OHOS::Media::PixelMap::CreateForApi(dataTmp, dataLengthTmp, opt);
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureNative_CreateUsingAllocator(uint8_t *data, uint32_t dataLength,
    OH_AuxiliaryPictureInfo *info, IMAGE_ALLOCATOR_MODE allocator, OH_AuxiliaryPictureNative **auxiliaryPicture)
{
    if (!OHOS::Media::ImageUtils::IsSystemApp()) {
        IMAGE_LOGE("This interface can be called only by system apps.");
        return IMAGE_PERMISSIONS_FAILED;
    }
    if (info == nullptr || info->GetInnerAuxiliaryPictureInfo() == nullptr ||
        auxiliaryPicture == nullptr || allocator < IMAGE_ALLOCATOR_MODE_AUTO ||
        allocator > IMAGE_ALLOCATOR_MODE_SHARED_MEMORY) {
        return IMAGE_INVALID_PARAMETER;
    }
    auto tempInfo = *(info->GetInnerAuxiliaryPictureInfo().get());
    auto auxPicTypeInner = AuxTypeNativeToInner(static_cast<Image_AuxiliaryPictureType>(tempInfo.auxiliaryPictureType));
    if (tempInfo.size.height <= 0 || tempInfo.size.width <= 0 ||
        !OHOS::Media::ImageUtils::IsAuxiliaryPictureTypeSupportedForPicture(auxPicTypeInner)) {
        return IMAGE_INVALID_PARAMETER;
    }
    if (tempInfo.auxiliaryPictureType == OHOS::Media::AuxiliaryPictureType::GAINMAP &&
        allocator == IMAGE_ALLOCATOR_MODE_SHARED_MEMORY) {
        return IMAGE_SOURCE_UNSUPPORTED_ALLOCATOR_TYPE;
    }

    // An undersized pixel buffer is expanded by PixelMap::CreateForApi, the same way the JS entry does, so
    // only the overflow of the destination size is rejected here.
    uint64_t dstLength = static_cast<uint64_t>(tempInfo.size.height) * static_cast<uint64_t>(tempInfo.size.width) *
        static_cast<uint64_t>(OHOS::Media::ImageUtils::GetPixelBytes(tempInfo.pixelFormat));
    if (dstLength > UINT32_MAX) {
        return IMAGE_INVALID_PARAMETER;
    }
    
    std::unique_ptr<OHOS::Media::PixelMap> pixelMap;
    OHOS::Media::InitializationOptions opt;
    InitOptionsForAuxiliaryPicture(tempInfo, opt, allocator);
    if (data == nullptr || dataLength == 0) {
        IMAGE_LOGD("Create empty auxiliary picture using allocator");
        pixelMap = OHOS::Media::PixelMap::Create(opt);
    } else {
        IMAGE_LOGD("Create auxiliary picture using allocator");
        pixelMap = CreateAuxiliaryPixelMapFromPixels(data, dataLength, opt);
    }

    std::shared_ptr<OHOS::Media::PixelMap> pixelMapPtr = std::move(pixelMap);
    if (!pixelMapPtr) {
        return IMAGE_INVALID_PARAMETER;
    }

    auto auxiliaryPictureTmp = std::make_unique<OH_AuxiliaryPictureNative>(pixelMapPtr, auxPicTypeInner, opt.size);
    if (!auxiliaryPictureTmp || !auxiliaryPictureTmp->GetInnerAuxiliaryPicture()) {
        return IMAGE_ALLOC_FAILED;
    }

    *auxiliaryPicture = auxiliaryPictureTmp.release();
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureNative_WritePixels(OH_AuxiliaryPictureNative *auxiliaryPicture,
    uint8_t *source, size_t bufferSize)
{
    if (auxiliaryPicture == nullptr || source == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    auto innerAuxiliaryPicture = auxiliaryPicture->GetInnerAuxiliaryPicture();
    if (!innerAuxiliaryPicture) {
        return IMAGE_BAD_PARAMETER;
    }
    uint32_t ret = innerAuxiliaryPicture->WritePixels(source, static_cast<uint64_t>(bufferSize));
    if (ret != OHOS::Media::SUCCESS) {
        return IMAGE_COPY_FAILED;
    }
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureNative_ReadPixels(OH_AuxiliaryPictureNative *auxiliaryPicture, uint8_t *destination,
    size_t *bufferSize)
{
    if (auxiliaryPicture == nullptr || destination == nullptr || bufferSize == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    auto innerAuxiliaryPicture = auxiliaryPicture->GetInnerAuxiliaryPicture();
    if (!innerAuxiliaryPicture) {
        return IMAGE_BAD_PARAMETER;
    }
    auto size = static_cast<uint64_t>(*bufferSize);
    if (innerAuxiliaryPicture->ReadPixels(size, reinterpret_cast<uint8_t*>(destination)) != IMAGE_SUCCESS) {
        return IMAGE_BAD_PARAMETER;
    }
    *bufferSize = static_cast<size_t>(size);
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureNative_GetType(OH_AuxiliaryPictureNative *auxiliaryPicture,
    Image_AuxiliaryPictureType *type)
{
    if (auxiliaryPicture == nullptr  || type == nullptr || !auxiliaryPicture->GetInnerAuxiliaryPicture()) {
        return IMAGE_BAD_PARAMETER;
    }

    auto auxiliaryPictureType = auxiliaryPicture->GetInnerAuxiliaryPicture()->GetType();
    Image_AuxiliaryPictureType auxiliaryPictureTypeTmp = AuxTypeInnerToNative(auxiliaryPictureType);
    *type = auxiliaryPictureTypeTmp;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureNative_GetInfo(OH_AuxiliaryPictureNative *auxiliaryPicture,
    OH_AuxiliaryPictureInfo **info)
{
    if (auxiliaryPicture == nullptr || !auxiliaryPicture->GetInnerAuxiliaryPicture() || info == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    auto auxInfo = auxiliaryPicture->GetInnerAuxiliaryPicture()->GetAuxiliaryPictureInfo();
    *info = new OH_AuxiliaryPictureInfo(auxInfo);
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureNative_SetInfo(OH_AuxiliaryPictureNative *auxiliaryPicture,
    OH_AuxiliaryPictureInfo *info)
{
    if (auxiliaryPicture == nullptr || !auxiliaryPicture->GetInnerAuxiliaryPicture() ||
        info == nullptr || !info->GetInnerAuxiliaryPictureInfo()) {
        return IMAGE_BAD_PARAMETER;
    }
    auto tempInfo = *(info->GetInnerAuxiliaryPictureInfo().get());
    uint32_t res = auxiliaryPicture->GetInnerAuxiliaryPicture()->SetAuxiliaryPictureInfo(tempInfo);
    if (res != IMAGE_SUCCESS) {
        return IMAGE_BAD_PARAMETER;
    }
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureNative_GetMetadata(OH_AuxiliaryPictureNative *auxiliaryPicture, Image_MetadataType
    metadataType, OH_PictureMetadata **metadata)
{
    if (auxiliaryPicture == nullptr || metadata == nullptr || !auxiliaryPicture->GetInnerAuxiliaryPicture()) {
        return IMAGE_BAD_PARAMETER;
    }

    auto metadataTypeInner = MetaDataTypeNativeToInner(metadataType);
    if (!OHOS::Media::ImageUtils::IsMetadataTypeSupported(metadataTypeInner)) {
        return IMAGE_BAD_PARAMETER;
    }
    std::shared_ptr<OHOS::Media::ImageMetadata> metadataPtr = nullptr;
    
    if (metadataTypeInner == OHOS::Media::MetadataType::EXIF) {
        return IMAGE_UNSUPPORTED_METADATA;
    } else if (auxiliaryPicture->GetInnerAuxiliaryPicture()->GetType() !=
        OHOS::Media::AuxiliaryPictureType::FRAGMENT_MAP &&
        metadataTypeInner == OHOS::Media::MetadataType::FRAGMENT) {
        return IMAGE_UNSUPPORTED_METADATA;
    } else {
        metadataPtr = auxiliaryPicture->GetInnerAuxiliaryPicture()->GetMetadata(metadataTypeInner);
    }
    if (metadataPtr == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    *metadata = new OH_PictureMetadata(metadataPtr);
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureNative_SetMetadata(OH_AuxiliaryPictureNative *auxiliaryPicture,
    Image_MetadataType metadataType,  OH_PictureMetadata *metadata)
{
    if (auxiliaryPicture == nullptr || !auxiliaryPicture->GetInnerAuxiliaryPicture() || metadata == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }

    auto metadataTypeInner = MetaDataTypeNativeToInner(metadataType);
    if (!OHOS::Media::ImageUtils::IsMetadataTypeSupported(metadataTypeInner)) {
        return IMAGE_BAD_PARAMETER;
    }

    auto metadataPtr = metadata->GetInnerAuxiliaryMetadata();
    if (!metadataPtr) {
        return IMAGE_BAD_PARAMETER;
    }
    if (auxiliaryPicture->GetInnerAuxiliaryPicture()->GetType() != OHOS::Media::AuxiliaryPictureType::FRAGMENT_MAP
        && metadataTypeInner == OHOS::Media::MetadataType::FRAGMENT) {
        return IMAGE_UNSUPPORTED_METADATA;
    } else {
        auxiliaryPicture->GetInnerAuxiliaryPicture()->SetMetadata(metadataTypeInner, metadataPtr);
    }
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureNative_GetPixelmap(OH_AuxiliaryPictureNative *auxiliaryPicture,
    OH_PixelmapNative **pixelmap)
{
    if (!pixelmap || !auxiliaryPicture) {
        return IMAGE_INVALID_PARAMETER;
    }

    auto innerAuxiliaryPicture = auxiliaryPicture->GetInnerAuxiliaryPicture();
    if (!innerAuxiliaryPicture) {
        return IMAGE_GET_IMAGE_DATA_FAILED;
    }
    auto contentPixel = innerAuxiliaryPicture->GetContentPixel();
    if (!contentPixel) {
        return IMAGE_GET_IMAGE_DATA_FAILED;
    }

    auto pixelmapTmp = std::make_unique<OH_PixelmapNative>(contentPixel);
    if (!pixelmapTmp || !pixelmapTmp->GetInnerPixelmap()) {
        return IMAGE_ALLOC_FAILED;
    }

    *pixelmap = pixelmapTmp.release();
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureNative_AcquirePixelmap(OH_AuxiliaryPictureNative *auxiliaryPicture,
    OH_PixelmapNative **pixelmap)
{
    if (pixelmap == nullptr || auxiliaryPicture == nullptr) {
        return IMAGE_INVALID_PARAMETER;
    }
 
    auto innerAuxiliaryPicture = auxiliaryPicture->GetInnerAuxiliaryPicture();
    if (innerAuxiliaryPicture == nullptr) {
        return IMAGE_GET_IMAGE_DATA_FAILED;
    }
    auto contentPixel = innerAuxiliaryPicture->GetContentPixel();
    if (contentPixel == nullptr) {
        return IMAGE_GET_IMAGE_DATA_FAILED;
    }
 
    auto pixelmapTmp = std::make_unique<OH_PixelmapNative>(contentPixel);
    if (pixelmapTmp == nullptr || pixelmapTmp->GetInnerPixelmap() == nullptr) {
        return IMAGE_ALLOC_FAILED;
    }
 
    *pixelmap = pixelmapTmp.release();
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureNative_Release(OH_AuxiliaryPictureNative *picture)
{
    if (picture == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    delete picture;
    picture = nullptr;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureInfo_Create(OH_AuxiliaryPictureInfo **info)
{
    if (info == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    *info = new OH_AuxiliaryPictureInfo();
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureInfo_GetType(OH_AuxiliaryPictureInfo *info, Image_AuxiliaryPictureType *type)
{
    if (info == nullptr || type == nullptr || !info->GetInnerAuxiliaryPictureInfo()) {
        return IMAGE_BAD_PARAMETER;
    }
    auto typeTmpInner = info->GetInnerAuxiliaryPictureInfo()->auxiliaryPictureType;
    auto typeTmpNative = AuxTypeInnerToNative(typeTmpInner);
    *type = typeTmpNative;
    return  IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureInfo_SetType(OH_AuxiliaryPictureInfo *info, Image_AuxiliaryPictureType type)
{
    if (info == nullptr || !info->GetInnerAuxiliaryPictureInfo()) {
        return IMAGE_BAD_PARAMETER;
    }

    auto auxPicTypeInner = AuxTypeNativeToInner(type);
    if (!OHOS::Media::ImageUtils::IsAuxiliaryPictureTypeSupportedForPicture(auxPicTypeInner)) {
        return IMAGE_BAD_PARAMETER;
    }

    info->GetInnerAuxiliaryPictureInfo()->auxiliaryPictureType = auxPicTypeInner;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureInfo_GetSize(OH_AuxiliaryPictureInfo *info, Image_Size *size)
{
    if (info == nullptr || size == nullptr || !info->GetInnerAuxiliaryPictureInfo()) {
        return IMAGE_BAD_PARAMETER;
    }
    auto sizeIner = info->GetInnerAuxiliaryPictureInfo()->size;
    Image_Size sizeTmp = Image_Size();
    sizeTmp.height = static_cast<uint32_t>(sizeIner.height);
    sizeTmp.width = static_cast<uint32_t>(sizeIner.width);
    *size = sizeTmp;
    return  IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureInfo_SetSize(OH_AuxiliaryPictureInfo *info, Image_Size *size)
{
    if (info == nullptr || !info->GetInnerAuxiliaryPictureInfo() || size == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    OHOS::Media::Size sizeTmp = OHOS::Media::Size();
    sizeTmp.height = static_cast<int32_t>(size->height);
    sizeTmp.width = static_cast<int32_t>(size->width);
    info->GetInnerAuxiliaryPictureInfo()->size = sizeTmp;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureInfo_GetRowStride(OH_AuxiliaryPictureInfo *info, uint32_t *rowStride)
{
    if (info == nullptr || rowStride == nullptr  || !info->GetInnerAuxiliaryPictureInfo()) {
        return IMAGE_BAD_PARAMETER;
    }
    *rowStride = info->GetInnerAuxiliaryPictureInfo()->rowStride;
    return  IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureInfo_SetRowStride(OH_AuxiliaryPictureInfo *info, uint32_t rowStride)
{
    if (info == nullptr || !info->GetInnerAuxiliaryPictureInfo()) {
        return IMAGE_BAD_PARAMETER;
    }
    info->GetInnerAuxiliaryPictureInfo()->rowStride = rowStride;
    return  IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureInfo_GetPixelFormat(OH_AuxiliaryPictureInfo *info, PIXEL_FORMAT *pixelFormat)
{
    if (info == nullptr || !info->GetInnerAuxiliaryPictureInfo() || pixelFormat == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    auto pixelFormatTpm = info->GetInnerAuxiliaryPictureInfo()->pixelFormat;
    *pixelFormat = static_cast<PIXEL_FORMAT>(pixelFormatTpm);
    return  IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureInfo_SetPixelFormat(OH_AuxiliaryPictureInfo *info, PIXEL_FORMAT pixelFormat)
{
    if (info == nullptr || !info->GetInnerAuxiliaryPictureInfo()) {
        return IMAGE_BAD_PARAMETER;
    }
    if (pixelFormat < PIXEL_FORMAT::PIXEL_FORMAT_UNKNOWN ||
        pixelFormat > PIXEL_FORMAT::PIXEL_FORMAT_YCRCB_P010 ||
        pixelFormat == static_cast<int32_t>(OHOS::Media::PixelFormat::ARGB_8888)) {
        return IMAGE_BAD_PARAMETER;
    }
    info->GetInnerAuxiliaryPictureInfo()->pixelFormat = static_cast<OHOS::Media::PixelFormat>(pixelFormat);
    return  IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_AuxiliaryPictureInfo_Release(OH_AuxiliaryPictureInfo *info)
{
    if (info == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    delete info;
    info = nullptr;
    return  IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_DecomposeOptions_Create(OH_DecomposeOptions **options)
{
    if (!OHOS::Media::ImageSystemProperties::IsSystemApp()) {
        return IMAGE_PERMISSIONS_FAILED;
    }
    if (options == nullptr) {
        return IMAGE_INVALID_PARAMETER;
    }
    *options = new (std::nothrow) OH_DecomposeOptions();
    if (*options == nullptr) {
        return IMAGE_ALLOC_FAILED;
    }
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_DecomposeOptions_SetIsFullSizeGainmap(OH_DecomposeOptions *options, bool isFullSizeGainmap)
{
    if (!OHOS::Media::ImageSystemProperties::IsSystemApp()) {
        return IMAGE_PERMISSIONS_FAILED;
    }
    if (options == nullptr) {
        return IMAGE_INVALID_PARAMETER;
    }
    options->isFullSizeGainmap = isFullSizeGainmap;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_DecomposeOptions_GetIsFullSizeGainmap(OH_DecomposeOptions *options, bool *isFullSizeGainmap)
{
    if (!OHOS::Media::ImageSystemProperties::IsSystemApp()) {
        return IMAGE_PERMISSIONS_FAILED;
    }
    if (options == nullptr || isFullSizeGainmap == nullptr) {
        return IMAGE_INVALID_PARAMETER;
    }
    *isFullSizeGainmap = options->isFullSizeGainmap;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_DecomposeOptions_SetDesiredPixelFormat(OH_DecomposeOptions *options, int32_t desiredPixelFormat)
{
    if (!OHOS::Media::ImageSystemProperties::IsSystemApp()) {
        return IMAGE_PERMISSIONS_FAILED;
    }
    if (options == nullptr) {
        return IMAGE_INVALID_PARAMETER;
    }
    if (desiredPixelFormat != static_cast<int32_t>(PIXEL_FORMAT::PIXEL_FORMAT_RGBA_8888) &&
        desiredPixelFormat != static_cast<int32_t>(PIXEL_FORMAT::PIXEL_FORMAT_NV12) &&
        desiredPixelFormat != static_cast<int32_t>(PIXEL_FORMAT::PIXEL_FORMAT_NV21)) {
        return IMAGE_UNSUPPORTED_OPERATION;
    }
    options->desiredPixelFormat = static_cast<PIXEL_FORMAT>(desiredPixelFormat);
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_DecomposeOptions_GetDesiredPixelFormat(OH_DecomposeOptions *options, int32_t *desiredPixelFormat)
{
    if (!OHOS::Media::ImageSystemProperties::IsSystemApp()) {
        return IMAGE_PERMISSIONS_FAILED;
    }
    if (options == nullptr || desiredPixelFormat == nullptr) {
        return IMAGE_INVALID_PARAMETER;
    }
    *desiredPixelFormat = static_cast<int32_t>(options->desiredPixelFormat);
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_DecomposeOptions_Release(OH_DecomposeOptions *options)
{
    if (!OHOS::Media::ImageSystemProperties::IsSystemApp()) {
        return IMAGE_PERMISSIONS_FAILED;
    }
    if (options == nullptr) {
        return IMAGE_INVALID_PARAMETER;
    }
    delete options;
    options = nullptr;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureNative_DecomposeToPicture(
    OH_PixelmapNative *hdrPixelmap, OH_DecomposeOptions *options, OH_PictureNative **picture)
{
    if (!OHOS::Media::ImageSystemProperties::IsSystemApp()) {
        return IMAGE_PERMISSIONS_FAILED;
    }
    if (hdrPixelmap == nullptr || options == nullptr || picture == nullptr) {
        return IMAGE_INVALID_PARAMETER;
    }
    auto innerPixelMap = hdrPixelmap->GetInnerPixelmap();
    if (innerPixelMap == nullptr) {
        return IMAGE_INVALID_PARAMETER;
    }
    OHOS::Media::HdrDecomposeOption params;
    params.isFullSizeGainmap = options->isFullSizeGainmap;
    params.desiredPixelFormat = static_cast<OHOS::Media::PixelFormat>(options->desiredPixelFormat);
 
    int32_t errCode = OHOS::Media::SUCCESS;
    auto pictureTmp = OHOS::Media::Picture::DecomposeToPicture(innerPixelMap, params, errCode);
    if (errCode != OHOS::Media::SUCCESS) {
        return static_cast<Image_ErrorCode>(errCode);
    }
    if (!pictureTmp) {
        return IMAGE_DECOMPOSE_FAILED;
    }
 
    std::shared_ptr<OHOS::Media::Picture> pictureShared = std::move(pictureTmp);
    *picture = new (std::nothrow) OH_PictureNative(pictureShared);
    if (*picture == nullptr) {
        return IMAGE_ALLOC_FAILED;
    }
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureNative_ConvertPictureNativeToNapi(napi_env env, OH_PictureNative *pictureNative,
    napi_value *outPictureNapi)
{
    if (!OHOS::Media::ImageSystemProperties::IsSystemApp()) {
        return IMAGE_PERMISSIONS_FAILED;
    }
    if (env == nullptr || pictureNative == nullptr || outPictureNapi == nullptr ||
        pictureNative->GetInnerPicture() == nullptr) {
        return IMAGE_INVALID_PARAMETER;
    }
    std::shared_ptr<OHOS::Media::Picture> picture = pictureNative->GetInnerPicture();
    *outPictureNapi = OHOS::Media::PictureNapi::CreatePicture(env, picture);
    napi_valuetype valueType = napi_undefined;
    napi_typeof(env, *outPictureNapi, &valueType);
    return (valueType == napi_undefined) ? IMAGE_UNKNOWN_ERROR : IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureNative_ConvertPictureNativeFromNapi(napi_env env, napi_value pictureNapi,
    OH_PictureNative **outPictureNative)
{
    if (!OHOS::Media::ImageSystemProperties::IsSystemApp()) {
        return IMAGE_PERMISSIONS_FAILED;
    }
    if (env == nullptr || pictureNapi == nullptr || outPictureNative == nullptr) {
        return IMAGE_INVALID_PARAMETER;
    }
    napi_valuetype valueType = napi_undefined;
    napi_status typeofStatus = napi_typeof(env, pictureNapi, &valueType);
    if (typeofStatus != napi_ok || valueType != napi_object) {
        return IMAGE_INVALID_PARAMETER;
    }
    OHOS::Media::PictureNapi *pictureNapiObj = nullptr;
    napi_status status = napi_unwrap_s(env, pictureNapi, &OHOS::Media::PictureNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&pictureNapiObj));
    if (status != napi_ok || pictureNapiObj == nullptr) {
        return IMAGE_UNKNOWN_ERROR;
    }
    std::shared_ptr<OHOS::Media::Picture> picture = pictureNapiObj->GetNativePicture();
    if (picture == nullptr) {
        return IMAGE_INVALID_PARAMETER;
    }
    auto pictureTmp = std::make_unique<OH_PictureNative>(picture);
    if (!pictureTmp || !pictureTmp->GetInnerPicture()) {
        return IMAGE_ALLOC_FAILED;
    }
    *outPictureNative = pictureTmp.release();
    return IMAGE_SUCCESS;
}

#ifdef __cplusplus
};
#endif
