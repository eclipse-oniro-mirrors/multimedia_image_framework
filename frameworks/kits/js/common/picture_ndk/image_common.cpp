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
#include "image_common.h"
#include "image_common_impl.h"
#include <cstdlib>
#include "image_utils.h"
#include "exif_metadata.h"
#include "image_type.h"
#include "fragment_metadata.h"
#include "xtstyle_metadata.h"
#include "rfdatab_metadata.h"
#include "image_log.h"
#include "gif_metadata.h"
#include "xmp_metadata.h"
#include "securec.h"
#include "common_utils.h"
#ifdef __cplusplus
extern "C" {
#endif

MIDK_EXPORT
Image_ErrorCode OH_PictureMetadata_Create(Image_MetadataType metadataType, OH_PictureMetadata **metadata)
{
    if (metadata == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    std::shared_ptr<OHOS::Media::ImageMetadata> metadataPtr = nullptr;
    OHOS::Media::MetadataType type = static_cast<OHOS::Media::MetadataType>(metadataType);
    if (metadataType == EXIF_METADATA) {
        metadataPtr = std::make_shared<OHOS::Media::ExifMetadata>();
        auto exifMetadata = static_cast<OHOS::Media::ExifMetadata *>(metadataPtr.get());
        exifMetadata->CreateExifdata();
    } else if (metadataType == FRAGMENT_METADATA) {
        metadataPtr = std::make_shared<OHOS::Media::FragmentMetadata>();
    } else if (metadataType == IMAGE_XMP_METADATA) {
        metadataPtr = std::make_shared<OHOS::Media::XMPMetadata>();
    } else if (OHOS::Media::ImageUtils::isBlobMetadataType(type)) {
        metadataPtr = std::make_shared<OHOS::Media::BlobMetadata>(type);
    } else if (metadataType == GIF_METADATA) {
        metadataPtr = std::make_shared<OHOS::Media::GifMetadata>();
    } else {
        return IMAGE_BAD_PARAMETER;
    }

    if (!metadataPtr) {
        return IMAGE_ALLOC_FAILED;
    }
    *metadata = new OH_PictureMetadata(metadataPtr);
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureMetadata_GetProperty(OH_PictureMetadata *metadata, Image_String *key, Image_String *value)
{
    if (metadata == nullptr || key == nullptr || key->data == nullptr || key->size == 0 || value == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    if (!metadata->GetInnerAuxiliaryMetadata()) {
        return IMAGE_BAD_PARAMETER;
    }
    std::string keyString(key->data, key->size);
    std::string val;
    uint32_t errorCode = static_cast<uint32_t>(metadata->GetInnerAuxiliaryMetadata()->GetValue(keyString, val));
    if (errorCode != IMAGE_SUCCESS || val.empty()) {
        return IMAGE_UNSUPPORTED_METADATA;
    }
    if (value->size != 0 && value->size < val.size()) {
        return IMAGE_BAD_PARAMETER;
    }
    value->size = (value->size == 0) ? val.size() : value->size;
    // Match the caller's free() and keep any bytes beyond the property value zero-initialized.
    char *data = static_cast<char *>(calloc(value->size, sizeof(char)));
    if (data == nullptr) {
        return IMAGE_ALLOC_FAILED;
    }
    if (EOK != memcpy_s(data, value->size, val.c_str(), val.size())) {
        free(data);
        return IMAGE_COPY_FAILED;
    }
    value->data = data;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureMetadata_GetMetadataByType(OH_PictureMetadata **metadatas, uint32_t metadataCount,
    int32_t type, OH_PictureMetadata *metadata)
{
    if (!OHOS::Media::ImageUtils::IsSystemApp()) {
        IMAGE_LOGE("This interface can be called only by system apps.");
        return IMAGE_PERMISSIONS_FAILED;
    }
    if (metadatas == nullptr || metadata == nullptr || metadataCount == 0) {
        return IMAGE_INVALID_PARAMETER;
    }
    for (size_t i = 0; i < metadataCount; ++i) {
        auto innerMetadata = (*metadatas)[i].GetInnerAuxiliaryMetadata();
        if (innerMetadata != nullptr && type == static_cast<int32_t>(innerMetadata->GetType())) {
            *metadata = (*metadatas)[i];
            return IMAGE_SUCCESS;
        }
    }
    return IMAGE_INVALID_PARAMETER;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureMetadata_GetPropertyWithNull(OH_PictureMetadata *metadata,
    Image_String *key, Image_String *value)
{
    if (metadata == nullptr || key == nullptr || key->data == nullptr || key->size == 0 || value == nullptr) {
        return IMAGE_INVALID_PARAMETER;
    }

    if (!metadata->GetInnerAuxiliaryMetadata()) {
        return IMAGE_INVALID_PARAMETER;
    }

    std::string keyString(key->data, key->size);
    std::string val;
    uint32_t errorCode = static_cast<uint32_t>(metadata->GetInnerAuxiliaryMetadata()->GetValue(keyString, val));
    if (errorCode != IMAGE_SUCCESS || val.empty()) {
        return IMAGE_UNSUPPORTED_METADATA;
    }

    if (value->size != 0 && value->size < val.size()) {
        return IMAGE_INVALID_PARAMETER;
    }

    size_t allocSize = val.size() + 1;
    char *data = static_cast<char *>(malloc(allocSize));
    if (data == nullptr) {
        return IMAGE_INVALID_PARAMETER;
    }
    if (EOK != memcpy_s(data, allocSize, val.c_str(), val.size())) {
        free(data);
        return IMAGE_INVALID_PARAMETER;
    }
    data[val.size()] = '\0';

    value->data = data;
    value->size = val.size();
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureMetadata_SetProperty(OH_PictureMetadata *metadata, Image_String *key, Image_String *value)
{
    if (metadata == nullptr || key == nullptr || key->data == nullptr || key->size == 0 ||
        value == nullptr || value->data == nullptr || value->size == 0) {
        return IMAGE_BAD_PARAMETER;
    }
    if (!metadata->GetInnerAuxiliaryMetadata()) {
        return IMAGE_BAD_PARAMETER;
    }
    std::string keyString(key->data, key->size);
    std::string valueString(value->data, value->size);
    if (keyString.empty() || valueString.empty()) {
        return IMAGE_BAD_PARAMETER;
    }

    OHOS::Media::MetadataType metadataType = metadata->GetInnerAuxiliaryMetadata()->GetType();
    if (metadataType == OHOS::Media::MetadataType::FRAGMENT || metadataType == OHOS::Media::MetadataType::GIF) {
        uint32_t casted;
        if (!OHOS::Media::ImageUtils::StrToUint32(valueString, casted)) {
            return IMAGE_BAD_PARAMETER;
        }
    }

    bool isSucc = metadata->GetInnerAuxiliaryMetadata()->SetValue(keyString, valueString);
    if (isSucc != true) {
        return IMAGE_UNSUPPORTED_METADATA;
    }
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureMetadata_Release(OH_PictureMetadata *metadata)
{
    if (metadata == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    delete metadata;
    metadata = nullptr;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_PictureMetadatas_Release(OH_PictureMetadata **metadatas, uint32_t metadatasCount)
{
    if (!OHOS::Media::ImageUtils::IsSystemApp()) {
        IMAGE_LOGE("This interface can be called only by system apps.");
        return IMAGE_PERMISSIONS_FAILED;
    }
    if (metadatas == nullptr || metadatasCount == 0) {
        return IMAGE_INVALID_PARAMETER;
    }
    if (*metadatas != nullptr) {
        delete[] *metadatas;
        *metadatas = nullptr;
    }
    return IMAGE_SUCCESS;
}

Image_ErrorCode OH_PictureMetadata_Clone(OH_PictureMetadata *oldMetadata, OH_PictureMetadata **newMetadata)
{
    if (oldMetadata == nullptr || newMetadata == nullptr || !oldMetadata->GetInnerAuxiliaryMetadata()) {
        return IMAGE_BAD_PARAMETER;
    }
    auto cloneMetadataInner = oldMetadata->GetInnerAuxiliaryMetadata()->CloneMetadata();
    if (!cloneMetadataInner) {
        return IMAGE_COPY_FAILED;
    }
    auto cloneMetadataNative = std::make_unique<OH_PictureMetadata>(cloneMetadataInner);
    if (!cloneMetadataNative) {
        return IMAGE_ALLOC_FAILED;
    }
    *newMetadata = cloneMetadataNative.release();
    return IMAGE_SUCCESS;
}

Image_ErrorCode OH_PictureMetadata_SetBlobData(OH_PictureMetadata *metadata, uint8_t *blob, uint32_t blobSize)
{
    if (metadata == nullptr || blob == nullptr || blobSize == 0) {
        return IMAGE_INVALID_PARAMETER;
    }
    if (!metadata->GetInnerAuxiliaryMetadata()) {
        IMAGE_LOGE("blob metadata is null");
        return IMAGE_UNSUPPORTED_METADATA;
    }
    uint32_t ret = static_cast<uint32_t>(metadata->GetInnerAuxiliaryMetadata()->SetBlob(blob, blobSize));
    if (ret != IMAGE_SUCCESS) {
        IMAGE_LOGE("OH_PictureMetadata_SetBlobData failed");
        return IMAGE_UNSUPPORTED_OPERATION;
    }
    return IMAGE_SUCCESS;
}
 
Image_ErrorCode OH_PictureMetadata_GetBlobData(OH_PictureMetadata *metadata, uint8_t *blob, uint32_t blobSize)
{
    if (metadata == nullptr || blob == nullptr || blobSize == 0) {
        return IMAGE_INVALID_PARAMETER;
    }
    if (!metadata->GetInnerAuxiliaryMetadata()) {
        IMAGE_LOGE("blob metadata is null");
        return IMAGE_UNSUPPORTED_METADATA;
    }
    uint32_t metadataSize = metadata->GetInnerAuxiliaryMetadata()->GetBlobSize();
    if (blobSize < metadataSize) {
        IMAGE_LOGE("blobSize is less than metadata length");
        return IMAGE_INVALID_PARAMETER;
    }
    uint32_t ret = static_cast<uint32_t>(metadata->GetInnerAuxiliaryMetadata()->GetBlob(blobSize, blob));
    if (ret != IMAGE_SUCCESS) {
        IMAGE_LOGE("OH_PictureMetadata_GetBlobData failed");
        return IMAGE_UNSUPPORTED_OPERATION;
    }
    return IMAGE_SUCCESS;
}
 
Image_ErrorCode OH_PictureMetadata_GetBlobDataSize(OH_PictureMetadata *metadata, uint32_t *blobSize)
{
    if (metadata == nullptr || blobSize == nullptr) {
        IMAGE_LOGE("Invalid parameter: metadata is null");
        return IMAGE_INVALID_PARAMETER;
    }
    if (!metadata->GetInnerAuxiliaryMetadata()) {
        IMAGE_LOGE("Auxiliary metadata is null");
        return IMAGE_UNSUPPORTED_METADATA;
    }
    *blobSize = static_cast<uint32_t>(metadata->GetInnerAuxiliaryMetadata()->GetBlobSize());
    return IMAGE_SUCCESS;
}

Image_ErrorCode OH_PictureMetadata_SetBlob(OH_PictureMetadata *metadata,  uint8_t *blob, size_t *blobSize)
{
    if (metadata == nullptr || blob == nullptr || blobSize == nullptr || *blobSize == 0) {
        return IMAGE_INVALID_PARAMETER;
    }
    if (!metadata->GetInnerAuxiliaryMetadata()) {
        IMAGE_LOGE("blob metadata is null");
        return IMAGE_UNSUPPORTED_METADATA;
    }
    uint32_t ret = static_cast<uint32_t>(metadata->GetInnerAuxiliaryMetadata()->SetBlob(blob, *blobSize));
    if (ret != IMAGE_SUCCESS) {
        IMAGE_LOGE("OH_PictureMetadata_SetBlob failed");
        return IMAGE_UNSUPPORTED_OPERATION;
    }
    return IMAGE_SUCCESS;
}

Image_ErrorCode OH_PictureMetadata_GetBlob(OH_PictureMetadata *metadata, uint8_t *blob, size_t blobSize)
{
    if (metadata == nullptr || blob == nullptr || blobSize == 0) {
        return IMAGE_INVALID_PARAMETER;
    }
    if (!metadata->GetInnerAuxiliaryMetadata()) {
        IMAGE_LOGE("blob metadata is null");
        return IMAGE_UNSUPPORTED_METADATA;
    }
    uint32_t ret = static_cast<uint32_t>(metadata->GetInnerAuxiliaryMetadata()->GetBlob(blobSize, blob));
    if (ret != IMAGE_SUCCESS) {
        IMAGE_LOGE("OH_PictureMetadata_GetBlob failed");
        return IMAGE_UNSUPPORTED_OPERATION;
    }
    return IMAGE_SUCCESS;
}

Image_ErrorCode OH_PictureMetadata_GetBlobSize(OH_PictureMetadata *metadata, size_t *blobSize)
{
    if (metadata == nullptr || blobSize == nullptr) {
        IMAGE_LOGE("Invalid parameter: metadata is null");
        return IMAGE_INVALID_PARAMETER;
    }
    if (!metadata->GetInnerAuxiliaryMetadata()) {
        IMAGE_LOGE("Auxiliary metadata is null");
        return IMAGE_UNSUPPORTED_METADATA;
    }
    *blobSize = static_cast<uint32_t>(metadata->GetInnerAuxiliaryMetadata()->GetBlobSize());
    return IMAGE_SUCCESS;
}

#ifdef __cplusplus
};
#endif