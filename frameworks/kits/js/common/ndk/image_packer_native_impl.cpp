/*
 * Copyright (C) 2022 Huawei Device Co., Ltd.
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
#include "image_packer_native_impl.h"
#ifndef CROSS_PLATFORM
#include "image_source_native_impl.h"
#include "picture_native_impl.h"
#endif
#include "pixelmap_native_impl.h"
#include "image_log.h"
using namespace OHOS;
using namespace Media;
#ifdef __cplusplus
extern "C" {
#endif

#ifndef CROSS_PLATFORM
constexpr int32_t defaultBufferSize = 25 * 1024 * 1024;
#endif

static int32_t HandlePackToDataResult(int64_t packedSize, int64_t bufferSize, int64_t *size)
{
    if (packedSize > 0 && packedSize < bufferSize) {
        *size = packedSize;
        return IMAGE_SUCCESS;
    }
    if (packedSize >= bufferSize) {
        IMAGE_LOGE("packedSize (%{public}" PRId64 ") reaches or exceeds buffer capacity (%{public}" PRId64
            "); output may be truncated.",
            packedSize, bufferSize);
    } else {
        IMAGE_LOGE("packing failed after writing %{public}" PRId64 " bytes.", packedSize);
    }
    return IMAGE_ENCODE_FAILED;
}

OH_ImagePackerNative::OH_ImagePackerNative()
{
    imagePacker_ = std::make_shared<OHOS::Media::ImagePacker>();
}

OH_ImagePackerNative::OH_ImagePackerNative(std::shared_ptr<OHOS::Media::ImagePacker> imagePacker)
{
    imagePacker_ = imagePacker;
}

OH_ImagePackerNative::~OH_ImagePackerNative()
{
    if (imagePacker_) {
        imagePacker_ = nullptr;
    }
}

#ifndef CROSS_PLATFORM
int32_t OH_ImagePackerNative::PackingFromImageSource(OHOS::Media::PackOption *option, OH_ImageSourceNative *imageSource,
    uint8_t *outData, int64_t *size)
{
    if (option == nullptr || imageSource == nullptr || size == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    OHOS::Media::ImagePacker *imagePacker = imagePacker_.get();
    if (imagePacker == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    OHOS::Media::ImageSource *imageSourcePtr = imageSource->GetInnerImageSource().get();
    if (imageSourcePtr == nullptr) {
        IMAGE_LOGE("ImageSource is nullptr.");
        return IMAGE_BAD_PARAMETER;
    }
    int64_t packedSize = 0;
    uint32_t ret = IMAGE_SUCCESS;
    const int64_t DEFAULT_BUFFER_SIZE = 25 * 1024 * 1024;
    int64_t bufferSize = (*size <= 0) ? DEFAULT_BUFFER_SIZE : (*size);
    ret = imagePacker->StartPacking(outData, bufferSize, *option);
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    ret = imagePacker->AddImage(*imageSourcePtr);
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    ret = imagePacker->FinalizePacking(packedSize);
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    return HandlePackToDataResult(packedSize, bufferSize, size);
}

int32_t OH_ImagePackerNative::PackingFromPixelmap(OHOS::Media::PackOption *option, OH_PixelmapNative *pixelmap,
    uint8_t *outData, int64_t *size)
{
    if (option == nullptr || pixelmap == nullptr || size == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    OHOS::Media::ImagePacker *imagePacker = imagePacker_.get();
    if (imagePacker == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    OHOS::Media::PixelMap *pixelmapPtr = pixelmap->GetInnerPixelmap().get();
    if (pixelmapPtr == nullptr) {
        IMAGE_LOGE("PixelMap is nullptr.");
        return IMAGE_BAD_PARAMETER;
    }
    int64_t packedSize = 0;
    uint32_t ret = IMAGE_SUCCESS;
    const int64_t DEFAULT_BUFFER_SIZE = 25 * 1024 * 1024;
    int64_t bufferSize = (*size <= 0) ? DEFAULT_BUFFER_SIZE : (*size);
    ret = imagePacker->StartPacking(outData, bufferSize, *option);
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    ret = imagePacker->AddImage(*pixelmapPtr);
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    ret = imagePacker->FinalizePacking(packedSize);
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    return HandlePackToDataResult(packedSize, bufferSize, size);
}

int32_t OH_ImagePackerNative::PackToDataMultiFrames(OHOS::Media::PackOption *option,
    std::vector<OH_PixelmapNative*> &pixelmap, uint8_t *outData, int64_t *size)
{
    if (option == nullptr || pixelmap.empty() || size == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    OHOS::Media::ImagePacker *imagePacker = imagePacker_.get();
    if (imagePacker == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    for (auto item : pixelmap) {
        if (item == nullptr || item->GetInnerPixelmap() == nullptr) {
            IMAGE_LOGE("PixelMapList is not complete.");
            return IMAGE_BAD_PARAMETER;
        }
    }
    int64_t packedSize = 0;
    uint32_t ret = IMAGE_SUCCESS;
    const int64_t DEFAULT_BUFFER_SIZE = 25 * 1024 * 1024;
    int64_t bufferSize = (*size <= 0) ? DEFAULT_BUFFER_SIZE : (*size);
    ret = imagePacker->StartPacking(outData, bufferSize, *option);
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    for (int i = 0; i < static_cast<int>(pixelmap.size()); i++) {
        ret = imagePacker->AddImage(*(pixelmap[i]->GetInnerPixelmap().get()));
        if (ret != IMAGE_SUCCESS) {
            IMAGE_LOGE("AddImage frame %{public}d failed, ret: %{public}u", i, ret);
            return ret;
        }
    }
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    ret = imagePacker->FinalizePacking(packedSize);
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    return HandlePackToDataResult(packedSize, bufferSize, size);
}

int32_t OH_ImagePackerNative::PackToDataFromPicture(OHOS::Media::PackOption *option, struct OH_PictureNative *picture,
    uint8_t *outData, int64_t *size)
{
    if (option == nullptr || picture == nullptr || size == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    OHOS::Media::ImagePacker *imagePacker = imagePacker_.get();
    if (imagePacker == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    OHOS::Media::Picture *picturePtr = picture->GetInnerPicture().get();
    if (picturePtr == nullptr) {
        IMAGE_LOGE("Picture is nullptr.");
        return IMAGE_BAD_PARAMETER;
    }
    int64_t packedSize = 0;
    uint32_t ret = IMAGE_ENCODE_FAILED;
    const int64_t DEFAULT_BUFFER_SIZE = defaultBufferSize;
    int64_t bufferSize = (*size <= 0) ? DEFAULT_BUFFER_SIZE : (*size);
    ret = imagePacker->StartPacking(outData, bufferSize, *option);
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    ret = imagePacker->AddPicture(*picturePtr);
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    ret = imagePacker->FinalizePacking(packedSize);
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    return HandlePackToDataResult(packedSize, bufferSize, size);
}

int32_t OH_ImagePackerNative::PackToFileFromImageSource(OHOS::Media::PackOption *option,
    OH_ImageSourceNative *imageSource, const int fd)
{
    if (option == nullptr || imageSource == nullptr || fd < 0) {
        return IMAGE_BAD_PARAMETER;
    }
    OHOS::Media::ImagePacker *imagePacker = imagePacker_.get();
    if (imagePacker == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    OHOS::Media::ImageSource *imageSourcePtr = imageSource->GetInnerImageSource().get();
    if (imageSourcePtr == nullptr) {
        IMAGE_LOGE("ImageSource is nullptr.");
        return IMAGE_BAD_PARAMETER;
    }
    int64_t packedSize = 0;
    uint32_t ret = IMAGE_SUCCESS;
    ret = imagePacker->StartPacking(fd, *option);
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    ret = imagePacker->AddImage(*imageSourcePtr);
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    return imagePacker->FinalizePacking(packedSize);
}
#endif

int32_t OH_ImagePackerNative::PackToFileFromPixelmap(OHOS::Media::PackOption *option, OH_PixelmapNative *pixelmap,
    int32_t fd)
{
    if (option == nullptr || pixelmap == nullptr || fd < 0) {
        return IMAGE_BAD_PARAMETER;
    }
    OHOS::Media::ImagePacker *imagePacker = imagePacker_.get();
    if (imagePacker == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    OHOS::Media::PixelMap *pixelmapPtr = pixelmap->GetInnerPixelmap().get();
    if (pixelmapPtr == nullptr) {
        IMAGE_LOGE("PixelMap is nullptr.");
        return IMAGE_BAD_PARAMETER;
    }
#ifdef CROSS_PLATFORM
    if (pixelmapPtr->IsHdr()) {
        IMAGE_LOGE("HDR PixelMap is not supported on cross platforms.");
        return IMAGE_UNSUPPORTED_OPERATION;
    }
#endif
    int64_t packedSize = 0;
    uint32_t ret = IMAGE_SUCCESS;
    ret = imagePacker->StartPacking(fd, *option);
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    ret = imagePacker->AddImage(*pixelmapPtr);
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    return imagePacker->FinalizePacking(packedSize);
}

#ifndef CROSS_PLATFORM
int32_t OH_ImagePackerNative::PackToFileMultiFrames(OHOS::Media::PackOption *option,
    std::vector<OH_PixelmapNative*> &pixelmap, int32_t fd)
{
    if (option == nullptr || pixelmap.empty() || fd < 0) {
        return IMAGE_BAD_PARAMETER;
    }
    OHOS::Media::ImagePacker *imagePacker = imagePacker_.get();
    if (imagePacker == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    for (auto item : pixelmap) {
        if (item == nullptr || item->GetInnerPixelmap() == nullptr) {
            IMAGE_LOGE("PixelMapList is not complete.");
            return IMAGE_BAD_PARAMETER;
        }
    }
    int64_t packedSize = 0;
    uint32_t ret = IMAGE_SUCCESS;
    ret = imagePacker->StartPacking(fd, *option);
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    for (int i = 0; i < static_cast<int>(pixelmap.size()); i++) {
        ret = imagePacker->AddImage(*(pixelmap[i]->GetInnerPixelmap().get()));
        if (ret != IMAGE_SUCCESS) {
            IMAGE_LOGE("AddImage frame %{public}d failed, ret: %{public}u", i, ret);
            return ret;
        }
    }
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    return imagePacker->FinalizePacking(packedSize);
}

int32_t OH_ImagePackerNative::PackToFileFromPicture(OHOS::Media::PackOption *option, struct OH_PictureNative *picture,
    const int32_t fd)
{
    if (option == nullptr || picture == nullptr || fd < 0) {
        return IMAGE_BAD_PARAMETER;
    }
    OHOS::Media::ImagePacker *imagePacker = imagePacker_.get();
    if (imagePacker == nullptr) {
        return IMAGE_BAD_PARAMETER;
    }
    OHOS::Media::Picture *picturePtr = picture->GetInnerPicture().get();
    if (picturePtr == nullptr) {
        IMAGE_LOGE("Picture is nullptr.");
        return IMAGE_BAD_PARAMETER;
    }
    int64_t packedSize = 0;
    uint32_t ret = IMAGE_ENCODE_FAILED;
    ret = imagePacker->StartPacking(fd, *option);
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    ret = imagePacker->AddPicture(*picturePtr);
    if (ret != IMAGE_SUCCESS) {
        return ret;
    }
    return imagePacker->FinalizePacking(packedSize);
}
#endif

std::shared_ptr<OHOS::Media::ImagePacker> OH_ImagePackerNative::GetInnerImagePacker()
{
    return imagePacker_;
}

#ifdef __cplusplus
};
#endif
