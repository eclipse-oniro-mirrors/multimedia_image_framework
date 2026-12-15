/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include "image_impl.h"

#include <cstring>

#include "image_log.h"
#include "media_errors.h"

namespace OHOS {
namespace Media {

#if defined(IMAGE_NAPI_TEST_MODE)
const int32_t DEFAULT_FORMAT = 12;
const int32_t DEFAULT_HEIGHT = 8;
const int32_t DEFAULT_WIDTH = 8192;
#endif

ImageHolderManager<NativeImage> ImageImpl::sNativeImageHolder_;

ImageImpl::ImageImpl(std::shared_ptr<NativeImage> nativeImage)
{
    ImageImpl::Create(this, nativeImage);
}

ImageImpl::~ImageImpl()
{
    if (!createId_.empty()) {
        sNativeImageHolder_.release(createId_);
        createId_.clear();
    }
}

std::shared_ptr<NativeImage> ImageImpl::GetNativeImage()
{
    return native_;
}

int64_t ImageImpl::Create(ImageImpl* image, std::shared_ptr<NativeImage> nativeImage)
{
    auto id = sNativeImageHolder_.save(nativeImage);
    image->createId_ = id;
    image->native_ = sNativeImageHolder_.get(id);
#if defined(IMAGE_NAPI_TEST_MODE)
    image->isTestImage_ = false;
#endif
    if (image->native_ == nullptr) {
        IMAGE_LOGE("[ImageImpl] Create : Failed to get native image");
        sNativeImageHolder_.release(id);
        image->createId_.clear();
        return INIT_FAILED;
    }
    return SUCCESS;
}

uint32_t ImageImpl::GetClipRect(CRegion& ret)
{
#if defined(IMAGE_NAPI_TEST_MODE)
    if (isTestImage_ == true) {
        ret.size.width = DEFAULT_WIDTH;
        ret.size.height = DEFAULT_HEIGHT;
        ret.x = 0;
        ret.y = 0;
        return SUCCESS;
    }
#endif
    if (native_ == nullptr) {
        IMAGE_LOGE("Image buffer cannot be nullptr");
        return ERR_IMAGE_INIT_ABNORMAL;
    }
    uint32_t retCode = native_->GetSize(ret.size.width, ret.size.height);
    ret.x = 0;
    ret.y = 0;
    if (retCode != SUCCESS) {
        IMAGE_LOGE("[ImageImpl] GetSize : Image native get size failed.");
    }
    return retCode;
}

uint32_t ImageImpl::GetSize(CSize& ret)
{
#if defined(IMAGE_NAPI_TEST_MODE)
    if (isTestImage_ == true) {
        ret.width = DEFAULT_WIDTH;
        ret.height = DEFAULT_HEIGHT;
        return SUCCESS;
    }
#endif
    if (native_ == nullptr) {
        IMAGE_LOGE("Image buffer cannot be nullptr");
        return ERR_IMAGE_INIT_ABNORMAL;
    }
    uint32_t retCode = native_->GetSize(ret.width, ret.height);
    if (retCode != SUCCESS) {
        IMAGE_LOGE("[ImageImpl] GetSize : Image native get size failed.");
    }
    return retCode;
}

uint32_t ImageImpl::GetFormat(int32_t& ret)
{
#if defined(IMAGE_NAPI_TEST_MODE)
    if (isTestImage_ == true) {
        ret = DEFAULT_FORMAT;
        return SUCCESS;
    }
#endif
    if (native_ == nullptr) {
        IMAGE_LOGE("Image buffer cannot be nullptr");
        return ERR_IMAGE_INIT_ABNORMAL;
    }
    uint32_t retCode = native_->GetFormat(ret);
    if (retCode != SUCCESS) {
        IMAGE_LOGE("[ImageImpl] GetFormat : Image native get format failed.");
    }
    return retCode;
}

int64_t ImageImpl::GetTimestamp()
{
    if (native_ == nullptr) {
        IMAGE_LOGE("Image buffer cannot be nullptr");
        return 0;
    }
    int64_t timestamp = 0;
    if (native_->GetTimestamp(timestamp) != SUCCESS) {
        IMAGE_LOGE("Image native get timestamp failed");
    }
    return timestamp;
}

uint32_t ImageImpl::GetComponent(int32_t componentType, CRetComponent& ret)
{
    if (native_ == nullptr) {
        IMAGE_LOGE("Image buffer cannot be nullptr");
        return ERR_IMAGE_INIT_ABNORMAL;
    }
    auto nativePtr = native_->GetComponent(componentType);
    if (nativePtr == nullptr) {
        IMAGE_LOGE("Image component is nullptr");
        return ERR_IMAGE_INIT_ABNORMAL;
    }
    ret.componentType = componentType;
    ret.rowStride = nativePtr->rowStride;
    ret.pixelStride = nativePtr->pixelStride;
    uint8_t *buffer = nullptr;
    if (nativePtr->virAddr != nullptr) {
        buffer = nativePtr->virAddr;
    } else {
        buffer = nativePtr->raw.data();
    }

    if (buffer == nullptr || nativePtr->size == 0) {
        IMAGE_LOGE("Invalid buffer");
        return ERR_IMAGE_INIT_ABNORMAL;
    }

    if (nativePtr->size > static_cast<size_t>(INT32_MAX)) {
        IMAGE_LOGE("Buffer size exceeds maximum limit");
        return ERR_IMAGE_INIT_ABNORMAL;
    }

    size_t len = nativePtr->size;
    ret.byteBuffer = static_cast<uint8_t*>(malloc(len));
    if (ret.byteBuffer == nullptr) {
        IMAGE_LOGE("[ImageImpl] GetComponent failed to malloc.");
        return ERR_IMAGE_INIT_ABNORMAL;
    }
    memcpy_s(ret.byteBuffer, len, buffer, len);
    ret.bufSize = static_cast<int64_t>(len);
    return SUCCESS;
}

void ImageImpl::Release()
{
    if (native_ != nullptr) {
        native_ = nullptr;
    }
    if (!createId_.empty()) {
        sNativeImageHolder_.release(createId_);
        createId_.clear();
    }
}
} // namespace Media
} // namespace OHOS
