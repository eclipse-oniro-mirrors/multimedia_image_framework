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

#include "image_fwk_ext_manager.h"

#include <dlfcn.h>
#include <string>
#include "image_log.h"
#include "image_func_timer.h"

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "ImageFwkExtManager"

static const std::string IMAGE_FWK_EXT_NATIVE_SO = "libimage_codec_ext_native.so";

namespace OHOS {
namespace Media {
ImageFwkExtManager::ImageFwkExtManager()
{
#if !defined(_WIN32) && !defined(_APPLE)
    doHardWareEncodeFunc_ = nullptr;
    doHardwareEncodePictureFunc_ = nullptr;
    hevcSoftwareDecodeFunc_ = nullptr;
    isImageFwkExtNativeSoOpened_ = false;
    extNativeSoHandle_ = nullptr;
    doHardwareEncodePictureFunc_ = nullptr;
    heifsSoftwareDecodeFunc_ = nullptr;
    heifsSoftwareCreateDecoderFunc_ = nullptr;
    heifsSoftwareDeleteDecoderFunc_ = nullptr;
#endif
}

ImageFwkExtManager::~ImageFwkExtManager()
{
#if !defined(_WIN32) && !defined(_APPLE)
    std::lock_guard<std::mutex> lock(loadMutex_);
    if (extNativeSoHandle_ == nullptr) {
        IMAGE_LOGD("image fwk ext native so is not open when dlclose");
        return;
    }
    UnloadExtNativeSo();
#endif
}

void ImageFwkExtManager::UnloadExtNativeSo()
{
#if !defined(_WIN32) && !defined(_APPLE)
    if (extNativeSoHandle_ != nullptr) {
        if (dlclose(extNativeSoHandle_)) {
            IMAGE_LOGD("extNativeSoHandle dlclose failed: %{public}s", IMAGE_FWK_EXT_NATIVE_SO.c_str());
        }
        extNativeSoHandle_ = nullptr;
    }
    // Callers use "entry point != nullptr" as the "library is loaded" predicate, so every cached
    // pointer must be invalidated together with the library, otherwise the next call jumps into
    // unmapped code.
    doHardWareEncodeFunc_ = nullptr;
    doHardwareEncodePictureFunc_ = nullptr;
    hevcSoftwareDecodeFunc_ = nullptr;
    heifsSoftwareDecodeFunc_ = nullptr;
    heifsSoftwareCreateDecoderFunc_ = nullptr;
    heifsSoftwareDeleteDecoderFunc_ = nullptr;
    isImageFwkExtNativeSoOpened_ = false;
#endif
}

bool ImageFwkExtManager::LoadImageFwkExtNativeSo()
{
#if !defined(_WIN32) && !defined(_APPLE)
    ImageFuncTimer imageFuncTimer(__func__);
    // Serialize the lazy load: concurrent first callers would otherwise interleave dlopen/dlsym with
    // the failure-path dlclose and publish an inconsistent handle or stale entry points.
    std::lock_guard<std::mutex> lock(loadMutex_);
    if (!isImageFwkExtNativeSoOpened_) {
        // Resolve every symbol into locals first and publish only after all of them succeeded: the
        // entry points are read without this lock by other threads, which treat "non-null" as
        // "library is loaded", so a partially published set would let them call a function of a
        // library that the failure path then unloads.
        void* handle = dlopen(IMAGE_FWK_EXT_NATIVE_SO.c_str(), RTLD_LAZY);
        if (handle == nullptr) {
            IMAGE_LOGE("%{public}s dlopen falied", IMAGE_FWK_EXT_NATIVE_SO.c_str());
            return false;
        }
        DoHardWareEncodeFunc doHardWareEncodeFunc =
            reinterpret_cast<DoHardWareEncodeFunc>(dlsym(handle, "DoHardwareEncode"));
        HevcSoftwareDecodeFunc hevcSoftwareDecodeFunc =
            reinterpret_cast<HevcSoftwareDecodeFunc>(dlsym(handle, "HevcSoftwareDecode"));
        DoHardwareEncodePictureFunc doHardwareEncodePictureFunc =
            reinterpret_cast<DoHardwareEncodePictureFunc>(dlsym(handle, "DoHardwareEncodePicture"));
        HeifsSoftwareDecodeFunc heifsSoftwareDecodeFunc =
            reinterpret_cast<HeifsSoftwareDecodeFunc>(dlsym(handle, "HeifsSoftwareDecode"));
        HeifsSoftwareCreateDecoderFunc heifsSoftwareCreateDecoderFunc =
            reinterpret_cast<HeifsSoftwareCreateDecoderFunc>(dlsym(handle, "HeifsSoftwareCreateDecoder"));
        HeifsSoftwareDeleteDecoderFunc heifsSoftwareDeleteDecoderFunc =
            reinterpret_cast<HeifsSoftwareDeleteDecoderFunc>(dlsym(handle, "HeifsSoftwareDeleteDecoder"));
        bool invalidSymbols = doHardWareEncodeFunc == nullptr || hevcSoftwareDecodeFunc == nullptr ||
            doHardwareEncodePictureFunc == nullptr || heifsSoftwareDecodeFunc == nullptr ||
            heifsSoftwareCreateDecoderFunc == nullptr || heifsSoftwareDeleteDecoderFunc == nullptr;
        if (invalidSymbols) {
            IMAGE_LOGE("image fwk ext native so dlsym falied");
            (void)dlclose(handle);
            return false;
        }
        extNativeSoHandle_ = handle;
        doHardWareEncodeFunc_ = doHardWareEncodeFunc;
        hevcSoftwareDecodeFunc_ = hevcSoftwareDecodeFunc;
        doHardwareEncodePictureFunc_ = doHardwareEncodePictureFunc;
        heifsSoftwareDecodeFunc_ = heifsSoftwareDecodeFunc;
        heifsSoftwareCreateDecoderFunc_ = heifsSoftwareCreateDecoderFunc;
        heifsSoftwareDeleteDecoderFunc_ = heifsSoftwareDeleteDecoderFunc;
        isImageFwkExtNativeSoOpened_ = true;
    }
    return true;
#else
    return false;
#endif
}
} // namespace Media
} // namespace OHOS
