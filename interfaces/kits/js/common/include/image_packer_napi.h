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

#ifndef INTERFACES_KITS_JS_COMMON_INCLUDE_IMAGE_PACKER_NAPI_H
#define INTERFACES_KITS_JS_COMMON_INCLUDE_IMAGE_PACKER_NAPI_H

#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <ftw.h>
#include <securec.h>
#include <sys/stat.h>
#include <unistd.h>
#include <variant>

#include "image_packer.h"
#include "image_type.h"
#include "image_source.h"
#include "napi/native_api.h"
#include "napi/native_node_api.h"
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
#include "picture_napi.h"
#endif
#include "pixel_map.h"
#include "image_source_napi.h"

namespace OHOS {
namespace Media {
class ImagePackerNapi {
public:
    ImagePackerNapi();
    ~ImagePackerNapi();
    static napi_value Init(napi_env env, napi_value exports);
    static napi_value CreateImagePacker(napi_env env, napi_callback_info info);
    static napi_value CreateImagePackerNapi(napi_env env, std::shared_ptr<ImagePacker> imagePacker);
    static std::shared_ptr<ImagePacker> GetNative(ImagePackerNapi* napi);

private:
    static bool DefineImagePackerClass(napi_env env, napi_value exports);
    static napi_value Constructor(napi_env env, napi_callback_info info);
    static void Destructor(napi_env env, void *nativeObject, void *finalize);
    static napi_value Packing(napi_env env, napi_callback_info info);
    static napi_value PackToData(napi_env env, napi_callback_info info);
    static napi_value Packing(napi_env env, napi_callback_info info, bool needReturnError, const char* taskName);
    static napi_value PackingFromPixelMap(napi_env env, napi_callback_info info);
    static napi_value PackToFile(napi_env env, napi_callback_info info);
    static napi_value Release(napi_env env, napi_callback_info info);
    static napi_value GetSupportedFormats(napi_env env, napi_callback_info info);
    static napi_value GetImagePackerSupportedFormats(napi_env env, napi_callback_info info);
    static napi_value PackBinaryImageToTiffFile(napi_env env, napi_callback_info info);
    static napi_value PackBinaryImageToTiffData(napi_env env, napi_callback_info info);
#ifndef IMAGE_ANIMATION_ENCODER_DISABLED
    static napi_value CreateAnimationEncoder(napi_env env, napi_callback_info info);
    static std::shared_ptr<ImagePacker> GetAnimationEncoderPacker(napi_env env, napi_value thisVar,
        napi_deferred deferred);
#endif

    void release();
    bool isRelease = false;
    static thread_local napi_ref sConstructor_;
    static thread_local std::shared_ptr<ImagePacker> sImgPck_;
    napi_env env_ = nullptr;
    std::shared_ptr<ImagePacker> nativeImgPck = nullptr;
};

extern "C" {
    napi_value GetImagePackerNapi(napi_env env, std::shared_ptr<ImagePacker> imagePacker);
    bool GetNativeImagePacker(void *imagePackerNapi, std::shared_ptr<ImagePacker> &imagePacker);
}
} // namespace Media
} // namespace OHOS
#endif // INTERFACES_KITS_JS_COMMON_INCLUDE_IMAGE_PACKER_NAPI_H
