/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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

#ifndef INTERFACES_KITS_JS_COMMON_INCLUDE_IMAGE_ANIMATION_ENCODER_NAPI_H
#define INTERFACES_KITS_JS_COMMON_INCLUDE_IMAGE_ANIMATION_ENCODER_NAPI_H

#include <memory>
#include <string>

#include "image_animation_encoder.h"
#include "napi/native_api.h"
#include "napi/native_node_api.h"

namespace OHOS {
namespace Media {
class AnimationEncoderNapi {
public:
    AnimationEncoderNapi();
    ~AnimationEncoderNapi();
    static napi_value Init(napi_env env, napi_value exports);
    static napi_value CreateAnimationEncoderNapi(napi_env env, std::unique_ptr<AnimationEncoder> encoder);
    static int32_t GetJsErrorCode(uint32_t innerErrorCode);
    static std::string GetJsErrorMessage(int32_t jsErrorCode);
    static void RejectPromise(napi_env env, napi_deferred deferred, uint32_t innerErrorCode,
        const std::string &errorMsg = "");
    static bool ValidateCreateOptionsTypes(napi_env env, napi_value root);
    static napi_value CreateFromOptions(napi_env env, napi_deferred deferred, napi_value optionsValue);
    static constexpr napi_type_tag NAPI_TYPE_TAG = {
        .lower = 0x2e7b9a5c4d8f1e63,
        .upper = 0x7a9c4e2d1f6b8c50
    };

private:
    class Impl;
    std::shared_ptr<AnimationEncoder> GetNativeEncoder();
    void ReleaseEncoder(napi_env env = nullptr);
    static napi_value Constructor(napi_env env, napi_callback_info info);
    static void Destructor(napi_env env, void *nativeObject, void *finalize);
    static napi_value AddFrame(napi_env env, napi_callback_info info);
    static napi_value Finalize(napi_env env, napi_callback_info info);
    static napi_value Release(napi_env env, napi_callback_info info);
    static bool SaveConstructor(napi_env env, napi_value constructor);
    static void CleanupEnv(void *data);
    static bool GetNativeAnimationEncoder(napi_env env, napi_value thisVar, napi_deferred deferred,
        std::shared_ptr<Impl> &impl);

    static thread_local napi_ref sConstructor_;
    static thread_local std::unique_ptr<AnimationEncoder> sEncoder_;
    static thread_local bool sAllowConstruct_;
    static thread_local napi_env sEnv_;
    std::shared_ptr<AnimationEncoder> nativeEncoder_ = nullptr;
    std::shared_ptr<Impl> impl_ = nullptr;
};
} // namespace Media
} // namespace OHOS

#endif // INTERFACES_KITS_JS_COMMON_INCLUDE_IMAGE_ANIMATION_ENCODER_NAPI_H
