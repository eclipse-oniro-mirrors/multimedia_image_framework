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

#ifndef INTERFACES_KITS_JS_COMMON_INCLUDE_METADATA_NAPI_H
#define INTERFACES_KITS_JS_COMMON_INCLUDE_METADATA_NAPI_H

#include <vector>
#include <memory>
#include "napi/native_api.h"
#include "napi/native_node_api.h"
#include "metadata.h"

namespace OHOS {
namespace Media {

class MetadataNapi {
public:
    MetadataNapi();
    ~MetadataNapi();

    std::shared_ptr<ImageMetadata> GetNativeMetadata() const
    {
        return nativeMetadata_;
    }

    static napi_value Init(napi_env env, napi_value exports);
    static napi_value InitExifMetadata(napi_env env, napi_value exports);
    static napi_value InitMakerNoteMetadata(napi_env env, napi_value exports);
    static napi_value InitHeifsMetadata(napi_env env, napi_value exports);
    static napi_value InitFragmentMetadata(napi_env env, napi_value exports);
    static napi_value InitGifMetadata(napi_env env, napi_value exports);
    static napi_value InitXtStyleMetadata(napi_env env, napi_value exports);
    static napi_value InitRfDataBMetadata(napi_env env, napi_value exports);
    static napi_value InitJfifMetadata(napi_env env, napi_value exports);
    static napi_value InitWebPMetadata(napi_env env, napi_value exports);
    static napi_value InitPngMetadata(napi_env env, napi_value exports);
    static napi_value InitAvisMetadata(napi_env env, napi_value exports);
    static napi_value CreateMetadata(napi_env env, std::shared_ptr<ImageMetadata> metadata);
    static napi_value CreateExifMetadata(napi_env env, std::shared_ptr<ImageMetadata> metadata);
    static napi_value CreateMakerNoteMetadata(napi_env env, std::shared_ptr<ImageMetadata> metadata);
    static napi_value CreateHeifsMetadata(napi_env env, std::shared_ptr<ImageMetadata> metadata);
    static napi_value CreateFragmentMetadata(napi_env env, std::shared_ptr<ImageMetadata> metadata);
    static napi_value CreateGifMetadata(napi_env env, std::shared_ptr<ImageMetadata> metadata);
    static napi_value CreateXtStyleMetadata(napi_env env, std::shared_ptr<ImageMetadata> metadata);
    static napi_value CreateRfDataBMetadata(napi_env env, std::shared_ptr<ImageMetadata> metadata);
    static napi_value CreateDngMetadata(napi_env env);
    static napi_value CreateJfifMetadata(napi_env env, std::shared_ptr<ImageMetadata> metadata);
    static napi_value CreateWebPMetadata(napi_env env, std::shared_ptr<ImageMetadata> metadata);
    static napi_value CreateTiffMetadata(napi_env env);
    static napi_value CreatePngMetadata(napi_env env, std::shared_ptr<ImageMetadata> metadata);
    static napi_value CreateAvisMetadata(napi_env env, std::shared_ptr<ImageMetadata> metadata);
    std::shared_ptr<ImageMetadata> GetNativeMetadata()
    {
        return nativeMetadata_;
    }

    static constexpr napi_type_tag NAPI_TYPE_TAG = {
        .lower = 0x6d65746164617461ULL,
        .upper = 0x6e6170695f746167ULL
    };

private:
    static napi_value Constructor(napi_env env, napi_callback_info info);
    static void Destructor(napi_env env, void *nativeObject, void *finalize);

    static napi_value GetProperties(napi_env env, napi_callback_info info);
    static napi_value SetProperties(napi_env env, napi_callback_info info);
    static napi_value GetAllProperties(napi_env env, napi_callback_info info);
    static napi_value GetExifAllProperties(napi_env env, napi_callback_info info);
    static napi_value GetMakerNoteAllProperties(napi_env env, napi_callback_info info);
    static napi_value GetAllPropertiesForBlob(napi_env env, napi_callback_info info);
    static napi_value Clone(napi_env env, napi_callback_info info);
    static napi_value CloneExif(napi_env env, napi_callback_info info);
    static napi_value CloneMakerNote(napi_env env, napi_callback_info info);
    static napi_value CloneHeifsMetadata(napi_env env, napi_callback_info info);
    static napi_value CloneFragmentMetadata(napi_env env, napi_callback_info info);
    static napi_value CloneGifMetadata(napi_env env, napi_callback_info info);
    static napi_value CloneXtStyleMetadata(napi_env env, napi_callback_info info);
    static napi_value CloneRfDataBMetadata(napi_env env, napi_callback_info info);
    static napi_value CloneJfifMetadata(napi_env env, napi_callback_info info);
    static napi_value GetBlob(napi_env env, napi_callback_info info);
    static napi_value SetBlob(napi_env env, napi_callback_info info);
    static napi_value CreateExifInstance(napi_env env, napi_callback_info info);
    static napi_value CreateMakerNoteInstance(napi_env env, napi_callback_info info);
    static napi_value CreateHeifsMetadataInstance(napi_env env, napi_callback_info info);
    static napi_value CreateFragmentMetadataInstance(napi_env env, napi_callback_info info);
    static napi_value CreateGifMetadataInstance(napi_env env, napi_callback_info info);
    static napi_value CreateXtStyleMetadataInstance(napi_env env, napi_callback_info info);
    static napi_value CreateRfDataBMetadataInstance(napi_env env, napi_callback_info info);
    static napi_value CreateJfifMetadataInstance(napi_env env, napi_callback_info info);
    static napi_value CreateWebPMetadataInstance(napi_env env, napi_callback_info info);
    static napi_value CreatePngMetadataInstance(napi_env env, napi_callback_info info);
    void release();
    static thread_local napi_ref sConstructor_;
    static thread_local napi_ref sExifConstructor_;
    static thread_local napi_ref sMakerNoteConstructor_;
    static thread_local napi_ref sHeifsMetadataConstructor_;
    static thread_local napi_ref sFragmentMetadataConstructor_;
    static thread_local napi_ref sGifMetadataConstructor_;
    static thread_local napi_ref sXtStyleMetadataConstructor_;
    static thread_local napi_ref sRfDataBMetadataConstructor_;
    static thread_local napi_ref sJfifMetadataConstructor_;
    static thread_local napi_ref sWebpConstructor_;
    static thread_local napi_ref sPngConstructor_;
    static thread_local napi_ref sAvisMetadataConstructor_;
    static thread_local std::shared_ptr<ImageMetadata> sMetadata_;
    std::shared_ptr<ImageMetadata> nativeMetadata_;
    napi_env env_ = nullptr;
    bool isRelease = false;
    uint32_t uniqueId_ = 0;
};
} // namespace Media
} // namespace OHOS
#endif // INTERFACES_KITS_JS_COMMON_INCLUDE_METADATA_NAPI_H