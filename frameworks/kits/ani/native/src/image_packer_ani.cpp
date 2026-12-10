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

#include <ani.h>
#include <array>
#include <cstdint>
#include <iostream>
#include <new>

#include "image_ani_utils.h"
#include "image_packer_ani.h"
#include "image_log.h"
#include "log_tags.h"
#include "media_errors.h"
#include "pixel_map_ani.h"
#include "securec.h"
#include <ani_signature_builder.h>

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "ImagePackerAni"

namespace OHOS {
namespace Media {
using namespace std;
using namespace arkts::ani_signature;

ani_object ImagePackerAni::CreateImagePackerAni([[maybe_unused]] ani_env* env, ani_object obj)
{
    std::unique_ptr<ImagePackerAni> imagePackerAni = std::make_unique<ImagePackerAni>();
    std::shared_ptr<ImagePacker> imagePacker = std::make_shared<ImagePacker>();
    imagePackerAni->nativeImagePacker_ = imagePacker;

    static const char* className = "@ohos.multimedia.image.image.ImagePackerInner";
    ani_class cls;
    if (ANI_OK != env->FindClass(className, &cls)) {
        IMAGE_LOGE("Not found @ohos.multimedia.image.image.ImagePacker");
        return nullptr;
    }

    ani_method ctor;
    if (ANI_OK != env->Class_FindMethod(cls, "<ctor>", "l:", &ctor)) {
        IMAGE_LOGE("Not found Class_FindMethod");
        return nullptr;
    }

    ani_object aniValue = nullptr;
    ImagePackerAni* rawPtr = imagePackerAni.get();
    if (ANI_OK != env->Object_New(cls, ctor, &aniValue, reinterpret_cast<ani_long>(rawPtr))) {
        IMAGE_LOGE("New Context Fail");
        // unique_ptr still owns the object on failure.
        return nullptr;
    }
    imagePackerAni.release();
    return aniValue;
}

ImagePacker* GetImagePackerFromAniEnv([[maybe_unused]] ani_env* env, [[maybe_unused]] ani_object obj)
{
    ani_status ret;
    ani_long nativeObj {};
    if ((ret = env->Object_GetFieldByName_Long(obj, "nativeObj", &nativeObj)) != ANI_OK) {
        IMAGE_LOGE("[GetImagePackerFromAniEnv] Object_GetField_Long fetch field ");
        return nullptr;
    }
    ImagePackerAni* imagePackerAni = reinterpret_cast<ImagePackerAni*>(nativeObj);
    if (!imagePackerAni) {
        IMAGE_LOGE("[GetImagePackerFromAniEnv] imagePackerAni field ");
        return nullptr;
    }
    return (imagePackerAni->nativeImagePacker_).get();
}

std::string ANIUtils_ANIStringToStdString(ani_env *env, ani_string ani_str)
{
    ani_size strSize = 0;
    if (env == nullptr || ani_str == nullptr || ANI_OK != env->String_GetUTF8Size(ani_str, &strSize)) {
        IMAGE_LOGE("String_GetUTF8Size failed");
        return std::string();
    }
    if (strSize == UINT32_MAX) {
        return std::string();
    }

    std::vector<char> buffer(strSize + 1); // +1 for null terminator
    char* utfBuffer = buffer.data();

    ani_size bytes_written = 0;
    if (ANI_OK != env->String_GetUTF8(ani_str, utfBuffer, strSize + 1, &bytes_written) ||
        bytes_written > strSize) {
        IMAGE_LOGE("String_GetUTF8 failed");
        return std::string();
    }

    utfBuffer[bytes_written] = '\0';
    return std::string(utfBuffer);
}

bool ParsePackingOptions([[maybe_unused]] ani_env* env, ani_object para, PackOption &packOpts, uint32_t &outBufferSize)
{
    ani_ref tmptest = nullptr;
    if (ANI_OK != env->Object_CallMethodByName_Ref(para, Builder::BuildGetterName("format").c_str(),
        ":C{std.core.String}", &tmptest)) {
        IMAGE_LOGE("Object_CallMethodByName_Ref format failed");
        return false;
    }
    std::string retStr = ANIUtils_ANIStringToStdString(env, static_cast<ani_string>(tmptest));
    ani_status ret;
    ani_int quality = 0;
    if ((ret = env->Object_CallMethodByName_Int(para, Builder::BuildGetterName("quality").c_str(), ":i",
        &quality)) != ANI_OK) {
        IMAGE_LOGE("Object_CallMethodByName_Int Failed quality:%{public}d", ret);
        return false;
    }
    ani_ref bufferSizeRef = nullptr;
    if (ANI_OK != (ret = env->Object_CallMethodByName_Ref(para, Builder::BuildGetterName("bufferSize").c_str(),
        ":C{std.core.Int}", &bufferSizeRef))) {
        IMAGE_LOGE("Object_CallMethodByName_Int Failed bufferSizeRef:%{public}d", ret);
        return false;
    }
    ani_int bufferSize = 0;
    constexpr ani_int MAX_PACK_BUFFER_SIZE = 1024 * 1024 * 1024;
    if ((ret = env->Object_CallMethodByName_Int(reinterpret_cast<ani_object>(bufferSizeRef),
        "toInt", ":i", &bufferSize)) != ANI_OK || bufferSize <= 0 || bufferSize > MAX_PACK_BUFFER_SIZE) {
        IMAGE_LOGE("Object_CallMethodByName_Int Failed bufferSize or invalid bufferSize:%{public}d", ret);
        return false;
    }
    ani_ref desiredDynamicRangeRef = nullptr;
    if (ANI_OK != (ret = env->Object_CallMethodByName_Ref(para, Builder::BuildGetterName("desiredDynamicRange").c_str(),
        ":C{std.core.Int}", &desiredDynamicRangeRef))) {
        IMAGE_LOGE("Object_CallMethodByName_Int Failed desiredDynamicRangeRef:%{public}d", ret);
        return false;
    }
    ani_int desiredDynamicRange = 0;
    if ((ret = env->Object_CallMethodByName_Int(reinterpret_cast<ani_object>(desiredDynamicRangeRef),
        "toInt", ":i", &desiredDynamicRange)) != ANI_OK) {
        IMAGE_LOGE("Object_CallMethodByName_Int Failed desiredDynamicRange:%{public}d", ret);
        return false;
    }
    ani_ref needsPackPropertiesRef = nullptr;
    if (ANI_OK != (ret = env->Object_CallMethodByName_Ref(para, Builder::BuildGetterName("needsPackProperties").c_str(),
        ":C{std.core.Boolean}", &needsPackPropertiesRef))) {
        IMAGE_LOGE("Object_CallMethodByName_Int Failed needsPackPropertiesRef:%{public}d", ret);
        return false;
    }
    ani_boolean needsPackProperties = static_cast<ani_boolean>(0);
    if ((ret = env->Object_CallMethodByName_Boolean(reinterpret_cast<ani_object>(needsPackPropertiesRef),
        "toBoolean", ":z", &needsPackProperties)) != ANI_OK) {
        IMAGE_LOGE("Object_CallMethodByName_Int Failed needsPackProperties:%{public}d", ret);
        return false;
    }

    packOpts.format = retStr;
    packOpts.quality = static_cast<uint8_t>(quality);
    outBufferSize = static_cast<uint32_t>(bufferSize);
    return true;
}

ani_arraybuffer nativePackingWithPixelMap([[maybe_unused]] ani_env* env,
    [[maybe_unused]] ani_object obj, ani_object obj2, ani_object obj3)
{
    ImagePacker* imgPacker = GetImagePackerFromAniEnv(env, obj);
    if (!imgPacker) {
        IMAGE_LOGE("nativePackingWithPixelMap  isPacker null ");
        return nullptr;
    }
    PixelMap* pixelmap = ImageAniUtils::GetPixelMapFromEnv(env, obj2);
    if (!pixelmap) {
        IMAGE_LOGE("nativePackingWithPixelMap  pixelmap null ");
        return nullptr;
    }
    ani_class optsClass = nullptr;
    if (ANI_OK != env->FindClass("@ohos.multimedia.image.image.PackingOption", &optsClass)) {
        IMAGE_LOGE("nativePackingWithPixelMap FindClass PackingOption failed");
        return nullptr;
    }
    ani_boolean isOpts = static_cast<ani_boolean>(0);
    if (ANI_OK != env->Object_InstanceOf(obj3, optsClass, &isOpts) || !isOpts) {
        IMAGE_LOGE("nativePackingWithPixelMap obj3 is not a PackingOption");
        return nullptr;
    }
    PackOption packOpts;
    uint32_t bufferSize = 0;
    if (!ParsePackingOptions(env, obj3, packOpts, bufferSize)) {
        IMAGE_LOGE("ParsePackingOptions  failed ");
        return nullptr;
    }
    std::unique_ptr<uint8_t[]> outBuffer(new (std::nothrow) uint8_t[bufferSize]);
    if (outBuffer == nullptr) {
        IMAGE_LOGE("nativePackingWithPixelMap alloc output buffer failed");
        return nullptr;
    }
    uint8_t* data = outBuffer.get();
    imgPacker->StartPacking(data, bufferSize, packOpts);
    imgPacker->AddImage(*pixelmap);
    int64_t packedSize = 0;
    auto pacRes = imgPacker->FinalizePacking(packedSize);
    if (pacRes) {
        IMAGE_LOGE("FinalizePacking  failed: %{public}d", pacRes);
        return nullptr;
    }
    void* outData = static_cast<void*>(data);
    ani_arraybuffer arrayBuffer = nullptr;
    if (ANI_OK != env->CreateArrayBuffer(packedSize, &outData, &arrayBuffer)) {
        IMAGE_LOGE("CreateArrayBuffer failed, size:%{public}lld", static_cast<long long>(packedSize));
        return nullptr;
    }
    return arrayBuffer;
}

static void Release([[maybe_unused]] ani_env* env, [[maybe_unused]] ani_object obj)
{
    ani_long nativeObj {};
    bool ret;
    if ((ret = env->Object_GetFieldByName_Long(obj, "nativeObj", &nativeObj)) != ANI_OK) {
        IMAGE_LOGE("[Release] Object_GetField_Long fetch field ret:%{public}d", ret);
        return;
    }
    ImagePackerAni* imagePackerAni = reinterpret_cast<ImagePackerAni*>(nativeObj);
    if (imagePackerAni == nullptr) {
        IMAGE_LOGE("[Release] get ImagePackerAni failed");
        return;
    }
    imagePackerAni->nativeImagePacker_ = nullptr;
}

ani_status ImagePackerAni::Init(ani_env* env)
{
    static const char *className = "@ohos.multimedia.image.image.ImagePackerInner";
    ani_class cls;
    if (ANI_OK != env->FindClass(className, &cls)) {
        IMAGE_LOGE("Not found @ohos.multimedia.image.image.ImagePacker");
        return ANI_ERROR;
    }
    std::array methods = {
        ani_native_function {"nativePackingWithPixelMap",
            "C{@ohos.multimedia.image.image.PixelMap}C{@ohos.multimedia.image.image.PackingOption}"
            ":C{std.core.ArrayBuffer}",
            reinterpret_cast<void*>(OHOS::Media::nativePackingWithPixelMap)},
        ani_native_function {"nativeRelease", ":", reinterpret_cast<void*>(OHOS::Media::Release)},
    };
    ani_status ret = env->Class_BindNativeMethods(cls, methods.data(), methods.size());
    if (ANI_OK != ret) {
        IMAGE_LOGE("[ImagePackerAni] Cannot bind native methods ret: %{public}d", ret);
        return ANI_ERROR;
    };
    return ANI_OK;
}
} // Media
} // OHOS
