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

#include <memory.h>
#include <new>
#include "auxiliary_picture_napi.h"
#include "media_errors.h"
#include "image_log.h"
#include "image_napi.h"
#include "image_napi_utils.h"
#include "pixel_map_napi.h"
#include "pixel_map.h"
#include "metadata_napi.h"
#include "color_space_object_convertor.h"
#include "image_utils.h"
#include "image_common.h"
#include "picture.h"
#include "xmp_metadata_napi.h"

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "AuxiliaryPictureNapi"

namespace {
    constexpr uint32_t NUM_0 = 0;
    constexpr uint32_t NUM_1 = 1;
    constexpr uint32_t NUM_2 = 2;
    constexpr uint32_t NUM_3 = 3;
    constexpr char GET_IMAGE_DATA_FAILED_MSG[] = "Failed to get image data.";
}

namespace OHOS {
namespace Media {
static const std::string CLASS_NAME = "AuxiliaryPicture";
thread_local napi_ref AuxiliaryPictureNapi::sConstructor_ = nullptr;
thread_local std::shared_ptr<AuxiliaryPicture> AuxiliaryPictureNapi::sAuxiliaryPic_ = nullptr;
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
#endif

constexpr const int32_t AUTO = 0;
constexpr const int32_t DMA = 1;
constexpr const int32_t SHAREDMEMORY = 2;

struct AuxiliaryPictureNapiAsyncContext {
    napi_env env;
    napi_async_work work;
    napi_deferred deferred;
    napi_ref callbackRef;
    napi_ref error = nullptr;
    uint32_t status;
    AuxiliaryPictureNapi *nConstructor;
    std::shared_ptr<PixelMap> rPixelmap;
    std::shared_ptr<Picture> rPicture;
    std::shared_ptr<AuxiliaryPicture> auxPicture;
    void *arrayBuffer = nullptr;
    size_t arrayBufferSize = 0;
    Size size;
    AuxiliaryPictureType type;
    MetadataNapi *metadataNapi;
    std::shared_ptr<AuxiliaryPicture> rAuxiliaryPicture;
    std::shared_ptr<ImageMetadata> imageMetadata;
    MetadataType metadataType = MetadataType::EXIF;
    AuxiliaryPictureNapi *auxiliaryPictureNapi;
    AuxiliaryPictureInfo auxiliaryPictureInfo;
    std::shared_ptr<OHOS::ColorManager::ColorSpace> AuxColorSpace = nullptr;
    PixelFormat pixelFormat = PixelFormat::RGBA_8888;
    AllocatorType allocatorType = AllocatorType::DEFAULT;
    napi_ref arrayBufferRef = nullptr;
};

using AuxiliaryPictureNapiAsyncContextPtr = std::unique_ptr<AuxiliaryPictureNapiAsyncContext>;

struct NapiValues {
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value result = nullptr;
    napi_value* argv = nullptr;
    size_t argc;
    int32_t refCount = 1;
    std::unique_ptr<AuxiliaryPictureNapiAsyncContext> context;
};

static std::vector<struct ImageEnum> fragmentPropertyKeyMap = {
    {"X_IN_ORIGINAL", 0, "XInOriginal"},
    {"Y_IN_ORIGINAL", 0, "YInOriginal"},
    {"WIDTH", 0, "FragmentImageWidth"},
    {"HEIGHT", 0, "FragmentImageHeight"},
};

AuxiliaryPictureNapi::AuxiliaryPictureNapi():env_(nullptr)
{
    static std::atomic<uint32_t> currentId = 0;
    uniqueId_ = currentId.fetch_add(1, std::memory_order_relaxed);
}

AuxiliaryPictureNapi::~AuxiliaryPictureNapi()
{
    release();
}

napi_value AuxiliaryPictureNapi::Init(napi_env env, napi_value exports)
{
    napi_property_descriptor props[] = {
        DECLARE_NAPI_FUNCTION("acquirePixelmap", AcquirePixelMap),
        DECLARE_NAPI_FUNCTION("readPixelsToBuffer", ReadPixelsToBuffer),
        DECLARE_NAPI_FUNCTION("writePixelsFromBuffer", WritePixelsFromBuffer),
        DECLARE_NAPI_FUNCTION("getType", GetType),
        DECLARE_NAPI_FUNCTION("getMetadata", GetMetadata),
        DECLARE_NAPI_FUNCTION("setMetadata", SetMetadata),
        DECLARE_NAPI_FUNCTION("getXMPMetadata", GetXMPMetadata),
        DECLARE_NAPI_FUNCTION("setXMPMetadata", SetXMPMetadata),
        DECLARE_NAPI_FUNCTION("getAuxiliaryPictureInfo", GetAuxiliaryPictureInfo),
        DECLARE_NAPI_FUNCTION("setAuxiliaryPictureInfo", SetAuxiliaryPictureInfo),
        DECLARE_NAPI_FUNCTION("release", Release),
    };
    napi_property_descriptor static_prop[] = {
        DECLARE_NAPI_STATIC_FUNCTION("createAuxiliaryPicture", CreateAuxiliaryPicture),
        DECLARE_NAPI_PROPERTY("FragmentMapPropertyKey",
            ImageNapiUtils::CreateEnumTypeObject(env, napi_string, fragmentPropertyKeyMap)),
        DECLARE_NAPI_STATIC_FUNCTION("createAuxiliaryPictureUsingAllocator", CreateAuxiliaryPictureUsingAllocator),
    };

    napi_value constructor = nullptr;

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napi_define_class(env, CLASS_NAME.c_str(), NAPI_AUTO_LENGTH,
        Constructor, nullptr, IMG_ARRAY_SIZE(props), props, &constructor)), nullptr, IMAGE_LOGE("define class fail"));

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(
        napi_create_reference(env, constructor, 1, &sConstructor_)),
        nullptr, IMAGE_LOGE("create reference fail")
    );
    auto ctorContext = new NapiConstructorContext();
    ctorContext->env_ = env;
    ctorContext->ref_ = sConstructor_;
    napi_add_env_cleanup_hook(env, ImageNapiUtils::CleanUpConstructorContext, ctorContext);

    napi_value global = nullptr;
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(
        napi_get_global(env, &global)),
        nullptr, IMAGE_LOGE("Init:get global fail")
    );

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(
        napi_set_named_property(env, global, CLASS_NAME.c_str(), constructor)),
        nullptr, IMAGE_LOGE("Init:set global named property fail")
    );

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(
        napi_set_named_property(env, exports, CLASS_NAME.c_str(), constructor)),
        nullptr, IMAGE_LOGE("set named property fail")
    );

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(
        napi_define_properties(env, exports, IMG_ARRAY_SIZE(static_prop), static_prop)),
        nullptr, IMAGE_LOGE("define properties fail")
    );

    IMAGE_LOGD("Init success");
    return exports;
}

napi_value AuxiliaryPictureNapi::Constructor(napi_env env, napi_callback_info info)
{
    napi_value undefineVar = nullptr;
    napi_get_undefined(env, &undefineVar);

    napi_status status;
    napi_value thisVar = nullptr;
    napi_get_undefined(env, &thisVar);
    IMAGE_LOGD("Constructor IN");
    status = napi_get_cb_info(env, info, nullptr, nullptr, &thisVar, nullptr);
    IMG_NAPI_CHECK_RET(IMG_IS_READY(status, thisVar), undefineVar);
    std::unique_ptr<AuxiliaryPictureNapi> pAuxiliaryPictureNapi = std::make_unique<AuxiliaryPictureNapi>();
    if (pAuxiliaryPictureNapi != nullptr) {
        pAuxiliaryPictureNapi->env_ = env;
        pAuxiliaryPictureNapi->nativeAuxiliaryPicture_ = sAuxiliaryPic_;
        if (pAuxiliaryPictureNapi->nativeAuxiliaryPicture_ == nullptr) {
            IMAGE_LOGE("Failed to set nativeAuxiliaryPicture_ with null. Maybe a reentrancy error");
        }
        status = napi_wrap(env, thisVar, reinterpret_cast<void *>(pAuxiliaryPictureNapi.get()),
                           AuxiliaryPictureNapi::Destructor, nullptr, nullptr);
        if (status == napi_ok) {
            pAuxiliaryPictureNapi.release();
            return thisVar;
        } else {
            IMAGE_LOGE("Failure wrapping js to native napi");
            return undefineVar;
        }
    }
    return thisVar;
}

void AuxiliaryPictureNapi::Destructor(napi_env env, void *nativeObject, void *finalize)
{
    if (nativeObject != nullptr) {
        IMAGE_LOGD("Destructor PictureNapi");
        delete reinterpret_cast<AuxiliaryPictureNapi*>(nativeObject);
        nativeObject = nullptr;
    }
}

static void EnsureAuxiliaryPictureConstructor(napi_env env)
{
    if (AuxiliaryPictureNapi::GetConstructor() == nullptr) {
        napi_value exports = nullptr;
        napi_create_object(env, &exports);
        AuxiliaryPictureNapi::Init(env, exports);
    }
}

napi_value AuxiliaryPictureNapi::CreateAuxiliaryPicture(napi_env env, std::shared_ptr<AuxiliaryPicture> auxiliaryPic)
{
    EnsureAuxiliaryPictureConstructor(env);

    napi_value constructor = nullptr;
    napi_value result = nullptr;
    napi_status status;
    IMAGE_LOGD("CreateAuxiliaryPicture IN");
    status = napi_get_reference_value(env, sConstructor_, &constructor);
    if (IMG_IS_OK(status)) {
        sAuxiliaryPic_ = auxiliaryPic;
        status = napi_new_instance(env, constructor, NUM_0, nullptr, &result);
    }
    if (!IMG_IS_OK(status)) {
        IMAGE_LOGE("CreateAuxiliaryPicture | New instance could not be obtained");
        napi_get_undefined(env, &result);
    }

    return result;
}

extern "C" {
napi_value GetAuxiliaryPictureNapi(napi_env env, std::shared_ptr<AuxiliaryPicture> auxiliaryPic)
{
    return AuxiliaryPictureNapi::CreateAuxiliaryPicture(env, auxiliaryPic);
}

bool GetNativeAuxiliaryPicture(void *auxiliaryPictureNapi, std::shared_ptr<AuxiliaryPicture> &nativeAuxiliaryPicture)
{
    if (auxiliaryPictureNapi == nullptr) {
        IMAGE_LOGE("%{public}s auxiliaryPictureNapi is nullptr", __func__);
        return false;
    }
    nativeAuxiliaryPicture = reinterpret_cast<AuxiliaryPictureNapi*>(auxiliaryPictureNapi)->GetNativeAuxiliaryPic();
    return true;
}
}

STATIC_EXEC_FUNC(CreateAuxiliaryPicture)
{
    auto context = static_cast<AuxiliaryPictureNapiAsyncContext*>(data);
    InitializationOptions opts;
    opts.size = context->size;
    opts.editable = true;
    opts.useDMA = true;
    auto colors = static_cast<uint32_t*>(context->arrayBuffer);
    if (colors == nullptr) {
        return;
    }
    auto tmpPixelmap = PixelMap::Create(colors, context->arrayBufferSize, opts);
    std::shared_ptr<PixelMap> pixelmap = std::move(tmpPixelmap);
    auto picture = AuxiliaryPicture::Create(pixelmap, context->type, context->size);
    context->auxPicture = std::move(picture);
    if (IMG_NOT_NULL(context->auxPicture)) {
        context->status = SUCCESS;
    } else {
        context->status = ERROR;
    }
}

static bool ParseSize(napi_env env, napi_value root, int32_t& width, int32_t& height)
{
    if (!GET_INT32_BY_NAME(root, "width", width) || !GET_INT32_BY_NAME(root, "height", height)) {
        return false;
    }
    if (width <= 0 || height <= 0) {
        return false;
    }
    return true;
}

static bool ParseBuffer(napi_env env, napi_value argValue,
    std::unique_ptr<AuxiliaryPictureNapiAsyncContext> &context)
{
    napi_status status;
    if (context == nullptr) {
        return false;
    }
    status = napi_get_arraybuffer_info(env, argValue, &(context->arrayBuffer),
        &(context->arrayBufferSize));
    if (!IMG_IS_OK(status)) {
        return false;
    }
    if (context->arrayBuffer == nullptr || context->arrayBufferSize < NUM_0) {
        return false;
    }
    return true;
}

static AuxiliaryPictureType ParseAuxiliaryPictureType(int32_t val)
{
    if (!ImageNapiUtils::GetNapiSupportedAuxiliaryPictureTypeForPicture().count(
        static_cast<AuxiliaryPictureType>(val))) {
        IMAGE_LOGE("%{public}s auxiliaryPictureType is invalid: %{public}d", __func__, val);
        return AuxiliaryPictureType::NONE;
    }
    return AuxiliaryPictureType(val);
}

napi_value AuxiliaryPictureNapi::CreateAuxiliaryPicture(napi_env env, napi_callback_info info)
{
    EnsureAuxiliaryPictureConstructor(env);

    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_value constructor = nullptr;
    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_3;
    napi_value argValue[NUM_3] = {0};
    uint32_t auxiType = 0;
    std::unique_ptr<AuxiliaryPictureNapiAsyncContext> asyncContext =
        std::make_unique<AuxiliaryPictureNapiAsyncContext>();
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER,
        "Invalid args"), IMAGE_LOGE("Call napi_get_cb_info failed"));
    
    IMG_NAPI_CHECK_RET_D(argCount == NUM_3, ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER,
        "Invalid args count"), IMAGE_LOGE("Invalid args count %{public}zu", argCount));

    CHECK_ERROR_RETURN_RET(!ParseBuffer(env, argValue[NUM_0], asyncContext),
        ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER, "Fail to get arrayBuffer."));
    
    CHECK_ERROR_RETURN_RET_LOG(!ParseSize(env, argValue[NUM_1], asyncContext->size.width, asyncContext->size.height),
        ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER, "Invalid args."),
        "Fail to get auxiliary picture size");
    // The synchronous helper feeds the JS ArrayBuffer straight into PixelMap::Create with the default BGRA
    // source format. Validate the byte capacity here; PixelMap::CheckParams compares pixels with bytes and
    // PixelsConvert only logs when the source is short.
    constexpr int32_t bgraBytesPerPixel = 4;
    uint64_t requiredSize = static_cast<uint64_t>(asyncContext->size.width) *
        static_cast<uint64_t>(asyncContext->size.height) * bgraBytesPerPixel;
    if (asyncContext->arrayBufferSize < requiredSize) {
        IMAGE_LOGE("Buffer size mismatch, need:%{public}llu actual:%{public}zu",
            static_cast<unsigned long long>(requiredSize), asyncContext->arrayBufferSize);
        return ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER, "Buffer size mismatch.");
    }
    status = napi_get_value_uint32(env, argValue[NUM_2], &auxiType);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("Fail to get auxiliary picture Type"));
    if (!ImageNapiUtils::GetNapiSupportedAuxiliaryPictureTypeForPicture().count(
        static_cast<AuxiliaryPictureType>(auxiType))) {
        IMAGE_LOGE("Auxiliary picture type is invalid");
        return ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER, "Invalid args.");
    }
    asyncContext->type = ParseAuxiliaryPictureType(auxiType);
    if (asyncContext->type == AuxiliaryPictureType::NONE) {
        return ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER, "Invalid auxiliary picture Type.");
    }
    CreateAuxiliaryPictureExec(env, static_cast<void*>((asyncContext).get()));
    status = napi_get_reference_value(env, sConstructor_, &constructor);
    if (IMG_IS_OK(status)) {
        sAuxiliaryPic_ = std::move(asyncContext->auxPicture);
        status = napi_new_instance(env, constructor, NUM_0, nullptr, &result);
    }
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("Fail to create picture sync"));
    return result;
}

napi_value AuxiliaryPictureNapi::AcquirePixelMap(napi_env env, napi_callback_info info)
{
    napi_value thisVar = nullptr;
    size_t argCount = NUM_0;
    napi_status status;
    IMG_JS_ARGS(env, info, status, argCount, nullptr, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_GET_IMAGE_DATA_FAILED, GET_IMAGE_DATA_FAILED_MSG, true),
        IMAGE_LOGE("Fail to call napi_get_cb_info"));

    AuxiliaryPictureNapi *auxiliaryPictureNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&auxiliaryPictureNapi));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, auxiliaryPictureNapi),
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_GET_IMAGE_DATA_FAILED, GET_IMAGE_DATA_FAILED_MSG, true),
        IMAGE_LOGE("Fail to unwrap context"));

    auto auxiliaryPicture = auxiliaryPictureNapi->nativeAuxiliaryPicture_;
    IMG_NAPI_CHECK_RET_D(auxiliaryPicture != nullptr && auxiliaryPicture->GetContentPixel() != nullptr,
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_GET_IMAGE_DATA_FAILED, GET_IMAGE_DATA_FAILED_MSG, true),
        IMAGE_LOGE("Empty native auxiliary picture or pixelmap"));
    napi_value result = PixelMapNapi::CreatePixelMap(env, auxiliaryPicture->GetContentPixel());
    napi_valuetype resultType = napi_undefined;
    status = result == nullptr ? napi_invalid_arg : napi_typeof(env, result, &resultType);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status) && resultType == napi_object,
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_GET_IMAGE_DATA_FAILED, GET_IMAGE_DATA_FAILED_MSG, true),
        IMAGE_LOGE("Fail to create PixelMap wrapper"));
    return result;
}

napi_value AuxiliaryPictureNapi::GetType(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    napi_get_undefined(env, &nVal.result);
    nVal.argc = NUM_0;
    IMAGE_LOGD("Call GetType");
    IMG_JS_ARGS(env, info, nVal.status, nVal.argc, nullptr, nVal.thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(nVal.status), nVal.result, IMAGE_LOGE("Fail to call napi_get_cb_info"));

    AuxiliaryPictureNapi* auxPictureNapi = nullptr;
    nVal.status = napi_unwrap(env, nVal.thisVar, reinterpret_cast<void**>(&auxPictureNapi));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(nVal.status, auxPictureNapi), nVal.result, IMAGE_LOGE("Fail to unwrap context"));
    if (auxPictureNapi->nativeAuxiliaryPicture_ != nullptr) {
        auto auxType = auxPictureNapi->nativeAuxiliaryPicture_->GetType();
        IMAGE_LOGD("AuxiliaryPictureNapi::GetType %{public}d", auxType);
        if (ImageNapiUtils::GetNapiSupportedAuxiliaryPictureTypeForPicture().count(
            static_cast<AuxiliaryPictureType>(auxType))) {
            napi_create_int32(env, static_cast<int32_t>(auxType), &nVal.result);
        }
    } else {
        IMAGE_LOGE("Native picture is nullptr!");
    }
    return nVal.result;
}

napi_value AuxiliaryPictureNapi::Release(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    nVal.result = nullptr;
    napi_get_undefined(env, &nVal.result);
    nVal.argc = NUM_0;
    IMAGE_LOGD("Call Release");
    AuxiliaryPictureNapi *auxiliaryPicture = nullptr;

    IMG_JS_ARGS(env, info, nVal.status, nVal.argc, nullptr, nVal.thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(nVal.status), nVal.result, IMAGE_LOGE("Fail to call napi_get_cb_info"));
    // `this` may be any JS object; verify it really is an AuxiliaryPicture before taking over its wrap
    // and deleting it through this type.
    napi_value constructor = nullptr;
    bool isAuxiliaryPicture = false;
    napi_status consStatus = napi_get_reference_value(env, sConstructor_, &constructor);
    bool validReceiver = IMG_IS_OK(consStatus) && constructor != nullptr &&
        IMG_IS_OK(napi_instanceof(env, nVal.thisVar, constructor, &isAuxiliaryPicture)) && isAuxiliaryPicture;
    IMG_NAPI_CHECK_RET_D(validReceiver,
        ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER, "Not an AuxiliaryPicture instance"),
        IMAGE_LOGE("Release called on a non AuxiliaryPicture object"));

    nVal.status = napi_remove_wrap(env, nVal.thisVar, reinterpret_cast<void**>(&auxiliaryPicture));
    // remove_wrap hands the wrapped native object over to this call and disables the finalize callback,
    // so it has to be destroyed here or it (and the AuxiliaryPicture it holds) leaks for good.
    if (nVal.status == napi_ok && auxiliaryPicture != nullptr) {
        auxiliaryPicture->release();
        delete auxiliaryPicture;
    }

    return nVal.result;
}

static void CommonCallbackRoutine(napi_env env, AuxiliaryPictureNapiAsyncContext* &connect,
                                  const napi_value &valueParam)
{
    napi_value result[NUM_2] = {0};

    napi_get_undefined(env, &result[NUM_0]);
    napi_get_undefined(env, &result[NUM_1]);

    if (connect->status == SUCCESS) {
        result[NUM_1] = valueParam;
    } else {
        ImageNapiUtils::CreateErrorObj(env, result[0], connect->status,
                                       "There is generic napi failure!");
        napi_get_undefined(env, &result[1]);
    }

    if (connect->deferred) {
        if (connect->status == SUCCESS) {
            napi_resolve_deferred(env, connect->deferred, result[NUM_1]);
        } else {
            napi_reject_deferred(env, connect->deferred, result[NUM_0]);
        }
    }

    napi_delete_async_work(env, connect->work);

    delete connect;
    connect = nullptr;
}

static bool CheckMetadataType(const AuxiliaryPictureNapiAsyncContext* context)
{
    if (context == nullptr || context->rAuxiliaryPicture == nullptr) {
        IMAGE_LOGE("Auxiliary picture is null");
        return false;
    }
    return !(context->rAuxiliaryPicture->GetType() != AuxiliaryPictureType::FRAGMENT_MAP &&
        context->metadataType == MetadataType::FRAGMENT);
}

static void GetMetadataComplete(napi_env env, napi_status status, void *data)
{
    IMAGE_LOGD("[AuxiliaryPicture]GetMetadata IN");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    auto context = static_cast<AuxiliaryPictureNapiAsyncContext*>(data);
    if (context->imageMetadata != nullptr) {
        result = MetadataNapi::CreateMetadata(env, context->imageMetadata);
    }
    if (!IMG_IS_OK(status)) {
        context->status = ERROR;
        IMAGE_LOGE("Get Metadata failed!");
    } else {
        context->status = SUCCESS;
    }
    IMAGE_LOGD("[AuxiliaryPicture]GetMetadata OUT");
    CommonCallbackRoutine(env, context, result);
}

napi_value AuxiliaryPictureNapi::GetMetadata(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_1;
    napi_value argValue[NUM_1] = {0};
    uint32_t metadataType = 0;

    IMAGE_LOGD("GetMetadata IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("Fail to get argment from info"));
    std::unique_ptr<AuxiliaryPictureNapiAsyncContext> asyncContext =
        std::make_unique<AuxiliaryPictureNapiAsyncContext>();
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&asyncContext->nConstructor));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->nConstructor),
        nullptr, IMAGE_LOGE("Fail to unwrap context"));
    asyncContext->rAuxiliaryPicture = asyncContext->nConstructor->nativeAuxiliaryPicture_;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rAuxiliaryPicture),
        nullptr, IMAGE_LOGE("Empty native auxiliary picture"));
    status = napi_get_value_uint32(env, argValue[NUM_0], &metadataType);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), ImageNapiUtils::ThrowExceptionError(env,
        IMAGE_BAD_PARAMETER, "Invalid args metadata type."), IMAGE_LOGE("Fail to get metadata type"));
    if (metadataType >= static_cast<uint32_t>(MetadataType::EXIF)
        && metadataType <= static_cast<uint32_t>(MetadataType::FRAGMENT)) {
        asyncContext->metadataType = MetadataType(metadataType);
    } else {
        return ImageNapiUtils::ThrowExceptionError(
            env, IMAGE_BAD_PARAMETER, "Invalid args metadata type");
    }

    if (!CheckMetadataType(asyncContext.get()) || asyncContext->metadataType == MetadataType::EXIF) {
        return ImageNapiUtils::ThrowExceptionError(
            env, IMAGE_UNSUPPORTED_METADATA, "Unsupported metadata");
    }
    napi_create_promise(env, &(asyncContext->deferred), &result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "GetMetadata",
        [](napi_env env, void* data) {
            auto context = static_cast<AuxiliaryPictureNapiAsyncContext*>(data);
            context->imageMetadata = context->rAuxiliaryPicture->GetMetadata(context->metadataType);
        }, GetMetadataComplete, asyncContext, asyncContext->work);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        nullptr, IMAGE_LOGE("Fail to create async work"));
    return result;
}

static void SetMetadataComplete(napi_env env, napi_status status, void *data)
{
    IMAGE_LOGD("[AuxiliaryPicture]GetMetadata IN");
    auto context = static_cast<AuxiliaryPictureNapiAsyncContext*>(data);
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    if (!IMG_IS_OK(status)) {
        context->status = ERROR;
        IMAGE_LOGE("Set Metadata failed!");
    } else {
        context->status = SUCCESS;
    }
    IMAGE_LOGD("[AuxiliaryPicture]GetMetadata OUT");
    CommonCallbackRoutine(env, context, result);
}

napi_value AuxiliaryPictureNapi::SetMetadata(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_2;
    napi_value argValue[NUM_2] = {0};
    uint32_t metadataType = 0;

    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("Fail to get argments from info"));
    std::unique_ptr<AuxiliaryPictureNapiAsyncContext> asyncContext =
        std::make_unique<AuxiliaryPictureNapiAsyncContext>();
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&asyncContext->nConstructor));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->nConstructor),
        nullptr, IMAGE_LOGE("Fail to unwrap context"));
    asyncContext->rAuxiliaryPicture = asyncContext->nConstructor->nativeAuxiliaryPicture_;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rAuxiliaryPicture),
        nullptr, IMAGE_LOGE("Empty native auxiliary picture"));

    status = napi_get_value_uint32(env, argValue[NUM_0], &metadataType);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), ImageNapiUtils::ThrowExceptionError(env,
        IMAGE_BAD_PARAMETER, "Fail to get metadata type."), IMAGE_LOGE("Fail to get metadata type."));
    if (metadataType >= static_cast<uint32_t>(MetadataType::EXIF)
        && metadataType <= static_cast<uint32_t>(MetadataType::FRAGMENT)) {
        asyncContext->metadataType = MetadataType(metadataType);
    } else {
        return ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER, "Invalid args metadata type.");
    }

    if (!CheckMetadataType(asyncContext.get())) {
        return ImageNapiUtils::ThrowExceptionError(env, IMAGE_UNSUPPORTED_METADATA, "Unsupported metadata");
    }
    status = napi_unwrap_s(env, argValue[NUM_1], &MetadataNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&asyncContext->metadataNapi));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->metadataNapi), ImageNapiUtils::ThrowExceptionError(env,
        IMAGE_BAD_PARAMETER, "Fail to unwrap MetadataNapi."), IMAGE_LOGE("Fail to unwrap MetadataNapi"));
    asyncContext->imageMetadata = asyncContext->metadataNapi->GetNativeMetadata();
    if (asyncContext->imageMetadata == nullptr) {
        IMAGE_LOGE("Empty native metadata");
    }

    napi_create_promise(env, &(asyncContext->deferred), &result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "SetMetadata",
        [](napi_env env, void* data) {
            auto context = static_cast<AuxiliaryPictureNapiAsyncContext*>(data);
            context->rAuxiliaryPicture->SetMetadata(context->metadataType, context->imageMetadata);
            context->status = SUCCESS;
        }, SetMetadataComplete, asyncContext, asyncContext->work);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("Fail to create async work"));
    return result;
}

static void GetXMPMetadataComplete(napi_env env, napi_status status, void *data)
{
    IMAGE_LOGD("[AuxiliaryPicture]GetXMPMetadata IN");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    auto context = static_cast<AuxiliaryPictureNapiAsyncContext*>(data);
    if (context->imageMetadata != nullptr) {
        auto xmpMeta = std::static_pointer_cast<XMPMetadata>(context->imageMetadata);
        result = XMPMetadataNapi::CreateXMPMetadata(env, xmpMeta);
    }

    if (!IMG_IS_OK(status)) {
        context->status = ERROR;
        IMAGE_LOGE("Get XMP Metadata failed!");
    } else {
        context->status = SUCCESS;
    }
    IMAGE_LOGD("[AuxiliaryPicture]GetXMPMetadata OUT");
    CommonCallbackRoutine(env, context, result);
}

napi_value AuxiliaryPictureNapi::GetXMPMetadata(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_0;

    IMAGE_LOGD("GetXMPMetadata IN");
    IMG_JS_ARGS(env, info, status, argCount, nullptr, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("Fail to get argment from info"));
    std::unique_ptr<AuxiliaryPictureNapiAsyncContext> asyncContext =
        std::make_unique<AuxiliaryPictureNapiAsyncContext>();
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&asyncContext->nConstructor));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->nConstructor),
        nullptr, IMAGE_LOGE("Fail to unwrap context"));
    asyncContext->rAuxiliaryPicture = asyncContext->nConstructor->nativeAuxiliaryPicture_;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rAuxiliaryPicture),
        nullptr, IMAGE_LOGE("Empty native auxiliary picture"));
    asyncContext->metadataType = MetadataType::XMP;

    napi_create_promise(env, &(asyncContext->deferred), &result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "GetXMPMetadata",
        [](napi_env env, void* data) {
            auto context = static_cast<AuxiliaryPictureNapiAsyncContext*>(data);
            context->imageMetadata = context->rAuxiliaryPicture->GetMetadata(context->metadataType);
        }, GetXMPMetadataComplete, asyncContext, asyncContext->work);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        nullptr, IMAGE_LOGE("Fail to create async work"));
    return result;
}

static void SetXMPMetadataComplete(napi_env env, napi_status status, void *data)
{
    IMAGE_LOGD("[AuxiliaryPicture]SetXMPMetadata IN");
    auto context = static_cast<AuxiliaryPictureNapiAsyncContext*>(data);
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    if (!IMG_IS_OK(status)) {
        context->status = ERROR;
        IMAGE_LOGE("Set XMP Metadata failed!");
    } else {
        context->status = SUCCESS;
    }
    IMAGE_LOGD("[AuxiliaryPicture]SetXMPMetadata OUT");
    CommonCallbackRoutine(env, context, result);
}

napi_value AuxiliaryPictureNapi::SetXMPMetadata(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_1;
    napi_value argValue[NUM_1] = {0};

    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("Fail to get argments from info"));
    std::unique_ptr<AuxiliaryPictureNapiAsyncContext> asyncContext =
        std::make_unique<AuxiliaryPictureNapiAsyncContext>();
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&asyncContext->nConstructor));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->nConstructor),
        nullptr, IMAGE_LOGE("Fail to unwrap context"));
    asyncContext->rAuxiliaryPicture = asyncContext->nConstructor->nativeAuxiliaryPicture_;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rAuxiliaryPicture),
        nullptr, IMAGE_LOGE("Empty native auxiliary picture"));
    asyncContext->metadataType = MetadataType::XMP;

    XMPMetadataNapi *xmpNapi = nullptr;
    status = napi_unwrap(env, argValue[NUM_0], reinterpret_cast<void**>(&xmpNapi));
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status) && xmpNapi != nullptr,
        ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER,
        "Fail to unwrap XMPMetadata"), IMAGE_LOGE("Fail to unwrap XMPMetadata"));
    asyncContext->imageMetadata = xmpNapi->GetNativeXMPMetadata();
    IMG_NAPI_CHECK_RET_D(asyncContext->imageMetadata != nullptr,
        ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER,
        "Invalid args XMPMetadata"), IMAGE_LOGE("Invalid args XMPMetadata"));

    napi_create_promise(env, &(asyncContext->deferred), &result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "SetXMPMetadata",
        [](napi_env env, void* data) {
            auto context = static_cast<AuxiliaryPictureNapiAsyncContext*>(data);
            context->rAuxiliaryPicture->SetMetadata(context->metadataType, context->imageMetadata);
            context->status = SUCCESS;
        }, SetXMPMetadataComplete, asyncContext, asyncContext->work);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("Fail to create async work"));
    return result;
}

static napi_value GetAuxiliaryPictureInfoNapiValue(napi_env env, void* data, std::shared_ptr<AuxiliaryPicture> picture)
{
    napi_value result = nullptr;
    auto auxiliaryPictureInfo = static_cast<AuxiliaryPictureInfo*>(data);
    napi_create_object(env, &result);
    napi_value auxiliaryPictureTypeValue = nullptr;
    napi_create_int32(env, static_cast<int32_t>(auxiliaryPictureInfo->auxiliaryPictureType),
        &auxiliaryPictureTypeValue);
    napi_set_named_property(env, result, "auxiliaryPictureType", auxiliaryPictureTypeValue);

    napi_value size = nullptr;
    napi_create_object(env, &size);

    napi_value sizeWidth = nullptr;
    napi_create_int32(env, auxiliaryPictureInfo->size.width, &sizeWidth);
    napi_set_named_property(env, size, "width", sizeWidth);

    napi_value sizeHeight = nullptr;
    napi_create_int32(env, auxiliaryPictureInfo->size.height, &sizeHeight);
    napi_set_named_property(env, size, "height", sizeHeight);

    napi_set_named_property(env, result, "size", size);

    napi_value rowStrideValue = nullptr;
    napi_create_int32(env, auxiliaryPictureInfo->rowStride, &rowStrideValue);
    napi_set_named_property(env, result, "rowStride", rowStrideValue);

    napi_value pixelFormatValue = nullptr;
    napi_create_int32(env, static_cast<int32_t>(auxiliaryPictureInfo->pixelFormat), &pixelFormatValue);
    napi_set_named_property(env, result, "pixelFormat", pixelFormatValue);
    std::shared_ptr<PixelMap> rPixelmap = nullptr;

    if (picture->GetContentPixel() == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(
            env, ERR_IMAGE_DATA_ABNORMAL, "Invalid pixelmap");
    }
    auto grCS = picture->GetContentPixel()->InnerGetGrColorSpacePtr();
    if (grCS == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(
            env, ERR_IMAGE_DATA_UNSUPPORT, "No colorspace in pixelmap");
    }
    auto resultValue = ColorManager::CreateJsColorSpaceObject(env, grCS);
    napi_value colorSpaceValue = reinterpret_cast<napi_value>(resultValue);
    napi_set_named_property(env, result, "colorSpace", colorSpaceValue);
    return result;
}

napi_value AuxiliaryPictureNapi::GetAuxiliaryPictureInfo(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    napi_get_undefined(env, &nVal.result);
    nVal.argc = NUM_0;
    IMAGE_LOGD("Call GetAuxiliaryPictureInfo");
    IMG_JS_ARGS(env, info, nVal.status, nVal.argc, nullptr, nVal.thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(nVal.status), nullptr, IMAGE_LOGE("Call napi_get_cb_info failed"));
    AuxiliaryPictureNapi *auxiliaryPictureNapi = nullptr;
    nVal.status = napi_unwrap(env, nVal.thisVar, reinterpret_cast<void**>(&auxiliaryPictureNapi));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(nVal.status, auxiliaryPictureNapi),
        nullptr, IMAGE_LOGE("Fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(nVal.status, auxiliaryPictureNapi->nativeAuxiliaryPicture_),
        nullptr, IMAGE_LOGE("Empty native auxiliarypicture"));
    if (auxiliaryPictureNapi->nativeAuxiliaryPicture_ != nullptr) {
        AuxiliaryPictureInfo auxiliaryPictureInfo =
            auxiliaryPictureNapi->nativeAuxiliaryPicture_->GetAuxiliaryPictureInfo();
        nVal.result = GetAuxiliaryPictureInfoNapiValue(env, &auxiliaryPictureInfo,
            auxiliaryPictureNapi->nativeAuxiliaryPicture_);
    } else {
        IMAGE_LOGE("Native auxiliarypicture is nullptr!");
    }
    return nVal.result;
}

static PixelFormat ParsePixelFormat(int32_t val)
{
    if (val >= static_cast<int32_t>(PixelFormat::ARGB_8888) && val <= static_cast<int32_t>(PixelFormat::CMYK)) {
        return PixelFormat(val);
    }
    return PixelFormat::UNKNOWN;
}

static void ParseColorSpace(napi_env env, napi_value val, AuxiliaryPictureNapiAsyncContext* context)
{
#ifdef IMAGE_COLORSPACE_FLAG
    context->AuxColorSpace = ColorManager::GetColorSpaceByJSObject(env, val);
    if (context->AuxColorSpace == nullptr) {
        ImageNapiUtils::ThrowExceptionError(
            env, ERR_IMAGE_INVALID_PARAMETER, "ColorSpace mismatch");
        return;
    }
    context->rPixelmap->InnerSetColorSpace(*(context->AuxColorSpace));
#else
    ImageNapiUtils::ThrowExceptionError(
        env, ERR_INVALID_OPERATION, "Unsupported operation");
#endif
}

static bool ParseAuxiliaryPictureInfo(napi_env env, napi_value result, napi_value root,
    AuxiliaryPictureNapiAsyncContext* auxiliaryPictureNapiAsyncContext)
{
    uint32_t tmpNumber = 0;
    int32_t tmpInt32 = 0;
    napi_value tmpValue = nullptr;
    auto context = static_cast<AuxiliaryPictureNapiAsyncContext*>(auxiliaryPictureNapiAsyncContext);

    if (!GET_UINT32_BY_NAME(root, "auxiliaryPictureType", tmpNumber)) {
        IMAGE_LOGI("No auxiliaryPictureType in auxiliaryPictureInfo");
        return false;
    }
    context->auxiliaryPictureInfo.auxiliaryPictureType = ParseAuxiliaryPictureType(tmpNumber);

    if (!GET_NODE_BY_NAME(root, "size", tmpValue)) {
        return false;
    }
    if (!ParseSize(env, tmpValue, context->auxiliaryPictureInfo.size.width,
        context->auxiliaryPictureInfo.size.height)) {
        return false;
    }

    if (!GET_INT32_BY_NAME(root, "rowStride", tmpInt32) || tmpInt32 < 0) {
        IMAGE_LOGI("Invalid rowStride in auxiliaryPictureInfo");
        return false;
    }
    context->auxiliaryPictureInfo.rowStride = static_cast<uint32_t>(tmpInt32);

    tmpNumber = 0;
    if (!GET_UINT32_BY_NAME(root, "pixelFormat", tmpNumber)) {
        IMAGE_LOGI("No pixelFormat in auxiliaryPictureInfo");
        return false;
    }
    context->auxiliaryPictureInfo.pixelFormat = ParsePixelFormat(tmpNumber);
    context->rPixelmap = context->auxPicture->GetContentPixel();
    napi_value auxColorSpace = nullptr;
    if (!GET_NODE_BY_NAME(root, "colorSpace", auxColorSpace)) {
        IMAGE_LOGI("No colorSpace in auxiliaryPictureInfo");
        return false;
    }
    ParseColorSpace(env, auxColorSpace, context);
    return true;
}

static bool ParseInfoForAuxiliaryPicture(napi_env env, napi_value result, napi_value root,
    AuxiliaryPictureNapiAsyncContext* auxiliaryPictureNapiAsyncContext)
{
    uint32_t tmpNumber = 0;
    int32_t tmpInt32 = 0;
    napi_value tmpValue = nullptr;
    auto context = static_cast<AuxiliaryPictureNapiAsyncContext*>(auxiliaryPictureNapiAsyncContext);

    if (!GET_UINT32_BY_NAME(root, "auxiliaryPictureType", tmpNumber)) {
        IMAGE_LOGE("No auxiliaryPictureType in auxiliaryPictureInfo");
        return false;
    }
    context->auxiliaryPictureInfo.auxiliaryPictureType = ParseAuxiliaryPictureType(tmpNumber);
    if (!GET_NODE_BY_NAME(root, "size", tmpValue)) {
        IMAGE_LOGE("No size in auxiliaryPictureInfo");
        return false;
    }
    if (!ParseSize(env, tmpValue, context->auxiliaryPictureInfo.size.width,
        context->auxiliaryPictureInfo.size.height)) {
        return false;
    }
    if (!GET_INT32_BY_NAME(root, "rowStride", tmpInt32) || tmpInt32 < 0) {
        IMAGE_LOGE("Invalid rowStride in auxiliaryPictureInfo");
        return false;
    }
    context->auxiliaryPictureInfo.rowStride = static_cast<uint32_t>(tmpInt32);
    tmpNumber = 0;
    if (!GET_UINT32_BY_NAME(root, "pixelFormat", tmpNumber)) {
        IMAGE_LOGE("No pixelFormat in auxiliaryPictureInfo");
        return false;
    }
    context->auxiliaryPictureInfo.pixelFormat = ParsePixelFormat(tmpNumber);

    napi_value auxColorSpace = nullptr;
    if (!GET_NODE_BY_NAME(root, "colorSpace", auxColorSpace)) {
        IMAGE_LOGE("No colorSpace in auxiliaryPictureInfo");
        return false;
    }
    context->AuxColorSpace = ColorManager::GetColorSpaceByJSObject(env, auxColorSpace);
    return true;
}
 
napi_value AuxiliaryPictureNapi::SetAuxiliaryPictureInfo(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_2;
    napi_value argValue[NUM_2] = {0};

    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), ImageNapiUtils::ThrowExceptionError(
        env, IMAGE_BAD_PARAMETER, "Parameter error."), IMAGE_LOGE("Call napi_get_cb_info failed."));
    std::unique_ptr<AuxiliaryPictureNapiAsyncContext> asyncContext =
        std::make_unique<AuxiliaryPictureNapiAsyncContext>();
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&asyncContext->nConstructor));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->nConstructor),
        nullptr, IMAGE_LOGE("Fail to unwrap context"));
    asyncContext->auxPicture = asyncContext->nConstructor->nativeAuxiliaryPicture_;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->auxPicture),
        nullptr, IMAGE_LOGE("Empty native auxiliary picture"));
    IMG_NAPI_CHECK_RET_D(ParseAuxiliaryPictureInfo(env, result, argValue[NUM_0], asyncContext.get()),
        ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER, "Parameter error."),
        IMAGE_LOGE("AuxiliaryPictureInfo mismatch"));
    
    if (status == napi_ok) {
        uint32_t res = asyncContext->auxPicture->SetAuxiliaryPictureInfo(asyncContext->auxiliaryPictureInfo);
        if (res != SUCCESS) {
            ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER, "Parameter error.");
        }
    } else {
        IMAGE_LOGE("Failed to call napi_unwrap for auxilianypictureinfo");
    }
    return result;
}

static void ReadPixelsToBufferComplete(napi_env env, napi_status status, void *data)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    auto context = static_cast<AuxiliaryPictureNapiAsyncContext*>(data);

    if (context->status == SUCCESS &&
        !ImageNapiUtils::CreateArrayBuffer(env, context->arrayBuffer, context->arrayBufferSize, &result)) {
        context->status = ERROR;
        IMAGE_LOGE("Fail to create napi arraybuffer!");
        napi_get_undefined(env, &result);
    }

    delete[] static_cast<uint8_t*>(context->arrayBuffer);
    context->arrayBuffer = nullptr;
    context->arrayBufferSize = 0;
    CommonCallbackRoutine(env, context, result);
}

napi_value AuxiliaryPictureNapi::ReadPixelsToBuffer(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_0;

    IMG_JS_ARGS(env, info, status, argCount, nullptr, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("Fail to get argments from info"));

    std::unique_ptr<AuxiliaryPictureNapiAsyncContext> asyncContext =
        std::make_unique<AuxiliaryPictureNapiAsyncContext>();
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&asyncContext->nConstructor));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->nConstructor),
        nullptr, IMAGE_LOGE("Fail to unwrap context"));
    asyncContext->rAuxiliaryPicture = asyncContext->nConstructor->nativeAuxiliaryPicture_;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rAuxiliaryPicture),
        nullptr, IMAGE_LOGE("Empty native auxiliary picture"));

    napi_create_promise(env, &(asyncContext->deferred), &result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ReadPixelsToBuffer",
        [](napi_env env, void *data) {
            auto context = static_cast<AuxiliaryPictureNapiAsyncContext*>(data);
            AuxiliaryPictureInfo info = context->rAuxiliaryPicture->GetAuxiliaryPictureInfo();
            int32_t pixelBytes = ImageUtils::GetPixelBytes(info.pixelFormat);
            bool invalidSize = pixelBytes <= 0 ||
                ImageUtils::CheckMulOverflow(info.size.height, info.size.width, pixelBytes);
            if (invalidSize) {
                context->status = ERR_IMAGE_INVALID_PARAMETER;
                return;
            }
            uint64_t dstSize = static_cast<uint64_t>(info.size.height) * info.size.width *
                static_cast<uint64_t>(pixelBytes);
            context->arrayBufferSize = static_cast<size_t>(dstSize);
            context->arrayBuffer = new (std::nothrow) uint8_t[context->arrayBufferSize];
            if (context->arrayBuffer != nullptr) {
                context->status = context->rAuxiliaryPicture->ReadPixels(
                    context->arrayBufferSize, static_cast<uint8_t*>(context->arrayBuffer));
            } else {
                context->status = ERR_MEDIA_MALLOC_FAILED;
                ImageNapiUtils::ThrowExceptionError(env, IMAGE_ALLOC_FAILED, "Memory alloc failed.");
            }
        }, ReadPixelsToBufferComplete, asyncContext, asyncContext->work);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        nullptr, IMAGE_LOGE("Fail to create async work"));
    return result;
}

static void EmptyResultComplete(napi_env env, napi_status status, void *data)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    auto context = static_cast<AuxiliaryPictureNapiAsyncContext*>(data);
    NAPI_CHECK_AND_DELETE_REF(env, context->arrayBufferRef);
    CommonCallbackRoutine(env, context, result);
}

napi_value AuxiliaryPictureNapi::WritePixelsFromBuffer(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_1;
    napi_value argValue[NUM_1] = {0};

    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("Fail to get argments from info"));

    std::unique_ptr<AuxiliaryPictureNapiAsyncContext> asyncContext =
        std::make_unique<AuxiliaryPictureNapiAsyncContext>();
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&asyncContext->nConstructor));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->nConstructor),
        nullptr, IMAGE_LOGE("Fail to unwrap context"));
    asyncContext->rAuxiliaryPicture = asyncContext->nConstructor->nativeAuxiliaryPicture_;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rAuxiliaryPicture),
        nullptr, IMAGE_LOGE("Empty native auxiliary picture"));
    napi_create_reference(env, argValue[NUM_0], NUM_1, &asyncContext->arrayBufferRef);
    status = napi_get_arraybuffer_info(env, argValue[NUM_0],
        &(asyncContext->arrayBuffer), &(asyncContext->arrayBufferSize));
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER,
            "Invalid args."), {
            IMAGE_LOGE("Fail to get buffer info");
            NAPI_CHECK_AND_DELETE_REF(env, asyncContext->arrayBufferRef);
        });

    napi_create_promise(env, &(asyncContext->deferred), &result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "WritePixelsFromBuffer",
        [](napi_env env, void *data) {
            auto context = static_cast<AuxiliaryPictureNapiAsyncContext*>(data);
            context->status = context->rAuxiliaryPicture->WritePixels(
                static_cast<uint8_t*>(context->arrayBuffer), context->arrayBufferSize);
        }, EmptyResultComplete, asyncContext, asyncContext->work);

    if (!IMG_IS_OK(status)) {
        IMAGE_LOGE("Fail to create async work");
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->arrayBufferRef);
        return nullptr;
    }
    return result;
}

void AuxiliaryPictureNapi::release()
{
    if (!isRelease) {
        if (nativeAuxiliaryPicture_ != nullptr) {
            nativeAuxiliaryPicture_ = nullptr;
        }
        isRelease = true;
    }
}

STATIC_EXEC_FUNC(CreateAuxiliaryPictureUsingAllocator)
{
    auto context = static_cast<AuxiliaryPictureNapiAsyncContext*>(data);
    InitializationOptions opts;
    std::unique_ptr<OHOS::Media::PixelMap> pixelMap;

    opts.size.width = static_cast<int32_t>(context->auxiliaryPictureInfo.size.width);
    opts.size.height = static_cast<int32_t>(context->auxiliaryPictureInfo.size.height);
    opts.editable = true;
    opts.useDMA = true;
    opts.srcPixelFormat = context->auxiliaryPictureInfo.pixelFormat;
    opts.pixelFormat = context->auxiliaryPictureInfo.pixelFormat;
    opts.allocatorType = (context->allocatorType == AllocatorType::SHARE_MEM_ALLOC) ?
        AllocatorType::SHARE_MEM_ALLOC : AllocatorType::DMA_ALLOC;
    opts.srcRowStride = context->auxiliaryPictureInfo.rowStride;
    if (context->arrayBuffer == nullptr || context->arrayBufferSize <= 0) {
        IMAGE_LOGD("Create empty auxiliary picture using allocator");
        pixelMap = OHOS::Media::PixelMap::Create(opts);
    } else {
        IMAGE_LOGD("Create auxiliary picture using allocator");
        auto dataTmp = reinterpret_cast<uint32_t*>(context->arrayBuffer);
        auto dataLengthTmp = static_cast<uint32_t>(context->arrayBufferSize);
        pixelMap = OHOS::Media::PixelMap::Create(dataTmp, dataLengthTmp, opts);
    }
    std::shared_ptr<OHOS::Media::PixelMap> pixelMapPtr = std::move(pixelMap);
    if (!pixelMapPtr) {
        ImageNapiUtils::ThrowExceptionError(env, IMAGE_INVALID_PARAMETER, "Parameter error.");
        return;
    }
    if (context->AuxColorSpace == nullptr) {
        ImageNapiUtils::ThrowExceptionError(env, IMAGE_INVALID_PARAMETER, "AuxColorSpace is null.");
        return;
    }
    pixelMapPtr->InnerSetColorSpace(*context->AuxColorSpace.get());
    auto picture = AuxiliaryPicture::Create(pixelMapPtr, context->auxiliaryPictureInfo.auxiliaryPictureType,
        context->size);
    context->auxPicture = std::move(picture);
    if (IMG_NOT_NULL(context->auxPicture)) {
        context->status = SUCCESS;
    } else {
        context->status = ERROR;
    }
}

static void ParseAllocatorType(napi_env env, napi_value argValue[], uint32_t& curIdx, size_t argCount,
    AuxiliaryPictureNapiAsyncContext* asyncContext)
{
    int32_t allocatorType = -1;
    if (curIdx >= argCount) {
        return;
    }

    if (ImageNapiUtils::getType(env, argValue[curIdx]) != napi_number) {
        asyncContext->allocatorType = AllocatorType::DMA_ALLOC;
        return;
    }
    
    napi_status typeStatus = napi_get_value_int32(env, argValue[curIdx], &allocatorType);
    if (!IMG_IS_OK(typeStatus)) {
        ImageNapiUtils::ThrowExceptionError(env, IMAGE_INVALID_PARAMETER, "allocatorType must be valid integer");
        return;
    }
    
    if (allocatorType == AUTO || allocatorType == DMA) {
        asyncContext->allocatorType = AllocatorType::DMA_ALLOC;
    } else if (allocatorType == SHAREDMEMORY) {
        asyncContext->allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    } else {
        ImageNapiUtils::ThrowExceptionError(env, IMAGE_INVALID_PARAMETER, "allocatorType must be 0, 1 or 2");
        return;
    }
    return;
}

static void UnwrapContextForCreateAuxiliaryPicture(napi_env env, napi_value argValue[], size_t argCount,
    std::unique_ptr<AuxiliaryPictureNapiAsyncContext>& asyncContext)
{
    uint32_t curIdx = 1;
    while (curIdx < argCount) {
        if (ImageNapiUtils::getType(env, argValue[curIdx]) == napi_number) {
            ParseAllocatorType(env, argValue, curIdx, argCount, asyncContext.get());
        } else if (ImageNapiUtils::getType(env, argValue[curIdx]) == napi_object) {
            if (!ParseBuffer(env, argValue[curIdx], asyncContext)) {
                ImageNapiUtils::ThrowExceptionError(env, IMAGE_INVALID_PARAMETER, "Fail to get arrayBuffer.");
                return;
            }
        }
        ++curIdx;
    }
}

napi_value AuxiliaryPictureNapi::CreateAuxiliaryPictureUsingAllocator(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("CreateAuxiliaryPictureUsingAllocator IN");
    EnsureAuxiliaryPictureConstructor(env);
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_value constructor = nullptr;
    napi_status status;
    size_t argCount = NUM_3;
    napi_value argValue[NUM_3] = {0};
    napi_value thisVar = nullptr;
    auto asyncContext = std::make_unique<AuxiliaryPictureNapiAsyncContext>();
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("Parse JS args for auxiliary picture failed."));
    if (argCount > 1) {
        UnwrapContextForCreateAuxiliaryPicture(env, argValue, argCount, asyncContext);
    }
    if (asyncContext->allocatorType == AllocatorType::DEFAULT) {
        asyncContext->allocatorType = AllocatorType::DMA_ALLOC;
    }
    IMG_NAPI_CHECK_RET_D(ParseInfoForAuxiliaryPicture(env, result, argValue[NUM_0], asyncContext.get()),
        ImageNapiUtils::ThrowExceptionError(env, IMAGE_INVALID_PARAMETER, "Parameter error."),
        IMAGE_LOGE("AuxiliaryPictureInfo mismatch"));
    
    if (asyncContext->allocatorType != AllocatorType::DMA_ALLOC
        && asyncContext->auxiliaryPictureInfo.auxiliaryPictureType == AuxiliaryPictureType::GAINMAP) {
        return ImageNapiUtils::ThrowExceptionError(env, IMAGE_UNSUPPORTED_MEMORY_FORMAT, "Unsupport allocator type.");
    }
    int32_t pixelBytes = ImageUtils::GetPixelBytes(asyncContext->auxiliaryPictureInfo.pixelFormat);
    bool invalidPixelBytes = pixelBytes <= 0;
    CHECK_ERROR_RETURN_RET_LOG(invalidPixelBytes, ImageNapiUtils::ThrowExceptionError(env,
        IMAGE_BAD_PARAMETER, "Unsupported pixel format."), "invalid pixel bytes");
    uint64_t dstLength = static_cast<uint64_t>(asyncContext->auxiliaryPictureInfo.size.height) *
        asyncContext->auxiliaryPictureInfo.size.width * static_cast<uint64_t>(pixelBytes);
    if (asyncContext->arrayBufferSize != 0 && dstLength > asyncContext->arrayBufferSize) {
        return ImageNapiUtils::ThrowExceptionError(env, IMAGE_INVALID_PARAMETER, "Parameter error.");
    }
    if (asyncContext->auxiliaryPictureInfo.rowStride <= asyncContext->auxiliaryPictureInfo.size.width *
        ImageUtils::GetPixelBytes(asyncContext->auxiliaryPictureInfo.pixelFormat)) {
        asyncContext->auxiliaryPictureInfo.rowStride = asyncContext->auxiliaryPictureInfo.size.width *
            ImageUtils::GetPixelBytes(asyncContext->auxiliaryPictureInfo.pixelFormat);
    }
    CreateAuxiliaryPictureUsingAllocatorExec(env, static_cast<void*>((asyncContext).get()));
    status = napi_get_reference_value(env, sConstructor_, &constructor);
    if (IMG_IS_OK(status)) {
        sAuxiliaryPic_ = std::move(asyncContext->auxPicture);
        status = napi_new_instance(env, constructor, NUM_0, nullptr, &result);
    }
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("Fail to create picture sync"));
    return result;
}
}  // namespace Media
}  // namespace OHOS
