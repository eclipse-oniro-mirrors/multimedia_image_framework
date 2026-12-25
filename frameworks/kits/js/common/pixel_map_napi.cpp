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

#include "pixel_map_napi.h"
#include "image_error_convert.h"
#include "image_common.h"
#include "media_errors.h"
#include "image_log.h"
#include "image_napi_utils.h"
#include "image_pixel_map_napi.h"
#include "image_pixel_map_napi_kits.h"
#include "image_source_napi.h"
#include "image_trace.h"
#include "log_tags.h"
#include "color_space_object_convertor.h"
#include <climits>
#include <cstdint>
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
#include <charconv>
#include <memory>
#include <regex>
#include <vector>
#include "vpe_utils.h"
#include "napi_message_sequence.h"
#include "pixel_map_from_surface.h"
#include "image_surface_utils.h"
#include "transaction/rs_interfaces.h"
#include "color_utils.h"
#else
static uint32_t g_uniqueTid = 0;
#endif
#include "hitrace_meter.h"
#include "pixel_map.h"
#include "image_format_convert.h"
#include <securec.h>
#include "image_utils.h"

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "PixelMapNapi"

namespace {
    constexpr uint32_t NUM_0 = 0;
    constexpr uint32_t NUM_1 = 1;
    constexpr uint32_t NUM_2 = 2;
    constexpr uint32_t NUM_3 = 3;
    constexpr uint32_t NUM_4 = 4;
    constexpr uint32_t METADATA_CHANNEL_COUNT = 3;
}

enum class FormatType:int8_t {
    UNKNOWN,
    YUV,
    RGB,
    ASTC
};

namespace OHOS {
namespace Media {
static const std::string CREATE_PIXEL_MAP_FROM_PARCEL = "createPixelMapFromParcel";
static const std::string MARSHALLING = "marshalling";
static const std::map<std::string, std::set<uint32_t>> ETS_API_ERROR_CODE = {
    {CREATE_PIXEL_MAP_FROM_PARCEL, {62980096, 62980105, 62980115, 62980097,
        62980177, 62980178, 62980179, 62980180, 62980246}},
    {MARSHALLING, {62980115, 62980097, 62980096}}
};
static const std::string CLASS_NAME = "PixelMap";
static const std::int32_t NEW_INSTANCE_ARGC = 1;
thread_local napi_ref PixelMapNapi::sConstructor_ = nullptr;
static std::mutex pixelMapCrossThreadMutex_;
struct PositionArea {
    void* pixels;
    size_t size;
    uint32_t offset;
    uint32_t stride;
    Rect region;
};

static std::vector<struct ImageEnum> AntiAliasingLevelMap = {
    {"NONE", 0, ""},
    {"LOW", 1, ""},
    {"MEDIUM", 2, ""},
    {"HIGH", 3, ""},
};

static std::vector<struct ImageEnum> HdrMetadataKeyMap = {
    {"HDR_METADATA_TYPE", 0, ""},
    {"HDR_STATIC_METADATA", 1, ""},
    {"HDR_DYNAMIC_METADATA", 2, ""},
    {"HDR_GAINMAP_METADATA", 3, ""},
};

static std::vector<struct ImageEnum> HdrMetadataTypeMap = {
    {"NONE", 0, ""},
    {"BASE", 1, ""},
    {"GAINMAP", 2, ""},
    {"ALTERNATE", 3, ""},
};

class PixelMapNapiArrayBufferReference {
public:
    PixelMapNapiArrayBufferReference(napi_env env, napi_ref ref) : env_(env), ref_(ref) {}
    ~PixelMapNapiArrayBufferReference()
    {
        NAPI_CHECK_AND_DELETE_REF(env_, ref_);
    }

private:
    napi_env env_ = nullptr;
    napi_ref ref_ = nullptr;
};

struct PixelMapAsyncContext {
    napi_env env = nullptr;
    napi_async_work work;
    napi_deferred deferred;
    napi_ref callbackRef;
    napi_ref error = nullptr;
    std::shared_ptr<PixelMapNapiArrayBufferReference> arrayBufferRef;
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    NAPI_MessageSequence* messageSequence = nullptr;
    napi_ref messageSequenceRef = nullptr;
#endif
    uint32_t status;
    PixelMapNapi *nConstructor;
    void* colorsBuffer;
    size_t colorsBufferSize;
    InitializationOptions opts;
    PositionArea area;
    std::shared_ptr<PixelMap> rPixelMap;
    std::shared_ptr<PixelMap> alphaMap;
    std::shared_ptr<PixelMap> wPixelMap;
    double alpha = -1;
    uint32_t resultUint32;
    ImageInfo imageInfo;
    double xArg = 0;
    double yArg = 0;
    bool xBarg = false;
    bool yBarg = false;
    std::shared_ptr<OHOS::ColorManager::ColorSpace> colorSpace;
    std::string surfaceId;
    PixelFormat destFormat = PixelFormat::UNKNOWN;
    PixelFormat sourcePixelFormat = PixelFormat::BGRA_8888;
    bool hasSourcePixelFormat = false;
    FormatType srcFormatType = FormatType::UNKNOWN;
    FormatType dstFormatType = FormatType::UNKNOWN;
    AntiAliasingOption antiAliasing;
    std::shared_ptr<napi_value[]> argv = nullptr;
    size_t argc = 0;
    bool transformEnabled = false;
    int32_t errCode = SUCCESS;
    std::string errMsg;
    // Prepend the standardized What phrase of errCode to errMsg when the error is thrown or rejected.
    bool prependWhat = false;
};
using PixelMapAsyncContextPtr = std::unique_ptr<PixelMapAsyncContext>;
std::shared_ptr<PixelMap> srcPixelMap = nullptr;

class AgainstTransferGC {
public:
    std::shared_ptr<PixelMap> pixelMap = nullptr;
    ~AgainstTransferGC()
    {
        pixelMap = nullptr;
    }
};

class NapiScopeBase {
public:
    explicit NapiScopeBase(napi_env env) : env_(env) {}
    virtual ~NapiScopeBase() = default;
    napi_env env() const { return env_; }
protected:
    napi_env env_ = nullptr;
};

class NapiHandleScope : public NapiScopeBase {
public:
    explicit NapiHandleScope(napi_env env) : NapiScopeBase(env) {
        napi_status status = napi_open_handle_scope(env, &scope_);
        if (status != napi_ok) {
            IMAGE_LOGE("[PixelMap] napi_open_handle_scope failed! status: %{public}d", status);
        }
    }
    ~NapiHandleScope() override {
        if (env_ != nullptr && scope_ != nullptr) {
            napi_close_handle_scope(env_, scope_);
        }
    }
    napi_handle_scope scope() const { return scope_; }
private:
    napi_handle_scope scope_ = nullptr;
};

class NapiEscapableScope : public NapiScopeBase {
public:
    explicit NapiEscapableScope(napi_env env) : NapiScopeBase(env) {
        napi_status status = napi_open_escapable_handle_scope(env, &scope_);
        if (status != napi_ok) {
            IMAGE_LOGE("[PixelMap] napi_open_escapable_handle_scope failed! status: %{public}d", status);
        }
    }
    ~NapiEscapableScope() override {
        if (env_ != nullptr && scope_ != nullptr) {
            napi_close_escapable_handle_scope(env_, scope_);
        }
    }
    napi_escapable_handle_scope scope() const { return scope_; }
private:
    napi_escapable_handle_scope scope_ = nullptr;
};

static PixelFormat ParsePixlForamt(int32_t val)
{
    if (val < static_cast<int32_t>(PixelFormat::EXTERNAL_MAX)) {
        return PixelFormat(val);
    }

    return PixelFormat::UNKNOWN;
}

static AlphaType ParseAlphaType(int32_t val)
{
    if (val <= static_cast<int32_t>(AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL)) {
        return AlphaType(val);
    }

    return AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN;
}

static ScaleMode ParseScaleMode(int32_t val)
{
    if (val <= static_cast<int32_t>(ScaleMode::CENTER_CROP)) {
        return ScaleMode(val);
    }

    return ScaleMode::FIT_TARGET_SIZE;
}

static bool parseSize(napi_env env, napi_value root, Size* size)
{
    if (size == nullptr) {
        return false;
    }

    if (!GET_INT32_BY_NAME(root, "height", size->height)) {
        return false;
    }

    if (!GET_INT32_BY_NAME(root, "width", size->width)) {
        return false;
    }

    return true;
}

static bool parseInitializationOptions(napi_env env, napi_value root, InitializationOptions* opts)
{
    uint32_t tmpNumber = 0;
    napi_value tmpValue = nullptr;

    if (opts == nullptr) {
        return false;
    }

    if (!GET_BOOL_BY_NAME(root, "editable", opts->editable)) {
        opts->editable = true;
    }

    if (!GET_UINT32_BY_NAME(root, "alphaType", tmpNumber)) {
        IMAGE_LOGD("no alphaType in initialization options");
    }
    opts->alphaType = ParseAlphaType(tmpNumber);

    tmpNumber = 0;
    if (!GET_UINT32_BY_NAME(root, "pixelFormat", tmpNumber)) {
        IMAGE_LOGD("no pixelFormat in initialization options");
    }
    opts->pixelFormat = ParsePixlForamt(tmpNumber);

    tmpNumber = 0;
    if (!GET_UINT32_BY_NAME(root, "srcPixelFormat", tmpNumber)) {
        IMAGE_LOGD("no srcPixelFormat in initialization options");
    }
    opts->srcPixelFormat = ParsePixlForamt(tmpNumber);

    tmpNumber = 0;
    if (!GET_UINT32_BY_NAME(root, "scaleMode", tmpNumber)) {
        IMAGE_LOGD("no scaleMode in initialization options");
    }
    opts->scaleMode = ParseScaleMode(tmpNumber);

    if (!GET_NODE_BY_NAME(root, "size", tmpValue)) {
        return false;
    }

    if (!parseSize(env, tmpValue, &(opts->size))) {
        return false;
    }
    return true;
}

ImageType PixelMapNapi::ParserImageType(napi_env env, napi_value argv)
{
    napi_value constructor = nullptr;
    napi_value global = nullptr;
    bool isInstance = false;
    napi_status ret = napi_invalid_arg;

    napi_get_global(env, &global);

    ret = napi_get_named_property(env, global, "PixelMap", &constructor);
    if (ret != napi_ok) {
        IMAGE_LOGI("Get PixelMapNapi property failed!");
    }

    ret = napi_instanceof(env, argv, constructor, &isInstance);
    if (ret == napi_ok && isInstance) {
        return ImageType::TYPE_PIXEL_MAP;
    }

    IMAGE_LOGI("InValued type!");
    return ImageType::TYPE_UNKNOWN;
}

static bool parseRegion(napi_env env, napi_value root, Rect* region, bool checkRange = false)
{
    napi_value tmpValue = nullptr;

    if (region == nullptr) {
        return false;
    }

    auto getInt32ByName = [env, checkRange](napi_value object, const char* name, int32_t* value) {
        return checkRange ? ImageNapiUtils::GetInt32ByNameWithRange(env, object, name, value) :
            ImageNapiUtils::GetInt32ByName(env, object, name, value);
    };
    if (!getInt32ByName(root, "x", &region->left)) {
        return false;
    }

    if (!getInt32ByName(root, "y", &region->top)) {
        return false;
    }

    if (!GET_NODE_BY_NAME(root, "size", tmpValue)) {
        return false;
    }

    if (!getInt32ByName(tmpValue, "height", &region->height)) {
        return false;
    }

    if (!getInt32ByName(tmpValue, "width", &region->width)) {
        return false;
    }

    return true;
}

static bool parsePositionArea(napi_env env, napi_value root, PositionArea* area, napi_value* pixelsValue = nullptr)
{
    napi_value tmpValue = nullptr;
    napi_value pixels = nullptr;

    if (area == nullptr) {
        return false;
    }

    if (!IMG_IS_OK(napi_get_named_property(env, root, "pixels", &pixels)) ||
        !IMG_IS_OK(napi_get_arraybuffer_info(env, pixels, &area->pixels, &area->size))) {
        return false;
    }
    if (pixelsValue != nullptr) {
        *pixelsValue = pixels;
    }

    if (!GET_UINT32_BY_NAME(root, "offset", area->offset)) {
        return false;
    }

    if (!GET_UINT32_BY_NAME(root, "stride", area->stride)) {
        return false;
    }

    if (!GET_NODE_BY_NAME(root, "region", tmpValue)) {
        return false;
    }

    if (!parseRegion(env, tmpValue, &(area->region))) {
        return false;
    }
    return true;
}

static bool HoldArrayBufferReference(napi_env env, napi_value arrayBuffer, PixelMapAsyncContext &context)
{
    napi_ref arrayBufferRef = nullptr;
    napi_status status = napi_create_reference(env, arrayBuffer, NUM_1, &arrayBufferRef);
    if (!IMG_IS_OK(status)) {
        IMAGE_LOGE("Failed to create ArrayBuffer reference, status: %{public}d", status);
        return false;
    }
    context.arrayBufferRef = std::make_shared<PixelMapNapiArrayBufferReference>(env, arrayBufferRef);
    return true;
}

static bool ParseAndRetainPositionArea(napi_env env, napi_value root, PixelMapAsyncContext &context)
{
    napi_value arrayBuffer = nullptr;
    if (!parsePositionArea(env, root, &context.area, &arrayBuffer)) {
        IMAGE_LOGE("Failed to parse PositionArea");
        return false;
    }
    return HoldArrayBufferReference(env, arrayBuffer, context);
}

static void CleanupAsyncContext(napi_env env, PixelMapAsyncContext* &asyncContext)
{
    if (asyncContext == nullptr) {
        return;
    }
    NAPI_CHECK_AND_DELETE_REF(env, asyncContext->error);
    NAPI_CHECK_AND_DELETE_REF(env, asyncContext->callbackRef);
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    NAPI_CHECK_AND_DELETE_REF(env, asyncContext->messageSequenceRef);
#endif
    if (asyncContext->work != nullptr) {
        napi_delete_async_work(env, asyncContext->work);
        asyncContext->work = nullptr;
    }
    delete asyncContext;
    asyncContext = nullptr;
}

static void CommonCallbackRoutine(napi_env env, PixelMapAsyncContext* &asyncContext, const napi_value &valueParam)
{
    if (asyncContext == nullptr) {
        return;
    }
    napi_value result[NUM_2] = {0};
    napi_value retVal;
    napi_value callback = nullptr;

    napi_get_undefined(env, &result[NUM_0]);
    napi_get_undefined(env, &result[NUM_1]);

    napi_handle_scope scope = nullptr;
    napi_status status = napi_open_handle_scope(env, &scope);
    if (!IMG_IS_OK(status) || scope == nullptr) {
        CleanupAsyncContext(env, asyncContext);
        return;
    }

    if (asyncContext->status == SUCCESS) {
        result[NUM_1] = valueParam;
    } else if (asyncContext->error != nullptr) {
        napi_get_reference_value(env, asyncContext->error, &result[NUM_0]);
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->error);
    } else {
        napi_create_uint32(env, asyncContext->status, &result[NUM_0]);
    }

    if (asyncContext->deferred) {
        if (asyncContext->status == SUCCESS) {
            napi_resolve_deferred(env, asyncContext->deferred, result[NUM_1]);
        } else {
            napi_reject_deferred(env, asyncContext->deferred, result[NUM_0]);
        }
    } else {
        napi_get_reference_value(env, asyncContext->callbackRef, &callback);
        napi_call_function(env, nullptr, callback, NUM_2, result, &retVal);
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->callbackRef);
    }

    napi_close_handle_scope(env, scope);
    CleanupAsyncContext(env, asyncContext);
}

STATIC_COMPLETE_FUNC(EmptyResult)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    auto context = static_cast<PixelMapAsyncContext*>(data);

    CommonCallbackRoutine(env, context, result);
}

STATIC_COMPLETE_FUNC(GeneralError)
{
    if (data == nullptr) {
        IMAGE_LOGE("GeneralErrorComplete invalid parameter: data is null");
        return;
    }

    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    auto context = static_cast<PixelMapAsyncContext*>(data);
    context->status = ERR_RESOURCE_UNAVAILABLE;
    CommonCallbackRoutine(env, context, result);
}

PixelMapNapi::PixelMapNapi():env_(nullptr)
{
    static std::atomic<uint32_t> currentId = 0;
    uniqueId_ = currentId.fetch_add(1, std::memory_order_relaxed);
}

PixelMapNapi::~PixelMapNapi()
{
    release();
}

static napi_value DoInitAfter(napi_env env,
                              napi_value exports,
                              napi_value constructor,
                              size_t property_count,
                              const napi_property_descriptor* properties)
{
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
        napi_define_properties(env, exports, property_count, properties)),
        nullptr, IMAGE_LOGE("define properties fail")
    );
    return exports;
}

void PixelMapNapi::ExtraAddNapiFunction(std::vector<napi_property_descriptor> &props)
{
    props.insert(props.end(), {
        DECLARE_NAPI_FUNCTION("setMemoryNameSync", SetMemoryNameSync),
        DECLARE_NAPI_FUNCTION("pinPurgeableMemory", PinPurgeableMemory),
        DECLARE_NAPI_FUNCTION("unpinPurgeableMemory", UnpinPurgeableMemory),
        DECLARE_NAPI_FUNCTION("isPurgeable", IsPurgeable),
        DECLARE_NAPI_FUNCTION("disablePurgeable", DisablePurgeable),
        DECLARE_NAPI_FUNCTION("cloneSync", CloneSync),
        DECLARE_NAPI_FUNCTION("clone", Clone),
        DECLARE_NAPI_FUNCTION("isReleased", IsReleased),
        DECLARE_NAPI_FUNCTION("getUniqueId", GetNativeUniqueId),
        DECLARE_NAPI_FUNCTION("createCroppedAndScaledPixelMapSync", CreateCroppedAndScaledPixelMapSync),
        DECLARE_NAPI_FUNCTION("createCroppedAndScaledPixelMap", CreateCroppedAndScaledPixelMap),
        DECLARE_NAPI_FUNCTION("readAllPixelsToBuffer", ReadAllPixelsToBuffer),
        DECLARE_NAPI_FUNCTION("readAllPixelsToBufferSync", ReadAllPixelsToBufferSync),
        DECLARE_NAPI_FUNCTION("readPixelsToArea", ReadPixelsToArea),
        DECLARE_NAPI_FUNCTION("readPixelsToAreaSync", ReadPixelsToAreaSync),
        DECLARE_NAPI_FUNCTION("writeAllPixelsFromBuffer", WriteAllPixelsFromBuffer),
        DECLARE_NAPI_FUNCTION("writeAllPixelsFromBufferSync", WriteAllPixelsFromBufferSync),
        DECLARE_NAPI_FUNCTION("writePixelsFromArea", WritePixelsFromArea),
        DECLARE_NAPI_FUNCTION("writePixelsFromAreaSync", WritePixelsFromAreaSync),
        DECLARE_NAPI_FUNCTION("extractAlphaPixelMap", ExtractAlphaPixelMap),
        DECLARE_NAPI_FUNCTION("extractAlphaPixelMapSync", ExtractAlphaPixelMapSync),
        DECLARE_NAPI_FUNCTION("setOpacity", SetOpacity),
        DECLARE_NAPI_FUNCTION("setOpacitySync", SetOpacitySync),
        DECLARE_NAPI_FUNCTION("applyScale", ApplyScale),
        DECLARE_NAPI_FUNCTION("applyScaleSync", ApplyScaleSync),
        DECLARE_NAPI_FUNCTION("applyTranslate", ApplyTranslate),
        DECLARE_NAPI_FUNCTION("applyTranslateSync", ApplyTranslateSync),
        DECLARE_NAPI_FUNCTION("applyRotate", ApplyRotate),
        DECLARE_NAPI_FUNCTION("applyRotateSync", ApplyRotateSync),
        DECLARE_NAPI_FUNCTION("applyFlip", ApplyFlip),
        DECLARE_NAPI_FUNCTION("applyFlipSync", ApplyFlipSync),
        DECLARE_NAPI_FUNCTION("applyCrop", ApplyCrop),
        DECLARE_NAPI_FUNCTION("applyCropSync", ApplyCropSync),
        });
}

std::vector<napi_property_descriptor> PixelMapNapi::RegisterNapi()
{
    std::vector<napi_property_descriptor> props = {
        DECLARE_NAPI_FUNCTION("readPixelsToBuffer", ReadPixelsToBuffer),
        DECLARE_NAPI_FUNCTION("readPixelsToBufferSync", ReadPixelsToBufferSync),
        DECLARE_NAPI_FUNCTION("readPixels", ReadPixels),
        DECLARE_NAPI_FUNCTION("readPixelsSync", ReadPixelsSync),
        DECLARE_NAPI_FUNCTION("writePixels", WritePixels),
        DECLARE_NAPI_FUNCTION("writePixelsSync", WritePixelsSync),
        DECLARE_NAPI_FUNCTION("writeBufferToPixels", WriteBufferToPixels),
        DECLARE_NAPI_FUNCTION("writeBufferToPixelsSync", WriteBufferToPixelsSync),
        DECLARE_NAPI_FUNCTION("getImageInfo", GetImageInfo),
        DECLARE_NAPI_FUNCTION("getImageInfoSync", GetImageInfoSync),
        DECLARE_NAPI_FUNCTION("getBytesNumberPerRow", GetBytesNumberPerRow),
        DECLARE_NAPI_FUNCTION("getPixelBytesNumber", GetPixelBytesNumber),
        DECLARE_NAPI_FUNCTION("isSupportAlpha", IsSupportAlpha),
        DECLARE_NAPI_FUNCTION("setAlphaAble", SetAlphaAble),
        DECLARE_NAPI_FUNCTION("createAlphaPixelmap", CreateAlphaPixelmap),
        DECLARE_NAPI_FUNCTION("createAlphaPixelmapSync", CreateAlphaPixelmapSync),
        DECLARE_NAPI_FUNCTION("getDensity", GetDensity),
        DECLARE_NAPI_FUNCTION("setDensity", SetDensity),
        DECLARE_NAPI_FUNCTION("opacity", SetAlpha),
        DECLARE_NAPI_FUNCTION("opacitySync", SetAlphaSync),
        DECLARE_NAPI_FUNCTION("release", Release),
        DECLARE_NAPI_FUNCTION("scale", Scale),
        DECLARE_NAPI_FUNCTION("scaleSync", ScaleSync),
        DECLARE_NAPI_FUNCTION("createScaledPixelMap", CreateScaledPixelMap),
        DECLARE_NAPI_FUNCTION("createScaledPixelMapSync", CreateScaledPixelMapSync),
        DECLARE_NAPI_FUNCTION("translate", Translate),
        DECLARE_NAPI_FUNCTION("translateSync", TranslateSync),
        DECLARE_NAPI_FUNCTION("rotate", Rotate),
        DECLARE_NAPI_FUNCTION("rotateSync", RotateSync),
        DECLARE_NAPI_FUNCTION("flip", Flip),
        DECLARE_NAPI_FUNCTION("flipSync", FlipSync),
        DECLARE_NAPI_FUNCTION("crop", Crop),
        DECLARE_NAPI_FUNCTION("cropSync", CropSync),
        DECLARE_NAPI_FUNCTION("getColorSpace", GetColorSpace),
        DECLARE_NAPI_FUNCTION("setColorSpace", SetColorSpace),
        DECLARE_NAPI_FUNCTION("applyColorSpace", ApplyColorSpace),
        DECLARE_NAPI_FUNCTION("marshalling", Marshalling),
        DECLARE_NAPI_FUNCTION("unmarshalling", Unmarshalling),
        DECLARE_NAPI_GETTER("isEditable", GetIsEditable),
        DECLARE_NAPI_GETTER("isStrideAlignment", GetIsStrideAlignment),
        DECLARE_NAPI_FUNCTION("toSdr", ToSdr),
        DECLARE_NAPI_FUNCTION("convertPixelFormat", ConvertPixelMapFormat),
        DECLARE_NAPI_FUNCTION("setTransferDetached", SetTransferDetached),
        DECLARE_NAPI_FUNCTION("getMetadata", GetMetadata),
        DECLARE_NAPI_FUNCTION("setMetadata", SetMetadata),
        DECLARE_NAPI_FUNCTION("setMetadataSync", SetMetadataSync),
    };
    ExtraAddNapiFunction(props);
    return props;
}

napi_value PixelMapNapi::Init(napi_env env, napi_value exports)
{
    std::vector<napi_property_descriptor> props = PixelMapNapi::RegisterNapi();
    napi_property_descriptor static_prop[] = {
        DECLARE_NAPI_STATIC_FUNCTION("createPixelMapFromPixels", CreatePixelMapFromPixels),
        DECLARE_NAPI_STATIC_FUNCTION("createPixelMapFromPixelsSync", CreatePixelMapFromPixelsSync),
        DECLARE_NAPI_STATIC_FUNCTION("createEmptyPixelMap", CreateEmptyPixelMap),
        DECLARE_NAPI_STATIC_FUNCTION("createPixelMap", CreatePixelMap),
        DECLARE_NAPI_STATIC_FUNCTION("createPixelMapUsingAllocator", CreatePixelMapUsingAllocator),
        DECLARE_NAPI_STATIC_FUNCTION("createPixelMapUsingAllocatorSync", CreatePixelMapUsingAllocatorSync),
        DECLARE_NAPI_STATIC_FUNCTION("createPremultipliedPixelMap", CreatePremultipliedPixelMap),
        DECLARE_NAPI_STATIC_FUNCTION("createUnpremultipliedPixelMap", CreateUnpremultipliedPixelMap),
        DECLARE_NAPI_STATIC_FUNCTION("createPixelMapSync", CreatePixelMapSync),
        DECLARE_NAPI_STATIC_FUNCTION("unmarshalling", Unmarshalling),
        DECLARE_NAPI_STATIC_FUNCTION(CREATE_PIXEL_MAP_FROM_PARCEL.c_str(), CreatePixelMapFromParcel),
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
        DECLARE_NAPI_STATIC_FUNCTION("createPixelMapFromSurface", CreatePixelMapFromSurface),
        DECLARE_NAPI_STATIC_FUNCTION("createPixelMapFromSurfaceSync", CreatePixelMapFromSurfaceSync),
        DECLARE_NAPI_STATIC_FUNCTION("createPixelMapFromSurfaceWithTransformation",
            CreatePixelMapFromSurfaceWithTransformation),
        DECLARE_NAPI_STATIC_FUNCTION("createPixelMapFromSurfaceWithTransformationSync",
            CreatePixelMapFromSurfaceWithTransformationSync),
        DECLARE_NAPI_STATIC_FUNCTION("convertPixelFormat", ConvertPixelMapFormat),
#endif
        DECLARE_NAPI_PROPERTY("AntiAliasingLevel",
            ImageNapiUtils::CreateEnumTypeObject(env, napi_number, AntiAliasingLevelMap)),
        DECLARE_NAPI_PROPERTY("HdrMetadataKey",
            ImageNapiUtils::CreateEnumTypeObject(env, napi_number, HdrMetadataKeyMap)),
        DECLARE_NAPI_PROPERTY("HdrMetadataType",
            ImageNapiUtils::CreateEnumTypeObject(env, napi_number, HdrMetadataTypeMap)),
    };

    napi_value constructor = nullptr;

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(
        napi_define_class(env, CLASS_NAME.c_str(), NAPI_AUTO_LENGTH,
                          Constructor, nullptr, props.size(),
                          props.data(), &constructor)),
        nullptr, IMAGE_LOGE("define class fail")
    );

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(
        napi_create_reference(env, constructor, 1, &sConstructor_)),
        nullptr, IMAGE_LOGE("create reference fail")
    );

    auto ctorContext = new NapiConstructorContext();
    ctorContext->env_ = env;
    ctorContext->ref_ = sConstructor_;
    napi_add_env_cleanup_hook(env, ImageNapiUtils::CleanUpConstructorContext, ctorContext);

    auto result = DoInitAfter(env, exports, constructor,
        IMG_ARRAY_SIZE(static_prop), static_prop);

    IMAGE_LOGD("Init success");
    return result;
}

std::shared_ptr<PixelMap> PixelMapNapi::GetPixelMap(napi_env env, napi_value pixelmap)
{
    std::unique_ptr<PixelMapNapi> pixelMapNapi = nullptr;

    napi_status status = napi_unwrap(env, pixelmap, reinterpret_cast<void**>(&pixelMapNapi));
    if (!IMG_IS_OK(status)) {
        IMAGE_LOGE("GetPixelMap napi unwrap failed, status is %{public}d", status);
        return nullptr;
    }

    if (pixelMapNapi == nullptr) {
        IMAGE_LOGE("GetPixelMap pixmapNapi is nullptr");
        return nullptr;
    }

    auto pixelmapNapiPtr = pixelMapNapi.release();
    if (pixelmapNapiPtr == nullptr) {
        IMAGE_LOGE("GetPixelMap pixelmapNapi is nullptr");
        return nullptr;
    }
    return pixelmapNapiPtr->nativePixelMap_;
}

std::shared_ptr<std::vector<std::shared_ptr<PixelMap>>> PixelMapNapi::GetPixelMaps(napi_env env, napi_value pixelmaps)
{
    auto PixelMaps = std::make_shared<std::vector<std::shared_ptr<PixelMap>>>();
    uint32_t length = 0;
    auto status = napi_get_array_length(env, pixelmaps, &length);
    if (!IMG_IS_OK(status)) {
        IMAGE_LOGE("GetPixelMaps napi get array length failed");
        return nullptr;
    }
    for (uint32_t i = 0; i < length; ++i) {
        napi_value element;
        status = napi_get_element(env, pixelmaps, i, &element);
        if (!IMG_IS_OK(status)) {
            IMAGE_LOGE("GetPixelMaps napi get element failed");
            return nullptr;
        }
        std::shared_ptr<PixelMap> pixelMap;
        pixelMap = GetPixelMap(env, element);
        PixelMaps->push_back(pixelMap);
    }
    return PixelMaps;
}

std::shared_ptr<PixelMap>* PixelMapNapi::GetPixelMap()
{
    return &nativePixelMap_;
}

bool PixelMapNapi::IsLockPixelMap()
{
    return (lockCount > 0);
}

bool PixelMapNapi::LockPixelMap()
{
    lockCount++;
    return true;
}

void PixelMapNapi::UnlockPixelMap()
{
    if (lockCount > 0) {
        lockCount--;
    }
}

extern "C" __attribute__((visibility("default"))) void* OHOS_MEDIA_GetPixelMap(napi_env env, napi_value value)
{
    PixelMapNapi *pixmapNapi = nullptr;
    napi_unwrap(env, value, reinterpret_cast<void**>(&pixmapNapi));
    if (pixmapNapi == nullptr) {
        IMAGE_LOGD("%{public}s pixmapNapi unwrapped is nullptr", __func__);
        return nullptr;
    }
    return reinterpret_cast<void*>(pixmapNapi->GetPixelMap());
}

extern "C" __attribute__((visibility("default"))) int32_t OHOS_MEDIA_GetImageInfo(napi_env env, napi_value value,
    OhosPixelMapInfo *info)
{
    IMAGE_LOGD("GetImageInfo IN");

    if (info == nullptr) {
        IMAGE_LOGE("info is nullptr");
        return OHOS_IMAGE_RESULT_BAD_PARAMETER;
    }

    PixelMapNapi *pixmapNapi = nullptr;
    napi_unwrap(env, value, reinterpret_cast<void**>(&pixmapNapi));
    if (pixmapNapi == nullptr) {
        IMAGE_LOGD("%{public}s pixmapNapi unwrapped is nullptr", __func__);
        return OHOS_IMAGE_RESULT_BAD_PARAMETER;
    }

    std::shared_ptr<PixelMap> pixelMap = pixmapNapi->GetPixelNapiInner();
    if ((pixelMap == nullptr)) {
        IMAGE_LOGE("pixelMap is nullptr");
        return OHOS_IMAGE_RESULT_BAD_PARAMETER;
    }

    ImageInfo imageInfo;
    pixelMap->GetImageInfo(imageInfo);
    info->width = imageInfo.size.width;
    info->height = imageInfo.size.height;
    info->rowSize = pixelMap->GetRowStride();
    info->pixelFormat = static_cast<int32_t>(imageInfo.pixelFormat);

    IMAGE_LOGD("GetImageInfo, w=%{public}u, h=%{public}u, r=%{public}u, f=%{public}d",
        info->width, info->height, info->rowSize, info->pixelFormat);

    return OHOS_IMAGE_RESULT_SUCCESS;
}

static bool CheckAstc(PixelFormat format)
{
    return format == PixelFormat::ASTC_4x4 ||
        format == PixelFormat::ASTC_6x6 ||
        format == PixelFormat::ASTC_8x8;
}

extern "C" __attribute__((visibility("default"))) int32_t OHOS_MEDIA_AccessPixels(napi_env env, napi_value value,
    uint8_t** addrPtr)
{
    IMAGE_LOGD("AccessPixels IN");

    PixelMapNapi *pixmapNapi = nullptr;
    napi_unwrap(env, value, reinterpret_cast<void**>(&pixmapNapi));
    if (pixmapNapi == nullptr) {
        IMAGE_LOGD("%{public}s pixmapNapi unwrapped is nullptr", __func__);
        return OHOS_IMAGE_RESULT_BAD_PARAMETER;
    }

    std::shared_ptr<PixelMap> pixelMap = pixmapNapi->GetPixelNapiInner();
    if (pixelMap == nullptr) {
        IMAGE_LOGE("pixelMap is nullptr");
        return OHOS_IMAGE_RESULT_BAD_PARAMETER;
    }
    if (CheckAstc(pixelMap->GetPixelFormat())) {
        IMAGE_LOGE("ASTC is not supported");
        return OHOS_IMAGE_RESULT_BAD_PARAMETER;
    }
    if (!pixelMap->DisablePurgeableForRawAccess(__func__)) {
        IMAGE_LOGE("DisablePurgeableForRawAccess failed");
        return OHOS_IMAGE_RESULT_BAD_PARAMETER;
    }
    const uint8_t *constPixels = pixelMap->GetPixels();
    if (constPixels == nullptr) {
        IMAGE_LOGE("const pixels is nullptr");
        return OHOS_IMAGE_RESULT_BAD_PARAMETER;
    }

    uint8_t *pixels = const_cast<uint8_t*>(constPixels);
    if (pixels == nullptr) {
        IMAGE_LOGE("pixels is nullptr");
        return OHOS_IMAGE_RESULT_BAD_PARAMETER;
    }

    pixmapNapi->LockPixelMap();

    if (addrPtr != nullptr) {
        *addrPtr = pixels;
    }

    IMAGE_LOGD("AccessPixels OUT");
    return OHOS_IMAGE_RESULT_SUCCESS;
}

extern "C" __attribute__((visibility("default"))) int32_t OHOS_MEDIA_UnAccessPixels(napi_env env, napi_value value)
{
    IMAGE_LOGD("UnAccessPixels IN");

    PixelMapNapi *pixmapNapi = nullptr;
    napi_unwrap(env, value, reinterpret_cast<void**>(&pixmapNapi));

    if (pixmapNapi == nullptr) {
        IMAGE_LOGD("%{public}s pixmapNapi unwrapped is nullptr", __func__);
        return OHOS_IMAGE_RESULT_BAD_PARAMETER;
    }

    pixmapNapi->UnlockPixelMap();
    ImageUtils::FlushSurfaceBuffer(pixmapNapi->GetPixelNapiInner().get());

    return OHOS_IMAGE_RESULT_SUCCESS;
}

void *DetachPixelMapFunc(napi_env env, void *value, void *)
{
    IMAGE_LOGD("DetachPixelMapFunc in");
    if (value == nullptr) {
        IMAGE_LOGE("DetachPixelMapFunc value is nullptr");
        return value;
    }
    auto pixelNapi = reinterpret_cast<PixelMapNapi*>(value);
    pixelNapi->setPixelNapiEditable(false);
    AgainstTransferGC *data = new AgainstTransferGC();
    data->pixelMap = pixelNapi->GetPixelNapiInner();
    if (pixelNapi->GetTransferDetach()) {
        pixelNapi->ReleasePixelNapiInner();
    }
    return reinterpret_cast<void*>(data);
}

static napi_status NewPixelNapiInstance(napi_env &env, napi_value &constructor,
    std::shared_ptr<PixelMap> &pixelMap, napi_value &result)
{
    napi_status status;
    if (pixelMap == nullptr) {
        status = napi_invalid_arg;
        IMAGE_LOGE("NewPixelNapiInstance pixelMap is nullptr");
        return status;
    }
    size_t argc = NEW_INSTANCE_ARGC;
    napi_value argv[NEW_INSTANCE_ARGC] = { 0 };
    uint64_t pixelMapId;
    uint64_t UNIQUE_ID_SHIFT = 32;
#if defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    pixelMapId = (static_cast<uint64_t>(pixelMap->GetUniqueId()) << UNIQUE_ID_SHIFT) |
        static_cast<uint64_t>(g_uniqueTid++);
#else
    pixelMapId = (static_cast<uint64_t>(pixelMap->GetUniqueId()) << UNIQUE_ID_SHIFT) | static_cast<uint64_t>(gettid());
#endif
    status = napi_create_bigint_uint64(env, pixelMapId, &argv[0]);
    if (!IMG_IS_OK(status)) {
        IMAGE_LOGE("NewPixelNapiInstance napi_create_bigint_uint64 failed");
        return status;
    }
    PixelMapContainer::GetInstance().Insert(pixelMapId, pixelMap);

    status = napi_new_instance(env, constructor, argc, argv, &result);
    return status;
}

napi_value AttachPixelMapFunc(napi_env env, void *value, void *)
{
    if (value == nullptr) {
        IMAGE_LOGE("attach value is nullptr");
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(pixelMapCrossThreadMutex_);

    napi_value result = nullptr;
    if (value == nullptr) {
        IMAGE_LOGE("attach value lock losed");
        napi_get_undefined(env, &result);
        return result;
    }
    AgainstTransferGC *data = reinterpret_cast<AgainstTransferGC*>(value);
    std::shared_ptr<PixelMap> attachPixelMap = std::move(data->pixelMap);
    delete data;
    if (attachPixelMap == nullptr) {
        IMAGE_LOGE("AttachPixelMapFunc attachPixelMap is nullptr");
        napi_get_undefined(env, &result);
        return result;
    }
    napi_value constructor = nullptr;
    napi_status status;

    if (PixelMapNapi::GetConstructor() == nullptr) {
        IMAGE_LOGI("PixelMapNapi::GetConstructor() is nullptr");
        napi_value exports = nullptr;
        napi_create_object(env, &exports);
        PixelMapNapi::Init(env, exports);
    }
    napi_value globalValue;
    napi_get_global(env, &globalValue);
    status = napi_get_named_property(env, globalValue, CLASS_NAME.c_str(), &constructor);
    if (!IMG_IS_OK(status)) {
        IMAGE_LOGI("napi_get_named_property failed requireNapi in");
        napi_value func;
        napi_get_named_property(env, globalValue, "requireNapi", &func);

        napi_value imageInfo;
        napi_create_string_utf8(env, "multimedia.image", NAPI_AUTO_LENGTH, &imageInfo);
        napi_value funcArgv[1] = { imageInfo };
        napi_value returnValue;
        napi_call_function(env, globalValue, func, 1, funcArgv, &returnValue);
        status = napi_get_named_property(env, globalValue, CLASS_NAME.c_str(), &constructor);
        IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("napi_get_named_property error"));
    }

    status = NewPixelNapiInstance(env, constructor, attachPixelMap, result);
    if (!IMG_IS_OK(status)) {
        IMAGE_LOGE("AttachPixelMapFunc napi_get_referencce_value failed");
    }
    return result;
}

napi_value PixelMapNapi::Constructor(napi_env env, napi_callback_info info)
{
    napi_value undefineVar = nullptr;
    napi_get_undefined(env, &undefineVar);

    napi_status status;
    napi_value thisVar = nullptr;
    napi_get_undefined(env, &thisVar);
    size_t argc = NEW_INSTANCE_ARGC;
    napi_value argv[NEW_INSTANCE_ARGC] = { 0 };
    IMAGE_LOGD("Constructor IN");
    status = napi_get_cb_info(env, info, &argc, argv, &thisVar, nullptr);
    IMG_NAPI_CHECK_RET(IMG_IS_READY(status, thisVar), undefineVar);
    uint64_t pixelMapId = 0;
    bool lossless = true;
    if (!IMG_IS_OK(napi_get_value_bigint_uint64(env, argv[0], &pixelMapId, &lossless))) {
        IMAGE_LOGE("Constructor napi_get_value_bigint_uint64 failed");
        return undefineVar;
    }
    std::unique_ptr<PixelMapNapi> pPixelMapNapi = std::make_unique<PixelMapNapi>();

    IMG_NAPI_CHECK_RET(IMG_NOT_NULL(pPixelMapNapi), undefineVar);

    pPixelMapNapi->env_ = env;
    if (PixelMapContainer::GetInstance().Find(pixelMapId)) {
        pPixelMapNapi->nativePixelMap_ = PixelMapContainer::GetInstance()[pixelMapId];
        IMAGE_LOGD("Constructor in napi_id:%{public}d, id:%{public}d",
            pPixelMapNapi->GetUniqueId(), pPixelMapNapi->nativePixelMap_->GetUniqueId());
    } else {
        IMAGE_LOGE("Constructor nativePixelMap is nullptr");
    }

    napi_coerce_to_native_binding_object(
        env, thisVar, DetachPixelMapFunc, AttachPixelMapFunc, pPixelMapNapi.get(), nullptr);

    if (pPixelMapNapi->nativePixelMap_ == nullptr) {
        status = napi_wrap_s(env, thisVar, reinterpret_cast<void*>(pPixelMapNapi.get()), PixelMapNapi::Destructor,
            nullptr, &PixelMapNapi::NAPI_TYPE_TAG, nullptr);
    } else {
        status = napi_wrap_enhance_s(env, thisVar, reinterpret_cast<void*>(pPixelMapNapi.get()),
            PixelMapNapi::Destructor, true, nullptr,
            static_cast<size_t>(pPixelMapNapi->nativePixelMap_->GetByteCount()), &PixelMapNapi::NAPI_TYPE_TAG, nullptr);
    }
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), undefineVar, IMAGE_LOGE("Failure wrapping js to native napi"));

    pPixelMapNapi.release();
    PixelMapContainer::GetInstance().Erase(pixelMapId);
    return thisVar;
}

void PixelMapNapi::Destructor(napi_env env, void *nativeObject, void *finalize)
{
    if (nativeObject != nullptr) {
        IMAGE_LOGD("Destructor pixelmapNapi");
        delete reinterpret_cast<PixelMapNapi*>(nativeObject);
        nativeObject = nullptr;
    }
}

static void BuildContextError(napi_env env, napi_ref &error, const std::string errMsg, const int32_t errCode,
    bool useDebugLog = false)
{
    if (useDebugLog) {
        IMAGE_LOGD("%{public}s", errMsg.c_str());
    } else {
        IMAGE_LOGE("%{public}s", errMsg.c_str());
    }
    napi_value tmpError;
    ImageNapiUtils::CreateErrorObj(env, tmpError, errCode, errMsg);
    napi_create_reference(env, tmpError, NUM_1, &(error));
}

// Create a pending error with error code as number type, if error is absent (nullptr).
// The error should be thrown at some later point after calling this function.
// Set withWhat to true to prepend the standardized What phrase of errCode to errMsg.
// DO NOT use in Exec functions in async threads.
static void CreatePendingErrorIfAbsent(napi_env env, napi_ref &error, const int32_t errCode, const std::string errMsg,
    bool withWhat = false)
{
    if (error != nullptr) {
        return;
    }
    const std::string message = withWhat ? BuildErrorMessage(errCode, errMsg) : errMsg;
    IMAGE_LOGE("errCode: %{public}d, errMsg: %{public}s", errCode, message.c_str());
    napi_value errorObj;
    ImageNapiUtils::CreateErrorObj(env, errorObj, errCode, message, true);
    napi_create_reference(env, errorObj, NUM_1, &error);
}

static bool IsValidUnwrapResult(napi_env env, napi_status status, PixelMapNapi* &instance, napi_ref &error)
{
    if (!IMG_IS_OK(status) || instance == nullptr) {
        CreatePendingErrorIfAbsent(env, error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to unwrap PixelMap instance. (" + std::to_string(status) + ")", true);
        return false;
    }
    if (instance->GetPixelNapiInner() == nullptr) {
        CreatePendingErrorIfAbsent(env, error, ERR_IMAGE_PIXELMAP_RELEASED, WHY_PIXELMAP_RELEASED, true);
    }
    if (!instance->GetPixelNapiEditable()) {
        CreatePendingErrorIfAbsent(env, error, ERR_IMAGE_PIXELMAP_CROSS_THREAD, WHY_PIXELMAP_CROSS_THREAD, true);
    }
    return error == nullptr;
}

static void EmptyResultEnhancedComplete(napi_env env, napi_status status, void* data)
{
    auto context = static_cast<PixelMapAsyncContext*>(data);
    if (context == nullptr) {
        context = new PixelMapAsyncContext();
        context->errCode = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        context->errMsg = "Internal error: The data is null.";
    }

    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    if (context->errCode != SUCCESS) {
        context->status = ERROR;
        CreatePendingErrorIfAbsent(env, context->error, context->errCode, context->errMsg, context->prependWhat);
    }

    CommonCallbackRoutine(env, context, result);
}

void PixelMapNapi::CreatePixelMapFromPixelsComplete(napi_env env, napi_status status, void* data)
{
    auto context = static_cast<PixelMapAsyncContext*>(data);
    if (context == nullptr) {
        context = new PixelMapAsyncContext();
        context->errCode = ERR_IMAGE_CREATE_PIXELMAP_FAILED;
        context->errMsg = "Internal error: The data is null.";
    }

    napi_value result = PixelMapNapi::CreatePixelMap(env, context->rPixelMap);
    if (context->errCode == SUCCESS && (result == nullptr || ImageNapiUtils::getType(env, result) == napi_undefined)) {
        context->errCode = ERR_IMAGE_CREATE_PIXELMAP_FAILED;
        context->errMsg = "Internal error: Failed to create NAPI instance.";
    }

    if (context->errCode != SUCCESS) {
        context->status = ERROR;
        CreatePendingErrorIfAbsent(env, context->error, context->errCode, context->errMsg);
    }

    CommonCallbackRoutine(env, context, result);
}

static void CreatePixelMapFromPixelsExec(napi_env env, void* data)
{
    if (data == nullptr) {
        IMAGE_LOGE("The data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);
    auto pixels = static_cast<uint8_t*>(context->colorsBuffer);

    if (ImageUtils::Is10Bit(context->opts.pixelFormat)) {
        context->errCode = ERR_IMAGE_UNSUPPORTED_DATA_FORMAT;
        context->errMsg = "10-bit pixel formats are not supported.";
        return;
    }

    auto [pixelMap, errCode] = PixelMap::CreateFromPixels(pixels, context->colorsBufferSize, context->opts);
    context->rPixelMap = std::move(pixelMap);

    if (errCode == ERR_IMAGE_INVALID_PARAMETER) {
        context->errCode = ERR_IMAGE_INVALID_PARAM;
        context->errMsg = "Invalid parameter: Invalid input values, "
            "or buffer size not matching the expected size for the given dimensions and pixel format.";
    } else if (errCode == ERR_IMAGE_DATA_ABNORMAL) {
        context->errCode = ERR_IMAGE_INVALID_PARAM;
        context->errMsg =
            "Invalid parameter: Input values are invalid or out of range causing internal configuration error.";
    } else if (errCode == ERR_IMAGE_MALLOC_ABNORMAL) {
        context->errCode = ERR_MEDIA_MEMORY_ALLOC_FAILED;
        context->errMsg =
            "Failed to allocate memory. Image size may be too large or the system may be out of memory.";
    } else if (errCode != SUCCESS || context->rPixelMap == nullptr) {
        context->errCode = ERR_IMAGE_CREATE_PIXELMAP_FAILED;
        context->errMsg = "Failed to create PixelMap from pixels data.";
    }
}

napi_value PixelMapNapi::CreatePixelMapFromPixels(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("CreatePixelMapFromPixels START");
    if (PixelMapNapi::GetConstructor() == nullptr) {
        napi_value exports = nullptr;
        napi_create_object(env, &exports);
        PixelMapNapi::Init(env, exports);
    }

    napi_value result = nullptr;
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_2] = {nullptr};
    size_t argc = NUM_2;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_CREATE_PIXELMAP_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")");
    }

    status = napi_get_arraybuffer_info(env, argv[NUM_0], &(context->colorsBuffer), &(context->colorsBufferSize));
    if (!IMG_IS_OK(status)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_INVALID_PARAM,
            "The 1st argument must be an ArrayBuffer. (" + std::to_string(status) + ")");
    } else if (!HoldArrayBufferReference(env, argv[NUM_0], *context)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_CREATE_PIXELMAP_FAILED,
            "Internal error: Failed to retain ArrayBuffer.");
    }

    if (!parseInitializationOptions(env, argv[NUM_1], &(context->opts))) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_INVALID_PARAM,
            "Failed to parse InitializationOptions. Ensure each attribute has valid type and value.");
    }

    napi_create_promise(env, &(context->deferred), &result);

    if (context->error == nullptr) {
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreatePixelMapFromPixels",
            CreatePixelMapFromPixelsExec, CreatePixelMapFromPixelsComplete, context, context->work);
        if (!IMG_IS_OK(status)) {
            CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_CREATE_PIXELMAP_FAILED,
                "Internal error: Failed to create async work. (" + std::to_string(status) + ")");
        }
    }

    if (context != nullptr && context->error != nullptr) {
        // Reject deferred if any error occurred
        context->status = ERROR;
        PixelMapAsyncContext* rawContext = context.release();
        CommonCallbackRoutine(env, rawContext, result);
    }

    return result;
}

napi_value PixelMapNapi::CreatePixelMapFromPixelsSync(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("CreatePixelMapFromPixelsSync START");
    if (PixelMapNapi::GetConstructor() == nullptr) {
        napi_value exports = nullptr;
        napi_create_object(env, &exports);
        PixelMapNapi::Init(env, exports);
    }

    napi_value result = nullptr;
    napi_value thisVar = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value argv[NUM_2] = {nullptr};
    size_t argc = NUM_2;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_CREATE_PIXELMAP_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")", true);
        return result;
    }

    status = napi_get_arraybuffer_info(env, argv[NUM_0], &(context->colorsBuffer), &(context->colorsBufferSize));
    if (!IMG_IS_OK(status)) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INVALID_PARAM,
            "The 1st argument must be an ArrayBuffer. (" + std::to_string(status) + ")", true);
        return result;
    }

    if (!parseInitializationOptions(env, argv[NUM_1], &(context->opts))) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INVALID_PARAM,
            "Failed to parse InitializationOptions. Ensure each attribute has valid type and value.", true);
        return result;
    }

    CreatePixelMapFromPixelsExec(env, static_cast<void*>(context.get()));
    if (context->errCode != SUCCESS) {
        ImageNapiUtils::ThrowExceptionError(env, context->errCode, context->errMsg, true);
        return result;
    }

    result = PixelMapNapi::CreatePixelMap(env, context->rPixelMap);
    if (result == nullptr || ImageNapiUtils::getType(env, result) == napi_undefined) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_CREATE_PIXELMAP_FAILED,
            "Internal error: Failed to create NAPI instance.", true);
    }
    
    return result;
}

static void CreateEmptyPixelMapExecSync(napi_env env, void* data)
{
    if (data == nullptr) {
        IMAGE_LOGE("The data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);

    if (context->opts.size.width <= 0 || context->opts.size.height <= 0) {
        context->errCode = ERR_IMAGE_INVALID_PARAM;
        context->errMsg = "Invalid image size: Width and height must be positive.";
        return;
    }

    if (ImageUtils::Is10Bit(context->opts.pixelFormat)) {
        context->opts.useDMA = true;
    }
    context->rPixelMap = PixelMap::Create(context->opts);

    if (context->rPixelMap == nullptr) {
        context->errCode = ERR_MEDIA_MEMORY_ALLOC_FAILED;
        context->errMsg =
            "Failed to allocate memory. Image size may be too large or the system may be out of memory.";
    }
}

napi_value PixelMapNapi::CreateEmptyPixelMap(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("CreateEmptyPixelMap START");
    if (PixelMapNapi::GetConstructor() == nullptr) {
        napi_value exports = nullptr;
        napi_create_object(env, &exports);
        PixelMapNapi::Init(env, exports);
    }

    napi_value result = nullptr;
    napi_value thisVar = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value argv[NUM_1] = {nullptr};
    size_t argc = NUM_1;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_CREATE_PIXELMAP_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")", true);
        return result;
    }

    if (!parseInitializationOptions(env, argv[NUM_0], &(context->opts))) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INVALID_PARAM,
            "Failed to parse InitializationOptions. Ensure each attribute has valid type and value.", true);
        return result;
    }

    CreateEmptyPixelMapExecSync(env, static_cast<void*>(context.get()));
    if (context->errCode != SUCCESS) {
        ImageNapiUtils::ThrowExceptionError(env, context->errCode, context->errMsg, true);
        return result;
    }

    result = PixelMapNapi::CreatePixelMap(env, context->rPixelMap);
    if (result == nullptr || ImageNapiUtils::getType(env, result) == napi_undefined) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_CREATE_PIXELMAP_FAILED,
            "Internal error: Failed to create NAPI instance.", true);
    }
    
    return result;
}

static void ReadAllPixelsToBufferExec(napi_env env, void* data)
{
    if (data == nullptr) {
        IMAGE_LOGE("The data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);
    if (context->rPixelMap == nullptr) {
        context->errCode = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        context->errMsg = "Internal error: The PixelMap instance is null.";
        return;
    }

    context->status =
        context->rPixelMap->ReadPixels(context->colorsBufferSize, static_cast<uint8_t*>(context->colorsBuffer));
    
    if (context->status == ERR_IMAGE_INVALID_PARAMETER) {
        context->errCode = ERR_IMAGE_INVALID_PARAM;
        context->errMsg =
            "Invalid parameter: Buffer size is too small. It must match the PixelMap's total byte count.";
    } else if (context->status == ERR_IMAGE_READ_PIXELMAP_FAILED) {
        context->errCode = ERR_MEDIA_MEMORY_COPY_FAILED;
        context->errMsg = "Failed to copy the pixel data.";
    } else if (context->status != SUCCESS) {
        context->errCode = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        context->errMsg = "Failed to read the pixel data. (" + std::to_string(context->status) + ")";
    }
}

napi_value PixelMapNapi::ReadAllPixelsToBuffer(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("ReadAllPixelsToBuffer START");
    napi_value result = nullptr;
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_1] = {nullptr};
    size_t argc = NUM_1;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")");
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        context->rPixelMap = context->nConstructor->nativePixelMap_;
    }
    
    status = napi_get_arraybuffer_info(env, argv[NUM_0], &(context->colorsBuffer), &(context->colorsBufferSize));
    if (!IMG_IS_OK(status)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_INVALID_PARAM,
            "The 1st argument must be an ArrayBuffer. (" + std::to_string(status) + ")");
    } else if (!HoldArrayBufferReference(env, argv[NUM_0], *context)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retain ArrayBuffer.");
    }

    napi_create_promise(env, &(context->deferred), &result);

    if (context->error == nullptr) {
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ReadAllPixelsToBuffer",
            ReadAllPixelsToBufferExec, EmptyResultEnhancedComplete, context, context->work);
        if (!IMG_IS_OK(status)) {
            CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
                "Internal error: Failed to create async work. (" + std::to_string(status) + ")");
        }
    }

    if (context != nullptr && context->error != nullptr) {
        // Reject deferred if any error occurred
        context->status = ERROR;
        PixelMapAsyncContext* rawContext = context.release();
        CommonCallbackRoutine(env, rawContext, result);
    }

    return result;
}

napi_value PixelMapNapi::ReadAllPixelsToBufferSync(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("ReadAllPixelsToBufferSync START");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_1] = {nullptr};
    size_t argc = NUM_1;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")", true);
        return result;
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (!IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        ImageNapiUtils::Throw(env, context->error);
        return result;
    }
    context->rPixelMap = context->nConstructor->nativePixelMap_;

    status = napi_get_arraybuffer_info(env, argv[NUM_0], &(context->colorsBuffer), &(context->colorsBufferSize));
    if (!IMG_IS_OK(status)) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INVALID_PARAM,
            "The 1st argument must be an ArrayBuffer. (" + std::to_string(status) + ")", true);
        return result;
    }
    
    ReadAllPixelsToBufferExec(env, static_cast<void*>(context.get()));
    if (context->errCode != SUCCESS) {
        ImageNapiUtils::ThrowExceptionError(env, context->errCode, context->errMsg, true);
    }
    
    return result;
}

static void ReadPixelsToAreaExec(napi_env env, void* data)
{
    if (data == nullptr) {
        IMAGE_LOGE("The data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);
    if (context->rPixelMap == nullptr) {
        context->errCode = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        context->errMsg = "Internal error: The PixelMap instance is null.";
        return;
    }

    PositionArea area = context->area;
    context->status = context->rPixelMap->ReadPixels(
        area.size, area.offset, area.stride, area.region, static_cast<uint8_t*>(area.pixels));

    if (context->status == ERR_IMAGE_INVALID_PARAMETER) {
        context->errCode = ERR_IMAGE_INVALID_PARAM;
        context->errMsg = "Invalid parameter. Ensure the offset, stride, and region are within range.";
    } else if (context->status == ERR_IMAGE_READ_PIXELMAP_FAILED) {
        context->errCode = ERR_MEDIA_MEMORY_COPY_FAILED;
        context->errMsg = "Failed to copy the area pixel data.";
    } else if (context->status != SUCCESS) {
        context->errCode = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        context->errMsg = "Failed to read the area pixel data. (" + std::to_string(context->status) + ")";
    }
}

napi_value PixelMapNapi::ReadPixelsToArea(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("ReadPixelsToArea START");
    napi_value result = nullptr;
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_1] = {nullptr};
    size_t argc = NUM_1;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")");
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        context->rPixelMap = context->nConstructor->nativePixelMap_;
    }
    
    if (!ParseAndRetainPositionArea(env, argv[NUM_0], *context)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_INVALID_PARAM,
            "Failed to parse PositionArea. Ensure the pixels buffer, offset, stride, and region are valid.");
    }

    napi_create_promise(env, &(context->deferred), &result);

    if (context->error == nullptr) {
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ReadPixelsToArea",
            ReadPixelsToAreaExec, EmptyResultEnhancedComplete, context, context->work);
        if (!IMG_IS_OK(status)) {
            CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
                "Internal error: Failed to create async work. (" + std::to_string(status) + ")");
        }
    }

    if (context != nullptr && context->error != nullptr) {
        // Reject deferred if any error occurred
        context->status = ERROR;
        PixelMapAsyncContext* rawContext = context.release();
        CommonCallbackRoutine(env, rawContext, result);
    }

    return result;
}

napi_value PixelMapNapi::ReadPixelsToAreaSync(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("ReadPixelsToAreaSync START");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_1] = {nullptr};
    size_t argc = NUM_1;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")", true);
        return result;
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (!IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        ImageNapiUtils::Throw(env, context->error);
        return result;
    }
    context->rPixelMap = context->nConstructor->nativePixelMap_;

    if (!parsePositionArea(env, argv[NUM_0], &(context->area))) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INVALID_PARAM,
            "Failed to parse PositionArea. Ensure the pixels buffer, offset, stride, and region are valid.", true);
        return result;
    }
    
    ReadPixelsToAreaExec(env, static_cast<void*>(context.get()));
    if (context->errCode != SUCCESS) {
        ImageNapiUtils::ThrowExceptionError(env, context->errCode, context->errMsg, true);
    }
    
    return result;
}

static bool IsSupportedWriteSourceFormat(PixelFormat format)
{
    return format == PixelFormat::BGRA_8888 ||
           format == PixelFormat::RGBA_8888 ||
           format == PixelFormat::RGB_888 ||
           format == PixelFormat::RGB_565 ||
           format == PixelFormat::RGBA_F16;
}

// Throw a BusinessError to JS and record the external error code and message in hilog,
// so that the log can be matched with the BusinessError caught by the application.
// Set withWhat to true to prepend the standardized What phrase of errCode to errMsg.
static void ThrowExceptionErrorWithLog(napi_env env, const int32_t errCode, const std::string &errMsg,
    bool withWhat = false)
{
    const std::string message = withWhat ? BuildErrorMessage(errCode, errMsg) : errMsg;
    IMAGE_LOGE("errCode: %{public}d, errMsg: %{public}s", errCode, message.c_str());
    ImageNapiUtils::ThrowExceptionError(env, errCode, message, true);
}

static void ParseSourcePixelFormat(napi_env env, napi_value arg, PixelMapAsyncContext &context)
{
    napi_valuetype type = ImageNapiUtils::getType(env, arg);
    if (type == napi_undefined || type == napi_null) {
        return;
    }
    int32_t value = 0;
    napi_status status = napi_get_value_int32(env, arg, &value);
    if (!IMG_IS_OK(status)) {
        CreatePendingErrorIfAbsent(env, context.error, ERR_IMAGE_INVALID_PARAM,
            "The 2nd argument must be a PixelMapFormat. (" + std::to_string(status) + ")", true);
        return;
    }
    PixelFormat fmt = static_cast<PixelFormat>(value);
    if (!IsSupportedWriteSourceFormat(fmt)) {
        CreatePendingErrorIfAbsent(env, context.error, ERR_IMAGE_INVALID_PARAM,
            "The source pixel format is not supported.", true);
        return;
    }
    context.sourcePixelFormat = fmt;
    context.hasSourcePixelFormat = true;
}

static void WriteAllPixelsFromBufferExec(napi_env env, void* data)
{
    if (data == nullptr) {
        IMAGE_LOGE("The data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);
    context->prependWhat = true;
    if (context->wPixelMap == nullptr) {
        context->errCode = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        context->errMsg = "Internal error: The PixelMap instance is null.";
        return;
    }

    context->status = context->hasSourcePixelFormat
        ? context->wPixelMap->WritePixels(static_cast<uint8_t*>(context->colorsBuffer), context->colorsBufferSize,
            context->sourcePixelFormat)
        : context->wPixelMap->WritePixels(static_cast<uint8_t*>(context->colorsBuffer), context->colorsBufferSize);
    
    if (context->status == ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY) {
        context->errCode = ERR_MEDIA_UNSUPPORT_OPERATION;
        context->errMsg = "The PixelMap is not editable or is locked by the C API OH_PixelmapNative_AccessPixels().";
    } else if (context->status == ERR_IMAGE_INVALID_PARAMETER) {
        context->errCode = ERR_IMAGE_INVALID_PARAM;
        context->errMsg = "Buffer size is too small. It must match the PixelMap's total byte count.";
    } else if (context->status == ERR_IMAGE_COLOR_CONVERT) {
        context->errCode = ERR_IMAGE_UNSUPPORTED_CONVERSION;
        context->errMsg = "Conversion from the source pixel format " +
            std::to_string(static_cast<int32_t>(context->sourcePixelFormat)) +
            " to the PixelMap pixel format " +
            std::to_string(static_cast<int32_t>(context->wPixelMap->GetPixelFormat())) + " is not supported.";
    } else if (context->status == ERR_IMAGE_WRITE_PIXELMAP_FAILED) {
        context->errCode = ERR_MEDIA_MEMORY_COPY_FAILED;
        context->errMsg = "Failed to copy or convert the pixel data.";
    } else if (context->status != SUCCESS) {
        context->errCode = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        context->errMsg = "Failed to write the pixel data. (" + std::to_string(context->status) + ")";
    }
}

napi_value PixelMapNapi::WriteAllPixelsFromBuffer(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("WriteAllPixelsFromBuffer START");
    napi_value result = nullptr;
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_2] = {nullptr};
    size_t argc = NUM_2;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")", true);
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        context->wPixelMap = context->nConstructor->nativePixelMap_;
    }
    
    status = napi_get_arraybuffer_info(env, argv[NUM_0], &(context->colorsBuffer), &(context->colorsBufferSize));
    if (!IMG_IS_OK(status)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_INVALID_PARAM,
            "The 1st argument must be an ArrayBuffer. (" + std::to_string(status) + ")", true);
    } else if (!HoldArrayBufferReference(env, argv[NUM_0], *context)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retain ArrayBuffer.", true);
    }

    if (argc >= NUM_2 && context->error == nullptr) {
        ParseSourcePixelFormat(env, argv[NUM_1], *context);
    }

    napi_create_promise(env, &(context->deferred), &result);

    if (context->error == nullptr) {
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "WriteAllPixelsFromBuffer",
            WriteAllPixelsFromBufferExec, EmptyResultEnhancedComplete, context, context->work);
        if (!IMG_IS_OK(status)) {
            CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
                "Internal error: Failed to create async work. (" + std::to_string(status) + ")", true);
        }
    }

    if (context != nullptr && context->error != nullptr) {
        // Reject deferred if any error occurred
        context->status = ERROR;
        PixelMapAsyncContext* rawContext = context.release();
        CommonCallbackRoutine(env, rawContext, result);
    }

    return result;
}

napi_value PixelMapNapi::WriteAllPixelsFromBufferSync(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("WriteAllPixelsFromBufferSync START");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_2] = {nullptr};
    size_t argc = NUM_2;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        ThrowExceptionErrorWithLog(env, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")", true);
        return result;
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (!IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        ImageNapiUtils::Throw(env, context->error);
        return result;
    }
    context->wPixelMap = context->nConstructor->nativePixelMap_;

    status = napi_get_arraybuffer_info(env, argv[NUM_0], &(context->colorsBuffer), &(context->colorsBufferSize));
    if (!IMG_IS_OK(status)) {
        ThrowExceptionErrorWithLog(env, ERR_IMAGE_INVALID_PARAM,
            "The 1st argument must be an ArrayBuffer. (" + std::to_string(status) + ")", true);
        return result;
    }

    if (argc >= NUM_2) {
        ParseSourcePixelFormat(env, argv[NUM_1], *context);
        if (context->error != nullptr) {
            ImageNapiUtils::Throw(env, context->error);
            return result;
        }
    }
    
    WriteAllPixelsFromBufferExec(env, static_cast<void*>(context.get()));
    if (context->errCode != SUCCESS) {
        ThrowExceptionErrorWithLog(env, context->errCode, context->errMsg, context->prependWhat);
    }
    
    return result;
}

static void WritePixelsFromAreaExec(napi_env env, void* data)
{
    if (data == nullptr) {
        IMAGE_LOGE("The data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);
    context->prependWhat = true;
    if (context->wPixelMap == nullptr) {
        context->errCode = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        context->errMsg = "Internal error: The PixelMap instance is null.";
        return;
    }

    PositionArea area = context->area;
    if (context->hasSourcePixelFormat) {
        RWPixelsOptions opts{
            static_cast<const uint8_t*>(area.pixels), static_cast<uint64_t>(area.size),
            area.offset, area.stride, area.region, context->sourcePixelFormat
        };
        context->status = context->wPixelMap->WritePixelsWithSourceFormat(opts);
    } else {
        context->status = context->wPixelMap->WritePixels(
            static_cast<uint8_t*>(area.pixels), area.size, area.offset, area.stride, area.region);
    }

    if (context->status == ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY) {
        context->errCode = ERR_MEDIA_UNSUPPORT_OPERATION;
        context->errMsg = "The PixelMap is not editable or is locked by the C API OH_PixelmapNative_AccessPixels().";
    } else if (context->status == ERR_IMAGE_INVALID_PARAMETER) {
        context->errCode = ERR_IMAGE_INVALID_PARAM;
        context->errMsg = "Ensure the offset, stride, and region are within range.";
    } else if (context->status == ERR_IMAGE_COLOR_CONVERT) {
        context->errCode = ERR_IMAGE_UNSUPPORTED_CONVERSION;
        context->errMsg = "Conversion from the source pixel format " +
            std::to_string(static_cast<int32_t>(context->sourcePixelFormat)) +
            " to the PixelMap pixel format " +
            std::to_string(static_cast<int32_t>(context->wPixelMap->GetPixelFormat())) + " is not supported.";
    } else if (context->status == ERR_IMAGE_WRITE_PIXELMAP_FAILED) {
        context->errCode = ERR_MEDIA_MEMORY_COPY_FAILED;
        context->errMsg = "Failed to copy or convert the area pixel data.";
    } else if (context->status != SUCCESS) {
        context->errCode = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        context->errMsg = "Failed to write the area pixel data. (" + std::to_string(context->status) + ")";
    }
}

napi_value PixelMapNapi::WritePixelsFromArea(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("WritePixelsFromArea START");
    napi_value result = nullptr;
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_2] = {nullptr};
    size_t argc = NUM_2;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")", true);
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        context->wPixelMap = context->nConstructor->nativePixelMap_;
    }
    
    if (!ParseAndRetainPositionArea(env, argv[NUM_0], *context)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_INVALID_PARAM,
            "Failed to parse PositionArea. Ensure the pixels buffer, offset, stride, and region are valid.", true);
    }

    if (argc >= NUM_2 && context->error == nullptr) {
        ParseSourcePixelFormat(env, argv[NUM_1], *context);
    }

    napi_create_promise(env, &(context->deferred), &result);

    if (context->error == nullptr) {
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "WritePixelsFromArea",
            WritePixelsFromAreaExec, EmptyResultEnhancedComplete, context, context->work);
        if (!IMG_IS_OK(status)) {
            CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
                "Internal error: Failed to create async work. (" + std::to_string(status) + ")", true);
        }
    }

    if (context != nullptr && context->error != nullptr) {
        // Reject deferred if any error occurred
        context->status = ERROR;
        PixelMapAsyncContext* rawContext = context.release();
        CommonCallbackRoutine(env, rawContext, result);
    }

    return result;
}

napi_value PixelMapNapi::WritePixelsFromAreaSync(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("WritePixelsFromAreaSync START");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_2] = {nullptr};
    size_t argc = NUM_2;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        ThrowExceptionErrorWithLog(env, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")", true);
        return result;
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (!IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        ImageNapiUtils::Throw(env, context->error);
        return result;
    }
    context->wPixelMap = context->nConstructor->nativePixelMap_;

    if (!parsePositionArea(env, argv[NUM_0], &(context->area))) {
        ThrowExceptionErrorWithLog(env, ERR_IMAGE_INVALID_PARAM,
            "Failed to parse PositionArea. Ensure the pixels buffer, offset, stride, and region are valid.", true);
        return result;
    }

    if (argc >= NUM_2) {
        ParseSourcePixelFormat(env, argv[NUM_1], *context);
        if (context->error != nullptr) {
            ImageNapiUtils::Throw(env, context->error);
            return result;
        }
    }
    
    WritePixelsFromAreaExec(env, static_cast<void*>(context.get()));
    if (context->errCode != SUCCESS) {
        ThrowExceptionErrorWithLog(env, context->errCode, context->errMsg, context->prependWhat);
    }
    
    return result;
}

static void ExtractAlphaPixelMapComplete(napi_env env, napi_status status, void* data)
{
    auto context = static_cast<PixelMapAsyncContext*>(data);
    if (context == nullptr) {
        context = new PixelMapAsyncContext();
        context->errCode = ERR_IMAGE_CREATE_PIXELMAP_FAILED;
        context->errMsg = "Internal error: The data is null.";
    }

    napi_value result = PixelMapNapi::CreatePixelMap(env, context->alphaMap);
    if (context->errCode == SUCCESS && (result == nullptr || ImageNapiUtils::getType(env, result) == napi_undefined)) {
        context->errCode = ERR_IMAGE_CREATE_PIXELMAP_FAILED;
        context->errMsg = "Internal error: Failed to create NAPI instance.";
    }

    if (context->errCode != SUCCESS) {
        context->status = ERROR;
        CreatePendingErrorIfAbsent(env, context->error, context->errCode, context->errMsg);
    }

    CommonCallbackRoutine(env, context, result);
}

static void ExtractAlphaPixelMapExec(napi_env env, void* data)
{
    if (data == nullptr) {
        IMAGE_LOGE("The data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);
    InitializationOptions options;
    options.pixelFormat = context->rPixelMap->GetPixelFormat() == PixelFormat::ALPHA_F16 ?
        PixelFormat::ALPHA_F16 : PixelFormat::ALPHA_U8;
    Rect region;
    int32_t errCode = SUCCESS;

    context->alphaMap = PixelMap::Create(*(context->rPixelMap), region, options, errCode);
    
    if (errCode == IMAGE_RESULT_FORMAT_CONVERT_FAILED) {
        context->errCode = ERR_MEDIA_DATA_CONVERSION_FAILED;
        context->errMsg = "Failed to convert the pixels: Pixel data may be corrupted.";
    } else if (errCode == ERR_IMAGE_DECODE_FAILED) {
        context->errCode = ERR_MEDIA_DATA_CONVERSION_FAILED;
        context->errMsg = "Failed to convert the pixels: YUV formats are not supported.";
    } else if (errCode != SUCCESS || context->alphaMap == nullptr) {
        context->errCode = ERR_IMAGE_CREATE_PIXELMAP_FAILED;
        context->errMsg = "Failed to extract the alpha channel. (" + std::to_string(errCode) + ")";
    }
}

napi_value PixelMapNapi::ExtractAlphaPixelMap(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("ExtractAlphaPixelMap START");
    napi_value result = nullptr;
    napi_value thisVar = nullptr;
    napi_status status;
    size_t argc = NUM_0;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, nullptr, thisVar);
    if (!IMG_IS_OK(status)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")");
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        context->rPixelMap = context->nConstructor->nativePixelMap_;
    }

    napi_create_promise(env, &(context->deferred), &result);

    if (context->error == nullptr) {
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ExtractAlphaPixelMap",
            ExtractAlphaPixelMapExec, ExtractAlphaPixelMapComplete, context, context->work);
        if (!IMG_IS_OK(status)) {
            CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
                "Internal error: Failed to create async work. (" + std::to_string(status) + ")");
        }
    }

    if (context != nullptr && context->error != nullptr) {
        // Reject deferred if any error occurred
        context->status = ERROR;
        PixelMapAsyncContext* rawContext = context.release();
        CommonCallbackRoutine(env, rawContext, result);
    }

    return result;
}

napi_value PixelMapNapi::ExtractAlphaPixelMapSync(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("ExtractAlphaPixelMapSync START");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_value thisVar = nullptr;
    napi_status status;
    size_t argc = NUM_0;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, nullptr, thisVar);
    if (!IMG_IS_OK(status)) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")", true);
        return result;
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (!IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        ImageNapiUtils::Throw(env, context->error);
        return result;
    }
    context->rPixelMap = context->nConstructor->nativePixelMap_;

    ExtractAlphaPixelMapExec(env, static_cast<void*>(context.get()));
    if (context->errCode != SUCCESS) {
        ImageNapiUtils::ThrowExceptionError(env, context->errCode, context->errMsg, true);
        return result;
    }

    result = PixelMapNapi::CreatePixelMap(env, context->alphaMap);
    if (result == nullptr || ImageNapiUtils::getType(env, result) == napi_undefined) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_CREATE_PIXELMAP_FAILED,
            "Internal error: Failed to create NAPI instance.", true);
    }
    
    return result;
}

static void SetOpacityExec(napi_env env, void* data)
{
    if (data == nullptr) {
        IMAGE_LOGE("The data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);
    if (context->rPixelMap == nullptr) {
        context->errCode = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        context->errMsg = "Internal error: The PixelMap instance is null.";
        return;
    }

    float opacity = 0.0f;
    if (!ImageNapiUtils::ConvertDoubleToFloat(context->alpha, &opacity)) {
        context->status = ERR_IMAGE_INVALID_PARAMETER;
        context->errCode = ERR_IMAGE_INVALID_PARAM;
        context->errMsg = "Invalid parameter: Opacity must be a finite value in the float range.";
        return;
    }
    context->status = context->rPixelMap->SetAlpha(opacity);
    if (context->status == ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY) {
        context->errCode = ERR_MEDIA_UNSUPPORT_OPERATION;
        context->errMsg = "The PixelMap is locked. Release the lock before modifying the PixelMap.";
    } else if (context->status == ERR_IMAGE_INVALID_PARAMETER) {
        context->errCode = ERR_IMAGE_INVALID_PARAM;
        context->errMsg = "The specified opacity value is out of range.";
    } else if (context->status == ERR_IMAGE_DATA_UNSUPPORT) {
        context->errCode = ERR_IMAGE_UNSUPPORTED_DATA_FORMAT;
        context->errMsg = "The current alpha type is not supported.";
    } else if (context->status != SUCCESS) {
        context->errCode = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        context->errMsg = "Failed to set the opacity. (" + std::to_string(context->status) + ")";
    }
}

napi_value PixelMapNapi::SetOpacity(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("SetOpacity START");
    napi_value result = nullptr;
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_1] = {nullptr};
    size_t argc = NUM_1;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")");
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        context->rPixelMap = context->nConstructor->nativePixelMap_;
    }

    if (!IMG_IS_OK(napi_get_value_double(env, argv[NUM_0], &(context->alpha)))) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: The 1st argument must be a number.");
    }

    napi_create_promise(env, &(context->deferred), &result);

    if (context->error == nullptr) {
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "SetOpacity",
            SetOpacityExec, EmptyResultEnhancedComplete, context, context->work);
        if (!IMG_IS_OK(status)) {
            CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
                "Internal error: Failed to create async work. (" + std::to_string(status) + ")");
        }
    }

    if (context != nullptr && context->error != nullptr) {
        // Reject deferred if any error occurred
        context->status = ERROR;
        PixelMapAsyncContext* rawContext = context.release();
        CommonCallbackRoutine(env, rawContext, result);
    }

    return result;
}

napi_value PixelMapNapi::SetOpacitySync(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("SetOpacitySync START");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_1] = {nullptr};
    size_t argc = NUM_1;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")", true);
        return result;
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (!IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        ImageNapiUtils::Throw(env, context->error);
        return result;
    }
    context->rPixelMap = context->nConstructor->nativePixelMap_;

    if (!IMG_IS_OK(napi_get_value_double(env, argv[NUM_0], &(context->alpha)))) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: The 1st argument must be a number.", true);
        return result;
    }

    SetOpacityExec(env, static_cast<void*>(context.get()));
    if (context->errCode != SUCCESS) {
        ImageNapiUtils::ThrowExceptionError(env, context->errCode, context->errMsg, true);
    }
    
    return result;
}

static void HandleAffineTransformReturnStatus(uint32_t status, int32_t &errCode, std::string &errMsg,
    std::string transformType)
{
    if (status == ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY) {
        errCode = ERR_MEDIA_UNSUPPORT_OPERATION;
        errMsg = "The PixelMap is locked. Release the lock before modifying the PixelMap.";
    } else if (status == ERR_IMAGE_MALLOC_ABNORMAL) {
        errCode = ERR_MEDIA_MEMORY_ALLOC_FAILED;
        errMsg =
            "Failed to allocate memory. The resulting image size may be too large or the system may be out of memory.";
    } else if (status == ERR_IMAGE_INVALID_PARAMETER) {
        errCode = ERR_IMAGE_INVALID_PARAM;
        errMsg = "Invalid parameter. Ensure the input values are within valid range.";
    } else if (status != SUCCESS) {
        errCode = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        errMsg = "Failed to " + transformType + " the PixelMap. (" + std::to_string(status) + ")";
    }
}

static void ApplyScaleExec(napi_env env, void* data)
{
    if (data == nullptr) {
        IMAGE_LOGE("The data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);
    if (context->rPixelMap == nullptr) {
        context->errCode = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        context->errMsg = "Internal error: The PixelMap instance is null.";
        return;
    }

    float scaleX = 0.0f;
    float scaleY = 0.0f;
    if (!ImageNapiUtils::ConvertDoubleToFloat(context->xArg, &scaleX) ||
        !ImageNapiUtils::ConvertDoubleToFloat(context->yArg, &scaleY)) {
        context->status = ERR_IMAGE_INVALID_PARAMETER;
        context->errCode = ERR_IMAGE_INVALID_PARAM;
        context->errMsg = "Invalid parameter: Scale factors must be finite values in the float range.";
        return;
    }
    context->status = context->rPixelMap->Scale(scaleX, scaleY, context->antiAliasing);
    HandleAffineTransformReturnStatus(context->status, context->errCode, context->errMsg, "scale");
}

napi_value PixelMapNapi::ApplyScale(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("ApplyScale START");
    napi_value result = nullptr;
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_3] = {nullptr};
    size_t argc = NUM_3;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")");
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        context->rPixelMap = context->nConstructor->nativePixelMap_;
    }

    if (!IMG_IS_OK(napi_get_value_double(env, argv[NUM_0], &(context->xArg)))) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: The 1st argument must be a number.");
    }
    if (!IMG_IS_OK(napi_get_value_double(env, argv[NUM_1], &(context->yArg)))) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: The 2nd argument must be a number.");
    }
    int32_t antiAliasing = 0;
    if (argc == NUM_3 && !IMG_IS_OK(napi_get_value_int32(env, argv[NUM_2], &antiAliasing))) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: The 3rd argument must be a number.");
    }
    context->antiAliasing = ParsePublicAntiAliasingOption(antiAliasing);

    napi_create_promise(env, &(context->deferred), &result);

    if (context->error == nullptr) {
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ApplyScale",
            ApplyScaleExec, EmptyResultEnhancedComplete, context, context->work);
        if (!IMG_IS_OK(status)) {
            CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
                "Internal error: Failed to create async work. (" + std::to_string(status) + ")");
        }
    }

    if (context != nullptr && context->error != nullptr) {
        // Reject deferred if any error occurred
        context->status = ERROR;
        PixelMapAsyncContext* rawContext = context.release();
        CommonCallbackRoutine(env, rawContext, result);
    }

    return result;
}

napi_value PixelMapNapi::ApplyScaleSync(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("ApplyScaleSync START");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_3] = {nullptr};
    size_t argc = NUM_3;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")", true);
        return result;
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (!IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        ImageNapiUtils::Throw(env, context->error);
        return result;
    }
    context->rPixelMap = context->nConstructor->nativePixelMap_;

    if (!IMG_IS_OK(napi_get_value_double(env, argv[NUM_0], &(context->xArg)))) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: The 1st argument must be a number.", true);
        return result;
    }
    if (!IMG_IS_OK(napi_get_value_double(env, argv[NUM_1], &(context->yArg)))) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: The 2nd argument must be a number.", true);
        return result;
    }
    int32_t antiAliasing = 0;
    if (argc == NUM_3 && !IMG_IS_OK(napi_get_value_int32(env, argv[NUM_2], &antiAliasing))) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: The 3rd argument must be a number.", true);
        return result;
    }
    context->antiAliasing = ParsePublicAntiAliasingOption(antiAliasing);
    
    ApplyScaleExec(env, static_cast<void*>(context.get()));
    if (context->errCode != SUCCESS) {
        ImageNapiUtils::ThrowExceptionError(env, context->errCode, context->errMsg, true);
    }
    
    return result;
}

static void ApplyTranslateExec(napi_env env, void* data)
{
    if (data == nullptr) {
        IMAGE_LOGE("The data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);
    if (context->rPixelMap == nullptr) {
        context->errCode = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        context->errMsg = "Internal error: The PixelMap instance is null.";
        return;
    }

    float translateX = 0.0f;
    float translateY = 0.0f;
    if (!ImageNapiUtils::ConvertDoubleToFloat(context->xArg, &translateX) ||
        !ImageNapiUtils::ConvertDoubleToFloat(context->yArg, &translateY)) {
        context->status = ERR_IMAGE_INVALID_PARAMETER;
        context->errCode = ERR_IMAGE_INVALID_PARAM;
        context->errMsg = "Invalid parameter: Translation values must be finite values in the float range.";
        return;
    }
    context->status = context->rPixelMap->Translate(translateX, translateY);
    HandleAffineTransformReturnStatus(context->status, context->errCode, context->errMsg, "translate");
}

napi_value PixelMapNapi::ApplyTranslate(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("ApplyTranslate START");
    napi_value result = nullptr;
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_2] = {nullptr};
    size_t argc = NUM_2;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")");
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        context->rPixelMap = context->nConstructor->nativePixelMap_;
    }

    if (!IMG_IS_OK(napi_get_value_double(env, argv[NUM_0], &(context->xArg)))) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: The 1st argument must be a number.");
    }
    if (!IMG_IS_OK(napi_get_value_double(env, argv[NUM_1], &(context->yArg)))) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: The 2nd argument must be a number.");
    }

    napi_create_promise(env, &(context->deferred), &result);

    if (context->error == nullptr) {
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ApplyTranslate",
            ApplyTranslateExec, EmptyResultEnhancedComplete, context, context->work);
        if (!IMG_IS_OK(status)) {
            CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
                "Internal error: Failed to create async work. (" + std::to_string(status) + ")");
        }
    }

    if (context != nullptr && context->error != nullptr) {
        // Reject deferred if any error occurred
        context->status = ERROR;
        PixelMapAsyncContext* rawContext = context.release();
        CommonCallbackRoutine(env, rawContext, result);
    }

    return result;
}

napi_value PixelMapNapi::ApplyTranslateSync(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("ApplyTranslateSync START");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_2] = {nullptr};
    size_t argc = NUM_2;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")", true);
        return result;
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (!IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        ImageNapiUtils::Throw(env, context->error);
        return result;
    }
    context->rPixelMap = context->nConstructor->nativePixelMap_;

    if (!IMG_IS_OK(napi_get_value_double(env, argv[NUM_0], &(context->xArg)))) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: The 1st argument must be a number.", true);
        return result;
    }
    if (!IMG_IS_OK(napi_get_value_double(env, argv[NUM_1], &(context->yArg)))) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: The 2nd argument must be a number.", true);
        return result;
    }
    
    ApplyTranslateExec(env, static_cast<void*>(context.get()));
    if (context->errCode != SUCCESS) {
        ImageNapiUtils::ThrowExceptionError(env, context->errCode, context->errMsg, true);
    }
    
    return result;
}

static void ApplyCropExec(napi_env env, void* data)
{
    if (data == nullptr) {
        IMAGE_LOGE("The data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);
    if (context->rPixelMap == nullptr) {
        context->errCode = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        context->errMsg = "Internal error: The PixelMap instance is null.";
        return;
    }

    context->status = context->rPixelMap->Crop(context->area.region);

    if (context->status == ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY) {
        context->errCode = ERR_MEDIA_UNSUPPORT_OPERATION;
        context->errMsg = "The PixelMap is locked. Release the lock before modifying the PixelMap.";
    } else if (context->status == ERR_IMAGE_INVALID_PARAMETER) {
        context->errCode = ERR_MEDIA_INVALID_REGION;
        context->errMsg = "The specified region is invalid or out of range.";
    } else if (context->status == ERR_IMAGE_MALLOC_ABNORMAL) {
        context->errCode = ERR_MEDIA_MEMORY_ALLOC_FAILED;
        context->errMsg = "Failed to allocate memory. The system may be out of memory.";
    } else if (context->status != SUCCESS) {
        context->errCode = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        context->errMsg = "Failed to crop the PixelMap. (" + std::to_string(context->status) + ")";
    }
}

napi_value PixelMapNapi::ApplyCrop(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("ApplyCrop START");
    napi_value result = nullptr;
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_1] = {nullptr};
    size_t argc = NUM_1;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")");
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        context->rPixelMap = context->nConstructor->nativePixelMap_;
    }
    
    if (!parseRegion(env, argv[NUM_0], &(context->area.region), true)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_MEDIA_INVALID_REGION,
            "The specified region is invalid. Ensure all attributes are valid integers within the PixelMap bounds.");
    }

    napi_create_promise(env, &(context->deferred), &result);

    if (context->error == nullptr) {
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ApplyCrop",
            ApplyCropExec, EmptyResultEnhancedComplete, context, context->work);
        if (!IMG_IS_OK(status)) {
            CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
                "Internal error: Failed to create async work. (" + std::to_string(status) + ")");
        }
    }

    if (context != nullptr && context->error != nullptr) {
        // Reject deferred if any error occurred
        context->status = ERROR;
        PixelMapAsyncContext* rawContext = context.release();
        CommonCallbackRoutine(env, rawContext, result);
    }

    return result;
}

napi_value PixelMapNapi::ApplyCropSync(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("ApplyCropSync START");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_1] = {nullptr};
    size_t argc = NUM_1;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")", true);
        return result;
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (!IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        ImageNapiUtils::Throw(env, context->error);
        return result;
    }
    context->rPixelMap = context->nConstructor->nativePixelMap_;

    if (!parseRegion(env, argv[NUM_0], &(context->area.region), true)) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_INVALID_REGION, "The specified region is invalid. "
            "Ensure all attributes are valid integers within the PixelMap bounds.", true);
        return result;
    }
    
    ApplyCropExec(env, static_cast<void*>(context.get()));
    if (context->errCode != SUCCESS) {
        ImageNapiUtils::ThrowExceptionError(env, context->errCode, context->errMsg, true);
    }
    
    return result;
}

static void ApplyRotateExec(napi_env env, void* data)
{
    if (data == nullptr) {
        IMAGE_LOGE("The data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);
    if (context->rPixelMap == nullptr) {
        context->errCode = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        context->errMsg = "Internal error: The PixelMap instance is null.";
        return;
    }

    float angle = 0.0f;
    if (!ImageNapiUtils::ConvertDoubleToFloat(context->xArg, &angle)) {
        context->status = ERR_IMAGE_INVALID_PARAMETER;
        context->errCode = ERR_IMAGE_INVALID_PARAM;
        context->errMsg = "Invalid parameter: Rotation angle must be a finite value in the float range.";
        return;
    }
    context->status = context->rPixelMap->Rotate(angle);
    HandleAffineTransformReturnStatus(context->status, context->errCode, context->errMsg, "rotate");
}

napi_value PixelMapNapi::ApplyRotate(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("ApplyRotate START");
    napi_value result = nullptr;
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_1] = {nullptr};
    size_t argc = NUM_1;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")");
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        context->rPixelMap = context->nConstructor->nativePixelMap_;
    }

    if (!IMG_IS_OK(napi_get_value_double(env, argv[NUM_0], &(context->xArg)))) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: The 1st argument must be a number.");
    }

    napi_create_promise(env, &(context->deferred), &result);

    if (context->error == nullptr) {
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ApplyRotate",
            ApplyRotateExec, EmptyResultEnhancedComplete, context, context->work);
        if (!IMG_IS_OK(status)) {
            CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
                "Internal error: Failed to create async work. (" + std::to_string(status) + ")");
        }
    }

    if (context != nullptr && context->error != nullptr) {
        // Reject deferred if any error occurred
        context->status = ERROR;
        PixelMapAsyncContext* rawContext = context.release();
        CommonCallbackRoutine(env, rawContext, result);
    }

    return result;
}

napi_value PixelMapNapi::ApplyRotateSync(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("ApplyRotateSync START");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_1] = {nullptr};
    size_t argc = NUM_1;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")", true);
        return result;
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (!IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        ImageNapiUtils::Throw(env, context->error);
        return result;
    }
    context->rPixelMap = context->nConstructor->nativePixelMap_;

    if (!IMG_IS_OK(napi_get_value_double(env, argv[NUM_0], &(context->xArg)))) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: The 1st argument must be a number.", true);
        return result;
    }

    ApplyRotateExec(env, static_cast<void*>(context.get()));
    if (context->errCode != SUCCESS) {
        ImageNapiUtils::ThrowExceptionError(env, context->errCode, context->errMsg, true);
    }
    
    return result;
}

static void ApplyFlipExec(napi_env env, void* data)
{
    if (data == nullptr) {
        IMAGE_LOGE("The data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);
    if (context->rPixelMap == nullptr) {
        context->errCode = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        context->errMsg = "Internal error: The PixelMap instance is null.";
        return;
    }

    context->status = context->rPixelMap->Flip(context->xBarg, context->yBarg);
    HandleAffineTransformReturnStatus(context->status, context->errCode, context->errMsg, "flip");
}

napi_value PixelMapNapi::ApplyFlip(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("ApplyFlip START");
    napi_value result = nullptr;
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_2] = {nullptr};
    size_t argc = NUM_2;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")");
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        context->rPixelMap = context->nConstructor->nativePixelMap_;
    }

    if (!IMG_IS_OK(napi_get_value_bool(env, argv[NUM_0], &(context->xBarg)))) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: The 1st argument must be a boolean.");
    }
    if (!IMG_IS_OK(napi_get_value_bool(env, argv[NUM_1], &(context->yBarg)))) {
        CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: The 2nd argument must be a boolean.");
    }

    napi_create_promise(env, &(context->deferred), &result);

    if (context->error == nullptr) {
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ApplyFlip",
            ApplyFlipExec, EmptyResultEnhancedComplete, context, context->work);
        if (!IMG_IS_OK(status)) {
            CreatePendingErrorIfAbsent(env, context->error, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
                "Internal error: Failed to create async work. (" + std::to_string(status) + ")");
        }
    }

    if (context != nullptr && context->error != nullptr) {
        // Reject deferred if any error occurred
        context->status = ERROR;
        PixelMapAsyncContext* rawContext = context.release();
        CommonCallbackRoutine(env, rawContext, result);
    }

    return result;
}

napi_value PixelMapNapi::ApplyFlipSync(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("ApplyFlipSync START");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_value thisVar = nullptr;
    napi_status status;
    napi_value argv[NUM_2] = {nullptr};
    size_t argc = NUM_2;
    std::unique_ptr<PixelMapAsyncContext> context = std::make_unique<PixelMapAsyncContext>();

    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    if (!IMG_IS_OK(status)) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_GET_IMAGE_DATA_FAILED,
            "Internal error: Failed to retrieve JS call arguments. (" + std::to_string(status) + ")", true);
        return result;
    }

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&(context->nConstructor)));
    if (!IsValidUnwrapResult(env, status, context->nConstructor, context->error)) {
        ImageNapiUtils::Throw(env, context->error);
        return result;
    }
    context->rPixelMap = context->nConstructor->nativePixelMap_;

    if (!IMG_IS_OK(napi_get_value_bool(env, argv[NUM_0], &(context->xBarg)))) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: The 1st argument must be a boolean.", true);
        return result;
    }
    if (!IMG_IS_OK(napi_get_value_bool(env, argv[NUM_1], &(context->yBarg)))) {
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INVALID_PARAM,
            "Invalid parameter: The 2nd argument must be a boolean.", true);
        return result;
    }
    
    ApplyFlipExec(env, static_cast<void*>(context.get()));
    if (context->errCode != SUCCESS) {
        ImageNapiUtils::ThrowExceptionError(env, context->errCode, context->errMsg, true);
    }
    
    return result;
}

STATIC_EXEC_FUNC(CreatePixelMap)
{
    if (data == nullptr) {
        IMAGE_LOGE("CreatePixelMapExec invalid parameter: data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);
    auto colors = static_cast<uint32_t*>(context->colorsBuffer);
    if (colors == nullptr) {
        if (context->opts.pixelFormat == PixelFormat::RGBA_1010102 ||
            context->opts.pixelFormat == PixelFormat::YCBCR_P010 ||
            context->opts.pixelFormat == PixelFormat::YCRCB_P010) {
            context->opts.useDMA = true;
        }
        auto pixelmap = PixelMap::Create(context->opts);
        context->rPixelMap = std::move(pixelmap);
    } else {
        if (context->opts.pixelFormat == PixelFormat::RGBA_1010102 ||
            context->opts.pixelFormat == PixelFormat::YCBCR_P010 ||
            context->opts.pixelFormat == PixelFormat::YCRCB_P010 ||
            context->colorsBufferSize > static_cast<size_t>(INT32_MAX)) {
            context->rPixelMap = nullptr;
        } else {
            auto pixelmap = PixelMap::CreateForApi(colors, static_cast<uint32_t>(context->colorsBufferSize),
                context->opts);
            context->rPixelMap = std::move(pixelmap);
        }
    }
    if (IMG_NOT_NULL(context->rPixelMap)) {
        context->status = SUCCESS;
    } else {
        context->status = ERROR;
    }
}

void PixelMapNapi::CreatePixelMapComplete(napi_env env, napi_status status, void *data)
{
    if (data == nullptr) {
        IMAGE_LOGE("CreatePixelMapComplete invalid parameter: data is null");
        return;
    }

    napi_value constructor = nullptr;
    napi_value result = nullptr;

    IMAGE_LOGD("CreatePixelMapComplete IN");
    auto context = static_cast<PixelMapAsyncContext*>(data);

    status = napi_get_reference_value(env, sConstructor_, &constructor);

    if (IMG_IS_OK(status)) {
        status = NewPixelNapiInstance(env, constructor, context->rPixelMap, result);
    }

    if (!IMG_IS_OK(status)) {
        context->status = ERROR;
        IMAGE_LOGE("New instance could not be obtained");
        napi_get_undefined(env, &result);
    }

    CommonCallbackRoutine(env, context, result);
}

STATIC_EXEC_FUNC(CreatePremultipliedPixelMap)
{
    if (data == nullptr) {
        IMAGE_LOGE("CreatePremultipliedPixelMapExec invalid parameter: data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);
    if (IMG_NOT_NULL(context->rPixelMap) && IMG_NOT_NULL(context->wPixelMap)) {
        bool isPremul = true;
        if (context->wPixelMap->IsEditable()) {
            context->status = context->rPixelMap->ConvertAlphaFormat(*context->wPixelMap.get(), isPremul);
        } else {
            context->status = ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY;
        }
    } else {
        context->status = ERR_IMAGE_READ_PIXELMAP_FAILED;
    }
}

STATIC_EXEC_FUNC(CreateUnpremultipliedPixelMap)
{
    if (data == nullptr) {
        IMAGE_LOGE("CreateUnpremultipliedPixelMapExec invalid parameter: data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);
    if (IMG_NOT_NULL(context->rPixelMap) && IMG_NOT_NULL(context->wPixelMap)) {
        bool isPremul = false;
        if (context->wPixelMap->IsEditable()) {
            context->status = context->rPixelMap->ConvertAlphaFormat(*context->wPixelMap.get(), isPremul);
        } else {
            context->status = ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY;
        }
    } else {
        context->status = ERR_IMAGE_READ_PIXELMAP_FAILED;
    }
}

napi_value PixelMapNapi::CreatePremultipliedPixelMap(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    int32_t refCount = 1;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_3] = {0};
    size_t argCount = NUM_3;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));
    IMG_NAPI_CHECK_RET_D(argCount >= NUM_2,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER,
        "Invalid args count"),
        IMAGE_LOGE("Invalid args count %{public}zu", argCount));
    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();

    if (ParserImageType(env, argValue[NUM_0]) == ImageType::TYPE_PIXEL_MAP &&
        ParserImageType(env, argValue[NUM_1]) == ImageType::TYPE_PIXEL_MAP) {
        asyncContext->rPixelMap = GetPixelMap(env, argValue[NUM_0]);
        asyncContext->wPixelMap = GetPixelMap(env, argValue[NUM_1]);
        if (asyncContext->rPixelMap == nullptr || asyncContext->wPixelMap == nullptr) {
            BuildContextError(env, asyncContext->error, "input image type mismatch", ERR_IMAGE_GET_DATA_ABNORMAL);
        }
    } else {
        BuildContextError(env, asyncContext->error, "input image type mismatch",
            ERR_IMAGE_GET_DATA_ABNORMAL);
    }

    IMG_NAPI_CHECK_RET_D(asyncContext->error == nullptr, nullptr, IMAGE_LOGE("input image type mismatch"));
    if (argCount == NUM_3 && ImageNapiUtils::getType(env, argValue[argCount - 1]) == napi_function) {
        napi_create_reference(env, argValue[argCount - 1], refCount, &asyncContext->callbackRef);
    }
    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    }

    IMG_NAPI_CHECK_BUILD_ERROR(asyncContext->error == nullptr,
        BuildContextError(env, asyncContext->error, "CreatePremultipliedPixelMapError", ERR_IMAGE_GET_DATA_ABNORMAL),
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreatePremultipliedPixelMapGeneralError",
            [](napi_env env, void *data) {}, GeneralErrorComplete, asyncContext, asyncContext->work),
        result);

    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreatePremultipliedPixelMap",
        CreatePremultipliedPixelMapExec, EmptyResultComplete, asyncContext, asyncContext->work);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, {
        IMAGE_LOGE("fail to create async work");
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->callbackRef);
    });
    return result;
}

napi_value PixelMapNapi::CreateUnpremultipliedPixelMap(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    int32_t refCount = 1;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_3] = {0};
    size_t argCount = NUM_3;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));
    IMG_NAPI_CHECK_RET_D(argCount >= NUM_2,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER,
        "Invalid args count"),
        IMAGE_LOGE("Invalid args count %{public}zu", argCount));
    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();

    if (ParserImageType(env, argValue[NUM_0]) == ImageType::TYPE_PIXEL_MAP &&
        ParserImageType(env, argValue[NUM_1]) == ImageType::TYPE_PIXEL_MAP) {
        asyncContext->rPixelMap = GetPixelMap(env, argValue[NUM_0]);
        asyncContext->wPixelMap = GetPixelMap(env, argValue[NUM_1]);
        if (asyncContext->rPixelMap == nullptr || asyncContext->wPixelMap == nullptr) {
            BuildContextError(env, asyncContext->error, "input image type mismatch", ERR_IMAGE_GET_DATA_ABNORMAL);
        }
    } else {
        BuildContextError(env, asyncContext->error, "input image type mismatch",
            ERR_IMAGE_GET_DATA_ABNORMAL);
    }

    IMG_NAPI_CHECK_RET_D(asyncContext->error == nullptr, nullptr, IMAGE_LOGE("input image type mismatch"));
    if (argCount == NUM_3 && ImageNapiUtils::getType(env, argValue[argCount - 1]) == napi_function) {
        napi_create_reference(env, argValue[argCount - 1], refCount, &asyncContext->callbackRef);
    }
    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    }

    IMG_NAPI_CHECK_BUILD_ERROR(asyncContext->error == nullptr,
        BuildContextError(env, asyncContext->error, "CreateUnpremultipliedPixelMapError", ERR_IMAGE_GET_DATA_ABNORMAL),
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreateUnpremultipliedPixelMapGeneralError",
            [](napi_env env, void *data) {}, GeneralErrorComplete, asyncContext, asyncContext->work),
        result);

    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreateUnpremultipliedPixelMap",
        CreateUnpremultipliedPixelMapExec, EmptyResultComplete, asyncContext, asyncContext->work);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, {
        IMAGE_LOGE("fail to create async work");
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->callbackRef);
    });
    return result;
}

napi_value PixelMapNapi::CreatePixelMap(napi_env env, napi_callback_info info)
{
    if (PixelMapNapi::GetConstructor() == nullptr) {
        napi_value exports = nullptr;
        napi_create_object(env, &exports);
        PixelMapNapi::Init(env, exports);
    }

    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    int32_t refCount = 1;

    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_4] = {0};
    size_t argCount = NUM_4;
    IMAGE_LOGD("CreatePixelMap IN");

    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);

    // we are static method!
    // thisVar is nullptr here
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));
    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();

    status = napi_get_arraybuffer_info(env, argValue[NUM_0], &(asyncContext->colorsBuffer),
        &(asyncContext->colorsBufferSize));

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("colors mismatch"));
    IMG_NAPI_CHECK_RET_D(HoldArrayBufferReference(env, argValue[NUM_0], *asyncContext),
        nullptr, IMAGE_LOGE("Failed to retain ArrayBuffer"));

    IMG_NAPI_CHECK_RET_D(parseInitializationOptions(env, argValue[1], &(asyncContext->opts)),
        nullptr, IMAGE_LOGE("InitializationOptions mismatch"));

    if (argCount == NUM_3 && ImageNapiUtils::getType(env, argValue[argCount - 1]) == napi_function) {
        napi_create_reference(env, argValue[argCount - 1], refCount, &asyncContext->callbackRef);
    }

    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }

    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreatePixelMap",
        CreatePixelMapExec, CreatePixelMapComplete, asyncContext, asyncContext->work);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, {
        IMAGE_LOGE("fail to create async work");
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->callbackRef);
    });
    return result;
}

napi_value PixelMapNapi::CreatePixelMapSync(napi_env env, napi_callback_info info)
{
    if (PixelMapNapi::GetConstructor() == nullptr) {
        napi_value exports = nullptr;
        napi_create_object(env, &exports);
        PixelMapNapi::Init(env, exports);
    }

    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_value constructor = nullptr;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_2] = {0};
    size_t argCount = NUM_2;
    IMAGE_LOGD("CreatePixelMap IN");

    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);

    // we are static method!
    // thisVar is nullptr here
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));

    IMG_NAPI_CHECK_RET_D(argCount == NUM_2 || argCount == NUM_1,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER,
        "Invalid args count"),
        IMAGE_LOGE("Invalid args count %{public}zu", argCount));
    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();

    if (argCount == NUM_2) {
        status = napi_get_arraybuffer_info(env, argValue[NUM_0], &(asyncContext->colorsBuffer),
        &(asyncContext->colorsBufferSize));
        IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("colors mismatch"));
        IMG_NAPI_CHECK_RET_D(parseInitializationOptions(env, argValue[1], &(asyncContext->opts)),
            nullptr, IMAGE_LOGE("InitializationOptions mismatch"));
    } else if (argCount == NUM_1) {
        IMG_NAPI_CHECK_RET_D(parseInitializationOptions(env, argValue[NUM_0], &(asyncContext->opts)),
            nullptr, IMAGE_LOGE("InitializationOptions mismatch"));
    }
    CreatePixelMapExec(env, static_cast<void*>((asyncContext).get()));
    status = napi_get_reference_value(env, sConstructor_, &constructor);
    if (IMG_IS_OK(status)) {
            status = NewPixelNapiInstance(env, constructor, asyncContext->rPixelMap, result);
    }
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to create pixel map sync"));
    return result;
}

#if defined(IS_EMULATOR)
// 10-bit formats and Y8 support DMA on real devices, but emulator cannot allocate them.
static bool IsEmulatorUnsupportedDmaOptions(const InitializationOptions &opts)
{
    return opts.allocatorType == AllocatorType::DMA_ALLOC &&
        (ImageUtils::Is10Bit(opts.pixelFormat) || opts.pixelFormat == PixelFormat::Y8);
}

// Capabilities that depend on HDR DMA buffers or VPE are unavailable on emulator.
static napi_value ThrowEmulatorUnsupport(napi_env env, const char *apiName)
{
    IMAGE_LOGE("%{public}s is unsupported on emulator.", apiName);
    return ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_EMULATOR_UNSUPPORT,
        "Capability not supported on emulator.", true);
}
#endif

STATIC_EXEC_FUNC(CreatePixelMapUsingAllocator)
{
    if (data == nullptr) {
        IMAGE_LOGE("CreatePixelMapUsingAllocatorExec invalid parameter: data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);
    auto colors = static_cast<uint32_t*>(context->colorsBuffer);
    if (colors == nullptr) {
        auto pixelmap = PixelMap::Create(context->opts);
        context->rPixelMap = std::move(pixelmap);
    } else {
        Media::ImageInfo info;
        info.size = context->opts.size;
        info.pixelFormat = context->opts.srcPixelFormat;
        int32_t bufferSize = Media::ImageUtils::GetByteCount(info);
        if (bufferSize <= 0 || context->colorsBufferSize < static_cast<size_t>(bufferSize)) {
            IMAGE_LOGE("Invalid parameter: buffer size %{public}zu is less than required buffer size %{public}d",
                context->colorsBufferSize, bufferSize);
            context->status = ERR_MEDIA_UNSUPPORT_OPERATION;
        } else if (context->colorsBufferSize > static_cast<size_t>(INT32_MAX)) {
            context->status = ERR_MEDIA_UNSUPPORT_OPERATION;
        } else {
            auto pixelmap = PixelMap::CreateForApi(colors, static_cast<uint32_t>(context->colorsBufferSize),
                context->opts);
            context->rPixelMap = std::move(pixelmap);
        }
    }
    if (IMG_NOT_NULL(context->rPixelMap)) {
        context->status = SUCCESS;
    } else {
        context->status = ERR_MEDIA_UNSUPPORT_OPERATION;
    }
}

void PixelMapNapi::CreatePixelMapUsingAllocatorComplete(napi_env env, napi_status status, void *data)
{
    if (data == nullptr) {
        IMAGE_LOGE("CreatePixelMapComplete invalid parameter: data is null");
        return;
    }

    napi_value constructor = nullptr;
    napi_value result = nullptr;

    IMAGE_LOGD("CreatePixelMapComplete IN");
    auto context = static_cast<PixelMapAsyncContext*>(data);

    status = napi_get_reference_value(env, sConstructor_, &constructor);

    if (IMG_IS_OK(status)) {
        status = NewPixelNapiInstance(env, constructor, context->rPixelMap, result);
    }

    if (!IMG_IS_OK(status)) {
        context->status = ERR_MEDIA_UNSUPPORT_OPERATION;
        IMAGE_LOGE("New instance could not be obtained");
        napi_get_undefined(env, &result);
    }

    CommonCallbackRoutine(env, context, result);
}

static bool UsingAllocatorFormatCheck(napi_env env, napi_value value, bool isSupportYUV10Bit = false)
{
    uint32_t tmpNumber = 0;
    if (!GET_UINT32_BY_NAME(value, "pixelFormat", tmpNumber)) {
        IMAGE_LOGD("no pixelFormat in initialization options");
    }
    if (tmpNumber <= static_cast<uint32_t>(PixelFormat::UNKNOWN) ||
        tmpNumber >= static_cast<uint32_t>(PixelFormat::EXTERNAL_MAX)) {
        IMAGE_LOGE("pixelFormat:%{public}d not support", tmpNumber);
        return false;
    }
    if (!isSupportYUV10Bit &&
        (tmpNumber == static_cast<uint32_t>(PixelFormat::YCBCR_P010) ||
        tmpNumber == static_cast<uint32_t>(PixelFormat::YCRCB_P010))) {
        IMAGE_LOGE("pixelFormat:%{public}d not support", tmpNumber);
        return false;
    }
    if (!GET_UINT32_BY_NAME(value, "srcPixelFormat", tmpNumber)) {
        IMAGE_LOGD("no srcPixelFormat in initialization options");
    }
    if (tmpNumber <= static_cast<uint32_t>(PixelFormat::UNKNOWN) ||
        tmpNumber >= static_cast<uint32_t>(PixelFormat::EXTERNAL_MAX)) {
        IMAGE_LOGE("srcPixelFormat:%{public}d not support", tmpNumber);
        return false;
    }
    if (!isSupportYUV10Bit &&
        (tmpNumber == static_cast<uint32_t>(PixelFormat::YCBCR_P010) ||
        tmpNumber == static_cast<uint32_t>(PixelFormat::YCRCB_P010))) {
        IMAGE_LOGE("pixelFormat:%{public}d not support", tmpNumber);
        return false;
    }
    return true;
}

napi_value PixelMapNapi::CreatePixelMapUsingAllocator(napi_env env, napi_callback_info info)
{
    if (PixelMapNapi::GetConstructor() == nullptr) {
        napi_value exports = nullptr;
        napi_create_object(env, &exports);
        PixelMapNapi::Init(env, exports);
    }
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_3] = {0};
    size_t argCount = NUM_3;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));
    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();
    status = napi_get_arraybuffer_info(env, argValue[NUM_0], &(asyncContext->colorsBuffer),
        &(asyncContext->colorsBufferSize));
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        ImageNapiUtils::ThrowExceptionError(env,
        ERR_MEDIA_UNSUPPORT_OPERATION, "napi_get_arraybuffer_info failed."),
        IMAGE_LOGE("colors mismatch"));
    IMG_NAPI_CHECK_RET_D(HoldArrayBufferReference(env, argValue[NUM_0], *asyncContext),
        ImageNapiUtils::ThrowExceptionError(env,
        ERR_MEDIA_UNSUPPORT_OPERATION, "Failed to retain ArrayBuffer."),
        IMAGE_LOGE("Failed to retain ArrayBuffer"));
    IMG_NAPI_CHECK_RET_D(UsingAllocatorFormatCheck(env, argValue[1]) &&
        parseInitializationOptions(env, argValue[1], &(asyncContext->opts)),
        ImageNapiUtils::ThrowExceptionError(env,
        ERR_MEDIA_UNSUPPORT_OPERATION, "parseInitializationOptions failed."),
        IMAGE_LOGE("InitializationOptions mismatch"));

    int32_t allocatorType = 0;
    if (argCount == NUM_3) {
        if (ImageNapiUtils::getType(env, argValue[NUM_2]) == napi_number) {
            napi_get_value_int32(env, argValue[NUM_2], &allocatorType);
        } else {
            return ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION,
                "AllocatorType type does not match.");
        }
    }
    if (!ImageUtils::SetInitializationOptionAllocatorType(asyncContext->opts, allocatorType)) {
        return ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION,
            "Unsupported allocator type.");
    }
#if defined(IS_EMULATOR)
    if (IsEmulatorUnsupportedDmaOptions(asyncContext->opts)) {
        return ThrowEmulatorUnsupport(env, "createPixelMapUsingAllocator");
    }
#endif
    IMAGE_LOGD("%{public}s %{public}d,%{public}d.", __func__, allocatorType, asyncContext->opts.allocatorType);
    napi_create_promise(env, &(asyncContext->deferred), &result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreatePixelMap", CreatePixelMapUsingAllocatorExec,
        CreatePixelMapUsingAllocatorComplete, asyncContext, asyncContext->work);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, {
        IMAGE_LOGE("fail to create async work");
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->callbackRef);
    });
    return result;
}

static bool GetAllocatValue(napi_env &env, napi_value argValue[], size_t argCount,
    std::unique_ptr<PixelMapAsyncContext> &asyncContext, int32_t &allocatorType)
{
    IMAGE_LOGD("GetAllocatValue argCount:%{public}zu", argCount);
    if (argValue == nullptr) {
        return false;
    }
    napi_status status = napi_get_arraybuffer_info(env, argValue[NUM_0], &(asyncContext->colorsBuffer),
        &(asyncContext->colorsBufferSize));
    if (IMG_IS_OK(status)) {
        if (!UsingAllocatorFormatCheck(env, argValue[NUM_1])) {
            return false;
        }
        if (!parseInitializationOptions(env, argValue[NUM_1], &(asyncContext->opts))) {
            IMAGE_LOGE("parseInitializationOptions failed");
            return false;
        }
        if (argCount == NUM_2) {
            return true;
        }
        if (ImageNapiUtils::getType(env, argValue[NUM_2]) == napi_number) {
            napi_get_value_int32(env, argValue[NUM_2], &allocatorType);
        } else {
            IMAGE_LOGE("get allocatorType failed");
            return false;
        }
    } else {
        if (!UsingAllocatorFormatCheck(env, argValue[0], true)) {
            return false;
        }
        if (!parseInitializationOptions(env, argValue[0], &(asyncContext->opts))) {
            IMAGE_LOGE("parseInitializationOptions failed");
            return false;
        }
        if (argCount == NUM_1) {
            return true;
        }
        if (ImageNapiUtils::getType(env, argValue[NUM_1]) == napi_number) {
            napi_get_value_int32(env, argValue[NUM_1], &allocatorType);
        } else {
            IMAGE_LOGE("get allocatorType failed");
            return false;
        }
    }
    return true;
}

napi_value PixelMapNapi::CreatePixelMapUsingAllocatorSync(napi_env env, napi_callback_info info)
{
    if (PixelMapNapi::GetConstructor() == nullptr) {
        napi_value exports = nullptr;
        napi_create_object(env, &exports);
        PixelMapNapi::Init(env, exports);
    }
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_value constructor = nullptr;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_3] = {0};
    size_t argCount = NUM_3;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));
    IMG_NAPI_CHECK_RET_D(argCount == NUM_2 || argCount == NUM_1 || argCount == NUM_3,
        ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION,
        "Invalid args count"),
        IMAGE_LOGE("Invalid args count %{public}zu", argCount));
    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();
    int32_t allocatorType = 0;
    if (!GetAllocatValue(env, argValue, argCount, asyncContext, allocatorType)) {
        return ImageNapiUtils::ThrowExceptionError(env,
            ERR_MEDIA_UNSUPPORT_OPERATION, "AllocatorType type does not match.");
    }
    IMAGE_LOGD("%{public}s %{public}d,%{public}d.", __func__, allocatorType, asyncContext->opts.allocatorType);
    if (!ImageUtils::SetInitializationOptionAllocatorType(asyncContext->opts, allocatorType)) {
        return ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION,
            "Unsupported allocator type.");
    }
#if defined(IS_EMULATOR)
    if (IsEmulatorUnsupportedDmaOptions(asyncContext->opts)) {
        return ThrowEmulatorUnsupport(env, "createPixelMapUsingAllocatorSync");
    }
#endif
    CreatePixelMapUsingAllocatorExec(env, static_cast<void*>((asyncContext).get()));
    status = napi_get_reference_value(env, sConstructor_, &constructor);
    if (IMG_IS_OK(status)) {
            status = NewPixelNapiInstance(env, constructor, asyncContext->rPixelMap, result);
    }
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to create pixel map sync"));
    return result;
}

#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
static bool ParseSurfaceId(const std::string &surfaceId, uint64_t &surfaceIdInt)
{
    auto res = std::from_chars(surfaceId.data(), surfaceId.data() + surfaceId.size(), surfaceIdInt);
    if (res.ec != std::errc() || res.ptr != surfaceId.data() + surfaceId.size()) {
        IMAGE_LOGE("Empty or invalid surfaceId");
        return false;
    }
    return true;
}

// Lets RS copy the last flushed buffer of the surface. An empty region is set to the buffer size.
// Returns false when no buffer can be taken.
static bool CreatePixelMapFromLastFlushedBuffer(uint64_t surfaceId, Rect &region, bool transformEnabled,
    std::shared_ptr<Media::PixelMap> &pixelMap)
{
    SurfaceLastFlushedBuffer lastFlushed;
    if (!AcquireSurfaceLastFlushedBuffer(surfaceId, lastFlushed)) {
        return false;
    }
    if (region.width <= 0 || region.height <= 0) {
        region.width = lastFlushed.buffer->GetWidth();
        region.height = lastFlushed.buffer->GetHeight();
    }
    OHOS::Rect rect = { .x = region.left, .y = region.top, .w = region.width, .h = region.height };
    pixelMap = Rosen::RSInterfaces::GetInstance().CreatePixelMapFromSurfaceBuffer(lastFlushed.buffer, rect,
        lastFlushed.transform, transformEnabled);
    ReleaseSurfaceLastFlushedBuffer(lastFlushed);
    return true;
}

// sizeFound is false when region is empty and no buffer can be taken to size it.
static std::shared_ptr<Media::PixelMap> CreateSurfacePixelMap(uint64_t surfaceId, Rect &region, bool &sizeFound,
    bool transformEnabled = false, bool useTransformOption = false)
{
    bool useBufferSize = region.width <= 0 || region.height <= 0;
    std::shared_ptr<Media::PixelMap> pixelMap = nullptr;
    sizeFound = CreatePixelMapFromLastFlushedBuffer(surfaceId, region, transformEnabled, pixelMap) || !useBufferSize;
    if (!sizeFound) {
        return nullptr;
    }
    if (pixelMap != nullptr && useTransformOption) {
        ImageUtils::DumpPixelMapIfDumpEnabled(*pixelMap, "CreatePixelMapFromSurfaceWithTransformation");
    }
#ifndef EXT_PIXEL
    if (pixelMap == nullptr) {
        pixelMap = CreatePixelMapFromSurfaceId(surfaceId, region);
    }
#endif
    return pixelMap;
}

STATIC_EXEC_FUNC(CreatePixelMapFromSurface)
{
    if (data == nullptr) {
        IMAGE_LOGE("CreatePixelMapFromSurfaceExec invalid parameter: data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);
    IMAGE_LOGD("CreatePixelMapFromSurface id:%{public}s,area:%{public}d,%{public}d,%{public}d,%{public}d",
        context->surfaceId.c_str(), context->area.region.left, context->area.region.top,
        context->area.region.height, context->area.region.width);
    uint64_t surfaceId = 0;
    if (!ParseSurfaceId(context->surfaceId, surfaceId)) {
        context->status = context->argc == NUM_2 ? ERR_IMAGE_INVALID_PARAMETER : COMMON_ERR_INVALID_PARAMETER;
        return;
    }
    if (context->argc == NUM_2 && (context->area.region.width <= 0 || context->area.region.height <= 0)) {
        IMAGE_LOGE("CreatePixelMapFromSurface: Invalid region");
        context->status = ERR_IMAGE_INVALID_PARAMETER;
        return;
    }
    bool sizeFound = false;
    context->rPixelMap = CreateSurfacePixelMap(surfaceId, context->area.region, sizeFound);

    if (IMG_NOT_NULL(context->rPixelMap)) {
        context->status = SUCCESS;
    } else {
        context->status = context->argc == NUM_2 ? ERR_IMAGE_INVALID_PARAMETER : COMMON_ERR_INVALID_PARAMETER;
    }
}

STATIC_EXEC_FUNC(CreatePixelMapFromSurfaceWithTransformation)
{
    if (data == nullptr) {
        IMAGE_LOGE("CreatePixelMapFromSurfaceWithTransformationExec invalid parameter: data is null");
        return;
    }

    auto context = static_cast<PixelMapAsyncContext*>(data);
    IMAGE_LOGD("CreatePixelMapFromSurface id:%{public}s,area:%{public}d,%{public}d,%{public}d,%{public}d",
        context->surfaceId.c_str(), context->area.region.left, context->area.region.top,
        context->area.region.height, context->area.region.width);
    uint64_t surfaceId = 0;
    if (!ParseSurfaceId(context->surfaceId, surfaceId)) {
        context->status = ERR_IMAGE_INVALID_PARAM;
        return;
    }
    bool sizeFound = false;
    context->rPixelMap = CreateSurfacePixelMap(surfaceId, context->area.region, sizeFound,
        context->transformEnabled, true);
    if (!sizeFound) {
        context->status = ERR_IMAGE_GET_IMAGE_DATA_FAILED;
        return;
    }

    if (IMG_NOT_NULL(context->rPixelMap)) {
        context->status = SUCCESS;
    } else {
        context->status = ERR_IMAGE_CREATE_PIXELMAP_FAILED;
    }
}

void PixelMapNapi::CreatePixelMapFromSurfaceComplete(napi_env env, napi_status status, void *data)
{
    if (data == nullptr) {
        IMAGE_LOGE("CreatePixelMapFromSurfaceComplete invalid parameter: data is null.");
        return;
    }

    napi_value constructor = nullptr;
    napi_value result = nullptr;

    IMAGE_LOGD("CreatePixelMapFromSurface IN");
    auto context = static_cast<PixelMapAsyncContext*>(data);
    status = napi_get_reference_value(env, sConstructor_, &constructor);
    if (IMG_IS_OK(status)) {
        status = NewPixelNapiInstance(env, constructor, context->rPixelMap, result);
    }

    if (!IMG_IS_OK(status)) {
        context->status = ERR_IMAGE_PIXELMAP_CREATE_FAILED;
        IMAGE_LOGE("New instance could not be obtained");
        napi_get_undefined(env, &result);
    }

    CommonCallbackRoutine(env, context, result);
}

void PixelMapNapi::CreatePixelMapFromSurfaceWithTransformationComplete(napi_env env, napi_status status, void *data)
{
    if (data == nullptr) {
        IMAGE_LOGE("CreatePixelMapFromSurfaceWithTransformationComplete invalid parameter: data is null.");
        return;
    }

    napi_value constructor = nullptr;
    napi_value result = nullptr;

    IMAGE_LOGD("CreatePixelMapFromSurfaceWithTransformationComplete IN");
    auto context = static_cast<PixelMapAsyncContext*>(data);
    status = napi_get_reference_value(env, sConstructor_, &constructor);
    if (IMG_IS_OK(status)) {
        status = NewPixelNapiInstance(env, constructor, context->rPixelMap, result);
    }

    if (!IMG_IS_OK(status)) {
        if (context->status == SUCCESS) {
            context->status = ERR_IMAGE_CREATE_PIXELMAP_FAILED;
        }
        IMAGE_LOGE("New instance could not be obtained");
        napi_get_undefined(env, &result);
    }

    CommonCallbackRoutine(env, context, result);
}

void setSurfaceId(const char *surfaceId, std::string &dst)
{
    dst = surfaceId;
}

static bool ParseSurfaceRegion(napi_env env, napi_value root, size_t argCount, Rect* region)
{
    if (argCount == NUM_2) {
        IMAGE_LOGD("ParseSurfaceRegion IN");
        return parseRegion(env, root, region);
    }
    return true;
}
#endif

void RegisterArkEngine(napi_env env)
{
    napi_value globalValue;
    napi_get_global(env, &globalValue);
    napi_value func;
    napi_get_named_property(env, globalValue, "requireNapi", &func);

    napi_value imageInfo;
    napi_create_string_utf8(env, "multimedia.image", NAPI_AUTO_LENGTH, &imageInfo);
    napi_value funcArgv[1] = { imageInfo };
    napi_value returnValue;
    napi_call_function(env, globalValue, func, 1, funcArgv, &returnValue);
}

napi_value PixelMapNapi::CreatePixelMapFromSurface(napi_env env, napi_callback_info info)
{
#if defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    napi_value result = nullptr;
    return result;
#else
    RegisterArkEngine(env);
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_4] = {0};
    size_t argCount = NUM_4;
    IMAGE_LOGD("CreatePixelMapFromSurface IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));
    IMG_NAPI_CHECK_RET_D(argCount == NUM_2 || argCount == NUM_1,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER, "Invalid args count"),
        IMAGE_LOGE("CreatePixelMapFromSurface Invalid args count %{public}zu", argCount));
    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();
    asyncContext->surfaceId = ImageNapiUtils::GetStringArgument(env, argValue[NUM_0]);
    bool ret = ParseSurfaceRegion(env, argValue[NUM_1], argCount, &(asyncContext->area.region));
    asyncContext->argc = argCount;
    napi_create_promise(env, &(asyncContext->deferred), &result);
    IMG_NAPI_CHECK_BUILD_ERROR(ret,
        BuildContextError(env, asyncContext->error, "image invalid parameter", ERR_IMAGE_GET_DATA_ABNORMAL),
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreatePixelMapFromSurfaceGeneralError",
            [](napi_env env, void *data) {}, GeneralErrorComplete, asyncContext, asyncContext->work),
        result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreatePixelMapFromSurface",
        CreatePixelMapFromSurfaceExec, CreatePixelMapFromSurfaceComplete, asyncContext, asyncContext->work);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, {
        IMAGE_LOGE("fail to create async work");
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->callbackRef);
    });
    return result;
#endif
}

napi_value PixelMapNapi::CreatePixelMapFromSurfaceWithTransformation(napi_env env, napi_callback_info info)
{
#if defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    return ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION,
        "Unsupported operation on cross-platform");
#else
    RegisterArkEngine(env);
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_3] = {0};
    size_t argCount = NUM_3;
    IMAGE_LOGD("CreatePixelMapFromSurfaceWithTransformation IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));
    IMG_NAPI_CHECK_RET_D(argCount == NUM_2,
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INVALID_PARAM, "Invalid args count"),
        IMAGE_LOGE("CreatePixelMapFromSurfaceWithTransformation Invalid args count %{public}zu", argCount));
    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();
    asyncContext->surfaceId = ImageNapiUtils::GetStringArgument(env, argValue[NUM_0]);
    bool transformEnabled = false;
    IMG_NAPI_CHECK_RET(napi_get_value_bool(env, argValue[NUM_1], &transformEnabled) == napi_ok,
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INVALID_PARAM, "Invalid argument type."));
    asyncContext->transformEnabled = transformEnabled;
    asyncContext->argc = argCount;
    napi_create_promise(env, &(asyncContext->deferred), &result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreatePixelMapFromSurfaceWithTransformation",
        CreatePixelMapFromSurfaceWithTransformationExec, CreatePixelMapFromSurfaceWithTransformationComplete,
        asyncContext, asyncContext->work);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_CREATE_PIXELMAP_FAILED,
            "Failed to create async work"), {
        IMAGE_LOGE("fail to create async work");
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->callbackRef);
    });
    return result;
#endif
}

napi_value PixelMapNapi::CreatePixelMapFromSurfaceSync(napi_env env, napi_callback_info info)
{
#if defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    napi_value result = nullptr;
    return result;
#else
    if (PixelMapNapi::GetConstructor() == nullptr) {
        napi_value exports = nullptr;
        napi_create_object(env, &exports);
        PixelMapNapi::Init(env, exports);
    }
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_value constructor = nullptr;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_2] = {0};
    size_t argCount = NUM_2;
    IMAGE_LOGD("CreatePixelMapFromSurfaceSync IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_GET_DATA_ABNORMAL,
        "Failed to get data"),
        IMAGE_LOGE("CreatePixelMapFromSurfaceSync fail to get data"));
    IMG_NAPI_CHECK_RET_D(argCount == NUM_2 || argCount == NUM_1,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER, "Invalid args count"),
        IMAGE_LOGE("CreatePixelMapFromSurfaceSync Invalid args count %{public}zu", argCount));
    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();
    asyncContext->surfaceId = ImageNapiUtils::GetStringArgument(env, argValue[NUM_0]);
    bool ret = ParseSurfaceRegion(env, argValue[NUM_1], argCount, &(asyncContext->area.region));
    IMG_NAPI_CHECK_RET_D(ret,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER,
        "Invalid args count"),
        IMAGE_LOGE("CreatePixelMapFromSurfaceSync invalid args count"));
    asyncContext->argc = argCount;
    CreatePixelMapFromSurfaceExec(env, static_cast<void*>((asyncContext).get()));
    status = napi_get_reference_value(env, sConstructor_, &constructor);
    if (IMG_IS_OK(status)) {
            status = NewPixelNapiInstance(env, constructor, asyncContext->rPixelMap, result);
    }
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_PIXELMAP_CREATE_FAILED,
        "Failed to create pixelmap"),
        IMAGE_LOGE("CreatePixelMapFromSurfaceSync fail to create pixel map sync"));
    return result;
#endif
}

napi_value PixelMapNapi::CreatePixelMapFromSurfaceWithTransformationSync(napi_env env, napi_callback_info info)
{
#if defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    return ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION,
        "Unsupported operation on cross-platform");
#else
    if (PixelMapNapi::GetConstructor() == nullptr) {
        napi_value exports = nullptr;
        napi_create_object(env, &exports);
        PixelMapNapi::Init(env, exports);
    }
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_value constructor = nullptr;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_2] = {0};
    size_t argCount = NUM_2;
    IMAGE_LOGD("CreatePixelMapFromSurfaceWithTransformationSync IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_GET_DATA_ABNORMAL,
        "Failed to get data"),
        IMAGE_LOGE("CreatePixelMapFromSurfaceWithTransformationSync fail to get data"));
    IMG_NAPI_CHECK_RET_D(argCount == NUM_2,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER, "Invalid args count"),
        IMAGE_LOGE("CreatePixelMapFromSurfaceWithTransformationSync Invalid args count %{public}zu", argCount));
    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();
    asyncContext->surfaceId = ImageNapiUtils::GetStringArgument(env, argValue[NUM_0]);
    bool transformEnabled = false;
    IMG_NAPI_CHECK_RET(napi_get_value_bool(env, argValue[NUM_1], &transformEnabled) == napi_ok,
        ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INVALID_PARAM, "Invalid argument type."));
    asyncContext->transformEnabled = transformEnabled;
    asyncContext->argc = argCount;
    CreatePixelMapFromSurfaceWithTransformationExec(env, static_cast<void*>((asyncContext).get()));
    status = napi_get_reference_value(env, sConstructor_, &constructor);
    if (IMG_IS_OK(status)) {
        status = NewPixelNapiInstance(env, constructor, asyncContext->rPixelMap, result);
    }
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), ImageNapiUtils::ThrowExceptionError(env,
        asyncContext->status == SUCCESS ? ERR_IMAGE_CREATE_PIXELMAP_FAILED : asyncContext->status,
        "Failed to create pixelmap"),
        IMAGE_LOGE("CreatePixelMapFromSurfaceWithTransformationSync fail to create pixel map sync"));
    return result;
#endif
}

napi_value PixelMapNapi::CreatePixelMap(napi_env env, std::shared_ptr<PixelMap> pixelmap)
{
    NapiEscapableScope escapeScope(env);
    if (PixelMapNapi::GetConstructor() == nullptr) {
        napi_value exports = nullptr;
        napi_create_object(env, &exports);
        PixelMapNapi::Init(env, exports);
    }
    napi_value constructor = nullptr;
    napi_value result = nullptr;
    napi_status status;
    IMAGE_LOGD("CreatePixelMap IN");
    status = napi_get_reference_value(env, sConstructor_, &constructor);
    if (IMG_IS_OK(status)) {
        status = NewPixelNapiInstance(env, constructor, pixelmap, result);
    }
    if (!IMG_IS_OK(status)) {
        IMAGE_LOGE("CreatePixelMap | New instance could not be obtained");
        napi_get_undefined(env, &result);
    }
    napi_value escapeResult = nullptr;
    if (napi_escape_handle(env, escapeScope.scope(), result, &escapeResult) != napi_ok) {
        return nullptr;
    }
    return escapeResult;
}

extern "C" {
napi_value GetPixelMapNapi(napi_env env, std::shared_ptr<PixelMap> pixelMap)
{
    return PixelMapNapi::CreatePixelMap(env, pixelMap);
}

bool GetNativePixelMap(void* pixelMapNapi, std::shared_ptr<PixelMap> &pixelMap)
{
    if (pixelMapNapi == nullptr) {
        IMAGE_LOGE("%{public}s pixelMapNapi is nullptr", __func__);
        return false;
    }
    pixelMap = reinterpret_cast<PixelMapNapi*>(pixelMapNapi)->GetPixelNapiInner();
    return true;
}
}

STATIC_EXEC_FUNC(Unmarshalling)
{
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    if (data == nullptr) {
        IMAGE_LOGE("UnmarshallingExec invalid parameter: data is null");
        return;
    }
    auto context = static_cast<PixelMapAsyncContext*>(data);

    if (context->messageSequence == nullptr) {
        context->status = ERROR;
        IMAGE_LOGE("UnmarshallingExec invalid parameter: messageSequence is null");
        return;
    }

    std::lock_guard<std::mutex> lock(ImageNapiUtils::GetMessageSequenceMutex(context->messageSequence));
    auto messageParcel = context->messageSequence->GetMessageParcel();
    if (!messageParcel) {
        context->status = ERROR;
        IMAGE_LOGE("UnmarshallingExec invalid parameter: messageParcel is null");
        return;
    }
    auto pixelmap = PixelMap::Unmarshalling(*messageParcel);
    std::unique_ptr<OHOS::Media::PixelMap> pixelmap_ptr(pixelmap);

    context->rPixelMap = std::move(pixelmap_ptr);

    if (IMG_NOT_NULL(context->rPixelMap)) {
        context->status = SUCCESS;
    } else {
        context->status = ERROR;
    }
#endif
}

void PixelMapNapi::UnmarshallingComplete(napi_env env, napi_status status, void *data)
{
    if (data == nullptr) {
        IMAGE_LOGE("UnmarshallingComplete invalid parameter: data is null");
        return;
    }

    napi_value constructor = nullptr;
    napi_value result = nullptr;

    IMAGE_LOGD("UnmarshallingComplete IN");
    auto context = static_cast<PixelMapAsyncContext*>(data);

    status = napi_get_reference_value(env, sConstructor_, &constructor);
    if (IMG_IS_OK(status)) {
        status = NewPixelNapiInstance(env, constructor, context->rPixelMap, result);
    }

    if (!IMG_IS_OK(status)) {
        context->status = ERROR;
        IMAGE_LOGE("New instance could not be obtained");
        napi_get_undefined(env, &result);
    }

    CommonCallbackRoutine(env, context, result);
}

napi_value PixelMapNapi::Unmarshalling(napi_env env, napi_callback_info info)
{
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    if (PixelMapNapi::GetConstructor() == nullptr) {
        napi_value exports = nullptr;
        napi_create_object(env, &exports);
        PixelMapNapi::Init(env, exports);
    }
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    int32_t refCount = 1;

    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_4] = {0};
    size_t argCount = NUM_4;
    IMAGE_LOGD("Unmarshalling IN");

    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);

    // we are static method!
    // thisVar is nullptr here
    if (!IMG_IS_OK(status)) {
        return ImageNapiUtils::ThrowExceptionError(
            env, ERR_IMAGE_INVALID_PARAMETER, "Fail to napi_get_cb_info");
    }
    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();

    status = napi_unwrap(env, argValue[NUM_0], reinterpret_cast<void**>(&asyncContext->messageSequence));
    if (IMG_IS_READY(status, asyncContext->messageSequence)) {
        status = napi_create_reference(env, argValue[NUM_0], refCount, &asyncContext->messageSequenceRef);
        if (!IMG_IS_OK(status)) {
            return ImageNapiUtils::ThrowExceptionError(env, ERROR, "Fail to retain messageSequence");
        }
    }

    if (argCount == NUM_3 && ImageNapiUtils::getType(env, argValue[argCount - 1]) == napi_function) {
        napi_create_reference(env, argValue[argCount - 1], refCount, &asyncContext->callbackRef);
    }

    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }

    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "Unmarshalling",
        UnmarshallingExec, UnmarshallingComplete, asyncContext, asyncContext->work);

    if (!IMG_IS_OK(status)) {
        PixelMapAsyncContext* context = asyncContext.release();
        CleanupAsyncContext(env, context);
        return ImageNapiUtils::ThrowExceptionError(
            env, ERROR, "Fail to create async work");
    }
    return result;
#else
    napi_value result = nullptr;
    return result;
#endif
}

napi_value PixelMapNapi::ThrowExceptionError(napi_env env,
    const std::string &tag, const std::uint32_t &code, const std::string &info)
{
    auto errNode = ETS_API_ERROR_CODE.find(tag);
    if (errNode != ETS_API_ERROR_CODE.end() &&
        errNode->second.find(code) != errNode->second.end()) {
        return ImageNapiUtils::ThrowExceptionError(env, code, info);
    }
    return ImageNapiUtils::ThrowExceptionError(env, ERROR,
        "Operation failed: " + info + " (unmapped error code " + std::to_string(code) + ").");
}

napi_value PixelMapNapi::CreatePixelMapFromParcel(napi_env env, napi_callback_info info)
#if defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
{
    napi_value result = nullptr;
    return result;
}
#else
{
    if (PixelMapNapi::GetConstructor() == nullptr) {
        napi_value exports = nullptr;
        napi_create_object(env, &exports);
        PixelMapNapi::Init(env, exports);
    }
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_1] = {0};
    size_t argCount = NUM_1;
    IMAGE_LOGD("CreatePixelMapFromParcel IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    if (!IMG_IS_OK(status) || argCount != NUM_1) {
        return PixelMapNapi::ThrowExceptionError(env,
            CREATE_PIXEL_MAP_FROM_PARCEL, ERR_IMAGE_INVALID_PARAMETER, "Fail to napi_get_cb_info");
    }
    NAPI_MessageSequence* messageSequence = nullptr;
    status = napi_unwrap(env, argValue[NUM_0], reinterpret_cast<void**>(&messageSequence));
    if (!IMG_IS_READY(status, messageSequence)) {
        return PixelMapNapi::ThrowExceptionError(env, CREATE_PIXEL_MAP_FROM_PARCEL, ERR_IMAGE_PIXELMAP_CREATE_FAILED,
            "Failed to unwrap invalid message sequence.");
    }

    std::shared_ptr<OHOS::Media::PixelMap> pixelPtr;
    {
        std::lock_guard<std::mutex> messageSequenceLock(ImageNapiUtils::GetMessageSequenceMutex(messageSequence));
        auto messageParcel = messageSequence->GetMessageParcel();
        if (messageParcel == nullptr) {
            return PixelMapNapi::ThrowExceptionError(env, CREATE_PIXEL_MAP_FROM_PARCEL, ERR_IPC, "get parcel failed");
        }
        PIXEL_MAP_ERR error;
        auto pixelmap = PixelMap::Unmarshalling(*messageParcel, error);
        if (!IMG_NOT_NULL(pixelmap)) {
            return PixelMapNapi::ThrowExceptionError(env,
                CREATE_PIXEL_MAP_FROM_PARCEL, error.errorCode, error.errorInfo);
        }
        pixelPtr.reset(pixelmap);
    }
    napi_value constructor = nullptr;
    status = napi_get_reference_value(env, sConstructor_, &constructor);
    if (IMG_IS_OK(status)) {
        status = NewPixelNapiInstance(env, constructor, pixelPtr, result);
    }
    if (!IMG_IS_OK(status)) {
        IMAGE_LOGE("New instance could not be obtained");
        return PixelMapNapi::ThrowExceptionError(env,
            CREATE_PIXEL_MAP_FROM_PARCEL, ERR_IMAGE_NAPI_ERROR, "New instance could not be obtained");
    }
    return result;
}
#endif

napi_value PixelMapNapi::GetIsEditable(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = 0;
    IMAGE_LOGD("GetIsEditable IN");

    IMG_JS_ARGS(env, info, status, argCount, nullptr, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("fail to napi_get_cb_info"));

    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));

    if (pixelMapNapi->nativePixelMap_ == nullptr) {
        return result;
    }
    bool isEditable = pixelMapNapi->nativePixelMap_->IsEditable();

    napi_get_boolean(env, isEditable, &result);

    return result;
}

napi_value PixelMapNapi::GetNativeUniqueId(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = 0;
    IMAGE_LOGD("GetUniqueId IN");

    IMG_JS_ARGS(env, info, status, argCount, nullptr, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("fail to napi_get_cb_info"));

    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION,
        "Pixelmap has crossed threads. GetUniqueId failed"));
    if (pixelMapNapi->nativePixelMap_ == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION, "native pixelmap is nullptr");
    }
    int32_t id = static_cast<int32_t>(pixelMapNapi->nativePixelMap_->GetUniqueId());

    napi_create_int32(env, id, &result);
    return result;
}

napi_value PixelMapNapi::IsReleased(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = 0;
    IMAGE_LOGD("IsReleased IN");

    IMG_JS_ARGS(env, info, status, argCount, nullptr, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("fail to napi_get_cb_info"));

    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));

    IMAGE_LOGD("Native PixelMap use count is %{public}ld", pixelMapNapi->nativePixelMap_.use_count());
    bool isReleased = pixelMapNapi->nativePixelMap_ == nullptr || pixelMapNapi->nativePixelMap_.use_count() == 0;
    napi_get_boolean(env, isReleased, &result);

    return result;
}

static napi_value BuildClonePixelMapError(napi_env& env, int32_t errorCode)
{
    if (errorCode == ERR_IMAGE_INIT_ABNORMAL) {
        return ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_MEMORY_ALLOC_FAILED,
            "Initial a empty pixelmap failed");
    }
    if (errorCode == ERR_IMAGE_MALLOC_ABNORMAL) {
        return ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_MEMORY_ALLOC_FAILED,
            "Clone pixelmap data failed");
    }
    if (errorCode == ERR_IMAGE_DATA_UNSUPPORT) {
        return ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORTED_MEMORY_FORMAT,
            "PixelMap type does not support clone");
    }
    if (errorCode == ERR_IMAGE_TOO_LARGE) {
        return ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_MEMORY_ALLOC_FAILED,
            "PixelMap Size (byte count) out of range");
    }
    return ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_MEMORY_ALLOC_FAILED, "Clone PixelMap failed");
}

struct CropScaleArgs {
    Rect region;
    float scaleX = 0.0f;
    float scaleY = 0.0f;
    bool canScale = false;
    int32_t antiAliasing = 0;
};

static napi_value CropScaleClonePixelMap(napi_env env, PixelMapNapi* pixelMapNapi, const CropScaleArgs& args)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    auto nativePixelMap = pixelMapNapi->GetPixelNapiInner();
    if (nativePixelMap != nullptr) {
        int32_t errorCode = 0;
        auto clonePixelMap = nativePixelMap->Clone(errorCode);
        if (clonePixelMap == nullptr) {
            return BuildClonePixelMapError(env, errorCode);
        }
        IMG_NAPI_CHECK_RET(SUCCESS == clonePixelMap->crop(args.region), ImageNapiUtils::ThrowExceptionError(env,
            ERR_MEDIA_INVALID_REGION, "Crop failed, region or properties invalid"));
        if (args.canScale) {
            clonePixelMap->scale(args.scaleX, args.scaleY, ParsePublicAntiAliasingOption(args.antiAliasing));
        } else {
            IMAGE_LOGW("Scale factors are non-finite or out of float range, skip scaling");
        }
        result = PixelMapNapi::CreatePixelMap(env, std::move(clonePixelMap));
    }
    return result;
}

napi_value PixelMapNapi::CreateCroppedAndScaledPixelMapSync(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_4;
    napi_value argValue[NUM_4] = {0};
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("fail to napi_get_cb_info"));

    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, pixelMapNapi),
        nullptr, IMAGE_LOGE("fail to unwrap context %{public}d", status));

    IMG_NAPI_CHECK_RET(pixelMapNapi->nativePixelMap_ != nullptr,
        ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION, "native pixelmap has released"));

    IMG_NAPI_CHECK_RET(pixelMapNapi->GetPixelNapiEditable(), ImageNapiUtils::ThrowExceptionError(env,
        ERR_MEDIA_UNSUPPORT_OPERATION, "Pixelmap has crossed threads. CreateCroppedAndScaledPixelMapSync failed"));

    IMG_NAPI_CHECK_RET((argCount == NUM_3 || argCount == NUM_4), ImageNapiUtils::ThrowExceptionError(env,
        ERR_MEDIA_UNSUPPORT_OPERATION, "Invalid argument count"));

    CropScaleArgs args;
    double xArg = 0;
    double yArg = 0;
    IMG_NAPI_CHECK_RET(parseRegion(env, argValue[NUM_0], &args.region),
        ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_INVALID_REGION, "Invalid argument region type"));
    IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_value_double(env, argValue[NUM_1], &xArg)),
        ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION, "Invalid argument x"));
    IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_value_double(env, argValue[NUM_2], &yArg)),
        ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION, "Invalid argument y"));
    args.canScale = ImageNapiUtils::ConvertDoubleToFloat(xArg, &args.scaleX) &&
        ImageNapiUtils::ConvertDoubleToFloat(yArg, &args.scaleY);
    if (argCount == NUM_4) {
        IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_value_int32(env, argValue[NUM_3], &args.antiAliasing)),
            ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION, "Invalid antiAliasing"));
        IMG_NAPI_CHECK_RET(args.antiAliasing >= static_cast<int32_t>(AntiAliasingOption::NONE) &&
            args.antiAliasing <= static_cast<int32_t>(AntiAliasingOption::HIGH),
            ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION, "Not support antiAliasing"));
    }
    return CropScaleClonePixelMap(env, pixelMapNapi, args);
}

STATIC_EXEC_FUNC(CreateCropAndScalePixelMap)
{
    if (data == nullptr) {
        IMAGE_LOGE("CreateCropAndScalePixelMapExec invalid parameter: data is null");
        return;
    }
    auto context = static_cast<PixelMapAsyncContext*>(data);
    std::shared_ptr<PixelMap> pixelMap = context->wPixelMap;
    if (pixelMap != nullptr) {
        float scaleX = 0.0f;
        float scaleY = 0.0f;
        bool canScale = ImageNapiUtils::ConvertDoubleToFloat(context->xArg, &scaleX) &&
            ImageNapiUtils::ConvertDoubleToFloat(context->yArg, &scaleY);
        if (!canScale) {
            IMAGE_LOGW("Scale factors are non-finite or out of float range, skip scaling");
        }
        int32_t errorCode = SUCCESS;
        auto clonePixelMap = pixelMap->Clone(errorCode);
        if (clonePixelMap == nullptr || errorCode != SUCCESS) {
            context->status = static_cast<uint32_t>(errorCode);
            context->resultUint32 = NUM_1;
            return;
        }
        uint32_t ret = clonePixelMap->crop(context->area.region);
        if (ret != SUCCESS) {
            context->status = ret;
            context->resultUint32 = NUM_2;
            return;
        }
        if (canScale) {
            clonePixelMap->scale(scaleX, scaleY, context->antiAliasing);
        }
        context->rPixelMap = std::move(clonePixelMap);
    }
}

STATIC_COMPLETE_FUNC(CreateCropAndScalePixelMap)
{
    auto context = static_cast<PixelMapAsyncContext*>(data);
    if (context == nullptr) {
        return;
    }
    napi_value result[NUM_2] = {0};
    napi_value retVal;
    napi_value callback = nullptr;
    napi_get_undefined(env, &result[NUM_0]);
    napi_get_undefined(env, &result[NUM_1]);

    napi_handle_scope scope = nullptr;
    napi_open_handle_scope(env, &scope);
    if (scope == nullptr) {
        return;
    }
    if (context->status == SUCCESS) {
        napi_value value = nullptr;
        napi_get_undefined(env, &value);
        value = PixelMapNapi::CreatePixelMap(env, context->rPixelMap);
        if (value == nullptr) {
            context->status = ERR_MEDIA_UNSUPPORT_OPERATION;
            ImageNapiUtils::CreateErrorObj(env, result[NUM_0], context->status, "napi pixelmap create failed");
        }
        result[NUM_1] = value;
    } else {
        if (context->resultUint32 == NUM_1) {
            context->status = context->status == ERR_IMAGE_DATA_UNSUPPORT ?
                ERR_MEDIA_UNSUPPORTED_MEMORY_FORMAT : ERR_MEDIA_MEMORY_ALLOC_FAILED;
            ImageNapiUtils::CreateErrorObj(env, result[NUM_0], context->status, "pixelMap clone failed");
        } else {
            ImageNapiUtils::CreateErrorObj(env, result[NUM_0], ERR_MEDIA_INVALID_REGION,
                "Crop failed, region or properties invalid");
        }
    }
    if (context->deferred) {
        if (context->status == SUCCESS) {
            napi_resolve_deferred(env, context->deferred, result[NUM_1]);
        } else {
            napi_reject_deferred(env, context->deferred, result[NUM_0]);
        }
    } else {
        napi_get_reference_value(env, context->callbackRef, &callback);
        napi_call_function(env, nullptr, callback, NUM_2, result, &retVal);
        NAPI_CHECK_AND_DELETE_REF(env, context->callbackRef);
    }
    napi_delete_async_work(env, context->work);
    napi_close_handle_scope(env, scope);
    delete context;
    context = nullptr;
}

napi_value PixelMapNapi::CreateCroppedAndScaledPixelMap(napi_env env, napi_callback_info info)
{
    if (PixelMapNapi::GetConstructor() == nullptr) {
        napi_value exports = nullptr;
        napi_create_object(env, &exports);
        PixelMapNapi::Init(env, exports);
    }
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_4;
    napi_value argValue[NUM_4] = {0};
    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("fail to napi_get_cb_info"));

    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&asyncContext->nConstructor));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->nConstructor),
        nullptr, IMAGE_LOGE("fail to unwrap context %{public}d", status));
    IMG_NAPI_CHECK_RET(asyncContext->nConstructor->nativePixelMap_ != nullptr,
        ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION, "native pixelmap has released"));
    asyncContext->wPixelMap = asyncContext->nConstructor->nativePixelMap_;
    IMG_NAPI_CHECK_RET(asyncContext->nConstructor->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION,
        "Pixelmap has crossed threads. CreateCroppedAndScaledPixelMap failed"));

    IMG_NAPI_CHECK_RET_D((argCount == NUM_3 || argCount == NUM_4),
        ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION, "Invalid argument count"),
        IMAGE_LOGE("%{public}s Invalid argument count", __func__));
    int32_t antiAliasing = 0;
    asyncContext->antiAliasing = AntiAliasingOption::NONE;
    IMG_NAPI_CHECK_RET(parseRegion(env, argValue[NUM_0], &(asyncContext->area.region)),
        ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_INVALID_REGION, "Invalid argument region type"));

    IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_value_double(env, argValue[NUM_1], &(asyncContext->xArg))),
        ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION, "Invalid argument x"));

    IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_value_double(env, argValue[NUM_2], &(asyncContext->yArg))),
        ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION, "Invalid argument y"));
    if (argCount == NUM_4) {
        IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_value_int32(env, argValue[NUM_3], &antiAliasing)),
            ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION, "Invalid antiAliasing"));
        IMG_NAPI_CHECK_RET(antiAliasing >= static_cast<int32_t>(AntiAliasingOption::NONE) &&
            antiAliasing <= static_cast<int32_t>(AntiAliasingOption::HIGH),
            ImageNapiUtils::ThrowExceptionError(env, ERR_MEDIA_UNSUPPORT_OPERATION, "Not support antiAliasing"));
        asyncContext->antiAliasing = ParsePublicAntiAliasingOption(antiAliasing);
    }

    napi_create_promise(env, &(asyncContext->deferred), &result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreateCropAndScalePixelMap", CreateCropAndScalePixelMapExec,
        CreateCropAndScalePixelMapComplete, asyncContext, asyncContext->work);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, { NAPI_CHECK_AND_DELETE_REF(env, asyncContext->callbackRef); });
    return result;
}

napi_value PixelMapNapi::GetIsStrideAlignment(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = 0;
    IMAGE_LOGD("GetIsStrideAlignment IN");

    IMG_JS_ARGS(env, info, status, argCount, nullptr, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("fail to napi_get_cb_info"));

    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, pixelMapNapi),
        result, IMAGE_LOGE("fail to unwrap context"));

    if (pixelMapNapi->nativePixelMap_ == nullptr) {
        return result;
    }
    bool isDMA = pixelMapNapi->nativePixelMap_->IsStrideAlignment();
    napi_get_boolean(env, isDMA, &result);
    return result;
}

napi_value PixelMapNapi::ReadPixelsToBuffer(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("PixelMapNapi::ReadPixelsToBuffer");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    int32_t refCount = 1;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_2] = {0};
    size_t argCount = NUM_2;

    IMAGE_LOGD("ReadPixelsToBuffer IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));

    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&asyncContext->nConstructor));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->nConstructor),
        nullptr, IMAGE_LOGE("fail to unwrap context"));
    asyncContext->rPixelMap = asyncContext->nConstructor->nativePixelMap_;

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rPixelMap),
        nullptr, IMAGE_LOGE("empty native pixelmap"));

    status = napi_get_arraybuffer_info(env, argValue[NUM_0],
        &(asyncContext->colorsBuffer), &(asyncContext->colorsBufferSize));

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("colors mismatch"));
    IMG_NAPI_CHECK_RET_D(HoldArrayBufferReference(env, argValue[NUM_0], *asyncContext),
        nullptr, IMAGE_LOGE("Failed to retain ArrayBuffer"));

    if (argCount == NUM_2 && ImageNapiUtils::getType(env, argValue[argCount - 1]) == napi_function) {
        napi_create_reference(env, argValue[argCount - 1], refCount, &asyncContext->callbackRef);
    }

    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }

    IMG_NAPI_CHECK_BUILD_ERROR(asyncContext->nConstructor->GetPixelNapiEditable(),
        BuildContextError(env, asyncContext->error, "pixelmap has crossed threads . ReadPixelsToBuffer failed",
        ERR_RESOURCE_UNAVAILABLE), IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ReadPixelsToBufferGeneralError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, asyncContext, asyncContext->work),
        result);
    IMG_CREATE_CREATE_ASYNC_WORK_WITH_QOS(env, status, "ReadPixelsToBuffer",
        [](napi_env env, void *data) {
            auto context = static_cast<PixelMapAsyncContext*>(data);
            context->status = context->rPixelMap->ReadPixels(
                context->colorsBufferSize, static_cast<uint8_t*>(context->colorsBuffer));
        }, EmptyResultComplete, asyncContext, asyncContext->work, napi_qos_user_initiated);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, {
        IMAGE_LOGE("fail to create async work");
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->callbackRef);
    });
    return result;
}

napi_value PixelMapNapi::ReadPixelsToBufferSync(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("PixelMapNapi::ReadPixelsToBufferSync");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status napiStatus;
    uint32_t status = SUCCESS;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_1;
    napi_value argValue[NUM_1] = {0};
    void* colorsBuffer = nullptr;
    size_t colorsBufferSize = 0;

    IMAGE_LOGD("ReadPixelsToBuffeSync IN");
    IMG_JS_ARGS(env, info, napiStatus, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napiStatus), result, IMAGE_LOGE("fail to napi_get_cb_info"));
    IMG_NAPI_CHECK_RET_D(argCount == NUM_1,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER,
        "ReadPixelsToBuffeSync failed"),
        IMAGE_LOGE("ReadPixelsToBuffeSync failed, invalid parameter"));

    napiStatus = napi_get_arraybuffer_info(env, argValue[NUM_0],
        &colorsBuffer, &colorsBufferSize);
    IMG_NAPI_CHECK_RET_D(napiStatus == napi_ok, result, IMAGE_LOGE("get arraybuffer info failed"));

    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(napiStatus, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . ReadPixelsToBuffeSync failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . ReadPixelsToBuffeSync failed"));

    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        status = pixelMapNapi->nativePixelMap_->ReadPixels(
            colorsBufferSize, static_cast<uint8_t*>(colorsBuffer));
        if (status != SUCCESS) {
            IMAGE_LOGE("ReadPixels failed");
        }
    } else {
        IMAGE_LOGE("Null native ref");
    }
    return result;
}

napi_value PixelMapNapi::ReadPixels(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    int32_t refCount = 1;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_2] = {0};
    size_t argCount = NUM_2;

    IMAGE_LOGD("ReadPixels IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));

    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&asyncContext->nConstructor));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->nConstructor),
        nullptr, IMAGE_LOGE("fail to unwrap context"));

    asyncContext->rPixelMap = asyncContext->nConstructor->nativePixelMap_;

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rPixelMap),
        nullptr, IMAGE_LOGE("empty native pixelmap"));

    IMG_NAPI_CHECK_RET_D(ParseAndRetainPositionArea(env, argValue[NUM_0], *asyncContext),
        nullptr, IMAGE_LOGE("fail to parse position area"));

    if (argCount == NUM_2 && ImageNapiUtils::getType(env, argValue[argCount - 1]) == napi_function) {
        napi_create_reference(env, argValue[argCount - 1], refCount, &asyncContext->callbackRef);
    }

    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }

    IMG_NAPI_CHECK_BUILD_ERROR(asyncContext->nConstructor->GetPixelNapiEditable(),
        BuildContextError(env, asyncContext->error, "pixelmap has crossed threads . ReadPixels failed",
        ERR_RESOURCE_UNAVAILABLE), IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ReadPixelsGeneralError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, asyncContext, asyncContext->work),
        result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ReadPixels",
        [](napi_env env, void *data) {
            auto context = static_cast<PixelMapAsyncContext*>(data);
            auto area = context->area;
            context->status = context->rPixelMap->ReadPixels(
                area.size, area.offset, area.stride, area.region, static_cast<uint8_t*>(area.pixels));
        }, EmptyResultComplete, asyncContext, asyncContext->work);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, {
        IMAGE_LOGE("fail to create async work");
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->callbackRef);
    });
    return result;
}

napi_value PixelMapNapi::ReadPixelsSync(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_1] = {0};
    size_t argCount = NUM_1;
    PositionArea area;
    IMAGE_LOGD("ReadPixelsSync IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));
    IMG_NAPI_CHECK_RET_D(argCount == NUM_1,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER,
        "Invalid args count"),
        IMAGE_LOGE("Invalid args count %{public}zu", argCount));
    IMG_NAPI_CHECK_RET_D(parsePositionArea(env, argValue[NUM_0], &area),
        nullptr, IMAGE_LOGE("fail to parse position area"));

    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . ReadPixelsToBuffeSync failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . ReadPixelsToBuffeSync failed"));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, pixelMapNapi->nativePixelMap_),
        nullptr, IMAGE_LOGE("empty native pixelmap"));

    auto nativeStatus = pixelMapNapi->nativePixelMap_->ReadPixels(
        area.size, area.offset, area.stride, area.region, static_cast<uint8_t*>(area.pixels));

    IMG_NAPI_CHECK_RET_D(nativeStatus == SUCCESS,
        nullptr, IMAGE_LOGE("fail to read pixels"));
    return result;
}

napi_value PixelMapNapi::WritePixels(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    int32_t refCount = 1;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_2] = {0};
    size_t argCount = NUM_2;

    IMAGE_LOGD("WritePixels IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));

    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&asyncContext->nConstructor));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->nConstructor),
        nullptr, IMAGE_LOGE("fail to unwrap context"));
    asyncContext->rPixelMap = asyncContext->nConstructor->nativePixelMap_;

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rPixelMap),
        nullptr, IMAGE_LOGE("empty native pixelmap"));

    IMG_NAPI_CHECK_RET_D(ParseAndRetainPositionArea(env, argValue[NUM_0], *asyncContext),
        nullptr, IMAGE_LOGE("fail to parse position area"));

    if (argCount == NUM_2 && ImageNapiUtils::getType(env, argValue[argCount - 1]) == napi_function) {
        napi_create_reference(env, argValue[argCount - 1], refCount, &asyncContext->callbackRef);
    }

    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }
    IMG_NAPI_CHECK_BUILD_ERROR(asyncContext->nConstructor->GetPixelNapiEditable(),
        BuildContextError(env, asyncContext->error, "pixelmap has crossed threads . WritePixels failed",
        ERR_RESOURCE_UNAVAILABLE), IMG_CREATE_CREATE_ASYNC_WORK(env, status, "WritePixelsGeneralError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, asyncContext, asyncContext->work),
        result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "WritePixels",
        [](napi_env env, void *data) {
            auto context = static_cast<PixelMapAsyncContext*>(data);
            auto area = context->area;
            context->status = context->rPixelMap->WritePixels(
                static_cast<uint8_t*>(area.pixels), area.size, area.offset, area.stride, area.region);
        }, EmptyResultComplete, asyncContext, asyncContext->work);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, {
        IMAGE_LOGE("fail to create async work");
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->callbackRef);
    });
    return result;
}

napi_value PixelMapNapi::WritePixelsSync(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status napiStatus;
    uint32_t status = SUCCESS;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_1;
    napi_value argValue[NUM_1] = {0};
    PositionArea area;
    IMAGE_LOGD("WritePixelsSyncIN");
    IMG_JS_ARGS(env, info, napiStatus, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napiStatus), result, IMAGE_LOGE("fail to arg info"));
    IMG_NAPI_CHECK_RET_D(argCount == NUM_1,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER,
        "Invalid args count"),
        IMAGE_LOGE("Invalid args count %{public}zu", argCount));
    IMG_NAPI_CHECK_RET_D(parsePositionArea(env, argValue[NUM_0], &area),
        nullptr, IMAGE_LOGE("fail to parse position area"));

    PixelMapNapi* pixelMapNapi = nullptr;
    napiStatus = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(napiStatus, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . WritePixelsSync failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . WritePixelsSync failed"));

    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        status = pixelMapNapi->nativePixelMap_->WritePixels(
            static_cast<uint8_t*>(area.pixels), area.size, area.offset, area.stride, area.region);
        IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr,
            IMAGE_LOGE("fail to write pixels"));
    } else {
        IMAGE_LOGE("Null native ref");
    }
    return result;
}

napi_value PixelMapNapi::WriteBufferToPixels(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("PixelMapNapi::WriteBufferToPixels");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    int32_t refCount = 1;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_2] = {0};
    size_t argCount = NUM_2;

    IMAGE_LOGD("WriteBufferToPixels IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));

    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&asyncContext->nConstructor));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->nConstructor),
        nullptr, IMAGE_LOGE("fail to unwrap context"));
    asyncContext->rPixelMap = asyncContext->nConstructor->nativePixelMap_;

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rPixelMap),
        nullptr, IMAGE_LOGE("empty native pixelmap"));
    status = napi_get_arraybuffer_info(env, argValue[NUM_0],
        &(asyncContext->colorsBuffer), &(asyncContext->colorsBufferSize));

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        nullptr, IMAGE_LOGE("fail to get buffer info"));
    IMG_NAPI_CHECK_RET_D(HoldArrayBufferReference(env, argValue[NUM_0], *asyncContext),
        nullptr, IMAGE_LOGE("Failed to retain ArrayBuffer"));

    if (argCount == NUM_2 && ImageNapiUtils::getType(env, argValue[argCount - 1]) == napi_function) {
        napi_create_reference(env, argValue[argCount - 1], refCount, &asyncContext->callbackRef);
    }

    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }
    IMG_NAPI_CHECK_BUILD_ERROR(asyncContext->nConstructor->GetPixelNapiEditable(),
        BuildContextError(env, asyncContext->error, "pixelmap has crossed threads . WriteBufferToPixels failed",
        ERR_RESOURCE_UNAVAILABLE), IMG_CREATE_CREATE_ASYNC_WORK(env, status, "WriteBufferToPixelsGeneralError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, asyncContext, asyncContext->work),
        result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "WriteBufferToPixels",
        [](napi_env env, void *data) {
            auto context = static_cast<PixelMapAsyncContext*>(data);
            context->status = context->rPixelMap->WritePixels(static_cast<uint8_t*>(context->colorsBuffer),
                context->colorsBufferSize);
        }, EmptyResultComplete, asyncContext, asyncContext->work);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, {
        IMAGE_LOGE("fail to create async work");
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->callbackRef);
    });
    return result;
}

napi_value PixelMapNapi::WriteBufferToPixelsSync(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("PixelMapNapi::WriteBufferToPixelsSync");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status napiStatus;
    uint32_t status = SUCCESS;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_1;
    napi_value argValue[NUM_1] = {0};
    void* colorsBuffer = nullptr;
    size_t colorsBufferSize = 0;

    IMAGE_LOGD("WriteBufferToPixelsSync IN");
    IMG_JS_ARGS(env, info, napiStatus, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napiStatus), result, IMAGE_LOGE("fail to napi_get_cb_info"));
    IMG_NAPI_CHECK_RET_D(argCount == NUM_1,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER,
        "WriteBufferToPixelsSync failed"),
        IMAGE_LOGE("WriteBufferToPixelsSync failed, invalid parameter"));

    napiStatus = napi_get_arraybuffer_info(env, argValue[NUM_0],
        &colorsBuffer, &colorsBufferSize);
    IMG_NAPI_CHECK_RET_D(napiStatus == napi_ok, result, IMAGE_LOGE("get arraybuffer info failed"));

    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(napiStatus, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . WriteBufferToPixelsSync failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . WriteBufferToPixelsSync failed"));

    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        status = pixelMapNapi->nativePixelMap_->WritePixels(
            static_cast<uint8_t*>(colorsBuffer), colorsBufferSize);
        if (status != SUCCESS) {
            IMAGE_LOGE("WritePixels failed");
        }
    } else {
        IMAGE_LOGE("Null native ref");
    }
    return result;
}

STATIC_NAPI_VALUE_FUNC(GetImageInfo)
{
    if (data == nullptr) {
        IMAGE_LOGE("GetImageInfoNapiValue invalid parameter: data is null");
        return nullptr;
    }

    IMAGE_LOGD("[PixelMap]GetImageInfoNapiValue IN");
    napi_value result = nullptr;
    napi_create_object(env, &result);
    auto imageInfo = static_cast<ImageInfo*>(data);
    auto rPixelMap = static_cast<PixelMap*>(ptr);
    napi_value size = nullptr;
    napi_create_object(env, &size);
    napi_value sizeWith = nullptr;
    napi_create_int32(env, imageInfo->size.width, &sizeWith);
    napi_set_named_property(env, size, "width", sizeWith);
    napi_value sizeHeight = nullptr;
    napi_create_int32(env, imageInfo->size.height, &sizeHeight);
    napi_set_named_property(env, size, "height", sizeHeight);
    napi_set_named_property(env, result, "size", size);
    napi_value pixelFormatValue = nullptr;
    napi_create_int32(env, static_cast<int32_t>(imageInfo->pixelFormat), &pixelFormatValue);
    napi_set_named_property(env, result, "pixelFormat", pixelFormatValue);
    napi_value colorSpaceValue = nullptr;
    napi_create_int32(env, static_cast<int32_t>(imageInfo->colorSpace), &colorSpaceValue);
    napi_set_named_property(env, result, "colorSpace", colorSpaceValue);
    napi_value alphaTypeValue = nullptr;
    napi_create_int32(env, static_cast<int32_t>(imageInfo->alphaType), &alphaTypeValue);
    napi_set_named_property(env, result, "alphaType", alphaTypeValue);
    napi_value densityValue = nullptr;
    napi_create_int32(env, static_cast<int32_t>(imageInfo->baseDensity), &densityValue);
    napi_set_named_property(env, result, "density", densityValue);
    napi_value strideValue = nullptr;
    napi_create_int32(env, static_cast<int32_t>(rPixelMap->GetRowStride()), &strideValue);
    napi_set_named_property(env, result, "stride", strideValue);
    napi_value encodedFormatValue = nullptr;
    napi_create_string_utf8(env, imageInfo->encodedFormat.c_str(),
        imageInfo->encodedFormat.length(), &encodedFormatValue);
    napi_set_named_property(env, result, "mimeType", encodedFormatValue);
    napi_value isHdrValue = nullptr;
    napi_get_boolean(env, rPixelMap->IsHdr(), &isHdrValue);
    napi_set_named_property(env, result, "isHdr", isHdrValue);
    return result;
}

STATIC_COMPLETE_FUNC(GetImageInfo)
{
    IMAGE_LOGD("[PixelMap]GetImageInfoComplete IN");
    auto context = static_cast<PixelMapAsyncContext*>(data);
    napi_value result = GetImageInfoNapiValue(env, &(context->imageInfo), context->rPixelMap.get());

    if (!IMG_IS_OK(status)) {
        context->status = ERROR;
        IMAGE_LOGE("napi_create_int32 failed!");
        napi_get_undefined(env, &result);
    } else {
        context->status = SUCCESS;
    }
    IMAGE_LOGD("[PixelMap]GetImageInfoComplete OUT");
    CommonCallbackRoutine(env, context, result);
}
napi_value PixelMapNapi::GetImageInfo(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    int32_t refCount = 1;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_1] = {0};
    size_t argCount = 1;
    IMAGE_LOGD("GetImageInfo IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));
    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&asyncContext->nConstructor));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->nConstructor),
        nullptr, IMAGE_LOGE("fail to unwrap context"));
    asyncContext->rPixelMap = asyncContext->nConstructor->nativePixelMap_;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rPixelMap),
        nullptr, IMAGE_LOGE("empty native pixelmap"));
    if (argCount == NUM_1 && ImageNapiUtils::getType(env, argValue[argCount - 1]) == napi_function) {
        napi_create_reference(env, argValue[argCount - 1], refCount, &asyncContext->callbackRef);
    }
    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }
    IMG_NAPI_CHECK_BUILD_ERROR(asyncContext->nConstructor->GetPixelNapiEditable(),
        BuildContextError(env, asyncContext->error, "pixelmap has crossed threads . GetImageInfo failed",
        ERR_RESOURCE_UNAVAILABLE), IMG_CREATE_CREATE_ASYNC_WORK(env, status, "GetImageInfoGeneralError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, asyncContext, asyncContext->work),
        result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "GetImageInfo",
        [](napi_env env, void *data) {
            auto context = static_cast<PixelMapAsyncContext*>(data);
            context->rPixelMap->GetImageInfo(context->imageInfo);
            context->status = SUCCESS;
        }, GetImageInfoComplete, asyncContext, asyncContext->work);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, {
        IMAGE_LOGE("fail to create async work");
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->callbackRef);
    });
    return result;
}

napi_value PixelMapNapi::GetImageInfoSync(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status napiStatus;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_0;

    IMAGE_LOGD("GetImageInfoSync IN");
    IMG_JS_ARGS(env, info, napiStatus, argCount, nullptr, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napiStatus), result, IMAGE_LOGE("fail to arg info"));

    PixelMapNapi* pixelMapNapi = nullptr;
    napiStatus = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(napiStatus, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . GetImageInfoSync failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . GetImageInfoSync failed"));

    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        ImageInfo imageinfo;
        pixelMapNapi->nativePixelMap_->GetImageInfo(imageinfo);
        result = GetImageInfoNapiValue(env, &imageinfo, pixelMapNapi->nativePixelMap_.get());
    } else {
        IMAGE_LOGE("native pixelmap is nullptr!");
    }
    return result;
}

napi_value PixelMapNapi::GetBytesNumberPerRow(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("PixelMapNapi::GetBytesNumberPerRow");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = 0;

    IMAGE_LOGD("GetBytesNumberPerRow IN");
    IMG_JS_ARGS(env, info, status, argCount, nullptr, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("fail to napi_get_cb_info"));

    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . GetBytesNumberPerRow failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . GetBytesNumberPerRow failed"));
    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        uint32_t rowBytes = pixelMapNapi->nativePixelMap_->GetRowBytes();
        status = napi_create_int32(env, rowBytes, &result);
        if (!IMG_IS_OK(status)) {
            IMAGE_LOGE("napi_create_int32 failed!");
        }
    } else {
        IMAGE_LOGE("native pixelmap is nullptr!");
    }
    return result;
}

napi_value PixelMapNapi::GetPixelBytesNumber(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("PixelMapNapi::GetPixelBytesNumber");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = 0;

    IMAGE_LOGD("GetPixelBytesNumber IN");
    IMG_JS_ARGS(env, info, status, argCount, nullptr, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("fail to napi_get_cb_info"));

    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . GetPixelBytesNumber failed"));
    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        uint32_t byteCount = pixelMapNapi->nativePixelMap_->GetByteCount();
        status = napi_create_int32(env, byteCount, &result);
        if (!IMG_IS_OK(status)) {
            IMAGE_LOGE("napi_create_int32 failed!");
        }
    } else {
        IMAGE_LOGE("native pixelmap is nullptr!");
    }
    return result;
}

napi_value PixelMapNapi::IsSupportAlpha(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_0;

    IMAGE_LOGD("IsSupportAlpha IN");
    IMG_JS_ARGS(env, info, status, argCount, nullptr, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("fail to napi_get_cb_info"));

    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . IsSupportAlpha failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . IsSupportAlpha failed"));

    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        AlphaType alphaType = pixelMapNapi->nativePixelMap_->GetAlphaType();
        bool isSupportAlpha = !(alphaType == AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
        status = napi_get_boolean(env, isSupportAlpha, &result);
        if (!IMG_IS_OK(status)) {
            IMAGE_LOGE("napi_create_bool failed!");
        }
    } else {
        IMAGE_LOGE("native pixelmap is nullptr!");
    }
    return result;
}

napi_value PixelMapNapi::SetAlphaAble(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_1] = {0};
    size_t argCount = NUM_1;
    bool isAlphaAble = false;

    IMAGE_LOGD("SetAlphaAble IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("fail to napi_get_cb_info"));
    NAPI_ASSERT(env, argCount > NUM_0, "Invalid input");
    NAPI_ASSERT(env, ImageNapiUtils::getType(env, argValue[NUM_0]) == napi_boolean, "Invalid input type");
    NAPI_ASSERT(env, napi_get_value_bool(env, argValue[NUM_0], &isAlphaAble) == napi_ok, "Parse input error");

    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . SetAlphaAble failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . SetAlphaAble failed"));
    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        AlphaType alphaType = pixelMapNapi->nativePixelMap_->GetAlphaType();
        if (isAlphaAble && (alphaType == AlphaType::IMAGE_ALPHA_TYPE_OPAQUE)) {
            pixelMapNapi->nativePixelMap_->SetAlphaType(AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
        } else if ((!isAlphaAble) && !(alphaType == AlphaType::IMAGE_ALPHA_TYPE_OPAQUE)) {
            pixelMapNapi->nativePixelMap_->SetAlphaType(AlphaType::IMAGE_ALPHA_TYPE_OPAQUE);
        }
    } else {
        IMAGE_LOGE("native pixelmap is nullptr!");
    }
    return result;
}

static void CreateAlphaPixelmapComplete(napi_env env, napi_status status, void *data)
{
    if (data == nullptr) {
        IMAGE_LOGE("CreateAlphaPixelmapComplete invalid parameter: data is null");
        return;
    }

    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    auto context = static_cast<PixelMapAsyncContext*>(data);

    if (context->alphaMap != nullptr) {
        result = PixelMapNapi::CreatePixelMap(env, context->alphaMap);
        context->status = SUCCESS;
    } else {
        context->status = ERROR;
    }
    CommonCallbackRoutine(env, context, result);
}

napi_value PixelMapNapi::CreateAlphaPixelmap(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    int32_t refCount = 1;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_1] = {0};
    size_t argCount = 1;
    IMAGE_LOGD("CreateAlphaPixelmap IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));
    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&asyncContext->nConstructor));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->nConstructor),
        nullptr, IMAGE_LOGE("fail to unwrap context"));
    asyncContext->rPixelMap = asyncContext->nConstructor->nativePixelMap_;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rPixelMap),
        nullptr, IMAGE_LOGE("empty native pixelmap"));
    if (argCount == NUM_1 && ImageNapiUtils::getType(env, argValue[argCount - 1]) == napi_function) {
        napi_create_reference(env, argValue[argCount - 1], refCount, &asyncContext->callbackRef);
    }
    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }
    IMG_NAPI_CHECK_BUILD_ERROR(asyncContext->nConstructor->GetPixelNapiEditable(),
        BuildContextError(env, asyncContext->error, "pixelmap has crossed threads . CreateAlphaPixelmap failed",
        ERR_RESOURCE_UNAVAILABLE), IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreateAlphaPixelmapGeneralError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, asyncContext, asyncContext->work),
        result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreateAlphaPixelmap",
        [](napi_env env, void *data) {
            auto context = static_cast<PixelMapAsyncContext*>(data);
            InitializationOptions opts;
            opts.pixelFormat = context->rPixelMap->GetPixelFormat() == PixelFormat::ALPHA_F16 ?
                PixelFormat::ALPHA_F16 : PixelFormat::ALPHA_8;
            auto tmpPixelMap = PixelMap::Create(*(context->rPixelMap), opts);
            context->alphaMap = std::move(tmpPixelMap);
            context->status = SUCCESS;
        }, CreateAlphaPixelmapComplete, asyncContext, asyncContext->work);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, {
        IMAGE_LOGE("fail to create async work");
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->callbackRef);
    });
    return result;
}

napi_value PixelMapNapi::CreateAlphaPixelmapSync(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status napiStatus;
    uint32_t status = SUCCESS;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_0;

    IMAGE_LOGD("CreateAlphaPixelmapSync IN");
    IMG_JS_ARGS(env, info, napiStatus, argCount, nullptr, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napiStatus), result, IMAGE_LOGE("fail to napi_get_cb_info"));
    IMG_NAPI_CHECK_RET_D(argCount == NUM_0,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER,
        "CreateAlphaPixelmapSync failed"),
        IMAGE_LOGE("CreateAlphaPixelmapSync failed, invalid parameter"));

    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(napiStatus, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . CreateAlphaPixelmapSync failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . CreateAlphaPixelmapSync failed"));
    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        InitializationOptions opts;
        opts.pixelFormat = pixelMapNapi->nativePixelMap_->GetPixelFormat() == PixelFormat::ALPHA_F16 ?
            PixelFormat::ALPHA_F16 : PixelFormat::ALPHA_8;
        auto tmpPixelMap = PixelMap::Create(*(pixelMapNapi->nativePixelMap_), opts);
        result = PixelMapNapi::CreatePixelMap(env, std::move(tmpPixelMap));
    } else {
        IMAGE_LOGE("Null native ref");
    }
    return result;
}

napi_value PixelMapNapi::GetDensity(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = 0;

    IMAGE_LOGD("GetDensity IN");
    IMG_JS_ARGS(env, info, status, argCount, nullptr, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("fail to napi_get_cb_info"));

    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . GetDensity failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . GetDensity failed"));

    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        uint32_t baseDensity = static_cast<uint32_t>(pixelMapNapi->nativePixelMap_->GetBaseDensity());
        status = napi_create_int32(env, baseDensity, &result);
        if (!IMG_IS_OK(status)) {
            IMAGE_LOGE("napi_create_int32 failed!");
        }
    } else {
        IMAGE_LOGE("native pixelmap is nullptr!");
    }
    return result;
}

napi_value PixelMapNapi::SetDensity(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_1] = {0};
    size_t argCount = NUM_1;
    uint32_t density = 0;

    IMAGE_LOGD("SetDensity IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("fail to napi_get_cb_info"));

    NAPI_ASSERT(env,
        (argCount == NUM_1 && ImageNapiUtils::getType(env, argValue[NUM_0]) == napi_number),
        "Density input mismatch");
    NAPI_ASSERT(env, napi_get_value_uint32(env, argValue[NUM_0], &density) == napi_ok, "Could not parse density");

    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . SetDensity failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . SetDensity failed"));
    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        ImageInfo imageinfo;
        pixelMapNapi->nativePixelMap_->GetImageInfo(imageinfo);
        imageinfo.baseDensity = static_cast<int32_t>(density);
        pixelMapNapi->nativePixelMap_->SetImageInfo(imageinfo, true);
    } else {
        IMAGE_LOGE("native pixelmap is nullptr!");
    }
    return result;
}

napi_value PixelMapNapi::Release(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    int32_t refCount = 1;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[1] = {0};
    size_t argCount = 1;

    IMAGE_LOGD("Release IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));

    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&asyncContext->nConstructor));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->nConstructor),
        nullptr, IMAGE_LOGE("fail to unwrap context"));

    if (argCount == 1 && ImageNapiUtils::getType(env, argValue[argCount - 1]) == napi_function) {
        napi_create_reference(env, argValue[argCount - 1], refCount, &asyncContext->callbackRef);
    }

    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }

    if (asyncContext->nConstructor->IsLockPixelMap() ||
        (asyncContext->nConstructor->nativePixelMap_ && !asyncContext->nConstructor->nativePixelMap_->IsModifiable())) {
        IMAGE_LOGE("[PixelMap] Release failed: Unable to release the PixelMap because it's locked or unmodifiable");
        asyncContext->status = ERROR;
    } else {
        if (asyncContext->nConstructor->nativePixelMap_ != nullptr) {
            IMAGE_LOGD("Release in napi_id:%{public}d, id:%{public}d",
                asyncContext->nConstructor->GetUniqueId(),
                asyncContext->nConstructor->nativePixelMap_->GetUniqueId());
            asyncContext->nConstructor->nativePixelMap_.reset();
        }
        asyncContext->status = SUCCESS;
    }
    IMG_CREATE_CREATE_ASYNC_WORK_WITH_QOS(env, status, "Release",
        [](napi_env env, void *data) {},
        EmptyResultComplete, asyncContext, asyncContext->work, napi_qos_user_initiated);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, {
        IMAGE_LOGE("fail to create async work");
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->callbackRef);
    });
    return result;
}

struct NapiValues {
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value result = nullptr;
    napi_value* argv = nullptr;
    size_t argc;
    int32_t refCount = 1;
    std::unique_ptr<PixelMapAsyncContext> context;
};

static bool prepareNapiEnv(napi_env env, napi_callback_info info, struct NapiValues* nVal)
{
    if (nVal == nullptr) {
        IMAGE_LOGE("prepareNapiEnv invalid parameter: nVal is null");
        return false;
    }

    napi_get_undefined(env, &(nVal->result));
    nVal->status = napi_get_cb_info(env, info, &(nVal->argc), nVal->argv, &(nVal->thisVar), nullptr);
    if (nVal->status != napi_ok) {
        IMAGE_LOGE("fail to napi_get_cb_info");
        return false;
    }
    nVal->context = std::make_unique<PixelMapAsyncContext>();
    nVal->status = napi_unwrap(env, nVal->thisVar, reinterpret_cast<void**>(&(nVal->context->nConstructor)));
    if (nVal->status != napi_ok) {
        IMAGE_LOGE("fail to unwrap context");
        return false;
    }
    if (nVal->context->nConstructor == nullptr ||
        nVal->context->nConstructor->GetPixelNapiInner() == nullptr) {
        IMAGE_LOGE("prepareNapiEnv pixelmap is nullptr");
        return false;
    }
    nVal->context->status = SUCCESS;
    return true;
}

static void SetAlphaExec(napi_env env, PixelMapAsyncContext* context)
{
    if (context == nullptr) {
        IMAGE_LOGE("Null context");
        return;
    }
    if (context->status == SUCCESS) {
        if (context->rPixelMap != nullptr) {
            float alpha = 0.0f;
            if (!ImageNapiUtils::ConvertDoubleToFloat(context->alpha, &alpha)) {
                IMAGE_LOGW("Alpha is non-finite or out of float range, skip setting alpha");
                context->status = SUCCESS;
                return;
            }
            context->status = context->rPixelMap->SetAlpha(alpha);
        } else {
            IMAGE_LOGE("Null native ref");
            context->status = ERR_IMAGE_INIT_ABNORMAL;
        }
    } else {
        IMAGE_LOGD("Scale has failed. do nothing");
    }
}

napi_value PixelMapNapi::SetAlpha(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    nVal.argc = NUM_2;
    napi_value argValue[NUM_2] = {0};
    nVal.argv = argValue;

    IMAGE_LOGD("SetAlpha IN");
    if (!prepareNapiEnv(env, info, &nVal)) {
        return nVal.result;
    }
    nVal.context->rPixelMap = nVal.context->nConstructor->nativePixelMap_;

    if (nVal.argc != NUM_1 && nVal.argc != NUM_2) {
        IMAGE_LOGE("Invalid args count %{public}zu", nVal.argc);
        nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
    } else {
        if (napi_ok !=
            napi_get_value_double(env, nVal.argv[NUM_0], &(nVal.context->alpha))) {
            IMAGE_LOGE("Arg 0 type mismatch");
            nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
        }
    }
    if (nVal.argc >= 1 && ImageNapiUtils::getType(env, nVal.argv[nVal.argc - 1]) == napi_function) {
        napi_create_reference(env, nVal.argv[nVal.argc - 1], nVal.refCount, &(nVal.context->callbackRef));
    }

    if (nVal.context->callbackRef == nullptr) {
        napi_create_promise(env, &(nVal.context->deferred), &(nVal.result));
    }
    IMG_NAPI_CHECK_BUILD_ERROR(nVal.context->nConstructor->GetPixelNapiEditable(),
        BuildContextError(env, nVal.context->error, "pixelmap has crossed threads . SetAlpha failed",
        ERR_RESOURCE_UNAVAILABLE), IMG_CREATE_CREATE_ASYNC_WORK(env, nVal.status, "SetAlphaGeneralError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, nVal.context, nVal.context->work),
        nVal.result);
    napi_value _resource = nullptr;
    napi_create_string_utf8(env, "SetAlpha", NAPI_AUTO_LENGTH, &_resource);
    nVal.status = napi_create_async_work(env, nullptr, _resource,
        [](napi_env env, void *data) {
            auto context = static_cast<PixelMapAsyncContext*>(data);
            SetAlphaExec(env, context);
        }, EmptyResultComplete, static_cast<void*>(nVal.context.get()), &(nVal.context->work));

    if (nVal.status == napi_ok) {
        nVal.status = napi_queue_async_work(env, nVal.context->work);
        if (nVal.status == napi_ok) {
            nVal.context.release();
        } else {
            IMAGE_LOGE("fail to create async work");
            NAPI_CHECK_AND_DELETE_REF(env, nVal.context->callbackRef);
        }
    }
    return nVal.result;
}

napi_value PixelMapNapi::SetAlphaSync(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status napiStatus;
    uint32_t status = SUCCESS;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_1;
    napi_value argValue[NUM_1] = {0};
    double alpha = 0;

    IMAGE_LOGD("SetAlphaSync IN");
    IMG_JS_ARGS(env, info, napiStatus, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napiStatus), result, IMAGE_LOGE("fail to napi_get_cb_info"));
    IMG_NAPI_CHECK_RET_D(argCount == NUM_1,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER,
        "SetAlphaSync failed"),
        IMAGE_LOGE("SetAlphaSync failed, invalid parameter"));
    napiStatus= napi_get_value_double(env, argValue[NUM_0], &alpha);

    IMG_NAPI_CHECK_RET_D(napiStatus == napi_ok, result, IMAGE_LOGE("get arraybuffer info failed"));

    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(napiStatus, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . SetAlphaSync failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . SetAlphaSync failed"));
    float safeAlpha = 0.0f;
    if (!ImageNapiUtils::ConvertDoubleToFloat(alpha, &safeAlpha)) {
        IMAGE_LOGW("Alpha is non-finite or out of float range, skip setting alpha");
        return result;
    }

    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        status = pixelMapNapi->nativePixelMap_->SetAlpha(safeAlpha);
        if (status != SUCCESS) {
            IMAGE_LOGE("SetAlphaSync failed");
        }
    } else {
        IMAGE_LOGE("Null native ref");
    }
    return result;
}

static void ScaleExec(napi_env env, PixelMapAsyncContext* context)
{
    if (context == nullptr) {
        IMAGE_LOGE("Null context");
        return;
    }
    if (context->status == SUCCESS) {
        if (context->rPixelMap != nullptr) {
            float scaleX = 0.0f;
            float scaleY = 0.0f;
            if (!ImageNapiUtils::ConvertDoubleToFloat(context->xArg, &scaleX) ||
                !ImageNapiUtils::ConvertDoubleToFloat(context->yArg, &scaleY)) {
                IMAGE_LOGW("Scale factors are non-finite or out of float range, skip scaling");
                context->status = SUCCESS;
                return;
            }
            if (context->antiAliasing == AntiAliasingOption::NONE) {
                context->rPixelMap->scale(scaleX, scaleY);
            } else {
                context->rPixelMap->scale(scaleX, scaleY, context->antiAliasing);
            }
            context->status = SUCCESS;
        } else {
            IMAGE_LOGE("Null native ref");
            context->status = ERR_IMAGE_INIT_ABNORMAL;
        }
    } else {
        IMAGE_LOGD("Scale has failed. do nothing");
    }
}

static void NapiParseCallbackOrAntiAliasing(napi_env &env, NapiValues &nVal, int argi)
{
    if (ImageNapiUtils::getType(env, nVal.argv[argi]) == napi_function) {
        napi_create_reference(env, nVal.argv[argi], nVal.refCount, &(nVal.context->callbackRef));
    } else {
        int32_t antiAliasing;
        if (!IMG_IS_OK(napi_get_value_int32(env, nVal.argv[argi], &antiAliasing))) {
            IMAGE_LOGE("Arg %{public}d type mismatch", argi);
            nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
        }
        nVal.context->antiAliasing = ParsePublicAntiAliasingOption(antiAliasing);
    }
}

napi_value PixelMapNapi::Scale(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    nVal.argc = NUM_3;
    napi_value argValue[NUM_3] = {0};
    nVal.argv = argValue;
    IMAGE_LOGD("Scale IN");
    if (!prepareNapiEnv(env, info, &nVal)) {
        return nVal.result;
    }
    nVal.context->rPixelMap = nVal.context->nConstructor->nativePixelMap_;

    if (nVal.argc != NUM_2 && nVal.argc != NUM_3) {
        IMAGE_LOGE("Invalid args count %{public}zu", nVal.argc);
        nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
    } else {
        if (napi_ok != napi_get_value_double(env, nVal.argv[NUM_0], &(nVal.context->xArg))) {
            IMAGE_LOGE("Arg 0 type mismatch");
            nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
        }
        if (napi_ok != napi_get_value_double(env, nVal.argv[NUM_1], &(nVal.context->yArg))) {
            IMAGE_LOGE("Arg 1 type mismatch");
            nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
        }
    }
    if (nVal.argc == NUM_3) {
        NapiParseCallbackOrAntiAliasing(env, nVal, NUM_2);
    }

    if (nVal.context->callbackRef == nullptr) {
        napi_create_promise(env, &(nVal.context->deferred), &(nVal.result));
    }
    IMG_NAPI_CHECK_BUILD_ERROR(nVal.context->nConstructor->GetPixelNapiEditable(),
        BuildContextError(env, nVal.context->error, "pixelmap has crossed threads . Scale failed",
        ERR_RESOURCE_UNAVAILABLE), IMG_CREATE_CREATE_ASYNC_WORK(env, nVal.status, "ScaleGeneralError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, nVal.context, nVal.context->work),
        nVal.result);
    napi_value _resource = nullptr;
    napi_create_string_utf8(env, "Scale", NAPI_AUTO_LENGTH, &_resource);
    nVal.status = napi_create_async_work(env, nullptr, _resource,
        [](napi_env env, void *data) {
            auto context = static_cast<PixelMapAsyncContext*>(data);
            ScaleExec(env, context);
        }, EmptyResultComplete, static_cast<void*>(nVal.context.get()), &(nVal.context->work));

    if (nVal.status == napi_ok) {
        nVal.status = napi_queue_async_work_with_qos(env, nVal.context->work, napi_qos_user_initiated);
        if (nVal.status == napi_ok) {
            nVal.context.release();
        }
    }
    return nVal.result;
}

napi_value PixelMapNapi::ScaleSync(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status napiStatus;
    uint32_t status = SUCCESS;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_3;
    napi_value argValue[NUM_3] = {0};
    double xArg = 0;
    double yArg = 0;
    int32_t antiAliasing = 0;
    IMAGE_LOGD("ScaleSync IN");
    IMG_JS_ARGS(env, info, napiStatus, argCount, argValue, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napiStatus), result, IMAGE_LOGE("fail to arg info"));

    IMG_NAPI_CHECK_RET_D(argCount == NUM_2 || argCount == NUM_3,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER, "Invalid args count"),
        IMAGE_LOGE("Invalid args count %{public}zu", argCount));
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napi_get_value_double(env, argValue[NUM_0], &xArg)),
        result, IMAGE_LOGE("Arg 0 type mismatch"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napi_get_value_double(env, argValue[NUM_1], &yArg)),
        result, IMAGE_LOGE("Arg 1 type mismatch"));
    if (argCount == NUM_3) {
        IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napi_get_value_int32(env, argValue[NUM_2], &antiAliasing)),
            result, IMAGE_LOGE("Arg 2 type mismatch"));
    }
    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(napiStatus, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . ScaleSync failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . ScaleSync failed"));
    float scaleX = 0.0f;
    float scaleY = 0.0f;
    if (!ImageNapiUtils::ConvertDoubleToFloat(xArg, &scaleX) || !ImageNapiUtils::ConvertDoubleToFloat(yArg, &scaleY)) {
        IMAGE_LOGW("Scale factors are non-finite or out of float range, skip scaling");
        return result;
    }

    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        if (antiAliasing == 0) {
            pixelMapNapi->nativePixelMap_->scale(scaleX, scaleY);
        } else {
            pixelMapNapi->nativePixelMap_->scale(scaleX, scaleY, ParsePublicAntiAliasingOption(antiAliasing));
        }
    } else {
        IMAGE_LOGE("Null native ref");
    }
    return result;
}

static void CreateScaledPixelMapExec(napi_env env, PixelMapAsyncContext* context)
{
    if (context == nullptr) {
        IMAGE_LOGE("Null context");
        return;
    }
    if (context->status != SUCCESS) {
        IMAGE_LOGD("CreateScaledPixelMap has failed, do nothing");
        return;
    }

    if (context->rPixelMap != nullptr) {
        float scaleX = 0.0f;
        float scaleY = 0.0f;
        bool canScale = ImageNapiUtils::ConvertDoubleToFloat(context->xArg, &scaleX) &&
            ImageNapiUtils::ConvertDoubleToFloat(context->yArg, &scaleY);
        InitializationOptions opts;
        std::unique_ptr<PixelMap> clonePixelMap = PixelMap::Create(*(context->rPixelMap), opts);
        if (clonePixelMap == nullptr) {
            IMAGE_LOGE("Null clonePixelMap");
            return;
        }
        if (canScale) {
            if (context->antiAliasing == AntiAliasingOption::NONE) {
                clonePixelMap->scale(scaleX, scaleY);
            } else {
                clonePixelMap->scale(scaleX, scaleY, context->antiAliasing);
            }
        } else {
            IMAGE_LOGW("Scale factors are non-finite or out of float range, skip scaling");
        }
        context->alphaMap = std::move(clonePixelMap);
        context->status = SUCCESS;
    } else {
        IMAGE_LOGE("Null native ref");
        context->status = COMMON_ERR_INVALID_PARAMETER;
    }
}

static void CreateScaledPixelMapComplete(napi_env env, napi_status status, void *data)
{
    if (data == nullptr) {
        IMAGE_LOGE("CreateScaledPixelMapComplete invalid parameter: data is null");
        return;
    }
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    auto context = static_cast<PixelMapAsyncContext*>(data);
    if (context->alphaMap != nullptr) {
        result = PixelMapNapi::CreatePixelMap(env, context->alphaMap);
        context->status = SUCCESS;
    } else {
        IMAGE_LOGE("Null alphaMap");
        context->status = COMMON_ERR_INVALID_PARAMETER;
    }
    CommonCallbackRoutine(env, context, result);
}

napi_value PixelMapNapi::CreateScaledPixelMap(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_3] = {0};
    size_t argCount = NUM_3;
    IMAGE_LOGD("CreateScaledPixelMap IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to arg info"));
    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();
    napi_create_promise(env, &(asyncContext->deferred), &result);
    IMG_NAPI_CHECK_BUILD_ERROR(argCount == NUM_2 || argCount == NUM_3,
        BuildContextError(env, asyncContext->error, "Invalid args count",
        COMMON_ERR_INVALID_PARAMETER), IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreateScaledPixelMapGeneralError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, asyncContext, asyncContext->work), result);
    IMG_NAPI_CHECK_BUILD_ERROR(IMG_IS_OK(napi_get_value_double(env, argValue[NUM_0], &asyncContext->xArg)),
        BuildContextError(env, asyncContext->error, "Arg 0 type mismatch",
        COMMON_ERR_INVALID_PARAMETER), IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreateScaledPixelMapGeneralError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, asyncContext, asyncContext->work), result);
    IMG_NAPI_CHECK_BUILD_ERROR(IMG_IS_OK(napi_get_value_double(env, argValue[NUM_1], &asyncContext->yArg)),
        BuildContextError(env, asyncContext->error, "Arg 1 type mismatch",
        COMMON_ERR_INVALID_PARAMETER), IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreateScaledPixelMapGeneralError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, asyncContext, asyncContext->work), result);
    if (argCount == NUM_3) {
        int32_t antiAliasing = 0;
        IMG_NAPI_CHECK_BUILD_ERROR(IMG_IS_OK(napi_get_value_int32(env, argValue[NUM_2], &antiAliasing)),
            BuildContextError(env, asyncContext->error, "Arg 2 type mismatch",
            COMMON_ERR_INVALID_PARAMETER), IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreateScaledPixelMapGeneralError",
            [](napi_env env, void *data) {}, GeneralErrorComplete, asyncContext, asyncContext->work), result);
        asyncContext->antiAliasing = ParsePublicAntiAliasingOption(antiAliasing);
    }
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&asyncContext->nConstructor));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->nConstructor),
        nullptr, IMAGE_LOGE("fail to unwrap context"));
    asyncContext->rPixelMap = asyncContext->nConstructor->nativePixelMap_;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rPixelMap), nullptr, IMAGE_LOGE("empty native pixelmap"));
    IMG_NAPI_CHECK_BUILD_ERROR(asyncContext->nConstructor->GetPixelNapiEditable(),
        BuildContextError(env, asyncContext->error, "pixelmap has crossed threads. CreateScaledPixelMap failed",
        ERR_RESOURCE_UNAVAILABLE), IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreateScaledPixelMapGeneralError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, asyncContext, asyncContext->work), result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreateScaledPixelMap",
        [](napi_env env, void *data) {
            auto context = static_cast<PixelMapAsyncContext*>(data);
            CreateScaledPixelMapExec(env, context);
        }, CreateScaledPixelMapComplete, asyncContext, asyncContext->work);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to create deferred async work"));
    return result;
}

static napi_value CreateScaledPixelMapSyncPrepareArgs(napi_env env, struct NapiValues* nVal)
{
    IMG_NAPI_CHECK_RET_D(nVal->argc == NUM_2 || nVal->argc == NUM_3,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER, "Invalid args count"),
        IMAGE_LOGE("Invalid args count %{public}zu", nVal->argc));
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napi_get_value_double(env, nVal->argv[NUM_0], &(nVal->context->xArg))),
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER, "Arg 0 type mismatch"),
        IMAGE_LOGE("Arg 0 type mismatch"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napi_get_value_double(env, nVal->argv[NUM_1], &(nVal->context->yArg))),
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER, "Arg 1 type mismatch"),
        IMAGE_LOGE("Arg 1 type mismatch"));
    if (nVal->argc == NUM_3) {
        int32_t antiAliasing = 0;
        IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napi_get_value_int32(env, nVal->argv[NUM_2], &antiAliasing)),
            ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER, "Arg 2 type mismatch"),
            IMAGE_LOGE("Arg 2 type mismatch"));
        nVal->context->antiAliasing = ParsePublicAntiAliasingOption(antiAliasing);
    }
    IMG_NAPI_CHECK_RET_D(nVal->context->nConstructor->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads. CreateScaledPixelMapSync failed"),
        IMAGE_LOGE("Pixelmap has crossed threads. CreateScaledPixelMapSync failed"));
    return nVal->result;
}

napi_value PixelMapNapi::CreateScaledPixelMapSync(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    nVal.argc = NUM_3;
    napi_value argValue[NUM_3] = {0};
    nVal.argv = argValue;
    IMAGE_LOGD("CreateScaledPixelMapSync IN");
    IMG_NAPI_CHECK_RET_D(prepareNapiEnv(env, info, &nVal),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE, "Fail to unwrap context"),
        IMAGE_LOGE("Fail to unwrap context"));
    nVal.context->rPixelMap = nVal.context->nConstructor->nativePixelMap_;

    CreateScaledPixelMapSyncPrepareArgs(env, &nVal);

    InitializationOptions opts;
    std::unique_ptr<PixelMap> clonePixelMap = PixelMap::Create(*(nVal.context->rPixelMap), opts);
    IMG_NAPI_CHECK_RET_D(clonePixelMap != nullptr,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER, "Null clonePixelMap"),
        IMAGE_LOGE("Null clonePixelMap"));
    float scaleX = 0.0f;
    float scaleY = 0.0f;
    bool canScale = ImageNapiUtils::ConvertDoubleToFloat(nVal.context->xArg, &scaleX) &&
        ImageNapiUtils::ConvertDoubleToFloat(nVal.context->yArg, &scaleY);
    if (!canScale) {
        IMAGE_LOGW("Scale factors are non-finite or out of float range, skip scaling");
    } else if (nVal.context->antiAliasing == AntiAliasingOption::NONE) {
        clonePixelMap->scale(scaleX, scaleY);
    } else {
        clonePixelMap->scale(scaleX, scaleY, nVal.context->antiAliasing);
    }
    nVal.result = PixelMapNapi::CreatePixelMap(env, std::move(clonePixelMap));
    return nVal.result;
}

napi_value PixelMapNapi::SetMemoryNameSync(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
#if defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    return result;
#else
    napi_get_undefined(env, &result);
    napi_status napiStatus;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_1;
    napi_value argValue[NUM_1] = {0};
    NapiValues nVal;
    nVal.argc = NUM_1;
    nVal.argv = argValue;
    IMAGE_LOGD("SetName IN");
    if (!prepareNapiEnv(env, info, &nVal)) {
        return nVal.result;
    }
    nVal.context->rPixelMap = nVal.context->nConstructor->nativePixelMap_;
    IMG_JS_ARGS(env, info, napiStatus, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napiStatus), result, IMAGE_LOGE("fail to arg info"));
    IMG_NAPI_CHECK_RET_D(argCount == NUM_1,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER,
        "Invalid args count"),
        IMAGE_LOGE("Invalid args count %{public}zu", argCount));
    std::string pixelMapName = ImageNapiUtils::GetStringArgument(env, argValue[0]);

    PixelMapNapi* pixelMapNapi = nullptr;
    napiStatus = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(napiStatus, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));

    IMG_NAPI_CHECK_BUILD_ERROR(nVal.context->nConstructor->GetPixelNapiEditable(),
        BuildContextError(env, nVal.context->error, "pixelmap has crossed threads . setname failed",
        ERR_RESOURCE_UNAVAILABLE, true), IMG_CREATE_CREATE_ASYNC_WORK(env, nVal.status, "SetNameError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, nVal.context, nVal.context->work),
        nVal.result);

    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        uint32_t ret = pixelMapNapi->nativePixelMap_->SetMemoryName(pixelMapName);
        if (ret == SUCCESS) {
            return result;
        } else if (ret == ERR_MEMORY_NOT_SUPPORT) {
            return ImageNapiUtils::ThrowExceptionError(env, ERR_MEMORY_NOT_SUPPORT, "fail set name");
        } else if (ret == COMMON_ERR_INVALID_PARAMETER) {
            return ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER, "name size out of range");
        }
    } else {
        IMAGE_LOGE("Null native pixemap object");
        return ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE, "Invalid nativePixelMap");
    }
    return result;
#endif
}

namespace {
enum class PurgeableOperation { PIN, UNPIN, QUERY, DISABLE };

static napi_value ThrowPurgeableError(napi_env env, int32_t code)
{
    return ImageNapiUtils::ThrowExceptionError(env, code, ImageErrorConvert::GetPurgeableErrorMessage(code), true);
}

static napi_value ExecutePurgeableOperation(napi_env env, napi_callback_info info, PurgeableOperation operation)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_0;
    IMG_JS_ARGS(env, info, status, argCount, nullptr, thisVar);
    if (!IMG_IS_OK(status)) {
        IMAGE_LOGE("Purgeable operation failed to get call info, operation:%{public}d, status:%{public}d",
            static_cast<int>(operation), status);
        return ThrowPurgeableError(env, ERR_IMAGE_PIXELMAP_NAPI_FAILED);
    }
    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));
    if (!IMG_IS_OK(status) || pixelMapNapi == nullptr) {
        IMAGE_LOGE("Purgeable operation failed to unwrap PixelMap, status:%{public}d", status);
        return ThrowPurgeableError(env, ERR_IMAGE_PIXELMAP_NAPI_FAILED);
    }
    std::shared_ptr<PixelMap> nativePixelMap = pixelMapNapi->GetPixelNapiInner();
    if (nativePixelMap == nullptr) {
        return ThrowPurgeableError(env, ERR_IMAGE_PIXELMAP_RELEASED);
    }
    if (!pixelMapNapi->GetPixelNapiEditable()) {
        return ThrowPurgeableError(env, ERR_IMAGE_PIXELMAP_CROSS_THREAD);
    }

    if (operation == PurgeableOperation::QUERY) {
        bool associated = false;
#ifdef IMAGE_PURGEABLE_PIXELMAP
        if (!nativePixelMap->GetPurgeableStatus(associated)) {
            return ThrowPurgeableError(env, ERR_IMAGE_PURGEABLE_QUERY_FAILED);
        }
#endif
        napi_value queryResult = nullptr;
        status = napi_get_boolean(env, associated, &queryResult);
        if (!IMG_IS_OK(status)) {
            IMAGE_LOGE("Purgeable operation failed to create query result, status:%{public}d", status);
            return ThrowPurgeableError(env, ERR_IMAGE_PIXELMAP_NAPI_FAILED);
        }
        return queryResult;
    }
#ifdef IMAGE_PURGEABLE_PIXELMAP
    if (operation == PurgeableOperation::DISABLE) {
        bool unsupported = false;
        if (!nativePixelMap->DisablePurgeable(unsupported)) {
            return ThrowPurgeableError(env, unsupported ? ERR_MEDIA_UNSUPPORT_OPERATION :
                ERR_IMAGE_PURGEABLE_PIN_FAILED);
        }
        return result;
    }
    bool shouldPin = operation == PurgeableOperation::PIN;
    bool unsupported = false;
    bool success = shouldPin ? nativePixelMap->PinPurgeableMemory(unsupported) :
        nativePixelMap->UnpinPurgeableMemory(unsupported);
    if (!success) {
        IMAGE_LOGE("Purgeable operation failed, operation:%{public}d, unsupported:%{public}d",
            static_cast<int>(operation), unsupported);
        return ThrowPurgeableError(env, unsupported ? ERR_MEDIA_UNSUPPORT_OPERATION :
            (shouldPin ? ERR_IMAGE_PURGEABLE_PIN_FAILED : ERR_IMAGE_PURGEABLE_UNPIN_FAILED));
    }
    return result;
#else
    if (operation == PurgeableOperation::DISABLE) {
        return result;
    }
    IMAGE_LOGE("Purgeable PixelMap feature is disabled, operation:%{public}d", static_cast<int>(operation));
    return ThrowPurgeableError(env, ERR_MEDIA_UNSUPPORT_OPERATION);
#endif
}
}

napi_value PixelMapNapi::PinPurgeableMemory(napi_env env, napi_callback_info info)
{
    return ExecutePurgeableOperation(env, info, PurgeableOperation::PIN);
}

napi_value PixelMapNapi::UnpinPurgeableMemory(napi_env env, napi_callback_info info)
{
    return ExecutePurgeableOperation(env, info, PurgeableOperation::UNPIN);
}

napi_value PixelMapNapi::IsPurgeable(napi_env env, napi_callback_info info)
{
    return ExecutePurgeableOperation(env, info, PurgeableOperation::QUERY);
}

napi_value PixelMapNapi::DisablePurgeable(napi_env env, napi_callback_info info)
{
    return ExecutePurgeableOperation(env, info, PurgeableOperation::DISABLE);
}

static void CloneExec(napi_env env, PixelMapAsyncContext* context)
{
    if (context == nullptr) {
        IMAGE_LOGE("Null context");
        return;
    }
    if (context->status == SUCCESS) {
        if (context->rPixelMap != nullptr) {
            int32_t errorCode = SUCCESS;
            auto clonePixelMap = context->rPixelMap->Clone(errorCode);
            if (clonePixelMap == nullptr) {
                context->status = static_cast<uint32_t>(errorCode);
                IMAGE_LOGE("Clone PixelMap failed");
                return;
            }
            context->alphaMap = std::move(clonePixelMap);
            context->status = SUCCESS;
        } else {
            IMAGE_LOGE("Null native ref");
            context->status = ERR_IMAGE_INIT_ABNORMAL;
        }
    } else {
        context->status = ERR_IMAGE_INIT_ABNORMAL;
        IMAGE_LOGE("Clone has failed. do nothing");
    }
}

static void CloneComplete(napi_env env, napi_status status, void *data)
{
    if (data == nullptr) {
        IMAGE_LOGE("ClonedPixelMapComplete invalid parameter: data is null");
        return;
    }
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
 
    auto context = static_cast<PixelMapAsyncContext*>(data);
    if (context->alphaMap != nullptr) {
        result = PixelMapNapi::CreatePixelMap(env, context->alphaMap);
        context->status = SUCCESS;
    } else {
        context->status = ERR_IMAGE_INIT_ABNORMAL;
    }
    CommonCallbackRoutine(env, context, result);
}

napi_value PixelMapNapi::Clone(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    size_t argCount = NUM_0;
    napi_value thisVar = nullptr;
    IMAGE_LOGD("Clone IN");
    IMG_JS_ARGS(env, info, status, argCount, nullptr, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to arg info"));
    std::unique_ptr<PixelMapAsyncContext> asyncContext = std::make_unique<PixelMapAsyncContext>();
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&asyncContext->nConstructor));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->nConstructor),
        nullptr, IMAGE_LOGE("fail to unwrap context"));
    asyncContext->rPixelMap = asyncContext->nConstructor->nativePixelMap_;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rPixelMap),
        nullptr, IMAGE_LOGE("empty native pixelmap"));
    napi_create_promise(env, &(asyncContext->deferred), &result);
    IMG_NAPI_CHECK_BUILD_ERROR(asyncContext->nConstructor->GetPixelNapiEditable(),
        BuildContextError(env, asyncContext->error, "pixelmap has crossed threads. Clone PixelMap failed",
        ERR_RESOURCE_UNAVAILABLE), IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ClonePixelMapGeneralError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, asyncContext, asyncContext->work),
        result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "Clone",
        [](napi_env env, void *data) {
            auto context = static_cast<PixelMapAsyncContext*>(data);
            CloneExec(env, context);
        }, CloneComplete, asyncContext, asyncContext->work);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to clone deferred async work"));
    return result;
}

napi_value PixelMapNapi::CloneSync(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    size_t argCount = NUM_0;
    napi_value thisVar = nullptr;
    IMG_JS_ARGS(env, info, status, argCount, nullptr, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to arg info"));
    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads. ClonePixelmapSync failed"),
        IMAGE_LOGE("Pixelmap has crossed threads. ClonePixelmapSync failed"));
    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        int32_t errorCode = 0;
        auto clonePixelMap = pixelMapNapi->nativePixelMap_->Clone(errorCode);
        if (clonePixelMap == nullptr) {
            if (errorCode == ERR_IMAGE_INIT_ABNORMAL) {
                return ImageNapiUtils::ThrowExceptionError(env, errorCode, "Initial a empty pixelmap failed");
            }
            if (errorCode == ERR_IMAGE_MALLOC_ABNORMAL) {
                return ImageNapiUtils::ThrowExceptionError(env, errorCode, "Clone pixelmap data failed");
            }
            if (errorCode == ERR_IMAGE_DATA_UNSUPPORT) {
                return ImageNapiUtils::ThrowExceptionError(env, errorCode, "PixelMap type does not support clone");
            }
            if (errorCode == ERR_IMAGE_TOO_LARGE) {
                return ImageNapiUtils::ThrowExceptionError(env, errorCode, "PixelMap Size (byte count) out of range");
            }
            return ImageNapiUtils::ThrowExceptionError(env, errorCode, "Clone PixelMap failed");
        }
        result = PixelMapNapi::CreatePixelMap(env, std::move(clonePixelMap));
    } else {
        return ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INIT_ABNORMAL, "Null Native Ref");
    }
    return result;
}

static void TranslateExec(napi_env env, PixelMapAsyncContext* context)
{
    if (context == nullptr) {
        IMAGE_LOGE("Null context");
        return;
    }
    if (context->status == SUCCESS) {
        if (context->rPixelMap != nullptr) {
            float translateX = 0.0f;
            float translateY = 0.0f;
            if (!ImageNapiUtils::ConvertDoubleToFloat(context->xArg, &translateX) ||
                !ImageNapiUtils::ConvertDoubleToFloat(context->yArg, &translateY)) {
                IMAGE_LOGW("Translation values are non-finite or out of float range, skip translation");
                context->status = SUCCESS;
                return;
            }
            context->rPixelMap->translate(translateX, translateY);
            context->status = SUCCESS;
        } else {
            IMAGE_LOGE("Null native ref");
            context->status = ERR_IMAGE_INIT_ABNORMAL;
        }
    } else {
        IMAGE_LOGD("Translate has failed. do nothing");
    }
}

napi_value PixelMapNapi::Translate(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    nVal.argc = NUM_3;
    napi_value argValue[NUM_3] = {0};
    nVal.argv = argValue;
    if (!prepareNapiEnv(env, info, &nVal)) {
        return nVal.result;
    }
    nVal.context->rPixelMap = nVal.context->nConstructor->nativePixelMap_;

    if (nVal.argc != NUM_2 && nVal.argc != NUM_3) {
        IMAGE_LOGE("Invalid args count");
        nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
    } else {
        if (napi_ok != napi_get_value_double(env, nVal.argv[NUM_0], &(nVal.context->xArg))) {
            IMAGE_LOGE("Arg 0 type mismatch");
            nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
        }
        if (napi_ok != napi_get_value_double(env, nVal.argv[NUM_1], &(nVal.context->yArg))) {
            IMAGE_LOGE("Arg 1 type mismatch");
            nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
        }
    }
    if (nVal.argc >= 1 && ImageNapiUtils::getType(env, nVal.argv[nVal.argc - 1]) == napi_function) {
        napi_create_reference(env, nVal.argv[nVal.argc - 1], nVal.refCount, &(nVal.context->callbackRef));
    }

    if (nVal.context->callbackRef == nullptr) {
        napi_create_promise(env, &(nVal.context->deferred), &(nVal.result));
    }
    IMG_NAPI_CHECK_BUILD_ERROR(nVal.context->nConstructor->GetPixelNapiEditable(),
        BuildContextError(env, nVal.context->error, "pixelmap has crossed threads . Translate failed",
        ERR_RESOURCE_UNAVAILABLE), IMG_CREATE_CREATE_ASYNC_WORK(env, nVal.status, "TranslateGeneralError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, nVal.context, nVal.context->work),
        nVal.result);
    napi_value _resource = nullptr;
    napi_create_string_utf8(env, "Translate", NAPI_AUTO_LENGTH, &_resource);
    nVal.status = napi_create_async_work(env, nullptr, _resource,
        [](napi_env env, void *data) {
            auto context = static_cast<PixelMapAsyncContext*>(data);
            TranslateExec(env, context);
        }, EmptyResultComplete, static_cast<void*>(nVal.context.get()), &(nVal.context->work));

    if (nVal.status == napi_ok) {
        nVal.status = napi_queue_async_work(env, nVal.context->work);
        if (nVal.status == napi_ok) {
            nVal.context.release();
        } else {
            NAPI_CHECK_AND_DELETE_REF(env, nVal.context->callbackRef);
        }
    }
    return nVal.result;
}

napi_value PixelMapNapi::TranslateSync(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status napiStatus;
    uint32_t status = SUCCESS;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_2;
    napi_value argValue[NUM_2] = {0};
    double x = 0;
    double y = 0;

    IMAGE_LOGD("TranslateSync IN");
    IMG_JS_ARGS(env, info, napiStatus, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napiStatus), result, IMAGE_LOGE("fail to napi_get_cb_info"));
    IMG_NAPI_CHECK_RET_D(argCount == NUM_2,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER,
        "TranslateSync failed"),
        IMAGE_LOGE("TranslateSync failed, invalid parameter"));

    if (napi_ok != napi_get_value_double(env, argValue[NUM_0], &x) ||
        napi_ok != napi_get_value_double(env, argValue[NUM_1], &y)) {
        IMAGE_LOGE("get arraybuffer info failed");
        return result;
    }
    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(napiStatus, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . TranslateSync failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . TranslateSync failed"));
    float translateX = 0.0f;
    float translateY = 0.0f;
    if (!ImageNapiUtils::ConvertDoubleToFloat(x, &translateX) ||
        !ImageNapiUtils::ConvertDoubleToFloat(y, &translateY)) {
        IMAGE_LOGW("Translation values are non-finite or out of float range, skip translation");
        return result;
    }

    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        pixelMapNapi->nativePixelMap_->translate(translateX, translateY);
    } else {
        IMAGE_LOGE("Null native ref");
    }
    return result;
}

static void RotateExec(napi_env env, PixelMapAsyncContext* context)
{
    if (context == nullptr) {
        IMAGE_LOGE("Null context");
        return;
    }
    if (context->status == SUCCESS) {
        if (context->rPixelMap != nullptr) {
            float angle = 0.0f;
            if (!ImageNapiUtils::ConvertDoubleToFloat(context->xArg, &angle)) {
                IMAGE_LOGW("Rotation angle is non-finite or out of float range, skip rotation");
                context->status = SUCCESS;
                return;
            }
            context->rPixelMap->rotate(angle);
            context->status = SUCCESS;
        } else {
            IMAGE_LOGE("Null native ref");
            context->status = ERR_IMAGE_INIT_ABNORMAL;
        }
    } else {
        IMAGE_LOGD("Rotate has failed. do nothing");
    }
}

napi_value PixelMapNapi::Rotate(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    nVal.argc = NUM_2;
    napi_value argValue[NUM_2] = {0};
    nVal.argv = argValue;
    IMAGE_LOGD("Rotate IN");
    if (!prepareNapiEnv(env, info, &nVal)) {
        return nVal.result;
    }
    nVal.context->rPixelMap = nVal.context->nConstructor->nativePixelMap_;

    if (nVal.argc != NUM_1 && nVal.argc != NUM_2) {
        IMAGE_LOGE("Invalid args count");
        nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
    } else {
        if (napi_ok != napi_get_value_double(env, nVal.argv[NUM_0], &(nVal.context->xArg))) {
            IMAGE_LOGE("Arg 0 type mismatch");
            nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
        }
    }
    if (nVal.argc >= 1 && ImageNapiUtils::getType(env, nVal.argv[nVal.argc - 1]) == napi_function) {
        napi_create_reference(env, nVal.argv[nVal.argc - 1], nVal.refCount, &(nVal.context->callbackRef));
    }

    if (nVal.context->callbackRef == nullptr) {
        napi_create_promise(env, &(nVal.context->deferred), &(nVal.result));
    }
    IMG_NAPI_CHECK_BUILD_ERROR(nVal.context->nConstructor->GetPixelNapiEditable(),
        BuildContextError(env, nVal.context->error, "pixelmap has crossed threads . Rotate failed",
        ERR_RESOURCE_UNAVAILABLE), IMG_CREATE_CREATE_ASYNC_WORK(env, nVal.status, "RotateGeneralError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, nVal.context, nVal.context->work),
        nVal.result);
    napi_value _resource = nullptr;
    napi_create_string_utf8(env, "Rotate", NAPI_AUTO_LENGTH, &_resource);
    nVal.status = napi_create_async_work(env, nullptr, _resource,
        [](napi_env env, void *data) {
            auto context = static_cast<PixelMapAsyncContext*>(data);
            RotateExec(env, context);
        }, EmptyResultComplete, static_cast<void*>(nVal.context.get()), &(nVal.context->work));

    if (nVal.status == napi_ok) {
        nVal.status = napi_queue_async_work(env, nVal.context->work);
        if (nVal.status == napi_ok) {
            nVal.context.release();
        } else {
            NAPI_CHECK_AND_DELETE_REF(env, nVal.context->callbackRef);
        }
    }
    return nVal.result;
}

napi_value PixelMapNapi::RotateSync(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status napiStatus;
    uint32_t status = SUCCESS;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_1;
    napi_value argValue[NUM_1] = {0};
    double angle = 0;

    IMAGE_LOGD("RotateSync IN");
    IMG_JS_ARGS(env, info, napiStatus, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napiStatus), result, IMAGE_LOGE("fail to napi_get_cb_info"));
    IMG_NAPI_CHECK_RET_D(argCount == NUM_1,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER,
        "RotateSync failed"),
        IMAGE_LOGE("RotateSync failed, invalid parameter"));
    napiStatus = napi_get_value_double(env, argValue[NUM_0], &angle);
    IMG_NAPI_CHECK_RET_D(napiStatus == napi_ok, result, IMAGE_LOGE("get arraybuffer info failed"));
    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(napiStatus, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . RotateSync failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . RotateSync failed"));
    float safeAngle = 0.0f;
    if (!ImageNapiUtils::ConvertDoubleToFloat(angle, &safeAngle)) {
        IMAGE_LOGW("Rotation angle is non-finite or out of float range, skip rotation");
        return result;
    }

    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        pixelMapNapi->nativePixelMap_->rotate(safeAngle);
    } else {
        IMAGE_LOGE("Null native ref");
    }
    return result;
}
static void FlipExec(napi_env env, PixelMapAsyncContext* context)
{
    if (context == nullptr) {
        IMAGE_LOGE("Null context");
        return;
    }
    if (context->status == SUCCESS) {
        if (context->rPixelMap != nullptr) {
            context->rPixelMap->flip(context->xBarg, context->yBarg);
            context->status = SUCCESS;
        } else {
            IMAGE_LOGE("Null native ref");
            context->status = ERR_IMAGE_INIT_ABNORMAL;
        }
    } else {
        IMAGE_LOGD("Flip has failed. do nothing");
    }
}

napi_value PixelMapNapi::Flip(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    nVal.argc = NUM_3;
    napi_value argValue[NUM_3] = {0};
    nVal.argv = argValue;
    if (!prepareNapiEnv(env, info, &nVal)) {
        return nVal.result;
    }
    nVal.context->rPixelMap = nVal.context->nConstructor->nativePixelMap_;

    if (nVal.argc != NUM_2 && nVal.argc != NUM_3) {
        IMAGE_LOGE("Invalid args count");
        nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
    } else {
        if (napi_ok != napi_get_value_bool(env, nVal.argv[NUM_0], &(nVal.context->xBarg))) {
            IMAGE_LOGE("Arg 0 type mismatch");
            nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
        }
        if (napi_ok != napi_get_value_bool(env, nVal.argv[NUM_1], &(nVal.context->yBarg))) {
            IMAGE_LOGE("Arg 1 type mismatch");
            nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
        }
    }
    if (nVal.argc >= 1 && ImageNapiUtils::getType(env, nVal.argv[nVal.argc - 1]) == napi_function) {
        napi_create_reference(env, nVal.argv[nVal.argc - 1], nVal.refCount, &(nVal.context->callbackRef));
    }

    if (nVal.context->callbackRef == nullptr) {
        napi_create_promise(env, &(nVal.context->deferred), &(nVal.result));
    }
    IMG_NAPI_CHECK_BUILD_ERROR(nVal.context->nConstructor->GetPixelNapiEditable(),
        BuildContextError(env, nVal.context->error, "pixelmap has crossed threads . Flip failed",
        ERR_RESOURCE_UNAVAILABLE), IMG_CREATE_CREATE_ASYNC_WORK(env, nVal.status, "FlipGeneralError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, nVal.context, nVal.context->work), nVal.result);
    napi_value _resource = nullptr;
    napi_create_string_utf8(env, "Flip", NAPI_AUTO_LENGTH, &_resource);
    nVal.status = napi_create_async_work(env, nullptr, _resource,
        [](napi_env env, void *data) {
            auto context = static_cast<PixelMapAsyncContext*>(data);
            FlipExec(env, context);
        }, EmptyResultComplete, static_cast<void*>(nVal.context.get()), &(nVal.context->work));

    if (nVal.status == napi_ok) {
        nVal.status = napi_queue_async_work(env, nVal.context->work);
        if (nVal.status == napi_ok) {
            nVal.context.release();
        } else {
            NAPI_CHECK_AND_DELETE_REF(env, nVal.context->callbackRef);
        }
    }
    return nVal.result;
}

napi_value PixelMapNapi::FlipSync(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status napiStatus;
    uint32_t status = SUCCESS;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_2;
    napi_value argValue[NUM_2] = {0};
    bool xBarg = 0;
    bool yBarg = 0;

    IMAGE_LOGD("FlipSync IN");
    IMG_JS_ARGS(env, info, napiStatus, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napiStatus), result, IMAGE_LOGE("fail to napi_get_cb_info"));
    IMG_NAPI_CHECK_RET_D(argCount == NUM_2,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER,
        "FlipSync failed"),
        IMAGE_LOGE("FlipSync failed, invalid parameter"));

    if (napi_ok != napi_get_value_bool(env, argValue[NUM_0], &xBarg)) {
        IMAGE_LOGE("Arg 0 type mismatch");
        status = COMMON_ERR_INVALID_PARAMETER;
    }
    if (napi_ok != napi_get_value_bool(env, argValue[NUM_1], &yBarg)) {
        IMAGE_LOGE("Arg 1 type mismatch");
        status = COMMON_ERR_INVALID_PARAMETER;
    }

    IMG_NAPI_CHECK_RET_D(status == SUCCESS, result, IMAGE_LOGE("FlipSync failed, invalid parameter"));

    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(napiStatus, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . FlipSync failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . FlipSync failed"));

    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        pixelMapNapi->nativePixelMap_->flip(xBarg, yBarg);
    } else {
        IMAGE_LOGE("Null native ref");
    }
    return result;
}

static void CropExec(napi_env env, PixelMapAsyncContext* context)
{
    if (context == nullptr) {
        IMAGE_LOGE("Null context");
        return;
    }
    if (context->status == SUCCESS) {
        if (context->rPixelMap != nullptr) {
            context->status = context->rPixelMap->crop(context->area.region);
        } else {
            IMAGE_LOGE("Null native ref");
            context->status = ERR_IMAGE_INIT_ABNORMAL;
        }
    } else {
        IMAGE_LOGD("Crop has failed. do nothing");
    }
}

napi_value PixelMapNapi::Crop(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    nVal.argc = NUM_2;
    napi_value argValue[NUM_2] = {0};
    nVal.argv = argValue;
    IMAGE_LOGD("Crop IN");
    if (!prepareNapiEnv(env, info, &nVal)) {
        return nVal.result;
    }
    nVal.context->rPixelMap = nVal.context->nConstructor->nativePixelMap_;

    if (nVal.argc != NUM_1 && nVal.argc != NUM_2) {
        IMAGE_LOGE("Invalid args count");
        nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
    } else {
        if (!parseRegion(env, nVal.argv[NUM_0], &(nVal.context->area.region))) {
            IMAGE_LOGE("Region type mismatch");
            nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
        }
    }
    if (nVal.argc >= 1 && ImageNapiUtils::getType(env, nVal.argv[nVal.argc - 1]) == napi_function) {
        napi_create_reference(env, nVal.argv[nVal.argc - 1], nVal.refCount, &(nVal.context->callbackRef));
    }

    if (nVal.context->callbackRef == nullptr) {
        napi_create_promise(env, &(nVal.context->deferred), &(nVal.result));
    }
    IMG_NAPI_CHECK_BUILD_ERROR(nVal.context->nConstructor->GetPixelNapiEditable(),
        BuildContextError(env, nVal.context->error, "pixelmap has crossed threads . Crop failed",
        ERR_RESOURCE_UNAVAILABLE), IMG_CREATE_CREATE_ASYNC_WORK(env, nVal.status, "CropGeneralError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, nVal.context, nVal.context->work),
        nVal.result);
    napi_value _resource = nullptr;
    napi_create_string_utf8(env, "CropExec", NAPI_AUTO_LENGTH, &_resource);
    nVal.status = napi_create_async_work(env, nullptr, _resource,
        [](napi_env env, void *data) {
            auto context = static_cast<PixelMapAsyncContext*>(data);
            CropExec(env, context);
        }, EmptyResultComplete, static_cast<void*>(nVal.context.get()), &(nVal.context->work));

    if (nVal.status == napi_ok) {
        nVal.status = napi_queue_async_work(env, nVal.context->work);
        if (nVal.status == napi_ok) {
            nVal.context.release();
        } else {
            NAPI_CHECK_AND_DELETE_REF(env, nVal.context->callbackRef);
        }
    }
    return nVal.result;
}

napi_value PixelMapNapi::CropSync(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status napiStatus;
    uint32_t status = SUCCESS;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_1;
    napi_value argValue[NUM_1] = {0};
    Rect region;

    IMAGE_LOGD("CropSync IN");
    IMG_JS_ARGS(env, info, napiStatus, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napiStatus), result, IMAGE_LOGE("fail to napi_get_cb_info"));
    IMG_NAPI_CHECK_RET_D(argCount == NUM_1,
        ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER,
        "CropSync failed"),
        IMAGE_LOGE("CropSync failed, invalid parameter"));
    if (!parseRegion(env, argValue[NUM_0], &region)) {
        IMAGE_LOGE("Region type mismatch");
        return result;
    }

    PixelMapNapi* pixelMapNapi = nullptr;
    status = napi_unwrap(env, thisVar, reinterpret_cast<void**>(&pixelMapNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(napiStatus, pixelMapNapi), result, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(pixelMapNapi->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . CropSync failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . CropSync failed"));

    if (pixelMapNapi->nativePixelMap_ != nullptr) {
        status = pixelMapNapi->nativePixelMap_->crop(region);
        if (status != SUCCESS) {
            IMAGE_LOGE("CropSync failed");
        }
    } else {
        IMAGE_LOGE("Null native ref");
    }
    return result;
}

// Builds the error object toSdr() reports for a failed context.
static void CreateToSdrErrorObj(napi_env env, const PixelMapAsyncContext *context, napi_value &error)
{
#if defined(IS_EMULATOR)
    if (context->status == ERR_IMAGE_EMULATOR_UNSUPPORT) {
        ImageNapiUtils::CreateErrorObj(env, error, context->status, "Capability not supported on emulator.", true);
        return;
    }
#endif
    if (context->status == ERR_MEDIA_INVALID_OPERATION) {
        ImageNapiUtils::CreateErrorObj(env, error, context->status, "The pixelmap is not hdr.");
    } else if (context->status == IMAGE_RESULT_GET_SURFAC_FAILED) {
        ImageNapiUtils::CreateErrorObj(env, error, ERR_MEDIA_INVALID_OPERATION, "Alloc new memory failed.");
    } else if (context->status == ERR_RESOURCE_UNAVAILABLE) {
        ImageNapiUtils::CreateErrorObj(env, error, ERR_MEDIA_INVALID_OPERATION, "Pixelmap is not editable");
    } else {
        ImageNapiUtils::CreateErrorObj(env, error, ERR_MEDIA_INVALID_OPERATION, "Internal error.");
    }
}

STATIC_COMPLETE_FUNC(ToSdr)
{
    auto context = static_cast<PixelMapAsyncContext*>(data);
    if (context == nullptr) {
        IMAGE_LOGE("ToSdrComplete context is nullptr");
        return;
    }
    napi_value result[NUM_2] = {0};
    napi_value retVal;
    napi_value callback = nullptr;
    napi_get_undefined(env, &result[NUM_0]);
    napi_get_undefined(env, &result[NUM_1]);

    napi_handle_scope scope = nullptr;
    napi_open_handle_scope(env, &scope);
    if (scope == nullptr) {
        IMAGE_LOGE("ToSdrComplete scope is nullptr");
        return;
    }
    if (context->status == SUCCESS) {
        napi_value value = nullptr;
        napi_get_undefined(env, &value);
        result[NUM_1] = value;
    } else {
        CreateToSdrErrorObj(env, context, result[NUM_0]);
    }
    if (context->deferred) {
        if (context->status == SUCCESS) {
            napi_resolve_deferred(env, context->deferred, result[NUM_1]);
        } else {
            napi_reject_deferred(env, context->deferred, result[NUM_0]);
        }
    } else {
        napi_get_reference_value(env, context->callbackRef, &callback);
        napi_call_function(env, nullptr, callback, NUM_2, result, &retVal);
        NAPI_CHECK_AND_DELETE_REF(env, context->callbackRef);
    }
    napi_delete_async_work(env, context->work);
    napi_close_handle_scope(env, scope);
    delete context;
    context = nullptr;
}

static void ToSdrExec(napi_env env, PixelMapAsyncContext* context)
{
    if (context == nullptr) {
        IMAGE_LOGE("ToSdrExec null context");
        return;
    }
#if defined(IS_EMULATOR)
    // HDR to SDR conversion depends on VPE, which is not supported on emulator.
    IMAGE_LOGE("ToSdr is unsupported on emulator.");
    context->status = ERR_IMAGE_EMULATOR_UNSUPPORT;
    return;
#endif
    if (!context->nConstructor->GetPixelNapiEditable()) {
        IMAGE_LOGE("ToSdrExec pixelmap is not editable");
        context->status = ERR_RESOURCE_UNAVAILABLE;
        return;
    }
    if (context->status == SUCCESS) {
        if (context->rPixelMap != nullptr) {
            context->status = context->rPixelMap->ToSdr();
        } else {
            IMAGE_LOGE("ToSdrExec null native ref");
            context->status = ERR_IMAGE_INIT_ABNORMAL;
        }
    } else {
        IMAGE_LOGI("ToSdrExec has failed. Do nothing");
    }
}

napi_value PixelMapNapi::ToSdr(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    nVal.argc = NUM_1;
    napi_value argValue[NUM_1] = {0};
    nVal.argv = argValue;
    if (!prepareNapiEnv(env, info, &nVal)) {
        IMAGE_LOGI("ToSdr prepare napi env failed");
        return nVal.result;
    }
    nVal.context->rPixelMap = nVal.context->nConstructor->nativePixelMap_;
    napi_create_promise(env, &(nVal.context->deferred), &(nVal.result));
    napi_value _resource = nullptr;
    napi_create_string_utf8(env, "ToSdrExec", NAPI_AUTO_LENGTH, &_resource);
    nVal.status = napi_create_async_work(env, nullptr, _resource,
        [](napi_env env, void* data) {
            auto context = static_cast<PixelMapAsyncContext*>(data);
            ToSdrExec(env, context);
        }, ToSdrComplete, static_cast<void*>(nVal.context.get()), &(nVal.context->work));

    if (nVal.status == napi_ok) {
        nVal.status = napi_queue_async_work(env, nVal.context->work);
        if (nVal.status == napi_ok) {
            nVal.context.release();
        }
    }
    return nVal.result;
}

napi_value PixelMapNapi::GetColorSpace(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    nVal.argc = NUM_0;
    IMAGE_LOGD("GetColorSpace IN");
    napi_get_undefined(env, &nVal.result);
    if (!prepareNapiEnv(env, info, &nVal)) {
        return ImageNapiUtils::ThrowExceptionError(
            env, ERR_IMAGE_INVALID_PARAMETER, "Fail to unwrap context");
    }
    if (nVal.argc != NUM_0) {
        return ImageNapiUtils::ThrowExceptionError(
            env, ERR_IMAGE_INVALID_PARAMETER, "Invalid args count");
    }
    IMG_NAPI_CHECK_RET_D(nVal.context->nConstructor->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . GetColorSpace failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . GetColorSpace failed"));
#ifdef IMAGE_COLORSPACE_FLAG
    if (nVal.context->nConstructor->nativePixelMap_ == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(
            env, ERR_IMAGE_DATA_ABNORMAL, "Invalid native pixelmap");
    }
    auto grCS = nVal.context->nConstructor->nativePixelMap_->InnerGetGrColorSpacePtr();
    if (grCS == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(
            env, ERR_IMAGE_DATA_UNSUPPORT, "No colorspace in pixelmap");
    }
    auto resultValue = ColorManager::CreateJsColorSpaceObject(env, grCS);
    nVal.result = reinterpret_cast<napi_value>(resultValue);
#else
    return ImageNapiUtils::ThrowExceptionError(
        env, ERR_INVALID_OPERATION, "Unsupported operation");
#endif
    return nVal.result;
}

napi_value PixelMapNapi::SetColorSpace(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    nVal.argc = NUM_1;
    napi_value argValue[NUM_1] = {0};
    nVal.argv = argValue;
    IMAGE_LOGD("SetColorSpace IN");
    napi_get_undefined(env, &nVal.result);
    if (!prepareNapiEnv(env, info, &nVal)) {
        return ImageNapiUtils::ThrowExceptionError(
            env, ERR_IMAGE_INVALID_PARAMETER, "Fail to unwrap context");
    }
    if (nVal.argc != NUM_1) {
        return ImageNapiUtils::ThrowExceptionError(
            env, ERR_IMAGE_INVALID_PARAMETER, "Invalid args count");
    }
    IMG_NAPI_CHECK_RET_D(nVal.context->nConstructor->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . SetColorSpace failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . SetColorSpace failed"));
#ifdef IMAGE_COLORSPACE_FLAG
    nVal.context->colorSpace = ColorManager::GetColorSpaceByJSObject(env, nVal.argv[NUM_0]);
    if (nVal.context->colorSpace == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(
            env, ERR_IMAGE_INVALID_PARAMETER, "ColorSpace mismatch");
    }
    nVal.context->nConstructor->nativePixelMap_->InnerSetColorSpace(*(nVal.context->colorSpace));
#else
    return ImageNapiUtils::ThrowExceptionError(
        env, ERR_INVALID_OPERATION, "Unsupported operation");
#endif
    return nVal.result;
}

napi_value PixelMapNapi::Marshalling(napi_env env, napi_callback_info info)
{
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    NapiValues nVal;
    nVal.argc = NUM_1;
    napi_value argValue[NUM_1] = {0};
    nVal.argv = argValue;
    IMAGE_LOGD("Marshalling IN");

    if (!prepareNapiEnv(env, info, &nVal)) {
        return ImageNapiUtils::ThrowExceptionError(
            env, ERR_IMAGE_INVALID_PARAMETER, "Fail to unwrap context");
    }
    nVal.context->rPixelMap = nVal.context->nConstructor->nativePixelMap_;
    if (nVal.context->rPixelMap == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(env, ERR_IPC, "marshalling pixel map to parcel failed.");
    }
    if (nVal.argc != NUM_0 && nVal.argc != NUM_1) {
        return ImageNapiUtils::ThrowExceptionError(
            env, ERR_IMAGE_INVALID_PARAMETER, "Invalid args count");
    }
    NAPI_MessageSequence *napiSequence = nullptr;
    napi_status status = napi_unwrap(env, nVal.argv[0], reinterpret_cast<void**>(&napiSequence));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, napiSequence), nullptr, IMAGE_LOGE("Failed to unwrap message sequence"));

    std::lock_guard<std::mutex> messageSequenceLock(ImageNapiUtils::GetMessageSequenceMutex(napiSequence));
    auto messageParcel = napiSequence->GetMessageParcel();
    if (messageParcel == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(
            env, ERR_IPC, "marshalling pixel map to parcel failed.");
    }
    bool st = nVal.context->rPixelMap->Marshalling(*messageParcel);
    if (!st) {
        return ImageNapiUtils::ThrowExceptionError(
            env, ERR_IPC, "marshalling pixel map to parcel failed.");
    }
    return nVal.result;
#else
    napi_value result = nullptr;
    return result;
#endif
}

static void ApplyColorSpaceExec(napi_env env, PixelMapAsyncContext* context)
{
    if (context == nullptr) {
        IMAGE_LOGE("Null context");
        return;
    }
    if (context->status != SUCCESS) {
        IMAGE_LOGD("ApplyColorSpace has failed. do nothing");
        return;
    }
    if (context->rPixelMap == nullptr || context->colorSpace == nullptr) {
        context->status = ERR_IMAGE_INIT_ABNORMAL;
        IMAGE_LOGE("ApplyColorSpace Null native ref");
        return;
    }
    context->status = context->rPixelMap->ApplyColorSpace(*(context->colorSpace));
}

static void ParseColorSpaceVal(napi_env env, napi_value val, PixelMapAsyncContext* context)
{
    if (context == nullptr) {
        IMAGE_LOGE("Null context");
        return;
    }

#ifdef IMAGE_COLORSPACE_FLAG
    context->colorSpace = ColorManager::GetColorSpaceByJSObject(env, val);
    if (context->colorSpace == nullptr) {
        context->status = ERR_IMAGE_INVALID_PARAMETER;
    }
#else
    Val.context->status = ERR_IMAGE_DATA_UNSUPPORT;
#endif
}

napi_value PixelMapNapi::ApplyColorSpace(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    nVal.argc = NUM_2;
    napi_value argValue[NUM_2] = {0};
    nVal.argv = argValue;
    IMAGE_LOGD("ApplyColorSpace IN");
    if (!prepareNapiEnv(env, info, &nVal)) {
        return nVal.result;
    }
    nVal.context->rPixelMap = nVal.context->nConstructor->nativePixelMap_;

    if (nVal.argc != NUM_1 && nVal.argc != NUM_2) {
        IMAGE_LOGE("Invalid args count");
        nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
    } else {
        ParseColorSpaceVal(env, nVal.argv[NUM_0], nVal.context.get());
    }
    if (nVal.argc >= NUM_1 && ImageNapiUtils::getType(env, nVal.argv[nVal.argc - 1]) == napi_function) {
        napi_create_reference(env, nVal.argv[nVal.argc - 1], nVal.refCount, &(nVal.context->callbackRef));
    }

    if (nVal.context->callbackRef == nullptr) {
        napi_create_promise(env, &(nVal.context->deferred), &(nVal.result));
    }
    IMG_NAPI_CHECK_BUILD_ERROR(nVal.context->nConstructor->GetPixelNapiEditable(),
        BuildContextError(env, nVal.context->error, "pixelmap has crossed threads . ApplyColorSpace failed",
        ERR_RESOURCE_UNAVAILABLE), IMG_CREATE_CREATE_ASYNC_WORK(env, nVal.status, "ApplyColorSpaceGeneralError",
        [](napi_env env, void *data) {}, GeneralErrorComplete, nVal.context, nVal.context->work),
        nVal.result);
    napi_value _resource = nullptr;
    napi_create_string_utf8(env, "ApplyColorSpace", NAPI_AUTO_LENGTH, &_resource);
    nVal.status = napi_create_async_work(env, nullptr, _resource, [](napi_env env, void *data) {
            auto context = static_cast<PixelMapAsyncContext*>(data);
            ApplyColorSpaceExec(env, context);
        }, EmptyResultComplete, static_cast<void*>(nVal.context.get()), &(nVal.context->work));

    if (nVal.status == napi_ok) {
        nVal.status = napi_queue_async_work(env, nVal.context->work);
        if (nVal.status == napi_ok) {
            nVal.context.release();
        } else {
            NAPI_CHECK_AND_DELETE_REF(env, nVal.context->callbackRef);
        }
    }
    return nVal.result;
}

napi_value PixelMapNapi::SetTransferDetached(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    napi_value argValue[NUM_1];
    nVal.argc = NUM_1;
    nVal.argv = argValue;
    napi_status status = napi_invalid_arg;
    napi_get_undefined(env, &nVal.result);
    if (!prepareNapiEnv(env, info, &nVal)) {
        return ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE, "Fail to unwrap context");
    }
    bool detach;
    status = napi_get_value_bool(env, nVal.argv[NUM_0], &detach);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "SetTransferDetached get detach failed"),
        IMAGE_LOGE("SetTransferDetached get detach failed"));
    nVal.context->nConstructor->SetTransferDetach(detach);
    return nVal.result;
}

static bool IsMatchFormatType(FormatType type, PixelFormat format)
{
    if (type == FormatType::YUV) {
        switch (format) {
            case PixelFormat::NV21:
            case PixelFormat::NV12:
            case PixelFormat::YCBCR_P010:
            case PixelFormat::YCRCB_P010:{
                return true;
            }
            default:{
                return false;
            }
        }
    } else if (type == FormatType::RGB) {
        switch (format) {
            case PixelFormat::ARGB_8888:
            case PixelFormat::RGB_565:
            case PixelFormat::RGBA_8888:
            case PixelFormat::BGRA_8888:
            case PixelFormat::RGB_888:
            case PixelFormat::RGBA_F16:
            case PixelFormat::RGBA_1010102:{
                return true;
            }
            default:{
                return false;
            }
        }
    } else if (type == FormatType::ASTC) {
        switch (format) {
            case PixelFormat::ASTC_4x4:{
                return true;
            }
            default:{
                return false;
            }
        }
    } else {
        return false;
    }
}

STATIC_EXEC_FUNC(GeneralError)
{
    if (data == nullptr) {
        IMAGE_LOGE("GeneralErrorExec invalid parameter: data is null");
        return;
    }
    auto context = static_cast<PixelMapAsyncContext*>(data);
    context->status = IMAGE_RESULT_CREATE_FORMAT_CONVERT_FAILED;
}

static FormatType TypeFormat(PixelFormat &pixelForamt)
{
    switch (pixelForamt) {
        case PixelFormat::ARGB_8888:
        case PixelFormat::RGB_565:
        case PixelFormat::RGBA_8888:
        case PixelFormat::BGRA_8888:
        case PixelFormat::RGB_888:
        case PixelFormat::RGBA_F16:
        case PixelFormat::RGBA_1010102:{
            return FormatType::RGB;
        }
        case PixelFormat::NV21:
        case PixelFormat::NV12:
        case PixelFormat::YCBCR_P010:
        case PixelFormat::YCRCB_P010:{
            return FormatType::YUV;
        }
        case PixelFormat::ASTC_4x4:{
            return FormatType::ASTC;
        }
        default:
            return FormatType::UNKNOWN;
    }
}

static uint32_t GetNativePixelMapInfo(napi_env &env, PixelMapAsyncContext* context)
{
    if (context == nullptr) {
        IMAGE_LOGE("GetNativePixelMapInfo invalid parameter: context is null");
        return ERROR;
    }

    PixelFormat destPixelFormat = context->destFormat;
    std::shared_ptr<PixelMap> pixelMap = nullptr;
    IMG_NAPI_CHECK_BUILD_ERROR(IsMatchFormatType(context->dstFormatType, destPixelFormat),
        BuildContextError(env, context->error, "dest format is wrong!", ERR_IMAGE_INVALID_PARAMETER),
        context->status = ERR_IMAGE_INVALID_PARAMETER, ERR_IMAGE_INVALID_PARAMETER);
    IMG_NAPI_CHECK_BUILD_ERROR(IsMatchFormatType(context->srcFormatType, context->rPixelMap->GetPixelFormat()),
        BuildContextError(env, context->error, "source format is wrong!", ERR_IMAGE_INVALID_PARAMETER),
        context->status = ERR_IMAGE_INVALID_PARAMETER, ERR_IMAGE_INVALID_PARAMETER);
    return SUCCESS;
}

static uint32_t GetNativeConvertInfo(napi_env &env, napi_callback_info &info, PixelMapAsyncContext* context)
{
    if (context == nullptr) {
        IMAGE_LOGE("GetNativeConvertInfo invalid parameter: context is null");
        return ERROR;
    }

    napi_status status = napi_invalid_arg;
    napi_value thisVar = nullptr;
    size_t argc = NUM_1;
    napi_value argv[NUM_1] = {nullptr};
    IMG_JS_ARGS(env, info, status, argc, argv, thisVar);
    IMG_NAPI_CHECK_BUILD_ERROR(IMG_IS_OK(status),
        BuildContextError(env, context->error, "fail to napi_get_cb_info", ERROR), context->status = ERROR, ERROR);
    IMG_NAPI_CHECK_BUILD_ERROR(argc == NUM_1,
        BuildContextError(env, context->error, "incorrect number of parametersarguments!", ERR_IMAGE_INVALID_PARAMETER),
        context->status = ERR_IMAGE_INVALID_PARAMETER, ERR_IMAGE_INVALID_PARAMETER);
    napi_value constructor = nullptr;
    napi_value global = nullptr;
    napi_get_global(env, &global);
    status = napi_get_named_property(env, global, "PixelFormat", &constructor);
    IMG_NAPI_CHECK_BUILD_ERROR(IMG_IS_OK(status),
        BuildContextError(env, context->error, "Get PixelMapNapi property failed!", ERR_IMAGE_PROPERTY_NOT_EXIST),
        context->status = ERR_IMAGE_PROPERTY_NOT_EXIST, ERR_IMAGE_PROPERTY_NOT_EXIST);

    bool isPixelFormat = false;
    if (context->destFormat == PixelFormat::UNKNOWN) {
        isPixelFormat = false;
    } else {
        isPixelFormat = true;
    }

    if (isPixelFormat) {
        return GetNativePixelMapInfo(env, context);
    }
    IMG_NAPI_CHECK_BUILD_ERROR(false,
        BuildContextError(env, context->error, "wrong arguments!", ERR_IMAGE_INVALID_PARAMETER),
        context->status = ERR_IMAGE_INVALID_PARAMETER, ERR_IMAGE_INVALID_PARAMETER);
}

static napi_value Convert(napi_env &env, napi_callback_info &info, FormatType srcFormatType, std::string workName,
    PixelMapAsyncContext* context)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    if (context == nullptr) {
        return nullptr;
    }
    context->status = SUCCESS;
    context->srcFormatType = srcFormatType;
    uint32_t ret = GetNativeConvertInfo(env, info, context);
    napi_create_promise(env, &(context->deferred), &result);
    PixelMapAsyncContextPtr asyncContext = std::make_unique<PixelMapAsyncContext>(*context);
    IMG_NAPI_CHECK_BUILD_ERROR(asyncContext->error == nullptr,
        asyncContext->status = IMAGE_RESULT_CREATE_FORMAT_CONVERT_FAILED,
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, (workName + "GeneralError").c_str(),
        GeneralErrorExec, GeneralErrorComplete, asyncContext, asyncContext->work),
        result);

    IMG_NAPI_CHECK_BUILD_ERROR(ret == SUCCESS,
        BuildContextError(env, asyncContext->error, "get native convert info failed!", ret),
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, (workName + "GeneralError").c_str(),
        GeneralErrorExec, GeneralErrorComplete, asyncContext, asyncContext->work),
        result);

    context->status = ImageFormatConvert::ConvertImageFormat(context->rPixelMap, context->destFormat);
    if (context->status == SUCCESS) {
        ImageUtils::FlushSurfaceBuffer(const_cast<PixelMap*>(context->rPixelMap.get()));
        result = PixelMapNapi::CreatePixelMap(env, context->rPixelMap);
        return result;
    }
    return result;
}

static napi_value YUVToRGB(napi_env env, napi_callback_info &info, PixelMapAsyncContext* context)
{
    return Convert(env, info, FormatType::YUV, "YUVToRGB", context);
}

static napi_value RGBToYUV(napi_env env, napi_callback_info &info,  PixelMapAsyncContext* context)
{
    return Convert(env, info, FormatType::RGB, "RGBToYUV", context);
}

static napi_value ASTCToRGB(napi_env env, napi_callback_info &info, PixelMapAsyncContext* context)
{
    return Convert(env, info, FormatType::ASTC, "ASTCToRGB", context);
}

static napi_value PixelFormatConvert(napi_env env, napi_callback_info &info, PixelMapAsyncContext* context)
{
    if (context == nullptr) {
        IMAGE_LOGE("PixelFormatConvert invalid parameter: context is null");
        return nullptr;
    }

    napi_value result = nullptr;
    napi_create_promise(env, &(context->deferred), &result);
    PixelFormat dstFormat = context->destFormat;

    if (dstFormat != PixelFormat::UNKNOWN) {
        context->dstFormatType = TypeFormat(dstFormat);
        if (context->dstFormatType == FormatType::YUV &&
            (context->srcFormatType == FormatType::UNKNOWN || context->srcFormatType == FormatType::RGB)) {
            result = RGBToYUV(env, info, context);
        } else if ((context->dstFormatType == FormatType::RGB) &&
            (context->srcFormatType == FormatType::UNKNOWN || context->srcFormatType == FormatType::YUV)) {
            result = YUVToRGB(env, info, context);
        } else if ((context->dstFormatType == FormatType::RGB) && (context->srcFormatType == FormatType::ASTC)) {
            result = ASTCToRGB(env, info, context);
        }
    }
    return result;
}

napi_value PixelMapNapi::ConvertPixelMapFormat(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    napi_value argValue[NUM_2];
    size_t argc = NUM_2;
    nVal.argc = argc;
    nVal.argv = argValue;

    if (!prepareNapiEnv(env, info, &nVal)) {
        return nVal.result;
    }
    if (!nVal.context) {
        return nullptr;
    }
    nVal.context->rPixelMap = nVal.context->nConstructor->nativePixelMap_;
    if (nVal.argc >= 1 && ImageNapiUtils::getType(env, nVal.argv[nVal.argc - 1]) == napi_function) {
        napi_create_reference(env, nVal.argv[nVal.argc - 1], nVal.refCount, &(nVal.context->callbackRef));
    }
    napi_get_undefined(env, &nVal.result);
    if (nVal.argc != NUM_1) {
        IMAGE_LOGE("Invalid args count");
        nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
    }

    if (nVal.context->callbackRef == nullptr) {
        napi_create_promise(env, &(nVal.context->deferred), &(nVal.result));
    } else {
        napi_get_undefined(env, &(nVal.result));
    }

    napi_value jsArg = nVal.argv[0];
    int32_t pixelFormatInt;
    napi_get_value_int32(env, jsArg, &pixelFormatInt);
    nVal.context->destFormat = static_cast<PixelFormat>(pixelFormatInt);
    if (nVal.context->nConstructor->nativePixelMap_->GetPixelFormat() == PixelFormat::ASTC_4x4) {
        nVal.context->srcFormatType = FormatType::ASTC;
    }

    if (TypeFormat(nVal.context->destFormat) == FormatType::UNKNOWN) {
        napi_value errCode = nullptr;
        napi_create_int32(env, ERR_IMAGE_INVALID_PARAMETER, &errCode);
        napi_reject_deferred(env, nVal.context->deferred, errCode);
        IMAGE_LOGE("dstFormat is not support or invalid");
        return nVal.result;
    }

    nVal.result = PixelFormatConvert(env, info, nVal.context.get());
    nVal.context->nConstructor->nativePixelMap_ = nVal.context->rPixelMap;
    if (nVal.result == nullptr) {
        return nVal.result;
    }
    return nVal.result;
}

#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
enum HdrMetadataKey : uint32_t {
    HDR_METADATA_TYPE = 0,
    HDR_STATIC_METADATA,
    HDR_DYNAMIC_METADATA,
    HDR_GAINMAP_METADATA,
};

enum HdrMetadataType : uint32_t {
    NONE = 0,
    BASE,
    GAINMAP,
    ALTERNATE,
    INVALID,
};
using namespace OHOS::HDI::Display::Graphic::Common::V1_0;
static std::map<HdrMetadataType, CM_HDR_Metadata_Type> EtsMetadataMap = {
    {NONE, CM_METADATA_NONE},
    {BASE, CM_IMAGE_HDR_VIVID_DUAL},
    {GAINMAP, CM_METADATA_NONE},
    {ALTERNATE, CM_IMAGE_HDR_VIVID_SINGLE},
};

static std::map<CM_HDR_Metadata_Type, HdrMetadataType> MetadataEtsMap = {
    {CM_METADATA_NONE, NONE},
    {CM_IMAGE_HDR_VIVID_DUAL, BASE},
    {CM_IMAGE_HDR_VIVID_SINGLE, ALTERNATE},
};

static double FloatToDouble(float val)
{
    const double precision = 1000000.0;
    val *= precision;
    double result = static_cast<double>(val / precision);
    return result;
}

static bool CreateArrayDouble(napi_env env, napi_value &root, float value, int index)
{
    napi_value node = nullptr;
    if (!CREATE_NAPI_DOUBLE(FloatToDouble(value), node)) {
        return false;
    }
    if (napi_set_element(env, root, index, node) != napi_ok) {
        return false;
    }
    return true;
}

inline napi_value CreateJsNumber(napi_env env, double value)
{
    napi_value result = nullptr;
    napi_create_double(env, value, &result);
    return result;
}

static bool CreateNapiDouble(napi_env env, napi_value &root, float value, std::string name)
{
    napi_value node = CreateJsNumber(env, FloatToDouble(value));
    if (napi_set_named_property(env, root, name.c_str(), node) != napi_ok) {
        return false;
    }
    return true;
}

static bool CreateNapiUint32(napi_env env, napi_value &root, int32_t value, std::string name)
{
    napi_value node = nullptr;
    if (!CREATE_NAPI_INT32(value, node)) {
        return false;
    }

    if (napi_set_named_property(env, root, name.c_str(), node) != napi_ok) {
        return false;
    }
    return true;
}

static bool CreateNapiBool(napi_env env, napi_value &root, bool value, std::string name)
{
    napi_value node = nullptr;
    if (napi_get_boolean(env, value, &node) != napi_ok) {
        return false;
    }
    if (napi_set_named_property(env, root, name.c_str(), node) != napi_ok) {
        return false;
    }
    return true;
}
static napi_value BuildStaticMetadataNapi(napi_env env,
    HDI::Display::Graphic::Common::V1_0::HdrStaticMetadata &staticMetadata)
{
    napi_value metadataValue = nullptr;
    napi_create_object(env, &metadataValue);
    napi_value displayPrimariesX = nullptr;
    napi_create_array_with_length(env, NUM_3, &displayPrimariesX);
    bool status = true;
    status &= CreateArrayDouble(env, displayPrimariesX, staticMetadata.smpte2086.displayPrimaryRed.x, NUM_0);
    status &= CreateArrayDouble(env, displayPrimariesX, staticMetadata.smpte2086.displayPrimaryGreen.x, NUM_1);
    status &= CreateArrayDouble(env, displayPrimariesX, staticMetadata.smpte2086.displayPrimaryBlue.x, NUM_2);
    status &= napi_set_named_property(env, metadataValue, "displayPrimariesX", displayPrimariesX) == napi_ok;
    napi_value displayPrimariesY = nullptr;
    napi_create_array_with_length(env, NUM_3, &displayPrimariesY);
    status &= CreateArrayDouble(env, displayPrimariesY, staticMetadata.smpte2086.displayPrimaryRed.y, NUM_0);
    status &= CreateArrayDouble(env, displayPrimariesY, staticMetadata.smpte2086.displayPrimaryGreen.y, NUM_1);
    status &= CreateArrayDouble(env, displayPrimariesY, staticMetadata.smpte2086.displayPrimaryBlue.y, NUM_2);
    status &= napi_set_named_property(env, metadataValue, "displayPrimariesY", displayPrimariesY) == napi_ok;
    status &= CreateNapiDouble(env, metadataValue, staticMetadata.smpte2086.whitePoint.x, "whitePointX");
    status &= CreateNapiDouble(env, metadataValue, staticMetadata.smpte2086.whitePoint.y, "whitePointY");
    status &= CreateNapiDouble(env, metadataValue, staticMetadata.smpte2086.maxLuminance, "maxLuminance");
    status &= CreateNapiDouble(env, metadataValue, staticMetadata.smpte2086.minLuminance, "minLuminance");
    status &= CreateNapiDouble(env, metadataValue,
        staticMetadata.cta861.maxContentLightLevel, "maxContentLightLevel");
    status &= CreateNapiDouble(env, metadataValue,
        staticMetadata.cta861.maxFrameAverageLightLevel, "maxFrameAverageLightLevel");
    if (!status) {
        IMAGE_LOGD("BuildStaticMetadataNapi failed");
    }
    return metadataValue;
}

static bool BuildGainmapChannel(napi_env env, napi_value &root, HDRVividExtendMetadata & gainmapMetadata, int index)
{
    bool status = true;
    status &= CreateNapiDouble(env, root,
        gainmapMetadata.metaISO.enhanceClippedThreholdMaxGainmap[index], "gainmapMax");
    status &= CreateNapiDouble(env, root,
        gainmapMetadata.metaISO.enhanceClippedThreholdMinGainmap[index], "gainmapMin");
    status &= CreateNapiDouble(env, root,
        gainmapMetadata.metaISO.enhanceMappingGamma[index], "gamma");
    status &= CreateNapiDouble(env, root,
        gainmapMetadata.metaISO.enhanceMappingBaselineOffset[index], "baseOffset");
    status &= CreateNapiDouble(env, root,
        gainmapMetadata.metaISO.enhanceMappingAlternateOffset[index], "alternateOffset");
    return status;
}

static napi_value BuildDynamicMetadataNapi(napi_env env, HDRVividExtendMetadata &gainmapMetadata)
{
    napi_value metadataValue = nullptr;
    napi_create_object(env, &metadataValue);
    bool status = true;
    status &= CreateNapiUint32(env, metadataValue, static_cast<int32_t>(
        gainmapMetadata.metaISO.writeVersion), "writerVersion");
    status &= CreateNapiUint32(env, metadataValue, static_cast<int32_t>(
        gainmapMetadata.metaISO.miniVersion), "miniVersion");
    status &= CreateNapiUint32(env, metadataValue, static_cast<int32_t>(
        gainmapMetadata.metaISO.gainmapChannelNum), "gainmapChannelCount");
    status &= CreateNapiBool(env, metadataValue, static_cast<bool>(
        gainmapMetadata.metaISO.useBaseColorFlag), "useBaseColorFlag");
    status &= CreateNapiDouble(env, metadataValue, gainmapMetadata.metaISO.baseHeadroom, "baseHeadroom");
    status &= CreateNapiDouble(env, metadataValue, gainmapMetadata.metaISO.alternateHeadroom, "alternateHeadroom");
    napi_value array = nullptr;
    napi_create_object(env, &array);
    for (uint32_t i = 0; i < NUM_3; i++) {
        napi_value gainmapChannel = nullptr;
        napi_create_object(env, &gainmapChannel);
        status &= BuildGainmapChannel(env, gainmapChannel, gainmapMetadata, i);
        napi_set_element(env, array, i, gainmapChannel);
    }
    napi_set_named_property(env, metadataValue, "channels", array);
    if (!status) {
        IMAGE_LOGD("BuildDynamicMetadataNapi failed");
    }
    return metadataValue;
}

static napi_status GetStaticMetadata(napi_env env, OHOS::sptr<OHOS::SurfaceBuffer> surfaceBuffer,
    napi_value &metadataValue)
{
    HDI::Display::Graphic::Common::V1_0::HdrStaticMetadata staticMetadata;
    uint32_t vecSize = sizeof(HDI::Display::Graphic::Common::V1_0::HdrStaticMetadata);
    std::vector<uint8_t> staticData;
    if (!VpeUtils::GetSbStaticMetadata(surfaceBuffer, staticData) ||
        (staticData.size() != vecSize)) {
        IMAGE_LOGE("GetSbStaticMetadata failed");
        return napi_invalid_arg;
    }
    if (memcpy_s(&staticMetadata, vecSize, staticData.data(), staticData.size()) != EOK) {
        return napi_invalid_arg;
    }
    metadataValue = BuildStaticMetadataNapi(env, staticMetadata);
    return napi_ok;
}

static napi_status GetDynamicMetadata(napi_env env,
    OHOS::sptr<OHOS::SurfaceBuffer> surfaceBuffer, napi_value &metadataValue)
{
    std::vector<uint8_t> dynamicData;
    if (VpeUtils::GetSbDynamicMetadata(surfaceBuffer, dynamicData) && (dynamicData.size() > 0)) {
        napi_value result = nullptr;
        napi_get_undefined(env, &result);
        ImageNapiUtils::CreateArrayBuffer(env, dynamicData.data(), dynamicData.size(), &result);
        metadataValue = result;
        if (metadataValue == nullptr) {
            return napi_invalid_arg;
        }
        return napi_ok;
    }
    IMAGE_LOGE("GetSbDynamicMetadata failed");
    return napi_invalid_arg;
}

static napi_status GetMetadataType(napi_env env,
    OHOS::sptr<OHOS::SurfaceBuffer> surfaceBuffer, napi_value &metadataValue)
{
    CM_HDR_Metadata_Type type;
    VpeUtils::GetSbMetadataType(surfaceBuffer, type);
    if (MetadataEtsMap.find(type) != MetadataEtsMap.end()) {
        int32_t value = static_cast<int32_t>(MetadataEtsMap[type]);
        std::vector<uint8_t> gainmapData;
        if (type == CM_HDR_Metadata_Type::CM_METADATA_NONE &&
            VpeUtils::GetSbDynamicMetadata(surfaceBuffer, gainmapData) &&
            gainmapData.size() == sizeof(HDRVividExtendMetadata)) {
            value = static_cast<int32_t>(HdrMetadataType::GAINMAP);
        }
        if (!CREATE_NAPI_INT32(value, metadataValue)) {
            return napi_invalid_arg;
        }
        return napi_ok;
    }
    IMAGE_LOGE("GetMetadataType failed");
    return napi_invalid_arg;
}

static napi_status BuildHdrMetadataValue(napi_env env, napi_value argv[],
    std::shared_ptr<PixelMap> pixelMap, napi_value &metadataValue)
{
    uint32_t metadataKey = 0;
    napi_get_value_uint32(env, argv[NUM_0], &metadataKey);
    OHOS::sptr<OHOS::SurfaceBuffer> surfaceBuffer(reinterpret_cast<OHOS::SurfaceBuffer*>(pixelMap->GetFd()));
    if (surfaceBuffer == nullptr) {
        IMAGE_LOGE("BuildHdrMetadataValue surfaceBuffer is nullptr");
        return napi_invalid_arg;
    }
    switch (HdrMetadataKey(metadataKey)) {
        case HDR_METADATA_TYPE:
            return GetMetadataType(env, surfaceBuffer, metadataValue);
            break;
        case HDR_STATIC_METADATA:
            return GetStaticMetadata(env, surfaceBuffer, metadataValue);
            break;
        case HDR_DYNAMIC_METADATA:
            return GetDynamicMetadata(env, surfaceBuffer, metadataValue);
            break;
        case HDR_GAINMAP_METADATA:
            {
                std::vector<uint8_t> gainmapData;
                if (VpeUtils::GetSbDynamicMetadata(surfaceBuffer, gainmapData) &&
                    (gainmapData.size() == sizeof(HDRVividExtendMetadata))) {
                    HDRVividExtendMetadata &gainmapMetadata =
                        *(reinterpret_cast<HDRVividExtendMetadata*>(gainmapData.data()));
                    metadataValue = BuildDynamicMetadataNapi(env, gainmapMetadata);
                    return napi_ok;
                }
                IMAGE_LOGE("GetSbDynamicMetadata failed");
            }
            break;
        default:
            break;
    }
    return napi_invalid_arg;
}

napi_value PixelMapNapi::GetMetadata(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    napi_value argValue[NUM_1];
    nVal.argc = NUM_1;
    nVal.argv = argValue;
    nVal.status = napi_invalid_arg;
    if (!prepareNapiEnv(env, info, &nVal) || !nVal.context || !nVal.context->nConstructor ||
        !nVal.context->nConstructor->nativePixelMap_) {
        return ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER, "Fail to unwrap context");
    }
#if defined(IS_EMULATOR)
    // HDR metadata is carried by the DMA buffer through VPE, which is not supported on emulator.
    return ThrowEmulatorUnsupport(env, "getMetadata");
#endif
    std::shared_ptr<PixelMap> pixelMap = nVal.context->nConstructor->nativePixelMap_;
    if (pixelMap->GetAllocatorType() != AllocatorType::DMA_ALLOC ||
        pixelMap->IsUseDefaultDmaNopadding()) {
        return ImageNapiUtils::ThrowExceptionError(env, ERR_DMA_NOT_EXIST, "Not DMA memory");
    }

    IMG_NAPI_CHECK_RET_D(nVal.context->nConstructor->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . GetMetadata failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . GetMetadata failed"));
    nVal.status = BuildHdrMetadataValue(env, nVal.argv, pixelMap, nVal.result);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(nVal.status),
        ImageNapiUtils::ThrowExceptionError(env, ERR_MEMORY_COPY_FAILED,
        "BuildHdrMetadataValue failed"),
        IMAGE_LOGE("BuildHdrMetadataValue failed"));
    return nVal.result;
}

static HdrMetadataType ParseHdrMetadataType(napi_env env, napi_value &hdrMetadataType)
{
    uint32_t type = 0;
    napi_get_value_uint32(env, hdrMetadataType, &type);
    if (type < HdrMetadataType::INVALID && type >= HdrMetadataType::NONE) {
        return HdrMetadataType(type);
    }
    return HdrMetadataType::INVALID;
}

static bool ParseArrayDoubleNode(napi_env env, napi_value &root, std::vector<float> &vec)
{
    if (root == nullptr) {
        return false;
    }
    bool isArray = false;
    if (napi_is_array(env, root, &isArray) != napi_ok || !isArray) {
        return false;
    }
    uint32_t vecSize = 0;
    if (napi_get_array_length(env, root, &vecSize) != napi_ok || vecSize < METADATA_CHANNEL_COUNT) {
        return false;
    }
    std::vector<float> parsedValues;
    parsedValues.reserve(METADATA_CHANNEL_COUNT);
    for (uint32_t i = 0; i < METADATA_CHANNEL_COUNT; i++) {
        napi_value tempDiv = nullptr;
        if (napi_get_element(env, root, i, &tempDiv) != napi_ok) {
            IMAGE_LOGD("ParseArrayDoubleNode get element failed");
            return false;
        }
        double gamma = 0.0f;
        if (napi_get_value_double(env, tempDiv, &gamma) != napi_ok) {
            IMAGE_LOGD("ParseArrayDoubleNode get value failed");
            return false;
        }
        parsedValues.emplace_back(static_cast<float>(gamma));
    }
    vec = std::move(parsedValues);
    return true;
}

static bool ParseDoubleMetadataNode(napi_env env, napi_value &root,
    std::string name, float &value)
{
    double ret = 0.0;
    if (!GET_DOUBLE_BY_NAME(root, name.c_str(), ret)) {
        IMAGE_LOGI("parse %{public}s failed", name.c_str());
        return false;
    }
    value = static_cast<float>(ret);
    return true;
}

static bool ParseStaticMetadata(napi_env env, napi_value &hdrStaticMetadata, std::vector<uint8_t> &staticMetadataVec)
{
    HDI::Display::Graphic::Common::V1_0::HdrStaticMetadata staticMetadata{};
    napi_value displayX = nullptr;
    std::vector<float> displayPrimariesX;
    if (!GET_NODE_BY_NAME(hdrStaticMetadata, "displayPrimariesX", displayX) ||
        !ParseArrayDoubleNode(env, displayX, displayPrimariesX)) {
        IMAGE_LOGI("parse displayPrimariesX failed");
        return false;
    }
    std::vector<float> displayPrimariesY;
    napi_value displayY = nullptr;
    if (!GET_NODE_BY_NAME(hdrStaticMetadata, "displayPrimariesY", displayY) ||
        !ParseArrayDoubleNode(env, displayY, displayPrimariesY)) {
        IMAGE_LOGI("parse displayPrimariesY failed");
        return false;
    }
    staticMetadata.smpte2086.displayPrimaryRed.x = displayPrimariesX[NUM_0];
    staticMetadata.smpte2086.displayPrimaryRed.y = displayPrimariesY[NUM_0];
    staticMetadata.smpte2086.displayPrimaryGreen.x = displayPrimariesX[NUM_1];
    staticMetadata.smpte2086.displayPrimaryGreen.y = displayPrimariesY[NUM_1];
    staticMetadata.smpte2086.displayPrimaryBlue.x = displayPrimariesX[NUM_2];
    staticMetadata.smpte2086.displayPrimaryBlue.y = displayPrimariesY[NUM_2];
    ParseDoubleMetadataNode(env, hdrStaticMetadata, "whitePointX", staticMetadata.smpte2086.whitePoint.x);
    ParseDoubleMetadataNode(env, hdrStaticMetadata, "whitePointY", staticMetadata.smpte2086.whitePoint.y);
    ParseDoubleMetadataNode(env, hdrStaticMetadata, "maxLuminance", staticMetadata.smpte2086.maxLuminance);
    ParseDoubleMetadataNode(env, hdrStaticMetadata, "minLuminance", staticMetadata.smpte2086.minLuminance);
    ParseDoubleMetadataNode(env, hdrStaticMetadata, "maxContentLightLevel", staticMetadata.cta861.maxContentLightLevel);
    ParseDoubleMetadataNode(env, hdrStaticMetadata, "maxFrameAverageLightLevel",
        staticMetadata.cta861.maxFrameAverageLightLevel);
    uint32_t vecSize = sizeof(HDI::Display::Graphic::Common::V1_0::HdrStaticMetadata);
    if (memcpy_s(staticMetadataVec.data(), vecSize, &staticMetadata, vecSize) != EOK) {
        IMAGE_LOGI("staticMetadataVec memcpy failed");
        return false;
    }
    return true;
}

static bool ParseDynamicMetadata(napi_env env, napi_value &root, std::vector<uint8_t> &dynamicMetadataVec)
{
    void *buffer = nullptr;
    size_t size;
    if (napi_get_arraybuffer_info(env, root, &buffer, &size) != napi_ok) {
        return false;
    }
    dynamicMetadataVec.resize(size);
    if (memcpy_s(dynamicMetadataVec.data(), size, buffer, size) != EOK) {
        return false;
    }
    return true;
}

static bool ParseGainmapChannel(napi_env env, napi_value &root, HDRVividExtendMetadata &extendMetadata, int index)
{
    if (!ParseDoubleMetadataNode(env, root, "gainmapMax",
        extendMetadata.metaISO.enhanceClippedThreholdMaxGainmap[index])) {
        return false;
    }
    if (!ParseDoubleMetadataNode(env, root, "gainmapMin",
        extendMetadata.metaISO.enhanceClippedThreholdMinGainmap[index])) {
        return false;
    }
    if (!ParseDoubleMetadataNode(env, root, "gamma", extendMetadata.metaISO.enhanceMappingGamma[index])) {
        return false;
    }
    if (!ParseDoubleMetadataNode(env, root, "baseOffset", extendMetadata.metaISO.enhanceMappingBaselineOffset[index])) {
        return false;
    }
    if (!ParseDoubleMetadataNode(env, root, "alternateOffset",
        extendMetadata.metaISO.enhanceMappingAlternateOffset[index])) {
        return false;
    }
    return true;
}

static void ParseGainmapNode(napi_env env, napi_value &root, HDRVividExtendMetadata &extendMetadata)
{
    uint32_t isoMetadata = 0;
    if (!GET_UINT32_BY_NAME(root, "writerVersion", isoMetadata)) {
        IMAGE_LOGI("ParseGainmapNode parse writerVersion failed");
    }
    extendMetadata.metaISO.writeVersion = static_cast<unsigned short>(isoMetadata);
    if (!GET_UINT32_BY_NAME(root, "miniVersion", isoMetadata)) {
        IMAGE_LOGI("ParseGainmapNode parse miniVersion failed");
    }
    extendMetadata.metaISO.miniVersion = static_cast<unsigned short>(isoMetadata);
    if (!GET_UINT32_BY_NAME(root, "gainmapChannelCount", isoMetadata)) {
        IMAGE_LOGI("ParseGainmapNode parse gainmapChannelCount failed");
    }
    extendMetadata.metaISO.gainmapChannelNum = static_cast<unsigned char>(isoMetadata);
    bool colorflag = false;
    if (!GET_BOOL_BY_NAME(root, "useBaseColorFlag", colorflag)) {
        IMAGE_LOGI("ParseGainmapNode parse useBaseColorFlag failed");
    }
    extendMetadata.metaISO.useBaseColorFlag = static_cast<unsigned char>(colorflag);
    if (!ParseDoubleMetadataNode(env, root, "baseHeadroom", extendMetadata.metaISO.baseHeadroom)) {
        return;
    }
    if (!ParseDoubleMetadataNode(env, root, "alternateHeadroom", extendMetadata.metaISO.alternateHeadroom)) {
        return;
    }
    napi_value gainmap = nullptr;
    if (!GET_NODE_BY_NAME(root, "channels", gainmap)) {
        return;
    }
    bool isArray = false;
    napi_is_array(env, gainmap, &isArray);
    if (gainmap == nullptr || !isArray) {
        return;
    }
    uint32_t vecSize = 0;
    napi_get_array_length(env, gainmap, &vecSize);
    if (vecSize < METADATA_CHANNEL_COUNT) {
        IMAGE_LOGE("Invalid gainmap channel count: %{public}u, expected at least 3", vecSize);
        return;
    }
    for (uint32_t i = 0; i < METADATA_CHANNEL_COUNT; i++) {
        napi_value tempDiv = nullptr;
        napi_get_element(env, gainmap, i, &tempDiv);
        ParseGainmapChannel(env, tempDiv, extendMetadata, i);
    }
    return;
}

static bool ParseGainmapMetedata(napi_env env, OHOS::Media::PixelMap &pixelmap,
    napi_value &root, std::vector<uint8_t> &gainmapMetadataVec)
{
    HDRVividExtendMetadata extendMetadata;
    #ifdef IMAGE_COLORSPACE_FLAG
    OHOS::ColorManager::ColorSpace colorSpace = pixelmap.InnerGetGrColorSpace();
    uint16_t SS = ColorUtils::ConvertToCMColor(colorSpace.GetColorSpaceName());
    #else
    uint16_t SS = 0;
    #endif
    extendMetadata.baseColorMeta.baseColorPrimary = SS;
    bool colorflag = false;
    if (GET_BOOL_BY_NAME(root, "useBaseColorFlag", colorflag)) {
        extendMetadata.gainmapColorMeta.combineColorPrimary = colorflag ? SS : (uint8_t)CM_BT2020_HLG_FULL;
        extendMetadata.gainmapColorMeta.enhanceDataColorModel = colorflag ? SS : (uint8_t)CM_BT2020_HLG_FULL;
        extendMetadata.gainmapColorMeta.alternateColorPrimary = (uint8_t)CM_BT2020_HLG_FULL;
    }
    ParseGainmapNode(env, root, extendMetadata);
    uint32_t vecSize = sizeof(HDRVividExtendMetadata);
    if (memcpy_s(gainmapMetadataVec.data(), vecSize, &extendMetadata, vecSize) != EOK) {
        IMAGE_LOGE("ParseGainmapMetedata memcpy failed");
        return false;
    }
    return true;
}

static napi_status SetStaticMetadata(napi_env env, napi_value hdrMetadataValue,
    OHOS::sptr<OHOS::SurfaceBuffer> &surfaceBuffer)
{
    uint32_t vecSize = sizeof(HDI::Display::Graphic::Common::V1_0::HdrStaticMetadata);
    std::vector<uint8_t> metadataVec(vecSize);
    if (!ParseStaticMetadata(env, hdrMetadataValue, metadataVec)) {
        return napi_invalid_arg;
    }
    if (!VpeUtils::SetSbStaticMetadata(surfaceBuffer, metadataVec)) {
        IMAGE_LOGE("SetSbStaticMetadata failed");
        return napi_invalid_arg;
    }
    return napi_ok;
}

static napi_status ParseHdrMetadataValue(napi_env env, napi_value argv[],
    std::shared_ptr<PixelMap> pixelMap)
{
    uint32_t metadataKey = 0;
    napi_get_value_uint32(env, argv[0], &metadataKey);
    napi_value &hdrMetadataValue = argv[NUM_1];
    OHOS::sptr<OHOS::SurfaceBuffer> surfaceBuffer(reinterpret_cast<OHOS::SurfaceBuffer*>(pixelMap->GetFd()));
    if (surfaceBuffer == nullptr) {
        IMAGE_LOGE("ParseHdrMetadataValue surfaceBuffer is nullptr");
        return napi_invalid_arg;
    }
    switch (HdrMetadataKey(metadataKey)) {
        case HDR_METADATA_TYPE: {
            HdrMetadataType type = ParseHdrMetadataType(env, hdrMetadataValue);
            if (EtsMetadataMap.find(type) != EtsMetadataMap.end()) {
                VpeUtils::SetSbMetadataType(surfaceBuffer, EtsMetadataMap[type]);
            } else {
                IMAGE_LOGE("SetSbMetadataType failed");
                return napi_invalid_arg;
            }
            break;
        }
        case HDR_STATIC_METADATA:
            return SetStaticMetadata(env, hdrMetadataValue, surfaceBuffer);
        case HDR_DYNAMIC_METADATA: {
            std::vector<uint8_t> dynamicMetadataVec;
            if (!ParseDynamicMetadata(env, hdrMetadataValue, dynamicMetadataVec)) {
                return napi_invalid_arg;
            }
            if (!VpeUtils::SetSbDynamicMetadata(surfaceBuffer, dynamicMetadataVec)) {
                return napi_invalid_arg;
            }
            break;
        }
        case HDR_GAINMAP_METADATA: {
            std::vector<uint8_t> gainmapMetadataVec(sizeof(HDRVividExtendMetadata));
            if (!ParseGainmapMetedata(env, *(pixelMap.get()), hdrMetadataValue, gainmapMetadataVec)) {
                return napi_invalid_arg;
            }
            if (!VpeUtils::SetSbDynamicMetadata(surfaceBuffer, gainmapMetadataVec)) {
                return napi_invalid_arg;
            }
            break;
        }
        default:
            return napi_invalid_arg;
    }
    return napi_ok;
}

napi_value PixelMapNapi::SetMetadataSync(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("SetMetadataSync IN");
    NapiValues nVal;
    nVal.argc = NUM_2;
    napi_value argValue[NUM_2] = {0};
    nVal.argv = argValue;
    nVal.status = napi_invalid_arg;
    napi_get_undefined(env, &nVal.result);
    if (!prepareNapiEnv(env, info, &nVal)) {
        return ImageNapiUtils::ThrowExceptionError(
            env, ERR_IMAGE_INVALID_PARAMETER, "Fail to unwrap context");
    }
    if (nVal.argc != NUM_2) {
        return ImageNapiUtils::ThrowExceptionError(
            env, ERR_IMAGE_INVALID_PARAMETER, "Invalid args count");
    }
    uint32_t metadataKey = 0;
    napi_get_value_uint32(env, argValue[NUM_0], &metadataKey);
    if (metadataKey != 0 && ImageNapiUtils::getType(env, argValue[NUM_1]) != napi_object) {
        return ImageNapiUtils::ThrowExceptionError(
            env, ERR_IMAGE_INVALID_PARAMETER, "Invalid parameter");
    }
#if defined(IS_EMULATOR)
    // HDR metadata is carried by the DMA buffer through VPE, which is not supported on emulator.
    return ThrowEmulatorUnsupport(env, "setMetadataSync");
#endif
    std::shared_ptr<PixelMap> pixelMap = nVal.context->nConstructor->nativePixelMap_;
    if (pixelMap->GetAllocatorType() != AllocatorType::DMA_ALLOC ||
        pixelMap->IsUseDefaultDmaNopadding()) {
        return ImageNapiUtils::ThrowExceptionError(
            env, ERR_DMA_NOT_EXIST, "Not DMA memory");
    }

    IMG_NAPI_CHECK_RET_D(nVal.context->nConstructor->GetPixelNapiEditable(),
        ImageNapiUtils::ThrowExceptionError(env, ERR_RESOURCE_UNAVAILABLE,
        "Pixelmap has crossed threads . SetColorSpace failed"),
        IMAGE_LOGE("Pixelmap has crossed threads . SetColorSpace failed"));
    nVal.status = ParseHdrMetadataValue(env, nVal.argv, pixelMap);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(nVal.status),
        ImageNapiUtils::ThrowExceptionError(env, ERR_MEMORY_COPY_FAILED,
        "ParseHdrMetadataValue failed"),
        IMAGE_LOGE("ParseHdrMetadataValue failed"));
    return nVal.result;
}

// Records ERR_IMAGE_INVALID_PARAMETER on the context when the setMetadata() arguments are malformed.
// Leaves no context when prepareNapiEnv() failed before creating one, so the caller has to check nVal.context.
static void ValidateSetMetadataArgs(napi_env env, napi_callback_info info, NapiValues &nVal, napi_value argValue[])
{
    if (!prepareNapiEnv(env, info, &nVal)) {
        if (nVal.context != nullptr) {
            nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
        }
        return;
    }
    if (nVal.argc != NUM_2) {
        IMAGE_LOGE("Invalid args count");
        nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
    }
    uint32_t metadataKey = 0;
    napi_get_value_uint32(env, argValue[NUM_0], &metadataKey);
    if (metadataKey != 0 && ImageNapiUtils::getType(env, argValue[NUM_1]) != napi_object) {
        IMAGE_LOGE("Invalid parameter");
        nVal.context->status = ERR_IMAGE_INVALID_PARAMETER;
    }
}

#if defined(IS_EMULATOR)
// HDR metadata is carried by the DMA buffer through VPE, which is not supported on emulator.
// Rejects setMetadata() with a BusinessError rather than the plain status number CommonCallbackRoutine
// would use, and leaves the promise to return in nVal.result. Returns false when a parameter error was
// already recorded, so that the regular path keeps reporting it.
static bool RejectSetMetadataOnEmulator(napi_env env, NapiValues &nVal)
{
    if (nVal.context->status != SUCCESS) {
        return false;
    }
    nVal.context->status = ERR_IMAGE_EMULATOR_UNSUPPORT;
    CreatePendingErrorIfAbsent(env, nVal.context->error, ERR_IMAGE_EMULATOR_UNSUPPORT,
        "Capability not supported on emulator.");
    napi_create_promise(env, &(nVal.context->deferred), &(nVal.result));
    napi_status status;
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "SetMetadata",
        [](napi_env env, void* data) {
        }, EmptyResultComplete, nVal.context, nVal.context->work);
    if (status != napi_ok) {
        // The work never completes: throw the pending error instead of leaving the promise pending forever.
        IMAGE_LOGE("failed to create async work");
        ImageNapiUtils::Throw(env, nVal.context->error);
        nVal.result = nullptr;
    }
    return true;
}
#endif

napi_value PixelMapNapi::SetMetadata(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("SetMetadataSync IN");
    NapiValues nVal;
    nVal.argc = NUM_2;
    napi_value argValue[NUM_2] = {0};
    nVal.argv = argValue;
    nVal.status = napi_ok;
    napi_status status;
    napi_get_undefined(env, &nVal.result);
    ValidateSetMetadataArgs(env, info, nVal, argValue);
    if (nVal.context == nullptr) {
        // prepareNapiEnv() failed before creating the context: report it the same way as setMetadataSync().
        return ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_INVALID_PARAMETER, "Fail to unwrap context");
    }
#if defined(IS_EMULATOR)
    if (RejectSetMetadataOnEmulator(env, nVal)) {
        return nVal.result;
    }
#endif
    nVal.context->rPixelMap = nVal.context->nConstructor->nativePixelMap_;
    if (nVal.context->rPixelMap->GetAllocatorType() != AllocatorType::DMA_ALLOC ||
        nVal.context->rPixelMap->IsUseDefaultDmaNopadding()) {
        nVal.context->status = ERR_DMA_NOT_EXIST;
    }
    if (nVal.context->status == napi_ok) {
        nVal.status = ParseHdrMetadataValue(env, nVal.argv, nVal.context->rPixelMap);
        if (nVal.status != napi_ok) {
            nVal.context->status = ERR_MEMORY_COPY_FAILED;
        }
    }
    napi_create_promise(env, &(nVal.context->deferred), &(nVal.result));
    if (!nVal.context->nConstructor->GetPixelNapiEditable()) {
        nVal.context->status = ERR_RESOURCE_UNAVAILABLE;
        IMAGE_LOGE("Pixelmap has crossed threads . SetColorSpace failed");
    }
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "SetMetadata",
        [](napi_env env, void *data) {
        }, EmptyResultComplete, nVal.context, nVal.context->work);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        nullptr, IMAGE_LOGE("failed to create async work"));
    return nVal.result;
}
#else
napi_value PixelMapNapi::SetMetadata(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    napi_get_undefined(env, &nVal.result);
    return nVal.result;
}
napi_value PixelMapNapi::SetMetadataSync(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    napi_get_undefined(env, &nVal.result);
    return nVal.result;
}
napi_value PixelMapNapi::GetMetadata(napi_env env, napi_callback_info info)
{
    NapiValues nVal;
    napi_get_undefined(env, &nVal.result);
    return nVal.result;
}
#endif

void PixelMapNapi::release()
{
    if (!isRelease) {
        if (nativePixelMap_ != nullptr) {
            nativePixelMap_.reset();
        }
        isRelease = true;
    }
}
}  // namespace Media
}  // namespace OHOS
