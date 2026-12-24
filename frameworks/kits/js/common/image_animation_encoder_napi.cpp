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

#include "image_animation_encoder_napi.h"

#include <cmath>
#include <deque>
#include <limits>
#include <mutex>
#include <new>
#include <string>
#include <vector>

#include "image_common.h"
#include "image_error_convert.h"
#include "image_log.h"
#include "image_napi_utils.h"
#include "image_system_properties.h"
#include "image_trace.h"
#include "media_errors.h"
#include "pixel_map_napi.h"

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "AnimationEncoderNapi"

namespace {
    constexpr uint32_t NUM_0 = 0;
    constexpr uint32_t NUM_1 = 1;
    constexpr uint32_t NUM_2 = 2;
    constexpr uint32_t NUM_3 = 3;
    constexpr int32_t INVALID_FD = -1;
    constexpr int32_t DEFAULT_FRAME_DURATION = 100;
}

namespace OHOS {
namespace Media {
static const std::string CLASS_NAME_ANIMATION_ENCODER = "AnimationEncoder";
thread_local napi_ref AnimationEncoderNapi::sConstructor_ = nullptr;
thread_local std::unique_ptr<AnimationEncoder> AnimationEncoderNapi::sEncoder_ = nullptr;
thread_local bool AnimationEncoderNapi::sAllowConstruct_ = false;
thread_local napi_env AnimationEncoderNapi::sEnv_ = nullptr;

namespace {
void RejectWithError(napi_env env, napi_deferred deferred, int32_t jsErrorCode,
    const std::string &errorMsg)
{
    if (deferred == nullptr) {
        return;
    }
    napi_value error = nullptr;
    ImageNapiUtils::CreateErrorObj(env, error, jsErrorCode, errorMsg, true);
    napi_reject_deferred(env, deferred, error);
}

void RejectDeferred(napi_env env, napi_deferred deferred, uint32_t innerErrorCode,
    const std::string &errorMsg = "")
{
    if (deferred == nullptr) {
        return;
    }
    int32_t jsErrorCode = AnimationEncoderNapi::GetJsErrorCode(innerErrorCode);
    RejectWithError(env, deferred, jsErrorCode,
        errorMsg.empty() ? AnimationEncoderNapi::GetJsErrorMessage(jsErrorCode) : errorMsg);
}
} // namespace

class AnimationEncoderNapi::Impl {
public:
    enum class OperationType {
        ADD_FRAME,
        FINALIZE,
    };

    struct Operation {
        OperationType type = OperationType::ADD_FRAME;
        napi_deferred deferred = nullptr;
        std::shared_ptr<PixelMap> pixelMap;
        int32_t duration = DEFAULT_FRAME_DURATION;
        int32_t fd = INVALID_FD;
        bool useFd = false;
        bool hasError = false;
        int32_t jsErrorCode = SUCCESS;
        std::string errorMsg;
        std::unique_ptr<uint8_t[]> outData;
        size_t outDataSize = 0;
    };

    struct BatchContext {
        napi_async_work work = nullptr;
        std::shared_ptr<Impl> impl;
        std::shared_ptr<Operation> operation;
        std::shared_ptr<AnimationEncoder> encoder;
    };

    static void SetOperationError(Operation &operation, uint32_t innerErrorCode)
    {
        operation.hasError = true;
        operation.jsErrorCode = AnimationEncoderNapi::GetJsErrorCode(innerErrorCode);
        operation.errorMsg = AnimationEncoderNapi::GetJsErrorMessage(operation.jsErrorCode);
    }

    static void RejectOperationNow(napi_env env, const std::shared_ptr<Operation> &operation,
        uint32_t innerErrorCode, const std::string &errorMsg = "")
    {
        if (operation == nullptr || operation->deferred == nullptr) {
            return;
        }
        RejectDeferred(env, operation->deferred, innerErrorCode, errorMsg);
    }

    static void SettleOperation(napi_env env, const std::shared_ptr<Operation> &operation)
    {
        if (operation == nullptr || operation->deferred == nullptr) {
            return;
        }
        if (operation->hasError) {
            RejectWithError(env, operation->deferred, operation->jsErrorCode, operation->errorMsg);
            return;
        }
        napi_value result = nullptr;
        napi_get_undefined(env, &result);
        if (operation->type == OperationType::FINALIZE && !operation->useFd) {
            uint8_t *outData = operation->outData.release();
            size_t outDataSize = operation->outDataSize;
            operation->outDataSize = 0;
            if (!ImageNapiUtils::CreateExternalArrayBuffer(env, outData, outDataSize, &result)) {
                delete[] outData;
                RejectDeferred(env, operation->deferred, static_cast<uint32_t>(IMAGE_COPY_FAILED));
                return;
            }
        }
        napi_resolve_deferred(env, operation->deferred, result);
    }

    static void ProcessOperation(const std::shared_ptr<AnimationEncoder> &encoder, Operation &operation)
    {
        if (encoder == nullptr) {
            SetOperationError(operation, ERR_MEDIA_INVALID_OPERATION);
            return;
        }
        if (operation.type == OperationType::ADD_FRAME) {
            if (operation.pixelMap == nullptr) {
                SetOperationError(operation, ERR_IMAGE_INVALID_PARAMETER);
                return;
            }
            uint32_t ret = encoder->AddFrame(*operation.pixelMap, operation.duration);
            if (ret != SUCCESS) {
                IMAGE_LOGE("AnimationEncoder addFrame failed, ret=%{public}u.", ret);
                SetOperationError(operation, ret);
            }
            return;
        }
        uint32_t ret = operation.useFd ? encoder->Finalize(operation.fd) :
            encoder->Finalize(operation.outData, operation.outDataSize);
        if (ret != SUCCESS) {
            IMAGE_LOGE("AnimationEncoder finalize failed, ret=%{public}u.", ret);
            SetOperationError(operation, ret);
        }
    }

    static void Exec(napi_env env, void *data)
    {
        (void)env;
        auto *context = static_cast<BatchContext*>(data);
        if (context == nullptr || context->operation == nullptr) {
            return;
        }
        bool isReleased = false;
        if (context->impl != nullptr) {
            std::lock_guard<std::mutex> lock(context->impl->mutex);
            isReleased = context->impl->released;
        }
        if (isReleased) {
            SetOperationError(*context->operation, ERR_MEDIA_INVALID_OPERATION);
            return;
        }
        ProcessOperation(context->encoder, *context->operation);
    }

    static void Complete(napi_env env, napi_status status, void *data)
    {
        auto *context = static_cast<BatchContext*>(data);
        if (context == nullptr) {
            return;
        }
        if (status != napi_ok && context->operation != nullptr && !context->operation->hasError) {
            SetOperationError(*context->operation, ERR_IMAGE_ENCODE_FAILED);
        }
        SettleOperation(env, context->operation);
        if (context->work != nullptr) {
            napi_delete_async_work(env, context->work);
        }
        auto impl = context->impl;
        delete context;
        if (impl == nullptr) {
            return;
        }
        bool needStart = false;
        bool isReleased = false;
        std::deque<std::shared_ptr<Operation>> pendingOperations;
        {
            std::lock_guard<std::mutex> lock(impl->mutex);
            isReleased = impl->released;
            if (isReleased) {
                pendingOperations.swap(impl->pending);
                impl->workActive = false;
            } else if (!impl->pending.empty()) {
                needStart = true;
            } else {
                impl->workActive = false;
            }
        }
        if (isReleased) {
            for (const auto &operation : pendingOperations) {
                RejectOperationNow(env, operation, ERR_MEDIA_INVALID_OPERATION,
                    "The animation encoder has been released.");
            }
            return;
        }
        if (needStart) {
            StartNextOperationWork(env, impl);
        }
    }

    static void RejectAllPending(napi_env env, const std::shared_ptr<Impl> &impl, uint32_t innerErrorCode)
    {
        if (impl == nullptr) {
            return;
        }
        std::deque<std::shared_ptr<Operation>> pendingOperations;
        {
            std::lock_guard<std::mutex> lock(impl->mutex);
            pendingOperations.swap(impl->pending);
            impl->workActive = false;
        }
        for (const auto &operation : pendingOperations) {
            RejectOperationNow(env, operation, innerErrorCode);
        }
    }

    static void StartNextOperationWork(napi_env env, const std::shared_ptr<Impl> &impl)
    {
        if (impl == nullptr) {
            return;
        }
        std::shared_ptr<Operation> operation;
        std::shared_ptr<AnimationEncoder> currentEncoder;
        {
            std::lock_guard<std::mutex> lock(impl->mutex);
            if (impl->pending.empty()) {
                impl->workActive = false;
                return;
            }
            operation = impl->pending.front();
            impl->pending.pop_front();
            currentEncoder = impl->encoder;
        }
        std::unique_ptr<BatchContext> context = std::make_unique<BatchContext>();
        context->impl = impl;
        context->operation = operation;
        context->encoder = currentEncoder;
        napi_status status = napi_ok;
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "AnimationEncoder", &Impl::Exec, &Impl::Complete,
            context, context->work);
        if (status != napi_ok) {
            if (context->work != nullptr) {
                napi_delete_async_work(env, context->work);
            }
            RejectOperationNow(env, operation, ERR_IMAGE_ENCODE_FAILED);
            RejectAllPending(env, impl, ERR_IMAGE_ENCODE_FAILED);
        }
    }

    static void EnqueueOperation(napi_env env, const std::shared_ptr<Impl> &impl,
        const std::shared_ptr<Operation> &operation)
    {
        if (impl == nullptr || operation == nullptr) {
            return;
        }
        bool needStart = false;
        bool isReleased = false;
        {
            std::lock_guard<std::mutex> lock(impl->mutex);
            if (impl->encoder == nullptr) {
                isReleased = true;
            } else {
                impl->pending.push_back(operation);
                if (!impl->workActive) {
                    impl->workActive = true;
                    needStart = true;
                }
            }
        }
        if (isReleased) {
            RejectOperationNow(env, operation, ERR_MEDIA_INVALID_OPERATION,
                "The animation encoder has been released.");
            return;
        }
        if (needStart) {
            StartNextOperationWork(env, impl);
        }
    }

    std::mutex mutex;
    std::deque<std::shared_ptr<Operation>> pending;
    std::shared_ptr<AnimationEncoder> encoder;
    bool workActive = false;
    bool released = false;
};

namespace {
bool ConvertDoubleToInt32Strict(double value, int32_t *res)
{
    IMG_NAPI_CHECK_RET(res != nullptr, false);
    IMG_NAPI_CHECK_RET(std::isfinite(value) && std::trunc(value) == value, false);
    return ImageNapiUtils::ConvertDoubleToInt32(value, res);
}

bool ConvertDoubleToUint32Strict(double value, uint32_t *res)
{
    IMG_NAPI_CHECK_RET(res != nullptr, false);
    constexpr double uint32Max = static_cast<double>(std::numeric_limits<uint32_t>::max());
    IMG_NAPI_CHECK_RET(std::isfinite(value) && std::trunc(value) == value &&
        value >= 0.0 && value <= uint32Max, false);
    *res = static_cast<uint32_t>(value);
    return true;
}

std::string GetNapiTypeName(napi_valuetype type)
{
    switch (type) {
        case napi_undefined:
            return "undefined";
        case napi_null:
            return "null";
        case napi_boolean:
            return "boolean";
        case napi_number:
            return "number";
        case napi_string:
            return "string";
        case napi_symbol:
            return "symbol";
        case napi_object:
            return "object";
        case napi_function:
            return "function";
        case napi_external:
            return "external";
        case napi_bigint:
            return "bigint";
        default:
            return "unknown";
    }
}

std::string GetNapiTypeName(napi_env env, napi_value value)
{
    if (value == nullptr) {
        return "undefined";
    }
    return GetNapiTypeName(ImageNapiUtils::getType(env, value));
}

bool IsUndefinedOrNull(napi_env env, napi_value value)
{
    napi_valuetype type = ImageNapiUtils::getType(env, value);
    return type == napi_undefined || type == napi_null;
}

std::string BuildExpectedArgCount(size_t minArgs, size_t maxArgs)
{
    if (minArgs == maxArgs) {
        return std::to_string(minArgs);
    }
    return std::to_string(minArgs) + " or " + std::to_string(maxArgs);
}

std::string BuildParamCountError(const std::string &expected, size_t actual)
{
    return "Parameter error. Incorrect parameter count. Expected: " + expected +
        ", Actual: " + std::to_string(actual);
}

std::string BuildParamTypeMismatchError(size_t index, const std::string &expected,
    const std::string &actual)
{
    return "Parameter error. Param[" + std::to_string(index) + "] type mismatch. Expected: " +
        expected + ", Actual: " + actual;
}

std::string BuildParamRequiredError(size_t index)
{
    return "Parameter error. Param[" + std::to_string(index) +
        "] is required, cannot be null or undefined";
}

std::string BuildPropTypeMismatchError(size_t index, const std::string &prop,
    const std::string &expected, const std::string &actual)
{
    return "Parameter error. Param[" + std::to_string(index) + "]." + prop +
        " type mismatch. Expected: " + expected + ", Actual: " + actual;
}

std::string BuildPropRequiredError(size_t index, const std::string &prop)
{
    return "Parameter error. Param[" + std::to_string(index) + "]." + prop +
        " is required, cannot be null or undefined";
}

bool ParseFrameDuration(napi_env env, napi_value value, int32_t &duration)
{
    if (ImageNapiUtils::getType(env, value) != napi_number) {
        IMAGE_LOGE("fail to get frame duration");
        return false;
    }
    double durationValue = 0;
    if (napi_get_value_double(env, value, &durationValue) != napi_ok ||
        !ConvertDoubleToInt32Strict(durationValue, &duration) || duration < 1) {
        IMAGE_LOGE("invalid duration.");
        return false;
    }
    return true;
}

bool ParseFinalizeFd(napi_env env, napi_value value, int32_t &fd)
{
    if (ImageNapiUtils::getType(env, value) != napi_number) {
        IMAGE_LOGE("invalid fd type");
        return false;
    }
    double fdValue = 0;
    if (napi_get_value_double(env, value, &fdValue) != napi_ok ||
        !ConvertDoubleToInt32Strict(fdValue, &fd) || fd < 0) {
        IMAGE_LOGE("Invalid fd.");
        return false;
    }
    return true;
}

struct AnimationEncoderCallInfo {
    const char *methodName;
    size_t minArgs;
    size_t maxArgs;
};

struct AnimationEncoderCallContext {
    napi_value result = nullptr;
    napi_deferred deferred = nullptr;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_3] = {0};
    size_t argCount = NUM_3;
};

constexpr AnimationEncoderCallInfo ADD_FRAME_CALL_INFO = {"AddFrame", NUM_1, NUM_2};
constexpr AnimationEncoderCallInfo FINALIZE_CALL_INFO = {"Finalize", NUM_0, NUM_1};

bool IsPixelMapInstance(napi_env env, napi_value value)
{
    if (value == nullptr || ImageNapiUtils::getType(env, value) != napi_object) {
        return false;
    }
    napi_ref ctorRef = PixelMapNapi::GetConstructor();
    if (ctorRef == nullptr) {
        return false;
    }
    napi_value ctor = nullptr;
    if (napi_get_reference_value(env, ctorRef, &ctor) != napi_ok || ctor == nullptr) {
        return false;
    }
    bool isInstance = false;
    if (napi_instanceof(env, value, ctor, &isInstance) != napi_ok) {
        return false;
    }
    return isInstance;
}

napi_value ThrowParamError(napi_env env, const std::string &msg)
{
    return ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER, msg);
}

bool ValidateAddFrameJsArgs(napi_env env, AnimationEncoderCallContext &call,
    bool &hasDuration, napi_valuetype &durationType)
{
    if (IsUndefinedOrNull(env, call.argValue[NUM_0])) {
        IMAGE_LOGE("pixel map is required");
        call.result = ThrowParamError(env, BuildParamRequiredError(NUM_0));
        return false;
    }
    if (!IsPixelMapInstance(env, call.argValue[NUM_0])) {
        IMAGE_LOGE("invalid pixel map type");
        call.result = ThrowParamError(env, BuildParamTypeMismatchError(NUM_0, "PixelMap",
            GetNapiTypeName(env, call.argValue[NUM_0])));
        return false;
    }
    hasDuration = call.argCount > NUM_1;
    durationType = napi_undefined;
    if (hasDuration) {
        durationType = ImageNapiUtils::getType(env, call.argValue[NUM_1]);
        if (durationType != napi_undefined && durationType != napi_number) {
            IMAGE_LOGE("invalid duration type");
            call.result = ThrowParamError(env, BuildParamTypeMismatchError(NUM_1, "number",
                GetNapiTypeName(durationType)));
            return false;
        }
    }
    return true;
}

bool GetOptionalProperty(napi_env env, napi_value root, const char *name,
    napi_value &value, bool &present)
{
    present = false;
    bool has = false;
    if (napi_has_named_property(env, root, name, &has) != napi_ok) {
        IMAGE_LOGE("GetOptionalProperty, check %{public}s failed.", name);
        return false;
    }
    if (!has) {
        return true;
    }
    if (napi_get_named_property(env, root, name, &value) != napi_ok) {
        IMAGE_LOGE("GetOptionalProperty, get %{public}s failed.", name);
        return false;
    }
    if (ImageNapiUtils::getType(env, value) == napi_undefined) {
        return true;
    }
    present = true;
    return true;
}

bool ParseAnimationUint32(napi_env env, napi_value root, const char *name, uint32_t &optionValue)
{
    napi_value value = nullptr;
    bool present = false;
    if (!GetOptionalProperty(env, root, name, value, present)) {
        return false;
    }
    if (!present) {
        return true;
    }
    if (ImageNapiUtils::getType(env, value) != napi_number) {
        IMAGE_LOGE("ParseAnimationUint32, %{public}s is not a number.", name);
        return false;
    }
    double rawValue = 0;
    uint32_t parsedValue = 0;
    if (napi_get_value_double(env, value, &rawValue) != napi_ok ||
        !ConvertDoubleToUint32Strict(rawValue, &parsedValue)) {
        IMAGE_LOGE("ParseAnimationUint32, convert %{public}s failed.", name);
        return false;
    }
    optionValue = parsedValue;
    return true;
}

bool ParseAnimationInt32(napi_env env, napi_value root, const char *name, int32_t &optionValue)
{
    napi_value value = nullptr;
    bool present = false;
    if (!GetOptionalProperty(env, root, name, value, present)) {
        return false;
    }
    if (!present) {
        return true;
    }
    if (ImageNapiUtils::getType(env, value) != napi_number) {
        IMAGE_LOGE("ParseAnimationInt32, %{public}s is not a number.", name);
        return false;
    }
    double rawValue = 0;
    int32_t parsedValue = 0;
    if (napi_get_value_double(env, value, &rawValue) != napi_ok ||
        !ConvertDoubleToInt32Strict(rawValue, &parsedValue)) {
        IMAGE_LOGE("ParseAnimationInt32, convert %{public}s failed.", name);
        return false;
    }
    optionValue = parsedValue;
    return true;
}

bool ParseAnimationBool(napi_env env, napi_value root, const char *name, bool &optionValue)
{
    napi_value value = nullptr;
    bool present = false;
    if (!GetOptionalProperty(env, root, name, value, present)) {
        return false;
    }
    if (!present) {
        return true;
    }
    if (ImageNapiUtils::getType(env, value) != napi_boolean) {
        IMAGE_LOGE("ParseAnimationBool, %{public}s is not a boolean.", name);
        return false;
    }
    bool parsedValue = false;
    if (napi_get_value_bool(env, value, &parsedValue) != napi_ok) {
        IMAGE_LOGE("ParseAnimationBool, convert %{public}s failed.", name);
        return false;
    }
    optionValue = parsedValue;
    return true;
}

bool ThrowPropTypeMismatch(napi_env env, const char *name, const char *expected, const std::string &actual)
{
    IMAGE_LOGE("ValidateAnimationEncoderOptionsTypes, invalid type of %{public}s.", name);
    ThrowParamError(env, BuildPropTypeMismatchError(NUM_0, name, expected, actual));
    return false;
}

bool ValidateOptionalPropertyType(napi_env env, napi_value root, const char *name,
    napi_valuetype expectedType, const char *expectedName)
{
    napi_value value = nullptr;
    bool present = false;
    if (!GetOptionalProperty(env, root, name, value, present)) {
        return ThrowPropTypeMismatch(env, name, expectedName, "unknown");
    }
    if (!present) {
        return true;
    }
    napi_valuetype actualType = ImageNapiUtils::getType(env, value);
    if (actualType != expectedType) {
        return ThrowPropTypeMismatch(env, name, expectedName, GetNapiTypeName(actualType));
    }
    return true;
}

uint32_t ParseAnimationFormat(napi_env env, napi_value root, AnimationFormat &format)
{
    bool hasFormat = false;
    if (napi_has_named_property(env, root, "format", &hasFormat) != napi_ok) {
        IMAGE_LOGE("ParseAnimationFormat, check format failed.");
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    if (!hasFormat) {
        IMAGE_LOGE("ParseAnimationFormat, format is required.");
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    napi_value formatValue = nullptr;
    if (napi_get_named_property(env, root, "format", &formatValue) != napi_ok) {
        IMAGE_LOGE("ParseAnimationFormat, get format failed.");
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    napi_valuetype type = ImageNapiUtils::getType(env, formatValue);
    if (type == napi_undefined) {
        IMAGE_LOGE("ParseAnimationFormat, format is undefined.");
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    if (type != napi_string) {
        IMAGE_LOGE("ParseAnimationFormat, invalid format type.");
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    std::string formatStr = ImageNapiUtils::GetStringArgument(env, formatValue);
    if (ParseAnimationEncoderFormat(formatStr, format)) {
        return SUCCESS;
    }
    IMAGE_LOGE("ParseAnimationFormat, unsupported format %{public}s.", formatStr.c_str());
    return ERR_IMAGE_MISMATCHED_FORMAT;
}

bool ValidateCreateOptionsObject(napi_env env, napi_value root)
{
    napi_valuetype optionsType = ImageNapiUtils::getType(env, root);
    if (optionsType == napi_undefined || optionsType == napi_null) {
        IMAGE_LOGE("ValidateAnimationEncoderOptionsTypes, options is required.");
        ThrowParamError(env, BuildParamRequiredError(NUM_0));
        return false;
    }
    if (optionsType != napi_object) {
        IMAGE_LOGE("ValidateAnimationEncoderOptionsTypes, options is not an object.");
        ThrowParamError(env, BuildParamTypeMismatchError(NUM_0, "object",
            GetNapiTypeName(optionsType)));
        return false;
    }
    return true;
}

bool ValidateCreateOptionsFormat(napi_env env, napi_value root)
{
    bool hasFormat = false;
    if (napi_has_named_property(env, root, "format", &hasFormat) != napi_ok || !hasFormat) {
        IMAGE_LOGE("ValidateAnimationEncoderOptionsTypes, format is required.");
        ThrowParamError(env, BuildPropRequiredError(NUM_0, "format"));
        return false;
    }
    napi_value formatValue = nullptr;
    if (napi_get_named_property(env, root, "format", &formatValue) != napi_ok) {
        return ThrowPropTypeMismatch(env, "format", "string", "unknown");
    }
    napi_valuetype formatType = ImageNapiUtils::getType(env, formatValue);
    if (formatType == napi_undefined || formatType == napi_null) {
        IMAGE_LOGE("ValidateAnimationEncoderOptionsTypes, format is required.");
        ThrowParamError(env, BuildPropRequiredError(NUM_0, "format"));
        return false;
    }
    if (formatType != napi_string) {
        return ThrowPropTypeMismatch(env, "format", "string", GetNapiTypeName(formatType));
    }
    return true;
}

uint32_t ParseAnimationEncoderOptions(napi_env env, napi_value root, AnimationEncoderOptions &options)
{
    if (ImageNapiUtils::getType(env, root) != napi_object) {
        IMAGE_LOGE("ParseAnimationEncoderOptions, options is not an object.");
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    uint32_t formatRet = ParseAnimationFormat(env, root, options.format);
    if (formatRet != SUCCESS) {
        return formatRet;
    }
    uint32_t loopCount = options.loopCount;
    if (!ParseAnimationUint32(env, root, "loopCount", loopCount) || loopCount > MAX_ANIMATION_LOOP_COUNT) {
        IMAGE_LOGE("ParseAnimationEncoderOptions, invalid loopCount %{public}u.", loopCount);
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    options.loopCount = static_cast<uint16_t>(loopCount);

    int32_t quality = static_cast<int32_t>(options.quality);
    if (!ParseAnimationInt32(env, root, "quality", quality) || quality < 0) {
        IMAGE_LOGE("ParseAnimationEncoderOptions, invalid quality %{public}d.", quality);
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    options.quality = static_cast<uint32_t>(quality);

    if (!ParseAnimationBool(env, root, "alphaCompression", options.alphaCompression)) {
        return ERR_IMAGE_INVALID_PARAMETER;
    }

    int32_t alphaQuality = static_cast<int32_t>(options.alphaQuality);
    if (!ParseAnimationInt32(env, root, "alphaQuality", alphaQuality) || alphaQuality < 0) {
        IMAGE_LOGE("ParseAnimationEncoderOptions, invalid alphaQuality %{public}d.", alphaQuality);
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    options.alphaQuality = static_cast<uint32_t>(alphaQuality);

    uint32_t frameCount = options.frameCount;
    if (!ParseAnimationUint32(env, root, "frameCount", frameCount)) {
        IMAGE_LOGE("ParseAnimationEncoderOptions, invalid frameCount %{public}u.", frameCount);
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    options.frameCount = frameCount;
    return SUCCESS;
}

bool GetAnimationEncoderCallArgs(napi_env env, napi_callback_info info,
    const AnimationEncoderCallInfo &callInfo, AnimationEncoderCallContext &call)
{
    napi_status status;
    IMG_JS_ARGS(env, info, status, call.argCount, call.argValue, call.thisVar);
    if (!IMG_IS_OK(status) || call.argCount < callInfo.minArgs || call.argCount > callInfo.maxArgs) {
        IMAGE_LOGE("%{public}s invalid args count %{public}zu.", callInfo.methodName, call.argCount);
        call.result = ThrowParamError(env, BuildParamCountError(
            BuildExpectedArgCount(callInfo.minArgs, callInfo.maxArgs), call.argCount));
        return false;
    }
    return true;
}

bool SetupAnimationEncoderPromise(napi_env env, const AnimationEncoderCallInfo &callInfo,
    AnimationEncoderCallContext &call)
{
    if (napi_create_promise(env, &call.deferred, &call.result) != napi_ok) {
        IMAGE_LOGE("create promise failed");
        napi_get_undefined(env, &call.result);
        return false;
    }
    if (!ImageSystemProperties::IsSystemApp()) {
        IMAGE_LOGE("%{public}s can be called only by system apps", callInfo.methodName);
        RejectWithError(env, call.deferred, IMAGE_PERMISSIONS_FAILED,
            "This interface can be called only by system apps.");
        return false;
    }
    return true;
}
} // namespace

AnimationEncoderNapi::AnimationEncoderNapi() = default;

AnimationEncoderNapi::~AnimationEncoderNapi()
{
    ReleaseEncoder();
}

int32_t AnimationEncoderNapi::GetJsErrorCode(uint32_t innerErrorCode)
{
    return static_cast<int32_t>(ImageErrorConvert::GetAnimationEncoderErrorCode(innerErrorCode));
}

std::string AnimationEncoderNapi::GetJsErrorMessage(int32_t jsErrorCode)
{
    return ImageErrorConvert::GetAnimationEncoderErrorMessage(jsErrorCode);
}

void AnimationEncoderNapi::RejectPromise(napi_env env, napi_deferred deferred, uint32_t innerErrorCode,
    const std::string &errorMsg)
{
    RejectDeferred(env, deferred, innerErrorCode, errorMsg);
}

bool AnimationEncoderNapi::ValidateCreateOptionsTypes(napi_env env, napi_value root)
{
    if (!ValidateCreateOptionsObject(env, root) || !ValidateCreateOptionsFormat(env, root)) {
        return false;
    }
    const char *numberNames[] = {"loopCount", "quality", "alphaQuality", "frameCount"};
    for (const char *name : numberNames) {
        if (!ValidateOptionalPropertyType(env, root, name, napi_number, "number")) {
            return false;
        }
    }
    return ValidateOptionalPropertyType(env, root, "alphaCompression", napi_boolean, "boolean");
}

napi_value AnimationEncoderNapi::CreateFromOptions(napi_env env, napi_deferred deferred, napi_value optionsValue)
{
    AnimationEncoderOptions options;
    uint32_t parseRet = ParseAnimationEncoderOptions(env, optionsValue, options);
    if (parseRet != SUCCESS) {
        IMAGE_LOGE("invalid animation encoder options, ret=%{public}u", parseRet);
        const char *errorMsg = parseRet == ERR_IMAGE_MISMATCHED_FORMAT ?
            "Unsupported animation format." : "Invalid animation encoder options.";
        RejectDeferred(env, deferred, parseRet, errorMsg);
        return nullptr;
    }

    std::unique_ptr<AnimationEncoder> encoder = nullptr;
    uint32_t ret = AnimationEncoder::Create(options, encoder);
    if (ret != SUCCESS || encoder == nullptr) {
        IMAGE_LOGE("create animation encoder failed, ret=%{public}u", ret);
        RejectDeferred(env, deferred, ret == SUCCESS ? ERR_IMAGE_ENCODE_FAILED : ret,
            ret == ERR_IMAGE_INVALID_PARAMETER ? "Invalid animation encoder options." : "");
        return nullptr;
    }

    napi_value encoderValue = CreateAnimationEncoderNapi(env, std::move(encoder));
    if (encoderValue == nullptr || ImageNapiUtils::getType(env, encoderValue) == napi_undefined) {
        IMAGE_LOGE("create animation encoder napi failed");
        RejectDeferred(env, deferred, ERR_IMAGE_ENCODE_FAILED, "Failed to create animation encoder.");
        return nullptr;
    }
    return encoderValue;
}

bool AnimationEncoderNapi::SaveConstructor(napi_env env, napi_value constructor)
{
    if (!IMG_IS_OK(napi_create_reference(env, constructor, 1, &sConstructor_))) {
        IMAGE_LOGE("create AnimationEncoder reference fail");
        return false;
    }
    auto ctorContext = new NapiConstructorContext();
    ctorContext->env_ = env;
    ctorContext->ref_ = sConstructor_;
    napi_add_env_cleanup_hook(env, AnimationEncoderNapi::CleanupEnv, ctorContext);
    sEnv_ = env;
    return true;
}

napi_value AnimationEncoderNapi::Init(napi_env env, napi_value exports)
{
    if (sConstructor_ != nullptr && sEnv_ == env) {
        napi_value existingCtor = nullptr;
        if (napi_get_reference_value(env, sConstructor_, &existingCtor) != napi_ok || existingCtor == nullptr) {
            IMAGE_LOGE("restore AnimationEncoder constructor fail");
            return nullptr;
        }
        if (!IMG_IS_OK(napi_set_named_property(env, exports, CLASS_NAME_ANIMATION_ENCODER.c_str(), existingCtor))) {
            IMAGE_LOGE("set AnimationEncoder named property fail");
            return nullptr;
        }
        return exports;
    }
    sConstructor_ = nullptr;
    sEnv_ = nullptr;
    napi_property_descriptor props[] = {
        DECLARE_NAPI_FUNCTION("addFrame", AddFrame),
        DECLARE_NAPI_FUNCTION("finalize", Finalize),
        DECLARE_NAPI_FUNCTION("release", Release),
    };
    napi_value constructor = nullptr;
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(napi_define_class(env, CLASS_NAME_ANIMATION_ENCODER.c_str(),
        NAPI_AUTO_LENGTH, Constructor, nullptr, IMG_ARRAY_SIZE(props), props, &constructor)),
        nullptr, IMAGE_LOGE("define AnimationEncoder class fail"));
    if (!SaveConstructor(env, constructor)) {
        return nullptr;
    }
    if (!IMG_IS_OK(napi_set_named_property(env, exports, CLASS_NAME_ANIMATION_ENCODER.c_str(), constructor))) {
        IMAGE_LOGE("set AnimationEncoder named property fail");
        return nullptr;
    }
    return exports;
}

void AnimationEncoderNapi::CleanupEnv(void *data)
{
    if (data == nullptr) {
        return;
    }
    auto *ctorContext = reinterpret_cast<NapiConstructorContext*>(data);
    if (sConstructor_ == ctorContext->ref_) {
        sConstructor_ = nullptr;
        sEnv_ = nullptr;
    }
    ImageNapiUtils::CleanUpConstructorContext(data);
}

napi_value AnimationEncoderNapi::CreateAnimationEncoderNapi(napi_env env,
    std::unique_ptr<AnimationEncoder> encoder)
{
    napi_value result = nullptr;
    if (sConstructor_ == nullptr || sEnv_ != env || encoder == nullptr) {
        IMAGE_LOGE("Create AnimationEncoderNapi instance failed, constructor, env or encoder is invalid.");
        napi_get_undefined(env, &result);
        return result;
    }
    napi_value constructor = nullptr;
    napi_status status = napi_get_reference_value(env, sConstructor_, &constructor);
    if (IMG_IS_OK(status)) {
        sEncoder_ = std::move(encoder);
        sAllowConstruct_ = true;
        status = napi_new_instance(env, constructor, NUM_0, nullptr, &result);
    }
    sAllowConstruct_ = false;
    sEncoder_ = nullptr;
    if (!IMG_IS_OK(status)) {
        IMAGE_LOGE("Create AnimationEncoderNapi instance failed.");
        napi_get_undefined(env, &result);
    }
    return result;
}

napi_value AnimationEncoderNapi::Constructor(napi_env env, napi_callback_info info)
{
    napi_value undefineVar = nullptr;
    napi_get_undefined(env, &undefineVar);
    if (!sAllowConstruct_) {
        IMAGE_LOGE("AnimationEncoder cannot be constructed directly.");
        ImageNapiUtils::ThrowExceptionError(env, static_cast<int32_t>(IMAGE_PACKER_INVALID_STATE),
            "AnimationEncoder cannot be constructed directly.");
        return undefineVar;
    }
    napi_value thisVar = nullptr;
    napi_status status = napi_get_cb_info(env, info, nullptr, nullptr, &thisVar, nullptr);
    if (status != napi_ok || thisVar == nullptr) {
        return undefineVar;
    }
    std::unique_ptr<AnimationEncoderNapi> encoderNapi = std::make_unique<AnimationEncoderNapi>();
    encoderNapi->nativeEncoder_ = std::move(sEncoder_);
    sEncoder_ = nullptr;
    encoderNapi->impl_ = std::make_shared<Impl>();
    encoderNapi->impl_->encoder = encoderNapi->nativeEncoder_;
    status = napi_wrap_s(env, thisVar, reinterpret_cast<void *>(encoderNapi.get()),
        AnimationEncoderNapi::Destructor, nullptr, &AnimationEncoderNapi::NAPI_TYPE_TAG, nullptr);
    if (status == napi_ok) {
        encoderNapi.release();
        return thisVar;
    }
    IMAGE_LOGE("Failure wrapping js to native napi");
    return undefineVar;
}

void AnimationEncoderNapi::Destructor(napi_env env, void *nativeObject, void *finalize)
{
    (void)finalize;
    if (nativeObject != nullptr) {
        auto *encoderNapi = reinterpret_cast<AnimationEncoderNapi*>(nativeObject);
        encoderNapi->ReleaseEncoder(env);
        delete encoderNapi;
    }
}

std::shared_ptr<AnimationEncoder> AnimationEncoderNapi::GetNativeEncoder()
{
    return nativeEncoder_;
}

bool AnimationEncoderNapi::GetNativeAnimationEncoder(napi_env env, napi_value thisVar,
    napi_deferred deferred, std::shared_ptr<Impl> &impl)
{
    AnimationEncoderNapi *constructor = nullptr;
    napi_status status = napi_unwrap_s(env, thisVar, &AnimationEncoderNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&constructor));
    if (!IMG_IS_READY(status, constructor)) {
        IMAGE_LOGE("fail to unwrap AnimationEncoder");
        RejectDeferred(env, deferred, ERR_IMAGE_INVALID_PARAMETER, "Invalid animation encoder.");
        return false;
    }
    std::shared_ptr<AnimationEncoder> encoder = constructor->GetNativeEncoder();
    impl = constructor->impl_;
    if (encoder == nullptr || impl == nullptr) {
        IMAGE_LOGE("animation encoder has been released");
        RejectDeferred(env, deferred, ERR_MEDIA_INVALID_OPERATION,
            "The animation encoder has been released.");
        return false;
    }
    return true;
}

void AnimationEncoderNapi::ReleaseEncoder(napi_env env)
{
    if (impl_ != nullptr) {
        std::shared_ptr<AnimationEncoder> encoder = nullptr;
        std::deque<std::shared_ptr<Impl::Operation>> pendingOperations;
        bool workActive = false;
        {
            std::lock_guard<std::mutex> lock(impl_->mutex);
            impl_->released = true;
            encoder = std::move(impl_->encoder);
            workActive = impl_->workActive;
            if (env != nullptr) {
                pendingOperations.swap(impl_->pending);
            }
        }
        for (const auto &operation : pendingOperations) {
            Impl::RejectOperationNow(env, operation, ERR_MEDIA_INVALID_OPERATION,
                "The animation encoder has been released.");
        }
        if (encoder != nullptr && !workActive) {
            encoder->Release();
        }
    } else if (nativeEncoder_ != nullptr) {
        nativeEncoder_->Release();
    }
    nativeEncoder_ = nullptr;
}

napi_value AnimationEncoderNapi::AddFrame(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("AnimationEncoderNapi::AddFrame");
    AnimationEncoderCallContext call;
    if (!GetAnimationEncoderCallArgs(env, info, ADD_FRAME_CALL_INFO, call)) {
        return call.result;
    }
    bool hasDuration = false;
    napi_valuetype durationType = napi_undefined;
    if (!ValidateAddFrameJsArgs(env, call, hasDuration, durationType)) {
        return call.result;
    }
    if (!SetupAnimationEncoderPromise(env, ADD_FRAME_CALL_INFO, call)) {
        return call.result;
    }
    std::shared_ptr<Impl> impl = nullptr;
    if (!GetNativeAnimationEncoder(env, call.thisVar, call.deferred, impl)) {
        return call.result;
    }
    std::shared_ptr<PixelMap> pixelMap = PixelMapNapi::GetPixelMap(env, call.argValue[NUM_0]);
    if (pixelMap == nullptr) {
        IMAGE_LOGE("fail to get pixel map");
        RejectDeferred(env, call.deferred, ERR_IMAGE_INVALID_PARAMETER, "Invalid pixel map.");
        return call.result;
    }
    int32_t duration = DEFAULT_FRAME_DURATION;
    if (hasDuration && durationType != napi_undefined &&
        !ParseFrameDuration(env, call.argValue[NUM_1], duration)) {
        RejectDeferred(env, call.deferred, ERR_IMAGE_INVALID_PARAMETER, "Invalid duration.");
        return call.result;
    }
    auto operation = std::make_shared<Impl::Operation>();
    operation->type = Impl::OperationType::ADD_FRAME;
    operation->deferred = call.deferred;
    operation->pixelMap = std::move(pixelMap);
    operation->duration = duration;
    Impl::EnqueueOperation(env, impl, operation);
    return call.result;
}

napi_value AnimationEncoderNapi::Finalize(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("AnimationEncoderNapi::Finalize");
    AnimationEncoderCallContext call;
    if (!GetAnimationEncoderCallArgs(env, info, FINALIZE_CALL_INFO, call)) {
        return call.result;
    }
    const bool useFd = call.argCount == NUM_1;
    if (useFd && IsUndefinedOrNull(env, call.argValue[NUM_0])) {
        IMAGE_LOGE("fd is required");
        call.result = ThrowParamError(env, BuildParamRequiredError(NUM_0));
        return call.result;
    }
    if (useFd && ImageNapiUtils::getType(env, call.argValue[NUM_0]) != napi_number) {
        IMAGE_LOGE("invalid fd type");
        call.result = ThrowParamError(env, BuildParamTypeMismatchError(NUM_0, "number",
            GetNapiTypeName(env, call.argValue[NUM_0])));
        return call.result;
    }
    if (!SetupAnimationEncoderPromise(env, FINALIZE_CALL_INFO, call)) {
        return call.result;
    }
    std::shared_ptr<Impl> impl = nullptr;
    if (!GetNativeAnimationEncoder(env, call.thisVar, call.deferred, impl)) {
        return call.result;
    }
    int32_t fd = INVALID_FD;
    if (useFd && !ParseFinalizeFd(env, call.argValue[NUM_0], fd)) {
        RejectDeferred(env, call.deferred, ERR_IMAGE_INVALID_PARAMETER, "Invalid fd.");
        return call.result;
    }

    auto operation = std::make_shared<Impl::Operation>();
    operation->type = Impl::OperationType::FINALIZE;
    operation->deferred = call.deferred;
    operation->useFd = useFd;
    operation->fd = fd;
    Impl::EnqueueOperation(env, impl, operation);
    return call.result;
}

napi_value AnimationEncoderNapi::Release(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_1] = {0};
    size_t argCount = NUM_1;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    if (!IMG_IS_OK(status) || argCount != NUM_0) {
        IMAGE_LOGE("Invalid args count %{public}zu", argCount);
        return ThrowParamError(env, BuildParamCountError("0", argCount));
    }
    if (!ImageSystemProperties::IsSystemApp()) {
        IMAGE_LOGE("AnimationEncoder release can be called only by system apps");
        ImageNapiUtils::ThrowExceptionError(env, static_cast<int32_t>(IMAGE_PERMISSIONS_FAILED),
            "This interface can be called only by system apps.");
        return result;
    }
    AnimationEncoderNapi *encoderNapi = nullptr;
    status = napi_unwrap_s(env, thisVar, &AnimationEncoderNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&encoderNapi));
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status) && encoderNapi != nullptr, result,
        IMAGE_LOGE("fail to unwrap AnimationEncoder"));
    encoderNapi->ReleaseEncoder(env);
    return result;
}
} // namespace Media
} // namespace OHOS
