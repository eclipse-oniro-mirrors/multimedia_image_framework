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

#include "image_log.h"
#include "image_napi_utils.h"
#include <array>
#include <cmath>
#include <functional>
#include <limits>
#include <securec.h>
#include <unistd.h>
#if !defined(CROSS_PLATFORM)
#include "tokenid_kit.h"
#include "ipc_skeleton.h"
#endif
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM) && defined(HICHECKER_ENABLE)
#include "hichecker.h"
#endif

namespace {
constexpr uint32_t NUM_0 = 0;
constexpr uint32_t NUM_1 = 1;
constexpr size_t MESSAGE_SEQUENCE_MUTEX_COUNT = 256;
}

namespace OHOS {
namespace Media {
const size_t NUM0 = 0;
const size_t NUM1 = 1;
const int DEFAULT_CAPACITY = 3;
const int DEFAULT_WIDTH = 1920;
const int DEFAULT_HEIGHT = 1080;
const int ARGS0 = 0;
const int ARGS1 = 1;
const int ARGS3 = 3;
const int ARGS4 = 4;
const int PARAM0 = 0;
const int PARAM1 = 1;
const int PARAM2 = 2;
const int PARAM3 = 3;

std::mutex &ImageNapiUtils::GetMessageSequenceMutex(const void *messageSequence)
{
    static std::array<std::mutex, MESSAGE_SEQUENCE_MUTEX_COUNT> mutexes;
    size_t index = std::hash<const void *>{}(messageSequence) % mutexes.size();
    return mutexes[index];
}

bool ImageNapiUtils::GetBufferByName(napi_env env, napi_value root, const char* name, void **res, size_t* len)
{
    napi_value tempValue = nullptr;

    IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_named_property(env, root, name, &tempValue)), false);

    IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_arraybuffer_info(env, tempValue, res, len)), false);

    return true;
}

bool ImageNapiUtils::GetUint32ByName(napi_env env, napi_value root, const char* name, uint32_t *res)
{
    napi_value tempValue = nullptr;

    IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_named_property(env, root, name, &tempValue)), false);

    IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_value_uint32(env, tempValue, res)), false);

    return true;
}

bool ImageNapiUtils::GetInt32ByName(napi_env env, napi_value root, const char* name, int32_t *res)
{
    napi_value tempValue = nullptr;

    IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_named_property(env, root, name, &tempValue)), false);

    IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_value_int32(env, tempValue, res)), false);

    return true;
}

bool ImageNapiUtils::GetInt32ByNameWithRange(napi_env env, napi_value root, const char* name, int32_t *res)
{
    double value = 0.0;
    IMG_NAPI_CHECK_RET(GetDoubleByName(env, root, name, &value), false);
    return ConvertDoubleToInt32(value, res);
}

bool ImageNapiUtils::ConvertDoubleToInt32(double value, int32_t *res)
{
    IMG_NAPI_CHECK_RET(res != nullptr, false);
    constexpr double int32Min = static_cast<double>(std::numeric_limits<int32_t>::min());
    constexpr double int32Max = static_cast<double>(std::numeric_limits<int32_t>::max());
    IMG_NAPI_CHECK_RET(std::isfinite(value) && value >= int32Min && value <= int32Max, false);
    *res = static_cast<int32_t>(value);
    return true;
}

bool ImageNapiUtils::ConvertDoubleToFloat(double value, float *res)
{
    IMG_NAPI_CHECK_RET(res != nullptr, false);
    constexpr double floatMax = static_cast<double>(std::numeric_limits<float>::max());
    IMG_NAPI_CHECK_RET(std::isfinite(value) && value >= -floatMax && value <= floatMax, false);
    *res = static_cast<float>(value);
    return true;
}

bool ImageNapiUtils::GetDoubleByName(napi_env env, napi_value root, const char* name, double *res)
{
    napi_value tempValue = nullptr;

    IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_named_property(env, root, name, &tempValue)), false);

    IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_value_double(env, tempValue, res)), false);

    return true;
}

bool ImageNapiUtils::GetBoolByName(napi_env env, napi_value root, const char* name, bool *res)
{
    napi_value tempValue = nullptr;

    IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_named_property(env, root, name, &tempValue)), false);

    IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_value_bool(env, tempValue, res)), false);

    return true;
}

bool ImageNapiUtils::GetNodeByName(napi_env env, napi_value root, const char* name, napi_value *res)
{
    IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_named_property(env, root, name, res)), false);

    return true;
}

bool ImageNapiUtils::GetUtf8String(napi_env env, napi_value root, std::string &res, bool eof)
{
    size_t bufferSize = NUM0;
    IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_value_string_utf8(env, root, nullptr,
        NUM0, &bufferSize)) && bufferSize > NUM0, false);

    size_t resultSize = NUM0;
    if (eof) {
        bufferSize = bufferSize + NUM1;
    }
    std::vector<char> buffer(bufferSize);
    IMG_NAPI_CHECK_RET(IMG_IS_OK(napi_get_value_string_utf8(env, root, &(buffer[NUM0]),
        bufferSize, &resultSize)) && resultSize > NUM0, false);
    res.assign(buffer.begin(), buffer.end());
    return true;
}

std::string ImageNapiUtils::GetStringArgument(napi_env env, napi_value value)
{
    std::string strValue = "";
    size_t bufLength = 0;
    napi_status status = napi_get_value_string_utf8(env, value, nullptr, NUM_0, &bufLength);
    if (status == napi_ok && bufLength > NUM_0 && bufLength < PATH_MAX) {
        char *buffer = reinterpret_cast<char *>(malloc((bufLength + NUM_1) * sizeof(char)));
        if (buffer == nullptr) {
            IMAGE_LOGE("%{public}s: No memory", __func__);
            return strValue;
        }

        status = napi_get_value_string_utf8(env, value, buffer, bufLength + NUM_1, &bufLength);
        if (status == napi_ok) {
            IMAGE_LOGD("%{public}s: Get success", __func__);
            strValue.assign(buffer, 0, bufLength);
        }
        if (buffer != nullptr) {
            free(buffer);
            buffer = nullptr;
        }
    }
    return strValue;
}

bool ImageNapiUtils::CreateArrayBuffer(napi_env env, void* src, size_t srcLen, napi_value *res)
{
    if (src == nullptr || srcLen == 0) {
        return false;
    }

    void *nativePtr = nullptr;
    if (napi_create_arraybuffer(env, srcLen, &nativePtr, res) != napi_ok || nativePtr == nullptr) {
        return false;
    }

    if (memcpy_s(nativePtr, srcLen, src, srcLen) != EOK) {
        return false;
    }
    return true;
}

static void ExternalArrayBufferFinalizer(napi_env env, void *data, void *hint)
{
    (void)env;
    (void)hint;
    delete[] static_cast<uint8_t*>(data);
}

bool ImageNapiUtils::CreateExternalArrayBuffer(napi_env env, void *data, size_t dataLen, napi_value *res)
{
    if (data == nullptr || dataLen == 0 || res == nullptr) {
        return false;
    }

    napi_status status = napi_create_external_arraybuffer(
        env, data, dataLen, ExternalArrayBufferFinalizer, nullptr, res);
    return status == napi_ok;
}

bool ImageNapiUtils::CreateNapiBoolean(napi_env env, bool value, napi_value &root)
{
    if (napi_get_boolean(env, value, &root) != napi_ok) {
        return false;
    }
    return true;
}

bool ImageNapiUtils::CreateNapiInt32(napi_env env, int32_t value, napi_value &root)
{
    if (napi_create_int32(env, value, &root) != napi_ok) {
        return false;
    }
    return true;
}

bool ImageNapiUtils::CreateNapiDouble(napi_env env, double value, napi_value &root)
{
    if (napi_create_double(env, value, &root) != napi_ok) {
        return false;
    }
    return true;
}

napi_valuetype ImageNapiUtils::getType(napi_env env, napi_value root)
{
    napi_valuetype res = napi_undefined;
    napi_typeof(env, root, &res);
    return res;
}

static bool ParseSize(napi_env env, napi_value root, int32_t &width, int32_t &height)
{
    if (!GET_INT32_BY_NAME(root, "width", width) || !GET_INT32_BY_NAME(root, "height", height)) {
        return false;
    }
    return true;
}

static bool ParseImageReceiverOptions(napi_env env, napi_value options,
    int32_t &width, int32_t &height, int32_t &capacity)
{
    napi_value sizeObj = nullptr;
    if (!GET_NODE_BY_NAME(options, "size", sizeObj) ||
        ImageNapiUtils::getType(env, sizeObj) == napi_undefined) {
        IMAGE_LOGD("no size in options");
        width = DEFAULT_WIDTH;
        height = DEFAULT_HEIGHT;
    } else {
        if (!ParseSize(env, sizeObj, width, height)) {
            IMAGE_LOGD("ParseSize error");
            return false;
        }
        IMAGE_LOGD("size: width=%{public}d, height=%{public}d", width, height);
    }
    if (!GET_INT32_BY_NAME(options, "capacity", capacity)) {
        capacity = DEFAULT_CAPACITY;
    }
    return true;
}

static bool ParseImageCreatorReceiverArgsInner(napi_env env, size_t argc,
    napi_value argv[], int32_t args[], std::string &errMsg)
{
    if (argc == ARGS0) {
        args[PARAM0] = DEFAULT_WIDTH;
        args[PARAM1] = DEFAULT_HEIGHT;
        args[PARAM2] = DEFAULT_CAPACITY;
    } else {
        napi_valuetype type = ImageNapiUtils::getType(env, argv[PARAM0]);
        if (type != napi_object || !ParseImageReceiverOptions(env, argv[PARAM0],
            args[PARAM0], args[PARAM1], args[PARAM2])) {
            errMsg = "Invalid arg ";
            errMsg.append(std::to_string(PARAM0)).append(",type:").append(std::to_string(type));
            return false;
        }
    }
    return true;
}

bool ImageNapiUtils::ParseImageCreatorReceiverArgs(napi_env env, size_t argc,
    napi_value argv[], int32_t args[], std::string &errMsg)
{
    if ((argc != ARGS0) && (argc != ARGS1) && (argc != ARGS3) && (argc != ARGS4)) {
        errMsg = "Invalid arg counts ";
        errMsg.append(std::to_string(argc));
        return false;
    }
    if (argc == ARGS0 || argc == ARGS1) {
        return ParseImageCreatorReceiverArgsInner(env, argc, argv, args, errMsg);
    }
    if (argc == ARGS3) {
        napi_valuetype argvType0 = ImageNapiUtils::getType(env, argv[PARAM0]);
        if (argvType0 != napi_object || !ParseSize(env, argv[PARAM0], args[PARAM0], args[PARAM1])) {
            errMsg = "Invalid arg ";
            errMsg.append(std::to_string(PARAM0)).append(",type:").append(std::to_string(argvType0));
            return false;
        }
        napi_valuetype argvType1 = ImageNapiUtils::getType(env, argv[PARAM1]);
        if (argvType1 != napi_number || napi_get_value_int32(env, argv[PARAM1], &(args[PARAM2])) != napi_ok) {
            errMsg = "Invalid arg ";
            errMsg.append(std::to_string(PARAM1)).append(",type:").append(std::to_string(argvType1));
            return false;
        }
        napi_valuetype argvType2 = ImageNapiUtils::getType(env, argv[PARAM2]);
        if (argvType2 != napi_number || napi_get_value_int32(env, argv[PARAM2], &(args[PARAM3])) != napi_ok) {
            errMsg = "Invalid arg ";
            errMsg.append(std::to_string(PARAM2)).append(",type:").append(std::to_string(argvType2));
            return false;
        }
        return true;
    }
    for (size_t i = PARAM0; i < argc; i++) {
        napi_valuetype argvType = ImageNapiUtils::getType(env, argv[i]);
        if (argvType != napi_number) {
            errMsg = "Invalid arg ";
            errMsg.append(std::to_string(i)).append(" type ").append(std::to_string(argvType));
            return false;
        }

        napi_status status = napi_get_value_int32(env, argv[i], &(args[i]));
        if (status != napi_ok) {
            errMsg = "fail to get arg ";
            errMsg.append(std::to_string(i)).append(" : ").append(std::to_string(status));
            return false;
        }
    }
    return true;
}

const std::set<AuxiliaryPictureType> &ImageNapiUtils::GetNapiSupportedAuxiliaryPictureType()
{
    static const std::set<AuxiliaryPictureType> auxTypes = {
        AuxiliaryPictureType::GAINMAP,
        AuxiliaryPictureType::DEPTH_MAP,
        AuxiliaryPictureType::UNREFOCUS_MAP,
        AuxiliaryPictureType::LINEAR_MAP,
        AuxiliaryPictureType::FRAGMENT_MAP,
        AuxiliaryPictureType::SNAP_MAP,
        AuxiliaryPictureType::SNAP_GAINMAP,
        AuxiliaryPictureType::PAN_MAP,
        AuxiliaryPictureType::PAN_GAINMAP,
        AuxiliaryPictureType::LHDR_GAINMAP,
        AuxiliaryPictureType::DEPTH_IMAGE,
        AuxiliaryPictureType::LINEAR_IMAGE,
    };
    return auxTypes;
}

const std::set<AuxiliaryPictureType> &ImageNapiUtils::GetNapiSupportedAuxiliaryPictureTypeForPicture()
{
    static const std::set<AuxiliaryPictureType> auxTypes = [] {
        auto types = GetNapiSupportedAuxiliaryPictureType();
        types.insert(AuxiliaryPictureType::OXY_MAP);
        types.insert(AuxiliaryPictureType::MEL_MAP);
        types.insert(AuxiliaryPictureType::DEPTH_IMAGE);
        return types;
    }();
    return auxTypes;
}

bool ImageNapiUtils::CheckTypeByName(napi_env env, napi_value root, const char *name)
{
    napi_value constructor = nullptr;
    napi_value global = nullptr;
    bool isInstance = false;
    napi_status ret = napi_invalid_arg;

    ret = napi_get_global(env, &global);
    if (ret != napi_ok) {
        IMAGE_LOGE("%{public}s Get global failed!", __func__);
        return false;
    }

    if (!GetNodeByName(env, global, name, &constructor)) {
        IMAGE_LOGE("%{public}s Get node failed! name: %{public}s", __func__, name);
        return false;
    }

    ret = napi_instanceof(env, root, constructor, &isInstance);
    if (ret != napi_ok || !isInstance) {
        IMAGE_LOGE("%{public}s Check instanceof failed! name: %{public}s, isInstance: %{public}d",
            __func__, name, isInstance);
        return false;
    }
    return true;
}

void ImageNapiUtils::HicheckerReport()
{
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM) && defined(HICHECKER_ENABLE)
    uint32_t pid = getpid();
    uint32_t tid = gettid();
    std::string cautionMsg = "Trigger: pid = " + std::to_string(pid) + ", tid = " + std::to_string(tid);
    HiviewDFX::HiChecker::NotifySlowProcess(cautionMsg);
#endif
}

void ImageNapiUtils::CreateErrorObj(napi_env env, napi_value &errorObj, const int32_t errCode, const std::string errMsg,
    bool codeAsNumber)
{
    napi_value outErrorCode = nullptr;
    napi_value outErrorMsg = nullptr;
    napi_status status = codeAsNumber ?
        napi_create_int32(env, errCode, &outErrorCode) :
        napi_create_string_utf8(env, std::to_string(errCode).c_str(), NAPI_AUTO_LENGTH, &outErrorCode);
    if (status != napi_ok) {
        return;
    }

    status = napi_create_string_utf8(env, errMsg.c_str(), NAPI_AUTO_LENGTH, &outErrorMsg);
    if (status != napi_ok) {
        return;
    }

    status = napi_create_error(env, outErrorCode, outErrorMsg, &errorObj);
    if (status != napi_ok) {
        napi_get_undefined(env, &errorObj);
    }
}

napi_value ImageNapiUtils::ThrowExceptionError(napi_env env, const int32_t errCode, const std::string errMsg,
    bool codeAsNumber)
{
    napi_value result = nullptr;
    napi_status status = codeAsNumber ?
        napi_throw_business_error(env, errCode, errMsg.c_str()) :
        napi_throw_error(env, std::to_string(errCode).c_str(), errMsg.c_str());
    if (status == napi_ok) {
        napi_get_undefined(env, &result);
    }
    return result;
}

napi_status ImageNapiUtils::Throw(napi_env env, napi_ref &error)
{
    napi_value errorObj = nullptr;
    napi_status status = napi_get_reference_value(env, error, &errorObj);
    if (status == napi_ok) {
        napi_delete_reference(env, error);
        error = nullptr;
        napi_throw(env, errorObj);
    }
    return status;
}

void ImageNapiUtils::CleanUpConstructorContext(void* data)
{
    if (data == nullptr) {
        return;
    }
    auto ctorContext = reinterpret_cast<NapiConstructorContext*>(data);
    napi_delete_reference(ctorContext->env_, ctorContext->ref_);
    ctorContext->env_ = nullptr;
    ctorContext->ref_ = nullptr;
    delete ctorContext;
}

napi_value ImageNapiUtils::CreateEnumTypeObject(napi_env env, napi_valuetype type,
    const std::vector<struct ImageEnum> &imageEnumMap)
{
    napi_value result = nullptr;
    napi_status status = napi_create_object(env, &result);
    if (status == napi_ok) {
        for (const auto &[name, numVal, strVal] : imageEnumMap) {
            napi_value enumNapiValue = nullptr;
            if (type == napi_string) {
                status = napi_create_string_utf8(env, strVal.c_str(), strVal.size(), &enumNapiValue);
            } else if (type == napi_number) {
                status = napi_create_int32(env, numVal, &enumNapiValue);
            } else {
                IMAGE_LOGE("%{public}s: Unsupported type %{public}d!", __func__, type);
            }
            if (status == napi_ok && enumNapiValue != nullptr) {
                status = napi_set_named_property(env, result, name.c_str(), enumNapiValue);
            }
            if (status != napi_ok) {
                IMAGE_LOGE("%{public}s: Failed to add named prop for %{public}s!", __func__, name.c_str());
                break;
            }
        }
        if (status == napi_ok) {
            return result;
        }
    }
    IMAGE_LOGE("%{public}s: CreateEnumTypeObject is Failed!", __func__);
    napi_get_undefined(env, &result);
    return result;
}
}  // namespace Media
}  // namespace OHOS
