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

#include <memory>
#include <mutex>
#include <string>
#include <charconv>

#include "common_utils.h"
#include "image_log.h"
#include "image_receiver_native.h"
#include "image_kits.h"
#include "image_receiver.h"
#include "image_error_convert.h"

#ifdef __cplusplus
extern "C" {
#endif

// Shared between the native handle and its listeners: Release() sets released under the gate so a
// callback that is already running finishes first and no later callback receives the freed handle.
using OHImageReceiverCallbackGate = OHOS::Media::ImageReceiverCallbackGate;

struct OH_ImageReceiverNative {
    std::shared_ptr<OHOS::Media::ImageReceiver> ptrImgRcv;
    std::mutex mutex_;
    std::shared_ptr<OHImageReceiverCallbackGate> callbackGate_ = std::make_shared<OHImageReceiverCallbackGate>();
};

struct OH_ImageReceiverOptions {
    /* Default width of the image received by the consumer, in pixels. */
    int32_t width = 0;
    /* Default height of the image received by the consumer, in pixels. */
    int32_t height = 0;
    /* Image format {@link OHOS_IMAGE_FORMAT_JPEG} created by using the receiver. */
    int32_t format = 0;
    /* Maximum number of images that can be cached. */
    int32_t capacity = 0;
};

namespace OHOS {
namespace Media {
    class ImageReceiverListener : public SurfaceBufferAvaliableListener {
    public:
        ImageReceiverListener(OH_ImageReceiverNative* receiver, std::shared_ptr<OHImageReceiverCallbackGate> gate)
            : receiver_(receiver), gate_(std::move(gate)), callback_(nullptr) {}

        ~ImageReceiverListener() override
        {
            std::lock_guard<std::mutex> lock(callbackMutex_);
            callback_ = nullptr;
        }

        void OnSurfaceBufferAvaliable() __attribute__((no_sanitize("cfi"))) override
        {
            // The application callback receives the native handle, so it must not start once Release()
            // has begun (and Release() waits for a callback that is already running).
            std::lock_guard<std::recursive_mutex> gateLock(gate_->mutex);
            if (gate_->released) {
                return;
            }
            OH_ImageReceiver_OnCallback cb = nullptr;
            {
                std::lock_guard<std::mutex> lock(callbackMutex_);
                cb = callback_;
            }
            if (cb != nullptr) {
                cb(receiver_);
            }
        }

        void ClearCallback() override
        {
            std::lock_guard<std::mutex> lock(callbackMutex_);
            callback_ = nullptr;
        }

        OH_ImageReceiverNative* receiver_;
        std::shared_ptr<OHImageReceiverCallbackGate> gate_;
        OH_ImageReceiver_OnCallback callback_;
        std::mutex callbackMutex_;
    };
} // namespace Media
} // namespace OHOS

MIDK_EXPORT
Image_ErrorCode OH_ImageReceiverOptions_Create(OH_ImageReceiverOptions** options)
{
    if (nullptr == options) {
        IMAGE_LOGE("Invalid parameter: options=null.");
        return IMAGE_BAD_PARAMETER;
    }
    auto rst = new OH_ImageReceiverOptions;
    if (nullptr == rst) {
        IMAGE_LOGE("OH_ImageReceiverOptions create failed.");
        return IMAGE_ALLOC_FAILED;
    }
    *options = rst;
    IMAGE_LOGI("OH_ImageReceiverOptions Create.");
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_ImageReceiverOptions_GetSize(OH_ImageReceiverOptions* options, Image_Size* size)
{
    if (nullptr == size) {
        IMAGE_LOGE("Invalid parameter: size=null.");
        return IMAGE_BAD_PARAMETER;
    }
    if (nullptr == options) {
        IMAGE_LOGE("Invalid parameter: options=null.");
        return IMAGE_BAD_PARAMETER;
    }
    size->width = static_cast<uint32_t>(options->width);
    size->height = static_cast<uint32_t>(options->height);
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_ImageReceiverOptions_SetSize(OH_ImageReceiverOptions* options, Image_Size size)
{
    if (nullptr == options) {
        IMAGE_LOGE("Invalid parameter: options=null.");
        return IMAGE_BAD_PARAMETER;
    }
    options->width = static_cast<int32_t>(size.width);
    options->height = static_cast<int32_t>(size.height);
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_ImageReceiverOptions_GetCapacity(OH_ImageReceiverOptions* options, int32_t* capacity)
{
    if (nullptr == capacity) {
        IMAGE_LOGE("Invalid parameter: capacity=null.");
        return IMAGE_BAD_PARAMETER;
    }
    if (nullptr == options) {
        IMAGE_LOGE("Invalid parameter: options=null.");
        return IMAGE_BAD_PARAMETER;
    }
    *capacity = options->capacity;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_ImageReceiverOptions_SetCapacity(OH_ImageReceiverOptions* options, int32_t capacity)
{
    if (nullptr == options) {
        IMAGE_LOGE("Invalid parameter: options=null.");
        return IMAGE_BAD_PARAMETER;
    }
    options->capacity = capacity;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_ImageReceiverOptions_Release(OH_ImageReceiverOptions* options)
{
    if (nullptr != options) {
        IMAGE_LOGI("OH_ImageReceiverOptions Release.");
        delete options;
    }
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_ImageReceiverNative_Create(OH_ImageReceiverOptions* options, OH_ImageReceiverNative** receiver)
{
    if (nullptr == options || nullptr == receiver) {
        IMAGE_LOGE("OH_ImageReceiverNative_Create: Invalid parameter");
        return IMAGE_BAD_PARAMETER;
    }

    auto rst = new OH_ImageReceiverNative;
    if (nullptr == rst) {
        IMAGE_LOGE("OH_ImageReceiverNative create failed.");
        return IMAGE_ALLOC_FAILED;
    }

    rst->ptrImgRcv = OHOS::Media::ImageReceiver::CreateImageReceiver(
        options->width, options->height, options->format, options->capacity);
    if (!(rst->ptrImgRcv)) {
        delete rst;
        IMAGE_LOGE("OH_ImageReceiverNative data create failed.");
        return IMAGE_UNKNOWN_ERROR;
    }

    *receiver = rst;
    IMAGE_LOGI("OH_ImageReceiverNative Create.");
    return IMAGE_SUCCESS;
}

static bool ConvertToUint64(const std::string& str, uint64_t& value)
{
    auto [ptr, errCode] = std::from_chars(str.data(), str.data() + str.size(), value);
    bool ret = errCode == std::errc{} && (ptr == str.data() + str.size());
    return ret;
}

MIDK_EXPORT
Image_ErrorCode OH_ImageReceiverNative_GetReceivingSurfaceId(OH_ImageReceiverNative* receiver, uint64_t* surfaceId)
{
    if (nullptr == surfaceId) {
        IMAGE_LOGE("Invalid parameter: surfaceId=null.");
        return IMAGE_BAD_PARAMETER;
    }
    if (nullptr == receiver) {
        IMAGE_LOGE("Invalid parameter: receiver=null.");
        return IMAGE_BAD_PARAMETER;
    }
    std::shared_ptr<OHOS::Media::ImageReceiver> imgRcv;
    {
        std::lock_guard<std::mutex> lock(receiver->mutex_);
        imgRcv = receiver->ptrImgRcv;
    }
    if (nullptr == imgRcv || nullptr == imgRcv->iraContext_) {
        IMAGE_LOGE("Bad parameter: receiver data empty.");
        return IMAGE_BAD_PARAMETER;
    }

    std::string strKey = imgRcv->iraContext_->GetReceiverKey();
    if (strKey.empty()) {
        IMAGE_LOGE("Bad data: key string empty.");
        return IMAGE_UNKNOWN_ERROR;
    }
    IMAGE_LOGD("OH_ImageReceiverNative_GetReceivingSurfaceId Receiver key = %{public}s", strKey.c_str());

    if (!ConvertToUint64(strKey, *surfaceId)) {
        IMAGE_LOGI("strKey = %{public}s convert string to uint64_t failed", strKey.c_str());
        return IMAGE_UNKNOWN_ERROR;
    }
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_ImageReceiverNative_ReadLatestImage(OH_ImageReceiverNative* receiver, OH_ImageNative** image)
{
    if (nullptr == image) {
        IMAGE_LOGE("Invalid parameter: image=null.");
        return IMAGE_BAD_PARAMETER;
    }
    if (nullptr == receiver) {
        IMAGE_LOGE("Invalid parameter: receiver=null.");
        return IMAGE_BAD_PARAMETER;
    }
    std::shared_ptr<OHOS::Media::ImageReceiver> imgRcv;
    {
        std::lock_guard<std::mutex> lock(receiver->mutex_);
        imgRcv = receiver->ptrImgRcv;
    }
    if (nullptr == imgRcv) {
        IMAGE_LOGE("Bad parameter: receiver data empty.");
        return IMAGE_BAD_PARAMETER;
    }

    auto bufferProcessor = imgRcv->GetBufferProcessor();
    CHECK_ERROR_RETURN_RET_LOG(nullptr == bufferProcessor, IMAGE_UNKNOWN_ERROR, "Bad data: buffer processor empty.");

    int64_t timestamp = 0;
    auto surfaceBuffer = imgRcv->ReadLastImage(timestamp);
    if (nullptr == surfaceBuffer) {
        IMAGE_LOGE("Bad data: surfacebuffer empty.");
        return IMAGE_UNKNOWN_ERROR;
    }

    auto rst = new OH_ImageNative;
    if (nullptr == rst) {
        IMAGE_LOGE("OH_ImageNative create failed.");
        return IMAGE_ALLOC_FAILED;
    }

    rst->imgNative = new OHOS::Media::NativeImage(surfaceBuffer, bufferProcessor, timestamp);
    if (!(rst->imgNative)) {
        delete rst;
        IMAGE_LOGE("OH_ImageNative data create failed.");
        return IMAGE_UNKNOWN_ERROR;
    }

    *image = rst;
    IMAGE_LOGD("OH_ImageNative ReadLatestImage.");
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_ImageReceiverNative_ReadNextImage(OH_ImageReceiverNative* receiver, OH_ImageNative** image)
{
    if (nullptr == image) {
        IMAGE_LOGE("Invalid parameter: image=null.");
        return IMAGE_BAD_PARAMETER;
    }
    if (nullptr == receiver) {
        IMAGE_LOGE("Invalid parameter: receiver=null.");
        return IMAGE_BAD_PARAMETER;
    }
    std::shared_ptr<OHOS::Media::ImageReceiver> imgRcv;
    {
        std::lock_guard<std::mutex> lock(receiver->mutex_);
        imgRcv = receiver->ptrImgRcv;
    }
    if (nullptr == imgRcv) {
        IMAGE_LOGE("Bad parameter: receiver data empty.");
        return IMAGE_BAD_PARAMETER;
    }

    auto bufferProcessor = imgRcv->GetBufferProcessor();
    CHECK_ERROR_RETURN_RET_LOG(nullptr == bufferProcessor, IMAGE_UNKNOWN_ERROR, "Bad data: buffer processor empty.");

    int64_t timestamp = 0;
    auto surfaceBuffer = imgRcv->ReadNextImage(timestamp);
    if (nullptr == surfaceBuffer) {
        IMAGE_LOGE("Bad data: surfacebuffer empty.");
        return IMAGE_UNKNOWN_ERROR;
    }

    auto rst = new OH_ImageNative;
    if (nullptr == rst) {
        IMAGE_LOGE("OH_ImageNative create failed.");
        return IMAGE_ALLOC_FAILED;
    }

    rst->imgNative = new OHOS::Media::NativeImage(surfaceBuffer, bufferProcessor, timestamp);
    if (!(rst->imgNative)) {
        delete rst;
        IMAGE_LOGE("OH_ImageNative data create failed.");
        return IMAGE_UNKNOWN_ERROR;
    }

    *image = rst;
    IMAGE_LOGI("OH_ImageNative ReadNextImage.");
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_ImageReceiverNative_On(OH_ImageReceiverNative* receiver, OH_ImageReceiver_OnCallback callback)
{
    if (nullptr == receiver || nullptr == callback) {
        IMAGE_LOGE("OH_ImageReceiverNative_On: Invalid parameter");
        return IMAGE_BAD_PARAMETER;
    }
    std::shared_ptr<OHOS::Media::ImageReceiver> imgRcv;
    std::shared_ptr<OHImageReceiverCallbackGate> callbackGate;
    {
        std::lock_guard<std::mutex> lock(receiver->mutex_);
        imgRcv = receiver->ptrImgRcv;
        // Copy the gate under the handle lock: Release() deletes the handle without holding it, so
        // dereferencing receiver outside this block would race with the deletion.
        callbackGate = receiver->callbackGate_;
    }
    if (nullptr == imgRcv) {
        IMAGE_LOGE("Bad parameter: receiver data empty.");
        return IMAGE_BAD_PARAMETER;
    }

    auto listener = std::make_shared<OHOS::Media::ImageReceiverListener>(receiver, callbackGate);
    listener->callback_ = callback;
    imgRcv->RegisterBufferAvaliableListener(listener);
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_ImageReceiverNative_Off(OH_ImageReceiverNative* receiver)
{
    if (nullptr == receiver) {
        IMAGE_LOGE("Invalid parameter: receiver=null.");
        return IMAGE_BAD_PARAMETER;
    }
    std::shared_ptr<OHOS::Media::ImageReceiver> imgRcv;
    {
        std::lock_guard<std::mutex> lock(receiver->mutex_);
        imgRcv = receiver->ptrImgRcv;
    }
    if (nullptr == imgRcv) {
        IMAGE_LOGE("Bad parameter: receiver data empty.");
        return IMAGE_BAD_PARAMETER;
    }

    imgRcv->UnRegisterBufferAvaliableListener();
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_ImageReceiverNative_GetSize(OH_ImageReceiverNative* receiver, Image_Size* size)
{
    if (nullptr == receiver || nullptr == size) {
        IMAGE_LOGE("OH_ImageReceiverNative_GetSize: Invalid parameter");
        return IMAGE_BAD_PARAMETER;
    }
    std::shared_ptr<OHOS::Media::ImageReceiver> imgRcv;
    {
        std::lock_guard<std::mutex> lock(receiver->mutex_);
        imgRcv = receiver->ptrImgRcv;
    }
    if (nullptr == imgRcv || nullptr == imgRcv->iraContext_) {
        IMAGE_LOGE("Bad parameter: receiver data empty.");
        return IMAGE_BAD_PARAMETER;
    }

    size->width = static_cast<uint32_t>(imgRcv->iraContext_->GetWidth());
    size->height = static_cast<uint32_t>(imgRcv->iraContext_->GetHeight());
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_ImageReceiverNative_GetCapacity(OH_ImageReceiverNative* receiver, int32_t* capacity)
{
    if (nullptr == receiver || nullptr == capacity) {
        IMAGE_LOGE("OH_ImageReceiverNative_GetCapacity: Invalid parameter");
        return IMAGE_BAD_PARAMETER;
    }
    std::shared_ptr<OHOS::Media::ImageReceiver> imgRcv;
    {
        std::lock_guard<std::mutex> lock(receiver->mutex_);
        imgRcv = receiver->ptrImgRcv;
    }
    if (nullptr == imgRcv || nullptr == imgRcv->iraContext_) {
        IMAGE_LOGE("Bad parameter: receiver data empty.");
        return IMAGE_BAD_PARAMETER;
    }

    *capacity = imgRcv->iraContext_->GetCapicity();
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_ImageReceiverNative_Release(OH_ImageReceiverNative* receiver)
{
    if (nullptr == receiver) {
        IMAGE_LOGE("Invalid parameter: receiver=null.");
        return IMAGE_BAD_PARAMETER;
    }
    std::shared_ptr<OHOS::Media::ImageReceiver> imgRcv;
    {
        std::lock_guard<std::mutex> lock(receiver->mutex_);
        imgRcv = receiver->ptrImgRcv;
        receiver->ptrImgRcv.reset();
    }
    // Both callback channels hand this handle to application callbacks. Stop them and wait for a
    // callback that is already running before the handle memory is freed.
    {
        std::lock_guard<std::recursive_mutex> gateLock(receiver->callbackGate_->mutex);
        receiver->callbackGate_->released = true;
    }
    if (imgRcv != nullptr) {
        imgRcv->UnRegisterBufferAvaliableListener();
        {
            // Drop the reference only: an arrival dispatch may be running the application callback on
            // another thread while holding the listener mutex, and ClearCallback() would deadlock if
            // that callback called Release() on this very handle. The gate above keeps further
            // callbacks out, and the in-flight one keeps the listener alive through its shared_ptr.
            std::lock_guard<std::mutex> lock(imgRcv->imageReceiverMutex_);
            imgRcv->surfaceBufferAvaliableArriveListener_.reset();
        }
    }
    IMAGE_LOGI("OH_ImageReceiverNative Release.");
    delete receiver;
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_ImageReceiverNative_OnImageArrive(OH_ImageReceiverNative* receiver,
    OH_ImageReceiver_ImageArriveCallback callback, void* userdata)
{
    if (receiver == nullptr || callback == nullptr) {
        IMAGE_LOGE("OH_ImageReceiverNative_OnImageArrive: Invalid parameter");
        return IMAGE_RECEIVER_INVALID_PARAMETER;
    }
    std::shared_ptr<OHOS::Media::ImageReceiver> imgRcv;
    std::shared_ptr<OHImageReceiverCallbackGate> callbackGate;
    {
        std::lock_guard<std::mutex> lock(receiver->mutex_);
        imgRcv = receiver->ptrImgRcv;
        // Copy the gate while the handle lock is held: Release() deletes the handle without taking
        // imageReceiverMutex_, so reading receiver->callbackGate_ outside this block would race with it.
        callbackGate = receiver->callbackGate_;
    }
    if (nullptr == imgRcv) {
        IMAGE_LOGE("Bad parameter: receiver data empty.");
        return IMAGE_RECEIVER_INVALID_PARAMETER;
    }
    std::shared_ptr<OHOS::Media::ImageReceiverArriveListener> arriveListener;
    {
        std::lock_guard<std::mutex> lock(imgRcv->imageReceiverMutex_);
        if (imgRcv->surfaceBufferAvaliableArriveListener_ == nullptr) {
            imgRcv->surfaceBufferAvaliableArriveListener_ =
                std::make_shared<OHOS::Media::ImageReceiverArriveListener>(receiver, callbackGate);
        }
        arriveListener = imgRcv->surfaceBufferAvaliableArriveListener_;
    }
    bool ret = arriveListener->RegisterCallback(callback, userdata);
    if (!ret) {
        IMAGE_LOGD("callback has registered.");
    }
    return IMAGE_SUCCESS;
}

Image_ErrorCode OH_ImageReceiverNative_OffImageArrive(OH_ImageReceiverNative *receiver,
    OH_ImageReceiver_ImageArriveCallback callback)
{
    if (nullptr == receiver) {
        IMAGE_LOGE("Invalid parameter: receiver=null.");
        return IMAGE_RECEIVER_INVALID_PARAMETER;
    }
    std::shared_ptr<OHOS::Media::ImageReceiver> imgRcv;
    {
        std::lock_guard<std::mutex> lock(receiver->mutex_);
        imgRcv = receiver->ptrImgRcv;
    }
    CHECK_ERROR_RETURN_RET_LOG(imgRcv == nullptr, IMAGE_RECEIVER_INVALID_PARAMETER,
        "Bad parameter: receiver data empty.");
    if (nullptr == callback) {
        std::shared_ptr<OHOS::Media::ImageReceiverArriveListener> arriveListener;
        {
            std::lock_guard<std::mutex> lock(imgRcv->imageReceiverMutex_);
            arriveListener = imgRcv->surfaceBufferAvaliableArriveListener_;
            imgRcv->surfaceBufferAvaliableArriveListener_.reset();
        }
        if (arriveListener != nullptr) {
            arriveListener->ClearCallback();
        }
        return IMAGE_SUCCESS;
    }
    std::shared_ptr<OHOS::Media::ImageReceiverArriveListener> arriveListener;
    {
        std::lock_guard<std::mutex> lock(imgRcv->imageReceiverMutex_);
        arriveListener = imgRcv->surfaceBufferAvaliableArriveListener_;
    }
    bool cond = arriveListener == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, IMAGE_RECEIVER_INVALID_PARAMETER, "listener is nullptr. not registered.");
    cond = !arriveListener->UnregisterCallback(callback);
    CHECK_ERROR_RETURN_RET_LOG(cond, IMAGE_RECEIVER_INVALID_PARAMETER, "callback is not registered.");
    return IMAGE_SUCCESS;
}

MIDK_EXPORT
Image_ErrorCode OH_ImageReceiverNative_SetMemoryName(OH_ImageReceiverNative *receiver, char *name, size_t size)
{
    if (receiver == nullptr || name == nullptr || size == 0) {
        IMAGE_LOGE("Invalid parameter: receiver or name is null, or size is 0.");
        return IMAGE_RECEIVER_INVALID_PARAMETER;
    }
    std::shared_ptr<OHOS::Media::ImageReceiver> imgRcv;
    {
        std::lock_guard<std::mutex> lock(receiver->mutex_);
        imgRcv = receiver->ptrImgRcv;
    }
    CHECK_ERROR_RETURN_RET_LOG(imgRcv == nullptr, IMAGE_RECEIVER_INVALID_PARAMETER,
        "Bad parameter: receiver data empty.");
    uint32_t ret = imgRcv->SetMemoryName(std::string(name, size));
    if (ret != OHOS::Media::SUCCESS) {
        return static_cast<Image_ErrorCode>(OHOS::Media::ImageErrorConvert::SetMemoryNameMakeErrMsg(ret).first);
    }
    return IMAGE_SUCCESS;
}

#ifdef __cplusplus
};
#endif