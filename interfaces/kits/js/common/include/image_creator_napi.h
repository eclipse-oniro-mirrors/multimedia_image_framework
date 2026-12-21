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

#ifndef IMAGE_CREATOR_NAPI_H
#define IMAGE_CREATOR_NAPI_H

#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <ftw.h>
#include <securec.h>
#include <sys/stat.h>
#include <unistd.h>
#include <variant>
#include <atomic>

#include "napi/native_api.h"
#include "napi/native_node_api.h"
#include "pixel_map.h"
#include "image_creator.h"
#include "image_log.h"
#include "image_napi_utils.h"
#include "image_source.h"
#include "image_napi.h"
#include "image_receiver_napi.h"
#include "image_receiver.h"


namespace OHOS {
namespace Media {
struct ImageCreatorCommonArgs;
struct ImageCreatorAsyncContext;
using Contextc = ImageCreatorAsyncContext* ;
using CompleteCreatorCallback = void (*)(napi_env env, napi_status status, Contextc context);
class ImageCreatorNapi {
public:
    ImageCreatorNapi();
    ~ImageCreatorNapi();
    static napi_value Init(napi_env env, napi_value exports);
    static void DoCallBack(std::shared_ptr<ImageCreatorAsyncContext> context,
                           std::string name,
                           CompleteCreatorCallback callBack);
    void NativeRelease();
    static napi_value CreateImageCreator(napi_env env, std::shared_ptr<ImageCreator> imageCreator);
    std::shared_ptr<ImageCreator> GetNativeImageCreator();
    static void AddAsyncWork(ImageCreatorNapi* obj);
    static void OnAsyncWorkDone(ImageCreatorNapi* obj);

private:
    static napi_value Constructor(napi_env env, napi_callback_info info);
    static void Destructor(napi_env env, void *nativeObject, void *finalize);

    static napi_value JSCreateImageCreator(napi_env env, napi_callback_info info);
    static napi_value JsGetCapacity(napi_env env, napi_callback_info info);
    static napi_value JsGetFormat(napi_env env, napi_callback_info info);
    static napi_value JsGetSize(napi_env env, napi_callback_info info);
    static napi_value JsDequeueImage(napi_env env, napi_callback_info info);
    static napi_value JsQueueImage(napi_env env, napi_callback_info info);
    static napi_value JsOn(napi_env env, napi_callback_info info);
    static napi_value JsOff(napi_env env, napi_callback_info info);
    static napi_value JsRelease(napi_env env, napi_callback_info info);

    static bool GetNativeFromEnv(napi_env env, napi_callback_info info, std::shared_ptr<ImageCreator> &native);
    static napi_value JSCommonProcess(ImageCreatorCommonArgs &args);
    static bool JsQueueImageSendEvent(napi_env env, ImageCreatorAsyncContext* context,
                                      napi_event_priority prio, const char* taskName);
    static napi_value JsOffOneArg(napi_env env, napi_callback_info info);
    static napi_value JsOffTwoArgs(napi_env env, napi_callback_info info);
    void release();
    bool isRelease = false;

    static thread_local napi_ref sConstructor_;
    static thread_local std::shared_ptr<ImageCreator> staticInstance_;

    napi_env env_ = nullptr;
    std::shared_ptr<ImageCreator> imageCreator_;
    std::atomic<uint32_t> asyncWorkCount_{0};
    std::atomic<bool> pendingRelease_{false};
};
struct ImageCreatorAsyncContext {
    napi_env env = nullptr;
    napi_async_work work = nullptr;
    napi_deferred deferred = nullptr;
    napi_ref callbackRef = nullptr;
    ImageCreatorNapi *constructor_ = nullptr;
    std::shared_ptr<ImageCreator> creator_ = nullptr;
    uint32_t status;
    sptr<SurfaceBuffer> surfaceBuffer;
    std::shared_ptr<ImageSource> imageSource_;
    std::shared_ptr<NativeImage> imageNapi_;
};
struct ImageCreatorInnerContext {
    napi_status status;
    napi_value result = nullptr;
    napi_value thisVar = nullptr;
    size_t argc;
    std::vector<napi_value> argv;
    std::string onType;
    int32_t refCount = 1;
    std::unique_ptr<ImageCreatorAsyncContext> context = nullptr;
};

using CreatorCommonFunc = bool (*)(ImageCreatorCommonArgs &args, ImageCreatorInnerContext &ic);

enum class CreatorCallType : uint32_t {
    STATIC = 0,
    GETTER = 1,
    ASYNC = 2,
};

struct ImageCreatorCommonArgs {
    napi_env env;
    napi_callback_info info;
    CreatorCallType async;
    const std::string name;
    CompleteCreatorCallback callBack;
    size_t argc;
    CreatorCommonFunc queryArgs;
    CreatorCommonFunc nonAsyncBack;
    bool asyncLater = false;
    const char* taskName;
};

class ImageCreatorReleaseListener : public SurfaceBufferReleaseListener {
public:
    ~ImageCreatorReleaseListener() override
    {
        if (context != nullptr && context->env != nullptr && context->callbackRef != nullptr) {
            // The listener may be destroyed on the buffer-release thread; napi_delete_reference must run on
            // the JS thread, so hand the reference to the event loop. If the loop is already shutting down,
            // the reference is leaked rather than touched from the wrong thread.
            napi_env env = context->env;
            napi_ref ref = context->callbackRef;
            context->callbackRef = nullptr;
            if (napi_send_event(env, [env, ref]() { napi_delete_reference(env, ref); }, napi_eprio_high) !=
                napi_ok) {
                IMAGE_LOGE("Failed to schedule callbackRef cleanup");
            }
        }
        if (context != nullptr) {
            ImageCreatorNapi::OnAsyncWorkDone(context->constructor_);
        }
        context = nullptr;
        callBack = nullptr;
    }
    void OnSurfaceBufferRelease() override
    {
        ImageCreatorNapi::DoCallBack(context, name, callBack);
    }
    std::shared_ptr<ImageCreatorAsyncContext> context = nullptr;
    std::string name;
    CompleteCreatorCallback callBack = nullptr;
};

class CreatorSurfaceListener : public SurfaceBufferAvaliableListener {
public:
        void OnSurfaceBufferAvaliable() override;
    };

extern "C" {
    napi_value GetImageCreatorNapi(napi_env env, std::shared_ptr<ImageCreator> imageCreator);
    bool GetNativeImageCreator(void *creator, std::shared_ptr<ImageCreator> &native);
}
} // namespace Media
} // namespace OHOS
#endif /* IMAGE_CREATOR_NAPI_H */
