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

#include "image_surface_utils.h"

#include <cinttypes>
#include <iterator>
#include <map>

#include "image_log.h"
#include "surface_utils.h"
#include "sync_fence.h"

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "ImageSurfaceUtils"

namespace OHOS {
namespace Media {
namespace {
constexpr uint32_t FENCE_WAIT_TIMEOUT_MS = 3000;
constexpr uint32_t TRANSFORM_MATRIX_SIZE = 16;
// A queue lets only one AcquireLastFlushedBuffer be held at a time, so acquires of the same surface in this
// process take turns. g_surfaceMutexMapLock guards only the map and is never held while waiting on a surface.
std::mutex g_surfaceMutexMapLock;
std::map<uint64_t, std::weak_ptr<std::mutex>> g_surfaceMutexMap;

std::shared_ptr<std::mutex> GetSurfaceMutex(uint64_t surfaceId)
{
    std::lock_guard<std::mutex> mapLock(g_surfaceMutexMapLock);
    for (auto it = g_surfaceMutexMap.begin(); it != g_surfaceMutexMap.end();) {
        it = it->second.expired() ? g_surfaceMutexMap.erase(it) : std::next(it);
    }
    std::shared_ptr<std::mutex> surfaceMutex = g_surfaceMutexMap[surfaceId].lock();
    if (surfaceMutex == nullptr) {
        surfaceMutex = std::make_shared<std::mutex>();
        g_surfaceMutexMap[surfaceId] = surfaceMutex;
    }
    return surfaceMutex;
}
} // namespace

bool AcquireSurfaceLastFlushedBuffer(uint64_t surfaceId, SurfaceLastFlushedBuffer &lastFlushed)
{
    // Refuse an output that still holds a buffer: overwriting it would leak that acquire, and locking the same
    // surface mutex again on this thread would deadlock.
    if (lastFlushed.buffer != nullptr || lastFlushed.lock.owns_lock()) {
        IMAGE_LOGE("Last flushed buffer is not released yet, surfaceId %{public}" PRIu64, surfaceId);
        return false;
    }
    sptr<Surface> surface = SurfaceUtils::GetInstance()->GetSurface(surfaceId);
    // Use the producer: a consumer surface does not support AcquireLastFlushedBuffer.
    sptr<IBufferProducer> producer = surface != nullptr ? surface->GetProducer() : nullptr;
    if (producer == nullptr) {
        IMAGE_LOGE("Can't find surface for surfaceId %{public}" PRIu64, surfaceId);
        return false;
    }
    std::shared_ptr<std::mutex> surfaceMutex = GetSurfaceMutex(surfaceId);
    std::unique_lock<std::mutex> lock(*surfaceMutex);
    sptr<SurfaceBuffer> buffer = nullptr;
    sptr<SyncFence> fence = SyncFence::InvalidFence();
    float matrix[TRANSFORM_MATRIX_SIZE] = {};
    GSError ret = producer->AcquireLastFlushedBuffer(buffer, fence, matrix, TRANSFORM_MATRIX_SIZE, false);
    if (ret != GSERROR_OK || buffer == nullptr) {
        IMAGE_LOGE("AcquireLastFlushedBuffer failed, ret = %{public}d", ret);
        // Across processes the queue records the acquire before the reply is read, so a read error after the
        // buffer arrived leaves it held. If nothing was recorded, the sequence does not match and nothing changes.
        if (buffer != nullptr) {
            producer->ReleaseLastFlushedBuffer(buffer->GetSeqNum());
        }
        return false;
    }
    // Give up when the wait times out, so a frame that is still being drawn is never copied.
    if (fence != nullptr && fence->IsValid() && fence->Wait(FENCE_WAIT_TIMEOUT_MS) != 0) {
        IMAGE_LOGE("Wait fence of last flushed buffer timeout");
        producer->ReleaseLastFlushedBuffer(buffer->GetSeqNum());
        return false;
    }
    // Read the queue's current transform, as RS did before. The buffer's own transform is not used: across
    // processes it carries the transform of the request config, not the one set when the frame was flushed.
    GraphicTransformType transform = GraphicTransformType::GRAPHIC_ROTATE_NONE;
    if (producer->GetTransform(transform) != GSERROR_OK) {
        IMAGE_LOGE("GetTransform failed, surfaceId %{public}" PRIu64, surfaceId);
        transform = GraphicTransformType::GRAPHIC_ROTATE_NONE;
    }
    lastFlushed.producer = producer;
    lastFlushed.buffer = buffer;
    lastFlushed.transform = transform;
    // Move the lock in before replacing surfaceMutex, so an old lock is never left pointing at a freed mutex.
    lastFlushed.lock = std::move(lock);
    lastFlushed.surfaceMutex = surfaceMutex;
    return true;
}

void ReleaseSurfaceLastFlushedBuffer(SurfaceLastFlushedBuffer &lastFlushed)
{
    if (lastFlushed.producer != nullptr && lastFlushed.buffer != nullptr) {
        GSError ret = lastFlushed.producer->ReleaseLastFlushedBuffer(lastFlushed.buffer->GetSeqNum());
        if (ret != GSERROR_OK) {
            IMAGE_LOGE("ReleaseLastFlushedBuffer failed, ret = %{public}d", ret);
        }
    }
    lastFlushed.producer = nullptr;
    lastFlushed.buffer = nullptr;
    // Assigning an empty lock unlocks the surface mutex if it is held.
    lastFlushed.lock = std::unique_lock<std::mutex>();
    lastFlushed.surfaceMutex = nullptr;
}
} // namespace Media
} // namespace OHOS
