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

#ifndef FRAMEWORKS_INNERKITSIMPL_UTILS_INCLUDE_IMAGE_SURFACE_UTILS_H
#define FRAMEWORKS_INNERKITSIMPL_UTILS_INCLUDE_IMAGE_SURFACE_UTILS_H

#include <cstdint>
#include <memory>
#include <mutex>

#include "ibuffer_producer.h"
#include "surface_buffer.h"
#include "surface_type.h"

// Helpers for Surface and SurfaceBuffer used by the image framework.
namespace OHOS {
namespace Media {
// The last flushed buffer of a surface, taken with AcquireLastFlushedBuffer. Until it is released, the producer
// cannot reuse the buffer, and other acquires of the same surface in this process wait on lock.
struct SurfaceLastFlushedBuffer {
    sptr<IBufferProducer> producer;
    sptr<SurfaceBuffer> buffer;
    // Transform of the surface when the buffer was acquired.
    GraphicTransformType transform = GraphicTransformType::GRAPHIC_ROTATE_NONE;
    // Declared before lock: members are destroyed in reverse order, so lock is unlocked before the mutex goes.
    std::shared_ptr<std::mutex> surfaceMutex;
    std::unique_lock<std::mutex> lock;
};

// Takes the last flushed buffer of the surface and waits for its fence, so the content is complete.
// Returns false if there is no such surface or buffer, or the fence times out; nothing needs releasing then.
// lastFlushed must not hold a buffer that has not been released; such an output is refused and left unchanged.
bool AcquireSurfaceLastFlushedBuffer(uint64_t surfaceId, SurfaceLastFlushedBuffer &lastFlushed);

// Gives the buffer back to its queue. Call it once the buffer content has been copied.
void ReleaseSurfaceLastFlushedBuffer(SurfaceLastFlushedBuffer &lastFlushed);
} // namespace Media
} // namespace OHOS

#endif // FRAMEWORKS_INNERKITSIMPL_UTILS_INCLUDE_IMAGE_SURFACE_UTILS_H
