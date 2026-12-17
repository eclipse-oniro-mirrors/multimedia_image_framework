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

#ifndef FRAMEWORKS_INNERKITSIMPL_COMMON_INCLUDE_PIXEL_MAP_PURGEABLE_GUARD_H
#define FRAMEWORKS_INNERKITSIMPL_COMMON_INCLUDE_PIXEL_MAP_PURGEABLE_GUARD_H

#include <cstdint>
#include <memory>
#include <vector>

#include "pixel_map.h"

namespace OHOS {
namespace Media {
#ifdef IMAGE_PURGEABLE_PIXELMAP
// RAII read guard for bounded framework reads: pins on entry, unpins on exit, and deduplicates
// nested read pins for the same PixelMap on the same thread.
class ScopedPurgeableReadPin {
public:
    explicit ScopedPurgeableReadPin(const PixelMap *pixelMap, const char *operation = "");
    ~ScopedPurgeableReadPin();

    ScopedPurgeableReadPin(const ScopedPurgeableReadPin &) = delete;
    ScopedPurgeableReadPin &operator=(const ScopedPurgeableReadPin &) = delete;
    ScopedPurgeableReadPin(ScopedPurgeableReadPin &&) = delete;
    ScopedPurgeableReadPin &operator=(ScopedPurgeableReadPin &&) = delete;

    static bool IsInReadPinScope(const PixelMap *pixelMap);

private:
    const PixelMap *pixelMap_ = nullptr;
    const char *operation_ = "";
    const ScopedPurgeableReadPin *previous_ = nullptr;
    bool pinned_ = false;
    bool linked_ = false;
    static thread_local const ScopedPurgeableReadPin *current_;
};

// Weak purgeable pin handle for deferred multi-phase reads (e.g. ImagePacker AddImage -> FinalizePacking).
// Never dereferences PixelMap* after capture and never extends PixelMap or PurgeableMemBase lifetime.
struct PurgeableWeakPinHandle {
    std::weak_ptr<PurgeableMem::PurgeableMemBase> memory;
    std::weak_ptr<PixelMapRebuildState> state;
    const PixelMap *reentryTag = nullptr;
    uint32_t uniqueId = 0;
};

class ScopedDeferredPurgeablePins {
public:
    ScopedDeferredPurgeablePins(const void *owner, const char *operation = "");
    ~ScopedDeferredPurgeablePins();

    ScopedDeferredPurgeablePins(const ScopedDeferredPurgeablePins &) = delete;
    ScopedDeferredPurgeablePins &operator=(const ScopedDeferredPurgeablePins &) = delete;
    ScopedDeferredPurgeablePins(ScopedDeferredPurgeablePins &&) = delete;
    ScopedDeferredPurgeablePins &operator=(ScopedDeferredPurgeablePins &&) = delete;

private:
    const char *operation_ = "";
    std::vector<PurgeableWeakPinHandle> pinnedHandles_;
};

void RecordDeferredPurgeablePin(const void *owner, const PixelMap *pixelMap);
void ClearDeferredPurgeablePins(const void *owner);
void EnsurePixelMapWritableForPurgeable(PixelMap *pixelMap, const char *operation);
bool HasPixelMapPurgeableFast(const PixelMap *pixelMap);
#else
class ScopedPurgeableReadPin {
public:
    explicit ScopedPurgeableReadPin(const PixelMap *pixelMap, const char *operation = "")
    {
        (void)pixelMap;
        (void)operation;
    }
    ~ScopedPurgeableReadPin() = default;

    ScopedPurgeableReadPin(const ScopedPurgeableReadPin &) = delete;
    ScopedPurgeableReadPin &operator=(const ScopedPurgeableReadPin &) = delete;
    ScopedPurgeableReadPin(ScopedPurgeableReadPin &&) = delete;
    ScopedPurgeableReadPin &operator=(ScopedPurgeableReadPin &&) = delete;

    static bool IsInReadPinScope(const PixelMap *pixelMap)
    {
        (void)pixelMap;
        return false;
    }
};

class ScopedDeferredPurgeablePins {
public:
    ScopedDeferredPurgeablePins(const void *owner, const char *operation = "")
    {
        (void)owner;
        (void)operation;
    }
    ~ScopedDeferredPurgeablePins() = default;

    ScopedDeferredPurgeablePins(const ScopedDeferredPurgeablePins &) = delete;
    ScopedDeferredPurgeablePins &operator=(const ScopedDeferredPurgeablePins &) = delete;
    ScopedDeferredPurgeablePins(ScopedDeferredPurgeablePins &&) = delete;
    ScopedDeferredPurgeablePins &operator=(ScopedDeferredPurgeablePins &&) = delete;
};

inline void RecordDeferredPurgeablePin(const void *owner, const PixelMap *pixelMap)
{
    (void)owner;
    (void)pixelMap;
}

inline void ClearDeferredPurgeablePins(const void *owner)
{
    (void)owner;
}

inline void EnsurePixelMapWritableForPurgeable(PixelMap *pixelMap, const char *operation)
{
    (void)pixelMap;
    (void)operation;
}

inline bool HasPixelMapPurgeableFast(const PixelMap *pixelMap)
{
    (void)pixelMap;
    return false;
}
#endif
} // namespace Media
} // namespace OHOS

#endif // FRAMEWORKS_INNERKITSIMPL_COMMON_INCLUDE_PIXEL_MAP_PURGEABLE_GUARD_H
