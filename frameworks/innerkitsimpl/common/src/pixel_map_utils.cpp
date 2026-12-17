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

#ifdef IMAGE_PURGEABLE_PIXELMAP

#include "pixel_map_utils.h"

#include <atomic>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>
#include <utility>

#include "purgeable_mem_base.h"

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "PixelMap"

namespace OHOS {
namespace Media {
// One TLS definition per helper in image_native; consumers must not keep independent callback chains.
thread_local const PixelMapRebuildScope *PixelMapRebuildScope::current_ = nullptr;
thread_local RebuilderReleaseScope *RebuilderReleaseScope::current_ = nullptr;
thread_local const ScopedPurgeableReadPin *ScopedPurgeableReadPin::current_ = nullptr;

namespace {
std::mutex g_deferredPinMutex;
std::unordered_map<const void *, std::vector<PurgeableWeakPinHandle>> g_deferredPurgeablePins;

bool IsRebuildStateActiveLocked(const std::shared_ptr<PixelMapRebuildState> &state)
{
    std::lock_guard<std::mutex> stateLock(state->mutex);
    return state->current != nullptr;
}

std::vector<PurgeableWeakPinHandle> TakeDeferredPurgeablePins(const void *owner)
{
    std::vector<PurgeableWeakPinHandle> handles;
    if (owner == nullptr) {
        return handles;
    }
    std::lock_guard<std::mutex> lock(g_deferredPinMutex);
    auto it = g_deferredPurgeablePins.find(owner);
    if (it != g_deferredPurgeablePins.end()) {
        handles = std::move(it->second);
        g_deferredPurgeablePins.erase(it);
    }
    return handles;
}

bool TryPinWeakHandle(const PurgeableWeakPinHandle &handle, const char *operation)
{
    if (PixelMapRebuildScope::IsRebuilding(handle.reentryTag)) {
        IMAGE_LOGE("%{public}s deferred pin rejected during rebuild of the same PixelMap, id:%{public}u",
            operation, handle.uniqueId);
        return false;
    }
    auto state = handle.state.lock();
    auto memory = handle.memory.lock();
    if (state == nullptr || memory == nullptr) {
        return false;
    }
    RebuilderReleaseScope releaseScope;
    std::shared_lock<std::shared_mutex> lock(state->purgeableMutex);
    if (!IsRebuildStateActiveLocked(state)) {
        return false;
    }
    int status = memory->GetPinStatus();
    if (status < 0) {
        return false;
    }
    if (!memory->BeginRead()) {
        IMAGE_LOGE("%{public}s deferred pin failed to pin or rebuild PixelMap %{public}u",
            operation, handle.uniqueId);
        return false;
    }
    return memory->GetPinStatus() >= 0;
}

void UnpinWeakHandle(const PurgeableWeakPinHandle &handle, const char *operation)
{
    if (PixelMapRebuildScope::IsRebuilding(handle.reentryTag)) {
        return;
    }
    auto state = handle.state.lock();
    auto memory = handle.memory.lock();
    if (state == nullptr || memory == nullptr) {
        return;
    }
    RebuilderReleaseScope releaseScope;
    std::shared_lock<std::shared_mutex> lock(state->purgeableMutex);
    if (!IsRebuildStateActiveLocked(state)) {
        return;
    }
    int before = memory->GetPinStatus();
    if (before <= 0) {
        return;
    }
    if (!memory->EndRead()) {
        IMAGE_LOGE("%{public}s deferred unpin failed for PixelMap %{public}u", operation, handle.uniqueId);
    }
}
} // namespace

PixelMapRebuildScope::PixelMapRebuildScope(const PixelMap *pixelMap) : pixelMap_(pixelMap), previous_(current_)
{
    current_ = this;
}

PixelMapRebuildScope::~PixelMapRebuildScope()
{
    current_ = previous_;
}

bool PixelMapRebuildScope::IsRebuilding(const PixelMap *pixelMap)
{
    for (auto scope = current_; scope != nullptr; scope = scope->previous_) {
        if (scope->pixelMap_ == pixelMap) {
            return true;
        }
    }
    return false;
}

RebuilderReleaseScope::RebuilderReleaseScope() : previous_(current_)
{
    current_ = this;
}

RebuilderReleaseScope::~RebuilderReleaseScope()
{
    current_ = previous_;
    if (previous_ != nullptr) {
        for (auto &rebuilder : retired_) {
            previous_->retired_.push_back(std::move(rebuilder));
        }
    }
}

void RebuilderReleaseScope::Retire(std::unique_ptr<PixelMapRebuilder> rebuilder)
{
    if (rebuilder != nullptr && current_ != nullptr) {
        current_->retired_.push_back(std::move(rebuilder));
    }
}

bool CheckPurgeableReentry(const PixelMap *pixelMap, const char *operation)
{
    if (!PixelMapRebuildScope::IsRebuilding(pixelMap)) {
        return false;
    }
    IMAGE_LOGE("%{public}s rejected during rebuild of the same PixelMap, id:%{public}u", operation,
        pixelMap->GetUniqueId());
    return true;
}

ScopedPurgeableReadPin::ScopedPurgeableReadPin(const PixelMap *pixelMap, const char *operation)
    : pixelMap_(pixelMap), operation_(operation != nullptr ? operation : "")
{
    if (pixelMap_ == nullptr || !pixelMap_->HasPurgeableFast()) {
        return;
    }
    if (IsInReadPinScope(pixelMap_)) {
        return;
    }
    (void)pixelMap_->BeginInternalPurgeableRead(pinned_, operation_);
    previous_ = current_;
    current_ = this;
    linked_ = true;
}

ScopedPurgeableReadPin::~ScopedPurgeableReadPin()
{
    if (linked_) {
        const ScopedPurgeableReadPin **cursor = &current_;
        while (*cursor != nullptr) {
            if (*cursor == this) {
                *cursor = previous_;
                break;
            }
            cursor = &((*cursor)->previous_);
        }
        previous_ = nullptr;
        linked_ = false;
    }
    if (pinned_ && pixelMap_ != nullptr) {
        pixelMap_->EndInternalPurgeableRead(pinned_, operation_);
        pinned_ = false;
    }
}

bool ScopedPurgeableReadPin::IsInReadPinScope(const PixelMap *pixelMap)
{
    if (pixelMap == nullptr) {
        return false;
    }
    for (auto scope = current_; scope != nullptr; scope = scope->previous_) {
        if (scope->pixelMap_ == pixelMap) {
            return true;
        }
    }
    return false;
}

ScopedDeferredPurgeablePins::ScopedDeferredPurgeablePins(const void *owner, const char *operation)
    : operation_(operation != nullptr ? operation : "")
{
    auto handles = TakeDeferredPurgeablePins(owner);
    pinnedHandles_.reserve(handles.size());
    for (auto &handle : handles) {
        if (TryPinWeakHandle(handle, operation_)) {
            pinnedHandles_.push_back(std::move(handle));
        }
    }
}

ScopedDeferredPurgeablePins::~ScopedDeferredPurgeablePins()
{
    for (auto it = pinnedHandles_.rbegin(); it != pinnedHandles_.rend(); ++it) {
        UnpinWeakHandle(*it, operation_);
    }
}

void RecordDeferredPurgeablePin(const void *owner, const PixelMap *pixelMap)
{
    if (owner == nullptr || !HasPixelMapPurgeableFast(pixelMap)) {
        return;
    }
    auto state = std::atomic_load(&pixelMap->purgeableRebuildState_);
    auto memory = std::atomic_load(&pixelMap->purgeableMemPtr_);
    if (state == nullptr || memory == nullptr) {
        return;
    }
    PurgeableWeakPinHandle handle {memory, state, pixelMap, pixelMap->GetUniqueId()};
    std::lock_guard<std::mutex> lock(g_deferredPinMutex);
    g_deferredPurgeablePins[owner].push_back(std::move(handle));
}

void ClearDeferredPurgeablePins(const void *owner)
{
    if (owner == nullptr) {
        return;
    }
    std::lock_guard<std::mutex> lock(g_deferredPinMutex);
    g_deferredPurgeablePins.erase(owner);
}

void EnsurePixelMapWritableForPurgeable(PixelMap *pixelMap, const char *operation)
{
    if (pixelMap != nullptr) {
        pixelMap->EnsureWritableForPurgeable(operation != nullptr ? operation : "");
    }
}

bool HasPixelMapPurgeableFast(const PixelMap *pixelMap)
{
    return pixelMap != nullptr && pixelMap->HasPurgeableFast();
}
} // namespace Media
} // namespace OHOS

#endif // IMAGE_PURGEABLE_PIXELMAP
