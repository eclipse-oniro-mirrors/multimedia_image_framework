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

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <string>
#include <utility>
#include <vector>
#include <gtest/gtest.h>

#include "image_packer.h"
#include "media_errors.h"
#include "message_parcel.h"
#include "pixel_map.h"
#include "purgeable_mem_base.h"

#ifdef IMAGE_PURGEABLE_PIXELMAP
#include "image_purgeable_pixelmap_builder.h"

using namespace testing::ext;

namespace OHOS {
namespace Media {
namespace {
class QueryablePurgeableMemory final : public PurgeableMem::PurgeableMemBase {
public:
    int GetPinStatus() const override
    {
        return status.load();
    }

    std::atomic<int> status {1};
};

class NoopPurgeableBuilder final : public PurgeableMem::PurgeableMemBuilder {
public:
    bool Build(void *, size_t) override
    {
        return true;
    }
};

class BlockingPurgeableMemory final : public PurgeableMem::PurgeableMemBase {
public:
    BlockingPurgeableMemory()
    {
        dataPtr_ = &data_;
        dataSizeInput_ = sizeof(data_);
        builder_ = std::make_unique<NoopPurgeableBuilder>();
        buildDataCount_ = 1;
    }

    int GetPinStatus() const override
    {
        return status.load();
    }

    bool Pin() override
    {
        status.fetch_add(1);
        if (onPin) {
            onPin();
        }
        return true;
    }

    bool Unpin() override
    {
        status.fetch_sub(1);
        return true;
    }

    bool IsPurged() override
    {
        return false;
    }

    std::atomic<int> status {1};
    std::function<void()> onPin;

private:
    uint8_t data_ = 0;
};

class CleanupRebuilder final : public PixelMapRebuilder {
public:
    explicit CleanupRebuilder(std::function<void()> cleanup) : cleanup_(std::move(cleanup)) {}

    ~CleanupRebuilder() override
    {
        if (cleanup_) {
            cleanup_();
        }
    }

    bool Rebuild(std::shared_ptr<PixelMap> &) override
    {
        return false;
    }

private:
    std::function<void()> cleanup_;
};

class FailingPurgeableBuilder final : public PurgeableMem::PurgeableMemBuilder {
public:
    bool Build(void *, size_t) override
    {
        return false;
    }
};

class RecoverablePurgeableMemory final : public PurgeableMem::PurgeableMemBase {
public:
    RecoverablePurgeableMemory()
    {
        dataPtr_ = &data_;
        dataSizeInput_ = sizeof(data_);
        builder_ = std::make_unique<FailingPurgeableBuilder>();
        buildDataCount_ = 1;
    }

    int GetPinStatus() const override
    {
        return disabled_ ? -1 : pinCount;
    }

    bool Pin() override
    {
        ++pinCount;
        return true;
    }

    bool Unpin() override
    {
        --pinCount;
        return true;
    }

    bool IsPurged() override
    {
        return purged;
    }

    bool purged = true;
    int pinCount = 0;

private:
    uint8_t data_ = 0;
};

class CallbackRebuilder final : public PixelMapRebuilder {
public:
    explicit CallbackRebuilder(std::function<void()> callback) : callback_(std::move(callback)) {}

    bool Rebuild(std::shared_ptr<PixelMap> &) override
    {
        callback_();
        // These tests exercise callback execution, not pixel restoration or output-layout validation.
        return false;
    }

private:
    std::function<void()> callback_;
};

bool AllocateRebuildPixels(PixelMap &pixelMap)
{
    constexpr uint32_t size = 4;
    auto data = static_cast<uint8_t *>(std::malloc(size));
    if (data == nullptr) {
        return false;
    }
    pixelMap.SetPixelsAddr(data, nullptr, size, AllocatorType::HEAP_ALLOC, nullptr);
    return true;
}

constexpr auto QUERY_TIMEOUT = std::chrono::seconds(1);
} // namespace

class PixelMapPurgeableQueryTest : public testing::Test {};

/**
 * @tc.name: DisableFailureRetainsRebuilderForRetry
 * @tc.desc: backend restoration failure preserves the association and releases resources only after success
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, DisableFailureRetainsRebuilderForRetry, TestSize.Level3)
{
    int destructions = 0;
    PixelMap pixelMap;
    auto memory = std::make_shared<RecoverablePurgeableMemory>();
    auto state = std::make_shared<PixelMapRebuildState>();
    state->current = std::make_unique<CleanupRebuilder>([&destructions]() { ++destructions; });
    auto *rebuilder = state->current.get();
    pixelMap.SetPurgeableMemPtr(memory, state);

    bool unsupported = true;
    for (int attempt = 0; attempt < 2; ++attempt) {
        EXPECT_FALSE(pixelMap.DisablePurgeable(unsupported));
        EXPECT_FALSE(unsupported);
        EXPECT_EQ(pixelMap.GetPurgeableMemPtr(), memory);
        EXPECT_EQ(pixelMap.purgeableRebuildState_, state);
        EXPECT_EQ(state->current.get(), rebuilder);
        EXPECT_EQ(destructions, 0);
        EXPECT_EQ(memory->pinCount, 0);
        bool associated = false;
        EXPECT_TRUE(pixelMap.GetPurgeableStatus(associated));
        EXPECT_TRUE(associated);
    }

    memory->purged = false;
    EXPECT_TRUE(pixelMap.DisablePurgeable(unsupported));
    EXPECT_FALSE(unsupported);
    EXPECT_EQ(pixelMap.GetPurgeableMemPtr(), nullptr);
    EXPECT_EQ(pixelMap.purgeableRebuildState_, nullptr);
    EXPECT_EQ(state->current, nullptr);
    EXPECT_EQ(destructions, 1);
    EXPECT_TRUE(pixelMap.DisablePurgeable());
    EXPECT_EQ(destructions, 1);
}

/**
 * @tc.name: QueryDoesNotWaitForOperationLock
 * @tc.desc: query and backend snapshot do not acquire the operation lock held during a rebuild
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, QueryDoesNotWaitForOperationLock, TestSize.Level3)
{
    PixelMap pixelMap;
    auto memory = std::make_shared<QueryablePurgeableMemory>();
    pixelMap.SetPurgeableMemPtr(memory);
    const int statuses[] = {0, 1, 3, -1, -2};
    for (int status : statuses) {
        memory->status.store(status);
        std::unique_lock<std::mutex> operationLock(*pixelMap.unmapMutex_);
        auto query = std::async(std::launch::async, [&pixelMap]() {
            auto snapshot = pixelMap.GetPurgeableMemPtr();
            bool associated = true;
            bool success = pixelMap.GetPurgeableStatus(associated);
            return std::make_pair(success && snapshot != nullptr, associated);
        });
        const auto readiness = query.wait_for(QUERY_TIMEOUT);
        // Always release before joining, including when an old implementation blocks the query.
        operationLock.unlock();
        const auto result = query.get();
        EXPECT_EQ(readiness, std::future_status::ready);
        EXPECT_EQ(result.first, status >= -1);
        EXPECT_EQ(result.second, status >= 0);
        EXPECT_EQ(pixelMap.GetPurgeableMemPtr(), memory);
    }
    pixelMap.SetPurgeableMemPtr(nullptr);
}

/**
 * @tc.name: OrdinaryQueryDoesNotWaitForOperationLock
 * @tc.desc: an ordinary PixelMap can also be queried without the operation lock
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, OrdinaryQueryDoesNotWaitForOperationLock, TestSize.Level3)
{
    PixelMap pixelMap;
    std::unique_lock<std::mutex> operationLock(*pixelMap.unmapMutex_);
    auto query = std::async(std::launch::async, [&pixelMap]() {
        bool associated = true;
        bool success = pixelMap.GetPurgeableStatus(associated);
        return std::make_pair(success, associated);
    });
    const auto readiness = query.wait_for(QUERY_TIMEOUT);
    operationLock.unlock();
    const auto result = query.get();
    EXPECT_EQ(readiness, std::future_status::ready);
    EXPECT_TRUE(result.first);
    EXPECT_FALSE(result.second);
}

/**
 * @tc.name: QueryDoesNotWaitForLifecycleWriter
 * @tc.desc: queued writers and an exclusive lifecycle lock cannot delay an association query
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, QueryDoesNotWaitForLifecycleWriter, TestSize.Level3)
{
    PixelMap pixelMap;
    auto memory = std::make_shared<QueryablePurgeableMemory>();
    auto state = std::make_shared<PixelMapRebuildState>();
    pixelMap.SetPurgeableMemPtr(memory, state);
    std::unique_lock<std::shared_mutex> writer(state->purgeableMutex);
    auto query = std::async(std::launch::async, [&] { return pixelMap.IsPurgeable(); });
    const auto readiness = query.wait_for(QUERY_TIMEOUT);
    writer.unlock();
    EXPECT_EQ(readiness, std::future_status::ready);
    EXPECT_TRUE(query.get());
    pixelMap.SetPurgeableMemPtr(nullptr);
}

/**
 * @tc.name: PinSharesLifecycleLockAndRetirementWaits
 * @tc.desc: a blocked backend Pin retains only a shared lifecycle lock, while retirement waits for it
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, PinSharesLifecycleLockAndRetirementWaits, TestSize.Level3)
{
    PixelMap pixelMap;
    auto memory = std::make_shared<BlockingPurgeableMemory>();
    auto state = std::make_shared<PixelMapRebuildState>();
    std::weak_ptr<PixelMapRebuildState> lifetime = state;
    pixelMap.SetPurgeableMemPtr(memory, state);
    std::promise<void> entered;
    auto enteredFuture = entered.get_future();
    std::promise<void> release;
    auto releaseFuture = release.get_future().share();
    memory->onPin = [&] {
        entered.set_value();
        releaseFuture.wait();
    };
    auto pin = std::async(std::launch::async, [&] { return pixelMap.PinPurgeableMemory(); });
    const auto started = enteredFuture.wait_for(QUERY_TIMEOUT);
    auto reader = std::async(std::launch::async, [&] {
        std::shared_lock<std::shared_mutex> lock(state->purgeableMutex);
        return pixelMap.IsPurgeable();
    });
    const auto sharedReady = reader.wait_for(QUERY_TIMEOUT);
    // Finish the reader before queuing a writer: shared_mutex may prefer queued writers.
    release.set_value();
    EXPECT_TRUE(pin.get());
    EXPECT_TRUE(reader.get());
    EXPECT_EQ(started, std::future_status::ready);
    EXPECT_EQ(sharedReady, std::future_status::ready);

    std::promise<void> enteredAgain;
    auto enteredAgainFuture = enteredAgain.get_future();
    std::promise<void> releaseAgain;
    auto releaseAgainFuture = releaseAgain.get_future().share();
    memory->onPin = [&] {
        enteredAgain.set_value();
        releaseAgainFuture.wait();
    };
    auto nextPin = std::async(std::launch::async, [&] { return pixelMap.PinPurgeableMemory(); });
    const auto nextStarted = enteredAgainFuture.wait_for(QUERY_TIMEOUT);
    std::promise<void> retiring;
    auto retiringFuture = retiring.get_future();
    auto detach = std::async(std::launch::async, [&] {
        retiring.set_value();
        pixelMap.SetPurgeableMemPtr(nullptr);
    });
    const auto detachStarted = retiringFuture.wait_for(QUERY_TIMEOUT);
    const auto detachReadiness = detach.wait_for(std::chrono::milliseconds(50));
    auto query = std::async(std::launch::async, [&] { return pixelMap.IsPurgeable(); });
    const auto queryReadiness = query.wait_for(QUERY_TIMEOUT);
    releaseAgain.set_value();
    EXPECT_TRUE(nextPin.get());
    detach.get();
    EXPECT_TRUE(query.get());
    EXPECT_EQ(nextStarted, std::future_status::ready);
    EXPECT_EQ(detachStarted, std::future_status::ready);
    EXPECT_EQ(detachReadiness, std::future_status::timeout);
    EXPECT_EQ(queryReadiness, std::future_status::ready);
    EXPECT_EQ(std::atomic_load(&pixelMap.purgeableRebuildState_), nullptr);
    EXPECT_FALSE(lifetime.expired());
    state.reset();
    EXPECT_TRUE(lifetime.expired());
}

/**
 * @tc.name: OldCleanupCannotRetireNewAssociation
 * @tc.desc: an old operation's deferred cleanup must not detach a different privileged association
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, OldCleanupCannotRetireNewAssociation, TestSize.Level3)
{
    PixelMap pixelMap;
    auto first = std::make_shared<QueryablePurgeableMemory>();
    auto firstState = std::make_shared<PixelMapRebuildState>();
    pixelMap.SetPurgeableMemPtr(first, firstState);
    auto second = std::make_shared<QueryablePurgeableMemory>();
    auto secondState = std::make_shared<PixelMapRebuildState>();
    pixelMap.SetPurgeableMemPtr(second, secondState);
    pixelMap.ClearPurgeableResources(firstState, first);
    EXPECT_EQ(pixelMap.GetPurgeableMemPtr(), second);
    EXPECT_EQ(std::atomic_load(&pixelMap.purgeableRebuildState_), secondState);
    pixelMap.SetPurgeableMemPtr(nullptr);
}

/**
 * @tc.name: LiveBackendKeepsItsOriginalState
 * @tc.desc: setting the same backend cannot swap out the lock and state used by existing operations
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, LiveBackendKeepsItsOriginalState, TestSize.Level3)
{
    PixelMap pixelMap;
    auto memory = std::make_shared<QueryablePurgeableMemory>();
    auto original = std::make_shared<PixelMapRebuildState>();
    auto replacement = std::make_shared<PixelMapRebuildState>();
    pixelMap.SetPurgeableMemPtr(memory, original);
    pixelMap.SetPurgeableMemPtr(memory, replacement);
    EXPECT_EQ(std::atomic_load(&pixelMap.purgeableRebuildState_), original);
    pixelMap.SetPurgeableMemPtr(memory);
    EXPECT_EQ(std::atomic_load(&pixelMap.purgeableRebuildState_), original);
    pixelMap.SetPurgeableMemPtr(nullptr);
}

/**
 * @tc.name: RetirementWaitsForDirectBuildMutex
 * @tc.desc: a Build using only the state mutex is joined before current is cleared, without delaying queries
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, RetirementWaitsForDirectBuildMutex, TestSize.Level3)
{
    PixelMap pixelMap;
    auto memory = std::make_shared<QueryablePurgeableMemory>();
    auto state = std::make_shared<PixelMapRebuildState>();
    pixelMap.SetPurgeableMemPtr(memory, state);
    std::unique_lock<std::mutex> building(state->mutex);
    std::promise<void> entered;
    auto enteredFuture = entered.get_future();
    auto detach = std::async(std::launch::async, [&] {
        entered.set_value();
        pixelMap.SetPurgeableMemPtr(nullptr);
    });
    const auto started = enteredFuture.wait_for(QUERY_TIMEOUT);
    const auto waiting = detach.wait_for(std::chrono::milliseconds(50));
    auto query = std::async(std::launch::async, [&] { return pixelMap.IsPurgeable(); });
    const auto ready = query.wait_for(QUERY_TIMEOUT);
    building.unlock();
    detach.get();
    EXPECT_EQ(started, std::future_status::ready);
    EXPECT_EQ(waiting, std::future_status::timeout);
    EXPECT_EQ(ready, std::future_status::ready);
    EXPECT_TRUE(query.get());
    EXPECT_EQ(std::atomic_load(&pixelMap.purgeableRebuildState_), nullptr);
}

/**
 * @tc.name: SuppliedStateCanAdoptFirstRebuilder
 * @tc.desc: an explicitly supplied framework state preserves first-registration and state-identity semantics
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, SuppliedStateCanAdoptFirstRebuilder, TestSize.Level3)
{
    PixelMap pixelMap;
    auto memory = std::make_shared<BlockingPurgeableMemory>();
    auto state = std::make_shared<PixelMapRebuildState>();
    pixelMap.SetPurgeableMemPtr(memory, state);
    int cleanups = 0;
    bool unsupported = true;
    EXPECT_TRUE(pixelMap.SetPurgeableRebuilder(
        std::make_unique<CleanupRebuilder>([&] { ++cleanups; }), unsupported));
    EXPECT_FALSE(unsupported);
    EXPECT_EQ(memory->status.load(), 1);
    EXPECT_EQ(std::atomic_load(&pixelMap.purgeableRebuildState_), state);
    EXPECT_EQ(cleanups, 0);
    pixelMap.SetPurgeableMemPtr(nullptr);
    EXPECT_EQ(cleanups, 1);
}

/**
 * @tc.name: LockOnlyStateDoesNotEnableRebuilderRegistration
 * @tc.desc: allocating a lock for a one-argument backend must not make it support framework callbacks
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, LockOnlyStateDoesNotEnableRebuilderRegistration, TestSize.Level3)
{
    PixelMap pixelMap;
    auto memory = std::make_shared<BlockingPurgeableMemory>();
    pixelMap.SetPurgeableMemPtr(memory);
    int pins = 0;
    memory->onPin = [&] { ++pins; };
    bool unsupported = false;
    EXPECT_FALSE(pixelMap.SetPurgeableRebuilder(std::make_unique<CleanupRebuilder>(nullptr), unsupported));
    EXPECT_FALSE(unsupported);
    EXPECT_EQ(pins, 0);
    EXPECT_EQ(memory->status.load(), 1);
    pixelMap.SetPurgeableMemPtr(nullptr);
}

/**
 * @tc.name: RebuildReentryRejectsExecutionButAllowsQuery
 * @tc.desc: a real Build callback rejects same-map execution before locking, but still allows queries
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, RebuildReentryRejectsExecutionButAllowsQuery, TestSize.Level3)
{
    PixelMap pixelMap;
    ASSERT_TRUE(AllocateRebuildPixels(pixelMap));
    auto memory = std::make_shared<QueryablePurgeableMemory>();
    auto state = std::make_shared<PixelMapRebuildState>();
    int callbacks = 0;
    state->current = std::make_unique<CallbackRebuilder>([&] {
        ++callbacks;
        std::unique_lock<std::shared_mutex> writer(state->purgeableMutex);
        bool unsupported = true;
        EXPECT_FALSE(pixelMap.PinPurgeableMemory(unsupported));
        EXPECT_TRUE(unsupported);
        unsupported = false;
        EXPECT_FALSE(pixelMap.UnpinPurgeableMemory(unsupported));
        EXPECT_TRUE(unsupported);
        EXPECT_FALSE(pixelMap.DisablePurgeable());
        EXPECT_FALSE(pixelMap.SetPurgeableRebuilder(std::make_unique<CleanupRebuilder>(nullptr)));
        EXPECT_TRUE(pixelMap.IsPurgeable());
        EXPECT_FALSE(pixelMap.UnMap());
        EXPECT_FALSE(pixelMap.ReMap());
        pixelMap.SetPurgeableMemPtr(nullptr);
        pixelMap.FreePixelMap();
        EXPECT_EQ(pixelMap.GetPurgeableMemPtr(), memory);
    });
    auto *pixels = pixelMap.GetWritablePixels();
    ASSERT_NE(pixels, nullptr);
    pixelMap.SetPurgeableMemPtr(memory, state);
    PurgeablePixelMapBuilder builder(state, pixelMap);
    EXPECT_FALSE(builder.Build(pixels, pixelMap.GetAllocationByteCount()));
    EXPECT_EQ(callbacks, 1);
    pixelMap.SetPurgeableMemPtr(nullptr);
    EXPECT_EQ(pixelMap.GetPurgeableMemPtr(), nullptr);
}

/**
 * @tc.name: RebuildScopeRestoresOuterChainAndIsThreadLocal
 * @tc.desc: nested real Build callbacks preserve the outer guard without blocking another thread
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, RebuildScopeRestoresOuterChainAndIsThreadLocal, TestSize.Level3)
{
    PixelMap original;
    PixelMap temporary;
    ASSERT_TRUE(AllocateRebuildPixels(original));
    ASSERT_TRUE(AllocateRebuildPixels(temporary));
    auto originalMemory = std::make_shared<BlockingPurgeableMemory>();
    auto temporaryMemory = std::make_shared<BlockingPurgeableMemory>();
    auto originalState = std::make_shared<PixelMapRebuildState>();
    auto temporaryState = std::make_shared<PixelMapRebuildState>();
    PurgeablePixelMapBuilder outer(originalState, original);
    PurgeablePixelMapBuilder inner(temporaryState, temporary);
    auto *originalPixels = original.GetWritablePixels();
    auto *temporaryPixels = temporary.GetWritablePixels();
    ASSERT_NE(originalPixels, nullptr);
    ASSERT_NE(temporaryPixels, nullptr);
    int outerCallbacks = 0;
    int innerCallbacks = 0;
    temporaryState->current = std::make_unique<CallbackRebuilder>([&] {
        ++innerCallbacks;
        bool unsupported = false;
        EXPECT_FALSE(original.PinPurgeableMemory(unsupported));
        EXPECT_TRUE(unsupported);
        unsupported = false;
        EXPECT_FALSE(temporary.PinPurgeableMemory(unsupported));
        EXPECT_TRUE(unsupported);
        // A -> B -> A must fail before trying to take A's already-held rebuilder mutex.
        EXPECT_FALSE(outer.Build(originalPixels, original.GetAllocationByteCount()));
    });
    originalState->current = std::make_unique<CallbackRebuilder>([&] {
        ++outerCallbacks;
        auto otherThread = std::async(std::launch::async, [&] {
            bool unsupported = true;
            bool pinned = original.PinPurgeableMemory(unsupported);
            bool unpinned = pinned && original.UnpinPurgeableMemory();
            return pinned && unpinned && !unsupported;
        });
        EXPECT_TRUE(otherThread.get());
        EXPECT_FALSE(inner.Build(temporaryPixels, temporary.GetAllocationByteCount()));
        bool unsupported = false;
        EXPECT_FALSE(original.PinPurgeableMemory(unsupported));
        EXPECT_TRUE(unsupported);
        // Returning from B must clear B's guard while retaining A's guard.
        bool pinned = temporary.PinPurgeableMemory();
        EXPECT_TRUE(pinned);
        if (pinned) {
            EXPECT_TRUE(temporary.UnpinPurgeableMemory());
        }
    });
    original.SetPurgeableMemPtr(originalMemory, originalState);
    temporary.SetPurgeableMemPtr(temporaryMemory, temporaryState);
    EXPECT_FALSE(outer.Build(originalPixels, original.GetAllocationByteCount()));
    EXPECT_EQ(outerCallbacks, 1);
    EXPECT_EQ(innerCallbacks, 1);
    // Returning from A must also clear A's guard on the calling thread.
    bool pinned = original.PinPurgeableMemory();
    EXPECT_TRUE(pinned);
    if (pinned) {
        EXPECT_TRUE(original.UnpinPurgeableMemory());
    }
    EXPECT_EQ(originalMemory->status.load(), 1);
    EXPECT_EQ(temporaryMemory->status.load(), 1);
    original.SetPurgeableMemPtr(nullptr);
    temporary.SetPurgeableMemPtr(nullptr);
}

/**
 * @tc.name: RebuilderReleaseWaitsForOutermostScope
 * @tc.desc: nested retirement waits until the outer address replacement has completed
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, RebuilderReleaseWaitsForOutermostScope, TestSize.Level3)
{
    PixelMap pixelMap;
    auto first = static_cast<uint8_t *>(std::malloc(4));
    auto second = static_cast<uint8_t *>(std::malloc(4));
    if (first == nullptr || second == nullptr) {
        std::free(first);
        std::free(second);
        FAIL();
        return;
    }
    pixelMap.SetPixelsAddr(first, nullptr, 4, AllocatorType::HEAP_ALLOC, nullptr);
    auto memory = std::make_shared<QueryablePurgeableMemory>();
    auto state = std::make_shared<PixelMapRebuildState>();
    int cleanups = 0;
    bool replacementVisible = false;
    state->current = std::make_unique<CleanupRebuilder>([&]() {
        ++cleanups;
        replacementVisible = pixelMap.GetPixels() == second;
    });
    pixelMap.SetPurgeableMemPtr(memory, state);
    // FreePixelMap must pass retirement to the outer scope instead of destroying before address installation.
    pixelMap.SetPixelsAddr(second, nullptr, 4, AllocatorType::HEAP_ALLOC, false);
    EXPECT_EQ(cleanups, 1);
    EXPECT_TRUE(replacementVisible);
    EXPECT_EQ(pixelMap.GetPurgeableMemPtr(), nullptr);
    EXPECT_EQ(state->current, nullptr);
    EXPECT_EQ(pixelMap.GetPixels(), second);
}

/**
 * @tc.name: AddressReplacementDestroysRebuilderAfterPixelUnlock
 * @tc.desc: nested FreePixelMap must not invoke user cleanup under the outer pixel-data write lock
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, AddressReplacementDestroysRebuilderAfterPixelUnlock, TestSize.Level3)
{
    PixelMap pixelMap;
    auto first = static_cast<uint8_t *>(std::malloc(4));
    auto second = static_cast<uint8_t *>(std::malloc(4));
    if (first == nullptr || second == nullptr) {
        std::free(first);
        std::free(second);
        FAIL();
        return;
    }
    pixelMap.SetPixelsAddr(first, nullptr, 4, AllocatorType::HEAP_ALLOC, nullptr);
    auto memory = std::make_shared<QueryablePurgeableMemory>();
    auto state = std::make_shared<PixelMapRebuildState>();
    int cleanups = 0;
    bool pixelUnlocked = false;
    bool lifecycleUnlocked = false;
    bool rebuilderUnlocked = false;
    state->current = std::make_unique<CleanupRebuilder>([&] {
        ++cleanups;
        std::unique_lock<std::shared_mutex> pixelLock(*pixelMap.pixelDataMutex_, std::try_to_lock);
        std::unique_lock<std::shared_mutex> lifecycleLock(state->purgeableMutex, std::try_to_lock);
        std::unique_lock<std::mutex> rebuilderLock(state->mutex, std::try_to_lock);
        pixelUnlocked = pixelLock.owns_lock();
        lifecycleUnlocked = lifecycleLock.owns_lock();
        rebuilderUnlocked = rebuilderLock.owns_lock();
    });
    pixelMap.SetPurgeableMemPtr(memory, state);
    pixelMap.SetPixelsAddr(second, nullptr, 4, AllocatorType::HEAP_ALLOC, nullptr);
    EXPECT_EQ(cleanups, 1);
    EXPECT_TRUE(pixelUnlocked);
    EXPECT_TRUE(lifecycleUnlocked);
    EXPECT_TRUE(rebuilderUnlocked);
    EXPECT_EQ(pixelMap.GetPurgeableMemPtr(), nullptr);
    EXPECT_EQ(std::atomic_load(&pixelMap.purgeableRebuildState_), nullptr);
    EXPECT_EQ(pixelMap.GetPixels(), second);
}

/**
 * @tc.name: SnapshotRetainsBackendAfterDetach
 * @tc.desc: clearing the published association cannot destroy a backend retained by a reader
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, SnapshotRetainsBackendAfterDetach, TestSize.Level3)
{
    PixelMap pixelMap;
    auto memory = std::make_shared<QueryablePurgeableMemory>();
    pixelMap.SetPurgeableMemPtr(memory);

    auto snapshot = pixelMap.GetPurgeableMemPtr();
    ASSERT_NE(snapshot, nullptr);
    memory.reset();

    pixelMap.SetPurgeableMemPtr(nullptr);

    EXPECT_EQ(pixelMap.GetPurgeableMemPtr(), nullptr);
    EXPECT_EQ(snapshot->GetPinStatus(), 1);
}

/**
 * @tc.name: ConcurrentAssociationPublicationAndQuery
 * @tc.desc: readers retain valid snapshots while a writer replaces and clears associations
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, ConcurrentAssociationPublicationAndQuery, TestSize.Level3)
{
    PixelMap pixelMap;
    auto first = std::make_shared<QueryablePurgeableMemory>();
    auto second = std::make_shared<QueryablePurgeableMemory>();
    second->status.store(0);
    std::atomic<bool> done {false};
    auto query = std::async(std::launch::async, [&pixelMap, &done]() {
        uint32_t reads = 0;
        do {
            bool associated = false;
            if (!pixelMap.GetPurgeableStatus(associated)) {
                return false;
            }
            auto snapshot = pixelMap.GetPurgeableMemPtr();
            if (snapshot != nullptr && snapshot->GetPinStatus() < 0) {
                return false;
            }
            ++reads;
        } while (!done.load() || reads < 1000);
        return true;
    });
    for (uint32_t i = 0; i < 1000; ++i) {
        pixelMap.SetPurgeableMemPtr(first);
        pixelMap.SetPurgeableMemPtr(second);
        pixelMap.SetPurgeableMemPtr(nullptr);
    }
    done.store(true);
    EXPECT_TRUE(query.get());
}

namespace {
class PatternPurgeableBuilder final : public PurgeableMem::PurgeableMemBuilder {
public:
    PatternPurgeableBuilder(uint8_t fillByte, std::atomic<int> &builds, std::atomic<bool> &purged,
        std::atomic<bool> &shouldFail)
        : fillByte_(fillByte), builds_(builds), purged_(purged), shouldFail_(shouldFail)
    {}

    bool Build(void *data, size_t size) override
    {
        builds_.fetch_add(1);
        if (shouldFail_.load() || data == nullptr || size == 0) {
            return false;
        }
        std::fill_n(static_cast<uint8_t *>(data), size, fillByte_);
        purged_.store(false);
        return true;
    }

private:
    uint8_t fillByte_;
    std::atomic<int> &builds_;
    std::atomic<bool> &purged_;
    std::atomic<bool> &shouldFail_;
};

class SimulatedPurgeableMemory final : public PurgeableMem::PurgeableMemBase {
public:
    SimulatedPurgeableMemory(void *data, size_t size, uint8_t fillByte, int initialPinCount = 0)
        : pinCount_(initialPinCount)
    {
        dataPtr_ = data;
        dataSizeInput_ = size;
        builder_ = std::make_unique<PatternPurgeableBuilder>(fillByte, buildCount_, purged_, rebuildFails_);
        buildDataCount_ = 1;
    }

    int GetPinStatus() const override
    {
        return disabled_ ? -1 : pinCount_.load();
    }

    bool Pin() override
    {
        pinCount_.fetch_add(1);
        pinCalls_.fetch_add(1);
        return true;
    }

    bool Unpin() override
    {
        pinCount_.fetch_sub(1);
        unpinCalls_.fetch_add(1);
        return true;
    }

    bool IsPurged() override
    {
        return purged_.load();
    }

    void SimulatePurge()
    {
        if (dataPtr_ != nullptr && dataSizeInput_ > 0) {
            std::fill_n(static_cast<uint8_t *>(dataPtr_), dataSizeInput_, static_cast<uint8_t>(0));
        }
        purged_.store(true);
    }

    std::atomic<int> pinCount_{0};
    std::atomic<int> pinCalls_{0};
    std::atomic<int> unpinCalls_{0};
    std::atomic<int> buildCount_{0};
    std::atomic<bool> purged_{false};
    std::atomic<bool> rebuildFails_{false};
};

std::unique_ptr<PixelMap> CreateTestRgbaPixelMap(int32_t width, int32_t height, bool editable, uint8_t fillByte)
{
    InitializationOptions opts;
    opts.size = {width, height};
    opts.pixelFormat = PixelFormat::RGBA_8888;
    opts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    opts.allocatorType = AllocatorType::HEAP_ALLOC;
    opts.editable = editable;
    auto pixelMap = PixelMap::Create(opts);
    if (pixelMap != nullptr && pixelMap->GetWritablePixels() != nullptr) {
        std::fill_n(static_cast<uint8_t *>(pixelMap->GetWritablePixels()), pixelMap->GetAllocationByteCount(),
            fillByte);
    }
    return pixelMap;
}

std::shared_ptr<SimulatedPurgeableMemory> AttachSimulatedPurgeable(
    PixelMap &pixelMap, uint8_t fillByte, int initialPinCount = 0)
{
    void *pixels = pixelMap.GetWritablePixels();
    size_t capacity = pixelMap.GetAllocationByteCount();
    auto memory = std::make_shared<SimulatedPurgeableMemory>(pixels, capacity, fillByte, initialPinCount);
    auto state = std::make_shared<PixelMapRebuildState>();
    pixelMap.SetPurgeableMemPtr(memory, state);
    return memory;
}
} // namespace

/**
 * @tc.name: ReadInterfacesFallbackPinRebuildAndUnpin
 * @tc.desc: bounded pixel read interfaces auto-pin, restore purged pixels, unpin on exit, and keep purgeable
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, ReadInterfacesFallbackPinRebuildAndUnpin, TestSize.Level3)
{
    constexpr uint8_t pattern = 0x5A;
    auto pixelMap = CreateTestRgbaPixelMap(4, 4, true, pattern);
    ASSERT_NE(pixelMap, nullptr);
    auto memory = AttachSimulatedPurgeable(*pixelMap, pattern, 0);
    ASSERT_TRUE(pixelMap->IsPurgeable());

    memory->SimulatePurge();
    std::vector<uint8_t> dst(pixelMap->GetByteCount(), 0);
    EXPECT_EQ(pixelMap->ReadPixels(dst.size(), dst.data()), SUCCESS);
    EXPECT_EQ(dst[0], pattern);
    EXPECT_EQ(dst.back(), pattern);
    EXPECT_EQ(memory->pinCount_.load(), 0);
    EXPECT_GE(memory->buildCount_.load(), 1);
    EXPECT_TRUE(pixelMap->IsPurgeable());

    memory->SimulatePurge();
    std::vector<uint8_t> argb(pixelMap->GetByteCount(), 0);
    EXPECT_EQ(pixelMap->ReadARGBPixels(argb.size(), argb.data()), SUCCESS);
    EXPECT_NE(argb[0], 0);
    EXPECT_EQ(memory->pinCount_.load(), 0);
    EXPECT_TRUE(pixelMap->IsPurgeable());

    memory->SimulatePurge();
    uint32_t pixelValue = 0;
    EXPECT_EQ(pixelMap->ReadPixel({1, 1}, pixelValue), SUCCESS);
    EXPECT_NE(pixelValue, 0U);
    EXPECT_EQ(memory->pinCount_.load(), 0);
    EXPECT_TRUE(pixelMap->IsPurgeable());

    memory->SimulatePurge();
    uint32_t argbColor = 0;
    EXPECT_TRUE(pixelMap->GetARGB32Color(1, 1, argbColor));
    EXPECT_NE(argbColor, 0U);
    EXPECT_EQ(memory->pinCount_.load(), 0);
    EXPECT_TRUE(pixelMap->IsPurgeable());

    ASSERT_TRUE(pixelMap->PinPurgeableMemory());
    EXPECT_EQ(memory->pinCount_.load(), 1);
    EXPECT_EQ(pixelMap->ReadPixels(dst.size(), dst.data()), SUCCESS);
    EXPECT_EQ(memory->pinCount_.load(), 1);
    EXPECT_TRUE(pixelMap->UnpinPurgeableMemory());
    EXPECT_EQ(memory->pinCount_.load(), 0);
}

/**
 * @tc.name: ReadExportInterfacesFallbackPinRebuildAndUnpin
 * @tc.desc: EncodeTlv, Clone, and IsSameImage auto-pin, rebuild purged pixels, and preserve purgeable state
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, ReadExportInterfacesFallbackPinRebuildAndUnpin, TestSize.Level3)
{
    constexpr uint8_t pattern = 0x5A;
    auto pixelMap = CreateTestRgbaPixelMap(4, 4, true, pattern);
    ASSERT_NE(pixelMap, nullptr);
    auto memory = AttachSimulatedPurgeable(*pixelMap, pattern, 0);
    ASSERT_TRUE(pixelMap->IsPurgeable());

    memory->SimulatePurge();
    std::vector<uint8_t> tlv;
    EXPECT_TRUE(pixelMap->EncodeTlv(tlv));
    EXPECT_FALSE(tlv.empty());
    EXPECT_EQ(memory->pinCount_.load(), 0);
    EXPECT_TRUE(pixelMap->IsPurgeable());

    memory->SimulatePurge();
    int32_t cloneErr = SUCCESS;
    auto cloned = pixelMap->Clone(cloneErr);
    ASSERT_NE(cloned, nullptr);
    EXPECT_EQ(cloneErr, SUCCESS);
    EXPECT_EQ(cloned->GetPixels()[0], pattern);
    EXPECT_EQ(memory->pinCount_.load(), 0);
    EXPECT_TRUE(pixelMap->IsPurgeable());

    memory->SimulatePurge();
    EXPECT_TRUE(pixelMap->IsSameImage(*cloned));
    EXPECT_EQ(memory->pinCount_.load(), 0);
    EXPECT_TRUE(pixelMap->IsPurgeable());
}

/**
 * @tc.name: WriteAndTransformFallbackRestoreAndDisable
 * @tc.desc: write and transform APIs restore purged memory, disable purgeable, and keep Unpin strict (Option A)
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, WriteAndTransformFallbackRestoreAndDisable, TestSize.Level3)
{
    constexpr uint8_t pattern = 0x6B;

    // 1. Partial WritePixel restores untouched pixels before writing target pixel
    auto pm1 = CreateTestRgbaPixelMap(4, 4, true, pattern);
    ASSERT_NE(pm1, nullptr);
    auto mem1 = AttachSimulatedPurgeable(*pm1, pattern, 0);
    mem1->SimulatePurge();
    EXPECT_EQ(pm1->WritePixel({0, 0}, 0xFF112233), SUCCESS);
    EXPECT_FALSE(pm1->IsPurgeable());
    bool unsupported = false;
    EXPECT_FALSE(pm1->UnpinPurgeableMemory(unsupported));
    EXPECT_TRUE(unsupported);
    uint32_t untouched = 0;
    EXPECT_EQ(pm1->ReadPixel({3, 3}, untouched), SUCCESS);
    EXPECT_NE(untouched, 0U);

    // 2. Full overwrite WritePixels(source, size) & WritePixels(color) disable purgeable
    auto pm2 = CreateTestRgbaPixelMap(4, 4, true, pattern);
    ASSERT_NE(pm2, nullptr);
    auto mem2 = AttachSimulatedPurgeable(*pm2, pattern, 0);
    std::vector<uint8_t> src(pm2->GetByteCount(), 0x22);
    EXPECT_EQ(pm2->WritePixels(src.data(), src.size()), SUCCESS);
    EXPECT_FALSE(pm2->IsPurgeable());
    EXPECT_EQ(pm2->GetPixels()[0], 0x22);

    auto pm3 = CreateTestRgbaPixelMap(4, 4, true, pattern);
    ASSERT_NE(pm3, nullptr);
    AttachSimulatedPurgeable(*pm3, pattern, 0);
    EXPECT_TRUE(pm3->WritePixels(0xFF445566U));
    EXPECT_FALSE(pm3->IsPurgeable());

    // 3. Transform (Crop / Scale / SetAlpha) restores before transforming instead of producing all-zero output
    auto pm4 = CreateTestRgbaPixelMap(4, 4, true, pattern);
    ASSERT_NE(pm4, nullptr);
    auto mem4 = AttachSimulatedPurgeable(*pm4, pattern, 0);
    mem4->SimulatePurge();
    EXPECT_EQ(pm4->Crop({0, 0, 2, 2}), SUCCESS);
    EXPECT_FALSE(pm4->IsPurgeable());
    std::vector<uint8_t> cropped(pm4->GetByteCount(), 0);
    EXPECT_EQ(pm4->ReadPixels(cropped.size(), cropped.data()), SUCCESS);
    EXPECT_EQ(cropped[0], pattern);

    auto pm5 = CreateTestRgbaPixelMap(4, 4, true, pattern);
    ASSERT_NE(pm5, nullptr);
    auto mem5 = AttachSimulatedPurgeable(*pm5, pattern, 0);
    mem5->SimulatePurge();
    EXPECT_EQ(pm5->SetAlpha(0.5f), SUCCESS);
    EXPECT_FALSE(pm5->IsPurgeable());
    std::vector<uint8_t> alphaOut(pm5->GetByteCount(), 0);
    EXPECT_EQ(pm5->ReadPixels(alphaOut.size(), alphaOut.data()), SUCCESS);
    EXPECT_EQ(alphaOut[0], pattern);
}

/**
 * @tc.name: InvalidWriteDoesNotPrematurelyDisablePurgeable
 * @tc.desc: rejected writes/raw-pixel queries must preserve purgeable state
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, InvalidWriteDoesNotPrematurelyDisablePurgeable, TestSize.Level3)
{
    auto readOnlyPm = CreateTestRgbaPixelMap(4, 4, false, 0x33);
    ASSERT_NE(readOnlyPm, nullptr);
    AttachSimulatedPurgeable(*readOnlyPm, 0x33, 0);
    std::vector<uint8_t> src(readOnlyPm->GetByteCount(), 0x44);

    EXPECT_EQ(readOnlyPm->WritePixels(src.data(), src.size()), ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY);
    EXPECT_TRUE(readOnlyPm->IsPurgeable());
    EXPECT_EQ(readOnlyPm->WritePixel({0, 0}, 0xFF00FF00), ERR_IMAGE_PIXELMAP_NOT_ALLOW_MODIFY);
    EXPECT_TRUE(readOnlyPm->IsPurgeable());
    EXPECT_FALSE(readOnlyPm->WritePixels(0xFF00FF00U));
    EXPECT_TRUE(readOnlyPm->IsPurgeable());
    EXPECT_EQ(readOnlyPm->GetPixel(-1, -1), nullptr);
    EXPECT_TRUE(readOnlyPm->IsPurgeable());
    EXPECT_EQ(readOnlyPm->ResetConfig({0, 0}, PixelFormat::RGBA_8888), ERR_IMAGE_INVALID_PARAMETER);
    EXPECT_TRUE(readOnlyPm->IsPurgeable());
}

/**
 * @tc.name: InnerRawGettersPreservePurgeableAndExplicitRawDisableWorks
 * @tc.desc: inner GetPixels/GetWritablePixels/GetPixel* preserve purgeable while explicit raw-access disable converts it
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, InnerRawGettersPreservePurgeableAndExplicitRawDisableWorks, TestSize.Level3)
{
    constexpr uint8_t pattern = 0x7C;

    auto pm = CreateTestRgbaPixelMap(4, 4, true, pattern);
    ASSERT_NE(pm, nullptr);
    auto mem = AttachSimulatedPurgeable(*pm, pattern, 0);
    mem->SimulatePurge();

    // Inner raw getters must not disable purgeable or trigger synchronous rebuild.
    EXPECT_NE(pm->GetPixels(), nullptr);
    EXPECT_NE(pm->GetWritablePixels(), nullptr);
    EXPECT_NE(pm->GetPixel(1, 1), nullptr);
    EXPECT_NE(pm->GetPixel32(1, 1), nullptr);
    EXPECT_TRUE(pm->IsPurgeable());
    EXPECT_EQ(mem->buildCount_.load(), 0);

    // Failed raw-access disable keeps purgeable intact so caller can retry.
    mem->rebuildFails_.store(true);
    EXPECT_FALSE(pm->DisablePurgeableForRawAccess("OH_PixelmapNative_AccessPixels"));
    EXPECT_TRUE(pm->IsPurgeable());

    // Successful explicit raw-access disable restores purged pixels and permanently disables purgeable.
    mem->rebuildFails_.store(false);
    EXPECT_TRUE(pm->DisablePurgeableForRawAccess("OH_PixelmapNative_AccessPixels"));
    EXPECT_FALSE(pm->IsPurgeable());
    ASSERT_NE(pm->GetPixels(), nullptr);
    EXPECT_EQ(pm->GetPixels()[0], pattern);
    EXPECT_TRUE(pm->DisablePurgeableForRawAccess("OH_PixelmapNative_AccessPixels"));
}

/**
 * @tc.name: FallbackFailureLogsWithoutNewErrorCodeOrUnderflow
 * @tc.desc: failed rebuild on read fallback does not invent new error code or underflow pin count (Decision 2)
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, FallbackFailureLogsWithoutNewErrorCodeOrUnderflow, TestSize.Level3)
{
    auto pm = CreateTestRgbaPixelMap(4, 4, true, 0x55);
    ASSERT_NE(pm, nullptr);
    auto memory = AttachSimulatedPurgeable(*pm, 0x55, 0);
    memory->SimulatePurge();
    memory->rebuildFails_.store(true);

    std::vector<uint8_t> dst(pm->GetByteCount(), 0xAA);
    EXPECT_EQ(pm->ReadPixels(dst.size(), dst.data()), SUCCESS);
    EXPECT_EQ(memory->pinCount_.load(), 0);
    EXPECT_EQ(memory->unpinCalls_.load(), 0);
    EXPECT_TRUE(pm->IsPurgeable());
}

/**
 * @tc.name: YuvReadAndWritePurgeableFallback
 * @tc.desc: PixelYuv read overrides pin/unpin while write overrides disable purgeable
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, YuvReadAndWritePurgeableFallback, TestSize.Level3)
{
    InitializationOptions opts;
    opts.size = {4, 4};
    opts.pixelFormat = PixelFormat::NV12;
    opts.allocatorType = AllocatorType::HEAP_ALLOC;
    opts.editable = true;
    auto yuvPm = PixelMap::Create(opts);
    ASSERT_NE(yuvPm, nullptr);
    ASSERT_TRUE(yuvPm->IsYuvFormat());
    auto memory = AttachSimulatedPurgeable(*yuvPm, 0x42, 0);

    memory->SimulatePurge();
    std::vector<uint8_t> readBuf(yuvPm->GetByteCount(), 0);
    EXPECT_EQ(yuvPm->ReadPixels(readBuf.size(), readBuf.data()), SUCCESS);
    EXPECT_EQ(readBuf[0], 0x42);
    EXPECT_EQ(memory->pinCount_.load(), 0);
    EXPECT_TRUE(yuvPm->IsPurgeable());

    memory->SimulatePurge();
    std::vector<uint8_t> writeBuf(yuvPm->GetByteCount(), 0x31);
    EXPECT_EQ(yuvPm->WritePixels(writeBuf.data(), writeBuf.size()), SUCCESS);
    EXPECT_FALSE(yuvPm->IsPurgeable());
}

/**
 * @tc.name: ConcurrentReadFallbackAndWriteDisable
 * @tc.desc: concurrent ReadPixels and WritePixels/DisablePurgeable finish without deadlock or pin underflow
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, ConcurrentReadFallbackAndWriteDisable, TestSize.Level3)
{
    auto pm = CreateTestRgbaPixelMap(8, 8, true, 0x2A);
    ASSERT_NE(pm, nullptr);
    auto memory = AttachSimulatedPurgeable(*pm, 0x2A, 0);
    std::atomic<bool> stop{false};

    auto reader = std::async(std::launch::async, [&pm, &stop]() {
        std::vector<uint8_t> buf(pm->GetByteCount(), 0);
        for (int i = 0; i < 200 && !stop.load(); ++i) {
            if (pm->ReadPixels(buf.size(), buf.data()) != SUCCESS) {
                return false;
            }
        }
        return true;
    });

    std::vector<uint8_t> src(pm->GetByteCount(), 0x77);
    EXPECT_EQ(pm->WritePixels(src.data(), src.size()), SUCCESS);
    stop.store(true);
    EXPECT_TRUE(reader.get());
    EXPECT_FALSE(pm->IsPurgeable());
    EXPECT_GE(memory->pinCount_.load(), 0);
}

/**
 * @tc.name: ResizeAndRotatePreserveBaselineCheckOrder
 * @tc.desc: resize and Rotate keep baseline format/param/modifiable check order and do not prematurely disable
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, ResizeAndRotatePreserveBaselineCheckOrder, TestSize.Level3)
{
    // 1. Unmodifiable YUV PixelMap calling resize returns true (baseline behavior) and keeps purgeable.
    InitializationOptions yuvOpts;
    yuvOpts.size = {4, 4};
    yuvOpts.pixelFormat = PixelFormat::NV12;
    yuvOpts.allocatorType = AllocatorType::HEAP_ALLOC;
    yuvOpts.editable = true;
    auto yuvPm = PixelMap::Create(yuvOpts);
    ASSERT_NE(yuvPm, nullptr);
    AttachSimulatedPurgeable(*yuvPm, 0x33, 0);
    yuvPm->SetModifiable(false);
    EXPECT_TRUE(yuvPm->resize(0.5f, 0.5f));
    EXPECT_TRUE(yuvPm->IsPurgeable());

    // 2. Unmodifiable Y8 PixelMap calling Rotate returns ERR_IMAGE_DATA_UNSUPPORT (baseline) and keeps purgeable.
    InitializationOptions y8Opts;
    y8Opts.size = {4, 4};
    y8Opts.pixelFormat = PixelFormat::Y8;
    y8Opts.allocatorType = AllocatorType::HEAP_ALLOC;
    y8Opts.editable = true;
    auto y8Pm = PixelMap::Create(y8Opts);
    ASSERT_NE(y8Pm, nullptr);
    AttachSimulatedPurgeable(*y8Pm, 0x44, 0);
    y8Pm->SetModifiable(false);
    EXPECT_EQ(y8Pm->Rotate(90.0f), ERR_IMAGE_DATA_UNSUPPORT);
    EXPECT_TRUE(y8Pm->IsPurgeable());

    // 3. Invalid resize ratio fails without disabling purgeable.
    auto rgbaPm = CreateTestRgbaPixelMap(4, 4, true, 0x55);
    ASSERT_NE(rgbaPm, nullptr);
    AttachSimulatedPurgeable(*rgbaPm, 0x55, 0);
    EXPECT_FALSE(rgbaPm->resize(-1.0f, -1.0f));
    EXPECT_TRUE(rgbaPm->IsPurgeable());
}

/**
 * @tc.name: GifMultiFrameEncodingAutoPinsPurgedPixelMaps
 * @tc.desc: ImagePacker::AddImage pins purged PixelMaps during GIF frame encoding and preserves purgeable state
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, GifMultiFrameEncodingAutoPinsPurgedPixelMaps, TestSize.Level3)
{
    auto pm1 = CreateTestRgbaPixelMap(4, 4, true, 0x24);
    auto pm2 = CreateTestRgbaPixelMap(4, 4, true, 0x68);
    ASSERT_NE(pm1, nullptr);
    ASSERT_NE(pm2, nullptr);
    auto mem1 = AttachSimulatedPurgeable(*pm1, 0x24, 0);
    auto mem2 = AttachSimulatedPurgeable(*pm2, 0x68, 0);
    mem1->SimulatePurge();
    mem2->SimulatePurge();

    std::vector<uint8_t> outBuf(4096, 0);
    PackOption option;
    option.format = "image/gif";
    option.quality = 100;
    option.numberHint = 2;
    ImagePacker packer;
    std::set<std::string> formats;
    if (packer.GetSupportedFormats(formats) != SUCCESS || formats.count(option.format) == 0) {
        GTEST_SKIP() << "GIF encoder plugin is not available in this test environment";
    }
    ASSERT_EQ(packer.StartPacking(outBuf.data(), static_cast<uint32_t>(outBuf.size()), option), SUCCESS);
    EXPECT_EQ(packer.AddImage(*pm1), SUCCESS);
    EXPECT_GE(mem1->buildCount_.load(), 1);
    EXPECT_EQ(mem1->pinCount_.load(), 0);
    EXPECT_TRUE(pm1->IsPurgeable());

    EXPECT_EQ(packer.AddImage(*pm2), SUCCESS);
    EXPECT_GE(mem2->buildCount_.load(), 1);
    EXPECT_EQ(mem2->pinCount_.load(), 0);
    EXPECT_TRUE(pm2->IsPurgeable());

    int64_t packedSize = 0;
    EXPECT_EQ(packer.FinalizePacking(packedSize), SUCCESS);
    EXPECT_GT(packedSize, 0);
    EXPECT_EQ(mem1->pinCount_.load(), 0);
    EXPECT_EQ(mem2->pinCount_.load(), 0);
}

/**
 * @tc.name: MarshallingAndDisplayMarshallingPurgeableHandling
 * @tc.desc: generic Marshalling disables shared-fd purgeable while MarshallingWithIsDisplay transfers one pin
 * @tc.type: FUNC
 */
HWTEST_F(PixelMapPurgeableQueryTest, MarshallingAndDisplayMarshallingPurgeableHandling, TestSize.Level3)
{
    constexpr uint8_t pattern = 0x5C;

    // 1. Pure-copy HEAP_ALLOC Marshalling pins transiently, rebuilds, and preserves purgeable.
    auto heapPm = CreateTestRgbaPixelMap(4, 4, true, pattern);
    ASSERT_NE(heapPm, nullptr);
    auto heapMem = AttachSimulatedPurgeable(*heapPm, pattern, 0);
    heapMem->SimulatePurge();
    MessageParcel heapParcel;
    EXPECT_TRUE(heapPm->Marshalling(heapParcel));
    EXPECT_GE(heapMem->buildCount_.load(), 1);
    EXPECT_EQ(heapMem->pinCount_.load(), 0);
    EXPECT_TRUE(heapPm->IsPurgeable());

    // 2. SHARE_MEM_ALLOC display marshalling rebuilds and hands off +1 pin; rebuild failure aborts without leak.
    InitializationOptions shareOpts;
    shareOpts.size = {4, 4};
    shareOpts.pixelFormat = PixelFormat::RGBA_8888;
    shareOpts.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    shareOpts.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    shareOpts.editable = true;
    auto sharePm = PixelMap::Create(shareOpts);
    ASSERT_NE(sharePm, nullptr);
    auto shareMem = AttachSimulatedPurgeable(*sharePm, pattern, 0);

    shareMem->SimulatePurge();
    shareMem->rebuildFails_.store(true);
    MessageParcel failParcel;
    EXPECT_FALSE(sharePm->MarshallingWithIsDisplay(failParcel, true));
    EXPECT_EQ(shareMem->pinCount_.load(), 0);
    EXPECT_TRUE(sharePm->IsPurgeable());

    shareMem->rebuildFails_.store(false);
    MessageParcel displayParcel;
    EXPECT_TRUE(sharePm->MarshallingWithIsDisplay(displayParcel, true));
    EXPECT_TRUE(sharePm->IsPurgeable());
    EXPECT_EQ(shareMem->pinCount_.load(), 1);
    EXPECT_GE(shareMem->buildCount_.load(), 1);
    EXPECT_EQ(sharePm->GetPixels()[0], pattern);
    EXPECT_TRUE(sharePm->UnpinPurgeableMemory());
    EXPECT_EQ(shareMem->pinCount_.load(), 0);

    // 3. Generic Marshalling on SHARE_MEM_ALLOC restores and disables purgeable for peer safety.
    shareMem->SimulatePurge();
    MessageParcel genericParcel;
    EXPECT_TRUE(sharePm->Marshalling(genericParcel));
    EXPECT_FALSE(sharePm->IsPurgeable());
    EXPECT_EQ(sharePm->GetPixels()[0], pattern);
}
} // namespace Media
} // namespace OHOS
#endif
