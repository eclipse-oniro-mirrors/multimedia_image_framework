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

#include <gtest/gtest.h>
#include <string>

#include "ibuffer_consumer_listener.h"
#include "image_surface_utils.h"
#include "surface.h"
#include "surface_utils.h"
#include "sync_fence.h"

using namespace testing::ext;

namespace OHOS {
namespace Media {
namespace {
constexpr int32_t BUFFER_WIDTH = 100;
constexpr int32_t BUFFER_HEIGHT = 100;
constexpr int32_t STRIDE_ALIGNMENT = 8;
constexpr uint32_t TRANSFORM_MATRIX_SIZE = 16;
constexpr uint64_t UNKNOWN_SURFACE_ID = 0;

class EmptyConsumerListener : public IBufferConsumerListener {
public:
    void OnBufferAvailable() override {}
};

// A consumer surface with its producer surface registered in SurfaceUtils, as an app's XComponent surface is.
struct TestSurface {
    sptr<Surface> consumer;
    sptr<Surface> producer;
    uint64_t surfaceId = 0;
};

TestSurface CreateTestSurface(const std::string &name)
{
    TestSurface testSurface;
    testSurface.consumer = Surface::CreateSurfaceAsConsumer(name);
    if (testSurface.consumer == nullptr) {
        return testSurface;
    }
    sptr<IBufferConsumerListener> listener = new EmptyConsumerListener();
    testSurface.consumer->RegisterConsumerListener(listener);
    sptr<IBufferProducer> bufferProducer = testSurface.consumer->GetProducer();
    testSurface.producer = Surface::CreateSurfaceAsProducer(bufferProducer);
    if (testSurface.producer != nullptr) {
        testSurface.surfaceId = testSurface.producer->GetUniqueId();
        SurfaceUtils::GetInstance()->Add(testSurface.surfaceId, testSurface.producer);
    }
    return testSurface;
}

void DestroyTestSurface(TestSurface &testSurface)
{
    if (testSurface.producer != nullptr) {
        SurfaceUtils::GetInstance()->Remove(testSurface.surfaceId);
    }
    testSurface.producer = nullptr;
    testSurface.consumer = nullptr;
}

// Requests a buffer and flushes it with no fence, so the queue has a last flushed buffer.
sptr<SurfaceBuffer> FlushOneBuffer(const sptr<Surface> &producer)
{
    BufferRequestConfig requestConfig = {
        .width = BUFFER_WIDTH,
        .height = BUFFER_HEIGHT,
        .strideAlignment = STRIDE_ALIGNMENT,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA,
        .timeout = 0,
    };
    sptr<SurfaceBuffer> buffer = nullptr;
    sptr<SyncFence> requestFence = SyncFence::InvalidFence();
    if (producer->RequestBuffer(buffer, requestFence, requestConfig) != GSERROR_OK || buffer == nullptr) {
        return nullptr;
    }
    BufferFlushConfig flushConfig = {
        .damage = { .x = 0, .y = 0, .w = BUFFER_WIDTH, .h = BUFFER_HEIGHT },
        .timestamp = 0,
        .desiredPresentTimestamp = 0,
    };
    if (producer->FlushBuffer(buffer, SyncFence::InvalidFence(), flushConfig) != GSERROR_OK) {
        return nullptr;
    }
    return buffer;
}
} // namespace

class ImageSurfaceUtilsTest : public testing::Test {
public:
    ImageSurfaceUtilsTest() {}
    ~ImageSurfaceUtilsTest() {}
};

/**
 * @tc.name: AcquireSurfaceLastFlushedBufferTest001
 * @tc.desc: Acquire fails for a surface id that is not registered, and leaves the output empty
 * @tc.type: FUNC
 */
HWTEST_F(ImageSurfaceUtilsTest, AcquireSurfaceLastFlushedBufferTest001, TestSize.Level1)
{
    SurfaceLastFlushedBuffer lastFlushed;
    EXPECT_FALSE(AcquireSurfaceLastFlushedBuffer(UNKNOWN_SURFACE_ID, lastFlushed));
    EXPECT_EQ(lastFlushed.producer, nullptr);
    EXPECT_EQ(lastFlushed.buffer, nullptr);
    EXPECT_FALSE(lastFlushed.lock.owns_lock());
}

/**
 * @tc.name: AcquireSurfaceLastFlushedBufferTest002
 * @tc.desc: Acquire fails for a registered surface that has never flushed a buffer
 * @tc.type: FUNC
 */
HWTEST_F(ImageSurfaceUtilsTest, AcquireSurfaceLastFlushedBufferTest002, TestSize.Level1)
{
    TestSurface testSurface = CreateTestSurface("ImageSurfaceUtilsTest002");
    ASSERT_NE(testSurface.producer, nullptr);
    SurfaceLastFlushedBuffer lastFlushed;
    EXPECT_FALSE(AcquireSurfaceLastFlushedBuffer(testSurface.surfaceId, lastFlushed));
    EXPECT_EQ(lastFlushed.buffer, nullptr);
    EXPECT_FALSE(lastFlushed.lock.owns_lock());
    DestroyTestSurface(testSurface);
}

/**
 * @tc.name: AcquireSurfaceLastFlushedBufferTest003
 * @tc.desc: Acquire returns the flushed buffer and the transform it was flushed with, not one set later,
 *           holds the buffer until released, and can acquire again after release
 * @tc.type: FUNC
 */
HWTEST_F(ImageSurfaceUtilsTest, AcquireSurfaceLastFlushedBufferTest003, TestSize.Level1)
{
    TestSurface testSurface = CreateTestSurface("ImageSurfaceUtilsTest003");
    ASSERT_NE(testSurface.producer, nullptr);
    ASSERT_EQ(testSurface.producer->SetTransform(GraphicTransformType::GRAPHIC_ROTATE_90), GSERROR_OK);
    sptr<SurfaceBuffer> flushed = FlushOneBuffer(testSurface.producer);
    ASSERT_NE(flushed, nullptr);
    // A rotation set after the flush must not apply to the frame already flushed.
    ASSERT_EQ(testSurface.producer->SetTransform(GraphicTransformType::GRAPHIC_ROTATE_180), GSERROR_OK);

    SurfaceLastFlushedBuffer lastFlushed;
    ASSERT_TRUE(AcquireSurfaceLastFlushedBuffer(testSurface.surfaceId, lastFlushed));
    ASSERT_NE(lastFlushed.buffer, nullptr);
    EXPECT_EQ(lastFlushed.buffer->GetSeqNum(), flushed->GetSeqNum());
    EXPECT_EQ(lastFlushed.transform, GraphicTransformType::GRAPHIC_ROTATE_90);
    EXPECT_TRUE(lastFlushed.lock.owns_lock());

    // The queue still records the acquire, so another AcquireLastFlushedBuffer on it is refused.
    sptr<SurfaceBuffer> other = nullptr;
    sptr<SyncFence> fence = SyncFence::InvalidFence();
    float matrix[TRANSFORM_MATRIX_SIZE] = {};
    EXPECT_EQ(lastFlushed.producer->AcquireLastFlushedBuffer(other, fence, matrix, TRANSFORM_MATRIX_SIZE, false),
        SURFACE_ERROR_BUFFER_STATE_INVALID);

    ReleaseSurfaceLastFlushedBuffer(lastFlushed);
    EXPECT_EQ(lastFlushed.producer, nullptr);
    EXPECT_EQ(lastFlushed.buffer, nullptr);
    EXPECT_EQ(lastFlushed.surfaceMutex, nullptr);
    EXPECT_FALSE(lastFlushed.lock.owns_lock());

    EXPECT_TRUE(AcquireSurfaceLastFlushedBuffer(testSurface.surfaceId, lastFlushed));
    ReleaseSurfaceLastFlushedBuffer(lastFlushed);
    DestroyTestSurface(testSurface);
}

/**
 * @tc.name: AcquireSurfaceLastFlushedBufferTest004
 * @tc.desc: Buffers of two different surfaces can be held at the same time by one thread
 * @tc.type: FUNC
 */
HWTEST_F(ImageSurfaceUtilsTest, AcquireSurfaceLastFlushedBufferTest004, TestSize.Level1)
{
    TestSurface first = CreateTestSurface("ImageSurfaceUtilsTest004First");
    TestSurface second = CreateTestSurface("ImageSurfaceUtilsTest004Second");
    ASSERT_NE(first.producer, nullptr);
    ASSERT_NE(second.producer, nullptr);
    ASSERT_NE(FlushOneBuffer(first.producer), nullptr);
    ASSERT_NE(FlushOneBuffer(second.producer), nullptr);

    SurfaceLastFlushedBuffer firstFlushed;
    SurfaceLastFlushedBuffer secondFlushed;
    ASSERT_TRUE(AcquireSurfaceLastFlushedBuffer(first.surfaceId, firstFlushed));
    EXPECT_TRUE(AcquireSurfaceLastFlushedBuffer(second.surfaceId, secondFlushed));
    EXPECT_NE(firstFlushed.surfaceMutex, secondFlushed.surfaceMutex);

    ReleaseSurfaceLastFlushedBuffer(secondFlushed);
    ReleaseSurfaceLastFlushedBuffer(firstFlushed);
    DestroyTestSurface(second);
    DestroyTestSurface(first);
}

/**
 * @tc.name: AcquireSurfaceLastFlushedBufferTest005
 * @tc.desc: Acquire refuses an output that still holds a buffer, for the same surface and for another one,
 *           and leaves what it holds unchanged
 * @tc.type: FUNC
 */
HWTEST_F(ImageSurfaceUtilsTest, AcquireSurfaceLastFlushedBufferTest005, TestSize.Level1)
{
    TestSurface first = CreateTestSurface("ImageSurfaceUtilsTest005First");
    TestSurface second = CreateTestSurface("ImageSurfaceUtilsTest005Second");
    ASSERT_NE(first.producer, nullptr);
    ASSERT_NE(second.producer, nullptr);
    ASSERT_NE(FlushOneBuffer(first.producer), nullptr);
    ASSERT_NE(FlushOneBuffer(second.producer), nullptr);

    SurfaceLastFlushedBuffer lastFlushed;
    ASSERT_TRUE(AcquireSurfaceLastFlushedBuffer(first.surfaceId, lastFlushed));
    sptr<SurfaceBuffer> held = lastFlushed.buffer;
    std::shared_ptr<std::mutex> heldMutex = lastFlushed.surfaceMutex;

    // Same surface: would deadlock without the check. Other surface: would leak the held acquire.
    EXPECT_FALSE(AcquireSurfaceLastFlushedBuffer(first.surfaceId, lastFlushed));
    EXPECT_FALSE(AcquireSurfaceLastFlushedBuffer(second.surfaceId, lastFlushed));
    EXPECT_EQ(lastFlushed.buffer, held);
    EXPECT_EQ(lastFlushed.surfaceMutex, heldMutex);
    EXPECT_TRUE(lastFlushed.lock.owns_lock());

    ReleaseSurfaceLastFlushedBuffer(lastFlushed);
    // The held acquire was given back, so the first surface can be acquired again.
    EXPECT_TRUE(AcquireSurfaceLastFlushedBuffer(first.surfaceId, lastFlushed));
    ReleaseSurfaceLastFlushedBuffer(lastFlushed);
    DestroyTestSurface(second);
    DestroyTestSurface(first);
}

/**
 * @tc.name: ReleaseSurfaceLastFlushedBufferTest001
 * @tc.desc: Release does nothing harmful on an output that was never acquired or is released twice
 * @tc.type: FUNC
 */
HWTEST_F(ImageSurfaceUtilsTest, ReleaseSurfaceLastFlushedBufferTest001, TestSize.Level1)
{
    SurfaceLastFlushedBuffer lastFlushed;
    ReleaseSurfaceLastFlushedBuffer(lastFlushed);
    EXPECT_EQ(lastFlushed.buffer, nullptr);
    EXPECT_FALSE(lastFlushed.lock.owns_lock());

    TestSurface testSurface = CreateTestSurface("ImageSurfaceUtilsReleaseTest001");
    ASSERT_NE(testSurface.producer, nullptr);
    ASSERT_NE(FlushOneBuffer(testSurface.producer), nullptr);
    ASSERT_TRUE(AcquireSurfaceLastFlushedBuffer(testSurface.surfaceId, lastFlushed));
    ReleaseSurfaceLastFlushedBuffer(lastFlushed);
    ReleaseSurfaceLastFlushedBuffer(lastFlushed);
    EXPECT_EQ(lastFlushed.producer, nullptr);
    EXPECT_FALSE(lastFlushed.lock.owns_lock());
    DestroyTestSurface(testSurface);
}
} // namespace Media
} // namespace OHOS
