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
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iterator>
#include <memory>
#include <sstream>
#include <string>
#include <vector>
#include <gtest/gtest.h>

#include "image_source.h"
#include "media_errors.h"
#include "pixel_map.h"
#ifdef IMAGE_PURGEABLE_PIXELMAP
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "buffer_source_stream.h"
#include "file_source_stream.h"
#include "image_purgeable_pixelmap_builder.h"
#include "image_system_properties.h"
#include "pixel_map_purgeable_mmap_stream.h"
#include "pixel_map_purgeable_source_backing.h"
#include "purgeable_mem_base.h"
#include "source_stream.h"
#include "surface_buffer.h"
#endif

using namespace testing::ext;

namespace OHOS {
namespace Media {
#ifdef IMAGE_PURGEABLE_PIXELMAP
namespace {
// Only the stream dependency is controlled; the production admission and snapshot code is exercised unchanged.
class AdmissionSourceStream final : public SourceStream {
public:
    bool Read(uint32_t, ImagePlugin::DataStreamBuffer &) override { return false; }
    bool Peek(uint32_t, ImagePlugin::DataStreamBuffer &) override { return false; }
    bool Peek(uint32_t, uint8_t *, uint32_t, uint32_t &) override { return false; }

    bool Read(uint32_t desiredSize, uint8_t *outBuffer, uint32_t bufferSize, uint32_t &readSize) override
    {
        ++readCalls;
        readSize = 0;
        if (!readSucceeds || outBuffer == nullptr || desiredSize > bufferSize || desiredSize > data.size()) {
            return false;
        }
        readSize = shortRead && desiredSize > 0 ? desiredSize - 1 : desiredSize;
        std::copy_n(data.data(), readSize, outBuffer);
        position += readSize;
        return true;
    }

    uint32_t Tell() override { return position; }
    bool Seek(uint32_t offset) override
    {
        ++seekCalls;
        if (seekCalls == failedSeekCall) {
            return false;
        }
        position = offset;
        return true;
    }

    size_t GetStreamSize() override { return size; }
    uint8_t *GetDataPtr() override
    {
        ++dataCalls;
        return contiguous ? data.data() : nullptr;
    }

    std::array<uint8_t, 32> data {1, 2, 3, 4, 5, 6, 7, 8};
    size_t size = 8;
    uint32_t position = 3;
    uint32_t failedSeekCall = 0;
    uint32_t dataCalls = 0;
    uint32_t readCalls = 0;
    uint32_t seekCalls = 0;
    bool contiguous = true;
    bool readSucceeds = true;
    bool shortRead = false;
};

// No pixel memory is installed in the base class: it must not free the borrowed test array or handle.
class AdmissionPixelMap final : public PixelMap {
public:
    uint32_t GetAllocationByteCount() override { return allocationSize; }
    const uint8_t *GetPixels() override { return hasPixels ? data.data() : nullptr; }
    AllocatorType GetAllocatorType() override { return allocator; }
    void *GetFd() const override
    {
        ++fdCalls;
        return handle;
    }

    std::array<uint8_t, 64> data {};
    uint32_t allocationSize = 64;
    AllocatorType allocator = AllocatorType::SHARE_MEM_ALLOC;
    bool hasPixels = true;
    void *handle = nullptr;
    mutable uint32_t fdCalls = 0;
};

class AssociatedAdmissionMemory final : public PurgeableMem::PurgeableMemBase {
public:
    int GetPinStatus() const override { return 1; }
};

constexpr const char *TEST_PNG_PATH = "/data/local/tmp/image/test.png";
constexpr const char *TEMP_FILE_TEMPLATE = "/data/local/tmp/image/purgeable_fd_XXXXXX";
constexpr size_t UNALIGNED_OFFSET = 13;

std::vector<uint8_t> ReadWholeFile(const std::string &path)
{
    std::ifstream input(path, std::ios::binary);
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
}

bool WriteAll(int fd, const uint8_t *data, size_t size)
{
    while (size > 0) {
        ssize_t written = write(fd, data, size);
        if (written <= 0) {
            return false;
        }
        data += written;
        size -= static_cast<size_t>(written);
    }
    return true;
}

// 在测试资源目录创建临时文件：prefix 字节后接 payload；析构时删除，fd 由调用方按需关闭。
class TempFile final {
public:
    explicit TempFile(const std::vector<uint8_t> &payload, size_t prefix = 0)
    {
        std::string pathTemplate = TEMP_FILE_TEMPLATE;
        int fd = mkstemp(pathTemplate.data());
        if (fd < 0) {
            return;
        }
        path_ = pathTemplate;
        std::vector<uint8_t> padding(prefix, 0x5A);
        bool ok = WriteAll(fd, padding.data(), padding.size()) && WriteAll(fd, payload.data(), payload.size()) &&
            lseek(fd, 0, SEEK_SET) == 0;
        if (!ok) {
            close(fd);
            return;
        }
        fd_ = fd;
    }
    ~TempFile()
    {
        CloseFd();
        if (!path_.empty()) {
            unlink(path_.c_str());
        }
    }
    void CloseFd()
    {
        if (fd_ >= 0) {
            close(fd_);
            fd_ = -1;
        }
    }
    void Unlink()
    {
        if (!path_.empty()) {
            unlink(path_.c_str());
            path_.clear();
        }
    }
    bool Append(uint8_t value) const
    {
        int fd = open(path_.c_str(), O_WRONLY | O_APPEND);
        if (fd < 0) {
            return false;
        }
        bool ok = WriteAll(fd, &value, 1);
        close(fd);
        return ok;
    }
    int Fd() const { return fd_; }
    const std::string &Path() const { return path_; }

private:
    int fd_ = -1;
    std::string path_;
};

DecodeOptions SmallRgbaOptions()
{
    DecodeOptions options;
    options.desiredSize = {32, 32};
    options.desiredPixelFormat = PixelFormat::RGBA_8888;
    options.allocatorType = AllocatorType::HEAP_ALLOC;
    return options;
}

std::unique_ptr<PixelMap> DecodeReference(const DecodeOptions &options)
{
    uint32_t errorCode = SUCCESS;
    auto source = ImageSource::CreateImageSource(TEST_PNG_PATH, SourceOptions {}, errorCode);
    if (source == nullptr || errorCode != SUCCESS) {
        return nullptr;
    }
    return source->CreatePixelMapEx(0, options, errorCode, false);
}

bool SamePixels(PixelMap &left, PixelMap &right)
{
    if (left.GetWidth() != right.GetWidth() || left.GetHeight() != right.GetHeight() ||
        left.GetByteCount() != right.GetByteCount() || left.GetPixels() == nullptr || right.GetPixels() == nullptr) {
        return false;
    }
    return std::memcmp(left.GetPixels(), right.GetPixels(), static_cast<size_t>(left.GetByteCount())) == 0;
}

// 文件重建可用：配额参数未关闭该路径，且测试目录所在文件系统通过准入。
bool IsFileBackingSupported(int fd)
{
    return PurgeableFileBacking::GetEffectiveLimit() > 0 &&
        PurgeableFileBacking::IsFsAllowed(PurgeableFileBacking::ProbeFs(fd));
}

constexpr size_t TEST_MAX_SOURCE_SIZE = 300 * 1024 * 1024;
using FileBackingResult = PurgeableSourceBacking::FileBackingAcquireResult;

FileBackingResult AcquireTestFileBacking(ImageSource &source, std::shared_ptr<PurgeableFileBacking> &backing)
{
    return PurgeableSourceBacking::AcquireFileBacking(source.sourceStreamPtr_.get(), backing);
}

std::shared_ptr<PurgeableMemoryBacking> AcquireTestMemoryBacking(ImageSource &source)
{
    return PurgeableSourceBacking::AcquireMemoryBacking(source.sourceStreamPtr_.get(), TEST_MAX_SOURCE_SIZE);
}

std::unique_ptr<PixelMapRebuilder> CreateTestRebuilder(ImageSource &source,
    std::shared_ptr<PurgeableSourceBacking> backing, uint32_t index, const DecodeOptions &options)
{
    if (backing == nullptr) {
        return nullptr;
    }
    return std::make_unique<DecodeRebuilder>(std::move(backing), source.sourceOptions_, source.preference_,
        index, options);
}
} // namespace
#endif

class ImageSourcePurgeableTest : public testing::Test {
public:
#ifdef IMAGE_PURGEABLE_PIXELMAP
    void SetUp() override
    {
        const uint8_t data[] = {1};
        uint32_t errorCode = SUCCESS;
        source_ = ImageSource::CreateImageSource(data, sizeof(data), SourceOptions {}, errorCode);
        ASSERT_EQ(errorCode, SUCCESS);
        ASSERT_NE(source_, nullptr);
        auto stream = std::make_unique<AdmissionSourceStream>();
        stream_ = stream.get();
        source_->sourceStreamPtr_ = std::move(stream);
        auto pixelMap = std::make_unique<AdmissionPixelMap>();
        pixels_ = pixelMap.get();
        pixelMap_ = std::move(pixelMap);
        options_.purgeableMode = PurgeableMode::REBUILD;
        // Every rejection test starts with all other eligibility conditions satisfied.
        ASSERT_TRUE(source_->ShouldMakePurgeable(options_, *pixelMap_, false));
    }

    void ExpectNoSnapshot(bool partial = false)
    {
        EXPECT_FALSE(source_->ShouldMakePurgeable(options_, *pixelMap_, partial));
        EXPECT_FALSE(source_->TryMakePurgeable(0, options_, pixelMap_, partial));
        if (stream_ != nullptr) {
            EXPECT_EQ(stream_->dataCalls, 0U);
            EXPECT_EQ(stream_->readCalls, 0U);
        }
        EXPECT_EQ(pixels_->fdCalls, 0U);
    }

    std::unique_ptr<ImageSource> source_;
    std::unique_ptr<PixelMap> pixelMap_;
    AdmissionSourceStream *stream_ = nullptr;
    AdmissionPixelMap *pixels_ = nullptr;
    DecodeOptions options_;
#endif
};

/**
 * @tc.name: InvalidModeRejectedAtCreationEntries001
 * @tc.desc: Invalid modes are rejected even when purgeable association is bypassed.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, InvalidModeRejectedAtCreationEntries001, TestSize.Level3)
{
    const uint8_t data[] = {1};
    uint32_t errorCode = SUCCESS;
    auto source = ImageSource::CreateImageSource(data, sizeof(data), SourceOptions {}, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(source, nullptr);
    DecodeOptions options;
    for (uint32_t mode : {2U, 3U, 4U, UINT32_MAX}) {
        SCOPED_TRACE(mode);
        options.purgeableMode = static_cast<PurgeableMode>(mode);
        errorCode = SUCCESS;
        EXPECT_EQ(source->CreatePixelMap(options, errorCode), nullptr);
        EXPECT_EQ(errorCode, ERR_IMAGE_INVALID_PARAMETER);
        errorCode = SUCCESS;
        EXPECT_EQ(source->CreatePixelMap(0, options, errorCode), nullptr);
        EXPECT_EQ(errorCode, ERR_IMAGE_INVALID_PARAMETER);
        errorCode = SUCCESS;
        EXPECT_EQ(source->CreatePixelMapEx(0, options, errorCode), nullptr);
        EXPECT_EQ(errorCode, ERR_IMAGE_INVALID_PARAMETER);
        errorCode = SUCCESS;
        EXPECT_EQ(source->CreatePixelMapEx(0, options, errorCode, false), nullptr);
        EXPECT_EQ(errorCode, ERR_IMAGE_INVALID_PARAMETER);
        errorCode = SUCCESS;
        EXPECT_EQ(source->CreatePixelMapList(options, errorCode), nullptr);
        EXPECT_EQ(errorCode, ERR_IMAGE_INVALID_PARAMETER);
    }
}

/**
 * @tc.name: AssociationBypassedAtCreation001
 * @tc.desc: The Sendable creation path returns valid ordinary pixels for both supported modes.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, AssociationBypassedAtCreation001, TestSize.Level3)
{
    uint32_t errorCode = SUCCESS;
    auto source = ImageSource::CreateImageSource("/data/local/tmp/image/test.png", SourceOptions {}, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(source, nullptr);
    DecodeOptions options;
    options.desiredSize = {32, 32};
    options.desiredPixelFormat = PixelFormat::RGBA_8888;
    options.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    for (auto mode : {PurgeableMode::NONE, PurgeableMode::REBUILD}) {
        SCOPED_TRACE(static_cast<uint32_t>(mode));
        options.purgeableMode = mode;
        auto pixelMap = source->CreatePixelMapEx(0, options, errorCode, false);
        ASSERT_EQ(errorCode, SUCCESS);
        ASSERT_NE(pixelMap, nullptr);
        EXPECT_EQ(pixelMap->GetWidth(), options.desiredSize.width);
        EXPECT_EQ(pixelMap->GetHeight(), options.desiredSize.height);
        EXPECT_NE(pixelMap->GetPixels(), nullptr);
#ifdef IMAGE_PURGEABLE_PIXELMAP
        EXPECT_FALSE(pixelMap->IsPurgeable());
        EXPECT_EQ(pixelMap->GetPurgeableMemPtr(), nullptr);
#endif
    }
}

#ifdef IMAGE_PURGEABLE_PIXELMAP
/**
 * @tc.name: SourceRatioRejectedAtCreationEntries001
 * @tc.desc: Oversized in-memory encoded inputs leave ordinary decoded pixels through every single-image entry.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, SourceRatioRejectedAtCreationEntries001, TestSize.Level3)
{
    // 比例限制只作用于内存快照；文件源可能走文件重建，因此用内存源验证。
    const std::vector<uint8_t> encoded = ReadWholeFile(TEST_PNG_PATH);
    ASSERT_FALSE(encoded.empty());
    uint32_t errorCode = SUCCESS;
    auto source = ImageSource::CreateImageSource(encoded.data(), static_cast<uint32_t>(encoded.size()),
        SourceOptions {}, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(source, nullptr);
    DecodeOptions options;
    options.desiredSize = {1, 1};
    options.desiredPixelFormat = PixelFormat::RGBA_8888;
    options.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    options.purgeableMode = PurgeableMode::REBUILD;
    for (uint32_t entry = 0; entry < 3; ++entry) {
        SCOPED_TRACE(entry);
        auto pixelMap = entry == 0 ? source->CreatePixelMap(options, errorCode) :
            entry == 1 ? source->CreatePixelMap(0, options, errorCode) :
            source->CreatePixelMapEx(0, options, errorCode);
        ASSERT_EQ(errorCode, SUCCESS);
        ASSERT_NE(pixelMap, nullptr);
        ASSERT_GT(pixelMap->GetAllocationByteCount(), 0U);
        ASSERT_GT(source->GetSourceSize(), pixelMap->GetAllocationByteCount() / 2);
        EXPECT_FALSE(pixelMap->IsPurgeable());
        EXPECT_NE(pixelMap->GetPixels(), nullptr);
    }
}

/**
 * @tc.name: RequestAndBackupGate001
 * @tc.desc: Explicit requests work independently of the debug setting; backup sources never request association.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, RequestAndBackupGate001, TestSize.Level3)
{
    EXPECT_TRUE(source_->IsPurgeableRequested(options_));
    options_.purgeableMode = PurgeableMode::NONE;
    // Observe, but never change, the device-wide debug parameter. Both parameter values require separate runs.
    EXPECT_EQ(source_->IsPurgeableRequested(options_), ImageSystemProperties::GetPurgeablePixelMapEnabled());
    source_->isPurgeableBackup_ = true;
    ExpectNoSnapshot();
    options_.purgeableMode = PurgeableMode::REBUILD;
    ExpectNoSnapshot();
}

/**
 * @tc.name: NoneModeFollowsDebugSetting001
 * @tc.desc: NONE follows the current debug setting without changing persistent device configuration.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, NoneModeFollowsDebugSetting001, TestSize.Level3)
{
    options_.purgeableMode = PurgeableMode::NONE;
    const bool debugEnabled = ImageSystemProperties::GetPurgeablePixelMapEnabled();
    EXPECT_EQ(source_->ShouldMakePurgeable(options_, *pixelMap_, false), debugEnabled);
    EXPECT_FALSE(source_->TryMakePurgeable(0, options_, pixelMap_, false));
    EXPECT_EQ(stream_->dataCalls, debugEnabled ? 1U : 0U);
    EXPECT_EQ(pixels_->fdCalls, debugEnabled ? 1U : 0U);
    EXPECT_FALSE(pixelMap_->IsPurgeable());
}

/**
 * @tc.name: ReusedPixelMapRejected001
 * @tc.desc: Requesting an existing output PixelMap prevents association before creating a backup.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, ReusedPixelMapRejected001, TestSize.Level3)
{
    options_.reusePixelmap = std::make_shared<PixelMap>();
    ExpectNoSnapshot();
}

/**
 * @tc.name: IncrementalSourceRejected001
 * @tc.desc: Incremental sources remain ineligible even when the source reports complete input.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, IncrementalSourceRejected001, TestSize.Level3)
{
    ASSERT_TRUE(stream_->IsStreamCompleted());
    source_->isIncrementalSource_ = true;
    ExpectNoSnapshot();
}

/**
 * @tc.name: PartialOutputRejected001
 * @tc.desc: Partial decoded output is rejected independently of incremental-source state.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, PartialOutputRejected001, TestSize.Level3)
{
    ExpectNoSnapshot(true);
}

/**
 * @tc.name: AlreadyAssociatedRejected001
 * @tc.desc: Existing purgeable metadata is not replaced and no duplicate backup is created.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, AlreadyAssociatedRejected001, TestSize.Level3)
{
    auto memory = std::make_shared<AssociatedAdmissionMemory>();
    pixelMap_->SetPurgeableMemPtr(memory);
    ASSERT_TRUE(pixelMap_->IsPurgeable());
    ExpectNoSnapshot();
    EXPECT_EQ(pixelMap_->GetPurgeableMemPtr(), memory);
}

/**
 * @tc.name: AllocatorGate001
 * @tc.desc: Only Ashmem and DMA allocators pass the admission predicate.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, AllocatorGate001, TestSize.Level3)
{
    for (auto allocator : {AllocatorType::SHARE_MEM_ALLOC, AllocatorType::DMA_ALLOC}) {
        SCOPED_TRACE(static_cast<int32_t>(allocator));
        pixels_->allocator = allocator;
        EXPECT_TRUE(source_->ShouldMakePurgeable(options_, *pixelMap_, false));
    }
    for (auto allocator : {AllocatorType::DEFAULT, AllocatorType::HEAP_ALLOC, AllocatorType::CUSTOM_ALLOC}) {
        SCOPED_TRACE(static_cast<int32_t>(allocator));
        pixels_->allocator = allocator;
        ExpectNoSnapshot();
    }
}

/**
 * @tc.name: MissingSourceRejected001
 * @tc.desc: An absent source stream cannot provide rebuild data.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, MissingSourceRejected001, TestSize.Level3)
{
    source_->sourceStreamPtr_.reset();
    stream_ = nullptr;
    ExpectNoSnapshot();
    EXPECT_EQ(AcquireTestMemoryBacking(*source_), nullptr);
}

/**
 * @tc.name: SourceSizeGate001
 * @tc.desc: Check zero, UINT32_MAX, and unrepresentable source lengths without allocating large buffers.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, SourceSizeGate001, TestSize.Level3)
{
    stream_->size = 0;
    ExpectNoSnapshot();
    EXPECT_EQ(AcquireTestMemoryBacking(*source_), nullptr);
    stream_->size = UINT32_MAX;
    EXPECT_TRUE(source_->ShouldMakePurgeable(options_, *pixelMap_, false));
    EXPECT_EQ(AcquireTestMemoryBacking(*source_), nullptr);
    if (sizeof(size_t) > sizeof(uint32_t)) {
        stream_->size = static_cast<size_t>(UINT32_MAX) + 1;
        ExpectNoSnapshot();
        EXPECT_EQ(AcquireTestMemoryBacking(*source_), nullptr);
    }
}

/**
 * @tc.name: NullPixelMapRejected001
 * @tc.desc: No backup is created when decoding supplies no PixelMap.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, NullPixelMapRejected001, TestSize.Level3)
{
    pixelMap_.reset();
    EXPECT_FALSE(source_->TryMakePurgeable(0, options_, pixelMap_, false));
    EXPECT_EQ(pixelMap_, nullptr);
    EXPECT_EQ(stream_->dataCalls, 0U);
}

/**
 * @tc.name: PixelMemoryGate001
 * @tc.desc: Null pixel address and zero allocation each prevent snapshot creation.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, PixelMemoryGate001, TestSize.Level3)
{
    pixels_->hasPixels = false;
    ASSERT_TRUE(source_->ShouldMakePurgeable(options_, *pixelMap_, false));
    EXPECT_FALSE(source_->TryMakePurgeable(0, options_, pixelMap_, false));
    EXPECT_EQ(stream_->dataCalls, 0U);
    pixels_->hasPixels = true;
    pixels_->allocationSize = 0;
    EXPECT_FALSE(source_->TryMakePurgeable(0, options_, pixelMap_, false));
    EXPECT_EQ(stream_->dataCalls, 0U);
    EXPECT_EQ(pixels_->fdCalls, 0U);
    EXPECT_FALSE(pixelMap_->IsPurgeable());
}

/**
 * @tc.name: HalfAllocationBoundary001
 * @tc.desc: Equal and smaller sources reach handle validation; larger ones stop before any snapshot copy.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, HalfAllocationBoundary001, TestSize.Level3)
{
    struct Boundary {
        uint32_t allocation;
        size_t source;
        bool passes;
    };
    for (const auto &boundary : {Boundary {64, 31, true}, Boundary {64, 32, true}, Boundary {64, 33, false},
        Boundary {65, 32, true}, Boundary {65, 33, false}}) {
        SCOPED_TRACE(boundary.allocation);
        SCOPED_TRACE(boundary.source);
        stream_->size = boundary.source;
        stream_->dataCalls = 0;
        pixels_->allocationSize = boundary.allocation;
        pixels_->fdCalls = 0;
        ASSERT_TRUE(source_->ShouldMakePurgeable(options_, *pixelMap_, false));
        // A null handle stops accepted sizes before any real kernel operation.
        ASSERT_FALSE(source_->TryMakePurgeable(0, options_, pixelMap_, false));
        EXPECT_EQ(stream_->dataCalls, boundary.passes ? 1U : 0U);
        EXPECT_EQ(pixels_->fdCalls, boundary.passes ? 1U : 0U);
        EXPECT_FALSE(pixelMap_->IsPurgeable());
    }
}

/**
 * @tc.name: IndependentOfMemoryPreferenceAndEditable001
 * @tc.desc: Low-RAM preference and editable output are not additional admission restrictions.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, IndependentOfMemoryPreferenceAndEditable001, TestSize.Level3)
{
    for (auto preference : {MemoryUsagePreference::DEFAULT, MemoryUsagePreference::LOW_RAM}) {
        SCOPED_TRACE(static_cast<int32_t>(preference));
        source_->SetMemoryUsagePreference(preference);
        for (bool editable : {false, true}) {
            SCOPED_TRACE(editable);
            options_.editable = editable;
            pixelMap_->SetEditable(editable);
            EXPECT_TRUE(source_->ShouldMakePurgeable(options_, *pixelMap_, false));
        }
    }
}

/**
 * @tc.name: InvalidHandlesRejected001
 * @tc.desc: Missing Ashmem/DMA contexts and negative descriptors stop before backend attachment.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, InvalidHandlesRejected001, TestSize.Level3)
{
    int invalidFd = -1;
    auto surface = SurfaceBuffer::Create();
    ASSERT_NE(surface, nullptr);
    ASSERT_LT(surface->GetFileDescriptor(), 0);
    for (auto allocator : {AllocatorType::SHARE_MEM_ALLOC, AllocatorType::DMA_ALLOC}) {
        pixels_->allocator = allocator;
        for (bool missing : {true, false}) {
            SCOPED_TRACE(static_cast<int32_t>(allocator));
            SCOPED_TRACE(missing);
            pixels_->handle = missing ? nullptr : allocator == AllocatorType::SHARE_MEM_ALLOC ?
                static_cast<void *>(&invalidFd) : static_cast<void *>(surface.GetRefPtr());
            pixels_->fdCalls = 0;
            EXPECT_FALSE(source_->TryMakePurgeable(0, options_, pixelMap_, false));
            EXPECT_EQ(pixels_->fdCalls, 1U);
            EXPECT_FALSE(pixelMap_->IsPurgeable());
            EXPECT_EQ(pixelMap_->GetPurgeableMemPtr(), nullptr);
        }
    }
}

/**
 * @tc.name: ContiguousBackupIsIndependent001
 * @tc.desc: A contiguous non-shared source is copied once and its rebuild source is excluded from association.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, ContiguousBackupIsIndependent001, TestSize.Level3)
{
    auto backing = AcquireTestMemoryBacking(*source_);
    ASSERT_NE(backing, nullptr);
    EXPECT_EQ(stream_->dataCalls, 1U);
    EXPECT_EQ(stream_->readCalls, 0U);
    EXPECT_EQ(backing->GetResidentHeapBytes(), stream_->size);
    const uint8_t *data = backing->GetDataPtr();
    ASSERT_NE(data, nullptr);
    EXPECT_NE(data, stream_->data.data());
    EXPECT_EQ(std::memcmp(data, stream_->data.data(), stream_->size), 0);
    stream_->data[0] = 99;
    EXPECT_EQ(data[0], 1);
    auto rebuildStream = backing->CreateRebuildStream();
    ASSERT_NE(rebuildStream, nullptr);
    auto rebuildSource = ImageSource::CreatePurgeableRebuildSource(std::move(rebuildStream), SourceOptions {},
        MemoryUsagePreference::DEFAULT);
    ASSERT_NE(rebuildSource, nullptr);
    EXPECT_FALSE(rebuildSource->IsPurgeableRequested(options_));
}

/**
 * @tc.name: IstreamBackupIsIndependent001
 * @tc.desc: A non-contiguous input is retained as an independent buffer while preserving the input position.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, IstreamBackupIsIndependent001, TestSize.Level3)
{
    const std::string encodedData = "not-an-image-but-a-complete-source-snapshot";
    std::shared_ptr<PurgeableMemoryBacking> backing;
    {
        auto input = std::make_unique<std::stringstream>(encodedData, std::ios::in | std::ios::binary);
        std::unique_ptr<std::istream> inputStream = std::move(input);
        uint32_t errorCode = SUCCESS;
        auto source = ImageSource::CreateImageSource(std::move(inputStream), SourceOptions {}, errorCode);
        ASSERT_EQ(errorCode, SUCCESS);
        ASSERT_NE(source, nullptr);
        ASSERT_EQ(source->sourceStreamPtr_->GetDataPtr(), nullptr);
        ASSERT_TRUE(source->sourceStreamPtr_->Seek(3));
        backing = AcquireTestMemoryBacking(*source);
        ASSERT_NE(backing, nullptr);
        EXPECT_EQ(source->sourceStreamPtr_->Tell(), 3U);
    }
    auto rebuildStream = backing->CreateRebuildStream();
    ASSERT_NE(rebuildStream, nullptr);
    EXPECT_EQ(rebuildStream->GetStreamType(), ImagePlugin::BUFFER_SOURCE_TYPE);
    ASSERT_EQ(rebuildStream->GetStreamSize(), encodedData.size());
    ASSERT_NE(rebuildStream->GetDataPtr(), nullptr);
    EXPECT_EQ(rebuildStream->GetDataPtr(), backing->GetDataPtr());
    EXPECT_EQ(std::memcmp(rebuildStream->GetDataPtr(), encodedData.data(), encodedData.size()), 0);
}

/**
 * @tc.name: UnreplayableStreamRejected001
 * @tc.desc: Bad position, seek failure, read failure, short read, and restore failure prevent attachment.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, UnreplayableStreamRejected001, TestSize.Level3)
{
    for (uint32_t failure = 0; failure < 5; ++failure) {
        SCOPED_TRACE(failure);
        stream_->contiguous = false;
        stream_->position = failure == 0 ? static_cast<uint32_t>(stream_->size + 1) : 3;
        stream_->failedSeekCall = failure == 1 ? 1 : failure == 4 ? 2 : 0;
        stream_->readSucceeds = failure != 2;
        stream_->shortRead = failure == 3;
        stream_->seekCalls = 0;
        stream_->readCalls = 0;
        stream_->dataCalls = 0;
        ASSERT_TRUE(source_->ShouldMakePurgeable(options_, *pixelMap_, false));
        EXPECT_FALSE(source_->TryMakePurgeable(0, options_, pixelMap_, false));
        EXPECT_EQ(stream_->dataCalls, 1U);
        EXPECT_EQ(stream_->readCalls, failure < 2 ? 0U : 1U);
        EXPECT_EQ(pixels_->fdCalls, 0U);
        EXPECT_FALSE(pixelMap_->IsPurgeable());
        if (failure == 2 || failure == 3) {
            EXPECT_EQ(stream_->position, 3U);
        }
    }
}

/**
 * @tc.name: BackupFactorySizeLimitRejected001
 * @tc.desc: Source sizes above the memory snapshot limit stop before accessing source data or pixel handles.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, BackupFactorySizeLimitRejected001, TestSize.Level3)
{
    // Exceeds MAX_SOURCE_SIZE (300 MiB), but passes the ratio and UINT32_MAX checks.
    stream_->size = 300U * 1024 * 1024 + 1;
    pixels_->allocationSize = static_cast<uint32_t>(stream_->size * 2);
    ASSERT_TRUE(source_->ShouldMakePurgeable(options_, *pixelMap_, false));
    EXPECT_FALSE(source_->TryMakePurgeable(0, options_, pixelMap_, false));
    EXPECT_EQ(stream_->dataCalls, 0U);
    EXPECT_EQ(stream_->readCalls, 0U);
    EXPECT_EQ(pixels_->fdCalls, 0U);
    EXPECT_FALSE(pixelMap_->IsPurgeable());
}

/**
 * @tc.name: FileBackingFsDecision001
 * @tc.desc: hmdfs is routed by location and cloud marker; other filesystems need the local block-device whitelist.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, FileBackingFsDecision001, TestSize.Level3)
{
    using Probe = PurgeableFileBacking::FsProbe;
    auto hmdfs = [](int location, bool read, char attr, int err) {
        Probe probe;
        probe.hmdfsIoctlOk = true;
        probe.hmdfsLocation = location;
        probe.cloudAttrProbed = location == 1;
        probe.cloudAttrRead = read;
        probe.cloudAttr = attr;
        probe.cloudAttrErrno = err;
        return probe;
    };
    EXPECT_TRUE(PurgeableFileBacking::IsFsAllowed(hmdfs(1, false, '\0', ENODATA)));
    EXPECT_TRUE(PurgeableFileBacking::IsFsAllowed(hmdfs(1, true, '1', 0)));
    EXPECT_FALSE(PurgeableFileBacking::IsFsAllowed(hmdfs(1, true, '2', 0)));
    EXPECT_FALSE(PurgeableFileBacking::IsFsAllowed(hmdfs(1, true, '3', 0)));
    EXPECT_FALSE(PurgeableFileBacking::IsFsAllowed(hmdfs(1, false, '\0', EACCES)));
    EXPECT_FALSE(PurgeableFileBacking::IsFsAllowed(hmdfs(1, false, '\0', EINVAL)));
    EXPECT_FALSE(PurgeableFileBacking::IsFsAllowed(hmdfs(2, false, '\0', 0)));
    EXPECT_FALSE(PurgeableFileBacking::IsFsAllowed(hmdfs(0, false, '\0', 0)));

    auto other = [](int err, bool statfsOk, uint32_t type) {
        Probe probe;
        probe.hmdfsErrno = err;
        probe.statfsProbed = err == ENOTTY || err == EINVAL;
        probe.statfsOk = statfsOk;
        probe.fsType = type;
        return probe;
    };
    for (uint32_t type : {0xF2F52010U, 0xEF53U, 0xE0F5E1E2U}) {
        SCOPED_TRACE(type);
        EXPECT_TRUE(PurgeableFileBacking::IsFsAllowed(other(ENOTTY, true, type)));
        EXPECT_TRUE(PurgeableFileBacking::IsFsAllowed(other(EINVAL, true, type)));
        EXPECT_FALSE(PurgeableFileBacking::IsFsAllowed(other(EPERM, true, type)));
        EXPECT_FALSE(PurgeableFileBacking::IsFsAllowed(other(ENOTTY, false, type)));
    }
    // FUSE、tmpfs 以及未知文件系统回退内存快照。
    for (uint32_t type : {0x65735546U, 0x01021994U, 0x12345678U}) {
        SCOPED_TRACE(type);
        EXPECT_FALSE(PurgeableFileBacking::IsFsAllowed(other(ENOTTY, true, type)));
    }
}

/**
 * @tc.name: FileBackingEffectiveLimitClamp001
 * @tc.desc: Effective fd quota is clamped to half of RLIMIT_NOFILE while honoring explicit 0 disable.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, FileBackingEffectiveLimitClamp001, TestSize.Level3)
{
    EXPECT_EQ(PurgeableFileBacking::ComputeEffectiveLimit(0, 32768, true), 0U);
    EXPECT_EQ(PurgeableFileBacking::ComputeEffectiveLimit(16384, 1024, true), 512U);
    EXPECT_EQ(PurgeableFileBacking::ComputeEffectiveLimit(16384, 32768, true), 16384U);
    EXPECT_EQ(PurgeableFileBacking::ComputeEffectiveLimit(16384, 65536, true), 16384U);
    EXPECT_EQ(PurgeableFileBacking::ComputeEffectiveLimit(256, 1024, true), 256U);
    EXPECT_EQ(PurgeableFileBacking::ComputeEffectiveLimit(16384, 1, true), 0U);
    EXPECT_EQ(PurgeableFileBacking::ComputeEffectiveLimit(16384, 0, false), 16384U);
}

/**
 * @tc.name: FileStreamBackingInfo001
 * @tc.desc: File streams expose the creation snapshot and effective range; buffer streams do not.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, FileStreamBackingInfo001, TestSize.Level3)
{
    const std::vector<uint8_t> encoded = ReadWholeFile(TEST_PNG_PATH);
    ASSERT_FALSE(encoded.empty());
    TempFile file(encoded, UNALIGNED_OFFSET);
    ASSERT_GE(file.Fd(), 0);
    struct stat st = {};
    ASSERT_EQ(fstat(file.Fd(), &st), 0);

    uint32_t errorCode = SUCCESS;
    auto whole = ImageSource::CreateImageSource(file.Fd(), SourceOptions {}, errorCode);
    ASSERT_NE(whole, nullptr);
    FileBackingInfo info;
    ASSERT_TRUE(whole->sourceStreamPtr_->GetFileBackingInfo(info));
    EXPECT_EQ(info.offset, 0U);
    EXPECT_EQ(info.length, static_cast<size_t>(st.st_size));
    EXPECT_EQ(info.snapshot.ino, static_cast<uint64_t>(st.st_ino));
    EXPECT_EQ(info.snapshot.size, static_cast<int64_t>(st.st_size));

    // RawFileDescriptor 形式：第三个参数是结束位置。
    auto ranged = ImageSource::CreateImageSource(file.Fd(), static_cast<int32_t>(UNALIGNED_OFFSET),
        static_cast<int32_t>(UNALIGNED_OFFSET + encoded.size()), SourceOptions {}, errorCode);
    ASSERT_NE(ranged, nullptr);
    ASSERT_TRUE(ranged->sourceStreamPtr_->GetFileBackingInfo(info));
    EXPECT_EQ(info.offset, UNALIGNED_OFFSET);
    EXPECT_EQ(info.length, encoded.size());

    auto buffer = ImageSource::CreateImageSource(encoded.data(), static_cast<uint32_t>(encoded.size()),
        SourceOptions {}, errorCode);
    ASSERT_NE(buffer, nullptr);
    EXPECT_FALSE(buffer->sourceStreamPtr_->GetFileBackingInfo(info));
}

/**
 * @tc.name: MmapStreamUnalignedRange001
 * @tc.desc: An unaligned mapped range reads correctly, rejects out-of-range input, and keeps the caller offset.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, MmapStreamUnalignedRange001, TestSize.Level3)
{
    std::vector<uint8_t> payload(5000);
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<uint8_t>(i * 7 + 1);
    }
    TempFile file(payload, UNALIGNED_OFFSET);
    ASSERT_GE(file.Fd(), 0);
    ASSERT_EQ(lseek(file.Fd(), 3, SEEK_SET), 3);

    auto stream = MmapSourceStream::CreateSourceStream(file.Fd(), UNALIGNED_OFFSET, payload.size());
    ASSERT_NE(stream, nullptr);
    EXPECT_EQ(lseek(file.Fd(), 0, SEEK_CUR), 3);
    EXPECT_EQ(stream->GetStreamType(), ImagePlugin::FILE_STREAM_TYPE);
    EXPECT_EQ(stream->GetStreamSize(), payload.size());
    ASSERT_NE(stream->GetDataPtr(), nullptr);
    EXPECT_EQ(std::memcmp(stream->GetDataPtr(), payload.data(), payload.size()), 0);

    std::array<uint8_t, 16> out {};
    uint32_t readSize = 0;
    ASSERT_TRUE(stream->Peek(out.size(), out.data(), out.size(), readSize));
    EXPECT_EQ(stream->Tell(), 0U);
    ASSERT_TRUE(stream->Seek(static_cast<uint32_t>(payload.size() - 4)));
    ASSERT_TRUE(stream->Read(out.size(), out.data(), out.size(), readSize));
    EXPECT_EQ(readSize, 4U);
    EXPECT_EQ(std::memcmp(out.data(), payload.data() + payload.size() - 4, 4), 0);
    EXPECT_FALSE(stream->Read(1, out.data(), out.size(), readSize));
    EXPECT_FALSE(stream->Seek(static_cast<uint32_t>(payload.size() + 1)));

    EXPECT_EQ(MmapSourceStream::CreateSourceStream(file.Fd(), UNALIGNED_OFFSET, payload.size() + 1), nullptr);
    EXPECT_EQ(MmapSourceStream::CreateSourceStream(file.Fd(), UNALIGNED_OFFSET, 0), nullptr);
    EXPECT_EQ(MmapSourceStream::CreateSourceStream(-1, 0, 1), nullptr);
    stream.reset();
    // 流析构不关闭借用的 fd。
    EXPECT_GE(fcntl(file.Fd(), F_GETFD), 0);
    EXPECT_EQ(lseek(file.Fd(), 0, SEEK_CUR), 3);
}

/**
 * @tc.name: FileBackingRebuildAfterCloseAndUnlink001
 * @tc.desc: The shared backing rebuilds identical pixels after the caller closes the fd and deletes the file.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, FileBackingRebuildAfterCloseAndUnlink001, TestSize.Level3)
{
    const std::vector<uint8_t> encoded = ReadWholeFile(TEST_PNG_PATH);
    ASSERT_FALSE(encoded.empty());
    TempFile file(encoded, UNALIGNED_OFFSET);
    ASSERT_GE(file.Fd(), 0);
    if (!IsFileBackingSupported(file.Fd())) {
        GTEST_SKIP() << "file backing is disabled or the test directory is not admitted";
    }
    const DecodeOptions options = SmallRgbaOptions();
    auto reference = DecodeReference(options);
    ASSERT_NE(reference, nullptr);

    const uint32_t baseline = PurgeableFileBacking::GetActiveCount();
    std::unique_ptr<PixelMapRebuilder> rebuilder;
    {
        uint32_t errorCode = SUCCESS;
        auto source = ImageSource::CreateImageSource(file.Fd(), static_cast<int32_t>(UNALIGNED_OFFSET),
            static_cast<int32_t>(UNALIGNED_OFFSET + encoded.size()), SourceOptions {}, errorCode);
        ASSERT_NE(source, nullptr);
        std::shared_ptr<PurgeableFileBacking> backing;
        ASSERT_EQ(AcquireTestFileBacking(*source, backing), FileBackingResult::BACKED);
        ASSERT_NE(backing, nullptr);
        EXPECT_EQ(PurgeableFileBacking::GetActiveCount(), baseline + 1);
        int flags = fcntl(backing->GetFd(), F_GETFD);
        ASSERT_GE(flags, 0);
        EXPECT_NE(flags & FD_CLOEXEC, 0);
        rebuilder = CreateTestRebuilder(*source, std::move(backing), 0, options);
        ASSERT_NE(rebuilder, nullptr);
    }
    file.CloseFd();
    file.Unlink();

    std::shared_ptr<PixelMap> rebuilt;
    ASSERT_TRUE(rebuilder->Rebuild(rebuilt));
    ASSERT_NE(rebuilt, nullptr);
    EXPECT_TRUE(SamePixels(*rebuilt, *reference));
    rebuilder.reset();
    EXPECT_EQ(PurgeableFileBacking::GetActiveCount(), baseline);
}

/**
 * @tc.name: FileBackingRebuildKeepsCallerOffset001
 * @tc.desc: Rebuilding through the shared open file description never moves the caller's file offset.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, FileBackingRebuildKeepsCallerOffset001, TestSize.Level3)
{
    const std::vector<uint8_t> encoded = ReadWholeFile(TEST_PNG_PATH);
    ASSERT_FALSE(encoded.empty());
    TempFile file(encoded);
    ASSERT_GE(file.Fd(), 0);
    if (!IsFileBackingSupported(file.Fd())) {
        GTEST_SKIP() << "file backing is disabled or the test directory is not admitted";
    }
    uint32_t errorCode = SUCCESS;
    auto source = ImageSource::CreateImageSource(file.Fd(), SourceOptions {}, errorCode);
    ASSERT_NE(source, nullptr);
    std::shared_ptr<PurgeableFileBacking> backing;
    ASSERT_EQ(AcquireTestFileBacking(*source, backing), FileBackingResult::BACKED);
    auto rebuilder = CreateTestRebuilder(*source, std::move(backing), 0, SmallRgbaOptions());
    ASSERT_NE(rebuilder, nullptr);
    constexpr off_t callerOffset = 7;
    ASSERT_EQ(lseek(file.Fd(), callerOffset, SEEK_SET), callerOffset);
    std::shared_ptr<PixelMap> rebuilt;
    ASSERT_TRUE(rebuilder->Rebuild(rebuilt));
    EXPECT_EQ(lseek(file.Fd(), 0, SEEK_CUR), callerOffset);
}

/**
 * @tc.name: FileBackingRejectsModifiedFile001
 * @tc.desc: Appending to or truncating the source makes every later rebuild fail without crashing.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, FileBackingRejectsModifiedFile001, TestSize.Level3)
{
    const std::vector<uint8_t> encoded = ReadWholeFile(TEST_PNG_PATH);
    ASSERT_FALSE(encoded.empty());
    for (bool truncate : {false, true}) {
        SCOPED_TRACE(truncate);
        TempFile file(encoded);
        ASSERT_GE(file.Fd(), 0);
        if (!IsFileBackingSupported(file.Fd())) {
            GTEST_SKIP() << "file backing is disabled or the test directory is not admitted";
        }
        uint32_t errorCode = SUCCESS;
        auto source = ImageSource::CreateImageSource(file.Path(), SourceOptions {}, errorCode);
        ASSERT_NE(source, nullptr);
        std::shared_ptr<PurgeableFileBacking> backing;
        ASSERT_EQ(AcquireTestFileBacking(*source, backing), FileBackingResult::BACKED);
        auto rebuilder = CreateTestRebuilder(*source, std::move(backing), 0, SmallRgbaOptions());
        ASSERT_NE(rebuilder, nullptr);
        if (truncate) {
            // 缩短到编码数据中间：重建前的快照复核应拦截，不能进入映射读取。
            ASSERT_EQ(ftruncate(file.Fd(), static_cast<off_t>(encoded.size() / 2)), 0);
        } else {
            ASSERT_TRUE(file.Append(0));
        }
        for (int attempt = 0; attempt < 2; ++attempt) {
            std::shared_ptr<PixelMap> rebuilt;
            EXPECT_FALSE(rebuilder->Rebuild(rebuilt));
            EXPECT_EQ(rebuilt, nullptr);
        }
    }
}

/**
 * @tc.name: FileChangedAfterStreamCreationRejected001
 * @tc.desc: A file rewritten between stream creation and association rejects purgeable instead of falling back.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, FileChangedAfterStreamCreationRejected001, TestSize.Level3)
{
    const std::vector<uint8_t> encoded = ReadWholeFile(TEST_PNG_PATH);
    ASSERT_FALSE(encoded.empty());
    TempFile file(encoded);
    ASSERT_GE(file.Fd(), 0);
    uint32_t errorCode = SUCCESS;
    auto source = ImageSource::CreateImageSource(file.Path(), SourceOptions {}, errorCode);
    ASSERT_NE(source, nullptr);
    ASSERT_TRUE(file.Append(0));
    const uint32_t baseline = PurgeableFileBacking::GetActiveCount();
    std::shared_ptr<PurgeableFileBacking> backing;
    EXPECT_EQ(AcquireTestFileBacking(*source, backing), FileBackingResult::REJECT);
    EXPECT_EQ(backing, nullptr);
    EXPECT_EQ(PurgeableFileBacking::GetActiveCount(), baseline);
}

/**
 * @tc.name: FileBackingSharedAcrossImageSources001
 * @tc.desc: Separate ImageSources and distinct slices of the same file share one process-wide backing fd.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, FileBackingSharedAcrossImageSources001, TestSize.Level3)
{
    const std::vector<uint8_t> encoded = ReadWholeFile(TEST_PNG_PATH);
    ASSERT_FALSE(encoded.empty());
    std::vector<uint8_t> doubled(encoded);
    doubled.insert(doubled.end(), encoded.begin(), encoded.end());
    TempFile file(doubled, UNALIGNED_OFFSET);
    ASSERT_GE(file.Fd(), 0);
    if (!IsFileBackingSupported(file.Fd())) {
        GTEST_SKIP() << "file backing is disabled or the test directory is not admitted";
    }
    uint32_t errorCode = SUCCESS;
    auto firstSource = ImageSource::CreateImageSource(file.Fd(), static_cast<int32_t>(UNALIGNED_OFFSET),
        static_cast<int32_t>(UNALIGNED_OFFSET + encoded.size()), SourceOptions {}, errorCode);
    auto secondSource = ImageSource::CreateImageSource(file.Fd(),
        static_cast<int32_t>(UNALIGNED_OFFSET + encoded.size()),
        static_cast<int32_t>(UNALIGNED_OFFSET + doubled.size()), SourceOptions {}, errorCode);
    ASSERT_NE(firstSource, nullptr);
    ASSERT_NE(secondSource, nullptr);

    const uint32_t baseline = PurgeableFileBacking::GetActiveCount();
    std::shared_ptr<PurgeableFileBacking> first;
    std::shared_ptr<PurgeableFileBacking> second;
    ASSERT_EQ(AcquireTestFileBacking(*firstSource, first), FileBackingResult::BACKED);
    ASSERT_EQ(AcquireTestFileBacking(*secondSource, second), FileBackingResult::BACKED);
    ASSERT_NE(first, nullptr);
    ASSERT_NE(second, nullptr);
    EXPECT_EQ(first->GetFd(), second->GetFd());
    EXPECT_EQ(first->GetOffset(), UNALIGNED_OFFSET);
    EXPECT_EQ(second->GetOffset(), UNALIGNED_OFFSET + encoded.size());
    EXPECT_EQ(PurgeableFileBacking::GetActiveCount(), baseline + 1);

    auto firstRebuilder = CreateTestRebuilder(*firstSource, first, 0, SmallRgbaOptions());
    auto secondRebuilder = CreateTestRebuilder(*secondSource, second, 0, SmallRgbaOptions());
    std::shared_ptr<PixelMap> firstRebuilt;
    std::shared_ptr<PixelMap> secondRebuilt;
    ASSERT_TRUE(firstRebuilder->Rebuild(firstRebuilt));
    ASSERT_TRUE(secondRebuilder->Rebuild(secondRebuilt));
    EXPECT_TRUE(SamePixels(*firstRebuilt, *secondRebuilt));

    firstRebuilder.reset();
    secondRebuilder.reset();
    first.reset();
    second.reset();
    EXPECT_EQ(PurgeableFileBacking::GetActiveCount(), baseline);
    // 池中只保存弱引用：最后一个引用释放后，再次申请会重新建立。
    ASSERT_EQ(AcquireTestFileBacking(*firstSource, first), FileBackingResult::BACKED);
    EXPECT_EQ(PurgeableFileBacking::GetActiveCount(), baseline + 1);
}

/**
 * @tc.name: FileBackingSurvivesMetadataChanges001
 * @tc.desc: Unlinking the path before association and changing file mode afterwards keep rebuilding available.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, FileBackingSurvivesMetadataChanges001, TestSize.Level3)
{
    const std::vector<uint8_t> encoded = ReadWholeFile(TEST_PNG_PATH);
    ASSERT_FALSE(encoded.empty());
    TempFile file(encoded);
    ASSERT_GE(file.Fd(), 0);
    if (!IsFileBackingSupported(file.Fd())) {
        GTEST_SKIP() << "file backing is disabled or the test directory is not admitted";
    }
    const DecodeOptions options = SmallRgbaOptions();
    auto reference = DecodeReference(options);
    ASSERT_NE(reference, nullptr);
    uint32_t errorCode = SUCCESS;
    auto source = ImageSource::CreateImageSource(file.Fd(), SourceOptions {}, errorCode);
    ASSERT_NE(source, nullptr);
    // 临时文件常见用法：打开后立即删除路径。unlink 只更新 ctime，不应被视为改写。
    file.Unlink();
    std::shared_ptr<PurgeableFileBacking> backing;
    ASSERT_EQ(AcquireTestFileBacking(*source, backing), FileBackingResult::BACKED);
    auto rebuilder = CreateTestRebuilder(*source, std::move(backing), 0, options);
    ASSERT_NE(rebuilder, nullptr);
    ASSERT_EQ(fchmod(file.Fd(), S_IRUSR | S_IWUSR), 0);
    std::shared_ptr<PixelMap> rebuilt;
    ASSERT_TRUE(rebuilder->Rebuild(rebuilt));
    ASSERT_NE(rebuilt, nullptr);
    EXPECT_TRUE(SamePixels(*rebuilt, *reference));
}

/**
 * @tc.name: FileBackingRecreatedAfterRefresh001
 * @tc.desc: Refreshing an in-place rewritten file creates a new snapshot sharing the same inode fd safely.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, FileBackingRecreatedAfterRefresh001, TestSize.Level3)
{
    const std::vector<uint8_t> encoded = ReadWholeFile(TEST_PNG_PATH);
    ASSERT_FALSE(encoded.empty());
    TempFile file(encoded);
    ASSERT_GE(file.Fd(), 0);
    if (!IsFileBackingSupported(file.Fd())) {
        GTEST_SKIP() << "file backing is disabled or the test directory is not admitted";
    }
    uint32_t errorCode = SUCCESS;
    auto source = ImageSource::CreateImageSource(file.Path(), SourceOptions {}, errorCode);
    ASSERT_NE(source, nullptr);
    const uint32_t baseline = PurgeableFileBacking::GetActiveCount();
    std::shared_ptr<PurgeableFileBacking> first;
    ASSERT_EQ(AcquireTestFileBacking(*source, first), FileBackingResult::BACKED);
    ASSERT_TRUE(file.Append(0));
    std::shared_ptr<PurgeableFileBacking> stale;
    EXPECT_EQ(AcquireTestFileBacking(*source, stale), FileBackingResult::REJECT);
    source->RefreshImageSourceByPathName();
    std::shared_ptr<PurgeableFileBacking> second;
    ASSERT_EQ(AcquireTestFileBacking(*source, second), FileBackingResult::BACKED);
    EXPECT_NE(first, second);
    EXPECT_EQ(first->GetFd(), second->GetFd());
    EXPECT_EQ(second->GetLength(), encoded.size() + 1);
    EXPECT_EQ(PurgeableFileBacking::GetActiveCount(), baseline + 1);
    // 旧快照被拦截，新快照可正常映射。
    EXPECT_EQ(first->CreateRebuildStream(), nullptr);
    EXPECT_NE(second->CreateRebuildStream(), nullptr);
    first.reset();
    second.reset();
    EXPECT_EQ(PurgeableFileBacking::GetActiveCount(), baseline);
}

/**
 * @tc.name: SmallFileBacking001
 * @tc.desc: Files smaller than one page are admitted without a size threshold and map correctly.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, SmallFileBacking001, TestSize.Level3)
{
    const std::vector<uint8_t> payload(100, 0xA5);
    TempFile file(payload);
    ASSERT_GE(file.Fd(), 0);
    if (!IsFileBackingSupported(file.Fd())) {
        GTEST_SKIP() << "file backing is disabled or the test directory is not admitted";
    }
    // 通过已导出的创建入口和虚函数取得流信息，同时覆盖流构造时记录快照的路径。
    std::unique_ptr<SourceStream> fileStream = FileSourceStream::CreateSourceStream(file.Fd());
    ASSERT_NE(fileStream, nullptr);
    FileBackingInfo info;
    ASSERT_TRUE(fileStream->GetFileBackingInfo(info));
    EXPECT_EQ(info.offset, 0U);
    ASSERT_EQ(info.length, payload.size());
    auto backing = PurgeableFileBacking::Create(info);
    ASSERT_NE(backing, nullptr);
    auto stream = backing->CreateRebuildStream();
    ASSERT_NE(stream, nullptr);
    ASSERT_EQ(stream->GetStreamSize(), payload.size());
    EXPECT_EQ(std::memcmp(stream->GetDataPtr(), payload.data(), payload.size()), 0);
}

/**
 * @tc.name: FileBackedDecodeSkipsSourceRatio001
 * @tc.desc: A file source above the in-memory ratio limit still becomes purgeable through file backing.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, FileBackedDecodeSkipsSourceRatio001, TestSize.Level3)
{
    const std::vector<uint8_t> encoded = ReadWholeFile(TEST_PNG_PATH);
    ASSERT_FALSE(encoded.empty());
    uint32_t errorCode = SUCCESS;
    // 对照组：全尺寸解码满足内存快照比例；它不成功说明设备不支持 purgeable 共享内存。
    auto control = ImageSource::CreateImageSource(encoded.data(), static_cast<uint32_t>(encoded.size()),
        SourceOptions {}, errorCode);
    ASSERT_NE(control, nullptr);
    DecodeOptions fullOptions;
    fullOptions.desiredPixelFormat = PixelFormat::RGBA_8888;
    fullOptions.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    fullOptions.purgeableMode = PurgeableMode::REBUILD;
    auto controlMap = control->CreatePixelMapEx(0, fullOptions, errorCode);
    ASSERT_NE(controlMap, nullptr);
    ASSERT_LE(control->GetSourceSize(), controlMap->GetAllocationByteCount() / 2);
    if (!controlMap->IsPurgeable()) {
        GTEST_SKIP() << "purgeable shared memory is unavailable on this device";
    }
    controlMap.reset();

    TempFile file(encoded);
    ASSERT_GE(file.Fd(), 0);
    if (!IsFileBackingSupported(file.Fd())) {
        GTEST_SKIP() << "file backing is disabled or the test directory is not admitted";
    }
    auto source = ImageSource::CreateImageSource(file.Path(), SourceOptions {}, errorCode);
    ASSERT_NE(source, nullptr);
    DecodeOptions tinyOptions = fullOptions;
    tinyOptions.desiredSize = {1, 1};
    const uint32_t baseline = PurgeableFileBacking::GetActiveCount();
    auto pixelMap = source->CreatePixelMapEx(0, tinyOptions, errorCode);
    ASSERT_EQ(errorCode, SUCCESS);
    ASSERT_NE(pixelMap, nullptr);
    ASSERT_GT(source->GetSourceSize(), pixelMap->GetAllocationByteCount() / 2);
    EXPECT_TRUE(pixelMap->IsPurgeable());
    EXPECT_EQ(PurgeableFileBacking::GetActiveCount(), baseline + 1);
    pixelMap.reset();
    // 调试开关打开时资源管理器还会持有 purgeable 内存，计数不一定立即归还。
    if (!ImageSystemProperties::GetPurgeablePixelMapEnabled()) {
        EXPECT_EQ(PurgeableFileBacking::GetActiveCount(), baseline);
    }
}

/**
 * @tc.name: ManagedBufferBackingIndependentCopy001
 * @tc.desc: Managed BufferSourceStream copies once into an independent snapshot without extending ImageSource lifetime.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, ManagedBufferBackingIndependentCopy001, TestSize.Level3)
{
    const std::vector<uint8_t> encoded = ReadWholeFile(TEST_PNG_PATH);
    ASSERT_FALSE(encoded.empty());
    const DecodeOptions options = SmallRgbaOptions();
    auto reference = DecodeReference(options);
    ASSERT_NE(reference, nullptr);

    std::unique_ptr<PixelMapRebuilder> rebuilder;
    {
        uint32_t errorCode = SUCCESS;
        auto source = ImageSource::CreateImageSource(encoded.data(), static_cast<uint32_t>(encoded.size()),
            SourceOptions {}, errorCode, false);
        ASSERT_NE(source, nullptr);
        auto first = AcquireTestMemoryBacking(*source);
        auto second = AcquireTestMemoryBacking(*source);
        ASSERT_NE(first, nullptr);
        ASSERT_NE(second, nullptr);
        // 独立拷贝：与原 BufferSourceStream 缓冲隔离，不延长原流生命周期；同源多图仍复用这份独立快照。
        EXPECT_NE(first->GetDataPtr(), source->sourceStreamPtr_->GetDataPtr());
        EXPECT_EQ(first->GetDataPtr(), second->GetDataPtr());
        // 修改原流输出不会污染独立的重建快照。
        std::unique_ptr<ImagePlugin::OutputDataStream> output(source->sourceStreamPtr_->ToOutputDataStream());
        ASSERT_NE(output, nullptr);
        const uint8_t overwrite = 0xFF;
        EXPECT_TRUE(output->Write(&overwrite, 1));
        EXPECT_EQ(first->GetDataPtr()[0], encoded[0]);
        rebuilder = CreateTestRebuilder(*source, std::move(first), 0, options);
        ASSERT_NE(rebuilder, nullptr);
    }
    // 原 ImageSource 析构后，独立拷贝的编码数据仍可完整重建。
    std::shared_ptr<PixelMap> rebuilt;
    ASSERT_TRUE(rebuilder->Rebuild(rebuilt));
    ASSERT_NE(rebuilt, nullptr);
    EXPECT_TRUE(SamePixels(*rebuilt, *reference));
}

/**
 * @tc.name: UserBufferAndIstreamBackingSingleCopy001
 * @tc.desc: User-owned buffers and istreams copy once into an independent snapshot shared across decodes.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, UserBufferAndIstreamBackingSingleCopy001, TestSize.Level3)
{
    const std::vector<uint8_t> encoded = ReadWholeFile(TEST_PNG_PATH);
    ASSERT_FALSE(encoded.empty());
    const DecodeOptions options = SmallRgbaOptions();
    auto reference = DecodeReference(options);
    ASSERT_NE(reference, nullptr);

    // 1. isUserBuffer == true：首次独立拷贝，后续复用同一份快照；调用方改写原缓冲不影响重建。
    std::vector<uint8_t> userBuffer = encoded;
    std::unique_ptr<PixelMapRebuilder> userRebuilder;
    {
        uint32_t errorCode = SUCCESS;
        auto source = ImageSource::CreateImageSource(userBuffer.data(), static_cast<uint32_t>(userBuffer.size()),
            SourceOptions {}, errorCode, true);
        ASSERT_NE(source, nullptr);
        auto first = AcquireTestMemoryBacking(*source);
        auto second = AcquireTestMemoryBacking(*source);
        ASSERT_NE(first, nullptr);
        ASSERT_NE(second, nullptr);
        EXPECT_NE(first->GetDataPtr(), userBuffer.data());
        EXPECT_EQ(first->GetDataPtr(), second->GetDataPtr());
        userRebuilder = CreateTestRebuilder(*source, std::move(first), 0, options);
    }
    userBuffer[0] ^= 0xFF;
    std::shared_ptr<PixelMap> userRebuilt;
    ASSERT_TRUE(userRebuilder->Rebuild(userRebuilt));
    ASSERT_NE(userRebuilt, nullptr);
    EXPECT_TRUE(SamePixels(*userRebuilt, *reference));

    // 2. std::istream：首次独立拷贝并复用同一份快照，原流析构后仍可完整重建。
    std::unique_ptr<PixelMapRebuilder> istreamRebuilder;
    {
        std::string payload(reinterpret_cast<const char *>(encoded.data()), encoded.size());
        auto input = std::make_unique<std::stringstream>(payload, std::ios::in | std::ios::binary);
        std::unique_ptr<std::istream> inputStream = std::move(input);
        uint32_t errorCode = SUCCESS;
        auto source = ImageSource::CreateImageSource(std::move(inputStream), SourceOptions {}, errorCode);
        ASSERT_NE(source, nullptr);
        auto first = AcquireTestMemoryBacking(*source);
        auto second = AcquireTestMemoryBacking(*source);
        ASSERT_NE(first, nullptr);
        ASSERT_NE(second, nullptr);
        EXPECT_EQ(first->GetDataPtr(), second->GetDataPtr());
        istreamRebuilder = CreateTestRebuilder(*source, std::move(first), 0, options);
    }
    std::shared_ptr<PixelMap> istreamRebuilt;
    ASSERT_TRUE(istreamRebuilder->Rebuild(istreamRebuilt));
    ASSERT_NE(istreamRebuilt, nullptr);
    EXPECT_TRUE(SamePixels(*istreamRebuilt, *reference));
}

/**
 * @tc.name: NonFileSourcesFallBack001
 * @tc.desc: Buffer and istream sources fall back from file backing to the unified memory backing.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, NonFileSourcesFallBack001, TestSize.Level3)
{
    std::shared_ptr<PurgeableFileBacking> backing;
    EXPECT_EQ(AcquireTestFileBacking(*source_, backing), FileBackingResult::FALLBACK);
    EXPECT_EQ(backing, nullptr);
    const std::string encodedData = "istream-source";
    auto input = std::make_unique<std::stringstream>(encodedData, std::ios::in | std::ios::binary);
    std::unique_ptr<std::istream> inputStream = std::move(input);
    uint32_t errorCode = SUCCESS;
    auto source = ImageSource::CreateImageSource(std::move(inputStream), SourceOptions {}, errorCode);
    ASSERT_NE(source, nullptr);
    EXPECT_EQ(AcquireTestFileBacking(*source, backing), FileBackingResult::FALLBACK);
}

/**
 * @tc.name: MultiFrameAndGifExcludedFromPurgeable001
 * @tc.desc: GIF sources and non-zero frame indices are excluded from purgeable association.
 * @tc.type: FUNC
 */
HWTEST_F(ImageSourcePurgeableTest, MultiFrameAndGifExcludedFromPurgeable001, TestSize.Level3)
{
    ASSERT_TRUE(source_->ShouldMakePurgeable(options_, *pixelMap_, false, 0));
    EXPECT_FALSE(source_->ShouldMakePurgeable(options_, *pixelMap_, false, 1));

    source_->sourceInfo_.encodedFormat = "image/gif";
    EXPECT_FALSE(source_->ShouldMakePurgeable(options_, *pixelMap_, false, 0));
}
#endif // IMAGE_PURGEABLE_PIXELMAP
} // namespace Media
} // namespace OHOS
