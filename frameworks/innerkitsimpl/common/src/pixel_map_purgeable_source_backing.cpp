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

#include "pixel_map_purgeable_source_backing.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <fcntl.h>
#include <functional>
#include <limits>
#include <mutex>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>

#include "buffer_source_stream.h"
#include "file_source_stream.h"
#include "image_log.h"
#include "image_memory_limit_constants.h"
#include "image_system_properties.h"
#include "pixel_map_purgeable_mmap_stream.h"
#include "securec.h"

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "PurgeableSourceBacking"

#define PURGEABLE_HMDFS_IOC 0xf2
#define PURGEABLE_HMDFS_IOC_GET_LOCATION _IOR(PURGEABLE_HMDFS_IOC, 7, unsigned int)

namespace OHOS {
namespace Media {

namespace {
constexpr int HMDFS_LOCAL_FILE_POSITION = 1;
// 媒体库以该扩展属性标记云端文件，取值 '2' 为仅云端（见 multimedia_media_library MediaPathUtils::CheckIsCloudFile）。
constexpr const char *CLOUD_LOCATION_XATTR = "user.cloud.location";
constexpr char CLOUD_LOCATION_LOCAL = '1';
constexpr size_t CLOUD_LOCATION_XATTR_MAX = 8;
constexpr ssize_t CLOUD_ATTR_CHAR_LEN = 1;
constexpr ssize_t CLOUD_ATTR_NUL_TERMINATED_LEN = 2;
// 本地块设备文件系统白名单（statfs.f_type）。
constexpr uint32_t F2FS_MAGIC = 0xF2F52010;
constexpr uint32_t EXT4_MAGIC = 0xEF53;
constexpr uint32_t EROFS_MAGIC = 0xE0F5E1E2;
// 与 ImageSource 创建时对文件流的大小上限一致，同时不超过 SourceStream 32 位游标的表示范围。
constexpr size_t MAX_FILE_BACKING_LENGTH =
    std::min<size_t>(MAX_INPUT_STREAM_SIZE, std::numeric_limits<uint32_t>::max());
// 配额触顶的告警节流：首次触顶及此后每累计该次数打印一次。
constexpr uint32_t QUOTA_WARN_INTERVAL = 1024;
// 内存快照常驻上限：编码源大小不得超过像素分配大小的一半。
constexpr uint32_t MAX_MEMORY_BACKING_ALLOCATION_DIVISOR = 2;

#if !defined(CROSS_PLATFORM)
const uint64_t PURGEABLE_FILE_BACKING_FDSAN_TAG =
    fdsan_create_owner_tag(FDSAN_OWNER_TYPE_DEFAULT, LOG_TAG_DOMAIN_ID_IMAGE);
#endif

struct FileIdentity {
    uint64_t dev = 0;
    uint64_t ino = 0;

    bool operator==(const FileIdentity &other) const
    {
        return dev == other.dev && ino == other.ino;
    }
};

struct FileIdentityHash {
    size_t operator()(const FileIdentity &id) const
    {
        return std::hash<uint64_t>()(id.dev) ^ (std::hash<uint64_t>()(id.ino) << 1);
    }
};

// 重建期一次性只读内存流：复用 PurgeableMemoryBacking 的不可变快照且自行保活，避免重建期二次拷贝。
class OwnedReadOnlyBufferStream final : public BufferSourceStream {
public:
    OwnedReadOnlyBufferStream(std::shared_ptr<const uint8_t> owner, uint32_t size)
        : BufferSourceStream(const_cast<uint8_t *>(owner.get()), size, 0, true), owner_(std::move(owner))
    {}
    ~OwnedReadOnlyBufferStream() override = default;

    ImagePlugin::OutputDataStream *ToOutputDataStream() override
    {
        return nullptr;
    }

private:
    std::shared_ptr<const uint8_t> owner_;
};

std::atomic<uint32_t> g_activeFileBackings {0};
std::atomic<uint32_t> g_quotaRejections {0};
std::mutex g_sharedFdMutex;
std::unordered_map<FileIdentity, std::weak_ptr<SharedBackingFd>, FileIdentityHash> g_sharedFdPool;

bool ReserveFileBackingSlot(uint32_t limit)
{
    uint32_t current = g_activeFileBackings.load(std::memory_order_relaxed);
    do {
        if (current >= limit) {
            uint32_t rejections = g_quotaRejections.fetch_add(1, std::memory_order_relaxed);
            if (rejections % QUOTA_WARN_INTERVAL == 0) {
                IMAGE_LOGW("Purgeable file backing quota reached: %{public}u/%{public}u, fallback count:%{public}u",
                    current, limit, rejections + 1);
            }
            return false;
        }
    } while (!g_activeFileBackings.compare_exchange_weak(current, current + 1, std::memory_order_relaxed));
    return true;
}

void ReleaseFileBackingSlot()
{
    g_activeFileBackings.fetch_sub(1, std::memory_order_relaxed);
}

void CloseBackingFd(int fd)
{
    if (fd < 0) {
        return;
    }
#if !defined(CROSS_PLATFORM)
    fdsan_close_with_tag(fd, PURGEABLE_FILE_BACKING_FDSAN_TAG);
#else
    close(fd);
#endif
}

bool IsValidBackingRange(const FileBackingInfo &info)
{
    return info.fd >= 0 && info.length > 0 && info.length <= MAX_FILE_BACKING_LENGTH &&
        info.offset <= std::numeric_limits<size_t>::max() - info.length;
}

bool IsRegularFileCoveringRange(int fd, size_t offset, size_t length)
{
    struct stat st = {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        return false;
    }
    // 统一按 64 位比较：32 位进程中 size_t 为 32 位，而 off_t 为 64 位。
    return static_cast<uint64_t>(offset) + static_cast<uint64_t>(length) <= static_cast<uint64_t>(st.st_size);
}

std::shared_ptr<const uint8_t> AllocateSnapshot(size_t sourceSize, uint8_t *&rawPtr)
{
    rawPtr = static_cast<uint8_t *>(malloc(sourceSize));
    if (rawPtr == nullptr) {
        IMAGE_LOGE("PurgeableMemoryBacking failed to allocate source snapshot");
        return nullptr;
    }
    return std::shared_ptr<const uint8_t>(rawPtr, [](const uint8_t *ptr) {
        free(const_cast<uint8_t *>(ptr));
    });
}

std::shared_ptr<const uint8_t> CopyStreamSnapshot(SourceStream &stream, size_t sourceSize)
{
    uint8_t *dataCopy = nullptr;
    uint8_t *sourceData = stream.GetDataPtr();
    if (sourceData != nullptr) {
        auto snapshot = AllocateSnapshot(sourceSize, dataCopy);
        if (snapshot == nullptr || memcpy_s(dataCopy, sourceSize, sourceData, sourceSize) != EOK) {
            IMAGE_LOGE("PurgeableMemoryBacking failed to copy contiguous source");
            return nullptr;
        }
        return snapshot;
    }
    uint32_t savedPosition = stream.Tell();
    if (savedPosition > sourceSize) {
        IMAGE_LOGE("PurgeableMemoryBacking failed: invalid source stream position");
        return nullptr;
    }
    if (!stream.Seek(0)) {
        IMAGE_LOGE("PurgeableMemoryBacking failed to seek to stream start");
        return nullptr;
    }
    auto snapshot = AllocateSnapshot(sourceSize, dataCopy);
    if (snapshot == nullptr) {
        (void)stream.Seek(savedPosition);
        return nullptr;
    }
    uint32_t readSize = 0;
    bool readResult = stream.Read(static_cast<uint32_t>(sourceSize), dataCopy,
        static_cast<uint32_t>(sourceSize), readSize);
    bool restoreResult = stream.Seek(savedPosition);
    if (!readResult || readSize != sourceSize || !restoreResult) {
        IMAGE_LOGE("PurgeableMemoryBacking failed to copy source stream");
        return nullptr;
    }
    return snapshot;
}
} // namespace

// 进程内按 (dev, ino) 复用的只读 dup fd 持有者；最后一个引用释放时自动归还 fd 与配额。
class SharedBackingFd final {
public:
    SharedBackingFd(int fd, FileIdentity identity) : fd_(fd), identity_(identity) {}
    ~SharedBackingFd()
    {
        {
            std::lock_guard<std::mutex> lock(g_sharedFdMutex);
            auto it = g_sharedFdPool.find(identity_);
            if (it != g_sharedFdPool.end() && it->second.expired()) {
                g_sharedFdPool.erase(it);
            }
        }
        CloseBackingFd(fd_);
        fd_ = -1;
        ReleaseFileBackingSlot();
    }

    int GetFd() const
    {
        return fd_;
    }

private:
    DISALLOW_COPY_AND_MOVE(SharedBackingFd);

    int fd_ = -1;
    FileIdentity identity_;
};

namespace {
std::shared_ptr<SharedBackingFd> FindSharedBackingFd(const FileIdentity &identity)
{
    std::lock_guard<std::mutex> lock(g_sharedFdMutex);
    auto it = g_sharedFdPool.find(identity);
    return it != g_sharedFdPool.end() ? it->second.lock() : nullptr;
}

std::shared_ptr<SharedBackingFd> AcquireSharedBackingFd(int sourceFd, const FileIdentity &identity, uint32_t limit)
{
    if (auto existing = FindSharedBackingFd(identity); existing != nullptr) {
        return existing;
    }
    if (!ReserveFileBackingSlot(limit)) {
        return nullptr;
    }
    int dupFd = fcntl(sourceFd, F_DUPFD_CLOEXEC, 0);
    if (dupFd < 0) {
        IMAGE_LOGE("Purgeable file backing dup failed, errno:%{public}d", errno);
        ReleaseFileBackingSlot();
        return nullptr;
    }
#if !defined(CROSS_PLATFORM)
    fdsan_exchange_owner_tag(dupFd, 0, PURGEABLE_FILE_BACKING_FDSAN_TAG);
#endif
    auto created = std::make_shared<SharedBackingFd>(dupFd, identity);
    std::shared_ptr<SharedBackingFd> result;
    {
        std::lock_guard<std::mutex> lock(g_sharedFdMutex);
        auto it = g_sharedFdPool.find(identity);
        if (it != g_sharedFdPool.end()) {
            result = it->second.lock();
        }
        if (result == nullptr) {
            g_sharedFdPool[identity] = created;
            result = created;
        }
    }
    // 若并发竞态输给另一线程，created 在释放 g_sharedFdMutex 之后析构，不会死锁也不会误删胜者表项。
    return result;
}
} // namespace

PurgeableSourceBacking::FileBackingAcquireResult PurgeableSourceBacking::AcquireFileBacking(SourceStream *stream,
    std::shared_ptr<PurgeableFileBacking> &backing)
{
    backing = nullptr;
    FileBackingInfo info;
    if (stream == nullptr || !stream->GetFileBackingInfo(info)) {
        return FileBackingAcquireResult::FALLBACK;
    }
    // 快照取自流创建时：解码之后文件若被改写，像素与当前文件内容可能不一致，任何备份都不可信。
    FileSnapshot current;
    if (!FileSourceStream::GetFileSnapshot(info.fd, current)) {
        return FileBackingAcquireResult::FALLBACK;
    }
    if (current != info.snapshot) {
        IMAGE_LOGW("Skip purgeable: source file changed after the source stream was created");
        return FileBackingAcquireResult::REJECT;
    }
    backing = PurgeableFileBacking::Create(info);
    return backing != nullptr ? FileBackingAcquireResult::BACKED : FileBackingAcquireResult::FALLBACK;
}

std::shared_ptr<PurgeableMemoryBacking> PurgeableSourceBacking::AcquireMemoryBacking(SourceStream *stream,
    size_t maxSourceSize)
{
    if (stream == nullptr) {
        return nullptr;
    }
    size_t sourceSize = stream->GetStreamSize();
    if (sourceSize == 0 || sourceSize > maxSourceSize || sourceSize > std::numeric_limits<uint32_t>::max()) {
        IMAGE_LOGE("PurgeableMemoryBacking failed: source size %{public}zu out of range", sourceSize);
        return nullptr;
    }
    if (auto cached = stream->GetCachedSnapshot(sourceSize); cached != nullptr) {
        return std::make_shared<PurgeableMemoryBacking>(std::move(cached), sourceSize);
    }
    auto snapshot = CopyStreamSnapshot(*stream, sourceSize);
    if (snapshot == nullptr) {
        return nullptr;
    }
    stream->SetCachedSnapshot(snapshot, sourceSize);
    return std::make_shared<PurgeableMemoryBacking>(std::move(snapshot), sourceSize);
}

std::shared_ptr<PurgeableSourceBacking> PurgeableSourceBacking::Acquire(SourceStream &stream, uint32_t allocationSize,
    size_t maxSourceSize)
{
    std::shared_ptr<PurgeableFileBacking> fileBacking;
    FileBackingAcquireResult result = AcquireFileBacking(&stream, fileBacking);
    if (result == FileBackingAcquireResult::REJECT) {
        return nullptr;
    }
    if (result == FileBackingAcquireResult::BACKED) {
        return fileBacking;
    }
    const size_t sourceSize = stream.GetStreamSize();
    // 比例限制仅约束常驻堆快照；文件重建不占编码堆内存。
    if (sourceSize > allocationSize / MAX_MEMORY_BACKING_ALLOCATION_DIVISOR) {
        IMAGE_LOGD("Skip purgeable: source size %{public}zu exceeds half of pixel allocation %{public}u",
            sourceSize, allocationSize);
        return nullptr;
    }
    return AcquireMemoryBacking(&stream, maxSourceSize);
}

PurgeableFileBacking::FsProbe PurgeableFileBacking::ProbeFs(int fd)
{
    FsProbe probe;
    int location = -1;
    errno = 0;
    if (ioctl(fd, PURGEABLE_HMDFS_IOC_GET_LOCATION, &location) == 0) {
        probe.hmdfsIoctlOk = true;
        probe.hmdfsLocation = location;
        if (location == HMDFS_LOCAL_FILE_POSITION) {
            probe.cloudAttrProbed = true;
            char value[CLOUD_LOCATION_XATTR_MAX] = {0};
            errno = 0;
            ssize_t len = fgetxattr(fd, CLOUD_LOCATION_XATTR, value, sizeof(value));
            // 只接受单字符取值（允许带结尾 '\0'）；空值或多字符值无法判断位置，按未知处理。
            if (len == CLOUD_ATTR_CHAR_LEN || (len == CLOUD_ATTR_NUL_TERMINATED_LEN && value[1] == '\0')) {
                probe.cloudAttrRead = true;
                probe.cloudAttr = value[0];
            } else {
                probe.cloudAttrErrno = (len < 0) ? errno : EINVAL;
            }
        }
        return probe;
    }
    probe.hmdfsErrno = errno;
    if (probe.hmdfsErrno != ENOTTY && probe.hmdfsErrno != EINVAL) {
        return probe;
    }
    probe.statfsProbed = true;
    struct statfs sfs = {};
    if (fstatfs(fd, &sfs) == 0) {
        probe.statfsOk = true;
        probe.fsType = static_cast<uint32_t>(sfs.f_type);
    }
    return probe;
}

bool PurgeableFileBacking::IsFsAllowed(const FsProbe &probe)
{
    if (probe.hmdfsIoctlOk) {
        // hmdfs：只接受本机文件，且不能是仅云端或状态未知的文件。
        if (probe.hmdfsLocation != HMDFS_LOCAL_FILE_POSITION || !probe.cloudAttrProbed) {
            return false;
        }
        if (probe.cloudAttrRead) {
            return probe.cloudAttr == CLOUD_LOCATION_LOCAL;
        }
        return probe.cloudAttrErrno == ENODATA;
    }
    // ENOTTY/EINVAL 表示文件系统不认识该命令，即非 hmdfs；其他错误说明 hmdfs 自身出错，无法确定位置。
    if (probe.hmdfsErrno != ENOTTY && probe.hmdfsErrno != EINVAL) {
        return false;
    }
    if (!probe.statfsProbed || !probe.statfsOk) {
        return false;
    }
    return probe.fsType == F2FS_MAGIC || probe.fsType == EXT4_MAGIC || probe.fsType == EROFS_MAGIC;
}

uint32_t PurgeableFileBacking::GetEffectiveLimit()
{
    uint32_t paramLimit = ImageSystemProperties::GetPurgeableFileBackingLimit();
    if (paramLimit == 0) {
        return 0;
    }
#if !defined(_WIN32)
    struct rlimit rlim = {};
    if (getrlimit(RLIMIT_NOFILE, &rlim) == 0 && rlim.rlim_cur != RLIM_INFINITY) {
        return ComputeEffectiveLimit(paramLimit, static_cast<uint64_t>(rlim.rlim_cur), true);
    }
#endif
    return paramLimit;
}

std::shared_ptr<PurgeableFileBacking> PurgeableFileBacking::Create(const FileBackingInfo &info)
{
    // 配额为 0 表示关闭文件重建；平台不支持映射时重建必然失败。两者都先于系统调用探测返回。
    uint32_t limit = GetEffectiveLimit();
    if (limit == 0 || !MmapSourceStream::IsSupported()) {
        return nullptr;
    }
    if (!IsValidBackingRange(info) || !IsRegularFileCoveringRange(info.fd, info.offset, info.length)) {
        IMAGE_LOGD("Purgeable file backing rejected: invalid file or range");
        return nullptr;
    }
    FsProbe probe = ProbeFs(info.fd);
    if (!IsFsAllowed(probe)) {
        IMAGE_LOGD("Purgeable file backing rejected by filesystem, hmdfs:%{public}d, errno:%{public}d, "
            "location:%{public}d, fsType:0x%{public}x", probe.hmdfsIoctlOk, probe.hmdfsErrno, probe.hmdfsLocation,
            probe.fsType);
        return nullptr;
    }
    FileIdentity identity {info.snapshot.dev, info.snapshot.ino};
    auto sharedFd = AcquireSharedBackingFd(info.fd, identity, limit);
    if (sharedFd == nullptr) {
        return nullptr;
    }
    int fd = sharedFd->GetFd();
    return std::make_shared<PurgeableFileBacking>(CreateKey {}, std::move(sharedFd), fd, info);
}

uint32_t PurgeableFileBacking::GetActiveCount()
{
    return g_activeFileBackings.load(std::memory_order_relaxed);
}

PurgeableFileBacking::PurgeableFileBacking(CreateKey, std::shared_ptr<SharedBackingFd> sharedFd, int fd,
    const FileBackingInfo &info)
    : sharedFd_(std::move(sharedFd)), fd_(fd), offset_(info.offset), length_(info.length), snapshot_(info.snapshot)
{}

PurgeableFileBacking::~PurgeableFileBacking() = default;

std::unique_ptr<SourceStream> PurgeableFileBacking::CreateRebuildStream() const
{
    FileSnapshot current;
    if (!FileSourceStream::GetFileSnapshot(fd_, current)) {
        IMAGE_LOGE("Purgeable rebuild failed: fstat on backing fd failed, errno:%{public}d", errno);
        return nullptr;
    }
    if (current != snapshot_) {
        IMAGE_LOGE("Purgeable rebuild failed: source file changed since decoding, size:%{public}lld->%{public}lld",
            static_cast<long long>(snapshot_.size), static_cast<long long>(current.size));
        return nullptr;
    }
    // 文件类型与范围由 MmapSourceStream 校验，失败原因见其日志。
    auto stream = MmapSourceStream::CreateSourceStream(fd_, offset_, length_);
    if (stream == nullptr) {
        IMAGE_LOGE("Purgeable rebuild failed: cannot map source range");
        return nullptr;
    }
    return stream;
}

PurgeableMemoryBacking::PurgeableMemoryBacking(std::shared_ptr<const uint8_t> data, size_t size)
    : data_(std::move(data)), size_(size)
{}

std::unique_ptr<SourceStream> PurgeableMemoryBacking::CreateRebuildStream() const
{
    if (data_ == nullptr || size_ == 0 || size_ > std::numeric_limits<uint32_t>::max()) {
        IMAGE_LOGE("PurgeableMemoryBacking invalid snapshot, size:%{public}zu", size_);
        return nullptr;
    }
    return std::make_unique<OwnedReadOnlyBufferStream>(data_, static_cast<uint32_t>(size_));
}

} // namespace Media
} // namespace OHOS

#endif // IMAGE_PURGEABLE_PIXELMAP
