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

#ifndef FRAMEWORKS_INNERKITSIMPL_COMMON_INCLUDE_PIXEL_MAP_PURGEABLE_SOURCE_BACKING_H
#define FRAMEWORKS_INNERKITSIMPL_COMMON_INCLUDE_PIXEL_MAP_PURGEABLE_SOURCE_BACKING_H

#ifdef IMAGE_PURGEABLE_PIXELMAP

#include <cstddef>
#include <cstdint>
#include <memory>

#include "nocopyable.h"
#include "source_stream.h"

namespace OHOS {
namespace Media {

class SharedBackingFd;
class PurgeableFileBacking;
class PurgeableMemoryBacking;

// 所有 PixelMap purgeable 重建源的统一只读后端抽象：平时仅保存轻量句柄或独立只读内存，重建时按需创建临时流。
class PurgeableSourceBacking {
public:
    enum class FileBackingAcquireResult {
        BACKED,   // 使用进程级共享源文件 fd 重建
        FALLBACK, // 不满足文件重建条件，回退独立内存快照
        REJECT,   // 源文件在流创建后被改写，直接放弃 purgeable
    };

    virtual ~PurgeableSourceBacking() = default;
    static FileBackingAcquireResult AcquireFileBacking(SourceStream *stream,
        std::shared_ptr<PurgeableFileBacking> &backing);
    static std::shared_ptr<PurgeableMemoryBacking> AcquireMemoryBacking(SourceStream *stream, size_t maxSourceSize);
    // 为给定输入流获取最合适的 purgeable 重建后端：本地白名单文件优先复用进程级共享 dup fd，否则回退独立内存快照。
    static std::shared_ptr<PurgeableSourceBacking> Acquire(SourceStream &stream, uint32_t allocationSize,
        size_t maxSourceSize);
    // 每次重建时创建一次性临时流，随重建期局部 ImageSource 析构立刻释放。
    virtual std::unique_ptr<SourceStream> CreateRebuildStream() const = 0;
    // 常驻匿名堆字节数：文件源为 0，内存源为编码字节数。
    virtual size_t GetResidentHeapBytes() const = 0;
    // PixelMap 内存命名后缀（如 "-fd" 或 ""）。
    virtual const char *GetMemoryNameSuffix() const = 0;
};

// 进程内按 (dev, ino) 共享的只读源文件后端：持有一份带 FD_CLOEXEC 的共享 dup fd，重建时临时 mmap。
// 不可变对象；重建只通过 mmap 读取，不移动与调用方共享的文件偏移。
class PurgeableFileBacking final : public PurgeableSourceBacking {
private:
    struct CreateKey {
        explicit CreateKey() = default;
    };

public:
    PurgeableFileBacking(CreateKey, std::shared_ptr<SharedBackingFd> sharedFd, int fd, const FileBackingInfo &info);
    // 文件系统探测结果。探测（系统调用）与判定分离，便于单测覆盖每种文件系统分支。
    struct FsProbe {
        bool hmdfsIoctlOk = false;    // HMDFS_IOC_GET_LOCATION 是否成功；成功即说明是 hmdfs
        int hmdfsErrno = 0;           // ioctl 失败时的 errno
        int hmdfsLocation = -1;       // ioctl 成功时返回的位置
        bool cloudAttrProbed = false; // 是否探测过 user.cloud.location
        bool cloudAttrRead = false;   // fgetxattr 是否读到非空值
        int cloudAttrErrno = 0;       // 读取失败时的 errno
        char cloudAttr = '\0';        // 读到的首字符
        bool statfsProbed = false;    // 是否执行过 fstatfs
        bool statfsOk = false;
        uint32_t fsType = 0;          // statfs.f_type 低 32 位
    };

    static FsProbe ProbeFs(int fd);
    static bool IsFsAllowed(const FsProbe &probe);
    static uint32_t ComputeEffectiveLimit(uint32_t paramLimit, uint64_t rlimCur, bool hasRlimit)
    {
        if (paramLimit == 0 || !hasRlimit) {
            return paramLimit;
        }
        static constexpr uint64_t RLIMIT_NOFILE_QUOTA_DIVISOR = 2;
        uint64_t halfLimit = rlimCur / RLIMIT_NOFILE_QUOTA_DIVISOR;
        return halfLimit >= paramLimit ? paramLimit : static_cast<uint32_t>(halfLimit);
    }
    static uint32_t GetEffectiveLimit();
    // 校验文件类型、范围、文件系统与配额后获取或复用共享 fd；任一条件不满足返回 nullptr，调用方回退内存快照。
    static std::shared_ptr<PurgeableFileBacking> Create(const FileBackingInfo &info);
    // 返回当前进程内活跃的共享 backing fd 数量（按底层 dup fd 计数）。
    static uint32_t GetActiveCount();
    ~PurgeableFileBacking() override;

    // 复核文件状态后建立临时只读映射；文件已变化或映射失败返回 nullptr。
    std::unique_ptr<SourceStream> CreateRebuildStream() const override;
    size_t GetResidentHeapBytes() const override
    {
        return 0;
    }
    const char *GetMemoryNameSuffix() const override
    {
        return "-fd";
    }
    int GetFd() const
    {
        return fd_;
    }
    size_t GetOffset() const
    {
        return offset_;
    }
    size_t GetLength() const
    {
        return length_;
    }

private:
    DISALLOW_COPY_AND_MOVE(PurgeableFileBacking);

    std::shared_ptr<SharedBackingFd> sharedFd_;
    int fd_ = -1;
    size_t offset_ = 0;
    size_t length_ = 0;
    FileSnapshot snapshot_;
};

// 内存源及文件回退路径的只读后端：持有独立拷贝的不可变编码字节，不延长原 ImageSource/SourceStream 生命周期。
class PurgeableMemoryBacking final : public PurgeableSourceBacking {
public:
    PurgeableMemoryBacking(std::shared_ptr<const uint8_t> data, size_t size);
    ~PurgeableMemoryBacking() override = default;

    std::unique_ptr<SourceStream> CreateRebuildStream() const override;
    size_t GetResidentHeapBytes() const override
    {
        return size_;
    }
    const char *GetMemoryNameSuffix() const override
    {
        return "";
    }
    const uint8_t *GetDataPtr() const
    {
        return data_.get();
    }
    size_t GetSize() const
    {
        return size_;
    }

private:
    DISALLOW_COPY_AND_MOVE(PurgeableMemoryBacking);

    std::shared_ptr<const uint8_t> data_;
    size_t size_ = 0;
};

} // namespace Media
} // namespace OHOS

#endif // IMAGE_PURGEABLE_PIXELMAP
#endif // FRAMEWORKS_INNERKITSIMPL_COMMON_INCLUDE_PIXEL_MAP_PURGEABLE_SOURCE_BACKING_H
