/*
 * Copyright (C) 2021 Huawei Device Co., Ltd.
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

#ifndef FRAMEWORKS_INNERKITSIMPL_STREAM_INCLUDE_SOURCE_STREAM_H
#define FRAMEWORKS_INNERKITSIMPL_STREAM_INCLUDE_SOURCE_STREAM_H

#include <cinttypes>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include "image/input_data_stream.h"
#include "media_errors.h"

namespace OHOS {
namespace Media {
constexpr int SOURCE_STREAM_INVALID_FD = -1;
const std::string SOURCE_STREAM_INVALID_PATH = "";

// 文件状态快照：用于判断文件在流创建之后是否被改写或替换。
// dev/ino 区分不同文件；size、mtime 反映内容变化。不比对 ctime：unlink、chmod、setxattr 等只改元数据的操作
// 也会更新 ctime，比对它会让“删除路径后仍可重建”失效。mtime 被 utimensat 回拨且大小不变的改写无法识别。
struct FileSnapshot {
    uint64_t dev = 0;
    uint64_t ino = 0;
    int64_t size = 0;
    int64_t mtimeSec = 0;
    int64_t mtimeNsec = 0;

    bool operator==(const FileSnapshot &other) const
    {
        return dev == other.dev && ino == other.ino && size == other.size && mtimeSec == other.mtimeSec &&
            mtimeNsec == other.mtimeNsec;
    }
    bool operator!=(const FileSnapshot &other) const
    {
        return !(*this == other);
    }
};

// 文件源的只读描述，供 purgeable 重建复用源文件。fd 借用自流内部，调用方不得关闭，需要长期持有时须自行复制。
struct FileBackingInfo {
    int fd = SOURCE_STREAM_INVALID_FD;
    size_t offset = 0;
    size_t length = 0;
    FileSnapshot snapshot;
};

class SourceStream : public ImagePlugin::InputDataStream {
public:
    // 维测读取完整性：UNKNOWN 表示直接访问或尚未读取而无法判定，INCOMPLETE 表示存在未满足的读取请求，
    // COMPLETE 表示读取请求全部满足。
    enum class ReadState : int32_t { UNKNOWN = -1, INCOMPLETE = 0, COMPLETE = 1 };

    virtual uint32_t UpdateData(const uint8_t *data, uint32_t size, bool isCompleted)
    {
        return ERR_IMAGE_DATA_UNSUPPORT;
    }

    // 读取方式标签：sequential 顺序读、mmap 直接映射、buffer 内存缓冲、incremental 增量。
    virtual std::string GetReadMode()
    {
        return "sequential";
    }

    // 顺序读流以游标到达流尾判定读取完整性，直接访问与增量流由子类自报。
    virtual ReadState GetReadState()
    {
        const size_t streamSize = GetStreamSize();
        return (streamSize != static_cast<size_t>(-1) && Tell() >= streamSize) ?
            ReadState::COMPLETE : ReadState::INCOMPLETE;
    }

    virtual int GetOriginalFd()
    {
        return originalFd_;
    }

    virtual std::string GetOriginalPath()
    {
        return originalPath_;
    }

    // 仅可复用的文件源返回 true：提供流创建时的文件快照与有效数据范围，不移动读取游标。
    virtual bool GetFileBackingInfo(FileBackingInfo &info) const
    {
        (void)info;
        return false;
    }

    // 同一 SourceStream 创建多个 purgeable PixelMap 时复用单份独立快照，不延长原 ImageSource 生命周期。
    // 由调用方在 ImageSource::decodingMutex_ 内访问。
    std::shared_ptr<const uint8_t> GetCachedSnapshot(size_t expectedSize) const
    {
        if (expectedSize == 0 || cachedSnapshotSize_ != expectedSize) {
            return nullptr;
        }
        return cachedSnapshot_.lock();
    }

    void SetCachedSnapshot(const std::shared_ptr<const uint8_t> &snapshot, size_t size)
    {
        cachedSnapshot_ = snapshot;
        cachedSnapshotSize_ = (snapshot != nullptr) ? size : 0;
    }

protected:
    int originalFd_ = SOURCE_STREAM_INVALID_FD;
    std::string originalPath_ = SOURCE_STREAM_INVALID_PATH;

private:
    std::weak_ptr<const uint8_t> cachedSnapshot_;
    size_t cachedSnapshotSize_ = 0;
};
} // namespace Media
} // namespace OHOS

#endif // FRAMEWORKS_INNERKITSIMPL_STREAM_INCLUDE_SOURCE_STREAM_H
