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

#include "pixel_map_purgeable_mmap_stream.h"

#include <cerrno>
#include <limits>
#include <sys/stat.h>
#include <unistd.h>

#include "image_log.h"
#include "image_utils.h"
#include "securec.h"

#if !defined(CROSS_PLATFORM) && !defined(_WIN32) && !defined(_APPLE)
#include <sys/mman.h>
#define MMAP_SOURCE_STREAM_SUPPORTED
#endif

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "MmapSourceStream"

namespace OHOS {
namespace Media {
using namespace ImagePlugin;

bool MmapSourceStream::IsSupported()
{
#ifdef MMAP_SOURCE_STREAM_SUPPORTED
    return true;
#else
    return false;
#endif
}

std::unique_ptr<MmapSourceStream> MmapSourceStream::CreateSourceStream(int fd, size_t offset, size_t length)
{
#ifdef MMAP_SOURCE_STREAM_SUPPORTED
    CHECK_ERROR_RETURN_RET_LOG(fd < 0 || length == 0 || length > std::numeric_limits<uint32_t>::max(), nullptr,
        "[MmapSourceStream]invalid parameter, fd:%{public}d, length:%{public}zu", fd, length);
    CHECK_ERROR_RETURN_RET_LOG(offset > std::numeric_limits<size_t>::max() - length, nullptr,
        "[MmapSourceStream]range overflow, offset:%{public}zu, length:%{public}zu", offset, length);

    struct stat st = {};
    CHECK_ERROR_RETURN_RET_LOG(fstat(fd, &st) != 0, nullptr, "[MmapSourceStream]fstat failed, errno:%{public}d",
        errno);
    // 统一按 64 位比较：32 位进程中 size_t 为 32 位，而 off_t 为 64 位。
    CHECK_ERROR_RETURN_RET_LOG(!S_ISREG(st.st_mode) || st.st_size < 0 ||
        static_cast<uint64_t>(offset) + static_cast<uint64_t>(length) > static_cast<uint64_t>(st.st_size), nullptr,
        "[MmapSourceStream]invalid file range, offset:%{public}zu, length:%{public}zu, size:%{public}lld",
        offset, length, static_cast<long long>(st.st_size));

    long pageSize = sysconf(_SC_PAGESIZE);
    CHECK_ERROR_RETURN_RET_LOG(pageSize <= 0, nullptr, "[MmapSourceStream]invalid page size");
    size_t page = static_cast<size_t>(pageSize);
    size_t alignedOffset = offset - (offset % page);
    size_t delta = offset - alignedOffset;
    CHECK_ERROR_RETURN_RET_LOG(length > std::numeric_limits<size_t>::max() - delta ||
        static_cast<uint64_t>(alignedOffset) > static_cast<uint64_t>(std::numeric_limits<off_t>::max()), nullptr,
        "[MmapSourceStream]mapping range overflow");
    size_t mapSize = delta + length;

    void *mapBase = ::mmap(nullptr, mapSize, PROT_READ, MAP_PRIVATE, fd, static_cast<off_t>(alignedOffset));
    CHECK_ERROR_RETURN_RET_LOG(mapBase == MAP_FAILED, nullptr, "[MmapSourceStream]mmap failed, errno:%{public}d",
        errno);
    uint8_t *data = static_cast<uint8_t *>(mapBase) + delta;
    auto stream = std::unique_ptr<MmapSourceStream>(
        new (std::nothrow) MmapSourceStream(mapBase, mapSize, data, length));
    if (stream == nullptr) {
        IMAGE_LOGE("[MmapSourceStream]failed to allocate stream");
        ::munmap(mapBase, mapSize);
        return nullptr;
    }
    return stream;
#else
    (void)fd;
    (void)offset;
    (void)length;
    return nullptr;
#endif
}

MmapSourceStream::MmapSourceStream(void *mapBase, size_t mapSize, uint8_t *data, size_t dataSize)
    : mapBase_(mapBase), mapSize_(mapSize), data_(data), dataSize_(dataSize)
{}

MmapSourceStream::~MmapSourceStream()
{
#ifdef MMAP_SOURCE_STREAM_SUPPORTED
    if (mapBase_ != nullptr) {
        ::munmap(mapBase_, mapSize_);
    }
#endif
    mapBase_ = nullptr;
    data_ = nullptr;
}

bool MmapSourceStream::Read(uint32_t desiredSize, DataStreamBuffer &outData)
{
    CHECK_ERROR_RETURN_RET(!Peek(desiredSize, outData), false);
    dataOffset_ += outData.dataSize;
    return true;
}

bool MmapSourceStream::Peek(uint32_t desiredSize, DataStreamBuffer &outData)
{
    CHECK_ERROR_RETURN_RET_LOG(desiredSize == 0 || data_ == nullptr, false,
        "[MmapSourceStream]peek input parameter exception");
    CHECK_DEBUG_RETURN_RET_LOG(dataOffset_ >= dataSize_, false,
        "[MmapSourceStream]read finish, offset:%{public}zu, dataSize:%{public}zu", dataOffset_, dataSize_);
    size_t remaining = dataSize_ - dataOffset_;
    outData.bufferSize = static_cast<uint32_t>(remaining);
    outData.dataSize = desiredSize > remaining ? static_cast<uint32_t>(remaining) : desiredSize;
    outData.inputStreamBuffer = data_ + dataOffset_;
    return true;
}

bool MmapSourceStream::Read(uint32_t desiredSize, uint8_t *outBuffer, uint32_t bufferSize, uint32_t &readSize)
{
    CHECK_ERROR_RETURN_RET(!Peek(desiredSize, outBuffer, bufferSize, readSize), false);
    dataOffset_ += readSize;
    return true;
}

bool MmapSourceStream::Peek(uint32_t desiredSize, uint8_t *outBuffer, uint32_t bufferSize, uint32_t &readSize)
{
    CHECK_ERROR_RETURN_RET_LOG(desiredSize == 0 || outBuffer == nullptr || desiredSize > bufferSize ||
        data_ == nullptr, false, "[MmapSourceStream]input parameter exception, desiredSize:%{public}u, "
        "bufferSize:%{public}u", desiredSize, bufferSize);
    CHECK_DEBUG_RETURN_RET_LOG(dataOffset_ >= dataSize_, false,
        "[MmapSourceStream]read finish, offset:%{public}zu, dataSize:%{public}zu", dataOffset_, dataSize_);
    size_t remaining = dataSize_ - dataOffset_;
    uint32_t copySize = desiredSize > remaining ? static_cast<uint32_t>(remaining) : desiredSize;
    errno_t ret = memcpy_s(outBuffer, bufferSize, data_ + dataOffset_, copySize);
    CHECK_ERROR_RETURN_RET_LOG(ret != EOK, false, "[MmapSourceStream]copy data failed, ret:%{public}d", ret);
    readSize = copySize;
    return true;
}

uint32_t MmapSourceStream::Tell()
{
    return static_cast<uint32_t>(dataOffset_);
}

bool MmapSourceStream::Seek(uint32_t position)
{
    CHECK_ERROR_RETURN_RET_LOG(position > dataSize_, false,
        "[MmapSourceStream]seek position %{public}u exceeds data size %{public}zu", position, dataSize_);
    dataOffset_ = position;
    return true;
}

size_t MmapSourceStream::GetStreamSize()
{
    return dataSize_;
}

uint8_t *MmapSourceStream::GetDataPtr()
{
    return data_;
}

uint8_t *MmapSourceStream::GetDataPtr(bool populate)
{
    (void)populate;
    return data_;
}

uint32_t MmapSourceStream::GetStreamType()
{
    return ImagePlugin::FILE_STREAM_TYPE;
}

SourceStream::ReadState MmapSourceStream::GetReadState()
{
    // 映射在创建时已覆盖完整数据区间，与内存缓冲一致：非空即视为输入已全部提供。
    return dataSize_ == 0 ? ReadState::INCOMPLETE : ReadState::COMPLETE;
}

std::string MmapSourceStream::GetReadMode()
{
    return "mmap";
}
} // namespace Media
} // namespace OHOS
