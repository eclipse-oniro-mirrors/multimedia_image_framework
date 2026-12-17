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

#ifndef FRAMEWORKS_INNERKITSIMPL_COMMON_INCLUDE_PIXEL_MAP_PURGEABLE_MMAP_STREAM_H
#define FRAMEWORKS_INNERKITSIMPL_COMMON_INCLUDE_PIXEL_MAP_PURGEABLE_MMAP_STREAM_H

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include "image/input_data_stream.h"
#include "source_stream.h"

namespace OHOS {
namespace Media {
// 只读映射文件区间的输入流，仅用于 PixelMap purgeable 重建期间临时创建。
// 只通过 mmap 读取，不调用 lseek/read，因此不会移动与调用方共享的文件偏移；fd 只在创建时借用，不被持有或关闭。
// 流类型报告为 FILE_STREAM_TYPE，使重建与首次解码走相同的文件源分支。
class MmapSourceStream final : public SourceStream {
public:
    static std::unique_ptr<MmapSourceStream> CreateSourceStream(int fd, size_t offset, size_t length);
    // 当前平台是否支持文件映射；不支持时 CreateSourceStream 恒返回 nullptr。
    static bool IsSupported();
    ~MmapSourceStream() override;

    bool Read(uint32_t desiredSize, ImagePlugin::DataStreamBuffer &outData) override;
    bool Read(uint32_t desiredSize, uint8_t *outBuffer, uint32_t bufferSize, uint32_t &readSize) override;
    bool Peek(uint32_t desiredSize, ImagePlugin::DataStreamBuffer &outData) override;
    bool Peek(uint32_t desiredSize, uint8_t *outBuffer, uint32_t bufferSize, uint32_t &readSize) override;
    uint32_t Tell() override;
    bool Seek(uint32_t position) override;
    size_t GetStreamSize() override;
    uint8_t *GetDataPtr() override;
    uint8_t *GetDataPtr(bool populate) override;
    uint32_t GetStreamType() override;
    ReadState GetReadState() override;
    std::string GetReadMode() override;

private:
    MmapSourceStream(void *mapBase, size_t mapSize, uint8_t *data, size_t dataSize);
    DISALLOW_COPY_AND_MOVE(MmapSourceStream);

    void *mapBase_ = nullptr;
    size_t mapSize_ = 0;
    uint8_t *data_ = nullptr;
    size_t dataSize_ = 0;
    // 单个重建流只在 PurgeablePixelMapBuilder::Build 的互斥区内使用，不需要原子游标。
    size_t dataOffset_ = 0;
};
} // namespace Media
} // namespace OHOS

#endif // FRAMEWORKS_INNERKITSIMPL_COMMON_INCLUDE_PIXEL_MAP_PURGEABLE_MMAP_STREAM_H
