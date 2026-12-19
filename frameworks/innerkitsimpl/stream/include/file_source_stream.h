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

#ifndef FRAMEWORKS_INNERKITSIMPL_STREAM_INCLUDE_FILE_SOURCE_STREAM_H
#define FRAMEWORKS_INNERKITSIMPL_STREAM_INCLUDE_FILE_SOURCE_STREAM_H

#include <cstdio>
#include <memory>
#include <string>
#include "image/input_data_stream.h"
#include "source_stream.h"

namespace OHOS {
namespace Media {
class FileSourceStream : public SourceStream {
public:
    static std::unique_ptr<FileSourceStream> CreateSourceStream(const std::string &pathName);
    static std::unique_ptr<FileSourceStream> CreateSourceStream(const int fd);
    static std::unique_ptr<FileSourceStream> CreateSourceStream(
        const int fd, int32_t offset, int32_t size);
    static bool ShouldUseMmap(int fd);
    // 读取 fd 当前的文件状态；不支持的平台或 fstat 失败时返回 false。
    static bool GetFileSnapshot(int fd, FileSnapshot &snapshot);
    FileSourceStream(std::FILE *file, size_t size, size_t offset, size_t original,
                     bool useMmap = false, int originalFd = SOURCE_STREAM_INVALID_FD);
    FileSourceStream(std::FILE *file, size_t size, size_t offset, size_t original,
                     bool useMmap = false, const std::string &originalPath = SOURCE_STREAM_INVALID_PATH);
    ~FileSourceStream() override;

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
    int GetMMapFd();
    // 返回流创建时的文件快照与有效数据范围；未取得快照或范围无效时返回 false。不移动读取游标。
    bool GetFileBackingInfo(FileBackingInfo &info) const override;

private:
    DISALLOW_COPY_AND_MOVE(FileSourceStream);
    bool GetData(uint32_t desiredSize, uint8_t *outBuffer, uint32_t bufferSize, uint32_t &readSize);
    bool GetData(uint32_t desiredSize, ImagePlugin::DataStreamBuffer &outData);
    // 不支持 mmap 或 mmap 失败时，把整段源流读入内存供直接访问。
    uint8_t *ReadWholeStreamToBuffer();
    void ResetReadBuffer();
    std::FILE *filePtr_ = nullptr;
    size_t fileSize_ = 0;
    size_t fileOffset_ = 0;
    size_t fileOriginalOffset_ = 0;
    uint8_t *readBuffer_ = nullptr;
    uint8_t *fileData_ = nullptr;
    int mmapFd_ = -1;
    bool mmapFdPassedOn_ = false;
    bool useMmap_ = true;
    // 数据已经由 GetDataPtr 直接访问，游标不再反映读取进度。
    bool directAccess_ = false;
    // 是否发生过读取尝试，未读取时读取完整性无法判定。
    bool readStarted_ = false;
    // 读取到达流尾（含读全后的流尾探测读），仅作诊断，不参与完整性判定。
    bool readExhausted_ = false;
    // 流创建时的文件快照，用于识别解码前后文件被改写。
    FileSnapshot snapshot_;
    bool hasSnapshot_ = false;
};
} // namespace Media
} // namespace OHOS

#endif // FRAMEWORKS_INNERKITSIMPL_STREAM_INCLUDE_FILE_SOURCE_STREAM_H
