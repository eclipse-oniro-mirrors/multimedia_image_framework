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

#include "file_source_stream.h"

#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>

#include "directory_ex.h"
#include "file_packer_stream.h"
#include "image_log.h"
#include "image_utils.h"
#include "media_errors.h"

#if !defined(_WIN32) && !defined(_APPLE) &&!defined(IOS_PLATFORM) &&!defined(ANDROID_PLATFORM)
#include <linux/magic.h>
#include <sys/mman.h>
#include <sys/statfs.h>
#include <sys/xattr.h>
#define SUPPORT_MMAP
#endif

const unsigned HMDFS_IOC = 0xf2;
#define HMDFS_IOC_GET_LOCATION _IOR(HMDFS_IOC, 7, unsigned int)

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "FileSourceStream"

namespace OHOS {
namespace Media {
using namespace std;
using namespace ImagePlugin;

constexpr int INVALID_POSITION = -1;
constexpr int IOCTL_SUCCESS = 0;
constexpr int LOCAL_FILE_POSITION = 1;
#ifdef SUPPORT_MMAP
#ifndef FUSE_SUPER_MAGIC
// Older OHOS sysroots omit FUSE_SUPER_MAGIC from linux/magic.h.
constexpr uint32_t FUSE_SUPER_MAGIC = 0x65735546;
#endif
constexpr const char *CLOUD_LOCATION_XATTR = "user.cloud.location";
constexpr char CLOUD_LOCATION_LOCAL = '1';
constexpr char CLOUD_LOCATION_BOTH = '3';
constexpr ssize_t CLOUD_ATTR_NUL_TERMINATED_LEN = 2;
#endif
const static uint64_t FILE_SOURCE_FDSAN_TAG = LOG_TAG_DOMAIN_ID_IMAGE;

FileSourceStream::FileSourceStream(std::FILE *file, size_t size, size_t offset, size_t original,
                                   bool useMmap, int originalFd)
    : filePtr_(file), fileSize_(size), fileOffset_(offset), fileOriginalOffset_(original),
    useMmap_(useMmap)
{
    originalFd_ = originalFd;
    hasSnapshot_ = filePtr_ != nullptr && GetFileSnapshot(fileno(filePtr_), snapshot_);
}

FileSourceStream::FileSourceStream(std::FILE *file, size_t size, size_t offset, size_t original,
                                   bool useMmap, const std::string &originalPath)
    : filePtr_(file), fileSize_(size), fileOffset_(offset), fileOriginalOffset_(original),
    useMmap_(useMmap)
{
    originalPath_ = originalPath;
    hasSnapshot_ = filePtr_ != nullptr && GetFileSnapshot(fileno(filePtr_), snapshot_);
}

FileSourceStream::~FileSourceStream()
{
    IMAGE_LOGD("[FileSourceStream]destructor enter.");
    if (filePtr_ != nullptr) {
        fclose(filePtr_);
        filePtr_ = nullptr;
    }
    ResetReadBuffer();
}

unique_ptr<FileSourceStream> FileSourceStream::CreateSourceStream(const string &pathName)
{
    string realPath;
    if (!PathToRealPath(pathName, realPath)) {
        IMAGE_LOGE("[FileSourceStream]input the file path exception, errno:%{public}d.", errno);
        return nullptr;
    }
    FILE *filePtr = fopen(realPath.c_str(), "rb");
    if (filePtr == nullptr) {
        IMAGE_LOGE("[FileSourceStream]open file fail, error:%{public}d", errno);
        return nullptr;
    }
    size_t size = 0;
    if (!ImageUtils::GetFileSize(realPath, size)) {
        IMAGE_LOGE("[FileSourceStream]get the file size fail");
        fclose(filePtr);
        return nullptr;
    }
    int64_t offset = ftell(filePtr);
    if (offset < 0) {
        IMAGE_LOGE("[FileSourceStream]get the position fail.");
        fclose(filePtr);
        return nullptr;
    }
    return make_unique<FileSourceStream>(filePtr, size, offset, offset, true, realPath);
}

unique_ptr<FileSourceStream> FileSourceStream::CreateSourceStream(const int fd)
{
    int dupFd = dup(fd);
    if (dupFd < 0) {
        IMAGE_LOGE("[FileSourceStream]Fail to dup fd, dupFd:[%{public}d].", dupFd);
        return nullptr;
    }
    FILE *filePtr = fdopen(dupFd, "rb");
    if (filePtr == nullptr) {
        IMAGE_LOGE("[FileSourceStream]open file fail.");
        close(dupFd);
        return nullptr;
    }
    size_t size = 0;
    if (!ImageUtils::GetFileSize(dupFd, size)) {
#if !defined(_WIN32)
        // 直接 fstat 复核 fd 元数据，区分 fd 异常与合法 0 字节文件。
        struct stat st = {};
        const int statRet = fstat(dupFd, &st);
        IMAGE_LOGE("[FileSourceStream]get the file size fail. dupFd:%{public}d, fstat ret:%{public}d, "
            "size:%{public}lld, errno:%{public}d", dupFd, statRet,
            statRet == 0 ? static_cast<long long>(st.st_size) : -1LL, errno);
#else
        IMAGE_LOGE("[FileSourceStream]get the file size fail. dupFd=%{public}d", dupFd);
#endif
        fclose(filePtr);
        return nullptr;
    }
    if (size == 0) {
        // 0 字节文件的后续读取必然失败，显式记录便于与流创建失败区分。
        IMAGE_LOGW("[FileSourceStream]source file is empty. dupFd=%{public}d", dupFd);
    }

    int ret = fseek(filePtr, 0, SEEK_SET);
    if (ret != 0) {
        IMAGE_LOGE("[FileSourceStream]Go to 0 position fail, ret:%{public}d.", ret);
    }

    int64_t offset = ftell(filePtr);
    if (offset < 0) {
        IMAGE_LOGE("[FileSourceStream]get the position fail.");
        fclose(filePtr);
        return nullptr;
    }
    return make_unique<FileSourceStream>(filePtr, size, offset, offset, true, dupFd);
}

unique_ptr<FileSourceStream> FileSourceStream::CreateSourceStream(
    const int fd, int32_t offset, int32_t length)
{
    if (offset < 0 || length < 0) {
        IMAGE_LOGE("[FileSourceStream]invalid offset: %{public}d or length: %{public}d", offset, length);
        return nullptr;
    }
    int dupFd = dup(fd);
    if (dupFd < 0) {
        IMAGE_LOGE("[FileSourceStream]dup fd failed, dupFd:[%{public}d].", dupFd);
        return nullptr;
    }
    FILE *filePtr = fdopen(dupFd, "rb");
    if (filePtr == nullptr) {
        IMAGE_LOGE("[FileSourceStream]open file fail.");
        close(dupFd);
        return nullptr;
    }
    int ret = fseek(filePtr, offset, SEEK_SET);
    if (ret != 0) {
        IMAGE_LOGE("[FileSourceStream]Go to %{public}d position fail, ret:%{public}d.", offset, ret);
        fclose(filePtr);
        return nullptr;
    }
    return make_unique<FileSourceStream>(filePtr, length, offset, offset, true, dupFd);
}

bool FileSourceStream::Read(uint32_t desiredSize, DataStreamBuffer &outData)
{
    if (desiredSize == 0 || filePtr_ == nullptr) {
        IMAGE_LOGE("[FileSourceStream]read stream input parameter exception.");
        return false;
    }
    if (!GetData(desiredSize, outData)) {
        IMAGE_LOGI("[FileSourceStream]read dataStreamBuffer fail.");
        return false;
    }
    fileOffset_ += outData.dataSize;
    return true;
}

bool FileSourceStream::Peek(uint32_t desiredSize, DataStreamBuffer &outData)
{
    if (desiredSize == 0 || filePtr_ == nullptr) {
        IMAGE_LOGE("[FileSourceStream]peek stream input parameter exception.");
        return false;
    }
    if (!GetData(desiredSize, outData)) {
        IMAGE_LOGD("[FileSourceStream]peek dataStreamBuffer fail, desiredSize:%{public}u", desiredSize);
        return false;
    }
    int ret = fseek(filePtr_, fileOffset_, SEEK_SET);
    if (ret != 0) {
        IMAGE_LOGE("[FileSourceStream]go to original position fail, ret:%{public}d.", ret);
        return false;
    }
    return true;
}

bool FileSourceStream::Read(uint32_t desiredSize, uint8_t *outBuffer, uint32_t bufferSize, uint32_t &readSize)
{
    if (desiredSize == 0 || outBuffer == nullptr || desiredSize > bufferSize || desiredSize > fileSize_) {
        IMAGE_LOGE("[FileSourceStream]input parameter exception, desiredSize:%{public}u,"
            "bufferSize:%{public}u,fileSize_:%{public}zu.", desiredSize, bufferSize, fileSize_);
        return false;
    }
    if (!GetData(desiredSize, outBuffer, bufferSize, readSize)) {
        IMAGE_LOGD("[FileSourceStream]read outBuffer fail.");
        return false;
    }
    fileOffset_ += readSize;
    return true;
}

bool FileSourceStream::Peek(uint32_t desiredSize, uint8_t *outBuffer, uint32_t bufferSize, uint32_t &readSize)
{
    if (desiredSize == 0 || outBuffer == nullptr || desiredSize > bufferSize || desiredSize > fileSize_) {
        IMAGE_LOGE("[FileSourceStream]input parameter exception, desiredSize:%{public}u,"
            "bufferSize:%{public}u, fileSize_:%{public}zu.", desiredSize, bufferSize, fileSize_);
        return false;
    }
    if (!GetData(desiredSize, outBuffer, bufferSize, readSize)) {
        IMAGE_LOGI("[FileSourceStream]peek outBuffer fail.");
        return false;
    }
    CHECK_ERROR_RETURN_RET(filePtr_ == nullptr, false);

    int ret = fseek(filePtr_, fileOffset_, SEEK_SET);
    if (ret != 0) {
        IMAGE_LOGE("[FileSourceStream]go to original position fail, ret:%{public}d.", ret);
        return false;
    }
    return true;
}

bool FileSourceStream::Seek(uint32_t position)
{
    if (position > fileSize_) {
        IMAGE_LOGE("[FileSourceStream]Seek the position greater than the file size, position:%{public}u.",
            position);
        return false;
    }

    CHECK_ERROR_RETURN_RET(filePtr_ == nullptr, false);

    size_t targetPosition = position + fileOriginalOffset_;
    fileOffset_ = ((targetPosition < fileSize_) ? targetPosition : fileSize_);
    int ret = fseek(filePtr_, fileOffset_, SEEK_SET);
    if (ret != 0) {
        IMAGE_LOGE("[FileSourceStream]go to offset position fail, ret:%{public}d.", ret);
        return false;
    }
    return true;
}

uint32_t FileSourceStream::Tell()
{
    return fileOffset_ - fileOriginalOffset_;
}

// 两处 fread 短读共用一条告警，避免维护两份字段与格式相同的日志。
static void LogShortRead(const char *api, size_t bytesRead, uint32_t desiredSize, size_t fileSize,
    size_t fileOffset)
{
    IMAGE_LOGW("[FileSourceStream]short read, api:%{public}s, bytesRead:%{public}zu, "
        "desiredSize:%{public}u, fileSize:%{public}zu, fileOffset:%{public}zu",
        api, bytesRead, desiredSize, fileSize, fileOffset);
}

bool FileSourceStream::GetData(uint32_t desiredSize, uint8_t *outBuffer, uint32_t bufferSize, uint32_t &readSize)
{
    readStarted_ = true;
    if (fileSize_ == fileOffset_) {
        readExhausted_ = true;
        IMAGE_LOGE("[FileSourceStream]read data finish, offset:%{public}zu ,dataSize%{public}zu.",
            fileOffset_, fileSize_);
        return false;
    }
    CHECK_ERROR_RETURN_RET(filePtr_ == nullptr, false);
    if (desiredSize > (fileSize_ - fileOffset_)) {
        desiredSize = fileSize_ - fileOffset_;
    }
    size_t bytesRead = fread(outBuffer, sizeof(outBuffer[0]), desiredSize, filePtr_);
    if (bytesRead < desiredSize) {
        LogShortRead("outBuffer", bytesRead, desiredSize, fileSize_, fileOffset_);
        int fRes = ferror(filePtr_);
        CHECK_DEBUG_RETURN_RET_LOG(fRes, false, "fread failed, ferror:%{public}d", fRes);
    }
    readSize = bytesRead;
    return true;
}

bool FileSourceStream::GetData(uint32_t desiredSize, DataStreamBuffer &outData)
{
    readStarted_ = true;
    if (fileSize_ == fileOffset_) {
        readExhausted_ = true;
        IMAGE_LOGE("[FileSourceStream]read finish, offset:%{public}zu ,dataSize%{public}zu.",
            fileOffset_, fileSize_);
        return false;
    }

    if (desiredSize == 0 || desiredSize > MALLOC_MAX_LENTH) {
        IMAGE_LOGE("[FileSourceStream]Invalid value, desiredSize out of size.");
        return false;
    }
    CHECK_ERROR_RETURN_RET(filePtr_ == nullptr, false);

    ResetReadBuffer();
    readBuffer_ = static_cast<uint8_t *>(malloc(desiredSize));
    if (readBuffer_ == nullptr) {
        IMAGE_LOGE("[FileSourceStream]malloc the desiredSize fail.");
        return false;
    }
    outData.bufferSize = desiredSize;
    if (desiredSize > (fileSize_ - fileOffset_)) {
        desiredSize = fileSize_ - fileOffset_;
    }
    size_t bytesRead = fread(readBuffer_, sizeof(uint8_t), desiredSize, filePtr_);
    if (bytesRead < desiredSize) {
        LogShortRead("outData", bytesRead, desiredSize, fileSize_, fileOffset_);
        int fRes = ferror(filePtr_);
        if (fRes) {
            IMAGE_LOGD("fread failed, ferror:%{public}d", fRes);
            free(readBuffer_);
            readBuffer_ = nullptr;
            return false;
        }
    }
    outData.inputStreamBuffer = static_cast<uint8_t *>(readBuffer_);
    outData.dataSize = bytesRead;
    return true;
}

size_t FileSourceStream::GetStreamSize()
{
    return fileSize_ - fileOriginalOffset_;
}

static bool DupFd(FILE *f, int &res)
{
    res = fileno(f);
    CHECK_ERROR_RETURN_RET_LOG(res < 0, false, "[FileSourceStream]Fail to fileno fd.");
    res = dup(res);
    CHECK_ERROR_RETURN_RET_LOG(res < 0, false, "[FileSourceStream]Fail to dup fd.");
#if !defined(CROSS_PLATFORM)
    fdsan_exchange_owner_tag(res, 0, FILE_SOURCE_FDSAN_TAG);
#endif
    return true;
}

uint8_t *FileSourceStream::GetDataPtr()
{
    return GetDataPtr(false);
}

uint8_t *FileSourceStream::GetDataPtr(bool populate)
{
    if (fileData_ != nullptr) {
        return fileData_;
    }

    CHECK_ERROR_RETURN_RET(filePtr_ == nullptr, nullptr);
    CHECK_ERROR_RETURN_RET(fileSize_ < fileOriginalOffset_, nullptr);
#ifdef SUPPORT_MMAP
    // The local copy may have changed since the stream was opened. Probe only on direct access.
    if (useMmap_ && ShouldUseMmap(fileno(filePtr_))) {
        size_t actualFileSize = 0;
        CHECK_ERROR_RETURN_RET_LOG(!ImageUtils::GetFileSize(fileno(filePtr_), actualFileSize) ||
            fileSize_ > actualFileSize, nullptr, "[FileSourceStream] Invalid mmap range.");
        CHECK_ERROR_RETURN_RET(!DupFd(filePtr_, mmapFd_), nullptr);
        auto mmptr = ::mmap(nullptr, fileSize_ - fileOriginalOffset_, PROT_READ,
            populate ? MAP_SHARED | MAP_POPULATE : MAP_SHARED, mmapFd_, fileOriginalOffset_);
        if (mmptr != MAP_FAILED) {
            fileData_ = static_cast<uint8_t*>(mmptr);
            directAccess_ = true;
            return fileData_;
        }
        IMAGE_LOGE("[FileSourceStream] mmap failed, errno:%{public}d", errno);
        fdsan_close_with_tag(mmapFd_, FILE_SOURCE_FDSAN_TAG);
        mmapFd_ = -1;
    }
#endif
    useMmap_ = false;
    fileData_ = ReadWholeStreamToBuffer();
    if (fileData_ == nullptr) {
        return nullptr;
    }
    directAccess_ = true;
    return fileData_;
}

uint8_t *FileSourceStream::ReadWholeStreamToBuffer()
{
    size_t streamSize = GetStreamSize();
    CHECK_ERROR_RETURN_RET_LOG(streamSize > UINT32_MAX, nullptr, "[FileSourceStream] GetStreamSize overflow");
    // For an fd+offset+length source the extent is caller supplied and is not reconciled with the
    // real file when the stream is created; validate it here (as the mmap branch does) so a small
    // file cannot force a huge heap allocation.
    size_t actualFileSize = 0;
    CHECK_ERROR_RETURN_RET_LOG(filePtr_ == nullptr || !ImageUtils::GetFileSize(fileno(filePtr_), actualFileSize) ||
        fileSize_ > actualFileSize, nullptr, "[FileSourceStream] Invalid heap read range.");
    uint32_t size = static_cast<uint32_t>(streamSize);
    uint8_t* buffer = new (std::nothrow) uint8_t [size];
    if (buffer == nullptr) {
        IMAGE_LOGE("[FileSourceStream] Failed to new stream buffer.");
        return nullptr;
    }
    uint32_t savedPosition = Tell();
    if (!Seek(0)) {
        IMAGE_LOGE("[FileSourceStream] GetDataPtr seek start failed.");
        delete[] buffer;
        return nullptr;
    }
    uint32_t readSize = 0;
    bool retRead = Read(size, buffer, size, readSize);
    // A short read means the file changed between the size check and the read: the buffer tail would
    // otherwise be uninitialized heap memory that the decoder treats as valid stream data.
    bool shortRead = readSize != size;
    if (!Seek(savedPosition) || !retRead || shortRead) {
        IMAGE_LOGE("[FileSourceStream] GetDataPtr read failed, readSize:%{public}u size:%{public}u.",
            readSize, size);
        delete[] buffer;
        return nullptr;
    }
    IMAGE_LOGD("[FileSourceStream] UseMmap is false, read buffer success.");
    return buffer;
}

uint32_t FileSourceStream::GetStreamType()
{
    return ImagePlugin::FILE_STREAM_TYPE;
}

SourceStream::ReadState FileSourceStream::GetReadState()
{
    const size_t streamSize = GetStreamSize();
    // 流大小未知时无法判定完整性。
    if (streamSize == static_cast<size_t>(-1)) {
        return ReadState::UNKNOWN;
    }
    // 空源没有任何可读数据，不能按"已读完"计。
    if (streamSize == 0) {
        return ReadState::INCOMPLETE;
    }
    // 直接访问已把整段源流一次性交给解码器，是否解析完由解码器决定，此处按输入已全部提供计。
    if (directAccess_) {
        return ReadState::COMPLETE;
    }
    // 尚未发生顺序读取时游标不反映进度。
    if (!readStarted_) {
        return ReadState::UNKNOWN;
    }
    // 读完后的流尾探测读也会置位 readExhausted_，该标志仅作诊断，不参与完整性判定。
    if (readExhausted_ && static_cast<size_t>(Tell()) < streamSize) {
        IMAGE_LOGD("[FileSourceStream]read reached stream end before cursor, tell:%{public}u, size:%{public}zu.",
            Tell(), streamSize);
    }
    // 顺序读以游标是否到达流尾判定：读完（含流尾探测读）为完整，提前停止为不完整。
    return (static_cast<size_t>(Tell()) >= streamSize) ? ReadState::COMPLETE : ReadState::INCOMPLETE;
}

std::string FileSourceStream::GetReadMode()
{
    // 仅在实际通过 mmap 建立直接访问后报告 mmap，其余读取均按顺序读统计。
    return (directAccess_ && useMmap_) ? "mmap" : "sequential";
}

void FileSourceStream::ResetReadBuffer()
{
    if (readBuffer_ != nullptr) {
        free(readBuffer_);
        readBuffer_ = nullptr;
    }
    if (fileData_ != nullptr && !mmapFdPassedOn_ && useMmap_ && fileOriginalOffset_ <= fileSize_) {
#ifdef SUPPORT_MMAP
        ::munmap(fileData_, fileSize_ - fileOriginalOffset_);
        fdsan_close_with_tag(mmapFd_, FILE_SOURCE_FDSAN_TAG);
#endif
    }
    if (!useMmap_) {
        delete [] fileData_;
    }
    fileData_ = nullptr;
}

int FileSourceStream::GetMMapFd()
{
    mmapFdPassedOn_ = true;
    return mmapFd_;
}

bool FileSourceStream::GetFileSnapshot(int fd, FileSnapshot &snapshot)
{
#ifdef SUPPORT_MMAP
    CHECK_ERROR_RETURN_RET(fd < 0, false);
    struct stat st = {};
    CHECK_ERROR_RETURN_RET(fstat(fd, &st) != 0, false);
    snapshot.dev = static_cast<uint64_t>(st.st_dev);
    snapshot.ino = static_cast<uint64_t>(st.st_ino);
    snapshot.size = static_cast<int64_t>(st.st_size);
    snapshot.mtimeSec = static_cast<int64_t>(st.st_mtim.tv_sec);
    snapshot.mtimeNsec = static_cast<int64_t>(st.st_mtim.tv_nsec);
    return true;
#else
    (void)fd;
    (void)snapshot;
    return false;
#endif
}

bool FileSourceStream::GetFileBackingInfo(FileBackingInfo &info) const
{
    CHECK_ERROR_RETURN_RET(!hasSnapshot_ || filePtr_ == nullptr || fileSize_ <= fileOriginalOffset_, false);
    int fd = fileno(filePtr_);
    CHECK_ERROR_RETURN_RET(fd < 0, false);
    info.fd = fd;
    info.offset = fileOriginalOffset_;
    info.length = fileSize_ - fileOriginalOffset_;
    info.snapshot = snapshot_;
    return true;
}

#ifdef SUPPORT_MMAP
static bool HasLocalCopy(int fd, bool hmdfsLocal)
{
    // CloudDisk returns the location as a single digit, optionally followed by a terminator.
    char value[CLOUD_ATTR_NUL_TERMINATED_LEN] = {};
    const ssize_t len = fgetxattr(fd, CLOUD_LOCATION_XATTR, value, sizeof(value));
    if (len < 0) {
        return hmdfsLocal && errno == ENODATA;
    }
    if (len != 1 && !(len == CLOUD_ATTR_NUL_TERMINATED_LEN && value[1] == '\0')) {
        return false;
    }
    return value[0] == CLOUD_LOCATION_LOCAL || value[0] == CLOUD_LOCATION_BOTH;
}
#endif

bool FileSourceStream::ShouldUseMmap(int fd)
{
#ifdef SUPPORT_MMAP
    struct statfs fs = {};
    if (fstatfs(fd, &fs) == 0) {
        switch (static_cast<uint32_t>(fs.f_type)) {
            case F2FS_SUPER_MAGIC:
            case EXT4_SUPER_MAGIC:
#ifdef EROFS_SUPER_MAGIC_V1
            case EROFS_SUPER_MAGIC_V1:
#endif
                return true;
            case FUSE_SUPER_MAGIC:
                // cloud_fuse lacks the HMDFS ioctl. A cloud-only mapping can fault with SIGBUS.
                return HasLocalCopy(fd, false);
            default:
                break;
        }
    }
    // HMDFS can report its own filesystem type. statfs success alone does not imply local data.
    int location = INVALID_POSITION;
    if (ioctl(fd, HMDFS_IOC_GET_LOCATION, &location) == IOCTL_SUCCESS) {
        return location == LOCAL_FILE_POSITION && HasLocalCopy(fd, true);
    }
    if (errno != ENOTTY && errno != EINVAL) {
        return false;
    }
    return HasLocalCopy(fd, false);
#else
    return false;
#endif
}

} // namespace Media
} // namespace OHOS
