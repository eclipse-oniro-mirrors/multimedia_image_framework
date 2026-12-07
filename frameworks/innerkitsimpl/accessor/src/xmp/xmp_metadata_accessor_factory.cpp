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

#include "xmp_metadata_accessor_factory.h"

#include "buffer_metadata_stream.h"
#include "file_metadata_stream.h"
#include "heif_xmp_metadata_accessor.h"
#include "image_log.h"
#include "image_mime_type.h"
#include "xmpsdk_xmp_metadata_accessor.h"

#include <unordered_map>
#include <unordered_set>

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "XMPMetadataAccessorFactory"

namespace OHOS {
namespace Media {

namespace {
struct XMPSource {
    XMPMetadataAccessor::IOType ioType = XMPMetadataAccessor::IOType::UNKNOWN;
    const uint8_t *data = nullptr;
    uint32_t size = 0;
    std::string filePath;
    int32_t fd = -1;
};

static bool IsXMPSdkSupportedMimeType(XMPAccessMode mode, const std::string &mimeType)
{
    static const std::unordered_map<XMPAccessMode, std::unordered_set<std::string>> kFormatMap = {
        {XMPAccessMode::READ_ONLY_XMP,
            {IMAGE_JPEG_FORMAT, IMAGE_PNG_FORMAT, IMAGE_GIF_FORMAT, IMAGE_TIFF_FORMAT, IMAGE_DNG_FORMAT}},
        {XMPAccessMode::READ_WRITE_XMP,
            {IMAGE_JPEG_FORMAT, IMAGE_PNG_FORMAT, IMAGE_GIF_FORMAT}},
    };

    auto it = kFormatMap.find(mode);
    if (it == kFormatMap.end()) {
        return false;
    }
    return it->second.find(mimeType) != it->second.end();
}

static std::unique_ptr<XMPMetadataAccessor> CreateHeifXmpAccessor(const XMPSource &source, XMPAccessMode mode)
{
    std::shared_ptr<MetadataStream> stream;
    OpenMode openMode = (mode == XMPAccessMode::READ_ONLY_XMP) ? OpenMode::Read : OpenMode::ReadWrite;
    switch (source.ioType) {
        case XMPMetadataAccessor::IOType::XMP_BUFFER_IO:
            CHECK_ERROR_RETURN_RET_LOG(mode == XMPAccessMode::READ_WRITE_XMP, nullptr,
                "%{public}s read-write mode is not supported for const buffer input", __func__);
            stream = std::make_shared<BufferMetadataStream>(
                const_cast<uint8_t *>(source.data), source.size, BufferMetadataStream::MemoryMode::Fix);
            openMode = OpenMode::Read;
            break;
        case XMPMetadataAccessor::IOType::XMP_FILE_PATH:
            stream = std::make_shared<FileMetadataStream>(source.filePath);
            break;
        case XMPMetadataAccessor::IOType::XMP_FD_IO:
            stream = std::make_shared<FileMetadataStream>(source.fd);
            break;
        default:
            IMAGE_LOGE("%{public}s HEIF XMP unsupported ioType=%{public}hhu",
                __func__, static_cast<uint8_t>(source.ioType));
            return nullptr;
    }
    CHECK_ERROR_RETURN_RET_LOG(stream == nullptr, nullptr, "%{public}s failed to create MetadataStream", __func__);
    if (!stream->Open(openMode)) {
        IMAGE_LOGE("%{public}s failed to open MetadataStream", __func__);
        return nullptr;
    }
    auto accessor = std::make_unique<HeifXmpMetadataAccessor>(stream);
    return accessor;
}

static std::unique_ptr<XMPMetadataAccessor> CreateByMimeType(const XMPSource &source, XMPAccessMode mode,
    const std::string &mimeType)
{
    // HEIF/HEIC: not supported by XMP SDK, use HeifXmpMetadataAccessor for box-level read/write
    if (mimeType == IMAGE_HEIF_FORMAT || mimeType == IMAGE_HEIC_FORMAT) {
        return CreateHeifXmpAccessor(source, mode);
    }

    if (IsXMPSdkSupportedMimeType(mode, mimeType)) {
        switch (source.ioType) {
            case XMPMetadataAccessor::IOType::XMP_BUFFER_IO:
                return XMPSdkXMPMetadataAccessor::Create(source.data, source.size, mode, mimeType);
            case XMPMetadataAccessor::IOType::XMP_FILE_PATH:
                return XMPSdkXMPMetadataAccessor::Create(source.filePath, mode, mimeType);
            case XMPMetadataAccessor::IOType::XMP_FD_IO:
                return XMPSdkXMPMetadataAccessor::Create(source.fd, mode, mimeType);
            default:
                return nullptr;
        }
    }

    IMAGE_LOGE("%{public}s unsupported mimeType=%{public}s for mode=%{public}d", __func__, mimeType.c_str(),
        static_cast<int32_t>(mode));
    return nullptr;
}
} // anonymous namespace

std::unique_ptr<XMPMetadataAccessor> XMPMetadataAccessorFactory::Create(const uint8_t *data, uint32_t size,
    XMPAccessMode mode, const std::string &mimeType)
{
    CHECK_ERROR_RETURN_RET_LOG(data == nullptr || size == 0, nullptr, "%{public}s invalid buffer input", __func__);

    XMPSource source;
    source.ioType = XMPMetadataAccessor::IOType::XMP_BUFFER_IO;
    source.data = data;
    source.size = size;
    return CreateByMimeType(source, mode, mimeType);
}

std::unique_ptr<XMPMetadataAccessor> XMPMetadataAccessorFactory::Create(const std::string &filePath,
    XMPAccessMode mode, const std::string &mimeType)
{
    CHECK_ERROR_RETURN_RET_LOG(filePath.empty(), nullptr, "%{public}s filePath is empty", __func__);

    XMPSource source;
    source.ioType = XMPMetadataAccessor::IOType::XMP_FILE_PATH;
    source.filePath = filePath;
    return CreateByMimeType(source, mode, mimeType);
}

std::unique_ptr<XMPMetadataAccessor> XMPMetadataAccessorFactory::Create(int32_t fileDescriptor, XMPAccessMode mode,
    const std::string &mimeType)
{
    CHECK_ERROR_RETURN_RET_LOG(fileDescriptor < 0, nullptr, "%{public}s fileDescriptor is invalid", __func__);

    XMPSource source;
    source.ioType = XMPMetadataAccessor::IOType::XMP_FD_IO;
    source.fd = fileDescriptor;
    return CreateByMimeType(source, mode, mimeType);
}
} // namespace Media
} // namespace OHOS
