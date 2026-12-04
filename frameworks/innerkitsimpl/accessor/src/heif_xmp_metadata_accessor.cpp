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

#include "heif_xmp_metadata_accessor.h"

#include "buffer_metadata_stream.h"
#include "heif_error.h"
#include "heif_image.h"
#include "heif_type.h"
#include "image_log.h"
#include "media_errors.h"
#include "xmp_metadata.h"

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "HeifXmpMetadataAccessor"

namespace OHOS {
namespace Media {
using namespace ImagePlugin;

constexpr size_t HEIF_MAX_XMP_SIZE = 2 * 1024 * 1024;

HeifXmpMetadataAccessor::HeifXmpMetadataAccessor(std::shared_ptr<MetadataStream> &stream)
{
    imageStream_ = stream;
}

HeifXmpMetadataAccessor::~HeifXmpMetadataAccessor() {}

uint32_t HeifXmpMetadataAccessor::Read()
{
    IMAGE_LOGD("HeifXmpMetadataAccessor::Read IN");
    CHECK_ERROR_RETURN_RET_LOG(imageStream_ == nullptr, ERR_IMAGE_SOURCE_DATA,
        "%{public}s imageStream is nullptr", __func__);

    std::shared_ptr<HeifParser> parser;
    heif_error parseRet = HeifParser::MakeFromMemory(imageStream_->GetAddr(), imageStream_->GetSize(), false, &parser);
    CHECK_ERROR_RETURN_RET_LOG(parseRet != heif_error_ok, ERR_IMAGE_SOURCE_DATA,
        "%{public}s failed to parse HEIF data", __func__);

    std::vector<uint8_t> xmpData;
    CHECK_ERROR_RETURN_RET_LOG(!GetXmpItemData(parser, xmpData), ERR_XMP_NOT_FOUND,
        "%{public}s no XMP metadata found in HEIF image", __func__);
    CHECK_ERROR_RETURN_RET_LOG(xmpData.size() > HEIF_MAX_XMP_SIZE, ERR_IMAGE_SOURCE_DATA,
        "%{public}s xmp size %{public}zu exceeds limit", __func__, xmpData.size());

    xmpMetadata_ = std::make_shared<XMPMetadata>();
    uint32_t status = xmpMetadata_->SetBlob(xmpData.data(), xmpData.size());
    CHECK_ERROR_RETURN_RET_LOG(status != SUCCESS, status,
        "%{public}s SetBlob failed: %{public}u", __func__, status);
    IMAGE_LOGD("HeifXmpMetadataAccessor::Read OUT");
    return SUCCESS;
}

uint32_t HeifXmpMetadataAccessor::Write()
{
    CHECK_ERROR_RETURN_RET_LOG(xmpMetadata_ == nullptr, ERR_MEDIA_NULL_POINTER,
        "%{public}s xmpMetadata is nullptr", __func__);

    std::string xmpXml;
    uint32_t status = xmpMetadata_->GetBlob(xmpXml);
    CHECK_ERROR_RETURN_RET_LOG(status != SUCCESS, status,
        "%{public}s GetBlob failed: %{public}u", __func__, status);
    CHECK_ERROR_RETURN_RET_LOG(xmpXml.empty(), ERR_XMP_NOT_FOUND,
        "%{public}s XMP blob is empty", __func__);

    std::vector<uint8_t> xmpData(xmpXml.begin(), xmpXml.end());
    return WriteMetadata(xmpData);
}

uint32_t HeifXmpMetadataAccessor::WriteMetadata(const std::vector<uint8_t> &xmpData)
{
    CHECK_ERROR_RETURN_RET_LOG(imageStream_ == nullptr, ERR_IMAGE_SOURCE_DATA,
        "%{public}s imageStream is nullptr", __func__);
    CHECK_ERROR_RETURN_RET_LOG(xmpData.size() > HEIF_MAX_XMP_SIZE, ERR_IMAGE_SOURCE_DATA,
        "%{public}s xmp size %{public}zu exceeds limit", __func__, xmpData.size());

    std::shared_ptr<HeifParser> parser;
    heif_error parseRet = HeifParser::MakeFromMemory(imageStream_->GetAddr(), imageStream_->GetSize(), false, &parser);
    CHECK_ERROR_RETURN_RET_LOG(parseRet != heif_error_ok, ERR_IMAGE_SOURCE_DATA,
        "%{public}s failed to parse HEIF data", __func__);

    auto image = parser->GetPrimaryImage();
    CHECK_ERROR_RETURN_RET_LOG(image == nullptr, ERR_IMAGE_SOURCE_DATA,
        "%{public}s primary image is nullptr", __func__);

    heif_item_id xmpItemId = 0;
    if (GetXmpItemIdByHeifParser(parser, xmpItemId)) {
        heif_error ret = parser->UpdateXmpMetadata(image, xmpData.data(), xmpData.size(), xmpItemId);
        CHECK_ERROR_RETURN_RET_LOG(ret != heif_error_ok, ERR_IMAGE_SOURCE_DATA,
            "%{public}s failed to update XMP metadata", __func__);
    } else {
        heif_error ret = parser->SetXmpMetadata(image, xmpData.data(), xmpData.size());
        CHECK_ERROR_RETURN_RET_LOG(ret != heif_error_ok, ERR_IMAGE_SOURCE_DATA,
            "%{public}s failed to set XMP metadata", __func__);
    }

    HeifStreamWriter writer;
    heif_error writeRet = parser->Write(writer);
    CHECK_ERROR_RETURN_RET_LOG(writeRet != heif_error_ok, ERR_IMAGE_SOURCE_DATA,
        "%{public}s failed to write HEIF, error: %{public}d", __func__, writeRet);
    size_t dataSize = writer.GetDataSize();
    CHECK_ERROR_RETURN_RET_LOG(dataSize == 0, ERR_IMAGE_SOURCE_DATA,
        "%{public}s written data size is 0", __func__);

    const uint8_t *buf = writer.GetData().data();
    CHECK_ERROR_RETURN_RET_LOG(buf == nullptr, ERR_IMAGE_SOURCE_DATA,
        "%{public}s written data buffer is nullptr", __func__);

    BufferMetadataStream tmpBufStream;
    CHECK_ERROR_RETURN_RET_LOG(tmpBufStream.Write(const_cast<uint8_t *>(buf), dataSize) < 0, ERR_IMAGE_SOURCE_DATA,
        "%{public}s failed to cache rebuilt HEIF data", __func__);
    CHECK_ERROR_RETURN_RET_LOG(imageStream_->Seek(0, SeekPos::BEGIN) < 0, ERR_IMAGE_SOURCE_DATA,
        "%{public}s failed to seek stream to begin", __func__);
    CHECK_ERROR_RETURN_RET_LOG(!imageStream_->CopyFrom(tmpBufStream), ERR_IMAGE_SOURCE_DATA,
        "%{public}s failed to copy rebuilt data back to stream", __func__);
    return SUCCESS;
}

bool HeifXmpMetadataAccessor::GetXmpItemData(std::shared_ptr<HeifParser> &parser, std::vector<uint8_t> &xmpData)
{
    heif_item_id xmpItemId = 0;
    if (!GetXmpItemIdByHeifParser(parser, xmpItemId)) {
        return false;
    }
    return parser->GetItemData(xmpItemId, &xmpData) == heif_error_ok;
}

bool HeifXmpMetadataAccessor::GetXmpItemIdByHeifParser(std::shared_ptr<HeifParser> &parser,
    heif_item_id &xmpItemId)
{
    auto image = parser->GetPrimaryImage();
    if (image == nullptr) {
        return false;
    }
    auto xmpMeta = parser->ExtractXmpMetadata(image);
    if (xmpMeta == nullptr) {
        return false;
    }
    xmpItemId = xmpMeta->itemId;
    return true;
}
} // namespace Media
} // namespace OHOS
