/*
 * Copyright (C) 2024 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <cstdint>
#include <limits>
#include <vector>

#include "buffer_metadata_stream.h"
#include "cr3_parser.h"
#include "heif_error.h"
#include "heif_exif_metadata_accessor.h"
#include "heif_image.h"
#include "heif_type.h"
#include "image_log.h"
#include "media_errors.h"
#include "tiff_parser.h"

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "HeifExifMetadataAccessor"

namespace OHOS {
namespace Media {
using namespace ImagePlugin;

const auto EXIF_ID = "Exif\0\0";

HeifExifMetadataAccessor::HeifExifMetadataAccessor(std::shared_ptr<MetadataStream> &stream)
    : AbstractExifMetadataAccessor(stream)
{}

HeifExifMetadataAccessor::~HeifExifMetadataAccessor() {}

uint32_t HeifExifMetadataAccessor::Read()
{
    std::shared_ptr<HeifParser> parser;
    heif_error parseRet = HeifParser::MakeFromMemory(imageStream_->GetAddr(), imageStream_->GetSize(), false, &parser);
    if (parseRet != heif_error_ok) {
        if (ReadCr3() == SUCCESS) {
            return SUCCESS;
        }
        IMAGE_LOGE("The image source data is incorrect.");
        return ERR_IMAGE_SOURCE_DATA;
    }

    DataBuf dataBuf;
    if (!GetExifItemData(parser, dataBuf)) {
        IMAGE_LOGD("The EXIF value is invalid.");
        return ERR_IMAGE_SOURCE_DATA;
    }

    size_t byteOrderPos;
    CHECK_ERROR_RETURN_RET_LOG(!CheckTiffPos(const_cast<byte *>(dataBuf.CData()), dataBuf.Size(), byteOrderPos),
        ERR_IMAGE_SOURCE_DATA, "Failed to parse Exif metadata: cannot find tiff byte order");
    ExifData *exifData = nullptr;
    TiffParser::Decode(dataBuf.CData(byteOrderPos), dataBuf.Size() - byteOrderPos, &exifData);
    CHECK_ERROR_RETURN_RET_LOG(exifData == nullptr, ERR_EXIF_DECODE_FAILED, "Decode tiffBuf error.");
    tiffOffset_ = tiffOffset_ + static_cast<long>(byteOrderPos);
    exifMetadata_ = std::make_shared<ExifMetadata>(exifData);
    return SUCCESS;
}

bool HeifExifMetadataAccessor::ReadBlob(DataBuf &blob)
{
    return false;
}

uint32_t HeifExifMetadataAccessor::Write()
{
    auto exfiMetadata = this->Get();
    if (exfiMetadata == nullptr) {
        IMAGE_LOGE("Heif metadata are not supported.");
        return ERR_IMAGE_DECODE_EXIF_UNSUPPORT;
    }

    ExifData *exifData = exfiMetadata->GetExifData();
    if (exifData == nullptr) {
        IMAGE_LOGE("Heif Exif format are not supported.");
        return ERR_IMAGE_DECODE_EXIF_UNSUPPORT;
    }

    uint_8 *dataBlob = nullptr;
    uint32_t size = 0;
    TiffParser::Encode(&dataBlob, size, exifData);

    CHECK_ERROR_RETURN_RET_LOG(dataBlob == nullptr, ERR_MEDIA_WRITE_PARCEL_FAIL, "Failed to encode exif matatdata.");

    size_t byteOrderPos;
    DataBuf dataBuf(dataBlob, size);
    if (!CheckTiffPos(const_cast<byte *>(dataBuf.CData()), dataBuf.Size(), byteOrderPos)) {
        return ERR_MEDIA_WRITE_PARCEL_FAIL;
    }
    if (dataBlob != nullptr) {
        free(dataBlob);
        dataBlob = nullptr;
    }
    return WriteMetadata(dataBuf);
}

uint32_t HeifExifMetadataAccessor::WriteMetadata(DataBuf &dataBuf)
{
    std::shared_ptr<ImagePlugin::HeifParser> parser;
    heif_error parseRet = HeifParser::MakeFromMemory(imageStream_->GetAddr(), imageStream_->GetSize(), false, &parser);
    if (parseRet != heif_error_ok) {
        IMAGE_LOGE("The EXIF data failed to parser.");
        return ERR_IMAGE_DECODE_EXIF_UNSUPPORT;
    }

    auto image = parser->GetPrimaryImage();
    CHECK_ERROR_RETURN_RET_LOG(image == nullptr, ERR_IMAGE_SOURCE_DATA,
        "%{public}s primary image is nullptr", __func__);
    ImagePlugin::heif_item_id exifItemId;

    if (GetExifItemIdByHeifParser(parser, exifItemId)) {
        if (parser->UpdateExifMetadata(image, dataBuf.CData(), dataBuf.Size(), exifItemId)
                        != heif_error::heif_error_ok) {
            IMAGE_LOGE("The EXIF data failed to update values.");
            return ERR_IMAGE_DECODE_EXIF_UNSUPPORT;
        }
    } else {
        if (parser->SetExifMetadata(image, dataBuf.CData(), dataBuf.Size())
                        != heif_error::heif_error_ok) {
            IMAGE_LOGE("The EXIF data failed to set values.");
            return ERR_IMAGE_DECODE_EXIF_UNSUPPORT;
        }
    }

    HeifStreamWriter writer;
    heif_error writeRet = parser->Write(writer);
    CHECK_ERROR_RETURN_RET_LOG(writeRet != heif_error_ok, ERR_IMAGE_DECODE_EXIF_UNSUPPORT,
        "Failed to write HEIF metadata, error: %{public}d", writeRet);
    size_t dataSize = writer.GetDataSize();
    CHECK_ERROR_RETURN_RET_LOG(dataSize == 0, ERR_IMAGE_DECODE_EXIF_UNSUPPORT,
        "The EXIF data failed to be written to the file.");

    const uint8_t *buf = writer.GetData().data();
    CHECK_ERROR_RETURN_RET(buf == nullptr, ERR_IMAGE_DECODE_EXIF_UNSUPPORT);

    BufferMetadataStream tmpBufStream;
    tmpBufStream.Write(const_cast<uint8_t *>(buf), dataSize);
    imageStream_->Seek(0, SeekPos::BEGIN);
    imageStream_->CopyFrom(tmpBufStream);
    return SUCCESS;
}

uint32_t HeifExifMetadataAccessor::WriteBlob(DataBuf &blob)
{
    return SUCCESS;
}

bool HeifExifMetadataAccessor::CheckTiffPos(byte *buff, size_t size, size_t &byteOrderPos)
{
    if (buff == nullptr) {
        return false;
    }

    // find the byte order "II 0x2a00" "MM 0x002a"
    byteOrderPos = TiffParser::FindTiffPos(buff, size);
    if (byteOrderPos == std::numeric_limits<size_t>::max()) {
        return false;
    }
    return true;
}

bool HeifExifMetadataAccessor::GetExifItemData(std::shared_ptr<HeifParser> &parser, DataBuf &dataBuf)
{
    ImagePlugin::heif_item_id exifItemId = 0xffff;
    if (!GetExifItemIdByHeifParser(parser, exifItemId)) {
        return false;
    }

    std::vector<uint8_t> item;
    CHECK_ERROR_RETURN_RET(parser->GetItemData(exifItemId, &item) != heif_error::heif_error_ok, false);
    tiffOffset_ = parser->GetTiffOffset();
    dataBuf = DataBuf(item.data(), item.size());
    return true;
}

bool HeifExifMetadataAccessor::GetExifItemIdByHeifParser(std::shared_ptr<ImagePlugin::HeifParser> &parser,
    ImagePlugin::heif_item_id &exifItemId)
{
    auto image = parser->GetPrimaryImage();
    CHECK_ERROR_RETURN_RET_LOG(image == nullptr, false, "%{public}s primary image is nullptr", __func__);
    const std::vector<std::shared_ptr<HeifMetadata>> metadata = image->GetAllMetadata();
    for (auto meta: metadata) {
        if (meta == nullptr) {
            continue;
        }

        if (meta->itemType == EXIF_ID) {
            exifItemId = meta->itemId;
            return true;
        }
    }
    return false;
}

uint32_t HeifExifMetadataAccessor::ReadCr3()
{
    if (imageStream_ == nullptr) {
        return ERR_IMAGE_SOURCE_DATA;
    }
    std::shared_ptr<Cr3Parser> parser = nullptr;
    heif_error parseRet = Cr3Parser::MakeFromMemory(imageStream_->GetAddr(), imageStream_->GetSize(), false, parser);
    if (parseRet != heif_error_ok || parser == nullptr) {
        return ERR_IMAGE_SOURCE_DATA;
    }

    std::vector<std::vector<uint8_t>> exifDataSet;
    exifDataSet.emplace_back(parser->GetExifDataIfd0());
    exifDataSet.emplace_back(parser->GetExifDataIfdExif());
    exifDataSet.emplace_back(parser->GetExifDataIfdGps());

    // Each CMT box has its own TIFF header, so translate each blob's entry offsets to file offsets and record
    // one base per IFD; a single tiffOffset_ cannot describe IFD0/Exif/GPS at the same time.
    std::vector<uint64_t> dataOffsets = parser->GetExifDataOffsets();
    constexpr size_t CR3_IFD0_INDEX = 0;
    constexpr size_t CR3_EXIF_INDEX = 1;
    constexpr size_t CR3_GPS_INDEX = 2;
    std::vector<uint32_t> ifdBaseOffsets;
    ifdBaseOffsets.reserve(exifDataSet.size());
    for (size_t i = 0; i < exifDataSet.size(); ++i) {
        size_t byteOrderPos = TiffParser::FindTiffPos(exifDataSet[i].data(), exifDataSet[i].size());
        bool invalidOffset = byteOrderPos == std::numeric_limits<size_t>::max() || i >= dataOffsets.size();
        uint64_t baseOffset = invalidOffset ? 0 : dataOffsets[i] + byteOrderPos;
        ifdBaseOffsets.push_back(baseOffset > UINT32_MAX ? 0 : static_cast<uint32_t>(baseOffset));
    }

    ExifData *exifData = nullptr;
    TiffParser::Decode(exifDataSet, &exifData);
    CHECK_ERROR_RETURN_RET_LOG(exifData == nullptr, ERR_EXIF_DECODE_FAILED, "Decode mutiple tiffBuf for cr3 error.");
    exifMetadata_ = std::make_shared<ExifMetadata>(exifData);
    if (exifMetadata_ != nullptr) {
        // exifDataSet order is IFD0, Exif, GPS; ExifMetadata maps them onto the libexif IFD enum.
        exifMetadata_->SetFilterAreaBaseOffsets(ifdBaseOffsets[CR3_IFD0_INDEX], ifdBaseOffsets[CR3_EXIF_INDEX],
            ifdBaseOffsets[CR3_GPS_INDEX]);
    }
    return SUCCESS;
}
} // namespace Media
} // namespace OHOS
