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

#include "jpeg_exif_metadata_accessor.h"

#include <libexif/exif-data.h>

#include "file_metadata_stream.h"
#include "image_log.h"
#include "media_errors.h"
#include "tiff_parser.h"

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "JpegExifMetadataAccessor"

namespace OHOS {
namespace Media {
namespace {
using uint_8 = byte;
constexpr byte JPEG_MARKER_APP0 = 0xe0;
constexpr byte JPEG_MARKER_APP1 = 0xe1;
constexpr byte JPEG_MARKER_SOI = 0xd8;
constexpr byte JPEG_MARKER_EOI = 0xd9;
constexpr byte JPEG_MARKER_RST1 = 0xd0;
constexpr byte JPEG_MARKER_SOS = 0xda;
constexpr auto EXIF_ID = "Exif\0\0";
constexpr auto EXIF_BLOB_OFFSET = 2;
constexpr auto EXIF_ID_LENGTH = 2;
constexpr auto SEGMENT_LENGTH_SIZE = 2;
constexpr auto READ_BYTES = 2;
constexpr auto JPEG_HEADER_LENGTH = 2;
constexpr auto EXIF_ID_SIZE = 6;
constexpr auto APP1_EXIF_LENGTH = 8;
constexpr auto APP1_HEADER_LENGTH = 10;
constexpr auto MARKER_LENGTH_SIZE = 4;
constexpr auto READ_WRITE_BLOCK_SIZE = 4096;
constexpr auto READ_WRITE_BLOCK_SIZE_NUM = 32;
constexpr auto JPEG_MARKER_HEADER = 0xff;
constexpr auto JPEG_DATA_MAX_SIZE = 0xffff;
}

JpegExifMetadataAccessor::JpegExifMetadataAccessor(std::shared_ptr<MetadataStream> &stream)
    : AbstractExifMetadataAccessor(stream)
{}

JpegExifMetadataAccessor::~JpegExifMetadataAccessor() {}

uint32_t JpegExifMetadataAccessor::Read()
{
    DataBuf dataBuf;
    if (!ReadBlob(dataBuf)) {
        IMAGE_LOGD("Failed to read data buffer from image stream.");
        return ERR_IMAGE_SOURCE_DATA;
    }

    ExifData *exifData = nullptr;
    TiffParser::DecodeJpegExif(reinterpret_cast<const unsigned char *>(dataBuf.CData()), dataBuf.Size(), &exifData);
    CHECK_ERROR_RETURN_RET_LOG(exifData == nullptr, ERR_EXIF_DECODE_FAILED,
        "Failed to decode EXIF data from image stream.");

    exifMetadata_ = std::make_shared<OHOS::Media::ExifMetadata>(exifData);

    return SUCCESS;
}

bool JpegExifMetadataAccessor::ReadBlob(DataBuf &blob)
{
    if (!imageStream_->IsOpen()) {
        IMAGE_LOGE("Output image stream is not open.");
        return false;
    }
    imageStream_->Seek(0, SeekPos::BEGIN);

    int marker = FindNextMarker();
    if (marker == EOF) {
        IMAGE_LOGE("Failed to find marker 0xff in image stream.");
        return false;
    }

    while ((marker != JPEG_MARKER_SOS) && (marker != JPEG_MARKER_EOI)) {
        if (marker == JPEG_MARKER_APP1) {
            const auto [sizeBuf, size] = ReadSegmentLength(marker);
            // A truncated or invalid length field must stop the scan instead of resynchronizing on payload bytes.
            if (size < SEGMENT_LENGTH_SIZE) {
                IMAGE_LOGE("Invalid APP1 segment length.");
                return false;
            }
            if (size >= APP1_EXIF_LENGTH) {
                blob.Resize(size - SEGMENT_LENGTH_SIZE);
            }
            const ssize_t expectedSize = static_cast<ssize_t>(size - SEGMENT_LENGTH_SIZE);
            if (size >= APP1_EXIF_LENGTH && imageStream_->Read(blob.Data(), expectedSize) != expectedSize) {
                IMAGE_LOGE("Failed to read APP1 segment from image stream.");
                return false;
            }
            if (size >= APP1_EXIF_LENGTH && (blob.CmpBytes(0, EXIF_ID, EXIF_ID_SIZE) == 0)) {
                tiffOffset_ = imageStream_->Tell() - static_cast<long>(blob.Size()) + EXIF_ID_SIZE;
                return true;
            }
        }

        marker = FindNextMarker();
        if (marker == EOF) {
            IMAGE_LOGE("Failed to find marker 0xff in image stream.");
            return false;
        }
    }
    IMAGE_LOGD("Failed to find APP1 in image stream.");
    return false;
}

uint32_t JpegExifMetadataAccessor::Write()
{
    uint8_t *dataBlob = nullptr;
    uint32_t size = 0;
    if (!GetExifEncodeBlob(&dataBlob, size)) {
        IMAGE_LOGE("Failed to encode metadata. Size: %{public}u", size);
        return ERR_MEDIA_VALUE_INVALID;
    }

    uint32_t result = UpdateData(dataBlob, size);

    if (dataBlob != nullptr) {
        free(dataBlob);
        dataBlob = nullptr;
    }

    return result;
}

uint32_t JpegExifMetadataAccessor::WriteBlob(DataBuf &blob)
{
    byte *dataBlob = nullptr;
    uint32_t size = 0;
    if (!GetExifBlob(blob, &dataBlob, size)) {
        IMAGE_LOGE("Blob data is empty. Size: %{public}u", size);
        return ERR_MEDIA_VALUE_INVALID;
    }

    return UpdateData(dataBlob, size);
}

int JpegExifMetadataAccessor::FindNextMarker() const
{
    int marker = -1;
    do {
        marker = imageStream_->ReadByte();
        if (marker == EOF) {
            return marker;
        }
    } while (marker != JPEG_MARKER_HEADER);

    do {
        marker = imageStream_->ReadByte();
        if (marker == EOF) {
            return marker;
        }
    } while (marker == JPEG_MARKER_HEADER);

    return marker;
}

bool HasLength(byte marker)
{
    if ((marker >= JPEG_MARKER_RST1) && (marker <= JPEG_MARKER_EOI)) {
        return false;
    }
    return true;
}

std::pair<std::array<byte, 2>, uint16_t> JpegExifMetadataAccessor::ReadSegmentLength(uint8_t marker) const
{
    std::array<byte, READ_BYTES> buf { 0, 0 };
    uint16_t size { 0 };
    if (HasLength(marker)) {
        const ssize_t expectedSize = static_cast<ssize_t>(buf.size());
        if (imageStream_->Read(buf.data(), buf.size()) != expectedSize) {
            IMAGE_LOGE("Failed to read segment length from image stream. Marker: %{public}u", marker);
            return { buf, size };
        }
        size = GetUShort(buf.data(), bigEndian);
    }
    return { buf, size };
}

DataBuf JpegExifMetadataAccessor::ReadNextSegment(byte marker)
{
    const auto [sizeBuf, size] = ReadSegmentLength(marker);
    if (!HasLength(marker)) {
        return DataBuf(0);
    }
    // A segment length is always at least SEGMENT_LENGTH_SIZE; a shorter value means the length field was
    // truncated or invalid and the caller must not rewrite the stream from it.
    if (size < SEGMENT_LENGTH_SIZE) {
        IMAGE_LOGE("Invalid jpeg segment length. Marker: %{public}u", marker);
        return DataBuf(0);
    }
    DataBuf buf(size);
    const ssize_t expectedSize = static_cast<ssize_t>(size - SEGMENT_LENGTH_SIZE);
    if (expectedSize > 0 && imageStream_->Read(buf.Data(SEGMENT_LENGTH_SIZE), expectedSize) != expectedSize) {
        IMAGE_LOGE("Failed to read segment from image stream. Marker: %{public}u", marker);
        return DataBuf(0);
    }
    // Keep the original length bytes, including for a legal zero payload segment.
    std::copy(sizeBuf.begin(), sizeBuf.end(), buf.Begin());

    return buf;
}

bool JpegExifMetadataAccessor::GetExifEncodeBlob(uint8_t **dataBlob, uint32_t &size)
{
    if (this->Get() == nullptr) {
        IMAGE_LOGE("EXIF metadata is empty.");
        return false;
    }

    ExifData *exifData = this->Get()->GetExifData();
    TiffParser::EncodeJpegExif(dataBlob, size, exifData);

    bool cond = dataBlob == nullptr || *dataBlob == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Failed to encode JPEG data.");

    return (size > 0);
}

bool JpegExifMetadataAccessor::GetExifBlob(const DataBuf &blob, uint8_t **dataBlob, uint32_t &size)
{
    if (blob.Empty()) {
        IMAGE_LOGE("EXIF blob data is empty.");
        return false;
    }

    *dataBlob = const_cast<byte *>(blob.CData());
    size = blob.Size();

    return true;
}

bool JpegExifMetadataAccessor::WriteHeader(BufferMetadataStream &bufStream)
{
    byte tmpBuf[JPEG_HEADER_LENGTH];
    tmpBuf[0] = JPEG_MARKER_HEADER;
    tmpBuf[1] = JPEG_MARKER_SOI;
    if (bufStream.Write(tmpBuf, JPEG_HEADER_LENGTH) != JPEG_HEADER_LENGTH) {
        return false;
    }

    return true;
}

std::tuple<size_t, size_t> JpegExifMetadataAccessor::GetInsertPosAndMarkerAPP1()
{
    size_t markerCount = 0;
    size_t skipExifSeqNum = -1;
    size_t insertPos = 0;
    size_t insertPosApp0 = 0;
    size_t insertPosApp1 = 0;

    imageStream_->Seek(0, SeekPos::BEGIN);

    int ret = FindNextMarker();
    CHECK_ERROR_RETURN_RET_LOG(ret == EOF, std::make_tuple(insertPos, skipExifSeqNum),
        "GetInsertPosAndMarkerAPP1 failed to find marker 0xff in image stream.");
    byte marker = static_cast<byte>(ret);
    while ((marker != JPEG_MARKER_SOS) && (marker != JPEG_MARKER_EOI)) {
        if (marker == JPEG_MARKER_APP0) {
            insertPosApp0 = markerCount + 1;
        } else if (marker == JPEG_MARKER_APP1) {
            DataBuf buf = ReadNextSegment(marker);
            if (buf.Empty()) {
                IMAGE_LOGE("Failed to read APP1 segment, stop scanning.");
                break;
            }
            if ((buf.Size() >= APP1_EXIF_LENGTH) && (buf.CmpBytes(EXIF_BLOB_OFFSET, EXIF_ID, EXIF_ID_SIZE) == 0)) {
                skipExifSeqNum = markerCount;
                insertPosApp1 = markerCount;
            }
        }

        if (HasLength(marker) && marker != JPEG_MARKER_APP1) {
            const auto [sizeBuf, size] = ReadSegmentLength(marker);
            if (size < SEGMENT_LENGTH_SIZE || imageStream_->Seek(size - SEGMENT_LENGTH_SIZE, SeekPos::CURRENT) == -1) {
                break;
            }
        }

        int ret = FindNextMarker();
        if (ret == EOF) {
            break;
        }
        marker = static_cast<byte>(ret);
        ++markerCount;
    }
    insertPos = insertPosApp1 == 0 ? insertPosApp0 : insertPosApp1;
    return std::make_tuple(insertPos, skipExifSeqNum);
}

bool JpegExifMetadataAccessor::WriteData(BufferMetadataStream &bufStream, uint8_t *dataBlob, uint32_t size)
{
    std::array<byte, APP1_HEADER_LENGTH> tmpBuf;
    tmpBuf[0] = JPEG_MARKER_HEADER;
    tmpBuf[1] = JPEG_MARKER_APP1;

    bool cond = size > (JPEG_DATA_MAX_SIZE - APP1_EXIF_LENGTH);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "JPEG EXIF size exceeds maximum limit. Size: %{public}u", size);

    ssize_t writeHeaderLength = MARKER_LENGTH_SIZE;
    ssize_t exifHeaderLength = EXIF_ID_LENGTH;

    CHECK_ERROR_RETURN_RET_LOG(dataBlob == nullptr, false, "Failed to write data blob. dataBlob is nullptr");
    if (size >= EXIF_ID_SIZE && memcmp(reinterpret_cast<char *>(dataBlob), EXIF_ID, EXIF_ID_SIZE) != 0) {
        writeHeaderLength = APP1_HEADER_LENGTH;
        exifHeaderLength = APP1_EXIF_LENGTH;
        std::copy_n(EXIF_ID, EXIF_ID_SIZE, tmpBuf.data() + MARKER_LENGTH_SIZE);
    }

    US2Data(tmpBuf.data() + EXIF_BLOB_OFFSET, static_cast<uint16_t>(size + exifHeaderLength), bigEndian);
    if (bufStream.Write(tmpBuf.data(), writeHeaderLength) != writeHeaderLength) {
        IMAGE_LOGE("Failed to write EXIF_ID to temporary stream. Expected length: %{public}zu", writeHeaderLength);
        return false;
    }

    if (bufStream.Write(dataBlob, size) != size) {
        IMAGE_LOGE("Failed to write data blob to temporary stream. Expected size: %{public}u", size);
        return false;
    }

    return true;
}

bool JpegExifMetadataAccessor::WriteSegment(BufferMetadataStream &bufStream, uint8_t marker, const DataBuf &buf)
{
    std::array<byte, SEGMENT_LENGTH_SIZE> tmpBuf;
    tmpBuf[0] = JPEG_MARKER_HEADER;
    tmpBuf[1] = marker;
    if (bufStream.Write(tmpBuf.data(), SEGMENT_LENGTH_SIZE) != SEGMENT_LENGTH_SIZE) {
        IMAGE_LOGE("Failed to write marker and segment. Marker: %{public}u", marker);
        return false;
    }
    if (bufStream.Write(const_cast<byte *>(buf.CData()), buf.Size()) != static_cast<int>(buf.Size())) {
        IMAGE_LOGE("Failed to write buffer. Buffer size: %{public}zu", buf.Size());
        return false;
    }

    return true;
}

bool JpegExifMetadataAccessor::WriteTail(BufferMetadataStream &bufStream)
{
    std::array<byte, SEGMENT_LENGTH_SIZE> tmpBuf;
    tmpBuf[0] = JPEG_MARKER_HEADER;
    tmpBuf[1] = JPEG_MARKER_SOS;
    if (bufStream.Write(tmpBuf.data(), SEGMENT_LENGTH_SIZE) != SEGMENT_LENGTH_SIZE) {
        IMAGE_LOGE("Failed to write the final marker. Expected length: %{public}d",
                   static_cast<int>(SEGMENT_LENGTH_SIZE));
        return false;
    }

    return true;
}

bool JpegExifMetadataAccessor::CopyRestData(BufferMetadataStream &bufStream)
{
    DataBuf buf(READ_WRITE_BLOCK_SIZE * READ_WRITE_BLOCK_SIZE_NUM);
    ssize_t readSize = imageStream_->Read(buf.Data(), buf.Size());
    while (readSize > 0) {
        if (bufStream.Write(const_cast<byte *>(buf.CData()), readSize) != readSize) {
            IMAGE_LOGE("Failed to write block data to temporary stream. Expected size: %{public}zd", readSize);
            return false;
        }
        readSize = imageStream_->Read(buf.Data(), buf.Size());
    }

    return true;
}

bool JpegExifMetadataAccessor::UpdateExifMetadata(BufferMetadataStream &bufStream, uint8_t *dataBlob, uint32_t size)
{
    size_t markerCount = 0;
    auto [insertPos, skipExifSeqNum] = GetInsertPosAndMarkerAPP1();

    // Write Exif data segment after 0xFFD8
    insertPos = 0;

    CHECK_ERROR_RETURN_RET_LOG(!WriteHeader(bufStream), false, "Failed to write header to output image stream");

    imageStream_->Seek(0, SeekPos::BEGIN);

    int ret = FindNextMarker();
    CHECK_ERROR_RETURN_RET_LOG(ret == EOF, false, "UpdateExifMetadata failed to find marker 0xff in image stream.");
    byte marker = static_cast<byte>(ret);
    while (marker != JPEG_MARKER_SOS) {
        DataBuf buf = ReadNextSegment(marker);
        if (HasLength(marker) && buf.Empty()) {
            IMAGE_LOGE("Failed to read jpeg segment, marker: %{public}d", marker);
            return false;
        }
        if (markerCount == insertPos) {
            CHECK_ERROR_RETURN_RET_LOG(!WriteData(bufStream, dataBlob, size), false,
                "Failed to write exif data segment");
        }

        if (marker == JPEG_MARKER_EOI) {
            break;
        }

        if ((markerCount != skipExifSeqNum) && (marker != JPEG_MARKER_SOI)) {
            CHECK_ERROR_RETURN_RET_LOG(!WriteSegment(bufStream, marker, buf), false,
                "Failed to write jpeg segment, marker: %{public}d", marker);
        } else {
            IMAGE_LOGD("Skipping existing exifApp segment number.");
        }

        int ret = FindNextMarker();
        if (ret == EOF) {
            break;
        }
        marker = static_cast<byte>(ret);
        ++markerCount;
    }

    CHECK_ERROR_RETURN_RET_LOG(!WriteTail(bufStream), false, "Failed to write tail segment");

    return CopyRestData(bufStream);
}

uint32_t JpegExifMetadataAccessor::UpdateData(uint8_t *dataBlob, uint32_t size)
{
    BufferMetadataStream tmpBufStream;
    bool cond = !tmpBufStream.Open(OpenMode::ReadWrite);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "Failed to open temporary image stream");

    cond = imageStream_ == nullptr || !imageStream_->IsOpen();
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "The output image stream is not open");

    cond = !UpdateExifMetadata(tmpBufStream, dataBlob, size);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERROR, "Failed to write to temporary image stream");

    imageStream_->Seek(0, SeekPos::BEGIN);
    imageStream_->CopyFrom(tmpBufStream);

    return SUCCESS;
}
} // namespace Media
} // namespace OHOS
