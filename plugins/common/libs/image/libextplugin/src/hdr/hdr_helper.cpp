/*
 * Copyright (C) 2024 Huawei Device Co., Ltd.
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

#include "hdr_helper.h"

#include <dlfcn.h>
#include <securec.h>

#include "hilog/log.h"
#include "log_tags.h"
#include "image_log.h"
#include "jpeg_mpf_parser.h"
#include "image_utils.h"
#include "media_errors.h"
#include "src/codec/SkJpegCodec.h"
#include "src/codec/SkJpegDecoderMgr.h"
#ifdef HEIF_HW_DECODE_ENABLE
#include "heif_impl/HeifDecoder.h"
#endif
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
#include "v1_0/hdr_static_metadata.h"
#endif

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_PLUGIN

#undef LOG_TAG
#define LOG_TAG "HdrHelper"

namespace OHOS {
namespace ImagePlugin {
using namespace std;
using namespace Media;
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
using namespace HDI::Display::Graphic::Common::V1_0;
#endif
constexpr uint8_t JPEG_MARKER_PREFIX = 0xFF;
constexpr uint8_t JPEG_MARKER_APP0 = 0xE0;

constexpr uint8_t JPEG_MARKER_APP2 = 0xE2;
constexpr uint8_t JPEG_MARKER_APP5 = 0xE5;
constexpr uint8_t JPEG_MARKER_APP8 = 0xE8;
constexpr uint8_t JPEG_MARKER_APP11 = 0xEB;
constexpr uint8_t JPEG_MARKER_TEM = 0x01;
constexpr uint8_t JPEG_MARKER_RST0 = 0xD0;
constexpr uint8_t JPEG_MARKER_RST7 = 0xD7;
constexpr uint8_t JPEG_MARKER_SOI = 0xD8;
constexpr uint8_t JPEG_MARKER_EOI = 0xD9;
constexpr uint8_t JPEG_MARKER_SOS = 0xDA;
constexpr uint32_t MOVE_ONE_BYTE = 8;
constexpr uint32_t VIVID_BASE_IMAGE_MARKER_SIZE = 22;
constexpr int JPEG_MARKER_LENGTH_SIZE = 2;
constexpr int JPEG_MARKER_TAG_SIZE = 2;
constexpr int MPF_TAG_SIZE = 4;
constexpr uint32_t UINT8_BYTE_COUNT = 1;
constexpr uint32_t UINT16_BYTE_COUNT = 2;
constexpr uint32_t UINT32_BYTE_COUNT = 4;
constexpr uint8_t JPEG_IMAGE_NUM_TWO = 2;
constexpr uint8_t JPEG_IMAGE_NUM_THREE = 3;
constexpr uint32_t MPF_MAX_NUM = 256;
constexpr uint8_t VIVID_FILE_TYPE_BASE = 1;
constexpr uint8_t VIVID_FILE_TYPE_GAINMAP = 2;
constexpr uint8_t EMPTY_SIZE = 0;
constexpr uint8_t VIVID_STATIC_METADATA_SIZE_IN_IMAGE = 28;
constexpr uint8_t ITUT35_TAG_SIZE = 6;
constexpr uint8_t INDEX_ZERO = 0;
constexpr uint8_t INDEX_ONE = 1;
constexpr uint8_t INDEX_TWO = 2;
constexpr uint8_t INDEX_THREE = 3;
constexpr uint8_t JPEG_HEADRE_OFFSET = 3;
constexpr uint8_t COLOR_INFO_BYTES = 3;
constexpr uint8_t ONE_COMPONENT = 1;
constexpr uint8_t THREE_COMPONENTS = 3;
constexpr uint8_t VIVID_PRE_INFO_SIZE = 10;
constexpr uint8_t VIVID_METADATA_PRE_INFO_SIZE = 10;
constexpr uint32_t EXTEND_INFO_MAIN_SIZE = 60;
constexpr uint32_t ISO_GAINMAP_METADATA_PAYLOAD_MIN_SIZE = 61;
constexpr uint32_t DENOMINATOR = 1000000;
// JPEG segment length field is 16 bits (length bytes included).
constexpr uint32_t JPEG_APP_MARKER_MAX_LENGTH = 65535;
// Bounds for DENOMINATOR-scaled metadata narrowed to int32/uint32.
constexpr double SCALED_INT32_LIMIT = 2147483648.0;
constexpr double SCALED_UINT32_LIMIT = 4294967296.0;
constexpr uint16_t EMPTY_META_SIZE = 0;
constexpr uint8_t GAINMAP_CHANNEL_NUM_THREE = 3;
constexpr uint8_t FIRST_CHANNEL_INDEX = 0;

const float SM_COLOR_SCALE = 0.00002f;
const float SM_LUM_SCALE = 0.0001f;

constexpr static int JPEG_MARKER_LENGTH = 2;
static constexpr uint8_t JPEG_SOI_HEADER[] = { 0xFF, 0xD8 };
static constexpr uint8_t MPF_IDENTIFIER[MPF_TAG_SIZE] = { 'M', 'P', 'F', '\0' };

static constexpr uint8_t ITUT35_TAG[ITUT35_TAG_SIZE] = {
    'I', 'T', 'U', 'T', '3', '5',
};

constexpr uint8_t ISO_GAINMAP_TAG_SIZE = 28;
constexpr uint8_t ISO_GAINMAP_TAG[ISO_GAINMAP_TAG_SIZE] = {
    'u', 'r', 'n', ':', 'i', 's', 'o', ':', 's', 't', 'd', ':', 'i', 's', 'o', ':', 't', 's', ':', '2', '1', '4', '9',
    '6', ':', '-', '1', '\0'
};
constexpr uint8_t HDR_MEDIA_TYPE_TAG_SIZE = 45;
constexpr uint8_t HDR_MEDIA_TYPE_TAG[HDR_MEDIA_TYPE_TAG_SIZE] = {
    'u', 'r', 'n', ':', 'h', 'a', 'r', 'm', 'o', 'n', 'y', 'o', 's', ':', 'm', 'u', 'l', 't', 'i', 'm', 'e',
    'd', 'i', 'a', ':', 'i', 'm', 'a', 'g', 'e', ':', 'v', 'i', 'd', 'e', 'o', 'c', 'o', 'v', 'e', 'r', ':',
    'v', '1', '\0'
};

#ifdef HEIF_HW_DECODE_ENABLE
static const map<HeifImageHdrType, ImageHdrType> HEIF_HDR_TYPE_MAP = {
    { HeifImageHdrType::UNKNOWN, ImageHdrType::UNKNOWN},
    { HeifImageHdrType::VIVID_DUAL, ImageHdrType::HDR_VIVID_DUAL},
    { HeifImageHdrType::ISO_DUAL, ImageHdrType::HDR_ISO_DUAL},
    { HeifImageHdrType::VIVID_SINGLE, ImageHdrType::HDR_VIVID_SINGLE},
    { HeifImageHdrType::ISO_SINGLE, ImageHdrType::HDR_ISO_SINGLE},
};
#endif

typedef bool (*GetCuvaGainMapOffsetT)(jpeg_marker_struct* marker, uint32_t appSize, uint32_t& offset);
typedef bool (*GetCuvaGainMapMetadataT)(jpeg_marker_struct* marker, std::vector<uint8_t>& metadata);

struct ColorInfo {
    uint8_t primary;
    uint8_t transFunc;
    uint8_t model;
};

struct ExtendInfoMain {
    float gainMapMax[3];
    float gainMapMin[3];
    float gamma[3];
    float baseSdrImageOffset[3];
    float altHdrImageOffset[3];
};

struct TransformInfo {
    uint8_t mappingFlag;
    std::vector<uint8_t> mapping;
};

struct ExtendInfoExtention {
    ColorInfo baseColor;
    ColorInfo enhanceDataColor;
    ColorInfo combineColor;
    ColorInfo enhanceColor;
    TransformInfo baseMapping;
    TransformInfo combineMapping;
};

static bool GetVividJpegGainMapOffset(const vector<jpeg_marker_struct*>& markerList, vector<uint32_t> preOffsets,
    uint32_t& offset)
{
    CHECK_ERROR_RETURN_RET(markerList.size() == EMPTY_SIZE, false);
    for (uint32_t i = 0; i < markerList.size(); i++) {
        jpeg_marker_struct* marker = markerList[i];
        uint32_t size = marker->data_length;
        if (JPEG_MARKER_APP8 != marker->marker || marker->data_length < VIVID_BASE_IMAGE_MARKER_SIZE) {
            continue;
        }
        uint8_t* data = marker->data;
        uint32_t dataOffset = 0;
        if (memcmp(marker->data, ITUT35_TAG, sizeof(ITUT35_TAG)) != EOK) {
            continue;
        }
        dataOffset += ITUT35_TAG_SIZE;
        uint8_t itut35CountryCode = ImageUtils::BytesToUint8(data, dataOffset, size);
        uint16_t terminalProvideCode = ImageUtils::BytesToUint16(data, dataOffset, size);
        uint16_t terminalProvideOrientedCode = ImageUtils::BytesToUint16(data, dataOffset, size);
        IMAGE_LOGD("vivid base info countryCode=%{public}d,terminalCode=%{public}d,orientedcode=%{public}d",
            itut35CountryCode, terminalProvideCode, terminalProvideOrientedCode);
        uint8_t extendedFrameNumber = ImageUtils::BytesToUint8(data, dataOffset, size);
        if (extendedFrameNumber < JPEG_IMAGE_NUM_TWO) {
            continue;
        }
        uint8_t fileType = ImageUtils::BytesToUint8(data, dataOffset, size);
        uint8_t metaType = ImageUtils::BytesToUint8(data, dataOffset, size);
        uint8_t enhanceType = ImageUtils::BytesToUint8(data, dataOffset, size);
        uint8_t hdrType = ImageUtils::BytesToUint8(data, dataOffset, size);
        IMAGE_LOGD("vivid base info metaType=%{public}d, enhanceType=%{public}d, hdrType=%{public}d",
            metaType, enhanceType, hdrType);
        if (fileType != VIVID_FILE_TYPE_BASE) {
            continue;
        }
        uint32_t originOffset = ImageUtils::BytesToUint32(data, dataOffset, size);
        bool offsetOverflow = __builtin_add_overflow(originOffset, preOffsets[i], &offset);
        CHECK_ERROR_RETURN_RET_LOG(offsetOverflow, false, "VividJpegGainMapOffset is overflowed");
        uint32_t relativeOffset = ImageUtils::BytesToUint32(data, dataOffset, size); // offset minus all app size
        IMAGE_LOGD("vivid base info originOffset=%{public}d, relativeOffset=%{public}d, offset=%{public}d",
            originOffset, relativeOffset, offset);
        return true;
    }
    return false;
}

static bool GetCuvaJpegGainMapOffset(vector<jpeg_marker_struct*>& markerList,
    uint32_t appSize, uint32_t& offset) __attribute__((no_sanitize("cfi")))
{
    if (markerList.size() == EMPTY_SIZE) {
        return false;
    }
    auto handle = dlopen("libimage_cuva_parser.z.so", RTLD_LAZY);
    if (!handle) {
        return false;
    }
    GetCuvaGainMapOffsetT check = reinterpret_cast<GetCuvaGainMapOffsetT>(dlsym(handle, "GetCuvaGainMapOffset"));
    if (!check) {
        dlclose(handle);
        return false;
    }
    bool result = false;
    for (auto marker : markerList) {
        if (marker == nullptr || marker->data == nullptr || JPEG_MARKER_APP5 != marker->marker) {
            continue;
        }
        result = check(marker, appSize, offset);
        if (result) {
            break;
        }
    }
    dlclose(handle);
    return result;
}

static vector<uint32_t> ParseMpfOffset(jpeg_marker_struct* marker, uint32_t preOffset)
{
    if (JPEG_MARKER_APP2 != marker->marker) {
        return {};
    }
    auto jpegMpf = std::make_unique<JpegMpfParser>();
    if (!jpegMpf->Parsing(marker->data, marker->data_length)) {
        return {};
    }
    uint32_t imageNum = jpegMpf->images_.size();
    if (imageNum < JPEG_IMAGE_NUM_TWO || imageNum > MPF_MAX_NUM) {
        return {};
    }
    vector<uint32_t> offsetArray(imageNum);
    // gain map offset need add Mpf marker offset;
    const uint32_t mpfBaseSize = JPEG_MARKER_TAG_SIZE + JPEG_MARKER_LENGTH_SIZE + MPF_TAG_SIZE;
    uint32_t markerHeaderOffset = 0;
    bool headerOverflow = __builtin_add_overflow(preOffset, mpfBaseSize, &markerHeaderOffset);
    CHECK_ERROR_RETURN_RET_LOG(headerOverflow, {}, "ParseMpfOffset markerHeaderOffset is overflowed");
    for (uint32_t i = INDEX_ONE; i < imageNum; i++) {
        bool offsetOverflow = __builtin_add_overflow(jpegMpf->images_[i].offset,
            markerHeaderOffset, &offsetArray[i]);
        CHECK_ERROR_RETURN_RET_LOG(offsetOverflow, {}, "ParseMpfOffset offset is overflowed");
    }
    return offsetArray;
}

static bool ParseBaseISOTag(jpeg_marker_struct* marker)
{
    bool cond = (JPEG_MARKER_APP2 != marker->marker);
    CHECK_ERROR_RETURN_RET(cond, false);
    cond = (marker->data_length <= ISO_GAINMAP_TAG_SIZE);
    CHECK_ERROR_RETURN_RET(cond, false);
    cond = (memcmp(marker->data, ISO_GAINMAP_TAG, ISO_GAINMAP_TAG_SIZE) == EOK);
    CHECK_ERROR_RETURN_RET(cond, true);
    return false;
}

static bool GetISOJpegGainMapOffset(vector<jpeg_marker_struct*>& markerList,
    vector<uint32_t> preOffsets, uint32_t& offset)
{
    CHECK_ERROR_RETURN_RET(markerList.size() == EMPTY_SIZE, false);
    vector<uint32_t> offsetArray;
    bool isoTag = false;
    for (uint32_t i = 0; i < markerList.size(); i++) {
        jpeg_marker_struct* marker = markerList[i];
        if (JPEG_MARKER_APP2 != marker->marker) {
            continue;
        }
        uint32_t markerOffset = preOffsets[i];
        if (offsetArray.size() == EMPTY_SIZE) {
            offsetArray = ParseMpfOffset(marker, markerOffset);
        }
        if (!isoTag) {
            isoTag = ParseBaseISOTag(marker);
        }
    }
    if (isoTag && offsetArray.size() >= INDEX_TWO) {
        offset = offsetArray[INDEX_ONE];
        return true;
    }
    return false;
}

static bool IsVaildHdrMediaType(jpeg_marker_struct* marker)
{
    IMAGE_LOGD("HDR-IMAGE seek HdrMediaType");
    bool invalidMarker = marker == nullptr || JPEG_MARKER_APP11 != marker->marker;
    CHECK_ERROR_RETURN_RET(invalidMarker, false);
    bool invalidMediaMarker = marker->data_length <= HDR_MEDIA_TYPE_TAG_SIZE ||
        memcmp(marker->data, HDR_MEDIA_TYPE_TAG, HDR_MEDIA_TYPE_TAG_SIZE) != 0;
    CHECK_ERROR_RETURN_RET_LOG(invalidMediaMarker, false, "HDR-IMAGE cmp media marker failed");
    return true;
}

static ImageHdrType CheckJpegGainMapHdrType(SkJpegCodec* jpegCodec,
    uint32_t& offset) __attribute__((no_sanitize("cfi")))
{
    uint32_t allAppSize = JPEG_MARKER_TAG_SIZE;
    vector<jpeg_marker_struct*> vividMarkerList;
    vector<jpeg_marker_struct*> cuvaMarkerList;
    vector<jpeg_marker_struct*> isoMarkerList;
    vector<uint32_t> isoPreMarkerOffset;
    vector<uint32_t> vividPreMarkerOffset;
    jpeg_marker_struct* mediaMarker = nullptr;
    for (jpeg_marker_struct* marker = jpegCodec->decoderMgr()->dinfo()->marker_list; marker; marker = marker->next) {
        if (JPEG_MARKER_APP8 == marker->marker) {
            vividMarkerList.push_back(marker);
            vividPreMarkerOffset.push_back(allAppSize);
        }
        if (JPEG_MARKER_APP5 == marker->marker) {
            cuvaMarkerList.push_back(marker);
        }
        if (JPEG_MARKER_APP2 == marker->marker) {
            isoMarkerList.push_back(marker);
            isoPreMarkerOffset.push_back(allAppSize);
        }
        if (JPEG_MARKER_APP0 == (marker->marker & 0xF0)) {
            CHECK_ERROR_RETURN_RET_LOG(allAppSize > UINT32_MAX - marker->data_length -
                JPEG_MARKER_TAG_SIZE - JPEG_MARKER_LENGTH_SIZE, ImageHdrType::SDR, "allAppSize is overflowed");
            allAppSize += marker->data_length + JPEG_MARKER_TAG_SIZE + JPEG_MARKER_LENGTH_SIZE;
        }
        if (JPEG_MARKER_APP11 == marker->marker) {
            mediaMarker = marker;
        }
    }
    if (GetVividJpegGainMapOffset(vividMarkerList, vividPreMarkerOffset, offset)) {
        uint32_t tmpOffset = 0;
        if (GetISOJpegGainMapOffset(isoMarkerList, isoPreMarkerOffset, tmpOffset) && tmpOffset != offset) {
            IMAGE_LOGD("vivid gainmap offset from mpf, offset:%{public}d-%{public}d", tmpOffset, offset);
            offset = tmpOffset;
        }
        return ImageHdrType::HDR_VIVID_DUAL;
    }
    if (GetCuvaJpegGainMapOffset(cuvaMarkerList, allAppSize, offset)) {
        return ImageHdrType::HDR_CUVA;
    }
    bool cond = GetISOJpegGainMapOffset(isoMarkerList, isoPreMarkerOffset, offset);
    auto ret = ImageHdrType::HDR_ISO_DUAL;
    CHECK_ERROR_RETURN_RET(cond, ret);
    if (IsVaildHdrMediaType(mediaMarker)) {
        return ImageHdrType::HDR_LOG_DUAL;
    }
    return ImageHdrType::SDR;
}

#ifdef HEIF_HW_DECODE_ENABLE
static ImageHdrType CheckHeifHdrType(HeifDecoder* decoder)
{
    auto ret = ImageHdrType::UNKNOWN;
    bool cond = decoder == nullptr;
    CHECK_ERROR_RETURN_RET(cond, ret);
    HeifImageHdrType heifHdrType = decoder->getHdrType();
    auto findItem = std::find_if(HEIF_HDR_TYPE_MAP.begin(), HEIF_HDR_TYPE_MAP.end(),
        [heifHdrType](const map<HeifImageHdrType, ImageHdrType>::value_type item) {
        return item.first == heifHdrType;
    });
    cond = (findItem == HEIF_HDR_TYPE_MAP.end());
    CHECK_ERROR_RETURN_RET(cond, ImageHdrType::UNKNOWN);
    return findItem->second;
}
#endif

ImageHdrType HdrHelper::CheckHdrType(SkCodec* codec, uint32_t& offset) __attribute__((no_sanitize("cfi")))
{
    offset = 0;
    ImageHdrType type = ImageHdrType::SDR;
    bool cond = codec == nullptr;
    CHECK_ERROR_RETURN_RET(cond, type);
    switch (codec->getEncodedFormat()) {
        case SkEncodedImageFormat::kJPEG: {
            SkJpegCodec* jpegCodec = static_cast<SkJpegCodec*>(codec);
            if (jpegCodec == nullptr || jpegCodec->decoderMgr() == nullptr) {
                break;
            }
            type = CheckJpegGainMapHdrType(jpegCodec, offset);
            break;
        }
        case SkEncodedImageFormat::kHEIF: {
#ifdef HEIF_HW_DECODE_ENABLE
            auto decoder = reinterpret_cast<HeifDecoder*>(codec->getHeifContext());
            if (decoder == nullptr) {
                break;
            }
            type = CheckHeifHdrType(decoder);
#endif
            break;
        }
        default:
            type = ImageHdrType::SDR;
            break;
    }
    return type;
}

static bool MarkerHasNoLength(uint8_t marker)
{
    return marker == JPEG_MARKER_TEM || marker == JPEG_MARKER_SOI ||
        (marker >= JPEG_MARKER_RST0 && marker <= JPEG_MARKER_RST7);
}

static bool GetMarkerCodeOffset(uint8_t* data, size_t size, size_t markerOffset, size_t& markerCodeOffset)
{
    if (data[markerOffset] != JPEG_MARKER_PREFIX) {
        return false;
    }
    markerCodeOffset = markerOffset;
    while (markerCodeOffset < size && data[markerCodeOffset] == JPEG_MARKER_PREFIX) {
        markerCodeOffset++;
    }
    return markerCodeOffset < size;
}

struct JpegMarkerPayload {
    size_t offset = 0;
    uint32_t size = 0;
    size_t nextMarkerOffset = 0;
};

static bool GetMarkerPayload(uint8_t* data, size_t size, size_t markerCodeOffset, JpegMarkerPayload& payload)
{
    size_t lengthOffset = markerCodeOffset + UINT8_BYTE_COUNT;
    if (lengthOffset >= size || size - lengthOffset < JPEG_MARKER_LENGTH_SIZE) {
        return false;
    }
    uint16_t segmentLength = static_cast<uint16_t>(data[lengthOffset] << MOVE_ONE_BYTE) |
        data[lengthOffset + UINT8_BYTE_COUNT];
    if (segmentLength < JPEG_MARKER_LENGTH_SIZE || segmentLength > size - lengthOffset) {
        return false;
    }
    payload.offset = lengthOffset + JPEG_MARKER_LENGTH_SIZE;
    payload.size = segmentLength - JPEG_MARKER_LENGTH_SIZE;
    payload.nextMarkerOffset = lengthOffset + segmentLength;
    return true;
}

static bool ParseMpfGainMapOffset(uint8_t* data, size_t payloadOffset, uint32_t payloadSize, uint32_t& offset)
{
    if (payloadSize < MPF_TAG_SIZE ||
        memcmp(data + payloadOffset, MPF_IDENTIFIER, sizeof(MPF_IDENTIFIER)) != EOK) {
        return false;
    }
    auto jpegMpf = std::make_unique<JpegMpfParser>();
    if (!jpegMpf->Parsing(data + payloadOffset, payloadSize) || jpegMpf->images_.size() <= INDEX_ONE ||
        payloadOffset > UINT32_MAX - MPF_TAG_SIZE) {
        return false;
    }
    uint32_t mpfTiffOffset = static_cast<uint32_t>(payloadOffset) + MPF_TAG_SIZE;
    bool offsetOverflow = __builtin_add_overflow(mpfTiffOffset, jpegMpf->images_[INDEX_ONE].offset, &offset);
    CHECK_ERROR_RETURN_RET_LOG(offsetOverflow, false, "GetMpfGainMapOffset offset is overflowed");
    return true;
}

static bool GetMpfGainMapOffset(uint8_t* data, size_t size, uint32_t& offset)
{
    if (data == nullptr || size < sizeof(JPEG_SOI_HEADER) ||
        memcmp(data, JPEG_SOI_HEADER, sizeof(JPEG_SOI_HEADER)) != EOK) {
        return false;
    }

    size_t markerOffset = sizeof(JPEG_SOI_HEADER);
    while (markerOffset < size) {
        size_t markerCodeOffset = 0;
        if (!GetMarkerCodeOffset(data, size, markerOffset, markerCodeOffset)) {
            return false;
        }
        uint8_t marker = data[markerCodeOffset];
        if (marker == 0 || marker == JPEG_MARKER_EOI || marker == JPEG_MARKER_SOS) {
            return false;
        }
        if (MarkerHasNoLength(marker)) {
            markerOffset = markerCodeOffset + UINT8_BYTE_COUNT;
            continue;
        }
        JpegMarkerPayload payload;
        if (!GetMarkerPayload(data, size, markerCodeOffset, payload)) {
            return false;
        }
        if (marker == JPEG_MARKER_APP2 && ParseMpfGainMapOffset(data, payload.offset, payload.size, offset)) {
            return true;
        }
        markerOffset = payload.nextMarkerOffset;
    }
    return false;
}

bool HdrHelper::CheckGainmapOffset(ImageHdrType type, InputDataStream* stream, uint32_t& offset)
{
    CHECK_ERROR_RETURN_RET(type == Media::ImageHdrType::HDR_LOG_DUAL, true);
    CHECK_ERROR_RETURN_RET(stream == nullptr, false);

    uint32_t streamSize = stream->GetStreamSize();
    uint8_t *outBuffer = stream->GetDataPtr();
    CHECK_ERROR_RETURN_RET_LOG(outBuffer == nullptr, false, "HDR-IMAGE CheckHdrTYpe null data pointer");

    const uint32_t originalOffset = offset;
    uint32_t gainMapOffset = offset;
    if (type == Media::ImageHdrType::HDR_ISO_DUAL) {
        CHECK_ERROR_RETURN_RET_LOG(!GetMpfGainMapOffset(outBuffer, streamSize, gainMapOffset), false,
            "HDR-IMAGE ISO MPF physical offset resolution failed, input offset %{public}u, stream size %{public}u",
            originalOffset, streamSize);
    }
    bool invalidOffset = gainMapOffset >= streamSize || JPEG_MARKER_LENGTH > (streamSize - gainMapOffset);
    CHECK_ERROR_RETURN_RET_LOG(invalidOffset, false,
        "HDR-IMAGE CheckHdrType invalid offset %{public}d for stream size %{public}d", gainMapOffset, streamSize);

    bool invalidSoi = std::memcmp(JPEG_SOI_HEADER, outBuffer + gainMapOffset, JPEG_MARKER_LENGTH) != 0;
    CHECK_ERROR_RETURN_RET_LOG(invalidSoi, false, "HDR-IMAGE CheckHdrType gainmap memcpy SOI error");
    offset = gainMapOffset;
    if (type == Media::ImageHdrType::HDR_ISO_DUAL) {
        IMAGE_LOGD("HDR-IMAGE ISO MPF physical offset validated, input offset %{public}u, "
            "resolved offset %{public}u, stream size %{public}u", originalOffset, gainMapOffset, streamSize);
    }
    return true;
}

static bool ParseVividJpegStaticMetadata(uint8_t* data, uint32_t& offset, uint32_t size, vector<uint8_t>& staticMetaVec)
{
#if defined(_WIN32) || defined(_APPLE) || defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    return false;
#else
    uint16_t staticMetadataSize = ImageUtils::BytesToUint16(data, offset, size);
    if (staticMetadataSize == EMPTY_SIZE) {
        staticMetaVec.resize(EMPTY_SIZE);
        return true;
    }
    bool cond = offset > size || staticMetadataSize > size - offset ||
        staticMetadataSize < VIVID_STATIC_METADATA_SIZE_IN_IMAGE;
    CHECK_ERROR_RETURN_RET(cond, false);

    HdrStaticMetadata staticMeta{};
    staticMeta.smpte2086.displayPrimaryRed.x = (float)ImageUtils::BytesToUint16(data, offset, size) * SM_COLOR_SCALE;
    staticMeta.smpte2086.displayPrimaryRed.y = (float)ImageUtils::BytesToUint16(data, offset, size) * SM_COLOR_SCALE;
    staticMeta.smpte2086.displayPrimaryGreen.x = (float)ImageUtils::BytesToUint16(data, offset, size) * SM_COLOR_SCALE;
    staticMeta.smpte2086.displayPrimaryGreen.y = (float)ImageUtils::BytesToUint16(data, offset, size) * SM_COLOR_SCALE;
    staticMeta.smpte2086.displayPrimaryBlue.x = (float)ImageUtils::BytesToUint16(data, offset, size) * SM_COLOR_SCALE;
    staticMeta.smpte2086.displayPrimaryBlue.y = (float)ImageUtils::BytesToUint16(data, offset, size) * SM_COLOR_SCALE;
    staticMeta.smpte2086.whitePoint.x = (float)ImageUtils::BytesToUint16(data, offset, size) * SM_COLOR_SCALE;
    staticMeta.smpte2086.whitePoint.y = (float)ImageUtils::BytesToUint16(data, offset, size) * SM_COLOR_SCALE;
    staticMeta.smpte2086.maxLuminance = (float)ImageUtils::BytesToUint32(data, offset, size);
    staticMeta.smpte2086.minLuminance = (float)ImageUtils::BytesToUint32(data, offset, size) * SM_LUM_SCALE;
    staticMeta.cta861.maxContentLightLevel = (float)ImageUtils::BytesToUint16(data, offset, size);
    staticMeta.cta861.maxFrameAverageLightLevel = (float)ImageUtils::BytesToUint16(data, offset, size);
    IMAGE_LOGD("HDR-IMAGE decode maxContentLightLevel = %{public}f", staticMeta.cta861.maxContentLightLevel);
    uint32_t vecSize = sizeof(HdrStaticMetadata);
    staticMetaVec.resize(vecSize);
    CHECK_ERROR_RETURN_RET(memcpy_s(staticMetaVec.data(), vecSize, &staticMeta, vecSize) != EOK, false);
    if (staticMetadataSize > VIVID_STATIC_METADATA_SIZE_IN_IMAGE) {
        uint32_t skipBytes = staticMetadataSize - VIVID_STATIC_METADATA_SIZE_IN_IMAGE;
        bool invalidSkip = offset + skipBytes > size;
        CHECK_ERROR_RETURN_RET(invalidSkip, false);
        offset += skipBytes;
    }
    return true;
#endif
}

static float ReplaceZeroData(float num, float replacement)
{
    return (num == 0.0f) ? replacement : num;
}

static void DuplicateSingleChannelMetadataToTriple(ISOMetadata& metaISO)
{
    for (size_t i = GAINMAP_CHANNEL_NUM_ONE; i < GAINMAP_CHANNEL_NUM_THREE; i++) {
        metaISO.enhanceClippedThreholdMaxGainmap[i] = ReplaceZeroData(metaISO.enhanceClippedThreholdMaxGainmap[i],
            metaISO.enhanceClippedThreholdMaxGainmap[FIRST_CHANNEL_INDEX]);
        metaISO.enhanceMappingGamma[i] = ReplaceZeroData(metaISO.enhanceMappingGamma[i],
            metaISO.enhanceMappingGamma[FIRST_CHANNEL_INDEX]);
        metaISO.enhanceMappingBaselineOffset[i] = ReplaceZeroData(metaISO.enhanceMappingBaselineOffset[i],
            metaISO.enhanceMappingBaselineOffset[FIRST_CHANNEL_INDEX]);
        metaISO.enhanceMappingAlternateOffset[i] = ReplaceZeroData(metaISO.enhanceMappingAlternateOffset[i],
            metaISO.enhanceMappingAlternateOffset[FIRST_CHANNEL_INDEX]);
        IMAGE_LOGD("HDR-IMAGE fix MaxGainmap %{public}f", metaISO.enhanceClippedThreholdMaxGainmap[i]);
        IMAGE_LOGD("HDR-IMAGE fix Gamma %{public}f", metaISO.enhanceMappingGamma[i]);
        IMAGE_LOGD("HDR-IMAGE fix baseOffset %{public}f", metaISO.enhanceMappingBaselineOffset[i]);
        IMAGE_LOGD("HDR-IMAGE fix alternateOffset %{public}f", metaISO.enhanceMappingAlternateOffset[i]);
    }
}

static void ValidateAndCorrectISOMetadata(ISOMetadata& metaISO, Media::ImageHdrType type)
{
    bool skipCorrect = type != ImageHdrType::HDR_VIVID_DUAL && type != ImageHdrType::HDR_VIVID_SINGLE;
    CHECK_ERROR_RETURN(skipCorrect);
    DuplicateSingleChannelMetadataToTriple(metaISO);
}

void HdrHelper::ValidateAndCorrectMetaData(Media::HdrMetadata& metadata, Media::ImageHdrType type)
{
    ValidateAndCorrectISOMetadata(metadata.extendMeta.metaISO, type);
}

static ExtendInfoMain ParseExtendInfoMain(uint8_t* data, uint32_t& offset, uint32_t size, bool isThreeCom)
{
    ExtendInfoMain infoMain{};
    infoMain.gainMapMin[INDEX_ZERO] = ImageUtils::BytesToFloat(data, offset, size);
    infoMain.gainMapMax[INDEX_ZERO] = ImageUtils::BytesToFloat(data, offset, size);
    infoMain.gamma[INDEX_ZERO] = ImageUtils::BytesToFloat(data, offset, size);
    infoMain.baseSdrImageOffset[INDEX_ZERO] = ImageUtils::BytesToFloat(data, offset, size);
    infoMain.altHdrImageOffset[INDEX_ZERO] = ImageUtils::BytesToFloat(data, offset, size);
    if (isThreeCom) {
        infoMain.gainMapMin[INDEX_ONE] = ImageUtils::BytesToFloat(data, offset, size);
        infoMain.gainMapMax[INDEX_ONE] = ImageUtils::BytesToFloat(data, offset, size);
        infoMain.gamma[INDEX_ONE] = ImageUtils::BytesToFloat(data, offset, size);
        infoMain.baseSdrImageOffset[INDEX_ONE] = ImageUtils::BytesToFloat(data, offset, size);
        infoMain.altHdrImageOffset[INDEX_ONE] = ImageUtils::BytesToFloat(data, offset, size);
        infoMain.gainMapMin[INDEX_TWO] = ImageUtils::BytesToFloat(data, offset, size);
        infoMain.gainMapMax[INDEX_TWO] = ImageUtils::BytesToFloat(data, offset, size);
        infoMain.gamma[INDEX_TWO] = ImageUtils::BytesToFloat(data, offset, size);
        infoMain.baseSdrImageOffset[INDEX_TWO] = ImageUtils::BytesToFloat(data, offset, size);
        infoMain.altHdrImageOffset[INDEX_TWO] = ImageUtils::BytesToFloat(data, offset, size);
    } else {
        infoMain.gainMapMin[INDEX_ONE] = infoMain.gainMapMin[INDEX_ZERO];
        infoMain.gainMapMax[INDEX_ONE] = infoMain.gainMapMax[INDEX_ZERO];
        infoMain.gamma[INDEX_ONE] = infoMain.gamma[INDEX_ZERO];
        infoMain.baseSdrImageOffset[INDEX_ONE] = infoMain.baseSdrImageOffset[INDEX_ZERO];
        infoMain.altHdrImageOffset[INDEX_ONE] = infoMain.altHdrImageOffset[INDEX_ZERO];
        infoMain.gainMapMin[INDEX_TWO] = infoMain.gainMapMin[INDEX_ZERO];
        infoMain.gainMapMax[INDEX_TWO] = infoMain.gainMapMax[INDEX_ZERO];
        infoMain.gamma[INDEX_TWO] = infoMain.gamma[INDEX_ZERO];
        infoMain.baseSdrImageOffset[INDEX_TWO] = infoMain.baseSdrImageOffset[INDEX_ZERO];
        infoMain.altHdrImageOffset[INDEX_TWO] = infoMain.altHdrImageOffset[INDEX_ZERO];
    }
    return infoMain;
}

static bool ParseColorInfo(const uint8_t* data, uint32_t& offset, uint32_t length, ColorInfo& colorInfo)
{
    uint8_t size = ImageUtils::BytesToUint8(data, offset, length);
    bool cond = size == EMPTY_SIZE;
    CHECK_ERROR_RETURN_RET(cond, true);
    cond = size > length - offset || size != COLOR_INFO_BYTES;
    CHECK_ERROR_RETURN_RET(cond, false);
    colorInfo.primary = ImageUtils::BytesToUint8(data, offset, length);
    colorInfo.transFunc = ImageUtils::BytesToUint8(data, offset, length);
    colorInfo.model = ImageUtils::BytesToUint8(data, offset, length);
    return true;
}

static bool ParseTransformInfo(uint8_t* data, uint32_t& offset, uint32_t length, TransformInfo& info)
{
    uint16_t size = ImageUtils::BytesToUint16(data, offset, length);
    if (size == EMPTY_SIZE) {
        info.mappingFlag = EMPTY_SIZE;
        info.mapping.resize(EMPTY_SIZE);
        return true;
    }
    if (size > length - offset || size <= UINT8_BYTE_COUNT) {
        info.mappingFlag = EMPTY_SIZE;
        info.mapping.resize(EMPTY_SIZE);
        return false;
    }
    info.mappingFlag = ImageUtils::BytesToUint8(data, offset, length);
    if (info.mappingFlag == INDEX_ZERO) {
        info.mapping.resize(EMPTY_SIZE);
        return true;
    }
    bool invalidMappingFlag = info.mappingFlag > size - UINT16_BYTE_COUNT;
    CHECK_ERROR_RETURN_RET(invalidMappingFlag, false);
    info.mapping.resize(info.mappingFlag);
    CHECK_ERROR_RETURN_RET(memcpy_s(info.mapping.data(), info.mappingFlag, data + offset, info.mappingFlag) != EOK,
        false);
    offset += info.mappingFlag;
    return true;
}

static void ConvertExtendInfoMain(ExtendInfoMain info, HDRVividExtendMetadata& metadata)
{
    metadata.metaISO.enhanceClippedThreholdMaxGainmap[INDEX_ZERO] = info.gainMapMax[INDEX_ZERO];
    metadata.metaISO.enhanceClippedThreholdMaxGainmap[INDEX_ONE] = info.gainMapMax[INDEX_ONE];
    metadata.metaISO.enhanceClippedThreholdMaxGainmap[INDEX_TWO] = info.gainMapMax[INDEX_TWO];
    metadata.metaISO.enhanceClippedThreholdMinGainmap[INDEX_ZERO] = info.gainMapMin[INDEX_ZERO];
    metadata.metaISO.enhanceClippedThreholdMinGainmap[INDEX_ONE] = info.gainMapMin[INDEX_ONE];
    metadata.metaISO.enhanceClippedThreholdMinGainmap[INDEX_TWO] = info.gainMapMin[INDEX_TWO];
    metadata.metaISO.enhanceMappingGamma[INDEX_ZERO] = info.gamma[INDEX_ZERO];
    metadata.metaISO.enhanceMappingGamma[INDEX_ONE] = info.gamma[INDEX_ONE];
    metadata.metaISO.enhanceMappingGamma[INDEX_TWO] = info.gamma[INDEX_TWO];
    metadata.metaISO.enhanceMappingBaselineOffset[INDEX_ZERO] = info.baseSdrImageOffset[INDEX_ZERO];
    metadata.metaISO.enhanceMappingBaselineOffset[INDEX_ONE] = info.baseSdrImageOffset[INDEX_ONE];
    metadata.metaISO.enhanceMappingBaselineOffset[INDEX_TWO] = info.baseSdrImageOffset[INDEX_TWO];
    metadata.metaISO.enhanceMappingAlternateOffset[INDEX_ZERO] = info.altHdrImageOffset[INDEX_ZERO];
    metadata.metaISO.enhanceMappingAlternateOffset[INDEX_ONE] = info.altHdrImageOffset[INDEX_ONE];
    metadata.metaISO.enhanceMappingAlternateOffset[INDEX_TWO] = info.altHdrImageOffset[INDEX_TWO];
    const float eps = 1e-5;
    if ((fabs(metadata.metaISO.enhanceClippedThreholdMaxGainmap[INDEX_ZERO] -
            metadata.metaISO.enhanceClippedThreholdMaxGainmap[INDEX_ONE]) < eps) &&
        (fabs(metadata.metaISO.enhanceClippedThreholdMaxGainmap[INDEX_ZERO] -
            metadata.metaISO.enhanceClippedThreholdMaxGainmap[INDEX_TWO]) < eps) &&
        (fabs(metadata.metaISO.enhanceClippedThreholdMinGainmap[INDEX_ZERO] -
            metadata.metaISO.enhanceClippedThreholdMinGainmap[INDEX_ONE]) < eps) &&
        (fabs(metadata.metaISO.enhanceClippedThreholdMinGainmap[INDEX_ZERO] -
            metadata.metaISO.enhanceClippedThreholdMinGainmap[INDEX_TWO]) < eps)) {
        IMAGE_LOGI("HDR-IMAGE ParseISO enhanceClipped ThreholMaxGainmap has same num");
    }
}

static void ConvertExtendInfoExtention(ExtendInfoExtention ext, HDRVividExtendMetadata& metadata)
{
    metadata.baseColorMeta.baseColorPrimary = ext.baseColor.primary;
    metadata.baseColorMeta.baseTransFunction = ext.baseColor.transFunc;
    metadata.baseColorMeta.baseColorModel = ext.baseColor.model;
    metadata.gainmapColorMeta.enhanceDataColorPrimary = ext.enhanceDataColor.primary;
    metadata.gainmapColorMeta.enhanceDataTransFunction = ext.enhanceDataColor.transFunc;
    metadata.gainmapColorMeta.enhanceDataColorModel = ext.enhanceDataColor.model;
    metadata.gainmapColorMeta.combineColorPrimary = ext.combineColor.primary;
    metadata.gainmapColorMeta.combineTransFunction = ext.combineColor.transFunc;
    metadata.gainmapColorMeta.combineColorModel = ext.combineColor.model;
    metadata.gainmapColorMeta.alternateColorPrimary = ext.enhanceColor.primary;
    metadata.gainmapColorMeta.alternateTransFunction = ext.enhanceColor.transFunc;
    metadata.gainmapColorMeta.alternateColorModel = ext.enhanceColor.model;
    metadata.baseColorMeta.baseMappingFlag = ext.baseMapping.mappingFlag;
    metadata.baseColorMeta.baseMapping = ext.baseMapping.mapping;
    metadata.baseColorMeta.baseMappingSize = ext.baseMapping.mapping.size();
    metadata.gainmapColorMeta.combineMappingFlag = ext.combineMapping.mappingFlag;
    metadata.gainmapColorMeta.combineMapping = ext.combineMapping.mapping;
    metadata.gainmapColorMeta.combineMappingSize = ext.combineMapping.mapping.size();
    metadata.baseColorMeta.baseIccSize = EMPTY_SIZE;
    metadata.baseColorMeta.baseICC.resize(EMPTY_SIZE);
    metadata.gainmapColorMeta.enhanceICCSize = EMPTY_SIZE;
    metadata.gainmapColorMeta.enhanceICC.resize(EMPTY_SIZE);
}

static bool ParseVividJpegMetadata(uint8_t* data, uint32_t& dataOffset, uint32_t length, HdrMetadata& metadata)
{
    uint16_t metadataSize = ImageUtils::BytesToUint16(data, dataOffset, length);
    CHECK_ERROR_RETURN_RET(metadataSize > length - dataOffset, false);
    bool cond = !ParseVividJpegStaticMetadata(data, dataOffset, length, metadata.staticMetadata);
    CHECK_ERROR_RETURN_RET(cond, false);
    uint16_t dynamicMetaSize = ImageUtils::BytesToUint16(data, dataOffset, length);
    if (dynamicMetaSize > 0) {
        cond = dynamicMetaSize > length - dataOffset;
        CHECK_ERROR_RETURN_RET(cond, false);
        metadata.dynamicMetadata.resize(dynamicMetaSize);
        cond = memcpy_s(metadata.dynamicMetadata.data(), dynamicMetaSize, data + dataOffset, dynamicMetaSize) != 0;
        CHECK_DEBUG_RETURN_RET_LOG(cond, false, "get vivid dynamic metadata failed");
        dataOffset += dynamicMetaSize;
    }
    return true;
}

static bool ParseVividJpegExtendInfo(uint8_t* data, uint32_t length, HDRVividExtendMetadata& metadata)
{
    uint32_t dataOffset = 0;
    uint16_t metadataSize = ImageUtils::BytesToUint16(data, dataOffset, length);
    CHECK_ERROR_RETURN_RET(metadataSize > length - UINT16_BYTE_COUNT, false);
    uint8_t components = ImageUtils::BytesToUint8(data, dataOffset, length);
    bool cond = components != THREE_COMPONENTS && components != ONE_COMPONENT;
    CHECK_ERROR_RETURN_RET(cond, false);
    ExtendInfoMain extendInfoMain = ParseExtendInfoMain(data, dataOffset, length, components == THREE_COMPONENTS);
    // Value-initialized: ParseColorInfo leaves a ColorInfo untouched when its size byte is 0, and the
    // fields are unconditionally copied into the output metadata afterwards (would leak stack bytes).
    ExtendInfoExtention extendInfoExtention {};
    cond = !ParseColorInfo(data, dataOffset, length, extendInfoExtention.baseColor);
    CHECK_ERROR_RETURN_RET(cond, false);
    cond = !ParseColorInfo(data, dataOffset, length, extendInfoExtention.enhanceDataColor);
    CHECK_ERROR_RETURN_RET(cond, false);
    cond = !ParseColorInfo(data, dataOffset, length, extendInfoExtention.enhanceColor);
    CHECK_ERROR_RETURN_RET(cond, false);
    cond = !ParseColorInfo(data, dataOffset, length, extendInfoExtention.combineColor);
    CHECK_ERROR_RETURN_RET(cond, false);
    cond = !ParseTransformInfo(data, dataOffset, length, extendInfoExtention.baseMapping);
    CHECK_ERROR_RETURN_RET(cond, false);
    cond = !ParseTransformInfo(data, dataOffset, length, extendInfoExtention.combineMapping);
    CHECK_ERROR_RETURN_RET(cond, false);
    ConvertExtendInfoMain(extendInfoMain, metadata);
    ConvertExtendInfoExtention(extendInfoExtention, metadata);
    return true;
}

static bool ParseVividMetadata(uint8_t* data, uint32_t length, HdrMetadata& metadata)
{
    uint32_t dataOffset = 0;
    uint8_t itut35CountryCode = ImageUtils::BytesToUint8(data, dataOffset, length);
    uint16_t terminalProvideCode = ImageUtils::BytesToUint16(data, dataOffset, length);
    uint16_t terminalProvideOrientedCode = ImageUtils::BytesToUint16(data, dataOffset, length);
    IMAGE_LOGD("vivid metadata countryCode=%{public}d,terminalCode=%{public}d,orientedcode=%{public}d",
        itut35CountryCode, terminalProvideCode, terminalProvideOrientedCode);
    uint8_t extendedFrameNumber = ImageUtils::BytesToUint8(data, dataOffset, length);
    bool cond = extendedFrameNumber < JPEG_IMAGE_NUM_TWO;
    CHECK_ERROR_RETURN_RET(cond, false);
    uint8_t fileType = ImageUtils::BytesToUint8(data, dataOffset, length);
    uint8_t metaType = ImageUtils::BytesToUint8(data, dataOffset, length);
    uint8_t enhanceType = ImageUtils::BytesToUint8(data, dataOffset, length);
    uint8_t hdrType = ImageUtils::BytesToUint8(data, dataOffset, length);
    IMAGE_LOGD("vivid metadata info hdrType=%{public}d, enhanceType=%{public}d", hdrType, enhanceType);
    cond = fileType != VIVID_FILE_TYPE_GAINMAP;
    CHECK_ERROR_RETURN_RET(cond, false);
    bool getMetadata = false;
    if (metaType > 0 && length > dataOffset + UINT16_BYTE_COUNT) {
        getMetadata = ParseVividJpegMetadata(data, dataOffset, length, metadata);
    }
    const uint8_t hasEnhanceInfo = 1;
    if (enhanceType == hasEnhanceInfo && length > dataOffset + UINT16_BYTE_COUNT) {
        metadata.extendMetaFlag =
            ParseVividJpegExtendInfo(data + dataOffset, length - dataOffset, metadata.extendMeta);
        IMAGE_LOGD("vivid get extend info result = %{public}d", metadata.extendMetaFlag);
    } else {
        metadata.extendMetaFlag = false;
    }
    return getMetadata;
}

static bool GetVividJpegMetadata(jpeg_marker_struct* markerList, HdrMetadata& metadata)
{
    for (jpeg_marker_struct* marker = markerList; marker; marker = marker->next) {
        if (JPEG_MARKER_APP8 != marker->marker) {
            continue;
        }
        if (marker->data_length <= ITUT35_TAG_SIZE ||
            memcmp(marker->data, ITUT35_TAG, ITUT35_TAG_SIZE) != 0) {
            continue;
        }
        uint8_t* data = marker->data + ITUT35_TAG_SIZE;
        uint32_t length = marker->data_length - ITUT35_TAG_SIZE;
        return ParseVividMetadata(data, length, metadata);
    }
    return false;
}

static void ParseISOExtendInfoMain(uint8_t* data, uint32_t& offset, uint32_t length,
                                   ExtendInfoMain& info, uint8_t index)
{
    bool cond = index > INDEX_TWO;
    CHECK_ERROR_RETURN(cond);
    int32_t minGainmapNumerator = ImageUtils::BytesToInt32(data, offset, length);
    uint32_t minGainmapDenominator = ImageUtils::BytesToUint32(data, offset, length);
    int32_t maxGainmapNumerator = ImageUtils::BytesToInt32(data, offset, length);
    uint32_t maxGainmapDenominator = ImageUtils::BytesToUint32(data, offset, length);
    uint32_t gammaNumerator = ImageUtils::BytesToUint32(data, offset, length);
    uint32_t gammaDenominator = ImageUtils::BytesToUint32(data, offset, length);
    int32_t baseImageOffsetNumerator = ImageUtils::BytesToInt32(data, offset, length);
    uint32_t baseImageOffsetDenominator = ImageUtils::BytesToUint32(data, offset, length);
    int32_t altImageOffsetNumerator = ImageUtils::BytesToInt32(data, offset, length);
    uint32_t altImageOffsetDenominator = ImageUtils::BytesToUint32(data, offset, length);
    IMAGE_LOGD("HDR-IMAGE ParseISO minGainmapNumerator %{public}d", minGainmapNumerator);
    IMAGE_LOGD("HDR-IMAGE ParseISO maxGainmapNumerator %{public}d", maxGainmapNumerator);
    IMAGE_LOGD("HDR-IMAGE ParseISO gammaNumerator %{public}d", gammaNumerator);
    IMAGE_LOGD("HDR-IMAGE ParseISO baseImageOffsetNumerator %{public}d", baseImageOffsetNumerator);
    IMAGE_LOGD("HDR-IMAGE ParseISO altImageOffsetNumerator %{public}d", altImageOffsetNumerator);
    if (minGainmapDenominator == EMPTY_SIZE) {
        info.gainMapMin[index] = EMPTY_SIZE;
    } else {
        info.gainMapMin[index] = static_cast<float>(minGainmapNumerator) / static_cast<float>(minGainmapDenominator);
    }

    if (maxGainmapDenominator == EMPTY_SIZE) {
        info.gainMapMax[index] = EMPTY_SIZE;
    } else {
        info.gainMapMax[index] = static_cast<float>(maxGainmapNumerator) / static_cast<float>(maxGainmapDenominator);
    }

    if (gammaDenominator == EMPTY_SIZE) {
        info.gamma[index] = EMPTY_SIZE;
    } else {
        info.gamma[index] = static_cast<float>(gammaNumerator) / static_cast<float>(gammaDenominator);
    }

    if (baseImageOffsetDenominator == EMPTY_SIZE) {
        info.baseSdrImageOffset[index] = EMPTY_SIZE;
    } else {
        info.baseSdrImageOffset[index] = static_cast<float>(baseImageOffsetNumerator) /
            static_cast<float>(baseImageOffsetDenominator);
    }

    if (altImageOffsetDenominator == EMPTY_SIZE) {
        info.altHdrImageOffset[index] = EMPTY_SIZE;
    } else {
        info.altHdrImageOffset[index] = static_cast<float>(altImageOffsetNumerator) /
            static_cast<float>(altImageOffsetDenominator);
    }
}

static void ParseISOExtendInfoThreeCom(uint8_t* data, uint32_t& offset, uint32_t lenght,
                                       uint8_t channelNum, ExtendInfoMain& info)
{
    ParseISOExtendInfoMain(data, offset, lenght, info, INDEX_ZERO);
    if (channelNum == THREE_COMPONENTS) {
        ParseISOExtendInfoMain(data, offset, lenght, info, INDEX_ONE);
        ParseISOExtendInfoMain(data, offset, lenght, info, INDEX_TWO);
    } else {
        info.gainMapMin[INDEX_ONE] = info.gainMapMin[INDEX_ZERO];
        info.gainMapMax[INDEX_ONE] = info.gainMapMax[INDEX_ZERO];
        info.gamma[INDEX_ONE] = info.gamma[INDEX_ZERO];
        info.baseSdrImageOffset[INDEX_ONE] = info.baseSdrImageOffset[INDEX_ZERO];
        info.altHdrImageOffset[INDEX_ONE] = info.altHdrImageOffset[INDEX_ZERO];
        info.gainMapMin[INDEX_TWO] = info.gainMapMin[INDEX_ZERO];
        info.gainMapMax[INDEX_TWO] = info.gainMapMax[INDEX_ZERO];
        info.gamma[INDEX_TWO] = info.gamma[INDEX_ZERO];
        info.baseSdrImageOffset[INDEX_TWO] = info.baseSdrImageOffset[INDEX_ZERO];
        info.altHdrImageOffset[INDEX_TWO] = info.altHdrImageOffset[INDEX_ZERO];
    }
}

static bool ParseISOMetadata(uint8_t* data, uint32_t length, HdrMetadata& metadata)
{
    uint32_t dataOffset = 0;
    bool cond = length < ISO_GAINMAP_METADATA_PAYLOAD_MIN_SIZE;
    CHECK_ERROR_RETURN_RET(cond, false);
    metadata.extendMeta.metaISO.writeVersion = ImageUtils::BytesToUint32(data, dataOffset, length);
    metadata.extendMeta.metaISO.miniVersion = metadata.extendMeta.metaISO.writeVersion & 0xFF;
    cond = metadata.extendMeta.metaISO.miniVersion != EMPTY_SIZE;
    CHECK_ERROR_RETURN_RET(cond, false);
    uint8_t flag = ImageUtils::BytesToUint8(data, dataOffset, length);
    // The first bit indicates the gainmapChannelNum, the second bit indicates the useBaseColorFlag.
    metadata.extendMeta.metaISO.gainmapChannelNum = ((flag & 0x80) == 0x80) ? THREE_COMPONENTS : ONE_COMPONENT;
    metadata.extendMeta.metaISO.useBaseColorFlag = ((flag & 0x40) == 0x40) ? 0x01 : 0x00;

    uint32_t baseHeadroomNumerator = ImageUtils::BytesToUint32(data, dataOffset, length);
    uint32_t baseHeadroomDenominator = ImageUtils::BytesToUint32(data, dataOffset, length);
    uint32_t altHeadroomNumerator = ImageUtils::BytesToUint32(data, dataOffset, length);
    uint32_t altHeadroomDenominator = ImageUtils::BytesToUint32(data, dataOffset, length);

    if (baseHeadroomDenominator != EMPTY_SIZE) {
        metadata.extendMeta.metaISO.baseHeadroom = static_cast<float>(baseHeadroomNumerator) /
            static_cast<float>(baseHeadroomDenominator);
    } else {
        metadata.extendMeta.metaISO.baseHeadroom = static_cast<float>(EMPTY_SIZE);
    }
    if (altHeadroomDenominator != EMPTY_SIZE) {
        metadata.extendMeta.metaISO.alternateHeadroom = static_cast<float>(altHeadroomNumerator) /
            static_cast<float>(altHeadroomDenominator);
    } else {
        metadata.extendMeta.metaISO.alternateHeadroom = static_cast<float>(EMPTY_SIZE);
    }
    ExtendInfoMain infoMain{};
    ParseISOExtendInfoThreeCom(data, dataOffset, length, metadata.extendMeta.metaISO.gainmapChannelNum, infoMain);
    ConvertExtendInfoMain(infoMain, metadata.extendMeta);
    metadata.extendMetaFlag = true;
    return true;
}

static bool GetISOGainmapMetadata(jpeg_marker_struct* markerList, HdrMetadata& metadata)
{
    for (jpeg_marker_struct* marker = markerList; marker; marker = marker->next) {
        if (JPEG_MARKER_APP2 != marker->marker) {
            continue;
        }
        if (marker->data_length <= ISO_GAINMAP_TAG_SIZE ||
            memcmp(marker->data, ISO_GAINMAP_TAG, ISO_GAINMAP_TAG_SIZE) != 0) {
            continue;
        }
        uint8_t* data = marker->data + ISO_GAINMAP_TAG_SIZE;
        uint32_t length = marker->data_length - ISO_GAINMAP_TAG_SIZE;
        return ParseISOMetadata(data, length, metadata);
    }
    return false;
}

static bool GetHdrMediaTypeInfo(jpeg_marker_struct* markerList, HdrMetadata& metadata)
{
    for (jpeg_marker_struct* marker = markerList; marker; marker = marker->next) {
        if (JPEG_MARKER_APP11 != marker->marker) {
            continue;
        }
        if (marker->data_length <= HDR_MEDIA_TYPE_TAG_SIZE ||
            memcmp(marker->data, HDR_MEDIA_TYPE_TAG, HDR_MEDIA_TYPE_TAG_SIZE) != 0) {
            continue;
        }
        uint8_t* data = marker->data + HDR_MEDIA_TYPE_TAG_SIZE;
        uint32_t dataOffset = 0;
        uint32_t length = marker->data_length - HDR_MEDIA_TYPE_TAG_SIZE;
        uint32_t hdrMediaType = ImageUtils::BytesToUint32(data, dataOffset, length);
        metadata.hdrMetadataType = static_cast<int32_t>(hdrMediaType);
        return true;
    }
    return false;
}

static bool GetJpegGainMapMetadata(SkJpegCodec* codec, ImageHdrType type, HdrMetadata& metadata)
{
    bool cond = codec == nullptr || codec->decoderMgr() == nullptr || codec->decoderMgr()->dinfo() == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "GetJpegGainMapMetadata codec is nullptr");
    jpeg_marker_struct* markerList = codec->decoderMgr()->dinfo()->marker_list;
    CHECK_ERROR_RETURN_RET(!markerList, false);
    GetHdrMediaTypeInfo(markerList, metadata);
    switch (type) {
        case ImageHdrType::HDR_VIVID_DUAL: {
            bool res = GetVividJpegMetadata(markerList, metadata);
            if (res && !metadata.extendMetaFlag) {
                GetISOGainmapMetadata(markerList, metadata);
            }
            return res;
        }
        case ImageHdrType::HDR_CUVA:
            return true;
        case ImageHdrType::HDR_ISO_DUAL:
            return GetISOGainmapMetadata(markerList, metadata);
        default:
            return false;
    }
}

#ifdef HEIF_HW_DECODE_ENABLE
static vector<uint8_t> ParseHeifStaticMetadata(const vector<uint8_t>& displayInfo, const vector<uint8_t>& lightInfo)
{
#if defined(_WIN32) || defined(_APPLE) || defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    return {};
#else
    HDI::Display::Graphic::Common::V1_0::HdrStaticMetadata staticMetadata{};
    DisplayColourVolume displayColourVolume{};
    ContentLightLevelInfo lightLevelInfo{};
    if (!lightInfo.empty()) {
        if (memcpy_s(&lightLevelInfo, sizeof(ContentLightLevelInfo), lightInfo.data(), lightInfo.size()) != EOK) {
            return {};
        }
    }
    if (!displayInfo.empty()) {
        if (memcpy_s(&displayColourVolume, sizeof(DisplayColourVolume),
            displayInfo.data(), displayInfo.size()) != EOK) {
            return {};
        }
    }
    const float colorScale = 0.00002f;
    const float lumScale = 0.0001f;
    staticMetadata.smpte2086.displayPrimaryRed.x = colorScale * (float)displayColourVolume.red.x;
    staticMetadata.smpte2086.displayPrimaryRed.y = colorScale * (float)displayColourVolume.red.y;
    staticMetadata.smpte2086.displayPrimaryGreen.x = colorScale * (float)displayColourVolume.green.x;
    staticMetadata.smpte2086.displayPrimaryGreen.y = colorScale * (float)displayColourVolume.green.y;
    staticMetadata.smpte2086.displayPrimaryBlue.x = colorScale * (float)displayColourVolume.blue.x;
    staticMetadata.smpte2086.displayPrimaryBlue.y = colorScale * (float)displayColourVolume.blue.y;
    staticMetadata.smpte2086.whitePoint.x = colorScale * (float)displayColourVolume.whitePoint.x;
    staticMetadata.smpte2086.whitePoint.y = colorScale * (float)displayColourVolume.whitePoint.y;
    // mdcv stores both luminance values in units of 0.0001 cd/m2 (same as the HEVC SEI it mirrors).
    staticMetadata.smpte2086.maxLuminance = lumScale * (float)displayColourVolume.luminanceMax;
    staticMetadata.smpte2086.minLuminance = lumScale * (float)displayColourVolume.luminanceMin;
    staticMetadata.cta861.maxContentLightLevel = (float)lightLevelInfo.maxContentLightLevel;
    staticMetadata.cta861.maxFrameAverageLightLevel = (float)lightLevelInfo.maxPicAverageLightLevel;
    uint32_t vecSize = sizeof(HDI::Display::Graphic::Common::V1_0::HdrStaticMetadata);
    std::vector<uint8_t> staticMetadataVec(vecSize);
    if (memcpy_s(staticMetadataVec.data(), vecSize, &staticMetadata, vecSize) != EOK) {
        return {};
    }
    return staticMetadataVec;
#endif
}

static bool GetHeifMetadata(HeifDecoder* heifDecoder, ImageHdrType type, HdrMetadata& metadata)
{
    bool cond = heifDecoder == nullptr;
    CHECK_ERROR_RETURN_RET(cond, false);
    if (type == ImageHdrType::HDR_VIVID_DUAL || type == ImageHdrType::HDR_VIVID_SINGLE) {
        vector<uint8_t> uwaInfo;
        vector<uint8_t> displayInfo;
        vector<uint8_t> lightInfo;
        heifDecoder->getVividMetadata(uwaInfo, displayInfo, lightInfo);
        cond = uwaInfo.empty();
        CHECK_ERROR_RETURN_RET(cond, false);
        metadata.staticMetadata = ParseHeifStaticMetadata(displayInfo, lightInfo);
        bool res = ParseVividMetadata(uwaInfo.data(), uwaInfo.size(), metadata);
        if (!metadata.extendMetaFlag) {
            vector<uint8_t> isoMetadata;
            heifDecoder->getISOMetadata(isoMetadata);
            cond = isoMetadata.empty();
            CHECK_ERROR_RETURN_RET(cond, res);
            if (isoMetadata.size() > EMPTY_SIZE && isoMetadata[INDEX_ZERO] == EMPTY_SIZE) {
                ParseISOMetadata(isoMetadata.data() + INDEX_ONE, isoMetadata.size() - INDEX_ONE, metadata);
            }
        }
        return res;
    } else if (type == ImageHdrType::HDR_ISO_DUAL || type == ImageHdrType::HDR_ISO_SINGLE) {
        vector<uint8_t> isoMetadata;
        heifDecoder->getISOMetadata(isoMetadata);
        if (isoMetadata.empty()) {
            return false;
        }
        if (isoMetadata.size() > EMPTY_SIZE && isoMetadata[INDEX_ZERO] == EMPTY_SIZE) {
            return ParseISOMetadata(isoMetadata.data() + INDEX_ONE, isoMetadata.size() - INDEX_ONE, metadata);
        }
    }
    return false;
}
#endif

bool HdrHelper::GetMetadata(SkCodec* codec, ImageHdrType type, HdrMetadata& metadata)
{
    bool cond = type <= ImageHdrType::SDR || codec == nullptr;
    CHECK_ERROR_RETURN_RET(cond, false);
    switch (codec->getEncodedFormat()) {
        case SkEncodedImageFormat::kJPEG: {
            SkJpegCodec* jpegCodec = static_cast<SkJpegCodec*>(codec);
            return GetJpegGainMapMetadata(jpegCodec, type, metadata);
        }
        case SkEncodedImageFormat::kHEIF: {
#ifdef HEIF_HW_DECODE_ENABLE
            auto decoder = reinterpret_cast<HeifDecoder*>(codec->getHeifContext());
            return GetHeifMetadata(decoder, type, metadata);
#else
            return false;
#endif
        }
        default:
            return false;
    }
}

/// pack jpeg base image vivid marker
static void PackVividPreInfo(vector<uint8_t>& bytes, uint32_t& offset, bool base, bool enhanceType)
{
    bytes[offset++] = 0x26; // itut35 country code
    bytes[offset++] = 0x00;
    bytes[offset++] = 0x04; // terminalProvideCode
    bytes[offset++] = 0x00;
    bytes[offset++] = 0x07; // terminalProvideOrientedCode
    bytes[offset++] = 0x02; // extendFrameNumber
    bytes[offset++] = base ? INDEX_ONE : INDEX_TWO; // fileType
    bytes[offset++] = base ? INDEX_ZERO : INDEX_ONE; // metaType
    bytes[offset++] = ((!base) && enhanceType) ? INDEX_ONE : INDEX_ZERO; // enhanceType
    bytes[offset++] = INDEX_ZERO;
}


uint32_t HdrJpegPackerHelper::GetBaseVividMarkerSize()
{
    const uint32_t baseInfoMarkerLength =
        JPEG_MARKER_TAG_SIZE + JPEG_MARKER_LENGTH_SIZE + ITUT35_TAG_SIZE +
        VIVID_PRE_INFO_SIZE + UINT32_BYTE_COUNT + // offset size
        UINT32_BYTE_COUNT; // gainmap length size
    return baseInfoMarkerLength;
}

vector<uint8_t> HdrJpegPackerHelper::PackBaseVividMarker(uint32_t gainmapOffset, uint32_t preOffset, uint32_t appSize)
{
    const uint32_t baseInfoMarkerLength = GetBaseVividMarkerSize();
    vector<uint8_t> bytes(baseInfoMarkerLength);
    uint32_t index = 0;
    bytes[index++] = JPEG_MARKER_PREFIX;
    bytes[index++] = JPEG_MARKER_APP8;
    // length does not contain marker tag size;
    uint32_t markerDataLength = baseInfoMarkerLength - JPEG_MARKER_TAG_SIZE;
    ImageUtils::Uint16ToBytes(markerDataLength, bytes, index);
    ImageUtils::ArrayToBytes(ITUT35_TAG, ITUT35_TAG_SIZE, bytes, index);
    PackVividPreInfo(bytes, index, true, false);
    // set gainmap offset1 (gainmapOffset - current position offset)
    ImageUtils::Uint32ToBytes(gainmapOffset - preOffset, bytes, index);
    // set gainmap offset2 (gainmap size - app size)
    ImageUtils::Uint32ToBytes(gainmapOffset - appSize, bytes, index);
    return bytes;
}

vector<uint8_t> HdrJpegPackerHelper::PackBaseMpfMarker(uint32_t baseSize, uint32_t gainmapSize, uint32_t appOffset,
    uint32_t depthSize)
{
    const uint32_t MPF_OFFSET_BASE_SIZE = JPEG_MARKER_TAG_SIZE + JPEG_MARKER_LENGTH_SIZE + MPF_TAG_SIZE;
    if (baseSize < MPF_OFFSET_BASE_SIZE || appOffset > baseSize - MPF_OFFSET_BASE_SIZE) {
        IMAGE_LOGE("Invalid parameter: baseSize is too small");
        return {};
    }
    uint32_t tiffBase = appOffset + MPF_OFFSET_BASE_SIZE;
    std::vector<SingleJpegImage> mpfImages;
    mpfImages.push_back({.offset = 0, .size = baseSize});
    mpfImages.push_back({.offset = baseSize - tiffBase, .size = gainmapSize});
    if (depthSize > 0) {
        mpfImages.push_back({.offset = baseSize + gainmapSize - tiffBase, .size = depthSize});
    }
    return JpegMpfPacker::PackMpfMarker(mpfImages);
}

vector<uint8_t> HdrJpegPackerHelper::PackBaseISOMarker()
{
    // marker + isoGainmapTag + ISOPayload
    uint32_t isoBaseLength = UINT32_BYTE_COUNT + ISO_GAINMAP_TAG_SIZE + UINT32_BYTE_COUNT;
    vector<uint8_t> bytes(isoBaseLength);
    uint32_t index = 0;
    bytes[index++] = JPEG_MARKER_PREFIX;
    bytes[index++] = JPEG_MARKER_APP2;
    // length dose not contain marker
    uint32_t length = isoBaseLength - JPEG_MARKER_TAG_SIZE;
    ImageUtils::Uint16ToBytes(length, bytes, index); // set iso marker size
    ImageUtils::ArrayToBytes(ISO_GAINMAP_TAG, ISO_GAINMAP_TAG_SIZE, bytes, index);
    ImageUtils::Uint32ToBytes(EMPTY_SIZE, bytes, index); // set iso payload size
    return bytes;
}

vector<uint8_t> HdrJpegPackerHelper::PackHdrMediaTypeMarker(HdrMetadata& hdrMetadata)
{
    // marker + hdrMediaTypeTag + TypeNumber
    uint32_t hdrMediaTypeLength = UINT32_BYTE_COUNT + HDR_MEDIA_TYPE_TAG_SIZE + UINT32_BYTE_COUNT;
    vector<uint8_t> bytes(hdrMediaTypeLength);
    uint32_t index = 0;
    bytes[index++] = JPEG_MARKER_PREFIX;
    bytes[index++] = JPEG_MARKER_APP11;
    // length dose not contain marker
    uint32_t length = hdrMediaTypeLength - JPEG_MARKER_TAG_SIZE;
    ImageUtils::Uint16ToBytes(length, bytes, index); // set iso marker size
    ImageUtils::ArrayToBytes(HDR_MEDIA_TYPE_TAG, HDR_MEDIA_TYPE_TAG_SIZE, bytes, index);
    ImageUtils::Uint32ToBytes(static_cast<uint32_t>(hdrMetadata.hdrMetadataType), bytes, index);
    return bytes;
}

static void PackExtendInfoMain(vector<uint8_t>& bytes, uint32_t& offset, HDRVividExtendMetadata& metadata)
{
    IMAGE_LOGI("HDR-IMAGE PackISO MinGainmap = %{public}f, MaxGainmap = %{public}f,"
               "BaselineOffset = %{public}f, AlternateOffset = %{public}f",
               metadata.metaISO.enhanceClippedThreholdMinGainmap[INDEX_ZERO],
               metadata.metaISO.enhanceClippedThreholdMaxGainmap[INDEX_ZERO],
               metadata.metaISO.enhanceMappingBaselineOffset[INDEX_ZERO],
               metadata.metaISO.enhanceMappingAlternateOffset[INDEX_ZERO]);
    ImageUtils::FloatToBytes(metadata.metaISO.enhanceClippedThreholdMinGainmap[INDEX_ZERO], bytes, offset);
    ImageUtils::FloatToBytes(metadata.metaISO.enhanceClippedThreholdMaxGainmap[INDEX_ZERO], bytes, offset);
    ImageUtils::FloatToBytes(metadata.metaISO.enhanceMappingGamma[INDEX_ZERO], bytes, offset);
    ImageUtils::FloatToBytes(metadata.metaISO.enhanceMappingBaselineOffset[INDEX_ZERO], bytes, offset);
    ImageUtils::FloatToBytes(metadata.metaISO.enhanceMappingAlternateOffset[INDEX_ZERO], bytes, offset);

    ImageUtils::FloatToBytes(metadata.metaISO.enhanceClippedThreholdMinGainmap[INDEX_ONE], bytes, offset);
    ImageUtils::FloatToBytes(metadata.metaISO.enhanceClippedThreholdMaxGainmap[INDEX_ONE], bytes, offset);
    ImageUtils::FloatToBytes(metadata.metaISO.enhanceMappingGamma[INDEX_ONE], bytes, offset);
    ImageUtils::FloatToBytes(metadata.metaISO.enhanceMappingBaselineOffset[INDEX_ONE], bytes, offset);
    ImageUtils::FloatToBytes(metadata.metaISO.enhanceMappingAlternateOffset[INDEX_ONE], bytes, offset);

    ImageUtils::FloatToBytes(metadata.metaISO.enhanceClippedThreholdMinGainmap[INDEX_TWO], bytes, offset);
    ImageUtils::FloatToBytes(metadata.metaISO.enhanceClippedThreholdMaxGainmap[INDEX_TWO], bytes, offset);
    ImageUtils::FloatToBytes(metadata.metaISO.enhanceMappingGamma[INDEX_TWO], bytes, offset);
    ImageUtils::FloatToBytes(metadata.metaISO.enhanceMappingBaselineOffset[INDEX_TWO], bytes, offset);
    ImageUtils::FloatToBytes(metadata.metaISO.enhanceMappingAlternateOffset[INDEX_TWO], bytes, offset);
}

static void PackTransformInfo(vector<uint8_t>& bytes, uint32_t& offset, uint8_t flag, vector<uint8_t> mapping)
{
    if (flag == EMPTY_SIZE || flag != mapping.size()) {
        ImageUtils::Uint16ToBytes((uint16_t)EMPTY_SIZE, bytes, offset);
        return;
    }
    uint16_t transformSize = flag + UINT8_BYTE_COUNT;
    ImageUtils::Uint16ToBytes(transformSize, bytes, offset);
    if (offset + flag > bytes.size()) {
        return;
    }
    bytes[offset++] = flag;
    size_t remainSpace = bytes.size() - offset;
    if (remainSpace < flag) {
        offset -= (UINT8_BYTE_COUNT + UINT16_BYTE_COUNT);
        ImageUtils::Uint16ToBytes((uint16_t)EMPTY_SIZE, bytes, offset);
        return;
    }
    if (memcpy_s(bytes.data() + offset, flag, mapping.data(), flag) != 0) {
        offset -= (UINT8_BYTE_COUNT + UINT16_BYTE_COUNT);
        ImageUtils::Uint16ToBytes((uint16_t)EMPTY_SIZE, bytes, offset);
        return;
    }
    offset += flag;
}

static void PackExtendInfoExtention(vector<uint8_t>& bytes, uint32_t& offset, const HDRVividExtendMetadata& metadata)
{
    bytes[offset++] = COLOR_INFO_BYTES;
    bytes[offset++] = metadata.baseColorMeta.baseColorPrimary;
    bytes[offset++] = metadata.baseColorMeta.baseTransFunction;
    bytes[offset++] = metadata.baseColorMeta.baseColorModel;
    bytes[offset++] = COLOR_INFO_BYTES;
    bytes[offset++] = metadata.gainmapColorMeta.enhanceDataColorPrimary;
    bytes[offset++] = metadata.gainmapColorMeta.enhanceDataTransFunction;
    bytes[offset++] = metadata.gainmapColorMeta.enhanceDataColorModel;
    bytes[offset++] = COLOR_INFO_BYTES;
    bytes[offset++] = metadata.gainmapColorMeta.alternateColorPrimary;
    bytes[offset++] = metadata.gainmapColorMeta.alternateTransFunction;
    bytes[offset++] = metadata.gainmapColorMeta.alternateColorModel;
    bytes[offset++] = COLOR_INFO_BYTES;
    bytes[offset++] = metadata.gainmapColorMeta.combineColorPrimary;
    bytes[offset++] = metadata.gainmapColorMeta.combineTransFunction;
    bytes[offset++] = metadata.gainmapColorMeta.combineColorModel;
    PackTransformInfo(bytes, offset, metadata.baseColorMeta.baseMappingFlag, metadata.baseColorMeta.baseMapping);
    PackTransformInfo(bytes, offset, metadata.gainmapColorMeta.combineMappingFlag,
        metadata.gainmapColorMeta.combineMapping);
}

static uint16_t GetExtendMetadataSize(bool vividExtendFlag, const HDRVividExtendMetadata& metadata)
{
    if (!vividExtendFlag) {
        return EMPTY_SIZE;
    }
    const uint8_t colorInfoNum = 4;
    uint16_t extendInfoExtentionSize = (COLOR_INFO_BYTES + UINT8_BYTE_COUNT) * colorInfoNum +
        UINT16_BYTE_COUNT + UINT16_BYTE_COUNT; // "baseTransformInfoSize" count + "EnhanceTransformInfoSize" count
    if (metadata.baseColorMeta.baseMappingFlag > EMPTY_SIZE) {
        // "mapping" + "mapping" bytes
        extendInfoExtentionSize += metadata.baseColorMeta.baseMappingFlag + UINT8_BYTE_COUNT;
    }
    if (metadata.gainmapColorMeta.combineMappingFlag > EMPTY_SIZE) {
        extendInfoExtentionSize += metadata.gainmapColorMeta.combineMappingFlag + UINT8_BYTE_COUNT;
    }
    uint16_t extendSize = UINT8_BYTE_COUNT + EXTEND_INFO_MAIN_SIZE + extendInfoExtentionSize;
    return extendSize;
}

static void PackExtendMetadata(vector<uint8_t>& bytes, uint32_t& index, HDRVividExtendMetadata& metadata)
{
    uint16_t length = GetExtendMetadataSize(true, metadata);
    CHECK_ERROR_RETURN(index + length > bytes.size());
    ImageUtils::Uint16ToBytes(length, bytes, index);
    bytes[index++] = THREE_COMPONENTS;
    PackExtendInfoMain(bytes, index, metadata);
    PackExtendInfoExtention(bytes, index, metadata);
}

static bool PackVividStaticMetadata(vector<uint8_t>& bytes, uint32_t& index, vector<uint8_t>& staticVec)
{
#if defined(_WIN32) || defined(_APPLE) || defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    return false;
#else
    HdrStaticMetadata staticMeta;
    uint32_t vecSize = sizeof(HdrStaticMetadata);
    CHECK_ERROR_RETURN_RET_LOG(staticVec.size() < vecSize, false, "PackVividStaticMetadata staticVec size too small");
    bool cond = memcpy_s(&staticMeta, vecSize, staticVec.data(), vecSize) != EOK;
    CHECK_ERROR_RETURN_RET(cond, false);
    ImageUtils::Uint16ToBytes(VIVID_STATIC_METADATA_SIZE_IN_IMAGE, bytes, index);
    ImageUtils::Uint16ToBytes((uint16_t)(staticMeta.smpte2086.displayPrimaryRed.x / SM_COLOR_SCALE), bytes, index);
    ImageUtils::Uint16ToBytes((uint16_t)(staticMeta.smpte2086.displayPrimaryRed.y / SM_COLOR_SCALE), bytes, index);
    ImageUtils::Uint16ToBytes((uint16_t)(staticMeta.smpte2086.displayPrimaryGreen.x / SM_COLOR_SCALE), bytes, index);
    ImageUtils::Uint16ToBytes((uint16_t)(staticMeta.smpte2086.displayPrimaryGreen.y / SM_COLOR_SCALE), bytes, index);
    ImageUtils::Uint16ToBytes((uint16_t)(staticMeta.smpte2086.displayPrimaryBlue.x / SM_COLOR_SCALE), bytes, index);
    ImageUtils::Uint16ToBytes((uint16_t)(staticMeta.smpte2086.displayPrimaryBlue.y / SM_COLOR_SCALE), bytes, index);
    ImageUtils::Uint16ToBytes((uint16_t)(staticMeta.smpte2086.whitePoint.x / SM_COLOR_SCALE), bytes, index);
    ImageUtils::Uint16ToBytes((uint16_t)(staticMeta.smpte2086.whitePoint.y / SM_COLOR_SCALE), bytes, index);
    ImageUtils::Uint32ToBytes((uint16_t)(staticMeta.smpte2086.maxLuminance), bytes, index);
    ImageUtils::Uint32ToBytes((uint16_t)(staticMeta.smpte2086.minLuminance / SM_LUM_SCALE), bytes, index);
    ImageUtils::Uint16ToBytes((uint16_t)staticMeta.cta861.maxContentLightLevel, bytes, index);
    ImageUtils::Uint16ToBytes((uint16_t)staticMeta.cta861.maxFrameAverageLightLevel, bytes, index);
    return true;
#endif
}

static bool PackVividMetadata(vector<uint8_t>& bytes, uint32_t& index, HdrMetadata& metadata)
{
    uint32_t dynamicMetadataSize = metadata.dynamicMetadata.size();
    const uint32_t metadataSize =
        UINT16_BYTE_COUNT + VIVID_STATIC_METADATA_SIZE_IN_IMAGE + UINT16_BYTE_COUNT + dynamicMetadataSize;
    PackVividPreInfo(bytes, index, false, false);
    ImageUtils::Uint16ToBytes(metadataSize, bytes, index);
    if (metadata.staticMetadata.empty()) {
        IMAGE_LOGI("HDR-IMAGE vivid staticMeta size is 0");
        ImageUtils::Uint16ToBytes(EMPTY_META_SIZE, bytes, index);
    } else if (!PackVividStaticMetadata(bytes, index, metadata.staticMetadata)) {
        return false;
    }
    ImageUtils::Uint16ToBytes(dynamicMetadataSize, bytes, index);
    bool cond = (!metadata.dynamicMetadata.empty() && memcpy_s(bytes.data() + index, bytes.size() - index,
        metadata.dynamicMetadata.data(), metadata.dynamicMetadata.size()) != EOK);
    CHECK_ERROR_RETURN_RET(cond, false);
    index += metadata.dynamicMetadata.size();
    PackExtendMetadata(bytes, index, metadata.extendMeta);
    return true;
}

std::vector<uint8_t> HdrJpegPackerHelper::PackVividMetadataMarker(HdrMetadata& metadata)
{
    uint32_t dynamicMetadataSize = metadata.dynamicMetadata.size();
    // metadataSize + staticMetadataSize + staticMetadata + dynamicMetadataSize + dynamicMetadata
    const uint32_t metadataSize = UINT16_BYTE_COUNT + UINT16_BYTE_COUNT + VIVID_STATIC_METADATA_SIZE_IN_IMAGE +
        UINT16_BYTE_COUNT + dynamicMetadataSize;
    uint32_t extendInfoSize = GetExtendMetadataSize(false, metadata.extendMeta);
    uint32_t markerLength = UINT32_BYTE_COUNT + ITUT35_TAG_SIZE + VIVID_METADATA_PRE_INFO_SIZE +
        metadataSize;
    if (extendInfoSize != EMPTY_SIZE) {
        markerLength += (UINT16_BYTE_COUNT + extendInfoSize);
    }
    uint32_t storeLength = markerLength - JPEG_MARKER_TAG_SIZE;
    // The APP8 segment length field is 16 bits: a larger payload would be written with a truncated
    // length that contradicts the actual marker content (dynamic metadata is application supplied).
    CHECK_ERROR_RETURN_RET_LOG(storeLength > JPEG_APP_MARKER_MAX_LENGTH, {},
        "vivid metadata marker length overflow %{public}u", storeLength);
    vector<uint8_t> bytes(markerLength);
    uint32_t index = 0;
    bytes[index++] = JPEG_MARKER_PREFIX;
    bytes[index++] = JPEG_MARKER_APP8;
    ImageUtils::Uint16ToBytes(storeLength, bytes, index);
    ImageUtils::ArrayToBytes(ITUT35_TAG, ITUT35_TAG_SIZE, bytes, index);
    bool cond = PackVividMetadata(bytes, index, metadata);
    CHECK_ERROR_RETURN_RET_LOG(!cond, {}, "hdr image package metadata failed");
    return bytes;
}

// ISO metadata floats are externally supplied (application setMetadata or a parsed source image) and
// are serialized scaled by DENOMINATOR. Narrow them explicitly: a float-to-integer conversion outside
// the target range is undefined behaviour (UBSan abort in sanitized builds, garbage values otherwise).
static bool IsScaledInt32InRange(float value)
{
    double scaled = static_cast<double>(value) * DENOMINATOR;
    return scaled > -SCALED_INT32_LIMIT && scaled < SCALED_INT32_LIMIT;
}

static bool IsScaledUint32InRange(float value)
{
    double scaled = static_cast<double>(value) * DENOMINATOR;
    return scaled >= 0.0 && scaled < SCALED_UINT32_LIMIT;
}

// Callers must have validated the value with the predicates above.
static int32_t ScaleToInt32(float value)
{
    return static_cast<int32_t>(static_cast<double>(value) * DENOMINATOR);
}

static uint32_t ScaleToUint32(float value)
{
    return static_cast<uint32_t>(static_cast<double>(value) * DENOMINATOR);
}

static bool CheckISOExtendInfoRange(const ISOMetadata& metadata)
{
    for (uint32_t i = 0; i < THREE_COMPONENTS; i++) {
        bool invalid = !IsScaledInt32InRange(metadata.enhanceClippedThreholdMinGainmap[i]) ||
            !IsScaledInt32InRange(metadata.enhanceClippedThreholdMaxGainmap[i]) ||
            !IsScaledUint32InRange(metadata.enhanceMappingGamma[i]) ||
            !IsScaledInt32InRange(metadata.enhanceMappingBaselineOffset[i]) ||
            !IsScaledInt32InRange(metadata.enhanceMappingAlternateOffset[i]);
        CHECK_ERROR_RETURN_RET_LOG(invalid, false, "iso metadata value out of range, index:%{public}u", i);
    }
    return true;
}

static bool PackISOExtendInfo(vector<uint8_t>& bytes, uint32_t& offset, const ISOMetadata& metadata)
{
    // Out-of-range metadata is reported as an encode failure instead of being silently rewritten to 0,
    // so it can never produce a file whose gainmap parameters contradict the application's input.
    bool valid = CheckISOExtendInfoRange(metadata);
    CHECK_ERROR_RETURN_RET(!valid, false);
    ImageUtils::Int32ToBytes(ScaleToInt32(metadata.enhanceClippedThreholdMinGainmap[INDEX_ZERO]), bytes, offset);
    ImageUtils::Uint32ToBytes(DENOMINATOR, bytes, offset);
    ImageUtils::Int32ToBytes(ScaleToInt32(metadata.enhanceClippedThreholdMaxGainmap[INDEX_ZERO]), bytes, offset);
    ImageUtils::Uint32ToBytes(DENOMINATOR, bytes, offset);
    ImageUtils::Uint32ToBytes(ScaleToUint32(metadata.enhanceMappingGamma[INDEX_ZERO]), bytes, offset);
    ImageUtils::Uint32ToBytes(DENOMINATOR, bytes, offset);
    ImageUtils::Int32ToBytes(ScaleToInt32(metadata.enhanceMappingBaselineOffset[INDEX_ZERO]), bytes, offset);
    ImageUtils::Uint32ToBytes(DENOMINATOR, bytes, offset);
    ImageUtils::Int32ToBytes(ScaleToInt32(metadata.enhanceMappingAlternateOffset[INDEX_ZERO]), bytes, offset);
    ImageUtils::Uint32ToBytes(DENOMINATOR, bytes, offset);

    ImageUtils::Int32ToBytes(ScaleToInt32(metadata.enhanceClippedThreholdMinGainmap[INDEX_ONE]), bytes, offset);
    ImageUtils::Uint32ToBytes(DENOMINATOR, bytes, offset);
    ImageUtils::Int32ToBytes(ScaleToInt32(metadata.enhanceClippedThreholdMaxGainmap[INDEX_ONE]), bytes, offset);
    ImageUtils::Uint32ToBytes(DENOMINATOR, bytes, offset);
    ImageUtils::Uint32ToBytes(ScaleToUint32(metadata.enhanceMappingGamma[INDEX_ONE]), bytes, offset);
    ImageUtils::Uint32ToBytes(DENOMINATOR, bytes, offset);
    ImageUtils::Int32ToBytes(ScaleToInt32(metadata.enhanceMappingBaselineOffset[INDEX_ONE]), bytes, offset);
    ImageUtils::Uint32ToBytes(DENOMINATOR, bytes, offset);
    ImageUtils::Int32ToBytes(ScaleToInt32(metadata.enhanceMappingAlternateOffset[INDEX_ONE]), bytes, offset);
    ImageUtils::Uint32ToBytes(DENOMINATOR, bytes, offset);

    ImageUtils::Int32ToBytes(ScaleToInt32(metadata.enhanceClippedThreholdMinGainmap[INDEX_TWO]), bytes, offset);
    ImageUtils::Uint32ToBytes(DENOMINATOR, bytes, offset);
    ImageUtils::Int32ToBytes(ScaleToInt32(metadata.enhanceClippedThreholdMaxGainmap[INDEX_TWO]), bytes, offset);
    ImageUtils::Uint32ToBytes(DENOMINATOR, bytes, offset);
    ImageUtils::Uint32ToBytes(ScaleToUint32(metadata.enhanceMappingGamma[INDEX_TWO]), bytes, offset);
    ImageUtils::Uint32ToBytes(DENOMINATOR, bytes, offset);
    ImageUtils::Int32ToBytes(ScaleToInt32(metadata.enhanceMappingBaselineOffset[INDEX_TWO]), bytes, offset);
    ImageUtils::Uint32ToBytes(DENOMINATOR, bytes, offset);
    ImageUtils::Int32ToBytes(ScaleToInt32(metadata.enhanceMappingAlternateOffset[INDEX_TWO]), bytes, offset);
    ImageUtils::Uint32ToBytes(DENOMINATOR, bytes, offset);
    return true;
}

// Pack the two headroom rationals (numerator/denominator pairs) of the ISO gainmap header.
static bool PackISOHeadroom(vector<uint8_t>& bytes, uint32_t& index, const ISOMetadata& meta)
{
    uint32_t baseHeadroomNumerator = EMPTY_SIZE;
    if (meta.baseHeadroom > (float)EMPTY_SIZE) {
        bool validHeadroom = IsScaledUint32InRange(meta.baseHeadroom);
        CHECK_ERROR_RETURN_RET_LOG(!validHeadroom, false, "baseHeadroom out of range: %{public}f",
            meta.baseHeadroom);
        baseHeadroomNumerator = ScaleToUint32(meta.baseHeadroom);
    }
    ImageUtils::Uint32ToBytes(baseHeadroomNumerator, bytes, index);
    ImageUtils::Uint32ToBytes(DENOMINATOR, bytes, index);
    uint32_t altHeadroomNumerator = EMPTY_SIZE;
    uint32_t altHeadroomDenominator = 0x01;
    if (meta.alternateHeadroom > (float)EMPTY_SIZE) {
        bool validHeadroom = IsScaledUint32InRange(meta.alternateHeadroom);
        CHECK_ERROR_RETURN_RET_LOG(!validHeadroom, false, "alternateHeadroom out of range: %{public}f",
            meta.alternateHeadroom);
        altHeadroomNumerator = ScaleToUint32(meta.alternateHeadroom);
        altHeadroomDenominator = DENOMINATOR;
    }
    IMAGE_LOGD("HDR-IMAGE baseHeadroom: %{public}d, altHeadroom: %{public}d",
        baseHeadroomNumerator, altHeadroomNumerator);
    ImageUtils::Uint32ToBytes(altHeadroomNumerator, bytes, index);
    ImageUtils::Uint32ToBytes(altHeadroomDenominator, bytes, index);
    return true;
}

vector<uint8_t> HdrJpegPackerHelper::PackISOMetadataMarker(HdrMetadata& metadata)
{
    HDRVividExtendMetadata extendMeta = metadata.extendMeta;
    // flag(u8)+baseheadroomNumerator(u32)+baseheadroomDenomintor(u32)+altheadroom(u32)+altheadroomDenominator(u32)
    uint32_t isoInfoSize =
        UINT8_BYTE_COUNT + UINT32_BYTE_COUNT + UINT32_BYTE_COUNT + UINT32_BYTE_COUNT + UINT32_BYTE_COUNT;
    const uint32_t extendInfoMainParaNum = 10;
    const uint32_t isoExtendInfoSize = UINT32_BYTE_COUNT * extendInfoMainParaNum * THREE_COMPONENTS;
    // marker + isoGainmapTag + version + isoinfo + extendInfoMain
    uint32_t markerLength = UINT32_BYTE_COUNT + ISO_GAINMAP_TAG_SIZE + UINT32_BYTE_COUNT +
        isoInfoSize + isoExtendInfoSize;
    vector<uint8_t> bytes(markerLength);
    uint32_t index = 0;
    bytes[index++] = JPEG_MARKER_PREFIX;
    bytes[index++] = JPEG_MARKER_APP2;
    uint32_t storeLength = markerLength - JPEG_MARKER_TAG_SIZE;
    ImageUtils::Uint16ToBytes(storeLength, bytes, index);
    CHECK_ERROR_RETURN_RET(memcpy_s(bytes.data() + index, bytes.size() - index, ISO_GAINMAP_TAG,
        ISO_GAINMAP_TAG_SIZE) != EOK, {});
    index += ISO_GAINMAP_TAG_SIZE;
    ImageUtils::Uint32ToBytes(extendMeta.metaISO.writeVersion, bytes, index);
    bytes[index] = 0x00;
    if (extendMeta.metaISO.useBaseColorFlag) {
        bytes[index] |= 0x40;
    }
    if (extendMeta.metaISO.gainmapChannelNum == GAINMAP_CHANNEL_NUM_THREE) {
        bytes[index] |= 0x80;
    }
    index++;
    bool headroomPacked = PackISOHeadroom(bytes, index, extendMeta.metaISO);
    CHECK_ERROR_RETURN_RET_LOG(!headroomPacked, {}, "iso headroom pack failed");
    bool packed = PackISOExtendInfo(bytes, index, extendMeta.metaISO);
    CHECK_ERROR_RETURN_RET_LOG(!packed, {}, "iso extend info pack failed");
    return bytes;
}

static bool WriteJpegPreApp(sk_sp<SkData>& imageData, SkWStream& outputStream,
    uint32_t& index, uint32_t& jfifSize)
{
    bool cond = imageData == nullptr || imageData->data() == nullptr || imageData->size() < JPEG_MARKER_TAG_SIZE;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "hdr encode, invalid image data");
    const uint8_t* imageBytes = reinterpret_cast<const uint8_t*>(imageData->data());
    bool invalidSoi = std::memcmp(JPEG_SOI_HEADER, imageBytes, JPEG_MARKER_TAG_SIZE) != 0;
    CHECK_ERROR_RETURN_RET_LOG(invalidSoi, false, "HDR-IMAGE hdr encode, the spliced image is not a jpeg");
    uint32_t dataSize = imageData->size();
    if (!outputStream.write(imageBytes, JPEG_MARKER_TAG_SIZE)) {
        IMAGE_LOGE("WriteJpegPreApp write SOI failed");
        return false;
    }
    index += JPEG_MARKER_TAG_SIZE;

    while (index + JPEG_HEADRE_OFFSET < dataSize) {
        cond = imageBytes[index] != JPEG_MARKER_PREFIX;
        CHECK_ERROR_RETURN_RET(cond, false);

        if ((imageBytes[index + INDEX_ONE] & 0xF0) != JPEG_MARKER_APP0) {
            return true;
        }

        uint16_t markerSize =
            (imageBytes[index + INDEX_TWO] << MOVE_ONE_BYTE) |
            imageBytes[index + INDEX_THREE];
        cond = index + markerSize + JPEG_MARKER_TAG_SIZE > dataSize;
        CHECK_ERROR_RETURN_RET(cond, false);

        if (!outputStream.write(
            imageBytes + index, markerSize + JPEG_MARKER_TAG_SIZE)) {
            IMAGE_LOGE("WriteJpegPreApp write APP marker failed");
            return false;
        }
        if (imageBytes[index + INDEX_ONE] == JPEG_MARKER_APP0) {
            jfifSize = markerSize + JPEG_MARKER_TAG_SIZE;
        }
        index += markerSize + JPEG_MARKER_TAG_SIZE;
    }

    return false;
}

uint32_t HdrJpegPackerHelper::SpliceLogHdrStream(sk_sp<SkData>& baseImage,
    SkWStream& output, Media::HdrMetadata& metadata)
{
    CHECK_ERROR_RETURN_RET(baseImage == nullptr || baseImage->data() == nullptr ||
        baseImage->size() < JPEG_MARKER_TAG_SIZE, ERR_IMAGE_ENCODE_FAILED);
    uint32_t offset = 0;
    uint32_t jfifSize = 0;
    CHECK_ERROR_RETURN_RET(!WriteJpegPreApp(baseImage, output, offset, jfifSize), ERR_IMAGE_ENCODE_FAILED);
    std::vector<uint8_t> HdrMediaTypeInfo = PackHdrMediaTypeMarker(metadata);
    if (!output.write(HdrMediaTypeInfo.data(), HdrMediaTypeInfo.size())) {
        IMAGE_LOGE("SpliceLogHdrStream write HdrMediaTypeInfo failed");
        return ERR_IMAGE_ENCODE_FAILED;
    }
    const uint8_t* baseBytes = reinterpret_cast<const uint8_t*>(baseImage->data());
    if (!output.write(baseBytes + offset, baseImage->size() - offset)) {
        IMAGE_LOGE("SpliceLogHdrStream write base image failed");
        return ERR_IMAGE_ENCODE_FAILED;
    }
    return SUCCESS;
}

sk_sp<SkData> HdrJpegPackerHelper::SpliceXmpIntoJpeg(
    const uint8_t* jpegData, size_t jpegSize,
    const uint8_t* xmpData, size_t xmpSize)
{
    static const std::vector<uint8_t> XMP_PREFIX = {
        0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x6E,
        0x73, 0x2E, 0x61, 0x64, 0x6F, 0x62, 0x65, 0x2E,
        0x63, 0x6F, 0x6D, 0x2F, 0x78, 0x61, 0x70, 0x2F,
        0x31, 0x2E, 0x30, 0x2F, 0x00
    }; // "http://ns.adobe.com/xap/1.0/\0" (29 bytes)

    IMAGE_LOGI("SpliceXmpIntoJpeg enter, jpegSize=%{public}zu, xmpSize=%{public}zu", jpegSize, xmpSize);
    sk_sp<SkData> result;
    bool cond = jpegData == nullptr || jpegSize < JPEG_MARKER_TAG_SIZE ||
        std::memcmp(JPEG_SOI_HEADER, jpegData, JPEG_MARKER_TAG_SIZE) != 0 ||
        xmpData == nullptr || xmpSize == 0;
    CHECK_ERROR_RETURN_RET_LOG(cond, result,
        "SpliceXmpIntoJpeg invalid input: jpegData=%{public}s, jpegSize=%{public}zu, xmpSize=%{public}zu",
        jpegData == nullptr ? "null" : "ok", jpegSize, xmpSize);

    uint32_t app1Length = JPEG_MARKER_TAG_SIZE + XMP_PREFIX.size() + static_cast<uint32_t>(xmpSize);
    CHECK_ERROR_RETURN_RET_LOG(app1Length > 0xFFFF, result,
        "SpliceXmpIntoJpeg XMP data too large for single APP1: %{public}u", app1Length);

    // Write in place into a single allocation to avoid a full-size intermediate
    // vector plus an SkData::MakeWithCopy full copy (3x peak -> 2x).
    size_t totalSize = MPF_TAG_SIZE + static_cast<size_t>(app1Length) - JPEG_MARKER_TAG_SIZE + jpegSize;
    result = SkData::MakeUninitialized(totalSize);
    CHECK_ERROR_RETURN_RET_LOG(result == nullptr, result, "SpliceXmpIntoJpeg alloc failed, size: %{public}zu",
        totalSize);
    uint8_t* out = static_cast<uint8_t*>(result->writable_data());
    size_t offset = 0;
    errno_t memcpyRet = memcpy_s(out + offset, totalSize - offset, JPEG_SOI_HEADER, JPEG_MARKER_TAG_SIZE);
    cond = memcpyRet != EOK;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "SpliceXmpIntoJpeg memcpy SOI failed");
    offset += JPEG_MARKER_TAG_SIZE;
    out[offset++] = 0xFF;
    out[offset++] = 0xE1;
    out[offset++] = static_cast<uint8_t>((app1Length >> MOVE_ONE_BYTE) & 0xFF);
    out[offset++] = static_cast<uint8_t>(app1Length & 0xFF);
    memcpyRet = memcpy_s(out + offset, totalSize - offset, XMP_PREFIX.data(), XMP_PREFIX.size());
    cond = memcpyRet != EOK;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "SpliceXmpIntoJpeg memcpy prefix failed");
    offset += XMP_PREFIX.size();
    memcpyRet = memcpy_s(out + offset, totalSize - offset, xmpData, xmpSize);
    cond = memcpyRet != EOK;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "SpliceXmpIntoJpeg memcpy xmp failed");
    offset += xmpSize;
    memcpyRet = memcpy_s(out + offset, totalSize - offset, jpegData + JPEG_MARKER_TAG_SIZE,
        jpegSize - JPEG_MARKER_TAG_SIZE);
    cond = memcpyRet != EOK;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "SpliceXmpIntoJpeg memcpy jpeg failed");
    IMAGE_LOGI("SpliceXmpIntoJpeg success, app1Length=%{public}u, totalOutputSize=%{public}zu",
        app1Length, result->size());
    return result;
}

std::vector<uint8_t> HdrJpegPackerHelper::SpliceUrnIntoJpeg(const sk_sp<SkData>& jpegData,
    const std::vector<uint8_t>& urnMarker)
{
    std::vector<uint8_t> result;
    bool cond = jpegData == nullptr || jpegData->data() == nullptr ||
        jpegData->size() < JPEG_MARKER_TAG_SIZE ||
        std::memcmp(JPEG_SOI_HEADER, jpegData->data(), JPEG_MARKER_TAG_SIZE) != 0 ||
        urnMarker.empty();
    CHECK_ERROR_RETURN_RET(cond, result);

    result.reserve(jpegData->size() + urnMarker.size());
    result.insert(result.end(), JPEG_SOI_HEADER, JPEG_SOI_HEADER + JPEG_MARKER_TAG_SIZE);
    result.insert(result.end(), urnMarker.begin(), urnMarker.end());
    result.insert(result.end(),
        static_cast<const uint8_t*>(jpegData->data()) + JPEG_MARKER_TAG_SIZE,
        static_cast<const uint8_t*>(jpegData->data()) + jpegData->size());
    return result;
}

// Write the base image together with the vivid/ISO/MPF APP segments that reference the gainmap.
uint32_t HdrJpegPackerHelper::WriteBaseImageBlock(sk_sp<SkData>& baseImage, uint32_t offset,
    uint32_t gainmapSize, sk_sp<SkData> depthImage, SkWStream& output)
{
    std::vector<uint8_t> baseISOInfo = PackBaseISOMarker();
    uint32_t baseVividApp8Size = GetBaseVividMarkerSize();
    uint32_t baseMpfApp2Size = JpegMpfPacker::GetMpfMarkerSize(
        depthImage != nullptr ? JPEG_IMAGE_NUM_THREE : JPEG_IMAGE_NUM_TWO);
    uint32_t baseSize = baseImage->size() + baseISOInfo.size() + baseVividApp8Size + baseMpfApp2Size;
    uint32_t allAppSize = offset + baseISOInfo.size() + baseVividApp8Size + baseMpfApp2Size;
    CHECK_ERROR_RETURN_RET(offset > baseSize || allAppSize > baseSize, ERR_IMAGE_ENCODE_FAILED);
    std::vector<uint8_t> baseVividInfo = PackBaseVividMarker(baseSize, offset, allAppSize);
    // MPF entry offsets are relative to the TIFF base (after FF E2 + length + "MPF\0") per CIPA DC-007.
    uint32_t depthSize = depthImage != nullptr ? static_cast<uint32_t>(depthImage->size()) : 0;
    std::vector<uint8_t> mpfInfo = PackBaseMpfMarker(baseSize, gainmapSize, offset + baseVividApp8Size, depthSize);
    CHECK_ERROR_RETURN_RET(mpfInfo.empty(), ERR_IMAGE_ENCODE_FAILED);
    CHECK_ERROR_RETURN_RET_LOG(!output.write(baseVividInfo.data(), baseVividInfo.size()),
        ERR_IMAGE_ENCODE_FAILED, "SpliceHdrStream write baseVividInfo failed");
    CHECK_ERROR_RETURN_RET_LOG(!output.write(mpfInfo.data(), mpfInfo.size()),
        ERR_IMAGE_ENCODE_FAILED, "SpliceHdrStream write mpfInfo failed");
    CHECK_ERROR_RETURN_RET_LOG(!output.write(baseISOInfo.data(), baseISOInfo.size()),
        ERR_IMAGE_ENCODE_FAILED, "SpliceHdrStream write baseISOInfo failed");
    const uint8_t* baseBytes = reinterpret_cast<const uint8_t*>(baseImage->data());
    CHECK_ERROR_RETURN_RET_LOG(!output.write(baseBytes + offset, baseImage->size() - offset),
        ERR_IMAGE_ENCODE_FAILED, "SpliceHdrStream write base image failed");
    return SUCCESS;
}

// Write the gainmap image with its ISO/vivid/media-type APP segments.
uint32_t HdrJpegPackerHelper::WriteGainmapImageBlock(sk_sp<SkData>& gainmapImage,
    const std::vector<uint8_t>& isoPack, const std::vector<uint8_t>& vividPack,
    const std::vector<uint8_t>& mediaTypeInfo, SkWStream& output)
{
    const uint8_t* gainmapBytes = reinterpret_cast<const uint8_t*>(gainmapImage->data());
    CHECK_ERROR_RETURN_RET_LOG(!output.write(gainmapBytes, JPEG_MARKER_TAG_SIZE),
        ERR_IMAGE_ENCODE_FAILED, "SpliceHdrStream write gainmap SOI failed");
    CHECK_ERROR_RETURN_RET_LOG(!output.write(isoPack.data(), isoPack.size()),
        ERR_IMAGE_ENCODE_FAILED, "SpliceHdrStream write gainmapISO failed");
    CHECK_ERROR_RETURN_RET_LOG(!output.write(vividPack.data(), vividPack.size()),
        ERR_IMAGE_ENCODE_FAILED, "SpliceHdrStream write gainmapMetadata failed");
    CHECK_ERROR_RETURN_RET_LOG(!output.write(mediaTypeInfo.data(), mediaTypeInfo.size()),
        ERR_IMAGE_ENCODE_FAILED, "SpliceHdrStream write gainmapMediaType failed");
    CHECK_ERROR_RETURN_RET_LOG(!output.write(gainmapBytes + JPEG_MARKER_TAG_SIZE,
        gainmapImage->size() - JPEG_MARKER_TAG_SIZE),
        ERR_IMAGE_ENCODE_FAILED, "SpliceHdrStream write gainmap image failed");
    return SUCCESS;
}

uint32_t HdrJpegPackerHelper::SpliceHdrStream(sk_sp<SkData>& baseImage, sk_sp<SkData>& gainmapImage,
    SkWStream& output, HdrMetadata& metadata, sk_sp<SkData> depthImage)
{
    bool cond = (baseImage == nullptr || gainmapImage == nullptr || baseImage->data() == nullptr ||
        gainmapImage->data() == nullptr);
    CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_ENCODE_FAILED);
    uint32_t offset = 0;
    uint32_t jfifSize = 0;
    cond = WriteJpegPreApp(baseImage, output, offset, jfifSize);
    CHECK_ERROR_RETURN_RET(!cond, ERR_IMAGE_ENCODE_FAILED);
    IMAGE_LOGE("HDR-IMAGE encode metadata-size ,static %{public}zu, dynamic %{public}zu",
        metadata.staticMetadata.size(), metadata.dynamicMetadata.size());
    std::vector<uint8_t> gainmapMetadataPack = PackVividMetadataMarker(metadata);
    std::vector<uint8_t> gainmapISOMetadataPack = PackISOMetadataMarker(metadata);
    cond = (gainmapMetadataPack.empty() || gainmapISOMetadataPack.empty());
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED,
        "SpliceHdrStream pack vivid/ISO metadata marker failed");
    std::vector<uint8_t> gainmapHdrMediaTypeInfo = PackHdrMediaTypeMarker(metadata);
    uint32_t gainmapSize = gainmapImage->size() + gainmapMetadataPack.size() +
        gainmapISOMetadataPack.size() + gainmapHdrMediaTypeInfo.size();
    uint32_t ret = WriteBaseImageBlock(baseImage, offset, gainmapSize, depthImage, output);
    CHECK_ERROR_RETURN_RET(ret != SUCCESS, ret);
    ret = WriteGainmapImageBlock(gainmapImage, gainmapISOMetadataPack, gainmapMetadataPack,
        gainmapHdrMediaTypeInfo, output);
    CHECK_ERROR_RETURN_RET(ret != SUCCESS, ret);
    if (depthImage != nullptr) {
        const uint8_t* depthBytes = reinterpret_cast<const uint8_t*>(depthImage->data());
        CHECK_ERROR_RETURN_RET_LOG(!output.write(depthBytes, depthImage->size()),
            ERR_IMAGE_ENCODE_FAILED, "SpliceHdrStream write depthBytes failed");
    }
    return SUCCESS;
}

uint32_t HdrJpegPackerHelper::SpliceMpfJpegStream(sk_sp<SkData>& baseImage,
    const std::vector<sk_sp<SkData>>& auxImages, SkWStream& output)
{
    bool cond = (baseImage == nullptr || baseImage->data() == nullptr ||
        baseImage->size() < JPEG_MARKER_TAG_SIZE ||
        std::memcmp(JPEG_SOI_HEADER, baseImage->data(), JPEG_MARKER_TAG_SIZE) != 0 ||
        auxImages.empty());
    CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_ENCODE_FAILED);
    for (const auto& aux : auxImages) {
        cond = (aux == nullptr || aux->data() == nullptr || aux->size() == 0);
        CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_ENCODE_FAILED);
    }

    uint32_t offset = 0;
    uint32_t jfifSize = 0;
    cond = WriteJpegPreApp(baseImage, output, offset, jfifSize);
    CHECK_ERROR_RETURN_RET(!cond, ERR_IMAGE_ENCODE_FAILED);

    uint32_t baseSize = baseImage->size();
    uint32_t imageNum = static_cast<uint32_t>(auxImages.size()) + 1; // base + aux images
    uint32_t mpfApp2Size = JpegMpfPacker::GetMpfMarkerSize(imageNum);
    const uint32_t MPF_OFFSET_BASE_SIZE = JPEG_MARKER_TAG_SIZE + JPEG_MARKER_LENGTH_SIZE + MPF_TAG_SIZE;

    std::vector<SingleJpegImage> mpfImages;
    // Per CIPA DC-007, the base Individual Image Size covers all bytes the base image occupies in
    // the output, including the MPF APP2 segment inserted into it (same convention as SpliceHdrStream).
    mpfImages.push_back({.offset = 0, .size = baseSize + mpfApp2Size});
    cond = baseSize < offset + MPF_OFFSET_BASE_SIZE;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED,
        "SpliceMpfJpegStream invalid base image: baseSize=%{public}u, offset=%{public}u", baseSize, offset);
    uint32_t auxOffset = baseSize - offset - MPF_OFFSET_BASE_SIZE + mpfApp2Size;
    for (const auto& aux : auxImages) {
        mpfImages.push_back({.offset = auxOffset, .size = static_cast<uint32_t>(aux->size())});
        auxOffset += static_cast<uint32_t>(aux->size());
    }
    std::vector<uint8_t> mpfInfo = JpegMpfPacker::PackMpfMarker(mpfImages);
    cond = !output.write(mpfInfo.data(), mpfInfo.size());
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED, "SpliceMpfJpegStream write MPF marker failed");

    const uint8_t* baseBytes = reinterpret_cast<const uint8_t*>(baseImage->data());
    cond = !output.write(baseBytes + offset, baseImage->size() - offset);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED, "SpliceMpfJpegStream write base image failed");

    for (const auto& aux : auxImages) {
        cond = !output.write(aux->data(), aux->size());
        CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED, "SpliceMpfJpegStream write aux image failed");
    }
    return SUCCESS;
}

uint32_t HdrJpegPackerHelper::SpliceSdrDepthStream(sk_sp<SkData>& baseImage, sk_sp<SkData>& depthImage,
    SkWStream& output)
{
    std::vector<sk_sp<SkData>> auxImages = {depthImage};
    return SpliceMpfJpegStream(baseImage, auxImages, output);
}

bool HdrHeifPackerHelper::PackIT35Info(HdrMetadata& metadata, std::vector<uint8_t>& info)
{
    uint32_t dynamicMetadataSize = metadata.dynamicMetadata.size();

    // metadataSize + staticMetadataSize + staticMetadata + dynamicMetadataSize + dynamicMetadata
    const uint32_t metadataSize = UINT16_BYTE_COUNT + UINT16_BYTE_COUNT + VIVID_STATIC_METADATA_SIZE_IN_IMAGE +
        UINT16_BYTE_COUNT + dynamicMetadataSize;
    uint32_t extendInfoSize = GetExtendMetadataSize(false, metadata.extendMeta);
    uint32_t infoLength = VIVID_METADATA_PRE_INFO_SIZE + metadataSize;
    if (extendInfoSize != EMPTY_SIZE) {
        infoLength += (UINT16_BYTE_COUNT + extendInfoSize);
    }
    info.resize(infoLength);
    uint32_t index = 0;
    bool cond = !PackVividMetadata(info, index, metadata);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "hdr image package metadata failed");
    return true;
}
}
}
