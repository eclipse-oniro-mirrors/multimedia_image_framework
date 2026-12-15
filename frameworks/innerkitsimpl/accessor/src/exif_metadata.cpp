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

#include <algorithm>
#include <iostream>
#include <map>
#include <numeric>
#include <ostream>
#include <set>
#include <sstream>
#include <vector>
#include <string_view>
#include <charconv>

#include "exif_metadata.h"
#include "exif_metadata_formatter.h"
#include "image_log.h"
#include "image_utils.h"
#include "libexif/exif-format.h"
#include "libexif/exif-mem.h"
#include "libexif/exif-tag.h"
#include "libexif/huawei/exif-mnote-data-huawei.h"
#include "libexif/huawei/mnote-huawei-entry.h"
#include "libexif/huawei/mnote-huawei-tag.h"
#include "libexif/huawei/mnote-huawei-data-type.h"
#include "media_errors.h"
#include "securec.h"
#include "string_ex.h"
#include "tiff_parser.h"

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "ExifMetadata"

namespace OHOS {
namespace Media {
const auto KEY_SIZE = 2;
const auto TAG_VALUE_SIZE = 1024;
const auto MAX_TAG_VALUE_SIZE_FOR_STR = 64 * 1024;
const auto TERMINATOR_SIZE = 1;
const auto EXIF_HEAD_SIZE = 6;
const int NUMERATOR_SIZE = 4; // 4 bytes for numeratior
const static std::string DEFAULT_EXIF_VALUE = "default_exif_value";
const static std::string HW_CAPTURE_MODE = "HwMnoteCaptureMode";
const static std::string HW_FOCUS_MODE_EXIF = "HwMnoteFocusModeExif";
const static std::string MAKER_NOTE_TAG = "MakerNote";
const static uint64_t MAX_EXIFMETADATA_MAX_SIZE = 1024 * 1024;
const std::set<std::string_view> HW_SPECIAL_KEYS = {
    "MovingPhotoId",
    "MovingPhotoVersion",
    "MicroVideoPresentationTimestampUS",
    "HwUnknow",
};
const unsigned char INIT_HW_DATA[] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0x55, 0x41, 0x57, 0x45, 0x49, 0x00,
    0x00, 0x4D, 0x4D, 0x00, 0x2A, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01, 0x02, 0x00,
    0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00
};

static const std::vector<std::string> GPS_EXIF_KEYS = {
    "GPSVersionID",
    "GPSLatitudeRef",
    "GPSLatitude",
    "GPSLongitudeRef",
    "GPSLongitude",
    "GPSAltitudeRef",
    "GPSAltitude",
    "GPSTimeStamp",
    "GPSSatellites",
    "GPSStatus",
    "GPSMeasureMode",
    "GPSDOP",
    "GPSSpeedRef",
    "GPSSpeed",
    "GPSTrackRef",
    "GPSTrack",
    "GPSImgDirectionRef",
    "GPSImgDirection",
    "GPSMapDatum",
    "GPSDestLatitudeRef",
    "GPSDestLatitude",
    "GPSDestLongitudeRef",
    "GPSDestLongitude",
    "GPSDestBearingRef",
    "GPSDestBearing",
    "GPSDestDistanceRef",
    "GPSDestDistance",
    "GPSProcessingMethod",
    "GPSAreaInformation",
    "GPSDateStamp",
    "GPSDifferential",
    "GPSHPositioningError"
};

static const int GET_SUPPORT_MAKERNOTE_COUNT = 1;
static const int INIT_HW_DATA_HEAD_LENGTH = 8;

// Apple maker note layout (same as exiftool Apple.pm and real iOS files): the 12-byte
// "Apple iOS\0\x00\x01" header, then II/MM byte order, a 2-byte entry count, 12-byte IFD
// entries and a 4-byte next-IFD field, then the value area. There is no TIFF magic and no
// IFD-offset field; all value offsets are relative to the maker note start.
const uint8_t APPLE_MNOTE_HEADER[] = { 'A', 'p', 'p', 'l', 'e', ' ', 'i', 'O', 'S', '\0', 0x00, 0x01 };
const size_t APPLE_MNOTE_HEADER_SIZE = sizeof(APPLE_MNOTE_HEADER);
const size_t MNOTE_BYTE_ORDER_SIZE = 2;
const size_t MNOTE_ENTRY_COUNT_SIZE = 2;
const size_t MNOTE_NEXT_IFD_SIZE = 4;
const size_t TIFF_IFD_ENTRY_SIZE = 12;
// TIFF IFD entry field offsets: tag at +0, format at +2, count at +4, value at +8
const size_t MNOTE_ENTRY_FORMAT_OFFSET = 2;
const size_t MNOTE_ENTRY_COUNT_OFFSET = 4;
const size_t MNOTE_ENTRY_VALUE_OFFSET = 8;
const size_t BITS_PER_BYTE = 8;
const uint16_t APPLE_TAG_CONTENT_IDENTIFIER = 0x0011;
const uint16_t MAX_APPLE_MNOTE_ENTRY_COUNT = 256;
const size_t MAX_APPLE_MNOTE_ENTRY_VALUE_SIZE = 64 * 1024;
// format id -> byte size, index 0 unused; 14/15 are reserved, 16-18 are the 8-byte BigTIFF types
const size_t TIFF_FORMAT_SIZES[] = { 0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 4, 0, 0, 8, 8, 8 };

struct AppleMnoteEntry {
    uint16_t tag = 0;
    uint16_t format = 0;
    uint32_t count = 0;
    std::vector<uint8_t> value;
};

static bool ReadMnoteU16(const uint8_t *tiff, size_t tiffSize, size_t offset, bool littleEndian, uint16_t &out)
{
    // subtraction form avoids offset + sizeof(...) wrapping on 32-bit size_t
    bool cond = (tiffSize < sizeof(uint16_t) || offset > tiffSize - sizeof(uint16_t));
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "mnote u16 offset out of range, offset: %{public}zu", offset);
    if (littleEndian) {
        out = static_cast<uint16_t>(tiff[offset]) | (static_cast<uint16_t>(tiff[offset + 1]) << BITS_PER_BYTE);
    } else {
        out = (static_cast<uint16_t>(tiff[offset]) << BITS_PER_BYTE) | static_cast<uint16_t>(tiff[offset + 1]);
    }
    return true;
}

static bool ReadMnoteU32(const uint8_t *tiff, size_t tiffSize, size_t offset, bool littleEndian, uint32_t &out)
{
    bool cond = (tiffSize < sizeof(uint32_t) || offset > tiffSize - sizeof(uint32_t));
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "mnote u32 offset out of range, offset: %{public}zu", offset);
    uint32_t value = 0;
    for (size_t i = 0; i < sizeof(uint32_t); i++) {
        size_t shift = littleEndian ? i * BITS_PER_BYTE : (sizeof(uint32_t) - 1 - i) * BITS_PER_BYTE;
        value |= static_cast<uint32_t>(tiff[offset + i]) << shift;
    }
    out = value;
    return true;
}

static void WriteMnoteU16(std::vector<uint8_t> &out, uint16_t value, bool littleEndian)
{
    for (size_t i = 0; i < sizeof(uint16_t); i++) {
        size_t shift = littleEndian ? i * BITS_PER_BYTE : (sizeof(uint16_t) - 1 - i) * BITS_PER_BYTE;
        out.push_back(static_cast<uint8_t>((value >> shift) & 0xFF));
    }
}

static void WriteMnoteU32(std::vector<uint8_t> &out, uint32_t value, bool littleEndian)
{
    for (size_t i = 0; i < sizeof(uint32_t); i++) {
        size_t shift = littleEndian ? i * BITS_PER_BYTE : (sizeof(uint32_t) - 1 - i) * BITS_PER_BYTE;
        out.push_back(static_cast<uint8_t>((value >> shift) & 0xFF));
    }
}

static bool ParseAppleMnoteEntry(const uint8_t *data, size_t size, size_t entryOffset, bool littleEndian,
    AppleMnoteEntry &entry)
{
    uint32_t valueField = 0;
    bool cond = !ReadMnoteU16(data, size, entryOffset, littleEndian, entry.tag) ||
        !ReadMnoteU16(data, size, entryOffset + MNOTE_ENTRY_FORMAT_OFFSET, littleEndian, entry.format) ||
        !ReadMnoteU32(data, size, entryOffset + MNOTE_ENTRY_COUNT_OFFSET, littleEndian, entry.count) ||
        !ReadMnoteU32(data, size, entryOffset + MNOTE_ENTRY_VALUE_OFFSET, littleEndian, valueField);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "mnote entry field read failed, offset: %{public}zu", entryOffset);
    cond = (entry.format == 0 || entry.format >= sizeof(TIFF_FORMAT_SIZES) / sizeof(TIFF_FORMAT_SIZES[0]) ||
        TIFF_FORMAT_SIZES[entry.format] == 0);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "mnote entry format invalid: %{public}u",
        static_cast<uint32_t>(entry.format));

    const uint64_t valueSize = static_cast<uint64_t>(TIFF_FORMAT_SIZES[entry.format]) *
        static_cast<uint64_t>(entry.count);
    cond = (valueSize > MAX_APPLE_MNOTE_ENTRY_VALUE_SIZE);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "mnote entry value too large: %{public}llu",
        static_cast<unsigned long long>(valueSize));
    if (valueSize <= sizeof(uint32_t)) {
        entry.value.assign(data + entryOffset + MNOTE_ENTRY_VALUE_OFFSET,
            data + entryOffset + MNOTE_ENTRY_VALUE_OFFSET + valueSize);
        return true;
    }
    cond = (static_cast<uint64_t>(valueField) + valueSize > static_cast<uint64_t>(size));
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "mnote entry value offset invalid: %{public}u", valueField);
    entry.value.assign(data + valueField, data + valueField + valueSize);
    return true;
}

static bool ParseAppleMnote(const uint8_t *data, size_t size, bool &littleEndian,
    std::vector<AppleMnoteEntry> &entries)
{
    entries.clear();
    bool cond = (data == nullptr || size < APPLE_MNOTE_HEADER_SIZE + MNOTE_BYTE_ORDER_SIZE + MNOTE_ENTRY_COUNT_SIZE);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "mnote data too small, size: %{public}zu", size);
    cond = (memcmp(data, APPLE_MNOTE_HEADER, APPLE_MNOTE_HEADER_SIZE) != 0);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "makernote header is not apple");

    const size_t byteOrderOffset = APPLE_MNOTE_HEADER_SIZE;
    littleEndian = (data[byteOrderOffset] == 'I' && data[byteOrderOffset + 1] == 'I');
    bool bigEndian = (data[byteOrderOffset] == 'M' && data[byteOrderOffset + 1] == 'M');
    cond = (!littleEndian && !bigEndian);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "mnote byte order invalid");

    uint16_t entryCount = 0;
    cond = !ReadMnoteU16(data, size, byteOrderOffset + MNOTE_BYTE_ORDER_SIZE, littleEndian, entryCount) ||
        entryCount > MAX_APPLE_MNOTE_ENTRY_COUNT;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "mnote entry count invalid: %{public}u", static_cast<uint32_t>(entryCount));

    const size_t entriesStart = byteOrderOffset + MNOTE_BYTE_ORDER_SIZE + MNOTE_ENTRY_COUNT_SIZE;
    cond = (entryCount > 0 &&
        entriesStart + static_cast<size_t>(entryCount) * TIFF_IFD_ENTRY_SIZE + MNOTE_NEXT_IFD_SIZE > size);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "mnote entries out of range, count: %{public}u",
        static_cast<uint32_t>(entryCount));

    for (uint16_t i = 0; i < entryCount; i++) {
        const size_t entryOffset = entriesStart + static_cast<size_t>(i) * TIFF_IFD_ENTRY_SIZE;
        AppleMnoteEntry entry;
        cond = !ParseAppleMnoteEntry(data, size, entryOffset, littleEndian, entry);
        CHECK_ERROR_RETURN_RET_LOG(cond, false, "mnote entry parse failed, index: %{public}u",
            static_cast<uint32_t>(i));
        entries.push_back(std::move(entry));
    }
    return true;
}

static void BuildAppleMnote(const std::vector<AppleMnoteEntry> &entries, bool littleEndian,
    std::vector<uint8_t> &out)
{
    out.clear();
    out.reserve(APPLE_MNOTE_HEADER_SIZE + MNOTE_BYTE_ORDER_SIZE + MNOTE_ENTRY_COUNT_SIZE +
        entries.size() * TIFF_IFD_ENTRY_SIZE + MNOTE_NEXT_IFD_SIZE);
    out.insert(out.end(), APPLE_MNOTE_HEADER, APPLE_MNOTE_HEADER + APPLE_MNOTE_HEADER_SIZE);
    WriteMnoteU16(out, littleEndian ? 0x4949 : 0x4D4D, littleEndian);
    WriteMnoteU16(out, static_cast<uint16_t>(entries.size()), littleEndian);

    // value offsets are relative to the maker note start, so the value area begins right
    // after the next-IFD field
    const uint32_t valueAreaOffset = static_cast<uint32_t>(APPLE_MNOTE_HEADER_SIZE + MNOTE_BYTE_ORDER_SIZE +
        MNOTE_ENTRY_COUNT_SIZE + entries.size() * TIFF_IFD_ENTRY_SIZE + MNOTE_NEXT_IFD_SIZE);
    std::vector<uint8_t> valueArea;
    for (const auto &entry : entries) {
        WriteMnoteU16(out, entry.tag, littleEndian);
        WriteMnoteU16(out, entry.format, littleEndian);
        WriteMnoteU32(out, entry.count, littleEndian);
        if (entry.value.size() <= sizeof(uint32_t)) {
            // value fits the 4-byte field itself; serialize byte by byte to keep endianness explicit
            uint8_t inlineBytes[sizeof(uint32_t)] = { 0, 0, 0, 0 };
            for (size_t i = 0; i < entry.value.size(); i++) {
                inlineBytes[i] = entry.value[i];
            }
            uint32_t inlineOut = 0;
            for (size_t i = 0; i < sizeof(uint32_t); i++) {
                size_t shift = littleEndian ? i * BITS_PER_BYTE : (sizeof(uint32_t) - 1 - i) * BITS_PER_BYTE;
                inlineOut |= static_cast<uint32_t>(inlineBytes[i]) << shift;
            }
            WriteMnoteU32(out, inlineOut, littleEndian);
        } else {
            WriteMnoteU32(out, valueAreaOffset + valueArea.size(), littleEndian);
            valueArea.insert(valueArea.end(), entry.value.begin(), entry.value.end());
        }
    }
    WriteMnoteU32(out, 0, littleEndian); // next IFD offset
    out.insert(out.end(), valueArea.begin(), valueArea.end());
}

const std::map<std::string, PropertyValueType>& ExifMetadata::GetExifMetadataMap()
{
    static const std::map<std::string, PropertyValueType> exifMetadataMap = {
        {"NewSubfileType", PropertyValueType::INT},
        {"SubfileType", PropertyValueType::INT},
        {"ImageWidth", PropertyValueType::INT},
        {"ImageLength", PropertyValueType::INT},
        {"BitsPerSample", PropertyValueType::INT_ARRAY},
        {"Compression", PropertyValueType::INT},
        {"PhotometricInterpretation", PropertyValueType::INT},
        {"ImageDescription", PropertyValueType::STRING},
        {"Make", PropertyValueType::STRING},
        {"Model", PropertyValueType::STRING},
        {"StripOffsets", PropertyValueType::INT_ARRAY},
        {"Orientation", PropertyValueType::INT},
        {"SamplesPerPixel", PropertyValueType::INT},
        {"RowsPerStrip", PropertyValueType::INT},
        {"StripByteCounts", PropertyValueType::INT_ARRAY},
        {"XResolution", PropertyValueType::DOUBLE},
        {"YResolution", PropertyValueType::DOUBLE},
        {"PlanarConfiguration", PropertyValueType::INT},
        {"ResolutionUnit", PropertyValueType::INT},
        {"TransferFunction", PropertyValueType::STRING},
        {"Software", PropertyValueType::STRING},
        {"DateTime", PropertyValueType::STRING},
        {"Artist", PropertyValueType::STRING},
        {"WhitePoint", PropertyValueType::DOUBLE_ARRAY},
        {"PrimaryChromaticities", PropertyValueType::DOUBLE_ARRAY},
        {"PhotoMode", PropertyValueType::INT},
        {"JPEGInterchangeFormat", PropertyValueType::INT},
        {"JPEGInterchangeFormatLength", PropertyValueType::INT},
        {"YCbCrCoefficients", PropertyValueType::DOUBLE_ARRAY},
        {"YCbCrSubSampling", PropertyValueType::INT_ARRAY},
        {"YCbCrPositioning", PropertyValueType::INT},
        {"ReferenceBlackWhite", PropertyValueType::DOUBLE_ARRAY},
        {"Copyright", PropertyValueType::STRING},
        {"ExposureTime", PropertyValueType::DOUBLE},
        {"FNumber", PropertyValueType::DOUBLE},
        {"ExposureProgram", PropertyValueType::INT},
        {"SpectralSensitivity", PropertyValueType::STRING},
        {"GPSVersionID", PropertyValueType::INT_ARRAY},
        {"GPSLatitudeRef", PropertyValueType::STRING},
        {"GPSLatitude", PropertyValueType::DOUBLE_ARRAY},
        {"GPSLongitudeRef", PropertyValueType::STRING},
        {"GPSLongitude", PropertyValueType::DOUBLE_ARRAY},
        {"GPSAltitudeRef", PropertyValueType::INT},
        {"GPSAltitude", PropertyValueType::DOUBLE},
        {"GPSTimeStamp", PropertyValueType::DOUBLE_ARRAY},
        {"GPSSatellites", PropertyValueType::STRING},
        {"GPSStatus", PropertyValueType::STRING},
        {"GPSMeasureMode", PropertyValueType::STRING},
        {"GPSDOP", PropertyValueType::DOUBLE},
        {"GPSSpeedRef", PropertyValueType::STRING},
        {"GPSSpeed", PropertyValueType::DOUBLE},
        {"GPSTrackRef", PropertyValueType::STRING},
        {"GPSTrack", PropertyValueType::DOUBLE},
        {"GPSImgDirectionRef", PropertyValueType::STRING},
        {"GPSImgDirection", PropertyValueType::DOUBLE},
        {"GPSMapDatum", PropertyValueType::STRING},
        {"GPSDestLatitudeRef", PropertyValueType::STRING},
        {"GPSDestLatitude", PropertyValueType::DOUBLE_ARRAY},
        {"GPSDestLongitudeRef", PropertyValueType::STRING},
        {"GPSDestLongitude", PropertyValueType::DOUBLE_ARRAY},
        {"GPSDestBearingRef", PropertyValueType::STRING},
        {"GPSDestBearing", PropertyValueType::DOUBLE},
        {"GPSDestDistanceRef", PropertyValueType::STRING},
        {"GPSDestDistance", PropertyValueType::DOUBLE},
        {"GPSProcessingMethod", PropertyValueType::STRING},
        {"GPSAreaInformation", PropertyValueType::STRING},
        {"GPSDateStamp", PropertyValueType::STRING},
        {"GPSDifferential", PropertyValueType::INT},
        {"GPSHPositioningError", PropertyValueType::DOUBLE},
        {"ISOSpeedRatings", PropertyValueType::INT},
        {"PhotographicSensitivity", PropertyValueType::INT_ARRAY},
        {"OECF", PropertyValueType::BLOB},
        {"SensitivityType", PropertyValueType::INT},
        {"StandardOutputSensitivity", PropertyValueType::INT},
        {"RecommendedExposureIndex", PropertyValueType::INT},
        {"ISOSpeedLatitudeyyy", PropertyValueType::INT},
        {"ISOSpeedLatitudezzz", PropertyValueType::INT},
        {"ExifVersion", PropertyValueType::STRING},
        {"DateTimeOriginal", PropertyValueType::STRING},
        {"DateTimeDigitized", PropertyValueType::STRING},
        {"OffsetTime", PropertyValueType::STRING},
        {"OffsetTimeOriginal", PropertyValueType::STRING},
        {"OffsetTimeDigitized", PropertyValueType::STRING},
        {"ComponentsConfiguration", PropertyValueType::STRING},
        {"CompressedBitsPerPixel", PropertyValueType::DOUBLE},
        {"ShutterSpeedValue", PropertyValueType::DOUBLE},
        {"ApertureValue", PropertyValueType::DOUBLE},
        {"BrightnessValue", PropertyValueType::DOUBLE},
        {"ExposureBiasValue", PropertyValueType::DOUBLE},
        {"MaxApertureValue", PropertyValueType::DOUBLE},
        {"SubjectDistance", PropertyValueType::DOUBLE},
        {"MeteringMode", PropertyValueType::INT},
        {"LightSource", PropertyValueType::INT},
        {"Flash", PropertyValueType::INT},
        {"FocalLength", PropertyValueType::DOUBLE},
        {"SubjectArea", PropertyValueType::INT_ARRAY},
        {"MakerNote", PropertyValueType::BLOB},
        {"UserComment", PropertyValueType::STRING},
        {"SubsecTime", PropertyValueType::STRING},
        {"SubsecTimeOriginal", PropertyValueType::STRING},
        {"SubsecTimeDigitized", PropertyValueType::STRING},
        {"FlashpixVersion", PropertyValueType::STRING},
        {"ColorSpace", PropertyValueType::INT},
        {"PixelXDimension", PropertyValueType::INT},
        {"PixelYDimension", PropertyValueType::INT},
        {"RelatedSoundFile", PropertyValueType::STRING},
        {"FlashEnergy", PropertyValueType::DOUBLE},
        {"SpatialFrequencyResponse", PropertyValueType::BLOB},
        {"FocalPlaneXResolution", PropertyValueType::DOUBLE},
        {"FocalPlaneYResolution", PropertyValueType::DOUBLE},
        {"FocalPlaneResolutionUnit", PropertyValueType::INT},
        {"SubjectLocation", PropertyValueType::INT_ARRAY},
        {"ExposureIndex", PropertyValueType::DOUBLE},
        {"SensingMethod", PropertyValueType::INT},
        {"FileSource", PropertyValueType::BLOB},
        {"SceneType", PropertyValueType::BLOB},
        {"CFAPattern", PropertyValueType::BLOB},
        {"CustomRendered", PropertyValueType::INT},
        {"ExposureMode", PropertyValueType::INT},
        {"WhiteBalance", PropertyValueType::INT},
        {"DigitalZoomRatio", PropertyValueType::DOUBLE},
        {"FocalLengthIn35mmFilm", PropertyValueType::INT},
        {"SceneCaptureType", PropertyValueType::INT},
        {"GainControl", PropertyValueType::INT},
        {"Contrast", PropertyValueType::INT},
        {"Saturation", PropertyValueType::INT},
        {"Sharpness", PropertyValueType::INT},
        {"DeviceSettingDescription", PropertyValueType::BLOB},
        {"SubjectDistanceRange", PropertyValueType::INT},
        {"ImageUniqueID", PropertyValueType::STRING},
        {"CameraOwnerName", PropertyValueType::STRING},
        {"BodySerialNumber", PropertyValueType::STRING},
        {"LensSpecification", PropertyValueType::DOUBLE_ARRAY},
        {"LensMake", PropertyValueType::STRING},
        {"LensModel", PropertyValueType::STRING},
        {"LensSerialNumber", PropertyValueType::STRING},
        {"CompositeImage", PropertyValueType::INT},
        {"SourceImageNumberOfCompositeImage", PropertyValueType::INT_ARRAY},
        {"SourceExposureTimesOfCompositeImage", PropertyValueType::BLOB},
        {"Gamma", PropertyValueType::DOUBLE},
    };
    return exifMetadataMap;
}

const std::map<std::string, PropertyValueType>& ExifMetadata::GetHwMetadataMap()
{
    static const std::map<std::string, PropertyValueType> hwMetadataMap = {
        {"HwMnoteIsXmageSupported", PropertyValueType::INT},
        {"HwMnoteXmageMode", PropertyValueType::INT},
        {"HwMnoteXmageLeft", PropertyValueType::INT},
        {"HwMnoteXmageTop", PropertyValueType::INT},
        {"HwMnoteXmageRight", PropertyValueType::INT},
        {"HwMnoteXmageBottom", PropertyValueType::INT},
        {"HwMnoteXmageColorMode", PropertyValueType::INT},
        {"HwMnoteCloudEnhancementMode", PropertyValueType::INT},
        {"HwMnoteWindSnapshotMode", PropertyValueType::INT},
        {"HwMnoteSceneVersion", PropertyValueType::INT},
        {"HwMnoteSceneFoodConf", PropertyValueType::INT},
        {"HwMnoteSceneStageConf", PropertyValueType::INT},
        {"HwMnoteSceneBlueSkyConf", PropertyValueType::INT},
        {"HwMnoteSceneGreenPlantConf", PropertyValueType::INT},
        {"HwMnoteSceneBeachConf", PropertyValueType::INT},
        {"HwMnoteSceneSnowConf", PropertyValueType::INT},
        {"HwMnoteSceneSunsetConf", PropertyValueType::INT},
        {"HwMnoteSceneFlowersConf", PropertyValueType::INT},
        {"HwMnoteSceneNightConf", PropertyValueType::INT},
        {"HwMnoteSceneTextConf", PropertyValueType::INT},
        {"HwMnoteFaceCount", PropertyValueType::INT},
        {"HwMnoteFaceConf", PropertyValueType::INT_ARRAY},
        {"HwMnoteFaceSmileScore", PropertyValueType::INT_ARRAY},
        {"HwMnoteCaptureMode", PropertyValueType::INT},
        {"HwMnoteBurstNumber", PropertyValueType::INT},
        {"HwMnoteFrontCamera", PropertyValueType::INT},
        {"HwMnoteRollAngle", PropertyValueType::INT},
        {"HwMnotePitchAngle", PropertyValueType::INT},
        {"HwMnotePhysicalAperture", PropertyValueType::INT},
        {"HwMnoteFocusMode", PropertyValueType::INT},
        {"HwMnoteXtStyleVignetting", PropertyValueType::DOUBLE},
        {"HwMnoteXtStyleNoise", PropertyValueType::DOUBLE}
    };
    return hwMetadataMap;
}

const std::map<std::string, PropertyValueType>& ExifMetadata::GetHeifsMetadataMap()
{
    static const std::map<std::string, PropertyValueType> heifsMetadataMap = {
        {"HeifsDelayTime", PropertyValueType::INT},
        {"HeifsUnclampedDelayTime", PropertyValueType::INT},
        {"HeifsCanvasHeight", PropertyValueType::INT},
        {"HeifsCanvasWidth", PropertyValueType::INT},
    };
    return heifsMetadataMap;
}

const std::map<std::string, PropertyValueType>& ExifMetadata::GetFragmentMetadataMap()
{
    static const std::map<std::string, PropertyValueType> fragmentMetadataMap = {
        {"XInOriginal", PropertyValueType::INT},
        {"YInOriginal", PropertyValueType::INT},
        {"FragmentImageWidth", PropertyValueType::INT},
        {"FragmentImageHeight", PropertyValueType::INT},
    };
    return fragmentMetadataMap;
}

const std::map<std::string, PropertyValueType>& ExifMetadata::GetGifMetadataMap()
{
    static const std::map<std::string, PropertyValueType> gifMetadataMap = {
        {"GifDelayTime", PropertyValueType::INT},
        {"GifDisposalType", PropertyValueType::INT},
        {"GifCanvasWidth", PropertyValueType::INT},
        {"GifCanvasHeight", PropertyValueType::INT},
        {"GifHasGlobalColorMap", PropertyValueType::INT},
        {"GifUnclampedDelayTime", PropertyValueType::INT},
        {"GifLoopCount", PropertyValueType::INT},
    };
    return gifMetadataMap;
}

const std::map<std::string, PropertyValueType>& ExifMetadata::GetDngMetadataMap()
{
    static const std::map<std::string, PropertyValueType> dngMetadataMap = {
        {"DNGVersion", PropertyValueType::INT_ARRAY}, {"DNGBackwardVersion", PropertyValueType::INT_ARRAY},
        {"UniqueCameraModel", PropertyValueType::STRING}, {"LocalizedCameraModel", PropertyValueType::STRING},
        {"CFAPlaneColor", PropertyValueType::INT_ARRAY}, {"CFALayout", PropertyValueType::INT},
        {"LinearizationTable", PropertyValueType::INT_ARRAY}, {"BlackLevelRepeatDim", PropertyValueType::INT_ARRAY},
        {"BlackLevel", PropertyValueType::DOUBLE_ARRAY}, {"BlackLevelDeltaH", PropertyValueType::DOUBLE_ARRAY},
        {"BlackLevelDeltaV", PropertyValueType::DOUBLE_ARRAY}, {"WhiteLevel", PropertyValueType::DOUBLE_ARRAY},
        {"DefaultScale", PropertyValueType::DOUBLE_ARRAY}, {"DefaultCropOrigin", PropertyValueType::DOUBLE_ARRAY},
        {"DefaultCropSize", PropertyValueType::INT_ARRAY}, {"ColorMatrix1", PropertyValueType::DOUBLE_ARRAY},
        {"ColorMatrix2", PropertyValueType::DOUBLE_ARRAY}, {"CameraCalibration1", PropertyValueType::DOUBLE_ARRAY},
        {"CameraCalibration2", PropertyValueType::DOUBLE_ARRAY}, {"ReductionMatrix1", PropertyValueType::DOUBLE_ARRAY},
        {"ReductionMatrix2", PropertyValueType::DOUBLE_ARRAY}, {"AnalogBalance", PropertyValueType::DOUBLE_ARRAY},
        {"AsShotNeutral", PropertyValueType::DOUBLE_ARRAY}, {"AsShotWhiteXY", PropertyValueType::DOUBLE_ARRAY},
        {"BaselineExposure", PropertyValueType::DOUBLE}, {"BaselineNoise", PropertyValueType::DOUBLE},
        {"BaselineSharpness", PropertyValueType::DOUBLE}, {"BayerGreenSplit", PropertyValueType::INT},
        {"LinearResponseLimit", PropertyValueType::DOUBLE}, {"CameraSerialNumber", PropertyValueType::STRING},
        {"LensInfo", PropertyValueType::DOUBLE_ARRAY}, {"ChromaBlurRadius", PropertyValueType::DOUBLE},
        {"AntiAliasStrength", PropertyValueType::DOUBLE}, {"ShadowScale", PropertyValueType::DOUBLE},
        {"DNGPrivateData", PropertyValueType::BLOB}, {"MakerNoteSafety", PropertyValueType::INT},
        {"CalibrationIlluminant1", PropertyValueType::INT}, {"CalibrationIlluminant2", PropertyValueType::INT},
        {"BestQualityScale", PropertyValueType::DOUBLE}, {"RawDataUniqueID", PropertyValueType::STRING},
        {"OriginalRawFileName", PropertyValueType::STRING}, {"OriginalRawFileData", PropertyValueType::BLOB},
        {"ActiveArea", PropertyValueType::INT_ARRAY}, {"MaskedAreas", PropertyValueType::INT_ARRAY},
        {"AsShotICCProfile", PropertyValueType::BLOB}, {"AsShotPreProfileMatrix", PropertyValueType::DOUBLE_ARRAY},
        {"CurrentICCProfile", PropertyValueType::BLOB}, {"CurrentPreProfileMatrix", PropertyValueType::DOUBLE_ARRAY},
        {"ColorimetricReference", PropertyValueType::INT}, {"CameraCalibrationSignature", PropertyValueType::STRING},
        {"ProfileCalibrationSignature", PropertyValueType::STRING},
        {"ExtraCameraProfiles", PropertyValueType::INT_ARRAY}, {"AsShotProfileName", PropertyValueType::STRING},
        {"NoiseReductionApplied", PropertyValueType::DOUBLE}, {"ProfileName", PropertyValueType::STRING},
        {"ProfileHueSatMapDims", PropertyValueType::INT_ARRAY}, {"ProfileToneCurve", PropertyValueType::DOUBLE_ARRAY},
        {"ProfileHueSatMapData1", PropertyValueType::DOUBLE_ARRAY},
        {"ProfileHueSatMapData2", PropertyValueType::DOUBLE_ARRAY}, {"ProfileEmbedPolicy", PropertyValueType::INT},
        {"ProfileCopyright", PropertyValueType::STRING}, {"ForwardMatrix1", PropertyValueType::DOUBLE_ARRAY},
        {"ForwardMatrix2", PropertyValueType::DOUBLE_ARRAY}, {"PreviewApplicationName", PropertyValueType::STRING},
        {"PreviewApplicationVersion", PropertyValueType::STRING}, {"PreviewSettingsName", PropertyValueType::STRING},
        {"PreviewSettingsDigest", PropertyValueType::STRING}, {"PreviewColorSpace", PropertyValueType::INT},
        {"PreviewDateTime", PropertyValueType::STRING}, {"RawImageDigest", PropertyValueType::STRING},
        {"OriginalRawFileDigest", PropertyValueType::STRING}, {"SubTileBlockSize", PropertyValueType::INT_ARRAY},
        {"RowInterleaveFactor", PropertyValueType::INT}, {"ProfileLookTableDims", PropertyValueType::INT_ARRAY},
        {"ProfileLookTableData", PropertyValueType::DOUBLE_ARRAY}, {"OpcodeList1", PropertyValueType::BLOB},
        {"OpcodeList2", PropertyValueType::BLOB}, {"OpcodeList3", PropertyValueType::BLOB},
        {"NoiseProfile", PropertyValueType::DOUBLE_ARRAY}, {"OriginalDefaultFinalSize", PropertyValueType::INT_ARRAY},
        {"OriginalBestQualityFinalSize", PropertyValueType::INT_ARRAY},
        {"OriginalDefaultCropSize", PropertyValueType::DOUBLE_ARRAY}, {"DefaultBlackRender", PropertyValueType::INT},
        {"ProfileHueSatMapEncoding", PropertyValueType::INT}, {"ProfileLookTableEncoding", PropertyValueType::INT},
        {"BaselineExposureOffset", PropertyValueType::DOUBLE}, {"NewRawImageDigest", PropertyValueType::STRING},
        {"RawToPreviewGain", PropertyValueType::DOUBLE}, {"DefaultUserCrop", PropertyValueType::INT_ARRAY}};
    return dngMetadataMap;
}

const std::map<std::string, PropertyValueType>& ExifMetadata::GetWebPMetadataMap()
{
    static const std::map<std::string, PropertyValueType> webpMetadataMap = {
        {"WebPCanvasWidth", PropertyValueType::INT},
        {"WebPCanvasHeight", PropertyValueType::INT},
        {"WebPDelayTime", PropertyValueType::INT},
        {"WebPUnclampedDelayTime", PropertyValueType::INT},
        {"WebPLoopCount", PropertyValueType::INT},
    };
    return webpMetadataMap;
}

const std::map<std::string, PropertyValueType>& ExifMetadata::GetTiffMetadataMap()
{
    static const std::map<std::string, PropertyValueType> tiffMetadataMap = {
        {"TiffCompression", PropertyValueType::INT},
        {"TiffPhotometricInterpretation", PropertyValueType::INT},
        {"TiffImageDescription", PropertyValueType::STRING},
        {"TiffMake", PropertyValueType::STRING},
        {"TiffModel", PropertyValueType::STRING},
        {"TiffOrientation", PropertyValueType::INT},
        {"TiffXResolution", PropertyValueType::DOUBLE},
        {"TiffYResolution", PropertyValueType::DOUBLE},
        {"TiffResolutionUnit", PropertyValueType::INT},
        {"TiffTransferFunction", PropertyValueType::STRING},
        {"TiffSoftware", PropertyValueType::STRING},
        {"TiffDateTime", PropertyValueType::STRING},
        {"TiffArtist", PropertyValueType::STRING},
        {"TiffWhitePoint", PropertyValueType::DOUBLE_ARRAY},
        {"TiffPrimaryChromaticities", PropertyValueType::DOUBLE_ARRAY},
        {"TiffCopyright", PropertyValueType::STRING},
        {"TiffTileLength", PropertyValueType::INT},
        {"TiffTileWidth", PropertyValueType::INT},
        {"TiffDocumentName", PropertyValueType::STRING},
        {"TiffHostComputer", PropertyValueType::STRING},
    };
    return tiffMetadataMap;
}

const std::map<std::string, PropertyValueType>& ExifMetadata::GetJfifMetadataMap()
{
    static const std::map<std::string, PropertyValueType> jfifMetadataMap = {
        {"JfifXDensity", PropertyValueType::INT},
        {"JfifYDensity", PropertyValueType::INT},
        {"JfifDensityUnit", PropertyValueType::INT},
        {"JfifVersion", PropertyValueType::INT_ARRAY},
        {"JfifIsProgressive", PropertyValueType::INT},
    };
    return jfifMetadataMap;
}

const std::map<std::string, PropertyValueType>& ExifMetadata::GetPngMetadataMap()
{
    static const std::map<std::string, PropertyValueType> pngMetadataMap = {
        {"PngXPixelsPerMeter", PropertyValueType::INT},
        {"PngYPixelsPerMeter", PropertyValueType::INT},
        {"PngGamma", PropertyValueType::DOUBLE},
        {"PngInterlaceType", PropertyValueType::INT},
        {"PngSRGBIntent", PropertyValueType::INT},
        {"PngChromaticities", PropertyValueType::DOUBLE_ARRAY},
        {"PngTitle", PropertyValueType::STRING},
        {"PngDescription", PropertyValueType::STRING},
        {"PngComment", PropertyValueType::STRING},
        {"PngDisclaimer", PropertyValueType::STRING},
        {"PngWarning", PropertyValueType::STRING},
        {"PngAuthor", PropertyValueType::STRING},
        {"PngCopyright", PropertyValueType::STRING},
        {"PngCreationTime", PropertyValueType::STRING},
        {"PngModificationTime", PropertyValueType::STRING},
        {"PngSoftware", PropertyValueType::STRING},
    };
    return pngMetadataMap;
}

const std::map<NapiMetadataType, std::map<std::string, PropertyValueType>>& ExifMetadata::GetPropertyTypeMapping()
{
    static const std::map<NapiMetadataType, std::map<std::string, PropertyValueType>> propertyTypeMap = {
        {NapiMetadataType::EXIF_METADATA, GetExifMetadataMap()},
        {NapiMetadataType::HWMAKERNOTE_METADATA, GetHwMetadataMap()},
        {NapiMetadataType::HEIFS_METADATA, GetHeifsMetadataMap()},
        {NapiMetadataType::FRAGMENT_METADATA, GetFragmentMetadataMap()},
        {NapiMetadataType::GIF_METADATA, GetGifMetadataMap()},
        {NapiMetadataType::DNG_METADATA, GetDngMetadataMap()},
        {NapiMetadataType::WEBP_METADATA, GetWebPMetadataMap()},
        {NapiMetadataType::TIFF_METADATA, GetTiffMetadataMap()},
        {NapiMetadataType::JFIF_METADATA, GetJfifMetadataMap()},
        {NapiMetadataType::PNG_METADATA, GetPngMetadataMap()},
        {NapiMetadataType::AVIS_METADATA, GetAvisMetadataMap()},
    };
    return propertyTypeMap;
}

const std::unordered_map<std::string, std::string>& ExifMetadata::GetPropertyKeyMap()
{
    static const std::unordered_map<std::string, std::string> propertyKeyMap = {
        // ============ ExifMetadata ============
        {"newSubfileType", "NewSubfileType"},
        {"subfileType", "SubfileType"},
        {"imageWidth", "ImageWidth"},
        {"imageLength", "ImageLength"},
        {"bitsPerSample", "BitsPerSample"},
        {"compression", "Compression"},
        {"photometricInterpretation", "PhotometricInterpretation"},
        {"imageDescription", "ImageDescription"},
        {"make", "Make"},
        {"model", "Model"},
        {"stripOffsets", "StripOffsets"},
        {"orientation", "Orientation"},
        {"samplesPerPixel", "SamplesPerPixel"},
        {"rowsPerStrip", "RowsPerStrip"},
        {"stripByteCounts", "StripByteCounts"},
        {"xResolution", "XResolution"},
        {"yResolution", "YResolution"},
        {"planarConfiguration", "PlanarConfiguration"},
        {"resolutionUnit", "ResolutionUnit"},
        {"transferFunction", "TransferFunction"},
        {"software", "Software"},
        {"dateTime", "DateTime"},
        {"artist", "Artist"},
        {"whitePoint", "WhitePoint"},
        {"primaryChromaticities", "PrimaryChromaticities"},
        {"photoMode", "PhotoMode"},
        {"jpegInterchangeFormat", "JPEGInterchangeFormat"},
        {"jpegInterchangeFormatLength", "JPEGInterchangeFormatLength"},
        {"yCbCrCoefficients", "YCbCrCoefficients"},
        {"yCbCrSubSampling", "YCbCrSubSampling"},
        {"yCbCrPositioning", "YCbCrPositioning"},
        {"referenceBlackWhite", "ReferenceBlackWhite"},
        {"copyright", "Copyright"},
        {"exposureTime", "ExposureTime"},
        {"fNumber", "FNumber"},
        {"exposureProgram", "ExposureProgram"},
        {"spectralSensitivity", "SpectralSensitivity"},
        {"gpsVersionID", "GPSVersionID"},
        {"gpsLatitudeRef", "GPSLatitudeRef"},
        {"gpsLatitude", "GPSLatitude"},
        {"gpsLongitudeRef", "GPSLongitudeRef"},
        {"gpsLongitude", "GPSLongitude"},
        {"gpsAltitudeRef", "GPSAltitudeRef"},
        {"gpsAltitude", "GPSAltitude"},
        {"gpsTimestamp", "GPSTimeStamp"},
        {"gpsSatellites", "GPSSatellites"},
        {"gpsStatus", "GPSStatus"},
        {"gpsMeasureMode", "GPSMeasureMode"},
        {"gpsDop", "GPSDOP"},
        {"gpsSpeedRef", "GPSSpeedRef"},
        {"gpsSpeed", "GPSSpeed"},
        {"gpsTrackRef", "GPSTrackRef"},
        {"gpsTrack", "GPSTrack"},
        {"gpsImgDirectionRef", "GPSImgDirectionRef"},
        {"gpsImgDirection", "GPSImgDirection"},
        {"gpsMapDatum", "GPSMapDatum"},
        {"gpsDestLatitudeRef", "GPSDestLatitudeRef"},
        {"gpsDestLatitude", "GPSDestLatitude"},
        {"gpsDestLongitudeRef", "GPSDestLongitudeRef"},
        {"gpsDestLongitude", "GPSDestLongitude"},
        {"gpsDestBearingRef", "GPSDestBearingRef"},
        {"gpsDestBearing", "GPSDestBearing"},
        {"gpsDestDistanceRef", "GPSDestDistanceRef"},
        {"gpsDestDistance", "GPSDestDistance"},
        {"gpsProcessingMethod", "GPSProcessingMethod"},
        {"gpsAreaInformation", "GPSAreaInformation"},
        {"gpsDateStamp", "GPSDateStamp"},
        {"gpsDifferential", "GPSDifferential"},
        {"gpsHPositioningError", "GPSHPositioningError"},
        {"isoSpeedRatings", "ISOSpeedRatings"},
        {"photographicSensitivity", "PhotographicSensitivity"},
        {"oecf", "OECF"},
        {"sensitivityType", "SensitivityType"},
        {"standardOutputSensitivity", "StandardOutputSensitivity"},
        {"recommendedExposureIndex", "RecommendedExposureIndex"},
        {"isoSpeedLatitudeyyy", "ISOSpeedLatitudeyyy"},
        {"isoSpeedLatitudezzz", "ISOSpeedLatitudezzz"},
        {"exifVersion", "ExifVersion"},
        {"dateTimeOriginal", "DateTimeOriginal"},
        {"dateTimeDigitized", "DateTimeDigitized"},
        {"offsetTime", "OffsetTime"},
        {"offsetTimeOriginal", "OffsetTimeOriginal"},
        {"offsetTimeDigitized", "OffsetTimeDigitized"},
        {"componentsConfiguration", "ComponentsConfiguration"},
        {"compressedBitsPerPixel", "CompressedBitsPerPixel"},
        {"shutterSpeedValue", "ShutterSpeedValue"},
        {"apertureValue", "ApertureValue"},
        {"brightnessValue", "BrightnessValue"},
        {"exposureBiasValue", "ExposureBiasValue"},
        {"maxApertureValue", "MaxApertureValue"},
        {"subjectDistance", "SubjectDistance"},
        {"meteringMode", "MeteringMode"},
        {"lightSource", "LightSource"},
        {"flash", "Flash"},
        {"focalLength", "FocalLength"},
        {"subjectArea", "SubjectArea"},
        {"makerNote", "MakerNote"},
        {"userComment", "UserComment"},
        {"subsecTime", "SubsecTime"},
        {"subsecTimeOriginal", "SubsecTimeOriginal"},
        {"subsecTimeDigitized", "SubsecTimeDigitized"},
        {"flashpixVersion", "FlashpixVersion"},
        {"colorSpace", "ColorSpace"},
        {"pixelXDimension", "PixelXDimension"},
        {"pixelYDimension", "PixelYDimension"},
        {"relatedSoundFile", "RelatedSoundFile"},
        {"flashEnergy", "FlashEnergy"},
        {"spatialFrequencyResponse", "SpatialFrequencyResponse"},
        {"focalPlaneXResolution", "FocalPlaneXResolution"},
        {"focalPlaneYResolution", "FocalPlaneYResolution"},
        {"focalPlaneResolutionUnit", "FocalPlaneResolutionUnit"},
        {"subjectLocation", "SubjectLocation"},
        {"exposureIndex", "ExposureIndex"},
        {"sensingMethod", "SensingMethod"},
        {"fileSource", "FileSource"},
        {"sceneType", "SceneType"},
        {"cfaPattern", "CFAPattern"},
        {"customRendered", "CustomRendered"},
        {"exposureMode", "ExposureMode"},
        {"whiteBalance", "WhiteBalance"},
        {"digitalZoomRatio", "DigitalZoomRatio"},
        {"focalLengthIn35mmFilm", "FocalLengthIn35mmFilm"},
        {"sceneCaptureType", "SceneCaptureType"},
        {"gainControl", "GainControl"},
        {"contrast", "Contrast"},
        {"saturation", "Saturation"},
        {"sharpness", "Sharpness"},
        {"deviceSettingDescription", "DeviceSettingDescription"},
        {"subjectDistanceRange", "SubjectDistanceRange"},
        {"imageUniqueId", "ImageUniqueID"},
        {"cameraOwnerName", "CameraOwnerName"},
        {"bodySerialNumber", "BodySerialNumber"},
        {"lensSpecification", "LensSpecification"},
        {"lensMake", "LensMake"},
        {"lensModel", "LensModel"},
        {"lensSerialNumber", "LensSerialNumber"},
        {"compositeImage", "CompositeImage"},
        {"sourceImageNumberOfCompositeImage", "SourceImageNumberOfCompositeImage"},
        {"sourceExposureTimesOfCompositeImage", "SourceExposureTimesOfCompositeImage"},
        {"gamma", "Gamma"},
        // ============ MakerNoteHuaweiMetadata ============
        {"isXmageSupported", "HwMnoteIsXmageSupported"},
        {"xmageWatermarkMode", "HwMnoteXmageMode"},
        {"xmageLeft", "HwMnoteXmageLeft"},
        {"xmageTop", "HwMnoteXmageTop"},
        {"xmageRight", "HwMnoteXmageRight"},
        {"xmageBottom", "HwMnoteXmageBottom"},
        {"xmageColorMode", "HwMnoteXmageColorMode"},
        {"isCloudEnhanced", "HwMnoteCloudEnhancementMode"},
        {"isWindSnapshot", "HwMnoteWindSnapshotMode"},
        {"sceneVersion", "HwMnoteSceneVersion"},
        {"sceneFoodConfidence", "HwMnoteSceneFoodConf"},
        {"sceneStageConfidence", "HwMnoteSceneStageConf"},
        {"sceneBlueSkyConfidence", "HwMnoteSceneBlueSkyConf"},
        {"sceneGreenPlantConfidence", "HwMnoteSceneGreenPlantConf"},
        {"sceneBeachConfidence", "HwMnoteSceneBeachConf"},
        {"sceneSnowConfidence", "HwMnoteSceneSnowConf"},
        {"sceneSunsetConfidence", "HwMnoteSceneSunsetConf"},
        {"sceneFlowersConfidence", "HwMnoteSceneFlowersConf"},
        {"sceneNightConfidence", "HwMnoteSceneNightConf"},
        {"sceneTextConfidence", "HwMnoteSceneTextConf"},
        {"faceCount", "HwMnoteFaceCount"},
        {"faceConfidences", "HwMnoteFaceConf"},
        {"faceSmileScores", "HwMnoteFaceSmileScore"},
        {"captureMode", "HwMnoteCaptureMode"},
        {"burstNumber", "HwMnoteBurstNumber"},
        {"isFrontCamera", "HwMnoteFrontCamera"},
        {"rollAngle", "HwMnoteRollAngle"},
        {"pitchAngle", "HwMnotePitchAngle"},
        {"physicalAperture", "HwMnotePhysicalAperture"},
        {"focusMode", "HwMnoteFocusMode"},
        {"xtStyleVignetting", "HwMnoteXtStyleVignetting"},
        {"xtStyleNoise", "HwMnoteXtStyleNoise"},

        // ============ FragmentMetadata ============
        {"xInOriginal", "XInOriginal"},
        {"yInOriginal", "YInOriginal"},
        {"fragmentImageWidth", "FragmentImageWidth"},
        {"fragmentImageHeight", "FragmentImageHeight"},

        // ============ DngMetadata ==============
        {"dngVersion", "DNGVersion"},
        {"dngBackwardVersion", "DNGBackwardVersion"},
        {"uniqueCameraModel", "UniqueCameraModel"},
        {"localizedCameraModel", "LocalizedCameraModel"},
        {"cfaPlaneColor", "CFAPlaneColor"},
        {"cfaLayout", "CFALayout"},
        {"linearizationTable", "LinearizationTable"},
        {"blackLevelRepeatDim", "BlackLevelRepeatDim"},
        {"blackLevel", "BlackLevel"},
        {"blackLevelDeltaH", "BlackLevelDeltaH"},
        {"blackLevelDeltaV", "BlackLevelDeltaV"},
        {"whiteLevel", "WhiteLevel"},
        {"defaultScale", "DefaultScale"},
        {"defaultCropOrigin", "DefaultCropOrigin"},
        {"defaultCropSize", "DefaultCropSize"},
        {"colorMatrix1", "ColorMatrix1"},
        {"colorMatrix2", "ColorMatrix2"},
        {"cameraCalibration1", "CameraCalibration1"},
        {"cameraCalibration2", "CameraCalibration2"},
        {"reductionMatrix1", "ReductionMatrix1"},
        {"reductionMatrix2", "ReductionMatrix2"},
        {"analogBalance", "AnalogBalance"},
        {"asShotNeutral", "AsShotNeutral"},
        {"asShotWhiteXY", "AsShotWhiteXY"},
        {"baselineExposure", "BaselineExposure"},
        {"baselineNoise", "BaselineNoise"},
        {"baselineSharpness", "BaselineSharpness"},
        {"bayerGreenSplit", "BayerGreenSplit"},
        {"linearResponseLimit", "LinearResponseLimit"},
        {"cameraSerialNumber", "CameraSerialNumber"},
        {"lensInfo", "LensInfo"},
        {"chromaBlurRadius", "ChromaBlurRadius"},
        {"antiAliasStrength", "AntiAliasStrength"},
        {"shadowScale", "ShadowScale"},
        {"dngPrivateData", "DNGPrivateData"},
        {"makerNoteSafety", "MakerNoteSafety"},
        {"calibrationIlluminant1", "CalibrationIlluminant1"},
        {"calibrationIlluminant2", "CalibrationIlluminant2"},
        {"bestQualityScale", "BestQualityScale"},
        {"rawDataUniqueID", "RawDataUniqueID"},
        {"originalRawFileName", "OriginalRawFileName"},
        {"originalRawFileData", "OriginalRawFileData"},
        {"activeArea", "ActiveArea"},
        {"maskedAreas", "MaskedAreas"},
        {"asShotICCProfile", "AsShotICCProfile"},
        {"asShotPreProfileMatrix", "AsShotPreProfileMatrix"},
        {"currentICCProfile", "CurrentICCProfile"},
        {"currentPreProfileMatrix", "CurrentPreProfileMatrix"},
        {"colorimetricReference", "ColorimetricReference"},
        {"cameraCalibrationSignature", "CameraCalibrationSignature"},
        {"profileCalibrationSignature", "ProfileCalibrationSignature"},
        {"extraCameraProfiles", "ExtraCameraProfiles"},
        {"asShotProfileName", "AsShotProfileName"},
        {"noiseReductionApplied", "NoiseReductionApplied"},
        {"profileName", "ProfileName"},
        {"profileHueSatMapDims", "ProfileHueSatMapDims"},
        {"profileHueSatMapData1", "ProfileHueSatMapData1"},
        {"profileHueSatMapData2", "ProfileHueSatMapData2"},
        {"profileToneCurve", "ProfileToneCurve"},
        {"profileEmbedPolicy", "ProfileEmbedPolicy"},
        {"profileCopyright", "ProfileCopyright"},
        {"forwardMatrix1", "ForwardMatrix1"},
        {"forwardMatrix2", "ForwardMatrix2"},
        {"previewApplicationName", "PreviewApplicationName"},
        {"previewApplicationVersion", "PreviewApplicationVersion"},
        {"previewSettingsName", "PreviewSettingsName"},
        {"previewSettingsDigest", "PreviewSettingsDigest"},
        {"previewColorSpace", "PreviewColorSpace"},
        {"previewDateTime", "PreviewDateTime"},
        {"rawImageDigest", "RawImageDigest"},
        {"originalRawFileDigest", "OriginalRawFileDigest"},
        {"subTileBlockSize", "SubTileBlockSize"},
        {"rowInterleaveFactor", "RowInterleaveFactor"},
        {"profileLookTableDims", "ProfileLookTableDims"},
        {"profileLookTableData", "ProfileLookTableData"},
        {"opcodeList1", "OpcodeList1"},
        {"opcodeList2", "OpcodeList2"},
        {"opcodeList3", "OpcodeList3"},
        {"noiseProfile", "NoiseProfile"},
        {"originalDefaultFinalSize", "OriginalDefaultFinalSize"},
        {"originalBestQualityFinalSize", "OriginalBestQualityFinalSize"},
        {"originalDefaultCropSize", "OriginalDefaultCropSize"},
        {"profileHueSatMapEncoding", "ProfileHueSatMapEncoding"},
        {"profileLookTableEncoding", "ProfileLookTableEncoding"},
        {"baselineExposureOffset", "BaselineExposureOffset"},
        {"defaultBlackRender", "DefaultBlackRender"},
        {"newRawImageDigest", "NewRawImageDigest"},
        {"rawToPreviewGain", "RawToPreviewGain"},
        {"defaultUserCrop", "DefaultUserCrop"},

         // ============ WebP ============
        {"canvasWidth", "WebPCanvasWidth"},
        {"canvasHeight", "WebPCanvasHeight"},
        {"delayTime", "WebPDelayTime"},
        {"unclampedDelayTime", "WebPUnclampedDelayTime"},
        {"loopCount", "WebPLoopCount"},
    };
    return propertyKeyMap;
}

const std::unordered_map<std::string, std::string>& ExifMetadata::GetTiffPropertyKeyMap()
{
    static const std::unordered_map<std::string, std::string> tiffPropertyKeyMap = {
        {"compression", "TiffCompression"},
        {"photometricInterpretation", "TiffPhotometricInterpretation"},
        {"imageDescription", "TiffImageDescription"},
        {"make", "TiffMake"},
        {"model", "TiffModel"},
        {"orientation", "TiffOrientation"},
        {"xResolution", "TiffXResolution"},
        {"yResolution", "TiffYResolution"},
        {"resolutionUnit", "TiffResolutionUnit"},
        {"transferFunction", "TiffTransferFunction"},
        {"software", "TiffSoftware"},
        {"dateTime", "TiffDateTime"},
        {"artist", "TiffArtist"},
        {"whitePoint", "TiffWhitePoint"},
        {"primaryChromaticities", "TiffPrimaryChromaticities"},
        {"copyright", "TiffCopyright"},
        {"tileLength", "TiffTileLength"},
        {"tileWidth", "TiffTileWidth"},
        {"documentName", "TiffDocumentName"},
        {"hostComputer", "TiffHostComputer"},
    };
    return tiffPropertyKeyMap;
}

const std::unordered_map<std::string, std::string>& ExifMetadata::GetGifPropertyKeyMap()
{
    static const std::unordered_map<std::string, std::string> gifPropertyKeyMap = {
        {"delayTime", "GifDelayTime"},
        {"disposalType", "GifDisposalType"},
        {"canvasWidth", "GifCanvasWidth"},
        {"canvasHeight", "GifCanvasHeight"},
        {"hasGlobalColorMap", "GifHasGlobalColorMap"},
        {"unclampedDelayTime", "GifUnclampedDelayTime"},
        {"loopCount", "GifLoopCount"},
    };
    return gifPropertyKeyMap;
}

const std::unordered_map<std::string, std::string>& ExifMetadata::GetJfifPropertyKeyMap()
{
    static const std::unordered_map<std::string, std::string> jfifPropertyKeyMap = {
        {"xDensity", "JfifXDensity"},
        {"yDensity", "JfifYDensity"},
        {"densityUnit", "JfifDensityUnit"},
        {"version", "JfifVersion"},
        {"isProgressive", "JfifIsProgressive"},
    };
    return jfifPropertyKeyMap;
}

const std::unordered_map<std::string, std::string>& ExifMetadata::GetPngPropertyKeyMap()
{
    static const std::unordered_map<std::string, std::string> pngPropertyKeyMap = {
        {"xPixelsPerMeter", "PngXPixelsPerMeter"},
        {"yPixelsPerMeter", "PngYPixelsPerMeter"},
        {"gamma", "PngGamma"},
        {"interlaceType", "PngInterlaceType"},
        {"sRGBIntent", "PngSRGBIntent"},
        {"chromaticities", "PngChromaticities"},
        {"title", "PngTitle"},
        {"description", "PngDescription"},
        {"comment", "PngComment"},
        {"disclaimer", "PngDisclaimer"},
        {"warning", "PngWarning"},
        {"author", "PngAuthor"},
        {"copyright", "PngCopyright"},
        {"creationTime", "PngCreationTime"},
        {"modificationTime", "PngModificationTime"},
        {"software", "PngSoftware"},
    };
    return pngPropertyKeyMap;
}

const std::unordered_map<std::string, std::string>& ExifMetadata::GetHeifsPropertyKeyMap()
{
    static const std::unordered_map<std::string, std::string> heifsPropertyKeyMap = {
        {"heifsDelayTime", "HeifsDelayTime"},
        {"heifsUnclampedDelayTime", "HeifsUnclampedDelayTime"},
        {"heifsCanvasHeight", "HeifsCanvasHeight"},
        {"heifsCanvasWidth", "HeifsCanvasWidth"},
    };
    return heifsPropertyKeyMap;
}

const std::unordered_map<std::string, std::string>& ExifMetadata::GetAvisPropertyKeyMap()
{
    static const std::unordered_map<std::string, std::string> avisPropertyKeyMap = {
        {"delayTime", "AvisDelayTime"},
    };
    return avisPropertyKeyMap;
}

const std::map<std::string, PropertyValueType>& ExifMetadata::GetAvisMetadataMap()
{
    static const std::map<std::string, PropertyValueType> avisMetadataMap = {
        {"AvisDelayTime", PropertyValueType::INT},
    };
    return avisMetadataMap;
}

template <typename T, typename U> std::istream &OutputRational(std::istream &is, T &r)
{
    U nominator = 0;
    U denominator = 0;
    char c('\0');
    is >> nominator >> c >> denominator;
    if (c != '/') {
        is.setstate(std::ios::failbit);
    }
    if (is) {
        r = { nominator, denominator };
    }
    return is;
}

std::istream &operator >> (std::istream &is, ExifRational &r)
{
    return OutputRational<ExifRational, uint32_t>(is, r);
}

std::istream &operator >> (std::istream &is, ExifSRational &r)
{
    return OutputRational<ExifSRational, int32_t>(is, r);
}

std::set<ExifTag> UndefinedByte = { EXIF_TAG_SCENE_TYPE, EXIF_TAG_COMPONENTS_CONFIGURATION, EXIF_TAG_FILE_SOURCE };

ExifMetadata::ExifMetadata() : exifData_(nullptr) {}

ExifMetadata::ExifMetadata(ExifData *exifData) : exifData_(exifData) {}

ExifMetadata::~ExifMetadata()
{
    if (exifData_ != nullptr) {
        exif_data_unref(exifData_);
        exifData_ = nullptr;
    }
}

int ExifMetadata::GetValue(const std::string &key, std::string &value) const
{
    return GetValue(key, value, nullptr);
}

int ExifMetadata::GetValue(const std::string &key, std::string &value, std::string *errMsg) const
{
    value.clear();
    IMAGE_LOGD("Retrieving value for key: %{public}s", key.c_str());
    bool cond = exifData_ == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_DECODE_EXIF_UNSUPPORT,
                               "Exif data is null for key: %{public}s", key.c_str());
    bool isUnsupportedKey = !ExifMetadatFormatter::IsKeySupported(key);
    CHECK_DEBUG_RETURN_RET_LOG(isUnsupportedKey, ERR_IMAGE_DECODE_EXIF_UNSUPPORT, "Key is not supported.");
    if (key == MAKER_NOTE_TAG) {
        return HandleMakerNote(value);
    }
    
    if ((key.size() > KEY_SIZE && key.substr(0, KEY_SIZE) == "Hw") || IsSpecialHwKey(key)) {
        return HandleHwMnote(key, value);
    } else {
        auto tag = exif_tag_from_name(key.c_str());
        ExifEntry *entry = GetEntry(key);
        cond = entry == nullptr;
        if (cond && errMsg != nullptr) {
            *errMsg = "The requested EXIF key is not found in the image. key: " + key;
        }
        CHECK_DEBUG_RETURN_RET_LOG(cond, ERR_IMAGE_DECODE_EXIF_UNSUPPORT,
            "Exif data entry returned null for key: %{public}s, tag: %{public}d", key.c_str(), tag);
        IMAGE_LOGD("Using exif_entry_get_value for key: %{public}s, tag: %{public}d", key.c_str(), entry->tag);
        
        unsigned int tagValueSizeTmp = 0;
        if (entry->size >= TAG_VALUE_SIZE && (entry->format == EXIF_FORMAT_ASCII ||
            entry->format == EXIF_FORMAT_UNDEFINED)) {
            tagValueSizeTmp = entry->size + TERMINATOR_SIZE > MAX_TAG_VALUE_SIZE_FOR_STR ?
                MAX_TAG_VALUE_SIZE_FOR_STR : entry->size + TERMINATOR_SIZE;
        } else {
            tagValueSizeTmp = TAG_VALUE_SIZE;
        }
        std::vector<char> tagValueChar(tagValueSizeTmp, 0);

        exif_entry_get_value(entry, tagValueChar.data(), tagValueChar.size());
        value = tagValueChar.data();
    }
    if (ExifMetadatFormatter::IsSensitiveInfo(key)) {
        IMAGE_LOGD("Retrieved value for key: %{public}s success", key.c_str());
    } else {
        IMAGE_LOGD("Retrieved value for key: %{public}s is: %{public}s", key.c_str(), value.c_str());
    }
    return SUCCESS;
}

static unsigned int CalculateTagValueSize(ExifEntry *entry)
{
    CHECK_ERROR_RETURN_RET(entry == nullptr, TAG_VALUE_SIZE);
    if (entry->size >= TAG_VALUE_SIZE &&
        (entry->format == EXIF_FORMAT_ASCII || entry->format == EXIF_FORMAT_UNDEFINED)) {
        if (entry->size + TERMINATOR_SIZE > MAX_TAG_VALUE_SIZE_FOR_STR) {
            return MAX_TAG_VALUE_SIZE_FOR_STR;
        } else {
            return entry->size + TERMINATOR_SIZE;
        }
    }
    return TAG_VALUE_SIZE;
}

static void GetIntValue(EntryBasicInfo info, MetadataValue &result)
{
    CHECK_ERROR_RETURN_LOG(info.components == 0 || info.components > MAX_TAG_VALUE_SIZE_FOR_STR ||
        info.data == nullptr, "%{public}s, data is nullptr or components is 0", __func__);
    result.intArrayValue.clear();
    result.intArrayValue.reserve(info.components);
    size_t formatSize = exif_format_get_size(info.format);
    const unsigned int comp = info.components;
    for (unsigned int i = 0; i < comp; i++) {
        int64_t value = 0;
        const unsigned char *dataPtr = info.data + formatSize * i;
        switch (info.format) {
            case EXIF_FORMAT_SHORT:
                value = static_cast<int64_t>(exif_get_short(dataPtr, info.byteOrder));
                break;
            case EXIF_FORMAT_LONG:
                value = static_cast<int64_t>(exif_get_long(dataPtr, info.byteOrder));
                break;
            case EXIF_FORMAT_SSHORT:
                value = static_cast<int64_t>(exif_get_sshort(dataPtr, info.byteOrder));
                break;
            case EXIF_FORMAT_SLONG:
                value = static_cast<int64_t>(exif_get_slong(dataPtr, info.byteOrder));
                break;
            case EXIF_FORMAT_BYTE:
                value = *reinterpret_cast<const uint8_t*>(dataPtr);
                break;
            case EXIF_FORMAT_SBYTE:
                value = *reinterpret_cast<const int8_t*>(dataPtr);
                break;
            default:
                IMAGE_LOGE("%{public}s, unsupported exif type:%{public}d", __func__, info.format);
                break;
        }
        result.intArrayValue.push_back(value);
    }
}

static void GetRationalValue(EntryBasicInfo info, MetadataValue &result)
{
    CHECK_ERROR_RETURN_LOG(info.components == 0 || info.components > MAX_TAG_VALUE_SIZE_FOR_STR ||
        info.data == nullptr, "%{public}s, data is nullptr or components is 0", __func__);
    result.doubleArrayValue.clear();
    result.doubleArrayValue.reserve(info.components);
    size_t formatSize = exif_format_get_size(info.format);
    const unsigned int comp = info.components;
    for (unsigned int i = 0; i < comp; ++i) {
        const unsigned char* dataPtr = info.data + formatSize * i;
        if (info.format == EXIF_FORMAT_RATIONAL) {
            ExifRational vRat = exif_get_rational(dataPtr, info.byteOrder);
            if (vRat.denominator) {
                result.doubleArrayValue.push_back(static_cast<double>(vRat.numerator) / vRat.denominator);
            }
        } else if (info.format == EXIF_FORMAT_SRATIONAL) {
            ExifSRational vSrat = exif_get_srational(dataPtr, info.byteOrder);
            if (vSrat.denominator) {
                result.doubleArrayValue.push_back(static_cast<double>(vSrat.numerator) / vSrat.denominator);
            }
        } else {
            float fValue = exif_get_float(dataPtr, info.byteOrder);
            result.doubleArrayValue.push_back(static_cast<double>(fValue));
        }
    }
}

static void GetStringValueFromExifEntry(ExifEntry *entry, MetadataValue &result,
                                        unsigned int tagValueSize)
{
    std::vector<char> buffer(tagValueSize, 0);
    exif_entry_get_value(entry, buffer.data(), buffer.size());
    result.stringValue = std::string(buffer.data());
}

static void GetUnsupportedFormatValue(ExifEntry *entry, MetadataValue &result)
{
    CHECK_ERROR_RETURN(entry == nullptr);
    result.stringValue = std::to_string(entry->size) + " bytes unsupported data type";
}

static uint32_t GetBlobValueFromExifEntry(ExifEntry *entry, MetadataValue &result)
{
    CHECK_ERROR_RETURN_RET_LOG(entry == nullptr || !entry->parent || !entry->parent->parent,
        ERR_IMAGE_DECODE_METADATA_FAILED, "Invalid EXIF entry structure");
    CHECK_ERROR_RETURN_RET_LOG(entry->size <= 0 || entry->size > MAX_TAG_VALUE_SIZE_FOR_STR ||
        entry->data == nullptr, ERR_IMAGE_DECODE_METADATA_FAILED, "data is nullptr or size is invalid");
    result.bufferValue.resize(entry->size);
    CHECK_ERROR_RETURN_RET(result.bufferValue.size() != entry->size, ERR_IMAGE_DECODE_METADATA_FAILED);
    errno_t err = memcpy_s(result.bufferValue.data(), result.bufferValue.size(), entry->data, entry->size);
    CHECK_ERROR_RETURN_RET_LOG(err != EOK, ERR_IMAGE_DECODE_METADATA_FAILED,
        "memcpy_s failed: %{public}d", err);
    IMAGE_LOGD("Copied %{public}zu bytes", result.bufferValue.size());
    return SUCCESS;
}

static void GetValueByExifType(ExifEntry *entry, MetadataValue &result, unsigned int tagValueSize)
{
    CHECK_ERROR_RETURN_LOG(entry == nullptr || !entry->parent || !entry->parent->parent || entry->data == nullptr,
        "Invalid EXIF entry structure");
    const ExifByteOrder byteOrder = exif_data_get_byte_order(entry->parent->parent);
    EntryBasicInfo info = {entry->format, entry->components, entry->data, byteOrder};
    switch (entry->format) {
        case EXIF_FORMAT_SHORT:
        case EXIF_FORMAT_LONG:
        case EXIF_FORMAT_SSHORT:
        case EXIF_FORMAT_SLONG:
        case EXIF_FORMAT_BYTE:
        case EXIF_FORMAT_SBYTE:
            GetIntValue(info, result);
            break;
        case EXIF_FORMAT_RATIONAL:
        case EXIF_FORMAT_SRATIONAL:
        case EXIF_FORMAT_FLOAT:
            GetRationalValue(info, result);
            break;
        case EXIF_FORMAT_UNDEFINED:
            GetBlobValueFromExifEntry(entry, result);
            break;
        case EXIF_FORMAT_ASCII:
            GetStringValueFromExifEntry(entry, result, tagValueSize);
            break;
        case EXIF_FORMAT_DOUBLE:
            GetUnsupportedFormatValue(entry, result);
            break;
        default:
            IMAGE_LOGE("Unsupported exif format: %{public}d", entry->format);
            break;
    }
}

static void ParseHwUndefinedData(MnoteHuaweiEntry *entry, MetadataValue &result)
{
    CHECK_ERROR_RETURN(entry == nullptr);
    if (entry->size > 0 && entry->size < MAX_TAG_VALUE_SIZE_FOR_STR) {
        result.bufferValue.resize(entry->size);
        bool cond = memcpy_s(result.bufferValue.data(), entry->size, entry->data, entry->size);
        CHECK_ERROR_RETURN_LOG(cond != EOK, "%{public}s, memory copy failed.", __func__);
    }
}

static void ParseHwAsciiData(MnoteHuaweiEntry *entry, MetadataValue &result)
{
    CHECK_ERROR_RETURN(entry == nullptr);
    size_t len = entry->size;
    if (len > 0 && entry->data[len-1] == '\0') {
        len--;
    }
    result.stringValue.assign(reinterpret_cast<const char*>(entry->data), len);
}

static void ParseEntryByFormat(MnoteHuaweiEntry *entry, MetadataValue &result, const std::string &key)
{
    CHECK_ERROR_RETURN_LOG(entry == nullptr || entry->data == nullptr, "Invalid EXIF entry structure");
    const ExifByteOrder byteOrder = entry->order;
    EntryBasicInfo info = {entry->format, entry->components, entry->data, byteOrder};
    switch (entry->format) {
        case EXIF_FORMAT_BYTE:
        case EXIF_FORMAT_SBYTE:
        case EXIF_FORMAT_SHORT:
        case EXIF_FORMAT_SSHORT:
        case EXIF_FORMAT_LONG:
        case EXIF_FORMAT_SLONG:
            GetIntValue(info, result);
            break;
        case EXIF_FORMAT_RATIONAL:
        case EXIF_FORMAT_SRATIONAL:
        case EXIF_FORMAT_FLOAT:
            GetRationalValue(info, result);
            break;
        case EXIF_FORMAT_UNDEFINED:
            ParseHwUndefinedData(entry, result);
            break;
        case EXIF_FORMAT_ASCII:
            ParseHwAsciiData(entry, result);
            break;
        default:
            IMAGE_LOGW("Unsupported format:%{public}d for key:%{public}s", entry->format, key.c_str());
            ParseHwUndefinedData(entry, result);
            break;
    }
}

static int ParseMatchingHwEntry(const std::string &key, MnoteHuaweiEntryCount *ec, MetadataValue &result)
{
    CHECK_ERROR_RETURN_RET(ec == nullptr, ERR_IMAGE_DECODE_EXIF_UNSUPPORT);
    for (unsigned int i = 0; i < ec->size; i++) {
        MnoteHuaweiEntry *entry = ec->entries[i];
        if (!entry || !entry->data) {
            continue;
        }
        const char* entryKey = mnote_huawei_tag_get_name(entry->tag);
        if (!entryKey || key != entryKey) {
            continue;
        }
        if (entry->components > entry->size) {
            continue;
        }
        if (key == "HwMnoteFaceConf" || key == "HwMnoteFaceSmileScore") {
            std::vector<int64_t> intValue;
            for (uint32_t j = 0; j < entry->components; j++) {
                uint8_t value = *(reinterpret_cast<const uint8_t*>(entry->data + j));
                intValue.push_back(value);
            }
            result.intArrayValue = intValue;
        }
        ParseEntryByFormat(entry, result, key);
        return SUCCESS;
    }
    return ERR_IMAGE_DECODE_EXIF_UNSUPPORT;
}

static int GetHwEntryCount(ExifMnoteData *md, MnoteHuaweiEntryCount **ec)
{
    CHECK_ERROR_RETURN_RET_LOG(!is_huawei_md(md), ERR_IMAGE_DECODE_EXIF_UNSUPPORT, "Not Huawei maker note");
    mnote_huawei_get_entry_count(reinterpret_cast<ExifMnoteDataHuawei *>(md), ec);
    CHECK_ERROR_RETURN_RET_LOG(*ec == nullptr, ERR_IMAGE_DECODE_EXIF_UNSUPPORT, "Huawei entry count null");
    return SUCCESS;
}

int ExifMetadata::HandleHwMnoteByType(const std::string &key, MetadataValue &result) const
{
    MetadataValue tmpResult;
    ExifMnoteData *md = exif_data_get_mnote_data(exifData_);
    CHECK_ERROR_RETURN_RET_LOG(md == nullptr, ERR_IMAGE_DECODE_EXIF_UNSUPPORT, "Exif mnote data null");
    MnoteHuaweiEntryCount *ec = nullptr;
    int retCode = GetHwEntryCount(md, &ec);
    CHECK_ERROR_RETURN_RET_LOG(retCode != SUCCESS, retCode, "Invalid Huawei metadata");
    retCode = ParseMatchingHwEntry(key, ec, tmpResult);
    result = tmpResult;
    
    mnote_huawei_free_entry_count(ec);
    return retCode;
}

bool IsSpecialKey(std::string key)
{
    return key == "ExifVersion" || key == "ComponentsConfiguration" || key == "UserComment" ||
        key == "FlashpixVersion" || key == "TransferFunction" || key == "GPSProcessingMethod" ||
        key == "GPSAreaInformation";
}

int ExifMetadata::GetValueByType(const std::string &key, MetadataValue &value) const
{
    IMAGE_LOGD("Retrieving value for key: %{public}s", key.c_str());
    MetadataValue tmpValue;
    bool cond = exifData_ == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_DECODE_EXIF_UNSUPPORT,
        "Exif data is null for key: %{public}s", key.c_str());
    CHECK_DEBUG_RETURN_RET_LOG(!ExifMetadatFormatter::IsKeySupported(key), ERR_IMAGE_DECODE_EXIF_UNSUPPORT,
        "Key is not supported.");
    
    if ((key.size() > KEY_SIZE && key.substr(0, KEY_SIZE) == "Hw") || IsSpecialHwKey(key)) {
        int errorCode = HandleHwMnoteByType(key, tmpValue);
        value = tmpValue;
        return errorCode;
    } else {
        auto tag = exif_tag_from_name(key.c_str());
        ExifEntry *entry = GetEntry(key);
        CHECK_DEBUG_RETURN_RET_LOG(entry == nullptr, ERR_IMAGE_DECODE_EXIF_UNSUPPORT,
            "Exif data entry returned null for key: %{public}s, tag: %{public}d", key.c_str(), tag);
        IMAGE_LOGD("Using exif_entry_get_value for key: %{public}s, tag: %{public}d", key.c_str(), entry->tag);
        unsigned int tagValueSize = CalculateTagValueSize(entry);
        if (IsSpecialKey(key)) {
            // Use heap storage instead of a 64KB variable-length array on the stack; zero initialize so
            // exif_entry_get_value always sees a terminated buffer.
            std::vector<char> tagValueChar(tagValueSize, 0);
            exif_entry_get_value(entry, tagValueChar.data(), tagValueChar.size());
            value.stringValue = tagValueChar.data();
            return SUCCESS;
        }
        GetValueByExifType(entry, tmpValue, tagValueSize);
    }
    IMAGE_LOGD("Retrieved value for key: %{public}s", key.c_str());
    value = tmpValue;
    return SUCCESS;
}

const ImageMetadata::PropertyMapPtr ExifMetadata::GetAllProperties()
{
    ImageMetadata::PropertyMapPtr result = std::make_shared<ImageMetadata::PropertyMap>();
    std::string value;
    auto rwKeys = ExifMetadatFormatter::GetRWKeys();
    for (const auto& key : rwKeys) {
        if (GetValue(key, value) == SUCCESS) {
            result->insert(std::make_pair(key, value));
        }
    }
    auto roKeys = ExifMetadatFormatter::GetROKeys();
    for (const auto& key : roKeys) {
        if (GetValue(key, value) == SUCCESS) {
            result->insert(std::make_pair(key, value));
        }
    }
    IMAGE_LOGD("Get record arguments success.");
    return result;
}

const ImageMetadata::PropertyMapPtr ExifMetadata::GetExifAllProperties()
{
    ImageMetadata::PropertyMapPtr result = std::make_shared<ImageMetadata::PropertyMap>();
    std::string value;
    auto exifMetadataMap = GetExifMetadataMap();
    for (const auto& [key, type] : exifMetadataMap) {
        if (GetValue(key, value) == SUCCESS) {
            result->insert(std::make_pair(key, value));
        }
    }
    return result;
}

const ImageMetadata::PropertyMapPtr ExifMetadata::GetMakerNoteAllProperties()
{
    ImageMetadata::PropertyMapPtr result = std::make_shared<ImageMetadata::PropertyMap>();
    std::string value;
    auto hwMetadataMap = GetHwMetadataMap();
    for (const auto& [key, type] : hwMetadataMap) {
        if (GetValue(key, value) == SUCCESS) {
            result->insert(std::make_pair(key, value));
        }
    }
    return result;
}

std::shared_ptr<ImageMetadata> ExifMetadata::CloneMetadata()
{
    return Clone();
}

int ExifMetadata::HandleMakerNote(std::string &value) const
{
    value.clear();
    std::vector<char> tagValueChar(TAG_VALUE_SIZE, 0);
    ExifMnoteData *md = exif_data_get_mnote_data(exifData_);
    bool cond = false;
    CHECK_DEBUG_PRINT_LOG(md == nullptr, "Exif data mnote data md is a nullptr.");
    if (!is_huawei_md(md)) {
        return GetUserMakerNote(value);
    }
    MnoteHuaweiEntryCount *ec = nullptr;
    mnote_huawei_get_entry_count(reinterpret_cast<ExifMnoteDataHuawei *>(md), &ec);
    cond = ec == nullptr;
    CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_DECODE_EXIF_UNSUPPORT);

    for (unsigned int i = 0; i < ec->size; i++) {
        MnoteHuaweiEntry *entry = ec->entries[i];
        if (entry == nullptr) {
            continue;
        }
        const char *mnoteKey = mnote_huawei_tag_get_name(entry->tag);
        if (mnoteKey == nullptr) {
            continue;
        }
        if (HW_SPECIAL_KEYS.find(mnoteKey) != HW_SPECIAL_KEYS.end()) {
            continue;
        }
        mnote_huawei_entry_get_value(entry, tagValueChar.data(), tagValueChar.size());
        value += std::string(mnoteKey) + ":" + tagValueChar.data() + ",";
    }

    // Check if the last character of value is a comma and remove it
    if (value.length() > 1 && value[value.length() - 1] == ',') {
        value = value.substr(0, value.length() - 1);
    }
    mnote_huawei_free_entry_count(ec);

    return SUCCESS;
}

int ExifMetadata::HandleHwMnote(const std::string &key, std::string &value) const
{
    value = DEFAULT_EXIF_VALUE;
    char tagValueChar[TAG_VALUE_SIZE] = {0};
    if (key == HW_FOCUS_MODE_EXIF) {
        auto entry = exif_data_get_entry_ext(exifData_, EXIF_TAG_MAKER_NOTE);
        if (entry == nullptr) {
            // Keep the historical observable result: an empty value plus the unsupported error code.
            value.clear();
            IMAGE_LOGE("Exif entry is nullptr for key: %{public}s", key.c_str());
            return ERR_IMAGE_DECODE_EXIF_UNSUPPORT;
        }
        exif_entry_get_value(entry, tagValueChar, sizeof(tagValueChar));
        value = tagValueChar;
        bool cond = value.empty();
        CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_DECODE_EXIF_UNSUPPORT);
        return SUCCESS;
    }
    ExifMnoteData *md = exif_data_get_mnote_data(exifData_);
    bool cond = false;
    cond = md == nullptr;
    CHECK_DEBUG_RETURN_RET_LOG(cond, SUCCESS, "Exif data mnote data md is nullptr");
    cond = !is_huawei_md(md);
    CHECK_ERROR_RETURN_RET_LOG(cond, SUCCESS, "Exif data returned null for key: %{public}s", key.c_str());
    MnoteHuaweiEntryCount *ec = nullptr;
    mnote_huawei_get_entry_count(reinterpret_cast<ExifMnoteDataHuawei *>(md), &ec);
    cond = ec == nullptr;
    CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_DECODE_EXIF_UNSUPPORT);
    for (unsigned int i = 0; i < ec->size; i++) {
        MnoteHuaweiEntry *entry = ec->entries[i];
        if (entry == nullptr) {
            continue;
        }
        const char *entryName = mnote_huawei_tag_get_name(entry->tag);
        if (entryName == nullptr) {
            continue;
        }
        if (key == entryName) {
            mnote_huawei_entry_get_value(entry, tagValueChar, sizeof(tagValueChar));
            value = tagValueChar;
            break;
        }
    }
    mnote_huawei_free_entry_count(ec);
    return SUCCESS;
}

ExifData *ExifMetadata::GetExifData()
{
    return exifData_;
}

bool ExifMetadata::CreateExifdata()
{
    if (exifData_ != nullptr) {
        exif_data_unref(exifData_);
        exifData_ = nullptr;
        exifData_ = exif_data_new();
        CHECK_ERROR_RETURN_RET_LOG(exifData_ == nullptr, false, "Failed to recreate exif data after unref.");

        // Set the image options
        exif_data_set_option(exifData_, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
        exif_data_set_data_type(exifData_, EXIF_DATA_TYPE_COMPRESSED);
        exif_data_set_byte_order(exifData_, EXIF_BYTE_ORDER_INTEL);

        // Create the mandatory EXIF fields with default data
        exif_data_fix(exifData_);
        return true;
    }
    exifData_ = exif_data_new();
    bool cond = exifData_ == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Failed to create new exif data.");

    // Set the image options
    exif_data_set_option(exifData_, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
    exif_data_set_data_type(exifData_, EXIF_DATA_TYPE_COMPRESSED);
    exif_data_set_byte_order(exifData_, EXIF_BYTE_ORDER_INTEL);

    // Create the mandatory EXIF fields with default data
    exif_data_fix(exifData_);
    IMAGE_LOGD("New exif data created.");
    return true;
}

std::shared_ptr<ExifMetadata> ExifMetadata::Clone()
{
    ExifData *exifData = this->GetExifData();

    unsigned char *dataBlob = nullptr;
    uint32_t size = 0;
    TiffParser::Encode(&dataBlob, size, exifData);
    CHECK_ERROR_RETURN_RET(dataBlob == nullptr, nullptr);

    if (size > MAX_EXIFMETADATA_MAX_SIZE) {
        IMAGE_LOGE("Failed to clone, the size of exif metadata exceeds the maximum limit %{public}llu.",
            static_cast<unsigned long long>(MAX_EXIFMETADATA_MAX_SIZE));
        return nullptr;
    }
    ExifData *newExifData = nullptr;
    TiffParser::Decode(dataBlob, size, &newExifData);
    bool cond = newExifData == nullptr;
    CHECK_ERROR_RETURN_RET(cond, nullptr);
    std::shared_ptr<ExifMetadata> exifDataPtr = std::make_shared<ExifMetadata>(newExifData);
    if (dataBlob != nullptr) {
        free(dataBlob);
        dataBlob = nullptr;
    }
    return exifDataPtr;
}

bool ExifMetadata::GetDataSize(uint32_t &size, bool withThumbnail, bool isJpeg)
{
    CHECK_ERROR_RETURN_RET_LOG(exifData_ == nullptr, false, "%{public}s: exifData_ is nullptr", __func__);

    ScopeRestorer<unsigned char *> thumbDataRestorer(exifData_->data);
    ScopeRestorer<unsigned int> thumbSizeRestorer(exifData_->size);

    // remove thumbnail data temporarily
    if (!withThumbnail) {
        thumbDataRestorer.SetValue(nullptr);
        thumbSizeRestorer.SetValue(0);
    }

    unsigned char *dataBlob = nullptr;
    uint32_t dataSize = 0;
    if (isJpeg) {
        TiffParser::EncodeJpegExif(&dataBlob, dataSize, exifData_);
    } else {
        TiffParser::Encode(&dataBlob, dataSize, exifData_);
    }

    CHECK_ERROR_RETURN_RET_LOG(dataBlob == nullptr, false, "%{public}s: TiffParser encode failed", __func__);
    size = dataSize;

    // release encoded data blob
    if (dataBlob != nullptr) {
        free(dataBlob);
        dataBlob = nullptr;
    }

    IMAGE_LOGD("%{public}s: exif data size: %{public}u", __func__, size);
    return true;
}

bool ExifMetadata::HasThumbnail()
{
    CHECK_ERROR_RETURN_RET_LOG(exifData_ == nullptr, false, "%{public}s: exifData_ is nullptr", __func__);
    return exifData_->data != nullptr && exifData_->size != 0;
}

bool ExifMetadata::GetThumbnail(uint8_t *&data, uint32_t &size)
{
    CHECK_ERROR_RETURN_RET_LOG(exifData_ == nullptr, false, "%{public}s: exifData_ is nullptr", __func__);
    data = reinterpret_cast<uint8_t *>(exifData_->data);
    size = static_cast<uint32_t>(exifData_->size);
    IMAGE_LOGD("%{public}s: size: %{public}u", __func__, size);
    CHECK_ERROR_RETURN_RET(data == nullptr || size == 0, false);
    return true;
}

bool ExifMetadata::SetThumbnail(uint8_t *data, const uint32_t &size)
{
    CHECK_ERROR_RETURN_RET_LOG(exifData_ == nullptr, false, "%{public}s: exifData_ is nullptr", __func__);
    CHECK_ERROR_RETURN_RET_LOG(data == nullptr || size == 0, false, "%{public}s: data or size is invalid", __func__);

    // Free old thumbnail memory if it exists
    CHECK_ERROR_RETURN_RET_LOG(!DropThumbnail(), false, "%{public}s: Drop thumbnail failed", __func__);
    // Allocate a new memory for thumbnail.
    ExifMem *mem = exif_data_get_priv_mem(exifData_);
    CHECK_ERROR_RETURN_RET_LOG(mem == nullptr, false, "%{public}s: GetExif mem allocator failed", __func__);
    exifData_->data = static_cast<unsigned char *>(exif_mem_alloc(mem, size));
    CHECK_ERROR_RETURN_RET_LOG(exifData_->data == nullptr, false,
        "%{public}s: exif_mem_alloc failed, size: %{public}u", __func__, size);

    if (memcpy_s(exifData_->data, size, data, size) != EOK) {
        IMAGE_LOGE("%{public}s: memcpy_s failed", __func__);
        exif_mem_free(mem, exifData_->data);
        exifData_->data = nullptr;
        exifData_->size = 0;
        return false;
    }
    exifData_->size = size;
    IMAGE_LOGI("%{public}s success! size: %{public}u", __func__, size);
    return true;
}

bool ExifMetadata::DropThumbnail()
{
    bool cond = exifData_ == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s: exifData_ is nullptr", __func__);
    CHECK_DEBUG_RETURN_RET_LOG(!HasThumbnail(), true, "%{public}s: No thumbnail to drop", __func__);
    ExifMem *mem = exif_data_get_priv_mem(exifData_);
    CHECK_ERROR_RETURN_RET_LOG(mem == nullptr, false, "%{public}s: GetExif mem allocator failed", __func__);
    exif_mem_free(mem, exifData_->data);
    exifData_->data = nullptr;
    exifData_->size = 0;
    IMAGE_LOGD("%{public}s: Drop thumbnail success", __func__);
    return true;
}

static ExifContent *GetIfdContent(ExifData *exifData, ExifIfd ifd)
{
    // exif_ifd_from_name returns EXIF_IFD_COUNT for an unknown name, which is one past the ifd array,
    // so the index must be validated before it is used to address exifData->ifd.
    const int ifdIndex = static_cast<int>(ifd);
    if (exifData == nullptr || ifdIndex < 0 || ifdIndex >= static_cast<int>(EXIF_IFD_COUNT)) {
        return nullptr;
    }
    return exifData->ifd[ifdIndex];
}

static bool IsEntryAddedToContent(const ExifContent *content, const ExifEntry *entry)
{
    if (content == nullptr || entry == nullptr || content->entries == nullptr) {
        return false;
    }
    for (unsigned int i = 0; i < content->count; i++) {
        if (content->entries[i] == entry) {
            return true;
        }
    }
    return false;
}

static ExifEntry *CreateUndefinedEntryWithMem(ExifContent *content, const ExifTag &tag, const size_t valueLen)
{
    // Create a memory allocator to manage this ExifEntry
    ExifMem *exifMem = exif_mem_new_default();
    if (exifMem == nullptr) {
        IMAGE_LOGE("Failed to create memory allocator for ExifEntry.");
        return nullptr;
    }

    // Create a new ExifEntry using our allocator
    ExifEntry *entry = exif_entry_new_mem(exifMem);
    if (entry == nullptr) {
        IMAGE_LOGE("Failed to create new ExifEntry using memory allocator.");
        exif_mem_unref(exifMem);
        return nullptr;
    }

    // Allocate memory to use for holding the tag data
    void *buffer = exif_mem_alloc(exifMem, valueLen);
    if (buffer == nullptr) {
        IMAGE_LOGE("Failed to allocate memory for tag data.");
        exif_entry_unref(entry);
        exif_mem_unref(exifMem);
        return nullptr;
    }

    // Fill in the entry
    entry->data = static_cast<unsigned char *>(buffer);
    entry->size = valueLen;
    entry->tag = tag;
    entry->components = valueLen;
    entry->format = EXIF_FORMAT_UNDEFINED;

    // Attach the ExifEntry to an IFD
    exif_content_add_entry(content, entry);

    // The ExifMem is owned by the ExifEntry now
    exif_mem_unref(exifMem);
    if (!IsEntryAddedToContent(content, entry)) {
        // The content did not take a reference, drop the creator reference and fail,
        // otherwise the returned entry would be a dangling pointer.
        exif_entry_unref(entry);
        IMAGE_LOGE("Failed to add the recreated ExifEntry to the IFD.");
        return nullptr;
    }
    // The ExifEntry is now owned by the content
    exif_entry_unref(entry);
    return entry;
}

ExifEntry *ExifMetadata::CreateEntry(const std::string &key, const ExifTag &tag, const size_t valueLen)
{
    ExifEntry *entry = exif_entry_new();
    bool cond = false;
    cond = entry == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "Failed to create new ExifEntry.");
    entry->tag = tag; // tag must be set before calling exif_content_add_entry
    auto ifdindex = exif_ifd_from_name(key.c_str());
    ExifContent *content = GetIfdContent(exifData_, ifdindex);
    if (content == nullptr) {
        // Nothing took a reference on the entry, drop the creator reference to avoid a leak.
        exif_entry_unref(entry);
        IMAGE_LOGE("Failed to get the IFD content for key: %{public}s", key.c_str());
        return nullptr;
    }
    exif_content_add_entry(content, entry);
    if (!IsEntryAddedToContent(content, entry)) {
        // The content did not take a reference, drop the creator reference and fail,
        // otherwise the following access would be a use after free.
        exif_entry_unref(entry);
        IMAGE_LOGE("Failed to add ExifEntry to the IFD.");
        return nullptr;
    }
    // The entry is now owned by the content, release the reference held by the creator.
    exif_entry_unref(entry);
    exif_entry_initialize(entry, tag);

    if (entry->format == EXIF_FORMAT_UNDEFINED && entry->size != valueLen) {
        exif_content_remove_entry(content, entry);
        entry = CreateUndefinedEntryWithMem(content, tag, valueLen);
        if (entry == nullptr) {
            return nullptr;
        }
    }
    return entry;
}

MnoteHuaweiEntry *ExifMetadata::CreateHwEntry(const std::string &key)
{
    ExifMnoteData *md = exif_data_get_mnote_data (exifData_);
    bool cond = false;
    cond = !is_huawei_md(md);
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "Failed to create MnoteHuaweiEntry is not Huawei MakeNote.");

    ExifByteOrder order = exif_mnote_data_huawei_get_byte_order(md);
    MnoteHuaweiEntry* entry = mnote_huawei_entry_new(md);
    cond = !entry;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "Failed to create MnoteHuaweiEntry.");

    MnoteHuaweiTag tag = mnote_huawei_tag_from_name(key.c_str());
    mnote_huawei_entry_initialize(entry, tag, order);
    return entry;
}

void ExifMetadata::ReallocEntry(ExifEntry *ptrEntry, const size_t valueLen)
{
    // Create a memory allocator to manage this ExifEntry
    ExifMem *exifMem = exif_mem_new_default();
    bool cond = exifMem == nullptr;
    CHECK_ERROR_RETURN_LOG(cond, "Failed to create memory allocator for ExifEntry. Value length: %{public}zu",
                           valueLen);
    auto buf = exif_mem_realloc(exifMem, ptrEntry->data, valueLen);
    if (buf != nullptr) {
        ptrEntry->data = static_cast<unsigned char *>(buf);
        ptrEntry->size = exif_format_get_size(ptrEntry->format) * valueLen;
        ptrEntry->components = exif_format_get_size(ptrEntry->format) * valueLen;
    } else {
        IMAGE_LOGE("Failed to reallocate memory for ExifEntry. Requested size: %{public}zu", valueLen);
    }
    exif_mem_unref(exifMem);
}

ExifEntry *ExifMetadata::GetEntry(const std::string &key, const size_t valueLen)
{
    IMAGE_LOGD("GetEntry key is %{public}s.", key.c_str());
    ExifTag tag = exif_tag_from_name(key.c_str());
    ExifEntry *entry = nullptr;
    if (tag == 0x0001 || tag == 0x0002) {
        ExifIfd ifd = exif_ifd_from_name(key.c_str());
        ExifContent *content = GetIfdContent(exifData_, ifd);
        if (content != nullptr) {
            entry = exif_content_get_entry(content, tag);
        } else {
            IMAGE_LOGE("Failed to get the IFD content for key: %{public}s", key.c_str());
        }
    } else {
        entry = exif_data_get_entry(exifData_, tag);
    }

    if (entry == nullptr) {
        IMAGE_LOGD("GetEntry entry is nullptr and try to create entry.");
        entry = CreateEntry(key, tag, valueLen);
    }

    bool cond = entry == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "GetEntry entry is nullptr fail.");

    if ((entry->format == EXIF_FORMAT_UNDEFINED || entry->format == EXIF_FORMAT_ASCII) &&
        (entry->size != static_cast<unsigned int>(valueLen))) {
        ReallocEntry(entry, valueLen);
    }
    return entry;
}

ExifEntry *ExifMetadata::GetEntry(const std::string &key) const
{
    IMAGE_LOGD("GetEntry by key is %{public}s.", key.c_str());
    ExifTag tag = exif_tag_from_name(key.c_str());
    ExifEntry *entry = nullptr;
    if (tag == 0x0001 || tag == 0x0002) {
        ExifIfd ifd = exif_ifd_from_name(key.c_str());
        ExifContent *content = GetIfdContent(exifData_, ifd);
        if (content != nullptr) {
            entry = exif_content_get_entry(content, tag);
        } else {
            IMAGE_LOGE("Failed to get the IFD content for key: %{public}s", key.c_str());
        }
    } else {
        entry = exif_data_get_entry(exifData_, tag);
    }
    return entry;
}

bool ExifMetadata::SetShort(ExifEntry *ptrEntry, const ExifByteOrder &order, const std::string &value)
{
    std::istringstream is(value);
    unsigned long icount = 0;
    ExifShort tmp;
    bool cond = false;
    while (!is.eof() && ptrEntry->components > icount) {
        is >> tmp;
        cond = is.fail();
        CHECK_ERROR_RETURN_RET_LOG(cond, false,
                                   "Failed to read ExifShort from string. Current count: %{public}lu", icount);
        exif_set_short(ptrEntry->data + icount * exif_format_get_size(ptrEntry->format), order, tmp);
        icount++;
    }
    return true;
}

bool ExifMetadata::SetLong(ExifEntry *ptrEntry, const ExifByteOrder &order, const std::string &value)
{
    std::istringstream is(value);
    unsigned long icount = 0;
    ExifLong tmp;
    bool cond = false;
    while (!is.eof() && ptrEntry->components > icount) {
        is >> tmp;
        cond = is.fail();
        CHECK_ERROR_RETURN_RET_LOG(cond, false,
                                   "Failed to read ExifLong from string. Current count: %{public}lu", icount);
        exif_set_long(ptrEntry->data + icount * exif_format_get_size(ptrEntry->format), order, tmp);
        icount++;
    }
    return true;
}

bool ExifMetadata::SetSShort(ExifEntry *ptrEntry, const ExifByteOrder &order, const std::string &value)
{
    std::istringstream is(value);
    unsigned long icount = 0;
    ExifSShort tmp;
    bool cond = false;
    while (!is.eof() && ptrEntry->components > icount) {
        is >> tmp;
        cond = is.fail();
        CHECK_ERROR_RETURN_RET_LOG(cond, false,
                                   "Failed to read ExifSShort from string. Current count: %{public}lu", icount);
        exif_set_sshort(ptrEntry->data + icount * exif_format_get_size(ptrEntry->format), order, tmp);
        icount++;
    }
    return true;
}

bool ExifMetadata::SetSLong(ExifEntry *ptrEntry, const ExifByteOrder &order, const std::string &value)
{
    std::istringstream is(value);
    unsigned long icount = 0;
    ExifSLong tmp;
    bool cond = false;
    while (!is.eof() && ptrEntry->components > icount) {
        is >> tmp;
        cond = is.fail();
        CHECK_ERROR_RETURN_RET_LOG(cond, false,
                                   "Failed to read ExifSLong from string. Current count: %{public}lu", icount);
        exif_set_slong(ptrEntry->data + icount * exif_format_get_size(ptrEntry->format), order, tmp);
        icount++;
    }
    return true;
}

bool ExifMetadata::SetRational(ExifEntry *ptrEntry, const ExifByteOrder &order, const std::string &value)
{
    std::istringstream is(value);
    unsigned long icount = 0;
    ExifRational rat;
    bool cond = false;
    while (!is.eof() && ptrEntry->components > icount) {
        is >> rat;
        cond = is.fail();
        CHECK_ERROR_RETURN_RET_LOG(cond, false,
                                   "Failed to read ExifRational from string. Current count: %{public}lu", icount);
        unsigned long formatSize = exif_format_get_size(ptrEntry->format);
        unsigned long offset = icount * formatSize;
        CHECK_ERROR_RETURN_RET(offset + formatSize > ptrEntry->size, false);
        exif_set_rational(ptrEntry->data + offset, order, rat);
        icount++;
    }
    return true;
}

bool ExifMetadata::SetSRational(ExifEntry *ptrEntry, const ExifByteOrder &order, const std::string &value)
{
    std::istringstream is(value);
    unsigned long icount = 0;
    ExifSRational rat;
    bool cond = false;
    while (!is.eof() && ptrEntry->components > icount) {
        is >> rat;
        cond = is.fail();
        CHECK_ERROR_RETURN_RET_LOG(cond, false,
                                   "Failed to read ExifSRational from string. Current count: %{public}lu", icount);
        unsigned long offset = icount * exif_format_get_size(ptrEntry->format);
        exif_set_srational(ptrEntry->data + offset, order, rat);
        icount++;
    }
    return true;
}

bool ExifMetadata::SetByte(ExifEntry *ptrEntry, const std::string &value)
{
    std::string result = std::accumulate(value.begin(), value.end(), std::string(), [](std::string res, char a) {
        if (a != ' ') {
            return res += a;
        }
        return res;
    });
    const char *p = result.c_str();
    int valueLen = static_cast<int>(result.length());
    for (int i = 0; i < valueLen && i < static_cast<int>(ptrEntry->size); i++) {
        *(ptrEntry->data + i) = p[i] - '0';
    }
    return true;
}

bool ExifMetadata::SetMem(ExifEntry *ptrEntry, const std::string &value, const size_t valueLen)
{
    if (UndefinedByte.find(ptrEntry->tag) != UndefinedByte.end()) {
        return SetByte(ptrEntry, value);
    }
    bool invalidEntry = ptrEntry->data == nullptr || ptrEntry->size < valueLen;
    CHECK_ERROR_RETURN_RET_LOG(invalidEntry, false,
        "Failed to copy memory for ExifEntry. Entry data is nullptr or entry size is too small. "
        "Requested size: %{public}zu, entry size: %{public}zu", valueLen, static_cast<size_t>(ptrEntry->size));
    bool copyFailed = memcpy_s((ptrEntry)->data, ptrEntry->size, value.c_str(), valueLen) != 0;
    CHECK_ERROR_RETURN_RET_LOG(copyFailed, false,
        "Failed to copy memory for ExifEntry. Requested size: %{public}zu", valueLen);
    return true;
}

bool ExifMetadata::SetValue(const std::string &key, const std::string &value)
{
    bool cond = exifData_ == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Exif data is null. Cannot set value for key: %{public}s", key.c_str());
    CHECK_ERROR_RETURN_RET_LOG(value.empty(), false, "Set empty value.");
    auto result = ExifMetadatFormatter::Format(key, value, isSystemApi_);
    bool formatFailed = result.first;
    CHECK_ERROR_RETURN_RET_LOG(formatFailed, false, "Failed to validate and convert value for key: %{public}s",
        key.c_str());

    if ((key.size() > KEY_SIZE && key.substr(0, KEY_SIZE) == "Hw") ||
        IsSpecialHwKey(key)) {
        IMAGE_LOGD("Set HwMoteValue %{public}s", value.c_str());
        return SetHwMoteValue(key, result.second);
    }
    if (key == MAKER_NOTE_TAG) {
        IMAGE_LOGD("Set MakerNote %{public}s", value.c_str());
        return SetMakerNoteValue(value);
    }

    return SetCommonValue(key, result.second);
}

bool ExifMetadata::SetMakerNoteValue(const std::string &value)
{
    bool cond = exifData_ == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "exifData_ is nullptr");
    cond = value.length() >= MAX_TAG_VALUE_SIZE_FOR_STR;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "value length is too long. length: %{public}zu", value.length());
    //clear all makernote data.
    ExifEntry *entry = nullptr;
    do {
        entry = exif_data_get_entry(exifData_, EXIF_TAG_MAKER_NOTE);
        if (entry != nullptr) {
            exif_content_remove_entry(entry->parent, entry);
        }
    } while (entry != nullptr);

    auto md = exif_data_get_mnote_data(exifData_);
    if (md != nullptr) {
        exif_mnote_data_unref(md);
        exif_data_set_priv_md(exifData_, nullptr);
    }

    size_t valueLen = value.length();
    entry = CreateEntry(MAKER_NOTE_TAG, EXIF_TAG_MAKER_NOTE, valueLen);
    cond = entry == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Create entry is nullptr");
    bool copyFailed = memcpy_s(entry->data, entry->size, value.c_str(), valueLen) != 0;
    CHECK_ERROR_RETURN_RET_LOG(copyFailed, false,
        "Failed to copy memory for ExifEntry. Requested size: %{public}zu", valueLen);

    bool isHwHead = entry->size > INIT_HW_DATA_HEAD_LENGTH &&
                        memcmp(entry->data, INIT_HW_DATA + EXIF_HEAD_SIZE, INIT_HW_DATA_HEAD_LENGTH) == 0;
    if (isHwHead) {
        uint32_t tempSize = EXIF_HEAD_SIZE + entry->size;
        std::vector<unsigned char> tempData(tempSize, 0);
        cond = memcpy_s(tempData.data() + EXIF_HEAD_SIZE, tempSize - EXIF_HEAD_SIZE, entry->data, entry->size) != EOK;
        CHECK_ERROR_RETURN_RET_LOG(cond, false, "memcpy is failed");
        auto mem = exif_data_get_priv_mem(exifData_);
        auto hwMd = exif_mnote_data_huawei_new(mem);
        if (hwMd != nullptr) {
            exif_data_set_priv_md(exifData_, hwMd);
            exif_mnote_data_set_offset(hwMd, 0);
            exif_mnote_data_load(hwMd, tempData.data(), tempSize);
            IMAGE_LOGD("value is hw makernote data. load finished! res:%{public}d", is_huawei_md(hwMd));
        }
    }
    return true;
}

bool ExifMetadata::GetContentIdentifier(std::string &uuid)
{
    uuid.clear();
    bool cond = (exifData_ == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "exifData_ is null");
    ExifEntry *entry = exif_data_get_entry(exifData_, EXIF_TAG_MAKER_NOTE);
    cond = (entry == nullptr || entry->data == nullptr || entry->size == 0);
    CHECK_DEBUG_RETURN_RET_LOG(cond, false, "no makernote entry");

    bool littleEndian = true;
    std::vector<AppleMnoteEntry> entries;
    if (!ParseAppleMnote(entry->data, entry->size, littleEndian, entries)) {
        IMAGE_LOGD("makernote is not a valid apple mnote");
        return false;
    }
    for (const auto &item : entries) {
        if (item.tag != APPLE_TAG_CONTENT_IDENTIFIER) {
            continue;
        }
        // Apple writes the content identifier as an ASCII string. A malformed or tampered
        // makernote may store tag 0x0011 in a numeric format (LONG/BYTE/...); its raw bytes
        // must not be returned to callers as the identifier, so skip such entries and keep
        // looking, treating the image as having no content identifier.
        if (item.format != EXIF_FORMAT_ASCII) {
            IMAGE_LOGD("content identifier tag is not ascii format: %{public}u",
                static_cast<uint32_t>(item.format));
            continue;
        }
        size_t length = item.value.size();
        while (length > 0 && item.value[length - 1] == '\0') {
            length--;
        }
        uuid.assign(reinterpret_cast<const char *>(item.value.data()), length);
        return true;
    }
    return false;
}

bool ExifMetadata::SetContentIdentifier(const std::string &uuid)
{
    bool cond = (exifData_ == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "exifData_ is null");
    cond = (uuid.empty() || uuid.length() + TERMINATOR_SIZE >= MAX_TAG_VALUE_SIZE_FOR_STR);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "content identifier invalid, length: %{public}zu", uuid.length());

    std::vector<AppleMnoteEntry> entries;
    // Apple devices write their maker note in big-endian (MM); when rebuilding an existing
    // mnote the parsed byte order takes precedence below.
    bool littleEndian = false;
    ExifEntry *entry = exif_data_get_entry(exifData_, EXIF_TAG_MAKER_NOTE);
    if (entry != nullptr && entry->data != nullptr && entry->size > 0) {
        bool isAppleMnote = entry->size >= APPLE_MNOTE_HEADER_SIZE &&
            memcmp(entry->data, APPLE_MNOTE_HEADER, APPLE_MNOTE_HEADER_SIZE) == 0;
        if (!isAppleMnote) {
            // The vendor identifier is not Apple iOS: none of the vendor layout can be reused, so
            // keep the note empty here; SetMakerNoteValue below clears the old entry and the note
            // is rebuilt from scratch in the Apple layout with only the content identifier.
            // Side effect (by design): the whole vendor maker note is dropped, not merged. For
            // Huawei captures this discards the HUAWEI mnote (Xmage and other capability flags
            // written by SetHwMoteValue); vendor fields are NOT preserved. If a caller ever needs
            // both, store the identifier somewhere else (e.g. XMP) instead of extending this path.
            IMAGE_LOGI("existing makernote is not apple, drop it and rebuild, size: %{public}u",
                static_cast<uint32_t>(entry->size));
        } else if (!ParseAppleMnote(entry->data, entry->size, littleEndian, entries)) {
            IMAGE_LOGE("existing apple makernote is invalid, cannot merge content identifier");
            return false;
        } else {
            entries.erase(std::remove_if(entries.begin(), entries.end(),
                [](const AppleMnoteEntry &item) { return item.tag == APPLE_TAG_CONTENT_IDENTIFIER; }),
                entries.end());
        }
    }

    AppleMnoteEntry contentId;
    contentId.tag = APPLE_TAG_CONTENT_IDENTIFIER;
    contentId.format = EXIF_FORMAT_ASCII;
    contentId.count = uuid.length() + TERMINATOR_SIZE;
    contentId.value.reserve(contentId.count);
    contentId.value.insert(contentId.value.end(), uuid.begin(), uuid.end());
    contentId.value.push_back('\0');
    entries.push_back(std::move(contentId));
    // TIFF requires IFD entries sorted by tag ascending
    std::stable_sort(entries.begin(), entries.end(),
        [](const AppleMnoteEntry &left, const AppleMnoteEntry &right) { return left.tag < right.tag; });

    std::vector<uint8_t> mnote;
    BuildAppleMnote(entries, littleEndian, mnote);
    cond = (mnote.size() >= MAX_TAG_VALUE_SIZE_FOR_STR);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "mnote too large: %{public}zu", mnote.size());
    std::string mnoteBlob(reinterpret_cast<const char *>(mnote.data()), mnote.size());
    return SetMakerNoteValue(mnoteBlob);
}

bool ExifMetadata::SetHwMoteValue(const std::string &key, const std::string &value)
{
    bool isNewMaker = false;
    if (key == HW_FOCUS_MODE_EXIF) {
        auto entry = exif_data_get_entry_ext(exifData_, EXIF_TAG_MAKER_NOTE);
        if (entry == nullptr) {
            entry = CreateEntry(key, EXIF_TAG_MAKER_NOTE, value.size() + 1);
        }
        if (entry != nullptr) {
            if ((entry->format == EXIF_FORMAT_UNDEFINED || entry->format == EXIF_FORMAT_ASCII) &&
            (entry->size != static_cast<unsigned int>(value.size() + 1))) {
                ReallocEntry(entry, value.size() + 1);
            }
            SetMem(entry, value, value.size() + 1);
        }
    }
    ExifMnoteData *md = GetHwMnoteData(isNewMaker);
    bool cond = false;
    cond = !is_huawei_md(md);
    CHECK_DEBUG_RETURN_RET_LOG(cond, false, "Makernote is not huawei makernote.");

    MnoteHuaweiTag hwTag = mnote_huawei_tag_from_name(key.c_str());
    cond = hwTag == MNOTE_HUAWEI_INFO;
    CHECK_DEBUG_RETURN_RET_LOG(cond, false, "The key: %{public}s is unknow hwTag", key.c_str());

    auto *entry = exif_mnote_data_huawei_get_entry_by_tag(reinterpret_cast<ExifMnoteDataHuawei *>(md), hwTag);
    if (!entry) {
        entry = CreateHwEntry(key);
        cond = !entry;
        CHECK_ERROR_RETURN_RET(cond, false);
        auto ret = exif_mnote_data_add_entry(md, entry);
        if (ret) {
            mnote_huawei_entry_free(entry);
            IMAGE_LOGE("Add new hw entry failed.");
            return false;
        }

        mnote_huawei_entry_free_contour(entry);
        entry = exif_mnote_data_huawei_get_entry_by_tag(reinterpret_cast<ExifMnoteDataHuawei *>(md), hwTag);
    }

    const char *data = value.c_str();
    bool valueTooLong = value.length() > static_cast<size_t>(std::numeric_limits<int>::max());
    CHECK_ERROR_RETURN_RET_LOG(valueTooLong, false, "Value length invalid. length = %{public}d",
        static_cast<int>(value.length()));
    int dataLen = static_cast<int>(value.length());
    int ret = mnote_huawei_entry_set_value(entry, data, dataLen);
    if (ret == 0 && isNewMaker && hwTag != MNOTE_HUAWEI_CAPTURE_MODE) {
        IMAGE_LOGD("Remve default initialized hw entry.");
        RemoveEntry(HW_CAPTURE_MODE);
    }
    return ret == 0 ? true : false;
}

ExifMnoteData* ExifMetadata::GetHwMnoteData(bool &isNewMaker)
{
    bool cond = false;
    cond = exifData_ == nullptr;
    CHECK_ERROR_RETURN_RET(cond, nullptr);
    ExifMnoteData *md = exif_data_get_mnote_data(exifData_);
    if (md != nullptr) {
        return md;
    }
    IMAGE_LOGD("Makenote not exist & ready to init makernote with hw entry.");
    ExifMem *mem = exif_data_get_priv_mem(exifData_);
    cond = mem == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "GetHwMnoteData exif data with no ExifMem.");
    md = exif_mnote_data_huawei_new(mem);
    cond = md == nullptr || md->methods.load == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "GetHwMnoteData new mnote hw data failed.");
    exif_data_set_priv_md(exifData_, (ExifMnoteData *)md);
    unsigned long hwsize = sizeof(INIT_HW_DATA) / sizeof(INIT_HW_DATA[0]);
    md->methods.load(md, INIT_HW_DATA, hwsize);
    auto makernote = CreateEntry(MAKER_NOTE_TAG, EXIF_TAG_MAKER_NOTE, hwsize);
    cond = makernote == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "GetHwMnoteData create maker note failed.");
    cond = memcpy_s(makernote->data, hwsize - EXIF_HEAD_SIZE, INIT_HW_DATA + EXIF_HEAD_SIZE,
                    hwsize - EXIF_HEAD_SIZE) != 0;
    CHECK_ERROR_PRINT_LOG(cond, "Failed to copy memory for ExifEntry. Requested size: %{public}lu", hwsize);
    isNewMaker = true;
    return md;
}

bool ExifMetadata::SetBlobValue(const MetadataValue &properties)
{
    std::string key = properties.key;
    const std::vector<uint8_t>& blobData = properties.bufferValue;
    size_t blobSize = blobData.size();
    ExifEntry* entry = GetEntry(key, blobSize);
    bool cond = entry == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Failed to get/create entry for key: %{public}s", key.c_str());

    cond = entry->parent == nullptr || entry->parent->parent == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Invalid EXIF hierarchy for key: %{public}s", key.c_str());
    CHECK_ERROR_RETURN_RET_LOG(entry->format != EXIF_FORMAT_UNDEFINED, false,
        "Unsupported format for blob data, key: %{public}s (format: %{public}d)", key.c_str(), entry->format);
    CHECK_ERROR_RETURN_RET_LOG(blobSize == 0 || blobSize > MAX_TAG_VALUE_SIZE_FOR_STR, false,
        "Set invalid blob for key: %{public}s", key.c_str());
    if (entry->data != nullptr) {
        free(entry->data);
        entry->data = nullptr;
    }
    entry->data = reinterpret_cast<unsigned char*>(malloc(blobSize));
    cond = entry->data == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Memory allocation failed for blob data. Size: %zu", blobSize);
    cond = memcpy_s(entry->data, blobSize, blobData.data(), blobSize);
    CHECK_ERROR_RETURN_RET_LOG(cond != EOK, false, "Memory copy failed data.");
    entry->size = static_cast<uint32_t>(blobSize);
    IMAGE_LOGD("Set blob data for key: %{public}s, size: %zu", key.c_str(), blobSize);
    return true;
}

bool ExifMetadata::SetCommonValue(const std::string &key, const std::string &value)
{
    size_t valueLen = value.length();
    ExifEntry *ptrEntry = GetEntry(key, valueLen);
    bool cond = ptrEntry == nullptr;
    CHECK_ERROR_RETURN_RET(cond, false);
    cond = ptrEntry->parent == nullptr;
    CHECK_ERROR_RETURN_RET(cond, false);
    ExifByteOrder order = exif_data_get_byte_order(ptrEntry->parent->parent);
    bool isSetSuccess = false;
    switch (ptrEntry->format) {
        case EXIF_FORMAT_SHORT:
            isSetSuccess = SetShort(ptrEntry, order, value);
            break;
        case EXIF_FORMAT_LONG:
            isSetSuccess = SetLong(ptrEntry, order, value);
            break;
        case EXIF_FORMAT_SSHORT:
            isSetSuccess = SetSShort(ptrEntry, order, value);
            break;
        case EXIF_FORMAT_SLONG:
            isSetSuccess = SetSLong(ptrEntry, order, value);
            break;
        case EXIF_FORMAT_RATIONAL:
            isSetSuccess = SetRational(ptrEntry, order, value);
            break;
        case EXIF_FORMAT_SRATIONAL:
            isSetSuccess = SetSRational(ptrEntry, order, value);
            break;
        case EXIF_FORMAT_BYTE:
            isSetSuccess = SetByte(ptrEntry, value);
            break;
        case EXIF_FORMAT_UNDEFINED:
        case EXIF_FORMAT_ASCII:
            isSetSuccess = SetMem(ptrEntry, value, valueLen);
            break;
        default:
            IMAGE_LOGE("Unsupported Exif format for key: %{public}s", key.c_str());
            break;
    }
    return isSetSuccess;
}

bool ExifMetadata::RemoveEntry(const std::string &key)
{
    bool isSuccess = false;
    bool cond = false;
    cond = !(exifData_ && ExifMetadatFormatter::IsModifyAllowed(key));
    CHECK_DEBUG_RETURN_RET_LOG(cond, isSuccess,
                               "RemoveEntry failed, can not remove entry for key: %{public}s", key.c_str());

    if ((key.size() > KEY_SIZE && key.substr(0, KEY_SIZE) == "Hw") ||
        IsSpecialHwKey(key)) {
        return RemoveHwEntry(key);
    }

    ExifEntry *entry = GetEntry(key);
    cond = !entry;
    CHECK_DEBUG_RETURN_RET_LOG(cond, isSuccess,
                               "RemoveEntry failed, can not find entry for key: %{public}s", key.c_str());

    IMAGE_LOGD("RemoveEntry for key: %{public}s", key.c_str());
    exif_content_remove_entry(entry->parent, entry);
    isSuccess = true;
    return isSuccess;
}

bool ExifMetadata::RemoveHwEntry(const std::string &key)
{
    ExifMnoteData *md = exif_data_get_mnote_data(exifData_);

    bool cond = false;
    cond = !is_huawei_md(md);
    CHECK_DEBUG_RETURN_RET_LOG(cond, false, "Exif makernote is not huawei makernote");

    MnoteHuaweiTag tag = mnote_huawei_tag_from_name(key.c_str());
    auto *entry = exif_mnote_data_huawei_get_entry_by_tag((ExifMnoteDataHuawei*) md, tag);
    cond = !entry;
    CHECK_ERROR_RETURN_RET_LOG(cond, false,
                               "Get entry by tag failed, there is no entry for key: %{public}s", key.c_str());

    exif_mnote_data_remove_entry(md, entry);
    return true;
}

bool ExifMetadata::IsSpecialHwKey(const std::string &key) const
{
    auto iter = HW_SPECIAL_KEYS.find(key);
    return (iter != HW_SPECIAL_KEYS.end());
}

void ExifMetadata::SetFilterAreaBaseOffsets(uint32_t ifd0Offset, uint32_t exifIfdOffset, uint32_t gpsIfdOffset)
{
    if (ifd0Offset == 0 && exifIfdOffset == 0 && gpsIfdOffset == 0) {
        filterAreaBaseOffsets_.clear();
        return;
    }
    // libexif orders the IFDs as 0, 1, Exif, GPS, Interoperability, so index by the enum instead of by the
    // order in which CR3 stores the blobs.
    filterAreaBaseOffsets_.assign(EXIF_IFD_COUNT, 0);
    filterAreaBaseOffsets_[EXIF_IFD_0] = ifd0Offset;
    // IFD1 (thumbnail) is stored in the same CMT1 blob as IFD0; Interoperability lives with the Exif IFD.
    filterAreaBaseOffsets_[EXIF_IFD_1] = ifd0Offset;
    filterAreaBaseOffsets_[EXIF_IFD_EXIF] = exifIfdOffset;
    filterAreaBaseOffsets_[EXIF_IFD_INTEROPERABILITY] = exifIfdOffset;
    filterAreaBaseOffsets_[EXIF_IFD_GPS] = gpsIfdOffset;
}

void ExifMetadata::GetFilterArea(const std::vector<std::string> &exifKeys,
                                 std::vector<std::pair<uint32_t, uint32_t>> &ranges)
{
    CHECK_DEBUG_RETURN_LOG(exifData_ == nullptr, "Exif data is null");
    auto size = exifKeys.size();
    for (unsigned long keySize = 0; keySize < size; keySize++) {
        ExifTag tag = exif_tag_from_name(exifKeys[keySize].c_str());
        FindRanges(tag, ranges);
    }
}

// If the tag is a rational or srational, we need to store the offset and size of the numerator
void ExifMetadata::FindRationalRanges(ExifContent *content,
    std::vector<std::pair<uint32_t, uint32_t>> &ranges, int index, uint32_t baseOffset)
{
    ExifEntry *entry = content->entries[index];
    CHECK_DEBUG_RETURN_LOG(entry == nullptr, "EXIF entry is null");
    unsigned long formatSize = exif_format_get_size(entry->format);
    // The entry must actually contain the declared number of components; otherwise a
    // malformed EXIF can drive an unbounded loop and unbounded range growth.
    unsigned long maxComponents = (formatSize > 0) ? entry->size / formatSize : 0;
    bool overflowLogged = false;
    for (unsigned long i = 0; i < entry->components && i < maxComponents; i++) {
        uint64_t absoluteOffset = static_cast<uint64_t>(baseOffset) +
            static_cast<uint64_t>(entry->offset) + static_cast<uint64_t>(formatSize) * i;
        if (absoluteOffset > UINT32_MAX) {
            if (!overflowLogged) {
                IMAGE_LOGE("%{public}s offset exceeds UINT32_MAX, skip remaining", __func__);
                overflowLogged = true;
            }
            continue;
        }
        ranges.emplace_back(static_cast<uint32_t>(absoluteOffset), NUMERATOR_SIZE);
    }
    return;
}

void ExifMetadata::FindRanges(const ExifTag &tag, std::vector<std::pair<uint32_t, uint32_t>> &ranges)
{
    bool hasRange = false;
    for (int ifd = 0; ifd < EXIF_IFD_COUNT && !hasRange; ++ifd) {
        ExifContent *content = exifData_->ifd[ifd];
        CHECK_DEBUG_RETURN_LOG(content == nullptr, "IFD content is null, ifd: %{public}d.", ifd);
        // Entry offsets are relative to the TIFF header of the blob they were parsed from. Most containers use
        // one blob (base 0 here, added later from tiffOffset_), CR3 uses one blob per IFD.
        uint32_t baseOffset = (static_cast<size_t>(ifd) < filterAreaBaseOffsets_.size()) ?
            filterAreaBaseOffsets_[static_cast<size_t>(ifd)] : 0;
        for (int i = 0; i < static_cast<int>(content->count) && !hasRange; ++i) {
            ExifEntry *entry = content->entries[i];
            if (entry == nullptr || entry->tag != tag) {
                continue;
            }
            if (entry->format == EXIF_FORMAT_RATIONAL || entry->format == EXIF_FORMAT_SRATIONAL) {
                FindRationalRanges(content, ranges, i, baseOffset);
                hasRange = true;
                continue;
            }
            uint64_t absoluteOffset = static_cast<uint64_t>(baseOffset) +
                static_cast<uint64_t>(entry->offset);
            if (absoluteOffset > UINT32_MAX || entry->size > UINT32_MAX) {
                IMAGE_LOGE("%{public}s range exceeds UINT32_MAX, skip", __func__);
                continue;
            }
            ranges.emplace_back(static_cast<uint32_t>(absoluteOffset), static_cast<uint32_t>(entry->size));
            hasRange = true;
        }
    }
}

bool ExifMetadata::Marshalling(Parcel &parcel) const
{
    CHECK_ERROR_RETURN_RET(exifData_ == nullptr, false);

    unsigned char *data = nullptr;
    unsigned int size = 0;
    exif_data_save_data(exifData_, &data, &size);
    // The buffer is allocated by libexif, so it must be released with free instead of delete[].
    std::unique_ptr<unsigned char, decltype(&free)> dataGuard(data, &free);
    bool cond = false;

    bool writeFailed = !parcel.WriteBool(data != nullptr && size != 0);
    CHECK_ERROR_RETURN_RET_LOG(writeFailed, false, "Failed to write exif data buffer existence value.");

    cond = size > MAX_EXIFMETADATA_MAX_SIZE;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "The size of exif metadata exceeds the maximum limit.");

    if (data != nullptr && size != 0) {
        CHECK_ERROR_RETURN_RET(!parcel.WriteUint32(static_cast<uint32_t>(size)), false);
        cond = !parcel.WriteUnpadBuffer(dataGuard.get(), size);
        CHECK_ERROR_RETURN_RET(cond, false);
        return true;
    }
    return false;
}

ExifMetadata *ExifMetadata::Unmarshalling(Parcel &parcel)
{
    PICTURE_ERR error;
    ExifMetadata* dstExifMetadata = ExifMetadata::Unmarshalling(parcel, error);
    if (dstExifMetadata == nullptr || error.errorCode != SUCCESS) {
        IMAGE_LOGE("unmarshalling failed errorCode:%{public}d, errorInfo:%{public}s",
            error.errorCode, error.errorInfo.c_str());
    }
    return dstExifMetadata;
}

ExifMetadata *ExifMetadata::Unmarshalling(Parcel &parcel, PICTURE_ERR &error)
{
    bool hasExifDataBuffer = parcel.ReadBool();
    bool cond = false;
    if (hasExifDataBuffer) {
        uint32_t size = 0;
        CHECK_ERROR_RETURN_RET(!parcel.ReadUint32(size), nullptr);

        cond = size > MAX_EXIFMETADATA_MAX_SIZE;
        CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "The size of exif metadata exceeds the maximum limit.");
        
        const uint8_t *data = parcel.ReadUnpadBuffer(static_cast<size_t>(size));
        CHECK_ERROR_RETURN_RET(data == nullptr, nullptr);
        ExifData *ptrData = exif_data_new();
        cond = ptrData == nullptr;
        CHECK_ERROR_RETURN_RET(cond, nullptr);
        exif_data_unset_option(ptrData, EXIF_DATA_OPTION_IGNORE_UNKNOWN_TAGS);
        exif_data_load_data(ptrData, static_cast<const unsigned char *>(data), static_cast<unsigned int>(size));
        ExifMetadata *exifMetadata = new(std::nothrow) ExifMetadata(ptrData);
        return exifMetadata;
    }
    return nullptr;
}

bool ExifMetadata::RemoveExifThumbnail()
{
    bool cond = exifData_ == nullptr;
    CHECK_ERROR_RETURN_RET(cond, false);
    exifData_->remove_thumbnail = 1;
    IMAGE_LOGD("%{public}s set remove exif thumbnail flag", __func__);
    return true;
}

int ExifMetadata::GetUserMakerNote(std::string& value) const
{
    bool cond{false};
    std::vector<char> userValueChar(MAX_TAG_VALUE_SIZE_FOR_STR, 0);
    int count = exif_data_get_maker_note_entry_count(exifData_);
    cond = count != GET_SUPPORT_MAKERNOTE_COUNT;
    CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_DECODE_EXIF_UNSUPPORT);
    ExifEntry *entry = exif_data_get_entry(exifData_, EXIF_TAG_MAKER_NOTE);
    cond = entry == nullptr;
    CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_DECODE_EXIF_UNSUPPORT);
    cond = entry->size >= MAX_TAG_VALUE_SIZE_FOR_STR;
    CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_DECODE_EXIF_UNSUPPORT);
    exif_entry_get_value(entry, userValueChar.data(), userValueChar.size());
    // entry->size is the raw MakerNote byte count (binary blob, may contain embedded NULs), and the check
    // above guarantees entry->size < userValueChar.size(), so copying by length stays in bounds and keeps
    // the binary MakerNote semantics. Truncating at the first NUL would corrupt the MakerNote content.
    value.assign(userValueChar.data(), entry->size);
    return SUCCESS;
}

bool ExifMetadata::ParseExifCoordinate(const std::string& fieldName, uint32_t& outputValue) const
{
    // Use GetValue to read the field as a string
    std::string valueStr;
    int ret = GetValue(fieldName, valueStr);
    CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, false,
        "Exif_metadata:ExtractXMageCoordinates Failed to read %s from EXIF metadata", fieldName.c_str());
    // Log the retrieved value for debugging
    IMAGE_LOGI("Exif_metadata:ExtractXMageCoordinates HDR-IMAGE Exif %s: %{public}s",
        fieldName.c_str(), valueStr.c_str());
    // Check if the value is empty or a known default placeholder
    bool invalidValue = valueStr.empty() || valueStr == "default_exif_value";
    CHECK_DEBUG_RETURN_RET_LOG(invalidValue, false,
        "Exif_metadata:ExtractXMageCoordinates Failed to parse %s: value is empty or default", fieldName.c_str());
    // Convert the string to an integer using std::from_chars for robust parsing
    auto result = std::from_chars(valueStr.data(), valueStr.data() + valueStr.size(), outputValue);
    CHECK_DEBUG_RETURN_RET_LOG(result.ec != std::errc(), false,
        "Exif_metadata:ExtractXMageCoordinates Failed to parse %s: %s (error code: %{public}d)",
        fieldName.c_str(), valueStr.c_str(), static_cast<uint32_t>(result.ec));

    return true;
}

bool ExifMetadata::ExtractXmageCoordinates(XmageCoordinateMetadata& coordMetadata) const
{
    CHECK_ERROR_RETURN_RET_LOG(exifData_ == nullptr, false,
        "Exif_metadata:ExtractXMageCoordinates HDR-IMAGE Exif metadata is null, cannot read XMAGE coordinates");
    bool allParsedSuccessfully = ParseExifCoordinate("HwMnoteXmageLeft", coordMetadata.left) &&
        ParseExifCoordinate("HwMnoteXmageTop", coordMetadata.top) &&
        ParseExifCoordinate("HwMnoteXmageRight", coordMetadata.right) &&
        ParseExifCoordinate("HwMnoteXmageBottom", coordMetadata.bottom) &&
        ParseExifCoordinate("ImageWidth", coordMetadata.imageWidth) &&
        ParseExifCoordinate("ImageLength", coordMetadata.imageLength);
    CHECK_DEBUG_RETURN_RET_LOG(!allParsedSuccessfully, false,
        "Exif_metadata:ExtractXMageCoordinates Failed to extract valid XMAGE coordinates from EXIF data. "
        "Some fields are missing or invalid.");
    IMAGE_LOGD(
        "Exif_metadata:ExtractXMageCoordinates Successfully extracted XMAGE coordinates: "
        "left=%{public}d, top=%{public}d, right=%{public}d, bottom=%{public}d",
        coordMetadata.left, coordMetadata.top, coordMetadata.right, coordMetadata.bottom);
    return true; // only return true if all fields were parsed successfully
}

uint32_t ExifMetadata::GetBlobSize()
{
    std::lock_guard<std::mutex> lock(mutex_);
    CHECK_ERROR_RETURN_RET_LOG(exifData_ == nullptr, 0, "Exif data is null");
    unsigned int size = 0;
    unsigned char* data = nullptr;
    exif_data_save_data(exifData_, &data, &size);
    if (data != nullptr) {
        free(data);
    }
    return static_cast<uint32_t>(size);
}

uint32_t ExifMetadata::GetBlob(uint32_t bufferSize, uint8_t* dst)
{
    std::lock_guard<std::mutex> lock(mutex_);
    CHECK_ERROR_RETURN_RET_LOG(exifData_ == nullptr || dst == nullptr, ERR_IMAGE_INVALID_PARAMETER,
        "GetBlob failed: exifData_ is null or dst is null");
    unsigned char* exifBlob = nullptr;
    unsigned int exifSize = 0;
    exif_data_save_data(exifData_, &exifBlob, &exifSize);
    const uint32_t blobSize = static_cast<uint32_t>(exifSize);
    if (exifBlob == nullptr || blobSize == 0) {
        IMAGE_LOGW("GetBlob failed: empty EXIF data");
        if (exifBlob) {
            free(exifBlob);
        }
        return ERR_IMAGE_DECODE_EXIF_UNSUPPORT;
    }
    if (bufferSize < blobSize) {
        IMAGE_LOGE("Buffer too small for blob data (%u < %u)", bufferSize, blobSize);
        free(exifBlob);
        return ERR_MEDIA_BUFFER_TOO_SMALL;
    }
    errno_t copyResult = memcpy_s(dst, bufferSize, exifBlob, blobSize);
    free(exifBlob);
    CHECK_ERROR_RETURN_RET_LOG(copyResult != EOK, ERR_IMAGE_INVALID_PARAMETER,
        "Failed to copy blob data: %{public}d", copyResult);
    return SUCCESS;
}

uint32_t ExifMetadata::SetBlob(const uint8_t* source, uint32_t bufferSize)
{
    std::lock_guard<std::mutex> lock(mutex_);
    CHECK_ERROR_RETURN_RET_LOG(source == nullptr, ERR_IMAGE_INVALID_PARAMETER, "SetBlob failed: source is null");
    CHECK_ERROR_RETURN_RET_LOG(bufferSize == 0 || bufferSize > MAX_TAG_VALUE_SIZE_FOR_STR, ERR_IMAGE_INVALID_PARAMETER,
        "Invalid blob size: %{public}u (max: %{public}u)", bufferSize, MAX_TAG_VALUE_SIZE_FOR_STR);
    if (exifData_ != nullptr) {
        exif_data_unref(exifData_);
        exifData_ = nullptr;
    }
    IMAGE_LOGD("SetBlob: Input buffer size = %u bytes", bufferSize);
    exifData_ = exif_data_new();
    CHECK_ERROR_RETURN_RET_LOG(exifData_ == nullptr, ERR_MEDIA_MALLOC_FAILED,
        "Failed to create EXIF data structure");
    exif_data_unset_option(exifData_, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
    exif_data_unset_option(exifData_, EXIF_DATA_OPTION_IGNORE_UNKNOWN_TAGS);
    exif_data_load_data(exifData_, source, bufferSize);
    return SUCCESS;
}

PropertyValueType ExifMetadata::GetPropertyValueType(const std::string& key)
{
    for (const auto& typeMapPair : GetPropertyTypeMapping()) {
        const auto& valueMap = typeMapPair.second;
        auto iter = valueMap.find(key);
        if (iter != valueMap.end()) {
            return iter->second;
        }
    }
    return PropertyValueType::UNKNOWN;
}

std::shared_ptr<ExifMetadata> ExifMetadata::InitExifMetadata()
{
    ExifData* exifData = exif_data_new();
    CHECK_ERROR_RETURN_RET(exifData == nullptr, nullptr);
    return std::make_shared<ExifMetadata>(exifData);
}

bool ExifMetadata::RemoveGpsInfo()
{
    CHECK_DEBUG_RETURN_RET_LOG(exifData_ == nullptr, false, "RemoveGpsInfo: exifData_ is nullptr");

    std::shared_ptr<ExifMetadata> backup = Clone();
    CHECK_ERROR_RETURN_RET_LOG(backup == nullptr, false, "RemoveGpsInfo: failed to clone exif metadata");

    IMAGE_LOGI("RemoveGpsInfo: removing GPS information from EXIF");
    bool hasError = false;
    for (const std::string& gpsKey : GPS_EXIF_KEYS) {
        std::string value;
        if (GetValue(gpsKey, value) != SUCCESS) {
            continue;
        }
        if (!RemoveEntry(gpsKey)) {
            IMAGE_LOGE("RemoveGpsInfo: failed to remove key %{public}s", gpsKey.c_str());
            hasError = true;
            break;
        }
    }

    if (hasError) {
        IMAGE_LOGE("RemoveGpsInfo: restore exif data from backup");
        exif_data_unref(exifData_);
        exifData_ = backup->GetExifData();
        exif_data_ref(exifData_);
        return false;
    }

    return true;
}

bool ExifMetadata::ParseHdrCanvasFlag(bool& isHdrCanvas) const
{
    std::string valueStr;
    int ret = GetValue("UserComment", valueStr);
    if (ret != SUCCESS) {
        IMAGE_LOGD("Exif_metadata: ParseHdrCanvasFlag field not found or read failed");
        isHdrCanvas = false;
        return false;
    }
 
    if (valueStr.empty() || valueStr == "default_exif_value") {
        IMAGE_LOGD("Exif_metadata: ParseHdrCanvasFlag value is empty or default");
        isHdrCanvas = false;
        return false;
    }
 
    if (valueStr == "HiNoteHDR") {
        isHdrCanvas = true;
        IMAGE_LOGD("Exif_metadata: ParseHdrCanvasFlag detected HDR Canvas, value=%{public}s", valueStr.c_str());
        return true;
    }
 
    isHdrCanvas = false;
    return true;
}
} // namespace Media
} // namespace OHOS
