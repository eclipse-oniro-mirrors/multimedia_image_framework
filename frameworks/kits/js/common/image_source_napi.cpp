/*
 * Copyright (C) 2022 Huawei Device Co., Ltd.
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

#include "image_source_napi.h"
#include <fcntl.h>
#include <sstream>
#include <iomanip>
#include "image_common.h"
#include "image_error_convert.h"
#include "image_log.h"
#include "image_napi_utils.h"
#include "jpeg_decoder_yuv.h"
#include "media_errors.h"
#include "string_ex.h"
#include "image_trace.h"
#include "image_utils.h"
#include "hitrace_meter.h"
#include "exif_metadata_formatter.h"
#include "image_dfx.h"
#include "color_space_object_convertor.h"
#include "image_common.h"
#include "exif_metadata.h"
#include "metadata_napi.h"
#include "png_metadata.h"
#include "xmp_metadata_napi.h"
#include "webp_metadata.h"
#include "image_mime_type.h"

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "ImageSourceNapi"

namespace {
    constexpr uint32_t INPUT_MAX_64K = 64 * 1024;
    constexpr uint32_t BUFFER_SIZE_0 = 0;
    constexpr uint32_t TERMINATOR_SIZE = 1;
    constexpr int INVALID_FD = -1;
    constexpr uint32_t NUM_0 = 0;
    constexpr uint32_t NUM_1 = 1;
    constexpr uint32_t NUM_2 = 2;
    constexpr uint32_t NUM_3 = 3;
    constexpr uint32_t NUM_4 = 4;
    constexpr uint32_t NUM_5 = 5;
    constexpr int32_t TWO_ARGS = 2;
    constexpr int32_t DECODE_OPTS_INDEX_0 = 0;
    constexpr int32_t ALLOCATOR_TYPE_INDEX_1 = 1;
    constexpr uint32_t XTSTYLE = 3;
    constexpr uint32_t RFDATAB = 4;
    constexpr int32_t DEFAULT_MAX_GENERATE_SIZE = 512;
}

namespace OHOS {
namespace Media {
thread_local napi_ref ImageSourceNapi::sConstructor_ = nullptr;
thread_local std::shared_ptr<ImageSource> ImageSourceNapi::sImgSrc_ = nullptr;
thread_local std::shared_ptr<IncrementalPixelMap> ImageSourceNapi::sIncPixelMap_ = nullptr;
static const std::string CLASS_NAME = "ImageSource";
static const std::string FILE_URL_PREFIX = "file://";
// Internal key: only the NAPI getImageProperty request accepts it and it only returns the
// Orientation of the RAW preview image. It is intentionally absent from PropertyKey.
static const std::string RAW_PREVIEW_ORIENTATION_KEY = "PreviewOrientation";
thread_local std::string ImageSourceNapi::filePath_ = "";
thread_local int ImageSourceNapi::fileDescriptor_ = -1;
thread_local void* ImageSourceNapi::fileBuffer_ = nullptr;
thread_local size_t ImageSourceNapi::fileBufferSize_ = 0;

static std::mutex imageSourceCrossThreadMutex_;

using JpegYuvDecodeError = OHOS::ImagePlugin::JpegYuvDecodeError;

struct RawFileDescriptorInfo {
    int32_t fd = INVALID_FD;
    int32_t offset;
    int32_t length;
};

struct ImageSourceAsyncContext {
    napi_env env;
    napi_async_work work;
    napi_deferred deferred;
    napi_ref callbackRef = nullptr;
    ImageSourceNapi *constructor_;
    uint32_t status;
    std::string pathName = "";
    int fdIndex = INVALID_FD;
    void* sourceBuffer = nullptr;
    size_t sourceBufferSize = NUM_0;
    std::string keyStr;
    std::string valueStr;
    std::vector<std::string> keyStrArray;
    std::vector<std::pair<std::string, std::string>> kVStrArray;
    std::string defaultValueStr;
    int32_t valueInt;
    int32_t deufltValueInt;
    void *updataBuffer = nullptr;
    size_t updataBufferSize = 0;
    uint32_t updataBufferOffset = 0;
    uint32_t updataLength = 0;
    bool isCompleted = false;
    bool isSuccess = false;
    bool isBatch = false;
    size_t pathNameLength;
    SourceOptions opts;
    uint32_t index = 0;
    ImageInfo imageInfo;
    DecodeOptions decodeOpts;
    std::shared_ptr<ImageSource> rImageSource;
    std::shared_ptr<PixelMap> rPixelMap;
    std::string errMsg;
    std::multimap<std::int32_t, std::string> errMsgArray;
    std::unique_ptr<std::vector<std::unique_ptr<PixelMap>>> pixelMaps;
    std::unique_ptr<std::vector<int32_t>> delayTimes;
    std::unique_ptr<std::vector<int32_t>> disposalType;
    uint32_t frameCount = 0;
    bool isProgressiveJpeg = false;
    struct RawFileDescriptorInfo rawFileInfo;
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    DecodingOptionsForPicture decodingOptsForPicture;
    std::shared_ptr<Picture> rPicture;
#endif
    MetadataValue value;
    std::vector<MetadataValue> kValueTypeArray;
    void* buffer = nullptr;
    size_t bufferSize = 0;
    std::unique_ptr<std::vector<uint32_t>> typeArray;
    std::shared_ptr<ExifMetadata> rExifMetadata;
    std::shared_ptr<HeifsMetadata> rImageHeifsMetadata;
    std::shared_ptr<WebPMetadata> rWebPMetadata;
    std::shared_ptr<PngMetadata> rPngMetadata;
    std::shared_ptr<FragmentMetadata> rFragmentMetadata;
    std::shared_ptr<GifMetadata> rGifMetadata;
    std::shared_ptr<XtStyleMetadata> rXtStyleMetadata;
    std::shared_ptr<RfDataBMetadata> rRfDataBMetadata;
    std::shared_ptr<JfifMetadata> rJfifMetadata;
    std::shared_ptr<AvisMetadata> rAvisMetadata;
    DecodingOptionsForThumbnail decodingOptsForThumbnail;
    std::shared_ptr<XMPMetadata> rXMPMetadata;
    std::vector<uint8_t> imageRawData;
    uint32_t bitsPerSample = 0;
    bool hasUnSupportMetadata = false;
    napi_ref updataBufferRef = nullptr;
};

struct ImageSourceSyncContext {
    ImageSourceNapi *constructor_;
    uint32_t status;
    uint32_t index = 0;
    DecodeOptions decodeOpts;
    std::shared_ptr<PixelMap> rPixelMap;
    std::string errMsg;
    std::multimap<std::int32_t, std::string> errMsgArray;
    DecodingOptionsForThumbnail decodingOptsForThumbnail;
};

static void GenerateErrMsg(ImageSourceAsyncContext *context, std::string &errMsg);

static std::vector<struct ImageEnum> sPixelMapFormatMap = {
    {"UNKNOWN", 0, ""},
    {"ARGB_8888", 1, ""},
    {"RGB_565", 2, ""},
    {"RGBA_8888", 3, ""},
    {"BGRA_8888", 4, ""},
    {"RGB_888", 5, ""},
    {"ALPHA_8", 6, ""},
    {"RGBA_F16", 7, ""},
    {"NV21", 8, ""},
    {"NV12", 9, ""},
    {"RGBA_1010102", 10, ""},
    {"YCBCR_P010", 11, ""},
    {"YCRCB_P010", 12, ""},
    {"Y8", 14, ""},
    {"ALPHA_U8", 15, ""},
    {"ALPHA_F16", 16, ""},
    {"ASTC_4x4", 102, ""},
};
static std::vector<struct ImageEnum> sPropertyKeyMap = {
    {"BITS_PER_SAMPLE", 0, "BitsPerSample"},
    {"ORIENTATION", 0, "Orientation"},
    {"IMAGE_LENGTH", 0, "ImageLength"},
    {"IMAGE_WIDTH", 0, "ImageWidth"},
    {"GPS_LATITUDE", 0, "GPSLatitude"},
    {"GPS_LONGITUDE", 0, "GPSLongitude"},
    {"GPS_LATITUDE_REF", 0, "GPSLatitudeRef"},
    {"GPS_LONGITUDE_REF", 0, "GPSLongitudeRef"},
    {"DATE_TIME_ORIGINAL", 0, "DateTimeOriginal"},
    {"EXPOSURE_TIME", 0, "ExposureTime"},
    {"SCENE_TYPE", 0, "SceneType"},
    {"ISO_SPEED_RATINGS", 0, "ISOSpeedRatings"},
    {"F_NUMBER", 0, "FNumber"},
    {"COMPRESSED_BITS_PER_PIXEL", 0, "CompressedBitsPerPixel"},
    {"DATE_TIME", 0, "DateTime"},
    {"GPS_TIME_STAMP", 0, "GPSTimeStamp"},
    {"GPS_DATE_STAMP", 0, "GPSDateStamp"},
    {"IMAGE_DESCRIPTION", 0, "ImageDescription"},
    {"MAKE", 0, "Make"},
    {"MODEL", 0, "Model"},
    {"PHOTO_MODE", 0, "PhotoMode"},
    {"SENSITIVITY_TYPE", 0, "SensitivityType"},
    {"STANDARD_OUTPUT_SENSITIVITY", 0, "StandardOutputSensitivity"},
    {"RECOMMENDED_EXPOSURE_INDEX", 0, "RecommendedExposureIndex"},
    {"ISO_SPEED", 0, "ISOSpeedRatings"},
    {"APERTURE_VALUE", 0, "ApertureValue"},
    {"EXPOSURE_BIAS_VALUE", 0, "ExposureBiasValue"},
    {"METERING_MODE", 0, "MeteringMode"},
    {"LIGHT_SOURCE", 0, "LightSource"},
    {"FLASH", 0, "Flash"},
    {"FOCAL_LENGTH", 0, "FocalLength"},
    {"USER_COMMENT", 0, "UserComment"},
    {"PIXEL_X_DIMENSION", 0, "PixelXDimension"},
    {"PIXEL_Y_DIMENSION", 0, "PixelYDimension"},
    {"WHITE_BALANCE", 0, "WhiteBalance"},
    {"FOCAL_LENGTH_IN_35_MM_FILM", 0, "FocalLengthIn35mmFilm"},
    {"CAPTURE_MODE", 0, "HwMnoteCaptureMode"},
    {"PHYSICAL_APERTURE", 0, "HwMnotePhysicalAperture"},
    {"ROLL_ANGLE", 0, "HwMnoteRollAngle"},
    {"PITCH_ANGLE", 0, "HwMnotePitchAngle"},
    {"SCENE_FOOD_CONF", 0, "HwMnoteSceneFoodConf"},
    {"SCENE_STAGE_CONF", 0, "HwMnoteSceneStageConf"},
    {"SCENE_BLUE_SKY_CONF", 0, "HwMnoteSceneBlueSkyConf"},
    {"SCENE_GREEN_PLANT_CONF", 0, "HwMnoteSceneGreenPlantConf"},
    {"SCENE_BEACH_CONF", 0, "HwMnoteSceneBeachConf"},
    {"SCENE_SNOW_CONF", 0, "HwMnoteSceneSnowConf"},
    {"SCENE_SUNSET_CONF", 0, "HwMnoteSceneSunsetConf"},
    {"SCENE_FLOWERS_CONF", 0, "HwMnoteSceneFlowersConf"},
    {"SCENE_NIGHT_CONF", 0, "HwMnoteSceneNightConf"},
    {"SCENE_TEXT_CONF", 0, "HwMnoteSceneTextConf"},
    {"FACE_COUNT", 0, "HwMnoteFaceCount"},
    {"FOCUS_MODE", 0, "HwMnoteFocusMode"},
    {"FOCUS_MODE_EXIF", 0, "HwMnoteFocusModeExif"},
    {"COMPRESSION", 0, "Compression"},
    {"PHOTOMETRIC_INTERPRETATION", 0, "PhotometricInterpretation"},
    {"STRIP_OFFSETS", 0, "StripOffsets"},
    {"SAMPLES_PER_PIXEL", 0, "SamplesPerPixel"},
    {"ROWS_PER_STRIP", 0, "RowsPerStrip"},
    {"STRIP_BYTE_COUNTS", 0, "StripByteCounts"},
    {"X_RESOLUTION", 0, "XResolution"},
    {"Y_RESOLUTION", 0, "YResolution"},
    {"PLANAR_CONFIGURATION", 0, "PlanarConfiguration"},
    {"RESOLUTION_UNIT", 0, "ResolutionUnit"},
    {"TRANSFER_FUNCTION", 0, "TransferFunction"},
    {"SOFTWARE", 0, "Software"},
    {"ARTIST", 0, "Artist"},
    {"WHITE_POINT", 0, "WhitePoint"},
    {"PRIMARY_CHROMATICITIES", 0, "PrimaryChromaticities"},
    {"YCBCR_COEFFICIENTS", 0, "YCbCrCoefficients"},
    {"YCBCR_SUB_SAMPLING", 0, "YCbCrSubSampling"},
    {"YCBCR_POSITIONING", 0, "YCbCrPositioning"},
    {"REFERENCE_BLACK_WHITE", 0, "ReferenceBlackWhite"},
    {"COPYRIGHT", 0, "Copyright"},
    {"JPEG_INTERCHANGE_FORMAT", 0, "JPEGInterchangeFormat"},
    {"JPEG_INTERCHANGE_FORMAT_LENGTH", 0, "JPEGInterchangeFormatLength"},
    {"EXPOSURE_PROGRAM", 0, "ExposureProgram"},
    {"SPECTRAL_SENSITIVITY", 0, "SpectralSensitivity"},
    {"OECF", 0, "OECF"},
    {"EXIF_VERSION", 0, "ExifVersion"},
    {"DATE_TIME_DIGITIZED", 0, "DateTimeDigitized"},
    {"COMPONENTS_CONFIGURATION", 0, "ComponentsConfiguration"},
    {"SHUTTER_SPEED", 0, "ShutterSpeedValue"},
    {"BRIGHTNESS_VALUE", 0, "BrightnessValue"},
    {"MAX_APERTURE_VALUE", 0, "MaxApertureValue"},
    {"SUBJECT_DISTANCE", 0, "SubjectDistance"},
    {"SUBJECT_AREA", 0, "SubjectArea"},
    {"MAKER_NOTE", 0, "MakerNote"},
    {"SUBSEC_TIME", 0, "SubsecTime"},
    {"SUBSEC_TIME_ORIGINAL", 0, "SubsecTimeOriginal"},
    {"SUBSEC_TIME_DIGITIZED", 0, "SubsecTimeDigitized"},
    {"FLASHPIX_VERSION", 0, "FlashpixVersion"},
    {"COLOR_SPACE", 0, "ColorSpace"},
    {"RELATED_SOUND_FILE", 0, "RelatedSoundFile"},
    {"FLASH_ENERGY", 0, "FlashEnergy"},
    {"SPATIAL_FREQUENCY_RESPONSE", 0, "SpatialFrequencyResponse"},
    {"FOCAL_PLANE_X_RESOLUTION", 0, "FocalPlaneXResolution"},
    {"FOCAL_PLANE_Y_RESOLUTION", 0, "FocalPlaneYResolution"},
    {"FOCAL_PLANE_RESOLUTION_UNIT", 0, "FocalPlaneResolutionUnit"},
    {"SUBJECT_LOCATION", 0, "SubjectLocation"},
    {"EXPOSURE_INDEX", 0, "ExposureIndex"},
    {"SENSING_METHOD", 0, "SensingMethod"},
    {"FILE_SOURCE", 0, "FileSource"},
    {"CFA_PATTERN", 0, "CFAPattern"},
    {"CUSTOM_RENDERED", 0, "CustomRendered"},
    {"EXPOSURE_MODE", 0, "ExposureMode"},
    {"DIGITAL_ZOOM_RATIO", 0, "DigitalZoomRatio"},
    {"SCENE_CAPTURE_TYPE", 0, "SceneCaptureType"},
    {"GAIN_CONTROL", 0, "GainControl"},
    {"CONTRAST", 0, "Contrast"},
    {"SATURATION", 0, "Saturation"},
    {"SHARPNESS", 0, "Sharpness"},
    {"DEVICE_SETTING_DESCRIPTION", 0, "DeviceSettingDescription"},
    {"SUBJECT_DISTANCE_RANGE", 0, "SubjectDistanceRange"},
    {"IMAGE_UNIQUE_ID", 0, "ImageUniqueID"},
    {"GPS_VERSION_ID", 0, "GPSVersionID"},
    {"GPS_ALTITUDE_REF", 0, "GPSAltitudeRef"},
    {"GPS_ALTITUDE", 0, "GPSAltitude"},
    {"GPS_SATELLITES", 0, "GPSSatellites"},
    {"GPS_STATUS", 0, "GPSStatus"},
    {"GPS_MEASURE_MODE", 0, "GPSMeasureMode"},
    {"GPS_DOP", 0, "GPSDOP"},
    {"GPS_SPEED_REF", 0, "GPSSpeedRef"},
    {"GPS_SPEED", 0, "GPSSpeed"},
    {"GPS_TRACK_REF", 0, "GPSTrackRef"},
    {"GPS_TRACK", 0, "GPSTrack"},
    {"GPS_IMG_DIRECTION_REF", 0, "GPSImgDirectionRef"},
    {"GPS_IMG_DIRECTION", 0, "GPSImgDirection"},
    {"GPS_MAP_DATUM", 0, "GPSMapDatum"},
    {"GPS_DEST_LATITUDE_REF", 0, "GPSDestLatitudeRef"},
    {"GPS_DEST_LATITUDE", 0, "GPSDestLatitude"},
    {"GPS_DEST_LONGITUDE_REF", 0, "GPSDestLongitudeRef"},
    {"GPS_DEST_LONGITUDE", 0, "GPSDestLongitude"},
    {"GPS_DEST_BEARING_REF", 0, "GPSDestBearingRef"},
    {"GPS_DEST_BEARING", 0, "GPSDestBearing"},
    {"GPS_DEST_DISTANCE_REF", 0, "GPSDestDistanceRef"},
    {"GPS_DEST_DISTANCE", 0, "GPSDestDistance"},
    {"GPS_PROCESSING_METHOD", 0, "GPSProcessingMethod"},
    {"GPS_AREA_INFORMATION", 0, "GPSAreaInformation"},
    {"GPS_DIFFERENTIAL", 0, "GPSDifferential"},
    {"BODY_SERIAL_NUMBER", 0, "BodySerialNumber"},
    {"CAMERA_OWNER_NAME", 0, "CameraOwnerName"},
    {"COMPOSITE_IMAGE", 0, "CompositeImage"},
    {"COMPRESSED_BITS_PER_PIXEL", 0, "CompressedBitsPerPixel"},
    {"DNG_VERSION", 0, "DNGVersion"},
    {"DEFAULT_CROP_SIZE", 0, "DefaultCropSize"},
    {"GAMMA", 0, "Gamma"},
    {"ISO_SPEED_LATITUDE_YYY", 0, "ISOSpeedLatitudeyyy"},
    {"ISO_SPEED_LATITUDE_ZZZ", 0, "ISOSpeedLatitudezzz"},
    {"LENS_MAKE", 0, "LensMake"},
    {"LENS_MODEL", 0, "LensModel"},
    {"LENS_SERIAL_NUMBER", 0, "LensSerialNumber"},
    {"LENS_SPECIFICATION", 0, "LensSpecification"},
    {"NEW_SUBFILE_TYPE", 0, "NewSubfileType"},
    {"OFFSET_TIME", 0, "OffsetTime"},
    {"OFFSET_TIME_DIGITIZED", 0, "OffsetTimeDigitized"},
    {"OFFSET_TIME_ORIGINAL", 0, "OffsetTimeOriginal"},
    {"SOURCE_EXPOSURE_TIMES_OF_COMPOSITE_IMAGE", 0, "SourceExposureTimesOfCompositeImage"},
    {"SOURCE_IMAGE_NUMBER_OF_COMPOSITE_IMAGE", 0, "SourceImageNumberOfCompositeImage"},
    {"SUBFILE_TYPE", 0, "SubfileType"},
    {"GPS_H_POSITIONING_ERROR", 0, "GPSHPositioningError"},
    {"PHOTOGRAPHIC_SENSITIVITY", 0, "PhotographicSensitivity"},
    {"BURST_NUMBER", 0, "HwMnoteBurstNumber"},
    {"FACE_CONF", 0, "HwMnoteFaceConf"},
    {"FACE_LEYE_CENTER", 0, "HwMnoteFaceLeyeCenter"},
    {"FACE_MOUTH_CENTER", 0, "HwMnoteFaceMouthCenter"},
    {"FACE_POINTER", 0, "HwMnoteFacePointer"},
    {"FACE_RECT", 0, "HwMnoteFaceRect"},
    {"FACE_REYE_CENTER", 0, "HwMnoteFaceReyeCenter"},
    {"FACE_SMILE_SCORE", 0, "HwMnoteFaceSmileScore"},
    {"FACE_VERSION", 0, "HwMnoteFaceVersion"},
    {"FRONT_CAMERA", 0, "HwMnoteFrontCamera"},
    {"SCENE_POINTER", 0, "HwMnoteScenePointer"},
    {"SCENE_VERSION", 0, "HwMnoteSceneVersion"},
    {"IS_XMAGE_SUPPORTED", 0, "HwMnoteIsXmageSupported"},
    {"XMAGE_MODE", 0, "HwMnoteXmageMode"},
    {"XMAGE_LEFT", 0, "HwMnoteXmageLeft"},
    {"XMAGE_TOP", 0, "HwMnoteXmageTop"},
    {"XMAGE_RIGHT", 0, "HwMnoteXmageRight"},
    {"XMAGE_BOTTOM", 0, "HwMnoteXmageBottom"},
    {"CLOUD_ENHANCEMENT_MODE", 0, "HwMnoteCloudEnhancementMode"},
    {"WIND_SNAPSHOT_MODE", 0, "HwMnoteWindSnapshotMode"},
    {"GIF_LOOP_COUNT", 0, "GIFLoopCount"},
    {"XTSTYLE_TEMPLATE_NAME", 0, "HwMnoteXtStyleTemplateName"},
    {"XTSTYLE_CUSTOM_LIGHT_AND_SHADOW", 0, "HwMnoteXtStyleCustomLightAndShadow"},
    {"XTSTYLE_CUSTOM_SATURATION", 0, "HwMnoteXtStyleCustomSaturation"},
    {"XTSTYLE_CUSTOM_HUE", 0, "HwMnoteXtStyleCustomHue"},
    {"XTSTYLE_EXPOSUREPARAM_NAME", 0, "HwMnoteXtStyleExposureParam"},
    {"XTSTYLE_VIGNETTING", 0, "HwMnoteXtStyleVignetting"},
    {"XTSTYLE_NOISE", 0, "HwMnoteXtStyleNoise"},
    {"PORTRAIT_LIGHT_TEMPLATE_TYPE", 0, "HwMnotePortraitLightTemplateType"},
    {"PORTRAIT_LIGHT_VALUE", 0, "HwMnotePortraitLightValue"},
};

static std::vector<struct ImageEnum> sDngKeyMap = {
    {"DNG_VERSION", 0, "DNGVersion"},
    {"DEFAULT_CROP_SIZE", 0, "DefaultCropSize"},
    {"DNG_BACKWARD_VERSION", 0, "DNGBackwardVersion"},
    {"UNIQUE_CAMERA_MODEL", 0, "UniqueCameraModel"},
    {"LOCALIZED_CAMERA_MODEL", 0, "LocalizedCameraModel"},
    {"CFA_PLANE_COLOR", 0, "CFAPlaneColor"},
    {"CFA_LAYOUT", 0, "CFALayout"},
    {"LINEARIZATION_TABLE", 0, "LinearizationTable"},
    {"BLACK_LEVEL_REPEAT_DIM", 0, "BlackLevelRepeatDim"},
    {"BLACK_LEVEL", 0, "BlackLevel"},
    {"BLACK_LEVEL_DELTA_H", 0, "BlackLevelDeltaH"},
    {"BLACK_LEVEL_DELTA_V", 0, "BlackLevelDeltaV"},
    {"WHITE_LEVEL", 0, "WhiteLevel"},
    {"DEFAULT_SCALE", 0, "DefaultScale"},
    {"DEFAULT_CROP_ORIGIN", 0, "DefaultCropOrigin"},
    {"COLOR_MATRIX1", 0, "ColorMatrix1"},
    {"COLOR_MATRIX2", 0, "ColorMatrix2"},
    {"CAMERA_CALIBRATION1", 0, "CameraCalibration1"},
    {"CAMERA_CALIBRATION2", 0, "CameraCalibration2"},
    {"REDUCTION_MATRIX1", 0, "ReductionMatrix1"},
    {"REDUCTION_MATRIX2", 0, "ReductionMatrix2"},
    {"ANALOG_BALANCE", 0, "AnalogBalance"},
    {"AS_SHOT_NEUTRAL", 0, "AsShotNeutral"},
    {"AS_SHOT_WHITEXY", 0, "AsShotWhiteXY"},
    {"BASELINE_EXPOSURE", 0, "BaselineExposure"},
    {"BASELINE_NOISE", 0, "BaselineNoise"},
    {"BASELINE_SHARPNESS", 0, "BaselineSharpness"},
    {"BAYER_GREEN_SPLIT", 0, "BayerGreenSplit"},
    {"LINEAR_RESPONSE_LIMIT", 0, "LinearResponseLimit"},
    {"CAMERA_SERIAL_NUMBER", 0, "CameraSerialNumber"},
    {"LENS_INFO", 0, "LensInfo"},
    {"CHROMA_BLUR_RADIUS", 0, "ChromaBlurRadius"},
    {"ANTI_ALIAS_STRENGTH", 0, "AntiAliasStrength"},
    {"SHADOW_SCALE", 0, "ShadowScale"},
    {"DNG_PRIVATE_DATA", 0, "DNGPrivateData"},
    {"MAKER_NOTE_SAFETY", 0, "MakerNoteSafety"},
    {"CALIBRATION_ILLUMINANT1", 0, "CalibrationIlluminant1"},
    {"CALIBRATION_ILLUMINANT2", 0, "CalibrationIlluminant2"},
    {"BEST_QUALITY_SCALE", 0, "BestQualityScale"},
    {"RAW_DATA_UNIQUE_ID", 0, "RawDataUniqueID"},
    {"ORIGINAL_RAW_FILE_NAME", 0, "OriginalRawFileName"},
    {"ORIGINAL_RAW_FILE_DATA", 0, "OriginalRawFileData"},
    {"ACTIVE_AREA", 0, "ActiveArea"},
    {"MASKED_AREAS", 0, "MaskedAreas"},
    {"AS_SHOT_ICC_PROFILE", 0, "AsShotICCProfile"},
    {"AS_SHOT_PRE_PROFILE_MATRIX", 0, "AsShotPreProfileMatrix"},
    {"CURRENT_ICC_PROFILE", 0, "CurrentICCProfile"},
    {"CURRENT_PRE_PROFILE_MATRIX", 0, "CurrentPreProfileMatrix"},
    {"COLORIMETRIC_REFERENCE", 0, "ColorimetricReference"},
    {"CAMERA_CALIBRATION_SIGNATURE", 0, "CameraCalibrationSignature"},
    {"PROFILE_CALIBRATION_SIGNATURE", 0, "ProfileCalibrationSignature"},
    {"EXTRA_CAMERA_PROFILES", 0, "ExtraCameraProfiles"},
    {"AS_SHOT_PROFILE_NAME", 0, "AsShotProfileName"},
    {"NOISE_REDUCTION_APPLIED", 0, "NoiseReductionApplied"},
    {"PROFILE_NAME", 0, "ProfileName"},
    {"PROFILE_HUE_SAT_MAP_DIMS", 0, "ProfileHueSatMapDims"},
    {"PROFILE_HUE_SAT_MAP_DATA1", 0, "ProfileHueSatMapData1"},
    {"PROFILE_HUE_SAT_MAP_DATA2", 0, "ProfileHueSatMapData2"},
    {"PROFILE_TONE_CURVE", 0, "ProfileToneCurve"},
    {"PROFILE_EMBED_POLICY", 0, "ProfileEmbedPolicy"},
    {"PROFILE_COPYRIGHT", 0, "ProfileCopyright"},
    {"FORWARD_MATRIX1", 0, "ForwardMatrix1"},
    {"FORWARD_MATRIX2", 0, "ForwardMatrix2"},
    {"PREVIEW_APPLICATION_NAME", 0, "PreviewApplicationName"},
    {"PREVIEW_APPLICATION_VERSION", 0, "PreviewApplicationVersion"},
    {"PREVIEW_SETTINGS_NAME", 0, "PreviewSettingsName"},
    {"PREVIEW_SETTINGS_DIGEST", 0, "PreviewSettingsDigest"},
    {"PREVIEW_COLOR_SPACE", 0, "PreviewColorSpace"},
    {"PREVIEW_DATE_TIME", 0, "PreviewDateTime"},
    {"RAW_IMAGE_DIGEST", 0, "RawImageDigest"},
    {"ORIGINAL_RAW_FILE_DIGEST", 0, "OriginalRawFileDigest"},
    {"SUB_TILE_BLOCK_SIZE", 0, "SubTileBlockSize"},
    {"ROW_INTERLEAVE_FACTOR", 0, "RowInterleaveFactor"},
    {"PROFILE_LOOK_TABLE_DIMS", 0, "ProfileLookTableDims"},
    {"PROFILE_LOOK_TABLE_DATA", 0, "ProfileLookTableData"},
    {"OPCODE_LIST1", 0, "OpcodeList1"},
    {"OPCODE_LIST2", 0, "OpcodeList2"},
    {"OPCODE_LIST3", 0, "OpcodeList3"},
    {"NOISE_PROFILE", 0, "NoiseProfile"},
    {"ORIGINAL_DEFAULT_FINAL_SIZE", 0, "OriginalDefaultFinalSize"},
    {"ORIGINAL_BEST_QUALITY_FINAL_SIZE", 0, "OriginalBestQualityFinalSize"},
    {"ORIGINAL_DEFAULT_CROP_SIZE", 0, "OriginalDefaultCropSize"},
    {"PROFILE_HUE_SAT_MAP_ENCODING", 0, "ProfileHueSatMapEncoding"},
    {"PROFILE_LOOK_TABLE_ENCODING", 0, "ProfileLookTableEncoding"},
    {"BASELINE_EXPOSURE_OFFSET", 0, "BaselineExposureOffset"},
    {"DEFAULT_BLACK_RENDER", 0, "DefaultBlackRender"},
    {"NEW_RAW_IMAGE_DIGEST", 0, "NewRawImageDigest"},
    {"RAW_TO_PREVIEW_GAIN", 0, "RawToPreviewGain"},
    {"DEFAULT_USER_CROP", 0, "DefaultUserCrop"},
};

static std::vector<struct ImageEnum> sTiffKeyMap = {
    {"COMPRESSION", 0, "TiffCompression"},
    {"PHOTOMETRIC_INTERPRETATION", 0, "TiffPhotometricInterpretation"},
    {"IMAGE_DESCRIPTION", 0, "TiffImageDescription"},
    {"MAKE", 0, "TiffMake"},
    {"MODEL", 0, "TiffModel"},
    {"ORIENTATION", 0, "TiffOrientation"},
    {"X_RESOLUTION", 0, "TiffXResolution"},
    {"Y_RESOLUTION", 0, "TiffYResolution"},
    {"RESOLUTION_UNIT", 0, "TiffResolutionUnit"},
    {"TRANSFER_FUNCTION", 0, "TiffTransferFunction"},
    {"SOFTWARE", 0, "TiffSoftware"},
    {"DATE_TIME", 0, "TiffDateTime"},
    {"ARTIST", 0, "TiffArtist"},
    {"WHITE_POINT", 0, "TiffWhitePoint"},
    {"PRIMARY_CHROMATICITIES", 0, "TiffPrimaryChromaticities"},
    {"COPYRIGHT", 0, "TiffCopyright"},
    {"TILE_WIDTH", 0, "TiffTileWidth"},
    {"TILE_LENGTH", 0, "TiffTileLength"},
    {"DOCUMENT_NAME", 0, "TiffDocumentName"},
    {"HOST_COMPUTER", 0, "TiffHostComputer"},
};

static std::vector<struct ImageEnum> sJfifKeyMap = {
    {"X_DENSITY", 0, "JfifXDensity"},
    {"Y_DENSITY", 0, "JfifYDensity"},
    {"DENSITY_UNIT", 0, "JfifDensityUnit"},
    {"VERSION", 0, "JfifVersion"},
    {"IS_PROGRESSIVE", 0, "JfifIsProgressive"},
};

static std::vector<struct ImageEnum> sPngKeyMap = {
    {"X_PIXELS_PER_METER", 0, "PngXPixelsPerMeter"},
    {"Y_PIXELS_PER_METER", 0, "PngYPixelsPerMeter"},
    {"GAMMA", 0, "PngGamma"},
    {"INTERLACE_TYPE", 0, "PngInterlaceType"},
    {"SRGB_INTENT", 0, "PngSRGBIntent"},
    {"CHROMATICITIES", 0, "PngChromaticities"},
    {"TITLE", 0, "PngTitle"},
    {"DESCRIPTION", 0, "PngDescription"},
    {"COMMENT", 0, "PngComment"},
    {"DISCLAIMER", 0, "PngDisclaimer"},
    {"WARNING", 0, "PngWarning"},
    {"AUTHOR", 0, "PngAuthor"},
    {"COPYRIGHT", 0, "PngCopyright"},
    {"CREATION_TIME", 0, "PngCreationTime"},
    {"MODIFICATION_TIME", 0, "PngModificationTime"},
    {"SOFTWARE", 0, "PngSoftware"},
};

static std::vector<struct ImageEnum> sImageFormatMap = {
    {"YCBCR_422_SP", 1000, ""},
    {"JPEG", 2000, ""},
};
static std::vector<struct ImageEnum> sAlphaTypeMap = {
    {"UNKNOWN", 0, ""},
    {"OPAQUE", 1, ""},
    {"PREMUL", 2, ""},
    {"UNPREMUL", 3, ""},
};
static std::vector<struct ImageEnum> sScaleModeMap = {
    {"FIT_TARGET_SIZE", 0, ""},
    {"CENTER_CROP", 1, ""},
};
static std::vector<struct ImageEnum> sComponentTypeMap = {
    {"YUV_Y", 1, ""},
    {"YUV_U", 2, ""},
    {"YUV_V", 3, ""},
    {"JPEG", 4, ""},
};
static std::vector<struct ImageEnum> sDecodingDynamicRangeMap = {
    {"AUTO", 0, ""},
    {"SDR", 1, ""},
    {"HDR", 2, ""},
};
static std::vector<struct ImageEnum> sDecodingResolutionQualityMap = {
    {"LOW", 1, ""},
    {"MEDIUM", 2, ""},
    {"HIGH", 3, ""},
};
static std::vector<struct ImageEnum> sPurgeableModeMap = {
    {"NONE", static_cast<int32_t>(PurgeableMode::NONE), ""},
    {"REBUILD", static_cast<int32_t>(PurgeableMode::REBUILD), ""},
};
static std::vector<struct ImageEnum> sAllocatorType = {
    {"AUTO", 0, ""},
    {"DMA", 1, ""},
    {"SHARE_MEMORY", 2, ""},
};

enum class DecodeAllocatorType : int32_t {
    AUTO = 0,
    DMA = 1,
    SHARE_MEMORY = 2
};

static std::vector<struct ImageEnum> sCropAndScaleStrategyMap = {
    {"SCALE_FIRST", 1, ""},
    {"CROP_FIRST", 2, ""},
};

static std::vector<struct ImageEnum> sSVGResourceLimitLevelMap = {
    {"NONE", 0, ""},
    {"LOW", 1, ""},
    {"MEDIUM", 2, ""},
    {"HIGH", 3, ""},
};

using PropertyKeyMap = std::unordered_map<std::string, std::string>;
using MetadataMap = std::pair<PropertyKeyMap, PropertyKeyMap>;
using MetadataMaps = std::unordered_map<NapiMetadataType, MetadataMap>;

std::unordered_map<std::string, std::string> CreateReverseMap(
    const std::unordered_map<std::string, std::string>& map) {
    std::unordered_map<std::string, std::string> reverse;
    for (const auto& pair : map) {
        reverse[pair.second] = pair.first;
    }
    return reverse;
}

static MetadataMaps InitMetadataMap()
{
    MetadataMaps metadataMaps;
    std::unordered_map<std::string, std::string> exifPropertyKeyMap = ExifMetadata::GetPropertyKeyMap();
    metadataMaps[NapiMetadataType::EXIF_METADATA] = {exifPropertyKeyMap, CreateReverseMap(exifPropertyKeyMap)};
    metadataMaps[NapiMetadataType::HWMAKERNOTE_METADATA] = {exifPropertyKeyMap, CreateReverseMap(exifPropertyKeyMap)};
    metadataMaps[NapiMetadataType::HEIFS_METADATA] = {ExifMetadata::GetHeifsPropertyKeyMap(),
        CreateReverseMap(ExifMetadata::GetHeifsPropertyKeyMap())};
    metadataMaps[NapiMetadataType::FRAGMENT_METADATA] = {exifPropertyKeyMap, CreateReverseMap(exifPropertyKeyMap)};
    metadataMaps[NapiMetadataType::GIF_METADATA] = {ExifMetadata::GetGifPropertyKeyMap(),
        CreateReverseMap(ExifMetadata::GetGifPropertyKeyMap())};
    metadataMaps[NapiMetadataType::DNG_METADATA] = {exifPropertyKeyMap, CreateReverseMap(exifPropertyKeyMap)};
    metadataMaps[NapiMetadataType::WEBP_METADATA] = {exifPropertyKeyMap, CreateReverseMap(exifPropertyKeyMap)};
    metadataMaps[NapiMetadataType::TIFF_METADATA] = {ExifMetadata::GetTiffPropertyKeyMap(),
        CreateReverseMap(ExifMetadata::GetTiffPropertyKeyMap())};
    metadataMaps[NapiMetadataType::JFIF_METADATA] = {ExifMetadata::GetJfifPropertyKeyMap(),
        CreateReverseMap(ExifMetadata::GetJfifPropertyKeyMap())};
    metadataMaps[NapiMetadataType::PNG_METADATA] = {ExifMetadata::GetPngPropertyKeyMap(),
        CreateReverseMap(ExifMetadata::GetPngPropertyKeyMap())};
    metadataMaps[NapiMetadataType::AVIS_METADATA] = {ExifMetadata::GetAvisPropertyKeyMap(),
        CreateReverseMap(ExifMetadata::GetAvisPropertyKeyMap())};

    return metadataMaps;
}

std::string MetadataToPropertyKey(const std::string& metadataKey)
{
    auto it = ExifMetadata::GetPropertyKeyMap().find(metadataKey);
    if (it != ExifMetadata::GetPropertyKeyMap().end()) {
        return it->second;
    }
    return "";
}

std::string PropertyKeyToMetadata(const std::string &propertyKey, NapiMetadataType &type)
{
    static MetadataMaps metadataMaps = InitMetadataMap();
    auto it = metadataMaps.find(type);
    if (it != metadataMaps.end()) {
        auto reverseMap = it->second.second;
        auto reverseIt = reverseMap.find(propertyKey);
        if (reverseIt != reverseMap.end()) {
            return reverseIt->second;
        }
    }
    return "";
}

static std::vector<struct ImageEnum> sOrientationMap = {
    {"TOP_LEFT", 1, ""},
    {"TOP_RIGHT", 2, ""},
    {"BOTTOM_RIGHT", 3, ""},
    {"BOTTOM_LEFT", 4, ""},
    {"LEFT_TOP", 5, ""},
    {"RIGHT_TOP", 6, ""},
    {"RIGHT_BOTTOM", 7, ""},
    {"LEFT_BOTTOM", 8, ""}
};

static std::vector<struct ImageEnum> sFocusModeMap = {
    {"AF_A", 0, ""},
    {"AF_S", 1, ""},
    {"AF_C", 2, ""},
    {"MF", 3, ""},
};

static std::vector<struct ImageEnum> sXmageColorModeMap = {
    {"NORMAL", 0, ""},
    {"BRIGHT", 1, ""},
    {"SOFT", 2, ""},
    {"MONO", 3, ""},
};

static const std::map<int32_t, Image_ErrorCode> ERROR_CODE_MAP = {
    {ERR_IMAGE_INVALID_PARAMETER, Image_ErrorCode::IMAGE_BAD_PARAMETER},
    {COMMON_ERR_INVALID_PARAMETER, Image_ErrorCode::IMAGE_BAD_PARAMETER},
    {JpegYuvDecodeError::JpegYuvDecodeError_InvalidParameter, Image_ErrorCode::IMAGE_BAD_PARAMETER},
    {ERR_IMAGE_SOURCE_DATA, Image_ErrorCode::IMAGE_BAD_SOURCE},
    {ERR_IMAGE_SOURCE_DATA_INCOMPLETE, Image_ErrorCode::IMAGE_BAD_SOURCE},
    {ERR_IMAGE_GET_DATA_ABNORMAL, Image_ErrorCode::IMAGE_BAD_SOURCE},
    {ERR_IMAGE_DATA_ABNORMAL, Image_ErrorCode::IMAGE_BAD_SOURCE},
    {ERROR, Image_ErrorCode::IMAGE_BAD_SOURCE},
    {JpegYuvDecodeError::JpegYuvDecodeError_BadImage, Image_ErrorCode::IMAGE_BAD_SOURCE},
    {ERR_IMAGE_MISMATCHED_FORMAT, Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_MIMETYPE},
    {ERR_IMAGE_UNKNOWN_FORMAT, Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_MIMETYPE},
    {ERR_IMAGE_DECODE_HEAD_ABNORMAL, Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_MIMETYPE},
    {ERR_IMAGE_TOO_LARGE, Image_ErrorCode::IMAGE_SOURCE_TOO_LARGE},
    {ERR_MEDIA_INVALID_OPERATION, Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_ALLOCATOR_TYPE},
    {IMAGE_RESULT_FORMAT_CONVERT_FAILED, Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_OPTIONS},
    {ERR_MEDIA_FORMAT_UNSUPPORT, Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_OPTIONS},
    {ERR_IMAGE_PIXELMAP_CREATE_FAILED, Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_OPTIONS},
    {JpegYuvDecodeError::JpegYuvDecodeError_ConvertError, Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_OPTIONS},
    {ERR_IMAGE_CROP, Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_OPTIONS},
    {ERR_IMAGE_DECODE_FAILED, Image_ErrorCode::IMAGE_DECODE_FAILED},
    {ERR_IMAGE_DECODE_ABNORMAL, Image_ErrorCode::IMAGE_DECODE_FAILED},
    {ERR_IMAGE_PLUGIN_CREATE_FAILED, Image_ErrorCode::IMAGE_DECODE_FAILED},
    {JpegYuvDecodeError::JpegYuvDecodeError_DecodeFailed, Image_ErrorCode::IMAGE_DECODE_FAILED},
    {JpegYuvDecodeError::JpegYuvDecodeError_MemoryNotEnoughToSaveResult, Image_ErrorCode::IMAGE_DECODE_FAILED},
    {ERR_IMAGE_MALLOC_ABNORMAL, Image_ErrorCode::IMAGE_SOURCE_ALLOC_FAILED},
    {ERR_IMAGE_DATA_UNSUPPORT, Image_ErrorCode::IMAGE_SOURCE_ALLOC_FAILED},
    {ERR_DMA_NOT_EXIST, Image_ErrorCode::IMAGE_SOURCE_ALLOC_FAILED},
    {ERR_DMA_DATA_ABNORMAL, Image_ErrorCode::IMAGE_SOURCE_ALLOC_FAILED},
    {ERR_SHAMEM_DATA_ABNORMAL, Image_ErrorCode::IMAGE_SOURCE_ALLOC_FAILED},
    {ERR_IMAGE_EMULATOR_UNSUPPORT, static_cast<Image_ErrorCode>(ERR_IMAGE_EMULATOR_UNSUPPORT)}
};

static const std::map<Image_ErrorCode, std::string> ERROR_CODE_MESSAGE_MAP = {
    {static_cast<Image_ErrorCode>(ERR_IMAGE_EMULATOR_UNSUPPORT), "Capability not supported on emulator."},
    {Image_ErrorCode::IMAGE_BAD_PARAMETER, "Parameter error. Possible causes:"
        "1.Mandatory parameters are left unspecified. 2.Incorrect parameter types. 3.Parameter verification failed."},
    {Image_ErrorCode::IMAGE_BAD_SOURCE, "Bad source. e.g.,1.Image has invalid width or height."
        "2.Image source incomplete. 3.Read image data failed. 4. Codec create failed."},
    {Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_MIMETYPE, "Unsupported mimetype."},
    {Image_ErrorCode::IMAGE_SOURCE_TOO_LARGE, "Image too large."},
    {Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_ALLOCATOR_TYPE, "Unsupported allocator type. e.g.,"
        "use share memory to decode a HDR image as only DMA supported hdr metadata."},
    {Image_ErrorCode::IMAGE_SOURCE_UNSUPPORTED_OPTIONS, "Unsupported options. e.g.,"
        "1.Convert image into desired pixelFormat failed. 2.Crop pixelMap failed."},
    {Image_ErrorCode::IMAGE_DECODE_FAILED, "Decode failed. e.g.,Decode image header failed."},
    {Image_ErrorCode::IMAGE_SOURCE_ALLOC_FAILED, "Memory allocation failed."}
};

static Image_ErrorCode ConvertToErrorCode(int32_t errorCode)
{
    Image_ErrorCode apiErrorCode = Image_ErrorCode::IMAGE_DECODE_FAILED;
    auto iter = ERROR_CODE_MAP.find(errorCode);
    if (iter != ERROR_CODE_MAP.end()) {
        apiErrorCode = iter->second;
    }
    return apiErrorCode;
}

static std::string GetErrorCodeMsg(Image_ErrorCode apiErrorCode)
{
    std::string errMsg = "Decode failed.";
    auto iter = ERROR_CODE_MESSAGE_MAP.find(apiErrorCode);
    if (iter != ERROR_CODE_MESSAGE_MAP.end()) {
        errMsg = iter->second;
    }
    return errMsg;
}

static std::string GetDecodeErrorMsg(uint32_t innerErrorCode, Image_ErrorCode apiErrorCode,
    const std::string &unsupportedDataMsg)
{
    if (innerErrorCode == ERR_IMAGE_DATA_UNSUPPORT) {
        return unsupportedDataMsg;
    }
    return GetErrorCodeMsg(apiErrorCode);
}

static std::string GetImageRawDataErrorMsg(uint32_t innerErrorCode, Image_ErrorCode apiErrorCode)
{
    const std::string prefix = "Failed to get DNG raw data: ";
    switch (innerErrorCode) {
        case ERR_IMAGE_MISMATCHED_FORMAT:
            return prefix + "The image is not in DNG format.";
        case ERR_IMAGE_DATA_UNSUPPORT:
            return prefix + "The DNG raw data layout or size is not supported.";
        case ERR_IMAGE_GET_DATA_ABNORMAL:
            return prefix + "Failed to read the DNG image data.";
        default:
            return prefix + GetErrorCodeMsg(apiErrorCode);
    }
}

static int32_t GetIntArgument(napi_env env, napi_value value)
{
    int32_t intValue = -1;
    napi_status status = napi_get_value_int32(env, value, &intValue);
    if (status != napi_ok) {
        IMAGE_LOGE("Get int32 value failed");
    }
    return intValue;
}

static double GetDoubleArgument(napi_env env, napi_value value)
{
    double doubleValue = -1.0;
    napi_status status = napi_get_value_double(env, value, &doubleValue);
    if (status != napi_ok) {
        IMAGE_LOGE("Get double value failed");
    }
    return doubleValue;
}

static std::vector<int64_t> GetIntArrayArgument(napi_env env, napi_value value)
{
    std::vector<int64_t> intArray;
    bool isArray = false;
    napi_status status = napi_is_array(env, value, &isArray);
    if (status != napi_ok || !isArray) {
        IMAGE_LOGE("Value is not an array");
        return intArray;
    }
    uint32_t length = 0;
    status = napi_get_array_length(env, value, &length);
    if (status != napi_ok) {
        IMAGE_LOGE("Get array length failed");
        return intArray;
    }
    for (uint32_t i = 0; i < length; i++) {
        napi_value element;
        status = napi_get_element(env, value, i, &element);
        if (status != napi_ok) {
            IMAGE_LOGE("Get array element failed at index %{public}u", i);
            continue;
        }
        int64_t intValue = 0;
        status = napi_get_value_int64(env, element, &intValue);
        if (status != napi_ok) {
            IMAGE_LOGE("Get int64 value failed at index %{public}u", i);
            continue;
        }
        intArray.push_back(intValue);
    }
    return intArray;
}

static std::vector<double> GetDoubleArrayArgument(napi_env env, napi_value value)
{
    std::vector<double> doubleArray;
    bool isArray = false;
    napi_status status = napi_is_array(env, value, &isArray);
    if (status != napi_ok || !isArray) {
        IMAGE_LOGE("Value is not an array");
        return doubleArray;
    }
    uint32_t length = 0;
    status = napi_get_array_length(env, value, &length);
    if (status != napi_ok) {
        IMAGE_LOGE("Get array length failed");
        return doubleArray;
    }
    for (uint32_t i = 0; i < length; i++) {
        napi_value element;
        status = napi_get_element(env, value, i, &element);
        if (status != napi_ok) {
            IMAGE_LOGE("Get array element failed at index %{public}u", i);
            continue;
        }
        double doubleValue = 0.0;
        status = napi_get_value_double(env, element, &doubleValue);
        if (status != napi_ok) {
            IMAGE_LOGE("Get double value failed at index %{public}u", i);
            continue;
        }
        doubleArray.push_back(doubleValue);
    }
    return doubleArray;
}

static std::string HandleIntArrayCase(napi_env env, napi_value value, const std::string& keyStr)
{
    auto intArray = GetIntArrayArgument(env, value);
    if (keyStr != "GPSVersionID") {
        return ImageUtils::ArrayToString(intArray);
    }
    std::ostringstream oss;
    for (size_t i = 0; i < intArray.size(); ++i) {
        oss << (i ? "." : "") << intArray[i];
    }
    return oss.str();
}

static std::string FormatTimePart(double value)
{
    double intPart;
    double fracPart = std::modf(value, &intPart);
    std::ostringstream oss;
    oss << std::setfill('0') << std::setw(NUM_2) << static_cast<int>(intPart);
    if (std::abs(fracPart) > 1e-6) {
        std::ostringstream fracStream;
        fracStream << std::fixed << fracPart;
        std::string fracStr = fracStream.str();
        size_t dotPos = fracStr.find('.');
        if (dotPos != std::string::npos) {
            std::string digits = fracStr.substr(dotPos + 1);
            size_t lastNonZero = digits.find_last_not_of('0');
            if (lastNonZero != std::string::npos) {
                digits = digits.substr(0, lastNonZero + 1);
            } else {
                digits.clear();
            }
            if (!digits.empty()) {
                oss << "." << digits;
            }
        }
    }
    return oss.str();
}

static std::string HandleDoubleArrayCase(napi_env env, napi_value value, const std::string& keyStr)
{
    auto doubleArray = GetDoubleArrayArgument(env, value);
    if (keyStr != "GPSTimeStamp" || doubleArray.size() < NUM_3) {
        return ImageUtils::ArrayToString(doubleArray);
    }
    return FormatTimePart(doubleArray[0]) + ":" +
           FormatTimePart(doubleArray[1]) + ":" +
           FormatTimePart(doubleArray[NUM_2]);
}

static std::string HandleEnumCase(napi_env env, napi_value value, std::string key) {
    napi_valuetype valueType;
    napi_typeof(env, value, &valueType);
    IMAGE_LOGD("Orientation value type: %{public}d", valueType);
    if (valueType == napi_string && key == "Orientation") {
        std::string enumName = ImageNapiUtils::GetStringArgument(env, value);
        static const std::unordered_map<std::string, int32_t> orientationMap = {
            {"TOP_LEFT", 1}, {"TOP_RIGHT", 2}, {"BOTTOM_RIGHT", 3},
            {"BOTTOM_LEFT", 4}, {"LEFT_TOP", 5}, {"RIGHT_TOP", 6},
            {"RIGHT_BOTTOM", 7}, {"LEFT_BOTTOM", 8}
        };
        auto it = orientationMap.find(enumName);
        return (it != orientationMap.end()) ? std::to_string(it->second) : "";
    } else if (valueType == napi_string && key == "HwMnoteFocusMode") {
        std::string enumName = ImageNapiUtils::GetStringArgument(env, value);
        static const std::unordered_map<std::string, int32_t> focusModeMap = {
            {"AF_A", 0}, {"AF_S", 1}, {"AF_C", 2},
            {"MF", 3}
        };
        auto it = focusModeMap.find(enumName);
        return (it != focusModeMap.end()) ? std::to_string(it->second) : "";
    } else if (valueType == napi_string && key == "HwMnoteXmageColorMode") {
        std::string enumName = ImageNapiUtils::GetStringArgument(env, value);
        static const std::unordered_map<std::string, int32_t> xmageColorModeMap = {
            {"NORMAL", 0}, {"BRIGHT", 1}, {"SOFT", 2},
            {"MONO", 3}
        };
        auto it = xmageColorModeMap.find(enumName);
        return (it != xmageColorModeMap.end()) ? std::to_string(it->second) : "";
    } else if (valueType == napi_number) {
        int32_t intValue;
        napi_get_value_int32(env, value, &intValue);
        return std::to_string(intValue);
    }
    IMAGE_LOGE("Unsupported type for Orientation: %{public}d", valueType);
    return "";
}

static bool IsBooleanTypeKey(std::string key)
{
    return key == "HwMnoteIsXmageSupported" || key == "HwMnoteFrontCamera" || key == "HwMnoteCloudEnhancementMode" ||
        key == "HwMnoteWindSnapshotMode" || key == "HwMnoteFaceBeautyIsDetected" || key == "GifHasGlobalColorMap" ||
        key == "JfifIsProgressive";
}

static std::string GetExifValueArgumentForKey(napi_env env, napi_value value, const std::string& keyStr)
{
    switch (ExifMetadata::GetPropertyValueType(keyStr)) {
        case PropertyValueType::STRING:
            return ImageNapiUtils::GetStringArgument(env, value);
        case PropertyValueType::INT:
            if (keyStr == "Orientation" || keyStr == "HwMnoteFocusMode" || keyStr == "HwMnoteXmageColorMode") {
                return HandleEnumCase(env, value, keyStr);
            }
            if (IsBooleanTypeKey(keyStr)) {
                bool boolValue = false;
                napi_status status = napi_get_value_bool(env, value, &boolValue);
                CHECK_ERROR_RETURN_RET_LOG(status != napi_ok, "",
                    "%{public}s: Failed to get boolean value for key %{public}s", __func__, keyStr.c_str());
                return boolValue ? "1" : "0";
            }
            return std::to_string(GetIntArgument(env, value));
        case PropertyValueType::DOUBLE: {
            std::ostringstream oss;
            oss << GetDoubleArgument(env, value);
            return oss.str();
        }
        case PropertyValueType::INT_ARRAY:
            return HandleIntArrayCase(env, value, keyStr);
        case PropertyValueType::DOUBLE_ARRAY:
            return HandleDoubleArrayCase(env, value, keyStr);
        default:
            IMAGE_LOGE("Unsupported type %{public}d!", static_cast<int>(ExifMetadata::GetPropertyValueType(keyStr)));
            return "";
    }
}

// for Exif Input 64K
static std::string GetStringArgumentForModify(napi_env env, napi_value value)
{
    std::string strValue = "";
    size_t bufLength = 0;
    napi_status status = napi_get_value_string_utf8(env, value, nullptr, BUFFER_SIZE_0, &bufLength);
    if (status == napi_ok && bufLength > BUFFER_SIZE_0 && bufLength < INPUT_MAX_64K) {
        char *buffer = reinterpret_cast<char *>(malloc((bufLength + TERMINATOR_SIZE) * sizeof(char)));
        if (buffer == nullptr) {
            IMAGE_LOGE("No memory");
            return strValue;
        }

        status = napi_get_value_string_utf8(env, value, buffer, bufLength + TERMINATOR_SIZE, &bufLength);
        if (status == napi_ok) {
            IMAGE_LOGD("Get Success");
            strValue.assign(buffer, 0, bufLength + TERMINATOR_SIZE);
        }
        if (buffer != nullptr) {
            free(buffer);
            buffer = nullptr;
        }
    }
    return strValue;
}

static void ImageSourceCallbackRoutine(napi_env env, ImageSourceAsyncContext* &context, const napi_value &valueParam,
    bool codeAsNumber = false)
{
    napi_value result[NUM_2] = {0};
    napi_value retVal;
    napi_value callback = nullptr;

    napi_get_undefined(env, &result[NUM_0]);
    napi_get_undefined(env, &result[NUM_1]);

    if (context == nullptr) {
        IMAGE_LOGE("context is nullptr");
        return;
    }

    if (context->status == SUCCESS) {
        result[NUM_1] = valueParam;
    } else if (context->errMsgArray.size() > 0) {
        for (const auto &[errorCode, errMsg] : context->errMsgArray) {
            // ERR_IMAGE_EMULATOR_UNSUPPORT is always reported with a number code, like on the other APIs.
            bool asNumber = codeAsNumber || errorCode == static_cast<int32_t>(ERR_IMAGE_EMULATOR_UNSUPPORT);
            ImageNapiUtils::CreateErrorObj(env, result[NUM_0], errorCode, errMsg, asNumber);
        }
    } else if (context->errMsg.size() > 0) {
        napi_create_string_utf8(env, context->errMsg.c_str(), NAPI_AUTO_LENGTH, &result[NUM_0]);
    } else {
        IMAGE_LOGD("error status, no message");
        napi_create_string_utf8(env, "error status, no message", NAPI_AUTO_LENGTH, &result[NUM_0]);
    }

    if (context->deferred) {
        if (context->status == SUCCESS) {
            napi_resolve_deferred(env, context->deferred, result[NUM_1]);
        } else {
            napi_reject_deferred(env, context->deferred, result[NUM_0]);
        }
    } else {
        IMAGE_LOGD("call callback function");
        napi_get_reference_value(env, context->callbackRef, &callback);
        napi_call_function(env, nullptr, callback, NUM_2, result, &retVal);
        napi_delete_reference(env, context->callbackRef);
    }

    napi_delete_async_work(env, context->work);
    
    if (context != nullptr) {
        delete context;
        context = nullptr;
    }
}

static void ImageSourceCallbackWithErrorObj(napi_env env,
    ImageSourceAsyncContext* &context, const napi_value &val)
{
    napi_value result[NUM_2] = {0};

    if (context == nullptr) {
        IMAGE_LOGE("context is nullptr");
        return;
    }

    if (context->status == SUCCESS) {
        napi_get_undefined(env, &result[NUM_0]);
        result[NUM_1] = val;
    } else {
        std::string errMsg = (context->errMsg.size() > 0) ? context->errMsg : "error status, no message";
        IMAGE_LOGD("Operation failed code:%{public}d, msg:%{public}s",
            context->status, errMsg.c_str());
        ImageNapiUtils::CreateErrorObj(env, result[NUM_0], context->status, errMsg);
        napi_get_undefined(env, &result[NUM_1]);
    }

    if (context->deferred) {
        if (context->status == SUCCESS) {
            napi_resolve_deferred(env, context->deferred, result[NUM_1]);
        } else {
            napi_reject_deferred(env, context->deferred, result[NUM_0]);
        }
    } else {
        napi_value retVal;
        napi_value callback = nullptr;
        IMAGE_LOGD("call callback function");
        napi_get_reference_value(env, context->callbackRef, &callback);
        napi_call_function(env, nullptr, callback, NUM_2, result, &retVal);
        napi_delete_reference(env, context->callbackRef);
    }

    napi_delete_async_work(env, context->work);

    delete context;
    context = nullptr;
}

std::vector<std::string> GetStringArrayArgument(napi_env env, napi_value object)
{
    std::vector<std::string> keyStrArray;
    uint32_t arrayLen = 0;
    napi_status status = napi_get_array_length(env, object, &arrayLen);
    if (status != napi_ok) {
        IMAGE_LOGE("Get array length failed: %{public}d", status);
        return keyStrArray;
    }

    for (uint32_t i = 0; i < arrayLen; i++) {
        napi_value element;
        if (napi_get_element(env, object, i, &element) == napi_ok) {
            keyStrArray.emplace_back(ImageNapiUtils::GetStringArgument(env, element));
        }
    }

    IMAGE_LOGD("Get string argument success.");
    return keyStrArray;
}

std::vector<std::pair<std::string, std::string>> GetRecordArgument(napi_env env, napi_value object)
{
    std::vector<std::pair<std::string, std::string>> kVStrArray;
    napi_value recordNameList = nullptr;
    uint32_t recordCount = 0;
    napi_status status = napi_get_property_names(env, object, &recordNameList);
    if (status != napi_ok) {
        IMAGE_LOGE("Get recordNameList property names failed %{public}d", status);
        return kVStrArray;
    }
    status = napi_get_array_length(env, recordNameList, &recordCount);
    if (status != napi_ok) {
        IMAGE_LOGE("Get recordNameList array length failed %{public}d", status);
        return kVStrArray;
    }

    napi_value recordName = nullptr;
    napi_value recordValue = nullptr;
    for (uint32_t i = 0; i < recordCount; ++i) {
        status = napi_get_element(env, recordNameList, i, &recordName);
        if (status != napi_ok) {
            IMAGE_LOGE("Get recordName element failed %{public}d", status);
            continue;
        }
        std::string keyStr = ImageNapiUtils::GetStringArgument(env, recordName);
        status = napi_get_named_property(env, object, keyStr.c_str(), &recordValue);
        if (status != napi_ok) {
            IMAGE_LOGE("Get recordValue name property failed %{public}d", status);
            continue;
        }
        std::string valueStr = ImageNapiUtils::GetStringArgument(env, recordValue);
        kVStrArray.push_back(std::make_pair(keyStr, valueStr));
    }

    IMAGE_LOGD("Get record argument success.");
    return kVStrArray;
}

static void ProcessPropertyValue(napi_env env, napi_value propertyValue,
    const std::string& keyStr, MetadataValue& metadataValue)
{
    if (ExifMetadata::GetPropertyValueType(keyStr) == PropertyValueType::BLOB) {
        void* arrayBufferData = nullptr;
        size_t arrayBufferSize = 0;
        if (napi_get_arraybuffer_info(env, propertyValue, &arrayBufferData, &arrayBufferSize) != napi_ok) {
            IMAGE_LOGE("Get property %{public}s arraybuffer failed", keyStr.c_str());
            return;
        }
        metadataValue.bufferValue.resize(arrayBufferSize);
        uint8_t* source = static_cast<uint8_t*>(arrayBufferData);
        std::copy(source, source + arrayBufferSize, metadataValue.bufferValue.begin());
    } else {
        std::string valueStr = GetExifValueArgumentForKey(env, propertyValue, keyStr);
        if (!valueStr.empty()) {
            metadataValue.stringValue = valueStr;
        }
    }
}

static void ProcessMetadataProperty(napi_env env, napi_value propertyNamesArray, napi_value metadataObj,
    uint32_t index, std::vector<MetadataValue>& metadataKVArray)
{
    napi_value propertyName = nullptr;
    if (napi_get_element(env, propertyNamesArray, index, &propertyName) != napi_ok) {
        IMAGE_LOGE("Get property name at index %{public}u failed", index);
        return;
    }
    std::string stringArgument = ImageNapiUtils::GetStringArgument(env, propertyName);
    const std::set<std::string> internalProps = {"_napiwrapper", "__nativePtr", "__cached__"};
    if (internalProps.find(stringArgument) != internalProps.end()) {
        return;
    }
    std::string keyStr = MetadataToPropertyKey(stringArgument);

    napi_value propertyValue = nullptr;
    if (napi_get_property(env, metadataObj, propertyName, &propertyValue) != napi_ok) {
        IMAGE_LOGE("Get property %{public}s failed", keyStr.c_str());
        return;
    }
    MetadataValue metadataValue;
    metadataValue.key = keyStr;
    ProcessPropertyValue(env, propertyValue, keyStr, metadataValue);
    if (ExifMetadata::GetPropertyValueType(keyStr) != PropertyValueType::BLOB || !metadataValue.bufferValue.empty()) {
        metadataKVArray.push_back(metadataValue);
    }
}

static void ProcessMetadataProperties(napi_env env, napi_value metadataObj, const std::string& metadataType,
    std::vector<MetadataValue>& metadataKVArray)
{
    napi_value propertyNames = nullptr;
    if (napi_get_property_names(env, metadataObj, &propertyNames) != napi_ok) {
        IMAGE_LOGE("Get %{public}s properties failed", metadataType.c_str());
        return;
    }
    uint32_t propertyCount = 0;
    if (napi_get_array_length(env, propertyNames, &propertyCount) != napi_ok) {
        IMAGE_LOGE("Get %{public}s property count failed", metadataType.c_str());
        return;
    }
    for (uint32_t i = 0; i < propertyCount; i++) {
        ProcessMetadataProperty(env, propertyNames, metadataObj, i, metadataKVArray);
    }
}

static void ProcessMetadataType(napi_env env, napi_value imageMetadataObj, const std::string& metadataType,
    std::vector<MetadataValue>& metadataKVArray, bool &hasSupportMetadata)
{
    napi_value metadataObj = nullptr;
    if (napi_get_named_property(env, imageMetadataObj, metadataType.c_str(), &metadataObj) != napi_ok) {
        IMAGE_LOGD("%{public}s property not found, skipping", metadataType.c_str());
        return;
    }
    napi_valuetype valueType;
    if (napi_typeof(env, metadataObj, &valueType) != napi_ok || valueType != napi_object) {
        IMAGE_LOGE("%{public}s is not an object", metadataType.c_str());
        return;
    }
    ProcessMetadataProperties(env, metadataObj, metadataType, metadataKVArray);
    hasSupportMetadata = true;
}

static bool hasSpecificMetadata(napi_env env, napi_value imageMetadataObj,
    const std::vector<std::string>& metadataTypes)
{
    for (const auto& metadataType : metadataTypes) {
        napi_value metadataObj = nullptr;
        if (napi_get_named_property(env, imageMetadataObj, metadataType.c_str(), &metadataObj) != napi_ok) {
            IMAGE_LOGD("%{public}s property not found, skipping", metadataType.c_str());
            continue;
        }
        napi_valuetype valueType;
        if (napi_typeof(env, metadataObj, &valueType) != napi_ok || valueType != napi_object) {
            IMAGE_LOGE("%{public}s is not an object", metadataType.c_str());
            continue;
        }
        return true;
    }
    return false;
}

std::vector<MetadataValue> GetImageMetadataArgument(napi_env env, napi_value imageMetadataObj, bool &hasSupportMetadata)
{
    std::vector<MetadataValue> metadataKVArray;
    static const std::vector<std::string> metadataTypes = {"exifMetadata", "makerNoteHuaweiMetadata"};
    for (const auto& metadataType : metadataTypes) {
        ProcessMetadataType(env, imageMetadataObj, metadataType, metadataKVArray, hasSupportMetadata);
    }
    IMAGE_LOGD("Successfully processed %{public}zu metadata properties", metadataKVArray.size());
    return metadataKVArray;
}

napi_status SetValueString(napi_env env, std::string keyStr, std::string valueStr, napi_value &object)
{
    napi_value value = nullptr;
    napi_status status;
    if (valueStr != "") {
        status = napi_create_string_utf8(env, valueStr.c_str(), valueStr.length(), &value);
        if (status != napi_ok) {
            IMAGE_LOGE("Set Value failed %{public}d", status);
            return napi_invalid_arg;
        }
    } else {
        status = napi_get_null(env, &value);
        if (status != napi_ok) {
            IMAGE_LOGE("Set null failed %{public}d", status);
            return napi_invalid_arg;
        }
    }
    status = napi_set_named_property(env, object, keyStr.c_str(), value);
    if (status != napi_ok) {
        IMAGE_LOGE("Set Key failed %{public}d", status);
        return napi_invalid_arg;
    }
    IMAGE_LOGD("Set string value success.");
    return napi_ok;
}

napi_value SetRecordParametersInfo(napi_env env, std::vector<std::pair<std::string, std::string>> recordParameters)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status = napi_create_object(env, &result);
    if (status != napi_ok) {
        IMAGE_LOGE("Create record failed %{public}d", status);
        return result;
    }

    for (size_t index = 0; index < recordParameters.size(); ++index) {
        status = SetValueString(env, recordParameters[index].first, recordParameters[index].second, result);
        if (status != napi_ok) {
            IMAGE_LOGE("Set current record parameter failed %{public}d", status);
            continue;
        }
    }

    IMAGE_LOGD("Set record parameters info success.");
    return result;
}

napi_value CreateModifyErrorArray(napi_env env, const ImageSourceAsyncContext *context)
{
    napi_value result = nullptr;
    napi_status status = napi_create_array_with_length(env, context->errMsgArray.size(), &result);
    if (status != napi_ok) {
        IMAGE_LOGE("Malloc array buffer failed %{public}d", status);
        return result;
    }

    uint32_t index = 0;
    for (auto it = context->errMsgArray.begin(); it != context->errMsgArray.end(); ++it) {
        napi_value errMsgVal;
        napi_get_undefined(env, &errMsgVal);
        if (it->first == ERR_MEDIA_WRITE_PARCEL_FAIL) {
            if (context->fdIndex != INVALID_FD) {
                ImageNapiUtils::CreateErrorObj(env, errMsgVal, it->first,
                    "Failed to write EXIF data to the file. The file may be read-only or inaccessible. exif key: " +
                    it->second);
            } else if (context->sourceBuffer != nullptr && context->sourceBufferSize != 0) {
                ImageNapiUtils::CreateErrorObj(env, errMsgVal, it->first,
                    "Failed to write EXIF data because in-memory image sources do not support metadata modification. "
                    "exif key: " + it->second);
            } else {
                ImageNapiUtils::CreateErrorObj(env, errMsgVal, it->first,
                    "Failed to write EXIF data to the image source. exif key: " + it->second);
            }
        } else if (it->first == ERR_MEDIA_OUT_OF_RANGE) {
            ImageNapiUtils::CreateErrorObj(env, errMsgVal, it->first,
                "The EXIF value is out of the supported range. exif key: " + it->second);
        } else if (it->first == ERR_IMAGE_DECODE_EXIF_UNSUPPORT) {
            ImageNapiUtils::CreateErrorObj(env, errMsgVal, it->first,
                "Failed to modify the EXIF property because the EXIF data or requested EXIF key is not supported. "
                "exif key: " + it->second);
        } else if (it->first == ERR_MEDIA_VALUE_INVALID) {
            ImageNapiUtils::CreateErrorObj(env, errMsgVal, it->first, it->second);
        } else {
            ImageNapiUtils::CreateErrorObj(env, errMsgVal, ERROR,
                "There is generic napi failure! exif key: " + it->second);
        }
        status = napi_set_element(env, result, index, errMsgVal);
        if (status != napi_ok) {
            IMAGE_LOGE("Add error message to array failed %{public}d", status);
            continue;
        }
        ++index;
    }

    IMAGE_LOGD("Create modify error array success.");
    return result;
}

napi_value CreateObtainErrorArray(napi_env env, std::multimap<std::int32_t, std::string> errMsgArray)
{
    napi_value result = nullptr;
    napi_status status = napi_create_array_with_length(env, errMsgArray.size(), &result);
    if (status != napi_ok) {
        IMAGE_LOGE("Malloc array buffer failed %{public}d", status);
        return result;
    }

    uint32_t index = 0;
    for (auto it = errMsgArray.begin(); it != errMsgArray.end(); ++it) {
        napi_value errMsgVal;
        napi_get_undefined(env, &errMsgVal);
        ImageNapiUtils::CreateErrorObj(env, errMsgVal, it->first, it->second);
        status = napi_set_element(env, result, index, errMsgVal);
        if (status != napi_ok) {
            IMAGE_LOGE("Add error message to array failed %{public}d", status);
            continue;
        }
        ++index;
    }

    IMAGE_LOGD("Create obtain error array success.");
    return result;
}

napi_value CreateMetadataErrorArray(napi_env env, const ImageSourceAsyncContext *context)
{
    napi_value result = nullptr;
    napi_status status = napi_create_array_with_length(env, context->errMsgArray.size(), &result);
    if (status != napi_ok) {
        IMAGE_LOGE("Malloc array buffer failed %{public}d", status);
        return result;
    }

    uint32_t index = 0;
    for (auto it = context->errMsgArray.begin(); it != context->errMsgArray.end(); ++it) {
        napi_value errMsgVal;
        napi_get_undefined(env, &errMsgVal);
        if (it->first == ERR_IMAGE_SOURCE_DATA) {
            ImageNapiUtils::CreateErrorObj(env, errMsgVal, IMAGE_SOURCE_UNSUPPORTED_MIMETYPE,
                "Unsupported MIME type. The requested metadata is not available for this image source.");
        } else if (context->typeArray == nullptr) {
            ImageNapiUtils::CreateErrorObj(env, errMsgVal, IMAGE_SOURCE_UNSUPPORTED_METADATA,
                "No readable metadata was found in the image.");
        } else {
            ImageNapiUtils::CreateErrorObj(env, errMsgVal, IMAGE_SOURCE_UNSUPPORTED_METADATA,
                "The requested metadata type is not supported or is not available in the image.");
        }
        status = napi_set_element(env, result, index, errMsgVal);
        if (status != napi_ok) {
            IMAGE_LOGE("Add error message to array failed %{public}d", status);
            continue;
        }
        ++index;
    }

    return result;
}

ImageSourceNapi::ImageSourceNapi():env_(nullptr)
{   }

ImageSourceNapi::~ImageSourceNapi()
{
    IMAGE_LOGD("%{public}s IN", __func__);
    release();
}

struct ImageConstructorInfo {
    std::string className;
    napi_ref* classRef;
    napi_callback constructor;
    const napi_property_descriptor* property;
    size_t propertyCount;
    const napi_property_descriptor* staticProperty;
    size_t staticPropertyCount;
};

static napi_value DoInit(napi_env env, napi_value exports, struct ImageConstructorInfo info)
{
    napi_value constructor = nullptr;
    napi_status status = napi_define_class(env, info.className.c_str(), NAPI_AUTO_LENGTH,
        info.constructor, nullptr, info.propertyCount, info.property, &constructor);
    if (status != napi_ok) {
        IMAGE_LOGE("define class fail");
        return nullptr;
    }

    status = napi_create_reference(env, constructor, NUM_1, info.classRef);
    if (status != napi_ok) {
        IMAGE_LOGE("create reference fail");
        return nullptr;
    }
    auto ctorContext = new NapiConstructorContext();
    ctorContext->env_ = env;
    ctorContext->ref_ = *(info.classRef);
    napi_add_env_cleanup_hook(env, ImageNapiUtils::CleanUpConstructorContext, ctorContext);

    napi_value global = nullptr;
    status = napi_get_global(env, &global);
    if (status != napi_ok) {
        IMAGE_LOGE("Init:get global fail");
        return nullptr;
    }

    status = napi_set_named_property(env, global, info.className.c_str(), constructor);
    if (status != napi_ok) {
        IMAGE_LOGE("Init:set global named property fail");
        return nullptr;
    }

    status = napi_set_named_property(env, exports, info.className.c_str(), constructor);
    if (status != napi_ok) {
        IMAGE_LOGE("set named property fail");
        return nullptr;
    }

    status = napi_define_properties(env, exports, info.staticPropertyCount, info.staticProperty);
    if (status != napi_ok) {
        IMAGE_LOGE("define properties fail");
        return nullptr;
    }
    return exports;
}

std::vector<napi_property_descriptor> ImageSourceNapi::RegisterNapi()
{
    std::vector<napi_property_descriptor> properties = {
        DECLARE_NAPI_FUNCTION("getImageInfo", GetImageInfo),
        DECLARE_NAPI_FUNCTION("getImageInfoSync", GetImageInfoSync),
        DECLARE_NAPI_FUNCTION("writeImageMetadata", WriteImageMetadata),
        DECLARE_NAPI_FUNCTION("modifyImageProperty", ModifyImageProperty),
        DECLARE_NAPI_FUNCTION("modifyImageProperties", ModifyImageProperty),
        DECLARE_NAPI_FUNCTION("modifyImagePropertiesEnhanced", ModifyImagePropertiesEnhanced),
        DECLARE_NAPI_FUNCTION("readImageMetadata", ReadImageMetadata),
        DECLARE_NAPI_FUNCTION("readImageMetadataByType", ReadImageMetadataByType),
        DECLARE_NAPI_FUNCTION("createImageRawData", CreateImageRawData),
        DECLARE_NAPI_FUNCTION("getImageProperty", GetImageProperty),
        DECLARE_NAPI_FUNCTION("getImagePropertySync", GetImagePropertySync),
        DECLARE_NAPI_FUNCTION("getImageProperties", GetImageProperty),
        DECLARE_NAPI_FUNCTION("getDelayTimeList", GetDelayTime),
        DECLARE_NAPI_FUNCTION("getDisposalTypeList", GetDisposalType),
        DECLARE_NAPI_FUNCTION("getFrameCount", GetFrameCount),
        DECLARE_NAPI_FUNCTION("createPixelMapList", CreatePixelMapList),
        DECLARE_NAPI_FUNCTION("createPixelMap", CreatePixelMap),
        DECLARE_NAPI_FUNCTION("createPixelMapSync", CreatePixelMapSync),
        DECLARE_NAPI_FUNCTION("createPixelMapUsingAllocator", CreatePixelMapUsingAllocator),
        DECLARE_NAPI_FUNCTION("createPixelMapUsingAllocatorSync", CreatePixelMapUsingAllocatorSync),
        DECLARE_NAPI_FUNCTION("createWideGamutSdrPixelMap", CreateWideGamutSdrPixelMap),
        DECLARE_NAPI_FUNCTION("updateData", UpdateData),
        DECLARE_NAPI_FUNCTION("release", Release),
        DECLARE_NAPI_FUNCTION("isJpegProgressive", IsJpegProgressive),
        DECLARE_NAPI_GETTER("supportedFormats", GetSupportedFormats),
        DECLARE_NAPI_FUNCTION("modifyImageAllProperties", ModifyImageAllProperties),
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
        DECLARE_NAPI_FUNCTION("createPicture", CreatePicture),
        DECLARE_NAPI_FUNCTION("createPictureAtIndex", CreatePictureAtIndex),
        DECLARE_NAPI_FUNCTION("createThumbnail", CreateThumbnail),
        DECLARE_NAPI_FUNCTION("createThumbnailSync", CreateThumbnailSync),
#endif
    };

    return properties;
}

napi_value ImageSourceNapi::Init(napi_env env, napi_value exports)
{
    std::vector<napi_property_descriptor> props = ImageSourceNapi::RegisterNapi();
    napi_property_descriptor static_prop[] = {
        DECLARE_NAPI_STATIC_FUNCTION("createImageSource", CreateImageSource),
        DECLARE_NAPI_STATIC_FUNCTION("CreateIncrementalSource", CreateIncrementalSource),
        DECLARE_NAPI_STATIC_FUNCTION("getImageSourceSupportedFormats", GetImageSourceSupportedFormats),
        DECLARE_NAPI_PROPERTY("PixelMapFormat",
            ImageNapiUtils::CreateEnumTypeObject(env, napi_number, sPixelMapFormatMap)),
        DECLARE_NAPI_PROPERTY("PropertyKey", ImageNapiUtils::CreateEnumTypeObject(env, napi_string, sPropertyKeyMap)),
        DECLARE_NAPI_PROPERTY("DngPropertyKey", ImageNapiUtils::CreateEnumTypeObject(env, napi_string, sDngKeyMap)),
        DECLARE_NAPI_PROPERTY("TiffPropertyKey", ImageNapiUtils::CreateEnumTypeObject(env, napi_string, sTiffKeyMap)),
        DECLARE_NAPI_PROPERTY("JfifPropertyKey", ImageNapiUtils::CreateEnumTypeObject(env, napi_string, sJfifKeyMap)),
        DECLARE_NAPI_PROPERTY("PngPropertyKey", ImageNapiUtils::CreateEnumTypeObject(env, napi_string, sPngKeyMap)),
        DECLARE_NAPI_PROPERTY("ImageFormat", ImageNapiUtils::CreateEnumTypeObject(env, napi_number, sImageFormatMap)),
        DECLARE_NAPI_PROPERTY("AlphaType", ImageNapiUtils::CreateEnumTypeObject(env, napi_number, sAlphaTypeMap)),
        DECLARE_NAPI_PROPERTY("ScaleMode", ImageNapiUtils::CreateEnumTypeObject(env, napi_number, sScaleModeMap)),
        DECLARE_NAPI_PROPERTY("ComponentType",
            ImageNapiUtils::CreateEnumTypeObject(env, napi_number, sComponentTypeMap)),
        DECLARE_NAPI_PROPERTY("DecodingDynamicRange",
            ImageNapiUtils::CreateEnumTypeObject(env, napi_number, sDecodingDynamicRangeMap)),
        DECLARE_NAPI_PROPERTY("ResolutionQuality",
            ImageNapiUtils::CreateEnumTypeObject(env, napi_number, sDecodingResolutionQualityMap)),
        DECLARE_NAPI_PROPERTY("PurgeableMode",
            ImageNapiUtils::CreateEnumTypeObject(env, napi_number, sPurgeableModeMap)),
        DECLARE_NAPI_PROPERTY("AllocatorType",
            ImageNapiUtils::CreateEnumTypeObject(env, napi_number, sAllocatorType)),
        DECLARE_NAPI_PROPERTY("CropAndScaleStrategy",
            ImageNapiUtils::CreateEnumTypeObject(env, napi_number, sCropAndScaleStrategyMap)),
        DECLARE_NAPI_PROPERTY("Orientation",
            ImageNapiUtils::CreateEnumTypeObject(env, napi_number, sOrientationMap)),
        DECLARE_NAPI_PROPERTY("FocusMode",
            ImageNapiUtils::CreateEnumTypeObject(env, napi_number, sFocusModeMap)),
        DECLARE_NAPI_PROPERTY("XmageColorMode",
            ImageNapiUtils::CreateEnumTypeObject(env, napi_number, sXmageColorModeMap)),
        DECLARE_NAPI_PROPERTY("SVGResourceLimitLevel",
            ImageNapiUtils::CreateEnumTypeObject(env, napi_number, sSVGResourceLimitLevelMap)),
    };

    struct ImageConstructorInfo info = {
        .className = CLASS_NAME,
        .classRef = &sConstructor_,
        .constructor = Constructor,
        .property = props.data(),
        .propertyCount = props.size(),
        .staticProperty = static_prop,
        .staticPropertyCount = sizeof(static_prop) / sizeof(static_prop[NUM_0]),
    };
    if (DoInit(env, exports, info)) {
        return nullptr;
    }
    return exports;
}

napi_value ImageSourceNapi::Constructor(napi_env env, napi_callback_info info)
{
    napi_value undefineValue = nullptr;
    napi_get_undefined(env, &undefineValue);

    napi_status status;
    napi_value thisVar = nullptr;
    status = napi_get_cb_info(env, info, nullptr, nullptr, &thisVar, nullptr);
    if (status == napi_ok && thisVar != nullptr) {
        std::unique_ptr<ImageSourceNapi> pImgSrcNapi = std::make_unique<ImageSourceNapi>();
        if (pImgSrcNapi != nullptr) {
            pImgSrcNapi->env_ = env;
            pImgSrcNapi->nativeImgSrc = sImgSrc_;
            if (pImgSrcNapi->nativeImgSrc == nullptr) {
                IMAGE_LOGE("Failed to set nativeImageSource with null. Maybe a reentrancy error");
            }
            pImgSrcNapi->navIncPixelMap_ = sIncPixelMap_;
            sIncPixelMap_ = nullptr;
            sImgSrc_ = nullptr;
            status = napi_wrap_s(env, thisVar, reinterpret_cast<void *>(pImgSrcNapi.get()),
                ImageSourceNapi::Destructor, nullptr, &ImageSourceNapi::NAPI_TYPE_TAG, nullptr);
            if (status == napi_ok) {
                pImgSrcNapi.release();
                return thisVar;
            } else {
                IMAGE_LOGE("Failure wrapping js to native napi");
            }
        }
    }

    return undefineValue;
}

void ImageSourceNapi::Destructor(napi_env env, void *nativeObject, void *finalize)
{
    reinterpret_cast<ImageSourceNapi *>(nativeObject)->nativeImgSrc = nullptr;
    IMAGE_LOGD("ImageSourceNapi::Destructor");
}

napi_value ImageSourceNapi::GetSupportedFormats(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = 0;
    IMAGE_LOGD("GetSupportedFormats IN");

    IMG_JS_ARGS(env, info, status, argCount, nullptr, thisVar);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("fail to napi_get_cb_info"));

    std::unique_ptr<ImageSourceAsyncContext> asyncContext = std::make_unique<ImageSourceAsyncContext>();
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&asyncContext->constructor_));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->constructor_),
        nullptr, IMAGE_LOGE("fail to unwrap context"));
    std::set<std::string> formats;
    uint32_t ret = asyncContext->constructor_->nativeImgSrc->GetSupportedFormats(formats);

    IMG_NAPI_CHECK_RET_D((ret == SUCCESS),
        nullptr, IMAGE_LOGE("fail to get supported formats"));

    napi_create_array(env, &result);
    size_t i = 0;
    for (const std::string& formatStr: formats) {
        napi_value format = nullptr;
        napi_create_string_latin1(env, formatStr.c_str(), formatStr.length(), &format);
        napi_set_element(env, result, i, format);
        i++;
    }
    return result;
}

STATIC_NAPI_VALUE_FUNC(GetImageInfo)
{
    napi_value result = nullptr;
    auto imageInfo = static_cast<ImageInfo*>(data);
    auto rImageSource = static_cast<ImageSource*>(ptr);
    napi_create_object(env, &result);

    napi_value size = nullptr;
    napi_create_object(env, &size);

    napi_value sizeWith = nullptr;
    napi_create_int32(env, imageInfo->size.width, &sizeWith);
    napi_set_named_property(env, size, "width", sizeWith);

    napi_value sizeHeight = nullptr;
    napi_create_int32(env, imageInfo->size.height, &sizeHeight);
    napi_set_named_property(env, size, "height", sizeHeight);

    napi_set_named_property(env, result, "size", size);

    napi_value pixelFormatValue = nullptr;
    napi_create_int32(env, static_cast<int32_t>(imageInfo->pixelFormat), &pixelFormatValue);
    napi_set_named_property(env, result, "pixelFormat", pixelFormatValue);

    napi_value colorSpaceValue = nullptr;
    napi_create_int32(env, static_cast<int32_t>(imageInfo->colorSpace), &colorSpaceValue);
    napi_set_named_property(env, result, "colorSpace", colorSpaceValue);

    napi_value alphaTypeValue = nullptr;
    napi_create_int32(env, static_cast<int32_t>(imageInfo->alphaType), &alphaTypeValue);
    napi_set_named_property(env, result, "alphaType", alphaTypeValue);
    napi_value encodedFormatValue = nullptr;
    napi_create_string_utf8(env, imageInfo->encodedFormat.c_str(), NAPI_AUTO_LENGTH,
        &encodedFormatValue);
    napi_set_named_property(env, result, "mimeType", encodedFormatValue);

    if (rImageSource != nullptr) {
        napi_value isHdrValue = nullptr;
        napi_get_boolean(env, rImageSource->IsHdrImage(), &isHdrValue);
        napi_set_named_property(env, result, "isHdr", isHdrValue);
    }
    return result;
}

STATIC_COMPLETE_FUNC(GetImageInfo)
{
    napi_value result = nullptr;
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    if (context->status == SUCCESS) {
        result = GetImageInfoNapiValue(env, &(context->imageInfo), context->rImageSource.get());
        if (!IMG_IS_OK(status)) {
            context->status = ERROR;
            IMAGE_LOGE("napi_create_int32 failed!");
            napi_get_undefined(env, &result);
        } else {
            context->status = SUCCESS;
        }
    } else {
        napi_get_undefined(env, &result);
    }

    ImageSourceCallbackRoutine(env, context, result);
}

static bool ParseSize(napi_env env, napi_value root, Size* size)
{
    if (size == nullptr) {
        IMAGE_LOGE("size is nullptr");
        return false;
    }
    if (!GET_INT32_BY_NAME(root, "height", size->height)) {
        return false;
    }

    if (!GET_INT32_BY_NAME(root, "width", size->width)) {
        return false;
    }

    return true;
}

static bool ParseRegion(napi_env env, napi_value root, Rect* region)
{
    napi_value tmpValue = nullptr;

    if (region == nullptr) {
        IMAGE_LOGE("region is nullptr");
        return false;
    }

    if (!GET_INT32_BY_NAME(root, "x", region->left)) {
        return false;
    }

    if (!GET_INT32_BY_NAME(root, "y", region->top)) {
        return false;
    }

    if (!GET_NODE_BY_NAME(root, "size", tmpValue)) {
        return false;
    }

    if (!GET_INT32_BY_NAME(tmpValue, "height", region->height)) {
        return false;
    }

    if (!GET_INT32_BY_NAME(tmpValue, "width", region->width)) {
        return false;
    }

    return true;
}

static bool IsAstc(int32_t val)
{
    if (val >= static_cast<int32_t>(PixelFormat::ASTC_4x4) &&
        val <= static_cast<int32_t>(PixelFormat::ASTC_8x8)) {
        return true;
    }
    return false;
}

static bool IsSupportPixelFormat(int32_t val)
{
    if (IsAstc(val)) {
        return true;
    }
    if (val >= static_cast<int32_t>(PixelFormat::UNKNOWN) &&
        val < static_cast<int32_t>(PixelFormat::EXTERNAL_MAX)) {
        return true;
    }

    return false;
}

static PixelFormat ParsePixelFormat(int32_t val)
{
    if (IsAstc(val)) {
        return PixelFormat(val);
    }
    if (val < static_cast<int32_t>(PixelFormat::EXTERNAL_MAX)) {
        return PixelFormat(val);
    }

    return PixelFormat::UNKNOWN;
}

static inline bool IsCropStrategyVaild(int32_t strategy)
{
    return strategy >= static_cast<int32_t>(CropAndScaleStrategy::SCALE_FIRST) &&
        strategy <= static_cast<int32_t>(CropAndScaleStrategy::CROP_FIRST);
}

static AllocatorType ConvertAllocatorType(std::shared_ptr<ImageSource> imageSource, DecodeAllocatorType allocatorType,
    DecodeOptions decodeOpts)
{
    switch (allocatorType) {
        case DecodeAllocatorType::DMA:
            return AllocatorType::DMA_ALLOC;
        case DecodeAllocatorType::SHARE_MEMORY:
            return AllocatorType::SHARE_MEM_ALLOC;
        case DecodeAllocatorType::AUTO:
        default:
            return imageSource->ConvertAutoAllocatorType(decodeOpts);
    }
}

static ResolutionQuality ParseResolutionQuality(napi_env env, napi_value root)
{
    uint32_t resolutionQuality = NUM_0;
    if (!GET_UINT32_BY_NAME(root, "resolutionQuality", resolutionQuality)) {
        IMAGE_LOGD("no resolutionQuality");
        return ResolutionQuality::UNKNOWN;
    }
    if (resolutionQuality <= static_cast<uint32_t>(ResolutionQuality::HIGH) && (resolutionQuality >=
        static_cast<uint32_t>(ResolutionQuality::UNKNOWN))) {
        return ResolutionQuality(resolutionQuality);
    }
    return ResolutionQuality::UNKNOWN;
}

static DecodeDynamicRange ParseDynamicRange(napi_env env, napi_value root)
{
    uint32_t tmpNumber = 0;
    if (!GET_UINT32_BY_NAME(root, "desiredDynamicRange", tmpNumber)) {
        IMAGE_LOGD("no desiredDynamicRange");
        return DecodeDynamicRange::SDR;
    }
    if (tmpNumber <= static_cast<uint32_t>(DecodeDynamicRange::HDR)) {
        return DecodeDynamicRange(tmpNumber);
    }
    return DecodeDynamicRange::SDR;
}

static bool ParsePurgeableMode(napi_env env, napi_value root, DecodeOptions *opts, std::string &error)
{
    napi_value value = nullptr;
    double mode = 0;
    if (napi_get_named_property(env, root, "purgeableMode", &value) == napi_ok) {
        if (ImageNapiUtils::getType(env, value) == napi_undefined) {
            return true;
        }
        if (napi_get_value_double(env, value, &mode) == napi_ok &&
            (mode == static_cast<double>(PurgeableMode::NONE) ||
            mode == static_cast<double>(PurgeableMode::REBUILD))) {
            opts->purgeableMode = static_cast<PurgeableMode>(mode);
            return true;
        }
    }
    IMAGE_LOGE("Invalid purgeableMode");
    error = "DecodeOptions mismatch";
    return false;
}

static bool ParsePixelFormat(napi_env env, napi_value root, const char* name,
                             DecodeOptions* opts, std::string &error)
{
    uint32_t tmpNumber = 0;
    if (!GET_UINT32_BY_NAME(root, name, tmpNumber)) {
        IMAGE_LOGD("no %{public}s", name);
    } else {
        if (IsSupportPixelFormat(tmpNumber)) {
            if (strcmp(name, "desiredPixelFormat") == 0) {
                opts->desiredPixelFormat = ParsePixelFormat(tmpNumber);
            } else if (strcmp(name, "photoDesiredPixelFormat") == 0) {
                opts->photoDesiredPixelFormat = ParsePixelFormat(tmpNumber);
            }
        } else {
            IMAGE_LOGD("Invalid %{public}s %{public}d", name, tmpNumber);
            error = "DecodeOptions mismatch";
            return false;
        }
    }
    return true;
}

static bool hasNamedProperty(napi_env env, napi_value object, std::string name)
{
    bool res = false;
    return (napi_has_named_property(env, object, name.c_str(), &res) == napi_ok) && res;
}

static bool ParseDecodeOptions2(napi_env env, napi_value root, DecodeOptions* opts, std::string &error)
{
    if (!ParsePixelFormat(env, root, "desiredPixelFormat", opts, error)
        || !ParsePixelFormat(env, root, "photoDesiredPixelFormat", opts, error)) {
        return false;
    }

    int32_t cropAndScaleNum = 0;
    if (GET_INT32_BY_NAME(root, "cropAndScaleStrategy", cropAndScaleNum) && IsCropStrategyVaild(cropAndScaleNum)) {
        IMAGE_LOGD("The strategy has taken effect");
        opts->cropAndScaleStrategy = CropAndScaleStrategy(cropAndScaleNum);
    }

    if (!GET_INT32_BY_NAME(root, "fitDensity", opts->fitDensity)) {
        IMAGE_LOGD("no fitDensity");
    }

    if (GET_UINT32_BY_NAME(root, "fillColor", opts->SVGOpts.fillColor.color)) {
        opts->SVGOpts.fillColor.isValidColor = true;
        IMAGE_LOGD("fillColor %{public}x", opts->SVGOpts.fillColor.color);
    } else {
        IMAGE_LOGD("no fillColor");
    }

    if (GET_UINT32_BY_NAME(root, "SVGResize", opts->SVGOpts.SVGResize.resizePercentage)) {
        opts->SVGOpts.SVGResize.isValidPercentage = true;
        IMAGE_LOGD("SVGResize percentage %{public}x", opts->SVGOpts.SVGResize.resizePercentage);
    } else {
        IMAGE_LOGD("no SVGResize percentage");
    }
    napi_value nDesiredColorSpace = nullptr;
    if (napi_get_named_property(env, root, "desiredColorSpace", &nDesiredColorSpace) == napi_ok) {
        opts->desiredColorSpaceInfo = OHOS::ColorManager::GetColorSpaceByJSObject(env, nDesiredColorSpace);
        IMAGE_LOGD("desiredColorSpace parse finished");
    }
    if (opts->desiredColorSpaceInfo == nullptr) {
        IMAGE_LOGD("no desiredColorSpace");
    }
    opts->desiredDynamicRange = ParseDynamicRange(env, root);
    opts->resolutionQuality = ParseResolutionQuality(env, root);

    napi_value nPixelmap = nullptr;
    if (hasNamedProperty(env, root, "reusePixelMap")) {
        if (napi_get_named_property(env, root, "reusePixelMap", &nPixelmap) == napi_ok) {
            std::shared_ptr<PixelMap> rPixelmap = PixelMapNapi::GetPixelMap(env, nPixelmap);
            opts->reusePixelmap = rPixelmap;
            IMAGE_LOGD("reusePixelMap parse finished");
        }
    }
    return true;
}

static bool ParseDecodeOptions(napi_env env, napi_value root, DecodeOptions* opts,
    uint32_t* pIndex, std::string &error, bool parsePurgeable = true)
{
    napi_value tmpValue = nullptr;

    if (!ImageNapiUtils::GetUint32ByName(env, root, "index", pIndex)) {
        IMAGE_LOGD("no index");
    }

    if (opts == nullptr) {
        IMAGE_LOGE("opts is nullptr");
        return false;
    }

    if (parsePurgeable && !ParsePurgeableMode(env, root, opts, error)) {
        return false;
    }

    if (!GET_UINT32_BY_NAME(root, "sampleSize", opts->sampleSize)) {
        IMAGE_LOGD("no sampleSize");
    }

    if (!GET_UINT32_BY_NAME(root, "rotate", opts->rotateNewDegrees)) {
        IMAGE_LOGD("no rotate");
    } else {
        if (opts->rotateNewDegrees >= 0 &&
            opts->rotateNewDegrees <= 360) { // 360 is the maximum rotation angle.
            opts->rotateDegrees = static_cast<float>(opts->rotateNewDegrees);
        } else {
            IMAGE_LOGD("Invalid rotate %{public}d", opts->rotateNewDegrees);
            error = "DecodeOptions mismatch";
            return false;
        }
    }

    if (!GET_BOOL_BY_NAME(root, "editable", opts->editable)) {
        IMAGE_LOGD("no editable");
    }

    if (!GET_NODE_BY_NAME(root, "desiredSize", tmpValue)) {
        IMAGE_LOGD("no desiredSize");
    } else {
        if (!ParseSize(env, tmpValue, &(opts->desiredSize))) {
            IMAGE_LOGD("ParseSize error");
        }
    }

    if (!GET_NODE_BY_NAME(root, "desiredRegion", tmpValue)) {
        IMAGE_LOGD("no desiredRegion");
    } else {
        if (!ParseRegion(env, tmpValue, &(opts->CropRect))) {
            IMAGE_LOGD("ParseRegion error");
        }
    }
    return ParseDecodeOptions2(env, root, opts, error);
}

static bool ParseDecodeOptionsForThumbnail(napi_env env, napi_value root, DecodingOptionsForThumbnail *opts)
{
    if (opts == nullptr) {
        IMAGE_LOGE("opts is nullptr");
        return false;
    }

    if (!GET_BOOL_BY_NAME(root, "generateThumbnailIfAbsent", opts->generateThumbnailIfAbsent)) {
        IMAGE_LOGD("no generateThumbnailIfAbsent, use default value: true");
    }

    napi_value tmpValue = nullptr;
    if (!GET_NODE_BY_NAME(root, "maxGeneratedPixelDimension", tmpValue)) {
        opts->maxGeneratedPixelDimension = DEFAULT_MAX_GENERATE_SIZE;
        IMAGE_LOGD("no maxGeneratedPixelDimension, use default value: 512");
    } else {
        if (!ImageNapiUtils::GetInt32ByName(env, root, "maxGeneratedPixelDimension",
            &opts->maxGeneratedPixelDimension)) {
            opts->maxGeneratedPixelDimension = DEFAULT_MAX_GENERATE_SIZE;
            IMAGE_LOGD("maxGeneratedPixelDimension get failed, use default value: 512");
        }
    }
    return true;
}

static std::string FileUrlToRawPath(const std::string &path)
{
    if (path.size() > FILE_URL_PREFIX.size() &&
        (path.compare(0, FILE_URL_PREFIX.size(), FILE_URL_PREFIX) == 0)) {
        return path.substr(FILE_URL_PREFIX.size());
    }
    return path;
}

static void parseSourceOptions(napi_env env, napi_value root, SourceOptions* opts)
{
    if (!ImageNapiUtils::GetInt32ByName(env, root, "sourceDensity", &(opts->baseDensity))) {
        IMAGE_LOGD("no sourceDensity");
    }

    int32_t pixelFormat = 0;
    if (!ImageNapiUtils::GetInt32ByName(env, root, "sourcePixelFormat", &pixelFormat)) {
        IMAGE_LOGD("no sourcePixelFormat");
    } else {
        opts->pixelFormat = static_cast<PixelFormat>(pixelFormat);
        IMAGE_LOGI("sourcePixelFormat:%{public}d", static_cast<int32_t>(opts->pixelFormat));
    }

    napi_value tmpValue = nullptr;
    if (!GET_NODE_BY_NAME(root, "sourceSize", tmpValue)) {
        IMAGE_LOGD("no sourceSize");
    } else {
        if (!ParseSize(env, tmpValue, &(opts->size))) {
            IMAGE_LOGD("ParseSize error");
        }
        IMAGE_LOGD("sourceSize:(%{public}d, %{public}d)", opts->size.width, opts->size.height);
    }
    int32_t svgResourceLimitLevel = 0;
    if (ImageNapiUtils::GetInt32ByName(env, root, "svgResourceLimitLevel", &svgResourceLimitLevel)) {
        if (!ImageSystemProperties::IsSystemApp()) {
            IMAGE_LOGE("SVGResourceLimitLevel is a system interface, non-system app not allowed");
        } else if (svgResourceLimitLevel >= NUM_0 && svgResourceLimitLevel <= NUM_3) {
            opts->svgResourceLimitLevel = static_cast<SVGResourceLimitLevel>(svgResourceLimitLevel);
            IMAGE_LOGI("SVGResourceLimitLevel parsed: %{public}d", svgResourceLimitLevel);
        } else {
            IMAGE_LOGE("SVGResourceLimitLevel invalid: %{public}d", svgResourceLimitLevel);
        }
    }
}
static void PrepareNapiEnv(napi_env env)
{
    napi_value globalValue;
    napi_get_global(env, &globalValue);
    napi_value func;
    napi_get_named_property(env, globalValue, "requireNapi", &func);

    napi_value imageInfo;
    napi_create_string_utf8(env, "multimedia.image", NAPI_AUTO_LENGTH, &imageInfo);
    napi_value funcArgv[1] = { imageInfo };
    napi_value returnValue;
    napi_call_function(env, globalValue, func, 1, funcArgv, &returnValue);
}

static bool parseRawFileItem(napi_env env, napi_value argValue, std::string item, int32_t* value)
{
    napi_value nItem;
    if (napi_get_named_property(env, argValue, item.c_str(), &nItem) != napi_ok) {
        IMAGE_LOGE("Failed to parse RawFileDescriptor item %{public}s", item.c_str());
        return false;
    }
    if (napi_get_value_int32(env, nItem, value) != napi_ok) {
        IMAGE_LOGE("Failed to get RawFileDescriptor item %{public}s value", item.c_str());
        return false;
    }
    return true;
}

static bool isRawFileDescriptor(napi_env env, napi_value argValue, ImageSourceAsyncContext* context)
{
    if (env == nullptr || argValue == nullptr || context == nullptr) {
        IMAGE_LOGE("isRawFileDescriptor invalid input");
        return false;
    }
    if (!hasNamedProperty(env, argValue, "fd") ||
        !hasNamedProperty(env, argValue, "offset") ||
        !hasNamedProperty(env, argValue, "length")) {
        IMAGE_LOGD("RawFileDescriptor mismatch");
        return false;
    }
    if (parseRawFileItem(env, argValue, "fd", &(context->rawFileInfo.fd)) &&
        parseRawFileItem(env, argValue, "offset", &(context->rawFileInfo.offset)) &&
        parseRawFileItem(env, argValue, "length", &(context->rawFileInfo.length))) {
        return true;
    }

    IMAGE_LOGE("Failed to parse RawFileDescriptor item");
    return false;
}

static std::unique_ptr<ImageSource> CreateNativeImageSource(napi_env env, napi_value argValue,
    SourceOptions &opts, ImageSourceAsyncContext* context)
{
    std::unique_ptr<ImageSource> imageSource = nullptr;
    uint32_t errorCode = ERR_MEDIA_INVALID_VALUE;
    napi_status status;

    auto inputType = ImageNapiUtils::getType(env, argValue);
    if (napi_string == inputType) { // File Path
        if (!ImageNapiUtils::GetUtf8String(env, argValue, context->pathName)) {
            IMAGE_LOGE("fail to get pathName");
            return imageSource;
        }
        context->pathName = FileUrlToRawPath(context->pathName);
        context->pathNameLength = context->pathName.size();
        imageSource = ImageSource::CreateImageSource(context->pathName, opts, errorCode);
    } else if (napi_number == inputType) { // Fd
        napi_get_value_int32(env, argValue, &context->fdIndex);
        IMAGE_LOGD("CreateImageSource fdIndex is [%{public}d]", context->fdIndex);
        imageSource = ImageSource::CreateImageSource(context->fdIndex, opts, errorCode);
    } else if (isRawFileDescriptor(env, argValue, context)) {
        IMAGE_LOGE(
            "CreateImageSource RawFileDescriptor fd: %{public}d, offset: %{public}d, length: %{public}d",
            context->rawFileInfo.fd, context->rawFileInfo.offset, context->rawFileInfo.length);
        int32_t offset = context->rawFileInfo.offset;
        int32_t length = context->rawFileInfo.length;
        if (offset < 0 || length <= 0) {
            IMAGE_LOGE("CreateImageSource invalid offset: %{public}d or length: %{public}d", offset, length);
            return imageSource;
        }
        int64_t fileSize = static_cast<int64_t>(offset) + static_cast<int64_t>(length);
        if (fileSize > INT32_MAX) {
            IMAGE_LOGE("CreateImageSource fileSize overflow, offset: %{public}d, length: %{public}d", offset, length);
            return imageSource;
        }
        imageSource = ImageSource::CreateImageSource(context->rawFileInfo.fd,
            offset, static_cast<int32_t>(fileSize), opts, errorCode);
    } else { // Input Buffer
        uint32_t refCount = NUM_1;
        napi_ref arrayRef = nullptr;
        napi_create_reference(env, argValue, refCount, &arrayRef);
        status = napi_get_arraybuffer_info(env, argValue, &(context->sourceBuffer), &(context->sourceBufferSize));
        if (status != napi_ok) {
            napi_delete_reference(env, arrayRef);
            IMAGE_LOGE("fail to get arraybufferinfo");
            return nullptr;
        }
        imageSource = ImageSource::CreateImageSource(static_cast<uint8_t *>(context->sourceBuffer),
            context->sourceBufferSize, opts, errorCode);
        napi_delete_reference(env, arrayRef);
    }
    return imageSource;
}

napi_value ImageSourceNapi::CreateImageSource(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_2] = {0};
    size_t argCount = 2;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));
    NAPI_ASSERT(env, argCount > 0, "No arg!");

    std::unique_ptr<ImageSourceAsyncContext> asyncContext = std::make_unique<ImageSourceAsyncContext>();
    SourceOptions opts;
    if (argCount > NUM_1) {
        parseSourceOptions(env, argValue[NUM_1], &opts);
    }
    std::unique_ptr<ImageSource> imageSource = CreateNativeImageSource(env, argValue[NUM_0],
        opts, asyncContext.get());
    if (imageSource == nullptr) {
        IMAGE_LOGE("CreateImageSourceExec error");
        napi_get_undefined(env, &result);
        return result;
    }

    {
        std::lock_guard<std::mutex> lock(imageSourceCrossThreadMutex_);
        filePath_ = asyncContext->pathName;
        fileDescriptor_ = asyncContext->fdIndex;
        fileBuffer_ = asyncContext->sourceBuffer;
        fileBufferSize_ = asyncContext->sourceBufferSize;
    }

    napi_value constructor = nullptr;
    status = napi_get_reference_value(env, sConstructor_, &constructor);
    if (IMG_IS_OK(status)) {
        sImgSrc_ = std::move(imageSource);
        status = napi_new_instance(env, constructor, NUM_0, nullptr, &result);
    }
    if (!IMG_IS_OK(status)) {
        IMAGE_LOGE("New instance could not be obtained");
        napi_get_undefined(env, &result);
    }
    return result;
}

napi_value ImageSourceNapi::CreateImageSourceComplete(napi_env env, napi_status status, void *data)
{
    napi_value constructor = nullptr;
    napi_value result = nullptr;

    IMAGE_LOGD("CreateImageSourceComplete IN");
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    if (context == nullptr) {
        return result;
    }
    status = napi_get_reference_value(env, sConstructor_, &constructor);
    if (IMG_IS_OK(status)) {
        sImgSrc_ = context->rImageSource;
        status = napi_new_instance(env, constructor, NUM_0, nullptr, &result);
    }

    if (!IMG_IS_OK(status)) {
        context->status = ERROR;
        IMAGE_LOGE("New instance could not be obtained");
        napi_get_undefined(env, &result);
    }
    return result;
}

napi_value ImageSourceNapi::CreateIncrementalSource(napi_env env, napi_callback_info info)
{
    napi_value globalValue;
    napi_get_global(env, &globalValue);
    napi_value func;
    bool cond = napi_get_named_property(env, globalValue, "requireNapi", &func) != napi_ok;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "%{public}s property not found, skipping", __func__);

    napi_value imageInfo;
    napi_create_string_utf8(env, "multimedia.image", NAPI_AUTO_LENGTH, &imageInfo);
    napi_value funcArgv[1] = { imageInfo };
    napi_value returnValue;
    napi_call_function(env, globalValue, func, 1, funcArgv, &returnValue);

    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    IMAGE_LOGD("CreateIncrementalSource IN");

    napi_value thisVar = nullptr;
    napi_value argValue[NUM_2] = {0};
    size_t argCount = NUM_2;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));

    uint32_t errorCode = 0;
    IncrementalSourceOptions incOpts;
    if (argCount == NUM_2) {
        parseSourceOptions(env, argValue[NUM_1], &(incOpts.sourceOptions));
    }

    incOpts.incrementalMode = IncrementalMode::INCREMENTAL_DATA;
    std::unique_ptr<ImageSource> imageSource = ImageSource::CreateIncrementalImageSource(incOpts, errorCode);
    if (imageSource == nullptr) {
        IMAGE_LOGE("%{public}s error", __func__);
        napi_get_undefined(env, &result);
        return result;
    }
    DecodeOptions decodeOpts;
    std::unique_ptr<IncrementalPixelMap> incPixelMap = imageSource->CreateIncrementalPixelMap(0, decodeOpts, errorCode);
    IMAGE_LOGD("CreateIncrementalImageSource end");
    if (errorCode != SUCCESS) {
        IMAGE_LOGE("CreateIncrementalImageSource error");
        napi_get_undefined(env, &result);
        return result;
    }
    napi_value constructor = nullptr;
    status = napi_get_reference_value(env, sConstructor_, &constructor);
    if (IMG_IS_OK(status)) {
        sImgSrc_ = std::move(imageSource);
        sIncPixelMap_ = std::move(incPixelMap);
        status = napi_new_instance(env, constructor, NUM_0, nullptr, &result);
    }
    if (!IMG_IS_OK(status)) {
        IMAGE_LOGE("New instance could not be obtained");
        napi_get_undefined(env, &result);
    }
    return result;
}

napi_value ImageSourceNapi::GetImageSourceSupportedFormats(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    std::set<std::string> formats;
    uint32_t ret = ImageSource::GetSupportedFormats(formats);
    IMG_NAPI_CHECK_RET_D((ret == SUCCESS), result, IMAGE_LOGE("Fail to get decode supported formats"));
    napi_create_array(env, &result);
    size_t count = 0;
    for (const std::string& formatStr: formats) {
        napi_value format = nullptr;
        napi_create_string_latin1(env, formatStr.c_str(), formatStr.length(), &format);
        napi_set_element(env, result, count, format);
        count++;
    }
    return result;
}

napi_value ImageSourceNapi::GetImageInfo(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("ImageSourceNapi::GetImageInfo");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    int32_t refCount = 1;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_2] = {0};
    size_t argCount = 2;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMAGE_LOGD("GetImageInfo argCount is [%{public}zu]", argCount);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));
    std::unique_ptr<ImageSourceAsyncContext> asyncContext = std::make_unique<ImageSourceAsyncContext>();
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&asyncContext->constructor_));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->constructor_),
        nullptr, IMAGE_LOGE("fail to unwrap context"));
    asyncContext->rImageSource = asyncContext->constructor_->nativeImgSrc;

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rImageSource),
        nullptr, IMAGE_LOGE("empty native pixelmap"));
    IMAGE_LOGD("GetImageInfo argCount is [%{public}zu]", argCount);
    if (argCount == NUM_1 && ImageNapiUtils::getType(env, argValue[NUM_0]) == napi_function) {
        IMAGE_LOGD("GetImageInfo arg0 getType is [%{public}u]", ImageNapiUtils::getType(env, argValue[NUM_0]));
        napi_create_reference(env, argValue[NUM_0], refCount, &asyncContext->callbackRef);
    } else if (argCount == NUM_1 && ImageNapiUtils::getType(env, argValue[NUM_0]) == napi_number) {
        napi_get_value_uint32(env, argValue[NUM_0], &asyncContext->index);
    } else if (argCount == NUM_2 && ImageNapiUtils::getType(env, argValue[NUM_0]) == napi_number
                && ImageNapiUtils::getType(env, argValue[NUM_1]) == napi_function) {
        IMAGE_LOGD("GetImageInfo arg0 getType is [%{public}u]", ImageNapiUtils::getType(env, argValue[NUM_0]));
        IMAGE_LOGD("GetImageInfo arg1 getType is [%{public}u]", ImageNapiUtils::getType(env, argValue[NUM_1]));
        napi_get_value_uint32(env, argValue[NUM_0], &asyncContext->index);
        napi_create_reference(env, argValue[NUM_1], refCount, &asyncContext->callbackRef);
    }

    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }

    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "GetImageInfo",
        [](napi_env env, void *data) {
            IMAGE_LOGD("[ImageSourceNapi]GetImageInfo IN");
            auto context = static_cast<ImageSourceAsyncContext*>(data);
            int index = (context->index >= NUM_0) ? context->index : NUM_0;
            context->status = context->rImageSource->GetImageInfo(index, context->imageInfo);
            if (context->status != SUCCESS) {
                context->errMsg = "Failed to get image information.";
                IMAGE_LOGE("GetImageInfo failed: ret=%{public}u, index=%{public}d.", context->status, index);
            }
            context->rImageSource->IsHdrImage();
            IMAGE_LOGD("[ImageSourceNapi]GetImageInfo OUT");
        }, GetImageInfoComplete, asyncContext, asyncContext->work);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        nullptr, IMAGE_LOGE("fail to create async work"));
    return result;
}

napi_value ImageSourceNapi::GetImageInfoSync(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_1] = {0};
    size_t argCount = NUM_1;
    uint32_t index = 0;
    uint32_t ret = SUCCESS;

    IMAGE_LOGD("[ImageSourceNapi]GetImageInfoSync IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMAGE_LOGD("GetImageInfoSync argCount is [%{public}zu]", argCount);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));

    ImageSourceNapi *imageSourceNapi = nullptr;
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG, reinterpret_cast<void**>(&imageSourceNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, imageSourceNapi),
        nullptr, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, imageSourceNapi->nativeImgSrc),
        nullptr, IMAGE_LOGE("empty native pixelmap"));

    if (argCount == NUM_1 && ImageNapiUtils::getType(env, argValue[NUM_0]) == napi_number) {
        napi_get_value_uint32(env, argValue[NUM_0], &index);
    }

    if (imageSourceNapi->nativeImgSrc != nullptr) {
        ImageInfo imageinfo;
        ret = imageSourceNapi->nativeImgSrc->GetImageInfo(index, imageinfo);
        if (ret == SUCCESS) {
            result = GetImageInfoNapiValue(env, &imageinfo, imageSourceNapi->nativeImgSrc.get());
        }
    } else {
        IMAGE_LOGE("native imageSourceNapi is nullptr!");
    }
    IMAGE_LOGD("[ImageSourceNapi]GetImageInfoSync OUT");
    return result;
}

static std::shared_ptr<PixelMap> CreatePixelMapInner(ImageSourceNapi *thisPtr,
    std::shared_ptr<ImageSource> imageSource, uint32_t index, DecodeOptions decodeOpts, uint32_t &status)
{
    if (thisPtr == nullptr || imageSource == nullptr) {
        IMAGE_LOGE("Invailed args");
        status = ERROR;
    }

    std::shared_ptr<PixelMap> pixelMap;
#if defined(_WIN32) || defined(_APPLE) || defined(ANDROID_PLATFORM) || defined(IOS_PLATFORM)
    auto incPixelMap = (thisPtr == nullptr) ? nullptr : thisPtr->GetIncrementalPixelMap();
    if (incPixelMap != nullptr) {
        IMAGE_LOGD("Get Incremental PixelMap!!!");
        pixelMap = incPixelMap;
    } else
#endif
    {
        decodeOpts.invokeType = JS_INTERFACE;
        pixelMap = (imageSource == nullptr) ? nullptr : imageSource->CreatePixelMapEx((index >= NUM_0) ? index : NUM_0,
            decodeOpts, status);
    }

    if (status != SUCCESS || !IMG_NOT_NULL(pixelMap)) {
        IMAGE_LOGE("Create PixelMap error");
    }

    return pixelMap;
}

static void CreatePixelMapExecute(napi_env env, void *data)
{
    IMAGE_LOGD("[ImageSourceNapi]CreatePixelMapExecute IN");
    if (data == nullptr) {
        IMAGE_LOGE("data is nullptr");
        return;
    }
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    if (context == nullptr) {
        IMAGE_LOGE("empty context");
        return;
    }

    if (context->errMsg.size() > 0) {
        IMAGE_LOGE("mismatch args");
        context->status = ERROR;
        return;
    }

    context->rPixelMap = CreatePixelMapInner(context->constructor_, context->rImageSource,
        context->index, context->decodeOpts, context->status);

    if (context->status != SUCCESS) {
        Image_ErrorCode apiErrorCode = ConvertToErrorCode(context->status);
        context->errMsg = GetDecodeErrorMsg(context->status, apiErrorCode,
            "The image data or requested decode configuration is not supported.");
        if (context->status == ERR_IMAGE_EMULATOR_UNSUPPORT) {
            // Report the emulator-unsupported error code instead of a message-only rejection.
            context->errMsgArray.emplace(apiErrorCode, context->errMsg);
            context->errMsg.clear();
        }
        IMAGE_LOGE("CreatePixelMap failed: ret=%{public}u, index=%{public}u.",
            context->status, context->index);
    }
    IMAGE_LOGD("[ImageSourceNapi]CreatePixelMapExecute OUT");
}

static void CreateWideGamutSdrPixelMapExecute(napi_env env, void *data)
{
    IMAGE_LOGD("[ImageSourceNapi]CreateWideGamutSdrPixelMapExecute IN");
    if (data == nullptr) {
        IMAGE_LOGE("data is nullptr");
        return;
    }
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    if (context == nullptr) {
        IMAGE_LOGE("empty context");
        return;
    }
    if (context->errMsg.size() > 0) {
        IMAGE_LOGE("mismatch args");
        context->status = ERROR;
        return;
    }
    context->decodeOpts.isCreateWideGamutSdrPixelMap = true;
    context->decodeOpts.desiredDynamicRange = DecodeDynamicRange::AUTO;
    context->decodeOpts.allocatorType = AllocatorType::DMA_ALLOC;
    context->rPixelMap = CreatePixelMapInner(context->constructor_, context->rImageSource,
        context->index, context->decodeOpts, context->status);
    if (context->status != SUCCESS) {
        Image_ErrorCode apiErrorCode = ConvertToErrorCode(context->status);
        std::string apiErrorMsg = GetDecodeErrorMsg(context->status, apiErrorCode,
            "The image data cannot be decoded as a wide-gamut SDR PixelMap.");
        context->errMsgArray.emplace(apiErrorCode, apiErrorMsg);
        IMAGE_LOGE("CreateWideGamutSdrPixelMap failed: ret=%{public}u, index=%{public}u.",
            context->status, context->index);
    }
    IMAGE_LOGD("[ImageSourceNapi]CreateWideGamutSdrPixelMapExecute OUT");
}

static void CreatePixelMapUsingAllocatorExecute(napi_env env, void *data)
{
    IMAGE_LOGD("[ImageSourceNapi]CreatePixelMapUsingAllocatorExecute IN");
    if (data == nullptr) {
        IMAGE_LOGE("data is nullptr");
        return;
    }
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    if (context == nullptr) {
        IMAGE_LOGE("empty context");
        return;
    }
    context->rPixelMap = CreatePixelMapInner(context->constructor_, context->rImageSource,
        context->index, context->decodeOpts, context->status);
    if (context->status != SUCCESS) {
        Image_ErrorCode apiErrorCode = ConvertToErrorCode(context->status);
        std::string apiErrorMsg = GetDecodeErrorMsg(context->status, apiErrorCode,
            "The image data or requested allocator configuration is not supported.");
        context->errMsgArray.emplace(apiErrorCode, apiErrorMsg);
        IMAGE_LOGE("CreatePixelMapUsingAllocator failed: ret=%{public}u, index=%{public}u.",
            context->status, context->index);
    }
    IMAGE_LOGD("[ImageSourceNapi]CreatePixelMapUsingAllocatorExecute OUT");
}

static void CreatePixelMapComplete(napi_env env, napi_status status, void *data)
{
    IMAGE_LOGD("[ImageSourceNapi]CreatePixelMapComplete IN");
    if (data == nullptr) {
        IMAGE_LOGE("data is nullptr");
        return;
    }
    napi_value result = nullptr;
    auto context = static_cast<ImageSourceAsyncContext*>(data);

    if (context->status == SUCCESS) {
        result = PixelMapNapi::CreatePixelMap(env, context->rPixelMap);
    } else {
        napi_get_undefined(env, &result);
    }
    IMAGE_LOGD("[ImageSourceNapi]CreatePixelMapComplete OUT");
    ImageSourceCallbackRoutine(env, context, result);
}

static void CreateThumbnailComplete(napi_env env, napi_status status, void *data)
{
    IMAGE_LOGD("[ImageSourceNapi]CreateThumbnailComplete IN");
    napi_value result = nullptr;
    auto context = static_cast<ImageSourceAsyncContext*>(data);

    if (context->status == SUCCESS) {
        result = PixelMapNapi::CreatePixelMap(env, context->rPixelMap);
    } else {
        napi_get_undefined(env, &result);
    }
    IMAGE_LOGD("[ImageSourceNapi]CreateThumbnailComplete OUT");
    ImageSourceCallbackRoutine(env, context, result, true);
}

static napi_value CreatePixelMapCompleteSync(napi_env env, napi_status status, ImageSourceSyncContext *context)
{
    IMAGE_LOGD("CreatePixelMapCompleteSync IN");
    napi_value result = nullptr;

    if (context->status == SUCCESS) {
        result = PixelMapNapi::CreatePixelMap(env, context->rPixelMap);
    } else {
        napi_get_undefined(env, &result);
    }
    IMAGE_LOGD("CreatePixelMapCompleteSync OUT");
    return result;
}

static napi_value CreatePixelMapThrowErrorCompleteSync(napi_env env, napi_status status,
    ImageSourceSyncContext *context)
{
    napi_value result = nullptr;
    for (const auto &[errorCode, errMsg] : context->errMsgArray) {
        // ERR_IMAGE_EMULATOR_UNSUPPORT is thrown as a BusinessError with a number code, like on the other APIs.
        // The other codes keep the plain Error they have always thrown.
        bool codeAsNumber = errorCode == static_cast<int32_t>(ERR_IMAGE_EMULATOR_UNSUPPORT);
        ImageNapiUtils::ThrowExceptionError(env, errorCode, errMsg, codeAsNumber);
    }
    if (context->status == SUCCESS) {
        result = PixelMapNapi::CreatePixelMap(env, context->rPixelMap);
    } else {
        napi_get_undefined(env, &result);
    }
    return result;
}

// Finish a synchronous decode: wrap the PixelMap, or throw when an error code was recorded.
static napi_value CompleteCreatePixelMapSync(napi_env env, napi_status status, ImageSourceSyncContext *context)
{
    if (context->errMsgArray.empty()) {
        return CreatePixelMapCompleteSync(env, status, context);
    }
    return CreatePixelMapThrowErrorCompleteSync(env, status, context);
}

static napi_value CreateThumbnailSyncComplete(napi_env env, napi_status status,
    ImageSourceSyncContext *context)
{
    napi_value result = nullptr;
    if (context->status == SUCCESS) {
        result = PixelMapNapi::CreatePixelMap(env, context->rPixelMap);
    } else {
        napi_get_undefined(env, &result);
    }

    if (context->status != SUCCESS) {
        for (const auto &[errorCode, errMsg] : context->errMsgArray) {
            ImageNapiUtils::ThrowExceptionError(env, errorCode, errMsg, true);
        }
    }
    return result;
}

napi_value ImageSourceNapi::CreatePixelMap(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    int32_t refCount = 1;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_2] = {0};
    size_t argCount = NUM_2;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, thisVar), nullptr, IMAGE_LOGE("fail to get thisVar"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));

    std::unique_ptr<ImageSourceAsyncContext> asyncContext = std::make_unique<ImageSourceAsyncContext>();

    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&asyncContext->constructor_));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->constructor_),
        nullptr, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->constructor_->nativeImgSrc),
        nullptr, IMAGE_LOGE("fail to unwrap nativeImgSrc"));
    asyncContext->rImageSource = asyncContext->constructor_->nativeImgSrc;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rImageSource),
        nullptr, IMAGE_LOGE("empty native rImageSource"));

    if (argCount == NUM_0) {
        IMAGE_LOGD("CreatePixelMap with no arg");
    } else if (argCount == NUM_1 || argCount == NUM_2) {
        if (ImageNapiUtils::getType(env, argValue[NUM_0]) == napi_object) {
            if (!ParseDecodeOptions(env, argValue[NUM_0], &(asyncContext->decodeOpts),
                                    &(asyncContext->index), asyncContext->errMsg)) {
                IMAGE_LOGE("DecodeOptions mismatch");
            }
        }
        if (ImageNapiUtils::getType(env, argValue[argCount - 1]) == napi_function) {
            napi_create_reference(env, argValue[argCount - 1], refCount, &asyncContext->callbackRef);
        }
    } else {
        IMAGE_LOGE("argCount mismatch");
        return result;
    }
    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }

    ImageNapiUtils::HicheckerReport();
    IMG_CREATE_CREATE_ASYNC_WORK_WITH_QOS(env, status, "CreatePixelMap", CreatePixelMapExecute,
        CreatePixelMapComplete, asyncContext, asyncContext->work, napi_qos_user_initiated);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        nullptr, IMAGE_LOGE("fail to create async work"));
    return result;
}

napi_value ImageSourceNapi::CreatePixelMapSync(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("[ImageSourceNapi]CreatePixelMapSync IN");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_1] = {0};
    size_t argCount = NUM_1;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, thisVar), nullptr, IMAGE_LOGE("fail to get thisVar"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));

    std::unique_ptr<ImageSourceSyncContext> syncContext = std::make_unique<ImageSourceSyncContext>();
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&syncContext->constructor_));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, syncContext->constructor_),
        nullptr, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, syncContext->constructor_->nativeImgSrc),
        nullptr, IMAGE_LOGE("fail to unwrap nativeImgSrc"));

    if (argCount == NUM_0) {
        IMAGE_LOGD("CreatePixelMap with no arg");
    } else if (argCount == NUM_1) {
        if (ImageNapiUtils::getType(env, argValue[NUM_0]) == napi_object) {
            if (!ParseDecodeOptions(env, argValue[NUM_0], &(syncContext->decodeOpts),
                                    &(syncContext->index), syncContext->errMsg)) {
                IMAGE_LOGE("DecodeOptions mismatch");
                syncContext->errMsg = "DecodeOptions mismatch";
                return result;
            }
        }
    }

    syncContext->rPixelMap = CreatePixelMapInner(syncContext->constructor_, syncContext->constructor_->nativeImgSrc,
        syncContext->index, syncContext->decodeOpts, syncContext->status);

    if (syncContext->status != SUCCESS) {
        Image_ErrorCode apiErrorCode = ConvertToErrorCode(syncContext->status);
        syncContext->errMsg = GetDecodeErrorMsg(syncContext->status, apiErrorCode,
            "The image data or requested decode configuration is not supported.");
        IMAGE_LOGE("CreatePixelMapSync failed: ret=%{public}u, index=%{public}u.",
            syncContext->status, syncContext->index);
        if (syncContext->status == ERR_IMAGE_EMULATOR_UNSUPPORT) {
            // Report the emulator-unsupported error code instead of returning undefined silently.
            syncContext->errMsgArray.emplace(ConvertToErrorCode(syncContext->status), syncContext->errMsg);
        }
    }
    result = CompleteCreatePixelMapSync(env, status, static_cast<ImageSourceSyncContext*>((syncContext).get()));

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        nullptr, IMAGE_LOGE("fail to create PixelMap"));
    IMAGE_LOGD("[ImageSourceNapi]CreatePixelMapSync OUT");
    return result;
}

napi_value ImageSourceNapi::CreateWideGamutSdrPixelMap(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    size_t argCount = NUM_0;
    napi_value argValue[NUM_2] = {0};
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, thisVar), nullptr, IMAGE_LOGE("fail to get thisVar"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));
    std::unique_ptr<ImageSourceAsyncContext> asyncContext = std::make_unique<ImageSourceAsyncContext>();
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&asyncContext->constructor_));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->constructor_),
        nullptr, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->constructor_->nativeImgSrc),
        nullptr, IMAGE_LOGE("fail to unwrap nativeImgSrc"));
    asyncContext->rImageSource = asyncContext->constructor_->nativeImgSrc;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rImageSource),
        nullptr, IMAGE_LOGE("empty native rImageSource"));

    if (argCount == 1 && ImageNapiUtils::getType(env, argValue[0]) == napi_function) {
        napi_create_reference(env, argValue[0], 1, &asyncContext->callbackRef);
    } else if (argCount > 1) {
        IMAGE_LOGE("Too many arguments");
        return result;
    }
    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }
    ImageNapiUtils::HicheckerReport();
    IMG_CREATE_CREATE_ASYNC_WORK_WITH_QOS(env, status, "CreateWideGamutSdrPixelMap", CreateWideGamutSdrPixelMapExecute,
        CreatePixelMapComplete, asyncContext, asyncContext->work, napi_qos_user_initiated);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        nullptr, IMAGE_LOGE("fail to create async work"));
    return result;
}

bool CheckAndSetAllocatorType(std::shared_ptr<ImageSource> imageSource, DecodeOptions &decodeOpts,
    int32_t allocatorType)
{
    decodeOpts.isAppUseAllocator = true;
    decodeOpts.allocatorType = ConvertAllocatorType(imageSource, DecodeAllocatorType(allocatorType), decodeOpts);
    if (decodeOpts.allocatorType == AllocatorType::SHARE_MEM_ALLOC && imageSource->IsDecodeHdrImage(decodeOpts)) {
        IMAGE_LOGE("%{public}s Hdr image can not use share memory.", __func__);
        return false;
    } else if (imageSource->IsSvgUseDma(decodeOpts)) {
        IMAGE_LOGE("%{public}s Svg image can not use dma.", __func__);
        return false;
    }
    return true;
}

napi_value ImageSourceNapi::CreatePixelMapUsingAllocator(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[TWO_ARGS] = {0};
    size_t argCount = TWO_ARGS;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, thisVar), nullptr, IMAGE_LOGE("Fail to get thisVar."));
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("Fail to napi_get_cb_info."));
    std::unique_ptr<ImageSourceAsyncContext> asyncContext = std::make_unique<ImageSourceAsyncContext>();
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&asyncContext->constructor_));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->constructor_),
        nullptr, IMAGE_LOGE("Fail to unwrap context."));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->constructor_->nativeImgSrc),
        nullptr, IMAGE_LOGE("Fail to unwrap nativeImgSrc."));
    asyncContext->rImageSource = asyncContext->constructor_->nativeImgSrc;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rImageSource),
        nullptr, IMAGE_LOGE("Empty native rImageSource."));
    if (argCount > 0) {
        if (ImageNapiUtils::getType(env, argValue[DECODE_OPTS_INDEX_0]) == napi_object) {
            if (!ParseDecodeOptions(env, argValue[DECODE_OPTS_INDEX_0], &(asyncContext->decodeOpts),
                &(asyncContext->index), asyncContext->errMsg)) {
                IMAGE_LOGE("DecodeOptions mismatch");
                return ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER,
                    "DecodeOptions mismatch.");
            }
        } else {
            return ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER, "DecodingOption type does not match.");
        }
    }
    int32_t allocatorType = 0;
    if (argCount == TWO_ARGS) {
        if (ImageNapiUtils::getType(env, argValue[ALLOCATOR_TYPE_INDEX_1]) == napi_number) {
            napi_get_value_int32(env, argValue[ALLOCATOR_TYPE_INDEX_1], &allocatorType);
        } else {
            return ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER, "AllocatorType type does not match.");
        }
    }
    if (!asyncContext->rImageSource->IsSupportAllocatorType(asyncContext->decodeOpts,
        static_cast<int32_t>(allocatorType))) {
        return ImageNapiUtils::ThrowExceptionError(env, IMAGE_SOURCE_UNSUPPORTED_ALLOCATOR_TYPE,
            "Unsupported allocator type.");
    }
    IMAGE_LOGD("%{public}s allocator type is %{public}d.", __func__, asyncContext->decodeOpts.allocatorType);
    napi_create_promise(env, &(asyncContext->deferred), &result);
    ImageNapiUtils::HicheckerReport();
    IMG_CREATE_CREATE_ASYNC_WORK_WITH_QOS(env, status, "CreatePixelMap", CreatePixelMapUsingAllocatorExecute,
        CreatePixelMapComplete, asyncContext, asyncContext->work, napi_qos_user_initiated);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("Fail to create async work."));
    return result;
}

napi_value ImageSourceNapi::CreatePixelMapUsingAllocatorSync(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("[ImageSourceNapi]CreatePixelMapUsingAllocatorSync IN");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[TWO_ARGS] = {0};
    size_t argCount = TWO_ARGS;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, thisVar), nullptr, IMAGE_LOGE("Fail to get thisVar."));
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("Fail to napi_get_cb_info."));

    std::unique_ptr<ImageSourceSyncContext> syncContext = std::make_unique<ImageSourceSyncContext>();
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&syncContext->constructor_));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, syncContext->constructor_),
        nullptr, IMAGE_LOGE("Fail to unwrap context."));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, syncContext->constructor_->nativeImgSrc),
        nullptr, IMAGE_LOGE("Fail to unwrap nativeImgSrc."));
    if (argCount > 0) {
        if (ImageNapiUtils::getType(env, argValue[DECODE_OPTS_INDEX_0]) == napi_object) {
            if (!ParseDecodeOptions(env, argValue[DECODE_OPTS_INDEX_0], &(syncContext->decodeOpts),
                &(syncContext->index), syncContext->errMsg)) {
                IMAGE_LOGE("DecodeOptions mismatch");
                return ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER,
                    "DecodeOptions mismatch.");
            }
        } else {
            return ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER, "DecodingOption type does not match.");
        }
    }
    int32_t allocatorType = 0;
    if (argCount == TWO_ARGS) {
        if (ImageNapiUtils::getType(env, argValue[ALLOCATOR_TYPE_INDEX_1]) == napi_number) {
            napi_get_value_int32(env, argValue[ALLOCATOR_TYPE_INDEX_1], &allocatorType);
        } else {
            return ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER, "AllocatorType type does not match.");
        }
    }
    if (!syncContext->constructor_->nativeImgSrc->IsSupportAllocatorType(syncContext->decodeOpts,
        static_cast<int32_t>(allocatorType))) {
        return ImageNapiUtils::ThrowExceptionError(env, IMAGE_SOURCE_UNSUPPORTED_ALLOCATOR_TYPE,
            "Unsupported allocator type.");
    }
    IMAGE_LOGD("%{public}s allocator type is %{public}d.", __func__, syncContext->decodeOpts.allocatorType);
    syncContext->rPixelMap = CreatePixelMapInner(syncContext->constructor_, syncContext->constructor_->nativeImgSrc,
        syncContext->index, syncContext->decodeOpts, syncContext->status);
    if (syncContext->status != SUCCESS) {
        Image_ErrorCode apiErrorCode = ConvertToErrorCode(syncContext->status);
        std::string apiErrorMsg = GetDecodeErrorMsg(syncContext->status, apiErrorCode,
            "The image data or requested allocator configuration is not supported.");
        syncContext->errMsgArray.emplace(apiErrorCode, apiErrorMsg);
        IMAGE_LOGE("CreatePixelMapUsingAllocatorSync failed: ret=%{public}u, index=%{public}u.",
            syncContext->status, syncContext->index);
    }
    result = CreatePixelMapThrowErrorCompleteSync(env, status,
        static_cast<ImageSourceSyncContext*>((syncContext).get()));

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("Fail to create PixelMap."));
    IMAGE_LOGD("[ImageSourceNapi]CreatePixelMapUsingAllocatorSync OUT");
    return result;
}

static bool ParsePropertyOptions(napi_env env, napi_value root, ImageSourceAsyncContext* context)
{
    napi_value tmpValue = nullptr;
    if (!GET_UINT32_BY_NAME(root, "index", context->index)) {
        IMAGE_LOGD("no index");
        return false;
    }
    if (!GET_NODE_BY_NAME(root, "defaultValue", tmpValue)) {
        IMAGE_LOGD("no defaultValue");
    } else {
        if (tmpValue != nullptr) {
            context->defaultValueStr = ImageNapiUtils::GetStringArgument(env, tmpValue);
        }
    }
    return true;
}

static void ModifyImagePropertyComplete(napi_env env, napi_status status, ImageSourceAsyncContext *context)
{
    if (context == nullptr) {
        IMAGE_LOGE("context is nullptr");
        return;
    }

    napi_value result[NUM_2] = {0};
    napi_get_undefined(env, &result[NUM_0]);
    napi_get_undefined(env, &result[NUM_1]);
    napi_value retVal;
    napi_value callback = nullptr;
    if (context->isBatch) {
        result[NUM_0] = CreateModifyErrorArray(env, context);
    } else {
        if (context->status == ERR_MEDIA_WRITE_PARCEL_FAIL) {
            if (context->fdIndex != -1) {
                ImageNapiUtils::CreateErrorObj(env, result[NUM_0], context->status,
                    "Failed to write EXIF data to the file. The file may be read-only or inaccessible.");
            } else if (context->sourceBuffer != nullptr && context->sourceBufferSize != 0) {
                ImageNapiUtils::CreateErrorObj(env, result[NUM_0], context->status,
                    "Failed to write EXIF data because in-memory image sources do not support metadata modification.");
            } else {
                ImageNapiUtils::CreateErrorObj(env, result[0], context->status,
                    "Failed to write EXIF data to the image source.");
            }
        } else if (context->status == ERR_MEDIA_OUT_OF_RANGE) {
            const std::string errMsg = context->errMsg.empty() ?
                "The EXIF value is out of the supported range." : context->errMsg;
            ImageNapiUtils::CreateErrorObj(env, result[NUM_0], context->status,
                errMsg);
        } else if (context->status == ERR_IMAGE_DECODE_EXIF_UNSUPPORT) {
            ImageNapiUtils::CreateErrorObj(env, result[NUM_0], context->status,
                "Failed to modify the image property because the EXIF data or requested EXIF key is not supported.");
        } else if (context->status == ERR_MEDIA_VALUE_INVALID) {
            ImageNapiUtils::CreateErrorObj(env, result[NUM_0], context->status, context->errMsg);
        }
    }

    if (context->deferred) {
        if (context->status == SUCCESS) {
            napi_resolve_deferred(env, context->deferred, result[NUM_1]);
        } else {
            napi_reject_deferred(env, context->deferred, result[NUM_0]);
        }
    } else {
        IMAGE_LOGD("call callback function");
        napi_get_reference_value(env, context->callbackRef, &callback);
        napi_call_function(env, nullptr, callback, NUM_2, result, &retVal);
        napi_delete_reference(env, context->callbackRef);
    }

    napi_delete_async_work(env, context->work);

    delete context;
    context = nullptr;
}

static void WriteImageMetadataComplete(napi_env env, napi_status status, ImageSourceAsyncContext *context)
{
    if (context == nullptr) {
        IMAGE_LOGE("context is nullptr");
        return;
    }

    napi_value result[NUM_2] = {0};
    napi_get_undefined(env, &result[NUM_0]);
    napi_get_undefined(env, &result[NUM_1]);

    if (context->status == SUCCESS) {
        napi_resolve_deferred(env, context->deferred, result[NUM_1]);
    } else {
        const auto &[errCode, errMsg] = ImageErrorConvert::ModifyImagePropertyArrayMakeErrMsg(context->status,
            context->errMsg);
        ImageNapiUtils::CreateErrorObj(env, result[NUM_0], errCode, errMsg);
        napi_reject_deferred(env, context->deferred, result[NUM_0]);
    }

    napi_delete_async_work(env, context->work);
    delete context;
    context = nullptr;
    IMAGE_LOGD("WriteImageMetadataComplete end.");
}

static void GenerateErrMsg(ImageSourceAsyncContext *context, std::string &errMsg)
{
    if (context == nullptr) {
        return;
    }
    switch (context->status) {
        case ERR_IMAGE_DECODE_EXIF_UNSUPPORT:
            errMsg = "The image does not support EXIF decoding.";
            break;
        case ERROR:
            errMsg = "The operation failed.";
            break;
        case ERR_SHAMEM_DATA_ABNORMAL:
            errMsg = "The shared memory data is abnormal.";
            break;
        case ERR_IMAGE_DATA_ABNORMAL:
            errMsg = "The image data is abnormal.";
            break;
        case ERR_IMAGE_DATA_UNSUPPORT:
            errMsg = "The image data is not supported.";
            break;
        case ERR_IMAGE_TOO_LARGE:
            errMsg = "The image data is too large. This status code is thrown when an error occurs during "
                "the process of checking size.";
            break;
        case ERR_IMAGE_SOURCE_DATA:
            errMsg = "The image source data is incorrect.";
            break;
        case ERR_IMAGE_SOURCE_DATA_INCOMPLETE:
            errMsg = "The image source data is incomplete.";
            break;
        case ERR_IMAGE_MISMATCHED_FORMAT:
            errMsg = "The image format does not match.";
            break;
        case ERR_IMAGE_UNKNOWN_FORMAT:
            errMsg = "Unknown image format.";
            break;
        case ERR_MEDIA_FORMAT_UNSUPPORT:
            errMsg = "The media format is not supported.";
            break;
        case ERR_IMAGE_INVALID_PARAMETER:
            errMsg = "Invalid image parameter.";
            break;
        case ERR_IMAGE_DECODE_FAILED:
            errMsg = "Failed to decode the image.";
            break;
        case ERR_IMAGE_PLUGIN_CREATE_FAILED:
            errMsg = "Failed to create the image plugin.";
            break;
        case ERR_IMAGE_DECODE_HEAD_ABNORMAL:
            errMsg = "Failed to decode the image header.";
            break;
        case ERR_MEDIA_INVALID_OPERATION:
            errMsg = "Invalid media operation.";
            break;
        case ERR_DMA_NOT_EXIST:
            errMsg = "The DMA memory does not exist.";
            break;
        case ERR_DMA_DATA_ABNORMAL:
            errMsg = "The DMA memory data is abnormal.";
            break;
        case ERR_IMAGE_MALLOC_ABNORMAL:
            errMsg = "Image memory allocation failed.";
            break;
        case ERR_MEDIA_VALUE_INVALID:
            errMsg = "The EXIF value is invalid.";
            break;
        case ERR_IMAGE_EMULATOR_UNSUPPORT:
            errMsg = "Capability not supported on emulator.";
            break;
        default:
            errMsg = "There is unknown error happened.";
    }
}

static void GetImagePropertyComplete(napi_env env, napi_status status, ImageSourceAsyncContext *context)
{
    if (context == nullptr) {
        IMAGE_LOGE("context is nullptr");
        return;
    }

    napi_value result[NUM_2] = {0};
    napi_value retVal;
    napi_value callback = nullptr;

    napi_get_undefined(env, &result[NUM_0]);
    napi_get_undefined(env, &result[NUM_1]);

    if (context->status == SUCCESS) {
        if (context->isBatch) {
            result[NUM_1] = SetRecordParametersInfo(env, context->kVStrArray);
        } else {
            napi_create_string_utf8(env, context->valueStr.c_str(), context->valueStr.length(), &result[NUM_1]);
        }
    } else {
        if (context->isBatch) {
            result[NUM_0] = CreateObtainErrorArray(env, context->errMsgArray);
        } else {
            std::string errMsg = context->errMsg;
            if (errMsg.empty()) {
                GenerateErrMsg(context, errMsg);
            }
            ImageNapiUtils::CreateErrorObj(env, result[NUM_0], context->status, errMsg);

            if (!context->defaultValueStr.empty()) {
                napi_create_string_utf8(env, context->defaultValueStr.c_str(),
                    context->defaultValueStr.length(), &result[NUM_1]);
                context->status = SUCCESS;
            }
        }
    }

    if (context->deferred) {
        if (context->status == SUCCESS) {
            napi_resolve_deferred(env, context->deferred, result[NUM_1]);
        } else {
            napi_reject_deferred(env, context->deferred, result[NUM_0]);
        }
    } else {
        IMAGE_LOGD("call callback function");
        napi_get_reference_value(env, context->callbackRef, &callback);
        napi_call_function(env, nullptr, callback, NUM_2, result, &retVal);
        napi_delete_reference(env, context->callbackRef);
    }

    napi_delete_async_work(env, context->work);
    delete context;
    context = nullptr;
}

static void CreateIntPropertyValue(napi_env env, const MetadataValue &value, napi_value &result, NapiMetadataType &type)
{
    napi_value propValue = nullptr;
    if (value.intArrayValue.empty()) {
        napi_get_undefined(env, &propValue);
    } else {
        if (IsBooleanTypeKey(value.key)) {
            bool boolValue = (value.intArrayValue[0] > 0);
            napi_get_boolean(env, boolValue, &propValue);
        } else {
            napi_create_int32(env, static_cast<int32_t>(value.intArrayValue[0]), &propValue);
        }
    }
    napi_set_named_property(env, result, (PropertyKeyToMetadata(value.key, type)).c_str(), propValue);
}

static void CreateDoublePropertyValue(napi_env env, const MetadataValue &value, napi_value &result,
    NapiMetadataType type)
{
    napi_value doubleValue = nullptr;
    if (value.doubleArrayValue.empty()) {
        napi_get_undefined(env, &doubleValue);
    } else {
        napi_create_double(env, value.doubleArrayValue[0], &doubleValue);
    }
    napi_set_named_property(env, result, (PropertyKeyToMetadata(value.key, type)).c_str(), doubleValue);
}

static void CreateStringPropertyValue(napi_env env, const MetadataValue &value, napi_value &result,
    NapiMetadataType type)
{
    napi_value stringValue = nullptr;
    napi_create_string_utf8(env, value.stringValue.c_str(), value.stringValue.length(), &stringValue);
    if (value.stringValue.empty()) {
        napi_get_undefined(env, &stringValue);
    }
    napi_set_named_property(env, result, (PropertyKeyToMetadata(value.key, type)).c_str(), stringValue);
}

static void CreateIntArrayPropertyValue(napi_env env, const MetadataValue &value, napi_value &result,
    NapiMetadataType type)
{
    napi_value intArrayValue = nullptr;
    napi_create_array(env, &intArrayValue);
    size_t i = 0;
    for (auto &val : value.intArrayValue) {
        napi_value intValue = nullptr;
        napi_create_int32(env, val, &intValue);
        napi_set_element(env, intArrayValue, i, intValue);
        i++;
    }
    if (value.intArrayValue.empty()) {
        napi_get_undefined(env, &intArrayValue);
    }
    napi_set_named_property(env, result, (PropertyKeyToMetadata(value.key, type)).c_str(), intArrayValue);
}

static void CreateDoubleArrayPropertyValue(napi_env env, const MetadataValue &value, napi_value &result,
    NapiMetadataType type)
{
    napi_value doubleArrayValue = nullptr;
    napi_create_array(env, &doubleArrayValue);
    size_t i = 0;
    for (auto &val : value.doubleArrayValue) {
        napi_value doubleValue = nullptr;
        napi_create_double(env, val, &doubleValue);
        napi_set_element(env, doubleArrayValue, i, doubleValue);
        i++;
    }
    if (value.doubleArrayValue.empty()) {
        napi_get_undefined(env, &doubleArrayValue);
    }
    napi_set_named_property(env, result, (PropertyKeyToMetadata(value.key, type)).c_str(), doubleArrayValue);
}

static void CreateBlobPropertyValue(napi_env env, MetadataValue &value, napi_value &result, NapiMetadataType type)
{
    napi_value blobArrayValue = nullptr;
    ImageNapiUtils::CreateArrayBuffer(env, value.bufferValue.data(), value.bufferValue.size(), &blobArrayValue);
    if (value.bufferValue.empty() || value.bufferValue.size() == 0) {
        napi_get_undefined(env, &blobArrayValue);
    }
    napi_set_named_property(env, result, (PropertyKeyToMetadata(value.key, type)).c_str(), blobArrayValue);
}

NapiMetadataType GetMetadataTypeByKey(const std::string& key)
{
    static const std::unordered_map<std::string, NapiMetadataType> KEY_TYPE_MAP = [] {
        std::unordered_map<std::string, NapiMetadataType> mapping;
        for (const auto& pair : ExifMetadata::GetExifMetadataMap()) {
            mapping[pair.first] = NapiMetadataType::EXIF_METADATA;
        }
        for (const auto& pair : ExifMetadata::GetHwMetadataMap()) {
            mapping[pair.first] = NapiMetadataType::HWMAKERNOTE_METADATA;
        }
        for (const auto& pair : ExifMetadata::GetHeifsMetadataMap()) {
            mapping[pair.first] = NapiMetadataType::HEIFS_METADATA;
        }
        for (const auto& pair : ExifMetadata::GetFragmentMetadataMap()) {
            mapping[pair.first] = NapiMetadataType::FRAGMENT_METADATA;
        }
        for (const auto& pair :ExifMetadata::GetGifMetadataMap()) {
            mapping[pair.first] = NapiMetadataType::GIF_METADATA;
        }
        for (const auto& pair : ExifMetadata::GetDngMetadataMap()) {
            mapping[pair.first] = NapiMetadataType::DNG_METADATA;
        }
        for (const auto& pair : ExifMetadata::GetWebPMetadataMap()) {
            mapping[pair.first] = NapiMetadataType::WEBP_METADATA;
        }
        for (const auto& pair : ExifMetadata::GetTiffMetadataMap()) {
            mapping[pair.first] = NapiMetadataType::TIFF_METADATA;
        }
        for (const auto& pair :ExifMetadata::GetJfifMetadataMap()) {
            mapping[pair.first] = NapiMetadataType::JFIF_METADATA;
        }
        for (const auto& pair : ExifMetadata::GetPngMetadataMap()) {
            mapping[pair.first] = NapiMetadataType::PNG_METADATA;
        }
        for (const auto& pair : ExifMetadata::GetAvisMetadataMap()) {
            mapping[pair.first] = NapiMetadataType::AVIS_METADATA;
        }
        return mapping;
    }();
    auto it = KEY_TYPE_MAP.find(key);
    return it != KEY_TYPE_MAP.end() ? it->second : NapiMetadataType::UNKNOWN;
}

static void CreatePropertyResult(napi_env env, MetadataValue value, napi_value &successResult,
    NapiMetadataType type)
{
    if (GetMetadataTypeByKey(value.key) != type) {
        return;
    }
    switch (value.type) {
        case PropertyValueType::INT:
            CreateIntPropertyValue(env, value, successResult, type);
            break;
        case PropertyValueType::DOUBLE:
            CreateDoublePropertyValue(env, value, successResult, type);
            break;
        case PropertyValueType::STRING:
            CreateStringPropertyValue(env, value, successResult, type);
            break;
        case PropertyValueType::INT_ARRAY:
            CreateIntArrayPropertyValue(env, value, successResult, type);
            break;
        case PropertyValueType::DOUBLE_ARRAY:
            CreateDoubleArrayPropertyValue(env, value, successResult, type);
            break;
        case PropertyValueType::BLOB:
            CreateBlobPropertyValue(env, value, successResult, type);
            break;
        default:
            IMAGE_LOGD("Unhandled property type for key: %{public}s", value.key.c_str());
            break;
    }
}

struct MetadataCollection {
    napi_value exifMetadata = nullptr;
    napi_value makerNoteMetadata = nullptr;
    napi_value heifsMetadata = nullptr;
    napi_value fragmentMetadata = nullptr;
    napi_value gifMetadata = nullptr;
    napi_value xtStyleMetadata = nullptr;
    napi_value rfDataBMetadata = nullptr;
    napi_value dngMetadata = nullptr;
    napi_value webpMetadata = nullptr;
    napi_value tiffMetadata = nullptr;
    napi_value jfifMetadata = nullptr;
    napi_value pngMetadata = nullptr;
    napi_value xmpMetadata = nullptr;
    napi_value avisMetadata = nullptr;
    bool hasExif = false;
    bool hasMakerNote = false;
    bool hasHeifsMetadata = false;
    bool hasWebPMetadata = false;
    bool hasFragmentMetadata = false;
    bool hasGifMetadata = false;
    bool hasXtStyleMetadata = false;
    bool hasRfDataBMetadata = false;
    bool hasDngMetadata = false;
    bool hasTiffMetadata = false;
    bool hasJfifMetadata = false;
    bool hasPngMetadata = false;
    bool hasXMPMetadata = false;
    bool hasAvisMetadata = false;
};

static void InitMetadataAndFlags(napi_env env, ImageSourceAsyncContext *context, MetadataCollection& metaCol)
{
    metaCol.exifMetadata = MetadataNapi::CreateExifMetadata(env, context->rExifMetadata);
    metaCol.makerNoteMetadata = MetadataNapi::CreateMakerNoteMetadata(env, context->rExifMetadata);
    metaCol.heifsMetadata = MetadataNapi::CreateHeifsMetadata(env, context->rImageHeifsMetadata);
    metaCol.webpMetadata = MetadataNapi::CreateWebPMetadata(env, context->rWebPMetadata);
    metaCol.pngMetadata = MetadataNapi::CreatePngMetadata(env, context->rPngMetadata);
    metaCol.fragmentMetadata = MetadataNapi::CreateFragmentMetadata(env, context->rFragmentMetadata);
    metaCol.gifMetadata = MetadataNapi::CreateGifMetadata(env, context->rGifMetadata);
    metaCol.xtStyleMetadata = MetadataNapi::CreateXtStyleMetadata(env, context->rXtStyleMetadata);
    metaCol.rfDataBMetadata = MetadataNapi::CreateRfDataBMetadata(env, context->rRfDataBMetadata);
    metaCol.dngMetadata = MetadataNapi::CreateDngMetadata(env);
    metaCol.tiffMetadata = MetadataNapi::CreateTiffMetadata(env);
    metaCol.jfifMetadata = MetadataNapi::CreateJfifMetadata(env, context->rJfifMetadata);
    metaCol.xmpMetadata = XMPMetadataNapi::CreateXMPMetadata(env, context->rXMPMetadata);
    metaCol.avisMetadata = MetadataNapi::CreateAvisMetadata(env, context->rAvisMetadata);
}

static bool IsValidMetadataValue(const MetadataValue &metadataValue)
{
    return !metadataValue.stringValue.empty() ||
           !metadataValue.intArrayValue.empty() ||
           !metadataValue.doubleArrayValue.empty() ||
           !metadataValue.bufferValue.empty();
}

static void ProcessExifMetadata(napi_env env, NapiMetadataType type, MetadataValue &value,
    bool &hasFlag, napi_value &successResult)
{
    CHECK_ERROR_RETURN(!IsValidMetadataValue(value));
    CreatePropertyResult(env, value, successResult, type);
    hasFlag = true;
}

static void ProcessKvMetadata(napi_env env, std::shared_ptr<ImageKvMetadata> metadata,
    MetadataValue &value, bool &hasFlag, napi_value &successResult)
{
    CHECK_ERROR_RETURN(value.intArrayValue.empty());
    CHECK_ERROR_RETURN(!metadata);
    CHECK_ERROR_RETURN_LOG(!metadata->SetValue(value.key, std::to_string(value.intArrayValue[0])),
        "%{public}s set value error.", __func__);
    auto type = GetMetadataTypeByKey(value.key);
    CreatePropertyResult(env, value, successResult, type);
    hasFlag = true;
}

static void ProcessMetadataValueTypeArray(napi_env env, ImageSourceAsyncContext *context, MetadataCollection& metaCol)
{
    CHECK_ERROR_RETURN(context == nullptr);
    for (auto &metadataValue: context->kValueTypeArray) {
        auto type = GetMetadataTypeByKey(metadataValue.key);
        if (type == NapiMetadataType::EXIF_METADATA) {
            ProcessExifMetadata(env, type, metadataValue, metaCol.hasExif, metaCol.exifMetadata);
        } else if (type == NapiMetadataType::HWMAKERNOTE_METADATA) {
            ProcessExifMetadata(env, type, metadataValue, metaCol.hasMakerNote, metaCol.makerNoteMetadata);
        } else if (type == NapiMetadataType::DNG_METADATA) {
            ProcessExifMetadata(env, type, metadataValue, metaCol.hasDngMetadata, metaCol.dngMetadata);
        } else if (type == NapiMetadataType::HEIFS_METADATA) {
            ProcessKvMetadata(env, context->rImageHeifsMetadata, metadataValue,
                metaCol.hasHeifsMetadata, metaCol.heifsMetadata);
        } else if (type == NapiMetadataType::FRAGMENT_METADATA) {
            ProcessKvMetadata(env, context->rFragmentMetadata, metadataValue,
                metaCol.hasFragmentMetadata, metaCol.fragmentMetadata);
        } else if (type == NapiMetadataType::GIF_METADATA) {
            ProcessKvMetadata(env, context->rGifMetadata, metadataValue,
                metaCol.hasGifMetadata, metaCol.gifMetadata);
        } else if (type == NapiMetadataType::WEBP_METADATA) {
            ProcessKvMetadata(env, context->rWebPMetadata, metadataValue,
                metaCol.hasWebPMetadata, metaCol.webpMetadata);
        } else if (type == NapiMetadataType::TIFF_METADATA) {
            ProcessExifMetadata(env, type, metadataValue, metaCol.hasTiffMetadata, metaCol.tiffMetadata);
        } else if (type == NapiMetadataType::JFIF_METADATA) {
            ProcessExifMetadata(env, type, metadataValue, metaCol.hasJfifMetadata, metaCol.jfifMetadata);
        } else if (type == NapiMetadataType::PNG_METADATA) {
            ProcessExifMetadata(env, type, metadataValue, metaCol.hasPngMetadata, metaCol.pngMetadata);
        } else if (type == NapiMetadataType::AVIS_METADATA) {
            ProcessKvMetadata(env, context->rAvisMetadata, metadataValue,
                metaCol.hasAvisMetadata, metaCol.avisMetadata);
        }
    }
}

static void CheckSpecialMetadataFlags(ImageSourceAsyncContext *context, MetadataCollection& metaCol)
{
    if (context->keyStrArray.empty() && context->typeArray == nullptr) {
        metaCol.hasRfDataBMetadata = (context->rRfDataBMetadata != nullptr &&
            context->rRfDataBMetadata->GetBlobSize() != 0) ? true : metaCol.hasRfDataBMetadata;
        metaCol.hasXtStyleMetadata = (context->rXtStyleMetadata != nullptr
            && context->rXtStyleMetadata->GetBlobSize() != 0) ? true : metaCol.hasXtStyleMetadata;
        metaCol.hasXMPMetadata = context->rXMPMetadata != nullptr ? true : false;
    } else if (context->typeArray != nullptr && !context->typeArray.get()->empty()) {
        const std::vector<uint32_t>& typeArray = *(context->typeArray);
        if (std::find(typeArray.begin(), typeArray.end(), XTSTYLE) != typeArray.end()) {
            metaCol.hasXtStyleMetadata = (context->rXtStyleMetadata != nullptr &&
                context->rXtStyleMetadata->GetBlobSize() != 0) ? true : metaCol.hasXtStyleMetadata;
        }
        if (std::find(typeArray.begin(), typeArray.end(), RFDATAB) != typeArray.end()) {
            metaCol.hasRfDataBMetadata = (context->rRfDataBMetadata != nullptr &&
                context->rRfDataBMetadata->GetBlobSize() != 0) ? true : metaCol.hasRfDataBMetadata;
        }
        if (std::find(typeArray.begin(), typeArray.end(), static_cast<uint32_t>(MetadataType::XMP)) !=
            typeArray.end()) {
            metaCol.hasXMPMetadata = context->rXMPMetadata != nullptr ? true : false;
        }
    }
}

static void AttachMetadataToResultObj(napi_env env, MetadataCollection& metaCol, napi_value resultObj)
{
    if (metaCol.hasExif) {
        NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, resultObj, "exifMetadata", metaCol.exifMetadata));
    }
    if (metaCol.hasMakerNote) {
        NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, resultObj, "makerNoteHuaweiMetadata",
            metaCol.makerNoteMetadata));
    }
    if (metaCol.hasHeifsMetadata) {
        NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, resultObj, "heifsMetadata", metaCol.heifsMetadata));
    }
    if (metaCol.hasFragmentMetadata) {
        NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, resultObj, "fragmentMetadata",
            metaCol.fragmentMetadata));
    }
    if (metaCol.hasGifMetadata) {
        NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, resultObj, "gifMetadata", metaCol.gifMetadata));
    }
    if (metaCol.hasXtStyleMetadata) {
        NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, resultObj, "xtStyleMetadata", metaCol.xtStyleMetadata));
    }
    if (metaCol.hasRfDataBMetadata) {
        NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, resultObj, "rfDataBMetadata", metaCol.rfDataBMetadata));
    }
    if (metaCol.hasDngMetadata) {
        NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, resultObj, "dngMetadata", metaCol.dngMetadata));
    }
    if (metaCol.hasWebPMetadata) {
        NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, resultObj, "webPMetadata", metaCol.webpMetadata));
    }
    if (metaCol.hasTiffMetadata) {
        NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, resultObj, "tiffMetadata", metaCol.tiffMetadata));
    }
    if (metaCol.hasJfifMetadata) {
        NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, resultObj, "jfifMetadata", metaCol.jfifMetadata));
    }
    if (metaCol.hasPngMetadata) {
        NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, resultObj, "pngMetadata", metaCol.pngMetadata));
    }
    if (metaCol.hasXMPMetadata) {
        NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, resultObj, "xmpMetadata", metaCol.xmpMetadata));
    }
    if (metaCol.hasAvisMetadata) {
        NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, resultObj, "avisMetadata", metaCol.avisMetadata));
    }
}

static void HandleSuccessResult(napi_env env, ImageSourceAsyncContext *context, napi_value result[])
{
#if !defined(CROSS_PLATFORM)
    napi_value resultObj;
    NAPI_CALL_RETURN_VOID(env, napi_create_object(env, &resultObj));

    MetadataCollection metaCol;
    InitMetadataAndFlags(env, context, metaCol);
    ProcessMetadataValueTypeArray(env, context, metaCol);
    CheckSpecialMetadataFlags(context, metaCol);
    AttachMetadataToResultObj(env, metaCol, resultObj);

    result[NUM_1] = resultObj;
#endif
}

static void ReadImageMetadataComplete(napi_env env, napi_status status, ImageSourceAsyncContext *context)
{
    if (!context) {
        IMAGE_LOGE("context is nullptr");
        return;
    }
    napi_value result[NUM_2];
    napi_get_undefined(env, &result[0]);
    napi_get_undefined(env, &result[1]);
    if (context->status == SUCCESS) {
        HandleSuccessResult(env, context, result);
    } else {
        result[0] = CreateMetadataErrorArray(env, context);
    }
    if (context->deferred) {
        if (context->status == SUCCESS) {
            napi_resolve_deferred(env, context->deferred, result[1]);
        } else {
            napi_reject_deferred(env, context->deferred, result[0]);
        }
    } else {
        napi_value callback;
        napi_get_reference_value(env, context->callbackRef, &callback);
        napi_value retVal;
        napi_call_function(env, nullptr, callback, NUM_2, result, &retVal);
        napi_delete_reference(env, context->callbackRef);
    }
    napi_delete_async_work(env, context->work);
    delete context;
}

static std::unique_ptr<ImageSourceAsyncContext> UnwrapContext(napi_env env, napi_callback_info info)
{
    int32_t refCount = 1;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_3] = {0};
    size_t argCount = NUM_3;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMAGE_LOGD("GetImageProperty argCount is [%{public}zu]", argCount);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));

    std::unique_ptr<ImageSourceAsyncContext> context = std::make_unique<ImageSourceAsyncContext>();
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&context->constructor_));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, context->constructor_),
        nullptr, IMAGE_LOGE("fail to unwrap context"));

    context->rImageSource = context->constructor_->nativeImgSrc;

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, context->rImageSource),
        nullptr, IMAGE_LOGE("empty native rImageSource"));

    if (argCount < NUM_1 || argCount > NUM_3) {
        IMAGE_LOGE("argCount mismatch");
        return nullptr;
    }
    if (ImageNapiUtils::getType(env, argValue[NUM_0]) == napi_string) {
        context->keyStr = ImageNapiUtils::GetStringArgument(env, argValue[NUM_0]);
    } else if (ImageNapiUtils::getType(env, argValue[NUM_0]) == napi_object) {
        context->keyStrArray = GetStringArrayArgument(env, argValue[NUM_0]);
        if (context->keyStrArray.size() == 0) return nullptr;
        context->isBatch = true;
    } else {
        IMAGE_LOGE("arg 0 type mismatch");
        return nullptr;
    }
    if (argCount == NUM_2 || argCount == NUM_3) {
        if (ImageNapiUtils::getType(env, argValue[NUM_1]) == napi_object) {
            IMG_NAPI_CHECK_RET_D(ParsePropertyOptions(env, argValue[NUM_1], context.get()),
                                 nullptr, IMAGE_LOGE("PropertyOptions mismatch"));
        }
        if (ImageNapiUtils::getType(env, argValue[argCount - 1]) == napi_function) {
            napi_create_reference(env, argValue[argCount - 1], refCount, &context->callbackRef);
        }
    }
    return context;
}

static std::unique_ptr<ImageSourceAsyncContext> UnwrapContextForReadImageMetadata(napi_env env,
    napi_callback_info info)
{
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_2] = {0};
    size_t argCount = NUM_2;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMAGE_LOGD("ReadImageMetadata argCount is [%{public}zu]", argCount);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));

    std::unique_ptr<ImageSourceAsyncContext> context = std::make_unique<ImageSourceAsyncContext>();
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&context->constructor_));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, context->constructor_),
        nullptr, IMAGE_LOGE("fail to unwrap context"));

    context->rImageSource = context->constructor_->nativeImgSrc;

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, context->rImageSource),
        nullptr, IMAGE_LOGE("empty native rImageSource"));

    if (ImageNapiUtils::getType(env, argValue[NUM_0]) == napi_object) {
        context->keyStrArray = GetStringArrayArgument(env, argValue[NUM_0]);
    }
    if (argCount > NUM_1 && ImageNapiUtils::getType(env, argValue[NUM_1]) == napi_number) {
        int index = 0;
        napi_status status = napi_get_value_int32(env, argValue[NUM_1], &index);
        IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("Fail to get readImageMetadata index argument"));
        uint32_t errorCode = 0;
        uint32_t frameCount = context->rImageSource->GetFrameCount(errorCode);
        IMG_NAPI_CHECK_RET_D((errorCode == SUCCESS) && (index >= 0) && (index < frameCount),
            nullptr, IMAGE_LOGE("Invalid readImageMetadata index"));
        context->index = static_cast<uint32_t>(index);
        IMAGE_LOGD("index is %{public}d", index);
    }
    return context;
}

static uint32_t CheckExifDataValue(const std::string &key, const std::string &value, std::string &errorInfo)
{
    auto status = static_cast<uint32_t>(ExifMetadatFormatter::Validate(key, value));
    if (status != SUCCESS) {
        errorInfo = key + " has invalid exif value: ";
        errorInfo.append(value);
    }
    return status;
}

static void ModifyImagePropertiesExecute(napi_env env, void *data)
{
    IMAGE_LOGI("ModifyImageProperties start.");
    auto start = std::chrono::high_resolution_clock::now();
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    if (context == nullptr) {
        IMAGE_LOGE("empty context");
        return;
    }
    uint32_t status = SUCCESS;
    for (auto recordIterator = context->kVStrArray.begin(); recordIterator != context->kVStrArray.end();
        ++recordIterator) {
        IMAGE_LOGD("CheckExifDataValue");
        status = CheckExifDataValue(recordIterator->first, recordIterator->second, context->errMsg);
        IMAGE_LOGD("Check ret status: %{public}d", status);
        if (status != SUCCESS) {
            IMAGE_LOGE("There is invalid exif data parameter");
            context->errMsgArray.insert(std::make_pair(status, context->errMsg));
            continue;
        }
        status = context->rImageSource->ModifyImagePropertyEx(0, recordIterator->first, recordIterator->second);
        if (status != SUCCESS) {
            context->errMsgArray.insert(std::make_pair(status, recordIterator->first));
        }
    }
    context->status = context->errMsgArray.size() > 0 ? ERROR : SUCCESS;
    auto end = std::chrono::high_resolution_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
    IMAGE_LOGI("ModifyImageProperties end, cost: %{public}llu ms", duration.count());
}

static void ModifyImagePropertyExecute(napi_env env, void *data)
{
    IMAGE_LOGD("[ImageSourceNapi]ModifyImagePropertyExecute IN.");
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    if (context == nullptr) {
        IMAGE_LOGE("empty context");
        return;
    }
    IMAGE_LOGD("ModifyImagePropertyExecute CheckExifDataValue");
    uint32_t status = CheckExifDataValue(context->keyStr, context->valueStr, context->errMsg);
    IMAGE_LOGD("ModifyImagePropertyExecute Check ret status: %{public}d", status);
    if (status != SUCCESS) {
        IMAGE_LOGE("There is invalid exif data parameter");
        context->status = status;
        return;
    }
    context->status = context->rImageSource->ModifyImagePropertyEx(context->index, context->keyStr, context->valueStr);
    if (context->status != SUCCESS) {
        IMAGE_LOGE("ModifyImageProperty failed: ret=%{public}u, index=%{public}u, key=%{public}s.",
            context->status, context->index, context->keyStr.c_str());
    }
    IMAGE_LOGD("[ImageSourceNapi]ModifyImagePropertyExecute OUT.");
}

static void GetExifErrorMessage(uint32_t &status, const std::string &key, std::string &errMsg)
{
    if (status == ERR_IMAGE_DECODE_ABNORMAL) {
        errMsg = errMsg.empty() ? "The image source data is incorrect! exif key: " + key : errMsg;
    } else if (status == ERR_IMAGE_UNKNOWN_FORMAT) {
        errMsg = errMsg.empty() ? "Unknown image format! exif key: " + key : errMsg;
    } else if (status == ERR_IMAGE_DECODE_FAILED) {
        errMsg = errMsg.empty() ? "Failed to decode the image! exif key: " + key : errMsg;
    } else {
        status = ERROR;
        errMsg = errMsg.empty() ? "There is generic napi failure! exif key: " + key : errMsg;
    }
}

static void GetImagePropertiesExecute(napi_env env, void *data)
{
    IMAGE_LOGD("[ImageSourceNapi]GetImagePropertiesExecute IN.");
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    if (context == nullptr) {
        IMAGE_LOGE("empty context");
        return;
    }
    uint32_t status = SUCCESS;
    for (auto keyStrIt = context->keyStrArray.begin(); keyStrIt != context->keyStrArray.end(); ++keyStrIt) {
        std::string valueStr = "";
        std::string errMsg = "";
        status = context->rImageSource->GetImagePropertyString(0, *keyStrIt, valueStr, &errMsg);
        if (status == SUCCESS) {
            context->kVStrArray.emplace_back(std::make_pair(*keyStrIt, valueStr));
        } else {
            context->kVStrArray.emplace_back(std::make_pair(*keyStrIt, ""));
            GetExifErrorMessage(status, *keyStrIt, errMsg);
            context->errMsgArray.insert(std::make_pair(status, errMsg));
            IMAGE_LOGE("errCode: %{public}u , exif key: %{public}s", status, keyStrIt->c_str());
        }
    }
     context->status = context->kVStrArray.size() == context->errMsgArray.size() ? ERROR : SUCCESS;
    IMAGE_LOGD("[ImageSourceNapi]GetImagePropertiesExecute OUT.");
}

static std::shared_ptr<HeifsMetadata> CreateNullHeifsMetadata()
{
    std::shared_ptr<HeifsMetadata> metadata = std::make_shared<HeifsMetadata>();
    if (!metadata) {
        IMAGE_LOGE("Construct HeifsMetadata failed");
        return nullptr;
    }
    return metadata;
}

static std::shared_ptr<WebPMetadata> CreateNullWebPMetadata()
{
    std::shared_ptr<WebPMetadata> metadata = std::make_shared<WebPMetadata>();
    if (!metadata) {
        IMAGE_LOGE("Construct WebPMetadata failed");
        return nullptr;
    }
    return metadata;
}

static std::shared_ptr<JfifMetadata> CreateNullJfifMetadata()
{
    std::shared_ptr<JfifMetadata> metadata = std::make_shared<JfifMetadata>();
    if (!metadata) {
        IMAGE_LOGE("Construct JfifMetadata failed");
        return nullptr;
    }
    return metadata;
}

static void GetAllMetadataProperties(ImageSourceAsyncContext *context)
{
    CHECK_ERROR_RETURN(context == nullptr);
    const std::vector<MetadataValue> &allProperties = context->rImageSource->GetAllPropertiesWithType(context->index);

    // Handle errorCode (As long as 1 Metadata object exists, status is considered as SUCCESS)
    const bool hasRfDataB = (context->rRfDataBMetadata != nullptr);
    const bool hasXtStyle = (context->rXtStyleMetadata != nullptr);
    const bool hasXMP = (context->rXMPMetadata != nullptr);
    const uint32_t status = (hasRfDataB || hasXtStyle || hasXMP || !allProperties.empty()) ? SUCCESS : ERROR;
    context->status = status;

    if (context->status != SUCCESS) {
        IMAGE_LOGE("%{public}s Failed to get any properties, index: %{public}u", __func__, context->index);
        context->errMsgArray.emplace(ERROR, "");
    }

    context->kValueTypeArray = std::move(allProperties);
}

static void ReadImageMetadataExecute(napi_env env, void *data)
{
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    if (context == nullptr) {
        IMAGE_LOGE("empty context");
        return;
    }
    uint32_t errorCode;
    context->rExifMetadata = context->rImageSource->GetExifMetadata();
    context->rImageHeifsMetadata = CreateNullHeifsMetadata();
    context->rWebPMetadata = CreateNullWebPMetadata();
    context->rJfifMetadata = CreateNullJfifMetadata();
    context->rXMPMetadata = context->rImageSource->ReadXMPMetadata(errorCode);
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    context->rAvisMetadata = context->rImageSource->GetAvisMetadata(context->index, errorCode);
    errorCode = context->rImageSource->GetPngMetadata(context->rPngMetadata);
    context->rFragmentMetadata = context->rImageSource->GetFragmentMetadata(errorCode);
    context->rGifMetadata = context->rImageSource->GetGifMetadata(context->index, errorCode);
    context->rRfDataBMetadata = std::static_pointer_cast<RfDataBMetadata>(
        context->rImageSource->GetBlobMetadata(MetadataType::RFDATAB, errorCode));
    context->rXtStyleMetadata = std::static_pointer_cast<XtStyleMetadata>(
        context->rImageSource->GetBlobMetadata(MetadataType::XTSTYLE, errorCode));
#endif
    if (context->keyStrArray.empty()) {
        GetAllMetadataProperties(context);
    } else {
        uint32_t status = SUCCESS;
        for (auto keyStrIt = context->keyStrArray.begin(); keyStrIt != context->keyStrArray.end(); ++keyStrIt) {
            MetadataValue value;
            status = context->rImageSource->GetImagePropertyByType(context->index, *keyStrIt, value);
            value.key = *keyStrIt;
            value.type = ExifMetadata::GetPropertyValueType(value.key);
            context->kValueTypeArray.emplace_back(value);
            if (status != SUCCESS) {
                context->errMsgArray.insert(std::make_pair(status, *keyStrIt));
                IMAGE_LOGE("errCode: %{public}u, exif key: %{public}s", status, keyStrIt->c_str());
            }
        }
        context->status = (context->keyStrArray.size() == context->errMsgArray.size()) ? ERROR : SUCCESS;
    }
}

static std::unique_ptr<ImageSourceAsyncContext> UnwrapContextForModify(napi_env env, napi_callback_info info)
{
    int32_t refCount = 1;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_4] = {0};
    size_t argCount = NUM_4;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));
    std::unique_ptr<ImageSourceAsyncContext> context = std::make_unique<ImageSourceAsyncContext>();
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&context->constructor_));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, context->constructor_), nullptr, IMAGE_LOGE("fail to unwrap context"));
    context->rImageSource = context->constructor_->nativeImgSrc;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, context->rImageSource), nullptr, IMAGE_LOGE("empty native rImageSource"));
    if (argCount < NUM_1 || argCount > NUM_4) {
        IMAGE_LOGE("argCount mismatch");
        return nullptr;
    }
    if (ImageNapiUtils::getType(env, argValue[NUM_0]) == napi_string) {
        context->keyStr = ImageNapiUtils::GetStringArgument(env, argValue[NUM_0]);
    } else if (ImageNapiUtils::getType(env, argValue[NUM_0]) == napi_object) {
        context->kVStrArray = GetRecordArgument(env, argValue[NUM_0]);
        if (context->kVStrArray.size() == 0) return nullptr;
        context->isBatch = true;
    } else {
        IMAGE_LOGE("arg 0 type mismatch");
        return nullptr;
    }
    if (argCount == NUM_2 || argCount == NUM_3 || argCount == NUM_4) {
        if (ImageNapiUtils::getType(env, argValue[NUM_1]) == napi_string) {
            context->valueStr = GetStringArgumentForModify(env, argValue[NUM_1]);
        } else {
            IMAGE_LOGE("arg 1 type mismatch");
            return nullptr;
        }
    }
    if (argCount == NUM_3 || argCount == NUM_4) {
        if (ImageNapiUtils::getType(env, argValue[NUM_2]) == napi_object) {
            IMG_NAPI_CHECK_RET_D(ParsePropertyOptions(env, argValue[NUM_2], context.get()),
                nullptr, IMAGE_LOGE("PropertyOptions mismatch"));
        }
        if (ImageNapiUtils::getType(env, argValue[argCount - 1]) == napi_function) {
            napi_create_reference(env, argValue[argCount - 1], refCount, &context->callbackRef);
        }
    }
    context->pathName = ImageSourceNapi::filePath_;
    context->fdIndex = ImageSourceNapi::fileDescriptor_;
    context->sourceBuffer = ImageSourceNapi::fileBuffer_;
    context->sourceBufferSize = ImageSourceNapi::fileBufferSize_;
    return context;
}

napi_value ImageSourceNapi::ModifyImageProperty(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    std::unique_ptr<ImageSourceAsyncContext> asyncContext = UnwrapContextForModify(env, info);
    if (asyncContext == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER, "async context unwrap failed");
    }

    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }
    if (asyncContext->isBatch) {
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ModifyImageProperties",
            ModifyImagePropertiesExecute,
            reinterpret_cast<napi_async_complete_callback>(ModifyImagePropertyComplete),
            asyncContext,
            asyncContext->work);
    } else {
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ModifyImageProperty",
            ModifyImagePropertyExecute,
            reinterpret_cast<napi_async_complete_callback>(ModifyImagePropertyComplete),
            asyncContext,
            asyncContext->work);
    }

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        nullptr, IMAGE_LOGE("fail to create async work"));
    return result;
}

static void ModifyImagePropertiesEnhancedExecute(napi_env env, void *data)
{
    IMAGE_LOGI("ModifyImagePropertiesEnhanced start.");
    auto start = std::chrono::high_resolution_clock::now();
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    if (context == nullptr || context->rImageSource == nullptr) {
        IMAGE_LOGE("empty context");
        return;
    }

    context->status = context->rImageSource->ModifyImagePropertiesEx(0, context->kVStrArray);
    if (context->status != SUCCESS) {
        auto unsupportedKeys = context->rImageSource->GetModifyExifUnsupportedKeys();
        if (!unsupportedKeys.empty()) {
            context->errMsg = "Failed to modify unsupported keys:";
            for (auto &key : unsupportedKeys) {
                context->errMsg.append(" ").append(key);
            }
        }
    }
    auto end = std::chrono::high_resolution_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
    IMAGE_LOGI("ModifyImagePropertiesEnhanced end, cost: %{public}llu ms", duration.count());
}

static void ApplyImagePropertiesUpdates(ImageSourceAsyncContext *context)
{
    CHECK_ERROR_RETURN(context == nullptr);
    auto partition_end = std::partition(
        context->kValueTypeArray.begin(),
        context->kValueTypeArray.end(),
        [](const auto& item) {
            return ExifMetadata::GetPropertyValueType(item.key) != PropertyValueType::BLOB;
        });
    
    for (auto it = context->kValueTypeArray.begin(); it != partition_end; ++it) {
        context->kVStrArray.emplace_back(std::move(it->key), std::move(it->stringValue));
    }
    context->kValueTypeArray.erase(context->kValueTypeArray.begin(), partition_end);
    if (!context->kVStrArray.empty()) {
        context->status = context->rImageSource->ModifyImagePropertiesEx(0, context->kVStrArray);
    }
    if (!context->kValueTypeArray.empty()) {
        context->status = context->rImageSource->WriteImageMetadataBlob(context->kValueTypeArray);
    }
}

// If all properties in ImageMetadata are undefined, perform the REMOVE operation
static void RemoveAllPropertiesIfNeeded(ImageSourceAsyncContext *context)
{
    CHECK_ERROR_RETURN(context == nullptr || context->status != SUCCESS || context->rImageSource == nullptr);
    if (context->kVStrArray.empty() && context->kValueTypeArray.empty() && context->rXMPMetadata == nullptr) {
        context->status = context->rImageSource->RemoveAllProperties();
    }
}

static void ApplyImageMetadataWithoutProperties(ImageSourceAsyncContext *context)
{
    CHECK_ERROR_RETURN(context == nullptr || context->status != SUCCESS || context->rImageSource == nullptr);
    if (context->rXMPMetadata != nullptr) {
        context->status = context->rImageSource->WriteXMPMetadata(context->rXMPMetadata);
        if (context->status != SUCCESS) {
            context->errMsg = ImageErrorConvert::WriteXMPMetadataMakeMsg(context->status);
        }
    }
}

static void WriteImageMetadataExecute(napi_env env, void *data)
{
    IMAGE_LOGI("WriteImageMetadataExecute start.");
    auto start = std::chrono::high_resolution_clock::now();
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    if (context == nullptr || context->rImageSource == nullptr) {
        IMAGE_LOGE("empty context");
        return;
    }

    RemoveAllPropertiesIfNeeded(context);
    ApplyImagePropertiesUpdates(context);
    ApplyImageMetadataWithoutProperties(context);

    if (context->status != SUCCESS) {
        auto unsupportedKeys = context->rImageSource->GetModifyExifUnsupportedKeys();
        if (!unsupportedKeys.empty()) {
            context->errMsg = "Failed to modify unsupported keys:";
            for (auto &key : unsupportedKeys) {
                context->errMsg.append(" ").append(key);
            }
        }
    }
    auto end = std::chrono::high_resolution_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
    IMAGE_LOGI("WriteImageMetadataExecute end, cost: %{public}llu ms", duration.count());
}

static bool GetXMPMetadataArgument(napi_env env, napi_value imageMetadataObj,
    std::shared_ptr<XMPMetadata> &xmpMetadata)
{
#if !defined(CROSS_PLATFORM)
    xmpMetadata = nullptr;

    if (ImageNapiUtils::getType(env, imageMetadataObj) != napi_object) {
        IMAGE_LOGE("%{public}s arg type mismatch", __func__);
        return false;
    }

    napi_value xmpValue = nullptr;
    if (napi_get_named_property(env, imageMetadataObj, "xmpMetadata", &xmpValue) != napi_ok) {
        return true;
    }

    auto xmpType = ImageNapiUtils::getType(env, xmpValue);
    if (xmpType == napi_undefined || xmpType == napi_null) {
        return true;
    }

    if (!ImageNapiUtils::CheckTypeByName(env, xmpValue, "XMPMetadata")) {
        IMAGE_LOGE("%{public}s check xmpMetadata type mismatch", __func__);
        return false;
    }

    xmpMetadata = XMPMetadataNapi::GetXMPMetadata(env, xmpValue);
    if (xmpMetadata == nullptr) {
        IMAGE_LOGE("%{public}s fail to get xmpMetadata object", __func__);
        return false;
    }
#endif
    return true;
}

static std::unique_ptr<ImageSourceAsyncContext> UnwrapContextForWriteImageMetadata(
    napi_env env, napi_callback_info info)
{
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_1] = {0};
    size_t argCount = NUM_1;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));
    std::unique_ptr<ImageSourceAsyncContext> context = std::make_unique<ImageSourceAsyncContext>();
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&context->constructor_));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, context->constructor_), nullptr, IMAGE_LOGE("fail to unwrap context"));
    context->rImageSource = context->constructor_->nativeImgSrc;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, context->rImageSource), nullptr, IMAGE_LOGE("empty native rImageSource"));
    if (argCount != NUM_1) {
        IMAGE_LOGE("argCount mismatch");
        return nullptr;
    }
    if (ImageNapiUtils::getType(env, argValue[NUM_0]) == napi_object) {
        bool hasSupportMetadata = false;    // if any metadata can be written, this flag will be set true
        context->kValueTypeArray = GetImageMetadataArgument(env, argValue[NUM_0], hasSupportMetadata);
        if (GetXMPMetadataArgument(env, argValue[NUM_0], context->rXMPMetadata)) {
            hasSupportMetadata = true;
        }

        static const std::vector<std::string> unSupportMetadataTypes = {"heifsMetadata", "dngMetadata", "webpMetadata",
            "tiffMetadata", "jfifMetadata", "pngMetadata", "gifMetadata"};
        if (!hasSupportMetadata && hasSpecificMetadata(env, argValue[NUM_0], unSupportMetadataTypes)) {
            context->hasUnSupportMetadata = true;
        }
    } else {
        IMAGE_LOGE("arg 0 type mismatch");
        return nullptr;
    }
    context->pathName = ImageSourceNapi::filePath_;
    context->fdIndex = ImageSourceNapi::fileDescriptor_;
    context->sourceBuffer = ImageSourceNapi::fileBuffer_;
    context->sourceBufferSize = ImageSourceNapi::fileBufferSize_;
    return context;
}

napi_value ImageSourceNapi::WriteImageMetadata(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    std::unique_ptr<ImageSourceAsyncContext> asyncContext = UnwrapContextForWriteImageMetadata(env, info);
    if (asyncContext == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(env, IMAGE_SOURCE_INVALID_PARAMETER, "async context unwrap failed");
    }
    if (asyncContext->hasUnSupportMetadata) {
        return ImageNapiUtils::ThrowExceptionError(env, IMAGE_SOURCE_UNSUPPORTED_METADATA,
            "Writing this metadata type is not supported.");
    }

    napi_create_promise(env, &(asyncContext->deferred), &result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "WriteImageMetadata",
        WriteImageMetadataExecute,
        reinterpret_cast<napi_async_complete_callback>(WriteImageMetadataComplete),
        asyncContext,
        asyncContext->work);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        nullptr, IMAGE_LOGE("fail to create async work"));
    return result;
}


static void ModifyImagePropertiesEnhancedComplete(napi_env env, napi_status status, ImageSourceAsyncContext *context)
{
    if (context == nullptr) {
        IMAGE_LOGE("context is nullptr");
        return;
    }

    napi_value result[NUM_2] = {0};
    napi_get_undefined(env, &result[NUM_0]);
    napi_get_undefined(env, &result[NUM_1]);

    if (context->status == SUCCESS) {
        napi_resolve_deferred(env, context->deferred, result[NUM_1]);
    } else {
        const auto &[errCode, errMsg] = ImageErrorConvert::ModifyImagePropertiesEnhancedMakeErrMsg(context->status,
            context->errMsg);
        ImageNapiUtils::CreateErrorObj(env, result[NUM_0], errCode, errMsg);
        napi_reject_deferred(env, context->deferred, result[NUM_0]);
    }

    napi_delete_async_work(env, context->work);
    delete context;
    context = nullptr;
    IMAGE_LOGI("ModifyImagePropertiesEnhancedComplete end.");
}

napi_value ImageSourceNapi::ModifyImagePropertiesEnhanced(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    std::unique_ptr<ImageSourceAsyncContext> asyncContext = UnwrapContextForModify(env, info);
    if (asyncContext == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_WRITE_PROPERTY_FAILED,
            "async context unwrap failed");
    }

    napi_create_promise(env, &(asyncContext->deferred), &result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ModifyImagePropertiesEnhanced",
        ModifyImagePropertiesEnhancedExecute,
        reinterpret_cast<napi_async_complete_callback>(ModifyImagePropertiesEnhancedComplete),
        asyncContext,
        asyncContext->work);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        nullptr, IMAGE_LOGE("fail to create async work"));
    return result;
}

napi_value ImageSourceNapi::ReadImageMetadata(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("ImageSourceNapi::ReadImageMetadata");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    std::unique_ptr<ImageSourceAsyncContext> asyncContext = UnwrapContextForReadImageMetadata(env, info);
    if (asyncContext == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(env, IMAGE_SOURCE_INVALID_PARAMETER, "async context unwrap failed");
    }

    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }

    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ReadImageMetadata",
        ReadImageMetadataExecute,
        reinterpret_cast<napi_async_complete_callback>(ReadImageMetadataComplete),
        asyncContext,
        asyncContext->work);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        nullptr, IMAGE_LOGE("fail to create async work"));
    return result;
}

std::vector<uint32_t> GetMetadataTypeArrayArgument(napi_env env, napi_value object)
{
    std::vector<uint32_t> typeArray;
    uint32_t arrayLen = 0;
    napi_status status = napi_get_array_length(env, object, &arrayLen);
    if (status != napi_ok) {
        IMAGE_LOGE("Get array length failed: %{public}d", status);
        return typeArray;
    }

    for (uint32_t i = 0; i < arrayLen; i++) {
        napi_value element;
        if (napi_get_element(env, object, i, &element) == napi_ok) {
            int32_t rawValue = 0;
            if (napi_get_value_int32(env, element, &rawValue) == napi_ok) {
                typeArray.push_back(rawValue);
            } else {
                IMAGE_LOGE("Failed to read number value at index %u", i);
            }
        }
    }
    IMAGE_LOGD("Get metadata type argument success.");
    return typeArray;
}

static std::unique_ptr<ImageSourceAsyncContext> UnwrapContextForReadImageMetadataByType(napi_env env,
    napi_callback_info info)
{
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_2] = {0};
    size_t argCount = NUM_2;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMAGE_LOGD("ReadImageMetadata argCount is [%{public}zu]", argCount);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));

    std::unique_ptr<ImageSourceAsyncContext> context = std::make_unique<ImageSourceAsyncContext>();
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&context->constructor_));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, context->constructor_),
        nullptr, IMAGE_LOGE("fail to unwrap context"));

    context->rImageSource = context->constructor_->nativeImgSrc;

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, context->rImageSource),
        nullptr, IMAGE_LOGE("empty native rImageSource"));

    if (ImageNapiUtils::getType(env, argValue[NUM_0]) == napi_object) {
        context->typeArray = std::make_unique<std::vector<uint32_t>>(
            GetMetadataTypeArrayArgument(env, argValue[NUM_0]));
    }
    if (argCount > NUM_1 && ImageNapiUtils::getType(env, argValue[NUM_1]) == napi_number) {
        int index = 0;
        uint32_t errorCode;
        napi_get_value_int32(env, argValue[NUM_1], &index);
        uint32_t frameCount = context->rImageSource->GetFrameCount(errorCode);
        IMG_NAPI_CHECK_RET_D((errorCode == SUCCESS) && (index >= 0) &&
            (static_cast<uint32_t>(index) < frameCount), nullptr, IMAGE_LOGE("Invalid readImageMetadata index"));
        context->index = static_cast<uint32_t>(index);
        IMAGE_LOGD("index is %{public}d", index);
    }
    return context;
}

static const std::map<std::string, PropertyValueType> GetMetadataKeyMapByType(uint32_t type)
{
    switch (type) {
        case static_cast<uint32_t>(MetadataType::EXIF):
            return ExifMetadata::GetExifMetadataMap();
        case static_cast<uint32_t>(MetadataType::FRAGMENT):
            return ExifMetadata::GetFragmentMetadataMap();
        case static_cast<uint32_t>(MetadataType::GIF):
            return ExifMetadata::GetGifMetadataMap();
        case static_cast<uint32_t>(MetadataType::HEIFS):
            return ExifMetadata::GetHeifsMetadataMap();
        case static_cast<uint32_t>(MetadataType::DNG):
            return ExifMetadata::GetDngMetadataMap();
        case static_cast<uint32_t>(MetadataType::TIFF):
            return ExifMetadata::GetTiffMetadataMap();
        case static_cast<uint32_t>(MetadataType::WEBP):
            return ExifMetadata::GetWebPMetadataMap();
        case static_cast<uint32_t>(MetadataType::JFIF):
            return ExifMetadata::GetJfifMetadataMap();
        case static_cast<uint32_t>(MetadataType::PNG):
            return ExifMetadata::GetPngMetadataMap();
        case static_cast<uint32_t>(MetadataType::AVIS):
            return ExifMetadata::GetAvisMetadataMap();
        default:
            return std::map<std::string, PropertyValueType>();
    }
}

static void ProcessSingleMetadataKey(ImageSourceAsyncContext* context, const std::string& keyStr)
{
    if (context == nullptr) {
        return;
    }
    MetadataValue value;
    context->status = context->rImageSource->GetImagePropertyByType(context->index, keyStr, value);

    value.key = keyStr;
    value.type = ExifMetadata::GetPropertyValueType(value.key);
    context->kValueTypeArray.emplace_back(value);

    if (context->status != SUCCESS) {
        IMAGE_LOGE("errCode: %{public}u, key: %{public}s", context->status, keyStr.c_str());
        return;
    }
    context->status = SUCCESS;
}

static uint32_t ProcessXMPMetadataType(ImageSourceAsyncContext* context)
{
    CHECK_ERROR_RETURN_RET(context == nullptr, IMAGE_SOURCE_UNSUPPORTED_METADATA);
    uint32_t errorCode = ERROR;
    (void)context->rImageSource->ReadXMPMetadata(errorCode);
    if (errorCode != SUCCESS) {
        return (errorCode == ERR_IMAGE_SOURCE_DATA) ? ERR_IMAGE_SOURCE_DATA : IMAGE_SOURCE_UNSUPPORTED_METADATA;
    }
    return SUCCESS;
}

static uint32_t ProcessSpecifiedMetadataType(ImageSourceAsyncContext* context, const uint32_t& metaType)
{
    if (metaType == static_cast<uint32_t>(MetadataType::XMP)) {
        return ProcessXMPMetadataType(context);
    }
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    if (metaType == XTSTYLE || metaType == RFDATAB) {
        uint32_t xtErrorCode;
        uint32_t rfErrorCode;
        auto xtStyle = std::static_pointer_cast<XtStyleMetadata>(
            context->rImageSource->GetBlobMetadata(MetadataType::XTSTYLE, xtErrorCode));
        auto rfDataB = std::static_pointer_cast<RfDataBMetadata>(
            context->rImageSource->GetBlobMetadata(MetadataType::RFDATAB, rfErrorCode));
        if (xtStyle != nullptr || rfDataB != nullptr) {
            return SUCCESS;
        }
        if (xtErrorCode == ERR_IMAGE_SOURCE_DATA || rfErrorCode == ERR_IMAGE_SOURCE_DATA) {
            return ERR_IMAGE_SOURCE_DATA;
        }
        return IMAGE_SOURCE_UNSUPPORTED_METADATA;
    }
    const auto& metadataMap = GetMetadataKeyMapByType(metaType);
    if (metadataMap.empty()) {
        return IMAGE_SOURCE_UNSUPPORTED_METADATA;
    }
    for (const auto& [key, valueType] : metadataMap) {
        context->keyStrArray.emplace_back(key);
    }
    context->status = ERROR;
    bool anyKeySuccess = false;
    std::vector<uint32_t> errCodeArray;
    for (const auto& keyStr : context->keyStrArray) {
        ProcessSingleMetadataKey(context, keyStr);
        if (context->status == SUCCESS) {
            anyKeySuccess = true;
        } else {
            errCodeArray.push_back(context->status);
        }
    }
    uint32_t errorCode = IMAGE_SOURCE_UNSUPPORTED_METADATA;
    for (uint32_t i = 0; i < errCodeArray.size(); ++i) {
        if (errCodeArray[i] == ERR_IMAGE_SOURCE_DATA) {
            errorCode = ERR_IMAGE_SOURCE_DATA;
        }
    }
    return anyKeySuccess ? SUCCESS : errorCode;
#else
    return IMAGE_SOURCE_UNSUPPORTED_METADATA;
#endif
}

static void GetSpecifiedMetadataProperties(ImageSourceAsyncContext* context)
{
    uint32_t status = SUCCESS;
    for (const auto& metaType : *context->typeArray) {
        status = ProcessSpecifiedMetadataType(context, metaType);
        if (status != SUCCESS) {
            context->errMsgArray.emplace(status, "");
        }
    }
    context->status = (context->typeArray.get()->size() == context->errMsgArray.size()) ? ERROR : SUCCESS;
}

static void ReadImageMetadataByTypeExecute(napi_env env, void *data)
{
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    if (context == nullptr) {
        IMAGE_LOGE("empty context");
        return;
    }
    uint32_t errorCode;
    context->rExifMetadata = context->rImageSource->GetExifMetadata();
    context->rImageHeifsMetadata = CreateNullHeifsMetadata();
    context->rWebPMetadata = CreateNullWebPMetadata();
    context->rJfifMetadata = CreateNullJfifMetadata();
    context->rXMPMetadata = context->rImageSource->ReadXMPMetadata(errorCode);
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    context->rAvisMetadata = context->rImageSource->GetAvisMetadata(context->index, errorCode);
    errorCode = context->rImageSource->GetPngMetadata(context->rPngMetadata);
    context->rFragmentMetadata = context->rImageSource->GetFragmentMetadata(errorCode);
    context->rGifMetadata = context->rImageSource->GetGifMetadata(context->index, errorCode);
    context->rRfDataBMetadata = std::static_pointer_cast<RfDataBMetadata>(
        context->rImageSource->GetBlobMetadata(MetadataType::RFDATAB, errorCode));
    context->rXtStyleMetadata = std::static_pointer_cast<XtStyleMetadata>(
        context->rImageSource->GetBlobMetadata(MetadataType::XTSTYLE, errorCode));
#endif
    if (context->typeArray == nullptr || context->typeArray->empty()) {
        GetAllMetadataProperties(context);
    } else {
        GetSpecifiedMetadataProperties(context);
    }
}

napi_value ImageSourceNapi::ReadImageMetadataByType(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("ImageSourceNapi::ReadImageMetadataByType");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    std::unique_ptr<ImageSourceAsyncContext> asyncContext = UnwrapContextForReadImageMetadataByType(env, info);
    if (asyncContext == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(env, IMAGE_SOURCE_INVALID_PARAMETER, "async context unwrap failed");
    }

    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }

    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ReadImageMetadataByType",
        ReadImageMetadataByTypeExecute,
        reinterpret_cast<napi_async_complete_callback>(ReadImageMetadataComplete),
        asyncContext,
        asyncContext->work);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        nullptr, IMAGE_LOGE("fail to create async work"));
    return result;
}

static void GetRawPreviewOrientationProperty(ImageSourceAsyncContext *context)
{
    if (context->index != 0) {
        context->status = ERR_IMAGE_INVALID_PARAMETER;
        context->errMsg = "The RAW preview orientation only supports index 0.";
        return;
    }
    context->status = context->rImageSource->GetRawPreviewOrientation(context->valueStr);
    if (context->status != SUCCESS) {
        context->errMsg = context->status == ERR_IMAGE_UNKNOWN_FORMAT ?
            "The preview orientation property is only supported for RAW images "
            "with a readable preview." :
            "Failed to read the Orientation field from the RAW preview image.";
        IMAGE_LOGE("GetRawPreviewOrientation failed: ret=%{public}u, key=%{public}s.",
            context->status, context->keyStr.c_str());
    }
}

static void GetImagePropertyExecute(napi_env env, void *data)
{
    (void)env;
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    if (context->keyStr == RAW_PREVIEW_ORIENTATION_KEY) {
        // Only this NAPI entry is allowed to return the RAW preview Orientation.
        GetRawPreviewOrientationProperty(context);
        return;
    }
    std::string errMsg;
    context->status = context->rImageSource->GetImagePropertyString(context->index,
                                                                    context->keyStr,
                                                                    context->valueStr, &errMsg);
    if (context->status != SUCCESS) {
        context->errMsg = errMsg;
        IMAGE_LOGE("GetImageProperty failed: ret=%{public}u, index=%{public}u, key=%{public}s.",
            context->status, context->index, context->keyStr.c_str());
    }
}

napi_value ImageSourceNapi::GetImageProperty(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("ImageSourceNapi::GetImageProperty");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    std::unique_ptr<ImageSourceAsyncContext> asyncContext = UnwrapContext(env, info);
    if (asyncContext == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(env, COMMON_ERR_INVALID_PARAMETER, "async context unwrap failed");
    }

    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }

    if (asyncContext->isBatch) {
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "GetImageProperties",
            GetImagePropertiesExecute,
            reinterpret_cast<napi_async_complete_callback>(GetImagePropertyComplete),
            asyncContext,
            asyncContext->work);
    } else {
        IMG_CREATE_CREATE_ASYNC_WORK(env, status, "GetImageProperty",
            GetImagePropertyExecute,
            reinterpret_cast<napi_async_complete_callback>(GetImagePropertyComplete),
            asyncContext,
            asyncContext->work);
    }

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        nullptr, IMAGE_LOGE("fail to create async work"));
    return result;
}

napi_value ImageSourceNapi::GetImagePropertySync(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("ImageSourceNapi::GetImagePropertySync");
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_1] = {0};
    size_t argCount = NUM_1;

    IMAGE_LOGD("[ImageSourceNapi]GetImagePropertySync IN");
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMAGE_LOGD("GetImagePropertySync argCount is [%{public}zu]", argCount);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_sync_info"));

    // get imageSourceNapi and check nativeImgSrc
    ImageSourceNapi *imageSourceNapi = nullptr;
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG, reinterpret_cast<void**>(&imageSourceNapi));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, imageSourceNapi),
        nullptr, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, imageSourceNapi->nativeImgSrc),
        nullptr, IMAGE_LOGE("empty native image source"));

    // if argCount is 1 and argValue[NUM_0] is string, get image property
    if (argCount == NUM_1 && ImageNapiUtils::getType(env, argValue[NUM_0]) == napi_string) {
        std::string key = ImageNapiUtils::GetStringArgument(env, argValue[NUM_0]);
        std::string value = "";
        napi_value result = nullptr;
        napi_get_undefined(env, &result);

        uint32_t ret = imageSourceNapi->nativeImgSrc->GetImagePropertyStringBySync(NUM_0, key, value);
        if (ret == SUCCESS) {
            napi_create_string_utf8(env, value.c_str(), value.length(), &result);
            return result;
        }
        if (ret == Media::ERR_IMAGE_PROPERTY_NOT_EXIST) {
            std::string errMsg = "The requested image property does not exist or is not supported. key: " + key;
            IMAGE_LOGE("%{public}s: %{public}s, errorCode=%{public}u", __func__, errMsg.c_str(), ret);
            return ImageNapiUtils::ThrowExceptionError(env, IMAGE_SOURCE_UNSUPPORTED_METADATA, errMsg);
        }
        if (ret == Media::ERR_IMAGE_SOURCE_DATA) {
            const std::string errMsg =
                "Unsupported MIME type. The requested image property is not available for this image source.";
            IMAGE_LOGE("%{public}s: %{public}s, errorCode=%{public}u", __func__, errMsg.c_str(), ret);
            return ImageNapiUtils::ThrowExceptionError(env, IMAGE_SOURCE_UNSUPPORTED_MIMETYPE, errMsg);
        }
        if (ret == Media::ERR_IMAGE_DECODE_EXIF_UNSUPPORT) {
            const std::string errMsg = key.empty() ?
                "Unable to read the image property because the property key is empty." :
                "Unable to read the image property because the EXIF data is unavailable or invalid.";
            IMAGE_LOGE("%{public}s: %{public}s, errorCode=%{public}u", __func__, errMsg.c_str(), ret);
            return ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_SOURCE, errMsg);
        }
    }
    const std::string errMsg =
        "Failed to read the image property. Ensure the property key is a string and the image source is valid.";
    IMAGE_LOGE("%{public}s: %{public}s", __func__, errMsg.c_str());
    return ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_SOURCE, errMsg);
}

static void UpdateDataExecute(napi_env env, void *data)
{
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    uint8_t *buffer = static_cast<uint8_t*>(context->updataBuffer);
    uint32_t lastSize = 0;
    if (context->updataBufferOffset < context->updataBufferSize) {
        buffer = buffer + context->updataBufferOffset;
        lastSize = context->updataBufferSize - context->updataBufferOffset;
    }

    uint32_t size = context->updataLength < lastSize ? context->updataLength : lastSize;

    uint32_t res = context->rImageSource->UpdateData(buffer, size,
                                                     context->isCompleted);
    context->isSuccess = res == 0;
#if defined(_WIN32) || defined(_APPLE) || defined(ANDROID_PLATFORM) || defined(IOS_PLATFORM)
    if (context->isSuccess && context->constructor_ != nullptr) {
        auto incPixelMap = context->constructor_->GetIncrementalPixelMap();
        if (incPixelMap != nullptr) {
            uint8_t decodeProgress = 0;
            uint32_t err = incPixelMap->PromoteDecoding(decodeProgress);
            if (!(err == SUCCESS || (err == ERR_IMAGE_SOURCE_DATA_INCOMPLETE && !context->isCompleted))) {
                IMAGE_LOGE("UpdateData PromoteDecoding error");
                context->isSuccess = false;
            }
            if (context->isCompleted) {
                incPixelMap->DetachFromDecoding();
            }
        }
    }
#endif
}

static void UpdateDataComplete(napi_env env, napi_status status, void *data)
{
    napi_value result = nullptr;
    napi_create_object(env, &result);

    auto context = static_cast<ImageSourceAsyncContext*>(data);

    NAPI_CHECK_AND_DELETE_REF(env, context->updataBufferRef);

    napi_get_boolean(env, context->isSuccess, &result);
    ImageSourceCallbackRoutine(env, context, result);
}

static bool isNapiTypedArray(napi_env env, napi_value val)
{
    bool res = false;
    napi_is_typedarray(env, val, &res);
    IMAGE_LOGD("isNapiTypedArray %{public}d", res);
    return res;
}

napi_value ImageSourceNapi::UpdateData(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    int32_t refCount = 1;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_5] = {0};
    size_t argCount = 5;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMAGE_LOGD("UpdateData argCount is [%{public}zu]", argCount);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));

    std::unique_ptr<ImageSourceAsyncContext> asyncContext = std::make_unique<ImageSourceAsyncContext>();
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&asyncContext->constructor_));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->constructor_),
        nullptr, IMAGE_LOGE("fail to unwrap context"));

    asyncContext->rImageSource = asyncContext->constructor_->nativeImgSrc;

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rImageSource),
        nullptr, IMAGE_LOGE("empty native rImageSource"));
    IMAGE_LOGD("UpdateData argCount %{public}zu", argCount);
    if (argCount > NUM_0 && isNapiTypedArray(env, argValue[NUM_0])) {
        IMAGE_LOGI("UpdateData napi_get_arraybuffer_info ");
        napi_typedarray_type type;
        napi_value arraybuffer;
        size_t offset;
        status = napi_get_typedarray_info(env, argValue[NUM_0], &type,
            &(asyncContext->updataBufferSize), &(asyncContext->updataBuffer),
            &arraybuffer, &offset);
        if (status == napi_ok) {
            status = napi_create_reference(env, arraybuffer, NUM_1, &(asyncContext->updataBufferRef));
        }
    }

    if (argCount >= NUM_2 && ImageNapiUtils::getType(env, argValue[NUM_1]) == napi_boolean) {
        status = napi_get_value_bool(env, argValue[NUM_1], &(asyncContext->isCompleted));
    }

    if (argCount >= NUM_3 && ImageNapiUtils::getType(env, argValue[NUM_2]) == napi_number) {
        asyncContext->updataBufferOffset = 0;
        status = napi_get_value_uint32(env, argValue[NUM_2], &(asyncContext->updataBufferOffset));
        IMAGE_LOGD("asyncContext->updataBufferOffset is [%{public}u]", asyncContext->updataBufferOffset);
    }

    if (argCount >= NUM_4 && ImageNapiUtils::getType(env, argValue[NUM_3]) == napi_number) {
        asyncContext->updataLength = 0;
        status = napi_get_value_uint32(env, argValue[NUM_3], &(asyncContext->updataLength));
        IMAGE_LOGD("asyncContext->updataLength is [%{public}u]", asyncContext->updataLength);
    }

    if (!IMG_IS_OK(status)) {
        IMAGE_LOGE("fail to UpdateData");
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->updataBufferRef);
        napi_get_undefined(env, &result);
        return result;
    }

    if (argCount == NUM_5 && ImageNapiUtils::getType(env, argValue[NUM_4]) == napi_function) {
        napi_create_reference(env, argValue[NUM_4], refCount, &asyncContext->callbackRef);
    }

    if (argCount == NUM_3 && ImageNapiUtils::getType(env, argValue[NUM_2]) == napi_function) {
        napi_create_reference(env, argValue[NUM_2], refCount, &asyncContext->callbackRef);
    }

    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }

    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "UpdateData",
        UpdateDataExecute, UpdateDataComplete, asyncContext, asyncContext->work);

    if (!IMG_IS_OK(status)) {
        IMAGE_LOGE("fail to create async work");
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->updataBufferRef);
        return nullptr;
    }
    return result;
}

STATIC_EXEC_FUNC(Release)
{
    IMAGE_LOGD("%{public}s IN", __func__);
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    if (context != nullptr && context->constructor_ != nullptr) {
        delete context->constructor_;
        context->constructor_ = nullptr;
    }
}

STATIC_COMPLETE_FUNC(Release)
{
    IMAGE_LOGD("%{public}s IN", __func__);
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    ImageSourceCallbackRoutine(env, const_cast<ImageSourceAsyncContext *&>(context), result);
}

napi_value ImageSourceNapi::Release(napi_env env, napi_callback_info info)
{
    IMAGE_LOGD("Release enter");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    int32_t refCount = 1;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_1] = {0};
    size_t argCount = 1;

    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMAGE_LOGD("Release argCount is [%{public}zu]", argCount);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), result, IMAGE_LOGE("fail to napi_get_cb_info"));

    std::unique_ptr<ImageSourceAsyncContext> asyncContext = std::make_unique<ImageSourceAsyncContext>();
    ImageSourceNapi *typeCheckedObj = nullptr;
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&typeCheckedObj));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, typeCheckedObj), result,
        IMAGE_LOGE("fail to unwrap context"));

    status = napi_remove_wrap(env, thisVar, reinterpret_cast<void**>(&asyncContext->constructor_));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->constructor_), result,
        IMAGE_LOGE("fail to unwrap context"));

    IMAGE_LOGD("Release argCount is [%{public}zu]", argCount);
    if (argCount == 1 && ImageNapiUtils::getType(env, argValue[NUM_0]) == napi_function) {
        napi_create_reference(env, argValue[NUM_0], refCount, &asyncContext->callbackRef);
    }

    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    }

    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "Release", ReleaseExec, ReleaseComplete, asyncContext,
        asyncContext->work);
    if (!IMG_IS_OK(status)) {
        IMAGE_LOGE("fail to create async work");
        NAPI_CHECK_AND_DELETE_REF(env, asyncContext->callbackRef);
    }
    IMAGE_LOGD("Release exit");
    return result;
}

void ImageSourceNapi::release()
{
    if (!isRelease) {
        if (nativeImgSrc != nullptr) {
            nativeImgSrc = nullptr;
        }
        isRelease = true;
    }
}

static std::unique_ptr<ImageSourceAsyncContext> UnwrapContextForList(napi_env env, napi_callback_info info,
    bool parsePurgeable = false)
{
    int32_t refCount = 1;
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_3] = {0};
    size_t argCount = NUM_3;

    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMAGE_LOGD("UnwrapContextForList argCount is [%{public}zu]", argCount);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));

    std::unique_ptr<ImageSourceAsyncContext> context = std::make_unique<ImageSourceAsyncContext>();
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&context->constructor_));

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, context->constructor_),
        nullptr, IMAGE_LOGE("fail to unwrap context"));

    context->rImageSource = context->constructor_->nativeImgSrc;

    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, context->rImageSource),
        nullptr, IMAGE_LOGE("empty native rImageSource"));

    if (argCount > NUM_2) {
        IMAGE_LOGE("argCount mismatch");
        return nullptr;
    }

    if (argCount > NUM_0) {
        if (ImageNapiUtils::getType(env, argValue[NUM_0]) == napi_object) {
            IMAGE_LOGD("UnwrapContextForList object");
            if (!ParseDecodeOptions(env, argValue[NUM_0], &(context->decodeOpts),
                                    &(context->index), context->errMsg, parsePurgeable)) {
                IMAGE_LOGE("DecodeOptions mismatch");
            }
        }

        if (ImageNapiUtils::getType(env, argValue[argCount - 1]) == napi_function) {
            IMAGE_LOGD("UnwrapContextForList function");
            napi_create_reference(env, argValue[argCount - 1], refCount, &context->callbackRef);
        }
    }

    return context;
}

static ImageSourceAsyncContext* CheckAsyncContext(ImageSourceAsyncContext* context, bool check)
{
    if (context == nullptr) {
        IMAGE_LOGE("context is nullptr");
        return nullptr;
    }

    if (check) {
        if (context->errMsg.size() > 0) {
            IMAGE_LOGE("mismatch args");
            context->status = ERROR;
            return nullptr;
        }

        if (context->rImageSource == nullptr) {
            IMAGE_LOGE("empty context rImageSource");
            context->status = ERROR;
            return nullptr;
        }
    }

    return context;
}

STATIC_EXEC_FUNC(CreatePixelMapList)
{
    if (data == nullptr) {
        IMAGE_LOGE("data is nullptr");
        return;
    }

    auto context = CheckAsyncContext(static_cast<ImageSourceAsyncContext*>(data), true);
    if (context == nullptr) {
        IMAGE_LOGE("check async context fail");
        return;
    }

    context->pixelMaps = nullptr;
    uint32_t errorCode = 0;
    uint32_t frameCount = context->rImageSource->GetFrameCount(errorCode);
    if ((errorCode == SUCCESS) && (context->index >= NUM_0) && (context->index < frameCount)) {
        context->decodeOpts.invokeType = JS_INTERFACE;
        ImageInfo imageInfo;
        if (context->rImageSource->GetImageInfo(imageInfo) == SUCCESS &&
            (imageInfo.encodedFormat == IMAGE_HEIFS_FORMAT || imageInfo.encodedFormat == IMAGE_AVIS_FORMAT)) {
            context->decodeOpts.isAnimationDecode = true;
        }
        context->pixelMaps = context->rImageSource->CreatePixelMapList(context->decodeOpts, errorCode);
        if (imageInfo.encodedFormat == IMAGE_AVIS_FORMAT || imageInfo.encodedFormat == IMAGE_AVIF_FORMAT) {
            errorCode = errorCode == ERR_MEDIA_FORMAT_UNSUPPORT ? ERR_IMAGE_DATA_UNSUPPORT : errorCode;
        }
    }
    if ((errorCode == SUCCESS) && IMG_NOT_NULL(context->pixelMaps)) {
        context->status = SUCCESS;
    } else {
        context->status = (errorCode != SUCCESS) ? errorCode : ERROR;
        std::string mappedErrorMsg;
        GenerateErrMsg(context, mappedErrorMsg);
        context->errMsg = "Create PixelMap List error: " + mappedErrorMsg;
        IMAGE_LOGE("CreatePixelMapList failed: ret=%{public}u, index=%{public}u.",
            context->status, context->index);
    }
}

STATIC_COMPLETE_FUNC(CreatePixelMapList)
{
    if (data == nullptr) {
        IMAGE_LOGE("data is nullptr");
        return;
    }

    auto context = CheckAsyncContext(static_cast<ImageSourceAsyncContext*>(data), false);
    if (context == nullptr) {
        IMAGE_LOGE("check async context fail");
        return;
    }

    napi_value result = nullptr;
    if ((context->status == SUCCESS) && IMG_NOT_NULL(context->pixelMaps)) {
        IMAGE_LOGD("CreatePixelMapListComplete array");
        napi_create_array(env, &result);
        size_t i = 0;
        for (auto &pixelMap : *context->pixelMaps.get()) {
            auto napiPixelMap = PixelMapNapi::CreatePixelMap(env, std::move(pixelMap));
            napi_set_element(env, result, i, napiPixelMap);
            i++;
        }
    } else {
        IMAGE_LOGD("CreatePixelMapListComplete undefined");
        napi_get_undefined(env, &result);
    }

    IMAGE_LOGD("CreatePixelMapListComplete set to nullptr");
    context->pixelMaps = nullptr;

    ImageSourceCallbackWithErrorObj(env, context, result);
}

napi_value ImageSourceNapi::CreatePixelMapList(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("ImageSourceNapi::CreatePixelMapList");

    auto asyncContext = UnwrapContextForList(env, info, true);
    if (asyncContext == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_DATA_ABNORMAL,
            "async context unwrap failed");
    }

    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }

    ImageNapiUtils::HicheckerReport();

    napi_status status;
    IMG_CREATE_CREATE_ASYNC_WORK_WITH_QOS(env, status, "CreatePixelMapList", CreatePixelMapListExec,
        CreatePixelMapListComplete, asyncContext, asyncContext->work, napi_qos_user_initiated);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to create async work"));

    return result;
}

STATIC_EXEC_FUNC(GetDelayTime)
{
    if (data == nullptr) {
        IMAGE_LOGE("data is nullptr");
        return;
    }

    auto context = CheckAsyncContext(static_cast<ImageSourceAsyncContext*>(data), true);
    if (context == nullptr) {
        IMAGE_LOGE("check async context fail");
        return;
    }

    uint32_t errorCode = 0;
    context->delayTimes = context->rImageSource->GetDelayTime(errorCode);
    if ((errorCode == SUCCESS) && IMG_NOT_NULL(context->delayTimes)) {
        context->status = SUCCESS;
    } else {
        context->status = (errorCode != SUCCESS) ? errorCode : ERROR;
        std::string mappedErrorMsg;
        GenerateErrMsg(context, mappedErrorMsg);
        context->errMsg = "Get DelayTime error: " + mappedErrorMsg;
        IMAGE_LOGE("GetDelayTime failed: ret=%{public}u.", context->status);
    }
}

STATIC_COMPLETE_FUNC(GetDelayTime)
{
    if (data == nullptr) {
        IMAGE_LOGE("data is nullptr");
        return;
    }

    auto context = CheckAsyncContext(static_cast<ImageSourceAsyncContext*>(data), false);
    if (context == nullptr) {
        IMAGE_LOGE("check async context fail");
        return;
    }

    napi_value result = nullptr;
    if (context->status == SUCCESS && IMG_NOT_NULL(context->delayTimes)) {
        IMAGE_LOGD("GetDelayTimeComplete array");
        napi_create_array(env, &result);
        size_t i = 0;
        for (auto delayTime : *context->delayTimes) {
            napi_value napiDelayTime = nullptr;
            napi_create_uint32(env, delayTime, &napiDelayTime);
            napi_set_element(env, result, i, napiDelayTime);
            i++;
        }
    } else {
        IMAGE_LOGD("GetDelayTimeComplete undefined");
        napi_get_undefined(env, &result);
    }

    IMAGE_LOGD("GetDelayTimeComplete set to nullptr");
    context->delayTimes = nullptr;
    ImageSourceCallbackWithErrorObj(env, context, result);
}

napi_value ImageSourceNapi::GetDelayTime(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("ImageSourceNapi::GetDelayTime");

    auto asyncContext = UnwrapContextForList(env, info);
    if (asyncContext == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_DATA_ABNORMAL,
            "async context unwrap failed");
    }

    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }

    napi_status status;
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "GetDelayTime", GetDelayTimeExec,
        GetDelayTimeComplete, asyncContext, asyncContext->work);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to create async work"));

    return result;
}

STATIC_EXEC_FUNC(GetDisposalType)
{
    if (data == nullptr) {
        IMAGE_LOGE("data is nullptr");
        return;
    }

    auto context = CheckAsyncContext(static_cast<ImageSourceAsyncContext*>(data), true);
    if (context == nullptr) {
        IMAGE_LOGE("check async context fail");
        return;
    }

    uint32_t errorCode = 0;
    context->disposalType = context->rImageSource->GetDisposalType(errorCode);
    if ((errorCode == SUCCESS) && IMG_NOT_NULL(context->disposalType)) {
        context->status = SUCCESS;
    } else {
        context->status = (errorCode != SUCCESS) ? errorCode : ERROR;
        std::string mappedErrorMsg;
        GenerateErrMsg(context, mappedErrorMsg);
        context->errMsg = "Get DisposalType error: " + mappedErrorMsg;
        IMAGE_LOGE("GetDisposalType failed: ret=%{public}u.", context->status);
    }
}

STATIC_COMPLETE_FUNC(GetDisposalType)
{
    if (data == nullptr) {
        IMAGE_LOGE("data is nullptr");
        return;
    }

    auto context = CheckAsyncContext(static_cast<ImageSourceAsyncContext*>(data), false);
    if (context == nullptr) {
        IMAGE_LOGE("check async context fail");
        return;
    }

    napi_value result = nullptr;
    if (context->status == SUCCESS && IMG_NOT_NULL(context->disposalType)) {
        IMAGE_LOGD("GetDisposalTypeComplete array");
        napi_create_array(env, &result);
        size_t i = 0;
        for (auto disposalType : *context->disposalType) {
            napi_value napiDisposalType = nullptr;
            napi_create_uint32(env, disposalType, &napiDisposalType);
            napi_set_element(env, result, i, napiDisposalType);
            i++;
        }
    } else {
        IMAGE_LOGD("GetDisposalTypeComplete undefined");
        napi_get_undefined(env, &result);
    }

    IMAGE_LOGD("GetDisposalTypeComplete set to nullptr");
    context->disposalType = nullptr;
    ImageSourceCallbackWithErrorObj(env, context, result);
}

napi_value ImageSourceNapi::GetDisposalType(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("ImageSourceNapi::GetDisposalType");

    auto asyncContext = UnwrapContextForList(env, info);
    if (asyncContext == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_DATA_ABNORMAL,
            "async context unwrap failed");
    }

    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }

    napi_status status;
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "GetDisposalType", GetDisposalTypeExec,
        GetDisposalTypeComplete, asyncContext, asyncContext->work);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to create async work"));

    return result;
}

STATIC_EXEC_FUNC(GetFrameCount)
{
    if (data == nullptr) {
        IMAGE_LOGE("data is nullptr");
        return;
    }

    auto context = CheckAsyncContext(static_cast<ImageSourceAsyncContext*>(data), true);
    if (context == nullptr) {
        IMAGE_LOGE("check async context fail");
        return;
    }

    uint32_t errorCode = 0;
    context->frameCount = context->rImageSource->GetFrameCount(errorCode);
    IMAGE_LOGD("GetFrameCountExec count=%{public}u, error=%{public}u", context->frameCount, errorCode);
    if (errorCode == SUCCESS) {
        context->status = SUCCESS;
    } else {
        context->status = errorCode;
        std::string mappedErrorMsg;
        GenerateErrMsg(context, mappedErrorMsg);
        context->errMsg = "Get FrameCount error: " + mappedErrorMsg;
        IMAGE_LOGE("GetFrameCount failed: ret=%{public}u.", context->status);
    }
}

STATIC_COMPLETE_FUNC(GetFrameCount)
{
    if (data == nullptr) {
        IMAGE_LOGE("data is nullptr");
        return;
    }

    auto context = CheckAsyncContext(static_cast<ImageSourceAsyncContext*>(data), false);
    if (context == nullptr) {
        IMAGE_LOGE("check async context fail");
        return;
    }

    napi_value result = nullptr;
    if (context->status == SUCCESS) {
        IMAGE_LOGD("GetFrameCountComplete uint");
        napi_create_uint32(env, context->frameCount, &result);
    } else {
        IMAGE_LOGD("GetFrameCountComplete undefined");
        napi_get_undefined(env, &result);
    }

    context->frameCount = 0;
    ImageSourceCallbackWithErrorObj(env, context, result);
}

napi_value ImageSourceNapi::GetFrameCount(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("ImageSourceNapi::GetFrameCount");

    auto asyncContext = UnwrapContextForList(env, info);
    if (asyncContext == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_DATA_ABNORMAL,
            "async context unwrap failed");
    }

    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }

    napi_status status;
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "GetFrameCount", GetFrameCountExec,
        GetFrameCountComplete, asyncContext, asyncContext->work);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to create async work"));

    return result;
}

int32_t ImageSourceNapi::CreateImageSourceNapi(napi_env env, napi_value* result)
{
    napi_value constructor = nullptr;
    napi_status status = napi_ok;
    PrepareNapiEnv(env);

    status = napi_get_reference_value(env, sConstructor_, &constructor);
    if (status == napi_ok && constructor != nullptr) {
        status = napi_new_instance(env, constructor, NUM_0, nullptr, result);
    }

    if (status != napi_ok || result == nullptr) {
        IMAGE_LOGE("CreateImageSourceNapi new instance failed");
        napi_get_undefined(env, result);
        return ERR_IMAGE_DATA_ABNORMAL;
    }
    return SUCCESS;
}

napi_value ImageSourceNapi::CreateImageSourceNapi(napi_env env, std::shared_ptr<ImageSource> imageSource)
{
    if (sConstructor_ == nullptr) {
        napi_value exports = nullptr;
        napi_create_object(env, &exports);
        ImageSourceNapi::Init(env, exports);
    }
    napi_value constructor = nullptr;
    napi_value result = nullptr;
    napi_status status = napi_get_reference_value(env, sConstructor_, &constructor);
    if (IMG_IS_OK(status)) {
        if (imageSource != nullptr) {
            sImgSrc_ = std::move(imageSource);
            status = napi_new_instance(env, constructor, NUM_0, nullptr, &result);
        } else {
            status = napi_invalid_arg;
            IMAGE_LOGE("New ImageSourceNapi Instance imageSource is nullptr");
            napi_get_undefined(env, &result);
        }
    }
    if (!IMG_IS_OK(status)) {
        IMAGE_LOGE("CreateImageSource | New instance could not be obtained");
        napi_get_undefined(env, &result);
    }
    return result;
}

STATIC_EXEC_FUNC(IsJpegProgressive)
{
    if (data == nullptr) {
        IMAGE_LOGE("data is nullptr");
        return;
    }

    auto context = CheckAsyncContext(static_cast<ImageSourceAsyncContext*>(data), true);
    if (context == nullptr || context->rImageSource == nullptr) {
        IMAGE_LOGE("check async context fail");
        return;
    }

    context->isProgressiveJpeg = context->rImageSource->IsJpegProgressive(context->status);
    if (context->status != SUCCESS) {
        Image_ErrorCode apiErrorCode = ConvertToErrorCode(context->status);
        std::string apiErrorMsg = GetErrorCodeMsg(apiErrorCode);
        context->errMsgArray.emplace(apiErrorCode, apiErrorMsg);
        IMAGE_LOGD("IsJpegProgressive error");
    }
}

STATIC_COMPLETE_FUNC(IsJpegProgressive)
{
    if (data == nullptr) {
        IMAGE_LOGE("data is nullptr");
        return;
    }

    auto context = CheckAsyncContext(static_cast<ImageSourceAsyncContext*>(data), false);
    if (context == nullptr) {
        IMAGE_LOGE("check async context fail");
        return;
    }

    napi_value result = nullptr;
    if (context->status == SUCCESS) {
        IMAGE_LOGD("IsJpegProgressiveComplete");
        napi_get_boolean(env, context->isProgressiveJpeg, &result);
    } else {
        napi_get_undefined(env, &result);
    }
    context->isProgressiveJpeg = false;
    ImageSourceCallbackRoutine(env, context, result);
}

napi_value ImageSourceNapi::IsJpegProgressive(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("ImageSourceNapi::IsJpegProgressive");
    IMAGE_LOGD("[ImageSourceNapi]IsJpegProgressive IN");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    if (!ImageSystemProperties::IsSystemApp()) {
        IMAGE_LOGE("This interface can be called only by system apps");
        return ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_SOURCE,
            "This interface can be called only by system apps");
    }

    napi_status status;
    auto asyncContext = UnwrapContextForList(env, info);
    if (asyncContext == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_SOURCE, "async context unwrap failed");
    }
    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }

    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "IsJpegProgressive", IsJpegProgressiveExec,
        IsJpegProgressiveComplete, asyncContext, asyncContext->work);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to create async work"));
    IMAGE_LOGD("[ImageSourceNapi]IsJpegProgressive OUT");
    return result;
}

extern "C" {
napi_value GetImageSourceNapi(napi_env env, std::shared_ptr<ImageSource> imageSource)
{
    return ImageSourceNapi::CreateImageSourceNapi(env, imageSource);
}

bool GetNativeImageSource(void *imageSourceNapi, std::shared_ptr<ImageSource> &imageSource)
{
    if (imageSourceNapi == nullptr) {
        IMAGE_LOGE("%{public}s imageSourceNapi is nullptr", __func__);
        return false;
    }
    imageSource = reinterpret_cast<ImageSourceNapi*>(imageSourceNapi)->nativeImgSrc;
    return true;
}
}

void ImageSourceNapi::SetIncrementalPixelMap(std::shared_ptr<IncrementalPixelMap> incrementalPixelMap)
{
    navIncPixelMap_ = incrementalPixelMap;
}

void ImageSourceNapi::SetNativeImageSource(std::shared_ptr<ImageSource> imageSource)
{
    nativeImgSrc = imageSource;
}

void ImageSourceNapi::SetImageResource(ImageResource resource)
{
    resource_.type = resource.type;
    resource_.fd = resource.fd;
    resource_.path = resource.path;
    resource_.buffer = resource.buffer;
    resource_.bufferSize = resource.bufferSize;
}

ImageResource ImageSourceNapi::GetImageResource()
{
    return resource_;
}

#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
static void CreatePictureAtIndexExecute(napi_env env, void *data)
{
    IMAGE_LOGD("[ImageSourceNapi]CreatePictureAtIndexExecute IN");
    CHECK_ERROR_RETURN_LOG(data == nullptr, "data is nullptr");

    auto context = static_cast<ImageSourceAsyncContext*>(data);
    CHECK_ERROR_RETURN_LOG(context == nullptr, "empty context");

    if (context->errMsg.size() > 0) {
        IMAGE_LOGE("mismatch args");
        context->status = ERROR;
        return;
    }

    uint32_t errorCode = ERR_MEDIA_INVALID_VALUE;
    context->rPicture = context->rImageSource->CreatePictureAtIndex(context->index, errorCode);
    if (errorCode != SUCCESS || context->rPicture == nullptr) {
        context->status = ERROR;
        auto errMsg = ImageErrorConvert::CreatePictureAtIndexMakeErrMsg(errorCode);
        context->errMsgArray.insert(errMsg);
    } else {
        context->status = SUCCESS;
    }

    IMAGE_LOGD("[ImageSourceNapi]CreatePictureAtIndexExecute OUT");
}

static void CreatePictureAtIndexComplete(napi_env env, napi_status status, void *data)
{
    IMAGE_LOGD("[ImageSourceNapi]CreatePictureAtIndexComplete IN");
    napi_value result = nullptr;
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    CHECK_ERROR_RETURN_LOG(context == nullptr, "empty context");

    if (context->status == SUCCESS) {
        result = PictureNapi::CreatePicture(env, context->rPicture);
    } else {
        napi_get_undefined(env, &result);
    }
    IMAGE_LOGD("[ImageSourceNapi]CreatePictureAtIndexComplete OUT");
    ImageSourceCallbackRoutine(env, context, result);
}

napi_value ImageSourceNapi::CreatePictureAtIndex(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_1] = {0};
    size_t argCount = NUM_1;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, thisVar), nullptr, IMAGE_LOGE("fail to get thisVar"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));

    std::unique_ptr<ImageSourceAsyncContext> asyncContext = std::make_unique<ImageSourceAsyncContext>();

    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&asyncContext->constructor_));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->constructor_),
        nullptr, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->constructor_->nativeImgSrc),
        nullptr, IMAGE_LOGE("fail to unwrap nativeImgSrc"));
    asyncContext->rImageSource = asyncContext->constructor_->nativeImgSrc;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rImageSource),
        nullptr, IMAGE_LOGE("empty native rImageSource"));

    if (argCount == NUM_1) {
        if (ImageNapiUtils::getType(env, argValue[NUM_0]) != napi_number) {
            return ImageNapiUtils::ThrowExceptionError(env, IMAGE_SOURCE_UNSUPPORTED_OPTIONS, "Invalid argument type");
        }
        napi_get_value_uint32(env, argValue[NUM_0], &asyncContext->index);
    } else {
        IMAGE_LOGE("argCount mismatch");
        return result;
    }

    napi_create_promise(env, &(asyncContext->deferred), &result);

    ImageNapiUtils::HicheckerReport();
    IMG_CREATE_CREATE_ASYNC_WORK_WITH_QOS(env, status, "CreatePictureAtIndex", CreatePictureAtIndexExecute,
        CreatePictureAtIndexComplete, asyncContext, asyncContext->work, napi_qos_user_initiated);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to create async work"));
    return result;
}

static void CreatePictureExecute(napi_env env, void *data)
{
    IMAGE_LOGD("[ImageSourceNapi]CreatePictureExecute IN");
    if (data == nullptr) {
        IMAGE_LOGE("data is nullptr");
        return;
    }
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    if (context == nullptr) {
        IMAGE_LOGE("empty context");
        return;
    }

    if (context->errMsg.size() > 0) {
        IMAGE_LOGE("mismatch args");
        context->status = ERROR;
        return;
    }

    uint32_t errorCode;
    context->rPicture = context->rImageSource->CreatePicture(context->decodingOptsForPicture, errorCode);
    if (context->rPicture != nullptr) {
        context->status = SUCCESS;
    } else {
        if (errorCode == ERR_IMAGE_DESIRED_PIXELFORMAT_UNSUPPORTED) {
            context->status = ERR_IMAGE_DESIRED_PIXELFORMAT_UNSUPPORTED;
        } else {
            context->status = ERROR;
        }
        IMAGE_LOGE("CreatePicture failed: ret=%{public}u.", errorCode);
    }

    IMAGE_LOGD("[ImageSourceNapi]CreatePictureExecute OUT");
}

static void CreatePictureComplete(napi_env env, napi_status status, void *data)
{
    IMAGE_LOGD("CreatePictureComplete IN");
    napi_value result = nullptr;
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    CHECK_ERROR_RETURN_LOG(context == nullptr, "context is nullptr");

    if (context->status == SUCCESS) {
        result = PictureNapi::CreatePicture(env, context->rPicture);
    } else if (context->status == ERR_IMAGE_DESIRED_PIXELFORMAT_UNSUPPORTED) {
        std::pair<int32_t, std::string> errorMsg(static_cast<int32_t>(IMAGE_SOURCE_UNSUPPORTED_OPTIONS),
            "DesiredPixelFormat error: Unsupported options. For example, unsupported desiredPixelFormat causes "
            "a failure in converting an image into the desired pixel format.");
        context->errMsgArray.insert(errorMsg);
        napi_get_undefined(env, &result);
    } else {
        std::pair<int32_t, std::string> errorMsg(static_cast<int32_t>(IMAGE_DECODE_FAILED),
            "Create Picture error: Decode failed.");
        context->errMsgArray.insert(errorMsg);
        napi_get_undefined(env, &result);
    }
    IMAGE_LOGD("CreatePictureComplete OUT");
    ImageSourceCallbackRoutine(env, context, result);
}

static bool ParsePixelFormatForPicture(napi_env env, napi_value root, const char* name,
    DecodingOptionsForPicture* opts)
{
    uint32_t tmpNumber = 0;
    if (!GET_UINT32_BY_NAME(root, name, tmpNumber)) {
        IMAGE_LOGD("no %{public}s", name);
        return true;
    }
    if (!IsSupportPixelFormat(tmpNumber)) {
        IMAGE_LOGD("Invalid %{public}s %{public}d", name, tmpNumber);
        return false;
    }

    opts->desiredPixelFormat = ParsePixelFormat(tmpNumber);

    return true;
}

static bool ParseDecodingOptionsForPicture(napi_env env, napi_value root, DecodingOptionsForPicture* opts)
{
    napi_value tmpValue = nullptr;
    if (napi_get_named_property(env, root, "desiredAuxiliaryPictures", &tmpValue) != napi_ok) {
        IMAGE_LOGE("fail to named property desiredAuxiliaryPictures");
        return false;
    }

    uint32_t arrayLen = 0;
    napi_status status = napi_get_array_length(env, tmpValue, &arrayLen);
    if (status != napi_ok) {
        IMAGE_LOGE("Get array length failed: %{public}d", status);
        return false;
    }

    napi_value element;
    uint32_t type;
    for (uint32_t i = 0; i < arrayLen; i++) {
        if (napi_get_element(env, tmpValue, i, &element) != napi_ok) {
            IMAGE_LOGE("get array element failed");
            return false;
        }
        if (napi_get_value_uint32(env, element, &type) != napi_ok) {
            IMAGE_LOGE("get type from element failed");
            return false;
        }
        if (ImageNapiUtils::GetNapiSupportedAuxiliaryPictureType().count(static_cast<AuxiliaryPictureType>(type))) {
            opts->desireAuxiliaryPictures.insert(AuxiliaryPictureType(type));
            IMAGE_LOGD("desireAuxiliaryPictures[%{public}d]: %{public}d", i, type);
        } else {
            IMAGE_LOGE("unknown auxiliary picture type");
            return false;
        }
    }

    if (!GET_NODE_BY_NAME(root, "desiredSizeForMainPixelMap", tmpValue)) {
        IMAGE_LOGD("no desiredSizeForMainPixelMap");
    } else {
        if (!ParseSize(env, tmpValue, &(opts->desiredSizeForMainPixelMap))) {
            IMAGE_LOGD("ParseSize error");
        }
    }

    if (!ParsePixelFormatForPicture(env, root, "desiredPixelFormat", opts)) {
        return false;
    }
    
    return true;
}

napi_value ImageSourceNapi::CreatePicture(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[NUM_1] = {0};
    size_t argCount = NUM_1;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, thisVar), nullptr, IMAGE_LOGE("fail to get thisVar"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));

    std::unique_ptr<ImageSourceAsyncContext> asyncContext = std::make_unique<ImageSourceAsyncContext>();

    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&asyncContext->constructor_));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->constructor_),
        nullptr, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->constructor_->nativeImgSrc),
        nullptr, IMAGE_LOGE("fail to unwrap nativeImgSrc"));
    asyncContext->rImageSource = asyncContext->constructor_->nativeImgSrc;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rImageSource),
        nullptr, IMAGE_LOGE("empty native rImageSource"));

    if (argCount == NUM_0) {
        asyncContext->decodingOptsForPicture.desireAuxiliaryPictures = {
            ImageNapiUtils::GetNapiSupportedAuxiliaryPictureType().begin(),
            ImageNapiUtils::GetNapiSupportedAuxiliaryPictureType().end()
        };
    } else if (argCount == NUM_1) {
        if (!ParseDecodingOptionsForPicture(env, argValue[NUM_0], &(asyncContext->decodingOptsForPicture))) {
            return ImageNapiUtils::ThrowExceptionError(env, IMAGE_BAD_PARAMETER,
                "DecodingOptionsForPicture mismatch");
        }
    }

    napi_create_promise(env, &(asyncContext->deferred), &result);

    ImageNapiUtils::HicheckerReport();
    IMG_CREATE_CREATE_ASYNC_WORK_WITH_QOS(env, status, "CreatePicture", CreatePictureExecute,
        CreatePictureComplete, asyncContext, asyncContext->work, napi_qos_user_initiated);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        nullptr, IMAGE_LOGE("fail to create async work"));
    return result;
}

static void CreateThumbnailExecute(napi_env env, void *data)
{
    IMAGE_LOGD("[ImageSourceNapi]CreateThumbnailExecute IN");
    if (data == nullptr) {
        IMAGE_LOGE("%{public}s data is nullptr", __func__);
        return;
    }
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    if (context == nullptr) {
        IMAGE_LOGE("%{public}s empty context", __func__);
        return;
    }

    context->rPixelMap = context->rImageSource->CreateThumbnail(context->decodingOptsForThumbnail, context->status);
    if (context->status != SUCCESS) {
        context->errMsgArray.emplace(ImageErrorConvert::CreateThumbnailMakeErrMsg(context->status));
    }
    IMAGE_LOGD("[ImageSourceNapi]CreateThumbnailExecute OUT");
}

napi_value ImageSourceNapi::CreateThumbnail(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);

    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[TWO_ARGS] = {0};
    size_t argCount = TWO_ARGS;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, thisVar), nullptr, IMAGE_LOGE("fail to get thisVar"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));

    std::unique_ptr<ImageSourceAsyncContext> asyncContext = std::make_unique<ImageSourceAsyncContext>();
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&asyncContext->constructor_));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->constructor_),
        nullptr, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->constructor_->nativeImgSrc),
        nullptr, IMAGE_LOGE("fail to unwrap nativeImgSrc"));
    asyncContext->rImageSource = asyncContext->constructor_->nativeImgSrc;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rImageSource),
        nullptr, IMAGE_LOGE("native rImageSource is nullptr"));

    if (argCount > 0) {
        if (ImageNapiUtils::getType(env, argValue[DECODE_OPTS_INDEX_0]) == napi_object) {
            if (!ParseDecodeOptionsForThumbnail(env, argValue[DECODE_OPTS_INDEX_0],
                &(asyncContext->decodingOptsForThumbnail))) {
                IMAGE_LOGE("DecodingOptionsForThumbnail mismatch");
                return ImageNapiUtils::ThrowExceptionError(env, IMAGE_SOURCE_INVALID_PARAMETER,
                    "DecodingOptionsForThumbnail mismatch", true);
            }
        } else {
            return ImageNapiUtils::ThrowExceptionError(env, IMAGE_SOURCE_INVALID_PARAMETER,
                "DecodingOptionsForThumbnail type mismatch", true);
        }
    }
    napi_create_promise(env, &(asyncContext->deferred), &result);
    ImageNapiUtils::HicheckerReport();
    IMG_CREATE_CREATE_ASYNC_WORK_WITH_QOS(env, status, "CreateThumbnail", CreateThumbnailExecute,
        CreateThumbnailComplete, asyncContext, asyncContext->work, napi_qos_user_initiated);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to create async work"));
    return result;
}

napi_value ImageSourceNapi::CreateThumbnailSync(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    napi_value argValue[TWO_ARGS] = {0};
    size_t argCount = TWO_ARGS;
    IMG_JS_ARGS(env, info, status, argCount, argValue, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, thisVar), nullptr, IMAGE_LOGE("fail to get thisVar"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));
    std::unique_ptr<ImageSourceSyncContext> syncContext = std::make_unique<ImageSourceSyncContext>();
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&syncContext->constructor_));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, syncContext->constructor_),
        nullptr, IMAGE_LOGE("fail to unwrap context"));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, syncContext->constructor_->nativeImgSrc),
        nullptr, IMAGE_LOGE("nativeImgSrc is nullptr"));

    if (argCount > 0) {
        if (ImageNapiUtils::getType(env, argValue[DECODE_OPTS_INDEX_0]) == napi_object) {
            if (!ParseDecodeOptionsForThumbnail(env, argValue[DECODE_OPTS_INDEX_0],
                &(syncContext->decodingOptsForThumbnail))) {
                IMAGE_LOGE("DecodingOptionsForThumbnail mismatch");
                return ImageNapiUtils::ThrowExceptionError(env, IMAGE_SOURCE_INVALID_PARAMETER,
                    "DecodingOptionsForThumbnail mismatch", true);
            }
        } else {
            return ImageNapiUtils::ThrowExceptionError(env, IMAGE_SOURCE_INVALID_PARAMETER,
                "DecodingOptionsForThumbnail type mismatch", true);
        }
    }
    syncContext->rPixelMap = syncContext->constructor_->nativeImgSrc->CreateThumbnail(
        syncContext->decodingOptsForThumbnail, syncContext->status);
    if (syncContext->status != SUCCESS) {
        syncContext->errMsgArray.emplace(ImageErrorConvert::CreateThumbnailMakeErrMsg(syncContext->status));
    }
    result = CreateThumbnailSyncComplete(env, status, static_cast<ImageSourceSyncContext*>((syncContext).get()));
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to create Thumbnail"));
    return result;
}
#endif

STATIC_NAPI_VALUE_FUNC(CreateImageRawData)
{
    IMAGE_LOGD("%{public}s IN", __func__);
    ImageSourceAsyncContext* context = static_cast<ImageSourceAsyncContext*>(data);
    auto &dngData = context->imageRawData;
    napi_value dngDataValue = nullptr;
    ImageNapiUtils::CreateArrayBuffer(env, dngData.data(), dngData.size(), &dngDataValue);
    if (dngData.empty()) {
        napi_get_undefined(env, &dngDataValue);
    }
    context->imageRawData.clear();
    napi_value result = nullptr;
    napi_create_object(env, &result);
    napi_set_named_property(env, result, "buffer", dngDataValue);
    napi_value bitsPerSample = nullptr;
    CREATE_NAPI_INT32(static_cast<int32_t>(context->bitsPerSample), bitsPerSample);
    napi_set_named_property(env, result, "bitsPerPixel", bitsPerSample);
    return result;
}

STATIC_EXEC_FUNC(CreateImageRawData)
{
    IMAGE_LOGD("%{public}s IN", __func__);
    auto context = CheckAsyncContext(static_cast<ImageSourceAsyncContext*>(data), true);
    if (context == nullptr) {
        IMAGE_LOGE("check async context fail");
        return;
    }
    std::vector<uint8_t> imageRawData;
    uint32_t bitsPerSample = 0;
    uint32_t errorCode = context->rImageSource->GetImageRawData(imageRawData, bitsPerSample);
    if (errorCode != SUCCESS) {
        context->status = ERROR;
        Image_ErrorCode apiErrorCode = ConvertToErrorCode(errorCode);
        std::pair<int32_t, std::string> errorMsg(static_cast<int32_t>(apiErrorCode),
            GetImageRawDataErrorMsg(errorCode, apiErrorCode));
        context->errMsgArray.insert(errorMsg);
        IMAGE_LOGE("CreateImageRawData failed: ret=%{public}u.", errorCode);
    } else {
        context->imageRawData = std::move(imageRawData);
        context->bitsPerSample = bitsPerSample;
        context->status = SUCCESS;
    }
}

STATIC_COMPLETE_FUNC(CreateImageRawData)
{
    IMAGE_LOGD("%{public}s IN", __func__);
    napi_value result = nullptr;
    auto context = CheckAsyncContext(static_cast<ImageSourceAsyncContext*>(data), false);
    if (context == nullptr) {
        IMAGE_LOGE("check async context fail");
        return;
    }
    if (context->status == SUCCESS) {
        result = CreateImageRawDataNapiValue(env, static_cast<void*>(context), nullptr);
        if (!IMG_IS_OK(status)) {
            context->status = ERROR;
            IMAGE_LOGE("napi_create_int32 failed!");
            napi_get_undefined(env, &result);
        } else {
            context->status = SUCCESS;
        }
    } else {
        napi_get_undefined(env, &result);
    }

    ImageSourceCallbackRoutine(env, context, result);
}


napi_value ImageSourceNapi::CreateImageRawData(napi_env env, napi_callback_info info)
{
    ImageTrace imageTrace("ImageSourceNapi::CreateImageRawData");
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    napi_status status;
    napi_value thisVar = nullptr;
    IMG_JS_NO_ARGS(env, info, status, thisVar);
    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status), nullptr, IMAGE_LOGE("fail to napi_get_cb_info"));
    std::unique_ptr<ImageSourceAsyncContext> asyncContext = std::make_unique<ImageSourceAsyncContext>();
    status = napi_unwrap_s(env, thisVar, &ImageSourceNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&asyncContext->constructor_));
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->constructor_),
        nullptr, IMAGE_LOGE("fail to unwrap asyncContext"));

    asyncContext->rImageSource = asyncContext->constructor_->nativeImgSrc;
    IMG_NAPI_CHECK_RET_D(IMG_IS_READY(status, asyncContext->rImageSource),
        nullptr, IMAGE_LOGE("empty native rImageSource"));
    if (asyncContext->callbackRef == nullptr) {
        napi_create_promise(env, &(asyncContext->deferred), &result);
    } else {
        napi_get_undefined(env, &result);
    }

    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "CreateImageRawData",
        CreateImageRawDataExec,
        reinterpret_cast<napi_async_complete_callback>(CreateImageRawDataComplete),
        asyncContext,
        asyncContext->work);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        nullptr, IMAGE_LOGE("fail to create async work"));
    return result;
}

static void ModifyImageAllPropertiesExecute(napi_env env, void *data)
{
    IMAGE_LOGI("ModifyImageAllPropertiesExecute start.");
    auto start = std::chrono::high_resolution_clock::now();
    auto context = static_cast<ImageSourceAsyncContext*>(data);
    if (context == nullptr || context->rImageSource == nullptr) {
        IMAGE_LOGE("empty context");
        return;
    }
    context->rImageSource->SetSystemApi(true);
    context->status = context->rImageSource->ModifyImagePropertiesEx(0, context->kVStrArray);
    if (context->status != SUCCESS) {
        auto unsupportedKeys = context->rImageSource->GetModifyExifUnsupportedKeys();
        if (!unsupportedKeys.empty()) {
            context->errMsg = "Failed to modify unsupported keys:";
            for (auto &key : unsupportedKeys) {
                context->errMsg.append(" ").append(key);
            }
        }
    }
    auto end = std::chrono::high_resolution_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
    IMAGE_LOGI("ModifyImageAllPropertiesExecute end, cost: %{public}llu ms", duration.count());
}

napi_value ImageSourceNapi::ModifyImageAllProperties(napi_env env, napi_callback_info info)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    if (!ImageSystemProperties::IsSystemApp()) {
        IMAGE_LOGE("This interface can be called only by system apps");
        return ImageNapiUtils::ThrowExceptionError(env, IMAGE_PERMISSIONS_FAILED,
            "This interface can be called only by system apps");
    }

    napi_status status;
    std::unique_ptr<ImageSourceAsyncContext> asyncContext = UnwrapContextForModify(env, info);
    if (asyncContext == nullptr) {
        return ImageNapiUtils::ThrowExceptionError(env, ERR_IMAGE_WRITE_PROPERTY_FAILED,
            "async context unwrap failed");
    }

    napi_create_promise(env, &(asyncContext->deferred), &result);
    IMG_CREATE_CREATE_ASYNC_WORK(env, status, "ModifyImageAllProperties",
        ModifyImageAllPropertiesExecute,
        reinterpret_cast<napi_async_complete_callback>(ModifyImagePropertiesEnhancedComplete),
        asyncContext,
        asyncContext->work);

    IMG_NAPI_CHECK_RET_D(IMG_IS_OK(status),
        nullptr, IMAGE_LOGE("fail to create async work"));
    return result;
}
}  // namespace Media
}  // namespace OHOS
