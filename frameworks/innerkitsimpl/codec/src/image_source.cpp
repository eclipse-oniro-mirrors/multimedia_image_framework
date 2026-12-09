/*
 * Copyright (C) 2021 Huawei Device Co., Ltd.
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

#include "image_source.h"
#ifdef EXT_PIXEL
#include "pixel_yuv_ext.h"
#endif

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <set>
#include <vector>
#include <functional>

#include <fcntl.h>
#include <unistd.h>

#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
#include "auxiliary_generator.h"
#include "auxiliary_picture.h"
#endif

#include "buffer_source_stream.h"
#if !defined(_WIN32) && !defined(_APPLE)
#include "hitrace_meter.h"
#include "image_trace.h"
#include "image_data_statistics.h"
#endif
#if !defined(CROSS_PLATFORM)
#include "dng/dng_exif_metadata.h"
#endif
#include "exif_metadata.h"
#include "tiff_exif_metadata.h"
#include "exif_metadata_formatter.h"
#include "webp_metadata.h"
#include "file_source_stream.h"
#include "image/abs_image_decoder.h"
#include "image/abs_image_format_agent.h"
#include "image/image_plugin_type.h"
#include "image_format_convert.h"
#include "image_log.h"
#include "image_system_properties.h"
#include "image_utils.h"
#include "incremental_source_stream.h"
#include "istream_source_stream.h"
#include "jpeg_mpf_parser.h"
#include "media_errors.h"
#include "metadata_accessor.h"
#include "metadata_accessor_factory.h"
#include "pixel_map.h"
#include "pixel_yuv.h"
#include "plugin_server.h"
#include "png_metadata.h"
#include "png_metadata_parser.h"
#include "post_proc.h"
#include "securec.h"
#include "source_stream.h"
#include "image_dfx.h"
#include "image_handle.h"
#include "xmp_metadata_accessor_factory.h"
#include "xmp_metadata.h"
#include "image_memory_limit_constants.h"
#ifdef IMAGE_PURGEABLE_PIXELMAP
#include "purgeable_ashmem.h"
#include "purgeable_dmabuf.h"
#include "purgeable_resource_manager.h"
#include "image_purgeable_pixelmap_builder.h"
#endif
#if defined(ANDROID_PLATFORM) || defined(IOS_PLATFORM)
#include "include/jpeg_decoder.h"
#else
#include "surface_buffer.h"
#include "native_buffer.h"
#include "v1_0/buffer_handle_meta_key_type.h"
#include "v1_0/cm_color_space.h"
#include "v1_0/hdr_static_metadata.h"
#include "display/graphic/common/v2_1/cm_color_space.h"
#include "v2_2/cm_color_space.h"
#include "v2_2/buffer_handle_meta_key_type.h"
#include "vpe_utils.h"
#endif
#ifdef USE_M133_SKIA
#include "src/base/SkBase64.h"
#else
#include "include/utils/SkBase64.h"
#endif
#if defined(NEW_SKIA)
#include "include/core/SkData.h"
#endif
#include "string_ex.h"
#include "hdr_type.h"
#include "image_mime_type.h"
#ifdef IMAGE_QOS_ENABLE
#include "qos.h"
#endif
#ifdef HEIF_HW_DECODE_ENABLE
#include "v4_0/codec_types.h"
#include "v4_0/icodec_component_manager.h"
#endif

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "ImageSource"

namespace OHOS {
namespace Media {
using namespace std;
using namespace ImagePlugin;
using namespace MultimediaPlugin;
#if !defined(_WIN32) && !defined(_APPLE) && !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
using namespace HDI::Display::Graphic::Common::V1_0;
using CM_ColorSpaceType_V2_1 = OHOS::HDI::Display::Graphic::Common::V2_1::CM_ColorSpaceType;

static const map<PixelFormat, GraphicPixelFormat> SINGLE_HDR_CONVERT_FORMAT_MAP = {
    { PixelFormat::RGBA_8888, GRAPHIC_PIXEL_FMT_RGBA_8888 },
    { PixelFormat::NV21, GRAPHIC_PIXEL_FMT_YCRCB_420_SP },
    { PixelFormat::NV12, GRAPHIC_PIXEL_FMT_YCBCR_420_SP },
    { PixelFormat::YCRCB_P010, GRAPHIC_PIXEL_FMT_YCRCB_420_SP },
    { PixelFormat::YCBCR_P010, GRAPHIC_PIXEL_FMT_YCBCR_420_SP },
};

static const std::map<PixelFormat, GraphicPixelFormat> SURFACE_FORMAT_MAP = {
    { PixelFormat::RGBA_8888, GRAPHIC_PIXEL_FMT_RGBA_8888 },
    { PixelFormat::NV21, GRAPHIC_PIXEL_FMT_YCRCB_420_SP },
    { PixelFormat::NV12, GRAPHIC_PIXEL_FMT_YCBCR_420_SP },
};
#endif

namespace InnerFormat {
const string RAW_FORMAT = "image/x-raw";
const string ASTC_FORMAT = "image/astc";
const string EXTENDED_FORMAT = "image/x-skia";
const string IMAGE_EXTENDED_CODEC = "image/jpeg,image/png,image/webp,image/x-icon,image/gif,image/bmp,image/wbmp";
const string SVG_FORMAT = "image/svg+xml";
} // namespace InnerFormat
// BASE64 image prefix type data:image/<type>;base64,<data>
static const std::string IMAGE_URL_PREFIX = "data:image/";
static const std::string BASE64_URL_PREFIX = ";base64,";
static const std::string KEY_IMAGE_WIDTH = "ImageWidth";
static const std::string KEY_IMAGE_HEIGHT = "ImageLength";
static const std::string IMAGE_FORMAT_RAW = "image/raw";
static const std::string DNG_FORMAT = "image/x-adobe-dng";
static const uint32_t FIRST_FRAME = 0;
static const int INT_ZERO = 0;
static const size_t SIZE_ZERO = 0;
static const uint8_t UINT_255 = 255;
static const uint8_t NUM_0 = 0;
static const uint8_t NUM_1 = 1;
static const uint8_t NUM_2 = 2;
static const uint8_t NUM_3 = 3;
static const uint8_t NUM_4 = 4;
static const uint8_t NUM_6 = 6;
static const uint8_t NUM_8 = 8;
static const uint8_t NUM_16 = 16;
static const uint8_t NUM_24 = 24;
static const int IMAGE_HEADER_SIZE = 12;
static const uint32_t MAX_SOURCE_SIZE = 300 * 1024 * 1024;
// 32 位 size_t 下 4ULL 计算结果会触发常量截断告警，用 uint64_t 承载上界后再比较。
static constexpr uint64_t MAX_YUV_BUFFER_SIZE = 4ULL * 1024 * 1024 * 1024;
static const uint32_t MAX_FRAME_COUNT = 1000;
static constexpr uint32_t SINGLE_FRAME_SIZE = 1;
static constexpr uint8_t ISO_USE_BASE_COLOR = 0x01;
constexpr int32_t JPEG_DMA_SIZE = 128 * 128;
constexpr int32_t PNG_DMA_SIZE = 256 * 256;
constexpr int32_t HEIF_DMA_SIZE = 128 * 128;
constexpr int32_t DEFAULT_DMA_SIZE = 512 * 512;
constexpr int32_t DMA_ALLOC = 1;
constexpr int32_t SHARE_MEMORY_ALLOC = 2;
constexpr int32_t AUTO_ALLOC = 0;
static constexpr uint8_t JPEG_SOI[] = { 0xFF, 0xD8, 0xFF };
constexpr uint8_t PIXEL_BYTES = 4;
constexpr int32_t WEBP_MIN_FRAME_DURATION = 100;
constexpr int32_t WEBP_DELAY_TIME_UINT16_MAX = 65535;
const static uint64_t IMAGESOURCE_FDSAN_TAG = LOG_TAG_DOMAIN_ID_IMAGE;
constexpr size_t CONTENT_IDENTIFIER_UUID_LEN = 36;
// uuid pattern 8-4-4-4-12 hex, dashes fixed at these indexes
constexpr size_t UUID_DASH_INDEX_1 = 8;
constexpr size_t UUID_DASH_INDEX_2 = 13;
constexpr size_t UUID_DASH_INDEX_3 = 18;
constexpr size_t UUID_DASH_INDEX_4 = 23;
constexpr size_t COPY_SOURCE_CHUNK_SIZE = 64 * 1024;

struct StreamInfo {
    uint8_t* buffer = nullptr;
    uint32_t size = 0;
    uint32_t gainmapOffset = 0;
    bool needDelete = false;    // Require the buffer allocation type to be HEAP ALLOC

    uint8_t* GetCurrentAddress()
    {
        return buffer + gainmapOffset;
    }

    uint32_t GetCurrentSize()
    {
        if (size >= gainmapOffset) {
            return size - gainmapOffset;
        } else {
            return 0;
        }
    }

    ~StreamInfo()
    {
        if (needDelete && buffer != nullptr) {
            delete[] buffer;
            buffer = nullptr;
        }
    }
};

struct JpegExtendInfo {
    std::vector<SingleJpegImage> auxiliaryPictures;
    std::vector<SingleBlobMetadata> blobMetadatas;
};

const auto KEY_SIZE = 2;
const static std::string DEFAULT_EXIF_VALUE = "default_exif_value";
const static std::map<std::string, uint32_t> ORIENTATION_INT_MAP = {
    {"Top-left", 0},
    {"Bottom-right", 180},
    {"Right-top", 90},
    {"Left-bottom", 270},
};
const static string IMAGE_DELAY_TIME = "DelayTime";
const static string IMAGE_DISPOSAL_TYPE = "DisposalType";
const static string IMAGE_GIFLOOPCOUNT_TYPE = "GIFLoopCount";
const static string GIF_CANVAS_PIXEL_WIDTH = "GifCanvasWidth";
const static string GIF_CANVAS_PIXEL_HEIGHT = "GifCanvasHeight";
const static string GIF_HAS_GLOBAL_COLOR_MAP = "GifHasGlobalColorMap";
const static string GIF_UNCLAMPED_DELAY_TIME = "GifUnclampedDelayTime";
const static string IMAGE_GIF_DELAY_TIME = "GifDelayTime";
const static string IMAGE_GIF_DISPOSAL_TYPE = "GifDisposalType";
const static string IMAGE_AVIS_DELAY_TIME = "AvisDelayTime";
const static int32_t ZERO = 0;
const static uint32_t GIF_DEFAULT_DELAY_TIME_MS = 100;

const static std::string HEIFS_METADATA_DELAYTIME = "HeifsDelayTime";
const static std::string HEIFS_METADATA_UNCLAMPED_DELAY_TIME = "HeifsUnclampedDelayTime";
const static std::string HEIFS_METADATA_CANVAS_PIXEL_HEIGHT = "HeifsCanvasHeight";
const static std::string HEIFS_METADATA_CANVAS_PIXEL_WIDTH = "HeifsCanvasWidth";

PluginServer &ImageSource::pluginServer_ = ImageUtils::GetPluginServer();
ImageSource::FormatAgentMap ImageSource::formatAgentMap_ = InitClass();

static const std::map<std::string, std::string> GIF_PICTURE_META_MAP = {
    {IMAGE_DELAY_TIME, GIF_METADATA_KEY_DELAY_TIME},
    {IMAGE_DISPOSAL_TYPE, GIF_METADATA_KEY_DISPOSAL_TYPE},
    {IMAGE_GIFLOOPCOUNT_TYPE, GIF_METADATA_KEY_LOOP_COUNT},
    {GIF_CANVAS_PIXEL_WIDTH, GIF_METADATA_KEY_CANVAS_PIXEL_WIDTH},
    {GIF_CANVAS_PIXEL_HEIGHT, GIF_METADATA_KEY_CANVAS_PIXEL_HEIGHT},
    {GIF_HAS_GLOBAL_COLOR_MAP, GIF_METADATA_KEY_HAS_GLOBAL_COLOR_MAP},
    {GIF_UNCLAMPED_DELAY_TIME, GIF_METADATA_KEY_UNCLAMPED_DELAY_TIME},
};

static const std::set<std::string> GIF_INT_PROPERTY_DECODER_KEYS = {
    IMAGE_DELAY_TIME,
    IMAGE_DISPOSAL_TYPE,
    GIF_CANVAS_PIXEL_WIDTH,
    GIF_CANVAS_PIXEL_HEIGHT,
    GIF_HAS_GLOBAL_COLOR_MAP,
    GIF_UNCLAMPED_DELAY_TIME,
};

#ifdef HEIF_HW_DECODE_ENABLE
static bool IsSecureMode(const std::string &name)
{
    std::string prefix = ".secure";
    bool cond = name.length() <= prefix.length();
    CHECK_ERROR_RETURN_RET(cond, false);
    return name.rfind(prefix) == (name.length() - prefix.length());
}
#endif

static bool IsSupportHeif()
{
#ifdef HEIF_HW_DECODE_ENABLE
    sptr<HDI::Codec::V4_0::ICodecComponentManager> manager =
            HDI::Codec::V4_0::ICodecComponentManager::Get(false);
    bool cond = manager == nullptr;
    CHECK_ERROR_RETURN_RET(cond, false);
    int32_t compCnt = 0;
    int32_t ret = manager->GetComponentNum(compCnt);
    cond = (ret != HDF_SUCCESS || compCnt <= 0);
    CHECK_ERROR_RETURN_RET(cond, false);
    std::vector<HDI::Codec::V4_0::CodecCompCapability> capList(compCnt);
    ret = manager->GetComponentCapabilityList(capList, compCnt);
    cond = (ret != HDF_SUCCESS || capList.empty());
    CHECK_ERROR_RETURN_RET(cond, false);
    for (const auto& cap : capList) {
        if (cap.role == HDI::Codec::V4_0::MEDIA_ROLETYPE_VIDEO_HEVC &&
            cap.type == HDI::Codec::V4_0::VIDEO_DECODER && !IsSecureMode(cap.compName)) {
            return true;
        }
    }
#endif
    return false;
}

void ImageSource::InitDecoderForJpeg()
{
    uint8_t* readBuffer = new (std::nothrow) uint8_t[sizeof(JPEG_SOI)];
    CHECK_ERROR_RETURN(readBuffer == nullptr);
    uint32_t readSize = 0;
    uint32_t savedPosition = sourceStreamPtr_->Tell();
    sourceStreamPtr_->Seek(0);
    bool retRead = sourceStreamPtr_->Read(sizeof(JPEG_SOI), readBuffer, sizeof(JPEG_SOI), readSize);
    sourceStreamPtr_->Seek(savedPosition);
    if (!retRead) {
        IMAGE_LOGE("Preread source stream failed.");
        delete[] readBuffer;
        readBuffer = nullptr;
        return;
    }
    if (std::memcmp(JPEG_SOI, readBuffer, sizeof(JPEG_SOI)) == 0) {
        IMAGE_LOGD("stream is jpeg stream.");
        delete[] readBuffer;
        mainDecoder_->InitJpegDecoder();
        readBuffer = nullptr;
        return;
    }
    delete[] readBuffer;
    readBuffer = nullptr;
}

uint32_t ImageSource::GetSupportedFormats(set<string> &formats)
{
    IMAGE_LOGD("[ImageSource]get supported image type.");
    formats.clear();
    vector<ClassInfo> classInfos;
    uint32_t ret =
        pluginServer_.PluginServerGetClassInfo<AbsImageDecoder>(AbsImageDecoder::SERVICE_DEFAULT, classInfos);
    bool cond = ret != SUCCESS;
    CHECK_ERROR_RETURN_RET_LOG(cond, ret,
                               "[ImageSource]get class info from plugin server failed, ret:%{public}u.", ret);

    for (auto &info : classInfos) {
        map<string, AttrData> &capbility = info.capabilities;
        auto iter = capbility.find(IMAGE_ENCODE_FORMAT);
        if (iter == capbility.end()) {
            continue;
        }

        AttrData &attr = iter->second;
        const string *format = nullptr;
        if (attr.GetValue(format) != SUCCESS || format == nullptr) {
            IMAGE_LOGE("[ImageSource]attr data get format failed.");
            continue;
        }

        if (*format == InnerFormat::RAW_FORMAT) {
            formats.insert(DNG_FORMAT);
        } else {
            std::vector<std::string> splitedVector;
            SplitStr(*format, ",", splitedVector);
            for (std::string item : splitedVector) {
                formats.insert(item);
            }
        }
    }

    static bool isSupportHeif = IsSupportHeif();
    if (isSupportHeif) {
        formats.insert(ImageUtils::GetEncodedHeifFormat());
        formats.insert(ImageUtils::GetEncodedHeifsFormat());
    }

#ifdef AVIF_DECODE_ENABLE
    formats.insert(IMAGE_AVIF_FORMAT);
    formats.insert(IMAGE_AVIS_FORMAT);
#endif
    return SUCCESS;
}

unique_ptr<ImageSource> ImageSource::DoImageSourceCreate(std::function<unique_ptr<SourceStream>(void)> stream,
    const SourceOptions &opts, uint32_t &errorCode, const string traceName, const std::string &sourcePath,
    int sourceFd)
{
    ImageTrace imageTrace(traceName);
    IMAGE_LOGD("[ImageSource]DoImageSourceCreate IN.");
    errorCode = ERR_IMAGE_SOURCE_DATA;
    auto streamPtr = stream();
    if (streamPtr == nullptr) {
        IMAGE_LOGD("[ImageSource]failed to create source stream.");
        // 后缀只在失败打点时解析，避免正常路径为 fd 源额外做一次 readlink。
        ReportCreateImageSourceFault(opts.size.width, opts.size.height, traceName, "stream failed",
            GetImageFileExtension(sourcePath, sourceFd));
        return nullptr;
    }

    if (streamPtr->GetStreamType() != ImagePlugin::BUFFER_SOURCE_TYPE) {
        size_t streamSize = streamPtr->GetStreamSize();
        // IstreamSourceStream::CreateSourceStream uses GetInputStreamSize (seekg+tellg) to
        // determine stream length. For an unopened/empty fstream, tellg() returns -1 which is
        // cast to SIZE_MAX by IstreamSourceStream. Exclude SIZE_MAX from the size-limit check
        // to preserve the historical behavior where such streams still create an ImageSource.
        bool sizeTooLarge = streamSize > MAX_INPUT_STREAM_SIZE && streamSize != static_cast<size_t>(-1);
        if (sizeTooLarge) {
            IMAGE_LOGI("%{public}s input stream size %{public}zu is too large", __func__, streamPtr->GetStreamSize());
            ReportCreateImageSourceFault(0, 0, traceName, "input stream size is too large",
                GetImageFileExtension(sourcePath, sourceFd));
            errorCode = ERR_IMAGE_TOO_LARGE;
            return nullptr;
        }
    }

    auto sourcePtr = new (std::nothrow) ImageSource(std::move(streamPtr), opts);
    if (sourcePtr == nullptr) {
        IMAGE_LOGE("[ImageSource]failed to create ImageSource.");
        ReportCreateImageSourceFault(opts.size.width, opts.size.height, traceName,
            "failed to create ImageSource", GetImageFileExtension(sourcePath, sourceFd));
        return nullptr;
    }
    sourcePtr->SetSource(traceName);
    errorCode = SUCCESS;
    return unique_ptr<ImageSource>(sourcePtr);
}

unique_ptr<ImageSource> ImageSource::CreateImageSource(unique_ptr<istream> is, const SourceOptions &opts,
    uint32_t &errorCode)
{
    IMAGE_LOGD("[ImageSource]create Imagesource with stream.");
    ImageDataStatistics imageDataStatistics("[ImageSource]CreateImageSource with stream.");
    return DoImageSourceCreate(
        [&is]() {
            auto stream = IstreamSourceStream::CreateSourceStream(move(is));
            if (stream == nullptr) {
                IMAGE_LOGE("[ImageSource]failed to create istream source stream.");
            }
            return stream;
        },
        opts, errorCode, "CreateImageSource by istream");
}

unique_ptr<ImageSource> ImageSource::CreateImageSource(const uint8_t *data, uint32_t size, const SourceOptions &opts,
    uint32_t &errorCode, bool isUserBuffer)
{
    if (size > MAX_SOURCE_SIZE) {
        IMAGE_LOGE("%{public}s input size %{public}u is too large.", __func__, size);
        errorCode = ERR_IMAGE_TOO_LARGE;
        return nullptr;
    }
    IMAGE_LOGD("[ImageSource]create Imagesource with buffer.");
    ImageDataStatistics imageDataStatistics("[ImageSource]CreateImageSource with buffer.");
    if (data == nullptr || size == 0) {
        IMAGE_LOGE("[ImageSource]parameter error.");
        errorCode = ERR_MEDIA_INVALID_PARAM;
        return nullptr;
    }
    auto imageSource = DoImageSourceCreate(
        [&data, &size, &isUserBuffer]() {
            auto streamPtr = DecodeBase64(data, size);
            if (streamPtr == nullptr) {
                streamPtr = BufferSourceStream::CreateSourceStream(data, size, isUserBuffer);
            }
            if (streamPtr == nullptr) {
                IMAGE_LOGE("[ImageSource]failed to create buffer source stream.");
            }
            return streamPtr;
        },
        opts, errorCode, "CreateImageSource by data");
    if (imageSource != nullptr) {
        imageSource->SetSrcBuffer(data, size);
    }
    return imageSource;
}

unique_ptr<ImageSource> ImageSource::CreateImageSource(const std::string &pathName, const SourceOptions &opts,
    uint32_t &errorCode)
{
    IMAGE_LOGD("[ImageSource]create Imagesource with pathName.");
    ImageDataStatistics imageDataStatistics("[ImageSource]CreateImageSource with pathName.");
    CHECK_ERROR_RETURN_RET_LOG(pathName.size() == SIZE_ZERO, nullptr, "[ImageSource]parameter error.");
    auto imageSource = DoImageSourceCreate(
        [&pathName]() {
            auto streamPtr = DecodeBase64(pathName);
            if (streamPtr == nullptr) {
                streamPtr = FileSourceStream::CreateSourceStream(pathName);
            }
            bool cond = (streamPtr == nullptr);
            CHECK_DEBUG_PRINT_LOG(cond, "[ImageSource]failed to create file path source stream");
            return streamPtr;
        },
        opts, errorCode, "CreateImageSource by path", pathName);
    if (imageSource != nullptr) {
        imageSource->SetSrcFilePath(pathName);
    }
    return imageSource;
}

unique_ptr<ImageSource> ImageSource::CreateImageSource(const int fd, const SourceOptions &opts, uint32_t &errorCode)
{
    IMAGE_LOGD("[ImageSource]create Imagesource with fd.");
    ImageDataStatistics imageDataStatistics("[ImageSource]CreateImageSource with fd.");
    auto imageSource = DoImageSourceCreate(
        [&fd]() {
            auto streamPtr = FileSourceStream::CreateSourceStream(fd);
            if (streamPtr == nullptr) {
                IMAGE_LOGE("[ImageSource]failed to create file fd source stream.");
            }
            return streamPtr;
        },
        opts, errorCode, "CreateImageSource by fd", std::string(), fd);
    if (imageSource != nullptr) {
        imageSource->SetSrcFd(fd);
    }
    return imageSource;
}

unique_ptr<ImageSource> ImageSource::CreateImageSource(const int fd, int32_t offset, int32_t length,
    const SourceOptions &opts, uint32_t &errorCode)
{
    IMAGE_LOGD("[ImageSource]create Imagesource with fd offset and length.");
    if (offset < 0 || length < 0) {
        IMAGE_LOGE("[ImageSource]invalid offset: %{public}d or length: %{public}d", offset, length);
        errorCode = ERR_IMAGE_INVALID_PARAMETER;
        return nullptr;
    }
    ImageDataStatistics imageDataStatistics("[ImageSource]CreateImageSource with offset.");
    auto imageSource = DoImageSourceCreate(
        [&fd, offset, length]() {
            auto streamPtr = FileSourceStream::CreateSourceStream(fd, offset, length);
            if (streamPtr == nullptr) {
                IMAGE_LOGE("[ImageSource]failed to create file fd source stream.");
            }
            return streamPtr;
        },
        opts, errorCode, "CreateImageSource by fd offset and length", std::string(), fd);
    if (imageSource != nullptr) {
        imageSource->SetSrcFd(fd);
    }
    return imageSource;
}

unique_ptr<ImageSource> ImageSource::CreateIncrementalImageSource(const IncrementalSourceOptions &opts,
    uint32_t &errorCode)
{
    IMAGE_LOGD("[ImageSource]create incremental ImageSource.");
    ImageDataStatistics imageDataStatistics("[ImageSource]CreateIncrementalImageSource width = %d, height = %d," \
        "format = %d", opts.sourceOptions.size.width, opts.sourceOptions.size.height, opts.sourceOptions.pixelFormat);
    auto sourcePtr = DoImageSourceCreate(
        [&opts]() {
            auto streamPtr = IncrementalSourceStream::CreateSourceStream(opts.incrementalMode);
            bool cond = streamPtr == nullptr;
            CHECK_ERROR_PRINT_LOG(cond, "[ImageSource]failed to create incremental source stream.");
            return streamPtr;
        },
        opts.sourceOptions, errorCode, "CreateIncrementalImageSource");
    if (sourcePtr != nullptr) {
        sourcePtr->SetIncrementalSource(true);
    }
    return sourcePtr;
}

void ImageSource::Reset()
{
    // if use skia now, no need reset
    bool cond = mainDecoder_ != nullptr && mainDecoder_->HasProperty(SKIA_DECODER);
    CHECK_ERROR_RETURN(cond);
    imageStatusMap_.clear();
    decodeState_ = SourceDecodingState::UNRESOLVED;
    sourceStreamPtr_->Seek(0);
    mainDecoder_ = nullptr;
}

static bool IsPurgeableModeValid(PurgeableMode mode)
{
    return mode == PurgeableMode::NONE || mode == PurgeableMode::REBUILD;
}

unique_ptr<PixelMap> ImageSource::CreatePixelMapEx(uint32_t index, const DecodeOptions &opts, uint32_t &errorCode)
{
    return CreatePixelMapEx(index, opts, errorCode, true);
}

unique_ptr<PixelMap> ImageSource::CreatePixelMapEx(uint32_t index, const DecodeOptions &opts, uint32_t &errorCode,
    bool allowPurgeable)
{
    if (!IsPurgeableModeValid(opts.purgeableMode)) {
        IMAGE_LOGE("purgeableMode is invalid");
        errorCode = ERR_IMAGE_INVALID_PARAMETER;
        return nullptr;
    }
    if (opts.desiredSize.width < 0 || opts.desiredSize.height < 0) {
        IMAGE_LOGE("desiredSize is invalid");
        errorCode = ERR_IMAGE_INVALID_PARAMETER;
        return nullptr;
    }
    ImageTrace imageTrace("ImageSource::CreatePixelMapEx, index:%u, desiredSize:(%d, %d)", index,
        opts.desiredSize.width, opts.desiredSize.height);
    IMAGE_LOGD("CreatePixelMapEx imageId_: %{public}lu, desiredPixelFormat: %{public}d,"
        "desiredSize: (%{public}d, %{public}d)",
        static_cast<unsigned long>(imageId_), opts.desiredPixelFormat, opts.desiredSize.width, opts.desiredSize.height);

    auto finalizePixelMap = [&](std::unique_ptr<PixelMap> pixelMap,
        bool isPartialOutput) -> std::unique_ptr<PixelMap> {
#ifdef IMAGE_PURGEABLE_PIXELMAP
        if (allowPurgeable && pixelMap != nullptr && IsPurgeableRequested(opts)) {
            std::lock_guard<std::recursive_mutex> decodeLock(decodingMutex_);
            (void)TryMakePurgeable(index, opts, pixelMap, isPartialOutput);
        }
#else
        (void)isPartialOutput;
        (void)allowPurgeable;
#endif
        return pixelMap;
    };

#if !defined(ANDROID_PLATFORM) && !defined(IOS_PLATFORM)
    {
        std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
        if (decodeState_ == SourceDecodingState::UNRESOLVED) {
            (void)OnSourceUnresolved();
        }
        if (sourceInfo_.encodedFormat == InnerFormat::ASTC_FORMAT) {
            return finalizePixelMap(CreatePixelMapForASTC(errorCode, opts), false);
        }
    }
#endif

    if (opts.desiredPixelFormat == PixelFormat::ASTC_4x4) {
        return finalizePixelMap(CreatePixelAstcFromImageFile(index, opts, errorCode), false);
    }

    if (IsSpecialYUV()) {
        std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
        opts_ = opts;
        return finalizePixelMap(CreatePixelMapForYUV(errorCode), false);
    }

    DumpInputData();
    bool isPartialOutput = false;
    auto pixelMap = DecodePixelMap(index, opts, errorCode, &isPartialOutput);
    return finalizePixelMap(std::move(pixelMap), isPartialOutput);
}

#ifdef IMAGE_PURGEABLE_PIXELMAP
bool ImageSource::IsPurgeableRequested(const DecodeOptions &opts) const
{
    return !isPurgeableBackup_ && (opts.purgeableMode == PurgeableMode::REBUILD ||
        (opts.purgeableMode == PurgeableMode::NONE && ImageSystemProperties::GetPurgeablePixelMapEnabled()));
}

bool ImageSource::ShouldMakePurgeable(const DecodeOptions &opts, PixelMap &pixelMap, bool isPartialOutput) const
{
    AllocatorType allocatorType = pixelMap.GetAllocatorType();
    size_t sourceSize = sourceStreamPtr_ == nullptr ? 0 : sourceStreamPtr_->GetStreamSize();
    return IsPurgeableRequested(opts) && opts.reusePixelmap == nullptr &&
        !isIncrementalSource_ && !isPartialOutput && !pixelMap.IsPurgeable() &&
        (allocatorType == AllocatorType::SHARE_MEM_ALLOC || allocatorType == AllocatorType::DMA_ALLOC) &&
        sourceSize > 0 && sourceSize <= UINT32_MAX;
}

std::unique_ptr<ImageSource> ImageSource::CreateBackupImageSource()
{
    if (sourceStreamPtr_ == nullptr) {
        return nullptr;
    }
    size_t sourceSize = sourceStreamPtr_->GetStreamSize();
    if (sourceSize == 0 || sourceSize > UINT32_MAX) {
        IMAGE_LOGE("CreateBackupImageSource failed: source is not replayable");
        return nullptr;
    }

    uint8_t *sourceData = sourceStreamPtr_->GetDataPtr();
    std::unique_ptr<uint8_t[]> sourceCopy;
    if (sourceData == nullptr) {
        sourceCopy = std::unique_ptr<uint8_t[]>(new (std::nothrow) uint8_t[sourceSize]);
        if (sourceCopy == nullptr) {
            IMAGE_LOGE("CreateBackupImageSource failed to allocate source snapshot");
            return nullptr;
        }
        uint32_t savedPosition = sourceStreamPtr_->Tell();
        if (savedPosition > sourceSize) {
            IMAGE_LOGE("CreateBackupImageSource failed: invalid source stream position");
            return nullptr;
        }
        if (!sourceStreamPtr_->Seek(0)) {
            IMAGE_LOGE("CreateBackupImageSource failed to seek to stream start");
            return nullptr;
        }
        uint32_t readSize = 0;
        bool readResult = sourceStreamPtr_->Read(static_cast<uint32_t>(sourceSize), sourceCopy.get(),
            static_cast<uint32_t>(sourceSize), readSize);
        bool restoreResult = sourceStreamPtr_->Seek(savedPosition);
        if (!readResult || readSize != sourceSize || !restoreResult) {
            IMAGE_LOGE("CreateBackupImageSource failed to copy source stream");
            return nullptr;
        }
        sourceData = sourceCopy.get();
    }

    uint32_t errorCode = SUCCESS;
    auto backup = CreateImageSource(sourceData, static_cast<uint32_t>(sourceSize), sourceOptions_, errorCode, false);
    if (backup == nullptr || errorCode != SUCCESS) {
        IMAGE_LOGE("CreateBackupImageSource failed: %{public}u", errorCode);
        return nullptr;
    }
    backup->isPurgeableBackup_ = true;
    backup->SetMemoryUsagePreference(preference_);
    return backup;
}

bool ImageSource::TryMakePurgeable(uint32_t index, const DecodeOptions &opts, std::unique_ptr<PixelMap> &pixelMap,
    bool isPartialOutput)
{
    if (pixelMap == nullptr || !ShouldMakePurgeable(opts, *pixelMap, isPartialOutput)) {
        return false;
    }

    uint32_t allocationSize = pixelMap->GetAllocationByteCount();
    void *pixelData = const_cast<uint8_t *>(pixelMap->GetPixels());
    if (pixelData == nullptr || allocationSize == 0) {
        IMAGE_LOGE("TryMakePurgeable failed: invalid pixel memory layout");
        return false;
    }

    const size_t sourceSize = GetSourceSize();
    // Reject before copying the encoded source; exactly half the pixel allocation is allowed.
    if (sourceSize > allocationSize / 2) {
        IMAGE_LOGD("Skip purgeable: source size %{public}zu exceeds half of pixel allocation %{public}u",
            sourceSize, allocationSize);
        return false;
    }

    auto backup = CreateBackupImageSource();
    if (backup == nullptr) {
        return false;
    }
    const size_t rebuildBytes = backup->GetSourceSize();

    auto rebuildState = std::make_shared<PixelMapRebuildState>();
    rebuildState->current = std::make_unique<DecodeRebuilder>(std::move(backup), index, opts);
    auto builder = std::make_unique<PurgeablePixelMapBuilder>(rebuildState, *pixelMap);

    std::shared_ptr<PurgeableMem::PurgeableMemBase> purgeableMemory;
    AllocatorType allocatorType = pixelMap->GetAllocatorType();
    if (allocatorType == AllocatorType::SHARE_MEM_ALLOC) {
        int *ashmemFd = static_cast<int *>(pixelMap->GetFd());
        if (ashmemFd == nullptr || *ashmemFd < 0) {
            IMAGE_LOGE("TryMakePurgeable failed: invalid ashmem fd");
            return false;
        }
        auto ashmem = std::make_shared<PurgeableMem::PurgeableAshMem>(std::move(builder));
        if (!ashmem->ChangeAshmemData(allocationSize, *ashmemFd, pixelData)) {
            IMAGE_LOGE("TryMakePurgeable failed to attach shared memory");
            return false;
        }
        purgeableMemory = std::move(ashmem);
    } else if (allocatorType == AllocatorType::DMA_ALLOC) {
        auto *surfaceBuffer = static_cast<SurfaceBuffer *>(pixelMap->GetFd());
        if (surfaceBuffer == nullptr) {
            IMAGE_LOGE("TryMakePurgeable failed: invalid DMA surface buffer");
            return false;
        }
        int dmaBufFd = surfaceBuffer->GetFileDescriptor();
        if (dmaBufFd < 0) {
            IMAGE_LOGE("TryMakePurgeable failed: invalid DMA buffer fd");
            return false;
        }
        auto dmaBuf = std::make_shared<PurgeableMem::PurgeableDmaBuf>(std::move(builder));
        if (!dmaBuf->ChangeDmaBufData(allocationSize, dmaBufFd, pixelData)) {
            IMAGE_LOGE("TryMakePurgeable failed to attach DMA buffer");
            return false;
        }
        purgeableMemory = std::move(dmaBuf);
    }
    if (purgeableMemory == nullptr) {
        return false;
    }

    int pinStatus = purgeableMemory->GetPinStatus();
    if (pinStatus == 0) {
        IMAGE_LOGE("TryMakePurgeable failed: initial pin status is zero");
        // Keep the rebuilder alive until the backend restores and converts the buffer to ordinary memory.
        purgeableMemory->DisablePurgeable();
        return false;
    }
    if (pinStatus < 0) {
        IMAGE_LOGE("TryMakePurgeable failed: negative initial pin status %{public}d", pinStatus);
        return false;
    }

    pixelMap->SetPurgeableMemPtr(std::move(purgeableMemory), std::move(rebuildState));
    (void)pixelMap->SetMemoryName(GetPixelMapName(pixelMap.get()) + "-rebuildBytes-" +
        std::to_string(rebuildBytes));
    if (ImageSystemProperties::GetPurgeablePixelMapEnabled()) {
        auto purgeablePtr = pixelMap->GetPurgeableMemPtr();
        if (purgeablePtr != nullptr) {
            PurgeableMem::PurgeableResourceManager::GetInstance().AddResource(purgeablePtr);
        }
    }
    return true;
}
#endif

namespace {
class QosGuard {
public:
    explicit QosGuard(const Size &size)
    {
#ifdef IMAGE_QOS_ENABLE
        active_ = ImageUtils::IsSizeSupportDma(size) && getpid() != gettid();
        if (active_) {
            OHOS::QOS::QosLevel prevLevel;
            hasPrevQos_ = (OHOS::QOS::GetThreadQos(prevLevel) == 0);
            if (hasPrevQos_) {
                prevLevel_ = prevLevel;
            }
            OHOS::QOS::SetThreadQos(OHOS::QOS::QosLevel::QOS_USER_INTERACTIVE);
        }
#endif
    }
    ~QosGuard()
    {
#ifdef IMAGE_QOS_ENABLE
        if (active_) {
            if (hasPrevQos_) {
                OHOS::QOS::SetThreadQos(prevLevel_);
            } else {
                OHOS::QOS::ResetThreadQos();
            }
        }
#endif
    }
    QosGuard(const QosGuard &) = delete;
    QosGuard &operator=(const QosGuard &) = delete;
private:
    bool active_ = false;
#ifdef IMAGE_QOS_ENABLE
    bool hasPrevQos_ = false;
    OHOS::QOS::QosLevel prevLevel_ = OHOS::QOS::QosLevel::QOS_DEFAULT;
#endif
};
} // namespace

static bool IsExtendedCodec(AbsImageDecoder *decoder)
{
    const static string ENCODED_FORMAT_KEY = "EncodedFormat";
    bool cond = decoder != nullptr && decoder->HasProperty(ENCODED_FORMAT_KEY);
    CHECK_ERROR_RETURN_RET(cond, true);
    return false;
}

static bool IsRgbOnlyFormat(const std::string &mimeType)
{
    // 非扩展解码的纯 RGB 格式源码流不携带 YUV 色度采样信息；未识别格式（如 raw 透传）保持 unknown。
    return mimeType == "image/png" || mimeType == "image/gif" || mimeType == "image/bmp" ||
        mimeType == "image/x-icon" || mimeType == "image/vnd.wap.wbmp" || mimeType == "image/svg+xml" ||
        mimeType == "image/tiff" || mimeType == DNG_FORMAT;
}

// 源流大小不可用（SIZE_MAX）按 0 上报，避免打点与日志出现 UINT64_MAX。
static size_t GetDfxStreamSize(SourceStream *stream)
{
    if (stream == nullptr) {
        return 0;
    }
    const size_t size = stream->GetStreamSize();
    return size == static_cast<size_t>(-1) ? 0 : size;
}

#ifdef IMAGE_COLORSPACE_FLAG
// 覆盖聚合打点使用的 16 个公开色域取值，负值表示不可用，其余归入 OTHER。
static const char *ColorSpaceNameStr(int32_t name)
{
    if (name < 0) {
        return "UNAVAILABLE";
    }
    switch (static_cast<ColorManager::ColorSpaceName>(name)) {
        case ColorManager::NONE:
            return "NONE";
        case ColorManager::ADOBE_RGB:
            return "ADOBE_RGB";
        case ColorManager::DCI_P3:
            return "DCI_P3";
        case ColorManager::DISPLAY_P3:
            return "DISPLAY_P3";
        case ColorManager::SRGB:
            return "SRGB";
        case ColorManager::CUSTOM:
            return "CUSTOM";
        case ColorManager::BT2020_HLG:
            return "BT2020_HLG";
        case ColorManager::BT2020_PQ:
            return "BT2020_PQ";
        case ColorManager::DISPLAY_P3_LIMIT:
            return "DISPLAY_P3_LIMIT";
        case ColorManager::SRGB_LIMIT:
            return "SRGB_LIMIT";
        case ColorManager::BT2020_HLG_LIMIT:
            return "BT2020_HLG_LIMIT";
        case ColorManager::BT2020_PQ_LIMIT:
            return "BT2020_PQ_LIMIT";
        case ColorManager::LINEAR_SRGB:
            return "LINEAR_SRGB";
        case ColorManager::LINEAR_BT2020:
            return "LINEAR_BT2020";
        case ColorManager::DISPLAY_BT2020_SRGB:
            return "DISPLAY_BT2020_SRGB";
        case ColorManager::BT2020:
            return "BT2020";
        default:
            return "OTHER";
    }
}
#else
static const char *ColorSpaceNameStr(int32_t name)
{
    return name < 0 ? "UNAVAILABLE" : "OTHER";
}
#endif

static inline bool IsSizeVailed(const Size &size)
{
    return (size.width != INT_ZERO && size.height != INT_ZERO);
}

static inline void CopySize(const Size &src, Size &dst)
{
    dst.width = src.width;
    dst.height = src.height;
}

static inline bool IsDensityChange(int32_t srcDensity, int32_t wantDensity)
{
    return (srcDensity != 0 && wantDensity != 0 && srcDensity != wantDensity);
}

static inline int32_t GetScalePropByDensity(int32_t prop, int32_t srcDensity, int32_t wantDensity)
{
    if (srcDensity != 0) {
        return (prop * wantDensity + (srcDensity / NUM_2)) / srcDensity;
    }
    return prop;
}

void ImageSource::TransformSizeWithDensity(const Size &srcSize, int32_t srcDensity, const Size &wantSize,
    int32_t wantDensity, Size &dstSize)
{
    if (IsSizeVailed(wantSize)) {
        CopySize(wantSize, dstSize);
    } else {
        CopySize(srcSize, dstSize);
    }

    if (IsDensityChange(srcDensity, wantDensity)) {
        dstSize.width = GetScalePropByDensity(dstSize.width, srcDensity, wantDensity);
        dstSize.height = GetScalePropByDensity(dstSize.height, srcDensity, wantDensity);
    }
}

// Listeners are registered and removed under listenerMutex_, but callbacks must run outside it. Take a
// snapshot of the container under the lock so a concurrent RemoveDecodeListener cannot invalidate the
// iteration (the pointed-to listener lifetime stays the registrar's contract).
static std::vector<DecodeListener *> SnapshotDecodeListeners(const std::set<DecodeListener *> &listeners,
    std::mutex &listenerMutex)
{
    std::lock_guard<std::mutex> lock(listenerMutex);
    return std::vector<DecodeListener *>(listeners.begin(), listeners.end());
}

static void NotifyDecodeEvent(const std::vector<DecodeListener *> &listeners,
    DecodeEvent event, std::unique_lock<std::recursive_mutex> *guard)
{
    CHECK_ERROR_RETURN(listeners.empty());
    for (auto listener : listeners) {
        if (guard != nullptr) {
            guard->unlock();
        }
        listener->OnEvent(static_cast<int>(event));
        if (guard != nullptr) {
            guard->lock();
        }
    }
}

bool IsWidthAligned(const int32_t &width)
{
    CHECK_ERROR_RETURN_RET(width < 0, false);
    return ((static_cast<uint32_t>(width) * NUM_4) & UINT_255) == 0;
}

const std::unordered_map<std::string, int32_t> formatThresholds{
    {IMAGE_JPEG_FORMAT, JPEG_DMA_SIZE},
    {IMAGE_HEIF_FORMAT, HEIF_DMA_SIZE},
    {IMAGE_HEIC_FORMAT, HEIF_DMA_SIZE},
    {IMAGE_PNG_FORMAT, PNG_DMA_SIZE},
    {IMAGE_WEBP_FORMAT, DEFAULT_DMA_SIZE},
    {IMAGE_GIF_FORMAT, DEFAULT_DMA_SIZE},
    {IMAGE_BMP_FORMAT, DEFAULT_DMA_SIZE}
};

static bool IsSizeSupportDma(const ImageInfo& info)
{
    // Check for overflow risk
    if (info.size.width > 0 && info.size.height > INT_MAX / info.size.width) {
        return false;
    }
    const int64_t area = info.size.width * info.size.height;
    auto it = formatThresholds.find(info.encodedFormat);
    if (it != formatThresholds.end()) {
        return area >= it->second;
    }
    return area >= DEFAULT_DMA_SIZE && IsWidthAligned(info.size.width);
}

bool ImageSource::IsDecodeHdrImage(const DecodeOptions &opts)
{
    ParseHdrType();
    return (opts.desiredDynamicRange == DecodeDynamicRange::AUTO && sourceHdrType_ > ImageHdrType::SDR) ||
        opts.desiredDynamicRange == DecodeDynamicRange::HDR;
}

bool ImageSource::IsSvgUseDma(const DecodeOptions &opts)
{
    ImageInfo info;
    GetImageInfo(FIRST_FRAME, info);
    return info.encodedFormat == IMAGE_SVG_FORMAT && opts.allocatorType == AllocatorType::DMA_ALLOC;
}

AllocatorType ImageSource::ConvertAutoAllocatorType(const DecodeOptions &opts)
{
    ImageInfo info;
    GetImageInfo(FIRST_FRAME, info);
    ParseHdrType();
    if (IsDecodeHdrImage(opts)) {
        return AllocatorType::DMA_ALLOC;
    }
    if (info.encodedFormat == IMAGE_SVG_FORMAT) {
        return AllocatorType::SHARE_MEM_ALLOC;
    }
    if (IsSizeSupportDma(info)) {
        return AllocatorType::DMA_ALLOC;
    }
    return AllocatorType::SHARE_MEM_ALLOC;
}

static AllocatorType ConvertAllocatorType(ImageSource *imageSource, int32_t allocatorType, DecodeOptions& decodeOpts)
{
    switch (allocatorType) {
        case DMA_ALLOC:
            return AllocatorType::DMA_ALLOC;
        case SHARE_MEMORY_ALLOC:
            return AllocatorType::SHARE_MEM_ALLOC;
        case AUTO_ALLOC:
        default:
            return imageSource->ConvertAutoAllocatorType(decodeOpts);
    }
}

bool ImageSource::IsSupportAllocatorType(DecodeOptions& decOps, int32_t allocatorType)
{
    decOps.isAppUseAllocator = true;
    decOps.allocatorType = ConvertAllocatorType(this, allocatorType, decOps);
    if (decOps.allocatorType == AllocatorType::SHARE_MEM_ALLOC && IsDecodeHdrImage(decOps)) {
        IMAGE_LOGE("%{public}s Hdr image can't use share memory allocator", __func__);
        return false;
    } else if (IsSvgUseDma(decOps)) {
        IMAGE_LOGE("%{public}s Svg image can't use dma allocator", __func__);
        return false;
    }
    return true;
}

static void FreeContextBuffer(const Media::CustomFreePixelMap &func, AllocatorType allocType, PlImageBuffer &buffer)
{
    if (buffer.buffer == nullptr && buffer.context == nullptr) {
        // Already released by another path: do not call the application free callback a second time.
        return;
    }
    if (func != nullptr) {
        func(buffer.buffer, buffer.context, buffer.bufferSize);
        // Invalidate as well: the same context can reach a second release path (e.g. the decoder freed
        // it through the application allocator and the caller then frees the context again).
        buffer.buffer = nullptr;
        buffer.bufferSize = 0;
        buffer.context = nullptr;
        return;
    }

#if !defined(_WIN32) && !defined(_APPLE) && !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    if (allocType == AllocatorType::SHARE_MEM_ALLOC) {
        int *fd = static_cast<int *>(buffer.context);
        if (buffer.buffer != nullptr) {
            ::munmap(buffer.buffer, buffer.bufferSize);
        }
        if (fd != nullptr) {
            ::close(*fd);
            // The fd wrapper is allocated by the decoders (new int32_t) with freeFunc == nullptr, so
            // this function owns it; other release paths (PixelMap::ReleaseSharedMemory) delete it too.
            delete fd;
        }
    } else if (allocType == AllocatorType::DMA_ALLOC) {
        if (buffer.buffer != nullptr) {
            ImageUtils::SurfaceBuffer_Unreference(static_cast<SurfaceBuffer *>(buffer.context));
            buffer.context = nullptr;
        }
    } else if (allocType == AllocatorType::HEAP_ALLOC) {
        if (buffer.buffer != nullptr) {
            free(buffer.buffer);
            buffer.buffer = nullptr;
        }
    }
#else
    if (buffer.buffer != nullptr) {
        free(buffer.buffer);
        buffer.buffer = nullptr;
    }
#endif
    // Invalidate the released buffer so a second release path cannot munmap/close/delete it again.
    buffer.buffer = nullptr;
    buffer.bufferSize = 0;
    buffer.context = nullptr;
}

void ImageSource::ContextToAddrInfos(DecodeContext &context, PixelMapAddrInfos &addrInfos)
{
    addrInfos.addr = static_cast<uint8_t *>(context.pixelsBuffer.buffer);
    addrInfos.context = static_cast<uint8_t *>(context.pixelsBuffer.context);
    addrInfos.size = context.pixelsBuffer.bufferSize;
    addrInfos.type = context.allocatorType;
    addrInfos.func = context.freeFunc;
}

bool IsSupportDma(const DecodeOptions &opts, const ImageInfo &info, bool hasDesiredSizeOptions)
{
#if defined(_WIN32) || defined(_APPLE) || defined(ANDROID_PLATFORM) || defined(IOS_PLATFORM)
    IMAGE_LOGE("Unsupport dma mem alloc");
    return false;
#else
    // used for test surfacebuffer
    bool cond = ImageSystemProperties::GetSurfaceBufferEnabled() &&
        ImageUtils::IsSizeSupportDma(hasDesiredSizeOptions ? opts.desiredSize : info.size);
    CHECK_ERROR_RETURN_RET(cond, true);

    if (ImageSystemProperties::GetDmaEnabled() && ImageUtils::IsFormatSupportDma(opts.desiredPixelFormat)) {
        return ImageUtils::IsSizeSupportDma(hasDesiredSizeOptions ? opts.desiredSize : info.size) &&
            (ImageUtils::IsWidthAligned(opts.desiredSize.width)
            || opts.preferDma);
    }
    return false;
#endif
}

void ImageSource::SetAnimationDesiredSize(const ImageInfo &info, bool hasDesiredSizeOptions,
    const PlImageInfo &plInfo)
{
    if (opts_.isAnimationDecode && !(info.encodedFormat == IMAGE_HEIFS_FORMAT && hasDesiredSizeOptions)) {
        opts_.desiredSize = plInfo.size;
    }
}

DecodeContext ImageSource::InitDecodeContext(const DecodeOptions &opts, const ImageInfo &info,
    const MemoryUsagePreference &preference, bool hasDesiredSizeOptions, PlImageInfo& plInfo)
{
    DecodeContext context;
    context.photoDesiredPixelFormat = opts.photoDesiredPixelFormat;
    context.isCreateWideGamutSdrPixelMap = opts.isCreateWideGamutSdrPixelMap;
    if (opts.allocatorType != AllocatorType::DEFAULT) {
        context.allocatorType = opts.allocatorType;
    } else {
        if ((preference == MemoryUsagePreference::DEFAULT && IsSupportDma(opts, info, hasDesiredSizeOptions)) ||
            info.encodedFormat == IMAGE_HEIF_FORMAT || info.encodedFormat == IMAGE_HEIC_FORMAT ||
            info.encodedFormat == IMAGE_HEIFS_FORMAT || ImageSystemProperties::GetDecodeDmaEnabled()) {
            IMAGE_LOGD("[ImageSource] allocatorType is DMA_ALLOC");
            context.allocatorType = AllocatorType::DMA_ALLOC;
        } else if (ImageSystemProperties::GetNoPaddingEnabled()) {
            context.allocatorType = AllocatorType::DMA_ALLOC;
            context.useNoPadding = true;
        }  else {
            context.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
        }
    }

    context.info.pixelFormat = plInfo.pixelFormat;
    ImageHdrType hdrType = sourceHdrType_;
    if (opts_.desiredDynamicRange == DecodeDynamicRange::SDR && !IsSingleHdrImage(hdrType)) {
        // If the image is a single-layer HDR, it needs to be decoded into HDR first and then converted into SDR.
        hdrType = ImageHdrType::SDR;
    }
    if (hdrType > ImageHdrType::SDR) {
        // hdr pixelmap need use surfacebuffer.
        context.allocatorType = AllocatorType::DMA_ALLOC;
    }
    context.hdrType = hdrType;
    IMAGE_LOGD("[ImageSource] sourceHdrType_:%{public}d, deocdeHdrType:%{public}d", sourceHdrType_, hdrType);
    if (IsSingleHdrImage(hdrType)) {
        PixelFormat format = PixelFormat::RGBA_1010102;
        if (opts.desiredPixelFormat == PixelFormat::NV12 || opts.desiredPixelFormat == PixelFormat::YCBCR_P010) {
            format = PixelFormat::YCBCR_P010;
        } else if (opts.desiredPixelFormat == PixelFormat::NV21 || opts.desiredPixelFormat == PixelFormat::YCRCB_P010) {
            format = PixelFormat::YCRCB_P010;
        }
        context.pixelFormat = format;
        context.info.pixelFormat = format;
        plInfo.pixelFormat = format;
    }
    context.isAnimationDecode = opts.isAnimationDecode;
    SetAnimationDesiredSize(info, hasDesiredSizeOptions, plInfo);
    return context;
}

uint64_t ImageSource::GetNowTimeMicroSeconds()
{
    auto now = std::chrono::system_clock::now();
    return std::chrono::duration_cast<std::chrono::microseconds>(now.time_since_epoch()).count();
}

static inline bool IsHeifRegionDecode(int32_t heifRegionGridWidth, int32_t heifRegionGridHeight)
{
    return (heifRegionGridWidth > 0 && heifRegionGridHeight > 0);
}

static void UpdatePlImageInfo(DecodeContext context, ImagePlugin::PlImageInfo &plInfo,
    std::unique_ptr<ImagePlugin::AbsImageDecoder>& decoder)
{
    if (context.hdrType > Media::ImageHdrType::SDR) {
        plInfo.colorSpace = context.colorSpace;
        plInfo.pixelFormat = context.pixelFormat;
    }
    OHOS::Media::Size heifRegionGridSize = decoder->GetHeifRegionGridSize();
    if ((plInfo.size.width != context.outInfo.size.width || plInfo.size.height != context.outInfo.size.height) &&
        !IsHeifRegionDecode(heifRegionGridSize.width, heifRegionGridSize.height)) {
        plInfo.size = context.outInfo.size;
    }
    if ((plInfo.pixelFormat == PixelFormat::NV12 || plInfo.pixelFormat == PixelFormat::NV21 ||
         plInfo.pixelFormat == PixelFormat::YCBCR_P010 || plInfo.pixelFormat == PixelFormat::YCRCB_P010) &&
        context.yuvInfo.imageSize.width != 0) {
        plInfo.yuvDataInfo = context.yuvInfo;
        plInfo.size = context.yuvInfo.imageSize;
    }
}

bool NeedConvertToYuv(PixelFormat optsPixelFormat, PixelFormat curPixelFormat)
{
    return (optsPixelFormat == PixelFormat::NV12 || optsPixelFormat == PixelFormat::NV21) && (
        curPixelFormat == PixelFormat::RGBA_8888 || curPixelFormat == PixelFormat::ARGB_8888 ||
        curPixelFormat == PixelFormat::RGB_565 || curPixelFormat == PixelFormat::BGRA_8888 ||
        curPixelFormat == PixelFormat::RGB_888);
}

bool ImageSource::CheckAllocatorTypeValid(const DecodeOptions &opts)
{
    if (opts.isAppUseAllocator && opts.allocatorType == AllocatorType::SHARE_MEM_ALLOC && IsDecodeHdrImage(opts)) {
        IMAGE_LOGE("HDR image can't use SHARE_MEM_ALLOC");
        return false;
    }
    return true;
}

bool IsSrcRectContainsDistRect(const Rect &srcRect, const Rect &dstRect)
{
    if (srcRect.left < 0 || srcRect.top < 0 || srcRect.width <= 0 || srcRect.height <= 0) {
        return false;
    }
    if (dstRect.left < 0 || dstRect.top < 0 || dstRect.width <= 0 || dstRect.height <= 0) {
        return false;
    }
    return srcRect.left <= dstRect.left && srcRect.top <= dstRect.top &&
        static_cast<int64_t>(srcRect.left) + srcRect.width >= static_cast<int64_t>(dstRect.left) + dstRect.width &&
        static_cast<int64_t>(srcRect.top) + srcRect.height >= static_cast<int64_t>(dstRect.top) + dstRect.height;
}

bool ImageSource::CheckCropRectValid(const DecodeOptions &opts)
{
    Rect srcRect = {0, 0, 0, 0};
    if (opts.cropAndScaleStrategy == CropAndScaleStrategy::DEFAULT) {
        return true;
    }
    ImageInfo info;
    CHECK_ERROR_RETURN_RET(GetImageInfo(FIRST_FRAME, info) != SUCCESS, false);
    srcRect.width = info.size.width;
    srcRect.height = info.size.height;
    if (opts.cropAndScaleStrategy == CropAndScaleStrategy::SCALE_FIRST &&
        (opts.desiredSize.width != 0 || opts.desiredSize.height != 0)) {
        srcRect.width = opts.desiredSize.width;
        srcRect.height = opts.desiredSize.height;
    }
    return IsSrcRectContainsDistRect(srcRect, opts.CropRect);
}

bool ImageSource::CheckDecodeOptions(const DecodeOptions &opts)
{
    return CheckAllocatorTypeValid(opts) && CheckCropRectValid(opts);
}

void ImageSource::UpdateHdrCanvasFlagFromExif()
{
    isHdrCanvas_ = false;
    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    if (CreatExifMetadataByImageSource() == SUCCESS) {
        if (exifMetadata_ != nullptr) {
            bool isHdrCanvas = false;
            if (exifMetadata_->ParseHdrCanvasFlag(isHdrCanvas)) {
                isHdrCanvas_ = isHdrCanvas;
            }
            IMAGE_LOGD("ImageSource: UpdateHdrCanvasFlagFromExif isHdrCanvas_=%{public}d", isHdrCanvas_);
        }
    }
}

void ImageSource::SetAnimationSize(uint32_t index, const DecodeOptions &opts, ImageInfo &info)
{
    if (info.encodedFormat == IMAGE_HEIFS_FORMAT) {
        opts_.isAnimationDecode = true;
    }
    if (mainDecoder_ && info.encodedFormat == IMAGE_HEIFS_FORMAT && (opts.isAnimationDecode || index > 0)) {
        info.size = mainDecoder_->GetAnimationImageSize();
    }
}

unique_ptr<PixelMap> ImageSource::CreatePixelMapExtended(uint32_t index, const DecodeOptions &opts,
    uint32_t &errorCode, bool *isPartialOutput)
{
    ImageEvent imageEvent;
    imageEvent.SetDecodePoint(DecodePoint::EXTENDED);
    ImageDataStatistics imageDataStatistics("[ImageSource] CreatePixelMapExtended.");
    uint64_t decodeStartTime = GetNowTimeMicroSeconds();
    opts_ = opts;
    ImageInfo info;
    errorCode = GetImageInfo(FIRST_FRAME, info);
    SetAnimationSize(index, opts, info);
    SetDecodeInfoOptions(index, opts, info, imageEvent);
#if !defined(CROSS_PLATFORM)
    ImageHandle::GetInstance().LowRamDeviceOptsOptimize(opts_, info);
#endif
    ParseHdrType();
    if (!CheckDecodeOptions(opts)) {
        IMAGE_LOGI("CheckDecodeOptions failed.");
        imageEvent.SetDecodeResult(DecodeResult::FAILURE, DecodeError::OPTIONS);
        errorCode = ERR_MEDIA_INVALID_OPERATION;
        PrintDecodeSourceState("check_options", errorCode, imageEvent);
        return nullptr;
    }
    UpdateHdrCanvasFlagFromExif();
    // The only caller reaches here through IsExtendedCodec(mainDecoder_.get()), i.e. with a live
    // decoder; keep an explicit guard so a future caller cannot dereference a borrowed/missing decoder.
    if (mainDecoder_ == nullptr) {
        IMAGE_LOGE("[ImageSource]mainDecoder_ is nullptr.");
        errorCode = ERR_IMAGE_DECODE_FAILED;
        return nullptr;
    }
    std::string pluginType = mainDecoder_->GetPluginType();
    imageEvent.SetPluginType(pluginType);
    Size heifGridTileSize = mainDecoder_->GetHeifGridTileSize();
    imageEvent.SetHeifGridTileSize(heifGridTileSize.width, heifGridTileSize.height);
    ImageTrace imageTrace("CreatePixelMapExtended, info.size:(%d, %d)", info.size.width, info.size.height);
    if (errorCode != SUCCESS || !IsSizeVailed(info.size)) {
        IMAGE_LOGE("[ImageSource]get image info failed, ret:%{public}u.", errorCode);
        imageEvent.SetDecodeErrorMsg("get image info failed, ret:" + std::to_string(errorCode));
        imageEvent.SetDecodeResult(DecodeResult::FAILURE, DecodeError::IDENTIFY);
        errorCode = ERR_IMAGE_DATA_ABNORMAL;
        PrintDecodeSourceState("get_image_info", errorCode, imageEvent);
        return nullptr;
    }
    //Extract Exif Metadata，hasValidXmageCoords_ is used for judgeing
    //whether the image contains valid xmage coordinates.
    hasValidXmageCoords_ = false;
    if (CreatExifMetadataByImageSource() == SUCCESS) {
        auto metadataPtr = exifMetadata_->Clone();
        if (metadataPtr != nullptr) {
            hasValidXmageCoords_ = metadataPtr->ExtractXmageCoordinates(coordMetadata_);
        }
    }
    ImagePlugin::PlImageInfo plInfo;
    DecodeContext context = DecodeImageDataToContextExtended(index, info, plInfo, imageEvent, errorCode);
    if (isPartialOutput != nullptr) {
        *isPartialOutput = context.ifPartialOutput;
    }
    imageDataStatistics.AddTitle("imageSize: [%d, %d], desireSize: [%d, %d], imageFormat: %s, desirePixelFormat: %d,"
        "memorySize: %d, memoryType: %d", info.size.width, info.size.height, opts.desiredSize.width,
        opts.desiredSize.height, sourceInfo_.encodedFormat.c_str(), opts.desiredPixelFormat,
        context.pixelsBuffer.bufferSize, context.allocatorType);
    imageDataStatistics.SetRequestMemory(context.pixelsBuffer.bufferSize);
    if (errorCode != SUCCESS) {
        IMAGE_LOGE("[ImageSource]decode source fail, ret:%{public}u.", errorCode);
        imageEvent.SetDecodeErrorMsg("decode source fail, ret:" + std::to_string(errorCode));
        PrintDecodeSourceState("decode", errorCode, imageEvent);
        return nullptr;
    }
    bool isHdr = context.hdrType > Media::ImageHdrType::SDR;
    auto res = ImageAiProcess(info.size, opts, isHdr, context, plInfo);
    if (res != SUCCESS) {
        IMAGE_LOGD("[ImageSource] ImageAiProcess fail, isHdr%{public}d, ret:%{public}u.", isHdr, res);
        if (opts_.resolutionQuality == ResolutionQuality::HIGH && (IsSizeVailed(opts.desiredSize) &&
            (opts_.desiredSize.width != opts.desiredSize.width ||
            opts_.desiredSize.height != opts.desiredSize.height))) {
            opts_.desiredSize.width = opts.desiredSize.width;
            opts_.desiredSize.height = opts.desiredSize.height;
        }
    }
    UpdatePlImageInfo(context, plInfo, mainDecoder_);

    auto pixelMap = CreatePixelMapByInfos(plInfo, context, errorCode);
    if (pixelMap == nullptr) {
        imageEvent.SetDecodeResult(DecodeResult::FAILURE, DecodeError::POST_PROCESS);
        PrintDecodeSourceState("create_pixelmap", errorCode, imageEvent);
        return nullptr;
    }
    if (!context.ifPartialOutput) {
        NotifyDecodeEvent(SnapshotDecodeListeners(decodeListeners_, listenerMutex_),
            DecodeEvent::EVENT_COMPLETE_DECODE, nullptr);
    }
    const bool isAnimationFormat = "image/gif" == sourceInfo_.encodedFormat ||
        "image/webp" == sourceInfo_.encodedFormat;
    if (!isAnimationFormat) {
        // 成功日志合并源流大小、读取完整性与最终输出色域，避免与 PrintDecodeSourceState 重复输出。
        const size_t streamSize = GetDfxStreamSize(sourceStreamPtr_.get());
        const int complete = sourceStreamPtr_ == nullptr ? -1 :
            static_cast<int>(sourceStreamPtr_->GetReadState());
        const int32_t colorSpace = static_cast<int32_t>(pixelMap->InnerGetGrColorSpace().GetColorSpaceName());
        IMAGE_LOGI("CreatePixelMap success, id:%{public}lu,format:%{public}s, dSize:(%{public}d,%{public}d),"
            "sSize:(%{public}d,%{public}d),hard:%{public}d,dHdr:%{public}d,sHdr:%{public}d,memType:%{public}d,"
            "pixelFormat:%{public}d,srcSize:%{public}zu,complete:%{public}d,CS:%{public}d,cost %{public}lu us",
            static_cast<unsigned long>(imageId_), sourceInfo_.encodedFormat.c_str(), opts.desiredSize.width,
            opts.desiredSize.height, info.size.width, info.size.height, context.isHardDecode,
            opts.desiredDynamicRange, context.hdrType, pixelMap->GetAllocatorType(),
            static_cast<int32_t>(pixelMap->GetPixelFormat()), streamSize, complete, colorSpace,
            static_cast<unsigned long>(GetNowTimeMicroSeconds() - decodeStartTime));
        // The sample is a Base64 dump of decoded user pixels written to hilog (readable across
        // processes), so keep it behind the same DFX switch as the other dump paths (default off).
        if (ImageSystemProperties::GetDumpImageEnabled()) {
            ImageUtils::SampleAndPrintPixelMap(pixelMap);
        }
    }
    // 成功信息已在上方合并输出（动画格式按既有约定不输出成功日志），此处仅保留 DEBUG 诊断字段。
    PrintDecodeSourceState("decode_done", SUCCESS, imageEvent, static_cast<int32_t>(context.grColorSpaceName),
        pixelMap.get(), true);

    {
        std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
        if (CreatExifMetadataByImageSource() == SUCCESS) {
            auto metadataPtr = exifMetadata_->Clone();
            pixelMap->SetExifMetadata(metadataPtr);
        }
    }
    if (NeedConvertToYuv(opts.desiredPixelFormat, pixelMap->GetPixelFormat())) {
        uint32_t convertRes = ImageFormatConvert::RGBConvertImageFormatOptionUnique(
            pixelMap, plInfo.pixelFormat, opts_.desiredPixelFormat);
        CHECK_ERROR_PRINT_LOG(convertRes != SUCCESS, "convert rgb to yuv failed, return origin rgb!");
    }
    ImageUtils::FlushSurfaceBuffer(pixelMap.get());
    pixelMap->SetMemoryName(GetPixelMapName(pixelMap.get()));
    ImageTrace pixelMapId("CreatePixelMapExtended, pixelMapId:%u", pixelMap->GetUniqueId());
    imageEvent.SetDecodeResult(DecodeResult::SUCCESS);
    return pixelMap;
}

static void GetValidCropRect(const Rect &src, const Size& size, Rect &dst)
{
    dst.top = src.top;
    dst.left = src.left;
    dst.width = src.width;
    dst.height = src.height;
    int64_t dstBottom = static_cast<int64_t>(dst.top) + dst.height;
    int64_t dstRight = static_cast<int64_t>(dst.left) + dst.width;
    if (dst.top >= 0 && dstBottom > 0 && dstBottom > size.height) {
        dst.height = size.height - dst.top;
    }
    if (dst.left >= 0 && dstRight > 0 && dstRight > size.width) {
        dst.width = size.width - dst.left;
    }
}

static void ResizeCropPixelmap(PixelMap &pixelmap, int32_t srcDensity, int32_t wantDensity, Size &dstSize)
{
    ImageInfo info;
    pixelmap.GetImageInfo(info);
    if (!IsDensityChange(srcDensity, wantDensity)) {
        dstSize.width = info.size.width;
        dstSize.height = info.size.height;
    } else {
        dstSize.width = GetScalePropByDensity(info.size.width, srcDensity, wantDensity);
        dstSize.height = GetScalePropByDensity(info.size.height, srcDensity, wantDensity);
    }
}

bool ImageSource::IsYuvFormat(PixelFormat format)
{
    return format == PixelFormat::NV21 || format == PixelFormat::NV12 ||
        format == PixelFormat::YCRCB_P010 || format == PixelFormat::YCBCR_P010 || format == PixelFormat::Y8;
}

static void CopyYuvInfo(YUVDataInfo &yuvInfo, ImagePlugin::PlImageInfo &plInfo)
{
    yuvInfo.imageSize = plInfo.yuvDataInfo.imageSize;
    yuvInfo.yWidth = plInfo.yuvDataInfo.yWidth;
    yuvInfo.yHeight = plInfo.yuvDataInfo.yHeight;
    yuvInfo.uvWidth = plInfo.yuvDataInfo.uvWidth;
    yuvInfo.uvHeight = plInfo.yuvDataInfo.uvHeight;
    yuvInfo.yStride = plInfo.yuvDataInfo.yStride;
    yuvInfo.uStride = plInfo.yuvDataInfo.uStride;
    yuvInfo.vStride = plInfo.yuvDataInfo.vStride;
    yuvInfo.uvStride = plInfo.yuvDataInfo.uvStride;
    yuvInfo.yOffset = plInfo.yuvDataInfo.yOffset;
    yuvInfo.uOffset = plInfo.yuvDataInfo.uOffset;
    yuvInfo.vOffset = plInfo.yuvDataInfo.vOffset;
    yuvInfo.uvOffset = plInfo.yuvDataInfo.uvOffset;
}

static bool ResizePixelMap(std::unique_ptr<PixelMap>& pixelMap, uint64_t imageId, DecodeOptions &opts)
{
    ImageUtils::DumpPixelMapIfDumpEnabled(pixelMap, imageId);
    if (opts.desiredSize.height != pixelMap->GetHeight() ||
        opts.desiredSize.width != pixelMap->GetWidth()) {
        if (ImageSource::IsYuvFormat(pixelMap->GetPixelFormat())) {
#ifdef EXT_PIXEL
            auto pixelYuv = reinterpret_cast<PixelYuvExt *>(pixelMap.get());
            bool cond = !pixelYuv->resize(opts.desiredSize.width, opts.desiredSize.height);
            CHECK_ERROR_RETURN_RET(cond, false);
#else
            auto pixelYuv = reinterpret_cast<PixelYuv *>(pixelMap.get());
            bool cond = !pixelYuv->resize(opts.desiredSize.width, opts.desiredSize.height);
            CHECK_ERROR_RETURN_RET(cond, false);
#endif
        } else {
            int32_t currentWidth = pixelMap->GetWidth();
            int32_t currentHeight = pixelMap->GetHeight();
            if (currentWidth == 0 || currentHeight == 0) {
                IMAGE_LOGE("[ImageSource]ResizePixelMap: invalid dimensions width=%{public}d, height=%{public}d",
                           currentWidth, currentHeight);
                return false;
            }
            float xScale = static_cast<float>(opts.desiredSize.width) / currentWidth;
            float yScale = static_cast<float>(opts.desiredSize.height) / currentHeight;
            bool cond = !pixelMap->resize(xScale, yScale);
            CHECK_ERROR_RETURN_RET(cond, false);
        }
        // dump pixelMap after resize
        ImageUtils::DumpPixelMapIfDumpEnabled(pixelMap, imageId);
    }
    return true;
}

// add graphic colorspace object to pixelMap.
void ImageSource::SetPixelMapColorSpace(ImagePlugin::DecodeContext& context, unique_ptr<PixelMap>& pixelMap,
    std::unique_ptr<ImagePlugin::AbsImageDecoder>& decoder)
{
#ifdef IMAGE_COLORSPACE_FLAG
    bool isSupportICCProfile = (decoder == nullptr) ? false : decoder->IsSupportICCProfile();
    if (IsSingleHdrImage(sourceHdrType_)) {
        pixelMap->SetToSdrColorSpaceIsSRGB(false);
    } else {
        if (isSupportICCProfile) {
            pixelMap->SetToSdrColorSpaceIsSRGB(decoder->GetPixelMapColorSpace().GetColorSpaceName() ==
            ColorManager::SRGB);
        }
    }
    // If the original image is a single-layer HDR, colorSpace needs to be obtained from the DecodeContext.
    if (context.hdrType > ImageHdrType::SDR || IsSingleHdrImage(sourceHdrType_)) {
        if (context.isCreateWideGamutSdrPixelMap) {
            pixelMap->InnerSetColorSpace(OHOS::ColorManager::ColorSpace(
                OHOS::ColorManager::ColorSpaceName::DISPLAY_BT2020_SRGB));
            IMAGE_LOGD("HDR-IMAGE set Pixelmap to wideGamut-SRGB colorSpace");
            return;
        }
        pixelMap->InnerSetColorSpace(OHOS::ColorManager::ColorSpace(context.grColorSpaceName));
        IMAGE_LOGD("hdr set pixelmap colorspace is %{public}d-%{public}d",
            context.grColorSpaceName, pixelMap->InnerGetGrColorSpace().GetColorSpaceName());
        return;
    }
    if (isSupportICCProfile) {
        OHOS::ColorManager::ColorSpace grColorSpace = decoder->GetPixelMapColorSpace();
        pixelMap->InnerSetColorSpace(grColorSpace);
    }
#endif
}

unique_ptr<PixelMap> ImageSource::CreatePixelMapByInfos(ImagePlugin::PlImageInfo &plInfo,
    ImagePlugin::DecodeContext& context, uint32_t &errorCode)
{
    unique_ptr<PixelMap> pixelMap;
    if (IsYuvFormat(plInfo.pixelFormat)) {
#ifdef EXT_PIXEL
        pixelMap = make_unique<PixelYuvExt>();
#else
        pixelMap = make_unique<PixelYuv>();
#endif
    } else {
        pixelMap = make_unique<PixelMap>();
    }
    PixelMapAddrInfos addrInfos;
    ContextToAddrInfos(context, addrInfos);
    pixelMap->SetPixelsAddr(addrInfos.addr, addrInfos.context, addrInfos.size, addrInfos.type, addrInfos.func);
    errorCode = UpdatePixelMapInfo(opts_, plInfo, *(pixelMap.get()), opts_.fitDensity, true);
    bool cond = errorCode != SUCCESS;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "[ImageSource]update pixelmap info error ret:%{public}u.", errorCode);
    auto saveEditable = pixelMap->IsEditable();
    pixelMap->SetEditable(true);
    // Need check pixel change:
    // 1. pixel size
    // 2. crop
    // 3. density
    // 4. rotate
    // 5. format
    if (opts_.cropAndScaleStrategy == CropAndScaleStrategy::SCALE_FIRST) {
        if (!(ResizePixelMap(pixelMap, imageId_, opts_))) {
            IMAGE_LOGE("[ImageSource]Resize pixelmap fail.");
            return nullptr;
        }
    }
    const static string SUPPORT_CROP_KEY = "SupportCrop";
    if (opts_.CropRect.width > INT_ZERO && opts_.CropRect.height > INT_ZERO) {
        if (!mainDecoder_->HasProperty(SUPPORT_CROP_KEY)) {
            Rect crop;
            OHOS::Media::Size heifRegionGridSize = mainDecoder_->GetHeifRegionGridSize();
            if (IsHeifRegionDecode(heifRegionGridSize.width, heifRegionGridSize.height)) {
                opts_.CropRect.left = opts_.CropRect.left % heifRegionGridSize.width;
                opts_.CropRect.top = opts_.CropRect.top % heifRegionGridSize.height;
            }
            GetValidCropRect(opts_.CropRect, {pixelMap->GetWidth(), pixelMap->GetHeight()}, crop);
            errorCode = pixelMap->crop(crop);
            if (errorCode != SUCCESS) {
                IMAGE_LOGE("[ImageSource]CropRect pixelmap fail, ret:%{public}u.", errorCode);
                return nullptr;
            }
        }
        if (!hasDesiredSizeOptions) {
            ResizeCropPixelmap(*pixelMap, sourceInfo_.baseDensity, opts_.fitDensity, opts_.desiredSize);
        }
    }
    // rotateDegrees and rotateNewDegrees
    if (!ImageUtils::FloatCompareZero(opts_.rotateDegrees)) {
        pixelMap->rotate(opts_.rotateDegrees);
    } else if (opts_.rotateNewDegrees != INT_ZERO) {
        pixelMap->rotate(opts_.rotateNewDegrees);
    }
    if (opts_.cropAndScaleStrategy != CropAndScaleStrategy::SCALE_FIRST &&
        !(ResizePixelMap(pixelMap, imageId_, opts_))) {
        IMAGE_LOGE("[ImageSource]Resize pixelmap fail.");
        return nullptr;
    }
    pixelMap->SetEditable(saveEditable);
    // add graphic colorspace object to pixelMap.
    SetPixelMapColorSpace(context, pixelMap, mainDecoder_);
    return pixelMap;
}

void ImageSource::SetDecodeInfoOptions(uint32_t index, const DecodeOptions &opts, const ImageInfo &info,
    ImageEvent &imageEvent, AbsImageDecoder *decoder)
{
    DecodeInfoOptions options = {};
    options.sampleSize = opts.sampleSize;
    options.rotate = opts.rotateDegrees;
    options.editable = opts.editable;
    options.sourceWidth = info.size.width;
    options.sourceHeight = info.size.height;
    options.desireSizeWidth = opts.desiredSize.width;
    options.desireSizeHeight = opts.desiredSize.height;
    options.desireRegionWidth = opts.CropRect.width;
    options.desireRegionHeight = opts.CropRect.height;
    options.desireRegionX = opts.CropRect.left;
    options.desireRegionY = opts.CropRect.top;
    options.desirePixelFormat = static_cast<int32_t>(opts.desiredPixelFormat);
    options.photoDesiredPixelFormat = static_cast<int32_t>(opts.photoDesiredPixelFormat);
    options.index = index;
    options.fitDensity = opts.fitDensity;
    options.desireColorSpace = static_cast<int32_t>(opts.desiredColorSpace);
    options.mimeType = sourceInfo_.encodedFormat;
    options.invokeType = opts.invokeType;
    options.imageSource = source_;
    // decoder 为空时默认查主解码器；增量解码等场景传入实际解码器，避免对被借用的主解码器重复查询。
    SetDecodeInfoSourceInfo(options, decoder != nullptr ? decoder : mainDecoder_.get(), index);
    // 上报时从活源流补取大小，避免填充早于流就绪导致 SOURCE_SIZE 误报 0。
    imageEvent.SetSourceSizeProvider([this]() -> uint64_t {
        return static_cast<uint64_t>(GetDfxStreamSize(sourceStreamPtr_.get()));
    });
    imageEvent.SetDecodeInfoOptions(std::move(options));
}

void ImageSource::SetDecodeInfoOptions(uint32_t index, const DecodeOptions &opts,
    const ImagePlugin::PlImageInfo &plInfo, ImageEvent &imageEvent)
{
    DecodeInfoOptions options = {};
    options.sampleSize = opts.sampleSize;
    options.rotate = opts.rotateDegrees;
    options.editable = opts.editable;
    options.sourceWidth = plInfo.size.width;
    options.sourceHeight = plInfo.size.height;
    options.desireSizeWidth = opts.desiredSize.width;
    options.desireSizeHeight = opts.desiredSize.height;
    options.desireRegionWidth = opts.CropRect.width;
    options.desireRegionHeight = opts.CropRect.height;
    options.desireRegionX = opts.CropRect.left;
    options.desireRegionY = opts.CropRect.top;
    options.desirePixelFormat = static_cast<int32_t>(opts.desiredPixelFormat);
    options.index = index;
    options.fitDensity = opts.fitDensity;
    options.desireColorSpace = static_cast<int32_t>(opts.desiredColorSpace);
    options.mimeType = sourceInfo_.encodedFormat;
    options.invokeType = opts.invokeType;
    options.imageSource = source_;
    SetDecodeInfoSourceInfo(options, mainDecoder_.get(), index);
    // 上报时从活源流补取大小，避免填充早于流就绪导致 SOURCE_SIZE 误报 0。
    imageEvent.SetSourceSizeProvider([this]() -> uint64_t {
        return static_cast<uint64_t>(GetDfxStreamSize(sourceStreamPtr_.get()));
    });
    imageEvent.SetDecodeInfoOptions(std::move(options));
}

void ImageSource::UpdateDecodeInfoOptions(const ImagePlugin::DecodeContext &context, ImageEvent &imageEvent)
{
    DecodeInfoOptions &options = imageEvent.GetDecodeInfoOptions();
    imageEvent.SetDecodeContextValid();
    options.memorySize = context.pixelsBuffer.bufferSize;
    options.memoryType = static_cast<int32_t>(context.allocatorType);
    options.isHardDecode = context.isHardDecode;
    options.hardDecodeError = context.hardDecodeError;
}

void ImageSource::SetDecodeInfoSourceInfo(DecodeInfoOptions &options, AbsImageDecoder *decoder, uint32_t index)
{
    if (sourceStreamPtr_ != nullptr) {
        options.sourceSize = static_cast<uint64_t>(GetDfxStreamSize(sourceStreamPtr_.get()));
        // 兜底识别（如 raw 透传）与未识别格式同属 mimetype 不可信场景，仅此时采集文件后缀。
        const bool unknownMimeType = options.mimeType.empty() || options.mimeType == "unknown" ||
            options.mimeType == "image/unknown" || options.mimeType == InnerFormat::RAW_FORMAT;
        if (sourceInfo_.state == SourceInfoState::UNKNOWN_FORMAT || unknownMimeType) {
            options.sourceFileExtension = GetImageFileExtension(sourceStreamPtr_->GetOriginalPath(),
                sourceStreamPtr_->GetOriginalFd());
        }
    }
    const bool extendedCodec = IsExtendedCodec(decoder);
    if (sourceInfo_.state != SourceInfoState::UNKNOWN_FORMAT && extendedCodec) {
        int32_t colorSpace = -1;
        if (decoder->GetImagePropertyInt(index, DFX_SOURCE_COLOR_SPACE, colorSpace) == SUCCESS) {
            options.sourceColorSpace = colorSpace;
        }
        std::string yuvSampling;
        if (decoder->GetImagePropertyString(index, DFX_SOURCE_YUV_SAMPLING, yuvSampling) == SUCCESS &&
            !yuvSampling.empty()) {
            options.sourceYuvSampling = yuvSampling;
        }
    }
    if (!extendedCodec && IsRgbOnlyFormat(options.mimeType)) {
        // 非扩展解码的纯 RGB 格式源码流不携带 YUV 采样信息。
        options.sourceYuvSampling = "not_yuv";
    }
    // 非扩展解码器没有源码流色域属性，sourceColorSpace 保持 -1（不可用），不用输出侧色域顶替。
}

void ImageSource::PrintDecodeSourceState(const char *stage, uint32_t errorCode, ImageEvent &imageEvent,
    int32_t grColorSpace, PixelMap *pixelMap, bool successInfoLogged)
{
    const bool infoLoggable = HiLogIsLoggable(LOG_DOMAIN, LOG_TAG, LOG_INFO);
    const bool debugLoggable = HiLogIsLoggable(LOG_DOMAIN, LOG_TAG, LOG_DEBUG);
    if (!infoLoggable && !debugLoggable) {
        return;
    }
    const DecodeInfoOptions &options = imageEvent.GetDecodeInfoOptions();
    // 失败分支的 ret 已由调用点 ERROR 日志输出，nil 流场景降为 DEBUG 补充阶段信息。
    if (sourceStreamPtr_ == nullptr) {
        IMAGE_LOGD("[ImageSource]decode source state, stage:%{public}s, ret:%{public}u, stream:nil, "
            "srcColorSpace:%{public}d, srcYuvSampling:%{public}s", stage, errorCode,
            options.sourceColorSpace, options.sourceYuvSampling.c_str());
        return;
    }
    const size_t streamSize = GetDfxStreamSize(sourceStreamPtr_.get());
    // 读取完整性由流自报：1 输入已全部提供（顺序读到达流尾、直接访问整段源流或内存缓冲），
    // 0 顺序读提前停止或空源，-1 大小未知（增量流 1 仅表示数据已全部喂入）。
    const int complete = static_cast<int>(sourceStreamPtr_->GetReadState());
    // INFO 仅保留文件大小、读取完整性与最终输出色域，其余诊断字段走 DEBUG；
    // 调用点已合并输出成功信息时（successInfoLogged）跳过 INFO，避免重复。
    if (!successInfoLogged) {
        const int32_t pixelMapColorSpace = pixelMap == nullptr ? -1 :
            static_cast<int32_t>(pixelMap->InnerGetGrColorSpace().GetColorSpaceName());
        IMAGE_LOGI("state, size:%{public}zu, complete:%{public}d, ColorSpace:%{public}d",
            streamSize, complete, pixelMapColorSpace);
    }

    if (debugLoggable) {
        const uint32_t tell = sourceStreamPtr_->Tell();
        const std::string readMode = sourceStreamPtr_->GetReadMode();
        // 源形态：data 为内存缓冲，fd/path 为文件源，其余为输入流源。
        const char *src = "stream";
        if (sourceStreamPtr_->GetStreamType() == ImagePlugin::BUFFER_SOURCE_TYPE) {
            src = "data";
        } else if (sourceStreamPtr_->GetOriginalFd() >= 0) {
            src = "fd";
        } else if (!sourceStreamPtr_->GetOriginalPath().empty()) {
            src = "path";
        }
        IMAGE_LOGD("[ImageSource]decode source state, stage:%{public}s, ret:%{public}u, tell:%{public}u, "
            "readMode:%{public}s, src:%{public}s, srcColorSpace:%{public}d(%{public}s), "
            "grColorSpace:%{public}d(%{public}s), srcYuvSampling:%{public}s",
            stage, errorCode, tell, readMode.c_str(), src, options.sourceColorSpace,
            ColorSpaceNameStr(options.sourceColorSpace), grColorSpace, ColorSpaceNameStr(grColorSpace),
            options.sourceYuvSampling.c_str());
    }
}

void ImageSource::SetImageEventHeifParseErr(ImageEvent &event)
{
    bool cond = heifParseErr_ == 0;
    CHECK_ERROR_RETURN(cond);
    event.GetDecodeInfoOptions().isHardDecode = true;
    event.GetDecodeInfoOptions().hardDecodeError
        = std::string("parse heif file failed, err: ") + std::to_string(heifParseErr_);
}

unique_ptr<PixelMap> ImageSource::CreatePixelMap(uint32_t index, const DecodeOptions &opts, uint32_t &errorCode)
{
#ifdef IMAGE_PURGEABLE_PIXELMAP
    bool isPartialOutput = false;
    auto pixelMap = DecodePixelMap(index, opts, errorCode, &isPartialOutput);
    if (pixelMap != nullptr && IsPurgeableRequested(opts)) {
        std::lock_guard<std::recursive_mutex> decodeLock(decodingMutex_);
        (void)TryMakePurgeable(index, opts, pixelMap, isPartialOutput);
    }
    return pixelMap;
#else
    return DecodePixelMap(index, opts, errorCode);
#endif
}

unique_ptr<PixelMap> ImageSource::DecodePixelMap(uint32_t index, const DecodeOptions &opts, uint32_t &errorCode,
    bool *isPartialOutput)
{
    if (!IsPurgeableModeValid(opts.purgeableMode)) {
        IMAGE_LOGE("purgeableMode is invalid");
        errorCode = ERR_IMAGE_INVALID_PARAMETER;
        return nullptr;
    }
    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    if (isPartialOutput != nullptr) {
        *isPartialOutput = false;
    }
    opts_ = opts;
    bool useSkia = opts_.sampleSize != 1;
    if (useSkia) {
        // we need reset to initial state to choose correct decoder
        Reset();
    }
    auto iter = GetValidImageStatus(index, errorCode);
    if (iter == imageStatusMap_.end()) {
        IMAGE_LOGE("[ImageSource]get valid image status fail on create pixel map, ret:%{public}u.", errorCode);
        ImageEvent imageEvent;
        imageEvent.SetDecodePoint(DecodePoint::HEADER);
        SetDecodeInfoOptions(index, opts, ImageInfo(), imageEvent);
        imageEvent.SetDecodeErrorMsg("[ImageSource]get valid image status fail on create pixel map, ret: "
                                     + std::to_string(errorCode));
        imageEvent.SetDecodeResult(DecodeResult::FAILURE, DecodeError::IDENTIFY);
        SetImageEventHeifParseErr(imageEvent);
        PrintDecodeSourceState("header", errorCode, imageEvent);
        return nullptr;
    }
    QosGuard qosGuard(iter->second.imageInfo.size);
    if (ImageSystemProperties::GetSkiaEnabled()) {
        if (IsExtendedCodec(mainDecoder_.get())) {
            InitDecoderForJpeg();
            return CreatePixelMapExtended(index, opts, errorCode, isPartialOutput);
        }
    }

    ImageTrace imageTrace("CreatePixelMapExtended svg, dstSize:(%d, %d)", opts.desiredSize.width,
        opts.desiredSize.height);
    ImageEvent imageEvent;
    SetDecodeInfoOptions(index, opts, iter->second.imageInfo, imageEvent);
    if (opts.desiredPixelFormat == PixelFormat::NV12 || opts.desiredPixelFormat == PixelFormat::NV21) {
        IMAGE_LOGE("[ImageSource] get YUV420 not support without going through CreatePixelMapExtended");
        imageEvent.SetDecodeErrorMsg("get YUV420 not support without going through CreatePixelMapExtended");
        imageEvent.SetDecodeResult(DecodeResult::FAILURE, DecodeError::OPTIONS);
        PrintDecodeSourceState("check_options", errorCode, imageEvent);
        return nullptr;
    }
    if (sourceInfo_.encodedFormat == "image/tiff" &&
        (opts.desiredPixelFormat == PixelFormat::ARGB_8888 ||
        opts.desiredPixelFormat == PixelFormat::RGBA_F16)) {
        IMAGE_LOGE("ARGB_8888 and RGBA_F16 pixel formats are not supported for tiff.");
        errorCode = ERR_IMAGE_PIXELMAP_CREATE_FAILED;
        imageEvent.SetDecodeResult(DecodeResult::FAILURE, DecodeError::OPTIONS);
        PrintDecodeSourceState("check_options", errorCode, imageEvent);
        return nullptr;
    }
    // the mainDecoder_ may be borrowed by Incremental decoding, so needs to be checked.
    if (InitMainDecoder() != SUCCESS) {
        IMAGE_LOGE("[ImageSource]image decode plugin is null.");
        imageEvent.SetDecodeErrorMsg("image decode plugin is null.");
        imageEvent.SetDecodeResult(DecodeResult::FAILURE, DecodeError::PLUGIN);
        errorCode = ERR_IMAGE_PLUGIN_CREATE_FAILED;
        PrintDecodeSourceState("init_decoder", errorCode, imageEvent);
        return nullptr;
    }
    unique_ptr<PixelMap> pixelMap = make_unique<PixelMap>();
    if (pixelMap == nullptr || pixelMap.get() == nullptr) {
        IMAGE_LOGE("[ImageSource]create the pixel map unique_ptr fail.");
        imageEvent.SetDecodeErrorMsg("create the pixel map unique_ptr fail.");
        imageEvent.SetDecodeResult(DecodeResult::FAILURE, DecodeError::MEMORY);
        errorCode = ERR_IMAGE_MALLOC_ABNORMAL;
        PrintDecodeSourceState("create_pixelmap", errorCode, imageEvent);
        return nullptr;
    }

    ImagePlugin::PlImageInfo plInfo;
    errorCode = SetDecodeOptions(mainDecoder_, index, opts_, plInfo);
    SetDecodeInfoOptions(index, opts, plInfo, imageEvent);
    std::string pluginType = mainDecoder_->GetPluginType();
    imageEvent.SetPluginType(pluginType);
    if (errorCode != SUCCESS) {
        IMAGE_LOGE("[ImageSource]set decode options error (index:%{public}u), ret:%{public}u.", index, errorCode);
        imageEvent.SetDecodeErrorMsg("set decode options error, ret:." + std::to_string(errorCode));
        imageEvent.SetDecodeResult(DecodeResult::FAILURE, DecodeError::OPTIONS);
        PrintDecodeSourceState("set_decode_options", errorCode, imageEvent);
        return nullptr;
    }

    for (auto listener : SnapshotDecodeListeners(decodeListeners_, listenerMutex_)) {
        guard.unlock();
        listener->OnEvent((int)DecodeEvent::EVENT_HEADER_DECODE);
        guard.lock();
    }

    Size size = {
        .width = plInfo.size.width,
        .height = plInfo.size.height
    };
    PostProc::ValidCropValue(opts_.CropRect, size);
    errorCode = UpdatePixelMapInfo(opts_, plInfo, *(pixelMap.get()));
    if (errorCode != SUCCESS) {
        IMAGE_LOGE("[ImageSource]update pixelmap info error ret:%{public}u.", errorCode);
        imageEvent.SetDecodeErrorMsg("update pixelmap info error, ret:." + std::to_string(errorCode));
        imageEvent.SetDecodeResult(DecodeResult::FAILURE, DecodeError::POST_PROCESS);
        PrintDecodeSourceState("update_pixelmap_info", errorCode, imageEvent);
        return nullptr;
    }

    DecodeContext context;
    FinalOutputStep finalOutputStep = FinalOutputStep::NO_CHANGE;
    context.pixelmapUniqueId_ = pixelMap->GetUniqueId();
    if (!useSkia) {
        bool hasNinePatch = mainDecoder_->HasProperty(NINE_PATCH);
        finalOutputStep = GetFinalOutputStep(opts_, *(pixelMap.get()), hasNinePatch);
        IMAGE_LOGD("[ImageSource]finalOutputStep:%{public}d. opts.allocatorType %{public}d", finalOutputStep,
            opts_.allocatorType);

        if (finalOutputStep == FinalOutputStep::NO_CHANGE) {
            context.allocatorType = opts_.allocatorType;
        } else {
            context.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
        }
    }
#if defined(ANDROID_PLATFORM) || defined(IOS_PLATFORM)
    context.allocatorType = AllocatorType::HEAP_ALLOC;
#endif
    errorCode = mainDecoder_->Decode(index, context);
    if (isPartialOutput != nullptr) {
        *isPartialOutput = context.ifPartialOutput;
    }
    if (context.ifPartialOutput) {
        for (auto partialListener : SnapshotDecodeListeners(decodeListeners_, listenerMutex_)) {
            guard.unlock();
            partialListener->OnEvent((int)DecodeEvent::EVENT_PARTIAL_DECODE);
            guard.lock();
        }
    }
    UpdateDecodeInfoOptions(context, imageEvent);
    if (!useSkia) {
        ninePatchInfo_.ninePatch = context.ninePatchContext.ninePatch;
        ninePatchInfo_.patchSize = context.ninePatchContext.patchSize;
    }
    if (errorCode != SUCCESS) {
        guard.unlock();
        IMAGE_LOGE("[ImageSource]decode source fail, ret:%{public}u.", errorCode);
        imageEvent.SetDecodeErrorMsg("decode source fail, ret:." + std::to_string(errorCode));
        imageEvent.SetDecodeResult(DecodeResult::FAILURE, DecodeError::DECODE);
        PrintDecodeSourceState("decode", errorCode, imageEvent);
        if (context.pixelsBuffer.buffer != nullptr && context.freeFunc != nullptr) {
            context.freeFunc(context.pixelsBuffer.buffer, context.pixelsBuffer.context,
                context.pixelsBuffer.bufferSize);
        } else if (context.pixelsBuffer.buffer != nullptr) {
            PixelMap::ReleaseMemory(context.allocatorType, context.pixelsBuffer.buffer,
                context.pixelsBuffer.context, context.pixelsBuffer.bufferSize);
            if (context.allocatorType == AllocatorType::SHARE_MEM_ALLOC &&
                context.pixelsBuffer.context != nullptr) {
                delete static_cast<int32_t *>(context.pixelsBuffer.context);
                context.pixelsBuffer.context = nullptr;
            }
        }
        return nullptr;
    }

    pixelMap->SetPixelsAddr(context.pixelsBuffer.buffer, context.pixelsBuffer.context, context.pixelsBuffer.bufferSize,
        context.allocatorType, context.freeFunc);

#ifdef IMAGE_COLORSPACE_FLAG
    // add graphic colorspace object to pixelMap.
    bool isSupportICCProfile = mainDecoder_->IsSupportICCProfile();
    if (isSupportICCProfile) {
        OHOS::ColorManager::ColorSpace grColorSpace = mainDecoder_->GetPixelMapColorSpace();
        pixelMap->InnerSetColorSpace(grColorSpace);
    }
    if (sourceInfo_.encodedFormat == "image/tiff" && opts_.desiredColorSpaceInfo != nullptr) {
        pixelMap->ApplyColorSpace(*opts_.desiredColorSpaceInfo);
    }
#endif

    DecodeOptions procOpts;
    CopyOptionsToProcOpts(opts_.cropAndScaleStrategy == CropAndScaleStrategy::DEFAULT ? opts_ : opts, procOpts,
        *(pixelMap.get()));
    guard.unlock();
    if (context.allocatorType != procOpts.allocatorType) {
        procOpts.allocatorType = context.allocatorType;
    }
    PostProc postProc;
    errorCode = postProc.DecodePostProc(procOpts, *(pixelMap.get()), finalOutputStep);
    if (errorCode != SUCCESS) {
        imageEvent.SetDecodeResult(DecodeResult::FAILURE, DecodeError::POST_PROCESS);
        PrintDecodeSourceState("post_process", errorCode, imageEvent);
        return nullptr;
    }

    if (!context.ifPartialOutput) {
        for (auto listener : SnapshotDecodeListeners(decodeListeners_, listenerMutex_)) {
            listener->OnEvent((int)DecodeEvent::EVENT_COMPLETE_DECODE);
        }
    }
    // DFX: 解码完成时统一输出源流状态、解码器输出色域与 PixelMap 实际携带色域。
    PrintDecodeSourceState("decode_done", SUCCESS, imageEvent,
        static_cast<int32_t>(mainDecoder_->GetPixelMapColorSpace().GetColorSpaceName()), pixelMap.get());

    if (CreatExifMetadataByImageSource() == SUCCESS) {
        auto metadataPtr = exifMetadata_->Clone();
        pixelMap->SetExifMetadata(metadataPtr);
    }

    // not ext decode, dump pixelMap while decoding svg here
    ImageUtils::DumpPixelMapIfDumpEnabled(pixelMap, imageId_);
    pixelMap->SetMemoryName(GetPixelMapName(pixelMap.get()));
    ImageTrace pixelMapId("CreatePixelMapExtended svg, pixelMapId:%u", pixelMap->GetUniqueId());
    imageEvent.SetDecodeResult(DecodeResult::SUCCESS);
    return pixelMap;
}

unique_ptr<IncrementalPixelMap> ImageSource::CreateIncrementalPixelMap(uint32_t index, const DecodeOptions &opts,
    uint32_t &errorCode)
{
    ImageDataStatistics imageDataStatistics("[ImageSource] CreateIncrementalPixelMap width = %d, height = %d," \
        "pixelformat = %d", opts.desiredSize.width, opts.desiredSize.height, opts.desiredPixelFormat);
    IncrementalPixelMap *incPixelMapPtr = new (std::nothrow) IncrementalPixelMap(index, opts, this);
    if (incPixelMapPtr == nullptr) {
        IMAGE_LOGE("[ImageSource]create the incremental pixel map unique_ptr fail.");
        errorCode = ERR_IMAGE_MALLOC_ABNORMAL;
        return nullptr;
    }
    errorCode = SUCCESS;
    return unique_ptr<IncrementalPixelMap>(incPixelMapPtr);
}

uint32_t ImageSource::PromoteDecoding(uint32_t index, const DecodeOptions &opts, PixelMap &pixelMap,
    ImageDecodingState &state, uint8_t &decodeProgress)
{
    state = ImageDecodingState::UNRESOLVED;
    decodeProgress = 0;
    uint32_t ret = SUCCESS;
    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    opts_ = opts;
    auto imageStatusIter = GetValidImageStatus(index, ret);
    bool cond = (imageStatusIter == imageStatusMap_.end());
    CHECK_ERROR_RETURN_RET_LOG(cond,
        ret, "[ImageSource]get valid image status fail on promote decoding, ret:%{public}u.", ret);
    auto incrementalRecordIter = incDecodingMap_.find(&pixelMap);
    if (incrementalRecordIter == incDecodingMap_.end()) {
        ret = AddIncrementalContext(pixelMap, incrementalRecordIter);
        cond = ret != SUCCESS;
        CHECK_ERROR_RETURN_RET_LOG(cond,
            ret, "[ImageSource]failed to add context on incremental decoding, ret:%{public}u.", ret);
    }
    if (incrementalRecordIter->second.IncrementalState == ImageDecodingState::BASE_INFO_PARSED) {
        IMAGE_LOGD("[ImageSource]promote decode : set decode options.");
        ImagePlugin::PlImageInfo plInfo;
        ret = SetDecodeOptions(incrementalRecordIter->second.decoder, index, opts_, plInfo);
        CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ret,
            "[ImageSource]set decode options error (image index:%{public}u), ret:%{public}u.", index, ret);

        auto iterator = decodeEventMap_.find((int)DecodeEvent::EVENT_HEADER_DECODE);
        if (iterator == decodeEventMap_.end()) {
            decodeEventMap_.insert(std::pair<int32_t, int32_t>((int)DecodeEvent::EVENT_HEADER_DECODE, 1));
            for (auto callback : SnapshotDecodeListeners(decodeListeners_, listenerMutex_)) {
                guard.unlock();
                callback->OnEvent((int)DecodeEvent::EVENT_HEADER_DECODE);
                guard.lock();
            }
        }
        Size size = {
            .width = plInfo.size.width,
            .height = plInfo.size.height
        };
        PostProc::ValidCropValue(opts_.CropRect, size);
        ret = UpdatePixelMapInfo(opts_, plInfo, pixelMap);
        CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ret,
            "[ImageSource]update pixelmap info error (image index:%{public}u), ret:%{public}u.", index, ret);
        incrementalRecordIter->second.IncrementalState = ImageDecodingState::IMAGE_DECODING;
    }
    if (incrementalRecordIter->second.IncrementalState == ImageDecodingState::IMAGE_DECODING) {
        ret = DoIncrementalDecoding(index, opts_, pixelMap, incrementalRecordIter->second);
        decodeProgress = incrementalRecordIter->second.decodingProgress;
        state = incrementalRecordIter->second.IncrementalState;
        if (isIncrementalCompleted_) {
            PostProc postProc;
            ret = postProc.DecodePostProc(opts_, pixelMap);
            if (state == ImageDecodingState::IMAGE_DECODED) {
                auto iter = decodeEventMap_.find((int)DecodeEvent::EVENT_COMPLETE_DECODE);
                if (iter == decodeEventMap_.end()) {
                    decodeEventMap_.insert(std::pair<int32_t, int32_t>((int)DecodeEvent::EVENT_COMPLETE_DECODE, 1));
                    for (auto listener : SnapshotDecodeListeners(decodeListeners_, listenerMutex_)) {
                        guard.unlock();
                        listener->OnEvent((int)DecodeEvent::EVENT_COMPLETE_DECODE);
                        guard.lock();
                    }
                }
            }
        }
        return ret;
    }

    // IMAGE_ERROR or IMAGE_DECODED.
    state = incrementalRecordIter->second.IncrementalState;
    decodeProgress = incrementalRecordIter->second.decodingProgress;
    cond = incrementalRecordIter->second.IncrementalState == ImageDecodingState::IMAGE_ERROR;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_DECODE_ABNORMAL,
        "[ImageSource]invalid imageState %{public}d on incremental decoding.",
        incrementalRecordIter->second.IncrementalState);
    return SUCCESS;
}

void ImageSource::DetachIncrementalDecoding(PixelMap &pixelMap)
{
    std::lock_guard<std::recursive_mutex> guard(decodingMutex_);
    auto iter = incDecodingMap_.find(&pixelMap);
    if (iter == incDecodingMap_.end()) {
        return;
    }

    if (mainDecoder_ == nullptr) {
        // return back the decoder to mainDecoder_.
        mainDecoder_ = std::move(iter->second.decoder);
        iter->second.decoder = nullptr;
    }
    incDecodingMap_.erase(iter);
}

uint32_t ImageSource::UpdateData(const uint8_t *data, uint32_t size, bool isCompleted)
{
    bool cond = (size > MAX_SOURCE_SIZE);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_TOO_LARGE,
                               "%{public}s input size %{public}u is too large.",  __func__, size);
    ImageDataStatistics imageDataStatistics("[ImageSource]UpdateData");
    cond = sourceStreamPtr_ == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
                               "[ImageSource]image source update data, source stream is null.");
    std::lock_guard<std::recursive_mutex> guard(decodingMutex_);
    if (isCompleted) {
        isIncrementalCompleted_ = isCompleted;
    }
    auto ret = sourceStreamPtr_->UpdateData(data, size, isCompleted);
    // DFX: 打印每次增量写入的字节数、完成标记与源流累计大小。
    CHECK_DEBUG_PRINT_LOG(ret == SUCCESS,
        "[ImageSource]UpdateData size:%{public}u completed:%{public}d total:%{public}zu",
        size, isCompleted, sourceStreamPtr_->GetStreamSize());
    return ret;
}

DecodeEvent ImageSource::GetDecodeEvent()
{
    return decodeEvent_;
}

uint32_t ImageSource::GetImageInfo(uint32_t index, ImageInfo &imageInfo)
{
    ImageTrace imageTrace("GetImageInfo by index");
    uint32_t ret = SUCCESS;
    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    auto iter = GetValidImageStatus(index, ret);
    if (iter == imageStatusMap_.end()) {
        guard.unlock();
        IMAGE_LOGD("[ImageSource]get valid image status fail on get image info, ret:%{public}u.", ret);
        return ret;
    }
    ImageInfo &info = (iter->second).imageInfo;
    bool cond = (info.size.width == 0 || info.size.height == 0);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_DECODE_FAILED,
                               "[ImageSource]get the image size fail on get image info, width:%{public}d,"
                               "height:%{public}d.", info.size.width, info.size.height);
    info.pixelFormat = sourceOptions_.pixelFormat;
    imageInfo = info;
    return SUCCESS;
}

uint64_t ImageSource::GetImageId()
{
    return imageId_;
}

uint32_t ImageSource::GetImageInfoFromExif(uint32_t index, ImageInfo &imageInfo)
{
    return GetImageInfo(index, imageInfo);
}

uint32_t ImageSource::ModifyImageProperty(const std::string &key, const std::string &value)
{
    return ModifyImageProperties({{key, value}}, false);
}

uint32_t ImageSource::ModifyImageProperties(const vector<pair<string, string>> &properties, bool isEnhanced)
{
    // Writes exifMetadata_/exifUnsupportKeys_ and is reachable from a NAPI worker thread at the same
    // time as GetExifMetadata() on another one.
    std::lock_guard<std::recursive_mutex> guard(decodingMutex_);
    uint32_t ret = CreatExifMetadataByImageSource(true);
    bool cond = (ret != SUCCESS);
    CHECK_DEBUG_RETURN_RET_LOG(cond, ret, "Failed to create Exif metadata "
                           "when attempting to modify property.");

    exifUnsupportKeys_.clear();
    for (const auto &[key, value] : properties) {
        if (isEnhanced) {
            auto status = static_cast<uint32_t>(ExifMetadatFormatter::Validate(key, value, isSystemApi_));
            exifMetadata_->SetSystemApi(isSystemApi_);
            if (status != SUCCESS || !exifMetadata_->SetValue(key, value)) {
                exifUnsupportKeys_.emplace(key);
                IMAGE_LOGE("%{public}s unsupported key: %{public}s", __func__, key.c_str());
            }
        } else {
            if (!exifMetadata_->SetValue(key, value)) {
                return ERR_IMAGE_DECODE_EXIF_UNSUPPORT;
            }
        }
    }

    return SUCCESS;
}

uint32_t ImageSource::ModifyImagePropertyBlob(const std::vector<MetadataValue> &properties)
{
    std::lock_guard<std::recursive_mutex> guard(decodingMutex_);
    exifUnsupportKeys_.clear();
    uint32_t ret = CreatExifMetadataByImageSource(true);
    bool cond = (ret != SUCCESS);
    CHECK_DEBUG_RETURN_RET_LOG(cond, ret, "Failed to create Exif metadata "
                           "when attempting to modify property.");
    for (auto property : properties) {
        if (!exifMetadata_->SetBlobValue(property)) {
            exifUnsupportKeys_.emplace(property.key);
            IMAGE_LOGE("%{public}s unsupported key: %{public}s", __func__, property.key.c_str());
        }
    }
    return SUCCESS;
}

uint32_t ImageSource::ModifyImageProperty(std::shared_ptr<MetadataAccessor> metadataAccessor,
    const std::string &key, const std::string &value)
{
    return ModifyImageProperties(metadataAccessor, {{key, value}}, false);
}

uint32_t ImageSource::ModifyImageProperties(std::shared_ptr<MetadataAccessor> metadataAccessor,
    const vector<pair<string, string>> &properties, bool isEnhanced)
{
    // Rewrites the source file and replaces sourceStreamPtr_/mainDecoder_ through Reset(); concurrent
    // metadata/decode readers hold this same lock.
    std::lock_guard<std::recursive_mutex> guard(decodingMutex_);
    if (srcFd_ != -1) {
        size_t fileSize = 0;
        if (!ImageUtils::GetFileSize(srcFd_, fileSize)) {
            IMAGE_LOGE("ModifyImageProperty accessor start get file size failed.");
        } else {
            IMAGE_LOGI("ModifyImageProperty accessor start fd file size:%{public}llu",
                static_cast<unsigned long long>(fileSize));
        }
    }
    uint32_t ret = ModifyImageProperties(properties, isEnhanced);
    bool cond = (ret != SUCCESS);
    CHECK_ERROR_RETURN_RET_LOG(cond, ret, "Failed to create ExifMetadata.");

    cond = metadataAccessor == nullptr;
    ret = ERR_IMAGE_SOURCE_DATA;
    CHECK_ERROR_RETURN_RET_LOG(cond, ret,
                               "Failed to create image accessor when attempting to modify image property.");

    if (srcFd_ != -1) {
        size_t fileSize = 0;
        if (!ImageUtils::GetFileSize(srcFd_, fileSize)) {
            IMAGE_LOGE("ModifyImageProperty accessor end get file size failed.");
        } else {
            IMAGE_LOGI("ModifyImageProperty accessor end fd file size:%{public}llu",
                static_cast<unsigned long long>(fileSize));
        }
    }
    metadataAccessor->Set(exifMetadata_);
    IMAGE_LOGD("ModifyImageProperty accesssor modify start");
    ret = metadataAccessor->Write();
    IMAGE_LOGD("ModifyImageProperty accesssor modify end");
    if (!srcFilePath_.empty() && ret == SUCCESS) {
        RefreshImageSourceByPathName();
        Reset();
    }

    if (srcFd_ != -1 && ret == SUCCESS) {
        RefreshImageSourceByFd();
        Reset();
    }

    if (!exifUnsupportKeys_.empty() && isEnhanced) {
        return ERR_IMAGE_DECODE_EXIF_UNSUPPORT;
    }
    return ret;
}

uint32_t ImageSource::ModifyImagePropertyBlob(std::shared_ptr<MetadataAccessor> metadataAccessor,
    const vector<MetadataValue> &properties)
{
    std::lock_guard<std::recursive_mutex> guard(decodingMutex_);
    if (srcFd_ != -1) {
        size_t fileSize = 0;
        if (!ImageUtils::GetFileSize(srcFd_, fileSize)) {
            IMAGE_LOGE("ModifyImageProperty accessor start get file size failed.");
        } else {
            IMAGE_LOGI("ModifyImageProperty accessor start fd file size:%{public}llu",
                static_cast<unsigned long long>(fileSize));
        }
    }
    uint32_t ret = ModifyImagePropertyBlob(properties);
    bool cond = (ret != SUCCESS);
    CHECK_ERROR_RETURN_RET_LOG(cond, ret, "Failed to create ExifMetadata.");

    cond = metadataAccessor == nullptr;
    ret = ERR_IMAGE_SOURCE_DATA;
    CHECK_ERROR_RETURN_RET_LOG(cond, ret,
                               "Failed to create image accessor when attempting to modify image property.");

    if (srcFd_ != -1) {
        size_t fileSize = 0;
        if (!ImageUtils::GetFileSize(srcFd_, fileSize)) {
            IMAGE_LOGE("ModifyImageProperty accessor end get file size failed.");
        } else {
            IMAGE_LOGI("ModifyImageProperty accessor end fd file size:%{public}llu",
                static_cast<unsigned long long>(fileSize));
        }
    }
    metadataAccessor->Set(exifMetadata_);
    IMAGE_LOGD("ModifyImageProperty accesssor modify start");
    ret = metadataAccessor->Write();
    IMAGE_LOGD("ModifyImageProperty accesssor modify end");
    if (!srcFilePath_.empty() && ret == SUCCESS) {
        RefreshImageSourceByPathName();
        Reset();
    }

    if (srcFd_ != -1 && ret == SUCCESS) {
        RefreshImageSourceByFd();
        Reset();
    }

    if (!exifUnsupportKeys_.empty()) {
        return ERR_IMAGE_DECODE_EXIF_UNSUPPORT;
    }
    return ret;
}

uint32_t ImageSource::ModifyImageProperty(uint32_t index, const std::string &key, const std::string &value)
{
    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    return ModifyImageProperties({{key, value}}, false);
}

uint32_t ImageSource::ModifyImageProperties(uint32_t index, const vector<pair<string, string>> &properties,
    bool isEnhanced)
{
    if (srcFd_ != -1) {
        return ModifyImageProperties(index, properties, srcFd_, isEnhanced);
    }

    if (!srcFilePath_.empty()) {
        return ModifyImageProperties(index, properties, srcFilePath_, isEnhanced);
    }

    if (srcBuffer_ != nullptr && srcBufferSize_ != 0) {
        return ModifyImageProperties(index, properties, srcBuffer_, srcBufferSize_, isEnhanced);
    }
    return ERROR;
}

uint32_t ImageSource::WriteImageMetadataBlob(const vector<MetadataValue> &properties)
{
    if (srcFd_ != -1) {
        return ModifyImagePropertyBlob(properties, srcFd_);
    }

    if (!srcFilePath_.empty()) {
        return ModifyImagePropertyBlob(properties, srcFilePath_);
    }

    if (srcBuffer_ != nullptr && srcBufferSize_ != 0) {
        return ModifyImagePropertyBlob(properties, srcBuffer_, srcBufferSize_);
    }
    return ERROR;
}

static bool IsValidContentIdentifier(const std::string &uuid)
{
    if (uuid.length() != CONTENT_IDENTIFIER_UUID_LEN) {
        return false;
    }
    if (uuid[UUID_DASH_INDEX_1] != '-' || uuid[UUID_DASH_INDEX_2] != '-' ||
        uuid[UUID_DASH_INDEX_3] != '-' || uuid[UUID_DASH_INDEX_4] != '-') {
        return false;
    }
    for (size_t i = 0; i < uuid.length(); i++) {
        if (i == UUID_DASH_INDEX_1 || i == UUID_DASH_INDEX_2 ||
            i == UUID_DASH_INDEX_3 || i == UUID_DASH_INDEX_4) {
            continue;
        }
        if (!isxdigit(static_cast<unsigned char>(uuid[i]))) {
            return false;
        }
    }
    return true;
}

static bool WriteAllToFd(int32_t dstFd, const uint8_t *data, size_t size)
{
    size_t done = 0;
    while (done < size) {
        size_t chunk = std::min(size - done, COPY_SOURCE_CHUNK_SIZE);
        ssize_t written = write(dstFd, data + done, chunk);
        if (written <= 0) {
            IMAGE_LOGE("write dst fd failed, errno: %{public}d", errno);
            return false;
        }
        done += static_cast<size_t>(written);
    }
    return true;
}

static uint32_t CopyFdContentToFd(int srcFd, int32_t dstFd)
{
    size_t size = 0;
    bool cond = !ImageUtils::GetFileSize(srcFd, size);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "failed to get source fd size.");

    std::vector<uint8_t> buffer(COPY_SOURCE_CHUNK_SIZE);
    cond = buffer.empty();
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "failed to alloc copy buffer.");

    size_t done = 0;
    while (done < size) {
        size_t chunk = std::min(size - done, COPY_SOURCE_CHUNK_SIZE);
        // pread leaves srcFd offset untouched, so the source stream state stays intact
        ssize_t rd = pread(srcFd, buffer.data(), chunk, static_cast<off_t>(done));
        if (rd == 0) {
            // size came from fstat; 0 here means the file shrank concurrently (or was truncated)
            IMAGE_LOGE("source file truncated or shrunk during copy, expect size: %{public}zu, offset: %{public}zu",
                size, done);
            return ERR_IMAGE_SOURCE_DATA;
        }
        if (rd < 0) {
            IMAGE_LOGE("read source fd failed, errno: %{public}d", errno);
            return ERR_IMAGE_SOURCE_DATA;
        }
        if (!WriteAllToFd(dstFd, buffer.data(), static_cast<size_t>(rd))) {
            return ERR_IMAGE_SOURCE_DATA;
        }
        done += static_cast<size_t>(rd);
    }
    // drop stale bytes a pre-existing destination file may hold beyond the copy so output is byte-exact
    if (ftruncate(dstFd, static_cast<off_t>(size)) != 0) {
        IMAGE_LOGE("truncate dst fd after copy failed, errno: %{public}d", errno);
        return ERR_IMAGE_SOURCE_DATA;
    }
    return SUCCESS;
}

uint32_t ImageSource::ModifyContentIdentifier(const std::string &uuid, std::string &effectiveUuid,
    int32_t dstFd)
{
    ImageDataStatistics imageDataStatistics("[ImageSource]ModifyContentIdentifier.");
    effectiveUuid.clear();
    bool cond = (!IsValidContentIdentifier(uuid));
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "content identifier is not a valid uuid.");
    cond = (dstFd < 0);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "dst fd invalid: %{public}d", dstFd);

    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    ImageInfo info;
    uint32_t ret = GetImageInfo(info);
    cond = (ret != SUCCESS);
    CHECK_ERROR_RETURN_RET_LOG(cond, ret, "get image info failed when modifying content identifier.");
    cond = !(info.encodedFormat == IMAGE_JPEG_FORMAT || info.encodedFormat == IMAGE_HEIF_FORMAT ||
        info.encodedFormat == IMAGE_HEIC_FORMAT);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_MISMATCHED_FORMAT,
        "Only heif/heic and jpeg images support content identifier, format: %{public}s.", info.encodedFormat.c_str());

    ret = CreatExifMetadataByImageSource(true);
    cond = (ret != SUCCESS);
    CHECK_ERROR_RETURN_RET_LOG(cond, ret, "Failed to create ExifMetadata for content identifier.");

    cond = (exifMetadata_ == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "exifMetadata_ is null.");

    // the source is never modified: the complete image is copied to dst first and, when needed,
    // the identifier is written into that copy only
    ret = CopySourceToFd(dstFd);
    cond = (ret != SUCCESS);
    CHECK_ERROR_RETURN_RET_LOG(cond, ret, "failed to copy source to dst fd.");

    std::string existingId;
    if (exifMetadata_->GetContentIdentifier(existingId) && !existingId.empty()) {
        IMAGE_LOGI("ContentIdentifier already exists, keep and return it.");
        effectiveUuid = existingId;
        return SUCCESS;
    }

    if (!exifMetadata_->SetContentIdentifier(uuid)) {
        IMAGE_LOGE("Failed to set content identifier.");
        return ERR_IMAGE_DECODE_EXIF_UNSUPPORT;
    }

    ret = WriteExifMetadataToFd(dstFd);
    cond = (ret != SUCCESS);
    CHECK_ERROR_RETURN_RET_LOG(cond, ret, "write content identifier to dst fd failed.");
    effectiveUuid = uuid;
    return SUCCESS;
}

uint32_t ImageSource::CopySourceToFd(int32_t dstFd)
{
    // the caller may hand us an fd at any offset; the output always starts from head
    bool cond = (lseek(dstFd, 0, SEEK_SET) == static_cast<off_t>(-1));
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "failed to seek dst fd to head.");

    if (srcFd_ != -1) {
        return CopyFdContentToFd(srcFd_, dstFd);
    }

    if (srcBuffer_ != nullptr && srcBufferSize_ != 0) {
        cond = !WriteAllToFd(dstFd, srcBuffer_, srcBufferSize_);
        CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "failed to copy buffer source to dst fd.");
        // drop stale bytes a pre-existing destination file may hold beyond the copy so output is byte-exact
        cond = (ftruncate(dstFd, static_cast<off_t>(srcBufferSize_)) != 0);
        CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "failed to truncate dst fd after copy.");
        return SUCCESS;
    }

    if (!srcFilePath_.empty()) {
        int srcFd = open(srcFilePath_.c_str(), O_RDONLY | O_CLOEXEC);
        cond = (srcFd < 0);
        CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "failed to open source path: %{public}s.",
            srcFilePath_.c_str());
#if !defined(CROSS_PLATFORM)
        fdsan_exchange_owner_tag(srcFd, 0, IMAGESOURCE_FDSAN_TAG);
#endif
        uint32_t ret = CopyFdContentToFd(srcFd, dstFd);
#if !defined(CROSS_PLATFORM)
        fdsan_close_with_tag(srcFd, IMAGESOURCE_FDSAN_TAG);
#else
        close(srcFd);
#endif
        return ret;
    }
    return ERROR;
}

uint32_t ImageSource::WriteExifMetadataToFd(int32_t dstFd)
{
    auto metadataAccessor = MetadataAccessorFactory::Create(dstFd);
    bool cond = (metadataAccessor == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA,
        "Failed to create image accessor on dst fd when writing exif metadata.");

    metadataAccessor->Set(exifMetadata_);
    uint32_t ret = metadataAccessor->Write();
    if (ret != SUCCESS) {
        IMAGE_LOGE("write exif metadata to dst fd failed, ret: %{public}u", ret);
        // best-effort cleanup: leave the partial output empty rather than a corrupted image
        if (ftruncate(dstFd, 0) != 0) {
            IMAGE_LOGE("truncate dst fd after write failure failed, errno: %{public}d", errno);
        }
    }
    return ret;
}

uint32_t ImageSource::ModifyImagePropertyEx(uint32_t index, const std::string &key, const std::string &value)
{
    return ModifyImageProperties(index, {{key, value}}, false);
}

uint32_t ImageSource::ModifyImagePropertiesEx(uint32_t index, const vector<pair<string, string>> &properties)
{
    return ModifyImageProperties(index, properties, true);
}

std::set<std::string> ImageSource::GetModifyExifUnsupportedKeys()
{
    return exifUnsupportKeys_;
}

uint32_t ImageSource::ModifyImageProperties(uint32_t index, const vector<pair<string, string>> &properties,
    const std::string &path, bool isEnhanced)
{
    ImageDataStatistics imageDataStatistics("[ImageSource]ModifyImageProperties by path.");

#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    std::error_code ec;
    bool cond = (!std::filesystem::exists(path, ec));
    CHECK_ERROR_RETURN_RET_LOG(cond,
                               ERR_IMAGE_SOURCE_DATA,
                               "File not exists, error: %{public}d, message: %{public}s",
                               ec.value(), ec.message().c_str());
#endif

    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    auto metadataAccessor = MetadataAccessorFactory::Create(path);
    return ModifyImageProperties(metadataAccessor, properties, isEnhanced);
}

uint32_t ImageSource::ModifyImagePropertyBlob(const vector<MetadataValue> &properties,
    const std::string &path)
{
    ImageDataStatistics imageDataStatistics("[ImageSource]ModifyImagePropertyBlob by path.");

#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    std::error_code ec;
    bool cond = (!std::filesystem::exists(path, ec));
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "File not exists, error: %{public}d, message: %{public}s",
        ec.value(), ec.message().c_str());
#endif
    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    auto metadataAccessor = MetadataAccessorFactory::Create(path);
    CHECK_ERROR_RETURN_RET_LOG(metadataAccessor == nullptr, ERR_IMAGE_SOURCE_DATA,
        "Failed to create image accessor when attempting to modify image property blob by path.");
    return ModifyImagePropertyBlob(metadataAccessor, properties);
}

uint32_t ImageSource::ModifyImageProperty(uint32_t index, const std::string &key, const std::string &value,
    const std::string &path)
{
    return ModifyImageProperties(index, {{key, value}}, path, false);
}

uint32_t ImageSource::ModifyImageProperties(uint32_t index, const vector<pair<string, string>> &properties,
    const int fd, bool isEnhanced)
{
    ImageDataStatistics imageDataStatistics("[ImageSource]ModifyImageProperties by fd.");
    bool cond = (fd <= STDERR_FILENO);
    CHECK_DEBUG_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "Invalid file descriptor.");

    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    size_t fileSize = 0;
    if (!ImageUtils::GetFileSize(fd, fileSize)) {
        IMAGE_LOGE("ModifyImageProperties get file size failed.");
    }
    IMAGE_LOGI("ModifyImageProperties accesssor create start, fd file size:%{public}llu",
        static_cast<unsigned long long>(fileSize));
    auto metadataAccessor = MetadataAccessorFactory::Create(fd);
    IMAGE_LOGI("ModifyImageProperties accesssor create end");

    auto ret = ModifyImageProperties(metadataAccessor, properties, isEnhanced);
    return ret;
}

uint32_t ImageSource::ModifyImagePropertyBlob(const vector<MetadataValue> &properties, const int fd)
{
    ImageDataStatistics imageDataStatistics("[ImageSource]ModifyImagePropertyBlob by fd.");
    bool cond = (fd <= STDERR_FILENO);
    CHECK_DEBUG_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "Invalid file descriptor.");

    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    size_t fileSize = 0;
    if (!ImageUtils::GetFileSize(fd, fileSize)) {
        IMAGE_LOGE("ModifyImagePropertyBlob get file size failed.");
    }
    IMAGE_LOGI("ModifyImagePropertyBlob accesssor create start, fd file size:%{public}llu",
        static_cast<unsigned long long>(fileSize));
    auto metadataAccessor = MetadataAccessorFactory::Create(fd);
    IMAGE_LOGI("ModifyImagePropertyBlob accesssor create end");

    auto ret = ModifyImagePropertyBlob(metadataAccessor, properties);
    return ret;
}

uint32_t ImageSource::ModifyImageProperty(uint32_t index, const std::string &key, const std::string &value,
    const int fd)
{
    return ModifyImageProperties(index, {{key, value}}, fd, false);
}

uint32_t ImageSource::ModifyImageProperties(uint32_t index, const vector<pair<string, string>> &properties,
    uint8_t *data, uint32_t size, bool isEnhanced)
{
    return ERR_MEDIA_WRITE_PARCEL_FAIL;
}

uint32_t ImageSource::ModifyImagePropertyBlob(const vector<MetadataValue> &properties,
    uint8_t *data, uint32_t size)
{
    return ERR_MEDIA_WRITE_PARCEL_FAIL;
}

uint32_t ImageSource::ModifyImageProperty(uint32_t index, const std::string &key, const std::string &value,
    uint8_t *data, uint32_t size)
{
    return ModifyImageProperties(index, {{key, value}}, data, size, false);
}

bool ImageSource::PrereadSourceStream()
{
    uint8_t* prereadBuffer = new (std::nothrow) uint8_t[IMAGE_HEADER_SIZE];
    if (prereadBuffer == nullptr) {
        return false;
    }
    uint32_t prereadSize = 0;
    uint32_t savedPosition = sourceStreamPtr_->Tell();
    sourceStreamPtr_->Seek(0);
    bool retRead = sourceStreamPtr_->Read(IMAGE_HEADER_SIZE, prereadBuffer,
                                          IMAGE_HEADER_SIZE, prereadSize);
    sourceStreamPtr_->Seek(savedPosition);
    if (!retRead) {
        IMAGE_LOGE("Preread source stream failed.");
        delete[] prereadBuffer; // Don't forget to delete tmpBuffer if read failed
        return false;
    }
    delete[] prereadBuffer;
    return true;
}

uint32_t ImageSource::CreatExifMetadataByImageSource(bool addFlag)
{
    // Single choke point for filling exifMetadata_ from the source stream: some callers run on NAPI
    // worker threads without taking the decode lock, and both the member and the stream are replaced
    // by ModifyImageProperties()/RefreshImageSourceBy*().
    std::lock_guard<std::recursive_mutex> guard(decodingMutex_);
    IMAGE_LOGD("CreatExifMetadataByImageSource");
    bool cond = (exifMetadata_ != nullptr);
    CHECK_DEBUG_RETURN_RET_LOG(cond, SUCCESS, "exifMetadata_ exist return SUCCESS");
    cond = (sourceStreamPtr_ == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "sourceStreamPtr_ not exist return ERR");

    IMAGE_LOGD("sourceStreamPtr create metadataAccessor");
    CHECK_ERROR_RETURN_RET(!PrereadSourceStream(), ERR_IMAGE_SOURCE_DATA);
    uint32_t bufferSize = sourceStreamPtr_->GetStreamSize();
    auto bufferPtr = sourceStreamPtr_->GetDataPtr();
    if (bufferPtr != nullptr) {
        uint32_t ret = CreateExifMetadata(bufferPtr, bufferSize, addFlag, true);
        if (ret != ERR_MEDIA_MMAP_FILE_CHANGED) {
            return ret;
        }
    }

    cond = (bufferSize == 0);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA,
        "Invalid buffer size. It's zero. Please check the buffer size.");
    cond = (bufferSize > MAX_SOURCE_SIZE);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA,
        "Invalid buffer size. It's too big. Please check the buffer size.");
    uint32_t error = SUCCESS;
    auto tmpBuffer = ReadSourceBuffer(bufferSize, error);
    cond = (tmpBuffer == nullptr);
    CHECK_ERROR_RETURN_RET(cond, error);
    uint32_t result = CreateExifMetadata(tmpBuffer, bufferSize, addFlag);
    if (result == ERR_MEDIA_MMAP_FILE_CHANGED) {
        result = ERR_IMAGE_SOURCE_DATA;
    }
    delete[] tmpBuffer; // Don't forget to delete tmpBuffer after using it
    return result;
}

uint32_t ImageSource::CreateExifMetadata(uint8_t *buffer, const uint32_t size, bool addFlag, bool hasOriginalFd)
{
    uint32_t error = SUCCESS;
    DataInfo dataInfo {buffer, size};
    std::shared_ptr<MetadataAccessor> metadataAccessor;
    if (hasOriginalFd) {
        metadataAccessor = MetadataAccessorFactory::Create(dataInfo, error, BufferMetadataStream::Fix,
                                                           sourceStreamPtr_->GetOriginalFd(),
                                                           sourceStreamPtr_->GetOriginalPath());
    } else {
        metadataAccessor = MetadataAccessorFactory::Create(dataInfo, error, BufferMetadataStream::Fix);
    }

    if (metadataAccessor == nullptr) {
        IMAGE_LOGD("metadataAccessor nullptr return ERR");
        return error == ERR_MEDIA_MMAP_FILE_CHANGED ? error : ERR_IMAGE_SOURCE_DATA;
    }

    uint32_t ret = metadataAccessor->Read();
    if (ret != SUCCESS && !addFlag) {
        IMAGE_LOGD("get metadataAccessor ret %{public}d", ret);
        return metadataAccessor->IsFileSizeChanged() ? ERR_MEDIA_MMAP_FILE_CHANGED : ERR_IMAGE_DECODE_EXIF_UNSUPPORT;
    }

    if (metadataAccessor->Get() == nullptr) {
        if (!metadataAccessor->Create()) {
            IMAGE_LOGD("metadataAccessor create failed.");
            return ERR_IMAGE_SOURCE_DATA;
        }
    }

    exifMetadata_ = metadataAccessor->Get();
    return SUCCESS;
}

uint32_t ImageSource::GetRawPreviewOrientation(std::string &value)
{
    value.clear();
#if defined(CROSS_PLATFORM) || defined(_WIN32) || defined(_APPLE)
    IMAGE_LOGE("%{public}s is not supported on the current platform.", __func__);
    return ERR_IMAGE_DECODE_EXIF_UNSUPPORT;
#else
    // decodingMutex_ covers sourceStreamPtr_ because the preview parse below reads the stream
    // buffer (mmap buffer included) in place, so the stream must not be replaced concurrently.
    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    bool cond = sourceStreamPtr_ == nullptr || sourceInfo_.state == SourceInfoState::SOURCE_INCOMPLETE ||
        (IsIncrementalSource() && !isIncrementalCompleted_);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_DECODE_EXIF_UNSUPPORT,
        "Fail to read raw preview orientation, source is not readable.");

    uint8_t *bufferPtr = nullptr;
    size_t streamSize = 0;
    int originalFd = SOURCE_STREAM_INVALID_FD;
    std::string originalPath = SOURCE_STREAM_INVALID_PATH;
    std::unique_ptr<uint8_t[]> tmpGuard;
    {
        // fileMutex_ is shared with the plugin stream readers, so it only covers the blocking
        // Seek/Read phase. The metadata parse runs after it is released.
        std::unique_lock<std::mutex> guardFile(fileMutex_);
        cond = !PrereadSourceStream();
        CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "Preread raw source stream failed.");
        streamSize = sourceStreamPtr_->GetStreamSize();
        cond = streamSize == 0 || streamSize > MAX_SOURCE_SIZE;
        CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA,
            "Invalid raw source size:%{public}zu.", streamSize);
        bufferPtr = sourceStreamPtr_->GetDataPtr();
        if (bufferPtr == nullptr) {
            uint32_t errorCode = SUCCESS;
            uint8_t *tmpBuffer = ReadSourceBuffer(static_cast<uint32_t>(streamSize), errorCode);
            CHECK_ERROR_RETURN_RET_LOG(tmpBuffer == nullptr, errorCode, "Read raw source buffer failed.");
            tmpGuard.reset(tmpBuffer);
            bufferPtr = tmpBuffer;
        }
        originalFd = sourceStreamPtr_->GetOriginalFd();
        originalPath = sourceStreamPtr_->GetOriginalPath();
    }

    DataInfo dataInfo { bufferPtr, static_cast<uint32_t>(streamSize) };
    uint32_t ret = MetadataAccessorFactory::GetRawPreviewOrientation(dataInfo, value, originalFd, originalPath);
    if (ret != SUCCESS) {
        IMAGE_LOGE("Get raw preview orientation failed, ret:%{public}u.", ret);
    }
    return ret;
#endif
}

uint32_t ImageSource::GetImagePropertyCommon(uint32_t index, const std::string &key, std::string &value,
    std::string *errMsg)
{
    bool cond = (isExifReadFailed_ && exifMetadata_ == nullptr);
    CHECK_ERROR_RETURN_RET(cond, exifReadStatus_);
    uint32_t ret = CreatExifMetadataByImageSource();
    if (ret != SUCCESS) {
        if (key.substr(0, KEY_SIZE) == "Hw") {
            value = DEFAULT_EXIF_VALUE;
            return SUCCESS;
        }
        IMAGE_LOGD("Failed to create Exif metadata "
            "when attempting to get property.");
        isExifReadFailed_ = true;
        exifReadStatus_ = ret;
        return ret;
    }

    return exifMetadata_->GetValue(key, value, errMsg);
}

uint32_t ImageSource::GetImagePropertyCommonByType(const std::string &key, MetadataValue &value)
{
    CHECK_ERROR_RETURN_RET(isExifReadFailed_ && exifMetadata_ == nullptr, exifReadStatus_);
    uint32_t ret = CreatExifMetadataByImageSource();
    if (ret != SUCCESS) {
        IMAGE_LOGD("Failed to create Exif metadata, when attempting to get property.");
        isExifReadFailed_ = true;
        exifReadStatus_ = ret;
        return ret;
    }
    CHECK_ERROR_RETURN_RET(exifMetadata_ == nullptr, exifReadStatus_);
    return exifMetadata_->GetValueByType(key, value);
}

void ImageSource::GetFragmentPropertiesWithType(std::vector<MetadataValue> &result)
{
    for (const std::string& key : ImageKvMetadata::GetFragmentMetadataKeys()) {
        MetadataValue value{key, PropertyValueType::INT};
        GetFragmentProperty(key, value);
        result.push_back(value);
    }
}

void ImageSource::GetWebpPropertiesWithType(uint32_t index, std::vector<MetadataValue> &result)
{
    for (const std::string& key : ImageKvMetadata::GetWebPMetadataKeys()) {
        MetadataValue value;
        uint32_t ret = GetWebPProperty(index, key, value);
        if (ret == SUCCESS) {
            result.push_back(value);
        }
    }
}

void ImageSource::GetAvisPropertiesWithType(uint32_t index, std::vector<MetadataValue> &result)
{
    for (const std::string& key : ImageKvMetadata::GetAvisMetadataKeys()) {
        MetadataValue value;
        uint32_t ret = GetAvisProperty(index, key, value);
        if (ret == SUCCESS) {
            result.push_back(value);
        }
    }
}

void ImageSource::AppendGifPropertiesWithType(std::vector<MetadataValue> &result, uint32_t &index)
{
    for (const auto& [key, type] : ExifMetadata::GetGifMetadataMap()) {
        MetadataValue entry;
        entry.key = key;
        entry.type = type;
        entry.intArrayValue.clear();

        uint32_t gifRet = GetGifProperty(index, key, entry);
        if (gifRet == SUCCESS) {
            result.push_back(std::move(entry));
        }
    }
}

bool ImageSource::TryGetAllGifPropertiesWithType(uint32_t index, std::vector<MetadataValue> &result)
{
    ImageInfo gifInfo;
    CHECK_ERROR_RETURN_RET(GetImageInfo(gifInfo) != SUCCESS || gifInfo.encodedFormat != IMAGE_GIF_FORMAT, false);
    uint32_t gifIndex = index;
    AppendGifPropertiesWithType(result, gifIndex);
    return true;
}

void ImageSource::AppendTiffPropertiesForGetAll(std::vector<MetadataValue> &result)
{
#if defined(SUPPORT_LIBTIFF)
    CHECK_ERROR_RETURN(!IsEncodedFormat(IMAGE_TIFF_FORMAT));
    bool isTiffMetadata = exifMetadata_ != nullptr &&
        exifMetadata_->GetExifMetadataType() == MetadataType::TIFF;
    CHECK_ERROR_RETURN_LOG(!isTiffMetadata,
        "exifMetadata_ is not TiffExifMetadata, skip tiff properties");
    std::shared_ptr<TiffExifMetadata> tiffMetadata = std::static_pointer_cast<TiffExifMetadata>(exifMetadata_);
    tiffMetadata->GetAllTiffProperties(result);
    IMAGE_LOGD("Retrieved %{public}lu TIFF metadata properties", static_cast<unsigned long>(result.size()));
#endif
}

void ImageSource::GetHeifsPropertiesWithType(uint32_t index, std::vector<MetadataValue> &result)
{
    for (const std::string& key : ImageKvMetadata::GetHeifsMetadataKeys()) {
        PropertyValueType type = PropertyValueType::INT;
        MetadataValue value{key, type};
        if (GetHeifsProperty(index, key, value) == SUCCESS) {
            result.push_back(value);
        }
    }
}

void ImageSource::GetJfifMetadataPropertiesWithType(std::vector<MetadataValue> &result)
{
    for (const std::string& key : ImageKvMetadata::GetJfifMetadataKeys()) {
        PropertyValueType type = (key == JFIF_METADATA_KEY_VERSION) ?
            PropertyValueType::INT_ARRAY : PropertyValueType::INT;
        if (key == JFIF_METADATA_KEY_MAJOR_VERSION || key == JFIF_METADATA_KEY_MINOR_VERSION) {
            continue;
        }
        MetadataValue value{key, type};
        if (GetJfifProperty(key, value) == SUCCESS) {
            result.push_back(value);
        }
    }
}

void ImageSource::GetPngPropertiesWithType(std::vector<MetadataValue> &result)
{
    for (const std::string& key : ImageKvMetadata::GetPngMetadataKeys()) {
        MetadataValue value{key};
        if (GetPngProperty(key, value) == SUCCESS) {
            result.push_back(value);
        }
    }
}

bool ImageSource::TryGetAllDngPropertiesWithType(std::vector<MetadataValue> &result)
{
#if !defined(CROSS_PLATFORM)
    bool isDngMetadata = exifMetadata_ != nullptr &&
        exifMetadata_->GetExifMetadataType() == MetadataType::DNG;
    if (IsDngImage() && isDngMetadata) {
        std::shared_ptr<DngExifMetadata> dngMetadata = std::static_pointer_cast<DngExifMetadata>(exifMetadata_);
        if (dngMetadata != nullptr) {
            result = dngMetadata->GetAllDngProperties();
            IMAGE_LOGD("Retrieved %{public}lu DNG metadata properties", static_cast<unsigned long>(result.size()));
            return true;
        }
    }
#endif
    return false;
}

std::vector<MetadataValue> ImageSource::GetAllPropertiesWithType(uint32_t index)
{
    std::vector<MetadataValue> result;
    if (TryGetAllGifPropertiesWithType(index, result)) {
        return result;
    }
    if (IsAvisImage()) {
        GetAvisPropertiesWithType(index, result);
    }
#if !defined(CROSS_PLATFORM)
    if (IsWebPImage()) {
        GetWebpPropertiesWithType(index, result);
    }
    if (IsEncodedFormat(IMAGE_PNG_FORMAT)) {
        GetPngPropertiesWithType(result);
    }
    if (IsEncodedFormat(IMAGE_HEIFS_FORMAT)) {
        GetHeifsPropertiesWithType(index, result);
    }
#endif
    CHECK_ERROR_RETURN_RET_LOG(!exifMetadata_ && isExifReadFailed_, result, "Exif metadata not initialized");
    CHECK_ERROR_RETURN_RET_LOG(CreatExifMetadataByImageSource() != SUCCESS, result, "Metadata creation failed");
#if !defined(CROSS_PLATFORM)
    if (TryGetAllDngPropertiesWithType(result)) {
        return result;
    }
#endif
    AppendTiffPropertiesForGetAll(result);
    auto processMap = [&](const std::map<std::string, PropertyValueType>& metadataMap) {
        for (const auto& [key, type] : metadataMap) {
            MetadataValue entry;
            if (exifMetadata_->GetValueByType(key, entry) != SUCCESS) {
                IMAGE_LOGW("Failed to get property: %{public}s", key.c_str());
                continue;
            }
            entry.key = key;
            entry.type = ExifMetadata::GetPropertyValueType(key);
            if (entry.key.empty()) {
                entry.key = key;
                IMAGE_LOGW("Recovered empty key for: %{public}s", key.c_str());
            }
            result.push_back(std::move(entry));
        }
    };

    processMap(ExifMetadata::GetExifMetadataMap());
    processMap(ExifMetadata::GetHwMetadataMap());

    GetFragmentPropertiesWithType(result);
    GetJfifMetadataPropertiesWithType(result);
    IMAGE_LOGD("Retrieved %{public}zu metadata properties", result.size());
    return result;
}

uint32_t ImageSource::RemoveAllProperties()
{
    CHECK_ERROR_RETURN_RET_LOG(!exifMetadata_ && isExifReadFailed_, ERR_IMAGE_DECODE_EXIF_UNSUPPORT,
        "Exif metadata not initialized");
    std::set<std::string> keys;
    const auto& exifMap = ExifMetadata::GetExifMetadataMap();
    for (const auto& [key, type] : exifMap) {
        keys.insert(key);
    }
    const auto& hwMap = ExifMetadata::GetHwMetadataMap();
    for (const auto& [key, type] : hwMap) {
        keys.insert(key);
    }
    
    return RemoveImageProperties(0, keys);
}

uint32_t ImageSource::GetImagePropertyInt(uint32_t index, const std::string &key, int32_t &value)
{
    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);

    bool cond = key.empty();
    CHECK_ERROR_RETURN_RET(cond, Media::ERR_IMAGE_DECODE_EXIF_UNSUPPORT);
    if (GIF_INT_PROPERTY_DECODER_KEYS.count(key) != 0) {
        IMAGE_LOGD("GetImagePropertyInt special key: %{public}s", key.c_str());
        CHECK_ERROR_RETURN_RET(mainDecoder_ == nullptr, ERR_IMAGE_SOURCE_DATA);
        uint32_t ret = mainDecoder_->GetImagePropertyInt(index, key, value);
        return ret;
    }
    std::string strValue;
    uint32_t ret = GetImagePropertyCommon(index, key, strValue);
    if (key == "Orientation") {
        if (ORIENTATION_INT_MAP.count(strValue) == 0) {
            IMAGE_LOGD("ORIENTATION_INT_MAP not find %{public}s", strValue.c_str());
            return ERR_IMAGE_SOURCE_DATA;
        }
        strValue = std::to_string(ORIENTATION_INT_MAP.at(strValue));
    }
    IMAGE_LOGD("convert string to int %{public}s", strValue.c_str());
    std::from_chars_result res = std::from_chars(strValue.data(), strValue.data() + strValue.size(), value);
    cond = (res.ec != std::errc());
    CHECK_DEBUG_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "convert string to int failed");

    return ret;
}

uint32_t ImageSource::GetImagePropertyString(uint32_t index, const std::string &key, std::string &value)
{
    return GetImagePropertyString(index, key, value, nullptr);
}

uint32_t ImageSource::GetImagePropertyString(uint32_t index, const std::string &key, std::string &value,
    std::string *errMsg)
{
    bool cond = key.empty();
    CHECK_ERROR_RETURN_RET(cond, Media::ERR_IMAGE_DECODE_EXIF_UNSUPPORT);
    uint32_t ret = SUCCESS;
    if (IMAGE_GIFLOOPCOUNT_TYPE.compare(key) == ZERO) {
        IMAGE_LOGD("GetImagePropertyString special key: %{public}s", key.c_str());
        (void)GetFrameCount(ret);
        if (ret != SUCCESS || mainDecoder_ == nullptr) {
            IMAGE_LOGE("[ImageSource]GetFrameCount get frame sum error.");
            return ret;
        } else {
            ret = mainDecoder_->GetImagePropertyString(index, key, value);
            if (ret != SUCCESS) {
                IMAGE_LOGE("[ImageSource]GetLoopCount get loop count issue. errorCode=%{public}u", ret);
                return ret;
            }
        }
        return ret;
    }

    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    std::unique_lock<std::mutex> guardFile(fileMutex_);
    return GetImagePropertyCommon(index, key, value, errMsg);
}

static uint32_t ParseUInt32Key(ImageMetadata::PropertyMapPtr propertiesPtr, std::string key, uint32_t &u32num)
{
    const auto& allProperties = *propertiesPtr;
    auto it = allProperties.find(key);
    bool cond = (it == allProperties.end());
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_PROPERTY_NOT_EXIST,
        "Get metadata failed: key '%{public}s' not found", key.c_str());
    if (!ImageUtils::StrToUint32(it->second, u32num)) {
        return ERR_IMAGE_SOURCE_DATA;
    }
    return SUCCESS;
}

static uint32_t FillGifUInt32Property(const ImageMetadata::PropertyMapPtr& propertiesPtr, const std::string& key,
    MetadataValue& value, bool applyZeroDelayFallback = false)
{
    uint32_t u32num = 0;
    uint32_t errorCode = ParseUInt32Key(propertiesPtr, key, u32num);
    CHECK_ERROR_RETURN_RET(errorCode != SUCCESS, errorCode);
    if (applyZeroDelayFallback && u32num < GIF_DEFAULT_DELAY_TIME_MS) {
        u32num = GIF_DEFAULT_DELAY_TIME_MS;
    }
    value.intArrayValue.emplace_back(u32num);
    return SUCCESS;
}

static uint32_t FillGifDecoderIntProperty(ImagePlugin::AbsImageDecoder* decoder, uint32_t index, const std::string& key,
    MetadataValue& value)
{
    CHECK_ERROR_RETURN_RET(decoder == nullptr, ERR_IMAGE_SOURCE_DATA);
    int32_t intVal = 0;
    uint32_t errorCode = decoder->GetImagePropertyInt(index, key, intVal);
    CHECK_ERROR_RETURN_RET(errorCode != SUCCESS, errorCode);
    value.intArrayValue.emplace_back(intVal);
    return SUCCESS;
}

uint32_t ImageSource::GetGifProperty(uint32_t index, const std::string &key, MetadataValue &value)
{
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    uint32_t errorCode = 0;
    std::shared_ptr<GifMetadata> gifMetadata = GetGifMetadata(index, errorCode);
    if (gifMetadata == nullptr) {
        IMAGE_LOGE("Get gif metadata failed");
        if (errorCode == ERR_IMAGE_SOURCE_DATA) {
            return ERR_IMAGE_SOURCE_DATA;
        }
        return ERROR;
    }
    ImageMetadata::PropertyMapPtr propertiesPtr = gifMetadata->GetAllProperties();
    bool cond = (!propertiesPtr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "Properties map pointer is null");
    if (IMAGE_GIF_DELAY_TIME.compare(key) == ZERO) {
        IMAGE_LOGD("GetImagePropertyInt special key: %{public}s", key.c_str());
        return FillGifUInt32Property(propertiesPtr, key, value, true);
    }

    if (IMAGE_GIF_DISPOSAL_TYPE.compare(key) == ZERO) {
        IMAGE_LOGD("GetImagePropertyInt special key: %{public}s", key.c_str());
        return FillGifUInt32Property(propertiesPtr, key, value);
    }
    if (GIF_CANVAS_PIXEL_WIDTH.compare(key) == ZERO || GIF_CANVAS_PIXEL_HEIGHT.compare(key) == ZERO ||
        GIF_HAS_GLOBAL_COLOR_MAP.compare(key) == ZERO || GIF_UNCLAMPED_DELAY_TIME.compare(key) == ZERO) {
        IMAGE_LOGD("GetImagePropertyInt special key: %{public}s", key.c_str());
        return FillGifDecoderIntProperty(mainDecoder_.get(), index, key, value);
    }
    if (key.compare(GIF_METADATA_KEY_LOOP_COUNT) == ZERO) {
        IMAGE_LOGD("GetGifProperty special key(loop count): %{public}s", key.c_str());
        uint32_t loopError = 0;
        int32_t loopCount = GetLoopCount(loopError);
        CHECK_ERROR_RETURN_RET(loopError != SUCCESS, loopError);
        value.intArrayValue.emplace_back(static_cast<int64_t>(loopCount));
        return SUCCESS;
    }
#endif
    return ERROR;
}

uint32_t ImageSource::GetWebPProperty(uint32_t index, const std::string &key, MetadataValue &value)
{
#if !defined(CROSS_PLATFORM)
    value.key = key;
    uint32_t errorCode = 0;
    std::shared_ptr<WebPMetadata> webpMetadata = GetWebPMetadata(index, errorCode);
    if (webpMetadata == nullptr || errorCode != SUCCESS) {
        IMAGE_LOGE("Get webp metadata failed");
        return ERR_IMAGE_SOURCE_DATA;
    }
    ImageMetadata::PropertyMapPtr propertiesPtr = webpMetadata->GetAllProperties();
    bool cond = (!propertiesPtr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "Properties map pointer is null");

    auto iter = ExifMetadata::GetWebPMetadataMap().find(key);
    if (iter != ExifMetadata::GetWebPMetadataMap().end() && iter->second == PropertyValueType::INT) {
        IMAGE_LOGD("GetImagePropertyInt special key: %{public}s", key.c_str());
        uint32_t u32num;
        errorCode = ParseUInt32Key(propertiesPtr, key, u32num);
        if (errorCode == SUCCESS) {
            value.type = PropertyValueType::INT;
            value.intArrayValue.emplace_back(u32num);
        }
        return errorCode;
    }
#endif
    return ERROR;
}

uint32_t ImageSource::GetPngProperty(const std::string &key, MetadataValue &value)
{
#if !defined(CROSS_PLATFORM)
    std::shared_ptr<PngMetadata> pngMetadata = nullptr;
    uint32_t errorCode = GetPngMetadata(pngMetadata);
    if (pngMetadata == nullptr || errorCode != SUCCESS) {
        IMAGE_LOGE("Get png metadata failed");
        return ERR_IMAGE_SOURCE_DATA;
    }
    ImageMetadata::PropertyMapPtr propertiesPtr = pngMetadata->GetAllProperties();
    bool cond = (!propertiesPtr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "Properties map pointer is null");
    return FillPngMetadataValue(key, propertiesPtr, value);
#endif
    return ERROR;
}

uint32_t ImageSource::FillPngMetadataValue(const std::string &key, const ImageMetadata::PropertyMapPtr &propertiesPtr,
    MetadataValue &value)
{
    auto it = propertiesPtr->find(key);
    bool cond = (it == propertiesPtr->end());
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_PROPERTY_NOT_EXIST,
        "Get metadata failed: key '%{public}s' not found", key.c_str());

    value.key = key;
    value.type = ExifMetadata::GetPropertyValueType(key);
    const std::string &strValue = it->second;

    if (value.type == PropertyValueType::INT) {
        uint32_t u32num;
        if (ImageUtils::StrToUint32(strValue, u32num)) {
            value.intArrayValue.emplace_back(u32num);
        }
    } else if (value.type == PropertyValueType::DOUBLE) {
        char* endPtr = nullptr;
        double dblValue = strtod(strValue.c_str(), &endPtr);
        if (endPtr != strValue.c_str() && *endPtr == '\0' && std::isfinite(dblValue)) {
            value.doubleArrayValue.emplace_back(dblValue);
        } else {
            IMAGE_LOGE("Failed to convert string to double: %{public}s", strValue.c_str());
        }
    } else if (value.type == PropertyValueType::STRING) {
        value.stringValue = strValue;
    } else if (value.type == PropertyValueType::DOUBLE_ARRAY) {
        size_t pos = 0;
        const size_t len = strValue.size();
        while (pos < len) {
            size_t commaPos = strValue.find(',', pos);
            commaPos = (commaPos == std::string::npos) ? len : commaPos;
            std::string str = strValue.substr(pos, commaPos - pos);
            char* endPtr = nullptr;
            double dblValue = strtod(str.c_str(), &endPtr);
            if (endPtr != str.c_str() && *endPtr == '\0' && std::isfinite(dblValue)) {
                value.doubleArrayValue.emplace_back(dblValue);
            } else {
                IMAGE_LOGE("Failed to convert string to double: %{public}s", str.c_str());
            }
            pos = commaPos + 1;
        }
    }
    return SUCCESS;
}

uint32_t ImageSource::GetFragmentProperty(const std::string &key, MetadataValue &value)
{
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    uint32_t errorCode = 0;
    std::shared_ptr<FragmentMetadata> fragmentMetadata = GetFragmentMetadata(errorCode);
    if (fragmentMetadata == nullptr) {
        IMAGE_LOGE("Get fragment metadata failed");
        if (errorCode == ERR_IMAGE_SOURCE_DATA) {
            return ERR_IMAGE_SOURCE_DATA;
        }
        return ERROR;
    }

    ImageMetadata::PropertyMapPtr propertiesPtr = fragmentMetadata->GetAllProperties();
    bool cond = (!propertiesPtr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "Properties map pointer is null");
    uint32_t u32num;
    errorCode = ParseUInt32Key(propertiesPtr, key, u32num);
    CHECK_ERROR_RETURN_RET(errorCode != SUCCESS, errorCode);
    value.intArrayValue.emplace_back(u32num);
    return SUCCESS;
#else
    return ERROR;
#endif
}

uint32_t ImageSource::GetJfifProperty(const std::string &key, MetadataValue &value)
{
    ImageInfo info;
    uint32_t ret = GetImageInfo(info);
    CHECK_ERROR_RETURN_RET(ret != SUCCESS || info.encodedFormat != IMAGE_JPEG_FORMAT ||
        mainDecoder_ == nullptr, ERR_IMAGE_SOURCE_DATA);

    if (key == JFIF_METADATA_KEY_VERSION) {
        int32_t majorVersion = 0;
        int32_t minorVersion = 0;
        std::string JFIF_METADATA_MAJOR_VERSION = JFIF_METADATA_KEY_MAJOR_VERSION;
        std::string JFIF_METADATA_MINOR_VERSION = JFIF_METADATA_KEY_MINOR_VERSION;
        uint32_t ret4Major = mainDecoder_->GetImagePropertyInt(0, JFIF_METADATA_MAJOR_VERSION, majorVersion);
        uint32_t ret4Minor = mainDecoder_->GetImagePropertyInt(0, JFIF_METADATA_MINOR_VERSION, minorVersion);
        if (ret4Major == SUCCESS && ret4Minor == SUCCESS) {
            value.intArrayValue.clear();
            value.intArrayValue.push_back(static_cast<int64_t>(majorVersion));
            value.intArrayValue.push_back(static_cast<int64_t>(minorVersion));
            ret = SUCCESS;
        } else {
            ret = (ret4Major != SUCCESS) ? ret4Major : ret4Minor;
        }
    } else {
        int32_t tempvalue;
        ret = mainDecoder_->GetImagePropertyInt(0, key, tempvalue);
        value.intArrayValue.assign({tempvalue});
    }
    CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ret,
        "[ImageSource]Get jfif property error. errorCode=%{public}u", ret);
    return ret;
}

uint32_t ImageSource::GetHeifsProperty(uint32_t index, const std::string &key, MetadataValue &value)
{
    uint32_t ret = SUCCESS;
    (void)GetFrameCount(ret);
    if (ret != SUCCESS || mainDecoder_ == nullptr) {
        IMAGE_LOGE("[ImageSource]GetFrameCount get frame sum error.");
        return ret;
    } else {
        int32_t tempValue = 0;
        ImageInfo info;
        GetImageInfo(info);
        if (info.encodedFormat != IMAGE_HEIFS_FORMAT) {
            IMAGE_LOGD("[%{public}s] unsupport format: %{public}s", __func__, info.encodedFormat.c_str());
            return ERR_IMAGE_SOURCE_DATA;
        }
        ret = mainDecoder_->GetImagePropertyInt(index, key, tempValue);
        value.intArrayValue.emplace_back(tempValue);
        CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ret,
            "[ImageSource]Get heifs %{public}s error. errorCode=%{public}u", key.c_str(), ret);
    }
    return ret;
}

uint32_t ImageSource::GetAvisProperty(uint32_t index, const std::string &key, MetadataValue &value)
{
    value.key = key;
    uint32_t errorCode = 0;
#if !defined(CROSS_PLATFORM)
    std::shared_ptr<AvisMetadata> avisMetadata = GetAvisMetadata(index, errorCode);
    if (avisMetadata == nullptr || errorCode != SUCCESS) {
        IMAGE_LOGE("Get avis metadata failed");
        return ERR_IMAGE_SOURCE_DATA;
    }
    ImageMetadata::PropertyMapPtr propertiesPtr = avisMetadata->GetAllProperties();
    bool cond = (!propertiesPtr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "Properties map pointer is null");

    auto iter = ExifMetadata::GetAvisMetadataMap().find(key);
    if (iter != ExifMetadata::GetAvisMetadataMap().end() && iter->second == PropertyValueType::INT) {
        uint32_t u32num = 0;
        errorCode = ParseUInt32Key(propertiesPtr, key, u32num);
        IMAGE_LOGI("%{public}s errorCode:%{public}d", __func__, errorCode);
        if (errorCode == SUCCESS) {
            value.type = PropertyValueType::INT;
            value.intArrayValue.emplace_back(u32num);
        }
        return errorCode;
    }
#endif
    return ERROR;
}

uint32_t ImageSource::GetImagePropertyByType(uint32_t index, const std::string &key, MetadataValue &value)
{
    CHECK_ERROR_RETURN_RET(key.empty(), Media::ERR_IMAGE_DECODE_EXIF_UNSUPPORT);
    uint32_t ret = SUCCESS;
    if (ImageKvMetadata::IsHeifsMetadataKey(key)) {
        return GetHeifsProperty(index, key, value);
    }
    if (ImageKvMetadata::IsGifMetadataKey(key)) {
        return GetGifProperty(index, key, value);
    }
    if (ImageKvMetadata::IsPngMetadataKey(key)) {
        return GetPngProperty(key, value);
    }
    if (ImageKvMetadata::IsFragmentMetadataKey(key)) {
        return GetFragmentProperty(key, value);
    }
    if (ImageKvMetadata::IsWebPMetadataKey(key)) {
        return GetWebPProperty(index, key, value);
    }
    if (ImageKvMetadata::IsJfifMetadataKey(key)) {
        return GetJfifProperty(key, value);
    }
    if (ImageKvMetadata::IsAvisMetadataKey(key)) {
        return GetAvisProperty(index, key, value);
    }
#if !defined(CROSS_PLATFORM)
    if (IsDngImage()) {
        return GetDngImagePropertyByDngSdk(key, value);
    }
    if (IsEncodedFormat(IMAGE_TIFF_FORMAT)) {
        return GetTiffImagePropertyByType(key, value);
    }
#endif

    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    std::unique_lock<std::mutex> guardFile(fileMutex_);
    return GetImagePropertyCommonByType(key, value);
}

uint32_t ImageSource::GetImagePropertyStringBySync(uint32_t index, const std::string &key, std::string &value)
{
    CHECK_ERROR_RETURN_RET(key.empty(), Media::ERR_IMAGE_DECODE_EXIF_UNSUPPORT);

    uint32_t ret = SUCCESS;
    if (IMAGE_GIFLOOPCOUNT_TYPE.compare(key) == ZERO) {
        IMAGE_LOGD("GetImagePropertyString special key: %{public}s", key.c_str());
        (void)GetFrameCount(ret);
        if (ret != SUCCESS || mainDecoder_ == nullptr) {
            IMAGE_LOGE("[ImageSource]GetFrameCount get frame sum error.");
            return ret;
        } else {
            ret = mainDecoder_->GetImagePropertyString(index, key, value);
            CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ret,
                "[ImageSource]GetLoopCount get loop count issue. errorCode=%{public}u", ret);
        }
        return ret;
    }

    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    std::unique_lock<std::mutex> guardFile(fileMutex_);
    bool cond = isExifReadFailed_ && exifMetadata_ == nullptr;
    CHECK_ERROR_RETURN_RET(cond, exifReadStatus_);
    ret = CreatExifMetadataByImageSource();
    if (ret != SUCCESS) {
        if (key.substr(0, KEY_SIZE) == "Hw") {
            value = DEFAULT_EXIF_VALUE;
            return SUCCESS;
        }
        IMAGE_LOGD("Failed to create Exif metadata "
            "when attempting to get property.");
        isExifReadFailed_ = true;
        exifReadStatus_ = ret;
        return ret;
    }

    cond = exifMetadata_->GetValue(key, value) != SUCCESS;
    CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_PROPERTY_NOT_EXIST);
    return SUCCESS;
}

const SourceInfo &ImageSource::GetSourceInfo(uint32_t &errorCode)
{
    std::lock_guard<std::recursive_mutex> guard(decodingMutex_);
    if (IsSpecialYUV()) {
        return sourceInfo_;
    }
    errorCode = DecodeSourceInfo(true);
    return sourceInfo_;
}

uint32_t ImageSource::SetSvgResourceLimitLevel(SVGResourceLimitLevel level)
{
    sourceOptions_.svgResourceLimitLevel = level;
    return SUCCESS;
}

SVGResourceLimitLevel ImageSource::GetSvgResourceLimitLevel()
{
    return sourceOptions_.svgResourceLimitLevel;
}

void ImageSource::RegisterListener(PeerListener *listener)
{
    bool cond = (listener == nullptr);
    CHECK_ERROR_RETURN(cond);
    std::lock_guard<std::mutex> guard(listenerMutex_);
    listeners_.insert(listener);
}

void ImageSource::UnRegisterListener(PeerListener *listener)
{
    bool cond = (listener == nullptr);
    CHECK_ERROR_RETURN(cond);
    std::lock_guard<std::mutex> guard(listenerMutex_);
    auto iter = listeners_.find(listener);
    if (iter != listeners_.end()) {
        listeners_.erase(iter);
    }
}

void ImageSource::AddDecodeListener(DecodeListener *listener)
{
    bool cond = (listener == nullptr);
    CHECK_ERROR_RETURN_LOG(cond, "AddDecodeListener listener null");
    std::lock_guard<std::mutex> guard(listenerMutex_);
    decodeListeners_.insert(listener);
}

void ImageSource::RemoveDecodeListener(DecodeListener *listener)
{
    if (listener == nullptr) {
        IMAGE_LOGE("Attempted to remove a null listener "
            "from decode listeners.");
        return;
    }
    std::lock_guard<std::mutex> guard(listenerMutex_);
    auto iter = decodeListeners_.find(listener);
    if (iter != decodeListeners_.end()) {
        decodeListeners_.erase(iter);
    }
}

ImageSource::~ImageSource() __attribute__((no_sanitize("cfi")))
{
    IMAGE_LOGD("ImageSource destructor enter");
    std::lock_guard<std::mutex> guard(listenerMutex_);
    for (const auto &listener : listeners_) {
        if (listener == nullptr) {
            IMAGE_LOGE("Attempted to destory a null listener "
                "from decode listeners.");
        } else {
            listener->OnPeerDestory();
        }
    }
    if (srcFd_ != -1) {
#if !defined(CROSS_PLATFORM)
        fdsan_close_with_tag(srcFd_, IMAGESOURCE_FDSAN_TAG);
#else
        close(srcFd_);
#endif
    }
}

bool ImageSource::IsStreamCompleted()
{
    std::lock_guard<std::recursive_mutex> guard(decodingMutex_);
    return sourceStreamPtr_->IsStreamCompleted();
}

bool ImageSource::ParseHdrType()
{
    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    uint32_t ret = SUCCESS;
    auto iter = GetValidImageStatus(0, ret);
    if (iter == imageStatusMap_.end()) {
        IMAGE_LOGE("[ImageSource] IsHdrImage, get valid image status fail, ret:%{public}u.", ret);
        return false;
    }
    if (InitMainDecoder() != SUCCESS) {
        IMAGE_LOGE("[ImageSource] IsHdrImage ,get decoder failed");
        return false;
    }
    sourceHdrType_ = mainDecoder_->CheckHdrType();
    return true;
}

bool ImageSource::IsHdrImage()
{
    if (sourceHdrType_ != ImageHdrType::UNKNOWN) {
        return sourceHdrType_ > ImageHdrType::SDR;
    }
    if (!ParseHdrType()) {
        return false;
    }
    return sourceHdrType_ > ImageHdrType::SDR;
}

bool ImageSource::IsSingleHdrImage(ImageHdrType type)
{
    return type == ImageHdrType::HDR_VIVID_SINGLE || type == ImageHdrType::HDR_ISO_SINGLE;
}

bool ImageSource::IsDualHdrImage(ImageHdrType type)
{
    return type == ImageHdrType::HDR_VIVID_DUAL || type == ImageHdrType::HDR_ISO_DUAL || type == ImageHdrType::HDR_CUVA
        || type == ImageHdrType::HDR_LOG_DUAL;
}

NATIVEEXPORT std::shared_ptr<ExifMetadata> ImageSource::GetExifMetadata()
{
    // exifMetadata_ is also written by SetExifMetadata() and by the modify entry points below, which
    // may run on other NAPI worker threads: keep the check-then-create on the same lock.
    std::lock_guard<std::recursive_mutex> guard(decodingMutex_);
    if (exifMetadata_ != nullptr) {
        return exifMetadata_;
    }

    if (SUCCESS != CreatExifMetadataByImageSource(false)) {
        return nullptr;
    }

    return exifMetadata_;
}

NATIVEEXPORT void ImageSource::SetExifMetadata(std::shared_ptr<ExifMetadata> &ptr)
{
    std::lock_guard<std::recursive_mutex> guard(decodingMutex_);
    exifMetadata_ = ptr;
}

uint32_t ImageSource::RemoveImageProperties(uint32_t index, const std::set<std::string> &keys)
{
    if (srcFd_ != -1) {
        return RemoveImageProperties(index, keys, srcFd_);
    }

    if (!srcFilePath_.empty()) {
        return RemoveImageProperties(index, keys, srcFilePath_);
    }

    if (srcBuffer_ != nullptr && srcBufferSize_ != 0) {
        return RemoveImageProperties(index, keys, srcBuffer_, srcBufferSize_);
    }
    return ERROR;
}

uint32_t ImageSource::RemoveImageProperties(uint32_t index, const std::set<std::string> &keys, const std::string &path)
{
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    if (!std::filesystem::exists(path)) {
        return ERR_IMAGE_SOURCE_DATA;
    }
#endif

    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    auto metadataAccessor = MetadataAccessorFactory::Create(path);
    return RemoveImageProperties(metadataAccessor, keys);
}

uint32_t ImageSource::RemoveImageProperties(uint32_t index, const std::set<std::string> &keys, const int fd)
{
    if (fd <= STDERR_FILENO) {
        return ERR_IMAGE_SOURCE_DATA;
    }

    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    auto metadataAccessor = MetadataAccessorFactory::Create(fd);
    return RemoveImageProperties(metadataAccessor, keys);
}

uint32_t ImageSource::RemoveImageProperties(uint32_t index, const std::set<std::string> &keys,
                                            uint8_t *data, uint32_t size)
{
    return ERR_MEDIA_WRITE_PARCEL_FAIL;
}

// ------------------------------- private method -------------------------------
ImageSource::ImageSource(unique_ptr<SourceStream> &&stream, const SourceOptions &opts)
    : sourceStreamPtr_(stream.release())
{
    sourceInfo_.baseDensity = opts.baseDensity;
    sourceOptions_.baseDensity = opts.baseDensity;
    sourceOptions_.pixelFormat = opts.pixelFormat;
    sourceOptions_.size.width = opts.size.width;
    sourceOptions_.size.height = opts.size.height;

    // use format hint in svg format for the performance purpose
    if (opts.formatHint == InnerFormat::SVG_FORMAT) {
        sourceInfo_.encodedFormat = opts.formatHint;
        sourceOptions_.formatHint = opts.formatHint;
    }
    sourceOptions_.svgResourceLimitLevel = opts.svgResourceLimitLevel;
    imageId_ = GetNowTimeMicroSeconds();
    sourceHdrType_ = ImageHdrType::UNKNOWN;
}

ImageSource::FormatAgentMap ImageSource::InitClass()
{
    vector<ClassInfo> classInfos;
    pluginServer_.PluginServerGetClassInfo<AbsImageFormatAgent>(AbsImageFormatAgent::SERVICE_DEFAULT, classInfos);
    set<string> formats;
    for (auto &info : classInfos) {
        auto &capabilities = info.capabilities;
        auto iter = capabilities.find(IMAGE_ENCODE_FORMAT);
        if (iter == capabilities.end()) {
            continue;
        }

        AttrData &attr = iter->second;
        string format;
        if (SUCCESS != attr.GetValue(format)) {
            IMAGE_LOGE("[ImageSource]attr data get format:[%{public}s] failed.", format.c_str());
            continue;
        }
        formats.insert(move(format));
    }

    FormatAgentMap tempAgentMap;
    AbsImageFormatAgent *formatAgent = nullptr;
    for (auto format : formats) {
        map<string, AttrData> capabilities = { { IMAGE_ENCODE_FORMAT, AttrData(format) } };
        formatAgent =
            pluginServer_.CreateObject<AbsImageFormatAgent>(AbsImageFormatAgent::SERVICE_DEFAULT, capabilities);
        if (formatAgent == nullptr) {
            continue;
        }
        tempAgentMap.insert(FormatAgentMap::value_type(std::move(format), formatAgent));
    }
    return tempAgentMap;
}

uint32_t ImageSource::CheckEncodedFormat(AbsImageFormatAgent &agent)
{
    uint32_t size = agent.GetHeaderSize();
    ImagePlugin::DataStreamBuffer outData;
    uint32_t res = GetData(outData, size);
    if (res != SUCCESS) {
        return res;
    }
    if (!agent.CheckFormat(outData.inputStreamBuffer, size)) {
        IMAGE_LOGD("[ImageSource]check mismatched format :%{public}s.", agent.GetFormatType().c_str());
        return ERR_IMAGE_MISMATCHED_FORMAT;
    }
    return SUCCESS;
}

uint32_t ImageSource::GetData(ImagePlugin::DataStreamBuffer &outData, size_t size) __attribute__((no_sanitize("cfi")))
{
    std::unique_lock<std::mutex> guard(fileMutex_);
    if (sourceStreamPtr_ == nullptr) {
        IMAGE_LOGE("[ImageSource]check image format, source stream is null.");
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    if (!sourceStreamPtr_->Peek(size, outData)) {
        IMAGE_LOGE("[ImageSource]stream peek the data fail, imageId %{public}" PRIu64 ", desiredSize:%{public}zu",
            imageId_, size);
        return ERR_IMAGE_SOURCE_DATA;
    }
    if (outData.inputStreamBuffer == nullptr || outData.dataSize < size) {
        IMAGE_LOGE("[ImageSource]the outData is incomplete.");
        return ERR_IMAGE_SOURCE_DATA_INCOMPLETE;
    }
    return SUCCESS;
}

uint32_t ImageSource::CheckFormatHint(const string &formatHint, FormatAgentMap::iterator &formatIter)
{
    uint32_t ret = ERROR;
    formatIter = formatAgentMap_.find(formatHint);
    if (formatIter == formatAgentMap_.end()) {
        IMAGE_LOGE("[ImageSource]check input format fail.");
        return ret;
    }
    AbsImageFormatAgent *agent = formatIter->second;
    ret = CheckEncodedFormat(*agent);
    if (ret != SUCCESS) {
        if (ret == ERR_IMAGE_SOURCE_DATA_INCOMPLETE) {
            IMAGE_LOGE("[ImageSource]image source incomplete.");
        }
        return ret;
    }
    return SUCCESS;
}

AbsImageDecoder *DoCreateDecoder(std::string codecFormat, PluginServer &pluginServer, InputDataStream &sourceData,
    uint32_t &errorCode) __attribute__((no_sanitize("cfi")))
{
    map<string, AttrData> capabilities = { { IMAGE_ENCODE_FORMAT, AttrData(codecFormat) } };
    for (const auto &capability : capabilities) {
        std::string x = "undefined";
        capability.second.GetValue(x);
        IMAGE_LOGD("[ImageSource] capabilities [%{public}s],[%{public}s]", capability.first.c_str(), x.c_str());
    }
    auto decoder = pluginServer.CreateObject<AbsImageDecoder>(AbsImageDecoder::SERVICE_DEFAULT, capabilities);
    if (decoder == nullptr) {
        IMAGE_LOGE("[ImageSource]failed to create decoder object.");
        errorCode = ERR_IMAGE_PLUGIN_CREATE_FAILED;
        return nullptr;
    }
    errorCode = SUCCESS;
    decoder->SetSource(sourceData);
    return decoder;
}

uint32_t ImageSource::GetFormatExtended(string &format) __attribute__((no_sanitize("cfi")))
{
    if (mainDecoder_ != nullptr) {
        format = sourceInfo_.encodedFormat;
        return SUCCESS;
    }

    bool cond = (sourceStreamPtr_ == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_MEDIA_NULL_POINTER, "Source stream pointer is null.");

    auto imageType = sourceStreamPtr_->Tell();
    uint32_t errorCode = ERR_IMAGE_DECODE_ABNORMAL;
    auto codec = DoCreateDecoder(InnerFormat::IMAGE_EXTENDED_CODEC, pluginServer_, *sourceStreamPtr_, errorCode);
    if (errorCode != SUCCESS || codec == nullptr) {
        IMAGE_LOGE("No extended decoder available.");
        return errorCode;
    }
    const static string EXT_ENCODED_FORMAT_KEY = "EncodedFormat";
    auto decoderPtr = unique_ptr<AbsImageDecoder>(codec);
    cond = (decoderPtr == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_MEDIA_NULL_POINTER, "Decoder pointer is null.");
    // Cross-platform builds retain the legacy incremental decoders.
#if defined(_WIN32) || defined(_APPLE) || defined(ANDROID_PLATFORM) || defined(IOS_PLATFORM)
    ProgDecodeContext context;
    if (IsIncrementalSource() &&
        decoderPtr->PromoteIncrementalDecode(UINT32_MAX, context) == ERR_IMAGE_DATA_UNSUPPORT) {
        return ERR_IMAGE_DATA_UNSUPPORT;
    }
#endif
    errorCode = decoderPtr->GetImagePropertyString(FIRST_FRAME, EXT_ENCODED_FORMAT_KEY, format);
    if (errorCode != SUCCESS) {
        if (decoderPtr->GetHeifParseErr() != 0) {
            heifParseErr_ = decoderPtr->GetHeifParseErr();
        }
        IMAGE_LOGD("Failed to get extended format. Error code: %{public}d.", errorCode);
        return ERR_IMAGE_DECODE_HEAD_ABNORMAL;
    }

    if (!ImageSystemProperties::GetSkiaEnabled()) {
        IMAGE_LOGD("Extended SK decode is closed.");
        if (format != "image/gif") {
            sourceStreamPtr_->Seek(imageType);
            return ERR_MEDIA_DATA_UNSUPPORT;
        }
    }
    mainDecoder_ = std::move(decoderPtr);
    if (mainDecoder_ == nullptr) {
        IMAGE_LOGE("MainDecoder is null. errno:%{public}d", errno);
        return ERR_MEDIA_NULL_POINTER;
    }
    return errorCode;
}

uint32_t ImageSource::GetEncodedFormat(const string &formatHint, string &format)
{
    uint32_t ret;
    auto hintIter = formatAgentMap_.end();
    if (!formatHint.empty()) {
        ret = CheckFormatHint(formatHint, hintIter);
        CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ret, "[ImageSource]checkFormatHint error, type: %{public}d", ret);
        CHECK_ERROR_RETURN_RET_LOG(hintIter == formatAgentMap_.end(), ERR_MEDIA_UNKNOWN,
            "[ImageSource]check format hint succeeded but iterator is invalid.");
        format = hintIter->first;
        IMAGE_LOGD("[ImageSource]check input image format success, format:%{public}s.", format.c_str());
        return SUCCESS;
    }

    if (GetFormatExtended(format) == SUCCESS) {
        return SUCCESS;
    }

    for (auto iter = formatAgentMap_.begin(); iter != formatAgentMap_.end(); ++iter) {
        string curFormat = iter->first;
        if (iter == hintIter || curFormat == InnerFormat::RAW_FORMAT) {
            continue; // has been checked before.
        }
        AbsImageFormatAgent *agent = iter->second;
        ret = CheckEncodedFormat(*agent);
        if (ret == ERR_IMAGE_MISMATCHED_FORMAT) {
            continue;
        } else if (ret == SUCCESS) {
            IMAGE_LOGD("[ImageSource]GetEncodedFormat success format :%{public}s.", iter->first.c_str());
            format = iter->first;
            return SUCCESS;
        } else {
            IMAGE_LOGD("[ImageSource]checkEncodedFormat error, type: %{public}d", ret);
            return ret;
        }
    }

    // default return raw image, ERR_IMAGE_MISMATCHED_FORMAT case
    format = InnerFormat::RAW_FORMAT;
    return SUCCESS;
}

uint32_t ImageSource::OnSourceRecognized(bool isAcquiredImageNum) __attribute__((no_sanitize("cfi")))
{
    uint32_t ret = InitMainDecoder();
    if (ret != SUCCESS) {
        sourceInfo_.state = SourceInfoState::UNSUPPORTED_FORMAT;
        decodeState_ = SourceDecodingState::UNSUPPORTED_FORMAT;
        IMAGE_LOGE("[ImageSource]image decode error, ret:[%{public}u].", ret);
        return ret;
    }

    // for raw image, we need check the original format after decoder initialzation
    string value;
    ret = mainDecoder_->GetImagePropertyString(FIRST_FRAME, ACTUAL_IMAGE_ENCODED_FORMAT, value);
    if (ret == SUCCESS) {
        // update new format
        sourceInfo_.encodedFormat = value;
        IMAGE_LOGI("[ImageSource] update new format, value:%{public}s", value.c_str());
    }

    if (isAcquiredImageNum) {
        ret = mainDecoder_->GetTopLevelImageNum(sourceInfo_.topLevelImageNum);
        if (ret != SUCCESS) {
            if (ret == ERR_IMAGE_SOURCE_DATA_INCOMPLETE) {
                sourceInfo_.state = SourceInfoState::SOURCE_INCOMPLETE;
                IMAGE_LOGE("[ImageSource]image source data incomplete.");
                return ERR_IMAGE_SOURCE_DATA_INCOMPLETE;
            }
            sourceInfo_.state = SourceInfoState::FILE_INFO_ERROR;
            decodeState_ = SourceDecodingState::FILE_INFO_ERROR;
            IMAGE_LOGD("[ImageSource]OnSourceRecognized image source error.");
            return ret;
        }
    }
    sourceInfo_.state = SourceInfoState::FILE_INFO_PARSED;
    decodeState_ = SourceDecodingState::FILE_INFO_DECODED;
    return SUCCESS;
}

uint32_t ImageSource::OnSourceUnresolved()
{
    string formatResult;
    uint32_t ret = GetEncodedFormat(sourceInfo_.encodedFormat, formatResult);
    if (ret == SUCCESS && formatResult != InnerFormat::RAW_FORMAT) {
        isAstc_ = false;
    } else if (IsASTCSource()) {
        formatResult = InnerFormat::ASTC_FORMAT;
        ret = SUCCESS;
    }
    if (ret != SUCCESS) {
        if (ret == ERR_IMAGE_SOURCE_DATA_INCOMPLETE) {
            IMAGE_LOGE("[ImageSource]image source incomplete.");
            sourceInfo_.state = SourceInfoState::SOURCE_INCOMPLETE;
            return ERR_IMAGE_SOURCE_DATA_INCOMPLETE;
        } else if (ret == ERR_IMAGE_UNKNOWN_FORMAT) {
            IMAGE_LOGE("[ImageSource]image unknown format.");
            sourceInfo_.state = SourceInfoState::UNKNOWN_FORMAT;
            decodeState_ = SourceDecodingState::UNKNOWN_FORMAT;
            return ERR_IMAGE_UNKNOWN_FORMAT;
        }
        sourceInfo_.state = SourceInfoState::SOURCE_ERROR;
        decodeState_ = SourceDecodingState::SOURCE_ERROR;
        IMAGE_LOGD("[ImageSource]OnSourceUnresolved image source error.");
        return ret;
    }
    sourceInfo_.encodedFormat = formatResult;
    decodeState_ = SourceDecodingState::FORMAT_RECOGNIZED;
    return SUCCESS;
}

uint32_t GetSourceDecodingState(SourceDecodingState decodeState_)
{
    uint32_t ret = SUCCESS;
    switch (decodeState_) {
        case SourceDecodingState::SOURCE_ERROR: {
            ret = ERR_IMAGE_SOURCE_DATA;
            IMAGE_LOGD("[ImageSource]source error.");
            break;
        }
        case SourceDecodingState::UNKNOWN_FORMAT: {
            ret = ERR_IMAGE_UNKNOWN_FORMAT;
            break;
        }
        case SourceDecodingState::UNSUPPORTED_FORMAT: {
            ret = ERR_IMAGE_PLUGIN_CREATE_FAILED;
            break;
        }
        case SourceDecodingState::FILE_INFO_ERROR: {
            ret = ERR_IMAGE_DECODE_FAILED;
            break;
        }
        default: {
            ret = ERROR;
            break;
        }
    }
    return ret;
}

uint32_t ImageSource::DecodeSourceInfo(bool isAcquiredImageNum)
{
    uint32_t ret = SUCCESS;
    if (decodeState_ >= SourceDecodingState::FILE_INFO_DECODED) {
        if (isAcquiredImageNum) {
            decodeState_ = SourceDecodingState::FORMAT_RECOGNIZED;
        } else {
            return SUCCESS;
        }
    }
    if (decodeState_ == SourceDecodingState::UNRESOLVED) {
        ret = OnSourceUnresolved();
        if (ret != SUCCESS) {
            IMAGE_LOGD("[ImageSource]unresolved source: check format failed, ret:[%{public}d].", ret);
            return ret;
        }
    }
    if (decodeState_ == SourceDecodingState::FORMAT_RECOGNIZED) {
        if (sourceInfo_.encodedFormat == InnerFormat::ASTC_FORMAT) {
            sourceInfo_.state = SourceInfoState::FILE_INFO_PARSED;
            decodeState_ = SourceDecodingState::FILE_INFO_DECODED;
        } else {
            ret = OnSourceRecognized(isAcquiredImageNum);
            if (ret != SUCCESS) {
                IMAGE_LOGE("[ImageSource]recognized source: get source info failed, ret:[%{public}d].", ret);
                return ret;
            }
        }
        return SUCCESS;
    }
    IMAGE_LOGE("[ImageSource]invalid source state %{public}d on decode source info.", decodeState_);
    ret = GetSourceDecodingState(decodeState_);
    return ret;
}

uint32_t ImageSource::DecodeImageInfo(uint32_t index, ImageStatusMap::iterator &iter)
{
    uint32_t ret = DecodeSourceInfo(false);
    if (ret != SUCCESS) {
        IMAGE_LOGD("[ImageSource]decode the image fail, ret:%{public}d.", ret);
        return ret;
    }
    if (sourceInfo_.encodedFormat == InnerFormat::ASTC_FORMAT) {
        ASTCInfo astcInfo;
        if (GetASTCInfo(sourceStreamPtr_->GetDataPtr(), sourceStreamPtr_->GetStreamSize(), astcInfo)) {
            ImageDecodingStatus imageStatus;
            imageStatus.imageInfo.size = astcInfo.size;
            imageStatus.imageInfo.encodedFormat = sourceInfo_.encodedFormat;
            imageStatus.imageState = ImageDecodingState::BASE_INFO_PARSED;
            auto result = imageStatusMap_.insert(ImageStatusMap::value_type(index, imageStatus));
            iter = result.first;
            return SUCCESS;
        } else {
            IMAGE_LOGE("[ImageSource] decode astc image info failed.");
            return ERR_IMAGE_DECODE_FAILED;
        }
    }
    CHECK_ERROR_RETURN_RET_LOG(mainDecoder_ == nullptr, ERR_IMAGE_PLUGIN_CREATE_FAILED,
        "[ImageSource]get image size, image decode plugin is null.");
    if (sourceInfo_.encodedFormat == InnerFormat::SVG_FORMAT) {
        ret = mainDecoder_->SetSVGLimits(sourceOptions_.svgResourceLimitLevel);
    }
    Size size;
    ret = mainDecoder_->GetImageSize(index, size);
    if (ret == SUCCESS) {
        ImageDecodingStatus imageStatus;
        imageStatus.imageInfo.size.width = size.width;
        imageStatus.imageInfo.size.height = size.height;
        imageStatus.imageInfo.encodedFormat = sourceInfo_.encodedFormat;
        imageStatus.imageState = ImageDecodingState::BASE_INFO_PARSED;
        auto result = imageStatusMap_.insert(ImageStatusMap::value_type(index, imageStatus));
        iter = result.first;
        return SUCCESS;
    } else if (ret == ERR_IMAGE_SOURCE_DATA_INCOMPLETE) {
        IMAGE_LOGE("[ImageSource]source data incomplete.");
        return ERR_IMAGE_SOURCE_DATA_INCOMPLETE;
    } else {
        ImageDecodingStatus status;
        status.imageState = ImageDecodingState::BASE_INFO_ERROR;
        status.imageInfo.encodedFormat = "none";
        auto errorResult = imageStatusMap_.insert(ImageStatusMap::value_type(index, status));
        iter = errorResult.first;
        IMAGE_LOGE("[ImageSource]decode the image info fail.");
        return ERR_IMAGE_DECODE_FAILED;
    }
}

uint32_t ImageSource::InitMainDecoder()
{
    // mainDecoder_ is also replaced by Reset() and moved out by AddIncrementalContext under this lock,
    // while several callers (GetFrameCount, IsHeifWithoutAlpha, IsJpegProgressive, OnSourceRecognized)
    // invoke this without it: guard the check-then-assign to keep the unique_ptr consistent.
    std::lock_guard<std::recursive_mutex> guard(decodingMutex_);
    if (mainDecoder_ != nullptr) {
        return SUCCESS;
    }
    uint32_t result = SUCCESS;
    mainDecoder_ = std::unique_ptr<ImagePlugin::AbsImageDecoder>(CreateDecoder(result));
    return result;
}

AbsImageDecoder *ImageSource::CreateDecoder(uint32_t &errorCode)
{
    // in normal mode, we can get actual encoded format to the user
    // but we need transfer to skia codec for adaption, "image/x-skia"
    std::string encodedFormat = sourceInfo_.encodedFormat;
    if (opts_.sampleSize != 1) {
        encodedFormat = InnerFormat::EXTENDED_FORMAT;
    }
    return DoCreateDecoder(encodedFormat, pluginServer_, *sourceStreamPtr_, errorCode);
}

bool IsVpeSupport10BitOutputFormat(PixelFormat vpePixelFormat)
{
    if (vpePixelFormat == PixelFormat::YCBCR_P010 || vpePixelFormat == PixelFormat::YCRCB_P010) {
        return true;
    }
    return false;
}

uint32_t ImageSource::SetDecodeOptions(std::unique_ptr<AbsImageDecoder> &decoder, uint32_t index,
    const DecodeOptions &opts, ImagePlugin::PlImageInfo &plInfo)
{
    PixelDecodeOptions plOptions;
    CopyOptionsToPlugin(opts, plOptions);
    bool isYuv444TenBitSource = (mainDecoder_ != nullptr) && mainDecoder_->IsYuv444TenBitSource();
    if (opts.desiredPixelFormat == PixelFormat::UNKNOWN) {
        plOptions.desiredPixelFormat = ((preference_ == MemoryUsagePreference::LOW_RAM) ? PixelFormat::RGB_565 :
            (isYuv444TenBitSource ? PixelFormat::RGBA_1010102 : PixelFormat::RGBA_8888));
    } else {
        plOptions.desiredPixelFormat = opts.desiredPixelFormat;
    }

    if ((opts.desiredDynamicRange == DecodeDynamicRange::AUTO && (sourceHdrType_ > ImageHdrType::SDR)) ||
         opts.desiredDynamicRange == DecodeDynamicRange::HDR) {
        plOptions.desiredPixelFormat = isYuv444TenBitSource ? PixelFormat::RGBA_1010102 :
            PixelFormat::RGBA_8888;
    }
    bool cond = (decoder == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERROR, "decoder is nullptr");
    
    bool isDecodeHdrImage = (opts.desiredDynamicRange == DecodeDynamicRange::AUTO &&
                            (sourceHdrType_ > ImageHdrType::SDR)) ||
                            opts.desiredDynamicRange == DecodeDynamicRange::HDR;
    bool isVpeSupport10BitOutputFormat = (opts.photoDesiredPixelFormat == PixelFormat::YCBCR_P010 ||
                                          opts.photoDesiredPixelFormat == PixelFormat::RGBA_1010102);
    if (opts.photoDesiredPixelFormat != PixelFormat::UNKNOWN) {
        bool cond = (isDecodeHdrImage && !isVpeSupport10BitOutputFormat) ||
            (!isDecodeHdrImage && isVpeSupport10BitOutputFormat);
        CHECK_ERROR_RETURN_RET_LOG(cond, COMMON_ERR_INVALID_PARAMETER,
            "Photos provided a error parameter");
        plOptions.desiredPixelFormat = opts.photoDesiredPixelFormat;
        if (opts.photoDesiredPixelFormat == PixelFormat::YCBCR_P010 && !isYuv444TenBitSource) {
            // if need 10bit yuv, set plOptions to nv21
            plOptions.desiredPixelFormat = PixelFormat::NV21;
        }
    }
    
    uint32_t ret = decoder->SetDecodeOptions(index, plOptions, plInfo);
    if (ret != SUCCESS) {
        IMAGE_LOGE("[ImageSource]decoder plugin set decode options fail (image index:%{public}u),"
            "ret:%{public}u.",
            index, ret);
        return ret;
    }
    auto iter = imageStatusMap_.find(index);
    if (iter != imageStatusMap_.end()) {
        ImageInfo &info = (iter->second).imageInfo;
        IMAGE_LOGD("[ImageSource]SetDecodeOptions plInfo.pixelFormat %{public}d", plInfo.pixelFormat);

        info.pixelFormat = plInfo.pixelFormat;
        IMAGE_LOGD("[ImageSource]SetDecodeOptions info.pixelFormat %{public}d", info.pixelFormat);
    }
    return SUCCESS;
}

uint32_t ImageSource::UpdatePixelMapInfo(const DecodeOptions &opts, ImagePlugin::PlImageInfo &plInfo,
    PixelMap &pixelMap)
{
    return UpdatePixelMapInfo(opts, plInfo, pixelMap, INT_ZERO);
}
uint32_t ImageSource::UpdatePixelMapInfo(const DecodeOptions &opts, ImagePlugin::PlImageInfo &plInfo,
    PixelMap &pixelMap, int32_t fitDensity, bool isReUsed)
{
    pixelMap.SetEditable(opts.editable);

    ImageInfo info;
    info.baseDensity = sourceInfo_.baseDensity;
    if (fitDensity != INT_ZERO) {
        info.baseDensity = fitDensity;
    }
    info.size.width = plInfo.size.width;
    info.size.height = plInfo.size.height;
    info.pixelFormat = static_cast<PixelFormat>(plInfo.pixelFormat);
    info.alphaType = static_cast<AlphaType>(plInfo.alphaType);
    info.encodedFormat = sourceInfo_.encodedFormat;

    if (IsYuvFormat(info.pixelFormat)) {
        YUVDataInfo yuvInfo;
        CopyYuvInfo(yuvInfo, plInfo);
        pixelMap.SetImageYUVInfo(yuvInfo);
    }

    return pixelMap.SetImageInfo(info, isReUsed);
}

void ImageSource::CopyOptionsToPlugin(const DecodeOptions &opts, PixelDecodeOptions &plOpts)
{
    plOpts.CropRect.left = opts.CropRect.left;
    plOpts.CropRect.top = opts.CropRect.top;
    plOpts.CropRect.width = opts.CropRect.width;
    plOpts.CropRect.height = opts.CropRect.height;
    plOpts.desiredSize.width = opts.desiredSize.width;
    plOpts.desiredSize.height = opts.desiredSize.height;
    plOpts.rotateDegrees = opts.rotateDegrees;
    plOpts.sampleSize = opts.sampleSize;
    plOpts.desiredPixelFormat = opts.desiredPixelFormat;
    plOpts.desiredColorSpace = opts.desiredColorSpace;
    plOpts.allowPartialImage = opts.allowPartialImage;
    plOpts.editable = opts.editable;
    if (opts.SVGOpts.fillColor.isValidColor) {
        plOpts.plFillColor.isValidColor = opts.SVGOpts.fillColor.isValidColor;
        plOpts.plFillColor.color = opts.SVGOpts.fillColor.color;
    }
    if (opts.SVGOpts.strokeColor.isValidColor) {
        plOpts.plStrokeColor.isValidColor = opts.SVGOpts.strokeColor.isValidColor;
        plOpts.plStrokeColor.color = opts.SVGOpts.strokeColor.color;
    }
    if (opts.SVGOpts.SVGResize.isValidPercentage) {
        plOpts.plSVGResize.isValidPercentage = opts.SVGOpts.SVGResize.isValidPercentage;
        plOpts.plSVGResize.resizePercentage = opts.SVGOpts.SVGResize.resizePercentage;
    }
    plOpts.plDesiredColorSpace = opts.desiredColorSpaceInfo;
    plOpts.plReusePixelmap = opts.reusePixelmap;
    plOpts.cropAndScaleStrategy = opts.cropAndScaleStrategy;
    plOpts.isAnimationDecode = opts.isAnimationDecode;
}

void ImageSource::CopyOptionsToProcOpts(const DecodeOptions &opts, DecodeOptions &procOpts, PixelMap &pixelMap)
{
    procOpts.fitDensity = opts.fitDensity;
    procOpts.CropRect.left = opts.CropRect.left;
    procOpts.CropRect.top = opts.CropRect.top;
    procOpts.CropRect.width = opts.CropRect.width;
    procOpts.CropRect.height = opts.CropRect.height;
    procOpts.desiredSize.width = opts.desiredSize.width;
    procOpts.desiredSize.height = opts.desiredSize.height;
    procOpts.rotateDegrees = opts.rotateDegrees;
    procOpts.sampleSize = opts.sampleSize;
    procOpts.desiredPixelFormat = opts.desiredPixelFormat;
    if (opts.allocatorType == AllocatorType::DEFAULT) {
        procOpts.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    } else {
        procOpts.allocatorType = opts.allocatorType;
    }
    procOpts.desiredColorSpace = opts.desiredColorSpace;
    procOpts.allowPartialImage = opts.allowPartialImage;
    procOpts.editable = opts.editable;
    // we need preference_ when post processing
    procOpts.preference = preference_;
    procOpts.cropAndScaleStrategy = opts.cropAndScaleStrategy;
}

ImageSource::ImageStatusMap::iterator ImageSource::GetValidImageStatus(uint32_t index, uint32_t &errorCode)
{
    auto iter = imageStatusMap_.find(index);
    if (iter == imageStatusMap_.end()) {
        errorCode = DecodeImageInfo(index, iter);
        if (errorCode != SUCCESS) {
            IMAGE_LOGD("[ImageSource]image info decode fail, ret:%{public}u.", errorCode);
            return imageStatusMap_.end();
        }
    } else if (iter->second.imageState < ImageDecodingState::BASE_INFO_PARSED) {
        IMAGE_LOGE("[ImageSource]invalid imageState %{public}d on get image status.", iter->second.imageState);
        errorCode = ERR_IMAGE_DECODE_FAILED;
        return imageStatusMap_.end();
    }
    errorCode = SUCCESS;
    return iter;
}

uint32_t ImageSource::AddIncrementalContext(PixelMap &pixelMap, IncrementalRecordMap::iterator &iterator)
{
    uint32_t ret = SUCCESS;
    IncrementalDecodingContext context;
    if (mainDecoder_ != nullptr) {
        // borrowed decoder from the mainDecoder_.
        context.decoder = std::move(mainDecoder_);
        IMAGE_LOGI("[ImageSource]mainDecoder move to context.");
    } else {
        context.decoder = std::unique_ptr<ImagePlugin::AbsImageDecoder>(CreateDecoder(ret));
    }
    bool cond = (context.decoder == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ret,
        "[ImageSource]failed to create decoder on add incremental context, ret:%{public}u.", ret);
    // mainDecoder has parsed base info in DecodeImageInfo();
    context.IncrementalState = ImageDecodingState::BASE_INFO_PARSED;
    auto result = incDecodingMap_.insert(IncrementalRecordMap::value_type(&pixelMap, std::move(context)));
    iterator = result.first;
    return SUCCESS;
}

uint32_t ImageSource::DoIncrementalDecoding(uint32_t index, const DecodeOptions &opts, PixelMap &pixelMap,
    IncrementalDecodingContext &recordContext)
{
    IMAGE_LOGD("[ImageSource]do incremental decoding: begin.");
    ImageEvent imageEvent;
    ImageInfo info;
    auto status = imageStatusMap_.find(index);
    if (status != imageStatusMap_.end()) {
        info = status->second.imageInfo;
    }
    SetDecodeInfoOptions(index, opts, info, imageEvent, recordContext.decoder.get());
    imageEvent.SetIncrementalDecode();
    std::string pluginType = recordContext.decoder->GetPluginType();
    imageEvent.SetPluginType(pluginType);
    uint8_t *pixelAddr = static_cast<uint8_t *>(pixelMap.GetWritablePixels());
    ProgDecodeContext context;
    context.decodeContext.pixelsBuffer.buffer = pixelAddr;
    uint32_t ret = recordContext.decoder->PromoteIncrementalDecode(index, context);
    UpdateDecodeInfoOptions(context.decodeContext, imageEvent);
    if (context.decodeContext.pixelsBuffer.buffer != nullptr && pixelAddr == nullptr) {
        pixelMap.SetPixelsAddr(context.decodeContext.pixelsBuffer.buffer, context.decodeContext.pixelsBuffer.context,
            context.decodeContext.pixelsBuffer.bufferSize, context.decodeContext.allocatorType,
            context.decodeContext.freeFunc);
    }
    IMAGE_LOGD("[ImageSource]do incremental decoding progress:%{public}u.", context.totalProcessProgress);
    recordContext.decodingProgress = context.totalProcessProgress;
    if (ret != SUCCESS && ret != ERR_IMAGE_SOURCE_DATA_INCOMPLETE) {
        recordContext.IncrementalState = ImageDecodingState::IMAGE_ERROR;
        IMAGE_LOGE("[ImageSource]do incremental decoding source fail, ret:%{public}u.", ret);
        imageEvent.SetDecodeErrorMsg("do incremental decoding source fail, ret:" + std::to_string(ret));
        PrintDecodeSourceState("incremental", ret, imageEvent);
        imageEvent.SetDecodeResult(DecodeResult::FAILURE, DecodeError::DECODE);
        return ret;
    }
    if (ret == SUCCESS) {
        recordContext.IncrementalState = ImageDecodingState::IMAGE_DECODED;
        IMAGE_LOGD("[ImageSource]do incremental decoding success.");
        LogIncrementalDecodeDone(context.totalProcessProgress,
            static_cast<int32_t>(recordContext.decoder->GetPixelMapColorSpace().GetColorSpaceName()));
    } else {
        LogIncrementalDecodeIncomplete(context.totalProcessProgress);
    }
    imageEvent.SetDecodeResult(ret == SUCCESS ? DecodeResult::SUCCESS : DecodeResult::INCOMPLETE);
    return ret;
}

void ImageSource::LogIncrementalDecodeDone(uint32_t progress, int32_t srcColorSpace)
{
    // DFX: 增量解码完成时统一打印到货量、进度与源色域，用于核对源数据是否读完整。
    CHECK_INFO_PRINT_LOG(sourceStreamPtr_ != nullptr,
        "[ImageSource]IncrementalDecode done, progress:%{public}u, size:%{public}zu, tell:%{public}u, "
        "completed:%{public}d, srcColorSpace:%{public}d(%{public}s)",
        progress, GetDfxStreamSize(sourceStreamPtr_.get()), sourceStreamPtr_->Tell(),
        isIncrementalCompleted_ ? 1 : 0, srcColorSpace, ColorSpaceNameStr(srcColorSpace));
}

void ImageSource::LogIncrementalDecodeIncomplete(uint32_t progress)
{
    // DFX: 数据未到齐属于正常中间态，用 DEBUG 级别避免高频日志。
    CHECK_DEBUG_PRINT_LOG(sourceStreamPtr_ != nullptr,
        "[ImageSource]IncrementalDecode incomplete, progress:%{public}u, size:%{public}zu, tell:%{public}u",
        progress, sourceStreamPtr_->GetStreamSize(), sourceStreamPtr_->Tell());
}

const NinePatchInfo &ImageSource::GetNinePatchInfo() const
{
    return ninePatchInfo_;
}

void ImageSource::SetMemoryUsagePreference(const MemoryUsagePreference preference)
{
    preference_ = preference;
}

MemoryUsagePreference ImageSource::GetMemoryUsagePreference()
{
    return preference_;
}

uint32_t ImageSource::GetFilterArea(const int &privacyType, std::vector<std::pair<uint32_t, uint32_t>> &ranges)
{
    return E_NO_EXIF_TAG;
}

uint8_t* ImageSource::ReadSourceBuffer(uint32_t bufferSize, uint32_t &errorCode)
{
    if (bufferSize > MAX_SOURCE_SIZE) {
        IMAGE_LOGE("Invalid buffer size. It's too big. Please check the buffer size.");
        errorCode = ERR_IMAGE_SOURCE_DATA;
        return nullptr;
    }
    auto tmpBuffer = new (std::nothrow) uint8_t[bufferSize];
    if (tmpBuffer == nullptr) {
        IMAGE_LOGE("New buffer failed, bufferSize:%{public}u.", bufferSize);
        errorCode = ERR_IMAGE_SOURCE_DATA;
        return nullptr;
    }
    uint32_t savedPosition = sourceStreamPtr_->Tell();
    sourceStreamPtr_->Seek(0);
    uint32_t readSize = 0;
    bool retRead = sourceStreamPtr_->Read(bufferSize, tmpBuffer, bufferSize, readSize);
    sourceStreamPtr_->Seek(savedPosition);
    if (!retRead) {
        IMAGE_LOGE("SourceStream read failed.");
        delete[] tmpBuffer;
        errorCode = ERR_IMAGE_SOURCE_DATA;
        return nullptr;
    }
    errorCode = SUCCESS;
    return tmpBuffer;
}

uint32_t ImageSource::GetFilterArea(const std::vector<std::string> &exifKeys,
                                    std::vector<std::pair<uint32_t, uint32_t>> &ranges)
{
    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    bool cond = exifKeys.empty();
    CHECK_DEBUG_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "GetFilterArea failed, exif key is empty.");
    cond = (sourceStreamPtr_ == nullptr);
    CHECK_DEBUG_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA,
        "GetFilterArea failed, sourceStreamPtr is not existed.");
    uint32_t bufferSize = sourceStreamPtr_->GetStreamSize();
    auto bufferPtr = sourceStreamPtr_->GetDataPtr();
    if (bufferPtr != nullptr) {
        auto metadataAccessor = MetadataAccessorFactory::Create(bufferPtr, bufferSize);
        cond = (metadataAccessor == nullptr);
        CHECK_DEBUG_RETURN_RET_LOG(cond, E_NO_EXIF_TAG, "Create metadataAccessor failed.");
        return metadataAccessor->GetFilterArea(exifKeys, ranges);
    }
    uint32_t error = SUCCESS;
    auto tmpBuffer = ReadSourceBuffer(bufferSize, error);
    if (tmpBuffer == nullptr) {
        return error;
    }

    auto metadataAccessor = MetadataAccessorFactory::Create(tmpBuffer, bufferSize);
    if (metadataAccessor == nullptr) {
        IMAGE_LOGD("Create metadataAccessor failed.");
        delete[] tmpBuffer;
        return E_NO_EXIF_TAG;
    }
    auto ret = metadataAccessor->GetFilterArea(exifKeys, ranges);
    delete[] tmpBuffer;
    return ret;
}

void ImageSource::SetIncrementalSource(const bool isIncrementalSource)
{
    isIncrementalSource_ = isIncrementalSource;
}

bool ImageSource::IsIncrementalSource()
{
    return isIncrementalSource_;
}

FinalOutputStep ImageSource::GetFinalOutputStep(const DecodeOptions &opts, PixelMap &pixelMap, bool hasNinePatch)
{
    ImageInfo info;
    pixelMap.GetImageInfo(info);
    ImageInfo dstImageInfo;
    dstImageInfo.size = opts.desiredSize;
    dstImageInfo.pixelFormat = opts.desiredPixelFormat;
    if (opts.desiredPixelFormat == PixelFormat::UNKNOWN) {
        if (preference_ == MemoryUsagePreference::LOW_RAM && info.alphaType == AlphaType::IMAGE_ALPHA_TYPE_OPAQUE) {
            dstImageInfo.pixelFormat = PixelFormat::RGB_565;
        } else {
            dstImageInfo.pixelFormat = PixelFormat::RGBA_8888;
        }
    }
    // decode use, this value may be changed by real pixelFormat
    if (pixelMap.GetAlphaType() == AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL) {
        dstImageInfo.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    } else {
        dstImageInfo.alphaType = pixelMap.GetAlphaType();
    }
    bool densityChange = HasDensityChange(opts, info, hasNinePatch);
    bool sizeChange =
        ImageSizeChange(pixelMap.GetWidth(), pixelMap.GetHeight(), opts.desiredSize.width, opts.desiredSize.height);
    bool rotateChange = !ImageUtils::FloatCompareZero(opts.rotateDegrees);
    bool convertChange = ImageConverChange(opts.CropRect, dstImageInfo, info);
    if (sizeChange) {
        return FinalOutputStep::SIZE_CHANGE;
    }
    if (densityChange) {
        return FinalOutputStep::DENSITY_CHANGE;
    }
    if (rotateChange) {
        return FinalOutputStep::ROTATE_CHANGE;
    }
    if (convertChange) {
        return FinalOutputStep::CONVERT_CHANGE;
    }
    return FinalOutputStep::NO_CHANGE;
}

bool ImageSource::HasDensityChange(const DecodeOptions &opts, ImageInfo &srcImageInfo, bool hasNinePatch)
{
    return !hasNinePatch && (srcImageInfo.baseDensity > 0) && (opts.fitDensity > 0) &&
        (srcImageInfo.baseDensity != opts.fitDensity);
}

bool ImageSource::ImageSizeChange(int32_t width, int32_t height, int32_t desiredWidth, int32_t desiredHeight)
{
    bool sizeChange = false;
    if (desiredWidth > 0 && desiredHeight > 0 && width > 0 && height > 0) {
        float scaleX = static_cast<float>(desiredWidth) / static_cast<float>(width);
        float scaleY = static_cast<float>(desiredHeight) / static_cast<float>(height);
        if ((fabs(scaleX - 1.0f) >= EPSILON) && (fabs(scaleY - 1.0f) >= EPSILON)) {
            sizeChange = true;
        }
    }
    return sizeChange;
}

bool ImageSource::ImageConverChange(const Rect &cropRect, ImageInfo &dstImageInfo, ImageInfo &srcImageInfo)
{
    bool hasPixelConvert = false;
    dstImageInfo.alphaType = ImageUtils::GetValidAlphaTypeByFormat(dstImageInfo.alphaType, dstImageInfo.pixelFormat);
    if (dstImageInfo.pixelFormat != srcImageInfo.pixelFormat || dstImageInfo.alphaType != srcImageInfo.alphaType) {
        hasPixelConvert = true;
    }
    CropValue value = PostProc::GetCropValue(cropRect, srcImageInfo.size);
    if (value == CropValue::NOCROP && !hasPixelConvert) {
        IMAGE_LOGD("[ImageSource]no need crop and pixel convert.");
        return false;
    } else if (value == CropValue::INVALID) {
        IMAGE_LOGE("[ImageSource]invalid corp region, top:%{public}d, left:%{public}d, "
            "width:%{public}d, height:%{public}d",
            cropRect.top, cropRect.left, cropRect.width, cropRect.height);
        return false;
    }
    return true;
}

char *strnstr(const char *data, const char *base64Url, size_t len)
{
    size_t base64UrlLen = strlen(base64Url);
    while (len >= base64UrlLen) {
        len--;
        if (!memcmp(data, base64Url, base64UrlLen)) {
            return (char *)data;
        }
        data++;
    }
    return nullptr;
}

unique_ptr<SourceStream> ImageSource::DecodeBase64(const uint8_t *data, uint32_t size)
{
    if (size < IMAGE_URL_PREFIX.size() ||
        ::memcmp(data, IMAGE_URL_PREFIX.c_str(), IMAGE_URL_PREFIX.size()) != INT_ZERO) {
        IMAGE_LOGD("[ImageSource]Base64 image header mismatch.");
        return nullptr;
    }
    if (size > MAX_SOURCE_SIZE) {
        IMAGE_LOGE("%{public}s input size %{public}u is too large.", __func__, size);
        return nullptr;
    }
    const char *data1 = reinterpret_cast<const char *>(data);
    auto sub = strnstr(data1, BASE64_URL_PREFIX.c_str(), static_cast<size_t>(size));
    if (sub == nullptr) {
        IMAGE_LOGI("[ImageSource]Base64 mismatch.");
        return nullptr;
    }
    sub = sub + BASE64_URL_PREFIX.size();
    uint32_t subSize = size - (sub - data1);
    IMAGE_LOGD("[ImageSource]Base64 image input: size %{public}u.", subSize);
    if (subSize == 0) {
        IMAGE_LOGE("%{public}s input subsize is %{public}u.", __func__, subSize);
        return nullptr;
    }

    std::unique_ptr<uint8_t[]> dataCopy;
    if (sub[subSize - 1] != '\0') {
        dataCopy = make_unique<uint8_t[]>(subSize + 1);
        if (dataCopy == nullptr) {
            IMAGE_LOGE("[ImageSource]Base64 malloc data buffer fail.");
            return nullptr;
        }
        errno_t ret = memcpy_s(dataCopy.get(), subSize, sub, subSize);
        dataCopy[subSize] = '\0';
        sub = reinterpret_cast<char *>(dataCopy.get());
        subSize++;
        if (ret != EOK) {
            IMAGE_LOGE("[ImageSource]Base64 copy data fail, ret:%{public}d", ret);
            return nullptr;
        }
    }

    size_t outputLen = 0;
    SkBase64::Error error = SkBase64::Decode(sub, subSize, nullptr, &outputLen);
    bool cond = error != SkBase64::Error::kNoError;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "[ImageSource]Base64 decode get out size failed.");

    sk_sp<SkData> resData = SkData::MakeUninitialized(outputLen);
    error = SkBase64::Decode(sub, subSize, resData->writable_data(), &outputLen);
    cond = error != SkBase64::Error::kNoError;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "[ImageSource]Base64 decode get data failed.");
    IMAGE_LOGD("[ImageSource][NewSkia]Create BufferSource from decoded base64 string.");
    auto imageData = static_cast<const uint8_t *>(resData->data());
    return BufferSourceStream::CreateSourceStream(imageData, resData->size());
}

unique_ptr<SourceStream> ImageSource::DecodeBase64(const string &data)
{
    return DecodeBase64(reinterpret_cast<const uint8_t *>(data.c_str()), data.size());
}

bool ImageSource::IsSpecialYUV()
{
    const bool isBufferSource =
        (sourceStreamPtr_ != nullptr) && (sourceStreamPtr_->GetStreamType() == ImagePlugin::BUFFER_SOURCE_TYPE);
    const bool isSizeValid = (sourceOptions_.size.width > 0) && (sourceOptions_.size.height > 0);
    const bool isYUV =
        (sourceOptions_.pixelFormat == PixelFormat::NV12) || (sourceOptions_.pixelFormat == PixelFormat::NV21);
    return (isBufferSource && isSizeValid && isYUV);
}

static inline uint8_t FloatToUint8(float f)
{
    int data = static_cast<int>(f + 0.5f);
    if (data < 0) {
        data = 0;
    } else if (data > UINT8_MAX) {
        data = UINT8_MAX;
    }
    return static_cast<uint8_t>(data);
}

bool ImageSource::ConvertYUV420ToRGBA(uint8_t *data, uint32_t size, bool isSupportOdd, bool isAddUV,
    uint32_t &errorCode)
{
    IMAGE_LOGD("[ImageSource]ConvertYUV420ToRGBA IN srcPixelFormat:%{public}d, srcSize:(%{public}d,"
        "%{public}d)",
        sourceOptions_.pixelFormat, sourceOptions_.size.width, sourceOptions_.size.height);
    if ((!isSupportOdd) && (static_cast<uint32_t>(sourceOptions_.size.width) & 1) == 1) {
        IMAGE_LOGE("[ImageSource]ConvertYUV420ToRGBA odd width, %{public}d", sourceOptions_.size.width);
        errorCode = ERR_IMAGE_DATA_UNSUPPORT;
        return false;
    }

    const size_t width = static_cast<size_t>(sourceOptions_.size.width);
    const size_t height = static_cast<size_t>(sourceOptions_.size.height);
    const size_t uvwidth = (isSupportOdd && isAddUV) ? (width + (width & 1)) : width;
    const uint8_t *yuvPlane = sourceStreamPtr_->GetDataPtr();
    const size_t yuvSize = sourceStreamPtr_->GetStreamSize();
    const size_t ubase = width * height + ((sourceOptions_.pixelFormat == PixelFormat::NV12) ? 0 : 1);
    const size_t vbase = width * height + ((sourceOptions_.pixelFormat == PixelFormat::NV12) ? 1 : 0);
    IMAGE_LOGD("[ImageSource]ConvertYUV420ToRGBA uvbase:(%{public}zu, %{public}zu),"
        "width:(%{public}zu, %{public}zu)",
        ubase, vbase, width, uvwidth);

    for (size_t h = 0; h < height; h++) {
        const size_t yline = h * width;
        const size_t uvline = (h >> 1) * uvwidth;

        for (size_t w = 0; w < width; w++) {
            const size_t ypos = yline + w;
            const size_t upos = ubase + uvline + (w & (~1));
            const size_t vpos = vbase + uvline + (w & (~1));
            const uint8_t y = (ypos < yuvSize) ? yuvPlane[ypos] : 0;
            const uint8_t u = (upos < yuvSize) ? yuvPlane[upos] : 0;
            const uint8_t v = (vpos < yuvSize) ? yuvPlane[vpos] : 0;
            // jpeg
            const uint8_t r = FloatToUint8((1.0f * y) + (1.402f * v) - (0.703749f * UINT8_MAX));
            const uint8_t g = FloatToUint8((1.0f * y) - (0.344136f * u) - (0.714136f * v) + (0.531211f * UINT8_MAX));
            const uint8_t b = FloatToUint8((1.0f * y) + (1.772f * u) - (0.889475f * UINT8_MAX));

            const size_t rgbpos = ypos << 2;
            if ((rgbpos + NUM_3) < size) {
                data[rgbpos + NUM_0] = r;
                data[rgbpos + NUM_1] = g;
                data[rgbpos + NUM_2] = b;
                data[rgbpos + NUM_3] = UINT8_MAX;
            }
        }
    }
    IMAGE_LOGD("[ImageSource]ConvertYUV420ToRGBA OUT");
    return true;
}

namespace {
// 解码失败时统一写入错误信息与失败结果，保持各失败分支打点行为一致。
void SetDecodeFailure(ImageEvent &imageEvent, const char *msg, DecodeError error)
{
    imageEvent.SetDecodeErrorMsg(msg);
    imageEvent.SetDecodeResult(DecodeResult::FAILURE, error);
}
} // namespace

ImageInfo ImageSource::BuildYuvOutputImageInfo() const
{
    ImageInfo info;
    info.baseDensity = sourceOptions_.baseDensity;
    info.size.width = sourceOptions_.size.width;
    info.size.height = sourceOptions_.size.height;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    return info;
}

void *ImageSource::AllocateYuvBuffer(PixelMap &pixelMap, size_t &bufferSize, ImageEvent &imageEvent,
    uint32_t &errorCode)
{
    if (ImageUtils::CheckMulOverflow(pixelMap.GetWidth(), pixelMap.GetHeight(), pixelMap.GetPixelBytes())) {
        IMAGE_LOGE("Invalid pixelmap params width:%{public}d, height:%{public}d",
                   pixelMap.GetWidth(), pixelMap.GetHeight());
        errorCode = ERR_IMAGE_MALLOC_ABNORMAL;
        SetDecodeFailure(imageEvent, "invalid yuv buffer params", DecodeError::MEMORY);
        return nullptr;
    }
    bufferSize = static_cast<size_t>(pixelMap.GetWidth()) * pixelMap.GetHeight() * pixelMap.GetPixelBytes();
    if (bufferSize == 0 || bufferSize > MAX_YUV_BUFFER_SIZE) {
        IMAGE_LOGE("Invalid bufferSize:%{public}zu", bufferSize);
        errorCode = ERR_IMAGE_MALLOC_ABNORMAL;
        SetDecodeFailure(imageEvent, "invalid yuv buffer size", DecodeError::MEMORY);
        return nullptr;
    }
    auto *buffer = malloc(bufferSize);
    if (buffer == nullptr) {
        IMAGE_LOGE("Failed to allocate memory of size %{public}zu", bufferSize);
        errorCode = ERR_IMAGE_MALLOC_ABNORMAL;
        SetDecodeFailure(imageEvent, "allocate yuv buffer failed", DecodeError::MEMORY);
        return nullptr;
    }
    pixelMap.SetEditable(false);
    pixelMap.SetPixelsAddr(buffer, nullptr, bufferSize, AllocatorType::HEAP_ALLOC, nullptr);
    return buffer;
}

void ImageSource::LogYuvDecodeSuccess(const ImageInfo &info, size_t bufferSize) const
{
    IMAGE_LOGD("[ImageSource]YUV decode success, sourceFormat:%{public}d, size:(%{public}d,%{public}d), "
        "bufferSize:%{public}zu, srcSize:%{public}zu", sourceOptions_.pixelFormat, info.size.width,
        info.size.height, bufferSize, GetDfxStreamSize(sourceStreamPtr_.get()));
}

void ImageSource::AttachExifMetadataToPixelMap(PixelMap &pixelMap)
{
    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    if (CreatExifMetadataByImageSource() == SUCCESS) {
        auto metadataPtr = exifMetadata_->Clone();
        pixelMap.SetExifMetadata(metadataPtr);
    }
}

unique_ptr<PixelMap> ImageSource::CreatePixelMapForYUV(uint32_t &errorCode)
{
    IMAGE_LOGD("Starting the creation of PixelMap for YUV. Source pixel format: %{public}d, "
        "Source size: (%{public}d, %{public}d)",
        sourceOptions_.pixelFormat, sourceOptions_.size.width, sourceOptions_.size.height);
    DumpInputData("yuv");

    ImageEvent imageEvent;
    unique_ptr<PixelMap> pixelMap = make_unique<PixelMap>();
    if (pixelMap == nullptr) {
        IMAGE_LOGE("Failed to create the pixel map unique_ptr.");
        errorCode = ERR_IMAGE_MALLOC_ABNORMAL;
        SetDecodeInfoOptions(0, opts_, ImageInfo(), imageEvent);
        SetDecodeFailure(imageEvent, "create the pixel map unique_ptr fail", DecodeError::MEMORY);
        return nullptr;
    }

    ImageInfo info = BuildYuvOutputImageInfo();
    SetDecodeInfoOptions(0, opts_, info, imageEvent);
    errorCode = pixelMap->SetImageInfo(info);
    bool cond = (errorCode != SUCCESS);
    if (cond) {
        IMAGE_LOGE("Error updating pixelmap info. Return code: %{public}u.", errorCode);
        SetDecodeFailure(imageEvent, "update pixelmap info error", DecodeError::DECODE);
        return nullptr;
    }
    size_t bufferSize = 0;
    auto *buffer = AllocateYuvBuffer(*pixelMap, bufferSize, imageEvent, errorCode);
    if (buffer == nullptr) {
        return nullptr;
    }

    if (!ConvertYUV420ToRGBA(static_cast<uint8_t *>(buffer), bufferSize, false, false, errorCode)) {
        IMAGE_LOGE("Issue converting yuv420 to rgba, errorCode=%{public}u", errorCode);
        SetDecodeFailure(imageEvent, "convert yuv420 to rgba failed", DecodeError::DECODE);
        errorCode = ERROR;
        return nullptr;
    }

    LogYuvDecodeSuccess(info, bufferSize);
    AttachExifMetadataToPixelMap(*pixelMap);

    if (!ImageUtils::FloatCompareZero(opts_.rotateDegrees)) {
        pixelMap->rotate(opts_.rotateDegrees);
    } else if (opts_.rotateNewDegrees != INT_ZERO) {
        pixelMap->rotate(opts_.rotateNewDegrees);
    }

    imageEvent.SetDecodeResult(DecodeResult::SUCCESS);
    return pixelMap;
}

unique_ptr<vector<unique_ptr<PixelMap>>> ImageSource::CreatePixelMapList(const DecodeOptions &opts, uint32_t &errorCode)
{
    if (!IsPurgeableModeValid(opts.purgeableMode)) {
        IMAGE_LOGE("purgeableMode is invalid");
        errorCode = ERR_IMAGE_INVALID_PARAMETER;
        return nullptr;
    }
    ImageDataStatistics imageDataStatistics("[ImageSource]CreatePixelMapList.");
    DumpInputData();
    auto frameCount = GetFrameCount(errorCode);
    if (errorCode != SUCCESS) {
        IMAGE_LOGE("[ImageSource]CreatePixelMapList get frame count error.");
        return nullptr;
    }

    auto pixelMaps = std::make_unique<vector<unique_ptr<PixelMap>>>();
    for (uint32_t index = 0; index < frameCount; index++) {
        auto pixelMap = CreatePixelMap(index, opts, errorCode);
        if (errorCode != SUCCESS) {
            IMAGE_LOGE("[ImageSource]CreatePixelMapList create PixelMap error. index=%{public}u", index);
            return nullptr;
        }
        pixelMaps->push_back(std::move(pixelMap));
    }

    errorCode = SUCCESS;

    return pixelMaps;
}

unique_ptr<vector<int32_t>> ImageSource::GetDelayTime(uint32_t &errorCode)
{
    auto frameCount = GetFrameCount(errorCode);
    if (errorCode != SUCCESS) {
        IMAGE_LOGE("Failed to get frame count in GetDelayTime.");
        return nullptr;
    }
    if (frameCount > MAX_FRAME_COUNT) {
        IMAGE_LOGE("GetDelayTime frame count %{public}u, exceeds max.", frameCount);
        errorCode = ERR_IMAGE_SOURCE_DATA;
        return nullptr;
    }

    auto delayTimes = std::make_unique<vector<int32_t>>();
    if (sourceInfo_.encodedFormat == "image/webp" && frameCount == 1) {
        errorCode = SUCCESS;
        return delayTimes;
    }
    for (uint32_t index = 0; index < frameCount; index++) {
        string delayTimeStr;
        errorCode = mainDecoder_->GetImagePropertyString(index, IMAGE_DELAY_TIME, delayTimeStr);
        if (errorCode != SUCCESS) {
            IMAGE_LOGE("Issue getting delay time in GetDelayTime. "
                "Index: %{public}u",
                index);
            return nullptr;
        }
        if (!IsNumericStr(delayTimeStr)) {
            IMAGE_LOGE("Delay time string is not numeric in GetDelayTime. "
                "Delay time string: %{public}s",
                delayTimeStr.c_str());
            return nullptr;
        }
        int delayTime = 0;
        if (!StrToInt(delayTimeStr, delayTime)) {
            IMAGE_LOGE("Failed to convert delay time string to int in GetDelayTime. "
                "Delay time string: %{public}s",
                delayTimeStr.c_str());
            return nullptr;
        }
        delayTimes->push_back(delayTime);
    }

    errorCode = SUCCESS;

    return delayTimes;
}

unique_ptr<vector<int32_t>> ImageSource::GetDisposalType(uint32_t &errorCode)
{
    auto frameCount = GetFrameCount(errorCode);
    if (errorCode != SUCCESS) {
        IMAGE_LOGE("[ImageSource]GetDisposalType get frame sum error.");
        return nullptr;
    }
    if (frameCount > MAX_FRAME_COUNT) {
        IMAGE_LOGE("[ImageSource]GetDisposalType frame count %{public}u, exceeds max.", frameCount);
        errorCode = ERR_IMAGE_SOURCE_DATA;
        return nullptr;
    }

    auto disposalTypes = std::make_unique<vector<int32_t>>();
    for (uint32_t index = 0; index < frameCount; index++) {
        int disposalType = 0;
        errorCode = mainDecoder_->GetImagePropertyInt(index, IMAGE_DISPOSAL_TYPE, disposalType);
        if (errorCode != SUCCESS) {
            IMAGE_LOGE("[ImageSource]GetDisposalType get delay time issue. index=%{public}u", index);
            return nullptr;
        }
        disposalTypes->push_back(disposalType);
    }

    errorCode = SUCCESS;

    return disposalTypes;
}

int32_t ImageSource::GetLoopCount(uint32_t &errorCode)
{
    (void)GetFrameCount(errorCode);
    if (errorCode != SUCCESS || mainDecoder_ == nullptr) {
        IMAGE_LOGE("[ImageSource]GetLoopCount get frame sum error.");
        return errorCode;
    }

    int32_t loopCount = 0;
    const string IMAGE_LOOP_COUNT = "GIFLoopCount";
    errorCode = mainDecoder_->GetImagePropertyInt(0, IMAGE_LOOP_COUNT, loopCount);
    if (errorCode != SUCCESS) {
        IMAGE_LOGE("[ImageSource]GetLoopCount get loop count issue. errorCode=%{public}u", errorCode);
        return errorCode;
    }

    errorCode = SUCCESS;

    return loopCount;
}

uint32_t ImageSource::GetFrameCount(uint32_t &errorCode)
{
    uint32_t frameCount = GetSourceInfo(errorCode).topLevelImageNum;
    if (errorCode != SUCCESS) {
        IMAGE_LOGE("[ImageSource]GetFrameCount get source info error.");
        return 0;
    }

    if (InitMainDecoder() != SUCCESS) {
        IMAGE_LOGE("[ImageSource]GetFrameCount image decode plugin is null.");
        errorCode = ERR_IMAGE_PLUGIN_CREATE_FAILED;
        return 0;
    }

    return frameCount;
}

void ImageSource::SetSource(const std::string &source)
{
    source_ = source;
}

void ImageSource::DumpInputData(const std::string &fileSuffix)
{
    if (!ImageSystemProperties::GetDumpImageEnabled()) {
        return;
    }
    if (sourceStreamPtr_ == nullptr) {
        IMAGE_LOGI("ImageSource::DumpInputData failed, streamPtr is null");
        return;
    }
    uint8_t *data = sourceStreamPtr_->GetDataPtr();
    size_t size = sourceStreamPtr_->GetStreamSize();

    ImageUtils::DumpDataIfDumpEnabled(reinterpret_cast<const char *>(data), size, fileSuffix, imageId_);
}

#ifdef IMAGE_PURGEABLE_PIXELMAP
size_t ImageSource::GetSourceSize() const
{
    return sourceStreamPtr_ ? sourceStreamPtr_->GetStreamSize() : 0;
}
#endif

static string GetExtendedCodecMimeType(AbsImageDecoder* decoder)
{
    const static string ENCODED_FORMAT_KEY = "EncodedFormat";
    string format;
    if (decoder != nullptr && decoder->GetImagePropertyString(FIRST_FRAME, ENCODED_FORMAT_KEY, format) == SUCCESS) {
        return format;
    }
    return string();
}

static float GetScaleSize(ImageInfo info, DecodeOptions opts)
{
    if (info.size.width == 0 || info.size.height == 0) {
        return 1.0;
    }
    float scale = max(static_cast<float>(opts.desiredSize.width) / info.size.width,
                      static_cast<float>(opts.desiredSize.height) / info.size.height);
    return scale;
}

static uint32_t GetByteCount(const DecodeContext& context, uint32_t surfaceBufferSize)
{
    uint32_t byteCount = surfaceBufferSize;
    ImageInfo info;
    switch (context.info.pixelFormat) {
        case PixelFormat::RGBA_8888:
        case PixelFormat::BGRA_8888:
        case PixelFormat::NV12:
        case PixelFormat::NV21:
        case PixelFormat::RGBA_1010102:
        case PixelFormat::YCBCR_P010:
            info.pixelFormat = context.info.pixelFormat;
            break;
        default:
            IMAGE_LOGE("[ImageSource] GetByteCount pixelFormat %{public}u error", context.info.pixelFormat);
            return byteCount;
    }
    info.size.width = context.info.size.width;
    info.size.height = context.info.size.height;
    byteCount = static_cast<uint32_t>(PixelMap::GetAllocatedByteCount(info));
    return byteCount;
}

#if !defined(_WIN32) && !defined(_APPLE) && !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
static bool DecomposeImage(sptr<SurfaceBuffer>& hdr, sptr<SurfaceBuffer>& sdr)
{
    ImageTrace imageTrace("ImageSource decomposeImage");
    VpeUtils::SetSbMetadataType(hdr, HDI::Display::Graphic::Common::V1_0::CM_IMAGE_HDR_VIVID_SINGLE);
    VpeUtils::SetSbMetadataType(sdr, HDI::Display::Graphic::Common::V1_0::CM_IMAGE_HDR_VIVID_DUAL);
    VpeUtils::SetSbColorSpaceType(sdr, HDI::Display::Graphic::Common::V1_0::CM_P3_FULL);
    std::unique_ptr<VpeUtils> utils = std::make_unique<VpeUtils>();
    int32_t res = utils->ColorSpaceConverterImageProcess(hdr, sdr);
    bool cond = res != VPE_ERROR_OK || sdr == nullptr;
    CHECK_ERROR_RETURN_RET(cond, false);
    return true;
}

static void SetContext(DecodeContext& context, sptr<SurfaceBuffer>& sb, void* fd, uint32_t format)
{
    context.allocatorType = AllocatorType::DMA_ALLOC;
    context.freeFunc = nullptr;
    context.pixelsBuffer.buffer = static_cast<uint8_t*>(sb->GetVirAddr());
    context.pixelsBuffer.context = fd;
    context.info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL;
    if (format == GRAPHIC_PIXEL_FMT_RGBA_1010102) {
        context.pixelFormat = PixelFormat::RGBA_1010102;
        context.info.pixelFormat = PixelFormat::RGBA_1010102;
        context.grColorSpaceName = ColorManager::BT2020_HLG;
    } else if (format == GRAPHIC_PIXEL_FMT_RGBA_8888) {
        context.pixelFormat = PixelFormat::RGBA_8888;
        context.info.pixelFormat = PixelFormat::RGBA_8888;
        context.grColorSpaceName = ColorManager::DISPLAY_P3;
    } else if (format == GRAPHIC_PIXEL_FMT_YCBCR_420_SP) {
        context.pixelFormat = PixelFormat::NV12;
        context.info.pixelFormat = PixelFormat::NV12;
        context.grColorSpaceName = ColorManager::DISPLAY_P3;
    } else if (format == GRAPHIC_PIXEL_FMT_YCRCB_420_SP) {
        context.pixelFormat = PixelFormat::NV21;
        context.info.pixelFormat = PixelFormat::NV21;
        context.grColorSpaceName = ColorManager::DISPLAY_P3;
    } else if (format == GRAPHIC_PIXEL_FMT_YCBCR_P010) {
        context.pixelFormat = PixelFormat::YCBCR_P010;
        context.info.pixelFormat = PixelFormat::YCBCR_P010;
        context.grColorSpaceName = ColorManager::BT2020_HLG;
    }
    context.pixelsBuffer.bufferSize = GetByteCount(context, sb->GetSize());
}

static uint32_t AllocSurfaceBuffer(DecodeContext &context, uint32_t format)
{
#if defined(_WIN32) || defined(_APPLE) || defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    IMAGE_LOGE("UnSupport dma mem alloc");
    return ERR_IMAGE_DATA_UNSUPPORT;
#else
    sptr<SurfaceBuffer> sb = SurfaceBuffer::Create();
    IMAGE_LOGD("[ImageSource]AllocBufferForContext requestConfig, sizeInfo.width:%{public}u,height:%{public}u.",
               context.info.size.width, context.info.size.height);
    BufferRequestConfig requestConfig = {
        .width = context.info.size.width,
        .height = context.info.size.height,
        .strideAlignment = 0x8, // set 0x8 as default value to alloc SurfaceBufferImpl
        .format = format,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA | BUFFER_USAGE_MEM_MMZ_CACHE,
        .timeout = 0,
    };
    GSError ret = sb->Alloc(requestConfig);
    bool cond = (ret != GSERROR_OK);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_DMA_NOT_EXIST, "SurfaceBuffer Alloc failed, %{public}s",
        GSErrorStr(ret).c_str());
    void* nativeBuffer = sb.GetRefPtr();
    int32_t err = ImageUtils::SurfaceBuffer_Reference(nativeBuffer);
    cond = (err != OHOS::GSERROR_OK);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_DMA_DATA_ABNORMAL, "NativeBufferReference failed");
    SetContext(context, sb, nativeBuffer, format);
    return SUCCESS;
#endif
}

CM_ColorSpaceType ImageSource::ConvertColorSpaceType(ColorManager::ColorSpaceName colorSpace, bool base)
{
    switch (colorSpace) {
        case ColorManager::ColorSpaceName::ADOBE_RGB :
            return CM_ADOBERGB_FULL;
        case ColorManager::ColorSpaceName::SRGB :
            return CM_SRGB_FULL;
        case ColorManager::ColorSpaceName::SRGB_LIMIT :
            return CM_SRGB_LIMIT;
        case ColorManager::ColorSpaceName::DISPLAY_P3 :
            return CM_P3_FULL;
        case ColorManager::ColorSpaceName::DISPLAY_P3_LIMIT :
            return CM_P3_LIMIT;
        case ColorManager::ColorSpaceName::BT2020 :
        case ColorManager::ColorSpaceName::BT2020_HLG :
            return CM_BT2020_HLG_FULL;
        case ColorManager::ColorSpaceName::BT2020_HLG_LIMIT :
            return CM_BT2020_HLG_LIMIT;
        case ColorManager::ColorSpaceName::BT2020_PQ :
            return CM_BT2020_PQ_FULL;
        case ColorManager::ColorSpaceName::BT2020_PQ_LIMIT :
            return CM_BT2020_PQ_LIMIT;
        default:
            return base ? CM_P3_FULL : CM_BT2020_HLG_FULL;
    }
    return base ? CM_P3_FULL : CM_BT2020_HLG_FULL;
}

static CM_ColorSpaceType ConvertColorSpaceTypeForAiHDR(ColorManager::ColorSpaceName colorSpace)
{
    switch (colorSpace) {
        case ColorManager::ColorSpaceName::SRGB :
            return CM_SRGB_FULL;
        case ColorManager::ColorSpaceName::SRGB_LIMIT :
            return CM_SRGB_LIMIT;
        case ColorManager::ColorSpaceName::DISPLAY_P3 :
            return CM_P3_FULL;
        case ColorManager::ColorSpaceName::DISPLAY_P3_LIMIT :
            return CM_P3_LIMIT;
        case ColorManager::ColorSpaceName::DISPLAY_BT2020_SRGB :
            return CM_DISPLAY_BT2020_SRGB;
        case ColorManager::ColorSpaceName::ADOBE_RGB :
            return CM_ADOBERGB_FULL;
        default:
            return CM_SRGB_FULL;
    }
}

static ColorManager::ColorSpaceName ConvertColorSpaceName(CM_ColorSpaceType colorSpace, bool base)
{
    switch (colorSpace) {
        case CM_SRGB_FULL :
            return ColorManager::SRGB;
        case CM_SRGB_LIMIT :
            return ColorManager::SRGB_LIMIT;
        case CM_P3_FULL :
            return ColorManager::DISPLAY_P3;
        case CM_P3_LIMIT :
            return ColorManager::DISPLAY_P3_LIMIT;
        case CM_BT2020_HLG_FULL :
            return ColorManager::BT2020_HLG;
        case CM_BT2020_HLG_LIMIT :
            return ColorManager::BT2020_HLG_LIMIT;
        case CM_BT2020_PQ_FULL :
            return ColorManager::BT2020_PQ;
        case CM_BT2020_PQ_LIMIT :
            return ColorManager::BT2020_PQ_LIMIT;
        default:
            return base ? ColorManager::DISPLAY_P3 : ColorManager::BT2020_HLG;
    }
    return base ? ColorManager::DISPLAY_P3 : ColorManager::BT2020_HLG;
}
#endif

void ImageSource::SetDmaContextYuvInfo(DecodeContext& context)
{
#if defined(_WIN32) || defined(_APPLE) || defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    IMAGE_LOGD("UnSupport SetContextYuvInfo");
    return;
#else
    if (context.allocatorType != AllocatorType::DMA_ALLOC) {
        IMAGE_LOGD("SetDmaContextYuvInfo allocatorType is not dma");
        return;
    }
    PixelFormat format = context.info.pixelFormat;
    if (!IsYuvFormat(format)) {
        IMAGE_LOGI("SetDmaContextYuvInfo format is not yuv");
        return;
    }
    SurfaceBuffer* surfaceBuffer = static_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
    bool cond = (surfaceBuffer == nullptr);
    CHECK_ERROR_RETURN_LOG(cond, "SetDmaContextYuvInfo surfacebuffer is nullptr");
    OH_NativeBuffer_Planes *planes = nullptr;
    GSError retVal = surfaceBuffer->GetPlanesInfo(reinterpret_cast<void**>(&planes));
    cond = (retVal != OHOS::GSERROR_OK || planes == nullptr);
    CHECK_ERROR_RETURN_LOG(cond, "SetDmaContextYuvInfo, GetPlanesInfo failed retVal:%{public}d", retVal);
    const OH_NativeBuffer_Plane &planeY = planes->planes[0];
    const OH_NativeBuffer_Plane &planeUV =
        planes->planes[(format == PixelFormat::NV21 || format == PixelFormat::YCRCB_P010) ? NUM_2 : NUM_1];
    if (format == PixelFormat::YCRCB_P010 || format == PixelFormat::YCBCR_P010) {
        context.yuvInfo.yStride = planeY.columnStride / NUM_2;
        context.yuvInfo.uvStride = planeUV.columnStride / NUM_2;
        context.yuvInfo.yOffset = planeY.offset / NUM_2;
        context.yuvInfo.uvOffset = planeUV.offset / NUM_2;
    } else {
        context.yuvInfo.yStride = planeY.columnStride;
        context.yuvInfo.uvStride = planeUV.columnStride;
        context.yuvInfo.yOffset = planeY.offset;
        context.yuvInfo.uvOffset = planeUV.offset;
    }
    context.yuvInfo.imageSize = context.info.size;
    context.yuvInfo.yWidth = static_cast<uint32_t>(context.info.size.width);
    context.yuvInfo.yHeight = static_cast<uint32_t>(context.info.size.height);
    context.yuvInfo.uvWidth = static_cast<uint32_t>((context.info.size.width + 1) / NUM_2);
    context.yuvInfo.uvHeight = static_cast<uint32_t>((context.info.size.height + 1) / NUM_2);
    IMAGE_LOGD("SetDmaContextYuvInfo format:%{public}d, yStride:%{public}d, uvStride:%{public}d, yOffset:%{public}d,"
        "uvOffset:%{public}d, imageSize:%{public}d-%{public}d", format, context.yuvInfo.yStride,
        context.yuvInfo.uvStride, context.yuvInfo.yOffset, context.yuvInfo.uvOffset,
        context.yuvInfo.imageSize.width, context.yuvInfo.imageSize.height);
#endif
}

DecodeContext ImageSource::HandleSingleHdrImage(ImageHdrType decodedHdrType,
    DecodeContext& context, ImagePlugin::PlImageInfo& plInfo)
{
    SetDmaContextYuvInfo(context);
#if defined(_WIN32) || defined(_APPLE) || defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    IMAGE_LOGE("UnSupport HandleSingleHdrImage");
    return context;
#else
    bool cond = context.allocatorType != AllocatorType::DMA_ALLOC;
    CHECK_ERROR_RETURN_RET(cond, context);
    sptr<SurfaceBuffer> hdrSptr(reinterpret_cast<SurfaceBuffer*>(context.pixelsBuffer.context));
    HdrMetadata metadata = mainDecoder_->GetHdrMetadata(decodedHdrType);
    CM_ColorSpaceType baseCmColor = ConvertColorSpaceType(context.grColorSpaceName, true);
    VpeUtils::SetSurfaceBufferInfo(hdrSptr, false, decodedHdrType, baseCmColor, metadata);
    if (opts_.desiredDynamicRange == DecodeDynamicRange::SDR) {
        DecodeContext sdrCtx;
        sdrCtx.info.size.width = plInfo.size.width;
        sdrCtx.info.size.height = plInfo.size.height;
        sdrCtx.hdrType = ImageHdrType::SDR;
        sdrCtx.outInfo.size = sdrCtx.info.size;
        auto formatSearch = SINGLE_HDR_CONVERT_FORMAT_MAP.find(opts_.desiredPixelFormat);
        auto allocFormat =
            (formatSearch != SINGLE_HDR_CONVERT_FORMAT_MAP.end()) ? formatSearch->second : GRAPHIC_PIXEL_FMT_RGBA_8888;
        uint32_t res = AllocSurfaceBuffer(sdrCtx, allocFormat);
        cond = res != SUCCESS;
        CHECK_INFO_RETURN_RET_LOG(cond, context, "single hdr convert to sdr,alloc surfacebuffer failed");
        sptr<SurfaceBuffer> sdr(reinterpret_cast<SurfaceBuffer*>(sdrCtx.pixelsBuffer.context));
        if (DecomposeImage(hdrSptr, sdr)) {
            FreeContextBuffer(context.freeFunc, context.allocatorType, context.pixelsBuffer);
            plInfo = sdrCtx.info;
            SetDmaContextYuvInfo(sdrCtx);
            return sdrCtx;
        }
        FreeContextBuffer(sdrCtx.freeFunc, sdrCtx.allocatorType, sdrCtx.pixelsBuffer);
    }
    return context;
#endif
}

DecodeContext ImageSource::HandleDualHdrImage(ImageHdrType decodedHdrType, ImageInfo info,
    DecodeContext& context, ImagePlugin::PlImageInfo& plInfo)
{
    DecodeContext hdrContext;
    hdrContext.hdrType = decodedHdrType;
    hdrContext.info.size = plInfo.size;
    hdrContext.allocatorType = AllocatorType::DMA_ALLOC;
    hdrContext.photoDesiredPixelFormat = context.photoDesiredPixelFormat;
    hdrContext.isCreateWideGamutSdrPixelMap = context.isCreateWideGamutSdrPixelMap;
    float scale = GetScaleSize(info, opts_);
    if (decodedHdrType > ImageHdrType::SDR && ApplyGainMap(decodedHdrType, context, hdrContext, scale)) {
        FreeContextBuffer(context.freeFunc, context.allocatorType, context.pixelsBuffer);
        plInfo = hdrContext.info;
        hdrContext.outInfo.size = hdrContext.info.size;
        return hdrContext;
    }
    context.hdrType = ImageHdrType::SDR;
    return context;
}

DecodeContext ImageSource::DecodeImageDataToContext(uint32_t index, ImageInfo info, ImagePlugin::PlImageInfo& plInfo,
                                                    uint32_t& errorCode)
{
    DecodeContext context = InitDecodeContext(opts_, info, preference_, hasDesiredSizeOptions, plInfo);
    context.isAppUseAllocator = opts_.isAppUseAllocator;
    ImageHdrType decodedHdrType = context.hdrType;
    context.isCreateWideGamutSdrPixelMap = opts_.isCreateWideGamutSdrPixelMap;
    context.grColorSpaceName = mainDecoder_->GetPixelMapColorSpace().GetColorSpaceName();
    errorCode = mainDecoder_->Decode(index, context);
    if (plInfo.size.width != context.outInfo.size.width || plInfo.size.height != context.outInfo.size.height) {
        // hardware decode success, update plInfo.size
        IMAGE_LOGI("hardware decode success, soft decode dstInfo:(%{public}u, %{public}u), use hardware dstInfo:"
            "(%{public}u, %{public}u)", plInfo.size.width, plInfo.size.height, context.outInfo.size.width,
            context.outInfo.size.height);
        plInfo.size = context.outInfo.size;
    }
    context.info = plInfo;
    ninePatchInfo_.ninePatch = context.ninePatchContext.ninePatch;
    ninePatchInfo_.patchSize = context.ninePatchContext.patchSize;
    if (errorCode != SUCCESS) {
        FreeContextBuffer(context.freeFunc, context.allocatorType, context.pixelsBuffer);
        return context;
    }
    IMAGE_LOGD("Decode success, context out size: (%{public}d, %{public}d), scale: %{public}f",
        plInfo.size.width, plInfo.size.height, (static_cast<float>(plInfo.size.width) / info.size.width));
    if (IsSingleHdrImage(decodedHdrType)) {
        return HandleSingleHdrImage(decodedHdrType, context, plInfo);
    }
    if (IsDualHdrImage(decodedHdrType)) {
        return HandleDualHdrImage(decodedHdrType, info, context, plInfo);
    }
    return context;
}

uint32_t ImageSource::SetGainMapDecodeOption(std::unique_ptr<AbsImageDecoder>& decoder, PlImageInfo& plInfo,
                                             float scale)
{
    ImageInfo info;
    Size size;
    uint32_t errorCode = decoder->GetImageSize(FIRST_FRAME, size);
    info.size.width = size.width;
    info.size.height = size.height;
    if (errorCode != SUCCESS || !IsSizeVailed({size.width, size.height})) {
        errorCode = ERR_IMAGE_DATA_ABNORMAL;
        return errorCode;
    }
    Size wantSize = info.size;
    if (scale > 0 && scale < 1.0) {
        wantSize.width = info.size.width * scale;
        wantSize.height = info.size.height * scale;
    }
    DecodeOptions opts;
    TransformSizeWithDensity(info.size, sourceInfo_.baseDensity, wantSize, opts_.fitDensity, opts.desiredSize);
    PixelDecodeOptions plOptions;
    CopyOptionsToPlugin(opts, plOptions);
    plOptions.desiredPixelFormat = PixelFormat::RGBA_8888;
    errorCode = decoder->SetDecodeOptions(FIRST_FRAME, plOptions, plInfo);
    return errorCode;
}

bool GetStreamData(std::unique_ptr<SourceStream>& sourceStream, uint8_t* streamBuffer, uint32_t streamSize)
{
    bool cond = (streamBuffer == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "GetStreamData streamBuffer is nullptr");
    uint32_t readSize = 0;
    uint32_t savedPosition = sourceStream->Tell();
    sourceStream->Seek(0);
    bool result = sourceStream->Read(streamSize, streamBuffer, streamSize, readSize);
    sourceStream->Seek(savedPosition);
    cond = (!result || (readSize != streamSize));
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "sourceStream read data failed");
    return true;
}

bool ImageSource::DecodeJpegGainMap(ImageHdrType hdrType, float scale, DecodeContext& gainMapCtx, HdrMetadata& metadata)
{
    ImageTrace imageTrace("ImageSource::DecodeJpegGainMap hdrType:%d, scale:%d", hdrType, scale);
    uint32_t gainMapOffset = mainDecoder_->GetGainMapOffset();
    uint32_t streamSize = sourceStreamPtr_->GetStreamSize();
    bool cond = gainMapOffset == 0 || gainMapOffset > streamSize || streamSize == 0;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "[ImageSource] decode jpeg gainmap failed, gainmap offset is %{public}d"
        " stream size is %{public}d", gainMapOffset, streamSize);
    uint8_t* streamBuffer = sourceStreamPtr_->GetDataPtr();
    if (sourceStreamPtr_->GetStreamType() != ImagePlugin::BUFFER_SOURCE_TYPE) {
        streamBuffer = new (std::nothrow) uint8_t[streamSize];
        if (!GetStreamData(sourceStreamPtr_, streamBuffer, streamSize)) {
            delete[] streamBuffer;
            return false;
        }
    }
    std::unique_ptr<InputDataStream> gainMapStream =
        BufferSourceStream::CreateSourceStream((streamBuffer + gainMapOffset), (streamSize - gainMapOffset));
    if (sourceStreamPtr_->GetStreamType() != ImagePlugin::BUFFER_SOURCE_TYPE) {
        delete[] streamBuffer;
    }
    CHECK_ERROR_RETURN_RET_LOG(gainMapStream == nullptr, false, "[ImageSource] create gainmap stream fail, gainmap"
        " offset is %{public}d", gainMapOffset);
    uint32_t errorCode = 0;
    jpegGainmapDecoder_ = std::unique_ptr<AbsImageDecoder>(
        DoCreateDecoder(InnerFormat::IMAGE_EXTENDED_CODEC, pluginServer_, *gainMapStream, errorCode));
    cond = (jpegGainmapDecoder_ == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "HDR-IMAGE create gainmap decoder fail");
    PlImageInfo gainMapInfo;
    errorCode = SetGainMapDecodeOption(jpegGainmapDecoder_, gainMapInfo, scale);
    cond = (errorCode != SUCCESS);
    CHECK_ERROR_RETURN_RET(cond, false);
    gainMapCtx.allocatorType = AllocatorType::DMA_ALLOC;
    errorCode = jpegGainmapDecoder_->Decode(FIRST_FRAME, gainMapCtx);
    if (gainMapInfo.size.width != gainMapCtx.outInfo.size.width ||
        gainMapInfo.size.height != gainMapCtx.outInfo.size.height) {
        // hardware decode success, update gainMapInfo.size
        gainMapInfo.size = gainMapCtx.outInfo.size;
    }
    gainMapCtx.info = gainMapInfo;
    if (errorCode != SUCCESS) {
        IMAGE_LOGE("[ImageSource] decode gainmap fail, error code is %{public}d", errorCode);
        FreeContextBuffer(gainMapCtx.freeFunc, gainMapCtx.allocatorType, gainMapCtx.pixelsBuffer);
        return false;
    }
    metadata = jpegGainmapDecoder_->GetHdrMetadata(hdrType);
    IMAGE_LOGI("HDR-IMAGE decode jpeg gainmap success, offset=%{public}u, size=%{public}dx%{public}d, "
        "scale=%{public}.2f, hdrType=%{public}d", gainMapOffset, gainMapCtx.outInfo.size.width,
        gainMapCtx.outInfo.size.height, scale, hdrType);
    return true;
}

bool ImageSource::ApplyGainMap(ImageHdrType hdrType, DecodeContext& baseCtx, DecodeContext& hdrCtx, float scale)
{
    string format = GetExtendedCodecMimeType(mainDecoder_.get());
    if (format != IMAGE_JPEG_FORMAT && format != IMAGE_HEIF_FORMAT && format != IMAGE_HEIC_FORMAT) {
        return false;
    }
    DecodeContext gainMapCtx;
    HdrMetadata metadata;
    if (format == IMAGE_HEIF_FORMAT || format == IMAGE_HEIC_FORMAT) {
        ImageTrace imageTrace("ImageSource decode heif gainmap hdrType:%d, scale:%d", hdrType, scale);
        if (ImageUtils::IsYuvFormat(baseCtx.info.pixelFormat)) {
            gainMapCtx.info.pixelFormat = baseCtx.info.pixelFormat;
        }
        bool cond = !mainDecoder_->DecodeHeifGainMap(gainMapCtx);
        CHECK_INFO_RETURN_RET_LOG(cond, false, "[ImageSource] heif get gainmap failed");
        metadata = mainDecoder_->GetHdrMetadata(hdrType);
    } else if (!DecodeJpegGainMap(hdrType, scale, gainMapCtx, metadata)) {
        IMAGE_LOGI("[ImageSource] jpeg get gainmap failed");
        return false;
    }
    if (baseCtx.isCreateWideGamutSdrPixelMap &&
        metadata.extendMeta.metaISO.gainmapChannelNum == GAINMAP_CHANNEL_NUM_ONE) {
        IMAGE_LOGI("HDR-IMAGE wideGamut get one channel gainmap");
        return false;
    }
    mainDecoder_->ValidateAndCorrectMetaData(metadata);
    IMAGE_LOGD("HDR-IMAGE get hdr metadata, extend flag is %{public}d, static size is %{public}zu,"
        "dynamic metadata size is %{public}zu",
        metadata.extendMetaFlag, metadata.staticMetadata.size(), metadata.dynamicMetadata.size());
    bool result = ComposeHdrImage(hdrType, baseCtx, gainMapCtx, hdrCtx, metadata);
    FreeContextBuffer(gainMapCtx.freeFunc, gainMapCtx.allocatorType, gainMapCtx.pixelsBuffer);
    return result;
}

#if !defined(_WIN32) && !defined(_APPLE) && !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
void ImageSource::SetVividMetaColor(HdrMetadata& metadata,
    CM_ColorSpaceType base, CM_ColorSpaceType gainmap, CM_ColorSpaceType hdr)
{
    metadata.extendMeta.baseColorMeta.baseColorPrimary = static_cast<uint32_t>(base) & 0xFF;
    metadata.extendMeta.gainmapColorMeta.enhanceDataColorPrimary = static_cast<uint32_t>(gainmap) & 0xFF;
    metadata.extendMeta.gainmapColorMeta.combineColorPrimary = static_cast<uint32_t>(gainmap) & 0xFF;
    metadata.extendMeta.gainmapColorMeta.alternateColorPrimary = static_cast<uint32_t>(hdr) & 0xFF;
}

static CM_HDR_Metadata_Type GetHdrMediaType(HdrMetadata& metadata)
{
    CM_HDR_Metadata_Type hdrMetadataType = static_cast<CM_HDR_Metadata_Type>(metadata.hdrMetadataType);
    switch (hdrMetadataType) {
        case CM_VIDEO_HLG:
        case CM_VIDEO_HDR10:
        case CM_VIDEO_HDR_VIVID:
            return CM_IMAGE_HDR_VIVID_SINGLE;
        default:
            break;
    }
    return hdrMetadataType;
}

static void ApplyMemoryForHdr(DecodeContext& hdrCtx, CM_ColorSpaceType hdrCmColor,
    ImageHdrType hdrType, const std::shared_ptr<PixelMap> &reusePixelmap)
{
#if !defined(CROSS_PLATFORM)
    hdrCtx.grColorSpaceName = ConvertColorSpaceName(hdrCmColor, false);
    CM_HDR_Metadata_Type type;
    if (hdrType == ImageHdrType::HDR_VIVID_DUAL || hdrType == ImageHdrType::HDR_CUVA) {
        type = CM_IMAGE_HDR_VIVID_SINGLE;
    } else if (hdrType == ImageHdrType::HDR_ISO_DUAL) {
        type = CM_IMAGE_HDR_ISO_SINGLE;
    }
    sptr<SurfaceBuffer> surfaceBuf(reinterpret_cast<SurfaceBuffer*>(reusePixelmap->GetFd()));
    VpeUtils::SetSbMetadataType(surfaceBuf, type);
    VpeUtils::SetSbColorSpaceType(surfaceBuf, hdrCmColor);
#endif
}

static uint32_t AllocHdrSurfaceBuffer(DecodeContext& context, ImageHdrType hdrType, CM_ColorSpaceType color,
                                      const std::shared_ptr<PixelMap> &reusePixelmap)
{
#if defined(_WIN32) || defined(_APPLE) || defined(ANDROID_PLATFORM) || defined(IOS_PLATFORM)
    IMAGE_LOGE("UnSupport dma mem alloc");
    return ERR_IMAGE_DATA_UNSUPPORT;
#else
    if (ImageUtils::IsHdrPixelMapReuseSuccess(context, context.info.size.width, context.info.size.height,
        reusePixelmap)) {
        ApplyMemoryForHdr(context, color, hdrType, reusePixelmap);
        IMAGE_LOGI("HDR-IMAGE reusePixelmap success");
    }
    sptr<SurfaceBuffer> sb = SurfaceBuffer::Create();
    auto hdrPixelFormat = GRAPHIC_PIXEL_FMT_RGBA_1010102;
    if (context.photoDesiredPixelFormat == PixelFormat::YCBCR_P010) {
        hdrPixelFormat = GRAPHIC_PIXEL_FMT_YCBCR_P010;
    }
    BufferRequestConfig requestConfig = {
        .width = context.info.size.width,
        .height = context.info.size.height,
        .strideAlignment = context.info.size.width,
        .format = hdrPixelFormat,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA | BUFFER_USAGE_MEM_MMZ_CACHE,
        .timeout = 0,
    };
    GSError ret = sb->Alloc(requestConfig);
    bool cond = (ret != GSERROR_OK);
    CHECK_ERROR_RETURN_RET(cond, ERR_DMA_NOT_EXIST);
    void* nativeBuffer = sb.GetRefPtr();
    int32_t err = ImageUtils::SurfaceBuffer_Reference(nativeBuffer);
    cond = (err != OHOS::GSERROR_OK);
    CHECK_ERROR_RETURN_RET(cond, ERR_DMA_DATA_ABNORMAL);
    SetContext(context, sb, nativeBuffer, hdrPixelFormat);
    context.grColorSpaceName = ConvertColorSpaceName(color, false);
    CM_HDR_Metadata_Type type;
    if (hdrType == ImageHdrType::HDR_VIVID_DUAL || hdrType == ImageHdrType::HDR_CUVA) {
        type = CM_IMAGE_HDR_VIVID_SINGLE;
    } else if (hdrType == ImageHdrType::HDR_ISO_DUAL) {
        type = CM_IMAGE_HDR_ISO_SINGLE;
    }
    VpeUtils::SetSbMetadataType(sb, type);
    VpeUtils::SetSbColorSpaceType(sb, color);
    return SUCCESS;
#endif
}
#endif

bool ImageSource::ComposeHdrImage(ImageHdrType hdrType, DecodeContext& baseCtx, DecodeContext& gainMapCtx,
                                  DecodeContext& hdrCtx, HdrMetadata metadata)
{
#if defined(_WIN32) || defined(_APPLE) || defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    IMAGE_LOGE("unsupport hdr");
    return false;
#else
    ImageTrace imageTrace("ImageSource::ComposeHdrImage hdr type is %d", hdrType);
    if (baseCtx.allocatorType != AllocatorType::DMA_ALLOC || gainMapCtx.allocatorType != AllocatorType::DMA_ALLOC) {
        return false;
    }
    CM_ColorSpaceType baseCmColor = ConvertColorSpaceType(baseCtx.grColorSpaceName, true);
    // base image
    sptr<SurfaceBuffer> baseSptr(reinterpret_cast<SurfaceBuffer*>(baseCtx.pixelsBuffer.context));
    VpeUtils::SetSurfaceBufferInfo(baseSptr, false, hdrType, baseCmColor, metadata);
    // gainmap image
    sptr<SurfaceBuffer> gainmapSptr(reinterpret_cast<SurfaceBuffer*>(gainMapCtx.pixelsBuffer.context));
    CM_ColorSpaceType hdrCmColor = CM_BT2020_HLG_FULL;
    CM_ColorSpaceType gainmapCmColor = metadata.extendMeta.metaISO.useBaseColorFlag == 0x01 ? baseCmColor : hdrCmColor;
    IMAGE_LOGD("ComposeHdrImage color flag = %{public}d, gainmapChannelNum = %{public}d",
        metadata.extendMeta.metaISO.useBaseColorFlag, metadata.extendMeta.metaISO.gainmapChannelNum);
    SetVividMetaColor(metadata, baseCmColor, gainmapCmColor, hdrCmColor);
    VpeUtils::SetSurfaceBufferInfo(gainmapSptr, true, hdrType, gainmapCmColor, metadata);
    SetXmageMetadataToGainmap(gainmapSptr);
    // alloc hdr image
    uint32_t errorCode = AllocHdrSurfaceBuffer(hdrCtx, hdrType, hdrCmColor, opts_.reusePixelmap);
    bool cond = (errorCode != SUCCESS);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "HDR SurfaceBuffer Alloc failed, %{public}d", errorCode);
    sptr<SurfaceBuffer> hdrSptr(reinterpret_cast<SurfaceBuffer*>(hdrCtx.pixelsBuffer.context));
    SpecialSetComposeBuffer(baseCtx, baseSptr, gainmapSptr, hdrSptr, metadata);
    VpeSurfaceBuffers buffers = {
        .sdr = baseSptr,
        .gainmap = gainmapSptr,
        .hdr = hdrSptr,
    };
    std::unique_ptr<VpeUtils> utils = std::make_unique<VpeUtils>();
    int32_t res = utils->ColorSpaceConverterComposeImage(buffers, hdrType == ImageHdrType::HDR_CUVA);
    string format = GetExtendedCodecMimeType(mainDecoder_.get());
    if (format == IMAGE_JPEG_FORMAT && isHdrCanvas_) {
        VpeUtils::SetSbMetadataType(hdrSptr, HDI::Display::Graphic::Common::V2_2::CM_IMAGE_HDR_CANVAS);
    }
    if (res != VPE_ERROR_OK) {
        IMAGE_LOGE("[ImageSource] composeImage failed, res: %{public}d", res);
        FreeContextBuffer(hdrCtx.freeFunc, hdrCtx.allocatorType, hdrCtx.pixelsBuffer);
        return false;
    }
    ImageUtils::DumpHdrBufferEnabled(buffers.hdr, "PixelMap-HDR-Composed");
    SetDmaContextYuvInfo(hdrCtx);
    if (GetHdrMediaType(metadata) == CM_IMAGE_HDR_VIVID_SINGLE) {
        VpeUtils::SetSbMetadataType(hdrSptr, static_cast<CM_HDR_Metadata_Type>(metadata.hdrMetadataType));
    }
    return true;
#endif
}

uint32_t ImageSource::RemoveImageProperties(std::shared_ptr<MetadataAccessor> metadataAccessor,
                                            const std::set<std::string> &keys)
{
    bool cond = (metadataAccessor == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA,
                               "Failed to create image accessor when attempting to modify image property.");
    uint32_t ret = CreatExifMetadataByImageSource();
    cond = ret != SUCCESS;
    CHECK_ERROR_RETURN_RET_LOG(cond, ret, "Failed to create ExifMetadata.");

    bool deletFlag = false;
    for (auto key: keys) {
        bool result = exifMetadata_->RemoveEntry(key);
        deletFlag |= result;
    }

    cond = !deletFlag;
    ret = ERR_MEDIA_NO_EXIF_DATA;
    CHECK_ERROR_RETURN_RET(cond, ret);

    metadataAccessor->Set(exifMetadata_);
    return metadataAccessor->Write();
}

#if !defined(_WIN32) && !defined(_APPLE) && !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
static bool CopyRGBAToSurfaceBuffer(const DecodeContext& context, sptr<SurfaceBuffer>& sb, PlImageInfo plInfo)
{
    bool cond = (context.info.pixelFormat != PixelFormat::RGBA_8888 &&
        context.info.pixelFormat != PixelFormat::BGRA_8888);
    CHECK_ERROR_RETURN_RET(cond, false);
    uint8_t* srcRow = static_cast<uint8_t*>(context.pixelsBuffer.buffer);
    uint8_t* dstRow = static_cast<uint8_t*>(sb->GetVirAddr());
    cond = srcRow == nullptr || dstRow == nullptr;
    CHECK_ERROR_RETURN_RET(cond, false);
    cond = sb->GetStride() < 0;
    CHECK_ERROR_RETURN_RET(cond, false);
    uint64_t dstStride = static_cast<uint64_t>(sb->GetStride());
    uint64_t srcStride = static_cast<uint64_t>(plInfo.size.width * NUM_4);
    uint32_t dstHeight = static_cast<uint32_t>(plInfo.size.height);
    for (uint32_t i = 0; i < dstHeight; i++) {
        errno_t err = memcpy_s(dstRow, dstStride, srcRow, srcStride);
        cond = err != EOK;
        CHECK_ERROR_RETURN_RET_LOG(cond, false, "copy data failed");
        srcRow += srcStride;
        dstRow += dstStride;
    }
    return true;
}

static bool CopyYUVToSurfaceBuffer(const DecodeContext& context, sptr<SurfaceBuffer>& buffer, PlImageInfo plInfo)
{
    bool cond = context.info.pixelFormat != PixelFormat::NV12 &&
        context.info.pixelFormat != PixelFormat::NV21;
    CHECK_ERROR_RETURN_RET(cond, false);
    uint8_t* srcRow = static_cast<uint8_t*>(context.pixelsBuffer.buffer);
    uint8_t* dstRow = static_cast<uint8_t*>(buffer->GetVirAddr());
    size_t dstSize = buffer->GetSize();
    cond = (buffer->GetStride() < 0);
    CHECK_ERROR_RETURN_RET(cond, false);
    size_t dstStride = static_cast<size_t>(buffer->GetStride());
    YUVDataInfo yuvDataInfo = context.yuvInfo;
    IMAGE_LOGD("[ImageSource] CopyYUVToSurfaceBuffer yHeight = %{public}d, uvHeight = %{public}d,"
        "yStride = %{public}d, uvStride = %{public}d, dstSize = %{public}zu, dstStride = %{public}d",
        yuvDataInfo.yHeight, yuvDataInfo.uvHeight, yuvDataInfo.yStride, yuvDataInfo.uvStride,
        dstSize, buffer->GetStride());
    for (uint32_t i = 0; i < yuvDataInfo.yHeight; ++i) {
        if (memcpy_s(dstRow, dstSize, srcRow, yuvDataInfo.yStride) != EOK) {
            return false;
        }
        dstRow += dstStride;
        dstSize -= dstStride;
        srcRow += yuvDataInfo.yStride;
    }
    for (uint32_t i = 0; i < yuvDataInfo.uvHeight; ++i) {
        if (memcpy_s(dstRow, dstSize, srcRow, yuvDataInfo.uvStride) != EOK) {
            return false;
        }
        dstRow += dstStride;
        dstSize -= dstStride;
        srcRow += yuvDataInfo.uvStride;
    }
    return true;
}

static void SetResLogBuffer(sptr<SurfaceBuffer>& baseSptr, sptr<SurfaceBuffer>& gainmapSptr,
    sptr<SurfaceBuffer>& hdrSptr)
{
    VpeUtils::SetSurfaceBufferInfo(baseSptr, CM_BT709_LIMIT);
    VpeUtils::SetSurfaceBufferInfo(gainmapSptr, CM_BT709_LIMIT);
    VpeUtils::SetSurfaceBufferInfo(hdrSptr, CM_BT709_LIMIT);
    VpeUtils::SetSbMetadataType(baseSptr, CM_IMAGE_HDR_VIVID_DUAL);
    VpeUtils::SetSbMetadataType(gainmapSptr, CM_IMAGE_HDR_VIVID_DUAL);
    VpeUtils::SetSbMetadataType(hdrSptr, CM_IMAGE_HDR_VIVID_SINGLE);
}

void ImageSource::SetXmageMetadataToGainmap(sptr<SurfaceBuffer>& gainmapSptr)
{
    if (!hasValidXmageCoords_) {
        return;
    }
    std::vector<uint8_t> metaDataVec(sizeof(XmageCoordinateMetadata));
    int32_t memCpyRes = memcpy_s(metaDataVec.data(), metaDataVec.size(),
        &coordMetadata_, sizeof(XmageCoordinateMetadata));
    if (memCpyRes != EOK) {
        IMAGE_LOGE("ImageSource::SetXmageMetadataToGainmap copy xmage coordinate metadata failed");
        return;
    }
    bool setMetaRes = VpeUtils::SetSbStaticMetadata(gainmapSptr, metaDataVec);
    if (!setMetaRes) {
        IMAGE_LOGE("ImageSource::SetXmageMetadataToGainmap set xmage coordinate metadata failed");
    } else {
        IMAGE_LOGD("ImageSource::SetXmageMetadataToGainmap set xmage coordinate metadata success");
    }
}

void ImageSource::SpecialSetComposeBuffer(DecodeContext &baseCtx, sptr<SurfaceBuffer>& baseSptr,
    sptr<SurfaceBuffer>& gainmapSptr, sptr<SurfaceBuffer>& hdrSptr, HdrMetadata& metadata)
{
    // videoHdrImage special process
    CM_HDR_Metadata_Type videoToImageHdrType = GetHdrMediaType(metadata);
    bool isVideoMetaDataType = videoToImageHdrType == CM_IMAGE_HDR_VIVID_SINGLE;
    if (isVideoMetaDataType) {
        IMAGE_LOGI("HDR-IMAGE set video hdr type");
        VpeUtils::SetSbMetadataType(gainmapSptr, videoToImageHdrType);
    }
    // logHdrImage special process
    if (sourceHdrType_ == ImageHdrType::HDR_LOG_DUAL) {
        SetResLogBuffer(baseSptr, gainmapSptr, hdrSptr);
    }
    // wideGamutSdr special process
    if (baseCtx.isCreateWideGamutSdrPixelMap) {
        VpeUtils::SetSbColorSpaceType(hdrSptr, CM_DISPLAY_BT2020_SRGB);
    }
    ImageUtils::DumpHdrBufferEnabled(baseSptr, "PixelMap-SDR-tobeComposed");
    ImageUtils::DumpHdrBufferEnabled(gainmapSptr, "PixelMap-GAINMAP-tobeComposed");
    ImageUtils::DumpHdrExtendMetadataEnabled(gainmapSptr, "PixelMap-GAINMAP-ExtendMetadata-tobeComposed");
    ImageUtils::DumpSurfaceBufferAllKeysEnabled(gainmapSptr, "PixelMap-GAINMAP-AllKeys-tobeComposed");
}

static uint32_t CopyContextIntoSurfaceBuffer(Size dstSize, const DecodeContext &context, DecodeContext &dstCtx,
    ImagePlugin::PlImageInfo& plInfo)
{
#if defined(_WIN32) || defined(_APPLE) || defined(ANDROID_PLATFORM) || defined(IOS_PLATFORM)
    IMAGE_LOGE("UnSupport dma mem alloc");
    return ERR_IMAGE_DATA_UNSUPPORT;
#else
    sptr<SurfaceBuffer> sb = SurfaceBuffer::Create();
    IMAGE_LOGD("[ImageSource]CopyContextIntoSurfaceBuffer requestConfig, sizeInfo.width:%{public}u,height:%{public}u.",
        context.info.size.width, context.info.size.height);
    GraphicPixelFormat format = GRAPHIC_PIXEL_FMT_RGBA_8888;
    if (context.info.pixelFormat == PixelFormat::NV21) {
        format = GraphicPixelFormat::GRAPHIC_PIXEL_FMT_YCRCB_420_SP;
    } else if (context.info.pixelFormat == PixelFormat::NV12) {
        format = GraphicPixelFormat::GRAPHIC_PIXEL_FMT_YCBCR_420_SP;
    } else if (context.info.pixelFormat == PixelFormat::BGRA_8888) {
        format = GraphicPixelFormat::GRAPHIC_PIXEL_FMT_BGRA_8888;
    } else if (context.info.pixelFormat != PixelFormat::RGBA_8888) {
        IMAGE_LOGI("CopyContextIntoSurfaceBuffer pixelformat %{public}d is unsupport", context.pixelFormat);
        return ERR_IMAGE_DATA_UNSUPPORT;
    }
    BufferRequestConfig requestConfig = {
        .width = context.info.size.width,
        .height = context.info.size.height,
        .strideAlignment = 0x8, // set 0x8 as default value to alloc SurfaceBufferImpl
        .format = format, // PixelFormat
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA | BUFFER_USAGE_MEM_MMZ_CACHE,
        .timeout = 0,
        .colorGamut = GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB,
        .transform = GraphicTransformType::GRAPHIC_ROTATE_NONE,
    };
    GSError ret = sb->Alloc(requestConfig);
    bool cond = (ret != GSERROR_OK);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_DMA_NOT_EXIST,
        "SurfaceBuffer Alloc failed, %{public}s", GSErrorStr(ret).c_str());
    void* nativeBuffer = sb.GetRefPtr();
    int32_t err = ImageUtils::SurfaceBuffer_Reference(nativeBuffer);
    cond = (err != OHOS::GSERROR_OK);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_DMA_DATA_ABNORMAL, "NativeBufferReference failed");
    cond = ((!CopyRGBAToSurfaceBuffer(context, sb, plInfo)) && (!CopyYUVToSurfaceBuffer(context, sb, plInfo)));
    CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_DATA_UNSUPPORT);
    SetContext(dstCtx, sb, nativeBuffer, format);
    return SUCCESS;
#endif
}

static uint32_t DoAiHdrProcess(sptr<SurfaceBuffer> &input, DecodeContext &hdrCtx,
                               CM_ColorSpaceType cmColorSpaceType)
{
    VpeUtils::SetSbMetadataType(input, CM_METADATA_NONE);
    VpeUtils::SetSurfaceBufferInfo(input, cmColorSpaceType);
    hdrCtx.info.size.width = input->GetWidth();
    hdrCtx.info.size.height = input->GetHeight();
    auto hdrPixelFormat = GRAPHIC_PIXEL_FMT_RGBA_1010102;
    if (hdrCtx.photoDesiredPixelFormat == PixelFormat::YCBCR_P010) {
        hdrPixelFormat = GRAPHIC_PIXEL_FMT_YCBCR_P010;
    }
    uint32_t res = AllocSurfaceBuffer(hdrCtx, hdrPixelFormat);
    bool cond = (res != SUCCESS);
    CHECK_ERROR_RETURN_RET_LOG(cond, res, "HDR SurfaceBuffer Alloc failed, %{public}d", res);

    sptr<SurfaceBuffer> output = reinterpret_cast<SurfaceBuffer*>(hdrCtx.pixelsBuffer.context);
    VpeUtils::SetSbMetadataType(output, CM_IMAGE_HDR_VIVID_SINGLE);
    VpeUtils::SetSbColorSpaceDefault(output);

    std::unique_ptr<VpeUtils> utils = std::make_unique<VpeUtils>();
    ImageUtils::DumpHdrBufferEnabled(input, "PixelMap-AIprocess-input");
    int32_t vpeProcessErrCode = utils->ColorSpaceConverterImageProcess(input, output);
    ImageUtils::DumpHdrBufferEnabled(output, "PixelMap-AIprocess-output");
    if (vpeProcessErrCode != VPE_ERROR_OK) {
        IMAGE_LOGE("[ImageSource]DoAiHdrProcess ColorSpaceConverterImageProcess failed! %{public}d", vpeProcessErrCode);
        res = ERR_IMAGE_AI_UNSUPPORTED;
        FreeContextBuffer(hdrCtx.freeFunc, hdrCtx.allocatorType, hdrCtx.pixelsBuffer);
    } else {
        IMAGE_LOGD("[ImageSource]DoAiHdrProcess ColorSpaceConverterImageProcess Succ!");
        hdrCtx.hdrType = ImageHdrType::HDR_VIVID_SINGLE;
        hdrCtx.outInfo.size.width = output->GetWidth();
        hdrCtx.outInfo.size.height = output->GetHeight();
        if (hdrCtx.photoDesiredPixelFormat == PixelFormat::YCBCR_P010) {
            hdrCtx.pixelFormat = PixelFormat::YCBCR_P010;
            hdrCtx.info.pixelFormat = PixelFormat::YCBCR_P010;
        } else {
            hdrCtx.pixelFormat = PixelFormat::RGBA_1010102;
            hdrCtx.info.pixelFormat = PixelFormat::RGBA_1010102;
        }
        hdrCtx.allocatorType = AllocatorType::DMA_ALLOC;
    }
    return res;
}

static uint32_t AiSrProcess(sptr<SurfaceBuffer> &input, DecodeContext &aisrCtx)
{
    uint32_t res = AllocSurfaceBuffer(aisrCtx, input->GetFormat());
    bool cond = (res != SUCCESS);
    CHECK_ERROR_RETURN_RET_LOG(cond, res, "HDR SurfaceBuffer Alloc failed, %{public}d", res);
    sptr<SurfaceBuffer> output = reinterpret_cast<SurfaceBuffer*>(aisrCtx.pixelsBuffer.context);
    std::unique_ptr<VpeUtils> utils = std::make_unique<VpeUtils>();
    int32_t vpeProcessErrCode = utils->DetailEnhancerImageProcess(input, output,
        static_cast<int32_t>(aisrCtx.resolutionQuality));
    if (vpeProcessErrCode != VPE_ERROR_OK) {
        IMAGE_LOGE("[ImageSource]AiSrProcess DetailEnhancerImage Processed failed! %{public}d", vpeProcessErrCode);
        res = ERR_IMAGE_AI_UNSUPPORTED;
        FreeContextBuffer(aisrCtx.freeFunc, aisrCtx.allocatorType, aisrCtx.pixelsBuffer);
    } else {
        aisrCtx.outInfo.size.width = output->GetSurfaceBufferWidth();
        aisrCtx.outInfo.size.height = output->GetSurfaceBufferHeight();
        aisrCtx.yuvInfo.imageSize.width = aisrCtx.outInfo.size.width;
        aisrCtx.yuvInfo.imageSize.height = aisrCtx.outInfo.size.height;
        aisrCtx.hdrType = Media::ImageHdrType::SDR;
        IMAGE_LOGD("[ImageSource]AiSrProcess DetailEnhancerImage %{public}d %{public}d %{public}d",
            aisrCtx.outInfo.size.width, aisrCtx.outInfo.size.height, aisrCtx.pixelsBuffer.bufferSize);
    }
    return res;
}

static bool CheckCapacityAi()
{
#ifdef IMAGE_AI_ENABLE
    return true;
#else
    return false;
#endif
}

static bool IsNecessaryAiProcess(const Size &imageSize, const DecodeOptions &opts, bool isHdrImage,
                                 bool &needAisr, bool &needHdr)
{
    auto bRet = CheckCapacityAi();
    CHECK_DEBUG_RETURN_RET_LOG(!bRet, false, "[ImageSource] IsNecessaryAiProcess Unsupported sr and hdr");
    if (IsSizeVailed(opts.desiredSize) && (((imageSize.height != opts.desiredSize.height
        || imageSize.width != opts.desiredSize.width) && opts.resolutionQuality != ResolutionQuality::UNKNOWN)
        || opts.resolutionQuality == ResolutionQuality::HIGH)) {
        IMAGE_LOGD("[ImageSource] IsNecessaryAiProcess needAisr");
        needAisr = true;
    }

    if (opts.desiredDynamicRange == DecodeDynamicRange::HDR) {
        IMAGE_LOGD("[ImageSource] IsNecessaryAiProcess desiredDynamicRange is hdr");
        if (!isHdrImage) {
            IMAGE_LOGE("[ImageSource] IsNecessaryAiProcess needHdr = true;");
            needHdr = true;
        }
    }
    if (!needAisr && !needHdr) {
        IMAGE_LOGD("[ImageSource] no need aisr and hdr Process");
        return false;
    }
    IMAGE_LOGD("[ImageSource] need aisr or hdr Process :aisr %{public}d hdr:%{public}d", needAisr, needHdr);
    return true;
}

static void CopySrcInfoOfContext(const DecodeContext &srcCtx, DecodeContext &dstCtx)
{
    dstCtx.info.size.width = srcCtx.info.size.width;
    dstCtx.info.size.height = srcCtx.info.size.height;
    dstCtx.resolutionQuality = srcCtx.resolutionQuality;
    dstCtx.hdrType = srcCtx.hdrType;
    dstCtx.pixelFormat = srcCtx.pixelFormat;
    dstCtx.info.pixelFormat = srcCtx.info.pixelFormat;
    dstCtx.info.alphaType = srcCtx.info.alphaType;
    dstCtx.isAisr = srcCtx.isAisr;
    dstCtx.grColorSpaceName = srcCtx.grColorSpaceName;
}

static void CopyOutInfoOfContext(const DecodeContext &srcCtx, DecodeContext &dstCtx)
{
    dstCtx.pixelsBuffer.buffer = srcCtx.pixelsBuffer.buffer ;
    dstCtx.pixelsBuffer.bufferSize = srcCtx.pixelsBuffer.bufferSize;
    dstCtx.pixelsBuffer.context = srcCtx.pixelsBuffer.context;
    dstCtx.allocatorType = srcCtx.allocatorType;
    dstCtx.freeFunc = srcCtx.freeFunc;
    dstCtx.outInfo.size.width = srcCtx.outInfo.size.width;
    dstCtx.outInfo.size.height = srcCtx.outInfo.size.height;
    dstCtx.hdrType = srcCtx.hdrType;
    dstCtx.pixelFormat = srcCtx.pixelFormat;
    dstCtx.info.pixelFormat = srcCtx.info.pixelFormat;
    dstCtx.info.alphaType = srcCtx.info.alphaType;
    dstCtx.info.size.width = srcCtx.info.size.width;
    dstCtx.info.size.height = srcCtx.info.size.height;
    dstCtx.isAisr = srcCtx.isAisr;
    dstCtx.grColorSpaceName = srcCtx.grColorSpaceName;
    dstCtx.yuvInfo.imageSize.width = srcCtx.outInfo.size.width;
    dstCtx.yuvInfo.imageSize.height = srcCtx.outInfo.size.height;
    dstCtx.photoDesiredPixelFormat = srcCtx.photoDesiredPixelFormat;
}

static uint32_t AiHdrProcess(const DecodeContext &aisrCtx, DecodeContext &hdrCtx, CM_ColorSpaceType cmColorSpaceType)
{
    hdrCtx.pixelsBuffer.bufferSize = aisrCtx.pixelsBuffer.bufferSize;
    hdrCtx.info.size.width = aisrCtx.outInfo.size.width;
    hdrCtx.info.size.height = aisrCtx.outInfo.size.height;
    hdrCtx.photoDesiredPixelFormat = aisrCtx.photoDesiredPixelFormat;

    sptr<SurfaceBuffer> inputHdr = reinterpret_cast<SurfaceBuffer*> (aisrCtx.pixelsBuffer.context);
    return DoAiHdrProcess(inputHdr, hdrCtx, cmColorSpaceType);
}

static uint32_t DoImageAiProcess(sptr<SurfaceBuffer> &input, DecodeContext &dstCtx,
                                 CM_ColorSpaceType cmColorSpaceType, bool needAisr, bool needHdr)
{
    DecodeContext aiCtx;
    CopySrcInfoOfContext(dstCtx, aiCtx);
    uint32_t res = ERR_IMAGE_AI_UNSUPPORTED;
    if (needAisr) {
        res = AiSrProcess(input, aiCtx);
        if (res != SUCCESS) {
            IMAGE_LOGE("[ImageSource] AiSrProcess fail %{public}u", res);
        } else {
            CopyOutInfoOfContext(aiCtx, dstCtx);
            dstCtx.isAisr = true;
        }
    }
    if (needHdr && (dstCtx.info.pixelFormat == PixelFormat::NV12 ||
        dstCtx.info.pixelFormat == PixelFormat::NV21 ||
        dstCtx.info.pixelFormat == PixelFormat::RGBA_8888)) {
        sptr<SurfaceBuffer> inputHdr = input;
        DecodeContext hdrCtx;
        if (dstCtx.isAisr) {
            res = AiHdrProcess(aiCtx, hdrCtx, cmColorSpaceType);
            if (res != SUCCESS) {
                res = ERR_IMAGE_AI_ONLY_SR_SUCCESS;
                IMAGE_LOGE("[ImageSource] DoAiHdrProcess fail %{public}u", res);
                FreeContextBuffer(hdrCtx.freeFunc, hdrCtx.allocatorType, hdrCtx.pixelsBuffer);
            } else {
                FreeContextBuffer(aiCtx.freeFunc, aiCtx.allocatorType, aiCtx.pixelsBuffer);
                CopyOutInfoOfContext(hdrCtx, dstCtx);
            }
        } else {
            CopySrcInfoOfContext(dstCtx, hdrCtx);
            res = DoAiHdrProcess(inputHdr, hdrCtx, cmColorSpaceType);
            if (res != SUCCESS) {
                IMAGE_LOGE("[ImageSource] DoAiHdrProcess fail %{public}u", res);
                FreeContextBuffer(hdrCtx.freeFunc, hdrCtx.allocatorType, hdrCtx.pixelsBuffer);
            } else {
                CopyOutInfoOfContext(hdrCtx, dstCtx);
            }
        }
    }
    return res;
}
#endif

uint32_t ImageSource::ImageAiProcess(Size imageSize, const DecodeOptions &opts, bool isHdr, DecodeContext &context,
    ImagePlugin::PlImageInfo &plInfo)
{
#if defined(_WIN32) || defined(_APPLE) || defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    return ERR_MEDIA_INVALID_OPERATION;
#else
    bool needAisr = false;
    bool needHdr = false;
    auto bRet = IsNecessaryAiProcess(imageSize, opts, isHdr, needAisr, needHdr);
    if (!bRet) {
        return ERR_IMAGE_AI_UNNECESSARY;
    }
    context.resolutionQuality = opts.resolutionQuality;
    DecodeContext srcCtx;
    CopySrcInfoOfContext(context, srcCtx);
    sptr<SurfaceBuffer> input = nullptr;
    IMAGE_LOGD("[ImageSource] ImageAiProcess allocatorType %{public}u", context.allocatorType);
    if (context.allocatorType == AllocatorType::DMA_ALLOC) {
        input = reinterpret_cast<SurfaceBuffer*> (context.pixelsBuffer.context);
    } else {
        auto res = CopyContextIntoSurfaceBuffer(imageSize, context, srcCtx, plInfo);
        bool cond = res != SUCCESS;
        CHECK_ERROR_RETURN_RET_LOG(cond, res,
                                   "[ImageSource] ImageAiProcess HDR SurfaceBuffer Alloc failed, %{public}d", res);
        input = reinterpret_cast<SurfaceBuffer*>(srcCtx.pixelsBuffer.context);
    }
    DecodeContext dstCtx;
    CopySrcInfoOfContext(context, dstCtx);

    if (IsSizeVailed(opts.desiredSize)) {
        dstCtx.info.size.width = opts.desiredSize.width;
        dstCtx.info.size.height = opts.desiredSize.height;
    }
    CM_ColorSpaceType cmColorSpaceType =
        ConvertColorSpaceTypeForAiHDR(mainDecoder_->GetPixelMapColorSpace().GetColorSpaceName());
    auto res = DoImageAiProcess(input, dstCtx, cmColorSpaceType, needAisr, needHdr);
    if (res == SUCCESS || res == ERR_IMAGE_AI_ONLY_SR_SUCCESS) {
        FreeContextBuffer(context.freeFunc, context.allocatorType, context.pixelsBuffer);
        CopyOutInfoOfContext(dstCtx, context);
        SetDmaContextYuvInfo(context);
    }
    FreeContextBuffer(srcCtx.freeFunc, srcCtx.allocatorType, srcCtx.pixelsBuffer);
    return res;
#endif
}

DecodeContext ImageSource::DecodeImageDataToContextExtended(uint32_t index, ImageInfo &info,
    ImagePlugin::PlImageInfo &plInfo, ImageEvent &imageEvent, uint32_t &errorCode)
{
    std::unique_lock<std::recursive_mutex> guard(decodingMutex_);
    hasDesiredSizeOptions = IsSizeVailed(opts_.desiredSize);
    TransformSizeWithDensity(info.size, sourceInfo_.baseDensity, opts_.desiredSize, opts_.fitDensity,
        opts_.desiredSize);
    DecodeOptions tmpOpts = opts_;
    if (opts_.resolutionQuality == ResolutionQuality::HIGH) {
        tmpOpts.desiredSize = info.size;
    }
    errorCode = SetDecodeOptions(mainDecoder_, index, tmpOpts, plInfo);
    if (errorCode != SUCCESS) {
        imageEvent.SetDecodeErrorMsg("set decode options error.ret:" + std::to_string(errorCode));
        IMAGE_LOGE("[ImageSource]set decode options error (index:%{public}u), ret:%{public}u.", index, errorCode);
        return {};
    }
    NotifyDecodeEvent(SnapshotDecodeListeners(decodeListeners_, listenerMutex_),
        DecodeEvent::EVENT_HEADER_DECODE, &guard);
    auto context = DecodeImageDataToContext(index, info, plInfo, errorCode);
    if (context.ifPartialOutput) {
        NotifyDecodeEvent(SnapshotDecodeListeners(decodeListeners_, listenerMutex_),
            DecodeEvent::EVENT_PARTIAL_DECODE, &guard);
    }
    UpdateDecodeInfoOptions(context, imageEvent);
    guard.unlock();
    return context;
}

#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
std::unique_ptr<Picture> ImageSource::CreatePictureAtIndex(uint32_t index, uint32_t &errorCode)
{
    ImageDataStatistics imageDataStatistics("[ImageSource]CreatePictureAtIndex");
    DumpInputData();

    ImageInfo info;
    GetImageInfo(info);
    errorCode = CreatePictureAtIndexPreCheck(index, info);
    CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS, nullptr,
        "[%{public}s] PreCheck failed, index=%{public}u, errorCode=%{public}u", __func__, index, errorCode);

    DecodeOptions opts;
    opts.isAnimationDecode = true;
    std::shared_ptr<PixelMap> pixelMap = CreatePixelMap(index, opts, errorCode);
    CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS, nullptr,
        "[%{public}s] create PixelMap error, index=%{public}u, errorCode=%{public}u", __func__, index, errorCode);

    std::unique_ptr<Picture> picture = Picture::Create(pixelMap);
    if (picture == nullptr) {
        IMAGE_LOGE("[%{public}s] create picture error", __func__);
        errorCode = ERR_IMAGE_PICTURE_CREATE_FAILED;
        return nullptr;
    }
    if (info.encodedFormat == IMAGE_GIF_FORMAT) {
        errorCode = SetGifMetadataForPicture(picture, index);
        CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS, nullptr,
            "[%{public}s] SetGifMetadataForPicture failed, index=%{public}u, errorCode=%{public}u",
            __func__, index, errorCode);
    }
    if (info.encodedFormat == IMAGE_HEIFS_FORMAT) {
        errorCode = SetHeifsMetadataForPicture(picture, index);
        CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS, nullptr,
            "[%{public}s] SetHeifsMetadataForPicture failed, index=%{public}u, errorCode=%{public}u",
            __func__, index, errorCode);
    }
    if (info.encodedFormat == IMAGE_AVIS_FORMAT) {
        errorCode = SetAvisMetadataForPicture(picture, index);
        CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS, nullptr,
            "[%{public}s] SetAvisMetadataForPicture failed, index=%{public}u, errorCode=%{public}u",
            __func__, index, errorCode);
    }
    return picture;
}
 
uint32_t ImageSource::CreatePictureAtIndexPreCheck(uint32_t index, const ImageInfo &info)
{
    if (sourceStreamPtr_ == nullptr) {
        IMAGE_LOGE("[%{public}s] sourceStreamPtr_ is nullptr", __func__);
        return ERR_IMAGE_SOURCE_DATA;
    }

    if (info.encodedFormat != IMAGE_GIF_FORMAT && info.encodedFormat != IMAGE_HEIFS_FORMAT &&
        info.encodedFormat != IMAGE_AVIS_FORMAT) {
        IMAGE_LOGE("[%{public}s] unsupport format: %{public}s", __func__, info.encodedFormat.c_str());
        return ERR_IMAGE_MISMATCHED_FORMAT;
    }

    uint32_t error = ERR_MEDIA_INVALID_VALUE;
    uint32_t frameCount = GetFrameCount(error);
    CHECK_ERROR_RETURN_RET_LOG(error != SUCCESS, error, "[%{public}s] get frame count error", __func__);
    if (index >= frameCount) {
        IMAGE_LOGE("[%{public}s] invalid index(%{public}u) for frameCount(%{public}u)", __func__, index, frameCount);
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    return SUCCESS;
}

uint32_t ImageSource::SetGifMetadataForPicture(std::unique_ptr<Picture> &picture, uint32_t index)
{
    CHECK_ERROR_RETURN_RET_LOG(picture == nullptr, ERR_IMAGE_PICTURE_CREATE_FAILED,
        "[%{public}s] picture is nullptr", __func__);
    CHECK_ERROR_RETURN_RET_LOG(mainDecoder_ == nullptr, ERR_IMAGE_DECODE_ABNORMAL,
        "[%{public}s] mainDecoder_ is nullptr", __func__);

    std::shared_ptr<ImageMetadata> gifMetadata = std::make_shared<GifMetadata>();
    CHECK_ERROR_RETURN_RET_LOG(gifMetadata == nullptr, ERR_SHAMEM_NOT_EXIST,
        "[%{public}s] make_shared gifMetadata failed", __func__);

    for (const auto& [getKey, setKey] : GIF_PICTURE_META_MAP) {
        int32_t value = 0;
        uint32_t errorCode = mainDecoder_->GetImagePropertyInt(index, getKey, value);
        CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS, errorCode,
            "[%{public}s] get gif property failed, tag: %{public}s", __func__, getKey.c_str());
        bool ok = gifMetadata->SetValue(setKey, std::to_string(value));
        CHECK_ERROR_RETURN_RET_LOG(!ok, ERR_IMAGE_DECODE_METADATA_FAILED,
            "[%{public}s] set gif metadata field failed, tag: %{public}s", __func__, setKey.c_str());
    }
    uint32_t ret = picture->SetMetadata(MetadataType::GIF, gifMetadata);
    CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ERR_IMAGE_DECODE_METADATA_FAILED,
        "[%{public}s] set gif metadata failed", __func__);
    return SUCCESS;
}

uint32_t ImageSource::SetHeifsMetadataForPicture(std::unique_ptr<Picture> &picture, uint32_t index)
{
    CHECK_ERROR_RETURN_RET_LOG(picture == nullptr, ERR_IMAGE_PICTURE_CREATE_FAILED,
        "[%{public}s] picture is nullptr", __func__);
    CHECK_ERROR_RETURN_RET_LOG(mainDecoder_ == nullptr, ERR_IMAGE_DECODE_ABNORMAL,
        "[%{public}s] mainDecoder_ is nullptr", __func__);
    uint32_t errorCode = SUCCESS;
    std::shared_ptr<HeifsMetadata> heifsMetadata = GetHeifsMetadata(index, errorCode);
    CHECK_ERROR_RETURN_RET_LOG(heifsMetadata == nullptr, ERR_IMAGE_DECODE_ABNORMAL,
        "[%{public}s] get heifs metadata failed", __func__);
    uint32_t ret = picture->SetMetadata(MetadataType::HEIFS, heifsMetadata);
    CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ERR_IMAGE_DECODE_METADATA_FAILED,
        "[%{public}s] set heifs metadata failed", __func__);
    return SUCCESS;
}

uint32_t ImageSource::SetAvisMetadataForPicture(std::unique_ptr<Picture> &picture, uint32_t index)
{
    CHECK_ERROR_RETURN_RET_LOG(picture == nullptr, ERR_IMAGE_PICTURE_CREATE_FAILED,
        "[%{public}s] picture is nullptr", __func__);
    CHECK_ERROR_RETURN_RET_LOG(mainDecoder_ == nullptr, ERR_IMAGE_DECODE_ABNORMAL,
        "[%{public}s] mainDecoder_ is nullptr", __func__);

    int32_t delayTime = 0;
    uint32_t errorCode = mainDecoder_->GetImagePropertyInt(index, IMAGE_DELAY_TIME, delayTime);
    CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS, errorCode,
        "[%{public}s] get delay time failed", __func__);

    std::shared_ptr<ImageMetadata> avisMetadata = std::make_shared<AvisMetadata>();
    CHECK_ERROR_RETURN_RET_LOG(avisMetadata == nullptr, ERR_SHAMEM_NOT_EXIST,
        "[%{public}s] make_shared avisMetadata failed", __func__);
    bool result = avisMetadata->SetValue(AVIS_METADATA_KEY_DELAY_TIME, std::to_string(delayTime));
    CHECK_ERROR_RETURN_RET_LOG(!result, ERR_IMAGE_DECODE_METADATA_FAILED,
        "[%{public}s] set delay time failed", __func__);
    uint32_t ret = picture->SetMetadata(MetadataType::AVIS, avisMetadata);
    CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ERR_IMAGE_DECODE_METADATA_FAILED,
        "[%{public}s] set avis metadata failed", __func__);
    return SUCCESS;
}

uint32_t ImageSource::SetJfifMetadataForPicture(std::unique_ptr<Picture> &picture)
{
    CHECK_ERROR_RETURN_RET_LOG(picture == nullptr, ERR_IMAGE_PICTURE_CREATE_FAILED,
        "[%{public}s] picture is nullptr", __func__);
    CHECK_ERROR_RETURN_RET_LOG(mainDecoder_ == nullptr, ERR_IMAGE_DECODE_ABNORMAL,
        "[%{public}s] mainDecoder_ is nullptr", __func__);

    std::shared_ptr<JfifMetadata> jfifMetadata;
    uint32_t errorCode = GetJfifMetadata(jfifMetadata);
    CHECK_ERROR_RETURN_RET_LOG(jfifMetadata == nullptr || errorCode != SUCCESS, ERR_IMAGE_DECODE_ABNORMAL,
        "[%{public}s] get jfif metadata failed", __func__);
    uint32_t ret = picture->SetMetadata(MetadataType::JFIF, jfifMetadata);
    CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ERR_IMAGE_DECODE_METADATA_FAILED,
        "[%{public}s] set jfif metadata failed", __func__);
    return SUCCESS;
}

void GetDownSamplingScaleFactor(DownSamplingScaleFactor& downSamplingScaleFactor, ImageInfo& info,
    const DecodingOptionsForPicture& opts)
{
    if (opts.desiredSizeForMainPixelMap.width != 0 && info.size.width != 0) {
        downSamplingScaleFactor.widthScaleFactor = static_cast<float>(opts.desiredSizeForMainPixelMap.width) /
            info.size.width;
    }

    if (opts.desiredSizeForMainPixelMap.height != 0 && info.size.height != 0) {
        downSamplingScaleFactor.heightScaleFactor = static_cast<float>(opts.desiredSizeForMainPixelMap.height) /
            info.size.height;
    }
}

bool ApplyDecodingOptionsForPicture(DecodeOptions& dopts, const DecodingOptionsForPicture& opts, uint32_t &errorCode)
{
    if (opts.desiredPixelFormat == PixelFormat::RGBA_8888 || opts.desiredPixelFormat == PixelFormat::RGB_565 ||
        opts.desiredPixelFormat == PixelFormat::BGRA_8888 || opts.desiredPixelFormat == PixelFormat::NV12 ||
        opts.desiredPixelFormat == PixelFormat::NV21) {
            dopts.desiredPixelFormat = opts.desiredPixelFormat;
            dopts.allocatorType = opts.allocatorType;
            dopts.desiredSize = opts.desiredSizeForMainPixelMap;
            dopts.editable = true;

            if (opts.desiredPixelFormat == PixelFormat::NV21 || opts.desiredPixelFormat == PixelFormat::NV12) {
                if (opts.desiredSizeForMainPixelMap.width == 0 || opts.desiredSizeForMainPixelMap.height == 0) {
                    return true;
                }
                int32_t rowSize = ImageUtils::GetRowDataSizeByPixelFormat(opts.desiredSizeForMainPixelMap.width,
                    opts.desiredPixelFormat);
                bool cond = rowSize <= 0 || opts.desiredSizeForMainPixelMap.height <= 0 ||
                    rowSize > std::numeric_limits<int32_t>::max() / opts.desiredSizeForMainPixelMap.height;
                CHECK_ERROR_RETURN_RET_LOG(cond,
                    false, "%{public}s rowSize: %{public}d, height: %{public}d may overflowed",
                    __func__, rowSize, opts.desiredSizeForMainPixelMap.height);
                uint32_t pictureSize = static_cast<uint32_t>(rowSize * opts.desiredSizeForMainPixelMap.height);

                CHECK_ERROR_RETURN_RET_LOG(SkImageInfo::ByteSizeOverflowed(pictureSize), false,
                    "%{public}s too large byteCount: %{public}llu",
                    __func__, static_cast<unsigned long long>(pictureSize));
            }
            return true;
        }
    errorCode = ERR_IMAGE_DESIRED_PIXELFORMAT_UNSUPPORTED;
    return false;
}

static void HandleErrorCode(const std::string &encodedFormat, uint32_t &errorCode)
{
    if (encodedFormat == IMAGE_AVIF_FORMAT && errorCode == ERR_MEDIA_FORMAT_UNSUPPORT) {
        errorCode = ERR_IMAGE_DESIRED_PIXELFORMAT_UNSUPPORTED;
    } else {
        errorCode = ERR_IMAGE_PICTURE_CREATE_FAILED;
    }
}

static void DecodeHeifXmpMetadata(std::set<MetadataType> &metadataTypes, std::unique_ptr<Picture> &picture,
    AbsImageDecoder *decoder, uint32_t &errorCode)
{
    if (metadataTypes.find(MetadataType::XMP) == metadataTypes.end()) {
        return;
    }
    if (picture == nullptr || decoder == nullptr) {
        IMAGE_LOGE("DecodeHeifXmpMetadata: picture or decoder is invalid");
        errorCode = ERR_IMAGE_DATA_ABNORMAL;
        return;
    }
    std::vector<uint8_t> xmpData;
    bool ret = decoder->GetHeifXmpMetadata(xmpData);
    if (!ret || xmpData.empty()) {
        IMAGE_LOGD("DecodeHeifXmpMetadata: no xmp data found in heif main image");
        return;
    }
    auto xmpMetadata = std::make_shared<XMPMetadata>();
    uint32_t setRet = xmpMetadata->SetBlob(xmpData.data(), xmpData.size());
    if (setRet != SUCCESS) {
        IMAGE_LOGE("DecodeHeifXmpMetadata: SetBlob failed: %{public}u", setRet);
        errorCode = setRet;
        return;
    }
    uint32_t setMdRet = picture->SetMetadata(MetadataType::XMP, xmpMetadata);
    CHECK_ERROR_PRINT_LOG(setMdRet != SUCCESS, "DecodeHeifXmpMetadata: set xmp metadata failed");
}

std::unique_ptr<Picture> ImageSource::CreatePicture(const DecodingOptionsForPicture &opts, uint32_t &errorCode)
{
    ImageInfo info;
    GetImageInfo(info);
    bool cond = (!CheckSupportedFormat(info.encodedFormat, errorCode));
    CHECK_ERROR_RETURN_RET(cond, nullptr);
    DecodeOptions dopts;
    if (!ApplyDecodingOptionsForPicture(dopts, opts, errorCode)) {
        errorCode = (errorCode == ERR_IMAGE_DESIRED_PIXELFORMAT_UNSUPPORTED) ?
            errorCode : ERR_IMAGE_PICTURE_CREATE_FAILED;
        IMAGE_LOGE("Invalid Decoding Options for Picture");
        return nullptr;
    }
    dopts.desiredDynamicRange = (ParseHdrType() && IsSingleHdrImage(sourceHdrType_)) ?
        DecodeDynamicRange::HDR : DecodeDynamicRange::SDR;
    IMAGE_LOGI("Decode mainPixelMap: PixelFormat: %{public}d, allocatorType: %{public}d, DynamicRange: %{public}d",
        opts.desiredPixelFormat, dopts.allocatorType, dopts.desiredDynamicRange);
    std::shared_ptr<PixelMap> mainPixelMap = CreatePixelMap(dopts, errorCode);
    std::unique_ptr<Picture> picture = Picture::Create(mainPixelMap);
    if (picture == nullptr) {
        HandleErrorCode(info.encodedFormat, errorCode);
        return nullptr;
    }
    DownSamplingScaleFactor downSamplingScaleFactor;
    GetDownSamplingScaleFactor(downSamplingScaleFactor, info, opts);
    std::set<AuxiliaryPictureType> auxTypes;
    std::set<MetadataType> metadataTypes;
    InitializeAuxiliaryAndMetadataTypes(opts, auxTypes, metadataTypes);
    if (info.encodedFormat == IMAGE_HEIF_FORMAT || info.encodedFormat == IMAGE_HEIC_FORMAT) {
        DecodeHeifAuxiliaryPictures(auxTypes, picture, errorCode, downSamplingScaleFactor);
        DecodeHeifBlobMetadatas(picture, metadataTypes, info, errorCode);
        DecodeHeifXmpMetadata(metadataTypes, picture, mainDecoder_.get(), errorCode);
    } else if (info.encodedFormat == IMAGE_JPEG_FORMAT) {
        DecodeJpegExtendInfo(auxTypes, metadataTypes, picture, errorCode, downSamplingScaleFactor);
        SetJfifMetadataForPicture(picture);
    }
    SetHdrMetadataForPicture(picture);
    if (errorCode != SUCCESS) {
        IMAGE_LOGE("Decode auxiliary pictures or blob metadatas failed, error code: %{public}u", errorCode);
    }
    Picture::DumpPictureIfDumpEnabled(*picture, "picture_decode_after");
    return picture;
}

void ImageSource::SetHdrMetadataForPicture(std::unique_ptr<Picture> &picture)
{
    CHECK_ERROR_RETURN_LOG(picture == nullptr, "%{public}s picture is nullptr", __func__);
    std::shared_ptr<PixelMap> mainPixelMap = picture->GetMainPixel();
    std::shared_ptr<PixelMap> gainmapPixelMap = picture->GetGainmapPixelMap();
    if (mainPixelMap == nullptr || gainmapPixelMap == nullptr || gainmapPixelMap->GetHdrMetadata() == nullptr) {
        IMAGE_LOGW("%{public}s mainPixelMap or gainmapPixelMap or hdrMetadata is nullptr", __func__);
        return;
    }
    if (mainPixelMap->GetAllocatorType() != AllocatorType::DMA_ALLOC || mainPixelMap->GetFd() == nullptr ||
        gainmapPixelMap->GetAllocatorType() != AllocatorType::DMA_ALLOC || gainmapPixelMap->GetFd() == nullptr) {
        IMAGE_LOGW("%{public}s mainPixelMap or gainmapPixelMap is not DMA buffer", __func__);
        return;
    }
    ImageHdrType hdrType = gainmapPixelMap->GetHdrType();
    HdrMetadata metadata = *(gainmapPixelMap->GetHdrMetadata());

    CM_ColorSpaceType baseCmColor =
        ConvertColorSpaceType(mainPixelMap->InnerGetGrColorSpace().GetColorSpaceName(), true);
    // Set hdrMetadata for main
    sptr<SurfaceBuffer> baseSptr(reinterpret_cast<SurfaceBuffer*>(mainPixelMap->GetFd()));
    VpeUtils::SetSurfaceBufferInfo(baseSptr, false, hdrType, baseCmColor, metadata);

    // Set hdrMetadata for gainmap
    sptr<SurfaceBuffer> gainmapSptr(reinterpret_cast<SurfaceBuffer*>(gainmapPixelMap->GetFd()));
    CM_ColorSpaceType hdrCmColor = CM_BT2020_HLG_FULL;
    CM_ColorSpaceType gainmapCmColor =
        metadata.extendMeta.metaISO.useBaseColorFlag == ISO_USE_BASE_COLOR ? baseCmColor : hdrCmColor;
    SetVividMetaColor(metadata, baseCmColor, gainmapCmColor, hdrCmColor);
    VpeUtils::SetSurfaceBufferInfo(gainmapSptr, true, hdrType, gainmapCmColor, metadata);
    SetXmageMetadataToGainmap(gainmapSptr);
}

static void SetHeifAuxiliaryXmpMetadata(AbsImageDecoder *decoder, AuxiliaryPictureType auxType,
    std::shared_ptr<AuxiliaryPicture> &auxiliaryPicture)
{
    std::vector<uint8_t> auxXmpData;
    bool auxXmpRet = decoder->GetHeifAuxiliaryXmpMetadata(auxType, auxXmpData);
    IMAGE_LOGI("SetHeifAuxiliaryXmpMetadata: auxType=%{public}d ret=%{public}d, xmpData size=%{public}zu",
        auxType, auxXmpRet, auxXmpData.size());
    bool cond = !auxXmpRet || auxXmpData.empty();
    CHECK_ERROR_RETURN_LOG(cond, "SetHeifAuxiliaryXmpMetadata: no xmp data for auxType=%{public}d", auxType);
    auto auxXmpMeta = std::make_shared<XMPMetadata>();
    uint32_t setRet = auxXmpMeta->SetBlob(auxXmpData.data(), auxXmpData.size());
    cond = setRet != SUCCESS;
    CHECK_ERROR_RETURN_LOG(cond, "SetHeifAuxiliaryXmpMetadata: SetBlob failed: %{public}u", setRet);
    auxiliaryPicture->SetMetadata(MetadataType::XMP, auxXmpMeta);
    IMAGE_LOGI("SetHeifAuxiliaryXmpMetadata: auxType=%{public}d SetMetadata(XMP) success", auxType);
}

void ImageSource::DecodeHeifAuxiliaryPictures(const std::set<AuxiliaryPictureType> &auxTypes,
    std::unique_ptr<Picture> &picture, uint32_t &errorCode, const DownSamplingScaleFactor& downSamplingScaleFactor)
{
    if (mainDecoder_ == nullptr) {
        IMAGE_LOGE("mainDecoder_ is nullptr");
        errorCode = ERR_IMAGE_PLUGIN_CREATE_FAILED;
        return;
    }
    if (picture == nullptr || picture->GetMainPixel() == nullptr) {
        IMAGE_LOGE("%{public}s: picture or mainPixelMap is nullptr", __func__);
        errorCode = ERR_IMAGE_DATA_ABNORMAL;
        return;
    }
    MainPictureInfo mainInfo;
    mainInfo.hdrType = sourceHdrType_;
    picture->GetMainPixel()->GetImageInfo(mainInfo.imageInfo);
    for (auto& auxType : auxTypes) {
        if (!mainDecoder_->CheckAuxiliaryMap(auxType)) {
            IMAGE_LOGE("The auxiliary picture type does not exist! Type: %{public}d", auxType);
            continue;
        }
        AuxiliaryPictureDecodeInfo auxiliaryPictureDecodeInfo;
        auxiliaryPictureDecodeInfo.downSamplingScaleFactor = downSamplingScaleFactor;
        auxiliaryPictureDecodeInfo.imageType = IMAGE_HEIF_FORMAT;
        auxiliaryPictureDecodeInfo.type = auxType;
        auto auxiliaryPicture = AuxiliaryGenerator::GenerateHeifAuxiliaryPicture(
            mainInfo, mainDecoder_, errorCode, auxiliaryPictureDecodeInfo);
        if (auxiliaryPicture == nullptr || auxiliaryPicture->GetContentPixel() == nullptr) {
            IMAGE_LOGE("Generate heif auxiliary picture failed! Type: %{public}d, errorCode: %{public}d",
                auxType, errorCode);
            continue;
        }
        AuxiliaryPictureInfo auxiliaryPictureInfo = auxiliaryPicture->GetAuxiliaryPictureInfo();
        auxiliaryPicture->SetAuxiliaryPictureInfo(auxiliaryPictureInfo);
        auxiliaryPicture->GetContentPixel()->SetEditable(true);
        picture->SetAuxiliaryPicture(auxiliaryPicture);
        SetHeifAuxiliaryXmpMetadata(mainDecoder_.get(), auxType, auxiliaryPicture);
    }
}

static JpegExtendInfo ParsingJpegExtendInfo(uint8_t *stream, uint32_t streamSize)
{
    ImageTrace imageTrace("%s", __func__);
    JpegExtendInfo result;
    bool cond = (stream == nullptr || streamSize == 0);
    CHECK_ERROR_RETURN_RET_LOG(cond, result, "No source stream when parsing JPEG extend info");
    auto jpegMpfParser = std::make_unique<JpegMpfParser>();
    jpegMpfParser->ParsingExtendInfo(stream, streamSize, false);
    auto mpfParser = std::make_unique<JpegMpfParser>();
    uint32_t mpfOffset = 0;
    bool mpfParsed = false;
    uint32_t scanFrom = 0;
    while (!mpfParsed && scanFrom < streamSize &&
        mpfParser->CheckMpfOffset(stream + scanFrom, streamSize - scanFrom, mpfOffset)) {
        mpfOffset += scanFrom;
        scanFrom = mpfOffset + 1;
        mpfParsed = mpfParser->Parsing(stream + mpfOffset, streamSize - mpfOffset);
    }
    constexpr uint32_t MPF_TAG_SIZE = 4;
    if (mpfParsed) {
        // MPF entry offsets are relative to TIFF base (after "MPF\0") per CIPA DC-007.
        // Both SDR (SpliceMpfJpegStream) and HDR (SpliceHdrStream) use this convention.
        uint32_t mpfTiffBase = mpfOffset + MPF_TAG_SIZE;
        for (size_t i = 1; i < mpfParser->images_.size(); i++) {
            auto &entry = mpfParser->images_[i];
            if (entry.size == 0 || entry.offset == 0 ||
                mpfTiffBase > UINT32_MAX - entry.offset) {
                continue;
            }
            uint32_t absOffset = mpfTiffBase + entry.offset;
            if (absOffset > streamSize || ImageUtils::HasOverflowed(absOffset, entry.size) ||
                absOffset + entry.size > streamSize) {
                continue;
            }
            AuxiliaryPictureType auxType = JpegMpfParser::ParseXmpApp1Type(stream + absOffset, entry.size);
            if (auxType == AuxiliaryPictureType::NONE) {
                auxType = JpegMpfParser::ParseUrnApp2Type(stream + absOffset, entry.size);
            }
            if (auxType == AuxiliaryPictureType::NONE) {
                continue;
            }
            jpegMpfParser->images_.push_back(SingleJpegImage{
                .offset = absOffset, .size = entry.size, .auxType = auxType, .auxTagName = "",
            });
        }
    }
    result.auxiliaryPictures = std::move(jpegMpfParser->images_);
    result.blobMetadatas = std::move(jpegMpfParser->blobMetadatas_);
    return result;
}

static void InjectJpegGainmapEntry(JpegExtendInfo &extendInfo, const StreamInfo &streamInfo)
{
    // HDR-dual JPEGs (CUVA/Vivid/ISO) describe the gainmap in their own APP markers, not in MPF.
    // streamInfo.gainmapOffset (see HdrHelper::CheckHdrType) locates the appended gainmap JPEG;
    // inject it so the Picture path composes the real gainmap, consistent with the CreatePixelMap
    // HDR path (GetDecodeJpegStream). The size converges to the next auxiliary image to exclude
    // any data appended after the gainmap (e.g. depth).
    if (streamInfo.gainmapOffset == 0 || streamInfo.gainmapOffset >= streamInfo.size) {
        return;
    }
    bool hasGainmap = false;
    uint32_t gainmapStreamSize = streamInfo.size - streamInfo.gainmapOffset;
    for (auto &image : extendInfo.auxiliaryPictures) {
        if (image.auxType == AuxiliaryPictureType::GAINMAP) {
            hasGainmap = true;
            break;
        }
        if (image.offset > streamInfo.gainmapOffset) {
            gainmapStreamSize = std::min(gainmapStreamSize, image.offset - streamInfo.gainmapOffset);
        }
    }
    if (hasGainmap) {
        return;
    }
    extendInfo.auxiliaryPictures.push_back(SingleJpegImage{
        .offset = streamInfo.gainmapOffset,
        .size = gainmapStreamSize,
        .auxType = AuxiliaryPictureType::GAINMAP,
        .auxTagName = AUXILIARY_TAG_GAINMAP,
    });
    IMAGE_LOGD("InjectJpegGainmapEntry: inject GAINMAP entry by gainmapOffset=%{public}u, size=%{public}u",
        streamInfo.gainmapOffset, gainmapStreamSize);
}

static void DecodeJpegAuxiliaryXmp(std::shared_ptr<AuxiliaryPicture> &auxPicture,
    std::unique_ptr<InputDataStream> &auxStream)
{
    CHECK_ERROR_RETURN((auxPicture == nullptr || auxStream == nullptr));
    uint8_t *data = auxStream->GetDataPtr();
    uint32_t size = auxStream->GetStreamSize();
    bool cond = (data == nullptr || size == 0);
    CHECK_ERROR_RETURN_LOG(cond, "DecodeJpegAuxiliaryXmp: invalid stream");
    std::vector<uint8_t> xmpData;
    bool ret = ImageUtils::ExtractXmpFromJpeg(data, size, xmpData);
    CHECK_ERROR_RETURN((!ret || xmpData.empty()));
    auto xmpMetadata = std::make_shared<XMPMetadata>();
    uint32_t setRet = xmpMetadata->SetBlob(xmpData.data(), xmpData.size());
    CHECK_ERROR_RETURN_LOG(setRet != SUCCESS, "DecodeJpegAuxiliaryXmp: SetBlob failed");
    auxPicture->SetMetadata(MetadataType::XMP, xmpMetadata);
}

void DecodeJpegAuxiliaryPictures(JpegExtendInfo &extendInfo, std::set<AuxiliaryPictureType> &auxTypes,
    MainPictureInfo &mainPictureInfo, std::unique_ptr<Picture> &picture, uint32_t &errorCode, StreamInfo &streamInfo,
    const std::function<std::unique_ptr<AbsImageDecoder>(InputDataStream&, uint32_t&)> &createDecoder,
    const DownSamplingScaleFactor& downSamplingScaleFactor)
{
    CHECK_ERROR_RETURN(auxTypes.empty());
    for (auto &auxInfo : extendInfo.auxiliaryPictures) {
        if (auxTypes.find(auxInfo.auxType) == auxTypes.end()) {
            continue;
        }
        if (ImageUtils::HasOverflowed(auxInfo.offset, auxInfo.size)
            || auxInfo.offset + auxInfo.size > streamInfo.size) {
            IMAGE_LOGW("Invalid auxType: %{public}d, offset: %{public}u, size: %{public}u, streamSize: %{public}u",
                auxInfo.auxType, auxInfo.offset, auxInfo.size, streamInfo.size);
            continue;
        }
        AuxiliaryPictureDecodeInfo auxiliaryPictureDecodeInfo;
        auxiliaryPictureDecodeInfo.downSamplingScaleFactor = downSamplingScaleFactor;
        auxiliaryPictureDecodeInfo.imageType = IMAGE_JPEG_FORMAT;
        auxiliaryPictureDecodeInfo.type = auxInfo.auxType;
        IMAGE_LOGI("Jpeg auxiliary picture has found. Type: %{public}d", auxInfo.auxType);
        std::unique_ptr<InputDataStream> auxStream =
            BufferSourceStream::CreateSourceStream((streamInfo.buffer + auxInfo.offset), auxInfo.size);
        if (auxStream == nullptr) {
            IMAGE_LOGE("Create auxiliary stream fail, auxiliary offset is %{public}u", auxInfo.offset);
            continue;
        }
        auto auxDecoder = createDecoder(*auxStream, errorCode);
        uint32_t auxErrorCode = ERROR;
        auto auxPicture = AuxiliaryGenerator::GenerateJpegAuxiliaryPicture(
            mainPictureInfo, auxStream, auxDecoder, auxErrorCode, auxiliaryPictureDecodeInfo);
        if (auxPicture != nullptr && auxPicture->GetContentPixel() != nullptr) {
            AuxiliaryPictureInfo auxPictureInfo = auxPicture->GetAuxiliaryPictureInfo();
            auxPictureInfo.jpegTagName = auxInfo.auxTagName;
            auxPicture->SetAuxiliaryPictureInfo(auxPictureInfo);
            auxPicture->GetContentPixel()->SetEditable(true);
            DecodeJpegAuxiliaryXmp(auxPicture, auxStream);
            picture->SetAuxiliaryPicture(auxPicture);
        } else {
            IMAGE_LOGE("Generate jpeg auxiliary picture failed!, error: %{public}d", auxErrorCode);
        }
    }
}
 
static void DecodeJpegBlobMetadatas(JpegExtendInfo &extendInfo, std::set<MetadataType> &metadataTypes,
    std::unique_ptr<Picture> &picture, uint32_t &errorCode, StreamInfo &streamInfo)
{
    CHECK_ERROR_RETURN(metadataTypes.empty());
    std::map<MetadataType, std::vector<uint8_t>> metadataMap;
    for (const auto &blobInfo : extendInfo.blobMetadatas) {
        if (!metadataTypes.count(blobInfo.blobType)) {
            continue;
        }
        if (ImageUtils::HasOverflowed(blobInfo.offset, blobInfo.size) ||
            blobInfo.offset + blobInfo.size > streamInfo.size) {
            IMAGE_LOGW("Invalid blob metadata: type=%{public}d, offset=%{public}u, size=%{public}u",
                       blobInfo.blobType, blobInfo.offset, blobInfo.size);
            continue;
        }
        const uint8_t *begin = streamInfo.buffer + blobInfo.offset;
        metadataMap[blobInfo.blobType].assign(begin, begin + blobInfo.size);
    }
 
    for (const auto& iter : metadataMap) {
        if (iter.second.size()) {
            IMAGE_LOGI("%{public}s: %{public}s size is: %{public}zu",
                __func__, BLOB_METADATA_TAG_MAP.at(iter.first).c_str(), iter.second.size());
            errorCode = picture->SetBlobMetadataByType(iter.second, iter.first);
        }
    }
}
 
static void DecodeJpegXmpMetadata(std::set<MetadataType> &metadataTypes, std::unique_ptr<Picture> &picture,
    StreamInfo &streamInfo, uint32_t &errorCode)
{
    CHECK_ERROR_RETURN(metadataTypes.find(MetadataType::XMP) == metadataTypes.end());
    if (picture == nullptr || streamInfo.buffer == nullptr || streamInfo.size == 0) {
        IMAGE_LOGE("DecodeJpegXmpMetadata: picture or stream is invalid");
        errorCode = ERR_IMAGE_DATA_ABNORMAL;
        return;
    }
    std::vector<uint8_t> xmpData;
    bool ret = ImageUtils::ExtractXmpFromJpeg(streamInfo.buffer, streamInfo.size, xmpData);
    CHECK_ERROR_RETURN_LOG((!ret || xmpData.empty()), "DecodeJpegAuxiliaryXmp: no xmp data found in main");
    auto xmpMetadata = std::make_shared<XMPMetadata>();
    uint32_t setRet = xmpMetadata->SetBlob(xmpData.data(), xmpData.size());
    if (setRet != SUCCESS) {
        IMAGE_LOGW("DecodeJpegXmpMetadata: SetBlob failed: %{public}u", setRet);
        return;
    }
    uint32_t setMdRet = picture->SetMetadata(MetadataType::XMP, xmpMetadata);
    CHECK_ERROR_PRINT_LOG(setMdRet != SUCCESS, "DecodeJpegXmpMetadata: set xmp metadata failed");
}

void ImageSource::DecodeJpegExtendInfo(std::set<AuxiliaryPictureType> &auxTypes,
    std::set<MetadataType> &metadataTypes, std::unique_ptr<Picture> &picture, uint32_t &errorCode,
    const DownSamplingScaleFactor& downSamplingScaleFactor)
{
    bool cond = (auxTypes.empty() && metadataTypes.empty());
    CHECK_ERROR_RETURN(cond);
    StreamInfo streamInfo;
    if (!CheckJpegSourceStream(streamInfo) || streamInfo.buffer == nullptr || streamInfo.size == 0) {
        IMAGE_LOGE("Jpeg source stream is invalid!");
        errorCode = ERR_IMAGE_DATA_ABNORMAL;
        return;
    }
    IMAGE_LOGD("DecodeJpegExtendInfo: streamInfo size=%{public}u, gainmapOffset=%{public}u, "
        "sourceHdrType_=%{public}d",
        streamInfo.size, streamInfo.gainmapOffset, static_cast<int>(sourceHdrType_));
    if (!picture || !picture->GetMainPixel()) {
        IMAGE_LOGE("%{public}s: picture or mainPixelMap is nullptr", __func__);
        errorCode = ERR_IMAGE_DATA_ABNORMAL;
        return;
    }
 
    JpegExtendInfo extendInfo = ParsingJpegExtendInfo(streamInfo.buffer, streamInfo.size);
    InjectJpegGainmapEntry(extendInfo, streamInfo);
 
    MainPictureInfo mainPictureInfo;
    mainPictureInfo.hdrType = sourceHdrType_;
    picture->GetMainPixel()->GetImageInfo(mainPictureInfo.imageInfo);
 
    auto createDecoder = [this](InputDataStream &stream, uint32_t &errorCode)
        -> std::unique_ptr<AbsImageDecoder> {
        return std::unique_ptr<AbsImageDecoder>(
            DoCreateDecoder(InnerFormat::IMAGE_EXTENDED_CODEC, pluginServer_, stream, errorCode));
    };
 
    if (!auxTypes.empty()) {
        DecodeJpegAuxiliaryPictures(extendInfo, auxTypes, mainPictureInfo,
            picture, errorCode, streamInfo, createDecoder, downSamplingScaleFactor);
    }
    if (!metadataTypes.empty()) {
        DecodeJpegBlobMetadatas(extendInfo, metadataTypes, picture, errorCode, streamInfo);
    }
    DecodeJpegXmpMetadata(metadataTypes, picture, streamInfo, errorCode);
}

bool ImageSource::CheckJpegSourceStream(StreamInfo &streamInfo)
{
    CHECK_ERROR_RETURN_RET_LOG(sourceStreamPtr_ == nullptr, false,
        "%{public}s sourceStreamPtr_ is nullptr!", __func__);
    streamInfo.size = sourceStreamPtr_->GetStreamSize();
    bool cond = (streamInfo.size == 0);
    CHECK_ERROR_RETURN_RET_LOG(cond, false,
        "%{public}s source stream size from sourceStreamPtr_ is invalid!", __func__);
    streamInfo.buffer = sourceStreamPtr_->GetDataPtr();
    if (streamInfo.buffer == nullptr) {
        streamInfo.buffer = new (std::nothrow) uint8_t[streamInfo.size];
        streamInfo.needDelete = true;
        if (!GetStreamData(sourceStreamPtr_, streamInfo.buffer, streamInfo.size)) {
            IMAGE_LOGE("%{public}s GetStreamData failed!", __func__);
            if (streamInfo.needDelete && streamInfo.buffer) {
                delete[] streamInfo.buffer;
                streamInfo.buffer = nullptr;
            }
            return false;
        }
    }
    cond = (streamInfo.buffer == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, false,
        "%{public}s source stream is still nullptr!", __func__);
    if (sourceHdrType_ > ImageHdrType::SDR) {
        uint32_t gainmapOffset = mainDecoder_->GetGainMapOffset();
        if (gainmapOffset >= streamInfo.size) {
            IMAGE_LOGW("%{public}s skip invalid gainmapOffset: %{public}u, streamSize: %{public}u",
                __func__, gainmapOffset, streamInfo.size);
            sourceHdrType_ = ImageHdrType::SDR;
            return true;
        }
        streamInfo.gainmapOffset = gainmapOffset;
    }
    return true;
}

static uint32_t SetThumbnailDecodeOptions(std::unique_ptr<AbsImageDecoder> &thumbDecoder,
    const DecodingOptionsForThumbnail &opts, PlImageInfo &plInfo)
{
    CHECK_ERROR_RETURN_RET_LOG(thumbDecoder == nullptr, ERR_IMAGE_INVALID_PARAMETER,
        "%{public}s: thumbDecoder is nullptr!", __func__);

    if (opts.maxGeneratedPixelDimension <= 0) {
        IMAGE_LOGE("%{public}s: invalid opts.maxGeneratedPixelDimension: %{public}d",
            __func__, opts.maxGeneratedPixelDimension);
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    Size imageSize{};
    uint32_t errorCode = thumbDecoder->GetImageSize(FIRST_FRAME, imageSize);
    CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS || !IsSizeVailed(imageSize), errorCode,
        "%{public}s: Get image size failed!", __func__);

    PixelDecodeOptions plOptions;
    plOptions.desiredSize = imageSize;
    plOptions.desiredPixelFormat = opts.desiredPixelFormat;
    errorCode = thumbDecoder->SetDecodeOptions(FIRST_FRAME, plOptions, plInfo);
    CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS, errorCode, "%{public}s: Set decode options failed!", __func__);
    return SUCCESS;
}

std::unique_ptr<PixelMap> ImageSource::DecodeHeifParserThumbnail(const DecodingOptionsForThumbnail &opts,
    DecodeContext &context, const std::string &format, uint32_t &errorCode)
{
    if (mainDecoder_ == nullptr) {
        IMAGE_LOGE("%{public}s: mainDecoder_ is nullptr!", __func__);
        errorCode = ERR_IMAGE_INVALID_PARAMETER;
        return nullptr;
    }
    CHECK_ERROR_RETURN_RET_LOG(!mainDecoder_->CheckAuxiliaryMap(AuxiliaryPictureType::THUMBNAIL), nullptr,
        "%{public}s: heifParser does not have thumbnail Images", __func__);

    errorCode = SetThumbnailDecodeOptions(mainDecoder_, opts, context.info);
    CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS, nullptr,
        "%{public}s: SetThumbnailDecodeOptions failed!, errorCode: %{public}u", __func__, errorCode);

    if (!mainDecoder_->DecodeHeifAuxiliaryMap(context, AuxiliaryPictureType::THUMBNAIL)) {
        errorCode = ERR_IMAGE_DECODE_FAILED;
        IMAGE_LOGE("%{public}s: Decode heif thumbnail auxiliary picture failed!", __func__);
        return nullptr;
    }

    std::unique_ptr<PixelMap> pixelMap =
        AuxiliaryGenerator::CreatePixelMapByContext(context, mainDecoder_, format, errorCode);
    return pixelMap;
}

std::unique_ptr<PixelMap> ImageSource::GenerateThumbnail(const DecodingOptionsForThumbnail &opts, uint32_t &errorCode)
{
    DecodeOptions dOpts;
    dOpts.desiredDynamicRange = DecodeDynamicRange::SDR;
    dOpts.desiredPixelFormat = opts.desiredPixelFormat;
    dOpts.allocatorType = opts.allocatorType;
    std::unique_ptr<PixelMap> pixelMap = CreatePixelMap(dOpts, errorCode);
    if (errorCode != SUCCESS || pixelMap == nullptr) {
        IMAGE_LOGE("%{public}s: CreatePixelMap failed! errorCode: %{public}u", __func__, errorCode);
        errorCode = ERR_GENERATE_THUMBNAIL_FAILED;
        return nullptr;
    }

    errorCode = ImageUtils::ScaleThumbnailWithAspectRatio(pixelMap, opts.maxGeneratedPixelDimension);
    CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS, nullptr, "%{public}s: Scale thumbnail failed!", __func__);
    return pixelMap;
}

std::unique_ptr<PixelMap> ImageSource::DecodeExifThumbnail(const DecodingOptionsForThumbnail &opts,
    DecodeContext &context, const std::string &format, uint32_t &errorCode)
{
    uint8_t *data = nullptr;
    uint32_t dataSize = 0;
    errorCode = CreatExifMetadataByImageSource();
    if (errorCode != SUCCESS || exifMetadata_ == nullptr || !exifMetadata_->GetThumbnail(data, dataSize)) {
        IMAGE_LOGW("%{public}s: Exif or exif-thumbnail does not exist!", __func__);
        errorCode = ERR_NOT_CARRY_THUMBNAIL;
        return nullptr;
    }

    std::unique_ptr<InputDataStream> thumbStream = BufferSourceStream::CreateSourceStream(data, dataSize);
    CHECK_ERROR_RETURN_RET_LOG(thumbStream == nullptr, nullptr,
        "Create thumbnail stream fail, thumbnail dataSize is %{public}u", dataSize);

    auto thumbDecoder = std::unique_ptr<AbsImageDecoder>(
        DoCreateDecoder(InnerFormat::IMAGE_EXTENDED_CODEC, pluginServer_, *thumbStream, errorCode));
    CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS || thumbDecoder == nullptr, nullptr,
        "Create thumbnail decoder fail!");

    errorCode = SetThumbnailDecodeOptions(thumbDecoder, opts, context.info);
    CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS, nullptr,
        "%{public}s: SetThumbnailDecodeOptions failed!, errorCode: %{public}u", __func__, errorCode);

    ImageTrace imageTrace("%{public}s: size:(%d, %d)", __func__, context.info.size.width, context.info.size.height);
    errorCode = thumbDecoder->Decode(FIRST_FRAME, context);
    if (errorCode != SUCCESS) {
        IMAGE_LOGE("Decode thumbnail failed!");
        FreeContextBuffer(context.freeFunc, context.allocatorType, context.pixelsBuffer);
        return nullptr;
    }

    std::unique_ptr<PixelMap> pixelMap =
        AuxiliaryGenerator::CreatePixelMapByContext(context, thumbDecoder, format, errorCode);
    return pixelMap;
}

void ImageSource::LogThumbnailDecode(const char *path, const std::string &format, uint32_t errorCode,
    PixelMap *pixelMap) const
{
    // 三条缩略图解码路径共用一条结果日志，避免各路径维护格式不同的重复日志。
    IMAGE_LOGD("[ImageSource]thumbnail decode, path:%{public}s, format:%{public}s, ret:%{public}u, "
        "size:(%{public}d,%{public}d)", path, format.c_str(), errorCode,
        pixelMap == nullptr ? 0 : pixelMap->GetWidth(), pixelMap == nullptr ? 0 : pixelMap->GetHeight());
}

std::unique_ptr<PixelMap> ImageSource::DecodeThumbnailByHeif(const DecodingOptionsForThumbnail &opts,
    ImagePlugin::DecodeContext &context, const std::string &format, uint32_t &errorCode, ImageEvent &imageEvent)
{
    std::unique_ptr<PixelMap> pixelMap = DecodeHeifParserThumbnail(opts, context, format, errorCode);
    if (errorCode == SUCCESS && pixelMap != nullptr) {
        LogThumbnailDecode("heif", format, errorCode, pixelMap.get());
        imageEvent.SetDecodeResult(DecodeResult::SUCCESS);
        return pixelMap;
    }
    if (errorCode == ERR_IMAGE_INVALID_PARAMETER) {
        IMAGE_LOGE("%{public}s: DecodeHeifParserThumbnail failed with parameter invaild", __func__);
        SetDecodeFailure(imageEvent, "heif thumbnail decode invalid parameter", DecodeError::OPTIONS);
    }
    return pixelMap;
}

std::unique_ptr<PixelMap> ImageSource::DecodeThumbnailByGenerate(const DecodingOptionsForThumbnail &opts,
    const std::string &format, uint32_t &errorCode, ImageEvent &imageEvent)
{
    IMAGE_LOGW("%{public}s: DecodeExifThumbnail failed, generate thumbnail by primary image", __func__);
    std::unique_ptr<PixelMap> pixelMap = GenerateThumbnail(opts, errorCode);
    LogThumbnailDecode("generate", format, errorCode, pixelMap.get());
    if (pixelMap == nullptr) {
        SetDecodeFailure(imageEvent, "generate thumbnail failed", DecodeError::DECODE);
    } else {
        imageEvent.SetDecodeResult(DecodeResult::SUCCESS);
    }
    return pixelMap;
}

std::unique_ptr<PixelMap> ImageSource::CreateThumbnail(const DecodingOptionsForThumbnail &opts, uint32_t &errorCode)
{
    ImageEvent imageEvent;
    // 缩略图解码会解出完整小图，与仅解析头的 HEADER 点区分统计。
    imageEvent.SetDecodePoint(DecodePoint::THUMBNAIL);
    if (!ParseHdrType()) {
        IMAGE_LOGE("%{public}s: Init mainDecoder_ failed!", __func__);
        errorCode = ERR_IMAGE_PLUGIN_CREATE_FAILED;
        SetDecodeInfoOptions(0, DecodeOptions(), ImageInfo(), imageEvent);
        SetDecodeFailure(imageEvent, "thumbnail decode init mainDecoder failed", DecodeError::PLUGIN);
        return nullptr;
    }

    std::string format = GetExtendedCodecMimeType(mainDecoder_.get());
    if (!(format == IMAGE_JPEG_FORMAT || format == IMAGE_HEIF_FORMAT || format == IMAGE_HEIC_FORMAT)) {
        IMAGE_LOGE("%{public}s: unsupported format: %{public}s", __func__, format.c_str());
        errorCode = ERR_IMAGE_MISMATCHED_FORMAT;
        SetDecodeInfoOptions(0, DecodeOptions(), ImageInfo(), imageEvent);
        SetDecodeFailure(imageEvent, "thumbnail unsupported format", DecodeError::OPTIONS);
        return nullptr;
    }

    DecodeContext context;
    context.allocatorType = opts.allocatorType;
    SetDecodeInfoOptions(0, DecodeOptions(), ImageInfo(), imageEvent);
    std::unique_ptr<PixelMap> pixelMap = nullptr;
    if (format == IMAGE_HEIF_FORMAT || format == IMAGE_HEIC_FORMAT) {
        pixelMap = DecodeThumbnailByHeif(opts, context, format, errorCode, imageEvent);
        if (errorCode == SUCCESS && pixelMap != nullptr) {
            return pixelMap;
        }
        if (errorCode == ERR_IMAGE_INVALID_PARAMETER) {
            return nullptr;
        }
        IMAGE_LOGI("%{public}s: DecodeHeifParserThumbnail failed, get thumbnail with other method", __func__);
    }

    pixelMap = DecodeExifThumbnail(opts, context, format, errorCode);
    if (opts.generateThumbnailIfAbsent && (errorCode != SUCCESS || pixelMap == nullptr)) {
        return DecodeThumbnailByGenerate(opts, format, errorCode, imageEvent);
    }
    LogThumbnailDecode("exif", format, errorCode, pixelMap.get());
    if (pixelMap == nullptr) {
        SetDecodeFailure(imageEvent, "exif thumbnail decode failed", DecodeError::DECODE);
    } else {
        imageEvent.SetDecodeResult(DecodeResult::SUCCESS);
    }
    return pixelMap;
}

void ImageSource::DecodeHeifBlobMetadatas(std::unique_ptr<Picture> &picture, std::set<MetadataType> &metadataTypes,
    ImageInfo &info, uint32_t &errorCode)
{
    if (mainDecoder_ == nullptr) {
        IMAGE_LOGE("mainDecoder_ is nullptr");
        errorCode = ERR_IMAGE_PLUGIN_CREATE_FAILED;
        return;
    }
    if (picture == nullptr || picture->GetMainPixel() == nullptr) {
        IMAGE_LOGE("%{public}s: picture or mainPixelMap is nullptr", __func__);
        errorCode = ERR_IMAGE_DATA_ABNORMAL;
        return;
    }
    CHECK_ERROR_RETURN(metadataTypes.empty());
    std::map<MetadataType, std::vector<uint8_t>> metadataMap;
    for (const auto& iter : BLOB_METADATA_TAG_MAP) {
        if (metadataTypes.find(iter.first) == metadataTypes.end()) {
            continue;
        }
        mainDecoder_->GetHeifMetadataBlob(metadataMap[iter.first], iter.first);
    }

    for (const auto& iter : metadataMap) {
        if (iter.second.size()) {
            IMAGE_LOGI("%{public}s: %{public}s size is: %{public}zu",
                __func__, BLOB_METADATA_TAG_MAP.at(iter.first).c_str(), iter.second.size());
            errorCode = picture->SetBlobMetadataByType(iter.second, iter.first);
        }
    }
}
#endif

void ImageSource::SetSrcFd(const int& fd)
{
    srcFd_ = dup(fd);
#if !defined(CROSS_PLATFORM)
    if (srcFd_ != -1) {
        fdsan_exchange_owner_tag(srcFd_, 0, IMAGESOURCE_FDSAN_TAG);
    }
#endif
}

void ImageSource::SetSrcFilePath(const std::string& pathName)
{
    srcFilePath_ = pathName;
}

void ImageSource::SetSrcBuffer(const uint8_t* buffer, uint32_t size)
{
    srcBuffer_ = const_cast<uint8_t*>(buffer);
    srcBufferSize_ = size;
}

void ImageSource::RefreshImageSourceByPathName()
{
    unique_ptr<SourceStream> refreshedSourceStreamPtr;
    refreshedSourceStreamPtr = FileSourceStream::CreateSourceStream(srcFilePath_);
    if (refreshedSourceStreamPtr != nullptr) {
        sourceStreamPtr_ = std::move(refreshedSourceStreamPtr);
    }
}

void ImageSource::RefreshImageSourceByFd()
{
    unique_ptr<SourceStream> refreshedSourceStreamPtr;
    refreshedSourceStreamPtr = FileSourceStream::CreateSourceStream(srcFd_);
    if (refreshedSourceStreamPtr != nullptr) {
        sourceStreamPtr_ = std::move(refreshedSourceStreamPtr);
    }
}

std::string ImageSource::GetPixelMapName(PixelMap* pixelMap)
{
    CHECK_ERROR_RETURN_RET_LOG(pixelMap == nullptr, "undefined_", "%{public}s error, pixelMap is null", __func__);
    ImageInfo info;
    bool cond = (GetImageInfo(info) != SUCCESS);
    CHECK_ERROR_RETURN_RET_LOG(cond, "undefined_", "%{public}s error, GetImageInfo failed", __func__);

    std::string pixelMapStr =
        "srcImageSize-" + std::to_string(info.size.width) + "x" + std::to_string(info.size.height) +
        "-pixelMapSize-" + std::to_string(pixelMap->GetWidth()) + "x" + std::to_string(pixelMap->GetHeight()) +
        "-streamsize-" + std::to_string(sourceStreamPtr_->GetStreamSize()) +
        "-mimetype-";
    std::string prefix = "image/";
    size_t minFormatLength = 9;
    size_t maxFormatLength = 20;
    if ((!sourceInfo_.encodedFormat.empty()) && sourceInfo_.encodedFormat.size() >= minFormatLength &&
        sourceInfo_.encodedFormat.size() <= maxFormatLength &&
        sourceInfo_.encodedFormat.compare(0, prefix.size(), prefix) == 0) {
        pixelMapStr += sourceInfo_.encodedFormat.substr(prefix.size());
    } else {
        pixelMapStr += "undefined";
    }
    IMAGE_LOGD("pixelMapStr is %{public}s", pixelMapStr.c_str());
    return pixelMapStr;
}

ImageHdrType ImageSource::CheckHdrType()
{
    IMAGE_LOGD("start CheckHdrType()");
    
    if (checkHdrTypeHasSet) {
        IMAGE_LOGD("already have checkHdrType_: %{public}d", checkHdrType_);
        return checkHdrType_;
    }

    if (ImageSource::ParseHdrType()) {
        IMAGE_LOGD("ParseHdrType checkHdrType_: %{public}d", sourceHdrType_);
        checkHdrType_ = sourceHdrType_;
        if (checkHdrType_ == ImageHdrType::HDR_LOG_DUAL) {
            checkHdrType_ = ImageHdrType::SDR;
        }
        IMAGE_LOGD("final checkHdrType_: %{public}d", checkHdrType_);
    } else {
        checkHdrType_ = ImageHdrType::UNKNOWN;
        IMAGE_LOGD("fail checkHdrType_: %{public}d", checkHdrType_);
    }
    checkHdrTypeHasSet = true;
    return checkHdrType_;
}

uint32_t ImageSource::GetiTxtLength()
{
    return 0;
}

bool ImageSource::IsHeifWithoutAlpha()
{
#ifdef HEIF_HW_DECODE_ENABLE
    uint32_t ret = SUCCESS;
    auto iter = GetValidImageStatus(0, ret);
    if (iter == imageStatusMap_.end()) {
        IMAGE_LOGE("[ImageSource] IsHeifWithoutAlpha, get valid image status fail, ret:%{public}u.", ret);
        return false;
    }

    if (InitMainDecoder() != SUCCESS) {
        IMAGE_LOGE("[ImageSource] IsHeifWithoutAlpha, get decoder failed");
        return false;
    }

    return mainDecoder_->IsHeifWithoutAlpha();
#endif
    return false;
}

#if !defined(CROSS_PLATFORM)
std::shared_ptr<ImageMetadata> ImageSource::FindMetadataFromMap(MetadataType type)
{
    // metadatas_ is filled by the per-type getters, which may run on different NAPI worker threads.
    std::lock_guard<std::recursive_mutex> guard(decodingMutex_);
    auto iter = metadatas_.find(type);
    CHECK_DEBUG_RETURN_RET_LOG(iter == metadatas_.end(), nullptr, "metadata type(%{public}d) not exist.",
        static_cast<int32_t>(type));
    return iter->second;
}

static std::shared_ptr<FragmentMetadata> ParseJpegFragmentMetadata(std::unique_ptr<InputDataStream> &auxStream)
{
    IMAGE_LOGD("ParseJpegFragmentMetadata IN");
    CHECK_ERROR_RETURN_RET_LOG(auxStream == nullptr, nullptr, "auxStream is nullptr");
    uint8_t *data = auxStream->GetDataPtr();
    uint32_t size = auxStream->GetStreamSize();
    Rect fragmentRect;
    bool cond = JpegMpfParser::ParsingFragmentMetadata(data, size, fragmentRect);
    auto fragmentMetadata = AuxiliaryGenerator::MakeFragmentMetadata(fragmentRect);
    return std::static_pointer_cast<FragmentMetadata>(fragmentMetadata);
}

static JpegExtendInfo JpegImageCheckAndUnpack(StreamInfo &streamInfo, ImageHdrType hdrType)
{
    return ParsingJpegExtendInfo(streamInfo.buffer, streamInfo.size);
}

uint32_t ImageSource::CreateFragmentMetadataByImageSource(ImageInfo info)
{
    if (info.encodedFormat == IMAGE_JPEG_FORMAT) {
        StreamInfo streamInfo;
        if (!CheckJpegSourceStream(streamInfo) || streamInfo.buffer == nullptr || streamInfo.size == 0) {
            IMAGE_LOGE("Source stream is invalid!");
            return ERR_IMAGE_SOURCE_DATA;
        }
        std::shared_ptr<SingleJpegImage> fragmentPicture;
        if (!ParseHdrType()) {
            return ERR_DMA_DATA_ABNORMAL;
        }
        auto extendInfo = JpegImageCheckAndUnpack(streamInfo, sourceHdrType_);
        for (const auto& picture : extendInfo.auxiliaryPictures) {
            if (picture.auxType == AuxiliaryPictureType::FRAGMENT_MAP) {
                fragmentPicture = std::make_shared<SingleJpegImage>(picture);
                break;
            }
        }
        if (!fragmentPicture) {
            IMAGE_LOGE("JPEG MPF parsing succeeded, but no FRAGMENT auxiliary picture was found.");
            return ERR_IMAGE_DATA_ABNORMAL;
        }
        if (ImageUtils::HasOverflowed(fragmentPicture->offset, fragmentPicture->size) ||
            fragmentPicture->offset + fragmentPicture->size > streamInfo.size) {
            IMAGE_LOGE("Fragment offset out of range: offset=%{public}u, size=%{public}u, streamSize=%{public}u",
                fragmentPicture->offset, fragmentPicture->size, streamInfo.size);
            return ERR_IMAGE_DATA_ABNORMAL;
        }
        std::unique_ptr<InputDataStream> auxStream =
            BufferSourceStream::CreateSourceStream((streamInfo.buffer + fragmentPicture->offset),
            fragmentPicture->size);
        auto fragmentMetadata = ParseJpegFragmentMetadata(auxStream);
        CHECK_ERROR_RETURN_RET(fragmentMetadata == nullptr, ERR_IMAGE_DATA_ABNORMAL);
        {
            std::lock_guard<std::recursive_mutex> metadataGuard(decodingMutex_);
            metadatas_[MetadataType::FRAGMENT] = fragmentMetadata;
        }
        return SUCCESS;
    } else {
        Rect fragmentRect;
        bool ret;
        CHECK_ERROR_RETURN_RET_LOG(mainDecoder_ == nullptr, ERR_IMAGE_DATA_ABNORMAL, "mainDecoder_ is nullptr");
        ret = mainDecoder_->GetHeifFragmentMetadata(fragmentRect);
        if (!ret) {
            return ERR_IMAGE_DATA_ABNORMAL; 
        }
        auto fragmentMetadata = std::static_pointer_cast<FragmentMetadata>(
            AuxiliaryGenerator::MakeFragmentMetadata(fragmentRect));
        if (fragmentMetadata == nullptr) {
            return ERR_IMAGE_DATA_ABNORMAL; 
        }
        {
            std::lock_guard<std::recursive_mutex> metadataGuard(decodingMutex_);
            metadatas_[MetadataType::FRAGMENT] = fragmentMetadata;
        }
        return SUCCESS;
    }
}

std::shared_ptr<FragmentMetadata> ImageSource::GetFragmentMetadata(uint32_t &errorCode)
{
    auto fragmentMetadata = std::static_pointer_cast<FragmentMetadata>(FindMetadataFromMap(MetadataType::FRAGMENT));
    if (fragmentMetadata != nullptr) {
        errorCode = SUCCESS;
        return fragmentMetadata;
    }

    ImageInfo info;
    uint32_t ret = GetImageInfo(info);
    if (ret != SUCCESS) {
        IMAGE_LOGE("Get image info error.");
        errorCode = ERR_IMAGE_SOURCE_DATA;
        return nullptr;
    }
    
    if (info.encodedFormat != IMAGE_HEIF_FORMAT && info.encodedFormat != IMAGE_JPEG_FORMAT &&
        info.encodedFormat != IMAGE_HEIC_FORMAT) {
        IMAGE_LOGD("Unsupport format: %{public}s", info.encodedFormat.c_str());
        errorCode = ERR_IMAGE_SOURCE_DATA;
        return nullptr;
    }
    errorCode = CreateFragmentMetadataByImageSource(info);
    if (errorCode != SUCCESS) {
        return nullptr;
    }
    return std::static_pointer_cast<FragmentMetadata>(FindMetadataFromMap(MetadataType::FRAGMENT));
}

std::shared_ptr<GifMetadata> ImageSource::GetGifMetadata(uint32_t index, uint32_t &errorCode)
{
    auto gifMetadata = std::static_pointer_cast<GifMetadata>(FindMetadataFromMap(MetadataType::GIF));
    if (gifMetadata != nullptr) {
        errorCode = SUCCESS;
        return gifMetadata;
    }

    ImageInfo info;
    uint32_t ret = GetImageInfo(info);
    if (ret != SUCCESS) {
        IMAGE_LOGE("Get image info error.");
        errorCode = ERR_IMAGE_SOURCE_DATA;
        return nullptr;
    }
    if (info.encodedFormat != IMAGE_GIF_FORMAT) {
        IMAGE_LOGD("[%{public}s] unsupport format: %{public}s", __func__, info.encodedFormat.c_str());
        errorCode = ERR_IMAGE_SOURCE_DATA;
        return nullptr;
    }

    int32_t delayTime = 0;
    errorCode = mainDecoder_->GetImagePropertyInt(index, IMAGE_DELAY_TIME, delayTime);
    CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS, nullptr, "[%{public}s] get delay time failed", __func__);
    int32_t disposalType = 0;
    errorCode = mainDecoder_->GetImagePropertyInt(index, IMAGE_DISPOSAL_TYPE, disposalType);
    CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS, nullptr, "[%{public}s] get disposal type failed", __func__);

    std::shared_ptr<ImageMetadata> metadataTemp = std::make_shared<GifMetadata>();
    if (metadataTemp == nullptr) {
        errorCode = ERR_IMAGE_DATA_ABNORMAL;
        return nullptr;
    }
    metadataTemp->SetValue(GIF_METADATA_KEY_DELAY_TIME, std::to_string(delayTime));
    metadataTemp->SetValue(GIF_METADATA_KEY_DISPOSAL_TYPE, std::to_string(disposalType));
    gifMetadata = std::static_pointer_cast<GifMetadata>(metadataTemp);
    {
        std::lock_guard<std::recursive_mutex> metadataGuard(decodingMutex_);
        metadatas_[MetadataType::GIF] = gifMetadata;
    }
    errorCode = SUCCESS;
    return gifMetadata;
}

std::shared_ptr<HeifsMetadata> ImageSource::GetHeifsMetadata(uint32_t index, uint32_t &errorCode)
{
    auto heifsMetadata = std::static_pointer_cast<HeifsMetadata>(FindMetadataFromMap(MetadataType::HEIFS));
    if (heifsMetadata != nullptr) {
        errorCode = SUCCESS;
        return heifsMetadata;
    }

    ImageInfo info;
    uint32_t ret = GetImageInfo(info);
    if (ret != SUCCESS) {
        IMAGE_LOGE("Get image info error.");
        errorCode = ERR_IMAGE_SOURCE_DATA;
        return nullptr;
    }
    if (info.encodedFormat != IMAGE_HEIFS_FORMAT) {
        IMAGE_LOGD("[%{public}s] unsupport format: %{public}s", __func__, info.encodedFormat.c_str());
        errorCode = ERR_IMAGE_SOURCE_DATA;
        return nullptr;
    }
    std::shared_ptr<ImageMetadata> metadataTemp = std::make_shared<HeifsMetadata>();
    if (metadataTemp == nullptr) {
        errorCode = ERR_IMAGE_DATA_ABNORMAL;
        return nullptr;
    }
    for (auto const &key : ImageKvMetadata::GetHeifsMetadataKeys()) {
        int32_t value = 0;
        errorCode = mainDecoder_->GetImagePropertyInt(index, key.c_str(), value);
        if (errorCode != SUCCESS) {
            continue;
        }
        metadataTemp->SetValue(key, std::to_string(value));
    }
    heifsMetadata = std::static_pointer_cast<HeifsMetadata>(metadataTemp);
    {
        std::lock_guard<std::recursive_mutex> metadataGuard(decodingMutex_);
        metadatas_[MetadataType::HEIFS] = heifsMetadata;
    }
    return heifsMetadata;
}

uint32_t ImageSource::GetJfifMetadata (std::shared_ptr<JfifMetadata> &jfifMetadata)
{
    jfifMetadata = std::static_pointer_cast<JfifMetadata>(FindMetadataFromMap(MetadataType::JFIF));
    if (jfifMetadata != nullptr) {
        return SUCCESS;
    }
    ImageInfo info;
    uint32_t ret = GetImageInfo(info);
    CHECK_ERROR_RETURN_RET(ret != SUCCESS || info.encodedFormat != IMAGE_JPEG_FORMAT ||
        mainDecoder_ == nullptr, ERR_IMAGE_SOURCE_DATA);

    std::shared_ptr<ImageMetadata> metadataTemp = std::make_shared<JfifMetadata>();
    CHECK_ERROR_RETURN_RET(metadataTemp == nullptr, ERR_IMAGE_DATA_ABNORMAL);
    for (auto const &key : ImageKvMetadata::GetJfifMetadataKeys()) {
        uint32_t errorCode = ERROR;
        int32_t value = 0;
        if (key == JFIF_METADATA_KEY_VERSION) {
            int32_t majorVersion = 0;
            int32_t minorVersion = 0;
            std::string JFIF_METADATA_MAJOR_VERSION = JFIF_METADATA_KEY_MAJOR_VERSION;
            std::string JFIF_METADATA_MINOR_VERSION = JFIF_METADATA_KEY_MINOR_VERSION;
            uint32_t ret4Major = mainDecoder_->GetImagePropertyInt(0, JFIF_METADATA_MAJOR_VERSION, majorVersion);
            uint32_t ret4Minor = mainDecoder_->GetImagePropertyInt(0, JFIF_METADATA_MINOR_VERSION, minorVersion);
            if (ret4Major != SUCCESS || ret4Minor != SUCCESS) {
                continue;
            }
            metadataTemp->SetValue(key, std::to_string(majorVersion) + "." + std::to_string(minorVersion));
        } else {
            errorCode = mainDecoder_->GetImagePropertyInt(0, key.c_str(), value);
            if (errorCode != SUCCESS) {
                continue;
            }
            metadataTemp->SetValue(key, std::to_string(value));
        }
    }

    jfifMetadata = std::static_pointer_cast<JfifMetadata>(metadataTemp);
    {
        std::lock_guard<std::recursive_mutex> metadataGuard(decodingMutex_);
        metadatas_[MetadataType::JFIF] = jfifMetadata;
    }
    return SUCCESS;
}

std::shared_ptr<WebPMetadata> ImageSource::GetWebPMetadata(uint32_t index, uint32_t &errorCode)
{
    ImageInfo info;
    GetImageInfo(info);

    CHECK_ERROR_RETURN_RET_LOG(mainDecoder_ == nullptr, nullptr,
        "[%{public}s] mainDecoder_ is nullptr", __func__);

    if (info.encodedFormat != IMAGE_WEBP_FORMAT) {
        IMAGE_LOGE("[%{public}s] unsupport format: %{public}s", __func__, info.encodedFormat.c_str());
        return nullptr;
    }

    auto webpMetadata = std::make_shared<WebPMetadata>();
    if (webpMetadata == nullptr) {
        IMAGE_LOGE("[%{public}s] make_shared webpMetadata failed", __func__);
        return nullptr;
    }

    bool ret = false;
    ret = webpMetadata->SetValue(WEBP_METADATA_KEY_CANVAS_PIXEL_WIDTH, std::to_string(info.size.width));
    CHECK_ERROR_RETURN_RET_LOG(!ret, nullptr, "[%{public}s] set canvas pixel width failed", __func__);
    ret = webpMetadata->SetValue(WEBP_METADATA_KEY_CANVAS_PIXEL_HEIGHT, std::to_string(info.size.height));
    CHECK_ERROR_RETURN_RET_LOG(!ret, nullptr, "[%{public}s] set canvas pixel height failed", __func__);

    int32_t unclampedDelayTime = 0;
    errorCode = mainDecoder_->GetImagePropertyInt(index, IMAGE_DELAY_TIME, unclampedDelayTime);
    if (errorCode == SUCCESS) {
        ret = webpMetadata->SetValue(WEBP_METADATA_KEY_UNCLAMPED_DELAY_TIME, std::to_string(unclampedDelayTime));
        CHECK_ERROR_RETURN_RET_LOG(!ret, nullptr, "[%{public}s] set unclamped delay time failed", __func__);

        int32_t delayTime = unclampedDelayTime;
        if (delayTime < WEBP_MIN_FRAME_DURATION) {
            delayTime = WEBP_MIN_FRAME_DURATION;
        } else if (delayTime > WEBP_DELAY_TIME_UINT16_MAX) {
            delayTime = WEBP_DELAY_TIME_UINT16_MAX;
        }
        ret = webpMetadata->SetValue(WEBP_METADATA_KEY_DELAY_TIME, std::to_string(delayTime));
        CHECK_ERROR_RETURN_RET_LOG(!ret, nullptr, "[%{public}s] set delay time failed", __func__);
    }

    int32_t loopCount = 0;
    errorCode = mainDecoder_->GetImagePropertyInt(index, WEBP_METADATA_KEY_LOOP_COUNT, loopCount);
    if (errorCode == SUCCESS) {
        ret = webpMetadata->SetValue(WEBP_METADATA_KEY_LOOP_COUNT, std::to_string(loopCount));
        CHECK_ERROR_RETURN_RET_LOG(!ret, nullptr, "[%{public}s] set loop count failed", __func__);
    }

    {
        std::lock_guard<std::recursive_mutex> metadataGuard(decodingMutex_);
        metadatas_[MetadataType::WEBP] = webpMetadata;
    }
    errorCode = SUCCESS;
    return webpMetadata;
}

uint32_t ImageSource::GetPngMetadata(std::shared_ptr<PngMetadata> &pngMetadata)
{
    // The parser keeps using sourceStreamPtr_ while parsing, and ModifyImageProperties() may replace
    // the stream (RefreshImageSourceBy*) on another thread: hold the decode lock for the whole parse.
    std::lock_guard<std::recursive_mutex> guard(decodingMutex_);
    pngMetadata = std::static_pointer_cast<PngMetadata>(FindMetadataFromMap(MetadataType::PNG));
    if (pngMetadata != nullptr) {
        return SUCCESS;
    }
    ImageInfo info;
    GetImageInfo(info);
    if (info.encodedFormat != IMAGE_PNG_FORMAT) {
        IMAGE_LOGE("[%{public}s] unsupport format: %{public}s", __func__, info.encodedFormat.c_str());
        return ERR_IMAGE_SOURCE_DATA;
    }
    PngMetadataParser parser;
    pngMetadata = std::make_shared<PngMetadata>();
    bool cond = (pngMetadata == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_DATA_ABNORMAL,
        "[%{public}s] make_shared PngMetadata failed", __func__);
    bool decodeRet = parser.SetupPngReading(sourceStreamPtr_.get());
    cond = (!decodeRet);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "Failed to decode PNG header");
    for (const auto& key : ImageKvMetadata::GetPngMetadataKeys()) {
        int32_t intValue = 0;
        double doubleValue = 0.0;
        std::string strValue;
        if (parser.GetPropertyInt(key, intValue)) {
            pngMetadata->SetValue(key, std::to_string(intValue));
        } else if (parser.GetPropertyDouble(key, doubleValue)) {
            pngMetadata->SetValue(key, std::to_string(doubleValue));
        } else if (parser.GetPropertyString(key, strValue)) {
            pngMetadata->SetValue(key, strValue);
        }
    }
    metadatas_[MetadataType::PNG] = pngMetadata;
    return SUCCESS;
}

uint32_t ImageSource::CreateBlobMetadataByImageSource(ImageInfo info, MetadataType type)
{
    std::vector<uint8_t> blobMetadataValue;
    if (info.encodedFormat == IMAGE_JPEG_FORMAT) {
        JpegMpfParser jpegMpfParser;
        jpegMpfParser.ParsingBlobMetadata(sourceStreamPtr_->GetDataPtr(), sourceStreamPtr_->GetStreamSize(),
            blobMetadataValue, type);
    } else {
        CHECK_ERROR_RETURN_RET_LOG(mainDecoder_ == nullptr, ERR_IMAGE_DATA_ABNORMAL, "mainDecoder_ is nullptr");
        mainDecoder_->GetHeifMetadataBlob(blobMetadataValue, type);
    }

    if (!blobMetadataValue.empty()) {
        std::shared_ptr<BlobMetadata> blobMetadata = std::make_shared<BlobMetadata>(type);
        CHECK_ERROR_RETURN_RET(blobMetadata == nullptr, ERR_IMAGE_DATA_ABNORMAL);
        blobMetadata->SetBlob(blobMetadataValue.data(), blobMetadataValue.size());
        {
            std::lock_guard<std::recursive_mutex> metadataGuard(decodingMutex_);
            metadatas_[type] = blobMetadata;
        }
        return SUCCESS;
    }
    return ERR_IMAGE_DATA_ABNORMAL;
}

std::shared_ptr<BlobMetadata> ImageSource::GetBlobMetadata(MetadataType type, uint32_t &errorCode)
{
    auto blobMetadata = std::static_pointer_cast<BlobMetadata>(FindMetadataFromMap(type));
    if (blobMetadata != nullptr) {
        errorCode = SUCCESS;
        return blobMetadata;
    }

    ImageInfo info;
    uint32_t ret = GetImageInfo(info);
    if (ret != SUCCESS) {
        IMAGE_LOGE("Get image info error.");
        errorCode = ERR_IMAGE_SOURCE_DATA;
        return nullptr;
    }
    if (info.encodedFormat != IMAGE_HEIF_FORMAT && info.encodedFormat != IMAGE_JPEG_FORMAT &&
        info.encodedFormat != IMAGE_HEIC_FORMAT) {
        IMAGE_LOGD("Unsupport format: %{public}s", info.encodedFormat.c_str());
        errorCode = ERR_IMAGE_SOURCE_DATA;
        return nullptr;
    }
    errorCode = CreateBlobMetadataByImageSource(info, type);
    if (errorCode != SUCCESS) {
        return nullptr;
    }
    return std::static_pointer_cast<BlobMetadata>(FindMetadataFromMap(type));
}

std::shared_ptr<ImageMetadata> ImageSource::GetMetadataWithIndex(MetadataType type, uint32_t index, uint32_t &errorCode)
{
    errorCode = SUCCESS;
    switch (type) {
        case MetadataType::GIF:
            return GetGifMetadata(index, errorCode);
        case MetadataType::HEIFS:
            return GetHeifsMetadata(index, errorCode);
        default:
            IMAGE_LOGE("Unsupported MetadataType");
            errorCode = ERR_IMAGE_DATA_UNSUPPORT;
            return nullptr;
    }
    errorCode = ERR_IMAGE_DATA_UNSUPPORT;
    return nullptr;
}

std::shared_ptr<ImageMetadata> ImageSource::GetMetadata(MetadataType type, uint32_t &errorCode)
{
    switch (type) {
        case MetadataType::EXIF:
            return GetExifMetadata();
        case MetadataType::FRAGMENT:
            return GetFragmentMetadata(errorCode);
        case MetadataType::XTSTYLE:
        case MetadataType::RFDATAB:
        case MetadataType::RFDATAC:
            return GetBlobMetadata(type, errorCode);
        default:
            IMAGE_LOGE("Unsupported MetadataType");
            errorCode = ERR_IMAGE_DATA_UNSUPPORT;
            return nullptr;
    }
    errorCode = ERR_IMAGE_DATA_UNSUPPORT;
    return nullptr;
}

std::vector<std::shared_ptr<ImageMetadata>> ImageSource::GetAllSupportedMetadataTypes(uint32_t index,
    uint32_t &errorCode)
{
    static const std::vector<MetadataType> allMetadataTypes = {
        MetadataType::EXIF,
        MetadataType::FRAGMENT,
        MetadataType::GIF,
        MetadataType::HEIFS,
        MetadataType::XTSTYLE,
        MetadataType::RFDATAB,
        MetadataType::RFDATAC
    };
    std::vector<std::shared_ptr<ImageMetadata>> metadatas;
    for (const auto &type : allMetadataTypes) {
        std::shared_ptr<ImageMetadata> metadata;
        if (type == MetadataType::GIF || type == MetadataType::HEIFS) {
            metadata = GetMetadataWithIndex(type, index, errorCode);
        } else {
            metadata = GetMetadata(type, errorCode);
        }
        if (metadata == nullptr) {
            IMAGE_LOGE("Get %{public}d metadata failed.", static_cast<uint32_t>(type));
            if (errorCode != SUCCESS) {
                continue;
            }
        }
        metadatas.push_back(metadata);
    }
    errorCode = SUCCESS;
    return metadatas;
}

bool ImageSource::IsDngImage()
{
    ImageInfo info;
    uint32_t ret = GetImageInfo(info);
    bool cond = (ret != SUCCESS);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "IsDngImage GetImageInfo failed");
    IMAGE_LOGD("IsDngImage info.encodedFormat: %{public}s", info.encodedFormat.c_str());
    return info.encodedFormat == DNG_FORMAT;
}

bool ImageSource::IsWebPImage()
{
    ImageInfo info;
    uint32_t ret = GetImageInfo(info);
    bool cond = (ret != SUCCESS);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "IsWebPImage GetImageInfo failed");
    IMAGE_LOGD("IsWebPImage info.encodedFormat: %{public}s", info.encodedFormat.c_str());
    return info.encodedFormat == IMAGE_WEBP_FORMAT;
}

bool ImageSource::IsEncodedFormat(const std::string& encodedFormat)
{
    ImageInfo info;
    CHECK_ERROR_RETURN_RET_LOG(GetImageInfo(info) != SUCCESS, false, "IsEncodedFormat GetImageInfo failed");
    IMAGE_LOGD("IsEncodedFormat expect %{public}s, actual %{public}s",
        encodedFormat.c_str(), info.encodedFormat.c_str());
    return info.encodedFormat == encodedFormat;
}

static void ClearMetadataValue(MetadataValue &value)
{
    value.key.clear();
    value.type = PropertyValueType::UNKNOWN;
    value.stringValue.clear();
    value.intArrayValue.clear();
    value.doubleArrayValue.clear();
    value.bufferValue.clear();
}

uint32_t ImageSource::GetDngImagePropertyByDngSdk(const std::string &key, MetadataValue &value)
{
    ClearMetadataValue(value);
    std::shared_ptr<ExifMetadata> exifMetadata = GetExifMetadata();
    CHECK_ERROR_RETURN_RET_LOG(exifMetadata == nullptr, ERR_IMAGE_DATA_ABNORMAL, "exifMetadata is nullptr");

    bool isDngMetadata = exifMetadata_->GetExifMetadataType() == MetadataType::DNG;
    CHECK_ERROR_RETURN_RET_LOG(!isDngMetadata, ERR_IMAGE_DATA_ABNORMAL,
        "[%{public}s] Failed to cast to DngExifMetadata", __func__);
    std::shared_ptr<DngExifMetadata> dngMetadata = std::static_pointer_cast<DngExifMetadata>(exifMetadata);

    value.key = key;
    return dngMetadata->GetExifProperty(value);
}

std::shared_ptr<AvisMetadata> ImageSource::GetAvisMetadata(uint32_t index, uint32_t &errorCode)
{
    ImageInfo info;
    CHECK_ERROR_RETURN_RET_LOG(GetImageInfo(info) != SUCCESS, nullptr,
        "[%{public}s] GetImageInfo failed", __func__);
    if (info.encodedFormat != IMAGE_AVIS_FORMAT) {
        IMAGE_LOGD("[%{public}s] unsupport format: %{public}s", __func__, info.encodedFormat.c_str());
        return nullptr;
    }

    auto avisMetadata = std::make_shared<AvisMetadata>();
    bool cond = (avisMetadata == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "[%{public}s] make_shared avisMetadata failed", __func__);

    CHECK_ERROR_RETURN_RET_LOG(mainDecoder_ == nullptr, nullptr, "[%{public}s] mainDecoder_ is nullptr", __func__);
    bool ret = false;
    int32_t delayTime = 0;
    errorCode = mainDecoder_->GetImagePropertyInt(index, IMAGE_DELAY_TIME, delayTime);
    if (errorCode == SUCCESS) {
        ret = avisMetadata->SetValue(AVIS_METADATA_KEY_DELAY_TIME, std::to_string(delayTime));
        CHECK_ERROR_RETURN_RET_LOG(!ret, nullptr, "[%{public}s] set delay time failed", __func__);
    } else {
        IMAGE_LOGE("[%{public}s] GetImagePropertyInt failed", __func__);
        return nullptr;
    }

    {
        std::lock_guard<std::recursive_mutex> metadataGuard(decodingMutex_);
        metadatas_[MetadataType::AVIS] = avisMetadata;
    }
    errorCode = SUCCESS;
    return avisMetadata;
}
#endif

bool ImageSource::IsAvisImage()
{
    ImageInfo info;
    uint32_t ret = GetImageInfo(info);
    bool cond = (ret != SUCCESS);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "IsAvisImage GetImageInfo failed");
    IMAGE_LOGD("IsAvisImage info.encodedFormat: %{public}s", info.encodedFormat.c_str());
    return info.encodedFormat == IMAGE_AVIS_FORMAT;
}

uint32_t ImageSource::GetTiffImagePropertyByType(const std::string &key, MetadataValue &value)
{
#if defined(SUPPORT_LIBTIFF)
    ClearMetadataValue(value);
    std::shared_ptr<ExifMetadata> exifMetadata = GetExifMetadata();
    CHECK_ERROR_RETURN_RET_LOG(exifMetadata == nullptr, ERR_IMAGE_DATA_ABNORMAL, "exifMetadata is nullptr");

    bool isTiffMetadata = exifMetadata_->GetExifMetadataType() == MetadataType::TIFF;
    CHECK_ERROR_RETURN_RET_LOG(!isTiffMetadata, ERR_IMAGE_DATA_ABNORMAL,
        "[%{public}s] Failed to cast to TiffExifMetadata", __func__);
    std::shared_ptr<TiffExifMetadata> tiffMetadata = std::static_pointer_cast<TiffExifMetadata>(exifMetadata);

    value.key = key;
    return tiffMetadata->GetExifProperty(value);
#else
    return ERR_IMAGE_DATA_ABNORMAL;
#endif
}

bool ImageSource::IsJpegProgressive(uint32_t &errorCode)
{
    auto iter = GetValidImageStatus(0, errorCode);
    if (iter == imageStatusMap_.end()) {
        IMAGE_LOGE("[ImageSource] IsJpegProgressive, get valid image status fail, ret:%{public}u.", errorCode);
        if (errorCode != ERR_IMAGE_UNKNOWN_FORMAT) {
            errorCode = ERR_IMAGE_SOURCE_DATA;
        }
        return false;
    }

    if (InitMainDecoder() != SUCCESS) {
        IMAGE_LOGE("[ImageSource] IsJpegProgressive, get decoder failed");
        errorCode = ERR_IMAGE_SOURCE_DATA;
        return false;
    }
    return mainDecoder_->IsProgressiveJpeg();
}

uint32_t ImageSource::CreateXMPMetadataByImageSource(const std::string &mimeType)
{
#if !defined(CROSS_PLATFORM)
    uint32_t errorCode = ERROR;
    IMAGE_LOGD("%{public}s enter", __func__);
    if (xmpMetadata_ != nullptr) {
        IMAGE_LOGD("%{public}s xmpMetadata_ already exists", __func__);
        return SUCCESS;
    }

    CHECK_ERROR_RETURN_RET_LOG(sourceStreamPtr_ == nullptr, ERR_IMAGE_SOURCE_DATA,
        "%{public}s sourceStreamPtr is nullptr", __func__);

    // Try to get buffer from sourceStreamPtr first
    CHECK_ERROR_RETURN_RET_LOG(!PrereadSourceStream(), ERR_IMAGE_SOURCE_DATA,
        "%{public}s preread source stream failed", __func__);

    uint32_t bufferSize = sourceStreamPtr_->GetStreamSize();
    bool cond = (bufferSize == 0 || bufferSize > MAX_SOURCE_SIZE);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA,
        "%{public}s invalid stream size: %{public}u", __func__, bufferSize);

    auto bufferPtr = sourceStreamPtr_->GetDataPtr();
    std::unique_ptr<uint8_t[]> tmpGuard;
    if (bufferPtr == nullptr) {
        uint8_t *tmpBuffer = ReadSourceBuffer(bufferSize, errorCode);
        CHECK_ERROR_RETURN_RET_LOG(tmpBuffer == nullptr, errorCode, "%{public}s ReadSourceBuffer failed", __func__);
        tmpGuard.reset(tmpBuffer);
        bufferPtr = tmpBuffer;
    }

    auto accessor = XMPMetadataAccessorFactory::Create(bufferPtr, bufferSize, XMPAccessMode::READ_ONLY_XMP, mimeType);
    CHECK_ERROR_RETURN_RET_LOG(accessor == nullptr, ERR_IMAGE_SOURCE_DATA,
        "%{public}s failed to create XMPMetadataAccessor from buffer", __func__);
    errorCode = accessor->Read();
    CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS, errorCode, "%{public}s failed to read xmp metadata", __func__);
    xmpMetadata_ = accessor->Get();
#endif
    return SUCCESS;
}

std::shared_ptr<XMPMetadata> ImageSource::ReadXMPMetadata(uint32_t &errorCode)
{
    IMAGE_LOGD("%{public}s enter", __func__);
    ImageInfo imageInfo;
    errorCode = GetImageInfo(imageInfo);
    CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS, nullptr, "%{public}s GetImageInfo failed", __func__);

    std::lock_guard<std::recursive_mutex> guard(decodingMutex_);
    std::unique_lock<std::mutex> guardFile(fileMutex_);
    if (xmpMetadata_ != nullptr) {
        IMAGE_LOGD("%{public}s already read xmp metadata", __func__);
        errorCode = SUCCESS;
        return xmpMetadata_;
    }

    errorCode = CreateXMPMetadataByImageSource(imageInfo.encodedFormat);
    CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS, nullptr, "%{public}s failed to create xmp metadata", __func__);
    return xmpMetadata_;
}

uint32_t ImageSource::WriteXMPMetadata(std::shared_ptr<XMPMetadata> &xmpMetadata)
{
#if !defined(CROSS_PLATFORM)
    IMAGE_LOGD("%{public}s enter", __func__);
    ImageInfo imageInfo;
    uint32_t errorCode = GetImageInfo(imageInfo);
    CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS, errorCode, "%{public}s GetImageInfo failed", __func__);
    const std::string &mimeType = imageInfo.encodedFormat;

    std::lock_guard<std::recursive_mutex> guard(decodingMutex_);
    std::unique_lock<std::mutex> guardFile(fileMutex_);
    std::unique_ptr<XMPMetadataAccessor> accessor = nullptr;
    if (!srcFilePath_.empty()) {
        accessor = XMPMetadataAccessorFactory::Create(srcFilePath_, XMPAccessMode::READ_WRITE_XMP, mimeType);
    } else if (srcFd_ != -1) {
        accessor = XMPMetadataAccessorFactory::Create(srcFd_, XMPAccessMode::READ_WRITE_XMP, mimeType);
    } else {
        IMAGE_LOGE("%{public}s no valid file source (path or fd) found", __func__);
        return ERR_MEDIA_INVALID_OPERATION;
    }
    CHECK_ERROR_RETURN_RET_LOG(accessor == nullptr, ERR_IMAGE_SOURCE_DATA,
        "%{public}s failed to create XMPMetadataAccessor from path or fd", __func__);

    accessor->Set(xmpMetadata);

    // Write XMP data (this will automatically update the file)
    errorCode = accessor->Write();
    CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS, errorCode, "%{public}s XMP write failed", __func__);

    xmpMetadata_ = xmpMetadata;
    if (!srcFilePath_.empty()) {
        RefreshImageSourceByPathName();
    }
    if (srcFd_ != -1) {
        RefreshImageSourceByFd();
    }
    Reset();
    IMAGE_LOGD("%{public}s XMP metadata written successfully", __func__);
#endif
    return SUCCESS;
}

uint32_t ImageSource::GetImageRawData(std::vector<uint8_t> &data, uint32_t &bitsPerSample)
{
#if !defined(CROSS_PLATFORM)
    CHECK_ERROR_RETURN_RET_LOG(!IsDngImage(), ERR_IMAGE_MISMATCHED_FORMAT, "not dng image");
    uint32_t errorCode = DngExifMetadata::GetImageRawData(sourceStreamPtr_.get(), data, bitsPerSample);
    CHECK_ERROR_RETURN_RET_LOG(errorCode != SUCCESS,
        errorCode, "GetImageRawData failed %{public}u", errorCode);
#endif
    return SUCCESS;
}

#if !defined(CROSS_PLATFORM)
bool ImageSource::CheckSupportedFormat(const std::string &encodedFormat, uint32_t &errorCode)
{
    if (encodedFormat != IMAGE_HEIF_FORMAT && encodedFormat != IMAGE_JPEG_FORMAT &&
        encodedFormat != IMAGE_HEIC_FORMAT && encodedFormat != IMAGE_AVIF_FORMAT) {
        IMAGE_LOGE("CreatePicture failed, unsupport format: %{public}s", encodedFormat.c_str());
        errorCode = ERR_IMAGE_MISMATCHED_FORMAT;
        return false;
    }
    return true;
}

void ImageSource::InitializeAuxiliaryAndMetadataTypes(const DecodingOptionsForPicture &opts,
    std::set<AuxiliaryPictureType> &auxTypes, std::set<MetadataType> &metadataTypes)
{
    auxTypes = (opts.desireAuxiliaryPictures.size() > 0) ?
        opts.desireAuxiliaryPictures : ImageUtils::GetAllAuxiliaryPictureType();
    metadataTypes = (opts.desiredMetadatas.size() > 0) ?
        opts.desiredMetadatas : ImageUtils::GetAllMetadataType();
}
#endif
} // namespace Media
} // namespace OHOS
