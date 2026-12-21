/*
 * Copyright (C) 2023 Huawei Device Co., Ltd.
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

#include "ext_decoder.h"

#include <algorithm>
#include <limits>
#include <map>
#include <new>
#include <sstream>
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
#include <sys/ioctl.h>
#include <sys/timerfd.h>
#include <linux/dma-buf.h>
#endif

#include "src/codec/SkJpegCodec.h"
#include "src/codec/SkJpegDecoderMgr.h"
#include "ext_pixel_convert.h"
#ifdef SK_ENABLE_OHOS_CODEC
#include "sk_ohoscodec.h"
#endif
#include "image_log.h"
#include "image_dfx.h"
#include "image_format_convert.h"
#include "image_mime_type.h"
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
#include "ffrt.h"
#include "hisysevent.h"
#endif
#include "image_system_properties.h"
#include "image_utils.h"
#include "image_trace.h"
#include "image_func_timer.h"
#include "media_errors.h"
#include "native_buffer.h"
#include "securec.h"
#include "string_ex.h"
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
#include "surface_buffer.h"
#include "hdr_helper.h"
#endif
#ifdef HEIF_HW_DECODE_ENABLE
#include "heif_impl/HeifDecoder.h"
#include "heif_impl/HeifDecoderImpl.h"
#endif
#include "heif_impl/AvifDecoderImpl.h"
#include "buffer_source_stream.h"
#include "color_utils.h"
#include "cr3_format_agent.h"
#include "gif_format_agent.h"
#include "cr3_parser.h"
#include "heif_parser.h"
#include "heif_format_agent.h"
#include "image_trace.h"
#include "heif_type.h"
#include "image/image_plugin_type.h"

#include "image_type_converter.h"
#include "include/core/SkBitmap.h"
#include "include/core/SkCanvas.h"
#include "include/core/SkImage.h"
#include "kv_metadata.h"
#ifdef USE_M133_SKIA
#include "include/codec/SkCodecAnimation.h"
#include "modules/skcms/src/skcms_public.h"
#endif
#include "raw_stream.h"
#include "src/binary_parse/range_checked_byte_ptr.h"
#include "src/image_type_recognition/image_type_recognition_lite.h"
#include "bandjpeg/fast_manager.h"
#include "bandjpeg/progressive_jpeg_decoder.h"

#ifdef JPEG_HW_TILE_DECODE_ENABLE
#include "hardware/jpeg_hw_tile_decoder.h"
#endif

#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
#define DMA_BUF_SET_TYPE _IOW(DMA_BUF_BASE, 2, const char *)
#endif

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_PLUGIN

#undef LOG_TAG
#define LOG_TAG "ExtDecoder"

namespace {
    constexpr static int32_t ZERO = 0;
    constexpr static int32_t NUM_1 = 1;
    constexpr static int32_t NUM_2 = 2;
    constexpr static int32_t NUM_3 = 3;
    constexpr static int32_t NUM_4 = 4;
    constexpr static int32_t OFFSET = 1;
    constexpr static size_t SIZE_ZERO = 0;
    constexpr static uint32_t DEFAULT_SAMPLE_SIZE = 1;
    constexpr static uint32_t OFFSET_0 = 0;
    constexpr static uint32_t OFFSET_1 = 1;
    constexpr static uint32_t OFFSET_2 = 2;
    constexpr static uint32_t OFFSET_3 = 3;
    constexpr static uint32_t OFFSET_5 = 5;
    constexpr static uint32_t SHIFT_BITS_8 = 8;
    constexpr static uint32_t SHIFT_BITS_16 = 16;
    constexpr static uint32_t SHIFT_BITS_24 = 24;
    constexpr static uint32_t DESC_SIGNATURE = 0x64657363;
    constexpr static size_t SIZE_1 = 1;
    constexpr static size_t SIZE_4 = 4;
    constexpr static int HARDWARE_MID_DIM = 1024;
    constexpr static int HARDWARE_ALIGN_SIZE = 16;
    constexpr static int DEFAULT_SCALE_SIZE = 1;
    constexpr static int DOUBLE_SCALE_SIZE = 2;
    constexpr static int FOURTH_SCALE_SIZE = 4;
    constexpr static int MAX_SCALE_SIZE = 8;
    constexpr static float HALF = 0.5;
    constexpr static float QUARTER = 0.25;
    constexpr static float ONE_EIGHTH = 0.125;
    constexpr static uint64_t ICC_HEADER_SIZE = 132;
    constexpr static size_t SMALL_FILE_SIZE = 1000 * 1000 * 10;
    constexpr static int32_t LOOP_COUNT_INFINITE = 0;
    constexpr static int32_t SK_REPETITION_COUNT_INFINITE = -1;
    constexpr static int32_t SK_REPETITION_COUNT_ERROR_VALUE = -2;
    constexpr static int32_t BYTES_PER_YUV_SAMPLE = 2;
    constexpr static int32_t RGBA8888_PIXEL_BYTE_SIZE = 4;
    constexpr static int32_t YUV420_PIXEL_BYTE_SIZE = 1;
    constexpr static int32_t UV_SUBSAMPLE_HORIZONTAL = 2;
    constexpr static int32_t UV_SUBSAMPLE_VERTICAL = 2;
    constexpr static uint32_t HEIF_HARDWARE_TILE_MIN_DIM = 128;
    constexpr static uint32_t HEIF_HARDWARE_TILE_MAX_DIM = 4096;
    constexpr static uint32_t HEIF_HARDWARE_DISPLAY_MIN_DIM = 128;
    constexpr static int LUMA_8_BIT = 8;
    constexpr static int LUMA_10_BIT = 10;
    constexpr static int JPEG_MARKER_LENGTH = 2;
    static constexpr uint8_t JPEG_SOI_HEADER[] = { 0xFF, 0xD8 };
    constexpr static uint64_t BIT_10_MULTIPLIER = 2;
    constexpr static uint32_t GIF_HEADER_AND_SCREEN_SIZE = 13;
    constexpr static uint32_t MAX_TAG_COUNT = 1000;

    static inline bool IsFastGamutConvertSuccess(fast::image::IMAGE_ErrorCode code)
    {
        return code == fast::image::IMAGE_ErrorCode::SUCCESS;
    }
}

namespace OHOS {
namespace ImagePlugin {
using namespace Media;
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
using namespace OHOS::HDI::Base;
using namespace OHOS::HDI::Display::Composer;
#endif
using namespace std;
using piex::binary_parse::RangeCheckedBytePtr;
using piex::image_type_recognition::RecognizeRawImageTypeLite;

const static string DEFAULT_EXIF_VALUE = "default_exif_value";
const static string CODEC_INITED_KEY = "CodecInited";
const static string ENCODED_FORMAT_KEY = "EncodedFormat";
const static string SUPPORT_SCALE_KEY = "SupportScale";
const static string SUPPORT_CROP_KEY = "SupportCrop";
const static string EXT_SHAREMEM_NAME = "EXTRawData";
const static string TAG_ORIENTATION_STRING = "Orientation";
const static string TAG_ORIENTATION_INT = "OrientationInt";
const static string IMAGE_DELAY_TIME = "DelayTime";
const static string IMAGE_DISPOSAL_TYPE = "DisposalType";
const static string IMAGE_LOOP_COUNT = "GIFLoopCount";
const static string WEBP_LOOP_COUNT = "WebPLoopCount";
const static string GIF_CANVAS_PIXEL_WIDTH = "GifCanvasWidth";
const static string GIF_CANVAS_PIXEL_HEIGHT = "GifCanvasHeight";
const static string GIF_HAS_GLOBAL_COLOR_MAP = "GifHasGlobalColorMap";
const static string GIF_UNCLAMPED_DELAY_TIME = "GifUnclampedDelayTime";
const static std::string HW_MNOTE_TAG_HEADER = "HwMnote";
constexpr static uint32_t GIF_HEADER_SIZE = 6;
const static std::string HW_MNOTE_CAPTURE_MODE = "HwMnoteCaptureMode";
const static std::string HW_MNOTE_PHYSICAL_APERTURE = "HwMnotePhysicalAperture";
const static std::string HW_MNOTE_TAG_ROLL_ANGLE = "HwMnoteRollAngle";
const static std::string HW_MNOTE_TAG_PITCH_ANGLE = "HwMnotePitchAngle";
const static std::string HW_MNOTE_TAG_SCENE_FOOD_CONF = "HwMnoteSceneFoodConf";
const static std::string HW_MNOTE_TAG_SCENE_STAGE_CONF = "HwMnoteSceneStageConf";
const static std::string HW_MNOTE_TAG_SCENE_BLUE_SKY_CONF = "HwMnoteSceneBlueSkyConf";
const static std::string HW_MNOTE_TAG_SCENE_GREEN_PLANT_CONF = "HwMnoteSceneGreenPlantConf";
const static std::string HW_MNOTE_TAG_SCENE_BEACH_CONF = "HwMnoteSceneBeachConf";
const static std::string HW_MNOTE_TAG_SCENE_SNOW_CONF = "HwMnoteSceneSnowConf";
const static std::string HW_MNOTE_TAG_SCENE_SUNSET_CONF = "HwMnoteSceneSunsetConf";
const static std::string HW_MNOTE_TAG_SCENE_FLOWERS_CONF = "HwMnoteSceneFlowersConf";
const static std::string HW_MNOTE_TAG_SCENE_NIGHT_CONF = "HwMnoteSceneNightConf";
const static std::string HW_MNOTE_TAG_SCENE_TEXT_CONF = "HwMnoteSceneTextConf";
const static std::string HW_MNOTE_TAG_FACE_COUNT = "HwMnoteFaceCount";
const static std::string HW_MNOTE_TAG_FOCUS_MODE = "HwMnoteFocusMode";
const static std::string JFIF_METADATA_DENSITY_UNIT = "JfifDensityUnit";
const static std::string JFIF_METADATA_IS_PROGRESSIVE = "JfifIsProgressive";
const static std::string JFIF_METADATA_VERSION  = "JfifVersion";
const static std::string JFIF_METADATA_X_DENSITY = "JfifXDensity";
const static std::string JFIF_METADATA_Y_DENSITY = "JfifYDensity";
const static std::string JFIF_METADATA_MAJOR_VERSION = "JFIF_major_version";
const static std::string JFIF_METADATA_MINOR_VERSION = "JFIF_minor_version";
const static std::string HEIFS_METADATA_DELAYTIME = "HeifsDelayTime";
const static std::string HEIFS_METADATA_UNCLAMPED_DELAY_TIME = "HeifsUnclampedDelayTime";
const static std::string HEIFS_METADATA_CANVAS_PIXEL_HEIGHT = "HeifsCanvasHeight";
const static std::string HEIFS_METADATA_CANVAS_PIXEL_WIDTH = "HeifsCanvasWidth";

// SUCCESS is existed in both OHOS::HiviewDFX and OHOS::Media
#define SUCCESS OHOS::Media::SUCCESS
const static std::string DEFAULT_PACKAGE_NAME = "entry";
const static std::string DEFAULT_VERSION_ID = "1";
const static std::string UNKNOWN_IMAGE = "unknown";
constexpr static int NUM_ONE = 1;
constexpr static uint64_t MALLOC_LIMIT = 300 * 1024 * 1024;
constexpr static int RAW_MIN_BYTEREAD = 10000;
#ifdef JPEG_HW_DECODE_ENABLE
const static uint32_t PLANE_COUNT_TWO = 2;
#endif

struct ColorTypeOutput {
    PixelFormat outFormat;
    SkColorType skFormat;
};

struct SkTransInfo {
    SkRect r;
    SkImageInfo info;
    SkBitmap bitmap;
};

static const map<PixelFormat, ColorTypeOutput> COLOR_TYPE_MAP = {
    { PixelFormat::UNKNOWN, { PixelFormat::RGBA_8888, kRGBA_8888_SkColorType } },
    { PixelFormat::RGBA_8888, { PixelFormat::RGBA_8888, kRGBA_8888_SkColorType } },
    { PixelFormat::BGRA_8888, { PixelFormat::BGRA_8888, kBGRA_8888_SkColorType } },
    { PixelFormat::ALPHA_8, { PixelFormat::ALPHA_8, kAlpha_8_SkColorType } },
    { PixelFormat::RGB_565, { PixelFormat::RGB_565, kRGB_565_SkColorType } },
    { PixelFormat::RGB_888, { PixelFormat::RGB_888, kRGB_888x_SkColorType } },
};

static const map<AlphaType, SkAlphaType> ALPHA_TYPE_MAP = {
    { AlphaType::IMAGE_ALPHA_TYPE_OPAQUE, kOpaque_SkAlphaType },
    { AlphaType::IMAGE_ALPHA_TYPE_PREMUL, kPremul_SkAlphaType },
    { AlphaType::IMAGE_ALPHA_TYPE_UNPREMUL, kUnpremul_SkAlphaType },
};

static const map<SkAlphaType, fast::image::AlphaType> FAST_ALPHA_TYPE_MAP = {
    { kOpaque_SkAlphaType, fast::image::AlphaType::OPAQUE },
    { kPremul_SkAlphaType, fast::image::AlphaType::PREMUL },
    { kUnpremul_SkAlphaType, fast::image::AlphaType::UNPREMUL },
    { kUnknown_SkAlphaType, fast::image::AlphaType::UNKNOWN },
};

static const map<SkEncodedImageFormat, string> FORMAT_NAME = {
    { SkEncodedImageFormat::kBMP, "image/bmp" },
    { SkEncodedImageFormat::kGIF, "image/gif" },
    { SkEncodedImageFormat::kICO, "image/x-ico" },
    { SkEncodedImageFormat::kJPEG, "image/jpeg" },
    { SkEncodedImageFormat::kPNG, "image/png" },
    { SkEncodedImageFormat::kWBMP, "image/bmp" },
    { SkEncodedImageFormat::kWEBP, "image/webp" },
    { SkEncodedImageFormat::kPKM, "" },
    { SkEncodedImageFormat::kKTX, "" },
    { SkEncodedImageFormat::kASTC, "" },
    { SkEncodedImageFormat::kDNG, "image/raw" },
    { SkEncodedImageFormat::kHEIF, "image/heif" },
    { SkEncodedImageFormat::kAVIF, "image/avif" },
};

static const map<piex::image_type_recognition::RawImageTypes, string> RAW_FORMAT_NAME = {
    { piex::image_type_recognition::kArwImage, "image/x-sony-arw" },
    { piex::image_type_recognition::kCr2Image, "image/x-canon-cr2" },
    { piex::image_type_recognition::kDngImage, "image/x-adobe-dng" },
    { piex::image_type_recognition::kNefImage, "image/x-nikon-nef" },
    { piex::image_type_recognition::kNrwImage, "image/x-nikon-nrw" },
    { piex::image_type_recognition::kOrfImage, "image/x-olympus-orf" },
    { piex::image_type_recognition::kPefImage, "image/x-pentax-pef" },
    { piex::image_type_recognition::kRafImage, "image/x-fuji-raf" },
    { piex::image_type_recognition::kRw2Image, "image/x-panasonic-rw2" },
    { piex::image_type_recognition::kSrwImage, "image/x-samsung-srw" },
};

#if !defined(CROSS_PLATFORM)
static const map<PixelFormat, int32_t> PIXELFORMAT_TOGRAPHIC_MAP = {
    {PixelFormat::RGBA_1010102, GRAPHIC_PIXEL_FMT_RGBA_1010102},
    {PixelFormat::YCRCB_P010, GRAPHIC_PIXEL_FMT_YCRCB_P010},
    {PixelFormat::YCBCR_P010, GRAPHIC_PIXEL_FMT_YCBCR_P010},
    {PixelFormat::NV12, GRAPHIC_PIXEL_FMT_YCBCR_420_SP},
    {PixelFormat::NV21, GRAPHIC_PIXEL_FMT_YCRCB_420_SP},
    {PixelFormat::RGBA_F16, GRAPHIC_PIXEL_FMT_RGBA16_FLOAT},
    {PixelFormat::BGRA_8888, GRAPHIC_PIXEL_FMT_BGRA_8888},
    {PixelFormat::RGB_565, GRAPHIC_PIXEL_FMT_RGB_565},
};
#endif

#ifdef HEIF_HW_DECODE_ENABLE
static const map<PixelFormat, SkHeifColorFormat> HEIF_FORMAT_MAP = {
    { PixelFormat::RGBA_1010102, kHeifColorFormat_RGBA_1010102 },
    { PixelFormat::YCBCR_P010, kHeifColorFormat_P010_NV12 },
    { PixelFormat::YCRCB_P010, kHeifColorFormat_P010_NV21 },
};
#endif

static const map<PixelFormat, JpegYuvFmt> PLPIXEL_FORMAT_YUV_JPG_MAP = {
    { PixelFormat::NV21, JpegYuvFmt::OutFmt_NV21 }, { PixelFormat::NV12, JpegYuvFmt::OutFmt_NV12 }
};

static void SetDecodeContextBuffer(DecodeContext &context,
    AllocatorType type, uint8_t* ptr, uint64_t count, void* fd)
{
    context.allocatorType = type;
    context.freeFunc = nullptr;
    context.pixelsBuffer.buffer = ptr;
    context.pixelsBuffer.bufferSize = count;
    context.pixelsBuffer.context = fd;
}

static uint32_t ShareMemAlloc(DecodeContext &context, uint64_t count)
{
#if defined(_WIN32) || defined(_APPLE) || defined(ANDROID_PLATFORM) || defined(IOS_PLATFORM)
    IMAGE_LOGE("Unsupport share mem alloc");
    return ERR_IMAGE_DATA_UNSUPPORT;
#else
    auto fd = make_unique<int32_t>();
    *fd = AshmemCreate(EXT_SHAREMEM_NAME.c_str(), count);
    CHECK_ERROR_RETURN_RET_LOG(*fd < 0, ERR_SHAMEM_DATA_ABNORMAL, "AshmemCreate failed");
    int result = AshmemSetProt(*fd, PROT_READ | PROT_WRITE);
    if (result < 0) {
        ::close(*fd);
        IMAGE_LOGE("AshmemSetProt failed");
        return ERR_SHAMEM_DATA_ABNORMAL;
    }
    void* ptr = ::mmap(nullptr, count, PROT_READ | PROT_WRITE, MAP_SHARED, *fd, ZERO);
    if (ptr == MAP_FAILED) {
        ::close(*fd);
        IMAGE_LOGE("::mmap failed");
        return ERR_SHAMEM_DATA_ABNORMAL;
    }
    SetDecodeContextBuffer(context,
        AllocatorType::SHARE_MEM_ALLOC, static_cast<uint8_t*>(ptr), count, fd.release());
    IMAGE_LOGD("%{public}s count is %{public}llu", __func__, static_cast<unsigned long long>(count));
    return SUCCESS;
#endif
}

#if !defined(_WIN32) && !defined(_APPLE) && !defined(ANDROID_PLATFORM) && !defined(IOS_PLATFORM)
static BufferRequestConfig CreateDmaRequestConfig(const SkImageInfo &dstInfo, uint64_t &count, PixelFormat pixelFormat)
{
    BufferRequestConfig requestConfig = {
        .width = dstInfo.width(),
        .height = dstInfo.height(),
        .strideAlignment = 0x8, // set 0x8 as default value to alloc SurfaceBufferImpl
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888, // hardware decode only support rgba8888
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA | BUFFER_USAGE_MEM_MMZ_CACHE,
        .timeout = 0,
        .colorGamut = GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB,
        .transform = GraphicTransformType::GRAPHIC_ROTATE_NONE,
    };
    auto formatSearch = PIXELFORMAT_TOGRAPHIC_MAP.find(pixelFormat);
    requestConfig.format = (formatSearch != PIXELFORMAT_TOGRAPHIC_MAP.end()) ?
        formatSearch->second : GRAPHIC_PIXEL_FMT_RGBA_8888;
    if (ImageUtils::IsYuvFormat(pixelFormat)) {
        uint32_t pixelByte = (pixelFormat == PixelFormat::NV12 || pixelFormat == PixelFormat::NV21) ? NUM_1 : NUM_2;
        count = JpegDecoderYuv::GetYuvOutSize(dstInfo.width(), dstInfo.height()) * pixelByte;
    } else if (requestConfig.format == GRAPHIC_PIXEL_FMT_RGBA16_FLOAT) {
        count = (uint32_t)dstInfo.width() * (uint32_t)dstInfo.height() *
            (uint32_t)ImageUtils::GetPixelBytes(PixelFormat::RGBA_F16);
    }
    return requestConfig;
}
#endif

uint32_t ExtDecoder::DmaMemAlloc(DecodeContext &context, uint64_t count, SkImageInfo &dstInfo)
{
#if defined(_WIN32) || defined(_APPLE) || defined(ANDROID_PLATFORM) || defined(IOS_PLATFORM)
    IMAGE_LOGE("Unsupport dma mem alloc");
    return ERR_IMAGE_DATA_UNSUPPORT;
#else
    BufferRequestConfig requestConfig = CreateDmaRequestConfig(dstInfo, count, context.info.pixelFormat);
    if (context.useNoPadding) {
        requestConfig.usage |= BUFFER_USAGE_PREFER_NO_PADDING | BUFFER_USAGE_ALLOC_NO_IPC;
    }
    return DmaAlloc(context, count, requestConfig);
#endif
}

uint32_t ExtDecoder::JpegHwDmaMemAlloc(DecodeContext &context, uint64_t count, SkImageInfo &dstInfo)
{
#if defined(_WIN32) || defined(_APPLE) || defined(ANDROID_PLATFORM) || defined(IOS_PLATFORM)
    IMAGE_LOGE("Unsupport dma mem alloc");
    return ERR_IMAGE_DATA_UNSUPPORT;
#else
    BufferRequestConfig requestConfig = CreateDmaRequestConfig(dstInfo, count, context.info.pixelFormat);
    if (outputColorFmt_ == V1_2::PIXEL_FMT_YCRCB_420_SP) {
        requestConfig.format = GRAPHIC_PIXEL_FMT_YCRCB_420_SP;
        requestConfig.usage |= BUFFER_USAGE_VENDOR_PRI16; // height is 64-bytes aligned
        IMAGE_LOGD("ExtDecoder::DmaMemAlloc desiredFormat is NV21");
        count = JpegDecoderYuv::GetYuvOutSize(dstInfo.width(), dstInfo.height());
    }
    return DmaAlloc(context, count, requestConfig);
#endif
}

uint32_t ExtDecoder::DmaAlloc(DecodeContext &context, uint64_t count, const OHOS::BufferRequestConfig &requestConfig)
{
#if defined(CROSS_PLATFORM)
    IMAGE_LOGE("Unsupport dma mem alloc");
    return ERR_IMAGE_DATA_UNSUPPORT;
#else
    sptr<SurfaceBuffer> sb = SurfaceBuffer::Create();
    GSError ret = sb->Alloc(requestConfig);
    bool cond = ret != GSERROR_OK;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_DMA_NOT_EXIST,
                               "SurfaceBuffer Alloc failed, %{public}s", GSErrorStr(ret).c_str());
    int fd = sb->GetFileDescriptor();
    if (fd > 0) {
        ioctl(fd, DMA_BUF_SET_TYPE, "pixelmap");
    }
    void* nativeBuffer = sb.GetRefPtr();
    uint8_t* virAddr = static_cast<uint8_t*>(sb->GetVirAddr());
    CHECK_ERROR_RETURN_RET_LOG(virAddr == nullptr, ERR_DMA_DATA_ABNORMAL,
        "ExtDecoder::DmaAlloc GetVirAddr failed");
    int32_t err = ImageUtils::SurfaceBuffer_Reference(nativeBuffer);
    CHECK_ERROR_RETURN_RET_LOG(err != OHOS::GSERROR_OK, ERR_DMA_DATA_ABNORMAL, "NativeBufferReference failed");

    IMAGE_LOGD("ExtDecoder::DmaMemAlloc sb stride is %{public}d, height is %{public}d, size is %{public}d",
        sb->GetStride(), sb->GetHeight(), sb->GetSize());
    SetDecodeContextBuffer(context, AllocatorType::DMA_ALLOC, virAddr, count, nativeBuffer);
    return SUCCESS;
#endif
}

static uint32_t HeapMemAlloc(DecodeContext &context, uint64_t count)
{
    bool invalidHeapBufferSize = count == 0 || count > PIXEL_MAP_MAX_RAM_SIZE;
    CHECK_ERROR_RETURN_RET_LOG(invalidHeapBufferSize, ERR_IMAGE_DATA_ABNORMAL,
        "HeapMemAlloc Invalid value of bufferSize");
    auto out = static_cast<uint8_t *>(malloc(count));
    CHECK_ERROR_RETURN_RET_LOG(out == nullptr, ERR_IMAGE_MALLOC_ABNORMAL, "HeapMemAlloc malloc memory failed");
#ifdef _WIN32
    if (memset_s(out, ZERO, count) != EOK) {
#else
    if (memset_s(out, count, ZERO, count) != EOK) {
#endif
        IMAGE_LOGE("Decode failed, memset buffer failed");
        free(out);
        return ERR_IMAGE_DECODE_FAILED;
    }
    SetDecodeContextBuffer(context, AllocatorType::HEAP_ALLOC, out, count, nullptr);
    return SUCCESS;
}

uint32_t ExtDecoder::UpdateHeifYuvDataInfo(DecodeContext &context, SkImageInfo &heifInfo,
    uint32_t gridTileWidth, uint32_t gridTileHeight)
{
#ifdef HEIF_HW_DECODE_ENABLE
    SurfaceBuffer* sbBuffer = static_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
    CHECK_ERROR_RETURN_RET(sbBuffer == nullptr, ERR_DMA_DATA_ABNORMAL);
    OH_NativeBuffer_Planes *planes = nullptr;
    GSError retVal = sbBuffer->GetPlanesInfo(reinterpret_cast<void**>(&planes));
    if (retVal != OHOS::GSERROR_OK || planes == nullptr || planes->planeCount < NUM_2) {
        IMAGE_LOGE("heif yuv decode, Get planesInfo failed, retVal:%{public}d", retVal);
    } else {
        uint32_t uvPlaneIndex = (context.info.pixelFormat == PixelFormat::NV12 ||
                context.info.pixelFormat == PixelFormat::YCBCR_P010) ? NUM_1 : NUM_2;
        // The UV plane index is derived from the pixel format while planeCount comes from the HDI
        // driver, so only indices the driver actually filled may be read. A two-plane interleaved
        // layout always carries UV in plane 1, whatever the format is named.
        if (uvPlaneIndex >= planes->planeCount) {
            IMAGE_LOGW("heif yuv decode, uv plane index %{public}u exceeds planeCount %{public}u, use plane 1",
                uvPlaneIndex, static_cast<uint32_t>(planes->planeCount));
            uvPlaneIndex = NUM_1;
        }
        if (IsHeifRegionDecode()) {
            context.yuvInfo.imageSize = { heifGridRegionInfo_.colCount * static_cast<int32_t>(gridTileWidth) -
                heifGridRegionInfo_.widthPadding,
                heifGridRegionInfo_.rowCount * static_cast<int32_t>(gridTileHeight) -
                heifGridRegionInfo_.heightPadding };
        } else {
            context.yuvInfo.imageSize = { heifInfo.width(), heifInfo.height() };
        }
        context.yuvInfo.yWidth = static_cast<uint32_t>(heifInfo.width());
        context.yuvInfo.yHeight = static_cast<uint32_t>(heifInfo.height());
        context.yuvInfo.uvWidth = static_cast<uint32_t>((heifInfo.width() + 1) / NUM_2);
        context.yuvInfo.uvHeight = static_cast<uint32_t>((heifInfo.height() + 1) / NUM_2);
        context.yuvInfo.yStride = planes->planes[0].columnStride;
        context.yuvInfo.uvStride = planes->planes[uvPlaneIndex].columnStride;
        context.yuvInfo.yOffset = planes->planes[0].offset;
        context.yuvInfo.uvOffset = planes->planes[uvPlaneIndex].offset;
    }
    return SUCCESS;
#else
    return ERR_IMAGE_DATA_UNSUPPORT;
#endif
}

uint32_t ExtDecoder::HeifYUVMemAlloc(OHOS::ImagePlugin::DecodeContext &context, SkImageInfo &heifInfo)
{
#ifdef HEIF_HW_DECODE_ENABLE
    auto heifContext = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    CHECK_ERROR_RETURN_RET(heifContext == nullptr, ERR_IMAGE_INVALID_PARAMETER);
    GridInfo gridInfo = heifContext->GetGridInfo();
    if (IsHeifRegionDecode()) {
        SetHeifDecodeRegion(context, static_cast<int32_t>(gridInfo.tileWidth),
            static_cast<int32_t>(gridInfo.tileHeight));
        SkImageInfo dstInfo = SkImageInfo::Make(static_cast<int>(heifGridRegionInfo_.colCount * gridInfo.tileWidth),
            static_cast<int>(heifGridRegionInfo_.rowCount * gridInfo.tileHeight), dstInfo_.colorType(),
            dstInfo_.alphaType(), dstInfo_.refColorSpace());
        uint64_t byteCount = static_cast<uint64_t>(dstInfo.computeMinByteSize());
        CHECK_ERROR_RETURN_RET_LOG(SkImageInfo::ByteSizeOverflowed(byteCount), ERR_IMAGE_TOO_LARGE,
            "%{public}s too large byteCount: %{public}llu", __func__, static_cast<unsigned long long>(byteCount));
        bool cond = DmaMemAlloc(context, byteCount, dstInfo) != SUCCESS;
        CHECK_INFO_RETURN_RET_LOG(cond, ERR_DMA_NOT_EXIST, "DmaMemAlloc execution failed.");
        IMAGE_LOGI("Do Heif YUV Type Region Decode, xy [%{public}d , %{public}d], wh [%{public}d x %{public}d]",
            desiredRegion_.left, desiredRegion_.top, desiredRegion_.width, desiredRegion_.height);
    } else {
        uint64_t byteCount = static_cast<uint64_t>(heifInfo.computeMinByteSize());
        CHECK_ERROR_RETURN_RET_LOG(SkImageInfo::ByteSizeOverflowed(byteCount), ERR_IMAGE_TOO_LARGE,
            "%{public}s too large byteCount: %{public}llu", __func__, static_cast<unsigned long long>(byteCount));
        bool cond = DmaMemAlloc(context, byteCount, heifInfo) != SUCCESS;
        CHECK_INFO_RETURN_RET_LOG(cond, ERR_DMA_NOT_EXIST, "DmaMemAlloc execution failed.");
    }
    auto* dstBuffer = static_cast<uint8_t*>(context.pixelsBuffer.buffer);
    auto* sbBuffer = reinterpret_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
    int32_t rowStride = sbBuffer->GetStride();
    CHECK_ERROR_RETURN_RET(rowStride <= 0, ERR_DMA_DATA_ABNORMAL);
    IMAGE_LOGI("ExtDecoder::HeifYUVMemAlloc sb stride is %{public}d, height is %{public}d, size is %{public}d",
        sbBuffer->GetStride(), sbBuffer->GetHeight(), sbBuffer->GetSize());
    return UpdateHeifYuvDataInfo(context, heifInfo, gridInfo.tileWidth, gridInfo.tileHeight);
#else
    return ERR_IMAGE_DATA_UNSUPPORT;
#endif
}

ExtDecoder::ExtDecoder() : codec_(nullptr), frameCount_(ZERO)
{
    dstSubset_.fLeft = 0;
    dstSubset_.fRight = 0;
    dstSubset_.fBottom = 0;
    dstSubset_.fTop = 0;
}

ExtDecoder::~ExtDecoder() = default;

void ExtDecoder::SetSource(InputDataStream &sourceStream)
{
    gifCacheIndex_ = SkCodec::kNoFrame;
    stream_ = &sourceStream;
    streamOff_ = sourceStream.Tell();
    if (streamOff_ >= sourceStream.GetStreamSize()) {
        streamOff_ = ZERO;
    }
}

void ExtDecoder::Reset()
{
    stream_ = nullptr;
    previewStream_.reset();
    codec_ = nullptr;
    frameCount_ = 0;
    gifCache_.reset();
    gifCacheIndex_ = SkCodec::kNoFrame;
    gifCacheInfo_.reset();
    gifCacheStride_ = 0;
    dstInfo_.reset();
    dstSubset_ = SkIRect::MakeEmpty();
    info_.reset();
    rawEncodedFormat_.clear();
    gifMetadataParsed_ = false;
    gifHasGlobalColorMap_ = false;
}

static inline float Max(float a, float b)
{
    return (a > b) ? a : b;
}

bool ExtDecoder::GetScaledSize(int &dWidth, int &dHeight, float &scale)
{
    bool cond = info_.isEmpty() && !DecodeHeader();
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "DecodeHeader failed in GetScaledSize!");
    cond = info_.isEmpty();
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "empty image info in GetScaledSize!");
    if (cropAndScaleStrategy_ == OHOS::Media::CropAndScaleStrategy::CROP_FIRST) {
        dWidth = info_.width();
        dHeight = info_.height();
        IMAGE_LOGI("do not scale while decoding");
        return true;
    }
    float finalScale = scale;
    if (scale == ZERO) {
        finalScale = Max(static_cast<float>(dWidth) / info_.width(),
            static_cast<float>(dHeight) / info_.height());
    }
    cond = codec_ == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "codec is null in GetScaledSize!");
    auto scaledDimension = codec_->getScaledDimensions(finalScale);
    dWidth = scaledDimension.width();
    dHeight = scaledDimension.height();
    scale = finalScale;
    IMAGE_LOGD("IsSupportScaleOnDecode info [%{public}d x %{public}d]", info_.width(), info_.height());
    IMAGE_LOGD("IsSupportScaleOnDecode [%{public}d x %{public}d]", dWidth, dHeight);
    IMAGE_LOGD("IsSupportScaleOnDecode [%{public}f]", scale);
    return true;
}

#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
bool ExtDecoder::GetHardwareScaledSize(int &dWidth, int &dHeight, float &scale) {
    bool cond = info_.isEmpty() && !DecodeHeader();
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "DecodeHeader failed in GetHardwareScaledSize!");
    cond = info_.isEmpty();
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "empty image info in GetHardwareScaledSize!");
    float finalScale = scale;
    int oriWidth = info_.width();
    int oriHeight = info_.height();
    if (scale == ZERO) {
        finalScale = Max(static_cast<float>(dWidth) / oriWidth,
                         static_cast<float>(dHeight) / oriHeight);
    }
    // calculate sample size and dst size for hardware decode
    if (finalScale > HALF) {
        sampleSize_ = 1;
    } else if (finalScale > QUARTER) {
        sampleSize_ = 2;
    } else if (finalScale > ONE_EIGHTH) {
        sampleSize_ = 4;
    } else {
        sampleSize_ = 8;
    }
#ifdef HEIF_HW_DECODE_ENABLE
    if (codec_->getEncodedFormat() == SkEncodedImageFormat::kHEIF) {
        ValidateSampleSize();
    }
#endif
    dWidth = (oriWidth + (int)sampleSize_ - NUM_ONE) / (int)sampleSize_;
    dHeight = (oriHeight + (int)sampleSize_ - NUM_ONE) / (int)sampleSize_;
    return true;
}
#endif

int ExtDecoder::GetSoftwareScaledSize(int dwidth, int dheight) {
    bool cond = dstSubset_.isEmpty() && !DecodeHeader();
    CHECK_INFO_RETURN_RET_LOG(cond, DEFAULT_SCALE_SIZE, "DecodeHeader failed in GetSoftwareScaledSize!");
    int softSampleSize;
    int oriWidth = dstSubset_.width();
    int oriHeight = dstSubset_.height();
    cond = (oriWidth == 0 || oriHeight == 0);
    CHECK_INFO_RETURN_RET_LOG(cond, DEFAULT_SCALE_SIZE,
        "oriWidth or oriHeight is zero, %{public}d, %{public}d", oriWidth, oriHeight);
    float finalScale = Max(static_cast<float>(dwidth) / oriWidth,
                        static_cast<float>(dheight) / oriHeight);
    // calculate sample size and dst size for hardware decode
    if (finalScale > HALF) {
        softSampleSize = DEFAULT_SCALE_SIZE;
    } else if (finalScale > QUARTER) {
        softSampleSize = DOUBLE_SCALE_SIZE;
    } else if (finalScale > ONE_EIGHTH) {
        softSampleSize = FOURTH_SCALE_SIZE;
    } else {
        softSampleSize = MAX_SCALE_SIZE;
    }
    return softSampleSize;
}

bool ExtDecoder::GetSampleSize(int dstWidth, int dstHeight)
{
    int oriWidth = info_.width();
    int oriHeight = info_.height();
    bool cond = oriWidth == 0 || oriHeight == 0;
    CHECK_ERROR_RETURN_RET(cond, false);
    if (dstWidth >= oriWidth || dstHeight >= oriHeight) {
        softSampleSize_ = 1;
        return true;
    }
    float finalScale = Max(static_cast<float>(dstWidth) / oriWidth, static_cast<float>(dstHeight) / oriHeight);
    // calculate sample size for sample decode
    if (finalScale > HALF) {
        softSampleSize_ = 1;
    } else if (finalScale > QUARTER) {
        softSampleSize_ = 2;
    } else if (finalScale > ONE_EIGHTH) {
        softSampleSize_ = 4;
    } else {
        softSampleSize_ = 8;
    }
    return true;
}

bool ExtDecoder::IsSupportScaleOnDecode()
{
    constexpr float HALF_SCALE = 0.5f;
    int w = ZERO;
    int h = ZERO;
    float scale = HALF_SCALE;
    return GetScaledSize(w, h, scale);
}

bool ExtDecoder::IsSupportCropOnDecode()
{
    bool cond = info_.isEmpty() && !DecodeHeader();
    CHECK_ERROR_RETURN_RET(cond, false);
    SkIRect innerRect = info_.bounds().makeInset(OFFSET, OFFSET);
    return IsSupportCropOnDecode(innerRect);
}

bool ExtDecoder::IsSupportCropOnDecode(SkIRect &target)
{
    bool cond = info_.isEmpty() && !DecodeHeader();
    CHECK_ERROR_RETURN_RET(cond, false);
    CHECK_ERROR_RETURN_RET(supportRegionFlag_, true);
    SkIRect orgbounds = info_.bounds();
    SkIRect source = target;
    if (orgbounds.contains(target) && codec_->getValidSubset(&target)) {
        return source == target;
    }
    return false;
}

bool ExtDecoder::IsSupportSampleDecode(OHOS::Media::PixelFormat desiredFormat)
{
    bool cond = info_.isEmpty() && !DecodeHeader();
    CHECK_ERROR_RETURN_RET(cond, false);
    cond = static_cast<int32_t>(desiredFormat) > static_cast<int32_t>(PixelFormat::BGRA_8888);
    CHECK_ERROR_RETURN_RET(cond, false);
    cond = dstSubset_.left() != 0 || dstSubset_.top() != 0 || dstSubset_.right() != 0 || dstSubset_.bottom() != 0;
    CHECK_ERROR_RETURN_RET(cond, false);
    return ImageSystemProperties::GetPngSampleDecodeEnabled() &&
        codec_->getEncodedFormat() == SkEncodedImageFormat::kPNG;
}

bool ExtDecoder::HasProperty(string key)
{
    if (CODEC_INITED_KEY.compare(key) == ZERO) {
        return CheckCodec();
    } else if (ENCODED_FORMAT_KEY.compare(key) == ZERO) {
        return true;
    } else if (SUPPORT_SCALE_KEY.compare(key) == ZERO) {
        return IsSupportScaleOnDecode();
    } else if (SUPPORT_CROP_KEY.compare(key) == ZERO) {
        return IsSupportCropOnDecode();
    }
    return false;
}

uint32_t ExtDecoder::GetImageSize(uint32_t index, Size &size)
{
    IMAGE_LOGD("GetImageSize index:%{public}u", index);
    CHECK_ERROR_RETURN_RET_LOG(!CheckIndexValied(index), ERR_IMAGE_INVALID_PARAMETER,
        "Invalid index:%{public}u, range:%{public}d", index, frameCount_);
    IMAGE_LOGD("GetImageSize index:%{public}u, range:%{public}d", index, frameCount_);
    // Info has been get in check process, or empty on get failed.
    CHECK_ERROR_RETURN_RET_LOG(info_.isEmpty(), ERR_IMAGE_DECODE_HEAD_ABNORMAL,
        "GetImageSize failed, decode header failed.");
    size.width = info_.width();
    size.height = info_.height();
    return SUCCESS;
}

static inline bool IsLowDownScale(const Size &size, SkImageInfo &info)
{
    return size.width < info.width() &&
        size.height < info.height();
}

static inline bool IsValidCrop(const OHOS::Media::Rect &crop, SkImageInfo &info, SkIRect &out)
{
    out = SkIRect::MakeXYWH(crop.left, crop.top, crop.width, crop.height);
    bool cond = out.fLeft < ZERO || out.fTop < ZERO;
    CHECK_ERROR_RETURN_RET(cond, false);
    if (out.fRight > info.width()) {
        out.fRight = info.width();
    }
    if (out.fBottom > info.height()) {
        out.fBottom = info.height();
    }
    return true;
}

static sk_sp<SkColorSpace> getDesiredColorSpace(SkImageInfo &srcInfo, const PixelDecodeOptions &opts)
{
    CHECK_ERROR_RETURN_RET(opts.plDesiredColorSpace == nullptr, srcInfo.refColorSpace());
    return opts.plDesiredColorSpace->ToSkColorSpace();
}

bool ExtDecoder::IsHeifValidCrop(OHOS::Media::Rect &crop, SkImageInfo &info,
    int32_t gridInfoCols, int32_t gridInfoRows)
{
    bool invalidHeifCrop = crop.height < ZERO || crop.width < ZERO || crop.left < ZERO || crop.top < ZERO;
    CHECK_ERROR_RETURN_RET(invalidHeifCrop, false);
    if (crop.height > info.height() - crop.top) {
        int64_t totalHeight = static_cast<int64_t>(gridInfoRows) * heifGridRegionInfo_.tileHeight;
        if (totalHeight < 0 || totalHeight > INT32_MAX) {
            return false;
        }
        heifGridRegionInfo_.heightPadding = static_cast<int32_t>(totalHeight) - info.height();
        crop.height = info.height() - crop.top;
    }
    if (crop.width > info.width() - crop.left) {
        int64_t totalWidth = static_cast<int64_t>(gridInfoCols) * heifGridRegionInfo_.tileWidth;
        if (totalWidth < 0 || totalWidth > INT32_MAX) {
            return false;
        }
        heifGridRegionInfo_.widthPadding = static_cast<int32_t>(totalWidth) - info.width();
        crop.width = info.width() - crop.left;
    }
    desiredRegion_.left = crop.left;
    desiredRegion_.top = crop.top;
    desiredRegion_.width = crop.width;
    desiredRegion_.height = crop.height;
    return true;
}

uint32_t ExtDecoder::ExtractHeifRegion(const PixelDecodeOptions &opts)
{
#ifdef HEIF_HW_DECODE_ENABLE
    if (opts.CropRect.width <= ZERO || opts.CropRect.height <= ZERO) {
        desiredRegion_ = {0, 0, 0, 0};
        heifGridRegionInfo_ = {0, 0, 0, 0, 0, 0, false};
        return SUCCESS;
    }
    bool cond = codec_ == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, SUCCESS, "Decode failed, codec is null");
    SkEncodedImageFormat skEncodeFormat = codec_->getEncodedFormat();
    if (skEncodeFormat == SkEncodedImageFormat::kHEIF) {
        auto heifContext = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
        CHECK_ERROR_RETURN_RET_LOG(heifContext == nullptr, ERR_IMAGE_DECODE_FAILED,
            "Decode heifContext is nullptr");
        GridInfo gridInfo = heifContext->GetGridInfo();
        if (gridInfo.tileWidth > INT32_MAX || gridInfo.tileHeight > INT32_MAX ||
            gridInfo.cols > INT32_MAX || gridInfo.rows > INT32_MAX) {
            IMAGE_LOGE("Invalid heif grid info exceeds INT32_MAX, w=%{public}u h=%{public}u c=%{public}u r=%{public}u",
                gridInfo.tileWidth, gridInfo.tileHeight, gridInfo.cols, gridInfo.rows);
            return ERR_IMAGE_INVALID_PARAMETER;
        }
        if (gridInfo.tileWidth != static_cast<uint32_t>(info_.width()) ||
            gridInfo.tileHeight != static_cast<uint32_t>(info_.height())) {
            heifGridRegionInfo_.isGridType = true;
            heifGridRegionInfo_.tileWidth = static_cast<int32_t>(gridInfo.tileWidth);
            heifGridRegionInfo_.tileHeight = static_cast<int32_t>(gridInfo.tileHeight);
        }
        PixelDecodeOptions heifOpts = opts;
        bool invalidHeifCrop = !IsHeifValidCrop(heifOpts.CropRect, info_, static_cast<int32_t>(gridInfo.cols),
            static_cast<int32_t>(gridInfo.rows));
        CHECK_ERROR_RETURN_RET_LOG(invalidHeifCrop, ERR_IMAGE_INVALID_PARAMETER,
            "Invalid heif crop rect xy [%{public}d x %{public}d], wh [%{public}d x %{public}d]",
            opts.CropRect.left, opts.CropRect.top, opts.CropRect.width, opts.CropRect.height);
    }
    return SUCCESS;
#else
    return SUCCESS;
#endif
}

static bool IsSampleDecodeFormat(SkEncodedImageFormat format)
{
    return format == SkEncodedImageFormat::kJPEG || format == SkEncodedImageFormat::kHEIF ||
        format == SkEncodedImageFormat::kPNG;
}

bool ExtDecoder::IsProgressiveJpeg()
{
    bool cond = CheckCodec();
    CHECK_ERROR_RETURN_RET_LOG(!cond, false, "%{public}s check codec fail", __func__);

    bool isProgressive = false;
    if (codec_->getEncodedFormat() == SkEncodedImageFormat::kJPEG) {
        SkJpegCodec* codec = static_cast<SkJpegCodec*>(codec_.get());
        cond = (codec == nullptr || codec->decoderMgr() == nullptr|| codec->decoderMgr()->dinfo() == nullptr);
        CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s invalid SkJpegCodec", __func__);

        struct jpeg_decompress_struct* dInfo = codec->decoderMgr()->dinfo();
        isProgressive = dInfo->progressive_mode;
        CHECK_INFO_PRINT_LOG(isProgressive, "%{public}s image is progressive JPEG", __func__);
    }
    return isProgressive;
}

bool ExtDecoder::IsYuv444TenBitSource()
{
#ifdef HEIF_HW_DECODE_ENABLE
    bool cond = CheckCodec();
    CHECK_ERROR_RETURN_RET_LOG(!cond, false, "%{public}s check codec fail", __func__);
    if (codec_->getEncodedFormat() != SkEncodedImageFormat::kHEIF) {
        return false;
    }

    auto heifContext = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    CHECK_ERROR_RETURN_RET_LOG(heifContext == nullptr, false, "IsYuv444TenBitSource heifContext is nullptr");
    return heifContext->IsYuv444TenBitSource();
#else
    return false;
#endif
}

uint32_t ExtDecoder::CheckDecodeOptions(uint32_t index, const PixelDecodeOptions &opts)
{
    bool cond = ExtractHeifRegion(opts) != SUCCESS;
    CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_INVALID_PARAMETER);
    IMAGE_LOGD("%{public}s IN, dstSubset_: xy [%{public}d x %{public}d] right,bottom: [%{public}d x %{public}d]",
        __func__, dstSubset_.left(), dstSubset_.top(), dstSubset_.right(), dstSubset_.bottom());
    size_t tempSrcByteCount = info_.computeMinByteSize();
    size_t tempDstByteCount = dstInfo_.computeMinByteSize();
    bool srcOverflowed = SkImageInfo::ByteSizeOverflowed(tempSrcByteCount);
    bool dstOverflowed = supportRegionFlag_ ? false : SkImageInfo::ByteSizeOverflowed(tempDstByteCount);
    IMAGE_LOGD("%{public}s srcOverflowed: %{public}d, dstOverflowed: %{public}d, supportRegionFlag_: %{public}d",
        __func__, srcOverflowed, dstOverflowed, supportRegionFlag_);
    cond = dstOverflowed;
    if (IsProgressiveJpeg() || !IsSampleDecodeFormat(codec_->getEncodedFormat())) {
        cond = cond || srcOverflowed;
    }
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_TOO_LARGE,
        "Image too large, srcInfo_height: %{public}d, srcInfo_width: %{public}d, "
        "dstInfo_height: %{public}d, dstInfo_width: %{public}d",
        info_.height(), info_.width(), dstInfo_.height(), dstInfo_.width());

    dstOptions_.fFrameIndex = static_cast<int>(index);
#ifdef IMAGE_COLORSPACE_FLAG
    dstColorSpace_ = opts.plDesiredColorSpace;
#endif
    return SUCCESS;
}

uint32_t ExtDecoder::CheckCropRect(const PixelDecodeOptions &opts)
{
    IMAGE_LOGD("%{public}s IN, opts.CropRect: xy [%{public}d x %{public}d] wh [%{public}d x %{public}d]",
        __func__, opts.CropRect.left, opts.CropRect.top, opts.CropRect.width, opts.CropRect.height);
    bool cond = !IsValidCrop(opts.CropRect, info_, dstSubset_);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "Invalid crop rect top:%{public}d, bottom:%{public}d, left:%{public}d, right:%{public}d",
        dstSubset_.top(), dstSubset_.bottom(), dstSubset_.left(), dstSubset_.right());
    IMAGE_LOGD("%{public}s IN, dstSubset_: xy [%{public}d x %{public}d] right,bottom: [%{public}d x %{public}d]",
        __func__, dstSubset_.left(), dstSubset_.top(), dstSubset_.right(), dstSubset_.bottom());
    return SUCCESS;
}

bool ExtDecoder::IsRegionDecodeSupported(uint32_t index, const PixelDecodeOptions &opts, PlImageInfo &info)
{
    CHECK_ERROR_RETURN_RET(PreDecodeCheck(index) != SUCCESS, false);
    if (static_cast<int32_t>(opts.desiredPixelFormat) > static_cast<int32_t>(PixelFormat::BGRA_8888)) {
        return false;
    }
    if (opts.cropAndScaleStrategy != OHOS::Media::CropAndScaleStrategy::CROP_FIRST) {
        return false;
    }
    if (codec_->getEncodedFormat() != SkEncodedImageFormat::kJPEG &&
        codec_->getEncodedFormat() != SkEncodedImageFormat::kPNG) {
        return false;
    }
    // Progressive JPEG goes to the fast region backend, which serves only
    // RGBA_8888/BGRA_8888/RGB_565 and rejects pixelmap reuse. Keep the flag aligned
    // with that capability so unsupported progressive requests fall back to the
    // standard (whole-image) decode path instead of failing after dispatch.
    // Non-progressive JPEG/PNG keep the broader <= BGRA_8888 gate via SkOHOSCodec.
    if (IsProgressiveJpeg()) {
        bool progressiveCapableFormat = opts.desiredPixelFormat == PixelFormat::RGBA_8888 ||
            opts.desiredPixelFormat == PixelFormat::BGRA_8888 ||
            opts.desiredPixelFormat == PixelFormat::RGB_565;
        if (!progressiveCapableFormat || opts.plReusePixelmap != nullptr) {
            return false;
        }
    }
    return true;
}

#ifdef HEIF_HW_DECODE_ENABLE
static bool IsYuv444TenBitOutputFormat(Media::PixelFormat format)
{
    return format == Media::PixelFormat::RGBA_1010102 ||
        format == Media::PixelFormat::YCBCR_P010 ||
        format == Media::PixelFormat::YCRCB_P010;
}

uint32_t ExtDecoder::IsSupportedYuv444OutputFormat(Media::PixelFormat desired)
{
    if (IsYuv444TenBitOutputFormat(desired)) {
        return SUCCESS;
    }
    switch (desired) {
        case Media::PixelFormat::NV12:
        case Media::PixelFormat::NV21:
        case Media::PixelFormat::RGBA_8888:
        case Media::PixelFormat::BGRA_8888:
        case Media::PixelFormat::RGB_565:
            return SUCCESS;
        default:
            return ERR_MEDIA_FORMAT_UNSUPPORT;
    }
}

Media::PixelFormat ExtDecoder::AdjustYuv444OutputFormat(Media::PixelFormat desired, bool is10BitSource) const
{
    if (!is10BitSource && IsYuv444TenBitOutputFormat(desired)) {
        IMAGE_LOGI("yuv444 8bit source downgrades desired pixel format:%{public}d to RGBA_8888",
            static_cast<int>(desired));
        return Media::PixelFormat::RGBA_8888;
    }
    return desired;
}

uint32_t ExtDecoder::CheckYuv444OutputFormat(const PixelDecodeOptions &opts, PlImageInfo &info)
{
    if (codec_ == nullptr || codec_->getEncodedFormat() != SkEncodedImageFormat::kHEIF) {
        return SUCCESS;
    }
    auto heifDecoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    if (heifDecoder == nullptr || !heifDecoder->IsYuv444Source()) {
        return SUCCESS;
    }
    uint32_t ret = IsSupportedYuv444OutputFormat(opts.desiredPixelFormat);
    CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ret,
        "Unsupported desired pixel format:%{public}d for yuv444 source",
        static_cast<int>(opts.desiredPixelFormat));
    info.pixelFormat = AdjustYuv444OutputFormat(opts.desiredPixelFormat, heifDecoder->IsYuv444TenBitSource());
    return SUCCESS;
}
#endif

uint32_t ExtDecoder::SetDecodeOptions(uint32_t index, const PixelDecodeOptions &opts, PlImageInfo &info)
{
    bool cond = !CheckIndexValied(index);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "Invalid index:%{public}u, range:%{public}d", index, frameCount_);
    cond = opts.sampleSize != DEFAULT_SAMPLE_SIZE;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "Do not support sample size now!");
    cropAndScaleStrategy_ = opts.cropAndScaleStrategy;
    auto desireColor = ConvertToColorType(opts.desiredPixelFormat, info.pixelFormat);
    auto desireAlpha = ConvertToAlphaType(opts.desireAlphaType, info.alphaType);
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    outputColorFmt_ = (opts.desiredPixelFormat == PixelFormat::NV21 ||
                       opts.desiredPixelFormat == PixelFormat::YCBCR_P010) ?
                       V1_2::PIXEL_FMT_YCRCB_420_SP : V1_2::PIXEL_FMT_RGBA_8888;
#endif

    if (codec_) {
        SkEncodedImageFormat skEncodeFormat = codec_->getEncodedFormat();
        if (skEncodeFormat == SkEncodedImageFormat::kJPEG && IsYuv420Format(opts.desiredPixelFormat)) {
            info.pixelFormat = opts.desiredPixelFormat;
            desiredSizeYuv_.width = opts.desiredSize.width;
            desiredSizeYuv_.height = opts.desiredSize.height;
        }
        if (skEncodeFormat == SkEncodedImageFormat::kHEIF && IsYuv420Format(opts.desiredPixelFormat)) {
            info.pixelFormat = opts.desiredPixelFormat;
        }
#ifdef HEIF_HW_DECODE_ENABLE
        uint32_t yuv444Ret = CheckYuv444OutputFormat(opts, info);
        CHECK_ERROR_RETURN_RET(yuv444Ret != SUCCESS, yuv444Ret);
#endif
        if (skEncodeFormat == SkEncodedImageFormat::kAVIF) {
            auto decoder = reinterpret_cast<AvifDecoderImpl*>(codec_->getHeifContext());
            CHECK_ERROR_RETURN_RET_LOG(decoder == nullptr, ERR_IMAGE_DATA_UNSUPPORT, "Avif Decoder is nullptr.");
#ifndef CROSS_PLATFORM
            uint32_t errorCode = decoder->IsSupportedPixelFormat(opts.isAnimationDecode, opts.desiredPixelFormat);
            CHECK_ERROR_RETURN_RET(errorCode != SUCCESS, errorCode);
#endif
        }
    }
    regionDesiredSize_.width = opts.desiredSize.width;
    regionDesiredSize_.height = opts.desiredSize.height;
    // SK only support low down scale
    int dstWidth = opts.desiredSize.width;
    int dstHeight = opts.desiredSize.height;
    float scale = ZERO;
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    if (IsSupportHardwareDecode()) {
        // get dstInfo for hardware decode
        if (IsLowDownScale(opts.desiredSize, info_) && GetHardwareScaledSize(dstWidth, dstHeight, scale)) {
            hwDstInfo_ = SkImageInfo::Make(dstWidth, dstHeight, desireColor, desireAlpha, info_.refColorSpace());
        } else {
            hwDstInfo_ = SkImageInfo::Make(info_.width(), info_.height(),
                                           desireColor, desireAlpha, info_.refColorSpace());
        }
        // restore dstWidth and dstHeight
        dstWidth = opts.desiredSize.width;
        dstHeight = opts.desiredSize.height;
    }
#endif
    cond = codec_ == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "codec_ is nullptr");
    if (codec_->getEncodedFormat() != SkEncodedImageFormat::kHEIF) {
        if (IsLowDownScale(opts.desiredSize, info_) && GetScaledSize(dstWidth, dstHeight, scale)) {
            dstInfo_ = SkImageInfo::Make(dstWidth, dstHeight, desireColor, desireAlpha,
                getDesiredColorSpace(info_, opts));
        } else {
            dstInfo_ = SkImageInfo::Make(info_.width(), info_.height(),
                desireColor, desireAlpha, getDesiredColorSpace(info_, opts));
        }
    } else {
        SetHeifSampleSize(opts, dstWidth, dstHeight, desireColor, desireAlpha);
    }
    uint32_t resCode = CheckCropRect(opts);
    CHECK_ERROR_RETURN_RET(resCode != SUCCESS, resCode);
    supportRegionFlag_ = IsRegionDecodeSupported(index, opts, info);
    IMAGE_LOGD("[REGION] IsRegionDecodeSupported -> supportRegionFlag_=%{public}d (progressive=%{public}d)",
        supportRegionFlag_, IsProgressiveJpeg() ? 1 : 0);
#ifdef SK_ENABLE_OHOS_CODEC
    if (IsSupportSampleDecode(opts.desiredPixelFormat) &&
        GetSampleSize(opts.desiredSize.width, opts.desiredSize.height)) {
        dstWidth = info_.width() / softSampleSize_;
        dstHeight = info_.height() / softSampleSize_;
        dstInfo_ = SkImageInfo::Make(dstWidth, dstHeight, desireColor, desireAlpha,
            getDesiredColorSpace(info_, opts));
    }
#endif
    resCode = CheckDecodeOptions(index, opts);
    CHECK_ERROR_RETURN_RET(resCode != SUCCESS, resCode);
    info.size.width = dstInfo_.width();
    info.size.height = dstInfo_.height();
    reusePixelmap_ = opts.plReusePixelmap;
    return SUCCESS;
}

uint32_t ExtDecoder::SetContextPixelsBuffer(uint64_t byteCount, DecodeContext &context)
{
    CHECK_ERROR_RETURN_RET(byteCount == ZERO, ERR_IMAGE_INVALID_PARAMETER);
    if (context.allocatorType == Media::AllocatorType::SHARE_MEM_ALLOC) {
        return ShareMemAlloc(context, byteCount);
    } else if (context.allocatorType == Media::AllocatorType::DMA_ALLOC) {
        return DmaMemAlloc(context, byteCount, dstInfo_);
    }
    return HeapMemAlloc(context, byteCount);
}

static void DebugInfo(SkImageInfo &info, SkImageInfo &dstInfo, SkCodec::Options &opts)
{
    IMAGE_LOGD("Decode source info: WH[%{public}d x %{public}d], A %{public}d, C %{public}d.",
        info.width(), info.height(),
        info.alphaType(), info.colorType());
    IMAGE_LOGD("Decode dst info: WH[%{public}d x %{public}d], A %{public}d, C %{public}d.",
        dstInfo.width(), dstInfo.height(), dstInfo.alphaType(), dstInfo.colorType());
    if (opts.fSubset != nullptr) {
        IMAGE_LOGD("Decode dstOpts sub: (%{public}d, %{public}d), WH[%{public}d x %{public}d]",
            opts.fSubset->fLeft, opts.fSubset->fTop,
            opts.fSubset->width(), opts.fSubset->height());
    }
}

static void LogIncompleteDecodeInput(SkCodec::Result result, InputDataStream *stream)
{
    if (result == SkCodec::kIncompleteInput || result == SkCodec::kErrorInInput) {
        IMAGE_LOGW("Decode input incomplete or invalid, result:%{public}d, sourceSize:%{public}zu, "
            "position:%{public}u", result, stream ? stream->GetStreamSize() : 0,
            stream ? stream->Tell() : 0);
    }
}

static uint64_t GetByteSize(int32_t width, int32_t height)
{
    return static_cast<uint64_t>(width * height + ((width + 1) / NUM_2) * ((height + 1) / NUM_2) * NUM_2);
}

static void UpdateContextYuvInfo(DecodeContext &context, DestConvertInfo &destInfo)
{
    context.yuvInfo.imageSize.width = static_cast<int32_t>(destInfo.width);
    context.yuvInfo.imageSize.height = static_cast<int32_t>(destInfo.height);
    context.yuvInfo.yWidth = destInfo.width;
    context.yuvInfo.yHeight = destInfo.height;
    context.yuvInfo.yStride = destInfo.yStride;
    context.yuvInfo.uvWidth = static_cast<uint32_t>((destInfo.width + 1) / NUM_2);
    context.yuvInfo.uvHeight = static_cast<uint32_t>((destInfo.height + 1) / NUM_2);
    context.yuvInfo.uvStride = destInfo.uvStride;
    context.yuvInfo.yOffset = destInfo.yOffset;
    context.yuvInfo.uvOffset = destInfo.uvOffset;
}

static void FreeContextBuffer(const Media::CustomFreePixelMap &func, AllocatorType allocType, PlImageBuffer &buffer)
{
    if (buffer.buffer == nullptr && buffer.context == nullptr) {
        // Already released by another path: do not call the application free callback a second time.
        return;
    }
    if (func != nullptr) {
        func(buffer.buffer, buffer.context, buffer.bufferSize);
        buffer.buffer = nullptr;
        buffer.context = nullptr;
        buffer.bufferSize = 0;
        return;
    }

#if !(defined CROSS_PLATFORM || defined _WIN32 || defined _APPLE || defined IOS_PLATFORM || defined ANDROID_PLATFORM)
    if (allocType == AllocatorType::SHARE_MEM_ALLOC) {
        int *fd = static_cast<int *>(buffer.context);
        if (buffer.buffer != nullptr) {
            ::munmap(buffer.buffer, buffer.bufferSize);
        }
        if (fd != nullptr) {
            ::close(*fd);
            delete fd;
        }
        buffer.buffer = nullptr;
        buffer.context = nullptr;
        buffer.bufferSize = 0;
        return;
    } else if (allocType == AllocatorType::DMA_ALLOC) {
        if (buffer.buffer != nullptr) {
            ImageUtils::SurfaceBuffer_Unreference(static_cast<SurfaceBuffer *>(buffer.context));
        }
    } else if (allocType == AllocatorType::HEAP_ALLOC) {
        if (buffer.buffer != nullptr) {
            free(buffer.buffer);
        }
    }
#else
    (void)allocType;
    if (buffer.buffer != nullptr) {
        free(buffer.buffer);
    }
#endif
    buffer.buffer = nullptr;
    buffer.context = nullptr;
    buffer.bufferSize = 0;
}

static void ResetProgressiveBuffer(DecodeContext &context)
{
#if !defined(CROSS_PLATFORM)
    FreeContextBuffer(context.freeFunc, context.allocatorType, context.pixelsBuffer);
    ProgressiveJpegDecoder::ResetDecodeContextPixelsBuffer(context);
#else
    (void)context;
#endif
}
 
static void FlushProgressiveBuffer(DecodeContext &context)
{
#if !defined(CROSS_PLATFORM)
    CHECK_ERROR_RETURN(context.allocatorType != AllocatorType::DMA_ALLOC);
    SurfaceBuffer* surfaceBuffer = reinterpret_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
    bool skipFlush = surfaceBuffer == nullptr || !(surfaceBuffer->GetUsage() & BUFFER_USAGE_MEM_MMZ_CACHE);
    CHECK_ERROR_RETURN(skipFlush);
    GSError err = surfaceBuffer->FlushCache();
    if (err != GSERROR_OK) {
        IMAGE_LOGE("FlushCache failed, GSError=%{public}d", err);
    }
#else
    (void)context;
#endif
}
 
static void UpdateProgressiveRgbOutputInfo(const ProgressiveJpegDecoder::RgbDecodePlan &plan, DecodeContext &context)
{
    if (plan.useDesiredSize) {
        context.outInfo.size = {plan.dstInfo.width(), plan.dstInfo.height()};
    }
}

uint32_t ExtDecoder::ConvertFormatToYUV(DecodeContext &context, SkImageInfo &skInfo,
    uint64_t byteCount, PixelFormat format)
{
    ConvertDataInfo srcDataInfo;
    srcDataInfo.buffer = static_cast<uint8_buffer_type>(context.pixelsBuffer.buffer);
    srcDataInfo.bufferSize = byteCount;
    srcDataInfo.imageSize = {skInfo.width(), skInfo.height()};
    srcDataInfo.pixelFormat = context.pixelFormat;
    srcDataInfo.colorSpace = static_cast<ColorSpace>(context.colorSpace);
#if !defined(CROSS_PLATFORM)
    if (context.allocatorType == AllocatorType::DMA_ALLOC && context.pixelsBuffer.context != nullptr) {
        auto sb = reinterpret_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
        srcDataInfo.stride = static_cast<uint32_t>(sb->GetStride());
    }
#endif

    DestConvertInfo destInfo = {skInfo.width(), skInfo.height()};
    destInfo.format = format;
    destInfo.allocType = context.allocatorType;
    auto ret = Media::ImageFormatConvert::ConvertImageFormat(srcDataInfo, destInfo);
    CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ret, "Decode convert failed , ret=%{public}d", ret);
    FreeContextBuffer(context.freeFunc, context.allocatorType, context.pixelsBuffer);
    SetDecodeContextBuffer(context, context.allocatorType, static_cast<uint8_t *>(destInfo.buffer),
        destInfo.bufferSize, destInfo.context);
    context.info.pixelFormat = format;
    UpdateContextYuvInfo(context, destInfo);
    return SUCCESS;
}

static uint32_t RGBxToRGB(uint8_t* srcBuffer, size_t srsSize,
    uint8_t* dstBuffer, size_t dstSize, size_t pixelCount)
{
    ExtPixels src = {srcBuffer, srsSize, pixelCount};
    ExtPixels dst = {dstBuffer, dstSize, pixelCount};
    auto res = ExtPixelConvert::RGBxToRGB(src, dst);
    bool cond = res != SUCCESS;
    CHECK_ERROR_PRINT_LOG(cond, "RGBxToRGB failed %{public}d", res);
    return res;
}

uint32_t ExtDecoder::PreDecodeCheck(uint32_t index)
{
    CHECK_ERROR_RETURN_RET_LOG(!CheckIndexValied(index), ERR_IMAGE_INVALID_PARAMETER,
        "Decode failed, invalid index:%{public}u, range:%{public}d", index, frameCount_);
    CHECK_ERROR_RETURN_RET_LOG(codec_ == nullptr, ERR_IMAGE_DECODE_FAILED, "Decode failed, codec is null");
    CHECK_ERROR_RETURN_RET_LOG(dstInfo_.isEmpty(), ERR_IMAGE_DECODE_FAILED, "Decode failed, dst info is empty");
    return SUCCESS;
}

static bool IsColorSpaceSupport(SkJpegCodec* codec)
{
    bool cond = codec == nullptr || codec->decoderMgr() == nullptr || codec->decoderMgr()->dinfo() == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "SkJpegCodec is null");
    struct jpeg_decompress_struct* pCinfo = codec->decoderMgr()->dinfo();
    if (pCinfo->jpeg_color_space == JCS_YCbCr || pCinfo->jpeg_color_space == JCS_GRAYSCALE) {
        return true;
    }
    IMAGE_LOGE("unsupported in color: %{public}d", pCinfo->jpeg_color_space);
    return false;
}

uint32_t ExtDecoder::PreDecodeCheckYuv(uint32_t index, PixelFormat desiredFormat)
{
    uint32_t ret = PreDecodeCheck(index);
    CHECK_ERROR_RETURN_RET(ret != SUCCESS, ret);
    SkEncodedImageFormat skEncodeFormat = codec_->getEncodedFormat();
    bool cond = skEncodeFormat != SkEncodedImageFormat::kJPEG;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_DESIRED_PIXELFORMAT_UNSUPPORTED,
                               "PreDecodeCheckYuv, not support to create 420 data from not jpeg");
    CHECK_ERROR_RETURN_RET(stream_ == nullptr, ERR_IMAGE_SOURCE_DATA);
    auto iter = PLPIXEL_FORMAT_YUV_JPG_MAP.find(desiredFormat);
    CHECK_ERROR_RETURN_RET_LOG(iter == PLPIXEL_FORMAT_YUV_JPG_MAP.end(), ERR_IMAGE_INVALID_PARAMETER,
        "PreDecodeCheckYuv desiredFormat format not valid");
    uint32_t jpegBufferSize = stream_->GetStreamSize();
    CHECK_ERROR_RETURN_RET_LOG(jpegBufferSize == 0, ERR_IMAGE_SOURCE_DATA, "PreDecodeCheckYuv jpegBufferSize 0");
    cond = !IsColorSpaceSupport(static_cast<SkJpegCodec*>(codec_.get()));
    CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_SOURCE_DATA);
    return SUCCESS;
}

bool ExtDecoder::ResetCodec()
{
    codec_ = nullptr;
    stream_->Seek(streamOff_);
    return ExtDecoder::CheckCodec();
}

#ifdef JPEG_HW_DECODE_ENABLE
uint32_t ExtDecoder::DoHardWareDecode(DecodeContext &context)
{
    CHECK_ERROR_RETURN_RET(HardWareDecode(context) == SUCCESS, SUCCESS);
    return ERROR;
}
#endif

static bool IsAllocatorTypeSupportHwDecode(const DecodeContext &context)
{
    CHECK_ERROR_RETURN_RET(!context.isAppUseAllocator, true);
    return context.allocatorType == Media::AllocatorType::DMA_ALLOC;
}

bool ExtDecoder::IsHeifSharedMemDecode(DecodeContext &context)
{
    return codec_->getEncodedFormat() == SkEncodedImageFormat::kHEIF && context.isAppUseAllocator &&
        context.allocatorType == Media::AllocatorType::SHARE_MEM_ALLOC;
}

void ExtDecoder::FillYuvInfo(DecodeContext &context, SkImageInfo &dstInfo)
{
    if (context.allocatorType == AllocatorType::SHARE_MEM_ALLOC) {
        if (IsHeifRegionDecode()) {
            context.yuvInfo.imageSize = { heifGridRegionInfo_.colCount * heifGridRegionInfo_.tileWidth -
                heifGridRegionInfo_.widthPadding,
                heifGridRegionInfo_.rowCount * heifGridRegionInfo_.tileHeight -
                heifGridRegionInfo_.heightPadding };
        } else {
            context.yuvInfo.imageSize = { dstInfo.width(), dstInfo.height() };
        }
        context.yuvInfo.imageSize = {dstInfo.width(), dstInfo.height()};
        context.yuvInfo.yWidth = static_cast<uint32_t>(dstInfo.width());
        context.yuvInfo.yHeight = static_cast<uint32_t>(dstInfo.height());
        context.yuvInfo.uvWidth = static_cast<uint32_t>((dstInfo.width() + 1) / BYTES_PER_YUV_SAMPLE);
        context.yuvInfo.uvHeight = static_cast<uint32_t>((dstInfo.height() + 1) / BYTES_PER_YUV_SAMPLE);
        context.yuvInfo.yStride = static_cast<uint32_t>(dstInfo.width());
        context.yuvInfo.uvStride = context.yuvInfo.uvWidth + context.yuvInfo.uvWidth;
        context.yuvInfo.yOffset = 0;
        context.yuvInfo.uvOffset = static_cast<uint32_t>(dstInfo.width() * dstInfo.height());
    }
}

#ifdef HEIF_HW_DECODE_ENABLE
bool SetOutPutFormat(OHOS::Media::PixelFormat pixelFormat, HeifDecoderImpl* decoder)
{
    bool ret = false;
    if (pixelFormat == PixelFormat::RGB_565) {
        ret = decoder->setOutputColor(kHeifColorFormat_RGB565);
    } else if (pixelFormat == PixelFormat::RGBA_8888) {
        ret = decoder->setOutputColor(kHeifColorFormat_RGBA_8888);
    } else if (pixelFormat == PixelFormat::BGRA_8888) {
        ret = decoder->setOutputColor(kHeifColorFormat_BGRA_8888);
    } else if (pixelFormat == PixelFormat::NV12) {
        ret = decoder->setOutputColor(kHeifColorFormat_NV12);
    } else if (pixelFormat == PixelFormat::NV21) {
        ret = decoder->setOutputColor(kHeifColorFormat_NV21);
    }
    return ret;
}
#endif

void ExtDecoder::UpdateDstInfoAndOutInfo(DecodeContext &context)
{
    if (sampleSize_ != DEFAULT_SAMPLE_SIZE) {
        sampleSize_ = DEFAULT_SAMPLE_SIZE;
        dstInfo_ = SkImageInfo::Make(info_.width(), info_.height(), dstInfo_.colorType(),
            dstInfo_.alphaType(), dstInfo_.refColorSpace());
        context.outInfo.size.width = info_.width();
        context.outInfo.size.height = info_.height();
    }
}

uint32_t ExtDecoder::DoHeifSharedMemDecode(DecodeContext &context)
{
#ifdef HEIF_HW_DECODE_ENABLE
    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    CHECK_ERROR_RETURN_RET_LOG(decoder == nullptr, ERR_IMAGE_DATA_UNSUPPORT, "Decode HeifDecoder is nullptr");
    uint64_t byteCount;
    uint64_t rowStride;
    if (IsHeifRegionDecode()) {
        UpdateHeifRegionDstInfo(context);
    }
    UpdateDstInfoAndOutInfo(context);
    rowStride = dstInfo_.minRowBytes64();
    byteCount = dstInfo_.computeMinByteSize();
    GridInfo gridInfo = decoder->GetGridInfo();
    if (IsYuv420Format(context.info.pixelFormat)) {
        if (IsHeifRegionDecode()) {
            UpdateHeifRegionDstInfo(context);
            rowStride = gridInfo.tileWidth * static_cast<uint32_t>(heifGridRegionInfo_.colCount) -
                static_cast<uint32_t>(heifGridRegionInfo_.widthPadding);
            byteCount = JpegDecoderYuv::GetYuvOutSize(dstInfo_.width(), dstInfo_.height());
        } else {
            rowStride = static_cast<uint32_t>(dstInfo_.width());
            byteCount = JpegDecoderYuv::GetYuvOutSize(dstInfo_.width(), dstInfo_.height());
        }
    }
    CHECK_ERROR_RETURN_RET_LOG(SkImageInfo::ByteSizeOverflowed(byteCount), ERR_IMAGE_TOO_LARGE,
        "%{public}s too large byteCount: %{public}llu", __func__, static_cast<unsigned long long>(byteCount));
    CHECK_ERROR_RETURN_RET(!SetOutPutFormat(context.info.pixelFormat, decoder), ERR_IMAGE_DATA_UNSUPPORT);
    uint32_t res = ShareMemAlloc(context, byteCount);
    CHECK_ERROR_RETURN_RET(res != SUCCESS, res);
    if (IsHeifRegionDecode()) {
        decoder->SetDecodeRegion(heifGridRegionInfo_.colCount, heifGridRegionInfo_.rowCount,
            desiredRegion_.left, desiredRegion_.top, rowStride);
        decoder->SetPadding(heifGridRegionInfo_.widthPadding, heifGridRegionInfo_.heightPadding);
    }
    decoder->setDstBuffer(reinterpret_cast<uint8_t *>(context.pixelsBuffer.buffer), rowStride, nullptr);
    bool decodeRet = decoder->SwDecode(context.isAppUseAllocator);
    if (!decodeRet) {
        decoder->getErrMsg(context.hardDecodeError);
    } else if (IsYuv420Format(context.info.pixelFormat)) {
        FillYuvInfo(context, dstInfo_);
    }
    return decodeRet ? SUCCESS : ERR_IMAGE_DATA_UNSUPPORT;
#else
    return ERR_IMAGE_DATA_UNSUPPORT;
#endif
}

OHOS::Media::Size ExtDecoder::GetHeifRegionGridSize()
{
    OHOS::Media::Size heifGridSize = {gridTileWidth_, gridTileHeight_};
    return heifGridSize;
}

void ExtDecoder::SetHeifDecodeRegion(DecodeContext &context, int32_t gridTileWidth, int32_t gridTileHeight)
{
    if (gridTileWidth <= ZERO || gridTileHeight <= ZERO) {
        return;
    }
    double tempRegionColCount = ((desiredRegion_.left % gridTileWidth) + desiredRegion_.width) /
        static_cast<double>(gridTileWidth);
    double tempRegionRowCount = ((desiredRegion_.top % gridTileHeight) + desiredRegion_.height) /
        static_cast<double>(gridTileHeight);
    heifGridRegionInfo_.colCount = ceil(tempRegionColCount);
    heifGridRegionInfo_.rowCount = ceil(tempRegionRowCount);
    gridTileWidth_ = gridTileWidth;
    gridTileHeight_ = gridTileHeight;
    context.outInfo.size.height = heifGridRegionInfo_.rowCount *
        gridTileHeight - heifGridRegionInfo_.heightPadding;
    context.outInfo.size.width = heifGridRegionInfo_.colCount *
        gridTileWidth - heifGridRegionInfo_.widthPadding;
}

void ExtDecoder::UpdateHeifRegionDstInfo(DecodeContext &context)
{
#ifdef HEIF_HW_DECODE_ENABLE
    auto heifContext = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    CHECK_ERROR_RETURN_LOG(heifContext == nullptr, "Decode heifContext is nullptr");
    GridInfo gridInfo = heifContext->GetGridInfo();
    SetHeifDecodeRegion(context, static_cast<int32_t>(gridInfo.tileWidth), static_cast<int32_t>(gridInfo.tileHeight));
    if (context.allocatorType == Media::AllocatorType::SHARE_MEM_ALLOC) {
        dstInfo_ = SkImageInfo::Make(heifGridRegionInfo_.colCount * gridInfo.tileWidth -
            heifGridRegionInfo_.widthPadding, heifGridRegionInfo_.rowCount *
            gridInfo.tileHeight - heifGridRegionInfo_.heightPadding,
            dstInfo_.colorType(), dstInfo_.alphaType(), dstInfo_.refColorSpace());
    } else {
        dstInfo_ = SkImageInfo::Make(heifGridRegionInfo_.colCount * gridInfo.tileWidth,
            heifGridRegionInfo_.rowCount * gridInfo.tileHeight,
            dstInfo_.colorType(), dstInfo_.alphaType(), dstInfo_.refColorSpace());
    }
#else
    return;
#endif
}

void ExtDecoder::UpdateHeifSKInfo(DecodeContext &context, uint64_t &rowStride)
{
#ifdef HEIF_HW_DECODE_ENABLE
    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    CHECK_ERROR_RETURN_LOG(decoder == nullptr, "Decode HeifDecoder is nullptr");
    auto dstBuffer = reinterpret_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
    decoder->SetDecodeRegion(heifGridRegionInfo_.colCount, heifGridRegionInfo_.rowCount,
        desiredRegion_.left, desiredRegion_.top, dstBuffer->GetStride());
    dstInfo_ = SkImageInfo::Make(info_.width(), info_.height(), dstInfo_.colorType(),
        dstInfo_.alphaType(), dstInfo_.refColorSpace());
    rowStride = dstInfo_.minRowBytes64();
#else
    return;
#endif
}

bool ExtDecoder::IsHeifRegionDecode()
{
#ifdef HEIF_HW_DECODE_ENABLE
    if (desiredRegion_.width > ZERO && desiredRegion_.height > ZERO && heifGridRegionInfo_.isGridType &&
        cropAndScaleStrategy_ != OHOS::Media::CropAndScaleStrategy::SCALE_FIRST) {
        auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
        bool cond = decoder == nullptr;
        CHECK_ERROR_RETURN_RET_LOG(cond, false, "Decode Heifdecoder is nullptr");
        bool unsupportedHeifRegion = decoder->IsHeifHasAlphaImage() || decoder->IsYuv444Source() ||
            !decoder->IsHeifGainmapDivisibility(info_.width(), info_.height()) ||
            decoder->IsHeifGainmapYuv400();
        CHECK_INFO_RETURN_RET_LOG(unsupportedHeifRegion, false,
            "Heif image contains alpha channels or yuv444 source, or the size not be an integer multiple of GainMap");
        return true;
    }
    return false;
#else
    return false;
#endif
}

uint32_t ExtDecoder::DoRegionDecode(DecodeContext &context)
{
#ifdef JPEG_HW_TILE_DECODE_ENABLE
    JPEGHWTILE_SCOPE_EXECUTE(
        JpegHwRegionDecoder jpegHwRegionDecoder;
        if (jpegHwRegionDecoder.IsSupport(context, this) && jpegHwRegionDecoder.DoTileDecode()) {
            return SUCCESS;
        }
    );
#endif

#ifdef SK_ENABLE_OHOS_CODEC
    if (ProgressiveJpegDecoder::IsProgressiveJpeg(codec_.get())) {
        return ProgressiveDecodeRegion(context);
    }
    auto skOHOSCodec = SkOHOSCodec::MakeFromCodec(std::move(codec_));
    // Ask the codec for a scaled subset
    SkIRect decodeSubset = dstSubset_;
    bool cond = skOHOSCodec == nullptr || !skOHOSCodec->getSupportedSubset(&decodeSubset);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_DECODE_FAILED, "Error: Could not get subset");
    int sampleSize = GetSoftwareScaledSize(regionDesiredSize_.width, regionDesiredSize_.height);
    ImageFuncTimer imageFuncTimer("%s, decodeSubset: left:%d, top:%d, width:%d, height:%d, sampleSize:%d", __func__,
        decodeSubset.left(), decodeSubset.top(), decodeSubset.width(), decodeSubset.height(), sampleSize);
    SkISize scaledSize = skOHOSCodec->getSampledSubsetDimensions(sampleSize, decodeSubset);
    SkImageInfo decodeInfo = dstInfo_.makeWH(scaledSize.width(), scaledSize.height());

    uint64_t byteCount = decodeInfo.computeMinByteSize();
    CHECK_ERROR_RETURN_RET_LOG(SkImageInfo::ByteSizeOverflowed(byteCount), ERR_IMAGE_TOO_LARGE,
        "%{public}s too large region size: %{public}llu", __func__, static_cast<unsigned long long>(byteCount));
    uint32_t res = 0;
    if (context.allocatorType == Media::AllocatorType::DMA_ALLOC) {
        res = DmaMemAlloc(context, byteCount, decodeInfo);
    } else if (context.allocatorType == Media::AllocatorType::SHARE_MEM_ALLOC) {
        res = ShareMemAlloc(context, byteCount);
    }
    CHECK_ERROR_RETURN_RET_LOG(res != SUCCESS, ERR_IMAGE_DECODE_FAILED,
        "do region decode failed, SetContextPixelsBuffer failed");

    uint8_t* dstBuffer = static_cast<uint8_t *>(context.pixelsBuffer.buffer);
    uint64_t rowStride = decodeInfo.minRowBytes64();
    if (context.allocatorType == Media::AllocatorType::DMA_ALLOC) {
        SurfaceBuffer* sbBuffer = reinterpret_cast<SurfaceBuffer*> (context.pixelsBuffer.context);
        CHECK_ERROR_RETURN_RET_LOG(sbBuffer == nullptr, ERR_IMAGE_DECODE_FAILED,
            "%{public}s: surface buffer is nullptr", __func__);
        rowStride = static_cast<uint64_t>(sbBuffer->GetStride());
    }

    // Decode into the destination bitmap
    SkOHOSCodec::OHOSOptions options;
    options.fSampleSize = sampleSize;
    options.fSubset = &decodeSubset;
    SkCodec::Result result = skOHOSCodec->getOHOSPixels(decodeInfo, dstBuffer, rowStride, &options);
    LogIncompleteDecodeInput(result, stream_);
    switch (result) {
        case SkCodec::kSuccess:
        case SkCodec::kIncompleteInput:
        case SkCodec::kErrorInInput:
            context.outInfo.size.width = decodeInfo.width();
            context.outInfo.size.height = decodeInfo.height();
            return SUCCESS;
        default:
            IMAGE_LOGE("Error: Could not get pixels with message %{public}s", SkCodec::ResultToString(result));
            return ERR_IMAGE_DECODE_FAILED;
    }
#else
    return SUCCESS;
#endif
}

static bool GetProgressiveRegionFormat(const DecodeContext &context, const SkImageInfo &decodeInfo,
    fast::image::RGBFormat &format)
{
    // The fast region backend serves packed RGB888/RGBA/BGRA/RGB565; list the formats
    // the framework can request through CROP_FIRST region decode. colourType must match
    // the pixel format so the DMA buffer format and the backend output agree.
    switch (context.info.pixelFormat) {
        case PixelFormat::RGBA_8888:
            if (decodeInfo.colorType() != kRGBA_8888_SkColorType) {
                return false;
            }
            format = fast::image::RGBFormat::RGBA8888;
            return true;
        case PixelFormat::BGRA_8888:
            if (decodeInfo.colorType() != kBGRA_8888_SkColorType) {
                return false;
            }
            format = fast::image::RGBFormat::BGRA8888;
            return true;
        case PixelFormat::RGB_565:
            if (decodeInfo.colorType() != kRGB_565_SkColorType) {
                return false;
            }
            format = fast::image::RGBFormat::RGB565;
            return true;
        default:
            return false;
    }
}

uint32_t ExtDecoder::PrepareProgressiveRegionParams(DecodeContext &context, SkImageInfo &decodeInfo,
    fast::image::bandjpeg::RegionDecodeParams &params)
{
    fast::image::RGBFormat format;
    CHECK_ERROR_RETURN_RET_LOG(!GetProgressiveRegionFormat(context, dstInfo_, format), ERR_IMAGE_DATA_UNSUPPORT,
        "[REGION] ProgressiveDecodeRegion format unsupported (pixFmt %{public}d, colorType %{public}d)",
        static_cast<int32_t>(context.info.pixelFormat), static_cast<int32_t>(dstInfo_.colorType()));
    const ProgressiveJpegDecoder::RgbRegionOptions geometry = {
        info_.width(), info_.height(), dstSubset_.left(), dstSubset_.top(),
        dstSubset_.width(), dstSubset_.height(), regionDesiredSize_.width, regionDesiredSize_.height
    };
    CHECK_ERROR_RETURN_RET_LOG(!ProgressiveJpegDecoder::BuildRgbRegionParams(geometry, params),
        ERR_IMAGE_INVALID_PARAMETER,
        "[REGION] BuildRgbRegionParams failed, region wh [%{public}d x %{public}d]",
        dstSubset_.width(), dstSubset_.height());
    // Scale (FULL/HALF/QUARTER/EIGHTH) is chosen by BuildRgbRegionParams from the region
    // vs desired size; the fast backend serves reduced-IDCT scales natively and requires
    // dstWidth/dstHeight to exactly equal the derived values below.
    decodeInfo = dstInfo_.makeWH(static_cast<int32_t>(params.dstWidth),
        static_cast<int32_t>(params.dstHeight));
    const uint64_t byteCount = decodeInfo.computeMinByteSize();
    CHECK_ERROR_RETURN_RET(byteCount == 0 || SkImageInfo::ByteSizeOverflowed(byteCount) ||
        byteCount > std::numeric_limits<uint32_t>::max(), ERR_IMAGE_TOO_LARGE);
    params.rgbFormat = format;
    return SUCCESS;
}

uint32_t ExtDecoder::AllocProgressiveRegionBuffer(DecodeContext &context, SkImageInfo &decodeInfo, bool &allocated)
{
    allocated = context.pixelsBuffer.buffer == nullptr;
    if (!allocated) {
        return SUCCESS;
    }
    const uint64_t byteCount = decodeInfo.computeMinByteSize();
    uint32_t res = SUCCESS;
    switch (context.allocatorType) {
        case Media::AllocatorType::SHARE_MEM_ALLOC:
            res = ShareMemAlloc(context, byteCount);
            break;
        case Media::AllocatorType::HEAP_ALLOC:
        case Media::AllocatorType::DEFAULT:
            res = HeapMemAlloc(context, byteCount);
            break;
        case Media::AllocatorType::DMA_ALLOC:
            // Region-sized SurfaceBuffer (not dstInfo_, which is the full-image geometry
            // when the desired size is not a low-down-scale). Same pattern as the
            // non-progressive DoRegionDecode path; stride/size come from the buffer itself.
            res = DmaMemAlloc(context, byteCount, decodeInfo);
            break;
        default:
            // MALLOC(4) and any other plain writable buffer: heap, matching the standard
            // SetContextPixelsBuffer default so behavior agrees with the non-region path.
            res = HeapMemAlloc(context, byteCount);
            break;
    }
    CHECK_ERROR_PRINT_LOG(res != SUCCESS, "[REGION] ProgressiveDecodeRegion alloc failed, res %{public}u", res);
    return res;
}

bool ExtDecoder::SetupProgressiveRegionBuffer(DecodeContext &context, bool allocated, const SkImageInfo &decodeInfo,
    fast::image::bandjpeg::RegionDecodeParams &params)
{
    params.dst = static_cast<uint8_t *>(context.pixelsBuffer.buffer);
    params.stride = decodeInfo.minRowBytes();
    params.capacityBytes = context.pixelsBuffer.bufferSize;
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    if (context.allocatorType == Media::AllocatorType::DMA_ALLOC && context.pixelsBuffer.context != nullptr) {
        // Same contract as the standard decode path: decode into the SurfaceBuffer using its
        // real row stride and capacity (bufferSize is the tight byteCount, not the DMA size).
        auto *sbBuffer = static_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
        params.stride = static_cast<size_t>(sbBuffer->GetStride());
        params.capacityBytes = static_cast<size_t>(sbBuffer->GetSize());
    }
#endif
    if (params.dst == nullptr || params.stride == 0) {
        IMAGE_LOGE("[REGION] ProgressiveDecodeRegion dst %{public}p stride %{public}llu invalid",
            params.dst, static_cast<unsigned long long>(params.stride));
        if (allocated) {
            ResetProgressiveBuffer(context);
        }
        return false;
    }
    IMAGE_LOGD("[REGION] ProgressiveDecodeRegion params: region xy[%{public}u x %{public}u] "
        "wh[%{public}u x %{public}u] scale %{public}d dstWh[%{public}u x %{public}u] stride %{public}llu "
        "cap %{public}llu fmt %{public}d",
        params.regionX, params.regionY, params.regionWidth, params.regionHeight,
        static_cast<int32_t>(params.scale), params.dstWidth, params.dstHeight,
        static_cast<unsigned long long>(params.stride),
        static_cast<unsigned long long>(params.capacityBytes), static_cast<int32_t>(params.rgbFormat));
    return true;
}

void ExtDecoder::ApplyProgressiveRegionColorSpace(DecodeContext &context,
    const fast::image::bandjpeg::RegionDecodeParams &params)
{
    // Same colour handling as the standard path: region decode preserves source colour
    // values; when the caller's desired gamut differs (fast-convertible pair such as
    // Display-P3 <-> sRGB), convert in place with the fast kernel. Region geometry
    // only: the standard ApplyFastGamutPostDecode validates row stride against the
    // full-image dstInfo_, which a region-sized buffer legitimately fails, so the
    // ColorInfo pair is prepared here and the region stride/extent are passed directly.
    bool convertible = dstInfo_.colorSpace() != info_.colorSpace() &&
        FASTManager::GetInstance().IsGamutAvailable() && IsSupportFastGamutConvert(false) &&
        (params.rgbFormat == fast::image::RGBFormat::RGBA8888 ||
         params.rgbFormat == fast::image::RGBFormat::BGRA8888);
    if (!convertible) {
        return;
    }
    ImageTrace imageTrace("ExtDecoder::ProgressiveDecodeRegion ColorSpaceConvert");
    fast::image::ColorInfo srcColorInfo;
    fast::image::ColorInfo dstColorInfo;
    PrepareFastGamutConvertParams(params.rgbFormat, info_.alphaType(), dstInfo_.alphaType(),
        srcColorInfo, dstColorInfo);
    auto code = FASTManager::GetInstance().ColorSpaceConvert(
        params.dst, static_cast<uint32_t>(params.stride), dstColorInfo,
        params.dst, static_cast<uint32_t>(params.stride), srcColorInfo,
        params.dstWidth, params.dstHeight);
    if (IsFastGamutConvertSuccess(code) && dstColorSpace_ != nullptr) {
        context.grColorSpaceName = dstColorSpace_->GetColorSpaceName();
    }
}

uint32_t ExtDecoder::ProgressiveDecodeRegion(DecodeContext &context)
{
    IMAGE_LOGD("[REGION] ProgressiveDecodeRegion IN, src %{public}d x %{public}d, dstSubset "
        "xy[%{public}d x %{public}d] wh[%{public}d x %{public}d], regionDesired [%{public}d x %{public}d], "
        "alloc %{public}d, pixFmt %{public}d",
        info_.width(), info_.height(), dstSubset_.left(), dstSubset_.top(),
        dstSubset_.width(), dstSubset_.height(), regionDesiredSize_.width, regionDesiredSize_.height,
        static_cast<int32_t>(context.allocatorType), static_cast<int32_t>(context.info.pixelFormat));
    CHECK_ERROR_RETURN_RET_LOG(codec_ == nullptr || stream_ == nullptr, ERR_IMAGE_SOURCE_DATA,
        "[REGION] ProgressiveDecodeRegion codec/stream null");
    CHECK_ERROR_RETURN_RET_LOG(!context.ifSourceCompleted, ERR_IMAGE_DATA_UNSUPPORT,
        "[REGION] ProgressiveDecodeRegion source not completed");
    CHECK_ERROR_RETURN_RET_LOG(reusePixelmap_ != nullptr, ERR_IMAGE_DATA_UNSUPPORT,
        "[REGION] ProgressiveDecodeRegion pixelmap reuse unsupported");
    SkImageInfo decodeInfo;
    fast::image::bandjpeg::RegionDecodeParams params;
    uint32_t res = PrepareProgressiveRegionParams(context, decodeInfo, params);
    CHECK_ERROR_RETURN_RET(res != SUCCESS, res);
    ProgressiveJpegDecoder::JpegInputData jpegData;
    res = ProgressiveJpegDecoder::GetJpegInputData(stream_,
        [this](uint8_t *buffer, uint32_t size) { return ReadJpegData(buffer, size); }, jpegData);
    CHECK_ERROR_RETURN_RET(res != SUCCESS, res);
    params.jpegData = jpegData.buffer;
    params.jpegSize = jpegData.bufferSize;
    bool allocated = false;
    res = AllocProgressiveRegionBuffer(context, decodeInfo, allocated);
    CHECK_ERROR_RETURN_RET(res != SUCCESS, res);
    bool ready = SetupProgressiveRegionBuffer(context, allocated, decodeInfo, params);
    CHECK_ERROR_RETURN_RET(!ready, ERR_IMAGE_INVALID_PARAMETER);
    res = ProgressiveJpegDecoder::DecodeRegion(params);
    if (res != SUCCESS) {
        IMAGE_LOGE("[REGION] ProgressiveDecodeRegion DecodeRegion failed, res=%{public}u, "
            "region wh[%{public}u x %{public}u]", res, params.regionWidth, params.regionHeight);
        if (allocated) {
            ResetProgressiveBuffer(context);
        }
        return res;
    }
    FlushProgressiveBuffer(context);
    ApplyProgressiveRegionColorSpace(context, params);
    context.outInfo.size = { decodeInfo.width(), decodeInfo.height() };
    context.pixelFormat = context.info.pixelFormat;
    context.ifPartialOutput = false;
    context.isHardDecode = false;
    return SUCCESS;
}

SkCodec::Result ExtDecoder::DoSampleDecode(DecodeContext &context)
{
#ifdef SK_ENABLE_OHOS_CODEC
    uint64_t byteCount = dstInfo_.computeMinByteSize();
    uint32_t res = SetContextPixelsBuffer(byteCount, context);
    CHECK_ERROR_RETURN_RET_LOG(res != SUCCESS, SkCodec::kErrorInInput,
        "%{public}s failed, SetContextPixelsBuffer failed", __func__);

    uint8_t* dstBuffer = static_cast<uint8_t *>(context.pixelsBuffer.buffer);
    uint64_t rowStride = dstInfo_.minRowBytes64();
    if (context.allocatorType == Media::AllocatorType::DMA_ALLOC) {
        SurfaceBuffer* sbBuffer = reinterpret_cast<SurfaceBuffer*> (context.pixelsBuffer.context);
        CHECK_ERROR_RETURN_RET_LOG(sbBuffer == nullptr, SkCodec::kErrorInInput,
            "%{public}s: surface buffer is nullptr", __func__);
        rowStride = static_cast<uint64_t>(sbBuffer->GetStride());
    }

    auto SkOHOSCodec = SkOHOSCodec::MakeFromCodec(std::move(codec_));
    SkOHOSCodec::OHOSOptions options;
    options.fSampleSize = softSampleSize_;
    CHECK_ERROR_RETURN_RET_LOG(SkOHOSCodec == nullptr, SkCodec::kErrorInInput,
        "%{public}s failed, SkOHOSCodec is nullptr", __func__);

    auto fastCtx = BuildFastGamutContext(context.info.pixelFormat, IsYuv420Format(context.info.pixelFormat));
    SkCodec::Result result = SkOHOSCodec->getOHOSPixels(fastCtx.decodeInfo, dstBuffer, rowStride, &options);
    LogIncompleteDecodeInput(result, stream_);
    switch (result) {
        case SkCodec::kSuccess:
        case SkCodec::kIncompleteInput:
        case SkCodec::kErrorInInput:
            context.outInfo.size.width = dstInfo_.width();
            context.outInfo.size.height = dstInfo_.height();
            break;
        default:
            IMAGE_LOGE("Error: Could not get pixels with message %{public}s", SkCodec::ResultToString(result));
            return result;
    }
    if (fastCtx.enabled) {
        if (!ApplyFastGamutPostDecode(fastCtx, dstBuffer, rowStride, context)) {
            result = SkOHOSCodec->getOHOSPixels(dstInfo_, dstBuffer, rowStride, &options);
            bool cond = result != SkCodec::kSuccess && result != SkCodec::kIncompleteInput &&
                result != SkCodec::kErrorInInput;
            CHECK_ERROR_RETURN_RET(cond, result);
        }
    }
    return SkCodec::kSuccess;
#else
    return SkCodec::kSuccess;
#endif
}

#ifdef JPEG_HW_DECODE_ENABLE
void ExtDecoder::InitJpegDecoder()
{
    if (ImageSystemProperties::GetHardWareDecodeEnabled()) {
        IMAGE_LOGD("Init hardware jpeg decoder");
        if (hwDecoderPtr_ == nullptr) {
            hwDecoderPtr_ = std::make_shared<JpegHardwareDecoder>();
        }
        if (!hwDecoderPtr_->InitDecoder()) {
            IMAGE_LOGE("Init jpeg hardware decoder failed");
            initJpegErr_ = true;
        }
    }
    return;
}
#endif

bool ExtDecoder::IsSupportHeifHardwareDecode(const PixelDecodeOptions &opts)
{
#ifdef HEIF_HW_DECODE_ENABLE
    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    bool cond = decoder == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Decode Heifdecoder is nullptr");
    GridInfo gridInfo = decoder->GetGridInfo();
    CHECK_ERROR_RETURN_RET(!ImageSystemProperties::GetHeifHardwareDecodeEnabled(), false);
    bool unsupportedHeifAuxiliary = decoder->IsHeifGainmapYuv400() || decoder->IsHeifAlphaYuv400();
    CHECK_DEBUG_RETURN_RET_LOG(unsupportedHeifAuxiliary, false,
        "The gianmp or alpha channel of the HEIF is not YUV420 format");

    bool isHeifRegionDecode = opts.CropRect.width > ZERO && opts.CropRect.height > ZERO;
    CHECK_DEBUG_RETURN_RET_LOG(isHeifRegionDecode, false, "HEIF regiondecode does not set samplesize");
    CHECK_DEBUG_RETURN_RET_LOG(decoder->GetPrimaryLumaBitNum() == LUMA_10_BIT, false,
        "HEIF primary image is Luma 10bit, not support set samplesize");
    CHECK_DEBUG_RETURN_RET_LOG(decoder->IsYuv444Source(), false,
        "HEIF yuv444 source does not support set samplesize");
    return gridInfo.tileWidth >= HEIF_HARDWARE_TILE_MIN_DIM &&
        gridInfo.tileHeight >= HEIF_HARDWARE_TILE_MIN_DIM &&
        gridInfo.tileWidth <= HEIF_HARDWARE_TILE_MAX_DIM &&
        gridInfo.tileHeight <= HEIF_HARDWARE_TILE_MAX_DIM &&
        gridInfo.displayWidth >= HEIF_HARDWARE_DISPLAY_MIN_DIM &&
        gridInfo.displayHeight >= HEIF_HARDWARE_DISPLAY_MIN_DIM;
#else
    return false;
#endif
}

#ifdef HEIF_HW_DECODE_ENABLE
void ExtDecoder::ValidateSampleSize()
{
    std::vector<uint32_t> sampleSizeGroup = {8, 4, 2, 1};
    auto tempSampleSize = std::find(sampleSizeGroup.begin(), sampleSizeGroup.end(), sampleSize_);

    if (tempSampleSize == sampleSizeGroup.end()) {
        tempSampleSize = sampleSizeGroup.begin();
    }

    if (IsYuv420Format(heifPixelFormat_)) {
        for (; tempSampleSize != sampleSizeGroup.end(); ++tempSampleSize) {
            if (info_.width() % static_cast<int32_t>(*tempSampleSize) == 0 &&
                info_.height() % static_cast<int32_t>(*tempSampleSize) == 0 &&
                (info_.height() / static_cast<int32_t>(*tempSampleSize)) % NUM_2 == 0) {
                    sampleSize_ = *tempSampleSize;
                    return;
                }
        }
    } else {
        for (; tempSampleSize != sampleSizeGroup.end(); ++tempSampleSize) {
            if (info_.width() % static_cast<int32_t>(*tempSampleSize) == 0 &&
                info_.height() % static_cast<int32_t>(*tempSampleSize) == 0) {
                    sampleSize_ = *tempSampleSize;
                    return;
                }
        }
    }

    sampleSize_ = 1;
    return;
}
#endif

bool ExtDecoder::IsDivisibleBySampleSize()
{
#ifdef HEIF_HW_DECODE_ENABLE
    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    bool cond = decoder == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Decode Heifdecoder is nullptr");
    GridInfo gridInfo = decoder->GetGridInfo();
    bool invalidGridSampleSize = gridInfo.tileWidth % sampleSize_ != 0 || gridInfo.tileHeight % sampleSize_ != 0;
    CHECK_ERROR_RETURN_RET(invalidGridSampleSize, false);
    if (IsYuv420Format(heifPixelFormat_) &&
        (info_.height() / static_cast<int32_t>(sampleSize_)) % NUM_2 != 0) {
        return false;
    }
    CHECK_ERROR_RETURN_RET(decoder->IsGainmapDivisibleBySampleSize(sampleSize_), true);
    return false;
#else
    return false;
#endif
}

void ExtDecoder::SetHeifSampleSize(const PixelDecodeOptions &opts, int &dstWidth, int &dstHeight,
    SkColorType desireColor, SkAlphaType desireAlpha)
{
#ifdef HEIF_HW_DECODE_ENABLE
    float scale = ZERO;
    if (opts.isAnimationDecode) {
        sampleSize_ = DEFAULT_SAMPLE_SIZE;
        dstInfo_ = SkImageInfo::Make(animationSize_.width, animationSize_.height,
            desireColor, desireAlpha, getDesiredColorSpace(info_, opts));
    } else if (IsSupportHeifHardwareDecode(opts) && IsLowDownScale(opts.desiredSize, info_) &&
        GetHardwareScaledSize(dstWidth, dstHeight, scale) && IsDivisibleBySampleSize()) {
            dstInfo_ = SkImageInfo::Make(dstWidth, dstHeight,
                desireColor, desireAlpha, getDesiredColorSpace(info_, opts));
    } else {
        sampleSize_ = DEFAULT_SAMPLE_SIZE;
        dstInfo_ = SkImageInfo::Make(info_.width(), info_.height(),
            desireColor, desireAlpha, getDesiredColorSpace(info_, opts));
    }
#endif
}

bool ExtDecoder::DoHeifSwDecode(OHOS::ImagePlugin::DecodeContext &context)
{
#ifdef HEIF_HW_DECODE_ENABLE
    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    bool cond = decoder == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Decode Heifdecoder is nullptr");
    ReleaseOutputBuffer(context, context.allocatorType);
    uint64_t byteCount = info_.computeMinByteSize();
    //If the HWdecode failed, software does not support setting samplesize, allocate memory based on original image.
    cond = false;
    sampleSize_ = DEFAULT_SAMPLE_SIZE;
    dstInfo_ = dstInfo_.makeWH(info_.width(), info_.height());
    context.outInfo.size.width = info_.width();
    context.outInfo.size.height = info_.height();
    if (IsHeifToYuvDecode(context)) {
        cond = HeifYUVMemAlloc(context, info_) != SUCCESS;
    } else {
        CHECK_ERROR_RETURN_RET_LOG(SkImageInfo::ByteSizeOverflowed(byteCount), false,
            "%{public}s too large byteCount: %{public}llu", __func__, static_cast<unsigned long long>(byteCount));
        cond = DmaMemAlloc(context, byteCount, info_) != SUCCESS;
    }
    CHECK_ERROR_RETURN_RET(cond, false);
    auto dstBuffer = reinterpret_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
    decoder->SetSampleFormat(DEFAULT_SCALE_SIZE, heifColorSpaceName_, heifIsColorSpaceFromCicp_);
    decoder->setDstBuffer(reinterpret_cast<uint8_t *>(context.pixelsBuffer.buffer),
        dstBuffer->GetStride(), context.pixelsBuffer.context);
    bool decodeRet = decoder->SwDecode(false);
    return decodeRet;
#else
    return false;
#endif
}

uint32_t ExtDecoder::DoHeifToRgbDecode(OHOS::ImagePlugin::DecodeContext &context)
{
#ifdef HEIF_HW_DECODE_ENABLE
    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    bool cond = decoder == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Decode Heifdecoder is nullptr");
 
    if (IsHeifRegionDecode()) {
        UpdateHeifRegionDstInfo(context);
    }
    CHECK_ERROR_RETURN_RET(!SetOutPutFormat(context.info.pixelFormat, decoder), ERR_IMAGE_DECODE_ABNORMAL);
    uint64_t byteCount = dstInfo_.computeMinByteSize();
    if (ImageUtils::IsSdrPixelMapReuseSuccess(context, info_.width(), info_.height(), reusePixelmap_)) {
        IMAGE_LOGI("HEIF RGB Maindecode reusePixelmap success");
    } else {
        CHECK_ERROR_RETURN_RET_LOG(SkImageInfo::ByteSizeOverflowed(byteCount), ERR_IMAGE_TOO_LARGE,
            "%{public}s too large byteCount: %{public}llu", __func__, static_cast<unsigned long long>(byteCount));
        bool cond = DmaMemAlloc(context, byteCount, dstInfo_) != SUCCESS;
        CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_DATA_UNSUPPORT);
    }
    auto dstBuffer = reinterpret_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
    if (IsHeifRegionDecode()) {
        decoder->SetDecodeRegion(heifGridRegionInfo_.colCount, heifGridRegionInfo_.rowCount,
            desiredRegion_.left, desiredRegion_.top, dstBuffer->GetStride());
        IMAGE_LOGI("Do Heif RGB Type Region Decode, xy [%{public}d , %{public}d], wh [%{public}d x %{public}d]",
            desiredRegion_.left, desiredRegion_.top, desiredRegion_.width, desiredRegion_.height);
    }
    decoder->SetSampleFormat(sampleSize_, heifColorSpaceName_, heifIsColorSpaceFromCicp_);
    decoder->setDstBuffer(reinterpret_cast<uint8_t *>(context.pixelsBuffer.buffer),
        dstBuffer->GetStride(), context.pixelsBuffer.context);
    bool decodeRet = decoder->decode(nullptr);
    if (!decodeRet && sampleSize_ != DEFAULT_SAMPLE_SIZE) {
        decodeRet = DoHeifSwDecode(context);
    }
    if (!decodeRet) {
        decoder->getErrMsg(context.hardDecodeError);
    }
#ifdef IMAGE_COLORSPACE_FLAG
    if (decodeRet) {
        if (ApplyFastGamutConversion(context) == SUCCESS) {
            ImageUtils::FlushContextSurfaceBuffer(context);
        } else {
            uint32_t csRet = ApplyDesiredColorSpaceIfNeeded(context);
            CHECK_ERROR_RETURN_RET(csRet != SUCCESS, csRet);
        }
    }
#endif
    return decodeRet ? SUCCESS : ERR_IMAGE_DATA_UNSUPPORT;
#else
    return ERR_IMAGE_DATA_UNSUPPORT;
#endif
}

uint32_t ExtDecoder::DoHeifDecode(DecodeContext &context)
{
#ifdef HEIF_HW_DECODE_ENABLE
    if (IsHeifsDecode(context)) {
        return DoHeifsDecode(context);
    }
    context.isHardDecode = true;
    if (IsHeifSharedMemDecode(context)) {
        context.isHardDecode = false;
        return DoHeifSharedMemDecode(context);
    }
    if (IsHeifToYuvDecode(context)) {
        return DoHeifToYuvDecode(context);
    }
    if (IsHeifToSingleHdrDecode(context)) {
        return DoHeifToSingleHdrDecode(context);
    }
    return DoHeifToRgbDecode(context);
#else
    return ERR_IMAGE_DATA_UNSUPPORT;
#endif
}

static fast::image::ColorInfo BuildFastColorInfo(const sk_sp<SkColorSpace>& skColorSpace,
    fast::image::RGBFormat format, SkAlphaType alphaType)
{
    fast::image::ColorInfo colorInfo{};
    colorInfo.formatType = format;
    auto findItem = FAST_ALPHA_TYPE_MAP.find(alphaType);
    colorInfo.fAlphaType = (findItem != FAST_ALPHA_TYPE_MAP.end()) ?
        findItem->second : fast::image::AlphaType::UNKNOWN;
    SkColorSpace* rawCs = skColorSpace.get();
    CHECK_ERROR_RETURN_RET(rawCs == nullptr, colorInfo);
    skcms_TransferFunction transferFn;
    skcms_Matrix3x3 toXyzD50;
    rawCs->transferFn(&transferFn);
    bool cond = !rawCs->toXYZD50(&toXyzD50);
    CHECK_ERROR_RETURN_RET(cond, colorInfo);
    colorInfo.colorSpace.fTransferFn = { transferFn.g, transferFn.a, transferFn.b,
        transferFn.c, transferFn.d, transferFn.e, transferFn.f };
    for (int i = 0; i < NUM_3; ++i) {
        for (int j = 0; j < NUM_3; ++j) {
            colorInfo.colorSpace.fToXYZD50.vals[i][j] = toXyzD50.vals[i][j];
        }
    }
    return colorInfo;
}

bool ExtDecoder::IsSupportFastGamutConvert(bool isOutputYuv420Format)
{
    if (srcColorSpace_ == nullptr) {
        srcColorSpace_ = std::make_shared<OHOS::ColorManager::ColorSpace>(GetSrcColorSpace());
    }
    static const sk_sp<SkColorSpace> displayP3Ref =
        SkColorSpace::MakeRGB(SkNamedTransferFn::kSRGB, SkNamedGamut::kDisplayP3);
    static const sk_sp<SkColorSpace> srgbRef = SkColorSpace::MakeSRGB();
    sk_sp<SkColorSpace> srcSk = info_.refColorSpace();
    if (srcSk == nullptr) {
        srcSk = srcColorSpace_ ? srcColorSpace_->ToSkColorSpace() : nullptr;
    }
    sk_sp<SkColorSpace> dstSk = dstColorSpace_ ? dstColorSpace_->ToSkColorSpace() : nullptr;

    // Check (src=P3, dst=sRGB) or (src=sRGB, dst=P3)
    bool srcNameIsP3 = srcColorSpace_ != nullptr &&
        srcColorSpace_->GetColorSpaceName() == OHOS::ColorManager::ColorSpaceName::DISPLAY_P3;
    bool srcSkEqualsP3 = srcSk != nullptr &&
        SkColorSpace::Equals(srcSk.get(), displayP3Ref.get());
    bool p3Src = srcNameIsP3 || srcSkEqualsP3;
    bool dstNameIsSrgb = dstColorSpace_ != nullptr &&
        dstColorSpace_->GetColorSpaceName() == OHOS::ColorManager::ColorSpaceName::SRGB;
    bool dstSkEqualsSrgb = dstSk != nullptr &&
        SkColorSpace::Equals(dstSk.get(), srgbRef.get());
    bool srgbDst = dstNameIsSrgb || dstSkEqualsSrgb;
    bool srcNameIsSrgb = srcColorSpace_ != nullptr &&
        srcColorSpace_->GetColorSpaceName() == OHOS::ColorManager::ColorSpaceName::SRGB;
    bool srcSkEqualsSrgb = srcSk != nullptr &&
        SkColorSpace::Equals(srcSk.get(), srgbRef.get());
    bool srgbSrc = srcNameIsSrgb || srcSkEqualsSrgb;
    bool dstNameIsP3 = dstColorSpace_ != nullptr &&
        dstColorSpace_->GetColorSpaceName() == OHOS::ColorManager::ColorSpaceName::DISPLAY_P3;
    bool dstSkEqualsP3 = dstSk != nullptr &&
        SkColorSpace::Equals(dstSk.get(), displayP3Ref.get());
    bool p3Dst = dstNameIsP3 || dstSkEqualsP3;

    bool srcGamutDiffers = srcSk != nullptr && dstSk != nullptr &&
        srcSk->toXYZD50Hash() != dstSk->toXYZD50Hash();
    bool isRgbaOrBgra = dstInfo_.colorType() == SkColorType::kRGBA_8888_SkColorType ||
        dstInfo_.colorType() == SkColorType::kBGRA_8888_SkColorType;
    bool subsetIsNull = dstOptions_.fSubset == nullptr;
    bool sampleIsDefault = sampleSize_ == DEFAULT_SAMPLE_SIZE;

    bool isFast = !isOutputYuv420Format &&
        isRgbaOrBgra && srcGamutDiffers &&
        ((p3Src && srgbDst) || (srgbSrc && p3Dst)) &&
        subsetIsNull && sampleIsDefault;
    return isFast;
}

void ExtDecoder::PrepareFastGamutConvertParams(fast::image::RGBFormat format,
    SkAlphaType srcAlphaType, SkAlphaType dstAlphaType,
    fast::image::ColorInfo& srcColorInfo, fast::image::ColorInfo& dstColorInfo)
{
    sk_sp<SkColorSpace> srcSk = info_.refColorSpace();
    if (srcSk == nullptr) {
        srcSk = srcColorSpace_ ? srcColorSpace_->ToSkColorSpace() : nullptr;
    }
    sk_sp<SkColorSpace> dstSk = dstColorSpace_ ? dstColorSpace_->ToSkColorSpace() : nullptr;
    srcColorInfo = BuildFastColorInfo(srcSk, format, srcAlphaType);
    dstColorInfo = BuildFastColorInfo(dstSk, format, dstAlphaType);
}
 
ExtDecoder::FastGamutContext ExtDecoder::BuildFastGamutContext(
    Media::PixelFormat pixelFormat, bool isOutputYuv420Format)
{
    FastGamutContext ctx;
    ctx.decodeInfo = dstInfo_;
    fast::image::RGBFormat rgbFormat = pixelFormat == Media::PixelFormat::BGRA_8888 ?
        fast::image::RGBFormat::BGRA8888 : fast::image::RGBFormat::RGBA8888;
    ctx.enabled = IsSupportFastGamutConvert(isOutputYuv420Format);
    if (ctx.enabled) {
        FASTManager& fastManager = FASTManager::GetInstance();
        ctx.enabled = fastManager.IsGamutAvailable();
    }
    if (ctx.enabled) {
        PrepareFastGamutConvertParams(rgbFormat, info_.alphaType(), dstInfo_.alphaType(),
            ctx.srcColorInfo, ctx.dstColorInfo);
        ctx.decodeInfo = dstInfo_.makeColorSpace(info_.refColorSpace());
        if (info_.alphaType() == kPremul_SkAlphaType ||
            info_.alphaType() == kUnpremul_SkAlphaType) {
            ctx.decodeInfo = ctx.decodeInfo.makeAlphaType(info_.alphaType());
        }
    }
    return ctx;
}
 
bool ExtDecoder::ApplyFastGamutPostDecode(const FastGamutContext& fastCtx,
    uint8_t* dstBuffer, uint64_t rowStride, DecodeContext& context)
{
    if (!fastCtx.enabled) {
        return false;
    }
    if (dstColorSpace_ == nullptr) {
        return false;
    }
    bool invalidRowStride = !dstInfo_.validRowBytes(rowStride);
    CHECK_ERROR_RETURN_RET_LOG(invalidRowStride, false,
        "%{public}s invalid rowStride: %{public}llu", __func__,
        static_cast<unsigned long long>(rowStride));
    FASTManager& fastManager = FASTManager::GetInstance();
    auto code = fastManager.ColorSpaceConvert(
        dstBuffer, static_cast<uint32_t>(rowStride), fastCtx.dstColorInfo,
        dstBuffer, static_cast<uint32_t>(rowStride), fastCtx.srcColorInfo,
        static_cast<uint32_t>(dstInfo_.width()), static_cast<uint32_t>(dstInfo_.height()));
    if (IsFastGamutConvertSuccess(code)) {
        context.grColorSpaceName = dstColorSpace_->GetColorSpaceName();
        IMAGE_LOGI("ExtDecoder::ApplyFastGamutPostDecode fastManager.ColorSpaceConvert Success");
        return true;
    }
    return false;
}

uint32_t ExtDecoder::Decode(uint32_t index, DecodeContext &context)
{
#ifdef SK_ENABLE_OHOS_CODEC
    if (supportRegionFlag_) {
        IMAGE_LOGD("[REGION] decode dispatch -> DoRegionDecode (progressive=%{public}d)",
            IsProgressiveJpeg() ? 1 : 0);
        DebugInfo(info_, dstInfo_, dstOptions_);
        uint32_t regionDecodeRes = DoRegionDecode(context);
        ResetCodec();
        CHECK_ERROR_PRINT_LOG(regionDecodeRes != SUCCESS, "do region decode failed");
        return regionDecodeRes;
    }
    if (IsSupportSampleDecode(context.info.pixelFormat)) {
        DebugInfo(info_, dstInfo_, dstOptions_);
        SkCodec::Result sampleDecodeRes = DoSampleDecode(context);
        ResetCodec();
        CHECK_ERROR_RETURN_RET_LOG(sampleDecodeRes != SkCodec::kSuccess, ERR_IMAGE_DECODE_FAILED,
            "do sample decode failed");
        return SUCCESS;
    }
#endif
#ifdef JPEG_HW_DECODE_ENABLE
    if (!initJpegErr_ && IsAllocatorTypeSupportHwDecode(context) && IsSupportHardwareDecode()
        && DoHardWareDecode(context) == SUCCESS) {
        context.isHardDecode = true;
        return SUCCESS;
    }
#ifdef JPEG_HW_TILE_DECODE_ENABLE
    JPEGHWTILE_SCOPE_EXECUTE(
        JpegHwFullDecoder jpegHwFullDecoder;
        if (jpegHwFullDecoder.IsSupport(context, this) && jpegHwFullDecoder.DoTileDecode()) {
            return SUCCESS;
        }
    );
#endif
#endif
    uint32_t res = PreDecodeCheck(index);
    CHECK_ERROR_RETURN_RET(res != SUCCESS, res);
    context.outInfo.size.width = dstInfo_.width();
    context.outInfo.size.height = dstInfo_.height();
    SkEncodedImageFormat skEncodeFormat = codec_->getEncodedFormat();
#if !defined(CROSS_PLATFORM)
    int timerFd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (timerFd >= 0) {
        close(timerFd);
        ffrt::submit([skEncodeFormat] {
            ReportImageType(skEncodeFormat);
        }, {}, {});
    }
#endif
    if (skEncodeFormat == SkEncodedImageFormat::kHEIF) {
        if (!context.isAnimationDecode && index > 0) {
            context.isAnimationDecode = true;
        }
        context.index = index;
        return DoHeifDecode(context);
    }
    PixelFormat format = context.info.pixelFormat;
    bool isOutputYuv420Format = IsYuv420Format(context.info.pixelFormat);
    uint32_t result = 0;
#if !defined(CROSS_PLATFORM)
    if (skEncodeFormat == SkEncodedImageFormat::kJPEG) {
        uint32_t progressiveResult = isOutputYuv420Format ? ProgressiveDecodeYuv(index, context) :
            ProgressiveDecodeRgb(index, context);
        if (progressiveResult == SUCCESS) {
            return SUCCESS;
        }
    }
#endif
    if (isOutputYuv420Format && skEncodeFormat == SkEncodedImageFormat::kJPEG) {
#if defined(ANDROID_PLATFORM) || defined(IOS_PLATFORM)
        return 0;
#else
        result = DecodeToYuv420(index, context);
        if (result == JpegYuvDecodeError_Success) {
            return result;
        }
        IMAGE_LOGI("DecodeToYuv420 failed, decode rgba then convert");
        context.pixelsBuffer.buffer = nullptr;
        context.info.pixelFormat = PixelFormat::RGBA_8888;
#endif
    }
    uint64_t byteCount = dstInfo_.computeMinByteSize();
    uint8_t *dstBuffer = nullptr;
    std::unique_ptr<uint8_t[]> tmpBuffer;
    if (dstInfo_.colorType() == SkColorType::kRGB_888x_SkColorType) {
        // byteCount is the RGBX staging buffer (4 bytes per pixel) while the RGB_888 image it produces is
        // 3 bytes per pixel: keep the limit on the image size, not on the staging buffer.
        uint64_t rgbByteCount = byteCount / NUM_4 * NUM_3;
        bool invalidTmpBufferSize = byteCount == 0 || rgbByteCount > static_cast<uint64_t>(PIXEL_MAP_MAX_RAM_SIZE);
        CHECK_ERROR_RETURN_RET_LOG(invalidTmpBufferSize, ERR_IMAGE_TOO_LARGE,
            "%{public}s invalid tmp buffer byteCount: %{public}llu", __func__,
            static_cast<unsigned long long>(byteCount));
        tmpBuffer = std::make_unique<uint8_t[]>(static_cast<size_t>(byteCount));
        if (tmpBuffer == nullptr) {
            IMAGE_LOGE("Make unique pointer failed, byteCount: %{public}llu",
                static_cast<unsigned long long>(byteCount));
            return ERR_IMAGE_DECODE_FAILED;
        }
        dstBuffer = tmpBuffer.get();
        byteCount = byteCount / NUM_4 * NUM_3;
    }
    if (context.pixelsBuffer.buffer == nullptr) {
        if (ImageUtils::IsSdrPixelMapReuseSuccess(context, info_.width(), info_.height(), reusePixelmap_)) {
            IMAGE_LOGI("Maindecode reusePixelmap success");
        } else {
            res = SetContextPixelsBuffer(byteCount, context);
            CHECK_ERROR_RETURN_RET(res != SUCCESS, res);
        }
        if (dstBuffer == nullptr) {
            dstBuffer = static_cast<uint8_t *>(context.pixelsBuffer.buffer);
        }
    }
    dstOptions_.fFrameIndex = static_cast<int>(index);
    DebugInfo(info_, dstInfo_, dstOptions_);
    uint64_t rowStride = dstInfo_.minRowBytes64();
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    if (context.allocatorType == Media::AllocatorType::DMA_ALLOC &&
        dstBuffer == context.pixelsBuffer.buffer) {
        SurfaceBuffer* sbBuffer = reinterpret_cast<SurfaceBuffer*> (context.pixelsBuffer.context);
        CHECK_ERROR_RETURN_RET_LOG(sbBuffer == nullptr, ERR_DMA_DATA_ABNORMAL,
            "%{public}s: surface buffer is nullptr", __func__);
        rowStride = static_cast<uint64_t>(sbBuffer->GetStride());
    }
#endif
    IMAGE_LOGD("decode format %{public}d", skEncodeFormat);
    if (skEncodeFormat == SkEncodedImageFormat::kGIF || skEncodeFormat == SkEncodedImageFormat::kWEBP) {
        res = GifDecode(index, context, rowStride);
        ImageUtils::FlushContextSurfaceBuffer(context);
        return res;
    } else if (skEncodeFormat == SkEncodedImageFormat::kAVIF) {
        if (!context.isAnimationDecode && index > 0) {
            context.isAnimationDecode = true;
        }
        context.index = index;
        res = AvifDecode(index, context, rowStride, byteCount);
        ImageUtils::FlushContextSurfaceBuffer(context);
        return res;
    }
    CHECK_ERROR_RETURN_RET_LOG(codec_ == nullptr, ERR_IMAGE_DECODE_FAILED, "codec_ is nullptr");
    ImageTrace imageTrace("ExtDecoder::Decode start SW");
    auto fastCtx = BuildFastGamutContext(context.info.pixelFormat, isOutputYuv420Format);
    SkCodec::Result ret = codec_->getPixels(fastCtx.decodeInfo, dstBuffer, rowStride, &dstOptions_);
    if (ret != SkCodec::kSuccess && ret != SkCodec::kIncompleteInput &&
        ret != SkCodec::kErrorInInput && ResetCodec()) {
        ret = codec_->getPixels(fastCtx.decodeInfo, dstBuffer, rowStride, &dstOptions_);
    }
    LogIncompleteDecodeInput(ret, stream_);
    if (ret != SkCodec::kSuccess && ret != SkCodec::kIncompleteInput && ret != SkCodec::kErrorInInput) {
        IMAGE_LOGE("Decode failed, get pixels failed, ret=%{public}d", ret);
        SetHeifDecodeError(context);
        ResetCodec();
        return ERR_IMAGE_DECODE_ABNORMAL;
    }
    bool decodedOk = ret == SkCodec::kSuccess || ret == SkCodec::kIncompleteInput || ret == SkCodec::kErrorInInput;
    if (fastCtx.enabled && decodedOk) {
        if (!ApplyFastGamutPostDecode(fastCtx, dstBuffer, rowStride, context) && ResetCodec()) {
            ret = codec_->getPixels(dstInfo_, dstBuffer, rowStride, &dstOptions_);
            bool cond = ret != SkCodec::kSuccess && ret != SkCodec::kIncompleteInput && ret != SkCodec::kErrorInInput;
            CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_DECODE_ABNORMAL,
                "Decode failed, get pixels failed, ret=%{public}d", static_cast<int>(ret));
        }
    }
    if (dstInfo_.colorType() == SkColorType::kRGB_888x_SkColorType) {
        res = RGBxToRGB(dstBuffer, dstInfo_.computeMinByteSize(), static_cast<uint8_t*>(context.pixelsBuffer.buffer),
            byteCount, dstInfo_.width() * dstInfo_.height());
        CHECK_ERROR_RETURN_RET_LOG(res != SUCCESS, res, "Decode failed, RGBxToRGB failed, res=%{public}d", res);
    }
    if (isOutputYuv420Format && skEncodeFormat == SkEncodedImageFormat::kJPEG && result != JpegYuvDecodeError_Success) {
        res = ConvertFormatToYUV(context, dstInfo_, byteCount, format);
        CHECK_ERROR_RETURN_RET_LOG(res != SUCCESS, res,
            "Decode failed, ConvertFormatToYUV failed, res=%{public}d", res);
    }
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    if (context.allocatorType == AllocatorType::DMA_ALLOC) {
        SurfaceBuffer* surfaceBuffer = reinterpret_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
        if (surfaceBuffer && (surfaceBuffer->GetUsage() & BUFFER_USAGE_MEM_MMZ_CACHE)) {
            GSError err = surfaceBuffer->FlushCache();
            if (err != GSERROR_OK) {
                IMAGE_LOGE("FlushCache failed, GSError=%{public}d", err);
            }
        }
    }
#endif
    return SUCCESS;
}

uint32_t ExtDecoder::ReadJpegData(uint8_t* jpegBuffer, uint32_t jpegBufferSize)
{
    CHECK_ERROR_RETURN_RET(stream_ == nullptr, ERR_IMAGE_SOURCE_DATA);
    bool cond = jpegBuffer == nullptr || jpegBufferSize == 0;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_GET_DATA_ABNORMAL, "ExtDecoder::ReadJpegData wrong parameter");
    uint32_t savedPosition = stream_->Tell();
    cond = !stream_->Seek(0);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_GET_DATA_ABNORMAL, "ExtDecoder::ReadJpegData seek stream failed");
    uint32_t readSize = 0;
    bool result = stream_->Read(jpegBufferSize, jpegBuffer, jpegBufferSize, readSize);
    cond = !stream_->Seek(savedPosition);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_GET_DATA_ABNORMAL, "ExtDecoder::ReadJpegData seek stream failed");
    cond = !result || readSize != jpegBufferSize;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "ReadJpegData read image data failed");
    return SUCCESS;
}

JpegYuvFmt ExtDecoder::GetJpegYuvOutFmt(PixelFormat desiredFormat)
{
    auto iter = PLPIXEL_FORMAT_YUV_JPG_MAP.find(desiredFormat);
    if (iter == PLPIXEL_FORMAT_YUV_JPG_MAP.end()) {
        return JpegYuvFmt::OutFmt_NV12;
    } else {
        return iter->second;
    }
}

uint32_t ExtDecoder::ProgressiveDecodeYuv(uint32_t index, DecodeContext &context)
{
    uint32_t res = PreDecodeCheckYuv(index, context.info.pixelFormat);
    CHECK_ERROR_RETURN_RET(res != SUCCESS, res);
    Size jpgSize = {static_cast<uint32_t>(info_.width()), static_cast<uint32_t>(info_.height())};
    ProgressiveJpegDecoder::YuvDecodeOptions options = {
        codec_.get(), jpgSize, desiredSizeYuv_, context.info.pixelFormat, context.ifSourceCompleted,
        supportRegionFlag_, dstOptions_.fSubset != nullptr, sampleSize_, softSampleSize_
    };
    ProgressiveJpegDecoder::YuvDecodePlan plan;
    CHECK_ERROR_RETURN_RET(!ProgressiveJpegDecoder::BuildYuvDecodePlan(options, plan), ERR_IMAGE_DATA_UNSUPPORT);
 
    ProgressiveJpegDecoder::JpegInputData jpegData;
    res = ProgressiveJpegDecoder::GetJpegInputData(stream_,
        [this](uint8_t *jpegBuffer, uint32_t jpegBufferSize) {
            return ReadJpegData(jpegBuffer, jpegBufferSize);
        }, jpegData);
    CHECK_INFO_RETURN_RET_LOG(res != SUCCESS, ERR_IMAGE_DATA_UNSUPPORT,
        "progressive jpeg yuv decode fallback, get input failed ret=%{public}u", res);
 
    const SkImageInfo originalDstInfo = dstInfo_;
    dstInfo_ = dstInfo_.makeWH(plan.size.width, plan.size.height);
    res = SetContextPixelsBuffer(plan.bufferSize, context);
    if (res == SUCCESS) {
        res = ProgressiveJpegDecoder::DecodeYuv(jpegData, plan, context);
        if (res == SUCCESS) {
            return SUCCESS;
        }
        ResetProgressiveBuffer(context);
    } else {
        IMAGE_LOGI("progressive jpeg yuv decode fallback, alloc failed ret=%{public}u", res);
    }
    dstInfo_ = originalDstInfo;
    return ERR_IMAGE_DATA_UNSUPPORT;
}
 
uint32_t ExtDecoder::ProgressiveDecodeRgb(uint32_t index, DecodeContext &context)
{
    ProgressiveJpegDecoder::RgbDecodeOptions options = {
        codec_.get(), info_, dstInfo_, regionDesiredSize_, context.info.pixelFormat, context.allocatorType,
        context.ifSourceCompleted, supportRegionFlag_, context.pixelsBuffer.buffer != nullptr,
        reusePixelmap_ != nullptr, dstOptions_.fSubset != nullptr, sampleSize_, softSampleSize_
    };
    ProgressiveJpegDecoder::RgbDecodePlan plan;
    CHECK_ERROR_RETURN_RET(!ProgressiveJpegDecoder::BuildRgbDecodePlan(options, plan), ERR_IMAGE_DATA_UNSUPPORT);
    bool allocatedProgressiveBuffer = false;
    if (context.pixelsBuffer.buffer == nullptr) {
        const SkImageInfo savedDstInfo = dstInfo_;
        dstInfo_ = plan.dstInfo;
        uint32_t res = SetContextPixelsBuffer(plan.byteCount, context);
        dstInfo_ = savedDstInfo;
        CHECK_ERROR_RETURN_RET(res != SUCCESS, res);
        allocatedProgressiveBuffer = true;
    }
    uint64_t rowStride = ProgressiveJpegDecoder::GetOutputRowStride(plan.dstInfo, context,
        static_cast<uint8_t *>(context.pixelsBuffer.buffer));
    if (rowStride == 0) {
        if (allocatedProgressiveBuffer) {
            ResetProgressiveBuffer(context);
        }
        IMAGE_LOGE("progressive jpeg rowStride is zero");
        return ERR_DMA_DATA_ABNORMAL;
    }
    const size_t stride = plan.isRgb888Output ?
        static_cast<size_t>(plan.dstInfo.width()) * NUM_3 : static_cast<size_t>(rowStride);
    ProgressiveJpegDecoder::JpegInputData jpegData;
    uint32_t res = ProgressiveJpegDecoder::GetJpegInputData(stream_,
        [this](uint8_t *buffer, uint32_t size) { return ReadJpegData(buffer, size); }, jpegData);
    if (res == SUCCESS) {
        dstOptions_.fFrameIndex = static_cast<int>(index);
        DebugInfo(info_, plan.dstInfo, dstOptions_);
        res = ProgressiveJpegDecoder::DecodeRgb(jpegData, plan, static_cast<uint8_t *>(context.pixelsBuffer.buffer),
            stride);
    }
    if (res == SUCCESS) {
        UpdateProgressiveRgbOutputInfo(plan, context);
        FlushProgressiveBuffer(context);
        return SUCCESS;
    }
    IMAGE_LOGI("progressive jpeg decode fallback, ret=%{public}u", res);
    if (allocatedProgressiveBuffer) {
        ResetProgressiveBuffer(context);
    }
    return ERR_IMAGE_DATA_UNSUPPORT;
}

uint32_t ExtDecoder::DecodeToYuv420(uint32_t index, DecodeContext &context)
{
#if defined(ANDROID_PLATFORM) || defined(IOS_PLATFORM)
    return 0;
#endif
    uint32_t res = PreDecodeCheckYuv(index, context.info.pixelFormat);
    CHECK_ERROR_RETURN_RET(res != SUCCESS, res);
    uint32_t jpegBufferSize = stream_->GetStreamSize();
    CHECK_ERROR_RETURN_RET_LOG(jpegBufferSize == 0, ERR_IMAGE_SOURCE_DATA, "DecodeToYuv420 jpegBufferSize 0");
    uint8_t* jpegBuffer = NULL;
    if (stream_->GetStreamType() == ImagePlugin::BUFFER_SOURCE_TYPE) {
        jpegBuffer = stream_->GetDataPtr();
    }
    std::unique_ptr<uint8_t[]> jpegBufferPtr;
    if (jpegBuffer == nullptr) {
        jpegBufferPtr = std::make_unique<uint8_t[]>(jpegBufferSize);
        jpegBuffer = jpegBufferPtr.get();
        res = ReadJpegData(jpegBuffer, jpegBufferSize);
        CHECK_ERROR_RETURN_RET(res != SUCCESS, res);
    }
    JpegYuvFmt decodeOutFormat = GetJpegYuvOutFmt(context.info.pixelFormat);
    Size jpgSize = {static_cast<uint32_t>(info_.width()), static_cast<uint32_t>(info_.height())};
    Size desiredSize = desiredSizeYuv_;
    bool bRet = JpegDecoderYuv::GetScaledSize(jpgSize.width, jpgSize.height, desiredSize.width, desiredSize.height);
    bool cond = !bRet || desiredSize.width == 0 || desiredSize.height == 0;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "DecodeToYuv420 GetScaledSize failed");
    uint64_t yuvBufferSize = JpegDecoderYuv::GetYuvOutSize(desiredSize.width, desiredSize.height);
    dstInfo_ = dstInfo_.makeWH(desiredSize.width, desiredSize.height);
    res = SetContextPixelsBuffer(yuvBufferSize, context);
    cond = res != SUCCESS;
    CHECK_ERROR_RETURN_RET_LOG(cond, res, "ExtDecoder::DecodeToYuv420 SetContextPixelsBuffer failed");
    uint8_t *yuvBuffer = static_cast<uint8_t *>(context.pixelsBuffer.buffer);
    if (context.allocatorType == AllocatorType::DMA_ALLOC && context.pixelsBuffer.context != nullptr) {
        auto* sb = static_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
        yuvBufferSize = sb->GetSize();
    }
    std::unique_ptr<JpegDecoderYuv> jpegYuvDecoder_ = std::make_unique<JpegDecoderYuv>();
    JpegDecoderYuvParameter para = {jpgSize.width, jpgSize.height, jpegBuffer, jpegBufferSize,
        yuvBuffer, yuvBufferSize, decodeOutFormat, desiredSize.width, desiredSize.height};
    int retDecode = jpegYuvDecoder_->DoDecode(context, para);
    if (retDecode != JpegYuvDecodeError_Success) {
        IMAGE_LOGE("DecodeToYuv420 DoDecode return %{public}d", retDecode);
        FreeContextBuffer(context.freeFunc, context.allocatorType, context.pixelsBuffer);
    } else {
        // update yuv outInfo if decode success, same as jpeg hardware decode
        context.outInfo.size = desiredSize;
    }
    return retDecode;
}

static std::string GetFormatStr(SkEncodedImageFormat format)
{
    switch (format) {
        case SkEncodedImageFormat::kBMP:
            return "bmp";
        case SkEncodedImageFormat::kGIF:
            return "gif";
        case SkEncodedImageFormat::kICO:
            return "ico";
        case SkEncodedImageFormat::kJPEG:
            return "jpeg";
        case SkEncodedImageFormat::kPNG:
            return "png";
        case SkEncodedImageFormat::kWBMP:
            return "wbmp";
        case SkEncodedImageFormat::kWEBP:
            return "webp";
        case SkEncodedImageFormat::kPKM:
            return "pkm";
        case SkEncodedImageFormat::kKTX:
            return "ktx";
        case SkEncodedImageFormat::kASTC:
            return "astc";
        case SkEncodedImageFormat::kDNG:
            return "dng";
        case SkEncodedImageFormat::kHEIF:
            return "heif";
        case SkEncodedImageFormat::kAVIF:
            return "avif";
        default:
            return UNKNOWN_IMAGE;
    }
}

void ExtDecoder::ReportImageType(SkEncodedImageFormat skEncodeFormat)
{
    IMAGE_LOGD("ExtDecoder::ReportImageType format %{public}d start", skEncodeFormat);
    static constexpr char IMAGE_FWK_UE[] = "IMAGE_FWK_UE";
#if !defined(CROSS_PLATFORM)
    std::string packageName = ImageUtils::GetCurrentProcessName();
    if (packageName.empty()) {
        packageName = DEFAULT_PACKAGE_NAME;
    }
    int32_t ret = HiSysEventWrite(
            IMAGE_FWK_UE,
            "DECODED_IMAGE_TYPE_STATISTICS",
            HiviewDFX::HiSysEvent::EventType::STATISTIC,
            "PNAMEID", packageName,
            "PVERSIONID", DEFAULT_VERSION_ID,
            "IMAGE_TYPE", GetFormatStr(skEncodeFormat)
    );
    uint32_t tmpRet = static_cast<uint32_t>(ret);
    CHECK_DEBUG_RETURN_LOG(SUCCESS != tmpRet, "ExtDecoder::ReportImageType failed, ret = %{public}d", ret);
#endif
    IMAGE_LOGD("ExtDecoder::ReportImageType format %{public}d success", skEncodeFormat);
}
#ifdef JPEG_HW_DECODE_ENABLE
uint32_t ExtDecoder::AllocOutputBuffer(DecodeContext &context,
    OHOS::HDI::Codec::Image::V2_1::CodecImageBuffer& outputBuffer)
{
    ImageTrace imageTrace("Ext AllocOutputBuffer");
    bool cond = ImageUtils::CheckMulOverflow(hwDstInfo_.height(), hwDstInfo_.width(), hwDstInfo_.bytesPerPixel());
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_DECODE_ABNORMAL,
        "Invalid dstInfo height:%{public}d, width:%{public}d", hwDstInfo_.height(), hwDstInfo_.width());
    uint64_t byteCount = static_cast<uint64_t>(hwDstInfo_.height()) *
            static_cast<uint64_t>(hwDstInfo_.width()) *
            static_cast<uint64_t>(hwDstInfo_.bytesPerPixel());
    context.allocatorType = AllocatorType::DMA_ALLOC;
    if (ImageUtils::IsSdrPixelMapReuseSuccess(context, info_.width(), info_.height(), reusePixelmap_)) {
        IMAGE_LOGI("Jpeg hardware decode reusePixelmap success");
    } else {
        uint32_t ret = JpegHwDmaMemAlloc(context, byteCount, hwDstInfo_);
        CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ERR_IMAGE_DECODE_ABNORMAL,
            "Alloc OutputBuffer failed, ret=%{public}d", ret);
    }

    CHECK_ERROR_RETURN_RET_LOG(context.pixelsBuffer.context == nullptr, ERR_IMAGE_DECODE_ABNORMAL,
        "Alloc OutputBuffer failed, context is null");
    BufferHandle *handle = (static_cast<SurfaceBuffer*>(context.pixelsBuffer.context))->GetBufferHandle();
    if (outputColorFmt_ == V1_2::PIXEL_FMT_RGBA_8888) {
        outputBufferSize_.width = handle->stride / NUM_4;
    } else {
        outputBufferSize_.width = handle->stride;
    }
    outputBufferSize_.height = handle->height;
    outputBuffer.buffer = new NativeBuffer(handle);
    outputBuffer.fenceFd = -1;
    return SUCCESS;
}

bool ExtDecoder::CheckContext(const DecodeContext &context)
{
    if (IsYuv420Format(context.info.pixelFormat)) {
        if (outputColorFmt_ == V1_2::PIXEL_FMT_YCRCB_420_SP) {
            return true;
        }
        IMAGE_LOGI("yuv hardware decode only support NV21 format");
        return false;
    }
    CHECK_INFO_RETURN_RET_LOG(dstInfo_.colorType() != kRGBA_8888_SkColorType, false,
        "jpeg hardware decode only support rgba_8888 format");
    return true;
}

void ExtDecoder::ReleaseOutputBuffer(DecodeContext &context, Media::AllocatorType allocatorType)
{
    ImageUtils::SurfaceBuffer_Unreference(static_cast<SurfaceBuffer*>(context.pixelsBuffer.context));
    context.pixelsBuffer.buffer = nullptr;
    context.allocatorType = allocatorType;
    context.freeFunc = nullptr;
    context.pixelsBuffer.bufferSize = 0;
    context.pixelsBuffer.context = nullptr;
}

static bool GetColorSpaceDestinationLayout(const SkImageInfo& dstInfo, const AbsMemory& memory,
    AllocatorType allocatorType, size_t& rowStride)
{
    rowStride = dstInfo.minRowBytes();
    size_t capacity = memory.data.size;
    if (allocatorType == AllocatorType::DMA_ALLOC) {
        auto* buffer = static_cast<SurfaceBuffer*>(memory.extend.data);
        CHECK_ERROR_RETURN_RET_LOG(buffer == nullptr || buffer->GetStride() <= 0, false,
            "applyColorSpace invalid destination buffer");
        rowStride = static_cast<size_t>(buffer->GetStride());
        capacity = static_cast<size_t>(buffer->GetSize());
    }
    CHECK_ERROR_RETURN_RET_LOG(!dstInfo.validRowBytes(rowStride), false,
        "applyColorSpace invalid destination stride");
    const size_t requiredSize = dstInfo.computeByteSize(rowStride);
    CHECK_ERROR_RETURN_RET_LOG(SkImageInfo::ByteSizeOverflowed(requiredSize) || requiredSize > capacity, false,
        "applyColorSpace destination buffer too small");
    return true;
}

uint32_t ExtDecoder::ApplyDesiredColorSpace(DecodeContext &context)
{
    bool notDmaAlloc = context.allocatorType != AllocatorType::DMA_ALLOC;
    CHECK_ERROR_RETURN_RET_LOG(notDmaAlloc, ERR_IMAGE_COLOR_CONVERT,
        "%{public}s only DMA allocator supported, allocatorType=%{public}d",
        __func__, static_cast<int32_t>(context.allocatorType));
    SurfaceBuffer* sbuffer = static_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
    int32_t width = sbuffer->GetWidth();
    int32_t height = sbuffer->GetHeight();
    uint64_t rowStride = static_cast<uint64_t>(sbuffer->GetStride());

    // build sk source information
    SkTransInfo src;
    uint8_t* srcData = static_cast<uint8_t*>(sbuffer->GetVirAddr());
    SkColorType colorType = ImageTypeConverter::ToSkColorType(context.pixelFormat);
    SkAlphaType alphaType = ImageTypeConverter::ToSkAlphaType(OHOS::Media::AlphaType::IMAGE_ALPHA_TYPE_PREMUL);

    sk_sp<SkColorSpace> srcSkColorSpace = (srcColorSpace_ != nullptr) ?
        srcColorSpace_->ToSkColorSpace() : info_.refColorSpace();
    SkImageInfo srcInfo = SkImageInfo::Make(width, height,
        info_.colorType(), info_.alphaType(), srcSkColorSpace);
    bool cond = !src.bitmap.installPixels(srcInfo, srcData, rowStride);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_COLOR_CONVERT, "apply colorspace get install failed.");

    // build target information
    SkTransInfo dst;
    dst.info = SkImageInfo::Make(width, height, colorType, alphaType, dstColorSpace_->ToSkColorSpace());

    const size_t byteCount = dst.info.computeMinByteSize();
    CHECK_ERROR_RETURN_RET_LOG(SkImageInfo::ByteSizeOverflowed(byteCount), ERR_IMAGE_COLOR_CONVERT,
        "applyColorSpace invalid destination size");
    MemoryData memoryData = {nullptr, byteCount,
        "Trans ImageData", {dst.info.width(), dst.info.height()}, context.pixelFormat};
    AllocatorType allocatorType = context.allocatorType;
    auto m = MemoryManager::CreateMemory(allocatorType, memoryData);
    CHECK_ERROR_RETURN_RET_LOG(m == nullptr, ERR_IMAGE_COLOR_CONVERT, "applyColorSpace CreateMemory failed");

    size_t dstRowStride = 0;
    if (!GetColorSpaceDestinationLayout(dst.info, *m, allocatorType, dstRowStride)) {
        m->Release();
        return ERR_IMAGE_COLOR_CONVERT;
    }

    // Convert pixels using the destination buffer's own row stride.
    if (!src.bitmap.readPixels(dst.info, m->data.data, dstRowStride, 0, 0)) {
        m->Release();
        IMAGE_LOGE("applyColorSpace ReadPixels failed");
        return ERR_IMAGE_COLOR_CONVERT;
    }
    FreeContextBuffer(context.freeFunc, context.allocatorType, context.pixelsBuffer);
    SetDecodeContextBuffer(context, context.allocatorType, static_cast<uint8_t *>(m->data.data),
                           m->data.size, m->extend.data);
    return SUCCESS;
}

uint32_t ExtDecoder::ApplyFastGamutConversion(DecodeContext &context)
{
    if (srcColorSpace_ == nullptr || dstColorSpace_ == nullptr) {
        return ERR_IMAGE_COLOR_CONVERT;
    }
    bool notDmaAlloc = context.allocatorType != AllocatorType::DMA_ALLOC;
    CHECK_DEBUG_RETURN_RET_LOG(notDmaAlloc, ERR_IMAGE_COLOR_CONVERT,
        "%{public}s only DMA allocator supported, allocatorType=%{public}d",
        __func__, static_cast<int32_t>(context.allocatorType));
    bool fastApplicable = IsSupportFastGamutConvert(IsYuv420Format(context.info.pixelFormat));
    CHECK_DEBUG_RETURN_RET_LOG(!fastApplicable, ERR_IMAGE_COLOR_CONVERT,
        "%{public}s gamut fast-path not applicable, fallback to generic colorspace convert", __func__);
    fast::image::RGBFormat rgbFormat = dstInfo_.colorType() == SkColorType::kBGRA_8888_SkColorType ?
        fast::image::RGBFormat::BGRA8888 : fast::image::RGBFormat::RGBA8888;
    fast::image::ColorInfo srcColorInfo;
    fast::image::ColorInfo dstColorInfo;
    PrepareFastGamutConvertParams(rgbFormat, info_.alphaType(), dstInfo_.alphaType(),
        srcColorInfo, dstColorInfo);
 
    SurfaceBuffer* sbuffer = static_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
    CHECK_DEBUG_RETURN_RET_LOG(sbuffer == nullptr, ERR_IMAGE_COLOR_CONVERT,
        "%{public}s sbuffer is nullptr", __func__);
    int32_t width = sbuffer->GetWidth();
    int32_t height = sbuffer->GetHeight();
    uint64_t rowStride = static_cast<uint64_t>(sbuffer->GetStride());
    if (width <= 0 || height <= 0 || !dstInfo_.validRowBytes(rowStride)) {
        IMAGE_LOGE("%{public}s invalid buffer size, wh [%{public}d x %{public}d], rowStride %{public}llu",
            __func__, width, height, static_cast<unsigned long long>(rowStride));
        return ERR_IMAGE_COLOR_CONVERT;
    }
    uint8_t* srcData = static_cast<uint8_t*>(sbuffer->GetVirAddr());
    CHECK_DEBUG_RETURN_RET_LOG(srcData == nullptr, ERR_IMAGE_COLOR_CONVERT,
        "%{public}s srcData is nullptr", __func__);
 
    FASTManager& fastManager = FASTManager::GetInstance();
    bool fastUnavailable = !fastManager.IsGamutAvailable();
    CHECK_DEBUG_RETURN_RET_LOG(fastUnavailable, ERR_IMAGE_COLOR_CONVERT,
        "%{public}s FAST ColorSpaceConvert unavailable, fallback to generic colorspace convert", __func__);
 
    ImageTrace imageTrace("ExtDecoder::ApplyFastGamutConversion fastManager.ColorSpaceConvert");
    auto code = fastManager.ColorSpaceConvert(
        srcData, static_cast<uint32_t>(rowStride), dstColorInfo,
        srcData, static_cast<uint32_t>(rowStride), srcColorInfo,
        static_cast<uint32_t>(width), static_cast<uint32_t>(height));
    bool cond = !IsFastGamutConvertSuccess(code);
    CHECK_DEBUG_RETURN_RET_LOG(cond, ERR_IMAGE_COLOR_CONVERT,
        "%{public}s gamut FAST convert failed, code:%{public}d, "
        "fallback to generic colorspace convert", __func__, static_cast<int>(code));
    context.grColorSpaceName = dstColorSpace_->GetColorSpaceName();
    IMAGE_LOGI("ExtDecoder::ApplyFastGamutConversion fastManager.ColorSpaceConvert Success");
    return SUCCESS;
}

uint32_t ExtDecoder::ApplyDesiredColorSpaceIfNeeded(DecodeContext &context)
{
    if (dstColorSpace_ == nullptr || context.pixelsBuffer.context == nullptr) {
        return SUCCESS;
    }
    if (srcColorSpace_ == nullptr) {
        srcColorSpace_ = std::make_shared<OHOS::ColorManager::ColorSpace>(GetSrcColorSpace());
    }
    if (srcColorSpace_->GetColorSpaceName() == dstColorSpace_->GetColorSpaceName()) {
        return SUCCESS;
    }
    hwDstInfo_ = dstInfo_;
    uint32_t csRet = ApplyDesiredColorSpace(context);
    CHECK_ERROR_RETURN_RET_LOG(csRet != SUCCESS, ERR_IMAGE_COLOR_CONVERT,
        "ApplyDesiredColorSpace failed, err=%{public}u", csRet);
    return SUCCESS;
}

void ExtDecoder::UpdateHardWareDecodeInfo(DecodeContext &context, const SkImageInfo& info)
{
    SurfaceBuffer* sbuffer = static_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
    if (sbuffer && sbuffer->GetFormat() != GRAPHIC_PIXEL_FMT_RGBA_8888) {
        OH_NativeBuffer_Planes *planes = nullptr;
        GSError retVal = sbuffer->GetPlanesInfo(reinterpret_cast<void**>(&planes));
        if (retVal != OHOS::GSERROR_OK || planes == nullptr) {
            IMAGE_LOGI("jpeg hardware decode, Get planesInfo failed, retVal:%{public}d", retVal);
        } else if (planes->planeCount >= PLANE_COUNT_TWO) {
            context.yuvInfo.yStride = planes->planes[0].columnStride;
            context.yuvInfo.uvStride = planes->planes[1].columnStride;
            context.yuvInfo.yOffset = planes->planes[0].offset;
            context.yuvInfo.uvOffset = planes->planes[1].offset - 1;
            context.yuvInfo.imageSize = {info.width(), info.height()};
            context.yuvInfo.yWidth = static_cast<uint32_t>(info.width());
            context.yuvInfo.yHeight = static_cast<uint32_t>(info.height());
            context.yuvInfo.uvWidth = static_cast<uint32_t>((info.width() + 1) / NUM_2);
            context.yuvInfo.uvHeight = static_cast<uint32_t>((info.height() + 1) / NUM_2);
        }
    }
    context.outInfo.size.width = info.width();
    context.outInfo.size.height = info.height();
}

uint32_t ExtDecoder::HardWareDecode(DecodeContext &context)
{
    orgImgSize_.width = info_.width();
    orgImgSize_.height = info_.height();
    CHECK_ERROR_RETURN_RET(!CheckContext(context), ERROR);
    Media::AllocatorType tmpAllocatorType = context.allocatorType;
    OHOS::HDI::Codec::Image::V2_1::CodecImageBuffer outputBuffer;
    uint32_t ret = AllocOutputBuffer(context, outputBuffer);
    if (ret != SUCCESS) {
        IMAGE_LOGE("Decode failed, Alloc OutputBuffer failed, ret=%{public}d", ret);
        context.hardDecodeError = "Decode failed, Alloc OutputBuffer failed, ret=" + std::to_string(ret);
        return ERR_IMAGE_DECODE_ABNORMAL;
    }
    if (hwDecoderPtr_ == nullptr) {
        hwDecoderPtr_ = std::make_shared<JpegHardwareDecoder>();
        if (!hwDecoderPtr_->InitDecoder()) {
            IMAGE_LOGE("failed to init jpeg hardware decoder");
            context.hardDecodeError = "failed to init jpeg hardware decoder";
            ReleaseOutputBuffer(context, tmpAllocatorType);
            return ERR_IMAGE_DECODE_ABNORMAL;
        }
    }
    std::string encodedFormat;
    ImagePlugin::InputDataStream *jpegStream = IsRawFormat(encodedFormat) ? previewStream_.get() : stream_;
    ret = hwDecoderPtr_->Decode(codec_.get(), jpegStream, orgImgSize_, sampleSize_, outputBuffer);
    if (ret != SUCCESS) {
        IMAGE_LOGE("failed to do jpeg hardware decode, err=%{public}d", ret);
        context.hardDecodeError = "failed to do jpeg hardware decode, err=" + std::to_string(ret);
        ReleaseOutputBuffer(context, tmpAllocatorType);
        return ERR_IMAGE_DECODE_ABNORMAL;
    }
    if (ApplyFastGamutConversion(context) == SUCCESS) {
        UpdateHardWareDecodeInfo(context, hwDstInfo_);
        ImageUtils::InvalidateContextSurfaceBuffer(context);
        return SUCCESS;
    }
    if (srcColorSpace_ != nullptr && dstColorSpace_ != nullptr &&
        srcColorSpace_->GetColorSpaceName()!= dstColorSpace_->GetColorSpaceName()) {
        ret = ApplyDesiredColorSpace(context);
        if (ret != SUCCESS) {
            IMAGE_LOGE("failed to hardware decode ApplyDesiredColorSpace, err=%{public}d", ret);
            ReleaseOutputBuffer(context, tmpAllocatorType);
            return ERR_IMAGE_DECODE_ABNORMAL;
        }
    }
    UpdateHardWareDecodeInfo(context, hwDstInfo_);
    ImageUtils::InvalidateContextSurfaceBuffer(context);
    return SUCCESS;
}
#endif

uint32_t ExtDecoder::HandleGifCache(uint8_t* src, uint8_t* dst, uint64_t rowStride, int dstHeight)
{
    bool invalidGifCache = src == nullptr || dst == nullptr;
    CHECK_ERROR_RETURN_RET(invalidGifCache, ERR_IMAGE_DECODE_ABNORMAL);
    uint8_t* srcRow = src;
    uint8_t* dstRow = dst;
    for (int i = 0; i < dstHeight; i++) {
        errno_t err = memcpy_s(dstRow, rowStride, srcRow, rowStride);
        CHECK_ERROR_RETURN_RET_LOG(err != EOK, ERR_IMAGE_DECODE_ABNORMAL,
            "handle gif memcpy failed. errno:%{public}d", err);
        if (i != (dstHeight - 1)) {
            srcRow += rowStride;
            dstRow += rowStride;
        }
    }
    return SUCCESS;
}

bool ExtDecoder::GetGifDependencies(int index, int required, int& priorFrame, std::vector<int>& dependencies)
{
    // Follow exactly the same links as SkCodec::handleFrameIndex, without decoding pixels here.
    while (required != SkCodec::kNoFrame) {
        CHECK_ERROR_RETURN_RET(required < 0 || required >= index, false);
        // Any complete, stable canvas in [required, index) can seed this frame.
        if (priorFrame >= required && priorFrame < index) {
            return true;
        }
        SkCodec::FrameInfo info {};
        CHECK_ERROR_RETURN_RET(!codec_->getFrameInfo(required, &info), false);
        CHECK_ERROR_RETURN_RET(info.fDisposalMethod == SkCodecAnimation::DisposalMethod::kRestorePrevious, false);
        dependencies.push_back(required);
        index = required;
        required = info.fRequiredFrame;
    }
    priorFrame = SkCodec::kNoFrame;
    return true;
}

SkCodec::Result ExtDecoder::DecodeGifPixels(int index, uint8_t* buffer, uint64_t rowStride,
    int priorFrame, const std::vector<int>& dependencies)
{
    SkCodec::Options options = dstOptions_;
    options.fZeroInitialized = SkCodec::kNo_ZeroInitialized;
    options.fPriorFrame = priorFrame;
    for (auto it = dependencies.rbegin(); it != dependencies.rend(); ++it) {
        options.fFrameIndex = *it;
        SkCodec::Result result = codec_->getPixels(dstInfo_, buffer, rowStride, &options);
        CHECK_ERROR_RETURN_RET(result != SkCodec::kSuccess, result);
        options.fPriorFrame = *it;
    }
    options.fFrameIndex = index;
    return codec_->getPixels(dstInfo_, buffer, rowStride, &options);
}

uint32_t ExtDecoder::DecodeGifFrame(int index, uint8_t* dstBuffer, uint64_t rowStride)
{
    const bool cacheMatches = gifCache_ && gifCacheStride_ == rowStride && gifCacheInfo_ == dstInfo_;
    int priorFrame = cacheMatches ? gifCacheIndex_ : SkCodec::kNoFrame;
    if (priorFrame == index) {
        return HandleGifCache(gifCache_.get(), dstBuffer, rowStride, dstInfo_.height());
    }

    SkCodec::FrameInfo info {};
    if (!codec_->getFrameInfo(index, &info)) {
        // Static WebP has no animation metadata. Frame zero is always independent.
        CHECK_ERROR_RETURN_RET(index != 0, ERR_IMAGE_DECODE_ABNORMAL);
        info.fRequiredFrame = SkCodec::kNoFrame;
        info.fDisposalMethod = SkCodecAnimation::DisposalMethod::kKeep;
    }
    std::vector<int> dependencies;
    CHECK_ERROR_RETURN_RET(!GetGifDependencies(index, info.fRequiredFrame, priorFrame, dependencies),
        ERR_IMAGE_DECODE_ABNORMAL);

    const bool temporary = info.fDisposalMethod == SkCodecAnimation::DisposalMethod::kRestorePrevious;
    if (!temporary) {
        gifCacheIndex_ = SkCodec::kNoFrame;
        if (!cacheMatches) {
            const uint64_t byteCount = rowStride * static_cast<uint64_t>(dstInfo_.height());
            CHECK_ERROR_RETURN_RET(byteCount >= MALLOC_LIMIT, ERR_IMAGE_DECODE_ABNORMAL);
            gifCache_.reset();
            gifCache_.reset(new (std::nothrow) uint8_t[byteCount]());
            CHECK_ERROR_RETURN_RET(gifCache_ == nullptr, ERR_IMAGE_DECODE_ABNORMAL);
            gifCacheInfo_ = dstInfo_;
            gifCacheStride_ = rowStride;
        }
    } else if (priorFrame != SkCodec::kNoFrame) {
        // A restore-previous frame must leave the stable cache untouched.
        uint32_t ret = HandleGifCache(gifCache_.get(), dstBuffer, rowStride, dstInfo_.height());
        CHECK_ERROR_RETURN_RET(ret != SUCCESS, ret);
    }

    uint8_t* buffer = temporary ? dstBuffer : gifCache_.get();
    SkCodec::Result result = DecodeGifPixels(index, buffer, rowStride, priorFrame, dependencies);
    if (result == SkCodec::kIncompleteInput || result == SkCodec::kErrorInInput) {
        // Preserve partial-image output, but never reuse partial pixels as a prior frame.
        LogIncompleteDecodeInput(result, stream_);
    } else if (result != SkCodec::kSuccess) {
        return ERR_IMAGE_DECODE_FAILED;
    } else if (!temporary) {
        gifCacheIndex_ = index;
    }
    return temporary ? SUCCESS : HandleGifCache(buffer, dstBuffer, rowStride, dstInfo_.height());
}

uint32_t ExtDecoder::GifDecode(uint32_t index, DecodeContext &context, const uint64_t rowStride)
{
    auto* dstBuffer = static_cast<uint8_t*>(context.pixelsBuffer.buffer);
    CHECK_ERROR_RETURN_RET(codec_ == nullptr || dstBuffer == nullptr || frameCount_ <= 0 ||
        index >= static_cast<uint32_t>(frameCount_), ERR_IMAGE_DECODE_ABNORMAL);
    CHECK_ERROR_RETURN_RET(dstInfo_.isEmpty() || rowStride == 0 || rowStride < dstInfo_.minRowBytes64() ||
        rowStride > SIZE_MAX / static_cast<uint64_t>(dstInfo_.height()), ERR_IMAGE_DECODE_ABNORMAL);

    uint32_t ret = DecodeGifFrame(static_cast<int>(index), dstBuffer, rowStride);
    if (ret != ERR_IMAGE_DECODE_FAILED) {
        return ret;
    }
    // A failed in-place decode may have changed the canvas. Rebuild the chain on retry.
    gifCacheIndex_ = SkCodec::kNoFrame;
    CHECK_ERROR_RETURN_RET(stream_ == nullptr || !ResetCodec(), ERR_IMAGE_DECODE_FAILED);
    frameCount_ = codec_->getFrameCount();
    CHECK_ERROR_RETURN_RET(static_cast<int>(index) >= frameCount_, ERR_IMAGE_DECODE_ABNORMAL);
    ret = DecodeGifFrame(static_cast<int>(index), dstBuffer, rowStride);
    CHECK_ERROR_RETURN_RET_LOG(ret == ERR_IMAGE_DECODE_FAILED, ERR_IMAGE_DECODE_ABNORMAL,
        "Gif frame %{public}u decode failed after retry", index);
    return ret;
}

uint32_t ExtDecoder::PromoteIncrementalDecode(uint32_t index, ProgDecodeContext &context)
{
    // currently not support increment decode
    return ERR_IMAGE_DATA_UNSUPPORT;
}

bool ExtDecoder::IsCr3Format()
{
    CHECK_ERROR_RETURN_RET_LOG(stream_ == nullptr, false, "%{public}s invalid stream", __func__);
    uint32_t originOffset = stream_->Tell();
    stream_->Seek(0);
    Cr3FormatAgent cr3Agent;
    ImagePlugin::DataStreamBuffer buffer;
    bool peekRet = stream_->Peek(cr3Agent.GetHeaderSize(), buffer);
    stream_->Seek(originOffset);
    CHECK_ERROR_RETURN_RET_LOG(!peekRet, false, "%{public}s peek header stream failed", __func__);

    return cr3Agent.CheckFormat(buffer.inputStreamBuffer, buffer.dataSize);
}

bool ExtDecoder::MakeCr3PreviewStream()
{
    CHECK_ERROR_RETURN_RET_LOG(stream_ == nullptr, false, "%{public}s invalid stream", __func__);

    uint32_t originOffset = stream_->Tell();
    stream_->Seek(0);
    ImagePlugin::DataStreamBuffer buffer;
    bool cond = stream_->Peek(stream_->GetStreamSize(), buffer);
    stream_->Seek(originOffset);
    CHECK_ERROR_RETURN_RET_LOG(!cond, false, "%{public}s peek whole stream failed", __func__);

    std::shared_ptr<Cr3Parser> parser = nullptr;
    heif_error parseRet = Cr3Parser::MakeFromMemory(buffer.inputStreamBuffer, buffer.dataSize, false, parser);
    cond = (parseRet != heif_error_ok || parser == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s make cr3 parser failed, ret: %{public}d", __func__, parseRet);

    Cr3DataInfo previewInfo = parser->GetPreviewImageInfo();
    uint32_t offset = static_cast<uint32_t>(previewInfo.fileOffset);
    cond = ImageUtils::HasOverflowed(offset, previewInfo.size) || offset + previewInfo.size > buffer.dataSize;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s invalid preview image info", __func__);
    // Copy the preview bytes: the peeked buffer is owned by the source stream and is released on the
    // next Read/Peek (IstreamSourceStream) or with the stream object, while previewStream_ outlives it.
    previewStream_ =
        BufferSourceStream::CreateSourceStream((buffer.inputStreamBuffer + offset), previewInfo.size, false);
    return previewStream_ != nullptr;
}

bool ExtDecoder::CheckCodec()
{
    CHECK_ERROR_RETURN_RET(codec_ != nullptr, true);
    CHECK_ERROR_RETURN_RET_LOG(stream_ == nullptr, false, "create codec: input stream is nullptr.");
    CHECK_DEBUG_RETURN_RET_LOG(stream_->GetStreamSize() == SIZE_ZERO, false,
        "create codec: input stream size is zero.");
    std::string encodedFormat;
    if (IsRawFormat(encodedFormat)) {
        codec_ = SkCodec::MakeFromStream(make_unique<ExtStream>(previewStream_.get()), nullptr, nullptr,
            SkCodec::SelectionPolicy::kPreferAnimation);
        CHECK_DEBUG_RETURN_RET_LOG(codec_ != nullptr, true,
            "Make Jpeg codec for %{public}s preview", encodedFormat.c_str());
    }
    uint32_t src_offset = stream_->Tell();
#ifdef USE_M133_SKIA
    codec_ = SkCodec::MakeFromStream(make_unique<ExtStream>(stream_), nullptr, nullptr,
        SkCodec::SelectionPolicy::kPreferAnimation);
#else
    codec_ = SkCodec::MakeFromStream(make_unique<ExtStream>(stream_));
#endif
    if (codec_ == nullptr) {
        stream_->Seek(src_offset);
        IMAGE_LOGD("create codec from stream failed");
        SetHeifParseError();
        return false;
    }
    return codec_ != nullptr;
}

bool ExtDecoder::DecodeHeader()
{
    CHECK_DEBUG_RETURN_RET_LOG(!CheckCodec(), false, "DecodeHeader Check codec failed");
    info_ = codec_->getInfo();
    frameCount_ = codec_->getFrameCount();
#ifdef HEIF_HW_DECODE_ENABLE
    SkEncodedImageFormat skEncodeFormat = codec_->getEncodedFormat();
    if (skEncodeFormat == SkEncodedImageFormat::kHEIF) {
        auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
        uint32_t frameCount = 0;
        if (decoder && decoder->GetHeifsFrameCount(frameCount)) {
            frameCount_ = static_cast<int32_t>(frameCount);
            decoder->GetAnimationSize(animationSize_);
            info_.makeWH(animationSize_.width, animationSize_.height);
        }
    }
#endif
    IMAGE_LOGD("DecodeHeader: get frame count %{public}d.", frameCount_);
    return true;
}

bool ExtDecoder::CheckIndexValied(uint32_t index)
{
    bool invalidFrameCount = frameCount_ == ZERO && !DecodeHeader();
    CHECK_ERROR_RETURN_RET(invalidFrameCount, false);
    return static_cast<int32_t>(index) >= ZERO && static_cast<int32_t>(index) < frameCount_;
}

static uint32_t GetFormatName(SkEncodedImageFormat format, std::string &name, SkCodec* codec)
{
    auto formatNameIter = FORMAT_NAME.find(format);
    if (formatNameIter != FORMAT_NAME.end() && !formatNameIter->second.empty()) {
        name = formatNameIter->second;
        if (name == IMAGE_HEIF_FORMAT && ImageUtils::GetAPIVersion() > APIVERSION_13) {
            name = IMAGE_HEIC_FORMAT;
        }
#ifdef HEIF_HW_DECODE_ENABLE
        if (format == SkEncodedImageFormat::kHEIF) {
            CHECK_ERROR_RETURN_RET_LOG(!codec, ERR_IMAGE_DATA_UNSUPPORT, "codec is nullptr");
            auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec->getHeifContext());
            CHECK_ERROR_RETURN_RET_LOG(!decoder, ERR_IMAGE_DATA_UNSUPPORT, "HeifDecoder is nullptr");
            if (decoder->IsHeifsImage()) {
                name = IMAGE_HEIFS_FORMAT;
            }
        }
#endif
        if (format == SkEncodedImageFormat::kAVIF) {
            CHECK_ERROR_RETURN_RET_LOG(!codec, ERR_IMAGE_DATA_UNSUPPORT, "codec is nullptr");
            auto decoder = reinterpret_cast<AvifDecoderImpl*>(codec->getHeifContext());
            CHECK_ERROR_RETURN_RET_LOG(!decoder, ERR_IMAGE_DATA_UNSUPPORT, "HeifDecoder is nullptr");
#ifndef CROSS_PLATFORM
            if (decoder->IsAvisImage()) {
                name = IMAGE_AVIS_FORMAT;
            }
#endif
        }
        if (format == SkEncodedImageFormat::kWBMP && ImageUtils::GetAPIVersion() >= APIVERSION_20) {
            name = IMAGE_WBMP_FORMAT;
        }
        if (format == SkEncodedImageFormat::kICO && ImageUtils::GetAPIVersion() >= APIVERSION_20) {
            name = IMAGE_ICON_FORMAT;
        }
        IMAGE_LOGD("GetFormatName: get encoded format name (%{public}d)=>[%{public}s].",
            format, name.c_str());
        return SUCCESS;
    }
    IMAGE_LOGE("GetFormatName: get encoded format name failed %{public}d.", format);
    return ERR_IMAGE_DATA_UNSUPPORT;
}

bool ExtDecoder::ConvertInfoToAlphaType(SkAlphaType &alphaType, AlphaType &outputType)
{
    CHECK_ERROR_RETURN_RET(info_.isEmpty(), false);
    alphaType = info_.alphaType();
    auto findItem = std::find_if(ALPHA_TYPE_MAP.begin(), ALPHA_TYPE_MAP.end(),
        [alphaType](const map<AlphaType, SkAlphaType>::value_type item) {
        return item.second == alphaType;
    });
    CHECK_ERROR_RETURN_RET(findItem == ALPHA_TYPE_MAP.end(), false);
    outputType = findItem->first;
    alphaType = findItem->second;
    return true;
}

bool ExtDecoder::ConvertInfoToColorType(SkColorType &format, PixelFormat &outputFormat)
{
    CHECK_ERROR_RETURN_RET(info_.isEmpty(), false);
    auto colorType = info_.colorType();
    auto findItem = std::find_if(COLOR_TYPE_MAP.begin(), COLOR_TYPE_MAP.end(),
        [colorType](const map<PixelFormat, ColorTypeOutput>::value_type item) {
        return item.second.skFormat == colorType;
    });
    CHECK_ERROR_RETURN_RET(findItem == COLOR_TYPE_MAP.end(), false);
    format = findItem->second.skFormat;
    outputFormat = findItem->second.outFormat;
    return true;
}

SkAlphaType ExtDecoder::ConvertToAlphaType(AlphaType desiredType, AlphaType &outputType)
{
    if (desiredType != AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN) {
        auto alphaType = ALPHA_TYPE_MAP.find(desiredType);
        if (alphaType != ALPHA_TYPE_MAP.end()) {
            outputType = alphaType->first;
            return alphaType->second;
        }
    }
    IMAGE_LOGD("Unknown alpha type:%{public}d", desiredType);
    SkAlphaType res;
    if (ConvertInfoToAlphaType(res, outputType)) {
        IMAGE_LOGD("Using alpha type:%{public}d", outputType);
        return res;
    }
    IMAGE_LOGD("Using default alpha type:%{public}d", AlphaType::IMAGE_ALPHA_TYPE_PREMUL);
    outputType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    return SkAlphaType::kPremul_SkAlphaType;
}

SkColorType ExtDecoder::ConvertToColorType(PixelFormat format, PixelFormat &outputFormat)
{
    if (format != PixelFormat::UNKNOWN) {
        auto colorType = COLOR_TYPE_MAP.find(format);
        if (colorType != COLOR_TYPE_MAP.end()) {
            outputFormat = colorType->second.outFormat;
            return colorType->second.skFormat;
        }
    }
    IMAGE_LOGD("Unknown pixel format:%{public}d", format);
    SkColorType res;
    if (ConvertInfoToColorType(res, outputFormat)) {
        IMAGE_LOGD("Using pixel format:%{public}d", outputFormat);
        return res;
    }
    IMAGE_LOGD("Using default pixel format:%{public}d", PixelFormat::RGBA_8888);
    outputFormat = PixelFormat::RGBA_8888;
    return kRGBA_8888_SkColorType;
}

#ifdef IMAGE_COLORSPACE_FLAG
static uint32_t u8ToU32(const uint8_t* p)
{
    // Compose in the unsigned domain: (int)p[OFFSET_0] << SHIFT_BITS_24 is undefined for >= 0x80 and
    // the ICC tag bytes come from untrusted image data.
    return (static_cast<uint32_t>(p[OFFSET_0]) << SHIFT_BITS_24) |
        (static_cast<uint32_t>(p[OFFSET_1]) << SHIFT_BITS_16) |
        (static_cast<uint32_t>(p[OFFSET_2]) << SHIFT_BITS_8) | static_cast<uint32_t>(p[OFFSET_3]);
}

struct ICCTag {
    uint8_t signature[SIZE_4];
    uint8_t offset[SIZE_4];
    uint8_t size[SIZE_4];
};

struct ColorSpaceNameEnum {
    std::string desc;
    OHOS::ColorManager::ColorSpaceName name;
};

static std::vector<ColorSpaceNameEnum> sColorSpaceNamedMap = {
    {"Display P3", OHOS::ColorManager::ColorSpaceName::DISPLAY_P3},
    {"sRGB EOTF with DCI-P3 Color Gamut", OHOS::ColorManager::ColorSpaceName::DISPLAY_P3},
    {"DCI-P3 D65 Gamut with sRGB Transfer", OHOS::ColorManager::ColorSpaceName::DISPLAY_P3},
    {"Adobe RGB (1998)", OHOS::ColorManager::ColorSpaceName::ADOBE_RGB},
    {"DCI P3", OHOS::ColorManager::ColorSpaceName::DCI_P3},
    {"sRGB", OHOS::ColorManager::ColorSpaceName::SRGB},
    {"BT.2020", OHOS::ColorManager::ColorSpaceName::BT2020},
    {"DCI-P3", OHOS::ColorManager::ColorSpaceName::DCI_P3},
    {"Rec2020 Gamut with HLG Transfer", OHOS::ColorManager::ColorSpaceName::BT2020_HLG},
    {"REC. 2020", OHOS::ColorManager::ColorSpaceName::BT2020_HLG},
    {"Skia", OHOS::ColorManager::ColorSpaceName::ADOBE_RGB}
};

// Determine if a ColorSpaceName is supported by current framework mapping
static bool IsFrameworkSupportedColorSpace(OHOS::ColorManager::ColorSpaceName name)
{
    return std::any_of(sColorSpaceNamedMap.begin(), sColorSpaceNamedMap.end(),
        [&name](const ColorSpaceNameEnum& colorSpaceName) {
            return colorSpaceName.name == name &&
                   colorSpaceName.desc.find("2020") != std::string::npos;
        });
}

static bool MatchColorSpaceName(const uint8_t* buf, uint32_t size, OHOS::ColorManager::ColorSpaceName &name)
{
    bool cond = buf == nullptr || size <= OFFSET_5;
    CHECK_ERROR_RETURN_RET(cond, false);
    std::vector<char> desc;
    // We need skip desc type
    for (uint32_t i = OFFSET_5; i < size; i++) {
        if (buf[i] != '\0') {
            desc.push_back(buf[i]);
        }
    }
    cond = desc.size() <= SIZE_1;
    CHECK_INFO_RETURN_RET_LOG(cond, false, "empty buffer");
    std::string descText(desc.begin() + OFFSET_1, desc.end());
    for (auto nameEnum : sColorSpaceNamedMap) {
        if (descText.find(nameEnum.desc) == std::string::npos) {
            continue;
        }
        name = nameEnum.name;
        return true;
    }
    IMAGE_LOGE("Failed to match desc");
    return false;
}

static bool GetColorSpaceName(const skcms_ICCProfile* profile, OHOS::ColorManager::ColorSpaceName &name)
{
    bool invalidProfile = profile == nullptr || profile->buffer == nullptr || profile->tag_count > MAX_TAG_COUNT;
    CHECK_DEBUG_RETURN_RET_LOG(invalidProfile, false, "profile is nullptr or too many tagcount");
#if !defined(CROSS_PLATFORM)
    CHECK_ERROR_RETURN_RET(ColorUtils::MatchColorSpaceByPrimariesAndGamma(profile, name), true);
#endif
    auto tags = reinterpret_cast<const ICCTag*>(profile->buffer + ICC_HEADER_SIZE);
    for (uint32_t i = SIZE_ZERO; i < profile->tag_count; i++) {
        auto signature = u8ToU32(tags[i].signature);
        if (signature != DESC_SIGNATURE) {
            continue;
        }
        auto size = u8ToU32(tags[i].size);
        auto offset = u8ToU32(tags[i].offset);
        if (size == SIZE_ZERO || offset >= profile->size) {
            continue;
        }
        auto buffer = u8ToU32(tags[i].offset) + profile->buffer;
        if (MatchColorSpaceName(buffer, size, name)) {
            return true;
        }
    }
    return false;
}

static OHOS::ColorManager::ColorSpaceName GetHeifNclxColor(SkCodec* codec)
{
#ifdef HEIF_HW_DECODE_ENABLE
    auto decoder = reinterpret_cast<HeifDecoder *>(codec->getHeifContext());
    CHECK_ERROR_RETURN_RET(decoder == nullptr, ColorManager::NONE);
    HeifFrameInfo info;
    CHECK_ERROR_RETURN_RET(!decoder->getImageInfo(&info), ColorManager::NONE);
    if (info.hasNclxColor) {
        return ColorUtils::CicpToColorSpace(info.nclxColor.colorPrimaries, info.nclxColor.transferCharacteristics,
            info.nclxColor.matrixCoefficients, info.nclxColor.fullRangeFlag);
    }
#endif
    return ColorManager::NONE;
}

ColorManager::ColorSpaceName ExtDecoder::GetCicpColorSpaceName(const skcms_ICCProfile *profile)
{
#ifdef USE_M133_SKIA
    return Media::ColorUtils::CicpToColorSpace(profile->CICP.color_primaries,
        profile->CICP.transfer_characteristics, profile->CICP.matrix_coefficients,
        profile->CICP.video_full_range_flag);
#else
    return Media::ColorUtils::CicpToColorSpace(profile->cicp.colour_primaries,
        profile->cicp.transfer_characteristics, profile->cicp.matrix_coefficients,
        profile->cicp.full_range_flag);
#endif
}

void ExtDecoder::UpdateHeifColorSpace(ColorManager::ColorSpaceName cName, bool updateHeifColorSpace, bool fromCicp)
{
    if (updateHeifColorSpace) {
        heifColorSpaceName_ = cName;
        if (fromCicp) {
            heifIsColorSpaceFromCicp_ = true;
        }
    }
}

OHOS::ColorManager::ColorSpace ExtDecoder::GetSrcColorSpace(bool updateHeifColorSpace)
{
    auto skColorSpace = info_.refColorSpace();
    OHOS::ColorManager::ColorSpaceName name = OHOS::ColorManager::ColorSpaceName::CUSTOM;
    if (codec_ != nullptr) {
        auto profile = codec_->getICCProfile();
        if (profile != nullptr) {
            IMAGE_LOGD("profile got !!!!");
            GetColorSpaceName(profile, name);
        }
        if (profile != nullptr && profile->has_CICP) {
            ColorManager::ColorSpaceName cName = GetCicpColorSpaceName(profile);
            if (cName != ColorManager::NONE) {
                UpdateHeifColorSpace(cName, updateHeifColorSpace, true);
                IMAGE_LOGD("%{public}s profile has CICP, cName: %{public}u", __func__, static_cast<uint32_t>(cName));
                return ColorManager::ColorSpace(cName);
            }
        }
        auto format = codec_->getEncodedFormat();
        if (format == SkEncodedImageFormat::kHEIF || format == SkEncodedImageFormat::kAVIF) {
            ColorManager::ColorSpaceName cName = GetHeifNclxColor(codec_.get());
            if (cName != ColorManager::NONE) {
                UpdateHeifColorSpace(cName, updateHeifColorSpace, false);
                IMAGE_LOGD("%{public}s profile has HEIF NCLX color, cName: %{public}u",
                    __func__, static_cast<uint32_t>(cName));
                return ColorManager::ColorSpace(cName);
            }
        }
    }
    // use info_ to make a custom graphic colorspace.
    if (name == OHOS::ColorManager::ColorSpaceName::CUSTOM ||
        name == OHOS::ColorManager::ColorSpaceName::NONE) {
        IMAGE_LOGD("%{public}s Use info_ to make a custom graphic colorspace. name: %{public}u",
            __func__, static_cast<uint32_t>(name));
        return OHOS::ColorManager::ColorSpace(skColorSpace, name);
    }
    IMAGE_LOGD("%{public}s Use name to make a custom graphic colorspace. name: %{public}u",
        __func__, static_cast<uint32_t>(name));
    UpdateHeifColorSpace(name, updateHeifColorSpace, false);
    return OHOS::ColorManager::ColorSpace(name);
}

// get graphic ColorSpace and set to pixelMap
OHOS::ColorManager::ColorSpace ExtDecoder::GetPixelMapColorSpace()
{
    if (dstColorSpace_ != nullptr) {
        if (srcColorSpace_ == nullptr) {
            auto colorSpace = GetSrcColorSpace();
            srcColorSpace_ = std::make_shared<OHOS::ColorManager::ColorSpace>(colorSpace);
        }
        return *dstColorSpace_;
    }
    return GetSrcColorSpace();
}

bool ExtDecoder::IsSupportICCProfile()
{
    bool cond = dstColorSpace_ != nullptr;
    CHECK_ERROR_RETURN_RET(cond, true);
    cond = info_.isEmpty();
    CHECK_ERROR_RETURN_RET(cond, false);
    return info_.refColorSpace() != nullptr;
}
#endif

static uint32_t ProcessWithStreamData(InputDataStream *input,
    std::function<uint32_t(uint8_t*, size_t)> process)
{
    size_t inputSize = input->GetStreamSize();
    bool cond = inputSize == SIZE_ZERO;
    CHECK_ERROR_RETURN_RET(cond, Media::ERR_MEDIA_INVALID_VALUE);

    size_t copySize = std::min(inputSize, SMALL_FILE_SIZE);
    auto tmpBuffer = std::make_unique<uint8_t[]>(copySize);
    auto savePos = input->Tell();
    input->Seek(SIZE_ZERO);
    uint32_t readSize = 0;
    bool ret = input->Read(copySize, tmpBuffer.get(), copySize, readSize);
    input->Seek(savePos);
    cond = !ret;
    CHECK_ERROR_RETURN_RET_LOG(cond, Media::ERR_IMAGE_DATA_ABNORMAL, "InputDataStream read failed.");
    return process(tmpBuffer.get(), copySize);
}

bool ExtDecoder::GetPropertyCheck(uint32_t index, const std::string &key, uint32_t &res)
{
    if (IsSameTextStr(key, ACTUAL_IMAGE_ENCODED_FORMAT)) {
        res = Media::ERR_MEDIA_VALUE_INVALID;
        return false;
    }
    if (!CheckIndexValied(index)) {
        res = Media::ERR_IMAGE_DECODE_HEAD_ABNORMAL;
        return false;
    }
    SkEncodedImageFormat format = codec_->getEncodedFormat();
    if (format != SkEncodedImageFormat::kJPEG) {
        res = Media::ERR_IMAGE_DECODE_EXIF_UNSUPPORT;
        return true;
    }
    if (ENCODED_FORMAT_KEY.compare(key) == ZERO) {
        res = Media::ERR_MEDIA_VALUE_INVALID;
        return true;
    }
    return true;
}

#ifdef HEIF_HW_DECODE_ENABLE
static uint32_t GetHeifsDelayTime(SkCodec *codec, uint32_t index, int32_t &value)
{
    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec->getHeifContext());
    CHECK_ERROR_RETURN_RET(!decoder, ERR_MEDIA_INVALID_PARAM);
    auto ret = decoder->GetHeifsDelayTime(index, value);
    IMAGE_LOGI("GetHeifsDelayTime : %{public}d", value);
    return ret;
}
#endif

static uint32_t GetAvisDelayTime(SkCodec *codec, uint32_t index, int32_t &value)
{
#ifndef CROSS_PLATFORM
    CHECK_ERROR_RETURN_RET(!codec, ERR_MEDIA_INVALID_PARAM);
    auto decoder = reinterpret_cast<AvifDecoderImpl*>(codec->getHeifContext());
    CHECK_ERROR_RETURN_RET(!decoder, ERR_MEDIA_INVALID_PARAM);
    auto ret = decoder->GetAvisDelayTime(index, value);
    IMAGE_LOGD("GetAvisDelayTime : %{public}d", value);
    return ret;
#else
    return ERR_MEDIA_INVALID_PARAM;
#endif
}

static uint32_t GetDelayTime(SkCodec * codec, uint32_t index, int32_t &value)
{
#ifdef HEIF_HW_DECODE_ENABLE
    if (codec->getEncodedFormat() == SkEncodedImageFormat::kHEIF) {
        return GetHeifsDelayTime(codec, index, value);
    }
#endif
    if (codec->getEncodedFormat() == SkEncodedImageFormat::kAVIF) {
        return GetAvisDelayTime(codec, index, value);
    }
    if (codec->getEncodedFormat() != SkEncodedImageFormat::kGIF &&
        codec->getEncodedFormat() != SkEncodedImageFormat::kWEBP) {
        IMAGE_LOGE("[GetDelayTime] Should not get delay time in %{public}d", codec->getEncodedFormat());
        return ERR_MEDIA_INVALID_PARAM;
    }
    auto frameInfos = codec->getFrameInfo();
    CHECK_ERROR_RETURN_RET_LOG(index >= frameInfos.size(), ERR_MEDIA_INVALID_PARAM,
        "[GetDelayTime] frame size %{public}zu, index:%{public}d", frameInfos.size(), index);
    value = frameInfos[index].fDuration;
    IMAGE_LOGD("[GetDelayTime] index[%{public}d]:%{public}d", index, value);
    return SUCCESS;
}

static uint32_t GetDisposalType(SkCodec * codec, uint32_t index, int32_t &value)
{
    CHECK_ERROR_RETURN_RET_LOG(codec->getEncodedFormat() != SkEncodedImageFormat::kGIF, ERR_MEDIA_INVALID_PARAM,
        "[GetDisposalType] Should not get disposal type in %{public}d", codec->getEncodedFormat());
    auto frameInfos = codec->getFrameInfo();
    CHECK_ERROR_RETURN_RET_LOG(index >= frameInfos.size(), ERR_MEDIA_INVALID_PARAM,
        "[GetDisposalType] frame size %{public}zu, index:%{public}d", frameInfos.size(), index);
    value = static_cast<int>(frameInfos[index].fDisposalMethod);
    IMAGE_LOGD("[GetDisposalType] index[%{public}d]:%{public}d", index, value);
    return SUCCESS;
}

static uint32_t GetLoopCount(SkCodec *codec, int32_t &value)
{
    SkEncodedImageFormat format = codec->getEncodedFormat();
    bool invalidLoopCountFormat = format != SkEncodedImageFormat::kGIF && format != SkEncodedImageFormat::kWEBP;
    CHECK_ERROR_RETURN_RET_LOG(invalidLoopCountFormat, ERR_MEDIA_INVALID_PARAM,
        "[GetLoopCount] Should not get loop count in %{public}d", codec->getEncodedFormat());
    auto count = codec->getRepetitionCount();
    if (format == SkEncodedImageFormat::kGIF) {
        bool cond = count == LOOP_COUNT_INFINITE || count <= SK_REPETITION_COUNT_ERROR_VALUE;
        CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "[GetLoopCount] getRepetitionCount error");
        if (count == SK_REPETITION_COUNT_INFINITE) {
            count = LOOP_COUNT_INFINITE;
        }
    } else if (format == SkEncodedImageFormat::kWEBP) {
        bool cond = count == SK_REPETITION_COUNT_ERROR_VALUE || codec->getFrameCount() == NUM_1;
        CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "[GetLoopCount] getRepetitionCount error");
        count++;
    }
    value = static_cast<int>(count);
    return SUCCESS;
}

static uint32_t ReadGifHeaderAndPalette(InputDataStream *stream, std::vector<uint8_t> &gifData)
{
    uint32_t savedPosition = stream->Tell();
    CHECK_ERROR_RETURN_RET_LOG(!stream->Seek(0), ERR_IMAGE_GET_DATA_ABNORMAL,
        "[ReadGifHeaderAndPalette] Seek to 0 failed");

    const uint32_t want = static_cast<uint32_t>(gifData.size());
    uint32_t readSize = 0;
    if (!stream->Read(want, gifData.data(), want, readSize) || readSize < GIF_HEADER_AND_SCREEN_SIZE) {
        (void)stream->Seek(savedPosition);
        IMAGE_LOGE("[ParseGifMetadata] Read GIF data failed");
        return ERR_IMAGE_GET_DATA_ABNORMAL;
    }
    (void)stream->Seek(savedPosition);
    return SUCCESS;
}

uint32_t ExtDecoder::ParseGifMetadata()
{
    bool invalidGifMetadata = stream_ == nullptr || codec_ == nullptr ||
        codec_->getEncodedFormat() != SkEncodedImageFormat::kGIF;
    CHECK_ERROR_RETURN_RET(invalidGifMetadata, ERR_MEDIA_INVALID_PARAM);

    CHECK_INFO_RETURN_RET_LOG(gifMetadataParsed_, SUCCESS,
        "[ParseGifMetadata] GIF metadata already parsed");
    std::vector<uint8_t> gifData(GIF_HEADER_AND_SCREEN_SIZE);
    uint32_t ret = ReadGifHeaderAndPalette(stream_, gifData);
    CHECK_ERROR_RETURN_RET(ret != SUCCESS, ret);
    const uint8_t *data = gifData.data();

    GifFormatAgent agent;
    CHECK_ERROR_RETURN_RET_LOG(!agent.CheckFormat(data, gifData.size()), ERR_IMAGE_DATA_ABNORMAL,
        "[ParseGifMetadata] Invalid GIF signature");
    // LSD packed-fields byte: signature(6) + screen width(2) + screen height(2)
    constexpr uint32_t lsdPackedFieldsOffset = 10;
    uint8_t packed = data[lsdPackedFieldsOffset];
    gifHasGlobalColorMap_ = (packed & 0x80) != 0;
    gifMetadataParsed_ = true;
    IMAGE_LOGD("[ParseGifMetadata] hasGlobalColorMap=%{public}d",
        static_cast<int32_t>(gifHasGlobalColorMap_));
    return SUCCESS;
}

static uint32_t GetGifCanvasDimensions(SkCodec *codec, const std::string &key, int32_t &value)
{
    bool invalidGifCodec = codec == nullptr || codec->getEncodedFormat() != SkEncodedImageFormat::kGIF;
    CHECK_ERROR_RETURN_RET_LOG(invalidGifCodec, ERR_MEDIA_INVALID_PARAM,
        "[GetGifCanvasDimensions] Not GIF format");
    SkISize size = codec->dimensions();
    if (key == GIF_CANVAS_PIXEL_WIDTH) {
        value = size.width();
    } else {
        value = size.height();
    }
    return SUCCESS;
}

static uint32_t GetGifUnclampedDelayTime(SkCodec *codec, uint32_t index, int32_t &value)
{
    bool invalidGifCodec = codec == nullptr || codec->getEncodedFormat() != SkEncodedImageFormat::kGIF;
    CHECK_ERROR_RETURN_RET_LOG(invalidGifCodec, ERR_MEDIA_INVALID_PARAM,
        "[GetGifUnclampedDelayTime] Not GIF format");
    auto frameInfos = codec->getFrameInfo();
    CHECK_ERROR_RETURN_RET_LOG(index >= frameInfos.size(), ERR_MEDIA_INVALID_PARAM,
        "[GetGifUnclampedDelayTime] frame size %{public}zu, index:%{public}u", frameInfos.size(), index);
    value = frameInfos[index].fDuration;
    return SUCCESS;
}

uint32_t ExtDecoder::GetJfifProperty(SkCodec *codec, const std::string &key, int32_t &value)
{
    CHECK_ERROR_RETURN_RET(codec->getEncodedFormat() != SkEncodedImageFormat::kJPEG, ERR_IMAGE_SOURCE_DATA);
    
    SkJpegCodec* jpegCodec = static_cast<SkJpegCodec*>(codec);
    auto cond = (jpegCodec == nullptr || jpegCodec->decoderMgr() == nullptr ||
        jpegCodec->decoderMgr()->dinfo() == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_MEDIA_INVALID_PARAM, "%{public}s invalid SkJpegCodec", __func__);

    struct jpeg_decompress_struct* dInfo = jpegCodec->decoderMgr()->dinfo();
    if (JFIF_METADATA_X_DENSITY.compare(key) == ZERO) {
        value = dInfo->X_density;
    } else if (JFIF_METADATA_Y_DENSITY.compare(key) == ZERO) {
        value = dInfo->Y_density;
    } else if (JFIF_METADATA_DENSITY_UNIT.compare(key) == ZERO) {
        value = dInfo->density_unit;
    } else if (JFIF_METADATA_MAJOR_VERSION.compare(key) == ZERO) {
        value = dInfo->JFIF_major_version;
    } else if (JFIF_METADATA_MINOR_VERSION.compare(key) == ZERO) {
        value = dInfo->JFIF_minor_version;
    } else if (JFIF_METADATA_IS_PROGRESSIVE.compare(key) == ZERO) {
        value = static_cast<int32_t>(IsProgressiveJpeg());
    } else {
        return ERR_MEDIA_INVALID_PARAM;
    }
    return SUCCESS;
}

#ifdef HEIF_HW_DECODE_ENABLE
uint32_t ExtDecoder::GetHeifsProperty(SkCodec *codec, uint32_t index, const std::string &key, int32_t &value)
{
    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec->getHeifContext());
    CHECK_ERROR_RETURN_RET(!decoder, ERR_MEDIA_INVALID_PARAM);
    if (HEIFS_METADATA_DELAYTIME.compare(key) == ZERO) {
        return decoder->GetHeifsDelayTime(index, value);
    } else if (HEIFS_METADATA_UNCLAMPED_DELAY_TIME.compare(key) == ZERO) {
        return decoder->GetHeifsDelayTime(index, value);
    } else if (HEIFS_METADATA_CANVAS_PIXEL_HEIGHT.compare(key) == ZERO) {
        return decoder->GetHeifsCanvasPixelSize(index, value, false);
    } else if (HEIFS_METADATA_CANVAS_PIXEL_WIDTH.compare(key) == ZERO) {
        return decoder->GetHeifsCanvasPixelSize(index, value, true);
    } else {
        return ERR_MEDIA_INVALID_PARAM;
    }
    return SUCCESS;
}
#endif

uint32_t ExtDecoder::GetGifHasGlobalColorMapInt(int32_t &value)
{
    bool invalidGifCodec = codec_.get() == nullptr || codec_.get()->getEncodedFormat() != SkEncodedImageFormat::kGIF;
    CHECK_ERROR_RETURN_RET(invalidGifCodec, ERR_MEDIA_INVALID_PARAM);
    uint32_t parseRet = ParseGifMetadata();
    CHECK_ERROR_RETURN_RET(parseRet != SUCCESS, parseRet);
    value = gifHasGlobalColorMap_ ? 1 : 0;
    return SUCCESS;
}

uint32_t ExtDecoder::GetImagePropertyInt(uint32_t index, const std::string &key, int32_t &value)
{
    IMAGE_LOGD("[GetImagePropertyInt] enter ExtDecoder plugin, key:%{public}s", key.c_str());
#ifdef IMAGE_COLORSPACE_FLAG
    if (key == Media::DFX_SOURCE_COLOR_SPACE) {
        CHECK_ERROR_RETURN_RET(codec_ == nullptr || info_.isEmpty(), Media::ERR_IMAGE_DECODE_HEAD_ABNORMAL);
        // 读取源码流色域，不受本次解码已选择的目标色域影响。
        value = static_cast<int32_t>(GetSrcColorSpace(false).GetColorSpaceName());
        return SUCCESS;
    }
#endif
    uint32_t res = Media::ERR_IMAGE_DATA_ABNORMAL;
    CHECK_ERROR_RETURN_RET(!GetPropertyCheck(index, key, res), res);
    if (IMAGE_DELAY_TIME.compare(key) == ZERO) {
        return GetDelayTime(codec_.get(), index, value);
    }
    if (IMAGE_DISPOSAL_TYPE.compare(key) == ZERO) {
        return GetDisposalType(codec_.get(), index, value);
    }
    if (IMAGE_LOOP_COUNT.compare(key) == ZERO || WEBP_LOOP_COUNT.compare(key) == ZERO) {
        return GetLoopCount(codec_.get(), value);
    }
    if (ImageKvMetadata::IsJfifMetadataKey(key)) {
        return GetJfifProperty(codec_.get(), key, value);
    }
#ifdef HEIF_HW_DECODE_ENABLE
    if (ImageKvMetadata::IsHeifsMetadataKey(key)) {
        return GetHeifsProperty(codec_.get(), index, key, value);
    }
#endif
    if (GIF_CANVAS_PIXEL_WIDTH.compare(key) == ZERO) {
        return GetGifCanvasDimensions(codec_.get(), GIF_CANVAS_PIXEL_WIDTH, value);
    }
    if (GIF_CANVAS_PIXEL_HEIGHT.compare(key) == ZERO) {
        return GetGifCanvasDimensions(codec_.get(), GIF_CANVAS_PIXEL_HEIGHT, value);
    }
    if (GIF_HAS_GLOBAL_COLOR_MAP.compare(key) == ZERO) {
        return GetGifHasGlobalColorMapInt(value);
    }
    if (GIF_UNCLAMPED_DELAY_TIME.compare(key) == ZERO) {
        return GetGifUnclampedDelayTime(codec_.get(), index, value);
    }
    // There can add some not need exif property
    if (res == Media::ERR_IMAGE_DECODE_EXIF_UNSUPPORT) {
        return res;
    }

    IMAGE_LOGE("[GetImagePropertyInt] The key:%{public}s is not supported int32_t", key.c_str());
    return Media::ERR_MEDIA_VALUE_INVALID;
}

static bool GetRawFormatName(piex::image_type_recognition::RawImageTypes type, std::string &rawName)
{
    auto rawFormatNameIter = RAW_FORMAT_NAME.find(type);
    if (rawFormatNameIter != RAW_FORMAT_NAME.end() && !rawFormatNameIter->second.empty()) {
        rawName = rawFormatNameIter->second;
        return true;
    }
    return false;
}

bool ExtDecoder::IsRawFormat(std::string &name)
{
    if (rawEncodedFormat_.size() > 0) {
        name = rawEncodedFormat_;
        return true;
    }
    if (IsCr3Format()) {
        rawEncodedFormat_ = IMAGE_CR3_FORMAT;
        if (MakeCr3PreviewStream()) {
            IMAGE_LOGD("Make Cr3 preview stream succeed");
        }
        name = rawEncodedFormat_;
        return true;
    }

    CHECK_ERROR_RETURN_RET(stream_ == nullptr, false);
    uint32_t savedPosition = stream_->Tell();
    RawStream rawStream(*stream_);
    piex::PreviewImageData piexData;
    piex::image_type_recognition::RawImageTypes type = ::piex::image_type_recognition::kNonRawImage;
    piex::Error error = ::piex::GetPreviewImageData(&rawStream, &piexData, &type);
    stream_->Seek(savedPosition);
    CHECK_ERROR_RETURN_RET(type == ::piex::image_type_recognition::kNonRawImage, false);
    bool cond = error != piex::Error::kOk || piexData.preview.format != piex::Image::kJpegCompressed;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Parse preview stream failed");
    if (GetRawFormatName(type, rawEncodedFormat_)) {
        MakeRawPreviewStream(piexData.preview.offset, piexData.preview.length);
    }
    if (rawEncodedFormat_.size() > 0) {
        name = rawEncodedFormat_;
        return true;
    }
    return false;
}

void ExtDecoder::MakeRawPreviewStream(uint32_t offset, uint32_t length)
{
    CHECK_ERROR_RETURN(stream_ == nullptr);
    uint32_t savedPosition = stream_->Tell();
    bool cond = stream_->Seek(offset);
    CHECK_ERROR_RETURN(!cond);

    ImagePlugin::DataStreamBuffer outData;
    cond = stream_->Peek(length, outData);
    stream_->Seek(savedPosition);
    CHECK_ERROR_RETURN(!cond);

    // Copy the preview bytes: the peeked buffer is owned by the source stream (IstreamSourceStream
    // frees it on the next Read/Peek) and previewStream_ must not borrow a buffer with that lifetime.
    previewStream_ = BufferSourceStream::CreateSourceStream(outData.inputStreamBuffer, outData.dataSize, false);
    if (previewStream_ != nullptr) {
        IMAGE_LOGD("Get Jpeg stream succeed, offset: %{public}u, length: %{public}u", offset, length);
    }
}

OHOS::Media::Size ExtDecoder::GetHeifGridTileSize()
{
#ifdef HEIF_HW_DECODE_ENABLE
    if (codec_ == nullptr || codec_->getEncodedFormat() != SkEncodedImageFormat::kHEIF) {
        return {0, 0};
    }
    auto heifContext = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    if (heifContext == nullptr) {
        return {0, 0};
    }
    GridInfo gridInfo = heifContext->GetGridInfo();
    return {gridInfo.tileWidth, gridInfo.tileHeight};
#else
    return {0, 0};
#endif
}

#if defined(HEIF_HW_DECODE_ENABLE) || !defined(CROSS_PLATFORM)
static std::string GetHeifYuvSampling(HeifPixelFormat format)
{
    switch (format) {
        case HeifPixelFormat::MONOCHROME:
            return "4:0:0";
        case HeifPixelFormat::YUV420:
            return "4:2:0";
        case HeifPixelFormat::YUV422:
            return "4:2:2";
        case HeifPixelFormat::YUV444:
            return "4:4:4";
        default:
            return "unknown";
    }
}
#endif

static std::string GetJpegYuvSampling(SkJpegCodec *codec)
{
    CHECK_ERROR_RETURN_RET(codec == nullptr || codec->decoderMgr() == nullptr, "unknown");
    auto dinfo = codec->decoderMgr()->dinfo();
    CHECK_ERROR_RETURN_RET(dinfo == nullptr, "unknown");
    CHECK_ERROR_RETURN_RET(dinfo->jpeg_color_space == JCS_GRAYSCALE, "4:0:0");
    CHECK_ERROR_RETURN_RET(dinfo->jpeg_color_space != JCS_YCbCr, "not_yuv");
    CHECK_ERROR_RETURN_RET(dinfo->num_components != NUM_3 || dinfo->comp_info == nullptr, "unknown");
    const auto &y = dinfo->comp_info[0];
    const auto &u = dinfo->comp_info[1];
    const auto &v = dinfo->comp_info[2];
    bool invalidSampling = u.h_samp_factor <= 0 || u.v_samp_factor <= 0 ||
        u.h_samp_factor != v.h_samp_factor || u.v_samp_factor != v.v_samp_factor ||
        y.h_samp_factor % u.h_samp_factor != 0 || y.v_samp_factor % u.v_samp_factor != 0;
    CHECK_ERROR_RETURN_RET(invalidSampling, "unknown");
    const int hRatio = y.h_samp_factor / u.h_samp_factor;
    const int vRatio = y.v_samp_factor / u.v_samp_factor;
    if (hRatio == NUM_1 && vRatio == NUM_1) {
        return "4:4:4";
    }
    if (hRatio == NUM_2 && vRatio == NUM_1) {
        return "4:2:2";
    }
    if (hRatio == NUM_2 && vRatio == NUM_2) {
        return "4:2:0";
    }
    if (hRatio == NUM_1 && vRatio == NUM_2) {
        return "4:4:0";
    }
    if (hRatio == NUM_4 && vRatio == NUM_1) {
        return "4:1:1";
    }
    if (hRatio == NUM_4 && vRatio == NUM_2) {
        return "4:1:0";
    }
    return "unknown";
}

std::string ExtDecoder::GetSourceYuvSampling(uint32_t index)
{
    CHECK_ERROR_RETURN_RET(codec_ == nullptr, "unknown");
    const auto format = codec_->getEncodedFormat();
    if (format == SkEncodedImageFormat::kJPEG) {
        return GetJpegYuvSampling(static_cast<SkJpegCodec *>(codec_.get()));
    }
#ifdef HEIF_HW_DECODE_ENABLE
    if (format == SkEncodedImageFormat::kHEIF) {
        auto decoder = reinterpret_cast<HeifDecoderImpl *>(codec_->getHeifContext());
        return decoder == nullptr ? "unknown" : GetHeifYuvSampling(decoder->GetSourcePixelFormat());
    }
#endif
#ifndef CROSS_PLATFORM
    if (format == SkEncodedImageFormat::kAVIF) {
        auto decoder = reinterpret_cast<AvifDecoderImpl *>(codec_->getHeifContext());
        CHECK_ERROR_RETURN_RET(decoder == nullptr, "unknown");
        return GetHeifYuvSampling(decoder->GetAvifPixelFormat(index > 0 || decoder->IsAvisImage()));
    }
#endif
    // PNG/GIF/BMP/WEBP 等非 YUV 格式同样走扩展解码器，返回 not_yuv，避免灌满 unknown 桶。
    return "not_yuv";
}

uint32_t ExtDecoder::GetImagePropertyString(uint32_t index, const std::string &key, std::string &value)
{
    IMAGE_LOGD("[GetImagePropertyString] enter ext plugin, key:%{public}s", key.c_str());
    if (key == Media::DFX_SOURCE_YUV_SAMPLING) {
        CHECK_ERROR_RETURN_RET(codec_ == nullptr, Media::ERR_IMAGE_DECODE_HEAD_ABNORMAL);
        value = GetSourceYuvSampling(index);
        return SUCCESS;
    }
    uint32_t res = Media::ERR_IMAGE_DATA_ABNORMAL;
    if (!GetPropertyCheck(index, key, res)) {
        return res;
    }
    // There can add some not need exif property
    if (ENCODED_FORMAT_KEY.compare(key) == ZERO) {
        SkEncodedImageFormat format = codec_->getEncodedFormat();
        if ((format == SkEncodedImageFormat::kJPEG || format == SkEncodedImageFormat::kDNG) &&
            ImageUtils::GetAPIVersion() >= APIVERSION_20 && IsRawFormat(value)) {
            return SUCCESS;
        } else {
            return GetFormatName(format, value, codec_.get());
        }
    } else if (IMAGE_DELAY_TIME.compare(key) == ZERO) {
        int delayTime = ZERO;
        res = GetDelayTime(codec_.get(), index, delayTime);
        value = std::to_string(delayTime);
        return res;
    } else if (IMAGE_DISPOSAL_TYPE.compare(key) == ZERO) {
        int disposalType = ZERO;
        res = GetDisposalType(codec_.get(), index, disposalType);
        value = std::to_string(disposalType);
        return res;
    } else if (IMAGE_LOOP_COUNT.compare(key) == ZERO) {
        int loopCount = ZERO;
        res = GetLoopCount(codec_.get(), loopCount);
        value = std::to_string(loopCount);
        return res;
    }
    CHECK_ERROR_RETURN_RET(res == Media::ERR_IMAGE_DECODE_EXIF_UNSUPPORT, res);

    return res;
}

uint32_t ExtDecoder::GetTopLevelImageNum(uint32_t &num)
{
    bool invalidTopLevelImageNum = !CheckIndexValied(SIZE_ZERO) && frameCount_ <= ZERO;
    CHECK_ERROR_RETURN_RET(invalidTopLevelImageNum, ERR_IMAGE_DECODE_HEAD_ABNORMAL);
    num = static_cast<uint32_t>(frameCount_);
    return SUCCESS;
}

bool ExtDecoder::IsSupportHardwareDecode() {
#ifdef JPEG_HW_DECODE_ENABLE
    bool invalidImageInfo = info_.isEmpty() && !DecodeHeader();
    CHECK_ERROR_RETURN_RET(invalidImageInfo, false);
    bool unsupportedHardwareDecode = !(ImageSystemProperties::GetHardWareDecodeEnabled()
        && codec_->getEncodedFormat() == SkEncodedImageFormat::kJPEG);
    CHECK_ERROR_RETURN_RET(unsupportedHardwareDecode, false);
    if (!initJpegErr_ && hwDecoderPtr_ == nullptr) {
        InitJpegDecoder();
    }
    bool invalidJpegHardwareDecoder = initJpegErr_ || hwDecoderPtr_ == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(invalidJpegHardwareDecoder, false, "Jpeg hardware decoder error");
    int width = info_.width();
    int height = info_.height();
    if (hwDecoderPtr_->IsHardwareDecodeSupported(IMAGE_JPEG_FORMAT, {width, height})) {
        if (width < HARDWARE_MID_DIM || height < HARDWARE_MID_DIM) {
            int remWidth = width % HARDWARE_ALIGN_SIZE;
            int remHeight = height % HARDWARE_ALIGN_SIZE;
            bool isHardwareAligned = remWidth == 0 && remHeight == 0;
            CHECK_ERROR_RETURN_RET(isHardwareAligned, true);
        } else {
            return true;
        }
    }
#endif
    return false;
}

bool ExtDecoder::IsYuv420Format(PixelFormat format) const
{
    bool isYuv420Format = format == PixelFormat::NV12 || format == PixelFormat::NV21;
    CHECK_ERROR_RETURN_RET(isYuv420Format, true);
    return false;
}

bool ExtDecoder::IsHeifToYuvDecode(const DecodeContext &context) const
{
    return codec_->getEncodedFormat() == SkEncodedImageFormat::kHEIF && IsYuv420Format(context.info.pixelFormat);
}

uint32_t ExtDecoder::DoHeifToYuvDecode(OHOS::ImagePlugin::DecodeContext &context)
{
#ifdef HEIF_HW_DECODE_ENABLE
    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    CHECK_ERROR_RETURN_RET_LOG(decoder == nullptr, ERR_IMAGE_DATA_UNSUPPORT, "YUV Decode HeifDecoder is nullptr");
    if (ImageUtils::IsSdrPixelMapReuseSuccess(context, info_.width(), info_.height(), reusePixelmap_)) {
        GridInfo gridInfo = decoder->GetGridInfo();
        uint32_t res = UpdateHeifYuvDataInfo(context, dstInfo_, gridInfo.tileWidth, gridInfo.tileHeight);
        CHECK_ERROR_RETURN_RET_LOG(res != SUCCESS, ERR_IMAGE_DATA_UNSUPPORT, "Update heif YuvDataInfo failed");
        IMAGE_LOGI("DoHeifToYuvDecode reusePixelmap success");
    } else {
        uint32_t allocRet = HeifYUVMemAlloc(context, dstInfo_);
        CHECK_ERROR_RETURN_RET(allocRet != SUCCESS, allocRet);
    }
    auto dstBuffer = reinterpret_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
    CHECK_ERROR_RETURN_RET_LOG(dstBuffer == nullptr, ERR_IMAGE_DATA_UNSUPPORT,
        "YUV Decode dstBuffer is nullptr");
    decoder->setOutputColor(context.info.pixelFormat
        == PixelFormat::NV12 ? kHeifColorFormat_NV12 : kHeifColorFormat_NV21);
    if (IsHeifRegionDecode()) {
        decoder->SetDecodeRegion(heifGridRegionInfo_.colCount, heifGridRegionInfo_.rowCount,
            desiredRegion_.left, desiredRegion_.top, dstBuffer->GetStride());
    }
    decoder->SetSampleFormat(sampleSize_, heifColorSpaceName_, heifIsColorSpaceFromCicp_);
    decoder->setDstBuffer(reinterpret_cast<uint8_t *>(context.pixelsBuffer.buffer),
        dstBuffer->GetStride(), context.pixelsBuffer.context);
    bool decodeRet = decoder->decode(nullptr);
    if (!decodeRet && sampleSize_ != DEFAULT_SAMPLE_SIZE) {
        decodeRet = DoHeifSwDecode(context);
    }
    if (!decodeRet) {
        decoder->getErrMsg(context.hardDecodeError);
    }
    return decodeRet ? SUCCESS : ERR_IMAGE_DATA_UNSUPPORT;
#else
    return ERR_IMAGE_DATA_UNSUPPORT;
#endif
}

bool ExtDecoder::IsHeifToSingleHdrDecode(const DecodeContext& context) const
{
    return codec_->getEncodedFormat() == SkEncodedImageFormat::kHEIF &&
        (context.info.pixelFormat == PixelFormat::RGBA_1010102 ||
         context.info.pixelFormat == PixelFormat::YCBCR_P010 ||
         context.info.pixelFormat == PixelFormat::YCRCB_P010);
}

uint32_t ExtDecoder::AllocHeifSingleHdrBuffer(DecodeContext &context)
{
#ifdef HEIF_HW_DECODE_ENABLE
    uint64_t byteCount = static_cast<uint64_t>(dstInfo_.computeMinByteSize());
    if (context.info.pixelFormat == PixelFormat::YCBCR_P010 || context.info.pixelFormat == PixelFormat::YCRCB_P010) {
        uint32_t allocRet = HeifYUVMemAlloc(context, dstInfo_);
        bool cond = allocRet != SUCCESS;
        CHECK_ERROR_RETURN_RET(cond, allocRet);
    } else {
        if (IsHeifRegionDecode()) {
            UpdateHeifRegionDstInfo(context);
            byteCount = dstInfo_.computeMinByteSize();
            IMAGE_LOGI("Do Heif Single Hdr Region Decode, xy [%{public}d , %{public}d], wh [%{public}d x %{public}d]",
                desiredRegion_.left, desiredRegion_.top, desiredRegion_.width, desiredRegion_.height);
        }
        CHECK_ERROR_RETURN_RET_LOG(SkImageInfo::ByteSizeOverflowed(byteCount), ERR_IMAGE_TOO_LARGE,
            "%{public}s too large byteCount: %{public}llu", __func__, static_cast<unsigned long long>(byteCount));
        bool cond = DmaMemAlloc(context, byteCount, dstInfo_) != SUCCESS;
        CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_DATA_UNSUPPORT);
    }
    return SUCCESS;
#else
    return ERR_IMAGE_DATA_UNSUPPORT;
#endif
}

uint32_t ExtDecoder::DoHeifToSingleHdrDecode(DecodeContext &context)
{
#ifdef HEIF_HW_DECODE_ENABLE
    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    bool cond = decoder == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_DATA_UNSUPPORT, "SingleHdrDecode, HeifDecoder is nullptr");
    uint32_t ret = AllocHeifSingleHdrBuffer(context);
    CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ret, "SingleHdrDecode, alloc dstBuffer failed");
    auto dstBuffer = reinterpret_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
    cond = dstBuffer == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_DATA_UNSUPPORT, "SingleHdrDecode, dstBuffer is nullptr");
    SkHeifColorFormat heifFormat = kHeifColorFormat_RGBA_1010102;
    auto formatSearch = HEIF_FORMAT_MAP.find(context.info.pixelFormat);
    heifFormat = (formatSearch != HEIF_FORMAT_MAP.end()) ? formatSearch->second : kHeifColorFormat_RGBA_1010102;
    decoder->setOutputColor(heifFormat);
    if (IsHeifRegionDecode()) {
        decoder->SetDecodeRegion(heifGridRegionInfo_.colCount, heifGridRegionInfo_.rowCount,
            desiredRegion_.left, desiredRegion_.top, dstBuffer->GetStride());
    }
    decoder->SetSampleFormat(DEFAULT_SAMPLE_SIZE, heifColorSpaceName_, heifIsColorSpaceFromCicp_);
    decoder->setDstBuffer(reinterpret_cast<uint8_t*>(context.pixelsBuffer.buffer),
        dstBuffer->GetStride(), context.pixelsBuffer.context);
    bool decodeRet = decoder->decode(nullptr);
    if (!decodeRet) {
        decoder->getErrMsg(context.hardDecodeError);
    }
    return decodeRet ? SUCCESS : ERR_IMAGE_DATA_UNSUPPORT;
#else
    return ERR_IMAGE_DATA_UNSUPPORT;
#endif
}

ImageHdrType ExtDecoder::CheckHdrType()
{
#if defined(_WIN32) || defined(_APPLE) || defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    return Media::ImageHdrType::SDR;
#else
    if (!CheckCodec()) {
        return Media::ImageHdrType::UNKNOWN;
    }
    SkEncodedImageFormat format = codec_->getEncodedFormat();
    if (format != SkEncodedImageFormat::kJPEG && format != SkEncodedImageFormat::kHEIF) {
        hdrType_ = Media::ImageHdrType::SDR;
        gainMapOffset_ = 0;
        return hdrType_;
    }

// For HEIF, set color space support flag before checking HDR type.
#ifdef HEIF_HW_DECODE_ENABLE
    if (format == SkEncodedImageFormat::kHEIF) {
        auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
        if (decoder) {
            auto cs = GetSrcColorSpace();
            decoder->SetColorSpaceSupportFlag(IsFrameworkSupportedColorSpace(heifColorSpaceName_));
            IMAGE_LOGD("ExtDecoder::CheckHdrTypepreset cs: n=%{public}u cicp=%{public}d sup=%{public}d",
                static_cast<unsigned int>(heifColorSpaceName_),
                heifIsColorSpaceFromCicp_, IsFrameworkSupportedColorSpace(heifColorSpaceName_));
        }
    }
#endif

    hdrType_ = HdrHelper::CheckHdrType(codec_.get(), gainMapOffset_);
    if (hdrType_ <= Media::ImageHdrType::SDR || format != SkEncodedImageFormat::kJPEG) {
        return hdrType_;
    }
    // Verify the legitimacy of the offset.
    if (!HdrHelper::CheckGainmapOffset(hdrType_, stream_, gainMapOffset_)) {
        return Media::ImageHdrType::SDR;
    }
    return hdrType_;
#endif
}

void ExtDecoder::ValidateAndCorrectMetaData(HdrMetadata& metadata)
{
#if !defined(CROSS_PLATFORM)
    HdrHelper::ValidateAndCorrectMetaData(metadata, hdrType_);
#else
    return;
#endif
}

uint32_t ExtDecoder::GetGainMapOffset()
{
#if defined(_WIN32) || defined(_APPLE) || defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    return OFFSET_0;
#else
    if (codec_ == nullptr || codec_->getEncodedFormat() != SkEncodedImageFormat::kJPEG) {
        return 0;
    }
    if (hdrType_ == Media::ImageHdrType::UNKNOWN) {
        hdrType_ = HdrHelper::CheckHdrType(codec_.get(), gainMapOffset_);
    }
    return gainMapOffset_;
#endif
}

HdrMetadata ExtDecoder::GetHdrMetadata(Media::ImageHdrType type)
{
#if defined(_WIN32) || defined(_APPLE) || defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    return {};
#else
    HdrMetadata metadata = {};
    if (type > Media::ImageHdrType::SDR && HdrHelper::GetMetadata(codec_.get(), type, metadata)) {
        return metadata;
    }
    IMAGE_LOGD("get hdr metadata failed, type is %{public}d, flag is %{public}d", type, metadata.extendMetaFlag);
    return {};
#endif
}

bool ExtDecoder::GetHeifFragmentMetadata(Media::Rect &metadata)
{
#ifdef HEIF_HW_DECODE_ENABLE
    bool cond = codec_ == nullptr || codec_->getEncodedFormat() != SkEncodedImageFormat::kHEIF;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Check codec_ failed!");

    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    CHECK_ERROR_RETURN_RET_LOG(decoder == nullptr, false, "Get heif decoder failed.");

    decoder->getFragmentMetadata(metadata);
    return true;
#endif
    return false;
}

bool ExtDecoder::GetHeifMetadataBlob(vector<uint8_t>& metadata, MetadataType type)
{
#ifdef HEIF_HW_DECODE_ENABLE
    if (codec_ == nullptr) {
        IMAGE_LOGE("Check codec_ failed!");
        return false;
    }

    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    if (decoder == nullptr) {
        IMAGE_LOGE("Get heif decoder failed.");
        return false;
    }
    decoder->GetMetadataBlob(metadata, type);
    return true;
#endif
    return false;
}

int32_t ExtDecoder::GetGainmapPixelBytes(PixelFormat format)
{
    CHECK_ERROR_RETURN_RET(IsYuv420Format(format), YUV420_PIXEL_BYTE_SIZE);
    CHECK_ERROR_RETURN_RET(format == PixelFormat::YCBCR_P010 || format == PixelFormat::YCRCB_P010,
        BYTES_PER_YUV_SAMPLE);
    return RGBA8888_PIXEL_BYTE_SIZE;
}

bool ExtDecoder::GetHeifXmpMetadata(std::vector<uint8_t>& xmpData)
{
#ifdef HEIF_HW_DECODE_ENABLE
    if (codec_ == nullptr) {
        IMAGE_LOGE("GetHeifXmpMetadata: codec_ is nullptr");
        return false;
    }
    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    CHECK_ERROR_RETURN_RET_LOG(decoder == nullptr, false, "GetHeifXmpMetadata: heif decoder is nullptr");
    return decoder->GetHeifXmpMetadata(xmpData);
#endif
    return false;
}

bool ExtDecoder::GetHeifAuxiliaryXmpMetadata(Media::AuxiliaryPictureType type, std::vector<uint8_t>& xmpData)
{
#ifdef HEIF_HW_DECODE_ENABLE
    if (codec_ == nullptr) {
        IMAGE_LOGE("GetHeifAuxiliaryXmpMetadata: codec_ is nullptr");
        return false;
    }
    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    CHECK_ERROR_RETURN_RET_LOG(decoder == nullptr, false, "GetHeifAuxiliaryXmpMetadata: heif decoder is nullptr");
    return decoder->GetHeifAuxiliaryXmpMetadata(type, xmpData);
#endif
    return false;
}

bool ExtDecoder::CopyGainmapPlaneRows(const PlaneCopyInfo& src, const PlaneCopyInfo& dst,
    int32_t rowBytes, int32_t rowCount)
{
    bool cond = (src.buffer == nullptr || dst.buffer == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "gainmap plane copy, buffer is nullptr");
    cond = (src.stride <= 0 || dst.stride <= 0 || rowBytes <= 0 || rowCount <= 0);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "gainmap plane copy, invalid param");
    cond = (src.offset < 0 || dst.offset < 0);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "gainmap plane copy, negative offset");
    cond = (rowBytes > src.stride || rowBytes > dst.stride);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "gainmap plane copy, rowBytes exceeds stride");
    for (int32_t row = 0; row < rowCount; row++) {
        uint8_t* srcRow = src.buffer + src.offset + row * src.stride;
        uint8_t* dstRow = dst.buffer + dst.offset + row * dst.stride;
        errno_t err = memcpy_s(dstRow, rowBytes, srcRow, rowBytes);
        CHECK_ERROR_RETURN_RET_LOG(err != EOK, false, "gainmap plane memcpy failed.");
    }
    return true;
}

bool ExtDecoder::PrepareGainmapRegion(const GainmapRegionCropInput& input, GainmapRegionLayout& layout)
{
#ifdef HEIF_HW_DECODE_ENABLE
    layout.rowStride = input.rowStride;
    layout.dstBuffer = input.srcBuffer;
    layout.gainmapWidth = input.gainmapWidth;
    layout.gainmapHeight = input.gainmapHeight;
    layout.pixelFormat = input.pixelFormat;
    bool cond = (layout.gainmapWidth == ZERO || layout.gainmapHeight == ZERO);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "gainmap width or gainmap height is ZERO");
    // tileWidth/tileHeight are divisors of the crop offset below. A malformed HEIF grid can report 0
    // (the grid parser only rejects values greater than INT32_MAX), so validate them before any division.
    cond = (heifGridRegionInfo_.tileWidth <= ZERO || heifGridRegionInfo_.tileHeight <= ZERO);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "gainmap crop tile params invalid");
    layout.widthRatio = info_.width() / static_cast<int32_t>(layout.gainmapWidth);
    layout.heightRatio = info_.height() / static_cast<int32_t>(layout.gainmapHeight);
    cond = (layout.widthRatio == ZERO || layout.heightRatio == ZERO);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "gainmap widthRatio or gainmap heightRatio is ZERO");
    // tileWidth * colCount is an int32 product and can overflow for extreme grid parameters.
    int32_t gridWidth = 0;
    cond = __builtin_mul_overflow(heifGridRegionInfo_.tileWidth, heifGridRegionInfo_.colCount, &gridWidth);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "gainmap region width overflow");
    int32_t gridHeight = 0;
    cond = __builtin_mul_overflow(heifGridRegionInfo_.tileHeight, heifGridRegionInfo_.rowCount, &gridHeight);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "gainmap region height overflow");
    layout.gridWidth = gridWidth;
    layout.gridHeight = gridHeight;
    layout.regionWidth = gridWidth / layout.widthRatio;
    layout.regionHeight = gridHeight / layout.heightRatio;
    return true;
#else
    return false;
#endif
}

bool ExtDecoder::HeifGainMapRegionCrop(DecodeContext &gainmapRegionContext,
    const GainmapRegionCropInput& input)
{
#ifdef HEIF_HW_DECODE_ENABLE
    GainmapRegionLayout layout;
    if (!PrepareGainmapRegion(input, layout)) {
        return false;
    }
    SkImageInfo dstRegionInfo = SkImageInfo::Make(layout.regionWidth, layout.regionHeight,
        dstInfo_.colorType(), dstInfo_.alphaType(), dstInfo_.refColorSpace());
    uint64_t byteCount = static_cast<uint64_t>(dstRegionInfo.computeMinByteSize());
    gainmapRegionContext.info.size.width = layout.regionWidth;
    gainmapRegionContext.info.size.height = layout.regionHeight;
    gainmapRegionContext.info.pixelFormat = layout.pixelFormat;
    bool cond = AllocGainmapBuffer(gainmapRegionContext, dstRegionInfo, byteCount) != SUCCESS;
    CHECK_ERROR_RETURN_RET(cond, false);
    auto* sbBuffer = reinterpret_cast<SurfaceBuffer*>(gainmapRegionContext.pixelsBuffer.context);
    int32_t regionStride = sbBuffer->GetStride();
    auto* dstRegionBuffer = static_cast<uint8_t*>(gainmapRegionContext.pixelsBuffer.buffer);
    cond = (layout.dstBuffer == nullptr || dstRegionBuffer == nullptr || regionStride <= 0);
    if (cond) {
        FreeContextBuffer(gainmapRegionContext.freeFunc, gainmapRegionContext.allocatorType,
            gainmapRegionContext.pixelsBuffer);
        gainmapRegionContext.pixelsBuffer = {};
        gainmapRegionContext.freeFunc = nullptr;
        IMAGE_LOGE("gainmap region crop, buffer is nullptr or stride is invalid");
        return false;
    }
    int32_t pixelBytes = GetGainmapPixelBytes(layout.pixelFormat);
    bool isYuvOrP010 = IsGainmapYuvOrP010Format(layout.pixelFormat);
    GainmapCropParam param = {
        layout.dstBuffer, layout.rowStride, dstRegionBuffer, regionStride, 0, 0, pixelBytes, isYuvOrP010};
    param.left = desiredRegion_.left / heifGridRegionInfo_.tileWidth *
        heifGridRegionInfo_.tileWidth / layout.widthRatio;
    param.top = desiredRegion_.top / heifGridRegionInfo_.tileHeight *
        heifGridRegionInfo_.tileHeight / layout.heightRatio;
    int32_t paddedWidth = 0;
    cond = __builtin_sub_overflow(layout.gridWidth, heifGridRegionInfo_.widthPadding, &paddedWidth);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "gainmap crop width overflow");
    int32_t paddedHeight = 0;
    cond = __builtin_sub_overflow(layout.gridHeight, heifGridRegionInfo_.heightPadding, &paddedHeight);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "gainmap crop height overflow");
    int32_t cropWidth = paddedWidth / layout.widthRatio;
    int32_t cropHeight = paddedHeight / layout.heightRatio;
    return CropHeifGainmapRegionPixels(param, layout.gainmapWidth, layout.gainmapHeight, cropWidth, cropHeight);
#else
    return false;
#endif
}

bool ExtDecoder::CropHeifGainmapRegionPixels(GainmapCropParam& param, uint32_t gainmapWidth,
    uint32_t gainmapHeight, int32_t cropWidth, int32_t cropHeight)
{
    bool cond = (heifGridRegionInfo_.tileWidth <= 0 || heifGridRegionInfo_.tileHeight <= 0);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "crop tile params invalid");
    int32_t srcHeight = static_cast<int32_t>(gainmapHeight);
    cond = (param.top < 0 || param.left < 0 || cropWidth <= 0 || cropHeight <= 0 ||
        param.top > srcHeight - cropHeight ||
        param.left > static_cast<int32_t>(gainmapWidth) - cropWidth);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "gainmap crop region out of source bounds");
    int32_t rowBytes = 0;
    cond = !CropHeifGainmapYPlane(param, cropWidth, cropHeight, rowBytes);
    CHECK_ERROR_RETURN_RET(cond, false);
    if (param.isYuvOrP010) {
        cond = !CropHeifGainmapUVPlane(param, gainmapHeight, cropHeight, cropWidth, rowBytes);
        CHECK_ERROR_RETURN_RET(cond, false);
    }
    return true;
}

bool ExtDecoder::CropHeifGainmapYPlane(const GainmapCropParam& param, int32_t cropWidth,
    int32_t cropHeight, int32_t& outRowBytes)
{
    bool cond = ImageUtils::CheckMulOverflow(cropWidth, param.pixelBytes);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "cropWidth * pixelBytes overflow");
    outRowBytes = cropWidth * param.pixelBytes;
    int32_t rowStrideMulTop;
    cond = __builtin_mul_overflow(param.srcStride, param.top, &rowStrideMulTop);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "rowStride * top overflow");
    int32_t leftMulPixelBytes;
    cond = __builtin_mul_overflow(param.left, param.pixelBytes, &leftMulPixelBytes);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "left * pixelBytes overflow");
    int32_t srcYOffset;
    cond = __builtin_add_overflow(rowStrideMulTop, leftMulPixelBytes, &srcYOffset);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "srcYOffset add overflow");
    PlaneCopyInfo src = {param.srcBuffer, param.srcStride, srcYOffset};
    PlaneCopyInfo dst = {param.dstBuffer, param.dstStride, 0};
    cond = !CopyGainmapPlaneRows(src, dst, outRowBytes, cropHeight);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "gainmap Y plane crop failed");
    return true;
}

bool ExtDecoder::CropHeifGainmapUVPlane(const GainmapCropParam& param, int32_t gainmapHeight,
    int32_t cropHeight, int32_t cropWidth, int32_t rowBytes)
{
    int32_t heightMulStride;
    bool cond = __builtin_mul_overflow(gainmapHeight, param.srcStride, &heightMulStride);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "gainmapHeight * rowStride overflow");
    int32_t topDiv2 = param.top / UV_SUBSAMPLE_VERTICAL;
    int32_t topDiv2MulStride;
    cond = __builtin_mul_overflow(topDiv2, param.srcStride, &topDiv2MulStride);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "(top/2) * rowStride overflow");
    int32_t leftAligned = (param.left / UV_SUBSAMPLE_HORIZONTAL) * UV_SUBSAMPLE_HORIZONTAL;
    int32_t leftMulPixelBytes;
    cond = __builtin_mul_overflow(leftAligned, param.pixelBytes, &leftMulPixelBytes);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "leftAligned * pixelBytes overflow");
    int32_t heightPlusTop;
    cond = __builtin_add_overflow(heightMulStride, topDiv2MulStride, &heightPlusTop);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "uvSrcOffset row add overflow");
    int32_t uvSrcOffset;
    cond = __builtin_add_overflow(heightPlusTop, leftMulPixelBytes, &uvSrcOffset);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "uvSrcOffset add overflow");
    int32_t uvDstOffset;
    cond = __builtin_mul_overflow(cropHeight, param.dstStride, &uvDstOffset);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "cropHeight * regionStride overflow");
    int32_t cropWidthPlusOne;
    cond = __builtin_add_overflow(cropWidth, 1, &cropWidthPlusOne);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "cropWidth + 1 overflow");
    int32_t uvWidth = (cropWidthPlusOne / UV_SUBSAMPLE_HORIZONTAL) * UV_SUBSAMPLE_HORIZONTAL;
    // Check the overflow before multiplying, otherwise the overflow has already happened when the check runs.
    cond = ImageUtils::CheckMulOverflow(uvWidth, param.pixelBytes);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "uvRowBytes overflow");
    int32_t uvRowBytes = uvWidth * param.pixelBytes;
    PlaneCopyInfo src = {param.srcBuffer, param.srcStride, uvSrcOffset};
    PlaneCopyInfo dst = {param.dstBuffer, param.dstStride, uvDstOffset};
    cond = !CopyGainmapPlaneRows(src, dst, uvRowBytes, cropHeight / UV_SUBSAMPLE_VERTICAL);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "gainmap UV plane crop failed");
    return true;
}

int32_t ExtDecoder::PixelFormatToHeifColorFormat(PixelFormat format)
{
    if (IsYuv420Format(format)) {
        return (format == PixelFormat::NV12) ? kHeifColorFormat_NV12 : kHeifColorFormat_NV21;
    }
    CHECK_ERROR_RETURN_RET(format == PixelFormat::YCBCR_P010, kHeifColorFormat_P010_NV12);
    CHECK_ERROR_RETURN_RET(format == PixelFormat::YCRCB_P010, kHeifColorFormat_P010_NV21);
    return kHeifColorFormat_RGBA_8888;
}

bool ExtDecoder::IsGainmapYuvOrP010Format(PixelFormat format)
{
    return IsYuv420Format(format) || format == PixelFormat::YCBCR_P010 || format == PixelFormat::YCRCB_P010;
}

uint32_t ExtDecoder::AllocGainmapBuffer(DecodeContext& context, SkImageInfo& dstInfo, uint64_t byteCount)
{
#ifdef HEIF_HW_DECODE_ENABLE
    if (IsGainmapYuvOrP010Format(context.info.pixelFormat)) {
        uint32_t allocRet = DmaMemAlloc(context, byteCount, dstInfo);
        CHECK_ERROR_RETURN_RET(allocRet != SUCCESS, allocRet);
        return UpdateHeifYuvDataInfo(context, dstInfo, 0, 0);
    }
    return DmaMemAlloc(context, byteCount, dstInfo);
#else
    return ERR_IMAGE_DATA_UNSUPPORT;
#endif
}

bool ExtDecoder::DecodeHeifGainMap(DecodeContext& context)
{
#ifdef HEIF_HW_DECODE_ENABLE
    bool cond = codec_ == nullptr || codec_->getEncodedFormat() != SkEncodedImageFormat::kHEIF;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "decode heif gainmap, codec error");
    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    cond = decoder == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "decode heif gainmap, decoder error");
    HeifFrameInfo gainmapInfo;
    decoder->getGainmapInfo(&gainmapInfo);
    uint32_t width = gainmapInfo.mWidth;
    uint32_t height = gainmapInfo.mHeight;
    cond = width > INT_MAX || height > INT_MAX;
    CHECK_INFO_RETURN_RET_LOG(cond, false, "DecodeHeifGainmap size exceeds the maximum value");
    uint32_t dstGainmapWidth = width / sampleSize_;
    uint32_t dstGainmapHeight = height / sampleSize_;
    IMAGE_LOGD("DecodeHeifGainmap size:%{public}d-%{public}d, dst:%{public}d-%{public}d",
        width, height, dstGainmapWidth, dstGainmapHeight);
    SkImageInfo dstInfo = SkImageInfo::Make(static_cast<int>(dstGainmapWidth), static_cast<int>(dstGainmapHeight),
        dstInfo_.colorType(), dstInfo_.alphaType(), dstInfo_.refColorSpace());
    uint64_t byteCount = static_cast<uint64_t>(dstInfo.computeMinByteSize());
    context.info.size.width = static_cast<int32_t>(dstGainmapWidth);
    context.info.size.height = static_cast<int32_t>(dstGainmapHeight);
    cond = AllocGainmapBuffer(context, dstInfo, byteCount) != SUCCESS;
    CHECK_ERROR_RETURN_RET(cond, false);
    if (IsGainmapYuvOrP010Format(context.info.pixelFormat)) {
        decoder->setOutputColor(static_cast<SkHeifColorFormat>(
            PixelFormatToHeifColorFormat(context.info.pixelFormat)));
    }
    auto* dstBuffer = static_cast<uint8_t*>(context.pixelsBuffer.buffer);
    auto* sbBuffer = reinterpret_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
    int32_t rowStride = sbBuffer->GetStride();
    if (rowStride <= 0) {
        FreeContextBuffer(context.freeFunc, context.allocatorType, context.pixelsBuffer);
        return false;
    }
    decoder->setGainmapDstBuffer(dstBuffer, static_cast<size_t>(rowStride), context.pixelsBuffer.context);
    if (!decoder->decodeGainmap()) {
        decoder->ClearGainmapDstBuffer();
        FreeContextBuffer(context.freeFunc, context.allocatorType, context.pixelsBuffer);
        return false;
    }
    // decodeGainmap no longer needs the destination; drop the decoder's observation pointers
    // before the buffer can be released by the region path or the caller.
    decoder->ClearGainmapDstBuffer();
    if (IsHeifRegionDecode()) {
        DecodeContext gainmapRegionContext;
        GainmapRegionCropInput cropInput = {rowStride, dstBuffer, width, height,
            context.info.pixelFormat};
        if (HeifGainMapRegionCrop(gainmapRegionContext, cropInput)) {
            // The full-size gainmap buffer was referenced above; release it before the region
            // context overwrites the only field that owns that reference.
            FreeContextBuffer(context.freeFunc, context.allocatorType, context.pixelsBuffer);
            context = gainmapRegionContext;
        } else {
            FreeContextBuffer(context.freeFunc, context.allocatorType, context.pixelsBuffer);
            FreeContextBuffer(gainmapRegionContext.freeFunc, gainmapRegionContext.allocatorType,
                gainmapRegionContext.pixelsBuffer);
            IMAGE_LOGE("Heif gainmap region decode failed.");
            return false;
        }
    }
    return true;
#endif
    return false;
}

bool ExtDecoder::GetHeifHdrColorSpace(ColorManager::ColorSpaceName& gainmap, ColorManager::ColorSpaceName& hdr)
{
#ifdef HEIF_HW_DECODE_ENABLE
    bool cond = codec_ == nullptr || codec_->getEncodedFormat() != SkEncodedImageFormat::kHEIF;
    CHECK_ERROR_RETURN_RET(cond, false);
    auto decoder = reinterpret_cast<HeifDecoder*>(codec_->getHeifContext());
    cond = decoder == nullptr;
    CHECK_ERROR_RETURN_RET(cond, false);
    HeifFrameInfo gainmapInfo;
    decoder->getGainmapInfo(&gainmapInfo);
    if (gainmapInfo.hasNclxColor) {
        gainmap = ColorUtils::CicpToColorSpace(gainmapInfo.nclxColor.colorPrimaries,
            gainmapInfo.nclxColor.transferCharacteristics, gainmapInfo.nclxColor.matrixCoefficients,
            gainmapInfo.nclxColor.fullRangeFlag);
    }
    HeifFrameInfo tmapInfo;
    decoder->getTmapInfo(&tmapInfo);
    if (tmapInfo.hasNclxColor) {
        hdr = ColorUtils::CicpToColorSpace(tmapInfo.nclxColor.colorPrimaries,
            tmapInfo.nclxColor.transferCharacteristics, tmapInfo.nclxColor.matrixCoefficients,
            tmapInfo.nclxColor.fullRangeFlag);
    }
    return true;
#endif
    return false;
}

uint32_t ExtDecoder::GetHeifParseErr()
{
    return heifParseErr_;
}

void ExtDecoder::SetHeifDecodeError(OHOS::ImagePlugin::DecodeContext &context)
{
#ifdef HEIF_HW_DECODE_ENABLE
    CHECK_ERROR_RETURN(codec_ == nullptr || codec_->getEncodedFormat() != SkEncodedImageFormat::kHEIF);
    auto decoder = reinterpret_cast<HeifDecoder*>(codec_->getHeifContext());
    CHECK_ERROR_RETURN(decoder == nullptr);
    decoder->getErrMsg(context.hardDecodeError);
#endif
}

void ExtDecoder::SetHeifParseError()
{
    if (stream_ == nullptr) {
        return;
    }
    uint32_t originOffset = stream_->Tell();
    stream_->Seek(0);

    uint32_t readSize = 0;
    HeifFormatAgent agent;
    uint32_t headerSize = agent.GetHeaderSize();
    uint8_t headerBuf[headerSize];
    bool readRet = stream_->Peek(headerSize, headerBuf, headerSize, readSize);
    if (!readRet || readSize != headerSize) {
        stream_->Seek(originOffset);
        return;
    }

    if (!agent.CheckFormat(headerBuf, headerSize)) {
        stream_->Seek(originOffset);
        return;
    }

    size_t fileLength = stream_->GetStreamSize();
    // fileLength is size_t, so the old "<= 0" check was always false. Cap the read to the same limit used by
    // the frame cache (MALLOC_LIMIT) to avoid an unbounded malloc+read on malformed or huge files.
    if (fileLength == 0 || fileLength > MALLOC_LIMIT) {
        IMAGE_LOGW("%{public}s invalid file length:%{public}zu", __func__, fileLength);
        stream_->Seek(originOffset);
        return;
    }
    uint8_t *fileMem = reinterpret_cast<uint8_t*>(malloc(fileLength));
    if (fileMem == nullptr) {
        stream_->Seek(originOffset);
        return;
    }
    readRet = stream_->Read(fileLength, fileMem, fileLength, readSize);
    if (!readRet || readSize != fileLength) {
        stream_->Seek(originOffset);
        free(fileMem);
        return;
    }

    std::shared_ptr<HeifParser> parser;
    heif_error parseRet = HeifParser::MakeFromMemory(fileMem, fileLength, false, &parser);
    if (parseRet != heif_error_ok) {
        heifParseErr_ = static_cast<uint32_t>(parseRet);
    }

    stream_->Seek(originOffset);
    free(fileMem);
}

bool ExtDecoder::IsHeifWithoutAlpha()
{
#ifdef HEIF_HW_DECODE_ENABLE
    if (!CheckCodec()) {
        IMAGE_LOGE("IsHeifWithoutAlpha CheckCodec failed");
        return false;
    }

    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    bool cond = decoder == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Decode Heifdecoder is nullptr");

    return !decoder->IsHeifHasAlphaImage();
#endif
    return false;
}

bool ExtDecoder::CheckAuxiliaryMap(AuxiliaryPictureType type)
{
#ifdef HEIF_HW_DECODE_ENABLE
    bool cond = codec_ == nullptr || codec_->getEncodedFormat() != SkEncodedImageFormat::kHEIF;
    CHECK_ERROR_RETURN_RET_LOG(cond, false,
        "Check heif auxiliaryMap failed! Invalid parameter, type %{public}d.", type);

    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    CHECK_ERROR_RETURN_RET_LOG(decoder == nullptr, false, "Get heif context failed, type %{public}d.", type);

    if (!decoder->CheckAuxiliaryMap(type)) {
        IMAGE_LOGE("Get heif auxiliary type %{public}d, decoder error", type);
        return false;
    }
    return true;
#endif
    return false;
}

bool ExtDecoder::DecodeHeifAuxiliaryMap(DecodeContext& context, AuxiliaryPictureType type)
{
#ifdef HEIF_HW_DECODE_ENABLE
    bool cond = codec_ == nullptr || codec_->getEncodedFormat() != SkEncodedImageFormat::kHEIF;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "decode heif auxiliaryMap type %{public}d, codec error", type);

    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    cond = decoder == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "decode heif auxiliaryMap %{public}d, decoder error", type);
    cond = !decoder->setAuxiliaryMap(type);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "set auxiliary map type failed, type is %{public}d", type);
    HeifFrameInfo auxiliaryMapInfo;
    decoder->getAuxiliaryMapInfo(&auxiliaryMapInfo);
    uint32_t width = auxiliaryMapInfo.mWidth;
    uint32_t height = auxiliaryMapInfo.mHeight;
    cond = width > INT_MAX || height > INT_MAX;
    CHECK_INFO_RETURN_RET_LOG(cond, false, "DecodeHeifAuxiliaryMap size exceeds the maximum value");
    IMAGE_LOGD("DecodeHeifAuxiliaryMap size:%{public}d-%{public}d", width, height);
    SkImageInfo dstInfo = SkImageInfo::Make(static_cast<int>(width), static_cast<int>(height), dstInfo_.colorType(),
        dstInfo_.alphaType(), dstInfo_.refColorSpace());
    size_t tempByteCount = dstInfo.computeMinByteSize();
    if (SkImageInfo::ByteSizeOverflowed(tempByteCount)) {
        IMAGE_LOGE("Image too large, dstInfo_height: %{public}d, dstInfo_width: %{public}d",
            dstInfo.height(), dstInfo.width());
        return false;
    }
    uint64_t byteCount = tempByteCount;
    context.info.size.width = static_cast<int32_t>(width);
    context.info.size.height = static_cast<int32_t>(height);
    cond = DmaMemAlloc(context, byteCount, dstInfo) != SUCCESS;
    CHECK_INFO_RETURN_RET_LOG(cond, false, "DmaMemAlloc execution failed.");
    auto* dstBuffer = static_cast<uint8_t*>(context.pixelsBuffer.buffer);
    auto* sbBuffer = reinterpret_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
    int32_t rowStride = sbBuffer->GetStride();
    if (rowStride <= 0) {
        return false;
    }
    decoder->setAuxiliaryDstBuffer(dstBuffer, context.pixelsBuffer.bufferSize,
        static_cast<size_t>(rowStride), context.pixelsBuffer.context);
    }
    cond = !decoder->decodeAuxiliaryMap();
    CHECK_ERROR_RETURN_RET_LOG(cond, false,
        "Decoded auxiliary map type is not supported, or decoded failed. Type: %{public}d", type);
    context.outInfo.size.width = static_cast<int32_t>(width);
    context.outInfo.size.height = static_cast<int32_t>(height);
    return true;
#endif
    return false;
}

bool ExtDecoder::IsHeifsDecode(DecodeContext& context)
{
#ifdef HEIF_HW_DECODE_ENABLE
    bool cond = codec_ == nullptr || codec_->getEncodedFormat() != SkEncodedImageFormat::kHEIF;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "IsHeifsDecode falied, codec error.");
    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    CHECK_ERROR_RETURN_RET_LOG(decoder == nullptr, false, "IsHeifsDecode failed, heif context error.");
    uint32_t frameCount = 0;
    cond = decoder->GetHeifsFrameCount(frameCount) && (context.index < frameCount);
    CHECK_ERROR_RETURN_RET_LOG(!cond, false, "IsHeifsDecode failed, frame count error.");
    return decoder->IsHeifsImage() && (context.isAnimationDecode || decoder->IsWithoutPrimaryImageHeifs());
#endif
    return false;
}

uint32_t ExtDecoder::DoHeifsDecode(DecodeContext &context)
{
#ifdef HEIF_HW_DECODE_ENABLE
    auto decoder = reinterpret_cast<HeifDecoderImpl*>(codec_->getHeifContext());
    CHECK_ERROR_RETURN_RET_LOG(decoder == nullptr, ERR_IMAGE_DATA_UNSUPPORT, "Decode HeifDecoder is nullptr");
    uint64_t byteCount = 0;
    uint64_t rowStride = 0;
    UpdateDstInfoAndOutInfo(context);
    rowStride = dstInfo_.minRowBytes64();
    byteCount = dstInfo_.computeMinByteSize();
    uint64_t byteCountPrimaryImage = info_.computeMinByteSize();
    GridInfo gridInfo = decoder->GetGridInfo();
    if (IsYuv420Format(context.info.pixelFormat)) {
        rowStride = static_cast<uint32_t>(dstInfo_.width());
        byteCount = JpegDecoderYuv::GetYuvOutSize(dstInfo_.width(), dstInfo_.height());
        byteCountPrimaryImage = JpegDecoderYuv::GetYuvOutSize(info_.width(), info_.height());
    }
    CHECK_ERROR_RETURN_RET_LOG(SkImageInfo::ByteSizeOverflowed(byteCount), ERR_IMAGE_TOO_LARGE,
        "%{public}s too large byteCount: %{public}llu", __func__, static_cast<unsigned long long>(byteCount));
    CHECK_ERROR_RETURN_RET(!SetOutPutFormat(context.info.pixelFormat, decoder), ERR_IMAGE_DATA_UNSUPPORT);
    auto cond = context.allocatorType == Media::AllocatorType::SHARE_MEM_ALLOC ||
                context.allocatorType == Media::AllocatorType::DMA_ALLOC;
    CHECK_ERROR_RETURN_RET_LOG(!cond, ERR_IMAGE_MALLOC_ABNORMAL,
        "%{public}s invalid allocatorType: %{public}d", __func__, static_cast<uint32_t>(context.allocatorType));
    uint32_t res = ERR_IMAGE_MALLOC_ABNORMAL;
    if (context.allocatorType == Media::AllocatorType::DMA_ALLOC) {
        res = DmaMemAlloc(context, byteCount, dstInfo_);
        auto dstBuffer = reinterpret_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
        rowStride = static_cast<uint64_t>(dstBuffer->GetStride());
    } else {
        IMAGE_LOGE("DoHeifsDecode need DMA_ALLOC.");
        res = ERR_IMAGE_DATA_UNSUPPORT;
    }
    CHECK_ERROR_RETURN_RET(res != SUCCESS, res);
    decoder->setDstBuffer(reinterpret_cast<uint8_t *>(context.pixelsBuffer.buffer), rowStride, nullptr);
    decoder->SetDstBufferSize(byteCount);
    decoder->SetDstPrimaryImageBufferSize(byteCountPrimaryImage);
    decoder->SetDstImageInfo(dstInfo_.width(), dstInfo_.height());
    bool decodeRet = decoder->SwDecode(false, context.index, context.isAnimationDecode);
    if (!decodeRet) {
        decoder->getErrMsg(context.hardDecodeError);
    } else if (IsYuv420Format(context.info.pixelFormat)) {
        return UpdateHeifYuvDataInfo(context, dstInfo_, 0, 0);
    }
    return decodeRet ? SUCCESS : ERR_IMAGE_DATA_UNSUPPORT;
#else
    return ERR_IMAGE_DATA_UNSUPPORT;
#endif
}

OHOS::Media::Size ExtDecoder::GetAnimationImageSize()
{
    return animationSize_;
}

uint32_t ExtDecoder::AvifDecode(uint32_t index, DecodeContext &context, uint64_t rowStride, uint64_t byteCount)
{
#ifndef CROSS_PLATFORM
    CHECK_ERROR_RETURN_RET_LOG(codec_ == nullptr, ERR_IMAGE_DATA_UNSUPPORT, "AssignAVIFDecode falied, codec error.");
    auto decoder = reinterpret_cast<AvifDecoderImpl*>(codec_->getHeifContext());
    CHECK_ERROR_RETURN_RET_LOG(decoder == nullptr, ERR_IMAGE_DATA_UNSUPPORT, "Avif Decoder is nullptr.");
    UpdateDstInfoAndOutInfo(context);
    CHECK_ERROR_RETURN_RET_LOG(SkImageInfo::ByteSizeOverflowed(byteCount), ERR_IMAGE_TOO_LARGE,
        "%{public}s too large byteCount: %{public}llu", __func__, static_cast<unsigned long long>(byteCount));
    uint32_t errorCode = decoder->IsSupportedPixelFormat(context.isAnimationDecode, context.info.pixelFormat);
    CHECK_ERROR_RETURN_RET(errorCode != SUCCESS, errorCode);
    decoder->setDstBuffer(reinterpret_cast<uint8_t *>(context.pixelsBuffer.buffer), rowStride, nullptr);
    decoder->SetAllocatorType(context.allocatorType);
    decoder->SetDesiredPixelFormat(context.info.pixelFormat);
    if (context.allocatorType == Media::AllocatorType::DMA_ALLOC) {
        SurfaceBuffer* surfaceBuffer = static_cast<SurfaceBuffer*>(context.pixelsBuffer.context);
        CHECK_ERROR_RETURN_RET_LOG(surfaceBuffer == nullptr, ERR_IMAGE_DATA_UNSUPPORT, "Buffer is nullptr.");
        decoder->SetBufferSize(surfaceBuffer->GetSize());
    } else {
        decoder->SetBufferSize(context.pixelsBuffer.bufferSize);
    }
    bool decodeRet = false;
    if (decoder->IsAvisImage() && context.isAnimationDecode) {
        decodeRet = decoder->decodeSequence(context.index);
    } else {
        decodeRet = decoder->decode();
    }
#ifdef IMAGE_COLORSPACE_FLAG
    if (decodeRet) {
        if (ApplyFastGamutConversion(context) == SUCCESS) {
            ImageUtils::FlushContextSurfaceBuffer(context);
        } else {
            uint32_t csRet = ApplyDesiredColorSpaceIfNeeded(context);
            CHECK_ERROR_RETURN_RET(csRet != SUCCESS, csRet);
        }
    }
#endif
    return decodeRet ? SUCCESS : ERR_IMAGE_DECODE_FAILED;
#else
    return ERR_IMAGE_DECODE_FAILED;
#endif
}
} // namespace ImagePlugin
} // namespace OHOS
