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

#include <mutex>

#include "ext_encoder.h"
#include <algorithm>
#include <map>

#ifdef USE_M133_SKIA
#include "include/encode/SkJpegEncoder.h"
#include "include/encode/SkPngEncoder.h"
#include "include/encode/SkWebpEncoder.h"
#include "src/encode/SkImageEncoderFns.h"
#else
#include "include/core/SkImageEncoder.h"
#include "src/images/SkImageEncoderFns.h"
#endif
#include "include/core/SkBitmap.h"
#include "include/core/SkCanvas.h"
#include "include/core/SkImage.h"
#include "pixel_yuv.h"
#include "pixel_yuv_ext.h"
#include "pixel_yuv_utils.h"
#ifdef IMAGE_COLORSPACE_FLAG
#include "color_space.h"
#endif
#if !defined(CROSS_PLATFORM)
#include "astc_codec.h"
#endif

#include "auxiliary_picture.h"
#include "ext_pixel_convert.h"
#include "ext_wstream.h"
#include "image_data_statistics.h"
#include "image_dfx.h"
#include "image_format_convert.h"
#include "image_func_timer.h"
#include "image_fwk_ext_manager.h"
#include "image_data_writer.h"
#include "hispeed_image_manager.h"
#include "image_log.h"
#include "image_system_properties.h"
#include "image_trace.h"
#include "image_type_converter.h"
#include "image_utils.h"
#include "jpeg_mpf_parser.h"
#include "media_errors.h"
#include "metadata_accessor.h"
#include "metadata_accessor_factory.h"
#include "pixel_convert_adapter.h"
#include "string_ex.h"
#include "xmp_metadata.h"
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
#include "surface_buffer.h"
#include "v1_0/buffer_handle_meta_key_type.h"
#include "v1_0/cm_color_space.h"
#include "v1_0/hdr_static_metadata.h"
#include "v2_1/cm_color_space.h"
#include "vpe_utils.h"
#include "hdr_helper.h"
#include "metadata_helper.h"
#include "metadata_convertor.h"
#endif
#include "color_utils.h"
#include "tiff_parser.h"
#include "image_mime_type.h"
#include "securec.h"
#include "buffer_packer_stream.h"
#include "file_packer_stream.h"
#include "memory_manager.h"
#ifdef HEIF_HW_ENCODE_ENABLE
#include "v2_1/icodec_image.h"
#include "iremote_object.h"
#include "iproxy_broker.h"
#include "codec_omx_ext.h"
#endif

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_PLUGIN

#undef LOG_TAG
#define LOG_TAG "ExtEncoder"

namespace OHOS {
namespace ImagePlugin {
using namespace Media;
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
using namespace HDI::Display::Graphic::Common::V1_0;
using CM_ColorSpaceType_V2_1 = OHOS::HDI::Display::Graphic::Common::V2_1::CM_ColorSpaceType;
const std::map<PixelFormat, GraphicPixelFormat> SURFACE_FORMAT_MAP = {
    { PixelFormat::RGBA_8888, GRAPHIC_PIXEL_FMT_RGBA_8888 },
    { PixelFormat::NV21, GRAPHIC_PIXEL_FMT_YCRCB_420_SP },
    { PixelFormat::NV12, GRAPHIC_PIXEL_FMT_YCBCR_420_SP },
};

#ifdef IMAGE_COLORSPACE_FLAG
    static const std::map<CM_ColorSpaceType, ColorManager::ColorSpaceName> CM_COLORSPACE_NAME_MAP = {
        { CM_COLORSPACE_NONE, ColorManager::NONE },
        { CM_BT601_EBU_FULL, ColorManager::BT601_EBU },
        { CM_BT601_SMPTE_C_FULL, ColorManager::BT601_SMPTE_C },
        { CM_BT709_FULL, ColorManager::BT709 },
        { CM_BT2020_HLG_FULL, ColorManager::BT2020_HLG },
        { CM_BT2020_PQ_FULL, ColorManager::BT2020_PQ },
        { CM_BT601_EBU_LIMIT, ColorManager::BT601_EBU_LIMIT },
        { CM_BT601_SMPTE_C_LIMIT, ColorManager::BT601_SMPTE_C_LIMIT },
        { CM_BT709_LIMIT, ColorManager::BT709_LIMIT },
        { CM_BT2020_HLG_LIMIT, ColorManager::BT2020_HLG_LIMIT },
        { CM_BT2020_PQ_LIMIT, ColorManager::BT2020_PQ_LIMIT },
        { CM_SRGB_FULL, ColorManager::SRGB },
        { CM_P3_FULL, ColorManager::DISPLAY_P3 },
        { CM_P3_HLG_FULL, ColorManager::P3_HLG },
        { CM_P3_PQ_FULL, ColorManager::P3_PQ },
        { CM_ADOBERGB_FULL, ColorManager::ADOBE_RGB },
        { CM_SRGB_LIMIT, ColorManager::SRGB_LIMIT },
        { CM_P3_LIMIT, ColorManager::DISPLAY_P3_LIMIT },
        { CM_P3_HLG_LIMIT, ColorManager::P3_HLG_LIMIT },
        { CM_P3_PQ_LIMIT, ColorManager::P3_PQ_LIMIT },
        { CM_ADOBERGB_LIMIT, ColorManager::ADOBE_RGB_LIMIT },
        { CM_LINEAR_SRGB, ColorManager::LINEAR_SRGB },
        { CM_LINEAR_BT709, ColorManager::LINEAR_BT709 },
        { CM_LINEAR_P3, ColorManager::LINEAR_P3 },
        { CM_LINEAR_BT2020, ColorManager::LINEAR_BT2020 },
        { CM_DISPLAY_SRGB, ColorManager::DISPLAY_SRGB },
        { CM_DISPLAY_P3_SRGB, ColorManager::DISPLAY_P3_SRGB },
        { CM_DISPLAY_P3_HLG, ColorManager::DISPLAY_P3_HLG },
        { CM_DISPLAY_P3_PQ, ColorManager::DISPLAY_P3_PQ },
        { CM_DISPLAY_BT2020_SRGB, ColorManager::DISPLAY_BT2020_SRGB },
        { CM_DISPLAY_BT2020_HLG, ColorManager::DISPLAY_BT2020_HLG },
        { CM_DISPLAY_BT2020_PQ, ColorManager::DISPLAY_BT2020_PQ },
    };

#endif

#endif

namespace {
    const static size_t DEFAULT_OUTPUT_SIZE = 80 * 1024 * 1024; // 80M
    const static uint16_t STATIC_METADATA_COLOR_SCALE = 50000;
    const static uint16_t STATIC_METADATA_LUM_SCALE = 10000;
    const static uint8_t INDEX_ZERO = 0;
    const static uint8_t INDEX_ONE = 1;
    const static uint8_t INDEX_TWO = 2;
    const static int32_t INVALID_FD = -1;
    constexpr uint32_t DEFAULT_DENOMINATOR = 1000000;
    constexpr uint8_t GAINMAP_CHANNEL_MULTI = 3;
    constexpr uint8_t GAINMAP_CHANNEL_SINGLE = 1;
    constexpr uint8_t EXIF_PRE_SIZE = 6;
    constexpr uint32_t JPEG_MARKER_TAG_SIZE = 2;
    constexpr uint32_t BLOB_METADATA_TAG_LENGTH = 8;
    constexpr uint32_t DEPTH_MAP_BYTES = sizeof(float); // float16
    constexpr uint32_t LINEAR_MAP_BYTES = sizeof(short) * 3 / 2; // 16bit yuv420
    constexpr uint32_t PLACE_HOLDER_LENGTH = 1;
    constexpr uint32_t LOW_QUALITY_BOUNDARY = 50;
    constexpr uint32_t RGBA8888_PIXEL_BYTES = 4;
    static constexpr uint32_t TRANSFUNC_OFFSET = 8;
    static constexpr uint32_t MATRIX_OFFSET = 8;
    static constexpr uint32_t RANGE_OFFSET = 8;
    constexpr uint32_t HIGHEST_QUALITY = 100;
    constexpr uint32_t DEFAULT_QUALITY = 75;

    // exif/0/0
    constexpr uint8_t EXIF_PRE_TAG[EXIF_PRE_SIZE] = {
        0x45, 0x78, 0x69, 0x66, 0x00, 0x00
    };
}

struct HeifEncodeItemInfo {
    uint32_t itemId = 0;
    std::string itemName = "";
    std::string itemType = "";
};

static const std::map<AuxiliaryPictureType, HeifEncodeItemInfo> HEIF_AUX_PIC_INFO_MAPPING = {
#if !defined(CROSS_PLATFORM)
    { AuxiliaryPictureType::GAINMAP,
        { GAINMAP_IMAGE_ITEM_ID, GAINMAP_IMAGE_ITEM_NAME, HEIF_AUXTTYPE_ID_GAINMAP } },
    { AuxiliaryPictureType::DEPTH_MAP,
        { DEPTH_MAP_ITEM_ID, DEPTH_MAP_ITEM_NAME, HEIF_AUXTTYPE_ID_DEPTH_MAP } },
    { AuxiliaryPictureType::UNREFOCUS_MAP,
        { UNREFOCUS_MAP_ITEM_ID, UNREFOCUS_MAP_ITEM_NAME, HEIF_AUXTTYPE_ID_UNREFOCUS_MAP } },
    { AuxiliaryPictureType::LINEAR_MAP,
        { LINEAR_MAP_ITEM_ID, LINEAR_MAP_ITEM_NAME, HEIF_AUXTTYPE_ID_LINEAR_MAP } },
    { AuxiliaryPictureType::FRAGMENT_MAP,
        { FRAGMENT_MAP_ITEM_ID, FRAGMENT_MAP_ITEM_NAME, HEIF_AUXTTYPE_ID_FRAGMENT_MAP } },
    { AuxiliaryPictureType::SNAP_MAP,
        { SNAP_MAP_ITEM_ID, SNAP_MAP_ITEM_NAME, HEIF_AUXTTYPE_ID_SNAP_MAP } },
    { AuxiliaryPictureType::SNAP_GAINMAP,
        { SNAP_GAINMAP_ITEM_ID, SNAP_GAINMAP_ITEM_NAME, HEIF_AUXTTYPE_ID_SNAP_GAINMAP } },
    { AuxiliaryPictureType::PAN_MAP,
        { PAN_MAP_ITEM_ID, PAN_MAP_ITEM_NAME, HEIF_AUXTTYPE_ID_PAN_MAP } },
    { AuxiliaryPictureType::PAN_GAINMAP,
        { PAN_GAINMAP_ITEM_ID, PAN_GAINMAP_ITEM_NAME, HEIF_AUXTTYPE_ID_PAN_GAINMAP } },
    { AuxiliaryPictureType::LHDR_GAINMAP,
        { LHDR_GAINMAP_ITEM_ID, LHDR_GAINMAP_ITEM_NAME, HEIF_AUXTTYPE_ID_LHDR_GAINMAP } },
    { AuxiliaryPictureType::DEPTH_IMAGE,
        { DEPTH_IMAGE_ITEM_ID, DEPTH_IMAGE_ITEM_NAME, HEIF_AUXTTYPE_ID_DEPTH_IMAGE } },
    { AuxiliaryPictureType::LINEAR_IMAGE,
        { LINEAR_IMAGE_ITEM_ID, LINEAR_IMAGE_ITEM_NAME, HEIF_AUXTTYPE_ID_LINEAR_IMAGE } },
#endif
};

static const std::map<std::string, SkEncodedImageFormat> FORMAT_NAME = {
    {IMAGE_BMP_FORMAT, SkEncodedImageFormat::kBMP},
    {IMAGE_GIF_FORMAT, SkEncodedImageFormat::kGIF},
    {IMAGE_ICO_FORMAT, SkEncodedImageFormat::kICO},
    {IMAGE_JPEG_FORMAT, SkEncodedImageFormat::kJPEG},
    {IMAGE_PNG_FORMAT, SkEncodedImageFormat::kPNG},
    {IMAGE_WBMP_FORMAT, SkEncodedImageFormat::kWBMP},
    {IMAGE_WEBP_FORMAT, SkEncodedImageFormat::kWEBP},
    {IMAGE_HEIF_FORMAT, SkEncodedImageFormat::kHEIF},
    {IMAGE_HEIC_FORMAT, SkEncodedImageFormat::kHEIF},
};

static const std::map<AuxiliaryPictureType, std::string> DEFAULT_AUXILIARY_TAG_MAP = {
    {AuxiliaryPictureType::GAINMAP, AUXILIARY_TAG_GAINMAP},
    {AuxiliaryPictureType::DEPTH_MAP, AUXILIARY_TAG_DEPTH_MAP_BACK},
    {AuxiliaryPictureType::UNREFOCUS_MAP, AUXILIARY_TAG_UNREFOCUS_MAP},
    {AuxiliaryPictureType::LINEAR_MAP, AUXILIARY_TAG_LINEAR_MAP},
    {AuxiliaryPictureType::FRAGMENT_MAP, AUXILIARY_TAG_FRAGMENT_MAP},
    {AuxiliaryPictureType::SNAP_MAP, AUXILIARY_TAG_SNAP_MAP},
    {AuxiliaryPictureType::SNAP_GAINMAP, AUXILIARY_TAG_SNAP_GAINMAP},
    {AuxiliaryPictureType::PAN_MAP, AUXILIARY_TAG_PAN_MAP},
    {AuxiliaryPictureType::PAN_GAINMAP, AUXILIARY_TAG_PAN_GAINMAP},
    {AuxiliaryPictureType::THUMBNAIL, AUXILIARY_TAG_THUMBNAIL},
    {AuxiliaryPictureType::LHDR_GAINMAP, AUXILIARY_TAG_LHDR_GAINMAP},
    {AuxiliaryPictureType::DEPTH_IMAGE, AUXILIARY_TAG_DEPTH_IMAGE},
    {AuxiliaryPictureType::LINEAR_IMAGE, AUXILIARY_TAG_LINEAR_IMAGE},
};

static const uint8_t NUM_2 = 2;
static const uint8_t NUM_3 = 3;
static const uint8_t NUM_4 = 4;
static const uint8_t RGBA_BIT_DEPTH = 4;

static const int32_t PLANE_Y = 0;
static const int32_t PLANE_U = 1;
static const int32_t PLANE_V = 2;

static constexpr int32_t MAX_IMAGE_SIZE = 32768;
static constexpr int32_t MIN_IMAGE_SIZE = 128;
static constexpr int32_t MIN_RGBA_IMAGE_SIZE = 1024;
static constexpr uint32_t EXIF_MAX_SIZE = 64 * 1024; // 64K

#ifdef HEIF_HW_ENCODE_ENABLE
using namespace OHOS::HDI::Codec::Image::V2_1;
static std::mutex g_codecMtx;
static sptr<ICodecImage> g_codecMgr;
class CodecHeifDeathRecipient : public IRemoteObject::DeathRecipient {
public:
    void OnRemoteDied(const wptr<OHOS::IRemoteObject>& object) override
    {
        IMAGE_LOGW("codec_image_service died");
        std::lock_guard<std::mutex> lk(g_codecMtx);
        g_codecMgr = nullptr;
    }
};

static sptr<ICodecImage> GetCodecManager()
{
    std::lock_guard<std::mutex> lk(g_codecMtx);
    if (g_codecMgr) {
        return g_codecMgr;
    }
    IMAGE_LOGI("need to get ICodecImage");
    g_codecMgr = ICodecImage::Get();
    bool cond = g_codecMgr == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "ICodecImage get failed");
    bool isDeathRecipientAdded = false;
    const sptr<OHOS::IRemoteObject> &remote = OHOS::HDI::hdi_objcast<ICodecImage>(g_codecMgr);
    if (remote) {
        sptr<CodecHeifDeathRecipient> deathCallBack(new CodecHeifDeathRecipient());
        isDeathRecipientAdded = remote->AddDeathRecipient(deathCallBack);
    }
    if (!isDeathRecipientAdded) {
        IMAGE_LOGI("failed to add deathRecipient for ICodecImage!");
    }
    return g_codecMgr;
}
#endif

ExtEncoder::ExtEncoder()
{
}

ExtEncoder::~ExtEncoder()
{
}

// Resolve the Y-plane row stride of a single-Y source pixelmap. For DMA
// sources created via AuxiliaryPicture::Create(SurfaceBuffer, ...) the
// pixelmap's rowStride_ may default to width when SetImageInfo ran before the
// DMA context was attached, so prefer the SurfaceBuffer's plane columnStride.
static uint32_t GetSurfaceBufferYRowStride(const std::shared_ptr<Media::PixelMap> &srcPixelMap)
{
#if !defined(CROSS_PLATFORM)
    if (srcPixelMap->GetAllocatorType() == Media::AllocatorType::DMA_ALLOC && srcPixelMap->GetFd() != nullptr) {
        sptr<SurfaceBuffer> surfaceBuffer(reinterpret_cast<SurfaceBuffer*>(srcPixelMap->GetFd()));
        if (surfaceBuffer != nullptr && surfaceBuffer->GetStride() > 0) {
            IMAGE_LOGD("GetSurfaceBufferYRowStride: DMA sbStride=%{public}d, pixelMapRowStride=%{public}d",
                surfaceBuffer->GetStride(), srcPixelMap->GetRowStride());
            return static_cast<uint32_t>(surfaceBuffer->GetStride());
        }
        IMAGE_LOGW("GetSurfaceBufferYRowStride: DMA but invalid sb (sb=%{public}d, stride=%{public}d), "
            "fallback to pixelMap rowStride=%{public}d",
            surfaceBuffer == nullptr ? -1 : 0,
            surfaceBuffer == nullptr ? -1 : surfaceBuffer->GetStride(),
            srcPixelMap->GetRowStride());
    }
#endif
    return static_cast<uint32_t>(srcPixelMap->GetRowStride());
}

// Convert single-plane Y (Y8/YUV_400) auxiliary map to NV12 for encoding.
// Y plane is copied losslessly; UV plane is filled with 0x80 (neutral chroma)
// so the downstream NV12 pipeline (JPEG/HEVC encoder) produces a grayscale
// image whose Y plane carries the depth data. Mirrors the algorithm-side
// ConvertYUV420toY which reads back only the Y plane.
std::unique_ptr<Media::PixelMap> ExtEncoder::ConvertSingleYToNV12(const std::shared_ptr<Media::PixelMap> &srcPixelMap)
{
    CHECK_ERROR_RETURN_RET_LOG(srcPixelMap == nullptr, nullptr, "single-Y pixelmap is null");
    ImageInfo srcInfo;
    srcPixelMap->GetImageInfo(srcInfo);
    bool cond = srcInfo.pixelFormat != Media::PixelFormat::Y8 &&
        srcInfo.pixelFormat != Media::PixelFormat::YUV_400;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "src format %{public}d is not single-Y", srcInfo.pixelFormat);
    uint32_t width = static_cast<uint32_t>(srcInfo.size.width);
    uint32_t height = static_cast<uint32_t>(srcInfo.size.height);
    const uint8_t *srcPixels = srcPixelMap->GetPixels();
    cond = srcPixels == nullptr || width == 0 || height == 0;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "invalid single-Y pixels, width=%{public}u, height=%{public}u",
        width, height);

    Media::InitializationOptions opts;
    opts.size = srcInfo.size;
    opts.pixelFormat = Media::PixelFormat::NV12;
    opts.srcPixelFormat = Media::PixelFormat::NV12;
    opts.alphaType = Media::AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.editable = false;
    opts.useDMA = false;
    auto nv12PixelMap = Media::PixelMap::Create(opts);
    cond = nv12PixelMap == nullptr || nv12PixelMap->GetWritablePixels() == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "create NV12 pixelmap failed");

    // NV12 PixelMap::GetRowStride() returns width * GetPixelBytes(NV12) == 2 * width,
    // which is not the Y-plane stride (width) nor matches the 1.5 * width * height
    // allocation. Use the framework YUV plane layout instead.
#if !defined(CROSS_PLATFORM)
    ImageUtils::UpdateYUVDataInfo(*nv12PixelMap);
#endif
    YUVDataInfo dstYuvInfo;
    nv12PixelMap->GetImageYUVInfo(dstYuvInfo);
    const uint32_t srcRowStride = GetSurfaceBufferYRowStride(srcPixelMap);
    uint32_t srcBufferSize = static_cast<uint32_t>(srcPixelMap->GetByteCount());
#if !defined(CROSS_PLATFORM)
    if (srcPixelMap->GetAllocatorType() == Media::AllocatorType::DMA_ALLOC && srcPixelMap->GetFd() != nullptr) {
        sptr<SurfaceBuffer> srcSurfaceBuffer(reinterpret_cast<SurfaceBuffer*>(srcPixelMap->GetFd()));
        srcBufferSize = std::max(srcBufferSize, static_cast<uint32_t>(srcSurfaceBuffer->GetSize()));
    }
#endif
    cond = srcRowStride < width || static_cast<uint64_t>(srcRowStride) * (height - 1) + width > srcBufferSize;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "ConvertSingleYToNV12 invalid source Y layout");
    const uint32_t dstYStride = dstYuvInfo.yStride;
    const uint32_t dstUvStride = dstYuvInfo.uvStride;
    const uint32_t dstUvOffset = dstYuvInfo.uvOffset;
    const uint32_t dstUvHeight = dstYuvInfo.uvHeight;
    const uint32_t dstByteCount = static_cast<uint32_t>(nv12PixelMap->GetByteCount());
    cond = dstYStride < width || dstUvStride < width || dstUvOffset < static_cast<uint64_t>(width) * height ||
        static_cast<uint64_t>(dstUvOffset) + dstUvStride * dstUvHeight > dstByteCount;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "ConvertSingleYToNV12 invalid NV12 layout");
    uint8_t *dstPixels = static_cast<uint8_t *>(nv12PixelMap->GetWritablePixels());
    for (uint32_t row = 0; row < height; row++) {
        cond = memcpy_s(dstPixels + row * dstYStride, dstYStride,
            srcPixels + row * srcRowStride, width) != EOK;
        CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "copy Y plane row %{public}u failed", row);
    }
    constexpr uint8_t NEUTRAL_UV = 0x80;
    uint8_t *uvPlane = dstPixels + dstUvOffset;
    for (uint32_t row = 0; row < dstUvHeight; row++) {
        cond = memset_s(uvPlane + row * dstUvStride, dstUvStride, NEUTRAL_UV, dstUvStride) != EOK;
        CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "fill UV plane row %{public}u failed", row);
    }
    return nv12PixelMap;
}

uint8_t ExtEncoder::GetAuxiliaryQuality(Media::AuxiliaryPictureType type)
{
    auto iter = opts_.auxiliaryPictureQuality.find(type);
    if (iter != opts_.auxiliaryPictureQuality.end() && iter->second > 0) {
        IMAGE_LOGI("GetAuxiliaryQuality: type=%{public}d, using auxiliaryPictureQuality=%{public}u",
            type, iter->second);
        return iter->second;
    }
    IMAGE_LOGD("GetAuxiliaryQuality: type=%{public}d, fallback to opts_.quality=%{public}u", type, opts_.quality);
    return opts_.quality;
}

uint32_t ExtEncoder::StartEncode(OutputDataStream &outputStream, PlEncodeOptions &option)
{
    output_ = &outputStream;
    opts_ = option;
    encodeStartTime_ = ImageUtils::GetNowTimeMilliSeconds();
    hardwareEncoded_ = false;
    // 编码入口信息已由 ImagePacker::StartPacking 输出，此处仅在 DEBUG 中保留插件侧参数。
    IMAGE_LOGD("[ExtEncoder]StartEncode format:%{public}s, quality:%{public}u",
        option.format.c_str(), option.quality);
    for (const auto& [type, quality] : opts_.auxiliaryPictureQuality) {
        IMAGE_LOGD("StartEncode: auxiliaryPictureQuality[type=%{public}d]=%{public}u", type, quality);
    }
    return SUCCESS;
}

// AddImage 与 AddPicture 共用一条输入信息日志，避免维护两份字段相同的格式。
static void LogEncodeInput(const char *type, PixelMap &pixelMap)
{
    IMAGE_LOGD("[ExtEncoder]AddSource type:%{public}s, width:%{public}d, height:%{public}d, "
        "pixelFormat:%{public}d, allocatorType:%{public}d", type, pixelMap.GetWidth(), pixelMap.GetHeight(),
        static_cast<int32_t>(pixelMap.GetPixelFormat()), static_cast<int32_t>(pixelMap.GetAllocatorType()));
}

uint32_t ExtEncoder::AddImage(PixelMap &pixelMap)
{
    pixelmap_ = &pixelMap;
    LogEncodeInput("pixelmap", pixelMap);
    return SUCCESS;
}

uint32_t ExtEncoder::AddPicture(Media::Picture &picture)
{
    picture_ = &picture;
#if !defined(CROSS_PLATFORM)
    std::shared_ptr<PixelMap> mainPixel = picture.GetMainPixel();
    if (mainPixel != nullptr) {
        LogEncodeInput("picture", *mainPixel);
    }
#endif
    return SUCCESS;
}

void ExtEncoder::ReportEncodeSuccess(uint64_t outputSize, uint64_t startTime)
{
    ImageInfo imageInfo;
#if !defined(CROSS_PLATFORM)
    if (pixelmap_ != nullptr) {
        pixelmap_->GetImageInfo(imageInfo);
    } else if (picture_ != nullptr && picture_->GetMainPixel() != nullptr) {
        picture_->GetMainPixel()->GetImageInfo(imageInfo);
    }
#endif
    uint64_t cost = startTime == 0 ? 0 : ImageUtils::GetNowTimeMilliSeconds() - startTime;
    // 编码结果已由 ImagePacker::FinalizePacking 输出，此处仅保留插件侧明细并使用 DEBUG。
    IMAGE_LOGD("[ExtEncoder]FinalizeEncode success, format:%{public}s, width:%{public}d, height:%{public}d, "
        "pixelFormat:%{public}d, quality:%{public}u, outputSize:%{public}llu, hardware:%{public}d, "
        "cost:%{public}llu", opts_.format.c_str(), imageInfo.size.width, imageInfo.size.height,
        static_cast<int32_t>(imageInfo.pixelFormat), opts_.quality, static_cast<unsigned long long>(outputSize),
        hardwareEncoded_ ? 1 : 0, static_cast<unsigned long long>(cost));
    EncodeInfoOptions options;
    options.mimeType = opts_.format;
    options.pixelFormat = static_cast<int32_t>(imageInfo.pixelFormat);
    options.quality = opts_.quality;
    options.outputSize = outputSize;
    options.costTime = cost;
    options.isHardware = hardwareEncoded_;
    ReportEncodeInfo(options);
}

struct TmpBufferHolder {
    std::unique_ptr<uint8_t[]> buf = nullptr;
};

struct ImageData {
    uint8_t *dst;
    uint8_t *pixels;
    ImageInfo info;
};

static sk_sp<SkColorSpace> ToSkColorSpace(PixelMap *pixelmap)
{
#ifdef IMAGE_COLORSPACE_FLAG
    bool cond = pixelmap->InnerGetGrColorSpacePtr() == nullptr;
    CHECK_ERROR_RETURN_RET(cond, nullptr);

    cond = pixelmap->InnerGetGrColorSpace().GetColorSpaceName() == ColorManager::ColorSpaceName::NONE;
    CHECK_ERROR_RETURN_RET(cond, SkColorSpace::MakeSRGB());
    return pixelmap->InnerGetGrColorSpacePtr()->ToSkColorSpace();
#else
    return nullptr;
#endif
}

static SkImageInfo ToSkInfo(Media::PixelMap *pixelMap)
{
    ImageInfo info;
    pixelMap->GetImageInfo(info);
    SkColorType colorType = ImageTypeConverter::ToSkColorType(info.pixelFormat);
    SkAlphaType alphaType = ImageTypeConverter::ToSkAlphaType(info.alphaType);
    sk_sp<SkColorSpace> colorSpace = SkColorSpace::MakeSRGB();
#ifdef IMAGE_COLORSPACE_FLAG
    if (pixelMap->InnerGetGrColorSpacePtr() != nullptr &&
        pixelMap->InnerGetGrColorSpace().GetColorSpaceName() != ColorManager::ColorSpaceName::NONE) {
        colorSpace = pixelMap->InnerGetGrColorSpacePtr()->ToSkColorSpace();
    }
#endif
    return SkImageInfo::Make(info.size.width, info.size.height, colorType, alphaType, colorSpace);
}

static sk_sp<SkColorSpace> ToHdrEncodeSkColorSpace(Media::PixelMap *pixelmap,
    sptr<SurfaceBuffer>& buffer, bool sdrIsSRGB)
{
#ifdef IMAGE_COLORSPACE_FLAG
    // get graphic colorspace
    ColorManager::ColorSpaceName graphicColorSpaceName = ColorManager::ColorSpaceName::SRGB;
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    CM_ColorSpaceType color;
    VpeUtils::GetSbColorSpaceType(buffer, color);
    auto iter = CM_COLORSPACE_NAME_MAP.find(color);
    if (iter != CM_COLORSPACE_NAME_MAP.end()) {
        graphicColorSpaceName = iter->second;
    }
#endif
    skcms_CICP cicp;
    ColorUtils::ColorSpaceGetCicp(graphicColorSpaceName,
    #ifdef USE_M133_SKIA
        cicp.color_primaries, cicp.transfer_characteristics, cicp.matrix_coefficients, cicp.video_full_range_flag);
#else
        cicp.colour_primaries, cicp.transfer_characteristics, cicp.matrix_coefficients, cicp.full_range_flag);
#endif
    sk_sp<SkColorSpace> colorSpace =
        SkColorSpace::MakeRGB(SkNamedTransferFn::kSRGB, sdrIsSRGB? SkNamedGamut::kSRGB : SkNamedGamut::kDisplayP3);
    colorSpace->SetIccCicp(cicp);
    return colorSpace;
#endif
}

static uint32_t RGBToRGBx(PixelMap *pixelMap, SkImageInfo &skInfo, TmpBufferHolder &holder)
{
    holder.buf = std::make_unique<uint8_t[]>(skInfo.computeMinByteSize());
    ExtPixels src = {
        static_cast<uint8_t*>(pixelMap->GetWritablePixels()),
        pixelMap->GetCapacity(), pixelMap->GetWidth()*pixelMap->GetHeight(),
    };
    ExtPixels dst = {
        holder.buf.get(), skInfo.computeMinByteSize(), skInfo.width()*skInfo.height(),
    };
    return ExtPixelConvert::RGBToRGBx(src, dst);
}

static bool IsYuvImage(PixelFormat format)
{
    return format == PixelFormat::NV21 || format == PixelFormat::NV12;
}

static uint32_t YuvToRgbaSkInfo(ImageInfo info, SkImageInfo &skInfo, uint8_t * dstData, Media::PixelMap *pixelMap)
{
    uint8_t *srcData = static_cast<uint8_t*>(pixelMap->GetWritablePixels());
#if !defined(CROSS_PLATFORM)
    if (pixelMap->GetAllocatorType() == AllocatorType::DMA_ALLOC) {
        ImageUtils::UpdateYUVDataInfo(*pixelMap);
    }
#endif
    YUVDataInfo yuvInfo;
    pixelMap->GetImageYUVInfo(yuvInfo);
    ConvertDataInfo srcDataInfo = {srcData, static_cast<size_t>(pixelMap->GetByteCount()), info.size,
                                   info.pixelFormat, pixelMap->GetColorSpace(), yuvInfo};
    DestConvertInfo dstDataInfo;
    dstDataInfo.format = PixelFormat::RGBA_8888;
    dstDataInfo.allocType = AllocatorType::HEAP_ALLOC;
    IMAGE_LOGD("HDR-IMAGE yuvToRgba width : %{public}d, height : %{public}d",
               srcDataInfo.imageSize.width, srcDataInfo.imageSize.height);
    ImageUtils::DumpDataIfDumpEnabled(reinterpret_cast<const char*>(srcDataInfo.buffer), srcDataInfo.bufferSize,
                                      "beforeConvert");
    bool cond = ImageFormatConvert::ConvertImageFormat(srcDataInfo, dstDataInfo) != SUCCESS;
    ImageUtils::DumpDataIfDumpEnabled(reinterpret_cast<const char*>(dstDataInfo.buffer), dstDataInfo.bufferSize,
                                      "afterConvert");
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED, "YuvToSkInfo Support YUV format RGB convert failed ");
    cond  = memcpy_s(dstData, info.size.width * info.size.height * RGBA8888_PIXEL_BYTES,
        dstDataInfo.buffer, dstDataInfo.bufferSize) != 0;
    free(dstDataInfo.buffer);
    dstDataInfo.buffer = nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED, "YuvToSkInfo memcpy failed ");
    auto alpha = pixelMap->GetAlphaType();
    if (alpha == AlphaType::IMAGE_ALPHA_TYPE_UNKNOWN)
        alpha = AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    SkAlphaType alphaType = ImageTypeConverter::ToSkAlphaType(alpha);
    auto cs = ToSkColorSpace(pixelMap);
    skInfo = SkImageInfo::Make(info.size.width, info.size.height, SkColorType::kRGBA_8888_SkColorType, alphaType, cs);
    IMAGE_LOGD(" YuvToSkInfo: width:%{public}d, height:%{public}d, alpha:%{public}d \n ",
        info.size.width, info.size.height, static_cast<int32_t>(alphaType));
    return SUCCESS;
}

static uint32_t pixelToSkInfo(ImageData &image, SkImageInfo &skInfo, Media::PixelMap *pixelMap,
    TmpBufferHolder &holder, SkEncodedImageFormat format)
{
    skInfo = ToSkInfo(pixelMap);
    image.pixels = static_cast<uint8_t*>(pixelMap->GetWritablePixels());
    if (skInfo.colorType() == SkColorType::kRGB_888x_SkColorType &&
        pixelMap->GetCapacity() < skInfo.computeMinByteSize()) {
        uint32_t res = RGBToRGBx(pixelMap, skInfo, holder);
        bool cond = res != SUCCESS;
        CHECK_ERROR_RETURN_RET_LOG(cond, res, "ExtEncoder::BuildSkBitmap RGB convert failed %{public}d", res);
        image.pixels = holder.buf.get();
        skInfo = skInfo.makeColorType(SkColorType::kRGBA_8888_SkColorType);
    }
    return SUCCESS;
}

bool IsAstc(const std::string &format)
{
    return format.find("image/astc") == 0;
}

enum class WriteBlobStatus {
    kSuccess = 0,
    kExifWriteFailed,
    kC2paWriteFailed,
};

static bool NeedReserveJpegC2paSpace(const PlEncodeOptions &opts)
{
    return opts.c2paDataSize > 0 && (opts.format == "image/jpeg" || opts.format == "image/jpg");
}

static bool HasExifData(PixelMap* pixelmap, bool needExif)
{
    return needExif && pixelmap != nullptr && pixelmap->GetExifMetadata() != nullptr &&
        pixelmap->GetExifMetadata()->GetExifData() != nullptr;
}

static WriteBlobStatus TryWriteBlobWithMetadataAccessor(MetadataAccessor &metadataAccessor, PixelMap *pixelmap,
    SkWStream &outStream, const PlEncodeOptions &opts, bool needC2paSpace)
{
    auto metadataPtr = pixelmap->GetExifMetadata();
    metadataAccessor.Set(metadataPtr);
    if (metadataAccessor.Write() != SUCCESS) {
        return WriteBlobStatus::kExifWriteFailed;
    }

    if (needC2paSpace) {
        auto outStr = metadataAccessor.GetOutputStream();
        if (outStr == nullptr) {
            return WriteBlobStatus::kExifWriteFailed;
        }
        if (!ImageDataWriter::WriteJpegC2paDataToStream(outStream, outStr->GetAddr(), outStr->GetSize(),
            opts.c2paDataSize)) {
            return WriteBlobStatus::kC2paWriteFailed;
        }
        return WriteBlobStatus::kSuccess;
    }

    if (!metadataAccessor.WriteToOutput(outStream)) {
        return WriteBlobStatus::kExifWriteFailed;
    }
    return WriteBlobStatus::kSuccess;
}

static uint32_t CreateAndWriteBlob(MetadataWStream &tStream, PixelMap *pixelmap, SkWStream& outStream,
    ImageInfo &imageInfo, PlEncodeOptions &opts)
{
    bool needC2paSpace = NeedReserveJpegC2paSpace(opts);
    ImageFuncTimer imageFuncTimer("insert exif data (%d, %d)", imageInfo.size.width, imageInfo.size.height);
    auto metadataAccessor =
        MetadataAccessorFactory::Create(tStream.GetAddr(), tStream.bytesWritten(), BufferMetadataStream::Dynamic);
    if (metadataAccessor != nullptr) {
        WriteBlobStatus status = TryWriteBlobWithMetadataAccessor(*metadataAccessor, pixelmap, outStream, opts,
            needC2paSpace);
        if (status == WriteBlobStatus::kSuccess) {
            return SUCCESS;
        }
        if (status == WriteBlobStatus::kC2paWriteFailed) {
            IMAGE_LOGE("CreateAndWriteBlob: WriteC2paDataToStream failed");
            return ERR_IMAGE_ENCODE_FAILED;
        }
        IMAGE_LOGW("CreateAndWriteBlob: EXIF write failed, continue with encoded image data");
    }

    if (needC2paSpace) {
        if (!ImageDataWriter::WriteJpegC2paDataToStream(outStream, tStream.GetAddr(), tStream.bytesWritten(),
            opts.c2paDataSize)) {
            IMAGE_LOGE("CreateAndWriteBlob: WriteC2paDataToStream failed");
            return ERR_IMAGE_ENCODE_FAILED;
        }
        return SUCCESS;
    }
    if (!outStream.write(tStream.GetAddr(), tStream.bytesWritten())) {
        ReportEncodeFault(imageInfo.size.width, imageInfo.size.height, opts.format, "Failed to encode image");
        return ERR_IMAGE_ENCODE_FAILED;
    }
    return SUCCESS;
}

bool IsWideGamutSdrPixelMap(Media::PixelMap* pixelmap)
{
#ifdef IMAGE_COLORSPACE_FLAG
    return pixelmap->InnerGetGrColorSpace().GetColorSpaceName() ==
        OHOS::ColorManager::ColorSpaceName::DISPLAY_BT2020_SRGB ? true : false;
#else
    return false;
#endif
}

bool IsHdrColorSpace(Media::PixelMap* pixelmap)
{
#ifdef IMAGE_COLORSPACE_FLAG
    OHOS::ColorManager::ColorSpace colorSpace = pixelmap->InnerGetGrColorSpace();
    bool cond = colorSpace.GetColorSpaceName() != ColorManager::BT2020 &&
        colorSpace.GetColorSpaceName() != ColorManager::BT2020_HLG &&
        colorSpace.GetColorSpaceName() != ColorManager::BT2020_PQ &&
        colorSpace.GetColorSpaceName() != ColorManager::BT2020_HLG_LIMIT &&
        colorSpace.GetColorSpaceName() != ColorManager::BT2020_PQ_LIMIT;
    CHECK_ERROR_RETURN_RET(cond, false);
#endif
    return true;
}

uint32_t ExtEncoder::PixelmapEncode(ExtWStream& wStream)
{
    uint32_t error;
#if defined(_WIN32) || defined(_APPLE) || defined(IOS_PLATFORM) || defined(ANDROID_PLATFORM)
    IMAGE_LOGD("pixelmapEncode EncodeImageByPixelMap");
    error = EncodeImageByPixelMap(pixelmap_, opts_.needsPackProperties, wStream);
#else
    switch (opts_.desiredDynamicRange) {
        case EncodeDynamicRange::AUTO:
            if ((pixelmap_->IsHdr() || IsWideGamutSdrPixelMap(pixelmap_)) &&
                (encodeFormat_ == SkEncodedImageFormat::kJPEG || encodeFormat_ == SkEncodedImageFormat::kHEIF)) {
                error = EncodeDualVivid(wStream);
            } else if (pixelmap_->GetAllocatorType() == AllocatorType::DMA_ALLOC &&
                ImageUtils::Is10Bit(pixelmap_->GetPixelFormat()) && !IsHdrColorSpace(pixelmap_)) {
                error = Encode10bitSdrPixelMap(pixelmap_, wStream);
            } else {
                error = EncodeSdrImage(wStream);
            }
            break;
        case EncodeDynamicRange::SDR:
            error = EncodeSdrImage(wStream);
            break;
        case EncodeDynamicRange::HDR_VIVID_DUAL:
            error = EncodeDualVivid(wStream);
            break;
        case EncodeDynamicRange::HDR_VIVID_SINGLE:
            error = EncodeSingleVivid(wStream);
            break;
        default:
            error = ERR_IMAGE_ENCODE_FAILED;
            break;
    }
#endif
    RecycleResources();
    return error;
}
#if !defined(CROSS_PLATFORM)
bool IsSuperFastEncode(const std::string &format)
{
    return SUT_FORMAT_MAP.find(format) != SUT_FORMAT_MAP.end() ||
        ASTC_FORMAT_MAP.find(format) != ASTC_FORMAT_MAP.end();
}
#endif

#if !defined(CROSS_PLATFORM)
uint32_t ExtEncoder::EncodeByAstc()
{
    AstcCodec astcEncoder;
    astcEncoder.SetAstcEncode(output_, opts_, pixelmap_);
    uint32_t astcRet = astcEncoder.ASTCEncode();
    if (astcRet != SUCCESS) {
        IMAGE_LOGE("[ExtEncoder]ASTC encode failed, ret:%{public}u, format:%{public}s",
            astcRet, opts_.format.c_str());
        ReportEncodeFault(0, 0, opts_.format, "astc encode failed");
    } else {
        ReportEncodeSuccess(GetOutputBytesWritten(), encodeStartTime_);
    }
    return astcRet;
}
#endif

#if !defined(CROSS_PLATFORM)
uint32_t ExtEncoder::EncodePictureChecked()
{
    uint32_t pictureRet = EncodePicture();
    if (pictureRet != SUCCESS) {
        ReportEncodeFault(0, 0, opts_.format, "encode picture failed");
    } else {
        ReportEncodeSuccess(GetOutputBytesWritten(), encodeStartTime_);
    }
    return pictureRet;
}
#endif

uint64_t ExtEncoder::GetOutputBytesWritten() const
{
    if (output_ == nullptr) {
        return 0;
    }
    size_t written = 0;
    // 非 PackerStream 的输出流不支持查询时保持 0，表示输出大小不可用。
    output_->GetCurrentSize(written);
    return static_cast<uint64_t>(written);
}

uint32_t ExtEncoder::FinalizeEncode()
{
    bool isParameterInvalid = (picture_ == nullptr && pixelmap_ == nullptr) || output_ == nullptr;
    if (isParameterInvalid) {
        IMAGE_LOGE("[ExtEncoder]FinalizeEncode invalid parameter");
        ReportEncodeFault(0, 0, opts_.format, "invalid encode parameter");
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    ImageDataStatistics imageDataStatistics("[ExtEncoder]FinalizeEncode imageFormat = %s, quality = %d",
        opts_.format.c_str(), opts_.quality);
#if !defined(CROSS_PLATFORM)
    if (IsAstc(opts_.format) || IsSuperFastEncode(opts_.format)) {
        return EncodeByAstc();
    }
#endif
    auto iter = FORMAT_NAME.find(LowerStr(opts_.format));
    if (iter == FORMAT_NAME.end()) {
        IMAGE_LOGE("ExtEncoder::FinalizeEncode unsupported format %{public}s", opts_.format.c_str());
        ReportEncodeFault(0, 0, opts_.format, "Unsupported format:" + opts_.format);
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    encodeFormat_ = iter->second;

#if !defined(CROSS_PLATFORM)
    uint32_t processRet = ProcessEncodeControlParams();
    if (processRet != SUCCESS) {
        IMAGE_LOGE("ExtEncoder::FinalizeEncode ProcessEncodeControlParams failed %{public}u", processRet);
        ReportEncodeFault(0, 0, opts_.format, "process encode control params failed");
        return processRet;
    }

    bool hasPictureMainPixel = picture_ != nullptr && picture_->GetMainPixel() != nullptr;
    if (hasPictureMainPixel) {
        return EncodePictureChecked();
    }
#endif
    if (pixelmap_ == nullptr) {
        IMAGE_LOGE("[ExtEncoder]FinalizeEncode pixelmap_ is nullptr");
        ReportEncodeFault(0, 0, opts_.format, "invalid encode parameter");
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    ImageInfo imageInfo;
    pixelmap_->GetImageInfo(imageInfo);
    imageDataStatistics.AddTitle("width = %d, height =%d", imageInfo.size.width, imageInfo.size.height);
    ExtWStream wStream(output_);
    uint32_t ret = PixelmapEncode(wStream);
    if (ret == SUCCESS) {
        ReportEncodeSuccess(static_cast<uint64_t>(wStream.bytesWritten()), encodeStartTime_);
    } else {
        // 与 ASTC/Picture 分支保持一致，主路径失败统一补报 ENCODE_FAULT。
        ReportEncodeFault(imageInfo.size.width, imageInfo.size.height, opts_.format, "pixelmap encode failed");
    }
    return ret;
}

bool ExtEncoder::IsHardwareEncodeSupported(const PlEncodeOptions &opts, Media::PixelMap* pixelMap)
{
    CHECK_ERROR_RETURN_RET_LOG(pixelMap == nullptr, false, "pixelMap is nullptr");
    bool cond = opts.quality < LOW_QUALITY_BOUNDARY;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s Low quality use software encode", __func__);
    bool isSupportedWithRgba = ImageSystemProperties::GetGenThumbWithGpu() &&
        pixelMap->GetPixelFormat() == PixelFormat::RGBA_8888;
    bool isSupport = ImageSystemProperties::GetHardWareEncodeEnabled() && opts.format == "image/jpeg" &&
        (pixelMap->GetWidth() % 2 == 0) && (pixelMap->GetHeight() % 2 == 0) &&
        (pixelMap->GetPixelFormat() == PixelFormat::NV12 || pixelMap->GetPixelFormat() == PixelFormat::NV21 ||
        isSupportedWithRgba) &&
        pixelMap->GetWidth() <= MAX_IMAGE_SIZE && pixelMap->GetHeight() <= MAX_IMAGE_SIZE &&
        pixelMap->GetWidth() >= MIN_RGBA_IMAGE_SIZE && pixelMap->GetHeight() >= MIN_RGBA_IMAGE_SIZE;
    CHECK_DEBUG_PRINT_LOG(!isSupport,
        "hardware encode is not support, dstEncodeFormat:%{public}s, pixelWidth:%{public}d, pixelHeight:%{public}d, "
        "pixelFormat:%{public}d",
        opts.format.c_str(), pixelMap->GetWidth(), pixelMap->GetHeight(), pixelMap->GetPixelFormat());
    return isSupport;
}

uint32_t ExtEncoder::DoHardWareEncode(SkWStream* skStream)
{
    static ImageFwkExtManager imageFwkExtManager;
    // Load first, then check the resolved entry point: Load() publishes the pointers only when every
    // symbol resolved, so a partially loaded library is never called.
    if (imageFwkExtManager.LoadImageFwkExtNativeSo() && imageFwkExtManager.doHardWareEncodeFunc_ != nullptr) {
        int32_t retCode = imageFwkExtManager.doHardWareEncodeFunc_(skStream, opts_, pixelmap_);
        CHECK_DEBUG_RETURN_RET_LOG(retCode == SUCCESS, SUCCESS, "DoHardWareEncode Success return");
        IMAGE_LOGE("hardware encode failed, retCode is %{public}d", retCode);
        ImageInfo imageInfo;
        pixelmap_->GetImageInfo(imageInfo);
        ReportEncodeFault(imageInfo.size.width, imageInfo.size.height, opts_.format, "hardware encode failed");
    } else {
        IMAGE_LOGE("hardware encode failed because of load native so failed");
    }
    return ERR_IMAGE_ENCODE_FAILED;
}

#ifdef USE_M133_SKIA
bool ExtEncoder::SkEncodeImage(SkWStream* dst, const SkBitmap& src, SkEncodedImageFormat format, int quality)
{
    SkPixmap pixmap;
    CHECK_ERROR_RETURN_RET(!src.peekPixels(&pixmap), false);
    switch (format) {
        case SkEncodedImageFormat::kJPEG: {
            SkJpegEncoder::Options opts;
            opts.fQuality = quality;
            return SkJpegEncoder::Encode(dst, pixmap, opts);
        }
        case SkEncodedImageFormat::kPNG: {
            SkPngEncoder::Options opts;
            return SkPngEncoder::Encode(dst, pixmap, opts);
        }
        case SkEncodedImageFormat::kWEBP: {
            SkWebpEncoder::Options opts;
            if (quality == HIGHEST_QUALITY) {
                opts.fCompression = SkWebpEncoder::Compression::kLossless;
                // Note: SkEncodeImage treats 0 quality as the lowest quality
                // (greatest compression) and 100 as the highest quality (least
                // compression). For kLossy, this matches libwebp's
                // interpretation, so it is passed directly to libwebp. But
                // with kLossless, libwebp always creates the highest quality
                // image. In this case, fQuality is reinterpreted as how much
                // effort (time) to put into making a smaller file. This API
                // does not provide a way to specify this value (though it can
                // be specified by using SkWebpEncoder::Encode) so we have to
                // pick one arbitrarily. This value matches that chosen by
                // blink::ImageEncoder::ComputeWebpOptions as well
                // WebPConfigInit.
                opts.fQuality = DEFAULT_QUALITY;
            } else {
                opts.fCompression = SkWebpEncoder::Compression::kLossy;
                opts.fQuality = quality;
            }
            return SkWebpEncoder::Encode(dst, pixmap, opts);
        }
        default:
            return false;
    }
}
#endif

uint32_t ExtEncoder::DoEncode(SkWStream* skStream, const SkBitmap& src, const SkEncodedImageFormat& skFormat)
{
    ImageFuncTimer imageFuncTimer("%s:(%d, %d)", __func__, pixelmap_->GetWidth(), pixelmap_->GetHeight());
    ImageInfo imageInfo;
    pixelmap_->GetImageInfo(imageInfo);
    if (!SkEncodeImage(skStream, src, skFormat, opts_.quality)) {
        IMAGE_LOGE("Failed to encode image without exif data");
        ReportEncodeFault(imageInfo.size.width, imageInfo.size.height, opts_.format, "Failed to encode image");
        return ERR_IMAGE_ENCODE_FAILED;
    }
    return SUCCESS;
}

bool ExtEncoder::HispeedEncode(SkWStream &skStream, Media::PixelMap *pixelMap, bool needExif, SkImageInfo info)
{
    CHECK_ERROR_RETURN_RET_LOG(pixelMap == nullptr, false, "pixelMap is nullptr");
    bool unsupportedHispeedEncode =
        encodeFormat_ != SkEncodedImageFormat::kJPEG || !IsYuvImage(pixelMap->GetPixelFormat());
    CHECK_DEBUG_RETURN_RET_LOG(unsupportedHispeedEncode, false, "HispeedEncode format not supported");
    uint32_t retCode = ERR_IMAGE_ENCODE_FAILED;
    bool needsJpegC2paSpace = NeedReserveJpegC2paSpace(opts_);
    bool hasExifData = HasExifData(pixelMap, needExif);
    if (!hasExifData && !needsJpegC2paSpace) {
        retCode = HispeedImageManager::GetInstance().DoEncodeJpeg(&skStream, pixelmap_, opts_.quality, info);
        IMAGE_LOGD("HispeedEncode retCode:%{public}d", retCode);
        return (retCode == SUCCESS);
    }
    MetadataWStream tStream;
    retCode = HispeedImageManager::GetInstance().DoEncodeJpeg(&tStream, pixelmap_, opts_.quality, info);
    CHECK_DEBUG_RETURN_RET_LOG(retCode != SUCCESS, false, "HispeedEncode failed, retCode:%{public}d", retCode);
    ImageInfo imageInfo;
    pixelMap->GetImageInfo(imageInfo);
    retCode = CreateAndWriteBlob(tStream, pixelMap, skStream, imageInfo, opts_);
    IMAGE_LOGD("HispeedEncode retCode:%{public}d", retCode);
    return (retCode == SUCCESS);
}

bool ExtEncoder::HardwareEncode(SkWStream &skStream, bool needExif)
{
    uint32_t retCode = ERR_IMAGE_ENCODE_FAILED;
    if (IsHardwareEncodeSupported(opts_, pixelmap_)) {
        bool hasExifData = HasExifData(pixelmap_, needExif);
        if (!hasExifData) {
            retCode = DoHardWareEncode(&skStream);
            IMAGE_LOGD("HardwareEncode retCode:%{public}d", retCode);
            if (retCode == SUCCESS) {
                hardwareEncoded_ = true;
            }
            return (retCode == SUCCESS);
        }
        MetadataWStream tStream;
        retCode = DoHardWareEncode(&tStream);
        bool cond = retCode != SUCCESS;
        CHECK_DEBUG_RETURN_RET_LOG(cond, false, "HardwareEncode failed, retCode:%{public}d", retCode);
        ImageInfo imageInfo;
        pixelmap_->GetImageInfo(imageInfo);
        PlEncodeOptions metadataOpts = opts_;
        metadataOpts.c2paDataSize = 0;
        retCode = CreateAndWriteBlob(tStream, pixelmap_, skStream, imageInfo, metadataOpts);
        IMAGE_LOGD("HardwareEncode retCode :%{public}d", retCode);
        if (retCode == SUCCESS) {
            hardwareEncoded_ = true;
        }
        return (retCode == SUCCESS);
    }
    return (retCode == SUCCESS);
}

uint32_t ExtEncoder::EncodeImageByBitmap(SkBitmap& bitmap, bool needExif, SkWStream& outStream)
{
    ImageInfo imageInfo;
    pixelmap_->GetImageInfo(imageInfo);
    bool needsJpegC2paSpace = NeedReserveJpegC2paSpace(opts_);
    if ((!HasExifData(pixelmap_, needExif)) && !needsJpegC2paSpace) {
        return DoEncode(&outStream, bitmap, encodeFormat_);
    }

    MetadataWStream tStream;
    uint32_t errCode = DoEncode(&tStream, bitmap, encodeFormat_);
    bool cond = errCode != SUCCESS;
    CHECK_ERROR_RETURN_RET(cond, errCode);
    return CreateAndWriteBlob(tStream, pixelmap_, outStream, imageInfo, opts_);
}

uint32_t ExtEncoder::EncodeImageByPixelMap(PixelMap* pixelmap, bool needExif, SkWStream& outputStream)
{
    if (encodeFormat_ == SkEncodedImageFormat::kHEIF) {
        return EncodeHeifByPixelmap(pixelmap, opts_);
    }
    SkBitmap bitmap;
    TmpBufferHolder holder;
    SkImageInfo skInfo;
    ImageData imageData;
    pixelmap->GetImageInfo(imageData.info);
    uint32_t width  = static_cast<uint32_t>(imageData.info.size.width);
    uint32_t height = static_cast<uint32_t>(imageData.info.size.height);
    bool cond = HardwareEncode(outputStream, needExif) == true;
    CHECK_DEBUG_RETURN_RET_LOG(cond, SUCCESS, "HardwareEncode Success return");
    IMAGE_LOGD("HardwareEncode failed or not Supported");

    /* use hispeed encode jpeg, if fail then use skia encode*/
    cond = HispeedEncode(outputStream, pixelmap, needExif, ToSkInfo(pixelmap));
    CHECK_DEBUG_RETURN_RET_LOG(cond, SUCCESS, "HispeedEncode Success return");
    IMAGE_LOGD("EncodeImageByPixelMap: HispeedEncode failed or not Supported");

    std::unique_ptr<uint8_t[]> dstData;
    uint64_t rowStride = 0;
    if (IsYuvImage(imageData.info.pixelFormat)) {
        IMAGE_LOGD("YUV format, convert to RGB");
        cond = ImageUtils::CheckMulOverflow(width, height, RGBA_BIT_DEPTH);
        CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED,
            "EncodeImageByPixelMap RGBA buffer size overflow, width(%{public}d), height(%{public}d)", width, height);
        dstData = std::make_unique<uint8_t[]>(width * height * RGBA_BIT_DEPTH);
        cond = YuvToRgbaSkInfo(imageData.info, skInfo, dstData.get(), pixelmap) != SUCCESS;
        CHECK_DEBUG_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED, "YUV format, convert to RGB fail");
        imageData.pixels = dstData.get();
        rowStride = skInfo.minRowBytes64();
    } else {
        cond = ImageUtils::CheckMulOverflow(width, height, NUM_3);
        CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED,
            "EncodeImageByPixelMap RGB buffer size overflow, width(%{public}d), height(%{public}d)", width, height);
        dstData = std::make_unique<uint8_t[]>(width * height * NUM_3);
        imageData.dst = dstData.get();
        cond = pixelToSkInfo(imageData, skInfo, pixelmap, holder, encodeFormat_) != SUCCESS;
        CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED, "EncodeImageByPixelMap pixel convert failed");
        rowStride = skInfo.minRowBytes64();
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
        if (pixelmap->GetAllocatorType() == AllocatorType::DMA_ALLOC) {
            CHECK_ERROR_RETURN_RET_LOG(pixelmap->GetFd() == nullptr, ERR_IMAGE_INVALID_PARAMETER,
                "EncodeImageByPixelMap DMA pixelmap surface buffer is null");
            SurfaceBuffer* sbBuffer = reinterpret_cast<SurfaceBuffer*> (pixelmap->GetFd());
            CHECK_ERROR_RETURN_RET_LOG(sbBuffer == nullptr, ERR_IMAGE_ENCODE_FAILED, "sbBuffer is nullptr");
            rowStride = static_cast<uint64_t>(sbBuffer->GetStride());
            IMAGE_LOGD("rowStride DMA: %{public}llu", static_cast<unsigned long long>(rowStride));
        }
#endif
    }
    CHECK_ERROR_RETURN_RET_LOG(!bitmap.installPixels(skInfo, imageData.pixels, rowStride),
        ERR_IMAGE_ENCODE_FAILED, "ExtEncoder::EncodeImageByPixelMap to SkBitmap failed");

    return EncodeImageByBitmap(bitmap, needExif, outputStream);
}

uint32_t ExtEncoder::EncodeHeifByPixelmap(PixelMap* pixelmap, const PlEncodeOptions& opts)
{
    CHECK_ERROR_RETURN_RET(output_ == nullptr, ERR_IMAGE_INVALID_PARAMETER);
    Media::PixelFormat format = pixelmap->GetPixelFormat();
    bool cond = format != PixelFormat::RGBA_8888 && format != PixelFormat::NV12 && format != PixelFormat::NV21;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "EncodeHeifByPixelmap, invalid format:%{public}d", format);
#if !defined(_WIN32) && !defined(_APPLE) && !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM) && \
    defined(HEIF_HW_ENCODE_ENABLE)
    sptr<SurfaceBuffer> surfaceBuffer;
    bool needConvertToSurfaceBuffer = pixelmap->GetAllocatorType() != AllocatorType::DMA_ALLOC ||
        pixelmap->GetNoPaddingUsage();
    if (needConvertToSurfaceBuffer) {
        surfaceBuffer = ConvertToSurfaceBuffer(pixelmap);
        cond = surfaceBuffer == nullptr;
        CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
            "EncodeHeifByPixelmap ConvertToSurfaceBuffer failed");
    } else {
        cond = pixelmap->GetFd() == nullptr;
        CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "EncodeHeifByPixelmap pixelmap get fd failed");
        surfaceBuffer = sptr<SurfaceBuffer>(reinterpret_cast<SurfaceBuffer*>(pixelmap->GetFd()));
        ImageUtils::FlushSurfaceBuffer(surfaceBuffer);
    }
    std::vector<ImageItem> inputImgs;
    std::shared_ptr<ImageItem> primaryItem = AssemblePrimaryImageItem(surfaceBuffer, opts);
    if (primaryItem == nullptr) {
        if (needConvertToSurfaceBuffer) {
            ImageUtils::SurfaceBuffer_Unreference(surfaceBuffer.GetRefPtr());
        }
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    inputImgs.push_back(*primaryItem);
    std::vector<MetaItem> inputMetas;
    std::vector<ItemRef> refs;
    if (AssembleExifMetaItem(inputMetas)) {
        AssembleExifRefItem(refs);
    }
    uint32_t result = DoHeifEncode(inputImgs, inputMetas, refs);
    if (needConvertToSurfaceBuffer) {
        ImageUtils::SurfaceBuffer_Unreference(surfaceBuffer.GetRefPtr());
    }
    return result;
#endif
    return ERR_IMAGE_INVALID_PARAMETER;
}

void ExtEncoder::RecycleResources()
{
    for (std::shared_ptr<AbsMemory> &memory: tmpMemoryList_) {
        if (memory == nullptr) {
            continue;
        }
        memory->Release();
    }
    tmpMemoryList_.clear();
}

bool ExtEncoder::IsFormatNotSupportTransparency(const std::string& format) const
{
    std::string lowerFormat = LowerStr(format);
    return lowerFormat == IMAGE_JPEG_FORMAT || lowerFormat == IMAGE_HEIF_FORMAT || lowerFormat == IMAGE_HEIC_FORMAT;
}

#if !defined(CROSS_PLATFORM)
uint32_t ExtEncoder::ProcessEncodeControlParams()
{
    if (picture_ != nullptr) {
        if (NeedDeepCopy()) {
            dstPicture_ = DeepCopyPicture();
            CHECK_ERROR_RETURN_RET_LOG(dstPicture_ == nullptr, ERR_IMAGE_ENCODE_FAILED,
                "ExtEncoder::ProcessEncodeControlParams DeepCopyPicture failed");
            picture_ = dstPicture_.get();
            return ProcessPictureEncodeControlParams();
        }
        IMAGE_LOGD("ExtEncoder::ProcessEncodeControlParams no need for copy picture, skip");
    }
    if (pixelmap_ != nullptr) {
        if (NeedDeepCopy()) {
            dstPixelmap_ = DeepCopyPixelmap();
            CHECK_ERROR_RETURN_RET_LOG(dstPixelmap_ == nullptr, ERR_IMAGE_ENCODE_FAILED,
                "ExtEncoder::ProcessEncodeControlParams DeepCopyPixelmap failed");
            pixelmap_ = dstPixelmap_.get();
            return ProcessPixelmapEncodeControlParams();
        }
        IMAGE_LOGD("ExtEncoder::ProcessEncodeControlParams no need for copy pixelmap, skip");
    }
    IMAGE_LOGD("ExtEncoder::ProcessEncodeControlParams no pixelmap or picture for encoding, skip");
    return SUCCESS;
}

bool ExtEncoder::NeedDeepCopy()
{
    PixelMap* srcPixelmap = nullptr;
    std::shared_ptr<ExifMetadata> exifMetadata = nullptr;
    bool hasGainmap = false;

    if (picture_ != nullptr) {
        srcPixelmap = picture_->GetMainPixel().get();
        exifMetadata = picture_->GetExifMetadata();
        hasGainmap = picture_->GetGainmapPixelMap() != nullptr;
    } else if (pixelmap_ != nullptr) {
        srcPixelmap = pixelmap_;
        exifMetadata = pixelmap_->GetExifMetadata();
        hasGainmap = false;
    }

    if ((srcPixelmap != nullptr) && (opts_.sizeLimit.maxSize.width > 0 || opts_.sizeLimit.maxSize.height > 0)) {
        int32_t srcWidth = srcPixelmap->GetWidth();
        int32_t srcHeight = srcPixelmap->GetHeight();
        int32_t maxWidth = opts_.sizeLimit.maxSize.width > 0 ? opts_.sizeLimit.maxSize.width : srcWidth;
        int32_t maxHeight = opts_.sizeLimit.maxSize.height > 0 ? opts_.sizeLimit.maxSize.height : srcHeight;
        if (srcWidth > maxWidth || srcHeight > maxHeight) {
            return true;
        }
    }

    if (!opts_.needsPackGPS && exifMetadata != nullptr) {
        return true;
    }

    if ((srcPixelmap != nullptr) && (opts_.backgroundColor != 0) && !hasGainmap
        && IsFormatNotSupportTransparency(opts_.format)) {
        PixelFormat pixelFormat = srcPixelmap->GetPixelFormat();
        AlphaType alphaType = srcPixelmap->GetAlphaType();
        if (pixelFormat == PixelFormat::RGBA_8888 && alphaType != AlphaType::IMAGE_ALPHA_TYPE_OPAQUE) {
            return true;
        }
    }

    return false;
}

std::unique_ptr<PixelMap> ExtEncoder::DeepCopyPixelmap()
{
    int32_t errorCode = SUCCESS;
    std::unique_ptr<PixelMap> clonedPixelmap = pixelmap_->clone(errorCode);
    bool clonePixelmapFailed = errorCode != SUCCESS || clonedPixelmap == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(clonePixelmapFailed, nullptr,
        "ExtEncoder::DeepCopyPixelmap copy failed, errorCode=%{public}d", errorCode);

    auto srcExif = pixelmap_->GetExifMetadata();
    if (srcExif != nullptr) {
        auto clonedExif = srcExif->Clone();
        if (clonedExif != nullptr) {
            clonedPixelmap->SetExifMetadata(clonedExif);
        }
    }

    return clonedPixelmap;
}

std::unique_ptr<Picture> ExtEncoder::DeepCopyPicture()
{
    auto srcPicture = std::make_shared<Picture>(*picture_);

    std::vector<AuxiliaryPictureType> srcAuxTypes;
    std::vector<AuxiliaryPictureType> dstAuxTypes;
    const auto& allAuxTypes = ImageUtils::GetAllAuxiliaryPictureType();
    for (const auto& auxType : allAuxTypes) {
        if (picture_->GetAuxiliaryPicture(auxType) != nullptr) {
            srcAuxTypes.push_back(auxType);
            dstAuxTypes.push_back(auxType);
        }
    }

    std::vector<MetadataType> srcMetas;
    std::vector<MetadataType> dstMetas;
    if (picture_->GetMetadata(MetadataType::EXIF) != nullptr) {
        srcMetas.push_back(MetadataType::EXIF);
        dstMetas.push_back(MetadataType::EXIF);
    }

    std::unique_ptr<Picture> clonedPicture = Picture::DeepCopy(srcPicture,
        srcAuxTypes, srcMetas, dstAuxTypes, dstMetas, AuxiliaryPictureType::NONE);
    CHECK_ERROR_RETURN_RET_LOG(clonedPicture == nullptr, nullptr, "ExtEncoder::DeepCopyPicture DeepCopy failed");

    return clonedPicture;
}

uint32_t ExtEncoder::ProcessPixelmapEncodeControlParams()
{
    uint32_t ret = ProcessPixelmapMaxSize();
    CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ret,
        "ExtEncoder::ProcessPixelmapEncodeControlParams ProcessPixelmapMaxSize failed %{public}u", ret);

    ret = ProcessBackgroundColor(pixelmap_);
    CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ret,
        "ExtEncoder::ProcessPixelmapEncodeControlParams ProcessBackgroundColor failed %{public}u", ret);

    ret = ProcessRemoveGpsInfo();
    CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ret,
        "ExtEncoder::ProcessPixelmapEncodeControlParams ProcessRemoveGpsInfo failed %{public}u", ret);

    return SUCCESS;
}

uint32_t ExtEncoder::ProcessPictureEncodeControlParams()
{
    auto mainPixelmap = picture_->GetMainPixel();
    CHECK_DEBUG_RETURN_RET_LOG(mainPixelmap == nullptr, ERR_IMAGE_INVALID_PARAMETER,
        "ExtEncoder::ProcessPictureEncodeControlParams mainPixelmap is nullptr");

    uint32_t ret = ProcessPictureMaxSize();
    CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ret,
        "ExtEncoder::ProcessPictureEncodeControlParams ProcessPictureMaxSize failed %{public}u", ret);

    if (picture_->GetGainmapPixelMap() == nullptr) {
        ret = ProcessBackgroundColor(mainPixelmap.get());
        CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ret,
            "ExtEncoder::ProcessPictureEncodeControlParams ProcessBackgroundColor failed %{public}u", ret);
    } else {
        IMAGE_LOGW("ExtEncoder::ProcessPictureEncodeControlParams gainmap not supported, skip ProcessBackgroundColor");
    }

    ret = ProcessRemoveGpsInfo();
    CHECK_ERROR_RETURN_RET_LOG(ret != SUCCESS, ret,
        "ExtEncoder::ProcessPictureEncodeControlParams ProcessRemoveGpsInfo failed %{public}u", ret);

    return SUCCESS;
}

uint32_t ExtEncoder::ProcessPixelmapMaxSize()
{
    bool noPixelmapMaxSizeLimit = opts_.sizeLimit.maxSize.width <= 0 && opts_.sizeLimit.maxSize.height <= 0;
    CHECK_DEBUG_RETURN_RET_LOG(noPixelmapMaxSizeLimit, SUCCESS,
        "ExtEncoder::ProcessPixelmapMaxSize no maxSize limit, skip scaling");

    int32_t srcWidth = pixelmap_->GetWidth();
    int32_t srcHeight = pixelmap_->GetHeight();
    bool invalidPixelmapSize = srcWidth == 0 || srcHeight == 0;
    CHECK_ERROR_RETURN_RET_LOG(invalidPixelmapSize, ERR_IMAGE_INVALID_PARAMETER,
        "ExtEncoder::ProcessPixelmapMaxSize invalid image size (%{public}d, %{public}d)", srcWidth, srcHeight);

    int32_t maxWidth = opts_.sizeLimit.maxSize.width > 0 ? opts_.sizeLimit.maxSize.width : srcWidth;
    int32_t maxHeight = opts_.sizeLimit.maxSize.height > 0 ? opts_.sizeLimit.maxSize.height : srcHeight;
    bool withinPixelmapMaxSize = srcWidth <= maxWidth && srcHeight <= maxHeight;
    CHECK_DEBUG_RETURN_RET_LOG(withinPixelmapMaxSize, SUCCESS,
        "ExtEncoder::ProcessPixelmapMaxSize image size within max bounds, skip scaling");

    float scaleX = static_cast<float>(maxWidth) / srcWidth;
    float scaleY = static_cast<float>(maxHeight) / srcHeight;
    float scale = std::min(scaleX, scaleY);
    IMAGE_LOGI("ExtEncoder::ProcessPixelmapMaxSize scale image from (%{public}d, %{public}d) "
        "to fit maxSize(%{public}d, %{public}d), scale=%{public}f", srcWidth, srcHeight, maxWidth, maxHeight, scale);

    uint32_t scaleRet = pixelmap_->Scale(scale, scale, opts_.sizeLimit.antiAliasingLevel);
    CHECK_ERROR_RETURN_RET_LOG(scaleRet != SUCCESS, scaleRet,
        "ExtEncoder::ProcessPixelmapMaxSize scale failed %{public}u", scaleRet);
    return SUCCESS;
}

uint32_t ExtEncoder::ProcessPictureMaxSize()
{
    bool noPictureMaxSizeLimit = opts_.sizeLimit.maxSize.width <= 0 && opts_.sizeLimit.maxSize.height <= 0;
    CHECK_DEBUG_RETURN_RET_LOG(noPictureMaxSizeLimit, SUCCESS,
        "ExtEncoder::ProcessPictureMaxSize no maxSize limit, skip scaling");

    auto mainPixelmap = picture_->GetMainPixel();
    CHECK_ERROR_RETURN_RET_LOG(mainPixelmap == nullptr, ERR_IMAGE_INVALID_PARAMETER,
        "ExtEncoder::ProcessPictureMaxSize mainPixelmap is nullptr");

    int32_t srcWidth = mainPixelmap->GetWidth();
    int32_t srcHeight = mainPixelmap->GetHeight();
    bool invalidPictureSize = srcWidth == 0 || srcHeight == 0;
    CHECK_ERROR_RETURN_RET_LOG(invalidPictureSize, ERR_IMAGE_INVALID_PARAMETER,
        "ExtEncoder::ProcessPictureMaxSize invalid image size (%{public}d, %{public}d)", srcWidth, srcHeight);

    int32_t maxWidth = opts_.sizeLimit.maxSize.width > 0 ? opts_.sizeLimit.maxSize.width : srcWidth;
    int32_t maxHeight = opts_.sizeLimit.maxSize.height > 0 ? opts_.sizeLimit.maxSize.height : srcHeight;
    bool withinPictureMaxSize = srcWidth <= maxWidth && srcHeight <= maxHeight;
    CHECK_DEBUG_RETURN_RET_LOG(withinPictureMaxSize, SUCCESS,
        "ExtEncoder::ProcessPictureMaxSize image size within max bounds, skip scaling");

    float scaleX = static_cast<float>(maxWidth) / srcWidth;
    float scaleY = static_cast<float>(maxHeight) / srcHeight;
    float scale = std::min(scaleX, scaleY);
    IMAGE_LOGI("ExtEncoder::ProcessPictureMaxSize scale image from (%{public}d, %{public}d) "
        "to fit maxSize(%{public}d, %{public}d), scale=%{public}f", srcWidth, srcHeight, maxWidth, maxHeight, scale);

    uint32_t scaleRet = mainPixelmap->Scale(scale, scale, opts_.sizeLimit.antiAliasingLevel);
    CHECK_ERROR_RETURN_RET_LOG(scaleRet != SUCCESS, scaleRet,
        "ExtEncoder::ProcessPictureMaxSize mainPixelmap scale failed %{public}u", scaleRet);

    const auto& auxTypes = ImageUtils::GetAllAuxiliaryPictureType();
    for (const auto& auxType : auxTypes) {
        auto auxPicture = picture_->GetAuxiliaryPicture(auxType);
        if (auxPicture == nullptr) continue;
        auto auxPixelmap = auxPicture->GetContentPixel();
        if (auxPixelmap != nullptr) {
            scaleRet = auxPixelmap->Scale(scale, scale, opts_.sizeLimit.antiAliasingLevel);
            CHECK_ERROR_RETURN_RET_LOG(scaleRet != SUCCESS, ERR_IMAGE_ENCODE_FAILED,
                "ExtEncoder::ProcessPictureMaxSize auxPixelmap scale failed, type %{public}d", auxType);
        }
    }
    return SUCCESS;
}

uint32_t ExtEncoder::ProcessBackgroundColor(PixelMap* processPixelmap)
{
    bool skipBackgroundColor = !IsFormatNotSupportTransparency(opts_.format) || processPixelmap == nullptr;
    CHECK_ERROR_RETURN_RET(skipBackgroundColor, SUCCESS);

    CHECK_DEBUG_RETURN_RET_LOG(opts_.backgroundColor <= 0, SUCCESS,
        "ExtEncoder::ProcessBackgroundColor: backgroundColor use default black, skip");

    PixelFormat pixelFormat = processPixelmap->GetPixelFormat();
    AlphaType alphaType = processPixelmap->GetAlphaType();
    bool unsupportedBackgroundColor =
        pixelFormat != PixelFormat::RGBA_8888 || alphaType == AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    CHECK_INFO_RETURN_RET_LOG(unsupportedBackgroundColor, SUCCESS,
        "ExtEncoder::ProcessBackgroundColor: format %{public}d or alpha %{public}d not supported",
        pixelFormat, alphaType);

    uint8_t* pixels = const_cast<uint8_t*>(processPixelmap->GetPixels());
    CHECK_ERROR_RETURN_RET_LOG(pixels == nullptr, ERR_IMAGE_DATA_ABNORMAL,
        "ExtEncoder::ProcessBackgroundColor: GetPixels failed");

    uint64_t rowStride = static_cast<uint64_t>(processPixelmap->GetWidth() * RGBA8888_PIXEL_BYTES);
    if (processPixelmap->GetAllocatorType() == AllocatorType::DMA_ALLOC) {
        SurfaceBuffer* sbBuffer = reinterpret_cast<SurfaceBuffer*>(processPixelmap->GetFd());
        if (sbBuffer != nullptr) {
            rowStride = static_cast<uint64_t>(sbBuffer->GetStride());
        }
    }

    SkImageInfo skInfo = ToSkInfo(processPixelmap);
    SkBitmap bitmap;
    CHECK_ERROR_RETURN_RET(!bitmap.installPixels(skInfo, pixels, rowStride), ERR_IMAGE_DATA_ABNORMAL);

    uint32_t bgColor = static_cast<uint32_t>(opts_.backgroundColor);
    SkColor backgroundColor = SkColorSetRGB(SkColorGetR(bgColor), SkColorGetG(bgColor), SkColorGetB(bgColor));
    IMAGE_LOGI("ExtEncoder::ProcessBackgroundColor: input background color 0x%{public}X", backgroundColor);

    SkCanvas canvas(bitmap);
    SkPaint paint;
    paint.setBlendMode(SkBlendMode::kSrcOver);
    canvas.saveLayer(nullptr, &paint);
    canvas.drawColor(backgroundColor);
    canvas.drawImage(SkImages::RasterFromBitmap(bitmap), 0, 0);
    canvas.restore();

    return SUCCESS;
}

uint32_t ExtEncoder::ProcessRemoveGpsInfo()
{
    CHECK_DEBUG_RETURN_RET_LOG(opts_.needsPackGPS, SUCCESS,
        "ExtEncoder::ProcessRemoveGpsInfo needsPackGPS is true, keep GPS info");

    std::shared_ptr<ExifMetadata> exifMetadata = nullptr;
    if (picture_ != nullptr) {
        exifMetadata = picture_->GetExifMetadata();
    } else if (pixelmap_ != nullptr) {
        exifMetadata = pixelmap_->GetExifMetadata();
    }

    CHECK_DEBUG_RETURN_RET_LOG(exifMetadata == nullptr, SUCCESS,
        "ExtEncoder::ProcessRemoveGpsInfo no EXIF metadata, skip");

    CHECK_ERROR_RETURN_RET_LOG(!exifMetadata->RemoveGpsInfo(), ERR_IMAGE_ENCODE_FAILED,
        "ExtEncoder::ProcessRemoveGpsInfo RemoveGpsInfo failed");
    return SUCCESS;
}

static sptr<SurfaceBuffer> AllocSurfaceBuffer(int32_t width, int32_t height,
    uint32_t format = GRAPHIC_PIXEL_FMT_RGBA_8888)
{
    sptr<SurfaceBuffer> sb = SurfaceBuffer::Create();
    BufferRequestConfig requestConfig = {
        .width = width,
        .height = height,
        .strideAlignment = 0x8,
        .format = format,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA | BUFFER_USAGE_MEM_MMZ_CACHE,
        .timeout = 0,
    };
    GSError ret = sb->Alloc(requestConfig);
    CHECK_ERROR_RETURN_RET(ret != GSERROR_OK, nullptr);
    void* nativeBuffer = sb.GetRefPtr();
    int32_t err = ImageUtils::SurfaceBuffer_Reference(nativeBuffer);
    bool cond = err != OHOS::GSERROR_OK;
    CHECK_ERROR_RETURN_RET(cond, nullptr);
    return sb;
}

static bool CopyRgbaPixelsToSurfaceBuffer(PixelMap *pixelmap, const sptr<SurfaceBuffer> &surfaceBuffer,
    uint32_t width, uint32_t height)
{
    uint32_t dstStride = static_cast<uint32_t>(surfaceBuffer->GetStride());
    uint8_t* src = const_cast<uint8_t*>(pixelmap->GetPixels());
    uint8_t* dst = static_cast<uint8_t*>(surfaceBuffer->GetVirAddr());
    uint32_t dstSize = surfaceBuffer->GetSize();
    uint64_t srcStride = static_cast<uint64_t>(width) * NUM_4;
    if (static_cast<uint64_t>(dstSize) < static_cast<uint64_t>(dstStride) * height) {
        IMAGE_LOGE("SurfaceBuffer capacity insufficient.");
        return false;
    }

    for (uint32_t i = 0; i < height; i++) {
        if (memcpy_s(dst, dstSize, src, srcStride) != EOK) {
            IMAGE_LOGE("ConvertToSurfaceBuffer memcpy failed");
            return false;
        }
        dst += dstStride;
        dstSize -= dstStride;
        src += srcStride;
    }
    return true;
}

sptr<SurfaceBuffer> ExtEncoder::ConvertToSurfaceBuffer(PixelMap* pixelmap)
{
    CHECK_ERROR_RETURN_RET_LOG(pixelmap == nullptr, nullptr, "pixelmap is nullptr");
    bool cond = pixelmap->GetHeight() <= 0 || pixelmap->GetWidth() <= 0;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr,
        "pixelmap height:%{public}d or width:%{public}d error", pixelmap->GetHeight(), pixelmap->GetWidth());
    uint32_t height = static_cast<uint32_t>(pixelmap->GetHeight());
    uint32_t width = static_cast<uint32_t>(pixelmap->GetWidth());
    PixelFormat format = pixelmap->GetPixelFormat();
    IMAGE_LOGD("ExtEncoder::ConvertToSurfaceBuffer format is %{public}d", format);
    auto formatSearch = SURFACE_FORMAT_MAP.find(format);
    CHECK_ERROR_RETURN_RET_LOG(formatSearch == SURFACE_FORMAT_MAP.end(), nullptr,
        "format:[%{public}d] is not in SURFACE_FORMAT_MAP", format);
    sptr<SurfaceBuffer> surfaceBuffer = AllocSurfaceBuffer(width, height, formatSearch->second);
    CHECK_ERROR_RETURN_RET_LOG(surfaceBuffer == nullptr, nullptr,
        "ConvertToSurfaceBuffer surfaceBuffer is nullptr failed");
    // AllocSurfaceBuffer already took one manual SurfaceBuffer_Reference: every failure exit below has to
    // release it, the success path keeps it for the caller (collector or encode flow) to release later.
    if (surfaceBuffer->GetStride() < 0) {
        IMAGE_LOGE("ConvertToSurfaceBuffer surfaceBuffer stride is invalid");
        ImageUtils::SurfaceBuffer_Unreference(surfaceBuffer.GetRefPtr());
        return nullptr;
    }

    if (format == PixelFormat::NV12 || format == PixelFormat::NV21) {
        if (!ImageUtils::CopyYuvPixelMapToSurfaceBuffer(pixelmap, surfaceBuffer)) {
            IMAGE_LOGE("ConvertToSurfaceBuffer memcpy failed");
            ImageUtils::SurfaceBuffer_Unreference(surfaceBuffer.GetRefPtr());
            return nullptr;
        }
    } else if (format == PixelFormat::RGBA_8888) {
        if (!CopyRgbaPixelsToSurfaceBuffer(pixelmap, surfaceBuffer, width, height)) {
            ImageUtils::SurfaceBuffer_Unreference(surfaceBuffer.GetRefPtr());
            return nullptr;
        }
    }

    ImageUtils::FlushSurfaceBuffer(surfaceBuffer);
    return surfaceBuffer;
}

// Buffers created by AllocSurfaceBuffer own one manual SurfaceBuffer_Reference (see
// ImageUtils::SurfaceBuffer_Reference) on top of the sptr reference. The owner flow has to release that
// manual reference once the buffer is no longer consumed; this collector does it for every registered
// buffer at scope exit, so early returns cannot leak it.
class SurfaceBufferRefCollector {
public:
    SurfaceBufferRefCollector() = default;
    ~SurfaceBufferRefCollector()
    {
        Release();
    }
    SurfaceBufferRefCollector(const SurfaceBufferRefCollector &) = delete;
    SurfaceBufferRefCollector &operator=(const SurfaceBufferRefCollector &) = delete;

    void Add(const sptr<SurfaceBuffer> &buffer)
    {
        if (buffer != nullptr) {
            buffers_.push_back(buffer);
        }
    }

    void Release()
    {
        for (auto &buffer : buffers_) {
            ImageUtils::SurfaceBuffer_Unreference(buffer.GetRefPtr());
        }
        buffers_.clear();
    }

private:
    std::vector<sptr<SurfaceBuffer>> buffers_;
};

sptr<SurfaceBuffer> ExtEncoder::ConvertPixelMapToDmaBuffer(std::shared_ptr<PixelMap> pixelmap, bool &ownedReference)
{
    sptr<SurfaceBuffer> surfaceBuffer;
    ownedReference = false;
    if (pixelmap->GetAllocatorType() != AllocatorType::DMA_ALLOC || pixelmap->GetNoPaddingUsage()) {
        surfaceBuffer = ConvertToSurfaceBuffer(pixelmap.get());
        // ConvertToSurfaceBuffer releases the manual reference itself when it fails.
        ownedReference = surfaceBuffer != nullptr;
    } else {
        // Borrowed DMA buffer: only the sptr reference is taken, it must not be unreferenced here.
        surfaceBuffer = sptr<SurfaceBuffer>(reinterpret_cast<SurfaceBuffer*>(pixelmap->GetFd()));
        ImageUtils::FlushSurfaceBuffer(surfaceBuffer);
    }
    return surfaceBuffer;
}

static void FreeBaseAndGainMapSurfaceBuffer(sptr<SurfaceBuffer>& base, sptr<SurfaceBuffer>& gainMap)
{
    ImageUtils::SurfaceBuffer_Unreference(base.GetRefPtr());
    ImageUtils::SurfaceBuffer_Unreference(gainMap.GetRefPtr());
}

// HDRVividExtendMetadata embeds std::vector members, so the raw metadata bytes must never be copied over a
// live object: the vector internals would be replaced by pointers taken from those bytes and released when
// the vectors are reset or destroyed. Copy only the byte ranges that do not belong to the vectors.
static bool CopyExtendMetadataScalars(const std::vector<uint8_t>& src, HDRVividExtendMetadata& dst)
{
    const HDRVividExtendMetadata layout = {};
    const uint8_t* layoutBase = reinterpret_cast<const uint8_t*>(&layout);
    uint8_t* dstBase = reinterpret_cast<uint8_t*>(&dst);
    const size_t vectorSize = sizeof(std::vector<unsigned char>);
    const size_t vectorOffsets[] = {
        static_cast<size_t>(reinterpret_cast<const uint8_t*>(&layout.gainmapColorMeta.enhanceICC) - layoutBase),
        static_cast<size_t>(reinterpret_cast<const uint8_t*>(&layout.gainmapColorMeta.combineMapping) - layoutBase),
        static_cast<size_t>(reinterpret_cast<const uint8_t*>(&layout.baseColorMeta.baseICC) - layoutBase),
        static_cast<size_t>(reinterpret_cast<const uint8_t*>(&layout.baseColorMeta.baseMapping) - layoutBase),
    };
    const size_t copySize = std::min(sizeof(HDRVividExtendMetadata), src.size());
    size_t copied = 0;
    for (size_t vectorOffset : vectorOffsets) {
        const size_t end = std::min(vectorOffset, copySize);
        if (copied < end && memcpy_s(dstBase + copied, sizeof(HDRVividExtendMetadata) - copied,
            src.data() + copied, end - copied) != EOK) {
            return false;
        }
        copied = std::min(vectorOffset + vectorSize, sizeof(HDRVividExtendMetadata));
    }
    if (copied < copySize && memcpy_s(dstBase + copied, sizeof(HDRVividExtendMetadata) - copied,
        src.data() + copied, copySize - copied) != EOK) {
        return false;
    }
    return true;
}

static HdrMetadata GetHdrMetadata(sptr<SurfaceBuffer>& hdr, sptr<SurfaceBuffer>& gainmap)
{
    std::vector<uint8_t> dynamicMetadata = {};
    VpeUtils::GetSbDynamicMetadata(hdr, dynamicMetadata);
    std::vector<uint8_t> staticMetadata = {};
    VpeUtils::GetSbStaticMetadata(hdr, staticMetadata);
    HdrMetadata metadata = {
        .staticMetadata = staticMetadata,
        .dynamicMetadata = dynamicMetadata
    };
    std::vector<uint8_t> extendMetadataVec = {};
    VpeUtils::GetSbDynamicMetadata(gainmap, extendMetadataVec);
    if (extendMetadataVec.size() != sizeof(HDRVividExtendMetadata)) {
        metadata.extendMetaFlag = false;
        return metadata;
    }
    if (!CopyExtendMetadataScalars(extendMetadataVec, metadata.extendMeta)) {
        metadata.extendMetaFlag = false;
    } else {
        metadata.extendMetaFlag = true;
    }
    return metadata;
}

uint32_t ExtEncoder::EncodeImageBySurfaceBuffer(sptr<SurfaceBuffer>& surfaceBuffer, SkImageInfo info,
    bool needExif, SkWStream& outputStream)
{
    SkBitmap bitmap;
    ImageInfo imageInfo;
    uint64_t rowStride = 0;
    CHECK_ERROR_RETURN_RET_LOG(surfaceBuffer == nullptr, ERR_IMAGE_INVALID_PARAMETER,
        "EncodeImageBySurfaceBuffer failed, surfaceBuffer is nullptr");
    auto pixels = surfaceBuffer->GetVirAddr();
    CHECK_ERROR_RETURN_RET_LOG(pixels == nullptr, ERR_IMAGE_INVALID_PARAMETER,
        "EncodeImageBySurfaceBuffer failed, pixels is nullptr");
    /* do hardwareEncode first, if fail then soft encode*/
    bool cond = HardwareEncode(outputStream, needExif);
    CHECK_DEBUG_RETURN_RET_LOG(cond, SUCCESS, "HardwareEncode Success return");
    IMAGE_LOGD("HardwareEncode failed or not Supported");

    pixelmap_->GetImageInfo(imageInfo);
    /* use hispeed encode jpeg, if fail then use skia encode*/
    cond = HispeedEncode(outputStream, pixelmap_, needExif, info);
    CHECK_DEBUG_RETURN_RET_LOG(cond, SUCCESS, "HispeedEncode Success return");
    IMAGE_LOGD("EncodeImageBySurfaceBuffer: HispeedEncode failed or not Supported");

    cond = !PixelYuvUtils::CheckWidthAndHeightMult(imageInfo.size.width, imageInfo.size.height, RGBA_BIT_DEPTH);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "EncodeImageBySurfaceBuffer size overflow width(%{public}d), height(%{public}d)",
        imageInfo.size.width, imageInfo.size.height);
    std::unique_ptr<uint8_t[]> dstData;
    if (IsYuvImage(imageInfo.pixelFormat)) {
        IMAGE_LOGD("EncodeImageBySurfaceBuffer: YUV format, convert to RGB first");
        dstData = std::make_unique<uint8_t[]>(imageInfo.size.width * imageInfo.size.height * RGBA_BIT_DEPTH);
        cond = dstData == nullptr;
        CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED, "Memory allocate fail");
        cond = YuvToRgbaSkInfo(imageInfo, info, dstData.get(), pixelmap_) != SUCCESS;
        CHECK_DEBUG_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED, "YUV format, convert to RGB fail");
        pixels = dstData.get();
        rowStride = info.minRowBytes64();
    } else {
        rowStride = static_cast<uint64_t>(surfaceBuffer->GetStride());
    }
    cond = !bitmap.installPixels(info, pixels, rowStride);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED,
        "ExtEncoder::EncodeImageBySurfaceBuffer to SkBitmap failed");
    return EncodeImageByBitmap(bitmap, needExif, outputStream);
}

sk_sp<SkData> ExtEncoder::GetImageEncodeData(sptr<SurfaceBuffer>& surfaceBuffer, SkImageInfo info, bool needExif)
{
    SkDynamicMemoryWStream stream;
    CHECK_ERROR_RETURN_RET(EncodeImageBySurfaceBuffer(surfaceBuffer, info, needExif, stream) != SUCCESS, nullptr);
    return stream.detachAsData();
}

void ExtEncoder::SetHdrColorSpaceType(sptr<SurfaceBuffer>& surfaceBuffer)
{
    if (pixelmap_ == nullptr) {
        IMAGE_LOGI("SetHdrColorSpaceType pixelmap_ is nullptr");
        return;
    }
    CM_ColorSpaceType colorspaceType;
    if (!VpeUtils::GetSbColorSpaceType(surfaceBuffer, colorspaceType)) {
        IMAGE_LOGW("SetHdrColorSpaceType GetSbColorSpaceType failed");
        return;
    }
    if (((static_cast<uint32_t>(colorspaceType)) & CM_PRIMARIES_MASK) != COLORPRIMARIES_BT2020) {
#ifdef IMAGE_COLORSPACE_FLAG
        ColorManager::ColorSpaceName colorspace = pixelmap_->InnerGetGrColorSpace().GetColorSpaceName();
        IMAGE_LOGI("ExtEncoder SetHdrColorSpaceType, color is %{public}d", colorspace);
        colorspaceType = ColorUtils::ConvertToCMColor(colorspace);
        VpeUtils::SetSbColorSpaceType(surfaceBuffer, colorspaceType);
#endif
    }
}

static bool DecomposeImage(VpeSurfaceBuffers& buffers, HdrMetadata& metadata, bool onlySdr, bool sdrIsSRGB = false)
{
    VpeUtils::SetSbMetadataType(buffers.sdr, CM_IMAGE_HDR_VIVID_DUAL);
    VpeUtils::SetSbColorSpaceType(buffers.sdr, sdrIsSRGB ? CM_SRGB_FULL : CM_P3_FULL);
    std::unique_ptr<VpeUtils> utils = std::make_unique<VpeUtils>();
    int32_t res;
    if (onlySdr) {
        bool cond = buffers.hdr == nullptr || buffers.sdr == nullptr;
        CHECK_ERROR_RETURN_RET(cond, false);
        res = utils->ColorSpaceConverterImageProcess(buffers.hdr, buffers.sdr);
    } else {
        VpeUtils::SetSbMetadataType(buffers.gainmap, CM_METADATA_NONE);
        VpeUtils::SetSbColorSpaceType(buffers.gainmap, sdrIsSRGB ? CM_SRGB_FULL : CM_P3_FULL);
        res = utils->ColorSpaceConverterDecomposeImage(buffers);
    }
    bool cond = res != VPE_ERROR_OK;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "DecomposeImage [%{public}d] failed, res = %{public}d", onlySdr, res);
    if (!onlySdr) {
        metadata = GetHdrMetadata(buffers.hdr, buffers.gainmap);
    }
    return true;
}

static SkImageInfo GetSkInfo(PixelMap* pixelMap, bool isGainmap, bool isSRGB = false)
{
    ImageInfo info;
    pixelMap->GetImageInfo(info);
    SkColorType colorType = kRGBA_8888_SkColorType;
    SkAlphaType alphaType = ImageTypeConverter::ToSkAlphaType(info.alphaType);
    if (alphaType == SkAlphaType::kUnknown_SkAlphaType) {
        alphaType = SkAlphaType::kOpaque_SkAlphaType;
    }
    sk_sp<SkColorSpace> colorSpace =
        SkColorSpace::MakeRGB(SkNamedTransferFn::kSRGB, isSRGB ? SkNamedGamut::kSRGB : SkNamedGamut::kDisplayP3);
    int32_t width = info.size.width;
    int32_t height = info.size.height;
    if (isGainmap) {
        const int halfSizeDenominator = 2;
        width = width / halfSizeDenominator;
        height = height / halfSizeDenominator;
#ifdef IMAGE_COLORSPACE_FLAG
        if (pixelMap->InnerGetGrColorSpacePtr() != nullptr &&
            pixelMap->InnerGetGrColorSpace().GetColorSpaceName() != ColorManager::ColorSpaceName::NONE) {
            colorSpace = pixelMap->InnerGetGrColorSpacePtr()->ToSkColorSpace();
            skcms_CICP cicp;
            ColorUtils::ColorSpaceGetCicp(pixelMap->InnerGetGrColorSpace().GetColorSpaceName(),
#ifdef USE_M133_SKIA
            cicp.color_primaries, cicp.transfer_characteristics, cicp.matrix_coefficients, cicp.video_full_range_flag);
#else
            cicp.colour_primaries, cicp.transfer_characteristics, cicp.matrix_coefficients, cicp.full_range_flag);
#endif
            colorSpace->SetIccCicp(cicp);
        }
#endif
    }
    return SkImageInfo::Make(width, height, colorType, alphaType, colorSpace);
}

static SkImageInfo GetSkInfo(PixelMap* pixelMap, bool isGainmap, sk_sp<SkColorSpace>& colorSpace)
{
    ImageInfo info;
    pixelMap->GetImageInfo(info);
    SkColorType colorType = kRGBA_8888_SkColorType;
    SkAlphaType alphaType = ImageTypeConverter::ToSkAlphaType(info.alphaType);
    if (alphaType == SkAlphaType::kUnknown_SkAlphaType) {
        alphaType = SkAlphaType::kOpaque_SkAlphaType;
    }
    int32_t width = info.size.width;
    int32_t height = info.size.height;
    if (isGainmap) {
        const int halfSizeDenominator = 2;
        width = width / halfSizeDenominator;
        height = height / halfSizeDenominator;
    }
    return SkImageInfo::Make(width, height, colorType, alphaType, colorSpace);
}

uint32_t ExtEncoder::EncodeSingleVivid(ExtWStream& outputStream)
{
    return ERR_IMAGE_INVALID_PARAMETER;
}

#ifdef HEIF_HW_ENCODE_ENABLE
// format: enum + struct
static bool FillLitePropertyItem(std::vector<uint8_t>& properties, size_t& offset, PropertyType type,
    const void* payloadData, size_t payloadSize)
{
    uint8_t* memData = properties.data();
    bool cond = memData == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "FillLitePropertyItem memData is nullptr");
    size_t memSize = properties.size();
    size_t typeSize = sizeof(type);
    size_t endOffset = offset + typeSize + payloadSize;
    cond = endOffset > memSize;
    CHECK_ERROR_RETURN_RET_LOG(cond, false,
        "FillLitePropertyItem, endOffset[%{public}ld] over memSize[%{public}ld]", endOffset, memSize);
    bool res = memcpy_s(memData + offset, memSize - offset, &type, typeSize) == EOK &&
        memcpy_s(memData + offset + typeSize, memSize - offset - typeSize, payloadData, payloadSize) == EOK;
    if (res) {
        offset = endOffset;
    }
    return res;
}

// format: enum + strlen + str
static bool FillLitePropertyItemByString(std::vector<uint8_t>& properties, size_t& offset, PropertyType type,
    std::string& payloadString)
{
    uint8_t* memData = properties.data();
    bool cond = memData == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s memData is nullptr", __func__);
    size_t memSize = properties.size();
    cond = payloadString == "";
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s failed, payloadString is Null", __func__);
    size_t lenSize = UINT32_BYTES_NUM;
    size_t strLen = payloadString.length();
    size_t typeSize = sizeof(type);
    size_t endOffset = offset + typeSize + lenSize + strLen;
    cond = endOffset >= memSize;
    CHECK_ERROR_RETURN_RET_LOG(cond, false,
        "%{public}s failed, offset[%{public}ld] over memSize[%{public}ld]", __func__, offset, memSize);
    size_t capacitySize = memSize - offset;
    const char* payloadData = payloadString.data();
    bool res = memcpy_s(memData + offset, capacitySize, &type, typeSize) == EOK &&
        memcpy_s(memData + offset + typeSize, capacitySize - typeSize, &strLen, lenSize) == EOK &&
        memcpy_s(memData + offset + typeSize + lenSize, capacitySize - typeSize - lenSize, payloadData, strLen) == EOK;
    properties[endOffset] = '\0';

    if (res) {
        offset = endOffset + PLACE_HOLDER_LENGTH;
    }
    return res;
}

std::shared_ptr<ImageItem> ExtEncoder::AssembleHdrBaseImageItem(sptr<SurfaceBuffer>& surfaceBuffer,
    ColorManager::ColorSpaceName color, HdrMetadata& metadata, const PlEncodeOptions& opts)
{
    bool cond = surfaceBuffer == nullptr;
    CHECK_INFO_RETURN_RET_LOG(cond, nullptr, "AssembleHdrBaseImageItem surfaceBuffer is nullptr");
    auto item = std::make_shared<ImageItem>();
    item->id = PRIMARY_IMAGE_ITEM_ID;
    item->isPrimary = true;
    item->isHidden = false;
    item->compressType = COMPRESS_TYPE_HEVC;
    item->quality = opts.quality;
    item->pixelBuffer = sptr<NativeBuffer>::MakeSptr(surfaceBuffer->GetBufferHandle());
    item->sharedProperties.fd = INVALID_FD;
    item->pixelSharedBuffer.fd = INVALID_FD;
    ColourInfo colorInfo;
    GetColourInfo(color, colorInfo);
    ContentLightLevel light;
    MasteringDisplayColourVolume colour;
    bool hasLight = GetStaticMetadata(metadata, colour, light);
    uint32_t propertiesSize = 0;
    propertiesSize +=
        (sizeof(PropertyType::COLOR_TYPE) + sizeof(ColorType) + sizeof(PropertyType::COLOR_INFO) + sizeof(ColourInfo));
    if (hasLight) {
        propertiesSize += (sizeof(PropertyType::CONTENT_LIGHT_LEVEL) + sizeof(ContentLightLevel));
    }
    if (opts.c2paDataSize > 0) {
        propertiesSize += (sizeof(PropertyType) + sizeof(uint32_t));
    }
    item->liteProperties.resize(propertiesSize);
    size_t offset = 0;
    CHECK_ERROR_RETURN_RET(!FillNclxColorProperty(item, offset, colorInfo), nullptr);
    bool fillContentLightLevelFailed = hasLight && (!FillLitePropertyItem(item->liteProperties, offset,
        PropertyType::CONTENT_LIGHT_LEVEL, &colour, sizeof(ContentLightLevel)));
    CHECK_ERROR_RETURN_RET(fillContentLightLevelFailed, nullptr);
    if (opts.c2paDataSize > 0) {
        uint32_t c2paSize = opts.c2paDataSize;
        bool fillC2paFailed = !FillLitePropertyItem(item->liteProperties, offset,
            static_cast<PropertyType>(OMX_IndexParamC2paSignSize), &c2paSize, sizeof(c2paSize));
        CHECK_ERROR_RETURN_RET(fillC2paFailed, nullptr);
    }
    return item;
}

std::shared_ptr<ImageItem> ExtEncoder::AssembleGainmapImageItem(sptr<SurfaceBuffer>& surfaceBuffer,
    ColorManager::ColorSpaceName color, const PlEncodeOptions &opts)
{
    bool cond = surfaceBuffer == nullptr;
    CHECK_INFO_RETURN_RET_LOG(cond, nullptr, "AssembleGainmapImageItem surfacebuffer is nullptr");
    auto item = std::make_shared<ImageItem>();
    item->id = GAINMAP_IMAGE_ITEM_ID;
    item->itemName = GAINMAP_IMAGE_ITEM_NAME;
    item->isPrimary = false;
    item->isHidden = true;
    item->compressType = COMPRESS_TYPE_HEVC;
    auto auxQIter = opts.auxiliaryPictureQuality.find(AuxiliaryPictureType::GAINMAP);
    item->quality = (auxQIter != opts.auxiliaryPictureQuality.end() && auxQIter->second > 0) ?
        auxQIter->second : opts.quality;
    IMAGE_LOGD("AssembleGainmapImageItem: quality=%{public}u (auxQIter found=%{public}d, opts.quality=%{public}u)",
        item->quality, auxQIter != opts.auxiliaryPictureQuality.end(), opts.quality);
    item->sharedProperties.fd = INVALID_FD;
    item->pixelSharedBuffer.fd = INVALID_FD;
    item->pixelBuffer = sptr<NativeBuffer>::MakeSptr(surfaceBuffer->GetBufferHandle());
    ColourInfo colorInfo;
    GetColourInfo(color, colorInfo);
    uint32_t propertiesSize = 0;
    propertiesSize +=
        (sizeof(PropertyType::COLOR_TYPE) + sizeof(ColorType) + sizeof(PropertyType::COLOR_INFO) + sizeof(ColourInfo));
    item->liteProperties.resize(propertiesSize);
    size_t offset = 0;
    cond = !FillNclxColorProperty(item, offset, colorInfo);
    CHECK_ERROR_RETURN_RET(cond, nullptr);
    return item;
}

uint32_t ExtEncoder::AssembleHeifHdrPicture(
    sptr<SurfaceBuffer>& mainSptr, bool sdrIsSRGB, std::vector<ImageItem>& inputImgs)
{
    auto gainPixelMap = picture_->GetGainmapPixelMap();
    bool cond = gainPixelMap == nullptr || gainPixelMap->GetAllocatorType() != AllocatorType::DMA_ALLOC;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "%{public}s, the gainPixelMap is nullptr or gainPixelMap is nonDMA", __func__);
    sptr<SurfaceBuffer> gainMapSptr(reinterpret_cast<SurfaceBuffer*>(gainPixelMap->GetFd()));
    ImageUtils::FlushSurfaceBuffer(gainMapSptr);
    HdrMetadata metadata = GetHdrMetadata(mainSptr, gainMapSptr);

    ColorManager::ColorSpaceName colorspaceName =
        sdrIsSRGB ? ColorManager::ColorSpaceName::SRGB : ColorManager::ColorSpaceName::DISPLAY_P3;
    std::shared_ptr<ImageItem> primaryItem = AssembleHdrBaseImageItem(mainSptr, colorspaceName, metadata, opts_);
    cond = primaryItem == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s, get primary image failed", __func__);
    inputImgs.push_back(*primaryItem);
    std::shared_ptr<ImageItem> gainmapItem = AssembleGainmapImageItem(gainMapSptr, colorspaceName, opts_);
    cond = gainmapItem == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "%{public}s, get gainmap image item failed", __func__);
    inputImgs.push_back(*gainmapItem);
    ColorManager::ColorSpaceName tmapColor = picture_->GetMainPixel()->InnerGetGrColorSpace().GetColorSpaceName();
    std::shared_ptr<ImageItem> tmapItem = AssembleTmapImageItem(tmapColor, metadata, opts_);
    cond = tmapItem == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s, get tmap image item failed", __func__);
    inputImgs.push_back(*tmapItem);
    return SUCCESS;
}

GSError ExtEncoder::HwSetColorSpaceData(Media::PixelMap* pixelmap, sptr<SurfaceBuffer>& buffer)
{
    bool cond = (buffer == nullptr || pixelmap == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, GSERROR_NO_BUFFER, "HwSetColorSpaceData buffer or pixelmap is nullptr");
    auto colorSpacename = pixelmap->InnerGetGrColorSpace().GetColorSpaceName();
    auto colorSpaceSearch = ColorUtils::COLORSPACE_NAME_TO_COLORINFO_MAP.find(colorSpacename);
    CM_ColorSpaceInfo colorSpaceInfo =
        (colorSpaceSearch != ColorUtils::COLORSPACE_NAME_TO_COLORINFO_MAP.end()) ? colorSpaceSearch->second :
        CM_ColorSpaceInfo {COLORPRIMARIES_BT601_P, TRANSFUNC_BT709, MATRIX_BT601_P, RANGE_FULL};
    std::vector<uint8_t> colorSpaceInfoVec;
    auto ret = MetadataManager::ConvertMetadataToVec(colorSpaceInfo, colorSpaceInfoVec);
    cond = ret != GSERROR_OK;
    CHECK_ERROR_RETURN_RET(cond, ret);

    IMAGE_LOGI("Encode colorspace, Primaries:%{public}d, TransFunc:%{public}d, Matrix:%{public}d, Range:%{public}d",
        colorSpaceInfo.primaries, colorSpaceInfo.transfunc,
        colorSpaceInfo.matrix, colorSpaceInfo.range);
    return buffer->SetMetadata(ATTRKEY_COLORSPACE_INFO, colorSpaceInfoVec);
}

uint32_t ExtEncoder::AssembleSdrImageItem(
    sptr<SurfaceBuffer>& surfaceBuffer, SkImageInfo sdrInfo, std::vector<ImageItem>& inputImgs)
{
    bool cond = surfaceBuffer == nullptr;
    CHECK_INFO_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s surfaceBuffer is nullptr", __func__);
    ImageItem item;
#ifdef USE_M133_SKIA
    sk_sp<SkData> iccProfile = icc_from_color_space(sdrInfo, nullptr, nullptr);
#else
    sk_sp<SkData> iccProfile = icc_from_color_space(sdrInfo);
#endif
    cond = !AssembleICCImageProperty(iccProfile, item.sharedProperties);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "%{public}s AssembleICCImageProperty failed", __func__);
    item.id = PRIMARY_IMAGE_ITEM_ID;
    auto mainPixelMap = picture_->GetMainPixel();
    cond = !mainPixelMap;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_DATA_ABNORMAL, "MainPixelMap is nullptr");
    auto ret = HwSetColorSpaceData(mainPixelMap.get(), surfaceBuffer);
    cond = (ret != GSERROR_OK);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "HwSetColorSpaceInfo GetMetadata failed");
    item.pixelBuffer = sptr<NativeBuffer>::MakeSptr(surfaceBuffer->GetBufferHandle());
    item.isPrimary = true;
    item.isHidden = false;
    item.compressType = COMPRESS_TYPE_HEVC;
    item.quality = opts_.quality;
    uint32_t litePropertiesSize = (sizeof(PropertyType::COLOR_TYPE) + sizeof(ColorType));
    if (opts_.c2paDataSize > 0) {
        litePropertiesSize += (sizeof(PropertyType) + sizeof(uint32_t));
    }
    item.liteProperties.resize(litePropertiesSize);
    size_t offset = 0;
    ColorType colorType = ColorType::RICC;
    cond = !FillLitePropertyItem(item.liteProperties, offset, PropertyType::COLOR_TYPE, &colorType, sizeof(ColorType));
    CHECK_INFO_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s Fill color type failed", __func__);
    if (opts_.c2paDataSize > 0) {
        uint32_t c2paSize = opts_.c2paDataSize;
        cond = !FillLitePropertyItem(item.liteProperties, offset,
            static_cast<PropertyType>(OMX_IndexParamC2paSignSize), &c2paSize, sizeof(c2paSize));
        CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
            "%{public}s Fill c2pa size failed", __func__);
    }
    inputImgs.push_back(item);
    return SUCCESS;
}

uint32_t ExtEncoder::AssembleHeifThumbnail(std::vector<ImageItem>& inputImgs,
    SurfaceBufferRefCollector& refCollector)
{
    bool cond = picture_ == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s picture_ is nullptr", __func__);
    auto thumbnail = picture_->GetAuxiliaryPicture(AuxiliaryPictureType::THUMBNAIL);
    cond = !thumbnail || !thumbnail->GetContentPixel();
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s The thumbnail is nullptr", __func__);
    HeifEncodeItemInfo itemInfo = HEIF_AUX_PIC_INFO_MAPPING.at(AuxiliaryPictureType::THUMBNAIL);

    auto item = InitAuxiliaryImageItem(itemInfo.itemId, itemInfo.itemName, AuxiliaryPictureType::THUMBNAIL);
    bool sdrIsSRGB = thumbnail->GetContentPixel()->GetToSdrColorSpaceIsSRGB();
    SkImageInfo thumbnailInfo = GetSkInfo(thumbnail->GetContentPixel().get(), false, sdrIsSRGB);
#ifdef USE_M133_SKIA
    sk_sp<SkData> iccProfile = icc_from_color_space(thumbnailInfo, nullptr, nullptr);
#else
    sk_sp<SkData> iccProfile = icc_from_color_space(thumbnailInfo);
#endif
    cond = !AssembleICCImageProperty(iccProfile, item.sharedProperties);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "%{public}s AssembleICCImageProperty failed", __func__);
    bool ownedReference = false;
    sptr<SurfaceBuffer> thumbnailSptr = ConvertPixelMapToDmaBuffer(thumbnail->GetContentPixel(), ownedReference);
    cond = thumbnailSptr == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s thumbnailSptr is nullptr", __func__);
    if (ownedReference) {
        refCollector.Add(thumbnailSptr);
    }
    // Thumbnail should always be SDR, clear any HDR metadata
    VpeUtils::SetSbColorSpaceType(thumbnailSptr, sdrIsSRGB ? CM_SRGB_FULL : CM_P3_FULL);
    VpeUtils::SetSbMetadataType(thumbnailSptr, CM_METADATA_NONE);
    item.pixelBuffer = sptr<NativeBuffer>::MakeSptr(thumbnailSptr->GetBufferHandle());
    std::string auxTypeStr = itemInfo.itemType;

    uint32_t litePropertiesSize =
        sizeof(PropertyType::AUX_TYPE) + UINT32_BYTES_NUM + auxTypeStr.length() + PLACE_HOLDER_LENGTH;
    litePropertiesSize += (sizeof(PropertyType::COLOR_TYPE) + sizeof(ColorType));
    item.liteProperties.resize(litePropertiesSize);
    size_t offset = 0;
    cond = !FillLitePropertyItemByString(item.liteProperties, offset, PropertyType::AUX_TYPE, auxTypeStr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s Fill auxiliary type failed", __func__);
    ColorType colorType = ColorType::RICC;
    cond = !FillLitePropertyItem(item.liteProperties, offset, PropertyType::COLOR_TYPE, &colorType, sizeof(ColorType));
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s Fill color type failed", __func__);
    inputImgs.push_back(item);
    return SUCCESS;
}

uint32_t ExtEncoder::AssembleHeifAuxiliaryPicture(std::vector<ImageItem>& inputImgs, std::vector<ItemRef>& refs,
    std::vector<MetaItem>& inputMetas, SurfaceBufferRefCollector& refCollector)
{
    ImageFuncTimer imageFuncTimer("%s enter", __func__);
    bool cond = !picture_;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "picture_ is nullptr");
    static constexpr AuxiliaryPictureType TARGET_AUX_TYPES[] = {
        AuxiliaryPictureType::DEPTH_MAP, AuxiliaryPictureType::UNREFOCUS_MAP,
        AuxiliaryPictureType::LINEAR_MAP, AuxiliaryPictureType::FRAGMENT_MAP,
        AuxiliaryPictureType::SNAP_MAP, AuxiliaryPictureType::SNAP_GAINMAP,
        AuxiliaryPictureType::PAN_MAP, AuxiliaryPictureType::PAN_GAINMAP,
        AuxiliaryPictureType::THUMBNAIL, AuxiliaryPictureType::LHDR_GAINMAP,
        AuxiliaryPictureType::DEPTH_IMAGE, AuxiliaryPictureType::LINEAR_IMAGE,
    };
    for (auto type : TARGET_AUX_TYPES) {
        if (!picture_->HasAuxiliaryPicture(type)) {
            continue;
        }
        ProcessHeifAuxiliary(type, inputImgs, refs, inputMetas, refCollector);
    }
    return SUCCESS;
}

void ExtEncoder::ProcessHeifAuxiliary(AuxiliaryPictureType type, std::vector<ImageItem>& inputImgs,
    std::vector<ItemRef>& refs, std::vector<MetaItem>& inputMetas, SurfaceBufferRefCollector& refCollector)
{
    CHECK_ERROR_RETURN_LOG(picture_ == nullptr, "picture_ is nullptr");
    auto handleResult = [&](uint32_t result) {
        if (result == SUCCESS) {
            AssembleAuxiliaryRefItem(type, refs);
            TryInjectAuxiliaryXmp(type, inputImgs, inputMetas, refs);
        } else {
            IMAGE_LOGE("%{public}s auxiliaryPictureType:%{public}d assemble fail", __func__, type);
        }
    };
    switch (type) {
        case AuxiliaryPictureType::DEPTH_MAP:
        case AuxiliaryPictureType::LINEAR_MAP:
            handleResult(AssembleHeifAuxiliaryNoncodingMap(inputImgs, type));
            break;
        case AuxiliaryPictureType::DEPTH_IMAGE:
        case AuxiliaryPictureType::LINEAR_IMAGE:
            handleResult(AssembleHeifDepthOrLinearMap(inputImgs, type, refCollector));
            break;
        case AuxiliaryPictureType::UNREFOCUS_MAP:
            handleResult(AssembleHeifUnrefocusMap(inputImgs, refCollector));
            break;
        case AuxiliaryPictureType::FRAGMENT_MAP:
            handleResult(AssembleHeifFragmentMap(inputImgs, refCollector));
            break;
        case AuxiliaryPictureType::THUMBNAIL:
            handleResult(opts_.needsPackProperties ? AssembleHeifThumbnail(inputImgs, refCollector) :
                ERR_IMAGE_INVALID_PARAMETER);
            break;
        case AuxiliaryPictureType::SNAP_MAP:
        case AuxiliaryPictureType::SNAP_GAINMAP:
        case AuxiliaryPictureType::PAN_MAP:
        case AuxiliaryPictureType::PAN_GAINMAP:
        case AuxiliaryPictureType::LHDR_GAINMAP:
            if (AssembleHeifUltraPhotoMap(type, inputImgs, refCollector) == SUCCESS) {
                AssembleAuxiliaryRefItem(type, refs);
                TryInjectAuxiliaryXmp(type, inputImgs, inputMetas, refs);
            } else {
                IMAGE_LOGE("%{public}s %{public}s assemble fail",
                    __func__, HEIF_AUX_PIC_INFO_MAPPING.at(type).itemName.c_str());
            }
            break;
        default:
            break;
    }
}

void ExtEncoder::TryInjectAuxiliaryXmp(AuxiliaryPictureType type, std::vector<ImageItem>& inputImgs,
    std::vector<MetaItem>& inputMetas, std::vector<ItemRef>& refs)
{
    if (!opts_.needsPackXMP || inputImgs.empty()) {
        return;
    }
    auto auxPicture = picture_->GetAuxiliaryPicture(type);
    CHECK_ERROR_RETURN_LOG(auxPicture == nullptr, "auxPicture is nullptr");
    uint32_t auxItemId = HEIF_AUX_PIC_INFO_MAPPING.at(type).itemId;
    AssembleAuxiliaryXmpMetaItem(auxPicture, auxItemId, inputMetas, refs);
}

ImageItem ExtEncoder::InitAuxiliaryImageItem(uint32_t id, std::string itemName,
    Media::AuxiliaryPictureType auxType)
{
    ImageItem item;
    item.id = id;
    item.itemName = itemName;
    item.isPrimary = false;
    item.isHidden = true;
    item.quality = GetAuxiliaryQuality(auxType);
    item.sharedProperties.fd = INVALID_FD;
    item.pixelSharedBuffer.fd = INVALID_FD;
    if (id == DEPTH_MAP_ITEM_ID || id == LINEAR_MAP_ITEM_ID) {
        item.compressType = COMPRESS_TYPE_NONE;
    } else {
        item.compressType = COMPRESS_TYPE_HEVC;
    }
    IMAGE_LOGI("InitAuxiliaryImageItem: id=%{public}u, itemName=[%{public}s], auxType=%{public}d, "
        "quality=%{public}u, compressType=[%{public}s]",
        id, itemName.c_str(), auxType, item.quality, item.compressType.c_str());
    return item;
}

uint32_t ExtEncoder::AssembleHeifAuxiliaryNoncodingMap(std::vector<ImageItem>& inputImgs, AuxiliaryPictureType auxType)
{
    auto auxMap = picture_->GetAuxiliaryPicture(auxType);
    if (!auxMap || !auxMap->GetContentPixel() ||
        auxMap->GetContentPixel()->GetAllocatorType() != AllocatorType::DMA_ALLOC) {
        IMAGE_LOGE("%{public}s The auxMap is nullptr or allocator type is not DMA_ALLOC", __func__);
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    sptr<SurfaceBuffer> auxMapSptr(reinterpret_cast<SurfaceBuffer*>(auxMap->GetContentPixel()->GetFd()));
    bool cond = !auxMapSptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s auxMapSptr is nullptr", __func__);

    HeifEncodeItemInfo itemInfo = HEIF_AUX_PIC_INFO_MAPPING.at(auxType);
    auto item = InitAuxiliaryImageItem(itemInfo.itemId, itemInfo.itemName, auxType);
    std::string auxTypeStr = itemInfo.itemType;
    Resolution resolution = {
        auxMap->GetContentPixel()->GetWidth(),
        auxMap->GetContentPixel()->GetHeight()
    };
    uint32_t litePropertiesSize =
        sizeof(PropertyType::AUX_TYPE) + UINT32_BYTES_NUM + auxTypeStr.length() + PLACE_HOLDER_LENGTH;
    litePropertiesSize += (sizeof(PropertyType::IMG_RESOLUTION) + sizeof(Resolution));
    size_t offset = 0;
    item.liteProperties.resize(litePropertiesSize);
    cond = !FillLitePropertyItemByString(item.liteProperties, offset, PropertyType::AUX_TYPE, auxTypeStr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s Fill auxiliary type failed", __func__);
    cond = !FillLitePropertyItem(item.liteProperties, offset, PropertyType::IMG_RESOLUTION, &resolution,
        sizeof(Resolution));
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s Fill color type failed", __func__);
    uint32_t capacity = auxMap->GetContentPixel()->GetCapacity();
    cond = !FillPixelSharedBuffer(auxMapSptr, capacity, item.pixelSharedBuffer);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "%{public}s Fill pixel shared buffer failed", __func__);
    inputImgs.push_back(item);
    return SUCCESS;
}

uint32_t ExtEncoder::AssembleHeifDepthOrLinearMap(std::vector<ImageItem>& inputImgs, AuxiliaryPictureType auxType,
    SurfaceBufferRefCollector& refCollector)
{
    auto auxMap = picture_->GetAuxiliaryPicture(auxType);
    bool cond = !auxMap || !auxMap->GetContentPixel();
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s The auxMap is nullptr", __func__);
    // Single-Y (Y8/YUV_400) depth/linear input cannot be encoded directly; convert
    // to NV12 (Y copied + neutral UV) and encode through the standard HEVC path.
    // The converted pixel map is local only: encoding must not mutate the caller's Picture.
    std::shared_ptr<Media::PixelMap> contentPixel = auxMap->GetContentPixel();
    Media::PixelFormat auxFormat = contentPixel->GetPixelFormat();
    if (auxFormat == Media::PixelFormat::Y8 || auxFormat == Media::PixelFormat::YUV_400) {
        IMAGE_LOGI("%{public}s: single-Y (format=%{public}d) aux input, converting to NV12, auxType=%{public}d",
            __func__, auxFormat, auxType);
        std::unique_ptr<Media::PixelMap> convertedPixelMap = ConvertSingleYToNV12(contentPixel);
        CHECK_ERROR_RETURN_RET_LOG(convertedPixelMap == nullptr, ERR_IMAGE_ENCODE_FAILED,
            "%{public}s convert single-Y to NV12 failed, auxType=%{public}d", __func__, auxType);
        contentPixel = std::move(convertedPixelMap);
    }

    HeifEncodeItemInfo itemInfo = HEIF_AUX_PIC_INFO_MAPPING.at(auxType);
    auto item = InitAuxiliaryImageItem(itemInfo.itemId, itemInfo.itemName, auxType);
    bool sdrIsSRGB = contentPixel->GetToSdrColorSpaceIsSRGB();
    SkImageInfo auxInfo = GetSkInfo(contentPixel.get(), false, sdrIsSRGB);
#ifdef USE_M133_SKIA
    sk_sp<SkData> iccProfile = icc_from_color_space(auxInfo, nullptr, nullptr);
#else
    sk_sp<SkData> iccProfile = icc_from_color_space(auxInfo);
#endif
    cond = !AssembleICCImageProperty(iccProfile, item.sharedProperties);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "%{public}s AssembleICCImageProperty failed", __func__);
    bool ownedReference = false;
    sptr<SurfaceBuffer> auxMapSptr = ConvertPixelMapToDmaBuffer(contentPixel, ownedReference);
    cond = !auxMapSptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s auxMap DMA buffer failed", __func__);
    if (ownedReference) {
        refCollector.Add(auxMapSptr);
    }
    item.pixelBuffer = sptr<NativeBuffer>::MakeSptr(auxMapSptr->GetBufferHandle());
    std::string auxTypeStr = itemInfo.itemType;
    uint32_t litePropertiesSize =
        sizeof(PropertyType::AUX_TYPE) + UINT32_BYTES_NUM + auxTypeStr.length() + PLACE_HOLDER_LENGTH;
    litePropertiesSize += (sizeof(PropertyType::COLOR_TYPE) + sizeof(ColorType));
    item.liteProperties.resize(litePropertiesSize);
    size_t offset = 0;
    cond = !FillLitePropertyItemByString(item.liteProperties, offset, PropertyType::AUX_TYPE, auxTypeStr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s Fill auxiliary type failed", __func__);
    ColorType colorType = ColorType::RICC;
    cond = !FillLitePropertyItem(item.liteProperties, offset, PropertyType::COLOR_TYPE, &colorType, sizeof(ColorType));
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s Fill color type failed", __func__);
    inputImgs.push_back(item);
    return SUCCESS;
}

uint32_t ExtEncoder::AssembleHeifUnrefocusMap(std::vector<ImageItem>& inputImgs,
    SurfaceBufferRefCollector& refCollector)
{
    auto unrefocusMap = picture_->GetAuxiliaryPicture(AuxiliaryPictureType::UNREFOCUS_MAP);
    bool cond = !unrefocusMap || !unrefocusMap->GetContentPixel();
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s The unrefocusMap is nullptr", __func__);
    HeifEncodeItemInfo itemInfo = HEIF_AUX_PIC_INFO_MAPPING.at(AuxiliaryPictureType::UNREFOCUS_MAP);
    auto item = InitAuxiliaryImageItem(itemInfo.itemId, itemInfo.itemName, AuxiliaryPictureType::UNREFOCUS_MAP);
    bool sdrIsSRGB = unrefocusMap->GetContentPixel()->GetToSdrColorSpaceIsSRGB();
    SkImageInfo unrefocusInfo = GetSkInfo(unrefocusMap->GetContentPixel().get(), false, sdrIsSRGB);
#ifdef USE_M133_SKIA
    sk_sp<SkData> iccProfile = icc_from_color_space(unrefocusInfo, nullptr, nullptr);
#else
    sk_sp<SkData> iccProfile = icc_from_color_space(unrefocusInfo);
#endif
    cond = !AssembleICCImageProperty(iccProfile, item.sharedProperties);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "%{public}s AssembleICCImageProperty failed", __func__);
    bool ownedReference = false;
    sptr<SurfaceBuffer> unrefocusMapSptr = ConvertPixelMapToDmaBuffer(unrefocusMap->GetContentPixel(), ownedReference);
    cond = !unrefocusMapSptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s unrefocusMapSptr is nullptr", __func__);
    if (ownedReference) {
        refCollector.Add(unrefocusMapSptr);
    }
    item.pixelBuffer = sptr<NativeBuffer>::MakeSptr(unrefocusMapSptr->GetBufferHandle());
    std::string auxTypeStr = itemInfo.itemType;

    uint32_t litePropertiesSize =
        sizeof(PropertyType::AUX_TYPE) + UINT32_BYTES_NUM + auxTypeStr.length() + PLACE_HOLDER_LENGTH;
    litePropertiesSize += (sizeof(PropertyType::COLOR_TYPE) + sizeof(ColorType));
    item.liteProperties.resize(litePropertiesSize);
    size_t offset = 0;
    cond = !FillLitePropertyItemByString(item.liteProperties, offset, PropertyType::AUX_TYPE, auxTypeStr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s Fill auxiliary type failed", __func__);
    ColorType colorType = ColorType::RICC;
    cond = !FillLitePropertyItem(item.liteProperties, offset, PropertyType::COLOR_TYPE, &colorType, sizeof(ColorType));
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s Fill color type failed", __func__);
    inputImgs.push_back(item);
    return SUCCESS;
}

uint32_t ExtEncoder::AssembleHeifUltraPhotoMap(AuxiliaryPictureType auxType, std::vector<ImageItem>& inputImgs,
    SurfaceBufferRefCollector& refCollector)
{
    auto preMainMap = picture_->GetAuxiliaryPicture(auxType);
    bool cond = !preMainMap || !preMainMap->GetContentPixel();
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "%{public}s The preMainMap:%{public}d is nullptr", __func__, auxType);
 
    HeifEncodeItemInfo itemInfo = HEIF_AUX_PIC_INFO_MAPPING.at(auxType);
    auto item = InitAuxiliaryImageItem(itemInfo.itemId, itemInfo.itemName, auxType);
    bool sdrIsSRGB = preMainMap->GetContentPixel()->GetToSdrColorSpaceIsSRGB();
    SkImageInfo ski = GetSkInfo(preMainMap->GetContentPixel().get(), false, sdrIsSRGB);
#ifdef USE_M133_SKIA
    sk_sp<SkData> icc = icc_from_color_space(ski, nullptr, nullptr);
#else
    sk_sp<SkData> icc = icc_from_color_space(ski);
#endif
    cond = !AssembleICCImageProperty(icc, item.sharedProperties);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "%{public}s AssembleICCImageProperty failed", __func__);
    bool ownedReference = false;
    sptr<SurfaceBuffer> preMainMapSptr = ConvertPixelMapToDmaBuffer(preMainMap->GetContentPixel(), ownedReference);
    cond = !preMainMapSptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s preMainMap DMA buffer failed", __func__);
    if (ownedReference) {
        refCollector.Add(preMainMapSptr);
    }
    item.pixelBuffer = sptr<NativeBuffer>::MakeSptr(preMainMapSptr->GetBufferHandle());
    std::string auxTypeStr = itemInfo.itemType;
    uint32_t litePropertiesSize =
        sizeof(PropertyType::AUX_TYPE) + UINT32_BYTES_NUM + auxTypeStr.length() + PLACE_HOLDER_LENGTH
      + sizeof(PropertyType::COLOR_TYPE) + sizeof(ColorType);
    item.liteProperties.resize(litePropertiesSize);
    size_t offset = 0;
    cond = !FillLitePropertyItemByString(item.liteProperties, offset, PropertyType::AUX_TYPE, auxTypeStr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s Fill auxiliary type failed", __func__);
    ColorType colorType = ColorType::RICC;
    cond = !FillLitePropertyItem(item.liteProperties, offset, PropertyType::COLOR_TYPE, &colorType, sizeof(ColorType));
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s Fill color type failed", __func__);
    inputImgs.push_back(item);
    return SUCCESS;
}

RelativeLocation GetFragmentRelLocation(std::shared_ptr<AuxiliaryPicture> &fragmentMap)
{
    RelativeLocation loc{};
    auto fragmentMeta = fragmentMap->GetMetadata(MetadataType::FRAGMENT);
    bool cond = fragmentMeta == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, loc, "The fragmentMap has not fragmentMap");
    std::string loc_x = "";
    std::string loc_y = "";
    uint32_t horizontalOffset = 0;
    uint32_t verticalOffset = 0;
    fragmentMeta->GetValue(FRAGMENT_METADATA_KEY_X, loc_x);
    fragmentMeta->GetValue(FRAGMENT_METADATA_KEY_Y, loc_y);
    ImageUtils::StrToUint32(loc_x, horizontalOffset);
    ImageUtils::StrToUint32(loc_y, verticalOffset);
    loc.horizontalOffset = horizontalOffset;
    loc.verticalOffset = verticalOffset;
    return loc;
}

uint32_t ExtEncoder::AssembleHeifFragmentMap(std::vector<ImageItem>& inputImgs,
    SurfaceBufferRefCollector& refCollector)
{
    auto fragmentMap = picture_->GetAuxiliaryPicture(AuxiliaryPictureType::FRAGMENT_MAP);
    bool cond = !fragmentMap || !fragmentMap->GetContentPixel();
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s The fragmentMap is nullptr", __func__);
    bool ownedReference = false;
    sptr<SurfaceBuffer> fragmentMapSptr = ConvertPixelMapToDmaBuffer(fragmentMap->GetContentPixel(), ownedReference);
    cond = !fragmentMapSptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s fragmentMapSptr is nullptr", __func__);
    if (ownedReference) {
        refCollector.Add(fragmentMapSptr);
    }
    HeifEncodeItemInfo itemInfo = HEIF_AUX_PIC_INFO_MAPPING.at(AuxiliaryPictureType::FRAGMENT_MAP);
    auto item = InitAuxiliaryImageItem(itemInfo.itemId, itemInfo.itemName, AuxiliaryPictureType::FRAGMENT_MAP);
    bool sdrIsSRGB = fragmentMap->GetContentPixel()->GetToSdrColorSpaceIsSRGB();
    SkImageInfo fragmentInfo = GetSkInfo(fragmentMap->GetContentPixel().get(), false, sdrIsSRGB);
#ifdef USE_M133_SKIA
    sk_sp<SkData> iccProfile = icc_from_color_space(fragmentInfo, nullptr, nullptr);
#else
    sk_sp<SkData> iccProfile = icc_from_color_space(fragmentInfo);
#endif
    cond = !AssembleICCImageProperty(iccProfile, item.sharedProperties);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "%{public}s AssembleICCImageProperty failed", __func__);
    item.pixelBuffer = sptr<NativeBuffer>::MakeSptr(fragmentMapSptr->GetBufferHandle());
    std::string auxTypeStr = itemInfo.itemType;
    uint32_t litePropertiesSize =
        sizeof(PropertyType::AUX_TYPE) + UINT32_BYTES_NUM + auxTypeStr.length() + PLACE_HOLDER_LENGTH;
    litePropertiesSize += (sizeof(PropertyType::COLOR_TYPE) + sizeof(ColorType));
    litePropertiesSize += (sizeof(PropertyType::RLOC_INFO) + sizeof(RelativeLocation));
    item.liteProperties.resize(litePropertiesSize);
    size_t offset = 0;
    ColorType colorType = ColorType::RICC;
    cond = !FillLitePropertyItem(item.liteProperties, offset, PropertyType::COLOR_TYPE, &colorType, sizeof(ColorType));
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s Fill color type failed", __func__);
    cond = !FillLitePropertyItemByString(item.liteProperties, offset, PropertyType::AUX_TYPE, auxTypeStr);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s Fill auxiliary type failed", __func__);
    RelativeLocation loc = GetFragmentRelLocation(fragmentMap);
    cond = !FillLitePropertyItem(item.liteProperties, offset, PropertyType::RLOC_INFO, &loc, sizeof(RelativeLocation));
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s Fill auxiliary type failed", __func__);
    inputImgs.push_back(item);
    return SUCCESS;
}
#endif

uint32_t DecomposeDualVivid(VpeSurfaceBuffers& buffers, Media::PixelMap* pixelmap,
    SkEncodedImageFormat format, HdrMetadata& metadata)
{
    CHECK_ERROR_RETURN_RET(pixelmap == nullptr, ERR_IMAGE_INVALID_PARAMETER);
    bool unsupportedDualVivid =
        (!pixelmap->IsHdr() && !IsWideGamutSdrPixelMap(pixelmap)) ||
        pixelmap->GetAllocatorType() != AllocatorType::DMA_ALLOC ||
        (format != SkEncodedImageFormat::kJPEG && format != SkEncodedImageFormat::kHEIF);
    CHECK_ERROR_RETURN_RET(unsupportedDualVivid, ERR_IMAGE_INVALID_PARAMETER);
    bool sdrIsSRGB = pixelmap->GetToSdrColorSpaceIsSRGB();
    CHECK_ERROR_RETURN_RET_LOG(pixelmap->GetFd() == nullptr, ERR_IMAGE_INVALID_PARAMETER,
        "DecomposeDualVivid DMA pixelmap surface buffer is null");
    sptr<SurfaceBuffer> hdrSurfaceBuffer(reinterpret_cast<SurfaceBuffer*> (pixelmap->GetFd()));
    sptr<SurfaceBuffer> baseSptr = AllocSurfaceBuffer(hdrSurfaceBuffer->GetWidth(),
        hdrSurfaceBuffer->GetHeight());
    const int halfSizeDenominator = 2;
    sptr<SurfaceBuffer> gainmapSptr = AllocSurfaceBuffer(hdrSurfaceBuffer->GetWidth() / halfSizeDenominator,
        hdrSurfaceBuffer->GetHeight() / halfSizeDenominator);
    if (baseSptr == nullptr || gainmapSptr == nullptr) {
        FreeBaseAndGainMapSurfaceBuffer(baseSptr, gainmapSptr);
        return IMAGE_RESULT_CREATE_SURFAC_FAILED;
    }
    CM_ColorSpaceType colorspaceType;
    if (!VpeUtils::GetSbColorSpaceType(hdrSurfaceBuffer, colorspaceType)) {
        IMAGE_LOGE("DecomposeDualVivid GetSbColorSpaceType failed");
        FreeBaseAndGainMapSurfaceBuffer(baseSptr, gainmapSptr);
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    if ((colorspaceType & CM_PRIMARIES_MASK) != COLORPRIMARIES_BT2020) {
#ifdef IMAGE_COLORSPACE_FLAG
        ColorManager::ColorSpaceName colorspace = pixelmap->InnerGetGrColorSpace().GetColorSpaceName();
        IMAGE_LOGI("ExtEncoder SetHdrColorSpaceType, color is %{public}d", colorspace);
        colorspaceType = ColorUtils::ConvertToCMColor(colorspace);
        VpeUtils::SetSbColorSpaceType(hdrSurfaceBuffer, colorspaceType);
#endif
    }
    CM_HDR_Metadata_Type hdrMetadataType;
    VpeUtils::GetSbMetadataType(hdrSurfaceBuffer, hdrMetadataType);
    VpeUtils::SetSbMetadataType(hdrSurfaceBuffer, CM_IMAGE_HDR_VIVID_SINGLE);
    buffers.sdr = baseSptr;
    buffers.gainmap = gainmapSptr;
    buffers.hdr = hdrSurfaceBuffer;
    if (!DecomposeImage(buffers, metadata, false, sdrIsSRGB)) {
        IMAGE_LOGE("HDR-IMAGE EncodeDualVivid decomposeImage failed");
        FreeBaseAndGainMapSurfaceBuffer(baseSptr, gainmapSptr);
        return IMAGE_RESULT_CREATE_SURFAC_FAILED;
    }
    metadata.hdrMetadataType = static_cast<int32_t>(hdrMetadataType);
    return SUCCESS;
}

static bool GetDstTruncatePixelFormat(GraphicPixelFormat srcFormat, GraphicPixelFormat& dstFormat)
{
    switch (srcFormat) {
        case GRAPHIC_PIXEL_FMT_RGBA_1010102 : {
            dstFormat = GRAPHIC_PIXEL_FMT_RGBA_8888;
            break;
        }
        case GRAPHIC_PIXEL_FMT_YCBCR_P010 : {
            dstFormat = GRAPHIC_PIXEL_FMT_YCBCR_420_SP;
            break;
        }
        case GRAPHIC_PIXEL_FMT_YCRCB_P010 : {
            dstFormat = GRAPHIC_PIXEL_FMT_YCRCB_420_SP;
            break;
        }
        default: {
            IMAGE_LOGE("pixel format: [%{public}d] not surpport.", srcFormat);
            return false;
        }
    }
    return true;
}

uint32_t Truncate10bBitTo8bit(VpeSurfaceBuffers& buffers, Media::PixelMap* pixelmap,
    SkEncodedImageFormat format)
{
    IMAGE_LOGD("HDR-IMAGE Splice10bitTo8bit");
    bool cond = pixelmap == nullptr;
    CHECK_ERROR_RETURN_RET(cond, false);
    if (!ImageUtils::Is10Bit(pixelmap->GetPixelFormat()) ||
        pixelmap->GetAllocatorType() != AllocatorType::DMA_ALLOC) {
        IMAGE_LOGE("HDR-IMAGE Splice10bBitSdrTo8bit condition error");
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    sptr<SurfaceBuffer> hdrSurfaceBuffer(reinterpret_cast<SurfaceBuffer*> (pixelmap->GetFd()));
    CHECK_ERROR_RETURN_RET_LOG(hdrSurfaceBuffer == nullptr, ERR_IMAGE_INVALID_PARAMETER,
        "HDR-IMAGE Splice10bitTo8bit DMA pixelmap surface buffer is null");
    GraphicPixelFormat srcPixelFormat = static_cast<GraphicPixelFormat>(hdrSurfaceBuffer->GetFormat());
    GraphicPixelFormat dstPixelFormat;
    cond = !GetDstTruncatePixelFormat(srcPixelFormat, dstPixelFormat);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "HDR-IMAGE Splice10bitTo8bit"
        "pixel format :[%{public}d] not support", format);
 
    sptr<SurfaceBuffer> baseSptr = AllocSurfaceBuffer(hdrSurfaceBuffer->GetWidth(),
        hdrSurfaceBuffer->GetHeight(), dstPixelFormat);
    cond = baseSptr == nullptr;
    CHECK_ERROR_RETURN_RET(cond, IMAGE_RESULT_CREATE_SURFAC_FAILED);
    buffers.sdr = baseSptr;
    buffers.hdr = hdrSurfaceBuffer;
    IMAGE_LOGD("src buffer alloc pixelFormat is : %{public}d", buffers.sdr->GetFormat());
    std::unique_ptr<VpeUtils> utils = std::make_unique<VpeUtils>();
    ImageUtils::DumpHdrBufferEnabled(hdrSurfaceBuffer, "SpliceInput-10-bit");
    int32_t res = utils->TruncateBuffer(buffers, false);
    if (res != SUCCESS) {
        IMAGE_LOGE("HDR-IMAGE Convert10bBitSdrToDual decomposeImage failed");
        ImageUtils::SurfaceBuffer_Unreference(baseSptr.GetRefPtr());
        return IMAGE_RESULT_CREATE_SURFAC_FAILED;
    }
    ImageUtils::DumpHdrBufferEnabled(baseSptr, "SpliceInput-8-bit");
    return SUCCESS;
}

uint32_t ExtEncoder::Encode10bitSdrPixelMap(Media::PixelMap* pixelmap, ExtWStream& outputStream)
{
    IMAGE_LOGD("HDR-IMAGE Encode10bitRGBAToSdr");
    CHECK_ERROR_RETURN_RET(pixelmap == nullptr, ERR_IMAGE_INVALID_PARAMETER);
    VpeSurfaceBuffers buffers;
    HdrMetadata metadata;
    uint32_t error = Truncate10bBitTo8bit(buffers, pixelmap, encodeFormat_);
    CHECK_ERROR_RETURN_RET_LOG(error != SUCCESS, ERR_IMAGE_ENCODE_FAILED,
        "HDR-IMAGE Truncate10bBitTo8bit failed");

    bool cond = buffers.hdr == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED, "buffers.hdr is nullptr");
    PixelFormat pixelFormat = ImageUtils::SbFormat2PixelFormat(buffers.hdr->GetFormat());
    std::unique_ptr<PixelMap> encodePixelmap;
    if (ImageUtils::IsYuvFormat(pixelFormat)) {
#ifdef EXT_PIXEL
        encodePixelmap = std::make_unique<PixelYuvExt>();
#else
        encodePixelmap = std::make_unique<PixelYuv>();
#endif
    } else {
        encodePixelmap = std::make_unique<PixelMap>();
    }
    CHECK_ERROR_RETURN_RET(encodePixelmap == nullptr, ERR_IMAGE_ENCODE_FAILED);
    if (!ImageUtils::SurfaceBuffer2PixelMap(buffers.sdr, encodePixelmap)) {
        ImageUtils::SurfaceBuffer_Unreference(buffers.sdr);
        return ERR_IMAGE_ENCODE_FAILED;
    }
    encodePixelmap->InnerSetColorSpace(OHOS::ColorManager::ColorSpace(
        OHOS::ColorManager::ColorSpaceName::SRGB));
    error = EncodeImageByPixelMap(encodePixelmap.get(), opts_.needsPackProperties, outputStream);
    ImageUtils::SurfaceBuffer_Unreference(buffers.sdr);
    return error;
}

uint32_t ExtEncoder::EncodeDualVivid(ExtWStream& outputStream)
{
    IMAGE_LOGD("HDR-IMAGE ExtEncoder::EncodeDualVivid");
#if defined(IS_EMULATOR)
    // Decomposing HDR to SDR + gainmap depends on VPE, which is not supported on emulator.
    IMAGE_LOGE("ExtEncoder::EncodeDualVivid is unsupported on emulator.");
    return ERR_IMAGE_EMULATOR_UNSUPPORT;
#else
    VpeSurfaceBuffers buffers;
    HdrMetadata metadata;
    if (DecomposeDualVivid(buffers, pixelmap_, encodeFormat_, metadata) != SUCCESS) {
        return IMAGE_RESULT_CREATE_SURFAC_FAILED;
    }
    // get sdr baseInfo
    bool sdrIsSRGB = pixelmap_->GetToSdrColorSpaceIsSRGB();
    sk_sp<SkColorSpace> colorSpace = ToHdrEncodeSkColorSpace(pixelmap_, buffers.sdr, sdrIsSRGB);
    SkImageInfo baseInfo = GetSkInfo(pixelmap_, false, colorSpace);
    // get gainmap baseInfo
    sk_sp<SkColorSpace> gainmapColorSpace = ToHdrEncodeSkColorSpace(pixelmap_, buffers.gainmap, sdrIsSRGB);
    SkImageInfo gainmapInfo = GetSkInfo(pixelmap_, true, gainmapColorSpace);
    uint32_t error;
    if (encodeFormat_ == SkEncodedImageFormat::kJPEG) {
        sk_sp<SkData> baseImageData = GetImageEncodeData(buffers.sdr, baseInfo, opts_.needsPackProperties);
        sk_sp<SkData> gainMapImageData = GetImageEncodeData(buffers.gainmap, gainmapInfo, false);
        error = HdrJpegPackerHelper::SpliceHdrStream(baseImageData, gainMapImageData, outputStream, metadata);
    } else if (encodeFormat_ == SkEncodedImageFormat::kHEIF) {
        error = EncodeHeifDualHdrImage(buffers.sdr, buffers.gainmap, metadata);
    } else {
        error = ERR_IMAGE_INVALID_PARAMETER;
    }
    FreeBaseAndGainMapSurfaceBuffer(buffers.sdr, buffers.gainmap);
    return error;
#endif
}

uint32_t ExtEncoder::EncodeSdrImage(ExtWStream& outputStream)
{
    IMAGE_LOGD("ExtEncoder EncodeSdrImage");
    if (pixelmap_->GetAllocatorType() == AllocatorType::DMA_ALLOC && ImageUtils::Is10Bit(pixelmap_->GetPixelFormat())
        && !IsHdrColorSpace(pixelmap_) && !IsWideGamutSdrPixelMap(pixelmap_)) {
        IMAGE_LOGD("HDR-IMAGE do Encode10bitSdrPixelMap");
        return Encode10bitSdrPixelMap(pixelmap_, outputStream);
    }
    if (!pixelmap_->IsHdr() && !IsWideGamutSdrPixelMap(pixelmap_)) {
        return EncodeImageByPixelMap(pixelmap_, opts_.needsPackProperties, outputStream);
    }
    bool cond = pixelmap_->GetAllocatorType() != AllocatorType::DMA_ALLOC;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "pixelmap is 10bit, but not dma buffer");
    CHECK_ERROR_RETURN_RET_LOG(pixelmap_->GetFd() == nullptr, ERR_IMAGE_INVALID_PARAMETER,
        "EncodeSdrImage DMA pixelmap surface buffer is null");
    ImageInfo info;
    pixelmap_->GetImageInfo(info);
    bool sdrIsSRGB = pixelmap_->GetToSdrColorSpaceIsSRGB();
    SkImageInfo baseInfo = GetSkInfo(pixelmap_, false, sdrIsSRGB);
    sptr<SurfaceBuffer> baseSptr = AllocSurfaceBuffer(baseInfo.width(), baseInfo.height());
    VpeUtils::SetSbMetadataType(baseSptr, CM_IMAGE_HDR_VIVID_DUAL);
    VpeUtils::SetSbColorSpaceType(baseSptr, CM_SRGB_FULL);
    cond = baseSptr == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, IMAGE_RESULT_CREATE_SURFAC_FAILED, "EncodeSdrImage sdr buffer alloc failed");
    sptr<SurfaceBuffer> hdrSurfaceBuffer(reinterpret_cast<SurfaceBuffer*>(pixelmap_->GetFd()));
    ImageUtils::FlushSurfaceBuffer(hdrSurfaceBuffer);
    VpeUtils::SetSbMetadataType(hdrSurfaceBuffer, CM_IMAGE_HDR_VIVID_SINGLE);
    SetHdrColorSpaceType(hdrSurfaceBuffer);
    VpeSurfaceBuffers buffers = {
        .sdr = baseSptr,
        .hdr = hdrSurfaceBuffer,
    };
    HdrMetadata metadata;
    if (!DecomposeImage(buffers, metadata, true, sdrIsSRGB)) {
        IMAGE_LOGE("EncodeSdrImage decomposeImage failed");
        ImageUtils::SurfaceBuffer_Unreference(baseSptr.GetRefPtr());
        return IMAGE_RESULT_CREATE_SURFAC_FAILED;
    }
    uint32_t error;
    if (encodeFormat_ == SkEncodedImageFormat::kHEIF) {
        error = EncodeHeifSdrImage(baseSptr, baseInfo);
    } else {
        error = EncodeImageBySurfaceBuffer(baseSptr, baseInfo, opts_.needsPackProperties, outputStream);
    }
    ImageUtils::SurfaceBuffer_Unreference(baseSptr.GetRefPtr());
    return error;
}

uint32_t ExtEncoder::EncodeHeifDualHdrImage(sptr<SurfaceBuffer>& sdr, sptr<SurfaceBuffer>& gainmap,
    Media::HdrMetadata& metadata, bool sdrIsSRGB)
{
#ifdef HEIF_HW_ENCODE_ENABLE
    std::vector<ImageItem> inputImgs;
    ColorSpaceManager colorspaceName =
        sdrIsSRGB ? ColorManager::ColorSpaceName::SRGB : ColorManager::ColorSpaceName::DISPLAY_P3;
    std::shared_ptr<ImageItem> primaryItem =
        AssembleHdrBaseImageItem(sdr, colorspaceName, metadata, opts_);
    bool cond = primaryItem == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "AssmbleHeifDualHdrImage, get primary image failed");
    inputImgs.push_back(*primaryItem);
    std::shared_ptr<ImageItem> gainmapItem =
        AssembleGainmapImageItem(gainmap, colorspaceName, opts_);
    cond = gainmapItem == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "AssembleDualHdrImage, get gainmap image item failed");
    inputImgs.push_back(*gainmapItem);
    ColorManager::ColorSpaceName tmapColor = pixelmap_->InnerGetGrColorSpace().GetColorSpaceName();
    std::shared_ptr<ImageItem> tmapItem = AssembleTmapImageItem(tmapColor, metadata, opts_);
    cond = tmapItem == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "AssembleDualHdrImage, get tmap image item failed");
    inputImgs.push_back(*tmapItem);
    std::vector<MetaItem> inputMetas;
    std::vector<ItemRef> refs;
    if (AssembleExifMetaItem(inputMetas)) {
        AssembleExifRefItem(refs);
    }
    AssembleDualHdrRefItem(refs);
    return DoHeifEncode(inputImgs, inputMetas, refs);
#else
    return ERR_IMAGE_INVALID_PARAMETER;
#endif
}

uint32_t ExtEncoder::EncodeHeifSdrImage(sptr<SurfaceBuffer>& sdr, SkImageInfo sdrInfo)
{
#ifdef HEIF_HW_ENCODE_ENABLE
    bool cond = sdr == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "EncodeHeifSdrImage, sdr surfacebuffer is nullptr");
    ImageItem item;
    item.id = PRIMARY_IMAGE_ITEM_ID;
    item.pixelBuffer = sptr<NativeBuffer>::MakeSptr(sdr->GetBufferHandle());
    item.isPrimary = true;
    item.isHidden = false;
    item.compressType = COMPRESS_TYPE_HEVC;
    item.quality = opts_.quality;
    item.sharedProperties.fd = INVALID_FD;
    item.pixelSharedBuffer.fd = INVALID_FD;
    ImageInfo info;
    pixelmap_->GetImageInfo(info);
#ifdef USE_M133_SKIA
    sk_sp<SkData> iccProfile = icc_from_color_space(sdrInfo, nullptr, nullptr);
#else
    sk_sp<SkData> iccProfile = icc_from_color_space(sdrInfo);
#endif
    bool tempRes = AssembleICCImageProperty(iccProfile, item.sharedProperties);
    cond = !tempRes;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "EncodeSdrImage AssembleICCImageProperty failed");
    uint32_t litePropertiesSize = (sizeof(PropertyType::COLOR_TYPE) + sizeof(ColorType));
    if (opts_.c2paDataSize > 0) {
        litePropertiesSize += (sizeof(PropertyType) + sizeof(uint32_t));
    }
    item.liteProperties.resize(litePropertiesSize);
    size_t offset = 0;
    ColorType colorType = ColorType::RICC;
    cond = !FillLitePropertyItem(item.liteProperties, offset, PropertyType::COLOR_TYPE, &colorType, sizeof(ColorType));
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "EncodeHeifSdrImage Fill color type failed");
    if (opts_.c2paDataSize > 0) {
        uint32_t c2paSize = opts_.c2paDataSize;
        cond = !FillLitePropertyItem(item.liteProperties, offset,
            static_cast<PropertyType>(OMX_IndexParamC2paSignSize), &c2paSize, sizeof(c2paSize));
        CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "EncodeHeifSdrImage Fill c2pa size failed");
    }
    std::vector<ImageItem> inputImgs;
    inputImgs.push_back(item);
    std::vector<MetaItem> inputMetas;
    std::vector<ItemRef> refs;
    if (AssembleExifMetaItem(inputMetas)) {
        AssembleExifRefItem(refs);
    }
    return DoHeifEncode(inputImgs, inputMetas, refs);
#else
    return ERR_IMAGE_INVALID_PARAMETER;
#endif
}

static bool CheckThumbnailCanSet(std::shared_ptr<ExifMetadata> &exifMetadata, uint8_t *data, const uint32_t &thumbSize)
{
    CHECK_ERROR_RETURN_RET_LOG(exifMetadata == nullptr, false,
        "%{public}s: exifMetadata is nullptr", __func__);
 
    ExifData *exifData = exifMetadata->GetExifData();
    CHECK_ERROR_RETURN_RET_LOG(exifData == nullptr, false, "%{public}s: exifData is nullptr", __func__);

    uint32_t totalSize = 0;
    {
        // set new thumbnail data temporarily to get total exif size
        ScopeRestorer<unsigned char*> thumbDataRestorer(exifData->data, data);
        ScopeRestorer<unsigned int> thumbSizeRestorer(exifData->size, thumbSize);
        exifMetadata->GetDataSize(totalSize, true, true);
    }

    if (totalSize > EXIF_MAX_SIZE) {
        IMAGE_LOGE("%{public}s: total exif size %{public}u exceed max size %{public}u, cannot set thumbnail",
            __func__, totalSize, EXIF_MAX_SIZE);
        exifMetadata->DropThumbnail();
        return false;
    }
    return true;
}

static uint32_t FillExifThumbnail(PixelMap *pixelMap, uint8_t *data, const uint32_t &size)
{
    bool invalidThumbnailInput = pixelMap == nullptr || data == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(invalidThumbnailInput, ERR_IMAGE_DATA_ABNORMAL,
        "%{public}s: pixelMap is nullptr", __func__);
    std::shared_ptr<ExifMetadata> exifMetadata = pixelMap->GetExifMetadata();
    if (exifMetadata == nullptr) {
        IMAGE_LOGI("%{public}s: exifMetadata is nullptr. Try to create a new exifMetadata", __func__);
        exifMetadata = std::make_shared<ExifMetadata>();
        CHECK_ERROR_RETURN_RET_LOG(!exifMetadata->CreateExifdata(), ERR_MEDIA_NO_EXIF_DATA,
            "%{public}s: try to create new exifMetadata failed!", __func__);
        pixelMap->SetExifMetadata(exifMetadata);
    }
    CHECK_ERROR_RETURN_RET_LOG(exifMetadata == nullptr, ERR_MEDIA_NO_EXIF_DATA,
        "%{public}s: exifMetadata is nullptr", __func__);

    CHECK_ERROR_RETURN_RET_LOG(!CheckThumbnailCanSet(exifMetadata, data, size), ERR_IMAGE_DATA_ABNORMAL,
        "%{public}s: check thumbnail can set failed", __func__);

    exifMetadata->SetThumbnail(data, size);
    return SUCCESS;
}

uint32_t ExtEncoder::ProcessJpegThumbnail()
{
    CHECK_INFO_RETURN_RET_LOG(opts_.needsPackProperties == false, SUCCESS,
        "%{public}s: needsPackProperties is false, skip process jpeg thumbnail", __func__);

    CHECK_ERROR_RETURN_RET_LOG(picture_ == nullptr, ERR_IMAGE_DATA_ABNORMAL,
        "%{public}s: picture is nullptr", __func__);
    std::shared_ptr<PixelMap> pixelMap = picture_->GetMainPixel();
    std::shared_ptr<PixelMap> thumbnailPixelMap = picture_->GetAuxPicturePixelMap(AuxiliaryPictureType::THUMBNAIL);
    CHECK_ERROR_RETURN_RET_LOG(pixelMap == nullptr, ERR_IMAGE_DATA_ABNORMAL,
        "%{public}s: mainPixelMap is nullptr", __func__);
    CHECK_INFO_RETURN_RET_LOG(thumbnailPixelMap == nullptr, SUCCESS,
        "%{public}s: Thumbnail pixel map is nullptr, stop processing jpeg thumbnail", __func__);

    // Encode thumbnail
    ImageTrace imageTrace("%{publics}: size:(%d, %d)", __func__,
        thumbnailPixelMap->GetWidth(), thumbnailPixelMap->GetHeight());
    uint32_t errorCode = ERR_IMAGE_ENCODE_FAILED;
    std::vector<uint8_t> packedData(EXIF_MAX_SIZE);
    auto stream = std::make_unique<BufferPackerStream>(packedData.data(), packedData.size());
    CHECK_ERROR_RETURN_RET_LOG(stream == nullptr, ERR_MEDIA_MALLOC_FAILED,
        "%{public}s: buffer packer stream is nullptr", __func__);

    ExtWStream wStream(stream.get());
    // thumbnail always use JPEG format
    ScopeRestorer<SkEncodedImageFormat> encodeFormatRestorer(encodeFormat_, SkEncodedImageFormat::kJPEG);
    ScopeRestorer<EncodeDynamicRange> dynamicRangeRestorer(opts_.desiredDynamicRange, EncodeDynamicRange::SDR);
    ScopeRestorer<PixelMap*> pixelmapRestorer(pixelmap_, thumbnailPixelMap.get());
    // Thumbnail is embedded in EXIF, not a standalone signed asset;
    // reset to avoid reserving C2PA space in the thumbnail JPEG.
    uint32_t savedC2paDataSize = opts_.c2paDataSize;
    opts_.c2paDataSize = 0;
    errorCode = EncodeImageByPixelMap(thumbnailPixelMap.get(), false, wStream);
    opts_.c2paDataSize = savedC2paDataSize;
    if (errorCode != SUCCESS) {
        IMAGE_LOGE("%{public}s: encode Picture's thumbnail failed, errorCode: %{public}d", __func__, errorCode);
        std::shared_ptr<ExifMetadata> exifMetadata = pixelMap->GetExifMetadata();
        if (exifMetadata != nullptr) {
            exifMetadata->DropThumbnail();
        }
        return errorCode;
    }

    // Fill Exif with encoded thumbnail data
    errorCode = FillExifThumbnail(pixelMap.get(), packedData.data(), wStream.bytesWritten());
    CHECK_ERROR_RETURN_RET(errorCode != SUCCESS, errorCode);
    picture_->SetExifMetadata(pixelMap->GetExifMetadata());
    return SUCCESS;
}

bool ExtEncoder::ShouldGenerateThumbnail()
{
    return opts_.needsPackProperties && opts_.maxEmbedThumbnailDimension > 0;
}

static bool GenerateThumbnailForPicture(Media::Picture *picture, const int32_t &maxEmbedThumbnailDimension)
{
    bool cond = picture == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s: picture is nullptr", __func__);
    cond = (maxEmbedThumbnailDimension <= 0);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s: Thumbnail generation is enabled only when "
        "maxEmbedThumbnailDimension > 0.", __func__);

    int32_t errorCode = static_cast<int32_t>(ERROR);
    auto mainPixelMap = picture->GetMainPixel();
    CHECK_ERROR_RETURN_RET_LOG(mainPixelMap == nullptr, false, "%{public}s: mainPixelMap is nullptr", __func__);
    std::unique_ptr<PixelMap> pixelMap = nullptr;
    if (ImageUtils::IsYuvFormat(mainPixelMap->GetPixelFormat())) {
        pixelMap = PixelYuv::CreateThumbnailPixelMap(*mainPixelMap, maxEmbedThumbnailDimension, errorCode);
    } else {
        pixelMap = mainPixelMap->Clone(errorCode);
        bool cloneThumbnailFailed = errorCode != SUCCESS || pixelMap == nullptr;
        CHECK_ERROR_RETURN_RET_LOG(cloneThumbnailFailed, false,
            "%{public}s: clone thumbnail for clone failed! errorCode: %{public}d", __func__, errorCode);
        uint32_t ret = ImageUtils::ScaleThumbnailWithAspectRatio(pixelMap, maxEmbedThumbnailDimension);
        errorCode = static_cast<int32_t>(ret);
    }
    bool scaleThumbnailFailed = errorCode != SUCCESS || pixelMap == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(scaleThumbnailFailed, false,
        "%{public}s: Scale thumbnail failed! errorCode: %{public}d", __func__, errorCode);

    std::shared_ptr<PixelMap> sharedPixelMap = std::move(pixelMap);
    std::shared_ptr<AuxiliaryPicture> auxThumb = AuxiliaryPicture::Create(sharedPixelMap,
        AuxiliaryPictureType::THUMBNAIL, {sharedPixelMap->GetWidth(), sharedPixelMap->GetHeight()});
    cond = (auxThumb == nullptr || auxThumb->GetContentPixel() == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s: Create thumbnail auxiliary picture failed", __func__);
    picture->SetAuxiliaryPicture(auxThumb);
    return true;
}

uint32_t ExtEncoder::EncodePicture()
{
    bool cond = (encodeFormat_ != SkEncodedImageFormat::kJPEG && encodeFormat_ != SkEncodedImageFormat::kHEIF);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "%{public}s: unsupported encode format: %{public}s", __func__, opts_.format.c_str());
    cond = ImageUtils::Is10Bit(picture_->GetMainPixel()->GetPixelFormat());
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "unsupported 10bit encode, format: %{public}d",
        picture_->GetMainPixel()->GetPixelFormat());
    if (ShouldGenerateThumbnail() && !GenerateThumbnailForPicture(picture_, opts_.maxEmbedThumbnailDimension)) {
        IMAGE_LOGW("%{public}s: Generate thumbnail for picture failed", __func__);
    }
    if (opts_.isEditScene && encodeFormat_ == SkEncodedImageFormat::kHEIF) {
        return EncodeEditScenePicture();
    }
    if (encodeFormat_ == SkEncodedImageFormat::kJPEG) {
        CheckJpegAuxiliaryTagName();
        ProcessJpegThumbnail();
    }
    ExtWStream wStream(output_);
    return EncodeCameraScenePicture(wStream);
}

static bool IsValidSizeForHardwareEncode(int32_t width, int32_t height)
{
    if (ImageUtils::IsEven(width) && ImageUtils::IsInRange(width, MIN_IMAGE_SIZE, MAX_IMAGE_SIZE) &&
        ImageUtils::IsEven(height) && ImageUtils::IsInRange(height, MIN_IMAGE_SIZE, MAX_IMAGE_SIZE)) {
        return true;
    }
    IMAGE_LOGD("%{public}s hardware encode is not support, width: %{public}d, height: %{public}d",
        __func__, width, height);
    return false;
}

// The hardware picture encoder cannot pack XMP into the main image; when the caller requests main-image XMP
// packing and the picture actually carries XMP metadata, route to the software encoder which supports it.
static bool IsMainXmpPackingRequested(const PlEncodeOptions &opts, Media::Picture* picture)
{
    bool cond = !opts.needsPackXMP || picture == nullptr;
    CHECK_ERROR_RETURN_RET(cond, false);
    cond = picture->GetMetadata(MetadataType::XMP) == nullptr;
    CHECK_ERROR_RETURN_RET(cond, false);
    IMAGE_LOGI("%{public}s main-image XMP packing requested, use software encode", __func__);
    return true;
}

bool ExtEncoder::IsPictureSupportHardwareEncode()
{
    bool cond = !ImageSystemProperties::GetHardWareEncodeEnabled();
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s hardware encode disabled", __func__);
    cond = picture_ == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s picture is null", __func__);

    if (opts_.quality < LOW_QUALITY_BOUNDARY) {
        IMAGE_LOGE("%{public}s Low quality use jpeg software encode", __func__);
        return false;
    }
    auto mainPixelMap = picture_->GetMainPixel();
    if (mainPixelMap == nullptr ||
        !IsValidSizeForHardwareEncode(mainPixelMap->GetWidth(), mainPixelMap->GetHeight())) {
        IMAGE_LOGI("%{public}s MainPixelMap not support hardware encode", __func__);
        return false;
    }
    if (IsMainXmpPackingRequested(opts_, picture_)) {
        return false;
    }

    const auto& auxTypes = ImageUtils::GetAllAuxiliaryPictureType();
    for (const auto& auxType : auxTypes) {
        auto auxPicture = picture_->GetAuxiliaryPicture(auxType);
        if (auxPicture == nullptr) {
            continue;
        }
        auto auxPixelMap = auxPicture->GetContentPixel();
        if (auxPixelMap == nullptr) {
            continue;
        }
        cond = !IsValidSizeForHardwareEncode(auxPixelMap->GetWidth(), auxPixelMap->GetHeight());
        CHECK_INFO_RETURN_RET_LOG(cond, false,
            "%{public}s auxType: %{public}d not support hardware encode", __func__, auxType);
    }
    return true;
}

uint32_t ExtEncoder::TryHardwareEncodePicture(SkWStream& skStream, std::string& errorMsg)
{
    errorMsg = "Hardware encode picture failed";
    if (picture_ == nullptr) {
        errorMsg = "picture is nullptr";
        return ERR_IMAGE_DATA_ABNORMAL;
    }
    static ImageFwkExtManager imageFwkExtManager;
    if (!imageFwkExtManager.LoadImageFwkExtNativeSo() || imageFwkExtManager.doHardwareEncodePictureFunc_ == nullptr) {
        errorMsg = "Load hardware encode library failed";
        return ERR_IMAGE_ENCODE_FAILED;
    }
    return imageFwkExtManager.doHardwareEncodePictureFunc_(&skStream, opts_, picture_);
}

uint32_t ExtEncoder::EncodeCameraScenePicture(SkWStream& skStream)
{
    uint32_t retCode = ERR_IMAGE_ENCODE_FAILED;
    std::string errorMsg = "Unknown encode failed";
    if (encodeFormat_ == SkEncodedImageFormat::kHEIF) {
        retCode = TryHardwareEncodePicture(skStream, errorMsg);
    } else if (encodeFormat_ == SkEncodedImageFormat::kJPEG) {
        //HARDENCODE
        if (IsPictureSupportHardwareEncode()) {
            retCode = TryHardwareEncodePicture(skStream, errorMsg);
        } else {
            errorMsg = "Not support hardware encode";
        }
        if (retCode != SUCCESS) {
            IMAGE_LOGW("%{public}s, retCode is: %{public}d, try jpeg software encode", errorMsg.c_str(), retCode);
            retCode = EncodeJpegPicture(skStream);
            errorMsg = "Jpeg software encode picture failed";
        }
    }
    if (retCode != SUCCESS) {
        ImageInfo imageInfo;
        picture_->GetMainPixel()->GetImageInfo(imageInfo);
        IMAGE_LOGE("%{public}s, retCode is: %{public}d", errorMsg.c_str(), retCode);
        ReportEncodeFault(imageInfo.size.width, imageInfo.size.height, opts_.format, errorMsg);
    }
    return retCode;
}

uint32_t ExtEncoder::EncodeEditScenePicture()
{
    ImageFuncTimer imageFuncTimer("%s enter", __func__);
    bool cond = !picture_;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_DATA_ABNORMAL, "picture_ is nullptr");
    auto mainPixelMap = picture_->GetMainPixel();
    cond = !mainPixelMap || mainPixelMap->GetAllocatorType() != AllocatorType::DMA_ALLOC;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_DATA_ABNORMAL,
        "MainPixelMap is nullptr or mainPixelMap is not DMA buffer");

    bool sdrIsSRGB = mainPixelMap->GetToSdrColorSpaceIsSRGB();
    SkImageInfo baseInfo = GetSkInfo(mainPixelMap.get(), false, false);
    sptr<SurfaceBuffer> baseSptr;
    bool needConvertToSurfaceBuffer = mainPixelMap->GetNoPaddingUsage();
    if (needConvertToSurfaceBuffer) {
        baseSptr = ConvertToSurfaceBuffer(mainPixelMap.get());
        cond = baseSptr == nullptr;
        CHECK_ERROR_RETURN_RET_LOG(cond, IMAGE_RESULT_CREATE_SURFAC_FAILED,
            "EncodeEditScenePicture ConvertToSurfaceBuffer failed");
        sptr<SurfaceBuffer> srcSptr(reinterpret_cast<SurfaceBuffer*>(mainPixelMap->GetFd()));
        VpeUtils::CopySurfaceBufferInfo(srcSptr, baseSptr);
    } else {
        baseSptr = sptr<SurfaceBuffer>(reinterpret_cast<SurfaceBuffer*>(mainPixelMap->GetFd()));
        cond = !baseSptr;
        CHECK_ERROR_RETURN_RET_LOG(cond, IMAGE_RESULT_CREATE_SURFAC_FAILED, "creat main pixels surfaceBuffer error");
        ImageUtils::FlushSurfaceBuffer(baseSptr);
    }
    uint32_t errorCode = EncodeHeifPicture(baseSptr, baseInfo, sdrIsSRGB);
    if (needConvertToSurfaceBuffer) {
        ImageUtils::SurfaceBuffer_Unreference(baseSptr.GetRefPtr());
    }
    RecycleResources();
    return errorCode;
}

#ifdef HEIF_HW_ENCODE_ENABLE
void ExtEncoder::EncodeHeifMetadata(std::vector<ItemRef> &refs, std::vector<MetaItem> &inputMetas)
{
    if (AssembleExifMetaItem(inputMetas)) {
        AssembleExifRefItem(refs);
    }
    for (const auto& info : HEIF_BLOB_INFOS) {
        auto metaType = MetadataTypeConvertFromHeif(info.type);
        if (metaType == MetadataType::DFXDATA) {
            if (!ImageSystemProperties::GetEncodeDfxDataEnabled() && !opts_.needsPackDfxData) {
                IMAGE_LOGI("no need encode DfxData");
                continue;
            }
        } else if (!opts_.needsPackProperties) {
            IMAGE_LOGD("no need encode blob: %{public}d", metaType);
            continue;
        }
        if (AssembleBlobMetaItem(metaType, inputMetas)) {
            AssembleBlobRefItem(metaType, refs);
        }
    }
    if (AssembleXmpMetaItem(inputMetas)) {
        AssembleXmpRefItem(refs, PRIMARY_IMAGE_ITEM_ID);
    }
}
#endif

uint32_t ExtEncoder::EncodeHeifPicture(sptr<SurfaceBuffer>& mainSptr, SkImageInfo mainInfo, bool sdrIsSRGB)
{
#ifdef HEIF_HW_ENCODE_ENABLE
    uint32_t error = SUCCESS;
    // Declared before the item vectors so the manual SurfaceBuffer references are released after the
    // encoder items holding the buffers are destroyed.
    SurfaceBufferRefCollector refCollector;
    std::vector<ImageItem> inputImgs;
    std::vector<MetaItem> inputMetas;
    std::vector<ItemRef> refs;
    switch (opts_.desiredDynamicRange) {
        case EncodeDynamicRange::AUTO: {
            if (picture_->HasAuxiliaryPicture(AuxiliaryPictureType::GAINMAP) &&
                AssembleHeifHdrPicture(mainSptr, sdrIsSRGB, inputImgs) == SUCCESS) {
                AssembleDualHdrRefItem(refs);
                auto gainmapAux = picture_->GetAuxiliaryPicture(AuxiliaryPictureType::GAINMAP);
                AssembleAuxiliaryXmpMetaItem(gainmapAux, GAINMAP_IMAGE_ITEM_ID, inputMetas, refs);
            } else {
                inputImgs.clear();
                error = AssembleSdrImageItem(mainSptr, mainInfo, inputImgs);
            }
            break;
        }
        case EncodeDynamicRange::SDR:
            error = AssembleSdrImageItem(mainSptr, mainInfo, inputImgs);
            break;
        case EncodeDynamicRange::HDR_VIVID_DUAL: {
            CHECK_ERROR_RETURN_RET_LOG(!picture_->HasAuxiliaryPicture(AuxiliaryPictureType::GAINMAP),
                ERR_IMAGE_ENCODE_FAILED, "Picture don't has GAINMAP pixels");
            error = AssembleHeifHdrPicture(mainSptr, sdrIsSRGB, inputImgs);
            AssembleDualHdrRefItem(refs);
            auto gainmapAux = picture_->GetAuxiliaryPicture(AuxiliaryPictureType::GAINMAP);
            AssembleAuxiliaryXmpMetaItem(gainmapAux, GAINMAP_IMAGE_ITEM_ID, inputMetas, refs);
            break;
        }
        case EncodeDynamicRange::HDR_VIVID_SINGLE:
            IMAGE_LOGE("Heif picture not support HDR_VIVID_SINGLE");
            return ERR_IMAGE_ENCODE_FAILED;
        default:
            return ERR_IMAGE_INVALID_PARAMETER;
    }
    CHECK_ERROR_RETURN_RET(error != SUCCESS, error);
    EncodeHeifMetadata(refs, inputMetas);
    error = AssembleHeifAuxiliaryPicture(inputImgs, refs, inputMetas, refCollector);
    CHECK_ERROR_RETURN_RET(error != SUCCESS, error);
    return DoHeifEncode(inputImgs, inputMetas, refs);
#else
    return ERR_IMAGE_INVALID_PARAMETER;
#endif
}

void ExtEncoder::CheckJpegAuxiliaryTagName()
{
    CHECK_ERROR_RETURN(picture_ == nullptr);
    auto auxTypes = ImageUtils::GetAllAuxiliaryPictureType();
    for (AuxiliaryPictureType auxType : auxTypes) {
        auto auxPicture = picture_->GetAuxiliaryPicture(auxType);
        if (auxPicture == nullptr) {
            continue;
        }
        AuxiliaryPictureInfo auxInfo = auxPicture->GetAuxiliaryPictureInfo();
        auto iter = DEFAULT_AUXILIARY_TAG_MAP.find(auxType);
        if (auxInfo.jpegTagName.size() == 0 && iter != DEFAULT_AUXILIARY_TAG_MAP.end()) {
            auxInfo.jpegTagName = iter->second;
            auxPicture->SetAuxiliaryPictureInfo(auxInfo);
        }
    }
}

uint32_t ExtEncoder::EncodeJpegPicture(SkWStream& skStream)
{
    IMAGE_LOGD("ExtEncoder::EncodeJpegPicture");
    uint32_t error = ERR_IMAGE_ENCODE_FAILED;
    switch (opts_.desiredDynamicRange) {
        case EncodeDynamicRange::AUTO:
            error = EncodeJpegPictureDualVivid(skStream);
            if (error != SUCCESS) {
                IMAGE_LOGI("%{public}s jpeg picture encode dual vivid failed, try encode sdr", __func__);
                error = EncodeJpegPictureSdr(skStream);
            }
            break;
        case EncodeDynamicRange::SDR:
            error = EncodeJpegPictureSdr(skStream);
            break;
        case EncodeDynamicRange::HDR_VIVID_DUAL:
            error = EncodeJpegPictureDualVivid(skStream);
            break;
        case EncodeDynamicRange::HDR_VIVID_SINGLE:
            error = ERR_IMAGE_DECODE_FAILED;
            break;
        default:
            error = ERR_IMAGE_INVALID_PARAMETER;
            break;
    }
    return error;
}

sk_sp<SkData> ExtEncoder::SpliceXmpByMetadata(sk_sp<SkData>& jpegData,
    std::shared_ptr<ImageMetadata>& metadata, const std::string& tag)
{
    bool cond = metadata == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, jpegData, "SpliceXmpIfPresent(%{public}s) no XMP metadata", tag.c_str());
    auto xmpMeta = std::static_pointer_cast<XMPMetadata>(metadata);
    std::string xmpXml;
    uint32_t blobRet = xmpMeta->GetBlob(xmpXml);
    cond = blobRet != SUCCESS || xmpXml.empty();
    CHECK_ERROR_RETURN_RET_LOG(cond, jpegData,
        "SpliceXmpIfPresent(%{public}s) GetBlob failed ret=%{public}u, xmlSize=%{public}zu",
        tag.c_str(), blobRet, xmpXml.size());
    IMAGE_LOGI("SpliceXmpIfPresent(%{public}s) XMP xml size=%{public}zu, jpegSize=%{public}zu",
        tag.c_str(), xmpXml.size(), jpegData->size());
    auto result = HdrJpegPackerHelper::SpliceXmpIntoJpeg(
        static_cast<const uint8_t*>(jpegData->data()), jpegData->size(),
        reinterpret_cast<const uint8_t*>(xmpXml.data()), xmpXml.size());
    cond = result == nullptr || result->size() == 0;
    CHECK_ERROR_RETURN_RET_LOG(cond, jpegData,
        "SpliceXmpIfPresent(%{public}s) SpliceXmpIntoJpeg returned empty", tag.c_str());
    IMAGE_LOGI("SpliceXmpIfPresent(%{public}s) success, injected XMP, output size=%{public}zu",
        tag.c_str(), result->size());
    return result;
}

sk_sp<SkData> ExtEncoder::SpliceXmpIfPresent(sk_sp<SkData>& jpegData, Picture* picture)
{
    bool cond = !opts_.needsPackXMP || jpegData == nullptr || picture == nullptr;
    CHECK_ERROR_RETURN_RET(cond, jpegData);
    auto metadata = picture->GetMetadata(MetadataType::XMP);
    return SpliceXmpByMetadata(jpegData, metadata, "Picture");
}

sk_sp<SkData> ExtEncoder::SpliceXmpIfPresent(sk_sp<SkData>& jpegData, std::shared_ptr<AuxiliaryPicture>& auxPicture)
{
    bool cond = !opts_.needsPackXMP || jpegData == nullptr || auxPicture == nullptr;
    CHECK_ERROR_RETURN_RET(cond, jpegData);
    auto metadata = auxPicture->GetMetadata(MetadataType::XMP);
    return SpliceXmpByMetadata(jpegData, metadata, "AuxPicture");
}

sk_sp<SkData> ExtEncoder::EncodeJpegOptionalDepthMap()
{
    // Encode depth map as independent JPEG with URN APP2 marker (if present)
    sk_sp<SkData> depthImageData;
    if (picture_->GetAuxiliaryPicture(AuxiliaryPictureType::DEPTH_IMAGE) != nullptr) {
        auto depthPixelmap = picture_->GetAuxiliaryPicture(AuxiliaryPictureType::DEPTH_IMAGE);
        uint32_t depthRet = EncodeJpegDepthMap(depthPixelmap, depthImageData, AuxiliaryPictureType::DEPTH_IMAGE);
        if (depthRet != SUCCESS) {
            IMAGE_LOGE("EncodeJpegDepthMap failed: %{public}u, drop depth map and continue HDR encoding", depthRet);
            depthImageData = nullptr;
        }
    }
    return depthImageData;
}

uint32_t ExtEncoder::EncodeJpegPictureDualVividInner(SkWStream& skStream, std::shared_ptr<PixelMap>& mainPixelmap,
    std::shared_ptr<PixelMap>& gainmapPixelmap)
{
    bool mainIsSRGB = mainPixelmap->GetToSdrColorSpaceIsSRGB();
    SkImageInfo baseInfo = GetSkInfo(mainPixelmap.get(), false, mainIsSRGB);
    sptr<SurfaceBuffer> baseSptr(reinterpret_cast<SurfaceBuffer*>(mainPixelmap->GetFd()));
    CHECK_ERROR_RETURN_RET_LOG(baseSptr == nullptr, ERR_IMAGE_INVALID_PARAMETER,
        "%{public}s main pixelmap surface buffer is null", __func__);
    VpeUtils::SetSbMetadataType(baseSptr, CM_IMAGE_HDR_VIVID_DUAL);
    VpeUtils::SetSbColorSpaceType(baseSptr, mainIsSRGB ? CM_SRGB_FULL : CM_P3_FULL);
    pixelmap_ = mainPixelmap.get();
    IMAGE_LOGI("EncodeJpegPictureDualVividInner: injecting XMP into HDR main image");
    sk_sp<SkData> baseImageData = GetImageEncodeData(baseSptr, baseInfo, opts_.needsPackProperties);
    baseImageData = SpliceXmpIfPresent(baseImageData, picture_);

    // Only the main picture needs C2PA space; reset to avoid
    // reserving C2PA space in gainmap and auxiliary pictures.
    opts_.c2paDataSize = 0;

    bool gainmapIsSRGB = gainmapPixelmap->GetToSdrColorSpaceIsSRGB();
    SkImageInfo gainmapInfo = GetSkInfo(gainmapPixelmap.get(), true, gainmapIsSRGB);
    ImageInfo tempInfo;
    gainmapPixelmap->GetImageInfo(tempInfo);
    gainmapInfo = gainmapInfo.makeWH(tempInfo.size.width, tempInfo.size.height);
    sptr<SurfaceBuffer> gainMapSptr(reinterpret_cast<SurfaceBuffer*>(gainmapPixelmap->GetFd()));
    CHECK_ERROR_RETURN_RET_LOG(gainMapSptr == nullptr, ERR_IMAGE_INVALID_PARAMETER,
        "%{public}s gainmap pixelmap surface buffer is null", __func__);
    VpeUtils::SetSbMetadataType(gainMapSptr, CM_METADATA_NONE);
    VpeUtils::SetSbColorSpaceType(gainMapSptr, gainmapIsSRGB ? CM_SRGB_FULL : CM_P3_FULL);
    pixelmap_ = gainmapPixelmap.get();
    uint8_t savedQuality = opts_.quality;
    opts_.quality = GetAuxiliaryQuality(AuxiliaryPictureType::GAINMAP);
    IMAGE_LOGI("EncodeJpegPictureDualVividInner: gainmap quality=%{public}u (saved=%{public}u)",
        opts_.quality, savedQuality);
    sk_sp<SkData> gainMapImageData = GetImageEncodeData(gainMapSptr, gainmapInfo, false);
    opts_.quality = savedQuality;

    auto gainmapAuxPicture = picture_->GetAuxiliaryPicture(AuxiliaryPictureType::GAINMAP);
    gainMapImageData = SpliceXmpIfPresent(gainMapImageData, gainmapAuxPicture);

    HdrMetadata hdrMetadata = GetHdrMetadata(baseSptr, gainMapSptr);

    sk_sp<SkData> depthImageData = EncodeJpegOptionalDepthMap();

    SkDynamicMemoryWStream hdrStream;
    uint32_t error = HdrJpegPackerHelper::SpliceHdrStream(baseImageData, gainMapImageData,
        hdrStream, hdrMetadata, depthImageData);
    IMAGE_LOGD("%{public}s splice hdr stream result is: %{public}u", __func__, error);
    if (error == SUCCESS) {
        sk_sp<SkData> hdrSkData = hdrStream.detachAsData();
        skStream.write(hdrSkData->data(), hdrSkData->size());
        EncodeJpegAllBlobMetadata(skStream);
        EncodeJpegAuxiliaryPictures(skStream);
    }
    return error;
}

uint32_t ExtEncoder::EncodeJpegPictureDualVivid(SkWStream& skStream)
{
    ImageFuncTimer imageFuncTimer("%s enter", __func__);
    bool cond = picture_->HasAuxiliaryPicture(AuxiliaryPictureType::GAINMAP);
    CHECK_ERROR_RETURN_RET_LOG(!cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s no gainmap in picture", __func__);
    auto mainPixelmap = picture_->GetMainPixel();
    auto gainmapPixelmap = picture_->GetGainmapPixelMap();
    cond = !mainPixelmap || !gainmapPixelmap;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "%{public}s mainPixelmap or gainmapPixelmap is null", __func__);
    AllocatorType mainAllocType = mainPixelmap->GetAllocatorType();
    AllocatorType gainmapAllocType = gainmapPixelmap->GetAllocatorType();
    cond = mainAllocType != AllocatorType::DMA_ALLOC || gainmapAllocType != AllocatorType::DMA_ALLOC;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED,
        "%{public}s AllocatorType is not DMA, mainAllocType: %{public}d, gainmapAllocType: %{public}d",
        __func__, mainAllocType, gainmapAllocType);
    return EncodeJpegPictureDualVividInner(skStream, mainPixelmap, gainmapPixelmap);
}

uint32_t ExtEncoder::EncodeJpegPictureSdr(SkWStream& skStream)
{
    ImageFuncTimer imageFuncTimer("%s enter", __func__);
    auto mainPixelmap = picture_->GetMainPixel();
    bool cond = !mainPixelmap;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "%{public}s mainPixelmap is null", __func__);
    pixelmap_ = mainPixelmap.get();
    uint32_t error = ERR_IMAGE_ENCODE_FAILED;
    SkDynamicMemoryWStream tempStream;
    if (!mainPixelmap->IsHdr()) {
        error = EncodeImageByPixelMap(mainPixelmap.get(), opts_.needsPackProperties, tempStream);
        IMAGE_LOGD("%{public}s encode sdr picture result is: %{public}u", __func__, error);
    } else {
        cond = mainPixelmap->GetAllocatorType() != AllocatorType::DMA_ALLOC;
        CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "pixelmap is 10bit, but not dma buffer");
        bool mainIsSRGB = mainPixelmap->GetToSdrColorSpaceIsSRGB();
        SkImageInfo baseInfo = GetSkInfo(mainPixelmap.get(), false, mainIsSRGB);
        sptr<SurfaceBuffer> baseSptr(reinterpret_cast<SurfaceBuffer*>(mainPixelmap->GetFd()));
        VpeUtils::SetSbMetadataType(baseSptr, CM_IMAGE_HDR_VIVID_DUAL);
        VpeUtils::SetSbColorSpaceType(baseSptr, mainIsSRGB ? CM_SRGB_FULL : CM_P3_FULL);
        error = EncodeImageBySurfaceBuffer(baseSptr, baseInfo, opts_.needsPackProperties, tempStream);
        IMAGE_LOGD("%{public}s encode hdr picture result is: %{public}u", __func__, error);
    }
    if (error == SUCCESS) {
        sk_sp<SkData> mainData = tempStream.detachAsData();
        IMAGE_LOGI("SDR path: injecting XMP into main image");
        mainData = SpliceXmpIfPresent(mainData, picture_);

        // Encode depth map as independent JPEG with URN APP2 marker (if present)
        sk_sp<SkData> depthImageData;
        if (picture_->GetAuxiliaryPicture(AuxiliaryPictureType::DEPTH_IMAGE) != nullptr) {
            auto depthPixelmap = picture_->GetAuxiliaryPicture(AuxiliaryPictureType::DEPTH_IMAGE);
            uint32_t depthRet = EncodeJpegDepthMap(depthPixelmap, depthImageData, AuxiliaryPictureType::DEPTH_IMAGE);
            if (depthRet != SUCCESS) {
                IMAGE_LOGE("EncodeJpegDepthMap failed: %{public}u, continue main encoding", depthRet);
                depthImageData = nullptr;
            }
        }
        if (depthImageData != nullptr) {
            // SDR: splice base + depth into MPF (2 images)
            error = HdrJpegPackerHelper::SpliceSdrDepthStream(mainData, depthImageData, skStream);
            CHECK_ERROR_RETURN_RET_LOG(error != SUCCESS, error, "SpliceSdrDepthStream failed");
        } else {
            CHECK_ERROR_RETURN_RET_LOG(mainData == nullptr || mainData->size() == 0,
                ERR_IMAGE_ENCODE_FAILED, "mainData is empty");
            skStream.write(mainData->data(), mainData->size());
        }
        EncodeJpegAllBlobMetadata(skStream);
        // Only the main picture needs C2PA space; reset to avoid
        // reserving C2PA space in auxiliary pictures.
        opts_.c2paDataSize = 0;
        EncodeJpegAuxiliaryPictures(skStream);
    }
    return error;
}

static bool GetMetadataValueInt32(const std::shared_ptr<ImageMetadata>& metadata, const std::string& key,
    int32_t& outVal)
{
    std::string strVal("");
    uint32_t u32Val = 0;
    bool cond = metadata == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s: metadata is nullptr!", __func__);
    cond = metadata->GetValue(key, strVal) != SUCCESS || !ImageUtils::StrToUint32(strVal, u32Val);
    CHECK_ERROR_RETURN_RET_LOG(cond, false,
        "%{public}s: get metadata key[%{public}s]'s value failed!", __func__, key.c_str());
    outVal = static_cast<int32_t>(u32Val);
    return true;
}

static bool CheckFragmentMetadata(Picture* picture, Media::Rect& outData)
{
    bool cond = !picture || !picture->GetMainPixel() ||
        !picture->HasAuxiliaryPicture(AuxiliaryPictureType::FRAGMENT_MAP);
    CHECK_ERROR_RETURN_RET_LOG(cond, false,
        "%{public}s: picture or mainPixelMap or fragment picture does not exist!", __func__);
    int32_t mainW = picture->GetMainPixel()->GetWidth();
    int32_t mainH = picture->GetMainPixel()->GetHeight();

    auto fragmentPicture = picture->GetAuxiliaryPicture(AuxiliaryPictureType::FRAGMENT_MAP);
    auto fragmentMetadata = fragmentPicture->GetMetadata(MetadataType::FRAGMENT);
    cond = fragmentMetadata == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s: fragmentMetadata is nullptr!", __func__);
    cond = !GetMetadataValueInt32(fragmentMetadata, FRAGMENT_METADATA_KEY_X, outData.left) ||
        !GetMetadataValueInt32(fragmentMetadata, FRAGMENT_METADATA_KEY_Y, outData.top) ||
        !GetMetadataValueInt32(fragmentMetadata, FRAGMENT_METADATA_KEY_WIDTH, outData.width) ||
        !GetMetadataValueInt32(fragmentMetadata, FRAGMENT_METADATA_KEY_HEIGHT, outData.height);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s: GetMetadataValueInt32 failed!", __func__);
    if (!ImageUtils::IsInRange(outData.left, 0, mainW) || !ImageUtils::IsInRange(outData.top, 0, mainH) ||
        !ImageUtils::IsInRange(outData.width, 0, mainW) || !ImageUtils::IsInRange(outData.height, 0, mainH) ||
        outData.width > mainW - outData.left || outData.height > mainH - outData.top) {
        IMAGE_LOGW("%{public}s: Fragment Rect is not in main Rect!", __func__);
        return false;
    }
    return true;
}

uint32_t ExtEncoder::EncodeJpegDepthMap(std::shared_ptr<AuxiliaryPicture>& depthAuxPicture,
    sk_sp<SkData>& depthJpegData, AuxiliaryPictureType auxType)
{
    CHECK_ERROR_RETURN_RET_LOG(depthAuxPicture == nullptr, ERR_IMAGE_INVALID_PARAMETER, "depth aux picture is null");
    auto pixelMap = depthAuxPicture->GetContentPixel();
    CHECK_ERROR_RETURN_RET_LOG(pixelMap == nullptr, ERR_IMAGE_DATA_ABNORMAL, "depth content pixelmap is null");
    // Single-Y (Y8/YUV_400) depth input cannot be encoded directly; convert to
    // NV12 (Y copied + neutral UV) and encode through the standard NV12 path.
    Media::PixelFormat srcFormat = pixelMap->GetPixelFormat();
    std::unique_ptr<Media::PixelMap> convertedPixelMap;
    IMAGE_LOGI("EncodeJpegDepthMap: single-Y (format=%{public}d) depth input, converting to NV12", srcFormat);
    if (srcFormat == Media::PixelFormat::Y8 || srcFormat == Media::PixelFormat::YUV_400) {
        convertedPixelMap = ConvertSingleYToNV12(pixelMap);
        CHECK_ERROR_RETURN_RET_LOG(convertedPixelMap == nullptr, ERR_IMAGE_ENCODE_FAILED,
            "EncodeJpegDepthMap convert single-Y to NV12 failed");
        pixelMap = std::move(convertedPixelMap);
    }

    ScopeRestorer<Media::PixelMap*> pixelmapRestorer(pixelmap_, pixelMap.get());
    uint8_t savedQuality = opts_.quality;
    opts_.quality = GetAuxiliaryQuality(auxType);
    IMAGE_LOGI("EncodeJpegDepthMap: auxType=%{public}d, savedQuality=%{public}u, using quality=%{public}u",
        auxType, savedQuality, opts_.quality);
    sk_sp<SkData> jpegData = nullptr;
    if (pixelMap->GetAllocatorType() != AllocatorType::DMA_ALLOC || pixelMap->GetFd() == nullptr) {
        SkDynamicMemoryWStream nonDMAStream;
        uint32_t error = EncodeImageByPixelMap(pixelmap_, false, nonDMAStream);
        if (error != SUCCESS) {
            opts_.quality = savedQuality;
            IMAGE_LOGE("EncodeJpegDepthMap non-DMA encode failed: %{public}u", error);
            return ERR_IMAGE_ENCODE_FAILED;
        }
        jpegData = nonDMAStream.detachAsData();
    } else {
        sptr<SurfaceBuffer> auxSptr(reinterpret_cast<SurfaceBuffer*>(pixelMap->GetFd()));
        bool isSRGB = pixelMap->GetToSdrColorSpaceIsSRGB();
        SkImageInfo skInfo = GetSkInfo(pixelmap_, false, isSRGB);
        jpegData = GetImageEncodeData(auxSptr, skInfo, false);
    }
    opts_.quality = savedQuality;
    CHECK_ERROR_RETURN_RET_LOG(jpegData == nullptr || jpegData->data() == nullptr,
        ERR_IMAGE_ENCODE_FAILED, "EncodeJpegDepthMap: jpegData is null");

    // Inject XMP APP1 into depth map JPEG (if needsPackXMP and XMP metadata present)
    // Depth map type is identified by ohAux:AuxiliaryImageType="disparity" in XMP APP1, no URN APP2 needed
    jpegData = SpliceXmpIfPresent(jpegData, depthAuxPicture);
    depthJpegData = jpegData;
    return SUCCESS;
}

void ExtEncoder::EncodeJpegAuxiliaryPictures(SkWStream& skStream)
{
    ImageFuncTimer imageFuncTimer("%s enter", __func__);
    auto auxTypes = ImageUtils::GetAllAuxiliaryPictureType();
    for (AuxiliaryPictureType auxType : auxTypes) {
        auto auxPicture = picture_->GetAuxiliaryPicture(auxType);
        // Gainmap and depth map have been encoded before (MPF APP2), thumbnail is not encoded
        if (auxPicture == nullptr || auxType == AuxiliaryPictureType::GAINMAP ||
            auxType == AuxiliaryPictureType::THUMBNAIL || auxType == AuxiliaryPictureType::DEPTH_IMAGE) {
            IMAGE_LOGI("%{public}s skip auxiliary picture type: %{public}d (auxPicture null=%{public}d)",
                __func__, auxType, auxPicture == nullptr);
            continue;
        }
        IMAGE_LOGI("%{public}s try to encode auxiliary picture type: %{public}d", __func__, auxType);
        uint32_t error = ERR_IMAGE_ENCODE_FAILED;
        size_t writtenSize = skStream.bytesWritten();
        if (ImageUtils::IsAuxiliaryPictureEncoded(auxType)) {
            error = WriteJpegCodedData(auxPicture, skStream);
        } else {
            error = WriteJpegUncodedData(auxPicture, skStream);
        }
        if (error != SUCCESS) {
            IMAGE_LOGE("%{public}s encode auxiliary picture type [%{public}d] failed, error: %{public}u",
                __func__, auxType, error);
        } else {
            uint32_t currentDataSize = static_cast<uint32_t>(skStream.bytesWritten() - writtenSize);
            WriteJpegAuxiliarySizeAndTag(currentDataSize, auxPicture, skStream);
        }
    }
}

void ExtEncoder::EncodeJpegAllBlobMetadata(SkWStream& skStream)
{
    ImageFuncTimer imageFuncTimer("%s enter", __func__);
    CHECK_ERROR_RETURN(picture_ == nullptr);
    for (const auto& iter : BLOB_METADATA_TAG_MAP) {
        auto metadataPtr = picture_->GetMetadata(iter.first);
        if (metadataPtr == nullptr) {
            IMAGE_LOGD("Don't have this blob %{public}d", iter.first);
            continue;
        }
        if (iter.first == MetadataType::DFXDATA) {
            if (!ImageSystemProperties::GetEncodeDfxDataEnabled() && !opts_.needsPackDfxData) {
                IMAGE_LOGI("no need encode DfxData");
                continue;
            }
        } else if (!opts_.needsPackProperties) {
            IMAGE_LOGD("no need encode blob: %{public}d", iter.first);
            continue;
        }
        uint8_t* bytes = metadataPtr->GetBlobPtr();
        uint32_t writeSize = metadataPtr->GetBlobSize();
        if (bytes == nullptr || writeSize == 0) {
            continue;
        }
        IMAGE_LOGI("%{public}s try to encode blob metadata, type is: %{public}d, datasize : %{public}u",
            __func__, iter.first, writeSize);
        skStream.write(bytes, writeSize);
        std::vector<uint8_t> dataSize = JpegMpfPacker::PackDataSize(writeSize, false);
        skStream.write(dataSize.data(), dataSize.size());
        std::string tagName = iter.second;
        std::vector<uint8_t> dataTag;
        dataTag.reserve(BLOB_METADATA_TAG_LENGTH);
        dataTag.insert(dataTag.end(), tagName.begin(), tagName.end());
        dataTag.resize(BLOB_METADATA_TAG_LENGTH);
        skStream.write(dataTag.data(), dataTag.size());
    }
}

bool ConvertBufferToData(sptr<SurfaceBuffer>& surfaceBuffer, std::vector<uint8_t>& pixels)
{
    if (surfaceBuffer == nullptr) {
        return false;
    }
    uint32_t width = static_cast<uint32_t>(surfaceBuffer->GetWidth());
    uint32_t height = static_cast<uint32_t>(surfaceBuffer->GetHeight());
    uint32_t stride = static_cast<uint32_t>(surfaceBuffer->GetStride());
    uint32_t dstStride = width * RGBA8888_PIXEL_BYTES;
    uint32_t bufferSize = height * dstStride;
    uint8_t *srcBuf = static_cast<uint8_t *>(surfaceBuffer->GetVirAddr());
    pixels.resize(bufferSize);
    uint8_t *dstBuf = pixels.data();
    for (uint32_t i = 0; i < height; ++i) {
        if (memcpy_s(dstBuf + i * dstStride, dstStride, srcBuf + i * stride, dstStride) != EOK) {
            IMAGE_LOGE("HDR-IMAGE ConvertBufferToData copy memory failed");
            return false;
        }
    }
    return true;
}

void SetLogResMapColorSpaceType(CM_ColorSpaceType& colorSpaceType, LogResMapMetadata& colorData)
{
    uint32_t colorSpace = static_cast<uint32_t>(colorSpaceType);
    colorData.primaries = static_cast<CM_ColorPrimaries>(colorSpace & CM_PRIMARIES_MASK);
    colorData.transfunc = static_cast<CM_TransFunc>((colorSpace & CM_TRANSFUNC_MASK) >> TRANSFUNC_OFFSET);
    colorData.matrix = static_cast<CM_Matrix>((colorSpace & CM_MATRIX_MASK) >> MATRIX_OFFSET);
    colorData.range = static_cast<CM_Range>((colorSpace & CM_RANGE_MASK) >> RANGE_OFFSET);
}

void ExtEncoder::EncodeLogVideoDataToBlobMetadata(sptr<SurfaceBuffer>& surfaceBuffer, SkWStream& skStream)
{
    // write version
    const char version[] = RFIMAGE_ID;
    std::string versionTag(version, sizeof(version) - 1);
    std::vector<uint8_t> versionDataTag(versionTag.begin(), versionTag.end());
    skStream.write(versionDataTag.data(), versionDataTag.size());
    // write colors
    LogResMapMetadata colorData;
    CM_ColorSpaceType colorSpaceType;
    VpeUtils::GetSbColorSpaceType(surfaceBuffer, colorSpaceType);
    SetLogResMapColorSpaceType(colorSpaceType, colorData);
    colorData.width = static_cast<uint16_t>(surfaceBuffer->GetWidth());
    colorData.height = static_cast<uint16_t>(surfaceBuffer->GetHeight());
    colorData.pixelFormat = static_cast<uint16_t>(surfaceBuffer->GetFormat());
    CHECK_ERROR_RETURN_LOG(surfaceBuffer->GetFormat() != GRAPHIC_PIXEL_FMT_RGBA_8888,
        "HDR-IMAGE encode res-map unsupported format");
    size_t colorDataSize = sizeof(colorData);
    skStream.write(&colorData, colorDataSize);
    // write pixels
    std::vector<uint8_t> pixels;
    if (!ConvertBufferToData(surfaceBuffer, pixels)) {
        return;
    }
    size_t pixelSize = pixels.size();
    skStream.write(pixels.data(), pixelSize);
    // write size
    size_t writeSize = versionDataTag.size() + colorDataSize + pixelSize;
    IMAGE_LOGI("HDR-IMAGE try to encode Log-video metadata, datasize %{public}zu", writeSize);
    std::vector<uint8_t> dataSize = JpegMpfPacker::PackDataSize(writeSize, false);
    skStream.write(dataSize.data(), dataSize.size());
    // write tag
    const char rawTagName[] = "Res-Map\0";
    std::string tagName(rawTagName, sizeof(rawTagName) - 1);
    std::vector<uint8_t> dataTag(tagName.begin(), tagName.end());
    skStream.write(dataTag.data(), dataTag.size());
}

uint32_t ExtEncoder::WriteJpegCodedData(std::shared_ptr<AuxiliaryPicture>& auxPicture, SkWStream& skStream)
{
    auto pixelMap = auxPicture->GetContentPixel();
    bool cond = pixelMap == nullptr;
    CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_DATA_ABNORMAL);
    pixelmap_ = pixelMap.get();
    uint8_t savedQuality = opts_.quality;
    opts_.quality = GetAuxiliaryQuality(auxPicture->GetType());
    IMAGE_LOGI("WriteJpegCodedData: auxType=%{public}d, savedQuality=%{public}u, using quality=%{public}u",
        auxPicture->GetType(), savedQuality, opts_.quality);
    sk_sp<SkData> skData = nullptr;
    if (pixelMap->GetAllocatorType() != AllocatorType::DMA_ALLOC || pixelMap->GetFd() == nullptr) {
        SkDynamicMemoryWStream nonDMAStream;
        uint32_t error = EncodeImageByPixelMap(pixelmap_, false, nonDMAStream);
        IMAGE_LOGD("%{public}s EncodeImageByPixelMap result: %{public}u", __func__, error);
        skData = nonDMAStream.detachAsData();
    } else {
        sptr<SurfaceBuffer> auxSptr(reinterpret_cast<SurfaceBuffer*>(pixelMap->GetFd()));
        bool isSRGB = pixelMap->GetToSdrColorSpaceIsSRGB();
        SkImageInfo skInfo = GetSkInfo(pixelmap_, false, isSRGB);
        skData = GetImageEncodeData(auxSptr, skInfo, false);
    }
    opts_.quality = savedQuality;
    cond = skData == nullptr;
    CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_ENCODE_FAILED);
    IMAGE_LOGI("WriteJpegCodedData: injecting XMP into auxiliary picture");
    sk_sp<SkData> xmpInjectedData = SpliceXmpIfPresent(skData, auxPicture);
    cond = auxPicture->GetType() == AuxiliaryPictureType::FRAGMENT_MAP;
    CHECK_ERROR_RETURN_RET(cond, SpliceFragmentStream(skStream, xmpInjectedData));
    skStream.write(xmpInjectedData->data(), xmpInjectedData->size());
    return SUCCESS;
}

uint32_t ExtEncoder::SpliceFragmentStream(SkWStream& skStream, sk_sp<SkData>& skData)
{
    Media::Rect fragmentMetadata;
    bool cond = !CheckFragmentMetadata(picture_, fragmentMetadata);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_PROPERTY_NOT_EXIST,
        "%{public}s: CheckFragmentMetadata failed!", __func__);
    cond = skData == nullptr || skData->data() == nullptr || skData->size() <= JPEG_MARKER_TAG_SIZE;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_MEDIA_VALUE_INVALID, "%{public}s: skData is null or too small!", __func__);
    const uint8_t* dataBytes = reinterpret_cast<const uint8_t*>(skData->data());
    // write JPEG SOI(0xFFD8)
    skStream.write(dataBytes, JPEG_MARKER_TAG_SIZE);
    std::vector<uint8_t> packedFragmentMetadata = JpegMpfPacker::PackFragmentMetadata(fragmentMetadata);
    // write fragment metadata
    skStream.write(packedFragmentMetadata.data(), packedFragmentMetadata.size());
    // write fragment auxiliary image data
    skStream.write(dataBytes + JPEG_MARKER_TAG_SIZE, skData->size() - JPEG_MARKER_TAG_SIZE);
    return SUCCESS;
}

uint32_t ExtEncoder::WriteJpegUncodedData(std::shared_ptr<AuxiliaryPicture>& auxPicture, SkWStream& skStream)
{
    auto pixelMap = auxPicture->GetContentPixel();
    bool cond = pixelMap == nullptr;
    CHECK_ERROR_RETURN_RET(cond, ERR_IMAGE_DATA_ABNORMAL);
    void* bytes = nullptr;
    uint32_t size = 0;
    Size imageSize;
    if (pixelMap->GetAllocatorType() != AllocatorType::DMA_ALLOC || pixelMap->GetFd() == nullptr) {
        bytes = pixelMap->GetWritablePixels();
        size = pixelMap->GetCapacity();
        imageSize.width = pixelMap->GetWidth();
        imageSize.height = pixelMap->GetHeight();
    } else {
        auto surfaceBuffer = reinterpret_cast<SurfaceBuffer*>(pixelMap->GetFd());
        bytes = surfaceBuffer->GetVirAddr();
        size = surfaceBuffer->GetSize();
        imageSize.width = surfaceBuffer->GetWidth();
        imageSize.height = surfaceBuffer->GetHeight();
    }
    uint64_t writeSizeValue = static_cast<uint64_t>(static_cast<uint32_t>(imageSize.width)) *
        static_cast<uint64_t>(static_cast<uint32_t>(imageSize.height));
    AuxiliaryPictureInfo auxInfo = auxPicture->GetAuxiliaryPictureInfo();
    if (auxInfo.auxiliaryPictureType == AuxiliaryPictureType::DEPTH_MAP) {
        writeSizeValue *= DEPTH_MAP_BYTES;
    } else if (auxInfo.auxiliaryPictureType == AuxiliaryPictureType::LINEAR_MAP) {
        writeSizeValue *= LINEAR_MAP_BYTES;
    }
    CHECK_ERROR_RETURN_RET_LOG(writeSizeValue > UINT32_MAX, ERR_IMAGE_DATA_ABNORMAL,
        "auxiliary picture write size overflow");
    uint32_t writeSize = static_cast<uint32_t>(writeSizeValue);
    IMAGE_LOGD("%{public}s auxType: %{public}d, width: %{public}d, height: %{public}d, buffer size: %{public}u,"
        " write size: %{public}u", __func__, auxInfo.auxiliaryPictureType, imageSize.width, imageSize.height,
        size, writeSize);
    skStream.write(bytes, std::min(size, writeSize));
    return SUCCESS;
}

void ExtEncoder::WriteJpegAuxiliarySizeAndTag(uint32_t size, std::shared_ptr<AuxiliaryPicture>& auxPicture,
    SkWStream& skStream)
{
    // Write auxiliary image size(little endian)
    std::vector<uint8_t> auxSize = JpegMpfPacker::PackDataSize(size, false);
    skStream.write(auxSize.data(), auxSize.size());

    // Write auxiliary tag name
    AuxiliaryPictureInfo auxInfo = auxPicture->GetAuxiliaryPictureInfo();
    std::vector<uint8_t> tagName = JpegMpfPacker::PackAuxiliaryTagName(auxInfo.jpegTagName);
    skStream.write(tagName.data(), tagName.size());
}
#endif

#ifdef HEIF_HW_ENCODE_ENABLE
static size_t GetBufferSize(size_t contentSize)
{
    return sizeof(PropertyType) + sizeof(int) + contentSize;
}

// format: enum + int buffersize + buffer
static bool FillImagePropertyItem(const std::shared_ptr<AbsMemory> &mem, const size_t offset,
    PropertyType type, const void* payloadData, size_t payloadSize)
{
    uint8_t* memData = reinterpret_cast<uint8_t*>(mem->data.data);
    size_t memSize = mem->data.size;
    IMAGE_LOGD("FileImagePropertyItem memSize is %{public}ld, payloadSize is %{public}ld", memSize, payloadSize);
    IMAGE_LOGD("FileImagePropertyItem sizeof(type) is %{public}ld, sizeof(payloadSize) %{public}ld",
        sizeof(type), sizeof(payloadSize));
    bool cond = payloadSize > INT32_MAX;
    CHECK_INFO_RETURN_RET_LOG(cond, false, "payloadSize is over INT32_MAX");
    int payloadIntSize = static_cast<int>(payloadSize);
    size_t typeSize = sizeof(type);
    size_t intSize = sizeof(int);
    size_t totalSize = typeSize + intSize + payloadSize;
    cond = (offset >= memSize) || (totalSize > memSize - offset);
    CHECK_INFO_RETURN_RET_LOG(cond, false, "FillImagePropertyItem offset or size overflow");
    bool res = (memcpy_s(memData + offset, memSize - offset, &type, typeSize) == EOK) &&
        (memcpy_s(memData + offset + typeSize, memSize - offset - typeSize, &payloadIntSize, intSize) == EOK) &&
        (memcpy_s(memData + offset + typeSize + intSize, memSize - offset - typeSize - intSize,
        payloadData, payloadSize) == EOK);
    return res;
}

std::shared_ptr<AbsMemory> ExtEncoder::AllocateNewSharedMem(size_t memorySize, std::string tag)
{
    MemoryData memoryData{};
    memoryData.size = memorySize;
    memoryData.tag = tag.empty() ? DEFAULT_ASHMEM_TAG.c_str() : tag.c_str();
    std::unique_ptr<AbsMemory> memory =
        MemoryManager::CreateMemory(AllocatorType::SHARE_MEM_ALLOC, memoryData);
    std::shared_ptr<AbsMemory> res = std::move(memory);
    return res;
}

bool ExtEncoder::GetStaticMetadata(HdrMetadata& metadata, MasteringDisplayColourVolume& color, ContentLightLevel& light)
{
    HdrStaticMetadata staticMetadata;
    size_t staticMetadataSize = sizeof(HdrStaticMetadata);
    bool cond = metadata.staticMetadata.size() < staticMetadataSize;
    CHECK_INFO_RETURN_RET_LOG(cond, false, "GetStaticMetadata failed");
    cond = memcpy_s(&staticMetadata, staticMetadataSize,
        metadata.staticMetadata.data(), metadata.staticMetadata.size()) != EOK;
    CHECK_INFO_RETURN_RET_LOG(cond, false, "GetStaticMetadata failed, memcpy_s failed");
    color.displayPrimariesRX =
        (uint16_t)(STATIC_METADATA_COLOR_SCALE * staticMetadata.smpte2086.displayPrimaryRed.x);
    color.displayPrimariesRY =
        (uint16_t)(STATIC_METADATA_COLOR_SCALE * staticMetadata.smpte2086.displayPrimaryRed.y);
    color.displayPrimariesGX =
        (uint16_t)(STATIC_METADATA_COLOR_SCALE * staticMetadata.smpte2086.displayPrimaryGreen.x);
    color.displayPrimariesGY =
        (uint16_t)(STATIC_METADATA_COLOR_SCALE * staticMetadata.smpte2086.displayPrimaryGreen.y);
    color.displayPrimariesBX =
        (uint16_t)(STATIC_METADATA_COLOR_SCALE * staticMetadata.smpte2086.displayPrimaryBlue.x);
    color.displayPrimariesBY =
        (uint16_t)(STATIC_METADATA_COLOR_SCALE * staticMetadata.smpte2086.displayPrimaryBlue.y);
    color.whitePointX = (uint16_t)(STATIC_METADATA_COLOR_SCALE * staticMetadata.smpte2086.whitePoint.x);
    color.whitePointY = (uint16_t)(STATIC_METADATA_COLOR_SCALE * staticMetadata.smpte2086.whitePoint.y);
    color.maxDisplayMasteringLuminance = (uint32_t)staticMetadata.smpte2086.maxLuminance;
    color.minDisplayMasteringLuminance = (uint32_t)(STATIC_METADATA_LUM_SCALE * staticMetadata.smpte2086.minLuminance);
    light.maxContentLightLevel = (uint16_t)staticMetadata.cta861.maxContentLightLevel;
    light.maxPicAverageLightLevel = (uint16_t)staticMetadata.cta861.maxFrameAverageLightLevel;
    return true;
}

bool ExtEncoder::GetToneMapChannel(ISOMetadata& metadata, ToneMapChannel& channel, uint8_t index)
{
    bool cond = index > GAINMAP_CHANNEL_MULTI - 1;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "GetToneMapChannel index:[%{public}d] unsupported", index);
    channel.gainMapMin.numerator = DEFAULT_DENOMINATOR * metadata.enhanceClippedThreholdMinGainmap[index];
    channel.gainMapMin.denominator = DEFAULT_DENOMINATOR;
    channel.gainMapMax.numerator = DEFAULT_DENOMINATOR * metadata.enhanceClippedThreholdMaxGainmap[index];
    channel.gainMapMax.denominator = DEFAULT_DENOMINATOR;
    if (metadata.enhanceMappingGamma[index] > 0.0f) {
        channel.gamma.numerator = DEFAULT_DENOMINATOR * metadata.enhanceMappingGamma[index];
    } else {
        channel.gamma.numerator = 0;
    }
    channel.gamma.denominator = DEFAULT_DENOMINATOR;
    channel.baseOffset.numerator = DEFAULT_DENOMINATOR * metadata.enhanceMappingBaselineOffset[index];
    channel.baseOffset.denominator = DEFAULT_DENOMINATOR;
    channel.alternateOffset.numerator = DEFAULT_DENOMINATOR * metadata.enhanceMappingAlternateOffset[index];
    channel.alternateOffset.denominator = DEFAULT_DENOMINATOR;
    IMAGE_LOGD("GetToneMapChannel [%{public}d],gainmapMin:%{public}f, gainmapMax:%{public}f,"
        "gamma:%{public}f,baseOffset:%{public}f, alternateOffset:%{public}f", index,
        metadata.enhanceClippedThreholdMinGainmap[index], metadata.enhanceClippedThreholdMaxGainmap[index],
        metadata.enhanceMappingGamma[index],
        metadata.enhanceMappingBaselineOffset[index], metadata.enhanceMappingAlternateOffset[index]);
    return true;
}

bool ExtEncoder::GetToneMapMetadata(HdrMetadata& metadata, ToneMapMetadata& toneMapMetadata)
{
    ISOMetadata isoMeta = metadata.extendMeta.metaISO;
    toneMapMetadata.useBaseColorSpace = (isoMeta.useBaseColorFlag == 1) ? true : false;
    toneMapMetadata.channelCnt = (isoMeta.gainmapChannelNum == GAINMAP_CHANNEL_MULTI) ?
        GAINMAP_CHANNEL_MULTI : GAINMAP_CHANNEL_SINGLE;
    toneMapMetadata.baseHdrHeadroom.denominator = DEFAULT_DENOMINATOR;
    if (isoMeta.baseHeadroom > 0.0f) {
        toneMapMetadata.baseHdrHeadroom.numerator = (uint32_t)(isoMeta.baseHeadroom * DEFAULT_DENOMINATOR);
    } else {
        toneMapMetadata.baseHdrHeadroom.numerator = 0;
    }
    toneMapMetadata.alternateHdrHeadroom.denominator = DEFAULT_DENOMINATOR;
    if (isoMeta.alternateHeadroom > 0.0f) {
        toneMapMetadata.alternateHdrHeadroom.numerator = (uint32_t)(isoMeta.alternateHeadroom * DEFAULT_DENOMINATOR);
    } else {
        toneMapMetadata.alternateHdrHeadroom.numerator = 0;
    }
    GetToneMapChannel(isoMeta, toneMapMetadata.channels1, INDEX_ZERO);
    if (toneMapMetadata.channelCnt == GAINMAP_CHANNEL_MULTI) {
        GetToneMapChannel(isoMeta, toneMapMetadata.channels2, INDEX_ONE);
        GetToneMapChannel(isoMeta, toneMapMetadata.channels3, INDEX_TWO);
    }
    IMAGE_LOGD("GetToneMapMetadata useBaseColorSpace:%{public}d, gainmapChannelNum:%{public}d,"
        "baseHeadroom:%{public}f,alternateHeadroom:%{public}f", isoMeta.useBaseColorFlag, isoMeta.gainmapChannelNum,
        isoMeta.baseHeadroom, isoMeta.alternateHeadroom);
    return true;
}

void ExtEncoder::GetColourInfo(ColorManager::ColorSpaceName color, ColourInfo& info)
{
    uint8_t fullRangeFlag;
    ColorUtils::ColorSpaceGetCicp(color, info.colourPrimaries, info.transferCharacteristics, info.matrixCoefficients,
        fullRangeFlag);
    // 1 : full range ; 0 : limit range.
    info.fullRangeFlag = (fullRangeFlag == 1);
}

bool ExtEncoder::AssembleIT35SharedBuffer(HdrMetadata metadata, SharedBuffer& outBuffer)
{
    std::vector<uint8_t> it35Info;
    bool cond = !HdrHeifPackerHelper::PackIT35Info(metadata, it35Info);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "get it35 info failed");
    std::shared_ptr<AbsMemory> propertyAshmem =
        AllocateNewSharedMem(GetBufferSize(it35Info.size()), IT35_ASHMEM_TAG);
    cond = propertyAshmem == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "AssembleIT35SharedBuffer it35 alloc failed");
    tmpMemoryList_.push_back(propertyAshmem);
    cond = !FillImagePropertyItem(propertyAshmem, 0, PropertyType::IT35_INFO, it35Info.data(), it35Info.size());
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "AssembleIT35SharedBuffer fill failed");
    outBuffer.fd = *static_cast<int *>(propertyAshmem->extend.data);
    outBuffer.capacity = propertyAshmem->data.size;
    outBuffer.filledLen = propertyAshmem->data.size;
    return true;
}

bool ExtEncoder::AssembleICCImageProperty(sk_sp<SkData>& iccProfile, SharedBuffer& outBuffer)
{
    bool cond = iccProfile == nullptr || iccProfile->size() == 0;
    CHECK_INFO_RETURN_RET_LOG(cond, false, "AssembleICCImageProperty iccprofile is nullptr");
    std::shared_ptr<AbsMemory> propertyAshmem =
        AllocateNewSharedMem(GetBufferSize(iccProfile->size()), ICC_ASHMEM_TAG);
    cond = propertyAshmem == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "AssembleICCImageProperty alloc failed");
    tmpMemoryList_.push_back(propertyAshmem);
    bool fillRes = FillImagePropertyItem(propertyAshmem, 0, PropertyType::ICC_PROFILE,
        iccProfile->data(), iccProfile->size());
    if (fillRes) {
        outBuffer.fd = *static_cast<int *>(propertyAshmem->extend.data);
        outBuffer.capacity = propertyAshmem->data.size;
        outBuffer.filledLen = propertyAshmem->data.size;
    }
    return fillRes;
}

bool ExtEncoder::FillNclxColorProperty(std::shared_ptr<ImageItem>& item, size_t& offset, ColourInfo& colorInfo)
{
    ColorType colorType = ColorType::NCLX;
    bool cond = !FillLitePropertyItem(item->liteProperties, offset,
        PropertyType::COLOR_TYPE, &colorType, sizeof(ColorType));
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Fill colorType failed");
    cond = !FillLitePropertyItem(item->liteProperties, offset,
        PropertyType::COLOR_INFO, &colorInfo, sizeof(ColourInfo));
    CHECK_INFO_RETURN_RET_LOG(cond, false, "Fill colorInfo failed");
    return true;
}

bool ExtEncoder::AssembleOutputSharedBuffer(SharedBuffer& outBuffer, std::shared_ptr<AbsMemory>& outMem)
{
    bool cond = output_ == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "AssembleOutputSharedBuffer output_ is nullptr");
    OutputStreamType outType = output_->GetType();
    size_t outputCapacity = DEFAULT_OUTPUT_SIZE;
    if (outType != OutputStreamType::FILE_PACKER) {
        output_->GetCapicity(outputCapacity);
    }
    std::shared_ptr<AbsMemory> mem = AllocateNewSharedMem(outputCapacity, OUTPUT_ASHMEM_TAG);
    cond = mem == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "AssembleOutputSharedBuffer alloc out sharemem failed");
    outMem = mem;
    tmpMemoryList_.push_back(mem);
    if (mem->extend.data != nullptr) {
        outBuffer.fd = *static_cast<int *>(mem->extend.data);
    }
    outBuffer.capacity = outputCapacity;
    return true;
}

void ExtEncoder::AssembleDualHdrRefItem(std::vector<ItemRef>& refs)
{
    auto item = std::make_shared<ItemRef>();
    item->type = ReferenceType::DIMG;
    item->from = TMAP_IMAGE_ITEM_ID;
    item->to.resize(INDEX_TWO);
    item->to[INDEX_ZERO] = PRIMARY_IMAGE_ITEM_ID;
    item->to[INDEX_ONE] = GAINMAP_IMAGE_ITEM_ID;
    refs.push_back(*item);
}

uint32_t ExtEncoder::DoHeifEncode(std::vector<ImageItem>& inputImgs, std::vector<MetaItem>& inputMetas,
    std::vector<ItemRef>& refs)
{
    ImageFuncTimer imageFuncTimer("%s enter", __func__);
    SharedBuffer outputBuffer {};
    std::shared_ptr<AbsMemory> outputAshmem;
    bool tempRes = AssembleOutputSharedBuffer(outputBuffer, outputAshmem);
    bool cond = !tempRes;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "ExtEncoder::DoHeifEncode alloc sharedbuffer failed");

    sptr<ICodecImage> codec = GetCodecManager();
    CHECK_ERROR_RETURN_RET(codec == nullptr, ERR_IMAGE_ENCODE_FAILED);
    uint32_t outSize = DEFAULT_OUTPUT_SIZE;
    int32_t encodeRes = codec->DoHeifEncode(inputImgs, inputMetas, refs, outputBuffer, outSize);
    cond = encodeRes != HDF_SUCCESS;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED, "ExtEncoder::DoHeifEncode DoHeifEncode failed");
    cond = outputAshmem->data.data == nullptr || outSize == 0 || outSize > outputAshmem->data.size;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED, "ExtEncoder::DoHeifEncode invalid output");
    IMAGE_LOGI("ExtEncoder::DoHeifEncode output type is %{public}d", output_->GetType());
    bool writeRes = output_->Write(reinterpret_cast<uint8_t *>(outputAshmem->data.data), outSize);
    cond = !writeRes;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_ENCODE_FAILED, "ExtEncoder::DoHeifEncode Write failed");
    return SUCCESS;
}

std::shared_ptr<ImageItem> ExtEncoder::AssembleTmapImageItem(ColorManager::ColorSpaceName color,
    HdrMetadata metadata, const PlEncodeOptions &opts)
{
    auto item = std::make_shared<ImageItem>();
    item->id = TMAP_IMAGE_ITEM_ID;
    item->itemName = "Tone-mapped representation";
    item->isPrimary = false;
    item->isHidden = false;
    item->compressType = COMPRESS_TYPE_TMAP;
    item->quality = opts.quality;
    item->sharedProperties.fd = INVALID_FD;
    item->pixelSharedBuffer.fd = INVALID_FD;
    ColourInfo colorInfo;
    GetColourInfo(color, colorInfo);
    ContentLightLevel light;
    MasteringDisplayColourVolume colour;
    bool hasLight = GetStaticMetadata(metadata, colour, light);
    uint32_t propertiesSize = 0;
    propertiesSize +=
        (sizeof(PropertyType::COLOR_TYPE) + sizeof(ColorType) + sizeof(PropertyType::COLOR_INFO) + sizeof(ColourInfo));
    if (hasLight) {
        propertiesSize += (sizeof(PropertyType::CONTENT_LIGHT_LEVEL) + sizeof(ContentLightLevel));
    }
    ToneMapMetadata toneMap;
    bool hasToneMap = GetToneMapMetadata(metadata, toneMap);
    if (hasToneMap) {
        propertiesSize += (sizeof(PropertyType::TONE_MAP_METADATA) + sizeof(ToneMapMetadata));
    }
    item->liteProperties.resize(propertiesSize);
    size_t offset = 0;
    CHECK_ERROR_RETURN_RET(!FillNclxColorProperty(item, offset, colorInfo), nullptr);
    bool cond = hasLight && (!FillLitePropertyItem(item->liteProperties, offset,
        PropertyType::CONTENT_LIGHT_LEVEL, &colour, sizeof(ContentLightLevel)));
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "AssembleTmapImageItem fill CONTENT_LIGHT_LEVEL failed");
    cond = hasToneMap && (!FillLitePropertyItem(item->liteProperties, offset,
        PropertyType::TONE_MAP_METADATA, &toneMap, sizeof(ToneMapMetadata)));
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "AssembleTmapImageItem fill toneMap failed");
    cond = !AssembleIT35SharedBuffer(metadata, item->sharedProperties);
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "AssembleTmapImageItem fill it35 failed");
    return item;
}

#if !defined(_WIN32) && !defined(_APPLE) && !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
std::shared_ptr<ImageItem> ExtEncoder::AssemblePrimaryImageItem(sptr<SurfaceBuffer>& surfaceBuffer,
    const PlEncodeOptions &opts)
{
    bool cond = pixelmap_ == nullptr || surfaceBuffer == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "AssemblePrimaryImageItem surfaceBuffer is nullptr");
    auto item = std::make_shared<ImageItem>();
    item->id = PRIMARY_IMAGE_ITEM_ID;
    auto ret = HwSetColorSpaceData(pixelmap_, surfaceBuffer);
    cond = (ret != GSERROR_OK);
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "HwSetColorSpaceInfo GetMetadata failed");
    item->pixelBuffer = sptr<NativeBuffer>::MakeSptr(surfaceBuffer->GetBufferHandle());
    item->isPrimary = true;
    item->isHidden = false;
    item->compressType = COMPRESS_TYPE_HEVC;
    item->quality = opts.quality;
    item->sharedProperties.fd = INVALID_FD;
    item->pixelSharedBuffer.fd = INVALID_FD;
#ifdef USE_M133_SKIA
    sk_sp<SkData> iccProfile = icc_from_color_space(ToSkInfo(pixelmap_), nullptr, nullptr);
#else
    sk_sp<SkData> iccProfile = icc_from_color_space(ToSkInfo(pixelmap_));
#endif
    bool tempRes = AssembleICCImageProperty(iccProfile, item->sharedProperties);
    CHECK_ERROR_RETURN_RET(!tempRes, nullptr);
    uint32_t litePropertiesSize = 0;
    litePropertiesSize += (sizeof(PropertyType::COLOR_TYPE) + sizeof(ColorType));
    if (opts.c2paDataSize > 0) {
        litePropertiesSize += (sizeof(PropertyType) + sizeof(uint32_t));
    }
    item->liteProperties.resize(litePropertiesSize);
    size_t offset = 0;
    ColorType colorType = ColorType::RICC;
    cond = !FillLitePropertyItem(item->liteProperties, offset,
        PropertyType::COLOR_TYPE, &colorType, sizeof(ColorType));
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "AssemblePrimaryImageItem Fill color type failed");
    if (opts.c2paDataSize > 0) {
        uint32_t c2paSize = opts.c2paDataSize;
        cond = !FillLitePropertyItem(item->liteProperties, offset,
            static_cast<PropertyType>(OMX_IndexParamC2paSignSize), &c2paSize, sizeof(c2paSize));
        CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "AssemblePrimaryImageItem Fill c2pa size failed");
    }
    return item;
}
#endif

void ExtEncoder::AssembleExifRefItem(std::vector<ItemRef>& refs)
{
    auto item = std::make_shared<ItemRef>();
    item->type = ReferenceType::CDSC;
    item->from = EXIF_META_ITEM_ID;
    item->to.resize(INDEX_ONE);
    item->to[INDEX_ZERO] = PRIMARY_IMAGE_ITEM_ID;
    refs.push_back(*item);
}

void inline FreeBlob(uint8_t** Blob)
{
    if (Blob != nullptr && *Blob != nullptr) {
        free(*Blob);
        *Blob = nullptr;
    }
}

bool ExtEncoder::AssembleExifMetaItem(std::vector<MetaItem>& metaItems)
{
    CHECK_DEBUG_RETURN_RET_LOG(!opts_.needsPackProperties, false, "no need encode exif");
    ExifData* exifData = nullptr;
    if (picture_ != nullptr && picture_->GetExifMetadata() != nullptr &&
        picture_->GetExifMetadata()->GetExifData() != nullptr) {
        exifData = picture_->GetExifMetadata()->GetExifData();
    } else if (pixelmap_ != nullptr && pixelmap_->GetExifMetadata() != nullptr &&
        pixelmap_->GetExifMetadata()->GetExifData() != nullptr) {
        exifData = pixelmap_->GetExifMetadata()->GetExifData();
    } else {
        IMAGE_LOGD("no exif");
        return false;
    }
    uint8_t* exifBlob = nullptr;
    uint32_t exifSize = 0;
    TiffParser::Encode(&exifBlob, exifSize, exifData);
    CHECK_ERROR_RETURN_RET_LOG(exifBlob == nullptr, false, "Encode exif data failed");
    auto item = std::make_shared<MetaItem>();
    item->id = EXIF_META_ITEM_ID;
    item->itemName = "exif";
    item->data.fd = INVALID_FD;
    std::shared_ptr<AbsMemory> propertyAshmem = AllocateNewSharedMem(exifSize + EXIF_PRE_SIZE, EXIF_ASHMEM_TAG);
    if (propertyAshmem == nullptr) {
        FreeBlob(&exifBlob);
        IMAGE_LOGE("AssembleExifMetaItem alloc propertyAshmem failed");
        return false;
    }
    tmpMemoryList_.push_back(propertyAshmem);
    uint8_t* memData = reinterpret_cast<uint8_t*>(propertyAshmem->data.data);
    size_t memSize = propertyAshmem->data.size;
    bool fillRes = (memcpy_s(memData, memSize, EXIF_PRE_TAG, EXIF_PRE_SIZE) == EOK) &&
        (memcpy_s(memData + EXIF_PRE_SIZE, memSize - EXIF_PRE_SIZE, exifBlob, exifSize) == EOK);
    // extend.data carries the shared memory fd and must be valid before it is dereferenced; the caller would
    // otherwise use an invalid MetaItem fd.
    bool hasFd = propertyAshmem->extend.data != nullptr;
    if (!hasFd) {
        IMAGE_LOGE("AssembleExifMetaItem propertyAshmem extend data is nullptr");
    }
    if (fillRes && hasFd) {
        item->data.fd = *static_cast<int *>(propertyAshmem->extend.data);
        item->data.capacity = propertyAshmem->data.size;
        item->data.filledLen = propertyAshmem->data.size;
        metaItems.push_back(*item);
    } else {
        fillRes = false;
    }
    FreeBlob(&exifBlob);
    return fillRes;
}

bool ExtEncoder::FillPixelSharedBuffer(sptr<SurfaceBuffer> sbBuffer, uint32_t capacity, SharedBuffer& outBuffer)
{
    bool cond = sbBuffer == nullptr || capacity == 0;
    CHECK_INFO_RETURN_RET_LOG(cond, false, "%{public}s iccprofile is nullptr", __func__);
    std::shared_ptr<AbsMemory> sharedMem = AllocateNewSharedMem(capacity, IMAGE_DATA_TAG);
    cond = sharedMem == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s alloc failed", __func__);
    tmpMemoryList_.push_back(sharedMem);
    uint8_t* memData = reinterpret_cast<uint8_t*>(sharedMem->data.data);
    size_t memSize = sharedMem->data.size;
    cond = capacity > memSize;
    CHECK_ERROR_RETURN_RET_LOG(cond, false,
        "%{public}s shared capacity[%{public}d] over memSize[%{public}ld]", __func__, capacity, memSize);
    cond = sharedMem->extend.data == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s sharedMem's extend data is nullptr", __func__);
    if (memcpy_s(memData, memSize, sbBuffer->GetVirAddr(), capacity) == EOK) {
        outBuffer.fd = *static_cast<int *>(sharedMem->extend.data);
        outBuffer.capacity = memSize;
        outBuffer.filledLen = memSize;
    } else {
        IMAGE_LOGE("%{public}s memcpy failed", __func__);
        return false;
    }
    return true;
}

void ExtEncoder::AssembleAuxiliaryRefItem(AuxiliaryPictureType type, std::vector<ItemRef>& refs)
{
    auto iter = HEIF_AUX_PIC_INFO_MAPPING.find(type);
    if (iter == HEIF_AUX_PIC_INFO_MAPPING.end()) {
        IMAGE_LOGE("%{public}s type %{public}d not found in HEIF_AUX_PIC_INFO_MAPPING", __func__,
            static_cast<int>(type));
        return;
    }
    auto info = iter->second;
    auto item = std::make_shared<ItemRef>();
    item->type = ReferenceType::AUXL;
    item->from = info.itemId;
    item->to.resize(INDEX_ONE);
    item->to[INDEX_ZERO] = PRIMARY_IMAGE_ITEM_ID;
    refs.push_back(*item);
}

static const HeifBlobMetadataEncodeInfo* FindHeifBlobMetadataEncodeInfo(MetadataType type)
{
    HeifMetadataType heifType = MetadataTypeConvertToHeif(type);
    for (const auto& info : HEIF_BLOB_INFOS) {
        if (info.type == heifType) {
            return &info;
        }
    }
    return nullptr;
}

void ExtEncoder::AssembleBlobRefItem(MetadataType type, std::vector<ItemRef>& refs)
{
    const HeifBlobMetadataEncodeInfo* info = FindHeifBlobMetadataEncodeInfo(type);
    if (!info) {
        IMAGE_LOGW("Unknown metadata type: %{public}d", type);
        return;
    }
    auto item = std::make_shared<ItemRef>();
    item->type = ReferenceType::CDSC;
    item->from = info->itemId;
    item->to.resize(INDEX_ONE);
    item->to[INDEX_ZERO] = PRIMARY_IMAGE_ITEM_ID;
    refs.push_back(*item);
}
 
bool ExtEncoder::AssembleBlobMetaItem(MetadataType type, std::vector<MetaItem>& metaItems)
{
    bool invalidBlobSource = picture_ == nullptr || picture_->GetMetadata(type) == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(invalidBlobSource, false, "fail to get picture or fail to get blob");
    const HeifBlobMetadataEncodeInfo* info = FindHeifBlobMetadataEncodeInfo(type);
    if (!info) {
        IMAGE_LOGW("Unknown metadata type: %{public}d", static_cast<int>(type));
        return false;
    }
    auto blobMetadata = picture_->GetMetadata(type);
    uint32_t blobDataSize = blobMetadata->GetBlobSize();
    CHECK_ERROR_RETURN_RET_LOG(blobDataSize == 0, false, "blob size is 0");
    auto blobDataPtr = blobMetadata->GetBlobPtr();
    CHECK_ERROR_RETURN_RET_LOG(blobDataPtr == nullptr, false, "AssembleBlobMetaItem getBlob is nullptr");
 
    auto item = std::make_shared<MetaItem>();
    item->id = info->itemId;
    item->itemName = info->itemName;
    item->data.fd = INVALID_FD;
    std::shared_ptr<AbsMemory> propertyAshmem = AllocateNewSharedMem(blobDataSize, info->ashmemTag);
    CHECK_ERROR_RETURN_RET_LOG(propertyAshmem == nullptr, false,
        "AssembleBlobMetaItem alloc propertyAshmem failed");
    CHECK_ERROR_RETURN_RET_LOG(propertyAshmem->data.data == nullptr, false,
        "AssembleBlobMetaItem propertyAshmem data is null");
    CHECK_ERROR_RETURN_RET_LOG(propertyAshmem->extend.data == nullptr, false,
        "AssembleBlobMetaItem propertyAshmem extend is null");
    tmpMemoryList_.push_back(propertyAshmem);
    uint8_t* memData = reinterpret_cast<uint8_t*>(propertyAshmem->data.data);
    size_t memSize = propertyAshmem->data.size;
    bool fillRes = (memcpy_s(memData, memSize, blobDataPtr, blobDataSize) == EOK);
    if (fillRes) {
        item->data.fd = *static_cast<int *>(propertyAshmem->extend.data);
        item->data.capacity = propertyAshmem->data.size;
        item->data.filledLen = propertyAshmem->data.size;
        metaItems.push_back(*item);
    }
    return fillRes;
}

bool ExtEncoder::FillXmpMetaItem(std::shared_ptr<ImageMetadata>& metadata, uint32_t itemId,
    std::vector<MetaItem>& metaItems, const std::string& tag)
{
    bool cond = metadata == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s no %{public}s XMP metadata", __func__, tag.c_str());
    auto xmpMeta = std::static_pointer_cast<Media::XMPMetadata>(metadata);
    std::string xmpXml;
    cond = xmpMeta->GetBlob(xmpXml) != SUCCESS || xmpXml.empty();
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s %{public}s XMP metadata is empty", __func__, tag.c_str());
    CHECK_ERROR_RETURN_RET_LOG(xmpXml.size() > UINT32_MAX, false, "xmp size too large: %{public}zu", xmpXml.size());
    uint32_t xmpSize = static_cast<uint32_t>(xmpXml.size());
    std::shared_ptr<AbsMemory> propertyAshmem = AllocateNewSharedMem(xmpSize, XMP_ASHMEM_TAG);
    cond = propertyAshmem == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s alloc ashmem failed, size: %{public}u", __func__, xmpSize);
    tmpMemoryList_.push_back(propertyAshmem);
    CHECK_ERROR_RETURN_RET_LOG(propertyAshmem->data.data == nullptr, false,
        "%{public}s xmp ashmem data is null", __func__);
    CHECK_ERROR_RETURN_RET_LOG(propertyAshmem->extend.data == nullptr, false,
        "%{public}s xmp ashmem extend is null", __func__);
    CHECK_ERROR_RETURN_RET_LOG(propertyAshmem->data.size < xmpSize, false,
        "%{public}s xmp ashmem size too small", __func__);
    uint8_t* memData = reinterpret_cast<uint8_t*>(propertyAshmem->data.data);
    size_t memSize = propertyAshmem->data.size;
    bool fillRes = (memcpy_s(memData, memSize, xmpXml.data(), xmpSize) == EOK);
    CHECK_ERROR_RETURN_RET_LOG(!fillRes, false, "%{public}s memcpy failed", __func__);
    auto item = std::make_shared<MetaItem>();
    item->id = itemId;
    item->itemName = XMP_METADATA_ITEM_NAME;
    item->data.fd = *static_cast<int *>(propertyAshmem->extend.data);
    item->data.capacity = propertyAshmem->data.size;
    item->data.filledLen = xmpSize;
    const std::string contentType(XMP_CONTENT_TYPE);
    item->properties.clear();
    item->properties.insert(item->properties.end(), contentType.begin(), contentType.end());
    metaItems.push_back(*item);
    return true;
}

bool ExtEncoder::AssembleXmpMetaItem(std::vector<MetaItem>& metaItems)
{
    CHECK_DEBUG_RETURN_RET_LOG(!opts_.needsPackXMP, false, "no need encode XMP");
    bool cond = picture_ == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s picture_ is nullptr", __func__);
    auto metadata = picture_->GetMetadata(MetadataType::XMP);
    return FillXmpMetaItem(metadata, XMP_META_ITEM_ID, metaItems, "main");
}

void ExtEncoder::AssembleXmpRefItem(std::vector<ItemRef>& refs, uint32_t toItemId)
{
    auto item = std::make_shared<ItemRef>();
    item->type = ReferenceType::CDSC;
    item->from = XMP_META_ITEM_ID;
    item->to.resize(INDEX_ONE);
    item->to[INDEX_ZERO] = toItemId;
    refs.push_back(*item);
}

bool ExtEncoder::AssembleAuxiliaryXmpMetaItem(std::shared_ptr<AuxiliaryPicture>& auxPicture, uint32_t auxItemId,
    std::vector<MetaItem>& metaItems, std::vector<ItemRef>& refs)
{
    bool cond = !opts_.needsPackXMP || auxPicture == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "%{public}s no need encode auxiliary XMP", __func__);
    auto metadata = auxPicture->GetMetadata(MetadataType::XMP);
    uint32_t currentId = auxXmpItemId_++;
    bool fillRes = FillXmpMetaItem(metadata, currentId, metaItems, "auxiliary");
    CHECK_ERROR_RETURN_RET(!fillRes, false);
    auto ref = std::make_shared<ItemRef>();
    ref->type = ReferenceType::CDSC;
    ref->from = currentId;
    ref->to.resize(INDEX_ONE);
    ref->to[INDEX_ZERO] = auxItemId;
    refs.push_back(*ref);
    return true;
}
#endif
} // namespace ImagePlugin
} // namespace OHOS
